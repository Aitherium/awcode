//! Dependency-free HTTP transport trait + `CurlTransport` (respects internal CA bundles).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow};

use crate::control_plane::{is_http_url, non_empty_env};

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub timeout_secs: u64,
}

impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: "GET".into(),
            url: url.into(),
            headers: vec![("Accept".into(), "application/json".into())],
            body: None,
            timeout_secs: 15,
        }
    }

    pub fn post_json(url: impl Into<String>, body: String) -> Self {
        Self {
            method: "POST".into(),
            url: url.into(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Accept".into(), "application/json".into()),
            ],
            body: Some(body),
            timeout_secs: 45,
        }
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }

    pub fn with_timeout(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

pub trait HttpTransport: Send + Sync {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse>;
}

/// Production HTTP/HTTPS transport backed by the system `curl` binary.
///
/// Passes headers and request bodies via stdin config (`-K -`) so bearer/local
/// tokens NEVER appear in `/proc/<pid>/cmdline` or process listings.
#[derive(Debug, Clone, Default)]
pub struct CurlTransport {
    pub ca_bundle: Option<PathBuf>,
}

impl CurlTransport {
    pub fn from_env() -> Self {
        let ca_bundle = non_empty_env("AITHER_CA_BUNDLE")
            .or_else(|| non_empty_env("NODE_EXTRA_CA_CERTS"))
            .or_else(|| non_empty_env("SSL_CERT_FILE"))
            .map(PathBuf::from)
            .filter(|p| p.is_file());
        Self { ca_bundle }
    }
}

fn contains_ctrl(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn escape_curl_quoted(s: &str) -> Result<String> {
    if s.bytes().any(|b| b == 0) {
        return Err(anyhow!("HTTP payload must not contain NUL bytes"));
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// Render a validated curl `-K -` configuration document for `request`.
///
/// Rejects non-HTTP(S) schemes, CR/LF/NUL injection in URLs or headers, and
/// properly escapes backslashes, quotes, tabs, and newlines in request bodies.
pub fn build_curl_config(request: &HttpRequest) -> Result<String> {
    if !is_http_url(&request.url) {
        return Err(anyhow!(
            "HTTP transport refused non-HTTP(S) or malformed URL"
        ));
    }
    if request.method.is_empty()
        || !request
            .method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-')
    {
        return Err(anyhow!("invalid HTTP method: {}", request.method));
    }
    let mut cfg = String::new();
    for (k, v) in &request.headers {
        if k.is_empty()
            || contains_ctrl(k)
            || k.contains(':')
            || k.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(anyhow!("invalid HTTP header name"));
        }
        if contains_ctrl(v) {
            return Err(anyhow!(
                "HTTP header value for `{k}` must not contain CR/LF/NUL"
            ));
        }
        let safe_v = escape_curl_quoted(v)?;
        cfg.push_str(&format!("header = \"{k}: {safe_v}\"\n"));
    }
    if let Some(body) = &request.body {
        let safe_body = escape_curl_quoted(body)?;
        cfg.push_str(&format!("data-raw = \"{safe_body}\"\n"));
    }
    let safe_url = escape_curl_quoted(request.url.trim())?;
    cfg.push_str(&format!("url = \"{safe_url}\"\n"));
    Ok(cfg)
}

/// Truncate an HTTP response body for diagnostic errors without splitting UTF-8 characters.
pub(crate) fn snippet(body: &str, max_bytes: usize) -> String {
    let trimmed = body.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

impl HttpTransport for CurlTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
        let cfg = build_curl_config(request)?;

        let mut cmd = Command::new("curl");
        cmd.arg("-sS")
            .arg("-X")
            .arg(&request.method)
            .arg("--max-time")
            .arg(request.timeout_secs.max(1).to_string())
            .arg("-w")
            .arg("\n%{http_code}");

        if let Some(ca) = &self.ca_bundle {
            cmd.arg("--cacert").arg(ca);
        }

        cmd.arg("-K")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().context("failed to spawn curl transport")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(cfg.as_bytes())
                .context("failed to write curl config")?;
        }
        let output = child
            .wait_with_output()
            .context("curl transport wait failed")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let (body, code_str) = stdout.rsplit_once('\n').unwrap_or((stdout.as_ref(), "0"));
        let status: u16 = code_str.trim().parse().unwrap_or(0);
        // `curl -w "\n%{http_code}"` writes "\n000" to stdout even on connection/TLS/timeout errors,
        // so non-zero exit status or status 0 MUST surface stderr rather than returning HTTP 0.
        if !output.status.success() || status == 0 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            if detail.is_empty() {
                return Err(anyhow!(
                    "HTTP transport failed (curl exit {:?}, status {status})",
                    output.status.code()
                ));
            }
            return Err(anyhow!("HTTP transport error: {detail}"));
        }
        Ok(HttpResponse {
            status,
            body: body.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn build_curl_config_rejects_injection_and_non_http_schemes() {
        let bad_scheme = HttpRequest::get("file:///etc/passwd");
        assert!(build_curl_config(&bad_scheme).is_err());

        let crlf_header = HttpRequest::get("http://127.0.0.1:8150/v1/models")
            .with_header("X-Test", "ok\nurl = \"http://evil.example\"");
        assert!(build_curl_config(&crlf_header).is_err());

        let bad_header_key =
            HttpRequest::get("http://127.0.0.1:8150/v1/models").with_header("X-Bad:Key", "value");
        assert!(build_curl_config(&bad_header_key).is_err());

        let multiline = HttpRequest::post_json(
            "http://127.0.0.1:8150/v1/chat/completions",
            "{\n  \"text\": \"a\\nb\\t\\\"q\\\"\"\n}".into(),
        );
        let cfg = build_curl_config(&multiline).unwrap();
        assert!(cfg.contains(
            "data-raw = \"{\\n  \\\"text\\\": \\\"a\\\\nb\\\\t\\\\\\\"q\\\\\\\"\\\"\\n}\""
        ));
        assert!(cfg.contains("url = \"http://127.0.0.1:8150/v1/chat/completions\""));
    }

    #[test]
    fn curl_transport_round_trips_multiline_json_and_errors_on_refused_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload =
            "{\n  \"msg\": \"hello\\nworld\",\n  \"quote\": \"a\\\"b\\\\c\"\n}".to_string();
        let expected_payload = payload.clone();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = stream.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header_text = String::from_utf8_lossy(&buf[..pos]);
                    let content_len: usize = header_text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + content_len {
                        let received_body =
                            String::from_utf8_lossy(&buf[pos + 4..pos + 4 + content_len])
                                .to_string();
                        assert_eq!(received_body, expected_payload);
                        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                        stream.write_all(reply).unwrap();
                        break;
                    }
                }
            }
        });

        let transport = CurlTransport::default();
        let req = HttpRequest::post_json(format!("http://{addr}/echo"), payload)
            .with_header("X-Test", "val\"1");
        let resp = transport.execute(&req).unwrap();
        server.join().unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "{\"ok\":true}");

        // Closed port must return Err (not Ok with status 0).
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let err = transport
            .execute(&HttpRequest::get(format!("http://{closed_addr}/health")).with_timeout(2))
            .unwrap_err();
        assert!(err.to_string().contains("HTTP transport error"), "{err}");
    }
}
