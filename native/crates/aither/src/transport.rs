//! Dependency-free HTTP transport trait + `CurlTransport` (respects internal CA bundles).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::io::Write;

use anyhow::{Context, Result, anyhow};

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
/// Passes headers via stdin config (`-K -`) so bearer/local tokens NEVER appear
/// in `/proc/<pid>/cmdline` or process listings.
#[derive(Debug, Clone, Default)]
pub struct CurlTransport {
    pub ca_bundle: Option<PathBuf>,
}

impl CurlTransport {
    pub fn from_env() -> Self {
        let ca_bundle = std::env::var_os("AITHER_CA_BUNDLE")
            .or_else(|| std::env::var_os("NODE_EXTRA_CA_CERTS"))
            .map(PathBuf::from)
            .filter(|p| p.exists());
        Self { ca_bundle }
    }
}

impl HttpTransport for CurlTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
        let mut cmd = Command::new("curl");
        cmd.arg("-sS")
            .arg("-X")
            .arg(&request.method)
            .arg("--max-time")
            .arg(request.timeout_secs.to_string())
            .arg("-w")
            .arg("\n%{http_code}");

        if let Some(ca) = &self.ca_bundle {
            cmd.arg("--cacert").arg(ca);
        }

        // Write headers through stdin config (`-K -`) so tokens never appear in argv.
        let mut cfg = String::new();
        for (k, v) in &request.headers {
            let safe_v = v.replace('\\', "\\\\").replace('"', "\\\"");
            cfg.push_str(&format!("header = \"{k}: {safe_v}\"\n"));
        }
        if let Some(body) = &request.body {
            let safe_body = body.replace('\\', "\\\\").replace('"', "\\\"");
            cfg.push_str(&format!("data-raw = \"{safe_body}\"\n"));
        }
        cfg.push_str(&format!("url = \"{}\"\n", request.url.replace('"', "\\\"")));

        cmd.arg("-K")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().context("failed to spawn curl transport")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(cfg.as_bytes()).context("failed to write curl config")?;
        }
        let output = child.wait_with_output().context("curl transport wait failed")?;
        if !output.status.success() && output.stdout.is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!("HTTP transport error: {}", stderr.trim()));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let (body, code_str) = stdout
            .rsplit_once('\n')
            .unwrap_or((stdout.as_ref(), "0"));
        let status: u16 = code_str.trim().parse().unwrap_or(0);
        Ok(HttpResponse {
            status,
            body: body.to_string(),
        })
    }
}
