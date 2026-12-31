//! Aither Router / MicroScheduler (`:8150`) OpenAI-compatible client.
//!
//! Enforces AitherOS routing laws:
//! - Default flagship model = `aitherzeal-35b` (never busy-downgraded to `bonsai-4b`)
//! - Interactive IDE traffic sets `X-Priority: critical`, `X-Caller-Priority: 0`,
//!   and `"priority": "interactive"` so completions skip background queues
//! - Per-model-family sampling guards (Qwen/Bonsai vs DeepSeek V4 Flash)
//! - Clean `/v1` normalization so both `http://127.0.0.1:8150` and
//!   `http://127.0.0.1:8150/v1` target `/v1/models` and `/v1/chat/completions`

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::AuthCredentials;
use crate::control_plane::{
    is_http_url, is_loopback_url, names_mcp_gateway_with_extras, non_empty_env,
    normalize_v1_endpoint,
};
use crate::transport::{HttpRequest, HttpTransport, snippet};

pub const DEFAULT_ROUTER_URL: &str = "http://127.0.0.1:8150";
pub const DEFAULT_FLAGSHIP_MODEL: &str = "aitherzeal-35b";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelFamily {
    QwenOrBonsai,
    DeepSeekV4,
    Generic,
}

impl ModelFamily {
    pub fn detect(model_id: &str) -> Self {
        let lower = model_id.to_ascii_lowercase();
        if lower.contains("deepseek") {
            Self::DeepSeekV4
        } else if lower.contains("aitherzeal") || lower.contains("qwen") || lower.contains("bonsai")
        {
            Self::QwenOrBonsai
        } else {
            Self::Generic
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SamplingPreset {
    pub temperature: f32,
    pub presence_penalty: f32,
    pub disable_thinking_on_busy: bool,
}

impl SamplingPreset {
    /// Per-model-family sampling preset verified against real silicon runs.
    pub fn for_model(model_id: &str) -> Self {
        match ModelFamily::detect(model_id) {
            ModelFamily::DeepSeekV4 => Self {
                temperature: 0.7,
                presence_penalty: 0.0,
                disable_thinking_on_busy: true,
            },
            ModelFamily::QwenOrBonsai => Self {
                temperature: 0.2,
                presence_penalty: 1.0,
                disable_thinking_on_busy: true,
            },
            ModelFamily::Generic => Self {
                temperature: 0.3,
                presence_penalty: 0.0,
                disable_thinking_on_busy: false,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelEntry {
    pub id: String,
    #[serde(default)]
    pub owned_by: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FimRequest {
    pub file_path: String,
    pub language_id: String,
    pub prefix: String,
    pub suffix: String,
    pub max_tokens: u32,
}

/// Strip a single outer triple-backtick markdown fence if an LLM wrapped a FIM insertion.
pub fn strip_code_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    let Some(after_open) = trimmed.strip_prefix("```") else {
        return raw;
    };
    let Some((_, rest)) = after_open.split_once('\n') else {
        return raw;
    };
    match rest.strip_suffix("```") {
        Some(inner) => inner.strip_suffix('\n').unwrap_or(inner),
        None => raw,
    }
}

pub struct RouterClient<T: HttpTransport> {
    pub base_url: String,
    pub default_model: String,
    transport: T,
    creds: AuthCredentials,
}

impl<T: HttpTransport> RouterClient<T> {
    pub fn new(base_url: impl Into<String>, transport: T, creds: AuthCredentials) -> Self {
        Self {
            base_url: base_url.into().trim().trim_end_matches('/').to_string(),
            default_model: DEFAULT_FLAGSHIP_MODEL.to_string(),
            transport,
            creds,
        }
    }

    pub fn from_env(transport: T, creds: AuthCredentials) -> Self {
        Self::from_env_with(transport, creds, non_empty_env)
    }

    /// Pure testable environment resolver that ignores empty vars and MCP-only gateway URLs.
    pub fn from_env_with<F>(transport: T, creds: AuthCredentials, env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let extra_owned: Vec<String> = ["AITHER_MCP_URL", "AITHER_MCP_GATEWAY_URL"]
            .into_iter()
            .filter_map(&env)
            .collect();
        let extras: Vec<&str> = extra_owned.iter().map(String::as_str).collect();
        let base_url = ["AWROUTER_URL", "AITHER_ROUTER_URL", "OPENAI_BASE_URL"]
            .into_iter()
            .filter_map(&env)
            .find(|u| is_http_url(u) && !names_mcp_gateway_with_extras(u, &extras))
            .unwrap_or_else(|| DEFAULT_ROUTER_URL.to_string());
        let default_model = env("AWCODE_MODEL")
            .or_else(|| env("AITHER_CODE_MODEL"))
            .unwrap_or_else(|| DEFAULT_FLAGSHIP_MODEL.to_string());
        let mut client = Self::new(base_url, transport, creds);
        client.default_model = default_model;
        client
    }

    pub fn list_models(&self) -> Result<Vec<ModelEntry>> {
        let url = normalize_v1_endpoint(&self.base_url, "/models");
        let req = self.attach_headers(HttpRequest::get(url));
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!(
                "router /v1/models returned HTTP {}: {}",
                resp.status,
                snippet(&resp.body, 256)
            ));
        }
        #[derive(Deserialize)]
        struct ModelsEnvelope {
            #[serde(default)]
            data: Vec<ModelEntry>,
        }
        let parsed: ModelsEnvelope =
            serde_json::from_str(&resp.body).context("failed to decode /v1/models response")?;
        Ok(parsed.data)
    }

    /// Build an OpenAI-compatible payload honoring per-family sampling & interactive priority.
    pub fn build_chat_payload(
        &self,
        model: Option<&str>,
        messages: &[ChatMessage],
        max_tokens: u32,
        shed_thinking: bool,
    ) -> Value {
        let target = model
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or(&self.default_model);
        let sampling = SamplingPreset::for_model(target);
        let mut payload = json!({
            "model": target,
            "messages": messages,
            "temperature": sampling.temperature,
            "presence_penalty": sampling.presence_penalty,
            "max_tokens": max_tokens,
            "priority": "interactive",
        });
        if shed_thinking && sampling.disable_thinking_on_busy {
            payload["chat_template_kwargs"] = json!({ "enable_thinking": false });
        }
        payload
    }

    /// Send an interactive chat completion request to `/v1/chat/completions`.
    pub fn chat_completions(
        &self,
        model: Option<&str>,
        messages: &[ChatMessage],
        max_tokens: u32,
        shed_thinking: bool,
    ) -> Result<String> {
        if messages.is_empty() {
            return Err(anyhow!("chat completion requires at least one message"));
        }
        if max_tokens == 0 {
            return Err(anyhow!("max_tokens must be at least 1"));
        }
        let payload = self.build_chat_payload(model, messages, max_tokens, shed_thinking);
        let url = normalize_v1_endpoint(&self.base_url, "/chat/completions");
        let mut req =
            self.attach_headers(HttpRequest::post_json(url, payload.to_string()).with_timeout(60));
        if shed_thinking {
            req = req.with_header("X-Awzeal-Shed", "no-think");
        }
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!(
                "router /v1/chat/completions returned HTTP {}: {}",
                resp.status,
                snippet(&resp.body, 256)
            ));
        }
        let parsed: Value =
            serde_json::from_str(&resp.body).context("invalid chat completions JSON")?;
        parsed["choices"][0]["message"]["content"]
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| anyhow!("missing choices[0].message.content in router response"))
    }

    pub fn complete_fim(&self, fim: &FimRequest, model: Option<&str>) -> Result<String> {
        if fim.max_tokens == 0 {
            return Err(anyhow!("FIM max_tokens must be at least 1"));
        }
        let prompt = format!(
            "Complete the code at <CURSOR> in `{}` ({}). Output ONLY the inserted code with no markdown fences.\n\n{}<CURSOR>{}",
            fim.file_path, fim.language_id, fim.prefix, fim.suffix
        );
        let messages = vec![
            ChatMessage {
                role: "system".into(),
                content: "You are an ultra-low-latency inline code completion engine. Return only verbatim code to insert at <CURSOR>.".into(),
            },
            ChatMessage {
                role: "user".into(),
                content: prompt,
            },
        ];
        // Inline FIM always sheds thinking for sub-second TTFT without downgrading to 4B.
        let payload = self.build_chat_payload(model, &messages, fim.max_tokens, true);
        let url = normalize_v1_endpoint(&self.base_url, "/chat/completions");
        let mut req =
            self.attach_headers(HttpRequest::post_json(url, payload.to_string()).with_timeout(12));
        req = req.with_header("X-Awzeal-Shed", "no-think");
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!(
                "router FIM returned HTTP {}: {}",
                resp.status,
                snippet(&resp.body, 256)
            ));
        }
        let parsed: Value = serde_json::from_str(&resp.body).context("invalid FIM JSON")?;
        let raw = parsed["choices"][0]["message"]["content"]
            .as_str()
            .ok_or_else(|| anyhow!("missing choices[0].message.content in router response"))?;
        Ok(strip_code_fences(raw).to_string())
    }

    fn attach_headers(&self, mut req: HttpRequest) -> HttpRequest {
        req = req
            .with_header("X-Priority", "critical")
            .with_header("X-Caller-Priority", "0");
        if is_loopback_url(&self.base_url)
            && let Some(local_tok) = &self.creds.local_token
        {
            req = req.with_header("X-Aither-Local-Token", local_tok.clone());
        }
        if let Some(tok) = &self.creds.access_token {
            req = req.with_header("Authorization", format!("Bearer {tok}"));
        }
        req
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::transport::HttpResponse;

    struct CaptureTransport {
        last: Mutex<Option<HttpRequest>>,
        response: HttpResponse,
    }

    impl HttpTransport for CaptureTransport {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse> {
            *self.last.lock().unwrap() = Some(request.clone());
            Ok(self.response.clone())
        }
    }

    #[test]
    fn enforces_per_model_family_sampling_guards() {
        let qwen = SamplingPreset::for_model("aitherzeal-35b");
        assert_eq!(qwen.temperature, 0.2);
        assert_eq!(qwen.presence_penalty, 1.0);

        let ds = SamplingPreset::for_model("deepseek-v4-flash-pool");
        assert_eq!(ds.temperature, 0.7);
        assert_eq!(ds.presence_penalty, 0.0);
    }

    #[test]
    fn fim_sends_interactive_priority_and_sheds_thinking_without_4b_downgrade() {
        let transport = CaptureTransport {
            last: Mutex::new(None),
            response: HttpResponse {
                status: 200,
                body: r#"{"choices":[{"message":{"content":"return x + 1;"}}]}"#.into(),
            },
        };
        let client = RouterClient::new(
            "http://127.0.0.1:8150/v1",
            transport,
            AuthCredentials::default(),
        );
        let out = client
            .complete_fim(
                &FimRequest {
                    file_path: "src/lib.rs".into(),
                    language_id: "rust".into(),
                    prefix: "fn inc(x: i32) -> i32 {\n    ".into(),
                    suffix: "\n}".into(),
                    max_tokens: 64,
                },
                None,
            )
            .unwrap();
        assert_eq!(out, "return x + 1;");
        let captured = client.transport.last.lock().unwrap().clone().unwrap();
        assert_eq!(captured.url, "http://127.0.0.1:8150/v1/chat/completions");
        assert!(
            captured
                .headers
                .iter()
                .any(|(k, v)| k == "X-Priority" && v == "critical")
        );
        assert!(
            captured
                .headers
                .iter()
                .any(|(k, v)| k == "X-Caller-Priority" && v == "0")
        );
        assert!(
            captured
                .headers
                .iter()
                .any(|(k, v)| k == "X-Awzeal-Shed" && v == "no-think")
        );
        let body: Value = serde_json::from_str(captured.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["model"], "aitherzeal-35b");
        assert_eq!(body["priority"], "interactive");
        assert_eq!(body["chat_template_kwargs"]["enable_thinking"], false);
    }

    #[test]
    fn strips_accidental_markdown_fences_from_fim_and_scopes_local_token_to_loopback() {
        assert_eq!(strip_code_fences("```rust\nlet x = 1;\n```"), "let x = 1;");
        assert_eq!(strip_code_fences("  plain_code()"), "  plain_code()");

        let transport = CaptureTransport {
            last: Mutex::new(None),
            response: HttpResponse {
                status: 200,
                body: r#"{"data":[{"id":"aitherzeal-35b"}]}"#.into(),
            },
        };
        let remote = RouterClient::new(
            "https://api.aitherium.com/v1",
            transport,
            AuthCredentials {
                access_token: Some("bearer_ok".into()),
                local_token: Some("local_secret".into()),
                ..AuthCredentials::default()
            },
        );
        let models = remote.list_models().unwrap();
        assert_eq!(models.len(), 1);
        let captured = remote.transport.last.lock().unwrap().clone().unwrap();
        assert_eq!(captured.url, "https://api.aitherium.com/v1/models");
        assert!(
            !captured
                .headers
                .iter()
                .any(|(k, _)| k == "X-Aither-Local-Token"),
            "local token must never leave loopback"
        );
    }

    #[test]
    fn from_env_skips_blank_and_mcp_gateway_urls() {
        let mut map = HashMap::new();
        map.insert("AWROUTER_URL", "   ");
        map.insert("AITHER_ROUTER_URL", "http://127.0.0.1:8182");
        map.insert("OPENAI_BASE_URL", "http://127.0.0.1:8150/v1/");
        let client = RouterClient::from_env_with(
            CaptureTransport {
                last: Mutex::new(None),
                response: HttpResponse {
                    status: 200,
                    body: "{}".into(),
                },
            },
            AuthCredentials::default(),
            |k| {
                map.get(k)
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            },
        );
        assert_eq!(client.base_url, "http://127.0.0.1:8150/v1");
        assert_eq!(client.default_model, DEFAULT_FLAGSHIP_MODEL);
    }
}
