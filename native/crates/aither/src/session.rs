//! Persistent `:10001/chat` (`awcopilot` / `awsh`) client & Six Pillars telemetry model.
//!
//! Ensures `awcode` shares live memory, tool execution, and Six Pillars
//! cognitive transparency (`P1–P6`) with `awcopilot` and `awnix-fairy-voice`
//! rather than hitting a stateless chat completion endpoint.

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AuthCredentials;
use crate::control_plane::{
    is_http_url, is_loopback_url, names_mcp_gateway_with_extras, non_empty_env,
};
use crate::transport::{HttpRequest, HttpTransport, snippet};

pub const DEFAULT_AWSH_AGENT_URL: &str = "http://127.0.0.1:10001";
pub const MAX_PILLAR_EVENTS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PillarKind {
    P1Intent,
    P2Context,
    P3MctsPlan,
    P4Orchestration,
    P5Creation,
    P6Crystallization,
}

impl PillarKind {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::P1Intent => "P1 Intent",
            Self::P2Context => "P2 Context",
            Self::P3MctsPlan => "P3 Plan",
            Self::P4Orchestration => "P4 Fleet",
            Self::P5Creation => "P5 Create",
            Self::P6Crystallization => "P6 Learn",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PillarEvent {
    pub pillar: PillarKind,
    pub effort_level: Option<u8>,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SixPillarsState {
    pub effort_level: Option<u8>,
    pub active_model: Option<String>,
    pub events: Vec<PillarEvent>,
}

impl SixPillarsState {
    pub fn clear(&mut self) {
        self.events.clear();
        self.effort_level = None;
    }

    pub fn record(&mut self, event: PillarEvent) {
        if let Some(level) = event.effort_level {
            self.effort_level = Some(level);
        }
        if self.events.len() >= MAX_PILLAR_EVENTS {
            let drain = self.events.len() + 1 - MAX_PILLAR_EVENTS;
            self.events.drain(..drain);
        }
        self.events.push(event);
    }

    /// Parse a single SSE `data: {...}` line emitted by `:10001/chat`.
    pub fn ingest_sse_line(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        let Some(json_str) = trimmed.strip_prefix("data:").map(str::trim) else {
            return false;
        };
        if json_str.is_empty() || json_str == "[DONE]" {
            return false;
        }
        let Ok(val) = serde_json::from_str::<Value>(json_str) else {
            return false;
        };
        if let Some(model) = val.get("model").and_then(Value::as_str)
            && !model.trim().is_empty()
        {
            self.active_model = Some(model.trim().to_string());
        }
        let effort_level = val
            .get("effort_level")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok());
        if let Some(level) = effort_level {
            self.effort_level = Some(level);
        }
        let pillar_raw = val
            .get("pillar")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let pillar = match pillar_raw.as_str() {
            "p1" | "p1_intent" | "intent" => Some(PillarKind::P1Intent),
            "p2" | "p2_context" | "context" => Some(PillarKind::P2Context),
            "p3" | "p3_plan" | "p3_mcts" | "plan" | "mcts" => Some(PillarKind::P3MctsPlan),
            "p4" | "p4_orchestration" | "orchestration" | "fleet" => {
                Some(PillarKind::P4Orchestration)
            }
            "p5" | "p5_creation" | "creation" | "create" => Some(PillarKind::P5Creation),
            "p6" | "p6_crystallization" | "learning" | "crystallization" | "crystallize" => {
                Some(PillarKind::P6Crystallization)
            }
            _ => None,
        };
        let Some(pillar) = pillar else {
            return false;
        };
        let detail = val
            .get("detail")
            .or_else(|| val.get("summary"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        self.record(PillarEvent {
            pillar,
            effort_level,
            detail,
        });
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatTurnRequest {
    pub session_id: String,
    pub message: String,
    #[serde(default)]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub active_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatTurnResponse {
    #[serde(default)]
    pub session_id: String,
    #[serde(alias = "response", alias = "content")]
    pub reply: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort_level: Option<u8>,
}

pub struct SessionClient<T: HttpTransport> {
    pub base_url: String,
    transport: T,
    creds: AuthCredentials,
}

impl<T: HttpTransport> SessionClient<T> {
    pub fn new(base_url: impl Into<String>, transport: T, creds: AuthCredentials) -> Self {
        Self {
            base_url: base_url.into().trim().trim_end_matches('/').to_string(),
            transport,
            creds,
        }
    }

    pub fn from_env(transport: T, creds: AuthCredentials) -> Self {
        Self::from_env_with(transport, creds, non_empty_env)
    }

    /// Pure testable environment resolver skipping blank and MCP-only gateway URLs.
    pub fn from_env_with<F>(transport: T, creds: AuthCredentials, env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let extra_owned: Vec<String> = ["AITHER_MCP_URL", "AITHER_MCP_GATEWAY_URL"]
            .into_iter()
            .filter_map(&env)
            .collect();
        let extras: Vec<&str> = extra_owned.iter().map(String::as_str).collect();
        let base_url = ["AWCOPILOT_URL", "AWSH_AGENT_URL"]
            .into_iter()
            .filter_map(&env)
            .find(|u| is_http_url(u) && !names_mcp_gateway_with_extras(u, &extras))
            .unwrap_or_else(|| DEFAULT_AWSH_AGENT_URL.to_string());
        Self::new(base_url, transport, creds)
    }

    pub fn send_turn(&self, turn: &ChatTurnRequest) -> Result<ChatTurnResponse> {
        if turn.message.trim().is_empty() {
            return Err(anyhow!("chat turn message must not be empty"));
        }
        let body = serde_json::to_string(turn).context("failed to encode ChatTurnRequest")?;
        let url = if self.base_url.ends_with("/chat") {
            self.base_url.clone()
        } else {
            format!("{}/chat", self.base_url)
        };
        let mut req = HttpRequest::post_json(url, body).with_timeout(90);
        // Never leak the local daemon token to a non-loopback host.
        if is_loopback_url(&self.base_url)
            && let Some(local_tok) = &self.creds.local_token
        {
            req = req.with_header("X-Aither-Local-Token", local_tok.clone());
        }
        if let Some(bearer) = &self.creds.access_token {
            req = req.with_header("Authorization", format!("Bearer {bearer}"));
        }
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!(
                "awcopilot /chat returned HTTP {}: {}",
                resp.status,
                snippet(&resp.body, 256)
            ));
        }
        serde_json::from_str(&resp.body).context("failed to decode ChatTurnResponse")
    }
}

#[cfg(test)]
mod tests {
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
    fn parses_six_pillars_sse_events_case_insensitively_and_caps_history() {
        let mut state = SixPillarsState::default();
        assert!(state.ingest_sse_line(
            r#"data: {"pillar":"P1","effort_level":6,"model":"aitherzeal-35b","detail":"Refactor auth guard"}"#
        ));
        assert!(state.ingest_sse_line(
            r#"data: {"pillar":"PLAN","detail":"3-step MCTS rollout pruned to direct edit"}"#
        ));
        assert!(!state.ingest_sse_line("data: [DONE]"));
        assert!(!state.ingest_sse_line(": keepalive"));
        // Metadata-only event updates effort_level without emitting a pillar event.
        assert!(!state.ingest_sse_line(r#"data: {"effort_level":8,"model":"aitherzeal-35b"}"#));
        assert_eq!(state.effort_level, Some(8));
        assert_eq!(state.active_model.as_deref(), Some("aitherzeal-35b"));
        assert_eq!(state.events.len(), 2);
        assert_eq!(state.events[0].pillar, PillarKind::P1Intent);
        assert_eq!(state.events[1].pillar, PillarKind::P3MctsPlan);

        for i in 0..(MAX_PILLAR_EVENTS + 20) {
            state.record(PillarEvent {
                pillar: PillarKind::P5Creation,
                effort_level: None,
                detail: format!("step {i}"),
            });
        }
        assert_eq!(state.events.len(), MAX_PILLAR_EVENTS);
    }

    #[test]
    fn sends_persistent_chat_turn_and_scopes_local_token_to_loopback() {
        let client = SessionClient::new(
            "http://127.0.0.1:10001",
            CaptureTransport {
                last: Mutex::new(None),
                response: HttpResponse {
                    status: 200,
                    body: r#"{"session_id":"sess_1","reply":"Verified awgit leases.","model":"aitherzeal-35b","effort_level":4}"#.into(),
                },
            },
            AuthCredentials {
                local_token: Some("tok_local".into()),
                ..AuthCredentials::default()
            },
        );
        let resp = client
            .send_turn(&ChatTurnRequest {
                session_id: "sess_1".into(),
                message: "Check open leases".into(),
                workspace_root: Some("/repo".into()),
                active_file: Some("src/lib.rs".into()),
            })
            .unwrap();
        assert_eq!(resp.reply, "Verified awgit leases.");
        assert_eq!(resp.effort_level, Some(4));
        let local_req = client.transport.last.lock().unwrap().clone().unwrap();
        assert!(
            local_req
                .headers
                .iter()
                .any(|(k, v)| k == "X-Aither-Local-Token" && v == "tok_local")
        );

        let remote = SessionClient::new(
            "https://api.aitherium.com/chat",
            CaptureTransport {
                last: Mutex::new(None),
                response: HttpResponse {
                    status: 200,
                    body: r#"{"session_id":"sess_2","response":"Remote reply"}"#.into(),
                },
            },
            AuthCredentials {
                access_token: Some("bearer_1".into()),
                local_token: Some("tok_local".into()),
                ..AuthCredentials::default()
            },
        );
        let r_resp = remote
            .send_turn(&ChatTurnRequest {
                session_id: "sess_2".into(),
                message: "hi".into(),
                workspace_root: None,
                active_file: None,
            })
            .unwrap();
        assert_eq!(r_resp.reply, "Remote reply");
        let remote_req = remote.transport.last.lock().unwrap().clone().unwrap();
        assert_eq!(remote_req.url, "https://api.aitherium.com/chat");
        assert!(
            !remote_req
                .headers
                .iter()
                .any(|(k, _)| k == "X-Aither-Local-Token")
        );
    }
}
