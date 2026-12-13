//! Persistent `:10001/chat` (`awsh-agent`) client & Six Pillars telemetry model.
//!
//! Ensures Aither Code shares live memory, tool execution, and Six Pillars
//! cognitive transparency (`P1–P6`) with `awcopilot` and `awnix-fairy-voice`
//! rather than hitting a stateless chat completion endpoint.

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AuthCredentials;
use crate::transport::{HttpRequest, HttpTransport};

pub const DEFAULT_AWSH_AGENT_URL: &str = "http://127.0.0.1:10001";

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
    pub fn record(&mut self, event: PillarEvent) {
        if let Some(level) = event.effort_level {
            self.effort_level = Some(level);
        }
        self.events.push(event);
    }

    /// Parse a single SSE `data: {...}` line emitted by `:10001/chat`.
    pub fn ingest_sse_line(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        let Some(json_str) = trimmed.strip_prefix("data:").map(str::trim) else {
            return false;
        };
        let Ok(val) = serde_json::from_str::<Value>(json_str) else {
            return false;
        };
        if let Some(model) = val.get("model").and_then(Value::as_str) {
            self.active_model = Some(model.to_string());
        }
        let pillar = match val.get("pillar").and_then(Value::as_str).unwrap_or("") {
            "P1" | "p1" | "intent" => Some(PillarKind::P1Intent),
            "P2" | "p2" | "context" => Some(PillarKind::P2Context),
            "P3" | "p3" | "plan" | "mcts" => Some(PillarKind::P3MctsPlan),
            "P4" | "p4" | "orchestration" => Some(PillarKind::P4Orchestration),
            "P5" | "p5" | "creation" => Some(PillarKind::P5Creation),
            "P6" | "p6" | "learning" | "crystallization" => Some(PillarKind::P6Crystallization),
            _ => None,
        };
        let Some(pillar) = pillar else {
            return false;
        };
        let effort_level = val
            .get("effort_level")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok());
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
    pub session_id: String,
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
            base_url: base_url.into().trim_end_matches('/').to_string(),
            transport,
            creds,
        }
    }

    pub fn from_env(transport: T, creds: AuthCredentials) -> Self {
        let base_url = std::env::var("AWCOPILOT_URL")
            .or_else(|_| std::env::var("AWSH_AGENT_URL"))
            .unwrap_or_else(|_| DEFAULT_AWSH_AGENT_URL.to_string());
        Self::new(base_url, transport, creds)
    }

    pub fn send_turn(&self, turn: &ChatTurnRequest) -> Result<ChatTurnResponse> {
        let body = serde_json::to_string(turn).context("failed to encode ChatTurnRequest")?;
        let mut req = HttpRequest::post_json(format!("{}/chat", self.base_url), body)
            .with_timeout(90);
        if let Some(local_tok) = &self.creds.local_token {
            req = req.with_header("X-Aither-Local-Token", local_tok.clone());
        }
        if let Some(bearer) = &self.creds.access_token {
            req = req.with_header("Authorization", format!("Bearer {bearer}"));
        }
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!("awsh-agent /chat returned HTTP {}: {}", resp.status, resp.body));
        }
        serde_json::from_str(&resp.body).context("failed to decode ChatTurnResponse")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::HttpResponse;

    struct StaticTransport(HttpResponse);
    impl HttpTransport for StaticTransport {
        fn execute(&self, _request: &HttpRequest) -> Result<HttpResponse> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn parses_six_pillars_sse_events() {
        let mut state = SixPillarsState::default();
        assert!(state.ingest_sse_line(
            r#"data: {"pillar":"P1","effort_level":6,"model":"aitherzeal-35b","detail":"Refactor auth guard"}"#
        ));
        assert!(state.ingest_sse_line(
            r#"data: {"pillar":"P3","detail":"3-step MCTS rollout pruned to direct edit"}"#
        ));
        assert!(!state.ingest_sse_line(": keepalive"));
        assert_eq!(state.effort_level, Some(6));
        assert_eq!(state.active_model.as_deref(), Some("aitherzeal-35b"));
        assert_eq!(state.events.len(), 2);
        assert_eq!(state.events[0].pillar, PillarKind::P1Intent);
        assert_eq!(state.events[1].pillar, PillarKind::P3MctsPlan);
    }

    #[test]
    fn sends_persistent_chat_turn_to_awsh_agent() {
        let client = SessionClient::new(
            "http://127.0.0.1:10001",
            StaticTransport(HttpResponse {
                status: 200,
                body: r#"{"session_id":"sess_1","reply":"Verified awgit leases.","model":"aitherzeal-35b","effort_level":4}"#.into(),
            }),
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
                active_file: None,
            })
            .unwrap();
        assert_eq!(resp.reply, "Verified awgit leases.");
        assert_eq!(resp.effort_level, Some(4));
    }
}
