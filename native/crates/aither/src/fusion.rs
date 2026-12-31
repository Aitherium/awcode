//! Aither Copilot Fusion client pinned to `preset="sovereign"` (`$0` local only).
//!
//! Guarantees zero cloud/OpenRouter spend by construction, targets `awrouter`'s
//! canonical `/v1/fusion/run` route on `:8150` (never the `:8182` MCP-only
//! gateway), and surfaces tier outcomes (RTX 5090 `aitherzeal-35b` + DGX Spark
//! `qwen4-35b-q4-dgx` + Ignis verifier + standalone `awrouter serve` fallback).

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AuthCredentials;
use crate::control_plane::{
    is_http_url, is_loopback_url, names_mcp_gateway_with_extras, non_empty_env,
    normalize_v1_endpoint,
};
use crate::transport::{HttpRequest, HttpTransport, snippet};

pub const DEFAULT_FUSION_URL: &str = "http://127.0.0.1:8150";

/// Immutable sovereign-first Fusion execution policy (`$0` cloud spend).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FusionPolicy {
    pub preset: String,
    pub allow_cloud_egress: bool,
    pub max_task_usd: f64,
    pub tier2_provider: String,
    pub allow_antigravity_escalation: bool,
    pub require_fairy_approval_for_cloud: bool,
}

impl Default for FusionPolicy {
    fn default() -> Self {
        Self::sovereign()
    }
}

impl FusionPolicy {
    pub fn sovereign() -> Self {
        Self {
            preset: "sovereign".into(),
            allow_cloud_egress: false,
            max_task_usd: 0.0,
            tier2_provider: "none".into(),
            allow_antigravity_escalation: true,
            require_fairy_approval_for_cloud: true,
        }
    }

    /// Reject any non-sovereign, non-finite, negative, or paid cloud configuration before dispatch.
    pub fn validate_sovereign(&self) -> Result<()> {
        let tier2_ok = self.tier2_provider.trim().is_empty()
            || self.tier2_provider.eq_ignore_ascii_case("none");
        let zero_budget = self.max_task_usd.is_finite() && self.max_task_usd == 0.0;
        if self.preset != "sovereign" || self.allow_cloud_egress || !zero_budget || !tier2_ok {
            return Err(anyhow!(
                "Fusion policy refused: only preset='sovereign' with $0.00 cloud egress is permitted"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FusionTier {
    Local5090,
    DgxSparkArchitect,
    IgnisVerifier,
    Escalated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionRequest {
    pub task: String,
    pub workspace_root: String,
    #[serde(default)]
    pub target_files: Vec<String>,
    #[serde(default)]
    pub verify_cmd: Option<String>,
    pub policy: FusionPolicy,
}

impl FusionRequest {
    pub fn sovereign(task: impl Into<String>, workspace_root: impl Into<String>) -> Self {
        Self {
            task: task.into(),
            workspace_root: workspace_root.into(),
            target_files: Vec::new(),
            verify_cmd: None,
            policy: FusionPolicy::sovereign(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FusionRunResult {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub cost_usd: f64,
    #[serde(default)]
    pub tier: Option<FusionTier>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub unified_diff: Option<String>,
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(default)]
    pub standalone: Option<bool>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

impl FusionRunResult {
    /// Human-readable status normalizing both full Fusion and standalone `awrouter serve` replies.
    pub fn effective_status(&self) -> &str {
        if !self.status.trim().is_empty() {
            return self.status.trim();
        }
        match self.ok {
            Some(true) if self.standalone == Some(true) => "routed (standalone)",
            Some(true) => "ok",
            Some(false) => "failed",
            None => "unknown",
        }
    }

    /// Concise timeline line suitable for the GPUI Obsidian sidebar.
    pub fn display_summary(&self) -> String {
        let tag = if !self.run_id.trim().is_empty() {
            self.run_id.trim().to_string()
        } else if self.standalone == Some(true) {
            "standalone".to_string()
        } else {
            "fusion".to_string()
        };
        if !self.summary.trim().is_empty() {
            return format!("[{tag}] {}", self.summary.trim());
        }
        match (&self.backend, &self.model) {
            (Some(b), Some(m)) => format!("[{tag}] routed to {b} ({m})"),
            (None, Some(m)) => format!("[{tag}] model={m}"),
            (Some(b), None) => format!("[{tag}] backend={b}"),
            (None, None) => format!("[{tag}] {}", self.effective_status()),
        }
    }
}

pub struct FusionClient<T: HttpTransport> {
    pub base_url: String,
    transport: T,
    creds: AuthCredentials,
}

impl<T: HttpTransport> FusionClient<T> {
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

    /// Pure testable environment resolver: prefers `AITHER_FUSION_URL` -> `AWROUTER_URL` ->
    /// `AITHER_ROUTER_URL` -> non-MCP `AITHER_GATEWAY_URL` -> `http://127.0.0.1:8150`.
    pub fn from_env_with<F>(transport: T, creds: AuthCredentials, env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let extra_owned: Vec<String> = ["AITHER_MCP_URL", "AITHER_MCP_GATEWAY_URL"]
            .into_iter()
            .filter_map(&env)
            .collect();
        let extras: Vec<&str> = extra_owned.iter().map(String::as_str).collect();
        let base_url = [
            "AITHER_FUSION_URL",
            "AWROUTER_URL",
            "AITHER_ROUTER_URL",
            "AITHER_GATEWAY_URL",
        ]
        .into_iter()
        .filter_map(&env)
        .find(|u| is_http_url(u) && !names_mcp_gateway_with_extras(u, &extras))
        .unwrap_or_else(|| DEFAULT_FUSION_URL.to_string());
        Self::new(base_url, transport, creds)
    }

    /// Query the live Fusion policy (`GET /v1/fusion/policy`).
    pub fn get_policy(&self) -> Result<Value> {
        let origin = self
            .base_url
            .strip_suffix("/v1/fusion/run")
            .unwrap_or(&self.base_url);
        let url = normalize_v1_endpoint(origin, "/fusion/policy");
        let req = self.attach_headers(HttpRequest::get(url));
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!(
                "Fusion policy check failed with HTTP {}: {}",
                resp.status,
                snippet(&resp.body, 256)
            ));
        }
        serde_json::from_str(&resp.body).context("failed to decode /v1/fusion/policy response")
    }

    pub fn run(&self, request: &FusionRequest) -> Result<FusionRunResult> {
        request.policy.validate_sovereign()?;
        if request.task.trim().is_empty() {
            return Err(anyhow!("Fusion task must not be empty"));
        }
        // Emit wire fields expected by both `awdk` / `awrouter` (`workspace_dir`, `preset`,
        // `surface`) and existing callers (`workspace_root`, `policy`).
        let mut wire = serde_json::to_value(request).context("failed to encode FusionRequest")?;
        if let Some(obj) = wire.as_object_mut() {
            obj.insert(
                "workspace_dir".into(),
                Value::String(request.workspace_root.clone()),
            );
            obj.insert(
                "preset".into(),
                Value::String(request.policy.preset.clone()),
            );
            obj.insert("surface".into(), Value::String("awcode".into()));
        }
        let body = serde_json::to_string(&wire).context("failed to serialize FusionRequest")?;
        let url = normalize_v1_endpoint(&self.base_url, "/fusion/run");
        let req = self.attach_headers(HttpRequest::post_json(url, body).with_timeout(120));
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!(
                "Fusion run failed with HTTP {}: {}",
                resp.status,
                snippet(&resp.body, 256)
            ));
        }
        serde_json::from_str(&resp.body).context("failed to decode FusionRunResult")
    }

    fn attach_headers(&self, mut req: HttpRequest) -> HttpRequest {
        req = req
            .with_header("X-Priority", "critical")
            .with_header("X-Caller-Priority", "0");
        if let Some(ws) = &self.creds.workspace_id {
            req = req.with_header("X-Aither-Workspace", ws.clone());
        }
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
    fn refuses_paid_cloud_nan_negative_and_tier2_before_network_call() {
        let client = FusionClient::new(
            DEFAULT_FUSION_URL,
            CaptureTransport {
                last: Mutex::new(None),
                response: HttpResponse {
                    status: 200,
                    body: "{}".into(),
                },
            },
            AuthCredentials::default(),
        );
        let mut paid = FusionRequest::sovereign("refactor auth", "/repo");
        paid.policy.allow_cloud_egress = true;
        paid.policy.max_task_usd = 2.50;
        assert!(client.run(&paid).is_err());

        let mut nan_budget = FusionRequest::sovereign("refactor auth", "/repo");
        nan_budget.policy.max_task_usd = f64::NAN;
        assert!(client.run(&nan_budget).is_err());

        let mut neg_budget = FusionRequest::sovereign("refactor auth", "/repo");
        neg_budget.policy.max_task_usd = -1.0;
        assert!(client.run(&neg_budget).is_err());

        let mut tier2 = FusionRequest::sovereign("refactor auth", "/repo");
        tier2.policy.tier2_provider = "openrouter".into();
        assert!(client.run(&tier2).is_err());

        let empty_task = FusionRequest::sovereign("   ", "/repo");
        assert!(client.run(&empty_task).is_err());
        assert!(client.transport.last.lock().unwrap().is_none());
    }

    #[test]
    fn decodes_sovereign_full_and_standalone_awrouter_fusion_results() {
        let client = FusionClient::new(
            "http://127.0.0.1:8150",
            CaptureTransport {
                last: Mutex::new(None),
                response: HttpResponse {
                    status: 200,
                    body: r#"{"run_id":"fus_01","status":"verified","cost_usd":0.0,"tier":"ignis_verifier","summary":"All 5 unit tests pass"}"#.into(),
                },
            },
            AuthCredentials::default(),
        );
        let req = FusionRequest::sovereign("add unit test", "/repo");
        let res = client.run(&req).unwrap();
        assert_eq!(res.run_id, "fus_01");
        assert_eq!(res.cost_usd, 0.0);
        assert_eq!(res.tier, Some(FusionTier::IgnisVerifier));
        let captured = client.transport.last.lock().unwrap().clone().unwrap();
        assert_eq!(captured.url, "http://127.0.0.1:8150/v1/fusion/run");
        let body: Value = serde_json::from_str(captured.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["workspace_dir"], "/repo");
        assert_eq!(body["preset"], "sovereign");

        let standalone_client = FusionClient::new(
            "http://127.0.0.1:8150/v1",
            CaptureTransport {
                last: Mutex::new(None),
                response: HttpResponse {
                    status: 200,
                    body: r#"{"ok":true,"standalone":true,"preset":"sovereign","backend":"local-5090","model":"aitherzeal-35b"}"#.into(),
                },
            },
            AuthCredentials::default(),
        );
        let s_res = standalone_client.run(&req).unwrap();
        assert_eq!(s_res.effective_status(), "routed (standalone)");
        assert_eq!(
            s_res.display_summary(),
            "[standalone] routed to local-5090 (aitherzeal-35b)"
        );
    }

    #[test]
    fn from_env_never_routes_fusion_to_mcp_only_8182_gateway() {
        let mut map = HashMap::new();
        map.insert("AITHER_GATEWAY_URL", "http://127.0.0.1:8182");
        let client = FusionClient::from_env_with(
            CaptureTransport {
                last: Mutex::new(None),
                response: HttpResponse {
                    status: 200,
                    body: "{}".into(),
                },
            },
            AuthCredentials::default(),
            |k| map.get(k).map(|v| (*v).to_string()),
        );
        assert_eq!(client.base_url, DEFAULT_FUSION_URL);
    }
}
