//! Aither Copilot Fusion client pinned to `preset="sovereign"` (`$0` local only).
//!
//! Guarantees zero cloud/OpenRouter spend by construction and surfaces tier
//! outcomes (RTX 5090 `aitherzeal-35b` + DGX Spark `qwen4-35b-q4-dgx` + Ignis verifier).

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::auth::AuthCredentials;
use crate::transport::{HttpRequest, HttpTransport};

pub const DEFAULT_FUSION_URL: &str = "http://127.0.0.1:8182";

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

    /// Reject any non-sovereign or paid cloud configuration before dispatch.
    pub fn validate_sovereign(&self) -> Result<()> {
        if self.preset != "sovereign" || self.allow_cloud_egress || self.max_task_usd > 0.0 {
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FusionRunResult {
    pub run_id: String,
    pub status: String,
    pub cost_usd: f64,
    #[serde(default)]
    pub tier: Option<FusionTier>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub unified_diff: Option<String>,
}

pub struct FusionClient<T: HttpTransport> {
    pub base_url: String,
    transport: T,
    creds: AuthCredentials,
}

impl<T: HttpTransport> FusionClient<T> {
    pub fn new(base_url: impl Into<String>, transport: T, creds: AuthCredentials) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            transport,
            creds,
        }
    }

    pub fn from_env(transport: T, creds: AuthCredentials) -> Self {
        let base_url = std::env::var("AITHER_FUSION_URL")
            .or_else(|_| std::env::var("AITHER_GATEWAY_URL"))
            .unwrap_or_else(|_| DEFAULT_FUSION_URL.to_string());
        Self::new(base_url, transport, creds)
    }

    pub fn run(&self, request: &FusionRequest) -> Result<FusionRunResult> {
        request.policy.validate_sovereign()?;
        let body = serde_json::to_string(request).context("failed to encode FusionRequest")?;
        let mut req = HttpRequest::post_json(format!("{}/api/v1/fusion/run", self.base_url), body)
            .with_timeout(120);
        if let Some(tok) = &self.creds.access_token {
            req = req.with_header("Authorization", format!("Bearer {tok}"));
        }
        let resp = self.transport.execute(&req)?;
        if !resp.is_success() {
            return Err(anyhow!("Fusion run failed with HTTP {}: {}", resp.status, resp.body));
        }
        serde_json::from_str(&resp.body).context("failed to decode FusionRunResult")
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
    fn refuses_paid_cloud_egress_before_network_call() {
        let client = FusionClient::new(
            "http://127.0.0.1:8182",
            StaticTransport(HttpResponse { status: 200, body: "{}".into() }),
            AuthCredentials::default(),
        );
        let mut req = FusionRequest::sovereign("refactor auth", "/repo");
        req.policy.allow_cloud_egress = true;
        req.policy.max_task_usd = 2.50;
        assert!(client.run(&req).is_err());
    }

    #[test]
    fn decodes_sovereign_zero_dollar_fusion_result() {
        let client = FusionClient::new(
            "http://127.0.0.1:8182",
            StaticTransport(HttpResponse {
                status: 200,
                body: r#"{"run_id":"fus_01","status":"verified","cost_usd":0.0,"tier":"ignis_verifier","summary":"All 5 unit tests pass"}"#.into(),
            }),
            AuthCredentials::default(),
        );
        let req = FusionRequest::sovereign("add unit test", "/repo");
        let res = client.run(&req).unwrap();
        assert_eq!(res.run_id, "fus_01");
        assert_eq!(res.cost_usd, 0.0);
        assert_eq!(res.tier, Some(FusionTier::IgnisVerifier));
    }
}
