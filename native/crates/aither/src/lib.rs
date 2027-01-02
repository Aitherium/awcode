//! Pure-Rust AitherOS integration crate for `awcode`.
//!
//! Strictly obeys RSCode's crate invariants:
//! - `#![forbid(unsafe_code)]` (zero unsafe blocks)
//! - Zero GPUI dependency (runs headless and unit-tests in milliseconds)
//! - Zero hardcoded secrets (reads `$AITHER_HOME` / `~/.aither` + canonical env vars)
//! - Sovereign-first defaults (`aitherzeal-35b`, `preset="sovereign"`, `$0` local)

#![forbid(unsafe_code)]

pub mod auth;
pub mod bricks;
pub mod control_plane;
pub mod fusion;
pub mod ide_bridge;
pub mod router;
pub mod session;
pub mod transport;

pub use auth::{AuthCredentials, AuthLoader, aither_home_dir, sanitize_token};
pub use bricks::{
    CodeGraphHit, DEFAULT_STACK_ENDPOINTS, LeaseEntry, StackEndpointSpec, build_awgraph_query_args,
    build_blob_commit_args, format_lease_badge, normalize_repo_path, parse_awgit_lease_output,
    parse_awgraph_hits,
};
pub use control_plane::{
    DEFAULT_APP_URL, DEFAULT_CONTROL_PLANE, GENESIS_BRIDGE_PREFIX, GENESIS_PROXY_PREFIX,
    MCP_GATEWAY_LOCAL_PORT, control_plane_url, genesis_api_base, genesis_data_base,
    genesis_override, is_http_url, is_loopback_url, names_mcp_gateway, normalize_v1_endpoint,
};
pub use fusion::{FusionClient, FusionPolicy, FusionRequest, FusionRunResult, FusionTier};
pub use ide_bridge::{
    AwcodeOpenUri, AwshShellResolution, DEFAULT_CONTEXT_BUS_URL, GuardFinding, OsTier,
    TierScopePolicy, awcode_open_uri_to_file_target, build_context_bus_payload,
    build_opencopilot_guard_args, parse_awcode_open_query, parse_guard_findings,
    resolve_awsh_shell_with, resolve_os_tier, resolve_os_tier_from,
};
pub use router::{
    ChatMessage, DEFAULT_FLAGSHIP_MODEL, FimRequest, ModelEntry, ModelFamily, RouterClient,
    SamplingPreset,
};
pub use session::{
    ChatTurnRequest, ChatTurnResponse, PillarEvent, PillarKind, SessionClient, SixPillarsState,
};
pub use transport::{CurlTransport, HttpRequest, HttpResponse, HttpTransport, build_curl_config};

/// Unified facade owning Router, Sovereign Fusion, and persistent `:10001/chat` clients.
pub struct AitherClient<T: HttpTransport = CurlTransport> {
    pub router: RouterClient<T>,
    pub fusion: FusionClient<T>,
    pub session: SessionClient<T>,
}

impl AitherClient<CurlTransport> {
    /// Construct a client using environment overrides, internal CA bundles, and sovereign defaults.
    pub fn from_env() -> Self {
        let creds = AuthLoader::default().load();
        let transport = CurlTransport::from_env();
        Self {
            router: RouterClient::from_env(transport.clone(), creds.clone()),
            fusion: FusionClient::from_env(transport.clone(), creds.clone()),
            session: SessionClient::from_env(transport, creds),
        }
    }
}
