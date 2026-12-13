//! Pure-Rust AitherOS integration crate for Aither Code.
//!
//! Strictly obeys RSCode's crate invariants:
//! - `#![forbid(unsafe_code)]` (zero unsafe blocks)
//! - Zero GPUI dependency (runs headless and unit-tests in milliseconds)
//! - Zero hardcoded secrets (reads `~/.aither/auth.json` + local token files)
//! - Sovereign-first defaults (`aitherzeal-35b`, `preset="sovereign"`, `$0` local)

#![forbid(unsafe_code)]

pub mod auth;
pub mod fusion;
pub mod router;
pub mod session;
pub mod transport;

pub use auth::{AuthCredentials, AuthLoader};
pub use fusion::{FusionClient, FusionPolicy, FusionRequest, FusionRunResult, FusionTier};
pub use router::{
    ChatMessage, FimRequest, ModelEntry, ModelFamily, RouterClient, SamplingPreset,
    DEFAULT_FLAGSHIP_MODEL,
};
pub use session::{
    ChatTurnRequest, ChatTurnResponse, PillarEvent, PillarKind, SessionClient, SixPillarsState,
};
pub use transport::{CurlTransport, HttpRequest, HttpResponse, HttpTransport};

/// Unified facade owning Router, Sovereign Fusion, and persistent `:10001/chat` clients.
pub struct AitherClient<T: HttpTransport = CurlTransport> {
    pub router: RouterClient<T>,
    pub fusion: FusionClient<T>,
    pub session: SessionClient<T>,
}

impl AitherClient<CurlTransport> {
    /// Construct a client using environment overrides and local sovereign defaults.
    pub fn from_env() -> Self {
        let creds = AuthLoader::default().load();
        Self {
            router: RouterClient::from_env(CurlTransport::default(), creds.clone()),
            fusion: FusionClient::from_env(CurlTransport::default(), creds.clone()),
            session: SessionClient::from_env(CurlTransport::default(), creds),
        }
    }
}
