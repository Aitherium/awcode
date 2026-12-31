//! Canonical Aitherium control-plane, Genesis, and MCP-gateway URL helpers.
//!
//! Mirrors `awdk/adk/control_plane.py` so `awcode` never routes Genesis, Router,
//! or Fusion HTTP calls into an MCP-only gateway (`mcp.aitherium.com`,
//! `gateway.aitherium.com`, or loopback `:8182`) and scopes local tokens strictly
//! to loopback endpoints.

pub const DEFAULT_CONTROL_PLANE: &str = "https://api.aitherium.com";
pub const DEFAULT_APP_URL: &str = "https://app.aitherium.com";
pub const GENESIS_PROXY_PREFIX: &str = "/api/genesis";
pub const GENESIS_BRIDGE_PREFIX: &str = "/api/bridge/genesis";
pub const MCP_GATEWAY_LOCAL_PORT: u16 = 8182;

const MCP_GATEWAY_HOSTS: &[&str] = &["mcp.aitherium.com", "gateway.aitherium.com"];

/// Return a trimmed environment variable only when it is set and non-empty.
pub fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Parsed `(scheme, host, port)` authority for an `http://` or `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub has_userinfo: bool,
}

/// Parse an `http://` or `https://` URL's scheme, host, and optional port.
///
/// Rejects control characters, whitespace, non-HTTP schemes, empty hosts, and
/// malformed ports or IPv6 literals.
pub fn parse_http_url(url: &str) -> Option<ParsedHttpUrl> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let (has_userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, hp)) => (!user.is_empty() || authority.starts_with('@'), hp),
        None => (false, authority),
    };
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let (ipv6, after_close) = after_open.split_once(']')?;
        if ipv6.is_empty() {
            return None;
        }
        let port = if after_close.is_empty() {
            None
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            let parsed: u16 = port_str.parse().ok()?;
            if parsed == 0 {
                return None;
            }
            Some(parsed)
        } else {
            return None;
        };
        (ipv6.to_ascii_lowercase(), port)
    } else if let Some((h, port_str)) = hostport.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let parsed: u16 = port_str.parse().ok()?;
        if parsed == 0 {
            return None;
        }
        (h.to_ascii_lowercase(), Some(parsed))
    } else {
        (hostport.to_ascii_lowercase(), None)
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedHttpUrl {
        scheme,
        host,
        port,
        has_userinfo,
    })
}

/// True when `url` is a syntactically valid `http://` or `https://` URL.
pub fn is_http_url(url: &str) -> bool {
    parse_http_url(url).is_some()
}

/// True when `url` points strictly at a local loopback host (`127.0.0.1`,
/// `localhost`, or `[::1]`) without userinfo spoofing.
pub fn is_loopback_url(url: &str) -> bool {
    let Some(parsed) = parse_http_url(url) else {
        return false;
    };
    if parsed.has_userinfo {
        return false;
    }
    matches!(parsed.host.as_str(), "127.0.0.1" | "localhost" | "::1")
}

/// True when `url` names an MCP-only gateway rather than a Genesis/Fusion/Router HTTP API.
///
/// Mirrors `awdk/adk/control_plane.py::names_mcp_gateway`: rejects
/// `mcp.aitherium.com`, `gateway.aitherium.com`, loopback `:8182`, and any
/// host/port configured via `AITHER_MCP_URL` or `AITHER_MCP_GATEWAY_URL`.
pub fn names_mcp_gateway(url: &str) -> bool {
    let mcp_url = non_empty_env("AITHER_MCP_URL");
    let mcp_gw_url = non_empty_env("AITHER_MCP_GATEWAY_URL");
    let mut extras = Vec::new();
    if let Some(ref u) = mcp_url {
        extras.push(u.as_str());
    }
    if let Some(ref u) = mcp_gw_url {
        extras.push(u.as_str());
    }
    names_mcp_gateway_with_extras(url, &extras)
}

/// Pure testable variant of [`names_mcp_gateway`] with explicit extra MCP URLs.
pub fn names_mcp_gateway_with_extras(url: &str, extra_mcp_urls: &[&str]) -> bool {
    let Some(parsed) = parse_http_url(url) else {
        return false;
    };
    let is_local = matches!(parsed.host.as_str(), "127.0.0.1" | "localhost" | "::1");
    for extra in extra_mcp_urls {
        if let Some(other) = parse_http_url(extra) {
            if let Some(other_port) = other.port {
                if parsed.host == other.host && parsed.port == Some(other_port) {
                    return true;
                }
            } else if !is_local && parsed.host == other.host {
                return true;
            }
        }
    }
    if is_local {
        return parsed.port == Some(MCP_GATEWAY_LOCAL_PORT);
    }
    MCP_GATEWAY_HOSTS.contains(&parsed.host.as_str())
}

/// Build an endpoint URL under `/v1/...` without duplicating `/v1` or the full suffix.
pub fn normalize_v1_endpoint(base_url: &str, suffix_after_v1: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    let clean_suffix = if suffix_after_v1.starts_with('/') {
        suffix_after_v1.to_string()
    } else {
        format!("/{suffix_after_v1}")
    };
    let full_v1_suffix = format!("/v1{clean_suffix}");
    if trimmed.ends_with(&full_v1_suffix) {
        return trimmed.to_string();
    }
    if trimmed.ends_with("/v1") {
        return format!("{trimmed}{clean_suffix}");
    }
    format!("{trimmed}{full_v1_suffix}")
}

/// Resolve the control-plane base URL (`AITHER_PORTAL_URL` -> `AITHER_ELYSIUM_URL` -> `https://api.aitherium.com`).
pub fn control_plane_url() -> String {
    control_plane_url_with(non_empty_env)
}

/// Pure testable variant of [`control_plane_url`].
pub fn control_plane_url_with<F>(env: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    env("AITHER_PORTAL_URL")
        .or_else(|| env("AITHER_ELYSIUM_URL"))
        .unwrap_or_else(|| DEFAULT_CONTROL_PLANE.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// Resolve a direct Genesis override (`AITHER_GENESIS_URL` -> `AITHER_API_URL` -> `AITHER_GATEWAY_URL`),
/// rejecting MCP-only gateway URLs.
pub fn genesis_override() -> Option<String> {
    genesis_override_with(non_empty_env)
}

/// Pure testable variant of [`genesis_override`].
pub fn genesis_override_with<F>(env: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let extra_owned: Vec<String> = ["AITHER_MCP_URL", "AITHER_MCP_GATEWAY_URL"]
        .into_iter()
        .filter_map(&env)
        .collect();
    let extras: Vec<&str> = extra_owned.iter().map(String::as_str).collect();
    for key in ["AITHER_GENESIS_URL", "AITHER_API_URL", "AITHER_GATEWAY_URL"] {
        if let Some(val) = env(key)
            && is_http_url(&val)
            && !names_mcp_gateway_with_extras(&val, &extras)
        {
            return Some(val.trim_end_matches('/').to_string());
        }
    }
    None
}

/// Canonical Genesis API base URL (direct override, else `<control_plane>/api/genesis`).
pub fn genesis_api_base() -> String {
    genesis_api_base_with(non_empty_env)
}

/// Pure testable variant of [`genesis_api_base`].
pub fn genesis_api_base_with<F>(env: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    genesis_override_with(&env)
        .unwrap_or_else(|| format!("{}{GENESIS_PROXY_PREFIX}", control_plane_url_with(env)))
}

/// Canonical Genesis data-plane base URL (direct override, else `<control_plane>/api/bridge/genesis`).
pub fn genesis_data_base() -> String {
    genesis_data_base_with(non_empty_env)
}

/// Pure testable variant of [`genesis_data_base`].
pub fn genesis_data_base_with<F>(env: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    genesis_override_with(&env)
        .unwrap_or_else(|| format!("{}{GENESIS_BRIDGE_PREFIX}", control_plane_url_with(env)))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn env_from<'a>(pairs: &[(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).trim().to_string()))
            .filter(|(_, v)| !v.is_empty())
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn detects_loopback_and_rejects_spoofing() {
        assert!(is_loopback_url("http://127.0.0.1:8150/v1/models"));
        assert!(is_loopback_url("https://LOCALHOST:10001/chat"));
        assert!(is_loopback_url("http://[::1]:8150"));
        assert!(!is_loopback_url("http://127.0.0.1@evil.example/chat"));
        assert!(!is_loopback_url("http://localhost.evil.example:10001/chat"));
        assert!(!is_loopback_url("https://api.aitherium.com/v1"));
        assert!(!is_loopback_url("file:///etc/passwd"));
        assert!(!is_loopback_url("javascript:alert(1)"));
    }

    #[test]
    fn names_mcp_gateway_matches_awdk_contract() {
        assert!(names_mcp_gateway_with_extras(
            "https://mcp.aitherium.com/mcp",
            &[]
        ));
        assert!(names_mcp_gateway_with_extras(
            "https://gateway.aitherium.com",
            &[]
        ));
        assert!(names_mcp_gateway_with_extras("http://127.0.0.1:8182", &[]));
        assert!(names_mcp_gateway_with_extras("http://[::1]:8182/mcp", &[]));
        assert!(names_mcp_gateway_with_extras(
            "http://127.0.0.1:9191/mcp",
            &["http://127.0.0.1:9191"]
        ));
        assert!(!names_mcp_gateway_with_extras("http://127.0.0.1:8150", &[]));
        assert!(!names_mcp_gateway_with_extras(
            "https://api.aitherium.com",
            &[]
        ));
    }

    #[test]
    fn genesis_resolution_skips_mcp_gateway_and_falls_back_to_portal_proxy() {
        let env = env_from(&[("AITHER_API_URL", "https://mcp.aitherium.com")]);
        assert_eq!(
            genesis_api_base_with(&env),
            "https://api.aitherium.com/api/genesis"
        );
        assert_eq!(
            genesis_data_base_with(&env),
            "https://api.aitherium.com/api/bridge/genesis"
        );

        let local_mcp = env_from(&[("AITHER_GATEWAY_URL", "http://127.0.0.1:8182")]);
        assert_eq!(
            genesis_api_base_with(&local_mcp),
            "https://api.aitherium.com/api/genesis"
        );

        let direct = env_from(&[("AITHER_GENESIS_URL", "https://genesis.example.org/")]);
        assert_eq!(
            genesis_api_base_with(&direct),
            "https://genesis.example.org"
        );
        assert_eq!(
            genesis_data_base_with(&direct),
            "https://genesis.example.org"
        );
    }

    #[test]
    fn normalizes_v1_endpoints_without_duplication() {
        assert_eq!(
            normalize_v1_endpoint("http://127.0.0.1:8150", "/models"),
            "http://127.0.0.1:8150/v1/models"
        );
        assert_eq!(
            normalize_v1_endpoint("http://127.0.0.1:8150/v1/", "/models"),
            "http://127.0.0.1:8150/v1/models"
        );
        assert_eq!(
            normalize_v1_endpoint("http://127.0.0.1:8150/v1/fusion/run", "/fusion/run"),
            "http://127.0.0.1:8150/v1/fusion/run"
        );
    }
}
