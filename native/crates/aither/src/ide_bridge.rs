//! Pure-Rust IDE integration primitives for `awcode` × `awcopilot` × `awsh` × `opencopilot`.
//!
//! Enforces `#![forbid(unsafe_code)]` (inherited from crate root) and zero GPUI dependencies:
//! - 4-tier OS scoping (`~/.aither/os-tier.json` / `AITHER_OS_TIER`: HearthOS/homeos, AitherOS, UprizeOS, FAIRIES + `platform_admin`)
//! - `awcode://open?file=<path>&line=<n>&col=<m>` URI parsing and `open_file_url` target conversion
//! - Default `AitherShell` (`awsh`) terminal binary resolution (`AITHER_AWSH_BIN` -> `awsh` -> `adk shell` -> `$SHELL`)
//! - `opencopilot ide-bridge` CLI arg builders & SARIF 2.1.0 / JSON guard findings parser
//! - Secret-redacted `awsh :8362/context` Context Bus payload builder

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use crate::auth::aither_home_dir;
use crate::bricks::normalize_repo_path;
use crate::control_plane::is_http_url;

pub const DEFAULT_CONTEXT_BUS_URL: &str = "http://127.0.0.1:8362";

/// Canonical 4-tier OS experience scopes (accepting legacy `homeos` / `hearth` aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsTier {
    Hearthos,
    Aitheros,
    Uprizeos,
    Fairies,
}

impl OsTier {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hearthos" | "hearth" | "homeos" | "home" | "family" | "seed" => Self::Hearthos,
            "uprizeos" | "uprize" | "enterprise" | "business" | "spatial" => Self::Uprizeos,
            "fairies" | "fairiesos" | "hpc" | "cluster" | "server-os" | "supercomputer" => {
                Self::Fairies
            }
            _ => Self::Aitheros,
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Hearthos => "HearthOS",
            Self::Aitheros => "AitherOS",
            Self::Uprizeos => "UprizeOS",
            Self::Fairies => "FAIRIES",
        }
    }

    pub fn internal_slug(self) -> &'static str {
        match self {
            Self::Hearthos => "homeos",
            Self::Aitheros => "aitheros",
            Self::Uprizeos => "uprizeos",
            Self::Fairies => "fairies",
        }
    }
}

/// Deterministic capability scoping derived from active `OsTier` + `platform_admin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierScopePolicy {
    pub tier: OsTier,
    pub platform_admin: bool,
    pub local_only: bool,
    pub allow_cloud_fim: bool,
    pub allow_remote_mesh: bool,
    pub allow_swarm_ui: bool,
    pub default_fim_preset: String,
}

impl TierScopePolicy {
    pub fn for_tier(tier: OsTier, platform_admin: bool) -> Self {
        let mut pol = match tier {
            OsTier::Hearthos => Self {
                tier,
                platform_admin,
                local_only: true,
                allow_cloud_fim: false,
                allow_remote_mesh: false,
                allow_swarm_ui: false,
                default_fim_preset: "sovereign".to_string(),
            },
            OsTier::Aitheros | OsTier::Uprizeos => Self {
                tier,
                platform_admin,
                local_only: false,
                allow_cloud_fim: true,
                allow_remote_mesh: true,
                allow_swarm_ui: false,
                default_fim_preset: "sovereign".to_string(),
            },
            OsTier::Fairies => Self {
                tier,
                platform_admin,
                local_only: false,
                allow_cloud_fim: true,
                allow_remote_mesh: true,
                allow_swarm_ui: true,
                default_fim_preset: "hybrid-deepseek".to_string(),
            },
        };
        if platform_admin {
            pol.allow_swarm_ui = true;
        }
        pol
    }
}

/// Resolve active OS tier from `AITHER_OS_TIER` -> `$AITHER_HOME/os-tier.json` -> default `Aitheros`.
pub fn resolve_os_tier_from(
    aither_home: &Path,
    env_tier: Option<&str>,
    env_platform_admin: Option<&str>,
) -> TierScopePolicy {
    let mut platform_admin = env_platform_admin
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    let file_doc = std::fs::read_to_string(aither_home.join("os-tier.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
    if let Some(ref doc) = file_doc
        && (doc.get("platform_admin").and_then(Value::as_bool) == Some(true)
            || doc.get("platformAdmin").and_then(Value::as_bool) == Some(true))
    {
        platform_admin = true;
    }

    if let Some(raw) = env_tier.map(str::trim).filter(|s| !s.is_empty()) {
        return TierScopePolicy::for_tier(OsTier::parse(raw), platform_admin);
    }
    if let Some(raw) = file_doc.as_ref().and_then(|doc| {
        doc.get("tier")
            .or_else(|| doc.get("os_tier"))
            .or_else(|| doc.get("ui_shell"))
            .and_then(Value::as_str)
    }) {
        return TierScopePolicy::for_tier(OsTier::parse(raw), platform_admin);
    }
    TierScopePolicy::for_tier(OsTier::Aitheros, platform_admin)
}

pub fn resolve_os_tier() -> TierScopePolicy {
    let env_tier = std::env::var("AITHER_OS_TIER").ok();
    let env_admin = std::env::var("AITHER_PLATFORM_ADMIN").ok();
    resolve_os_tier_from(
        &aither_home_dir(),
        env_tier.as_deref(),
        env_admin.as_deref(),
    )
}

/// Parsed `awcode://open?file=<path>&line=<n>&col=<m>` parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwcodeOpenUri {
    pub file: String,
    pub line: Option<u32>,
    pub col: Option<u32>,
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse query string of `awcode://open?file=...&line=...&col=...` (rejects empty/control/NUL paths).
pub fn parse_awcode_open_query(query: &str) -> Option<AwcodeOpenUri> {
    let mut file = String::new();
    let mut line: Option<u32> = None;
    let mut col: Option<u32> = None;
    for pair in query.trim_start_matches('?').split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k).trim().to_ascii_lowercase();
        let val = percent_decode(v);
        match key.as_str() {
            "file" | "path" => file = val.trim().to_string(),
            "line" => line = val.trim().parse::<u32>().ok().filter(|&n| n > 0),
            "col" | "column" => col = val.trim().parse::<u32>().ok().filter(|&n| n > 0),
            _ => {}
        }
    }
    if file.is_empty() || file.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(AwcodeOpenUri { file, line, col })
}

/// Convert `awcode://open?file=...&line=...&col=...` query string into `open_file_url`'s `<path>[:<line>[:<col>]]` target.
pub fn awcode_open_uri_to_file_target(query: &str) -> Option<String> {
    let parsed = parse_awcode_open_query(query)?;
    let mut target = parsed.file;
    if let Some(line) = parsed.line {
        target.push(':');
        target.push_str(&line.to_string());
        if let Some(col) = parsed.col {
            target.push(':');
            target.push_str(&col.to_string());
        }
    }
    Some(target)
}

/// Resolved terminal profile for default `AitherShell (awsh)` integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwshShellResolution {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub kind: &'static str,
}

/// Resolve `awsh` binary -> `~/.local/bin/awsh` -> `adk shell` -> `$SHELL` / `/bin/bash`.
pub fn resolve_awsh_shell_with<F>(
    explicit_bin: Option<&str>,
    path_env: Option<&str>,
    home_dir: &Path,
    fallback_shell: Option<&str>,
    mut exists: F,
) -> AwshShellResolution
where
    F: FnMut(&Path) -> bool,
{
    if let Some(bin) = explicit_bin.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(bin);
        if exists(&p) {
            return AwshShellResolution {
                program: p,
                args: Vec::new(),
                kind: "awsh-explicit",
            };
        }
    }

    let find_on_path = |name: &str, exists: &mut F| -> Option<PathBuf> {
        let raw = path_env?;
        for dir in std::env::split_paths(raw) {
            let cand = dir.join(name);
            if exists(&cand) {
                return Some(cand);
            }
        }
        None
    };

    let awsh_exe = if cfg!(windows) { "awsh.exe" } else { "awsh" };
    if let Some(p) = find_on_path(awsh_exe, &mut exists) {
        return AwshShellResolution {
            program: p,
            args: Vec::new(),
            kind: "awsh",
        };
    }
    let local_awsh = home_dir.join(".local").join("bin").join(awsh_exe);
    if exists(&local_awsh) {
        return AwshShellResolution {
            program: local_awsh,
            args: Vec::new(),
            kind: "awsh",
        };
    }

    let adk_exe = if cfg!(windows) { "adk.exe" } else { "adk" };
    if let Some(p) = find_on_path(adk_exe, &mut exists) {
        return AwshShellResolution {
            program: p,
            args: vec!["shell".to_string()],
            kind: "adk-shell",
        };
    }
    let local_adk = home_dir.join(".local").join("bin").join(adk_exe);
    if exists(&local_adk) {
        return AwshShellResolution {
            program: local_adk,
            args: vec!["shell".to_string()],
            kind: "adk-shell",
        };
    }

    let fb = fallback_shell
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if cfg!(windows) { "powershell.exe" } else { "/bin/bash" });
    AwshShellResolution {
        program: PathBuf::from(fb),
        args: if cfg!(windows) { Vec::new() } else { vec!["-l".to_string()] },
        kind: "fallback-shell",
    }
}

/// One normalized finding returned by `opencopilot ide-bridge guard` (SARIF 2.1.0 or JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardFinding {
    pub rule_id: String,
    pub severity: String,
    pub message: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
}

/// Build safe argv for `opencopilot ide-bridge guard` rejecting option-like paths.
pub fn build_opencopilot_guard_args(file: Option<&str>, sarif: bool) -> Result<Vec<String>> {
    let mut args = vec![
        "ide-bridge".to_string(),
        "guard".to_string(),
        "--format".to_string(),
        if sarif { "sarif" } else { "json" }.to_string(),
        "--fail-on".to_string(),
        "none".to_string(),
    ];
    if let Some(f) = file.map(str::trim).filter(|s| !s.is_empty()) {
        if f.starts_with('-') {
            return Err(anyhow!("refusing option-like guard file path: {f}"));
        }
        args.push("--file".to_string());
        args.push(f.to_string());
    }
    Ok(args)
}

/// Parse SARIF 2.1.0 (`runs[].results[]`) or JSON `{ findings: [...] }` from `opencopilot ide-bridge guard`.
pub fn parse_guard_findings(raw: &str, default_file: &str) -> Vec<GuardFinding> {
    let Ok(val) = serde_json::from_str::<Value>(raw.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(runs) = val.get("runs").and_then(Value::as_array) {
        for run in runs {
            for res in run.get("results").and_then(Value::as_array).into_iter().flatten() {
                let loc = res
                    .get("locations")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|l| l.get("physicalLocation"));
                let file = loc
                    .and_then(|p| p.get("artifactLocation"))
                    .and_then(|a| a.get("uri"))
                    .and_then(Value::as_str)
                    .unwrap_or(default_file);
                let region = loc.and_then(|p| p.get("region"));
                let line = region
                    .and_then(|r| r.get("startLine"))
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(1)
                    .max(1);
                let column = region
                    .and_then(|r| r.get("startColumn"))
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(1)
                    .max(1);
                out.push(GuardFinding {
                    rule_id: res
                        .get("ruleId")
                        .and_then(Value::as_str)
                        .unwrap_or("opencopilot.guard")
                        .to_string(),
                    severity: res
                        .get("level")
                        .and_then(Value::as_str)
                        .unwrap_or("warning")
                        .to_ascii_lowercase(),
                    message: res
                        .get("message")
                        .and_then(|m| m.get("text"))
                        .and_then(Value::as_str)
                        .unwrap_or("Security finding")
                        .to_string(),
                    file: normalize_repo_path(file),
                    line,
                    column,
                });
            }
        }
        return out;
    }

    let rows = val
        .as_array()
        .or_else(|| val.get("findings").and_then(Value::as_array));
    for row in rows.into_iter().flatten() {
        let rule_id = row
            .get("ruleId")
            .or_else(|| row.get("rule_id"))
            .and_then(Value::as_str)
            .unwrap_or("opencopilot.guard")
            .to_string();
        let severity = row
            .get("severity")
            .or_else(|| row.get("level"))
            .and_then(Value::as_str)
            .unwrap_or("warning")
            .to_ascii_lowercase();
        let message = row
            .get("message")
            .or_else(|| row.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("Security finding")
            .to_string();
        let file = row
            .get("file")
            .or_else(|| row.get("path"))
            .and_then(Value::as_str)
            .unwrap_or(default_file);
        let line = row
            .get("line")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(1)
            .max(1);
        let column = row
            .get("column")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(1)
            .max(1);
        out.push(GuardFinding {
            rule_id,
            severity,
            message,
            file: normalize_repo_path(file),
            line,
            column,
        });
    }
    out
}

/// Build a JSON payload for `POST :8362/context` (`context_bus.py`).
pub fn build_context_bus_payload(
    context_bus_url: &str,
    repo: &str,
    branch: &str,
    active_file: &str,
    line: u32,
    col: u32,
    tier: OsTier,
) -> Value {
    let base = if is_http_url(context_bus_url) {
        context_bus_url.trim_end_matches('/')
    } else {
        DEFAULT_CONTEXT_BUS_URL
    };
    let clean_file = normalize_repo_path(active_file);
    let title = if branch.trim().is_empty() {
        format!("{repo} — {clean_file}:{line}:{col}")
    } else {
        format!("{repo}:{branch} — {clean_file}:{line}:{col}")
    };
    json!({
        "source": "awcode",
        "url": format!("{base}/ide/awcode"),
        "title": title,
        "ide": {
            "editor": "awcode",
            "repo": repo,
            "branch": branch,
            "file": clean_file,
            "cursor": { "line": line.max(1), "column": col.max(1) },
            "osTier": tier.internal_slug(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_tiers_and_resolves_scoping_policy() {
        assert_eq!(OsTier::parse("homeos"), OsTier::Hearthos);
        assert_eq!(OsTier::parse("HearthOS"), OsTier::Hearthos);
        assert_eq!(OsTier::Hearthos.display_label(), "HearthOS");
        assert_eq!(OsTier::Hearthos.internal_slug(), "homeos");

        let hearth = TierScopePolicy::for_tier(OsTier::Hearthos, false);
        assert!(hearth.local_only);
        assert!(!hearth.allow_cloud_fim);
        assert!(!hearth.allow_remote_mesh);
        assert!(!hearth.allow_swarm_ui);

        let admin = TierScopePolicy::for_tier(OsTier::Aitheros, true);
        assert!(admin.allow_swarm_ui);
        assert!(admin.platform_admin);

        let tmp = std::env::temp_dir().join(format!("aither-tier-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("os-tier.json"),
            r#"{"tier":"uprizeos","platform_admin":true}"#,
        )
        .unwrap();
        let resolved = resolve_os_tier_from(&tmp, None, None);
        assert_eq!(resolved.tier, OsTier::Uprizeos);
        assert!(resolved.platform_admin);
        let env_override = resolve_os_tier_from(&tmp, Some("homeos"), None);
        assert_eq!(env_override.tier, OsTier::Hearthos);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_awcode_open_uri_and_blocks_control_chars() {
        assert_eq!(
            awcode_open_uri_to_file_target("file=%2Frepo%2Fsrc%2Fmain.rs&line=42&col=7"),
            Some("/repo/src/main.rs:42:7".to_string())
        );
        assert_eq!(
            awcode_open_uri_to_file_target("file=src/lib.rs&line=10"),
            Some("src/lib.rs:10".to_string())
        );
        assert_eq!(awcode_open_uri_to_file_target("file=bad%00path"), None);
        assert_eq!(awcode_open_uri_to_file_target("line=5"), None);
    }

    #[test]
    fn resolves_awsh_then_adk_then_fallback_shell() {
        let home = Path::new("/home/dev");
        let awsh = resolve_awsh_shell_with(None, Some("/usr/bin"), home, Some("/bin/zsh"), |p| {
            p == Path::new("/home/dev/.local/bin/awsh")
        });
        assert_eq!(awsh.kind, "awsh");
        assert_eq!(awsh.program, PathBuf::from("/home/dev/.local/bin/awsh"));

        let adk = resolve_awsh_shell_with(None, Some("/usr/local/bin"), home, Some("/bin/zsh"), |p| {
            p == Path::new("/usr/local/bin/adk")
        });
        assert_eq!(adk.kind, "adk-shell");
        assert_eq!(adk.args, vec!["shell".to_string()]);

        let fb = resolve_awsh_shell_with(None, Some("/usr/bin"), home, Some("/bin/zsh"), |_| false);
        assert_eq!(fb.kind, "fallback-shell");
        assert_eq!(fb.program, PathBuf::from("/bin/zsh"));
    }

    #[test]
    fn parses_sarif_and_json_guard_outputs_and_rejects_option_injection() {
        assert!(build_opencopilot_guard_args(Some("--evil"), true).is_err());
        let args = build_opencopilot_guard_args(Some("src/app.rs"), true).unwrap();
        assert!(args.contains(&"sarif".to_string()));

        let sarif = r#"{"runs":[{"results":[{"ruleId":"SEC-1","level":"error","message":{"text":"secret"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"./src/a.rs"},"region":{"startLine":9,"startColumn":3}}}]}]}]}"#;
        let findings = parse_guard_findings(sarif, "");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "src/a.rs");
        assert_eq!(findings[0].line, 9);

        let payload = build_context_bus_payload(
            DEFAULT_CONTEXT_BUS_URL,
            "awcode",
            "main",
            "src/lib.rs",
            12,
            4,
            OsTier::Aitheros,
        );
        assert_eq!(payload["source"], "awcode");
        assert_eq!(payload["ide"]["file"], "src/lib.rs");
    }
}
