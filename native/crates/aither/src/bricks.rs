//! Offline Aitherium stack bridges (`awgit`, `awgraph`, MCP/ACP descriptors).
//!
//! Keeps parsing and command-argument construction pure and dependency-free so
//! `awcode` can inspect `awgit` leases, assemble safe `awgit blob-commit`
//! commands, query `awgraph` symbol indexes, and discover local MCP/ACP brick
//! entry points without requiring a running HTTP server.

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One active file/node lease reported by `awgit lease list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseEntry {
    pub path: String,
    pub holder: String,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

/// Normalize repository-relative paths so Windows and Unix separators compare equal.
pub fn normalize_repo_path(path: &str) -> String {
    let mut normalized = path.trim().replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_string();
    }
    normalized
}

/// Parse `awgit lease list --json`, `awgit lease list` text lines, or legacy `path (holder)` lines.
pub fn parse_awgit_lease_output(raw: &str) -> Vec<LeaseEntry> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[')
        && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed)
    {
        let mut out = Vec::new();
        for item in items {
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if status
                .as_deref()
                .is_some_and(|s| !s.eq_ignore_ascii_case("active"))
            {
                continue;
            }
            let target = item
                .get("target")
                .or_else(|| item.get("path"))
                .and_then(Value::as_str)
                .map(normalize_repo_path)
                .unwrap_or_default();
            if target.is_empty() {
                continue;
            }
            let holder = item
                .get("actor")
                .or_else(|| item.get("holder"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            out.push(LeaseEntry {
                path: target,
                holder,
                lease_id: item
                    .get("lease_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                kind: item
                    .get("kind")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                status,
            });
        }
        return out;
    }

    let mut leases = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("No active")
            || line.starts_with("vcs:")
        {
            continue;
        }
        // Real `awgit lease list` text format:
        // `<lease_id> <status> <actor> <kind> <target> until <expires_ts>`
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 7
            && parts[parts.len() - 2] == "until"
            && matches!(parts[1], "active" | "expired" | "revoked" | "released")
        {
            if parts[1] != "active" {
                continue;
            }
            let target = normalize_repo_path(&parts[4..parts.len() - 2].join(" "));
            if !target.is_empty() {
                leases.push(LeaseEntry {
                    path: target,
                    holder: parts[2].to_string(),
                    lease_id: Some(parts[0].to_string()),
                    kind: Some(parts[3].to_string()),
                    status: Some(parts[1].to_string()),
                });
                continue;
            }
        }
        // Legacy format: `<path> (<holder>)`
        if let Some((left, rest)) = line.split_once('(')
            && let Some((holder, _)) = rest.split_once(')')
        {
            let path = normalize_repo_path(left);
            let holder = holder.trim();
            if !path.is_empty() && !holder.is_empty() {
                leases.push(LeaseEntry {
                    path,
                    holder: holder.to_string(),
                    lease_id: None,
                    kind: None,
                    status: Some("active".to_string()),
                });
            }
        }
    }
    leases
}

/// Format a status badge for `relative_path` given active leases.
pub fn format_lease_badge(leases: &[LeaseEntry], relative_path: &str) -> String {
    let needle = normalize_repo_path(relative_path);
    match leases
        .iter()
        .find(|lease| normalize_repo_path(&lease.path) == needle)
    {
        Some(hit) => format!("awgit: leased ({})", hit.holder),
        None => "awgit: free".to_string(),
    }
}

/// Build safe `awgit blob-commit` arguments with explicit pathspecs and `--` flag separation.
pub fn build_blob_commit_args(
    base: &str,
    branch: Option<&str>,
    message: &str,
    paths: &[&str],
    push: bool,
) -> Result<Vec<String>> {
    let clean_msg = message.trim();
    if clean_msg.is_empty() {
        return Err(anyhow!("commit message is required"));
    }
    let clean_base = base.trim();
    if clean_base.is_empty() || clean_base.starts_with('-') {
        return Err(anyhow!(
            "base ref must be a non-empty ref not starting with '-'"
        ));
    }
    let mut clean_paths = Vec::new();
    for raw in paths {
        let p = normalize_repo_path(raw);
        if p.is_empty() {
            continue;
        }
        if p.starts_with('-') {
            return Err(anyhow!("refusing option-like pathspec: {p}"));
        }
        clean_paths.push(p);
    }
    if clean_paths.is_empty() {
        return Err(anyhow!(
            "at least one explicit path is required (never pathspec-less commit)"
        ));
    }
    let mut args = vec![
        "blob-commit".to_string(),
        "--base".to_string(),
        clean_base.to_string(),
    ];
    if let Some(br) = branch.map(str::trim).filter(|s| !s.is_empty()) {
        if br.starts_with('-') {
            return Err(anyhow!("branch name must not start with '-'"));
        }
        args.push("--branch".to_string());
        args.push(br.to_string());
        args.push("--advance".to_string());
        args.push("--advance-retries".to_string());
        args.push("3".to_string());
    }
    if push {
        args.push("--push".to_string());
    }
    args.push("-m".to_string());
    args.push(clean_msg.to_string());
    args.push("--".to_string());
    args.extend(clean_paths);
    Ok(args)
}

/// One symbol hit returned by `awgraph query --json` or `awgraph callers --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGraphHit {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub line: Option<u32>,
}

/// Build CLI arguments for offline `awgraph query --json`.
pub fn build_awgraph_query_args(
    query: &str,
    workspace_root: &str,
    limit: usize,
    hints: Option<&str>,
) -> Result<Vec<String>> {
    let clean_query = query.trim();
    if clean_query.is_empty() {
        return Err(anyhow!("awgraph query must not be empty"));
    }
    if limit == 0 {
        return Err(anyhow!("awgraph query limit must be at least 1"));
    }
    let mut args = vec![
        "query".to_string(),
        "-k".to_string(),
        limit.to_string(),
        "--path".to_string(),
        workspace_root.to_string(),
        "--json".to_string(),
    ];
    if let Some(h) = hints.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--hints".to_string());
        args.push(h.to_string());
    }
    args.push("--".to_string());
    args.push(clean_query.to_string());
    Ok(args)
}

/// Parse JSON output from `awgraph query --json`, `awgraph callers --json`, or HTTP retrieval envelopes.
pub fn parse_awgraph_hits(raw: &str) -> Result<Vec<CodeGraphHit>> {
    let val: Value = serde_json::from_str(raw.trim())
        .map_err(|err| anyhow!("failed to decode awgraph JSON output: {err}"))?;
    let rows = match val {
        Value::Array(arr) => arr,
        Value::Object(mut obj) => match obj.remove("results").or_else(|| obj.remove("hits")) {
            Some(Value::Array(arr)) => arr,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    let mut hits = Vec::new();
    for row in rows {
        let name = row
            .get("name")
            .or_else(|| row.get("symbol"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let kind = row
            .get("type")
            .or_else(|| row.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("symbol")
            .to_string();
        let path = row
            .get("path")
            .or_else(|| row.get("file"))
            .and_then(Value::as_str)
            .map(normalize_repo_path)
            .unwrap_or_default();
        let line = row
            .get("line")
            .or_else(|| row.get("start_line"))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        hits.push(CodeGraphHit {
            name,
            kind,
            path,
            line,
        });
    }
    Ok(hits)
}

/// Standard local MCP / ACP brick entry points wired into the Aitherium IDE stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackEndpointSpec {
    pub name: &'static str,
    pub binary: &'static str,
    pub args: &'static [&'static str],
    pub protocol: &'static str,
}

/// Canonical stdio MCP and ACP descriptors that `awcode` can spawn locally.
pub const DEFAULT_STACK_ENDPOINTS: &[StackEndpointSpec] = &[
    StackEndpointSpec {
        name: "awgraph",
        binary: "awgraph",
        args: &["mcp"],
        protocol: "mcp-stdio",
    },
    StackEndpointSpec {
        name: "awgit",
        binary: "awgit",
        args: &["mcp"],
        protocol: "mcp-stdio",
    },
    StackEndpointSpec {
        name: "awm",
        binary: "awm",
        args: &["mcp"],
        protocol: "mcp-stdio",
    },
    StackEndpointSpec {
        name: "awsh-acp",
        binary: "aither-acp",
        args: &[],
        protocol: "acp-stdio",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_awgit_lease_json_text_and_legacy_formats() {
        let json = r#"[
            {"lease_id":"lz_1","status":"active","actor":"alice","kind":"path","target":"src/lib.rs","expires_ts":"2026-12-31T00:00:00Z"},
            {"lease_id":"lz_2","status":"expired","actor":"bob","kind":"path","target":"src/old.rs","expires_ts":"2026-12-30T00:00:00Z"}
        ]"#;
        let from_json = parse_awgit_lease_output(json);
        assert_eq!(from_json.len(), 1);
        assert_eq!(from_json[0].path, "src/lib.rs");
        assert_eq!(from_json[0].holder, "alice");
        assert_eq!(
            format_lease_badge(&from_json, r".\src\lib.rs"),
            "awgit: leased (alice)"
        );

        let text = "lz_9 active agent-7 path native/crates/aither/src/router.rs until 2026-12-31T01:00:00Z\n\
                    lz_10 released agent-8 path ignored.rs until 2026-12-31T01:00:00Z\n";
        let from_text = parse_awgit_lease_output(text);
        assert_eq!(from_text.len(), 1);
        assert_eq!(from_text[0].path, "native/crates/aither/src/router.rs");
        assert_eq!(from_text[0].holder, "agent-7");

        let legacy = "src/proxy.ts (agent-1)\n# comment\n";
        let from_legacy = parse_awgit_lease_output(legacy);
        assert_eq!(from_legacy.len(), 1);
        assert_eq!(from_legacy[0].path, "src/proxy.ts");
        assert_eq!(from_legacy[0].holder, "agent-1");
    }

    #[test]
    fn blob_commit_args_blocks_option_injection_and_empty_paths() {
        assert!(build_blob_commit_args("HEAD", None, "msg", &[], false).is_err());
        assert!(build_blob_commit_args("HEAD", None, "msg", &["--allow-shrink"], false).is_err());
        assert!(build_blob_commit_args("--evil", None, "msg", &["a.rs"], false).is_err());

        let args = build_blob_commit_args(
            "origin/main",
            Some("main"),
            "fix(aither): test",
            &["native/crates/aither/src/lib.rs"],
            false,
        )
        .unwrap();
        assert_eq!(args[0], "blob-commit");
        assert!(!args.contains(&"--push".to_string()));
        assert_eq!(args[args.len() - 2], "--");
        assert_eq!(args.last().unwrap(), "native/crates/aither/src/lib.rs");
    }

    #[test]
    fn parses_awgraph_json_rows_and_builds_args() {
        let args = build_awgraph_query_args(
            "RouterClient",
            "/repo",
            12,
            Some("native/crates/aither/src/router.rs"),
        )
        .unwrap();
        assert_eq!(args[0], "query");
        assert!(args.contains(&"--json".to_string()));
        assert_eq!(args.last().unwrap(), "RouterClient");

        let hits = parse_awgraph_hits(
            r#"[{"name":"RouterClient","type":"struct","path":"native/crates/aither/src/router.rs","line":91}]"#,
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "RouterClient");
        assert_eq!(hits[0].line, Some(91));
    }
}
