//! File-based, env-based & RFC 8628 device-flow credential loader (`$AITHER_HOME` / `~/.aither`).
//!
//! Secrets are redacted in `Debug` output so tokens never leak into logs or crash dumps,
//! and known placeholder tokens (`aither_root_local*`) are rejected cleanly.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::control_plane::non_empty_env;

const BEARER_ENV_VARS: &[&str] = &[
    "AITHER_AUTH_TOKEN",
    "AITHER_ACCESS_TOKEN",
    "AITHER_API_KEY",
    "AITHER_TOKEN",
    "AITHER_BEARER",
];

/// Redacted credentials loaded from `$AITHER_HOME` (`auth.json`, `session-bearer`, `local-token`)
/// and canonical environment variables.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthCredentials {
    pub access_token: Option<String>,
    pub local_token: Option<String>,
    pub workspace_id: Option<String>,
    pub host: Option<String>,
}

impl fmt::Debug for AuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthCredentials")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "local_token",
                &self.local_token.as_ref().map(|_| "<redacted>"),
            )
            .field("workspace_id", &self.workspace_id)
            .field("host", &self.host)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct AuthJsonFile {
    access_token: Option<String>,
    token: Option<String>,
    workspace_id: Option<String>,
    workspace: Option<String>,
    host: Option<String>,
}

/// Sanitize a raw secret token, rejecting empty values, control characters, and placeholder tokens.
pub fn sanitize_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("aither_root_local") {
        return None;
    }
    Some(trimmed.to_string())
}

/// Resolve the Aither home directory (`AITHER_HOME` -> `$HOME/.aither` / `%USERPROFILE%/.aither`).
pub fn aither_home_dir() -> PathBuf {
    if let Some(explicit) = non_empty_env("AITHER_HOME") {
        return PathBuf::from(explicit);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".aither")
}

/// Loads Aither credentials from disk + env without prompting for raw copy-pasted tokens.
#[derive(Debug, Clone)]
pub struct AuthLoader {
    pub auth_json_path: PathBuf,
    pub session_bearer_path: PathBuf,
    pub local_token_path: PathBuf,
}

impl Default for AuthLoader {
    fn default() -> Self {
        let aither_dir = aither_home_dir();
        Self {
            auth_json_path: aither_dir.join("auth.json"),
            session_bearer_path: aither_dir.join("session-bearer"),
            local_token_path: aither_dir.join("local-token"),
        }
    }
}

impl AuthLoader {
    pub fn with_paths(
        auth_json_path: impl Into<PathBuf>,
        local_token_path: impl Into<PathBuf>,
    ) -> Self {
        let auth_json_path = auth_json_path.into();
        let session_bearer_path = auth_json_path
            .parent()
            .map(|dir| dir.join("session-bearer"))
            .unwrap_or_else(|| PathBuf::from("session-bearer"));
        Self {
            auth_json_path,
            session_bearer_path,
            local_token_path: local_token_path.into(),
        }
    }

    pub fn load(&self) -> AuthCredentials {
        self.load_with_env(non_empty_env)
    }

    /// Pure testable credential loader using a custom environment lookup function.
    pub fn load_with_env<F>(&self, env: F) -> AuthCredentials
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut creds = self.load_auth_json(&self.auth_json_path);

        // Canonical bearer precedence: explicit env vars -> session-bearer file -> auth.json.
        let env_bearer = BEARER_ENV_VARS
            .iter()
            .find_map(|key| env(key).and_then(|v| sanitize_token(&v)));
        if let Some(tok) = env_bearer {
            creds.access_token = Some(tok);
        } else if let Ok(raw) = std::fs::read_to_string(&self.session_bearer_path)
            && let Some(tok) = sanitize_token(&raw)
        {
            creds.access_token = Some(tok);
        }

        if let Some(env_local) = env("X_AITHER_LOCAL_TOKEN")
            .or_else(|| env("AITHER_LOCAL_TOKEN"))
            .and_then(|v| sanitize_token(&v))
        {
            creds.local_token = Some(env_local);
        }
        if creds.local_token.is_none()
            && let Ok(raw) = std::fs::read_to_string(&self.local_token_path)
            && let Some(tok) = sanitize_token(&raw)
        {
            creds.local_token = Some(tok);
        }
        if creds.workspace_id.is_none() {
            creds.workspace_id = env("AITHER_WORKSPACE_ID");
        }
        creds
    }

    fn load_auth_json(&self, path: &Path) -> AuthCredentials {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return AuthCredentials::default();
        };
        let Ok(parsed) = serde_json::from_str::<AuthJsonFile>(&raw) else {
            return AuthCredentials::default();
        };
        AuthCredentials {
            access_token: parsed
                .access_token
                .or(parsed.token)
                .and_then(|s| sanitize_token(&s)),
            local_token: None,
            workspace_id: parsed
                .workspace_id
                .or(parsed.workspace)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            host: parsed
                .host
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn empty_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn debug_redacts_tokens() {
        let creds = AuthCredentials {
            access_token: Some("secret-bearer-token-12345".into()),
            local_token: Some("local-daemon-token-99999".into()),
            workspace_id: Some("ws_example".into()),
            host: Some("https://api.aitherium.com".into()),
        };
        let rendered = format!("{creds:?}");
        assert!(!rendered.contains("secret-bearer-token-12345"));
        assert!(!rendered.contains("local-daemon-token-99999"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("ws_example"));
    }

    #[test]
    fn loads_auth_json_session_bearer_and_local_token_and_rejects_placeholders() {
        let dir = std::env::temp_dir().join(format!("aither-auth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let auth_path = dir.join("auth.json");
        let tok_path = dir.join("local-token");
        std::fs::write(
            &auth_path,
            r#"{"access_token":"  tok_abc\n","workspace_id":"ws_demo","host":"https://api.aitherium.com"}"#,
        )
        .unwrap();
        std::fs::write(&tok_path, "local_xyz\n").unwrap();

        let creds = AuthLoader::with_paths(&auth_path, &tok_path).load_with_env(empty_env);
        assert_eq!(creds.access_token.as_deref(), Some("tok_abc"));
        assert_eq!(creds.local_token.as_deref(), Some("local_xyz"));
        assert_eq!(creds.workspace_id.as_deref(), Some("ws_demo"));

        // session-bearer takes precedence over auth.json
        std::fs::write(dir.join("session-bearer"), "sess_bearer_1\n").unwrap();
        let creds = AuthLoader::with_paths(&auth_path, &tok_path).load_with_env(empty_env);
        assert_eq!(creds.access_token.as_deref(), Some("sess_bearer_1"));

        // Env bearer takes precedence over session-bearer, while placeholders are rejected.
        let mut map = HashMap::new();
        map.insert("AITHER_AUTH_TOKEN", "aither_root_local_dev_placeholder");
        map.insert("AITHER_API_KEY", "env_real_key");
        let creds = AuthLoader::with_paths(&auth_path, &tok_path)
            .load_with_env(|k| map.get(k).map(|v| (*v).to_string()));
        assert_eq!(creds.access_token.as_deref(), Some("env_real_key"));

        // Placeholder in auth.json is also rejected.
        assert_eq!(sanitize_token("aither_root_local"), None);
        assert_eq!(sanitize_token("tok\ninjected"), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
