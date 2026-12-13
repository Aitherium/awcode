//! File-based & RFC 8628 device-flow credential loader (`~/.aither/auth.json`).
//!
//! Secrets are redacted in `Debug` output so tokens never leak into logs or crash dumps.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Redacted credentials loaded from `~/.aither/auth.json` and local daemon token files.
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
            .field("access_token", &self.access_token.as_ref().map(|_| "<redacted>"))
            .field("local_token", &self.local_token.as_ref().map(|_| "<redacted>"))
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

/// Loads Aither credentials from disk + env without prompting for raw copy-pasted tokens.
#[derive(Debug, Clone)]
pub struct AuthLoader {
    pub auth_json_path: PathBuf,
    pub local_token_path: PathBuf,
}

impl Default for AuthLoader {
    fn default() -> Self {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let aither_dir = home.join(".aither");
        Self {
            auth_json_path: aither_dir.join("auth.json"),
            local_token_path: aither_dir.join("local-token"),
        }
    }
}

impl AuthLoader {
    pub fn with_paths(auth_json_path: impl Into<PathBuf>, local_token_path: impl Into<PathBuf>) -> Self {
        Self {
            auth_json_path: auth_json_path.into(),
            local_token_path: local_token_path.into(),
        }
    }

    pub fn load(&self) -> AuthCredentials {
        let mut creds = self.load_auth_json(&self.auth_json_path);
        if let Ok(env_tok) = std::env::var("X_AITHER_LOCAL_TOKEN")
            .or_else(|_| std::env::var("AITHER_LOCAL_TOKEN"))
        {
            let trimmed = env_tok.trim();
            if !trimmed.is_empty() {
                creds.local_token = Some(trimmed.to_string());
            }
        }
        if creds.local_token.is_none()
            && let Ok(raw) = std::fs::read_to_string(&self.local_token_path)
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                creds.local_token = Some(trimmed.to_string());
            }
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
            access_token: parsed.access_token.or(parsed.token).filter(|s| !s.trim().is_empty()),
            local_token: None,
            workspace_id: parsed.workspace_id.or(parsed.workspace),
            host: parsed.host,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_tokens() {
        let creds = AuthCredentials {
            access_token: Some("secret-bearer-token-12345".into()),
            local_token: Some("local-daemon-token-99999".into()),
            workspace_id: Some("ws_occupysaas".into()),
            host: Some("https://occupysaas.aitherium.com".into()),
        };
        let rendered = format!("{creds:?}");
        assert!(!rendered.contains("secret-bearer-token-12345"));
        assert!(!rendered.contains("local-daemon-token-99999"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("ws_occupysaas"));
    }

    #[test]
    fn loads_auth_json_and_local_token_from_files() {
        let dir = std::env::temp_dir().join(format!("aither-auth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let auth_path = dir.join("auth.json");
        let tok_path = dir.join("local-token");
        std::fs::write(
            &auth_path,
            r#"{"access_token":"tok_abc","workspace_id":"ws_occupysaas","host":"https://occupysaas.aitherium.com"}"#,
        )
        .unwrap();
        std::fs::write(&tok_path, "local_xyz\n").unwrap();

        let creds = AuthLoader::with_paths(&auth_path, &tok_path).load();
        assert_eq!(creds.access_token.as_deref(), Some("tok_abc"));
        assert_eq!(creds.local_token.as_deref(), Some("local_xyz"));
        assert_eq!(creds.workspace_id.as_deref(), Some("ws_occupysaas"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
