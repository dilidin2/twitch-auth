//! Token store: one JSON file per account, lock-guarded, atomically written.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Which fleet account a token file represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    Broadcaster,
    Bot,
}

impl Account {
    pub fn as_str(self) -> &'static str {
        match self {
            Account::Broadcaster => "broadcaster",
            Account::Bot => "bot",
        }
    }

    pub fn parse(s: &str) -> Option<Account> {
        match s {
            "broadcaster" => Some(Account::Broadcaster),
            "bot" => Some(Account::Bot),
            _ => None,
        }
    }
}

impl std::fmt::Display for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fleet-wide default scopes, the union of everything the bots need
/// (verified against phonema/kairos/visema/melos/lexis source).
pub const BROADCASTER_SCOPES: &str =
    "channel:read:redemptions channel:manage:redemptions user:read:chat user:write:chat";
pub const BOT_SCOPES: &str =
    "user:bot user:read:chat user:write:chat moderator:manage:chat_messages";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenData {
    pub access_token: String,
    pub refresh_token: String,
    /// Epoch milliseconds, 0 if unknown.
    pub expires_at: u64,
    /// Space-separated scope string as granted by Twitch.
    #[serde(default)]
    pub scopes: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub user_login: String,
}

impl TokenData {
    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// True when the access token expires within `margin_ms` or is missing.
    pub fn stale(&self, margin_ms: u64) -> bool {
        self.expires_at == 0 || Self::now_ms() + margin_ms >= self.expires_at
    }
}

pub mod paths {
    use std::path::PathBuf;

    /// `~/.local/state/argus` (honors XDG_STATE_HOME).
    pub fn state_dir() -> PathBuf {
        let base = std::env::var("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(std::env::var("HOME").expect("HOME must be set"))
                    .join(".local")
                    .join("state")
            });
        base.join("argus")
    }

    pub fn tokens_dir() -> PathBuf {
        state_dir().join("tokens")
    }

    pub fn token_file(account: &str) -> PathBuf {
        tokens_dir().join(format!("{account}.json"))
    }

    pub fn lock_file(account: &str) -> PathBuf {
        tokens_dir().join(format!(".{account}.lock"))
    }

    /// Shared env file holding TWITCH_CLIENT_ID (and optional secret).
    pub fn env_file() -> PathBuf {
        state_dir().join(".env")
    }
}

/// Load the token file for an account, if present and parseable.
pub fn load(account: Account) -> Option<TokenData> {
    let path = paths::token_file(account.as_str());
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Persist under the account lock file, atomically (tmp + rename).
/// The caller must hold the lock (see `with_lock`).
pub fn save_unlocked(account: Account, data: &TokenData) -> Result<()> {
    let dir = paths::tokens_dir();
    fs::create_dir_all(&dir).context("creating tokens dir")?;
    let path = paths::token_file(account.as_str());
    let tmp = path.with_extension("tmp");
    let json = serde_json::to_string_pretty(data)?;
    fs::write(&tmp, json).context("writing token tmp")?;
    fs::rename(&tmp, &path).context("renaming token file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .context("chmod token file")?;
    }
    Ok(())
}

/// Run `f` while holding this account's exclusive lock.
pub fn with_lock<T>(account: Account, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let dir = paths::tokens_dir();
    fs::create_dir_all(&dir)?;
    let lock_path = paths::lock_file(account.as_str());
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .context("opening lock file")?;
    file.lock()
        .context("acquiring account lock")?;
    let out = f()?;
    drop(file); // releases the flock
    Ok(out)
}

/// Read the client ID from the shared env file or the process environment.
pub fn client_id() -> Result<String> {
    if let Ok(v) = std::env::var("TWITCH_CLIENT_ID") {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    let path = paths::env_file();
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    for line in raw.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("TWITCH_CLIENT_ID=") {
            let v = v.trim().trim_matches('"').trim_matches('\'');
            if !v.is_empty() {
                return Ok(v.to_string());
            }
        }
    }
    anyhow::bail!(
        "TWITCH_CLIENT_ID not set: export it or put it in {}",
        path.display()
    )
}

/// Path helper exposed for tests.
#[allow(dead_code)]
pub fn token_file_for(account: &str) -> PathBuf {
    paths::token_file(account)
}

/// Account preference for chat-only bots (melos, lexis, kairos chat side):
/// the bot account when logged in, otherwise the broadcaster account.
pub fn preferred_chat_account() -> Account {
    if load(Account::Bot).is_some() {
        Account::Bot
    } else {
        Account::Broadcaster
    }
}