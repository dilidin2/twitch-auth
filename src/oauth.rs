//! OAuth2 against Twitch: Device Code Flow, rotating refresh, validation.
//!
//! Architecture: the core is synchronous (reqwest::blocking + a synchronous
//! flock, which cannot be held across an await). Async bots call the
//! `*_async` wrappers, which run the core on a blocking task.

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::store::{self, Account, TokenData};

const DEVICE_URL: &str = "https://id.twitch.tv/oauth2/device";
const TOKEN_URL: &str = "https://id.twitch.tv/oauth2/token";
const VALIDATE_URL: &str = "https://id.twitch.tv/oauth2/validate";
const HELIX: &str = "https://api.twitch.tv/helix";

/// Refresh this long before expiry.
pub const REFRESH_MARGIN_MS: u64 = 5 * 60 * 1000;

fn http() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .user_agent("argus-twitch-auth/0.1")
        .build()?)
}

fn token_post(client: &reqwest::blocking::Client, form: &[(&str, &str)]) -> Result<Value> {
    let resp = client.post(TOKEN_URL).form(form).send()?;
    let status = resp.status();
    let body: Value = resp.json().unwrap_or(Value::Null);
    if !status.is_success() {
        let msg = body
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_string();
        bail!("twitch /oauth2/token failed ({status}): {msg}");
    }
    Ok(body)
}

fn parse_grant(body: &Value) -> Result<TokenData> {
    let access = body
        .get("access_token")
        .and_then(Value::as_str)
        .context("response has no access_token")?;
    let refresh = body
        .get("refresh_token")
        .and_then(Value::as_str)
        .context("response has no refresh_token")?;
    let expires_in = body.get("expires_in").and_then(Value::as_u64).unwrap_or(0);
    let scopes = body
        .get("scope")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    Ok(TokenData {
        access_token: access.to_string(),
        refresh_token: refresh.to_string(),
        expires_at: if expires_in > 0 {
            TokenData::now_ms() + expires_in * 1000
        } else {
            0
        },
        scopes,
        user_id: String::new(),
        user_login: String::new(),
    })
}

/// Fill user_id/user_login from Helix /users. Best effort.
fn enrich_user(client: &reqwest::blocking::Client, mut token: TokenData, cid: &str) -> TokenData {
    if let Ok(r) = client
        .get(format!("{HELIX}/users"))
        .header("Authorization", format!("Bearer {}", token.access_token))
        .header("Client-Id", cid)
        .send()
    {
        if let Ok(v) = r.json::<Value>() {
            if let Some(u) = v
                .get("data")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                token.user_id = u.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                token.user_login =
                    u.get("login").and_then(Value::as_str).unwrap_or("").to_string();
            }
        }
    }
    token
}

/// Full Device Code Flow: request code, print URL+code, poll, save.
/// `scopes_override` replaces the fleet default when non-empty.
pub fn login(account: Account, scopes_override: &str) -> Result<TokenData> {
    let cid = store::client_id()?;
    let scopes = if scopes_override.is_empty() {
        match account {
            Account::Broadcaster => store::BROADCASTER_SCOPES,
            Account::Bot => store::BOT_SCOPES,
        }
    } else {
        scopes_override
    };
    let client = http()?;

    let dev: Value = client
        .post(DEVICE_URL)
        .form(&[("client_id", cid.as_str()), ("scopes", scopes)])
        .send()?
        .json()?;
    let dev_code = dev
        .get("device_code")
        .and_then(Value::as_str)
        .context("no device_code in response")?;
    let user_code = dev.get("user_code").and_then(Value::as_str).unwrap_or("?");
    let verification = dev
        .get("verification_uri")
        .and_then(Value::as_str)
        .unwrap_or("https://www.twitch.tv/activate");
    let interval = dev.get("interval").and_then(Value::as_u64).unwrap_or(5).max(1);
    let expires_in = dev.get("expires_in").and_then(Value::as_u64).unwrap_or(300);

    eprintln!("Open {verification} and enter code: {user_code}");
    eprintln!("(waiting up to {expires_in}s)");

    let deadline = Instant::now() + Duration::from_secs(expires_in);
    loop {
        std::thread::sleep(Duration::from_secs(interval));
        match token_post(
            &client,
            &[
                ("client_id", cid.as_str()),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", dev_code),
            ],
        ) {
            Ok(v) => {
                let mut data = parse_grant(&v)?;
                data = enrich_user(&client, data, &cid);
                store::with_lock(account, || store::save_unlocked(account, &data))?;
                eprintln!("Logged in as {} ({})", data.user_login, data.user_id);
                return Ok(data);
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("authorization_pending") {
                    if Instant::now() >= deadline {
                        bail!("device code expired");
                    }
                    continue;
                }
                if msg.contains("slow_down") {
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
                return Err(e);
            }
        }
    }
}

/// Refresh the stored token: lock, re-read latest, rotate, write atomically.
/// Safe against concurrent refreshers and against token rotation. Also
/// re-resolves the token owner from Helix, so stale or wrong identity
/// metadata in the store is corrected on every refresh.
pub fn refresh(account: Account) -> Result<TokenData> {
    let cid = store::client_id()?;
    store::with_lock(account, || {
        let current = store::load(account).context("no stored token, login first")?;
        let client = http()?;
        let body = token_post(
            &client,
            &[
                ("client_id", cid.as_str()),
                ("grant_type", "refresh_token"),
                ("refresh_token", current.refresh_token.as_str()),
            ],
        )?;
        let mut data = parse_grant(&body)?;
        // Seed with the stored identity so the file stays usable when the
        // /users call below fails, then always re-resolve the real owner:
        // the refresh endpoint returns no identity, and the stored copy can
        // be stale or wrong (a slot once held another account's token while
        // the metadata still named the original owner).
        data.user_id = current.user_id.clone();
        data.user_login = current.user_login.clone();
        let stored = (data.user_id.clone(), data.user_login.clone());
        data = enrich_user(&client, data, &cid);
        if !stored.1.is_empty() && (data.user_id != stored.0 || data.user_login != stored.1) {
            eprintln!(
                "twitch-auth: {} stored identity was {} ({}), token owner is {} ({}): store corrected",
                account.as_str(),
                stored.1,
                stored.0,
                data.user_login,
                data.user_id
            );
        }
        store::save_unlocked(account, &data)?;
        Ok(data)
    })
}

/// Return a valid access token for an account, refreshing when stale.
/// The entry point every bot calls.
pub fn valid_token(account: Account) -> Result<String> {
    let current = store::load(account).with_context(|| {
        format!(
            "no token for {} account: run `twitch-auth login {}`",
            account.as_str(),
            account.as_str()
        )
    })?;
    if current.stale(REFRESH_MARGIN_MS) {
        Ok(refresh(account)?.access_token)
    } else {
        Ok(current.access_token)
    }
}

/// GET /oauth2/validate; returns the response JSON (granted scopes etc).
pub fn validate(access_token: &str) -> Result<Value> {
    let client = http()?;
    let resp = client
        .get(VALIDATE_URL)
        .header("Authorization", format!("Bearer {access_token}"))
        .send()?;
    Ok(resp.json()?)
}

// --- async wrappers for tokio bots -------------------------------------

/// Async wrapper of [`login`].
pub async fn login_async(account: Account, scopes_override: &str) -> Result<TokenData> {
    let account = account;
    let scopes = scopes_override.to_string();
    tokio::task::spawn_blocking(move || login(account, &scopes))
        .await
        .context("login task panicked")?
}

/// Async wrapper of [`refresh`].
pub async fn refresh_async(account: Account) -> Result<TokenData> {
    tokio::task::spawn_blocking(move || refresh(account))
        .await
        .context("refresh task panicked")?
}

/// Async wrapper of [`valid_token`].
pub async fn valid_token_async(account: Account) -> Result<String> {
    tokio::task::spawn_blocking(move || valid_token(account))
        .await
        .context("valid_token task panicked")?
}

/// Return a valid token, bootstrapping with the Device Code Flow when no
/// token exists yet. This is what keeps bots STANDALONE: a release binary
/// with no hub and no CLI installed still authenticates on first run
/// (prints the activation URL + code, polls until authorized).
pub fn ensure_login(account: Account) -> Result<String> {
    if store::load(account).is_none() {
        eprintln!(
            "No Twitch token found for '{account}' account — starting Device Code Flow..."
        );
        login(account, "")?;
    }
    valid_token(account)
}

/// Async wrapper of [`ensure_login`].
pub async fn ensure_login_async(account: Account) -> Result<String> {
    tokio::task::spawn_blocking(move || ensure_login(account))
        .await
        .context("ensure_login task panicked")?
}

/// A started device-code challenge, safe to hand to a UI and poll later.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DeviceChallenge {
    pub user_code: String,
    pub verification_uri: String,
    pub interval: u64,
    pub expires_at_ms: u64,
    device_code: String,
}

/// Start a device-code login without blocking. Returns the challenge the UI
/// shows to the user; poll it with [`poll_login`].
pub fn begin_login(account: Account) -> Result<DeviceChallenge> {
    let cid = store::client_id()?;
    let scopes = match account {
        Account::Broadcaster => store::BROADCASTER_SCOPES,
        Account::Bot => store::BOT_SCOPES,
    };
    let client = http()?;
    let dev: Value = client
        .post(DEVICE_URL)
        .form(&[("client_id", cid.as_str()), ("scopes", scopes)])
        .send()?
        .json()?;
    let device_code = dev
        .get("device_code")
        .and_then(Value::as_str)
        .context("no device_code in response")?
        .to_string();
    let user_code = dev.get("user_code").and_then(Value::as_str).unwrap_or("?").to_string();
    let verification_uri = dev
        .get("verification_uri")
        .and_then(Value::as_str)
        .unwrap_or("https://www.twitch.tv/activate")
        .to_string();
    let interval = dev.get("interval").and_then(Value::as_u64).unwrap_or(5).max(1);
    let expires_in = dev.get("expires_in").and_then(Value::as_u64).unwrap_or(300);
    Ok(DeviceChallenge {
        user_code,
        verification_uri,
        interval,
        expires_at_ms: TokenData::now_ms() + expires_in * 1000,
        device_code,
    })
}

#[derive(Debug)]
pub enum PollOutcome {
    Pending,
    Success(TokenData),
    Expired,
}

/// One poll of a started challenge. Call repeatedly until Success or Expired.
pub fn poll_login(account: Account, ch: &DeviceChallenge) -> Result<PollOutcome> {
    if TokenData::now_ms() >= ch.expires_at_ms {
        return Ok(PollOutcome::Expired);
    }
    let cid = store::client_id()?;
    let client = http()?;
    match token_post(
        &client,
        &[
            ("client_id", cid.as_str()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", ch.device_code.as_str()),
        ],
    ) {
        Ok(v) => {
            let mut data = parse_grant(&v)?;
            data = enrich_user(&client, data, &cid);
            store::with_lock(account, || store::save_unlocked(account, &data))?;
            Ok(PollOutcome::Success(data))
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("authorization_pending") || msg.contains("slow_down") {
                Ok(PollOutcome::Pending)
            } else if msg.contains("expired_token") {
                Ok(PollOutcome::Expired)
            } else {
                Err(e)
            }
        }
    }
}