//! twitch-auth: the single certified way every bot and the Argus hub touch
//! Twitch credentials.
//!
//! One token store per account (broadcaster / bot), shared by all bots:
//! `~/.local/state/argus/tokens/<account>.json`.
//!
//! Twitch rotates the refresh token on every refresh (verified live
//! 2026-12), so N processes may NOT each hold a private copy of the same
//! pair. All refreshes go through this store: lock, re-read latest, refresh,
//! atomic write. Concurrent refreshers are safe.
//!
//! Sync core ([`login`], [`refresh`], [`valid_token`]) plus `*_async`
//! wrappers for tokio bots.

pub mod oauth;
pub mod store;

pub use oauth::{
    begin_login, ensure_login, ensure_login_async, login, login_async, poll_login, refresh,
    refresh_async, valid_token, valid_token_async, DeviceChallenge, PollOutcome,
};
pub use store::{Account, TokenData};