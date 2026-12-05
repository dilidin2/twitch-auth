//! twitch-auth CLI: login / refresh / status / logout for the fleet token store.

use anyhow::Result;
use twitch_auth::{store, Account};

fn parse_account(s: &str) -> Result<Account> {
    Account::parse(s).ok_or_else(|| anyhow::anyhow!("account must be 'broadcaster' or 'bot'"))
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "help".to_string());

    match cmd.as_str() {
        "login" => {
            let acct = parse_account(&args.next().unwrap_or_default())?;
            let mut scopes = String::new();
            while let Some(a) = args.next() {
                if let Some(s) = a.strip_prefix("--scopes=") {
                    scopes = s.to_string();
                }
            }
            let data = twitch_auth::login(acct, &scopes)?;
            println!("{}: OK as {}", acct.as_str(), data.user_login);
        }
        "refresh" => {
            let acct = parse_account(&args.next().unwrap_or_default())?;
            twitch_auth::refresh(acct)?;
            println!("{}: refreshed", acct.as_str());
        }
        "status" => {
            for acct in [Account::Broadcaster, Account::Bot] {
                match store::load(acct) {
                    Some(t) => {
                        let left = if t.expires_at > twitch_auth::TokenData::now_ms() {
                            (t.expires_at - twitch_auth::TokenData::now_ms()) / 1000
                        } else {
                            0
                        };
                        println!(
                            "{}: user={} scopes=[{}] access expires in {}s",
                            acct.as_str(),
                            if t.user_login.is_empty() { "?" } else { &t.user_login },
                            t.scopes,
                            left
                        );
                    }
                    None => println!("{}: no token (run: twitch-auth login {})", acct.as_str(), acct.as_str()),
                }
            }
        }
        "logout" => {
            let acct = parse_account(&args.next().unwrap_or_default())?;
            let path = store::paths::token_file(acct.as_str());
            match std::fs::remove_file(&path) {
                Ok(_) => println!("{}: removed {}", acct.as_str(), path.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!("{}: nothing to remove", acct.as_str())
                }
                Err(e) => return Err(e.into()),
            }
        }
        _ => {
            eprintln!("usage:");
            eprintln!("  twitch-auth login <broadcaster|bot> [--scopes=\"...\"]");
            eprintln!("  twitch-auth refresh <broadcaster|bot>");
            eprintln!("  twitch-auth status");
            eprintln!("  twitch-auth logout <broadcaster|bot>");
            std::process::exit(2);
        }
    }
    Ok(())
}