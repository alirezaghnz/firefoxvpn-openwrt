//! Shared in-memory Firefox Account token manager.
//!
//! Maintains valid OAuth tokens and refreshes them in the background.

use crate::auth::{client, models::SavedTokens};

use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
    thread,
    time::Duration,
};

const CHECK_INTERVAL: Duration = Duration::from_secs(15);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct AuthManager {
    tokens: Arc<RwLock<SavedTokens>>,
}

impl AuthManager {
    /// Load valid tokens and start background token maintenance.
    pub fn start(path: PathBuf) -> Result<Self, String> {
        let tokens = client::load_valid_tokens(&path)?;

        let manager = Self {
            tokens: Arc::new(RwLock::new(tokens)),
        };

        let shared_tokens = Arc::clone(&manager.tokens);

        thread::Builder::new()
            .name("firefoxvpn-token-refresh".to_string())
            .spawn(move || {
                loop {
                    thread::sleep(CHECK_INTERVAL);

                    match client::load_valid_tokens(&path) {
                        Ok(update_tokens) => match shared_tokens.write() {
                            Ok(mut current_tokens) => {
                                *current_tokens = update_tokens;
                            }
                            Err(_) => {
                                log::error!(
                                    "Token manager lock is unavailable; background refresh stopped"
                                );
                                break;
                            }
                        },
                        Err(error) => {
                            log::warn!("Token refresh check failed: {error}");
                            thread::sleep(RETRY_INTERVAL);
                        }
                    }
                }
            })
            .map_err(|e| format!("Failed to start token manager: {e}"))?;
        Ok(manager)
    }

    //Return a copy of the current access token.

    pub fn access_token(&self) -> Result<String, String> {
        let tokens = self
            .tokens
            .read()
            .map_err(|_| "Token manager lock is unavailable".to_string())?;
        if tokens.is_expired() {
            return Err("Access token is expired".to_string());
        }

        Ok(tokens.access_token.clone())
    }

    /// Check whether valid access credentials are available in memory.
    pub fn is_authenticated(&self) -> Result<bool, String> {
        let tokens = self
            .tokens
            .read()
            .map_err(|_| "Token manager lock is unavailable".to_string())?;

        Ok(!tokens.is_expired() && !tokens.refresh_token.is_empty())
    }

    /// Check token availability without exposing the token value.
    pub fn check_access_token(&self) -> Result<(), String> {
        let token = self.access_token()?;

        if token.is_empty() {
            return Err("Access token is empty".to_string());
        }

        Ok(())
    }
}
