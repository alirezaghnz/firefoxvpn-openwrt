use std::{
    sync::{Arc, RwLock},
    thread,
    time::Duration,
};

use crate::{
    auth::manager::AuthManager,
    guardian::{client, models::GuardianProxyPass},
};

const CHECK_INTERVAL: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Shared manager for short-lived Guardian Proxy Pass tokens.
#[derive(Clone)]
pub struct ProxyPassManager {
    pass: Arc<RwLock<GuardianProxyPass>>,
}

impl ProxyPassManager {
    /// Fetch the initial Proxy Pass and start background rotation.
    pub fn start(auth: AuthManager) -> Result<Self, String> {
        let access_token = auth.access_token()?;
        let initial_pass = client::fetch_proxy_pass(&access_token)?;
        drop(access_token);

        if initial_pass.is_expired() {
            return Err("Guardian returned an expired Proxy Pass".to_string());
        }

        let manager = Self {
            pass: Arc::new(RwLock::new(initial_pass)),
        };

        let shared_pass = Arc::clone(&manager.pass);

        thread::Builder::new()
            .name("guardian-proxy-pass".to_string())
            .spawn(move || {
                loop {
                    thread::sleep(CHECK_INTERVAL);

                    let should_rotate = match shared_pass.read() {
                        Ok(pass) => pass.should_rotate(),
                        Err(_) => {
                            log::error!("Guardian Proxy Pass lock is unavailable; background rotation stopped");
                            break;
                        }
                    };

                    if !should_rotate {
                        continue;
                    }

                    let access_token = match auth.access_token() {
                        Ok(token) => token,
                        Err(error) => {
                            log::warn!("Guardian OAuth token check failed during Proxy Pass rotation: {error}");
                            thread::sleep(RETRY_INTERVAL);
                            continue;
                        }
                    };

                    let new_pass = client::fetch_proxy_pass(&access_token);
                    drop(access_token);

                    match new_pass {
                        Ok(pass) if !pass.is_expired() => match shared_pass.write() {
                            Ok(mut current_pass) => {
                                *current_pass = pass;
                                log::info!("Guardian Proxy Pass rotated successfully");
                            }
                            Err(_) => {
                                log::error!("Guardian Proxy Pass lock is unavailable; background rotation stopped");
                                break;
                            }
                        },
                        Ok(_) => {
                            log::warn!("Guardian returned an expired Proxy Pass");
                            thread::sleep(RETRY_INTERVAL);
                        }
                        Err(error) => {
                            log::warn!("Guardian Proxy Pass rotation failed: {error}");
                            thread::sleep(RETRY_INTERVAL);
                        }
                    }
                }
            })
            .map_err(|error| format!("Failed to start Proxy Pass manager: {error}"))?;

        Ok(manager)
    }

    /// Return a copy of the current Proxy Pass if it is still valid.
    pub fn token(&self) -> Result<String, String> {
        let pass = self
            .pass
            .read()
            .map_err(|_| "Guardian Proxy Pass lock is unavailable".to_string())?;

        if pass.is_expired() {
            return Err("Guardian Proxy Pass has expired".to_string());
        }

        Ok(pass.token.clone())
    }
}
