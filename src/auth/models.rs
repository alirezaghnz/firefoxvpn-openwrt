use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
/// OAuth credentials required for persistent Firefox Account sessions.
pub struct SavedTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub scope: String,
    pub obtained_at: u64,
    pub expires_in: u64,
}

impl SavedTokens {
    /// Check whether the access token has expired or is close to expiration.
    pub fn is_expired(&self) -> bool {
        let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => duration.as_secs(),
            Err(_) => return true,
        };

        now >= self
            .obtained_at
            .saturating_add(self.expires_in.saturating_sub(60))
    }
}

#[derive(serde::Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,

    #[serde(default)]
    pub refresh_token: Option<String>,

    #[serde(default)]
    pub expires_in: u64,

    #[serde(default)]
    pub scope: String,

    #[serde(default)]
    pub token_type: String,
}
