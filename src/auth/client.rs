//! OAuth client for Firefox Account authentication.
//!
//! Handles access token renewal and credential retrieval.

use crate::auth::{
    models::{OAuthTokenResponse, SavedTokens},
    storage,
};

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const FXA_TOKEN_URL: &str = "https://api.accounts.firefox.com/v1/oauth/token";
const FIREFOX_CLIENT_ID: &str = "ea3ca969f8c6bb0d";

/// Exchange a stored refresh token for a new OAuth access token.
pub fn refresh_token(tokens: &mut SavedTokens) -> Result<(), String> {
    if tokens.refresh_token.trim().is_empty() {
        return Err("Refresh token is missing".to_string());
    }

    let body = serde_json::json!({
        "client_id": FIREFOX_CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": tokens.refresh_token,
    });

    let body =
        serde_json::to_vec(&body).map_err(|e| format!("Failed to serialze OAuth request: {e}"))?;

    let agent = crate::auth::http::agent();

    let response = agent
        .post(FXA_TOKEN_URL)
        .header("Content-Type", "application/json")
        .send(body.as_slice())
        .map_err(|e| format!("OAuth refresh request failed: {e}"))?;

    let status = response.status();

    let response_body = response
        .into_body()
        .read_to_string()
        .map_err(|e| format!("Failed to read OAuth response: {e}"))?;

    if !status.is_success() {
        return Err(format!("OAuth refresh returned HTTP {status}"));
    }

    let refreshed: OAuthTokenResponse =
        serde_json::from_str(&response_body).map_err(|e| format!("Invalid OAuth response {e}"))?;

    if refreshed.access_token.is_empty() || refreshed.expires_in == 0 {
        return Err("OAuth response is missing required token data".to_string());
    }

    // Some refresh response omit refresh_token; preserve the existing one.

    if let Some(refresh_token) = refreshed.refresh_token {
        if !refresh_token.is_empty() {
            tokens.refresh_token = refresh_token;
        }
    }

    tokens.access_token = refreshed.access_token;

    if !refreshed.scope.is_empty() {
        tokens.scope = refreshed.scope;
    }

    tokens.obtained_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?
        .as_secs();

    tokens.expires_in = refreshed.expires_in;

    Ok(())
}

/// Load stored credentials and renew the access token when necessary.
pub fn load_valid_tokens(path: &Path) -> Result<SavedTokens, String> {
    let mut tokens = storage::load_tokens(path)?;

    if tokens.is_expired() {
        refresh_token(&mut tokens)?;
        storage::save_tokens(path, &tokens)?;
    }

    Ok(tokens)
}
