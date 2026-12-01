//! OAuth token exchange for Firefox Accounts.
//! Exchanges a verified FxA session token for offline OAuth credentials.
use crate::auth::{
    models::{OAuthTokenResponse, SavedTokens},
    signin::LoginResponse,
};

use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

const FXA_OAUTH_URL: &str = "https://api.accounts.firefox.com/v1/oauth/token";

const FIREFOX_CLIENT_ID: &str = "ea3ca969f8c6bb0d";

const VPN_SCOPE: &str = "profile https://identity.mozilla.com/apps/vpn";

pub fn exchange_session(login: &LoginResponse) -> Result<SavedTokens, String> {
    if !login.email_verified {
        return Err("Firefox Account email is not verified".to_string());
    }

    if !login.session_verified {
        return Err(format!(
            "Firefox Account session requires verification: {:?}",
            login.verification_method
        ));
    }

    if login.session_token.len() != 64
        || !login.session_token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("Invalid session token format".to_string());
    }

    let body = json!({
        "client_id": FIREFOX_CLIENT_ID,
        "grant_type": "fxa-credentials",
        "scope": VPN_SCOPE,
        "access_type": "offline",
    });

    let body =
        serde_json::to_vec(&body).map_err(|e| format!("Failed to serialize OAuth request: {e}"))?;

    let agent = crate::auth::http::agent();

    let authorization = format!("Bearer fxs_{}", login.session_token);

    let response = agent
        .post(FXA_OAUTH_URL)
        .header("Authorization", &authorization)
        .header("Content-Type", "application/json")
        .send(body.as_slice())
        .map_err(|e| format!("OAuth token exchange failed: {e}"))?;

    let status = response.status();

    let response_body = response
        .into_body()
        .read_to_string()
        .map_err(|e| format!("Failed to read OAuth response: {e}"))?;

    if !status.is_success() {
        let error: serde_json::Value =
            serde_json::from_str(&response_body).unwrap_or(serde_json::Value::Null);

        let errno = error.get("errno").and_then(serde_json::Value::as_u64);

        return Err(match errno {
            Some(errno) => {
                format!("OAuth exchange failed: HTTP {status}, errno {errno}")
            }
            None => format!("OAuth exchange failed: HTTP {status}"),
        });
    }

    let token_response: OAuthTokenResponse =
        serde_json::from_str(&response_body).map_err(|e| format!("Invalid OAuth response: {e}"))?;

    if token_response.access_token.is_empty() {
        return Err("OAuth response contains no access token".to_string());
    }

    let refresh_token = token_response
        .refresh_token
        .filter(|token| !token.is_empty())
        .ok_or("OAuth response contains no refresh token")?;

    if token_response.expires_in == 0 {
        return Err("OAuth response contains an invalid token lifetime".to_string());
    }

    let obtained_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?
        .as_secs();

    Ok(SavedTokens {
        access_token: token_response.access_token,
        refresh_token,
        scope: token_response.scope,
        obtained_at,
        expires_in: token_response.expires_in,
    })
}
