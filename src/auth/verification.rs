//! Firefox Account session verification.
//! Supports email verification codes, TOTP verification,
//! and checking the current session verification state.
use serde::Deserialize;
use serde_json::json;

const FXA_BASE_URL: &str = "https://api.accounts.firefox.com/v1";

#[derive(Deserialize)]
pub struct SessionStatus {
    pub state: Option<String>,
    pub details: SessionDetails,
}

#[derive(Deserialize, Default)]
pub struct SessionDetails {
    #[serde(rename = "accountEmailVerified")]
    pub account_email_verified: Option<bool>,

    #[serde(rename = "sessionVerified")]
    pub session_verified: Option<bool>,

    #[serde(rename = "sessionVerificationMethod")]
    pub session_verification_method: Option<String>,

    #[serde(rename = "sessionVerificationMeetsMinimumAAL")]
    pub session_verification_meets_minimum_aal: Option<bool>,
}

/// Validate a Firefox Account session token.
fn validate_session_token(token: &str) -> Result<(), String> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid session token format".to_string());
    }

    Ok(())
}

fn post_session(token: &str, endpoint: &str, body: serde_json::Value) -> Result<(), String> {
    validate_session_token(token)?;

    let agent = crate::auth::http::agent();

    let body =
        serde_json::to_vec(&body).map_err(|e| format!("Failed to serialize request: {e}"))?;

    let authorization = format!("Bearer fxs_{token}");
    let url = format!("{FXA_BASE_URL}/{endpoint}");

    let response = agent
        .post(&url)
        .header("Authorization", &authorization)
        .header("Content-Type", "application/json")
        .send(body.as_slice())
        .map_err(|e| format!("Verification request failed: {e}"))?;

    let status = response.status();

    let response_body = response
        .into_body()
        .read_to_string()
        .map_err(|e| format!("Failed to read response: {e}"))?;

    if !status.is_success() {
        let error: serde_json::Value =
            serde_json::from_str(&response_body).unwrap_or(serde_json::Value::Null);

        let errno = error.get("errno").and_then(serde_json::Value::as_u64);

        return Err(match errno {
            Some(errno) => {
                format!("Verification failed: HTTP {status}, errno {errno}")
            }
            None => format!("Verification failed: HTTP {status}"),
        });
    }

    Ok(())
}

/// Verify a session using an email verification code.
pub fn verify_email_code(token: &str, code: &str) -> Result<(), String> {
    let code = code.trim();

    if code.is_empty() || code.len() > 32 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid email verification code".to_string());
    }

    post_session(
        token,
        "session/verify_code",
        json!({
            "code": code,
            "service": "vpn",
        }),
    )
}

/// Verify a session using a TOTP authenticator code.
pub fn verify_totp_code(token: &str, code: &str) -> Result<(), String> {
    let code = code.trim();

    if code.is_empty() || code.len() > 32 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid TOTP code".to_string());
    }

    post_session(
        token,
        "session/verify/totp",
        json!({
            "code": code,
            "service": "vpn",
        }),
    )
}

/// Retrieve the current session verification state.
pub fn fetch_session_status(token: &str) -> Result<SessionStatus, String> {
    validate_session_token(token)?;

    let agent = crate::auth::http::agent();

    let authorization = format!("Bearer fxs_{token}");

    let response = agent
        .get(&format!("{FXA_BASE_URL}/session/status"))
        .header("Authorization", &authorization)
        .call()
        .map_err(|e| format!("Session status request failed: {e}"))?;

    let status = response.status();

    let body = response
        .into_body()
        .read_to_string()
        .map_err(|e| format!("Failed to read session status: {e}"))?;

    if !status.is_success() {
        return Err(format!("Session status returned HTTP {status}"));
    }

    serde_json::from_str(&body).map_err(|e| format!("Invalid session status response: {e}"))
}
