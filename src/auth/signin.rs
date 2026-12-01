//! Firefox Account sign-in.
//!
//! Authenticates an account and obtains a session token.

use serde::Deserialize;
use serde_json::json;

const FXA_LOGIN_URL: &str = "https://api.accounts.firefox.com/v1/account/login";

#[derive(Deserialize)]
pub struct LoginResponse {
    pub uid: String,

    #[serde(rename = "sessionToken")]
    pub session_token: String,

    #[serde(rename = "keyFetchToken")]
    pub key_fetch_token: Option<String>,

    #[serde(rename = "emailVerified", default)]
    pub email_verified: bool,

    #[serde(rename = "sessionVerified", default)]
    pub session_verified: bool,

    #[serde(rename = "verificationMethod")]
    pub verification_method: Option<String>,

    #[serde(rename = "verificationReason")]
    pub verification_reason: Option<String>,

    #[serde(rename = "authAt")]
    pub auth_at: Option<u64>,
}

/// Login using the server-selected verification method.
pub fn login(email: &str, auth_pw_hex: &str) -> Result<LoginResponse, String> {
    login_with_method(email, auth_pw_hex, None)
}

/// Login with an optional verification method.
pub fn login_with_method(
    email: &str,
    auth_pw_hex: &str,
    verification_method: Option<&str>,
) -> Result<LoginResponse, String> {
    let email = email.trim();

    if email.is_empty() || email.len() > 255 {
        return Err("Invalid email address".to_string());
    }

    if auth_pw_hex.len() != 64 || !auth_pw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid authPW format".to_string());
    }

    if let Some(method) = verification_method {
        let supported = [
            "email",
            "email-otp",
            "email-2fa",
            "email-captcha",
            "totp-2fa",
        ];

        if !supported.contains(&method) {
            return Err("Unsupported verification method".to_string());
        }
    }

    let agent = crate::auth::http::agent();

    let mut body = json!({
        "email": email,
        "authPW": auth_pw_hex,
        "reason": "login",
        "service": "vpn",
    });

    if let Some(method) = verification_method {
        body["verificationMethod"] = json!(method);
    }

    let body =
        serde_json::to_vec(&body).map_err(|e| format!("Failed to serialize login request: {e}"))?;

    let response = agent
        .post(FXA_LOGIN_URL)
        .header("Content-Type", "application/json")
        .send(body.as_slice())
        .map_err(|e| format!("FxA login request failed: {e}"))?;

    let status = response.status();

    let diagnostic_headers = [
        "server",
        "via",
        "content-type",
        "content-length",
        "date",
        "retry-after",
        "x-request-id",
        "x-correlation-id",
        "x-served-by",
        "x-cache",
        "x-cache-hits",
        "cf-ray",
        "x-timer",
        "x-amz-cf-id",
        "x-fastly-request-id",
    ];

    let header_summary = diagnostic_headers
        .iter()
        .filter_map(|name| {
            response
                .headers()
                .get(*name)
                .map(|value| format!("{name}: {}", value.to_str().unwrap_or("<non-text>")))
        })
        .collect::<Vec<_>>()
        .join("; ");

    let response_body = response
        .into_body()
        .read_to_string()
        .map_err(|e| format!("Failed to read login response: {e}"))?;
    if !status.is_success() {
        let parsed = serde_json::from_str::<serde_json::Value>(&response_body);

        // Special diagnostics for HTTP 406.
        if status.as_u16() == 406 {
            let body = response_body.trim();

            let detail = match &parsed {
                Ok(error) => match error.get("errno").and_then(serde_json::Value::as_u64) {
                    Some(errno) => format!("JSON error, errno {errno}"),
                    None => "JSON response without errno".to_string(),
                },

                Err(_) if body.is_empty() => {
                    "empty response body; possible edge/CDN rejection".to_string()
                }

                Err(_)
                    if body.to_ascii_lowercase().starts_with("<!doctype html")
                        || body.to_ascii_lowercase().starts_with("<html") =>
                {
                    "HTML response; possible browser verification challenge".to_string()
                }

                Err(_) => "non-JSON response; possible edge/CDN rejection".to_string(),
            };

            return Err(format!(
                "FxA login rejected: HTTP 406 Not Acceptable ({detail}). Response headers: {}",
                if header_summary.is_empty() {
                    "No diagnostic headers available"
                } else {
                    &header_summary
                }
            ));
        }

        let errno = parsed
            .ok()
            .and_then(|error| error.get("errno").and_then(serde_json::Value::as_u64));

        return Err(match errno {
            Some(errno) => {
                format!("FxA login failed: HTTP {status}, errno {errno}")
            }
            None => format!("FxA login failed: HTTP {status}"),
        });
    }

    let result: LoginResponse = serde_json::from_str(&response_body)
        .map_err(|e| format!("Invalid FxA login response: {e}"))?;

    if result.session_token.len() != 64
        || !result.session_token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("FxA returned an invalid session token".to_string());
    }

    Ok(result)
}
