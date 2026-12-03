use base64::{
    Engine as _,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

fn default_limited_bandwidth() -> bool {
    true
}

/// Guardian account entitlement information.
#[derive(Debug, Deserialize)]
pub struct GuardianStatus {
    pub subscribed: bool,
    pub uid: i64,

    #[serde(rename = "maxBytes")]
    pub max_bytes: String,

    #[serde(default = "default_limited_bandwidth")]
    pub limited_bandwidth: bool,
}

/// Quota information returned by Guardian response headers.
#[derive(Debug)]
pub struct GuardianUsage {
    pub unlimited: bool,
    pub max_bytes: Option<u64>,
    pub remaining_bytes: Option<u64>,
    pub reset_at: Option<String>,
}

// Response returned by Guardian's /api/v1/fpn/token endpoint.
#[derive(Deserialize)]
pub struct GuardianProxyPassResponse {
    pub token: String,
}

#[derive(Deserialize)]
struct GuardianProxyPassClaims {
    sub: String,
    aud: String,
    iat: u64,
    nbf: u64,
    exp: u64,
    iss: String,
}

/// Short-lived JWT used to authenticate with the upstream proxy.
///
/// The JWT signature is not verified here. This only validates its structure
/// and timing claims. The upstream proxy validates the actual token.
pub struct GuardianProxyPass {
    pub token: String,
    pub lifetime_secs: u64,
    pub expires_at: u64,
    pub rotate_at: u64,
}

impl GuardianProxyPass {
    pub fn from_response_json(body: &str) -> Result<Self, String> {
        let response: GuardianProxyPassResponse = serde_json::from_str(body)
            .map_err(|_| "Invalid Guardian proxy-pass response".to_string())?;

        let token = response.token;

        let mut segments = token.split('.');
        let header = segments.next().ok_or("Invalid proxy-pass JWT")?;
        let payload = segments.next().ok_or("Invalid proxy-pass JWT")?;
        let signature = segments.next().ok_or("Invalid proxy-pass JWT")?;

        if header.is_empty()
            || payload.is_empty()
            || signature.is_empty()
            || segments.next().is_some()
        {
            return Err("Invalid proxy-pass JWT structure".to_string());
        }

        let decoded_payload = URL_SAFE_NO_PAD
            .decode(payload)
            .or_else(|_| URL_SAFE.decode(payload))
            .map_err(|_| "Invalid proxy-pass JWT encoding".to_string())?;

        let claims: GuardianProxyPassClaims = serde_json::from_slice(&decoded_payload)
            .map_err(|_| "Invalid proxy-pass JWT claims".to_string())?;

        if claims.sub.trim().is_empty()
            || claims.aud.trim().is_empty()
            || claims.iss.trim().is_empty()
            || claims.iat == 0
            || claims.exp <= claims.nbf
        {
            return Err("Invalid proxy-pass JWT claims".to_string());
        }

        let lifetime_secs = claims.exp - claims.nbf;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "System clock error".to_string())?
            .as_secs();

        // Guardian's JWT timestamps can differ slightly from the local clock.
        // Anchor the local rotation schedule to the moment the pass was received.
        let expires_at = now.saturating_add(lifetime_secs);

        // Firefox rotates the pass two minutes before its expected expiration.
        // Keep a minimum one-second delay to avoid a tight retry loop.
        let rotate_after = lifetime_secs.saturating_sub(120).max(1);
        let rotate_at = now.saturating_add(rotate_after);

        Ok(Self {
            token,
            lifetime_secs,
            expires_at,
            rotate_at,
        })
    }

    pub fn is_expired(&self) -> bool {
        current_unix_time() >= self.expires_at
    }

    pub fn should_rotate(&self) -> bool {
        current_unix_time() >= self.rotate_at
    }
}

fn current_unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(u64::MAX)
}
