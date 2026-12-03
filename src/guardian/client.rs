use crate::guardian::models::{GuardianProxyPass, GuardianStatus, GuardianUsage};

const GUARDIAN_BASE_URL: &str = "https://vpn.mozilla.org";

// Treat HTTP error responses as normal responses so their status and body
// remain accessible for API-level error handling.
fn guardian_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent()
}

fn guardian_status_error(status: u16) -> String {
    match status {
        401 => "Guardian rejected the Firefox Account access token".to_string(),
        403 => "Guardian reports that this account has no proxy entitlement".to_string(),
        404 => "Guardian entitlement was not found".to_string(),
        429 => "Guardian proxy quota has been exhausted".to_string(),
        451 => "Guardian service is unavailable in this region".to_string(),
        500..=599 => format!("Guardian server error: HTTP {status}"),
        _ => format!("Unexpected Guardian response: HTTP {status}"),
    }
}

fn sanitize_error_body(body: &str) -> String {
    let sanitized: String = body
        .chars()
        .map(|ch| {
            if ch.is_control() && ch != '\n' && ch != '\t' {
                ' '
            } else {
                ch
            }
        })
        .take(2048)
        .collect();

    if sanitized.trim().is_empty() {
        "<empty>".to_string()
    } else {
        sanitized
    }
}

/// Check HTTPS connectivity to the Guardian service.
pub fn check_connectivity() {
    println!("Connecting to Mozilla Guardian...");

    match guardian_agent().get(GUARDIAN_BASE_URL).call() {
        Ok(response) => {
            println!("HTTPS connection successful.");
            println!("HTTP status: {}", response.status());
        }
        Err(error) => {
            eprintln!("Guardian connection failed: {error}");
        }
    }
}

/// Activate the current Firefox Account with Guardian.
/// Activate the current Firefox Account with Guardian.
pub fn activate(access_token: &str) -> Result<GuardianStatus, String> {
    if access_token.trim().is_empty() {
        return Err("Firefox Account access token is missing".to_string());
    }

    let url = format!("{GUARDIAN_BASE_URL}/api/v1/fpn/activate");

    let response = guardian_agent()
        .post(&url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Content-Type", "application/json")
        .send_empty()
        .map_err(|error| format!("Guardian activation request failed: {error}"))?;

    // Capture status before consuming the response.
    let status_code = response.status().as_u16();
    let is_success = response.status().is_success();

    if !is_success {
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unknown")
            .to_owned();

        let body = response
            .into_body()
            .read_to_string()
            .unwrap_or_else(|_| "<failed to read response body>".to_string());

        return Err(format!(
            "Guardian activation failed: HTTP {status_code}\n\
             Content-Type: {content_type}\n\
             Response Body: {}",
            sanitize_error_body(&body)
        ));
    }

    let body = response
        .into_body()
        .read_to_string()
        .map_err(|_| "Failed to read Guardian activation response".to_string())?;

    serde_json::from_str::<GuardianStatus>(&body)
        .map_err(|_| "Invalid Guardian activation response".to_string())
}

// Fetch the authenticated user's Guardian subscription status.
/// Fetch the authenticated user's Guardian subscription status.
pub fn fetch_status(access_token: &str) -> Result<GuardianStatus, String> {
    if access_token.trim().is_empty() {
        return Err("Firefox Account access token is missing".to_string());
    }

    let url = format!("{GUARDIAN_BASE_URL}/api/v1/fpn/status");

    let response = guardian_agent()
        .get(&url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Content-Type", "application/json")
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|error| format!("Guardian status request failed: {error}"))?;

    let status_code = response.status().as_u16();
    let is_success = response.status().is_success();

    if !is_success {
        // Copy header values into owned Strings before consuming response.
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unknown")
            .to_owned();

        let request_id = response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unavailable")
            .to_owned();

        let www_authenticate = response
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unavailable")
            .to_owned();

        let body = response
            .into_body()
            .read_to_string()
            .unwrap_or_else(|_| "<failed to read response body>".to_string());

        return Err(format!(
            "Guardian status request failed: HTTP {status_code}\n\
             Reason: {}\n\
             Content-Type: {content_type}\n\
             Request-ID: {request_id}\n\
             WWW-Authenticate: {www_authenticate}\n\
             Response Body: {}",
            guardian_status_error(status_code),
            sanitize_error_body(&body)
        ));
    }

    let body = response
        .into_body()
        .read_to_string()
        .map_err(|_| "Failed to read Guardian status response".to_string())?;

    serde_json::from_str::<GuardianStatus>(&body)
        .map_err(|_| "Invalid Guardian status response".to_string())
}

/// Fetch a new proxy-pass JWT from Guardian.
pub fn fetch_proxy_pass(access_token: &str) -> Result<GuardianProxyPass, String> {
    if access_token.trim().is_empty() {
        return Err("Firefox Account access token is missing".to_string());
    }

    let url = format!("{GUARDIAN_BASE_URL}/api/v1/fpn/token");

    let response = guardian_agent()
        .get(&url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|error| format!("Guardian proxy-pass request failed: {error}"))?;

    let status = response.status();

    if !status.is_success() {
        return Err(format!(
            "Guardian proxy-pass request failed: {}",
            guardian_status_error(status.as_u16())
        ));
    }

    let body = response
        .into_body()
        .read_to_string()
        .map_err(|_| "Failed to read Guardian proxy-pass response".to_string())?;

    GuardianProxyPass::from_response_json(&body)
}

pub fn fetch_usage(access_token: &str) -> Result<GuardianUsage, String> {
    if access_token.trim().is_empty() {
        return Err("Firefox acc access token is missing".to_string());
    }

    let url = format!("{GUARDIAN_BASE_URL}/api/v1/fpn/token");

    let response = guardian_agent()
        .head(&url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Content-Type", "application/json")
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|error| format!("Guardian usage request failed: {error}"))?;

    let status = response.status();

    if !status.is_success() {
        return Err(format!(
            "Guardian usage request failed: {}",
            guardian_status_error(status.as_u16())
        ));
    }

    let unlimited = response
        .headers()
        .get("X-Quota-Unlimited")
        .and_then(|value| value.to_str().ok())
        == Some("true");

    if unlimited {
        return Ok(GuardianUsage {
            unlimited: true,
            max_bytes: None,
            remaining_bytes: None,
            reset_at: None,
        });
    }

    let max_bytes = response
        .headers()
        .get("X-Quota-Limit")
        .and_then(|value| value.to_str().ok())
        .ok_or("Guardian omitted X-Quota-Limit")?
        .parse::<u64>()
        .map_err(|_| "Invalid X-Quota-Limit header")?;

    let remaining_bytes = response
        .headers()
        .get("X-Quota-Remaining")
        .and_then(|value| value.to_str().ok())
        .ok_or("Guardian omitted X-Quota-Remaining")?
        .parse::<u64>()
        .map_err(|_| "Invalid X-Quota-Remaining header")?;

    let reset_at = response
        .headers()
        .get("X-Quota-Reset")
        .and_then(|value| value.to_str().ok())
        .ok_or("Guardian omitted X-Quota-Reset")?
        .to_string();

    if remaining_bytes > max_bytes {
        return Err("Guardian returned inconsistent quota values".to_string());
    }

    Ok(GuardianUsage {
        unlimited: false,
        max_bytes: Some(max_bytes),
        remaining_bytes: Some(remaining_bytes),
        reset_at: Some(reset_at),
    })
}
