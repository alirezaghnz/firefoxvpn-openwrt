use crate::guardian::models::{GuardianProxyPass, GuardianStatus};

const GUARDIAN_BASE_URL: &str = "https://vpn.mozilla.org";

// Treat HTTP error responses as normal responses so their status and body
// remain accessible for API-level error handling.
fn guardian_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent()
}

pub fn check_connectivity() {
    println!("Connecting to Mozilla Guardian...");

    let agent = guardian_agent();

    match agent.get(GUARDIAN_BASE_URL).call() {
        Ok(response) => {
            println!("HTTPS connection successful.");
            println!("HTTP status: {}", response.status());

            match response.into_body().read_to_string() {
                Ok(body) if !body.is_empty() => {
                    println!("Response body:\n{body}");
                }
                Ok(_) => {
                    println!("Response body is empty.");
                }
                Err(error) => {
                    eprintln!("Failed to read response: {error}");
                }
            }
        }

        Err(error) => {
            eprintln!("Guardian connection failed: {error}");
        }
    }
}

// Fetch the authenticated user's Guardian subscription status.
pub fn fetch_status(access_token: &str) -> Result<GuardianStatus, String> {
    let agent = guardian_agent();

    let url = format!("{GUARDIAN_BASE_URL}/api/v1/fpn/status");

    // Guardian requires a valid OAuth access token for this endpoint.
    let response = agent
        .get(&url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Content-Type", "application/json")
        .header("Cache-Control", "max-age=0")
        .call()
        .map_err(|error| format!("Guardian request failed: {error}"))?;

    let status = response.status();

    let body = response
        .into_body()
        .read_to_string()
        .map_err(|error| format!("Failed to read response: {error}"))?;

    if !status.is_success() {
        return Err(format!("Guardian returned HTTP {status}: {body}"));
    }

    // Convert the JSON response into the strongly typed status model.
    serde_json::from_str::<GuardianStatus>(&body)
        .map_err(|error| format!("Invalid Guardian response: {error}"))
}

/// Fetch the authenticated user's proxy pass from Guardian.
pub fn fetch_proxy_pass(access_token: &str) -> Result<GuardianProxyPass, String> {
    let agent = guardian_agent();

    let url = format!("{GUARDIAN_BASE_URL}/api/v1/fpn/token");

    let response = agent
        .get(&url)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("Accept", "application/json")
        .call()
        .map_err(|error| format!("Guardian proxy-pass request failed: {error}"))?;

    let status = response.status();

    let body = response
        .into_body()
        .read_to_string()
        .map_err(|error| format!("Failed to read Guardian response: {error}"))?;

    if !status.is_success() {
        return Err(format!(
            "Guardian proxy-pass request returned HTTP {status}: {body}"
        ));
    }

    serde_json::from_str::<GuardianProxyPass>(&body)
        .map_err(|error| format!("Invalid Guardian proxy-pass response: {error}"))
}
