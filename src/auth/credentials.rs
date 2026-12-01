use serde_json::{Value, json};

const FXA_BASE_URL: &str = "https://api.accounts.firefox.com/v1";

#[derive(Debug)]
pub enum CredentialFormat {
    V1,
    V2 { client_salt: String },
}

/// Detect the credential format associated with an email address.
pub fn check_credential_format(email: &str) -> Result<CredentialFormat, String> {
    let email = email.trim();

    if email.is_empty() || email.len() > 256 {
        return Err("Invalid email address".to_string());
    }

    let agent = crate::auth::http::agent();

    let body = json!({
        "email": email,
    });

    let body =
        serde_json::to_vec(&body).map_err(|e| format!("Failed to serialize request: {e}"))?;

    let response = agent
        .post(&format!("{FXA_BASE_URL}/account/credentials/status"))
        .header("Content-Type", "application/json")
        .send(body.as_slice())
        .map_err(|e| format!("Credential status request failed: {e}"))?;

    let status = response.status();

    let response_body = response
        .into_body()
        .read_to_string()
        .map_err(|e| format!("Failed to read response: {e}"))?;

    if !status.is_success() {
        let error: Value = serde_json::from_str(&response_body).unwrap_or(Value::Null);

        let errno = error.get("errno").and_then(Value::as_u64);

        return Err(match errno {
            Some(errno) => {
                format!("FxA credential status failed: HTTP {status}, errno {errno}")
            }
            None => {
                format!("FxA credential status failed: HTTP {status}")
            }
        });
    }

    let result: Value = serde_json::from_str(&response_body)
        .map_err(|e| format!("Invalid credential status response: {e}"))?;

    match result.get("clientSalt") {
        Some(Value::String(client_salt)) if !client_salt.is_empty() => Ok(CredentialFormat::V2 {
            client_salt: client_salt.clone(),
        }),

        Some(Value::Null) | None => Ok(CredentialFormat::V1),

        _ => Err("Unexpected clientSalt format in FxA response".to_string()),
    }
}
