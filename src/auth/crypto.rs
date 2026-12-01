//! Cryptographic helpers for Firefox Account authentication.

use crate::auth::credentials::CredentialFormat;
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

const PROTOCOL_VERSION: &str = "identity.mozilla.com/picl/v1/";

const V1_ITERATIONS: u32 = 1_000;
const V2_ITERATIONS: u32 = 650_000;

const KEY_LENGTH: usize = 32;

/// Derive the FxA authentication password.
pub fn derive_auth_pw(
    email: &str,
    password: &str,
    format: &CredentialFormat,
) -> Result<Vec<u8>, String> {
    let (salt, iterations) = match format {
        CredentialFormat::V1 => (
            format!("{PROTOCOL_VERSION}quickStretch:{email}"),
            V1_ITERATIONS,
        ),

        CredentialFormat::V2 { client_salt } => {
            let prefix = format!("{PROTOCOL_VERSION}quickStretchV2:");

            let salt_value = client_salt
                .strip_prefix(&prefix)
                .ok_or("Invalid FxA V2 clientSalt prefix")?;

            if salt_value.len() != 32
                || !salt_value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("Invalid FxA V2 clientSalt value".to_string());
            }

            (client_salt.clone(), V2_ITERATIONS)
        }
    };

    let mut stretched_password = [0u8; KEY_LENGTH];

    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        iterations,
        &mut stretched_password,
    );

    // Mozilla uses an empty HKDF salt.
    let hkdf = Hkdf::<Sha256>::new(Some(&[]), &stretched_password);

    let mut auth_pw = vec![0u8; KEY_LENGTH];

    hkdf.expand(format!("{PROTOCOL_VERSION}authPW").as_bytes(), &mut auth_pw)
        .map_err(|_| "Failed to derive FxA authentication password".to_string())?;

    Ok(auth_pw)
}

/// Encode authentication data as hexadecimal for the FxA API.
pub fn encode_hex(data: &[u8]) -> String {
    hex::encode(data)
}
