//! Persistent storage for an unfinished Firefox Account login.

use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use crate::auth::signin::LoginResponse;

/// Contains only the information needed to resume authentication.
/// The session token is a secret and must never be logged.
#[derive(Serialize, Deserialize)]
pub struct PendingSession {
    pub uid: String,
    pub session_token: String,
    pub email_verified: bool,
    pub session_verified: bool,
    pub verification_method: Option<String>,
    pub verification_reason: Option<String>,
}
impl PendingSession {
    pub fn from_login(login: &LoginResponse) -> Self {
        Self {
            uid: login.uid.clone(),
            session_token: login.session_token.clone(),
            email_verified: login.email_verified,
            session_verified: login.session_verified,
            verification_method: login.verification_method.clone(),
            verification_reason: login.verification_reason.clone(),
        }
    }

    pub fn into_login(self) -> LoginResponse {
        LoginResponse {
            uid: self.uid,
            session_token: self.session_token,
            key_fetch_token: None,
            email_verified: self.email_verified,
            session_verified: self.session_verified,
            verification_method: self.verification_method,
            verification_reason: self.verification_reason,
            auth_at: None,
        }
    }
}

/// Save the pending session atomically with restrictive permissions.
pub fn save(path: &Path, pending: &PendingSession) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid pending session path")?;

    fs::create_dir_all(parent).map_err(|e| format!("Failed to create auth directory: {e}"))?;

    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("Failed to secure auth directory: {e}"))?;

    let temp_path = parent.join(format!(".pending.{}.tmp", std::process::id()));

    let serialized = serde_json::to_vec(pending)
        .map_err(|e| format!("Failed to serialize pending session: {e}"))?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|e| format!("Failed to create pending file: {e}"))?;

    let result = (|| {
        file.write_all(&serialized)
            .map_err(|e| format!("Failed to write pending session: {e}"))?;

        file.sync_all()
            .map_err(|e| format!("Failed to sync pending session: {e}"))?;

        drop(file);

        fs::rename(&temp_path, path)
            .map_err(|e| format!("Failed to replace pending session: {e}"))?;

        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("Failed to sync auth directory: {e}"))?;

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    result
}

//Load adn validate a pending session
pub fn load(path: &Path) -> Result<PendingSession, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open pending session: {e}"))?;

    let mut contents = Vec::new();

    file.read_to_end(&mut contents)
        .map_err(|e| format!("Failed to read pending session: {e}"))?;

    let pending: PendingSession =
        serde_json::from_slice(&contents).map_err(|e| format!("Invalid pending session: {e}"))?;

    if pending.uid.trim().is_empty() {
        return Err("Pending session has an empty account ID".to_string());
    }

    if pending.session_token.len() != 64
        || !pending.session_token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("Pending session contains an invalid session token".to_string());
    }

    Ok(pending)
}

/// Remove the pending session after successful authentication.
pub fn remove(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Failed to remove pending session: {error}")),
    }
}
