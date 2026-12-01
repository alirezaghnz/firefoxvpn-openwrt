//! Persistent storage for authentication credentials.
//!
//! Handles secure file permissions and token serialization.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use crate::auth::models::SavedTokens;

pub fn save_tokens(path: &Path, tokens: &SavedTokens) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid token path")?;

    fs::create_dir_all(parent).map_err(|e| format!("Failed to create auth directory: {e}"))?;

    //Restrict access to the credential directory to root.

    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("Failed to secure auth directory: {e}"))?;

    let temp_path = parent.join(format!(".tokens.{}.tmp", std::process::id()));

    let serialized =
        serde_json::to_vec(tokens).map_err(|e| format!("Failed to serialized tokens: {e}"))?;

    //Create a private temp file before automatically replacing the old one.

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|e| format!("Failed to create temp token file: {e}"))?;

    let result = (|| {
        file.write_all(&serialized)
            .map_err(|e| format!("Failed to write tokens: {e}"))?;

        file.sync_all()
            .map_err(|e| format!("Failed to sync token file: {e}"))?;

        drop(file);

        fs::rename(&temp_path, path).map_err(|e| format!("Failed to replace token file: {e}"))?;

        // Persist the directory entnry update where supported.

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

pub fn load_tokens(path: &Path) -> Result<SavedTokens, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open token file:  {e}"))?;

    let mut contents = Vec::new();

    file.read_to_end(&mut contents)
        .map_err(|e| format!("Failed to read token file: {e}"))?;

    let tokens: SavedTokens =
        serde_json::from_slice(&contents).map_err(|e| format!("Invalid token file: {e}"))?;

    if tokens.refresh_token.trim().is_empty() {
        return Err("Stored refresh token is empty".to_string());
    }

    Ok(tokens)
}

/// Remove locally stored OAuth tokens.
pub fn remove_tokens(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Failed to remove token file: {error}")),
    }
}
