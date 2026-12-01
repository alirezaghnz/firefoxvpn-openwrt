use crate::config::RoutingPolicy;
use std::{error::Error, fs, io, path::Path};

pub fn load_policy(path: &Path) -> Result<RoutingPolicy, Box<dyn Error>> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,

        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(RoutingPolicy::default());
        }

        Err(error) => return Err(error.into()),
    };

    let policy = toml::from_str(&contents)?;

    Ok(policy)
}

pub fn save_policy(path: &Path, policy: &RoutingPolicy) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let contents = toml::to_string_pretty(policy)?;

    fs::write(path, contents)?;

    Ok(())
}
