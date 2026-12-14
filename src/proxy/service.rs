use std::path::PathBuf;

use crate::{
    auth::manager::AuthManager,
    guardian::pass_manager::ProxyPassManager,
    serverlist::{client as serverlist_client, models::SelectedServer},
};

/// Shared service state for the local SOCKS5 proxy.
pub struct ProxyService {
    auth: AuthManager,
    proxy_pass: ProxyPassManager,
    server: SelectedServer,
}

impl ProxyService {
    /// Start authentication, Guardian Proxy Pass management,
    /// and select a Fastly server for the requested country.
    pub fn new(token_path: PathBuf, country_code: &str) -> Result<Self, String> {
        // Start OAuth token maintenance.
        let auth = AuthManager::start(token_path)?;

        auth.check_access_token()?;

        // Start Guardian Proxy Pass management.
        let proxy_pass = ProxyPassManager::start(auth.clone())?;

        // Fetch the available VPN servers.
        let server_list = serverlist_client::fetch_server_list()?;

        // Select a server in the requested country.
        let server = serverlist_client::select_server(&server_list, country_code)?;

        log::info!(
            "Selected proxy server: {} ({})",
            server.hostname,
            server.country_code
        );

        Ok(Self {
            auth,
            proxy_pass,
            server,
        })
    }

    /// Return a valid Firefox Account access token.
    pub fn access_token(&self) -> Result<String, String> {
        self.auth.access_token()
    }

    /// Return the current valid Guardian Proxy Pass.
    pub fn proxy_pass_token(&self) -> Result<String, String> {
        self.proxy_pass.token()
    }

    /// Return the selected Fastly server.
    pub fn server(&self) -> &SelectedServer {
        &self.server
    }
}
