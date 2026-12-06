pub mod http2;
pub mod service;
pub mod socks5;
pub mod tunnel;
pub mod udp;

use std::{io, path::PathBuf};

pub fn start(token_path: PathBuf, country_code: &str) -> io::Result<()> {
    // Start shared authentication and VPN service management.
    let service = service::ProxyService::new(token_path, country_code).map_err(io::Error::other)?;

    let service = std::sync::Arc::new(service);
    println!("Firefox Account authentication is ready.");
    println!("Starting SOCKS5 proxy on 192.168.77.1:1080");

    // Keep ProxyService alive while the listener is running.
    socks5::start_listener("192.168.77.1:1080", service)
}
