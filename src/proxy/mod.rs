pub mod context;
pub mod http2;
pub mod service;
pub mod socks5;
pub mod tunnel;
pub mod udp;

use std::{future::Future, io, path::PathBuf, pin::Pin, sync::Arc};

use context::ProxyContext;
use service::ProxyService;

/// Start the SOCKS5 proxy using its own shared ProxyContext.
pub fn start(token_path: PathBuf, country_code: &str) -> io::Result<()> {
    let country_code = country_code.to_string();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let service = ProxyService::new(token_path, &country_code).map_err(io::Error::other)?;
        let context = ProxyContext::connect(Arc::new(service))
            .await
            .map_err(io::Error::other)?;

        log::info!("Starting SOCKS5 proxy listener");
        socks5::run_listener("192.168.77.1:1080", Arc::new(context)).await
    })
}

/// Start SOCKS5 and TUN using the same ProxyContext and Tokio runtime.
pub fn start_with_tun(token_path: PathBuf, country_code: &str) -> io::Result<()> {
    start_tunnel_mode(token_path, country_code, true)
}

/// Start only the userspace TUN stack. No SOCKS5 socket is opened.
pub fn start_tun_only(token_path: PathBuf, country_code: &str) -> io::Result<()> {
    start_tunnel_mode(token_path, country_code, false)
}

fn start_tunnel_mode(
    token_path: PathBuf,
    country_code: &str,
    include_socks5: bool,
) -> io::Result<()> {
    let country_code = country_code.to_string();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let service = ProxyService::new(token_path, &country_code).map_err(io::Error::other)?;
        let context = Arc::new(
            ProxyContext::connect(Arc::new(service))
                .await
                .map_err(io::Error::other)?,
        );

        let mode = if include_socks5 {
            "SOCKS5 + TUN"
        } else {
            "TUN-only"
        };
        log::info!("Starting {mode} mode");

        let run: Pin<Box<dyn Future<Output = io::Result<()>>>> = if include_socks5 {
            let socks5_context = Arc::clone(&context);
            let tun_context = Arc::clone(&context);
            Box::pin(async move {
                let socks5 = socks5::run_listener("192.168.77.1:1080", socks5_context);
                let tun = crate::tun::stack::run_proxy_stack("fvpntun0", tun_context);
                tokio::try_join!(socks5, tun)?;
                Ok(())
            })
        } else {
            Box::pin(crate::tun::stack::run_proxy_stack("fvpntun0", context))
        };

        wait_for_shutdown(run).await
    })
}

async fn wait_for_shutdown(
    mut run: Pin<Box<dyn Future<Output = io::Result<()>>>>,
) -> io::Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    log::info!("VPN service is running; waiting for shutdown");

    tokio::select! {
        result = &mut run => result?,
        _ = terminate.recv() => log::info!("Received SIGTERM; shutting down"),
        result = tokio::signal::ctrl_c() => {
            result?;
            log::info!("Received SIGINT; shutting down");
        }
    }

    log::info!("VPN service stopped");
    Ok(())
}
