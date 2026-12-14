use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tokio::{
    net::lookup_host,
    sync::{Mutex as AsyncMutex, RwLock},
};

use crate::{
    proxy::{
        http2::{Http2SessionManager, Http2Tunnel},
        service::ProxyService,
        udp::session::{UdpHttp2Session, UdpHttp2Tunnel},
    },
    tun::route::{DefaultRouteGuard, RouteManager},
};

const UDP_RECONNECT_COOLDOWN: Duration = Duration::from_secs(2);
const UDP_SESSION_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_DESTINATION_RETRY_COOLDOWN: Duration = Duration::from_secs(10);
const MAX_UDP_DESTINATION_FAILURES: usize = 64;

/// Shared context for all VPN traffic flows.
pub struct ProxyContext {
    service: Arc<ProxyService>,
    session_manager: Arc<Http2SessionManager>,
    udp_session: RwLock<Option<Arc<UdpHttp2Session>>>,
    udp_reconnect_lock: AsyncMutex<()>,
    udp_retry_after: Mutex<Option<Instant>>,
    // Avoid sending a new CONNECT-UDP request for every packet when the
    // remote proxy repeatedly rejects the same destination.
    udp_destination_retry_after: Mutex<HashMap<(String, u16), Instant>>,

    // Keep the selected proxy endpoint pinned to its resolved IPv4 address.
    // This prevents reconnect attempts from following the TUN default route.
    proxy_host: String,
    proxy_port: u16,
    proxy_addr: SocketAddr,

    // All resolved IPv4 addresses of the selected VPN endpoint.
    proxy_addrs: Vec<SocketAddr>,
    // Keeps WAN routes alive for the lifetime of ProxyContext.
    // This field is intentionally last so sessions are dropped first.
    _route_manager: RouteManager,
}

impl ProxyContext {
    /// Resolve the VPN endpoint and establish TCP/UDP HTTP/2 sessions.
    pub async fn connect(service: Arc<ProxyService>) -> Result<Self, String> {
        let proxy_host = service.server().hostname.clone();
        let proxy_port = service.server().port;

        // Resolve the hostname before any default-route modification.
        let resolved = tokio::time::timeout(
            Duration::from_secs(10),
            lookup_host((proxy_host.as_str(), proxy_port)),
        )
        .await
        .map_err(|_| "VPN endpoint DNS lookup timed out".to_string())?
        .map_err(|error| format!("VPN endpoint DNS lookup failed: {error}"))?;

        // Keep the proxy endpoint on IPv4 for now. The destination traffic
        // carried inside CONNECT / CONNECT-UDP may independently be IPv4 or IPv6.
        let mut proxy_addrs: Vec<SocketAddr> = resolved.filter(SocketAddr::is_ipv4).collect();
        proxy_addrs.sort_unstable();
        proxy_addrs.dedup();

        if proxy_addrs.is_empty() {
            return Err(format!(
                "No IPv4 address found for VPN endpoint {proxy_host}"
            ));
        }

        let proxy_addr = proxy_addrs[0];

        let mut route_manager = RouteManager::discover()
            .map_err(|error| format!("WAN route discovery failed: {error}"))?;
        route_manager
            .ensure_proxy_routes(&proxy_addrs)
            .map_err(|error| format!("Fastly WAN route setup failed: {error}"))?;

        log::info!("WAN exception routes for the proxy endpoint are ready");
        log::info!(
            "VPN endpoint resolved to {} IPv4 address(es); using {}",
            proxy_addrs.len(),
            proxy_addr
        );

        // Establish the shared TCP CONNECT session.
        let session_manager =
            Arc::new(Http2SessionManager::connect(&proxy_host, proxy_addr).await?);

        // UDP is optional during startup. A later UDP flow will attempt a
        // bounded reconnect if this initial dedicated session is unavailable.
        let udp_session = match tokio::time::timeout(
            UDP_SESSION_CONNECT_TIMEOUT,
            UdpHttp2Session::connect(&proxy_host, proxy_port, proxy_addr),
        )
        .await
        {
            Ok(Ok(session)) => Some(Arc::new(session)),
            Ok(Err(error)) => {
                log::warn!(
                    "Initial UDP HTTP/2 session unavailable; UDP will retry on demand: {error}"
                );
                None
            }
            Err(_) => {
                log::warn!(
                    "Initial UDP HTTP/2 session connection timed out; UDP will retry on demand"
                );
                None
            }
        };

        log::info!("Shared proxy context initialized");

        Ok(Self {
            service,
            session_manager,
            udp_session: RwLock::new(udp_session),
            udp_reconnect_lock: AsyncMutex::new(()),
            udp_retry_after: Mutex::new(None),
            udp_destination_retry_after: Mutex::new(HashMap::new()),
            proxy_host,
            proxy_port,
            proxy_addr,
            proxy_addrs,
            _route_manager: route_manager,
        })
    }

    pub async fn open_tunnel(&self, target_authority: &str) -> Result<Http2Tunnel, String> {
        let proxy_pass = self.service.proxy_pass_token()?;
        self.session_manager
            .open_tunnel(target_authority, &proxy_pass)
            .await
    }

    /// Open CONNECT-UDP, recreating the dedicated HTTP/2 session when its
    /// connection has died. Reconnect attempts are serialized and rate-limited.
    pub async fn open_udp_tunnel(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<UdpHttp2Tunnel, String> {
        let key = (target_host.to_ascii_lowercase(), target_port);
        {
            let mut failures = self
                .udp_destination_retry_after
                .lock()
                .map_err(|_| "UDP destination retry-cache lock is poisoned".to_string())?;
            let now = Instant::now();
            failures.retain(|_, deadline| *deadline > now);
            if let Some(deadline) = failures.get(&key) {
                let remaining = deadline.saturating_duration_since(now);
                return Err(format!(
                    "CONNECT-UDP for this destination is temporarily suppressed; retry in {:.1}s",
                    remaining.as_secs_f32()
                ));
            }
        }

        let result = self.open_udp_tunnel_inner(target_host, target_port).await;
        if let Err(error) = &result {
            log::warn!("CONNECT-UDP failed for {target_host}:{target_port}: {error}");
            let mut failures = self
                .udp_destination_retry_after
                .lock()
                .map_err(|_| "UDP destination retry-cache lock is poisoned".to_string())?;
            let now = Instant::now();
            failures.retain(|_, deadline| *deadline > now);
            if failures.len() >= MAX_UDP_DESTINATION_FAILURES {
                if let Some(oldest_key) = failures
                    .iter()
                    .min_by_key(|(_, deadline)| **deadline)
                    .map(|(key, _)| key.clone())
                {
                    failures.remove(&oldest_key);
                }
            }
            failures.insert(key, now + UDP_DESTINATION_RETRY_COOLDOWN);
        }
        result
    }

    async fn open_udp_tunnel_inner(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<UdpHttp2Tunnel, String> {
        let proxy_pass = self.service.proxy_pass_token()?;

        let current_session = { self.udp_session.read().await.as_ref().cloned() };
        if let Some(session) = current_session {
            if session.is_alive() {
                match session
                    .open_tunnel(target_host, target_port, &proxy_pass)
                    .await
                {
                    Ok(tunnel) => return Ok(tunnel),
                    Err(error) if session.is_alive() => return Err(error),
                    Err(error) => {
                        log::warn!("UDP HTTP/2 session died while opening a flow: {error}");
                    }
                }
            }
        }

        let _reconnect_guard = self.udp_reconnect_lock.lock().await;

        // Another flow may have reconnected the session while this one waited.
        let current_session = { self.udp_session.read().await.as_ref().cloned() };
        if let Some(session) = current_session {
            if session.is_alive() {
                match session
                    .open_tunnel(target_host, target_port, &proxy_pass)
                    .await
                {
                    Ok(tunnel) => return Ok(tunnel),
                    Err(error) if session.is_alive() => return Err(error),
                    Err(error) => {
                        log::warn!("Reconnected UDP HTTP/2 session is no longer healthy: {error}");
                    }
                }
            }
        }

        {
            let retry_after = self
                .udp_retry_after
                .lock()
                .map_err(|_| "UDP reconnect cooldown lock is poisoned".to_string())?;
            if let Some(deadline) = *retry_after {
                if Instant::now() < deadline {
                    return Err("UDP HTTP/2 reconnect is cooling down; retry shortly".to_string());
                }
            }
        }

        log::info!("Reconnecting dedicated UDP HTTP/2 session");
        let new_session = match tokio::time::timeout(
            UDP_SESSION_CONNECT_TIMEOUT,
            UdpHttp2Session::connect(&self.proxy_host, self.proxy_port, self.proxy_addr),
        )
        .await
        {
            Ok(Ok(session)) => Arc::new(session),
            Ok(Err(error)) => {
                self.set_udp_retry_cooldown()?;
                log::warn!("UDP HTTP/2 reconnect failed: {error}");
                return Err(format!("UDP HTTP/2 reconnect failed: {error}"));
            }
            Err(_) => {
                self.set_udp_retry_cooldown()?;
                log::warn!("UDP HTTP/2 reconnect timed out");
                return Err("UDP HTTP/2 reconnect timed out".to_string());
            }
        };

        *self.udp_session.write().await = Some(Arc::clone(&new_session));
        self.clear_udp_retry_cooldown()?;
        log::info!("Dedicated UDP HTTP/2 session re-established");

        match new_session
            .open_tunnel(target_host, target_port, &proxy_pass)
            .await
        {
            Ok(tunnel) => Ok(tunnel),
            Err(error) => {
                if !new_session.is_alive() {
                    self.set_udp_retry_cooldown()?;
                }
                Err(error)
            }
        }
    }

    fn set_udp_retry_cooldown(&self) -> Result<(), String> {
        let mut retry_after = self
            .udp_retry_after
            .lock()
            .map_err(|_| "UDP reconnect cooldown lock is poisoned".to_string())?;
        *retry_after = Some(Instant::now() + UDP_RECONNECT_COOLDOWN);
        Ok(())
    }

    fn clear_udp_retry_cooldown(&self) -> Result<(), String> {
        let mut retry_after = self
            .udp_retry_after
            .lock()
            .map_err(|_| "UDP reconnect cooldown lock is poisoned".to_string())?;
        *retry_after = None;
        Ok(())
    }

    pub fn proxy_host(&self) -> &str {
        &self.service.server().hostname
    }

    /// Return all resolved IPv4 endpoint addresses.
    pub fn proxy_addrs(&self) -> &[SocketAddr] {
        &self.proxy_addrs
    }

    pub fn activate_tun_default(&self, interface: &str) -> Result<DefaultRouteGuard, String> {
        self._route_manager.activate_tun_default(interface)
    }
}
