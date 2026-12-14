use bytes::Bytes;
use h2::{Ping, client::SendRequest, ext::Protocol};
use http::{HeaderValue, Method, Request, Version};

use std::{
    net::{Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpStream, task::JoinHandle};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(5);

// A dedicated TCP + TLS + HTTP/2 connection for UDP tunneling
pub struct UdpHttp2Session {
    proxy_host: String,
    proxy_port: u16,
    sender: SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    connection_task: JoinHandle<()>,
    keepalive_task: JoinHandle<()>,
}

// One Connect-UDP stream owned by an HTTP/2 session
pub struct UdpHttp2Tunnel {
    pub(crate) send_stream: h2::SendStream<Bytes>,
    pub(crate) recv_stream: h2::RecvStream,

    //Keep the HTTP/2 connection alive while this tunnel exist.
    _session_guard: Arc<UdpHttp2Session>,
}

impl UdpHttp2Tunnel {
    /// Split the tunnel into its HTTP/2 streams and session guard.
    pub(crate) fn into_parts(
        self,
    ) -> (h2::SendStream<Bytes>, h2::RecvStream, Arc<UdpHttp2Session>) {
        (self.send_stream, self.recv_stream, self._session_guard)
    }
}

impl UdpHttp2Session {
    /// Establish a dedicated TCP + TLS + HTTP/2 connection.
    pub async fn connect(
        proxy_host: &str,
        proxy_port: u16,
        proxy_addr: SocketAddr,
    ) -> Result<Self, String> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        tls_config.alpn_protocols = vec![b"h2".to_vec()];

        let connector = TlsConnector::from(Arc::new(tls_config));

        let server_name = ServerName::try_from(proxy_host.to_owned())
            .map_err(|error| format!("Invalid TLS server name: {error}"))?;

        let tcp_stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(proxy_addr))
            .await
            .map_err(|_| "UDP HTTP/2 TCP connection time out".to_string())?
            .map_err(|error| format!("UDP HTTP/2 TCP connection failed: {error}"))?;

        let tls_stream =
            tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| "UDP HTTP/2 TLS handshake timed out".to_string())?
                .map_err(|error| format!("UDP HTTP/2 TLS handshake failed: {error}"))?;

        if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err("UDP endpoint did not negotiate HTTP/2".into());
        }

        let (sender, mut connection) =
            tokio::time::timeout(CONNECT_TIMEOUT, h2::client::handshake(tls_stream))
                .await
                .map_err(|_| "UDP HTTP/2 handshake timed out".to_string())?
                .map_err(|error| format!("UDP HTTP/2 handshake failed: {error}"))?;

        let mut ping_pong = connection
            .ping_pong()
            .ok_or_else(|| "Failed to initialize UDP HTTP/2 keepalive".to_string())?;

        let alive = Arc::new(AtomicBool::new(true));
        let driver_alive = Arc::clone(&alive);

        // Drive the HTTP/2 connection.
        let connection_task = tokio::spawn(async move {
            let result = connection.await;

            driver_alive.store(false, Ordering::Release);

            match result {
                Ok(()) => {
                    log::debug!("UDP HTTP/2 connection driver finished normally");
                }
                Err(error) => {
                    log::warn!("UDP HTTP/2 connection driver failed: {error}");
                }
            }
        });

        // Keep the dedicated UDP connection alive
        let keepalive_alive = Arc::clone(&alive);

        let keepalive_task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(KEEPALIVE_INTERVAL).await;

                if !keepalive_alive.load(Ordering::Acquire) {
                    break;
                }

                match tokio::time::timeout(KEEPALIVE_TIMEOUT, ping_pong.ping(Ping::opaque())).await
                {
                    Ok(Ok(_ping)) => {}

                    Ok(Err(error)) => {
                        log::warn!("UDP HTTP/2 keepalive failed: {error}");
                        keepalive_alive.store(false, Ordering::Release);
                        break;
                    }

                    Err(_) => {
                        log::warn!("UDP HTTP/2 keepalive PONG timed out");
                        keepalive_alive.store(false, Ordering::Release);
                        break;
                    }
                }
            }
        });
        log::info!("Dedicated UDP HTTP/2 session established: {proxy_host}:{proxy_port}");

        Ok(Self {
            proxy_host: proxy_host.to_string(),
            proxy_port,
            sender,
            alive,
            connection_task,
            keepalive_task,
        })
    }

    //Check wether this connection is still usable.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.connection_task.is_finished()
    }

    pub async fn open_tunnel(
        self: &Arc<Self>,
        target_host: &str,
        target_port: u16,
        proxy_pass: &str,
    ) -> Result<UdpHttp2Tunnel, String> {
        if !self.is_alive() {
            return Err("UDP HTTP/2 session is not alive".into());
        }

        let request = build_connect_udp_request(
            &self.proxy_host,
            self.proxy_port,
            target_host,
            target_port,
            proxy_pass,
        )?;

        let mut sender = match tokio::time::timeout(RESPONSE_TIMEOUT, self.sender.clone().ready())
            .await
        {
            Ok(Ok(sender)) => sender,
            Ok(Err(error)) => {
                self.alive.store(false, Ordering::Release);
                return Err(format!("UDP HTTP/2 sender is no longer ready: {error}"));
            }
            Err(_) => {
                self.alive.store(false, Ordering::Release);
                return Err(
                    "UDP HTTP/2 sender readiness timed out; session marked unhealthy".to_string(),
                );
            }
        };

        // Extended CONNECT must have been enabled by the server.
        if !sender.is_extended_connect_protocol_enabled() {
            return Err("Fastly did not enable HTTP/2 Extended CONNECT".into());
        }

        let (response_future, send_stream) = match sender.send_request(request, false) {
            Ok(value) => value,
            Err(error) => {
                self.alive.store(false, Ordering::Release);
                return Err(format!("Failed to send CONNECT-UDP request: {error}"));
            }
        };

        let response = match tokio::time::timeout(RESPONSE_TIMEOUT, response_future).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                self.alive.store(false, Ordering::Release);
                return Err(format!("Failed to receive CONNECT-UDP response: {error}"));
            }
            Err(_) => {
                self.alive.store(false, Ordering::Release);
                return Err("CONNECT-UDP response timed out; session marked unhealthy".to_string());
            }
        };

        let status = response.status();

        if !status.is_success() || matches!(status.as_u16(), 204 | 205 | 206) {
            let proxy_status = response
                .headers()
                .get("proxy-status")
                .and_then(|value| value.to_str().ok());

            return Err(match proxy_status {
                Some(detail) => {
                    format!(
                        "Fastly rejected CONNECT-UDP: HTTP {} ({detail})",
                        status.as_u16()
                    )
                }
                None => {
                    format!("Fastly rejected CONNECT-UDP: HTTP {}", status.as_u16())
                }
            });
        }

        // Capsule-Protocol is recommended in the response.
        // Its absence is logged, but is not treated as an automatic failure.
        let capsule_protocol = response
            .headers()
            .get("capsule-protocol")
            .and_then(|value| value.to_str().ok());

        if capsule_protocol != Some("?1") {
            log::debug!("CONNECT-UDP response did not confirm Capsule-Protocol: ?1");
        }

        // Capsule streams must not carry ordinary HTTP content metadata.
        for name in [
            http::header::CONTENT_LENGTH,
            http::header::CONTENT_TYPE,
            http::header::TRANSFER_ENCODING,
        ] {
            if response.headers().contains_key(&name) {
                return Err(format!(
                    "Invalid CONNECT-UDP response: unexpected {name} header"
                ));
            }
        }

        log::debug!("CONNECT-UDP established for {target_host}:{target_port}");

        Ok(UdpHttp2Tunnel {
            send_stream,
            recv_stream: response.into_body(),
            _session_guard: Arc::clone(self),
        })
    }

    // Percent-encode one URI path segmetn
}

impl Drop for UdpHttp2Session {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.keepalive_task.abort();
        self.connection_task.abort();
    }
}

/// Build on RFC 9298 Extended CONNECT request.
fn build_connect_udp_request(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    proxy_pass: &str,
) -> Result<Request<()>, String> {
    if proxy_pass.is_empty() {
        return Err("Proxy pass is empty".into());
    }

    if target_host.is_empty() || target_port == 0 {
        return Err("Invalid UDP destination".into());
    }

    let encoded_host = encode_path_segment(target_host)?;

    let proxy_authority = if proxy_host.parse::<Ipv6Addr>().is_ok() {
        format!("[{proxy_host}]:{proxy_port}")
    } else {
        format!("{proxy_host}:{proxy_port}")
    };

    let path = format!("/.well-known/masque/udp/{encoded_host}/{target_port}/");

    let uri = format!("https://{proxy_authority}{path}")
        .parse::<http::Uri>()
        .map_err(|error| format!("Invalid CONNECT-UDP URI: {error}"))?;

    let authorization = format!("Bearer {proxy_pass}");

    let mut authorization_header = HeaderValue::from_str(&authorization)
        .map_err(|error| format!("Invalid Proxy Pass header: {error}"))?;

    // Prevent accidental exposure through header debug output.
    authorization_header.set_sensitive(true);

    let mut request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(uri)
        .header("capsule-protocol", "?1")
        .body(())
        .map_err(|error| format!("Failed to build CONNECT-UDP request: {error}"))?;

    request
        .headers_mut()
        .insert(http::header::PROXY_AUTHORIZATION, authorization_header);

    // This extension becomes the HTTP/2 :protocol pseudo-header.
    request
        .extensions_mut()
        .insert(Protocol::from_static("connect-udp"));

    Ok(request)
}

/// Build an RFC 9298 Extended CONNECT request.
fn encode_path_segment(value: &str) -> Result<String, String> {
    if value.is_empty() || !value.is_ascii() {
        return Err("Target host must be non-empty ASCII".into());
    }

    if value.contains('%') {
        return Err("Scoped IPv6 addresses are not supported".into());
    }

    //IPv6 zone identifiers are not supported by RFC 9298.
    if value
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'/' | b'?' | b'#' | b'[' | b']'))
    {
        return Err("Invalid char in target host".into());
    }

    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    let mut encoded = String::with_capacity(value.len());

    for byte in value.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');

        if unreserved {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }

    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_connect_udp_request() {
        let request = build_connect_udp_request(
            "proxy.example.net",
            2499,
            "example.com",
            443,
            "test-proxy-pass",
        )
        .unwrap();

        assert_eq!(request.method(), Method::CONNECT);
        assert_eq!(request.version(), Version::HTTP_2);
        assert_eq!(request.uri().scheme_str(), Some("https"));
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            "proxy.example.net:2499"
        );
        assert_eq!(
            request.uri().path(),
            "/.well-known/masque/udp/example.com/443/"
        );
        assert_eq!(request.headers().get("capsule-protocol").unwrap(), "?1");
        assert_eq!(
            request.extensions().get::<Protocol>().unwrap().as_str(),
            "connect-udp"
        );
    }

    #[test]
    fn builds_connect_udp_request_for_ipv6_target() {
        let request = build_connect_udp_request(
            "proxy.example.net",
            2499,
            "2001:db8::42",
            443,
            "test-proxy-pass",
        )
        .unwrap();

        assert_eq!(
            request.uri().path(),
            "/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/"
        );
    }

    #[test]
    fn percent_encodes_ipv6_target() {
        let encoded = encode_path_segment("2001:db8::42").unwrap();

        assert_eq!(encoded, "2001%3Adb8%3A%3A42");
    }

    #[test]
    fn rejects_ipv6_scoped_addresses() {
        assert!(encode_path_segment("fe80::1%eth0").is_err());
    }
}
