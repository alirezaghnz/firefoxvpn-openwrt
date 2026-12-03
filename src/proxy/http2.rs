use bytes::Bytes;
use h2::Ping;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::ServerName};

/// One shared TCP + TLS + HTTP/2 connection.
pub struct Http2Session {
    sender: h2::client::SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    connection_task: JoinHandle<()>,
    keepalive_task: JoinHandle<()>,
}

// An individiual HTTP/2 CONNECT stream.
pub struct Http2Tunnel {
    pub send_stream: Option<h2::SendStream<Bytes>>,
    pub recv_stream: Option<h2::RecvStream>,

    //Keeps the owning session alive shile this tunnel is active
    _session_guard: Arc<Http2Session>,
}

pub struct Http2SessionManager {
    proxy_host: String,
    proxy_port: u16,

    current: Mutex<Arc<Http2Session>>,
    reconnect_lock: AsyncMutex<()>,

    //Prevent repeated connection attempts during an outage.
    reconnect_not_before: Mutex<Option<Instant>>,
}

/// Establish TLS and verify HTTP/2 support by sending a GET request.
///
/// This is a connectivity test only.
/// It does not authenticate with Guardian or create a VPN tunnel.
pub async fn probe_h2_get(host: &str, port: u16) -> Result<u16, String> {
    // Load trusted root certificates.
    let mut root_store = RootCertStore::empty();

    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // Configure TLS with certificate verification enabled.
    let mut tls_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    // Advertise HTTP/2 through ALPN.
    tls_config.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(tls_config));

    // Validate the DNS name used for TLS verification.
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|error| format!("Invalid TLS server name: {error}"))?;

    // Establish TCP connection with a timeout.
    let tcp_stream =
        tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
            .await
            .map_err(|_| "TCP connection timed out".to_string())?
            .map_err(|error| format!("TCP connection failed: {error}"))?;

    // Establish and verify TLS connection.
    let tls_stream = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(server_name, tcp_stream),
    )
    .await
    .map_err(|_| "TLS handshake timed out".to_string())?
    .map_err(|error| format!("TLS handshake failed: {error}"))?;

    // Confirm that the server selected HTTP/2.
    let negotiated_protocol = tls_stream.get_ref().1.alpn_protocol();

    if negotiated_protocol != Some(b"h2".as_slice()) {
        return Err("Server did not negotiate HTTP/2".to_string());
    }

    println!("TLS connection established.");
    println!("HTTP/2 negotiated successfully.");

    // Start the HTTP/2 client.
    let (sender, connection) = h2::client::handshake(tls_stream)
        .await
        .map_err(|error| format!("HTTP/2 handshake failed: {error}"))?;

    // Drive the HTTP/2 connection in a separate task.
    let connection_task = tokio::spawn(async move {
        if let Err(error) = connection.await {
            eprintln!("HTTP/2 connection error: {error}");
        }
    });

    let uri = format!("https://{host}:{port}/");

    // Build a normal HTTP/2 GET request.
    let request = http::Request::builder()
        .method(http::Method::GET)
        .version(http::Version::HTTP_2)
        .uri(uri)
        .body(())
        .map_err(|error| format!("Failed to build request: {error}"))?;

    // Wait until the HTTP/2 sender is ready.
    let mut sender = sender
        .ready()
        .await
        .map_err(|error| format!("HTTP/2 sender not ready: {error}"))?;

    // Send the request.
    let (response_future, response_body) = sender
        .send_request(request, true)
        .map_err(|error| format!("Failed to send HTTP/2 request: {error}"))?;

    // Receive the response.
    let response = response_future
        .await
        .map_err(|error| format!("Failed to receive HTTP/2 response: {error}"))?;

    let status = response.status().as_u16();

    println!("HTTP response received: {status}");

    // Close the response stream and the test connection.
    drop(response_body);
    connection_task.abort();

    Ok(status)
}

fn build_connect_request(
    target_authority: &str,
    proxy_pass: &str,
) -> Result<http::Request<()>, String> {
    if proxy_pass.is_empty() {
        return Err("Proxy pass is empty".to_string());
    }

    let authority = target_authority
        .parse::<http::uri::Authority>()
        .map_err(|_| "Invalid CONNECT target authority".to_string())?;

    let uri = http::Uri::builder()
        .authority(authority)
        .build()
        .map_err(|error| format!("Failed to build CONNECT URI: {error}"))?;

    let authorization = format!("Bearer {proxy_pass}");

    let authorization_header = http::HeaderValue::from_bytes(authorization.as_bytes())
        .map_err(|_| "Invalid Proxy pass header value.".to_string())?;

    http::Request::builder()
        .method(http::Method::CONNECT)
        .version(http::Version::HTTP_2)
        .uri(uri)
        .header("proxy-authorization", authorization_header)
        .body(())
        .map_err(|error| format!("Failed to build CONNECT request: {error}"))
}

/// Establish an authenticated HTTP/2 CONNECT tunnel.
///
/// Unlike probe_connect, this function keeps the tunnel open
/// and returns both data streams to the caller.
impl Http2Session {
    /// Establish one TCP + TLS + HTTP/2 connection.
    pub async fn connect(proxy_host: &str, proxy_port: u16) -> Result<Self, String> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        tls_config.alpn_protocols = vec![b"h2".to_vec()];

        let connector = TlsConnector::from(Arc::new(tls_config));

        let server_name = ServerName::try_from(proxy_host.to_owned())
            .map_err(|error| format!("Invalid TLS server name: {error}"))?;

        let tcp_stream = tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect((proxy_host, proxy_port)),
        )
        .await
        .map_err(|_| "TCP connection timed out".to_string())?
        .map_err(|error| format!("TCP connection failed: {error}"))?;

        let tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            connector.connect(server_name, tcp_stream),
        )
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|error| format!("TLS handshake failed: {error}"))?;

        if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err("Server did not negotiate HTTP/2".to_string());
        }

        let (sender, mut connection) = h2::client::handshake(tls_stream)
            .await
            .map_err(|error| format!("HTTP/2 handshake failed: {error}"))?;

        //Take the PING/PONG handle before moving the connection into a task
        let mut ping_pong = connection
            .ping_pong()
            .ok_or_else(|| "Failed to initialize HTTP/2 keep alive".to_string())?;

        let alive = Arc::new(AtomicBool::new(true));
        let driver_alive = Arc::clone(&alive);

        // This task owns and drives the HTTP/2 connection.
        let connection_task = tokio::spawn(async move {
            let result = connection.await;

            // Mark the session dead regardless of how the driver ended.
            driver_alive.store(false, Ordering::Release);

            match result {
                Ok(()) => {
                    eprintln!("[HTTP/2] Session driver finished normally.");
                }
                Err(error) => {
                    eprintln!("[HTTP/2] Session driver terminated: {error:?}");
                }
            }
        });

        let keepalive_alive = Arc::clone(&alive);

        let keepalive_task = tokio::spawn(async move {
            loop {
                // wait 20 sec between Ping frames.
                tokio::time::sleep(Duration::from_secs(20)).await;

                if !keepalive_alive.load(Ordering::Acquire) {
                    break;
                }

                // send one ping and wait up to 5 sec for its pong

                let result =
                    tokio::time::timeout(Duration::from_secs(5), ping_pong.ping(Ping::opaque()))
                        .await;

                match result {
                    Ok(Ok(_pong)) => {
                        // Connection is responive.
                    }
                    Ok(Err(error)) => {
                        eprintln!("[HTTP/2] keep alive failed: {error}");
                        keepalive_alive.store(false, Ordering::Release);
                        break;
                    }
                    Err(_) => {
                        eprintln!("[HTTP/2] Keepalive PONG timed out.");
                        keepalive_alive.store(false, Ordering::Release);
                        break;
                    }
                }
            }
        });

        println!("Shared HTTP/2 session established.");

        Ok(Self {
            sender,
            alive,
            connection_task,
            keepalive_task,
        })
    }

    /// Check whether this session can accept new streams.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.connection_task.is_finished()
    }

    /// Only connection-level errors should invalidate the whole session.
    fn mark_unhealthy(&self, error: &h2::Error) {
        if error.is_io() || error.is_go_away() {
            self.alive.store(false, Ordering::Release);
        }
    }

    /// Open a new CONNECT stream on this existing session.
    pub async fn open_tunnel_once(
        self: &Arc<Self>,
        target_authority: &str,
        proxy_pass: &str,
    ) -> Result<Http2Tunnel, String> {
        if !self.is_alive() {
            return Err("Shared HTTP/2 session is not alive".to_string());
        }

        let request = build_connect_request(target_authority, proxy_pass)?;

        let mut sender = match self.sender.clone().ready().await {
            Ok(sender) => sender,
            Err(error) => {
                self.mark_unhealthy(&error);
                return Err(format!("HTTP/2 sender not ready: {error}"));
            }
        };

        let (response_future, send_stream) = match sender.send_request(request, false) {
            Ok(result) => result,
            Err(error) => {
                self.mark_unhealthy(&error);
                return Err(format!("Failed to send CONNECT request: {error}"));
            }
        };

        let response = match tokio::time::timeout(Duration::from_secs(10), response_future).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                self.mark_unhealthy(&error);
                return Err(format!("Failed to receive CONNECT response: {error}"));
            }
            Err(_) => {
                return Err("CONNECT response timed out".to_string());
            }
        };

        let status = response.status().as_u16();

        if status != 200 {
            // An HTTP rejection does not automatically mean
            // that the shared HTTP/2 connection is dead.
            return Err(format!("Fastly rejected CONNECT with HTTP {status}"));
        }

        let recv_stream = response.into_body();

        Ok(Http2Tunnel {
            send_stream: Some(send_stream),
            recv_stream: Some(recv_stream),
            _session_guard: Arc::clone(self),
        })
    }
}

impl Drop for Http2Session {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.keepalive_task.abort();
        self.connection_task.abort();
    }
}
impl Http2SessionManager {
    /// Establish the first shared session and create the manager.
    pub async fn connect(proxy_host: &str, proxy_port: u16) -> Result<Self, String> {
        let session = Arc::new(Http2Session::connect(proxy_host, proxy_port).await?);

        Ok(Self {
            proxy_host: proxy_host.to_string(),
            proxy_port,
            current: Mutex::new(session),
            reconnect_lock: AsyncMutex::new(()),
            reconnect_not_before: Mutex::new(None),
        })
    }

    fn current_session(&self) -> Result<Arc<Http2Session>, String> {
        let current = self
            .current
            .lock()
            .map_err(|_| "Session manager lock poisoned".to_string())?;

        Ok(Arc::clone(&current))
    }

    /// Open a tunnel, rebuilding the shared session when necessary.
    pub async fn open_tunnel(
        &self,
        target_authority: &str,
        proxy_pass: &str,
    ) -> Result<Http2Tunnel, String> {
        let session = self.current_session()?;

        if session.is_alive() {
            match session.open_tunnel_once(target_authority, proxy_pass).await {
                Ok(tunnel) => return Ok(tunnel),

                Err(error) => {
                    // A normal CONNECT rejection does not trigger
                    // a reconnect. Only a dead session does.
                    if session.is_alive() {
                        return Err(error);
                    }

                    eprintln!("[HTTP/2] Session became unhealthy: {error}");
                }
            }
        } else {
            eprintln!("[HTTP/2] Current session is closed. Reconnecting.");
        }

        self.reconnect_and_retry(session, target_authority, proxy_pass)
            .await
    }

    /// Serialize reconnect attempts and retry one CONNECT request.
    async fn reconnect_and_retry(
        &self,
        failed_session: Arc<Http2Session>,
        target_authority: &str,
        proxy_pass: &str,
    ) -> Result<Http2Tunnel, String> {
        // Only one task can rebuild the connection at a time.
        let _reconnect_guard = self.reconnect_lock.lock().await;

        let current = self.current_session()?;

        // Another request may already have rebuilt the session
        // while this request was waiting for the lock.
        let session = if !Arc::ptr_eq(&current, &failed_session) && current.is_alive() {
            current
        } else {
            // Avoid repeatedly dialing when the network is down.
            let now = Instant::now();

            let retry_not_before = self
                .reconnect_not_before
                .lock()
                .map_err(|_| "Reconnect state lock poisoned".to_string())?
                .as_ref()
                .copied();

            if let Some(deadline) = retry_not_before {
                if now < deadline {
                    let remaining = deadline.duration_since(now);

                    return Err(format!(
                        "Reconnect is temporarily delayed; retry in {:.1}s",
                        remaining.as_secs_f32()
                    ));
                }
            }

            println!("[HTTP/2] Rebuilding shared session...");

            let rebuilt = match Http2Session::connect(&self.proxy_host, self.proxy_port).await {
                Ok(session) => Arc::new(session),

                Err(error) => {
                    let mut retry = self
                        .reconnect_not_before
                        .lock()
                        .map_err(|_| "Reconnect state lock poisoned".to_string())?;

                    *retry = Some(Instant::now() + Duration::from_secs(2));

                    return Err(format!("Failed to rebuild HTTP/2 session: {error}"));
                }
            };

            {
                let mut current = self
                    .current
                    .lock()
                    .map_err(|_| "Session manager lock poisoned".to_string())?;

                *current = Arc::clone(&rebuilt);
            }

            *self
                .reconnect_not_before
                .lock()
                .map_err(|_| "Reconnect state lock poisoned".to_string())? = None;

            println!("[HTTP/2] New shared session is active.");

            rebuilt
        };

        // Retry this CONNECT once using the same current Proxy Pass.
        session
            .open_tunnel_once(target_authority, proxy_pass)
            .await
            .map_err(|error| format!("CONNECT failed after session recovery: {error}"))
    }
}

/// Send an authenticated HTTP/2 CONNECT request.
/// TEST
/// This probe uses the supplied proxy pass in memory.
/// It returns the HTTP status without logging credentials.
pub async fn probe_connect(
    proxy_host: &str,
    proxy_port: u16,
    target_authority: &str,
    proxy_pass: &str,
) -> Result<u16, String> {
    let request = build_connect_request(target_authority, proxy_pass)?;

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut tls_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    tls_config.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(tls_config));

    let server_name = ServerName::try_from(proxy_host.to_owned())
        .map_err(|error| format!("Invalid TLS server name: {error}"))?;

    let tcp_stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((proxy_host, proxy_port)),
    )
    .await
    .map_err(|_| "TCP connection timed out".to_string())?
    .map_err(|error| format!("TCP connection failed: {error}"))?;

    let tls_stream = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(server_name, tcp_stream),
    )
    .await
    .map_err(|_| "TLS handshake timed out".to_string())?
    .map_err(|error| format!("TLS handshake failed: {error}"))?;

    if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        return Err("Server did not negotiate HTTP/2".to_string());
    }

    let (sender, connection) = h2::client::handshake(tls_stream)
        .await
        .map_err(|error| format!("HTTP/2 handshake failed: {error}"))?;

    let connection_task = tokio::spawn(async move {
        if let Err(error) = connection.await {
            eprintln!("HTTP/2 connection error: {error}");
        }
    });

    let mut sender = sender
        .ready()
        .await
        .map_err(|error| format!("HTTP/2 sender not ready: {error}"))?;

    // Keep the request stream open for the CONNECT tunnel.
    let (response_future, mut request_stream) = sender
        .send_request(request, false)
        .map_err(|error| format!("Failed to send CONNECT request: {error}"))?;

    let response = tokio::time::timeout(Duration::from_secs(10), response_future)
        .await
        .map_err(|_| "CONNECT response timed out".to_string())?
        .map_err(|error| format!("Failed to receive CONNECT response: {error}"))?;

    let status = response.status().as_u16();

    if status != 200 {
        return Err(format!("Fastly rejected CONNECT with HTTP {status}"));
    }

    if status == 200 {
        let request_data = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";

        request_stream
            .send_data(Bytes::from_static(request_data), false)
            .map_err(|error| format!("Failed to send tunnel data: {error}"))?;

        println!("HTTP request sent through CONNECT tunnel.");
    }

    println!("HTTP/2 CONNECT response: {status}");

    // Print only selected diagnostic headers.
    for name in [
        "content-type",
        "server",
        "via",
        "proxy-authenticate",
        "www-authenticate",
        "x-served-by",
        "x-cache",
    ] {
        if let Some(value) = response.headers().get(name) {
            if let Ok(value) = value.to_str() {
                println!("{name}: {value}");
            }
        }
    }

    // Read at most 2 KiB of the response body.
    let mut response_body = response.into_body();

    let body_bytes = tokio::time::timeout(Duration::from_secs(10), async {
        let mut collected = Vec::new();

        while let Some(chunk) = response_body.data().await {
            let chunk = chunk.map_err(|error| format!("Failed to read response body: {error}"))?;

            let remaining = 2048usize.saturating_sub(collected.len());
            let take = chunk.len().min(remaining);

            collected.extend_from_slice(&chunk[..take]);

            response_body
                .flow_control()
                .release_capacity(chunk.len())
                .map_err(|error| format!("Flow-control error: {error}"))?;

            if collected.len() >= 2048 {
                break;
            }
        }

        Ok::<Vec<u8>, String>(collected)
    })
    .await
    .map_err(|_| "Reading response body timed out".to_string())??;

    if body_bytes.is_empty() {
        return Err("CONNECT returned 200, but no response data was received.".to_string());
    }

    println!(
        "Received {} bytes through CONNECT tunnel.",
        body_bytes.len()
    );

    if !body_bytes.is_empty() {
        println!("Response body: {}", String::from_utf8_lossy(&body_bytes));
    }

    drop(request_stream);
    connection_task.abort();

    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "Requires internet access to Fastly"]
    async fn fastly_receives_connect_with_placeholder_token() {
        let status = probe_connect(
            "muc139.m1.fastly-masque.net",
            2499,
            "example.com:443",
            "not-a-real-proxy-pass",
        )
        .await
        .expect("CONNECT request should reach Fastly");

        assert!(
            (400..500).contains(&status),
            "Expected rejection of placeholder token, got HTTP {status}"
        );
    }

    #[test]
    fn builds_valid_http2_connect_request() {
        let request = build_connect_request("example.com:443", "test-proxy-pass").unwrap();

        assert_eq!(request.method(), http::Method::CONNECT);
        assert_eq!(request.version(), http::Version::HTTP_2);

        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            "example.com:443"
        );

        assert!(request.uri().scheme().is_none());
        assert!(request.uri().path_and_query().is_none());

        assert_eq!(
            request.headers().get("proxy-authorization").unwrap(),
            "Bearer test-proxy-pass"
        );
    }

    #[tokio::test]
    #[ignore = "Requires internet access to the Fastly endpoint"]
    async fn fastly_endpoint_negotiates_h2() {
        let status = probe_h2_get("muc139.m1.fastly-masque.net", 2499)
            .await
            .expect("HTTP/2 probe should succeed");

        assert_eq!(status, 405);
    }
}
