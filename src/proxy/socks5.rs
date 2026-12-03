use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::proxy::{http2, service::ProxyService, tunnel};

const SOCKS_VERSION: u8 = 0x05;

const NO_AUTHENTICATION: u8 = 0x00;
const NO_ACCEPTABLE_METHODS: u8 = 0xFF;

const CONNECT: u8 = 0x01;

const IPV4: u8 = 0x01;
const DOMAIN: u8 = 0x03;
const IPV6: u8 = 0x04;

const REP_SUCCESS: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

#[derive(Debug)]
pub struct ConnectRequest {
    pub host: String,
    pub port: u16,
}

#[derive(Debug)]
struct RequestError {
    reply_code: u8,
    source: io::Error,
}

impl RequestError {
    fn new(reply_code: u8, message: &str) -> Self {
        Self {
            reply_code,
            source: io::Error::new(io::ErrorKind::InvalidData, message),
        }
    }
}

impl From<io::Error> for RequestError {
    fn from(error: io::Error) -> Self {
        Self {
            reply_code: REP_GENERAL_FAILURE,
            source: error,
        }
    }
}

/// Start the asynchronous SOCKS5 listener.
pub fn start_listener(address: &str, service: Arc<ProxyService>) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let proxy_host = service.server().hostname.clone();
        let proxy_port = service.server().port;

        println!("Establishing shared HTTP/2 session with {proxy_host}:{proxy_port}");

        let session_manager = Arc::new(
            http2::Http2SessionManager::connect(&proxy_host, proxy_port)
                .await
                .map_err(io::Error::other)?,
        );

        let listener = TcpListener::bind(address).await?;

        println!("SOCKS5 listener started on {address}");

        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let service = Arc::clone(&service);
                    let session_manager = Arc::clone(&session_manager);

                    println!("Client connected: {peer}");

                    tokio::spawn(async move {
                        if let Err(error) = handle_client(stream, service, session_manager).await {
                            eprintln!("Client {peer} error: {error}");
                        }

                        println!("Client disconnected: {peer}");
                    });
                }

                Err(error) => {
                    eprintln!("Accept failed: {error}");
                }
            }
        }
    })
}

/// Handle one SOCKS5 client.
async fn handle_client(
    mut stream: TcpStream,
    service: Arc<ProxyService>,
    session_manager: Arc<http2::Http2SessionManager>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;

    // Step 1: SOCKS5 handshake.
    handle_handshake(&mut stream).await?;

    // Step 2: Read the client's CONNECT request.
    let request = match read_connect_request(&mut stream).await {
        Ok(request) => request,
        Err(error) => {
            let _ = send_reply(&mut stream, error.reply_code, None).await;

            return Err(error.source);
        }
    };

    println!("CONNECT requested: {}:{}", request.host, request.port);

    // Step 3: Get the current Guardian Proxy Pass.
    let proxy_pass = match service.proxy_pass_token() {
        Ok(token) => token,
        Err(error) => {
            send_reply(&mut stream, REP_GENERAL_FAILURE, None).await?;

            return Err(io::Error::other(error));
        }
    };

    // Step 4: Get the selected Fastly server.
    let proxy_host = service.server().hostname.clone();
    let proxy_port = service.server().port;

    // Step 5: Build the destination authority.
    let target_authority = build_target_authority(&request.host, request.port);

    println!(
        "Opening CONNECT  stream through Fastly server: {}:{}",
        proxy_host, proxy_port
    );

    // Step 6: Establish the authenticated HTTP/2 CONNECT tunnel.
    let http2_tunnel = match session_manager
        .open_tunnel(&target_authority, &proxy_pass)
        .await
    {
        Ok(tunnel) => tunnel,

        Err(error) => {
            eprintln!("Fastly CONNECT failed: {error}");

            send_reply(&mut stream, REP_GENERAL_FAILURE, None).await?;

            return Err(io::Error::other(error));
        }
    };

    // Step 7: Tell the SOCKS5 client that the connection succeeded.
    send_reply(&mut stream, REP_SUCCESS, None).await?;

    println!(
        "SOCKS5 CONNECT established: {}:{}",
        request.host, request.port
    );

    // Step 8: Relay data between the local client and HTTP/2 tunnel.
    tunnel::relay(stream, http2_tunnel)
        .await
        .map_err(io::Error::other)?;

    Ok(())
}

/// Build the CONNECT authority, including IPv6 brackets when needed.
fn build_target_authority(host: &str, port: u16) -> String {
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Perform the SOCKS5 no-authentication handshake.
async fn handle_handshake(stream: &mut TcpStream) -> io::Result<()> {
    let mut header = [0u8; 2];

    stream.read_exact(&mut header).await?;

    let version = header[0];
    let method_count = header[1];

    if version != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported SOCKS version",
        ));
    }

    if method_count == 0 {
        stream
            .write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHODS])
            .await?;

        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Client offered no authentication methods",
        ));
    }

    let mut methods = vec![0u8; method_count as usize];

    stream.read_exact(&mut methods).await?;

    if methods.contains(&NO_AUTHENTICATION) {
        stream
            .write_all(&[SOCKS_VERSION, NO_AUTHENTICATION])
            .await?;
    } else {
        stream
            .write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHODS])
            .await?;

        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "No acceptable authentication method",
        ));
    }

    Ok(())
}

/// Read a SOCKS5 CONNECT request.
async fn read_connect_request(stream: &mut TcpStream) -> Result<ConnectRequest, RequestError> {
    let mut header = [0u8; 4];

    stream.read_exact(&mut header).await?;

    let version = header[0];
    let command = header[1];
    let reserved = header[2];
    let address_type = header[3];

    if version != SOCKS_VERSION {
        return Err(RequestError::new(
            REP_GENERAL_FAILURE,
            "Unsupported SOCKS version",
        ));
    }

    if command != CONNECT {
        return Err(RequestError::new(
            REP_COMMAND_NOT_SUPPORTED,
            "Unsupported SOCKS command",
        ));
    }

    if reserved != 0x00 {
        return Err(RequestError::new(
            REP_GENERAL_FAILURE,
            "Invalid reserved field",
        ));
    }

    let host = match address_type {
        IPV4 => {
            let mut address = [0u8; 4];

            stream.read_exact(&mut address).await?;

            Ipv4Addr::from(address).to_string()
        }

        DOMAIN => {
            let mut length = [0u8; 1];

            stream.read_exact(&mut length).await?;

            if length[0] == 0 {
                return Err(RequestError::new(
                    REP_ADDRESS_NOT_SUPPORTED,
                    "Empty domain name",
                ));
            }

            let mut domain = vec![0u8; length[0] as usize];

            stream.read_exact(&mut domain).await?;

            String::from_utf8(domain).map_err(|_| {
                RequestError::new(REP_ADDRESS_NOT_SUPPORTED, "Invalid domain encoding")
            })?
        }

        IPV6 => {
            let mut address = [0u8; 16];

            stream.read_exact(&mut address).await?;

            Ipv6Addr::from(address).to_string()
        }

        _ => {
            return Err(RequestError::new(
                REP_ADDRESS_NOT_SUPPORTED,
                "Unsupported address type",
            ));
        }
    };

    let mut port_bytes = [0u8; 2];

    stream.read_exact(&mut port_bytes).await?;

    let port = u16::from_be_bytes(port_bytes);

    if port == 0 {
        return Err(RequestError::new(
            REP_GENERAL_FAILURE,
            "Invalid destination port",
        ));
    }

    Ok(ConnectRequest { host, port })
}

/// Send a SOCKS5 reply.
async fn send_reply(
    stream: &mut TcpStream,
    reply_code: u8,
    bound_address: Option<SocketAddr>,
) -> io::Result<()> {
    let address =
        bound_address.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

    let mut response = Vec::with_capacity(22);

    response.push(SOCKS_VERSION);
    response.push(reply_code);
    response.push(0x00);

    match address.ip() {
        IpAddr::V4(ip) => {
            response.push(IPV4);
            response.extend_from_slice(&ip.octets());
        }

        IpAddr::V6(ip) => {
            response.push(IPV6);
            response.extend_from_slice(&ip.octets());
        }
    }

    response.extend_from_slice(&address.port().to_be_bytes());

    stream.write_all(&response).await
}
