use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

use crate::proxy::{context::ProxyContext, tunnel, udp::tunnel as udp_tunnel};
const SOCKS_VERSION: u8 = 0x05;

const NO_AUTHENTICATION: u8 = 0x00;
const NO_ACCEPTABLE_METHODS: u8 = 0xFF;

const CONNECT: u8 = 0x01;
const BIND: u8 = 0x02;
const UDP_ASSOCIATE: u8 = 0x03;

const IPV4: u8 = 0x01;
const DOMAIN: u8 = 0x03;
const IPV6: u8 = 0x04;

const REP_SUCCESS: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocksCommand {
    Connect,
    UdpAssociate,
}

#[derive(Debug)]
struct SocksRequest {
    command: SocksCommand,
    host: String,
    port: u16,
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

/// Run the asynchronous SOCKS5 listener using a shared ProxyContext.
pub async fn run_listener(address: &str, context: Arc<ProxyContext>) -> io::Result<()> {
    let listener = TcpListener::bind(address).await?;

    log::info!("SOCKS5 listener started on {address}");

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let context = Arc::clone(&context);

                log::debug!("SOCKS5 client connected: {peer}");

                tokio::spawn(async move {
                    if let Err(error) = handle_client(stream, context).await {
                        log::warn!("SOCKS5 client {peer} failed: {error}");
                    }

                    log::debug!("SOCKS5 client disconnected: {peer}");
                });
            }

            Err(error) => {
                log::warn!("SOCKS5 accept failed: {error}");
            }
        }
    }
}

/// Handle one SOCKS5 client.
async fn handle_client(mut stream: TcpStream, context: Arc<ProxyContext>) -> io::Result<()> {
    stream.set_nodelay(true)?;

    // Step 1: SOCKS5 handshake.
    handle_handshake(&mut stream).await?;

    // Step 2: Read and parse the SOCKS5 request.
    let request = match read_socks5_request(&mut stream).await {
        Ok(request) => request,
        Err(error) => {
            let _ = send_reply(&mut stream, error.reply_code, None).await;

            return Err(error.source);
        }
    };

    // Step 3: Dispatch the requested command.
    match request.command {
        SocksCommand::Connect => handle_connect(stream, request, context).await,

        SocksCommand::UdpAssociate => handle_udp_associate(stream, request, context).await,
    }
}

/// Handle a SOCKS5 TCP CONNECT request.
async fn handle_connect(
    mut stream: TcpStream,
    request: SocksRequest,
    context: Arc<ProxyContext>,
) -> io::Result<()> {
    log::debug!(
        "SOCKS5 CONNECT requested: {}:{}",
        request.host,
        request.port
    );

    // Step 1: Build the destination authority.
    let target_authority = build_target_authority(&request.host, request.port);

    log::debug!("Opening HTTP/2 CONNECT for {target_authority}");

    // Step 2: Open an authenticated HTTP/2 CONNECT stream.
    let http2_tunnel = match context.open_tunnel(&target_authority).await {
        Ok(tunnel) => tunnel,

        Err(error) => {
            log::warn!("HTTP/2 CONNECT failed for {target_authority}: {error}");

            send_reply(&mut stream, REP_GENERAL_FAILURE, None).await?;

            return Err(io::Error::other(error));
        }
    };

    // Step 3: Notify the SOCKS5 client that the connection succeeded.
    send_reply(&mut stream, REP_SUCCESS, None).await?;

    log::debug!(
        "SOCKS5 CONNECT established: {}:{}",
        request.host,
        request.port
    );

    // Step 4: Relay data in both directions.
    tunnel::relay(stream, http2_tunnel)
        .await
        .map_err(io::Error::other)?;

    Ok(())
}

//Handle a SOCKS5 UDP Associate req
// Handle a SOCKS5 UDP ASSOCIATE request.
async fn handle_udp_associate(
    mut stream: TcpStream,
    request: SocksRequest,
    context: Arc<ProxyContext>,
) -> io::Result<()> {
    log::debug!(
        "SOCKS5 UDP ASSOCIATE requested: {}:{}",
        request.host,
        request.port
    );

    // Step 1: Get the local address of the accepted TCP connection.
    let local_address = match stream.local_addr() {
        Ok(address) => address,

        Err(error) => {
            let _ = send_reply(&mut stream, REP_GENERAL_FAILURE, None).await;
            return Err(error);
        }
    };

    if local_address.ip().is_unspecified() {
        let _ = send_reply(&mut stream, REP_GENERAL_FAILURE, None).await;

        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "SOCKS5 listener must use a concrete local IP address for UDP ASSOCIATE",
        ));
    }

    // Step 2: Build a UDP bind address on the same local interface.
    let udp_bind_address = udp_tunnel::udp_bind_address_for_tcp(local_address);

    // Step 3: Bind the UDP relay socket.
    let udp_socket = match UdpSocket::bind(udp_bind_address).await {
        Ok(socket) => socket,

        Err(error) => {
            let _ = send_reply(&mut stream, REP_GENERAL_FAILURE, None).await;
            return Err(error);
        }
    };

    // Step 4: Get the actual address and assigned port.
    let bound_address = match udp_socket.local_addr() {
        Ok(address) => address,

        Err(error) => {
            let _ = send_reply(&mut stream, REP_GENERAL_FAILURE, None).await;
            return Err(error);
        }
    };

    if bound_address.ip().is_unspecified() || bound_address.port() == 0 {
        let _ = send_reply(&mut stream, REP_GENERAL_FAILURE, None).await;

        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "UDP relay has an invalid bound address",
        ));
    }

    // Step 5: Tell the SOCKS5 client where to send UDP datagrams.
    send_reply(&mut stream, REP_SUCCESS, Some(bound_address)).await?;

    log::info!("SOCKS5 UDP relay listening on {bound_address}");

    // Step 6: Start the UDP <-> MASQUE relay.
    udp_tunnel::relay_association(stream, udp_socket, request.port, context).await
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

/// Read and parse a SOCKS5 request.
async fn read_socks5_request(stream: &mut TcpStream) -> Result<SocksRequest, RequestError> {
    let mut header = [0u8; 4];

    stream.read_exact(&mut header).await?;

    let version = header[0];
    let command = header[1];
    let reserved = header[2];
    let address_type = header[3];

    if version != SOCKS_VERSION {
        return Err(RequestError::new(
            REP_GENERAL_FAILURE,
            "Unsupported SOCKS version.",
        ));
    }

    if reserved != 0x00 {
        return Err(RequestError::new(
            REP_GENERAL_FAILURE,
            "Invalid reserved field",
        ));
    }

    // Identify the requested SOCKS5 command.
    let command = match command {
        CONNECT => SocksCommand::Connect,

        UDP_ASSOCIATE => SocksCommand::UdpAssociate,

        BIND => {
            return Err(RequestError::new(
                REP_COMMAND_NOT_SUPPORTED,
                "SOCKS5 BIND is not supported",
            ));
        }

        _ => {
            return Err(RequestError::new(
                REP_COMMAND_NOT_SUPPORTED,
                "Unsupported SOCKS command",
            ));
        }
    };

    // Parse the destination or requested UDP client endpoint.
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

    // Port zero is allowed for UDP ASSOCIATE when the client
    // does not yet know which local UDP port it will use.
    if command == SocksCommand::Connect && port == 0 {
        return Err(RequestError::new(
            REP_GENERAL_FAILURE,
            "Invalid destination port",
        ));
    }

    Ok(SocksRequest {
        command,
        host,
        port,
    })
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
