use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;

const SOCKS_VERSION: u8 = 0x05;

const NO_AUTHENTICATION: u8 = 0x00;
const NO_ACCEPTABLE_METHODS: u8 = 0xFF;

const CONNECT: u8 = 0x01;

const IPV4: u8 = 0x01;
const DOMAIN: u8 = 0x03;
const IPV6: u8 = 0x04;

const REP_SUCCESS: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_TTL_EXPIRED: u8 = 0x06;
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

pub fn start_listener(address: &str) -> io::Result<()> {
    let listener = TcpListener::bind(address)?;

    println!("SOCKS5 proxy listening on {address}");

    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let peer = stream.peer_addr()?;

                println!("Client connected: {peer}");

                thread::spawn(move || {
                    if let Err(error) = handle_client(stream) {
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

    Ok(())
}

fn handle_client(mut stream: TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;

    handle_handshake(&mut stream)?;

    let request = match read_connect_request(&mut stream) {
        Ok(request) => request,

        Err(error) => {
            let _ = send_reply(&mut stream, error.reply_code, None);

            return Err(error.source);
        }
    };

    println!("CONNECT requested: {}:{}", request.host, request.port);

    let destination = match TcpStream::connect((request.host.as_str(), request.port)) {
        Ok(destination) => destination,

        Err(error) => {
            let reply_code = map_connection_error(&error);

            send_reply(&mut stream, reply_code, None)?;

            return Err(error);
        }
    };

    destination.set_nodelay(true)?;

    let bound_address = destination.local_addr()?;

    send_reply(&mut stream, REP_SUCCESS, Some(bound_address))?;

    println!("Connected to {}:{}", request.host, request.port);

    relay_data(stream, destination)
}

fn handle_handshake(stream: &mut TcpStream) -> io::Result<()> {
    let mut header = [0u8; 2];

    stream.read_exact(&mut header)?;

    let version = header[0];
    let method_count = header[1];

    if version != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported SOCKS version",
        ));
    }

    let mut methods = vec![0u8; method_count as usize];

    stream.read_exact(&mut methods)?;

    if methods.contains(&NO_AUTHENTICATION) {
        stream.write_all(&[SOCKS_VERSION, NO_AUTHENTICATION])?;
    } else {
        stream.write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHODS])?;

        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "No acceptable authentication method",
        ));
    }

    Ok(())
}

fn read_connect_request(stream: &mut TcpStream) -> Result<ConnectRequest, RequestError> {
    let mut header = [0u8; 4];

    stream.read_exact(&mut header)?;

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

            stream.read_exact(&mut address)?;

            Ipv4Addr::from(address).to_string()
        }

        DOMAIN => {
            let mut length = [0u8; 1];

            stream.read_exact(&mut length)?;

            if length[0] == 0 {
                return Err(RequestError::new(
                    REP_ADDRESS_NOT_SUPPORTED,
                    "Empty domain name",
                ));
            }

            let mut domain = vec![0u8; length[0] as usize];

            stream.read_exact(&mut domain)?;

            String::from_utf8(domain).map_err(|_| {
                RequestError::new(REP_ADDRESS_NOT_SUPPORTED, "Invalid domain encoding")
            })?
        }

        IPV6 => {
            let mut address = [0u8; 16];

            stream.read_exact(&mut address)?;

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

    stream.read_exact(&mut port_bytes)?;

    let port = u16::from_be_bytes(port_bytes);

    Ok(ConnectRequest { host, port })
}

fn send_reply(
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

    stream.write_all(&response)
}

fn map_connection_error(error: &io::Error) -> u8 {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,

        io::ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,

        io::ErrorKind::HostUnreachable => REP_HOST_UNREACHABLE,

        io::ErrorKind::TimedOut => REP_TTL_EXPIRED,

        _ => REP_GENERAL_FAILURE,
    }
}

fn relay_data(client: TcpStream, destination: TcpStream) -> io::Result<()> {
    let mut client_reader = client.try_clone()?;
    let mut destination_reader = destination.try_clone()?;

    let mut client_writer = client;
    let mut destination_writer = destination;

    println!("Starting bidirectional relay");

    let client_to_destination = thread::spawn(move || {
        let result = io::copy(&mut client_reader, &mut destination_writer);

        let _ = destination_writer.shutdown(Shutdown::Write);

        result
    });

    let destination_to_client = thread::spawn(move || {
        let result = io::copy(&mut destination_reader, &mut client_writer);

        let _ = client_writer.shutdown(Shutdown::Write);

        result
    });

    let sent = client_to_destination
        .join()
        .map_err(|_| io::Error::other("Client-to-destination thread panicked"))??;

    let received = destination_to_client
        .join()
        .map_err(|_| io::Error::other("Destination-to-client thread panicked"))??;

    println!("Client -> Destination: {sent} bytes");
    println!("Destination -> Client: {received} bytes");

    Ok(())
}
