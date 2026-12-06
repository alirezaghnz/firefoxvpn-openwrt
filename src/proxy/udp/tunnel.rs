//! SOCKS5 UDP ASSOCIATE <-> MASQUE CONNECT-UDP relay.
//!
//! One CONNECT-UDP HTTP/2 stream is kept for each destination (host, port).
//! Local SOCKS5 UDP packets are converted to RFC 9297 DATAGRAM capsules;
//! response capsules are converted back to SOCKS5 UDP packets.

use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
};

use bytes::Bytes;
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
};

use crate::proxy::{
    service::ProxyService,
    udp::{
        capsule::{MAX_UDP_PAYLOAD, encode_datagram, take_next_datagram},
        session::{UdpHttp2Session, UdpHttp2Tunnel},
    },
};

const SOCKS5_UDP_IPV4: u8 = 0x01;
const SOCKS5_UDP_DOMAIN: u8 = 0x03;
const SOCKS5_UDP_IPV6: u8 = 0x04;

// Keep per-association memory and HTTP/2 stream usage bounded on the router.
const MAX_FLOWS_PER_ASSOCIATION: usize = 16;
const FLOW_QUEUE_CAPACITY: usize = 4;
const UDP_BUFFER_SIZE: usize = 65_535;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct Destination {
    host: String,
    port: u16,
}

struct FlowEntry {
    sender: mpsc::Sender<Bytes>,
    task: JoinHandle<()>,
}

/// Run one SOCKS5 UDP association until its TCP control connection closes.
///
/// `expected_client_port` comes from the UDP ASSOCIATE request. A value of
/// zero means the client did not know its UDP source port yet; in that case,
/// the first datagram from the TCP peer's IP address fixes the endpoint.
/// The expected client IP is always taken from the TCP control connection,
/// not trusted from the UDP packet itself.
pub async fn relay_association(
    mut control_stream: TcpStream,
    udp_socket: UdpSocket,
    expected_client_port: u16,
    service: Arc<ProxyService>,
    session: Arc<UdpHttp2Session>,
) -> io::Result<()> {
    let tcp_peer = control_stream.peer_addr()?;
    let expected_ip = normalize_ip(tcp_peer.ip());

    let mut client_udp_addr = if expected_client_port == 0 {
        None
    } else {
        Some(socket_addr_with_port(tcp_peer, expected_client_port))
    };

    let udp_socket = Arc::new(udp_socket);
    let mut flows: HashMap<Destination, FlowEntry> = HashMap::new();
    let mut udp_buffer = vec![0u8; UDP_BUFFER_SIZE];
    let mut control_probe = [0u8; 256];

    println!("SOCKS5 UDP association started for {tcp_peer}");

    loop {
        tokio::select! {
            // RFC 1928 ties the UDP association lifetime to this TCP socket.
            read_result = control_stream.read(&mut control_probe) => {
                match read_result {
                    Ok(0) => {
                        println!("SOCKS5 UDP control connection closed");
                        break;
                    }
                    Ok(_) => {
                        // No application data is expected on the control
                        // channel after UDP ASSOCIATE. Consume it only so
                        // that a close can still be detected on a later read.
                    }
                    Err(error) => {
                        eprintln!("SOCKS5 UDP control read failed: {error}");
                        break;
                    }
                }
            }

            recv_result = udp_socket.recv_from(&mut udp_buffer) => {
                let (packet_len, source) = match recv_result {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("SOCKS5 UDP receive failed: {error}");
                        continue;
                    }
                };

                // RFC 1928 requires the relay to reject packets from an IP
                // address other than the IP associated with the TCP client.
                if normalize_ip(source.ip()) != expected_ip {
                    continue;
                }

                if let Some(expected) = client_udp_addr {
                    if source.port() != expected.port() {
                        continue;
                    }
                } else {
                    client_udp_addr = Some(source);
                    println!("SOCKS5 UDP client endpoint learned: {source}");
                }

                let (destination, payload) = match parse_socks5_udp_packet(&udp_buffer[..packet_len]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        // Invalid and fragmented packets are silently dropped,
                        // as specified for a relay that does not support FRAG.
                        eprintln!("Dropping invalid SOCKS5 UDP packet: {error}");
                        continue;
                    }
                };

                // Remove completed flows before checking the per-association cap.
                flows.retain(|_, flow| !flow.task.is_finished());

                if !flows.contains_key(&destination) {
                    if flows.len() >= MAX_FLOWS_PER_ASSOCIATION {
                        eprintln!("Dropping UDP packet: association reached its flow limit");
                        continue;
                    }

                    let proxy_pass = match service.proxy_pass_token() {
                        Ok(token) => token,
                        Err(error) => {
                            eprintln!("Cannot obtain Guardian Proxy Pass for UDP: {error}");
                            continue;
                        }
                    };

                    // Each destination gets one persistent CONNECT-UDP stream.
                    // The stream is reused for subsequent packets to that target.
                    let http2_tunnel = match session
                        .open_tunnel(&destination.host, destination.port, &proxy_pass)
                        .await
                    {
                        Ok(tunnel) => tunnel,
                        Err(error) => {
                            eprintln!(
                                "CONNECT-UDP failed for {}:{}: {error}",
                                destination.host, destination.port
                            );
                            continue;
                        }
                    };

                    let (sender, receiver) = mpsc::channel(FLOW_QUEUE_CAPACITY);
                    let flow_socket = Arc::clone(&udp_socket);
                    let response_client = client_udp_addr.expect("client endpoint was set above");
                    let flow_destination = destination.clone();

                    let task = tokio::spawn(async move {
                        if let Err(error) = run_flow(
                            http2_tunnel,
                            receiver,
                            flow_socket,
                            response_client,
                            flow_destination.clone(),
                        ).await {
                            eprintln!(
                                "UDP flow {}:{} ended: {error}",
                                flow_destination.host, flow_destination.port
                            );
                        }
                    });

                    flows.insert(destination.clone(), FlowEntry { sender, task });
                    println!("SOCKS5 UDP flow opened: {}:{}", destination.host, destination.port);
                }

                if let Some(flow) = flows.get(&destination) {
                    // UDP is best-effort. If a target is slow, drop a packet
                    // rather than allowing an unbounded queue to grow.
                    if flow.sender.try_send(Bytes::copy_from_slice(payload)).is_err() {
                        // The flow may have closed or its bounded queue may be full.
                    }
                }
            }
        }
    }

    for (_, flow) in flows.drain() {
        flow.task.abort();
    }

    println!("SOCKS5 UDP association stopped");
    Ok(())
}

async fn run_flow(
    tunnel: UdpHttp2Tunnel,
    mut outgoing_packets: mpsc::Receiver<Bytes>,
    udp_socket: Arc<UdpSocket>,
    client_address: SocketAddr,
    destination: Destination,
) -> Result<(), String> {
    // Keep the HTTP/2 session alive for as long as either direction is active.
    let (send_stream, recv_stream, _session_guard) = tunnel.into_parts();

    let upload = send_capsules(send_stream, &mut outgoing_packets);
    let download = receive_capsules(recv_stream, udp_socket, client_address, destination);

    // If either half closes, stop the other half too. `try_join!` would wait
    // indefinitely when the peer closes only its receive direction.
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

async fn send_capsules(
    mut send_stream: h2::SendStream<Bytes>,
    packets: &mut mpsc::Receiver<Bytes>,
) -> Result<(), String> {
    while let Some(packet) = packets.recv().await {
        let capsule = encode_datagram(&packet)?;
        send_h2_data(&mut send_stream, capsule).await?;
    }

    send_stream
        .send_data(Bytes::new(), true)
        .map_err(|error| format!("Failed to close CONNECT-UDP send side: {error}"))?;

    Ok(())
}

/// Send a capsule while respecting both HTTP/2 stream and connection flow control.
async fn send_h2_data(send_stream: &mut h2::SendStream<Bytes>, data: Bytes) -> Result<(), String> {
    let mut offset = 0usize;

    while offset < data.len() {
        let remaining = data.len() - offset;
        let mut capacity = send_stream.capacity();

        if capacity == 0 {
            send_stream.reserve_capacity(remaining);

            capacity = poll_fn(|context| send_stream.poll_capacity(context))
                .await
                .ok_or_else(|| "HTTP/2 send stream closed while waiting for capacity".to_string())?
                .map_err(|error| format!("HTTP/2 flow-control error: {error}"))?;
        }

        if capacity == 0 {
            continue;
        }

        let chunk_len = capacity.min(remaining);
        let chunk = data.slice(offset..offset + chunk_len);

        send_stream
            .send_data(chunk, false)
            .map_err(|error| format!("HTTP/2 DATA send failed: {error}"))?;

        offset += chunk_len;
    }

    Ok(())
}

async fn receive_capsules(
    mut recv_stream: h2::RecvStream,
    udp_socket: Arc<UdpSocket>,
    client_address: SocketAddr,
    destination: Destination,
) -> Result<(), String> {
    let mut capsule_buffer = Vec::with_capacity(4096);

    while let Some(chunk) = recv_stream.data().await {
        let chunk = chunk.map_err(|error| format!("HTTP/2 DATA receive failed: {error}"))?;
        let chunk_len = chunk.len();

        capsule_buffer.extend_from_slice(&chunk);

        if chunk_len != 0 {
            recv_stream
                .flow_control()
                .release_capacity(chunk_len)
                .map_err(|error| format!("HTTP/2 receive flow-control error: {error}"))?;
        }

        while let Some(payload) = take_next_datagram(&mut capsule_buffer)? {
            let response = encode_socks5_udp_packet(&destination.host, destination.port, &payload)?;

            // A too-large response or a transient local UDP error drops this
            // datagram; it must not tear down the shared HTTP/2 session.
            if let Err(error) = udp_socket.send_to(&response, client_address).await {
                eprintln!("Dropping local SOCKS5 UDP response: {error}");
            }
        }

        // The capsule decoder bounds individual capsule sizes. This extra
        // guard bounds memory if a peer keeps sending an incomplete capsule.
        if capsule_buffer.len() > MAX_UDP_PAYLOAD + 32 {
            return Err("Incomplete Capsule buffer exceeded its size limit".to_string());
        }
    }

    Err("CONNECT-UDP receive stream closed".to_string())
}

fn parse_socks5_udp_packet(packet: &[u8]) -> Result<(Destination, &[u8]), String> {
    if packet.len() < 4 {
        return Err("packet is shorter than the SOCKS5 UDP header".to_string());
    }

    if packet[0] != 0 || packet[1] != 0 {
        return Err("RSV field is not zero".to_string());
    }

    // Fragment reassembly is optional in RFC 1928. This first implementation
    // deliberately supports only standalone datagrams (FRAG = 0).
    if packet[2] != 0 {
        return Err("fragmented UDP datagrams are not supported".to_string());
    }

    let address_type = packet[3];
    let mut offset = 4usize;

    let host = match address_type {
        SOCKS5_UDP_IPV4 => {
            let end = offset + 4;
            let bytes: [u8; 4] = packet
                .get(offset..end)
                .ok_or_else(|| "truncated IPv4 address".to_string())?
                .try_into()
                .expect("slice length was checked");
            offset = end;
            IpAddr::V4(Ipv4Addr::from(bytes)).to_string()
        }
        SOCKS5_UDP_IPV6 => {
            let end = offset + 16;
            let bytes: [u8; 16] = packet
                .get(offset..end)
                .ok_or_else(|| "truncated IPv6 address".to_string())?
                .try_into()
                .expect("slice length was checked");
            offset = end;
            IpAddr::V6(std::net::Ipv6Addr::from(bytes)).to_string()
        }
        SOCKS5_UDP_DOMAIN => {
            let length = *packet
                .get(offset)
                .ok_or_else(|| "missing domain length".to_string())?
                as usize;
            offset += 1;

            if length == 0 {
                return Err("empty destination domain".to_string());
            }

            let end = offset + length;
            let domain = std::str::from_utf8(
                packet
                    .get(offset..end)
                    .ok_or_else(|| "truncated destination domain".to_string())?,
            )
            .map_err(|_| "destination domain is not valid UTF-8".to_string())?;

            if !domain.is_ascii() {
                return Err("non-ASCII destination domains must be IDNA encoded".to_string());
            }

            offset = end;
            domain.trim_end_matches('.').to_ascii_lowercase()
        }
        _ => return Err("unsupported SOCKS5 UDP address type".to_string()),
    };

    let port_bytes: [u8; 2] = packet
        .get(offset..offset + 2)
        .ok_or_else(|| "truncated destination port".to_string())?
        .try_into()
        .expect("slice length was checked");
    let port = u16::from_be_bytes(port_bytes);
    offset += 2;

    if host.is_empty() || port == 0 {
        return Err("destination host and port must be non-empty".to_string());
    }

    let payload = &packet[offset..];

    if payload.len() > MAX_UDP_PAYLOAD {
        return Err("UDP payload exceeds the maximum supported size".to_string());
    }

    Ok((Destination { host, port }, payload))
}

fn encode_socks5_udp_packet(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut packet = Vec::with_capacity(payload.len() + 22);
    packet.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV + FRAG

    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(ip) => {
                packet.push(SOCKS5_UDP_IPV4);
                packet.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                packet.push(SOCKS5_UDP_IPV6);
                packet.extend_from_slice(&ip.octets());
            }
        }
    } else {
        let domain = host.as_bytes();
        if domain.is_empty() || domain.len() > u8::MAX as usize || !host.is_ascii() {
            return Err("cannot encode destination domain in SOCKS5 UDP header".to_string());
        }

        packet.push(SOCKS5_UDP_DOMAIN);
        packet.push(domain.len() as u8);
        packet.extend_from_slice(domain);
    }

    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
    Ok(packet)
}

/// Use the actual TCP peer IP and normalize IPv4-mapped IPv6 addresses.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
    }
}

fn socket_addr_with_port(address: SocketAddr, port: u16) -> SocketAddr {
    match address {
        SocketAddr::V4(address) => SocketAddr::V4(SocketAddrV4::new(*address.ip(), port)),
        SocketAddr::V6(address) => SocketAddr::V6(SocketAddrV6::new(
            *address.ip(),
            port,
            address.flowinfo(),
            address.scope_id(),
        )),
    }
}

/// Construct a UDP bind address on the same local interface as the accepted
/// TCP control connection, preserving an IPv6 scope ID when present.
pub fn udp_bind_address_for_tcp(local_address: SocketAddr) -> SocketAddr {
    match local_address {
        SocketAddr::V4(address) => SocketAddr::V4(SocketAddrV4::new(*address.ip(), 0)),
        SocketAddr::V6(address) => SocketAddr::V6(SocketAddrV6::new(
            *address.ip(),
            0,
            address.flowinfo(),
            address.scope_id(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_udp_packet() {
        let packet = [0, 0, 0, SOCKS5_UDP_IPV4, 192, 0, 2, 1, 0x01, 0xbb, 1, 2, 3];
        let (destination, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(destination.host, "192.0.2.1");
        assert_eq!(destination.port, 443);
        assert_eq!(payload, &[1, 2, 3]);
    }

    #[test]
    fn parses_domain_udp_packet() {
        let packet = [
            0,
            0,
            0,
            SOCKS5_UDP_DOMAIN,
            11,
            b'e',
            b'x',
            b'a',
            b'm',
            b'p',
            b'l',
            b'e',
            b'.',
            b'c',
            b'o',
            b'm',
            0x00,
            0x35,
            9,
        ];
        let (destination, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(destination.host, "example.com");
        assert_eq!(destination.port, 53);
        assert_eq!(payload, &[9]);
    }

    #[test]
    fn parses_ipv6_udp_packet() {
        let mut packet = vec![0, 0, 0, SOCKS5_UDP_IPV6];
        packet.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&53u16.to_be_bytes());
        packet.extend_from_slice(&[7, 8]);

        let (destination, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(destination.host, "::1");
        assert_eq!(destination.port, 53);
        assert_eq!(payload, &[7, 8]);
    }

    #[test]
    fn drops_nonzero_fragment_field() {
        let packet = [0, 0, 1, SOCKS5_UDP_IPV4, 192, 0, 2, 1, 0, 53];
        assert!(parse_socks5_udp_packet(&packet).is_err());
    }

    #[test]
    fn encodes_response_udp_packet() {
        let packet = encode_socks5_udp_packet("192.0.2.10", 1234, &[4, 5]).unwrap();
        assert_eq!(
            &packet[..10],
            &[0, 0, 0, SOCKS5_UDP_IPV4, 192, 0, 2, 10, 0x04, 0xd2]
        );
        assert_eq!(&packet[10..], &[4, 5]);
    }
}
