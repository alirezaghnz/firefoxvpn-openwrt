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
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
    time::Instant,
};

use crate::proxy::{
    context::ProxyContext,
    udp::{
        capsule::{MAX_UDP_PAYLOAD, encode_datagram, take_next_datagram},
        session::UdpHttp2Tunnel,
    },
};

const SOCKS5_UDP_IPV4: u8 = 0x01;
const SOCKS5_UDP_DOMAIN: u8 = 0x03;
const SOCKS5_UDP_IPV6: u8 = 0x04;

// Keep per-association memory and HTTP/2 stream usage bounded on the router.
const MAX_FLOWS_PER_ASSOCIATION: usize = 16;
const FLOW_QUEUE_CAPACITY: usize = 4;
const UDP_BUFFER_SIZE: usize = 65_535;
const UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_FLOW_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const UDP_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_FRAGMENT_ASSEMBLIES: usize = 8;
const UDP_DROP_LOG_INTERVAL: u64 = 64;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct Destination {
    host: String,
    port: u16,
}

struct FlowEntry {
    sender: mpsc::Sender<Bytes>,
    task: AbortOnDropTask,
    last_activity: Instant,
}

struct AbortOnDropTask(Option<JoinHandle<()>>);

impl AbortOnDropTask {
    fn new(task: JoinHandle<()>) -> Self {
        Self(Some(task))
    }

    fn is_finished(&self) -> bool {
        self.0
            .as_ref()
            .map(|task| task.is_finished())
            .unwrap_or(true)
    }

    fn abort(&self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }

    async fn abort_and_wait(mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for AbortOnDropTask {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

struct FragmentEntry {
    next_sequence: u8,
    payload: Vec<u8>,
    updated_at: Instant,
}

#[derive(Default)]
struct FragmentAssembler {
    entries: HashMap<Destination, FragmentEntry>,
}

impl FragmentAssembler {
    fn push(
        &mut self,
        destination: &Destination,
        fragment: u8,
        payload: &[u8],
        now: Instant,
    ) -> Result<Option<Vec<u8>>, String> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err("UDP fragment exceeds the maximum payload size".to_string());
        }

        if fragment == 0 {
            // An unfragmented packet supersedes any incomplete assembly for
            // the same destination; never mix two independent datagrams.
            self.entries.remove(destination);
            return Ok(Some(payload.to_vec()));
        }

        let sequence = fragment & 0x7f;
        let is_final = fragment & 0x80 != 0;
        if sequence == 0 {
            self.entries.remove(destination);
            return Err("fragment sequence number zero is invalid".to_string());
        }

        if sequence == 1 {
            self.entries.remove(destination);
            if is_final {
                return Ok(Some(payload.to_vec()));
            }
            if self.entries.len() >= MAX_FRAGMENT_ASSEMBLIES {
                return Err("too many incomplete SOCKS5 UDP fragment assemblies".to_string());
            }
            self.entries.insert(
                destination.clone(),
                FragmentEntry {
                    next_sequence: 2,
                    payload: payload.to_vec(),
                    updated_at: now,
                },
            );
            return Ok(None);
        }

        // Remove the state while mutating it. This also ensures malformed
        // sequences cannot leave a partially assembled datagram behind.
        let Some(mut entry) = self.entries.remove(destination) else {
            return Err("fragment arrived without an initial fragment".to_string());
        };

        if now.duration_since(entry.updated_at) > UDP_FRAGMENT_TIMEOUT {
            return Err("SOCKS5 UDP fragment assembly expired".to_string());
        }

        if sequence != entry.next_sequence {
            return Err("SOCKS5 UDP fragments arrived out of order".to_string());
        }

        let new_len = entry
            .payload
            .len()
            .checked_add(payload.len())
            .ok_or_else(|| "SOCKS5 UDP fragment length overflow".to_string())?;
        if new_len > MAX_UDP_PAYLOAD {
            return Err("reassembled UDP payload exceeds the maximum size".to_string());
        }

        entry.payload.extend_from_slice(payload);
        entry.updated_at = now;

        if is_final {
            return Ok(Some(entry.payload));
        }

        if sequence == 127 {
            return Err("SOCKS5 UDP fragment sequence space exhausted".to_string());
        }

        entry.next_sequence = sequence + 1;
        self.entries.insert(destination.clone(), entry);
        Ok(None)
    }

    fn retain_recent(&mut self, now: Instant) {
        self.entries
            .retain(|_, entry| now.duration_since(entry.updated_at) <= UDP_FRAGMENT_TIMEOUT);
    }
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
    context: Arc<ProxyContext>,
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
    let mut fragments = FragmentAssembler::default();
    let mut udp_buffer = vec![0u8; UDP_BUFFER_SIZE];
    let mut control_probe = [0u8; 256];
    let mut cleanup_interval = tokio::time::interval(UDP_FLOW_CLEANUP_INTERVAL);
    cleanup_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut queue_drops = 0u64;
    let mut flow_limit_drops = 0u64;

    log::info!("SOCKS5 UDP association started for {tcp_peer}");

    loop {
        tokio::select! {
            // RFC 1928 ties the UDP association lifetime to this TCP socket.
            read_result = control_stream.read(&mut control_probe) => {
                match read_result {
                    Ok(0) => {
                        log::debug!("SOCKS5 UDP control connection closed for {tcp_peer}");
                        break;
                    }
                    Ok(_) => {
                        // No application data is expected on the control channel.
                    }
                    Err(error) => {
                        log::debug!("SOCKS5 UDP control read ended for {tcp_peer}: {error}");
                        break;
                    }
                }
            }

            recv_result = udp_socket.recv_from(&mut udp_buffer) => {
                let (packet_len, source) = match recv_result {
                    Ok(value) => value,
                    Err(error) => {
                        log::warn!("SOCKS5 UDP receive failed: {error}");
                        continue;
                    }
                };

                if normalize_ip(source.ip()) != expected_ip {
                    continue;
                }

                if let Some(expected) = client_udp_addr {
                    if source.port() != expected.port() {
                        continue;
                    }
                } else {
                    client_udp_addr = Some(source);
                    log::debug!("SOCKS5 UDP client endpoint learned: {source}");
                }

                let (destination, fragment, payload) = match parse_socks5_udp_packet(&udp_buffer[..packet_len]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        log::trace!("Ignoring invalid SOCKS5 UDP packet: {error}");
                        continue;
                    }
                };

                let now = Instant::now();
                fragments.retain_recent(now);
                let payload = match fragments.push(&destination, fragment, payload, now) {
                    Ok(Some(payload)) => payload,
                    Ok(None) => continue,
                    Err(error) => {
                        log::trace!("Ignoring SOCKS5 UDP fragment: {error}");
                        continue;
                    }
                };

                flows.retain(|_, flow| {
                    let expired = flow.task.is_finished()
                        || now.duration_since(flow.last_activity) >= UDP_FLOW_IDLE_TIMEOUT;
                    if expired && !flow.task.is_finished() {
                        flow.task.abort();
                    }
                    !expired
                });

                if !flows.contains_key(&destination) {
                    if flows.len() >= MAX_FLOWS_PER_ASSOCIATION {
                        flow_limit_drops += 1;
                        if flow_limit_drops % UDP_DROP_LOG_INTERVAL == 0 {
                            log::warn!("Dropped {flow_limit_drops} SOCKS5 UDP datagrams because the association flow limit ({MAX_FLOWS_PER_ASSOCIATION}) was reached");
                        }
                        continue;
                    }

                    let (sender, receiver) = mpsc::channel(FLOW_QUEUE_CAPACITY);
                    let flow_socket = Arc::clone(&udp_socket);
                    let response_client = client_udp_addr.expect("client endpoint was set above");
                    let flow_destination = destination.clone();
                    let target_host = flow_destination.host.clone();
                    let target_port = flow_destination.port;
                    let flow_context = Arc::clone(&context);

                    // Negotiate each remote UDP stream independently. This
                    // keeps the association reader responsive to unrelated
                    // destinations while CONNECT-UDP is being established.
                    let task = AbortOnDropTask::new(tokio::spawn(async move {
                        let http2_tunnel = match flow_context
                            .open_udp_tunnel(&target_host, target_port)
                            .await
                        {
                            Ok(tunnel) => tunnel,
                            Err(error) => {
                                log::debug!("CONNECT-UDP unavailable for {target_host}:{target_port}: {error}");
                                return;
                            }
                        };

                        log::debug!("SOCKS5 UDP tunnel established for {target_host}:{target_port}");
                        if let Err(error) = run_flow(
                            http2_tunnel,
                            receiver,
                            flow_socket,
                            response_client,
                            flow_destination.clone(),
                        ).await {
                            log::debug!("SOCKS5 UDP flow {}:{} ended: {error}", flow_destination.host, flow_destination.port);
                        }
                    }));

                    flows.insert(
                        destination.clone(),
                        FlowEntry { sender, task, last_activity: now },
                    );
                    log::debug!("Queued SOCKS5 UDP flow {}:{}", destination.host, destination.port);
                }

                if let Some(flow) = flows.get_mut(&destination) {
                    flow.last_activity = now;
                    if flow.sender.try_send(Bytes::from(payload)).is_err() {
                        queue_drops += 1;
                        if queue_drops % UDP_DROP_LOG_INTERVAL == 0 {
                            log::warn!("Dropped {queue_drops} SOCKS5 UDP datagrams because flow queues were full or closed");
                        }
                    }
                }
            }

            _ = cleanup_interval.tick() => {
                let now = Instant::now();
                fragments.retain_recent(now);
                flows.retain(|_, flow| {
                    let expired = flow.task.is_finished()
                        || now.duration_since(flow.last_activity) >= UDP_FLOW_IDLE_TIMEOUT;
                    if expired && !flow.task.is_finished() {
                        flow.task.abort();
                    }
                    !expired
                });
            }
        }
    }

    for (_, flow) in flows.drain() {
        flow.task.abort_and_wait().await;
    }

    log::info!("SOCKS5 UDP association stopped for {tcp_peer}");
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

/// A UDP response carrying its source and destination addresses.
///
/// The address order is the same as the smoltcp UDP writer:
/// (payload, source, destination).
pub(crate) type TunUdpResponse = (Vec<u8>, SocketAddr, SocketAddr);

/// Relay one TUN UDP flow through a CONNECT-UDP HTTP/2 stream.
///
/// Outbound datagrams arrive through `outgoing_packets`.
/// Inbound datagrams are sent to `responses`, together with the
/// addresses needed to return them to the original TUN client.
pub(crate) async fn relay_tun_flow(
    tunnel: UdpHttp2Tunnel,
    outgoing_packets: mpsc::Receiver<Bytes>,
    responses: mpsc::Sender<TunUdpResponse>,
    response_source: SocketAddr,
    response_destination: SocketAddr,
) -> Result<(), String> {
    // Keep the HTTP/2 session alive for the lifetime of this flow.
    let (send_stream, recv_stream, _session_guard) = tunnel.into_parts();

    let mut outgoing_packets = outgoing_packets;

    let upload = send_capsules(send_stream, &mut outgoing_packets);

    let download = receive_tun_capsules(
        recv_stream,
        responses,
        response_source,
        response_destination,
    );

    // Stop both directions when either side closes.
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

/// Receive DATAGRAM capsules and deliver their payloads to the TUN
/// UDP dispatcher, preserving the original flow's address information.
async fn receive_tun_capsules(
    mut recv_stream: h2::RecvStream,
    responses: mpsc::Sender<TunUdpResponse>,
    response_source: SocketAddr,
    response_destination: SocketAddr,
) -> Result<(), String> {
    let mut capsule_buffer = Vec::with_capacity(4096);
    let mut response_drops = 0u64;

    while let Some(chunk) = recv_stream.data().await {
        let chunk = chunk.map_err(|error| format!("HTTP/2 DATA receive failed: {error}"))?;

        let chunk_len = chunk.len();

        capsule_buffer.extend_from_slice(&chunk);

        // Release HTTP/2 receive capacity after consuming the DATA frame.
        if chunk_len != 0 {
            recv_stream
                .flow_control()
                .release_capacity(chunk_len)
                .map_err(|error| format!("HTTP/2 receive flow-control error: {error}"))?;
        }

        // A single HTTP/2 DATA frame may contain multiple capsules.
        while let Some(payload) = take_next_datagram(&mut capsule_buffer)? {
            // UDP is best-effort. Do not block the HTTP/2 receive loop
            // when the bounded TUN response queue is full.
            if responses
                .try_send((payload, response_source, response_destination))
                .is_err()
            {
                response_drops += 1;
                if response_drops % UDP_DROP_LOG_INTERVAL == 0 {
                    log::warn!(
                        "Dropped {response_drops} UDP responses because the TUN response queue was full or closed"
                    );
                }
            }
        }

        // Bound memory if a peer keeps sending an incomplete capsule.
        if capsule_buffer.len() > MAX_UDP_PAYLOAD + 32 {
            return Err("Incomplete Capsule buffer exceeded its size limit".to_string());
        }
    }

    Err("CONNECT-UDP receive stream closed".to_string())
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
                log::debug!("Dropping local SOCKS5 UDP response: {error}");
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

fn parse_socks5_udp_packet(packet: &[u8]) -> Result<(Destination, u8, &[u8]), String> {
    if packet.len() < 4 {
        return Err("packet is shorter than the SOCKS5 UDP header".to_string());
    }

    if packet[0] != 0 || packet[1] != 0 {
        return Err("RSV field is not zero".to_string());
    }

    // RFC 1928: high bit marks the final fragment; low seven bits carry
    // the fragment sequence number. Reassembly is performed per association.
    let fragment = packet[2];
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

    Ok((Destination { host, port }, fragment, payload))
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
        let (destination, fragment, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(fragment, 0);
        assert_eq!(destination.host, "192.0.2.1");
        assert_eq!(destination.port, 443);
        assert_eq!(payload, &[1, 2, 3]);
    }

    #[test]
    fn rejects_nonzero_reserved_field() {
        let packet = [0, 1, 0, SOCKS5_UDP_IPV4, 192, 0, 2, 1, 0x01, 0xbb, 1];
        assert!(parse_socks5_udp_packet(&packet).is_err());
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
        let (destination, fragment, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(fragment, 0);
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

        let (destination, fragment, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(fragment, 0);
        assert_eq!(destination.host, "::1");
        assert_eq!(destination.port, 53);
        assert_eq!(payload, &[7, 8]);
    }

    #[test]
    fn parses_fragment_field_for_reassembly() {
        let packet = [0, 0, 0x81, SOCKS5_UDP_IPV4, 192, 0, 2, 1, 0, 53, 7];
        let (destination, fragment, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(destination.host, "192.0.2.1");
        assert_eq!(fragment, 0x81);
        assert_eq!(payload, &[7]);
    }

    #[test]
    fn reassembles_ordered_udp_fragments() {
        let destination = Destination {
            host: "example.com".into(),
            port: 53,
        };
        let mut assembler = FragmentAssembler::default();
        let now = Instant::now();

        assert_eq!(assembler.push(&destination, 1, &[1, 2], now).unwrap(), None);
        assert_eq!(
            assembler.push(&destination, 0x82, &[3, 4], now).unwrap(),
            Some(vec![1, 2, 3, 4])
        );
        assert!(assembler.entries.is_empty());
    }

    #[test]
    fn unfragmented_datagram_discards_pending_fragments() {
        let destination = Destination {
            host: "example.com".into(),
            port: 53,
        };
        let mut assembler = FragmentAssembler::default();
        let now = Instant::now();

        assert_eq!(assembler.push(&destination, 1, &[1, 2], now).unwrap(), None);
        assert_eq!(
            assembler.push(&destination, 0, &[9], now).unwrap(),
            Some(vec![9])
        );
        assert!(assembler.entries.is_empty());
    }

    #[test]
    fn rejects_out_of_order_udp_fragments() {
        let destination = Destination {
            host: "example.com".into(),
            port: 53,
        };
        let mut assembler = FragmentAssembler::default();
        let now = Instant::now();

        assert_eq!(assembler.push(&destination, 1, &[1], now).unwrap(), None);
        assert!(assembler.push(&destination, 3, &[2], now).is_err());
        assert!(assembler.entries.is_empty());
    }

    #[test]
    fn encodes_ipv6_socks5_udp_response() {
        let packet = encode_socks5_udp_packet("2001:db8::1", 5353, &[4, 5]).unwrap();
        assert_eq!(&packet[..4], &[0, 0, 0, SOCKS5_UDP_IPV6]);
        let expected_ip = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        assert_eq!(&packet[4..20], &expected_ip.octets()[..]);
        assert_eq!(&packet[20..22], &5353u16.to_be_bytes());
        assert_eq!(&packet[22..], &[4, 5]);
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
