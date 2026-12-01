pub const TCP_VPN_PORTS: &[u16] = &[80, 443, 8080, 8443];

pub const UDP_VPN_PORTS: &[u16] = &[80, 443, 3478, 8080, 8443];

pub const UDP_VPN_RANGES: &[(u16, u16)] = &[(49152, 65534)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelState {
    Connected,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    Tunnel,
    Direct,
    Block,
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub struct RoutingPolicy {
    pub kill_switch: bool,
}

impl RoutingPolicy {
    pub fn is_supported(&self, protocol: Protocol, port: u16) -> bool {
        match protocol {
            Protocol::Tcp => TCP_VPN_PORTS.contains(&port),

            Protocol::Udp => {
                UDP_VPN_PORTS.contains(&port)
                    || UDP_VPN_RANGES
                        .iter()
                        .any(|(start, end)| port >= *start && port <= *end)
            }
        }
    }

    pub fn enable_kill_switch(&mut self) {
        self.kill_switch = true;
    }

    pub fn disable_kill_switch(&mut self) {
        self.kill_switch = false;
    }

    pub fn decide(&self, protocol: Protocol, port: u16, tunnel: TunnelState) -> RouteDecision {
        match tunnel {
            TunnelState::Connected => {
                if self.is_supported(protocol, port) {
                    RouteDecision::Tunnel
                } else {
                    RouteDecision::Direct
                }
            }

            TunnelState::Disconnected => {
                if self.kill_switch {
                    RouteDecision::Block
                } else {
                    RouteDecision::Direct
                }
            }
        }
    }
}
