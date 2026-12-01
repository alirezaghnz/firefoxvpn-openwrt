use firefoxvpn_openwrt::config::{Protocol, RouteDecision, RoutingPolicy, TunnelState};

#[test]
fn kill_switch_is_disabled_by_default() {
    let policy = RoutingPolicy::default();

    assert!(!policy.kill_switch);
}

#[test]
fn supported_tcp_port_uses_tunnel_when_connected() {
    let policy = RoutingPolicy::default();

    let result = policy.decide(Protocol::Tcp, 443, TunnelState::Connected);

    assert_eq!(result, RouteDecision::Tunnel);
}

#[test]
fn unsupported_tcp_port_uses_direct_route_when_connected() {
    let policy = RoutingPolicy::default();

    let result = policy.decide(Protocol::Tcp, 25, TunnelState::Connected);

    assert_eq!(result, RouteDecision::Direct);
}

#[test]
fn disconnected_tunnel_uses_direct_route_without_kill_switch() {
    let policy = RoutingPolicy::default();

    let result = policy.decide(Protocol::Tcp, 443, TunnelState::Disconnected);

    assert_eq!(result, RouteDecision::Direct);
}

#[test]
fn disconnected_tunnel_blocks_traffic_with_kill_switch() {
    let policy = RoutingPolicy { kill_switch: true };

    let result = policy.decide(Protocol::Tcp, 443, TunnelState::Disconnected);

    assert_eq!(result, RouteDecision::Block);
}

#[test]
fn supported_udp_range_uses_tunnel_when_connected() {
    let policy = RoutingPolicy::default();

    let result = policy.decide(Protocol::Udp, 50000, TunnelState::Connected);

    assert_eq!(result, RouteDecision::Tunnel);
}

#[test]
fn kill_switch_can_be_enabled() {
    let mut policy = RoutingPolicy::default();

    policy.enable_kill_switch();

    assert!(policy.kill_switch);
}

#[test]
fn kill_switch_can_be_disabled() {
    let mut policy = RoutingPolicy { kill_switch: true };

    policy.disable_kill_switch();

    assert!(!policy.kill_switch);
}
