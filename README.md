# firefoxvpn-openwrt

An experimental Rust networking client for OpenWrt, developed and tested primarily on the **Cudy TR1200 v1.0**.

> [!WARNING]
> **Experimental software. Not production-ready.** This project has not undergone a security audit or broad hardware testing. DNS handling, IPv6 operation, remote UDP destination support, abrupt-shutdown behavior, and traffic-leak prevention still require testing and further work. Do not rely on this software as your only privacy or security control.

## Overview

`firefoxvpn-openwrt` is an independently developed command-line application that experiments with router-side traffic tunneling in Rust. It provides a local SOCKS5 proxy and a userspace TUN-based TCP/IP stack that forwards supported TCP and UDP flows through HTTP/2 CONNECT and CONNECT-UDP streams.

The SOCKS5 and TUN execution modes share authentication, Guardian proxy-pass management, server selection, and the HTTP/2 transport context. The TUN-only mode does not create a SOCKS5 listener.

This repository is **not an official Mozilla application**. It is not developed, maintained, supported, authorized, or endorsed by Mozilla. The implementation does communicate with certain externally operated Mozilla-related service endpoints for authentication and proxy-control operations. See [Disclaimer](#disclaimer).

## Tested hardware and software

| Component        | Reference configuration   |
| ---------------- | ------------------------- |
| Router           | Cudy TR1200 v1.0          |
| SoC              | MediaTek MT7628AN         |
| OpenWrt target   | `ramips/mt76x8`           |
| CPU architecture | MIPS little-endian / 24Kc |
| Firmware         | OpenWrt 25.12.6           |
| Build identifier | `r33311-981c978eff`       |
| Kernel           | Linux 6.12.112            |
| Cross toolchain  | GCC 14.3.0, musl          |

The Cudy TR1200 v1.0 is the only device configuration specifically tested by the project maintainers. Other hardware revisions, Cudy models, OpenWrt targets, and firmware versions are not verified. Similar CPU or RAM specifications do not guarantee compatibility; device trees, kernel options, GPIO mappings, toolchains, and interface names can differ.

## Execution modes

| Command                           | Behavior                                         |
| --------------------------------- | ------------------------------------------------ |
| `--proxy [COUNTRY_CODE]`          | SOCKS5 listener only                             |
| `--tun [COUNTRY_CODE]`            | TUN-only mode; **does not open SOCKS5**          |
| `--tun-only [COUNTRY_CODE]`       | Alias for `--tun`                                |
| `--proxy-tun-test [COUNTRY_CODE]` | Combined SOCKS5 + TUN mode (legacy command name) |

The default country code is `REC` (Recommended). A country can be selected with a two-letter country code, subject to the account's service eligibility and server availability.

### TUN-only mode

```sh
/usr/bin/firefoxvpn-openwrt --tun NL
```

This command initializes the authentication/Guardian context and the userspace TUN stack. It does not call the SOCKS5 listener and does not bind the local SOCKS5 port (`192.168.77.1:1080`).

Check the interface and routes from a second SSH session while it is running:

```sh
ip link show fvpntun0
ip -4 route show default
ip -6 route show default
ip -6 addr show dev fvpntun0
```

To verify that this mode did not start a SOCKS5 listener, inspect listening TCP sockets:

```sh
netstat -lntp 2>/dev/null | grep ':1080'
```

The command should produce no result unless another process is already using that port. Stop the TUN process with `Ctrl+C` or its service stop action, then verify that the previous IPv4 and IPv6 default routes have been restored.

In this mode the application configures the TUN interface with an IPv4 address (`10.77.0.1/24`) and a local IPv6 ULA address (`fd77:77::1/128`). It temporarily directs both IPv4 and IPv6 default routes through the TUN interface. The original default routes are tracked and restored during normal task shutdown, provided they have not been changed externally.

**Do not enable this unattended on a production router until it has been tested on that exact firmware and network.** A crash, power loss, forced termination, external routing changes, or firewall behavior can produce a different result from a normal service stop.

## Current implementation

### Authentication and proxy control

- OAuth authentication and token refresh.
- Local token persistence and an authentication maintenance daemon.
- Guardian status and proxy-pass requests.
- In-memory proxy-pass management and rotation.
- Remote server-list retrieval and server selection.

### TCP transport

- HTTP/2 client connection with TLS certificate validation.
- Shared HTTP/2 session for TCP CONNECT flows.
- Keepalive and serialized TCP session recovery.
- SOCKS5 TCP CONNECT relay.
- TCP forwarding through the userspace TUN stack.

### UDP transport

- SOCKS5 UDP ASSOCIATE with IPv4, IPv6, and domain address types.
- Bounded SOCKS5 UDP fragment reassembly (sequence validation, maximum assembly count, payload cap, and expiry).
- MASQUE CONNECT-UDP over HTTP/2 Extended CONNECT.
- RFC 9297 DATAGRAM capsule encoding and incremental decoding.
- QUIC variable-length integer parsing for capsule type/length/context fields.
- IPv4 and IPv6 destination address formatting for CONNECT-UDP.
- Bounded per-flow queues and limits on concurrent UDP flows.
- A conservative shared UDP payload limit of 65,507 bytes; IPv6 jumbograms and the final 20 bytes of the IPv6 theoretical maximum are not supported.
- Idle-flow cleanup and cancellation-safe flow task ownership.
- Dedicated UDP HTTP/2 session recovery with a reconnect cooldown.
- Short-lived per-destination failure suppression to avoid repeatedly issuing a CONNECT-UDP request for a destination the remote proxy has rejected.

UDP is inherently best-effort. Queue pressure, network loss, timeouts, remote policy rejections, and destination unavailability can result in dropped datagrams. A failed or prohibited destination is not retried on every subsequent packet; the implementation temporarily suppresses repeated attempts.

### IPv6

- The userspace stack dependency is configured with IPv4 and IPv6 protocol support and TCP/UDP socket support.
- IPv4 and IPv6 fragment reassembly is enabled with bounded reassembly buffers. The exact memory use depends on the enabled address-family reassembly pools and must be considered on low-memory routers.
- The TUN interface receives a local IPv6 ULA address.
- The outbound HTTP/2 control connection is pinned to a resolved IPv4 proxy endpoint to avoid routing the VPN's own control traffic back into the TUN. Destination traffic carried inside CONNECT/CONNECT-UDP can use IPv4 or IPv6.
- An IPv6 default-route guard temporarily routes IPv6 traffic into TUN and restores the previous route on normal cleanup.
- SOCKS5 UDP parsing and response encoding support IPv6 addresses.
- TCP and UDP destination flows can represent IPv6 socket addresses.

IPv6 routing has been implemented in code but **must still be validated on the target router and with real IPv6-capable destinations**. ICMP is not a general-purpose tunneled transport in this architecture. IPv6 DNS, prefix delegation, LAN Router Advertisement behavior, policy-routing rules, and firewall interactions are not comprehensively managed by this application.

### Logging

Runtime logging uses the `log` crate with these levels:

- `ERROR`: operation or cleanup failure requiring attention.
- `WARN`: recoverable failure, rejected flow, timeout, or dropped traffic threshold.
- `INFO`: service lifecycle, selected mode, route changes, and session lifecycle.
- `DEBUG`: individual flow lifecycle and diagnostic details.
- `TRACE`: low-level packet/parser diagnostics.

The default level is `info`. Override it with:

```sh
FIREFOXVPN_LOG=warn /usr/bin/firefoxvpn-openwrt --tun NL
FIREFOXVPN_LOG=debug /usr/bin/firefoxvpn-openwrt --tun NL
```

The application deliberately avoids logging access tokens, refresh tokens, or Guardian proxy-pass credentials. Destination addresses can still appear at debug level; review logs before sharing them publicly.

## Requirements

### Router

- Cudy TR1200 v1.0 for the known reference build.
- OpenWrt with root SSH access.
- `/dev/net/tun` support and the TUN kernel module.
- Working WAN connectivity before the TUN default route is activated.
- A valid account and entitlement for the external services used by the application.

### Build host

- Linux build machine.
- Rust stable and nightly toolchains.
- Rust source component for `-Z build-std`.
- Matching OpenWrt `ramips/mt76x8` MIPS musl toolchain.

## Build from source

Install Rust and the nightly source component:

```bash
rustup toolchain install stable
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
```

Use the matching OpenWrt toolchain. The known reference build used GCC 14.3.0 and the MIPS 24Kc musl toolchain.

Example environment on the reference build host:

```bash
export TC="$HOME/toolchains/openwrt/openwrt-toolchain-25.12.6-ramips-mt76x8_gcc-14.3.0_musl.Linux-x86_64/toolchain-mipsel_24kc_gcc-14.3.0_musl"
export PATH="$TC/bin:$PATH"
export STAGING_DIR="$TC"
```

Build:

```bash
cargo +nightly build \
  -Z build-std=std,panic_abort \
  --target mipsel-unknown-linux-musl \
  --release
```

The binary is generated at:

```text
target/mipsel-unknown-linux-musl/release/firefoxvpn-openwrt
```

The `.cargo/config.toml` linker path must point to the matching cross compiler on your build host.

## Install on OpenWrt

Install TUN support on the router:

```sh
apk update
apk add kmod-tun
modprobe tun
ls -l /dev/net/tun
```

Copy the binary from the build host (the reference device may require legacy SCP mode):

```bash
scp -O \
  target/mipsel-unknown-linux-musl/release/firefoxvpn-openwrt \
  root@192.168.77.1:/tmp/firefoxvpn-openwrt
```

Install it on the router:

```sh
install -m 0755 /tmp/firefoxvpn-openwrt /usr/bin/firefoxvpn-openwrt
/usr/bin/firefoxvpn-openwrt --help
/usr/bin/firefoxvpn-openwrt --version
```

Stop any service using the existing binary before replacing it. Keep a known-good binary and a working SSH session available while testing route changes.

## Authentication

The reference configuration stores authentication data under:

```text
/etc/firefoxvpn/tokens.json
/etc/firefoxvpn/pending.json
/etc/firefoxvpn/config.toml
```

These files are sensitive and must never be committed, uploaded to issue trackers, or included in diagnostic archives.

Relevant commands:

```sh
/usr/bin/firefoxvpn-openwrt --login
/usr/bin/firefoxvpn-openwrt --resume-login
/usr/bin/firefoxvpn-openwrt --auth-status
/usr/bin/firefoxvpn-openwrt --ensure-auth
/usr/bin/firefoxvpn-openwrt --refresh
/usr/bin/firefoxvpn-openwrt --logout
```

The authentication daemon can be managed by an OpenWrt procd service. See the system's init-script configuration and ensure that the service is stopped before replacing the executable.

## SOCKS5 usage

Start the SOCKS5-only mode:

```sh
/usr/bin/firefoxvpn-openwrt --proxy NL
```

The reference listener binds to:

```text
192.168.77.1:1080
```

From a LAN Linux client:

```bash
curl --proxy socks5h://192.168.77.1:1080 https://api.ipify.org
```

Or configure applications that honor proxy environment variables:

```bash
export ALL_PROXY='socks5h://192.168.77.1:1080'
```

The current SOCKS5 listener uses no client authentication. Restrict access to a trusted LAN and never expose TCP/1080 to the public internet.

## OpenWrt routing and firewall notes

The TUN mode changes the router's IPv4 and IPv6 default routes while active. The application also installs host routes for the resolved IPv4 proxy endpoint so that its own HTTP/2 control connection remains reachable through the physical WAN interface.

This application does not yet install a complete fail-closed firewall policy. Existing LAN-to-WAN forwarding can still permit traffic to leave through WAN if a route is restored, removed, or changed unexpectedly. IPv6 firewall and Router Advertisement behavior also depend on the OpenWrt configuration.

**The route change is not a kill switch.** Do not interpret a default route pointing at `fvpntun0` as proof that all LAN traffic is protected.

## Diagnostics

Follow service logs:

```sh
logread -f | grep -E 'firefoxvpn|TUN|SOCKS5|HTTP/2|UDP'
```

Inspect resources and routing:

```sh
uptime
free
top -bn1
ip -4 route show
ip -6 route show
ip link show fvpntun0
```

When reporting an issue, include the router hardware revision, OpenWrt version, binary version, reproducible steps, sanitized logs, and IPv4/IPv6 route state. Never include tokens, proxy-pass credentials, passwords, full authentication files, or private Wi-Fi credentials.

## Known limitations

- The Cudy TR1200 v1.0 is the only hardware configuration specifically tested.
- IPv6 route and flow support has not yet been verified end-to-end on the target router.
- DNS handling is not fully integrated. UDP DNS destinations can be rejected by the remote proxy service.
- Remote proxy infrastructure may reject specific UDP destinations or ports with HTTP 502 / `destination_ip_prohibited` responses.
- UDP delivery is best-effort and bounded queues intentionally drop packets under backpressure.
- SOCKS5 UDP fragment reassembly is bounded and drops malformed, out-of-order, oversized, or expired fragment sequences.
- Full IPv6 firewall policy, Router Advertisement management, and DNS leak prevention are not implemented.
- Scoped/link-local IPv6 destination addresses are not supported by the remote CONNECT-UDP target encoding.
- A production-grade kill switch and crash/power-loss recovery are not implemented. Release builds use `panic = "abort"`, so Rust destructors cannot restore routes after an aborting panic; keep a recovery path to the router and do not use `SIGKILL` for normal shutdown.
- ICMP is not forwarded as a general-purpose IP tunnel protocol.
- Performance depends on the router's CPU/RAM, WAN quality, remote service load, and concurrent flows.

## Development checks

On a Rust build host, run:

```bash
cargo test --all-targets
cargo +nightly build \
  -Z build-std=std,panic_abort \
  --target mipsel-unknown-linux-musl \
  --release
```

Network integration tests require a working account, permitted service access, and the target router. A successful local compile does not establish that a remote UDP destination is permitted or that IPv6 works on a particular OpenWrt network.

## Roadmap

- End-to-end IPv6 verification on the reference router.
- DNS routing and leak-prevention design.
- Complete fail-closed firewall integration.
- Recovery after crashes, forced termination, and power loss.
- More extensive UDP protocol and MTU/fragmentation tests.
- Improved runtime observability and resource measurements.
- Additional OpenWrt hardware support.

## Disclaimer

This is an independent, unofficial, experimental project. It is **not an official Mozilla product**, and it is not developed, maintained, supported, authorized, or endorsed by Mozilla Corporation or its affiliates. The project is not the official Firefox VPN or Mozilla VPN client and has no organizational affiliation with Mozilla.

Certain operations communicate with externally operated Mozilla-related authentication and proxy-control endpoints. This technical interoperability does not imply a partnership, endorsement, authorization, or official support. Availability, eligibility, service behavior, and applicable terms are controlled by the respective service operators and may change without notice.

References to Mozilla, Firefox, Firefox VPN, Guardian, or other third-party names are descriptive only. All third-party trademarks and product names belong to their respective owners. This project is also not affiliated with or endorsed by Fastly.

The software is provided **AS IS**, without warranties or guarantees of any kind. Use it at your own risk. The authors and contributors are not responsible for traffic leaks, data loss, service interruptions, configuration errors, security incidents, or other damages resulting from its use. You are responsible for reviewing the code, protecting your credentials, complying with applicable service terms, and determining whether the software is suitable for your environment.
