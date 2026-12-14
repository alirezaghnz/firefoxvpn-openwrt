use std::{
    net::{Ipv4Addr, SocketAddr},
    process::Command,
};

const IP_COMMAND: &str = "/sbin/ip";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanRoute {
    pub gateway: Ipv4Addr,
    pub interface: String,
    pub source: Option<Ipv4Addr>,
    pub metric: Option<u32>,
}

struct RouteChange {
    address: Ipv4Addr,
    previous: Option<String>,
    installed_gateway: Ipv4Addr,
    installed_interface: String,
}

/// Manages IPv4 routes required to keep Fastly reachable over WAN.
///
/// This initial implementation does not change the default route.
pub struct RouteManager {
    wan: WanRoute,
    changes: Vec<RouteChange>,
}

pub struct DefaultRouteGuard {
    original_route: String,
    interface: String,
    active: bool,
}

/// Restores the previous IPv6 default route, or removes the temporary TUN
/// default route when the system did not have an IPv6 default route before.
pub struct Ipv6DefaultRouteGuard {
    original_route: Option<String>,
    interface: String,
    tunnel_metric: u32,
    replaced_original: bool,
    active: bool,
}

impl RouteManager {
    /// Discover the currently preferred IPv4 WAN default route.
    pub fn discover() -> Result<Self, String> {
        let output = run_ip(&["-4", "route", "show", "default"])?;

        let wan = parse_default_route(&output)?;

        log::info!(
            "WAN route discovered: gateway={}, interface={}, source={:?}",
            wan.gateway,
            wan.interface,
            wan.source
        );

        Ok(Self {
            wan,
            changes: Vec::new(),
        })
    }

    pub fn wan_route(&self) -> &WanRoute {
        &self.wan
    }

    /// Keep every resolved Fastly IPv4 address reachable through WAN.
    ///
    /// Existing routes are preserved when they already use the
    /// discovered WAN gateway and interface.
    pub fn ensure_proxy_routes(&mut self, addresses: &[SocketAddr]) -> Result<(), String> {
        let mut ipv4_addresses: Vec<Ipv4Addr> = addresses
            .iter()
            .filter_map(|address| match address {
                SocketAddr::V4(address) => Some(*address.ip()),
                SocketAddr::V6(_) => None,
            })
            .collect();

        ipv4_addresses.sort_unstable();
        ipv4_addresses.dedup();

        for address in ipv4_addresses {
            let current_routes = self.routes_for(address)?;

            if current_routes.len() > 1 {
                return Err(format!(
                    "Multiple routes found for Fastly endpoint {address}; \
                     refusing to modify an ambiguous route"
                ));
            }

            // The route is already correct. Do not modify or take
            // ownership of a route that existed before this manager.
            if let Some(route) = current_routes.first()
                && route_matches_wan(route, &self.wan)
            {
                log::debug!("Existing WAN route preserved for VPN endpoint {address}");
                continue;
            }

            let previous = current_routes.into_iter().next();

            self.install_wan_route(address)?;

            self.changes.push(RouteChange {
                address,
                previous,
                installed_gateway: self.wan.gateway,
                installed_interface: self.wan.interface.clone(),
            });

            log::info!(
                "Installed WAN exception for VPN endpoint {address}/32 via {} dev {}",
                self.wan.gateway,
                self.wan.interface
            );
        }

        Ok(())
    }

    /// Restore routes modified by this manager.
    ///
    /// Routes that have been changed by another process are not
    /// overwritten during cleanup.
    pub fn restore(&mut self) -> Result<(), String> {
        let changes = std::mem::take(&mut self.changes);
        let mut failed = Vec::new();
        let mut errors = Vec::new();

        for change in changes.into_iter().rev() {
            let current_routes = match self.routes_for(change.address) {
                Ok(routes) => routes,
                Err(error) => {
                    errors.push(error);
                    failed.push(change);
                    continue;
                }
            };

            if current_routes.len() > 1 {
                errors.push(format!(
                    "Multiple routes found while restoring {}",
                    change.address
                ));
                failed.push(change);
                continue;
            }

            let current = current_routes.first();

            if let Some(previous) = &change.previous {
                // Nothing to do if another operation already restored
                // the original route.
                if current.is_some_and(|route| routes_equal(route, previous)) {
                    continue;
                }

                // If our installed route disappeared, restore the
                // original snapshot.
                if current.is_some()
                    && !current.is_some_and(|route| route_matches_installed(route, &change))
                {
                    errors.push(format!(
                        "Route for {} changed externally; preserving it",
                        change.address
                    ));
                    failed.push(change);
                    continue;
                }

                let mut args = vec!["-4".to_string(), "route".to_string(), "replace".to_string()];

                args.extend(previous.split_whitespace().map(str::to_string));

                if let Err(error) = run_ip_owned(&args) {
                    errors.push(format!(
                        "Could not restore route for {}: {error}",
                        change.address
                    ));
                    failed.push(change);
                } else {
                    log::debug!("Restored previous endpoint route for {}", change.address);
                }
            } else {
                // No route existed before we installed ours.
                // Delete only if the current route is still ours.
                let Some(current) = current else {
                    continue;
                };

                if !route_matches_installed(current, &change) {
                    errors.push(format!(
                        "Route for {} changed externally; refusing to delete it",
                        change.address
                    ));
                    failed.push(change);
                    continue;
                }

                let args = vec![
                    "-4".to_string(),
                    "route".to_string(),
                    "del".to_string(),
                    format!("{}/32", change.address),
                ];

                if let Err(error) = run_ip_owned(&args) {
                    errors.push(format!(
                        "Could not delete route for {}: {error}",
                        change.address
                    ));
                    failed.push(change);
                } else {
                    log::debug!("Removed temporary endpoint route for {}", change.address);
                }
            }
        }

        self.changes = failed;

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Replace the current IPv4 default route with the TUN interface.
    /// The previous route is retained for graceful restoration.
    pub fn activate_tun_default(&self, tun_interface: &str) -> Result<DefaultRouteGuard, String> {
        if tun_interface.is_empty()
            || tun_interface.len() >= libc::IFNAMSIZ as usize
            || !tun_interface
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        {
            return Err("Invalid TUN interface name".to_string());
        }

        let output = run_ip(&["-4", "route", "show", "default"])?;

        let defaults: Vec<String> = output
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("default "))
            .map(str::to_string)
            .collect();

        if defaults.len() != 1 {
            return Err(format!(
                "Expected exactly one IPv4 default route, found {}",
                defaults.len()
            ));
        }

        let original_route = defaults[0].clone();

        let current_wan = parse_default_route(&output)?;

        if current_wan.gateway != self.wan.gateway || current_wan.interface != self.wan.interface {
            return Err(
                "WAN default route changed since discovery; refusing to replace it".to_string(),
            );
        }

        if default_uses_interface(&original_route, tun_interface) {
            return Err("Default route already uses the TUN interface".to_string());
        }

        run_ip(&["-4", "route", "replace", "default", "dev", tun_interface])?;

        let verification = match run_ip(&["-4", "route", "show", "default"]) {
            Ok(output) => output,
            Err(error) => {
                let rollback = replace_route_line(&original_route);
                return Err(match rollback {
                    Ok(()) => format!(
                        "Could not inspect the IPv4 default route after switching: {error}; previous route was restored"
                    ),
                    Err(rollback_error) => format!(
                        "Could not inspect the IPv4 default route after switching: {error}; rollback also failed: {rollback_error}"
                    ),
                });
            }
        };

        let verified_routes: Vec<&str> = verification
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("default "))
            .collect();

        if verified_routes.len() != 1 || !default_uses_interface(verified_routes[0], tun_interface)
        {
            let rollback = replace_route_line(&original_route);
            return Err(match rollback {
                Ok(()) => "Could not verify that the IPv4 default route uses TUN; previous route was restored".to_string(),
                Err(error) => format!(
                    "Could not verify that the IPv4 default route uses TUN; rollback failed: {error}"
                ),
            });
        }

        log::info!("IPv4 default route switched to TUN interface {tun_interface}");

        Ok(DefaultRouteGuard {
            original_route,
            interface: tun_interface.to_string(),
            active: true,
        })
    }

    fn routes_for(&self, address: Ipv4Addr) -> Result<Vec<String>, String> {
        let args = vec![
            "-4".to_string(),
            "route".to_string(),
            "show".to_string(),
            "to".to_string(),
            format!("{}/32", address),
        ];

        let output = run_ip_owned(&args)?;

        Ok(output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect())
    }

    fn install_wan_route(&self, address: Ipv4Addr) -> Result<(), String> {
        let args = vec![
            "-4".to_string(),
            "route".to_string(),
            "replace".to_string(),
            format!("{}/32", address),
            "via".to_string(),
            self.wan.gateway.to_string(),
            "dev".to_string(),
            self.wan.interface.clone(),
        ];

        run_ip_owned(&args)?;
        Ok(())
    }
}

impl Drop for RouteManager {
    fn drop(&mut self) {
        if !self.changes.is_empty()
            && let Err(error) = self.restore()
        {
            log::error!("Automatic endpoint-route cleanup failed: {error}");
        }
    }
}

fn run_ip(args: &[&str]) -> Result<String, String> {
    let owned: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    run_ip_owned(&owned)
}

fn run_ip_owned(args: &[String]) -> Result<String, String> {
    let output = Command::new(IP_COMMAND)
        .args(args)
        .output()
        .map_err(|error| format!("Could not execute {IP_COMMAND}: {error}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);

        return Err(format!(
            "Command '{}' failed ({}): {}",
            args.join(" "),
            output.status,
            stderr.trim()
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_default_route(output: &str) -> Result<WanRoute, String> {
    let mut candidates: Vec<WanRoute> = Vec::new();

    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();

        if tokens.first() != Some(&"default") {
            continue;
        }

        let mut gateway = None;
        let mut interface = None;
        let mut source = None;
        let mut metric = None;

        for pair in tokens.windows(2) {
            match pair[0] {
                "via" => {
                    gateway = pair[1].parse::<Ipv4Addr>().ok();
                }
                "dev" => {
                    interface = Some(pair[1].to_string());
                }
                "src" => {
                    source = pair[1].parse::<Ipv4Addr>().ok();
                }
                "metric" => {
                    metric = pair[1].parse::<u32>().ok();
                }
                _ => {}
            }
        }

        let (Some(gateway), Some(interface)) = (gateway, interface) else {
            continue;
        };

        candidates.push(WanRoute {
            gateway,
            interface,
            source,
            metric,
        });
    }

    candidates
        .into_iter()
        .min_by_key(|route| route.metric.unwrap_or(0))
        .ok_or_else(|| {
            "No supported IPv4 default route found. \
             Expected a route containing 'via' and 'dev'."
                .to_string()
        })
}

fn route_matches_wan(route: &str, wan: &WanRoute) -> bool {
    let tokens: Vec<&str> = route.split_whitespace().collect();

    option_value(&tokens, "via") == Some(wan.gateway.to_string().as_str())
        && option_value(&tokens, "dev") == Some(wan.interface.as_str())
}

fn route_matches_installed(route: &str, change: &RouteChange) -> bool {
    let tokens: Vec<&str> = route.split_whitespace().collect();

    let Some(destination) = tokens.first() else {
        return false;
    };

    let destination = destination.split('/').next().unwrap_or_default();

    destination == change.address.to_string()
        && option_value(&tokens, "via") == Some(change.installed_gateway.to_string().as_str())
        && option_value(&tokens, "dev") == Some(change.installed_interface.as_str())
}

fn option_value<'a>(tokens: &[&'a str], name: &str) -> Option<&'a str> {
    tokens
        .windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1])
}

fn routes_equal(left: &str, right: &str) -> bool {
    left.split_whitespace().eq(right.split_whitespace())
}

fn default_uses_interface(route: &str, interface: &str) -> bool {
    let tokens: Vec<&str> = route.split_whitespace().collect();

    tokens.first() == Some(&"default") && option_value(&tokens, "dev") == Some(interface)
}

fn delete_ipv4_tun_default(interface: &str) -> Result<(), String> {
    run_ip(&["-4", "route", "del", "default", "dev", interface])?;
    Ok(())
}

fn replace_route_line(route: &str) -> Result<(), String> {
    let mut args = vec!["-4".to_string(), "route".to_string(), "replace".to_string()];

    args.extend(route.split_whitespace().map(str::to_string));

    run_ip_owned(&args)?;
    Ok(())
}

impl DefaultRouteGuard {
    pub fn restore(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }

        let output = run_ip(&["-4", "route", "show", "default"])?;
        let current_routes = default_route_lines(&output);

        if current_routes.len() == 1 && routes_equal(&current_routes[0], &self.original_route) {
            self.active = false;
            return Ok(());
        }

        // If the original route reappeared alongside our TUN route, remove
        // only the TUN route we own; never leave two defaults by mistake.
        if current_routes.len() == 2
            && current_routes
                .iter()
                .any(|route| routes_equal(route, &self.original_route))
            && current_routes
                .iter()
                .any(|route| default_uses_interface(route, &self.interface))
        {
            delete_ipv4_tun_default(&self.interface)?;
            let verification = run_ip(&["-4", "route", "show", "default"])?;
            let verified = default_route_lines(&verification);
            if verified.len() != 1 || !routes_equal(&verified[0], &self.original_route) {
                return Err("Could not verify IPv4 TUN default-route removal".to_string());
            }
            self.active = false;
            log::info!("Previous IPv4 default route restored");
            return Ok(());
        }

        // Restore only if our TUN route is still active, or no default
        // route remains. Never overwrite an unrelated route.
        if !current_routes.is_empty()
            && (current_routes.len() != 1
                || !default_uses_interface(&current_routes[0], &self.interface))
        {
            return Err("Default route changed externally; refusing to overwrite it".to_string());
        }

        replace_route_line(&self.original_route)?;

        let verification = run_ip(&["-4", "route", "show", "default"])?;
        let verified = default_route_lines(&verification);
        if verified.len() != 1 || !routes_equal(&verified[0], &self.original_route) {
            return Err("Previous default route restoration could not be verified".to_string());
        }

        self.active = false;
        log::info!("Previous IPv4 default route restored");
        Ok(())
    }
}

impl Drop for DefaultRouteGuard {
    fn drop(&mut self) {
        if self.active
            && let Err(error) = self.restore()
        {
            log::error!("IPv4 default-route cleanup failed: {error}");
        }
    }
}

impl Ipv6DefaultRouteGuard {
    /// Prefer the TUN interface for IPv6 while preserving a pre-existing
    /// higher-metric default route whenever possible.
    ///
    /// Exactly zero or one existing IPv6 default route is accepted. When the
    /// existing route has a non-zero metric, a TUN route with a better metric
    /// is added and the original route is left untouched. A metric-zero route
    /// must be replaced temporarily because Linux has no lower metric value.
    pub fn activate(tun_interface: &str) -> Result<Self, String> {
        validate_interface_name(tun_interface)?;

        let output = run_ip(&["-6", "route", "show", "default"])?;
        let defaults = default_route_lines(&output);
        if defaults.len() > 1 {
            return Err(format!(
                "Refusing to replace {} IPv6 default routes; expected at most one",
                defaults.len()
            ));
        }

        let original_route = defaults.into_iter().next();

        // IPv6 is optional. If the system has no IPv6 default route,
        // do not create one through TUN. Continue with IPv4-only routing.
        if original_route.is_none() {
            log::warn!(
                "No IPv6 default route detected; skipping IPv6 TUN routing and continuing with IPv4"
            );

            return Ok(Self {
                original_route: None,
                interface: tun_interface.to_string(),
                tunnel_metric: 0,
                replaced_original: false,
                active: false,
            });
        }
        if original_route
            .as_deref()
            .is_some_and(|route| default_uses_interface(route, tun_interface))
        {
            return Err("IPv6 default route already uses the TUN interface".to_string());
        }

        let original_metric = original_route.as_deref().map(route_metric).unwrap_or(0);
        let replaced_original = original_route.is_some() && original_metric == 0;
        let tunnel_metric = if original_route.is_some() && original_metric > 0 {
            original_metric - 1
        } else {
            original_metric
        };
        let metric_text = tunnel_metric.to_string();

        let route_result = if replaced_original || original_route.is_none() {
            run_ip(&[
                "-6",
                "route",
                "replace",
                "default",
                "dev",
                tun_interface,
                "metric",
                &metric_text,
            ])
        } else {
            run_ip(&[
                "-6",
                "route",
                "add",
                "default",
                "dev",
                tun_interface,
                "metric",
                &metric_text,
            ])
        };
        route_result?;

        let verification = match run_ip(&["-6", "route", "show", "default"]) {
            Ok(output) => output,
            Err(error) => {
                let cleanup = delete_ipv6_tun_default(tun_interface, tunnel_metric);
                let rollback = if replaced_original {
                    original_route
                        .as_deref()
                        .map(replace_ipv6_route_line)
                        .unwrap_or(Ok(()))
                } else {
                    Ok(())
                };
                return Err(format!(
                    "Could not inspect IPv6 default route after activation: {error}; cleanup={cleanup:?}; restore={rollback:?}"
                ));
            }
        };
        let verified = default_route_lines(&verification);
        let tunnel_is_present = verified
            .iter()
            .any(|route| default_uses_interface_metric(route, tun_interface, tunnel_metric));
        let original_is_preserved = original_route.as_deref().is_some_and(|original| {
            verified
                .iter()
                .any(|route| ipv6_routes_equal(route, original))
        });
        let valid_route_set = if replaced_original || original_route.is_none() {
            verified.len() == 1 && tunnel_is_present
        } else {
            verified.len() == 2 && tunnel_is_present && original_is_preserved
        };

        if !valid_route_set {
            let cleanup = delete_ipv6_tun_default(tun_interface, tunnel_metric);
            let restore = if replaced_original {
                original_route
                    .as_deref()
                    .map(replace_ipv6_route_line)
                    .unwrap_or(Ok(()))
            } else {
                Ok(())
            };
            return Err(format!(
                "Could not verify the IPv6 TUN default route; cleanup={cleanup:?}; restore={restore:?}"
            ));
        }

        log::info!(
            "IPv6 default route prefers TUN interface {tun_interface} (metric {tunnel_metric})"
        );

        Ok(Self {
            original_route,
            interface: tun_interface.to_string(),
            tunnel_metric,
            replaced_original,
            active: true,
        })
    }

    pub fn restore(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }

        let output = run_ip(&["-6", "route", "show", "default"])?;
        let current = default_route_lines(&output);
        let tunnel_route_present = current
            .iter()
            .any(|route| default_uses_interface_metric(route, &self.interface, self.tunnel_metric));

        if !self.replaced_original {
            // The original route was never removed. Delete only the route this
            // guard installed, and leave any route changed by the system alone.
            if tunnel_route_present {
                delete_ipv6_tun_default(&self.interface, self.tunnel_metric)?;
            }

            let verification = run_ip(&["-6", "route", "show", "default"])?;
            let verified = default_route_lines(&verification);
            if verified.iter().any(|route| {
                default_uses_interface_metric(route, &self.interface, self.tunnel_metric)
            }) {
                return Err("Temporary IPv6 TUN default route could not be removed".to_string());
            }

            self.active = false;
            log::info!("Temporary IPv6 TUN default route removed");
            return Ok(());
        }

        let original = self
            .original_route
            .as_deref()
            .ok_or_else(|| "Missing original IPv6 route for rollback".to_string())?;

        if current.len() == 1 && ipv6_routes_equal(&current[0], original) {
            self.active = false;
            return Ok(());
        }

        let original_is_present = current
            .iter()
            .any(|route| ipv6_routes_equal(route, original));
        if original_is_present && tunnel_route_present {
            // The original route may have been reinstalled by netifd or RA
            // while the tunnel was active. Keep it and remove only our route.
            delete_ipv6_tun_default(&self.interface, self.tunnel_metric)?;
            let verification = run_ip(&["-6", "route", "show", "default"])?;
            let verified = default_route_lines(&verification);
            if !verified
                .iter()
                .any(|route| ipv6_routes_equal(route, original))
                || verified.iter().any(|route| {
                    default_uses_interface_metric(route, &self.interface, self.tunnel_metric)
                })
            {
                return Err(
                    "Could not preserve the externally restored IPv6 default route".to_string(),
                );
            }
            self.active = false;
            return Ok(());
        }

        if !tunnel_route_present {
            return Err(
                "The IPv6 TUN route is no longer present; refusing to restore a possibly stale route".to_string(),
            );
        }

        if current
            .iter()
            .any(|route| !default_uses_interface_metric(route, &self.interface, self.tunnel_metric))
        {
            return Err(
                "IPv6 default route changed externally; refusing to overwrite it".to_string(),
            );
        }

        if tunnel_route_present {
            delete_ipv6_tun_default(&self.interface, self.tunnel_metric)?;
        }
        replace_ipv6_route_line(original)?;

        let verification = run_ip(&["-6", "route", "show", "default"])?;
        let verified = default_route_lines(&verification);
        if verified.len() != 1 || !ipv6_routes_equal(&verified[0], original) {
            return Err(
                "Previous IPv6 default route could not be verified after restoration".to_string(),
            );
        }

        self.active = false;
        log::info!("Previous IPv6 default route restored");
        Ok(())
    }
}

impl Drop for Ipv6DefaultRouteGuard {
    fn drop(&mut self) {
        if self.active
            && let Err(error) = self.restore()
        {
            log::error!("IPv6 default-route cleanup failed: {error}");
        }
    }
}

fn validate_interface_name(interface: &str) -> Result<(), String> {
    if interface.is_empty()
        || interface.len() >= libc::IFNAMSIZ as usize
        || !interface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    {
        return Err("Invalid TUN interface name".to_string());
    }
    Ok(())
}

fn default_route_lines(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("default "))
        .map(str::to_string)
        .collect()
}

fn replace_ipv6_route_line(route: &str) -> Result<(), String> {
    let mut args = vec!["-6".to_string(), "route".to_string(), "replace".to_string()];
    args.extend(route.split_whitespace().map(str::to_string));
    run_ip_owned(&args)?;
    Ok(())
}

fn ipv6_routes_equal(left: &str, right: &str) -> bool {
    fn stable_tokens(route: &str) -> Vec<&str> {
        let mut tokens = route.split_whitespace().peekable();
        let mut stable = Vec::new();
        while let Some(token) = tokens.next() {
            if token == "expires" {
                let _ = tokens.next();
                continue;
            }
            stable.push(token);
        }
        stable
    }

    stable_tokens(left) == stable_tokens(right)
}

fn route_metric(route: &str) -> u32 {
    let tokens: Vec<&str> = route.split_whitespace().collect();
    option_value(&tokens, "metric")
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0)
}

fn default_uses_interface_metric(route: &str, interface: &str, metric: u32) -> bool {
    default_uses_interface(route, interface) && route_metric(route) == metric
}

fn delete_ipv6_tun_default(interface: &str, metric: u32) -> Result<(), String> {
    let metric = metric.to_string();
    run_ip(&[
        "-6", "route", "del", "default", "dev", interface, "metric", &metric,
    ])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_current_openwrt_default_route() {
        let output = "default via 192.168.1.1 dev phy0-sta0 src 192.168.1.100";

        let route = parse_default_route(output).unwrap();

        assert_eq!(route.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(route.interface, "phy0-sta0");
        assert_eq!(route.source, Some(Ipv4Addr::new(192, 168, 1, 100)));
    }

    #[test]
    fn selects_default_route_with_lowest_metric() {
        let output = "\
default via 10.0.0.1 dev wan0 metric 50
default via 192.168.1.1 dev phy0-sta0 metric 10";

        let route = parse_default_route(output).unwrap();

        assert_eq!(route.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(route.interface, "phy0-sta0");
    }

    #[test]
    fn rejects_default_route_without_gateway() {
        let output = "default dev pppoe-wan";

        assert!(parse_default_route(output).is_err());
    }

    #[test]
    fn identifies_ipv6_tun_default_route() {
        assert!(default_uses_interface(
            "default dev fvpntun0 metric 1024",
            "fvpntun0"
        ));
        assert!(!default_uses_interface(
            "default via fe80::1 dev phy0-sta0",
            "fvpntun0"
        ));
    }

    #[test]
    fn extracts_ipv6_default_route_lines() {
        let output =
            "default via fe80::1 dev phy0-sta0 metric 1024 pref medium\n2001:db8::/32 dev br-lan";
        let defaults = default_route_lines(output);
        assert_eq!(
            defaults,
            vec!["default via fe80::1 dev phy0-sta0 metric 1024 pref medium"]
        );
    }

    #[test]
    fn ipv6_route_comparison_ignores_changing_ra_expiry() {
        let first =
            "default via fe80::1 dev phy0-sta0 proto ra metric 512 expires 120sec pref medium";
        let second =
            "default via fe80::1 dev phy0-sta0 proto ra metric 512 expires 110sec pref medium";
        assert!(ipv6_routes_equal(first, second));
    }

    #[test]
    fn reads_ipv6_route_metric_and_defaults_to_zero() {
        assert_eq!(
            route_metric("default via fe80::1 dev phy0-sta0 metric 512 pref medium"),
            512
        );
        assert_eq!(route_metric("default dev fvpntun0"), 0);
        assert!(default_uses_interface_metric(
            "default dev fvpntun0 metric 511",
            "fvpntun0",
            511
        ));
    }

    #[test]
    fn validates_tun_interface_name() {
        assert!(validate_interface_name("fvpntun0").is_ok());
        assert!(validate_interface_name("bad/name").is_err());
        assert!(validate_interface_name("").is_err());
    }

    #[test]
    fn recognizes_existing_fastly_wan_route() {
        let wan = WanRoute {
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            interface: "phy0-sta0".to_string(),
            source: Some(Ipv4Addr::new(192, 168, 1, 100)),
            metric: None,
        };

        assert!(route_matches_wan(
            "23.235.42.11 via 192.168.1.1 dev phy0-sta0",
            &wan
        ));

        assert!(!route_matches_wan(
            "23.235.42.11 via 10.0.0.1 dev wan0",
            &wan
        ));
    }
}
