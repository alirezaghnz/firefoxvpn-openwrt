use std::io;
use std::process::Command;

const IP_COMMAND: &str = "/sbin/ip";
const TUN_IPV4_ADDRESS: &str = "10.77.0.1/24";
const TUN_IPV6_ADDRESS: &str = "fd77:77::1/128";

/// Manages the IPv4/IPv6 address configuration and lifecycle of a TUN interface.
pub struct TunManager {
    interface: String,
    address_added: bool,
    ipv6_address_added: bool,
    link_up: bool,
}

impl TunManager {
    /// Configure an existing TUN interface with its local IPv4 and IPv6 addresses.
    pub fn configure(interface: &str) -> io::Result<Self> {
        let mut manager = Self {
            interface: interface.to_string(),
            address_added: false,
            ipv6_address_added: false,
            link_up: false,
        };

        // Assign the IPv4 address.
        manager.run_ip(&["addr", "add", TUN_IPV4_ADDRESS, "dev", &manager.interface])?;

        manager.address_added = true;

        // Assign a stable ULA address so the router itself has an IPv6
        // source address when the IPv6 default route points to this TUN.
        // NODAD is appropriate for this point-to-point userspace interface.
        match manager.run_ip(&[
            "-6",
            "addr",
            "add",
            TUN_IPV6_ADDRESS,
            "dev",
            &manager.interface,
        ]) {
            Ok(()) => {
                manager.ipv6_address_added = true;
                log::info!("TUN IPv6 address configured");
            }
            Err(error) => {
                log::warn!("Could not configure TUN IPv6 address; continuing with IPv4: {error}");
            }
        }

        // Bring the TUN interface up.
        manager.run_ip(&["link", "set", "dev", &manager.interface, "up"])?;

        manager.link_up = true;

        log::info!(
            "TUN interface {} configured with IPv4 {}",
            manager.interface,
            TUN_IPV4_ADDRESS
        );
        Ok(manager)
    }

    fn run_ip(&self, args: &[&str]) -> io::Result<()> {
        let output = Command::new(IP_COMMAND)
            .args(args)
            .output()
            .map_err(|error| {
                io::Error::other(format!("Could not execute {IP_COMMAND}: {error}"))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);

            return Err(io::Error::other(format!(
                "ip {} failed ({}): {}",
                args.join(" "),
                output.status,
                stderr.trim()
            )));
        }

        Ok(())
    }
}

impl Drop for TunManager {
    fn drop(&mut self) {
        // Remove only the addresses assigned by this manager.
        if self.ipv6_address_added {
            if let Err(error) = self.run_ip(&[
                "-6",
                "addr",
                "del",
                TUN_IPV6_ADDRESS,
                "dev",
                &self.interface,
            ]) {
                log::error!("Could not remove TUN IPv6 address: {error}");
            }
        }

        if self.address_added {
            if let Err(error) =
                self.run_ip(&["addr", "del", TUN_IPV4_ADDRESS, "dev", &self.interface])
            {
                log::error!("Could not remove TUN IPv4 address: {error}");
            }
        }

        // Bring the interface down before releasing its TUN descriptor.
        if self.link_up {
            if let Err(error) = self.run_ip(&["link", "set", "dev", &self.interface, "down"]) {
                log::error!("Could not bring TUN interface down: {error}");
            }
        }

        log::info!("TUN interface cleanup completed");
    }
}
