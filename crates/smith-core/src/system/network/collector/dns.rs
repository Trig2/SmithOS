//! DNS configuration discovery with provider-aware fallback.
//! Supports `/etc/resolv.conf` (traditional), systemd-resolved (via D-Bus
//! behind the `systemd` feature flag), and NetworkManager (via D-Bus).
//! No shell command output is parsed.

use crate::system::network::models::address::parse_cidr;
use crate::system::network::models::{DnsConfig, DnsServer, DnsSource};

/// DNS provider discovery strategies, in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsProvider {
    /// Read `/etc/resolv.conf` directly.
    ResolvConf,
    /// Query systemd-resolved via D-Bus (requires `systemd` feature).
    SystemdResolved,
    /// Query NetworkManager via D-Bus (requires `systemd` feature).
    NetworkManager,
}

impl DnsProvider {
    /// All available providers in priority order.
    pub const ALL: [DnsProvider; 3] = [
        DnsProvider::ResolvConf,
        DnsProvider::SystemdResolved,
        DnsProvider::NetworkManager,
    ];

    /// Display name for logging.
    pub fn name(self) -> &'static str {
        match self {
            DnsProvider::ResolvConf => "/etc/resolv.conf",
            DnsProvider::SystemdResolved => "systemd-resolved",
            DnsProvider::NetworkManager => "NetworkManager",
        }
    }
}

/// Discover DNS configuration with graceful provider fallback.
///
/// Attempts each provider in priority order. Returns the first successful
/// result. If all providers fail, returns an unavailable `DnsConfig`.
pub fn discover_dns() -> DnsConfig {
    // Try /etc/resolv.conf first (always available, no feature gate).
    if let Ok(config) = discover_resolv_conf()
        && config.available
    {
        return config;
    }

    #[cfg(feature = "systemd")]
    {
        // Try systemd-resolved via D-Bus.
        if let Ok(config) = discover_systemd_resolved()
            && config.available
        {
            return config;
        }

        // Try NetworkManager via D-Bus.
        if let Ok(config) = discover_network_manager()
            && config.available
        {
            return config;
        }
    }

    DnsConfig::unavailable()
}

/// Discover DNS from `/etc/resolv.conf`.
fn discover_resolv_conf() -> std::io::Result<DnsConfig> {
    let path = std::path::Path::new("/etc/resolv.conf");
    let contents = std::fs::read_to_string(path)?;
    let mut servers = Vec::new();
    let mut search_domains = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let key = parts.next().unwrap_or("");
        match key {
            "nameserver" => {
                if let Some(net_addr) = parts.next().and_then(parse_cidr) {
                    servers.push(DnsServer {
                        address: net_addr,
                        source: DnsSource::ResolvConf,
                    });
                }
            }
            "search" | "domain" => {
                for d in parts {
                    search_domains.push(d.to_string());
                }
            }
            _ => {}
        }
    }
    Ok(DnsConfig {
        servers,
        search_domains,
        source: DnsSource::ResolvConf,
        available: true,
    })
}

/// Build a non-caching blocking D-Bus proxy.
#[cfg(feature = "systemd")]
fn blocking_proxy<'a>(
    connection: &'a zbus::blocking::Connection,
    destination: &'a str,
    path: &'a str,
    interface: &'a str,
    context: &'static str,
) -> std::io::Result<zbus::blocking::Proxy<'a>> {
    zbus::blocking::proxy::Builder::new(connection)
        .destination(destination)
        .and_then(|builder| builder.path(path))
        .and_then(|builder| builder.interface(interface))
        .map(|builder| builder.cache_properties(zbus::proxy::CacheProperties::No))
        .and_then(zbus::blocking::proxy::Builder::build)
        .map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("{context}: {error}"))
        })
}

/// Discover DNS from systemd-resolved via D-Bus.
///
/// Connects to `org.freedesktop.resolve1` using the blocking `zbus 4` client.
/// DNS property extraction is not yet implemented, so this returns
/// `ErrorKind::Unsupported` rather than reporting an incomplete server list as
/// authoritative.
#[cfg(feature = "systemd")]
fn discover_systemd_resolved() -> std::io::Result<DnsConfig> {
    let connection = zbus::blocking::Connection::system().map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("systemd-resolved D-Bus connection failed: {error}"),
        )
    })?;

    let proxy = blocking_proxy(
        &connection,
        "org.freedesktop.resolve1",
        "/org/freedesktop/resolve1",
        "org.freedesktop.resolve1.Manager",
        "systemd-resolved proxy creation failed",
    )?;

    // `org.freedesktop.resolve1.Manager.ListLinks` returns `a(iso)`.
    let _links: Vec<(i32, String, zbus::zvariant::OwnedObjectPath)> =
        proxy.call("ListLinks", &()).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("systemd-resolved ListLinks call failed: {error}"),
            )
        })?;

    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "systemd-resolved DNS property extraction is not yet implemented",
    ))
}

/// Discover DNS from NetworkManager via D-Bus.
///
/// Connects to `org.freedesktop.NetworkManager` using the blocking `zbus 4`
/// client and enumerates `Device.Ip4Config` objects. Extracting `NameserverData`
/// / `Nameservers` is not yet implemented, so this returns
/// `ErrorKind::Unsupported` rather than reporting a partial result.
#[cfg(feature = "systemd")]
fn discover_network_manager() -> std::io::Result<DnsConfig> {
    let connection = zbus::blocking::Connection::system().map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("NetworkManager D-Bus connection failed: {error}"),
        )
    })?;

    let proxy = blocking_proxy(
        &connection,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
        "NetworkManager proxy creation failed",
    )?;

    let active_devices: Vec<zbus::zvariant::OwnedObjectPath> =
        proxy.call("GetDevices", &()).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("NetworkManager GetDevices call failed: {error}"),
            )
        })?;

    for device_path in active_devices {
        let device_proxy = blocking_proxy(
            &connection,
            "org.freedesktop.NetworkManager",
            device_path.as_str(),
            "org.freedesktop.NetworkManager.Device",
            "NetworkManager device proxy creation failed",
        )?;

        let _ip4_config: Option<zbus::zvariant::OwnedObjectPath> =
            device_proxy.get_property("Ip4Config").ok();
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "NetworkManager DNS property extraction is not yet implemented",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_resolv_conf_unavailable() {
        // /etc/resolv.conf may or may not exist in test env; just no panic.
        let _ = discover_resolv_conf();
    }

    #[test]
    fn dns_provider_order() {
        let providers = DnsProvider::ALL;
        assert_eq!(providers[0], DnsProvider::ResolvConf);
        assert_eq!(providers[1], DnsProvider::SystemdResolved);
        assert_eq!(providers[2], DnsProvider::NetworkManager);
    }

    #[test]
    fn dns_provider_names() {
        assert_eq!(DnsProvider::ResolvConf.name(), "/etc/resolv.conf");
        assert_eq!(DnsProvider::SystemdResolved.name(), "systemd-resolved");
        assert_eq!(DnsProvider::NetworkManager.name(), "NetworkManager");
    }

    #[test]
    fn discover_dns_no_panic() {
        let _ = discover_dns();
    }
}
