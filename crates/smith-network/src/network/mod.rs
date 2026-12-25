//! Network awareness subsystem.
//!
//! Read-only observation of the host's network environment. SMITH observes but
//! never modifies network configuration, routing, DNS, or firewall state.
//!
//! Submodules:
//! - `models` - network data models (interfaces, routes, DNS, statistics,
//!   connections, connectivity)
//! - `interfaces` - focused traits (NetworkDiscovery)
//! - `collector` - platform-specific collectors (Linux)
//! - `monitoring` - event monitor and scheduler
//!
//! Design notes:
//! - Collection is read-only: `/sys/class/net`, `/proc/net`, `/etc/resolv.conf`
//!   and `libc` (getifaddrs, ioctl SIOCGIFFLAGS). No shell commands are run.
//! - Monitoring is polling-based at configurable intervals. This matches the
//!   existing resource-monitoring architecture and avoids introducing a raw
//!   Netlink client; Netlink event observation can be added later.
//! - External connectivity probes are disabled by default to avoid unnecessary
//!   network traffic.

pub mod collector;
pub mod interfaces;
pub mod models;
pub mod monitoring;

pub use collector::LinuxNetworkCollector;
pub use interfaces::{NetworkDiscovery, NetworkMonitorConfig};
pub use models::{
    AddrFamily, ConnectionState, ConnectivityLevel, DnsConfig, DnsServer, DnsSource, GatewayInfo,
    InterfaceAvailability, InterfaceFlags, InterfaceOperState, InterfaceStatistics, InterfaceType,
    NetworkAddress, NetworkConnection, NetworkInterface, NetworkMeasurement, NetworkSnapshot,
    RouteEntry, RouteFlags, RouteScope, SocketKind, TcpState, parse_cidr,
};
