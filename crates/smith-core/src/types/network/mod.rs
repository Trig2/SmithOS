//! Network data models.
//! All read-only snapshots of network state.

pub mod address;
pub mod connection;
pub mod connectivity;
pub mod dns;
pub mod interface;
pub mod route;
pub mod snapshot;
pub mod statistics;

pub use address::{AddrFamily, NetworkAddress, parse_cidr};
pub use connection::{ConnectionState, NetworkConnection, SocketKind, TcpState};
pub use connectivity::ConnectivityLevel;
pub use dns::{DnsConfig, DnsServer, DnsSource};
pub use interface::{
    AdminState, InterfaceAvailability, InterfaceFlags, InterfaceOperState, InterfaceType,
    NetworkInterface,
};
pub use route::{GatewayInfo, RouteEntry, RouteFlags, RouteScope};
pub use snapshot::NetworkSnapshot;
pub use statistics::{InterfaceDelta, InterfaceStatistics, NetworkMeasurement};
