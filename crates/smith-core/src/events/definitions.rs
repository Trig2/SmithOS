//! Event definitions.
//!
//! Typed event definitions, separate from transport and handlers.
//! All events implement the `Event` trait.

use crate::system::filesystem::models::FilesystemInfo;
use crate::system::info::HardwareProfile;
use crate::system::network::models::{
    ConnectivityLevel, DnsConfig, GatewayInfo, InterfaceStatistics, NetworkAddress,
    NetworkConnection, NetworkInterface,
};
use crate::system::process::models::ProcessInfo;
use crate::system::resources::models::{
    CpuMeasurement, DiskMeasurement, LoadMeasurement, MemoryMeasurement, SwapMeasurement,
};
use crate::system::security::authentication::models::AuthEvent;
use crate::system::security::firewall::models::FirewallInfo;
use crate::system::security::listening_services::models::ListeningService;
use crate::system::security::models::access::SecurityHealth;
use crate::system::security::models::{
    CapabilitySet, Group, PermissionInfo, Session, SudoAccess, User,
};
use crate::system::security::privileged_processes::models::PrivilegedProcess;
use crate::system::service::models::ServiceInfo;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::fmt::Debug;
use uuid::Uuid;

/// Every SMITH event implements this trait.
pub trait Event: Debug + Send + Sync + 'static {
    /// Unique type name for routing / serialization.
    fn event_type(&self) -> &'static str;
    /// Unique instance id.
    fn id(&self) -> Uuid;
    /// When the event occurred.
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc>;
    /// Convert to `Any` for downcasting in handlers.
    fn as_any(&self) -> &dyn Any;
}

/// Marker trait for events that carry a payload.
pub trait EventPayload:
    Debug + Send + Sync + Serialize + for<'de> Deserialize<'de> + 'static
{
}

impl<T> EventPayload for T where
    T: Debug + Send + Sync + Serialize + for<'de> Deserialize<'de> + 'static
{
}

/// Base metadata carried by every event instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventMeta {
    pub id: Uuid,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub source: Option<String>,
}

impl EventMeta {
    pub fn new(source: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            occurred_at: chrono::Utc::now(),
            source,
        }
    }
}

/// Lifecycle events emitted by the runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuntimeEvent {
    Started,
    Stopping,
    Stopped,
    HealthChanged { status: String },
}

impl Event for RuntimeEvent {
    fn event_type(&self) -> &'static str {
        match self {
            RuntimeEvent::Started => "smith.runtime.started",
            RuntimeEvent::Stopping => "smith.runtime.stopping",
            RuntimeEvent::Stopped => "smith.runtime.stopped",
            RuntimeEvent::HealthChanged { .. } => "smith.runtime.health_changed",
        }
    }
    fn id(&self) -> Uuid {
        match self {
            RuntimeEvent::Started => Uuid::new_v4(),
            RuntimeEvent::Stopping => Uuid::new_v4(),
            RuntimeEvent::Stopped => Uuid::new_v4(),
            RuntimeEvent::HealthChanged { .. } => Uuid::new_v4(),
        }
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// System awareness events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SystemEvent {
    HostnameCollected { hostname: String },
    OsInfoCollected { os: String },
    CpuInfoCollected { cpu: String },
    MemoryInfoCollected { memory: String },
    UptimeCollected { uptime_secs: u64 },
}

impl Event for SystemEvent {
    fn event_type(&self) -> &'static str {
        match self {
            SystemEvent::HostnameCollected { .. } => "smith.system.hostname_collected",
            SystemEvent::OsInfoCollected { .. } => "smith.system.os_info_collected",
            SystemEvent::CpuInfoCollected { .. } => "smith.system.cpu_info_collected",
            SystemEvent::MemoryInfoCollected { .. } => "smith.system.memory_info_collected",
            SystemEvent::UptimeCollected { .. } => "smith.system.uptime_collected",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Hardware discovery events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HardwareEvent {
    HardwareDiscoveryCompleted { profile: Box<HardwareProfile> },
    HardwareChanged { change: String },
}

impl Event for HardwareEvent {
    fn event_type(&self) -> &'static str {
        match self {
            HardwareEvent::HardwareDiscoveryCompleted { .. } => {
                "smith.hardware.discovery_completed"
            }
            HardwareEvent::HardwareChanged { .. } => "smith.hardware.changed",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Resource monitoring events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ResourceEvent {
    CpuUsageCollected {
        measurement: CpuMeasurement,
    },
    MemoryUsageCollected {
        measurement: MemoryMeasurement,
    },
    SwapUsageCollected {
        measurement: SwapMeasurement,
    },
    DiskUsageCollected {
        measurement: DiskMeasurement,
    },
    SystemLoadCollected {
        measurement: LoadMeasurement,
    },
    ThresholdExceeded {
        resource: String,
        value: f64,
        threshold: f64,
        exceeded: bool,
    },
}

impl Event for ResourceEvent {
    fn event_type(&self) -> &'static str {
        match self {
            ResourceEvent::CpuUsageCollected { .. } => "smith.resource.cpu_usage_collected",
            ResourceEvent::MemoryUsageCollected { .. } => "smith.resource.memory_usage_collected",
            ResourceEvent::SwapUsageCollected { .. } => "smith.resource.swap_usage_collected",
            ResourceEvent::DiskUsageCollected { .. } => "smith.resource.disk_usage_collected",
            ResourceEvent::SystemLoadCollected { .. } => "smith.resource.system_load_collected",
            ResourceEvent::ThresholdExceeded { .. } => "smith.resource.threshold_exceeded",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Process awareness events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProcessEvent {
    ProcessDiscovered {
        process: ProcessInfo,
    },
    ProcessTerminated {
        pid: u32,
    },
    ProcessResourceChanged {
        pid: u32,
        cpu_percent: Option<f64>,
        memory_bytes: Option<u64>,
    },
}

impl Event for ProcessEvent {
    fn event_type(&self) -> &'static str {
        match self {
            ProcessEvent::ProcessDiscovered { .. } => "smith.process.discovered",
            ProcessEvent::ProcessTerminated { .. } => "smith.process.terminated",
            ProcessEvent::ProcessResourceChanged { .. } => "smith.process.resource_changed",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Service awareness events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServiceEvent {
    ServiceStateChanged { service: ServiceInfo },
    ServiceFailed { service: ServiceInfo },
}

impl Event for ServiceEvent {
    fn event_type(&self) -> &'static str {
        match self {
            ServiceEvent::ServiceStateChanged { .. } => "smith.service.state_changed",
            ServiceEvent::ServiceFailed { .. } => "smith.service.failed",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Filesystem awareness events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FilesystemEvent {
    FilesystemDiscovered {
        filesystem: FilesystemInfo,
    },
    FilesystemCapacityChanged {
        mount_point: String,
        usage_percent: Option<f64>,
    },
    StoragePressure {
        mount_point: String,
        usage_percent: f64,
        threshold: f64,
    },
}

impl Event for FilesystemEvent {
    fn event_type(&self) -> &'static str {
        match self {
            FilesystemEvent::FilesystemDiscovered { .. } => "smith.filesystem.discovered",
            FilesystemEvent::FilesystemCapacityChanged { .. } => {
                "smith.filesystem.capacity_changed"
            }
            FilesystemEvent::StoragePressure { .. } => "smith.filesystem.storage_pressure",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Network awareness events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkEvent {
    InterfaceDiscovered {
        interface: NetworkInterface,
    },
    InterfaceRemoved {
        interface: NetworkInterface,
    },
    InterfaceStateChanged {
        interface: NetworkInterface,
        previous: crate::system::network::models::InterfaceAvailability,
    },
    NetworkAddressAssigned {
        interface: String,
        address: NetworkAddress,
    },
    NetworkAddressRemoved {
        interface: String,
        address: NetworkAddress,
    },
    NetworkRouteChanged {
        route: crate::system::network::models::RouteEntry,
    },
    NetworkRouteRemoved {
        route: crate::system::network::models::RouteEntry,
    },
    DefaultGatewayChanged {
        gateway: Option<GatewayInfo>,
        previous: Option<GatewayInfo>,
    },
    DnsConfigurationChanged {
        dns: DnsConfig,
    },
    NetworkConnectivityChanged {
        level: ConnectivityLevel,
        previous: Option<ConnectivityLevel>,
    },
    NetworkStatisticsChanged {
        statistics: InterfaceStatistics,
    },
    NetworkConnectionDiscovered {
        connection: NetworkConnection,
    },
    NetworkConnectionClosed {
        connection: NetworkConnection,
    },
    ListeningSocketDiscovered {
        socket: NetworkConnection,
    },
    ListeningSocketRemoved {
        socket: NetworkConnection,
    },
}

impl Event for NetworkEvent {
    fn event_type(&self) -> &'static str {
        match self {
            NetworkEvent::InterfaceDiscovered { .. } => "smith.network.interface_discovered",
            NetworkEvent::InterfaceRemoved { .. } => "smith.network.interface_removed",
            NetworkEvent::InterfaceStateChanged { .. } => "smith.network.interface_state_changed",
            NetworkEvent::NetworkAddressAssigned { .. } => "smith.network.address_assigned",
            NetworkEvent::NetworkAddressRemoved { .. } => "smith.network.address_removed",
            NetworkEvent::NetworkRouteChanged { .. } => "smith.network.route_changed",
            NetworkEvent::NetworkRouteRemoved { .. } => "smith.network.route_removed",
            NetworkEvent::DefaultGatewayChanged { .. } => "smith.network.default_gateway_changed",
            NetworkEvent::DnsConfigurationChanged { .. } => {
                "smith.network.dns_configuration_changed"
            }
            NetworkEvent::NetworkConnectivityChanged { .. } => "smith.network.connectivity_changed",
            NetworkEvent::NetworkStatisticsChanged { .. } => "smith.network.statistics_changed",
            NetworkEvent::NetworkConnectionDiscovered { .. } => {
                "smith.network.connection_discovered"
            }
            NetworkEvent::NetworkConnectionClosed { .. } => "smith.network.connection_closed",
            NetworkEvent::ListeningSocketDiscovered { .. } => {
                "smith.network.listening_socket_discovered"
            }
            NetworkEvent::ListeningSocketRemoved { .. } => "smith.network.listening_socket_removed",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Security awareness events.
///
/// Non-exhaustive: new variants may be added in future releases as
/// additional security discovery domains are wired into the monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SecurityEvent {
    UsersDiscovered { users: Vec<User> },
    GroupsDiscovered { groups: Vec<Group> },
    SessionsDiscovered { sessions: Vec<Session> },
    SudoAccessDiscovered { sudo_access: Vec<SudoAccess> },
    CapabilitiesDiscovered { capabilities: Vec<CapabilitySet> },
    PermissionsInspected { permissions: Vec<PermissionInfo> },
    PrivilegedProcessesDiscovered { processes: Vec<PrivilegedProcess> },
    AuthenticationEventsDiscovered { events: Vec<AuthEvent> },
    FirewallsDiscovered { frameworks: Vec<FirewallInfo> },
    ListeningServicesDiscovered { services: Vec<ListeningService> },
    SecurityHealthChanged { health: SecurityHealth },
}

impl Event for SecurityEvent {
    fn event_type(&self) -> &'static str {
        match self {
            SecurityEvent::UsersDiscovered { .. } => "smith.security.users_discovered",
            SecurityEvent::GroupsDiscovered { .. } => "smith.security.groups_discovered",
            SecurityEvent::SessionsDiscovered { .. } => "smith.security.sessions_discovered",
            SecurityEvent::SudoAccessDiscovered { .. } => "smith.security.sudo_access_discovered",
            SecurityEvent::CapabilitiesDiscovered { .. } => {
                "smith.security.capabilities_discovered"
            }
            SecurityEvent::PermissionsInspected { .. } => "smith.security.permissions_inspected",
            SecurityEvent::PrivilegedProcessesDiscovered { .. } => {
                "smith.security.privileged_processes_discovered"
            }
            SecurityEvent::AuthenticationEventsDiscovered { .. } => {
                "smith.security.authentication_events_discovered"
            }
            SecurityEvent::FirewallsDiscovered { .. } => "smith.security.firewalls_discovered",
            SecurityEvent::ListeningServicesDiscovered { .. } => {
                "smith.security.listening_services_discovered"
            }
            SecurityEvent::SecurityHealthChanged { .. } => "smith.security.health_changed",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Memory events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MemoryEvent {
    Stored { key: String },
    Retrieved { key: String, found: bool },
    Updated { key: String },
    Deleted { key: String },
}

impl Event for MemoryEvent {
    fn event_type(&self) -> &'static str {
        match self {
            MemoryEvent::Stored { .. } => "smith.memory.stored",
            MemoryEvent::Retrieved { .. } => "smith.memory.retrieved",
            MemoryEvent::Updated { .. } => "smith.memory.updated",
            MemoryEvent::Deleted { .. } => "smith.memory.deleted",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Planning events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PlanningEvent {
    TaskCreated { task_id: String },
    TaskStatusChanged { task_id: String, status: String },
    PlanCreated { plan_id: String },
}

impl Event for PlanningEvent {
    fn event_type(&self) -> &'static str {
        match self {
            PlanningEvent::TaskCreated { .. } => "smith.planning.task_created",
            PlanningEvent::TaskStatusChanged { .. } => "smith.planning.task_status_changed",
            PlanningEvent::PlanCreated { .. } => "smith.planning.plan_created",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Execution and permission events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ExecutionEvent {
    ActionValidated { action: String, allowed: bool },
    ActionAuthorized { action: String, granted: bool },
    ActionDenied { action: String, reason: String },
}

impl Event for ExecutionEvent {
    fn event_type(&self) -> &'static str {
        match self {
            ExecutionEvent::ActionValidated { .. } => "smith.execution.action_validated",
            ExecutionEvent::ActionAuthorized { .. } => "smith.execution.action_authorized",
            ExecutionEvent::ActionDenied { .. } => "smith.execution.action_denied",
        }
    }
    fn id(&self) -> Uuid {
        Uuid::new_v4()
    }
    fn occurred_at(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Boxed, type-erased event for the transport layer.
#[derive(Debug, Clone)]
pub struct BoxedEvent {
    pub event_type: String,
    pub id: Uuid,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub inner: std::sync::Arc<dyn std::any::Any + Send + Sync>,
}

impl BoxedEvent {
    pub fn wrap<E: Event>(event: E) -> Self {
        Self {
            event_type: event.event_type().to_string(),
            id: event.id(),
            occurred_at: event.occurred_at(),
            inner: std::sync::Arc::new(event),
        }
    }

    pub fn downcast_ref<E: Event>(&self) -> Option<&E> {
        self.inner.downcast_ref::<E>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_event_types() {
        let started = RuntimeEvent::Started;
        assert_eq!(started.event_type(), "smith.runtime.started");
        let stopping = RuntimeEvent::Stopping;
        assert_eq!(stopping.event_type(), "smith.runtime.stopping");
    }

    #[test]
    fn boxed_event_downcast() {
        let evt = RuntimeEvent::Started;
        let boxed = BoxedEvent::wrap(evt.clone());
        assert_eq!(boxed.event_type, "smith.runtime.started");
        let back = boxed.downcast_ref::<RuntimeEvent>();
        assert!(back.is_some());
        assert!(matches!(back.unwrap(), RuntimeEvent::Started));
    }
}
