//! systemd service provider.
//! Reads service state via systemd's structured D-Bus API (read-only).
//! Only compiled when the `systemd` feature is enabled.
//!
//! The provider reports availability explicitly. If systemd/D-Bus is not
//! available, `available()` returns `false` and the rest of SMITH continues
//! functioning normally.

use crate::system::interfaces::service::ServiceProvider;
use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::service::{
    ServiceActiveState, ServiceEnablement, ServiceInfo, ServiceLoadState, ServiceSubState,
};

const SYSTEMD_BUS_NAME: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

/// Map a systemd load-state string to a `ServiceLoadState`.
fn map_load_state(s: &str) -> ServiceLoadState {
    match s {
        "loaded" => ServiceLoadState::Loaded,
        "not-found" => ServiceLoadState::NotFound,
        "bad-setting" => ServiceLoadState::BadSetting,
        _ => ServiceLoadState::Unknown,
    }
}

/// Map a systemd active-state string to a `ServiceActiveState`.
fn map_active_state(s: &str) -> ServiceActiveState {
    match s {
        "active" => ServiceActiveState::Active,
        "inactive" => ServiceActiveState::Inactive,
        "activating" => ServiceActiveState::Activating,
        "deactivating" => ServiceActiveState::Deactivating,
        "failed" => ServiceActiveState::Failed,
        _ => ServiceActiveState::Unknown,
    }
}

/// Map a systemd sub-state string to a `ServiceSubState`.
fn map_sub_state(s: &str) -> ServiceSubState {
    match s {
        "running" => ServiceSubState::Running,
        "dead" => ServiceSubState::Dead,
        "autorestart" => ServiceSubState::AutoRestart,
        "listening" => ServiceSubState::Listening,
        "waiting" => ServiceSubState::Waiting,
        "failed" => ServiceSubState::Failed,
        _ => ServiceSubState::Unknown,
    }
}

/// Map a systemd unit-file-state string to a `ServiceEnablement`.
fn map_enablement(s: &str) -> ServiceEnablement {
    match s {
        "enabled" => ServiceEnablement::Enabled,
        "enabled-runtime" => ServiceEnablement::EnabledRuntime,
        "linked" => ServiceEnablement::Linked,
        "linked-runtime" => ServiceEnablement::LinkedRuntime,
        "masked" => ServiceEnablement::Masked,
        "masked-runtime" => ServiceEnablement::MaskedRuntime,
        "static" => ServiceEnablement::Static,
        "disabled" => ServiceEnablement::Disabled,
        _ => ServiceEnablement::Unknown,
    }
}

/// Read a D-Bus property as a String from a systemd unit object.
async fn read_string_property(
    proxy: &zbus::Proxy<'_>,
    property: &str,
) -> SmithResult<Option<String>> {
    let value: zbus::zvariant::OwnedValue = proxy
        .call(
            "Get",
            &(&PROPERTIES_IFACE.to_string(), &property.to_string()),
        )
        .await
        .map_err(|e| {
            smith_core::errors::SmithError::service(format!("read property {property}: {e}"))
        })?;
    Ok(value.downcast_ref::<String>().ok())
}

/// Read a D-Bus property as a u32 from a systemd unit object.
async fn read_u32_property(proxy: &zbus::Proxy<'_>, property: &str) -> SmithResult<Option<u32>> {
    let value: zbus::zvariant::OwnedValue = proxy
        .call(
            "Get",
            &(&PROPERTIES_IFACE.to_string(), &property.to_string()),
        )
        .await
        .map_err(|e| {
            smith_core::errors::SmithError::service(format!("read property {property}: {e}"))
        })?;
    Ok(value.downcast_ref::<u32>().ok())
}

/// systemd-backed service provider.
#[derive(Debug)]
pub struct SystemdServiceProvider;

impl SystemdServiceProvider {
    pub fn new() -> Self {
        Self
    }

    /// Establish a D-Bus connection to the system bus.
    async fn connect(&self) -> SmithResult<zbus::Connection> {
        zbus::Connection::system()
            .await
            .map_err(|e| smith_core::errors::SmithError::service(format!("dbus connect: {e}")))
    }

    /// Get the object path for a unit name.
    async fn get_unit_path(
        conn: &zbus::Connection,
        name: &str,
    ) -> SmithResult<Option<zbus::zvariant::OwnedObjectPath>> {
        let proxy = zbus::Proxy::new(conn, SYSTEMD_BUS_NAME, SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE)
            .await
            .map_err(|e| smith_core::errors::SmithError::service(format!("proxy: {e}")))?;
        let path: zbus::zvariant::OwnedObjectPath = proxy
            .call("GetUnit", &(&name.to_string(),))
            .await
            .map_err(|e| smith_core::errors::SmithError::service(format!("get_unit: {e}")))?;
        Ok(Some(path))
    }

    /// Build a `ServiceInfo` by reading properties from a unit object path.
    async fn build_service_info(
        conn: &zbus::Connection,
        unit_path: &zbus::zvariant::OwnedObjectPath,
        name: &str,
    ) -> SmithResult<ServiceInfo> {
        let unit_path_str = unit_path.to_string();
        let proxy = zbus::Proxy::new(
            conn,
            SYSTEMD_BUS_NAME,
            unit_path_str.as_str(),
            PROPERTIES_IFACE,
        )
        .await
        .map_err(|e| smith_core::errors::SmithError::service(format!("unit proxy: {e}")))?;

        let description = read_string_property(&proxy, "Description")
            .await
            .unwrap_or(None);
        let load_state_str = read_string_property(&proxy, "LoadState")
            .await
            .unwrap_or_default();
        let active_state_str = read_string_property(&proxy, "ActiveState")
            .await
            .unwrap_or_default();
        let sub_state_str = read_string_property(&proxy, "SubState")
            .await
            .unwrap_or_default();
        let unit_file_state_str = read_string_property(&proxy, "UnitFileState")
            .await
            .unwrap_or_default();
        let main_pid = read_u32_property(&proxy, "MainPID").await.unwrap_or(None);

        let load_state = map_load_state(load_state_str.as_deref().unwrap_or(""));
        let active_state = map_active_state(active_state_str.as_deref().unwrap_or(""));
        let sub_state = map_sub_state(sub_state_str.as_deref().unwrap_or(""));
        let enablement = map_enablement(unit_file_state_str.as_deref().unwrap_or(""));
        let failed =
            active_state == ServiceActiveState::Failed || sub_state == ServiceSubState::Failed;
        let failure_reason = if failed {
            read_string_property(&proxy, "Result").await.unwrap_or(None)
        } else {
            None
        };

        Ok(ServiceInfo {
            name: name.to_string(),
            description,
            active_state,
            sub_state,
            load_state,
            main_pid,
            enablement: Some(enablement),
            failed,
            failure_reason,
        })
    }
}

impl Default for SystemdServiceProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ServiceProvider for SystemdServiceProvider {
    fn name(&self) -> &str {
        "systemd"
    }

    /// Whether the systemd D-Bus is reachable on this system.
    async fn available(&self) -> SmithResult<bool> {
        zbus::Connection::system()
            .await
            .map(|_| true)
            .map_err(|e| smith_core::errors::SmithError::service(format!("dbus connect: {e}")))
    }

    /// Enumerate all systemd unit names via `ListUnits`.
    async fn list_units(&self) -> SmithResult<Vec<String>> {
        let conn = self.connect().await?;
        let proxy = zbus::Proxy::new(&conn, SYSTEMD_BUS_NAME, SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE)
            .await
            .map_err(|e| smith_core::errors::SmithError::service(format!("proxy: {e}")))?;

        // ListUnits returns an array of structs: (name, load, active, sub,
        // description, unit_file_path, load_args, unit_object_path).
        let units: Vec<(
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            zbus::zvariant::OwnedObjectPath,
        )> = proxy
            .call("ListUnits", &())
            .await
            .map_err(|e| smith_core::errors::SmithError::service(format!("list_units: {e}")))?;

        Ok(units
            .into_iter()
            .map(|(name, _, _, _, _, _, _, _)| name)
            .collect())
    }

    /// Read full information about a single service via D-Bus properties.
    async fn get_service(&self, name: &str) -> SmithResult<Option<ServiceInfo>> {
        let conn = self.connect().await?;
        match Self::get_unit_path(&conn, name).await? {
            Some(path) => Self::build_service_info(&conn, &path, name).await.map(Some),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_state_functions() {
        assert_eq!(map_active_state("active"), ServiceActiveState::Active);
        assert_eq!(map_active_state("failed"), ServiceActiveState::Failed);
        assert_eq!(map_active_state("unknown"), ServiceActiveState::Unknown);

        assert_eq!(map_sub_state("running"), ServiceSubState::Running);
        assert_eq!(map_sub_state("dead"), ServiceSubState::Dead);
        assert_eq!(map_sub_state("unknown"), ServiceSubState::Unknown);

        assert_eq!(map_load_state("loaded"), ServiceLoadState::Loaded);
        assert_eq!(map_load_state("not-found"), ServiceLoadState::NotFound);
        assert_eq!(map_load_state("unknown"), ServiceLoadState::Unknown);

        assert_eq!(map_enablement("enabled"), ServiceEnablement::Enabled);
        assert_eq!(map_enablement("disabled"), ServiceEnablement::Disabled);
        assert_eq!(map_enablement("static"), ServiceEnablement::Static);
        assert_eq!(map_enablement("unknown"), ServiceEnablement::Unknown);
    }

    #[test]
    fn provider_default() {
        let p = SystemdServiceProvider;
        assert_eq!(p.name(), "systemd");
    }
}
