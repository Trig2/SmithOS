//! Connectivity classification models.
//! SMITH distinguishes link-level from internet-level connectivity.

use serde::{Deserialize, Serialize};

/// Connectivity level observed on the host.
// Internet connectivity is never claimed solely from the presence of an IP
// address or a default route; `ExternalVerified` requires an explicit probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConnectivityLevel {
    /// No network interfaces exist.
    NoInterfaces,
    /// Interfaces exist but none is operational/available.
    InterfacesUnavailable,
    /// At least one interface is operational with addresses (local subnet only).
    LocalOnly,
    /// A default route is available.
    DefaultRoute,
    /// External connectivity was verified via a configured probe.
    ExternalVerified,
    /// Collection failed; connectivity cannot be determined.
    #[default]
    Unknown,
}

impl ConnectivityLevel {
    /// Whether the host has at least local network connectivity.
    pub fn has_local_connectivity(self) -> bool {
        matches!(
            self,
            ConnectivityLevel::LocalOnly
                | ConnectivityLevel::DefaultRoute
                | ConnectivityLevel::ExternalVerified
        )
    }

    /// Whether a default route is available.
    pub fn has_default_route(self) -> bool {
        matches!(
            self,
            ConnectivityLevel::DefaultRoute | ConnectivityLevel::ExternalVerified
        )
    }

    /// Whether external connectivity was explicitly verified.
    pub fn external_verified(self) -> bool {
        self == ConnectivityLevel::ExternalVerified
    }

    /// Whether connectivity is indeterminate.
    pub fn is_unknown(self) -> bool {
        self == ConnectivityLevel::Unknown
    }

    /// Classify connectivity from interface, route and probe results.
    ///
    /// `has_interfaces` — any interface was discovered.
    /// `has_operational` — at least one interface is operationally usable.
    /// `has_default_route` — a default route exists.
    /// `external_probe_ok` — an explicit external connectivity probe succeeded
    /// (only consulted when `probe_configured`).
    /// `probe_configured` — whether an external probe was actually performed.
    pub fn classify(
        has_interfaces: bool,
        has_operational: bool,
        has_default_route: bool,
        external_probe_ok: bool,
        probe_configured: bool,
    ) -> Self {
        if !has_interfaces {
            return ConnectivityLevel::NoInterfaces;
        }
        if !has_operational {
            return ConnectivityLevel::InterfacesUnavailable;
        }
        if !has_default_route {
            return ConnectivityLevel::LocalOnly;
        }
        if probe_configured && external_probe_ok {
            return ConnectivityLevel::ExternalVerified;
        }
        if probe_configured && !external_probe_ok {
            // A default route exists but the probe failed: conservatively
            // report DefaultRoute rather than claiming external connectivity.
            return ConnectivityLevel::DefaultRoute;
        }
        ConnectivityLevel::DefaultRoute
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_interfaces() {
        let l = ConnectivityLevel::classify(false, false, false, false, false);
        assert_eq!(l, ConnectivityLevel::NoInterfaces);
        assert!(!l.has_local_connectivity());
    }

    #[test]
    fn interfaces_unavailable() {
        let l = ConnectivityLevel::classify(true, false, false, false, false);
        assert_eq!(l, ConnectivityLevel::InterfacesUnavailable);
    }

    #[test]
    fn local_only() {
        let l = ConnectivityLevel::classify(true, true, false, false, false);
        assert_eq!(l, ConnectivityLevel::LocalOnly);
        assert!(l.has_local_connectivity());
        assert!(!l.has_default_route());
    }

    #[test]
    fn default_route() {
        let l = ConnectivityLevel::classify(true, true, true, false, false);
        assert_eq!(l, ConnectivityLevel::DefaultRoute);
        assert!(l.has_default_route());
        assert!(!l.external_verified());
    }

    #[test]
    fn external_verified() {
        let l = ConnectivityLevel::classify(true, true, true, true, true);
        assert_eq!(l, ConnectivityLevel::ExternalVerified);
        assert!(l.external_verified());
    }

    #[test]
    fn probe_failed_stays_default_route() {
        let l = ConnectivityLevel::classify(true, true, true, false, true);
        assert_eq!(l, ConnectivityLevel::DefaultRoute);
    }

    #[test]
    fn unknown_default() {
        let l = ConnectivityLevel::default();
        assert_eq!(l, ConnectivityLevel::Unknown);
        assert!(l.is_unknown());
    }
}
