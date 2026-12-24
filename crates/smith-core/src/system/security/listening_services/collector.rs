//! Listening service collector.
//! Reuses existing NetworkDiscovery::listening_sockets() to find listening
//! sockets and classifies their address bindings.
//! Does not duplicate /proc/net parsing or connect to discovered ports.

use crate::errors::SmithResult;
use crate::system::network::interfaces::NetworkDiscovery;
use crate::system::security::listening_services::models::{
    ListeningService, ListeningServiceDiscoveryOutcome, ListeningServiceDiscoveryResult,
    classify_binding,
};
use std::sync::Arc;

/// Discover listening services from network connections.
///
/// Reuses `NetworkDiscovery::listening_sockets()` to avoid duplicating
/// /proc/net parsing. Filters for listening sockets only and classifies
/// each binding. Does not connect to discovered ports.
pub async fn discover_listening_services(
    network: Arc<dyn NetworkDiscovery>,
) -> SmithResult<ListeningServiceDiscoveryResult> {
    let connections = match network.listening_sockets().await {
        Ok(c) => c,
        Err(_) => {
            return Ok(ListeningServiceDiscoveryResult {
                services: Vec::new(),
                outcome: ListeningServiceDiscoveryOutcome::Unavailable,
            });
        }
    };

    let mut services = Vec::new();
    let skipped = 0;

    for conn in connections {
        if !conn.is_listening() {
            continue;
        }

        let classification = classify_binding(&conn.local_address);

        services.push(ListeningService {
            connection: conn,
            binding_classification: classification,
        });
    }

    let total = services.len() + skipped;
    let outcome = if total == 0 {
        ListeningServiceDiscoveryOutcome::AvailableZeroServices
    } else if skipped > 0 {
        if services.is_empty() {
            ListeningServiceDiscoveryOutcome::PermissionDenied
        } else {
            ListeningServiceDiscoveryOutcome::PartiallyInspected {
                inspected: services.len(),
                skipped,
            }
        }
    } else {
        ListeningServiceDiscoveryOutcome::Available {
            count: services.len(),
        }
    };

    Ok(ListeningServiceDiscoveryResult { services, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::security::listening_services::models::BindingClassification;

    #[test]
    fn classify_binding_edge_cases() {
        // Empty string - falls through to SpecificInterface
        assert_eq!(
            classify_binding(""),
            BindingClassification::SpecificInterface
        );
    }
}
