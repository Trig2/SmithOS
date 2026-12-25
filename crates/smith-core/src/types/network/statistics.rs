//! Network statistics models.
//! Read-only interface-level traffic and error counters.

use serde::{Deserialize, Serialize};

/// Per-interface statistics counters (monotonic since interface initialization).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterfaceStatistics {
    /// Interface name.
    pub interface: String,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Bytes transmitted.
    pub tx_bytes: u64,
    /// Packets received.
    pub rx_packets: u64,
    /// Packets transmitted.
    pub tx_packets: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Transmit errors.
    pub tx_errors: u64,
    /// Received packets dropped.
    pub rx_dropped: u64,
    /// Transmitted packets dropped.
    pub tx_dropped: u64,
    /// When the sample was taken.
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

impl InterfaceStatistics {
    /// Build a new statistics sample.
    pub fn new(interface: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            timestamp: chrono::Utc::now(),
        }
    }

    /// Total bytes (rx + tx).
    pub fn total_bytes(&self) -> u64 {
        self.rx_bytes.saturating_add(self.tx_bytes)
    }

    /// Total packets (rx + tx).
    pub fn total_packets(&self) -> u64 {
        self.rx_packets.saturating_add(self.tx_packets)
    }

    /// Total errors (rx + tx).
    pub fn total_errors(&self) -> u64 {
        self.rx_errors.saturating_add(self.tx_errors)
    }

    /// Total dropped (rx + tx).
    pub fn total_dropped(&self) -> u64 {
        self.rx_dropped.saturating_add(self.tx_dropped)
    }

    /// Compute the delta from a previous sample. Fields that decreased
    /// (counter wrap/reset) are clamped to zero.
    pub fn delta_from(&self, previous: &InterfaceStatistics) -> InterfaceDelta {
        InterfaceDelta {
            interface: self.interface.clone(),
            rx_bytes: self.rx_bytes.saturating_sub(previous.rx_bytes),
            tx_bytes: self.tx_bytes.saturating_sub(previous.tx_bytes),
            rx_packets: self.rx_packets.saturating_sub(previous.rx_packets),
            tx_packets: self.tx_packets.saturating_sub(previous.tx_packets),
            rx_errors: self.rx_errors.saturating_sub(previous.rx_errors),
            tx_errors: self.tx_errors.saturating_sub(previous.tx_errors),
            rx_dropped: self.rx_dropped.saturating_sub(previous.rx_dropped),
            tx_dropped: self.tx_dropped.saturating_sub(previous.tx_dropped),
        }
    }

    /// Whether the sample is meaningfully different from `previous` beyond
    /// `byte_threshold` bytes. Used to avoid flooding the event bus.
    pub fn meaningfully_changed(
        &self,
        previous: &InterfaceStatistics,
        byte_threshold: u64,
    ) -> bool {
        let delta = self.delta_from(previous);
        delta.total_bytes() > byte_threshold
            || delta.total_packets() != 0
            || delta.total_errors() != 0
            || delta.total_dropped() != 0
    }
}

/// Delta between two statistics samples for a single interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceDelta {
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

impl InterfaceDelta {
    /// Total bytes (rx + tx).
    pub fn total_bytes(&self) -> u64 {
        self.rx_bytes.saturating_add(self.tx_bytes)
    }

    /// Total packets (rx + tx).
    pub fn total_packets(&self) -> u64 {
        self.rx_packets.saturating_add(self.tx_packets)
    }

    /// Total errors (rx + tx).
    pub fn total_errors(&self) -> u64 {
        self.rx_errors.saturating_add(self.tx_errors)
    }

    /// Total dropped (rx + tx).
    pub fn total_dropped(&self) -> u64 {
        self.rx_dropped.saturating_add(self.tx_dropped)
    }
}

/// Timestamped network measurement suitable for consumption by the
/// Resource Awareness subsystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkMeasurement {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

impl NetworkMeasurement {
    pub fn from_stats(stats: &InterfaceStatistics) -> Self {
        Self {
            timestamp: stats.timestamp,
            interface: stats.interface.clone(),
            rx_bytes: stats.rx_bytes,
            tx_bytes: stats.tx_bytes,
            rx_packets: stats.rx_packets,
            tx_packets: stats.tx_packets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_totals() {
        let s = InterfaceStatistics {
            interface: "eth0".into(),
            rx_bytes: 100,
            tx_bytes: 200,
            rx_packets: 10,
            tx_packets: 20,
            rx_errors: 1,
            tx_errors: 2,
            rx_dropped: 3,
            tx_dropped: 4,
            timestamp: chrono::Utc::now(),
        };
        assert_eq!(s.total_bytes(), 300);
        assert_eq!(s.total_packets(), 30);
        assert_eq!(s.total_errors(), 3);
        assert_eq!(s.total_dropped(), 7);
    }

    #[test]
    fn delta_from_clamp_on_reset() {
        let cur = InterfaceStatistics::new("eth0");
        let prev = InterfaceStatistics {
            rx_bytes: 1000,
            ..InterfaceStatistics::new("eth0")
        };
        let d = cur.delta_from(&prev);
        assert_eq!(d.rx_bytes, 0); // clamped, not negative
        assert_eq!(d.tx_bytes, 0);
    }

    #[test]
    fn delta_from_normal() {
        let cur = InterfaceStatistics {
            rx_bytes: 1500,
            tx_bytes: 500,
            rx_packets: 15,
            tx_packets: 5,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            ..InterfaceStatistics::new("eth0")
        };
        let prev = InterfaceStatistics {
            rx_bytes: 1000,
            tx_bytes: 250,
            rx_packets: 10,
            tx_packets: 2,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            ..InterfaceStatistics::new("eth0")
        };
        let d = cur.delta_from(&prev);
        assert_eq!(d.rx_bytes, 500);
        assert_eq!(d.tx_bytes, 250);
        assert_eq!(d.rx_packets, 5);
        assert_eq!(d.tx_packets, 3);
    }

    #[test]
    fn meaningfully_changed_below_threshold() {
        let cur = InterfaceStatistics {
            rx_bytes: 100,
            ..InterfaceStatistics::new("eth0")
        };
        let prev = InterfaceStatistics {
            rx_bytes: 90,
            ..InterfaceStatistics::new("eth0")
        };
        assert!(!cur.meaningfully_changed(&prev, 1000));
    }

    #[test]
    fn meaningfully_changed_above_threshold() {
        let cur = InterfaceStatistics {
            rx_bytes: 2000,
            ..InterfaceStatistics::new("eth0")
        };
        let prev = InterfaceStatistics {
            rx_bytes: 100,
            ..InterfaceStatistics::new("eth0")
        };
        assert!(cur.meaningfully_changed(&prev, 1000));
    }

    #[test]
    fn network_measurement_from_stats() {
        let s = InterfaceStatistics {
            interface: "eth0".into(),
            rx_bytes: 10,
            tx_bytes: 20,
            rx_packets: 1,
            tx_packets: 2,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            timestamp: chrono::Utc::now(),
        };
        let m = NetworkMeasurement::from_stats(&s);
        assert_eq!(m.interface, "eth0");
        assert_eq!(m.rx_bytes, 10);
        assert_eq!(m.tx_bytes, 20);
    }
}
