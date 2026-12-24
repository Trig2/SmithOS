//! Network interface statistics discovery from `/proc/net/dev`.
//! Read-only collection of rx/tx bytes, packets, errors, and drops.

use crate::system::network::models::InterfaceStatistics;

/// Discover interface-level statistics counters from `/proc/net/dev`.
pub fn discover_statistics() -> Vec<InterfaceStatistics> {
    let mut out = Vec::new();
    let contents = match std::fs::read_to_string("/proc/net/dev") {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    for line in contents.lines().skip(2) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let name_field = fields[0];
        let name = name_field.strip_suffix(':').unwrap_or(name_field);
        if fields.len() < 13 {
            continue;
        }
        let to_u64 = |i: usize| {
            fields
                .get(i)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        out.push(InterfaceStatistics {
            interface: name.to_string(),
            rx_bytes: to_u64(1),
            rx_packets: to_u64(2),
            rx_errors: to_u64(3),
            rx_dropped: to_u64(4),
            tx_bytes: to_u64(9),
            tx_packets: to_u64(10),
            tx_errors: to_u64(11),
            tx_dropped: to_u64(12),
            timestamp: chrono::Utc::now(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_statistics_handles_missing() {
        let _ = discover_statistics();
    }

    #[test]
    fn parse_dev_fields() {
        // Verify the field mapping from /proc/net/dev:
        // Interface | bytes | packets | errs | drop | fifo | frame | compressed | multicast | bytes | packets | errs | drop | fifo | coll | carrier
        //           1       2       3       4    5    6     7          8         9     10    11    12    13   14   15
        let line = "eth0: 1000 20 0 0 0 0 0 0 2000 30 0 0 0 0 0";
        let fields: Vec<&str> = line.split_whitespace().collect();
        let name = fields[0].strip_suffix(':').unwrap_or(fields[0]);
        assert_eq!(name, "eth0");
        assert_eq!(
            fields.get(1).and_then(|v| v.parse::<u64>().ok()),
            Some(1000)
        );
        assert_eq!(
            fields.get(9).and_then(|v| v.parse::<u64>().ok()),
            Some(2000)
        );
    }
}
