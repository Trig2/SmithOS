//! Threshold configuration and evaluation.
//! Sensible defaults with hysteresis to avoid event flooding/flapping.

use serde::{Deserialize, Serialize};

/// Thresholds for resource monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdConfig {
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub swap_percent: f64,
    pub disk_percent: f64,
    pub load_per_core: f64,
}

impl Default for ThresholdConfig {
    fn default() -> Self {
        Self {
            cpu_percent: 80.0,
            memory_percent: 85.0,
            swap_percent: 70.0,
            disk_percent: 85.0,
            load_per_core: 4.0,
        }
    }
}

/// Last known threshold state per resource, used for hysteresis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThresholdState {
    #[default]
    Below,
    Exceeded,
}

/// Evaluates thresholds with hysteresis.
/// Returns `Some(event)` only when the state changes (crossing), so that
/// stable conditions do not flood the event bus.
#[derive(Debug, Default)]
pub struct ThresholdEvaluator {
    cpu: ThresholdState,
    memory: ThresholdState,
    swap: ThresholdState,
    disk: ThresholdState,
    load: ThresholdState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdEvent {
    pub resource: String,
    pub value: f64,
    pub threshold: f64,
    pub exceeded: bool,
}

impl ThresholdEvaluator {
    /// Evaluate a CPU measurement against the threshold.
    pub fn check_cpu(&mut self, value: f64, cfg: &ThresholdConfig) -> Option<ThresholdEvent> {
        Self::check_state("cpu", value, cfg.cpu_percent, &mut self.cpu)
    }

    /// Evaluate a memory measurement against the threshold.
    pub fn check_memory(&mut self, value: f64, cfg: &ThresholdConfig) -> Option<ThresholdEvent> {
        Self::check_state("memory", value, cfg.memory_percent, &mut self.memory)
    }

    /// Evaluate a swap measurement against the threshold.
    pub fn check_swap(&mut self, value: f64, cfg: &ThresholdConfig) -> Option<ThresholdEvent> {
        Self::check_state("swap", value, cfg.swap_percent, &mut self.swap)
    }

    /// Evaluate a disk measurement against the threshold.
    pub fn check_disk(&mut self, value: f64, cfg: &ThresholdConfig) -> Option<ThresholdEvent> {
        Self::check_state("disk", value, cfg.disk_percent, &mut self.disk)
    }

    /// Evaluate a load-per-core measurement against the threshold.
    pub fn check_load(&mut self, value: f64, cfg: &ThresholdConfig) -> Option<ThresholdEvent> {
        Self::check_state("load", value, cfg.load_per_core, &mut self.load)
    }

    fn check_state(
        resource: &str,
        value: f64,
        threshold: f64,
        state: &mut ThresholdState,
    ) -> Option<ThresholdEvent> {
        let exceeded = value > threshold;
        let changed = exceeded != matches!(state, ThresholdState::Exceeded);
        *state = if exceeded {
            ThresholdState::Exceeded
        } else {
            ThresholdState::Below
        };
        if changed {
            Some(ThresholdEvent {
                resource: resource.to_string(),
                value,
                threshold,
                exceeded,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_hysteresis_only_emits_on_change() {
        let mut ev = ThresholdEvaluator::default();
        let cfg = ThresholdConfig::default();

        // Below -> no event
        assert!(ev.check_cpu(10.0, &cfg).is_none());
        // Cross above -> exceeded event
        let e = ev.check_cpu(90.0, &cfg).unwrap();
        assert!(e.exceeded);
        assert_eq!(e.resource, "cpu");
        // Stay above -> no event (no flood)
        assert!(ev.check_cpu(91.0, &cfg).is_none());
        // Cross below -> recovered event
        let e = ev.check_cpu(10.0, &cfg).unwrap();
        assert!(!e.exceeded);
    }
}
