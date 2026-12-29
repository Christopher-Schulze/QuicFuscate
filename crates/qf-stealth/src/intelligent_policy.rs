//! When Intelligent mode arms the Reality/MASQUE relay (TODO-1060).
//!
//! No packet shape is derived here. The wire image is frozen at connect
//! (TODO-1059): a value that follows the measurements is a stable pattern, and a
//! stable pattern is a fingerprint.

/// Signals of one policy tick. Every field is a sensor value.
#[derive(Debug, Clone, Copy, Default)]
#[doc(hidden)]
pub struct IntelligentStealthInputs {
    /// Recent ECN-CE ratio (0.0-1.0).
    pub ce_ratio_recent: f64,
    /// Fraction of out-of-order packets (0.0-1.0).
    pub reorder_ratio: f64,
    /// Number of RTT outliers in the current window, at most 8.
    pub rtt_spike_weight: f64,
    /// Jensen-Shannon divergence of packet-size histogram vs baseline.
    pub size_div: f64,
    /// Jensen-Shannon divergence of inter-arrival-time histogram vs baseline.
    pub iat_div: f64,
    /// Count of RST anomaly signals in the current window.
    pub signal_rst: u64,
    /// Count of ToS/DSCP anomaly signals in the current window.
    pub signal_tos: u64,
    /// Probe-escalation level published by the manager (0-2).
    pub probe_level: u8,
}

/// Whether the Reality/MASQUE relay should be armed for this connection.
#[doc(hidden)]
pub fn reality_armed(inputs: IntelligentStealthInputs) -> bool {
    inputs.ce_ratio_recent > 0.03
        || inputs.rtt_spike_weight >= 2.0
        || inputs.probe_level > 0
        || inputs.signal_rst > 0
        || inputs.signal_tos > 0
        || (inputs.size_div + inputs.iat_div) > 1.6
        || inputs.reorder_ratio > 0.02
}

#[cfg(test)]
mod tests {
    use super::{reality_armed, IntelligentStealthInputs};

    #[test]
    fn a_clean_path_stays_disarmed_up_to_every_limit() {
        assert!(!reality_armed(IntelligentStealthInputs {
            ce_ratio_recent: 0.03,
            reorder_ratio: 0.02,
            rtt_spike_weight: 1.0,
            size_div: 0.8,
            iat_div: 0.8,
            ..Default::default()
        }));
    }

    #[test]
    fn each_signal_arms_on_its_own() {
        let clean = IntelligentStealthInputs::default();
        for (name, inputs) in [
            ("congestion marks", IntelligentStealthInputs { ce_ratio_recent: 0.04, ..clean }),
            ("reordering", IntelligentStealthInputs { reorder_ratio: 0.03, ..clean }),
            ("RTT outliers", IntelligentStealthInputs { rtt_spike_weight: 2.0, ..clean }),
            ("divergence", IntelligentStealthInputs { size_div: 1.0, iat_div: 0.7, ..clean }),
            ("reset", IntelligentStealthInputs { signal_rst: 1, ..clean }),
            ("ToS change", IntelligentStealthInputs { signal_tos: 1, ..clean }),
            ("probe", IntelligentStealthInputs { probe_level: 1, ..clean }),
        ] {
            assert!(reality_armed(inputs), "{name}");
        }
    }
}
