//! Root-independent transport observation and controller-policy target contracts.

use crate::ControllerPermissions;

/// Round-trip time of one path as RFC 9002 measures it. It exists only after the first sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RttObservation {
    /// Newest sample.
    pub latest: std::time::Duration,
    /// Smoothed value, which already contains the newest sample.
    pub smoothed: std::time::Duration,
    /// Mean deviation.
    pub variance: std::time::Duration,
}

/// Root-independent target that receives controller-controlled transport mutations.
///
/// TODO-1060: the only mutation left is the congestion-driven ACK-eliciting
/// threshold. The Reality/MASQUE armed bit travels through
/// `IntelligentLevelHints`, not through this trait.
#[doc(hidden)]
pub trait TransportPolicyTarget {
    /// Returns the operator/runtime permissions for controller actuators.
    fn controller_permissions(&self) -> ControllerPermissions;

    /// Returns the ACK-eliciting threshold that is in effect.
    fn ack_eliciting_threshold(&self) -> u64;

    /// Sets the ACK-eliciting threshold after permission checks at the caller.
    fn set_ack_eliciting_threshold(&mut self, threshold: u64);

    /// Returns the round-trip time of the path, or `None` before its first sample.
    fn rtt(&self) -> Option<RttObservation>;
}

/// Root-independent observation callbacks consumed by transport connections.
#[doc(hidden)]
pub trait TransportObserver: Send + Sync {
    /// Called when an ACK frame is emitted. `ack_delay_us` is how long this endpoint waited
    /// before it, in microseconds. It says nothing about the path.
    fn on_ack(&self, _ack_delay_us: u64, _ranges: &[(u64, u64)]) {}

    /// Called when the peer resets a stream or asks to stop one.
    fn on_peer_reset(&self) {}

    /// Called when a packet is received after decryption.
    fn on_packet_recv(&self, _packet_number: u64, _payload_len: usize) {}

    /// Called when ECN counters are updated.
    fn on_ecn_update(&self, _ect0: u64, _ect1: u64, _ce: u64) {}

    /// Gives an observer one policy tick against the root-independent target surface.
    fn apply_policy(&self, _target: &mut dyn TransportPolicyTarget) {}
}

#[cfg(test)]
mod tests {
    use super::{TransportObserver, TransportPolicyTarget};
    use crate::ControllerPermissions;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct Target {
        permissions: ControllerPermissions,
        threshold: u64,
    }

    impl TransportPolicyTarget for Target {
        fn controller_permissions(&self) -> ControllerPermissions {
            self.permissions
        }

        fn ack_eliciting_threshold(&self) -> u64 {
            self.threshold
        }

        fn set_ack_eliciting_threshold(&mut self, threshold: u64) {
            self.threshold = threshold;
        }

        fn rtt(&self) -> Option<crate::RttObservation> {
            None
        }
    }

    struct Observer {
        acks: AtomicU64,
        packets: AtomicU64,
        ecn: AtomicU64,
    }

    impl TransportObserver for Observer {
        fn on_ack(&self, _ack_delay: u64, _ranges: &[(u64, u64)]) {
            self.acks.fetch_add(1, Ordering::Relaxed);
        }

        fn on_packet_recv(&self, _packet_number: u64, _payload_len: usize) {
            self.packets.fetch_add(1, Ordering::Relaxed);
        }

        fn on_ecn_update(&self, _ect0: u64, _ect1: u64, _ce: u64) {
            self.ecn.fetch_add(1, Ordering::Relaxed);
        }

        fn apply_policy(&self, target: &mut dyn TransportPolicyTarget) {
            target.set_ack_eliciting_threshold(7);
        }
    }

    #[test]
    fn observer_callbacks_and_policy_target_share_one_contract() {
        let observer = Observer {
            acks: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            ecn: AtomicU64::new(0),
        };
        observer.on_ack(10, &[(1, 2)]);
        observer.on_packet_recv(4, 1200);
        observer.on_ecn_update(1, 0, 2);

        let mut target = Target::default();
        observer.apply_policy(&mut target);

        assert_eq!(observer.acks.load(Ordering::Relaxed), 1);
        assert_eq!(observer.packets.load(Ordering::Relaxed), 1);
        assert_eq!(observer.ecn.load(Ordering::Relaxed), 1);
        assert_eq!(target.threshold, 7);
    }
}
