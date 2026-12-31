//! Root-independent transport control contracts.

use std::sync::atomic::{AtomicU32, Ordering};

/// Per-connection permission flag for the remaining controller actuator.
///
/// TODO-1060 removed every packet-shape actuator from the controller: pacing,
/// timing, padding, mimic bias, granularity and the CC profile are frozen
/// with the wire image (TODO-1059). The only transport knob left is the
/// ACK-eliciting threshold, a congestion feature — it decides *when* ACKs
/// are emitted under CE pressure, never the packet length set or framing.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct ControllerPermissions {
    /// Allow controller to adjust the ACK-eliciting threshold.
    pub ack_threshold: bool,
}

impl Default for ControllerPermissions {
    fn default() -> Self {
        Self { ack_threshold: true }
    }
}

/// Connection-local controller and probe escalation levels shared by policy consumers.
#[derive(Debug)]
#[doc(hidden)]
pub struct IntelligentLevelHints {
    controller_level: AtomicU32,
    probe_level: AtomicU32,
    prefer_masque: AtomicU32,
}

impl IntelligentLevelHints {
    /// Creates an inactive hint state.
    #[doc(hidden)]
    pub fn new() -> Self {
        Self {
            controller_level: AtomicU32::new(0),
            probe_level: AtomicU32::new(0),
            prefer_masque: AtomicU32::new(0),
        }
    }

    /// Sets the controller pressure level, bounded to the supported range.
    #[inline(always)]
    #[doc(hidden)]
    pub fn set_controller_level(&self, level: u8) {
        self.controller_level.store(level.min(2) as u32, Ordering::Relaxed);
    }

    /// Test-only compatibility hook for injecting a controller level.
    #[cfg(any(test, feature = "rust-tests"))]
    #[doc(hidden)]
    pub fn set_controller_level_for_test(&self, level: u8) {
        self.set_controller_level(level);
    }

    /// Records this connection's MASQUE preference (the Reality/MASQUE armed
    /// bit — the only armed actuator the controller may still move, TODO-1060).
    #[inline(always)]
    #[doc(hidden)]
    pub fn set_prefer_masque(&self, prefer: bool) {
        self.prefer_masque.store(u32::from(prefer), Ordering::Relaxed);
    }

    /// Returns whether this connection prefers MASQUE.
    #[inline(always)]
    #[doc(hidden)]
    pub fn prefer_masque(&self) -> bool {
        self.prefer_masque.load(Ordering::Relaxed) == 1
    }

    /// Sets the active-probe escalation level, bounded to the supported range.
    #[inline(always)]
    #[doc(hidden)]
    pub fn set_probe_level(&self, level: u8) {
        self.probe_level.store(level.min(2) as u32, Ordering::Relaxed);
    }

    /// Returns the active-probe escalation level.
    #[inline(always)]
    #[doc(hidden)]
    pub fn probe_level(&self) -> u8 {
        self.probe_level.load(Ordering::Relaxed).min(2) as u8
    }

    /// Returns the strongest controller or active-probe escalation level.
    #[inline(always)]
    #[doc(hidden)]
    pub fn effective_level(&self) -> u32 {
        self.controller_level
            .load(Ordering::Relaxed)
            .max(self.probe_level.load(Ordering::Relaxed))
            .min(2)
    }
}

#[cfg(test)]
mod tests {
    use super::{ControllerPermissions, IntelligentLevelHints};

    #[test]
    fn default_controller_permissions_allow_the_congestion_actuator() {
        // The ACK threshold is a congestion feature: enabled by default and
        // locked only when an operator override claims the knob.
        let permissions = ControllerPermissions::default();
        assert!(permissions.ack_threshold);
    }

    #[test]
    fn intelligent_levels_are_bounded_and_connection_local() {
        let first = IntelligentLevelHints::new();
        first.set_controller_level(7);
        first.set_probe_level(3);
        first.set_prefer_masque(true);
        assert_eq!(first.effective_level(), 2);
        assert_eq!(first.probe_level(), 2);
        assert!(first.prefer_masque());

        let second = IntelligentLevelHints::new();
        assert_eq!(second.effective_level(), 0);
        assert!(!second.prefer_masque());
    }
}
