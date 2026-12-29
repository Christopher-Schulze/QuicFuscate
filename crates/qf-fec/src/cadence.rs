//! Shape of the sliding window and how often it sends a repair.

/// Sources that one repair covers. Wider windows recover hardly more at any
/// repair rate, but cost more work and a longer wait.
pub const ADAPTIVE_WINDOW: usize = 32;
/// Slowest cadence that follows from loss. Two repairs still cover every source.
pub const MAX_REPAIR_INTERVAL: usize = ADAPTIVE_WINDOW / 2;
/// Different repair equations that one window position can send.
pub(crate) const REPAIR_ORDINALS: usize = 39;
/// Average loss below which a link counts as clean and sends no repairs.
pub(crate) const CLEAN_LOSS: f32 = 0.001;

/// Sources per repair. Repairs get lost as well and losses cluster, so the rate
/// is two and a half times the loss.
pub fn repair_interval(loss: f32) -> usize {
    ((0.4 / loss.max(f32::EPSILON)).round() as usize).clamp(1, MAX_REPAIR_INTERVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cadence_follows_the_loss_between_its_bounds() {
        for (loss, interval) in
            [(0.0, 16), (0.01, 16), (0.025, 16), (0.05, 8), (0.1, 4), (0.2, 2), (0.4, 1), (1.0, 1)]
        {
            assert_eq!(repair_interval(loss), interval, "loss {loss}");
        }
    }
}
