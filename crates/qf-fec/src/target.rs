//! Pure adaptive FEC target selection shared by the product controller and backend dispatch.

use crate::codecs::FecMode;

#[doc(hidden)]
pub const GF4_LIGHT_REDUNDANCY: f32 = 16.0 / 15.0;
#[doc(hidden)]
pub const DEFAULT_FOUNTAIN_WINDOW: usize = 128;
#[doc(hidden)]
pub const MAX_FOUNTAIN_WINDOW: usize = 128;

/// Sources that one adaptive repair covers. Wider windows recover hardly more at
/// any repair rate, but cost more work and a longer wait.
#[doc(hidden)]
pub const ADAPTIVE_WINDOW: usize = 32;
/// Slowest adaptive cadence. Two repairs still cover every source.
#[doc(hidden)]
pub const MAX_REPAIR_INTERVAL: usize = ADAPTIVE_WINDOW / 2;

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecBackendFamily {
    Zero,
    LowCostBlock,
    HeavyBlock,
    Streaming,
    Fountain,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct FecProtectionTarget {
    #[doc(hidden)]
    pub family: FecBackendFamily,
    #[doc(hidden)]
    pub redundancy: f32,
    #[doc(hidden)]
    pub effective_window: usize,
}

impl FecProtectionTarget {
    fn for_clean_link() -> Self {
        Self { family: FecBackendFamily::Zero, redundancy: 1.0, effective_window: 0 }
    }

    #[doc(hidden)]
    pub fn with_window(mut self, effective_window: usize) -> Self {
        self.effective_window = effective_window;
        self
    }
}

#[doc(hidden)]
pub fn fec_backend_family(mode: FecMode) -> FecBackendFamily {
    match mode {
        FecMode::Zero => FecBackendFamily::Zero,
        FecMode::Light | FecMode::Normal => FecBackendFamily::LowCostBlock,
        FecMode::Medium | FecMode::Strong | FecMode::Extreme | FecMode::Ultra => {
            FecBackendFamily::HeavyBlock
        }
        FecMode::Streaming => FecBackendFamily::Streaming,
        FecMode::Fountain => FecBackendFamily::Fountain,
    }
}

#[doc(hidden)]
pub fn mode_for_target(target: FecProtectionTarget, auto_gf4: bool) -> FecMode {
    match target.family {
        FecBackendFamily::Zero => FecMode::Zero,
        FecBackendFamily::LowCostBlock => {
            if auto_gf4 && target.effective_window <= 15 && target.redundancy <= 1.10 {
                FecMode::Light
            } else {
                FecMode::Normal
            }
        }
        FecBackendFamily::HeavyBlock => {
            if target.redundancy >= 3.0 {
                FecMode::Ultra
            } else if target.effective_window >= 512 {
                FecMode::Extreme
            } else if target.redundancy >= 1.5 || target.effective_window > 64 {
                FecMode::Strong
            } else {
                FecMode::Medium
            }
        }
        FecBackendFamily::Streaming => FecMode::Streaming,
        FecBackendFamily::Fountain => FecMode::Fountain,
    }
}

#[doc(hidden)]
pub fn target_from_mode(mode: FecMode, default_window: usize) -> FecProtectionTarget {
    let effective_window = if default_window > 0 {
        default_window
    } else {
        match mode {
            FecMode::Zero => 0,
            FecMode::Light => 15,
            FecMode::Normal | FecMode::Streaming => 64,
            FecMode::Medium | FecMode::Strong => 128,
            FecMode::Extreme => 512,
            FecMode::Ultra => 1024,
            FecMode::Fountain => DEFAULT_FOUNTAIN_WINDOW,
        }
    };
    FecProtectionTarget {
        family: fec_backend_family(mode),
        redundancy: match mode {
            FecMode::Zero => 1.0,
            FecMode::Light => GF4_LIGHT_REDUNDANCY,
            FecMode::Normal => 1.25,
            FecMode::Medium => 1.5,
            FecMode::Strong => 2.0,
            FecMode::Extreme => 2.0,
            FecMode::Streaming => 1.2,
            FecMode::Ultra => 3.0,
            FecMode::Fountain => 5.0,
        },
        effective_window,
    }
}

#[doc(hidden)]
pub fn low_cost_block_uses_gf4(target: FecProtectionTarget) -> bool {
    target.family == FecBackendFamily::LowCostBlock
        && target.redundancy <= 1.10
        && target.effective_window <= 15
}

#[doc(hidden)]
pub fn target_rank(target: FecProtectionTarget) -> u8 {
    match target.family {
        FecBackendFamily::Zero => 0,
        FecBackendFamily::LowCostBlock => {
            if low_cost_block_uses_gf4(target) {
                1
            } else {
                2
            }
        }
        FecBackendFamily::HeavyBlock => {
            if target.redundancy >= 3.0 {
                6
            } else if target.redundancy >= 2.0 {
                5
            } else {
                4
            }
        }
        FecBackendFamily::Streaming => 3,
        FecBackendFamily::Fountain => 7,
    }
}

/// Shape for a measured loss: nothing on a clean link, otherwise one sliding
/// window. It never waits for a block to fill, never sends a burst of repairs and
/// keeps its shape while the loss changes; only [`repair_interval`] follows.
#[doc(hidden)]
pub fn continuous_fec_target(average_loss: f32) -> FecProtectionTarget {
    if average_loss < 0.001 {
        FecProtectionTarget::for_clean_link()
    } else {
        target_from_mode(FecMode::Streaming, ADAPTIVE_WINDOW)
    }
}

/// Sources per repair. Repairs get lost as well and losses cluster, so the rate
/// is two and a half times the loss.
#[doc(hidden)]
pub fn repair_interval(loss: f32) -> usize {
    ((0.4 / loss.max(f32::EPSILON)).round() as usize).clamp(1, MAX_REPAIR_INTERVAL)
}
