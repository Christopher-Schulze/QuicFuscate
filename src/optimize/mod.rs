//! # Optimization Module
//!
//! This module provides a framework for runtime CPU feature detection and
//! function dispatching to select the best hardware-accelerated implementation.
//! It also includes foundational structures for zero-copy operations and memory pooling.

/// Histogram decay and divergence for the adaptive controller.
pub mod histogram;
/// Former name of [`histogram`].
#[deprecated(note = "use quicfuscate::optimize::histogram")]
pub mod brain {
    pub use super::histogram::{decay_histogram, jensen_shannon_divergence};
}
/// Runtime telemetry counters for optimization subsystems.
pub mod telemetry;
/// Transport-layer optimization helpers.
pub mod transport;
/// UDP fast-path and batched I/O helpers.
pub mod udp;
#[cfg(all(target_os = "linux", feature = "io_uring"))]
pub mod uring_batch;

use crate::env_utils::EnvSnapshot;
pub use aligned_box::AlignedBox;
use std::sync::{Arc, OnceLock};

#[cfg(any(test, feature = "rust-tests"))]
pub use qf_cpu::{clear_profile_override_for_tests, set_profile_override_for_tests};
pub use qf_cpu::{CpuFeature, CpuFeatures, CpuProfile, FeatureDetector, OptimizeConfig};

// ============================================================================
// MEMORY POOL
// ============================================================================

#[cfg(any(test, feature = "rust-tests"))]
#[doc(hidden)]
pub use qf_memory_pool::LOCK_BLOCKS_TEST_MUTEX;
pub use qf_memory_pool::{MemoryPool, MemoryPoolError, PooledBlock};
#[cfg(any(unix, windows))]
pub use qf_memory_pool::{ZeroCopyBuffer, ZeroCopyRecvBuffer};

/// Linux-only batched UDP sends via the transport-owned sendmmsg helper.
#[cfg(target_os = "linux")]
pub mod zc_batch {
    use std::io;
    use std::os::fd::RawFd;

    /// Sends multiple UDP packets in a single syscall via sendmmsg.
    pub fn sendmmsg(fd: RawFd, packets: &[&[u8]]) -> io::Result<usize> {
        super::udp::send_batch_connected(fd, packets)
    }
}

// Global Memory Pool (lazy, shared)
// ----------------------------------------------------------------------------
static GLOBAL_POOL: OnceLock<Arc<MemoryPool>> = OnceLock::new();

/// Returns a process-wide shared adaptive packet MemoryPool instance.
///
/// The configured block size is the adaptive request when MTU-based sizing is
/// enabled. `MemoryPool::block_size()` and the exported block-size gauge report
/// the effective size returned by allocations.
#[inline]
/// Return the process-global pool, creating it and starting the auto-tuner on first use.
///
/// # Lifecycle contract
///
/// This is the authoritative initialization path. The first call captures one [`EnvSnapshot`],
/// builds the adaptive pool from it, and starts the process-global auto-tuner if the resolved
/// runtime enables it. The pool stays published for the life of the process.
///
/// Callers that must not create the pool as a side effect use [`global_pool_if_initialized`].
pub fn global_pool() -> Arc<MemoryPool> {
    telemetry::install_resource_metrics_refresh_hook();
    GLOBAL_POOL
        .get_or_init(|| {
            let environment = EnvSnapshot::capture();
            // Use larger pool for better performance. Both values belong to the
            // same construction snapshot as the adaptive pool policy.
            let capacity =
                environment.parse_positive_usize("QUICFUSCATE_POOL_CAPACITY").unwrap_or(512);
            let block_size =
                environment.parse_positive_usize("QUICFUSCATE_POOL_BLOCK_SIZE").unwrap_or(65536);
            let pool = Arc::new(MemoryPool::new_adaptive_with_snapshot(
                capacity,
                block_size,
                &environment,
            ));
            // Start auto-tuner thread if enabled
            MemoryPool::start_auto_tuner(Arc::clone(&pool));
            pool
        })
        .clone()
}

/// Return the process-global pool only if it already exists.
///
/// Use this from observers such as metrics export, which must report on the pool without bringing
/// it, and the auto-tuner thread, into existence as a side effect of being asked for numbers.
pub fn global_pool_if_initialized() -> Option<Arc<MemoryPool>> {
    GLOBAL_POOL.get().cloned()
}

#[path = "parts/manager.rs"]
mod manager;

pub use manager::OptimizationManager;

#[cfg(test)]
mod tests;
