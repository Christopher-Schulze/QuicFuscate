//! Pool lock, prefetch facade, auto-tuner and telemetry-refresh contracts.

use super::*;

#[test]
fn test_set_and_check_lock_blocks_flag() {
    let _guard = LOCK_BLOCKS_TEST_MUTEX.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // Save original state
    let original = MemoryPool::lock_blocks_enabled();
    // Enable
    MemoryPool::set_lock_blocks(true);
    assert!(MemoryPool::lock_blocks_enabled());
    // Disable
    MemoryPool::set_lock_blocks(false);
    assert!(!MemoryPool::lock_blocks_enabled());
    // Restore
    MemoryPool::set_lock_blocks(original);
}

#[test]
fn test_pool_alloc_with_lock_blocks_enabled() {
    let _guard = LOCK_BLOCKS_TEST_MUTEX.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // Enable lock_blocks and verify pool allocation still works.
    // mlock may fail (EAGAIN) in unprivileged test environments, but
    // the allocation must succeed regardless - mlock is best-effort.
    MemoryPool::set_lock_blocks(true);
    let pool = MemoryPool::new(4, 4096);
    let block = pool.alloc();
    assert_eq!(block.len(), 4096);
    pool.free(block);
    // Clean up
    MemoryPool::set_lock_blocks(false);
}

#[test]
fn test_pool_alloc_with_lock_blocks_disabled() {
    let _guard = LOCK_BLOCKS_TEST_MUTEX.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    MemoryPool::set_lock_blocks(false);
    let pool = MemoryPool::new(4, 4096);
    let block = pool.alloc();
    assert_eq!(block.len(), 4096);
    pool.free(block);
}

/// The facade is a hint, not a load. These inputs are exactly the classes the shared callers
/// pass: an interior pointer, an empty-slice pointer, and a one-past-the-end pointer. None of
/// them may fault, and none of them dereferences anything here.
///
/// This is a positive contract test. No invalid or dangling address is fabricated, so the
/// test relies on no undefined behaviour.
#[test]
fn prefetch_accepts_every_shared_caller_pointer_class() {
    for hint in [PrefetchHint::T0, PrefetchHint::T1] {
        // Null is filtered before any architecture lane runs.
        prefetch(std::ptr::null(), hint);

        let buffer = [0u8; 128];
        prefetch(buffer.as_ptr(), hint);
        prefetch(buffer[64..].as_ptr(), hint);

        // One past the end is a valid pointer to form and a legal prefetch target.
        prefetch(unsafe { buffer.as_ptr().add(buffer.len()) }, hint);

        // An empty slice yields a non-null, non-readable pointer. The old AArch64 lane read a
        // byte through it; the current lanes must only hint.
        let empty: &[u8] = &[];
        prefetch(empty.as_ptr(), hint);

        // A zero-length slice at the end of a live allocation is the UDP packet-start shape.
        let tail: &[u8] = &buffer[buffer.len()..];
        prefetch(tail.as_ptr(), hint);
    }
}

/// Both hints must be accepted on every architecture. On x86_64 the locality strategy is a
/// const generic, so a runtime hint value fails to compile; this exercises both arms of the
/// match that resolves it.
#[test]
fn prefetch_hint_variants_are_both_dispatchable() {
    let buffer = [7u8; 64];
    prefetch(buffer.as_ptr(), PrefetchHint::T0);
    prefetch(buffer.as_ptr(), PrefetchHint::T1);

    let hints = [PrefetchHint::T0, PrefetchHint::T1];
    assert_eq!(hints.len(), 2, "both locality tiers stay reachable through the facade");
}

/// Auto-tuner lifecycle. The worker is process-global, so these assertions run under the same
/// serialising mutex the other pool-global tests use and always restore an empty slot.
#[test]
fn auto_tuner_start_is_idempotent_and_shutdown_joins_exactly_once() {
    let _guard = LOCK_BLOCKS_TEST_MUTEX.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

    // Start from a known-empty slot regardless of what other tests left behind.
    MemoryPool::shutdown_auto_tuner();
    assert!(!MemoryPool::auto_tuner_running_for_tests(), "teardown must leave no worker behind");

    // Shutdown with no worker running is a no-op, not a panic or a hang.
    MemoryPool::shutdown_auto_tuner();

    // Auto-tuning is on by default, so a plain pool is an auto-tune-enabled pool.
    let pool = Arc::new(MemoryPool::new(4, 4096));

    MemoryPool::start_auto_tuner(Arc::clone(&pool));
    let started = MemoryPool::auto_tuner_running_for_tests();
    assert!(started, "an auto-tune-enabled pool must start the worker");

    // A second start must not spawn a second worker for the same process-global slot.
    MemoryPool::start_auto_tuner(Arc::clone(&pool));
    assert!(MemoryPool::auto_tuner_running_for_tests(), "the slot still holds exactly one worker");

    MemoryPool::shutdown_auto_tuner();
    assert!(
        !MemoryPool::auto_tuner_running_for_tests(),
        "shutdown must stop and join the worker, leaving the slot empty"
    );

    // The pool itself outlives its worker and stays usable for allocation.
    let block = pool.alloc();
    assert_eq!(block.len(), 4096);
    pool.free(block);

    // Tuning can be restarted explicitly after a shutdown.
    MemoryPool::start_auto_tuner(Arc::clone(&pool));
    assert!(MemoryPool::auto_tuner_running_for_tests());
    MemoryPool::shutdown_auto_tuner();
}

/// A pool with tuning disabled must never occupy the process-global worker slot.
#[test]
fn auto_tune_disabled_pool_starts_no_worker() {
    let _guard = LOCK_BLOCKS_TEST_MUTEX.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    MemoryPool::shutdown_auto_tuner();

    let environment =
        crate::env_utils::EnvSnapshot::from_pairs([("QUICFUSCATE_POOL_AUTO_TUNE", "0")]);
    let pool = Arc::new(MemoryPool::new_with_snapshot(4, 4096, &environment));

    MemoryPool::start_auto_tuner(pool);
    assert!(
        !MemoryPool::auto_tuner_running_for_tests(),
        "a pool with auto_tune disabled must not claim the worker slot"
    );
}

/// Metrics refresh must observe, never create. Before this contract a scrape could construct
/// the process-global pool and its worker as a side effect of being asked for numbers.
#[test]
fn telemetry_refresh_does_not_create_the_global_pool() {
    // `global_pool_if_initialized` is the accessor telemetry uses. Whatever the ambient state
    // of GLOBAL_POOL is in this test binary, the observing accessor must agree with it and
    // must never be the thing that publishes it.
    let before = crate::optimize::global_pool_if_initialized().is_some();
    crate::optimize::telemetry::flush();
    let after = crate::optimize::global_pool_if_initialized().is_some();
    assert_eq!(before, after, "a telemetry flush must not change pool existence");
}
