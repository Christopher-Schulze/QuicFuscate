#![cfg(feature = "rust-tests")]

use quicfuscate::stealth::StealthRuntimeOwner;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_restart_uses_a_new_generation_without_old_workers() {
    let first = Arc::new(StealthRuntimeOwner::new());
    first.start(None, Vec::new(), 0).expect("start first generation");
    assert!(first.start(None, Vec::new(), 0).is_err(), "a generation cannot start twice");
    let first_generation = first.generation();
    first.shutdown(Duration::from_secs(1)).await.expect("stop first generation");
    assert_eq!(first.worker_count(), 0);

    let second = Arc::new(StealthRuntimeOwner::new());
    assert!(second.generation() > first_generation);
    second.start(None, Vec::new(), 0).expect("start second generation");
    assert_eq!(second.worker_count(), 0);
    second.shutdown(Duration::from_secs(1)).await.expect("stop second generation");
    assert_eq!(second.worker_count(), 0);
}
