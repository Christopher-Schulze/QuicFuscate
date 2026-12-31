//! Tells the admin, metrics and web listeners of a server to stop.

use std::sync::atomic::{AtomicBool, Ordering};

/// A shutdown flag that also wakes the task that waits for it, so no listener has to poll.
#[derive(Default)]
pub struct ServiceShutdown {
    requested: AtomicBool,
    wake: tokio::sync::Notify,
}

impl ServiceShutdown {
    pub fn request(&self) {
        self.requested.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::SeqCst)
    }

    /// Returns once a shutdown was requested, also if that happened before.
    pub async fn requested(&self) {
        let wake = self.wake.notified();
        tokio::pin!(wake);
        // Listen first, so a request between the check and the wait is not missed.
        wake.as_mut().enable();
        if !self.is_requested() {
            wake.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn a_request_ends_every_wait_whenever_it_comes() {
        let shutdown = Arc::new(ServiceShutdown::default());
        let waiting: Vec<_> = (0..3)
            .map(|_| {
                let shutdown = Arc::clone(&shutdown);
                tokio::spawn(async move { shutdown.requested().await })
            })
            .collect();
        tokio::task::yield_now().await;
        assert!(!shutdown.is_requested() && waiting.iter().all(|task| !task.is_finished()));
        shutdown.request();
        for task in waiting {
            tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), shutdown.requested()).await.unwrap();
    }
}
