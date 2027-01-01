//! When to connect again after a connection was lost.
use std::time::{Duration, Instant};

/// Seconds before each attempt. Together with the attempts themselves they cover a restart of the server, a change of
/// the network and a short outage. After the last one the host gives up and leaves the decision to the user.
const DELAYS: [u64; 10] = [1, 2, 5, 10, 20, 30, 60, 60, 60, 60];

/// The attempts to restore one lost connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recovery {
    failures: usize,
    next: Instant,
}

impl Recovery {
    /// A connection was lost at `now`.
    pub fn new(now: Instant) -> Self {
        Self { failures: 0, next: now + Duration::from_secs(DELAYS[0]) }
    }

    /// Whether the next attempt may start.
    pub fn is_due(&self, now: Instant) -> bool {
        now >= self.next
    }

    /// The attempt failed at `now`. Returns what follows, or nothing after the last one.
    pub fn after_failure(self, now: Instant) -> Option<Self> {
        let failures = self.failures + 1;
        let delay = DELAYS.get(failures)?;
        Some(Self { failures, next: now + Duration::from_secs(*delay) })
    }
}

/// Whether a server ended the session for good. Its credential or its administrator would refuse the next one too.
pub(super) fn is_final(cause: &str) -> bool {
    cause
        .split_once("reason=")
        .is_some_and(|(_, reason)| reason.starts_with("qkey_") || reason.starts_with("admin_kick"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_get_rarer_and_end() {
        let start = Instant::now();
        let (mut now, mut attempts) = (start, 0);
        let mut recovery = Some(Recovery::new(now));
        while let Some(current) = recovery {
            assert!(!current.is_due(now));
            while !current.is_due(now) {
                now += Duration::from_secs(1);
            }
            attempts += 1;
            recovery = current.after_failure(now);
        }
        assert_eq!(attempts, DELAYS.len());
        assert_eq!(now - start, Duration::from_secs(DELAYS.iter().sum()));
        assert!(DELAYS.is_sorted());
    }

    #[test]
    fn a_refused_credential_is_final_and_a_restart_is_not() {
        for reason in ["qkey_expired", "qkey_revoked", "admin_kick"] {
            assert!(
                is_final(&format!("Peer application closed: code=0 reason={reason}")),
                "{reason}"
            );
        }
        for cause in ["Peer application closed: code=0 reason=server_shutdown", "qkey_", ""] {
            assert!(!is_final(cause), "{cause}");
        }
    }
}
