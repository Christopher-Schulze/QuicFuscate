//! Decides when a server event loop has to look after its clients again.

use super::live_state::{has_queued_egress, LiveServerState};
use std::time::Duration;
use tokio::time::{Instant, Interval, MissedTickBehavior};

const ACTIVE: Duration = Duration::from_millis(5);
const IDLE: Duration = Duration::from_millis(250);

/// Time until `state` needs its next housekeeping run. A shard coordinator owns
/// no clients itself, so it stays at the idle rate.
fn delay(state: &LiveServerState) -> Duration {
    let fanout_pending = state.fanout_queue.lock().map_or(true, |queue| !queue.is_empty());
    if fanout_pending || state.pending_tun_downlinks.len() > 0 {
        return ACTIVE;
    }
    let now = state.clock.now();
    let mut delay = IDLE;
    for connection in state.clients.values() {
        // New answers wake the loop by themselves. A packet that is still queued
        // met a full DATAGRAM queue and has to be retried soon.
        if !connection.conn.is_established()
            || connection.conn.has_pending_application_ack()
            || connection.conn.dgram_send_queue_len() > 0
            || has_queued_egress(connection)
        {
            return ACTIVE;
        }
        if let Some(deadline) = connection.next_send_deadline() {
            delay = delay.min(deadline.saturating_duration_since(now));
        }
    }
    delay.max(ACTIVE)
}

/// Housekeeping timer of one event loop. The first tick is due at once.
pub(super) struct HousekeepingTimer {
    interval: Interval,
    due: Instant,
}

impl HousekeepingTimer {
    pub(super) fn new() -> Self {
        let mut interval = tokio::time::interval(ACTIVE);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self { interval, due: Instant::now() }
    }

    pub(super) async fn tick(&mut self) {
        self.interval.tick().await;
    }

    /// Arm the timer after a housekeeping run.
    pub(super) fn rearm(&mut self, state: &LiveServerState) {
        self.arm(Instant::now() + delay(state));
    }

    /// Any other event can leave timed work behind while the timer still sleeps
    /// for a full idle interval. Bring it forward then, but never push it back.
    pub(super) fn bring_forward(&mut self, state: &LiveServerState) {
        let now = Instant::now();
        if self.due > now + ACTIVE {
            let due = now + delay(state);
            if due < self.due {
                self.arm(due);
            }
        }
    }

    fn arm(&mut self, due: Instant) {
        self.interval.reset_at(due);
        self.due = due;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::implementations::server::ServerConfig;

    #[tokio::test]
    async fn a_loop_without_work_wakes_rarely_and_new_work_brings_the_timer_forward() {
        let state = LiveServerState::try_new(ServerConfig::default()).expect("server state");
        let mut timer = HousekeepingTimer::new();
        timer.tick().await;
        timer.rearm(&state);
        let idle_due = timer.due;
        assert!(idle_due > Instant::now() + ACTIVE);

        timer.bring_forward(&state);
        assert_eq!(timer.due, idle_due, "nothing changed, so nothing moves");

        let source = "127.0.0.1:4433".parse().expect("address");
        let destination = std::net::Ipv4Addr::new(10, 0, 1, 255).into();
        state
            .fanout_queue
            .lock()
            .expect("fan-out queue")
            .enqueue(source, destination, &[0x45, 0, 0, 20])
            .expect("fan-out packet");
        timer.bring_forward(&state);
        assert!(timer.due <= Instant::now() + ACTIVE);
        let started = Instant::now();
        timer.tick().await;
        assert!(started.elapsed() < IDLE / 2);
    }
}
