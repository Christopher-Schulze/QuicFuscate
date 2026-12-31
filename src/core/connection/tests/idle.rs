//! What an established connection sends while nobody uses it.

use super::*;

/// No mode has a timer that sends something on its own. The time stays below half of the shortest
/// idle timeout, where one keepalive is allowed.
#[test]
fn an_idle_connection_sends_nothing_in_any_mode() {
    for config in [
        StealthConfig::off(),
        StealthConfig::performance(),
        StealthConfig::dynamic(),
        StealthConfig::stealth(),
        StealthConfig::stealth_max(),
    ] {
        let mode = config.mode;
        let mut pair = FecPair::new(config);
        for endpoint in [&mut pair.client, &mut pair.server] {
            endpoint.init_http3().expect("HTTP/3");
        }
        // Acknowledgements of the setup may wait for their delay.
        for _ in 0..4 {
            pair.settle();
            pair.time.advance(Duration::from_millis(100));
        }

        for second in 1..=12 {
            pair.time.advance(Duration::from_secs(1));
            for endpoint in [&mut pair.client, &mut pair.server] {
                endpoint.poll_http3().expect("HTTP/3 poll");
                endpoint.update_state();
                let packets = FecPair::drain(&pair.time, endpoint);
                assert_eq!(packets.len(), 0, "{mode:?} after {second} s");
            }
        }

        // The silence was no broken connection.
        let payload = vec![7; 300];
        let packets = pair.send(&payload);
        pair.deliver(&packets);
        assert_eq!(pair.received(), [payload], "{mode:?}");
    }
}
