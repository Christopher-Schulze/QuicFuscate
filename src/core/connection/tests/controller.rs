//! The adaptive controller on real connections: one client and its server per pair.

use super::*;
use std::sync::atomic::Ordering;

/// A tunnel in the default mode, set up like the product does.
fn dynamic_tunnel() -> FecPair {
    let mut pair = FecPair::new(StealthConfig::dynamic());
    pair.client.host_header = "proxy.example.com".to_string();
    pair.client.init_http3().expect("client HTTP/3");
    pair.server.init_http3().expect("server HTTP/3");
    pair.client.begin_masque_control_tunnel().expect("CONNECT-IP request");
    pair.settle();
    pair.server.poll_http3().expect("server poll");
    assert!(pair.server.accept_peer_masque_tunnel().expect("accept the flow"));
    pair.settle();
    pair.client.poll_http3().expect("client poll");
    pair
}

/// One second of an upload with 1,000 packets. Both ends poll HTTP/3 `polls` times per packet.
/// Returns how many packets the server sent back.
fn upload(pair: &mut FecPair, packets: usize, polls: usize) -> usize {
    let mut answers = 0;
    for _ in 0..packets {
        let sent = pair.send(&[7; 1_000]);
        pair.deliver(&sent);
        for _ in 0..polls {
            pair.server.poll_http3().expect("server poll");
        }
        while pair.server.conn.dgram_recv_vec().is_ok() {}
        for mut packet in FecPair::drain(&pair.time, &mut pair.server) {
            answers += 1;
            let (from, to) = (pair.server.local_addr, pair.client.local_addr);
            pair.client.recv_on_path_mut(&mut packet, from, to).expect("client receive");
        }
        for _ in 0..polls {
            pair.client.poll_http3().expect("client poll");
        }
        pair.time.advance(Duration::from_micros(900));
    }
    answers
}

/// The client cancels one HTTP/3 request, as any browser does.
fn cancel_one_request(pair: &mut FecPair) {
    let stream = pair.client.open_http3_stream_post("/upload").expect("request");
    let mut packets = FecPair::drain(&pair.time, &mut pair.client);
    pair.client.conn.abort_stream_for_test(stream);
    packets.extend(FecPair::drain(&pair.time, &mut pair.client));
    pair.deliver(&packets);
    pair.server.poll_http3().expect("server poll");
}

fn level(connection: &QuicFuscateConnection) -> u32 {
    connection.stealth_manager.intelligent_runtime_level()
}

/// Before the repair the server answered with 125 packets per 1,000 and, after one cancelled
/// request, with almost 300 for as long as the connection lived.
#[test]
fn one_cancelled_request_costs_no_lasting_acks() {
    for polls in [1, 4] {
        let mut pair = dynamic_tunnel();
        upload(&mut pair, 4_000, polls);
        let quiet = upload(&mut pair, 1_000, polls);
        assert!(quiet <= 135, "one ACK for about eight packets, got {quiet}");
        cancel_one_request(&mut pair);
        for second in 1..=5 {
            let busy = upload(&mut pair, 1_000, polls);
            assert!(busy <= quiet + 10, "{quiet} before, {busy} in second {second} after");
            assert_eq!((level(&pair.client), level(&pair.server)), (0, 0));
        }
    }
}

/// The metrics count for the whole process. No connection may read them back.
#[test]
fn a_connection_ignores_what_others_counted() {
    use crate::optimize::telemetry as metrics;
    let mut pair = dynamic_tunnel();
    upload(&mut pair, 3_000, 1);
    let quiet = upload(&mut pair, 1_000, 1);
    for signal in [
        &metrics::STEALTH_SIGNAL_RTT_SPIKES,
        &metrics::STEALTH_SIGNAL_RST,
        &metrics::STEALTH_SIGNAL_TOS_ANOM,
        &metrics::STEALTH_SIGNAL_OTHER,
    ] {
        let before = signal.fetch_add(1_000, Ordering::Relaxed);
        assert!(upload(&mut pair, 500, 1) <= quiet / 2 + 5);
        assert_eq!((level(&pair.client), level(&pair.server)), (0, 0));
        assert!(signal.load(Ordering::Relaxed) >= before + 1_000, "a metric is never consumed");
    }
}

#[derive(Default)]
struct AckDelays(std::sync::Mutex<Vec<u64>>);

impl crate::transport::TransportObserver for AckDelays {
    fn on_ack(&self, delay_us: u64, _ranges: &[(u64, u64)]) {
        self.0.lock().expect("delays").push(delay_us);
    }
}

/// The frame carries the delay divided by eight. The observer gets the real time.
#[test]
fn an_observer_learns_the_ack_delay_in_microseconds() {
    let mut pair = dynamic_tunnel();
    let delays = Arc::new(AckDelays::default());
    pair.server.conn.set_observer(Some(delays.clone()));
    pair.server.conn.set_ack_eliciting_threshold(8);
    pair.settle();
    delays.0.lock().expect("delays").clear();
    let packets = pair.send(&[7; 1_000]);
    pair.deliver(&packets);
    pair.time.advance(Duration::from_millis(25));
    pair.acknowledge();
    let delays = delays.0.lock().expect("delays");
    assert_eq!(delays.len(), 1);
    assert!((24_990..=25_110).contains(&delays[0]), "{delays:?}");
}
