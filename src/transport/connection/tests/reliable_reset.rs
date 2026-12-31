//! RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11).

use super::super::streams::Grant;
use super::stream_limits::{deliver, exchange, stream_frame};
use super::*;

fn reset_at(error_code: u64, final_size: u64, reliable_size: u64) -> Frame<'static> {
    Frame::ResetStreamAt { stream_id: 0, error_code, final_size, reliable_size }
}

fn read(server: &mut Connection) -> usize {
    let mut buffer = [0u8; 64];
    server.stream_recv(0, &mut buffer).map_or(0, |(length, fin)| {
        assert!(!fin, "a reset is no regular end");
        length
    })
}

#[test]
fn the_promised_bytes_arrive_before_the_reset_in_any_order() {
    // The reset comes first, in the middle and last.
    for position in 0..=2 {
        let mut pair = bench_paired_1rtt_connections();
        let mut frames = vec![stream_frame(0, 4, 4, false), stream_frame(0, 0, 4, false)];
        frames.insert(position, reset_at(9, 20, 8));
        let mut received = 0;
        for (index, frame) in frames.iter().enumerate() {
            assert_eq!(pair.server.stream_reset_next(), None, "too early at {index}");
            deliver(&mut pair, frame).expect("valid frame");
            received += read(&mut pair.server);
        }
        assert_eq!(received, 8);
        assert_eq!(pair.server.stream_reset_next(), Some((0, 9)), "reset at {position}");
        assert_eq!(pair.server.stream_reset_next(), None);
        assert_eq!(pair.server.conn_bytes_recvd, 20, "the whole stream counts once");
    }
}

#[test]
fn unread_data_holds_the_reset_back() {
    let mut pair = bench_paired_1rtt_connections();
    deliver(&mut pair, &stream_frame(0, 0, 7, false)).expect("data");
    deliver(&mut pair, &reset_at(9, 7, 5)).expect("reset");
    assert_eq!(pair.server.stream_reset_next(), None);
    let mut buffer = [0u8; 4];
    assert_eq!(pair.server.stream_recv(0, &mut buffer), Ok((4, false)));
    assert_eq!(pair.server.stream_reset_next(), None);
    assert_eq!(pair.server.stream_recv(0, &mut buffer), Ok((3, false)));
    assert_eq!(pair.server.stream_reset_next(), Some((0, 9)));
}

#[test]
fn a_later_reset_may_only_promise_less() {
    // Less at once ends the wait, more is ignored.
    for (second, ended) in [(reset_at(9, 20, 4), true), (reset_at(9, 20, 12), false)] {
        let mut pair = bench_paired_1rtt_connections();
        deliver(&mut pair, &stream_frame(0, 0, 4, false)).expect("data");
        assert_eq!(read(&mut pair.server), 4);
        deliver(&mut pair, &reset_at(9, 20, 8)).expect("reset");
        deliver(&mut pair, &second).expect("second reset");
        assert_eq!(pair.server.stream_reset_next().is_some(), ended);
        if !ended {
            deliver(&mut pair, &stream_frame(0, 4, 4, false)).expect("rest");
            assert_eq!(read(&mut pair.server), 4);
            assert_eq!(pair.server.stream_reset_next(), Some((0, 9)));
        }
        assert_eq!(pair.server.conn_bytes_recvd, 20);
    }
    // A plain reset promises nothing any more.
    let mut pair = bench_paired_1rtt_connections();
    deliver(&mut pair, &reset_at(9, 20, 8)).expect("reset");
    let plain = Frame::ResetStream { stream_id: 0, error_code: 9, final_size: 20 };
    deliver(&mut pair, &plain).expect("plain reset");
    assert_eq!(pair.server.stream_reset_next(), Some((0, 9)));
    assert_eq!(pair.server.conn_bytes_recvd, 20);
}

#[test]
fn a_contradiction_closes_the_connection_with_the_right_code() {
    let cases = [
        ("more than the stream", vec![reset_at(9, 8, 9)], 0x07),
        ("beyond the window", vec![reset_at(9, 1 << 40, 1)], 0x03),
        ("below received data", vec![stream_frame(0, 0, 4, false), reset_at(9, 3, 1)], 0x06),
        ("another size", vec![reset_at(9, 8, 4), reset_at(9, 9, 4)], 0x06),
        ("another code", vec![reset_at(9, 8, 4), reset_at(8, 8, 4)], 0x05),
        ("data behind the end", vec![reset_at(9, 8, 4), stream_frame(0, 8, 1, false)], 0x06),
    ];
    for (name, frames, code) in cases {
        let mut pair = bench_paired_1rtt_connections();
        let (violation, valid) = frames.split_last().expect("frames");
        for frame in valid {
            deliver(&mut pair, frame).expect(name);
        }
        assert!(deliver(&mut pair, violation).is_err(), "{name}");
        assert!(
            pair.server.pending_control.iter().any(|frame| matches!(
                frame,
                Frame::ConnectionClose { error_code, .. } if *error_code == code
            )),
            "{name} must close with {code:#x}"
        );
    }
}

/// The gap in front of a received piece counted for the sender but not for the receiver, so
/// both windows drifted apart with every reset.
#[test]
fn a_reset_with_gaps_counts_the_whole_stream() {
    let mut pair = bench_paired_1rtt_connections();
    deliver(&mut pair, &stream_frame(0, 100, 10, false)).expect("data behind a gap");
    let reset = Frame::ResetStream { stream_id: 0, error_code: 1, final_size: 110 };
    deliver(&mut pair, &reset).expect("reset");
    assert_eq!(pair.server.conn_bytes_recvd, 110);
}

#[test]
fn a_sender_repeats_only_what_it_promised() {
    let mut pair = bench_paired_1rtt_connections();
    pair.client.stream_send(0, b"head", false).expect("head");
    assert_eq!(pair.client.reset_stream_at(0, 9, 4), Err(ConnectionError::InvalidState));
    let grant = Grant { reliable_reset: true, ..pair.client.stream_limits_for_test() };
    pair.client.apply_peer_grant(grant);
    assert_eq!(pair.client.reset_stream_at(0, 9, 4), Err(ConnectionError::Done), "not sent yet");

    // Both packets get lost.
    let mut packet = [0u8; 2048];
    pair.client.send(&mut packet).expect("head leaves");
    pair.client.stream_send(0, b"tail", false).expect("tail");
    pair.client.send(&mut packet).expect("tail leaves");
    pair.client.stream_send(0, b"never sent", false).expect("rest");
    assert_eq!(pair.client.reset_stream_at(0, 9, 4), Ok(8), "the final size");
    assert_eq!(pair.client.send_buffered_bytes, 0);
    assert!(pair.client.stream_send(0, b"late", false).is_err());
    assert!(pair.client.reset_stream_at(0, 9, 4).is_err(), "only once");
    pair.client.on_stop_sending(0, 5).expect("a stop changes nothing any more");

    let (mut received, mut resets) = (0, Vec::new());
    for _ in 0..200 {
        exchange(&mut pair);
        received += read(&mut pair.server);
        resets.extend(pair.server.stream_reset_next());
        if pair.client.streams.get(&0).is_some_and(|stream| stream.send_done) {
            break;
        }
        if let Some(deadline) = pair.client.recovery_deadline() {
            std::thread::sleep(deadline.saturating_duration_since(pair.client.clock.now()));
            pair.client.on_recovery_timeout(pair.client.clock.now());
        }
    }
    assert_eq!(received, 4, "the promised bytes and no others");
    assert_eq!(resets, [(0, 9)]);
    assert!(pair.client.streams[&0].send_done, "nothing is repeated for ever");
    assert_eq!(pair.server.conn_bytes_recvd, 8);
}
