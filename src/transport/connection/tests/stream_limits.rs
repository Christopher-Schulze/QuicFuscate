use super::super::streams::Grant;
use super::*;

/// Let both sides send everything they have.
fn exchange(pair: &mut BenchConnectionPair) {
    let to_client = RecvInfo { from: pair.recv_info.to, to: pair.recv_info.from, ecn: None };
    let mut packet = [0u8; 2048];
    for _ in 0..8 {
        let mut progress = false;
        while let Ok((length, _)) = pair.client.send(&mut packet) {
            pair.server.recv(&mut packet[..length], &pair.recv_info).expect("server receive");
            progress = true;
        }
        while let Ok((length, _)) = pair.server.send(&mut packet) {
            pair.client.recv(&mut packet[..length], &to_client).expect("client receive");
            progress = true;
        }
        if !progress {
            return;
        }
    }
}

/// Deliver one frame of the client to the server.
fn deliver(pair: &mut BenchConnectionPair, frame: &Frame<'static>) -> Result<(), ConnectionError> {
    let mut packet = [0u8; 2048];
    let length = pair.client.send_test_short_frame(&mut packet, frame).expect("frame");
    pair.server.recv(&mut packet[..length], &pair.recv_info).map(drop)
}

fn stream_frame(stream_id: u64, offset: u64, length: usize, fin: bool) -> Frame<'static> {
    Frame::Stream { stream_id, offset, data: vec![7u8; length].into(), fin }
}

#[test]
fn finished_streams_are_freed_and_give_their_credit_back() {
    let mut pair = bench_paired_1rtt_connections();
    let mut buffer = [0u8; 64];
    let mut most_stored = 0;
    for index in 0..3_000u64 {
        // One request with a response and one unidirectional stream.
        let (request, notice) = (index << 2, index << 2 | 2);
        pair.client.stream_send(request, b"request", true).expect("request");
        pair.client.stream_send(notice, b"notice", true).expect("notice");
        exchange(&mut pair);
        assert_eq!(pair.server.stream_recv(request, &mut buffer), Ok((7, true)));
        assert_eq!(pair.server.stream_recv(notice, &mut buffer), Ok((6, true)));
        pair.server.stream_send(request, b"response", true).expect("response");
        exchange(&mut pair);
        assert_eq!(pair.client.stream_recv(request, &mut buffer), Ok((8, true)));
        most_stored = most_stored.max(pair.client.streams.len()).max(pair.server.streams.len());
    }
    exchange(&mut pair);
    assert!(most_stored <= 64, "{most_stored} finished streams were kept");
    assert!(pair.client.stream_transmissions.is_empty());
    assert_eq!(
        pair.client.stream_send(0, b"again", false),
        Err(ConnectionError::InvalidStreamState(0))
    );

    // The last stream may still wait for its acknowledgement and be announced.
    while pair.server.stream_readable_next().is_some() {}

    // A late copy of a finished stream changes nothing.
    let stored = pair.server.streams.len();
    assert_eq!(deliver(&mut pair, &stream_frame(0, 0, 7, true)), Ok(()));
    assert_eq!(pair.server.streams.len(), stored);
    assert_eq!(pair.server.stream_readable_next(), None);
}

#[test]
fn a_peer_that_breaks_a_stream_rule_is_closed_with_the_right_code() {
    let limit =
        Config::new_with_version(PROTOCOL_VERSION).expect("config").initial_max_streams_bidi;
    let reset = |stream_id, final_size| Frame::ResetStream { stream_id, error_code: 1, final_size };
    let cases: [(&str, Vec<Frame<'static>>, u64); 11] = [
        ("stream count", vec![stream_frame(limit << 2, 0, 1, false)], 0x04),
        (
            "stream count by update",
            vec![Frame::MaxStreamData { stream_id: limit << 2, max: 1 }],
            0x04,
        ),
        ("stream window", vec![stream_frame(0, 1 << 40, 1, false)], 0x03),
        ("window by reset", vec![reset(0, 1 << 40)], 0x03),
        ("unopened server stream", vec![stream_frame(1, 0, 1, false)], 0x05),
        ("data on our one-way stream", vec![stream_frame(3, 0, 1, false)], 0x05),
        (
            "stop on their one-way stream",
            vec![Frame::StopSending { stream_id: 2, error_code: 1 }],
            0x05,
        ),
        (
            "data after the end",
            vec![stream_frame(0, 0, 4, true), stream_frame(0, 4, 1, false)],
            0x06,
        ),
        ("second end", vec![stream_frame(0, 0, 4, true), stream_frame(0, 0, 3, true)], 0x06),
        ("reset below received data", vec![stream_frame(0, 0, 4, false), reset(0, 3)], 0x06),
        ("impossible stream count", vec![Frame::MaxStreamsBidi { max: (1 << 60) + 1 }], 0x07),
    ];
    for (name, frames, code) in cases {
        let mut pair = bench_paired_1rtt_connections();
        let (violation, valid) = frames.split_last().expect("frames");
        for frame in valid {
            assert_eq!(deliver(&mut pair, frame), Ok(()), "{name}");
        }
        assert!(deliver(&mut pair, violation).is_err(), "{name}");
        assert!(pair.server.is_closed(), "{name}");
        assert!(
            pair.server.pending_control.iter().any(|frame| matches!(
                frame,
                Frame::ConnectionClose { error_code, .. } if *error_code == code
            )),
            "{name} must close with {code:#x}"
        );
    }
}

#[test]
fn sending_respects_what_the_peer_allows_until_it_allows_more() {
    let mut pair = bench_paired_1rtt_connections();
    let grant = Grant { data: 12, own_bidi: 1, foreign_bidi: 8, uni: 0, streams: [2, 1] };
    pair.client.apply_peer_grant(grant);
    let blocked = |client: &Connection, wanted: &Frame<'static>| {
        client.pending_control.iter().any(|frame| frame == wanted)
    };

    let client = &mut pair.client;
    assert_eq!(client.stream_send(0, &[1; 9], false), Err(ConnectionError::FlowControl));
    assert!(blocked(client, &Frame::StreamDataBlocked { stream_id: 0, limit: 8 }));
    assert_eq!(client.stream_send(0, &[1; 8], false), Ok(8));
    assert_eq!(client.stream_send(4, &[1; 5], false), Err(ConnectionError::FlowControl));
    assert!(blocked(client, &Frame::DataBlocked { limit: 12 }));
    assert_eq!(client.stream_send(4, &[1; 4], false), Ok(4));
    assert_eq!(client.stream_send(2, &[1; 1], false), Err(ConnectionError::FlowControl));
    assert_eq!(client.stream_send(8, b"", true), Err(ConnectionError::StreamLimit));
    assert!(blocked(client, &Frame::StreamsBlockedBidi { limit: 2 }));

    client.on_max_streams(false, 3).expect("more streams");
    client.on_max_streams(false, 1).expect("a lower limit is ignored");
    client.on_max_stream_data(0, 9).expect("more stream data");
    client.on_max_stream_data(0, 2).expect("a lower limit is ignored");
    client.peer_max_data = 13;
    assert_eq!(client.stream_send(8, b"", true), Ok(0));
    assert_eq!(client.stream_send(0, &[1; 1], false), Ok(1));
}

#[test]
fn stop_sending_and_reset_end_a_stream_once() {
    let mut pair = bench_paired_1rtt_connections();
    let mut buffer = [0u8; 64];
    pair.client.stream_send(0, b"wanted", false).expect("request");
    exchange(&mut pair);
    assert_eq!(pair.server.stream_recv(0, &mut buffer), Ok((6, false)));

    // The server stops the client in the middle of its data.
    pair.client.stream_send(0, b"unwanted", false).expect("more data");
    pair.client.on_stop_sending(0, 42).expect("stop");
    let reset = Frame::ResetStream { stream_id: 0, error_code: 42, final_size: 6 };
    assert_eq!(pair.client.pending_control, [reset]);
    pair.client.on_stop_sending(0, 43).expect("a repeated stop is ignored");
    assert_eq!(pair.client.pending_control.len(), 1);
    assert!(pair.client.stream_send(0, b"late", false).is_err());
    assert_eq!(pair.client.send_buffered_bytes, 0);

    exchange(&mut pair);
    assert_eq!(pair.server.stream_reset_next(), Some((0, 42)));
    assert_eq!(pair.server.stream_reset_next(), None);
    // The other half still works and frees the stream when it ends.
    pair.server.stream_send(0, b"bye", true).expect("response");
    exchange(&mut pair);
    assert_eq!(pair.client.stream_recv(0, &mut buffer), Ok((3, true)));
    exchange(&mut pair);
    assert!(pair.client.streams.is_empty());
    assert!(pair.server.streams.is_empty());
}
