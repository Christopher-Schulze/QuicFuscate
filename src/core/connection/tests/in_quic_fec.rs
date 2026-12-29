//! Loss recovery across two real endpoints with in-QUIC and wrapper FEC.

use super::*;
use crate::fec::{FecBackendFamily, FecControlPolicy};

/// A stealth pair whose endpoints already negotiated FEC frames.
fn stealth_pair() -> FecPair {
    let mut pair = FecPair::new(StealthConfig::stealth());
    assert_eq!(pair.client.fec_framing(), crate::engine::FecFraming::QuicFrame);
    pair.client.fec_peer = FecPeerSupport::Ready;
    pair.server.fec_peer = FecPeerSupport::Ready;
    pair
}

/// Lose `lost` in one window of `payloads` and require every payload anyway.
fn recovers(family: FecBackendFamily, redundancy: f32, window: usize, lost: &[usize]) {
    let mut pair = stealth_pair();
    pair.protect(family, window, redundancy);
    let payloads = fec_payloads(window, 700);
    pair.send_window(&payloads, lost);
    assert_same_payloads(pair.received(), &payloads);
    assert_eq!(pair.server.fec_epoch_rejects(), 0);
}

#[test]
fn single_loss_in_a_block_is_recovered_without_retransmission() {
    // Every position, including both ends of the window.
    for lost in 0..8 {
        recovers(FecBackendFamily::HeavyBlock, 1.25, 8, &[lost]);
    }
}

#[test]
fn single_loss_is_recovered_by_the_light_gf4_code() {
    recovers(FecBackendFamily::LowCostBlock, 16.0 / 15.0, 15, &[7]);
}

#[test]
fn burst_within_capability_is_recovered_by_block_and_fountain() {
    recovers(FecBackendFamily::HeavyBlock, 1.5, 8, &[2, 3, 4, 5]);
    recovers(FecBackendFamily::Fountain, 5.0, 8, &[2, 3, 4]);
}

#[test]
fn streaming_code_recovers_across_window_borders() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::Streaming, 8, 1.2);
    pair.client.fec.set_stream_every(2);
    let payloads = fec_payloads(24, 700);
    // The burst covers the end of one aligned window and the start of the next.
    pair.send_window(&payloads, &[7, 8, 17]);
    assert_same_payloads(pair.received(), &payloads);
}

#[test]
fn sealed_batches_keep_sequence_and_window_aligned() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    let payloads = fec_payloads(12, 300);
    let mut dropped = 0;
    for batch in payloads.chunks(6) {
        for payload in batch {
            pair.client.conn.dgram_send(payload).expect("queue payload");
        }
        let packets = FecPair::drain(&pair.time, &mut pair.client);
        assert!(pair.client.conn.admitted_seal_batch_packets > 0, "sources must leave in a batch");
        // The first packet of the batch carries its first payload.
        pair.deliver(&packets[1..]);
        dropped += 1;
        pair.settle();
    }
    assert_eq!(dropped, 2);
    assert_same_payloads(pair.received(), &payloads);
}

#[test]
fn loss_beyond_capability_stays_bounded_and_quic_retransmits() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.25);
    let chunks = fec_payloads(4, 600);
    for (index, chunk) in chunks.iter().enumerate() {
        pair.client.conn.stream_send(0, chunk, false).expect("stream data");
        let packets = FecPair::drain(&pair.time, &mut pair.client);
        // One repair cannot replace three sources.
        pair.deliver(&packets[usize::from(index > 0)..]);
    }
    let mut received = vec![0u8; 4096];
    let (first, _) = pair.server.conn.stream_recv(0, &mut received).expect("first chunk");
    assert_eq!(&received[..first], &chunks[0][..], "nothing else may be reconstructed");
    let snapshot = pair.server.fec_wire_receiver.has_pending_recovered();
    assert!(!snapshot, "an unsolvable window reports no recovery");

    let mut length = first;
    for _ in 0..200 {
        if let Some(deadline) = pair.client.conn.recovery_deadline() {
            let wait = deadline.saturating_duration_since(pair.client.clock.now());
            std::thread::sleep(wait.min(Duration::from_millis(50)));
        }
        pair.settle();
        while let Ok((read, _)) = pair.server.conn.stream_recv(0, &mut received[length..]) {
            if read == 0 {
                break;
            }
            length += read;
        }
        if length == chunks.concat().len() {
            break;
        }
    }
    assert_eq!(&received[..length], &chunks.concat()[..]);
}

#[test]
fn reordered_and_duplicated_packets_deliver_every_payload_once() {
    let payloads = fec_payloads(8, 700);
    for lost in [None, Some(5)] {
        let mut pair = stealth_pair();
        pair.protect(FecBackendFamily::HeavyBlock, 8, 1.25);
        let mut in_flight = Vec::new();
        for (index, payload) in payloads.iter().enumerate() {
            let packets = pair.send(payload);
            in_flight.extend_from_slice(&packets[usize::from(lost == Some(index))..]);
        }
        // Repairs first, sources backwards, everything twice.
        in_flight.reverse();
        let twice: Vec<_> = in_flight.iter().flat_map(|p| [p.clone(), p.clone()]).collect();
        pair.deliver(&twice);
        assert_same_payloads(pair.received(), &payloads);
    }
}

#[test]
fn a_second_repair_replaces_a_lost_one() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::HeavyBlock, 8, 1.25);
    let payloads = fec_payloads(8, 700);
    for (index, payload) in payloads.iter().enumerate() {
        let packets = pair.send(payload);
        match index {
            3 => assert_eq!(packets.len(), 1),
            7 => {
                assert_eq!(packets.len(), 3, "one source and two repairs");
                pair.deliver(&[packets[0].clone(), packets[2].clone()]);
            }
            _ => pair.deliver(&packets),
        }
        pair.acknowledge();
    }
    assert_same_payloads(pair.received(), &payloads);
}

#[test]
fn a_new_epoch_recovers_with_reused_sequence_numbers() {
    let mut pair = stealth_pair();
    let payloads = fec_payloads(8, 700);
    let mut epochs = Vec::new();
    for _ in 0..3 {
        pair.protect(FecBackendFamily::HeavyBlock, 8, 1.25);
        pair.send_window(&payloads, &[3]);
        assert_same_payloads(pair.received(), &payloads);
        epochs.push(pair.server.fec_wire_receiver.last_rx_epoch());
        pair.protect(FecBackendFamily::Zero, 0, 1.0);
    }
    assert_eq!(epochs, [Some(1), Some(2), Some(3)]);
}

#[test]
fn invalid_and_finished_epochs_do_not_disturb_the_current_one() {
    let mut pair = stealth_pair();
    pair.client.fec_tx_epoch = 7;
    pair.protect(FecBackendFamily::HeavyBlock, 8, 1.25);
    let payloads = fec_payloads(8, 700);
    for payload in &payloads[..3] {
        let packets = pair.send(payload);
        pair.deliver(&packets);
    }
    assert_eq!(pair.server.fec_wire_receiver.last_rx_epoch(), Some(8));

    let header = |epoch| {
        wire::encode_repair_header(WirePacketMeta {
            profile: WireProfile {
                epoch,
                codec: wire::WireCodec::Gf8,
                source_count: 4,
                total_count: 6,
                interleave_depth: 1,
            },
            window: 0,
            sequence: 3,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        })
        .expect("repair header")
    };
    // A future epoch with an impossible ordinal is malformed, not newer.
    let mut malformed = header(900);
    malformed[wire::SOURCE_TAG_LEN..].fill(0xFF);
    let finished = header(4);
    for frame in [malformed, finished, finished] {
        assert!(pair.client.conn.queue_fec_frame(&frame, &[1; 64]));
        let packets = FecPair::drain(&pair.time, &mut pair.client);
        pair.deliver(&packets);
    }
    assert_eq!(pair.server.fec_epoch_rejects(), 2);
    assert_eq!(pair.server.fec_wire_receiver.last_rx_epoch(), Some(8));

    pair.send_window(&payloads[3..], &[1]);
    assert_same_payloads(pair.received(), &payloads);
}

#[test]
fn full_size_sources_leave_room_for_their_repairs() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    let path_mtu = pair.client.conn.effective_path_mtu();
    let payload_len = pair.client.effective_masque_mtu();
    // The largest datagram the tunnel admits, once with its longest prefix.
    let payloads: Vec<Vec<u8>> = (0..4).map(|byte| vec![byte + 1; payload_len + 8]).collect();
    let mut sources = Vec::new();
    let mut repairs = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let packets = pair.send(payload);
        sources.push(packets[0].len());
        repairs.extend(packets[1..].iter().map(Vec::len));
        pair.deliver(&packets[usize::from(index == 1)..]);
        pair.acknowledge();
    }
    assert_eq!(repairs.len(), 2);
    let longest_source = *sources.iter().max().expect("sources");
    assert!(longest_source <= path_mtu - wire::REPAIR_PACKET_GROWTH);
    for repair in repairs {
        assert!(repair <= path_mtu, "repair {repair} exceeds the path MTU {path_mtu}");
        assert!(repair <= longest_source + wire::REPAIR_PACKET_GROWTH);
    }
    assert_eq!(pair.client.conn.dgram_send_queue_len(), 0, "no repair may block the queue");
    assert_same_payloads(pair.received(), &payloads);
}

#[test]
fn oversized_entries_never_block_the_queue() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    let path_mtu = pair.client.conn.effective_path_mtu();
    // A repair coded for a larger path, then a datagram that fits the path but
    // not the limit of protected packets.
    assert!(pair.client.conn.queue_fec_frame(&[], &vec![1; path_mtu]));
    let unprotected = vec![9; path_mtu - wire::SOURCE_PACKET_OVERHEAD];
    let packets = pair.send(&unprotected);
    assert_eq!(packets.len(), 1);
    assert_eq!(pair.client.fec_tx_sequence, 0, "the packet is not a source");
    pair.deliver(&packets);
    assert_eq!(pair.received(), vec![unprotected]);
}

#[test]
fn application_datagram_with_the_old_fec_prefix_is_delivered() {
    let mut pair = stealth_pair();
    let payload = vec![0xFE, 1, 2, 3, 4];
    for window in [0, 4] {
        if window > 0 {
            pair.protect(FecBackendFamily::HeavyBlock, window, 1.5);
        }
        let packets = pair.send(&payload);
        pair.deliver(&packets);
        assert_eq!(pair.received(), vec![payload.clone()]);
    }
}

#[test]
fn only_an_active_fec_peer_causes_packet_copies() {
    let mut pair = stealth_pair();
    let payloads = fec_payloads(20, 300);
    pair.send_window(&payloads, &[]);
    assert_eq!(pair.server.fec_source_copies(), 0, "a clean link stays copy-free");

    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    pair.send_window(&payloads[..4], &[]);
    assert!(pair.server.fec_source_copies() >= 4);

    pair.protect(FecBackendFamily::Zero, 0, 1.0);
    let budget = u64::from(pair.server.fec_capture_budget);
    let before = pair.server.fec_source_copies();
    for _ in 0..20 {
        pair.send_window(&payloads, &[]);
    }
    assert_eq!(pair.server.fec_capture_budget, 0);
    assert_eq!(pair.server.fec_source_copies(), before + budget);
}

#[test]
fn a_peer_without_fec_support_gets_plain_quic() {
    let mut pair = stealth_pair();
    pair.client.fec_peer = FecPeerSupport::Unknown;
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    let payloads = fec_payloads(8, 300);
    pair.send_window(&payloads, &[]);
    assert_same_payloads(pair.received(), &payloads);
    assert!(!pair.client.fec_tx_active);
    assert_eq!(pair.server.fec_source_copies(), 0);
}

/// Open the MASQUE flow, with or without the client's FEC offer.
fn negotiate(offer: bool) -> FecPair {
    let mut pair = FecPair::new(StealthConfig::stealth());
    pair.client.host_header = "proxy.example.com".to_string();
    pair.client.init_http3().expect("client H3");
    pair.server.init_http3().expect("server H3");
    if offer {
        pair.client.begin_masque_control_tunnel().expect("CONNECT-IP request");
    } else {
        let h3 = pair.client.h3_conn.as_mut().expect("client H3");
        h3.connect_ip_with_headers(&mut pair.client.conn, "proxy.example.com:443", &[])
            .expect("CONNECT-IP request of an old client");
    }
    pair.settle();
    pair.server.poll_http3().expect("server poll");
    assert_ne!(pair.server.fec_peer, FecPeerSupport::Ready, "acceptance comes first");
    assert!(pair.server.accept_peer_masque_tunnel().expect("accept flow"));
    pair.settle();
    pair.client.poll_http3().expect("client poll");
    pair
}

#[test]
fn fec_support_is_negotiated_with_the_masque_flow() {
    let pair = negotiate(true);
    assert_eq!(pair.client.fec_peer, FecPeerSupport::Ready);
    assert_eq!(pair.server.fec_peer, FecPeerSupport::Ready);

    let old_client = negotiate(false);
    assert_eq!(old_client.client.fec_peer, FecPeerSupport::Unknown);
    assert_eq!(old_client.server.fec_peer, FecPeerSupport::Unknown);
}

#[test]
fn recovery_reports_reach_the_congestion_controller() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::HeavyBlock, 8, 1.25);
    pair.client.conn.take_fec_callback_feedback();
    let reported = crate::telemetry::FEC_REPAIR_ACK_ENTRIES_RECEIVED.get();
    let payloads = fec_payloads(8, 700);
    pair.send_window(&payloads, &[7]);
    assert!(crate::telemetry::FEC_REPAIR_ACK_ENTRIES_RECEIVED.get() > reported);
    assert!(pair.client.conn.take_fec_callback_feedback().lost_packets >= 1);
}

#[test]
fn an_exhausted_wire_budget_drops_repairs_but_not_data() {
    let mut config = StealthConfig::stealth();
    config.wire_cap_bytes_per_sec = 1;
    config.wire_cap_bytes_per_burst = 1;
    let mut pair = FecPair::new(config);
    pair.client.fec_peer = FecPeerSupport::Ready;
    let ledger = pair.client.stealth_manager.build_wire_ledger(pair.client.clock.now());
    pair.client.conn.set_wire_ledger(ledger);
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    let payloads = fec_payloads(4, 700);
    for payload in &payloads {
        let packets = pair.send(payload);
        assert_eq!(packets.len(), 1, "no repair may leave without budget");
        pair.deliver(&packets);
    }
    assert_same_payloads(pair.received(), &payloads);
}

#[test]
fn turning_fec_off_discards_queued_repairs_and_auto_starts_clean() {
    let mut pair = stealth_pair();
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    assert!(pair.client.conn.queue_fec_frame(&[], &[1; 32]));
    let change = pair.client.set_fec_control_policy(FecControlPolicy::Off);
    assert_eq!(change.queued_repairs_discarded, 1);
    let payloads = fec_payloads(4, 700);
    pair.send_window(&payloads, &[]);
    assert_same_payloads(pair.received(), &payloads);

    pair.client.set_fec_control_policy(FecControlPolicy::Auto);
    pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
    pair.send_window(&payloads, &[2]);
    assert_same_payloads(pair.received(), &payloads);

    // A receiver without FEC ignores repairs and copies nothing.
    pair.server.set_fec_control_policy(FecControlPolicy::Off);
    let copies = pair.server.fec_source_copies();
    pair.send_window(&payloads, &[2]);
    assert_eq!(pair.received().len(), 3);
    assert_eq!(pair.server.fec_source_copies(), copies);
}

fn wrapper_recovers_one_loss_per_window(family: FecBackendFamily, redundancy: f32) {
    let mut pair = FecPair::new(StealthConfig::performance());
    assert_eq!(pair.client.fec_framing(), crate::engine::FecFraming::Wrapper);
    pair.protect(family, 8, redundancy);
    let payloads = fec_payloads(16, 700);
    pair.send_window(&payloads, &[3, 11]);
    pair.close_window(8);
    assert_same_payloads(pair.received(), &payloads);
}

#[test]
fn wrapper_block_recovers_one_loss_per_window() {
    wrapper_recovers_one_loss_per_window(FecBackendFamily::HeavyBlock, 1.25);
}

#[test]
fn wrapper_streaming_recovers_one_loss_per_window() {
    wrapper_recovers_one_loss_per_window(FecBackendFamily::Streaming, 1.2);
}

#[test]
fn wrapper_fountain_recovers_one_loss_per_window() {
    wrapper_recovers_one_loss_per_window(FecBackendFamily::Fountain, 5.0);
}

// ---- Encoder and sequence stay in step; FEC errors never stop the data ----

fn both_framings() -> [FecPair; 2] {
    [stealth_pair(), FecPair::new(StealthConfig::performance())]
}

fn block_target(window: usize) -> crate::fec::FecProtectionTarget {
    crate::fec::FecProtectionTarget {
        family: FecBackendFamily::HeavyBlock,
        redundancy: 1.5,
        effective_window: window,
    }
}

/// Queue `payloads` as one backlog, so the sender seals them in batches, and
/// lose the packet that leaves first.
fn send_backlog_losing_first(pair: &mut FecPair, payloads: &[Vec<u8>]) {
    for payload in payloads {
        pair.client.conn.dgram_send(payload).expect("queue payload");
    }
    let packets = FecPair::drain(&pair.time, &mut pair.client);
    pair.deliver(&packets[1..]);
    pair.settle();
}

#[test]
fn a_codec_change_inside_a_sealed_batch_keeps_windows_aligned() {
    for mut pair in both_framings() {
        pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
        let payloads = fec_payloads(24, 200);
        pair.send_window(&payloads[..1], &[]);
        // The change waits for the open window, which ends inside the batch.
        pair.client.fec.transition_to_target(block_target(5));
        assert!(pair.client.fec.is_transitioning());
        for batch in payloads[1..].chunks(6) {
            send_backlog_losing_first(&mut pair, batch);
        }
        assert!(!pair.client.fec.is_transitioning());
        pair.close_window(5);
        assert_eq!(pair.client.fec_coding_failures(), 0);
        assert_same_payloads(pair.received(), &payloads);
    }
}

#[test]
fn leaving_and_re_entering_one_codec_shape_starts_a_new_epoch() {
    for mut pair in both_framings() {
        pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
        let payloads = fec_payloads(10, 200);
        pair.send_window(&payloads[..2], &[]);
        let epoch = pair.client.fec_tx_epoch;
        // A confirmed clean link drops the open window without waiting; the next
        // loss brings the same shape back before another packet leaves.
        pair.client.fec.loss_estimator.report_actual_observation(64, 0);
        pair.client.fec.transition_to_mode(crate::fec::FecMode::Zero);
        assert_eq!(pair.client.fec.current_mode(), crate::fec::FecMode::Zero);
        pair.client.fec.transition_to_target(block_target(4));
        pair.send_window(&payloads[2..], &[1, 6]);
        pair.close_window(4);
        assert_eq!(pair.client.fec_tx_epoch, epoch + 1);
        assert_eq!(pair.client.fec_coding_failures(), 0);
        assert_same_payloads(pair.received(), &payloads);
    }
}

#[test]
fn repeating_the_streaming_hint_keeps_the_sliding_window() {
    for mut pair in both_framings() {
        pair.client.fec.transition_to_mode(crate::fec::FecMode::Streaming);
        pair.client.fec.set_stream_every(2);
        pair.settle();
        let payloads = fec_payloads(20, 200);
        for (index, payload) in payloads.iter().enumerate() {
            pair.client.fec.transition_to_mode(crate::fec::FecMode::Streaming);
            let lost: &[usize] = if index == 9 { &[0] } else { &[] };
            pair.send_window(std::slice::from_ref(payload), lost);
        }
        assert_eq!(pair.client.fec_coding_failures(), 0);
        assert_same_payloads(pair.received(), &payloads);
    }
}

#[test]
fn an_inconsistent_encoder_costs_one_window_but_never_the_connection() {
    for mut pair in both_framings() {
        pair.protect(FecBackendFamily::HeavyBlock, 4, 1.5);
        let payloads = fec_payloads(12, 200);
        // A foreign source closes the window early with an anchor outside it.
        let foreign = fec_packet(900, &[7; 64], None);
        pair.client.fec.encode_into(foreign, usize::MAX, &mut Vec::new());
        send_backlog_losing_first(&mut pair, &[vec![200; 90], vec![201; 90], vec![202; 90]]);
        send_backlog_losing_first(&mut pair, &[vec![203; 90], vec![204; 90], vec![205; 90]]);
        assert_eq!(pair.client.fec_coding_failures(), 1);
        assert!(!pair.client.conn.is_closed());
        let survivors = pair.received();
        assert!(survivors.len() >= 4, "sources must keep flowing");
        assert!(survivors.iter().all(|payload| payload.len() == 90));

        // The next epoch protects again.
        pair.settle();
        pair.send_window(&payloads, &[2, 7]);
        pair.close_window(4);
        // The first batch of the new epoch may be recovered here as well.
        let mut received = pair.received();
        received.retain(|payload| payload.len() > 90);
        assert_same_payloads(received, &payloads);
        assert_eq!(pair.client.fec_coding_failures(), 1);
    }
}

/// Every lost packet used to add a range to each later ACK. Once the frame no
/// longer fitted into a packet, the receiver never acknowledged anything again and
/// the sender stopped for good, here after 1,255 payloads.
#[test]
fn thousands_of_losses_do_not_silence_the_acknowledgements() {
    let mut pair = stealth_pair();
    let mut acknowledged = pair.client.conn.stats().acked_bytes;
    for index in 0..4_000 {
        let packets = pair.send(&[1; 100]);
        assert!(!packets.is_empty(), "the sender stopped after {index} payloads");
        if index % 2 == 0 {
            pair.deliver(&packets);
            pair.acknowledge();
        }
        while pair.server.conn.dgram_recv_vec().is_ok() {}
        if index % 50 == 49 {
            // 25 payloads arrived. ACKs may be a few packets behind.
            let now = pair.client.conn.stats().acked_bytes;
            assert!(now >= acknowledged + 15 * 100, "ACKs dried up at payload {index}");
            acknowledged = now;
        }
    }
}

/// A repair that finds the queue full must not cost budget that others could use.
#[test]
fn a_full_repair_queue_costs_no_budget() {
    let mut pair = stealth_pair();
    let ledger = pair.client.stealth_manager.build_wire_ledger(pair.client.clock.now());
    pair.client.conn.set_wire_ledger(ledger);
    while pair.client.conn.queue_fec_frame(&[], &[0; 8]) {}
    let before = pair.client.conn.affordable_wire_repairs(1);
    assert!(before > 1_000 && before < usize::MAX, "the budget must be limited: {before}");
    assert!(!pair.client.queue_budgeted_fec_frame(&[], &[0; 500]));
    assert_eq!(pair.client.conn.affordable_wire_repairs(1), before);
}
