//! Loss recovery across two real endpoints.

use super::*;
use crate::fec::{FecControlPolicy, FecMode};

/// A pair whose endpoints already negotiated FEC frames.
fn ready_pair(config: StealthConfig) -> FecPair {
    let mut pair = FecPair::new(config);
    pair.client.fec_peer = FecPeerSupport::Ready;
    pair.server.fec_peer = FecPeerSupport::Ready;
    pair
}

fn stealth_pair() -> FecPair {
    ready_pair(StealthConfig::stealth())
}

/// Lose `lost` of `count` payloads with one repair for `every` sources, and
/// require every payload anyway.
fn recovers(every: usize, count: usize, lost: &[usize]) {
    let mut pair = stealth_pair();
    pair.protect(every);
    let payloads = fec_payloads(count, 700);
    pair.send_window(&payloads, lost);
    assert_same_payloads(pair.received(), &payloads);
    assert_eq!(pair.server.fec_epoch_rejects(), 0);
}

#[test]
fn a_single_loss_is_recovered_without_retransmission() {
    for lost in 0..8 {
        recovers(4, 8, &[lost]);
    }
}

#[test]
fn recovered_packets_are_counted_without_telemetry() {
    let mut pair = stealth_pair();
    pair.protect(4);
    let before = pair.server.fec_recovery();
    assert_eq!(before.0, 0);
    pair.send_window(&fec_payloads(8, 700), &[1, 6]);
    let (recovered, received) = pair.server.fec_recovery();
    assert_eq!(recovered, 2);
    assert!(received >= before.1 + 8, "recovered packets belong to the received ones");
    assert_eq!(pair.client.fec_recovery().0, 0, "the sender recovered nothing");
}

#[test]
fn bursts_are_recovered_also_across_window_borders() {
    recovers(1, 8, &[2, 3, 4, 5]);
    recovers(2, 48, &[30, 31, 32, 41]);
}

#[test]
fn sealed_batches_keep_sequence_and_window_aligned() {
    let mut pair = stealth_pair();
    pair.protect(2);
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
    pair.protect(4);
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
        pair.protect(4);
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
    pair.protect(4);
    let payloads = fec_payloads(8, 700);
    for (index, payload) in payloads.iter().enumerate() {
        let packets = pair.send(payload);
        match index {
            3 => assert_eq!(packets.len(), 2, "the source and its repair get lost"),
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
        pair.protect(4);
        pair.send_window(&payloads, &[3]);
        assert_same_payloads(pair.received(), &payloads);
        epochs.push(pair.server.fec_wire_receiver.last_rx_epoch());
        pair.unprotect();
    }
    assert_eq!(epochs, [Some(1), Some(2), Some(3)]);
}

#[test]
fn invalid_and_finished_epochs_do_not_disturb_the_current_one() {
    let mut pair = stealth_pair();
    pair.client.fec_tx_epoch = 7;
    pair.protect(4);
    let payloads = fec_payloads(8, 700);
    for payload in &payloads[..3] {
        let packets = pair.send(payload);
        pair.deliver(&packets);
    }
    assert_eq!(pair.server.fec_wire_receiver.last_rx_epoch(), Some(8));

    let header = |epoch| {
        wire::encode_repair_header(WirePacketMeta {
            profile: WireProfile { epoch, source_count: 4, total_count: 6 },
            sequence: 3,
            repair: Some(0),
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
    pair.protect(2);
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
    pair.protect(4);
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
    for protected in [false, true] {
        if protected {
            pair.protect(4);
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

    pair.protect(4);
    pair.send_window(&payloads[..4], &[]);
    assert!(pair.server.fec_source_copies() >= 4);

    pair.unprotect();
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
    pair.protect(4);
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
    for endpoint in [&pair.client, &pair.server] {
        assert_eq!(endpoint.fec_peer, FecPeerSupport::Ready);
        assert!(endpoint.conn.key_updates_allowed());
    }

    let old_client = negotiate(false);
    for endpoint in [&old_client.client, &old_client.server] {
        assert_eq!(endpoint.fec_peer, FecPeerSupport::Unknown);
        assert!(!endpoint.conn.key_updates_allowed(), "old releases cannot follow");
    }
}

/// Most devices use CUBIC, which takes every loss inside the tunnel for congestion.
#[test]
fn bulk_data_is_protected_only_when_the_loss_is_worth_it() {
    use crate::transport::DatagramClass;
    let mut pair = stealth_pair();
    pair.protect(2);
    let payloads = fec_payloads(24, 900);
    let send = |pair: &mut FecPair, range: std::ops::Range<usize>| {
        for index in range.clone() {
            let class = DatagramClass::Bulk;
            pair.client.conn.dgram_send_parts_classified(b"", &payloads[index], class).unwrap();
            let packets = FecPair::drain(&pair.time, &mut pair.client);
            // Lose the third packet of each part.
            pair.deliver(&packets[usize::from(index == range.start + 2)..]);
            pair.acknowledge();
        }
        pair.settle();
        pair.received()
    };
    assert_eq!(send(&mut pair, 0..12).len(), 11, "its protocol has to repeat it");
    pair.client.conn.set_bulk_protection(true);
    assert_eq!(send(&mut pair, 12..24).len(), 12);
}

/// The connection reads its counters all the time, so the packets of a round trip are long
/// counted as sent when their loss becomes known.
#[test]
fn losses_that_become_known_after_a_state_update_start_protection() {
    let mut pair = stealth_pair();
    pair.client.update_state();
    assert_eq!(pair.client.fec.current_mode(), FecMode::Zero);

    // Three round trips, because a single one may be a coincidence.
    for _ in 0..3 {
        let payloads = fec_payloads(30, 700);
        let flight: Vec<_> = payloads.iter().flat_map(|data| pair.send(data)).collect();
        pair.client.update_state();
        let lost_before = pair.client.conn.stats().lost;
        pair.deliver(&flight[10..]);
        pair.acknowledge();
        assert!(pair.client.conn.stats().lost >= lost_before + 10, "the losses are known now");
        pair.client.update_state();
    }
    assert_eq!(pair.client.fec.current_mode(), FecMode::Streaming);
}

#[test]
fn recovery_reports_reach_the_congestion_controller() {
    let mut pair = stealth_pair();
    pair.protect(4);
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
    pair.protect(1);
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
    pair.protect(2);
    assert!(pair.client.conn.queue_fec_frame(&[], &[1; 32]));
    let change = pair.client.set_fec_control_policy(FecControlPolicy::Off);
    assert_eq!(change.queued_repairs_discarded, 1);
    let payloads = fec_payloads(4, 700);
    pair.send_window(&payloads, &[]);
    assert_same_payloads(pair.received(), &payloads);

    pair.client.set_fec_control_policy(FecControlPolicy::Auto);
    pair.protect(2);
    pair.send_window(&payloads, &[2]);
    assert_same_payloads(pair.received(), &payloads);

    // A receiver without FEC ignores repairs and copies nothing.
    pair.server.set_fec_control_policy(FecControlPolicy::Off);
    let copies = pair.server.fec_source_copies();
    pair.send_window(&payloads, &[2]);
    assert_eq!(pair.received().len(), 3);
    assert_eq!(pair.server.fec_source_copies(), copies);
}

// ---- Encoder and sequence stay in step; FEC errors never stop the data ----

fn both_kinds_of_modes() -> [FecPair; 2] {
    [stealth_pair(), ready_pair(StealthConfig::performance())]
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
fn leaving_and_re_entering_protection_starts_a_new_epoch() {
    for mut pair in both_kinds_of_modes() {
        pair.protect(2);
        let payloads = fec_payloads(10, 200);
        pair.send_window(&payloads[..2], &[]);
        let epoch = pair.client.fec_tx_epoch;
        // The link counts as clean for a moment. The next loss brings protection
        // back before another packet leaves.
        pair.client.fec.transition_to_mode(FecMode::Zero);
        pair.client.fec.transition_to_mode(FecMode::Streaming);
        pair.send_window(&payloads[2..], &[1, 6]);
        pair.close_window(4);
        assert_eq!(pair.client.fec_tx_epoch, epoch + 1);
        assert_eq!(pair.client.fec_coding_failures(), 0);
        assert_same_payloads(pair.received(), &payloads);
    }
}

#[test]
fn an_encoder_out_of_step_costs_one_epoch_but_no_data() {
    for mut pair in both_kinds_of_modes() {
        pair.protect(2);
        let payloads = fec_payloads(12, 200);
        pair.send_window(&payloads[..1], &[]);
        let epoch = pair.client.fec_tx_epoch;
        // A foreign source leaves a gap in the sequence of the open window.
        let foreign = fec_packet(900, &[7; 64], None);
        pair.client.fec.encode(foreign, true);
        send_backlog_losing_first(&mut pair, &payloads[1..6]);
        send_backlog_losing_first(&mut pair, &payloads[6..]);
        pair.close_window(4);
        assert_eq!(pair.client.fec_tx_epoch, epoch + 1);
        assert_eq!(pair.client.fec_coding_failures(), 0);
        assert_same_payloads(pair.received(), &payloads);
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

/// Install a wire budget that never runs out in a test, and return its size.
fn install_large_budget(pair: &mut FecPair) -> u64 {
    const CAP: u64 = 10_000_000;
    let budget = qf_stealth::WireBudget { cap_bytes_per_sec: CAP, cap_bytes_per_burst: CAP };
    let now = pair.client.clock.now();
    let ledger = qf_stealth::BudgetLedger::new(budget, &[40, 525, 1258], now);
    pair.client.conn.set_wire_ledger(Some(ledger));
    CAP
}

/// Bytes that the budget has paid for good.
fn paid_bytes(pair: &mut FecPair, cap: u64) -> u64 {
    let now = pair.client.clock.now();
    let ledger = pair.client.conn.wire_ledger_mut().expect("ledger");
    cap - ledger.remaining(now) - ledger.repair_credit()
}

#[test]
fn repairs_and_their_padding_cost_exactly_what_leaves_the_socket() {
    let mut pair = stealth_pair();
    let cap = install_large_budget(&mut pair);
    for sizes in [&[0usize, 1, 40, 63, 64, 500][..], &[1_000], &[300; 8]] {
        let before = paid_bytes(&mut pair, cap);
        for &size in sizes {
            assert!(pair.client.queue_budgeted_fec_frame(&[], &vec![1; size]));
        }
        let packets = FecPair::drain(&pair.time, &mut pair.client);
        assert_eq!(packets.len(), sizes.len(), "every repair has a packet of its own");
        let on_the_wire: usize = packets.iter().map(Vec::len).sum();
        assert_eq!(paid_bytes(&mut pair, cap) - before, on_the_wire as u64, "{sizes:?}");
    }
}

#[test]
fn repairs_that_never_leave_are_paid_back() {
    let mut pair = stealth_pair();
    let cap = install_large_budget(&mut pair);
    let path_mtu = pair.client.conn.effective_path_mtu();
    for size in [100, 700] {
        assert!(pair.client.queue_budgeted_fec_frame(&[], &vec![1; size]));
    }
    assert!(paid_bytes(&mut pair, cap) > 800);
    pair.client.set_fec_control_policy(FecControlPolicy::Off);
    assert_eq!(paid_bytes(&mut pair, cap), 0, "a policy change drops queued repairs");

    // Built for a larger path than the current one.
    assert!(pair.client.queue_budgeted_fec_frame(&[], &vec![1; path_mtu]));
    assert!(FecPair::drain(&pair.time, &mut pair.client).is_empty());
    assert_eq!(paid_bytes(&mut pair, cap), 0, "the path takes no packet of this size");
}

/// The level of the controller is no evidence of loss. Repairs follow the measured loss only.
#[test]
fn the_controller_level_never_changes_repairs() {
    let run = |level: u8| {
        let mut pair = stealth_pair();
        pair.protect(4);
        install_large_budget(&mut pair);
        let mut sizes = Vec::new();
        for payload in fec_payloads(40, 500) {
            pair.client.stealth_manager.set_controller_level_for_test(level);
            let hints = pair.client.stealth_manager.intelligent_level_hints();
            assert_eq!(hints.effective_level(), u32::from(level));
            let packets = pair.send(&payload);
            sizes.push(packets.iter().map(Vec::len).collect::<Vec<_>>());
            pair.deliver(&packets);
            pair.acknowledge();
        }
        let now = pair.client.clock.now();
        let ledger = pair.client.conn.wire_ledger_mut().expect("ledger");
        (sizes, ledger.remaining(now), ledger.repair_credit())
    };
    let quiet = run(0);
    assert!(quiet.0.iter().any(|packets| packets.len() > 1), "repairs must flow");
    assert_eq!(run(1), quiet);
    assert_eq!(run(2), quiet);
}

/// A repair that finds the queue full must not cost budget that others could use.
#[test]
fn a_full_repair_queue_costs_no_budget() {
    let mut pair = stealth_pair();
    let ledger = pair.client.stealth_manager.build_wire_ledger(pair.client.clock.now());
    pair.client.conn.set_wire_ledger(ledger);
    while pair.client.conn.queue_fec_frame(&[], &[0; 8]) {}
    let now = pair.client.clock.now();
    let remaining = |pair: &mut FecPair| pair.client.conn.wire_ledger_mut().unwrap().remaining(now);
    let before = remaining(&mut pair);
    assert!(before > 1_000);
    assert!(!pair.client.queue_budgeted_fec_frame(&[], &[0; 500]));
    assert_eq!(remaining(&mut pair), before);
}

/// Releases up to 0.6.1 put packets of the modes without stealth into a clear FEC
/// envelope while they see loss. Losing those packets would cut the peer off.
#[test]
fn packets_in_the_envelope_of_an_old_release_are_accepted_only_without_stealth() {
    for (config, accepted) in
        [(StealthConfig::performance(), true), (StealthConfig::stealth(), false)]
    {
        let mut pair = FecPair::new(config);
        let packet = pair.send(b"from an old client").remove(0);
        let mut old = vec![0xF1, 0xEC, 1, 1, 2, 1, 0, 0];
        old.extend_from_slice(&[0; 22]);
        old.extend_from_slice(&(packet.len() as u16 + 2).to_be_bytes());
        old.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        old.extend_from_slice(&packet);
        pair.deliver(&[old]);
        assert_eq!(pair.received().len(), usize::from(accepted));
    }
}
