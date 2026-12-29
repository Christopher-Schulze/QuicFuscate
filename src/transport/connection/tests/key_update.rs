use super::*;

fn datagram_pair() -> BenchConnectionPair {
    let mut pair = bench_paired_1rtt_connections();
    pair.client.enable_datagrams(64, 64);
    pair.server.enable_datagrams(64, 64);
    pair
}

fn to_client(pair: &BenchConnectionPair) -> RecvInfo {
    RecvInfo { from: pair.recv_info.to, to: pair.recv_info.from, ecn: None }
}

fn seal(sender: &mut Connection, payload: &[u8]) -> Vec<u8> {
    sender.dgram_send(payload).expect("queue payload");
    let mut packet = vec![0u8; 1500];
    let (length, _) = sender.send(&mut packet).expect("send payload");
    packet.truncate(length);
    packet
}

fn open(receiver: &mut Connection, packet: &[u8], info: &RecvInfo) -> Option<Vec<u8>> {
    let _ = receiver.recv(&mut packet.to_vec(), info);
    receiver.dgram_recv_vec().ok()
}

/// Send one payload each way.
fn exchange(pair: &mut BenchConnectionPair, payload: &[u8]) {
    let (to_server, to_client) = (pair.recv_info, to_client(pair));
    let packet = seal(&mut pair.client, payload);
    assert_eq!(open(&mut pair.server, &packet, &to_server).as_deref(), Some(payload));
    let packet = seal(&mut pair.server, payload);
    assert_eq!(open(&mut pair.client, &packet, &to_client).as_deref(), Some(payload));
}

/// Whoever saw one packet knows the connection ID and can send such packets. Each
/// one used to move the receiver to the next read keys, until the real ones were
/// gone.
#[test]
fn forged_packets_change_nothing() {
    let mut pair = datagram_pair();
    exchange(&mut pair, b"before");
    let info = pair.recv_info;
    for seed in 0..=255u8 {
        let mut packet = vec![0x40 | (seed & 0x3f)];
        packet.extend_from_slice(pair.server.scid.as_ref());
        packet.extend((0..60u8).map(|index| index.wrapping_mul(31).wrapping_add(seed)));
        assert_eq!(open(&mut pair.server, &packet, &info), None);
    }
    assert_eq!(pair.server.crypto.read().read_generation_1rtt, 0);
    assert_eq!((pair.server.is_closed(), pair.server.local_error()), (false, None));
    exchange(&mut pair, b"after");
}

#[test]
fn both_sides_follow_repeated_key_updates() {
    let mut pair = datagram_pair();
    for round in 1..=6u64 {
        // Either side may start an update; the other one has to answer it.
        let first = if round % 2 == 0 { &mut pair.client } else { &mut pair.server };
        first.key_update().expect("key update");
        for _ in 0..2 {
            exchange(&mut pair, &round.to_be_bytes());
        }
        for endpoint in [&pair.client, &pair.server] {
            let crypto = endpoint.crypto.read();
            let generations = (crypto.read_generation_1rtt, crypto.write_generation_1rtt);
            assert_eq!(generations, (round, round));
        }
    }
}

#[test]
fn packets_that_cross_a_key_update_still_open() {
    let mut pair = datagram_pair();
    let info = pair.recv_info;
    let old = seal(&mut pair.client, b"old key");
    pair.client.key_update().expect("key update");
    let first = seal(&mut pair.client, b"first with the new key");
    let second = seal(&mut pair.client, b"second with the new key");
    for (packet, payload) in [
        (&second, &b"second with the new key"[..]),
        (&first, b"first with the new key"),
        (&old, b"old key"),
    ] {
        assert_eq!(open(&mut pair.server, packet, &info).as_deref(), Some(payload));
    }
}

/// Every third packet is lost and the rest arrives in pairs of swapped order.
#[test]
fn keys_are_replaced_in_time_under_loss_and_reordering() {
    const UPDATE_AFTER: u64 = 40;
    let mut pair = datagram_pair();
    for endpoint in [&mut pair.client, &mut pair.server] {
        endpoint.allow_key_updates();
        endpoint.write_key.update_after = UPDATE_AFTER;
    }
    let (to_server, to_client) = (pair.recv_info, to_client(&pair));
    let mut opened = 0;
    for round in 0..200u64 {
        for from_client in [true, false] {
            let (sender, receiver, info) = if from_client {
                (&mut pair.client, &mut pair.server, to_server)
            } else {
                (&mut pair.server, &mut pair.client, to_client)
            };
            let [first, second, _lost] =
                [0u64, 1, 2].map(|index| seal(sender, &(round * 4 + index).to_be_bytes()));
            for (packet, index) in [(second, 1), (first, 0)] {
                let expected = (round * 4 + index).to_be_bytes();
                assert_eq!(open(receiver, &packet, &info).as_deref(), Some(&expected[..]));
                opened += 1;
            }
            let used = sender.next_send_pn_by_space[2] - sender.write_key.start;
            assert!(used < 2 * UPDATE_AFTER, "round {round}: {used} packets with one key");
        }
    }
    assert_eq!(opened, 800);
    for endpoint in [&pair.client, &pair.server] {
        assert!(endpoint.crypto.read().write_generation_1rtt >= 3);
        assert_eq!(endpoint.local_error(), None);
    }
}

#[test]
fn a_peer_that_cannot_follow_never_sees_an_update() {
    let mut pair = datagram_pair();
    for endpoint in [&mut pair.client, &mut pair.server] {
        endpoint.write_key.update_after = 1;
    }
    for round in 0..50u64 {
        exchange(&mut pair, &round.to_be_bytes());
    }
    for endpoint in [&pair.client, &pair.server] {
        assert_eq!(endpoint.crypto.read().write_generation_1rtt, 0);
    }
}
