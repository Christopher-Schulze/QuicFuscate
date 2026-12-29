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
