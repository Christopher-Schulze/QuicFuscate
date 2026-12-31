//! Packets that nobody with the keys has sent.

use super::*;

/// Every way in which a packet of an established connection can be wrong without the keys: a changed tag, a changed
/// payload, a cut one, two joined into one, and noise behind a plausible first byte and connection ID.
fn unreadable(packet: &[u8], other: &[u8]) -> Vec<Vec<u8>> {
    let changed = |at: usize| {
        let mut packet = packet.to_vec();
        packet[at] ^= 0x40;
        packet
    };
    let mut noise = packet.to_vec();
    for (index, byte) in noise.iter_mut().enumerate().skip(21) {
        *byte = (index * 151 % 256) as u8;
    }
    vec![
        changed(packet.len() - 1),
        changed(packet.len() / 2),
        packet[..packet.len() - 3].to_vec(),
        [packet, other].concat(),
        noise,
    ]
}

#[test]
fn a_packet_that_does_not_open_never_ends_a_connection() {
    let mut pair = FecPair::new(StealthConfig::stealth());
    let payloads = fec_payloads(3, 600);
    let first = pair.send(&payloads[0]);
    let second = pair.send(&payloads[1]);
    let (client, server) = (pair.client.local_addr, pair.server.local_addr);
    for mut forged in unreadable(&first[0], &second[0]) {
        assert!(pair.server.recv_on_path_mut(&mut forged, client, server).is_ok());
        assert!(!pair.server.conn.is_closed(), "one forged packet ended the server side");
    }
    // The other direction protects the application of the user.
    pair.server.conn.dgram_send(&payloads[2]).expect("queue");
    let answer = FecPair::drain(&pair.time, &mut pair.server);
    for mut forged in unreadable(&answer[0], &answer[0]) {
        assert!(pair.client.recv_on_path_mut(&mut forged, server, client).is_ok());
        assert!(!pair.client.conn.is_closed(), "one forged packet ended the client side");
    }
    // The genuine ones still count, although a forged copy came first.
    pair.deliver(&first);
    pair.deliver(&second);
    pair.settle();
    assert_same_payloads(pair.received(), &payloads[..2]);
}
