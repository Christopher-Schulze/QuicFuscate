//! Drives the FEC input boundaries that accept caller-controlled data.
//!
//! Proof boundary: this target drives the public encoder and decoder and the public wire parser
//! with arbitrary bytes. Both must either succeed or return a typed error. A panic, an abort, or an out-of-bounds access is a finding. The target does not
//! prove recovery correctness and does not exercise
//! pool exhaustion or mode transitions, which stay with their own owners.

use std::sync::Arc;

use quicfuscate::fec::{wire, Decoder, Encoder, FecPacket};
use quicfuscate::optimize::MemoryPool;

/// Drive the encoder and decoder. Malformed metadata must be rejected by `try_new`
/// rather than panicking, so no result is unwrapped here.
fn fuzz_block_path(data: &[u8], pool: &Arc<MemoryPool>) {
    if data.is_empty() {
        return;
    }

    let mut encoder = Encoder::new(4);
    let mut offset = 0usize;
    for id in 0..4u64 {
        let len = ((data[offset % data.len()] as usize) % 64).max(1);
        let slice = if offset + len <= data.len() {
            &data[offset..offset + len]
        } else {
            &data[..len.min(data.len())]
        };
        offset = offset.saturating_add(len);

        // Declare a length taken from the fuzz input rather than the true slice length, so
        // overstated and understated metadata both reach the constructor's validation.
        let declared_len = data[offset % data.len()] as usize;
        let packet = FecPacket::try_new(
            id,
            Some(pool.alloc_from_slice(slice)),
            declared_len,
            true,
            None,
            0,
            Arc::clone(pool),
        );
        match packet {
            Ok(packet) => encoder.take_packet(packet),
            Err(_) => continue,
        }
    }

    let repair = encoder.generate_repair_packet(0, pool);
    let mut decoder = Decoder::new(4, Arc::clone(pool));
    if let Some(packet) = repair {
        decoder.take_packet(packet);
    }
    let _ = decoder.take_recovered();
}

/// Everything that a peer can send reaches one of these functions. Arbitrary bytes,
/// including cut headers and impossible shapes, must return an error.
fn fuzz_wire_format(data: &[u8], pool: &Arc<MemoryPool>) {
    let _ = wire::strip_old_envelope(data);
    let _ = wire::parse_report(data).map(|(_, entries)| entries.count());
    let _ = wire::source_symbol_payload(data);
    if let Some(tag) = data.first_chunk() {
        let _ = wire::SourceTag::decode(tag);
    }

    // A valid first byte gets further than the random ones do.
    let mut receiver = wire::WireFecReceiver::new(Arc::clone(pool));
    let mut recovered = Vec::new();
    let mut frame = data.to_vec();
    for chunk in 0..4u8 {
        let _ = receiver.receive_repair_symbol(&frame, &mut recovered);
        frame[0] = 0x45;
        if let Some(byte) = frame.last_mut() {
            *byte = byte.wrapping_add(chunk);
        }
    }
}

pub fn exercise(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let pool = Arc::new(MemoryPool::new(16, 512));
    let (block_bytes, wire_bytes) = data.split_at(data.len() / 2);

    fuzz_block_path(block_bytes, &pool);
    fuzz_wire_format(wire_bytes, &pool);
}
