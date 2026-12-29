//! Cost of FEC per packet: a clean link, a protected sender, a receiver under
//! loss and the wire format.
//!
//! Run with: `bun scripts/qf.js bench` or
//! `cargo bench --features benches --bench fec_pipeline`.

use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use quicfuscate::fec::wire::{self, WireFecReceiver, WirePacketMeta, WireProfile};
use quicfuscate::fec::{AdaptiveFec, FecConfig, FecMode, FecPacket};
use quicfuscate::optimize::{global_pool, MemoryPool};
use std::sync::Arc;

const PAYLOAD_LEN: usize = 1300;

/// One source symbol as the connection codes it.
fn source(id: u64, pool: &Arc<MemoryPool>) -> FecPacket {
    let mut datagram = vec![id as u8; PAYLOAD_LEN + wire::SOURCE_LENGTH_LEN];
    datagram[..wire::SOURCE_LENGTH_LEN].copy_from_slice(&(PAYLOAD_LEN as u16).to_be_bytes());
    let mut symbol = vec![0; datagram.len() + wire::SOURCE_LENGTH_LEN];
    wire::write_source_symbol(&datagram, &mut symbol).expect("source symbol");
    FecPacket::from_block(id, &symbol, Arc::clone(pool)).expect("source packet")
}

fn protected_sender(every: usize) -> AdaptiveFec {
    let mut fec = AdaptiveFec::new(FecConfig::product_default());
    fec.transition_to_mode(FecMode::Streaming);
    fec.set_stream_every(every);
    fec
}

fn send(c: &mut Criterion) {
    let pool = global_pool();
    let mut group = c.benchmark_group("fec_send");
    group.throughput(Throughput::Bytes(PAYLOAD_LEN as u64));
    for (name, every) in
        [("clean_link", None), ("one_repair_per_16", Some(16)), ("one_repair_per_source", Some(1))]
    {
        let mut fec =
            every.map_or_else(|| AdaptiveFec::new(FecConfig::product_default()), protected_sender);
        let packet = source(0, &pool);
        let mut output = Vec::with_capacity(2);
        let mut id = 0;
        group.bench_function(name, |b| {
            b.iter(|| {
                let mut packet = packet.clone();
                packet.id = id;
                id += 1;
                fec.encode_into(packet, true, &mut output);
                black_box(&output);
            });
        });
    }
    group.finish();
}

/// Framed packets of a protected stream that loses every tenth source.
fn lossy_stream(count: u64, every: usize) -> Vec<Vec<u8>> {
    let pool = global_pool();
    let mut fec = protected_sender(every);
    let profile = fec.wire_profile(1).expect("protected sender");
    let mut output = Vec::new();
    let mut stream = Vec::new();
    for id in 0..count {
        fec.encode_into(source(id, &pool), true, &mut output);
        for packet in output.iter().filter(|packet| !packet.is_systematic || packet.id % 10 != 3) {
            let repair = (!packet.is_systematic).then_some(packet.seq as u16);
            let symbol = packet.payload_slice().expect("symbol");
            let payload = match repair {
                None => wire::source_symbol_payload(symbol).expect("source symbol"),
                Some(_) => symbol,
            };
            let mut datagram = vec![0; wire::HEADER_LEN + payload.len()];
            let meta = WirePacketMeta { profile, sequence: packet.id, repair };
            wire::write_packet(meta, payload, &mut datagram).expect("framed packet");
            stream.push(datagram);
        }
    }
    stream
}

fn receive(c: &mut Criterion) {
    const SOURCES: u64 = 320;
    let mut group = c.benchmark_group("fec_receive");
    group.throughput(Throughput::Elements(SOURCES));
    let clean: Vec<_> = lossy_stream(SOURCES, 32)
        .into_iter()
        .filter(|datagram| wire::parse_packet(datagram).is_ok_and(|packet| packet.meta.is_source()))
        .collect();
    for (name, stream) in [("sources_only", clean), ("one_in_ten_lost", lossy_stream(SOURCES, 4))] {
        group.bench_function(name, |b| {
            b.iter_batched(
                || WireFecReceiver::new(global_pool()),
                |mut receiver| {
                    let mut output = Vec::new();
                    for datagram in &stream {
                        let report = receiver.receive_borrowed(datagram, &mut output);
                        black_box(report.expect("valid packet"));
                    }
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn framing(c: &mut Criterion) {
    let profile = WireProfile { epoch: 1, source_count: 32, total_count: 71 };
    let meta = WirePacketMeta { profile, sequence: 40, repair: None };
    let payload = vec![0xA5; PAYLOAD_LEN];
    let mut datagram = vec![0; wire::HEADER_LEN + PAYLOAD_LEN];
    let mut group = c.benchmark_group("fec_framing");
    group.throughput(Throughput::Bytes(PAYLOAD_LEN as u64));
    group.bench_function("write", |b| {
        b.iter(|| wire::write_packet(meta, black_box(&payload), &mut datagram));
    });
    group.bench_function("parse", |b| {
        b.iter(|| wire::parse_packet(black_box(&datagram)).map(|packet| packet.meta));
    });
    group.finish();
}

criterion_group!(fec_pipeline, send, receive, framing);
criterion_main!(fec_pipeline);
