#![cfg(feature = "simd-selfcheck")]
#![cfg(feature = "rust-tests")]

use quicfuscate::simd;

fn scalar_encode_varint(mut val: u64, buf: &mut [u8]) -> usize {
    let (len, prefix): (usize, u8) = if val < (1u64 << 6) {
        (1, 0b00)
    } else if val < (1u64 << 14) {
        (2, 0b01)
    } else if val < (1u64 << 30) {
        (4, 0b10)
    } else if val < (1u64 << 62) {
        (8, 0b11)
    } else {
        return 0;
    };
    if buf.len() < len {
        return 0;
    }
    match len {
        1 => {
            buf[0] = (prefix << 6) | (val as u8 & 0x3F);
        }
        2 => {
            buf[1] = (val & 0xFF) as u8;
            val >>= 8;
            buf[0] = (prefix << 6) | (val as u8 & 0x3F);
        }
        4 => {
            for i in (1..4).rev() {
                buf[i] = (val & 0xFF) as u8;
                val >>= 8;
            }
            buf[0] = (prefix << 6) | (val as u8 & 0x3F);
        }
        8 => {
            for i in (1..8).rev() {
                buf[i] = (val & 0xFF) as u8;
                val >>= 8;
            }
            buf[0] = (prefix << 6) | (val as u8 & 0x3F);
        }
        _ => unreachable!(),
    }
    len
}

#[test]
fn varint_roundtrip_and_consistency() {
    let mut buf_simd = [0u8; 8];
    let mut buf_scalar = [0u8; 8];

    let mut values =
        vec![0, 1, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824, (1u64 << 62) - 1];
    for i in 0..10_000u64 {
        let mix = i.wrapping_mul(0x9E37_79B1_85EB_CA87);
        values.push(mix & 0x3FFF_FFFF_FFFF_FFFF);
    }

    for val in values {
        buf_simd.fill(0);
        buf_scalar.fill(0);
        let written_simd = simd::transport::encode_varint(val, &mut buf_simd);
        let written_scalar = scalar_encode_varint(val, &mut buf_scalar);
        assert_eq!(written_simd, written_scalar, "encode len mismatch for {val}");
        assert_eq!(
            &buf_simd[..written_simd],
            &buf_scalar[..written_scalar],
            "encode bytes mismatch for {val}"
        );

        let decoded = simd::transport::decode_varint(&buf_simd[..written_simd]);
        assert_eq!(decoded, Some((val, written_simd)), "decode mismatch for {val}");
    }
}

fn reference_congestion_summary(
    samples: &[quicfuscate::optimize::transport::CongestionSample],
) -> (u64, u64, u64, u64, u64) {
    let mut total_cwnd = 0u64;
    let mut total_inflight = 0u64;
    let mut total_delivery = 0u64;
    let mut total_lost = 0u64;

    for sample in samples {
        total_cwnd += sample.cwnd as u64;
        total_inflight += sample.bytes_in_flight as u64;
        total_delivery += sample.delivery_rate as u64;
        total_lost += sample.lost_packets as u64;
    }

    let score = total_inflight / 1024 + total_lost * 4096 + total_cwnd * 64 + total_delivery / 8192;
    (total_cwnd, total_inflight, total_delivery, total_lost, score)
}

#[test]
fn congestion_aggregation_matches_scalar() {
    use quicfuscate::optimize::transport::{aggregate_congestion, CongestionSample};

    let samples = vec![
        CongestionSample {
            cwnd: 1_024,
            bytes_in_flight: 65_536,
            delivery_rate: 4_194_304,
            lost_packets: 12,
        },
        CongestionSample {
            cwnd: 2_560,
            bytes_in_flight: 131_072,
            delivery_rate: 8_388_608,
            lost_packets: 4,
        },
        CongestionSample {
            cwnd: 512,
            bytes_in_flight: 17_408,
            delivery_rate: 1_048_576,
            lost_packets: 1,
        },
    ];

    let summary = aggregate_congestion(&samples);
    let expected = reference_congestion_summary(&samples);

    assert_eq!(summary.total_cwnd, expected.0, "cwnd sum mismatch");
    assert_eq!(summary.total_bytes_in_flight, expected.1, "bytes_in_flight sum mismatch");
    assert_eq!(summary.total_delivery_rate, expected.2, "delivery rate sum mismatch");
    assert_eq!(summary.total_lost_packets, expected.3, "lost packets sum mismatch");
    assert_eq!(summary.congestion_score, expected.4, "congestion score mismatch");
}
