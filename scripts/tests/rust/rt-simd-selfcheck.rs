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

fn gf16_mul_reference(a: u16, b: u16) -> u16 {
    let mut multiplicand = a;
    let mut factor = b;
    let mut result = 0u16;
    while factor != 0 {
        if factor & 1 != 0 {
            result ^= multiplicand;
        }
        factor >>= 1;
        let carry = multiplicand & 0x8000 != 0;
        multiplicand <<= 1;
        if carry {
            multiplicand ^= 0x100B;
        }
    }
    result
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

#[cfg(target_arch = "x86_64")]
#[test]
fn gf16_vbmi2_matches_scalar() {
    if !std::is_x86_feature_detected!("avx512f")
        || !std::is_x86_feature_detected!("avx512bw")
        || !std::is_x86_feature_detected!("avx512vbmi2")
    {
        eprintln!("SIMD_SKIP test=gf16_vbmi2_matches_scalar required=avx512f+avx512bw+avx512vbmi2");
        return;
    }

    struct OverrideGuard;
    impl OverrideGuard {
        fn set(mode: Option<&str>) -> Self {
            quicfuscate::optimize::__test_set_fec_kernel_override(mode);
            OverrideGuard
        }
    }
    impl Drop for OverrideGuard {
        fn drop(&mut self) {
            quicfuscate::optimize::__test_set_fec_kernel_override(None);
        }
    }

    let coeff = 0xD37B;
    let src: Vec<u16> = (0..96).map(|i| ((i as u16).wrapping_mul(0x9E37) << 1) ^ 0xBEEF).collect();
    let mut vbmi2_dst = vec![0u16; src.len()];
    let mut scalar_dst = vec![0u16; src.len()];

    {
        let _guard = OverrideGuard::set(Some("avx512vbmi2"));
        vbmi2_dst.fill(0);
        quicfuscate::fec::gf16_mul_slice_selfcheck(coeff, &src, &mut vbmi2_dst);
    }

    {
        let _guard = OverrideGuard::set(Some("ref"));
        scalar_dst.fill(0);
        quicfuscate::fec::gf16_mul_slice_selfcheck(coeff, &src, &mut scalar_dst);
    }

    assert_eq!(vbmi2_dst, scalar_dst, "VBMI2 GF16 multiply must match scalar path");
}

#[test]
fn gf16_slice_dispatch_handles_unequal_lengths_and_tails() {
    let coefficient = 0x7A31;
    for source_len in [0usize, 1, 2, 15, 16, 23, 24, 31, 32, 63, 64, 95, 96] {
        let destination_len = source_len.saturating_sub(3).max(1);
        let source: Vec<u16> =
            (0..source_len).map(|index| (index as u16).wrapping_mul(0x219D) ^ 0xA55A).collect();
        let initial: Vec<u16> = (0..destination_len)
            .map(|index| (index as u16).wrapping_mul(0x1041) ^ 0x5AA5)
            .collect();
        let mut actual = initial.clone();
        let mut expected = initial;
        for index in 0..source.len().min(expected.len()) {
            expected[index] ^= gf16_mul_reference(coefficient, source[index]);
        }

        quicfuscate::fec::gf16_mul_slice_selfcheck(coefficient, &source, &mut actual);
        assert_eq!(actual, expected, "GF16 dispatch mismatch at source_len={source_len}");
    }
}

#[test]
fn string_contains_neon_matches_reference() {
    let hay = "The quick brown fox jumps over the lazy dog";
    let needles =
        ["The", "quick", "brown", "lazy", "dog", "jumps over", "ox jumps", "notfound", ""];
    for needle in needles {
        let accel = qf_cpu::string::string_contains(hay, needle);
        let reference = hay.contains(needle);
        assert_eq!(accel, reference, "contains mismatch for '{needle}'");
    }

    let long_hay = "A".repeat(128) + "needle" + &"B".repeat(64);
    assert!(qf_cpu::string::string_contains(&long_hay, "needle"));
    assert!(!qf_cpu::string::string_contains(&long_hay, "needleC"));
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
