//! Extracted SIMD `tests` submodule (TODO-563).

use rand::{rngs::StdRng, Rng, SeedableRng};

fn scalar_encode_quic_varint(mut val: u64, buf: &mut [u8]) -> usize {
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
        _ => {
            debug_assert!(false, "invalid varint encoded length");
            return 0;
        }
    }
    len
}

fn scalar_decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let first = buf[0];
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        _ => {
            debug_assert!(false, "invalid QUIC varint prefix");
            return None;
        }
    };
    if buf.len() < len {
        return None;
    }

    let mut value = (first & 0x3F) as u64;
    for byte in buf.iter().take(len).skip(1) {
        value = (value << 8) | (*byte as u64);
    }
    Some((value, len))
}

#[test]
fn neon_varint_random_parity() {
    let mut rng = StdRng::seed_from_u64(0x0F0E_0D0C_0B0A_0908);
    for _ in 0..1024 {
        let val = rng.random::<u64>() & ((1u64 << 62) - 1);
        let mut buf_scalar = [0u8; 16];
        let mut buf_neon = [0u8; 16];
        let len_scalar = scalar_encode_quic_varint(val, &mut buf_scalar);
        let len_neon = crate::arm_varint::encode_varint_neon(val, &mut buf_neon);
        assert_eq!(len_scalar, len_neon, "encode len mismatch for {val}");
        assert_eq!(&buf_scalar[..len_scalar], &buf_neon[..len_neon]);

        let (dec_scalar, used_scalar) =
            scalar_decode_quic_varint(&buf_scalar[..len_scalar]).expect("scalar decode");
        let (dec_neon, used_neon) =
            crate::arm_varint::decode_varint_neon(&buf_neon[..len_neon]).expect("neon decode");
        assert_eq!(dec_scalar, dec_neon, "decode mismatch for {val}");
        assert_eq!(used_scalar, used_neon, "decode len mismatch for {val}");

        #[cfg(target_feature = "sve2")]
        {
            if crate::FeatureDetector::instance().has_feature(qf_cpu::CpuFeature::SVE2) {
                let mut buf_sve = [0u8; 16];
                let len_sve = crate::arm_varint::encode_varint_sve2(val, &mut buf_sve);
                assert_eq!(len_scalar, len_sve, "SVE2 encode len mismatch for {val}");
                assert_eq!(&buf_scalar[..len_scalar], &buf_sve[..len_sve]);
                let (dec_sve, used_sve) =
                    crate::arm_varint::decode_varint_sve2(&buf_sve[..len_sve])
                        .expect("sve2 decode");
                assert_eq!(dec_scalar, dec_sve, "SVE2 decode mismatch for {val}");
                assert_eq!(used_scalar, used_sve, "SVE2 decode len mismatch for {val}");
            }
        }
    }
}
