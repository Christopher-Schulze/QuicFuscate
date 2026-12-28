//! Extracted SIMD `tests_dispatched` submodule (TODO-563).

use super::*;

// ===================== GF(2^4) operations =====================

#[test]
fn gf4_mul_identity_and_zero() {
    // GF(2^4) multiply by 1 preserves nibbles, multiply by 0 zeroes
    let input = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    let mut dst_one = [0u8; 8];
    let mut dst_zero = [0xFFu8; 8];
    galois::gf4_mul(&input, 1, &mut dst_one);
    galois::gf4_mul(&input, 0, &mut dst_zero);
    assert_eq!(dst_one, input, "gf4 multiply by 1 should be identity");
    assert_eq!(dst_zero, [0u8; 8], "gf4 multiply by 0 should be zero");
}

#[test]
fn gf4_mul_xor_matches_separate_multiply_and_xor() {
    let input = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    let initial = [0xA5, 0x5A, 0xC3, 0x3C, 0x96, 0x69, 0xF0, 0x0F];
    let mut product = [0u8; 8];
    let mut fused = initial;
    galois::gf4_mul(&input, 7, &mut product);
    galois::gf4_mul_xor(&input, 7, &mut fused);

    for index in 0..initial.len() {
        assert_eq!(fused[index], initial[index] ^ product[index]);
    }
}

// ===================== Transport QUIC varint encode/decode =====================

#[test]
fn quic_varint_roundtrip_1byte() {
    // 1-byte encoding: values 0..63
    for val in [0u64, 1, 37, 63] {
        let mut buf = [0u8; 8];
        let encoded_len = transport::encode_varint(val, &mut buf);
        assert_eq!(encoded_len, 1, "value {val} should encode in 1 byte");
        let (decoded, consumed) =
            transport::decode_varint(&buf[..encoded_len]).expect("decode failed");
        assert_eq!(decoded, val, "roundtrip mismatch for {val}");
        assert_eq!(consumed, 1);
    }
}

#[test]
fn quic_varint_roundtrip_2byte() {
    // 2-byte encoding: values 64..16383
    for val in [64u64, 255, 1000, 16383] {
        let mut buf = [0u8; 8];
        let encoded_len = transport::encode_varint(val, &mut buf);
        assert_eq!(encoded_len, 2, "value {val} should encode in 2 bytes");
        let (decoded, consumed) =
            transport::decode_varint(&buf[..encoded_len]).expect("decode failed");
        assert_eq!(decoded, val, "roundtrip mismatch for {val}");
        assert_eq!(consumed, 2);
    }
}

#[test]
fn quic_varint_roundtrip_4byte() {
    // 4-byte encoding: values 16384..1073741823
    for val in [16384u64, 100_000, 1_073_741_823] {
        let mut buf = [0u8; 8];
        let encoded_len = transport::encode_varint(val, &mut buf);
        assert_eq!(encoded_len, 4, "value {val} should encode in 4 bytes");
        let (decoded, consumed) =
            transport::decode_varint(&buf[..encoded_len]).expect("decode failed");
        assert_eq!(decoded, val, "roundtrip mismatch for {val}");
        assert_eq!(consumed, 4);
    }
}

#[test]
fn quic_varint_roundtrip_8byte() {
    // 8-byte encoding: values 1073741824..(2^62 - 1)
    for val in [1_073_741_824u64, (1u64 << 62) - 1] {
        let mut buf = [0u8; 8];
        let encoded_len = transport::encode_varint(val, &mut buf);
        assert_eq!(encoded_len, 8, "value {val} should encode in 8 bytes");
        let (decoded, consumed) =
            transport::decode_varint(&buf[..encoded_len]).expect("decode failed");
        assert_eq!(decoded, val, "roundtrip mismatch for {val}");
        assert_eq!(consumed, 8);
    }
}

#[test]
fn quic_varint_decode_empty_returns_none() {
    assert!(transport::decode_varint(&[]).is_none());
}
