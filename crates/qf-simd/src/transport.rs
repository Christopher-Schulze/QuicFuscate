//! Extracted SIMD `transport` submodule (TODO-563).

use super::quic_varint_len_prefix;
#[cfg(target_arch = "aarch64")]
use super::FeatureDetector;

/// Encode QUIC variable-length integer into buf; returns bytes used.
/// Encoding per RFC 9000: 00=1 byte (6 bits), 01=2 bytes (14 bits),
/// 10=4 bytes (30 bits), 11=8 bytes (62 bits). Big-endian.
#[inline(always)]
pub fn encode_varint(val: u64, buf: &mut [u8]) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        let full = FeatureDetector::instance().features_full();
        if full.sve2 {
            #[cfg(target_feature = "sve2")]
            {
                return crate::arm_varint::encode_varint_sve2(val, buf);
            }
        }
        if full.neon {
            #[cfg(target_feature = "neon")]
            {
                return crate::arm_varint::encode_varint_neon(val, buf);
            }
        }
    }

    encode_varint_scalar(val, buf)
}

#[inline(always)]
fn encode_varint_scalar(val: u64, buf: &mut [u8]) -> usize {
    let (len, prefix) = match quic_varint_len_prefix(val) {
        Some(lp) => lp,
        None => return 0,
    };

    if buf.len() < len {
        return 0;
    }

    let mut bytes = val.to_be_bytes();
    let start = 8 - len;
    bytes[start] = (bytes[start] & 0x3F) | (prefix << 6);
    buf[..len].copy_from_slice(&bytes[start..start + len]);
    len
}

/// Decode QUIC variable-length integer; returns (value, bytes used).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let full = FeatureDetector::instance().features_full();

    if full.sve2 {
        #[cfg(target_feature = "sve2")]
        {
            return crate::arm_varint::decode_varint_sve2(buf);
        }
    }

    if full.neon {
        #[cfg(target_feature = "neon")]
        {
            return crate::arm_varint::decode_varint_neon(buf);
        }
    }

    decode_varint_scalar(buf)
}

/// Decode QUIC variable-length integer on non-AArch64 targets.
#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    decode_varint_scalar(buf)
}

#[inline(always)]
fn decode_varint_scalar(buf: &[u8]) -> Option<(u64, usize)> {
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
