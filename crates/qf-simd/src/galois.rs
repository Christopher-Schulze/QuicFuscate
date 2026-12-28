//! Extracted SIMD `galois` submodule (TODO-563).

use super::*;

// =========================================================================
// GF(2^4) - 4x less computation for low-loss scenarios (<5%)
// =========================================================================

/// GF(2^4) multiplication - 4x faster than GF(2^8) for low loss
/// Uses polynomial x^4 + x + 1 (0x13 reduction)
#[inline(always)]
pub fn gf4_mul(a: &[u8], b: u8, dst: &mut [u8]) {
    let features = FeatureDetector::instance();
    let b_lo = b & 0x0F;

    // SAFETY: Each branch is guarded by a runtime feature check matching
    // the callee's `#[target_feature]`. Callees clamp to `a.len().min(dst.len())`
    // internally and only read/write within those bounds.
    #[cfg(target_arch = "x86_64")]
    {
        if features.features_full().simd_dispatch_matrix().avx2 {
            unsafe { gf4_mul_avx2(a, b_lo, dst) };
            qf_telemetry::FEC_AVX2_OPS.inc();
            return;
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        if features.features_full().neon {
            unsafe { gf4_mul_neon(a, b_lo, dst) };
            qf_telemetry::FEC_NEON_OPS.inc();
            return;
        }
    }

    gf4_mul_scalar(a, b_lo, dst)
}

/// Multiply packed GF(2^4) nibbles and XOR the result into `dst`.
#[inline(always)]
pub fn gf4_mul_xor(a: &[u8], b: u8, dst: &mut [u8]) {
    let features = FeatureDetector::instance();
    let b_lo = b & 0x0F;

    #[cfg(target_arch = "x86_64")]
    {
        if features.features_full().simd_dispatch_matrix().avx2 {
            unsafe { gf4_mul_xor_avx2(a, b_lo, dst) };
            qf_telemetry::FEC_AVX2_OPS.inc();
            return;
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        if features.features_full().neon {
            unsafe { gf4_mul_xor_neon(a, b_lo, dst) };
            qf_telemetry::FEC_NEON_OPS.inc();
            return;
        }
    }

    gf4_mul_xor_scalar(a, b_lo, dst)
}

/// Scalar GF(2^4) multiplication
#[inline]
fn gf4_mul_scalar(a: &[u8], b: u8, dst: &mut [u8]) {
    let len = a.len().min(dst.len());
    let table = &GF4_MUL_TABLE[(b & 0x0F) as usize];
    for i in 0..len {
        let a_lo = a[i] & 0x0F;
        let a_hi = (a[i] >> 4) & 0x0F;
        let r_lo = table[a_lo as usize];
        let r_hi = table[a_hi as usize];
        dst[i] = r_lo | (r_hi << 4);
    }
}

#[inline]
fn gf4_mul_xor_scalar(a: &[u8], b: u8, dst: &mut [u8]) {
    let len = a.len().min(dst.len());
    let table = &GF4_MUL_TABLE[(b & 0x0F) as usize];
    for i in 0..len {
        let byte = a[i];
        dst[i] ^= table[(byte & 0x0F) as usize] | (table[(byte >> 4) as usize] << 4);
    }
}

const fn build_gf4_table() -> [[u8; 16]; 16] {
    let mut table = [[0u8; 16]; 16];
    let mut b = 0;
    while b < 16 {
        let mut a = 0;
        while a < 16 {
            table[b][a] = gf4_mul_byte_const(a as u8, b as u8);
            a += 1;
        }
        b += 1;
    }
    table
}

const GF4_MUL_TABLE: [[u8; 16]; 16] = build_gf4_table();

/// Single GF(2^4) byte multiply with reduction x^4+x+1
#[inline(always)]
const fn gf4_mul_byte_const(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let mut aa = a & 0x0F;
    let mut bb = b & 0x0F;

    let mut bit = 0;
    while bit < 4 {
        if bb & 1 != 0 {
            result ^= aa;
        }
        let hi_bit = aa & 0x08;
        aa <<= 1;
        if hi_bit != 0 {
            aa ^= 0x03; // Reduce by x^4+x+1 (low 4 bits)
        }
        aa &= 0x0F;
        bb >>= 1;
        bit += 1;
    }
    result & 0x0F
}

/// AVX2 GF(2^4) multiplication using table lookup
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
/// # Safety
///
/// The caller must provide AVX2 support, valid immutable `a`, and writable
/// non-overlapping `dst` storage. Vector accesses are bounded by the shared
/// minimum length and the scalar tail handles the remainder.
unsafe fn gf4_mul_avx2(a: &[u8], b: u8, dst: &mut [u8]) {
    use std::arch::x86_64::*;

    let len = a.len().min(dst.len());

    let table = &GF4_MUL_TABLE[(b & 0x0F) as usize];
    let lut = _mm256_broadcastsi128_si256(_mm_loadu_si128(table.as_ptr() as *const _));
    let mask_lo = _mm256_set1_epi8(0x0F);

    let mut i = 0;
    while i + 32 <= len {
        let v = _mm256_loadu_si256(a.as_ptr().add(i) as *const _);

        // Extract low and high nibbles
        let lo = _mm256_and_si256(v, mask_lo);
        let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask_lo);

        // Table lookup for both nibbles
        let r_lo = _mm256_shuffle_epi8(lut, lo);
        let r_hi = _mm256_shuffle_epi8(lut, hi);

        // Combine: r_lo | (r_hi << 4)
        let result = _mm256_or_si256(r_lo, _mm256_slli_epi16(r_hi, 4));

        // Mask to keep only valid nibbles
        let masked = _mm256_and_si256(result, _mm256_set1_epi8(0xFF_u8 as i8));
        _mm256_storeu_si256(dst.as_mut_ptr().add(i) as *mut _, masked);
        i += 32;
    }

    // Tail
    if i < len {
        gf4_mul_scalar(&a[i..], b, &mut dst[i..]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
/// # Safety
///
/// The caller must provide AVX2 support, valid immutable `a`, and writable
/// non-overlapping `dst` storage. Vector reads and writes are bounded by the
/// shared minimum length.
unsafe fn gf4_mul_xor_avx2(a: &[u8], b: u8, dst: &mut [u8]) {
    use std::arch::x86_64::*;

    let len = a.len().min(dst.len());
    let table = &GF4_MUL_TABLE[(b & 0x0F) as usize];
    let lut = _mm256_broadcastsi128_si256(_mm_loadu_si128(table.as_ptr() as *const _));
    let mask_lo = _mm256_set1_epi8(0x0F);
    let mut i = 0;
    while i + 32 <= len {
        let source = _mm256_loadu_si256(a.as_ptr().add(i) as *const _);
        let current = _mm256_loadu_si256(dst.as_ptr().add(i) as *const _);
        let lo = _mm256_and_si256(source, mask_lo);
        let hi = _mm256_and_si256(_mm256_srli_epi16(source, 4), mask_lo);
        let product = _mm256_or_si256(
            _mm256_shuffle_epi8(lut, lo),
            _mm256_slli_epi16(_mm256_shuffle_epi8(lut, hi), 4),
        );
        _mm256_storeu_si256(dst.as_mut_ptr().add(i) as *mut _, _mm256_xor_si256(current, product));
        i += 32;
    }
    if i < len {
        gf4_mul_xor_scalar(&a[i..], b, &mut dst[i..]);
    }
}

/// NEON GF(2^4) multiplication
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
/// # Safety
///
/// The caller must provide AArch64 NEON support, valid immutable `a`, and
/// writable non-overlapping `dst` storage. Vector accesses are bounded by the
/// shared minimum length and the scalar tail handles the remainder.
unsafe fn gf4_mul_neon(a: &[u8], b: u8, dst: &mut [u8]) {
    use ::core::arch::aarch64::*;

    let len = a.len().min(dst.len());

    let table = &GF4_MUL_TABLE[(b & 0x0F) as usize];
    let lut = vld1q_u8(table.as_ptr());
    let mask_lo = vdupq_n_u8(0x0F);

    let mut i = 0;
    while i + 16 <= len {
        let v = vld1q_u8(a.as_ptr().add(i));

        // Extract nibbles
        let lo = vandq_u8(v, mask_lo);
        let hi = vandq_u8(vshrq_n_u8(v, 4), mask_lo);

        // Table lookup
        let r_lo = vqtbl1q_u8(lut, lo);
        let r_hi = vqtbl1q_u8(lut, hi);

        // Combine
        let result = vorrq_u8(r_lo, vshlq_n_u8(r_hi, 4));
        vst1q_u8(dst.as_mut_ptr().add(i), result);
        i += 16;
    }

    // Tail
    if i < len {
        gf4_mul_scalar(&a[i..], b, &mut dst[i..]);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
/// # Safety
///
/// The caller must provide AArch64 NEON support, valid immutable `a`, and
/// writable non-overlapping `dst` storage. Vector reads and writes are bounded
/// by the shared minimum length.
unsafe fn gf4_mul_xor_neon(a: &[u8], b: u8, dst: &mut [u8]) {
    use ::core::arch::aarch64::*;

    let len = a.len().min(dst.len());
    let table = &GF4_MUL_TABLE[(b & 0x0F) as usize];
    let lut = vld1q_u8(table.as_ptr());
    let mask_lo = vdupq_n_u8(0x0F);
    let mut i = 0;
    while i + 16 <= len {
        let source = vld1q_u8(a.as_ptr().add(i));
        let current = vld1q_u8(dst.as_ptr().add(i));
        let lo = vandq_u8(source, mask_lo);
        let hi = vandq_u8(vshrq_n_u8(source, 4), mask_lo);
        let product = vorrq_u8(vqtbl1q_u8(lut, lo), vshlq_n_u8(vqtbl1q_u8(lut, hi), 4));
        vst1q_u8(dst.as_mut_ptr().add(i), veorq_u8(current, product));
        i += 16;
    }
    if i < len {
        gf4_mul_xor_scalar(&a[i..], b, &mut dst[i..]);
    }
}
