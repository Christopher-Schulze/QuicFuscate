//! Extracted SIMD `x86_extended` submodule (TODO-563).

/// QPACK Huffman encoding with AVX2
#[target_feature(enable = "avx2")]
/// # Safety
///
/// The caller must execute this function only when AVX2 is available on the
/// current CPU. `input` must be a valid initialized immutable slice and
/// `output` must be a valid writable slice. The slices must not alias in a way
/// that violates Rust's exclusive access rules.
pub(super) unsafe fn qpack_encode_avx2(input: &[u8], output: &mut [u8]) -> usize {
    use crate::qpack::{HUFF_CODES, HUFF_LENS};
    use std::arch::x86_64::*;

    let codes_ptr = HUFF_CODES.as_ptr() as *const i32;
    let mut acc: u128 = 0;
    let mut bits: usize = 0;
    let mut written: usize = 0;
    let mut i = 0usize;

    while i + 8 <= input.len() {
        let chunk = _mm_loadl_epi64(input.as_ptr().add(i) as *const __m128i);
        let idx_vec = _mm256_cvtepu8_epi32(chunk);
        let code_vec = _mm256_i32gather_epi32(codes_ptr, idx_vec, 4);

        let mut idx_arr = [0i32; 8];
        let mut code_arr = [0i32; 8];
        _mm256_storeu_si256(idx_arr.as_mut_ptr() as *mut __m256i, idx_vec);
        _mm256_storeu_si256(code_arr.as_mut_ptr() as *mut __m256i, code_vec);

        for lane in 0..8 {
            let sym = idx_arr[lane] as usize;
            let code = code_arr[lane] as u32 as u128;
            let clen = HUFF_LENS[sym] as usize;

            if bits + clen > 120 {
                while bits >= 8 {
                    let shift = bits - 8;
                    let byte = ((acc >> shift) & 0xff) as u8;
                    if written >= output.len() {
                        return written;
                    }
                    output[written] = byte;
                    written += 1;
                    bits -= 8;
                    acc &= (1u128 << shift) - 1;
                }
            }

            acc = (acc << clen) | code;
            bits += clen;

            while bits >= 8 {
                let shift = bits - 8;
                let byte = ((acc >> shift) & 0xff) as u8;
                if written >= output.len() {
                    return written;
                }
                output[written] = byte;
                written += 1;
                bits -= 8;
                acc &= (1u128 << shift) - 1;
            }
        }

        i += 8;
    }

    while i < input.len() {
        let sym = input[i] as usize;
        let code = HUFF_CODES[sym] as u128;
        let clen = HUFF_LENS[sym] as usize;

        if bits + clen > 120 {
            while bits >= 8 {
                let shift = bits - 8;
                let byte = ((acc >> shift) & 0xff) as u8;
                if written >= output.len() {
                    return written;
                }
                output[written] = byte;
                written += 1;
                bits -= 8;
                acc &= (1u128 << shift) - 1;
            }
        }

        acc = (acc << clen) | code;
        bits += clen;

        while bits >= 8 {
            let shift = bits - 8;
            let byte = ((acc >> shift) & 0xff) as u8;
            if written >= output.len() {
                return written;
            }
            output[written] = byte;
            written += 1;
            bits -= 8;
            acc &= (1u128 << shift) - 1;
        }
        i += 1;
    }

    if bits > 0 {
        if written >= output.len() {
            return written;
        }
        let pad_mask = (1u128 << (8 - bits)) - 1;
        let byte = ((acc << (8 - bits)) | pad_mask) as u8;
        output[written] = byte;
        written += 1;
    }

    written
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests;
