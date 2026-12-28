//! Extracted SIMD `arm` submodule (TODO-563).

#[inline(always)]
pub(crate) fn qpack_encode_neon(input: &[u8], output: &mut [u8]) -> usize {
    // SAFETY: NEON is baseline on aarch64. The impl uses NEON intrinsics to
    // expand bytes into u32 indices for Huffman table lookup, then accumulates
    // bits into a u128 accumulator. Output bounds are checked on each byte write.
    unsafe { qpack_encode_neon_impl(input, output) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
/// # Safety
///
/// The caller must provide AArch64 NEON support, valid immutable `input`, and
/// writable `output` storage. The slices must not overlap; each output write is
/// checked against `output.len()`.
unsafe fn qpack_encode_neon_impl(input: &[u8], output: &mut [u8]) -> usize {
    use crate::qpack::{HUFF_CODES, HUFF_LENS};
    use core::arch::aarch64::{
        uint32x4_t, uint8x8_t, vget_high_u16, vget_low_u16, vld1_u8, vmovl_u16, vmovl_u8, vst1q_u32,
    };

    let mut acc: u128 = 0;
    let mut bits: usize = 0;
    let mut written: usize = 0;
    let mut i = 0usize;
    let mut lanes = [0u32; 8];

    while i + 8 <= input.len() {
        let ptr = input.as_ptr().add(i);
        let chunk: uint8x8_t = vld1_u8(ptr);
        let expanded = vmovl_u8(chunk);
        let lower: uint32x4_t = vmovl_u16(vget_low_u16(expanded));
        let upper: uint32x4_t = vmovl_u16(vget_high_u16(expanded));
        vst1q_u32(lanes.as_mut_ptr(), lower);
        vst1q_u32(lanes.as_mut_ptr().add(4), upper);

        for &sym_u16 in lanes.iter() {
            let sym = sym_u16 as usize;
            let code = HUFF_CODES[sym] as u128;
            let clen = HUFF_LENS[sym] as usize;

            if bits + clen > 120 {
                while bits >= 8 {
                    let shift = bits - 8;
                    if written >= output.len() {
                        return written;
                    }
                    let byte = ((acc >> shift) & 0xff) as u8;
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
                if written >= output.len() {
                    return written;
                }
                let byte = ((acc >> shift) & 0xff) as u8;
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
        let clen = crate::qpack::HUFF_LENS[sym] as usize;

        if bits + clen > 120 {
            while bits >= 8 {
                let shift = bits - 8;
                if written >= output.len() {
                    return written;
                }
                let byte = ((acc >> shift) & 0xff) as u8;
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
            if written >= output.len() {
                return written;
            }
            let byte = ((acc >> shift) & 0xff) as u8;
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
