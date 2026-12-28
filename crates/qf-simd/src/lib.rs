//! Runtime-dispatched SIMD kernels for QUIC varints, ACK ranges, STREAM headers, QPACK Huffman
//! coding, and GF(2^4) FEC arithmetic, plus the scalar Berlekamp-Massey solver. Target-specific
//! implementations are gated by architecture, compiler target features, and runtime capability.

#![cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    allow(unused_imports, unused_variables)
)]
pub use qf_cpu::{CpuFeature, CpuFeatures, CpuProfile, FeatureDetector};

#[inline(always)]
fn quic_varint_len_prefix(value: u64) -> Option<(usize, u8)> {
    if value < (1u64 << 6) {
        Some((1, 0))
    } else if value < (1u64 << 14) {
        Some((2, 1))
    } else if value < (1u64 << 30) {
        Some((4, 2))
    } else if value < (1u64 << 62) {
        Some((8, 3))
    } else {
        None
    }
}

// ARM NEON-optimized varint module
#[cfg(target_arch = "aarch64")]
#[doc(hidden)]
pub mod arm_stream;
#[cfg(target_arch = "aarch64")]
mod arm_varint;
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub mod x86_ack;

/// Canonicalize ACK block ranges using AVX2 SIMD. Test-only entry point (x86_64).
#[cfg(all(target_arch = "x86_64", any(test, feature = "rust-tests")))]
#[inline(always)]
pub fn canonical_ack_blocks_avx2_for_rust_tests(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    if !FeatureDetector::instance().features_full().simd_dispatch_matrix().avx2 {
        return x86_ack::canonical_ack_blocks_scalar(ranges);
    }
    // SAFETY:
    // - this rust-tests hook is compiled only on x86_64
    // - the callee is a retained parity helper that operates purely on the
    //   provided slice and returns owned output
    // - no raw pointers escape this wrapper and no additional aliasing or
    //   lifetime assumptions are introduced here
    x86_ack::canonical_ack_blocks_avx2(ranges)
}

/// Canonicalize ACK block ranges using AVX-512 SIMD. Test-only entry point (x86_64).
#[cfg(all(target_arch = "x86_64", any(test, feature = "rust-tests")))]
#[inline(always)]
pub fn canonical_ack_blocks_avx512_for_rust_tests(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    if !FeatureDetector::instance().features_full().simd_dispatch_matrix().avx512_ack {
        return x86_ack::canonical_ack_blocks_scalar(ranges);
    }
    // SAFETY:
    // - this rust-tests hook is compiled only on x86_64
    // - the underlying helper is retained parity machinery over a borrowed
    //   slice and does not expose raw-pointer ownership outside the call
    // - target-feature preconditions stay encapsulated in the internal helper
    x86_ack::canonical_ack_blocks_avx512(ranges)
}

// ============================================================================
// ARM QPACK IMPLEMENTATION
// ============================================================================
#[cfg(target_arch = "aarch64")]
pub mod arm;

// ============================================================================
// GALOIS FIELD OPERATIONS - For FEC
// ============================================================================

/// GF(2^4) multiply kernels for FEC encoding and decoding.
pub mod galois;

// ============================================================================
// QPACK HELPERS - Public wrapper for Huffman encode with runtime dispatch
// ============================================================================

pub mod qpack;

// ============================================================================
// FEC SPECIFIC - Berlekamp-Massey
// ============================================================================

/// Scalar Berlekamp-Massey for the Wiedemann solver.
pub mod fec;

// =========================================================================
// TRANSPORT HELPERS - QUIC varint encode/decode (wrappers for transport)
// =========================================================================

/// QUIC variable-length integer encode/decode with SIMD acceleration.
pub mod transport;

// ============================================================================
// X86 QPACK IMPLEMENTATION
// ============================================================================

#[cfg(target_arch = "x86_64")]
mod x86_extended;

#[cfg(all(test, target_arch = "aarch64"))]
mod tests_arm;

// ----------------------------------------------------------------------------
// Tests (platform-independent) - dispatched API correctness
// ----------------------------------------------------------------------------
#[cfg(test)]
mod tests_dispatched;

// ----------------------------------------------------------------------------
// Tests (aarch64 only) - NEON varint parity
// ----------------------------------------------------------------------------
#[cfg(all(test, target_arch = "aarch64"))]
mod tests;
