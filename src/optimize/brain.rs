//! SIMD acceleration for the Brain histogram decay and Jensen-Shannon divergence.

mod histogram;

pub use histogram::{decay_histogram, jensen_shannon_divergence};

#[cfg(test)]
fn scalar_jensen_shannon(bins: &[u64], total: u64, target: &[f64]) -> f64 {
    histogram::scalar_jensen_shannon(bins, total, target)
}

#[cfg(all(feature = "simd-selfcheck", target_arch = "x86_64"))]
pub use histogram::{
    __test_decay_histogram_avx2, __test_decay_histogram_avx512, __test_decay_histogram_sse41,
    __test_jensen_shannon_avx2, __test_jensen_shannon_avx512, __test_jensen_shannon_sse41,
};

#[cfg(test)]
mod tests;
