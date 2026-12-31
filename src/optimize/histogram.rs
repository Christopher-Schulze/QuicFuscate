//! SIMD acceleration for the controller histogram decay and Jensen-Shannon divergence.

mod kernels;

pub use kernels::{decay_histogram, jensen_shannon_divergence};

#[cfg(test)]
fn scalar_jensen_shannon(bins: &[u64], total: u64, target: &[f64]) -> f64 {
    kernels::scalar_jensen_shannon(bins, total, target)
}

#[cfg(all(feature = "simd-selfcheck", target_arch = "x86_64"))]
pub use kernels::{
    __test_decay_histogram_avx2, __test_decay_histogram_avx512, __test_decay_histogram_sse41,
    __test_jensen_shannon_avx2, __test_jensen_shannon_avx512, __test_jensen_shannon_sse41,
};

#[cfg(test)]
mod tests;
