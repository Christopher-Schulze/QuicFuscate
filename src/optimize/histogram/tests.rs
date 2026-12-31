use super::*;

#[test]
fn test_decay_histogram_half_decay_floors_correctly() {
    let mut bins = vec![100, 201, 50, 1, 0, 999];
    decay_histogram(&mut bins, 0.5);
    assert_eq!(bins, vec![50, 100, 25, 0, 0, 499]);
}

#[test]
fn test_decay_histogram_decay_one_is_noop() {
    let original = vec![10, 20, 30, 40, 50];
    let mut bins = original.clone();
    decay_histogram(&mut bins, 1.0);
    assert_eq!(bins, original);
}

#[test]
fn test_decay_histogram_decay_zero_clears_all() {
    let mut bins = vec![100, 200, 300, u64::MAX];
    decay_histogram(&mut bins, 0.0);
    assert_eq!(bins, vec![0, 0, 0, 0]);
}

#[test]
fn test_decay_histogram_negative_decay_clamps_to_zero() {
    let mut bins = vec![42, 99];
    decay_histogram(&mut bins, -5.0);
    assert_eq!(bins, vec![0, 0]);
}

#[test]
fn test_decay_histogram_above_one_clamps_to_noop() {
    let original = vec![7, 13, 255];
    let mut bins = original.clone();
    decay_histogram(&mut bins, 2.5);
    assert_eq!(bins, original);
}

#[test]
fn test_decay_histogram_empty_slice() {
    let mut bins: Vec<u64> = Vec::new();
    decay_histogram(&mut bins, 0.5);
    assert!(bins.is_empty());
}

#[test]
fn test_decay_histogram_single_element() {
    let mut bins = vec![7];
    decay_histogram(&mut bins, 0.9);
    assert_eq!(bins, vec![6]);
}

#[test]
fn test_decay_histogram_large_vector_consistency() {
    for len in [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33] {
        let mut bins: Vec<u64> = (1..=len as u64).collect();
        let mut expected = bins.clone();
        let decay = 0.75;
        for bin in &mut expected {
            *bin = ((*bin as f64) * decay).floor() as u64;
        }
        decay_histogram(&mut bins, decay);
        assert_eq!(bins, expected, "mismatch at len={len}");
    }
}

#[test]
fn test_decay_histogram_matches_scalar_across_u64_range() {
    let original = vec![
        0,
        1,
        u32::MAX as u64,
        1u64 << 32,
        (1u64 << 53) - 1,
        1u64 << 53,
        (1u64 << 53) + 1,
        (1u64 << 63) - 1,
        1u64 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];

    for decay in [0.5, 0.75, f64::from_bits(1.0f64.to_bits() - 1)] {
        let expected: Vec<u64> =
            original.iter().map(|&bin| ((bin as f64) * decay).floor() as u64).collect();
        let mut actual = original.clone();
        decay_histogram(&mut actual, decay);
        assert_eq!(actual, expected, "mismatch for decay={decay}");
    }
}

#[test]
fn test_jsd_identical_distributions_is_zero() {
    let bins = vec![25, 25, 25, 25];
    let target = vec![0.25, 0.25, 0.25, 0.25];
    let jsd = jensen_shannon_divergence(&bins, 100, &target);
    assert!(jsd.abs() < 1e-6, "JSD of identical distributions should be ~0, got {jsd}");
}

#[test]
fn test_jsd_completely_different_distributions() {
    let bins = vec![1000, 0, 0, 0];
    let target = vec![0.25, 0.25, 0.25, 0.25];
    let jsd = jensen_shannon_divergence(&bins, 1000, &target);
    assert!(jsd > 0.0, "JSD of different distributions must be > 0");
    assert!(jsd <= 0.7, "JSD must be <= ln(2), got {jsd}");
}

#[test]
fn test_jsd_empty_bins_returns_zero() {
    let bins: Vec<u64> = Vec::new();
    let target: Vec<f64> = Vec::new();
    assert_eq!(jensen_shannon_divergence(&bins, 0, &target), 0.0);
}

#[test]
fn test_jsd_zero_total_returns_zero() {
    let bins = vec![0, 0, 0];
    let target = vec![0.33, 0.33, 0.34];
    assert_eq!(jensen_shannon_divergence(&bins, 0, &target), 0.0);
}

#[test]
fn test_jsd_mismatched_lengths_uses_minimum() {
    let bins = vec![50, 50];
    let target = vec![0.5, 0.5, 0.0, 0.0];
    let jsd = jensen_shannon_divergence(&bins, 100, &target);
    assert!(jsd.abs() < 1e-6, "JSD of matching 2-bin dists should be ~0, got {jsd}");
}

#[test]
fn test_scalar_jsd_symmetry_property() {
    let bins_a = vec![60, 30, 10];
    let target_a = vec![0.1, 0.3, 0.6];
    let jsd_forward = scalar_jensen_shannon(&bins_a, 100, &target_a);
    let bins_b = vec![10, 30, 60];
    let target_b = vec![0.6, 0.3, 0.1];
    let jsd_reverse = scalar_jensen_shannon(&bins_b, 100, &target_b);
    assert!(
        (jsd_forward - jsd_reverse).abs() < 1e-10,
        "JSD must be symmetric: forward={jsd_forward}, reverse={jsd_reverse}"
    );
}
