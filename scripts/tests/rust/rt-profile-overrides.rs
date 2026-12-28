#![cfg(feature = "rust-tests")]

use std::sync::Mutex;

use quicfuscate::optimize::{self, CpuProfile};

static OVERRIDE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(target_arch = "x86_64")]
#[test]
fn compress_classify_sse2_matches_scalar() {
    let _guard = OVERRIDE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut rng = fastrand::Rng::with_seed(0x5A11_0C0D);
    let bytes: Vec<u8> = (0..8192).map(|_| rng.u8(..)).collect();

    optimize::clear_profile_override_for_tests();
    assert!(optimize::set_profile_override_for_tests(CpuProfile::Scalar));
    let scalar = qf_cpu::compression::classify(&bytes);

    assert!(optimize::set_profile_override_for_tests(CpuProfile::X86_P0a));
    let simd = qf_cpu::compression::classify(&bytes);

    optimize::clear_profile_override_for_tests();
    assert_eq!(scalar.len, simd.len);
    assert_eq!(scalar.ascii_printable, simd.ascii_printable);
    assert_eq!(scalar.newline, simd.newline);
    assert_eq!(scalar.carriage_return, simd.carriage_return);
    assert_eq!(scalar.tab, simd.tab);
    assert_eq!(scalar.nulls, simd.nulls);
    assert_eq!(scalar.high_bytes, simd.high_bytes);
}

#[cfg(target_arch = "aarch64")]
#[test]
fn compress_classify_neon_matches_scalar() {
    let _guard = OVERRIDE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut rng = fastrand::Rng::with_seed(0x5A11_0C0D);
    let bytes: Vec<u8> = (0..8192).map(|_| rng.u8(..)).collect();

    optimize::clear_profile_override_for_tests();
    assert!(optimize::set_profile_override_for_tests(CpuProfile::Scalar));
    let scalar = qf_cpu::compression::classify(&bytes);

    assert!(optimize::set_profile_override_for_tests(CpuProfile::ARM_A0));
    let simd = qf_cpu::compression::classify(&bytes);

    optimize::clear_profile_override_for_tests();
    assert_eq!(scalar.len, simd.len);
    assert_eq!(scalar.ascii_printable, simd.ascii_printable);
    assert_eq!(scalar.newline, simd.newline);
    assert_eq!(scalar.carriage_return, simd.carriage_return);
    assert_eq!(scalar.tab, simd.tab);
    assert_eq!(scalar.nulls, simd.nulls);
    assert_eq!(scalar.high_bytes, simd.high_bytes);
}
