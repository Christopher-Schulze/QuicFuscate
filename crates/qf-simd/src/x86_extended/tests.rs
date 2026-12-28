use super::*;
use crate::qpack;
use std::is_x86_feature_detected;

const SAMPLES: &[&[u8]] = &[
    b"",
    b"quicfuscate",
    b"THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG",
    b"content-type: application/json\r\nacceptable: */*\r\n",
];

fn report_simd_skip(test: &str, required: &str) {
    eprintln!("SIMD_SKIP test={test} required={required}");
}

#[test]
fn qpack_avx2_matches_scalar() {
    if !is_x86_feature_detected!("avx2") {
        report_simd_skip("qpack_avx2_matches_scalar", "avx2");
        return;
    }

    let mut all_symbols_storage = vec![0xAA];
    all_symbols_storage.extend(0..=u8::MAX);
    let all_symbols = &all_symbols_storage[1..];

    for sample in SAMPLES.iter().copied().chain(std::iter::once(all_symbols)) {
        let mut scalar_buf = vec![0u8; qpack::huff_estimate_len(sample) + 8];
        let scalar_len = qpack::huff_encode_into(sample, &mut scalar_buf);
        scalar_buf.truncate(scalar_len);

        let mut avx_buf = vec![0u8; scalar_len + 8];
        let avx_len = unsafe { qpack_encode_avx2(sample, &mut avx_buf) };
        avx_buf.truncate(avx_len);

        assert_eq!(scalar_buf, avx_buf);

        let mut decode_buf = vec![0u8; sample.len() + 8];
        let decoded = qpack::huff_decode_into(&avx_buf, &mut decode_buf).unwrap();
        assert_eq!(&decode_buf[..decoded], sample);
    }
}
