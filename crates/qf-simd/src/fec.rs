//! Berlekamp-Massey over GF(2^8) for the Wiedemann solver.

/// GF(256) multiply in the FEC codec field `0x11D`.
///
/// Berlekamp-Massey must not reduce with the AES polynomial `0x11B`: the FEC wire contract is
/// `0x11D`, so a polynomial derived in the AES field is meaningless for the system the Wiedemann
/// solver is trying to solve.
#[inline]
fn gf_mul_byte_fec(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let mut left = a;
    let mut right = b;
    while right != 0 {
        if right & 1 != 0 {
            result ^= left;
        }
        let carry = left & 0x80;
        left <<= 1;
        if carry != 0 {
            left ^= 0x1D;
        }
        right >>= 1;
    }
    result
}

/// Multiplicative inverse in the FEC codec field `0x11D` via Fermat's little theorem.
#[inline]
fn gf_inv_fec(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut result = a;
    for _ in 0..253 {
        result = gf_mul_byte_fec(result, a);
    }
    result
}

/// Berlekamp-Massey over GF(256): shortest linear recurrence for `syndrome[..len]`.
///
/// Returns the connection polynomial `C` with `C[0] == 1` and degree equal to the recurrence
/// length `L`, satisfying
///
/// ```text
/// XOR_{j=0..L} C[j] * s[i-j] == 0   for every i in L..len
/// ```
///
/// Returns an empty polynomial when `len` exceeds the supplied syndrome.
pub fn berlekamp_massey_gf256(syndrome: &[u8], len: usize) -> Vec<u8> {
    if len > syndrome.len() {
        return Vec::new();
    }
    let Some(storage_len) = len.checked_add(1) else {
        return Vec::new();
    };

    // `current` is the polynomial under construction, `previous` the last one that shortened the
    // recurrence, `shift` how many steps back that was, and `discrepancy_at_shift` the
    // discrepancy observed when it was saved.
    let mut current = vec![0u8; storage_len];
    current[0] = 1;
    let mut previous = vec![0u8; storage_len];
    previous[0] = 1;

    let mut recurrence_len = 0usize;
    let mut shift = 1usize;
    let mut discrepancy_at_shift = 1u8;

    for i in 0..len {
        let mut discrepancy = syndrome[i];
        for j in 1..=recurrence_len.min(i) {
            discrepancy ^= gf_mul_byte_fec(current[j], syndrome[i - j]);
        }

        if discrepancy == 0 {
            shift += 1;
            continue;
        }

        let factor = gf_mul_byte_fec(discrepancy, gf_inv_fec(discrepancy_at_shift));
        let saved = current.clone();
        for j in 0..storage_len.saturating_sub(shift) {
            current[j + shift] ^= gf_mul_byte_fec(factor, previous[j]);
        }

        if 2 * recurrence_len <= i {
            recurrence_len = i + 1 - recurrence_len;
            previous = saved;
            discrepancy_at_shift = discrepancy;
            shift = 1;
        } else {
            shift += 1;
        }
    }

    current.truncate(recurrence_len + 1);
    current
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The returned polynomial must annihilate its own input, which is the property the
    /// Wiedemann solver relies on.
    #[test]
    fn connection_polynomial_annihilates_the_sequence() {
        for len in [1usize, 2, 31, 48, 63, 64, 65, 127, 128] {
            let sequence: Vec<u8> =
                (0..len).map(|index| (index as u8).wrapping_mul(37).wrapping_add(11)).collect();
            let polynomial = berlekamp_massey_gf256(&sequence, len);
            assert_eq!(polynomial[0], 1, "length {len}");
            for i in polynomial.len() - 1..len {
                let residual = polynomial.iter().enumerate().fold(0u8, |sum, (j, &coefficient)| {
                    sum ^ gf_mul_byte_fec(coefficient, sequence[i - j])
                });
                assert_eq!(residual, 0, "length {len}, position {i}");
            }
        }
    }

    #[test]
    fn periodic_sequence_yields_the_shortest_recurrence() {
        let sequence = [0xfd, 0x30, 0xaa, 0x0d, 0xfd, 0x30, 0xaa, 0x0d];
        assert_eq!(berlekamp_massey_gf256(&sequence, sequence.len()), [1, 0, 0, 0, 1]);
    }

    #[test]
    fn overlong_lengths_are_rejected() {
        let sequence = [1u8, 2, 3];
        for len in [sequence.len() + 1, usize::MAX] {
            assert!(berlekamp_massey_gf256(&sequence, len).is_empty());
        }
    }
}
