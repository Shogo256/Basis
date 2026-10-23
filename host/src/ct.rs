// SPDX-License-Identifier: AGPL-3.0-only
//! Comparison and selection that take the same time whatever the values:
//! differences gathered with OR over every byte, choices made with masks.
//! `black_box` keeps the optimiser from turning the gathered value or the
//! mask back into an early exit or a branch.

use std::hint::black_box;

/// Whether `a` and `b` are equal, having read every byte of both. The
/// lengths are public.
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    black_box(d) == 0
}

/// `b` where `choose_b`, else `a`, byte by byte, without a branch on the
/// choice.
pub fn select(a: &[u8], b: &[u8], choose_b: bool, out: &mut [u8]) {
    assert!(a.len() == b.len() && b.len() == out.len());
    let mask = black_box(0u8.wrapping_sub(choose_b as u8));
    for i in 0..out.len() {
        out[i] = a[i] ^ (mask & (a[i] ^ b[i]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_unequal_and_selected() {
        assert!(eq(b"abc", b"abc"));
        assert!(!eq(b"abc", b"abd"));
        assert!(!eq(b"abc", b"ab"));
        let mut o = [0u8; 3];
        select(b"abc", b"xyz", false, &mut o);
        assert_eq!(&o, b"abc");
        select(b"abc", b"xyz", true, &mut o);
        assert_eq!(&o, b"xyz");
    }
}
