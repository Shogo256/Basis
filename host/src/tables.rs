// SPDX-License-Identifier: AGPL-3.0-only
//! The public tables the kernels read, built once, as rhodium/tables.py
//! builds them. ρ has no array literals, so the twiddles and the
//! butterfly's wiring come in as input spaces. Each is a public constant of
//! FIPS 203; nothing here depends on a secret.

use std::collections::BTreeMap;

const Q: u64 = 3329;
const N: usize = 256;

fn bitrev7(i: usize) -> u64 {
    (i as u8).reverse_bits() as u64 >> 1
}

fn pow_mod(base: u64, mut e: u64) -> u64 {
    let (mut acc, mut b) = (1u64, base % Q);
    while e > 0 {
        if e & 1 == 1 {
            acc = acc * b % Q;
        }
        b = b * b % Q;
        e >>= 1;
    }
    acc
}

fn zeta(i: usize) -> f64 {
    pow_mod(17, bitrev7(i)) as f64
}

/// Every table row by the name a kernel declares it: ZETA0..6, IZETA0..6,
/// PARTNER0..6, UPPER0..6 (one NTT layer's row each), PAIR, ODD, GAMMA.
pub fn rows() -> BTreeMap<String, Vec<f64>> {
    let mut rows = BTreeMap::new();
    for layer in 0..7 {
        // Layer l of the forward NTT has blocks of 2*len cells, len = 128 >> l;
        // Algorithm 9 numbers its ζ from 1, a block at a time.
        let length = 128 >> layer;
        let (mut z, mut partner, mut upper) = (vec![0.0; N], vec![0.0; N], vec![0.0; N]);
        for j in 0..N {
            z[j] = zeta((1 << layer) + j / (2 * length));
            let hi = j % (2 * length) >= length;
            upper[j] = if hi { 1.0 } else { 0.0 };
            partner[j] = if hi { (j - length) as f64 } else { (j + length) as f64 };
        }
        // Algorithm 10 counts down from 127: the inverse layer with blocks of
        // 2*len (len = 2 << layer) has nb = 128 / len blocks and uses indices
        // 2nb - 1 down to nb.
        let ilen = 2 << layer;
        let nb = 128 / ilen;
        let iz: Vec<f64> = (0..N).map(|j| zeta(2 * nb - 1 - j / (2 * ilen))).collect();
        rows.insert(format!("ZETA{layer}"), z);
        rows.insert(format!("IZETA{layer}"), iz);
        rows.insert(format!("PARTNER{layer}"), partner);
        rows.insert(format!("UPPER{layer}"), upper);
    }
    rows.insert("PAIR".to_string(), (0..N).map(|j| (j ^ 1) as f64).collect());
    rows.insert("ODD".to_string(), (0..N).map(|j| (j & 1) as f64).collect());
    rows.insert("GAMMA".to_string(), (0..N).map(|j| pow_mod(17, 2 * bitrev7(j / 2) + 1) as f64).collect());
    rows
}

/// ML-DSA's tables (FIPS 204), as rhodium/dsa_kernels.py builds them: for
/// each of the 8 layers its row of ζ (Algorithm 41's ζ^BitRev8(m), 1753 a
/// 512th root of unity mod q = 8380417), of the inverse's ζ (Algorithm 42's,
/// its sign folded into the upper half's difference), of partners and of
/// halves.
pub fn dsa_rows() -> BTreeMap<String, Vec<f64>> {
    const DQ: u64 = 8380417;
    let pow = |mut b: u64, mut e: u64| {
        let mut acc = 1u64;
        b %= DQ;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc * b % DQ;
            }
            b = b * b % DQ;
            e >>= 1;
        }
        acc
    };
    let zetas: Vec<f64> = (0..N).map(|m| pow(1753, (m as u8).reverse_bits() as u64) as f64).collect();
    let mut rows = BTreeMap::new();
    for layer in 0..8 {
        let length = 128 >> layer;
        let (mut z, mut partner, mut upper) = (vec![0.0; N], vec![0.0; N], vec![0.0; N]);
        for j in 0..N {
            z[j] = zetas[(1 << layer) + j / (2 * length)];
            let hi = j % (2 * length) >= length;
            upper[j] = if hi { 1.0 } else { 0.0 };
            partner[j] = if hi { (j - length) as f64 } else { (j + length) as f64 };
        }
        let ilen = 1 << layer;
        let nb = 128 / ilen;
        let iz: Vec<f64> = (0..N).map(|j| zetas[2 * nb - 1 - j / (2 * ilen)]).collect();
        rows.insert(format!("ZETA{layer}"), z);
        rows.insert(format!("IZETA{layer}"), iz);
        rows.insert(format!("PARTNER{layer}"), partner);
        rows.insert(format!("UPPER{layer}"), upper);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_twiddles_are_those_of_fips_203() {
        // Appendix A: ζ^BitRev7(1) = 17^64 = 1729, and γ_0 = 17. The whole
        // tables are held to rhodium/tables.py in tests/crosscheck.rs.
        let rows = rows();
        assert_eq!(rows["ZETA0"][0], 1729.0);
        assert_eq!(rows["GAMMA"][0], 17.0);
        assert_eq!(rows["GAMMA"][1], 17.0);
        assert_eq!(rows.len(), 31);
    }
}
