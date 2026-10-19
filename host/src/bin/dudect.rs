// SPDX-License-Identifier: AGPL-3.0-only
//! Layer 5 for the Rust host: does decapsulation take a time that depends
//! on its secrets? A dudect-style test, as ct/dudect.py runs on the kernels:
//! two classes of input in a random order, the inputs of a batch of 64 calls
//! written ahead in one pass, every call timed alone with rdtscp, Welch's t
//! on all the measurements and on those below the 50th ... 99th percentile.
//! The test fails when any |t| reaches 4.5.
//!
//! - `rejection`: one key; class 0 a fixed valid ciphertext, class 1 random
//!   ciphertexts, which re-encrypt to something else and are rejected
//!   implicitly. The two paths of the Fujisaki-Okamoto check must take the
//!   same time.
//! - `key`: class 0 a fixed key and its ciphertext, class 1 one of 256
//!   other keys, each with a ciphertext of its own. The other keys share
//!   the fixed key's matrix seed ρ and differ in their secrets (σ, so s
//!   and e, and z): Â is sampled by rejection from ρ in a time that
//!   depends on ρ, which is public and allowed to (§6 of the spec).
//! - `matrix`: as `key`, but the other keys are wholly fresh, ρ included;
//!   not run by default. It shows that dependence on the public ρ, and
//!   that the test sees a difference of a few thousand cycles.
//!
//! `--same` runs A/A: class 1 gets class 0's input, which shows the t this
//! machine and this loop give when nothing differs.
//!
//! The preparation does the same work for both classes: every call's slot
//! receives the fixed input and the other one, and a mask picks between
//! them (ct/dudect.c found that preparing class 1 alone, with more work,
//! made its calls measure slower afterwards).
//!
//!     dudect [--n N] [--same] [rejection|key|matrix ...]
//!
//! x86-64 only (rdtscp).

use std::hint::black_box;

use std::arch::x86_64::{__rdtscp, _mm_lfence};

use rhodium::{MlKem, ParameterSet};

const BATCH: usize = 64;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |v: &[f64]| {
        let n = v.len() as f64;
        let mean = v.iter().sum::<f64>() / n;
        let var = v.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1.0);
        (mean, var, n)
    };
    let ((ma, va, na), (mb, vb, nb)) = (stats(a), stats(b));
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// Writes a call's key and ciphertext for its class.
type Inputs<'a> = dyn FnMut(u8, &mut [u8], &mut [u8]) + 'a;

/// `dst` = `fixed` where `keep`, else `other`, byte by byte with a mask.
fn pick(dst: &mut [u8], fixed: &[u8], other: &[u8], keep: bool) {
    let mask = 0u8.wrapping_sub(u8::from(keep));
    for ((d, f), o) in dst.iter_mut().zip(fixed).zip(other) {
        *d = (f & mask) | (o & !mask);
    }
}

/// Time one decapsulation per class in `classes`, in order; `inputs`
/// writes each call's key and ciphertext, a batch ahead.
fn measure(kem: &MlKem, classes: &[u8], inputs: &mut Inputs, dk_len: usize, ct_len: usize) -> Vec<f64> {
    let n = classes.len();
    let mut cycles = vec![0f64; n];
    let mut dks = vec![vec![0u8; dk_len]; BATCH];
    let mut cts = vec![vec![0u8; ct_len]; BATCH];
    let mut aux = 0u32;
    for start in (0..n).step_by(BATCH) {
        let end = (start + BATCH).min(n);
        for i in start..end {
            inputs(classes[i], &mut dks[i - start], &mut cts[i - start]);
        }
        for i in start..end {
            let (dk, ct) = (&dks[i - start], &cts[i - start]);
            // SAFETY: rdtscp and lfence exist on every x86-64 this runs on.
            unsafe {
                _mm_lfence();
                let t0 = __rdtscp(&mut aux);
                black_box(kem.decaps(black_box(dk), black_box(ct)).unwrap());
                let t1 = __rdtscp(&mut aux);
                _mm_lfence();
                cycles[i] = (t1 - t0) as f64;
            }
        }
    }
    cycles
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut n = 100_000usize;
    let mut same = false;
    let mut tests = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--n" => n = it.next().and_then(|v| v.parse().ok()).expect("--n N"),
            "--same" => same = true,
            "rejection" | "key" | "matrix" => tests.push(a.clone()),
            _ => panic!("dudect [--n N] [--same] [rejection|key|matrix ...]"),
        }
    }
    if tests.is_empty() {
        tests = vec!["rejection".to_string(), "key".to_string()];
    }
    let p = ParameterSet::MlKem768;
    let kem = MlKem::new(p).unwrap();
    let mut seed = [0u8; 8];
    getrandom::getrandom(&mut seed).unwrap();
    let mut rng = Rng(u64::from_le_bytes(seed) | 1);
    let classes: Vec<u8> = (0..n).map(|_| (rng.next() & 1) as u8).collect();
    let seed32 = |r: &mut Rng| -> [u8; 32] {
        let mut s = [0u8; 32];
        for chunk in s.chunks_mut(8) {
            chunk.copy_from_slice(&r.next().to_le_bytes());
        }
        s
    };
    let rho = seed32(&mut rng);
    let (ek, dk) = kem.keygen_from_seeds(&rho, &seed32(&mut rng), &seed32(&mut rng));
    let (_, ct) = kem.encaps(&ek).unwrap();
    let mut failed = false;
    for test in &tests {
        let cycles = match test.as_str() {
            "rejection" => {
                let mut r = Rng(rng.next() | 1);
                let mut random = vec![0u8; ct.len()];
                let mut inputs = |class: u8, d: &mut [u8], c: &mut [u8]| {
                    d.copy_from_slice(&dk);
                    for b in random.iter_mut() {
                        *b = r.next() as u8;
                    }
                    pick(c, &ct, &random, class == 0 || same);
                };
                measure(&kem, &classes, &mut inputs, dk.len(), ct.len())
            }
            _ => {
                let others: Vec<(Vec<u8>, Vec<u8>)> = (0..256)
                    .map(|_| {
                        let (e, d) = if test == "key" {
                            kem.keygen_from_seeds(&rho, &seed32(&mut rng), &seed32(&mut rng))
                        } else {
                            kem.keygen().unwrap()
                        };
                        let (_, c) = kem.encaps(&e).unwrap();
                        (d.to_vec(), c)
                    })
                    .collect();
                let mut r = Rng(rng.next() | 1);
                let mut inputs = |class: u8, d: &mut [u8], c: &mut [u8]| {
                    let other = &others[(r.next() % 256) as usize];
                    let keep = class == 0 || same;
                    pick(d, &dk, &other.0, keep);
                    pick(c, &ct, &other.1, keep);
                };
                measure(&kem, &classes, &mut inputs, dk.len(), ct.len())
            }
        };
        let a: Vec<f64> = cycles.iter().zip(&classes).filter(|(_, c)| **c == 0).map(|(x, _)| *x).collect();
        let b: Vec<f64> = cycles.iter().zip(&classes).filter(|(_, c)| **c == 1).map(|(x, _)| *x).collect();
        let mut sorted = cycles.clone();
        sorted.sort_by(f64::total_cmp);
        let mut ts = vec![("all".to_string(), welch(&a, &b))];
        for pct in [50, 75, 90, 95, 99] {
            let cut = sorted[(sorted.len() - 1) * pct / 100];
            let below = |v: &[f64]| v.iter().copied().filter(|x| *x < cut).collect::<Vec<f64>>();
            ts.push((format!("<p{pct}"), welch(&below(&a), &below(&b))));
        }
        let worst = ts.iter().map(|(_, t)| t.abs()).fold(0.0, f64::max);
        let median = |v: &[f64]| {
            let mut s = v.to_vec();
            s.sort_by(f64::total_cmp);
            s[s.len() / 2]
        };
        let verdict = if worst < 4.5 { "pass" } else { "FAIL" };
        let detail: Vec<String> = ts.iter().map(|(k, t)| format!("{k} {t:+.2}")).collect();
        println!(
            "decaps {} {test}{}: {verdict}, max |t| {worst:.2} over {n} calls (median cycles class 0 {:.0}, class 1 {:.0}; t: {})",
            p.name(),
            if same { " (A/A)" } else { "" },
            median(&a),
            median(&b),
            detail.join(", ")
        );
        failed |= worst >= 4.5;
    }
    std::process::exit(if failed { 1 } else { 0 });
}
