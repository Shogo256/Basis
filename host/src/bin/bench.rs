// SPDX-License-Identifier: AGPL-3.0-only
//! KeyGen, Encaps and Decaps of each ML-KEM parameter set, and KeyGen, Sign
//! and Verify of each ML-DSA one, on one thread: the best and the median of
//! `rounds` batches of `per` calls, per call. ChaCha20-Poly1305's seal and
//! open of 64 KiB, in bytes per second. Then Encaps-768 on 1, 2, 4, ...
//! threads at once: calls per second in all.
//!
//!     bench [ROUNDS [PER]]

use std::time::Instant;

use basis::{aead, DsaParameterSet, MlDsa, MlKem, ParameterSet};

fn timed(rounds: usize, per: usize, mut f: impl FnMut()) -> (f64, f64) {
    for _ in 0..per {
        f();
    }
    let mut each: Vec<f64> = (0..rounds)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..per {
                f();
            }
            t.elapsed().as_secs_f64() / per as f64
        })
        .collect();
    each.sort_by(f64::total_cmp);
    (each[0], each[rounds / 2])
}

fn main() {
    let args: Vec<usize> = std::env::args().skip(1).map(|a| a.parse().expect("bench [ROUNDS [PER]]")).collect();
    let (rounds, per) = (args.first().copied().unwrap_or(20), args.get(1).copied().unwrap_or(200));
    println!("best / median of {rounds} x {per} calls, one thread");
    for p in ParameterSet::ALL {
        let kem = MlKem::new(p).unwrap();
        let (ek, dk) = kem.keygen().unwrap();
        let (_, c) = kem.encaps(&ek).unwrap();
        let k = timed(rounds, per, || drop(kem.keygen().unwrap()));
        let e = timed(rounds, per, || drop(kem.encaps(&ek).unwrap()));
        let d = timed(rounds, per, || drop(kem.decaps(&dk, &c).unwrap()));
        let us = |(b, m): (f64, f64)| format!("{:.1} / {:.1} us", b * 1e6, m * 1e6);
        println!("{:<12} KeyGen {:<18} Encaps {:<18} Decaps {}", p.name(), us(k), us(e), us(d));
    }

    // Signing takes as many rounds as its candidates need: a tenth of the
    // calls per batch, each signing a message of its own.
    let per_dsa = (per / 10).max(1);
    for p in DsaParameterSet::ALL {
        let dsa = MlDsa::new(p).unwrap();
        let (pk, sk) = dsa.keygen().unwrap();
        let sig = dsa.sign(&sk, b"Basis", b"").unwrap();
        let mut n = 0u64;
        let k = timed(rounds, per_dsa, || drop(dsa.keygen().unwrap()));
        let s = timed(rounds, per_dsa, || {
            n += 1;
            drop(dsa.sign(&sk, &n.to_le_bytes(), b"").unwrap())
        });
        let v = timed(rounds, per_dsa, || assert!(dsa.verify(&pk, b"Basis", &sig, b"")));
        let us = |(b, m): (f64, f64)| format!("{:.1} / {:.1} us", b * 1e6, m * 1e6);
        println!("{:<12} KeyGen {:<18} Sign {:<20} Verify {}", p.name(), us(k), us(s), us(v));
    }

    // A tenth of the calls per batch here too: each call is 64 KiB.
    let (key, nonce, msg) = ([7u8; 32], [9u8; 12], vec![0u8; 1 << 16]);
    let sealed = aead::seal(&key, &nonce, &msg, b"");
    let s = timed(rounds, per_dsa, || drop(aead::seal(&key, &nonce, &msg, b"")));
    let o = timed(rounds, per_dsa, || drop(aead::open(&key, &nonce, &sealed, b"").unwrap()));
    let mbs = |(b, m): (f64, f64)| format!("{:.0} / {:.0} MB/s", msg.len() as f64 / b / 1e6, msg.len() as f64 / m / 1e6);
    println!("ChaCha20-Poly1305, 64 KiB: seal {:<20} open {}", mbs(s), mbs(o));

    let kem = MlKem::new(ParameterSet::MlKem768).unwrap();
    let (ek, _) = kem.keygen().unwrap();
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let calls = 2000;
    let mut threads = 1;
    println!("Encaps-768, {calls} calls a thread, threads at once");
    while threads <= cpus {
        let t = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    for _ in 0..calls {
                        drop(kem.encaps(&ek).unwrap());
                    }
                });
            }
        });
        let rate = (threads * calls) as f64 / t.elapsed().as_secs_f64();
        println!("  {threads} thread(s): {rate:.0} calls/s");
        threads *= 2;
    }
}
