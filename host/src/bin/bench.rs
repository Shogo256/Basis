// SPDX-License-Identifier: AGPL-3.0-only
//! KeyGen, Encaps and Decaps of each parameter set on one thread: the best
//! and the median of `rounds` batches of `per` calls, per call. Then
//! Encaps-768 on 1, 2, 4, ... threads at once: calls per second in all.
//!
//!     bench [ROUNDS [PER]]

use std::time::Instant;

use rhodium::{MlKem, ParameterSet};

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
