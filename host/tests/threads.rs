// SPDX-License-Identifier: AGPL-3.0-only
//! The host on ordinary threads: eight at once, each with the stack a
//! thread is given by default, each running ACVP cases of every parameter
//! set over and over. The kernels are reentrant, so no call waits on
//! another, and their frames fit a default stack.

use basis::{DsaParameterSet, Kernels, MlDsa, MlKem, ParameterSet};

fn hex(v: &basis::json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn every_kernel_is_reentrant() {
    let kernels = Kernels::bundled().unwrap();
    let names: Vec<&str> = kernels.names().collect();
    // ML-KEM's 30 and ML-DSA's 56.
    assert_eq!(names.len(), 86);
    for name in names {
        assert!(kernels.get(name).reentrant(), "{name}");
    }
}

#[test]
fn eight_threads_at_once_get_what_one_gets() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../third_party/acvp/ML-KEM-encapDecap-FIPS203.json");
    let v: basis::json::Value = basis::json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    // (parameter set, ek, m, c, k): the encapsulation cases of all three sets.
    let mut cases = Vec::new();
    for g in v["testGroups"].as_array().unwrap() {
        if g["function"] == "encapsulation" {
            let p = ParameterSet::from_name(g["parameterSet"].as_str().unwrap()).unwrap();
            for t in g["tests"].as_array().unwrap() {
                cases.push((p, hex(&t["ek"]), hex(&t["m"]), hex(&t["c"]), hex(&t["k"]), hex(&t["dk"])));
            }
        }
    }
    assert_eq!(cases.len(), 75);
    std::thread::scope(|s| {
        for t in 0..8 {
            let cases = &cases;
            // Default stack: no stack_size.
            s.spawn(move || {
                for round in 0..4 {
                    for (i, (p, ek, m, c, k, dk)) in cases.iter().enumerate() {
                        if (i + t + round) % 2 == 1 {
                            continue;
                        }
                        let kem = MlKem::new(*p).unwrap();
                        let (key, ct) = kem.encaps_internal(ek, m[..].try_into().unwrap());
                        assert_eq!(&ct, c, "thread {t} case {i}");
                        assert_eq!(&key[..], &k[..], "thread {t} case {i}");
                        assert_eq!(&kem.decaps(dk, &ct).unwrap()[..], &k[..], "thread {t} case {i}");
                    }
                }
            });
        }
    });
}

#[test]
fn eight_threads_sign_and_verify_at_once() {
    std::thread::scope(|s| {
        for t in 0..8 {
            s.spawn(move || {
                let p = DsaParameterSet::ALL[t % 3];
                let d = MlDsa::new(p).unwrap();
                let xi = [t as u8; 32];
                let (pk, sk) = d.keygen_internal(&xi);
                for round in 0..6u8 {
                    let m = [round, t as u8];
                    let sig = d.sign_deterministic(&sk, &m, b"").unwrap();
                    assert!(d.verify(&pk, &m, &sig, b""), "thread {t} round {round}");
                    // The same as a call alone gives, one thread at a time.
                    assert_eq!(sig, MlDsa::new(p).unwrap().sign_deterministic(&sk, &m, b"").unwrap());
                }
            });
        }
    });
}
