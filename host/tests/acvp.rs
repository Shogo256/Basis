// SPDX-License-Identifier: AGPL-3.0-only
//! Layer 2 for the Rust host: NIST's ACVP vectors for FIPS 203
//! (../third_party/acvp), every test case of every parameter set, byte for
//! byte, as tests/test_kat.py holds the Python host to them.

use basis::{decapsulation_key_check, encapsulation_key_check, MlKem, ParameterSet};

fn groups(name: &str) -> Vec<basis::json::Value> {
    let path = format!("{}/../third_party/acvp/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let v: basis::json::Value = basis::json::parse(&text).unwrap();
    v["testGroups"].as_array().unwrap().to_vec()
}

fn hex(v: &basis::json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn set(g: &basis::json::Value) -> ParameterSet {
    ParameterSet::from_name(g["parameterSet"].as_str().unwrap()).unwrap()
}

fn seed(v: &basis::json::Value) -> [u8; 32] {
    hex(v).try_into().unwrap()
}

#[test]
fn key_generation() {
    let mut n = 0;
    for g in groups("ML-KEM-keyGen-FIPS203") {
        let kem = MlKem::new(set(&g)).unwrap();
        for t in g["tests"].as_array().unwrap() {
            let (ek, dk) = kem.keygen_internal(&seed(&t["d"]), &seed(&t["z"]));
            assert_eq!(ek, hex(&t["ek"]), "{} {}", g["parameterSet"], t["tcId"]);
            assert_eq!(*dk, hex(&t["dk"]), "{} {}", g["parameterSet"], t["tcId"]);
            n += 1;
        }
    }
    assert_eq!(n, 75);
}

#[test]
fn encapsulation_and_decapsulation() {
    let (mut enc, mut dec) = (0, 0);
    for g in groups("ML-KEM-encapDecap-FIPS203") {
        let kem = MlKem::new(set(&g)).unwrap();
        for t in g["tests"].as_array().unwrap() {
            let at = format!("{} {} {}", g["parameterSet"], g["function"], t["tcId"]);
            match g["function"].as_str().unwrap() {
                "encapsulation" => {
                    let (key, c) = kem.encaps_internal(&hex(&t["ek"]), &seed(&t["m"]));
                    assert_eq!(c, hex(&t["c"]), "{at}");
                    assert_eq!(key.to_vec(), hex(&t["k"]), "{at}");
                    enc += 1;
                }
                "decapsulation" => {
                    // Through the checked entry point: the vectors' keys and
                    // ciphertexts are well formed, some ciphertexts invalid.
                    let key = kem.decaps(&hex(&t["dk"]), &hex(&t["c"])).unwrap();
                    assert_eq!(key.to_vec(), hex(&t["k"]), "{at}");
                    dec += 1;
                }
                _ => {}
            }
        }
    }
    assert_eq!((enc, dec), (75, 30));
}

#[test]
fn the_input_checks() {
    let mut n = 0;
    for g in groups("ML-KEM-encapDecap-FIPS203") {
        let p = set(&g);
        for t in g["tests"].as_array().unwrap() {
            let passed = t["testPassed"].as_bool();
            match g["function"].as_str().unwrap() {
                "encapsulationKeyCheck" => {
                    assert_eq!(Some(encapsulation_key_check(p, &hex(&t["ek"]))), passed, "{}", t["tcId"]);
                    n += 1;
                }
                "decapsulationKeyCheck" => {
                    assert_eq!(Some(decapsulation_key_check(p, &hex(&t["dk"]))), passed, "{}", t["tcId"]);
                    n += 1;
                }
                _ => {}
            }
        }
    }
    assert_eq!(n, 60);
}

#[test]
fn a_round_trip_on_fresh_randomness() {
    for p in ParameterSet::ALL {
        let kem = MlKem::new(p).unwrap();
        let (ek, dk) = kem.keygen().unwrap();
        assert_eq!((ek.len(), dk.len()), (p.encapsulation_key_len(), p.decapsulation_key_len()));
        let (key, c) = kem.encaps(&ek).unwrap();
        assert_eq!(c.len(), p.ciphertext_len());
        assert_eq!(*kem.decaps(&dk, &c).unwrap(), *key);
        // A flipped bit is rejected implicitly: another key, no error.
        let mut bad = c.clone();
        bad[7] ^= 0x10;
        assert_ne!(*kem.decaps(&dk, &bad).unwrap(), *key);
        // Inputs of the wrong length are refused.
        assert!(kem.decaps(&dk, &c[1..]).is_err());
        assert!(kem.encaps(&ek[1..]).is_err());
        kem.zeroize();
        assert_eq!(*kem.decaps(&dk, &c).unwrap(), *key, "the kernels work after zeroize");
    }
}
