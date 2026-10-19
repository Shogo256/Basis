// SPDX-License-Identifier: AGPL-3.0-only
//! ML-DSA on the Rust host against NIST's ACVP vectors for FIPS 204, every
//! case, byte for byte, as tests/test_dsa_host.py holds the Python host.

use rhodium::{DsaParameterSet, MlDsa, PreHash};

fn groups(name: &str) -> Vec<serde_json::Value> {
    let path = format!("{}/../vectors/acvp/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v["testGroups"].as_array().unwrap().clone()
}

fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn dsa(g: &serde_json::Value) -> MlDsa {
    MlDsa::new(DsaParameterSet::from_name(g["parameterSet"].as_str().unwrap()).unwrap()).unwrap()
}

/// M' of Algorithm 2 for a pure external case, formatted here so that the
/// case's own rnd can be used (the library's sign takes rnd itself).
fn external(t: &serde_json::Value) -> Vec<u8> {
    let ctx = hex(&t["context"]);
    let mut out = vec![0u8, ctx.len() as u8];
    out.extend_from_slice(&ctx);
    out.extend_from_slice(&hex(&t["message"]));
    out
}

#[test]
fn key_generation() {
    let mut n = 0;
    for g in groups("ML-DSA-keyGen-FIPS204") {
        let d = dsa(&g);
        for t in g["tests"].as_array().unwrap() {
            let (pk, sk) = d.keygen_internal(&hex(&t["seed"]).try_into().unwrap());
            assert_eq!(pk, hex(&t["pk"]), "{} {}", g["parameterSet"], t["tcId"]);
            assert_eq!(*sk, hex(&t["sk"]), "{} {}", g["parameterSet"], t["tcId"]);
            n += 1;
        }
    }
    assert_eq!(n, 75);
}

#[test]
fn signing() {
    let mut n = 0;
    for g in groups("ML-DSA-sigGen-FIPS204") {
        let d = dsa(&g);
        let deterministic = g["deterministic"] == true;
        for t in g["tests"].as_array().unwrap() {
            let at = format!("group {} case {}", g["tgId"], t["tcId"]);
            let sk = hex(&t["sk"]);
            let rnd: [u8; 32] = if deterministic { [0; 32] } else { hex(&t["rnd"]).try_into().unwrap() };
            let sig = if g["signatureInterface"] == "internal" {
                if g["externalMu"] == true {
                    d.sign_mu(&sk, &hex(&t["mu"]).try_into().unwrap(), &rnd).unwrap()
                } else {
                    d.sign_internal(&sk, &hex(&t["message"]), &rnd).unwrap()
                }
            } else if g["preHash"] == "pure" {
                d.sign_internal(&sk, &external(t), &rnd).unwrap()
            } else {
                let ph = PreHash::from_name(t["hashAlg"].as_str().unwrap()).unwrap();
                if deterministic {
                    d.sign_prehashed(&sk, &hex(&t["message"]), &hex(&t["context"]), ph, true).unwrap()
                } else {
                    // Hedged with ACVP's rnd: M' formatted here as Algorithm 4 does.
                    let ctx = hex(&t["context"]);
                    let digest = prehash(ph, &hex(&t["message"]));
                    let mut mp = vec![1u8, ctx.len() as u8];
                    mp.extend_from_slice(&ctx);
                    mp.extend_from_slice(&oid(ph));
                    mp.extend_from_slice(&digest);
                    d.sign_internal(&sk, &mp, &rnd).unwrap()
                }
            };
            assert_eq!(sig, hex(&t["signature"]), "{at}");
            n += 1;
        }
    }
    assert_eq!(n, 360);
}

#[test]
fn verification() {
    let mut n = 0;
    for g in groups("ML-DSA-sigVer-FIPS204") {
        let d = dsa(&g);
        for t in g["tests"].as_array().unwrap() {
            let at = format!("group {} case {} ({})", g["tgId"], t["tcId"], t["reason"]);
            let (pk, sig) = (hex(&t["pk"]), hex(&t["signature"]));
            let ok = if g["signatureInterface"] == "internal" {
                if g["externalMu"] == true {
                    d.verify_mu(&pk, &hex(&t["mu"]).try_into().unwrap(), &sig)
                } else {
                    d.verify_internal(&pk, &hex(&t["message"]), &sig)
                }
            } else if g["preHash"] == "pure" {
                d.verify(&pk, &hex(&t["message"]), &sig, &hex(&t["context"]))
            } else {
                let ph = PreHash::from_name(t["hashAlg"].as_str().unwrap()).unwrap();
                d.verify_prehashed(&pk, &hex(&t["message"]), &sig, &hex(&t["context"]), ph)
            };
            assert_eq!(ok, t["testPassed"] == true, "{at}");
            n += 1;
        }
    }
    assert_eq!(n, 180);
}

#[test]
fn a_round_trip_on_fresh_randomness() {
    for p in DsaParameterSet::ALL {
        let d = MlDsa::new(p).unwrap();
        let (pk, sk) = d.keygen().unwrap();
        assert_eq!((pk.len(), sk.len()), (p.public_key_len(), p.secret_key_len()));
        let sig = d.sign(&sk, b"Rhodium", b"ctx").unwrap();
        assert_eq!(sig.len(), p.signature_len());
        assert!(d.verify(&pk, b"Rhodium", &sig, b"ctx"));
        assert!(!d.verify(&pk, b"Rhodium!", &sig, b"ctx"));
        assert!(!d.verify(&pk, b"Rhodium", &sig, b"ctz"));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!d.verify(&pk, b"Rhodium", &bad, b"ctx"));
        for ph in PreHash::ALL {
            let sig = d.sign_prehashed(&sk, b"Rhodium", b"", ph, false).unwrap();
            assert!(d.verify_prehashed(&pk, b"Rhodium", &sig, b"", ph), "{ph:?}");
            assert!(!d.verify(&pk, b"Rhodium", &sig, b""), "{ph:?}");
        }
        assert!(d.sign(&sk, b"m", &[0u8; 256]).is_err());
        assert!(d.sign(&sk[1..], b"m", b"").is_err());
        d.zeroize();
        assert!(d.verify(&pk, b"Rhodium", &d.sign_deterministic(&sk, b"Rhodium", b"").unwrap(), b""));
    }
}

/// The digest and OID of Algorithm 4, written out here independently of the
/// library for the hedged pre-hashed cases (the library takes rnd itself).
fn prehash(ph: PreHash, m: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let shake = |n: usize, s128: bool| {
        let mut out = vec![0u8; n];
        if s128 {
            let mut x = sha3::Shake128::default();
            x.update(m);
            x.finalize_xof().read(&mut out);
        } else {
            let mut x = sha3::Shake256::default();
            x.update(m);
            x.finalize_xof().read(&mut out);
        }
        out
    };
    match ph.name() {
        "SHA2-224" => sha2::Sha224::digest(m).to_vec(),
        "SHA2-256" => sha2::Sha256::digest(m).to_vec(),
        "SHA2-384" => sha2::Sha384::digest(m).to_vec(),
        "SHA2-512" => sha2::Sha512::digest(m).to_vec(),
        "SHA2-512/224" => sha2::Sha512_224::digest(m).to_vec(),
        "SHA2-512/256" => sha2::Sha512_256::digest(m).to_vec(),
        "SHA3-224" => sha3::Sha3_224::digest(m).to_vec(),
        "SHA3-256" => sha3::Sha3_256::digest(m).to_vec(),
        "SHA3-384" => sha3::Sha3_384::digest(m).to_vec(),
        "SHA3-512" => sha3::Sha3_512::digest(m).to_vec(),
        "SHAKE-128" => shake(32, true),
        _ => shake(64, false),
    }
}

fn oid(ph: PreHash) -> Vec<u8> {
    let last = match ph.name() {
        "SHA2-256" => 1,
        "SHA2-384" => 2,
        "SHA2-512" => 3,
        "SHA2-224" => 4,
        "SHA2-512/224" => 5,
        "SHA2-512/256" => 6,
        "SHA3-224" => 7,
        "SHA3-256" => 8,
        "SHA3-384" => 9,
        "SHA3-512" => 10,
        "SHAKE-128" => 11,
        _ => 12,
    };
    vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last]
}
