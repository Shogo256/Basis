// SPDX-License-Identifier: AGPL-3.0-only
//! Wycheproof's vectors (../third_party/wycheproof) for ChaCha20-Poly1305,
//! ML-KEM and ML-DSA: every test case of every file, held to its result.
//! A valid case is to give the bytes it names; an invalid one is to be
//! refused. An input of a length the crate's types cannot take (a nonce
//! not of 12 bytes, an ML-KEM seed not of 64, an ML-DSA seed not of 32)
//! is refused before any call, and such a case is to be invalid.

use basis::json::Value;
use basis::{aead, encapsulation_key_check, DsaParameterSet, MlDsa, MlKem, ParameterSet};

fn file(name: &str) -> Value {
    let path = format!("{}/../third_party/wycheproof/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    basis::json::parse(&text).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn valid(t: &Value) -> bool {
    match t["result"].as_str() {
        Some("valid") => true,
        Some("invalid") => false,
        other => panic!("tcId {}: result {other:?}", t["tcId"]),
    }
}

/// Every test case of `v` with its group, and their number checked
/// against the file's.
fn cases(v: &Value) -> Vec<(&Value, &Value)> {
    let all: Vec<(&Value, &Value)> =
        v["testGroups"].as_array().unwrap().iter().flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t))).collect();
    assert_eq!(all.len() as u64, v["numberOfTests"].as_u64().unwrap());
    all
}

/// The member `key` of `t` as bytes, or none if it has none.
fn maybe(t: &Value, key: &str) -> Option<Vec<u8>> {
    (t[key] != Value::Null).then(|| hex(&t[key]))
}

#[test]
fn chacha20_poly1305() {
    let v = file("chacha20_poly1305_test");
    let mut refused = 0;
    for (_, t) in cases(&v) {
        let at = format!("tcId {}", t["tcId"]);
        let (msg, aad) = (hex(&t["msg"]), hex(&t["aad"]));
        let sealed = [hex(&t["ct"]), hex(&t["tag"])].concat();
        let (Ok(key), Ok(nonce)) = (<[u8; 32]>::try_from(hex(&t["key"])), <[u8; 12]>::try_from(hex(&t["iv"]))) else {
            assert!(!valid(t), "{at}: a key or nonce the types refuse, in a valid case");
            refused += 1;
            continue;
        };
        let opened = aead::open(&key, &nonce, &sealed, &aad);
        if valid(t) {
            assert_eq!(aead::seal(&key, &nonce, &msg, &aad), sealed, "{at}");
            assert_eq!(opened.map(|m| m.to_vec()), Some(msg), "{at}");
        } else {
            assert!(opened.is_none(), "{at}");
        }
    }
    // The nonces of 0, 8, 11, 13, 14, 16, 20, 24 and 32 bytes.
    assert!(refused > 0);
}

fn kem(bits: u32) -> MlKem {
    MlKem::new(ParameterSet::from_name(&format!("ML-KEM-{bits}")).unwrap()).unwrap()
}

/// d and z out of a 64-byte seed, if it is one.
fn seeds(seed: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let seed: &[u8; 64] = seed.try_into().ok()?;
    Some((seed[..32].try_into().unwrap(), seed[32..].try_into().unwrap()))
}

#[test]
fn ml_kem_key_generation_from_seeds() {
    for bits in [512, 768, 1024] {
        let kem = kem(bits);
        for (_, t) in cases(&file(&format!("mlkem_{bits}_keygen_seed_test"))) {
            let at = format!("ML-KEM-{bits} tcId {}", t["tcId"]);
            assert!(valid(t), "{at}");
            let (d, z) = seeds(&hex(&t["seed"])).unwrap();
            let (ek, dk) = kem.keygen_internal(&d, &z);
            assert_eq!(ek, hex(&t["ek"]), "{at}");
            assert_eq!(*dk, hex(&t["dk"]), "{at}");
        }
    }
}

#[test]
fn ml_kem_decapsulation_of_keys_from_seeds() {
    for bits in [512, 768, 1024] {
        let kem = kem(bits);
        for (_, t) in cases(&file(&format!("mlkem_{bits}_test"))) {
            let at = format!("ML-KEM-{bits} tcId {}", t["tcId"]);
            let Some((d, z)) = seeds(&hex(&t["seed"])) else {
                assert!(!valid(t), "{at}: a seed the types refuse, in a valid case");
                continue;
            };
            let (ek, dk) = kem.keygen_internal(&d, &z);
            if let Some(want) = maybe(t, "ek") {
                assert_eq!(ek, want, "{at}");
            }
            match kem.decaps(&dk, &hex(&t["c"])) {
                Ok(key) => {
                    assert!(valid(t), "{at}: decapsulated");
                    assert_eq!(key.to_vec(), hex(&t["K"]), "{at}");
                }
                Err(_) => assert!(!valid(t), "{at}: refused"),
            }
        }
    }
}

#[test]
fn ml_kem_encapsulation() {
    for bits in [512, 768, 1024] {
        let kem = kem(bits);
        let set = kem.parameter_set();
        for (_, t) in cases(&file(&format!("mlkem_{bits}_encaps_test"))) {
            let at = format!("ML-KEM-{bits} tcId {}", t["tcId"]);
            let ek = hex(&t["ek"]);
            if !encapsulation_key_check(set, &ek) {
                assert!(!valid(t), "{at}: refused");
                assert!(kem.encaps(&ek).is_err(), "{at}");
                continue;
            }
            assert!(valid(t), "{at}: taken");
            let (key, c) = kem.encaps_internal(&ek, &hex(&t["m"]).try_into().unwrap());
            assert_eq!(c, hex(&t["c"]), "{at}");
            assert_eq!(key.to_vec(), hex(&t["K"]), "{at}");
        }
    }
}

#[test]
fn ml_kem_decapsulation_of_expanded_keys() {
    for bits in [512, 768, 1024] {
        let kem = kem(bits);
        for (_, t) in cases(&file(&format!("mlkem_{bits}_semi_expanded_decaps_test"))) {
            let at = format!("ML-KEM-{bits} tcId {}", t["tcId"]);
            match kem.decaps(&hex(&t["dk"]), &hex(&t["c"])) {
                Ok(key) => {
                    assert!(valid(t), "{at}: decapsulated");
                    assert_eq!(key.to_vec(), hex(&t["K"]), "{at}");
                }
                Err(_) => assert!(!valid(t), "{at}: refused"),
            }
        }
    }
}

fn dsa(level: u32) -> MlDsa {
    MlDsa::new(DsaParameterSet::from_name(&format!("ML-DSA-{level}")).unwrap()).unwrap()
}

/// M' of FIPS 204's Algorithm 2: 0, the context's length, it, the message.
fn formatted(msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    [&[0, ctx.len() as u8][..], ctx, msg].concat()
}

/// One signing case under `sk`, and the signature checked under `pk` when
/// there is one.
fn signing(dsa: &MlDsa, sk: &[u8], pk: Option<&[u8]>, t: &Value, at: &str) {
    let ctx = maybe(t, "ctx").unwrap_or_default();
    let rnd: [u8; 32] = maybe(t, "rnd").map_or([0; 32], |r| r.try_into().unwrap());
    let (msg, mu) = (maybe(t, "msg"), maybe(t, "mu").map(|m| <[u8; 64]>::try_from(m).unwrap()));
    if !valid(t) {
        if let Some(msg) = &msg {
            assert!(dsa.sign_deterministic(sk, msg, &ctx).is_err(), "{at}: signed");
        }
        if let Some(mu) = &mu {
            assert!(dsa.sign_mu(sk, mu, &rnd).is_err(), "{at}: signed μ");
        }
        return;
    }
    let sig = hex(&t["sig"]);
    if let Some(msg) = &msg {
        assert!(ctx.len() <= 255, "{at}");
        assert_eq!(dsa.sign_internal(sk, &formatted(msg, &ctx), &rnd).unwrap(), sig, "{at}");
        if rnd == [0; 32] {
            assert_eq!(dsa.sign_deterministic(sk, msg, &ctx).unwrap(), sig, "{at}");
        }
        if let Some(pk) = pk {
            assert!(dsa.verify(pk, msg, &sig, &ctx), "{at}: verified");
        }
    }
    if let Some(mu) = &mu {
        assert_eq!(dsa.sign_mu(sk, mu, &rnd).unwrap(), sig, "{at}: μ");
        if let Some(pk) = pk {
            assert!(dsa.verify_mu(pk, mu, &sig), "{at}: verified μ");
        }
    }
}

#[test]
fn ml_dsa_signing_from_seeds() {
    for level in [44, 65, 87] {
        let dsa = dsa(level);
        for (g, t) in cases(&file(&format!("mldsa_{level}_sign_seed_test"))) {
            let at = format!("ML-DSA-{level} tcId {}", t["tcId"]);
            let Ok(xi) = <[u8; 32]>::try_from(hex(&g["privateSeed"])) else {
                assert!(!valid(t), "{at}: a seed the types refuse, in a valid case");
                continue;
            };
            let (pk, sk) = dsa.keygen_internal(&xi);
            assert_eq!(pk, hex(&g["publicKey"]), "{at}");
            signing(&dsa, &sk, Some(&pk), t, &at);
        }
    }
}

#[test]
fn ml_dsa_signing_with_expanded_keys() {
    for level in [44, 65, 87] {
        let dsa = dsa(level);
        for (g, t) in cases(&file(&format!("mldsa_{level}_sign_noseed_test"))) {
            let at = format!("ML-DSA-{level} tcId {}", t["tcId"]);
            let pk = maybe(g, "publicKey");
            signing(&dsa, &hex(&g["privateKey"]), pk.as_deref(), t, &at);
        }
    }
}

#[test]
fn ml_dsa_verification() {
    for level in [44, 65, 87] {
        let dsa = dsa(level);
        for (g, t) in cases(&file(&format!("mldsa_{level}_verify_test"))) {
            let at = format!("ML-DSA-{level} tcId {}", t["tcId"]);
            let ctx = maybe(t, "ctx").unwrap_or_default();
            let ok = dsa.verify(&hex(&g["publicKey"]), &hex(&t["msg"]), &hex(&t["sig"]), &ctx);
            assert_eq!(ok, valid(t), "{at}");
        }
    }
}
