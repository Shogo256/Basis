// SPDX-License-Identifier: AGPL-3.0-only
//! A second oracle, as tests/test_openssl.py: OpenSSL's own ML-KEM (3.5 or
//! newer), which shares nothing with this code. Keys from the same (d, z),
//! ciphertexts from the same m, and the implicit-rejection key of a
//! tampered ciphertext agree byte for byte; the seeds are fresh each run.
//! Skipped when no such openssl is on the path.

use std::path::Path;
use std::process::Command;

use rhodium::{MlKem, ParameterSet};

const CASES: usize = 8;

fn openssl(args: &[&str]) -> String {
    let out = Command::new("openssl").args(args).output().expect("openssl runs");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn has_mlkem() -> bool {
    Command::new("openssl")
        .args(["list", "-kem-algorithms"])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("ML-KEM-768"))
}

/// The hex blocks of `openssl pkey -text`, by label (seed, dk, ek).
fn sections(text: &str) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut found: std::collections::BTreeMap<String, String> = Default::default();
    let mut label: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if !line.starts_with(' ') && trimmed.ends_with(':') && trimmed[..trimmed.len() - 1].chars().all(|c| c.is_ascii_lowercase()) {
            let l = trimmed[..trimmed.len() - 1].to_string();
            found.insert(l.clone(), String::new());
            label = Some(l);
        } else if let Some(l) = &label {
            if line.starts_with(' ') && !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
                found.get_mut(l).unwrap().push_str(&trimmed.replace(':', ""));
            }
        }
    }
    found.into_iter().map(|(k, v)| (k, (0..v.len()).step_by(2).map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap()).collect())).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).unwrap();
    b
}

#[test]
fn keys_ciphertexts_and_rejection_agree_with_openssl() {
    if !has_mlkem() {
        eprintln!("no openssl with ML-KEM: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("rhodium-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).to_string_lossy().to_string();
    let (key, public, ct, ss) = (path("k.pem"), path("pub.pem"), path("ct.bin"), path("ss.bin"));
    for p in ParameterSet::ALL {
        let kem = MlKem::new(p).unwrap();
        for case in 0..CASES {
            let (d, z, m) = (random::<32>(), random::<32>(), random::<32>());
            let at = format!("{} case {case}, d {} z {} m {}", p.name(), hex(&d), hex(&z), hex(&m));
            let seed = [d, z].concat();
            openssl(&["genpkey", "-algorithm", p.name(), "-pkeyopt", &format!("hexseed:{}", hex(&seed)), "-out", &key]);
            let theirs = sections(&openssl(&["pkey", "-in", &key, "-text", "-noout"]));
            let (ek, dk) = kem.keygen_internal(&d, &z);
            assert_eq!(ek, theirs["ek"], "{at}");
            assert_eq!(*dk, theirs["dk"], "{at}");

            openssl(&["pkey", "-in", &key, "-pubout", "-out", &public]);
            openssl(&["pkeyutl", "-encap", "-inkey", &public, "-pubin", "-pkeyopt", &format!("hexikme:{}", hex(&m)), "-out", &ct, "-secret", &ss]);
            let (shared, c) = kem.encaps_internal(&ek, &m);
            assert_eq!(c, std::fs::read(&ct).unwrap(), "{at}");
            assert_eq!(shared.to_vec(), std::fs::read(&ss).unwrap(), "{at}");
            assert_eq!(*kem.decaps(&dk, &c).unwrap(), *shared, "{at}");

            // Flip one bit: both reject implicitly, to J(z || c').
            let mut bad = c.clone();
            let flip = random::<2>();
            let at_byte = (u16::from_le_bytes(flip) as usize) % bad.len();
            bad[at_byte] ^= 1 << (flip[0] % 8);
            std::fs::write(&ct, &bad).unwrap();
            openssl(&["pkeyutl", "-decap", "-inkey", &key, "-in", &ct, "-secret", &ss]);
            let rejected = kem.decaps(&dk, &bad).unwrap();
            assert_ne!(*rejected, *shared, "{at}");
            assert_eq!(rejected.to_vec(), std::fs::read(&ss).unwrap(), "{at}");
        }
    }
    let _ = std::fs::remove_dir_all(Path::new(&dir));
}
