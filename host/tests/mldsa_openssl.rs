// SPDX-License-Identifier: AGPL-3.0-only
//! ML-DSA against OpenSSL's (3.5 or newer), as tests/test_dsa_openssl.py:
//! keys from the same seed, deterministic signatures and signatures with the
//! same randomness are the same bytes, each side verifies the other's, and
//! a flipped bit fails on both. Fresh seeds each run; skipped without such
//! an openssl.

use std::process::{Command, Output};

use rhodium::{DsaParameterSet, MlDsa};

const CASES: usize = 4;

fn openssl(args: &[&str]) -> Output {
    Command::new("openssl").args(args).output().expect("openssl runs")
}

fn ok(args: &[&str]) -> String {
    let out = openssl(args);
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn has_mldsa() -> bool {
    Command::new("openssl")
        .args(["list", "-signature-algorithms"])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("ML-DSA-65"))
}

/// The hex blocks of `openssl pkey -text`, by label (seed, priv, pub).
fn sections(text: &str) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut found: std::collections::BTreeMap<String, String> = Default::default();
    let mut label: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if !line.starts_with(' ') && trimmed.ends_with(':') && trimmed[..trimmed.len() - 1].chars().all(|c| c.is_ascii_lowercase()) {
            label = Some(trimmed[..trimmed.len() - 1].to_string());
            found.insert(label.clone().unwrap(), String::new());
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
fn keys_signatures_and_verification_agree_with_openssl() {
    if !has_mldsa() {
        eprintln!("no openssl with ML-DSA: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("rhodium-mldsa-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).to_string_lossy().to_string();
    let (key, public, msg, sig) = (path("k.pem"), path("pub.pem"), path("m.bin"), path("s.bin"));
    for p in DsaParameterSet::ALL {
        let d = MlDsa::new(p).unwrap();
        for case in 0..CASES {
            let (xi, rnd, m) = (random::<32>(), random::<32>(), random::<64>());
            let ctx: Vec<u8> = random::<8>().iter().map(|b| b'a' + b % 26).take((rnd[0] % 9) as usize).collect();
            let ctx_s = String::from_utf8(ctx.clone()).unwrap();
            let at = format!("{} case {case}, xi {}", p.name(), hex(&xi));
            ok(&["genpkey", "-algorithm", p.name(), "-pkeyopt", &format!("hexseed:{}", hex(&xi)), "-out", &key]);
            let theirs = sections(&ok(&["pkey", "-in", &key, "-text", "-noout"]));
            let (pk, sk) = d.keygen_internal(&xi);
            assert_eq!(pk, theirs["pub"], "{at}");
            assert_eq!(*sk, theirs["priv"], "{at}");
            ok(&["pkey", "-in", &key, "-pubout", "-out", &public]);
            std::fs::write(&msg, m).unwrap();
            let ctx_opt = format!("context-string:{ctx_s}");
            let with_ctx = |mut args: Vec<String>| {
                if !ctx.is_empty() {
                    args.extend(["-pkeyopt".to_string(), ctx_opt.clone()]);
                }
                args
            };
            let run = |args: Vec<String>| openssl(&args.iter().map(String::as_str).collect::<Vec<_>>());
            let sign = |extra: &[&str]| {
                let mut a: Vec<String> = ["pkeyutl", "-sign", "-inkey", &key, "-rawin", "-in", &msg, "-out", &sig].iter().map(|s| s.to_string()).collect();
                a.extend(extra.iter().map(|s| s.to_string()));
                let out = run(with_ctx(a));
                assert!(out.status.success(), "{at}: {}", String::from_utf8_lossy(&out.stderr));
                std::fs::read(&sig).unwrap()
            };
            let verify = |s: &[u8]| {
                std::fs::write(&sig, s).unwrap();
                let a: Vec<String> = ["pkeyutl", "-verify", "-pubin", "-inkey", &public, "-rawin", "-in", &msg, "-sigfile", &sig].iter().map(|s| s.to_string()).collect();
                run(with_ctx(a)).status.success()
            };

            assert_eq!(sign(&["-pkeyopt", "deterministic:1"]), d.sign_deterministic(&sk, &m, &ctx).unwrap(), "{at}");
            let mut mp = vec![0u8, ctx.len() as u8];
            mp.extend_from_slice(&ctx);
            mp.extend_from_slice(&m);
            assert_eq!(sign(&["-pkeyopt", &format!("hextest-entropy:{}", hex(&rnd))]), d.sign_internal(&sk, &mp, &rnd).unwrap(), "{at}");
            assert!(d.verify(&pk, &m, &sign(&[]), &ctx), "{at}");
            let mine = d.sign(&sk, &m, &ctx).unwrap();
            assert!(verify(&mine), "{at}");
            let mut bad = mine.clone();
            let flip = random::<2>();
            let i = u16::from_le_bytes(flip) as usize % bad.len();
            bad[i] ^= 1 << (flip[0] % 8);
            assert!(!verify(&bad), "{at}");
            assert!(!d.verify(&pk, &m, &bad, &ctx), "{at}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
