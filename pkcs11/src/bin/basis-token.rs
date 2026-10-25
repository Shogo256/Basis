// SPDX-License-Identifier: AGPL-3.0-only
//! Set up and look at the soft token, as pkcs11-tool or p11tool would:
//!
//!   basis-token init LABEL     the officer's PIN, then the user's, on stdin
//!   basis-token list [--login] the stored objects (the user's PIN on stdin)
//!   basis-token dir            where the token is kept ($BASIS_TOKEN_DIR)
//!   basis-token keygen LABEL   a new ML-DSA-65 signing key (the user's PIN
//!                              on stdin); prints its public key in hex
//!   basis-token public LABEL   the public key of a signing key, in hex
//!   basis-token sign LABEL FILE
//!                              FILE signed with that key (the user's PIN
//!                              on stdin); prints the signature in hex
//!   basis-token verify PUBLIC FILE SIGNATURE
//!                              whether SIGNATURE (hex) is a signature of
//!                              FILE under the public key in the file
//!                              PUBLIC (hex); exit 0 if it is, 1 if not
//!
//! Signatures are ML-DSA (FIPS 204), hedged, with an empty context; the
//! parameter set follows from the public key's length.
//!
//! Initialising destroys every object the token held.

use std::io::BufRead;
use std::process::exit;

use basis::Zeroizing;

fn pins(n: usize) -> Vec<Zeroizing<String>> {
    let stdin = std::io::stdin();
    let mut out = Vec::new();
    for line in stdin.lock().lines().take(n) {
        out.push(Zeroizing::new(line.unwrap_or_default()));
    }
    if out.len() < n {
        eprintln!("expected {n} PIN line(s) on stdin");
        exit(2);
    }
    out
}

fn fail(what: &str, rv: std::ffi::c_ulong) -> ! {
    eprintln!("{what}: CKR 0x{rv:x}");
    exit(1);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|d| u8::from_str_radix(d, 16).ok())).collect()
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        exit(2);
    })
}

fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use basis::{DsaParameterSet, MlDsa};
    let sets = [DsaParameterSet::MlDsa44, DsaParameterSet::MlDsa65, DsaParameterSet::MlDsa87];
    let Some(&set) = sets.iter().find(|s| s.public_key_len() == public.len()) else { return false };
    MlDsa::new(set).map(|d| d.verify(public, message, signature, b"")).unwrap_or(false)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["init", label] => {
            let p = pins(2);
            basis_pkcs11::init_token(label, p[0].as_bytes(), p[1].as_bytes()).unwrap_or_else(|rv| fail("init", rv));
            println!("initialised {:?} in {}", label, basis_pkcs11::token_dir().display());
        }
        ["list"] | ["list", "--login"] => {
            let p = if args.len() == 2 { pins(1) } else { Vec::new() };
            let pin = p.first().map(|s| s.as_bytes());
            for line in basis_pkcs11::list_objects(pin).unwrap_or_else(|rv| fail("list", rv)) {
                println!("{line}");
            }
        }
        ["dir"] => println!("{}", basis_pkcs11::token_dir().display()),
        ["keygen", label] => {
            let p = pins(1);
            let public = basis_pkcs11::new_signing_key(p[0].as_bytes(), label).unwrap_or_else(|rv| fail("keygen", rv));
            println!("{}", hex(&public));
        }
        ["public", label] => {
            let public = basis_pkcs11::signing_public_key(label).unwrap_or_else(|rv| fail("public", rv));
            println!("{}", hex(&public));
        }
        ["sign", label, file] => {
            let message = read(file);
            let p = pins(1);
            let sig = basis_pkcs11::sign_with(p[0].as_bytes(), label, &message).unwrap_or_else(|rv| fail("sign", rv));
            println!("{}", hex(&sig));
        }
        ["verify", public, file, signature] => {
            let public = String::from_utf8_lossy(&read(public)).to_string();
            let ok = match (unhex(&public), unhex(signature)) {
                (Some(pk), Some(sig)) => verify(&pk, &read(file), &sig),
                _ => false,
            };
            if !ok {
                eprintln!("signature does not verify");
                exit(1);
            }
        }
        _ => {
            eprintln!("basis-token init LABEL | list [--login] | dir | keygen LABEL | public LABEL | sign LABEL FILE | verify PUBLIC FILE SIGNATURE");
            exit(2);
        }
    }
}
