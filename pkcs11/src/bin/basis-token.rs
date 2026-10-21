// SPDX-License-Identifier: AGPL-3.0-only
//! Set up and look at the soft token, as pkcs11-tool or p11tool would:
//!
//!   basis-token init LABEL     the officer's PIN, then the user's, on stdin
//!   basis-token list [--login] the stored objects (the user's PIN on stdin)
//!   basis-token dir            where the token is kept ($BASIS_TOKEN_DIR)
//!
//! Initialising destroys every object the token held.

use std::io::BufRead;
use std::process::exit;

use zeroize::Zeroizing;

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
        _ => {
            eprintln!("basis-token init LABEL | list [--login] | dir");
            exit(2);
        }
    }
}
