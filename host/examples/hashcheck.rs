// SPDX-License-Identifier: AGPL-3.0-only
//! The crate's hashes on lines of standard input, "ALGORITHM OUTLEN HEX",
//! one hexadecimal digest a line: for tests/test_hash.py, which holds them
//! to Python's hashlib.

use std::io::{BufRead, Write};

use basis::hash;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let mut f = line.split(' ');
        let (alg, len, m) = (f.next().unwrap(), f.next().unwrap().parse::<usize>().unwrap(), unhex(f.next().unwrap_or("")));
        let d = match alg {
            "sha224" => hash::sha224(&m),
            "sha256" => hash::sha256(&m),
            "sha384" => hash::sha384(&m),
            "sha512" => hash::sha512(&m),
            "sha512_224" => hash::sha512_224(&m),
            "sha512_256" => hash::sha512_256(&m),
            "sha3_224" => hash::sha3_224(&[&m]).to_vec(),
            "sha3_256" => hash::sha3_256(&[&m]).to_vec(),
            "sha3_384" => hash::sha3_384(&[&m]).to_vec(),
            "sha3_512" => hash::sha3_512(&[&m]).to_vec(),
            "shake_128" | "shake_256" => {
                let mut o = vec![0u8; len];
                if alg == "shake_128" {
                    hash::shake128(&[&m], &mut o);
                } else {
                    hash::shake256(&[&m], &mut o);
                }
                o
            }
            _ => panic!("unknown {alg}"),
        };
        let h: String = d.iter().map(|b| format!("{b:02x}")).collect();
        writeln!(out, "{h}").unwrap();
    }
}
