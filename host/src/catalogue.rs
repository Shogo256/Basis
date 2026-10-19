// SPDX-License-Identifier: AGPL-3.0-only
//! The kernels' programs. Each kernel is kernels/mlkem.rho (the functions)
//! followed by a block of declarations and calls, one per shape, written
//! here exactly as rhodium/kernels.py writes it: tests/kernels.rs holds the
//! two to the same text, so the kernels this host loads are the ones the
//! five layers of checks were run on.
//!
//! build.rs includes this file to compile the kernels; the library exposes
//! it for that test.

fn declare(name: &str, shape: &[usize]) -> String {
    let dims: Vec<String> = shape.iter().map(|d| d.to_string()).collect();
    format!("    {name}:◯ □ {}", dims.join(" "))
}

/// Each layer's row of the tables, one 1 x 256 space apiece; a row
/// stretches over the k polynomials.
fn layer_rows(tables: &[&str]) -> Vec<String> {
    let mut lines = Vec::new();
    for t in tables {
        for l in 0..7 {
            lines.push(declare(&format!("{t}{l}"), &[1, 256]));
        }
    }
    lines
}

fn ntt(k: usize) -> Vec<String> {
    let mut lines = vec![declare("F", &[k, 256])];
    lines.extend(layer_rows(&["ZETA", "PARTNER", "UPPER"]));
    let mut src = "F".to_string();
    for l in 0..7 {
        let dst = if l == 6 { "=".to_string() } else { format!("F{}", l + 1) };
        lines.push(format!("    (layer {src} ZETA{l} PARTNER{l} UPPER{l}) → {dst}"));
        src = dst;
    }
    lines
}

fn intt(k: usize) -> Vec<String> {
    // Inverse layer l runs len = 2 << l, which is forward layer 6 - l.
    let mut lines = vec![declare("F", &[k, 256])];
    lines.extend(layer_rows(&["IZETA", "PARTNER", "UPPER"]));
    let mut src = "F".to_string();
    for l in 0..7 {
        let dst = format!("G{}", l + 1);
        lines.push(format!("    (ilayer {src} IZETA{l} PARTNER{} UPPER{}) → {dst}", 6 - l, 6 - l));
        src = dst;
    }
    lines.push("    (red24 (G7 × 3303.0)) → =".to_string());
    lines
}

fn pair_tables() -> Vec<String> {
    ["PAIR", "ODD", "GAMMA"].iter().map(|t| declare(t, &[1, 256])).collect()
}

/// The partner of each cell in its pair (2i, 2i+1), read by ⌷ at a
/// position built from ⍳ and PAIR only.
fn partner(space: &str, rows: Option<usize>) -> String {
    match rows {
        None => format!("((((⍳0 {space}) × 256.0) + PAIR) ⌷ {space})"),
        Some(r) => format!("(((((⍳0 {space}) × {}.0) + ((⍳1 {space}) × 256.0)) + (□0 PAIR)) ⌷ {space})", r * 256),
    }
}

fn basemul(k: usize) -> Vec<String> {
    let mut lines = vec![declare("A", &[k, 256]), declare("B", &[k, 256])];
    lines.extend(pair_tables());
    lines.push(format!("    {} → AP", partner("A", None)));
    lines.push(format!("    {} → BP", partner("B", None)));
    lines.push("    (bmul A AP B BP ODD GAMMA) → =".to_string());
    lines
}

fn matvec(k: usize) -> Vec<String> {
    let mut lines = vec![declare("A", &[k, k, 256]), declare("S", &[k, 256]), declare("E", &[k, 256])];
    lines.extend(pair_tables());
    lines.push(format!("    {} → SP", partner("S", None)));
    lines.push(format!("    {} → AP", partner("A", Some(k))));
    lines.push("    (bmul A AP (□0 S) (□0 SP) (□0 ODD) (□0 GAMMA)) → P".to_string());
    lines.push("    (red24 (◇+1 P)) → T".to_string());
    lines.push("    (red_sub (T + E)) → =".to_string());
    lines
}

fn inner(k: usize) -> Vec<String> {
    let mut lines = vec![declare("T", &[k, 256]), declare("R", &[k, 256]), declare("E", &[1, 256])];
    lines.extend(pair_tables());
    lines.push(format!("    {} → TP", partner("T", None)));
    lines.push(format!("    {} → RP", partner("R", None)));
    lines.push("    (bmul T TP R RP ODD GAMMA) → P".to_string());
    lines.push("    (red24 (□0 (◇+0 P))) → S".to_string());
    lines.push("    (red_sub (S + E)) → =".to_string());
    lines
}

fn compress(d: u32, rows: usize) -> Vec<String> {
    let m = 1u32 << d;
    vec![
        declare("X", &[rows, 256]),
        format!("    (⌊(((X × {m}.0) + 1664.0) / 3329.0)) → C"),
        format!("    (C - ((⌊(C / {m}.0)) × {m}.0)) → ="),
    ]
}

fn decompress(d: u32, rows: usize) -> Vec<String> {
    vec![declare("Y", &[rows, 256]), format!("    (⌊(((Y × 3329.0) + {}.0) / {}.0)) → =", 1u32 << (d - 1), 1u32 << d)]
}

fn add(rows: usize) -> Vec<String> {
    vec![declare("A", &[rows, 256]), declare("B", &[rows, 256]), "    (red_sub (A + B)) → =".to_string()]
}

fn sub(rows: usize) -> Vec<String> {
    vec![declare("A", &[rows, 256]), declare("B", &[rows, 256]), "    (red_sub ((A - B) + 3329.0)) → =".to_string()]
}

/// Every kernel the three parameter sets use, by name, in the order
/// rhodium/kernels.py lists them.
pub fn catalogue() -> Vec<(String, Vec<String>)> {
    let mut progs = Vec::new();
    for k in [2, 3, 4] {
        progs.push((format!("ntt_k{k}"), ntt(k)));
        progs.push((format!("intt_k{k}"), intt(k)));
        progs.push((format!("basemul_k{k}"), basemul(k)));
        progs.push((format!("matvec_k{k}"), matvec(k)));
        progs.push((format!("inner_k{k}"), inner(k)));
        progs.push((format!("add_k{k}"), add(k)));
    }
    progs.push(("intt_k1".to_string(), intt(1)));
    progs.push(("add_k1".to_string(), add(1)));
    progs.push(("sub_k1".to_string(), sub(1)));
    // u is compressed to du bits (k rows), v to dv bits and the message to
    // one bit (a row each); decompression mirrors it.
    for (d, rows) in [(10, 2), (10, 3), (11, 4), (4, 1), (5, 1), (1, 1)] {
        progs.push((format!("compress_d{d}_k{rows}"), compress(d, rows)));
        progs.push((format!("decompress_d{d}_k{rows}"), decompress(d, rows)));
    }
    progs
}

/// The kernel's whole source: the definitions, then its block.
pub fn source(definitions: &str, body: &[String]) -> String {
    format!("{definitions}{{\n{}\n}}\n", body.join("\n"))
}

/// The public tables, by the names the kernels declare them: --public for
/// `rhoc --constant-time`.
pub fn table_names() -> Vec<String> {
    let mut names = Vec::new();
    for t in ["ZETA", "IZETA", "PARTNER", "UPPER"] {
        for l in 0..7 {
            names.push(format!("{t}{l}"));
        }
    }
    names.extend(["PAIR", "ODD", "GAMMA"].map(String::from));
    names
}
