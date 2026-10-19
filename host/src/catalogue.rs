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

// --- ML-DSA (FIPS 204), as rhodium/dsa_kernels.py writes it ---------------------------------

const DSA_LAYERS: usize = 8;

/// (k, l, the divisor of q - 1 that gives γ2) of ML-DSA-44, -65 and -87.
pub const DSA_SHAPES: [(usize, usize, u32); 3] = [(4, 4, 88), (6, 5, 32), (8, 7, 32)];

fn dsa_layer_rows(tables: &[&str]) -> Vec<String> {
    let mut lines = Vec::new();
    for t in tables {
        for l in 0..DSA_LAYERS {
            lines.push(declare(&format!("{t}{l}"), &[1, 256]));
        }
    }
    lines
}

fn dsa_ntt(rows: usize, scaled: bool) -> Vec<String> {
    let mut lines = vec![declare(if scaled { "T" } else { "F" }, &[rows, 256])];
    lines.extend(dsa_layer_rows(&["ZETA", "PARTNER", "UPPER"]));
    if scaled {
        lines.push("    (T × 8192.0) → F".to_string());
    }
    let mut src = "F".to_string();
    for l in 0..DSA_LAYERS {
        let dst = if l == DSA_LAYERS - 1 { "=".to_string() } else { format!("F{}", l + 1) };
        lines.push(format!("    (layer {src} ZETA{l} PARTNER{l} UPPER{l}) → {dst}"));
        src = dst;
    }
    lines
}

fn dsa_intt(rows: usize) -> Vec<String> {
    let mut lines = vec![declare("F", &[rows, 256])];
    lines.extend(dsa_layer_rows(&["IZETA", "PARTNER", "UPPER"]));
    let mut src = "F".to_string();
    for l in 0..DSA_LAYERS {
        let dst = format!("G{}", l + 1);
        let w = DSA_LAYERS - 1 - l;
        lines.push(format!("    (ilayer {src} IZETA{l} PARTNER{w} UPPER{w}) → {dst}"));
        src = dst;
    }
    lines.push(format!("    (red46 ({src} × 8347681.0)) → ="));
    lines
}

fn dsa_two(a: &str, b: &str, rows: usize, body: &str) -> Vec<String> {
    vec![declare(a, &[rows, 256]), declare(b, &[rows, 256]), body.to_string()]
}

fn dsa_one(name: &str, rows: usize, body: &[String]) -> Vec<String> {
    let mut lines = vec![declare(name, &[rows, 256])];
    lines.extend(body.iter().cloned());
    lines
}

/// Column j of Â (A_j, k x 256) times entry j of v̂ (V_j, 1 x 256),
/// reduced, summed over j: nothing of k x l x 256 is made.
fn dsa_matvec(k: usize, l: usize) -> Vec<String> {
    let mut lines: Vec<String> = (0..l).map(|j| declare(&format!("A{j}"), &[k, 256])).collect();
    lines.extend((0..l).map(|j| declare(&format!("V{j}"), &[1, 256])));
    let mut total = "(red46 (A0 × V0))".to_string();
    for j in 1..l {
        total = format!("({total} + (red46 (A{j} × V{j})))");
    }
    lines.push(format!("    (red27 {total}) → ="));
    lines
}

fn dsa_usehint(rows: usize, g: u32) -> Vec<String> {
    let m: u32 = if g == 88 { 44 } else { 16 };
    vec![
        declare("H", &[rows, 256]),
        declare("R", &[rows, 256]),
        format!("    (high_{g} R) → R1"),
        format!("    (low_{g} R) → R0"),
        "    ((R1 + (H × (ind (R0 > 0.0)))) - (H × (ind (R0 < 0.5)))) → V".to_string(),
        format!("    ((V + ({m}.0 × (ind (V < -0.5)))) - ({m}.0 × (ind (V > {})))) → =", m as f64 - 0.5),
    ]
}

/// Every ML-DSA kernel the three parameter sets use, by name, in the order
/// rhodium/dsa_kernels.py lists them.
pub fn dsa_catalogue() -> Vec<(String, Vec<String>)> {
    let mut progs: Vec<(String, Vec<String>)> = Vec::new();
    let mut put = |name: String, body: Vec<String>| {
        if !progs.iter().any(|(n, _)| *n == name) {
            progs.push((name, body));
        }
    };
    for (k, l, g) in DSA_SHAPES {
        for r in [1, k, l] {
            put(format!("dsa_ntt_r{r}"), dsa_ntt(r, false));
            put(format!("dsa_intt_r{r}"), dsa_intt(r));
        }
        for r in [k, l] {
            put(format!("dsa_pmul_r{r}"), vec![declare("C", &[1, 256]), declare("S", &[r, 256]), "    (red46 (C × S)) → =".to_string()]);
            put(format!("dsa_add_r{r}"), dsa_two("A", "B", r, "    (red_sub (A + B)) → ="));
            put(format!("dsa_norm_r{r}"), dsa_one("X", r, &["    (centred X) → A".to_string(), "    (◇>0 (◇>1 A)) → =".to_string()]));
        }
        put(format!("dsa_ntt13_r{k}"), dsa_ntt(k, true));
        put(format!("dsa_matvec_k{k}_l{l}"), dsa_matvec(k, l));
        put(format!("dsa_sub_r{k}"), dsa_two("A", "B", k, "    (red_sub ((A - B) + 8380417.0)) → ="));
        put(format!("dsa_p2rhigh_r{k}"), dsa_one("R", k, &["    (p2r_high R) → =".to_string()]));
        put(format!("dsa_p2rlow_r{k}"), dsa_one("R", k, &["    (p2r_low R) → =".to_string()]));
        put(format!("dsa_high{g}_r{k}"), dsa_one("R", k, &[format!("    (high_{g} R) → =")]));
        put(format!("dsa_low{g}_r{k}"), dsa_one("R", k, &[format!("    (low_{g} R) → =")]));
        put(
            format!("dsa_lownorm{g}_r{k}"),
            dsa_one("R", k, &[format!("    (abs (low_{g} R)) → A"), "    (◇>0 (◇>1 A)) → =".to_string()]),
        );
        put(
            format!("dsa_makehint{g}_r{k}"),
            vec![
                declare("W", &[k, 256]),
                declare("C", &[k, 256]),
                format!("    (high_{g} W) → H0"),
                format!("    (high_{g} (red_sub (W + C))) → H1"),
                "    ((ind ((H1 - H0) > 0.5)) + (ind ((H0 - H1) > 0.5))) → =".to_string(),
            ],
        );
        put(format!("dsa_usehint{g}_r{k}"), dsa_usehint(k, g));
        put(format!("dsa_count_r{k}"), dsa_one("H", k, &["    (◇+0 (◇+1 H)) → =".to_string()]));
    }
    progs
}

/// The ML-DSA tables, by the names its kernels declare them: --public.
pub fn dsa_table_names() -> Vec<String> {
    let mut names = Vec::new();
    for t in ["ZETA", "IZETA", "PARTNER", "UPPER"] {
        for l in 0..DSA_LAYERS {
            names.push(format!("{t}{l}"));
        }
    }
    names
}
