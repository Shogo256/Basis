// SPDX-License-Identifier: AGPL-3.0-only
//! The Rust host loads the kernels the checks were run on: the programs
//! (src/catalogue.rs) and the tables (src/tables.rs) are the ones
//! rhodium/kernels.py and rhodium/tables.py make, to the byte and to the
//! bit. Skipped when python3 with numpy is not on the path.

use std::process::Command;

fn python(script: &str) -> Option<String> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let out = Command::new("python3").arg("-c").arg(script).current_dir(root).output().ok()?;
    if !out.status.success() {
        eprintln!("python3 failed, skipped: {}", String::from_utf8_lossy(&out.stderr));
        return None;
    }
    Some(String::from_utf8(out.stdout).unwrap())
}

#[test]
fn the_programs_are_those_of_kernels_py() {
    let Some(listing) = python(
        "import json\nfrom rhodium import kernels\nprint(json.dumps({n: kernels.source(n) for n in kernels.catalogue()}))",
    ) else {
        return;
    };
    let theirs: serde_json::Value = serde_json::from_str(&listing).unwrap();
    let definitions = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../kernels/mlkem.rho")).unwrap();
    let ours = rhodium::catalogue::catalogue();
    assert_eq!(ours.len(), theirs.as_object().unwrap().len());
    for (name, body) in &ours {
        assert_eq!(rhodium::catalogue::source(&definitions, body), theirs[name].as_str().unwrap(), "{name}");
    }
}

#[test]
fn the_tables_are_those_of_tables_py() {
    let Some(listing) = python(
        "import json\nfrom rhodium.tables import ROWS\nprint(json.dumps({n: [float(x) for x in r] for n, r in ROWS.items()}))",
    ) else {
        return;
    };
    let theirs: serde_json::Value = serde_json::from_str(&listing).unwrap();
    let ours = rhodium::tables::rows();
    assert_eq!(ours.len(), theirs.as_object().unwrap().len());
    for (name, row) in &ours {
        let want: Vec<f64> = theirs[name].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
        assert_eq!(row, &want, "{name}");
    }
}

#[test]
fn the_public_names_are_the_tables() {
    let mut names = rhodium::catalogue::table_names();
    names.sort();
    let tables: Vec<String> = rhodium::tables::rows().into_keys().collect();
    assert_eq!(names, tables);
}

#[test]
fn the_dsa_programs_are_those_of_dsa_kernels_py() {
    let Some(listing) = python(
        "import json\nfrom rhodium import dsa_kernels\nprint(json.dumps({n: dsa_kernels.source(n) for n in dsa_kernels.catalogue()}))",
    ) else {
        return;
    };
    let theirs: serde_json::Value = serde_json::from_str(&listing).unwrap();
    let definitions = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../kernels/mldsa.rho")).unwrap();
    let ours = rhodium::catalogue::dsa_catalogue();
    let names: Vec<&String> = ours.iter().map(|(n, _)| n).collect();
    let mut want: Vec<&String> = theirs.as_object().unwrap().keys().collect();
    let mut got = names.clone();
    got.sort();
    want.sort();
    assert_eq!(got, want);
    for (name, body) in &ours {
        assert_eq!(rhodium::catalogue::source(&definitions, body), theirs[name].as_str().unwrap(), "{name}");
    }
}

#[test]
fn the_dsa_tables_are_those_of_dsa_kernels_py() {
    let Some(listing) = python(
        "import json\nfrom rhodium.dsa_kernels import ROWS\nprint(json.dumps({n: [float(x) for x in r] for n, r in ROWS.items()}))",
    ) else {
        return;
    };
    let theirs: serde_json::Value = serde_json::from_str(&listing).unwrap();
    let ours = rhodium::tables::dsa_rows();
    assert_eq!(ours.len(), theirs.as_object().unwrap().len());
    for (name, row) in &ours {
        let want: Vec<f64> = theirs[name].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
        assert_eq!(row, &want, "{name}");
    }
    let mut names = rhodium::catalogue::dsa_table_names();
    names.sort();
    assert_eq!(names, ours.into_keys().collect::<Vec<_>>());
}
