// SPDX-License-Identifier: AGPL-3.0-only
//! Compile the kernels the host calls, as rhodium/kernels.py does: each is
//! kernels/mlkem.rho followed by its block (src/catalogue.rs), compiled by
//! rhoc with one thread. Two properties are enforced here rather than
//! assumed: `--constant-time` (the tables named public) refuses a kernel
//! that breaks the rules for secret cells, and `--explain` must report no
//! scratch kept between calls, so that a call leaves its secrets on the
//! stack only, where `rho_kernel_zeroize` reaches them.
//!
//! rhoc is $RHOC, else `rhoc` on the path, else the ρ checkout beside this
//! one. RHODIUM_PORTABLE=1 builds the kernels for any x86-64 instead of
//! this machine.

#[path = "src/catalogue.rs"]
mod catalogue;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

fn rhoc(manifest: &Path) -> PathBuf {
    if let Some(path) = std::env::var_os("RHOC") {
        return PathBuf::from(path);
    }
    if let Some(dirs) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&dirs) {
            let candidate = dir.join("rhoc");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let sibling = manifest.join("../../ρ_Lang/target/release/rhoc");
    assert!(sibling.is_file(), "rhoc not found: set RHOC, or build ρ_Lang next to this checkout");
    sibling
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    // Afresh every time: a kernel dropped from the catalogue must not be
    // left behind for Kernels::load to find.
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("kernels");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let definitions_path = manifest.join("../kernels/mlkem.rho");
    let definitions = std::fs::read_to_string(&definitions_path).unwrap();
    let dsa_path = manifest.join("../kernels/mldsa.rho");
    let dsa_definitions = std::fs::read_to_string(&dsa_path).unwrap();
    let rhoc = rhoc(&manifest);
    println!("cargo:rerun-if-changed={}", definitions_path.display());
    println!("cargo:rerun-if-changed={}", dsa_path.display());
    println!("cargo:rerun-if-changed=src/catalogue.rs");
    println!("cargo:rerun-if-changed={}", rhoc.display());
    println!("cargo:rerun-if-env-changed=RHOC");
    println!("cargo:rerun-if-env-changed=RHODIUM_PORTABLE");

    let public = catalogue::table_names().join(",");
    let dsa_public = catalogue::dsa_table_names().join(",");
    let portable = std::env::var_os("RHODIUM_PORTABLE").is_some_and(|v| v == "1");
    // (name, source, the tables it may read as public). The host calls
    // every ML-KEM kernel but the base-case products alone, which matvec
    // and inner contain, and every ML-DSA kernel but LowBits alone, whose
    // norm it takes instead.
    let mut work: Vec<(String, String, &str)> = catalogue::catalogue()
        .into_iter()
        .filter(|(name, _)| !name.starts_with("basemul"))
        .map(|(name, body)| (name, catalogue::source(&definitions, &body), public.as_str()))
        .collect();
    work.extend(
        catalogue::dsa_catalogue()
            .into_iter()
            .filter(|(name, _)| !name.starts_with("dsa_low") || name.starts_with("dsa_lownorm"))
            .map(|(name, body)| (name, catalogue::source(&dsa_definitions, &body), dsa_public.as_str())),
    );
    let queue = Mutex::new(work.iter());
    let failures = Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let Some((name, text, public)) = queue.lock().unwrap().next() else { break };
                let rho = out.join(format!("{name}.rho"));
                let so = out.join(format!("{name}.so"));
                std::fs::write(&rho, text).unwrap();
                let mut cmd = Command::new(&rhoc);
                cmd.arg(&rho).arg("-o").arg(&so);
                cmd.args(["--threads", "1", "--constant-time", "--public", *public, "--explain"]);
                if portable {
                    cmd.arg("--portable");
                }
                let run = cmd.output().unwrap();
                let said = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
                if !run.status.success() || !so.is_file() {
                    failures.lock().unwrap().push(format!("{name}: rhoc failed\n{said}"));
                } else if !said.contains("and 0 KB kept between calls") {
                    failures.lock().unwrap().push(format!("{name}: keeps scratch between calls\n{said}"));
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
    println!("cargo:rustc-env=RHODIUM_KERNEL_DIR={}", out.display());
}
