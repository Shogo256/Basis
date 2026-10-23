// SPDX-License-Identifier: AGPL-3.0-only
//! Compile the module's C face against the PKCS#11 3.2 header, with the
//! system's C compiler called directly (no build crate): the
//! function list (shim.c), the constant information and entry points
//! (own.c), and the check that every constant src/consts.rs uses is the
//! header's (consts_check.c, which fails to compile otherwise).
//!
//! $PKCS11_INCLUDE names the directory holding p11-kit/pkcs11.h (default
//! /usr/include/p11-kit-1).

fn main() {
    let include = std::env::var("PKCS11_INCLUDE").unwrap_or_else(|_| "/usr/include/p11-kit-1".to_string());
    for f in ["shim.c", "own.c", "shim_own.h", "consts_check.c"] {
        println!("cargo:rerun-if-changed={f}");
    }
    for v in ["PKCS11_INCLUDE", "CC", "AR", "CFLAGS"] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    // The C compiler and archiver called directly: $CC (else cc) and $AR
    // (else ar), with $CFLAGS after our own flags.
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let ar = std::env::var("AR").unwrap_or_else(|_| "ar".to_string());
    let extra: Vec<String> = std::env::var("CFLAGS").unwrap_or_default().split_whitespace().map(String::from).collect();
    let mut objects = Vec::new();
    for src in ["shim.c", "own.c", "consts_check.c"] {
        let obj = out.join(src.replace(".c", ".o"));
        let status = std::process::Command::new(&cc)
            .args(["-c", "-O2", "-fPIC", "-Wall", "-Wextra", "-Wno-unused-parameter"])
            .arg(format!("-I{include}"))
            .arg("-I.")
            .args(&extra)
            .arg(src)
            .arg("-o")
            .arg(&obj)
            .status()
            .unwrap_or_else(|e| panic!("{cc}: {e}"));
        assert!(status.success(), "{cc} failed on {src}");
        objects.push(obj);
    }
    let lib = out.join("libbasis_p11_shim.a");
    let _ = std::fs::remove_file(&lib);
    let status = std::process::Command::new(&ar).arg("crs").arg(&lib).args(&objects).status().unwrap_or_else(|e| panic!("{ar}: {e}"));
    assert!(status.success(), "{ar} failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=basis_p11_shim");
}
