// SPDX-License-Identifier: AGPL-3.0-only
//! Compile the module's C face against the PKCS#11 3.2 header: the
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
    println!("cargo:rerun-if-env-changed=PKCS11_INCLUDE");
    cc::Build::new()
        .files(["shim.c", "own.c", "consts_check.c"])
        .include(&include)
        .include(".")
        .flag_if_supported("-Wno-unused-parameter")
        .warnings(true)
        .compile("basis_p11_shim");
}
