# The shell the checks run in (scripts/ci.sh, .github/workflows/): what
# they use and nothing else, from the same nixpkgs as shell.nix. Unlike the
# development shell it carries its own OpenSSL (3.5 or later, for ML-KEM
# and ML-DSA), p11-kit's header, pkcs11-provider and TLC, so that a machine
# with an older OpenSSL runs the same tests.
{ pkgs }:
let
  python = pkgs.python3.withPackages (ps: with ps; [ z3-solver hypothesis numpy jax jaxlib ]);
in
pkgs.mkShell {
  packages = with pkgs; [
    rustc
    cargo
    clippy
    python
    lean4
    coq
    verilator
    yosys
    sby
    bitwuzla
    tlaplus
    openssl.bin
    binutils
    git
  ];

  shellHook = ''
    export PKCS11_INCLUDE=${pkgs.p11-kit.dev}/include/p11-kit-1
    export PKCS11_PROVIDER=${pkgs.pkcs11-provider}/lib/ossl-modules/pkcs11.so
    export OPENSSL_CFLAGS="-I${pkgs.openssl.dev}/include"
    export OPENSSL_LIBS="-L${pkgs.openssl.out}/lib -Wl,-rpath,${pkgs.openssl.out}/lib -lcrypto"
    export TLC=${pkgs.tlaplus}/bin/tlc
    # The shell's openssl before any older one on the system.
    export PATH=${pkgs.openssl.bin}/bin:$PATH
  '';
}
