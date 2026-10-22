#!/usr/bin/env bash
# Every check that runs in minutes, in the order CI runs them. Run inside
# the CI shell, from the repository root, with ρ built beside it:
#   nix develop path:.#ci -c scripts/ci.sh [STEP ...]
# STEP: fetch rust python layer3 proofs ct (all, in that order, by default).
set -euo pipefail
cd "$(dirname "$0")/.."
steps=("$@")
[ ${#steps[@]} -eq 0 ] && steps=(fetch rust python layer3 proofs ct)

step() { echo; echo "=== $1 ($(date +%T))"; }

for s in "${steps[@]}"; do
    case "$s" in
    fetch)
        # The tests build offline; the crates are fetched once here.
        step "fetch crates"
        for d in host pkcs11 rustls check; do (cd "$d" && cargo fetch --locked); done
        ;;
    rust)
        step "the basis crate"
        (cd host && cargo test --release --offline && cargo clippy --release --offline --all-targets -- -D warnings)
        step "the PKCS#11 module"
        (cd pkcs11 && cargo test --release --offline && cargo clippy --release --offline --all-targets -- -D warnings)
        step "the rustls provider"
        (cd rustls && cargo test --release --offline && cargo clippy --release --offline --all-targets -- -D warnings)
        ;;
    python)
        step "tests (reference, ACVP, OpenSSL, PKCS#11, Z3, TLC)"
        python3 -m unittest discover -s tests -t .
        ;;
    layer3)
        step "layer 3: kernel, interpreter, fixed point and JAX on every recorded call"
        scripts/layer3.sh --no-circuit
        ;;
    proofs)
        step "Lean"
        (cd formal/lean && lake build)
        step "Rocq"
        rocq compile formal/rocq/NttLayers.v
        ;;
    ct)
        step "constant time: the kernels' rules and machine code, the host's secret paths"
        python3 ct/audit.py
        python3 ct/host_audit.py
        ;;
    *)
        echo "unknown step: $s" >&2
        exit 2
        ;;
    esac
done
echo
echo "=== all passed ($(date +%T))"
