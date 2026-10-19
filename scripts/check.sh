#!/usr/bin/env bash
# Every check of the spec's §9, in order, from the repository root, inside the
# dev shell (`nix develop path:.`). There is no CI server for this
# repository; this is what one would run.
#
#   scripts/check.sh           layers 1, 2 (with the Rust host), 3 (with circuits), 4 (red24), 5 (a, b)
#   scripts/check.sh --quick   layers 1, 2 (with the Rust host), 3 without circuits, 5 (a, b)
#   scripts/check.sh --all     also every formal proof, the netlists and 5 (c)
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-}

echo "== layers 1 and 2: kernels against the references, ACVP, OpenSSL (ML-KEM and ML-DSA)"
python3 -m unittest discover -s tests -t .

echo "== the Rust host: ACVP, OpenSSL, the same kernels and tables, threads at once"
(cd host && cargo test --release --offline --quiet)

echo "== layer 3: kernel, interpreter, fixed point, circuit, JAX on every ACVP call"
if [ "$mode" = "--quick" ]; then scripts/layer3.sh --no-circuit; else scripts/layer3.sh; fi

if [ "$mode" != "--quick" ]; then
    echo "== layer 4: red24 over all 2^24 inputs, and its circuit proved; ML-DSA's parts proved"
    check/target/release/exhaust kernels/mlkem.rho
    python3 formal/prove.py red24
    python3 formal/prove.py --dsa
fi
if [ "$mode" = "--all" ]; then
    python3 formal/prove.py butterfly ibutterfly bmul
    python3 formal/prove.py red24 --netlist
    python3 formal/prove.py --fuse
    python3 formal/prove.py --fuse --netlist
    python3 formal/prove.py --dsa --netlist
    python3 formal/prove.py --dsa --control
fi

echo "== layer 5: the constant-time lint and the code audit, of the kernels and the Rust host"
python3 ct/audit.py
python3 ct/host_audit.py
if [ "$mode" = "--all" ]; then
    echo "== layer 5 (c): timing, a dudect-style test (on a quiet machine)"
    python3 ct/dudect.py
    host/target/release/dudect
fi
