#!/usr/bin/env bash
# The basis crate as crates.io takes it: the ρ sources and the licence put
# inside host/ for the package (cargo packages nothing outside the crate),
# packaged and verified (built from the package alone), then removed.
#   scripts/package-crate.sh            package and verify
#   scripts/package-crate.sh --publish  then publish (needs `cargo login`)
set -euo pipefail
cd "$(dirname "$0")/../host"
CARGO_FLAGS=(${CARGO_FLAGS:-})
trap 'rm -rf kernels LICENSE NOTICE' EXIT
mkdir -p kernels
cp ../kernels/mlkem.rho ../kernels/mldsa.rho kernels/
cp ../LICENSE ../NOTICE .
cargo package --allow-dirty "${CARGO_FLAGS[@]}"
if [ "${1:-}" = "--publish" ]; then
    cargo publish --allow-dirty "${CARGO_FLAGS[@]}"
fi
