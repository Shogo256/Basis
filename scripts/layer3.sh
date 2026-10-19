#!/usr/bin/env bash
# Layer 3 of the spec (§9): the three targets on every recorded call.
# Run inside the dev shell (`nix develop`), from the repository root:
#   scripts/layer3.sh [--no-circuit]
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m rhodium.trace build/trace
(cd check && cargo build --release --offline --quiet)
status=0
for json in build/trace/*.json; do
    kernel=$(basename "$json" .json)
    if [ "${1:-}" = "--no-circuit" ]; then
        check/target/release/threeway build/trace "$kernel" || status=1
    else
        check/target/release/threeway build/trace "$kernel" --circuit "build/circuit/$kernel" || status=1
        check/target/release/threeway build/trace "$kernel" --circuit "build/circuit-fused/$kernel" --fuse || status=1
    fi
done
python3 -m rhodium.jaxcheck build/trace build/jax || status=1
exit $status
