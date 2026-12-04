# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 5 for the Rust host (host/), static part: no division instruction
in the code that handles secrets. A division's latency can depend on its
operands (KyberSlash was a division of a secret); the host reduces mod q by a
masked subtraction and sizes its buffers without dividing. Every function of
the host, which since it depends on no crate includes its own hashes,
constant-time comparison and wiping, is disassembled from the release build of host/'s bench,
which runs ML-KEM's KeyGen, Encaps and Decaps, ML-DSA's KeyGen, Sign and
Verify, and ChaCha20-Poly1305's seal and open; a div or idiv, or a
floating-point division of either width,
scalar or packed (divss, divsd, divps, divpd, and their v- forms), in one of
them fails the audit, except in the functions that build the public tables
and load the kernels (with what they instantiate: rustc 1.98 keeps the
sort that orders the table rows by name, and its division, out of line),
which see no secret, and each linked kernel's
runtime split of a sweep into parts (`basis_NAME_rt_run`: the cell count,
a shape, over the thread count), which divides public sizes only.
ML-KEM's compression kernels keep their division by the constant q as a
single-precision division (ct/audit.py reads it in the kernels, and
ct/dudect.py measures it): where the compiler puts it inside a linked
kernel's own function (`basis_compress_NAME`) it is counted as that one
and passes, and any other division there still fails.
Argon2id's functions, should the bench come to link them, are counted as
exempt and not inspected: its addressing divides data derived from the
password, as RFC 9106 specifies (SECURITY.md). The audit also fails if a
secret path it is meant to cover (EXPECTED) is not in the binary.

    python3 ct/host_audit.py [BINARY]
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OURS = re.compile(r"basis|sha3|keccak|subtle|zeroize")
PUBLIC = re.compile(r"basis::tables|basis::catalogue|basis::kernels::Kernels>::load|"
                    r"basis::kernels::Kernels>::tables|"
                    r"basis::kernels::Kernel>::load|basis::sample_ntt|basis::matrix|"
                    r"basis::mldsa::expand_a|basis::mldsa::hint_unpack|"
                    r"^basis_\w+_rt_run$")
# The secret paths of the operations the bench runs, which the binary must
# hold as functions of their own: one gone from it (no longer called, or
# inlined away) would leave its code unaudited, so its absence fails the
# audit instead of passing quietly. ct::eq and wipe are always inlined into
# these, and audited there.
EXPECTED = ["basis::MlKem::keygen_internal", "basis::MlKem::encaps_internal",
            "basis::MlKem::decaps_internal", "basis::mldsa::MlDsa::keygen_internal",
            "basis::mldsa::MlDsa::sign_internal", "basis::mldsa::MlDsa::verify_internal",
            "basis::hash::keccak_f1600", "basis::aead::seal", "basis::aead::open"]
# Argon2id reads and divides by its password's data, as RFC 9106 has it
# (SECURITY.md): named here, not audited.
EXEMPT = re.compile(r"basis::argon2::")
DIVISION = re.compile(r"\s(v?i?div[a-z]*)\s")
# A linked compression kernel's own functions, and the one division they
# may hold: by q, single precision, scalar or packed. Whether it shows
# under these names or in an unnamed part of the kernel is the compiler's
# choice of inlining.
COMPRESSION = re.compile(r"^basis_compress_d\d+_k\d+_\w+$")
BY_Q = re.compile(r"^v?div[ps]s$")


def main():
    binary = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "host" / "target" / "release" / "bench"
    if len(sys.argv) == 1:
        subprocess.run(["cargo", "build", "--release", "--offline", "--quiet", "--bin", "bench"],
                       cwd=ROOT / "host", check=True)
    asm = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-C", str(binary)],
                         capture_output=True, text=True, check=True).stdout
    inspected, public, exempt, by_q, bad, names = 0, 0, 0, 0, [], set()
    for body in re.split(r"\n(?=[0-9a-f]+ <)", asm):
        m = re.match(r"[0-9a-f]+ <(.*)>:", body)
        if not m or not OURS.search(m.group(1)):
            continue
        name = m.group(1)
        if EXEMPT.search(name):
            exempt += 1
            continue
        inspected += 1
        names.add(name)
        divisions =[line.strip() for line in body.splitlines() if DIVISION.search(line)]
        if not divisions:
            continue
        if PUBLIC.search(name):
            public += 1
        elif COMPRESSION.search(name) and all(BY_Q.match(DIVISION.search(d).group(1)) for d in divisions):
            by_q += 1
        else:
            bad.append((name, divisions))
    for name, divisions in bad:
        print(f"DIVISION in {name}:\n    " + "\n    ".join(divisions))
    missing = [e for e in EXPECTED if e not in names]
    for name in missing:
        print(f"MISSING from the audited binary: {name}")
    print(f"host audit: {inspected} functions of the host (its hashes, comparisons and wiping among them); "
          f"{len(bad)} with a division on the secret path, {public} on public tables only, "
          f"{by_q} of compression with its division by q, "
          f"{exempt} of Argon2id exempt, {len(EXPECTED) - len(missing)} of {len(EXPECTED)} expected found")
    sys.exit(1 if bad or missing or inspected == 0 else 0)


if __name__ == "__main__":
    main()
