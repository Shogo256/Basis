# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's private
vulnerability reporting: the repository's **Security** tab, then **Report a
vulnerability**. Do not open a public issue for a vulnerability.

A useful report says which component is affected (the kernels in
`kernels/`, the `basis` crate in `host/`, the PKCS#11 module in `pkcs11/`),
the commit, and how to reproduce it: inputs, a test case or a proof of
concept.

You will receive an acknowledgement, and the fix will be coordinated with
you before the details are made public.

## Scope

In scope:

- Results that differ from FIPS 203 (ML-KEM) or FIPS 204 (ML-DSA) for any
  input, including malformed keys, ciphertexts and signatures.
- Memory safety, panics or crashes reachable through the `basis` crate's API
  or the PKCS#11 module's functions.
- Timing: any running time, branch or memory access that depends on a
  secret (a key, a shared secret, the signer's randomness), except
  Argon2id's, which depend on the PIN by design (below).
- The PKCS#11 module's protection of keys: access to private objects without
  the user's PIN, keys readable from the token directory without a PIN,
  keys or PINs that survive their destruction or replacement.

## Security properties

- Supply chain: the `basis` crate and the PKCS#11 module take no crate from
  a registry or a repository; `tests/test_dependencies.py` fails if one does.
  What they run is this repository's code, Rust's standard library, the C
  library (`getrandom`, `dlopen`) and the kernels rhoc compiles from
  `kernels/`. The rustls adapter (`rustls/`) depends on rustls and ring, and
  is not part of that core.
- Basis has not had an independent security audit.
- Basis is not validated under FIPS 140-3 or any other certification
  programme.
- Timing side channels are in Basis's scope. The kernels are compiled with
  `rhoc --constant-time`, which refuses a program that divides by a
  non-constant, branches on data or reads at a data-dependent position;
  `ct/audit.py` reads the compiled kernels' machine code back: ML-DSA's
  kernels keep no division instruction, and ML-KEM's keep one only in
  compression, whose division by the constant q stays a single-precision
  division (`divps`, `divss`); `ct/host_audit.py` checks the Rust host's,
  which has none on any path that handles a secret. Comparisons of secret
  values use the crate's own constant-time operations (`host/src/ct.rs`).
  `ct/dudect.py` measures the kernels that take secrets, a million calls
  each, with fixed and random secrets interleaved (Welch's t-test, as dudect).
- Argon2id (`host/src/argon2.rs`), which turns the token's PINs into keys,
  is not constant time, and is outside the timing property above: as RFC
  9106 specifies, after the first half of its first pass the block each
  step reads is chosen by data derived from the PIN, and its position is a
  remainder of that data. Its protection of the PINs is its memory cost.
  `ct/host_audit.py` names its functions as exempt instead of auditing
  them.
- Physical side channels (power, electromagnetic emanation, fault
  injection) are the concern of the hardware or system Basis is integrated
  into.
- The PKCS#11 module is a software token. Token objects are stored in the
  token directory, private and secret keys encrypted under a master key that
  is wrapped under the officer's and the user's PIN (Argon2id,
  ChaCha20-Poly1305). Five wrong user PINs in a row lock the user's PIN
  until the officer sets a new one with `C_InitPIN`; ten wrong officer PINs
  lock the officer's. The counts are kept in the token record, so they
  limit guessing through the module; against a copy of the token
  directory, the PINs are protected by Argon2id's cost. While the user is
  logged in, the master key and the keys in use are in the process's
  memory. Changing a PIN wraps the same master key under the new PIN, so
  a copy of the token directory taken earlier still opens with the PIN it
  had then; `C_InitToken` makes a new master key. Hardware-backed key
  protection is provided by a hardware token implementing the same PKCS#11
  interface.
