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
- The PKCS#11 module's protection of keys: access to private objects without
  the user's PIN, keys readable from the token directory without a PIN,
  keys or PINs that survive their destruction or replacement.

## Security properties

- Basis has not had an independent security audit.
- Basis is not validated under FIPS 140-3 or any other certification
  programme.
- Resistance to side-channel attacks (timing, power, electromagnetic) is
  outside Basis's scope. The kernels are compiled with `rhoc
  --constant-time`, but side-channel protection is provided by the hardware
  or the system Basis is integrated into.
- The PKCS#11 module is a software token. Token objects are stored in the
  token directory, private and secret keys encrypted under a master key that
  is wrapped under the officer's and the user's PIN (Argon2id,
  ChaCha20-Poly1305). While the user is logged in, the master key and the
  keys in use are in the process's memory. Hardware-backed key protection is
  provided by a hardware token implementing the same PKCS#11 interface.
