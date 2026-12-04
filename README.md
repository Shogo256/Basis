# Basis

Basis is an implementation of the NIST post-quantum standards ML-KEM
(FIPS 203) and ML-DSA (FIPS 204). Its arithmetic core, the number-theoretic
transforms, reductions, compression and the rounding functions, is written
in [ρ](https://github.com/Shogo256/Rho_Lang) and compiled to native
vector kernels; the algorithms around it are a Rust crate, and both are
available to applications as a PKCS#11 3.2 module.

The core has no dependencies: the `basis` crate and the PKCS#11 module are
built on Rust's standard library alone. The one exception is the rustls
provider, an adapter kept in a crate of its own, which depends on rustls
and ring.

- **No third-party code in the core**: the `basis` crate and the PKCS#11
  module depend on no crate. Every primitive they use is
  written here from its specification: Keccak, SHA-3 and SHAKE (FIPS 202),
  the SHA-2 family (FIPS 180-4), BLAKE2b (RFC 7693), Argon2id (RFC 9106),
  ChaCha20-Poly1305 (RFC 8439), constant-time comparison and selection,
  memory wiping, the operating system's randomness and the JSON the
  kernels carry. A test fails if a crate from outside enters either.
- **ML-KEM**: ML-KEM-512, -768 and -1024: key generation, encapsulation,
  decapsulation, and the input checks of FIPS 203.
- **ML-DSA**: ML-DSA-44, -65 and -87: key generation, signing (hedged or
  deterministic, with a context string, pure or pre-hashed) and
  verification.
- **rustls provider** (`basis-rustls`): TLS 1.3 with `X25519MLKEM768` and
  `MLKEM768` key exchange and ML-DSA certificates and handshake signatures;
  interoperates with OpenSSL 3.5 both ways. An adapter for applications
  that use rustls: it depends on rustls and ring, which the core does not.
- **PKCS#11 3.2 module** (`libbasis_pkcs11.so`): a token with persistent,
  PIN-protected keys; key pair generation, `C_EncapsulateKey`,
  `C_DecapsulateKey`, `C_Sign` and `C_Verify` (single and multi-part). Works
  with OpenSSL 3 through pkcs11-provider.
- **Hardware reference**: ρ also emits the kernels as SystemVerilog; the
  circuits are checked against the CPU kernels on every test vector, and
  their arithmetic is proved with SymbiYosys.
- **Verification**: NIST's ACVP vectors, Wycheproof's for ML-KEM, ML-DSA
  and ChaCha20-Poly1305 (3188 cases, invalid inputs among them), and
  OpenSSL interoperability; the
  hand-written primitives against their standards' test vectors and
  Python's hashlib; proofs
  in Lean and Rocq that the kernels compute FIPS 203's and FIPS 204's
  algorithms; Z3 proofs that their floating point computes those integers
  exactly; a TLA+ model of the token's concurrency checked with TLC.

Security reports and the security properties: see [SECURITY.md](SECURITY.md).

## Layout

| Path | Contents |
|---|---|
| `kernels/` | The arithmetic in ρ: `mlkem.rho`, `mldsa.rho` |
| `host/` | The `basis` Rust crate: ML-KEM and ML-DSA on the compiled kernels, with its own hashes, randomness, constant-time operations, ChaCha20-Poly1305 and Argon2id |
| `pkcs11/` | The PKCS#11 3.2 module and the `basis-token` tool |
| `rustls/` | The rustls crypto provider |
| `basis/` | The Python verification host and the FIPS 203/204 reference transcriptions |
| `check/` | Cross-checks of kernel, interpreter, fixed point, circuit and JAX |
| `formal/` | Lean and Rocq proofs, circuit proofs (`prove.py`), Z3 (`z3/`), TLA+ (`tla/`) |
| `tests/` | Tests against the reference, ACVP vectors, OpenSSL, the PKCS#11 module (the Rust host's, Wycheproof's among them, are in `host/tests/`) |
| `third_party/` | NIST's ACVP vectors and Wycheproof's, under their own terms (provenance in `third_party/README.md`) |

## Building

Requirements: Nix (the development shell provides Rust, Python, Lean, Rocq,
Yosys, SymbiYosys and the solvers), and ρ's compiler `rhoc`.

Build ρ next to this checkout. Basis is tested with ρ 1.3.1, the tag
`v1.3.1`:

```bash
git clone --branch v1.3.1 https://github.com/Shogo256/Rho_Lang ../ρ_Lang
```

```bash
(cd ../ρ_Lang && cargo build --release)
```

Basis finds `rhoc` in `$RHOC`, on the `PATH`, or in `../ρ_Lang` (or
`../Rho_Lang`); the layer-3 checker (`check/`) takes ρ as a library from
`../ρ_Lang`. Enter the development shell:

```bash
nix develop path:.
```

Build the crate and the PKCS#11 module:

```bash
(cd host && cargo build --release)
```

```bash
(cd pkcs11 && cargo build --release)
```

The kernels are compiled for the building machine's CPU;
`BASIS_PORTABLE=1` compiles them for any x86-64.

## Using the Rust crate

```toml
[dependencies]
basis = { path = "../Basis/host" }
```

```rust
use basis::{DsaParameterSet, MlDsa, MlKem, ParameterSet};

let kem = MlKem::new(ParameterSet::MlKem768)?;
let (ek, dk) = kem.keygen()?;
let (shared, ct) = kem.encaps(&ek)?;
assert_eq!(*kem.decaps(&dk, &ct)?, *shared);

let dsa = MlDsa::new(DsaParameterSet::MlDsa65)?;
let (pk, sk) = dsa.keygen()?;
let sig = dsa.sign(&sk, b"message", b"context")?;
assert!(dsa.verify(&pk, b"message", &sig, b"context"));
```

`sign_deterministic`, `sign_prehashed` and `verify_prehashed` give the other
signing modes; secret keys are zeroized when dropped.

## Using the rustls provider

```toml
[dependencies]
basis-rustls = { path = "../Basis/rustls" }
rustls = { version = "0.23", default-features = false, features = ["ring", "std"] }
```

```rust
let provider = std::sync::Arc::new(basis_rustls::provider());
let config = rustls::ClientConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

The provider offers `X25519MLKEM768` and `MLKEM768` first, then ring's
classical groups; it verifies ML-DSA-44, -65 and -87 certificates and
signatures, and loads ML-DSA private keys in PKCS#8 (as OpenSSL writes
them) for `with_single_cert`. AEADs, hashes and classical keys are ring's.

## Using the PKCS#11 module

The module is `pkcs11/target/release/libbasis_pkcs11.so`. Its token keeps
its objects in `$BASIS_TOKEN_DIR` (by default `~/.local/share/basis-token`).

Initialise the token with a label, the security officer's PIN and the
user's PIN (read from standard input, one per line):

```bash
printf '%s\n%s\n' "$SO_PIN" "$USER_PIN" | pkcs11/target/release/basis-token init mytoken
```

Five wrong user PINs in a row lock the user's PIN; the security officer
unlocks it by setting a new one (`C_InitPIN`).

List the stored keys (`--login` reads the user's PIN and includes private
keys):

```bash
pkcs11/target/release/basis-token list
```

Mechanisms: `CKM_ML_KEM_KEY_PAIR_GEN`, `CKM_ML_KEM`, `CKM_ML_DSA_KEY_PAIR_GEN`
and `CKM_ML_DSA` (with `CK_SIGN_ADDITIONAL_CONTEXT` for a context string and
hedged or deterministic signing); the parameter set is `CKA_PARAMETER_SET`.

### With OpenSSL

Install pkcs11-provider (`apt install pkcs11-provider` on Debian and
Ubuntu) and add it to an OpenSSL configuration:

```
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /path/to/libbasis_pkcs11.so
pkcs11-module-token-pin = file:/path/to/pin
pkcs11-module-encode-provider-uri-to-pem = true
activate = 1
```

Generate a key on the token, then use it by its URI:

```bash
OPENSSL_CONF=basis.cnf openssl genpkey -propquery '?provider=pkcs11' -algorithm ML-DSA-65 -pkeyopt pkcs11_uri:pkcs11:object=mykey
```

```bash
OPENSSL_CONF=basis.cnf openssl pkeyutl -sign -inkey 'pkcs11:object=mykey;type=private' -rawin -in msg -out sig
```

```bash
OPENSSL_CONF=basis.cnf openssl pkey -pubin -in 'pkcs11:object=mykey;type=public' -out mykey.pub.pem
```

ML-KEM keys work the same way (`-algorithm ML-KEM-768`;
`openssl pkeyutl -decap -inkey 'pkcs11:object=…;type=private'`).

## Testing and verification

Every check CI runs (`.github/workflows/ci.yml`), in the shell it uses:

```bash
nix develop path:.#ci -c scripts/ci.sh
```

In the development shell, from the repository root:

```bash
python3 -m unittest discover -s tests -t .
```

```bash
(cd host && cargo test --release)
```

```bash
(cd pkcs11 && cargo test --release)
```

```bash
(cd rustls && cargo test --release)
```

The kernel, the interpreter, fixed point and JAX on every recorded ACVP
call, with the circuits as written and fused (`--no-circuit` leaves the
circuits out):

```bash
scripts/layer3.sh
```

The proofs:

```bash
(cd formal/lean && lake build)
```

```bash
rocq compile formal/rocq/NttLayers.v
```

```bash
python3 formal/prove.py
```

```bash
python3 formal/z3/exact.py --bounds
```

```bash
python3 formal/z3/exact.py --exhaustive
```

The TLA+ model of the token (TLC from `nix shell nixpkgs#tlaplus`):

```bash
(cd formal/tla && tlc -deadlock -config Token_TRUE.cfg Token.tla)
```

Constant time: the kernels' compilation rules and machine code, and the
Rust host's secret paths:

```bash
python3 ct/audit.py
```

```bash
python3 ct/host_audit.py
```

```bash
python3 ct/dudect.py
```

Undefined behaviour in the PKCS#11 module's pointer handling, under Miri:

```bash
(cd pkcs11 && MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test --lib pointer_paths)
```

Benchmarks:

```bash
(cd host && target/release/bench)
```

## License

AGPL-3.0, with an exception for programs that only load the PKCS#11 module
and call it through the PKCS#11 interface: they stay under whatever terms
you choose; see [NOTICE](NOTICE). A commercial license is in preparation
for products and services that cannot meet the AGPL, such as those that
build the `basis` crate in; it is to be offered once a third-party security
audit is complete. NOTICE says whom to ask. Contributions are taken on
the terms in [CONTRIBUTING.md](CONTRIBUTING.md). The test vectors in
`third_party/` are NIST's and Wycheproof's and keep their own terms.
