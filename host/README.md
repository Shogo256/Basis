# basis

ML-KEM (FIPS 203) and ML-DSA (FIPS 204) for Rust. The arithmetic core is
written in [ρ](https://github.com/Shogo256/Rho_Lang) and compiled to
native vector kernels when the crate is built; the algorithms around it are
Rust.

No dependencies: hashes (SHA-3, SHAKE, SHA-2), randomness, constant-time
operations and wiping are written in the crate.

- ML-KEM-512, -768, -1024: key generation, encapsulation, decapsulation.
- ML-DSA-44, -65, -87: key generation, signing (hedged or deterministic,
  with a context string, pure or pre-hashed), verification.

## Building

The build compiles the kernels with ρ's compiler, `rhoc`, found in `$RHOC`
or on the `PATH`:

```bash
git clone --branch v1.3.0 https://github.com/Shogo256/Rho_Lang && (cd Rho_Lang && cargo build --release)
```

```bash
export RHOC=$PWD/Rho_Lang/target/release/rhoc
```

The kernels are compiled for the building machine's CPU; `BASIS_PORTABLE=1`
compiles them for any x86-64.

## Use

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

## License

AGPL-3.0, or a commercial license; see NOTICE.
