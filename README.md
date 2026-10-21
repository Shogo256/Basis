# Basis

**The arithmetic of ML-KEM (FIPS 203) and ML-DSA (FIPS 204), written in ρ.**
One source per kernel becomes a native kernel (`.so`, C ABI), a JAX module
and a SystemVerilog circuit; a host does the bytes, the hashes, the sampling
and the control flow, and calls the kernels for every operation on
coefficients mod q (3329 for ML-KEM, 8380417 for ML-DSA). The work follows
the specification *耐量子暗号の算術核 実装仕様書* (2026-10-18) through its
first stage, M1–M4 (ML-KEM), and its second, M6 (ML-DSA), the latter in
binary64 rather than the 64-bit integer mode the specification asked ρ for
(see [ML-DSA](#ml-dsa-fips-204-the-second-stage)); and it adds the product
host the specification leaves open (§6), in Rust.

The host in Rust (`host/`), constant time and safe to call from any thread:

```rust
use basis::{MlKem, ParameterSet};

let kem = MlKem::new(ParameterSet::MlKem768)?;   // or MlKem512, MlKem1024
let (ek, dk) = kem.keygen()?;
let (key, ct) = kem.encaps(&ek)?;
assert_eq!(*kem.decaps(&dk, &ct)?, *key);
kem.zeroize();                                    // overwrite what the kernels left on the stack

use basis::{DsaParameterSet, MlDsa};

let dsa = MlDsa::new(DsaParameterSet::MlDsa65)?;  // or MlDsa44, MlDsa87
let (pk, sk) = dsa.keygen()?;
let sig = dsa.sign(&sk, b"message", b"context")?; // hedged; sign_deterministic, sign_prehashed
assert!(dsa.verify(&pk, b"message", &sig, b"context"));
```

The host in Python, on which the five layers of checks were run:

```python
from basis.mlkem import MLKEM

kem = MLKEM("ML-KEM-768")          # or ML-KEM-512, ML-KEM-1024
ek, dk = kem.keygen()
key, ct = kem.encaps(ek)
assert kem.decaps(dk, ct) == key
kem.zeroize()                      # overwrite what the kernels left in memory

from basis.mldsa import MLDSA

dsa = MLDSA("ML-DSA-65")           # or ML-DSA-44, ML-DSA-87
pk, sk = dsa.keygen()
sig = dsa.sign(sk, b"message", b"context")
assert dsa.verify(pk, b"message", sig, b"context")
```

## What is in it

| Path | What |
|---|---|
| `kernels/mlkem.rho` | The functions: the reductions `red_sub`, `red24` (the kernels', in single precision) and `red24_int` (the circuits', in whole numbers); the forward layer `combine`, `butterfly`, `layer`; the inverse `isum`, `ipick`, `ibutterfly`, `ilayer`; the base-case product `bsum`, `bmul` |
| `basis/kernels.py` | Each kernel as those functions plus declarations and calls, per shape; compiled by `rhoc`, called through `rho_kernel_exec_spaces` |
| `basis/tables.py` | The public tables: for each NTT layer its row of ζ (in forward and in inverse order), of partners and of halves; the pair, parity and γ tables |
| `kernels/mldsa.rho` | ML-DSA's functions: the reductions `red_sub`, `fold23`, `red46`, `red27`; the NTT's `combine`, `butterfly`, `layer` and inverse `isum`, `ipick`, `ibutterfly`, `ilayer`; `p2r_high`, `p2r_low`; the high and low bits for each γ2; both hints; `centred` |
| `basis/dsa_kernels.py` | ML-DSA's 59 kernels and its tables, as `kernels.py` and `tables.py` are for ML-KEM |
| `host/` | The product host, in Rust, for both: the same algorithms on the same kernels, which `build.rs` compiles with the constant-time rules enforced and links into the crate as static libraries; tests against ACVP, OpenSSL and the Python hosts' programs and tables, threads at once; `bench` and `dudect` |
| `basis/mlkem.py` | The verification host, in Python: K-PKE and ML-KEM (Algorithms 13–21), the input checks of 7.2 and 7.3, on a ρ core or on the reference |
| `basis/mldsa.py` | The verification host for ML-DSA: Algorithms 1–8 of FIPS 204 with pre-hashing, on a ρ core or on the reference |
| `basis/reference.py`, `basis/dsa_reference.py` | FIPS 203 and FIPS 204 transcribed line by line in Python integers: the oracles, sharing nothing with the kernels |
| `tests/` | Layers 1 and 2: every kernel against the reference, the NTT's algebra, NIST's ACVP vectors, OpenSSL |
| `basis/trace.py`, `basis/jaxcheck.py`, `check/` | Layer 3: the kernel, the interpreter, fixed point, the circuit (as written and fused) and JAX on every recorded ACVP call |
| `formal/prove.py`, `check/src/bin/exhaust.rs` | Layer 4: the arithmetic's circuits proved by sby and bitwuzla (`--dsa`: ML-DSA's, 64 bits wide); `red24` and `red24_int` over all 2^24 inputs |
| `pkcs11/` | Both as a PKCS#11 3.2 module, `libbasis_pkcs11.so`: a soft token on the Rust host, to be replaced by the hardware behind the same interface |
| `formal/z3/exact.py` | That the kernels' floating point computes the integers Lean's proofs are about: Z3 over the sources, bounds and every input |
| `formal/tla/Token.tla` | The PKCS#11 token as several processes share it, checked by TLC |
| `ct/` | Layer 5: the constant-time lint and code audit, and a dudect-style timing test; `host_audit.py`, the Rust host's division audit |
| `check/src/bin/synth.rs` | Area and clock of a kernel's circuit on an ECP5 (Yosys, nextpnr) |
| `vectors/acvp/` | NIST's ACVP vectors for FIPS 203 and FIPS 204 (provenance and hashes in `vectors/README.md`) |

33 kernels cover the three parameter sets: forward and inverse NTT,
base-case product, matrix-vector and inner product for k = 2, 3, 4 (and the
inverse for one polynomial), sums and a difference, and compression and
decompression for d = 1, 4, 5, 10, 11.

ML-DSA's 59 kernels cover ML-DSA-44, -65 and -87: the 8-layer NTT (also of
t1·2^13, and of c alone) and its inverse, the pointwise product and the
matrix-vector product, sums and a difference, Power2Round, the high and low
bits, both hints, and the norms and the hint count Sign's checks take; the
Rust host builds the 56 of them its steps call (not LowBits alone).

## Running it

The toolchain is the Nix shell in this directory; ρ is expected beside it
(`../ρ_Lang`, built with `cargo build --release`), or `rhoc` on the path, or
`RHOC` set.

```bash
nix develop path:.
```

```bash
python3 -m unittest discover -s tests -t .
```

```bash
scripts/layer3.sh --no-circuit
```

```bash
(cd formal/lean && lake build) && rocq compile formal/rocq/NttLayers.v
```

Circuits and side channels are designed outside Basis (see Scope, below);
their checks are kept and still run, but are no longer part of these:
`scripts/layer3.sh` without `--no-circuit`, `python3 formal/prove.py`
(`--dsa`), `python3 ct/audit.py`, `ct/dudect.py`, `ct/host_audit.py`. The
circuit checks follow ML-KEM's single-precision kernels through
`red24_int` (Layer 3, below); the dudect harness takes binary64 kernels
and was not carried over to them.

```bash
cd host && cargo test --release && target/release/bench && target/release/dudect
```

```bash
cd pkcs11 && cargo build --release && cd .. && python3 -m unittest tests.test_pkcs11
```

## Scope

Basis is the arithmetic of the two standards for the CPU, as a Rust
crate. Hardware (the SystemVerilog circuits ρ also writes, their proofs and
their synthesis) and side-channel protection (timing tests, the
constant-time audits) are being designed as a separate system, and are not
part of Basis's checks from 2026-10-21; the kernels are still compiled
with `rhoc --constant-time`, which costs nothing. The circuits' and timing
tests' results below are a record of what they showed when they were run,
and some predate the latest reductions (said where). The circuit checks are kept
runnable, so that hardware designed beside Basis has a reference to check
against: layer 3 with circuits and the circuits' proofs follow the kernels
as they change.

## Results

Measured on this machine (Intel i7-8550U, 4 cores, Linux 7.0, ρ at
00f3bb3; the fused circuits at 036a171; the Rust host, and layers 1, 2, 3
and 5 again, on the reentrant kernels of c84576e; ML-DSA on those kernels,
its layer 3 with the 64-bit fixed point of 0462503), 2026-10-18 and 19. The
five layers are those of the spec's §9.

**Layer 1, the mathematics.** Every kernel equals `reference.py` on random
inputs (hypothesis, 40 examples per property) and at the extremes; compression
and decompression over every coefficient; INTT(NTT(f)) = f; and
NTT(f · g) = NTT(f) ∘ NTT(g) against a schoolbook product mod X^256 + 1.

**Layer 2, the standard.** The Python host on the ρ core matches NIST's ACVP
vectors for FIPS 203 byte for byte: 75 key generations, 75 encapsulations and
30 decapsulations over ML-KEM-512, -768 and -1024, and the 60 key checks.
OpenSSL 3.5.5's ML-KEM agrees on keys from the same seed, ciphertexts from the
same message and the implicit-rejection key of a tampered ciphertext (8 cases
per parameter set).

**Layer 3, the three targets.** The 180 ACVP cases make 1,872 kernel calls
over the 33 kernels. On every one, the compiled single-precision kernel
equals ρ's reference interpreter in single precision, that equals the
interpreter in binary64 (the same whole numbers), and the jitted JAX module
equals the kernel — bit for bit, every call of every kernel (`scripts/layer3.sh
--no-circuit`, with ML-DSA's, 4 min). Before the kernels were single
precision (see Speed), the second leg was the interpreter in 64-bit fixed
point (32-bit while every value was under 2^29), and the circuits at that
width, as written and fused, equalled it on every call too.

The kernels' red24 multiplies by a reciprocal no circuit holds in whole
numbers, so ML-KEM has two tracks from one source: the kernels take
`red24`, and the circuits and fixed point take `red24_int`, one Barrett
with m = ⌊2^36 / q⌋, which `basis/trace.py` substitutes for it in
`NAME.circuit.rho`. The two are equal, X mod q, on every input under 2^24
(checked over all 2^24 in binary64 and 64-bit fixed point, and proved in
Lean, below), so the third leg on ML-KEM is single = fixed = binary64:
the compiled kernel's precision on its source, 64-bit fixed point on the
circuits' source, and binary64 on the kernel's. With the circuits
(`scripts/layer3.sh`, 2026-10-21, its 184 circuit runs six at a time,
24 min on 8 cores), the circuit, as written and fused, equals fixed point
on every call of all 92 kernels: ML-KEM's 33 (1,872 calls) and ML-DSA's
59 (4,988 calls), each twice. The hardware being designed beside Basis
can take `red24_int` and these runs as its reference.

**Layer 4, the circuits proved.** sby with bitwuzla, every input in range at
once, on the RTL and on the netlist Yosys synthesises:

| Function | Meaning | RTL | Netlist |
|---|---|---|---|
| `red24` | x mod q for every x < 2^24 | PASS, 132 s | PASS, 147 s |
| `red24_int` | x mod q for every x < 2^24 | PASS, 141 s | PASS, 299 s |
| `red_sub` | x mod q for every x < 2q | PASS, 1 s | PASS, 1 s |
| `combine` | f + T, f' - T mod q (Algorithm 9) | PASS, 1 s | PASS, 5 s |
| `isum`, `ipick` | f + f', f - f' mod q; the choice (Algorithm 10) | PASS, 1 s, 1 s | PASS, 4 s, 2 s |
| `bsum` | a0·b0 + a1·b1·γ, a0·b1 + a1·b0 from their reduced terms | PASS, 1 s | PASS, 4 s |

These are a record (see Scope), and the `red24` row is of a red24 since
replaced: one Barrett with m = ⌊2^36 / q⌋, at 64 bits (as two folds and a
Barrett, at 32 bits, it took 9 min 36 s on the RTL and 23 min on the
netlist). The `red24` the kernels use now multiplies by 1/q in single
precision, which no whole-number circuit holds; it is checked on every one
of its 2^24 inputs instead, through the compiled kernel
(`tests/test_arith.py`) and the interpreter at both precisions
(`check/src/bin/exhaust.rs`). The `red24_int` row is of the circuits'
red24 as it is now (2026-10-21); Yosys took 19 min to synthesise its
netlist, and with its meaning one off it fails in 1 s.

Every red24 in the kernels reduces a product of two values under q, so under
q^2 < 2^24; the parts compose into `butterfly`, `ibutterfly` and `bmul`.
Proved whole, those three did not finish in over an hour each (a product of
two free values meeting a reduction), so they are not claimed whole (they
were tried at 32 bits; Lean proves them whole, below). Each part with its
meaning one off fails in 1–6 s, so no proof is vacuous. `red24` also gives x
mod q for all 2^24 inputs in the interpreter in binary64 (6.5 s) and in
64-bit fixed point (7.9 s).

The circuits `rhoc --fuse` emits (`formal/prove.py --fuse`), where fusing
makes `combine`, `isum` and `bsum` one stage instead of two, are proved on
the RTL the same way: `red24` in 97 s, the other five in 1 s each. On the
netlist they were proved for the 32-bit `red24` (14 min 23 s); for the
64-bit one, Yosys did not finish synthesising the fused `red24` in two and
a half hours, and that netlist proof is not claimed. Fused whole,
`butterfly`, `ibutterfly` and `bmul` did not finish in an hour each either
(at 32 bits).

**Layer 5, constant time.** (a) `rhoc --constant-time` with the tables public
passes all 33 kernels and refuses them without `--public`. (b) In the code the
compiler produced: no call to sqrt, exp, log, sin, cos or pow; every `fdiv` by
a constant; the only division instructions are compression's division by q
(`vdivpd`, `vdivsd`). (c) `ct/dudect.py`, a million calls per kernel, fixed
against random secrets, Welch's t on all calls and below the 50th to 99th
percentiles: `ntt_k3` 1.77, `intt_k3` 0.99, `matvec_k3` 1.85, `inner_k3` 1.11
(measured again with the one-Barrett `red24`; A/A at most 2.31),
`compress_d10_k3` 1.11, `compress_d1_k1` 1.66, `decompress_d10_k3` 1.23,
`add_k3` 0.55 at most, and A/A at most 1.99 — under 4.5, so no leak shows. The
harness took three tries. The first two copied each input in just before its
call, and an A/A run with them gave |t| up to 106 on a 350-cycle kernel — the
copy, not the kernel; inputs are now written ahead in batches, as dudect does.
The third drew a random value for class 1's cells only (a division the
compiler put behind a branch on the class), and that alone made class 1's
calls measure slower afterwards: `decompress_d10_k3` crossed 4.5 in four of
twelve runs, the sign changing, and an ML-DSA sum (`dsa_add_r4`, no branch in
its code) gave |t| up to 28, where a C driver of the same kernel showed
nothing. The preparation now does the same work for both classes, and both
are clean. The CPU is an i7-8550U (Kaby Lake R); the kernels' division by q
in compression showed no dependence here, which says nothing about cores
whose divider has an early exit (§12, risk 3).

**Memory.** `rho_kernel_zeroize`: after one `ntt_k3` call 9,981–9,985
values in [1, q) lie on the stack below the caller (13 spaces of 768
coefficients); after zeroize, 1, which was there before the call too.

**The Rust host** (`host/`). The same algorithms as `basis/mlkem.py`, on
the same kernels: `build.rs` writes each kernel's program as `kernels.py`
does (a test holds all 33 to `kernels.py`'s text, and the 31 table rows to
`tables.py`'s bits) and compiles it with `rhoc --constant-time`, so a kernel
that breaks the rules fails the build. It matches the ACVP vectors as the
Python host does (75 key generations, 75 encapsulations, 30 decapsulations,
60 key checks), and OpenSSL on 24 fresh seeds a run (keys, ciphertexts and
the implicit rejection). Constant time: no branch, index or division depends
on a secret; coefficients are reduced by a masked subtraction and the
re-encryption check compares every byte and selects the key with `subtle`.
`ct/host_audit.py` disassembles the host, sha3, keccak, subtle and zeroize,
and the kernels linked in (1,202 functions, with ML-DSA's), and finds no
division on the secret path; each kernel's runtime divides its cell count by
the thread count to split a sweep, public sizes only (a `%` planted in
the reduction is found in the two functions it is inlined into); `dudect`
on Decaps-768, 10^5 calls a test, with the preparation the same for both
classes: valid against rejected ciphertexts |t| 0.96 (A/A 1.02), and a fixed
key against keys that share its matrix seed ρ and differ in every secret 1.32
(A/A 1.91), both under 4.5. Against wholly fresh keys it is 103.5, from ρ: Â
is sampled by rejection, in a time that depends on ρ (about 8,000 of a million
cycles), which is public and allowed to (§6). The conditional jumps of the
functions that unpack and sample secrets test lengths, counters and the
parameter set only (read off the disassembly). Secrets are overwritten
when dropped; `MlKem::zeroize` overwrites the kernels' stack.

Eight threads may call it at once, each on a default stack: ρ's kernels are
now reentrant (their table of pointers was the library's own, and two
calls at once read each other's: 988 wrong of 1,600 from eight threads),
and a fused intermediate no longer takes stack it never uses (the
matrix-vector product for k = 4 needed 2.1 MB, more than a thread is
given; now 222 KB). A test runs ACVP cases on eight threads at once.

**Speed, against §10's design values** (`scripts/bench.py`, quiet machine).

| What | Measured | §10 design value |
|---|---|---|
| `ntt_k3`, one thread, at the C ABI | 10.2 us (best of 20 x 200; 31.7, 23.8, then 17.5, before the three changes below) | start under 50 us, aim for 20 us |
| `intt_k3` / `matvec_k3` / `inner_k3` / `basemul_k3` | 9.8 / 24.8 / 7.5 / 3.0 us (29.8 / 76.9 / 25.0 / 11.2 at first) | — |
| `compress_d10_k3` / `decompress_d10_k3` | 0.9 / 0.6 us | — |
| ML-KEM-768 Encaps, Python host | 0.93 ms best, 1.02 ms median of 300 | under 1 ms |
| ML-KEM-768 KeyGen / Decaps | 0.67 / 1.07 ms best (0.72 / 1.17 median) | — |
| ML-KEM-512 KeyGen / Encaps / Decaps | 0.44 / 0.67 / 0.80 ms best | — |
| ML-KEM-1024 KeyGen / Encaps / Decaps | 0.90 / 1.18 / 1.35 ms best | — |
| ML-KEM-768 Encaps, Rust host | 159–168 us best (see below; 254, 218, then 147 in earlier sessions) | under 1 ms |
| ML-KEM-768 KeyGen / Decaps, Rust host | 118 / 202 us best | — |
| ML-KEM-512 KeyGen / Encaps / Decaps, Rust host | 69 / 104 / 136 us best | — |
| ML-KEM-1024 KeyGen / Encaps / Decaps, Rust host | 169 / 217 / 277 us best | — |
| Encaps-768, Rust host, 1 / 2 / 4 / 8 threads | 5,807 / 10,908 / 17,541 / 21,092 calls/s | — |
| OpenSSL 3.5.5, ML-KEM-768 KeyGen / Encaps / Decaps | 57 / 35 / 57 us | — |

`ntt_k3` meets the aim, by two changes. Of its 14 sweeps (`rhoc
build/ntt_k3.rho --explain` lists them), the seven that read a partner by
`⌷` ran one cell at a time, half the transform; ρ now runs a gather a vector
at a time (the remedy §12, risk 6, names), each lane loading its own cell,
and every sweep is vector: 31.7 to 23.8 us, bit for bit the same through
layers 1–3. The four loads a vector still takes one by one, with no AVX-512
on this machine to gather them. Fusing the gather into the butterfly's sweep
as well (7 sweeps for 14) did not help: the time is the arithmetic, not the
memory. So `red24` became one Barrett reduction with m = ⌊2^36 / q⌋ (exact
or one short for every product under 2^24) where it was two folds by 2^16
and a Barrett on what was left, a third of the operations: 23.8 to 17.5 us,
the matrix-vector product 68 to 27. Then the kernels became single
precision, eight lanes to a vector step where binary64 has four: every
whole-number value of ML-KEM is under q^2 < 2^24, which single precision
holds exactly, and red24 multiplies by the reciprocal of q, ⌊X·(1/q)⌋
being the quotient or one off either way, then adds or subtracts q once
(`rfix`). On battery, alongside, ntt_k3 went from 27.5 to 17.0 us. ML-DSA's
products reach 2^46 and stay binary64. The first kernels took 64 us at the ABI
(137 sweeps); writing the reductions so that they fuse, passing the table
rows as inputs, and ρ's vector path for a row stretched over rows brought it
to 31.7. The first host took 5.2 ms per Encaps, mostly in a key check done
on Python bit lists and in sampling the matrix one entry at a time.

The single-precision kernels take two fifths less time than the binary64
ones (`ntt_k3` 17.5 to 10.2 us), but the matrix-vector product, whose time
is its many products' sums, barely moves (26.9 to 24.8), and the host does
more than half of the work: in alternated runs of the two hosts, the same
session and conditions, single precision makes Encaps-768 5 % faster (A,
binary64: 168–176 us; B, single: 159–168) and KeyGen and Decaps 10 % (136–
139 against 122–129; 224–230 against 202–207). The machine ran slower that
session than in the one that measured 147 us for Encaps: numbers from
different sessions are not to be compared closely. A single-precision
kernel's inputs and OUTPUT are converted from and to the host's binary64 in
a per-thread scratch wiped after each call.

The Rust host's numbers are the best of four runs of
`host/target/release/bench` (20 x 200 calls each), on the charger, with
OpenSSL's (`openssl speed -seconds 3`, the better of two) measured
alongside; the machine's other work moves a run's best by about a tenth.
The Python host's rows are from before the vector gather and the new
`red24` (measured again on battery, which is slower all round: Encaps-768
1.32 ms). The Rust host takes 4.2 times OpenSSL's time for Encaps-768 (it
was six), OpenSSL's arithmetic being hand-written in integers: at first the
kernels were 177 us of Encaps-768's 254 (its eleven calls, each measured at
the C ABI). Now, timed inside the host, Encaps-768 is 47 % kernels, 25 %
hashing (Â's nine SHAKE-128 streams, the PRF, H(ek), G) and 27 % the rest
(decoding, sampling, encoding, the key check); Decaps alike. The kernels
alone take more than OpenSSL's whole Encaps: they compute in binary64, four
lanes to an AVX2 register, where OpenSSL's NTT works on 16-bit integers,
sixteen to a register. Closing that would take integer or single-precision
lanes in ρ, which the fixed-point and integer models the proofs rest on do
not have; it was not attempted. Encaps on four threads at once
gives three times one thread's calls, on four cores.

**Circuits on an ECP5-85k**, as they were at 32 bits, before `red24` became
one Barrett reduction (`--fixed 32.0`, Yosys 0.67 and nextpnr 0.11 out of
context; before the stage pipelining of M5; `check/src/bin/synth.rs`, which
now synthesises at 64 bits). The 64-bit circuits have not been synthesised:
their products of two variables take more DSP blocks than these, and
`red24`'s product by a 25-bit constant is new; the numbers below are the
32-bit design's, kept as the record of it:

| Kernel | LUT4 | FF | DSP | Block RAM | Clock |
|---|---|---|---|---|---|
| `ntt_k3` | 17,211 | 9,815 | 112 | 98 | 21.9 MHz |
| `ntt_k3`, fused | 14,242 | 3,795 | 112 | 49 | 7.3 MHz |
| `intt_k3` | 17,973 | 11,733 | 119 | 98 | 31.8 MHz |
| `intt_k3`, fused | 15,098 | 4,817 | 119 | 70 | 6.0 MHz |
| `matvec_k3` | 14,524 | 5,735 | 50 | 60 | 37.8 MHz |
| `matvec_k3`, fused | 10,406 | 1,452 | 50 | 23 | 5.7 MHz |
| `compress_d10_k3` | 63 | 195 | 4 | 0 | 51.9 MHz |

§10 designed `ntt_k3` at 14 DSP, 5–7k LUT4 and 7–9 block RAMs, fitting an
ECP5-25k, and 30–50 MHz before pipelining; it measures 112 DSP, 17k LUT4, 98
block RAMs (it fits the 85k, not the 25k) and 21.9 MHz. The design value
assumed 18-bit products; the cells are 32-bit, so each product of two
variables takes four 18 x 18 blocks, and ρ's emitter keeps a replay copy of
the k x 256 grid for every stage that reads by `⌷`. Choosing the halves by
`ind` of a comparison rather than a product took the DSPs from 140 to 112.
With the tables as one port per layer row, the kernel needs 805 pins where
the part has 365, hence the out-of-context placement: a real design would
feed the tables from ROM (§12's open question; the numbers argue for ROM).
`--explain` with `--emit-sv` shows where it goes: 63 stages, because the
circuit, unlike the kernel, keeps every flow a function call makes; 7
products of two variables and 42 by a constant at 32 bits, which are the 112
DSP blocks; 21 replay memories.

`rhoc --fuse` (`synth KERNEL DIR --fuse`) fuses the circuit as the kernel is
fused: `ntt_k3` becomes 14 stages with 14 replay memories, `intt_k3` 21 with
21 (from 82 and 28), `matvec_k3` 7 with 6 (from 42 and 13). The fused rows
above are what that buys and costs: registers fall by 59–75 %, block RAMs by
29–62 %, LUT4 by 16–28 %, and the DSP blocks stay, the products being the
same; the clock falls three- to sevenfold, since a stage now computes a
layer's butterflies (a product and its reductions) or a whole base-case
product in one clock. Fewer replays make a call of these three 24–38 % fewer
clocks (`ntt_k3` 17,064 → 11,576), not enough to make up for it: a call of
`ntt_k3` takes 0.78 ms at 21.9 MHz and 1.59 ms fused at 7.3 MHz. So fusing
is the area half of M5 and is asked for, not the default: pipelining the
fused stages (the parts a stage computes once, into locals, are where to
cut) and narrowing the cells remain.

## ML-DSA (FIPS 204), the second stage

The specification's second stage (M6) is ML-DSA, after a 64-bit integer mode
for ρ (§2, §8): its q = 8380417 makes a product of two coefficients reach
q^2 < 2^46, and a Barrett reduction of that passes 2^53, where binary64 stops
being exact. That mode was not built. q = 2^23 - 2^13 + 1, so 2^23 = 8191 (mod
q), and folding the bits above 2^23 down, times 8191, keeps the residue and
shrinks the value: `fold23(X)` is exactly X - ⌊X / 2^23⌋·q, and one fold
takes any X < 2^46 under 2^36 + 2^23; a Barrett reduction with m = ⌊2^39 /
q⌋ = 65600 (its product under 2^52.1) and one conditional subtraction
finish (`barrett39`, `red46`). Until 2026-10-21 three folds did the work of
the Barrett step, a third more operations. ML-DSA's arithmetic is
therefore in binary64 like ML-KEM's, every value an integer under 2^53, with
no change to the language (`kernels/mldsa.rho`). Decompose divides by 2γ2 with
a product and a power-of-two shift (⌊s·M / 2^47⌋, M = 738919104 or 268697856,
and one comparison correcting it, checked for every r in [0, q)), so no
division instruction is left in any ML-DSA kernel, where ML-KEM's compression
keeps one.

**Layer 1.** The kernels equal `dsa_reference.py` (FIPS 204's Algorithms
6–48 in Python integers) on random inputs and at the extremes, in every shape
of the NTTs, the products, the sums, the norms and the hints; Power2Round,
HighBits and LowBits over every coefficient in [0, q), for both γ2. (Layer 3
holds every kernel, in every shape, to the interpreter.) The transcription passes every ACVP case below, and its NTT inverts
itself and multiplies as the schoolbook product mod X^256 + 1.

**Layer 2.** The Python host on the ρ core, the same host on the reference,
and the Rust host each match NIST's ACVP vectors for FIPS 204 byte for byte:
75 key generations, 360 signatures (deterministic and hedged; the external
interface pure and pre-hashed over the twelve hash functions, with a
context; the internal one, from M' or from μ) and 180 verifications, over
ML-DSA-44, -65 and -87. OpenSSL 3.5.5's ML-DSA agrees with both hosts on 12
fresh seeds a run: the same keys from ξ, the same deterministic signatures
and signatures with the same randomness, each side verifying the other's,
and a flipped bit failing on both.

**Layer 3.** Through the hosts, the 795 ACVP cases of both standards (each
checked against NIST again) call ML-DSA's kernels 26,561 times; the first 100
calls of each are kept, 4,988 over the 59 kernels. On every one the compiled
kernel equals the interpreter in binary64, the interpreter in 64-bit fixed
point (`Fixed<64, 0>`) equals it, the 64-bit circuit under Verilator, as
written and fused, equals the fixed-point interpreter, and the jitted JAX
module equals the kernel (with ML-KEM's 1,872 calls: 64 min). With
`barrett39` it was run again without the circuits (`--no-circuit`): every
call equal, 4 min.

**Layer 4.** sby with bitwuzla on the 64-bit circuits (`prove.py --dsa`):
`fold23` is X - ⌊X / 2^23⌋·q for every X < 2^46 (26 s), and `barrett39` is Y
mod q for every Y < 2^36 + 2^23 (71 s on the RTL; its netlist was not
proved), whence `red46`; `red27`, `red_sub`, `combine`, `isum`,
`ipick`, Power2Round's two halves, HighBits and LowBits for both γ2, both
hints for both, and `centred` are proved on the RTL in 1–12 s each and on the
netlist in 1–42 s; each with its meaning one off fails. `red46` whole, X mod q
over all of [0, 2^46), did not finish in 30 min with three folds nor in 28
with one and a Barrett, nor `fold23` on the netlist in an hour; Lean proves
it whole (M7, below). The proof found the one fault this stage had: the kernels
compared against halves (`Q1 > 43.5`), right in binary64, but in fixed point
with no fraction bits a literal rounds to an integer, half away from zero,
and `Q1 > 44` drops the case Q1 = 44; HighBits, LowBits and both hints were
wrong in the circuit and the fixed-point interpreter. Every comparison is now
of integers against an integer.

**Layer 5.** `rhoc --constant-time` with the tables public passes all 59;
no transcendental, every `fdiv` by a power of two, and no division
instruction in the machine code. `ct/dudect.py` on the ten kernels that see
secrets (s1 and t0 through both NTTs and the pointwise product, the mask y
through the matrix product, w through HighBits, the low bits' norm and the
hint, z's norm, Power2Round, a sum), a million calls each: |t| at most 2.47,
A/A at most 2.15 (with three folds in `red46`; with `barrett39`, before
side channels left Basis's checks, the four transform and product
kernels gave |t| at most 2.97, A/A 2.11). `ct/host_audit.py` finds no
division on the Rust host's secret path (1,202 functions with rustc 1.96,
1,225 with 1.98, ML-DSA's with ML-KEM's). What takes a variable
time does so as FIPS 204 has it: Sign repeats until a candidate passes its
checks, and the rejection sampling is of Â (public ρ), of s1 and s2 (the
secret ρ', whose rejected bytes are discarded) and of SampleInBall (c̃). A
timing test of Sign as a whole is therefore not one of fixed against random
secrets, and was not run.

**Speed** (`host/target/release/bench`, best of four runs, on the charger,
with `barrett39`; OpenSSL 3.5.5 measured alongside, the better of two
`openssl speed` runs):

| | KeyGen | Sign (best; the runs' medians) | Verify |
|---|---|---|---|
| ML-DSA-44, Rust host | 163 us | 744; 960–1,266 us | 193 us |
| ML-DSA-65, Rust host | 270 us | 1,345; 1,711–2,146 us | 321 us |
| ML-DSA-87, Rust host | 429 us | 1,451; 2,104–2,353 us | 507 us |
| ML-DSA-44 / -65 / -87, OpenSSL | 142 / 241 / 347 us | 775 / 1,245 / 1,395 us | 154 / 236 / 369 us |

That ML-DSA's time went
mostly to SHAKE, as this said, was a guess, and wrong: timed inside the
host (a counter around every kernel call), the kernels are 63–69 % of Sign
and 32–42 % of KeyGen, SHAKE and the host's own work the rest. `red46`
was most of the kernels' arithmetic; as one fold and a Barrett step
(`barrett39`) where it was three folds, the kernels take a fifth less and
Sign 10–18 % less (two runs of each, alternated, the same conditions:
ML-DSA-44 1,528 and 1,548 us to 1,296 and 1,233; -65 2,512 and 2,392 to
2,208 and 2,089; -87 2,839 and 2,704 to 2,555 and 2,527, in the
instrumented build). With it, Sign is level with OpenSSL's (0.96–1.08
times), KeyGen and Verify 1.1–1.4 times. (On battery, at
the `powersave` governor's 0.8 GHz and before the gather, the Rust host took
1.3 to 1.8 times OpenSSL's, which ran alongside it.)

## PKCS#11 module

`pkcs11/` is ML-KEM and ML-DSA behind PKCS#11 3.2, the interface HSMs and
smart cards give applications, so that one written against it runs on
Basis now and on the hardware later with no change but the module it
loads. It is a soft token: one slot, its keys in a directory, the
operations those of the Rust host.

- Key pairs with `CKM_ML_KEM_KEY_PAIR_GEN` and `CKM_ML_DSA_KEY_PAIR_GEN`,
  the parameter set from `CKA_PARAMETER_SET` (all six).
- `C_EncapsulateKey` / `C_DecapsulateKey` with `CKM_ML_KEM`; the shared
  secret comes back as a 32-byte `CKK_GENERIC_SECRET` object.
- `C_Sign` / `C_Verify` with `CKM_ML_DSA` (pure ML-DSA), with a context
  string and hedged or deterministic signing through
  `CK_SIGN_ADDITIONAL_CONTEXT`; also in parts (`C_SignUpdate`,
  `C_SignFinal` and the same for verifying), the message gathered and
  signed whole, as ML-DSA must.
- `C_InitToken`, `C_InitPIN`, `C_SetPIN`, `C_Login`, `C_Logout`: a security
  officer's PIN and a user's, and private objects seen and used only while
  the user is logged in.
- `C_CreateObject` imports a key in its FIPS 203 or 204 encoding;
  `C_GetAttributeValue`, `C_FindObjects*`, `C_DestroyObject`,
  `C_GenerateRandom`. A private key is sensitive and not extractable unless
  its template says otherwise.
- The 3.2 and 2.40 interfaces through `C_GetInterface`, and
  `C_GetFunctionList`; what it does not do returns
  `CKR_FUNCTION_NOT_SUPPORTED`.

A token object (`CKA_TOKEN` true) is kept in `$BASIS_TOKEN_DIR` (by
default `~/.local/share/basis-token`, owner-only) and seen by every
process that loads the module. `src/store.rs` is all of it, and the part
hardware replaces: the token's master key wrapped under each PIN (Argon2id,
19 MiB and two passes, then ChaCha20-Poly1305), and each object in a file
of its own, a public key in the clear and anything else sealed under the
master key with the file's name bound in. A wrong PIN fails the seal, so
nothing else records the PINs. `basis-token` initialises the token and
lists what it holds:

```bash
printf '%s\n%s\n' "$SO_PIN" "$USER_PIN" | pkcs11/target/release/basis-token init mytoken
```

Several processes can share one token, and how they interleave is checked
by TLC (`formal/tla/Token.tla`, `tests/test_tla.py`). As first written,
the module read the token's record and wrote it back without a lock, and
went on with the master key it had logged in with whatever another process
did meanwhile; TLC found four ways that goes wrong, each in 9 to 13 steps:
a changed PIN comes back when two changes cross; an officer logged in
before another process initialised the token again gives the user a PIN
to the old master key; a user logged in before it seals a new key under
the old master key, after which every login fails; and a key loaded before
another process destroyed it, or initialised the token, still signs. The
fix: the directory's `lock` is held from reading the record to writing on
its strength, the record names its master key (an epoch, new with each
`C_InitToken`), and a process checks under the lock that it is still the
one it holds before it seals a key, sets a PIN or uses a stored key (else
its login ends), and that the key's file is still there. TLC finds none of
the four in any reachable state of two processes (16,868 states, 4 s) or
of three (1,736,876 states, 2 min, `Token_TRUE_big.cfg`), and still finds
each without the fix. The C client plays the other process with
`basis-token` and checks each case; the module from before the fix fails
seven of those checks.

The module is entered through raw pointers from C and reads files anyone
with the directory can change, and a panic in either path aborts the
application that loaded it. Property tests (`proptest`, in `src/lib.rs`
and `src/store.rs`) drive the C functions with any template, key bytes of
any key's length, contexts and hedging values, real keys against junk
ciphertexts and signatures, and attribute buffers of any size, and feed
the store any token record and object file: nothing panics, no attribute
is written past its buffer, no private key's value comes out (the test
counts what each call returned, so that cases stopping at an import do not
pass for coverage). The C client's 132 checks pass with the module's C
side and the client built with AddressSanitizer and UndefinedBehavior-
Sanitizer, which report nothing. Miri (nightly) runs `pointer_paths`,
every path that reads or writes through a caller's pointer short of the
kernels, which it cannot run: no undefined behaviour under Stacked Borrows
or Tree Borrows. It found one in that test's first version, which wrote a
mechanism parameter directly while the module held a pointer to it.

```bash
cd pkcs11 && MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test --lib pointer_paths
```

What a soft token cannot do: the master key and the keys in use are in the
process's memory while the user is logged in, and nothing limits guesses at
a stolen directory's PINs but Argon2's cost, so the PINs had best be long.
One operation runs per session at a time, under one lock.

The C side, the function list in the header's own types and its 104
entries, is written from the header by `gen_shim.py`, which also writes
the Rust constants and a file of `_Static_assert`s that fails to compile if
any of them differs from the header. It is built against p11-kit's
`pkcs11.h` (`PKCS11_INCLUDE` names another). p11-kit's header passes
`C_DecapsulateKey`'s ciphertext length by pointer, not by value as the
standard does; the module takes either (a value up to 2^16 is a length; above it, a pointer).

`tests/test_pkcs11.py` builds the module and a C application written
against the header alone (`pkcs11/tests/client.c`), which loads it with
`dlopen` and runs 132 checks: initialising the token and setting both
PINs, refusing a wrong PIN and a private key before login; over the six
parameter sets, key pairs, both KEM directions with the shared secrets
compared, signing and verifying with and without a context, tampering,
import, finding by label, and the end of session objects; then a pair kept
on the token and one destroyed, the module finalised and loaded afresh,
the kept pair found again after login (only its public half before) and
signing, its value still sensitive, the user's PIN changed; then another
process, `basis-token`, sees the kept pair too, and initialises the token
again under this one's logins. OpenSSL 3.5 is the other party: it encapsulates to the
token's ML-KEM key (the token decapsulates and the secrets agree) and
verifies the token's ML-DSA signatures with their context.

OpenSSL applications need no provider of Basis's own: pkcs11-provider
1.2.0 (Debian's and Ubuntu's `pkcs11-provider`) loads the module and
carries ML-KEM and ML-DSA to it. `pkcs11/tests/via_openssl.c`, an
application of the system's OpenSSL 3.5.5 built against nothing of
Basis, makes all six key pairs on the token through
`EVP_PKEY_keygen`, signs there and has OpenSSL's own ML-DSA verify (and
refuse a flipped bit), and has OpenSSL's own ML-KEM encapsulate to the
token, which decapsulates to the same secret: 31 checks, and the
provider's log shows the six key pairs, three signatures and three
decapsulations reaching the module. The test skips without
pkcs11-provider; `PKCS11_PROVIDER` names its `pkcs11.so` if it is not
installed. The same test runs the `openssl` command, one process a step:
`genpkey` makes an ML-DSA-65 and an ML-KEM-768 key pair on the token, a
later `pkeyutl -sign -rawin` signs with the first by its URI and OpenSSL
alone verifies, OpenSSL alone encapsulates to the second and a later
`pkeyutl -decap` gets the same secret on the token; with a wrong PIN the
key is not found. The configuration it uses:

```
[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /path/to/libbasis_pkcs11.so
pkcs11-module-token-pin = file:/path/to/pin
pkcs11-module-encode-provider-uri-to-pem = true
activate = 1
```

```bash
openssl genpkey -propquery '?provider=pkcs11' -algorithm ML-DSA-65 -pkeyopt pkcs11_uri:pkcs11:object=mykey
```

```bash
openssl pkeyutl -sign -inkey 'pkcs11:object=mykey;type=private' -rawin -in msg -out sig
```

The key is named by its `pkcs11:` URI; the PEM `genpkey` prints holds
that URI, but `pkeyutl` did not load it from a file here.

## Proofs in Lean and Rocq (M7)

The specification's M7 proves the arithmetic in a proof assistant, where
layer 4 checks circuits with a solver. For both standards it is done for the
whole of both transforms, for every input, with the provers' core libraries
alone (Lean 4.30, no Mathlib; Rocq 9.1, no standard library). The theorems:

- **The kernels' forward NTT is Algorithm 41** (`rhoNtt_eq_alg41`): for
  every polynomial with coefficients in [0, q), eight table-driven layers of
  `butterfly` with `red46`, as `kernels/mldsa.rho` and `build_tables` write
  them, give what FIPS 204's loops give in Z_q.
- **The kernels' inverse NTT is Algorithm 42** (`rhoIntt_eq_alg42`): the
  eight layers of `ibutterfly` and the scaling by 256^-1 = 8347681, likewise.
- **ML-KEM's are Algorithms 9 and 10 of FIPS 203** (`Kem.rhoNtt_eq_alg9`,
  `Kem.rhoIntt_eq_alg10`): seven layers each way, and the scaling by 128^-1
  = 3303, for every polynomial with coefficients in [0, 3329), of the
  transcribed butterflies with `red24` taken as what it computes, X mod q.
  That red24 does is not proved but checked on every one of its 2^24 inputs
  (it rounds in single precision; see Speed). ML-KEM's seven layers are
  ML-DSA's first seven, and its inverse layers ML-DSA's last seven, tables
  and indices alike, so the structure proved for ML-DSA serves;
  `KemArith.lean` proves both butterflies.

- **Every kernel that works cell by cell is its algorithm** (`DsaPoint.lean`,
  `KemPoint.lean`), for every input in range: ML-DSA's pointwise and
  matrix-vector products, sums and differences, Power2Round (Algorithm 35),
  Decompose, HighBits and LowBits for both γ2 (36-38), whose division by
  2γ2 the kernels do by a product and a power-of-two shift corrected once,
  MakeHint as Sign calls it (39), UseHint (40) and the centred value a norm
  takes; ML-KEM's base-case product (Algorithms 11 and 12), the
  matrix-vector and inner products' sums, Compress_d for every d and
  Decompress_d for every d ≥ 1, and the sum and difference.

**Of the sources themselves.** The functions the theorems are about are
not transcribed by hand: `rhoc --emit-lean` writes `kernels/mldsa.rho` and
`kernels/mlkem.rho` as Lean definitions over the integers
(`formal/lean/Basis/Gen/`, by `formal/lean/generate.py`; `layer` and
`ilayer`, which gather, are left out, their structure being proved
above), and `LinkDsa.lean` and `LinkKem.lean` prove each generated function
equal to the one the proofs were made on, on the inputs the kernels give
it. The theorems are stated again of the generated definitions
(`Dsa.srcNtt_eq_alg41`, `Dsa.srcIntt_eq_alg42`, `Dsa.source_decompose`,
`Dsa.source_power2round`, `Dsa.source_makehint`, `Dsa.source_usehint`,
`Dsa.source_centred`; ML-KEM's red24 is not generated, its reciprocal
being no whole number, nor what calls it, so ML-KEM's transforms and
base-case product are proved of their transcriptions). The circuits'
`red24_int` is generated, and `source_red24_int` proves it X mod q on
every input under 2^24, and so equal to the kernels' red24
(`red24Int_eq_red24`); its widest intermediate is under 2^49
(`red24Int_product_lt`). The kernels' programs, which `basis/kernels.py`
and `dsa_kernels.py` wrap around those functions, are generated too
(`--lean-program-only`; `Gen/MlkemKernels.lean`, `Gen/MldsaKernels.lean`):
the 51 that work cell by cell, from compression to the hints and the
matrix-vector product's sum, each proved in `LinkKernels.lean` to compute
its standard's value at every cell for every input in range; the 41 with a
gather or a fold (the transforms, the base-case product, the sums over a
polynomial, the norms) are left out and named. `tests/test_formal.py`
fails when a source changes and the generated files are not written
again (with
`BASIS_LEAN=1` it builds the proofs too).

No proof uses `sorry`; each rests on Lean's own axioms (`propext`,
`Quot.sound`, and for some of the integer case splits `Classical.choice`;
`#print axioms`). How:

- `formal/lean/Basis/Red46.lean`: `fold23`, `red46`, `red27`, `red_sub`,
  `combine`, `butterfly`, `isum`, `ipick` and `ibutterfly`, transcribed over
  the naturals and integers. `red46 X = X mod q` for every X < 2^46, which
  the solver did not finish in 30 minutes; each fold's bounds, and that no
  intermediate exceeds its input (so every value is an integer under 2^53,
  which binary64 holds exactly: the step from these numbers to the kernel's
  doubles); both butterflies' halves mod q.
- `formal/lean/Basis/NttLayers.lean`: a layer of either kind (the kernels'
  sweep, each cell finding its partner, half and ζ in the tables; FIPS 204's
  loops over blocks, updating the array in place) written once over any
  type of values, and run on symbols: all eight layers each way agree,
  decided by Lean's kernel (`decide +kernel`, about two minutes and 7 GB).
- `Ntt.lean`, `Intt.lean`: both kinds commute with evaluating the symbols,
  so they agree on any values; with Z_q's halves, the kernels' butterflies
  compute them for inputs under q and return values under q, so the eight
  layers compose.
- `DsaPoint.lean`, `KemPoint.lean`: each kernel's function transcribed and
  set against the standard's, by `omega` over every input (the quotient by
  2γ2 from the product and shift is the true quotient for every r < q:
  0.7 s); PAIR's j xor 1 by computation over the 256 coefficients.
- `formal/rocq/NttLayers.v`: the layer structure again, independently, in
  Rocq, by computation (under a second).

The transcriptions of Algorithms 41 and 42, and of the kernels, were
evaluated in Lean on a polynomial and equal `dsa_reference.py`'s `ntt` and
`ntt_inv`, which pass NIST's vectors, and ML-KEM's likewise equal
`reference.py`'s; so do the transcriptions of Power2Round, Decompose,
MakeHint, UseHint and mod± on 612 values with the edges, of MultiplyNTTs,
and of Compress and Decompress at every input of every d. Each proof was
checked to fail with its subject changed (a fold fewer in red46; red24's
last red_sub dropped, or its shift by 2^35 for 2^36; q off by two; the `+ q` dropped from the upper half; a ζ taken from
the wrong place; 3304 for 3303; HighBits' wrap at 43 for 44; the quotient's
correction dropped; 1665 for 1664 in Compress).

**From whole numbers to floating point** (`formal/z3/exact.py`,
`tests/test_exact.py`). Lean proves the functions over the integers; the
kernels compute them in floating point, ML-DSA's in binary64 and ML-KEM's
in single precision. That IEEE 754 arithmetic on these expressions gives
the integers is proved three ways, the expressions read from the sources
(`kernels/*.rho`, Compress and Decompress from `basis/kernels.py`), and
each check run with its whole-number side one off as well, which must
fail:

- Bounds, for all 43 functions (26 s): every intermediate value, by
  interval arithmetic split over each value of a half, hint or parity
  input, is under 2^53 for ML-DSA and 2^24 for ML-KEM, where IEEE
  addition, subtraction and product of integers are exact and a quotient
  by a power of two and its floor are too. Where intervals cannot see it,
  Z3 proves over the integers what they need: the reductions' ranges
  (`red_sub`, `fold23`, `barrett39`, `red27`, `rfix`), and that every call
  passes arguments in its callee's domain (Barrett's dividend in [0, 2q)
  for its last `red_sub`, `fold23`'s output in `barrett39`'s domain).
- Every input, in IEEE single precision, for ML-KEM's one-input
  functions: `red24`, the product by a rounded 1/q that no bound makes
  exact, is X mod q on all 2^24 inputs (10 s); Compress and Decompress
  are FIPS 203's for every d on all of theirs. This replaces the argument
  that Compress's rounded quotient floors right.
- Directly, IEEE arithmetic (round to nearest even) against the integers
  for every input in range, by Z3, or by bitwuzla on Z3's query where Z3
  had not finished in a minute: 34 of the 43, from a second to 54
  minutes each. Not finished in an hour: ML-DSA's `fold23`, `red46`,
  `butterfly`, `ibutterfly` and `makehint_88`, ML-KEM's `butterfly`,
  `ibutterfly` and `bmul` (the bounds cover them) and `red24` (every input
  does).

Not proved: that the machine code `rhoc` makes computes the IEEE
arithmetic of these expressions (layer 3 holds the kernel to the
interpreters on every recorded call: a test, not a proof); the gather that wires a layer,
which the tables' proofs model and layers 1–3 test; the kernels' program
blocks that gather or fold (the transforms' wiring, ML-KEM's
matrix-vector and inner products' sums over k, the norms and the hint
count, the inverse's scaling after its layers), whose formulas are
transcribed in `KemPoint.lean`, `DsaPoint.lean` and the NTT files; the
reductions over a whole vector that the norms and the hint count take are
a maximum and a sum.

## Where it departs from the specification

- **Tables are passed one layer's row at a time** (`ZETA0` … `ZETA6`, and the
  same for `IZETA`, `PARTNER`, `UPPER`), each declared `1 × 256` and stretched
  over the k polynomials. ρ refuses a take of a computed value, so
  `1 ↑0 (l ↓0 ZETA)` would need two flows per table per layer (§12, risk 2);
  a row of its own is read as it is. ρ stretches an axis of length one, not
  a missing axis, hence `1 × 256`.
- **Two more kinds of kernel**: `add_k` and `sub_k1`. Encrypt adds e1, e2 and
  μ after the inverse NTT and Decrypt subtracts, outside the NTT domain, which
  the kernel list of §7 has no kernel for; and `intt_k1` for the one
  polynomial v. 33 kernels in all, where §7 counts 21.
- **The reductions are expressions** (`red_sub`, `red24`), so that
  ρ fuses each into the sweep that uses it; a layer is two sweeps (the
  partner's read by `⌷`, and the butterfly), not one (§5.2). The butterflies
  pick their half with `ind` of a comparison, one bit in a circuit, rather
  than a product by U.
- **Layer 2 uses every ACVP vector** of the three parameter sets, not a subset
  of 100, and OpenSSL 3.5 as a second oracle in place of pq-crystals' `.rsp`
  (ACVP is primary, §12 risk 7).
- **Layer 3's JAX leg** compares the JAX module with the compiled kernel, which
  is itself compared with the interpreter on the same calls.
- **Layer 4** proves each arithmetic function of one cell against its meaning
  on the RTL, and the same property on the netlist Yosys synthesises (generic
  gates), rather than a miter between the two: an RTL and a netlist that
  both meet the meaning for every input in range are equivalent over that
  range. `layer`'s arithmetic is proved in its parts (`red24`, `combine`),
  and whole in Lean (M7);
  the `⌷` that reads the partner is wiring, held to the interpreter by
  layer 3 on every recorded call.
- **`rho_kernel_zeroize`** clears the kept scratch and also overwrites the
  stack: ρ keeps every space under 64 KB on the entrypoint's stack, which is
  where all of this core's intermediates live (§8 assumed the kept scratch).
- **ρ had to change in more places than §8 lists** (all in ρ's history and
  changelog): the interval analysis ran `rhoc` out of memory on seven NTT
  layers; a row stretched over rows ran one cell at a time; fusion copied a
  fold into a reader that named it twice; the circuit and JAX emitters
  read `ind` of a comparison as the mask's indicator, wrong where a zero
  passes — found by the formal proof of the butterfly; found by the Rust
  host, a kernel was not reentrant and gave fused intermediates stack they
  never use; and, found by ML-DSA's layer 3, no 64-bit fixed format could be
  instantiated (its range's ends overflowed an i64).
- **The product host is Rust**, of the two §6 leaves open, as the one more
  easily shipped; SPARK's proofs of information flow are not had. Its
  kernels are linked into the crate, each a static library whose symbols
  rhoc prefixed with the kernel's name (`--emit-static`, `--symbol-prefix`;
  unprefixed, every kernel exports the same ones), so a program built on it
  needs no file at run time; `Kernels::load` still takes kernels from shared
  libraries in a directory.
- **ML-DSA is in binary64**, not in the 64-bit integer mode §2 and §8 put
  before it: the folds of `red46` keep every value of its arithmetic an
  integer under 2^53 (see above). The mode would still be what a 64-bit
  prime field needs.
- **Â goes to the matrix-vector kernel a column at a time** (and v̂ an entry
  at a time): written as one k x l x 256 product and a fold, ML-DSA-87's
  kernel made 112 KB of products, which ρ keeps between calls, and it would
  not have been reentrant.
- **ML-DSA's layer 3 runs on a sample**: the first 100 calls of each kernel
  of the 26,561 the vectors make, where ML-KEM's runs on all of them.
- **No CI server.** This repository has no remote; `scripts/check.sh` is what
  CI would run.
