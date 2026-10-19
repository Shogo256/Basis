# Rhodium

**The arithmetic of ML-KEM (FIPS 203), written in ρ.** One source per kernel
becomes a native kernel (`.so`, C ABI), a JAX module and a SystemVerilog
circuit; a host does the bytes, the hashes, the sampling and the control
flow, and calls the kernels for every operation on coefficients mod q =
3329. The work follows the specification *耐量子暗号の算術核 実装仕様書*
(2026-10-18) through its first stage, M1–M4, and adds the product host the
specification leaves open (§6), in Rust.

The host in Rust (`host/`), constant time and safe to call from any thread:

```rust
use rhodium::{MlKem, ParameterSet};

let kem = MlKem::new(ParameterSet::MlKem768)?;   // or MlKem512, MlKem1024
let (ek, dk) = kem.keygen()?;
let (key, ct) = kem.encaps(&ek)?;
assert_eq!(*kem.decaps(&dk, &ct)?, *key);
kem.zeroize();                                    // overwrite what the kernels left on the stack
```

The host in Python, on which the five layers of checks were run:

```python
from rhodium.mlkem import MLKEM

kem = MLKEM("ML-KEM-768")          # or ML-KEM-512, ML-KEM-1024
ek, dk = kem.keygen()
key, ct = kem.encaps(ek)
assert kem.decaps(dk, ct) == key
kem.zeroize()                      # overwrite what the kernels left in memory
```

## What is in it

| Path | What |
|---|---|
| `kernels/mlkem.rho` | The functions: the reductions `red_sub`, `fold16`, `barrett`, `red24`; the forward layer `combine`, `butterfly`, `layer`; the inverse `isum`, `ipick`, `ibutterfly`, `ilayer`; the base-case product `bsum`, `bmul` |
| `rhodium/kernels.py` | Each kernel as those functions plus declarations and calls, per shape; compiled by `rhoc`, called through `rho_kernel_exec_spaces` |
| `rhodium/tables.py` | The public tables: for each NTT layer its row of ζ (in forward and in inverse order), of partners and of halves; the pair, parity and γ tables |
| `host/` | The product host, in Rust: the same algorithms on the same kernels, which `build.rs` compiles with the constant-time rules enforced; tests against ACVP, OpenSSL and the Python host's programs and tables, threads at once; `bench` and `dudect` |
| `rhodium/mlkem.py` | The verification host, in Python: K-PKE and ML-KEM (Algorithms 13–21), the input checks of 7.2 and 7.3, on a ρ core or on the reference |
| `rhodium/reference.py` | FIPS 203 transcribed line by line in Python integers: the oracle, sharing nothing with the kernels |
| `tests/` | Layers 1 and 2: every kernel against the reference, the NTT's algebra, NIST's ACVP vectors, OpenSSL |
| `rhodium/trace.py`, `rhodium/jaxcheck.py`, `check/` | Layer 3: the kernel, the interpreter, fixed point, the circuit (as written and fused) and JAX on every recorded ACVP call |
| `formal/prove.py`, `check/src/bin/exhaust.rs` | Layer 4: the arithmetic's circuits proved by sby and bitwuzla; `red24` over all 2^24 inputs |
| `ct/` | Layer 5: the constant-time lint and code audit, and a dudect-style timing test; `host_audit.py`, the Rust host's division audit |
| `check/src/bin/synth.rs` | Area and clock of a kernel's circuit on an ECP5 (Yosys, nextpnr) |
| `vectors/acvp/` | NIST's ACVP vectors for FIPS 203 (provenance and hashes in its README) |

33 kernels cover the three parameter sets: forward and inverse NTT,
base-case product, matrix-vector and inner product for k = 2, 3, 4 (and the
inverse for one polynomial), sums and a difference, and compression and
decompression for d = 1, 4, 5, 10, 11.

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
scripts/layer3.sh
```

```bash
python3 formal/prove.py red24
```

```bash
python3 ct/audit.py && python3 ct/dudect.py
```

```bash
cd host && cargo test --release && target/release/bench && target/release/dudect
```

## Results

Measured on this machine (Intel i7-8550U, 4 cores, Linux 7.0, ρ at
00f3bb3; the fused circuits at 036a171; the Rust host, and layers 1, 2, 3
and 5 again, on the reentrant kernels of c84576e), 2026-10-18 and 19. The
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
over the 33 kernels. On every one, the compiled kernel equals ρ's reference
interpreter, the interpreter in 32-bit fixed point equals it in binary64, the
circuit at `--fixed 32.0` (Verilator) equals the fixed-point interpreter, as
written and fused (`--fuse`), and the jitted JAX module equals the kernel —
bit for bit, every call of every kernel (`scripts/layer3.sh`, 27 min with 66
circuits built by Verilator).

**Layer 4, the circuits proved.** sby with bitwuzla, every input in range at
once, on the RTL and on the netlist Yosys synthesises:

| Function | Meaning | RTL | Netlist |
|---|---|---|---|
| `red24` | x mod q for every x < 2^24 | PASS, 9 min 36 s | PASS, 23 min |
| `red_sub` | x mod q for every x < 2q | PASS, 2 s | PASS, 3 s |
| `combine` | f + T, f' - T mod q (Algorithm 9) | PASS, 3 s | PASS, 9 s |
| `isum`, `ipick` | f + f', f - f' mod q; the choice (Algorithm 10) | PASS, 3 s, 2 s | PASS, 7 s, 4 s |
| `bsum` | a0·b0 + a1·b1·γ, a0·b1 + a1·b0 from their reduced terms | PASS, 3 s | PASS, 8 s |

Every red24 in the kernels reduces a product of two values under q, so under
q^2 < 2^24; the parts compose into `butterfly`, `ibutterfly` and `bmul`.
Proved whole, those three did not finish in over an hour each (a product of
two free values meeting a reduction), so they are not claimed whole. Each
part with its meaning one off fails in 2–3 s, so no proof is vacuous.
`red24` also gives x mod q for all 2^24 inputs in the interpreter in
binary64 (40 s) and in fixed point (50 s).

The circuits `rhoc --fuse` emits (`formal/prove.py --fuse`), where fusing
makes `red24` one stage instead of four and `combine`, `isum` and `bsum` one
instead of two, are proved the same way: `red24` on the RTL in 13 min 24 s
and on the netlist in 14 min 23 s, the other five in 1–3 s each on both;
each with its meaning one off fails in 2 s. Fused whole, `butterfly`,
`ibutterfly` and `bmul` (one or two stages) did not finish in an hour each
either.

**Layer 5, constant time.** (a) `rhoc --constant-time` with the tables public
passes all 33 kernels and refuses them without `--public`. (b) In the code the
compiler produced: no call to sqrt, exp, log, sin, cos or pow; every `fdiv` by
a constant; the only division instructions are compression's division by q
(`vdivpd`, `vdivsd`). (c) `ct/dudect.py`, a million calls per kernel, fixed
against random secrets, Welch's t on all calls and below the 50th to 99th
percentiles: `ntt_k3` 1.93, `intt_k3` 1.00, `matvec_k3` 1.46, `inner_k3` 1.40,
`compress_d10_k3` 2.25, `compress_d1_k1` 1.42 at most — under 4.5, so no leak
shows. Again on the reentrant kernels: 0.65, 1.63, 1.63, 1.58, 1.91 and 1.61
(A/A at most 2.00). `decompress_d10_k3` is not clean: of twelve runs, four
crossed 4.5 (8.12 at first; on the reentrant kernels −4.69, +6.18 and +4.67,
the sign changing), the other eight gave at most 3.66, and its seven A/A runs
stayed under 3.3 (at most 2.47 on the reentrant kernels). Its code has no
branch, index or division that depends on its input; a difference that changes
sign suggests the machine (a clock that moves with the data's power, say)
rather than the code, but the test does not show that. In ML-KEM its input is
the ciphertext's u, which is public; the decompression that sees a secret (the
message, d = 1) is not this one. The harness is the third: the first two
copied each input in just before its call, and an A/A run with them gave |t|
up to 106 on a 350-cycle kernel — the copy, not the kernel. Now inputs are
written ahead in batches, as dudect does, and A/A runs stay under 3.3. The CPU
is an i7-8550U (Kaby Lake R); the kernels' division by q in compression showed
no dependence here, which says nothing about cores whose divider has an early
exit (§12, risk 3).

**Memory.** `rho_kernel_zeroize`: after one `ntt_k3` call 9,981–9,985
values in [1, q) lie on the stack below the caller (13 spaces of 768
coefficients); after zeroize, 1, which was there before the call too.

**The Rust host** (`host/`). The same algorithms as `rhodium/mlkem.py`, on
the same kernels: `build.rs` writes each kernel's program as `kernels.py`
does (a test holds all 33 to `kernels.py`'s text, and the 31 table rows to
`tables.py`'s bits) and compiles it with `rhoc --constant-time`, so a kernel
that breaks the rules fails the build. It matches the ACVP vectors as the
Python host does (75 key generations, 75 encapsulations, 30 decapsulations,
60 key checks), and OpenSSL on 24 fresh seeds a run (keys, ciphertexts and
the implicit rejection). Constant time: no branch, index or division depends
on a secret; coefficients are reduced by a masked subtraction and the
re-encryption check compares every byte and selects the key with `subtle`.
`ct/host_audit.py` disassembles the host, sha3, keccak, subtle and zeroize
(73 functions) and finds no division on the secret path (a `%` planted in
the reduction is found in the two functions it is inlined into); `dudect`
on Decaps-768, 10^5 calls a test: valid against rejected ciphertexts |t|
1.19 and 2.48 (A/A 1.10), and a fixed key against keys that share its
matrix seed ρ and differ in every secret 0.68 (A/A 3.02), all under 4.5.
Against wholly fresh keys it is 58.9 and 26.1, from ρ: Â is sampled by
rejection, in a time that depends on ρ (about 5,000 of 700,000 cycles),
which is public and allowed to (§6). The conditional jumps of the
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
| `ntt_k3`, one thread, at the C ABI | 31.7 us (best of 20 x 200) | start under 50 us, aim for 20 us |
| `intt_k3` / `matvec_k3` / `inner_k3` | 29.8 / 76.9 / 25.0 us | — |
| `compress_d10_k3` / `decompress_d10_k3` | 0.9 / 0.6 us | — |
| ML-KEM-768 Encaps, Python host | 0.93 ms best, 1.02 ms median of 300 | under 1 ms |
| ML-KEM-768 KeyGen / Decaps | 0.67 / 1.07 ms best (0.72 / 1.17 median) | — |
| ML-KEM-512 KeyGen / Encaps / Decaps | 0.44 / 0.67 / 0.80 ms best | — |
| ML-KEM-1024 KeyGen / Encaps / Decaps | 0.90 / 1.18 / 1.35 ms best | — |
| ML-KEM-768 Encaps, Rust host | 254 us best (a run's best: 254–304 us) | under 1 ms |
| ML-KEM-768 KeyGen / Decaps, Rust host | 211 / 332 us best | — |
| ML-KEM-512 KeyGen / Encaps / Decaps, Rust host | 98 / 133 / 194 us best | — |
| ML-KEM-1024 KeyGen / Encaps / Decaps, Rust host | 282 / 339 / 449 us best | — |
| Encaps-768, Rust host, 1 / 2 / 4 / 8 threads | 3,421 / 6,255 / 9,789 / 10,240 calls/s | — |
| OpenSSL 3.5.5, ML-KEM-768 KeyGen / Encaps / Decaps | 60–71 / 40–44 / 63–67 us | — |

`ntt_k3` meets the starting value and misses the aim. Of its 14 sweeps
(`rhoc build/ntt_k3.rho --explain` lists them), the seven that read a partner
by `⌷` run one cell at a time (about 2.3 us each, half the transform); a vector gather in ρ's compiler is the remedy §12
(risk 6) names, and was not done. The first kernels took 64 us at the ABI
(137 sweeps); writing the reductions so that they fuse, passing the table
rows as inputs, and ρ's vector path for a row stretched over rows brought it
to 31.7. The first host took 5.2 ms per Encaps, mostly in a key check done
on Python bit lists and in sampling the matrix one entry at a time.

The Rust host's numbers are the best of four runs of
`host/target/release/bench` (20 x 200 calls each); the machine's other work
moves a run's best by about a tenth. It is 3.7 times the Python host and a
sixth of OpenSSL, whose arithmetic is hand-written in integers: the kernels
are 177 us of Encaps-768's 254 (its eleven calls, each measured at the C ABI),
so the host is no longer what is slow. Re-measured on the reentrant kernels,
the kernels take what they took (`ntt_k3` 31.3 and 32.4, `matvec_k3` 76.1 and
79.8 us in two runs, against 31.7 and 76.9). Encaps on four threads at once
gives 2.9 times one thread's calls, on four cores.

**Circuits on an ECP5-85k** (`--fixed 32.0`, Yosys 0.67 and nextpnr 0.11 out
of context; before the stage pipelining of M5; `check/src/bin/synth.rs`):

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
- **The reductions are expressions** (`fold16`, `barrett`, `red24`), so that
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
  range. `layer`'s arithmetic is proved in its parts (`red24`, `combine`);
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
  passes — found by the formal proof of the butterfly; and, found by the
  Rust host, a kernel was not reentrant and gave fused intermediates stack
  they never use.
- **The product host is Rust**, of the two §6 leaves open, as the one more
  easily shipped; SPARK's proofs of information flow are not had. Its
  kernels are loaded at run time from the directory `build.rs` compiled
  them into (`Kernels::load` takes another), not linked in: every kernel
  exports the same symbols.
- **No CI server.** This repository has no remote; `scripts/check.sh` is what
  CI would run.
