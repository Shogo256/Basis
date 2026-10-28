// SPDX-License-Identifier: AGPL-3.0-only
//! ML-KEM (FIPS 203) with its arithmetic in ρ: the product host; ML-DSA
//! (FIPS 204) the same way in [`mldsa`].
//!
//! The host owns what the specification gives it (§6): hashing, sampling,
//! byte encoding, the control flow of KeyGen / Encaps / Decaps and the
//! implicit rejection. Every operation on coefficients mod q — NTT, the
//! products, sums, compression — is a call to a compiled ρ kernel, the same
//! kernels and in the same order as basis/mlkem.py, the host the five
//! layers of checks were run on.
//!
//! Constant time. No branch, index or division depends on a secret. The
//! bytes are packed and unpacked with shifts and masks whose counts depend
//! only on the parameter set; a coefficient is reduced by a masked
//! subtraction, not `%`; the re-encryption check of decapsulation compares
//! every byte and selects the key with a mask ([`ct`]). Sampling the matrix
//! Â is rejection sampling and takes a variable time, on public input only.
//! Secrets the host holds are overwritten when dropped ([`wipe`]); what the
//! kernels leave on the stack is overwritten by [`MlKem::zeroize`].
//!
//! The crate depends on nothing but Rust's standard library: its hashes
//! ([`hash`]), randomness ([`random`]), constant-time operations, wiping,
//! ChaCha20-Poly1305 ([`aead`]), Argon2id ([`argon2`], the one primitive
//! here whose memory accesses depend on its secret, as RFC 9106 has them)
//! and the JSON of the kernels' metadata ([`json`]) are written here.
//!
//! ```no_run
//! use basis::{MlKem, ParameterSet};
//!
//! let kem = MlKem::new(ParameterSet::MlKem768).unwrap();
//! let (ek, dk) = kem.keygen().unwrap();
//! let (key, ct) = kem.encaps(&ek).unwrap();
//! assert_eq!(*kem.decaps(&dk, &ct).unwrap(), *key);
//! kem.zeroize();
//! ```

pub mod aead;
pub mod argon2;
pub mod catalogue;
pub mod ct;
pub mod hash;
pub mod json;
pub mod kernels;
pub mod mldsa;
pub mod random;
pub mod tables;
pub mod wipe;

use std::sync::{Arc, OnceLock};

pub use wipe::Zeroizing;

pub use kernels::Kernels;
pub use mldsa::{DsaParameterSet, MlDsa, PreHash};

const Q: u32 = 3329;
const N: usize = 256;

/// The three parameter sets of FIPS 203.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl ParameterSet {
    pub const ALL: [ParameterSet; 3] = [ParameterSet::MlKem512, ParameterSet::MlKem768, ParameterSet::MlKem1024];

    /// (k, η1, η2, du, dv), Table 2 of FIPS 203.
    fn params(self) -> (usize, usize, usize, usize, usize) {
        match self {
            ParameterSet::MlKem512 => (2, 3, 2, 10, 4),
            ParameterSet::MlKem768 => (3, 2, 2, 10, 4),
            ParameterSet::MlKem1024 => (4, 2, 2, 11, 5),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ParameterSet::MlKem512 => "ML-KEM-512",
            ParameterSet::MlKem768 => "ML-KEM-768",
            ParameterSet::MlKem1024 => "ML-KEM-1024",
        }
    }

    pub fn from_name(name: &str) -> Option<ParameterSet> {
        ParameterSet::ALL.into_iter().find(|p| p.name() == name)
    }

    pub fn encapsulation_key_len(self) -> usize {
        384 * self.params().0 + 32
    }

    pub fn decapsulation_key_len(self) -> usize {
        768 * self.params().0 + 96
    }

    pub fn ciphertext_len(self) -> usize {
        let (k, _, _, du, dv) = self.params();
        32 * (du * k + dv)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The kernels could not be loaded.
    Kernels(String),
    /// The encapsulation key fails the checks of §7.2.
    EncapsulationKey,
    /// The decapsulation key or the ciphertext fails the checks of §7.3.
    DecapsulationInput,
    /// The operating system gave no randomness.
    Randomness,
    /// A key of the wrong length, or a secret key whose s1 or s2 has a
    /// coefficient outside [-η, η] (ML-DSA).
    Key,
    /// A context longer than 255 bytes (ML-DSA).
    Context,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Kernels(e) => write!(f, "the ρ kernels could not be loaded: {e}"),
            Error::EncapsulationKey => write!(f, "the encapsulation key fails the modulus check"),
            Error::DecapsulationInput => write!(f, "the decapsulation key or the ciphertext fails the checks"),
            Error::Randomness => write!(f, "no randomness from the operating system"),
            Error::Key => write!(f, "a key of the wrong length, or a secret key out of range"),
            Error::Context => write!(f, "a context longer than 255 bytes"),
        }
    }
}

impl std::error::Error for Error {}

/// A 32-byte shared key, overwritten when dropped.
pub type SharedKey = Zeroizing<[u8; 32]>;

/// Bytes that hold a secret, overwritten when dropped.
pub type Secret = Zeroizing<Vec<u8>>;

/// Polynomials, `rows x 256` coefficients in [0, q) as the kernels take
/// them; overwritten when dropped, since most hold secrets.
type Poly = Zeroizing<Vec<f64>>;

// --- hashing (§4.1) -------------------------------------------------------------

fn g(parts: &[&[u8]]) -> (Secret, Secret) {
    let out = Zeroizing::new(hash::sha3_512(parts));
    (Zeroizing::new(out[..32].to_vec()), Zeroizing::new(out[32..].to_vec()))
}

fn h(s: &[u8]) -> [u8; 32] {
    hash::sha3_256(&[s])
}

fn shake256(parts: &[&[u8]], len: usize) -> Secret {
    let mut out = Zeroizing::new(vec![0u8; len]);
    hash::shake256(parts, &mut out);
    out
}

fn j(z: &[u8], c: &[u8]) -> SharedKey {
    let out = shake256(&[z, c], 32);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&out);
    key
}

fn prf(eta: usize, s: &[u8], b: u8) -> Secret {
    shake256(&[s, &[b]], 64 * eta)
}

// --- coefficients and bytes (§4.2) -------------------------------------------------

/// v mod q for v < 2q, by a masked subtraction: no branch, no division.
fn reduce_once(v: u32) -> u32 {
    let t = v.wrapping_sub(Q);
    t.wrapping_add(Q & 0u32.wrapping_sub(t >> 31))
}

/// Algorithm 5 over every coefficient: d bits each, least significant
/// first. The loop's shape depends on d and the length only.
fn byte_encode(d: usize, a: &[f64]) -> Secret {
    let mask = (1u64 << d) - 1;
    let mut out = Zeroizing::new(Vec::with_capacity(a.len() * d / 8));
    let (mut acc, mut bits) = (0u64, 0usize);
    for &c in a {
        acc |= ((c as u32) as u64 & mask) << bits;
        bits += d;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    out
}

/// Algorithm 6 over `rows` polynomials; for d = 12 the value is taken mod
/// q, as the standard says.
fn byte_decode(d: usize, b: &[u8], rows: usize) -> Poly {
    debug_assert_eq!(b.len() * 8, rows * N * d);
    let mask = (1u64 << d) - 1;
    let mut out = Zeroizing::new(Vec::with_capacity(rows * N));
    let (mut acc, mut bits) = (0u64, 0usize);
    for &byte in b {
        acc |= (byte as u64) << bits;
        bits += 8;
        while bits >= d {
            let v = (acc & mask) as u32;
            acc >>= d;
            bits -= d;
            out.push((if d == 12 { reduce_once(v) } else { v }) as f64);
        }
    }
    out
}

/// Algorithm 8: x - y mod q with x, y sums of η bits each.
fn sample_cbd(eta: usize, b: &[u8], out: &mut [f64]) {
    let bit = |n: usize| ((b[n / 8] >> (n % 8)) & 1) as u32;
    for (i, cell) in out.iter_mut().enumerate().take(N) {
        let (mut x, mut y) = (0u32, 0u32);
        for j in 0..eta {
            x += bit(2 * i * eta + j);
            y += bit(2 * i * eta + eta + j);
        }
        *cell = reduce_once(x + Q - y) as f64;
    }
}

/// Algorithm 7: one entry of Â from SHAKE-128(ρ || a || b), rejection
/// sampling. Public input; the time it takes may vary.
fn sample_ntt(rho: &[u8], a: u8, b: u8, out: &mut [f64]) {
    let mut reader = hash::Sponge::shake128();
    reader.absorb(rho);
    reader.absorb(&[a, b]);
    let mut block = [0u8; 168];
    let mut n = 0;
    while n < N {
        reader.squeeze(&mut block);
        for c in block.as_chunks::<3>().0 {
            let d1 = c[0] as u32 + 256 * (c[1] as u32 % 16);
            let d2 = c[1] as u32 / 16 + 16 * c[2] as u32;
            if d1 < Q && n < N {
                out[n] = d1 as f64;
                n += 1;
            }
            if d2 < Q && n < N {
                out[n] = d2 as f64;
                n += 1;
            }
        }
    }
}

/// Â as k x k x 256, entry [i][j] = SampleNTT(ρ || j || i); transposed,
/// entry [i][j] = SampleNTT(ρ || i || j).
fn matrix(rho: &[u8], k: usize, transposed: bool) -> Vec<f64> {
    let mut a = vec![0.0; k * k * N];
    for i in 0..k {
        for j in 0..k {
            let (x, y) = if transposed { (i, j) } else { (j, i) };
            sample_ntt(rho, x as u8, y as u8, &mut a[(i * k + j) * N..(i * k + j + 1) * N]);
        }
    }
    a
}

/// Section 7.2: the length, and every coefficient below q (decoding and
/// encoding again gives the same bytes). On public input.
pub fn encapsulation_key_check(set: ParameterSet, ek: &[u8]) -> bool {
    let k = set.params().0;
    ek.len() == set.encapsulation_key_len() && *byte_encode(12, &byte_decode(12, &ek[..384 * k], k)) == ek[..384 * k]
}

/// Section 7.3: the lengths, and the hash of the embedded key.
pub fn decapsulation_key_check(set: ParameterSet, dk: &[u8]) -> bool {
    let k = set.params().0;
    dk.len() == set.decapsulation_key_len() && ct::eq(&h(&dk[384 * k..768 * k + 32]), &dk[768 * k + 32..768 * k + 64])
}

fn random32() -> Result<Secret, Error> {
    let mut b = Zeroizing::new(vec![0u8; 32]);
    random::fill(&mut b).map_err(|_| Error::Randomness)?;
    Ok(b)
}

// --- ML-KEM ---------------------------------------------------------------------------

/// One parameter set of ML-KEM on the ρ kernels. Cheap to clone; the
/// kernels are shared, and calls from several threads at once are safe.
#[derive(Clone)]
pub struct MlKem {
    set: ParameterSet,
    kernels: Arc<Kernels>,
}

fn bundled() -> Result<Arc<Kernels>, Error> {
    static BUNDLED: OnceLock<Result<Arc<Kernels>, String>> = OnceLock::new();
    BUNDLED.get_or_init(|| Kernels::bundled().map(Arc::new)).clone().map_err(Error::Kernels)
}

impl MlKem {
    /// On the kernels this crate was built with.
    pub fn new(set: ParameterSet) -> Result<MlKem, Error> {
        Ok(MlKem { set, kernels: bundled()? })
    }

    /// On kernels loaded from elsewhere (see [`Kernels::load`]).
    pub fn with_kernels(set: ParameterSet, kernels: Arc<Kernels>) -> MlKem {
        MlKem { set, kernels }
    }

    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    // The core: every operation on coefficients mod q is a kernel. -------------

    fn run(&self, name: &str, inputs: &[(&str, &[f64])], cells: usize) -> Poly {
        let mut out = Zeroizing::new(vec![0.0; cells]);
        self.kernels.get(name).call(inputs, &mut out);
        out
    }

    fn ntt(&self, f: &[f64]) -> Poly {
        self.run(&format!("ntt_k{}", f.len() / N), &[("F", f)], f.len())
    }

    fn intt(&self, f: &[f64]) -> Poly {
        self.run(&format!("intt_k{}", f.len() / N), &[("F", f)], f.len())
    }

    fn matvec(&self, a: &[f64], s: &[f64], e: &[f64]) -> Poly {
        self.run(&format!("matvec_k{}", s.len() / N), &[("A", a), ("S", s), ("E", e)], s.len())
    }

    fn inner(&self, t: &[f64], r: &[f64], e: &[f64]) -> Poly {
        self.run(&format!("inner_k{}", t.len() / N), &[("T", t), ("R", r), ("E", e)], N)
    }

    fn add(&self, a: &[f64], b: &[f64]) -> Poly {
        self.run(&format!("add_k{}", a.len() / N), &[("A", a), ("B", b)], a.len())
    }

    fn sub(&self, a: &[f64], b: &[f64]) -> Poly {
        self.run(&format!("sub_k{}", a.len() / N), &[("A", a), ("B", b)], a.len())
    }

    fn compress(&self, d: usize, x: &[f64]) -> Poly {
        self.run(&format!("compress_d{d}_k{}", x.len() / N), &[("X", x)], x.len())
    }

    fn decompress(&self, d: usize, y: &[f64]) -> Poly {
        self.run(&format!("decompress_d{d}_k{}", y.len() / N), &[("Y", y)], y.len())
    }

    /// Polynomials n0, n0 + 1, ... from CBD_η(PRF_η(seed, n)), one row each.
    fn sample_rows(&self, eta: usize, seed: &[u8], n0: usize, rows: usize) -> Poly {
        let mut out = Zeroizing::new(vec![0.0; rows * N]);
        for (i, row) in out.as_chunks_mut::<N>().0.iter_mut().enumerate() {
            sample_cbd(eta, &prf(eta, seed, (n0 + i) as u8), row);
        }
        out
    }

    // K-PKE (Algorithms 13-15) ---------------------------------------------------------

    fn pke_keygen(&self, d: &[u8]) -> (Vec<u8>, Secret) {
        let k = self.set.params().0;
        let (rho, sigma) = g(&[d, &[k as u8]]);
        self.pke_keygen_from(&rho, &sigma)
    }

    fn pke_keygen_from(&self, rho: &[u8], sigma: &[u8]) -> (Vec<u8>, Secret) {
        let (k, eta1, ..) = self.set.params();
        let a = matrix(rho, k, false);
        let s = self.sample_rows(eta1, sigma, 0, k);
        let e = self.sample_rows(eta1, sigma, k, k);
        let s_hat = self.ntt(&s);
        let t_hat = self.matvec(&a, &s_hat, &self.ntt(&e));
        let mut ek = byte_encode(12, &t_hat).to_vec();
        ek.extend_from_slice(rho);
        (ek, byte_encode(12, &s_hat))
    }

    /// K-PKE.Encrypt. The ciphertext is a secret in Decaps, where it is
    /// the re-encryption of the decrypted message; it is built at its
    /// length in a buffer that is wiped, never regrown.
    fn pke_encrypt(&self, ek: &[u8], m: &[u8], r: &[u8]) -> Secret {
        let (k, eta1, eta2, du, dv) = self.set.params();
        let t_hat = byte_decode(12, &ek[..384 * k], k);
        let a_t = matrix(&ek[384 * k..384 * k + 32], k, true);
        let y = self.sample_rows(eta1, r, 0, k);
        let e1 = self.sample_rows(eta2, r, k, k);
        let e2 = self.sample_rows(eta2, r, 2 * k, 1);
        let y_hat = self.ntt(&y);
        let (zero_k, zero_1) = (vec![0.0; k * N], vec![0.0; N]);
        let u = self.add(&self.intt(&self.matvec(&a_t, &y_hat, &zero_k)), &e1);
        let mu = self.decompress(1, &byte_decode(1, m, 1));
        let v = self.add(&self.add(&self.intt(&self.inner(&t_hat, &y_hat, &zero_1)), &e2), &mu);
        let mut c = Zeroizing::new(Vec::with_capacity(self.set.ciphertext_len()));
        c.extend_from_slice(&byte_encode(du, &self.compress(du, &u)));
        c.extend_from_slice(&byte_encode(dv, &self.compress(dv, &v)));
        c
    }

    fn pke_decrypt(&self, dk: &[u8], c: &[u8]) -> Secret {
        let (k, _, _, du, dv) = self.set.params();
        let u = self.decompress(du, &byte_decode(du, &c[..32 * du * k], k));
        let v = self.decompress(dv, &byte_decode(dv, &c[32 * du * k..32 * (du * k + dv)], 1));
        let s_hat = byte_decode(12, dk, k);
        let w = self.sub(&v, &self.intt(&self.inner(&s_hat, &self.ntt(&u), &[0.0; N])));
        byte_encode(1, &self.compress(1, &w))
    }

    // ML-KEM internal (Algorithms 16-18) ------------------------------------------------

    /// Algorithm 16, from the seeds d and z: (ek, dk).
    pub fn keygen_internal(&self, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Secret) {
        let (ek, dk_pke) = self.pke_keygen(d);
        self.assemble(ek, dk_pke, z)
    }

    /// A key pair from ρ, σ and z themselves rather than from d: keys that
    /// share their public matrix Â and differ in their secrets, for the
    /// timing test, which must vary the secrets and nothing public. Not
    /// FIPS 203's KeyGen.
    #[doc(hidden)]
    pub fn keygen_from_seeds(&self, rho: &[u8; 32], sigma: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Secret) {
        let (ek, dk_pke) = self.pke_keygen_from(rho, sigma);
        self.assemble(ek, dk_pke, z)
    }

    /// dk = dk_PKE || ek || H(ek) || z.
    fn assemble(&self, ek: Vec<u8>, dk_pke: Secret, z: &[u8; 32]) -> (Vec<u8>, Secret) {
        let mut dk = Zeroizing::new(Vec::with_capacity(self.set.decapsulation_key_len()));
        dk.extend_from_slice(&dk_pke);
        dk.extend_from_slice(&ek);
        dk.extend_from_slice(&h(&ek));
        dk.extend_from_slice(z);
        (ek, dk)
    }

    /// Algorithm 17, from the message m: (K, c). `ek` must have passed the
    /// check of §7.2.
    ///
    /// # Panics
    /// If `ek` is not an encapsulation key's length.
    pub fn encaps_internal(&self, ek: &[u8], m: &[u8; 32]) -> (SharedKey, Vec<u8>) {
        assert_eq!(ek.len(), self.set.encapsulation_key_len(), "encaps_internal: ek's length");
        let (key, r) = g(&[m, &h(ek)]);
        let c = self.pke_encrypt(ek, m, &r).to_vec();
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&key);
        (k, c)
    }

    /// Algorithm 18. `dk` and `c` must have passed the checks of §7.3. A
    /// ciphertext that does not re-encrypt to itself gives J(z || c), and
    /// which of the two keys is returned is chosen without a branch.
    ///
    /// # Panics
    /// If `dk` or `c` is not of its length.
    pub fn decaps_internal(&self, dk: &[u8], c: &[u8]) -> SharedKey {
        assert_eq!(dk.len(), self.set.decapsulation_key_len(), "decaps_internal: dk's length");
        assert_eq!(c.len(), self.set.ciphertext_len(), "decaps_internal: c's length");
        let k = self.set.params().0;
        let (dk_pke, ek_pke) = (&dk[..384 * k], &dk[384 * k..768 * k + 32]);
        let (hash, z) = (&dk[768 * k + 32..768 * k + 64], &dk[768 * k + 64..768 * k + 96]);
        let m2 = self.pke_decrypt(dk_pke, c);
        let (key2, r2) = g(&[&m2, hash]);
        let rejected = j(z, c);
        let c2 = self.pke_encrypt(ek_pke, &m2, &r2);
        let same = ct::eq(c, &c2);
        let mut out = Zeroizing::new([0u8; 32]);
        ct::select(&rejected[..], &key2[..32], same, &mut out[..]);
        out
    }

    // ML-KEM (Algorithms 19-21), with the checks of §7.2 and §7.3 ------------------------

    /// Algorithm 19: a fresh key pair (ek, dk).
    pub fn keygen(&self) -> Result<(Vec<u8>, Secret), Error> {
        let (d, z) = (random32()?, random32()?);
        Ok(self.keygen_internal(d[..].try_into().unwrap(), z[..].try_into().unwrap()))
    }

    /// Algorithm 20: a shared key and its ciphertext for `ek`.
    pub fn encaps(&self, ek: &[u8]) -> Result<(SharedKey, Vec<u8>), Error> {
        if !encapsulation_key_check(self.set, ek) {
            return Err(Error::EncapsulationKey);
        }
        let m = random32()?;
        Ok(self.encaps_internal(ek, m[..].try_into().unwrap()))
    }

    /// Algorithm 21: the shared key in `c`, or the implicit rejection.
    pub fn decaps(&self, dk: &[u8], c: &[u8]) -> Result<SharedKey, Error> {
        if c.len() != self.set.ciphertext_len() || !decapsulation_key_check(self.set, dk) {
            return Err(Error::DecapsulationInput);
        }
        Ok(self.decaps_internal(dk, c))
    }

    /// Overwrite the stack the kernels' calls used: call it when a key is
    /// discarded. Every kernel of every parameter set is cleared, from the
    /// depth this call runs at, on the calling thread's stack: a kernel runs
    /// on the stack of the thread that calls it, so call this on each
    /// thread that used the key.
    pub fn zeroize(&self) {
        self.kernels.zeroize();
    }
}

