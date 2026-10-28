// SPDX-License-Identifier: AGPL-3.0-only
//! ML-DSA (FIPS 204) with its arithmetic in ρ: the product host.
//!
//! As for ML-KEM, the host owns hashing, sampling, byte packing and the
//! control flow of KeyGen, Sign (its rejection loop included) and Verify,
//! and every operation on coefficients mod q is a ρ kernel, the same and in
//! the same order as basis/mldsa.py.
//!
//! Constant time. Coefficients that hold secrets are unpacked, offset and
//! taken mod q with shifts and masks, never a branch or a division. What
//! takes a variable time does so as FIPS 204 has it: Sign repeats until a
//! candidate passes its checks (the number of rounds, and which check
//! failed, depend on the rounds' values, which are discarded); the
//! rejection sampling of Â is on the public ρ, of s1 and s2 on the secret
//! ρ' (the rejected bytes are discarded), and SampleInBall's on c̃.
//!
//! ```no_run
//! use basis::{DsaParameterSet, MlDsa};
//!
//! let dsa = MlDsa::new(DsaParameterSet::MlDsa65).unwrap();
//! let (pk, sk) = dsa.keygen().unwrap();
//! let sig = dsa.sign(&sk, b"message", b"context").unwrap();
//! assert!(dsa.verify(&pk, b"message", &sig, b"context"));
//! ```

use std::sync::Arc;

use crate::hash::{self, Sponge};
use crate::{bundled, ct, random, Error, Kernels, Secret, Zeroizing};

const Q: i64 = 8380417;
const N: usize = 256;

/// The three parameter sets of FIPS 204.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsaParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// Table 1 of FIPS 204, and the divisor of q - 1 that gives γ2.
#[derive(Clone, Copy)]
struct P {
    tau: usize,
    lambda: usize,
    gamma1: i64,
    gamma2: i64,
    k: usize,
    l: usize,
    eta: i64,
    omega: usize,
    g: u32,
}

impl DsaParameterSet {
    pub const ALL: [DsaParameterSet; 3] = [DsaParameterSet::MlDsa44, DsaParameterSet::MlDsa65, DsaParameterSet::MlDsa87];

    fn p(self) -> P {
        match self {
            DsaParameterSet::MlDsa44 => P { tau: 39, lambda: 128, gamma1: 1 << 17, gamma2: (Q - 1) / 88, k: 4, l: 4, eta: 2, omega: 80, g: 88 },
            DsaParameterSet::MlDsa65 => P { tau: 49, lambda: 192, gamma1: 1 << 19, gamma2: (Q - 1) / 32, k: 6, l: 5, eta: 4, omega: 55, g: 32 },
            DsaParameterSet::MlDsa87 => P { tau: 60, lambda: 256, gamma1: 1 << 19, gamma2: (Q - 1) / 32, k: 8, l: 7, eta: 2, omega: 75, g: 32 },
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            DsaParameterSet::MlDsa44 => "ML-DSA-44",
            DsaParameterSet::MlDsa65 => "ML-DSA-65",
            DsaParameterSet::MlDsa87 => "ML-DSA-87",
        }
    }

    pub fn from_name(name: &str) -> Option<DsaParameterSet> {
        DsaParameterSet::ALL.into_iter().find(|p| p.name() == name)
    }

    pub fn public_key_len(self) -> usize {
        32 + 320 * self.p().k
    }

    pub fn secret_key_len(self) -> usize {
        let p = self.p();
        128 + 32 * ((p.k + p.l) * eta_bits(p.eta) + 13 * p.k)
    }

    pub fn signature_len(self) -> usize {
        let p = self.p();
        p.lambda / 4 + p.l * 32 * gamma1_bits(p.gamma1) + p.omega + p.k
    }
}

fn eta_bits(eta: i64) -> usize {
    (64 - (2 * eta).leading_zeros()) as usize
}

fn gamma1_bits(gamma1: i64) -> usize {
    1 + (64 - (gamma1 - 1).leading_zeros()) as usize
}

/// The pre-hash functions of HashML-DSA (Algorithm 4), with their OIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreHash {
    Sha2_224,
    Sha2_256,
    Sha2_384,
    Sha2_512,
    Sha2_512_224,
    Sha2_512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
}

impl PreHash {
    pub const ALL: [PreHash; 12] = [
        PreHash::Sha2_224,
        PreHash::Sha2_256,
        PreHash::Sha2_384,
        PreHash::Sha2_512,
        PreHash::Sha2_512_224,
        PreHash::Sha2_512_256,
        PreHash::Sha3_224,
        PreHash::Sha3_256,
        PreHash::Sha3_384,
        PreHash::Sha3_512,
        PreHash::Shake128,
        PreHash::Shake256,
    ];

    /// The name ACVP gives it.
    pub fn name(self) -> &'static str {
        [
            "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256", "SHA3-224", "SHA3-256",
            "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256",
        ][self as usize]
    }

    pub fn from_name(name: &str) -> Option<PreHash> {
        PreHash::ALL.into_iter().find(|p| p.name() == name)
    }

    /// The DER encoding of its OID: 2.16.840.1.101.3.4.2.n.
    fn oid(self) -> [u8; 11] {
        let n = [4u8, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12][self as usize];
        [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n]
    }

    fn digest(self, m: &[u8]) -> Vec<u8> {
        match self {
            PreHash::Sha2_224 => hash::sha224(m),
            PreHash::Sha2_256 => hash::sha256(m),
            PreHash::Sha2_384 => hash::sha384(m),
            PreHash::Sha2_512 => hash::sha512(m),
            PreHash::Sha2_512_224 => hash::sha512_224(m),
            PreHash::Sha2_512_256 => hash::sha512_256(m),
            PreHash::Sha3_224 => hash::sha3_224(&[m]).to_vec(),
            PreHash::Sha3_256 => hash::sha3_256(&[m]).to_vec(),
            PreHash::Sha3_384 => hash::sha3_384(&[m]).to_vec(),
            PreHash::Sha3_512 => hash::sha3_512(&[m]).to_vec(),
            PreHash::Shake128 => xof(Sponge::shake128(), &[m], 32).to_vec(),
            PreHash::Shake256 => xof(Sponge::shake256(), &[m], 64).to_vec(),
        }
    }
}

/// M' of Algorithms 2-5: pure (0 || |ctx| || ctx || M) or pre-hashed
/// (1 || |ctx| || ctx || OID || PH(M)).
fn message(m: &[u8], ctx: &[u8], ph: Option<PreHash>) -> Result<Vec<u8>, Error> {
    if ctx.len() > 255 {
        return Err(Error::Context);
    }
    let mut out = vec![u8::from(ph.is_some()), ctx.len() as u8];
    out.extend_from_slice(ctx);
    match ph {
        None => out.extend_from_slice(m),
        Some(ph) => {
            out.extend_from_slice(&ph.oid());
            out.extend_from_slice(&ph.digest(m));
        }
    }
    Ok(out)
}

// --- hashing, coefficients and bytes --------------------------------------------------------------

fn xof(mut x: Sponge, parts: &[&[u8]], len: usize) -> Secret {
    for p in parts {
        x.absorb(p);
    }
    let mut out = Zeroizing::new(vec![0u8; len]);
    x.squeeze(&mut out);
    out
}

/// H of FIPS 204: SHAKE-256.
fn h(parts: &[&[u8]], len: usize) -> Secret {
    xof(Sponge::shake256(), parts, len)
}

/// v mod q for v in (-q, q), by a mask: no branch.
fn mod_q(v: i64) -> f64 {
    (v + (Q & (v >> 63))) as f64
}

/// x mod± q for x in [0, q), by a mask.
fn centred(x: f64) -> i64 {
    let v = x as i64;
    v - (Q & (((Q - 1) / 2 - v) >> 63))
}

/// The low `bits` bits of each value, least significant first (the
/// packing of Algorithms 16-17, the values already offset).
fn pack(values: impl Iterator<Item = i64>, bits: usize, out: &mut Vec<u8>) {
    let mask = (1u64 << bits) - 1;
    let (mut acc, mut n) = (0u64, 0usize);
    for v in values {
        acc |= (v as u64 & mask) << n;
        n += bits;
        while n >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            n -= 8;
        }
    }
}

/// `count` values of `bits` bits each.
fn unpack(b: &[u8], bits: usize, count: usize) -> Zeroizing<Vec<i64>> {
    let mask = (1u64 << bits) - 1;
    let mut out = Zeroizing::new(Vec::with_capacity(count));
    let (mut acc, mut n) = (0u64, 0usize);
    for &byte in b {
        acc |= (byte as u64) << n;
        n += 8;
        while n >= bits && out.len() < count {
            out.push((acc & mask) as i64);
            acc >>= bits;
            n -= bits;
        }
    }
    out
}

/// Algorithms 30 and 32: Â, entry [r][s] from SHAKE-128(ρ || s || r) by
/// rejection sampling of 23-bit candidates, laid out column by column
/// (l x k x 256) as the matrix-vector kernel takes it. Public input.
fn expand_a(rho: &[u8], k: usize, l: usize) -> Vec<f64> {
    let mut a = vec![0.0; k * l * N];
    for r in 0..k {
        for s in 0..l {
            let mut reader = Sponge::shake128();
            reader.absorb(rho);
            reader.absorb(&[s as u8, r as u8]);
            let out = &mut a[(s * k + r) * N..(s * k + r + 1) * N];
            let (mut j, mut block) = (0, [0u8; 168]);
            while j < N {
                reader.squeeze(&mut block);
                for c in block.as_chunks::<3>().0 {
                    let z = c[0] as i64 | (c[1] as i64) << 8 | ((c[2] & 127) as i64) << 16;
                    if z < Q && j < N {
                        out[j] = z as f64;
                        j += 1;
                    }
                }
            }
        }
    }
    a
}

/// Algorithm 31: coefficients in [-η, η], mod q, from SHAKE-256(seed)'s
/// half-bytes. Which half-bytes are kept depends on the (secret) seed, as
/// in FIPS 204; the value of a kept one is taken without a branch.
fn rej_bounded(seed: &[&[u8]], eta: i64, out: &mut [f64]) {
    let mut reader = Sponge::shake256();
    for s in seed {
        reader.absorb(s);
    }
    let (mut j, mut block) = (0, Zeroizing::new([0u8; 136]));
    while j < N {
        reader.squeeze(&mut block[..]);
        for &byte in block.iter() {
            for z in [(byte & 15) as i64, (byte >> 4) as i64] {
                let (keep, v) = if eta == 2 { (z < 15, 2 - z % 5) } else { (z < 9, 4 - z) };
                if keep && j < N {
                    out[j] = mod_q(v);
                    j += 1;
                }
            }
        }
    }
}

/// Algorithm 29 on c̃: τ coefficients ±1, mod q.
fn sample_in_ball(c_tilde: &[u8], tau: usize) -> Vec<f64> {
    let mut reader = Sponge::shake256();
    reader.absorb(c_tilde);
    let mut signs = [0u8; 8];
    reader.squeeze(&mut signs);
    let signs = u64::from_le_bytes(signs);
    let mut c = vec![0.0; N];
    for i in N - tau..N {
        let mut j = [0u8; 1];
        reader.squeeze(&mut j);
        while j[0] as usize > i {
            reader.squeeze(&mut j);
        }
        let j = j[0] as usize;
        c[i] = c[j];
        // 1, or q - 1 for -1, without a branch on the sign bit.
        c[j] = 1.0 + ((Q - 2) * ((signs >> (i + tau - N)) & 1) as i64) as f64;
    }
    c
}

/// Algorithm 21 on a signature's hints: None when malformed.
fn hint_unpack(y: &[u8], omega: usize, k: usize) -> Option<Vec<f64>> {
    let mut h = vec![0.0; k * N];
    let mut index = 0usize;
    for i in 0..k {
        let end = y[omega + i] as usize;
        if end < index || end > omega {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            h[i * N + y[index] as usize] = 1.0;
            index += 1;
        }
    }
    y[index..omega].iter().all(|&b| b == 0).then_some(h)
}

// --- ML-DSA ---------------------------------------------------------------------------------------

type Poly = Zeroizing<Vec<f64>>;

/// One parameter set of ML-DSA on the ρ kernels. Cheap to clone; calls
/// from several threads at once are safe.
#[derive(Clone)]
pub struct MlDsa {
    set: DsaParameterSet,
    p: P,
    kernels: Arc<Kernels>,
}

impl MlDsa {
    /// On the kernels this crate was built with.
    pub fn new(set: DsaParameterSet) -> Result<MlDsa, Error> {
        Ok(MlDsa { set, p: set.p(), kernels: bundled()? })
    }

    /// On kernels loaded from elsewhere (see [`Kernels::load`]).
    pub fn with_kernels(set: DsaParameterSet, kernels: Arc<Kernels>) -> MlDsa {
        MlDsa { set, p: set.p(), kernels }
    }

    pub fn parameter_set(&self) -> DsaParameterSet {
        self.set
    }

    // The core: every operation on coefficients mod q is a kernel. ----------------

    fn run(&self, name: &str, inputs: &[(&str, &[f64])], cells: usize) -> Poly {
        let mut out = Zeroizing::new(vec![0.0; cells]);
        self.kernels.get(name).call(inputs, &mut out);
        out
    }

    fn one(&self, name: &str, inputs: &[(&str, &[f64])]) -> i64 {
        self.run(name, inputs, 1)[0] as i64
    }

    fn ntt(&self, f: &[f64]) -> Poly {
        self.run(&format!("dsa_ntt_r{}", f.len() / N), &[("F", f)], f.len())
    }

    fn intt(&self, f: &[f64]) -> Poly {
        self.run(&format!("dsa_intt_r{}", f.len() / N), &[("F", f)], f.len())
    }

    fn pmul(&self, c: &[f64], s: &[f64]) -> Poly {
        self.run(&format!("dsa_pmul_r{}", s.len() / N), &[("C", c), ("S", s)], s.len())
    }

    /// Â (column by column) times v̂: column j and entry j are passed as
    /// spaces of their own.
    fn matvec(&self, a: &[f64], v: &[f64]) -> Poly {
        let (k, l) = (self.p.k, self.p.l);
        let names: Vec<(String, String)> = (0..l).map(|j| (format!("A{j}"), format!("V{j}"))).collect();
        let mut inputs: Vec<(&str, &[f64])> = Vec::with_capacity(2 * l);
        for (j, (an, vn)) in names.iter().enumerate() {
            inputs.push((an.as_str(), &a[j * k * N..(j + 1) * k * N]));
            inputs.push((vn.as_str(), &v[j * N..(j + 1) * N]));
        }
        self.run(&format!("dsa_matvec_k{k}_l{l}"), &inputs, k * N)
    }

    fn add(&self, a: &[f64], b: &[f64]) -> Poly {
        self.run(&format!("dsa_add_r{}", a.len() / N), &[("A", a), ("B", b)], a.len())
    }

    fn sub(&self, a: &[f64], b: &[f64]) -> Poly {
        self.run(&format!("dsa_sub_r{}", a.len() / N), &[("A", a), ("B", b)], a.len())
    }

    fn rows(&self, name: &str, r: &[f64]) -> Poly {
        self.run(&format!("dsa_{name}_r{}", r.len() / N), &[("R", r)], r.len())
    }

    fn norm(&self, x: &[f64]) -> i64 {
        self.one(&format!("dsa_norm_r{}", x.len() / N), &[("X", x)])
    }

    // Encodings (Algorithms 22-28) -------------------------------------------------------

    /// Algorithm 25; None when a coefficient of s1 or s2 is outside
    /// [-η, η], as in no key Algorithm 6 makes. Every coefficient is
    /// checked without a branch: only the outcome is branched on.
    fn sk_decode(&self, sk: &[u8]) -> Option<(Secret, Secret, Secret, Poly, Poly, Poly)> {
        let P { k, l, eta, .. } = self.p;
        let e = eta_bits(eta);
        let (rho, key, tr) = (&sk[..32], &sk[32..64], &sk[64..128]);
        let mut at = 128;
        // Negative once a packed value exceeds its largest, 2η for s1 and s2.
        let mut over = 0i64;
        let mut take = |rows: usize, bits: usize, offset: i64, largest: i64| -> Poly {
            let v = unpack(&sk[at..at + 32 * bits * rows], bits, rows * N);
            at += 32 * bits * rows;
            over |= v.iter().fold(0, |acc, &x| acc | (largest - x));
            Zeroizing::new(v.iter().map(|&x| mod_q(offset - x)).collect())
        };
        let s1 = take(l, e, eta, 2 * eta);
        let s2 = take(k, e, eta, 2 * eta);
        let t0 = take(k, 13, 4096, 8191);
        if over < 0 {
            return None;
        }
        Some((Zeroizing::new(rho.to_vec()), Zeroizing::new(key.to_vec()), Zeroizing::new(tr.to_vec()), s1, s2, t0))
    }

    fn w1_encode(&self, w1: &[f64]) -> Vec<u8> {
        let mut out = Vec::new();
        pack(w1.iter().map(|&x| x as i64), if self.p.g == 88 { 6 } else { 4 }, &mut out);
        out
    }

    // The internal functions (Algorithms 6-8) ------------------------------------------------

    /// Algorithm 6, from the seed ξ: (pk, sk).
    pub fn keygen_internal(&self, xi: &[u8; 32]) -> (Vec<u8>, Secret) {
        let P { k, l, eta, .. } = self.p;
        let seed = h(&[xi, &[k as u8, l as u8]], 128);
        let (rho, rho_p, key) = (&seed[..32], &seed[32..96], &seed[96..]);
        let a = expand_a(rho, k, l);
        let mut s1 = Zeroizing::new(vec![0.0; l * N]);
        let mut s2 = Zeroizing::new(vec![0.0; k * N]);
        for (r, row) in s1.as_chunks_mut::<N>().0.iter_mut().enumerate() {
            rej_bounded(&[rho_p, &(r as u16).to_le_bytes()], eta, row);
        }
        for (r, row) in s2.as_chunks_mut::<N>().0.iter_mut().enumerate() {
            rej_bounded(&[rho_p, &((r + l) as u16).to_le_bytes()], eta, row);
        }
        let t = self.add(&self.intt(&self.matvec(&a, &self.ntt(&s1))), &s2);
        let (t1, t0) = (self.rows("p2rhigh", &t), self.rows("p2rlow", &t));
        let mut pk = rho.to_vec();
        pack(t1.iter().map(|&x| x as i64), 10, &mut pk);
        let tr = h(&[&pk], 64);
        let mut sk = Zeroizing::new(Vec::with_capacity(self.set.secret_key_len()));
        sk.extend_from_slice(rho);
        sk.extend_from_slice(key);
        sk.extend_from_slice(&tr);
        let e = eta_bits(eta);
        pack(s1.iter().map(|&x| eta - centred(x)), e, &mut sk);
        pack(s2.iter().map(|&x| eta - centred(x)), e, &mut sk);
        pack(t0.iter().map(|&x| 4096 - x as i64), 13, &mut sk);
        (pk, sk)
    }

    /// Algorithm 7, with M' formatted by the caller; Err when `sk` is not a
    /// secret key's length, or its s1 or s2 is out of range.
    pub fn sign_internal(&self, sk: &[u8], m_prime: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
        if sk.len() != self.set.secret_key_len() {
            return Err(Error::Key);
        }
        let mu = h(&[&sk[64..128], m_prime], 64);
        self.sign_mu(sk, mu[..].try_into().unwrap(), rnd)
    }

    /// Algorithm 7 from μ itself (the external μ of FIPS 204).
    pub fn sign_mu(&self, sk: &[u8], mu: &[u8; 64], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let P { tau, lambda, gamma1, gamma2, k, l, eta, omega, g } = self.p;
        if sk.len() != self.set.secret_key_len() {
            return Err(Error::Key);
        }
        let beta = tau as i64 * eta;
        let Some((rho, key, _tr, s1, s2, t0)) = self.sk_decode(sk) else {
            return Err(Error::Key);
        };
        let (s1_hat, s2_hat, t0_hat) = (self.ntt(&s1), self.ntt(&s2), self.ntt(&t0));
        let a = expand_a(&rho, k, l);
        let rho_pp = h(&[&key, rnd, mu], 64);
        let bits = gamma1_bits(gamma1);
        let mut kappa = 0usize;
        loop {
            // Algorithm 34: y with coefficients in (-γ1, γ1], mod q.
            let mut y = Zeroizing::new(Vec::with_capacity(l * N));
            for r in 0..l {
                let v = h(&[&rho_pp, &((kappa + r) as u16).to_le_bytes()], 32 * bits);
                y.extend(unpack(&v, bits, N).iter().map(|&x| mod_q(gamma1 - x)));
            }
            kappa += l;
            let w = self.intt(&self.matvec(&a, &self.ntt(&y)));
            let w1 = self.rows(&format!("high{g}"), &w);
            let c_tilde = h(&[mu, &self.w1_encode(&w1)], lambda / 4);
            let c_hat = self.ntt(&sample_in_ball(&c_tilde, tau));
            let cs1 = self.intt(&self.pmul(&c_hat, &s1_hat));
            let cs2 = self.intt(&self.pmul(&c_hat, &s2_hat));
            let z = self.add(&y, &cs1);
            let w_cs2 = self.sub(&w, &cs2);
            if self.norm(&z) >= gamma1 - beta
                || self.one(&format!("dsa_lownorm{g}_r{k}"), &[("R", &w_cs2)]) >= gamma2 - beta
            {
                continue;
            }
            let ct0 = self.intt(&self.pmul(&c_hat, &t0_hat));
            let hint = self.run(&format!("dsa_makehint{g}_r{k}"), &[("W", &w_cs2), ("C", &ct0)], k * N);
            if self.norm(&ct0) >= gamma2 || self.one(&format!("dsa_count_r{k}"), &[("H", &hint)]) > omega as i64 {
                continue;
            }
            // Algorithm 26: the signature, now public.
            let mut sigma = c_tilde.to_vec();
            pack(z.iter().map(|&x| gamma1 - centred(x)), bits, &mut sigma);
            let mut y_hints = vec![0u8; omega + k];
            let mut index = 0;
            for i in 0..k {
                for j in 0..N {
                    if hint[i * N + j] != 0.0 {
                        y_hints[index] = j as u8;
                        index += 1;
                    }
                }
                y_hints[omega + i] = index as u8;
            }
            sigma.extend_from_slice(&y_hints);
            return Ok(sigma);
        }
    }

    /// Algorithm 8, with M' formatted by the caller.
    pub fn verify_internal(&self, pk: &[u8], m_prime: &[u8], sigma: &[u8]) -> bool {
        if pk.len() != self.set.public_key_len() {
            return false;
        }
        let mu = h(&[&h(&[pk], 64), m_prime], 64);
        self.verify_mu(pk, mu[..].try_into().unwrap(), sigma)
    }

    /// Algorithm 8 from μ itself.
    pub fn verify_mu(&self, pk: &[u8], mu: &[u8; 64], sigma: &[u8]) -> bool {
        let P { tau, lambda, gamma1, k, l, eta, omega, g, .. } = self.p;
        if pk.len() != self.set.public_key_len() || sigma.len() != self.set.signature_len() {
            return false;
        }
        let bits = gamma1_bits(gamma1);
        let c_tilde = &sigma[..lambda / 4];
        let z = unpack(&sigma[lambda / 4..lambda / 4 + 32 * bits * l], bits, l * N);
        let Some(hint) = hint_unpack(&sigma[lambda / 4 + 32 * bits * l..], omega, k) else { return false };
        let z: Vec<i64> = z.iter().map(|&x| gamma1 - x).collect();
        if z.iter().any(|&x| x.abs() >= gamma1 - tau as i64 * eta) {
            return false;
        }
        let t1: Vec<f64> = unpack(&pk[32..], 10, k * N).iter().map(|&x| x as f64).collect();
        let a = expand_a(&pk[..32], k, l);
        let c_hat = self.ntt(&sample_in_ball(c_tilde, tau));
        let z_hat = self.ntt(&z.iter().map(|&x| mod_q(x)).collect::<Vec<f64>>());
        let ct1 = self.pmul(&c_hat, &self.run(&format!("dsa_ntt13_r{k}"), &[("T", &t1)], k * N));
        let w_approx = self.intt(&self.sub(&self.matvec(&a, &z_hat), &ct1));
        let w1 = self.run(&format!("dsa_usehint{g}_r{k}"), &[("H", &hint), ("R", &w_approx)], k * N);
        ct::eq(&h(&[mu, &self.w1_encode(&w1)], lambda / 4), c_tilde)
    }

    // ML-DSA and HashML-DSA (Algorithms 1-5) ------------------------------------------

    /// Algorithm 1: a fresh key pair (pk, sk).
    pub fn keygen(&self) -> Result<(Vec<u8>, Secret), Error> {
        let mut xi = Zeroizing::new([0u8; 32]);
        random::fill(&mut xi[..]).map_err(|_| Error::Randomness)?;
        Ok(self.keygen_internal(&xi))
    }

    fn rnd(deterministic: bool) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        if !deterministic {
            random::fill(&mut rnd[..]).map_err(|_| Error::Randomness)?;
        }
        Ok(rnd)
    }

    /// Algorithm 2, hedged: a signature of `m` in the context `ctx`.
    pub fn sign(&self, sk: &[u8], m: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_internal(sk, &message(m, ctx, None)?, &*MlDsa::rnd(false)?)
    }

    /// Algorithm 2's deterministic variant (rnd = 0).
    pub fn sign_deterministic(&self, sk: &[u8], m: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_internal(sk, &message(m, ctx, None)?, &*MlDsa::rnd(true)?)
    }

    /// Algorithm 4, HashML-DSA, hedged or deterministic.
    pub fn sign_prehashed(&self, sk: &[u8], m: &[u8], ctx: &[u8], ph: PreHash, deterministic: bool) -> Result<Vec<u8>, Error> {
        self.sign_internal(sk, &message(m, ctx, Some(ph))?, &*MlDsa::rnd(deterministic)?)
    }

    /// Algorithm 3.
    pub fn verify(&self, pk: &[u8], m: &[u8], sigma: &[u8], ctx: &[u8]) -> bool {
        message(m, ctx, None).is_ok_and(|mp| self.verify_internal(pk, &mp, sigma))
    }

    /// Algorithm 5.
    pub fn verify_prehashed(&self, pk: &[u8], m: &[u8], sigma: &[u8], ctx: &[u8], ph: PreHash) -> bool {
        message(m, ctx, Some(ph)).is_ok_and(|mp| self.verify_internal(pk, &mp, sigma))
    }

    /// Overwrite the stack the kernels' calls used, on the calling
    /// thread's stack: call it on each thread that used the key.
    pub fn zeroize(&self) {
        self.kernels.zeroize();
    }
}
