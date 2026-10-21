# SPDX-License-Identifier: AGPL-3.0-only
"""ML-DSA (FIPS 204) with its arithmetic in ρ: the verification host.

The host owns what the specification gives it: hashing, sampling, byte
packing, the control flow of KeyGen / Sign / Verify, the rejection loop of
Sign. Every operation on coefficients mod q — the NTT, products, sums,
Power2Round, the high and low bits, hints and norms — is a call to a core.
`RhoCore` calls the compiled ρ kernels; `ReferenceCore` the transcription
in dsa_reference.py, so the same host runs on both.

Polynomials are float64 arrays of shape (rows, 256) with integer cells in
[0, q), except the low bits (-γ2, γ2] and t0 (-4096, 4096], which are
centred. Like the ML-KEM host this one is for verification and makes no
constant-time claim.
"""

import os

import numpy as np

from . import dsa_kernels
from . import dsa_reference as ref

Q = ref.Q
N = ref.N
PARAMS = ref.PARAMS


# --- cores ------------------------------------------------------------------------------

class RhoCore:
    name = "rho"

    def __init__(self, params, kernel=None):
        self.k, self.l, self.g = dsa_kernels.SHAPES[params]
        # How a kernel is called: the compiled one, or one that records.
        self.kernel = kernel or dsa_kernels.kernel

    def ntt(self, f):
        return self.kernel(f"dsa_ntt_r{len(f)}")(F=f)

    def ntt_t1(self, t):
        return self.kernel(f"dsa_ntt13_r{len(t)}")(T=t)

    def intt(self, f):
        return self.kernel(f"dsa_intt_r{len(f)}")(F=f)

    def pmul(self, c, s):
        return self.kernel(f"dsa_pmul_r{len(s)}")(C=c, S=s)

    def matvec(self, a, v):
        inputs = {f"A{j}": a[:, j, :] for j in range(len(v))}
        inputs.update({f"V{j}": v[j:j + 1] for j in range(len(v))})
        return self.kernel(f"dsa_matvec_k{len(a)}_l{len(v)}")(**inputs)

    def add(self, a, b):
        return self.kernel(f"dsa_add_r{len(a)}")(A=a, B=b)

    def sub(self, a, b):
        return self.kernel(f"dsa_sub_r{len(a)}")(A=a, B=b)

    def power2round(self, t):
        return self.kernel(f"dsa_p2rhigh_r{len(t)}")(R=t), self.kernel(f"dsa_p2rlow_r{len(t)}")(R=t)

    def high(self, w):
        return self.kernel(f"dsa_high{self.g}_r{len(w)}")(R=w)

    def lownorm(self, w):
        return int(self.kernel(f"dsa_lownorm{self.g}_r{len(w)}")(R=w)[0])

    def makehint(self, w, c):
        return self.kernel(f"dsa_makehint{self.g}_r{len(w)}")(W=w, C=c)

    def usehint(self, h, r):
        return self.kernel(f"dsa_usehint{self.g}_r{len(r)}")(H=h, R=r)

    def norm(self, x):
        return int(self.kernel(f"dsa_norm_r{len(x)}")(X=x)[0])

    def count(self, h):
        return int(self.kernel(f"dsa_count_r{len(h)}")(H=h)[0])

    def zeroize(self):
        dsa_kernels.zeroize()


class ReferenceCore:
    """The same operations through dsa_reference.py, a coefficient at a time."""

    name = "reference"

    def __init__(self, params):
        self.gamma2 = PARAMS[params][3]

    @staticmethod
    def _rows(fn, *polys):
        return np.array([fn(*[[int(c) for c in p] for p in ps]) for ps in zip(*polys)], dtype=np.float64)

    def ntt(self, f):
        return self._rows(ref.ntt, f)

    def ntt_t1(self, t):
        return self._rows(lambda p: ref.ntt([(x << ref.D) % Q for x in p]), t)

    def intt(self, f):
        return self._rows(ref.ntt_inv, f)

    def pmul(self, c, s):
        return self._rows(lambda p: ref.mul([int(x) for x in c[0]], p), s)

    def matvec(self, a, v):
        return np.array(ref.matvec([[[int(x) for x in p] for p in row] for row in a], [[int(x) for x in p] for p in v]),
                        dtype=np.float64)

    def add(self, a, b):
        return self._rows(ref.add, a, b)

    def sub(self, a, b):
        return self._rows(ref.sub, a, b)

    def power2round(self, t):
        return (self._rows(lambda p: [ref.power2round(x)[0] for x in p], t),
                self._rows(lambda p: [ref.power2round(x)[1] for x in p], t))

    def high(self, w):
        return self._rows(lambda p: [ref.high_bits(x, self.gamma2) for x in p], w)

    def lownorm(self, w):
        return max(abs(ref.low_bits(int(x), self.gamma2)) for x in w.ravel())

    def makehint(self, w, c):
        return self._rows(lambda pw, pc: [ref.make_hint((-b) % Q, (a + b) % Q, self.gamma2) for a, b in zip(pw, pc)], w, c)

    def usehint(self, h, r):
        return self._rows(lambda ph, pr: [ref.use_hint(a, b, self.gamma2) for a, b in zip(ph, pr)], h, r)

    def norm(self, x):
        return ref.norm([[int(v) for v in p] for p in x])

    def count(self, h):
        return int(h.sum())

    def zeroize(self):
        pass


CORES = {"rho": RhoCore, "reference": ReferenceCore}


# --- bytes, hashes, sampling (host) ----------------------------------------------------

def _pack(values, bits):
    """Each value's low `bits` bits, least significant first (the bit packing
    of Algorithms 16-17, after the host has offset the values)."""
    v = np.asarray(values, dtype=np.int64).reshape(-1)
    out = ((v[:, None] >> np.arange(bits)) & 1).astype(np.uint8).reshape(-1)
    return np.packbits(out, bitorder="little").tobytes()


def _unpack(b, bits, rows):
    bitsv = np.unpackbits(np.frombuffer(b, dtype=np.uint8), bitorder="little")
    return (bitsv.reshape(-1, bits).astype(np.int64) @ (1 << np.arange(bits, dtype=np.int64))).reshape(rows, N)


def _modq(v):
    return (np.asarray(v, dtype=np.int64) % Q).astype(np.float64)


def _centred(v):
    """x mod± q of values in [0, q)."""
    v = np.asarray(v, dtype=np.int64)
    return np.where(v > (Q - 1) // 2, v - Q, v)


def expand_a(rho, k, l):
    """Algorithm 32: Â[r][s] from SHAKE-128(ρ || s || r), rejection sampling
    of 23-bit candidates, the k·l streams parsed together. Public input."""
    import hashlib
    xofs = [hashlib.shake_128(rho + bytes([s, r])) for r in range(k) for s in range(l)]
    n = 840
    while True:
        c = np.frombuffer(b"".join(x.digest(n) for x in xofs), dtype=np.uint8).astype(np.int64).reshape(k * l, -1, 3)
        cand = c[..., 0] + (c[..., 1] << 8) + ((c[..., 2] & 127) << 16)
        kept = cand < Q
        if (kept.sum(axis=1) >= N).all():
            break
        n *= 2
    first = np.argsort(~kept, axis=1, kind="stable")[:, :N]
    return np.take_along_axis(cand, first, axis=1).reshape(k, l, N).astype(np.float64)


def rej_bounded(seed, eta):
    """Algorithm 31: coefficients in [-η, η] from SHAKE-256 half-bytes."""
    import hashlib
    n = 272
    while True:
        b = np.frombuffer(hashlib.shake_256(seed).digest(n), dtype=np.uint8).astype(np.int64)
        halves = np.stack([b & 15, b >> 4], axis=1).reshape(-1)
        if eta == 2:
            kept = halves < 15
            vals = 2 - (halves % 5)
        else:
            kept = halves < 9
            vals = 4 - halves
        if kept.sum() >= N:
            return _modq(vals[kept][:N])
        n *= 2


def expand_s(seed, k, l, eta):
    s1 = np.array([rej_bounded(seed + r.to_bytes(2, "little"), eta) for r in range(l)])
    s2 = np.array([rej_bounded(seed + (r + l).to_bytes(2, "little"), eta) for r in range(k)])
    return s1, s2


def expand_mask(seed, kappa, gamma1, l):
    """Algorithm 34: y with coefficients in (-γ1, γ1], from SHAKE-256."""
    bits = 1 + (gamma1 - 1).bit_length()
    return np.array([_modq(gamma1 - _unpack(ref.H(seed + (kappa + r).to_bytes(2, "little"), 32 * bits), bits, 1)[0])
                     for r in range(l)])


def sample_in_ball(c_tilde, tau):
    return np.array([ref.sample_in_ball(c_tilde, tau)], dtype=np.float64)


# --- ML-DSA -----------------------------------------------------------------------------------

class MLDSA:
    def __init__(self, params="ML-DSA-65", core="rho"):
        self.params = params
        self.tau, self.lam, self.gamma1, self.gamma2, self.k, self.l, self.eta, self.omega = PARAMS[params]
        self.beta = self.tau * self.eta
        self.core = CORES[core](params) if isinstance(core, str) else core

    # encodings (Algorithms 22-28) ------------------------------------------------------------

    def _pk(self, rho, t1):
        return rho + _pack(t1, 10)

    def _sk(self, rho, K, tr, s1, s2, t0):
        e = (2 * self.eta).bit_length()
        return (rho + K + tr + _pack(self.eta - _centred(s1), e) + _pack(self.eta - _centred(s2), e)
                + _pack(4096 - np.asarray(t0, dtype=np.int64), 13))

    def _sk_decode(self, sk):
        k, l, eta = self.k, self.l, self.eta
        e = (2 * eta).bit_length()
        rho, K, tr = sk[:32], sk[32:64], sk[64:128]
        at = 128
        s1 = _modq(eta - _unpack(sk[at:at + 32 * e * l], e, l))
        at += 32 * e * l
        s2 = _modq(eta - _unpack(sk[at:at + 32 * e * k], e, k))
        at += 32 * e * k
        t0 = _modq(4096 - _unpack(sk[at:at + 32 * 13 * k], 13, k))
        return rho, K, tr, s1, s2, t0

    def _w1(self, w1):
        return _pack(w1, 6 if self.gamma2 == (Q - 1) // 88 else 4)

    def _hints(self, h):
        y = bytearray(self.omega + self.k)
        index = 0
        for i in range(self.k):
            for j in np.flatnonzero(h[i]):
                y[index] = int(j)
                index += 1
            y[self.omega + i] = index
        return bytes(y)

    def _sig(self, c_tilde, z, h):
        bits = 1 + (self.gamma1 - 1).bit_length()
        return c_tilde + _pack(self.gamma1 - _centred(z), bits) + self._hints(h)

    # the internal functions (Algorithms 6-8) ---------------------------------------------------

    def keygen_internal(self, xi):
        k, l, c = self.k, self.l, self.core
        seed = ref.H(xi + bytes([k, l]), 128)
        rho, rho_p, K = seed[:32], seed[32:96], seed[96:]
        A = expand_a(rho, k, l)
        s1, s2 = expand_s(rho_p, k, l, self.eta)
        t = c.add(c.intt(c.matvec(A, c.ntt(s1))), s2)
        t1, t0 = c.power2round(t)
        pk = self._pk(rho, t1)
        return pk, self._sk(rho, K, ref.H(pk, 64), s1, s2, t0)

    def sign_internal(self, sk, m_prime, rnd, mu=None):
        k, l, c = self.k, self.l, self.core
        rho, K, tr, s1, s2, t0 = self._sk_decode(sk)
        s1_hat, s2_hat, t0_hat = c.ntt(s1), c.ntt(s2), c.ntt(t0)
        A = expand_a(rho, k, l)
        if mu is None:
            mu = ref.H(tr + m_prime, 64)
        rho_pp = ref.H(K + rnd + mu, 64)
        kappa = 0
        while True:
            y = expand_mask(rho_pp, kappa, self.gamma1, l)
            kappa += l
            w = c.intt(c.matvec(A, c.ntt(y)))
            c_tilde = ref.H(mu + self._w1(c.high(w)), self.lam // 4)
            c_hat = c.ntt(sample_in_ball(c_tilde, self.tau))
            cs1 = c.intt(c.pmul(c_hat, s1_hat))
            cs2 = c.intt(c.pmul(c_hat, s2_hat))
            z = c.add(y, cs1)
            w_cs2 = c.sub(w, cs2)
            if c.norm(z) >= self.gamma1 - self.beta or c.lownorm(w_cs2) >= self.gamma2 - self.beta:
                continue
            ct0 = c.intt(c.pmul(c_hat, t0_hat))
            h = c.makehint(w_cs2, ct0)
            if c.norm(ct0) >= self.gamma2 or c.count(h) > self.omega:
                continue
            return self._sig(c_tilde, z, h)

    def verify_internal(self, pk, m_prime, sigma, mu=None):
        k, l, c = self.k, self.l, self.core
        if len(pk) != ref.pk_len(self.params) or len(sigma) != ref.sig_len(self.params):
            return False
        c_tilde, z, h = ref.sig_decode(sigma, self.lam, self.gamma1, self.omega, k, l)
        if h is None:
            return False
        z = np.array(z, dtype=np.int64)
        if np.abs(z).max() >= self.gamma1 - self.beta:
            return False
        rho, t1 = pk[:32], _unpack(pk[32:], 10, k).astype(np.float64)
        A = expand_a(rho, k, l)
        if mu is None:
            mu = ref.H(ref.H(pk, 64) + m_prime, 64)
        c_hat = c.ntt(sample_in_ball(c_tilde, self.tau))
        w_approx = c.intt(c.sub(c.matvec(A, c.ntt(_modq(z))), c.pmul(c_hat, c.ntt_t1(t1))))
        w1 = c.usehint(np.array(h, dtype=np.float64), w_approx)
        return ref.H(mu + self._w1(w1), self.lam // 4) == c_tilde

    # ML-DSA and HashML-DSA (Algorithms 1-5) ----------------------------------------------------

    def keygen(self):
        return self.keygen_internal(os.urandom(32))

    def sign(self, sk, m, ctx=b"", ph=None, deterministic=False):
        rnd = bytes(32) if deterministic else os.urandom(32)
        return self.sign_internal(sk, ref.message(m, ctx, ph), rnd)

    def verify(self, pk, m, sigma, ctx=b"", ph=None):
        if len(ctx) > 255:
            return False
        return self.verify_internal(pk, ref.message(m, ctx, ph), sigma)

    def zeroize(self):
        self.core.zeroize()
