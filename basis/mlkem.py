# SPDX-License-Identifier: AGPL-3.0-only
"""ML-KEM (FIPS 203) with its arithmetic in ρ.

The host owns what the spec gives it (§6): hashing, sampling, byte encoding,
the control flow of KeyGen / Encaps / Decaps and the implicit rejection. Every
operation on coefficients mod q — NTT, the products, sums, compression — is a
call to a core. `RhoCore` calls the compiled ρ kernels; `ReferenceCore` calls
the transcription in reference.py, so the same host can be run on both.

This host is for verification and makes no constant-time claim: Python's
integers and branches leak, and rejection sampling is variable-time by design
(it sees public values only). A product host is SPARK or Rust.
"""

import hashlib
import hmac
import os

import numpy as np

from . import reference as ref
from . import kernels
from .kernels import kernel

Q = 3329
PARAMS = ref.PARAMS


# --- cores --------------------------------------------------------------------

class RhoCore:
    """The arithmetic as ρ kernels. Polynomials are float64 arrays of shape
    (rows, 256) with integer cells in [0, q)."""

    name = "rho"

    def ntt(self, f):
        return kernel(f"ntt_k{len(f)}")(F=f)

    def intt(self, f):
        return kernel(f"intt_k{len(f)}")(F=f)

    def matvec(self, a, s, e):
        return kernel(f"matvec_k{len(s)}")(A=a, S=s, E=e)

    def inner(self, t, r, e):
        return kernel(f"inner_k{len(t)}")(T=t, R=r, E=e)

    def add(self, a, b):
        return kernel(f"add_k{len(a)}")(A=a, B=b)

    def sub(self, a, b):
        return kernel(f"sub_k{len(a)}")(A=a, B=b)

    def compress(self, d, x):
        return kernel(f"compress_d{d}_k{len(x)}")(X=x)

    def decompress(self, d, y):
        return kernel(f"decompress_d{d}_k{len(y)}")(Y=y)

    def zeroize(self):
        kernels.zeroize()


class ReferenceCore:
    """The same operations through reference.py, one polynomial at a time."""

    name = "reference"

    @staticmethod
    def _each(fn, *polys):
        return np.array([fn(*[[int(c) for c in p] for p in ps]) for ps in zip(*polys)], dtype=np.float64)

    def ntt(self, f):
        return self._each(ref.ntt, f)

    def intt(self, f):
        return self._each(ref.ntt_inv, f)

    def matvec(self, a, s, e):
        rows = []
        for i in range(len(s)):
            acc = [int(c) for c in e[i]]
            for j in range(len(s)):
                acc = ref.poly_add(acc, ref.multiply_ntts([int(c) for c in a[i][j]], [int(c) for c in s[j]]))
            rows.append(acc)
        return np.array(rows, dtype=np.float64)

    def inner(self, t, r, e):
        acc = [int(c) for c in e[0]]
        for i in range(len(t)):
            acc = ref.poly_add(acc, ref.multiply_ntts([int(c) for c in t[i]], [int(c) for c in r[i]]))
        return np.array([acc], dtype=np.float64)

    def add(self, a, b):
        return self._each(ref.poly_add, a, b)

    def sub(self, a, b):
        return self._each(ref.poly_sub, a, b)

    def compress(self, d, x):
        return self._each(lambda p: [ref.compress(d, c) for c in p], x)

    def decompress(self, d, y):
        return self._each(lambda p: [ref.decompress(d, c) for c in p], y)

    def zeroize(self):
        pass


CORES = {"rho": RhoCore, "reference": ReferenceCore}


# --- bytes, hashes, sampling (host, §6) ----------------------------------------

def byte_encode(d, a):
    """Algorithm 5 over every row: d bits a coefficient, least significant first."""
    a = np.asarray(a, dtype=np.int64).reshape(-1)
    bits = ((a[:, None] >> np.arange(d)) & 1).astype(np.uint8).reshape(-1)
    return np.packbits(bits, bitorder="little").tobytes()


def byte_decode(d, b, rows=1):
    """Algorithm 6; for d = 12 the value is taken mod q, as the standard says."""
    bits = np.unpackbits(np.frombuffer(b, dtype=np.uint8), bitorder="little")
    vals = bits.reshape(-1, d).astype(np.int64) @ (1 << np.arange(d, dtype=np.int64))
    if d == 12:
        vals %= Q
    return vals.reshape(rows, 256).astype(np.float64)


def sample_cbd(eta, b):
    """Algorithm 8: x - y mod q with x, y sums of eta bits."""
    bits = np.unpackbits(np.frombuffer(b, dtype=np.uint8), bitorder="little").reshape(256, 2, eta)
    x, y = bits[:, 0, :].sum(axis=1, dtype=np.int64), bits[:, 1, :].sum(axis=1, dtype=np.int64)
    return ((x - y) % Q).astype(np.float64)


def ek_check(params, ek):
    """Section 7.2: the length, and every coefficient below q (decoding and
    encoding again gives the same bytes)."""
    k = PARAMS[params][0]
    if len(ek) != 384 * k + 32:
        return False
    t = ek[:384 * k]
    return byte_encode(12, byte_decode(12, t, k)) == t


def dk_check(params, dk):
    """Section 7.3: the length, and the hash of the embedded key."""
    k = PARAMS[params][0]
    return len(dk) == 768 * k + 96 and ref.H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]


def matrix(rho, k):
    """Â[i][j] = SampleNTT(rho || j || i) (Algorithm 7), shape (k, k, 256):
    rejection sampling from SHAKE-128, the k² streams parsed together.
    Each entry keeps the first 256 candidates below q, in stream order.
    Variable length on public input only."""
    xofs = [hashlib.shake_128(rho + bytes([j, i])) for i in range(k) for j in range(k)]
    n = 840
    while True:
        c = np.frombuffer(b"".join(x.digest(n) for x in xofs), dtype=np.uint8)
        c = c.astype(np.int64).reshape(k * k, -1, 3)
        d1 = c[..., 0] + 256 * (c[..., 1] % 16)
        d2 = c[..., 1] // 16 + 16 * c[..., 2]
        cand = np.stack([d1, d2], axis=-1).reshape(k * k, -1)
        kept = cand < Q
        if (kept.sum(axis=1) >= 256).all():
            break
        n *= 2
    first = np.argsort(~kept, axis=1, kind="stable")[:, :256]
    return np.take_along_axis(cand, first, axis=1).reshape(k, k, 256).astype(np.float64)


# --- ML-KEM ---------------------------------------------------------------------

class MLKEM:
    def __init__(self, params="ML-KEM-768", core="rho"):
        self.params = params
        self.k, self.eta1, self.eta2, self.du, self.dv = PARAMS[params]
        self.core = CORES[core]() if isinstance(core, str) else core

    # K-PKE (Algorithms 13-15) -------------------------------------------------

    def _pke_keygen(self, d):
        k, c = self.k, self.core
        rho, sigma = ref.G(d + bytes([k]))
        a = matrix(rho, k)
        s = np.array([sample_cbd(self.eta1, ref.PRF(self.eta1, sigma, n)) for n in range(k)])
        e = np.array([sample_cbd(self.eta1, ref.PRF(self.eta1, sigma, n)) for n in range(k, 2 * k)])
        s_hat = c.ntt(s)
        t_hat = c.matvec(a, s_hat, c.ntt(e))
        return byte_encode(12, t_hat) + rho, byte_encode(12, s_hat)

    def _pke_encrypt(self, ek, m, r):
        k, c = self.k, self.core
        t_hat = byte_decode(12, ek[:384 * k], k)
        a_t = matrix(ek[384 * k:384 * k + 32], k).transpose(1, 0, 2)
        y = np.array([sample_cbd(self.eta1, ref.PRF(self.eta1, r, n)) for n in range(k)])
        e1 = np.array([sample_cbd(self.eta2, ref.PRF(self.eta2, r, n)) for n in range(k, 2 * k)])
        e2 = sample_cbd(self.eta2, ref.PRF(self.eta2, r, 2 * k)).reshape(1, 256)
        y_hat = c.ntt(y)
        zero_k, zero_1 = np.zeros((k, 256)), np.zeros((1, 256))
        u = c.add(c.intt(c.matvec(a_t, y_hat, zero_k)), e1)
        mu = c.decompress(1, byte_decode(1, m))
        v = c.add(c.add(c.intt(c.inner(t_hat, y_hat, zero_1)), e2), mu)
        return byte_encode(self.du, c.compress(self.du, u)) + byte_encode(self.dv, c.compress(self.dv, v))

    def _pke_decrypt(self, dk, ct):
        k, c, du, dv = self.k, self.core, self.du, self.dv
        u = c.decompress(du, byte_decode(du, ct[:32 * du * k], k))
        v = c.decompress(dv, byte_decode(dv, ct[32 * du * k:32 * (du * k + dv)]))
        s_hat = byte_decode(12, dk, k)
        w = c.sub(v, c.intt(c.inner(s_hat, c.ntt(u), np.zeros((1, 256)))))
        return byte_encode(1, c.compress(1, w))

    # ML-KEM internal (Algorithms 16-18) ---------------------------------------

    def keygen_internal(self, d, z):
        ek, dk_pke = self._pke_keygen(d)
        return ek, dk_pke + ek + ref.H(ek) + z

    def encaps_internal(self, ek, m):
        key, r = ref.G(m + ref.H(ek))
        return key, self._pke_encrypt(ek, m, r)

    def decaps_internal(self, dk, ct):
        k = self.k
        dk_pke, ek_pke = dk[:384 * k], dk[384 * k:768 * k + 32]
        h, z = dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:768 * k + 96]
        m2 = self._pke_decrypt(dk_pke, ct)
        key2, r2 = ref.G(m2 + h)
        rejected = ref.J(z + ct)
        ct2 = self._pke_encrypt(ek_pke, m2, r2)
        return key2 if hmac.compare_digest(ct, ct2) else rejected

    # ML-KEM (Algorithms 19-21), with the input checks of 7.2 and 7.3 ------------

    def keygen(self):
        return self.keygen_internal(os.urandom(32), os.urandom(32))

    def encaps(self, ek):
        if not ek_check(self.params, ek):
            raise ValueError("encapsulation key fails the modulus check")
        return self.encaps_internal(ek, os.urandom(32))

    def zeroize(self):
        """Overwrite what the core's calls left in memory: call it when a key
        is discarded. Python's own copies of the bytes are not reached."""
        self.core.zeroize()

    def decaps(self, dk, ct):
        k, du, dv = self.k, self.du, self.dv
        if len(ct) != 32 * (du * k + dv) or not dk_check(self.params, dk):
            raise ValueError("decapsulation input fails the checks")
        return self.decaps_internal(dk, ct)
