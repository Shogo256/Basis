# SPDX-License-Identifier: AGPL-3.0-only
"""FIPS 204 (ML-DSA) transcribed line by line in Python integers: the oracle
for the ML-DSA kernels, sharing nothing with them (its own powers of ζ, its
own loops). Algorithm numbers are those of FIPS 204 (August 2024).

Messages and other bit strings are whole bytes here, as every interface and
test vector gives them; BytesToBits / BitsToBytes are then the identity on
the concatenations FIPS 204 hashes.
"""

import hashlib

Q = 8380417
N = 256
D = 13
ZETA = 1753

# name: (τ, λ, γ1, γ2, k, l, η, ω), Table 1 of FIPS 204.
PARAMS = {
    "ML-DSA-44": (39, 128, 1 << 17, (Q - 1) // 88, 4, 4, 2, 80),
    "ML-DSA-65": (49, 192, 1 << 19, (Q - 1) // 32, 6, 5, 4, 55),
    "ML-DSA-87": (60, 256, 1 << 19, (Q - 1) // 32, 8, 7, 2, 75),
}

# HashML-DSA: the DER encoding of each pre-hash function's OID, and the
# function (SHAKE outputs 256 and 512 bits).
OIDS = {
    "SHA2-224": (bytes.fromhex("0609608648016503040204"), lambda m: hashlib.sha224(m).digest()),
    "SHA2-256": (bytes.fromhex("0609608648016503040201"), lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (bytes.fromhex("0609608648016503040202"), lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (bytes.fromhex("0609608648016503040203"), lambda m: hashlib.sha512(m).digest()),
    "SHA2-512/224": (bytes.fromhex("0609608648016503040205"), lambda m: hashlib.new("sha512_224", m).digest()),
    "SHA2-512/256": (bytes.fromhex("0609608648016503040206"), lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": (bytes.fromhex("0609608648016503040207"), lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": (bytes.fromhex("0609608648016503040208"), lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (bytes.fromhex("0609608648016503040209"), lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": (bytes.fromhex("060960864801650304020a"), lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (bytes.fromhex("060960864801650304020b"), lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (bytes.fromhex("060960864801650304020c"), lambda m: hashlib.shake_256(m).digest(64)),
}


def H(s, n):
    return hashlib.shake_256(s).digest(n)


class XOF:
    """A SHAKE stream read a byte at a time (H.Squeeze, G.Squeeze)."""

    def __init__(self, shake, seed):
        self.shake, self.seed, self.buf, self.at = shake, seed, b"", 0

    def read(self, n):
        while self.at + n > len(self.buf):
            self.buf = self.shake(self.seed).digest(2 * len(self.buf) + 840)
        out = self.buf[self.at:self.at + n]
        self.at += n
        return out


def mod_pm(m, alpha):
    """m mod± α: the representative in (-⌈α/2⌉, ⌊α/2⌋]."""
    r = m % alpha
    return r - alpha if r > alpha // 2 else r


def bitlen(a):
    return a.bit_length()


# --- 7.1 conversions (Algorithms 9-13), on lists of bits ------------------------

def integer_to_bits(x, alpha):
    return [(x >> i) & 1 for i in range(alpha)]


def bits_to_integer(y, alpha):
    return sum(y[i] << i for i in range(alpha))


def bits_to_bytes(y):
    out = bytearray((len(y) + 7) // 8)
    for i, b in enumerate(y):
        out[i // 8] |= b << (i % 8)
    return bytes(out)


def bytes_to_bits(z):
    return [(z[i // 8] >> (i % 8)) & 1 for i in range(8 * len(z))]


def coeff_from_three_bytes(b0, b1, b2):
    if b2 > 127:
        b2 -= 128
    z = (b2 << 16) + (b1 << 8) + b0
    return z if z < Q else None


def coeff_from_half_byte(b, eta):
    if eta == 2 and b < 15:
        return 2 - (b % 5)
    if eta == 4 and b < 9:
        return 4 - b
    return None


# --- 7.1 bit packing (Algorithms 16-21) -----------------------------------------

def simple_bit_pack(w, b):
    z = []
    for wi in w:
        z += integer_to_bits(wi, bitlen(b))
    return bits_to_bytes(z)


def bit_pack(w, a, b):
    z = []
    for wi in w:
        z += integer_to_bits(b - wi, bitlen(a + b))
    return bits_to_bytes(z)


def simple_bit_unpack(v, b):
    c, z = bitlen(b), bytes_to_bits(v)
    return [bits_to_integer(z[i * c:(i + 1) * c], c) for i in range(N)]


def bit_unpack(v, a, b):
    c, z = bitlen(a + b), bytes_to_bits(v)
    return [b - bits_to_integer(z[i * c:(i + 1) * c], c) for i in range(N)]


def hint_bit_pack(h, omega, k):
    y = bytearray(omega + k)
    index = 0
    for i in range(k):
        for j in range(N):
            if h[i][j] != 0:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def hint_bit_unpack(y, omega, k):
    h = [[0] * N for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


# --- 7.2 encodings (Algorithms 22-28) ---------------------------------------------

def pk_encode(rho, t1):
    return rho + b"".join(simple_bit_pack(t, (1 << (bitlen(Q - 1) - D)) - 1) for t in t1)


def pk_decode(pk, k):
    rho = pk[:32]
    t1 = [simple_bit_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], (1 << (bitlen(Q - 1) - D)) - 1) for i in range(k)]
    return rho, t1


def sk_encode(rho, K, tr, s1, s2, t0, eta):
    sk = rho + K + tr
    for s in s1 + s2:
        sk += bit_pack(s, eta, eta)
    for t in t0:
        sk += bit_pack(t, (1 << (D - 1)) - 1, 1 << (D - 1))
    return sk


def sk_decode(sk, k, l, eta):
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    at, n = 128, 32 * bitlen(2 * eta)
    s1, s2, t0 = [], [], []
    for _ in range(l):
        s1.append(bit_unpack(sk[at:at + n], eta, eta))
        at += n
    for _ in range(k):
        s2.append(bit_unpack(sk[at:at + n], eta, eta))
        at += n
    for _ in range(k):
        t0.append(bit_unpack(sk[at:at + 32 * D], (1 << (D - 1)) - 1, 1 << (D - 1)))
        at += 32 * D
    return rho, K, tr, s1, s2, t0


def sig_encode(c_tilde, z, h, gamma1, omega, k):
    sigma = c_tilde
    for zi in z:
        sigma += bit_pack(zi, gamma1 - 1, gamma1)
    return sigma + hint_bit_pack(h, omega, k)


def sig_decode(sigma, lam, gamma1, omega, k, l):
    c_tilde = sigma[:lam // 4]
    n = 32 * (1 + bitlen(gamma1 - 1))
    z = [bit_unpack(sigma[lam // 4 + n * i:lam // 4 + n * (i + 1)], gamma1 - 1, gamma1) for i in range(l)]
    h = hint_bit_unpack(sigma[lam // 4 + n * l:], omega, k)
    return c_tilde, z, h


def w1_encode(w1, gamma2):
    return b"".join(simple_bit_pack(w, (Q - 1) // (2 * gamma2) - 1) for w in w1)


# --- 7.3 pseudorandom sampling (Algorithms 29-34) ---------------------------------------

def sample_in_ball(rho, tau):
    c = [0] * N
    x = XOF(hashlib.shake_256, rho)
    h = bytes_to_bits(x.read(8))
    for i in range(N - tau, N):
        j = x.read(1)[0]
        while j > i:
            j = x.read(1)[0]
        c[i] = c[j]
        c[j] = Q - 1 if h[i + tau - N] else 1
    return c


def rej_ntt_poly(rho):
    x = XOF(hashlib.shake_128, rho)
    a = []
    while len(a) < N:
        s = x.read(3)
        z = coeff_from_three_bytes(s[0], s[1], s[2])
        if z is not None:
            a.append(z)
    return a


def rej_bounded_poly(rho, eta):
    x = XOF(hashlib.shake_256, rho)
    a = []
    while len(a) < N:
        z = x.read(1)[0]
        z0, z1 = coeff_from_half_byte(z % 16, eta), coeff_from_half_byte(z // 16, eta)
        if z0 is not None:
            a.append(z0 % Q)
        if z1 is not None and len(a) < N:
            a.append(z1 % Q)
    return a


def expand_a(rho, k, l):
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def expand_s(rho, k, l, eta):
    s1 = [rej_bounded_poly(rho + r.to_bytes(2, "little"), eta) for r in range(l)]
    s2 = [rej_bounded_poly(rho + (r + l).to_bytes(2, "little"), eta) for r in range(k)]
    return s1, s2


def expand_mask(rho, mu, gamma1, l):
    c = 1 + bitlen(gamma1 - 1)
    y = []
    for r in range(l):
        v = H(rho + (mu + r).to_bytes(2, "little"), 32 * c)
        y.append([x % Q for x in bit_unpack(v, gamma1 - 1, gamma1)])
    return y


# --- 7.4 high and low bits (Algorithms 35-40) ---------------------------------------------

def power2round(r):
    rp = r % Q
    r0 = mod_pm(rp, 1 << D)
    return (rp - r0) >> D, r0


def decompose(r, gamma2):
    rp = r % Q
    r0 = mod_pm(rp, 2 * gamma2)
    if rp - r0 == Q - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * gamma2), r0


def high_bits(r, gamma2):
    return decompose(r, gamma2)[0]


def low_bits(r, gamma2):
    return decompose(r, gamma2)[1]


def make_hint(z, r, gamma2):
    return int(high_bits(r, gamma2) != high_bits(r + z, gamma2))


def use_hint(h, r, gamma2):
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


# --- 7.5 the NTT (Algorithms 41-48) -------------------------------------------------------------

def bitrev8(m):
    return int(f"{m:08b}"[::-1], 2)


ZETAS = [pow(ZETA, bitrev8(m), Q) for m in range(N)]


def ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def ntt_inv(w):
    w = list(w)
    m, length = N, 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (t - w[j + length]) % Q
                w[j + length] = z * w[j + length] % Q
            start += 2 * length
        length *= 2
    return [8347681 * x % Q for x in w]


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def mul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def matvec(A, v):
    out = []
    for row in A:
        acc = [0] * N
        for a, x in zip(row, v):
            acc = add(acc, mul(a, x))
        out.append(acc)
    return out


def norm(vs):
    """||v||∞ over a vector of polynomials mod q."""
    return max(abs(mod_pm(x, Q)) for v in vs for x in v)


# --- 6 the internal functions (Algorithms 6-8) -------------------------------------------

def keygen_internal(params, xi):
    tau, lam, gamma1, gamma2, k, l, eta, omega = PARAMS[params]
    seed = H(xi + bytes([k, l]), 128)
    rho, rho_p, K = seed[:32], seed[32:96], seed[96:]
    A = expand_a(rho, k, l)
    s1, s2 = expand_s(rho_p, k, l, eta)
    t = [add(ntt_inv(a), s) for a, s in zip(matvec(A, [ntt(s) for s in s1]), s2)]
    t1 = [[power2round(x)[0] for x in p] for p in t]
    t0 = [[power2round(x)[1] for x in p] for p in t]
    pk = pk_encode(rho, t1)
    tr = H(pk, 64)
    sk = sk_encode(rho, K, tr, [[mod_pm(x, Q) for x in s] for s in s1], [[mod_pm(x, Q) for x in s] for s in s2], t0, eta)
    return pk, sk


def sign_internal(params, sk, m_prime, rnd, mu=None):
    """Algorithm 7; with `mu` given, μ is not computed from M' (ACVP's
    external μ)."""
    tau, lam, gamma1, gamma2, k, l, eta, omega = PARAMS[params]
    beta = tau * eta
    rho, K, tr, s1, s2, t0 = sk_decode(sk, k, l, eta)
    s1_hat = [ntt([x % Q for x in s]) for s in s1]
    s2_hat = [ntt([x % Q for x in s]) for s in s2]
    t0_hat = [ntt([x % Q for x in t]) for t in t0]
    A = expand_a(rho, k, l)
    if mu is None:
        mu = H(tr + m_prime, 64)
    rho_pp = H(K + rnd + mu, 64)
    kappa = 0
    while True:
        y = expand_mask(rho_pp, kappa, gamma1, l)
        w = [ntt_inv(p) for p in matvec(A, [ntt(p) for p in y])]
        w1 = [[high_bits(x, gamma2) for x in p] for p in w]
        c_tilde = H(mu + w1_encode(w1, gamma2), lam // 4)
        c_hat = ntt(sample_in_ball(c_tilde, tau))
        cs1 = [ntt_inv(mul(c_hat, s)) for s in s1_hat]
        cs2 = [ntt_inv(mul(c_hat, s)) for s in s2_hat]
        z = [add(a, b) for a, b in zip(y, cs1)]
        r0 = [[low_bits(x, gamma2) for x in p] for p in (sub(a, b) for a, b in zip(w, cs2))]
        kappa += l
        if norm(z) >= gamma1 - beta or max(abs(x) for p in r0 for x in p) >= gamma2 - beta:
            continue
        ct0 = [ntt_inv(mul(c_hat, t)) for t in t0_hat]
        h = [[make_hint((-a) % Q, (b - c + a) % Q, gamma2) for a, b, c in zip(pa, pw, pc)]
             for pa, pw, pc in zip(ct0, w, cs2)]
        if norm(ct0) >= gamma2 or sum(map(sum, h)) > omega:
            continue
        return sig_encode(c_tilde, [[mod_pm(x, Q) for x in p] for p in z], h, gamma1, omega, k)


def verify_internal(params, pk, m_prime, sigma, mu=None):
    tau, lam, gamma1, gamma2, k, l, eta, omega = PARAMS[params]
    beta = tau * eta
    if len(pk) != pk_len(params) or len(sigma) != sig_len(params):
        return False
    rho, t1 = pk_decode(pk, k)
    c_tilde, z, h = sig_decode(sigma, lam, gamma1, omega, k, l)
    if h is None:
        return False
    A = expand_a(rho, k, l)
    if mu is None:
        mu = H(H(pk, 64) + m_prime, 64)
    c_hat = ntt(sample_in_ball(c_tilde, tau))
    az = matvec(A, [ntt([x % Q for x in p]) for p in z])
    ct1 = [mul(c_hat, ntt([(x << D) % Q for x in t])) for t in t1]
    w_approx = [ntt_inv(sub(a, b)) for a, b in zip(az, ct1)]
    w1 = [[use_hint(hh, x, gamma2) for hh, x in zip(ph, pw)] for ph, pw in zip(h, w_approx)]
    c_tilde2 = H(mu + w1_encode(w1, gamma2), lam // 4)
    return max(abs(x) for p in z for x in p) < gamma1 - beta and c_tilde == c_tilde2


def pk_len(params):
    k = PARAMS[params][4]
    return 32 + 320 * k


def sk_len(params):
    tau, lam, gamma1, gamma2, k, l, eta, omega = PARAMS[params]
    return 128 + 32 * ((k + l) * bitlen(2 * eta) + D * k)


def sig_len(params):
    tau, lam, gamma1, gamma2, k, l, eta, omega = PARAMS[params]
    return lam // 4 + l * 32 * (1 + bitlen(gamma1 - 1)) + omega + k


# --- 5 the external functions (Algorithms 1-5) -----------------------------------------------

def message(m, ctx, ph=None):
    """M' of Algorithms 2-5: pure, or pre-hashed by `ph` (a name of OIDS)."""
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    if ph is None:
        return bytes([0, len(ctx)]) + ctx + m
    oid, f = OIDS[ph]
    return bytes([1, len(ctx)]) + ctx + oid + f(m)


def sign(params, sk, m, ctx, rnd, ph=None):
    return sign_internal(params, sk, message(m, ctx, ph), rnd)


def verify(params, pk, m, sigma, ctx, ph=None):
    if len(ctx) > 255:
        return False
    return verify_internal(params, pk, message(m, ctx, ph), sigma)
