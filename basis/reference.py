# SPDX-License-Identifier: AGPL-3.0-only
"""ML-KEM (FIPS 203) transcribed from the standard's pseudocode.

This is the oracle the ρ kernels are held to, so it shares nothing with them:
it computes its own ζ powers, loops the way Algorithms 9-12 loop, reduces
with Python's `%`, and touches no table the kernels read. Every function
names the algorithm it transcribes. It makes no attempt at constant time.
"""

import hashlib

Q = 3329
N = 256

PARAMS = {
    # name: (k, eta1, eta2, du, dv)
    "ML-KEM-512": (2, 3, 2, 10, 4),
    "ML-KEM-768": (3, 2, 2, 10, 4),
    "ML-KEM-1024": (4, 2, 2, 11, 5),
}


def bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bitrev7(i) + 1, Q) for i in range(128)]


# --- 4.1 crypto functions ---------------------------------------------------

def H(s):
    return hashlib.sha3_256(s).digest()


def J(s):
    return hashlib.shake_256(s).digest(32)


def G(c):
    out = hashlib.sha3_512(c).digest()
    return out[:32], out[32:]


def PRF(eta, s, b):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# --- 4.2.1 conversion and compression (Algorithms 3-6) ----------------------

def bits_to_bytes(b):
    out = bytearray(len(b) // 8)
    for i, bit in enumerate(b):
        out[i // 8] += bit << (i % 8)
    return bytes(out)


def bytes_to_bits(B):
    return [(byte >> j) & 1 for byte in B for j in range(8)]


def compress(d, x):
    # round(2^d / q * x) mod 2^d, ties up; q is odd so there are no ties.
    return ((x << d) + Q // 2) // Q % (1 << d)


def decompress(d, y):
    return (Q * y + (1 << (d - 1))) >> d


def byte_encode(d, F):
    b = []
    for a in F:
        for j in range(d):
            b.append(a & 1)
            a >>= 1
    return bits_to_bytes(b)


def byte_decode(d, B):
    b = bytes_to_bits(B)
    m = Q if d == 12 else 1 << d
    return [sum(b[i * d + j] << j for j in range(d)) % m for i in range(N)]


# --- 4.2.2 sampling (Algorithms 7-8) ----------------------------------------

def sample_ntt(B):
    ctx = hashlib.shake_128(B)
    # FIPS 203 reads the XOF three bytes at a time until 256 coefficients are
    # accepted; 840 bytes is enough with overwhelming probability, and the
    # loop below asks for more if not.
    stream, a, j, pos = ctx.digest(840), [], 0, 0
    while j < N:
        if pos + 3 > len(stream):
            stream = ctx.digest(len(stream) * 2)
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < Q:
            a.append(d1)
            j += 1
        if d2 < Q and j < N:
            a.append(d2)
            j += 1
    return a


def sample_poly_cbd(eta, B):
    b = bytes_to_bits(B)
    f = []
    for i in range(N):
        x = sum(b[2 * i * eta + j] for j in range(eta))
        y = sum(b[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


# --- 4.3 the number-theoretic transform (Algorithms 9-12) --------------------

def ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def base_case_multiply(a0, a1, b0, b1, gamma):
    return (a0 * b0 + a1 * b1 * gamma) % Q, (a0 * b1 + a1 * b0) % Q


def multiply_ntts(f, g):
    h = []
    for i in range(128):
        h.extend(base_case_multiply(f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1], GAMMAS[i]))
    return h


def poly_add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def poly_sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


# --- 5 K-PKE (Algorithms 13-15) ---------------------------------------------

def _matrix(rho, k):
    # A[i][j] = SampleNTT(rho || j || i), as Algorithms 13 and 14 write it.
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def kpke_keygen(params, d):
    k, eta1, _, _, _ = PARAMS[params]
    rho, sigma = G(d + bytes([k]))
    n = 0
    A = _matrix(rho, k)
    s = []
    for _ in range(k):
        s.append(sample_poly_cbd(eta1, PRF(eta1, sigma, n)))
        n += 1
    e = []
    for _ in range(k):
        e.append(sample_poly_cbd(eta1, PRF(eta1, sigma, n)))
        n += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(k):
        acc = e_hat[i]
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(A[i][j], s_hat[j]))
        t_hat.append(acc)
    ek = b"".join(byte_encode(12, p) for p in t_hat) + rho
    dk = b"".join(byte_encode(12, p) for p in s_hat)
    return ek, dk


def kpke_encrypt(params, ek, m, r):
    k, eta1, eta2, du, dv = PARAMS[params]
    n = 0
    t_hat = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(k)]
    rho = ek[384 * k:384 * k + 32]
    A = _matrix(rho, k)
    y = []
    for _ in range(k):
        y.append(sample_poly_cbd(eta1, PRF(eta1, r, n)))
        n += 1
    e1 = []
    for _ in range(k):
        e1.append(sample_poly_cbd(eta2, PRF(eta2, r, n)))
        n += 1
    e2 = sample_poly_cbd(eta2, PRF(eta2, r, n))
    y_hat = [ntt(p) for p in y]
    u = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(A[j][i], y_hat[j]))  # A transposed
        u.append(poly_add(ntt_inv(acc), e1[i]))
    mu = [decompress(1, b) for b in byte_decode(1, m)]
    acc = [0] * N
    for i in range(k):
        acc = poly_add(acc, multiply_ntts(t_hat[i], y_hat[i]))
    v = poly_add(poly_add(ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode(du, [compress(du, x) for x in p]) for p in u)
    c2 = byte_encode(dv, [compress(dv, x) for x in v])
    return c1 + c2


def kpke_decrypt(params, dk, c):
    k, _, _, du, dv = PARAMS[params]
    c1, c2 = c[:32 * du * k], c[32 * du * k:32 * (du * k + dv)]
    u = [[decompress(du, y) for y in byte_decode(du, c1[32 * du * i:32 * du * (i + 1)])] for i in range(k)]
    v = [decompress(dv, y) for y in byte_decode(dv, c2)]
    s_hat = [byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(k)]
    acc = [0] * N
    for i in range(k):
        acc = poly_add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
    w = poly_sub(v, ntt_inv(acc))
    return byte_encode(1, [compress(1, x) for x in w])


# --- 6 ML-KEM internal (Algorithms 16-18) ------------------------------------

def keygen_internal(params, d, z):
    ek, dk_pke = kpke_keygen(params, d)
    return ek, dk_pke + ek + H(ek) + z


def encaps_internal(params, ek, m):
    K, r = G(m + H(ek))
    return K, kpke_encrypt(params, ek, m, r)


def decaps_internal(params, dk, c):
    k = PARAMS[params][0]
    dk_pke = dk[:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    m2 = kpke_decrypt(params, dk_pke, c)
    K2, r2 = G(m2 + h)
    K_bar = J(z + c)
    c2 = kpke_encrypt(params, ek_pke, m2, r2)
    return K2 if c == c2 else K_bar


# --- 7.2 / 7.3 input checks ---------------------------------------------------

def ek_check(params, ek):
    k = PARAMS[params][0]
    if len(ek) != 384 * k + 32:
        return False
    for i in range(k):
        chunk = ek[384 * i:384 * (i + 1)]
        if byte_encode(12, byte_decode(12, chunk)) != chunk:
            return False
    return True


def dk_check(params, dk):
    k = PARAMS[params][0]
    if len(dk) != 768 * k + 96:
        return False
    return H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]
