// SPDX-License-Identifier: AGPL-3.0-only
//! The hash functions the two standards call for, written here from their
//! specifications rather than taken from a crate: Keccak-f[1600] with
//! SHA3-224, -256, -384, -512 and SHAKE128 and SHAKE256 (FIPS 202), and
//! SHA-224, -256, -384, -512, -512/224 and -512/256 (FIPS 180-4) for
//! HashML-DSA's pre-hashes.
//!
//! None of them branches on, or indexes memory by, the data it hashes: the
//! permutations and compressions are fixed sequences of word operations,
//! and the buffering depends only on lengths.

// ---------------------------------------------------------------- Keccak

/// The round constants of ι (FIPS 202, Algorithm 5, rc folded per round).
const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// Keccak-f[1600] on 25 lanes, lane (x, y) at index x + 5y. Written out
/// step by step: ρ and π as the chain of lanes from (1, 0), each rotated by
/// its offset (FIPS 202, Algorithms 2 and 3), and χ row by row.
pub fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in RC {
        // θ
        let c = [
            a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20],
            a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21],
            a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22],
            a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23],
            a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24],
        ];
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            a[x] ^= d;
            a[x + 5] ^= d;
            a[x + 10] ^= d;
            a[x + 15] ^= d;
            a[x + 20] ^= d;
        }
        // ρ and π
        let mut last = a[1];
        let t = a[10];
        a[10] = last.rotate_left(1);
        last = t;
        let t = a[7];
        a[7] = last.rotate_left(3);
        last = t;
        let t = a[11];
        a[11] = last.rotate_left(6);
        last = t;
        let t = a[17];
        a[17] = last.rotate_left(10);
        last = t;
        let t = a[18];
        a[18] = last.rotate_left(15);
        last = t;
        let t = a[3];
        a[3] = last.rotate_left(21);
        last = t;
        let t = a[5];
        a[5] = last.rotate_left(28);
        last = t;
        let t = a[16];
        a[16] = last.rotate_left(36);
        last = t;
        let t = a[8];
        a[8] = last.rotate_left(45);
        last = t;
        let t = a[21];
        a[21] = last.rotate_left(55);
        last = t;
        let t = a[24];
        a[24] = last.rotate_left(2);
        last = t;
        let t = a[4];
        a[4] = last.rotate_left(14);
        last = t;
        let t = a[15];
        a[15] = last.rotate_left(27);
        last = t;
        let t = a[23];
        a[23] = last.rotate_left(41);
        last = t;
        let t = a[19];
        a[19] = last.rotate_left(56);
        last = t;
        let t = a[13];
        a[13] = last.rotate_left(8);
        last = t;
        let t = a[12];
        a[12] = last.rotate_left(25);
        last = t;
        let t = a[2];
        a[2] = last.rotate_left(43);
        last = t;
        let t = a[20];
        a[20] = last.rotate_left(62);
        last = t;
        let t = a[14];
        a[14] = last.rotate_left(18);
        last = t;
        let t = a[22];
        a[22] = last.rotate_left(39);
        last = t;
        let t = a[9];
        a[9] = last.rotate_left(61);
        last = t;
        let t = a[6];
        a[6] = last.rotate_left(20);
        last = t;
        let t = a[1];
        a[1] = last.rotate_left(44);
        last = t;
        let _ = last;
        // χ
        let (c0, c1, c2, c3, c4) = (a[0], a[1], a[2], a[3], a[4]);
        a[0] = c0 ^ (!c1 & c2);
        a[1] = c1 ^ (!c2 & c3);
        a[2] = c2 ^ (!c3 & c4);
        a[3] = c3 ^ (!c4 & c0);
        a[4] = c4 ^ (!c0 & c1);
        let (c0, c1, c2, c3, c4) = (a[5], a[6], a[7], a[8], a[9]);
        a[5] = c0 ^ (!c1 & c2);
        a[6] = c1 ^ (!c2 & c3);
        a[7] = c2 ^ (!c3 & c4);
        a[8] = c3 ^ (!c4 & c0);
        a[9] = c4 ^ (!c0 & c1);
        let (c0, c1, c2, c3, c4) = (a[10], a[11], a[12], a[13], a[14]);
        a[10] = c0 ^ (!c1 & c2);
        a[11] = c1 ^ (!c2 & c3);
        a[12] = c2 ^ (!c3 & c4);
        a[13] = c3 ^ (!c4 & c0);
        a[14] = c4 ^ (!c0 & c1);
        let (c0, c1, c2, c3, c4) = (a[15], a[16], a[17], a[18], a[19]);
        a[15] = c0 ^ (!c1 & c2);
        a[16] = c1 ^ (!c2 & c3);
        a[17] = c2 ^ (!c3 & c4);
        a[18] = c3 ^ (!c4 & c0);
        a[19] = c4 ^ (!c0 & c1);
        let (c0, c1, c2, c3, c4) = (a[20], a[21], a[22], a[23], a[24]);
        a[20] = c0 ^ (!c1 & c2);
        a[21] = c1 ^ (!c2 & c3);
        a[22] = c2 ^ (!c3 & c4);
        a[23] = c3 ^ (!c4 & c0);
        a[24] = c4 ^ (!c0 & c1);
        // ι
        a[0] ^= rc;
    }
}

/// A sponge over Keccak-f[1600]: absorb any number of times, then finish
/// and squeeze any number of times.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    /// Bytes absorbed into, or squeezed from, the current block.
    pos: usize,
    /// The domain bits and the first padding bit: 0x06 for SHA3, 0x1f for
    /// SHAKE.
    suffix: u8,
    squeezing: bool,
}

impl Sponge {
    fn new(rate: usize, suffix: u8) -> Sponge {
        Sponge { state: [0; 25], rate, pos: 0, suffix, squeezing: false }
    }

    pub fn shake128() -> Sponge {
        Sponge::new(168, 0x1f)
    }

    pub fn shake256() -> Sponge {
        Sponge::new(136, 0x1f)
    }

    fn xor_byte(&mut self, i: usize, b: u8) {
        self.state[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    fn byte(&self, i: usize) -> u8 {
        (self.state[i / 8] >> (8 * (i % 8))) as u8
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        assert!(!self.squeezing, "absorbing after squeezing");
        while !data.is_empty() {
            // Whole lanes at once when aligned.
            if self.pos.is_multiple_of(8) {
                while data.len() >= 8 && self.pos + 8 <= self.rate {
                    self.state[self.pos / 8] ^= u64::from_le_bytes(data[..8].try_into().unwrap());
                    self.pos += 8;
                    data = &data[8..];
                }
            }
            while !data.is_empty() && self.pos < self.rate && (!self.pos.is_multiple_of(8) || data.len() < 8) {
                self.xor_byte(self.pos, data[0]);
                self.pos += 1;
                data = &data[1..];
            }
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// pad10*1 with the domain suffix, and the first permutation of the
    /// squeezing phase.
    fn finish(&mut self) {
        if !self.squeezing {
            self.xor_byte(self.pos, self.suffix);
            self.xor_byte(self.rate - 1, 0x80);
            keccak_f1600(&mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }
    }

    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        self.finish();
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            // Whole lanes at once when aligned, else a byte.
            if self.pos.is_multiple_of(8) && out.len() >= 8 {
                let lanes = ((self.rate - self.pos) / 8).min(out.len() / 8);
                for k in 0..lanes {
                    out[8 * k..8 * k + 8].copy_from_slice(&self.state[self.pos / 8 + k].to_le_bytes());
                }
                self.pos += 8 * lanes;
                out = &mut out[8 * lanes..];
            } else {
                out[0] = self.byte(self.pos);
                self.pos += 1;
                out = &mut out[1..];
            }
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        crate::wipe::wipe(&mut self.state);
    }
}

fn sha3<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut s = Sponge::new(200 - 2 * N, 0x06);
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; N];
    s.squeeze(&mut out);
    out
}

pub fn sha3_224(parts: &[&[u8]]) -> [u8; 28] {
    sha3::<28>(parts)
}

pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    sha3::<32>(parts)
}

pub fn sha3_384(parts: &[&[u8]]) -> [u8; 48] {
    sha3::<48>(parts)
}

pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    sha3::<64>(parts)
}

pub fn shake128(parts: &[&[u8]], out: &mut [u8]) {
    let mut s = Sponge::shake128();
    for p in parts {
        s.absorb(p);
    }
    s.squeeze(out);
}

pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut s = Sponge::shake256();
    for p in parts {
        s.absorb(p);
    }
    s.squeeze(out);
}

// ----------------------------------------------------------------- SHA-2

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
    0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
    0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
    0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
    0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
    0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
    0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
    0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
    0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn compress256(h: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for t in 0..16 {
        w[t] = u32::from_be_bytes(block[4 * t..4 * t + 4].try_into().unwrap());
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
    }
    let mut v = *h;
    for t in 0..64 {
        let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
        let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
        let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[t]).wrapping_add(w[t]);
        let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
        let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        let t2 = s0.wrapping_add(maj);
        v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
    }
    for i in 0..8 {
        h[i] = h[i].wrapping_add(v[i]);
    }
}

fn compress512(h: &mut [u64; 8], block: &[u8]) {
    let mut w = [0u64; 80];
    for t in 0..16 {
        w[t] = u64::from_be_bytes(block[8 * t..8 * t + 8].try_into().unwrap());
    }
    for t in 16..80 {
        let s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7);
        let s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6);
        w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
    }
    let mut v = *h;
    for t in 0..80 {
        let s1 = v[4].rotate_right(14) ^ v[4].rotate_right(18) ^ v[4].rotate_right(41);
        let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
        let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K512[t]).wrapping_add(w[t]);
        let s0 = v[0].rotate_right(28) ^ v[0].rotate_right(34) ^ v[0].rotate_right(39);
        let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        let t2 = s0.wrapping_add(maj);
        v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
    }
    for i in 0..8 {
        h[i] = h[i].wrapping_add(v[i]);
    }
}

/// The message padded (FIPS 180-4 §5.1): a one bit, zeros, and the length
/// in bits as a big-endian integer of `len_bytes`, to a multiple of `block`
/// (64 or 128: a power of two, so a mask stands for the remainder, and no
/// division is done here, as ct/host_audit.py checks).
fn padded(m: &[u8], block: usize, len_bytes: usize) -> Vec<u8> {
    debug_assert!(block.is_power_of_two());
    let mut p = m.to_vec();
    p.push(0x80);
    while (p.len() + len_bytes) & (block - 1) != 0 {
        p.push(0);
    }
    let bits = (m.len() as u128) * 8;
    p.extend_from_slice(&bits.to_be_bytes()[16 - len_bytes..]);
    p
}

fn sha256_family(m: &[u8], iv: [u32; 8], out_len: usize) -> Vec<u8> {
    let mut h = iv;
    for block in padded(m, 64, 8).chunks(64) {
        compress256(&mut h, block);
    }
    h.iter().flat_map(|x| x.to_be_bytes()).take(out_len).collect()
}

fn sha512_family(m: &[u8], iv: [u64; 8], out_len: usize) -> Vec<u8> {
    let mut h = iv;
    for block in padded(m, 128, 16).chunks(128) {
        compress512(&mut h, block);
    }
    h.iter().flat_map(|x| x.to_be_bytes()).take(out_len).collect()
}

pub fn sha224(m: &[u8]) -> Vec<u8> {
    sha256_family(m, [0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4], 28)
}

pub fn sha256(m: &[u8]) -> Vec<u8> {
    sha256_family(m, [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], 32)
}

pub fn sha384(m: &[u8]) -> Vec<u8> {
    sha512_family(
        m,
        [
            0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
            0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
        ],
        48,
    )
}

pub fn sha512(m: &[u8]) -> Vec<u8> {
    sha512_family(m, SHA512_IV, 64)
}

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

pub fn sha512_224(m: &[u8]) -> Vec<u8> {
    sha512_family(
        m,
        [
            0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
            0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1,
        ],
        28,
    )
}

pub fn sha512_256(m: &[u8]) -> Vec<u8> {
    sha512_family(
        m,
        [
            0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
            0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2,
        ],
        32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // Known answers from FIPS 202's and FIPS 180-4's example values
    // (NIST CSRC, "Example Values"), and RFC 6234's "abc" tests.
    #[test]
    fn the_empty_string_and_abc() {
        assert_eq!(hex(&sha3_256(&[b""])), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex(&sha3_512(&[b"abc"])), "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
        assert_eq!(hex(&sha3_224(&[b"abc"])), "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf");
        assert_eq!(hex(&sha3_384(&[b"abc"])), "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25");
        let mut o = [0u8; 32];
        shake128(&[b""], &mut o);
        assert_eq!(hex(&o), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        let mut o = [0u8; 64];
        shake256(&[b""], &mut o);
        assert_eq!(hex(&o), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha224(b"abc")), "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
        assert_eq!(hex(&sha384(b"abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
        assert_eq!(hex(&sha512(b"abc")), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
        assert_eq!(hex(&sha512_224(b"abc")), "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa");
        assert_eq!(hex(&sha512_256(b"abc")), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    }

    #[test]
    fn absorbing_in_pieces_is_absorbing_at_once() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for cut in [0, 1, 7, 8, 9, 135, 136, 137, 167, 168, 169, 500, 999] {
            let mut a = [0u8; 300];
            let mut b = [0u8; 300];
            shake128(&[&data], &mut a);
            shake128(&[&data[..cut], &data[cut..]], &mut b);
            assert_eq!(a, b, "cut at {cut}");
            let mut s = Sponge::shake256();
            s.absorb(&data[..cut]);
            s.absorb(&data[cut..]);
            let mut c = [0u8; 300];
            s.squeeze(&mut c[..cut % 300]);
            s.squeeze(&mut c[cut % 300..]);
            let mut d = [0u8; 300];
            shake256(&[&data], &mut d);
            assert_eq!(c, d, "squeezed in pieces, cut at {cut}");
        }
    }
}
