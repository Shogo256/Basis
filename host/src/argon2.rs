// SPDX-License-Identifier: AGPL-3.0-only
//! Argon2id (RFC 9106) and the BLAKE2b it is built on (RFC 7693), written
//! here from the RFCs: a PIN becomes a key by it (pkcs11/src/store.rs).
//! Version 0x13, any number of lanes (computed one after another), no
//! secret or associated data unless given.
//!
//! Not constant time, by design: after the first half of the first pass,
//! the block each step reads is chosen by data derived from the password,
//! and its position is a remainder of that data (`j2 % lanes`,
//! `(begin + rel) % q`), as RFC 9106 §3.4 specifies. What Argon2id's
//! output resists is guessing, and it does so by its memory cost; the
//! timing property of SECURITY.md excepts it, and ct/host_audit.py names
//! it rather than auditing it.

// --------------------------------------------------------------- BLAKE2b

const IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
    for s in &SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Unkeyed BLAKE2b with an output of `out.len()` bytes (1 to 64), over the
/// concatenation of `parts`.
pub fn blake2b(parts: &[&[u8]], out: &mut [u8]) {
    let n = out.len();
    assert!((1..=64).contains(&n));
    let mut h = IV;
    h[0] ^= 0x01010000 ^ n as u64;
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut block = [0u8; 128];
    let (mut fill, mut t) = (0usize, 0u128);
    let mut seen = 0usize;
    for p in parts {
        for &b in p.iter() {
            // A full block is compressed only once more bytes follow it:
            // the last block is compressed with the final flag.
            if fill == 128 {
                t += 128;
                blake2b_compress(&mut h, &block, t, false);
                fill = 0;
            }
            block[fill] = b;
            fill += 1;
            seen += 1;
        }
    }
    debug_assert_eq!(seen, total);
    block[fill..].fill(0);
    t += fill as u128;
    blake2b_compress(&mut h, &block, t, true);
    for (o, x) in out.chunks_mut(8).zip(h) {
        o.copy_from_slice(&x.to_le_bytes()[..o.len()]);
    }
    // The block held the input (a PIN, in Argon2's first call) and the state
    // determines the output: neither is left behind.
    crate::wipe::wipe(&mut block);
    crate::wipe::wipe(&mut h);
}

/// H' of RFC 9106 §3.3: BLAKE2b extended to any output length.
fn h_prime(parts: &[&[u8]], out: &mut [u8]) {
    let len = (out.len() as u32).to_le_bytes();
    let mut all: Vec<&[u8]> = vec![&len];
    all.extend_from_slice(parts);
    if out.len() <= 64 {
        blake2b(&all, out);
        return;
    }
    let r = out.len().div_ceil(32) - 2;
    let mut v = [0u8; 64];
    let mut prev;
    blake2b(&all, &mut v);
    out[..32].copy_from_slice(&v[..32]);
    for i in 1..r {
        prev = v;
        blake2b(&[&prev], &mut v);
        out[32 * i..32 * i + 32].copy_from_slice(&v[..32]);
    }
    let tail = out.len() - 32 * r;
    prev = v;
    blake2b(&[&prev], &mut out[32 * r..32 * r + tail]);
    crate::wipe::wipe(&mut v);
    crate::wipe::wipe(&mut prev);
}

// ---------------------------------------------------------------- Argon2

const BLOCK_WORDS: usize = 128;
type Block = [u64; BLOCK_WORDS];

/// The permutation P's GB: BLAKE2b's G with each addition a + b made
/// a + b + 2 * lo(a) * lo(b) (RFC 9106 §3.6).
fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    let fbla = |x: u64, y: u64| x.wrapping_add(y).wrapping_add(2u64.wrapping_mul(x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff));
    v[a] = fbla(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = fbla(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = fbla(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = fbla(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// P on sixteen words.
fn permute(v: &mut [u64; 16]) {
    gb(v, 0, 4, 8, 12);
    gb(v, 1, 5, 9, 13);
    gb(v, 2, 6, 10, 14);
    gb(v, 3, 7, 11, 15);
    gb(v, 0, 5, 10, 15);
    gb(v, 1, 6, 11, 12);
    gb(v, 2, 7, 8, 13);
    gb(v, 3, 4, 9, 14);
}

/// The compression G(X, Y) (RFC 9106 §3.5): R = X ^ Y as 8 x 8 registers
/// of 16 bytes, P on each row and then each column, and the result XOR R.
fn compress(x: &Block, y: &Block) -> Block {
    let mut r = [0u64; BLOCK_WORDS];
    for i in 0..BLOCK_WORDS {
        r[i] = x[i] ^ y[i];
    }
    let mut q = r;
    // Rows: registers 8i .. 8i + 7, words 16i .. 16i + 15.
    for i in 0..8 {
        let mut v = [0u64; 16];
        v.copy_from_slice(&q[16 * i..16 * i + 16]);
        permute(&mut v);
        q[16 * i..16 * i + 16].copy_from_slice(&v);
    }
    // Columns: registers i, i + 8, ..., i + 56, words 2i, 2i + 1 of each row.
    for i in 0..8 {
        let mut v = [0u64; 16];
        for j in 0..8 {
            v[2 * j] = q[16 * j + 2 * i];
            v[2 * j + 1] = q[16 * j + 2 * i + 1];
        }
        permute(&mut v);
        for j in 0..8 {
            q[16 * j + 2 * i] = v[2 * j];
            q[16 * j + 2 * i + 1] = v[2 * j + 1];
        }
    }
    for i in 0..BLOCK_WORDS {
        q[i] ^= r[i];
    }
    q
}

fn block_bytes(b: &Block) -> [u8; 8 * BLOCK_WORDS] {
    let mut out = [0u8; 8 * BLOCK_WORDS];
    for (o, w) in out.chunks_mut(8).zip(b) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn block_from(bytes: &[u8]) -> Block {
    let mut b = [0u64; BLOCK_WORDS];
    for i in 0..BLOCK_WORDS {
        b[i] = u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap());
    }
    b
}

/// The parameters of Argon2id: memory in KiB blocks, passes, lanes.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

/// Argon2id of `password` and `salt` (and the optional secret and
/// associated data), into `out` (at least 4 bytes).
pub fn argon2id(params: Params, password: &[u8], salt: &[u8], secret: &[u8], ad: &[u8], out: &mut [u8]) -> Result<(), &'static str> {
    let Params { m, t, p } = params;
    if p == 0 || t == 0 || (m as u64) < 8 * p as u64 || out.len() < 4 || salt.len() < 8 {
        return Err("Argon2id parameters out of range");
    }
    const TYPE_ID: u32 = 2;
    const VERSION: u32 = 0x13;
    let le = |x: u32| x.to_le_bytes();
    let (lp, ltag, lm, lt, lv, ly) = (le(p), le(out.len() as u32), le(m), le(t), le(VERSION), le(TYPE_ID));
    let (lpw, lsalt, lsec, lad) = (le(password.len() as u32), le(salt.len() as u32), le(secret.len() as u32), le(ad.len() as u32));
    let mut h0 = [0u8; 64];
    blake2b(&[&lp, &ltag, &lm, &lt, &lv, &ly, &lpw, password, &lsalt, salt, &lsec, secret, &lad, ad], &mut h0);

    let lanes = p as usize;
    let m_prime = 4 * lanes * (m as usize / (4 * lanes));
    let q = m_prime / lanes;
    let segment = q / 4;
    let mut mem: Vec<Block> = vec![[0u64; BLOCK_WORDS]; m_prime];
    let at = |lane: usize, col: usize| lane * q + col;

    for i in 0..lanes {
        for j in 0..2 {
            let mut b = [0u8; 1024];
            h_prime(&[&h0, &(j as u32).to_le_bytes(), &(i as u32).to_le_bytes()], &mut b);
            mem[at(i, j)] = block_from(&b);
            crate::wipe::wipe(&mut b);
        }
    }

    let zero = [0u64; BLOCK_WORDS];
    for pass in 0..t as usize {
        for slice in 0..4 {
            for lane in 0..lanes {
                // Argon2id: data-independent addresses in the first half
                // of the first pass, data-dependent after.
                let independent = pass == 0 && slice < 2;
                let mut input = [0u64; BLOCK_WORDS];
                let mut address = [0u64; BLOCK_WORDS];
                if independent {
                    input[0] = pass as u64;
                    input[1] = lane as u64;
                    input[2] = slice as u64;
                    input[3] = m_prime as u64;
                    input[4] = t as u64;
                    input[5] = TYPE_ID as u64;
                }
                let start = if pass == 0 && slice == 0 { 2 } else { 0 };
                let next_address = |input: &mut Block, address: &mut Block| {
                    input[6] += 1;
                    *address = compress(&zero, &compress(&zero, input));
                };
                if independent && start == 2 {
                    next_address(&mut input, &mut address);
                }
                for idx in start..segment {
                    let col = slice * segment + idx;
                    let prev_col = if col == 0 { q - 1 } else { col - 1 };
                    let rand = if independent {
                        if idx % BLOCK_WORDS == 0 {
                            next_address(&mut input, &mut address);
                        }
                        address[idx % BLOCK_WORDS]
                    } else {
                        mem[at(lane, prev_col)][0]
                    };
                    let (j1, j2) = (rand & 0xffff_ffff, rand >> 32);
                    // The reference lane, and the blocks it may refer to.
                    let ref_lane = if pass == 0 && slice == 0 { lane } else { (j2 % lanes as u64) as usize };
                    let same = ref_lane == lane;
                    let area: usize = if pass == 0 {
                        if same {
                            slice * segment + idx - 1
                        } else {
                            slice * segment - usize::from(idx == 0)
                        }
                    } else if same {
                        q - segment + idx - 1
                    } else {
                        q - segment - usize::from(idx == 0)
                    };
                    let area = area as u64;
                    let x = (j1 * j1) >> 32;
                    let y = (area * x) >> 32;
                    let rel = area - 1 - y;
                    let begin = if pass == 0 || slice == 3 { 0 } else { (slice + 1) * segment };
                    let ref_col = (begin + rel as usize) % q;
                    let new = compress(&mem[at(lane, prev_col)], &mem[at(ref_lane, ref_col)]);
                    let cell = &mut mem[at(lane, col)];
                    if pass == 0 {
                        *cell = new;
                    } else {
                        for w in 0..BLOCK_WORDS {
                            cell[w] ^= new[w];
                        }
                    }
                }
            }
        }
    }

    let mut c = mem[at(0, q - 1)];
    for lane in 1..lanes {
        for w in 0..BLOCK_WORDS {
            c[w] ^= mem[at(lane, q - 1)][w];
        }
    }
    let mut cb = block_bytes(&c);
    h_prime(&[&cb], out);
    crate::wipe::wipe(&mut cb);
    crate::wipe::wipe(&mut c);
    crate::wipe::wipe(&mut h0);
    for b in mem.iter_mut() {
        crate::wipe::wipe(&mut b[..]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn blake2b_of_abc() {
        // RFC 7693, Appendix A.
        let mut o = [0u8; 64];
        blake2b(&[b"abc"], &mut o);
        assert_eq!(hex(&o), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    }

    #[test]
    fn argon2id_of_rfc_9106() {
        // RFC 9106, §5.3: Argon2id, m = 32, t = 3, p = 4, a password of 32
        // bytes 0x01, salt of 16 bytes 0x02, secret of 8 bytes 0x03,
        // associated data of 12 bytes 0x04, a tag of 32 bytes.
        let mut tag = [0u8; 32];
        argon2id(Params { m: 32, t: 3, p: 4 }, &[1; 32], &[2; 16], &[3; 8], &[4; 12], &mut tag).unwrap();
        assert_eq!(hex(&tag), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    }

    #[test]
    fn lanes_past_the_arithmetic_are_refused() {
        // 8 * p overflows a u32 here; the check must not wrap past it.
        let mut tag = [0u8; 32];
        assert!(argon2id(Params { m: 64, t: 1, p: 0x2000_0001 }, b"pin", &[2; 16], b"", b"", &mut tag).is_err());
    }

    #[test]
    fn short_and_long_outputs_agree_with_blake2b() {
        // RFC 7693's "abc" at 32 bytes, through the chunked output.
        let mut o = [0u8; 32];
        blake2b(&[b"abc"], &mut o);
        assert_eq!(hex(&o), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    }
}
