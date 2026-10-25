// SPDX-License-Identifier: AGPL-3.0-only
//! ChaCha20-Poly1305 (RFC 8439), written here from the RFC: what seals the
//! PKCS#11 token's master key and its stored objects (pkcs11/src/store.rs).
//! A 32-byte key, a 12-byte nonce, the 16-byte tag after the ciphertext;
//! the tag compared in constant time before anything is decrypted, and the
//! message handed back in a [`Zeroizing`] that overwrites it when dropped.

use crate::Zeroizing;

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The ChaCha20 block function (RFC 8439 §2.3).
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
    }
    let init = s;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// ChaCha20 encryption (§2.4): `data` XORed with the key stream from block
/// `counter` on.
fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = chacha20_block(key, counter.wrapping_add(i as u32), nonce);
        for (b, k) in chunk.iter_mut().zip(ks) {
            *b ^= k;
        }
    }
}

/// Poly1305 (§2.5), in five 26-bit limbs: the tag of `msg` under the
/// one-time key `key` (r, then s).
fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let le = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    // r, clamped.
    let r0 = le(&key[0..4]) & 0x3ffffff;
    let r1 = (le(&key[3..7]) >> 2) & 0x3ffff03;
    let r2 = (le(&key[6..10]) >> 4) & 0x3ffc0ff;
    let r3 = (le(&key[9..13]) >> 6) & 0x3f03fff;
    let r4 = (le(&key[12..16]) >> 8) & 0x00fffff;
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);
    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;
        h0 += le(&block[0..4]) & 0x3ffffff;
        h1 += (le(&block[3..7]) >> 2) & 0x3ffffff;
        h2 += (le(&block[6..10]) >> 4) & 0x3ffffff;
        h3 += (le(&block[9..13]) >> 6) & 0x3ffffff;
        h4 += (le(&block[12..16]) >> 8) | ((block[16] as u32) << 24);
        let m = |a: u32, b: u32| a as u64 * b as u64;
        let d0 = m(h0, r0) + m(h1, s4) + m(h2, s3) + m(h3, s2) + m(h4, s1);
        let mut d1 = m(h0, r1) + m(h1, r0) + m(h2, s4) + m(h3, s3) + m(h4, s2);
        let mut d2 = m(h0, r2) + m(h1, r1) + m(h2, r0) + m(h3, s4) + m(h4, s3);
        let mut d3 = m(h0, r3) + m(h1, r2) + m(h2, r1) + m(h3, r0) + m(h4, s4);
        let mut d4 = m(h0, r4) + m(h1, r3) + m(h2, r2) + m(h3, r1) + m(h4, r0);
        let mut c = (d0 >> 26) as u32;
        h0 = d0 as u32 & 0x3ffffff;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = d1 as u32 & 0x3ffffff;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = d2 as u32 & 0x3ffffff;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = d3 as u32 & 0x3ffffff;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = d4 as u32 & 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;
    }
    // Fully carry h, then h mod 2^130 - 5: h - p chosen without a branch.
    let mut c = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x3ffffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x3ffffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x3ffffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x3ffffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
    // g4's top bit set: h < p, keep h; else take g.
    let mask = (g4 >> 31).wrapping_sub(1);
    let (g0, g1, g2, g3, g4) = (g0 & mask, g1 & mask, g2 & mask, g3 & mask, g4 & mask);
    let keep = !mask;
    let h0 = (h0 & keep) | g0;
    let h1 = (h1 & keep) | g1;
    let h2 = (h2 & keep) | g2;
    let h3 = (h3 & keep) | g3;
    let h4 = (h4 & keep) | g4;
    // h as 128 bits, plus s.
    let w0 = h0 | (h1 << 26);
    let w1 = (h1 >> 6) | (h2 << 20);
    let w2 = (h2 >> 12) | (h3 << 14);
    let w3 = (h3 >> 18) | (h4 << 8);
    let mut f = w0 as u64 + le(&key[16..20]) as u64;
    let o0 = f as u32;
    f = w1 as u64 + le(&key[20..24]) as u64 + (f >> 32);
    let o1 = f as u32;
    f = w2 as u64 + le(&key[24..28]) as u64 + (f >> 32);
    let o2 = f as u32;
    f = w3 as u64 + le(&key[28..32]) as u64 + (f >> 32);
    let o3 = f as u32;
    let mut tag = [0u8; 16];
    for (i, o) in [o0, o1, o2, o3].into_iter().enumerate() {
        tag[4 * i..4 * i + 4].copy_from_slice(&o.to_le_bytes());
    }
    tag
}

/// The tag of §2.8 over the associated data and the ciphertext, each padded
/// to 16 bytes, and their lengths.
fn tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&chacha20_block(key, 0, nonce)[..32]);
    let pad = |n: usize| (16 - n % 16) % 16;
    let mut mac = Vec::with_capacity(aad.len() + ct.len() + 48);
    mac.extend_from_slice(aad);
    mac.extend(std::iter::repeat_n(0, pad(aad.len())));
    mac.extend_from_slice(ct);
    mac.extend(std::iter::repeat_n(0, pad(ct.len())));
    mac.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let t = poly1305(&otk, &mac);
    crate::wipe::wipe(&mut otk);
    t
}

/// The ciphertext of `msg`, the tag after it.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], msg: &[u8], aad: &[u8]) -> Vec<u8> {
    // Room for the tag from the start: growing the buffer for it would copy
    // the whole ciphertext to a new one.
    let mut out = Vec::with_capacity(msg.len() + 16);
    out.extend_from_slice(msg);
    chacha20_xor(key, 1, nonce, &mut out);
    let t = tag(key, nonce, aad, &out);
    out.extend_from_slice(&t);
    out
}

/// The message, if the tag is right; nothing is decrypted otherwise.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], sealed: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let n = sealed.len().checked_sub(16)?;
    let (ct, t) = sealed.split_at(n);
    if !crate::ct::eq(&tag(key, nonce, aad, ct), t) {
        return None;
    }
    let mut out = Zeroizing::new(ct.to_vec());
    chacha20_xor(key, 1, nonce, &mut out);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn chacha20_block_of_rfc_8439() {
        // §2.3.2.
        let key: [u8; 32] = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
        let nonce: [u8; 12] = unhex("000000090000004a00000000").try_into().unwrap();
        assert_eq!(
            chacha20_block(&key, 1, &nonce).to_vec(),
            unhex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e
                   d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
        );
    }

    #[test]
    fn poly1305_of_rfc_8439() {
        // §2.5.2.
        let key: [u8; 32] = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
        assert_eq!(poly1305(&key, b"Cryptographic Forum Research Group").to_vec(), unhex("a8061dc1305136c6c22b8baf0c0127a9"));
    }

    #[test]
    fn aead_of_rfc_8439() {
        // §2.8.2.
        let key: [u8; 32] = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = seal(&key, &nonce, msg, &aad);
        assert_eq!(
            sealed,
            unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
                   3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
                   92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
                   3ff4def08e4b7a9de576d26586cec64b6116
                   1ae10b594f09e26a7e902ecbd0600691")
        );
        assert_eq!(*open(&key, &nonce, &sealed, &aad).unwrap(), msg);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(open(&key, &nonce, &bad, &aad).is_none());
        assert!(open(&key, &nonce, &sealed, b"other").is_none());
    }
}
