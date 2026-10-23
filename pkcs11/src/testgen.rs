// SPDX-License-Identifier: AGPL-3.0-only
//! Inputs for the property tests, without a test crate: drawn from SHAKE256
//! of the test's name and the case's number, so every run tries the same
//! cases and a failing one is replayed by its number.

use basis::hash::Sponge;

pub struct Gen(Sponge);

impl Gen {
    pub fn new(test: &str, case: u32) -> Gen {
        let mut s = Sponge::shake256();
        s.absorb(test.as_bytes());
        s.absorb(&case.to_le_bytes());
        Gen(s)
    }

    pub fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.squeeze(&mut b);
        u64::from_le_bytes(b)
    }

    /// A number in [lo, hi).
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.u64() % (hi - lo)
    }

    pub fn bool(&mut self) -> bool {
        self.u64() & 1 == 1
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.0.squeeze(&mut v);
        v
    }

    /// Bytes of a length in [lo, hi).
    pub fn some_bytes(&mut self, lo: usize, hi: usize) -> Vec<u8> {
        let n = self.range(lo as u64, hi as u64) as usize;
        self.bytes(n)
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.0.squeeze(&mut a);
        a
    }

    /// One of `xs`, or, one time in four, any value from `any`.
    pub fn pick_or<T: Copy>(&mut self, xs: &[T], any: impl FnOnce(&mut Gen) -> T) -> T {
        if self.range(0, 4) == 0 {
            any(self)
        } else {
            xs[self.range(0, xs.len() as u64) as usize]
        }
    }
}

/// `f` on cases 0 to n - 1 of the test called `name`.
pub fn cases(name: &str, n: u32, mut f: impl FnMut(&mut Gen)) {
    for case in 0..n {
        f(&mut Gen::new(name, case));
    }
}
