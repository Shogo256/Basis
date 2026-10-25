// SPDX-License-Identifier: AGPL-3.0-only
//! Overwriting secrets: memory set to zero with volatile writes, which the
//! compiler may not remove as dead stores, and a fence so that it does not
//! move them past what follows. `Zeroizing` holds a value and wipes it when
//! dropped.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{compiler_fence, Ordering};

/// Zero the bytes of `x`.
pub fn wipe<T: Copy>(x: &mut [T]) {
    let p = x.as_mut_ptr() as *mut u8;
    for i in 0..std::mem::size_of_val(x) {
        // SAFETY: within `x`, which we hold mutably; any bit pattern of
        // zeros is a valid `T` for the plain numbers this is used on.
        unsafe { std::ptr::write_volatile(p.add(i), 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Something that can be overwritten in place.
pub trait Wipe {
    fn wipe(&mut self);
}

impl<T: Copy, const N: usize> Wipe for [T; N] {
    fn wipe(&mut self) {
        wipe(&mut self[..]);
    }
}

impl<T: Copy> Wipe for Vec<T> {
    /// Every element, then the length to zero; the spare capacity is
    /// never written with a secret here (vectors are built at their size).
    fn wipe(&mut self) {
        wipe(&mut self[..]);
        self.clear();
    }
}

impl Wipe for String {
    fn wipe(&mut self) {
        // SAFETY: zeros are valid UTF-8, and the string is emptied after.
        wipe(unsafe { self.as_mut_vec() }.as_mut_slice());
        self.clear();
    }
}

/// A value wiped when dropped. It has no `==`: equality on a secret takes
/// time that depends on where the values first differ; compare the bytes
/// with `ct::eq` instead.
#[derive(Clone, Default)]
pub struct Zeroizing<T: Wipe>(T);

impl<T: Wipe> Zeroizing<T> {
    pub fn new(value: T) -> Zeroizing<T> {
        Zeroizing(value)
    }
}

impl<T: Wipe> Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Wipe> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<T: Wipe> std::fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Zeroizing(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiping_zeroes() {
        let mut a = [7u8; 33];
        wipe(&mut a);
        assert_eq!(a, [0; 33]);
        let mut f = vec![1.5f64; 9];
        Wipe::wipe(&mut f);
        assert!(f.is_empty());
        let z = Zeroizing::new(vec![9u8; 4]);
        assert_eq!(&z[..], &[9; 4]);
    }
}
