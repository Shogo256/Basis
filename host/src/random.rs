// SPDX-License-Identifier: AGPL-3.0-only
//! Randomness from the operating system's generator, asked directly:
//! Linux's getrandom(2), through the C library the standard library already
//! links, which blocks until the kernel's pool is seeded and needs no file.

use std::ffi::c_void;

extern "C" {
    fn getrandom(buf: *mut c_void, buflen: usize, flags: u32) -> isize;
}

/// Fill `out` with random bytes, or fail.
pub fn fill(out: &mut [u8]) -> std::io::Result<()> {
    let mut done = 0;
    while done < out.len() {
        // SAFETY: the rest of `out`, which we hold mutably.
        let n = unsafe { getrandom(out[done..].as_mut_ptr() as *mut c_void, out.len() - done, 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        done += n as usize;
    }
    Ok(())
}

/// N random bytes.
pub fn bytes<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut b = [0u8; N];
    fill(&mut b)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn it_fills_and_differs() {
        let a = super::bytes::<32>().unwrap();
        let b = super::bytes::<32>().unwrap();
        assert_ne!(a, b);
        let mut big = vec![0u8; 1 << 20];
        super::fill(&mut big).unwrap();
        assert!(big.iter().filter(|&&x| x == 0).count() < 1 << 13);
    }
}
