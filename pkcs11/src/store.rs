// SPDX-License-Identifier: AGPL-3.0-only
//! Where the token keeps what outlives a process, and how it is sealed:
//! the one part of the module a hardware token replaces (its secure
//! storage and its key wrapping), behind the same PKCS#11 functions.
//!
//! A directory, `$BASIS_TOKEN_DIR`, else `$XDG_DATA_HOME/basis-token`, else
//! `~/.local/share/basis-token`, holds
//!
//! - `token`: the label, the master key's epoch (a random name, new with
//!   each C_InitToken), the failed PIN attempts of each in a row, and the
//!   master key wrapped once under the security officer's PIN and once
//!   under the user's;
//! - `objects/NAME`: one token object each, its attributes in the clear
//!   for a public key, sealed under the master key otherwise.
//!
//! A PIN becomes a key by Argon2id (19 MiB, two passes: OWASP's minimum);
//! keys and objects are sealed with ChaCha20-Poly1305, an object's name
//! bound in as associated data so that sealed objects cannot be swapped.
//! A wrong PIN fails the seal's tag, so nothing else records the PINs.
//!
//! - `lock`: held while a process reads the record and writes on the
//!   strength of it, so that two processes' changes do not undo each other
//!   (formal/tla/Token.tla, where TLC found what happens without it).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use basis::Zeroizing;

use crate::{aead, argon2};

pub type MasterKey = Zeroizing<[u8; 32]>;

const TOKEN_MAGIC: &[u8] = b"BASIS-TOKEN-3\n";
/// A record from before the PIN counters, read with both at 0.
const TOKEN_MAGIC_2: &[u8] = b"BASIS-TOKEN-2\n";
const OBJECT_MAGIC: &[u8] = b"BASIS-OBJECT-1\n";
const ARGON2_M_KIB: u32 = 19 * 1024;
const ARGON2_T: u32 = 2;
const ARGON2_P: u32 = 1;
const WRAP_LEN: usize = 16 + 12 + 12 + 48;

/// The master key under one PIN: Argon2id's salt and parameters, and the
/// sealed key.
#[derive(Clone)]
pub struct Wrap {
    salt: [u8; 16],
    m: u32,
    t: u32,
    p: u32,
    nonce: [u8; 12],
    sealed: [u8; 48],
}

/// The token's record: its label and the master key under each PIN.
#[derive(Clone)]
pub struct Token {
    pub label: [u8; 32],
    /// Which master key this is: a new one with each C_InitToken.
    pub epoch: [u8; 16],
    /// Wrong PINs given in a row, the officer's and the user's.
    pub so_fails: u8,
    pub user_fails: u8,
    pub so: Wrap,
    pub user: Option<Wrap>,
}

pub fn random<const N: usize>() -> Result<[u8; N], io::Error> {
    let mut b = [0u8; N];
    basis::random::fill(&mut b)?;
    Ok(b)
}

fn pin_key(pin: &[u8], salt: &[u8; 16], m: u32, t: u32, p: u32) -> Option<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    argon2::argon2id(argon2::Params { m, t, p }, pin, salt, b"", b"", &mut k[..]).ok()?;
    Some(k)
}

fn seal(key: &[u8; 32], nonce: &[u8; 12], msg: &[u8], aad: &[u8]) -> Vec<u8> {
    aead::seal(key, nonce, msg, aad)
}

fn open(key: &[u8; 32], nonce: &[u8; 12], sealed: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    aead::open(key, nonce, sealed, aad).map(Zeroizing::new)
}

impl Wrap {
    /// The master key under `pin`.
    pub fn new(master: &MasterKey, pin: &[u8]) -> io::Result<Wrap> {
        let (salt, nonce) = (random::<16>()?, random::<12>()?);
        let k = pin_key(pin, &salt, ARGON2_M_KIB, ARGON2_T, ARGON2_P).ok_or_else(|| io::Error::other("argon2"))?;
        let sealed: [u8; 48] = seal(&k, &nonce, &master[..], b"basis master key").try_into().unwrap();
        Ok(Wrap { salt, m: ARGON2_M_KIB, t: ARGON2_T, p: ARGON2_P, nonce, sealed })
    }

    /// The master key, if `pin` is the one it was wrapped under.
    pub fn unwrap(&self, pin: &[u8]) -> Option<MasterKey> {
        let k = pin_key(pin, &self.salt, self.m, self.t, self.p)?;
        let m = open(&k, &self.nonce, &self.sealed, b"basis master key")?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&m);
        Some(out)
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(WRAP_LEN);
        b.extend_from_slice(&self.salt);
        for v in [self.m, self.t, self.p] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&self.nonce);
        b.extend_from_slice(&self.sealed);
        b
    }

    fn parse(b: &[u8]) -> Option<Wrap> {
        if b.len() != WRAP_LEN {
            return None;
        }
        let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        // The costs a token file may ask for: a record altered to ask for
        // terabytes or for lanes past Argon2's arithmetic is refused rather
        // than tried.
        let (m, t, p) = (u(16), u(20), u(24));
        if !(1..=16).contains(&p) || !(8 * p..=1 << 21).contains(&m) || !(1..=16).contains(&t) {
            return None;
        }
        Some(Wrap {
            salt: b[..16].try_into().unwrap(),
            m,
            t,
            p,
            nonce: b[28..40].try_into().unwrap(),
            sealed: b[40..88].try_into().unwrap(),
        })
    }
}

impl Token {
    fn bytes(&self) -> Vec<u8> {
        let mut b = TOKEN_MAGIC.to_vec();
        b.extend_from_slice(&self.label);
        b.extend_from_slice(&self.epoch);
        b.push(self.so_fails);
        b.push(self.user_fails);
        b.extend_from_slice(&self.so.bytes());
        match &self.user {
            Some(w) => {
                b.push(1);
                b.extend_from_slice(&w.bytes());
            }
            None => b.push(0),
        }
        b
    }

    fn parse(b: &[u8]) -> Option<Token> {
        let (b, counted) = match b.strip_prefix(TOKEN_MAGIC) {
            Some(b) => (b, true),
            None => (b.strip_prefix(TOKEN_MAGIC_2)?, false),
        };
        let head = if counted { 50 } else { 48 };
        if b.len() < head + WRAP_LEN + 1 {
            return None;
        }
        let label = b[..32].try_into().unwrap();
        let epoch = b[32..48].try_into().unwrap();
        let (so_fails, user_fails) = if counted { (b[48], b[49]) } else { (0, 0) };
        let b = &b[head - 32..];
        let so = Wrap::parse(&b[32..32 + WRAP_LEN])?;
        let user = match b[32 + WRAP_LEN] {
            0 if b.len() == 33 + WRAP_LEN => None,
            1 => Some(Wrap::parse(&b[33 + WRAP_LEN..])?),
            _ => return None,
        };
        Some(Token { label, epoch, so_fails, user_fails, so, user })
    }
}

/// The token's directory.
pub struct Store {
    dir: PathBuf,
}

/// A directory only its owner can read, made with its parents if need be.
fn private_dir(path: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

/// Write a file whole or not at all: a temporary beside it, renamed over it.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        o.mode(0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

impl Store {
    pub fn from_env() -> Store {
        let dir = std::env::var_os("BASIS_TOKEN_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("XDG_DATA_HOME").map(|d| PathBuf::from(d).join("basis-token")))
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share/basis-token")))
            .unwrap_or_else(|| PathBuf::from("basis-token"));
        Store { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn objects_dir(&self) -> PathBuf {
        self.dir.join("objects")
    }

    /// The directory's lock, held until the file returned is dropped.
    pub fn lock(&self) -> io::Result<fs::File> {
        private_dir(&self.dir)?;
        let mut o = fs::OpenOptions::new();
        o.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let f = o.open(self.dir.join("lock"))?;
        f.lock()?;
        Ok(f)
    }

    /// Whether an object is still stored.
    pub fn exists(&self, name: &str) -> bool {
        self.objects_dir().join(name).is_file()
    }

    /// The token's record; None before it is initialised.
    pub fn token(&self) -> io::Result<Option<Token>> {
        match fs::read(self.dir.join("token")) {
            Ok(b) => Token::parse(&b).map(Some).ok_or_else(|| io::Error::other("token record unreadable")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn write_token(&self, t: &Token) -> io::Result<()> {
        private_dir(&self.objects_dir())?;
        replace(&self.dir.join("token"), &t.bytes())
    }

    /// The names of the stored objects.
    pub fn names(&self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        match fs::read_dir(self.objects_dir()) {
            Ok(rd) => {
                for e in rd {
                    let name = e?.file_name().to_string_lossy().into_owned();
                    if name.len() == 32 && name.bytes().all(|c| c.is_ascii_hexdigit()) {
                        out.push(name);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        out.sort();
        Ok(out)
    }

    /// Store an object's attributes, sealed if `master` is given; its new
    /// name.
    pub fn put(&self, body: &[u8], master: Option<&MasterKey>) -> io::Result<String> {
        let name: String = random::<16>()?.iter().map(|b| format!("{b:02x}")).collect();
        let mut b = OBJECT_MAGIC.to_vec();
        match master {
            Some(k) => {
                let nonce = random::<12>()?;
                b.push(1);
                b.extend_from_slice(&nonce);
                b.extend_from_slice(&seal(k, &nonce, body, name.as_bytes()));
            }
            None => {
                b.push(0);
                b.extend_from_slice(body);
            }
        }
        private_dir(&self.objects_dir())?;
        replace(&self.objects_dir().join(&name), &b)?;
        Ok(name)
    }

    /// An object's attributes: Ok(None) if it is sealed and no key was
    /// given; an error if it is unreadable or its seal does not open.
    pub fn get(&self, name: &str, master: Option<&MasterKey>) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let b = fs::read(self.objects_dir().join(name))?;
        let bad = || io::Error::other(format!("object {name} unreadable"));
        let b = b.strip_prefix(OBJECT_MAGIC).ok_or_else(bad)?;
        match b.split_first() {
            Some((0, body)) => Ok(Some(Zeroizing::new(body.to_vec()))),
            Some((1, rest)) if rest.len() > 12 => match master {
                None => Ok(None),
                Some(k) => open(k, rest[..12].try_into().unwrap(), &rest[12..], name.as_bytes()).map(Some).ok_or_else(bad),
            },
            _ => Err(bad()),
        }
    }

    pub fn remove(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.objects_dir().join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Every object gone: the token initialised again.
    pub fn clear(&self) -> io::Result<()> {
        for n in self.names()? {
            self.remove(&n)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> Store {
        let d = std::env::temp_dir().join(format!("basis-store-{}-{:x}", std::process::id(), u64::from_le_bytes(random::<8>().unwrap())));
        Store { dir: d }
    }

    use crate::testgen::cases;

    // What is read back from the directory may be anything: a file damaged,
    // truncated or written by someone else. Reading it gives a record, None
    // or an error, never a panic.
    #[test]
    fn any_token_record_reads_without_panic() {
        cases("any token record", 256, |g| {
            let b = g.some_bytes(0, 400);
            let _ = Token::parse(&b);
            let mut framed = TOKEN_MAGIC.to_vec();
            framed.extend_from_slice(&b);
            let _ = Token::parse(&framed);
            let _ = Wrap::parse(&b);
        });
    }

    #[test]
    fn a_token_record_reads_back_as_written() {
        cases("a token record", 64, |g| {
            let (label, epoch, user) = (g.array::<32>(), g.array::<16>(), g.bool());
            let master = Zeroizing::new(random::<32>().unwrap());
            // The cheapest Argon2 the parameters allow: the format, not the
            // cost, is under test.
            let quick = |pin: &[u8]| {
                let mut w = Wrap::new(&master, pin).unwrap();
                w.m = 8;
                w.t = 1;
                w
            };
            let t = Token { label, epoch, so_fails: 3, user_fails: 1, so: quick(b"so-pin"), user: user.then(|| quick(b"user-pin")) };
            let back = Token::parse(&t.bytes()).unwrap();
            assert_eq!(back.label, label);
            assert_eq!(back.epoch, epoch);
            assert_eq!((back.so_fails, back.user_fails), (3, 1));
            assert_eq!(back.so.bytes(), t.so.bytes());
            assert_eq!(back.user.map(|w| w.bytes()), t.user.map(|w| w.bytes()));
        });
    }

    #[test]
    fn any_object_file_reads_without_panic() {
        let s = temp();
        let master = Zeroizing::new(random::<32>().unwrap());
        private_dir(&s.objects_dir()).unwrap();
        let name = "0".repeat(32);
        cases("any object file", 256, |g| {
            let (b, sealed) = (g.some_bytes(0, 300), g.bool());
            let mut file = OBJECT_MAGIC.to_vec();
            if sealed {
                file.push(1)
            }
            file.extend_from_slice(&b);
            for content in [&b[..], &file[..]] {
                fs::write(s.objects_dir().join(&name), content).unwrap();
                let _ = s.get(&name, None);
                let _ = s.get(&name, Some(&master));
            }
        });
        fs::remove_dir_all(s.dir).unwrap();
    }

    #[test]
    fn a_pin_opens_its_wrap_and_no_other() {
        let master = Zeroizing::new(random::<32>().unwrap());
        let w = Wrap::new(&master, b"1234").unwrap();
        assert_eq!(*w.unwrap(b"1234").unwrap(), *master);
        assert!(w.unwrap(b"1235").is_none());
        let back = Wrap::parse(&w.bytes()).unwrap();
        assert_eq!(*back.unwrap(b"1234").unwrap(), *master);
    }

    #[test]
    fn a_wrap_asking_for_out_of_range_costs_is_refused() {
        let w = Wrap::new(&Zeroizing::new([7u8; 32]), b"1234").unwrap();
        for (at, v) in [(16, u32::MAX), (16, 7), (20, 0), (20, 1000), (24, 0), (24, 0x2000_0001)] {
            let mut b = w.bytes();
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            assert!(Wrap::parse(&b).is_none(), "offset {at} = {v}");
        }
    }

    #[test]
    fn objects_round_trip_and_sealed_ones_need_the_key() {
        let s = temp();
        let master = Zeroizing::new(random::<32>().unwrap());
        let other = Zeroizing::new(random::<32>().unwrap());
        let open_one = s.put(b"public", None).unwrap();
        let sealed = s.put(b"private", Some(&master)).unwrap();
        assert_eq!(&**s.get(&open_one, None).unwrap().unwrap(), b"public");
        assert!(s.get(&sealed, None).unwrap().is_none());
        assert_eq!(&**s.get(&sealed, Some(&master)).unwrap().unwrap(), b"private");
        assert!(s.get(&sealed, Some(&other)).is_err());
        // A sealed object moved to another name does not open.
        fs::copy(s.objects_dir().join(&sealed), s.objects_dir().join("0".repeat(32))).unwrap();
        assert!(s.get(&"0".repeat(32), Some(&master)).is_err());
        // Nothing of the private value is in the file.
        let raw = fs::read(s.objects_dir().join(&sealed)).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"private"));
        fs::remove_dir_all(s.dir).unwrap();
    }
}
