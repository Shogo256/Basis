// SPDX-License-Identifier: AGPL-3.0-only
//! Basis's ML-KEM (FIPS 203) and ML-DSA (FIPS 204) as a PKCS#11 3.2
//! module: a soft token, one slot, keys in the process's memory.
//!
//! The C face, the function list in the header's own types, is written
//! from the header by gen_shim.py (shim.c) with the constant information
//! in own.c; the functions here are its `basis_p11_*` entries:
//!
//! - key pairs: `CKM_ML_KEM_KEY_PAIR_GEN` and `CKM_ML_DSA_KEY_PAIR_GEN`,
//!   the parameter set from `CKA_PARAMETER_SET` (`CKP_ML_KEM_512` ..,
//!   `CKP_ML_DSA_44` ..);
//! - `C_EncapsulateKey` / `C_DecapsulateKey` with `CKM_ML_KEM`, the shared
//!   secret a `CKO_SECRET_KEY` of `CKK_GENERIC_SECRET`, 32 bytes;
//! - `C_Sign` / `C_Verify` with `CKM_ML_DSA`, pure ML-DSA, its parameter
//!   an optional `CK_SIGN_ADDITIONAL_CONTEXT` (the context string, and
//!   hedged or deterministic);
//! - objects: `C_CreateObject` (a key's `CKA_VALUE`, its encoding as
//!   FIPS 203 and 204 give it), `C_GetAttributeValue`, `C_FindObjects*`,
//!   `C_DestroyObject`; `C_GenerateRandom`.
//!
//! A token object (`CKA_TOKEN` true) is stored (store.rs) and seen by
//! every process that loads the module; a session object lives until its
//! session closes. The token is initialised with a security officer's
//! PIN (`C_InitToken`), the officer sets the user's (`C_InitPIN`), and a
//! private object (a private key's default) is seen and used only while
//! the user is logged in; a stored private or secret key is sealed under
//! a master key that only the PINs unwrap. A private key's `CKA_VALUE` is
//! sensitive and not extractable unless the template says otherwise.

mod consts;
pub mod store;
#[cfg(test)]
mod testgen;

use std::collections::BTreeMap;
use std::ffi::{c_uchar, c_ulong, c_void};
use std::path::PathBuf;
use std::sync::Mutex;

use basis::{DsaParameterSet, MlDsa, MlKem, ParameterSet};
use consts::*;
use store::{MasterKey, Store, Token, Wrap};
use basis::Zeroizing;

type Rv = c_ulong;
type Handle = c_ulong;

#[repr(C)]
pub struct Attribute {
    type_: c_ulong,
    value: *mut c_void,
    value_len: c_ulong,
}

#[repr(C)]
pub struct Mechanism {
    mechanism: c_ulong,
    parameter: *mut c_void,
    parameter_len: c_ulong,
}

#[repr(C)]
pub struct SessionInfo {
    slot_id: c_ulong,
    state: c_ulong,
    flags: c_ulong,
    device_error: c_ulong,
}

#[repr(C)]
struct SignAdditionalContext {
    hedge_variant: c_ulong,
    context: *mut c_uchar,
    context_len: c_ulong,
}

const SLOT: c_ulong = 1;

/// A key's algorithm and parameter set.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Kem(ParameterSet),
    Dsa(DsaParameterSet),
    Secret,
}

impl Kind {
    fn key_type(self) -> c_ulong {
        match self {
            Kind::Kem(_) => CKK_ML_KEM,
            Kind::Dsa(_) => CKK_ML_DSA,
            Kind::Secret => CKK_GENERIC_SECRET,
        }
    }

    fn parameter_set(self) -> Option<c_ulong> {
        Some(match self {
            Kind::Kem(ParameterSet::MlKem512) => CKP_ML_KEM_512,
            Kind::Kem(ParameterSet::MlKem768) => CKP_ML_KEM_768,
            Kind::Kem(ParameterSet::MlKem1024) => CKP_ML_KEM_1024,
            Kind::Dsa(DsaParameterSet::MlDsa44) => CKP_ML_DSA_44,
            Kind::Dsa(DsaParameterSet::MlDsa65) => CKP_ML_DSA_65,
            Kind::Dsa(DsaParameterSet::MlDsa87) => CKP_ML_DSA_87,
            Kind::Secret => return None,
        })
    }

    fn from(key_type: c_ulong, set: c_ulong) -> Option<Kind> {
        Some(match (key_type, set) {
            (CKK_ML_KEM, CKP_ML_KEM_512) => Kind::Kem(ParameterSet::MlKem512),
            (CKK_ML_KEM, CKP_ML_KEM_768) => Kind::Kem(ParameterSet::MlKem768),
            (CKK_ML_KEM, CKP_ML_KEM_1024) => Kind::Kem(ParameterSet::MlKem1024),
            (CKK_ML_DSA, CKP_ML_DSA_44) => Kind::Dsa(DsaParameterSet::MlDsa44),
            (CKK_ML_DSA, CKP_ML_DSA_65) => Kind::Dsa(DsaParameterSet::MlDsa65),
            (CKK_ML_DSA, CKP_ML_DSA_87) => Kind::Dsa(DsaParameterSet::MlDsa87),
            _ => return None,
        })
    }

    /// The length of a key's encoding, public or private.
    fn value_len(self, class: c_ulong) -> Option<usize> {
        let public = class == CKO_PUBLIC_KEY;
        Some(match self {
            Kind::Kem(s) => if public { s.encapsulation_key_len() } else { s.decapsulation_key_len() },
            Kind::Dsa(s) => if public { s.public_key_len() } else { s.secret_key_len() },
            Kind::Secret => return None,
        })
    }
}

struct Object {
    class: c_ulong,
    kind: Kind,
    value: Zeroizing<Vec<u8>>,
    label: Vec<u8>,
    id: Vec<u8>,
    token: bool,
    private: bool,
    sensitive: bool,
    extractable: bool,
    local: bool,
    /// What the key may do: CKA_SIGN, CKA_VERIFY, CKA_ENCAPSULATE,
    /// CKA_DECAPSULATE.
    sign: bool,
    verify: bool,
    encapsulate: bool,
    decapsulate: bool,
    /// The session a session object belongs to.
    session: Option<Handle>,
    /// A token object's name in the store.
    file: Option<String>,
}

enum Operation {
    /// `parts`: the message so far, if it is given in parts (C_SignUpdate);
    /// ML-DSA signs it whole, at C_SignFinal.
    Sign { key: Handle, context: Vec<u8>, deterministic: bool, parts: Option<Zeroizing<Vec<u8>>> },
    Verify { key: Handle, context: Vec<u8>, parts: Option<Vec<u8>> },
}

#[derive(Default)]
struct Session {
    find: Option<Vec<Handle>>,
    operation: Option<Operation>,
}

struct State {
    sessions: BTreeMap<Handle, Session>,
    objects: BTreeMap<Handle, Object>,
    next: Handle,
    store: Store,
    /// Who is logged in, CKU_USER or CKU_SO, for every session at once.
    login: Option<c_ulong>,
    /// The token's master key, while someone is logged in, and which one
    /// it is (the record's epoch when they logged in).
    master: Option<MasterKey>,
    epoch: Option<[u8; 16]>,
}

const MIN_PIN: usize = 4;
const MAX_PIN: usize = 255;
/// Wrong PINs in a row before each is locked: the user's (the officer
/// unlocks it with C_InitPIN), the officer's (initialise the token's
/// directory afresh).
const USER_TRIES: u8 = 5;
const SO_TRIES: u8 = 10;

impl State {
    fn new() -> State {
        State { sessions: BTreeMap::new(), objects: BTreeMap::new(), next: 0, store: Store::from_env(), login: None, master: None, epoch: None }
    }

    fn handle(&mut self) -> Handle {
        self.next += 1;
        self.next
    }

    fn user(&self) -> bool {
        self.login == Some(CKU_USER)
    }

    /// Whether the caller may see an object now: a private one only while
    /// the user is logged in.
    fn visible(&self, o: &Object) -> bool {
        !o.private || self.user()
    }

    /// A visible object, by handle.
    fn object(&self, h: Handle) -> Option<&Object> {
        self.objects.get(&h).filter(|o| self.visible(o))
    }

    fn token(&self) -> Result<Option<Token>, Rv> {
        self.store.token().map_err(|_| CKR_DEVICE_ERROR)
    }

    fn lock(&self) -> Result<std::fs::File, Rv> {
        self.store.lock().map_err(|_| CKR_DEVICE_ERROR)
    }

    /// With the directory locked: if the token was initialised again since
    /// this login, the master key held is no longer the token's, and the
    /// login is over.
    fn check_epoch(&mut self) -> Result<(), Rv> {
        if self.login.is_none() {
            return Ok(());
        }
        let now = self.token()?.map(|t| t.epoch);
        if now.is_none() || now != self.epoch {
            self.logout();
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        Ok(())
    }

    /// Before a stored key is used: the login still the token's, and the key
    /// not destroyed by another process meanwhile.
    fn live(&mut self, h: Handle) -> Result<(), Rv> {
        let Some(file) = self.objects.get(&h).and_then(|o| o.file.clone()) else { return Ok(()) };
        let _lock = self.lock()?;
        self.check_epoch()?;
        if !self.store.exists(&file) {
            self.objects.remove(&h);
            return Err(CKR_KEY_HANDLE_INVALID);
        }
        Ok(())
    }

    /// Bring the stored objects in: those another process made, the sealed
    /// ones once the user has logged in; and drop those destroyed elsewhere.
    fn sync(&mut self) -> Result<(), Rv> {
        let _lock = self.lock()?;
        // A login from before the token was initialised again ends here,
        // rather than fail to open what the new master key sealed.
        let _ = self.check_epoch();
        let names = self.store.names().map_err(|_| CKR_DEVICE_ERROR)?;
        self.objects.retain(|_, o| o.file.as_ref().is_none_or(|f| names.binary_search(f).is_ok()));
        let loaded: Vec<String> = self.objects.values().filter_map(|o| o.file.clone()).collect();
        let master = if self.user() { self.master.as_ref() } else { None };
        let mut new = Vec::new();
        for name in names.into_iter().filter(|n| !loaded.contains(n)) {
            match self.store.get(&name, master) {
                Ok(Some(body)) => {
                    let mut o = parse_object(&body).ok_or(CKR_DEVICE_ERROR)?;
                    o.file = Some(name);
                    new.push(o);
                }
                Ok(None) => {}
                // Removed between listing and reading, by another process.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(CKR_DEVICE_ERROR),
            }
        }
        for o in new {
            let h = self.handle();
            self.objects.insert(h, o);
        }
        Ok(())
    }

    /// May this object be made now: a private one only by the logged-in
    /// user, a token one only on an initialised token and, unless it is a
    /// public key, only by the user, whose master key seals it.
    fn admit(&self, o: &Object) -> Result<(), Rv> {
        if o.private && !self.user() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        if o.token {
            if self.token()?.is_none() {
                return Err(CKR_USER_PIN_NOT_INITIALIZED);
            }
            if o.class != CKO_PUBLIC_KEY && !self.user() {
                return Err(CKR_USER_NOT_LOGGED_IN);
            }
        }
        Ok(())
    }

    /// Add an object made by this process, storing it if it is a token one.
    fn add(&mut self, mut o: Object) -> Result<Handle, Rv> {
        if o.token {
            let _lock = self.lock()?;
            if o.class != CKO_PUBLIC_KEY {
                // Never sealed under a master key the token no longer has.
                self.check_epoch()?;
            }
            let master = if o.class == CKO_PUBLIC_KEY { None } else { Some(self.master.as_ref().ok_or(CKR_USER_NOT_LOGGED_IN)?) };
            o.file = Some(self.store.put(&object_body(&o), master).map_err(|_| CKR_DEVICE_ERROR)?);
        }
        let h = self.handle();
        self.objects.insert(h, o);
        Ok(h)
    }

    /// Log out: the master key and the sealed objects leave memory.
    fn logout(&mut self) {
        self.login = None;
        self.master = None;
        self.epoch = None;
        self.objects.retain(|_, o| !(o.file.is_some() && o.class != CKO_PUBLIC_KEY));
    }
}

/// The attributes an object is stored with.
const STORED: [c_ulong; 15] = [
    CKA_CLASS, CKA_KEY_TYPE, CKA_PARAMETER_SET, CKA_VALUE, CKA_LABEL, CKA_ID, CKA_PRIVATE, CKA_SENSITIVE,
    CKA_EXTRACTABLE, CKA_LOCAL, CKA_SIGN, CKA_VERIFY, CKA_ENCAPSULATE, CKA_DECAPSULATE, CKA_TOKEN,
];

/// An object's attributes as stored: type, length, value, in turn.
fn object_body(o: &Object) -> Zeroizing<Vec<u8>> {
    let values: Vec<(c_ulong, Zeroizing<Vec<u8>>)> = STORED
        .into_iter()
        .filter_map(|ty| match ty {
            CKA_VALUE => Some((ty, Zeroizing::new(o.value.to_vec()))),
            _ => attribute(o, ty).ok().map(|v| (ty, v)),
        })
        .collect();
    // Built at its length: a buffer regrown would leave the key behind in
    // the one it outgrew.
    let mut b = Zeroizing::new(Vec::with_capacity(values.iter().map(|(_, v)| 12 + v.len()).sum()));
    for (ty, v) in &values {
        // Eight bytes wherever the file is read: a CK_ULONG is four on
        // some platforms.
        #[allow(clippy::unnecessary_cast)]
        b.extend_from_slice(&(*ty as u64).to_le_bytes());
        b.extend_from_slice(&(v.len() as u32).to_le_bytes());
        b.extend_from_slice(v);
    }
    b
}

fn parse_object(mut b: &[u8]) -> Option<Object> {
    let mut map = BTreeMap::new();
    while !b.is_empty() {
        let ty = u64::from_le_bytes(b.get(..8)?.try_into().ok()?) as c_ulong;
        let n = u32::from_le_bytes(b.get(8..12)?.try_into().ok()?) as usize;
        map.insert(ty, Zeroizing::new(b.get(12..12 + n)?.to_vec()));
        b = &b[12 + n..];
    }
    let t = Template(map);
    let class = t.ulong(CKA_CLASS).ok()??;
    let key_type = t.ulong(CKA_KEY_TYPE).ok()??;
    let kind = if key_type == CKK_GENERIC_SECRET { Kind::Secret } else { Kind::from(key_type, t.ulong(CKA_PARAMETER_SET).ok()??)? };
    let mut o = object(class, kind, t.secret(CKA_VALUE), &t, t.bool(CKA_LOCAL, false).ok()?, 0).ok()?;
    o.session = None;
    o.token = true;
    Some(o)
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with_state<F: FnOnce(&mut State) -> Rv>(f: F) -> Rv {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_mut() {
        Some(state) => f(state),
        None => CKR_CRYPTOKI_NOT_INITIALIZED,
    }
}

/// The attributes of a template, by type.
/// A template's attributes; the values are wiped when it is dropped, as
/// CKA_VALUE may be a key.
struct Template(BTreeMap<c_ulong, Zeroizing<Vec<u8>>>);

impl Template {
    /// # Safety
    /// `templ` points to `count` attributes, each `value` to `value_len`
    /// bytes, as PKCS#11 requires of a caller.
    unsafe fn read(templ: *const Attribute, count: c_ulong) -> Result<Template, Rv> {
        let mut map = BTreeMap::new();
        if count == 0 {
            return Ok(Template(map));
        }
        if templ.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        for a in std::slice::from_raw_parts(templ, count as usize) {
            let bytes = Zeroizing::new(if a.value.is_null() || a.value_len == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(a.value as *const u8, a.value_len as usize).to_vec()
            });
            map.insert(a.type_, bytes);
        }
        Ok(Template(map))
    }

    fn ulong(&self, t: c_ulong) -> Result<Option<c_ulong>, Rv> {
        match self.0.get(&t) {
            None => Ok(None),
            Some(b) if b.len() == std::mem::size_of::<c_ulong>() => {
                Ok(Some(c_ulong::from_ne_bytes(b.as_slice().try_into().unwrap())))
            }
            Some(_) => Err(CKR_ATTRIBUTE_VALUE_INVALID),
        }
    }

    fn bool(&self, t: c_ulong, default: bool) -> Result<bool, Rv> {
        match self.0.get(&t) {
            None => Ok(default),
            Some(b) if b.len() == 1 => Ok(b[0] != 0),
            Some(_) => Err(CKR_ATTRIBUTE_VALUE_INVALID),
        }
    }

    fn bytes(&self, t: c_ulong) -> Vec<u8> {
        self.0.get(&t).map(|b| b.to_vec()).unwrap_or_default()
    }

    /// A value that may be a key, kept wiped.
    fn secret(&self, t: c_ulong) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.bytes(t))
    }
}

/// A key object from a template, its class and kind given.
fn object(class: c_ulong, kind: Kind, value: Zeroizing<Vec<u8>>, t: &Template, local: bool, session: Handle) -> Result<Object, Rv> {
    let private_key = class != CKO_PUBLIC_KEY;
    let secret = kind == Kind::Secret;
    let token = t.bool(CKA_TOKEN, false)?;
    let sensitive = t.bool(CKA_SENSITIVE, private_key && !secret)?;
    let extractable = t.bool(CKA_EXTRACTABLE, !private_key || secret)?;
    Ok(Object {
        class,
        kind,
        value,
        label: t.bytes(CKA_LABEL),
        id: t.bytes(CKA_ID),
        token,
        private: t.bool(CKA_PRIVATE, private_key && !secret)?,
        sensitive,
        extractable,
        local,
        sign: t.bool(CKA_SIGN, class == CKO_PRIVATE_KEY && matches!(kind, Kind::Dsa(_)))?,
        verify: t.bool(CKA_VERIFY, class == CKO_PUBLIC_KEY && matches!(kind, Kind::Dsa(_)))?,
        encapsulate: t.bool(CKA_ENCAPSULATE, class == CKO_PUBLIC_KEY && matches!(kind, Kind::Kem(_)))?,
        decapsulate: t.bool(CKA_DECAPSULATE, class == CKO_PRIVATE_KEY && matches!(kind, Kind::Kem(_)))?,
        session: if token { None } else { Some(session) },
        file: None,
    })
}

/// Write `value` to a caller's buffer of `*len` bytes, or only its length
/// when `out` is null.
///
/// # Safety
/// `out`, if not null, points to `*len` writable bytes; `len` is valid.
unsafe fn give(value: &[u8], out: *mut c_uchar, len: *mut c_ulong) -> Rv {
    if len.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if out.is_null() {
        *len = value.len() as c_ulong;
        return CKR_OK;
    }
    if (*len as usize) < value.len() {
        *len = value.len() as c_ulong;
        return CKR_BUFFER_TOO_SMALL;
    }
    std::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
    *len = value.len() as c_ulong;
    CKR_OK
}

fn kem(set: ParameterSet) -> Result<MlKem, Rv> {
    MlKem::new(set).map_err(|_| CKR_GENERAL_ERROR)
}

fn dsa(set: DsaParameterSet) -> Result<MlDsa, Rv> {
    MlDsa::new(set).map_err(|_| CKR_GENERAL_ERROR)
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(rv) => return rv,
        }
    };
}

// ------------------------------------------------------------------ general

#[no_mangle]
pub extern "C" fn basis_p11_initialized() -> i32 {
    i32::from(STATE.lock().unwrap_or_else(|e| e.into_inner()).is_some())
}

#[no_mangle]
pub extern "C" fn basis_p11_Initialize(_init_args: *mut c_void) -> Rv {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_some() {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }
    let mut s = State::new();
    tri!(s.sync());
    *guard = Some(s);
    CKR_OK
}

#[no_mangle]
pub extern "C" fn basis_p11_Finalize(_reserved: *mut c_void) -> Rv {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if guard.take().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    CKR_OK
}

// The exported entry points; the C face implements them (own.c).
extern "C" {
    fn own_C_GetFunctionList(list: *mut *mut c_void) -> Rv;
    fn own_C_GetInterfaceList(interfaces: *mut c_void, count: *mut c_ulong) -> Rv;
    fn own_C_GetInterface(name: *mut c_uchar, version: *mut c_void, interface: *mut *mut c_void, flags: c_ulong) -> Rv;
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut c_void) -> Rv {
    own_C_GetFunctionList(list)
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn C_GetInterfaceList(interfaces: *mut c_void, count: *mut c_ulong) -> Rv {
    own_C_GetInterfaceList(interfaces, count)
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn C_GetInterface(name: *mut c_uchar, version: *mut c_void, interface: *mut *mut c_void, flags: c_ulong) -> Rv {
    own_C_GetInterface(name, version, interface, flags)
}

// ----------------------------------------------------------------- sessions

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_OpenSession(slot: c_ulong, flags: c_ulong, _app: *mut c_void, _notify: *mut c_void, session: *mut Handle) -> Rv {
    with_state(|s| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        if flags & CKF_SERIAL_SESSION == 0 {
            return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        }
        if session.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let h = s.handle();
        s.sessions.insert(h, Session::default());
        // SAFETY: checked not null; the caller's.
        unsafe { *session = h };
        CKR_OK
    })
}

fn close(s: &mut State, h: Handle) {
    s.sessions.remove(&h);
    s.objects.retain(|_, o| o.session != Some(h));
    // The login belongs to the application's sessions; with the last gone,
    // it ends.
    if s.sessions.is_empty() {
        s.logout();
    }
}

#[no_mangle]
pub extern "C" fn basis_p11_CloseSession(session: Handle) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        close(s, session);
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn basis_p11_CloseAllSessions(slot: c_ulong) -> Rv {
    with_state(|s| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        let all: Vec<Handle> = s.sessions.keys().copied().collect();
        for h in all {
            close(s, h);
        }
        CKR_OK
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_GetSessionInfo(session: Handle, info: *mut SessionInfo) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // SAFETY: checked not null; the caller's.
        unsafe {
            let state = match s.login {
                Some(CKU_USER) => CKS_RW_USER_FUNCTIONS,
                Some(_) => CKS_RW_SO_FUNCTIONS,
                None => CKS_RW_PUBLIC_SESSION,
            };
            *info = SessionInfo { slot_id: SLOT, state, flags: CKF_SERIAL_SESSION | CKF_RW_SESSION, device_error: 0 };
        }
        CKR_OK
    })
}

#[cfg(test)]
thread_local! {
    /// The process killed while the PIN is tried, for the tests: try_pin
    /// stops where Argon2id would run.
    static KILLED_IN_THE_TRY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// With the directory locked: `pin` tried against `who`'s wrap in the
/// record. A wrong PIN is counted, a right one clears the count, and a PIN
/// locked by its count is not tried at all. The record and the master key.
fn try_pin(s: &State, who: c_ulong, pin: &[u8]) -> Result<(Token, MasterKey), Rv> {
    let mut token = s.token()?.ok_or(CKR_USER_PIN_NOT_INITIALIZED)?;
    let (fails, tries) = if who == CKU_SO { (token.so_fails, SO_TRIES) } else { (token.user_fails, USER_TRIES) };
    if fails >= tries {
        return Err(CKR_PIN_LOCKED);
    }
    let wrap = if who == CKU_SO { Some(&token.so) } else { token.user.as_ref() };
    let wrap = wrap.ok_or(CKR_USER_PIN_NOT_INITIALIZED)?.clone();
    // The try is counted before it is made, so that a process stopped
    // between the two (a crash, or a kill timed on the outcome) still
    // spends it; a right PIN takes the count back to zero after.
    let set = |token: &mut Token, n: u8| if who == CKU_SO { token.so_fails = n } else { token.user_fails = n };
    set(&mut token, fails + 1);
    s.store.write_token(&token).map_err(|_| CKR_DEVICE_ERROR)?;
    #[cfg(test)]
    if KILLED_IN_THE_TRY.get() {
        return Err(CKR_FUNCTION_FAILED);
    }
    let master = wrap.unwrap(pin);
    if master.is_some() {
        set(&mut token, 0);
        s.store.write_token(&token).map_err(|_| CKR_DEVICE_ERROR)?;
    }
    // The attempt that uses the last try is still only incorrect; the
    // next finds the PIN locked.
    master.map(|m| (token, m)).ok_or(CKR_PIN_INCORRECT)
}

/// A PIN as the caller passed it.
///
/// # Safety
/// `pin`, if not null, points to `len` bytes.
unsafe fn pin<'a>(pin: *const c_uchar, len: c_ulong) -> Result<&'a [u8], Rv> {
    if pin.is_null() {
        // No protected authentication path: a PIN is always given.
        return Err(CKR_ARGUMENTS_BAD);
    }
    let len = len as usize;
    if !(MIN_PIN..=MAX_PIN).contains(&len) {
        return Err(CKR_PIN_LEN_RANGE);
    }
    Ok(std::slice::from_raw_parts(pin, len))
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_Login(session: Handle, user: c_ulong, pin_: *mut c_uchar, pin_len: c_ulong) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if user != CKU_USER && user != CKU_SO {
            return CKR_USER_TYPE_INVALID;
        }
        match s.login {
            Some(u) if u == user => return CKR_USER_ALREADY_LOGGED_IN,
            Some(_) => return CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
            None => {}
        }
        let pin = tri!(unsafe { pin(pin_, pin_len) });
        let tried = {
            let _lock = tri!(s.lock());
            try_pin(s, user, pin)
        };
        let (token, master) = tri!(tried);
        s.login = Some(user);
        s.master = Some(master);
        s.epoch = Some(token.epoch);
        if user == CKU_USER {
            if let Err(rv) = s.sync() {
                s.logout();
                return rv;
            }
            // Initialised again between reading the record and loading the
            // keys: this PIN opened a master key that is gone.
            if s.login.is_none() {
                return CKR_PIN_INCORRECT;
            }
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn basis_p11_Logout(session: Handle) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if s.login.is_none() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        s.logout();
        CKR_OK
    })
}

/// Initialise the token: every stored object destroyed, a new master key,
/// the officer's PIN set (checked first if the token was initialised), the
/// user's PIN unset.
///
/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_InitToken(slot: c_ulong, so_pin: *mut c_uchar, so_len: c_ulong, label: *mut c_uchar) -> Rv {
    with_state(|s| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        if !s.sessions.is_empty() {
            return CKR_SESSION_EXISTS;
        }
        if label.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let pin = tri!(unsafe { pin(so_pin, so_len) });
        // Checked, cleared and written under the lock: another process's
        // change in between would be undone.
        let _lock = tri!(s.lock());
        if tri!(s.token()).is_some() {
            tri!(try_pin(s, CKU_SO, pin));
        }
        let master = Zeroizing::new(tri!(store::random::<32>().map_err(|_| CKR_FUNCTION_FAILED)));
        let so = tri!(Wrap::new(&master, pin).map_err(|_| CKR_FUNCTION_FAILED));
        // SAFETY: a label is 32 bytes, blank-padded.
        let label: [u8; 32] = unsafe { std::slice::from_raw_parts(label, 32) }.try_into().unwrap();
        let epoch = tri!(store::random::<16>().map_err(|_| CKR_FUNCTION_FAILED));
        let fresh = Token { label, epoch, so_fails: 0, user_fails: 0, so, user: None };
        if s.store.clear().and_then(|_| s.store.write_token(&fresh)).is_err() {
            return CKR_DEVICE_ERROR;
        }
        s.objects.retain(|_, o| o.file.is_none());
        CKR_OK
    })
}

/// The officer sets the user's PIN.
///
/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_InitPIN(session: Handle, pin_: *mut c_uchar, pin_len: c_ulong) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if s.login != Some(CKU_SO) {
            return CKR_USER_NOT_LOGGED_IN;
        }
        let pin = tri!(unsafe { pin(pin_, pin_len) });
        let _lock = tri!(s.lock());
        // The officer's master key must still be the token's: else the
        // user's PIN would open a key the token no longer has.
        tri!(s.check_epoch());
        let Some(mut token) = tri!(s.token()) else { return CKR_USER_PIN_NOT_INITIALIZED };
        let master = s.master.as_ref().unwrap();
        token.user = Some(tri!(Wrap::new(master, pin).map_err(|_| CKR_FUNCTION_FAILED)));
        // A new PIN, a new count: this is how a locked user is let back in.
        token.user_fails = 0;
        if s.store.write_token(&token).is_err() {
            return CKR_DEVICE_ERROR;
        }
        CKR_OK
    })
}

/// Change the PIN of whoever is logged in (the user's, if no one is).
///
/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_SetPIN(session: Handle, old: *mut c_uchar, old_len: c_ulong, new: *mut c_uchar, new_len: c_ulong) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        let (old, new) = (tri!(unsafe { pin(old, old_len) }), tri!(unsafe { pin(new, new_len) }));
        let _lock = tri!(s.lock());
        let so = s.login == Some(CKU_SO);
        // The old PIN counts as a login would: else C_SetPIN would let a
        // PIN be guessed without limit.
        let (mut token, master) = tri!(try_pin(s, if so { CKU_SO } else { CKU_USER }, old));
        let w = tri!(Wrap::new(&master, new).map_err(|_| CKR_FUNCTION_FAILED));
        if so {
            token.so = w;
        } else {
            token.user = Some(w);
        }
        if s.store.write_token(&token).is_err() {
            return CKR_DEVICE_ERROR;
        }
        CKR_OK
    })
}

/// The token's flags and label, for C_GetTokenInfo (own.c).
///
/// # Safety
/// `label` points to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_token_info(label: *mut c_uchar) -> c_ulong {
    let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let token = guard.as_ref().and_then(|s| s.store.token().ok().flatten());
    let mut flags = CKF_RNG | CKF_LOGIN_REQUIRED;
    let mut name = *b"Basis                           ";
    if let Some(t) = token {
        flags |= CKF_TOKEN_INITIALIZED;
        if t.user.is_some() {
            flags |= CKF_USER_PIN_INITIALIZED;
        }
        let counted = |fails: u8, tries: u8, low: c_ulong, last: c_ulong, locked: c_ulong| match fails {
            0 => 0,
            f if f >= tries => locked,
            f if f + 1 == tries => low | last,
            _ => low,
        };
        flags |= counted(t.user_fails, USER_TRIES, CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED);
        flags |= counted(t.so_fails, SO_TRIES, CKF_SO_PIN_COUNT_LOW, CKF_SO_PIN_FINAL_TRY, CKF_SO_PIN_LOCKED);
        name = t.label;
    }
    std::ptr::copy_nonoverlapping(name.as_ptr(), label, 32);
    flags
}

// ------------------------------------------------------------------ objects

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_CreateObject(session: Handle, templ: *mut Attribute, count: c_ulong, object_out: *mut Handle) -> Rv {
    let t = tri!(Template::read(templ, count));
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if object_out.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let class = tri!(tri!(t.ulong(CKA_CLASS)).ok_or(CKR_TEMPLATE_INCOMPLETE));
        let key_type = tri!(tri!(t.ulong(CKA_KEY_TYPE)).ok_or(CKR_TEMPLATE_INCOMPLETE));
        let value = t.secret(CKA_VALUE);
        let kind = if class == CKO_SECRET_KEY && key_type == CKK_GENERIC_SECRET {
            Kind::Secret
        } else if class == CKO_PUBLIC_KEY || class == CKO_PRIVATE_KEY {
            let set = tri!(tri!(t.ulong(CKA_PARAMETER_SET)).ok_or(CKR_TEMPLATE_INCOMPLETE));
            tri!(Kind::from(key_type, set).ok_or(CKR_TEMPLATE_INCONSISTENT))
        } else {
            return CKR_TEMPLATE_INCONSISTENT;
        };
        if kind.value_len(class).is_some_and(|n| n != value.len()) || value.is_empty() {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        let o = tri!(object(class, kind, value, &t, false, session));
        tri!(s.admit(&o));
        *object_out = tri!(s.add(o));
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn basis_p11_DestroyObject(session: Handle, object: Handle) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        let Some(file) = s.object(object).map(|o| o.file.clone()) else { return CKR_OBJECT_HANDLE_INVALID };
        if let Some(f) = file {
            let _lock = tri!(s.lock());
            if s.store.remove(&f).is_err() {
                return CKR_DEVICE_ERROR;
            }
        }
        s.objects.remove(&object);
        CKR_OK
    })
}

fn flag(b: bool) -> Vec<u8> {
    vec![u8::from(b)]
}

fn ul(v: c_ulong) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

/// An attribute's value, or the error for it alone; wiped when dropped, as
/// CKA_VALUE may be a key.
fn attribute(o: &Object, t: c_ulong) -> Result<Zeroizing<Vec<u8>>, Rv> {
    Ok(Zeroizing::new(match t {
        CKA_CLASS => ul(o.class),
        CKA_KEY_TYPE => ul(o.kind.key_type()),
        CKA_PARAMETER_SET => ul(o.kind.parameter_set().ok_or(CKR_ATTRIBUTE_TYPE_INVALID)?),
        CKA_VALUE => {
            if o.sensitive || !o.extractable {
                return Err(CKR_ATTRIBUTE_SENSITIVE);
            }
            o.value.to_vec()
        }
        CKA_VALUE_LEN if o.kind == Kind::Secret => ul(o.value.len() as c_ulong),
        CKA_LABEL => o.label.clone(),
        CKA_ID => o.id.clone(),
        CKA_TOKEN => flag(o.token),
        CKA_PRIVATE => flag(o.private),
        CKA_SENSITIVE => flag(o.sensitive),
        CKA_EXTRACTABLE => flag(o.extractable),
        CKA_LOCAL => flag(o.local),
        CKA_MODIFIABLE => flag(false),
        CKA_SIGN => flag(o.sign),
        CKA_VERIFY => flag(o.verify),
        CKA_ENCAPSULATE => flag(o.encapsulate),
        CKA_DECAPSULATE => flag(o.decapsulate),
        _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID),
    }))
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_GetAttributeValue(session: Handle, object: Handle, templ: *mut Attribute, count: c_ulong) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        let Some(o) = s.object(object) else { return CKR_OBJECT_HANDLE_INVALID };
        if count == 0 {
            return CKR_OK;
        }
        if templ.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // Every attribute is answered; the call's result is the last error
        // met, as the standard has it (sensitive, invalid, too small).
        let mut rv = CKR_OK;
        for a in std::slice::from_raw_parts_mut(templ, count as usize) {
            match attribute(o, a.type_) {
                Ok(v) => {
                    if a.value.is_null() {
                        a.value_len = v.len() as c_ulong;
                    } else if (a.value_len as usize) < v.len() {
                        a.value_len = CK_UNAVAILABLE_INFORMATION;
                        rv = CKR_BUFFER_TOO_SMALL;
                    } else {
                        std::ptr::copy_nonoverlapping(v.as_ptr(), a.value as *mut u8, v.len());
                        a.value_len = v.len() as c_ulong;
                    }
                }
                Err(e) => {
                    a.value_len = CK_UNAVAILABLE_INFORMATION;
                    rv = e;
                }
            }
        }
        rv
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_FindObjectsInit(session: Handle, templ: *mut Attribute, count: c_ulong) -> Rv {
    let t = tri!(Template::read(templ, count));
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        tri!(s.sync());
        let found: Vec<Handle> = s
            .objects
            .iter()
            .filter(|(_, o)| s.visible(o))
            .filter(|(_, o)| t.0.iter().all(|(&ty, want)| attribute(o, ty).is_ok_and(|v| basis::ct::eq(&v, want))))
            .map(|(&h, _)| h)
            .collect();
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        if sess.find.is_some() {
            return CKR_OPERATION_ACTIVE;
        }
        sess.find = Some(found);
        CKR_OK
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_FindObjects(session: Handle, objects: *mut Handle, max: c_ulong, count: *mut c_ulong) -> Rv {
    with_state(|s| {
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        let Some(found) = sess.find.as_mut() else { return CKR_OPERATION_NOT_INITIALIZED };
        if count.is_null() || (max > 0 && objects.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let n = found.len().min(max as usize);
        for (i, h) in found.drain(..n).enumerate() {
            *objects.add(i) = h;
        }
        *count = n as c_ulong;
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn basis_p11_FindObjectsFinal(session: Handle) -> Rv {
    with_state(|s| {
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        if sess.find.take().is_none() {
            return CKR_OPERATION_NOT_INITIALIZED;
        }
        CKR_OK
    })
}

// ----------------------------------------------------------------- key pairs

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_GenerateKeyPair(
    session: Handle,
    mechanism: *mut Mechanism,
    public_templ: *mut Attribute,
    public_count: c_ulong,
    private_templ: *mut Attribute,
    private_count: c_ulong,
    public_key: *mut Handle,
    private_key: *mut Handle,
) -> Rv {
    if mechanism.is_null() || public_key.is_null() || private_key.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mech = (*mechanism).mechanism;
    let public_t = tri!(Template::read(public_templ, public_count));
    let private_t = tri!(Template::read(private_templ, private_count));
    let key_type = match mech {
        CKM_ML_KEM_KEY_PAIR_GEN => CKK_ML_KEM,
        CKM_ML_DSA_KEY_PAIR_GEN => CKK_ML_DSA,
        _ => return CKR_MECHANISM_INVALID,
    };
    // The parameter set may be in either template; if in both, the same.
    let set = match (tri!(public_t.ulong(CKA_PARAMETER_SET)), tri!(private_t.ulong(CKA_PARAMETER_SET))) {
        (Some(a), Some(b)) if a != b => return CKR_TEMPLATE_INCONSISTENT,
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => return CKR_TEMPLATE_INCOMPLETE,
    };
    let kind = tri!(Kind::from(key_type, set).ok_or(CKR_TEMPLATE_INCONSISTENT));
    let (pk, sk) = match kind {
        Kind::Kem(p) => tri!(tri!(kem(p)).keygen().map_err(|_| CKR_FUNCTION_FAILED)),
        Kind::Dsa(p) => tri!(tri!(dsa(p)).keygen().map_err(|_| CKR_FUNCTION_FAILED)),
        Kind::Secret => unreachable!(),
    };
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        let public = tri!(object(CKO_PUBLIC_KEY, kind, Zeroizing::new(pk), &public_t, true, session));
        let private = tri!(object(CKO_PRIVATE_KEY, kind, sk, &private_t, true, session));
        tri!(s.admit(&public));
        tri!(s.admit(&private));
        let hp = tri!(s.add(public));
        let hs = match s.add(private) {
            Ok(h) => h,
            Err(rv) => {
                // Not half a pair: the public key goes too.
                if let Some(f) = s.objects.remove(&hp).and_then(|o| o.file) {
                    let _ = s.store.remove(&f);
                }
                return rv;
            }
        };
        *public_key = hp;
        *private_key = hs;
        CKR_OK
    })
}

// ---------------------------------------------------------------- signatures

/// The context and hedging of a CKM_ML_DSA mechanism's parameter.
///
/// # Safety
/// The parameter, if any, is a CK_SIGN_ADDITIONAL_CONTEXT.
unsafe fn dsa_parameter(m: &Mechanism) -> Result<(Vec<u8>, bool), Rv> {
    if m.mechanism != CKM_ML_DSA {
        return Err(CKR_MECHANISM_INVALID);
    }
    if m.parameter.is_null() || m.parameter_len == 0 {
        return Ok((Vec::new(), false));
    }
    if m.parameter_len as usize != std::mem::size_of::<SignAdditionalContext>() {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    let p = &*(m.parameter as *const SignAdditionalContext);
    let context = if p.context_len == 0 {
        Vec::new()
    } else if p.context.is_null() || p.context_len > 255 {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    } else {
        std::slice::from_raw_parts(p.context, p.context_len as usize).to_vec()
    };
    let deterministic = match p.hedge_variant {
        CKH_HEDGE_PREFERRED | CKH_HEDGE_REQUIRED => false,
        CKH_DETERMINISTIC_REQUIRED => true,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID),
    };
    Ok((context, deterministic))
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_SignInit(session: Handle, mechanism: *mut Mechanism, key: Handle) -> Rv {
    if mechanism.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let (context, deterministic) = tri!(dsa_parameter(&*mechanism));
    with_state(|s| {
        match s.object(key) {
            Some(o) if o.class == CKO_PRIVATE_KEY && matches!(o.kind, Kind::Dsa(_)) => {
                if !o.sign {
                    return CKR_KEY_FUNCTION_NOT_PERMITTED;
                }
            }
            Some(_) => return CKR_KEY_TYPE_INCONSISTENT,
            None => return CKR_KEY_HANDLE_INVALID,
        }
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        if sess.operation.is_some() {
            return CKR_OPERATION_ACTIVE;
        }
        sess.operation = Some(Operation::Sign { key, context, deterministic, parts: None });
        CKR_OK
    })
}

/// Sign the message, given whole (`Some`) or gathered in parts (`None`),
/// with the session's signing operation; a query for the length leaves the
/// operation active.
///
/// # Safety
/// `signature` and `signature_len` as C_Sign's.
unsafe fn sign(s: &mut State, session: Handle, whole: Option<&[u8]>, signature: *mut c_uchar, signature_len: *mut c_ulong) -> Rv {
    // The stored key still there, and still the token's.
    match s.sessions.get(&session).map(|x| &x.operation) {
        None => return CKR_SESSION_HANDLE_INVALID,
        Some(Some(Operation::Sign { key, .. })) => {
            let key = *key;
            if let Err(rv) = s.live(key) {
                if let Some(x) = s.sessions.get_mut(&session) {
                    x.operation = None;
                }
                return rv;
            }
        }
        Some(_) => return CKR_OPERATION_NOT_INITIALIZED,
    }
    let Some(sess) = s.sessions.get(&session) else { return CKR_SESSION_HANDLE_INVALID };
    let Some(Operation::Sign { key, context, deterministic, parts }) = &sess.operation else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    // C_Sign after C_SignUpdate, or C_SignFinal without it, is out of turn.
    if whole.is_some() == parts.is_some() {
        return CKR_OPERATION_ACTIVE;
    }
    let (key, deterministic) = (*key, *deterministic);
    let Some(o) = s.object(key) else {
        s.sessions.get_mut(&session).unwrap().operation = None;
        return CKR_KEY_HANDLE_INVALID;
    };
    let Kind::Dsa(set) = o.kind else { unreachable!() };
    if signature_len.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if signature.is_null() {
        *signature_len = set.signature_len() as c_ulong;
        return CKR_OK;
    }
    if (*signature_len as usize) < set.signature_len() {
        *signature_len = set.signature_len() as c_ulong;
        return CKR_BUFFER_TOO_SMALL;
    }
    let m = whole.unwrap_or_else(|| parts.as_deref().unwrap());
    let d = tri!(dsa(set));
    let sig = if deterministic { d.sign_deterministic(&o.value, m, context) } else { d.sign(&o.value, m, context) };
    s.sessions.get_mut(&session).unwrap().operation = None;
    match sig {
        Ok(sig) => give(&sig, signature, signature_len),
        Err(_) => CKR_FUNCTION_FAILED,
    }
}

/// The caller's data, which may be empty.
///
/// # Safety
/// `data`, if not null, points to `len` bytes.
unsafe fn data<'a>(data: *const c_uchar, len: c_ulong) -> Result<&'a [u8], Rv> {
    match (data.is_null(), len) {
        (_, 0) => Ok(&[]),
        (true, _) => Err(CKR_ARGUMENTS_BAD),
        (false, n) => Ok(std::slice::from_raw_parts(data, n as usize)),
    }
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_Sign(session: Handle, data_: *mut c_uchar, data_len: c_ulong, signature: *mut c_uchar, signature_len: *mut c_ulong) -> Rv {
    let m = tri!(data(data_, data_len));
    with_state(|s| sign(s, session, Some(m), signature, signature_len))
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_SignUpdate(session: Handle, part: *mut c_uchar, part_len: c_ulong) -> Rv {
    let m = tri!(data(part, part_len));
    with_state(|s| {
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        let Some(Operation::Sign { parts, .. }) = &mut sess.operation else { return CKR_OPERATION_NOT_INITIALIZED };
        parts.get_or_insert_with(|| Zeroizing::new(Vec::new())).extend_from_slice(m);
        CKR_OK
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_SignFinal(session: Handle, signature: *mut c_uchar, signature_len: *mut c_ulong) -> Rv {
    with_state(|s| {
        // A message given in no parts at all is the empty one.
        if let Some(Session { operation: Some(Operation::Sign { parts: p @ None, .. }), .. }) = s.sessions.get_mut(&session) {
            *p = Some(Zeroizing::new(Vec::new()));
        }
        sign(s, session, None, signature, signature_len)
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_VerifyInit(session: Handle, mechanism: *mut Mechanism, key: Handle) -> Rv {
    if mechanism.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let (context, _) = tri!(dsa_parameter(&*mechanism));
    with_state(|s| {
        match s.object(key) {
            Some(o) if o.class == CKO_PUBLIC_KEY && matches!(o.kind, Kind::Dsa(_)) => {
                if !o.verify {
                    return CKR_KEY_FUNCTION_NOT_PERMITTED;
                }
            }
            Some(_) => return CKR_KEY_TYPE_INCONSISTENT,
            None => return CKR_KEY_HANDLE_INVALID,
        }
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        if sess.operation.is_some() {
            return CKR_OPERATION_ACTIVE;
        }
        sess.operation = Some(Operation::Verify { key, context, parts: None });
        CKR_OK
    })
}

/// Verify the message, whole or gathered in parts; the operation ends.
///
/// # Safety
/// `signature` points to `signature_len` bytes if not null.
unsafe fn verify(s: &mut State, session: Handle, whole: Option<&[u8]>, signature: *mut c_uchar, signature_len: c_ulong) -> Rv {
    let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
    let Some(Operation::Verify { key, context, parts }) = sess.operation.take() else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    if whole.is_some() == parts.is_some() {
        return CKR_OPERATION_ACTIVE;
    }
    let Some(o) = s.object(key) else { return CKR_KEY_HANDLE_INVALID };
    let Kind::Dsa(set) = o.kind else { unreachable!() };
    if signature.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if signature_len as usize != set.signature_len() {
        return CKR_SIGNATURE_LEN_RANGE;
    }
    let m = whole.unwrap_or_else(|| parts.as_deref().unwrap());
    let sig = std::slice::from_raw_parts(signature, signature_len as usize);
    if tri!(dsa(set)).verify(&o.value, m, sig, &context) {
        CKR_OK
    } else {
        CKR_SIGNATURE_INVALID
    }
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_Verify(session: Handle, data_: *mut c_uchar, data_len: c_ulong, signature: *mut c_uchar, signature_len: c_ulong) -> Rv {
    let m = tri!(data(data_, data_len));
    with_state(|s| verify(s, session, Some(m), signature, signature_len))
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_VerifyUpdate(session: Handle, part: *mut c_uchar, part_len: c_ulong) -> Rv {
    let m = tri!(data(part, part_len));
    with_state(|s| {
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        let Some(Operation::Verify { parts, .. }) = &mut sess.operation else { return CKR_OPERATION_NOT_INITIALIZED };
        parts.get_or_insert_with(Vec::new).extend_from_slice(m);
        CKR_OK
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_VerifyFinal(session: Handle, signature: *mut c_uchar, signature_len: c_ulong) -> Rv {
    with_state(|s| {
        if let Some(Session { operation: Some(Operation::Verify { parts: p @ None, .. }), .. }) = s.sessions.get_mut(&session) {
            *p = Some(Vec::new());
        }
        verify(s, session, None, signature, signature_len)
    })
}

// ------------------------------------------------------------- encapsulation

/// The new secret key object holding a shared secret.
/// A generic secret holding `value`. One derived from a private object is
/// private unless the template says otherwise, so that it goes with the
/// login that made it rather than outliving it.
fn secret(s: &mut State, session: Handle, t: &Template, value: &[u8], from_private: bool) -> Result<Handle, Rv> {
    if let Some(class) = t.ulong(CKA_CLASS)? {
        if class != CKO_SECRET_KEY {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
    }
    if let Some(kt) = t.ulong(CKA_KEY_TYPE)? {
        if kt != CKK_GENERIC_SECRET {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
    }
    let mut o = object(CKO_SECRET_KEY, Kind::Secret, Zeroizing::new(value.to_vec()), t, true, session)?;
    if from_private && !t.0.contains_key(&CKA_PRIVATE) {
        o.private = true;
    }
    s.admit(&o)?;
    s.add(o)
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_EncapsulateKey(
    session: Handle,
    mechanism: *mut Mechanism,
    public_key: Handle,
    templ: *mut Attribute,
    count: c_ulong,
    ciphertext: *mut c_uchar,
    ciphertext_len: *mut c_ulong,
    key: *mut Handle,
) -> Rv {
    if mechanism.is_null() || ciphertext_len.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if (*mechanism).mechanism != CKM_ML_KEM {
        return CKR_MECHANISM_INVALID;
    }
    let t = tri!(Template::read(templ, count));
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        let (set, ek) = match s.object(public_key) {
            Some(o) if o.class == CKO_PUBLIC_KEY => match o.kind {
                Kind::Kem(set) if o.encapsulate => (set, o.value.to_vec()),
                Kind::Kem(_) => return CKR_KEY_FUNCTION_NOT_PERMITTED,
                _ => return CKR_KEY_TYPE_INCONSISTENT,
            },
            Some(_) => return CKR_KEY_TYPE_INCONSISTENT,
            None => return CKR_KEY_HANDLE_INVALID,
        };
        let need = set.ciphertext_len();
        if ciphertext.is_null() {
            *ciphertext_len = need as c_ulong;
            return CKR_OK;
        }
        if (*ciphertext_len as usize) < need {
            *ciphertext_len = need as c_ulong;
            return CKR_BUFFER_TOO_SMALL;
        }
        if key.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let (shared, ct) = tri!(tri!(kem(set)).encaps(&ek).map_err(|_| CKR_FUNCTION_FAILED));
        let h = tri!(secret(s, session, &t, &shared[..], false));
        std::ptr::copy_nonoverlapping(ct.as_ptr(), ciphertext, ct.len());
        *ciphertext_len = ct.len() as c_ulong;
        *key = h;
        CKR_OK
    })
}

/// # Safety
/// As PKCS#11 requires of its caller. The ciphertext's length is passed
/// by value in the standard and by pointer in p11-kit's header, which this
/// module is built against: both are taken (see `ciphertext_length`).
#[no_mangle]
pub unsafe extern "C" fn basis_p11_DecapsulateKey(
    session: Handle,
    mechanism: *mut Mechanism,
    private_key: Handle,
    templ: *mut Attribute,
    count: c_ulong,
    ciphertext: *mut c_uchar,
    ciphertext_len: *mut c_ulong,
    key: *mut Handle,
) -> Rv {
    if mechanism.is_null() || ciphertext.is_null() || key.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if (*mechanism).mechanism != CKM_ML_KEM {
        return CKR_MECHANISM_INVALID;
    }
    let t = tri!(Template::read(templ, count));
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        tri!(s.live(private_key));
        let (set, dk, private) = match s.object(private_key) {
            Some(o) if o.class == CKO_PRIVATE_KEY => match o.kind {
                Kind::Kem(set) if o.decapsulate => (set, Zeroizing::new(o.value.to_vec()), o.private),
                Kind::Kem(_) => return CKR_KEY_FUNCTION_NOT_PERMITTED,
                _ => return CKR_KEY_TYPE_INCONSISTENT,
            },
            Some(_) => return CKR_KEY_TYPE_INCONSISTENT,
            None => return CKR_KEY_HANDLE_INVALID,
        };
        let len = ciphertext_length(ciphertext_len, set.ciphertext_len());
        if len != set.ciphertext_len() {
            return CKR_ENCRYPTED_DATA_LEN_RANGE;
        }
        let ct = std::slice::from_raw_parts(ciphertext, len);
        let shared = tri!(tri!(kem(set)).decaps(&dk, ct).map_err(|_| CKR_FUNCTION_FAILED));
        let h = tri!(secret(s, session, &t, &shared[..], private));
        *key = h;
        CKR_OK
    })
}

/// The ciphertext's length as a caller passed it: a value (the standard's
/// CK_ULONG) or a pointer to one (p11-kit's header). A length is at most a
/// few thousand; an address in user space is far above that.
///
/// # Safety
/// If `raw` is an address, it points to a readable CK_ULONG.
unsafe fn ciphertext_length(raw: *mut c_ulong, expected: usize) -> usize {
    let as_value = raw as usize;
    // A wrong length passed by value is refused by the caller's check, not
    // read through: only an aligned address far above any length is one.
    if as_value == expected || as_value <= 1 << 16 || !as_value.is_multiple_of(std::mem::align_of::<c_ulong>()) {
        as_value
    } else {
        *raw as usize
    }
}

// --------------------------------------------------------------- randomness

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_GenerateRandom(session: Handle, out: *mut c_uchar, len: c_ulong) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if out.is_null() && len > 0 {
            return CKR_ARGUMENTS_BAD;
        }
        if len == 0 {
            return CKR_OK;
        }
        let buf = std::slice::from_raw_parts_mut(out, len as usize);
        match basis::random::fill(buf) {
            Ok(()) => CKR_OK,
            Err(_) => CKR_FUNCTION_FAILED,
        }
    })
}

// ------------------------------------------------------- for basis-token

/// The token's directory, as this process would use it.
pub fn token_dir() -> PathBuf {
    Store::from_env().dir().to_path_buf()
}

/// Run `f` on a module initialised for it alone, with one session open.
fn alone<T>(f: impl FnOnce(Handle) -> Result<T, Rv>) -> Result<T, Rv> {
    let check = |rv: Rv| if rv == CKR_OK { Ok(()) } else { Err(rv) };
    check(basis_p11_Initialize(std::ptr::null_mut()))?;
    let mut h: Handle = 0;
    // SAFETY: the handle is ours to write.
    let out = check(unsafe { basis_p11_OpenSession(SLOT, CKF_SERIAL_SESSION | CKF_RW_SESSION, std::ptr::null_mut(), std::ptr::null_mut(), &mut h) })
        .and_then(|_| f(h));
    basis_p11_Finalize(std::ptr::null_mut());
    out
}

/// Initialise the token with a label and the officer's PIN, and set the
/// user's PIN: what C_InitToken, C_Login as officer and C_InitPIN do.
pub fn init_token(label: &str, so_pin: &[u8], user_pin: &[u8]) -> Result<(), Rv> {
    let check = |rv: Rv| if rv == CKR_OK { Ok(()) } else { Err(rv) };
    let mut l = [b' '; 32];
    let n = label.len().min(32);
    l[..n].copy_from_slice(&label.as_bytes()[..n]);
    check(basis_p11_Initialize(std::ptr::null_mut()))?;
    // SAFETY: the PINs and label are ours, of the lengths given.
    let r = check(unsafe { basis_p11_InitToken(SLOT, so_pin.as_ptr() as *mut _, so_pin.len() as c_ulong, l.as_mut_ptr()) });
    basis_p11_Finalize(std::ptr::null_mut());
    r?;
    alone(|h| unsafe {
        check(basis_p11_Login(h, CKU_SO, so_pin.as_ptr() as *mut _, so_pin.len() as c_ulong))?;
        check(basis_p11_InitPIN(h, user_pin.as_ptr() as *mut _, user_pin.len() as c_ulong))
    })
}

/// The stored objects one line each, the private ones too if the user's
/// PIN is given.
pub fn list_objects(user_pin: Option<&[u8]>) -> Result<Vec<String>, Rv> {
    let check = |rv: Rv| if rv == CKR_OK { Ok(()) } else { Err(rv) };
    alone(|h| {
        if let Some(p) = user_pin {
            // SAFETY: the PIN is ours, of the length given.
            check(unsafe { basis_p11_Login(h, CKU_USER, p.as_ptr() as *mut _, p.len() as c_ulong) })?;
        }
        let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let s = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        Ok(s.objects
            .values()
            .filter(|o| o.file.is_some() && s.visible(o))
            .map(|o| {
                let class = match o.class {
                    CKO_PUBLIC_KEY => "public key",
                    CKO_PRIVATE_KEY => "private key",
                    _ => "secret key",
                };
                let kind = match o.kind {
                    Kind::Kem(p) => p.name().to_string(),
                    Kind::Dsa(p) => p.name().to_string(),
                    Kind::Secret => "generic secret".to_string(),
                };
                format!("{:<12} {:<12} label {:?} id {}", class, kind, String::from_utf8_lossy(&o.label),
                        o.id.iter().map(|b| format!("{b:02x}")).collect::<String>())
            })
            .collect())
    })
}

/// An attribute of the tool's own templates, pointing at `v`.
fn attr<T>(type_: c_ulong, v: &T) -> Attribute {
    Attribute { type_, value: v as *const T as *mut c_void, value_len: std::mem::size_of::<T>() as c_ulong }
}

/// An attribute pointing at the bytes `v`.
fn bytes_attr(type_: c_ulong, v: &[u8]) -> Attribute {
    Attribute { type_, value: v.as_ptr() as *mut c_void, value_len: v.len() as c_ulong }
}

/// The objects of `class` labelled `label`, in a logged-in session.
fn find_labelled(h: Handle, class: c_ulong, label: &str) -> Result<Vec<Handle>, Rv> {
    let check = |rv: Rv| if rv == CKR_OK { Ok(()) } else { Err(rv) };
    let mut t = [attr(CKA_CLASS, &class), bytes_attr(CKA_LABEL, label.as_bytes())];
    let mut found = [0 as Handle; 2];
    let mut n: c_ulong = 0;
    // SAFETY: the template and the handles are ours, of the lengths given.
    unsafe {
        check(basis_p11_FindObjectsInit(h, t.as_mut_ptr(), t.len() as c_ulong))?;
        let r = check(basis_p11_FindObjects(h, found.as_mut_ptr(), found.len() as c_ulong, &mut n));
        basis_p11_FindObjectsFinal(h);
        r?;
    }
    Ok(found[..n as usize].to_vec())
}

/// The CKA_VALUE of a public object, by length query.
fn public_value(h: Handle, object: Handle) -> Result<Vec<u8>, Rv> {
    let check = |rv: Rv| if rv == CKR_OK { Ok(()) } else { Err(rv) };
    let mut a = [Attribute { type_: CKA_VALUE, value: std::ptr::null_mut(), value_len: 0 }];
    // SAFETY: one attribute of ours, asked for its length, then given room.
    unsafe {
        check(basis_p11_GetAttributeValue(h, object, a.as_mut_ptr(), 1))?;
        let mut v = vec![0u8; a[0].value_len as usize];
        a[0].value = v.as_mut_ptr() as *mut c_void;
        check(basis_p11_GetAttributeValue(h, object, a.as_mut_ptr(), 1))?;
        v.truncate(a[0].value_len as usize);
        Ok(v)
    }
}

/// Make an ML-DSA-65 key pair on the token, labelled `label`, the private
/// key sensitive and kept under the user's PIN; give its public key. A
/// label already used by a key pair is refused (CKR_ATTRIBUTE_VALUE_INVALID).
pub fn new_signing_key(user_pin: &[u8], label: &str) -> Result<Vec<u8>, Rv> {
    let check = |rv: Rv| if rv == CKR_OK { Ok(()) } else { Err(rv) };
    alone(|h| {
        // SAFETY: the PIN is ours, of the length given.
        check(unsafe { basis_p11_Login(h, CKU_USER, user_pin.as_ptr() as *mut _, user_pin.len() as c_ulong) })?;
        if !find_labelled(h, CKO_PRIVATE_KEY, label)?.is_empty() || !find_labelled(h, CKO_PUBLIC_KEY, label)?.is_empty() {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID);
        }
        let (yes, set): (u8, c_ulong) = (1, CKP_ML_DSA_65);
        let mut public = [attr(CKA_TOKEN, &yes), attr(CKA_VERIFY, &yes), attr(CKA_PARAMETER_SET, &set), bytes_attr(CKA_LABEL, label.as_bytes())];
        let mut private = [
            attr(CKA_TOKEN, &yes),
            attr(CKA_PRIVATE, &yes),
            attr(CKA_SENSITIVE, &yes),
            attr(CKA_SIGN, &yes),
            bytes_attr(CKA_LABEL, label.as_bytes()),
        ];
        let mut m = Mechanism { mechanism: CKM_ML_DSA_KEY_PAIR_GEN, parameter: std::ptr::null_mut(), parameter_len: 0 };
        let (mut pk, mut sk): (Handle, Handle) = (0, 0);
        // SAFETY: the mechanism, templates and handles are ours.
        check(unsafe {
            basis_p11_GenerateKeyPair(h, &mut m, public.as_mut_ptr(), public.len() as c_ulong, private.as_mut_ptr(), private.len() as c_ulong, &mut pk, &mut sk)
        })?;
        public_value(h, pk)
    })
}

/// The public key of the ML-DSA key pair labelled `label`.
pub fn signing_public_key(label: &str) -> Result<Vec<u8>, Rv> {
    alone(|h| match find_labelled(h, CKO_PUBLIC_KEY, label)?[..] {
        [one] => public_value(h, one),
        [] => Err(CKR_KEY_HANDLE_INVALID),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID),
    })
}

/// `message` signed (ML-DSA, hedged, empty context) with the private key
/// labelled `label`, after logging in with the user's PIN.
pub fn sign_with(user_pin: &[u8], label: &str, message: &[u8]) -> Result<Vec<u8>, Rv> {
    let check = |rv: Rv| if rv == CKR_OK { Ok(()) } else { Err(rv) };
    alone(|h| {
        // SAFETY: the PIN is ours, of the length given.
        check(unsafe { basis_p11_Login(h, CKU_USER, user_pin.as_ptr() as *mut _, user_pin.len() as c_ulong) })?;
        let key = match find_labelled(h, CKO_PRIVATE_KEY, label)?[..] {
            [one] => one,
            [] => return Err(CKR_KEY_HANDLE_INVALID),
            _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID),
        };
        let mut m = Mechanism { mechanism: CKM_ML_DSA, parameter: std::ptr::null_mut(), parameter_len: 0 };
        // SAFETY: the mechanism, message and buffers are ours, of the
        // lengths given; the length is asked first.
        unsafe {
            check(basis_p11_SignInit(h, &mut m, key))?;
            let mut n: c_ulong = 0;
            check(basis_p11_Sign(h, message.as_ptr() as *mut _, message.len() as c_ulong, std::ptr::null_mut(), &mut n))?;
            let mut sig = vec![0u8; n as usize];
            check(basis_p11_Sign(h, message.as_ptr() as *mut _, message.len() as c_ulong, sig.as_mut_ptr(), &mut n))?;
            sig.truncate(n as usize);
            Ok(sig)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parameter_sets_round_trip() {
        for (kt, set) in [(CKK_ML_KEM, CKP_ML_KEM_512), (CKK_ML_KEM, CKP_ML_KEM_1024), (CKK_ML_DSA, CKP_ML_DSA_65)] {
            let kind = Kind::from(kt, set).unwrap();
            assert_eq!(kind.key_type(), kt);
            assert_eq!(kind.parameter_set(), Some(set));
        }
        assert!(Kind::from(CKK_ML_KEM, CKP_ML_DSA_44 + 10).is_none());
    }

    #[test]
    fn a_ciphertext_length_is_taken_by_value_or_by_pointer() {
        let mut n: c_ulong = 1088;
        unsafe {
            assert_eq!(ciphertext_length(1088 as *mut c_ulong, 1088), 1088);
            assert_eq!(ciphertext_length(&mut n, 1088), 1088);
            // A wrong length by value, large and not an aligned address, is
            // taken as the length (and refused), not read through.
            assert_eq!(ciphertext_length(0x20001 as *mut c_ulong, 1088), 0x20001);
            assert_eq!(ciphertext_length(1089 as *mut c_ulong, 1088), 1089);
        }
    }

    use crate::testgen::cases;

    /// Every path that reads or writes through a caller's pointer, for Miri
    /// (`cargo +nightly miri test pointer_paths`): templates, attribute
    /// buffers by length query, too small and exact, find with fewer slots
    /// than objects, a mechanism's parameter, the length queries and the
    /// refusals of sign, verify and the KEM (none reaches the kernels, which
    /// Miri cannot run), signing in parts, random bytes and PINs.
    /// The tests that initialise the module share its one state: one at a time.
    static MODULE: Mutex<()> = Mutex::new(());

    #[test]
    fn pointer_paths() {
        let _one = MODULE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("basis-miri-{}", std::process::id()));
        std::env::set_var("BASIS_TOKEN_DIR", &dir);
        let _ = basis_p11_Finalize(std::ptr::null_mut());
        assert_eq!(basis_p11_Initialize(std::ptr::null_mut()), CKR_OK);
        let mut s = 0;
        unsafe {
            assert_eq!(basis_p11_OpenSession(SLOT, CKF_SERIAL_SESSION | CKF_RW_SESSION, std::ptr::null_mut(), std::ptr::null_mut(), &mut s), CKR_OK);
            let mut info = SessionInfo { slot_id: 0, state: 0, flags: 0, device_error: 0 };
            assert_eq!(basis_p11_GetSessionInfo(s, &mut info), CKR_OK);
            assert_eq!(info.state, CKS_RW_PUBLIC_SESSION);
            let mut rnd = [0u8; 33];
            assert_eq!(basis_p11_GenerateRandom(s, rnd.as_mut_ptr(), 33), CKR_OK);

            // Keys imported: two ML-DSA-44 public keys and a private one, an
            // ML-KEM-512 pair, a secret.
            let dsa_pk = DsaParameterSet::MlDsa44.public_key_len();
            let dsa_sk = DsaParameterSet::MlDsa44.secret_key_len();
            let pk1 = import(s, CKO_PUBLIC_KEY, CKK_ML_DSA, CKP_ML_DSA_44, &vec![1; dsa_pk]).unwrap();
            let _pk2 = import(s, CKO_PUBLIC_KEY, CKK_ML_DSA, CKP_ML_DSA_44, &vec![2; dsa_pk]).unwrap();
            let sk = import(s, CKO_PRIVATE_KEY, CKK_ML_DSA, CKP_ML_DSA_44, &vec![3; dsa_sk]).unwrap();
            let ek = import(s, CKO_PUBLIC_KEY, CKK_ML_KEM, CKP_ML_KEM_512, &vec![4; ParameterSet::MlKem512.encapsulation_key_len()]).unwrap();
            let dk = import(s, CKO_PRIVATE_KEY, CKK_ML_KEM, CKP_ML_KEM_512, &vec![5; ParameterSet::MlKem512.decapsulation_key_len()]).unwrap();
            assert_eq!(import(s, CKO_PUBLIC_KEY, CKK_ML_DSA, CKP_ML_DSA_44, &[1; 3]), Err(CKR_ATTRIBUTE_VALUE_INVALID));

            // Attributes: length query, too small, exact, several at once.
            let mut q = [Attribute { type_: CKA_VALUE, value: std::ptr::null_mut(), value_len: 0 }];
            assert_eq!(basis_p11_GetAttributeValue(s, pk1, q.as_mut_ptr(), 1), CKR_OK);
            // No attributes asked for, and no template: nothing to read.
            assert_eq!(basis_p11_GetAttributeValue(s, pk1, std::ptr::null_mut(), 0), CKR_OK);
            assert_eq!(q[0].value_len as usize, dsa_pk);
            let mut small = vec![0u8; dsa_pk - 1];
            q[0] = Attribute { type_: CKA_VALUE, value: small.as_mut_ptr() as *mut c_void, value_len: small.len() as c_ulong };
            assert_eq!(basis_p11_GetAttributeValue(s, pk1, q.as_mut_ptr(), 1), CKR_BUFFER_TOO_SMALL);
            let mut exact = vec![0u8; dsa_pk];
            let (mut class, mut label) = ([0u8; 8], [0u8; 1]);
            let mut many = [
                Attribute { type_: CKA_VALUE, value: exact.as_mut_ptr() as *mut c_void, value_len: exact.len() as c_ulong },
                Attribute { type_: CKA_CLASS, value: class.as_mut_ptr() as *mut c_void, value_len: 8 },
                Attribute { type_: CKA_LABEL, value: label.as_mut_ptr() as *mut c_void, value_len: 1 },
                Attribute { type_: 0xdead, value: std::ptr::null_mut(), value_len: 0 },
            ];
            assert_eq!(basis_p11_GetAttributeValue(s, pk1, many.as_mut_ptr(), 4), CKR_ATTRIBUTE_TYPE_INVALID);
            assert!(exact.iter().all(|&b| b == 1));
            q[0] = Attribute { type_: CKA_VALUE, value: exact.as_mut_ptr() as *mut c_void, value_len: exact.len() as c_ulong };
            assert_eq!(basis_p11_GetAttributeValue(s, sk, q.as_mut_ptr(), 1), CKR_ATTRIBUTE_SENSITIVE);

            // Find with fewer slots than objects.
            let (mut c, mut k) = (ul_bytes(CKO_PUBLIC_KEY), ul_bytes(CKK_ML_DSA));
            let mut t = [attr(CKA_CLASS, &mut c), attr(CKA_KEY_TYPE, &mut k)];
            assert_eq!(basis_p11_FindObjectsInit(s, t.as_mut_ptr(), 2), CKR_OK);
            let mut found = [0 as Handle; 1];
            let mut n = 0;
            assert_eq!(basis_p11_FindObjects(s, found.as_mut_ptr(), 1, &mut n), CKR_OK);
            assert_eq!(n, 1);
            assert_eq!(basis_p11_FindObjects(s, found.as_mut_ptr(), 1, &mut n), CKR_OK);
            assert_eq!(n, 1);
            assert_eq!(basis_p11_FindObjects(s, found.as_mut_ptr(), 1, &mut n), CKR_OK);
            assert_eq!(n, 0);
            assert_eq!(basis_p11_FindObjectsFinal(s), CKR_OK);

            // Signing: the parameter read, the length, too small a buffer,
            // the message in parts; verifying's refusal of a short signature.
            let mut ctx = *b"context";
            let mut param = SignAdditionalContext { hedge_variant: CKH_HEDGE_PREFERRED, context: ctx.as_mut_ptr(), context_len: 7 };
            // Changed below only through this pointer, as a C caller would:
            // a direct write would retire it under Rust's aliasing rules.
            let pp: *mut SignAdditionalContext = &mut param;
            let mut m = Mechanism { mechanism: CKM_ML_DSA, parameter: pp as *mut c_void,
                                    parameter_len: std::mem::size_of::<SignAdditionalContext>() as c_ulong };
            assert_eq!(basis_p11_SignInit(s, &mut m, sk), CKR_OK);
            let mut len = 0;
            assert_eq!(basis_p11_Sign(s, b"m".as_ptr() as *mut _, 1, std::ptr::null_mut(), &mut len), CKR_OK);
            assert_eq!(len as usize, DsaParameterSet::MlDsa44.signature_len());
            let mut sig = vec![0u8; 10];
            len = 10;
            assert_eq!(basis_p11_Sign(s, b"m".as_ptr() as *mut _, 1, sig.as_mut_ptr(), &mut len), CKR_BUFFER_TOO_SMALL);
            assert_eq!(basis_p11_SignUpdate(s, b"m".as_ptr() as *mut _, 1), CKR_OK);
            assert_eq!(basis_p11_SignUpdate(s, std::ptr::null_mut(), 0), CKR_OK);
            len = 0;
            assert_eq!(basis_p11_SignFinal(s, std::ptr::null_mut(), &mut len), CKR_OK);
            assert_eq!(basis_p11_Sign(s, b"m".as_ptr() as *mut _, 1, std::ptr::null_mut(), &mut len), CKR_OPERATION_ACTIVE);
            m.parameter_len = 3;
            assert_eq!(basis_p11_VerifyInit(s, &mut m, pk1), CKR_MECHANISM_PARAM_INVALID);
            m.parameter_len = std::mem::size_of::<SignAdditionalContext>() as c_ulong;
            (*pp).context_len = 256;
            assert_eq!(basis_p11_VerifyInit(s, &mut m, pk1), CKR_MECHANISM_PARAM_INVALID);
            (*pp).context_len = 7;
            // The session's sign operation is still active; verify in a
            // second session.
            let mut s2 = 0;
            assert_eq!(basis_p11_OpenSession(SLOT, CKF_SERIAL_SESSION, std::ptr::null_mut(), std::ptr::null_mut(), &mut s2), CKR_OK);
            assert_eq!(basis_p11_VerifyInit(s2, &mut m, pk1), CKR_OK);
            assert_eq!(basis_p11_VerifyUpdate(s2, b"m".as_ptr() as *mut _, 1), CKR_OK);
            assert_eq!(basis_p11_VerifyFinal(s2, sig.as_mut_ptr(), 10), CKR_SIGNATURE_LEN_RANGE);

            // The KEM: the ciphertext's length asked for; decapsulation of
            // the wrong length, by value and by pointer.
            let mut km = Mechanism { mechanism: CKM_ML_KEM, parameter: std::ptr::null_mut(), parameter_len: 0 };
            let (mut cl, mut key) = (0 as c_ulong, 0);
            assert_eq!(basis_p11_EncapsulateKey(s2, &mut km, ek, std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut cl, &mut key), CKR_OK);
            assert_eq!(cl as usize, ParameterSet::MlKem512.ciphertext_len());
            let mut ct = vec![0u8; 100];
            let mut by_pointer: c_ulong = 100;
            assert_eq!(basis_p11_DecapsulateKey(s2, &mut km, dk, std::ptr::null_mut(), 0, ct.as_mut_ptr(), &mut by_pointer, &mut key),
                       CKR_ENCRYPTED_DATA_LEN_RANGE);
            assert_eq!(basis_p11_DecapsulateKey(s2, &mut km, dk, std::ptr::null_mut(), 0, ct.as_mut_ptr(), 100 as *mut c_ulong, &mut key),
                       CKR_ENCRYPTED_DATA_LEN_RANGE);

            // PINs: read and refused before any key derivation.
            let pin = *b"1234";
            assert_eq!(basis_p11_Login(s, CKU_USER, pin.as_ptr() as *mut _, 4), CKR_USER_PIN_NOT_INITIALIZED);
            assert_eq!(basis_p11_Login(s, CKU_USER, pin.as_ptr() as *mut _, 3), CKR_PIN_LEN_RANGE);
            assert_eq!(basis_p11_Login(s, CKU_USER, std::ptr::null_mut(), 0), CKR_ARGUMENTS_BAD);
            let mut label = [b' '; 32];
            assert_eq!(basis_p11_token_info(label.as_mut_ptr()) & CKF_TOKEN_INITIALIZED, 0);

            assert_eq!(basis_p11_DestroyObject(s, pk1), CKR_OK);
            assert_eq!(basis_p11_CloseAllSessions(SLOT), CKR_OK);
        }
        assert_eq!(basis_p11_Finalize(std::ptr::null_mut()), CKR_OK);
        let _ = std::fs::remove_dir_all(dir);
    }


    fn attr(type_: c_ulong, v: &mut Vec<u8>) -> Attribute {
        Attribute { type_, value: if v.is_empty() { std::ptr::null_mut() } else { v.as_mut_ptr() as *mut c_void }, value_len: v.len() as c_ulong }
    }

    fn ul_bytes(v: c_ulong) -> Vec<u8> {
        v.to_ne_bytes().to_vec()
    }

    const KINDS: [(c_ulong, c_ulong); 6] = [
        (CKK_ML_KEM, CKP_ML_KEM_512), (CKK_ML_KEM, CKP_ML_KEM_768), (CKK_ML_KEM, CKP_ML_KEM_1024),
        (CKK_ML_DSA, CKP_ML_DSA_44), (CKK_ML_DSA, CKP_ML_DSA_65), (CKK_ML_DSA, CKP_ML_DSA_87),
    ];

    /// Import `value` as a session key (not private, so no login), or the
    /// return value.
    fn import(s: Handle, class: c_ulong, kt: c_ulong, set: c_ulong, value: &[u8]) -> Result<Handle, Rv> {
        let (mut c, mut k, mut p, mut v, mut f) = (ul_bytes(class), ul_bytes(kt), ul_bytes(set), value.to_vec(), vec![0u8]);
        let mut t = [attr(CKA_CLASS, &mut c), attr(CKA_KEY_TYPE, &mut k), attr(CKA_PARAMETER_SET, &mut p),
                     attr(CKA_VALUE, &mut v), attr(CKA_PRIVATE, &mut f)];
        let mut h = 0;
        let rv = unsafe { basis_p11_CreateObject(s, t.as_mut_ptr(), t.len() as c_ulong, &mut h) };
        if rv == CKR_OK { Ok(h) } else { Err(rv) }
    }

    /// The C functions, driven with what an application might pass: any
    /// template, any key bytes of a key's length, any ciphertext, signature,
    /// context or buffer size. Each call returns a code; none panics (a
    /// panic out of an extern "C" function aborts the application).
    #[test]
    fn the_c_functions_take_any_input_without_panic() {
        let _one = MODULE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("basis-props-{}", std::process::id()));
        std::env::set_var("BASIS_TOKEN_DIR", &dir);
        assert_eq!(basis_p11_Initialize(std::ptr::null_mut()), CKR_OK);
        let mut s = 0;
        assert_eq!(unsafe { basis_p11_OpenSession(SLOT, CKF_SERIAL_SESSION | CKF_RW_SESSION, std::ptr::null_mut(), std::ptr::null_mut(), &mut s) }, CKR_OK);
        const CASES: u32 = 64;
        // What the calls returned, by call: the cases must reach the
        // operations, not stop at the import.
        let seen = std::cell::RefCell::new(BTreeMap::<(&str, Rv), usize>::new());
        let note = |what: &'static str, rv: Rv| *seen.borrow_mut().entry((what, rv)).or_default() += 1;

        // Any template.
        cases("any template", CASES, |g| {
            let types = [CKA_CLASS, CKA_KEY_TYPE, CKA_PARAMETER_SET, CKA_VALUE, CKA_TOKEN, CKA_PRIVATE, CKA_LABEL, CKA_SENSITIVE];
            let n = g.range(0, 8) as usize;
            let attrs: Vec<(c_ulong, Vec<u8>)> =
                (0..n).map(|_| (g.pick_or(&types, |g| g.u64() as c_ulong), g.some_bytes(0, 40))).collect();
            let mut vals: Vec<Vec<u8>> = attrs.iter().map(|(_, v)| v.clone()).collect();
            let mut t: Vec<Attribute> = attrs.iter().zip(vals.iter_mut()).map(|((ty, _), v)| attr(*ty, v)).collect();
            let mut h = 0;
            let rv = unsafe { basis_p11_CreateObject(s, t.as_mut_ptr(), t.len() as c_ulong, &mut h) };
            if rv == CKR_OK {
                let mut out = [0u8; 8];
                let mut q = [Attribute { type_: CKA_VALUE, value: out.as_mut_ptr() as *mut c_void, value_len: 8 }];
                unsafe { basis_p11_GetAttributeValue(s, h, q.as_mut_ptr(), 1) };
                basis_p11_DestroyObject(s, h);
            }
            let rv = unsafe { basis_p11_FindObjectsInit(s, t.as_mut_ptr(), t.len() as c_ulong) };
            if rv == CKR_OK {
                let mut found = [0 as Handle; 4];
                let mut n = 0;
                unsafe { basis_p11_FindObjects(s, found.as_mut_ptr(), 4, &mut n) };
                basis_p11_FindObjectsFinal(s);
            }
        });

        // Any key bytes, then the key used.
        cases("any key bytes", CASES, |g| {
            let which = g.range(0, 6) as usize;
            let seed = g.bytes(4900);
            let ctx = g.some_bytes(0, 300);
            let hedge = g.range(0, 5) as c_ulong;
            let (kt, set) = KINDS[which];
            let kind = Kind::from(kt, set).unwrap();
            let (pub_len, priv_len) = (kind.value_len(CKO_PUBLIC_KEY).unwrap(), kind.value_len(CKO_PRIVATE_KEY).unwrap());
            let pk = import(s, CKO_PUBLIC_KEY, kt, set, &seed[..pub_len.min(seed.len())]);
            let sk = import(s, CKO_PRIVATE_KEY, kt, set, &seed.iter().cycle().take(priv_len).copied().collect::<Vec<u8>>());
            note("import public", pk.err().unwrap_or(CKR_OK));
            note("import private", sk.err().unwrap_or(CKR_OK));
            match kind {
                Kind::Dsa(p) => {
                    let mut c = ctx.clone();
                    let mut param = SignAdditionalContext { hedge_variant: hedge, context: c.as_mut_ptr(), context_len: c.len() as c_ulong };
                    let mut m = Mechanism { mechanism: CKM_ML_DSA, parameter: &mut param as *mut _ as *mut c_void,
                                            parameter_len: std::mem::size_of::<SignAdditionalContext>() as c_ulong };
                    let mut sig = vec![0u8; p.signature_len()];
                    if let Ok(sk) = sk {
                        let mut n = sig.len() as c_ulong;
                        let rv = unsafe { basis_p11_SignInit(s, &mut m, sk) };
                        note("C_SignInit", rv);
                        if rv == CKR_OK {
                            note("C_Sign", unsafe { basis_p11_Sign(s, b"m".as_ptr() as *mut _, 1, sig.as_mut_ptr(), &mut n) });
                        }
                    }
                    if let Ok(pk) = pk {
                        sig.iter_mut().zip(seed.iter()).for_each(|(a, b)| *a ^= b);
                        let rv = unsafe { basis_p11_VerifyInit(s, &mut m, pk) };
                        note("C_VerifyInit", rv);
                        if rv == CKR_OK {
                            note("C_Verify", unsafe { basis_p11_Verify(s, b"m".as_ptr() as *mut _, 1, sig.as_mut_ptr(), sig.len() as c_ulong) });
                        }
                    }
                }
                Kind::Kem(p) => {
                    let mut m = Mechanism { mechanism: CKM_ML_KEM, parameter: std::ptr::null_mut(), parameter_len: 0 };
                    if let Ok(pk) = pk {
                        let mut ct = vec![0u8; p.ciphertext_len()];
                        let (mut n, mut k) = (ct.len() as c_ulong, 0);
                        note("C_EncapsulateKey", unsafe { basis_p11_EncapsulateKey(s, &mut m, pk, std::ptr::null_mut(), 0, ct.as_mut_ptr(), &mut n, &mut k) });
                    }
                    if let Ok(sk) = sk {
                        let mut ct: Vec<u8> = seed.iter().rev().cycle().take(p.ciphertext_len()).copied().collect();
                        let mut n = ct.len() as c_ulong;
                        let mut k = 0;
                        note("C_DecapsulateKey", unsafe { basis_p11_DecapsulateKey(s, &mut m, sk, std::ptr::null_mut(), 0, ct.as_mut_ptr(), &mut n, &mut k) });
                    }
                }
                Kind::Secret => unreachable!(),
            }
        });

        // Real key pairs, any ciphertext or signature: decapsulation's
        // implicit rejection and verification run to the end.
        cases("real keys, any input", CASES, |g| {
            let which = g.range(0, 6) as usize;
            let junk = g.bytes(4700);
            let (kt, set) = KINDS[which];
            let mech = if kt == CKK_ML_KEM { CKM_ML_KEM_KEY_PAIR_GEN } else { CKM_ML_DSA_KEY_PAIR_GEN };
            let mut gen = Mechanism { mechanism: mech, parameter: std::ptr::null_mut(), parameter_len: 0 };
            let (mut p, mut f) = (ul_bytes(set), vec![0u8]);
            let mut pt = [attr(CKA_PARAMETER_SET, &mut p)];
            let mut st = [attr(CKA_PRIVATE, &mut f)];
            let (mut pk, mut sk) = (0, 0);
            assert_eq!(unsafe { basis_p11_GenerateKeyPair(s, &mut gen, pt.as_mut_ptr(), 1, st.as_mut_ptr(), 1, &mut pk, &mut sk) }, CKR_OK);
            match Kind::from(kt, set).unwrap() {
                Kind::Kem(p) => {
                    let mut m = Mechanism { mechanism: CKM_ML_KEM, parameter: std::ptr::null_mut(), parameter_len: 0 };
                    let mut ct = junk[..p.ciphertext_len()].to_vec();
                    let (mut n, mut k) = (ct.len() as c_ulong, 0);
                    let rv = unsafe { basis_p11_DecapsulateKey(s, &mut m, sk, std::ptr::null_mut(), 0, ct.as_mut_ptr(), &mut n, &mut k) };
                    note("decaps any ct", rv);
                    assert_eq!(rv, CKR_OK);
                    let mut ct = vec![0u8; p.ciphertext_len()];
                    let (mut n, mut k) = (ct.len() as c_ulong, 0);
                    note("encaps real key", unsafe { basis_p11_EncapsulateKey(s, &mut m, pk, std::ptr::null_mut(), 0, ct.as_mut_ptr(), &mut n, &mut k) });
                }
                Kind::Dsa(p) => {
                    let mut m = Mechanism { mechanism: CKM_ML_DSA, parameter: std::ptr::null_mut(), parameter_len: 0 };
                    let mut sig = junk[..p.signature_len()].to_vec();
                    assert_eq!(unsafe { basis_p11_VerifyInit(s, &mut m, pk) }, CKR_OK);
                    let rv = unsafe { basis_p11_Verify(s, b"m".as_ptr() as *mut _, 1, sig.as_mut_ptr(), sig.len() as c_ulong) };
                    note("verify any sig", rv);
                    assert_eq!(rv, CKR_SIGNATURE_INVALID);
                }
                Kind::Secret => unreachable!(),
            }
            basis_p11_DestroyObject(s, pk);
            basis_p11_DestroyObject(s, sk);
        });

        // Any attribute, into a buffer of any size, of a key that exists.
        let mut gen = Mechanism { mechanism: CKM_ML_DSA_KEY_PAIR_GEN, parameter: std::ptr::null_mut(), parameter_len: 0 };
        let (mut p, mut f) = (ul_bytes(CKP_ML_DSA_44), vec![0u8]);
        let (mut pt, mut st) = ([attr(CKA_PARAMETER_SET, &mut p)], [attr(CKA_PRIVATE, &mut f)]);
        let (mut pk, mut sk) = (0, 0);
        assert_eq!(unsafe { basis_p11_GenerateKeyPair(s, &mut gen, pt.as_mut_ptr(), 1, st.as_mut_ptr(), 1, &mut pk, &mut sk) }, CKR_OK);
        cases("any attribute buffer", CASES, |g| {
            let len = g.range(0, 2000) as c_ulong;
            let ty = g.pick_or(&[CKA_VALUE, CKA_LABEL, CKA_CLASS, CKA_PARAMETER_SET], |g| g.u64() as c_ulong);
            let private = g.bool();
            let mut out = vec![0u8; len as usize];
            let mut q = [Attribute { type_: ty, value: out.as_mut_ptr() as *mut c_void, value_len: len }];
            let rv = unsafe { basis_p11_GetAttributeValue(s, if private { sk } else { pk }, q.as_mut_ptr(), 1) };
            note("C_GetAttributeValue", rv);
            // Never more written than the buffer holds.
            assert!(rv != CKR_OK || q[0].value_len <= len);
            assert!(!(private && ty == CKA_VALUE && rv == CKR_OK), "a private key's value came out");
        });

        basis_p11_CloseSession(s);
        basis_p11_Finalize(std::ptr::null_mut());
        let _ = std::fs::remove_dir_all(dir);
        let seen = seen.into_inner();
        for ((what, rv), n) in &seen {
            println!("{what:18} 0x{rv:x}: {n}");
        }
        for what in ["C_Sign", "C_Verify", "C_EncapsulateKey", "C_DecapsulateKey", "decaps any ct", "verify any sig", "encaps real key"] {
            assert!(seen.keys().any(|(w, _)| *w == what), "no case reached {what}");
        }
    }

    /// A try is spent before the PIN is tried (Argon2id, the part that
    /// takes time): a process killed while it runs has spent it.
    #[test]
    fn a_try_is_spent_before_the_pin_is_tried() {
        let _one = MODULE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("basis-tries-{}", std::process::id()));
        std::env::set_var("BASIS_TOKEN_DIR", &dir);
        let s = State::new();
        let master = Zeroizing::new(store::random::<32>().unwrap());
        let t = Token {
            label: [b' '; 32],
            epoch: [1; 16],
            so_fails: 0,
            user_fails: 0,
            so: Wrap::new(&master, b"so-pin").unwrap(),
            user: Some(Wrap::new(&master, b"user-pin").unwrap()),
        };
        s.store.write_token(&t).unwrap();
        let fails = || s.store.token().unwrap().unwrap().user_fails;

        KILLED_IN_THE_TRY.set(true);
        assert!(try_pin(&s, CKU_USER, b"user-pin").is_err());
        KILLED_IN_THE_TRY.set(false);
        assert_eq!(fails(), 1, "the right PIN, its process killed as it was tried");
        assert!(try_pin(&s, CKU_USER, b"user-pin").is_ok());
        assert_eq!(fails(), 0, "the right PIN clears the count");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
