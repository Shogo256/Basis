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
//! Nothing is stored: a token object (`CKA_TOKEN` true) lives until
//! `C_Finalize`, a session object until its session closes. A private
//! key's `CKA_VALUE` is sensitive and not extractable unless the template
//! says otherwise. No PIN: `C_Login` succeeds and changes nothing.

mod consts;

use std::collections::BTreeMap;
use std::ffi::{c_uchar, c_ulong, c_void};
use std::sync::Mutex;

use basis::{DsaParameterSet, MlDsa, MlKem, ParameterSet};
use consts::*;
use zeroize::Zeroizing;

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
}

enum Operation {
    Sign { key: Handle, context: Vec<u8>, deterministic: bool },
    Verify { key: Handle, context: Vec<u8> },
}

#[derive(Default)]
struct Session {
    find: Option<Vec<Handle>>,
    operation: Option<Operation>,
}

#[derive(Default)]
struct State {
    sessions: BTreeMap<Handle, Session>,
    objects: BTreeMap<Handle, Object>,
    next: Handle,
}

impl State {
    fn handle(&mut self) -> Handle {
        self.next += 1;
        self.next
    }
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
struct Template(BTreeMap<c_ulong, Vec<u8>>);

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
            let bytes = if a.value.is_null() || a.value_len == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(a.value as *const u8, a.value_len as usize).to_vec()
            };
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
        self.0.get(&t).cloned().unwrap_or_default()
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
    *guard = Some(State::default());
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
            *info = SessionInfo { slot_id: SLOT, state: CKS_RW_PUBLIC_SESSION, flags: CKF_SERIAL_SESSION | CKF_RW_SESSION, device_error: 0 };
        }
        CKR_OK
    })
}

/// No PIN: logging in changes nothing.
#[no_mangle]
pub extern "C" fn basis_p11_Login(session: Handle, _user: c_ulong, _pin: *mut c_uchar, _pin_len: c_ulong) -> Rv {
    with_state(|s| if s.sessions.contains_key(&session) { CKR_OK } else { CKR_SESSION_HANDLE_INVALID })
}

#[no_mangle]
pub extern "C" fn basis_p11_Logout(session: Handle) -> Rv {
    with_state(|s| if s.sessions.contains_key(&session) { CKR_OK } else { CKR_SESSION_HANDLE_INVALID })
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
        let value = Zeroizing::new(t.bytes(CKA_VALUE));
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
        let h = s.handle();
        s.objects.insert(h, o);
        *object_out = h;
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn basis_p11_DestroyObject(session: Handle, object: Handle) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if s.objects.remove(&object).is_none() {
            return CKR_OBJECT_HANDLE_INVALID;
        }
        CKR_OK
    })
}

fn flag(b: bool) -> Vec<u8> {
    vec![u8::from(b)]
}

fn ul(v: c_ulong) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

/// An attribute's value, or the error for it alone.
fn attribute(o: &Object, t: c_ulong) -> Result<Vec<u8>, Rv> {
    Ok(match t {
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
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_GetAttributeValue(session: Handle, object: Handle, templ: *mut Attribute, count: c_ulong) -> Rv {
    with_state(|s| {
        if !s.sessions.contains_key(&session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        let Some(o) = s.objects.get(&object) else { return CKR_OBJECT_HANDLE_INVALID };
        if count > 0 && templ.is_null() {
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
        let found: Vec<Handle> = s
            .objects
            .iter()
            .filter(|(_, o)| t.0.iter().all(|(&ty, want)| attribute(o, ty).is_ok_and(|v| &v == want)))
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
        let (hp, hs) = (s.handle(), s.handle());
        s.objects.insert(hp, public);
        s.objects.insert(hs, private);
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
        match s.objects.get(&key) {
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
        sess.operation = Some(Operation::Sign { key, context, deterministic });
        CKR_OK
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_Sign(session: Handle, data: *mut c_uchar, data_len: c_ulong, signature: *mut c_uchar, signature_len: *mut c_ulong) -> Rv {
    with_state(|s| {
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        let Some(Operation::Sign { key, context, deterministic }) = &sess.operation else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let (key, context, deterministic) = (*key, context.clone(), *deterministic);
        let Some(o) = s.objects.get(&key) else {
            s.sessions.get_mut(&session).unwrap().operation = None;
            return CKR_KEY_HANDLE_INVALID;
        };
        let Kind::Dsa(set) = o.kind else { unreachable!() };
        if signature_len.is_null() || (data.is_null() && data_len > 0) {
            return CKR_ARGUMENTS_BAD;
        }
        // A query for the length leaves the operation active.
        if signature.is_null() {
            *signature_len = set.signature_len() as c_ulong;
            return CKR_OK;
        }
        if (*signature_len as usize) < set.signature_len() {
            *signature_len = set.signature_len() as c_ulong;
            return CKR_BUFFER_TOO_SMALL;
        }
        let m = if data_len == 0 { &[][..] } else { std::slice::from_raw_parts(data, data_len as usize) };
        let d = tri!(dsa(set));
        let sig = if deterministic { d.sign_deterministic(&o.value, m, &context) } else { d.sign(&o.value, m, &context) };
        s.sessions.get_mut(&session).unwrap().operation = None;
        match sig {
            Ok(sig) => give(&sig, signature, signature_len),
            Err(_) => CKR_FUNCTION_FAILED,
        }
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
        match s.objects.get(&key) {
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
        sess.operation = Some(Operation::Verify { key, context });
        CKR_OK
    })
}

/// # Safety
/// As PKCS#11 requires of its caller.
#[no_mangle]
pub unsafe extern "C" fn basis_p11_Verify(session: Handle, data: *mut c_uchar, data_len: c_ulong, signature: *mut c_uchar, signature_len: c_ulong) -> Rv {
    with_state(|s| {
        let Some(sess) = s.sessions.get_mut(&session) else { return CKR_SESSION_HANDLE_INVALID };
        let Some(Operation::Verify { key, context }) = sess.operation.take() else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let Some(o) = s.objects.get(&key) else { return CKR_KEY_HANDLE_INVALID };
        let Kind::Dsa(set) = o.kind else { unreachable!() };
        if (data.is_null() && data_len > 0) || signature.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if signature_len as usize != set.signature_len() {
            return CKR_SIGNATURE_LEN_RANGE;
        }
        let m = if data_len == 0 { &[][..] } else { std::slice::from_raw_parts(data, data_len as usize) };
        let sig = std::slice::from_raw_parts(signature, signature_len as usize);
        if tri!(dsa(set)).verify(&o.value, m, sig, &context) {
            CKR_OK
        } else {
            CKR_SIGNATURE_INVALID
        }
    })
}

// ------------------------------------------------------------- encapsulation

/// The new secret key object holding a shared secret.
fn secret(s: &mut State, session: Handle, t: &Template, value: &[u8]) -> Result<Handle, Rv> {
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
    let o = object(CKO_SECRET_KEY, Kind::Secret, Zeroizing::new(value.to_vec()), t, true, session)?;
    let h = s.handle();
    s.objects.insert(h, o);
    Ok(h)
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
        let (set, ek) = match s.objects.get(&public_key) {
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
        let h = tri!(secret(s, session, &t, &shared[..]));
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
        let (set, dk) = match s.objects.get(&private_key) {
            Some(o) if o.class == CKO_PRIVATE_KEY => match o.kind {
                Kind::Kem(set) if o.decapsulate => (set, Zeroizing::new(o.value.to_vec())),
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
        let h = tri!(secret(s, session, &t, &shared[..]));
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
unsafe fn ciphertext_length(raw: *mut c_ulong, _expected: usize) -> usize {
    let as_value = raw as usize;
    if as_value <= 1 << 16 {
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
        match getrandom::getrandom(buf) {
            Ok(()) => CKR_OK,
            Err(_) => CKR_FUNCTION_FAILED,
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
        }
    }
}
