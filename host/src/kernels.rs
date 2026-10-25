// SPDX-License-Identifier: AGPL-3.0-only
//! The compiled ρ kernels, called through their C ABI.
//!
//! The kernels build.rs compiled are linked into the crate, each under
//! symbols of its own (`basis_NAME_exec_spaces`, ...); `Kernels::load`
//! takes others from shared libraries instead. A kernel exports
//! `rho_kernel_exec_spaces` (or so prefixed), which
//! takes one pointer per space in the order `rho_kernel_metadata` lists
//! them: the inputs and the tables, OUTPUT, and null for each intermediate,
//! which the kernel then keeps on its own stack. build.rs checked that no
//! kernel keeps scratch between calls, so nothing a call computed outlives
//! it but on the stack, which `rho_kernel_zeroize` overwrites.
//!
//! A kernel whose metadata says `"reentrant": true` keeps its table of
//! pointers and its partial results on the call's stack, so calls at once
//! from several threads are each their own. One that does not say so (an
//! older rhoc, or a kernel that keeps scratch between calls) is called
//! under a lock of its own.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr};
use std::path::Path;

use crate::tables;

type Exec = unsafe extern "C" fn(*const *mut c_void);
type Metadata = unsafe extern "C" fn() -> *const c_char;
type Zeroize = unsafe extern "C" fn();

/// A space the kernel takes from its caller.
enum Slot {
    /// A data input, by name, with its cells.
    Input(String, usize),
    /// A table, bound once at load, at the kernel's precision.
    Table(*mut c_void),
    Output(usize),
    /// An intermediate: null, the kernel's own.
    Own,
}

pub struct Kernel {
    name: String,
    exec: Exec,
    zeroize: Zeroize,
    slots: Vec<Slot>,
    /// Single precision (ML-KEM's kernels, see kernels/mlkem.rho): inputs
    /// are converted to f32 for the call and OUTPUT back, every value a
    /// whole number under 2^24, so nothing is lost either way.
    single: bool,
    /// None when the kernel is reentrant.
    lock: Option<std::sync::Mutex<()>>,
    // Kept last so the library outlives the function pointers above; None
    // when the kernel is linked in.
    _library: Option<Library>,
}

/// A shared library opened with the C library's dlopen, closed when dropped.
struct Library(*mut c_void);

#[link(name = "dl")]
extern "C" {
    fn dlopen(filename: *const std::ffi::c_char, flag: std::ffi::c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const std::ffi::c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> std::ffi::c_int;
    fn dlerror() -> *const std::ffi::c_char;
}

const RTLD_NOW: std::ffi::c_int = 2;

fn dl_error() -> String {
    // SAFETY: dlerror's string is valid until the next dl call on this
    // thread; it is copied at once.
    let e = unsafe { dlerror() };
    if e.is_null() {
        "unknown dlopen error".to_string()
    } else {
        unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
    }
}

impl Library {
    fn open(path: &Path) -> Result<Library, String> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        // SAFETY: a NUL-terminated path; loading runs no initialiser of ours.
        let h = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
        if h.is_null() {
            Err(dl_error())
        } else {
            Ok(Library(h))
        }
    }

    /// The address of `symbol` (NUL-terminated).
    fn symbol(&self, symbol: &[u8]) -> Result<*mut c_void, String> {
        // SAFETY: an open handle and a NUL-terminated name.
        let s = unsafe { dlsym(self.0, symbol.as_ptr() as *const std::ffi::c_char) };
        if s.is_null() {
            Err(dl_error())
        } else {
            Ok(s)
        }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the handle dlopen gave, closed once.
        unsafe { dlclose(self.0) };
    }
}

/// A kernel linked into the crate.
struct Linked {
    name: &'static str,
    exec: Exec,
    metadata: Metadata,
    zeroize: Zeroize,
}

include!(concat!(env!("OUT_DIR"), "/kernels.rs"));

// The function pointers are into the crate or a library this struct
// owns; the table pointers are into `Kernels::tables`, which is never
// written after load and lives as long as every kernel; a call of a kernel that is not
// reentrant holds the kernel's lock.
unsafe impl Send for Kernel {}
unsafe impl Sync for Kernel {}

impl Kernel {
    fn load(path: &Path, tables: (&Rows<f64>, &Rows<f32>)) -> Result<Kernel, String> {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let fail = |what: String| format!("{}: {what}", path.display());
        // SAFETY: the library is a ρ kernel built by build.rs (or given by
        // the caller as one); loading it runs no initialiser of ours.
        let library = Library::open(path).map_err(fail)?;
        // SAFETY: a ρ kernel's three entry points have these signatures.
        let (exec, zeroize, metadata) = unsafe {
            let exec: Exec = std::mem::transmute(library.symbol(b"rho_kernel_exec_spaces\0").map_err(fail)?);
            let zeroize: Zeroize = std::mem::transmute(library.symbol(b"rho_kernel_zeroize\0").map_err(fail)?);
            let metadata: Metadata = std::mem::transmute(library.symbol(b"rho_kernel_metadata\0").map_err(fail)?);
            (exec, zeroize, metadata)
        };
        let mut kernel = Kernel::bind(name, exec, metadata, zeroize, tables).map_err(fail)?;
        kernel._library = Some(library);
        Ok(kernel)
    }

    /// A kernel from its three entry points, its spaces read from its
    /// metadata and its tables bound.
    fn bind(
        name: String,
        exec: Exec,
        metadata: Metadata,
        zeroize: Zeroize,
        tables: (&Rows<f64>, &Rows<f32>),
    ) -> Result<Kernel, String> {
        let fail = |what: String| format!("{name}: {what}");
        // SAFETY: a ρ kernel's metadata is a static NUL-terminated string.
        let meta = unsafe { CStr::from_ptr(metadata()) }.to_string_lossy().to_string();
        let meta = crate::json::parse(&meta).map_err(fail)?;
        let single = match meta.get("precision").as_str() {
            Some("f64") => false,
            Some("f32") => true,
            _ => return Err(fail("neither binary64 nor single precision".to_string())),
        };
        let reentrant = meta.get("reentrant").as_bool() == Some(true);
        let mut slots = Vec::new();
        for space in meta.get("spaces").as_array().ok_or_else(|| fail("no spaces".to_string()))? {
            let space_name = space.get("name").as_str().unwrap_or_default().to_string();
            let cells: usize = space.get("shape").as_array().into_iter().flatten().map(|d| d.as_u64().unwrap_or(0) as usize).product();
            let slot = match space.get("role").as_str() {
                Some("output") => Slot::Output(cells),
                Some("input") => match (tables.0.get(&space_name), tables.1.get(&space_name)) {
                    (Some(row), Some(row32)) if row.len() == cells => Slot::Table(if single {
                        row32.as_ptr() as *mut c_void
                    } else {
                        row.as_ptr() as *mut c_void
                    }),
                    (Some(_), _) => return Err(fail(format!("table {space_name} is not {cells} cells"))),
                    _ => Slot::Input(space_name, cells),
                },
                _ => Slot::Own,
            };
            slots.push(slot);
        }
        let lock = (!reentrant).then(|| std::sync::Mutex::new(()));
        Ok(Kernel { name, exec, zeroize, slots, single, lock, _library: None })
    }

    /// Run the kernel on its data inputs, by name, into `out`.
    pub fn call(&self, inputs: &[(&str, &[f64])], out: &mut [f64]) {
        if self.single {
            return SINGLES.with(|s| self.call_single(&mut s.borrow_mut(), inputs, out));
        }
        let mut table: Vec<*mut c_void> = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            table.push(match slot {
                Slot::Input(name, cells) => {
                    let given = inputs
                        .iter()
                        .find(|(n, _)| n == name)
                        .unwrap_or_else(|| panic!("{}: no input {name}", self.name))
                        .1;
                    assert_eq!(given.len(), *cells, "{}: {name} has {} cells, the kernel wants {cells}", self.name, given.len());
                    given.as_ptr() as *mut c_void
                }
                Slot::Table(ptr) => *ptr,
                Slot::Output(cells) => {
                    assert_eq!(out.len(), *cells, "{}: OUTPUT has {} cells, the kernel writes {cells}", self.name, out.len());
                    out.as_mut_ptr() as *mut c_void
                }
                Slot::Own => std::ptr::null_mut(),
            });
        }
        // A panic elsewhere cannot leave the kernel half run: the lock
        // guards no data of ours, so a poisoned one is taken as it is.
        let _held = self.lock.as_ref().map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        // SAFETY: every pointer is to a buffer of the cells the kernel's
        // metadata gives for that space, checked above; inputs are read,
        // OUTPUT written, nothing is kept after the call returns, and the
        // kernel is reentrant or no other call of it runs meanwhile.
        unsafe { (self.exec)(table.as_ptr()) }
    }

    /// A single-precision kernel's call: the inputs converted into this
    /// thread's scratch, OUTPUT converted back, the scratch wiped after (it
    /// held secrets as the f64 buffers do). The scratch is kept for the
    /// thread's next call, so nothing is allocated, and wiped by one memset
    /// the compiler may not drop, where element-by-element volatile writes
    /// took 49 us of a Decaps.
    fn call_single(&self, scratch: &mut Vec<f32>, inputs: &[(&str, &[f64])], out: &mut [f64]) {
        let mut offsets = Vec::with_capacity(self.slots.len());
        let mut total = 0usize;
        for slot in &self.slots {
            let cells = match slot {
                Slot::Input(_, cells) | Slot::Output(cells) => *cells,
                _ => 0,
            };
            offsets.push(total);
            total += cells;
        }
        if scratch.len() < total {
            scratch.resize(total, 0.0);
        }
        let base = scratch.as_mut_ptr();
        // Wiped however the call ends, a failed check of a length included.
        let _wipe = WipeOnDrop(base, total);
        let mut table: Vec<*mut c_void> = Vec::with_capacity(self.slots.len());
        for (slot, &at) in self.slots.iter().zip(&offsets) {
            table.push(match slot {
                Slot::Input(name, cells) => {
                    let given = inputs
                        .iter()
                        .find(|(n, _)| n == name)
                        .unwrap_or_else(|| panic!("{}: no input {name}", self.name))
                        .1;
                    assert_eq!(given.len(), *cells, "{}: {name} has {} cells, the kernel wants {cells}", self.name, given.len());
                    for (d, &v) in scratch[at..at + cells].iter_mut().zip(given) {
                        *d = v as f32;
                    }
                    unsafe { base.add(at) as *mut c_void }
                }
                Slot::Table(ptr) => *ptr,
                Slot::Output(cells) => {
                    assert_eq!(out.len(), *cells, "{}: OUTPUT has {} cells, the kernel writes {cells}", self.name, out.len());
                    unsafe { base.add(at) as *mut c_void }
                }
                Slot::Own => std::ptr::null_mut(),
            });
        }
        let _held = self.lock.as_ref().map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        // SAFETY: as in `call`, the pointers into this thread's scratch at
        // disjoint offsets of the cells the metadata gives.
        unsafe { (self.exec)(table.as_ptr()) }
        for (slot, &at) in self.slots.iter().zip(&offsets) {
            if let Slot::Output(cells) = slot {
                for (o, &v) in out.iter_mut().zip(&scratch[at..at + cells]) {
                    *o = v as f64;
                }
            }
        }
    }

    /// `rho_kernel_zeroize`: overwrite the stack the kernel's calls used,
    /// from the depth this call runs at, on the calling thread's stack.
    pub fn zeroize(&self) {
        let _held = self.lock.as_ref().map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        unsafe { (self.zeroize)() }
    }

    /// Whether calls at once run at once (the kernel is reentrant).
    pub fn reentrant(&self) -> bool {
        self.lock.is_none()
    }
}

/// Every kernel in a directory, with the tables they read.
pub struct Kernels {
    kernels: BTreeMap<String, Kernel>,
    // Read through the kernels' table pointers; never written after load.
    // ML-KEM's and ML-DSA's, which use the same names for other values,
    // each in both precisions.
    _tables: Tables,
}

type Rows<T> = BTreeMap<String, Box<[T]>>;

thread_local! {
    /// Each thread's scratch for single-precision calls.
    static SINGLES: std::cell::RefCell<Vec<f32>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Every table row, binary64 and single precision, ML-KEM's then ML-DSA's.
struct Tables {
    f64: [Rows<f64>; 2],
    f32: [Rows<f32>; 2],
}

/// A single-precision scratch, zeroed when dropped.
struct WipeOnDrop(*mut f32, usize);

impl Drop for WipeOnDrop {
    fn drop(&mut self) {
        // SAFETY: the scratch call_single holds, `self.1` cells long, still
        // alive; the fence keeps the writes from being dropped as dead
        // before the next use.
        unsafe { std::ptr::write_bytes(self.0, 0, self.1) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Tables {
    fn of(&self, dsa: bool) -> (&Rows<f64>, &Rows<f32>) {
        (&self.f64[usize::from(dsa)], &self.f32[usize::from(dsa)])
    }
}

impl Kernels {
    /// Load every `NAME.so` in `dir`; a kernel whose name starts `dsa_` is
    /// ML-DSA's and reads ML-DSA's tables, any other ML-KEM's.
    ///
    /// # Safety
    /// Loading a shared library runs its code, and each kernel is called
    /// with buffers sized by the metadata it carries: every `.so` in `dir`
    /// must be a kernel rhoc compiled from Basis's programs.
    pub unsafe fn load(dir: &Path) -> Result<Kernels, String> {
        let tables = Kernels::tables();
        let mut kernels = BTreeMap::new();
        let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.extension().is_some_and(|e| e == "so") {
                let dsa = path.file_stem().is_some_and(|s| s.to_string_lossy().starts_with("dsa_"));
                let kernel = Kernel::load(&path, tables.of(dsa))?;
                kernels.insert(kernel.name.clone(), kernel);
            }
        }
        Ok(Kernels { kernels, _tables: tables })
    }

    /// The kernels build.rs compiled and linked into this crate.
    pub fn bundled() -> Result<Kernels, String> {
        let tables = Kernels::tables();
        let mut kernels = BTreeMap::new();
        for linked in LINKED {
            let dsa = linked.name.starts_with("dsa_");
            let kernel =
                Kernel::bind(linked.name.to_string(), linked.exec, linked.metadata, linked.zeroize, tables.of(dsa))?;
            kernels.insert(kernel.name.clone(), kernel);
        }
        Ok(Kernels { kernels, _tables: tables })
    }

    /// ML-KEM's tables, then ML-DSA's, in both precisions.
    fn tables() -> Tables {
        let boxed = |rows: &BTreeMap<String, Vec<f64>>| -> Rows<f64> {
            rows.iter().map(|(name, row)| (name.clone(), row.clone().into_boxed_slice())).collect()
        };
        let single = |rows: &BTreeMap<String, Vec<f64>>| -> Rows<f32> {
            rows.iter().map(|(name, row)| (name.clone(), row.iter().map(|&v| v as f32).collect())).collect()
        };
        let (kem, dsa) = (tables::rows(), tables::dsa_rows());
        Tables { f64: [boxed(&kem), boxed(&dsa)], f32: [single(&kem), single(&dsa)] }
    }

    pub fn get(&self, name: &str) -> &Kernel {
        self.kernels.get(name).unwrap_or_else(|| panic!("no kernel {name}"))
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.kernels.keys().map(String::as_str)
    }

    /// Overwrite the stack every kernel's calls used.
    pub fn zeroize(&self) {
        for kernel in self.kernels.values() {
            kernel.zeroize();
        }
    }
}
