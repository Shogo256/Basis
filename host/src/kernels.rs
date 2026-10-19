// SPDX-License-Identifier: AGPL-3.0-only
//! The compiled ρ kernels, called through their C ABI.
//!
//! The kernels build.rs compiled are linked into the crate, each under
//! symbols of its own (`rhodium_NAME_exec_spaces`, ...); `Kernels::load`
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
use std::ffi::{c_char, CStr};
use std::path::Path;

use crate::tables;

type Exec = unsafe extern "C" fn(*const *mut f64);
type Metadata = unsafe extern "C" fn() -> *const c_char;
type Zeroize = unsafe extern "C" fn();

/// A space the kernel takes from its caller.
enum Slot {
    /// A data input, by name, with its cells.
    Input(String, usize),
    /// A table, bound once at load.
    Table(*mut f64),
    Output(usize),
    /// An intermediate: null, the kernel's own.
    Own,
}

pub struct Kernel {
    name: String,
    exec: Exec,
    zeroize: Zeroize,
    slots: Vec<Slot>,
    /// None when the kernel is reentrant.
    lock: Option<std::sync::Mutex<()>>,
    // Kept last so the library outlives the function pointers above; None
    // when the kernel is linked in.
    _library: Option<libloading::Library>,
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
    fn load(path: &Path, tables: &BTreeMap<String, Box<[f64]>>) -> Result<Kernel, String> {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let fail = |what: String| format!("{}: {what}", path.display());
        // SAFETY: the library is a ρ kernel built by build.rs (or given by
        // the caller as one); loading it runs no initialiser of ours.
        let library = unsafe { libloading::Library::new(path) }.map_err(|e| fail(e.to_string()))?;
        let (exec, zeroize, metadata) = unsafe {
            let exec: Exec = *library.get::<Exec>(b"rho_kernel_exec_spaces\0").map_err(|e| fail(e.to_string()))?;
            let zeroize: Zeroize = *library.get::<Zeroize>(b"rho_kernel_zeroize\0").map_err(|e| fail(e.to_string()))?;
            let metadata: Metadata = *library.get::<Metadata>(b"rho_kernel_metadata\0").map_err(|e| fail(e.to_string()))?;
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
        tables: &BTreeMap<String, Box<[f64]>>,
    ) -> Result<Kernel, String> {
        let fail = |what: String| format!("{name}: {what}");
        // SAFETY: a ρ kernel's metadata is a static NUL-terminated string.
        let meta = unsafe { CStr::from_ptr(metadata()) }.to_string_lossy().to_string();
        let meta: serde_json::Value = serde_json::from_str(&meta).map_err(|e| fail(e.to_string()))?;
        if meta["precision"] != "f64" {
            return Err(fail("not a binary64 kernel".to_string()));
        }
        let reentrant = meta["reentrant"] == true;
        let mut slots = Vec::new();
        for space in meta["spaces"].as_array().ok_or_else(|| fail("no spaces".to_string()))? {
            let space_name = space["name"].as_str().unwrap_or_default().to_string();
            let cells: usize = space["shape"].as_array().into_iter().flatten().map(|d| d.as_u64().unwrap_or(0) as usize).product();
            let slot = match space["role"].as_str() {
                Some("output") => Slot::Output(cells),
                Some("input") => match tables.get(&space_name) {
                    Some(row) if row.len() == cells => Slot::Table(row.as_ptr() as *mut f64),
                    Some(_) => return Err(fail(format!("table {space_name} is not {cells} cells"))),
                    None => Slot::Input(space_name, cells),
                },
                _ => Slot::Own,
            };
            slots.push(slot);
        }
        let lock = (!reentrant).then(|| std::sync::Mutex::new(()));
        Ok(Kernel { name, exec, zeroize, slots, lock, _library: None })
    }

    /// Run the kernel on its data inputs, by name, into `out`.
    pub fn call(&self, inputs: &[(&str, &[f64])], out: &mut [f64]) {
        let mut table: Vec<*mut f64> = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            table.push(match slot {
                Slot::Input(name, cells) => {
                    let given = inputs
                        .iter()
                        .find(|(n, _)| n == name)
                        .unwrap_or_else(|| panic!("{}: no input {name}", self.name))
                        .1;
                    assert_eq!(given.len(), *cells, "{}: {name} has {} cells, the kernel wants {cells}", self.name, given.len());
                    given.as_ptr() as *mut f64
                }
                Slot::Table(ptr) => *ptr,
                Slot::Output(cells) => {
                    assert_eq!(out.len(), *cells, "{}: OUTPUT has {} cells, the kernel writes {cells}", self.name, out.len());
                    out.as_mut_ptr()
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

    /// `rho_kernel_zeroize`: overwrite the stack the kernel's calls used,
    /// from the depth this call runs at.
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
    // ML-KEM's and ML-DSA's, which use the same names for other values.
    _tables: [BTreeMap<String, Box<[f64]>>; 2],
}

impl Kernels {
    /// Load every `NAME.so` in `dir`; a kernel whose name starts `dsa_` is
    /// ML-DSA's and reads ML-DSA's tables, any other ML-KEM's.
    pub fn load(dir: &Path) -> Result<Kernels, String> {
        let tables = Kernels::tables();
        let mut kernels = BTreeMap::new();
        let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.extension().is_some_and(|e| e == "so") {
                let dsa = path.file_stem().is_some_and(|s| s.to_string_lossy().starts_with("dsa_"));
                let kernel = Kernel::load(&path, &tables[usize::from(dsa)])?;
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
                Kernel::bind(linked.name.to_string(), linked.exec, linked.metadata, linked.zeroize, &tables[usize::from(dsa)])?;
            kernels.insert(kernel.name.clone(), kernel);
        }
        Ok(Kernels { kernels, _tables: tables })
    }

    /// ML-KEM's tables, then ML-DSA's.
    fn tables() -> [BTreeMap<String, Box<[f64]>>; 2] {
        let boxed = |rows: BTreeMap<String, Vec<f64>>| -> BTreeMap<String, Box<[f64]>> {
            rows.into_iter().map(|(name, row)| (name, row.into_boxed_slice())).collect()
        };
        [boxed(tables::rows()), boxed(tables::dsa_rows())]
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
