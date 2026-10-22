# SPDX-License-Identifier: AGPL-3.0-only
"""The ρ kernels: generated per shape, compiled by rhoc, called by the host.

Every kernel is kernels/mlkem.rho (the functions) followed by a block of
declarations and calls written here. The generated source is the one source:
the native kernel, the JAX module and the circuit are all made from it.

A kernel is called through `rho_kernel_exec_spaces` with one pointer per
space, in the order its metadata lists them. Inputs and tables are passed;
OUTPUT is allocated here; intermediates are left to the kernel.
"""

import ctypes
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess

import numpy as np

from .tables import ROWS

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFINITIONS = ROOT / "kernels" / "mlkem.rho"
BUILD = pathlib.Path(os.environ.get("BASIS_BUILD", ROOT / "build"))

# The flags every kernel is compiled with. One thread: a sweep is at most
# 4 x 4 x 256 cells, far under the grain at which splitting pays.
RHOC_FLAGS = ["--threads", "1"]
# ML-KEM's kernels are single precision (see kernels/mlkem.rho); a kernel
# of another family, given by its text, is binary64.
F32_FLAGS = ["--f32"]


def rhoc():
    """$RHOC, else `rhoc` on the path, else the ρ checkout beside this one."""
    found = os.environ.get("RHOC") or shutil.which("rhoc")
    if found:
        return found
    for name in ("ρ_Lang", "Rho_Lang"):
        sibling = ROOT.parent / name / "target" / "release" / "rhoc"
        if sibling.exists():
            return str(sibling)
    raise FileNotFoundError("rhoc not found: set RHOC, or build Rho_Lang next to this checkout")


# --- the programs -------------------------------------------------------------

def _declare(name, *shape):
    return f"    {name}:◯ □ {' '.join(str(d) for d in shape)}"


def _layer_rows(*tables):
    """Each layer's row of the tables, one 1 x 256 space apiece (see ROWS);
    a row stretches over the k polynomials."""
    return [_declare(f"{t}{l}", 1, 256) for t in tables for l in range(7)]


def ntt(k):
    lines = [_declare("F", k, 256)] + _layer_rows("ZETA", "PARTNER", "UPPER")
    src = "F"
    for l in range(7):
        dst = "=" if l == 6 else f"F{l + 1}"
        lines.append(f"    (layer {src} ZETA{l} PARTNER{l} UPPER{l}) → {dst}")
        src = dst
    return lines


def intt(k):
    # Inverse layer l runs len = 2 << l, which is forward layer 6 - l: its
    # wiring is that row of PARTNER and UPPER, its ζ row l of IZETA.
    lines = [_declare("F", k, 256)] + _layer_rows("IZETA", "PARTNER", "UPPER")
    src = "F"
    for l in range(7):
        dst = f"G{l + 1}"
        lines.append(f"    (ilayer {src} IZETA{l} PARTNER{6 - l} UPPER{6 - l}) → {dst}")
        src = dst
    lines.append("    (red24 (G7 × 3303.0)) → =")
    return lines


def _pair_tables():
    return [_declare(t, 1, 256) for t in ("PAIR", "ODD", "GAMMA")]


def _partner(space, rows=None):
    """The partner of each cell in its pair (2i, 2i+1), read by ⌷ at a
    position built from ⍳ and PAIR only."""
    if rows is None:
        return f"((((⍳0 {space}) × 256.0) + PAIR) ⌷ {space})"
    return f"(((((⍳0 {space}) × {rows * 256}.0) + ((⍳1 {space}) × 256.0)) + (□0 PAIR)) ⌷ {space})"


def basemul(k):
    return [_declare("A", k, 256), _declare("B", k, 256)] + _pair_tables() + [
        f"    {_partner('A')} → AP",
        f"    {_partner('B')} → BP",
        "    (bmul A AP B BP ODD GAMMA) → =",
    ]


def matvec(k):
    # OUTPUT[i] = Σ_j A[i][j] ∘ S[j] + E[i]: the product over A's inner axis
    # against S lifted along A's outer one, then a fold of k values < q.
    return [_declare("A", k, k, 256), _declare("S", k, 256), _declare("E", k, 256)] + _pair_tables() + [
        f"    {_partner('S')} → SP",
        f"    {_partner('A', k)} → AP",
        "    (bmul A AP (□0 S) (□0 SP) (□0 ODD) (□0 GAMMA)) → P",
        "    (red24 (◇+1 P)) → T",
        "    (red_sub (T + E)) → =",
    ]


def inner(k):
    # OUTPUT = Σ_i T[i] ∘ R[i] + E, one polynomial.
    return [_declare("T", k, 256), _declare("R", k, 256), _declare("E", 1, 256)] + _pair_tables() + [
        f"    {_partner('T')} → TP",
        f"    {_partner('R')} → RP",
        "    (bmul T TP R RP ODD GAMMA) → P",
        "    (red24 (□0 (◇+0 P))) → S",
        "    (red_sub (S + E)) → =",
    ]


def compress(d, rows):
    # ⌊(2^d x + ⌊q/2⌋) / q⌋ mod 2^d. q is odd, so 2^d x / q is never a half
    # and the floor of the shifted quotient is the rounding FIPS 203 asks for.
    # The dividend is under 2^11 q + 1664 < 2^23, exact in f64; the
    # division is by a constant, a magic multiplier in the circuit.
    m = 1 << d
    return [_declare("X", rows, 256),
            f"    (⌊(((X × {m}.0) + 1664.0) / 3329.0)) → C",
            f"    (C - ((⌊(C / {m}.0)) × {m}.0)) → ="]


def decompress(d, rows):
    # ⌊(q y + 2^(d-1)) / 2^d⌋: a division by a power of two, a shift.
    return [_declare("Y", rows, 256),
            f"    (⌊(((Y × 3329.0) + {1 << (d - 1)}.0) / {1 << d}.0)) → ="]


def add(rows):
    return [_declare("A", rows, 256), _declare("B", rows, 256), "    (red_sub (A + B)) → ="]


def sub(rows):
    return [_declare("A", rows, 256), _declare("B", rows, 256), "    (red_sub ((A - B) + 3329.0)) → ="]


def catalogue():
    """Every kernel the three parameter sets use, by name."""
    progs = {}
    for k in (2, 3, 4):
        progs[f"ntt_k{k}"] = ntt(k)
        progs[f"intt_k{k}"] = intt(k)
        progs[f"basemul_k{k}"] = basemul(k)
        progs[f"matvec_k{k}"] = matvec(k)
        progs[f"inner_k{k}"] = inner(k)
        progs[f"add_k{k}"] = add(k)
    progs["intt_k1"] = intt(1)
    progs["add_k1"] = add(1)
    progs["sub_k1"] = sub(1)
    # u is compressed to du bits (k rows), v to dv bits and the message to
    # one bit (a row each); decompression mirrors it.
    for d, rows in ((10, 2), (10, 3), (11, 4), (4, 1), (5, 1), (1, 1)):
        progs[f"compress_d{d}_k{rows}"] = compress(d, rows)
        progs[f"decompress_d{d}_k{rows}"] = decompress(d, rows)
    return progs


def source(name):
    body = catalogue()[name]
    return DEFINITIONS.read_text(encoding="utf-8") + "{\n" + "\n".join(body) + "\n}\n"


# --- compiling and calling -----------------------------------------------------

def _stamp():
    path = rhoc()
    st = os.stat(path)
    return f"{path}:{st.st_size}:{st.st_mtime_ns}"


# A circuit's source: red24 as red24_int, whole numbers only (see
# kernels/mlkem.rho); the kernels' own red24 multiplies by 1/q.
CIRCUIT_RED24 = "red24:{ X (red24_int X) }"


def circuit_text(text):
    """A kernel source with its red24 made red24_int, for a circuit."""
    made, count = re.subn(r"^red24:\{.*\}$", CIRCUIT_RED24, text, flags=re.M)
    if count != 1:
        raise ValueError("no single definition of red24 to replace")
    return made


def circuit_source(name):
    return circuit_text(source(name))


def build(name, extra=(), text=None):
    """Write the kernel's source and compile it; returns (rho path, so path).
    The .so is named for a hash of the source, the flags and the compiler, so
    a change makes a new file and dlopen never returns a stale one. `text`
    is the source of a kernel of another family (dsa_kernels.py); by
    default it is this module's."""
    own = text is None
    if own:
        text = source(name)
    flags = RHOC_FLAGS + (F32_FLAGS if own else []) + list(extra)
    key = hashlib.sha256("\0".join([text, " ".join(flags), _stamp()]).encode()).hexdigest()[:16]
    BUILD.mkdir(parents=True, exist_ok=True)
    rho = BUILD / f"{name}.rho"
    so = BUILD / f"{name}-{key}.so"
    if not rho.exists() or rho.read_text(encoding="utf-8") != text:
        rho.write_text(text, encoding="utf-8")
    if not so.exists():
        out = subprocess.run([rhoc(), str(rho), "-o", str(so), *flags], capture_output=True, text=True)
        if out.returncode != 0 or not so.exists():
            raise RuntimeError(f"rhoc failed on {name}:\n{out.stdout}\n{out.stderr}")
    return rho, so


class Kernel:
    """One compiled kernel. Call it with its data inputs by name; the tables
    are bound once, here. Returns OUTPUT, shaped."""

    def __init__(self, name, text=None, rows=None, extra=()):
        self.name = name
        self.rho, self.so = build(name, extra, text=text)
        rows = ROWS if rows is None else rows
        self.lib = ctypes.CDLL(str(self.so))
        self.lib.rho_kernel_metadata.restype = ctypes.c_char_p
        self.lib.rho_kernel_exec_spaces.argtypes = [ctypes.c_void_p]
        self.lib.rho_kernel_exec_spaces.restype = None
        meta = json.loads(self.lib.rho_kernel_metadata())
        # The kernel's precision: its buffers are of that type; what a call
        # returns is binary64 either way, every value a whole number.
        self.dtype = np.float32 if meta["precision"] == "f32" else np.float64
        self.spaces = [(s["name"], tuple(s["shape"]), s["role"]) for s in meta["spaces"]]
        self.output_shape = next(shape for n, shape, _ in self.spaces if n == "OUTPUT")
        # The pointer table is made once: tables bound, intermediates left
        # null (the kernel's own); a call fills in its data and OUTPUT.
        self._table = (ctypes.c_void_p * len(self.spaces))()
        self._tables = []
        self.inputs = {}
        for i, (name, shape, role) in enumerate(self.spaces):
            if name == "OUTPUT":
                self._out = i
            elif role == "input" and name in rows:
                buf = np.ascontiguousarray(rows[name], dtype=self.dtype)
                self._tables.append(buf)
                self._table[i] = buf.ctypes.data
            elif role == "input":
                self.inputs[name] = (i, int(np.prod(shape)))

    def __call__(self, **given):
        keep = []
        for name, (i, cells) in self.inputs.items():
            buf = np.ascontiguousarray(given[name], dtype=self.dtype)
            if buf.size != cells:
                raise ValueError(f"{self.name}: {name} has {buf.size} cells, the kernel wants {cells}")
            keep.append(buf)
            self._table[i] = buf.ctypes.data
        out = np.empty(self.output_shape, dtype=self.dtype)
        self._table[self._out] = out.ctypes.data
        self.lib.rho_kernel_exec_spaces(self._table)
        return out.astype(np.float64)

    def zeroize(self):
        """rho_kernel_zeroize: overwrite the scratch the kernel keeps and the
        stack its calls used. Called from here, through ctypes, it reaches
        the depth the calls ran at."""
        self.lib.rho_kernel_zeroize()


_loaded = {}


def kernel(name):
    if name not in _loaded:
        _loaded[name] = Kernel(name)
    return _loaded[name]


def zeroize():
    """Overwrite what every kernel loaded in this process left behind."""
    for k in _loaded.values():
        k.zeroize()
