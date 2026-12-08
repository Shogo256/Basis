# SPDX-License-Identifier: AGPL-3.0-only
"""The step from whole numbers to floating point, proved by Z3.

Lean proves the kernels' functions over the integers (formal/lean); the
kernels compute them in floating point, ML-DSA's in binary64 and ML-KEM's
in single precision. This proves, for every function of kernels/mldsa.rho
and kernels/mlkem.rho that works on scalars and for Compress and
Decompress, that IEEE 754 arithmetic (round to nearest even, ⌊ rounding
toward -∞) on every input in its range gives exactly the whole number the
same expression gives over the integers, ⌊A / 2^k⌋ being the floor of the
quotient: so every rounding the hardware could do is shown not to happen,
where the README argued it from bounds. ML-KEM's red24, which multiplies
by a rounded reciprocal of q and so is no whole-number expression, is
proved to give X mod q instead, and its callers take it as that.

Z3 builds every query and tries it first; one it has not settled in
--z3-timeout seconds goes, as SMT-LIB, to bitwuzla, whose floating-point
solver is the faster on adders and products (each line says which).

The expressions are read from the sources, not transcribed. Each check
is also run with its whole-number side one off (control), which must fail,
so that no proof holds because its range is empty.

    python3 formal/z3/exact.py [NAME ...] [--timeout SECONDS]

Six of the direct proofs no solver has finished (UNSETTLED, below): a run
reports them "open" and fails on anything else that is not proved, on any
counterexample, and on a solver that gives no verdict at all.

What is not proved: that the machine code rhoc makes does IEEE arithmetic
on these expressions (layer 3 tests that on every recorded call); the
gathers that wire the NTT's layers (`layer`, `ilayer`), and the folds over
whole rows (`◇`), whose values the whole-number bounds cover.
"""

import argparse
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

import z3

ROOT = pathlib.Path(__file__).resolve().parents[2]

# ------------------------------------------------------------------ parsing


def functions(path):
    """name -> (params, [(binding, expr)]) for each `name:{ ... }`."""
    text = re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S)
    out = {}
    for m in re.finditer(r"^(\w+):\{(.*?)\}\s*$", text, re.M | re.S):
        name, body = m.group(1), m.group(2).strip()
        lines = [l.strip() for l in body.split("\n") if l.strip()]
        if len(lines) == 1:
            params, expr = re.match(r"((?:[A-Z][A-Z0-9]*\s+)+)(.*)", lines[0]).groups()
            out[name] = (params.split(), [("=", expr)])
        else:
            params = lines[0].split()
            steps = []
            for l in lines[1:]:
                expr, bind = re.match(r"(.*)→\s*(\S+)$", l).groups()
                steps.append((bind, expr.strip()))
            out[name] = (params, steps)
    return out


TOKEN = re.compile(r"\s*(⌊|\(|\)|>=|<=|[<>×/+\-]|\d+\.\d+|[A-Za-z_][A-Za-z0-9_]*)")
BINARY = {"×", "/", "+", "-", ">=", "<=", ">", "<"}


def tokens(s):
    pos, out = 0, []
    s = s.strip()
    while pos < len(s):
        m = TOKEN.match(s, pos)
        if not m:
            raise SyntaxError(f"at {s[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def parse(s, fns):
    """An expression tree: ('num', v) | ('var', n) | ('op', o, a, b) |
    ('floor', a) | ('ind', a) | ('abs', a) | ('call', f, [args])."""
    toks = tokens(s)
    i = 0

    def atom():
        nonlocal i
        t = toks[i]
        i += 1
        if t == "(":
            e = expr()
            assert toks[i] == ")", toks[i:]
            i += 1
            return e
        if t == "⌊":
            return ("floor", atom())
        if t in ("ind", "abs"):
            return (t, atom())
        if re.fullmatch(r"\d+\.\d+", t):
            return ("num", t)
        if t in fns:
            args = []
            while i < len(toks) and toks[i] not in BINARY and toks[i] != ")":
                args.append(atom())
            assert len(args) == len(fns[t][0]), (t, args)
            return ("call", t, args)
        return ("var", t)

    def expr():
        nonlocal i
        a = atom()
        if i < len(toks) and toks[i] in BINARY:
            o = toks[i]
            i += 1
            b = atom()
            # The sources put every binary operation in its own parentheses.
            assert i >= len(toks) or toks[i] == ")", ("unparenthesised", s)
            return ("op", o, a, b)
        return a

    e = expr()
    assert i == len(toks), (s, toks[i:])
    return e

# ------------------------------------------------------------ two meanings


class Float:
    """IEEE 754 in the kernel's precision."""

    def __init__(self, sort):
        self.sort, self.rm = sort, z3.RNE()

    def num(self, t):
        return z3.FPVal(t, self.sort)

    def op(self, o, a, b):
        if o in ("×", "/", "+", "-"):
            return {"×": z3.fpMul, "/": z3.fpDiv, "+": z3.fpAdd, "-": z3.fpSub}[o](self.rm, a, b)
        return {">=": z3.fpGEQ, "<=": z3.fpLEQ, ">": z3.fpGT, "<": z3.fpLT}[o](a, b)

    def floor(self, a):
        return z3.fpRoundToIntegral(z3.RTN(), a)

    def ind(self, c):
        return z3.If(c, self.num("1.0"), self.num("0.0"))

    def abs(self, a):
        return z3.fpAbs(a)


class Whole:
    """The integers, as 128-bit two's complement: wide enough that nothing
    here overflows (every value is under 2^60). ⌊A / 2^k⌋ is the floor."""

    W = 128

    def num(self, t):
        whole, frac = t.split(".")
        if int(frac) != 0:
            raise ValueError(f"{t} is no whole number")
        return z3.BitVecVal(int(whole), self.W)

    def op(self, o, a, b):
        if o == "/":
            raise ValueError("a quotient outside ⌊⌋")
        return {"×": lambda: a * b, "+": lambda: a + b, "-": lambda: a - b,
                ">=": lambda: a >= b, "<=": lambda: a <= b, ">": lambda: a > b, "<": lambda: a < b}[o]()

    def floor(self, a, tree=None):
        raise AssertionError("floor is taken with its quotient")

    def ind(self, c):
        return z3.If(c, z3.BitVecVal(1, self.W), z3.BitVecVal(0, self.W))

    def abs(self, a):
        return z3.If(a < 0, -a, a)


def evaluate(tree, sem, env, fns, overrides):
    def ev(t):
        k = t[0]
        if k == "num":
            return sem.num(t[1])
        if k == "var":
            return env[t[1]]
        if k == "op":
            return sem.op(t[1], ev(t[2]), ev(t[3]))
        if k == "floor":
            if isinstance(sem, Whole):
                inner = t[1]
                if inner[0] != "op" or inner[1] != "/":
                    raise ValueError("⌊ of no quotient")
                d = int(inner[3][1].split(".")[0]) if inner[3][0] == "num" else None
                if d is None or d <= 0:
                    raise ValueError("⌊ of a quotient by no positive constant")
                a = ev(inner[2])
                if d & (d - 1) == 0:
                    return a >> (d.bit_length() - 1)   # arithmetic: the floor
                # The floor, for either sign (bvsdiv truncates toward 0).
                return z3.If(a >= 0, a / d, -((-a + (d - 1)) / d))
            return sem.floor(ev(t[1]))
        if k == "ind":
            return sem.ind(ev(t[1]))
        if k == "abs":
            return sem.abs(ev(t[1]))
        if k == "call":
            args = [ev(a) for a in t[2]]
            if t[1] in overrides.get(type(sem), {}):
                return overrides[type(sem)][t[1]](*args)
            return call(t[1], args, sem, fns, overrides)
        raise ValueError(t)
    return ev(tree)


def call(name, args, sem, fns, overrides):
    params, steps = fns[name]
    env = dict(zip(params, args))
    result = None
    for bind, expr in steps:
        v = evaluate(parse(expr, fns), sem, env, fns, overrides)
        if bind == "=":
            result = v
        else:
            env[bind] = v
    return result

# ------------------------------------------------------------------ bounds


def bounds(name, fns, ranges, overrides, contracts, timeout):
    """Every intermediate whole-number value of `name` over its inputs'
    ranges, by interval arithmetic: (largest magnitude met, the operations
    whose exactness is no matter of size, obligations not proved). Each
    value is carried both as an interval and as its whole-number
    expression; a call to a function with a proved range (`contracts`) is
    one value in that range, once Z3 has proved, over the integers and
    with everything known of the inputs, that its arguments lie in the
    function's domain. An overridden call is [0, its bound)."""
    import itertools
    import math
    widest, inexact, unproved = [0], [], []

    def note(lo, hi):
        widest[0] = max(widest[0], abs(lo), abs(hi))
        return (lo, hi)

    def iv(t, env, facts):
        k = t[0]
        if k == "num":
            whole, frac = t[1].split(".")
            if int(frac):
                inexact.append(t[1])
                return (float(t[1]), float(t[1])), None
            return note(int(whole), int(whole)), z3.BitVecVal(int(whole), Whole.W)
        if k == "var":
            return env[t[1]]
        if k == "op":
            (a, x), (b, y) = iv(t[2], env, facts), iv(t[3], env, facts)
            o = t[1]
            sym = None if x is None or y is None or o == "/" else Whole().op(o, x, y)
            if o in (">=", "<=", ">", "<"):
                yes = {">=": a[0] >= b[1], "<=": a[1] <= b[0], ">": a[0] > b[1], "<": a[1] < b[0]}[o]
                no = {">=": a[1] < b[0], "<=": a[0] > b[1], ">": a[1] <= b[0], "<": a[0] >= b[1]}[o]
                return ((1, 1) if yes else (0, 0) if no else (0, 1)), sym
            if o == "+":
                return note(a[0] + b[0], a[1] + b[1]), sym
            if o == "-":
                return note(a[0] - b[1], a[1] - b[0]), sym
            if o == "×":
                c = [a[0] * b[0], a[0] * b[1], a[1] * b[0], a[1] * b[1]]
                return note(min(c), max(c)), sym
            inexact.append("a quotient outside ⌊⌋")
            c = [a[0] / b[0], a[1] / b[0]]
            return (min(c), max(c)), None
        if k == "floor":
            inner = t[1]
            if not (inner[0] == "op" and inner[1] == "/" and inner[3][0] == "num"):
                # ⌊ of something else (red24's product by 1/q): no whole
                # number by size; proved on its own.
                a, _ = iv(inner, env, facts)
                inexact.append("⌊ of no quotient")
                return note(math.floor(a[0]), math.floor(a[1])), None
            d = float(inner[3][1])
            a, x = iv(inner[2], env, facts)
            out = note(math.floor(a[0] / d), math.floor(a[1] / d))
            if d == int(d) and int(d) & (int(d) - 1) == 0:
                return out, None if x is None else x >> (int(d).bit_length() - 1)
            inexact.append(f"⌊ / {inner[3][1]}")
            return out, None
        if k == "ind":
            (a, x) = iv(t[1], env, facts)
            return a, None if x is None else z3.If(x, z3.BitVecVal(1, Whole.W), z3.BitVecVal(0, Whole.W))
        if k == "abs":
            a, x = iv(t[1], env, facts)
            lo = 0 if a[0] <= 0 <= a[1] else min(abs(a[0]), abs(a[1]))
            return note(lo, max(abs(a[0]), abs(a[1]))), None if x is None else z3.If(x < 0, -x, x)
        if k == "call":
            args = [iv(a, env, facts) for a in t[2]]
            f = t[1]
            if f in overrides:
                x = args[0][1]
                return (0, overrides[f] - 1), None if x is None else z3.URem(x, overrides[f])
            if f in contracts:
                dom, out = contracts[f]
                syms = [x for _, x in args]
                for ((lo, hi), x), q in zip(args, fns[f][0]):
                    d = dom[q]
                    d = d if isinstance(d, tuple) else (min(d), max(d) + 1)
                    if d[0] <= lo and hi < d[1]:
                        continue
                    if x is None:
                        unproved.append(f"{f}'s {q}")
                        continue
                    # The interval does not show it: ask Z3, with all that is
                    # known of the inputs.
                    s = z3.SolverFor("QF_BV")
                    s.set("timeout", int(timeout * 1000))
                    s.add(*facts)
                    s.add(z3.Not(z3.And(x >= d[0], x < d[1])))
                    if s.check() != z3.unsat:
                        unproved.append(f"{f}'s {q}")
                sym = call(f, syms, Whole(), fns, {}) if all(x is not None for x in syms) else None
                return (out[0], out[1] - 1), sym
            return fn(f, args, facts)
        raise ValueError(t)

    def fn(f, args, facts):
        params, steps = fns[f]
        env = dict(zip(params, args))
        out = None
        for bind, expr in steps:
            v = iv(parse(expr, fns), env, facts)
            if bind == "=":
                out = v
            else:
                env[bind] = v
        return out

    # Each value of a small input (a half, a hint, a parity) on its own: the
    # comparisons on it are then decided.
    params = fns[name][0]
    choices = [[(v, v) for v in sorted(ranges[p])] if isinstance(ranges[p], set) else [(ranges[p][0], ranges[p][1] - 1)]
               for p in params]
    for combo in itertools.product(*choices):
        facts, args = [], []
        for p, (lo, hi) in zip(params, combo):
            x = z3.BitVec(p, Whole.W)
            facts += [x >= lo, x <= hi]
            args.append(((lo, hi), x))
        fn(name, args, facts)
    return widest[0], inexact, unproved


# ------------------------------------------------------- every input, IEEE


def f32_literal(t):
    """The single-precision number nearest the decimal `t`, ties to even
    (not by way of binary64, which could round twice)."""
    import numpy as np
    from fractions import Fraction
    want = Fraction(t)
    c = np.float32(float(t))
    best = None
    for v in (np.nextafter(c, np.float32(-np.inf)), c, np.nextafter(c, np.float32(np.inf))):
        d = abs(Fraction(float(v)) - want)
        if best is None or d < best[0] or (d == best[0] and int(v.view(np.uint32)) % 2 == 0):
            best = (d, v)
    return best[1]


def exhaustive(name, fns, var, n, whole):
    """For a one-input single-precision function: every input below n, in
    IEEE single precision (numpy's float32 operations round each result to
    nearest even, as the kernel's do), against `whole` over the integers.
    Returns the inputs that differ."""
    import numpy as np

    def ev(t, env):
        k = t[0]
        if k == "num":
            return f32_literal(t[1])
        if k == "var":
            return env[t[1]]
        if k == "op":
            a, b = ev(t[2], env), ev(t[3], env)
            return {"×": np.multiply, "/": np.divide, "+": np.add, "-": np.subtract,
                    ">=": np.greater_equal, "<=": np.less_equal, ">": np.greater, "<": np.less}[t[1]](a, b)
        if k == "floor":
            return np.floor(ev(t[1], env))
        if k == "ind":
            return np.where(ev(t[1], env), np.float32(1), np.float32(0))
        if k == "abs":
            return np.abs(ev(t[1], env))
        if k == "call":
            return fn(t[1], [ev(a, env) for a in t[2]])
        raise ValueError(t)

    def fn(f, args):
        params, steps = fns[f]
        env = dict(zip(params, args))
        out = None
        for bind, expr in steps:
            v = ev(parse(expr, fns), env)
            if bind == "=":
                out = v
            else:
                env[bind] = v
        return out

    x = np.arange(n, dtype=np.int64)
    got = fn(name, [x.astype(np.float32)])
    assert got.dtype == np.float32, got.dtype
    want = whole(x)
    return x[(got != np.floor(got)) | (got.astype(np.int64) != want)]


# ------------------------------------------------------------------ checks


def check(name, fns, sort, ranges, timeout, overrides=None, whole=None, control=False):
    """Prove that for every input in `ranges` (name -> (lo, hi) or a set),
    the float evaluation is a whole number equal to the whole-number one
    (or to `whole(inputs)` when given). Returns (verdict, seconds)."""
    overrides = overrides or {}
    s = z3.SolverFor("QF_FPBV")
    params = fns[name][0]
    bvs, fps = {}, {}
    for p in params:
        x = z3.BitVec(p, 64)
        r = ranges[p]
        if isinstance(r, tuple):
            s.add(z3.UGE(x, r[0]), z3.ULT(x, r[1]))
        else:
            s.add(z3.Or([x == v for v in r]))
        bvs[p] = z3.SignExt(Whole.W - 64, x)
        fps[p] = z3.fpSignedToFP(z3.RNE(), x, sort)
    f = call(name, [fps[p] for p in params], Float(sort), fns, overrides)
    w = whole([bvs[p] for p in params]) if whole else call(name, [bvs[p] for p in params], Whole(), fns, overrides)
    if control:
        w = w + 1
    integral = f == z3.fpRoundToIntegral(z3.RTZ(), f)
    s.add(z3.Not(z3.And(integral, z3.fpToSBV(z3.RTZ(), f, z3.BitVecSort(Whole.W)) == w)))
    return solve(s, timeout)


def solve(s, timeout):
    """(verdict, seconds, solver): Z3 for its share of the time, then
    bitwuzla on the same query."""
    t = time.time()
    # The query as SMT-LIB, taken before Z3 tries it: afterwards Z3 writes a
    # remainder by a constant as its own bvurem_i, which no other solver reads.
    query = "(set-logic QF_BVFP)\n" + "\n".join(l for l in s.to_smt2().splitlines() if not l.startswith("(set-logic"))
    s.set("timeout", int(min(timeout, SETTINGS["z3"]) * 1000))
    r = s.check()
    if r != z3.unknown or not shutil.which("bitwuzla"):
        verdict = "proved" if r == z3.unsat else "counterexample" if r == z3.sat else "unknown"
        return verdict, time.time() - t, "z3"
    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as f:
        f.write(query)
    try:
        done = subprocess.run(["bitwuzla", f.name], capture_output=True, text=True, timeout=timeout)
        out = done.stdout.strip()
        # Running out of time is "unknown"; a query bitwuzla cannot read is not.
        if out not in ("unsat", "sat", "unknown"):
            raise RuntimeError(f"bitwuzla gave no verdict (exit {done.returncode}): {(done.stderr or out).strip()[:300]}")
    except subprocess.TimeoutExpired:
        out = "unknown"
    finally:
        pathlib.Path(f.name).unlink()
    verdict = {"unsat": "proved", "sat": "counterexample"}.get(out, "unknown")
    return verdict, time.time() - t, "bitwuzla"


SETTINGS = {"z3": 60.0}

# The direct proofs no solver has finished: an hour of bitwuzla each, on
# eight cores, gave no answer (2026-12-04), while the same query one off
# gave its counterexample in about a minute. They are the whole butterflies
# and products, a reduction inside a reduction. What they would show is
# shown the other way: --bounds proves every value of each a whole number
# its format holds. A run tries them for --open-timeout seconds and reports
# them "open"; a counterexample to one of them fails the run like any other.
UNSETTLED = {
    ("ML-DSA", "red46"), ("ML-DSA", "butterfly"), ("ML-DSA", "ibutterfly"),
    ("ML-KEM", "butterfly"), ("ML-KEM", "ibutterfly"), ("ML-KEM", "bmul"),
}


DSA_Q, KEM_Q = 8380417, 3329

# The ranges of the reductions' whole-number values, taken at their calls
# by the bounds; each is proved below, over the integers alone.
CONTRACTS = {
    "ML-DSA": {"red_sub": (0, DSA_Q), "fold23": (0, (1 << 36) + (1 << 23)), "barrett39": (0, DSA_Q),
               "red27": (0, DSA_Q)},
    "ML-KEM": {"red_sub": (0, KEM_Q), "rfix": (0, KEM_Q)},
}


def prove_contract(name, fns, ranges, out, timeout):
    """That `name`'s whole-number value lies in [out) for every input in
    `ranges`: integers only, no floating point."""
    s = z3.SolverFor("QF_BV")
    s.set("timeout", int(timeout * 1000))
    args = []
    for p in fns[name][0]:
        x = z3.BitVec(p, 64)
        r = ranges[p]
        s.add(z3.UGE(x, r[0]), z3.ULT(x, r[1])) if isinstance(r, tuple) else s.add(z3.Or([x == v for v in r]))
        args.append(z3.SignExt(Whole.W - 64, x))
    w = call(name, args, Whole(), fns, {})
    s.add(z3.Not(z3.And(w >= out[0], w < out[1])))
    r = s.check()
    return "proved" if r == z3.unsat else "counterexample" if r == z3.sat else "unknown"
U = {0, 1}


def dsa_cases():
    q = (0, DSA_Q)
    return {
        "red_sub": {"X": (0, 2 * DSA_Q)},
        "fold23": {"X": (0, 1 << 46)},
        "barrett39": {"Y": (0, (1 << 36) + (1 << 23))},
        "red46": {"X": (0, 1 << 46)},
        "red27": {"X": (0, 1 << 27)},
        "combine": {"F": q, "FP": q, "T": q, "U": U},
        "butterfly": {"F": q, "FP": q, "Z": q, "U": U},
        "isum": {"F": q, "FP": q, "U": U},
        "ipick": {"R": q, "ZR": q, "U": U},
        "ibutterfly": {"F": q, "FP": q, "Z": q, "U": U},
        "p2r_high": {"R": q}, "p2r_low": {"R": q},
        "quot_88": {"R": q}, "high_88": {"R": q}, "low_88": {"R": q},
        "quot_32": {"R": q}, "high_32": {"R": q}, "low_32": {"R": q},
        "makehint_88": {"W": q, "C": q}, "makehint_32": {"W": q, "C": q},
        "usehint_88": {"H": U, "R": q}, "usehint_32": {"H": U, "R": q},
        "centred": {"X": q},
    }


def kem_cases():
    q = (0, KEM_Q)
    return {
        "red_sub": {"X": (0, 2 * KEM_Q)},
        "rfix": {"R": (0, 2 * KEM_Q)},
        "combine": {"F": q, "FP": q, "T": q, "U": U},
        "butterfly": {"F": q, "FP": q, "Z": q, "U": U},
        "isum": {"F": q, "FP": q, "U": U},
        "ipick": {"R": q, "ZR": q, "U": U},
        "ibutterfly": {"F": q, "FP": q, "Z": q, "U": U},
        "bsum": {"AB": q, "GAP": q, "ABP": q, "APB": q, "OD": U},
        "bmul": {"A": q, "AP": q, "B": q, "BP": q, "OD": U, "GM": q},
    }


def kem_extra(fns):
    """Compress and Decompress as kernels.py writes them, for every d."""
    sys.path.insert(0, str(ROOT))
    from basis import kernels as k
    extra = {}
    for d in (1, 4, 5, 10, 11):
        for kind, var, hi in (("compress", "X", KEM_Q), ("decompress", "Y", 1 << d)):
            lines = getattr(k, kind)(d, 1)[1:]
            steps = []
            for l in lines:
                expr, bind = re.match(r"\s*(.*)→\s*(\S+)$", l).groups()
                steps.append((bind, expr.strip()))
            name = f"{kind}_d{d}"
            fns[name] = ([var], steps)
            extra[name] = {var: (0, hi)}
    return extra


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("names", nargs="*")
    ap.add_argument("--timeout", type=float, default=1800)
    ap.add_argument("--z3-timeout", type=float, default=60)
    ap.add_argument("--open-timeout", type=float, default=600,
                    help="seconds for a proof recorded as unsettled (UNSETTLED)")
    ap.add_argument("--exhaustive", action="store_true",
                    help="ML-KEM's one-input functions on every input, in IEEE single precision")
    ap.add_argument("--bounds", action="store_true",
                    help="only bound every intermediate value from the source (no solver)")
    args = ap.parse_args()
    SETTINGS["z3"] = args.z3_timeout
    dsa = functions(ROOT / "kernels" / "mldsa.rho")
    kem = functions(ROOT / "kernels" / "mlkem.rho")
    # red24 is a single-precision product by a rounded 1/q: proved X mod q
    # by itself, and taken as that by its callers on both sides.
    kem_override = {Float: {}, Whole: {"red24": lambda x: z3.URem(x, KEM_Q)}}
    jobs = []
    for name, r in dsa_cases().items():
        jobs.append(("ML-DSA", name, dsa, z3.Float64(), r, {}, None))
    jobs.append(("ML-KEM", "red24", kem, z3.Float32(), {"X": (0, 1 << 24)}, {}, lambda xs: z3.URem(xs[0], KEM_Q)))
    for name, r in list(kem_cases().items()) + list(kem_extra(kem).items()):
        jobs.append(("ML-KEM", name, kem, z3.Float32(), r, kem_override, None))
    failed = unsettled = 0
    if args.exhaustive:
        q = KEM_Q
        cases = [("red24", "X", 1 << 24, lambda x: x % q)]
        for d in (1, 4, 5, 10, 11):
            cases.append((f"compress_d{d}", "X", q, lambda x, d=d: ((x * (1 << d) + q // 2) // q) % (1 << d)))
            cases.append((f"decompress_d{d}", "Y", 1 << d, lambda y, d=d: (q * y + (1 << (d - 1))) >> d))
        for name, var, n, whole in cases:
            if args.names and name not in args.names:
                continue
            t0 = time.time()
            bad = exhaustive(name, kem, var, n, whole)
            # The control: the same, one off.
            control = exhaustive(name, kem, var, n, lambda x, w=whole: w(x) + 1)
            ok = len(bad) == 0 and len(control) == n
            failed += not ok
            print(f"{'ok  ' if ok else 'FAIL'}  ML-KEM  {name:14} all {n} inputs in single precision: {len(bad)} differ "
                  f"({time.time() - t0:.1f} s); one off: {len(control)} differ")
        print(f"{failed} differ")
        return 1 if failed else 0
    if args.bounds:
        cases = {"ML-DSA": dsa_cases(), "ML-KEM": kem_cases()}
        sources = {"ML-DSA": dsa, "ML-KEM": kem}
        contracts = {}
        for std, table in CONTRACTS.items():
            contracts[std] = {}
            for name, out in table.items():
                verdict = prove_contract(name, sources[std], cases[std][name], out, args.timeout)
                ok = verdict == "proved"
                failed += not ok
                print(f"{'ok  ' if ok else 'FAIL'}  {std:7} {name:14} in [{out[0]}, {out[1]}) for every input: {verdict}")
                contracts[std][name] = (cases[std][name], out)
        for std, name, fns, sort, r, ov, whole in jobs:
            if args.names and name not in args.names:
                continue
            if whole is not None:
                print(f"--    {std:7} {name:14} no whole-number expression: proved X mod q by itself")
                continue
            limit = 53 if sort == z3.Float64() else 24
            own = {k: v for k, v in contracts[std].items() if k != name}
            widest, inexact, unproved = bounds(name, fns, r, {"red24": KEM_Q} if ov else {}, own, args.timeout)
            ok = widest < 2 ** limit and not unproved
            failed += not ok
            note = f"; not by size: {', '.join(sorted(set(inexact)))}" if inexact else ""
            note += f"; NOT SHOWN IN ITS DOMAIN: {', '.join(unproved)}" if unproved else ""
            print(f"{'ok  ' if ok else 'FAIL'}  {std:7} {name:14} every value under 2^{widest.bit_length()} "
                  f"(exact below 2^{limit}){note}")
        print(f"{failed} over")
        return 1 if failed else 0
    for std, name, fns, sort, r, ov, whole in jobs:
        if args.names and name not in args.names:
            continue
        limit = min(args.timeout, args.open_timeout) if (std, name) in UNSETTLED else args.timeout
        verdict, secs, by = check(name, fns, sort, r, limit, ov, whole)
        cverdict, csecs, cby = check(name, fns, sort, r, limit, ov, whole, control=True)
        ok = verdict == "proved" and cverdict == "counterexample"
        # Left open: no answer in the time, of a function recorded as such.
        # A counterexample is a failure whichever function it is of.
        left = not ok and verdict == "unknown" and (std, name) in UNSETTLED
        failed += not ok and not left
        unsettled += left
        print(f"{'ok  ' if ok else 'open' if left else 'FAIL'}  {std:7} {name:14} {verdict} by {by:8} in {secs:6.1f} s; "
              f"one off: {cverdict} in {csecs:.1f} s", flush=True)
    print(f"{failed} not proved" + (f"; {unsettled} left open, as recorded (UNSETTLED)" if unsettled else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
