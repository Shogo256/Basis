# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 4 of the spec (§9): the circuits of the arithmetic, proved.

Each function of kernels/mlkem.rho that does arithmetic mod q is compiled to
a circuit of one cell (`rhoc --emit-sv --fixed 64.0`) and wrapped in a
property: for every input in range, the cell that comes out is what the
function means, written independently with SystemVerilog's `%` on 64-bit
integers — and it does come out. sby proves it by bounded model checking
with bitwuzla, over every input at once. The same property is then proved
on the netlist Yosys synthesises from the circuit (`synth -flatten`, generic
gates), so the synthesised design is held to the meaning too, not only the
RTL.

    python3 formal/prove.py [NAME ...] [--dsa] [--netlist] [--control] [--fuse] [--timeout SECONDS]

With no name it proves the parts (PARTS), which cover the kernels'
arithmetic; --control proves each with a meaning one off, which must fail;
--fuse proves the circuit with its intermediates fused into one stage
(`rhoc --fuse`). --dsa proves ML-DSA's functions (kernels/mldsa.rho,
DSA_CASES) instead. Both are 64-bit circuits: ML-DSA's products reach
2^46, and ML-KEM's Barrett 2^49.
"""

import argparse
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from basis import dsa_kernels, kernels  # noqa: E402

Q = 3329

COEFF = lambda *names: [c for n in names for c in (f"{n} >= 0", f"{n} < 3329")]
HALF = lambda n: [f"{n} >= 0", f"{n} <= 1"]

# name: (inputs, assumptions on them, the meaning as a 64-bit expression).
# The parts compose into the whole: each red24 in the kernels reduces a
# product of two values under q, so under q^2 < 2^24, where red24 is proved;
# what the other parts take as T, ZR, GAP, AB, ... is such a red24's result.
CASES = {
    # The circuits' red24 (the kernels' multiplies by 1/q in single
    # precision, which no whole-number circuit holds; see kernels/mlkem.rho).
    "red24_int": (
        ["X"],
        ["X >= 0", "X < 64'sd16777216"],
        "X % 3329",
    ),
    "red_sub": (
        ["X"],
        ["X >= 0", "X < 6658"],
        "X % 3329",
    ),
    "combine": (
        ["F", "FP", "T", "U"],
        COEFF("F", "FP", "T") + HALF("U"),
        "(U == 0) ? (F + T) % 3329 : (FP - T + 3329) % 3329",
    ),
    "isum": (
        ["F", "FP", "U"],
        COEFF("F", "FP") + HALF("U"),
        "(U == 0) ? (F + FP) % 3329 : (F - FP + 3329) % 3329",
    ),
    "ipick": (
        ["R", "ZR", "U"],
        COEFF("R", "ZR") + HALF("U"),
        "(U == 0) ? R : ZR",
    ),
    "bsum": (
        ["AB", "GAP", "ABP", "APB", "OD"],
        COEFF("AB", "GAP", "ABP", "APB") + HALF("OD"),
        "(OD == 0) ? (AB + GAP) % 3329 : (ABP + APB) % 3329",
    ),
    "butterfly": (
        ["F", "FP", "Z", "U"],
        ["F >= 0", "F < 3329", "FP >= 0", "FP < 3329", "Z >= 0", "Z < 3329", "U >= 0", "U <= 1"],
        "(U == 0) ? (F + (Z * FP) % 3329) % 3329 : (FP - (Z * F) % 3329 + 3329) % 3329",
    ),
    "ibutterfly": (
        ["F", "FP", "Z", "U"],
        ["F >= 0", "F < 3329", "FP >= 0", "FP < 3329", "Z >= 0", "Z < 3329", "U >= 0", "U <= 1"],
        "(U == 0) ? (F + FP) % 3329 : (Z * ((F - FP + 3329) % 3329)) % 3329",
    ),
    "bmul": (
        ["A", "AP", "B", "BP", "OD", "GM"],
        ["A >= 0", "A < 3329", "AP >= 0", "AP < 3329", "B >= 0", "B < 3329", "BP >= 0", "BP < 3329",
         "GM >= 0", "GM < 3329", "OD >= 0", "OD <= 1"],
        "(OD == 0) ? (A * B + ((AP * BP) % 3329) * GM) % 3329 : (A * BP + AP * B) % 3329",
    ),
}


# Every part, which together cover the kernels' arithmetic; the whole
# functions (butterfly, ibutterfly, bmul) are named explicitly, being far
# slower for the solver: a product of two free values meets a reduction.
PARTS = ["red24_int", "red_sub", "combine", "isum", "ipick", "bsum"]

# ML-DSA (FIPS 204), q = 8380417: each function of kernels/mldsa.rho on one
# cell, its meaning written with SystemVerilog's % and / on 64-bit integers.
DQ = "64'sd8380417"
DCOEFF = lambda *names: [c for n in names for c in (f"{n} >= 0", f"{n} < {DQ}")]


def _decompose(g2, part, r="R"):
    """Algorithm 36's r1 or r0 of `r` for γ2 = g2, from the standard's mod±."""
    a = 2 * g2
    r0 = f"((({r} + {g2 - 1}) % {a}) - {g2 - 1})"
    wrap = f"(({r} - {r0}) == {DQ} - 1)"
    if part == "high":
        return f"({wrap} ? 0 : (({r} - {r0}) / {a}))"
    return f"({wrap} ? ({r0} - 1) : {r0})"


def _makehint(g2):
    """Algorithm 39, MakeHint(-C, W + C): HighBits(W + C) against HighBits(W)."""
    return f"({_decompose(g2, 'high', f'((W + C) % {DQ})')} != {_decompose(g2, 'high', 'W')}) ? 1 : 0"


def _usehint(g2):
    """Algorithm 40."""
    m = (8380417 - 1) // (2 * g2)
    r1, r0 = _decompose(g2, "high"), _decompose(g2, "low")
    return f"(H == 1 && {r0} > 0) ? (({r1} + 1) % {m}) : ((H == 1) ? (({r1} - 1 + {m}) % {m}) : {r1})"


DSA_CASES = {
    # 2^23 - 8191 = q, so a fold is X less ⌊X / 2^23⌋ q exactly: congruent,
    # and (from that) under 2^36 + 2^23 for X < 2^46, under 2q for X < 2^27.
    # red46 is barrett39 of a fold, so fold23 and barrett39 are red46 in
    # parts; red46 whole, X mod q over all of [0, 2^46), did not finish in
    # 30 min (three folds) nor in 28 (one fold and a Barrett).
    "fold23": (["X"], ["X >= 0", "X < 64'sd70368744177664"], f"X - (X / 64'sd8388608) * {DQ}"),
    "barrett39": (["Y"], ["Y >= 0", "Y < 64'sd68727865344"], f"Y % {DQ}"),
    "red46": (["X"], ["X >= 0", "X < 64'sd70368744177664"], f"X % {DQ}"),
    "red27": (["X"], ["X >= 0", "X < 64'sd134217728"], f"X % {DQ}"),
    "red_sub": (["X"], ["X >= 0", f"X < 2 * {DQ}"], f"X % {DQ}"),
    "combine": (["F", "FP", "T", "U"], DCOEFF("F", "FP", "T") + HALF("U"),
                f"(U == 0) ? (F + T) % {DQ} : (FP - T + {DQ}) % {DQ}"),
    "isum": (["F", "FP", "U"], DCOEFF("F", "FP") + HALF("U"),
             f"(U == 0) ? (F + FP) % {DQ} : (F - FP + {DQ}) % {DQ}"),
    "ipick": (["R", "ZR", "U"], DCOEFF("R", "ZR") + HALF("U"), "(U == 0) ? R : ZR"),
    "p2r_high": (["R"], DCOEFF("R"), "(R - (((R + 4095) % 8192) - 4095)) / 8192"),
    "p2r_low": (["R"], DCOEFF("R"), "((R + 4095) % 8192) - 4095"),
    "high_88": (["R"], DCOEFF("R"), _decompose(95232, "high")),
    "low_88": (["R"], DCOEFF("R"), _decompose(95232, "low")),
    "high_32": (["R"], DCOEFF("R"), _decompose(261888, "high")),
    "low_32": (["R"], DCOEFF("R"), _decompose(261888, "low")),
    "makehint_88": (["W", "C"], DCOEFF("W", "C"), _makehint(95232)),
    "makehint_32": (["W", "C"], DCOEFF("W", "C"), _makehint(261888)),
    "usehint_88": (["H", "R"], HALF("H") + DCOEFF("R"), _usehint(95232)),
    "usehint_32": (["H", "R"], HALF("H") + DCOEFF("R"), _usehint(261888)),
    "centred": (["X"], DCOEFF("X"), f"(X > 64'sd4190208) ? ({DQ} - X) : X"),
}

# red46 whole is named explicitly, as butterfly is for ML-KEM: fold23 and
# barrett39 cover it.
DSA_PARTS = [name for name in DSA_CASES if name != "red46"]

# Set by --dsa: which functions, from which file, at which width.
FAMILY = {"cases": CASES, "definitions": kernels.DEFINITIONS, "width": 64}


def program(name):
    inputs = FAMILY["cases"][name][0]
    decls = "\n".join(f"    {i}:◯ □ 1 1" for i in inputs)
    return (FAMILY["definitions"].read_text(encoding="utf-8")
            + f"{{\n{decls}\n    ({name} {' '.join(inputs)}) → =\n}}\n")


def wrapper(name, latency, control=False):
    inputs, assumptions, meaning = FAMILY["cases"][name]
    w = FAMILY["width"]
    if control:
        # A meaning one off: the property must fail, or it checks nothing.
        meaning = f"({meaning}) + 1"
    lines = [f"// {name}: one cell in, and the cell out is what {name} means.",
             "module prop (input logic clk);"]
    for i in inputs:
        lines.append(f"  (* anyconst *) logic signed [{w - 1}:0] v_{i};")
        lines.append(f"  longint {i};")
        lines.append(f"  assign {i} = v_{i};")
    lines += [
        "  logic rst, in_valid, out_valid, out_converged, seen;",
        f"  logic signed [{w - 1}:0] out_OUTPUT;",
        "  longint out_sweeps, want;",
        "  logic [6:0] t;",
        "  initial t = 0;",
        "  initial seen = 0;",
        "  always_ff @(posedge clk) begin",
        "    if (t != 7'd127) t <= t + 1;",
        "    if (t > 0 && out_valid) seen <= 1;",
        "  end",
        "  assign rst = (t == 0);",
        "  assign in_valid = (t == 1);",
        "  rho_kernel dut (.clk(clk), .rst(rst), .in_valid(in_valid),",
        "    " + ", ".join(f".in_{i}(v_{i})" for i in inputs) + ",",
        "    .out_valid(out_valid), .out_OUTPUT(out_OUTPUT), .out_sweeps(out_sweeps), .out_converged(out_converged));",
        "  always_comb begin",
        *[f"    assume ({a});" for a in assumptions],
        f"    want = {meaning};",
        "    if (t > 0 && out_valid) assert (out_OUTPUT == want);",
        f"    if (t == 7'd{latency + 4}) assert (seen);",
        "  end",
        "endmodule",
    ]
    return "\n".join(lines) + "\n"


def prepare(name, work, netlist, control=False, fuse=False):
    work.mkdir(parents=True, exist_ok=True)
    (work / f"{name}.rho").write_text(program(name), encoding="utf-8")
    run = subprocess.run([kernels.rhoc(), str(work / f"{name}.rho"), "-o", str(work / f"{name}.so"),
                          "--emit-sv", str(work / "sv"), "--fixed", f"{FAMILY['width']}.0"] + (["--fuse"] if fuse else []),
                         capture_output=True, text=True)
    if run.returncode != 0:
        raise RuntimeError(run.stdout + run.stderr)
    rtl = work / "sv" / "rho_kernel.sv"
    latency = int(rtl.read_text().split("Latency ")[1].split()[0])
    design = rtl
    if netlist:
        design = work / "netlist.v"
        subprocess.run(["yosys", "-q", "-p",
                        f"read_verilog -sv {rtl}; synth -flatten -top rho_kernel; write_verilog -noattr {design}"],
                       check=True)
    (work / "prop.sv").write_text(wrapper(name, latency, control))
    (work / "prove.sby").write_text(f"""[options]
mode bmc
depth {latency + 6}

[engines]
smtbmc bitwuzla

[script]
read -formal {design.name}
read -formal prop.sv
prep -top prop

[files]
{design}
{work / 'prop.sv'}
""")
    return work / "prove.sby"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("names", nargs="*")
    parser.add_argument("--dsa", action="store_true", help="ML-DSA's functions, in 64-bit circuits")
    parser.add_argument("--netlist", action="store_true", help="prove the synthesised netlist instead of the RTL")
    parser.add_argument("--timeout", type=int, default=None)
    parser.add_argument("--control", action="store_true",
                        help="prove a meaning one off instead, which must FAIL")
    parser.add_argument("--fuse", action="store_true", help="prove the fused circuit (rhoc --fuse)")
    parser.add_argument("--work", default=str(ROOT / "build" / "formal"))
    args = parser.parse_args()
    if args.dsa:
        FAMILY.update(cases=DSA_CASES, definitions=dsa_kernels.DEFINITIONS, width=64)
    names = args.names or (DSA_PARTS if args.dsa else PARTS)
    failed = 0
    for name in names:
        work = pathlib.Path(args.work) / (("dsa-" if args.dsa else "") + name + ("-fused" if args.fuse else "") + ("-netlist" if args.netlist else "")
                                          + ("-control" if args.control else ""))
        sby = prepare(name, work, args.netlist, args.control, args.fuse)
        t0 = time.time()
        cmd = ["sby", "-f", str(sby)]
        try:
            run = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout, cwd=work)
            verdict = "PASS" if "DONE (PASS" in run.stdout else "FAIL"
        except subprocess.TimeoutExpired:
            verdict = "TIMEOUT"
        what = (("fused " if args.fuse else "") + ("netlist" if args.netlist else "RTL")
                + (", meaning one off" if args.control else ""))
        print(f"{name} ({what}): {verdict} in {time.time() - t0:.0f} s", flush=True)
        failed += verdict != ("FAIL" if args.control else "PASS")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
