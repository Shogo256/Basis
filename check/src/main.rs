// SPDX-License-Identifier: AGPL-3.0-only
//! Layer 3 of the spec (§9): one kernel, every call the ACVP vectors made to
//! it (recorded by `python3 -m basis.trace`), and three comparisons, each
//! bit for bit over every cell:
//!
//! - the compiled kernel's output, as the host received it, against the
//!   reference interpreter at the kernel's precision: binary64 for ML-DSA,
//!   single precision for ML-KEM (see kernels/mlkem.rho);
//! - the interpreter in fixed point (`Fixed<64, 0>`: ML-KEM's values are
//!   integers under 2^49, ML-DSA's, a `dsa_`
//!   kernel, whose products reach 2^46) against the interpreter in
//!   binary64: both must give the same integers;
//! - with `--circuit DIR`, the circuit at that width (`--fixed 32.0` or
//!   `64.0`, built once by Verilator) against the fixed-point interpreter;
//!   with `--fuse`, the circuit with its intermediates fused into their
//!   readers' stages.
//!
//!     threeway TRACE_DIR KERNEL [--circuit DIR [--fuse]] [--limit N]


// The basis crate's JSON reader, taken as source: no crate, and no build of
// the kernels for the checker.
#[path = "../../host/src/json.rs"]
#[allow(dead_code)]
mod json;
use rho_lang::ast::Statement;
use rho_lang::codegen::sv;
use rho_lang::interp::{interpret, Env, Grid};
use rho_lang::numeric::Fixed;
use rho_lang::parser::parse_rho_program;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Call {
    inputs: BTreeMap<String, Vec<f64>>,
    output: Vec<f64>,
}

struct Trace {
    source: PathBuf,
    /// A circuit's source: ML-KEM's has red24 as red24_int (whole numbers);
    /// ML-DSA's is the kernel's own.
    circuit_source: PathBuf,
    /// Input spaces in the kernel's order, with their cells.
    inputs: Vec<(String, usize)>,
    output_cells: usize,
    calls: Vec<Call>,
}

fn doubles(bytes: &[u8]) -> Vec<f64> {
    bytes.as_chunks::<8>().0.iter().map(|c| f64::from_le_bytes(*c)).collect()
}

fn read_trace(dir: &Path, kernel: &str) -> Trace {
    let index: json::Value =
        json::parse(&std::fs::read_to_string(dir.join(format!("{kernel}.json"))).unwrap()).unwrap();
    let raw = doubles(&std::fs::read(dir.join(format!("{kernel}.bin"))).unwrap());
    let mut inputs = Vec::new();
    let mut tables = BTreeMap::new();
    for space in index["inputs"].as_array().unwrap() {
        let name = space["name"].as_str().unwrap().to_string();
        let cells = space["cells"].as_u64().unwrap() as usize;
        if space["table"].as_bool().unwrap() {
            let values: Vec<f64> = index["tables"][&name].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
            tables.insert(name.clone(), values);
        }
        inputs.push((name, cells));
    }
    let output_cells = index["output_cells"].as_u64().unwrap() as usize;
    let source = PathBuf::from(index["source"].as_str().unwrap());
    let circuit_source = index["circuit_source"].as_str().map(PathBuf::from).unwrap_or_else(|| source.clone());
    let count = index["calls"].as_u64().unwrap() as usize;
    let mut at = 0;
    let mut calls = Vec::new();
    for _ in 0..count {
        let mut given = tables.clone();
        for (name, cells) in &inputs {
            if !tables.contains_key(name) {
                given.insert(name.clone(), raw[at..at + cells].to_vec());
                at += cells;
            }
        }
        calls.push(Call { inputs: given, output: raw[at..at + output_cells].to_vec() });
        at += output_cells;
    }
    assert_eq!(at, raw.len(), "{kernel}.bin is not {count} calls of the listed spaces");
    Trace {
        source,
        circuit_source,
        inputs,
        output_cells,
        calls,
    }
}

fn bits(v: &[f64]) -> Vec<u64> {
    v.iter().map(|x| x.to_bits()).collect()
}

/// Run the built circuit on one call's inputs, in port order.
fn simulate_again(dir: &Path, port_inputs: &[Vec<f64>]) -> Vec<f64> {
    let mut bytes = Vec::new();
    for space in port_inputs {
        for v in space {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
    }
    let (inp, out) = (dir.join("inputs.bin"), dir.join("output.bin"));
    std::fs::write(&inp, bytes).unwrap();
    let run = Command::new(dir.join("obj").join("Vrho_kernel")).arg(&inp).arg(&out).output().unwrap();
    assert!(run.status.success(), "the simulation failed: {}", String::from_utf8_lossy(&run.stderr));
    doubles(&std::fs::read(&out).unwrap())
}

/// The program run in single precision on one call's inputs: OUTPUT, as f64.
fn single(block: &rho_lang::ast::ToposBlock, inputs: &BTreeMap<String, (Vec<usize>, Vec<f64>)>) -> Vec<f64> {
    let mut env: Env<f32> = Env::new();
    for (name, (shape, values)) in inputs {
        env.insert(name.clone(), Grid::from(shape.clone(), values.iter().map(|&v| v as f32).collect()));
    }
    interpret(block, &env, 0.0).unwrap()["OUTPUT"].cells.iter().map(|&v| v as f64).collect()
}

/// The program run in `Fixed<W, 0>` on one call's inputs: OUTPUT, as f64.
fn fixed<const W: u32>(block: &rho_lang::ast::ToposBlock, inputs: &BTreeMap<String, (Vec<usize>, Vec<f64>)>) -> Vec<f64> {
    let mut env: Env<Fixed<W, 0>> = Env::new();
    for (name, (shape, values)) in inputs {
        env.insert(name.clone(), Grid::from(shape.clone(), values.iter().map(|&v| Fixed::<W, 0>::from_f64(v)).collect()));
    }
    interpret(block, &env, 0.0).unwrap()["OUTPUT"].cells.iter().map(|q| q.to_f64()).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "threeway TRACE_DIR KERNEL [--circuit DIR [--fuse]] [--limit N]";
    let (dir, kernel) = (PathBuf::from(args.get(1).expect(usage)), args.get(2).expect(usage).clone());
    let mut circuit_dir: Option<PathBuf> = None;
    let mut limit = usize::MAX;
    let mut fuse = false;
    let mut rest = args[3..].iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--circuit" => circuit_dir = Some(PathBuf::from(rest.next().expect(usage))),
            "--limit" => limit = rest.next().expect(usage).parse().expect(usage),
            "--fuse" => fuse = true,
            _ => panic!("{usage}"),
        }
    }

    let trace = read_trace(&dir, &kernel);
    let text = std::fs::read_to_string(&trace.source).unwrap();
    let block = parse_rho_program(&text).unwrap_or_else(|e| panic!("{kernel}: {e}"));
    let mut shapes: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for stmt in &block.statements {
        if let Statement::SpaceDef(d) = stmt {
            shapes.insert(d.name.clone(), d.dimensions.clone());
        }
    }

    let width = 64;
    // ML-KEM's kernels are single precision and their red24 multiplies by
    // 1/q, which no whole-number fixed point holds: the kernel is held to
    // the interpreter in single precision, and the fixed point and the
    // circuit run the circuit's source, red24 as red24_int, held to the
    // kernel's source in binary64 (the same whole numbers, X mod q both).
    let is_single = !kernel.starts_with("dsa_");
    let circuit_text = std::fs::read_to_string(&trace.circuit_source).unwrap();
    let circuit_block = parse_rho_program(&circuit_text).unwrap_or_else(|e| panic!("{kernel}: {e}"));
    let circuit = circuit_dir.as_ref().map(|_| {
        let emit = if fuse { sv::emit_fused } else { sv::emit };
        emit(&circuit_block, 0.0, None, sv::Numbers::Fixed { width, frac: 0 })
            .unwrap_or_else(|e| panic!("{kernel}: the circuit was refused: {e}"))
    });

    let calls = trace.calls.len().min(limit);
    let (mut so_ok, mut fixed_ok, mut circuit_ok, mut cycles) = (0, 0, 0, 0u64);
    for (n, call) in trace.calls.iter().take(limit).enumerate() {
        let mut env: Env<f64> = Env::new();
        let mut given: BTreeMap<String, (Vec<usize>, Vec<f64>)> = BTreeMap::new();
        for (name, cells) in &trace.inputs {
            let values = &call.inputs[name];
            assert_eq!(values.len(), *cells);
            let shape = shapes[name].clone();
            env.insert(name.clone(), Grid::from(shape.clone(), values.clone()));
            given.insert(name.clone(), (shape, values.clone()));
        }
        let meant64 = interpret(&block, &env, 0.0).unwrap()["OUTPUT"].cells.clone();
        let meant = if is_single { single(&block, &given) } else { meant64.clone() };
        assert_eq!(meant.len(), trace.output_cells);
        if bits(&meant) == bits(&call.output) {
            so_ok += 1;
        } else {
            eprintln!("{kernel} call {n}: the compiled kernel differs from the interpreter");
        }
        let fixed: Vec<f64> = fixed::<64>(&circuit_block, &given);
        if bits(&fixed) == bits(&meant64) && (!is_single || bits(&meant) == bits(&meant64)) {
            fixed_ok += 1;
        } else {
            eprintln!("{kernel} call {n}: fixed point (or single precision) differs from binary64");
        }
        if let (Some(c), Some(cdir)) = (&circuit, &circuit_dir) {
            let ports: Vec<Vec<f64>> = c.inputs.iter().map(|(name, _)| call.inputs[name].clone()).collect();
            let got = if n == 0 {
                let run = sv::simulate(c, cdir, &ports).unwrap_or_else(|e| panic!("{kernel}: {e}"));
                cycles = run.cycles;
                run.output
            } else {
                simulate_again(cdir, &ports)
            };
            if bits(&got) == bits(&fixed) {
                circuit_ok += 1;
            } else {
                eprintln!("{kernel} call {n}: the circuit differs from the fixed-point interpreter");
            }
        }
    }
    let circuit_part = match &circuit {
        Some(c) => format!(
            ", circuit{} = fixed {circuit_ok}/{calls} ({cycles} clocks a call, latency {})",
            if fuse { " (fused)" } else { "" },
            c.latency
        ),
        None => String::new(),
    };
    let second = if is_single { "single = fixed = binary64" } else { "fixed = binary64" };
    println!("{kernel}: {calls} calls, kernel = interpreter {so_ok}/{calls}, {second} {fixed_ok}/{calls}{circuit_part}");
    let all = so_ok == calls && fixed_ok == calls && (circuit.is_none() || circuit_ok == calls);
    std::process::exit(if all { 0 } else { 1 });
}
