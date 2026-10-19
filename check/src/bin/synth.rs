// SPDX-License-Identifier: AGPL-3.0-only
//! M3 of the spec: a kernel's circuit at `--fixed 32.0`, synthesised by
//! Yosys for an ECP5 (`synth_ecp5`) and placed and routed by nextpnr on an
//! LFE5U-85F out of context: the kernel's own logic, its ports left
//! unplaced, as it would sit inside a design that feeds it (the tables
//! from ROM, say, rather than 21 rows of pins). Reports the cells and the
//! clock; the numbers replace the design values of §10.
//!
//!     synth KERNEL.rho DIR [--fuse]
//!
//! `--fuse` fuses the intermediates into their readers' stages first.
//!
//! $YOSYS and $NEXTPNR_ECP5 name the tools, else they are taken from the path.

use rho_lang::codegen::sv;
use rho_lang::parser::parse_rho_program;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "synth KERNEL.rho DIR [--fuse]";
    let source = std::fs::read_to_string(args.get(1).expect(usage)).unwrap();
    let dir = PathBuf::from(args.get(2).expect(usage));
    let block = parse_rho_program(&source).unwrap();
    let emit = if args.get(3).map(String::as_str) == Some("--fuse") { sv::emit_fused } else { sv::emit };
    let circuit = emit(&block, 0.0, None, sv::Numbers::Fixed { width: 32, frac: 0 }).unwrap();
    sv::write(&circuit, &dir).unwrap();
    let started = std::time::Instant::now();

    let yosys = std::env::var("YOSYS").unwrap_or_else(|_| "yosys".to_string());
    let json = dir.join("rho_kernel.json");
    let script = format!(
        "read_verilog -sv {}; synth_ecp5 -top rho_kernel -json {}; stat",
        dir.join("rho_kernel.sv").display(),
        json.display()
    );
    let out = Command::new(&yosys).args(["-Q", "-T", "-p", &script]).output().unwrap();
    let mut log = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "yosys failed:\n{log}{}", String::from_utf8_lossy(&out.stderr));
    // The last `stat`: lines read `     567   LUT4`.
    let mut cells: BTreeMap<String, u64> = BTreeMap::new();
    for line in log.lines() {
        let mut words = line.split_whitespace();
        if let (Some(count), Some(kind), None) = (words.next(), words.next(), words.next()) {
            if let Ok(n) = count.parse::<u64>() {
                if kind.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    cells.insert(kind.to_string(), n);
                }
            }
        }
    }

    let nextpnr = std::env::var("NEXTPNR_ECP5").unwrap_or_else(|_| "nextpnr-ecp5".to_string());
    let pnr = Command::new(&nextpnr)
        .args(["--85k", "--out-of-context", "--json", &json.display().to_string(), "--freq", "1"])
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&pnr.stdout), String::from_utf8_lossy(&pnr.stderr));
    let fmax = text
        .lines()
        .rev()
        .find(|l| l.contains("Max frequency for clock"))
        .and_then(|l| l.rsplit_once(':'))
        .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_string));
    log.push_str(&text);
    std::fs::write(dir.join("synth.log"), &log).unwrap();

    let pick = |kind: &str| cells.get(kind).copied().unwrap_or(0);
    let clock = match (&fmax, pnr.status.success()) {
        (Some(f), true) => format!("{f} MHz"),
        _ => "not placed (see synth.log)".to_string(),
    };
    println!(
        "ecp5 85k: LUT4 {}, FF {}, carry {}, DSP {}, block RAM {}, clock {clock}; latency {} clocks; {:.0} s",
        pick("LUT4"),
        pick("TRELLIS_FF"),
        pick("CCU2C"),
        pick("MULT18X18D"),
        pick("DP16KD"),
        circuit.latency,
        started.elapsed().as_secs_f64()
    );
}
