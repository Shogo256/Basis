// SPDX-License-Identifier: AGPL-3.0-only
//! red24 over every input it is meant for: x = 0 .. 2^24 - 1, through the
//! reference interpreter in binary64 and in single precision, each cell
//! against x mod 3329: red24 multiplies by 1/q, so the single-precision
//! rounding is part of what it computes, and every input is tried.
//! tests/test_arith.py does the same through the compiled kernel.
//!
//!     exhaust MLKEM_RHO

use rho_lang::interp::{interpret, Env, Grid};
use rho_lang::parser::parse_rho_program;

fn main() {
    let path = std::env::args().nth(1).expect("exhaust kernels/mlkem.rho");
    let definitions = std::fs::read_to_string(&path).unwrap();
    // 2^24 cells as 4096 rows of 4096.
    let source = format!("{definitions}{{\n    X:◯ □ 4096 4096\n    (red24 X) → =\n}}\n");
    let block = parse_rho_program(&source).unwrap();
    let cells: Vec<f64> = (0..1u64 << 24).map(|x| x as f64).collect();
    let started = std::time::Instant::now();

    let mut env: Env<f64> = Env::new();
    env.insert("X".to_string(), Grid::from(vec![4096, 4096], cells.clone()));
    let out = interpret(&block, &env, 0.0).unwrap()["OUTPUT"].cells.clone();
    let wrong = out.iter().enumerate().filter(|(x, v)| **v != (*x as u64 % 3329) as f64).count();
    println!("binary64: {} of 2^24 inputs give x mod 3329 ({wrong} do not), {:.1} s", out.len() - wrong, started.elapsed().as_secs_f64());

    let started = std::time::Instant::now();
    let mut fenv: Env<f32> = Env::new();
    fenv.insert("X".to_string(), Grid::from(vec![4096, 4096], cells.iter().map(|&v| v as f32).collect()));
    let fout = interpret(&block, &fenv, 0.0).unwrap()["OUTPUT"].cells.clone();
    let fwrong = fout.iter().enumerate().filter(|(x, v)| **v != (*x as u64 % 3329) as f32).count();
    println!("single: {} of 2^24 inputs give x mod 3329 ({fwrong} do not), {:.1} s", fout.len() - fwrong, started.elapsed().as_secs_f64());
    std::process::exit(if wrong + fwrong == 0 { 0 } else { 1 });
}
