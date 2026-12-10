// SPDX-License-Identifier: Apache-2.0

//! Reproducible benchmark for multi-turn [`wherein::Workspace`] warm queries vs cold [`wherein::gather`].
//!
//! Benchmarks both repeated queries (Q1) and genuinely different follow-up queries (Q2),
//! verifying bit-for-bit output identity against cold [`wherein::gather`] for both.
//!
//! Usage:
//!   cargo run --release --example bench_workspace -- /tmp/wherein-bench-5k /tmp/wherein-bench-2k-dense

use std::{path::Path, time::Instant};

use wherein::{Budget, Files, Workspace};

const Q1: &str = "where are refunds rounded and how does the retry backoff work";
const Q2: &str = "how does helper_value_42 or shared_router_12 process payload checksum";
const RUNS: usize = 15;

fn bench_one(dir: &Path) {
    let cold_q1 = wherein::gather(dir, Files::Git, Q1, Budget::ASK).expect("cold q1");
    let cold_q2 = wherein::gather(dir, Files::Git, Q2, Budget::ASK).expect("cold q2");
    let mut cold_times = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let t0 = Instant::now();
        let _ = wherein::gather(dir, Files::Git, Q1, Budget::ASK).expect("cold q1");
        cold_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    cold_times.sort_by(f64::total_cmp);

    let mut ws = Workspace::open(dir).expect("open workspace");
    let first_q1 = ws.gather(Files::Git, Q1, Budget::ASK).expect("ws warm-up");
    assert_eq!(first_q1, cold_q1, "Q1 Files::Git must match cold gather");

    let mut git_q1_times = Vec::with_capacity(RUNS);
    let mut git_q2_times = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let t0 = Instant::now();
        let sel1 = ws.gather(Files::Git, Q1, Budget::ASK).expect("ws git q1");
        git_q1_times.push(t0.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(sel1, cold_q1);

        let t1 = Instant::now();
        let sel2 = ws.gather(Files::Git, Q2, Budget::ASK).expect("ws git q2");
        git_q2_times.push(t1.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(sel2, cold_q2);
    }
    git_q1_times.sort_by(f64::total_cmp);
    git_q2_times.sort_by(f64::total_cmp);

    let listed = wherein::git_files(dir).expect("git_files");
    let cold_listed_q2 =
        wherein::gather(dir, Files::Listed(listed.clone()), Q2, Budget::ASK).expect("cold listed");
    let mut listed_q2_times = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let t0 = Instant::now();
        let sel = ws
            .gather(Files::Listed(listed.clone()), Q2, Budget::ASK)
            .expect("ws listed q2");
        listed_q2_times.push(t0.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(sel, cold_listed_q2);
    }
    listed_q2_times.sort_by(f64::total_cmp);

    println!(
        "{:<28} files:{:5}  cold:{:6.2}ms  warm(Git,Q1):{:5.2}ms  warm(Git,Q2):{:5.2}ms (med {:5.2})  warm(Listed,Q2):{:5.2}ms (med {:5.2})  mem:{:5.1}MiB  identical:true",
        dir.display(),
        cold_q1.files().len(),
        cold_times[0],
        git_q1_times[0],
        git_q2_times[0],
        git_q2_times[RUNS / 2],
        listed_q2_times[0],
        listed_q2_times[RUNS / 2],
        ws.memory_bytes() as f64 / (1024.0 * 1024.0),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: bench_workspace <repo-dir> [<repo-dir>...]");
        std::process::exit(2);
    }
    for arg in args {
        bench_one(Path::new(&arg));
    }
}
