mod host_oracle;
mod irgen;
mod rng;
mod runner;

use std::collections::HashSet;
use std::env;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use irgen::{GenConfig, build_self_test_batch, generate_batch};
use runner::{BatchOutcome, Tools};

struct Args {
    self_test: bool,
    batches: usize,
    batch_size: usize,
    jobs: usize,
    seed: u64,
    cpu: String,
    toolchain: String,
    opt_level: u8,
    skip_known_l8ui: bool,
    verify_mir: bool,
    host_oracle: bool,
    max_findings: usize,
    spot_check_llubi: bool,
}

fn parse_args() -> Args {
    let default_jobs = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(4);
    let mut a = Args {
        self_test: false,
        batches: 20,
        batch_size: 64,
        jobs: default_jobs,
        seed: 0x2026_1218,
        cpu: "esp32s3".into(),
        toolchain: "esp".into(),
        opt_level: 3,
        skip_known_l8ui: true,
        verify_mir: true,
        host_oracle: true,
        max_findings: 20,
        spot_check_llubi: false,
    };
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--self-test" => a.self_test = true,
            "--batches" => a.batches = it.next().expect("value").parse().expect("usize"),
            "--batch-size" => a.batch_size = it.next().expect("value").parse().expect("usize"),
            "--jobs" | "-j" => a.jobs = it.next().expect("value").parse::<usize>().expect("usize").max(1),
            "--seed" => a.seed = it.next().expect("value").parse().expect("u64"),
            "--cpu" => a.cpu = it.next().expect("value"),
            "--toolchain" => a.toolchain = it.next().expect("value"),
            "--opt" => a.opt_level = it.next().expect("value").parse().expect("u8"),
            "--include-known-l8ui" => a.skip_known_l8ui = false,
            "--no-verify-mir" => a.verify_mir = false,
            "--no-host-oracle" => a.host_oracle = false,
            "--max-findings" => a.max_findings = it.next().expect("value").parse().expect("usize"),
            "--spot-check-llubi" => a.spot_check_llubi = true,
            "-h" | "--help" => {
                println!(
                    "xtensa-ir-fuzz - LLVM IR backend fuzzer for espressif/llvm-project\n\
                     \n\
                     Options:\n\
                       --self-test           Run built-in self-test (window recursion + known l8ui + host oracle)\n\
                       --batches N           Number of batches to fuzz (default: 20)\n\
                       --batch-size M        Functions per batch ELF (default: 64)\n\
                       -j, --jobs K          Parallel worker threads (default: min(cores, 8))\n\
                       --seed S              Starting PRNG seed (default: 539365912)\n\
                       --cpu CPU             Target CPU: esp32s3 | esp32 (default: esp32s3)\n\
                       --toolchain NAME      Rustup toolchain for rust-lld (default: esp)\n\
                       --opt LEVEL           LTO opt level 0..3 (default: 3)\n\
                       --include-known-l8ui  Also generate known constant-pool l8ui/l16ui pattern\n\
                       --no-verify-mir       Disable -verify-machineinstrs\n\
                       --no-host-oracle      Disable cross-target native host oracle\n\
                       --max-findings N      Stop after saving N unique findings (default: 20)\n\
                       --spot-check-llubi    Run llubi UB-check on generated pure cases\n"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown argument: {other} (try --help)");
                std::process::exit(2);
            }
        }
    }
    a
}

fn main() {
    let args = parse_args();
    let root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let tools = Tools::discover(
        &root,
        &args.toolchain,
        &args.cpu,
        args.opt_level,
        args.verify_mir,
        args.host_oracle,
    )
    .unwrap_or_else(|e| {
        eprintln!("Tool discovery failed: {e}");
        std::process::exit(1);
    });

    println!(
        "xtensa-ir-fuzz | toolchain=+{} cpu={} -O{} verify_mir={} host_oracle={} jobs={}",
        args.toolchain, tools.cpu, tools.opt_level, tools.verify_mir, tools.host_oracle, args.jobs
    );
    let (crt0_o, globals_o) = tools.prepare_runtime().unwrap_or_else(|e| {
        eprintln!("Runtime build failed: {e}");
        std::process::exit(1);
    });

    if args.self_test {
        run_self_test(&tools, &args.toolchain, &crt0_o, &globals_o);
        return;
    }

    println!(
        "\n=== Fuzzing {} batches x {} functions across {} worker(s) (seed={}, skip_known_l8ui={}) ===",
        args.batches, args.batch_size, args.jobs, args.seed, args.skip_known_l8ui
    );
    let t0 = Instant::now();
    let next_batch = AtomicUsize::new(0);
    let done_batches = AtomicUsize::new(0);
    let total_cases = AtomicUsize::new(0);
    let unique_findings = AtomicUsize::new(0);
    let dup_findings = AtomicUsize::new(0);
    let seen_sigs: Mutex<HashSet<String>> = Mutex::new(HashSet::new());
    let print_lock: Mutex<()> = Mutex::new(());

    let cfg = GenConfig {
        batch_size: args.batch_size,
        skip_known_l8ui: args.skip_known_l8ui,
    };

    std::thread::scope(|scope| {
        for wid in 0..args.jobs {
            let worker_tools = tools.for_worker(wid).expect("worker dir");
            let crt0_ref = &crt0_o;
            let globals_ref = &globals_o;
            let next_b = &next_batch;
            let done_b = &done_batches;
            let tot_c = &total_cases;
            let uniq_f = &unique_findings;
            let dup_f = &dup_findings;
            let sigs = &seen_sigs;
            let plock = &print_lock;

            scope.spawn(move || {
                loop {
                    if uniq_f.load(Ordering::Relaxed) >= args.max_findings {
                        break;
                    }
                    let b = next_b.fetch_add(1, Ordering::Relaxed);
                    if b >= args.batches {
                        break;
                    }
                    let seed = args.seed.wrapping_add(b as u64);
                    let batch = generate_batch(seed, cfg);

                    if args.spot_check_llubi {
                        let ub_issues = worker_tools.spot_check_pure_with_llubi(&batch);
                        if !ub_issues.is_empty() {
                            let _g = plock.lock().unwrap();
                            for (cid, msg) in ub_issues {
                                eprintln!("  [LLUBI UB WARNING] seed={seed} case={cid}: {msg}");
                            }
                        }
                    }

                    let outcome = worker_tools.run_batch(&batch, crt0_ref, globals_ref);
                    let completed = done_b.fetch_add(1, Ordering::Relaxed) + 1;

                    match outcome {
                        BatchOutcome::Pass {
                            cases,
                            pure_checksum,
                            compile_ms,
                            run_ms,
                            host_ms,
                        } => {
                            let tot = tot_c.fetch_add(cases, Ordering::Relaxed) + cases;
                            if completed == 1 || completed % 10 == 0 || completed == args.batches {
                                let _g = plock.lock().unwrap();
                                let elapsed = t0.elapsed().as_secs_f64().max(0.001);
                                println!(
                                    "[batch {:>4}/{}] PASS | compile={:>3}ms qemu={:>2}ms host={:>3}ms | total={:>6} fns ({:>6.1} fn/s) | chk=0x{:016x}",
                                    completed,
                                    args.batches,
                                    compile_ms,
                                    run_ms,
                                    host_ms,
                                    tot,
                                    (tot as f64) / elapsed,
                                    pure_checksum
                                );
                            }
                        }
                        BatchOutcome::CompileCrash { stderr } => {
                            tot_c.fetch_add(batch.cases.len(), Ordering::Relaxed);
                            if let Some((case, err)) = worker_tools.bisect_compile_crash(&batch) {
                                let first_line = err
                                    .lines()
                                    .find(|l| {
                                        l.contains("Bad machine code:")
                                            || l.contains("LLVM ERROR:")
                                            || l.contains("Assertion")
                                    })
                                    .or_else(|| err.lines().find(|l| !l.trim().is_empty()))
                                    .unwrap_or(&err)
                                    .trim();
                                let sig = format!("compile:{}:{}", case.category.label(), first_line);
                                let is_new = sigs.lock().unwrap().insert(sig);
                                let _g = plock.lock().unwrap();
                                if is_new {
                                    println!(
                                        "[batch {:>4}/{}] NEW COMPILE/ISEL CRASH (seed={seed}) `{}`: {}",
                                        completed, args.batches, case.name, first_line
                                    );
                                    if let Ok(p) = worker_tools.save_finding(
                                        &format!("crash_s{seed}"),
                                        &case,
                                        &err,
                                    ) {
                                        println!("  -> Saved: {}", p.display());
                                    }
                                    uniq_f.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    dup_f.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                let _g = plock.lock().unwrap();
                                eprintln!(
                                    "[batch {:>4}/{}] COMPILE CRASH (seed={seed}, unisolated):\n{}",
                                    completed, args.batches, stderr
                                );
                            }
                        }
                        BatchOutcome::RuntimeCrash {
                            kind,
                            exccause,
                            epc,
                            excvaddr,
                            exit_code,
                        } => {
                            tot_c.fetch_add(batch.cases.len(), Ordering::Relaxed);
                            let isolated = worker_tools.bisect_runtime_crash(&batch, crt0_ref, globals_ref);
                            let sig = format!(
                                "runtime:{kind}:{exccause}:{}",
                                isolated.as_ref().map(|c| c.category.label()).unwrap_or("?")
                            );
                            let is_new = sigs.lock().unwrap().insert(sig);
                            let _g = plock.lock().unwrap();
                            if is_new {
                                println!(
                                    "[batch {:>4}/{}] NEW RUNTIME CRASH (seed={seed}): {kind} cause={exccause} epc=0x{epc:08x} vaddr=0x{excvaddr:08x} exit={exit_code:?}",
                                    completed, args.batches
                                );
                                if let Some(case) = isolated {
                                    let details = format!(
                                        "Seed: {seed}\nRuntime crash: {kind} exccause={exccause} epc=0x{epc:08x} excvaddr=0x{excvaddr:08x} exit={exit_code:?}"
                                    );
                                    if let Ok(p) = worker_tools.save_finding(
                                        &format!("rtcrash_s{seed}"),
                                        &case,
                                        &details,
                                    ) {
                                        println!("  -> Isolated `{}` saved: {}", case.name, p.display());
                                    }
                                }
                                uniq_f.fetch_add(1, Ordering::Relaxed);
                            } else {
                                dup_f.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        BatchOutcome::Miscompiles {
                            oracle,
                            mismatches,
                            compile_ms,
                            run_ms,
                        } => {
                            tot_c.fetch_add(batch.cases.len(), Ordering::Relaxed);
                            let mut seen_case = Vec::new();
                            for m in &mismatches {
                                if seen_case.contains(&m.case_id) {
                                    continue;
                                }
                                seen_case.push(m.case_id);
                                let c = &batch.cases[m.case_id];
                                let inp = c.inputs[m.input_idx];
                                let llubi_note = worker_tools
                                    .verify_with_llubi(c, inp, m.got)
                                    .unwrap_or_else(|e| format!("llubi err: {e}"));
                                // Dedup key: oracle + category + name prefix (without trailing _id)
                                let name_prefix = c
                                    .name
                                    .rsplit_once('_')
                                    .map(|(p, _)| p)
                                    .unwrap_or(&c.name);
                                let sig = format!("miscompile:{oracle}:{name_prefix}");
                                let is_new = sigs.lock().unwrap().insert(sig);
                                let _g = plock.lock().unwrap();
                                if is_new {
                                    println!(
                                        "[batch {:>4}/{}] NEW MISCOMPILE via {oracle} (seed={seed}, compile={compile_ms}ms, run={run_ms}ms)!",
                                        completed, args.batches
                                    );
                                    println!(
                                        "  -> `{}` ({}) inp={:?} got=0x{:016x} exp=0x{:016x} | {}",
                                        c.name,
                                        c.category.label(),
                                        inp,
                                        m.got,
                                        m.expected,
                                        llubi_note
                                    );
                                    let details = format!(
                                        "Oracle: {oracle}\nSeed: {seed}\nInput: {inp:?}\nXtensa -O{} got: 0x{:016x}\nExpected:        0x{:016x}\n{llubi_note}",
                                        worker_tools.opt_level, m.got, m.expected
                                    );
                                    if let Ok(p) = worker_tools.save_finding(
                                        &format!("miscompile_{oracle}_s{seed}"),
                                        c,
                                        &details,
                                    ) {
                                        println!("     Saved: {}", p.display());
                                    }
                                    uniq_f.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    dup_f.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let tot = total_cases.load(Ordering::Relaxed);
    let uniq = unique_findings.load(Ordering::Relaxed);
    let dups = dup_findings.load(Ordering::Relaxed);
    println!(
        "\nDone: {tot} functions in {:.2}s ({:.1} fn/s) | {uniq} unique finding(s) saved in findings/ ({dups} duplicates suppressed).",
        elapsed,
        (tot as f64) / elapsed
    );
}

fn run_self_test(tools: &Tools, toolchain: &str, crt0_o: &PathBuf, globals_o: &PathBuf) {
    println!("\n=== Running Self-Test Suite ===");
    let batch = build_self_test_batch();
    match tools.run_batch(&batch, crt0_o, globals_o) {
        BatchOutcome::Miscompiles {
            oracle,
            mismatches,
            compile_ms,
            run_ms,
        } => {
            println!(
                "Self-test finished via {oracle} (compile={compile_ms}ms, run={run_ms}ms): {} mismatch(es) detected!",
                mismatches.len()
            );
            for m in &mismatches {
                let c = &batch.cases[m.case_id];
                println!(
                    "  [CAUGHT] case #{} `{}` input={:?} -> got=0x{:016x} expected=0x{:016x}",
                    c.id, c.name, c.inputs[m.input_idx], m.got, m.expected
                );
                let details = format!(
                    "Oracle: {oracle}\nInput: {:?}\nXtensa -O{} got: 0x{:016x}\nExpected:        0x{:016x}",
                    c.inputs[m.input_idx], tools.opt_level, m.got, m.expected
                );
                if let Ok(path) = tools.save_finding("selftest", c, &details) {
                    println!("           saved reproducer: {}", path.display());
                }
            }
            for c in &batch.cases {
                if !mismatches.iter().any(|m| m.case_id == c.id) {
                    println!("  [PASS]   case #{} `{}`", c.id, c.name);
                }
            }
        }
        BatchOutcome::Pass {
            cases,
            compile_ms,
            run_ms,
            host_ms,
            ..
        } => {
            println!(
                "All {cases} self-test cases passed (compile={compile_ms}ms, qemu={run_ms}ms, host={host_ms}ms) — known l8ui bug appears FIXED on +{toolchain}!"
            );
        }
        BatchOutcome::CompileCrash { stderr } => {
            println!("Self-test hit COMPILE CRASH:");
            if let Some((case, err)) = tools.bisect_compile_crash(&batch) {
                println!(
                    "  [CAUGHT CRASH] case #{} `{}`:\n{}",
                    case.id,
                    case.name,
                    err.trim()
                );
                let _ = tools.save_finding("selftest_crash", &case, &err);
            } else {
                println!("{stderr}");
            }
        }
        BatchOutcome::RuntimeCrash {
            kind,
            exccause,
            epc,
            excvaddr,
            exit_code,
        } => {
            eprintln!(
                "Self-test RUNTIME CRASH: {kind} exccause={exccause} epc=0x{epc:08x} excvaddr=0x{excvaddr:08x} exit={exit_code:?}"
            );
            std::process::exit(1);
        }
    }

    // Also explicitly verify the pure subset against the native host oracle!
    if tools.host_oracle {
        let pure_only = irgen::Batch {
            cases: batch
                .cases
                .into_iter()
                .filter(|c| !c.uses_ptrtoint)
                .collect(),
        };
        match tools.run_batch(&pure_only, crt0_o, globals_o) {
            BatchOutcome::Pass {
                cases,
                pure_checksum,
                host_ms,
                ..
            } => {
                println!(
                    "  [PASS]   native host oracle ({}) matched Xtensa on all {cases} pure self-test cases (host={host_ms}ms, chk=0x{pure_checksum:016x})",
                    tools.host_triple
                );
            }
            other => {
                println!("  [WARN]   native host oracle self-test outcome: {other:?}");
            }
        }
    }
}
