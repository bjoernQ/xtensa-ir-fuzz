use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::host_oracle::HostDll;
use crate::irgen::{
    Batch, TestCase, emit_driver_module, emit_dump_driver_module, emit_ref_module,
    emit_standalone_case_ir, emit_test_module, globals_def_ir,
};

#[derive(Clone, Debug)]
pub struct Tools {
    pub host_triple: String,
    pub llvm_as: PathBuf,
    pub llc: PathBuf,
    pub host_lld: PathBuf,
    pub llubi: PathBuf,
    pub esp_lld: PathBuf,
    pub xtensa_gcc: PathBuf,
    pub libgcc: PathBuf,
    pub qemu: PathBuf,
    pub work_dir: PathBuf,
    pub findings_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub cpu: String,
    pub triple: String,
    pub opt_level: u8,
    pub verify_mir: bool,
    pub host_oracle: bool,
}

#[derive(Debug)]
pub struct Mismatch {
    pub case_id: usize,
    pub input_idx: usize,
    pub got: u64,
    pub expected: u64,
}

#[derive(Debug)]
pub enum BatchOutcome {
    Pass {
        cases: usize,
        pure_checksum: u64,
        compile_ms: u128,
        run_ms: u128,
        host_ms: u128,
    },
    CompileCrash {
        stderr: String,
    },
    RuntimeCrash {
        kind: &'static str,
        exccause: u32,
        epc: u32,
        excvaddr: u32,
        exit_code: Option<i32>,
    },
    Miscompiles {
        oracle: &'static str,
        mismatches: Vec<Mismatch>,
        compile_ms: u128,
        run_ms: u128,
    },
}

fn run_capture(cmd: &mut Command) -> Result<(bool, Vec<u8>, String), String> {
    let out = cmd
        .output()
        .map_err(|e| format!("failed to spawn {:?}: {e}", cmd.get_program()))?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((out.status.success(), out.stdout, stderr))
}

fn rustc_sysroot(toolchain: &str) -> Result<PathBuf, String> {
    let out = Command::new("rustc")
        .args([&format!("+{toolchain}"), "--print", "sysroot"])
        .output()
        .map_err(|e| format!("failed to run rustc +{toolchain}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rustc +{toolchain} --print sysroot failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(PathBuf::from(
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
    ))
}

fn rustc_host_triple(toolchain: &str) -> Result<String, String> {
    let out = Command::new("rustc")
        .args([&format!("+{toolchain}"), "-vV"])
        .output()
        .map_err(|e| format!("failed to run rustc +{toolchain} -vV: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rustc +{toolchain} -vV failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("host:") {
            return Ok(rest.trim().to_string());
        }
    }
    Err(format!("could not find `host:` line in `rustc +{toolchain} -vV`"))
}

impl Tools {
    pub fn discover(
        root: &Path,
        esp_toolchain: &str,
        cpu: &str,
        opt_level: u8,
        verify_mir: bool,
        host_oracle: bool,
    ) -> Result<Self, String> {
        let host_triple = rustc_host_triple("stable")?;
        let stable_sys = rustc_sysroot("stable")?;
        let esp_sys = rustc_sysroot(esp_toolchain)?;

        let exe = std::env::consts::EXE_SUFFIX;
        let host_bin_rel = Path::new("lib").join("rustlib").join(&host_triple).join("bin");
        let stable_bin = stable_sys.join(&host_bin_rel);
        let esp_bin = esp_sys.join(&host_bin_rel);

        let llvm_as = stable_bin.join(format!("llvm-as{exe}"));
        let llc = stable_bin.join(format!("llc{exe}"));
        let host_lld = stable_bin.join(format!("rust-lld{exe}"));
        let llubi = stable_bin.join(format!("llubi{exe}"));
        let esp_lld = esp_bin.join(format!("rust-lld{exe}"));

        for (name, p) in [
            ("llvm-as", &llvm_as),
            ("llc", &llc),
            ("host rust-lld", &host_lld),
            ("llubi", &llubi),
            ("esp rust-lld", &esp_lld),
        ] {
            if !p.exists() {
                return Err(format!("{name} not found at {}", p.display()));
            }
        }

        let gcc_name = match cpu {
            "esp32" => "xtensa-esp32-elf-gcc",
            "esp32s2" => "xtensa-esp32s2-elf-gcc",
            _ => "xtensa-esp32s3-elf-gcc",
        };
        let xtensa_gcc = PathBuf::from(gcc_name);
        let (ok, libgcc_out, err) =
            run_capture(Command::new(&xtensa_gcc).arg("-print-libgcc-file-name"))?;
        if !ok {
            return Err(format!("{gcc_name} -print-libgcc-file-name failed: {err}"));
        }
        let libgcc = PathBuf::from(String::from_utf8_lossy(&libgcc_out).trim().to_string());

        let local_qemu = root
            .join(".tools")
            .join("qemu")
            .join("bin")
            .join(format!("qemu-system-xtensa{exe}"));
        let qemu = if local_qemu.exists() {
            local_qemu
        } else {
            PathBuf::from("qemu-system-xtensa")
        };

        let triple = format!("xtensa-{cpu}-none-elf");
        let work_dir = root.join(".work");
        let findings_dir = root.join("findings");
        let runtime_dir = root.join("runtime");

        fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&findings_dir).map_err(|e| e.to_string())?;

        Ok(Self {
            host_triple,
            llvm_as,
            llc,
            host_lld,
            llubi,
            esp_lld,
            xtensa_gcc,
            libgcc,
            qemu,
            work_dir,
            findings_dir,
            runtime_dir,
            cpu: cpu.to_string(),
            triple,
            opt_level,
            verify_mir,
            host_oracle,
        })
    }

    /// Create a worker-local clone with its own isolated `.work/w<id>/` directory.
    pub fn for_worker(&self, worker_id: usize) -> Result<Self, String> {
        let mut clone = self.clone();
        clone.work_dir = self.work_dir.join(format!("w{worker_id}"));
        fs::create_dir_all(&clone.work_dir).map_err(|e| e.to_string())?;
        Ok(clone)
    }

    /// Assemble `crt0.S` and compile `globals.ll` once per session.
    pub fn prepare_runtime(&self) -> Result<(PathBuf, PathBuf), String> {
        let crt0_s = self.runtime_dir.join("crt0.S");
        let crt0_o = self.work_dir.join(format!("crt0_{}.o", self.cpu));
        let (ok, _, err) = run_capture(
            Command::new(&self.xtensa_gcc)
                .args(["-mtext-section-literals", "-c"])
                .arg(&crt0_s)
                .arg("-o")
                .arg(&crt0_o),
        )?;
        if !ok {
            return Err(format!("assembling crt0.S failed:\n{err}"));
        }

        let globals_ll = self.work_dir.join("globals.ll");
        let globals_bc = self.work_dir.join("globals.bc");
        let globals_o = self.work_dir.join(format!("globals_{}.o", self.cpu));
        fs::write(&globals_ll, globals_def_ir(&self.triple)).map_err(|e| e.to_string())?;
        self.assemble_ir(&globals_ll, &globals_bc)?;
        self.compile_bc_to_obj(&globals_bc, &globals_o, 0, false)?;

        Ok((crt0_o, globals_o))
    }

    pub fn assemble_ir(&self, ll: &Path, bc: &Path) -> Result<(), String> {
        let (ok, _, err) = run_capture(Command::new(&self.llvm_as).arg(ll).arg("-o").arg(bc))?;
        if !ok {
            return Err(format!("llvm-as failed on {}:\n{err}", ll.display()));
        }
        Ok(())
    }

    pub fn compile_bc_to_obj(
        &self,
        bc: &Path,
        obj: &Path,
        opt: u8,
        verify: bool,
    ) -> Result<(), String> {
        let mut cmd = Command::new(&self.esp_lld);
        cmd.args([
            "-flavor",
            "gnu",
            "-r",
            &format!("--lto-O{opt}"),
            &format!("--lto-CGO{opt}"),
            &format!("--plugin-opt=mcpu={}", self.cpu),
        ]);
        if verify {
            cmd.arg("--mllvm=-verify-machineinstrs");
        }
        cmd.arg("-o").arg(obj).arg(bc);
        let (ok, _, err) = run_capture(&mut cmd)?;
        if !ok {
            return Err(err);
        }
        Ok(())
    }

    pub fn emit_xtensa_asm(&self, ll_text: &str, out_s: &Path) -> Result<String, String> {
        let tmp_ll = self.work_dir.join("dump.ll");
        let tmp_bc = self.work_dir.join("dump.bc");
        let tmp_base = self.work_dir.join("dump_out");
        let lto_s = self.work_dir.join("dump_out.lto.s");
        let _ = fs::remove_file(&lto_s);
        fs::write(&tmp_ll, ll_text).map_err(|e| e.to_string())?;
        self.assemble_ir(&tmp_ll, &tmp_bc)?;
        let mut cmd = Command::new(&self.esp_lld);
        cmd.args([
            "-flavor",
            "gnu",
            "-r",
            &format!("--lto-O{}", self.opt_level),
            &format!("--lto-CGO{}", self.opt_level),
            &format!("--plugin-opt=mcpu={}", self.cpu),
            "--lto-emit-asm",
        ]);
        cmd.arg("-o").arg(&tmp_base).arg(&tmp_bc);
        let (ok, _, err) = run_capture(&mut cmd)?;
        if !ok {
            return Err(err);
        }
        let asm = fs::read_to_string(&lto_s).map_err(|e| e.to_string())?;
        fs::write(out_s, &asm).map_err(|e| e.to_string())?;
        Ok(asm)
    }

    /// Run `llubi` on a pure standalone case to confirm zero UB and check whether
    /// Xtensa's output matches LLVM LangRef semantics.
    pub fn verify_with_llubi(
        &self,
        case: &TestCase,
        inputs: [u32; 3],
        xtensa_got: u64,
    ) -> Result<String, String> {
        if case.uses_ptrtoint {
            return Ok("skipped (uses ptrtoint)".into());
        }
        let ll_path = self.work_dir.join("llubi_check.ll");
        let bc_path = self.work_dir.join("llubi_check.bc");
        let ir = emit_standalone_case_ir(None, case, Some((inputs, xtensa_got)));
        fs::write(&ll_path, &ir).map_err(|e| e.to_string())?;
        self.assemble_ir(&ll_path, &bc_path)?;

        let (ok, stdout, stderr) = run_capture(Command::new(&self.llubi).arg(&bc_path))?;
        let combined = format!("{}{}", String::from_utf8_lossy(&stdout), stderr);
        if ok {
            Ok("llubi: UB-free, matched xtensa_got".into())
        } else if combined.to_lowercase().contains("ub")
            || combined.to_lowercase().contains("poison")
            || combined.to_lowercase().contains("undef")
            || combined.to_lowercase().contains("error")
        {
            Ok(format!("llubi: POTENTIAL GENERATOR UB! {}", combined.trim()))
        } else {
            Ok("llubi: UB-free, CONFIRMED xtensa_got != LangRef!".into())
        }
    }

    fn execute_qemu(&self, elf: &Path) -> Result<(std::process::ExitStatus, Vec<u8>), &'static str> {
        let mut child = Command::new(&self.qemu)
            .args([
                "-M",
                "sim",
                "-cpu",
                &self.cpu,
                "-semihosting-config",
                "enable=on,target=native",
                "-nographic",
                "-monitor",
                "none",
                "-serial",
                "none",
                "-kernel",
            ])
            .arg(elf)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| "SPAWN_FAILED")?;

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(4));
                }
                Err(_) => break None,
            }
        };
        let Some(status) = status else {
            return Err("TIMEOUT");
        };

        let mut stdout = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            use std::io::Read;
            let _ = out.read_to_end(&mut stdout);
        }
        Ok((status, stdout))
    }

    fn parse_records(stdout: &[u8]) -> Vec<(u32, u32, u32, u32, u32)> {
        let mut out = Vec::new();
        let text = String::from_utf8_lossy(stdout);
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("R") {
                continue;
            }
            let (Some(s0), Some(s1), Some(s2), Some(s3), Some(s4)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            if let (Ok(tag), Ok(w1), Ok(w2), Ok(w3), Ok(w4)) = (
                u32::from_str_radix(s0, 16),
                u32::from_str_radix(s1, 16),
                u32::from_str_radix(s2, 16),
                u32::from_str_radix(s3, 16),
                u32::from_str_radix(s4, 16),
            ) {
                out.push((tag, w1, w2, w3, w4));
            }
        }
        out
    }

    pub fn run_batch(&self, batch: &Batch, crt0_o: &Path, globals_o: &Path) -> BatchOutcome {
        let t_compile = Instant::now();

        let test_ll = self.work_dir.join("test.ll");
        let test_bc = self.work_dir.join("test.bc");
        let test_o = self.work_dir.join("test.o");
        let ref_ll = self.work_dir.join("ref.ll");
        let ref_bc = self.work_dir.join("ref.bc");
        let ref_o = self.work_dir.join("ref.o");
        let drv_ll = self.work_dir.join("driver.ll");
        let drv_bc = self.work_dir.join("driver.bc");
        let drv_o = self.work_dir.join("driver.o");
        let elf = self.work_dir.join("batch.elf");

        let test_src = emit_test_module(&self.triple, &batch.cases);
        let ref_src = emit_ref_module(&self.triple, &batch.cases);
        let drv_src = emit_driver_module(&self.triple, &batch.cases);

        if let Err(e) = fs::write(&test_ll, &test_src)
            .and_then(|_| fs::write(&ref_ll, &ref_src))
            .and_then(|_| fs::write(&drv_ll, &drv_src))
        {
            return BatchOutcome::CompileCrash {
                stderr: format!("io error: {e}"),
            };
        }

        if let Err(e) = self.assemble_ir(&test_ll, &test_bc) {
            return BatchOutcome::CompileCrash { stderr: e };
        }
        if let Err(e) = self.compile_bc_to_obj(&test_bc, &test_o, self.opt_level, self.verify_mir) {
            return BatchOutcome::CompileCrash { stderr: e };
        }
        if let Err(e) = self
            .assemble_ir(&ref_ll, &ref_bc)
            .and_then(|_| self.compile_bc_to_obj(&ref_bc, &ref_o, 0, false))
        {
            return BatchOutcome::CompileCrash {
                stderr: format!("ref compile failed:\n{e}"),
            };
        }
        if let Err(e) = self
            .assemble_ir(&drv_ll, &drv_bc)
            .and_then(|_| self.compile_bc_to_obj(&drv_bc, &drv_o, 0, false))
        {
            return BatchOutcome::CompileCrash {
                stderr: format!("driver compile failed:\n{e}"),
            };
        }

        let link_ld = self.runtime_dir.join("link.ld");
        let (ok, _, err) = match run_capture(
            Command::new(&self.esp_lld)
                .args(["-flavor", "gnu", "-T"])
                .arg(&link_ld)
                .arg(crt0_o)
                .arg(globals_o)
                .arg(&test_o)
                .arg(&ref_o)
                .arg(&drv_o)
                .arg(&self.libgcc)
                .arg("-o")
                .arg(&elf),
        ) {
            Ok(v) => v,
            Err(e) => return BatchOutcome::CompileCrash { stderr: e },
        };
        if !ok {
            return BatchOutcome::CompileCrash {
                stderr: format!("link failed:\n{err}"),
            };
        }
        let compile_ms = t_compile.elapsed().as_millis();

        let t_run = Instant::now();
        let (status, stdout) = match self.execute_qemu(&elf) {
            Ok(v) => v,
            Err(kind) => {
                return BatchOutcome::RuntimeCrash {
                    kind,
                    exccause: 0,
                    epc: 0,
                    excvaddr: 0,
                    exit_code: None,
                };
            }
        };
        let run_ms = t_run.elapsed().as_millis();

        let mut mismatches = Vec::new();
        let mut summary: Option<(u32, u64, u32)> = None;

        for (tag, w1, w2, w3, w4) in Self::parse_records(&stdout) {
            if tag == 0xDEAD_0001 || tag == 0xDEAD_0002 {
                return BatchOutcome::RuntimeCrash {
                    kind: if tag == 0xDEAD_0001 {
                        "EXCEPTION"
                    } else {
                        "DOUBLE_EXCEPTION"
                    },
                    exccause: w1,
                    epc: w2,
                    excvaddr: w3,
                    exit_code: status.code(),
                };
            } else if tag == 0xFFFF_FFFF {
                let chk = (w2 as u64) | ((w3 as u64) << 32);
                summary = Some((w1, chk, w4));
            } else {
                let case_id = (tag >> 8) as usize;
                let input_idx = (tag & 0xff) as usize;
                let got = (w1 as u64) | ((w2 as u64) << 32);
                let expected = (w3 as u64) | ((w4 as u64) << 32);
                mismatches.push(Mismatch {
                    case_id,
                    input_idx,
                    got,
                    expected,
                });
            }
        }

        if !mismatches.is_empty() {
            return BatchOutcome::Miscompiles {
                oracle: "xtensa-O3-vs-O0",
                mismatches,
                compile_ms,
                run_ms,
            };
        }

        let Some((count, xtensa_chk, 0)) = summary.filter(|_| status.success()) else {
            return BatchOutcome::RuntimeCrash {
                kind: "NO_SUMMARY",
                exccause: 0,
                epc: 0,
                excvaddr: 0,
                exit_code: status.code(),
            };
        };

        // Cross-target x86_64 host oracle on the pure subset!
        // Catches bugs present at BOTH -O0 and -O3 on Xtensa!
        let mut host_ms = 0u128;
        if self.host_oracle && batch.cases.iter().any(|c| !c.uses_ptrtoint) {
            let t_host = Instant::now();
            match HostDll::build_and_load(
                &self.host_triple,
                &self.llc,
                &self.host_lld,
                &self.work_dir,
                &batch.cases,
            ) {
                Ok(dll) => {
                    match dll.batch_checksum() {
                        Ok(host_chk) => {
                            host_ms = t_host.elapsed().as_millis();
                            if host_chk != xtensa_chk {
                                // Isolate exact disagreeing cases in a single dump QEMU run!
                                let host_mismatches = self.isolate_host_mismatches(
                                    batch, &dll, crt0_o, globals_o, &test_o,
                                );
                                return BatchOutcome::Miscompiles {
                                    oracle: "xtensa-vs-host",
                                    mismatches: host_mismatches,
                                    compile_ms,
                                    run_ms: run_ms + host_ms,
                                };
                            }
                        }
                        Err(e) => {
                            return BatchOutcome::CompileCrash {
                                stderr: format!("host oracle eval failed: {e}"),
                            };
                        }
                    }
                }
                Err(e) => {
                    return BatchOutcome::CompileCrash {
                        stderr: format!("host oracle build failed:\n{e}"),
                    };
                }
            }
        }

        BatchOutcome::Pass {
            cases: count as usize,
            pure_checksum: xtensa_chk,
            compile_ms,
            run_ms,
            host_ms,
        }
    }

    /// When Xtensa's pure batch checksum disagrees with x86_64 host, link `test.o` with a
    /// dump driver that outputs every pure `(case_id, input_idx) -> xtensa_got` and diff
    /// each against `HostDll::eval_case`.
    fn isolate_host_mismatches(
        &self,
        batch: &Batch,
        dll: &HostDll,
        crt0_o: &Path,
        globals_o: &Path,
        test_o: &Path,
    ) -> Vec<Mismatch> {
        let dump_ll = self.work_dir.join("dump_drv.ll");
        let dump_bc = self.work_dir.join("dump_drv.bc");
        let dump_o = self.work_dir.join("dump_drv.o");
        let dump_elf = self.work_dir.join("dump.elf");
        let link_ld = self.runtime_dir.join("link.ld");

        let src = emit_dump_driver_module(&self.triple, &batch.cases);
        if fs::write(&dump_ll, src).is_err()
            || self.assemble_ir(&dump_ll, &dump_bc).is_err()
            || self.compile_bc_to_obj(&dump_bc, &dump_o, 0, false).is_err()
        {
            return Vec::new();
        }
        let Ok((true, _, _)) = run_capture(
            Command::new(&self.esp_lld)
                .args(["-flavor", "gnu", "-T"])
                .arg(&link_ld)
                .arg(crt0_o)
                .arg(globals_o)
                .arg(test_o)
                .arg(&dump_o)
                .arg(&self.libgcc)
                .arg("-o")
                .arg(&dump_elf),
        ) else {
            return Vec::new();
        };

        let Ok((_, stdout)) = self.execute_qemu(&dump_elf) else {
            return Vec::new();
        };

        let mut xtensa_vals: HashMap<(usize, usize), u64> = HashMap::new();
        for (tag, w1, w2, _, _) in Self::parse_records(&stdout) {
            if tag == 0xFFFF_FFFF || tag == 0xDEAD_0001 || tag == 0xDEAD_0002 {
                continue;
            }
            let cid = (tag >> 8) as usize;
            let iidx = (tag & 0xff) as usize;
            xtensa_vals.insert((cid, iidx), (w1 as u64) | ((w2 as u64) << 32));
        }

        let mut out = Vec::new();
        for c in &batch.cases {
            if c.uses_ptrtoint {
                continue;
            }
            for (iidx, &[a, b, cv]) in c.inputs.iter().enumerate() {
                if let (Some(&got), Ok(exp)) = (
                    xtensa_vals.get(&(c.id, iidx)),
                    dll.eval_case(c.id as u32, a, b, cv),
                ) && got != exp
                {
                    out.push(Mismatch {
                        case_id: c.id,
                        input_idx: iidx,
                        got,
                        expected: exp,
                    });
                }
            }
        }
        out
    }

    /// Binary-search a crashing batch down to the single offending `TestCase`.
    pub fn bisect_compile_crash(&self, batch: &Batch) -> Option<(TestCase, String)> {
        let mut lo = 0usize;
        let mut hi = batch.cases.len();
        let mut last_err = String::new();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let left_src = emit_test_module(&self.triple, &batch.cases[lo..mid]);
            let ll = self.work_dir.join("bisect.ll");
            let bc = self.work_dir.join("bisect.bc");
            let obj = self.work_dir.join("bisect.o");
            let _ = fs::write(&ll, &left_src);
            let crashed = self
                .assemble_ir(&ll, &bc)
                .and_then(|_| self.compile_bc_to_obj(&bc, &obj, self.opt_level, self.verify_mir))
                .err();
            if let Some(err) = crashed {
                last_err = err;
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let case = batch.cases.get(lo)?.clone();
        if last_err.is_empty() {
            let src = emit_test_module(&self.triple, std::slice::from_ref(&case));
            let ll = self.work_dir.join("bisect.ll");
            let bc = self.work_dir.join("bisect.bc");
            let obj = self.work_dir.join("bisect.o");
            let _ = fs::write(&ll, &src);
            last_err = self
                .assemble_ir(&ll, &bc)
                .and_then(|_| self.compile_bc_to_obj(&bc, &obj, self.opt_level, self.verify_mir))
                .err()?;
        }
        Some((case, last_err))
    }

    /// Binary-search a runtime-crashing batch down to the single offending `TestCase`.
    pub fn bisect_runtime_crash(
        &self,
        batch: &Batch,
        crt0_o: &Path,
        globals_o: &Path,
    ) -> Option<TestCase> {
        let mut lo = 0usize;
        let mut hi = batch.cases.len();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let sub = Batch {
                cases: batch.cases[lo..mid].to_vec(),
            };
            if matches!(
                self.run_batch(&sub, crt0_o, globals_o),
                BatchOutcome::RuntimeCrash { .. }
            ) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        batch.cases.get(lo).cloned()
    }

    /// Save a confirmed finding (`.ll`, `.s`, and `.txt` summary) to `findings/`.
    pub fn save_finding(
        &self,
        prefix: &str,
        case: &TestCase,
        details: &str,
    ) -> Result<PathBuf, String> {
        let base = format!("{prefix}_{}", case.name);
        let ll_path = self.findings_dir.join(format!("{base}.ll"));
        let s_path = self.findings_dir.join(format!("{base}.s"));
        let txt_path = self.findings_dir.join(format!("{base}.txt"));

        let standalone = emit_standalone_case_ir(Some(&self.triple), case, None);
        fs::write(&ll_path, &standalone).map_err(|e| e.to_string())?;
        let asm_note = match self.emit_xtensa_asm(&standalone, &s_path) {
            Ok(_) => format!("Assembly saved to {}", s_path.display()),
            Err(e) => format!("Assembly emission failed:\n{e}"),
        };
        let summary = format!(
            "Case: {} (category: {}, uses_ptrtoint: {})\nCPU: {}  Opt: -O{}\n{details}\n{asm_note}\n",
            case.name,
            case.category.label(),
            case.uses_ptrtoint,
            self.cpu,
            self.opt_level
        );
        fs::write(&txt_path, summary).map_err(|e| e.to_string())?;
        Ok(ll_path)
    }

    pub fn spot_check_pure_with_llubi(&self, batch: &Batch) -> Vec<(usize, String)> {
        let mut issues = Vec::new();
        for c in &batch.cases {
            if c.uses_ptrtoint {
                continue;
            }
            let ll_path = self.work_dir.join("llubi_spot.ll");
            let bc_path = self.work_dir.join("llubi_spot.bc");
            let ir = emit_standalone_case_ir(None, c, Some((c.inputs[0], 0)));
            if fs::write(&ll_path, &ir).is_err() || self.assemble_ir(&ll_path, &bc_path).is_err() {
                continue;
            }
            if let Ok((_, stdout, stderr)) = run_capture(Command::new(&self.llubi).arg(&bc_path)) {
                let text = format!("{}{}", String::from_utf8_lossy(&stdout), stderr);
                if text.to_lowercase().contains("ub")
                    || text.to_lowercase().contains("poison")
                    || text.to_lowercase().contains("undef")
                {
                    issues.push((c.id, text.trim().to_string()));
                }
            }
        }
        issues
    }
}
