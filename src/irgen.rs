use std::fmt::Write;

use crate::rng::Rng;

pub const XTENSA_DATALAYOUT: &str = "e-m:e-p:32:32-i64:64-i128:128-n32";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    SelfTest,
    GlobalPtr,
    IntLegalize,
    BitOps,
    Memory,
    ControlFlowAbi,
    FloatFpu,
    Atomics,
    SretVlaLoops,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::SelfTest => "self-test",
            Category::GlobalPtr => "global-ptr",
            Category::IntLegalize => "int-legalize",
            Category::BitOps => "bit-ops",
            Category::Memory => "memory",
            Category::ControlFlowAbi => "cf-abi",
            Category::FloatFpu => "float-fpu",
            Category::Atomics => "atomics",
            Category::SretVlaLoops => "sret-vla-loops",
        }
    }
}

#[derive(Clone, Debug)]
pub struct TestCase {
    pub id: usize,
    pub name: String,
    pub category: Category,
    /// True if the function's result depends on runtime pointer addresses (`ptrtoint`),
    /// so cross-target host/llubi numeric comparison isn't meaningful (only same-ELF
    /// barriered `-O0` reference comparison applies).
    pub uses_ptrtoint: bool,
    /// Input triplets `(a, b, c)` fed to the function.
    pub inputs: Vec<[u32; 3]>,
    /// Helper functions (if any) required by `test_ir` (with `test_` prefix).
    pub test_helpers: String,
    /// Helper functions (if any) required by `ref_ir` (with `ref_` prefix).
    pub ref_helpers: String,
    /// Definition of `define dso_local i64 @test_<id>(i32 %a, i32 %b, i32 %c)`.
    pub test_ir: String,
    /// Definition of `define dso_local i64 @ref_<id>(i32 %a, i32 %b, i32 %c)` with
    /// global references routed through `@__opaque_ptr`.
    pub ref_ir: String,
}

#[derive(Clone, Debug)]
pub struct Batch {
    pub cases: Vec<TestCase>,
}

/// Shared read-only globals linked into every ELF once (`globals.o`).
/// `link.ld` places `.rodata` at `0x3ff8004c` (intentionally non-256-aligned)
/// so pointer low-byte bugs are never masked by 0x...00 alignment luck.
pub fn globals_def_ir(triple: &str) -> String {
    format!(
        r#"target datalayout = "{XTENSA_DATALAYOUT}"
target triple = "{triple}"

@G_U32   = dso_local constant i32 1610739712, align 4
@G_U32_B = dso_local constant i32 287454020, align 4
@G_U64   = dso_local constant i64 81985529216486895, align 8
@G_BYTES = dso_local constant [32 x i8] [i8 17, i8 34, i8 51, i8 68, i8 85, i8 102, i8 119, i8 -120, i8 -103, i8 -86, i8 -69, i8 -52, i8 -35, i8 -18, i8 -1, i8 1, i8 19, i8 55, i8 91, i8 127, i8 -128, i8 -64, i8 -32, i8 -16, i8 42, i8 73, i8 105, i8 -99, i8 -55, i8 -11, i8 6, i8 94], align 4
@G_I32S  = dso_local constant [8 x i32] [i32 0, i32 1, i32 -1, i32 2147483647, i32 -2147483648, i32 1610739712, i32 305419896, i32 -559038737], align 4
"#
    )
}

pub fn intrinsics_decl_ir() -> &'static str {
    r#"declare i32 @llvm.fshl.i32(i32, i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)
declare i64 @llvm.fshl.i64(i64, i64, i64)
declare i64 @llvm.fshr.i64(i64, i64, i64)
declare i32 @llvm.ctlz.i32(i32, i1 immarg)
declare i32 @llvm.cttz.i32(i32, i1 immarg)
declare i64 @llvm.ctlz.i64(i64, i1 immarg)
declare i64 @llvm.cttz.i64(i64, i1 immarg)
declare i32 @llvm.ctpop.i32(i32)
declare i32 @llvm.bswap.i32(i32)
declare i64 @llvm.bswap.i64(i64)
declare i32 @llvm.bitreverse.i32(i32)
declare i16 @llvm.bswap.i16(i16)
declare {i32, i1} @llvm.uadd.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.sadd.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.usub.with.overflow.i32(i32, i32)
declare {i64, i1} @llvm.uadd.with.overflow.i64(i64, i64)
declare float @llvm.fabs.f32(float)
declare double @llvm.fabs.f64(double)
declare float @llvm.copysign.f32(float, float)
"#
}

pub fn globals_decl_ir() -> String {
    format!(
        r#"@G_U32   = external dso_local constant i32, align 4
@G_U32_B = external dso_local constant i32, align 4
@G_U64   = external dso_local constant i64, align 8
@G_BYTES = external dso_local constant [32 x i8], align 4
@G_I32S  = external dso_local constant [8 x i32], align 4

declare ptr @__opaque_ptr(ptr)
declare i32 @__opaque_i32(i32)
declare i64 @__opaque_i64(i64)

{}
"#,
        intrinsics_decl_ir()
    )
}

/// Emit `test.ll` containing all `@test_<id>` definitions for a batch.
pub fn emit_test_module(triple: &str, cases: &[TestCase]) -> String {
    let mut s = String::with_capacity(cases.len() * 1024);
    let _ = writeln!(s, "target datalayout = \"{XTENSA_DATALAYOUT}\"");
    let _ = writeln!(s, "target triple = \"{triple}\"\n");
    s.push_str(&globals_decl_ir());
    for c in cases {
        if !c.test_helpers.is_empty() {
            s.push_str(&c.test_helpers);
            s.push('\n');
        }
        s.push_str(&c.test_ir);
        s.push('\n');
    }
    s
}

/// Emit `ref.ll` containing all `@ref_<id>` definitions for a batch.
pub fn emit_ref_module(triple: &str, cases: &[TestCase]) -> String {
    let mut s = String::with_capacity(cases.len() * 1024);
    let _ = writeln!(s, "target datalayout = \"{XTENSA_DATALAYOUT}\"");
    let _ = writeln!(s, "target triple = \"{triple}\"\n");
    s.push_str(&globals_decl_ir());
    for c in cases {
        if !c.ref_helpers.is_empty() {
            s.push_str(&c.ref_helpers);
            s.push('\n');
        }
        s.push_str(&c.ref_ir);
        s.push('\n');
    }
    s
}

/// Emit `driver.ll` containing `@fuzz_main() -> i32`, which calls every `(@test_i, @ref_i)`
/// pair on all input triplets, reports every mismatch via `@__sim_report`, and writes a
/// final summary record with tag `0xFFFFFFFF`.
pub fn emit_driver_module(triple: &str, cases: &[TestCase]) -> String {
    let mut s = String::with_capacity(cases.len() * 512);
    let _ = writeln!(s, "target datalayout = \"{XTENSA_DATALAYOUT}\"");
    let _ = writeln!(s, "target triple = \"{triple}\"\n");
    s.push_str("declare void @__sim_report(i32, i32, i32, i32, i32)\n");
    for c in cases {
        let _ = writeln!(s, "declare i64 @test_{}(i32, i32, i32)", c.id);
        let _ = writeln!(s, "declare i64 @ref_{}(i32, i32, i32)", c.id);
    }
    s.push_str("\ndefine dso_local i32 @fuzz_main() {\nentry:\n");
    s.push_str("  %fails = alloca i32, align 4\n");
    s.push_str("  %chk = alloca i64, align 8\n");
    s.push_str("  store i32 0, ptr %fails, align 4\n");
    s.push_str("  store i64 0, ptr %chk, align 8\n");

    let mut step = 0usize;
    for c in cases {
        for (inp_idx, &[a, b, cv]) in c.inputs.iter().enumerate() {
            step += 1;
            let _ = writeln!(
                s,
                "  %got_{step} = call i64 @test_{}(i32 {}, i32 {}, i32 {})",
                c.id, a as i32, b as i32, cv as i32
            );
            let _ = writeln!(
                s,
                "  %exp_{step} = call i64 @ref_{}(i32 {}, i32 {}, i32 {})",
                c.id, a as i32, b as i32, cv as i32
            );
            if !c.uses_ptrtoint {
                let _ = writeln!(s, "  %c0_{step} = load i64, ptr %chk, align 8");
                let _ = writeln!(s, "  %c1_{step} = mul i64 %c0_{step}, 6364136223846793005");
                let _ = writeln!(s, "  %c2_{step} = xor i64 %c1_{step}, %got_{step}");
                let _ = writeln!(s, "  store i64 %c2_{step}, ptr %chk, align 8");
            }
            let _ = writeln!(s, "  %eq_{step} = icmp eq i64 %got_{step}, %exp_{step}");
            let _ = writeln!(
                s,
                "  br i1 %eq_{step}, label %ok_{step}, label %bad_{step}"
            );
            let _ = writeln!(s, "bad_{step}:");
            let _ = writeln!(s, "  %glo_{step} = trunc i64 %got_{step} to i32");
            let _ = writeln!(s, "  %gs_{step} = lshr i64 %got_{step}, 32");
            let _ = writeln!(s, "  %ghi_{step} = trunc i64 %gs_{step} to i32");
            let _ = writeln!(s, "  %elo_{step} = trunc i64 %exp_{step} to i32");
            let _ = writeln!(s, "  %es_{step} = lshr i64 %exp_{step}, 32");
            let _ = writeln!(s, "  %ehi_{step} = trunc i64 %es_{step} to i32");
            let tag = ((c.id as u32) << 8) | (inp_idx as u32 & 0xff);
            let _ = writeln!(
                s,
                "  call void @__sim_report(i32 {}, i32 %glo_{step}, i32 %ghi_{step}, i32 %elo_{step}, i32 %ehi_{step})",
                tag as i32
            );
            let _ = writeln!(s, "  %f0_{step} = load i32, ptr %fails, align 4");
            let _ = writeln!(s, "  %f1_{step} = add i32 %f0_{step}, 1");
            let _ = writeln!(s, "  store i32 %f1_{step}, ptr %fails, align 4");
            let _ = writeln!(s, "  br label %ok_{step}");
            let _ = writeln!(s, "ok_{step}:");
        }
    }

    s.push_str("  %final_chk = load i64, ptr %chk, align 8\n");
    s.push_str("  %chk_lo = trunc i64 %final_chk to i32\n");
    s.push_str("  %chk_s = lshr i64 %final_chk, 32\n");
    s.push_str("  %chk_hi = trunc i64 %chk_s to i32\n");
    s.push_str("  %final_fails = load i32, ptr %fails, align 4\n");
    let _ = writeln!(
        s,
        "  call void @__sim_report(i32 -1, i32 {}, i32 %chk_lo, i32 %chk_hi, i32 %final_fails)",
        cases.len()
    );
    s.push_str("  %has_fail = icmp ne i32 %final_fails, 0\n");
    s.push_str("  %rc = zext i1 %has_fail to i32\n");
    s.push_str("  ret i32 %rc\n}\n");
    s
}

/// Emit a driver that evaluates every pure case on Xtensa and reports its result for
/// per-case comparison against the host x86_64 oracle when a batch checksum diverges.
pub fn emit_dump_driver_module(triple: &str, cases: &[TestCase]) -> String {
    let mut s = String::with_capacity(cases.len() * 256);
    let _ = writeln!(s, "target datalayout = \"{XTENSA_DATALAYOUT}\"");
    let _ = writeln!(s, "target triple = \"{triple}\"\n");
    s.push_str("declare void @__sim_report(i32, i32, i32, i32, i32)\n");
    for c in cases {
        if !c.uses_ptrtoint {
            let _ = writeln!(s, "declare i64 @test_{}(i32, i32, i32)", c.id);
        }
    }
    s.push_str("\ndefine dso_local i32 @fuzz_main() {\nentry:\n");
    let mut step = 0usize;
    for c in cases {
        if c.uses_ptrtoint {
            continue;
        }
        for (inp_idx, &[a, b, cv]) in c.inputs.iter().enumerate() {
            step += 1;
            let _ = writeln!(
                s,
                "  %got_{step} = call i64 @test_{}(i32 {}, i32 {}, i32 {})",
                c.id, a as i32, b as i32, cv as i32
            );
            let _ = writeln!(s, "  %glo_{step} = trunc i64 %got_{step} to i32");
            let _ = writeln!(s, "  %gs_{step} = lshr i64 %got_{step}, 32");
            let _ = writeln!(s, "  %ghi_{step} = trunc i64 %gs_{step} to i32");
            let tag = ((c.id as u32) << 8) | (inp_idx as u32 & 0xff);
            let _ = writeln!(
                s,
                "  call void @__sim_report(i32 {}, i32 %glo_{step}, i32 %ghi_{step}, i32 0, i32 0)",
                tag as i32
            );
        }
    }
    s.push_str("  call void @__sim_report(i32 -1, i32 0, i32 0, i32 0, i32 0)\n");
    s.push_str("  ret i32 0\n}\n");
    s
}

/// Emit a standalone single-case `.ll` suitable for `llvm-reduce` / bug reports / `llubi`.
pub fn emit_standalone_case_ir(
    triple: Option<&str>,
    case: &TestCase,
    with_llubi_main: Option<([u32; 3], u64)>,
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "; Case: {} (category: {})", case.name, case.category.label());
    let _ = writeln!(s, "target datalayout = \"{XTENSA_DATALAYOUT}\"");
    if let Some(t) = triple {
        let _ = writeln!(s, "target triple = \"{t}\"");
    }
    s.push('\n');
    s.push_str("@G_U32   = dso_local constant i32 1610739712, align 4\n");
    s.push_str("@G_U32_B = dso_local constant i32 287454020, align 4\n");
    s.push_str("@G_U64   = dso_local constant i64 81985529216486895, align 8\n");
    s.push_str("@G_BYTES = dso_local constant [32 x i8] [i8 17, i8 34, i8 51, i8 68, i8 85, i8 102, i8 119, i8 -120, i8 -103, i8 -86, i8 -69, i8 -52, i8 -35, i8 -18, i8 -1, i8 1, i8 19, i8 55, i8 91, i8 127, i8 -128, i8 -64, i8 -32, i8 -16, i8 42, i8 73, i8 105, i8 -99, i8 -55, i8 -11, i8 6, i8 94], align 4\n");
    s.push_str("@G_I32S  = dso_local constant [8 x i32] [i32 0, i32 1, i32 -1, i32 2147483647, i32 -2147483648, i32 1610739712, i32 305419896, i32 -559038737], align 4\n\n");
    s.push_str(intrinsics_decl_ir());
    s.push('\n');
    if !case.test_helpers.is_empty() {
        s.push_str(&case.test_helpers);
        s.push('\n');
    }
    s.push_str(&case.test_ir);
    s.push('\n');

    if let Some(([a, b, c], xtensa_got)) = with_llubi_main {
        let _ = writeln!(
            s,
            "define dso_local i32 @main() {{\n  %r = call i64 @test_{}(i32 {}, i32 {}, i32 {})\n  %ok = icmp eq i64 %r, {}\n  %rc = select i1 %ok, i32 0, i32 1\n  ret i32 %rc\n}}",
            case.id, a as i32, b as i32, c as i32, xtensa_got as i64
        );
    }
    s
}

fn make_barriered_ref(id: usize, raw_body: &str, helper_rename: Option<(&str, &str)>) -> String {
    let mut body = raw_body.to_string();
    let globals = [
        ("@G_U32_B", "%__g_u32_b"),
        ("@G_U32", "%__g_u32"),
        ("@G_U64", "%__g_u64"),
        ("@G_BYTES", "%__g_bytes"),
        ("@G_I32S", "%__g_i32s"),
    ];
    let mut prelude = String::new();
    for (g, local) in globals {
        if body.contains(g) {
            let _ = writeln!(prelude, "  {local} = call ptr @__opaque_ptr(ptr {g})");
            body = body.replace(g, local);
        }
    }
    if let Some((from, to)) = helper_rename {
        body = body.replace(from, to);
    }
    format!(
        "define dso_local i64 @ref_{id}(i32 %a, i32 %b, i32 %c) {{\nentry:\n{prelude}{body}}}\n"
    )
}

fn make_test_fn(id: usize, raw_body: &str) -> String {
    format!("define dso_local i64 @test_{id}(i32 %a, i32 %b, i32 %c) {{\nentry:\n{raw_body}}}\n")
}

// =============================================================================
// Built-in Self-Test Batch
// =============================================================================

pub fn build_self_test_batch() -> Batch {
    let mut cases = Vec::new();

    // 0. Deep recursion (28 frames) verifying WindowOverflow/Underflow 4/8/12 vectors
    {
        let id = 0;
        let test_helpers = r#"define internal i32 @rec_test_0(i32 %n, i32 %acc) noinline {
entry:
  %done = icmp eq i32 %n, 0
  br i1 %done, label %ret, label %step
step:
  %n1 = sub i32 %n, 1
  %acc1 = add i32 %acc, %n
  %r = call i32 @rec_test_0(i32 %n1, i32 %acc1)
  ret i32 %r
ret:
  ret i32 %acc
}
"#
        .to_string();
        let ref_helpers = test_helpers.replace("@rec_test_0", "@rec_ref_0");
        let body = r#"  %n = and i32 %a, 31
  %r = call i32 @rec_test_0(i32 %n, i32 %b)
  %ext = zext i32 %r to i64
  ret i64 %ext
"#;
        cases.push(TestCase {
            id,
            name: "self_window_recursion".into(),
            category: Category::SelfTest,
            uses_ptrtoint: false,
            inputs: vec![[20, 7, 0], [0, 42, 0], [28, 100, 0]],
            test_helpers,
            ref_helpers,
            test_ir: make_test_fn(id, body),
            ref_ir: make_barriered_ref(id, body, Some(("@rec_test_0", "@rec_ref_0"))),
        });
    }

    // 1. Exact user-reported LLVM 23.1.2 Xtensa l8ui miscompilation
    {
        let id = 1;
        let body = r#"  %p = ptrtoint ptr @G_U32 to i8
  %z = zext i8 %p to i32
  %ext = zext i32 %z to i64
  ret i64 %ext
"#;
        cases.push(TestCase {
            id,
            name: "self_known_l8ui_low_byte".into(),
            category: Category::SelfTest,
            uses_ptrtoint: true,
            inputs: vec![[0, 0, 0]],
            test_helpers: String::new(),
            ref_helpers: String::new(),
            test_ir: make_test_fn(id, body),
            ref_ir: make_barriered_ref(id, body, None),
        });
    }

    // 2. Pure sanity covering FPU, s32c1i atomics, i64, unaligned load — verified on BOTH Xtensa & x86_64 host!
    {
        let id = 2;
        let body = r#"  %a16 = trunc i32 %a to i16
  %b16 = trunc i32 %b to i16
  %fa = sitofp i16 %a16 to float
  %fb = sitofp i16 %b16 to float
  %fm = fmul float %fa, 0.5
  %fs = fadd float %fm, %fb
  %fc = fadd float %fs, 0.0
  %fbits = bitcast float %fc to i32
  %slot = alloca i32, align 4
  store i32 %fbits, ptr %slot, align 4
  %old = atomicrmw add ptr %slot, i32 %c seq_cst
  %cur = load atomic i32, ptr %slot seq_cst, align 4
  %o64 = zext i32 %old to i64
  %c64 = zext i32 %cur to i64
  %hi = shl i64 %o64, 32
  %ret = or i64 %hi, %c64
  ret i64 %ret
"#;
        cases.push(TestCase {
            id,
            name: "self_pure_fpu_atomic_sanity".into(),
            category: Category::SelfTest,
            uses_ptrtoint: false,
            inputs: vec![
                [1234, 5678, 99],
                [0xffff_ff00, 42, 0x1234_5678],
                [0, 0, 1],
            ],
            test_helpers: String::new(),
            ref_helpers: String::new(),
            test_ir: make_test_fn(id, body),
            ref_ir: make_barriered_ref(id, body, None),
        });
    }

    Batch { cases }
}

// =============================================================================
// Random UB-Free Targeted IR Generator
// =============================================================================

#[derive(Clone, Copy, Debug)]
pub struct GenConfig {
    pub batch_size: usize,
    /// When true, avoids emitting the already-known constant-pool `l32r + l8ui/l16ui`
    /// double-deref patterns so fuzzing focuses on finding *new* bugs.
    pub skip_known_l8ui: bool,
}

pub fn generate_batch(seed: u64, cfg: GenConfig) -> Batch {
    let mut rng = Rng::new(seed);
    let mut cases = Vec::with_capacity(cfg.batch_size);

    for id in 0..cfg.batch_size {
        let inputs = vec![
            [
                rng.interesting_u32(),
                rng.interesting_u32(),
                rng.interesting_u32(),
            ],
            [
                rng.interesting_u32(),
                rng.interesting_u32(),
                rng.interesting_u32(),
            ],
            [rng.next_u32(), rng.next_u32(), rng.next_u32()],
        ];

        // Weighted across all 8 backend stress categories
        let cat = match rng.range(16) {
            0..=1 => Category::GlobalPtr,
            2..=3 => Category::IntLegalize,
            4..=5 => Category::BitOps,
            6..=7 => Category::Memory,
            8..=9 => Category::ControlFlowAbi,
            10..=11 => Category::FloatFpu,
            12..=13 => Category::Atomics,
            _ => Category::SretVlaLoops,
        };

        let case = match cat {
            Category::GlobalPtr => gen_global_ptr(&mut rng, id, inputs, cfg.skip_known_l8ui),
            Category::IntLegalize => gen_int_legalize(&mut rng, id, inputs),
            Category::BitOps => gen_bit_ops(&mut rng, id, inputs),
            Category::Memory => gen_memory(&mut rng, id, inputs),
            Category::ControlFlowAbi => gen_cf_abi(&mut rng, id, inputs),
            Category::FloatFpu => gen_float_fpu(&mut rng, id, inputs),
            Category::Atomics => gen_atomics(&mut rng, id, inputs),
            Category::SretVlaLoops => gen_sret_vla_loops(&mut rng, id, inputs),
            Category::SelfTest => unreachable!(),
        };
        cases.push(case);
    }

    Batch { cases }
}

/// Category 1: Globals, `ptrtoint`, GEPs, constant-pool `L32R`, byte-splitting/reassembly.
fn gen_global_ptr(
    rng: &mut Rng,
    id: usize,
    inputs: Vec<[u32; 3]>,
    skip_known_l8ui: bool,
) -> TestCase {
    let globals = ["@G_U32", "@G_U32_B", "@G_U64", "@G_BYTES", "@G_I32S"];
    let g1 = *rng.pick(&globals);
    let g2 = *rng.pick(&globals);
    let mut body = String::new();

    let variant = if skip_known_l8ui {
        // Skip variants 0 & 3 (direct constant-pool l8ui/l16ui double-deref)
        *rng.pick(&[1usize, 2, 4, 5])
    } else {
        rng.range(6)
    };

    let uses_ptrtoint = match variant {
        0 => {
            let w = *rng.pick(&[8, 16]);
            let ext = *rng.pick(&["zext", "sext"]);
            let _ = writeln!(body, "  %p = ptrtoint ptr {g1} to i{w}");
            let _ = writeln!(body, "  %e = {ext} i{w} %p to i32");
            let _ = writeln!(body, "  %r = add i32 %e, %a");
            let _ = writeln!(body, "  %r64 = zext i32 %r to i64");
            let _ = writeln!(body, "  ret i64 %r64");
            true
        }
        1 => {
            // GEP + ptrtoint i32 + shift/mask; when skip_known_l8ui, avoid shift in {0,8,16,24}
            // with off==0 (which triggers the already-diagnosed l32r + l8ui/l16ui narrowing bug)
            let off = if skip_known_l8ui { 1 + rng.range(15) } else { rng.range(16) };
            let sh = if skip_known_l8ui {
                *rng.pick(&[1usize, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23])
            } else {
                rng.range(24)
            };
            let mask = *rng.pick(&[0xffu32, 0xffff, 0xfff, 0x3f, 0x7fff]);
            let _ = writeln!(body, "  %gep = getelementptr i8, ptr {g1}, i32 {off}");
            let _ = writeln!(body, "  %p = ptrtoint ptr %gep to i32");
            let _ = writeln!(body, "  %s = lshr i32 %p, {sh}");
            let _ = writeln!(body, "  %m = and i32 %s, {mask}");
            let _ = writeln!(body, "  %x = xor i32 %m, %b");
            let _ = writeln!(body, "  %r64 = zext i32 %x to i64");
            let _ = writeln!(body, "  ret i64 %r64");
            true
        }
        2 => {
            let _ = writeln!(body, "  %cond = icmp sgt i32 %a, %b");
            let _ = writeln!(body, "  %sel = select i1 %cond, ptr {g1}, ptr {g2}");
            let _ = writeln!(body, "  %val = load i32, ptr %sel, align 4");
            let _ = writeln!(body, "  %p = ptrtoint ptr %sel to i32");
            let _ = writeln!(body, "  %p64 = zext i32 %p to i64");
            let _ = writeln!(body, "  %v64 = zext i32 %val to i64");
            let _ = writeln!(body, "  %hi = shl i64 %p64, 32");
            let _ = writeln!(body, "  %r = or i64 %hi, %v64");
            let _ = writeln!(body, "  ret i64 %r");
            true
        }
        3 => {
            let byte_idx = rng.range(4);
            let _ = writeln!(body, "  %slot = alloca ptr, align 4");
            let _ = writeln!(body, "  store ptr {g1}, ptr %slot, align 4");
            let _ = writeln!(body, "  %bp = getelementptr inbounds i8, ptr %slot, i32 {byte_idx}");
            let _ = writeln!(body, "  %bv = load i8, ptr %bp, align 1");
            let ext = *rng.pick(&["zext", "sext"]);
            let _ = writeln!(body, "  %be = {ext} i8 %bv to i32");
            let _ = writeln!(body, "  %r = xor i32 %be, %c");
            let _ = writeln!(body, "  %r64 = zext i32 %r to i64");
            let _ = writeln!(body, "  ret i64 %r64");
            true
        }
        4 => {
            let _ = writeln!(body, "  %p1 = ptrtoint ptr {g1} to i32");
            let _ = writeln!(body, "  %p2 = ptrtoint ptr {g2} to i32");
            let _ = writeln!(body, "  %diff = sub i32 %p1, %p2");
            let _ = writeln!(body, "  %cmp = icmp ugt ptr {g1}, {g2}");
            let _ = writeln!(body, "  %cz = zext i1 %cmp to i32");
            let _ = writeln!(body, "  %r = add i32 %diff, %cz");
            let _ = writeln!(body, "  %r64 = sext i32 %r to i64");
            let _ = writeln!(body, "  ret i64 %r64");
            true
        }
        _ => {
            let _ = writeln!(body, "  %i1 = and i32 %a, 7");
            let _ = writeln!(body, "  %i2 = and i32 %b, 31");
            let _ = writeln!(body, "  %p1 = getelementptr inbounds [8 x i32], ptr @G_I32S, i32 0, i32 %i1");
            let _ = writeln!(body, "  %p2 = getelementptr inbounds [32 x i8], ptr @G_BYTES, i32 0, i32 %i2");
            let _ = writeln!(body, "  %v1 = load i32, ptr %p1, align 4");
            let _ = writeln!(body, "  %v2 = load i8, ptr %p2, align 1");
            let ext = *rng.pick(&["zext", "sext"]);
            let _ = writeln!(body, "  %v2e = {ext} i8 %v2 to i32");
            let _ = writeln!(body, "  %v3 = load i64, ptr @G_U64, align 8");
            let _ = writeln!(body, "  %sum = add i32 %v1, %v2e");
            let _ = writeln!(body, "  %sum64 = sext i32 %sum to i64");
            let _ = writeln!(body, "  %r = xor i64 %v3, %sum64");
            let _ = writeln!(body, "  ret i64 %r");
            false
        }
    };

    TestCase {
        id,
        name: format!("global_ptr_v{variant}_{id}"),
        category: Category::GlobalPtr,
        uses_ptrtoint,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

/// Category 2: Integer legalization across `i8`, `i16`, `i24`, `i32`, `i64`, `i128`.
fn gen_int_legalize(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let widths: &[u32] = &[8, 16, 24, 32, 64, 128];
    let w = *rng.pick(widths);
    let mut body = String::new();
    let ty = format!("i{w}");

    let mut vals: Vec<String> = Vec::new();
    for (idx, arg) in ["%a", "%b", "%c"].iter().enumerate() {
        let name = format!("%v{idx}");
        if w < 32 {
            let _ = writeln!(body, "  {name} = trunc i32 {arg} to {ty}");
        } else if w == 32 {
            let _ = writeln!(body, "  {name} = add i32 {arg}, 0");
        } else if w == 64 {
            let ext = if rng.gen_bool(1, 2) { "zext" } else { "sext" };
            let _ = writeln!(body, "  %t{idx} = {ext} i32 {arg} to i64");
            let k = rng.next_u32();
            let _ = writeln!(body, "  %sh64_{idx} = shl i64 %t{idx}, {}", (idx * 17) % 32);
            let _ = writeln!(body, "  {name} = xor i64 %sh64_{idx}, {}", k as i64);
        } else {
            let _ = writeln!(body, "  %lo{idx} = zext i32 {arg} to i128");
            let other = ["%b", "%c", "%a"][idx];
            let _ = writeln!(body, "  %hi{idx} = zext i32 {other} to i128");
            let _ = writeln!(body, "  %sh{idx} = shl i128 %hi{idx}, {}", 32 + idx * 29);
            let _ = writeln!(body, "  {name} = or i128 %lo{idx}, %sh{idx}");
        }
        vals.push(name);
    }

    let steps = 5 + rng.range(7);
    for s in 0..steps {
        let x = vals[rng.range(vals.len())].clone();
        let y = vals[rng.range(vals.len())].clone();
        let dst = format!("%s{s}");
        let op_choice = if w <= 64 { rng.range(12) } else { rng.range(8) };
        match op_choice {
            0 => {
                let _ = writeln!(body, "  {dst} = add {ty} {x}, {y}");
            }
            1 => {
                let _ = writeln!(body, "  {dst} = sub {ty} {x}, {y}");
            }
            2 => {
                if w <= 64 {
                    let _ = writeln!(body, "  {dst} = mul {ty} {x}, {y}");
                } else {
                    let _ = writeln!(body, "  {dst} = add {ty} {x}, {y}");
                }
            }
            3 => {
                let _ = writeln!(body, "  {dst} = and {ty} {x}, {y}");
            }
            4 => {
                let _ = writeln!(body, "  {dst} = or {ty} {x}, {y}");
            }
            5 => {
                let _ = writeln!(body, "  {dst} = xor {ty} {x}, {y}");
            }
            6 => {
                let sh_op = *rng.pick(&["shl", "lshr", "ashr"]);
                let amt = format!("%amt_{s}");
                if w.is_power_of_two() {
                    let _ = writeln!(body, "  {amt} = and {ty} {y}, {}", w - 1);
                } else {
                    let _ = writeln!(body, "  {amt} = urem {ty} {y}, {w}");
                }
                let _ = writeln!(body, "  {dst} = {sh_op} {ty} {x}, {amt}");
            }
            7 => {
                let pred = *rng.pick(&[
                    "eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge",
                ]);
                let z = vals[rng.range(vals.len())].clone();
                let _ = writeln!(body, "  %cmp_{s} = icmp {pred} {ty} {x}, {y}");
                if rng.gen_bool(1, 2) {
                    let _ = writeln!(body, "  {dst} = select i1 %cmp_{s}, {ty} {x}, {ty} {z}");
                } else {
                    let ext = *rng.pick(&["zext", "sext"]);
                    let _ = writeln!(body, "  {dst} = {ext} i1 %cmp_{s} to {ty}");
                }
            }
            8 | 9 => {
                let op = if op_choice == 8 { "udiv" } else { "urem" };
                let _ = writeln!(body, "  %nz_{s} = or {ty} {y}, 1");
                let _ = writeln!(body, "  {dst} = {op} {ty} {x}, %nz_{s}");
            }
            _ => {
                let op = if op_choice == 10 { "sdiv" } else { "srem" };
                let pos_mask: u64 = (1u64 << (w - 1)) - 1;
                let _ = writeln!(body, "  %pm_{s} = and {ty} {y}, {pos_mask}");
                let _ = writeln!(body, "  %sd_{s} = or {ty} %pm_{s}, 1");
                let _ = writeln!(body, "  {dst} = {op} {ty} {x}, %sd_{s}");
            }
        }
        vals.push(dst);
    }

    let last = vals.last().unwrap();
    let prev = &vals[vals.len() - 2];
    if w < 64 {
        let ext1 = *rng.pick(&["zext", "sext"]);
        let ext2 = *rng.pick(&["zext", "sext"]);
        let _ = writeln!(body, "  %e1 = {ext1} {ty} {last} to i64");
        let _ = writeln!(body, "  %e2 = {ext2} {ty} {prev} to i64");
        let _ = writeln!(body, "  %sh = shl i64 %e2, 32");
        let _ = writeln!(body, "  %ret = xor i64 %e1, %sh");
        let _ = writeln!(body, "  ret i64 %ret");
    } else if w == 64 {
        let _ = writeln!(body, "  %ret = xor i64 {last}, {prev}");
        let _ = writeln!(body, "  ret i64 %ret");
    } else {
        let _ = writeln!(body, "  %lo = trunc i128 {last} to i64");
        let _ = writeln!(body, "  %hi128 = lshr i128 {last}, 64");
        let _ = writeln!(body, "  %hi = trunc i128 %hi128 to i64");
        let _ = writeln!(body, "  %ret = xor i64 %lo, %hi");
        let _ = writeln!(body, "  ret i64 %ret");
    }

    TestCase {
        id,
        name: format!("int_legalize_i{w}_{id}"),
        category: Category::IntLegalize,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

/// Category 3: Bit manipulation targeting Xtensa `extui`, `sext`, `ssr`/`ssl`, `nsa`/`nsau`,
/// funnels (`fshl`/`fshr`), `bswap`, `bitreverse`, `ctpop`, overflow intrinsics.
fn gen_bit_ops(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let mut body = String::new();
    let mut vals32 = vec!["%a".to_string(), "%b".to_string(), "%c".to_string()];
    let mut acc64 = String::from("0");

    let steps = 5 + rng.range(6);
    for s in 0..steps {
        let x = vals32[rng.range(vals32.len())].clone();
        let y = vals32[rng.range(vals32.len())].clone();
        let dst = format!("%b{s}");
        match rng.range(10) {
            0 => {
                let sh = rng.range(31);
                let max_w = (32 - sh).min(16);
                let bw = 1 + rng.range(max_w);
                let mask = (1u32 << bw) - 1;
                let _ = writeln!(body, "  %ex_{s} = lshr i32 {x}, {sh}");
                let _ = writeln!(body, "  {dst} = and i32 %ex_{s}, {mask}");
            }
            1 => {
                let k = 1 + rng.range(24);
                let _ = writeln!(body, "  %sl_{s} = shl i32 {x}, {k}");
                let _ = writeln!(body, "  {dst} = ashr i32 %sl_{s}, {k}");
            }
            2 => {
                let f = *rng.pick(&["@llvm.fshl.i32", "@llvm.fshr.i32"]);
                let z = vals32[rng.range(vals32.len())].clone();
                let _ = writeln!(body, "  {dst} = call i32 {f}(i32 {x}, i32 {y}, i32 {z})");
            }
            3 => {
                let f = *rng.pick(&["@llvm.ctlz.i32", "@llvm.cttz.i32"]);
                let _ = writeln!(body, "  {dst} = call i32 {f}(i32 {x}, i1 false)");
            }
            4 => {
                let f = *rng.pick(&["@llvm.bswap.i32", "@llvm.bitreverse.i32", "@llvm.ctpop.i32"]);
                let _ = writeln!(body, "  {dst} = call i32 {f}(i32 {x})");
            }
            5 => {
                let _ = writeln!(body, "  %t16_{s} = trunc i32 {x} to i16");
                let _ = writeln!(body, "  %sw_{s} = call i16 @llvm.bswap.i16(i16 %t16_{s})");
                let ext = *rng.pick(&["zext", "sext"]);
                let _ = writeln!(body, "  {dst} = {ext} i16 %sw_{s} to i32");
            }
            6 => {
                let f = *rng.pick(&[
                    "@llvm.uadd.with.overflow.i32",
                    "@llvm.sadd.with.overflow.i32",
                    "@llvm.usub.with.overflow.i32",
                ]);
                let _ = writeln!(body, "  %ov_{s} = call {{i32, i1}} {f}(i32 {x}, i32 {y})");
                let _ = writeln!(body, "  %ovv_{s} = extractvalue {{i32, i1}} %ov_{s}, 0");
                let _ = writeln!(body, "  %ovf_{s} = extractvalue {{i32, i1}} %ov_{s}, 1");
                let _ = writeln!(body, "  %ovz_{s} = zext i1 %ovf_{s} to i32");
                let _ = writeln!(body, "  {dst} = xor i32 %ovv_{s}, %ovz_{s}");
            }
            7 => {
                let _ = writeln!(body, "  %x64_{s} = zext i32 {x} to i64");
                let _ = writeln!(body, "  %y64_{s} = sext i32 {y} to i64");
                let f = *rng.pick(&["@llvm.fshl.i64", "@llvm.fshr.i64"]);
                let sh = rng.range(64);
                let _ = writeln!(body, "  %fs_{s} = call i64 {f}(i64 %x64_{s}, i64 %y64_{s}, i64 {sh})");
                let _ = writeln!(body, "  %bs_{s} = call i64 @llvm.bswap.i64(i64 %fs_{s})");
                let next_acc = format!("%acc_{s}");
                let _ = writeln!(body, "  {next_acc} = xor i64 {acc64}, %bs_{s}");
                acc64 = next_acc;
                let _ = writeln!(body, "  {dst} = trunc i64 %bs_{s} to i32");
            }
            8 => {
                let sh_op = *rng.pick(&["shl", "lshr", "ashr"]);
                let _ = writeln!(body, "  %vs_{s} = and i32 {y}, 31");
                let _ = writeln!(body, "  {dst} = {sh_op} i32 {x}, %vs_{s}");
            }
            _ => {
                let _ = writeln!(body, "  %a64_{s} = sext i32 {x} to i64");
                let _ = writeln!(body, "  %b64_{s} = zext i32 {y} to i64");
                let _ = writeln!(body, "  %o64_{s} = call {{i64, i1}} @llvm.uadd.with.overflow.i64(i64 %a64_{s}, i64 %b64_{s})");
                let _ = writeln!(body, "  %ov64_{s} = extractvalue {{i64, i1}} %o64_{s}, 0");
                let _ = writeln!(body, "  %of64_{s} = extractvalue {{i64, i1}} %o64_{s}, 1");
                let _ = writeln!(body, "  %oz64_{s} = zext i1 %of64_{s} to i64");
                let next_acc = format!("%acc_{s}");
                let _ = writeln!(body, "  %tmp_{s} = xor i64 %ov64_{s}, %oz64_{s}");
                let _ = writeln!(body, "  {next_acc} = add i64 {acc64}, %tmp_{s}");
                acc64 = next_acc;
                let _ = writeln!(body, "  {dst} = trunc i64 %ov64_{s} to i32");
            }
        }
        vals32.push(dst);
    }

    let last = vals32.last().unwrap();
    let _ = writeln!(body, "  %last64 = zext i32 {last} to i64");
    let _ = writeln!(body, "  %ret = xor i64 %last64, {acc64}");
    let _ = writeln!(body, "  ret i64 %ret");

    TestCase {
        id,
        name: format!("bit_ops_{id}"),
        category: Category::BitOps,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

/// Category 4: Aligned & unaligned stack/global memory loads/stores, extloads.
fn gen_memory(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let mut body = String::new();
    body.push_str("  %buf = alloca [8 x i32], align 4\n");
    for i in 0..8 {
        let src = match i % 3 {
            0 => "%a",
            1 => "%b",
            _ => "%c",
        };
        let k = rng.next_u32() as i32;
        let _ = writeln!(body, "  %init_{i} = xor i32 {src}, {k}");
        let _ = writeln!(
            body,
            "  %ip_{i} = getelementptr inbounds [8 x i32], ptr %buf, i32 0, i32 {i}"
        );
        let _ = writeln!(body, "  store i32 %init_{i}, ptr %ip_{i}, align 4");
    }

    let n_stores = 3 + rng.range(4);
    for s in 0..n_stores {
        let width_bytes = *rng.pick(&[1usize, 2, 4]);
        let max_off = 32 - width_bytes;
        if rng.gen_bool(1, 2) {
            let off = rng.range(max_off + 1);
            let _ = writeln!(body, "  %sp_{s} = getelementptr inbounds i8, ptr %buf, i32 {off}");
        } else {
            let mask = if width_bytes == 1 {
                15
            } else if width_bytes == 2 {
                14
            } else {
                12
            };
            let _ = writeln!(body, "  %do_{s} = and i32 %a, {mask}");
            let _ = writeln!(body, "  %sp_{s} = getelementptr inbounds i8, ptr %buf, i32 %do_{s}");
        }
        match width_bytes {
            1 => {
                let _ = writeln!(body, "  %sv_{s} = trunc i32 %b to i8");
                let _ = writeln!(body, "  store i8 %sv_{s}, ptr %sp_{s}, align 1");
            }
            2 => {
                let _ = writeln!(body, "  %sv_{s} = trunc i32 %c to i16");
                let _ = writeln!(body, "  store i16 %sv_{s}, ptr %sp_{s}, align 1");
            }
            _ => {
                let _ = writeln!(body, "  store i32 %a, ptr %sp_{s}, align 1");
            }
        }
    }

    let mut acc = String::from("0");
    let n_loads = 4 + rng.range(4);
    for l in 0..n_loads {
        let base = if rng.gen_bool(1, 2) { "%buf" } else { "@G_BYTES" };
        let ty_w = *rng.pick(&[8usize, 16, 32, 64]);
        let bytes = ty_w / 8;
        let max_off = 32 - bytes;
        let off = rng.range(max_off + 1);
        let _ = writeln!(body, "  %lp_{l} = getelementptr inbounds i8, ptr {base}, i32 {off}");
        let _ = writeln!(body, "  %lv_{l} = load i{ty_w}, ptr %lp_{l}, align 1");
        let v64 = if ty_w < 64 {
            let ext = *rng.pick(&["zext", "sext"]);
            let name = format!("%le_{l}");
            let _ = writeln!(body, "  {name} = {ext} i{ty_w} %lv_{l} to i64");
            name
        } else {
            format!("%lv_{l}")
        };
        let next = format!("%macc_{l}");
        let _ = writeln!(body, "  %mrot_{l} = mul i64 {acc}, 31");
        let _ = writeln!(body, "  {next} = xor i64 %mrot_{l}, {v64}");
        acc = next;
    }

    let _ = writeln!(body, "  ret i64 {acc}");

    TestCase {
        id,
        name: format!("memory_{id}"),
        category: Category::Memory,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

/// Category 5: Control flow (`switch` jump tables, counted loops) + windowed ABI calls.
fn gen_cf_abi(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    match rng.range(3) {
        0 => gen_abi_many_args(rng, id, inputs),
        1 => gen_switch_jt(rng, id, inputs),
        _ => gen_counted_loop(rng, id, inputs),
    }
}

fn gen_abi_many_args(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let k1 = rng.next_u32() as i32;
    let k2 = rng.next_u32() as i32;
    let h_test = format!("@abi_h_test_{id}");
    let h_ref = format!("@abi_h_ref_{id}");

    let helper_body = format!(
        r#"define internal i64 {h_test}(i32 %p0, i32 %p1, i32 %p2, i32 %p3, i32 %p4, i32 %p5, i32 %p6, i32 %p7, i64 %p8) noinline {{
entry:
  %s0 = add i32 %p0, %p7
  %s1 = sub i32 %p1, %p6
  %s2 = xor i32 %p2, %p5
  %s3 = mul i32 %p3, %p4
  %s4 = add i32 %s0, %s1
  %s5 = xor i32 %s2, %s3
  %lo = add i32 %s4, %s5
  %lo64 = zext i32 %lo to i64
  %hi64 = shl i64 %lo64, 19
  %r0 = xor i64 %p8, %hi64
  %r1 = add i64 %r0, {k1}
  ret i64 %r1
}}
"#
    );
    let ref_helpers = helper_body.replace(&h_test, &h_ref);

    let body = format!(
        r#"  %x0 = add i32 %a, {k1}
  %x1 = xor i32 %b, {k2}
  %x2 = sub i32 %c, %a
  %x3 = or i32 %a, %b
  %x4 = and i32 %b, %c
  %x5 = add i32 %x0, %x2
  %x6 = xor i32 %x1, %x3
  %x7 = sub i32 %x4, %c
  %a64 = zext i32 %a to i64
  %b64 = zext i32 %b to i64
  %sh = shl i64 %a64, 32
  %p8 = or i64 %sh, %b64
  %r = call i64 {h_test}(i32 %x0, i32 %x1, i32 %x2, i32 %x3, i32 %x4, i32 %x5, i32 %x6, i32 %x7, i64 %p8)
  ret i64 %r
"#
    );

    TestCase {
        id,
        name: format!("cf_abi_many_args_{id}"),
        category: Category::ControlFlowAbi,
        uses_ptrtoint: false,
        inputs,
        test_helpers: helper_body,
        ref_helpers,
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, Some((&h_test, &h_ref))),
    }
}

fn gen_switch_jt(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let n_arms = 6 + rng.range(6);
    let mut body = String::new();
    let _ = writeln!(body, "  %sel = urem i32 %a, {}", n_arms + 1);
    let _ = writeln!(body, "  switch i32 %sel, label %def [");
    for arm in 0..n_arms {
        let _ = writeln!(body, "    i32 {arm}, label %arm_{arm}");
    }
    body.push_str("  ]\n");
    for arm in 0..n_arms {
        let k = rng.next_u32() as i32;
        let op = *rng.pick(&["add", "sub", "xor", "mul"]);
        let _ = writeln!(body, "arm_{arm}:");
        let _ = writeln!(body, "  %v_{arm} = {op} i32 %b, {k}");
        let _ = writeln!(body, "  %w_{arm} = xor i32 %v_{arm}, %c");
        let _ = writeln!(body, "  br label %join");
    }
    body.push_str("def:\n");
    body.push_str("  %v_def = add i32 %b, %c\n");
    body.push_str("  br label %join\n");
    body.push_str("join:\n");
    body.push_str("  %res = phi i32 [ %v_def, %def ]");
    for arm in 0..n_arms {
        let _ = write!(body, ", [ %w_{arm}, %arm_{arm} ]");
    }
    body.push_str("\n  %r64 = sext i32 %res to i64\n  ret i64 %r64\n");

    TestCase {
        id,
        name: format!("cf_switch_jt_{id}"),
        category: Category::ControlFlowAbi,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

fn gen_counted_loop(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let k1 = rng.next_u32() as i32;
    let k2 = (rng.range(15) + 1) as i32;
    let body = format!(
        r#"  %n0 = and i32 %c, 31
  %n = add i32 %n0, 1
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %i_next, %loop ]
  %acc = phi i64 [ 0, %entry ], [ %acc_next, %loop ]
  %idx = and i32 %i, 31
  %gp = getelementptr inbounds [32 x i8], ptr @G_BYTES, i32 0, i32 %idx
  %bv = load i8, ptr %gp, align 1
  %be = zext i8 %bv to i32
  %t0 = xor i32 %be, %a
  %t1 = add i32 %t0, %i
  %t2 = mul i32 %t1, {k2}
  %t3 = xor i32 %t2, {k1}
  %t64 = sext i32 %t3 to i64
  %acc_rot = call i64 @llvm.fshl.i64(i64 %acc, i64 %acc, i64 5)
  %acc_next = xor i64 %acc_rot, %t64
  %i_next = add i32 %i, 1
  %cond = icmp ult i32 %i_next, %n
  br i1 %cond, label %loop, label %done
done:
  ret i64 %acc_next
"#
    );

    TestCase {
        id,
        name: format!("cf_counted_loop_{id}"),
        category: Category::ControlFlowAbi,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

/// Category 6: `f32` (Xtensa hardware FPU: `add.s`/`sub.s`/`mul.s`/`madd.s`/`div0.s`, `fcmp`,
/// `sitofp`/`uitofp`/`fptosi`/`fptoui`, `fabs`/`minnum`/`maxnum`/`copysign`) and `f64`
/// (soft-float via libgcc + `fpext`/`fptrunc`).
/// All operands stay strictly finite & in-range (no NaN, no Inf, no UB in `fptosi`/`fptoui`).
fn gen_float_fpu(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let mut body = String::new();
    // Construct strictly finite f32 values in [-2048.0, 2048.0] from signed 12-bit slices
    body.push_str("  %a_s = ashr i32 %a, 20\n");
    body.push_str("  %b_s = ashr i32 %b, 20\n");
    body.push_str("  %c_u = and i32 %c, 255\n");
    body.push_str("  %f0 = sitofp i32 %a_s to float\n");
    body.push_str("  %f1 = sitofp i32 %b_s to float\n");
    body.push_str("  %f2 = uitofp i32 %c_u to float\n");

    let mut fvals = vec!["%f0".to_string(), "%f1".to_string(), "%f2".to_string()];
    let mut dacc = String::from("0.0");
    let mut iacc = String::from("0");

    let steps = 4 + rng.range(5);
    for s in 0..steps {
        let x = fvals[rng.range(fvals.len())].clone();
        let y = fvals[rng.range(fvals.len())].clone();
        let dst = format!("%fv{s}");
        match rng.range(10) {
            0 => {
                // fadd scaled down so we never overflow to Inf across chained ops
                let _ = writeln!(body, "  %hs_{s} = fmul float {x}, 0.5");
                let _ = writeln!(body, "  {dst} = fadd float %hs_{s}, {y}");
            }
            1 => {
                let _ = writeln!(body, "  %hs_{s} = fmul float {x}, 0.5");
                let _ = writeln!(body, "  {dst} = fsub float %hs_{s}, {y}");
            }
            2 => {
                // fmul kept bounded by scaling by 1/1024 (exact power-of-2 exponent shift)
                let _ = writeln!(body, "  %xs_{s} = fmul float {x}, 0.0009765625");
                let _ = writeln!(body, "  {dst} = fmul float %xs_{s}, {y}");
            }
            3 => {
                // fdiv by a strictly non-zero integer in [1..63] — stresses Xtensa div0.s/divn.s
                let div_src = *rng.pick(&["%a", "%b", "%c"]);
                let _ = writeln!(body, "  %dm_{s} = and i32 {div_src}, 63");
                let _ = writeln!(body, "  %dnz_{s} = or i32 %dm_{s}, 1");
                let _ = writeln!(body, "  %df_{s} = uitofp i32 %dnz_{s} to float");
                let _ = writeln!(body, "  {dst} = fdiv float {x}, %df_{s}");
            }
            4 => {
                // fneg / fabs / copysign / minnum / maxnum
                match rng.range(5) {
                    0 => {
                        let _ = writeln!(body, "  {dst} = fneg float {x}");
                    }
                    1 => {
                        let _ = writeln!(body, "  {dst} = call float @llvm.fabs.f32(float {x})");
                    }
                    2 => {
                        let _ = writeln!(
                            body,
                            "  {dst} = call float @llvm.copysign.f32(float {x}, float {y})"
                        );
                    }
                    3 => {
                        // inline min via fcmp olt + select (no libm fminf)
                        let _ = writeln!(body, "  %mn_{s} = fcmp olt float {x}, {y}");
                        let _ = writeln!(body, "  {dst} = select i1 %mn_{s}, float {x}, float {y}");
                    }
                    _ => {
                        // inline max via fcmp ogt + select (no libm fmaxf)
                        let _ = writeln!(body, "  %mx_{s} = fcmp ogt float {x}, {y}");
                        let _ = writeln!(body, "  {dst} = select i1 %mx_{s}, float {x}, float {y}");
                    }
                }
            }
            5 => {
                // fcmp (all ordered predicates) + select
                let pred = *rng.pick(&["oeq", "one", "olt", "ole", "ogt", "oge", "ord"]);
                let z = fvals[rng.range(fvals.len())].clone();
                let _ = writeln!(body, "  %fc_{s} = fcmp {pred} float {x}, {y}");
                let _ = writeln!(body, "  {dst} = select i1 %fc_{s}, float {x}, float {z}");
                let _ = writeln!(body, "  %fcz_{s} = zext i1 %fc_{s} to i32");
                let next_i = format!("%iacc_{s}");
                let _ = writeln!(body, "  %is_{s} = shl i32 {iacc}, 1");
                let _ = writeln!(body, "  {next_i} = xor i32 %is_{s}, %fcz_{s}");
                iacc = next_i;
            }
            6 => {
                // Safe fptosi: clamp finite value to [-1000000.0, 1000000.0] inline
                let _ = writeln!(body, "  %lo_{s} = fcmp olt float {x}, -1000000.0");
                let _ = writeln!(body, "  %c1_{s} = select i1 %lo_{s}, float -1000000.0, float {x}");
                let _ = writeln!(body, "  %hi_{s} = fcmp ogt float %c1_{s}, 1000000.0");
                let _ = writeln!(body, "  %c2_{s} = select i1 %hi_{s}, float 1000000.0, float %c1_{s}");
                let _ = writeln!(body, "  %si_{s} = fptosi float %c2_{s} to i32");
                let next_i = format!("%iacc_{s}");
                let _ = writeln!(body, "  {next_i} = xor i32 {iacc}, %si_{s}");
                iacc = next_i;
                let _ = writeln!(body, "  {dst} = fadd float %c2_{s}, 0.0");
            }
            7 => {
                // Safe fptoui: fabs then clamp to [0.0, 1000000.0] inline
                let _ = writeln!(body, "  %ab_{s} = call float @llvm.fabs.f32(float {x})");
                let _ = writeln!(body, "  %hi_{s} = fcmp ogt float %ab_{s}, 1000000.0");
                let _ = writeln!(body, "  %cl_{s} = select i1 %hi_{s}, float 1000000.0, float %ab_{s}");
                let _ = writeln!(body, "  %ui_{s} = fptoui float %cl_{s} to i32");
                let next_i = format!("%iacc_{s}");
                let _ = writeln!(body, "  {next_i} = add i32 {iacc}, %ui_{s}");
                iacc = next_i;
                let _ = writeln!(body, "  {dst} = fadd float %cl_{s}, 0.0");
            }
            8 => {
                // f64 soft-float roundtrip: fpext + fadd/fmul/fsub + fptrunc
                let _ = writeln!(body, "  %dx_{s} = fpext float {x} to double");
                let _ = writeln!(body, "  %dy_{s} = fpext float {y} to double");
                let dop = *rng.pick(&["fadd", "fsub"]);
                let _ = writeln!(body, "  %dr_{s} = {dop} double %dx_{s}, %dy_{s}");
                let _ = writeln!(body, "  %dh_{s} = fmul double %dr_{s}, 0.25");
                let next_d = format!("%dacc_{s}");
                let _ = writeln!(body, "  {next_d} = fadd double {dacc}, %dh_{s}");
                dacc = next_d;
                let _ = writeln!(body, "  {dst} = fptrunc double %dh_{s} to float");
            }
            _ => {
                // f64 fcmp + bitcast roundtrip through stack
                let _ = writeln!(body, "  %dx_{s} = fpext float {x} to double");
                let _ = writeln!(body, "  %dab_{s} = call double @llvm.fabs.f64(double %dx_{s})");
                let _ = writeln!(body, "  %dc_{s} = fcmp ogt double %dab_{s}, 10.0");
                let _ = writeln!(body, "  %dcz_{s} = zext i1 %dc_{s} to i32");
                let next_i = format!("%iacc_{s}");
                let _ = writeln!(body, "  {next_i} = xor i32 {iacc}, %dcz_{s}");
                iacc = next_i;
                let _ = writeln!(body, "  {dst} = fptrunc double %dab_{s} to float");
            }
        }
        fvals.push(dst);
    }

    // Canonicalize -0.0 -> +0.0 before bitcasting to integer
    let last_f = fvals.last().unwrap();
    let _ = writeln!(body, "  %fcan = fadd float {last_f}, 0.0");
    let _ = writeln!(body, "  %fbits = bitcast float %fcan to i32");
    let _ = writeln!(body, "  %dcan = fadd double {dacc}, 0.0");
    let _ = writeln!(body, "  %dbits = bitcast double %dcan to i64");
    let _ = writeln!(body, "  %lo32 = xor i32 %fbits, {iacc}");
    let _ = writeln!(body, "  %lo64 = zext i32 %lo32 to i64");
    let _ = writeln!(body, "  %ret = xor i64 %dbits, %lo64");
    let _ = writeln!(body, "  ret i64 %ret");

    TestCase {
        id,
        name: format!("float_fpu_{id}"),
        category: Category::FloatFpu,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

/// Category 7: `s32c1i` atomics (`atomicrmw` all ops + `cmpxchg` + `load/store atomic`)
/// across `i8`, `i16`, `i32` at all valid sub-word offsets (stresses Xtensa masked CAS loops!).
fn gen_atomics(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let mut body = String::new();
    // 16-byte stack atomic area initialized to %a, %b, %c, %a^%b
    body.push_str("  %abuf = alloca [4 x i32], align 4\n");
    body.push_str("  %p0 = getelementptr inbounds [4 x i32], ptr %abuf, i32 0, i32 0\n");
    body.push_str("  %p1 = getelementptr inbounds [4 x i32], ptr %abuf, i32 0, i32 1\n");
    body.push_str("  %p2 = getelementptr inbounds [4 x i32], ptr %abuf, i32 0, i32 2\n");
    body.push_str("  %p3 = getelementptr inbounds [4 x i32], ptr %abuf, i32 0, i32 3\n");
    body.push_str("  %abx = xor i32 %a, %b\n");
    body.push_str("  store atomic i32 %a, ptr %p0 seq_cst, align 4\n");
    body.push_str("  store atomic i32 %b, ptr %p1 seq_cst, align 4\n");
    body.push_str("  store atomic i32 %c, ptr %p2 seq_cst, align 4\n");
    body.push_str("  store atomic i32 %abx, ptr %p3 seq_cst, align 4\n");

    let rmw_ops = [
        "xchg", "add", "sub", "and", "nand", "or", "xor", "max", "min", "umax", "umin",
    ];
    let orderings = ["monotonic", "acquire", "release", "acq_rel", "seq_cst"];

    let mut acc = String::from("0");
    let steps = 4 + rng.range(5);
    for s in 0..steps {
        let width = *rng.pick(&[8usize, 16, 32]);
        let align = width / 8;
        // Pick a properly-aligned byte offset within the 16-byte buffer (including offsets 1, 2, 3 for i8 and 2 for i16!)
        let slot_count = 16 / align;
        let off = rng.range(slot_count) * align;
        let _ = writeln!(body, "  %ap_{s} = getelementptr inbounds i8, ptr %abuf, i32 {off}");
        let src = *rng.pick(&["%a", "%b", "%c"]);
        let k = rng.next_u32() as i32;
        let _ = writeln!(body, "  %raw_{s} = xor i32 {src}, {k}");
        let val = if width < 32 {
            let _ = writeln!(body, "  %av_{s} = trunc i32 %raw_{s} to i{width}");
            format!("%av_{s}")
        } else {
            format!("%raw_{s}")
        };

        let ord = *rng.pick(&orderings);
        let res32 = if rng.gen_bool(2, 3) {
            let op = *rng.pick(&rmw_ops);
            let _ = writeln!(
                body,
                "  %ar_{s} = atomicrmw {op} ptr %ap_{s}, i{width} {val} {ord}, align {align}"
            );
            if width < 32 {
                let ext = *rng.pick(&["zext", "sext"]);
                let _ = writeln!(body, "  %ae_{s} = {ext} i{width} %ar_{s} to i32");
                format!("%ae_{s}")
            } else {
                format!("%ar_{s}")
            }
        } else {
            // cmpxchg — test both matching (load current value) and mismatching expected value!
            let _ = writeln!(
                body,
                "  %cur_{s} = load atomic i{width}, ptr %ap_{s} acquire, align {align}"
            );
            let cmp_val = if rng.gen_bool(1, 2) {
                format!("%cur_{s}")
            } else {
                let _ = writeln!(body, "  %mis_{s} = xor i{width} %cur_{s}, 1");
                format!("%mis_{s}")
            };
            let _ = writeln!(
                body,
                "  %cx_{s} = cmpxchg ptr %ap_{s}, i{width} {cmp_val}, i{width} {val} seq_cst seq_cst, align {align}"
            );
            let _ = writeln!(body, "  %cxv_{s} = extractvalue {{i{width}, i1}} %cx_{s}, 0");
            let _ = writeln!(body, "  %cxs_{s} = extractvalue {{i{width}, i1}} %cx_{s}, 1");
            let _ = writeln!(body, "  %cxs32_{s} = zext i1 %cxs_{s} to i32");
            let cxv32 = if width < 32 {
                let _ = writeln!(body, "  %cxve_{s} = zext i{width} %cxv_{s} to i32");
                format!("%cxve_{s}")
            } else {
                format!("%cxv_{s}")
            };
            let _ = writeln!(body, "  %cxm_{s} = xor i32 {cxv32}, %cxs32_{s}");
            format!("%cxm_{s}")
        };

        let _ = writeln!(body, "  %a64_{s} = zext i32 {res32} to i64");
        let next = format!("%aacc_{s}");
        let _ = writeln!(body, "  %arot_{s} = mul i64 {acc}, 131");
        let _ = writeln!(body, "  {next} = xor i64 %arot_{s}, %a64_{s}");
        acc = next;
    }

    // Fold final buffer contents into return value so store side-effects are also verified!
    for i in 0..4 {
        let _ = writeln!(
            body,
            "  %fin_{i} = load atomic i32, ptr %p{i} seq_cst, align 4"
        );
        let _ = writeln!(body, "  %fin64_{i} = zext i32 %fin_{i} to i64");
        let next = format!("%facc_{i}");
        let _ = writeln!(body, "  %frot_{i} = mul i64 {acc}, 33");
        let _ = writeln!(body, "  {next} = xor i64 %frot_{i}, %fin64_{i}");
        acc = next;
    }
    let _ = writeln!(body, "  ret i64 {acc}");

    TestCase {
        id,
        name: format!("atomics_{id}"),
        category: Category::Atomics,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}

/// Category 8: `sret` large structs, dynamic `alloca` (VLA + frame pointer `a7`),
/// and nested counted loops + complex diamond `phi` webs (stresses Xtensa single hardware loop).
fn gen_sret_vla_loops(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    match rng.range(3) {
        0 => gen_sret_struct(rng, id, inputs),
        1 => gen_dynamic_vla(rng, id, inputs),
        _ => gen_nested_loops_phi(rng, id, inputs),
    }
}

fn gen_sret_struct(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let k1 = rng.next_u32() as i32;
    let k2 = rng.next_u32() as i32;
    let h_test = format!("@sret_h_test_{id}");
    let h_ref = format!("@sret_h_ref_{id}");
    let st = "{i32, i32, i32, i32, i64}";

    // 7 scalar args + sret pointer -> forces stack spill args alongside sret in a2!
    let helper_body = format!(
        r#"define internal void {h_test}(ptr sret({st}) align 8 %out, i32 %p0, i32 %p1, i32 %p2, i32 %p3, i32 %p4, i32 %p5, i32 %p6) noinline {{
entry:
  %f0 = add i32 %p0, %p6
  %f1 = xor i32 %p1, %p5
  %f2 = sub i32 %p2, %p4
  %f3 = mul i32 %p3, {k1}
  %e0 = zext i32 %f0 to i64
  %e1 = sext i32 %f1 to i64
  %sh = shl i64 %e0, 29
  %f4 = xor i64 %sh, %e1
  %g0 = getelementptr inbounds {st}, ptr %out, i32 0, i32 0
  %g1 = getelementptr inbounds {st}, ptr %out, i32 0, i32 1
  %g2 = getelementptr inbounds {st}, ptr %out, i32 0, i32 2
  %g3 = getelementptr inbounds {st}, ptr %out, i32 0, i32 3
  %g4 = getelementptr inbounds {st}, ptr %out, i32 0, i32 4
  store i32 %f0, ptr %g0, align 4
  store i32 %f1, ptr %g1, align 4
  store i32 %f2, ptr %g2, align 4
  store i32 %f3, ptr %g3, align 4
  store i64 %f4, ptr %g4, align 8
  ret void
}}
"#
    );
    let ref_helpers = helper_body.replace(&h_test, &h_ref);

    let body = format!(
        r#"  %res = alloca {st}, align 8
  %x3 = xor i32 %a, {k2}
  %x4 = add i32 %b, %c
  %x5 = sub i32 %a, %b
  %x6 = xor i32 %c, {k1}
  call void {h_test}(ptr sret({st}) align 8 %res, i32 %a, i32 %b, i32 %c, i32 %x3, i32 %x4, i32 %x5, i32 %x6)
  %g0 = getelementptr inbounds {st}, ptr %res, i32 0, i32 0
  %g1 = getelementptr inbounds {st}, ptr %res, i32 0, i32 1
  %g2 = getelementptr inbounds {st}, ptr %res, i32 0, i32 2
  %g3 = getelementptr inbounds {st}, ptr %res, i32 0, i32 3
  %g4 = getelementptr inbounds {st}, ptr %res, i32 0, i32 4
  %v0 = load i32, ptr %g0, align 4
  %v1 = load i32, ptr %g1, align 4
  %v2 = load i32, ptr %g2, align 4
  %v3 = load i32, ptr %g3, align 4
  %v4 = load i64, ptr %g4, align 8
  %s0 = add i32 %v0, %v1
  %s1 = xor i32 %v2, %v3
  %s2 = add i32 %s0, %s1
  %s64 = zext i32 %s2 to i64
  %ret = xor i64 %v4, %s64
  ret i64 %ret
"#
    );

    TestCase {
        id,
        name: format!("sret_struct_{id}"),
        category: Category::SretVlaLoops,
        uses_ptrtoint: false,
        inputs,
        test_helpers: helper_body,
        ref_helpers,
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, Some((&h_test, &h_ref))),
    }
}

/// Dynamic `alloca` (VLA) + `noinline` call across live VLA (stresses Xtensa `movsp` + `a7` FP).
fn gen_dynamic_vla(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let k1 = rng.next_u32() as i32;
    let h_test = format!("@vla_h_test_{id}");
    let h_ref = format!("@vla_h_ref_{id}");

    let helper_body = format!(
        r#"define internal i32 {h_test}(ptr %arr, i32 %len, i32 %salt) noinline {{
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %inext, %loop ]
  %acc = phi i32 [ %salt, %entry ], [ %anext, %loop ]
  %p = getelementptr inbounds i32, ptr %arr, i32 %i
  %v = load i32, ptr %p, align 4
  %t = xor i32 %v, %i
  %anext = add i32 %acc, %t
  %inext = add i32 %i, 1
  %c = icmp ult i32 %inext, %len
  br i1 %c, label %loop, label %done
done:
  ret i32 %anext
}}
"#
    );
    let ref_helpers = helper_body.replace(&h_test, &h_ref);

    let body = format!(
        r#"  %n0 = and i32 %a, 15
  %n = add i32 %n0, 1
  %vla = alloca i32, i32 %n, align 4
  %fixed = alloca i32, align 4
  store i32 %c, ptr %fixed, align 4
  br label %init
init:
  %i = phi i32 [ 0, %entry ], [ %inext, %init ]
  %p = getelementptr inbounds i32, ptr %vla, i32 %i
  %m = mul i32 %i, {k1}
  %val = xor i32 %b, %m
  store i32 %val, ptr %p, align 4
  %inext = add i32 %i, 1
  %cond = icmp ult i32 %inext, %n
  br i1 %cond, label %init, label %after
after:
  %sum = call i32 {h_test}(ptr %vla, i32 %n, i32 %a)
  %fval = load i32, ptr %fixed, align 4
  %s64 = zext i32 %sum to i64
  %f64 = zext i32 %fval to i64
  %hi = shl i64 %f64, 32
  %ret = or i64 %hi, %s64
  ret i64 %ret
"#
    );

    TestCase {
        id,
        name: format!("vla_fp_{id}"),
        category: Category::SretVlaLoops,
        uses_ptrtoint: false,
        inputs,
        test_helpers: helper_body,
        ref_helpers,
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, Some((&h_test, &h_ref))),
    }
}

/// Nested counted loops with diamond CFG & coupled `phi` web (stresses single Xtensa hardware loop).
fn gen_nested_loops_phi(rng: &mut Rng, id: usize, inputs: Vec<[u32; 3]>) -> TestCase {
    let k1 = rng.next_u32() as i32;
    let k2 = rng.next_u32() as i32;
    let body = format!(
        r#"  %n_out0 = and i32 %a, 7
  %n_out = add i32 %n_out0, 1
  %n_in0 = and i32 %b, 7
  %n_in = add i32 %n_in0, 1
  br label %outer
outer:
  %i = phi i32 [ 0, %entry ], [ %i_next, %outer_latch ]
  %x_o = phi i32 [ %a, %entry ], [ %x_in_end, %outer_latch ]
  %y_o = phi i64 [ 0, %entry ], [ %y_in_end, %outer_latch ]
  br label %inner
inner:
  %j = phi i32 [ 0, %outer ], [ %j_next, %inner_latch ]
  %x_i = phi i32 [ %x_o, %outer ], [ %x_join, %inner_latch ]
  %y_i = phi i64 [ %y_o, %outer ], [ %y_join, %inner_latch ]
  %bit = xor i32 %x_i, %j
  %even = and i32 %bit, 1
  %is_z = icmp eq i32 %even, 0
  br i1 %is_z, label %then, label %else
then:
  %xt = add i32 %x_i, {k1}
  %xt64 = zext i32 %xt to i64
  %yt = xor i64 %y_i, %xt64
  br label %inner_latch
else:
  %xe = xor i32 %x_i, {k2}
  %xe2 = sub i32 %xe, %c
  %xe64 = sext i32 %xe2 to i64
  %ye = add i64 %y_i, %xe64
  br label %inner_latch
inner_latch:
  %x_join = phi i32 [ %xt, %then ], [ %xe2, %else ]
  %y_join = phi i64 [ %yt, %then ], [ %ye, %else ]
  %j_next = add i32 %j, 1
  %jc = icmp ult i32 %j_next, %n_in
  br i1 %jc, label %inner, label %outer_latch
outer_latch:
  %x_in_end = add i32 %x_join, %i
  %y_in_end = call i64 @llvm.fshl.i64(i64 %y_join, i64 %y_join, i64 3)
  %i_next = add i32 %i, 1
  %ic = icmp ult i32 %i_next, %n_out
  br i1 %ic, label %outer, label %done
done:
  %x64 = zext i32 %x_in_end to i64
  %ret = xor i64 %y_in_end, %x64
  ret i64 %ret
"#
    );

    TestCase {
        id,
        name: format!("nested_loops_phi_{id}"),
        category: Category::SretVlaLoops,
        uses_ptrtoint: false,
        inputs,
        test_helpers: String::new(),
        ref_helpers: String::new(),
        test_ir: make_test_fn(id, &body),
        ref_ir: make_barriered_ref(id, &body, None),
    }
}
