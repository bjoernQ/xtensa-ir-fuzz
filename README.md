# xtensa-ir-fuzz

A fast, differential LLVM IR backend fuzzer for the Xtensa LLVM backend (`espressif/llvm-project`, as shipped in `esp-rs/rust`).

It generates UB-free LLVM IR functions, compiles them in batches through the exact LLVM Xtensa backend inside your `+esp` toolchain, executes them locally in `espressif/qemu` (`-M sim` with `simcall` semihosting), and verifies results against multiple independent oracles at **~950–1,075 functions/sec** (8 workers).

## How It Works

No separate LLVM build or hardware board is needed:

1. **IR Generation (`src/irgen.rs`):** Produces deterministic, UB-free LLVM IR functions in batches (default 64 functions per ELF) targeting Xtensa's highest-risk backend areas.
2. **Xtensa Compilation (`src/runner.rs`):**
   - Assembles `.ll` → `.bc` using `llvm-as` from the `stable` toolchain's `llvm-tools`.
   - Compiles `.bc` → `.o` using `rust-lld` from the `+esp` toolchain (`--lto-O3 --lto-CGO3 --plugin-opt=mcpu=<cpu> --mllvm=-verify-machineinstrs`), exercising the exact LLVM Xtensa backend used by `rustc +esp`.
   - Links a tiny bare-metal runtime (`runtime/crt0.S`, `runtime/link.ld`) with full Xtensa windowed register spill/fill exception vectors (`WindowOverflow`/`Underflow` 4/8/12), `ATOMCTL = 0x15` (`s32c1i` on internal DRAM), FPU enabled, and exception crash handlers.
3. **Three Verification Oracles:**
   - **ISel / MIR Verifier:** Catches backend crashes (`Cannot select`, assertions) and invalid machine IR (`-verify-machineinstrs`), automatically bisecting any crashing batch down to a single function.
   - **Same-ELF `-O3` vs. Barriered `-O0` (Xtensa):** Each function `@test_N` (`-O3`) is paired with `@ref_N` (`-O0`) where every global symbol `@G_*` passes through an external assembly barrier `@__opaque_ptr`. Because both live in the same ELF with identical non-256-aligned `.rodata` addresses (`0x3ff8004c`), this catches both general optimization/ISel bugs and pointer/constant-pool bugs (`ptrtoint`, `L32R`).
   - **Cross-Target In-Process Native Host Oracle (`src/host_oracle.rs`):** Compiles the pure (`!uses_ptrtoint`) subset of each batch with `stable`'s `llc` + `rust-lld` into a freestanding shared library (`.dll` on Windows, `.so` on Linux, `.dylib` on macOS), loads it in-process (`LoadLibraryW` / `dlopen`), and compares batch checksums against Xtensa. Catches bugs present at *both* `-O0` and `-O3` on Xtensa.
   - **`llubi` UB Confirmation:** On any pure mismatch (or with `--spot-check-llubi`), runs LLVM's UB-aware interpreter (`llubi`) to verify the IR is UB-free and confirm Xtensa diverged from LLVM LangRef semantics.

## Setup on a New Machine

`.tools/`, `.work/`, `findings/`, and `target/` are gitignored, so a fresh clone only needs the toolchains below and `espressif/qemu`.

Supported hosts: **Windows (`x86_64`)**, **Linux (`x86_64`, `aarch64`)**, and **macOS (`aarch64`, `x86_64`)**.

### 1. Rust `stable` + `llvm-tools`

Install Rust via [rustup](https://rustup.rs/), then add `llvm-tools` (provides `llvm-as`, `llc`, `rust-lld`, and `llubi`):

```sh
rustup toolchain install stable
rustup component add --toolchain stable llvm-tools
```

> **LLVM version compatibility:** `llvm-as` from `stable` produces `.bc` bitcode consumed by `+esp`'s `rust-lld`. Keep `stable` on the same (or older) LLVM major version as `+esp` (e.g. both on LLVM 23) so bitcode attributes are accepted.

### 2. ESP Rust Toolchain (`+esp`)

Install the Xtensa Rust fork via [`espup`](https://github.com/esp-rs/espup) (provides `rust-lld` built with `espressif/llvm-project`):

```sh
cargo install espup
espup install
```

Verify with:

```sh
rustc +esp --version -v
```

### 3. Xtensa GCC (`xtensa-esp32s3-elf-gcc` / `xtensa-esp32-elf-gcc`)

Needed to assemble `runtime/crt0.S` once per session and provide `libgcc.a` for soft-float `f64` / `i64` helpers.

- If you already have ESP-IDF installed, add its `xtensa-esp-elf/bin` directory to `PATH` (e.g. `~/.espressif/tools/xtensa-esp-elf/<version>/xtensa-esp-elf/bin`).
- Otherwise, download the archive for your host from [espressif/crosstool-NG releases](https://github.com/espressif/crosstool-NG/releases) (`xtensa-esp-elf-*-x86_64-w64-mingw32.zip`, `*-x86_64-linux-gnu.tar.xz`, `*-aarch64-linux-gnu.tar.xz`, `*-aarch64-apple-darwin.tar.xz`, or `*-x86_64-apple-darwin.tar.xz`), extract it, and add its `bin` folder to `PATH`.

Verify with:

```sh
xtensa-esp32s3-elf-gcc --version
xtensa-esp32s3-elf-gcc -print-libgcc-file-name
```

### 4. `espressif/qemu` (`qemu-system-xtensa`)

`xtensa-ir-fuzz` looks for `.tools/qemu/bin/qemu-system-xtensa[.exe]` first, and falls back to `qemu-system-xtensa` on `PATH`.

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path .tools | Out-Null
gh release download -R espressif/qemu -p "qemu-xtensa-softmmu-*-x86_64-w64-mingw32.tar.xz" -D .tools --clobber
tar -xf (Get-Item .tools\qemu-xtensa-softmmu-*.tar.xz).FullName -C .tools
Remove-Item .tools\qemu-xtensa-softmmu-*.tar.xz
```

**Linux / macOS:**
```sh
mkdir -p .tools
# Pick the suffix matching your host:
#   x86_64-linux-gnu | aarch64-linux-gnu | aarch64-apple-darwin | x86_64-apple-darwin
HOST_TAG="x86_64-linux-gnu"
gh release download -R espressif/qemu -p "qemu-xtensa-softmmu-*-${HOST_TAG}.tar.xz" -D .tools --clobber
tar -xf .tools/qemu-xtensa-softmmu-*.tar.xz -C .tools
rm .tools/qemu-xtensa-softmmu-*.tar.xz
```

Without `gh`: download the matching `qemu-xtensa-softmmu-*.tar.xz` from [espressif/qemu releases](https://github.com/espressif/qemu/releases) and extract it into `.tools/` so `.tools/qemu/bin/qemu-system-xtensa` (or `.exe`) exists.

Verify with:

```sh
./.tools/qemu/bin/qemu-system-xtensa --version
```

### 5. Build & Verify

```sh
cargo build --release
./target/release/xtensa-ir-fuzz --self-test
```

A working setup will pass `self_window_recursion`, `self_pure_fpu_atomic_sanity`, and the native host oracle check (and report `[CAUGHT]` on `self_known_l8ui_low_byte` on unpatched LLVM 23.1.2).

## Usage

### Self-Test

Verifies the runtime (28-deep windowed recursion, FPU + `s32c1i` atomics), the native host oracle, and detection of the known LLVM 23.1.2 `l8ui` constant-pool miscompilation:

```sh
./target/release/xtensa-ir-fuzz --self-test
./target/release/xtensa-ir-fuzz --self-test --cpu esp32
```

### Fuzzing

```sh
# Full fuzzing with all 3 oracles (MIR verifier + Xtensa -O3/-O0 + native host)
./target/release/xtensa-ir-fuzz --batches 200 --batch-size 64 -j 8 --seed 50000

# Bypass MIR verifier (useful to keep exercising FPU runtime execution past known MIR bugs)
./target/release/xtensa-ir-fuzz --batches 500 --batch-size 64 -j 8 --no-verify-mir --seed 60000

# Target ESP32 (LX6) instead of ESP32-S3 (LX7)
./target/release/xtensa-ir-fuzz --batches 100 --batch-size 64 -j 8 --cpu esp32 --seed 70000

# Validate generated pure IR for UB with LLVM's llubi interpreter
./target/release/xtensa-ir-fuzz --batches 4 --batch-size 32 -j 4 --spot-check-llubi
```

### CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--self-test` | off | Run the built-in self-test suite |
| `--batches N` | `20` | Number of batches to generate and test |
| `--batch-size M` | `64` | Functions per batch ELF |
| `-j, --jobs K` | `min(cores, 8)` | Parallel worker threads |
| `--seed S` | `539365912` | Starting PRNG seed (batch `i` uses `seed + i`) |
| `--cpu CPU` | `esp32s3` | Target CPU (`esp32s3` or `esp32`) |
| `--toolchain NAME` | `esp` | Rustup toolchain providing Xtensa `rust-lld` |
| `--opt LEVEL` | `3` | LTO optimization level (`0`–`3`) |
| `--include-known-l8ui` | off | Also emit patterns triggering the known constant-pool `l8ui`/`l16ui` bug |
| `--no-verify-mir` | off | Disable `--mllvm=-verify-machineinstrs` |
| `--no-host-oracle` | off | Disable the cross-target native host oracle |
| `--max-findings N` | `20` | Stop after saving `N` unique findings |
| `--spot-check-llubi` | off | Run `llubi` UB checks on generated pure cases |

## Generator Categories

Every generated function is **UB-free by construction** (masked shift counts, non-zero divisors with no `INT_MIN / -1`, in-bounds GEPs, initialized allocas, finite clamped floats, `is_zero_poison = false`):

- **`global-ptr`**: Global references, `ptrtoint`, GEPs, `L32R` constant pools, pointer select/diff, SROA-style pointer byte loads.
- **`int-legalize`**: `i8`, `i16`, `i24`, `i32`, `i64`, `i128` arithmetic, shifts, `icmp`/`select`, `zext`/`sext`/`trunc`, `udiv`/`sdiv`/`urem`/`srem`.
- **`bit-ops`**: `extui`/`sext` idioms, `fshl`/`fshr`, `ctlz`/`cttz`, `ctpop`, `bswap`, `bitreverse`, `uadd`/`sadd`/`usub.with.overflow`.
- **`memory`**: Aligned and unaligned (`align 1`) overlapping stack and global loads/stores with `zext`/`sext` extloads.
- **`cf-abi`**: `switch` jump tables, counted loops, and 9-argument `noinline` calls stressing register windows (`a2`–`a7`) and stack argument spills.
- **`float-fpu`**: Hardware `f32` (`add.s`, `sub.s`, `mul.s`, `fdiv`, `fcmp`, `fabs`, `copysign`, `sitofp`/`uitofp`/`fptosi`/`fptoui`) and soft-float `f64` (`fpext`/`fptrunc`).
- **`atomics`**: `s32c1i` `atomicrmw` (all 11 ops), `cmpxchg`, and `load`/`store atomic` across `i8`, `i16`, and `i32` at all aligned sub-word offsets.
- **`sret-vla-loops`**: Large `sret` structs with spilled args, dynamic `alloca` (VLA + `a7` frame pointer + `noinline` calls), and nested counted loops with diamond `phi` webs.

## Findings

Unique failures are automatically isolated and written to `findings/` as three files per finding:

- `<name>.ll` — Standalone, self-contained LLVM IR reproducer (ready for `llvm-reduce` or bug reports).
- `<name>.s` — Emitted Xtensa assembly (`--lto-emit-asm`).
- `<name>.txt` — Seed, input triplet, expected vs. actual values, compiler/verifier error, and `llubi` verification note.

## Project Layout

```text
.
├── Cargo.toml
├── runtime/
│   ├── crt0.S          # Reset trampoline, WindowOverflow/Underflow vectors, crash handlers, simcall, opaque barriers
│   └── link.ld         # Shared ESP32 / ESP32-S3 QEMU -M sim linker script (non-256-aligned .rodata)
└── src/
    ├── main.rs         # CLI, self-test, parallel worker pool, finding deduplication
    ├── irgen.rs        # UB-free targeted LLVM IR generator
    ├── runner.rs       # llvm-as / esp rust-lld / QEMU execution, bisection, llubi checks
    ├── host_oracle.rs  # In-process native host oracle (llc + rust-lld + LoadLibraryW/dlopen)
    └── rng.rs          # Deterministic SplitMix64 PRNG
```
