use std::ffi::CString;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::irgen::TestCase;

static LIB_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
mod loader {
    use std::ffi::{CString, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
        fn GetProcAddress(hModule: *mut c_void, lpProcName: *const i8) -> *mut c_void;
        fn FreeLibrary(hLibModule: *mut c_void) -> i32;
    }

    pub unsafe fn open(path: &Path) -> Result<*mut c_void, String> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        if h.is_null() {
            Err(format!("LoadLibraryW failed for {}", path.display()))
        } else {
            Ok(h)
        }
    }

    pub unsafe fn sym(handle: *mut c_void, name: &CString) -> Result<*mut c_void, String> {
        let p = unsafe { GetProcAddress(handle, name.as_ptr()) };
        if p.is_null() {
            Err(format!("GetProcAddress({name:?}) failed"))
        } else {
            Ok(p)
        }
    }

    pub unsafe fn close(handle: *mut c_void) {
        unsafe {
            FreeLibrary(handle);
        }
    }
}

#[cfg(unix)]
mod loader {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const RTLD_NOW: c_int = 2;

    #[cfg_attr(target_os = "linux", link(name = "dl"))]
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn dlerror() -> *const c_char;
    }

    fn last_dlerror() -> String {
        let p = unsafe { dlerror() };
        if p.is_null() {
            "unknown dlerror".into()
        } else {
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        }
    }

    pub unsafe fn open(path: &Path) -> Result<*mut c_void, String> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "invalid NUL in library path".to_string())?;
        let h = unsafe { dlopen(cpath.as_ptr(), RTLD_NOW) };
        if h.is_null() {
            Err(format!(
                "dlopen({}) failed: {}",
                path.display(),
                last_dlerror()
            ))
        } else {
            Ok(h)
        }
    }

    pub unsafe fn sym(handle: *mut c_void, name: &CString) -> Result<*mut c_void, String> {
        let p = unsafe { dlsym(handle, name.as_ptr()) };
        if p.is_null() {
            Err(format!("dlsym({name:?}) failed: {}", last_dlerror()))
        } else {
            Ok(p)
        }
    }

    pub unsafe fn close(handle: *mut c_void) {
        unsafe {
            dlclose(handle);
        }
    }
}

/// Emit `host.ll` containing all pure (`!uses_ptrtoint`) test cases in the batch,
/// exporting `host_batch_checksum() -> i64` and `host_eval_case(i32 id, i32 a, i32 b, i32 c) -> i64`.
/// `target datalayout` is intentionally omitted so `llc` applies the exact canonical
/// DataLayout for `host_triple`.
pub fn emit_host_module(host_triple: &str, cases: &[TestCase]) -> String {
    let mut s = String::with_capacity(cases.len() * 1024);
    let _ = writeln!(s, "target triple = \"{host_triple}\"\n");
    if cfg!(windows) {
        // MSVC emits an external reference to _fltused whenever FP ops are used.
        s.push_str("@_fltused = dso_local global i32 0, align 4\n");
    }

    // Concrete read-only globals matching Xtensa's globals.ll identically
    s.push_str("@G_U32   = internal constant i32 1610739712, align 4\n");
    s.push_str("@G_U32_B = internal constant i32 287454020, align 4\n");
    s.push_str("@G_U64   = internal constant i64 81985529216486895, align 8\n");
    s.push_str("@G_BYTES = internal constant [32 x i8] [i8 17, i8 34, i8 51, i8 68, i8 85, i8 102, i8 119, i8 -120, i8 -103, i8 -86, i8 -69, i8 -52, i8 -35, i8 -18, i8 -1, i8 1, i8 19, i8 55, i8 91, i8 127, i8 -128, i8 -64, i8 -32, i8 -16, i8 42, i8 73, i8 105, i8 -99, i8 -55, i8 -11, i8 6, i8 94], align 4\n");
    s.push_str("@G_I32S  = internal constant [8 x i32] [i32 0, i32 1, i32 -1, i32 2147483647, i32 -2147483648, i32 1610739712, i32 305419896, i32 -559038737], align 4\n\n");

    s.push_str(crate::irgen::intrinsics_decl_ir());
    s.push('\n');

    for c in cases {
        if c.uses_ptrtoint {
            continue;
        }
        if !c.test_helpers.is_empty() {
            s.push_str(&add_host_fn_attrs(&c.test_helpers));
            s.push('\n');
        }
        s.push_str(&add_host_fn_attrs(&c.test_ir));
        s.push('\n');
    }

    // Exported checksum over all pure (case, input) pairs — identical formula to driver.ll
    s.push_str("define dso_local i64 @host_batch_checksum() #0 {\nentry:\n");
    let mut cur = String::from("0");
    let mut step = 0usize;
    for c in cases {
        if c.uses_ptrtoint {
            continue;
        }
        for &[a, b, cv] in &c.inputs {
            step += 1;
            let _ = writeln!(
                s,
                "  %r_{step} = call i64 @test_{}(i32 {}, i32 {}, i32 {})",
                c.id, a as i32, b as i32, cv as i32
            );
            let _ = writeln!(s, "  %m_{step} = mul i64 {cur}, 6364136223846793005");
            let next = format!("%c_{step}");
            let _ = writeln!(s, "  {next} = xor i64 %m_{step}, %r_{step}");
            cur = next;
        }
    }
    let _ = writeln!(s, "  ret i64 {cur}\n}}\n");

    // Exported per-case evaluator for instant bisection if checksums ever differ
    s.push_str("define dso_local i64 @host_eval_case(i32 %id, i32 %a, i32 %b, i32 %c) #0 {\nentry:\n");
    s.push_str("  switch i32 %id, label %def [\n");
    for c in cases {
        if c.uses_ptrtoint {
            continue;
        }
        let _ = writeln!(s, "    i32 {}, label %case_{}", c.id, c.id);
    }
    s.push_str("  ]\n");
    for c in cases {
        if c.uses_ptrtoint {
            continue;
        }
        let _ = writeln!(s, "case_{}:", c.id);
        let _ = writeln!(
            s,
            "  %res_{} = call i64 @test_{}(i32 %a, i32 %b, i32 %c)",
            c.id, c.id
        );
        let _ = writeln!(s, "  ret i64 %res_{}", c.id);
    }
    s.push_str("def:\n  ret i64 0\n}\n\n");

    if cfg!(windows) {
        s.push_str("attributes #0 = { \"no-stack-arg-probe\" }\n");
    } else {
        s.push_str("attributes #0 = { }\n");
    }
    s
}

/// Attach `#0` to function definitions (used on Windows to disable `__chkstk` probes
/// for dynamic `alloca` in our freestanding `/NOENTRY` DLL).
fn add_host_fn_attrs(ir: &str) -> String {
    let mut out = String::with_capacity(ir.len() + 64);
    for line in ir.lines() {
        if line.starts_with("define ") && line.ends_with('{') {
            out.push_str(&line[..line.len() - 1]);
            out.push_str("#0 {\n");
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

pub struct HostDll {
    handle: *mut core::ffi::c_void,
    lib_path: PathBuf,
}

impl HostDll {
    pub fn build_and_load(
        host_triple: &str,
        llc: &Path,
        host_lld: &Path,
        work_dir: &Path,
        cases: &[TestCase],
    ) -> Result<Self, String> {
        let seq = LIB_SEQ.fetch_add(1, Ordering::Relaxed);
        let ext = if cfg!(windows) {
            "dll"
        } else if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };

        let ll = work_dir.join("host.ll");
        let obj = work_dir.join("host.o");
        let lib_path = work_dir.join(format!("host_{seq}.{ext}"));

        let src = emit_host_module(host_triple, cases);
        fs::write(&ll, src).map_err(|e| format!("write host.ll: {e}"))?;

        let mut llc_cmd = Command::new(llc);
        llc_cmd.args(["-O2", "-filetype=obj"]);
        if cfg!(unix) {
            llc_cmd.arg("-relocation-model=pic");
        }
        let out = llc_cmd
            .arg(&ll)
            .arg("-o")
            .arg(&obj)
            .output()
            .map_err(|e| format!("spawn llc: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "host llc failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        let mut link_cmd = Command::new(host_lld);
        if cfg!(windows) {
            link_cmd
                .args([
                    "-flavor",
                    "link",
                    "/DLL",
                    "/NOENTRY",
                    "/NOLOGO",
                    "/EXPORT:host_batch_checksum",
                    "/EXPORT:host_eval_case",
                ])
                .arg(format!("/OUT:{}", lib_path.display()))
                .arg(&obj);
        } else if cfg!(target_os = "macos") {
            let arch = if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "x86_64"
            };
            link_cmd
                .args([
                    "-flavor",
                    "darwin",
                    "-dylib",
                    "-arch",
                    arch,
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                    "-undefined",
                    "dynamic_lookup",
                    "-o",
                ])
                .arg(&lib_path)
                .arg(&obj);
        } else {
            link_cmd
                .args(["-flavor", "gnu", "-shared", "-o"])
                .arg(&lib_path)
                .arg(&obj);
        }

        let out = link_cmd
            .output()
            .map_err(|e| format!("spawn host rust-lld: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "host link failed:\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        let handle = unsafe { loader::open(&lib_path)? };
        Ok(Self { handle, lib_path })
    }

    pub fn batch_checksum(&self) -> Result<u64, String> {
        let name = CString::new("host_batch_checksum").unwrap();
        let sym = unsafe { loader::sym(self.handle, &name)? };
        let f: extern "C" fn() -> u64 = unsafe { std::mem::transmute(sym) };
        Ok(f())
    }

    pub fn eval_case(&self, id: u32, a: u32, b: u32, c: u32) -> Result<u64, String> {
        let name = CString::new("host_eval_case").unwrap();
        let sym = unsafe { loader::sym(self.handle, &name)? };
        let f: extern "C" fn(u32, u32, u32, u32) -> u64 = unsafe { std::mem::transmute(sym) };
        Ok(f(id, a, b, c))
    }
}

impl Drop for HostDll {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                loader::close(self.handle);
            }
        }
        let _ = fs::remove_file(&self.lib_path);
    }
}
