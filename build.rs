use std::env;
use std::path::PathBuf;
use std::process::Command;

fn find_tool(name: &str) -> Option<PathBuf> {
    // 1) PATH
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    // 2) Common LLVM locations (Homebrew / Linux distro packages), including versioned
    //    formulae such as /opt/homebrew/opt/llvm@22/bin.
    let mut dirs: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/opt/llvm/bin"),
        PathBuf::from("/usr/local/opt/llvm/bin"),
    ];
    for base in ["/opt/homebrew/opt", "/usr/local/opt", "/usr/lib"] {
        if let Ok(rd) = std::fs::read_dir(base) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("llvm") {
                    dirs.push(entry.path().join("bin"));
                }
            }
        }
    }
    for dir in dirs {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=windows/fastcp.rc");
    println!("cargo:rerun-if-changed=windows/fastcp.exe.manifest");
    println!("cargo:rerun-if-env-changed=WINDRES");

    // Only the Windows build embeds resources (UAC manifest: requireAdministrator).
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let is_msvc = target_env == "msvc";

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let win_dir = manifest_dir.join("windows");
    let obj = out_dir.join("fastcp-resource.o");

    // MSVC: llvm-windres (from LLVM, e.g. Homebrew llvm@22) with an explicit x86-64 PE target;
    // without --target it would emit an object for the host architecture (e.g. arm64).
    // GNU (MinGW): x86_64-w64-mingw32-windres.
    let default_tool = if is_msvc { "llvm-windres" } else { "x86_64-w64-mingw32-windres" };
    let explicit = env::var("WINDRES").ok().filter(|s| !s.is_empty());
    let tool = match explicit {
        Some(t) => t,
        None => find_tool(default_tool)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| default_tool.to_string()),
    };

    let mut cmd = Command::new(&tool);
    cmd.current_dir(&win_dir)
        .arg("-I")
        .arg(&win_dir);
    if is_msvc {
        cmd.arg("--target=pe-x86-64");
    }
    cmd.arg("fastcp.rc")
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&obj);

    let status = cmd.status().unwrap_or_else(|e| {
        panic!(
            "failed to run resource compiler '{}' for target env '{}' (install mingw-w64 for gnu or LLVM for msvc, or set WINDRES): {}",
            tool, target_env, e
        )
    });
    if !status.success() {
        panic!(
            "resource compiler '{}' failed while compiling {}",
            tool,
            win_dir.join("fastcp.rc").display()
        );
    }

    // Link the COFF resource object into the binary (contains RT_MANIFEST).
    println!("cargo:rustc-link-arg-bins={}", obj.display());
}
