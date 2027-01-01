use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=windows/fastcp.rc");
    println!("cargo:rerun-if-changed=windows/fastcp.exe.manifest");
    println!("cargo:rerun-if-env-changed=WINDRES");

    // Only the Windows build embeds resources (UAC manifest: requireAdministrator).
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let win_dir = manifest_dir.join("windows");
    let obj = out_dir.join("fastcp-resource.o");

    let windres = env::var("WINDRES")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let homebrew = PathBuf::from("/opt/homebrew/bin/x86_64-w64-mingw32-windres");
            if homebrew.is_file() {
                Some(homebrew.to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "x86_64-w64-mingw32-windres".to_string());

    let status = Command::new(&windres)
        .current_dir(&win_dir)
        .arg("-I")
        .arg(&win_dir)
        .arg("fastcp.rc")
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| {
            panic!(
                "failed to run windres '{}' (install mingw-w64 or set WINDRES): {}",
                windres, e
            )
        });
    if !status.success() {
        panic!("windres failed while compiling {}", win_dir.join("fastcp.rc").display());
    }

    // Link the resource object into the binary (contains RT_MANIFEST).
    println!("cargo:rustc-link-arg-bins={}", obj.display());
}
