#!/usr/bin/env bash
# Cross-compile fastcp for Windows (x86-64 MSVC, static CRT) from macOS/Linux.
#
# Same MSVC recipe as the other Windows Rust apps on this machine (udp2gui, dazi):
# cargo-xwin + clang-cl/llvm-lib/llvm-windres + lld-link (or rust-lld), with
# `-C target-feature=+crt-static` so the resulting exe needs no VCRUNTIME140.dll /
# UCRT redistributable. build.rs compiles windows/fastcp.rc + fastcp.exe.manifest
# with llvm-windres --target=pe-x86-64 and links the COFF resource object.
#
# Requirements:
#   - rustup (the x86_64-pc-windows-msvc target is installed automatically)
#   - cargo-xwin (installed automatically if missing)
#   - clang-cl, llvm-lib and llvm-windres from LLVM (macOS: brew install llvm or
#     llvm@22; Debian/Ubuntu: apt install clang llvm)
#   - lld-link (optional: falls back to rust-lld from the active Rust toolchain)
#
# Usage:
#   ./scripts/build-windows.sh
#   RUSTFLAGS="..." ./scripts/build-windows.sh   # extra rustflags are preserved
#
# On Windows itself, build natively with Visual Studio Build Tools + LLVM
# (clang-cl/llvm-windres) via `cargo build --release --target x86_64-pc-windows-msvc`
# (set WINDRES to llvm-windres.exe if it is not in PATH).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET="x86_64-pc-windows-msvc"

die() {
    echo "error: $*" >&2
    exit 1
}

find_tool() {
    local name="$1" dir
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return 0
    fi
    for dir in \
        /opt/homebrew/opt/llvm/bin \
        /opt/homebrew/opt/llvm@*/bin \
        /usr/local/opt/llvm/bin \
        /usr/local/opt/llvm@*/bin \
        /usr/lib/llvm-*/bin; do
        if [ -x "$dir/$name" ]; then
            echo "$dir/$name"
            return 0
        fi
    done
    return 1
}

if [ "${OS:-}" = "Windows_NT" ] || uname -s | grep -qiE 'mingw|msys|cygwin'; then
    die "run this script on macOS/Linux; on Windows build natively with Visual Studio Build Tools + LLVM and ./scripts/package-windows.ps1-style packaging (see README)"
fi

command -v cargo >/dev/null 2>&1 || die "cargo not found (install rustup: https://rustup.rs)"
command -v rustup >/dev/null 2>&1 || die "rustup not found (needed to install the $TARGET target)"
command -v zip >/dev/null 2>&1 || die "zip not found"

if ! command -v cargo-xwin >/dev/null 2>&1; then
    echo "==> cargo-xwin not found, installing (cargo install cargo-xwin --locked)..."
    cargo install cargo-xwin --locked
fi

if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "==> installing Rust target $TARGET..."
    rustup target add "$TARGET"
fi

CLANG_CL="$(find_tool clang-cl || true)"
[ -n "$CLANG_CL" ] || die "clang-cl not found. Install LLVM (macOS: brew install llvm; Linux: apt install clang llvm) and retry."

LLVM_LIB="$(find_tool llvm-lib || true)"
[ -n "$LLVM_LIB" ] || die "llvm-lib not found. Install LLVM (macOS: brew install llvm; Linux: apt install clang llvm) and retry."

LLVM_WINDRES="$(find_tool llvm-windres || true)"
[ -n "$LLVM_WINDRES" ] || die "llvm-windres not found. Install LLVM (macOS: brew install llvm; Linux: apt install llvm) and retry."

LLD_LINK="$(find_tool lld-link || true)"
LLVM_DLLTOOL="$(find_tool llvm-dlltool || true)"

# cargo-xwin looks up its tools by name on PATH; expose them through a private bin dir.
TOOLBIN="$(mktemp -d)"
trap 'rm -rf "$TOOLBIN"' EXIT
ln -sf "$CLANG_CL" "$TOOLBIN/clang-cl"
ln -sf "$LLVM_LIB" "$TOOLBIN/llvm-lib"
ln -sf "$LLVM_WINDRES" "$TOOLBIN/llvm-windres"
if [ -n "$LLD_LINK" ]; then
    ln -sf "$LLD_LINK" "$TOOLBIN/lld-link"
else
    HOST="$(rustc -vV | sed -n 's/^host: //p')"
    RUST_LLD="$(rustc --print sysroot)/lib/rustlib/$HOST/bin/rust-lld"
    [ -x "$RUST_LLD" ] || die "lld-link not found and rust-lld missing at $RUST_LLD. Install LLVM's lld-link."
    ln -sf "$RUST_LLD" "$TOOLBIN/lld-link"
fi
if [ -n "$LLVM_DLLTOOL" ]; then
    ln -sf "$LLVM_DLLTOOL" "$TOOLBIN/llvm-dlltool"
fi

export PATH="$TOOLBIN:$PATH"
export WINDRES="${WINDRES:-$LLVM_WINDRES}"
# Static CRT: the resulting exe needs no VCRUNTIME140.dll/UCRT DLLs on the target machine.
# /ignore:4099 silences missing-PDB notes from the xwin MSVC import libraries.
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C target-feature=+crt-static -C link-arg=/ignore:4099"

echo "==> building $TARGET (MSVC, static CRT, embedded WinDivert, UAC manifest)..."
cargo xwin build --release --locked --target "$TARGET" "$@"

REL="target/$TARGET/release"
EXE="$REL/fastcp.exe"
[ -f "$EXE" ] || die "build finished but $EXE was not produced"

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
REL_NAME="fastcp-v${VERSION}-windows-x86_64"

echo "==> packaging dist/$REL_NAME.exe + .zip ..."
mkdir -p dist
STAGE="dist/.pkg-win-$$"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "$EXE" "dist/${REL_NAME}.exe"
cp "$EXE" "$STAGE/fastcp.exe"
cp fastcp.conf.example LICENSE "$STAGE/"
cp third_party/windivert/LICENSE "$STAGE/LICENSE-WinDivert.txt"
cp third_party/windivert/NOTICE.md "$STAGE/NOTICE-WinDivert.md"
(cd "$STAGE" && zip -q -9 "../${REL_NAME}.zip" fastcp.exe fastcp.conf.example LICENSE LICENSE-WinDivert.txt NOTICE-WinDivert.md)
rm -rf "$STAGE"
cp "dist/${REL_NAME}.exe" dist/fastcp-windows-x86_64.exe
cp "dist/${REL_NAME}.zip" dist/fastcp-windows-x86_64.zip

echo "==> done:"
ls -lh "dist/${REL_NAME}.exe" "dist/${REL_NAME}.zip" "$EXE"
