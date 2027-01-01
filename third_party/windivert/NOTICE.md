# WinDivert 2.2.2 (embedded Windows backend)

`WinDivert.dll` and `WinDivert64.sys` are unmodified binaries from the official
WinDivert 2.2.2-A distribution (x64), embedded into `fastcp.exe` at build time
and extracted to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\` on first run.

- Project: https://github.com/basil00/WinDivert (https://reqrypt.org/windivert.html)
- Version: 2.2.2 (2022-09-20), file version 2.2.2.0
- License: dual-licensed LGPLv3 / GPLv2; see `LICENSE` in this directory.
  The embedded/extracted copy remains under the same license; source code is
  available at the project URL above.
- Upstream SHA-256 (from WinDivert-2.2.2-A.zip):
  - `WinDivert.dll`:   see `SHA256SUMS`
  - `WinDivert64.sys`: see `SHA256SUMS`
