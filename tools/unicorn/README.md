# Unicorn verification dependency

Unicorn Engine 2.1.4 is an external native library used for independent execution verification, not a game asset or a production-runtime dependency.

- Upstream: https://github.com/unicorn-engine/unicorn
- Release: https://github.com/unicorn-engine/unicorn/releases/tag/2.1.4
- Source revision: `8028ec436f2d9376525352dd38ed9ed6b9f6be10`
- Corresponding upstream source: https://github.com/unicorn-engine/unicorn/tree/8028ec436f2d9376525352dd38ed9ed6b9f6be10
- Windows x64 MSVC shared release archive SHA-256: `129f3741d033d86d60784392048e2fdcefeb9f01f5e0ff44456d9d0a82a41ce6`

The pinned Windows x64 DLL is bundled in `tools/unicorn/x64/`, outside the disposable target directory. No separate installation or download script is required. Restore the tracked DLL from Git if it is missing. The toolchain must have the same architecture as the library, regardless of the original game's x86 architecture.

Unicorn is distributed under GPLv2, with additional component notices in the included upstream COPYING files. Before publicly redistributing the binary, arrange compliant distribution of the complete corresponding source (including applicable build scripts and notices) and review the licensing implications for linked verification tooling. Do not treat this notice or an upstream source link alone as a substitute for meeting applicable GPL obligations.
