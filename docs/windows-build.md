# Windows Build Reference

Reference for the Windows build toolchain paths and prerequisites. CLAUDE.md keeps only the load-bearing rule ("MSYS2 bash + `setup_msvc_env.sh`, NOT `vcvars64.bat`"); this document is the path inventory that `setup_msvc_env.sh` manages for you.

## Build from MSYS2 bash

```bash
source ./setup_msvc_env.sh           # MSVC paths
meson compile -C build-windows       # canonical Windows dir; coexists with build-linux from WSL2
```

**Do NOT use `vcvars64.bat`.** It returns exit code 1 due to optional extension failures (Clang, bundled CMake, ConnectionManager) even though cl.exe is set up correctly. This causes `.bat` wrapper scripts to abort or misbehave. `setup_msvc_env.sh` sets all MSVC paths directly in MSYS2 bash and is the only supported build method.

The gateway's Erlang/OTP needs no activation step: Meson resolves the pinned release at configure time and hands it to the gateway build and tests (see "Toolchain activation (Erlang on PATH)" in `docs/erlang-gateway-build.md`). `scripts/ensure-erlang.sh` applies the same pin to an interactive shell, for running rebar3 or `erl` by hand.

**Python for build scripts:** every Meson target that runs a repo script uses the interpreter running Meson itself (`yuzu_python` in the root `meson.build`), i.e. the native `C:\Python314` of the runner contract. A bare `python3` under MSYS2 bash is MSYS2's `/usr/bin/python3`, which cannot open the `C:/` paths Meson passes and made every script test fail in ~0.04s.

## Agent-only vcpkg install

`vcpkg.json` defaults to the `server` and `tests` features (libpq, xmlsec, drogon, libxlsxwriter, catch2), so a plain `vcpkg install --triplet x64-windows --x-manifest-root=.` installs the server ports too. A Windows build is always agent-only (ADR-0035), so it opts out and skips them (`libpq` is a from-source PostgreSQL build, `drogon` pulls trantor and jsoncpp):

```bash
vcpkg install --triplet x64-windows --x-manifest-root=. --x-no-default-features
vcpkg install --triplet x64-windows --x-manifest-root=. --x-no-default-features --x-feature=tests  # + -Dbuild_tests=true
```

Neither form touches `triplets/x64-windows.cmake` or the hand-wired grpc/protobuf/abseil branch (#375). `zlib` is declared in the base manifest because the `_libzlib` find_library in the root `meson.build` requires it. vcpkg reconciles `vcpkg_installed/x64-windows` on every install in both directions (see `docs/build-guide.md` "Dependency features"), which is why the Windows workflows install an agent-only profile. `ci.yml`, `nightly.yml` and `codeql.yml` pass `--x-no-default-features --x-feature=tests`, `release.yml` passes `--x-no-default-features` (no tests), and `scripts/setup.sh` on a Windows host passes the former. Both directions were exercised on Windows in the ADR-0035 step-3 rehearsal, including vcpkg killed mid-install. One case does not heal itself: if vcpkg is killed while it is removing `libpq` (full to agent-only), the package is left `purge ok half-installed` in `vcpkg_installed/vcpkg/status` with part of its files on disk, and re-running the agent-only install does not finish the purge. `libpq.dll` itself is gone by then and the release archive check refuses any server DLL, but to clean the tree delete `vcpkg_installed` and re-run `scripts/setup.sh` (a binary-cache restore takes about two minutes).

**Windows builds the agent only (ADR-0035 ladder steps 1 to 3).** The server is a Linux-only component. Meson's `server` option is `auto`, which is off for a non-Linux target, so a Windows configure builds no server and needs no flag (`-Dserver=enabled` there is a configure error; `release.yml` passes `-Dserver=disabled` explicitly, `ci.yml`, `nightly.yml` and `codeql.yml` pass nothing so a stored option never breaks an older branch's reconfigure of Wee Tam's persistent build dirs). No server code is built or tested on Wee Tam, and every Windows workflow installs the agent-only vcpkg profile above.

## Toolchain paths

All paths are configured by `setup_msvc_env.sh`. Do **not** use Clang (`C:\Program Files\LLVM\bin`) — must use cl.exe / MSVC.

| Tool | Path |
|---|---|
| cl.exe | `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe` |
| Windows SDK | `C:\Program Files (x86)\Windows Kits\10` (`10.0.26100.0`) |
| cmake.exe | `C:\Program Files\CMake\bin\cmake.exe` (needed by Meson's cmake dep method) |
| ninja.exe | Installed with CMake or VS BuildTools |
| python | `C:\Python314\python.exe` (system-wide, installed via Chocolatey) |
| meson | `C:\Python314\Scripts\meson.exe` (`pip install meson==1.11.1` — the Windows runner contract pin in `deploy/windows/toolchain-contract.json`; Linux CI uses 1.12.0) |
| vcpkg | `C:\vcpkg` (`VCPKG_ROOT`) |
| protoc | `C:\vcpkg\installed\x64-windows\tools\protobuf\protoc.exe` |
| grpc_cpp_plugin | `C:\vcpkg\installed\x64-windows\tools\grpc\grpc_cpp_plugin.exe` |

### Windows SDK pin

Yuzu pins the `10.0.26100.0` SDK target directory and the
`Windows11SDK.26100` component family. This is not an artifact hash: Microsoft
may service that component's bytes while retaining the `.0` target directory.
The target pin is repeated at each boundary that constructs an MSVC
environment:

- `setup_msvc_env.sh` for native MSYS2 sessions;
- every `ilammy/msvc-dev-cmd` workflow step via `with.sdk`;
- `deploy/windows/Provision-Windows-Runner.ps1`, which requests Visual Studio
  component `Microsoft.VisualStudio.Component.Windows11SDK.26100`, verifies
  `Windows.h`, `kernel32.lib`, and `rc.exe`, and records all three artifacts
  plus the version in the host's `toolchain-manifest.json`.

When the reviewed artifacts are already installed on an existing host, refresh
its manifest with `deploy/windows/Update-ToolchainManifest.ps1`. The updater is
the non-provisioning path for heterogeneous runner topology: it refuses live
worker/job processes, preserves the prior runner/PostgreSQL/telemetry inventory,
asserts the candidate against the live host, and atomically keeps a backup.
Do not run Wee Tam's full four-runner provisioner on single-runner Shulgi merely
to emit a manifest.

The target directory and component family are a reviewed repository contract,
not versions chosen during host maintenance. Moving either requires a PR that
updates every boundary together and passes
`tests/test_windows_sdk_contract.py`. Acceptance of a serviced component
payload remains a recorded host-maintenance decision until an immutable
artifact/hash contract is available.

That decision belongs in the approved maintenance/change record, joined to the
reviewed PR and exact commit. For each host, retain the operator/window approval,
provisioning transcript, manifest hash, toolchain assertion result, native
validation run ID, reboot/rollback outcome, and stable installer/artifact hashes
where upstream supplies them. The detailed checklist is in
`deploy/windows/README.md`; package-manager inventory alone is not approval or
payload evidence.

Contract recognition is package-manager-agnostic. A tool installed by
Chocolatey, WinGet, or a reviewed direct installer is acceptable only when the
effective command/path and live artifact probes satisfy the repository
contract; package-manager inventory is not proof of the installed bytes or the
command that CI will execute. Prefer an immutable artifact hash in the reviewed
contract wherever the upstream distribution exposes a stable one.

Dependabot's `github-actions` ecosystem tracks the SHA-pinned
`ilammy/msvc-dev-cmd` action. It cannot update an arbitrary action input such as
`with.sdk`; the repository-contract test makes SDK drift loud instead.

Rollback is also a host migration. Keep runner admission closed, revert the
repository contract, and prove the prior target's `Windows.h`, `kernel32.lib`,
and `rc.exe` exist. Restore a known-good image or reinstall that reviewed SDK
target if necessary, rerun provisioning to regenerate the host manifest,
validate the native MSYS2 build, and only then re-enable runners. A Git revert
does not restore SDK artifacts removed from a host.

## PowerShell: pwsh.exe only

All Yuzu-authored PowerShell scripts and workflow steps require
**PowerShell 7+** (`pwsh.exe`, installed at
`C:\Program Files\PowerShell\7\pwsh.exe`). Stock Windows PowerShell 5.1
(`powershell.exe`) is not supported.

Reason: the repo saves `.ps1` files as UTF-8 without a BOM (POSIX / git
convention). Windows PowerShell 5.1 reads `.ps1` files without a BOM as
the **system ANSI codepage** (Windows-1252 on English installs), which
mangles any non-ASCII character — box-drawing glyphs, em-dashes, etc. —
and can trip the parser in non-obvious ways (a right-double-quote byte
at 0x94 closes a string literal early; downstream tokens become
"command not found" errors). PS 7+ defaults to UTF-8, reading the
files correctly.

Every shipped `.ps1` begins with a `PSVersionTable.PSVersion.Major -lt 7`
guard that exits 1 with an actionable message. CI workflow steps use
`shell: pwsh` rather than `shell: powershell`. The
retired `yuzu-local-windows` runner had `pwsh` 7.6.1 pre-installed; the Wee Tam runners are provisioned per `deploy/windows/README.md`. See
issue #517 for the migration history.

**Exception: installer helpers run on end-user hosts.** The inline
PowerShell commands in `deploy/packaging/windows/yuzu-agent.iss`, which the
agent installer runs on the customer's machine, target the Windows
PowerShell 5.1 (`powershell.exe`) that every Windows host has, and carry no
PowerShell 7 guard. They must stay ASCII-only outside comments (5.1 reads
BOM-less files in the ANSI codepage), and must first reset `PSModulePath` to
`$PSHOME\Modules` alone (#5176). (The server installer, `yuzu-server.iss`,
and its `generate-config.ps1` helper were removed with ADR-0035 ladder
step 2: the server is not supported on Windows.)

**The permission check (`RunAclCheck`) must run under Constrained Language
Mode**, which WDAC script enforcement, or AppLocker script rules for an
install run by an administrator, imposes on it. So it uses no .NET method or
static call: only property reads, `-match`, `-band` and cmdlets, comparing
SDDL text by SID alias (#5196).

The installer runs these commands with `-Command`, never `-File`: a
Group-Policy `AllSigned` execution policy blocks unsigned script *files* even
with `-ExecutionPolicy Bypass`, but not command text.

## Server tests are Linux-only

The server is not built on Windows (ADR-0035), so there is no server test
suite here: `meson test -C build-windows --suite server` runs only the five
Node-script tests that also carry the `server` label (they need no server
binary and skip without node), which is not server coverage. Run the agent tests
with `meson test -C build-windows --suite agent --print-errorlogs`, and the
server tests on Linux. The old libpq.dll-on-PATH setup is no longer needed.

The release zip (`yuzu-agent-windows-x64.zip`, agent only since ADR-0035
ladder step 2) bundles every DLL in `vcpkg_installed/x64-windows/bin`. Since
ladder step 3 the release install is agent-only, so the server ports' DLLs
(`libpq`, `libecpg`, `libecpg_compat`, `libpgtypes`, `drogon`, `trantor`,
`jsoncpp`, `libxmlsec1`, `libxmlsec1-openssl`) are not installed and not
shipped, and `release.yml`'s `build-windows` step "Verify the agent runs from
the packaged archive" fails if any of them appears in the archive. That step
first ran on a release tag in v0.16.0-rc1, which passed it (#7597).

Both the release zip and `YuzuAgentSetup` also carry the Microsoft Visual C++
runtime app-local in `bin`: `release.yml`'s "Package archive" step runs
`deploy/packaging/windows/stage-msvc-runtime.ps1`, which copies every
`vcruntime140*.dll` and `msvcp140*.dll` (`vcruntime140.dll`,
`vcruntime140_1.dll`, `msvcp140.dll` and `msvcp140_atomic_wait.dll` are
required) from the build machine's Visual Studio redistributable directory
into the zip's `bin` and into `build-windows\msvc-runtime`, which
`yuzu-agent.iss` installs into `{app}\bin`. Before copying, it removes any
`vcruntime140*.dll` or `msvcp140*.dll` already in those two staging
directories; the installer does not remove runtime DLLs from `{app}\bin`. The
redistributable directory comes from
`VCToolsRedistDir` (set by `ilammy/msvc-dev-cmd`) or else from `vswhere`; the
script never runs `vcvars64.bat`, and on Windows it refuses a DLL that is not
validly signed by Microsoft. It also refuses a release whose toolset
(`VCToolsVersion`, major.minor) differs from
`deploy/packaging/windows/msvc-toolset.pin` (14.44, the toolset in the table
above): agent self-update replaces only `yuzu-agent.exe`, never the runtime
already on a device (#8219), so the release toolset moves only by a reviewed
change to that file, whose comment says what such a change must announce.
Without a readable `VCToolsVersion` the script fails in GitHub Actions.
Outside GitHub Actions the pin check is skipped with a warning whenever
`VCToolsVersion` is unset (or not a version), including under
`setup_msvc_env.sh`, which does not export it. The staged DLLs and their file
versions are written to the job's step summary, which covers that workflow run
only; the shipped version is the file version of the Microsoft-signed DLLs in
the payload.

Two steps later, after "Verify the agent runs from the packaged archive",
"Check the DLL import closure of both payloads" runs
`scripts/ci/check-windows-payload-imports.py`: every DLL that a shipped `.exe`
or `.dll` imports must be in that payload's `bin`, be an API set, or be an
operating-system DLL in `System32`, except the Visual C++ runtime, which
counts as missing unless the payload carries it (the runner has it in
`System32`; a customer machine need not). A local
`deploy/packaging/windows/build-installer.sh` run stages the runtime the same
way and needs `pwsh`. Neither step has run on a real release tag yet.

## Decision record: app-local Visual C++ runtime (2026-11-18)

**Decision.** Owner ruling (fjarvis), 2026-11-18: both Windows agent payloads,
the release archive `yuzu-agent-windows-x64.zip` and the installer
`YuzuAgentSetup-<version>.exe`, carry the Microsoft Visual C++ runtime
app-local in the agent's `bin` directory, staged as described in the section
above. `NOTICE` records the redistribution terms.

**Reason.** Each payload must be self-contained. The archive is sideloaded:
it is unpacked and run with no installer, so nothing installs a prerequisite
for it. The installer carries the same files rather than requiring, or
installing, Microsoft's Visual C++ Redistributable. Up to 0.15.0 neither
payload carried the runtime, and the agent did not start on a machine without
a recent enough Redistributable.

**Accepted residual (governance finding UP-3).** Every DLL loaded into the
agent process shares the agent's copy of the runtime: the Windows loader
binds a DLL's import of `vcruntime140.dll` or `msvcp140.dll` to the module of
that name already loaded in the process, not to the copy in `System32`. That
includes third-party code. The `sccm` plugin creates the Configuration
Manager client's COM objects in-process (`CoCreateInstance` of
`Microsoft.SMS.Client` with `CLSCTX_INPROC_SERVER`,
`agents/plugins/sccm/src/sccm_plugin.cpp`), so the ConfigMgr client DLL runs
on the agent's runtime; a Winsock namespace provider loaded by name
resolution does too. A vendor DLL built with a NEWER MSVC toolset than the
release's pinned one may fail to load or misbehave, up to stopping the agent.
The ConfigMgr client DLL's own imports have not been inspected. The owner
accepted this residual in the same ruling. The user manual discloses it
(`docs/user-manual/README.md`, "Windows agent: Visual C++ runtime").

**Mitigation, and its limits.** The release builds with one pinned MSVC
toolset (`deploy/packaging/windows/msvc-toolset.pin`, introduced in commit
0f23a273e4; the release fails on any other), so the runtime a release ships
is known. Before each release, a step in the release skill
(`.claude/skills/release/SKILL.md` and `.codex/skills/release/SKILL.md`,
Phase 0) has the release manager compare the pin with the newest toolset of
the Visual Studio installed on Wee Tam, the runner that builds the release,
and bump to it. The step is manual: `release-preflight.sh` does not check it
and nothing enforces it. It can reach only the newest toolset of the Visual
Studio on Wee Tam, which is Visual Studio 2022 Build Tools (the cl.exe row
of the toolchain table above). The pinned 14.44 is the toolset of Visual
Studio 2022 17.14, and later toolsets ship with Visual Studio 2026 (this is
Microsoft's release cadence; nothing in the repository checks it). So while
Wee Tam has Visual Studio 2022 the step finds nothing newer, and the bump
does not narrow the gap: the mitigation is then only that the shipped
runtime is known. Moving past 14.44 means upgrading Wee Tam's Visual Studio
(`deploy/windows/README.md`), a separate, reviewed change that this decision
does not make. Even a bump narrows the gap and does not close it: a vendor
DLL built after a release can still need a newer runtime, and agent
self-update does not replace the runtime on a device (#8219). How much the
mitigation is worth has not been measured, because the ConfigMgr client
DLL's imports have not been inspected.

**Review and follow-ups.** The acceptance is to be reviewed by 2027-05-18,
the review date of the project's other acceptances of 2026-11-18 (#8228
tracks those, not this one). The owner who accepted it is also the change's
author. Running the `sccm` plugin's ConfigMgr calls outside the agent
process is #8311; refreshing the runtime through agent self-update is #8219
(decision #8218). The SOC 2 plan records it as a risk-register entry
(`docs/enterprise-readiness-soc2-first-customer.md`, "Accepted risk: third-party
code shares the Windows agent's Visual C++ runtime (CC9.2)").
