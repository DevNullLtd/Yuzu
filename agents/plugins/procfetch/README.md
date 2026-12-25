# procfetch

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Enumerates running processes with SHA-1 hashes of executables |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.process.fetch) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `procfetch_fetch` (definition `crossplatform.process.fetch`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

`procfetch_fetch` is the plugin's only action. Each leg enumerates every process the OS exposes, resolves the executable image path, and SHA-1-hashes the file at that path, streaming one pipe-delimited row per process via `write_output()` as it goes rather than collecting the whole list first. Hashes are cached by path within a single run so a binary loaded by many processes (`svchost.exe`, `cfprefsd`, `MTLCompilerService`) is only read and hashed once. The three legs are native, in-process enumeration — `/proc` on Linux, `libproc` on macOS, `CreateToolhelp32Snapshot` on Windows — with OpenSSL EVP (POSIX) or BCrypt (Windows) doing the hashing; no subprocess is spawned anywhere in the plugin. It is deliberately not a general process inventory: `processes` (`crossplatform.process.list`/`.query`) already lists PID and name only, cheaply and without touching disk; `procfetch` exists specifically to add the executable path and a file hash, which costs one file read and one hash per unique binary.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Inventory.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[procfetch.execute]
  EX --> WIN[Windows leg<br/>CreateToolhelp32Snapshot + BCrypt SHA-1]
  EX --> MAC[macOS leg<br/>libproc proc_listpids/proc_pidpath + OpenSSL EVP SHA-1]
  EX --> LIN[Linux leg<br/>/proc enumeration + OpenSSL EVP SHA-1]
  WIN & MAC & LIN --> ROWS[rows, typed status only for the Linux /proc gap] --> RS[(ResponseStore)] --> API[REST /api/responses]
```

**Image hashing.** Linux hashes through an open of `/proc/<pid>/exe` itself (never the readlink text, which is only shown), `O_NONBLOCK`, regular files only, capped at 512 MiB, on a bounded helper (30 s per image, 120 s for all images; a hash that timed out reads `hash_unavailable:timeout`, and after two stuck helpers in one dispatch or the 120 s used each further row reads `hash_unavailable:skipped`), cached for the action by the opened image's identity (device, inode, size, mtime, ctime); **Linux makes no network-mount judgement**. Linux and macOS read the image only from a filesystem whose stamp every write moves (Linux: ext2/3/4, xfs, btrfs, f2fs, zfs; macOS: APFS): on any other the row reads `hash_unavailable:unverifiable_filesystem` and nothing is read. A digest is given only when the size, modification time and change time after the read are those before it and the bytes read equal the size; otherwise the row reads `hash_unavailable:changed`, as does an image whose stamp has no sub-second part and was set less than 2 s ago; neither is cached. macOS judges the image path (a path on, or symlinked into, a mount of a listed network type is not hashed) and opens it with no symlink followed, the checked open judging it again against the same run-start mounts in its own spelling before anything is opened. Windows refuses a UNC, device or non-`DRIVE_FIXED` image path (`agents/shared/local_path_policy.hpp`) and opens the image with `yuzu::win::open_file_no_reparse` (`NtCreateFile` relative to the volume root with `OBJ_DONT_REPARSE`), so a reparse point in the path cannot redirect the open. A read error part-way through reads `hash_unavailable:unreadable` (never the SHA-1 of a truncated prefix). A `sha1` that is not a hash reads `hash_unavailable:<cause>` where the leg can tell the cause: Windows `not_examined` (a network, device or non-fixed-drive path, refused before any open), `unreadable` (the open, hash or read failed, including access denied, a reparse point, a gone file, a CompactOS/WOF-compressed image opened as itself, an AV filter or a locked volume) and `not_regular`; Linux and macOS `timeout`, `skipped`, `too_large`, `changed` and `unverifiable_filesystem`. An image over the 512 MiB cap reads `hash_unavailable:too_large` on Linux and macOS (refused, never truncated). An empty `sha1` means no image path could be resolved for the process, and on Linux and macOS also a refused, unopenable or non-regular image (those are not yet told apart there). `timeout`, `too_large`, `changed` and `unverifiable_filesystem` do not occur on Windows (no helper, byte cap, deadline or stamp check).

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `procfetch_fetch` | ✅ supported · rung 1 · CreateToolhelp32Snapshot + BCrypt SHA-1 | ✅ supported · rung 1 · libproc (proc_listpids/proc_pidpath) + OpenSSL EVP SHA-1 | ✅ supported · rung 1 · /proc enumeration + OpenSSL EVP SHA-1 |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`procfetch_fetch` / Linux** — CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no CAP_SYS_PTRACE): procfetch:exe_unreadable
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | SYSTEM (measured; no row in `docs/agent-privilege-model.md` for this plugin) | None observed at SYSTEM. Even as SYSTEM, `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, ...)` is refused for a handful of protected/system processes — the sample's `[System Process]`, `System`, `Secure System`, `Registry` rows carry no path or hash. | 2026-09-07, bare-metal, `SYSTEM` | that row's `path` and `sha1` fields are empty; no error is surfaced and enumeration continues (`procfetch_plugin.cpp:251-264`) |
| macOS | unprivileged (agent daemon) | None observed unprivileged — `proc_listpids`/`proc_pidpath` resolved paths and hashes for processes owned by root and other users in the sample (e.g. `postgres`, `XprotectService`) without elevation. | 2026-09-07, macOS 26.6.2, euid 501 (jsmith) | `proc_pidpath` failing falls back to `proc_name()` for a short name only, leaving `path` and `sha1` empty (`procfetch_plugin.cpp:216-223`) — not observed in this capture |
| Linux | root (captured in a container; not measured unprivileged) | `resolve_exe` reads the `/proc/<pid>/exe` symlink, which the kernel restricts to the same UID or a reader holding `CAP_SYS_PTRACE`; an unprivileged, non-matching-UID read without it is expected to fail; the packaged Linux unit grants it (ADR-3009) | 2026-09-06, Debian 13 (trixie) aarch64 container, euid 0 | `resolve_exe` makes one `readlink` call through `readlink_noting`; a failure returns an empty path and an EACCES/EPERM refusal is counted, so `path` and `sha1` are empty and the row still emits |

No external binaries, no subprocesses, no network access — every leg is a native OS call plus an in-process hash (`agents/plugins/procfetch/src/procfetch_plugin.cpp`, no `popen`/`CreateProcess`/socket use anywhere in the file).

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
The action takes no parameters.
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows, one per process, in the fixed field order `pid|name|path|sha1`. `name` and `path` are escaped before being written (a literal `|` becomes `\|`, CR and LF become a space, interior backslashes are kept and a trailing backslash becomes `/`), so neither the delimiter nor the row boundary can be forged by a process name or executable path. `path` and `sha1` are empty strings, not `-`, when the OS would not hand back an image path or the file could not be opened/hashed — there is no placeholder row for "no processes": the row is only ever missing fields, never absent.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.process.fetch` — `pid|name|path|sha1`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `pid` | int64 | - | Windows, Linux, macOS | `1052` | The process ID assigned by the OS. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `svchost.exe` | The process's short or executable name, as reported by the OS. Values: free text. |
| `path` | string | - | Windows, Linux, macOS | `/usr/bin/dash` | Absolute path to the process's executable image on disk; empty when the OS refuses or fails to resolve it (a protected process, a permission-denied read, or a pseudo-process with no backing binary). Values: absolute path or empty. |
| `sha1` | string | - | Windows, Linux, macOS | `e5355187cbd952a5bc9dfca430d10383f0f8750c` | Lowercase hex SHA-1 of the executable file's contents, cached for one dispatch so a binary shared by several processes is hashed once (Linux and macOS key the cache by the opened image's identity, Windows by path text); a hash that was not produced is never the SHA-1 of a truncated prefix. On Windows it reads `hash_unavailable:not_examined` (a network, device or non-fixed-drive path, refused before any open), `hash_unavailable:unreadable` (the open, hash or read failed; the opener does not say whether access was denied) or `hash_unavailable:not_regular`; on Linux and macOS a hash that timed out reads `hash_unavailable:timeout`, one not started (two stuck helpers, or the 120 s used) reads `hash_unavailable:skipped`, an image over the 512 MiB cap reads `hash_unavailable:too_large`, an image rewritten during the hash reads `hash_unavailable:changed`, and an image on a filesystem whose timestamps cannot show a rewrite reads `hash_unavailable:unverifiable_filesystem`. Empty means no image path could be resolved for the process, and on Linux and macOS also a refused, unopenable or non-regular image (those causes are not yet told apart there). Values: 40-char lowercase hex, empty, or `hash_unavailable:<cause>`. |
<!-- END GENERATED -->

### Result status

On Linux, `fetch` declares a typed status when the agent could not read another user's `/proc` entries (WP13 UP14). Otherwise the agent records `UNDECLARED` (every other leg and OS; a clean read).

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `UNDECLARED` (default) | UNKNOWN | (empty) | Every Windows and macOS run, and a Linux run where every process was readable. |
| `CONSTRAINED` | PARTIAL | `procfetch:exe_unreadable` | The readlink of `/proc/<pid>/exe` was refused (EACCES/EPERM) for at least one process, so its `path` and `sha1` are empty. Rows are still emitted (a kernel thread also renders with an empty path), so the status, not the rows, says the list is incomplete. The packaged Linux unit grants `CAP_SYS_PTRACE` (ADR-3009); this is the expected answer of an agent without it (a dev launch, a container, a unit with it opted out; the dev installer grants none). **Linux only:** a refused read on macOS or Windows can still blank a row while the status stays `OK`, and other `/proc` readers are not tallied; treat `OK` there as not proof of completeness (tracked in #8165). |

### Where the data goes

- **Instruction result only.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, queryable at `/api/responses/{id}`. The classic dashboard also reaches this action through the legacy `POST /api/procfetch/fetch` route (`server.cpp:14943`), which forwards into the same dispatch chokepoint as the DSL path (`changelog.d/1.9-dispatch-chokepoint.security.md`) rather than a separate mechanism.
- **Not consumed by** daily-sync inventory, the Echo warehouse, DEX, or metrics — grepping the server for `procfetch` finds only the dashboard route, the legacy REST forwarder, the capability declaration, and the static result-table column list (`result_parsing.hpp:49`).
- **Sensitivity.** `name` rows name installed applications on the host (process/executable names — an installed-software inventory by another route, e.g. `XprotectService`, `Code Helper (Plugin)`); `path` frequently embeds the owning account's home directory on macOS/Linux (e.g. `/Users/jsmith/...` in the macOS sample), identifying a specific person, while `sha1` alone identifies neither a device nor a person.
- **Siblings:** `crossplatform.process.list` / `crossplatform.process.query` (the `processes` plugin) — PID and name only, no path or hash, cheaper to run.
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("crossplatform.process.fetch")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Microsoft Windows NT 10.0.26200.0 x64 · bare-metal · 2026-09-07 · SYSTEM · leg-hash 514b81c2df7e

```
== action=procfetch_fetch
0|[System Process]||
4|System||
332|Secure System||
376|Registry||
1052|smss.exe|C:\Windows\System32\smss.exe|2c84c834b6326b8fc02cc3262d9035e16fc27847
1504|csrss.exe|C:\Windows\System32\csrss.exe|17397f105f7d51112261ecc501fe99b8fcf4de67
1596|wininit.exe|C:\Windows\System32\wininit.exe|54fea18cc8aaefa2759701df35a4d4487a594593
1604|csrss.exe|C:\Windows\System32\csrss.exe|17397f105f7d51112261ecc501fe99b8fcf4de67
1676|services.exe|C:\Windows\System32\services.exe|56aea1cb2ceada37df439990113529c2c67a61c8
1716|winlogon.exe|C:\Windows\System32\winlogon.exe|c2c0e4e27796545d94c5ef879ee429c608a42dbf
1724|LsaIso.exe|C:\Windows\System32\LsaIso.exe|839d5e8e57687cbb0d21420e386f73c6742e8588
1740|lsass.exe|C:\Windows\System32\lsass.exe|258a9984be57a5000517fd76abff440f5562a315
… 12 of 184 rows shown
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-09-07 · euid 501 (jsmith) · leg-hash 514b81c2df7e

```
== action=procfetch_fetch
10151|plugin_capture|/private/tmp/claude-501/-Users-jsmith-yuzu-dev/00000000-0000-0000-0000-000000000000/scratchpad/d2/plugin_capture|87ea43e2b7d3dd2eb6e7db6a20041b1f77d20272
10143|mdworker_shared|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared|19ca6c856d80cfc6b83800c821b3129f40b135c7
10125|Code Helper (Plugin)|/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)|0478d377b6ffa6659d823d3c72d25dc9b8816bd6
10121|mdworker_shared|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared|19ca6c856d80cfc6b83800c821b3129f40b135c7
10120|mdworker_shared|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared|19ca6c856d80cfc6b83800c821b3129f40b135c7
10119|mdworker_shared|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared|19ca6c856d80cfc6b83800c821b3129f40b135c7
10118|Code Helper (Plugin)|/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)|0478d377b6ffa6659d823d3c72d25dc9b8816bd6
9945|biomesyncd|/usr/libexec/biomesyncd|231b0daf0f1dd48345aade47d3adfbbb5a75844f
9654|head|/usr/bin/head|a78fc55bfe98bda12ebd3c8190d12b3f09159407
9653|ssh|/usr/bin/ssh|8ccefa7581a171018a6cc737649ef7854e75d4c0
9647|zsh|/bin/zsh|95f7d2b76c248d1dc8c84c37e3e5cddc93246b6c
9621|spotlightknowledged|/System/Library/Frameworks/CoreSpotlight.framework/spotlightknowledged|8d9cd67b92a13d9f23b7c546737edce879c47436
… 12 of 818 rows shown
[result_status] UNDECLARED / UNKNOWN
```

**Linux** — captured: linux Debian GNU/Linux 13 (trixie) aarch64 · container · 2026-09-06 · euid 0 · leg-hash 514b81c2df7e

```
== action=procfetch_fetch
1|sh|/usr/bin/dash|e5355187cbd952a5bc9dfca430d10383f0f8750c
9|plugin-capture|/src/builddir/tools/plugin-capture/plugin-capture|c93a85ef1e07f11e88bcea0d85f828adc1069521
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Windows hashing opens the image through a wide path.** `get_process_image_path` returns UTF-8 text and `sha1_of_file` converts it back with `to_wide` before `open_file_no_reparse`, so a non-ASCII image path opens; a path that cannot be opened reads `hash_unavailable:unreadable`.
2. **Typed result status only for one Linux gap.** On Linux, `fetch` sets `CONSTRAINED`/`PARTIAL` (`procfetch:exe_unreadable`) when another user's `/proc/<pid>/exe` is unreadable. On Windows and macOS, and for any failure of a row's hash resolution on any OS, the status stays `UNDECLARED / UNKNOWN /` (both captured samples read it), so a caller cannot distinguish "clean run" from "every row's hash silently failed" without inspecting the rows themselves.
3. **Protected Windows processes report name only.** `OpenProcess` is refused even running as SYSTEM for a handful of processes (`[System Process]`, `System`, `Secure System`, `Registry` in the sample); those rows carry empty `path` and `sha1` with no row-level error indicator.
4. **SHA-1, not SHA-256.** The metadata description positions this action for "security auditing" and "IOC matching" (`content/definitions/procfetch.yaml:16-17`), but the hash is SHA-1 on every leg (`EVP_sha1()` / `BCRYPT_SHA1_ALGORITHM`), which is broken for collision resistance; it remains adequate for matching against a known-hash IOC list (a preimage property SHA-1 still holds) but not for detecting a deliberately-collided binary.
5. **Linux exe resolution needs same-UID or `CAP_SYS_PTRACE`.** `resolve_exe` reads `/proc/<pid>/exe`; the capture was taken as root in a two-process container, so an unprivileged multi-user host was not exercised — expect `path`/`sha1` to go empty for other users' processes on an agent without `CAP_SYS_PTRACE`; the packaged Linux unit holds it (ADR-3009).

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/procfetch/src/procfetch_plugin.cpp` · `agents/plugins/procfetch/src/procfetch_row.hpp`
- Definitions: `content/definitions/procfetch.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: none found by name
- Privilege row: `docs/agent-privilege-model.md` (no row yet)
<!-- END GENERATED -->
