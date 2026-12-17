# example

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Reference example plugin — responds to 'ping'; 'secret_check' is the reference consumer of per-command secret delivery |
| **Version** | 0.1.0 |
| **Kind** | Collector · read-only · on-demand |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `echo` · `ping` · `secret_check` |
| **Security** | `ping`: securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `echo`: securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `secret_check`: securable `Inventory` · operation Read · risk Medium · dispatch ReadOnly · approval gate AdminOrApproval |
| **Roles** | execute:  · author: - |
<!-- END GENERATED -->

## How it works

`execute()` dispatches on the action name with no OS syscalls, subprocess, or file/network I/O (`example_plugin.cpp:91-116`). `ping` writes the literal string `pong` and returns 0 — no parameters, no host state read (`example_plugin.cpp:92-95`). `echo` reads one parameter, `message`, defaulting to `(no message)` when omitted, and writes it back prefixed with `echo: ` (`example_plugin.cpp:97-101`). `secret_check` is the reference consumer of per-command secret delivery (ADR-3011): it reads one parameter, `secret_ref`, which names a secret KEY (a reference, never a value), asks `PluginContext::get_secret` for it on the execute thread and writes `secret_check|<key>|present|<length>` or `secret_check|<key>|absent|0` — never the value (`example_plugin.cpp:103-112`). The secret exists only for the command that names it: the agent delivers it with that command, scoped to this plugin, and the pointer is valid until `execute` returns. Any other action name writes `unknown action: <name>` and returns 1 (`example_plugin.cpp:114-115`). `init()` keeps the plugin's C context so `execute` can call `get_secret`, and `shutdown()` leaves it alone, because a write there would race an `execute` still running on a pool thread (`example_plugin.cpp:81-89`). The plugin deliberately reads or changes no host state; its file header states its purpose is to be a starting point for writing real plugins (`example_plugin.cpp:1-11`), and its capability comment notes every leg is rung 1 "in-process" with no OS interaction at all. No file under `content/definitions/` declares `plugin: example`, so today the plugin cannot be dispatched through a definition id — only a direct plugin load (capture, tooling) reaches it.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Inventory.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[example.execute]
  EX --> WIN[Windows leg<br/>in-process]
  EX --> MAC[macOS leg<br/>in-process]
  EX --> LIN[Linux leg<br/>in-process]
  WIN & MAC & LIN --> ROWS[output line +<br/>UNDECLARED status] --> RS[(ResponseStore)] --> API[REST /api/responses]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `echo` | ✅ supported · rung 1 · in-process | ✅ supported · rung 1 · in-process | ✅ supported · rung 1 · in-process |
| `ping` | ✅ supported · rung 1 · in-process | ✅ supported · rung 1 · in-process | ✅ supported · rung 1 · in-process |
| `secret_check` | ✅ supported · rung 1 · in-process | ✅ supported · rung 1 · in-process | ✅ supported · rung 1 · in-process |
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | no `docs/agent-privilege-model.md` row; sample captured as `SYSTEM` | None — no OS call is made (`example_plugin.cpp:91-116`) | 2026-09-07, bare-metal, Windows NT 10.0.26200.0 x64 (`docs/samples/windows.txt:1`) | n/a — no external resource is read; every action returns rc 0 for a known action name |
| macOS | no privilege-model row; sample captured at euid 501 (jsmith), unprivileged | None | 2026-09-07, bare-metal, macOS 26.6.2 arm64 (`docs/samples/macos.txt:1`) | n/a |
| Linux | no privilege-model row; sample captured at euid 0, container | None | 2026-09-06, container, Debian GNU/Linux 13 aarch64 (`docs/samples/linux.txt:1`) | n/a |

No external binaries, no subprocesses, no network access — `example_plugin.cpp` (123 lines, read in full) contains no process spawn, socket, or file I/O call.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

### Outputs

Each action writes exactly one line of plain text via `ctx.write_output()` (`example_plugin.cpp:93,99,109,114`). `secret_check` writes `secret_check|<key>|<present|absent>|<length>`: the key is the reference the caller named, restricted to letters, digits, `_`, `.` and `-` (anything else is shown as `?`, so a reference cannot forge another row), and the length is the byte length of the delivered secret, `0` when none arrived. The value is never written. A call on a known action name always produces one output line and returns 0; an unrecognized action name writes `unknown action: <action>` and returns 1 (`example_plugin.cpp:114-115`).

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
No definition declares result columns.
<!-- END GENERATED -->

### Result status

This plugin does not set a typed result status; the agent records `UNDECLARED` and the sample shows `UNDECLARED / UNKNOWN /` for `ping` and `echo` on every OS (`docs/samples/windows.txt:4,8`, `macos.txt:4,8`, `linux.txt:4,8`).

### Where the data goes

- **MCP / REST.** No definition YAML exists for `example` (no file under `content/definitions/` sets `plugin: example`), so there is no `definition_id` to discover via `discover_instructions`/`get_definition` or run via `execute_instruction` today. `ping` and `echo` are unreachable from the MCP/REST surface until a definition is authored; `secret_check` is dispatched by plugin and action through `POST /api/command` (a gated action: an administrator or an approval, and, when `secret_ref` is supplied, `PluginSecret:Read`). The only paths that load this plugin today are the plugin-capture driver (`PluginHandle::load` + `LocalDispatcher::run`, used for the samples below) and direct test/tooling loads of the shared library.
- **Not consumed by** daily-sync, the Echo warehouse, DEX, or metrics — nothing schedules this plugin; it runs only when explicitly loaded.
- **Secrets (ADR-3011).** `secret_check` is the reference a second plugin author copies. Configure a secret under the `example` plugin (`PUT /api/v1/plugin-config/example/<key>/secret`), then dispatch `example.secret_check` with `secret_ref=<key>` to a directly connected agent whose Subscribe stream presented its own enrolled certificate. Secret keys this plugin reads: whatever key `secret_ref` names, in the `example` namespace only; no key is read unless the caller names it. The action reports only that the secret arrived and its length, so the plugin is not a way to read a secret back. Gateway-routed and certificate-less agents are refused by the server and never receive one.
- **Sensitivity.** No action carries host state — `ping`'s row is a fixed literal, `echo`'s row is only the operator-supplied `message` parameter echoed back, and `secret_check`'s row is the operator-supplied reference plus a length; nothing about the device, an account, or installed software is read or reported, and a secret's value is never written.
- **Siblings:** none — a standalone ABI/host reference plugin, not part of an inventory family (`example_plugin.cpp:1-6`).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Microsoft Windows NT 10.0.26200.0 x64 · bare-metal · 2026-09-07 · SYSTEM · leg-hash 550edcb6d369

```
== action=ping
pong
[result_status] UNDECLARED / UNKNOWN

== action=echo
echo: (no message)
[result_status] UNDECLARED / UNKNOWN

== action=secret_check
[not captured] agent-context: the secret exists only when the agent delivers one with a command over a server stream, which plugin-capture does not provide; without one the action answers absent
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-09-07 · euid 501 (jsmith) · leg-hash 550edcb6d369

```
== action=ping
pong
[result_status] UNDECLARED / UNKNOWN

== action=echo
echo: (no message)
[result_status] UNDECLARED / UNKNOWN

== action=secret_check
[not captured] agent-context: the secret exists only when the agent delivers one with a command over a server stream, which plugin-capture does not provide; without one the action answers absent
```

**Linux** — captured: linux Debian GNU/Linux 13 (trixie) aarch64 · container · 2026-09-06 · euid 0 · leg-hash 550edcb6d369

```
== action=ping
pong
[result_status] UNDECLARED / UNKNOWN

== action=echo
echo: (no message)
[result_status] UNDECLARED / UNKNOWN

== action=secret_check
[not captured] agent-context: the secret exists only when the agent delivers one with a command over a server stream, which plugin-capture does not provide; without one the action answers absent
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **No definition YAML — unreachable via MCP/REST.** No file under `content/definitions/` sets `plugin: example`; the capability rows exist (`server/core/src/capability_decls/plugin_action_catalogue_b.hpp`) but nothing wires the actions to a `definition_id`, so they can only be exercised by loading the plugin directly or, for `secret_check`, through `POST /api/command`.
2. **`echo` always shows the default in the samples.** All three captures show `echo: (no message)` because the capture driver calls `execute()` with no `message` parameter — the samples don't exercise the parameter-passing path they exist to demonstrate.
3. **No result status is ever set.** `execute()` never calls a result-status API; every sample reports `UNDECLARED / UNKNOWN /`.
4. **Tests.** `tests/unit/test_command_secrets.cpp` loads this plugin and drives `secret_check` through `LocalDispatcher` inside and outside a secret scope; `ping` and `echo` have no test of their own. `secret_check`'s sample is `[not captured] agent-context`: the secret exists only when the agent delivers one with a command, which `plugin-capture` cannot do, so no present-path row is shown and none is invented.
5. **Reference/template purpose only.** The file header states its purpose is to be a "starting point for writing real plugins" (`example_plugin.cpp:1-6`) — it deliberately does no OS interaction, matching its role as an ABI smoke/reference implementation rather than a functional collector.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/example/src/example_plugin.cpp`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: none found by name
- Privilege row: `docs/agent-privilege-model.md` (no row yet)
<!-- END GENERATED -->
