# app_usage

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Machine-scope app usage derived from Echo's usage fold (no pid, command line, or user names in output), and per-user foreground time on Windows once switched on |
| **Version** | 1.0.0 |
| **Kind** | Action · mutating · gathered (crossplatform.app_usage.summary, crossplatform.app_usage.last_used, crossplatform.app_usage.foreground, crossplatform.app_usage.foreground_switch) |
| **Platforms** | Windows ✅ · macOS 🟡 constrained · Linux ✅ |
| **Actions** | `foreground` (definition `crossplatform.app_usage.foreground`) · `foreground_switch` (definition `crossplatform.app_usage.foreground_switch`) · `last_used` (definition `crossplatform.app_usage.last_used`) · `summary` (definition `crossplatform.app_usage.summary`) |
| **Security** | `summary`: securable `Forensics` · operation Read · risk Medium · dispatch ReadOnly · approval gate AdminOrApproval; `last_used`: securable `Forensics` · operation Read · risk Medium · dispatch ReadOnly · approval gate AdminOrApproval; `foreground`: securable `Forensics` · operation Read · risk Medium · dispatch ReadOnly · approval gate AdminOrApproval; `foreground_switch`: securable `Forensics` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval |
| **Roles** | execute: endpoint-admin, security-admin · author: content-author |
<!-- END GENERATED -->

## How it works

`app_usage` answers two questions. "Which executables ran on this machine, how often and for how long" it answers without watching anything itself: the `echo` plugin's process source records starts and stops, Echo's usage fold pairs them into runs and keeps one row per executable per UTC day in `echo.db`, and `app_usage` opens that file read-only, once per dispatch, and reports from it. "How long was each application in front, for each signed-in user" it answers on Windows from foreground time the agent collects itself, only after an operator switches collection on for one device.

- `summary` totals the trailing `days` (default 30, 1-365) per executable, ranks them by `run_time` or `run_count` (`by`), returns the top `top` (default 25, 1-500) and adds a distinct-user count per executable. It leads with one `meta` row carrying the fold's own health counters: coverage start, open runs, unmatched stops, clock anomalies, capture gaps and whether the feeder is running.
- `last_used` returns, per executable, first and last seen across everything Echo still retains, plus runs and seconds over the trailing 30 UTC days. `exe` narrows it to one executable and is reduced to a lowercase basename by the same rule Echo writes under. It is also the action the daily inventory sync calls.
- `foreground` reads the foreground time the agent has collected: seconds per application per signed-in user per UTC day, application name only, for the trailing `days` (default 1, 1-31). On Windows it leads with a `state` row (collection `on` since when, or `off`), then one `session` row per signed-in session and the `foreground`, `unobserved` and `gap` rows. On Linux and macOS it answers `constrained|foreground_not_captured|...` with rc 0: foreground time is not collected there.
- `foreground_switch` turns that collection on or off for one explicit device (`state=on` or `state=off`) and answers the new `state` row plus `status|changed` or `status|unchanged`. Collection is off until it is sent with `state=on`. On Linux and macOS it answers the same constrained row as `foreground`.

`summary` and `last_used` first check that the file opens and passes a quick integrity check (the foreground actions open no database of this plugin's), then read the `usage_enabled` setting and the `usage_daily` table, and reports a typed reason instead of an empty result when the source is off, mis-set or missing. It is deliberately not a monitor: it never writes `echo.db`, never selects a pid, command line or user name (users appear only as a count), and never accepts a database path from the caller.

The `echo` plugin names `echo.db` under the UTF-8 form of `agent.data_dir`, and this plugin opens it under that same name, so a data directory with a non-ASCII name still opens the file; the `<path>` in an `echo_db_unavailable` row is that UTF-8 name.

```mermaid
flowchart LR
  OP["Operator or workflow"] --> SRV["Server: Forensics Read, AdminOrApproval"]
  SRV -->|"gRPC mTLS"| EX["app_usage plugin"]
  Echo["echo plugin: process source and usage fold"] --> DB[("echo.db: usage_daily, usage_daily_user, usage_live")]
  EX -->|"read-only open"| DB
  EX --> ROWS["rows and typed result status"]
  ROWS --> RS[("ResponseStore")] --> API["REST /api/responses"]
  EX -.->|"last_used, in-process, every 24 h"| SYNC["daily sync to the server"]
  EX -->|"Windows: foreground, foreground_switch"| BR["agent session bridge"]
  BR -->|"one slice at a time, in each signed-in session"| HLP["session helper: foreground collector"]
  HLP -->|"focus-change events, executable name only"| BR
  BR --> KV[("agent store: kv_store.db, namespace __bridge__")]
```

Foreground collection is a standing collector of the user-session bridge (`docs/user-session-bridge.md`, ADR-3003; ADR-3020 for this use). No session action names it, so nothing starts it but the switch. While it is on, the agent runs it in every active session one slice at a time: up to 300 s and never past UTC midnight, with the helper listening for focus-change notifications (`SetWinEventHook`, out of context), reading only the executable file name of the process that owns the foreground window, and returning at most 62 rows for the slice. The agent checks the whole slice and either adds it to that user's day record or refuses it whole; it never keeps part of one. Day records live in the agent's own `kv_store.db` under the key `usage/app_usage.foreground/<YYYYMMDD>/<user>`, where `<user>` is the account's security identifier (SID), never the account name. No window title, class name, document name, URL or other window text is read: `tests/test_app_usage_no_window_text_lexical.py` fails the build on a call that could.

### What you can decide with it

| Question | Action | What you get |
|---|---|---|
| Which applications does this machine actually run, and how heavily? | `summary` | Ranked executables with runs, total seconds, first and last seen inside the window, and how many distinct accounts ran each. |
| Has application X run on this machine recently, and when last? | `last_used` with `exe` | One row, or none. Absence means "not seen within Echo's retained window", not "never installed" or "never run". |
| Which executables on the machine have not run lately? | `last_used` (unfiltered) | Last-seen per executable, to compare outside this plugin against the installed-software inventory by executable name. |
| Can I trust the numbers on this host? | `summary`, the `meta` row | Coverage start, capture gaps, clock anomalies, open runs and `feeder_enabled`. |
| How long was each application in the foreground, for each signed-in user, on a Windows device? | `foreground_switch` `state=on`, then `foreground` | Seconds per application name per account SID per UTC day, plus `unobserved` rows for time with no application attributed and `gap` rows for time that was not collected. |
| Is collection on, and is every signed-in session being collected? | `foreground` | The `state` row (on since when, or off) and one `session` row per session with its status. |
| Did the numbers miss anything? | `foreground`, the `gap` rows and the result status | A `gap` row names the reason and the seconds; any gap, or a session that is not being collected, makes the answer `CONSTRAINED`. |
| Stop collecting on this device. | `foreground_switch` `state=off` | Collection stops; stored rows expire 30 days after their UTC day ends. |

Per OS: on Windows the runs come from process start and stop events and on Linux from `/proc` (executable names are truncated to 15 characters there); both are `supported`. On macOS they come from Endpoint Security when the agent holds that entitlement and from polling otherwise, so short-lived processes can be missed and the timestamps are coarser; this is why macOS is `constrained`. You get no data, only a typed row saying why, when `echo.db` does not exist, fails its integrity check, or has the usage source switched off; `last_used` also answers with a typed row when Echo's process or usage feeder is stopped, while `summary` only reports that in its `meta` row.

Foreground time is collected on Windows only; Linux and macOS answer the constrained row. It needs a signed-in user: a session nobody is signed in to has no helper and no foreground, and a user's session is reached only through that user's own helper.

What a result does and does not prove: a populated `summary` on a healthy host lists the executables Echo saw run, over at most the last 31 days. It is wall-clock run time of the process, not interactive use, and it never says who used it beyond a count of accounts. History starts when the fold started; there is no "since install" figure. Use `summary` for a ranked picture, `last_used` for one executable or the full list, and read the `meta` row before treating either as complete.

### Diagrams

#### Which result you get

```mermaid
flowchart TD
  A["Dispatch"] --> B{"echo.db opens read-only and passes quick_check?"}
  B -->|"no"| U["status UNAVAILABLE: echo_db_unavailable or echo_db_corrupt, rc 1"]
  B -->|"yes"| C{"usage_enabled"}
  C -->|"false"| D1["constrained: usage_source_disabled"]
  C -->|"unreadable or odd value"| D2["constrained: usage_source_errored"]
  C -->|"true or absent"| F{"last_used only: usage_feeder_enabled true?"}
  F -->|"false or absent"| D3["constrained: usage_feeder_disabled"]
  F -->|"unreadable or odd value"| D5["constrained: usage_feeder_errored"]
  F -->|"true, or summary"| T{"usage_daily table exists?"}
  T -->|"no"| D4["constrained: usage_schema_missing"]
  T -->|"yes"| Q["query, rows, OK"]
```

`summary` and `last_used` run these gates in this order and stop at the first one that fails; only the last box returns data. The feeder check applies to `last_used` only, because a stopped fold would otherwise keep serving an ageing window as if it were live; `summary` reports the same fact in its `meta` row instead.

#### From process start to a row

```mermaid
sequenceDiagram
  participant P as Echo process source
  participant F as Echo usage fold
  participant D as echo.db
  participant A as app_usage
  participant S as Server
  participant Y as Agent daily sync
  P->>F: process started and stopped events
  F->>D: open runs to usage_live, closed runs to usage_daily and usage_daily_user
  Note over D: daily rows kept 31 days
  S->>A: summary or last_used
  A->>D: read-only open, quick_check, config and table checks
  D-->>A: aggregates only
  A-->>S: rows and typed status
  Y->>A: last_used, in-process, every 24 h
  A-->>Y: rows, or constrained and skipped
```

Echo is the only writer; `app_usage` only reads aggregates, so a pid, command line or user name cannot reach a row. The daily sync calls `last_used` on the agent itself and skips a constrained answer rather than sending an empty replacement, so an off or broken source never wipes the server's last good view.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `foreground` | ✅ supported · rung 1 · focus-change notifications in the user's session | 🟡 constrained · rung 1 · not captured | 🟡 constrained · rung 1 · not captured |
| `foreground_switch` | ✅ supported · rung 1 · focus-change notifications in the user's session | 🟡 constrained · rung 1 · not captured | 🟡 constrained · rung 1 · not captured |
| `last_used` | ✅ supported · rung 1 · echo.db usage_daily (derived from Echo process/etw) | 🟡 constrained · rung 1 · echo.db usage_daily (derived from Echo process/endpoint_security or sysctl poll) | ✅ supported · rung 1 · echo.db usage_daily (derived from Echo process/procfs) |
| `summary` | ✅ supported · rung 1 · echo.db usage_daily (derived from Echo process/etw) | 🟡 constrained · rung 1 · echo.db usage_daily (derived from Echo process/endpoint_security or sysctl poll) | ✅ supported · rung 1 · echo.db usage_daily (derived from Echo process/procfs) |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`foreground` / Windows** — application name only, per signed-in user; off until foreground_switch turns it on
- **`foreground` / macOS** — foreground time is not collected on this OS
- **`foreground` / Linux** — foreground time is not collected on this OS
- **`foreground_switch` / Windows** — starts or stops foreground collection on this device; off until switched on
- **`foreground_switch` / macOS** — foreground time is not collected on this OS, so there is nothing to switch
- **`foreground_switch` / Linux** — foreground time is not collected on this OS, so there is nothing to switch
- **`last_used` / macOS** — inherits the process source's names-only constraint; ES entitlement absent -> poll granularity
- **`summary` / macOS** — inherits the process source's names-only constraint; ES entitlement absent -> poll granularity
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | `summary` and `last_used`: agent service account (LocalSystem today, `#1442`). `foreground` and `foreground_switch`: the switch and the stored rows are the agent's; the collector runs in the helper as each signed-in user, placed there by Task Scheduler | None — opening `echo.db` read-only needs only whatever access LocalSystem already has (the file is created and owned by the agent via the `echo` plugin). The foreground collector adds no privilege to the agent: the installer-registered task `YuzuSessionHelper` and `yuzu-session-helper.exe` beside the agent, one limited-rights process query (`PROCESS_QUERY_LIMITED_INFORMATION`) per focus change, and the user's own input desktop; the agent impersonates nobody and holds no token of the user's | `summary` and `last_used`: captured 2026-09-15 as interactive user (elevated) (`docs/samples/windows.txt`), under the operator's own elevated session, not the agent's LocalSystem posture. `foreground`: the real-host run (installed agent and helper, one signed-in user) is recorded in the pull request that introduced the collector | result status `UNAVAILABLE`/`PARTIAL`, row `constrained\|echo_db_unavailable\|<path>\|<sqlite error>`; `foreground`: result status `UNAVAILABLE`/`PARTIAL` with row `status\|not_reachable` when no session bridge runs, and `CONSTRAINED`/`PARTIAL` with a `session\|<id>\|not_reachable` row for a session whose helper could not be reached |
| macOS | agent daemon, root — the shipped LaunchDaemon has no `UserName` key (`docs/agent-privilege-model.md` "macOS is the current exception", required today for Echo's Endpoint Security client) | None beyond that — the read-only open needs no additional entitlement of its own | captured 2026-09-15 at euid 501 (`docs/samples/macos.txt`) — a lower-privilege posture than the agent's actual root LaunchDaemon; no live `echo.db` at the default path on the capture host | result status `UNAVAILABLE`/`PARTIAL`, row `constrained\|echo_db_unavailable\|<path>\|<sqlite error>`; a schema-missing or disabled host instead reports `CONSTRAINED`/`PARTIAL`, row `constrained\|usage_schema_missing` / `constrained\|usage_source_disabled` |
| Linux | agent daemon, dedicated unprivileged `yuzu-agent` account on the packaged unit (`docs/agent-privilege-model.md` TL;DR) | None — same read-only open | captured 2026-09-15 (`docs/samples/linux.txt`) | same shape as Windows/macOS |

No external binaries, no subprocesses, no network access. `summary` and `last_used` are `sqlite3_*` calls against an already-open handle, and the foreground collector makes only Win32 calls in the user's session (window-event hooks, a limited process open and a path query); no `popen`/`CreateProcess`/socket call appears anywhere in `app_usage_plugin.cpp`, `app_usage_parsers.hpp`, `app_usage_foreground.hpp` or `app_usage_foreground_win.cpp`.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.app_usage.foreground` | `days` | int32 | no | 1 | minimum 1 · maximum 31 | Number of trailing UTC days to return, 1-31, counting today. Defaults to 1. Any other value is refused with error\|bad_param\|days. |
| `crossplatform.app_usage.foreground_switch` | `state` | string | yes | - | enum: on, off | on starts foreground-time collection and off stops it. Any other value is refused with error\|bad_param\|state. |
| `crossplatform.app_usage.last_used` | `exe` | string | no | - | - | Optional executable name (or path — only the basename is used) to narrow the result to. Omit to return every executable Echo has recorded within its retained usage window. |
| `crossplatform.app_usage.summary` | `days` | int32 | no | 30 | - | Number of trailing days to summarise. Clamped to 1-365. |
| `crossplatform.app_usage.summary` | `top` | int32 | no | 25 | - | Maximum number of executables to return. Clamped to 1-500. |
| `crossplatform.app_usage.summary` | `by` | string | no | run_time | - | Ranking metric: "run_time" (total_seconds, default) or "run_count". Any other value is rejected with error\|bad_param\|by. |
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows via `write_output()`. `foreground` emits, on Windows, `state|on|<since epoch s>` or `state|off|0`, then (collection on) `listing|too_many` or `listing|unavailable` when the session list is not usable, one `session|<session id>|<status>` row per session, then per stored user and UTC day, newest day first, the `foreground|<day>|<user>|<application>|<seconds>`, `unobserved|<day>|<user>|<reason>|<seconds>` and `gap|<day>|<user>|<reason>|<seconds>` rows; `<user>` is the account SID and `<day>` is `YYYY-MM-DD`. Seconds are whole seconds, rounded down from the milliseconds the day record holds. `foreground_switch` emits the `state` row and `status|changed` or `status|unchanged`. `summary` emits exactly one `meta` row (fold health counters) followed by zero or more `usage` rows, most-active-first. `last_used` emits zero or more `last_used` rows, one per executable, ordered by `exe_key`. Every action's failure path instead emits a single row in the shared `<class>|<reason>[|<detail>]` shape (`constrained|...`, `unavailable|...`, `error|...`) — described row-by-row in Result status below — never mixed with a `meta`/`usage`/`last_used` row in the same call.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.app_usage.foreground` — `row|day|user_key|subject|seconds`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row` | string | - | Windows, Linux, macOS | `foreground` | What the row is. state says whether collection is on, listing says the session list was too large or unreadable, session reports one signed-in session, foreground is time with a named application in front, unobserved is time with no application attributed, gap is time that was not collected, and constrained says why the answer is not the whole picture. A state, listing, session or constrained row carries fewer fields than the columns below; the fields it does not use are absent. Values: state, listing, session, foreground, unobserved, gap, constrained, error. |
| `day` | string | - | Windows, Linux, macOS | `2026-12-23` | For foreground, unobserved and gap rows, the UTC day the seconds belong to. A state row carries on or off here, a listing row carries too_many or unavailable, a session row carries the session id, and a constrained row carries its reason. Values: YYYY-MM-DD, on, off, too_many, unavailable, a session id, or the reason foreground_not_captured, result_capped or store_reset. |
| `user_key` | string | - | Windows, Linux, macOS | `S-1-5-21-1111111111-2222222222-3333333333-1001` | Which signed-in user the row is about, as the account's security identifier (SID) on Windows; never the account name. A state row carries the epoch second collection was switched on (0 when off), a session row carries that session's collection status, and a foreground_not_captured row carries its explanation. Values: SID, epoch seconds, one of collecting, waiting, not_reachable, user_cap, store_full, store_failed, or a sentence. |
| `subject` | string | - | Windows | `chrome.exe` | On a foreground row, the application's executable name only (lower case, no path). On an unobserved row, why no application is attributed: no_foreground_window, secure_desktop, access_denied, process_gone, immersive_host_unresolved or subject_cap (the day's application limit was reached, or the name could not be carried). On a gap row, why the stretch was not collected: slice_lost (a collection slice was lost before it was stored), slice_refused (the agent refused a slice that did not validate or carried no row), subject_cap, not_collected, or unreadable (the stored day could not be read). Values: executable name, or one of the reason tokens above. |
| `seconds` | int64 | - | Windows | `5400` | Whole seconds of foreground time, or of the gap, for that user and UTC day. Values: non-negative integer. |

**`crossplatform.app_usage.foreground_switch` — `row|state|since`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row` | string | - | Windows, Linux, macOS | `state` | Which part of the reply the row is: state is the collection state after the call, status says whether the call changed it, and constrained is the Linux and macOS answer. Values: state, status, constrained, error. |
| `state` | string | - | Windows, Linux, macOS | `on` | On the state row, whether collection is on or off after the call. On the status row, whether the call changed it. On a constrained row, the reason. Values: on, off, changed, unchanged, foreground_not_captured. |
| `since` | string | - | Windows, Linux, macOS | `1766448000` | On the state row, the epoch second collection was switched on; 0 when it is off. On a constrained row, the explanation sentence. Values: epoch seconds, 0, or a sentence. |

**`crossplatform.app_usage.last_used` — `exe_key|last_seen|first_seen|run_count_30d|total_seconds_30d`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `exe_key` | string | - | Windows, Linux, macOS | `chrome.exe` | Lowercased basename of the executable (P5-escaped, same rule as summary's exe_key column). Never a full path, pid, or command line. |
| `last_seen` | int64 | - | Windows, Linux, macOS | `1717286400` | Unix timestamp of the most recent run within Echo's retained usage window. Values: unix seconds. |
| `first_seen` | int64 | - | Windows, Linux, macOS | `1717200000` | Unix timestamp of the earliest run within Echo's retained usage window. Values: unix seconds. |
| `run_count_30d` | int64 | - | Windows, Linux, macOS | `8` | Number of runs recorded in the trailing 30 days. Values: non-negative integer. |
| `total_seconds_30d` | int64 | - | Windows, Linux, macOS | `28800` | Total wall-clock seconds observed running in the trailing 30 days. Values: non-negative integer. |

**`crossplatform.app_usage.summary` — `exe_key|run_count|total_seconds|first_seen|last_seen|distinct_users|superseded_runs|expired_runs`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `exe_key` | string | - | Windows, Linux, macOS | `chrome.exe` | Lowercased basename of the executable (P5-escaped: a literal "\|" becomes "\\|", CR/LF fold to a space, "\" folds to "/"). Never a full path, pid, or command line. |
| `run_count` | int64 | - | Windows, Linux, macOS | `12` | Number of runs recorded for this executable within the window. Values: non-negative integer. |
| `total_seconds` | int64 | - | Windows, Linux, macOS | `43200` | Total wall-clock seconds this executable was observed running within the window. Values: non-negative integer. |
| `first_seen` | int64 | - | Windows, Linux, macOS | `1717200000` | Unix timestamp of the earliest run within Echo's retained usage window (not every run ever recorded — rows older than Echo's retention are already gone). Values: unix seconds. |
| `last_seen` | int64 | - | Windows, Linux, macOS | `1717286400` | Unix timestamp of the most recent run within Echo's retained usage window. Values: unix seconds. |
| `distinct_users` | int64 | - | Windows, Linux, macOS | `2` | COUNT(DISTINCT user) over the window — a count only; no user name ever leaves the agent's SQLite database. Values: non-negative integer. |
| `superseded_runs` | int64 | - | Windows, Linux, macOS | `0` | Runs whose stop event was superseded by a newer start for the same pid before a clean stop was observed. Values: non-negative integer. |
| `expired_runs` | int64 | - | Windows, Linux, macOS | `1` | Runs closed by the fold's own timeout rather than an observed stop event. Values: non-negative integer. |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | full | — | `summary`/`last_used`: the query succeeded (rows may legitimately be empty on a quiet host). |
| `CONSTRAINED` | partial | `usage_source_disabled` | `echo_config.usage_enabled` reads `"false"` — the host has turned the fold off. |
| `CONSTRAINED` | partial | `usage_source_errored` | `echo_config.usage_enabled` holds a value that is neither `"true"` nor `"false"` (Echo itself is in an inconsistent tri-state, mirroring Echo's own `canonical_source_enabled`), or the `echo_config` read itself failed to prepare/step — a read failure maps here, fail-closed, and is never treated as an absent key (which falls through to `Enabled`, Echo's own default). |
| `CONSTRAINED` | partial | `usage_schema_missing` | The `usage_daily` table does not exist — the host's Echo schema predates this fold. |
| `CONSTRAINED` | partial | `usage_feeder_disabled` | `last_used` only: `echo_config.usage_feeder_enabled` reads `"false"` **or is absent** — Echo's own fold has stopped advancing (its `usage`/`process` collector is off), so `usage_daily` would otherwise silently serve a frozen, aging window as if it were live. Unlike `usage_enabled`, an absent feeder key is deliberately NOT treated as enabled — a missing key here is itself anomalous (a hand-restored or hand-edited `echo.db`), so it fails closed the same as an explicit `"false"`. `summary` surfaces the same signal via its `meta` row's `feeder_enabled` field instead of refusing to run. |
| `CONSTRAINED` | partial | `usage_feeder_errored` | `last_used` only: `echo_config.usage_feeder_enabled` holds a value that is neither `"true"` nor `"false"`, or the read itself failed to prepare/step — same fail-closed tri-state as `usage_source_errored`, applied to the feeder key. |
| `UNAVAILABLE` | partial | `echo_db_unavailable` | `echo.db` failed to open read-only (missing file, permission denied, lock contention; on Windows also an `echo.db`, `-wal`, `-shm` or `-journal` owned by an account other than SYSTEM, Administrators or the agent's, or with more than one hard link, which is checked before SQLite opens it and again after its first read, the detail naming the file and why; where the owner cannot be read, as on FAT or exFAT, nothing is refused on that ground) — every sample below shows this branch, because none of the capture hosts had a live `echo.db` with usage collection enabled at the default path. |
| `UNAVAILABLE` | partial | `echo_db_corrupt` | `echo.db` opened successfully but failed `PRAGMA quick_check(1)` — a distinct token from `echo_db_unavailable` so an operator can tell "benign, often transient" apart from "possible disk corruption, worth investigating" without parsing the free-text error detail. |
| `UNAVAILABLE` | partial | `bad_param` | `summary`'s `by` parameter is neither `run_time` nor `run_count`. |
| `UNAVAILABLE` | partial | `query_failed` | A prepared statement failed against an otherwise open, enabled, schema-correct db — `read_meta`'s accumulated `open_runs_query_failed`/`days_present_query_failed` reasons (`yuzu::shared::ConstraintAccumulator`), or a raw sqlite error surfaced from `run_summary`/`run_last_used`. |
| `CONSTRAINED` | partial | `last_used_truncated` | `last_used`, unfiltered form only: the result hit `kMaxLastUsedRows` (5000) distinct executables and was cut off there — a trailing row, not a replacement for the real `last_used` rows already emitted. Bounds the C++-side result-set size (row count returned to the caller, and the SQL `LIMIT` itself) against an unprivileged local user minting unboundedly many exe_keys — it does **not** bound the underlying query's own scan/sort cost against the same growth (`EXPLAIN QUERY PLAN` still shows a full scan+group before `LIMIT` trims the output), which is a separate, still-open concern. |
| `CONSTRAINED` | partial | `foreground time is not collected on this OS` | `foreground` and `foreground_switch` on Linux and macOS: always, rc 0, with the row `constrained\|foreground_not_captured\|<detail>` — a by-design degraded outcome, never a hard failure (see Caveats). |
| `OK` | full | — | `foreground` on Windows: collection is off (`state\|off\|0` and nothing else), or on with no `gap` row, no session outside `collecting`/`waiting`, and a usable session list; `foreground_switch` on Windows: the switch was applied or was already in that state. |
| `CONSTRAINED` | partial | `bridge:rows_limited` | `foreground` on Windows with collection on: a `gap` row exists (`slice_lost`, `slice_refused`, `subject_cap`, `not_collected` or `unreadable`), or a session is `not_reachable` (also while a failed start of its helper waits out its backoff), `user_cap`, `store_full` or `store_failed`. A slice that returns having covered less than its length, past two seconds, lists the rest as `not_collected`. The rows are returned; the status says they are not the whole picture. |
| `CONSTRAINED` | partial | `bridge:result_capped` | `foreground`: the answer reached the 4096-row limit and stops there; its last row is `constrained\|result_capped`. |
| `CONSTRAINED` | partial | `bridge:too_many_sessions`, `bridge:sessions_unavailable` | `foreground` with collection on: the host reports more sessions than the agent tracks (`listing\|too_many`), or the session list could not be read (`listing\|unavailable`). |
| `CONSTRAINED` | partial | `bridge:bad_request` | `foreground`: `days` is not a whole number from 1 to 31 (`error\|bad_param\|days`); `foreground_switch`: `state` is neither `on` nor `off` (`error\|bad_param\|state`). rc 1. |
| `CONSTRAINED` | partial | `bridge:store_full` | `foreground_switch` `state=on`: four standing collectors are already switched on (`too many standing collectors (limit 4)`). rc 1. |
| `CONSTRAINED` | partial | `bridge:store_reset` | `foreground` on Windows, after a start at which the agent moved its store aside: the answer holds no switch and no stored day (`state\|off\|0` alone), so the device cannot tell a switch or a day it never held from one that went with the old store; the answer ends with `constrained\|store_reset`. |
| `UNAVAILABLE` | partial | `bridge:no_backend`, `bridge:store_unavailable` | `foreground` or `foreground_switch` on Windows: no session bridge on this agent (`status\|not_reachable`), or the agent's store could not be read or written. rc 1. |

### Where the data goes

- **Instruction result.** Every action's rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, queryable at `/api/responses/{id}`. Rows written by this plugin are served only to callers holding `Forensics:Read` on the stored-response read paths (REST legacy and v1, MCP, the dashboard including the executions drawer and the hardware result poll) and in the server's own consumers of them (bundle collation, result-set membership, policy checks, the live output stream); other readers see them as absent, so an empty result does not imply that no data exists. A read that serves them is audited as `response.forensics.read`, in addition to the ordinary read row where the surface writes one (the dashboard results fragment writes only the forensics row; bundle collation writes this row too, with `surface=bundle`, next to its own `bundle.collate` row). Only the `plugin` name is stored with a row, so the filter works per plugin, not per action. A command's failure text is reduced to a short machine token in the server's derived copies of it (execution record, event outbox and stream, failure notification, analytics event, webhook and offload payload); the stored response row keeps the plugin's own message and is served through the tier. The tier is decided by the plugin the server recorded when it dispatched the command, not by the command id the agent echoes back; a response with no server dispatch record is stored `~unverified` and is served under the same tier.
- **Also consumed by daily-sync.** `last_used` is additionally invoked in-process (`LocalDispatcher`, no extra network hop) once per sync cycle by `sync_source_app_usage.cpp` (ADR-0016), once per 24 hours; the server persists the projection in `AppUsageStore`. A `constrained` capture is parsed and skipped (`collect()` returns `std::nullopt`) rather than sent as an empty replace, so a disabled/errored/schema-missing host never overwrites a previously-good server view with "zero usage". `summary` and `foreground` are not sync sources — instruction-result only.
- **Foreground time stays on the agent.** The day records live in the agent's `kv_store.db` (namespace `__bridge__`), are served only through `foreground`, and are not part of the daily sync (`last_used` is the only action that sync calls). They are kept for 30 days after the end of their UTC day, then deleted by the agent's purge. At most 32 users per UTC day, 256 subjects per user-day (application names and the unobserved reasons share the count) and 16 MiB of day records in all are stored; a slice that would pass a limit is refused and its time is shown as a `gap` or a session status, never evicting an older row.
- **Not consumed by** Echo itself, DEX, or metrics — `app_usage` only reads `echo.db` (and the agent's own foreground records for `foreground`); it emits no Prometheus series of its own.
- **Sensitivity, foreground.** Foreground time is per signed-in user, so it says which application a named account (by SID) had in front and for how long. It carries no window title, document name, URL or text, and collection is off until `foreground_switch` is sent to one device by an administrator or with an approval (securable `Forensics`, `Write`); the switch is audited.
- **Sensitivity.** Executable names and run times are a working-hours/presence proxy even with no user column at all — a host whose interactive tools (shell, editor, browser) cluster their `usage_daily` rows in a narrow daily window says something about when its operator is active, regardless of who that operator is. `distinct_users` is a `COUNT(DISTINCT user)` only; no user name, pid, or command line ever leaves the agent's SQLite database — enforced by a grep-based test over the plugin's own sources (`test_app_usage_parsers.cpp`) for the raw process-event table name and `cmdline`.
- **Siblings:** the `echo` plugin's own `usage`-source `query`/`export` actions read the identical tables through Echo's general-purpose action surface; `app_usage` is a narrower, purpose-built read with its own Forensics-gated approval posture and daily-sync integration.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26200 x86_64 · bare-metal · 2026-09-15 · interactive user (elevated) · leg-hash pending

```
== action=summary
constrained|echo_db_unavailable|C:\ProgramData\yuzu\agent\echo.db|unable to open database file
[result_status] UNAVAILABLE / PARTIAL / unable to open database file
[rc] 1

== action=last_used
constrained|echo_db_unavailable|C:\ProgramData\yuzu\agent\echo.db|unable to open database file
[result_status] UNAVAILABLE / PARTIAL / unable to open database file
[rc] 1

== action=foreground
[not captured] agent-context: the answer comes from the agent's user-session bridge and the helper in a signed-in session, which plugin-capture does not provide; its own dispatch answers status|not_reachable

== action=foreground_switch
[not captured] Mutating/Reversible: not executed on a live host
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-26 · euid 501 · leg-hash 0af4bf4d1738

```
== action=summary
constrained|echo_db_unavailable|/var/lib/yuzu/agent/echo.db|unable to open database file
[result_status] UNAVAILABLE / PARTIAL / unable to open database file
[rc] 1

== action=last_used
constrained|echo_db_unavailable|/var/lib/yuzu/agent/echo.db|unable to open database file
[result_status] UNAVAILABLE / PARTIAL / unable to open database file
[rc] 1

== action=foreground
constrained|foreground_not_captured|foreground time is not collected on this OS
[result_status] CONSTRAINED / PARTIAL / foreground time is not collected on this OS

== action=foreground_switch state=on
constrained|foreground_not_captured|foreground time is not collected on this OS
[result_status] CONSTRAINED / PARTIAL / foreground time is not collected on this OS
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-23 · euid 0 · leg-hash pending

```
== action=summary
constrained|echo_db_unavailable|/var/lib/yuzu/agent/echo.db|unable to open database file
[result_status] UNAVAILABLE / PARTIAL / unable to open database file
[rc] 1

== action=last_used
constrained|echo_db_unavailable|/var/lib/yuzu/agent/echo.db|unable to open database file
[result_status] UNAVAILABLE / PARTIAL / unable to open database file
[rc] 1

== action=foreground
constrained|foreground_not_captured|foreground time is not collected on this OS
[result_status] CONSTRAINED / PARTIAL / foreground time is not collected on this OS

== action=foreground_switch
constrained|foreground_not_captured|foreground time is not collected on this OS
[result_status] CONSTRAINED / PARTIAL / foreground time is not collected on this OS
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **History is forward-only and bounded.** `usage_daily` holds rows only from when the `usage` fold started on the host and Echo prunes it on a 31-day default, so a new agent or a source switched on late has no history for the gap. `summary` takes first and last seen from the requested window; `last_used` takes them from every retained row; neither is a lifetime figure.
2. **Foreground time is Windows only, and it is application time in front, not use.** Linux and macOS report `CONSTRAINED`/`foreground_not_captured` with rc 0 and never a hard failure. On Windows the days are UTC days, not the user's local day. Idle time and time with the screen on count while an application is in front; a locked screen and an elevation prompt both read `unobserved\|secure_desktop`, one reason for the two; a window of an application whose host process cannot be resolved reads `immersive_host_unresolved`; and `subject_cap` also covers an executable name the row format cannot carry (over 128 bytes once escaped, or holding a control byte). While a window of the helper itself is in front (a form the `interaction` plugin shows), the application that was in front before it stays credited: the focus-change listener skips the helper's own process, so it never sees that window take the focus. Nothing here says what the user did in the application.
3. **Foreground collection loses time at each stop, and two controls are incomplete.** A slice runs up to 300 s and is added only when it ends. Stopping collection, restarting the agent or losing the helper settles the slice in flight as a `gap\|slice_lost` row for its length. Time while the agent itself is not running is neither collected nor reported beyond that slice. The wait between one slice and the next appears as `gap\|not_collected`; a wait that spans UTC midnight is counted on the later day. The plugin kill switch does not stop a device already switched on: turning the plugin off in the plugin configuration leaves the stored `state=on` in force, and only `foreground_switch` `state=off` stops it, until the server half of #8935 is built. While four-eyes is enforcing, `foreground_switch` is refused in both directions (`state=on` and `state=off`) for every caller, because it is a device change (`docs/user-manual/four-eyes.md`). A process running as the signed-in user can answer in the helper's place, the user-session bridge's accepted same-user residual on Windows (`docs/user-session-bridge.md`): a user's rows are only as trustworthy as that user's own session, and the agent still validates every slice (row count, name form, time bounds) before it stores one.
4. **The Echo-derived actions follow Echo's process source and feeder.** macOS granularity: `usage_daily` is derived from the process fold, so without the Endpoint Security entitlement Echo polls, which can miss short-lived processes and coarsens `first_seen`, `last_seen` and `run_count`. The plugin cannot tell which regime produced a row. Freshness: `last_used` refuses a stopped feeder, but `summary` still returns `OK` over a frozen window, so read `feeder_enabled` and the coverage fields in its `meta` row. The 5000-row cap limits what is returned, not the scan and sort the unfiltered `last_used` query performs before the limit. On an Echo agent at schema v10 the fold is fed inside the process transaction, so it cannot trail the process feed: the `meta` row's `lag_events` reads 0 (the migration deletes the stored `usage_lag_events` counter), and `gap_count`, `gap_lost_events` and `gap_last_ts` are read from stored counters that nothing increments.
5. **Samples show only the failure path, and the foreground samples are partly missing.** No capture host had a live `echo.db`, so the `summary` and `last_used` samples are `echo_db_unavailable`, and the Windows `summary` and `last_used` samples were captured under an interactive user's session, so they do not exercise the owner check on `echo.db` and its sidecar files. The macOS sample shows the constrained `foreground` and `foreground_switch` answers. The Windows leg of the foreground actions is marked `[not captured] agent-context`: the answer comes from the agent's session bridge and helper in a signed-in session, which `plugin-capture` does not provide. Row shapes are as specified by the generated tables and the parser tests.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/app_usage/src/app_usage_foreground.hpp` · `agents/plugins/app_usage/src/app_usage_foreground_win.cpp` · `agents/plugins/app_usage/src/app_usage_parsers.hpp` · `agents/plugins/app_usage/src/app_usage_plugin.cpp`
- Definitions: `content/definitions/app_usage.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_app_usage.hpp`
- Tests: `tests/test_app_usage_no_window_text_lexical.py` · `tests/unit/server/test_app_usage_ingestion.cpp` · `tests/unit/server/test_app_usage_routes.cpp` · `tests/unit/server/test_app_usage_store.cpp` · `tests/unit/test_app_usage_foreground.cpp` · `tests/unit/test_app_usage_local_dispatcher.cpp` · `tests/unit/test_app_usage_parsers.cpp`
- Privilege row: `docs/agent-privilege-model.md` (no row yet)
<!-- END GENERATED -->
