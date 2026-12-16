# Imprint

What Imprint is, what this build of it does, how its store stays inside a byte budget, and how to
switch it and size it. Part A is the guide for people who run it. Part B is the architecture overview for
people who change the code.

Decision record: [ADR-3019](adr/3019-imprint-retained-file-identity-index.md). The plugin reference
(actions, rows, result status, samples) is the [imprint README](../agents/plugins/imprint/README.md); this
page does not restate its tables. The disk walk it sits beside is described in
[the shared walker](shared-walker.md).

**How to read this page.** Everything describes this build. Where a statement is a design choice of this
build rather than text of the ADR (the table layout, the size constants), it says so. A paragraph that
starts `**Proposed (ADR-3019 Dn, not built):**` states a decision of the ADR that no code meets yet.

# Part A. Using Imprint

## 1. What Imprint is, and what this build does

Imprint is a retained index of file identity kept on each device: for the files on the device's local
volumes, where each is, its basic metadata and the SHA-256 of its content, so that "which devices hold
this exact file, and where?" can be answered by lookup instead of by a walk of every disk (ADR-3019 D1).

This build holds the store, the byte budget that bounds it and the switch that controls it. It indexes
nothing: it has no walker, computes no hash, writes no tag, reads no file outside the agent's data
directory, and answers no search.

**Proposed (ADR-3019 D1 and D6, not built):** the index is built from the local volumes, kept current from
the operating system's change notifications and reconciliation, and queried for a digest.

| It is | It is not |
|---|---|
| A plugin with one action, `configure`, and its own store file | A replacement for the disk walk, which stays for name, pattern and package searches |
| On by default, with its own on/off switch per device | Part of Echo, which keeps a separate store and budget |
| Bounded by a byte budget that evicts, never grows past it | A source of file content: it never stores or sends a file's bytes |

## 2. Where the store lives

The store is one SQLite file, `imprint.db`, in the agent's data directory (`agent.data_dir`, the agent's
`--data-dir`). The packaged agents set it:

| OS | Packaged data directory | Store |
|---|---|---|
| Windows (installer) | `%ProgramData%\Yuzu` | `%ProgramData%\Yuzu\imprint.db` |
| Linux (systemd unit) | `/var/lib/yuzu-agent` | `/var/lib/yuzu-agent/imprint.db` |
| macOS (package) | `/Library/Application Support/Yuzu` | `/Library/Application Support/Yuzu/imprint.db` |

A host that passes the plugin no data directory (a test harness) gets the plugin's last-resort path,
`C:\ProgramData\yuzu\agent` on Windows and `/var/lib/yuzu/agent` elsewhere, the same one Echo's store uses.

The file is owner-only (POSIX mode 0600; on Windows an owner-only access list). A link at `imprint.db` or at
one of its three sidecar names (`-wal`, `-shm`, `-journal`) is refused, and a store that is not a regular
file is refused. The data directory is resolved once and the store is opened through the resolved path, so a
link at the directory itself is followed (a data directory legitimately sits behind a link on macOS). On
Windows a file that another account owns, or that has more than one name, is refused as well.
A **copied data directory carries the settings and the index with it**: copying `imprint.db` to another
device brings that device's switch, budget and floor along.

An open that fails for a reason other than corruption (the file is busy, the disk errors, a permission is
refused) fails closed: the plugin stays loaded, every call answers a failed status row naming the cause,
and nothing is moved or recreated. A file that fails SQLite's integrity check, or is not a database, is set
aside beside itself as `imprint.db.corrupt-<time>` and an empty store is built.

## 3. The store

The tables below are this build's design, not text of the ADR (the ADR names the four kinds of record in
prose and gives no schema). The schema version is 1.

| Table | Holds |
|---|---|
| `config` | the schema version and the four settings |
| `volumes` | one row per local volume: its state, whether it can carry a tag, the notification position, the coverage generation |
| `dirs` | one row per directory that holds or held entries, so a subtree can be evicted whole and named in coverage |
| `files` | one row per file content stream: a 16-byte file id, the incarnation, size, times, the SHA-256 and its state |
| `paths` | one row per name of a file, so a hard-linked file has several |
| `coverage` | one row per scope not covered: excluded, evicted, unadmitted, gap or failed |

A volume is in one of six states (ADR-3019 D6): `building`, `current`, `reconciling`, `capped`,
`unsupported` or `detached`. `partial` is never a volume state: it is a verdict on an answer. A file id of
all zero bytes and an incarnation of 0 are valid values; separate flags record that an incarnation, a
notification position or an identity was never read.

In this build no volume is created by any code path outside the store's own tests, so a device's store
holds only its settings.

## 4. The budget

Four numbers bound the store. The first two are settings an operator can change; the rest are fixed in
this build, and all four are this build's choices, not ADR text.

| Number | Value | Meaning |
|---|---|---|
| Byte budget (`budget_bytes`) | 4 GiB (4294967296) | Cap on what the store holds: the database pages plus its write-ahead log and temporary space |
| Free-disk floor (`free_disk_floor_bytes`) | 1 GiB (1073741824) | Free bytes the volume holding the store must keep |
| Minimum budget | 64 MiB | A budget below it is stored, stops admission and is reported as `disabled_budget_too_small`; the store is still trimmed to it (below) |
| Maintenance headroom | 32 MiB | Space under the ceiling reserved for eviction and trimming, never spent on admission |

The hard ceiling is the budget less a 16 MiB write-ahead-log allowance, in whole pages. Admission stops
32 MiB below that ceiling, so maintenance always has room to work.

**A budget under 64 MiB** stops admission, and the state reads `disabled_budget_too_small` for as long as it
stands, but eviction still brings the store down to that budget less the 16 MiB allowance. At 16 MiB or
less (0 included) the ceiling is no pages, so maintenance evicts every directory below a volume root, in
bounded batches, and names each in coverage. To stop indexing and keep the index, set `enabled=false`; to
keep indexing, set a budget of 64 MiB or more. Raising the budget again does not restore what was evicted.

**The indexing state** reported by `configure`, in the order it is decided:

| State | Meaning |
|---|---|
| `off` | the switch is off |
| `disabled_budget_too_small` | the budget is under 64 MiB: nothing is admitted, and the store is still trimmed to the budget |
| `measurement_failed` | the store's size could not be read, so nothing is admitted |
| `budget_reduction_pending` | the store holds more than the budget allows and maintenance is evicting |
| `capped` | the store is at its admission target and admits nothing more |
| `paused_low_disk` | free space on the store's volume is under the floor (a failed probe reads as under the floor) |
| `active` | none of the above |

**Eviction.** When the store must make room, it removes the coldest directory first: the one whose newest
change is oldest, ties broken by the order the directory was recorded. Each eviction writes a coverage row
naming the scope, so what was dropped is always reported. When the coverage rows of a volume reach their
ceiling (4096), a group of sibling rows is replaced by one row naming their parent, which also evicts what the
parent still holds. One such merge covers at most 4096 directories and removes at most 4096 names, counted
before any is removed (this build's bounds); a group beyond either bound is not merged, nothing is deleted
and the volume reads `capped`. A volume root is never named by a coverage row, and a volume that cannot be
coalesced further reads `capped`. For the same reason
a name directly in a volume's root is never evicted: a store over its budget that holds nothing else is
left as it is, and the worker logs that there is nothing left to evict.

**Low disk.** A volume under the free-disk floor pauses admission only. Eviction and trimming carry on, so
a full disk never stops the store from shrinking.

**Trimming.** After eviction the store hands freed pages back to the file in bounded batches.

## 5. The switch

Imprint is on by default and has its own switch, `enabled`, per device. It does not wait for a release
gate, and it is separate from the server's plugin kill switch (section 6).

- `enabled=false` stops every index write and all maintenance on that device. The store file and its
  contents stay on disk and are inert while it is off. Switching it on again resumes maintenance.
- `tags_enabled` is the separate switch for the tag Imprint may write on a file (ADR-3019 D10). This build
  writes no tag, so the value is stored and reported and changes nothing else.

## 6. Configuration

`configure` is the one instruction. It reads or sets four settings on a device:

| Setting | Values | Default |
|---|---|---|
| `enabled` | `true` or `false` | `true` |
| `tags_enabled` | `true` or `false` | `true` |
| `budget_bytes` | whole bytes | 4294967296 (4 GiB) |
| `free_disk_floor_bytes` | whole bytes; 0 turns the floor off | 1073741824 (1 GiB) |

With no parameter it changes nothing and answers the settings, the indexing state, the store's size and the
number of entries it holds (the names of files; `unknown` when a figure could not be read, never 0).
With parameters it checks every one first: if any is malformed the call fails with an `error|` row and
**none of the request is stored**. Otherwise all are stored together and the worker is woken. A budget under
64 MiB is accepted: it stops admission and trims the store to it (section 4), which evicts every directory below a volume root at
16 MiB or less.

The instruction needs `Infrastructure:Write` and is approval-gated for anyone but an administrator
(`AdminOrApproval`). It is sent like any other instruction, with the REST call `POST /api/v1/commands`
(see [the REST API](user-manual/rest-api.md)):

1. **One device.** Send `plugin` `imprint`, `action` `configure` and `agent_ids` with that device's id, and
   the parameters in `params`. For example `{"plugin": "imprint", "action": "configure", "agent_ids":
   ["<agent id>"], "params": {"enabled": "false"}}` switches Imprint off on that device.
2. **A group of devices.** Send the same body with a `scope` expression in place of `agent_ids`, such as
   `ostype == "windows"` (the [scope engine](user-manual/scope-engine.md) defines the language). The command
   goes to every connected device the expression matches.
3. **The whole fleet.** Send the body with neither `agent_ids` nor `scope`.
4. **Check the answer.** Each device answers the `setting`, `indexing` and `store` rows. Send `configure`
   with no `params` to read a device's settings without changing them.

Worked examples, each answered by the built plugin:

- `budget_bytes=2147483648` and `free_disk_floor_bytes=0` answer `setting|budget_bytes|2147483648`,
  `setting|free_disk_floor_bytes|0` and `indexing|state|active`.
- `enabled=false` then answers `setting|enabled|false` and `indexing|state|off`, and a later read with no
  parameter answers the same.
- `budget_bytes=12x` together with `enabled=true` answers
  `error|budget_bytes must be a whole number of bytes` with return code 1, and `enabled` is unchanged.
- `budget_bytes=1048576` answers the settings with that budget; the state reads
  `disabled_budget_too_small` while the switch is on, and the worker evicts every directory the store holds
  (a ceiling of no pages). `enabled=false` is the setting that stops indexing and keeps the index.

**The server kill switch** `PUT /api/v1/plugin-config/imprint/kill-switch?action=configure` stops the server
sending `configure` to devices. It does not turn indexing off on a device; the `enabled` setting does.

# Part B. How it is built

## 7. The plugin

```mermaid
flowchart LR
  OP[Operator] --> SRV[Server<br/>Infrastructure.Write, AdminOrApproval]
  SRV -- gRPC mTLS --> PL[imprint plugin]
  PL --> DB[(imprint.db)]
  PL --> W[maintenance worker]
  W --> DB
```

| File (under `agents/plugins/imprint/src`) | Role |
|---|---|
| `imprint_plugin.cpp` | The ABI shell: `init` opens the store and starts the worker, `shutdown` joins it, `execute` answers `configure` inside one exception containment |
| `imprint_budget.hpp` | Pure decisions: the ceilings, the admission target, the floor, the minimum budget, the indexing state and which sibling group to coalesce |
| `imprint_db.hpp`, `imprint_db.cpp` | The store: the open path, schema 1, the pragmas, byte accounting, admission, eviction, coalescing and trimming |
| `imprint_maintenance.hpp`, `imprint_maintenance.cpp` | The worker thread, the tick it runs, and the containment template `execute_contained` |

- **One thread.** The worker owns the plugin's one `std::thread` and joins it in its destructor, so no
  thread outlives the plugin. A tick is a bounded number of batches that checks for a stop between batches,
  so a join returns within one batch, or within one merge of coverage rows (at most 4096 names). Each batch
  reads the stored switch and budget under the store lock it runs in, so a switch-off or a corrected budget
  takes effect at the next batch, and with the switch off a batch reads the settings and writes nothing.
- **One containment.** `execute` runs its body inside `execute_contained`, so an exception becomes one
  `error|<os>:leg:exception` row, an `UNAVAILABLE` status and return code 1. If building that row throws
  too, the action still returns 1 and nothing unwinds across the plugin boundary.
- **Pure core, thin shell.** Every budget decision is a free function in `imprint_budget.hpp`; the store's
  open path takes injected seams for the integrity result, the quarantine's filesystem steps, the
  write-ahead-log size and the coverage-row ceiling, so the unit tests drive failures without a real fault.
- **Storage rules.** Eviction and trimming read their selection with `RETURNING`, never
  `sqlite3_changes()`, and their query plans use no temporary b-tree. `PRAGMA max_page_count=0` is a read,
  so lowering the ceiling below the page count keeps the current count.

## 8. Capability by OS

| OS | `configure` |
|---|---|
| Windows | supported, rung 1, SQLite store with an owner-only access list |
| macOS | supported, rung 1, SQLite store with mode 0600 |
| Linux | supported, rung 1, SQLite store with mode 0600 |

The per-OS legs are declared in the plugin's descriptor and rendered in the
[capability matrix](os-capability-matrix.md).

## 9. Trust model

Imprint's own store is the only file the plugin opens. The action needs the same authority as other
settings that change what a device keeps (`Infrastructure:Write`, approval-gated). The store holds no
file entry in this build. **Proposed (ADR-3019 D12 and D16, not built):** the index names every file on the
device, so a later build's answers sit behind a restricted read tier and an audited search.
