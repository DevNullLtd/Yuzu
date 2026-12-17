# Imprint

What Imprint is, what this build of it does, how it builds its first index of a device, how its store
stays inside a byte budget, and how to switch it and size it. Part A is the guide for people who run it. Part B is the architecture overview for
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

This build holds the store, the byte budget that bounds it, the switch that controls it and the baseline:
the first complete index of the device's local volumes, built by the device itself in the background and
under its own load (section 4). It writes no tag and answers no search.

**Proposed (ADR-3019 D1 and D6, not built):** the index is kept current from the operating system's change
notifications and reconciliation, and queried for a digest.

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
file is refused. The data directory is resolved once, and the link check, the owner-only pass and the open
all take the store through that resolved path, so a link or junction at the directory itself is followed (a
data directory legitimately sits behind a link on macOS). The directory is excluded from the index under the
resolved spelling and under the configured one. On Windows a file that another account owns, or that has more than one name, is
refused as well.
A store that cannot be made owner-only is not opened: on POSIX a mode that cannot be set, and on Windows
a pass that left a file with the access list it already had or could not read a file's owner, refuse the
open.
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
| `config` | the schema version and the five settings |
| `volumes` | one row per local volume the baseline has named: its state, whether it can carry a tag, the notification position, the coverage generation |
| `dirs` | one row per directory that holds or held entries, so a subtree can be evicted whole and named in coverage |
| `files` | one row per file content stream: a 16-byte file id, the incarnation, size, times, the SHA-256 and its state |
| `paths` | one row per name of a file, so a hard-linked file has several |
| `coverage` | one row per scope not covered: excluded, evicted, unadmitted, gap or failed |
| `baseline_progress` | one row per volume being indexed: whether its walk is under way, the position it resumes from and the exclusion list it was planned under |

A volume is in one of six states (ADR-3019 D6): `building`, `current`, `reconciling`, `capped`,
`unsupported` or `detached`. `partial` is never a volume state: it is a verdict on an answer. A file id of
all zero bytes and an incarnation of 0 are valid values; separate flags record that an incarnation, a
notification position or an identity was never read.

The baseline creates a volume row for every local volume it names, walks or reports (section 4).

## 4. The baseline

With the switch on, a device builds the first complete index of its local volumes by itself, from the
maintenance worker's tick. There is no start action and no pace setting: it begins when the plugin loads
with the switch on or when `configure` switches it on, and the device's own load is the only pace.

**What is indexed.** Every regular file on a local volume: one file id per content stream and one name
row per name, so a hard-linked file has several names and counts once for each in the entry count. Only the
default data stream of a file is read. A directory is stored when it holds a name. Each file keeps the
identity, size and times its filesystem reports, and its SHA-256 follows later (below).

**Which volumes.** Every step reads the device's mount table (Linux and macOS) or volume list (Windows)
and plans from it: one unit for each local volume the baseline can walk. A volume it can name and cannot
index gets its own volume row in state `unsupported` and a coverage row naming why: a filesystem whose
file ids are not stable (the FAT family, or any Windows volume that is not NTFS) and a Windows drive that
is not fixed (`not_fixed`). A Windows volume reached only through a folder (`mounted_folder`) is not a drive
of its own: it has no volume row, and the volume that holds the folder carries one `excluded` coverage row
for it. A mount table the reader could not read whole, or one that holds more than 16,384 mounts, is not
walked at all: the plan changes no row, and a volume it does not name is not reported detached. A Linux or
macOS device indexes a removable volume while it is attached and keeps its entries after it is detached.

**Proposed (ADR-3019 D3, not built):** a removable volume on Windows is indexed while it is attached. This
build does not walk a Windows drive that is not fixed.

**Exclusions.** Four categories are always excluded, have no setting and are each reported under their own
reason: network mounts, cloud placeholders (a file or folder whose content is not on the device),
pseudo-filesystems, and the macOS system and data volume duplicates. The operator adds directories with
`excluded_dirs`, and the store's own directory, with everything below it, is always excluded under both the
spelling the agent was given and the resolved one. An excluded directory is never listed or
entered, and is reported by one `excluded` coverage row (`operator_excluded` for the operator's list). The
one exception is a store directory that is itself a volume's root: that root is listed, each entry in it is
reported as excluded under its own `own_store` row, and none is opened, stored or hashed.

- **Matching.** On whole path components, in the spelling the walk reports and under the device's case rule:
  byte-exact on Linux, Unicode-normalised and case-folded on macOS, and upper-cased with the invariant
  locale's table on Windows (a name that is not valid UTF-8 compares as its bytes). On macOS an entry under
  `/var`, `/tmp` or `/etc` is stored with its `/private` spelling as well, so `configure` answers more
  entries than were sent, and a list whose stored form would hold more than 256 entries is refused with
  nothing stored. A path reached through a link excludes
  nothing, because only the walked spelling is compared. `configure` answers the stored list, in its
  normalised spelling.
- **A whole volume.** A list entry at or above a volume's root excludes the volume: its `excluded` row is the
  only thing stored for it.
- **A change of list** takes effect before anything else is walked. The entries stored under a newly excluded
  directory are removed first, in bounded batches, and the directory is reported as excluded; a directory
  taken off the list is walked again from the start of its volume's walk.

**Enumeration, then digest.** Each volume is walked first, in sorted depth-first order, in slices of at most
ten seconds. A slice ends by committing the entries it found, its coverage rows and its position in one
transaction, so a stop or a restart resumes at the last commit and no entry is written without its
position. When no volume is still being walked, a digest pass hashes the files whose digest is pending,
smallest first, in batches of at most 32 files or ten seconds.

- **Held handle.** A file is hashed through the handle (Windows) or descriptor (Linux and macOS) that was
  opened, checked and stamped, never through a path that was checked earlier. A digest is recorded only
  when the file is the same object, with the same stamp, before and after the read, and only on the row that
  was hashed. A file that changed under the read stays pending, is stamped again and is hashed on a later
  pass.
- **Never read.** A cloud placeholder is skipped as `placeholder`, a link as `link`, anything else that is not
  a regular file as `not_regular`; none is opened for its bytes. A file that cannot be opened is
  `unreadable` with its reason.
- **Retries.** A pass that ends with files still pending (a timeout, a file another process holds open, a
  file that changed) is not begun again for an hour, unless a slice has stored entries since.

**Pace.** The baseline yields to the device. Before a step lists anything it reads the device's load, and a
busy device ends the step; the check repeats during a walk and during a digest pass, and a device that stays
busy ends the slice or batch. Inside a slice, listing is paced by a duty cycle and by a back-off for slow
listings. Every listing, stamp and hash runs on an agent-core worker at lowered disk priority. While a
file is hashed, the worker reads the device's load between its reads and naps and pauses by it; on Windows the
reads also run at background I/O priority. Every pause is the worker's own wait, which a stop request ends, so
unloading the plugin does not wait out a pause.

**After the switch is turned off.** Every baseline write is checked against the settings it ran under, in
the same transaction. A step that was running when the switch went off, or when the list changed, stores
nothing more: the write is refused and the next step reads the new settings. A file already being hashed is
read on to its end or its deadline (at most about an hour on Linux and macOS, 30 minutes on Windows), and the
worker does no other work, budget eviction included, until that read returns; its result is then refused.

**Volume states this build sets.**

| State | When |
|---|---|
| `building` | a volume the baseline has named, from the step that first saw it, and a volume that returns after it was `detached` or `unsupported` |
| `capped` | the store reads capped (section 5) while the volume is being indexed; it reads `building` again when the store admits more |
| `unsupported` | the volume can be named and cannot be indexed |
| `detached` | the plan listed every volume of the device and this one is not among them |

`current` and `reconciling` are set by no code path in this build: a volume that has been walked and hashed
still reads `building`. A volume whose root answers with another identity than the one stored (another
filesystem mounted at the same place) has its entries removed by row and is walked again, with a
`volume_replaced` gap row.

**Limits.**

- A stamp is a file's identity, size and times, and a volume is walked once. A file rewritten after its digest
  was recorded keeps the old digest until the volume is walked again.
- The walk is not a snapshot, and a volume is walked once: again only after the exclusion list changes or
  the volume is replaced. A name created behind the walk's position (between two slices, or between two pages
  of a directory being listed) can be missing from the index, and nothing in this build finds it later. The
  volume never reads `current`.
- A local filesystem mounted during a slice is walked under the enclosing volume and again under its own,
  and rows can stay under the parent after it is detached.
- **Bounded calls.** A directory listing, a file stamp, a hash, the Linux and macOS mount table read, the
  Windows volume list and the device load reading are agent-core calls with a deadline (ADR-3008). A listing
  or stamp that does not answer drops its slice, and the walk position stands; at the third deadline passed in a
  row the slice is kept, what did not answer is a `failed` coverage row, and the walk goes on. That count needs
  the call to come back between attempts. A listing, stamp or hash that never returns keeps its volume's read of
  that kind held: its volume is not walked further, its pending files stay pending, no row is written for a read
  that never started, and every other volume is walked and hashed. It lasts until the call returns or the agent
  restarts. On Windows the handle hash itself has one call in flight for the whole device: a file read that
  never returns leaves every volume's files pending until it does. The mount table read (the volume list on Windows), the free-space probe and the device load reading
  have one call in flight for the whole device: while a mount table read or volume list does not return, nothing
  is walked, and while the free-space probe does not return, admission pauses. A shutdown ends
  the wait for a stalled listing, stamp, hash, mount table read or free-space probe within two seconds. The
  store's own calls wait for the store lock and run their statements under a 30 s deadline (the integrity check
  of an open under 120 s plus 120 s for each GiB of the file, so agent start-up can wait that long on a large
  store on a slow disk). A shutdown interrupts the store calls, but not the open's integrity check; it ends
  a wait for another connection's lock and
  closes without folding the log back. File and database calls on a disk that never answers are not
  time-limited per call (ADR-3019 D6): a read, write, sync or file lock inside SQLite, the file checks of an
  open and the close of the store wait for the disk. A shutdown waiting on one ends at the agent's shutdown
  deadline, where the process exits with code 4; a `configure` still running is waited for outside that
  deadline, and a thread inside an uninterruptible disk wait can still delay the exit.
- A file whose hash timed out is pending and is retried by the hourly rule above.
- When a volume's coverage rows reach their ceiling, merging a group of rows also removes the parent's
  remaining names (ADR-3019 D8 item 3), and a volume is walked once, so they are not indexed again.
- Coverage rows stay in the device's own store: nothing in this build sends them to the server or shows them
  to an operator.
- A stored name that names another object after the walk (a file replaced by a rename-save or a package
  update) stays pending as `identity_mismatch`, and the pass hashes it in full again each hour: nothing in
  this build walks the volume again to store the other object.
- On Windows a directory junction at a file's name is refused by the open, so that file is `unreadable`
  (`access_denied`) and not skipped as `link`; a file symbolic link is `link`.
- A plan holds at most 64 volumes, in byte order of the mount path. On a Linux or macOS device with more,
  the rest are not walked and the first volume walked carries one `plan_partial` gap row.
- A Windows placeholder row carries no size and no time: the file is never opened.
- A filesystem that reports no creation time for a volume's root cannot show that the volume was replaced
  by another at the same mount point.
- The ids of a filesystem that is not NTFS on Windows, and of the FAT family, are not stable, so those
  volumes are reported and not walked.

## 5. The budget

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

**What one transaction can add.** The page ceiling covers the database file, not the log, and a
transaction's log is bounded only by what that transaction writes. A slice of the walk is at most 400 names
or 512 KiB, which wrote at most 14 MiB of log on a measured store of 4 million files, inside the allowance;
an eviction or removal batch of 500 names wrote 12 MiB. A merge of coverage rows (below) is several transactions of at most 500 names, with the log folded back
between them: the parent's row is stored first, so a merge that is cut short names more as uncovered than it
removed, never less. Another connection that holds a read open on the store
keeps the log from being folded back; admission reads the log, and the store reads `capped` while database
and log exceed the budget.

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

**Eviction.** The worker's tick evicts while the store holds more than the budget allows, and the
baseline's step makes room while the store reads `capped` and when a slice finds no space; neither acts alone,
and both evict the same way, the coldest directory first: the one whose newest change is oldest, ties
broken by the order the directory was recorded. Each eviction writes a coverage row
naming the scope, so what was dropped is always reported. When the coverage rows of a volume reach their
ceiling (4096), a group of sibling rows is replaced by one row naming their parent, which also evicts what the
parent still holds. One such merge covers at most 4096 directories and removes at most 4096 names, counted
before any is removed (this build's bounds); a group beyond either bound is not merged, nothing is deleted
and the volume reads `capped`. Eviction and merging never name a volume root in a coverage row, and a volume that cannot be
coalesced further reads `capped`. A volume whose root cannot be read at the start of a step gains a `failed` row named `root_unreadable` for its mount path. A volume never read before is stored with that row alone, and its walk begins when the root answers; a stored one keeps its rows and walk position. For the same reason
a name directly in a volume's root is never evicted: a store over its budget that holds nothing else is
left as it is, and the worker logs that there is nothing left to evict.

**The baseline and the budget.** The baseline stores only while the indexing state is `active`. A `capped`
store is given room first and asked again; every other state waits, so a budget under 64 MiB stops the
baseline from storing anything and its step evicts nothing (the worker's trimming above is unchanged).

**Low disk.** A volume under the free-disk floor pauses admission only. Eviction and trimming carry on, so
a full disk never stops the store from shrinking.

**Trimming.** After eviction the store hands freed pages back to the file in bounded batches.

## 6. The switch

Imprint is on by default and has its own switch, `enabled`, per device. It does not wait for a release
gate, and it is separate from the server's plugin kill switch (section 7).

- `enabled=false` stops every index write, the walk, the hashing and all maintenance on that device from
  the next step: nothing is stored after it, but a file already being hashed is read on to its end or its
  deadline and holds the worker, budget eviction included, until then (section 4). The
  store file and its contents stay on disk and are inert while it is off. Switching it on again resumes
  maintenance and the baseline from its last committed position.
- **Retention.** An entry stays in the store until it is evicted under the byte budget, removed because its
  directory was excluded, or overwritten by a later walk or digest pass. `enabled=false` keeps the index, a
  budget of 0 still keeps the names directly in a volume's root, and this build has no action that erases the
  index.
- `tags_enabled` is the separate switch for the tag Imprint may write on a file (ADR-3019 D10). This build
  writes no tag, so the value is stored and reported and changes nothing else.

## 7. Configuration

`configure` is the one instruction. It reads or sets five settings on a device:

| Setting | Values | Default |
|---|---|---|
| `enabled` | `true` or `false` | `true` |
| `tags_enabled` | `true` or `false` | `true` |
| `budget_bytes` | whole bytes | 4294967296 (4 GiB) |
| `free_disk_floor_bytes` | whole bytes; 0 turns the floor off | 1073741824 (1 GiB) |
| `excluded_dirs` | a JSON array of at most 256 absolute directory paths; `[]` clears it | `[]` |

With no parameter it changes nothing and answers the settings (the `excluded_dirs` row in its stored,
normalised spelling, with a `|` in a path written as the JSON escape `\u007c`), the indexing state, the
store's size and the number of entries it holds (the names of files; `unknown` when a figure could not be
read, never 0). It starts no baseline and has no pace parameter: the baseline runs while the switch is on.
With parameters it checks every one first: if any is malformed the call fails with an `error|` row and
**none of the request is stored**. Otherwise all are stored together and the worker is woken. A budget under
64 MiB is accepted: it stops admission and trims the store to it (section 5), which evicts every directory below a volume root at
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
- `excluded_dirs=["/srv/backups"]` answers `setting|excluded_dirs|["/srv/backups"]`; the next steps stop
  entering that directory, remove what is stored under it and report it as excluded.
- `budget_bytes=12x` together with `enabled=true` answers
  `error|budget_bytes must be a whole number of bytes` with return code 1, and `enabled` is unchanged.
- `budget_bytes=1048576` answers the settings with that budget; the state reads
  `disabled_budget_too_small` while the switch is on, and the worker evicts every directory the store holds
  (a ceiling of no pages). `enabled=false` is the setting that stops indexing and keeps the index.

**The server kill switch** `PUT /api/v1/plugin-config/imprint/kill-switch?action=configure` stops the server
sending `configure` to devices. It does not turn indexing off on a device; the `enabled` setting does.

# Part B. How it is built

## 8. The plugin

```mermaid
flowchart LR
  OP[Operator] --> SRV[Server<br/>Infrastructure.Write, AdminOrApproval]
  SRV -- gRPC mTLS --> PL[imprint plugin]
  PL --> DB[(imprint.db)]
  PL --> W[maintenance worker]
  W --> DB
  W --> B[baseline step]
  B --> DB
  B --> OS[OS shell<br/>plan, list, stamp, hash]
```

| File (under `agents/plugins/imprint/src`) | Role |
|---|---|
| `imprint_plugin.cpp` | The ABI shell: `init` opens the store and starts the worker, `shutdown` sets the cancel flag and joins it, `execute` answers `configure` inside one exception containment; the worker's tick runs the budget's maintenance and then one baseline step |
| `imprint_budget.hpp` | Pure decisions: the ceilings, the admission target, the floor, the minimum budget, the indexing state and which sibling group to coalesce |
| `imprint_db.hpp`, `imprint_db.cpp` | The store: the open path, schema 1, the pragmas, byte accounting, admission, eviction, coalescing and trimming |
| `imprint_maintenance.hpp`, `imprint_maintenance.cpp` | The worker thread, the tick it runs, the wait a stop request ends, and the containment template `execute_contained` |
| `imprint_exclusions.hpp` | Pure: the exclusion list's parsing, its normalised spelling and the match of a walked path against it |
| `imprint_volumes.hpp` | Pure: the plan of a device's volumes from its mount table or volume list, with a stable key for each |
| `imprint_baseline.hpp`, `imprint_baseline.cpp` | The baseline: how a walk's answers become rows, and the step that syncs volumes, walks, hashes and keeps the position, over an injected boundary |
| `imprint_fs.hpp`, `imprint_fs_posix.cpp`, `imprint_fs_win.cpp` | The operating system's side: the plan, and one volume's listings, stamps and hashes through agent core's bounded reads (`agents/core/src/walk_read.cpp`) |

- **One thread.** The worker owns the plugin's one `std::thread` and joins it in its destructor, so no
  thread outlives the plugin. A tick is a bounded number of batches that checks for a stop between batches,
  so a join returns within one batch, or within one merge of coverage rows (at most 4096 names). A step of
  the baseline waits only through the worker's own wait, which a stop request ends, and the plugin's cancel
  flag ends a hash in flight and the wait for a stalled disk read (section 4, Limits). Each batch
  reads the stored switch and budget under the store lock it runs in, so a switch-off or a corrected budget
  takes effect at the next batch, and with the switch off a batch reads the settings and writes nothing.
- **One containment.** `execute` runs its body inside `execute_contained`, so an exception becomes one
  `error|<os>:leg:exception` row, an `UNAVAILABLE` status and return code 1. If building that row throws
  too, the action still returns 1 and nothing unwinds across the plugin boundary.
- **Pure core, thin shell.** Every budget decision is a free function in `imprint_budget.hpp`; the store's
  open path takes injected seams for the integrity result, the quarantine's filesystem steps, the
  write-ahead-log size and the coverage-row ceiling, so the unit tests drive failures without a real fault.
  The baseline's decisions run over a `Boundary` of injected functions (plan, open a unit, load, clock,
  wait, free disk), so its unit tests never touch the host; the shells fill the boundary.
- **One home for each walk and open.** The shared walker is called only from `imprint_baseline.cpp`, and
  each directory open, stamp and hash only from the shell of its operating system. A source tripwire pins
  those homes, one thread and no process spawn (`tests/test_imprint_source_tripwire.py`).
- **Storage rules.** Eviction and trimming read their selection with `RETURNING`, never
  `sqlite3_changes()`, and their query plans use no temporary b-tree. `PRAGMA max_page_count=0` is a read,
  so lowering the ceiling below the page count keeps the current count.

## 9. Capability by OS

| OS | `configure` |
|---|---|
| Windows | supported, rung 1, SQLite store with an owner-only access list; the baseline walks fixed NTFS drives through handle-relative opens and hashes through a held handle |
| macOS | supported, rung 1, SQLite store with mode 0600; the baseline walks local filesystems through no-follow opens and hashes through a held descriptor, never a dataless file |
| Linux | supported, rung 1, SQLite store with mode 0600; the baseline walks the local filesystems on the allow-list through no-follow opens and hashes through a held descriptor |

The per-OS legs are declared in the plugin's descriptor and rendered in the
[capability matrix](os-capability-matrix.md).

## 10. Trust model

Imprint opens its own store, the directories of the local volumes and the files it hashes, all through
no-follow opens that the shared walker and the operating system's shell hold; a file the agent's account
cannot read is reported as unreadable or as failed coverage, never read another way. The action needs the
same authority as other settings that change what a device keeps (`Infrastructure:Write`, approval-gated).
The store names every file on the device and holds each file's SHA-256, so it is kept owner-only and is
opened only when it can be made so; this build answers no search and sends none of it off the device.
**Proposed (ADR-3019 D12 and D16, not built):** answers from the index sit behind a restricted read tier
and an audited search.

## Routed-concern invariants

The full text behind the `imprint` row of `.claude/routed-concerns-security-posture.md`. A change that breaks one of these is a blocking defect.

1. `ImprintDb::open` quarantines the store ONLY on positive corruption (`SQLITE_CORRUPT`, `SQLITE_NOTADB`, a non-`ok` integrity row) and every other open or read failure (busy, I/O, permission, cannot open) fails closed with nothing moved, pruned or recreated; a link at `imprint.db` or one of its three sidecar names (`-wal`, `-shm`, `-journal`) is refused, the data directory is resolved once and the store is opened through the resolved path (a link at the directory itself is followed); a store that cannot be made owner-only is NOT opened (POSIX: the mode cannot be set; Windows, through `secure_db_files`: foreign-owned, multi-name or `hardening_incomplete`)
2. the byte budget is a hard ceiling: `ImprintDb::admit` refuses at the admission target, eviction (`evict_coldest`, coldest directory first, `RETURNING` never `sqlite3_changes()`) and trim run even with the store full and the disk under the floor, and a failed size measurement is `measurement_failed`, never zero bytes; the baseline evicts only through `make_room_for`, while the store reads capped
3. the maintenance worker is the plugin's ONE thread, owned by `MaintenanceWorker` and joined in its destructor and in `shutdown`, checks for a stop between bounded batches and waits only through `TickEnv::nap`, which a stop ends; plugin text has no `.detach(`, no process spawn, no file open or hash and no permission or metadata write on an indexed file (one `permissions(` call: the store's); each listing, stamp, hash and mount table read is a bounded agent-core call (`walk_read.cpp`, ADR-3008: the POSIX hash opens only through `open_checked`, Windows makes no data-right open by name, an unanswered read stores nothing), and the walk is the one `walk_ordered` call, pinned by `tests/test_imprint_source_tripwire.py`; with `enabled=false` the plugin performs no write, and every baseline write is fenced on the settings it ran under, so a switch turned off or an exclusion list changed mid-step stores nothing
4. `imprint.configure` validates every parameter before storing any, in one transaction, and no exception crosses the plugin ABI (`execute_contained`)
5. the baseline: a directory the operator excludes, the store's own directory and the four fixed categories (network mounts, cloud placeholders, pseudo-filesystems, the macOS system and data duplicates; no switch for any) are never entered and are always reported by their own `excluded` coverage row, and the entries stored under a directory are purged by row, in bounded batches, before a new list takes effect; a digest is recorded only from a hash taken on one held handle or descriptor whose stamp is equal before and after the read, only on the row that was hashed, and a file that changed under the read stays pending; a cloud placeholder and a network mount are never read; on Windows the reads use `ReparseDirs::allow_populated_cloud` and attribute-only opens (`open_file_attributes_at`); device load is the only pace (no setting). EXTEND these, never add a second open path, thread, budget rule, walker or hasher.
