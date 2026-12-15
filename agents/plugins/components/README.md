# components

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Installed software components found in application trees (Java archives, native libraries, Python distributions, Node packages) |
| **Version** | 1.3.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.components.scan, crossplatform.components.native, crossplatform.components.python, crossplatform.components.node) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `native` (definition `crossplatform.components.native`) · `node` (definition `crossplatform.components.node`) · `python` (definition `crossplatform.components.python`) · `scan` (definition `crossplatform.components.scan`) · `sweep` |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

Five actions. `java`, `native`, `python` and `node` take two optional parameters: `root`, one directory to read in place of the machine roots (see "The operator root"), and `cursor`, the token that resumes a read (see "Slices and the cursor"). `sweep` takes `kinds` and `cursor` and reads no `root`. Without a `root` the roots come from the OS leg and from nothing a request can supply.

- `java` answers one question: which Java archives, and which libraries bundled inside them, sit in the machine-wide application trees of this host.
- `native` answers the sibling question for compiled code: which versioned shared libraries (ELF `.so` on Linux, Mach-O `.dylib` on macOS, PE `.dll` on Windows) are shipped inside applications. It is **on by default**; an operator can switch it off (see "Switching `native` off" below). It returns at most 5,000 rows.
- `python` lists installed Python distributions (a `METADATA` inside a `.dist-info`, a `PKG-INFO` inside an `.egg-info`, or a single-file `.egg-info`) and `node` lists installed Node packages (the `package.json` of each package under `node_modules`). Both ship enabled and are also read by the daily sync; see "The `python` and `node` actions" below.
- `sweep` reads all four kinds in one walk under one time and entry budget. It is not for operators: the server refuses their dispatch. See "The `sweep` action" below.

On Linux and macOS the leg reads the mount table once (Linux through the shared bounded reader, `agents/shared/mount_table_read.hpp`, which streams `/proc/<pid>/mountinfo`: a table over 256 MiB, a line over 1 MiB, a line the parser cannot read or more than 16,384 distinct network mount points leaves the table unreadable, never a shorter list), drops any root that is missing, reached through a link or on a network mount, and walks the rest depth first (see "The walk") without following a link at any path component: a link met inside a tree is not entered, and a `supported` status row says so with `link_skipped`. The network types come from the shared list in `agents/shared/network_fstype.hpp`, which also names `ncpfs`, `coda`, `smb2` and the network-backed FUSE clients `gcsfuse`, `goofys`, `blobfuse`, `blobfuse2`, `ossfs`, `obsfs`, `cosfs`, `juicefs`, `mfsmount`, `moosefs`, `lizardfs`, `seaweedfs`, `weed`, `curlftpfs`, `httpfs2`, `s3ql`, `onedrive`, `google-drive-ocamlfuse`, `davfs2` and `fuse-nfs` (a mount of those types is treated as a network mount); an unlisted FUSE subtype and a stacked filesystem over a network mount are not detected by this list.

On every OS, every file ending `.jar`, `.war` or `.ear` is opened once and read in-process: the archive's central directory is parsed and the libraries nested one level deep (`BOOT-INF/lib/`, `WEB-INF/lib/`, `lib/`) are listed from that directory alone.

The version comes from the file name. The scan asks the archive (`pom.properties`, then `MANIFEST.MF`) only when the name gave none or is ambiguous, and an archive value replaces the file name's split only when the file name carries it (`<name>-<version>` or `<name>-<version>-...`; `<name>_<version>` for an OSGi `Bundle-Version`). A `pom.properties` is used only when it is the archive's only one or the only one whose artifact segment (`META-INF/maven/<group>/<artifact>/`) equals the archive's name, because a shaded archive carries its dependencies' own; otherwise the manifest decides, else the version is `unreadable`.

On Windows there is no mount table. The leg walks the `Program Files` and `Program Files (x86)` directories, named by the shell's known-folder lookup and never by an environment variable, on fixed local drives only: a root on a mapped network drive or a UNC path, on removable or optical media or on a RAM drive is dropped and counted as `network_fs_skipped`, while a drive whose type cannot be told, or a known-folder path that names no walkable directory (empty, relative or a bare drive root), makes the answer `constrained` with `mount_table_unreadable`, because a tree that was never read must not read as an empty one. The drive type is judged when a volume's directory leg opens (once per volume in a scan) and asked again before every file is opened, so a drive that stops being a fixed local disk during a scan (a re-pointed drive letter, a swapped disk) is refused from the next file open, as a file that changed under the scan, never read. The `WindowsApps` directory directly under each root (the Store packages) is not entered, matched by exact path without regard to case, and is counted and named by `package_tree_skipped`. Every directory is listed through the one Windows directory leg shared with the file search and the certificates walk (`agents/shared/fs_walk_win.hpp`): opened from its volume root one hop at a time, each hop refusing a reparse point (a junction, a symbolic link, a volume mount point), and a file is opened relative to its volume root in one kernel name resolution that refuses one at any component, so nothing under a link's target is ever listed or read: a reparse point met inside a tree is counted as `link_skipped` and never opened, a directory swapped for one after it was listed is refused when it is listed itself, and a file is read through the handle that was opened and checked, never by path again. A directory entry whose name holds an unpaired surrogate (a UTF-16 name with no UTF-8 spelling) is never entered, matched or named: it is `dir_unreadable` for the directory that lists it. A root that is itself a reparse point, or that cannot be listed, is refused and the answer is `constrained` (`dir_unreadable`). If the shell cannot name the Program Files directories, nothing is walked and the answer is `constrained` with `mount_table_unreadable`: a failed read is never an empty host. Every candidate root is therefore walked, counted or constraining; none is dropped silently.

No nested archive is unpacked, no `java` process is started and nothing is written to the host except the plugin's own cost counters. The plugin is not a vulnerability matcher, not a package-manager query and not a view of per-user installs.

### The walk

Every action walks with the ordered walker the file search and the certificates walk share (`agents/shared/fs_walk.hpp`, ADR-3013): depth first, the names of each directory in byte order, a directory's content at the directory's place. The same tree always gives the same order, so a read can stop at a position and a later call carry on from it (see "Slices and the cursor"). The plugin keeps its own rules for each kind (which directories and files it wants, its depth, its pruned trees and its row caps) outside the walker.

- **Each directory is listed at most once per call**, and only when a kind wants something in it. What the walk holds is the listing of each directory on the path from the root to where it is, at most 48 MiB over all of them, to a depth of 61 levels; a listing that would pass the 48 MiB is not entered and is a `memory_cap` gap.
- **A large directory is read in pages** of 50,000 names, so one over the page size is walked to its end, with the deadline asked inside a page. Where a leg cannot page, the directory is a `dir_truncated` gap and none of it is read.
- **The order is the cut order.** Whatever ends a slice or closes a kind at a row cap, the rows kept are those this order reached first; what follows is read by the next slice of the pass or, past a cap, not at all.
- **The clock starts before the roots are planned.** Reading the mount table and listing the Python parent directories count against the 43 seconds and are in the elapsed time.
- **A gap is not an absence.** What the walk could not read or place (an unreadable directory, a listing cut at 50,000 names or too large for the memory bound, a name the leg cannot spell, a directory past its depth, a directory on another device) is recorded for each kind that was searching there: `dir_unreadable`, `dir_truncated`, `memory_cap`, `depth` or `other_device`, and the kind reads as not complete. The places are also listed as `gap` rows (see "Outputs"). Past 1,000 places in one slice the walk keeps a count (`gaps_dropped`) and every kind with a root left reads as not complete.
- **A directory replaced while it is read, or between two slices, is `dir_changed`.** Part of it is read again, so a row can repeat, and a root the walk had begun may have been entered without its kinds.

### The `native` action

`native` uses the same walk, the same mount-table guard, the same link refusal and the same bounds as `java`, with two differences: a 5,000-row cap, and different roots. The roots are Linux `/opt` and `/usr/local/lib`, macOS `/Applications`, `/usr/local` and `/opt/homebrew`, and Windows `Program Files` and `Program Files (x86)`. The package manager's own trees are kept out: on Linux `/usr/lib` and the other system library directories are not roots at all, on macOS the Homebrew package trees `/usr/local/Cellar` and `/opt/homebrew/Cellar` are not entered, and on Windows the `WindowsApps` directory directly under each root (the Store packages) is not entered, matched by exact path without regard to case; `java` keeps out of it too. A tree kept out that way is counted and a `supported` status row says so with `package_tree_skipped`; it is never skipped silently.

A candidate is a file named `<stem>.so` or `<stem>.so.<digits and dots>` (Linux), `<stem>.dylib` (macOS) or `<stem>.dll` (Windows; the extension is compared without regard to case, so `.DLL` and `.dll` are both candidates and `.dll.mui` is not). Each is opened once and its header is read in-process by the shared bounded readers (`agents/shared/binary_header_elf.hpp`, `binary_header_macho.hpp` and `binary_header_pe.hpp`), within fixed bounds (at most 128 ELF program headers, 4,096 dynamic entries, 1,024 Mach-O load commands in 512 KiB, 16 fat slices, 96 PE sections, a three-level resource directory and 256 KiB of version data, and a 255-byte name kept by this plugin). A file is never trusted for a count or an offset it declares: every read is checked against the file size first. A Mach-O universal file is read slice by slice and the first slice without an error that is a dynamic library is the one used; a slice that could not be read is never taken as an answer. The name and version a library declares are the file's own claim: the signature is not checked.

- A file whose name matches but whose header says it is not a shared library (a script called `libfoo.so`, an `ET_EXEC` or `MH_EXECUTE` executable, though a position-independent ELF executable is `ET_DYN` and is listed; on Windows a `.dll` whose header does not set `IMAGE_FILE_DLL`, some .NET application entry assemblies such as `pwsh.dll` included) gives no row, also when the rest of the file is damaged.
- A shared library, or a file whose file header cannot be read whole, that cannot be read inside the bounds still gives a row, named from its file name, with the version the file name carries or `unreadable`. That is a gap in one row; the scan stays complete.
- The name is the SONAME stem (Linux) or the install-name leaf (macOS) without its `.so` or `.dylib` suffix and version; on Windows it is the file name without `.dll`, because a PE carries no library name of its own. On Linux the version is the file name's `.so.<version>` suffix (`libssl.so.3.0.13` reads `3.0.13`, `version_source` `filename`), else the SONAME's suffix (`elf`). On macOS it is the Mach-O `current_version` when that is not `0.0.0` (`macho`), else the file name's version (`libfoo.1.2.dylib` reads `1.2`, `filename`). On Windows it is the fixed file version of the PE's `VS_VERSIONINFO` resource (`a.b.c.d`, `version_source` `pe`); a DLL with no version resource, or a fixed version of `0.0.0.0`, gives a row with no version and `unreadable`, a truncated or malformed DLL is `unreadable` too, and a `.dll` without the MZ and PE signatures gives no row.

#### Switching `native` off

`native` is on by default: the server seeds no kill-switch row for it, so no `components.native` row exists unless an operator sets one, and a switch an operator set is kept. To switch it off, `PUT /api/v1/plugin-config/components/kill-switch?action=native` with `enabled` false in the body: the action is refused and the daily sync stops reading native libraries, whose rows then leave each device's list at its next report. `java` is a separate row. A restart never overwrites an operator's own row.

### The `python` and `node` actions

Both use the same walk, mount-table guard, link refusal and bounds as `java` (2,000,000 directory entries and 43 seconds of walking in each 45 second slice, 8 MiB of row text, 3,000 rows per application folder, 20,000 rows). `python` walks to a depth of 8 (a virtualenv under `/opt` sits about six directories below its root); `node` keeps the default depth and bounds its nesting by the rule below. Nothing is executed: no `python` or `node` process is started and no script is run. They ship **enabled** (there is no kill-switch seed), are dispatched by an operator and are also read by the daily sync, through `sweep`. Windows answers `planned`; a Windows leg is a separate change.

| | `python` | `node` |
|---|---|---|
| Linux roots | each `python3` or `python3.<digits>` directory in `/usr/local/lib`, and `/opt` | `/usr/lib/node_modules`, `/usr/local/lib/node_modules` and `/opt` |
| macOS roots | `/Library/Frameworks/Python.framework/Versions`, and each `python3.<digits>` directory in `/opt/homebrew/lib` and `/usr/local/lib` | `/opt/homebrew/lib/node_modules`, `/usr/local/lib/node_modules` and `/Applications` |
| Candidate | `METADATA` in a `.dist-info`, `PKG-INFO` in an `.egg-info`, or a single-file `.egg-info` | `package.json` of a package directly under `node_modules` (or `node_modules/@scope`) |
| Read cap | first 16 KiB of the file | 64 KiB of the file; a larger one is a defect and reads `unreadable` |
| `version_source` | `metadata`, `filename` (the directory name carried the version), `unreadable` | `package_json`, `unreadable` |

- **Pruned by design.** Inside `site-packages` and `dist-packages` only the `.dist-info` and `.egg-info` directories are listed, so an installed package's source tree is never walked. For `node`, nothing below a package other than its own `node_modules` is listed, `.bin` is skipped, and nesting stops after 8 levels of `node_modules`. This is the design of the actions, not a gap, so it does not change the status: the count of directories passed over is written once per run at info level through the plugin's own spdlog logger, never put on the status row (a plugin can bind its own spdlog registry, so the line is not guaranteed to reach the agent's log file; `docs/darwin-compat.md`), and `package_tree_skipped` is not emitted by these two actions.
- **System interpreter trees are not walked on Linux.** `/usr/lib` is not a `python` root: the interpreters under it belong to the package manager and their distributions are already package rows (use `crossplatform.software.inventory`). A copy placed under `/usr/local/lib` or `/opt` by hand is read.
- **An unreadable metadata file is a row, not a failure.** A file that cannot be read in full, or a `package.json` that is not a JSON object or nests too deeply, still gives a row named from its directory, with `unreadable` (`python` gives `filename` when the directory name carries the version). The scan stays complete. A file that changes between open and read keeps its row and answers `constrained` with `archive_changed`.
- **Not read.** Packages packed into an Electron `asar` archive, per-user installs (home directories, `~/.local`, `~/.nvm`) and custom prefixes are not looked for.

### The `sweep` action

`sweep` walks the roots of `java`, `python`, `node` and `native` together, so the time and entry bounds hold once per slice of a collection instead of once per kind. One call is one slice; a collection that needs more is carried over several calls by `cursor`. It exists for the agent's daily software sync, which calls it in process, one slice after another, for each collection (see "Where the data goes"). The server never dispatches it, refuses an operator who tries (a system-reserved capability row) and ships no instruction definition for it. `components.sweep` is a switchable unit of the enablement catalogue although operators cannot dispatch it, because ADR-3006 D3 requires work the agent starts by itself to obey the same state as work an operator requests (enforcement on the endpoint is not delivered, caveat 5).

- **Parameters.** `kinds`, optional: a comma-separated list of `java`, `python`, `node` and `native` (default: all four). An empty value, an unknown name or a repeated name writes one line, `unknown kind: <value>`, walks nothing and fails the command. `cursor`, optional: the resume token of the previous slice (see "Slices and the cursor"); it is valid for the same `kinds`. The kill switch on the `native` action gates that action only; `sweep` reads the `native` kind whenever it is asked for it. The daily sync asks only for the kinds whose switch is on (see "Where the data goes").
- **One walk.** Each directory is listed once, whichever kinds want it, and each of its entries counts once. Every kind keeps its own roots, candidate names, pruned trees, depth (`java` 32, `python` 8, `node` and `native` 32, counted from that kind's own root) and application folders. A root that lies under another one (a `python3` directory under `/usr/local/lib`) is entered when the walk reaches it, or walked on its own when the walk above did not enter it. Top-level roots are walked cheapest first on Linux and macOS: Linux `/usr/lib/jvm`, `/usr/share/java`, `/usr/share/maven`, `/usr/lib/node_modules`, `/usr/local/lib`, `/usr/local/share`, `/opt`; macOS `/Library/Java`, `/Library/Frameworks/Python.framework/Versions`, `/usr/local`, `/opt/homebrew`, `/Applications`. On Windows the 64-bit `Program Files` tree is walked first, then the 32-bit one.
- **Read as found.** Each candidate is read, by the same code as the action of its kind, as soon as the walk finds it, so a cycle that runs out of time has rows for the kinds it reached. A candidate that was still being read when the deadline passed gives no row.
- **Windows.** `java` and `native` are walked; `python` and `node` have no leg and answer the planned row. Those planned rows do not lower the typed result of a call that also asks for `java` or `native` (see "Result status").

| Bound, per call | Value | Reached |
|---|---|---|
| Time | 43 seconds of walking in a 45 second slice, one deadline taken before the roots are planned | No listing starts after it and no candidate file is opened after it; a file already open is read to its per-file caps (`sweep` and `native` also check before each read); a call in flight is not interrupted. The slice ends there with its position and a cursor, and the kinds with work left say `slice_end` |
| Directory entries | 2,000,000, one counter for all kinds, counted from the call | The slice ends, as for time |
| One directory listing | 50,000 names a page | A larger directory is read page by page; where a leg cannot page it, `dir_truncated` for the kinds walking that directory |
| Depth | per kind, from its own root | `depth` for that kind only |
| Rows per application folder | 3,000 per kind, root and folder, nested archive rows included, counted over the pass: the cursor carries the count of the folder it lies inside | `anchor_rows` for that kind |
| Candidates per kind | 20,000; `native` 5,000, counted over the pass (the rows one slice keeps and their text are bounded per slice, as in the next row) | `section_rows` for that kind; the others go on |
| Rows and row text per call | 20,000 rows over all kinds and 3 MiB of row text; a sixteenth of each is kept for every walked kind, and rows take the rest as they are found | `section_rows` (rows) or `budget_row_bytes` (text) for the kind whose row did not fit; a kind with no further row is unaffected |

A kind whose roots were all walked before a shared budget ran out stays complete. A kind keeps an earlier walk cause; a walk cause, the budget included, outranks a cause from reading a file.

### The operator root

`root` is one absolute directory an operator names for `java`, `native`, `python` or `node`, read in place of that action's machine roots. `sweep` reads no `root`. The text is judged first, without touching the disk, then the leg checks the directory; a root that fails either is a `constrained` answer with zero rows and exactly one cause, and nothing else is walked in its place.

| Cause | When |
|---|---|
| `root_invalid` | Not an absolute path (Linux and macOS: it must start with `/`; Windows: a drive path such as `C:\Apps` or `C:/Apps`), longer than 4,096 bytes, holding a control byte, an empty, `.` or `..` component or a doubled separator, or naming the whole filesystem (`/` or a drive root). One trailing separator is dropped. Nothing is resolved, so no spelling hides a path |
| `root_refused` | On or below a network mount of the run-start mount table; a path under `/proc`, `/sys` or `/dev`; a filesystem the leg refuses (network, FUSE, pseudo). On Windows a UNC, device or reserved-name spelling, or a drive that is not a fixed disk |
| `root_link` | A link (on Windows, a reparse point) at any path component |
| `root_not_found` | The path does not exist |
| `root_not_directory` | The path is a file |
| `root_unreadable` | The directory could not be opened or read (permission, I/O, busy, changed) |

The token rides the status row as `<os>:components:<cause>`. A root that is read is the one root of its action, at depth 0, under that action's own rules, depth, row caps and pruned trees; the application folder of a row is the first path component below it.

- **The read stays on the root's own filesystem.** No name of a mount below the root is listed and the answer is `constrained` with `other_device`, and each such directory is a `gap|<path>|other_device` row. A mount that the run-start mount table names is refused by path before it is opened: a network mount is counted as `network_fs_skipped`, a local one is `other_device`. A mount that is not in the table (made after the table was read) is opened and its device number read, and when that differs from the root's device the directory is refused before one name of it is listed: it is opened, never listed or read, and nothing under it is reported. On Windows a mount point or junction is a reparse point: it is counted as `link_skipped` and not entered.
- **No new tier and no gate (owner ruling 2026-12-14).** The rows a root returns are what the action returns over its machine roots (names, versions, paths, sizes and times of component files, never content), under the action's read tier. The root itself reaches any directory the agent can read that an operator with `Inventory` read and dispatch rights names, per-user install locations included. The answer also tells the caller about the paths it names: a `gap|<path>|<cause>` row names a directory below the root that could not be read, and `root_not_found`, `root_not_directory` and `root_unreadable` show whether a path exists, is a directory and can be read by the agent. A link, a network mount, a non-fixed drive and a system pseudo-filesystem path are refused as above. Putting `root` behind a gate or the rows in the Forensics tier is a security decision.
- **Windows `python` and `node` answer `windows:planned` and read no `root`.**
- **A Windows directory call that does not return is not interrupted** (#8498). The 43 second deadline is checked between calls, so one call that hangs in the kernel can outlast the slice there.

### Slices and the cursor

One call is one slice of a pass. A slice is 45 seconds: the walk's own deadline is 43 seconds and the last 2 seconds are left for building the answer. A read that does not fit one slice is carried to the next with the `cursor` parameter, and it does not matter which action it was.

- **A slice ends at its position, not at a cause.** When the 43 seconds or the 2,000,000-entry budget ends the walk with work left, the answer carries the position as a `cursor|<token>` row and every kind with work left reports `slice_end`; a slice the device's load ends reports `device_busy` in its place, with the same rows, coverage row and cursor. The status of the call is `constrained` while the pass goes on. Pass the token back as `cursor` on the next call, with the same action, kinds, root and nothing else changed. The last slice reports the pass: a kind keeps the first cause recorded over all the slices.
- **A pass that cannot go on says so.** It ends with no cursor row and each kind with work left reports its own cause, or `budget_time` when it has none: `stalled` (a slice that moved nothing is not retried; start the pass again later), `unstable` (a directory was replaced on every slice until the restart bound was spent) and `unissuable` (the position cannot be written to a token: names that long at that depth do not fit in 65,408 bytes).
- **A refused cursor reads nothing.** A token is believed only if its MAC verifies under a key drawn once for the agent process, never stored or logged, and the token was issued for this very plan (OS, action, kinds, roots or operator root, the refused mount lists and the limits that change a verdict: depth, rows, row bytes, directory size). A token that is not ours, was issued by another process (an agent restart ends every cursor), is for another plan or is damaged answers `bad_cursor`. A token that is not ours, is for another action, kinds, operator root or limits, or is damaged is refused before the slot, the device load reading, the mount table and every filesystem call. One whose plan differs only by what the disk made of it between two slices (the mount lists, or the roots the leg kept) is refused after the mount table was read and the roots checked, and before any listing or file open under the walk. Start the read again without a cursor. The server keeps no cursor value in the execution record.
- **One walk at a time.** The plugin has one slot, tried and never waited on. A call that finds it taken answers `walk_in_progress` at once (the device is not read), whichever action holds it. A call made while the device is busy answers `device_busy`. Both are one status row, `constrained`, with no rows and no cursor: the call searched nothing, and repeating it with the same cursor is right. Both are answered before the targets are planned, so neither reads the mount table or opens a root. A slice the device's load ended after it began is not a refusal: it keeps its rows and answers `device_busy` beside them, with the coverage row and a cursor.
- **The device check.** Before a slice the plugin reads the device load with the file search's four signals (processor, disk response, memory, and battery when on battery power), with hysteresis; a first reading without a rate is a baseline and one second is waited for a second. During a slice a pacer waits before every listing and every file open, backs off after a slow listing, and when three readings two seconds apart in a row find the device busy the slice ends there with its rows, its position and its cursor, and says `device_busy` as the cause.
- **A pass is not a snapshot.** The `coverage` row says `complete` only of a finished pass in which every kind was complete and no place was unread, in this slice or any before it (`prior_gaps`). A pass of several slices says `consistency=not_a_snapshot`: a file changed between two slices can be missed or listed twice.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Inventory.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[components.execute]
  EX --> LIN[Linux leg<br/>link-free walk of the machine roots, archive directory reads]
  EX --> MAC[macOS leg<br/>link-free walk of the machine roots, archive directory reads]
  EX --> WIN[Windows leg<br/>no-reparse walk of Program Files, archive directory reads, PE version reads]
  LIN & MAC & WIN --> ROWS[status row + comp rows + typed result status] --> RS[(ResponseStore)] --> API[REST /api/responses]
```

### What you can decide with it

| Question | Linux | macOS | Windows |
|---|---|---|---|
| Which Java archives are installed under the application trees, at what version? | One row per `.jar`, `.war` or `.ear` under `/opt`, `/usr/share/java`, `/usr/lib/jvm`, `/usr/local/lib`, `/usr/local/share` and `/usr/share/maven` | One row per archive under `/Applications`, `/Library/Java`, `/usr/local` and `/opt/homebrew` | One row per archive under `Program Files` and `Program Files (x86)` on fixed drives |
| Which libraries ride inside an application archive? | One row per nested library, with the path `<archive>!<entry>` and the application folder it belongs to | The same | The same |
| Can this list be trusted as complete? | Yes only when the status is `supported` and no token names something passed over (`root_link_skipped`, `link_skipped`, `network_fs_skipped`, `package_tree_skipped`), which a `supported` answer carries; `constrained` names its one cause | The same | The same |
| What is installed under one directory, such as a per-user install or a custom prefix? | The action with `root` set to that directory (`java`, `native`, `python` or `node`); a root on a network mount or under a link is refused with one cause | The same | The same, on a fixed drive; `python` and `node` answer `windows:planned` |
| Which versioned shared libraries ship inside applications? (`native`) | One row per `.so` or `.so.<version>` under `/opt` and `/usr/local/lib`; `/usr/lib` and the package manager's other trees are not read | One row per `.dylib` under `/Applications`, `/usr/local` and `/opt/homebrew`; the Homebrew Cellar trees are not entered and are named by `package_tree_skipped` | One row per `.dll` under `Program Files` and `Program Files (x86)`, versioned from the file's fixed file version; `WindowsApps` is not entered and is named by `package_tree_skipped` |
| Which Python distributions are installed outside the package manager? (`python`) | One row per distribution under the `python3` and `python3.<digits>` directories of `/usr/local/lib` and under `/opt`; `/usr/lib` is not read | One row per distribution under the framework's `Versions` and the `python3.<digits>` directories of `/opt/homebrew/lib` and `/usr/local/lib` | Not read yet: the leg answers `windows:planned` |
| Which Node packages sit in the machine-wide `node_modules` locations? (`node`) | One row per package under `/usr/lib/node_modules`, `/usr/local/lib/node_modules` and `/opt`, nested ones down to 8 levels of `node_modules` | One row per package under `/opt/homebrew/lib/node_modules`, `/usr/local/lib/node_modules` and `/Applications` | Not read yet: the leg answers `windows:planned` |

What a result proves. `supported` means the scan finished: no bound was reached and every directory and archive it opened was read in full. What it passed over on purpose (a link, a network mount, a package-owned tree) is named by an informational token on the status row, never silent. It does not mean nothing is installed outside the roots above, or in a per-user location. `constrained` means the pass is not finished (a slice ended with work left and carries a cursor) or a bound was reached or something could not be read in full, so the list may be incomplete; the rows already read are still returned, and a candidate still being read when a slice's deadline passes gives no row and is offered again by the next slice. A row whose version no source gives is listed with `version_source` `unreadable`; that is a gap in one row and does not make the scan constrained.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `native` | ✅ supported · rung 1 · bounded read-only walk of the Program Files and Program Files (x86) directories for .dll files, at most 5,000 rows; every directory and file opened relative to its volume root with no reparse point followed at any path component (NtCreateFile, OBJ_DONT_REPARSE); the PE fixed file version read in-process within fixed bounds; WindowsApps under each root excluded and counted | ✅ supported · rung 1 · bounded read-only walk of /Applications, /usr/local and /opt/homebrew for .dylib files, at most 5,000 rows; no link followed at any path component; the Mach-O header, load commands and LC_ID_DYLIB (thin, fat or fat64) read in-process within fixed bounds; /usr/local/Cellar and /opt/homebrew/Cellar excluded and counted; network mounts skipped via getmntinfo_r_np | ✅ supported · rung 1 · bounded read-only walk of /opt and /usr/local/lib for .so and .so.<version> files, at most 5,000 rows; no link followed at any path component; the ELF program headers, dynamic section and SONAME read in-process within fixed bounds; network mounts skipped via /proc/<pid>/mountinfo |
| `node` | 🟡 planned · rung 1 · bounded walk of the Node install roots with the same package.json reads | ✅ supported · rung 1 · bounded read-only walk of /opt/homebrew/lib/node_modules, /usr/local/lib/node_modules and /Applications for the package.json of each package under node_modules, at most 64 KiB read in-process; a package's own source tree is not listed; no link followed at any path component; network mounts skipped via getmntinfo_r_np | ✅ supported · rung 1 · bounded read-only walk of /usr/lib/node_modules, /usr/local/lib/node_modules and /opt for the package.json of each package under node_modules, at most 64 KiB read in-process; a package's own source tree is not listed; no link followed at any path component; network mounts skipped via /proc/<pid>/mountinfo |
| `python` | 🟡 planned · rung 1 · bounded walk of the Python install roots with the same metadata reads | ✅ supported · rung 1 · bounded read-only walk of /Library/Frameworks/Python.framework/Versions and of the python3.<digits> directories under /opt/homebrew/lib and /usr/local/lib for METADATA, PKG-INFO and .egg-info files, the first 16 KiB of each read in-process; package source trees inside site-packages are not listed; no link followed at any path component; network mounts skipped via getmntinfo_r_np | ✅ supported · rung 1 · bounded read-only walk of the python3 and python3.<digits> directories under /usr/local/lib and of /opt for METADATA, PKG-INFO and .egg-info files, the first 16 KiB of each read in-process; package source trees inside site-packages are not listed; no link followed at any path component; network mounts skipped via /proc/<pid>/mountinfo |
| `scan` | ✅ supported · rung 1 · bounded read-only walk of the Program Files and Program Files (x86) directories (the shell's known-folder paths, fixed drives only); every directory and file opened relative to its volume root with no reparse point followed at any path component (NtCreateFile, OBJ_DONT_REPARSE); archive central directory, pom.properties and MANIFEST.MF read in-process; WindowsApps under each root excluded and counted | ✅ supported · rung 1 · bounded read-only walk of /Applications, /Library/Java, /usr/local and /opt/homebrew; no link followed at any path component; archive central directory, pom.properties and MANIFEST.MF read in-process; network mounts skipped via getmntinfo_r_np | ✅ supported · rung 1 · bounded read-only walk of /opt, /usr/share/java, /usr/lib/jvm, /usr/local/lib, /usr/local/share and /usr/share/maven; no link followed at any path component; archive central directory, pom.properties and MANIFEST.MF read in-process; network mounts skipped via /proc/<pid>/mountinfo |
| `sweep` | ✅ supported · rung 1 · one bounded read-only walk of the Program Files and Program Files (x86) directories for Java archives and .dll files, each directory listed once, every file read in-process as scan and native read it; no reparse point followed at any path component (NtCreateFile, OBJ_DONT_REPARSE); WindowsApps under each root excluded and counted | ✅ supported · rung 1 · one bounded read-only walk of the roots of scan, python, node and native, each directory listed once, every file read in-process as that action reads it; no link followed at any path component; network mounts skipped via getmntinfo_r_np | ✅ supported · rung 1 · one bounded read-only walk of the roots of scan, python, node and native, each directory listed once, every file read in-process as that action reads it; no link followed at any path component; network mounts skipped via /proc/<pid>/mountinfo |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`native` / Windows** — measured on one host (Windows 11 build 26200, elevated administrator session), where a system directory whose access list excludes Administrators was refused and the walk returned exactly 5,000 rows, the row limit, so the action answered constrained; libraries inside applications only; machine roots only; on by default; the kill switch with action=native switches it off; a reparse point is counted and never read; any budget, unreadable directory or changed file answers constrained
- **`native` / macOS** — versioned dynamic libraries inside applications only: extension-less framework binaries are not read; machine roots only; on by default; the kill switch with action=native switches it off; any budget, unreadable directory or changed file answers constrained
- **`native` / Linux** — versioned shared libraries inside applications only: package-owned trees (/usr/lib and friends) are not walked; machine roots only; on by default; the kill switch with action=native switches it off; any budget, unreadable directory or changed file answers constrained
- **`node` / Windows** — not read yet: one unsupported status row, windows:planned
- **`node` / macOS** — Node packages under those roots only; machine roots only (per-user installs are not read); a package.json that is too large or not a JSON object is a row with an unreadable version; any budget, unreadable directory or changed file answers constrained
- **`node` / Linux** — Node packages under those roots only; machine roots only (per-user installs are not read); a package.json that is too large or not a JSON object is a row with an unreadable version; any budget, unreadable directory or changed file answers constrained
- **`python` / Windows** — not read yet: one unsupported status row, windows:planned
- **`python` / macOS** — Python distributions in those library directories only; machine roots only (per-user installs are not read); any budget, unreadable directory or changed file answers constrained
- **`python` / Linux** — Python distributions installed outside the package manager only (/usr/lib is not walked); machine roots only (per-user installs are not read); any budget, unreadable directory or changed file answers constrained
- **`scan` / Windows** — measured on one host (Windows 11 build 26200, elevated administrator session), where a system directory whose access list excludes Administrators was refused and the action answered constrained (dir_unreadable); Java archives only; machine roots only (per-user installs are not read); a reparse point is counted and never read; any budget, unreadable directory or unenumerable archive answers constrained
- **`scan` / macOS** — Java archives only; machine roots only (per-user installs are not read); any budget, unreadable directory or unenumerable archive answers constrained
- **`scan` / Linux** — Java archives only; machine roots only (per-user installs are not read); any budget, unreadable directory or unenumerable archive answers constrained
- **`sweep` / Windows** — Java archives and native libraries only: python and node answer a planned status row; one 45 second and 400,000 directory entry budget for both, at most 20,000 rows and 3 MiB of row text; machine roots only; not for operators: the server refuses their dispatch; any budget, unreadable directory or changed file answers constrained
- **`sweep` / macOS** — one 45 second and 400,000 directory entry budget for all kinds, at most 20,000 rows and 3 MiB of row text; machine roots only; not for operators: the server refuses their dispatch; any budget, unreadable directory or changed file answers constrained
- **`sweep` / Linux** — one 45 second and 400,000 directory entry budget for all kinds, at most 20,000 rows and 3 MiB of row text; machine roots only; not for operators: the server refuses their dispatch; any budget, unreadable directory or changed file answers constrained
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service, LocalSystem today (`#1442`; the intended identity is `NT SERVICE\YuzuAgent`, `docs/agent-privilege-model.md`) | None: the walker runs as LocalSystem, a far wider reach than `Users`, which is why no reparse point is ever followed (a junction planted by a non-administrator would otherwise be read with that reach). Under the intended `NT SERVICE\YuzuAgent` account, `Program Files` and `Program Files (x86)` are readable by `Users` by default (inferred, not measured as either account) and an application directory with a tighter ACL may not be (`WindowsApps` is never entered) | Measured once: one host, Windows 11 build 26200, an elevated administrator session (`docs/samples/windows.txt`); nothing was measured as `NT SERVICE\YuzuAgent` or as a standard user | A directory that cannot be listed records `windows:components:dir_unreadable` and the answer is `constrained`; a Program Files location the shell cannot name, a path that is not a walkable directory, or a drive whose type cannot be told walks nothing and records `windows:components:mount_table_unreadable`; `python` and `node` have no Windows leg yet and answer `status\|<action>\|unsupported\|windows:planned`, result `UNAVAILABLE` |
| macOS | agent daemon (root under the shipped LaunchDaemon today, `docs/agent-privilege-model.md`) | None expected: application trees under `/Applications`, `/Library/Java`, `/usr/local` and `/opt/homebrew` are normally world-readable (inferred, not measured as the agent account); the mount table read (`getmntinfo_r_np`) needs no grant | See the sample below if one is present for this leg; otherwise not measured | A directory that cannot be listed records `macos:components:dir_unreadable` and the answer is `constrained`; an archive that cannot be read in full records `macos:components:archive_unenumerated` |
| Linux | agent daemon, dedicated unprivileged account (`yuzu-agent` on the packaged unit), never root by design (`docs/agent-privilege-model.md`) | None expected: the roots under `/opt` and `/usr` are normally world-readable (inferred, not measured as the packaged account); `/proc/<pid>/mountinfo` (the agent's own pid) is world-readable; the packaged unit also holds ambient `CAP_DAC_READ_SEARCH`, which makes `dir_unreadable` rarely reachable there | See the sample below if one is present for this leg; otherwise not measured | A directory that cannot be listed records `linux:components:dir_unreadable` and the answer is `constrained`; an unreadable mount table walks nothing and records `linux:components:mount_table_unreadable` |

The figures that follow are those of one slice of one on-demand action; `sweep` holds one 43 second, 2,000,000-entry budget for all kinds in a slice (see "The `sweep` action").

No external binaries, no subprocesses, no network use: the plugin lists directories and reads file bytes only. Every directory and file is reached with no link followed at any path component (one component at a time from `/` on Linux and macOS; on Windows a directory one hop at a time from the volume root and a file in one kernel name resolution relative to it, each refusing any reparse point). One slice is bounded to 2,000,000 directory entries, 43 seconds of walking in a 45 second slice (checked before every listing and before each candidate file is opened; a file already open is read to its per-file caps, and `sweep` and `native` also check before each read; a single blocked read is not interrupted), 8 MiB of row text, 32 directory levels (`python`: 8; `node`: 32, inside which its own rule allows 8 levels of `node_modules`), 50,000 names a page of a directory listing, 3,000 rows per application folder under each root and 20,000 rows in all (`native`: 5,000). `python` reads the first 16 KiB of a metadata file and `node` at most 64 KiB + 1 byte of a `package.json`, one read each. Per archive, the central directory is read up to 16 MiB, each entry name up to 1,024 bytes, and the `pom.properties` and `MANIFEST.MF` entries up to 64 KiB compressed and 64 KiB inflated. Per shared library (`native`), the shared readers' bounds apply: at most 128 ELF program headers, 4,096 dynamic entries, a 255-byte SONAME or install name kept, and for a Mach-O file at most 16 fat slices and 1,024 load commands in 512 KiB; for a PE file (`.dll`) at most 96 sections, 4,096 resource directory entries, 256 KiB of version data and 512 version nodes (the fixed file version is the one value read); a count or size past one of those makes that file `unreadable`, never a partial answer. No privilege beyond reading the files is needed, and `native` reads only the header, never the whole library.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

The generated block above is built from the instruction definitions, which declare `root` and `cursor` for `java`, `native`, `python` and `node` (see "The operator root" and "Slices and the cursor"). `sweep` has no definition and takes `kinds` and `cursor`, described under "The `sweep` action".

### Outputs

Every row is pipe-delimited. The first row is always `status|<action>|<level>|<tokens>` (`status|<action>|...`, for example `status|java|...` for `java`) (`level` is `supported`, `constrained` or `unsupported`; `tokens` is comma-joined cause tokens, or `-`). Component rows follow as `comp|java|<name>|<version>|<version_source>|<path>|<size>|<mtime>|<anchor_app>`, one per archive and one per nested library, or `comp|native|...` with the same columns, one per shared library (`version_source` is then `filename`, `elf`, `macho`, `pe` or `unreadable`), `comp|python|...` one per distribution (`version_source` `metadata`, `filename` or `unreadable`) or `comp|node|...` one per package (`version_source` `package_json` or `unreadable`); the first field is `row_kind` (`status` or `comp`) and is the first column below, and on a status row the next columns carry the action name, the level and the tokens. `version` is empty when `version_source` is `unreadable`. `supported` with zero component rows and no informational token means none was found at the roots; `constrained` means the list may be incomplete. Rows are written at both levels.

Every call is one slice of a pass, so the component rows are followed by the rows of the pass:

- `gap|<path>|<cause>`, one for each place the slice could not read: `<path>` is scrubbed as a `comp` path is, and `<cause>` is one of `depth`, `dir_unreadable`, `dir_truncated`, `other_device`, `memory_cap`, `permission_denied`, `dataless`, `private_namespace`, `name_too_long` or `reparse_unknown`. A gap names a place that was not searched, so a missing component under it is not proof of absence.
- `gaps_dropped|<n>`, only when the slice had more than 1,000 places to list: the count past the list.
- `coverage|<complete|partial>|slices=<n>|prior_gaps=<n>|consistency=<single_pass|not_a_snapshot>`, always one: `complete` only for a finished pass whose kinds were all complete and in which no place was unread in this slice or an earlier one (`prior_gaps` counts the earlier ones); `slices` counts the slices of the pass so far.
- `cursor|<token>`, only while work remains: the value of the `cursor` parameter of the next call. It is a sealed token that carries nothing an operator should read, and it is not kept in the execution record.

A call refused for `walk_in_progress`, `device_busy` or `bad_cursor` writes its status row alone (a slice the device's load ended after it began is answered with its rows, see "One walk at a time").

`sweep` writes the same rows in another order: first `status|sweep|<level>|<tokens>`, then one status row for each requested kind, named by that kind's action (`java`, `python`, `node`, `native`) and meaning what that action's own status row means, then the `comp` rows, kind by kind, then the pass rows above. It can write up to 3 MiB of row text besides its status and pass rows.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.components.native` — `row_kind|kind|name|version|version_source|path|size|mtime|anchor_app`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `comp` | macOS, Linux, Windows | `comp` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), comp (one per shared library found). |
| `kind` | string | - | macOS, Linux, Windows | `native` | Component kind. Values: native. Status rows: the action name (native). |
| `name` | string | - | macOS, Linux, Windows | `libssl` | Library name: the SONAME (Linux) or install-name leaf (macOS) without its .so or .dylib suffix and version, or the file name's equivalent when the library declares none (libssl.so.3 reads libssl); on Windows the file name without .dll. A name with bytes outside printable ASCII is kept with those bytes shown as ?; pipes, backslashes and line breaks are escaped or flattened on the wire. Status rows: the level (supported, constrained or unsupported). |
| `version` | string | - | macOS, Linux, Windows | `3.0.13` | Linux: the version in the file name (libssl.so.3.0.13 reads 3.0.13), else the SONAME suffix. macOS: the Mach-O current_version when it is not 0.0.0, else the version in the file name (libfoo.1.2.dylib reads 1.2). Windows: the fixed file version of the PE version resource (10.0.26100.1), unless it is 0.0.0.0. Empty when none gives one. Status rows: the comma-joined cause tokens, or -. |
| `version_source` | string | `filename` `elf` `macho` `pe` `unreadable` | macOS, Linux, Windows | `filename` | Where the version came from. Values: filename, elf (the SONAME, Linux), macho (current_version, macOS), pe (the fixed file version, Windows), unreadable (no source gave a version, or the header could not be read inside the fixed bounds; the row is still listed and the scan is not made incomplete by it). |
| `path` | string | - | macOS, Linux, Windows | `/opt/app/lib/libssl.so.3.0.13` | Absolute path of the library file. On Windows the separators are / (C:/Program Files/app/lib/app.dll). A NUL, another control character or a byte outside valid UTF-8 in a folder or file name is shown as ?. |
| `size` | int64 | - | macOS, Linux, Windows | `3086784` | Size of the library file in bytes. |
| `mtime` | int64 | - | macOS, Linux, Windows | `1700000000` | Modification time of the library file as Unix seconds. |
| `anchor_app` | string | - | macOS, Linux, Windows | `app` | First path component below the scanned root: the application folder the library sits under (the file name itself when it sits directly in a root). A NUL, another control character or a byte outside valid UTF-8 in the name is shown as ?. |

**`crossplatform.components.node` — `row_kind|kind|name|version|version_source|path|size|mtime|anchor_app`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `comp` | macOS, Linux | `comp` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), comp (one per package found). |
| `kind` | string | - | macOS, Linux | `node` | Component kind. Values: node. Status rows: the action name (node). |
| `name` | string | - | macOS, Linux | `express` | Package name from its package.json, else the directory name (scoped packages keep their @scope/). A name with bytes outside printable ASCII is kept with those bytes shown as ?; pipes, backslashes and line breaks are escaped or flattened on the wire. Status rows: the level (supported, constrained or unsupported). |
| `version` | string | - | macOS, Linux | `4.19.2` | The version field of its package.json. Empty when none gives one. Status rows: the comma-joined cause tokens, or -. |
| `version_source` | string | `package_json` `unreadable` | macOS, Linux | `package_json` | Where the version came from. Values: package_json (the file was read and parsed; the version may still be empty when it declares none), unreadable (the file could not be read in full, is not a JSON object or nests too deep; the row is still listed, named from the directory, and the scan is not made incomplete by it). |
| `path` | string | - | macOS, Linux | `/usr/local/lib/node_modules/express/package.json` | Absolute path of the package.json. A NUL, another control character or a byte outside valid UTF-8 in a folder or file name is shown as ?. |
| `size` | int64 | - | macOS, Linux | `1800` | Size of the package.json in bytes. |
| `mtime` | int64 | - | macOS, Linux | `1700000000` | Modification time of the package.json as Unix seconds. |
| `anchor_app` | string | - | macOS, Linux | `express` | First path component below the scanned root: the application folder the package.json sits under (the folder name itself when it sits directly in a root). A NUL, another control character or a byte outside valid UTF-8 in the name is shown as ?. |

**`crossplatform.components.python` — `row_kind|kind|name|version|version_source|path|size|mtime|anchor_app`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `comp` | macOS, Linux | `comp` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), comp (one per distribution found). |
| `kind` | string | - | macOS, Linux | `python` | Component kind. Values: python. Status rows: the action name (python). |
| `name` | string | - | macOS, Linux | `requests` | Distribution name from its metadata (Name: of a METADATA or PKG-INFO), else the name in the .dist-info or .egg-info directory name, else that directory or file name itself. A name with bytes outside printable ASCII is kept with those bytes shown as ?; pipes, backslashes and line breaks are escaped or flattened on the wire. Status rows: the level (supported, constrained or unsupported). |
| `version` | string | - | macOS, Linux | `2.31.0` | The Version: of its metadata, else the version in the .dist-info or .egg-info directory name (requests-2.31.0.dist-info reads 2.31.0). Empty when none gives one. Status rows: the comma-joined cause tokens, or -. |
| `version_source` | string | `metadata` `filename` `unreadable` | macOS, Linux | `metadata` | Where the version came from. Values: metadata (the Version: header), filename (the directory name carried it), unreadable (neither gave a version; the row is still listed and the scan is not made incomplete by it). |
| `path` | string | - | macOS, Linux | `/usr/local/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA` | Absolute path of the distribution metadata file. A NUL, another control character or a byte outside valid UTF-8 in a folder or file name is shown as ?. |
| `size` | int64 | - | macOS, Linux | `6300` | Size of the distribution metadata file in bytes. |
| `mtime` | int64 | - | macOS, Linux | `1700000000` | Modification time of the distribution metadata file as Unix seconds. |
| `anchor_app` | string | - | macOS, Linux | `site-packages` | First path component below the scanned root: the application folder the distribution metadata file sits under (the folder name itself when it sits directly in a root). A NUL, another control character or a byte outside valid UTF-8 in the name is shown as ?. |

**`crossplatform.components.scan` — `row_kind|kind|name|version|version_source|path|size|mtime|anchor_app`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `comp` | macOS, Linux, Windows | `comp` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), comp (one per archive or nested library found). |
| `kind` | string | - | macOS, Linux, Windows | `java` | Component kind. Values: java. Status rows: the action name (scan). |
| `name` | string | - | macOS, Linux, Windows | `log4j-core` | Artifact name taken from the file name, without the version and extension (log4j-core-2.17.1.jar reads log4j-core). A name with bytes outside printable ASCII is kept with those bytes shown as ?; pipes, backslashes and line breaks are escaped or flattened on the wire. Status rows: the level (supported, constrained or unsupported). |
| `version` | string | - | macOS, Linux, Windows | `2.17.1` | Version from the file name, corrected by the archive's pom.properties or MANIFEST.MF only when the file name carries that version; when the name gives none, from pom.properties, else MANIFEST.MF; empty when none gives one. Nested libraries take it from the entry name only. A pre-release or build qualifier (rc, beta, M1, snapshot, a build number) stays in it. Status rows: the comma-joined cause tokens, or -. |
| `version_source` | string | `filename` `pom` `manifest` `unreadable` | macOS, Linux, Windows | `filename` | Where the version came from. Values: filename, pom, manifest, unreadable (no source gave a version; the row is still listed and the scan is not made incomplete by it). |
| `path` | string | - | macOS, Linux, Windows | `/opt/app/lib/app.war!WEB-INF/lib/log4j-core-2.17.1.jar` | Absolute path of the archive; a nested library is <archive path>!<entry name>. On Windows the separators are / (C:/Program Files/app/lib/app.war). A NUL, another control character or a byte outside valid UTF-8 in a folder, file or entry name is shown as ?. |
| `size` | int64 | - | macOS, Linux, Windows | `1789769` | Size in bytes: the archive file size, or the nested entry's uncompressed size. |
| `mtime` | int64 | - | macOS, Linux, Windows | `1700000000` | Modification time of the archive file as Unix seconds; a nested library carries its archive's. |
| `anchor_app` | string | - | macOS, Linux, Windows | `app` | First path component below the scanned root: the application folder the archive sits under (the file name itself when it sits directly in a root). A NUL, another control character or a byte outside valid UTF-8 in the name is shown as ?. |
<!-- END GENERATED -->

### Result status

Every read sets a typed result status; a degraded read is `CONSTRAINED`, never an empty `OK`.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | full | (empty) | The pass finished (one slice, or the last of several) with no bound reached and every directory and archive it opened read in full, populated or empty. Informational tokens may still ride the status row without changing the level: `<os>:components:root_link_skipped` (a root was dropped for a link), `<os>:components:link_skipped` (a link inside a tree was not entered or listed; no link is followed; on Windows, a reparse point of any kind), `<os>:components:network_fs_skipped` (a root or a directory inside the tree sat on a network mount and was passed over; on Windows, a root on a UNC path or on a drive that is not a fixed local disk was dropped) `<os>:components:version_unreadable` (at least one row has `version_source` `unreadable`; a `python` row whose version came from its directory name (`filename`), and a `node` package.json that declares no version, which gives an empty version with source `package_json`, are not counted) and `<os>:components:package_tree_skipped` (a package-owned tree was not entered: `WindowsApps` on Windows for both actions, the Homebrew Cellar on macOS for `native` only). For `sweep`: the `sweep` row is `supported` and every requested kind that has a leg is complete |
| `CONSTRAINED` | partial | `<os>:components:mount_table_unreadable` / `<os>:components:budget_entries` / `<os>:components:budget_time` / `<os>:components:section_rows` / `<os>:components:anchor_rows` / `<os>:components:depth` / `<os>:components:dir_unreadable` / `<os>:components:dir_truncated` / `<os>:components:other_device` / `<os>:components:memory_cap` / `<os>:components:budget_row_bytes` / `<os>:components:dir_changed` / `<os>:components:slice_end` / `<os>:components:walk_in_progress` / `<os>:components:device_busy` / `<os>:components:bad_cursor` / `<os>:components:root_invalid` / `<os>:components:root_refused` / `<os>:components:root_link` / `<os>:components:root_not_found` / `<os>:components:root_not_directory` / `<os>:components:root_unreadable` / `<os>:components:archive_unenumerated` / `<os>:components:archive_changed` / `<os>:components:internal_error` | The pass is not finished (`slice_end`, or `device_busy` beside a cursor row when the device's load ended the slice), or a bound was reached (`budget_time` for a pass that was given up, `section_rows`, `anchor_rows`, `depth`, `budget_row_bytes`), a directory could not be listed (`dir_unreadable`), was cut at its entry cap (`dir_truncated`), was too large for the walk's memory bound (`memory_cap`), was replaced while it was read (`dir_changed`) or lies on another device than an operator root (`other_device`), the call was refused before it searched anything (`walk_in_progress`, `device_busy`, `bad_cursor`) or an operator root was refused (`root_*`, see "The operator root"), an archive could not be enumerated (`archive_unenumerated`: it could not be opened or read, is not a ZIP archive or is cut short, uses ZIP64, has a directory over 16 MiB, an entry name over 1,024 bytes, an encrypted entry or a corrupt record) or changed while it was read (`archive_changed`), or the mount table could not be read so nothing was walked (`mount_table_unreadable`; on Windows, where there is no mount table, a Program Files location could not be named or is not a walkable directory, or a drive's type could not be told). `os` is `linux`, `macos` or `windows`. The first cause recorded is the one reported. `internal_error` (`linux:components:internal_error`, `macos:components:internal_error`, `windows:components:internal_error`) is the catch-all for an unexpected failure and the command fails. For `sweep`: at least one requested kind has a leg and the `sweep` row or such a kind's row is `constrained` (the provenance carries their tokens), or the catch-all answered |
| `UNAVAILABLE` | unknown | `windows:planned` / `macos:planned` / `linux:planned` | Only the Windows leg of `python` and `node` is declared planned today (the other two tokens are the shared reporter's and are not emitted by a shipped leg): the action answers `status\|<action>\|unsupported\|windows:planned` and nothing else. For `sweep`: no requested kind has a leg (on Windows, `kinds` naming only `python` and `node`); the `sweep` status row precedes the planned rows |

`sweep` carries several status rows and one typed result. Its own row is `constrained` only when the slice ended with work left (`slice_end`, or `device_busy` when the device's load ended it), the pass was given up (`budget_time`) or the root list could not be established (`mount_table_unreadable`: nothing is walked, and every requested kind that has a leg answers the same); a cause that belongs to one kind is on that kind's row. The typed result is `OK` and full when the `sweep` row is `supported` and every requested kind that has a leg is complete; `UNAVAILABLE` and unknown, with the planned token, when no requested kind has a leg on this OS (on Windows, `kinds` naming only `python` and `node`); otherwise `CONSTRAINED` and partial, with the tokens of the constrained rows. The catch-all answers one `status|sweep|constrained|<os>:components:internal_error` row and the command fails.

### What to do about a token

A `constrained` answer names one cause (the first recorded); the informational tokens ride a `supported` answer only.

| Token | Terminal or retryable | Action |
|---|---|---|
| `slice_end` | Not an end: the pass goes on | The slice ended at its position with work left. Call again with the token of the `cursor` row as `cursor`; the kind is complete only when a slice reports it so |
| `budget_entries`, `budget_time` | The slice's own bounds | The 2,000,000-entry budget and the 43 second deadline end a slice, not the pass, and the answer carries a cursor; `budget_time` is also what a kind reports when the pass was given up with work left (`stalled`, `unstable` or `unissuable`, see "Slices and the cursor"): run the read again later, off-peak. Archives not yet read give no rows |
| `section_rows`, `anchor_rows`, `depth`, `dir_truncated` | Terminal | A row, depth or listing cap was reached; rows past it are not listed |
| `budget_row_bytes` | Terminal for that kind | The text of the rows the kind holds reached its byte bound (8 MiB for an on-demand action, the kind's share of 3 MiB for `sweep`): the kind takes no more rows |
| `memory_cap` | Terminal for that directory | A listing was too large for the 48 MiB the walk holds and was not entered; nothing under it is listed |
| `other_device` | Terminal for that directory | A directory on another filesystem than the operator root was refused and none of its names was listed (see "The operator root"); read it with a `root` of its own |
| `dir_changed` | Retryable | A directory was replaced while it was read or between two slices; some rows can repeat. Run the read again |
| `walk_in_progress`, `device_busy` | Retryable | The call searched nothing: another walk holds the plugin, or the device is busy. Repeat it later with the same `cursor`. `device_busy` also ends a slice the device's load cut short; that answer carries its rows and a `cursor` row, and the next call, with that cursor, goes on from there |
| `bad_cursor` | Retryable without the cursor | The token is not one this agent process issued for this very read (another action, kinds, root or limits, an agent restart, a change in the mounts or roots between two slices, or damage): start the read again with no `cursor` |
| `root_invalid`, `root_refused`, `root_link`, `root_not_found`, `root_not_directory` | Terminal until the root changes | The operator root was not read and nothing else was: see the table under "The operator root" |
| `root_unreadable` | Retryable after a permission fix | The operator root is a directory the agent could not open or read in full |
| `dir_unreadable` | Retryable after a permission fix | Check what the agent account may read (the packaged Linux unit holds `CAP_DAC_READ_SEARCH`, which makes this rare there). On Windows a root that cannot be listed, a root or directory that is itself a reparse point, a directory the service account cannot list, and a directory that holds an entry whose name has an unpaired surrogate answer it too |
| `archive_unenumerated` | Terminal for that archive | Its nested libraries are unknown; inspect the archive by hand |
| `archive_changed` | Retryable | The archive was replaced while it was read; run again |
| `mount_table_unreadable` | Retryable | Nothing was walked; check the agent can read its mount table (on Windows: the shell could not name the Program Files directories, a name it returned is not a walkable directory, or a drive's type could not be told) |
| `internal_error` | Retry once, then report | The command failed; the status row is the only output |
| `root_link_skipped`, `link_skipped`, `network_fs_skipped`, `version_unreadable` | Informational | The scan finished; a skipped link or network location is not in the list. On Windows a file stored behind a reparse point (a cloud placeholder, a file compressed with the Windows Overlay Filter) is counted in `link_skipped` and not read |
| `package_tree_skipped` | Informational | The scan finished; the package manager's own tree (Windows `WindowsApps`, for `java` and `native`; macOS Homebrew Cellar, for `native` only) was not entered, by design: those components belong to the package inventory |

For `native`, `archive_changed` means a library changed or vanished between being listed and being read; the causes `archive_unenumerated` and the Java-only ones never occur.

### Where the data goes

- **Instruction result.** Every row of the four on-demand actions is server instruction-result data, with the standard retention policy, served over REST `/api/responses`. `sweep` is not an instruction: the agent's daily software sync calls it once per collection and sends its rows as the `components` section of the installed-software report, which the server stores per device and serves at `GET /api/v1/inventory/software/components` (see `docs/user-manual/daily-sync.md`).
- **Consumed by** the daily sync: the sync calls `sweep` for each collection, one slice after another, with the kinds whose switch (`components_<java|python|node|native>`) is on and the cursor each slice hands back, and the four on-demand actions run on demand only. A collection is at most 8 slices and 6 minutes, each slice at most 45 seconds of walking inside a 60 second hard stop of the sync thread. A pass still going at either bound, or whose next slice is refused (`walk_in_progress`, `device_busy`), is sent as what it gathered, with every kind that has a leg marked partial (`<kind>=part`, `lim=1`) so the device reads `unconfirmed`; a refusal of the first slice searched nothing and is a status-only section that keeps the stored rows. The cursor is held in memory between two calls only and is never logged or stored. The sync passes no `root`. Not consumed by Echo, DEX or metrics. `java` publishes the cost of its last run as the agent's `yuzu.plugin.components.*` heartbeat tags (entries walked, rows, milliseconds, roots skipped, links skipped, mounts skipped), and `sweep` publishes the cost of the last cycle that answered as two more (`cycle_entries`, `cycle_ms`). `native`, `python` and `node` publish none: those eight are all the keys a plugin may publish, so the fleet cost of the other three actions is not collected by this plugin.
- **Sensitivity.** Rows name the archives and libraries installed on the device (`native`: every shared library found under the application roots, which is why an operator can switch it off; `python` and `node`: every installed distribution or package, whose names can reveal a customer's internal package names), with their versions, paths and application folder names, which is a detailed software inventory for that device. The root list holds only machine-wide locations and no per-user location is in it; that is a property of the list, not a boundary the scan enforces, so an archive found under a root is read wherever it sits. Names are echoed as they appear on disk (scrubbed for the wire only), and the names of nested libraries can reveal a customer's internal dependency names.
- **Siblings:** `crossplatform.software.inventory` (packaged applications) and `crossplatform.runtimes.jvm` (installed Java runtimes).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26200 x86_64 · bare-metal · 2026-11-27 · elevated administrator (scheduled task) (application, vendor and library names in paths, names and anchor columns redacted) · leg-hash cb6b4ff630c5

```
== action=scan
status|scan|constrained|windows:component_inventory:dir_unreadable
comp|java|jarredacted1|21.0.13|manifest|C:/Program Files/App1/lib/jarredacted1.jar|110123|1792603614|App1
comp|java|jarredacted1|21.0.12.1|manifest|C:/Program Files/App2/dir1/lib/jarredacted1.jar|110116|1786486512|App2
comp|java|jarredacted2||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted2.ear|19101|1768953600|App3
comp|java|jarredacted3||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted3.jar|1161454|1768953600|App3
comp|java|jarredacted4||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted4.jar|8492458|1768953600|App3
comp|java|jarredacted5||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted5.jar|707261|1768953600|App3
comp|java|jarredacted6|9.4.5.0 - p945-L260121.DE|manifest|C:/Program Files/App3/dir2/java/lib/jarredacted6.jar|8489689|1768953600|App3
comp|java|jarredacted7|p945-L260121.DE|manifest|C:/Program Files/App3/dir2/java/lib/jarredacted7.jar|783129|1768953600|App3
comp|java|jarredacted8|9.4.5.0 - p945-L260121.DE|manifest|C:/Program Files/App3/dir2/java/lib/jarredacted8.jar|371744|1768953600|App3
comp|java|jarredacted9|9.4.5.0 - p945-L260121.DE|manifest|C:/Program Files/App3/dir2/java/lib/jarredacted9.jar|8506775|1768953600|App3
comp|java|jarredacted10|9.4.5.0 - p945-L260121.DE|manifest|C:/Program Files/App3/dir2/java/lib/jarredacted10.jar|401960|1768953600|App3
… 12 of 531 rows shown
[result_status] CONSTRAINED / PARTIAL / windows:component_inventory:dir_unreadable

== action=native
status|native|constrained|windows:component_inventory:dir_unreadable
comp|native|libredacted1|26.5.0.0|pe|C:/Program Files/App4/libredacted1.dll|101888|1792584000|App4
comp|native|libredacted2|26.5.0.0|pe|C:/Program Files/App4/libredacted2.dll|67584|1792584000|App4
comp|native|libredacted3|26.5.0.0|pe|C:/Program Files/App4/libredacted3.dll|1908736|1792584000|App4
comp|native|libredacted4||unreadable|C:/Program Files/App5/libredacted4.dll|237960|1769491130|App5
comp|native|libredacted5||unreadable|C:/Program Files/App6/libredacted5.dll|434176|1794373721|App6
comp|native|libredacted6|11.0.26100.1150|pe|C:/Program Files/App6/libredacted6.dll|73728|1725595366|App6
comp|native|libredacted7|0.14.1.0|pe|C:/Program Files/App7/libredacted7.dll|427552|1791402980|App7
comp|native|libredacted8|1.2.7391.0|pe|C:/Program Files/App8/libredacted8.dll|250168|1788398156|App8
comp|native|libredacted9|1.0.79.0|pe|C:/Program Files/App8/libredacted9.dll|225648|1793313018|App8
comp|native|libredacted10||unreadable|C:/Program Files/App8/libredacted10.dll|5364040|1793313042|App8
comp|native|libredacted11||unreadable|C:/Program Files/App8/libredacted11.dll|13846880|1788398156|App8
… 12 of 4993 rows shown
[result_status] CONSTRAINED / PARTIAL / windows:component_inventory:dir_unreadable

== action=sweep
status|sweep|supported|-
status|scan|constrained|windows:component_inventory:dir_unreadable
status|python|unsupported|windows:planned
status|node|unsupported|windows:planned
status|native|constrained|windows:component_inventory:dir_unreadable
comp|java|jarredacted1|21.0.13|manifest|C:/Program Files/App1/lib/jarredacted1.jar|110123|1792603614|App1
comp|java|jarredacted1|21.0.12.1|manifest|C:/Program Files/App2/dir1/lib/jarredacted1.jar|110116|1786486512|App2
comp|java|jarredacted2||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted2.ear|19101|1768953600|App3
comp|java|jarredacted3||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted3.jar|1161454|1768953600|App3
comp|java|jarredacted4||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted4.jar|8492458|1768953600|App3
comp|java|jarredacted5||unreadable|C:/Program Files/App3/dir2/java/lib/jarredacted5.jar|707261|1768953600|App3
comp|java|jarredacted6|9.4.5.0 - p945-L260121.DE|manifest|C:/Program Files/App3/dir2/java/lib/jarredacted6.jar|8489689|1768953600|App3
… 12 of 5527 rows shown
[result_status] CONSTRAINED / PARTIAL / windows:component_inventory:dir_unreadable
```

**macOS** — captured: macos macOS 27.2.1 arm64 · bare-metal · 2026-11-27 · euid 501 (application and library names in the native rows and application, scope and package names in the node rows outside npm redacted) · leg-hash cb6b4ff630c5

```
== action=scan
status|scan|constrained|macos:component_inventory:budget_entries
comp|java|test||unreadable|/opt/homebrew/Library/Homebrew/test/support/fixtures/test.jar|397|1787153877|Library
comp|java|concurrent_ruby||unreadable|/opt/homebrew/Library/Homebrew/vendor/bundle/ruby/4.0.0/gems/concurrent-ruby-1.3.8/lib/concurrent-ruby/concurrent/concurrent_ruby.jar|136802|1787153877|Library
[result_status] CONSTRAINED / PARTIAL / macos:component_inventory:budget_entries

== action=native
status|native|constrained|macos:component_inventory:budget_entries
comp|native|libredacted1|1.0.0|macho|/Applications/App1.app/Contents/Frameworks/libredacted1.dylib|1667840|1794983369|App1.app
comp|native|libredacted2|7.1.1|macho|/Applications/App1.app/Contents/Frameworks/libredacted2.dylib|3298656|1794983369|App1.app
comp|native|libredacted1|1.0.0|macho|/Applications/App2.app/Contents/Frameworks/libredacted1.dylib|1667840|1792608728|App2.app
comp|native|libredacted1|1.0.0|macho|/Applications/App3.app/Contents/Frameworks/libredacted1.dylib|1667840|1795579615|App3.app
comp|native|libredacted3||unreadable|/Applications/App4.app/Contents/Frameworks/libredacted3.dylib|4239440|1794928658|App4.app
comp|native|libredacted4||unreadable|/Applications/App4.app/Contents/Frameworks/libredacted4.dylib|356768|1794928658|App4.app
comp|native|libredacted5||unreadable|/Applications/App4.app/Contents/Frameworks/libredacted5.dylib|10562560|1794928658|App4.app
comp|native|libredacted6||unreadable|/Applications/App4.app/Contents/Frameworks/libredacted6.dylib|22954016|1794928658|App4.app
comp|native|libredacted7||unreadable|/Applications/App4.app/Contents/Frameworks/libredacted7.dylib|186912|1794928658|App4.app
comp|native|libredacted8||unreadable|/Applications/App4.app/Contents/Frameworks/libredacted8.dylib|39055504|1794928658|App4.app
comp|native|libredacted9||unreadable|/Applications/App4.app/Contents/Frameworks/libredacted9.dylib|439152|1794928658|App4.app
… 12 of 199 rows shown
[result_status] CONSTRAINED / PARTIAL / macos:component_inventory:budget_entries

== action=python
status|python|supported|macos:component_inventory:link_skipped
comp|python|PyYAML|6.0.3|metadata|/opt/homebrew/lib/python3.14/site-packages/pyyaml-6.0.3.dist-info/METADATA|2351|1787235380|site-packages
[result_status] OK / FULL

== action=node
status|node|constrained|macos:component_inventory:budget_entries
comp|node|npm|11.19.0|package_json|/opt/homebrew/lib/node_modules/npm/package.json|6597|1787233796|npm
comp|node|@scope1/pkg1|2.1.323|package_json|/opt/homebrew/lib/node_modules/@scope1/pkg1/package.json|1476|1794573006|@scope1
comp|node|@scope2/pkg2|0.38.0|package_json|/opt/homebrew/lib/node_modules/@scope2/pkg2/package.json|4363|1787235407|@scope2
comp|node|@scope3/pkg3|0.153.4|package_json|/opt/homebrew/lib/node_modules/@scope3/pkg3/package.json|1082|1788883177|@scope3
comp|node|abbrev|4.0.0|package_json|/opt/homebrew/lib/node_modules/npm/node_modules/abbrev/package.json|1232|1787233796|npm
comp|node|agent-base|7.1.4|package_json|/opt/homebrew/lib/node_modules/npm/node_modules/agent-base/package.json|1059|1787233796|npm
comp|node|aproba|2.1.0|package_json|/opt/homebrew/lib/node_modules/npm/node_modules/aproba/package.json|740|1787233796|npm
comp|node|archy|1.0.0|package_json|/opt/homebrew/lib/node_modules/npm/node_modules/archy/package.json|978|1787233796|npm
comp|node|balanced-match|4.0.4|package_json|/opt/homebrew/lib/node_modules/npm/node_modules/balanced-match/package.json|1596|1787233796|npm
comp|node|bin-links|6.0.2|package_json|/opt/homebrew/lib/node_modules/npm/node_modules/bin-links/package.json|1478|1787233796|npm
comp|node|binary-extensions|3.1.0|package_json|/opt/homebrew/lib/node_modules/npm/node_modules/binary-extensions/package.json|827|1787233796|npm
… 12 of 166 rows shown
[result_status] CONSTRAINED / PARTIAL / macos:component_inventory:budget_entries

== action=sweep
status|sweep|constrained|macos:component_inventory:budget_entries
status|scan|constrained|macos:component_inventory:budget_entries
status|python|supported|macos:component_inventory:link_skipped
status|node|constrained|macos:component_inventory:budget_entries
status|native|constrained|macos:component_inventory:budget_entries
comp|java|test||unreadable|/opt/homebrew/Library/Homebrew/test/support/fixtures/test.jar|397|1787153877|Library
comp|java|concurrent_ruby||unreadable|/opt/homebrew/Library/Homebrew/vendor/bundle/ruby/4.0.0/gems/concurrent-ruby-1.3.8/lib/concurrent-ruby/concurrent/concurrent_ruby.jar|136802|1787153877|Library
comp|python|PyYAML|6.0.3|metadata|/opt/homebrew/lib/python3.14/site-packages/pyyaml-6.0.3.dist-info/METADATA|2351|1787235380|site-packages
comp|node|npm|11.19.0|package_json|/opt/homebrew/lib/node_modules/npm/package.json|6597|1787233796|npm
comp|node|@scope1/pkg1|2.1.323|package_json|/opt/homebrew/lib/node_modules/@scope1/pkg1/package.json|1476|1794573006|@scope1
comp|node|@scope2/pkg2|0.38.0|package_json|/opt/homebrew/lib/node_modules/@scope2/pkg2/package.json|4363|1787235407|@scope2
comp|node|@scope3/pkg3|0.153.4|package_json|/opt/homebrew/lib/node_modules/@scope3/pkg3/package.json|1082|1788883177|@scope3
… 12 of 326 rows shown
[result_status] CONSTRAINED / PARTIAL / macos:component_inventory:budget_entries
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-11-27 · euid 65534 · leg-hash cb6b4ff630c5

```
== action=scan
status|scan|constrained|linux:component_inventory:dir_unreadable
comp|java|libintl|0.23.2|filename|/usr/share/java/libintl-0.23.2.jar|2594|1763054400|libintl-0.23.2.jar
comp|java|gradle-wrapper||unreadable|/opt/vcpkg/buildtrees/grpc/src/v1.81.1-f067b41624.clean/examples/android/helloworld/gradle/wrapper/gradle-wrapper.jar|43764|1780610306|vcpkg
comp|java|gradle-wrapper||unreadable|/opt/vcpkg/buildtrees/grpc/src/v1.81.1-f067b41624.clean/src/android/test/interop/gradle/wrapper/gradle-wrapper.jar|43764|1780610306|vcpkg
[result_status] CONSTRAINED / PARTIAL / linux:component_inventory:dir_unreadable

== action=native
status|native|constrained|linux:component_inventory:dir_unreadable
comp|native|asn1rt_nif||unreadable|/usr/local/lib/erlang/lib/asn1-5.4.3/priv/lib/asn1rt_nif.so|63944|1795710337|erlang
comp|native|crypto||unreadable|/usr/local/lib/erlang/lib/crypto-5.8.3/priv/lib/crypto.so|468496|1795710337|erlang
comp|native|crypto_callback||unreadable|/usr/local/lib/erlang/lib/crypto-5.8.3/priv/lib/crypto_callback.so|23136|1795710337|erlang
comp|native|otp_test_engine||unreadable|/usr/local/lib/erlang/lib/crypto-5.8.3/priv/lib/otp_test_engine.so|46376|1795710337|erlang
comp|native|megaco_flex_scanner_drv||unreadable|/usr/local/lib/erlang/lib/megaco-4.8.3/priv/lib/megaco_flex_scanner_drv.so|315464|1795710338|erlang
comp|native|megaco_flex_scanner_drv_mt||unreadable|/usr/local/lib/erlang/lib/megaco-4.8.3/priv/lib/megaco_flex_scanner_drv_mt.so|296272|1795710338|erlang
comp|native|dyntrace||unreadable|/usr/local/lib/erlang/lib/runtime_tools-2.3.1/priv/lib/dyntrace.so|20784|1795710336|erlang
comp|native|trace_file_drv||unreadable|/usr/local/lib/erlang/lib/runtime_tools-2.3.1/priv/lib/trace_file_drv.so|36336|1795710336|erlang
comp|native|trace_ip_drv||unreadable|/usr/local/lib/erlang/lib/runtime_tools-2.3.1/priv/lib/trace_ip_drv.so|40016|1795710336|erlang
[result_status] CONSTRAINED / PARTIAL / linux:component_inventory:dir_unreadable

== action=python
status|python|constrained|linux:component_inventory:dir_unreadable
comp|python|meson|1.12.1|metadata|/usr/local/lib/python3.14/dist-packages/meson-1.12.1.dist-info/METADATA|1732|1795710226|dist-packages
[result_status] CONSTRAINED / PARTIAL / linux:component_inventory:dir_unreadable

== action=node
status|node|constrained|linux:component_inventory:dir_unreadable
comp|node|corepack|0.34.6|package_json|/usr/local/lib/node_modules/corepack/package.json|2897|1769666419|corepack
comp|node|npm|10.8.2|package_json|/usr/local/lib/node_modules/npm/package.json|6609|1774310434|npm
comp|node|abbrev|2.0.0|package_json|/usr/local/lib/node_modules/npm/node_modules/abbrev/package.json|1002|1774310434|npm
comp|node|agent-base|7.1.1|package_json|/usr/local/lib/node_modules/npm/node_modules/agent-base/package.json|1106|1774310434|npm
comp|node|aggregate-error|3.1.0|package_json|/usr/local/lib/node_modules/npm/node_modules/aggregate-error/package.json|694|1774310434|npm
comp|node|ansi-regex|5.0.1|package_json|/usr/local/lib/node_modules/npm/node_modules/ansi-regex/package.json|841|1774310434|npm
comp|node|ansi-styles|6.2.1|package_json|/usr/local/lib/node_modules/npm/node_modules/ansi-styles/package.json|1022|1774310434|npm
comp|node|aproba|2.0.0|package_json|/usr/local/lib/node_modules/npm/node_modules/aproba/package.json|740|1774310434|npm
comp|node|archy|1.0.0|package_json|/usr/local/lib/node_modules/npm/node_modules/archy/package.json|978|1665485975|npm
comp|node|balanced-match|1.0.2|package_json|/usr/local/lib/node_modules/npm/node_modules/balanced-match/package.json|1069|1774310434|npm
comp|node|bin-links|4.0.4|package_json|/usr/local/lib/node_modules/npm/node_modules/bin-links/package.json|1379|1774310434|npm
… 12 of 204 rows shown
[result_status] CONSTRAINED / PARTIAL / linux:component_inventory:dir_unreadable

== action=sweep
status|sweep|supported|-
status|scan|constrained|linux:component_inventory:dir_unreadable
status|python|constrained|linux:component_inventory:dir_unreadable
status|node|constrained|linux:component_inventory:dir_unreadable
status|native|constrained|linux:component_inventory:dir_unreadable
comp|java|libintl|0.23.2|filename|/usr/share/java/libintl-0.23.2.jar|2594|1763054400|libintl-0.23.2.jar
comp|java|gradle-wrapper||unreadable|/opt/vcpkg/buildtrees/grpc/src/v1.81.1-f067b41624.clean/examples/android/helloworld/gradle/wrapper/gradle-wrapper.jar|43764|1780610306|vcpkg
comp|java|gradle-wrapper||unreadable|/opt/vcpkg/buildtrees/grpc/src/v1.81.1-f067b41624.clean/src/android/test/interop/gradle/wrapper/gradle-wrapper.jar|43764|1780610306|vcpkg
comp|python|meson|1.12.1|metadata|/usr/local/lib/python3.14/dist-packages/meson-1.12.1.dist-info/METADATA|1732|1795710226|dist-packages
comp|node|corepack|0.34.6|package_json|/usr/local/lib/node_modules/corepack/package.json|2897|1769666419|corepack
comp|node|npm|10.8.2|package_json|/usr/local/lib/node_modules/npm/package.json|6609|1774310434|npm
comp|node|abbrev|2.0.0|package_json|/usr/local/lib/node_modules/npm/node_modules/abbrev/package.json|1002|1774310434|npm
… 12 of 221 rows shown
[result_status] CONSTRAINED / PARTIAL / linux:component_inventory:dir_unreadable
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Machine roots, or the one operator root.** Without `root` the roots are fixed (`java`: six on Linux, four on macOS and two on Windows; `native`: two on Linux, three on macOS and two on Windows; `python` and `node`: see the table above, and no Windows roots): a file in a per-user location, a home directory or a custom prefix is not looked for unless an operator names that directory as `root` ("The operator root"). `native` also leaves out what the package manager owns: on Linux `/usr/lib` and the other system trees are not roots, so a distribution package's libraries are never listed (use `crossplatform.software.inventory`), and on macOS the Homebrew Cellar trees are counted and named by `package_tree_skipped`, not entered; a library copied under `/opt` or `/usr/local/lib` by hand is read. macOS frameworks ship an extension-less binary (`Foo.framework/Versions/A/Foo`) that the `.dylib` rule does not see, so frameworks are not listed.
2. **The Windows leg of `java` and `native` is declared supported on the measured scope only, and `python` and `node` have no Windows leg yet (they answer `windows:planned`, tracked in #8440).** The scope measured is one host, Windows 11 build 26200, in an elevated administrator session (`docs/samples/windows.txt`, 11,061 lines, application and library names redacted); nothing was measured as a standard user or as the intended service account. On that host `java` answered `constrained` with `windows:components:dir_unreadable`, because one system directory whose access list excludes Administrators (`Windows Defender Advanced Threat Protection/Classification/Configuration` under Program Files) was refused with `STATUS_ACCESS_DENIED`; an earlier capture, taken before the `IMAGE_FILE_DLL` filter, returned exactly 5,000 `native` rows, the row limit (the status row carries only the first cause the walk recorded, so it showed no row-limit token). Both are the documented behaviour, not defects: either action may answer `constrained` on a host with a refused directory or at the row cap, and the rows read are still reported. How that refusal is classified is tracked in #8739. Known limits: `WindowsApps` under each root is not entered by either action, so the Store packages are not listed (use the package inventory for them); a file the OS stores behind a reparse point is counted as a link and not read; only fixed local drives are walked; a directory or file name that a Win32 path cannot spell (a segment ending in `.` or a space) reads as unreadable or changed, never as absent; and the open, listing and read calls carry no deadline of their own, so the 43 second deadline is checked between calls and a dead fixed volume can park one call past the slice (#8498), as it can for the `runtimes` plugin's read of the same primitive. The Windows leg shares `agents/shared/win_no_reparse_open.hpp` with the `runtimes` plugin; it duplicates part of the filesystem layer the on-demand file search plans for Windows, by owner ruling, and is written as a thin binding so that layer can adopt or replace it. The committed sample, taken with the filter on 2026-11-27, has 4,992 `native` rows. In an earlier run on the same host on 2026-11-26 with the filter, `native` answered 4,992 rows, 4,159 of them with a `pe` version, and still `constrained` with `dir_unreadable`; of 10,138 `.dll` files under the two trees 14 were not marked as DLLs (.NET programs and test hosts among them), and none of those was listed.
3. **Completeness is bounded, not guaranteed.** A scan that reaches a bound answers `constrained` and returns what it reached; one blocked read inside a directory listing or file read is not interrupted by the 43 second deadline. `sweep` has one budget for four kinds, so a large host can answer partial for several kinds at once (`slice_end` on the `sweep` row while the pass goes on, `budget_time` when it is given up); it walks the roots of all kinds in one order, so the rows of a kind can come in another order than from its own action, and which rows survive a row cap can differ. The 2,000,000-entry budget of a slice is shared by every root, so the roots are walked cheapest first (on macOS `/Applications`, whose app bundles hold many entries, is last): a host whose first roots spend it ends the slice there and a later slice of the same pass walks the roots after them, so a read that is carried to its last slice reaches every root, and a read that is not carried reports `slice_end` for the kinds it did not reach. On Windows `native` can reach the 5,000-row cap (`section_rows`) or the 3,000-row cap for one first-level folder under a root (`anchor_rows`; a Visual Studio or .NET tree can hold thousands of `.dll` files): the rows returned are the ones the name-sorted walk reached first, so the list is partial, and on the one host measured one run returned 5,000 rows; how often either cap is reached across hosts is not measured. The network-mount guard is a snapshot of a deny-list: a mount that appears after the table was read, a stacked filesystem over a dead mount or a network filesystem type not on the list is not seen. Files that match by name but are not libraries count toward the row caps, so a capped run can return fewer rows than the cap.
4. **Names are parsed, not proven; nested libraries are listed, not read.** Only `BOOT-INF/lib/`, `WEB-INF/lib/` and `lib/` entries ending `.jar` are listed, from the central directory; their version comes from the entry name alone, so a nested library with an unversioned name reads `unreadable`, and a qualifier word the parser does not know reads as a classifier (nested `guava-31.1-jre.jar` reads `31.1`). An outer archive with no `pom.properties` or manifest takes the file name's word too. A pre-release or build qualifier (`alpha`, `beta`, `rc`, `m`, `ea`, `preview`, `snapshot`, digits and dots) stays in the version. An OSGi-style name (`name_1.2.3...`) keeps everything after the `_` as its version, a classifier word included (`bundle_1.2.3-sources.jar` reads `1.2.3-sources`). Separately, a sole `pom.properties` is trusted: an archive that has no pom of its own but bundles exactly one dependency's reads that dependency's version, marked `pom`, when its file name has no version (`app.jar`, `ROOT.war`); a name that carries a version keeps it (`myapp-2.0.jar` is not affected) unless the archive's value sits in the name; with two or more poms the name rule applies. For `native` the name and version are header and file-name facts, not proof of what the code is: a SONAME or install name is only as honest as whoever built the library; a file named like a library but of another format (a script, a linker script, a thin object) gives no row, while a position-independent executable named `.so` is listed; and in a universal Mach-O file only the first readable dynamic-library slice is used, the other slices are not compared. `native` depends on the shared binary header readers and cannot ship before the change that adds them.
5. **Collected by the daily sync; `native` is on by default; the opt-out is fleet-wide and per kind.** The daily software sync reads all four kinds with one `sweep` per collection. A new device sends none in its first collection (the section reads `not_collected` with the token `awaiting_settings`), and its components arrive at its second collection; a restarted agent whose acknowledged sets are stored is not held. The opt-out is the kill switch of this plugin (`PUT /api/v1/plugin-config/components/kill-switch`): the plugin-wide switch or the switch on `sweep` stops the daily collection on every device, a switch on `java` (Java archives), `python`, `node` or `native` stops that kind, and a per-OS or per-group switch is not carried. The on-demand actions follow the kill-switch precedence, so an action with its own enabled row still answers on demand until it is switched off too. A walk that stops at a limit removes the rows it did not reach from the device's list and the device reads `unconfirmed`. Enforcement of the enablement catalogue's state on the endpoint is not delivered (ADR-3006). The cost of the last cycle is published as `cycle_entries` and `cycle_ms`; `native`, `python` and `node` publish no counters of their own.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/components/src/component_fs_posix.cpp` · `agents/plugins/components/src/component_fs_win.cpp` · `agents/plugins/components/src/components_plugin.cpp` · `agents/plugins/components/src/component_java_parsers.hpp` · `agents/plugins/components/src/component_legs.hpp` · `agents/plugins/components/src/component_legs_win.hpp` · `agents/plugins/components/src/component_native_parsers.hpp` · `agents/plugins/components/src/component_native_scan.hpp` · `agents/plugins/components/src/component_node_parsers.hpp` · `agents/plugins/components/src/component_pkg_scan.hpp` · `agents/plugins/components/src/component_python_parsers.hpp` · `agents/plugins/components/src/component_scan.hpp` · `agents/plugins/components/src/component_sweep.hpp` · `agents/plugins/components/src/component_walk.hpp`
- Definitions: `content/definitions/components.yaml`
- Capability rows: `server/core/src/capability_decls/core_dispatch_capabilities.hpp` · `server/core/src/capability_decls/plugin_action_catalogue_components.hpp`
- Tests: `tests/test_components_definition.py` · `tests/unit/test_components_local_dispatcher.cpp`
- Privilege row: `docs/agent-privilege-model.md`
<!-- END GENERATED -->
