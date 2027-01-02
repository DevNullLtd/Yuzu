# imprint

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Retained file identity index kept on each device: owner-only store, byte budget with eviction, a local switch, and the baseline that walks the device's local volumes and hashes their files under the governor |
| **Version** | 1.0.0 |
| **Kind** | Action · mutating · gathered (crossplatform.imprint.find, crossplatform.imprint.status) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `configure` (definition `crossplatform.imprint.configure`) · `find` (definition `crossplatform.imprint.find`) · `status` (definition `crossplatform.imprint.status`) |
| **Security** | `configure`: securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval; `find`: securable `FileRetrieval` · operation Read · risk High · dispatch ReadOnly · approval gate AdminOrApproval; `status`: securable `FileRetrieval` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin · author: content-author |
<!-- END GENERATED -->

## How it works

Imprint is the retained file identity index of ADR-3019. In this build it holds the store, the byte budget, the switch, the baseline (the first complete index of the device's local volumes), the reconcile pass that walks each volume again once a day, on Windows the NTFS change journal reader that lists changes between passes and, on Windows and macOS, the file tag that lets a rebuild hash the right files first. `init` opens `<agent.data_dir>/imprint.db` (owner-only: POSIX mode 0600, a Windows owner-only DACL) and starts one maintenance worker thread, which `shutdown` joins after setting the flag that ends a hash in flight. A store that cannot be made owner-only, or cannot be opened, leaves the plugin loaded and every call answers a failed status row.

`configure` has five settings. With no parameter it changes nothing and answers the five settings, the indexing state, the store's size and its entry count. With parameters it checks every one first and stores none if any is malformed; otherwise it stores all of them in one transaction and wakes the worker. Imprint is on by default (`enabled=true`), with a 4 GiB byte budget, a 1 GiB free-disk floor and no excluded directory. The catalogue classifies `configure` as Irreversible, because lowering the budget or listing a directory evicts stored entries and raising the budget again does not restore them; `find` stays ReadOnly.

`find` answers "which files on this device have this SHA-256?" from the index and `status` states the index's own state; both read the store, start no walk and answer in place (`status` also asks once for the free space of the store's volume); on Windows and macOS with `tags_enabled` on, a `find` first has the worker hash the pending files whose tag names one of its digests, for up to 30 seconds, while a volume is being built. `find` takes 1 to 64 digests (and, optionally, `after` to read on from the last row of a cut digest, `sizes` to have the worker hash the pending files of those sizes first, and `rehash` to have it read each match's file again before it is reported). Its answer is `match` rows (and, with `rehash`, `unverified` rows), the `volume` rows of the volumes the index knows, `gap` rows for each scope the index cannot vouch for, one `not_indexed` row when a volume's filesystem keeps content streams beside the default data stream (the index holds each file's default data stream and no other), one `coverage` row (`complete` only when nothing is left out of what the index holds, which is every file's default data stream; `partial` with `off=1` while the switch is off, and with `loss_unrecorded=<volumes>` while a volume's lost change records are not stored, that volume reading `reconciling`) and one trailer that counts the rows before it, so a cut answer is never read as a whole one: an answer with no match means the digest is not held only when `coverage` reads `complete`. At most 200 match rows are shown, shared equally among the digests, and an answer holds at most 245 rows. A lookup is held to 60 seconds, of which the wait for the worker is at most 30; a store call on a disk that does not answer lies outside it. `status` answers the indexing state, the store figures, why the baseline is not indexing, the device tag key's state (`tags|key`) and one `tags|<mount>` row for each volume shown (`capable`, `written`, `hits`, `misses`, `refused`), the excluded directories no walk has reached, and the same `volume`, `gap`, `not_indexed` and `coverage` rows, with a `status` trailer. Both are on by default, and their stored rows are read at `Forensics:Read`. The digests of a lookup are never logged or stored; the server erases them from the execution record, so a scheduled `find` is refused. The full row grammar, the reading rule and the bounds are in `docs/imprint.md` (sections 7.1 and 7.2).

The worker's tick keeps the store inside its budget in bounded batches that check for a stop between batches, then runs one step of the baseline. Over the budget it evicts the coldest directory first; below the free-disk floor it admits nothing new but still evicts and trims; with `enabled=false` it writes nothing.

**The baseline** starts by itself while the switch is on, has no start action and no pace setting, and yields to the device's load. Each step reads the device's volume list and plans one unit per local volume it can walk (a volume it can name and cannot index is `unsupported`, and a network mount is excluded and reported). It shares the volume plan of the `files` search and the `certificates` walk (`agents/plugins/files/README.md`, "What is searched, and what is not"): a mount the plan refuses is not walked, and a stored volume that a complete plan does not name reads `detached` and keeps its entries. A volume is walked first, in sorted depth-first slices that commit their entries and their position in one transaction, so a stop or a restart resumes at the last commit. The walk comes first: while a volume that answers is being walked, a step hashes nothing; with none left to walk, a digest pass hashes the files whose digest is pending, smallest first, in batches. Every name of a hard-linked file is an entry, and only the default data stream is read.

- **Exclusions.** Four categories are always excluded, have no setting and are reported under their own reasons: network mounts, cloud placeholders, pseudo-filesystems and the macOS system and data volume duplicates. `excluded_dirs` adds directories; an excluded directory is never entered, is reported by one `excluded` coverage row, and the entries stored under it are removed before a changed list takes effect. A list entry at or above a volume's root excludes the whole volume. A path reached through a link excludes nothing: only the walked spelling is compared.
- **Hashing under a held handle.** A file is hashed through the descriptor (Linux, macOS) or handle (Windows) that was opened, checked and stamped, never through a path checked earlier. The digest is recorded only when the stamp is equal before and after the read; a file that changed under the read stays pending. A cloud placeholder, a link and a non-regular file are skipped and never read.
- **The tag (Windows and macOS).** With `tags_enabled` on, a file hashed on an NTFS volume gets one extended attribute, `YUZU.IMPRINT`, that holds its digest in the clear, authenticated with a MAC under the device tag key that binds it to the file's volume, id, creation time, size and modification time. On macOS the attribute is `com.yuzu.imprint`, set on the descriptor the hash read of a regular file on APFS (another file system gets none), the binding names the volume by its UUID, and the key is `tag.key` in the data directory at mode `0600`: any process running as the agent's account reads it, and the file's owner can remove or replace a tag, which costs the lead and never makes a false one. Setting it moves the file's change time, so a file whose tag was set is hashed again through the same handle and only that second hash is recorded. While a volume is being built a stamp also reads the tag: one that verifies is a lead, kept on the file's pending row, and a `find` for that digest has the worker hash that file first. A tag is never a proof: every digest an answer gives is from a hash of that file, and a lead the hash refutes is counted as a miss. A file with a tag already right is not written or read twice. With `tags_enabled=false` the key is never opened and no tag is read or written; a tag write already handed to the operating system can finish. No tag is written on files already hashed (no backfill), a writer that also sets a file's change time back is not seen, and the change to a file's attribute and change time can be reported by a file-integrity monitor. Detail: `docs/imprint.md` section 4.
- **Pace.** Every listing, stamp and hash is a bounded agent-core call at lowered disk priority. The hash worker reads the device's load between its reads and naps and pauses by it; on Windows it also reads at background I/O priority. A pause is the worker's own wait, which a stop request ends.
- **Reconciliation.** A volume whose pass has ended is walked again 24 hours after it ended, as the next pass over the same volume; lost change records also start a pass, at most one a volume an hour. Each entry a listing returns is judged against its stored row by one decision: the device, the file id, the creation time where the filesystem reports one, and the size, modification time and change time. An entry the row still describes writes nothing and keeps its digest; an entry that differs is stored again as pending; a stored name the completed listing of its directory does not hold is removed (at most 500 names a slice), and a stored directory it does not hold is marked and removed in bounded batches. Each pass writes its own coverage rows and retires those of earlier passes when it ends. A volume reads `reconciling` for the length of every pass and `current` only after a pass that ended with nothing left out; files waiting for a hash make an answer partial and never change a state.
- **Change notifications (Windows).** For a fixed NTFS volume whose journal the agent can read, the directories the journal names are listed again between passes, under the same exclusions, budget and fence. Lost records are a `gap` row with the reason `notify_gap` and a new pass, at most one a volume an hour. `status` answers `notify|<mount>|live` (a journal position is stored; the `indexing` row and the volume state say whether it is being read) or `reconcile_only` for each volume. Windows decides the volume-device open per volume. Measured 2026-12-30 on one Windows 11 host: a non-elevated token of an administrator account (Administrators deny-only, medium integrity) was refused on the system drive and admitted on a VHDX data volume; no standard user account was used. A volume whose open is refused is `reconcile_only`. macOS and Linux capture no notifications. The rules are in `docs/imprint.md` section 4.
- **Retries.** A pass that ends with files still pending (a timeout, a file held open elsewhere, a changed file) is not begun again for an hour, unless a walk slice or a directory the change journal names has found entries since that pass began; it then begins at the next tick.
- **Coverage reasons.** A walk, a plan or the change journal reader writes eight reasons besides the exclusion ones, each a `coverage` row that keeps an answer partial: `entry_unreadable` (a count of entries a listing could not read, one row per directory), `position_lost` (a walk position that could not be decoded, so the walk began again from the volume's root), `gaps_dropped` (more gaps in a slice than it keeps, with the number not kept), `directory_replaced` (a directory replaced while it was listed, so the listing began again), `walk_stalled` (a volume's walk that moved nothing for three slices in a row without the agent stopping it, the one gap that reads as failed work), `no_stable_file_id` (a filesystem whose file ids do not stay the same, so the volume is `unsupported`), `notify_gap` (change records were lost, so a pass is owed) and `coverage_full` (the volume holds as many coverage rows as it may, so one row on its mount says more scopes went uncovered). The full table is in `docs/imprint.md`.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Infrastructure.Write]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[imprint.execute]
  EX --> CFG[configure: validate all, then store all]
  EX --> LK[find / status: read the store, answer rows and a trailer]
  LK --> DB
  CFG --> DB[(imprint.db in agent.data_dir)]
  DB --> W[maintenance worker: evict, trim, stay idle when off]
  EX --> ROWS[setting / indexing / store rows + typed result status] --> RS[(ResponseStore)] --> API[REST /api/responses]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `configure` | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite |
| `find` | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite |
| `status` | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`configure` / Windows** — the baseline reads the directories and files of the fixed NTFS drives through handle-relative opens and hashes regular files under a held handle, never a cloud placeholder; where it can open a volume's change journal, it lists again what the journal names
- **`configure` / macOS** — the baseline reads the directories and files of the local filesystems from the mount table through no-follow opens and hashes regular files under a held descriptor, never a dataless file
- **`configure` / Linux** — the baseline reads the directories and files of the local filesystems on the allow-list from /proc/self/mountinfo through no-follow opens and hashes regular files under a held descriptor
- **`find` / Windows** — answers from the stored index of the device's fixed NTFS volumes: the files whose stored digest equals each digest asked for, with coverage
- **`find` / macOS** — answers from the stored index of the device's local volumes: the files whose stored digest equals each digest asked for, with coverage
- **`find` / Linux** — answers from the stored index of the device's local volumes: the files whose stored digest equals each digest asked for, with coverage
- **`status` / Windows** — answers from the store: the indexing state, the store's size, why the baseline is not indexing, the excluded directories no walk has reached, and each fixed NTFS volume's state, coverage and whether a change-journal position is stored for it
- **`status` / macOS** — answers from the store: the indexing state, the store's size, why the baseline is not indexing, the excluded directories no walk has reached, and each local volume's state and coverage; no change notifications are read
- **`status` / Linux** — answers from the store: the indexing state, the store's size, why the baseline is not indexing, the excluded directories no walk has reached, and each local volume's state and coverage; no change notifications are read
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account | None: it writes its own store in the agent data directory and, with `tags_enabled` on (the default), one extended attribute (`YUZU.IMPRINT`) on each NTFS file it hashes, with attribute rights only; it reads the fixed NTFS drives' directories and files through handle-relative opens. For the change journal it also opens each fixed NTFS volume device read-only. Windows decides the volume-device open per volume. Measured 2026-12-30 on one Windows 11 host: a non-elevated token of an administrator account (Administrators deny-only, medium integrity) was refused on the system drive and admitted on a VHDX data volume; no standard user account was used. A volume whose open is refused is `reconcile_only` | 2026-12-22, one Windows 11 host, NTFS, debug build, as an elevated administrator and as SYSTEM: a tag read or write under 1 ms; the agent's service account and a standard-user token are not measured yet | `error\|store_unavailable: <cause>` with status `UNAVAILABLE`; nothing is moved or recreated |
| macOS | agent service account | None: it writes its own store in the agent data directory and, with `tags_enabled` on (the default), one extended attribute (`com.yuzu.imprint`) on each regular APFS file it hashes, through the descriptor the hash holds; it reads the local volumes' directories and files through no-follow opens | `configure` 2026-12-13, `find` and `status` 2026-12-20, macOS arm64 build host, standard user (euid 501); the tag calls 2026-12-23, one Mac, APFS, debug build, standard user: a read 0.008 ms and a write 0.017 to 0.036 ms at the median; the baseline's reads, root and a network volume are not measured yet | `error\|store_unavailable: <cause>` with status `UNAVAILABLE`; nothing is moved or recreated |
| Linux | agent service account | None: it writes only its own store in the agent data directory and reads the local volumes' directories and files through no-follow opens | not measured yet | `error\|store_unavailable: <cause>` with status `UNAVAILABLE`; nothing is moved or recreated |

A link at the store file or at one of its three sidecar names (`-wal`, `-shm`, `-journal`) is refused, and so is a store that is not a regular file. The data directory is resolved once and the store is opened through the resolved path, so a link at the directory itself is followed (a data directory legitimately sits behind a link on macOS). On Windows a store owned by another account or carrying more than one name is refused as well. A directory or file the agent's account cannot read is reported as unreadable or as failed coverage and is never read another way; an agent that runs unprivileged therefore indexes less than one that runs as the system account. No external binaries, no subprocesses, no network access.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.imprint.configure` | `enabled` | string | no | - | pattern: ^(true\|false)$ | "true" (default) keeps Imprint on; "false" stops every index write and all maintenance on the device. A committed change to it, and a shutdown, set the cancel flag of the step in flight: a hash ends at its next read, and a read stalled in the operating system is left behind after the agent's give-up grace. Valid: "true" \| "false". |
| `crossplatform.imprint.configure` | `tags_enabled` | string | no | - | pattern: ^(true\|false)$ | Whether Imprint may write and rely on its tag on a file (ADR-3019 D14). "true" is the default. On Windows and macOS, with "true" a file Imprint hashes on an NTFS (Windows) or APFS (macOS) volume also gets a tag, and a tag read while a volume is built is a lead for the hash, never a proof; with "false" the device tag key is never opened and no tag is read or written. Linux writes no tag. Valid: "true" \| "false". |
| `crossplatform.imprint.configure` | `budget_bytes` | string | no | - | pattern: ^[0-9]+$ | Cap on what imprint.db holds (used pages plus the write-ahead log), in whole bytes. Default 4294967296 (4 GiB). A value that is not a whole number is refused with an error\| line and nothing changes. A value under 67108864 (64 MiB) is stored, stops admission and reads disabled_budget_too_small, and the store is still trimmed to it: 16777216 (16 MiB) or less every directory below a volume root is evicted. Use enabled=false to stop indexing and keep the index. Lowering it makes maintenance evict the coldest directories until the store fits; raising it again does not restore what was evicted. |
| `crossplatform.imprint.configure` | `free_disk_floor_bytes` | string | no | - | pattern: ^[0-9]+$ | Free bytes the volume holding the store must keep. Below it, Imprint admits no new entry (the state reads paused_low_disk); eviction and trimming carry on. Default 1073741824 (1 GiB). Whole bytes; zero turns the floor off. |
| `crossplatform.imprint.configure` | `excluded_dirs` | string | no | - | pattern: ^\s*\[[\s\S]*\]\s*$ | A JSON array of absolute directory paths Imprint leaves out of the index, for example ["/srv/backups","D:/scratch"]; "[]" clears the list. Default "[]". At most 256 paths, each at most 4096 bytes: a Linux or macOS path starts with / and a Windows path with a drive letter, and a relative path, a UNC path, a path with a . or .. component and a NUL are refused. The list replaces the stored one, repeated and trailing separators are dropped, a path is matched on whole components and compared by the device's own case rule (the invariant upper-case on Windows). A listed directory and everything below it is never entered, is reported as excluded, and loses any entry already stored under it before a new list takes effect. Network mounts, cloud placeholders, pseudo filesystems and the macOS system and data duplicates are always left out and have no setting. A malformed list stores nothing and the call answers an error\| line. |
| `crossplatform.imprint.find` | `digests` | string | yes | - | minLength 64 · maxLength 4096 | One to 64 SHA-256 digests, each 64 hex digits in either case, written one after another with no separator. A length that is not a multiple of 64, a character that is not a hex digit or more than 64 digests is refused with a find row reading invalid, before the store is read. A digest given twice is read once. The server never keeps this value in the execution record or in an approval. |
| `crossplatform.imprint.find` | `after` | string | no | - | pattern: ^[0-9]+\.[0-9]+$ · maxLength 40 | Optional, with exactly one digest. The at= position of the last match row of the previous answer for that digest, <file row>.<path row>; the answer then holds the names that follow it. Send it as a request of its own: a request that carries it is approved on its own. Anything else, or a value with more than one digest, is refused with a find row reading invalid and bad_after before the store is read. Leave it out for the first answer. |
| `crossplatform.imprint.find` | `sizes` | string | no | - | pattern: ^[0-9]+(,[0-9]+)*$ · maxLength 1280 | Optional. Up to 64 file sizes in bytes, whole numbers separated by commas, for example "48213,1048576". Before the answer is read, the device hashes the files of exactly these sizes that are still waiting for a hash, then reads the index, so a file of the size of the one sought that was not yet hashed can still be found. It waits for that work at most about 30 seconds of the 60 a lookup may take, and does not wait when no size is named. A value that is not such a list, or names more than 64 sizes, is refused with a find row reading invalid, before the store is read. Unlike the digests, the sizes are kept in the execution record. |
| `crossplatform.imprint.find` | `rehash` | string | no | - | pattern: ^(true\|false)$ | Optional, "true" or "false" (default "false"). With "true" the device reads each file the index holds under a digest asked for again before it reports the file, under the same bounds, the same exclusions and the same load rules as the index's own hashing, within the same 30 seconds of the lookup's 60. A file read again to the digest it was found under is a match row marked verified; any other is an unverified row naming why, with no size, and the coverage row reads partial. A file that is read again returns to waiting for a hash until the device has hashed it. When the lookup is cut short, the file it ended on is hashed at the worker's next free step; at most 32 such files are held, a file beyond that waits for the device's own pass, and a restart leaves them to the pass. Any other value is refused with a find row reading invalid and bad_rehash, before the store is read. |
<!-- END GENERATED -->

### Outputs

Rows are pipe-delimited `<row_kind>|<name>|<value>`. `configure` answers five `setting` rows (`enabled`, `tags_enabled`, `budget_bytes`, `free_disk_floor_bytes`, `excluded_dirs`, the last as a JSON array in its stored spelling with a `|` in a path written as the escape `\u007c`), one `indexing|state|<state>` row and three `store` rows (`data_bytes`, `physical_bytes` and `entries`, the number of names the index holds; each is `unknown` when it could not be read, never 0). A failure answers one `error|<text>` row with return code 1; an unknown action answers `unknown action: <name>`.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.imprint.configure` — `row_kind|name|value`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `setting` `indexing` `store` | Windows, Linux, macOS | `setting` | What the row reports. Values: setting \| indexing \| store. |
| `name` | string | - | Windows, Linux, macOS | `budget_bytes` | The setting key (enabled, tags_enabled, budget_bytes, free_disk_floor_bytes, excluded_dirs), "state" on the indexing row, or the store figure (data_bytes, physical_bytes, entries) on a store row. |
| `value` | string | - | Windows, Linux, macOS | `4294967296` | The value as a string. The indexing state is one of off, disabled_budget_too_small, measurement_failed, budget_reduction_pending, capped, paused_low_disk, active. The excluded_dirs value is the stored list as compact ASCII JSON, with a \| in a path written as \u007c so a row keeps its three columns. The store sizes are whole bytes and entries is the number of names the index holds; each is "unknown" when it could not be read. |

**`crossplatform.imprint.find` — `row_kind|field_1|field_2|field_3|field_4|field_5|field_6|field_7|field_8|field_9|field_10`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `match` `unverified` `resume` `volume` `gap` `volumes_dropped` `gaps_dropped` `not_indexed` `coverage` `find` | Windows, Linux, macOS | `match` | Row shape discriminator (field 0). The find row is the last row of every answer and there is exactly one. |
| `field_1` | string | - | Windows, Linux, macOS | `9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08` | match, unverified and resume: the SHA-256 of the file (resume: of the digest it continues), 64 lower-case hex digits. volume: the mount point. gap: the scope not covered. volumes_dropped and gaps_dropped: how many rows were left out. not_indexed: other_streams, the content streams beside the default data stream that filesystems on the device keep and the index does not hold. coverage: complete or partial. find: ok, invalid or failed. |
| `field_2` | string | - | Windows, Linux, macOS | `/srv/data/report-2026.pdf` | match and unverified: the path of the file, with each byte outside well-formed printable UTF-8 and each % \| \ written as %XX; empty when the path does not fit a row, in which case at= finds it. resume: empty. volume: the filesystem type. gap: the reason. coverage: the reasons with their counts, or "-". find: the reason, a closed token, or "-". |
| `field_3` | string | - | Windows, Linux, macOS | `48213` | match: the size in bytes as stored. unverified and resume: -. volume: the volume state. gap: entries=<n> or entries=unknown. find: digests=<n>. |
| `field_4` | string | - | Windows, Linux, macOS | `1763251200` | match: the time the file was hashed, in seconds since the epoch. unverified and resume: -. volume: gen=<n>, the volume coverage generation. find: matches=<n>. |
| `field_5` | string | - | Windows, Linux, macOS | `vol=1` | match and unverified: vol=<id>, the volume the file is on. resume: -. volume: reconciled=<time>. find: unverified=<n>. |
| `field_6` | string | - | Windows, Linux, macOS | `gen=3` | match and unverified: gen=<n>, the generation of that volume when the answer was read. resume: -. volume: changed=<time>. find: cut=<n>, the digests whose last shown row carries more=1, a resume row counted. |
| `field_7` | string | - | Windows, Linux, macOS | `at=412.1` | match, unverified and resume: at=<file row>.<path row>, the position of this name (resume: the last row read) in the index, passed back as after= with that digest alone to read the names that follow it. find: unnamed=<n>, the match rows whose path is empty. |
| `field_8` | string | - | Windows, Linux, macOS | `indexed` | match: indexed, the digest is the one the index stored, or verified, the device read the file again to that digest. unverified: why it could not (mismatch, unstable, unreadable, busy, timeout, volume_not_attached, scope_unavailable, excluded, budget, interrupted or not_running; not_running also answers a lookup posted to a closed queue). resume: excluded, an exclusion hid every row read. find: volumes=<n>, the volume rows. |
| `field_9` | string | - | Windows, Linux, macOS | `more=0` | match and unverified: more=1 on the last shown row of a digest that has further stored names, else more=0. resume: more=1. find: gaps=<n>, the gap rows. |
| `field_10` | string | - | Windows, Linux, macOS | `rows=7` | find: rows=<n>, the number of rows before this one. |

**`crossplatform.imprint.status` — `row_kind|field_1|field_2|field_3|field_4|field_5|field_6`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `indexing` `store` `baseline` `tags` `notify` `exclusion` `exclusions_dropped` `volume` `volumes_dropped` `gap` `gaps_dropped` `not_indexed` `coverage` `status` | Windows, Linux, macOS | `indexing` | Row shape discriminator (field 0). The status row is the last row of every answer and there is exactly one. |
| `field_1` | string | - | Windows, Linux, macOS | `state` | indexing: the word state. store: data_bytes, physical_bytes or entries. baseline: why the baseline is not indexing, or running. tags: key, or the mount point of a volume. notify: the mount point. exclusion: the excluded directory, with each byte outside well-formed printable UTF-8 and each % \| \ written as %XX. exclusions_dropped, volumes_dropped and gaps_dropped: how many rows were left out. volume: the mount point. gap: the scope not covered. not_indexed: other_streams, the content streams beside the default data stream that filesystems on the device keep and the index does not hold. coverage: complete or partial. status: ok or failed. |
| `field_2` | string | - | Windows, Linux, macOS | `active` | indexing: off, disabled_budget_too_small, measurement_failed, budget_reduction_pending, capped, paused_low_disk or active. store: the figure in whole bytes or entries, or unknown. tags: for key, the state of the tag key (off, pending, ready, unsupported, timeout, busy or unavailable:<reason>); for a mount, capable=yes once a tag write succeeded there, else capable=unproven. notify: live when a change-journal position is stored for the volume (the indexing row and the volume state say whether it is being read), else reconcile_only (it is current only after a reconcile pass). exclusion: not_seen. volume: the filesystem type. gap: the reason. coverage: the reasons with their counts, or "-". status: the reason, a closed token, or "-". |
| `field_3` | string | - | Windows, Linux, macOS | `current` | volume: the volume state. tags (a mount): written=<n>, the tags written. gap: entries=<n> or entries=unknown. status: volumes=<n>. |
| `field_4` | string | - | Windows, Linux, macOS | `gen=3` | volume: gen=<n>, the volume coverage generation. tags (a mount): hits=<n>, the tags a hash confirmed (a lead it matched, or a tag already right). status: gaps=<n>. |
| `field_5` | string | - | Windows, Linux, macOS | `reconciled=1763251200` | volume: reconciled=<time>, seconds since the epoch. tags (a mount): misses=<n>, the leads a hash refuted. status: exclusions=<n>, the exclusion rows. |
| `field_6` | string | - | Windows, Linux, macOS | `changed=1763251200` | volume: changed=<time>, seconds since the epoch. tags (a mount): refused=<n>, the tag writes that set no tag (refused by the file or volume, failed, timed out or busy). status: rows=<n>, the number of rows before this one. |
<!-- END GENERATED -->

### Result status

Surfaced as `plugin_result_status` on the command response.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | full | none | `configure` answered the settings, with or without a change; or a `find` or `status` answer whose `coverage` row reads `complete` |
| `OK` | partial | none | a `find` or `status` answer whose `coverage` row reads `partial` (the answer is whole; the index is not) |
| `UNAVAILABLE` | unknown | `imprint:store_unavailable` | the store could not be opened at start, or `find` or `status` could not read it |
| `UNAVAILABLE` | unknown | `imprint:<fault>` | a `find` request was refused before the store was read; the fault is `no_digests`, `bad_digests`, `too_many_digests`, `bad_after`, `bad_sizes`, `too_many_sizes` or `bad_rehash`, and the trailer reads `find\|invalid\|<fault>` |
| `UNAVAILABLE` | unknown | `imprint:settings_unreadable` | the stored settings could not be read |
| `UNAVAILABLE` | unknown | `imprint:settings_not_saved` | the settings could not be stored; none of the request is kept |
| `UNAVAILABLE` | unknown | `windows:leg:exception` · `linux:leg:exception` · `macos:leg:exception` | the action failed inside the plugin; it answers one `error` row with this token |

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response, land in the ResponseStore (90-day default retention), and are queryable at `/api/responses/{id}` and exportable as JSON from `/api/responses/{id}/export`.
- **Not consumed by** the daily-sync device record, the Echo warehouse, DEX or metrics.
- **Sensitivity.** The `configure` rows are the settings, the indexing state, two byte counts and an entry count. They name no person, file or installed software, except that the `excluded_dirs` row carries the directory paths the operator named, which can be a user's home. A `find` answer names the paths of the files whose digest was asked for (a path can name a user) and an `exclusion` row of `status` names an operator's excluded directory, so every row of the plugin is stored and read at `Forensics:Read`. The store file sits in the agent data directory and holds every file name on the device's local volumes with each file's identity, size, times and SHA-256, so it is owner-only and is opened only when it can be made so; nothing in it leaves the device except the rows of a `find` or `status` answer. An entry stays in the store until it is evicted under the byte budget, removed because its directory was excluded, found absent by a pass, or overwritten by a later walk or digest pass; `enabled=false` keeps the index, a budget of 0 still keeps the names directly in a volume's root, and this build has no action that erases the index. A copied data directory carries the settings and the index with it. On Windows with `tags_enabled` on, the tag of a hashed file holds its digest in the clear: anyone who can read the file's extended attributes can read it, and a copy or backup that keeps extended attributes carries the tag, which does not verify for the copy.
- **Siblings:** `crossplatform.echo.configure` (another local store with its own byte budget).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-21 · interactive user (elevated) · leg-hash 4414b4b0579d

```
== action=configure
setting|enabled|true
setting|tags_enabled|true
setting|budget_bytes|4294967296
setting|free_disk_floor_bytes|1073741824
setting|excluded_dirs|[]
indexing|state|active
store|data_bytes|94208
store|physical_bytes|189000
store|entries|0
[result_status] OK / FULL

== action=find digests=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
volumes_dropped|0
gaps_dropped|0
coverage|partial|no_volume=1
find|ok|-|digests=1|matches=0|unverified=0|cut=0|unnamed=0|volumes=0|gaps=0|rows=3
[result_status] OK / PARTIAL

== action=status
indexing|state|active
store|data_bytes|94208
store|physical_bytes|189000
store|entries|0
baseline|starting
exclusions_dropped|0
volumes_dropped|0
gaps_dropped|0
coverage|partial|no_volume=1
status|ok|-|volumes=0|gaps=0|exclusions=0|rows=9
[result_status] OK / PARTIAL
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-23 · euid 501 · leg-hash 4414b4b0579d

```
== action=configure
setting|enabled|true
setting|tags_enabled|true
setting|budget_bytes|4294967296
setting|free_disk_floor_bytes|1073741824
setting|excluded_dirs|[]
indexing|state|active
store|data_bytes|98304
store|physical_bytes|197216
store|entries|0
[result_status] OK / FULL

== action=find digests=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
volumes_dropped|0
gaps_dropped|0
coverage|partial|no_volume=1
find|ok|-|digests=1|matches=0|unverified=0|cut=0|unnamed=0|volumes=0|gaps=0|rows=3
[result_status] OK / PARTIAL

== action=status
indexing|state|active
store|data_bytes|98304
store|physical_bytes|197216
store|entries|0
baseline|starting
tags|key|pending
exclusions_dropped|0
volumes_dropped|0
gaps_dropped|0
coverage|partial|no_volume=1
status|ok|-|volumes=0|gaps=0|exclusions=0|rows=10
[result_status] OK / PARTIAL
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-21 · euid 0 · leg-hash 4414b4b0579d

```
== action=configure
setting|enabled|true
setting|tags_enabled|true
setting|budget_bytes|4294967296
setting|free_disk_floor_bytes|1073741824
setting|excluded_dirs|[]
indexing|state|active
store|data_bytes|94208
store|physical_bytes|189000
store|entries|0
[result_status] OK / FULL

== action=find digests=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
volumes_dropped|0
gaps_dropped|0
coverage|partial|no_volume=1
find|ok|-|digests=1|matches=0|unverified=0|cut=0|unnamed=0|volumes=0|gaps=0|rows=3
[result_status] OK / PARTIAL

== action=status
indexing|state|active
store|data_bytes|94208
store|physical_bytes|189000
store|entries|0
baseline|starting
exclusions_dropped|0
volumes_dropped|0
gaps_dropped|0
coverage|partial|no_volume=1
status|ok|-|volumes=0|gaps=0|exclusions=0|rows=9
[result_status] OK / PARTIAL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **`indexing|state|active` means the store is open and inside its budget.** It does not say the baseline has finished: the walk and the digest pass run in the background and only while the device is not busy, and the entry count grows as slices commit. A volume reads `building` for the baseline, `reconciling` for the length of every later pass (once a day, 24 hours after the last pass ended, and after lost change records) and `current` only after a pass that ended with nothing left out (no gap, failed, evicted or unadmitted row, no directory marked for removal); `current` does not say the index holds a name created after the pass listed its directory. Files waiting for a hash make an answer partial and never change a state. `status` returns the indexing state, each volume's state with the scopes it does not cover and a `coverage` row that reads complete or partial; the agent log also carries the verdict each time a digest pass ends. On Windows the change journal lists such a name between passes ("Change notifications"); macOS and Linux have no change feed in this plugin.
2. **The switch is local to the device.** `enabled=false` stops index writes, the walk, the hashing and maintenance on that device only, from its next step: nothing is stored after it, and a file being hashed ends at its next read (a read stalled in the operating system is left behind after the agent's give-up grace). The server kill switch (`PUT /api/v1/plugin-config/imprint/kill-switch?action=configure`) stops the server sending `configure`; it does not turn the index off.
3. **Only proven corruption moves the store.** A store that fails the integrity check or is not a database is set aside beside itself as `imprint.db.corrupt-<time>` and an empty store is built. Any other open failure (busy, I/O, permission, cannot open) fails closed and moves nothing.
4. **The budget evicts and does not restore.** A budget under 64 MiB is stored, stops admission (the baseline stores nothing) and still evicts to the budget: the state reads `disabled_budget_too_small` until the budget is raised, and at 16 MiB or less (0 included) every directory below a volume root is evicted. Lowering the budget evicts the coldest directories first, and raising it again does not bring them back. `enabled=false` is how to stop indexing and keep the index.
5. **What the walk cannot see or does not walk.** A stamp is a file's identity, size and times: a file rewritten after its digest was recorded keeps the old digest until a pass over its volume lists it again, a day after the last pass ended plus the time the pass takes to reach it, or, on a Windows volume whose journal the agent reads, until its record is read. The walk is not a snapshot: a name created behind a pass's position (between two slices, or between two pages of a directory) can be missing from the index until the next pass, and a name removed behind it stays until then (a `live` Windows volume lists both as their records are read). A file is told unchanged by its device, file id, creation time where the filesystem reports one (Linux through `statx`, macOS always, Windows from the file's basic information) and its size, modification time and change time; where there is no creation time the answer rests on the id and the times alone (`times_only`), and a file replaced by another that took the same id, size and times is not told apart. A listing or stamp that does not answer in its deadline drops its slice and the walk position stands; at the third deadline passed in a row the slice is kept with a `failed` coverage row for what did not answer, and the walk goes on. A call that never returns holds up its own volume only, until it returns or the agent restarts (on Windows each volume has a second slot for the handle hash, so a file read that never returns holds up its own volume's hashing only); a mount table read or volume list that never returns stops the whole walk. A shutdown ends the wait for a stalled listing, stamp, hash, mount table read or free-space probe within two seconds. The store's own calls wait for the store lock and run their statements under a 30 s deadline (the integrity check of an open under 120 s plus 120 s for each GiB of the file); a stop that arrives while `init` opens the store waits for the open, because the integrity check is not interrupted. A system call that itself blocks inside SQLite or the file system, the file checks of an open and the close of the store are not bounded. Merging coverage rows at their ceiling also removes the parent's remaining names; the next pass lists them again and stores what the budget admits. A directory is listed again from its start by each slice that works in it, and a directory that lost many names is cleared one batch (at most 500 names) a slice. The FAT family and, on Windows, any volume that is not NTFS have no stable file ids; a Windows drive that is not fixed is not walked, and a Windows volume reached only through a folder has no volume row (the volume that holds the folder carries one `excluded` row for it); a plan holds at most 64 volumes in byte order of the mount path, and on a Linux or macOS device with more, the rest are not walked and the first volume walked carries one `plan_partial` gap row; a mount table the reader cannot read whole (more than 16,384 kept mounts plus covered network or overlay mount points, one that is both counting twice), or on Linux one whose overlays cost more than the shared plan's judging bound, is not walked, and a volume it does not name is not reported detached; a filesystem that reports no creation time for a volume's root cannot show that the volume was replaced by another at the same mount point. A Windows placeholder row carries no size and no time, because the file is never opened, and a file whose hash timed out stays pending and is retried by the hourly rule. A stored name that names another object by the time its file is hashed (a file replaced by a rename-save or a package update) stays pending as `identity_mismatch` and is not read; the next pass over its volume lists the name and stores the other object. On Windows a junction and a file symbolic link at a file's name are both `link`. The pass length on a large volume, the store-call deadline on a default-budget store and the deadlines on a rotating disk and on a Windows cold cache are unmeasured.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/imprint/src/imprint_baseline.cpp` · `agents/plugins/imprint/src/imprint_baseline.hpp` · `agents/plugins/imprint/src/imprint_budget.hpp` · `agents/plugins/imprint/src/imprint_db.cpp` · `agents/plugins/imprint/src/imprint_db.hpp` · `agents/plugins/imprint/src/imprint_evidence.hpp` · `agents/plugins/imprint/src/imprint_exclusions.hpp` · `agents/plugins/imprint/src/imprint_find.hpp` · `agents/plugins/imprint/src/imprint_fs.hpp` · `agents/plugins/imprint/src/imprint_fs_posix.cpp` · `agents/plugins/imprint/src/imprint_fs_win.cpp` · `agents/plugins/imprint/src/imprint_maintenance.cpp` · `agents/plugins/imprint/src/imprint_maintenance.hpp` · `agents/plugins/imprint/src/imprint_notify.hpp` · `agents/plugins/imprint/src/imprint_plugin.cpp` · `agents/plugins/imprint/src/imprint_rows.hpp` · `agents/plugins/imprint/src/imprint_verdict.hpp` · `agents/plugins/imprint/src/imprint_volumes.hpp`
- Definitions: `content/definitions/imprint.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_imprint.hpp`
- Tests: `tests/test_imprint_definition.py` · `tests/test_imprint_source_tripwire.py` · `tests/unit/test_imprint_baseline.cpp` · `tests/unit/test_imprint_budget.cpp` · `tests/unit/test_imprint_db.cpp` · `tests/unit/test_imprint_evidence.cpp` · `tests/unit/test_imprint_exclusions.cpp` · `tests/unit/test_imprint_find.cpp` · `tests/unit/test_imprint_fs_posix.cpp` · `tests/unit/test_imprint_fs_win.cpp` · `tests/unit/test_imprint_local_dispatcher.cpp` · `tests/unit/test_imprint_notify.cpp` · `tests/unit/test_imprint_verdict.cpp` · `tests/unit/test_imprint_volumes.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/20261213-adr-imprint-and-renumber.changed.md` · `changelog.d/20261213-imprint-plugin-skeleton.added.md` · `changelog.d/20261214-imprint-baseline.added.md` · `changelog.d/20261217-imprint-reconcile-coverage.added.md` · `changelog.d/20261219-imprint-digest-lookup.added.md` · `changelog.d/20261221-imprint-windows-file-tag.added.md` · `changelog.d/20261222-imprint-followups.fixed.md` · `changelog.d/20261223-imprint-macos-file-tag.added.md` · `changelog.d/20261228-imprint-windows-change-journal.added.md`
<!-- END GENERATED -->
