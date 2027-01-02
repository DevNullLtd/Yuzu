# Imprint engineering plan

The mechanism-level plan behind [ADR-3019](adr/3019-imprint-retained-file-identity-index.md): the evidence
that a file is unchanged on each operating system, how the SQLite store keeps inside the byte budget, which
mounts the index sees, every number the code holds, what is and is not stated about fleet latency, how
`imprint_db.cpp` is to be split, and which readiness conditions are still open. The guide for people who run
Imprint is [imprint.md](imprint.md); the decision record is the ADR, which leaves these questions to this page.

Every figure below is quoted from the code at this build, with the file that holds it. A figure marked
**unmeasured** is a limit or a default that no run on a real host has shown to hold; it is stated so it is
not read as a result.

## 1. Evidence that a file is unchanged (ADR-3019 D6, D7)

One pure decision, `judge_unchanged` (`imprint_evidence.hpp`), serves the walk and the digest batch. It
compares the device the file was read from, the file id, the incarnation where there is one, and the
continuity: size, modification time and change time (`continuity_of`, `imprint_baseline.hpp`, layout version 1).
A change-journal record (Windows) is only a lead to list a directory again, and macOS and Linux read no
change notification, so nothing else can say a file is unchanged.

| | Linux | macOS | Windows (NTFS) |
|---|---|---|---|
| Device | the device number of the open descriptor | the same | the volume serial number |
| File id | the inode number | the inode number | the 64-bit file index (two 32-bit halves) |
| Incarnation | the creation time in whole seconds, through `statx`, where the filesystem records it and reports a time after the epoch | the creation time in whole seconds from `st_birthtimespec`, where it is after the epoch | the creation time in whole seconds from the file's basic information; a zero reads as none |
| Size and modification time | `fstat` on the held descriptor | the same | the file information of the held handle |
| Change time | `st_ctime` | `st_ctime` | the `ChangeTime` of the basic information, whatever the volume reports |
| Strength of `same` | `incarnation` where a creation time is stored, else `times_only` | `incarnation` | `incarnation`; `times_only` for a file with a zero creation time |
| Volume in a tag's binding | none: Linux writes no tag | the volume's UUID folded to 64 bits (the device number is not a volume identity: [darwin-compat](darwin-compat.md)); the stamp keeps the device number | the volume serial number |

- **What `times_only` rests on.** The id, the size and the three times. A file replaced by another that took
  the same id, size and times is not told apart, and neither are two files that took the same id inside the
  same second where the creation time is the incarnation.
- **A row with no incarnation** whose file reports one is judged `changed`, so the row is stamped again and
  carries one from then on.
- **Evidence the code does not have.** A content hash is never compared in the walk: a digest is recorded only by
  the digest pass, from a stable read of the row's own file. A change-journal record is never evidence about a
  file. macOS file events (ADR-3019 D6, roadmap PR13) and Linux filesystem-wide notification (D6) are proposed
  and are not read.

## 2. SQLite space accounting inside the byte budget (ADR-3019 D8)

The budget caps what the store holds: the database pages plus the write-ahead log (`storage_bytes`,
`imprint_db.cpp`). The arithmetic, all in whole pages (`imprint_budget.hpp`):

| Quantity | Value | Where |
|---|---|---|
| Default budget | 4 GiB | `kDefaultBudgetBytes` |
| Minimum budget for admission | 64 MiB | `kMinBudgetBytes` |
| Log allowance | 16 MiB | `kWalAllowanceBytes`, also `journal_size_limit` |
| Page ceiling | (budget minus 16 MiB) / page size | `hard_ceiling_pages` |
| Admission stops | 32 MiB below the ceiling | `kMaintenanceHeadroomBytes` |
| Free-disk floor | 1 GiB | `kDefaultFreeDiskFloorBytes` |
| Rows per slice | 400 names or 512 KiB | `kSliceEntries`, `kSliceBytes` |
| Log per entry, worst case | 34 KiB (a 765-byte name, 4 million files) | `kLogBytesPerEntry` |
| One slice's worst log | 400 x 34 KiB, which a `static_assert` holds inside the 16 MiB allowance | `imprint_baseline.hpp` |
| Eviction or removal batch | 500 names, which wrote 12 MiB of log on that store | `kCoalesceBatchRows`, `kPurgeBatchRows`, `kBatchRows` |
| Coverage rows per volume | 4096, then sibling rows are replaced by their parent | `kMaxCoverageRows` |
| One merge | at most 4096 directories and 4096 names | `kMaxCoalesceDirs`, `kMaxCoalesceNames` |

- **Why the ceiling holds.** The page ceiling is a SQLite `max_page_count`, so the database file cannot pass it.
  The log is bounded by the rows one transaction writes, and every writing transaction has a row limit whose
  worst log is inside the allowance. A reader that holds the log open keeps it from being folded back; admission
  reads the log, and the store reads `capped` while pages and log exceed the budget.
- **Bytes per file.** ADR-3019 records about 230 bytes per file on a synthetic million-file index. At the
  default budget that is about 18.7 million files (4 294 967 296 / 230): arithmetic on the ADR's figure, **not**
  a measurement of a real device.
- **Order of work when over budget.** Eviction takes the coldest directory first (`kColdestDirSql`), writes a
  coverage row naming the scope, and runs even with the store full and the disk under the floor. Trimming then
  hands freed pages back in batches of 256 pages (`kBatchPages`).
- **What is never evicted.** The names directly in a volume's root. A store over its budget that holds nothing
  else is left as it is and the worker logs that nothing is left to evict.
- **Measurement failure.** A failed measurement is `measurement_failed` and admits nothing; it is never zero.

## 3. Overlay and mount views (ADR-3019 D3)

The plan reads the mount table (Linux and macOS) or the volume list (Windows) at every step
(`imprint_volumes.hpp`, `file_search_volume_plan.hpp`).

- **Linux.** A mount is walked when its filesystem type is on the allow-list of local types. The one overlay at `/`
  is walked when every layer is a plain absolute directory on a local filesystem. Any other overlay is not
  walked, because the merged directory of a container on its host is not a volume of the host. A network mount
  and everything below it is never opened.
- **macOS.** The system and data volume duplicates are excluded and reported, so the pair is indexed once.
  `/var`, `/tmp` and `/etc` are matched with their `/private` spelling as well.
- **Windows.** Fixed NTFS drives with a drive letter are indexed. A removable drive (`not_fixed`), another
  filesystem (`no_stable_file_id`) and a volume mounted only on a folder (`mounted_folder`) are reported, not
  indexed.
- **Keys and identity.** A volume is kept under its filesystem type, root field and mount point, never the
  device number, which changes between boots. A root that answers with another identity marks the old tree for
  removal and begins the volume again.
- **Bounds.** A plan holds at most 64 volumes, in byte order of the mount path; a mount table of more than 16 384
  mounts, or one that could not be read whole, is not walked and detaches nothing. A local filesystem mounted
  during a slice is walked under the enclosing volume and under its own until the parent's next pass lists the
  directory.

## 4. Numeric thresholds

| Number | Value | Where |
|---|---|---|
| Reconcile interval | 24 hours after a pass ended | `kReconcileIntervalSeconds`, `imprint_verdict.hpp` |
| Digest retry interval | 1 hour | `kDigestRetryInterval` |
| Worker tick | 60 s, at most 8 batches of 500 rows or 256 pages | `kTickInterval`, `kMaxBatchesPerTick` |
| Walk slice | at most 10 s | `GovernorLimits::slice` |
| Digest batch | at most 32 files or 10 s | `kDigestBatchFiles`, `kDigestBatchWindow` |
| Stalls before a slice is kept | 3 deadline stalls, or 3 idle slices, in a row | `kMaxStalls` |
| Hash duty | 50 percent, read in 64 KiB steps | `GovernorLimits::duty_percent`, `kHashPaceBytes` |
| Device busy | CPU 90 percent (clear 70), disk 25 ms (clear 15), memory 90 percent (clear 80), battery under 20 percent (clear 25) | `LoadLimits` |
| Load reading and pause | read every 2 s; a busy pause of 1 s; 3 busy readings end a slice | `LoadLimits` |
| Page deadline | 60 s | `kWalkPageDeadline` |
| Stamp, mount table, free-space deadlines | 10 s, 10 s, 5 s | `kWalkStampDeadline`, `kWalkMountsDeadline`, `kWalkSpaceDeadline` |
| Handle hash deadline | 2 s plus 1 s per 4 MiB, at most 30 minutes; the Imprint hash stretches it by 100/duty, within the slice limit, and the walk-read call adds 10 s | `handle_hash_deadline`, `paced_hash_deadline`, ADR-3008 D6 |
| Store call deadline | 30 s; open 120 s plus 120 s per GiB | `kStoreCallDeadline`, `kStoreOpenDeadline` |
| Walk-read slots | 384 (read, root) pairs: 96 roots on Windows, 128 elsewhere | ADR-3008 D6 |
| Excluded directories | 256 entries of at most 4096 bytes | `kMaxExcludedDirs`, `kMaxExcludedDirBytes` |
| Names a directory loses per slice | 500 | `kPurgeBatchRows` |
| Change-journal read deadline | 5 s for each of the two journal reads | `kUsnJournalDeadline`, `win_ntfs_enum.hpp` |
| Change-journal drain steps with no progress | 4 in a row, then records are taken as lost | `kNotifyStuckSteps`, `imprint_notify.hpp` |
| Passes started for lost change records | at most one a volume an hour | `kNotifyGapPassInterval`, `imprint_baseline.hpp` |
| Position written with nothing to list | at most once a volume an hour | `kNotifyPersistInterval`, `imprint_baseline.hpp` |

The slice, stall, load, duty and back-off values are reasoned defaults and are **unmeasured** on a saturated
disk (`file_search_governor.hpp`). The handle-hash figures were measured on one Windows host as that header
states; a release build, a rotating disk, a network share and ReFS are **unmeasured**. The walk and hash deadlines on
a real rotating disk and on a Windows cold cache are **unmeasured** (owner ruling 2026-12-18, ADR-3008 D6).
The store-call deadline on a store at the default budget and the length of a reconcile pass on a large volume
are **unmeasured**. The two change-journal reads are measured on one SSD host only (ADR-3008 D6); a rotating disk, the
first read after a restart and a release build are **unmeasured**.

## 5. Fleet latency targets

ADR-3019 states the goal as an estate-wide exact-file question answered "in seconds, not walks". This build
has no search and no figure for it, so the page states none: a target is set once the search exists and its
dispatch, per-device answer and slowest-device time have been measured on real fleets of each size. What this
build does bound, per device, is how stale an index can be:

- a new or changed file appears after the next pass over its volume, at most 24 hours after the last pass ended
  plus the time the pass takes to reach it, and its digest follows from the digest pass;
- a removed name leaves the index in the same pass, at most 500 names a slice;
- a device that has not answered, a volume that reads `reconciling` and a file waiting for a hash each make an
  answer partial (`verdict_of`), never absent.

## 6. Split plan for `imprint_db.cpp`

`imprint_db.cpp` is 3 011 lines holding one class, `ImprintDb`. The split is by translation unit, with the
class, its header and its single store connection unchanged: no new store class, no new thread, no behaviour
change. It lands as a separate PR of mechanical moves, one commit for each unit moved, each building and passing
the `[imprint]` tests.

| Unit | Takes | Today's lines |
|---|---|---|
| `imprint_db_sql.hpp` (internal) | the statement helpers (`prepare`, `bind_all`, `run_write`, the per-slice statement cache) | the anonymous namespace |
| `imprint_db.cpp` (stays) | the open path, quarantine, schema, pragmas, the store-call guard, `request_stop`, `wait_while_busy`, `in_write_txn` | 1 to 720 |
| `imprint_db_settings.cpp` | `settings`, `fenced_settings`, `update_settings`, `fence_holds_locked` | 723 to 880, 1633 to 1653 |
| `imprint_db_volumes.cpp` | volume rows, state settling, facts, `apply_volume_sync` | 881 to 1057, 1304 to 1500, 1771 to 1881 |
| `imprint_db_walk.cpp` | progress, `begin_pass`, `apply_enumeration`, files and paths, doomed marks, purge, `absent_in_range` | 1024 to 1057, 1502 to 1632, 1654 to 1702, 1921 to 2411 |
| `imprint_db_digest.cpp` | `pending_batch`, the digest cursor, `record_digest`, `set_hash_state`, `refresh_file`, `mark_digest_pass` | 1058 to 1138, 1703 to 1770, 1882 to 1920 |
| `imprint_db_coverage.cpp` | `record_coverage`, `coverage`, `ensure_dir` | 1139 to 1303 |
| `imprint_db_budget.cpp` | storage accounting, `apply_budget`, the indexing state, `admit`, eviction, coalescing, trimming, `make_room`, `enforce_budget` | 2412 to 3011 |

Constraints the split keeps: the one `fs::permissions(` call stays in `imprint_db.cpp`, which is its home in
`tests/test_imprint_source_tripwire.py`; every new file is added to the plugin's `meson.build` and to the
tripwire's source list in the same commit; the move touches no SQL text, so the pinned statement constants and
query-plan tests stand as they are. The helper header goes first because every unit includes it.

## 7. Decisions not built

Clauses of ADR-3019 that no code in this build carries. Each is marked *Proposed* here so the plan does not
read as describing them, and each names the Imprint pull request that is to build it. Nothing in the agent, the
catalogue or the user guide ([imprint.md](imprint.md)) relies on any of them.

| Marker | What is not built | Where it is to be built |
|---|---|---|
| Proposed (ADR-3019 D10, not built) | Skipping the confirming hash of a file whose tag was set by reading the volume's change-journal record. This build hashes such a file a second time on the same handle. | No pull request is assigned: this build keeps the confirming hash |
| Proposed (ADR-3019 D14, not built) | The tag-removal action: removing the tags Imprint wrote, with its own permission, targeting, confirmation and audit. This build's switch only stops reading and writing tags and removes none. | The controls pull request (PR14) |
| Proposed (ADR-3019 D14, not built) | The purge action: its own permission, targeting, confirmation and audit. This build has no operator action that deletes retained entries; they leave the store only through the settings, exclusions and the byte budget. | The controls pull request (PR14) |
| Proposed (ADR-3019 D3, not built) | The label "historical" on the retained entries of a detached volume. A volume the plan does not name, while the plan lists every volume of the device, reads `detached` and keeps its entries (an answer that covers it stays partial), but no entry carries a label of its own. | The controls pull request (PR14) |
| Proposed (ADR-3019 D3, not built) | Fixed Windows drives the baseline leaves out: non-NTFS fixed volumes (ReFS) and volumes mounted only on a folder. A non-NTFS volume has its own `unsupported` row and a folder mount is one `excluded` coverage row on the volume that holds it, so neither is indexed and both are reported. | The fixed-drives pull request (PR14b) |
| Proposed (ADR-3019 D6, not built) | Per-volume state reported to the server on a schedule. `imprint.status` answers each device's per-volume state in place when asked; nothing carries it to the server unasked, and no server store holds it. | No pull request is assigned: the state is read from the device when asked |
| Proposed (ADR-3019 D13, not built) | Named (alternate data) streams. Only the default data stream of a file is read, under every name of a hard link; the store has a stream-name column and no code in this build fills it. A find or status answer from a device whose filesystems keep other content streams names them as not indexed in one `not_indexed` row, and the verdict reads `complete` when the default data streams are covered. | No pull request is assigned: the first release's scope is the default stream and every hard-link name (owner ruling) |

## 8. Readiness conditions still open

ADR-3019's Confirmation lists what must hold on a real device before Imprint is called ready on an operating
system. This table names a condition that is recorded here and not closed.

| Condition | Measured (NTFS, a local Windows host, real-time scanning on) | Open |
|---|---|---|
| Confirmation 6: the effect of tag writes on backup, sync, file-integrity and signature-verification tools is recorded | A tag set moves the file's extended attributes and change time, and not its data, size or modification time. The change time's tick is coarse, so a set inside the tick of the stored change time leaves it as it was. Real-time scanning of a path outside its exclusions took the same time, within noise, as an excluded path. | Backup, sync, file-integrity and signature-verification tools were not run. The cloud sync client was signed out, so no placeholder window was reached. Each is a run on a host that has the tool. |

**Confirmation 6 on macOS** (one Mac, macOS 27.3.1, arm64, a local APFS volume, an ordinary user; run once on 2026-12-23). A tag set moves the file's change time and not its data, size or modification time (`xattr -w` and `fsetxattr` both). Copy and archive tools on a file that carried the attribute: `cp` (no flag, `-p`, `-c`), `ditto`, `tar` and `rsync -aE` kept it, a move on the same volume kept it and a hard link is the same file; `rsync -a`, `zip` with `unzip` and `tar` with `COPYFILE_DISABLE=1` dropped it. An ad-hoc signed application bundle passed `codesign --verify --deep --strict` with the attribute set on its executable, a resource and its `Info.plist`. Tag cases on a second APFS volume (a disk image, its own UUID) ran and passed; on a FAT volume they skip naming the file system. Not measured: backup, sync, file-integrity and real-time scanning tools, a move to another volume, root, a network volume, HFS+ and a cold cache; each is a run on a host that has the tool or the setup.
