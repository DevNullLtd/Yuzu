# Imprint

What Imprint is, what this build of it does, how it builds its first index of a device, how its store
stays inside a byte budget, and how to switch it and size it. Part A is the guide for people who run it. Part B is the architecture overview for
people who change the code.

Decision record: [ADR-3019](adr/3019-imprint-retained-file-identity-index.md). The plugin reference
(actions, rows, result status, samples) is the [imprint README](../agents/plugins/imprint/README.md); this
page does not restate its tables. The disk walk it sits beside is described in
[the shared walker](shared-walker.md). The mechanism behind it (the evidence for "unchanged" on each OS, the
space accounting, the mount views, every threshold and the split plan for `imprint_db.cpp`) is the
[engineering plan](imprint-engineering-plan.md).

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
under its own load, and the reconcile pass that walks each volume again once a day and keeps the index
accurate (section 4). It answers a lookup by digest, `imprint.find` (section 7.1), and states the index's own
state, `imprint.status` (section 7.2); both read the store and start no walk. On Windows it also writes a
tag on each NTFS file it hashes, and on macOS on each regular file on APFS, and uses a tag as a lead when it
rebuilds (section 4, "The tag"); on Linux it writes none.

On Windows the index also follows each NTFS volume's change journal between passes (section 4, "Change
notifications"). **Proposed (ADR-3019 D1 and D6, not built):** change notification on macOS and Linux.

| It is | It is not |
|---|---|
| A plugin with three actions, `configure`, `find` and `status`, and its own store file | A replacement for the disk walk, which stays for name, pattern and package searches |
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
refused, the schema version is not 4) fails closed: the plugin stays loaded, every call answers a failed status row naming the cause,
and nothing is moved or recreated. A file that fails SQLite's integrity check, or is not a database, is set
aside beside itself as `imprint.db.corrupt-<time>` and an empty store is built.

A store whose schema version is not 4 is refused as above and is never converted or moved aside: delete
`imprint.db` to start from an empty index.

## 3. The store

The tables below are this build's design, not text of the ADR (the ADR names the four kinds of record in
prose and gives no schema). The schema version is 4.

| Table | Holds |
|---|---|
| `config` | the schema version and the five settings |
| `volumes` | one row per local volume the baseline has named: its state, whether it can carry a tag, the notification position (on Windows the journal's id and the next record to read), the last pass that ended clean (the coverage generation) and when the last pass ended |
| `dirs` | one row per directory that holds or held entries, so a subtree can be evicted whole and named in coverage, and a mark on the top of a subtree whose removal is under way |
| `files` | one row per file content stream: a 16-byte file id, the incarnation, size, times, the SHA-256 and its state, and, on a file waiting for a hash, the digest its tag leads to |
| `paths` | one row per name of a file, so a hard-linked file has several |
| `coverage` | one row per scope, kind and reason not covered (excluded, evicted, unadmitted, gap or failed), with the pass that wrote it: 0 for a row the settings or the plan wrote |
| `baseline_progress` | one row per volume being indexed: whether its walk is under way, the position it resumes from, the exclusion list it was planned under, the pass it belongs to (1 is the baseline) and how many slices of that pass moved nothing |
| `held_names` | the names a change batch's listings lack, held until every listing of the batch is stored (section 4) |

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
default data stream of a file is read and indexed. The other content streams some filesystems keep (the
alternate data streams of NTFS and ReFS, the resource forks of APFS and HFS+) are not indexed, and an answer
from a device that holds such a filesystem says so (section 7.1, `not_indexed`). A directory is stored when it
holds a name. Each file keeps the identity, size and times its filesystem reports, and its SHA-256 follows
later (below).

**Which volumes.** Every step reads the device's mount table (Linux and macOS) or volume list (Windows)
and plans from it: one unit for each local volume the baseline can walk. A volume it can name and cannot
index gets its own volume row in state `unsupported` and a coverage row naming why: a filesystem whose
file ids are not stable (the FAT family, or any Windows volume that is not NTFS) and a Windows drive that
is not fixed (`not_fixed`). A Windows volume reached only through a folder (`mounted_folder`) is not a drive
of its own: it has no volume row, and the volume that holds the folder carries one `excluded` coverage row
for it. A mount table the reader could not read whole, one that holds more than 16,384 kept mounts plus
covered network or overlay mount points (one that is both counting twice), or on Linux one whose
overlays cost more than the shared plan's judging bound, is not
walked at all: the plan changes no row, and a volume it does not name is not reported detached. A Linux or
macOS device indexes a removable volume while it is attached and keeps its entries after it is detached. A
Windows device indexes its fixed NTFS drives that have a drive letter (ADR-3019 D3).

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
smallest first, in batches of at most 32 files or ten seconds. The walk comes first (a decision of this build,
not ADR text): while a volume that answers is being walked, a step takes one slice of it and hashes nothing. A
volume whose read does not answer is passed over for that step, so it holds back neither another volume's walk
nor the digests.

- **Held handle.** A file is hashed through the handle (Windows) or descriptor (Linux and macOS) that was
  opened, checked and stamped, never through a path that was checked earlier. A digest is recorded only
  when the file is the same object, with the same stamp, before and after the read, and only on the row that
  was hashed. A file that changed under the read stays pending, is stamped again and is hashed on a later
  pass. The stamp is compared with the row's evidence (below) before the file is read: a file is read only
  when its identity, size and times equal what an earlier step stored, and hold across the read. A file read
  from another device than its row's volume (`volume_mismatch`) or another object than the row names
  (`identity_mismatch`) stays pending and nothing is recorded.
- **Never read.** A cloud placeholder is skipped as `placeholder`, a link as `link` (on Windows a junction and
  a symbolic link alike), anything else that is not a regular file as `not_regular`; none is opened for its
  bytes. A file that cannot be opened is `unreadable` with its reason. On Windows the hash worker is given the
  view of cloud files that shows a placeholder as one before it opens anything, and a worker that could not be
  given it reads nothing and answers `unsupported`.
- **Retries.** A pass that ends with files still pending (a timeout, a file another process holds open, a
  file that changed) is not begun again for an hour, unless a walk slice or a directory the change journal names has found entries since that pass began; it then begins at the next tick.

**Pace.** The baseline yields to the device. Before a step lists anything it reads the device's load, and a
busy device ends the step; the check repeats during a walk and during a digest pass, and a device that stays
busy ends the slice or batch. Inside a slice, listing is paced by a duty cycle and by a back-off for slow
listings. Every listing, stamp and hash runs on an agent-core worker at lowered disk priority. While a
file is hashed, the worker reads the device's load between its reads and naps and pauses by it; on Windows the
reads also run at background I/O priority. Every pause is the worker's own wait, which a stop request ends, so
unloading the plugin does not wait out a pause.

**After the switch is turned off.** Every baseline write is checked against the settings it ran under, in
the same transaction. A step that was running when the switch went off, or when the list changed, stores
nothing more: the write is refused and the next step reads the new settings. The step's cancel flag, set by a
committed `configure` and by a shutdown, ends a file being hashed at its next read, and the wait for a read
stalled in the operating system within the agent's give-up grace; the result of a hash that a settings change
overtook is refused.

**Reconciliation.** A volume whose pass has ended is walked again once a day: when 24 hours have passed
since the pass ended (`kReconcileIntervalSeconds`, a choice of this build, not ADR text), or at once when the
clock reads behind that time. Lost change records (below) also start a pass, at most one a volume an hour. The wall
clock only schedules a pass. What is current is decided by counters the
store holds (below). A pass is the same walk as the baseline, started again at the volume's root as pass N+1.
It takes the same slices, is fenced on the same settings, makes room under the same budget and resumes at its
last commit after a stop. Each entry a listing returns is judged against the stored row by the evidence
below:

- an entry the row still describes writes nothing and keeps its digest;
- an entry with another size or time, or whose file id or incarnation names another object, is stored again
  as pending, and the digest pass hashes it;
- a stored name that a completed directory range does not hold is removed with the file it leaves without a
  name, and a stored child directory it does not hold is marked for removal. At most 500 names go in one
  slice. A directory that lost more is cleared one batch a slice: the slice keeps the removals and nothing
  else, and the next slice lists the same range again (a change listing holds its removals, below);
- a subtree marked for removal (by a pass, by an exclusion change or by a replaced volume) is removed one
  batch of at most 500 names a step, before any volume is walked again. A volume that holds a marked
  directory is not walked and cannot read `current` until the last mark is gone. The mark is stored with the
  fact that caused it in one transaction, so a stop between batches resumes the removal.

A walk that stalls (its position would not move) ends its pass with a gap row, and the gap keeps the volume
from reading `current`. A pass keeps its own coverage rows, stamped with its number. A directory's counts add across the pages
of one listing and are replaced when the directory is listed again from its start, by a pass or by a change batch;
a pass that is begun again drops the rows it wrote. When a pass reaches its end, the walk rows
and the budget's `evicted` and `unadmitted` rows of every earlier pass are retired; a row the settings or
the plan wrote (pass 0) stands until the change that disproves it.

**Change notifications (Windows).** For a fixed NTFS volume whose journal the agent can read, the index also
follows the change journal between passes, so a change is listed without waiting for the next pass. macOS and
Linux capture no notifications.

- **Capture.** The journal's position is read before the volume is walked, when the volume is first seen and
  again as each pass begins, and is stored in that transaction, so a change made during a walk is read after
  it. A capture that fails as a reconcile pass begins leaves the stored position; one that fails as a walk
  begins again from the volume's root stores none.
- **A record is a lead.** The directory it names is listed again through the one walker (a directory that was
  created or renamed into place with everything under it), under the same exclusions, budget, fence and pace as
  a pass, and its entries are judged by the evidence below. A record that changes only extended attributes (the
  tag Imprint writes among them), or that lies under Imprint's own store or an excluded directory, lists
  nothing; an excluded name is dropped in memory and is never stored or logged.
- **Removed names.** A name a change listing lacks is held in `held_names`, not removed, until every listing of
  the batch is stored: a file moved between two directories of the batch is stored at its new path before its old
  name goes, so it keeps its row and digest. The held names are then removed at most 500 a write, and the
  position goes with the write that removes the last. A stop or a restart part way leaves the position, so the
  batch is read again, the names still held are dropped and its listings find them again. A listing that starts
  again drops the names it held, and lost records drop every one of the volume's. Dropped names go at most 500 a
  write, and all of them go before a batch is read or the listing is listed again.
- **Position.** The stored position moves only past records whose directories are stored and whose removed names
  are gone. Records that ask for nothing move it at most once an hour.
- **Lost records.** A journal that was deleted, made again or wrapped past the position, one that is being
  deleted or is not active, a refused read, names answered from another volume, a stored position that cannot be
  decoded (`position_unreadable`), one held for a volume that is not NTFS at a drive letter
  (`unsupported_volume`), a full read whose first record cannot be placed, and four steps in a row that get no
  answer or cannot move are each lost records. The volume gets a `gap` coverage row with the reason
  `notify_gap`, its position is dropped, and a pass is started from a new position: at once when no pass is
  walking, otherwise when the walking pass ends, and at most one a volume an hour. The volume reads `current`
  again only after a later pass ends clean. When the store will not take the row, the step ends as a store
  failure after the other volumes and the walk have had their turn; the volume's next turns write the row first
  and read no journal and list nothing until it is stored. Until then `find` and `status` show the volume
  `reconciling` with its volume-wide gap, and the `coverage` row reads `partial` with
  `loss_unrecorded=<volumes>`. The mark is held in memory: after a restart the stored position is read again.
- **Not available.** A volume whose journal cannot be read when its position is captured (it has none, or the
  open of its volume device is refused) is kept by reconciliation only, and `status` says so (section 7.2).
  Windows decides the volume-device open per volume. Measured 2026-12-30 on one Windows 11 host: a non-elevated
  token of an administrator account (Administrators deny-only, medium integrity) was refused on the system drive
  and admitted on a VHDX data volume; no standard user account was used. A volume whose open is refused is
  `reconcile_only`. Imprint creates and resizes no journal and enables no privilege.

**Evidence that a file is unchanged.** One decision, `judge_unchanged`, is made by the walk, for each entry
it lists, inside the slice's transaction, and by the digest batch, for the file it is about to hash, so the
two cannot disagree. It compares the device the file was read from, its file id, its incarnation where the
filesystem reports one, and the size, modification time and change time (the continuity).

| Answer | Meaning | What the row does |
|---|---|---|
| `same` | nothing the evidence covers differs | stands; its digest is kept |
| `changed` | the same object with another size or time, a stored row with no continuity, or a stored row with no incarnation whose file reports one | is stamped again; its digest is pending |
| `other_object` | another file id, or another incarnation of the id | is stamped again; its digest is pending |
| `other_volume` | the file was read from another device than the row's | stays pending as `volume_mismatch`; nothing is recorded |
| `no_evidence` | the stamp carries no file id | can neither match nor mismatch; at hash time it stays pending as `identity_mismatch` |

The incarnation, and so the strength of `same`, depends on the operating system:

| OS | File id | Incarnation | When none is reported |
|---|---|---|---|
| Linux | the inode number | the creation time in whole seconds, through `statx`, where the filesystem records one | `times_only` |
| macOS | the inode number | the creation time in whole seconds, always reported | `times_only` for a time at or before the epoch |
| Windows (NTFS) | the file's id on the volume | the creation time in whole seconds from the file's basic information | `times_only` for a zero time |

An answer also says what it rested on: `incarnation` when both sides carry one and they agree, `times_only`
when either side has none. A `times_only` `same` rests on the id, the size and the three times alone, so a
file replaced by another that took the same id, size and times is not told apart. The basis is a value of the
decision; this build stores it nowhere and no row reports it. Two files that took the same id in the same
second are not told apart by the incarnation either.

**A restore that keeps the volume's identity.** A copy is told apart from the volume it replaces by the root
identity alone (the volume's root answering with another identity is a replaced volume: its old entries are
removed and its walk begins again as the baseline). A backup restore, a snapshot revert or a clone that keeps the
root identity is judged file by file instead, by the same decision as any other pass. A file whose size or times
differ from the stored row is hashed again; a file that matches keeps its row and its digest, and rests on the
basis the decision reports (`times_only` where either side has no incarnation). The row's continuity record
(the volume, the file id, the incarnation, the size, the modification time and the change time a hash of the file
held stable) is what the check reads (ADR-3019 D10); on Windows a file's change time is part of it, so a file
whose change time moved is hashed again even when its size and modification time were restored. A writer that
also sets the change time back is not seen by this check, and neither is a write that lands in the same clock
tick as the stored change time: the tick is coarse, and a write inside it leaves the change time as it was.

**What an answer says.** The index's verdict is `complete` only when nothing is left out of what the index
holds, which is every file's default data stream, and otherwise
`partial` with each reason and the count it holds: excluded directories, cloud placeholders, evicted and
unadmitted subtrees, unsupported volumes, volumes or scopes being reconciled, scopes whose work failed or
timed out, files known and not yet hashed, volumes held at the budget, detached volumes, files that could not
be read, files that would not stay stable, files passed over for good, and a device with no volume indexed.
The remainder is what a search of the index would have to walk itself: excluded, placeholder, evicted,
unadmitted, unsupported, reconciling, failed and pending scopes and files. A held (`capped`) or detached
volume, and files that are unreadable, unstable or skipped, keep an answer partial and are not in it. A file
waiting for a hash, unreadable, unstable or skipped keeps an answer partial and never changes a volume's
state. `imprint.find` and `imprint.status` return the verdict as their `coverage` row, with the remainder as
`gap` rows (section 7.1); the agent log also carries it once each time a digest pass ends. The content streams
beside the default data stream are not in the index and are not a gap in it: an answer from a device whose
filesystems keep them states them in one standing `not_indexed` row, and the verdict reads `complete` all the
same when the default data streams are covered.

**Coverage reasons a walk writes.** Besides the exclusion reasons above, a walk, a plan or the change journal
reader writes eight reasons, each as a `coverage` row that keeps an answer partial:

| Reason | Kind | What it says |
|---|---|---|
| `entry_unreadable` | `failed` | One row for each directory, with the count of entries in it that its listing could not read. |
| `position_lost` | `gap` | The position a walk was to resume from could not be decoded, so the volume's walk began again from its root. The row is on the volume's mount. |
| `gaps_dropped` | `gap` | A slice found more gaps than it keeps; the row is on the volume's mount and its count is the number not kept, so the answer still says that some scope went uncovered. |
| `directory_replaced` | `gap` | A directory was replaced while it was being listed, so the listing began again. The row is on the volume's mount. |
| `walk_stalled` | `gap` | A volume's walk moved nothing for three slices in a row without the agent having stopped it, so the pass ended with that volume's work timed out. It is the one gap that reads as failed work; every other gap reads as reconciling. |
| `no_stable_file_id` | `gap` | The volume's filesystem does not give a file an id that stays the same (the FAT family, or a Windows volume that is not NTFS), so the volume reads `unsupported` and nothing is indexed on it. The row is on the volume's mount. |
| `coverage_full` | `gap` | The volume holds as many coverage rows as it may, so a scope that would add a row is not written; this one row on the mount says that more scopes went uncovered than the table keeps. |
| `notify_gap` | `gap` | Change records of the volume were lost ("Change notifications" above), so a pass is owed. The row is on the volume's mount. |

**Volume states.** A volume's state is decided from counts the store holds, never from a clock, and is settled
in the transaction that changes one of them: the end of a pass, the mark of a directory for removal, the
removal of the last mark, a change batch, the write that records lost change records, the store admitting entries
again and the end of a digest pass.

| State | When |
|---|---|
| `building` | the baseline (pass 1): from the step that first saw the volume until the baseline ends, and a volume that returns after it was `detached` or `unsupported` |
| `reconciling` | a pass after the baseline, from its first step to its end, and after a pass that ended with something left out until a later pass ends clean |
| `current` | a pass after the baseline reached its end with no directory marked for removal and no `gap`, `failed`, `evicted` or `unadmitted` row written in it, and the budget does not hold |
| `capped` | the store reads capped (section 5) while the volume is being indexed; the volume reads what its pass says when the store admits more |
| `unsupported` | the volume can be named and cannot be indexed |
| `detached` | the plan listed every volume of the device and this one is not among them |

A volume reads `reconciling` for the length of every pass, so a device answers partial for each pass:
once a day, and after lost change records. `current` says the last pass ended with nothing left out. It does not say the index holds a name
created after the pass listed its directory; on Windows a volume with a journal position lists such a name as
its records are read (section 4, "Change notifications"). A volume whose root answers with another identity than the one
stored (another filesystem mounted at the same place) has its old entries marked for removal and removed in
batches, a `volume_replaced` gap row recorded and its walk begun again as the baseline.

**The tag (Windows and macOS).** With `tags_enabled` on, Windows writes a tag on each NTFS file the baseline or a
pass has hashed: one extended attribute, `YUZU.IMPRINT`, of at most 128 bytes, set on the handle the hash read. On
macOS the same tag is one extended attribute, `com.yuzu.imprint`, of at most 128 bytes, on each regular file on
APFS, set on the descriptor the hash read; the rules below hold for both, and "macOS" below states what differs. It
holds the file's digest in the clear, authenticated with a MAC under the device tag key that binds it to the
volume's serial, the file's id, its creation time, its size and its modification time. Anyone who can read a
file's extended attributes can read its digest, and a copy or backup that keeps extended attributes carries the
tag, which does not verify for the copy. The tag is a lead, never a proof (ADR-3019 D10):

- **What is written and when.** After a hash that was stable, a tag whose bytes the file does not already hold
  is set in one bounded call; equal bytes set nothing. A write that sets no tag is counted on its volume
  (`refused=`) and the file is hashed and indexed as usual: the file refused access, a write-protected volume, a
  volume that keeps no extended attributes or has no room for one, a write that failed, a write that timed out
  and a write that found the call busy. A write that timed out can still land: the next hash of that file then
  answers that the tag was already right. No other attribute is changed and none is removed.
- **A second read of a file whose tag was set.** Setting the tag moves the file's change time, so such a file is
  hashed again through the same handle and the row records the digest and the stamp of that second hash, never the
  first's. A file whose tag was already right is not read twice, so the extra read falls on a file whose tag is
  not yet right.
- **The lead.** While a volume is building, a stamp also reads the file's tag. A tag whose MAC verifies under
  this device's key, for this file's binding, is a lead: the digest it carries is stored on the file's pending
  row, and a lookup for that digest hashes that file first. The digest an answer gives is always from a hash of
  the file, so a forged tag, a tag copied to another file, a tag made under another key and a tag on a file
  whose size or modification time changed are no lead or a lead the hash refutes, and a refuted lead is counted
  as a miss. A file changed with its size and modification time restored but not its change time is hashed
  again before a digest is kept.
- **The key.** The device tag key is opened once, at the first step that runs with the switch on, and held; a
  key that is not ready (`tags|key|timeout`, `busy`, `unavailable:<reason>`, `unsupported`) leaves the tag work
  off and the hashing as it is, and is tried again only after a `configure` is committed.
- **Switch off.** `tags_enabled=false` stops the key's open, every tag read and every tag write; a set already
  in the operating system's hands can finish.
- **No backfill.** A tag is written only when a file is hashed. No pass writes tags on files already hashed, and
  a tag is read only while a volume is building, so a volume past its baseline gains tags as its files are
  hashed again.
- **What it does not see.** The change-time check does not see a writer that sets the change time back as well,
  and does not see a write inside the same clock tick as the stored change time (the tick is coarse, so a tag
  set can leave the change time as it was). Writing a tag changes the file's metadata (its change time and
  extended attributes), which a file-integrity monitor on the device may report.
- **What is recorded of other tools (ADR-3019 Confirmation 6).** One run on a real NTFS volume, with the
  operating system's real-time scanning on, measured the tag's effect on the file: its extended attributes and
  change time move, and its data, size and modification time do not. Real-time scanning of a path outside its
  exclusions took the same time, within noise, as an excluded path. The effect on backup, sync,
  file-integrity and signature-verification tools was not measured (the cloud sync client on that host was
  signed out, so no placeholder window was reached). The condition stays open in the
  [engineering plan](imprint-engineering-plan.md), section 8.

On macOS the same rules hold, with these differences:

- **What it tags.** A regular file on APFS only. A volume on another file system (macOS keeps the attributes of
  a file system without native ones in separate `._` files), a volume that reports no UUID and a file that is not
  regular get no tag and no attribute call, and a read-only volume takes no write. Those, a file the agent's
  account may not write (a file with the user-immutable flag, for one) and a volume with no space
  left (`ea_limit`) are counted on the volume (`refused=`); the file is hashed and indexed as usual.
- **The binding.** The tag binds the volume's UUID, not the device number: the sealed system volume and the Data
  volume of one measured Mac report the same device number, so the number names no volume
  ([darwin-compat](darwin-compat.md)). A tag on a file moved to another volume, or copied there by a tool that
  keeps it, does not verify.
- **The change time.** Setting the tag moves the file's change time and nothing else of its stamp. A file whose
  tag was set is hashed once more on the same descriptor, and the row keeps the digest and the stamp of that
  second hash, as on Windows; a second read that finds the file changed, or that has no time left inside the
  call's own wait, keeps no digest. A set that lands after its caller was told it timed out moves the change time
  the same way: the next hash finds the stored bytes equal and sets nothing.
- **The key.** The device tag key is the file `tag.key` in the agent's data directory, owned by the agent's
  account at mode `0600` on one link and nothing more: any process running as that account, or as root, reads it.
  `tags|key|unsupported` is Linux only.
- **Who can change the tag.** macOS has no attribute that only a privileged process can write, so the file's
  owner, or any process that may write the file, can remove the attribute, replace it or copy it to another file.
  That costs the lead and never makes a false one.
- **What is recorded of other tools (ADR-3019 Confirmation 6).** One run on one Mac (macOS 27.3.1, local APFS
  volume, an ordinary user) set the attribute on a file and then copied, archived and moved that file: `cp`
  (with no flag, with `-p` and with `-c`), `ditto`, `tar` and `rsync -aE` kept it, as did a move on the same
  volume and a hard link (one file, one attribute); `rsync -a`, `zip`/`unzip` and `tar` with
  `COPYFILE_DISABLE=1` dropped it. A copy that keeps the attribute carries a tag that does not verify for the
  copy, and a copy that drops it is hashed as a file with no tag. An ad-hoc signed application bundle still
  passed `codesign --verify --deep --strict` with the attribute set on its executable, a resource and its
  `Info.plist`. Not measured: real-time scanning, backup, sync and file-integrity tools, a move to another volume,
  root, a network volume, HFS+ and a cold cache.

**Limits.**

- A stamp is a file's identity, size and times. A file rewritten after its digest was recorded keeps the old
  digest until a pass over its volume lists it again: a day after the last pass ended, plus the time the pass
  takes to reach it.
- The walk is not a snapshot. A name created behind a pass's position (between two slices, or between two pages
  of a directory being listed) can be missing from the index until the next pass, and a name removed behind it
  stays until then.
- A local filesystem mounted during a slice is walked under the enclosing volume and again under its own, and
  rows can stay under the parent after it is detached, until the parent's next pass lists that directory.
- **Bounded calls.** A directory listing, a file stamp, a hash, the Linux and macOS mount table read, the
  Windows volume list and the device load reading are agent-core calls with a deadline (ADR-3008). A listing
  or stamp that does not answer drops its slice, and the walk position stands; at the third deadline passed in a
  row the slice is kept, what did not answer is a `failed` coverage row, and the walk goes on. That count needs
  the call to come back between attempts. A listing, stamp or hash that never returns keeps its volume's read of
  that kind held: its volume is not walked further, its pending files stay pending, no entry is written for a read
  that never started (the third such slice in a row is reported as one `failed` row, `read_not_started`, on
  the volume), and every other volume is walked and hashed. It lasts until the call returns or the agent
  restarts. On Windows a hash call holds a second slot of its own for the volume (the handle hash inside it), so
  a file read that never returns holds up its own volume's hashing and no other volume's. Each kind of read has
  one slot for each volume root, up to 384 (read, root) pairs: 96 roots on Windows, where a root holds four
  slots, and 128 elsewhere. A root past that shares one slot per read with the others past it. The mount table read (the volume list on Windows), the free-space probe and the
  device load reading have one call in flight for the whole device: while a mount table read or volume list
  does not return, nothing is walked, and while the free-space probe does not return, admission pauses. A
  shutdown ends the wait for a stalled listing, stamp, hash, mount table read or free-space probe within two
  seconds. The store's own calls wait for the store lock and run their statements under a 30 s deadline (the
  integrity check of an open under 120 s plus 120 s for each GiB of the file, so agent start-up can wait that
  long on a large store on a slow disk). A stop that arrives while `init` opens the store is not ended by
  anything: the open's integrity check is not interrupted, and the stop waits for the open. A shutdown interrupts
  the store calls, but not the open's integrity check; it ends a wait for another connection's lock and closes
  without folding the log back. File and database calls on a disk that never answers are not time-limited per
  call (ADR-3019 D6): a read, write, sync or file lock inside SQLite, the file checks of an open and the close
  of the store wait for the disk. A shutdown waiting on one ends at the agent's shutdown deadline, where the
  process exits with code 4; a `configure` still running is waited for outside that deadline, and a thread
  inside an uninterruptible disk wait can still delay the exit. The walk and hash deadlines on a rotating disk
  and on a Windows cold cache are unmeasured (ADR-3008 D6).
- **Measured figures** (2026-12-18, debug builds, probe programs that are not committed; the whole account and what
  each host was is in ADR-3008 D6). Windows (one Windows 11 host, an NTFS volume on a virtual disk, warm cache,
  stamp and hash taken at commit 1b3665a84b): a page of 50,000 names 405 ms on the first read and about 366 ms
  warm (deadline 60,000 ms); a stamp, worst of 20, 0.61 ms (deadline 10,000 ms); a 1 GiB hash at duty 50 33.3 s
  and 33.6 s; a directory of 100,000 names 1.17 s raw listing, and 604.7 s for the baseline's enumeration of the
  tree holding it (103,609 entries over 260 steps, duty-paced); `ImprintDb::open` of a 3.5 GB store of
  10,700,000 files 362.8 s against the 515 s deadline computed for that size (a ratio of 1.42, below four times;
  owner ruling 2026-12-19: the ratio stays recorded as measured, the constant is unchanged and the integrity check
  alone was not timed), and the slowest store call, `evict_coldest` of 1,000 names, 4.93 s against its 30 s deadline. Linux (one WSL2
  host, ext4 on a virtual disk, root): a page of 50,000 names, worst of 10, 178 ms warm and 228 ms cold; a
  directory of 100,000 names 584 ms warm and 616 ms cold in three pages; a stamp, worst of 50,000, 13.3 ms warm
  and 2.1 ms cold; a 1 GiB hash at duty 50, worst of 3, 27.4 s warm and 27.5 s cold, and 27.3 s under a cgroup
  limit of 100 MB/s and 150 IOPS, which the paced hash (about 39 MiB/s) stays below. Not measured: a physical
  rotating disk, a Windows cold cache, the length of a reconcile pass, a network filesystem, a 4 GiB file, a
  saturating load, a release build and a non-root uid.
- A file whose hash timed out is pending and is retried by the hourly rule above.
- A directory is listed again from its start by each slice that works in it, so a directory of very many
  names takes many slices, and the removal of names a pass found absent goes at most 500 a slice.
- When a volume's coverage rows reach their ceiling, merging a group of rows also removes the parent's
  remaining names (ADR-3019 D8 item 3); the next pass over the volume lists them again and stores what the
  budget admits, and names what it leaves out again.
- Coverage rows stay in the device's own store; `imprint.find` and `imprint.status` answer from them as the
  `gap` rows of an answer (section 7.1) and nothing else sends them off the device.
- A stored name that names another object by the time its file is hashed (a file replaced by a rename-save or a
  package update) stays pending as `identity_mismatch` and is not read; the next pass over its volume lists the
  name and stores the other object.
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
an eviction or removal batch of 500 names wrote 12 MiB. A change batch's removal write also deletes the held
rows that name its removals, at most 500, which that figure does not include; a write that drops held names
instead (section 4) deletes at most 500 of them and nothing else. A merge of coverage rows (below) is several
transactions of at most 500 names, with the log folded back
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
and the volume reads `capped`. Eviction and merging never name a volume root in a coverage row, and a volume
that cannot be coalesced further reads `capped`. For the same reason a name directly in a volume's root is
never evicted (a decision of this build): a store over its budget that holds nothing else is left as it is, and
the worker logs that there is nothing left to evict, once on entering that state, once an hour while it holds and
once on leaving it.

**An unread root.** A volume whose root cannot be read at the start of a step gains a `failed` row named
`root_unreadable` for its mount path. A volume never read before is stored with that row alone, and its walk
begins when the root answers; a stored one keeps its rows and walk position.

**The baseline, the passes and the budget.** The baseline and every reconcile pass store only while the
indexing state is `active`. A `capped` store is given room first and asked again; every other state waits, so
a budget under 64 MiB stops the walk from storing anything and its step evicts nothing (the worker's trimming
above is a separate duty). A subtree the budget evicted or never admitted is named in the pass that found it,
and the next pass lists it again.

**Low disk.** A volume under the free-disk floor pauses admission only. Eviction and trimming carry on, so
a full disk never stops the store from shrinking.

**Trimming.** After eviction the store hands freed pages back to the file in bounded batches.

## 6. The switch

Imprint is on by default and has its own switch, `enabled`, per device. It does not wait for a release
gate, and it is separate from the server's plugin kill switch (section 7).

- `enabled=false` stops every index write, the walk, the hashing and all maintenance on that device from
  the next step: nothing is stored after it, and a file being hashed ends at its next read (section 4). The
  store file and its contents stay on disk and are inert while it is off. Switching it on again resumes
  maintenance and the baseline from its last committed position.
- **Retention.** An entry stays in the store until it is evicted under the byte budget, removed because its
  directory was excluded, found absent by a pass, or overwritten by a later walk or digest pass. `enabled=false` keeps the index, a
  budget of 0 still keeps the names directly in a volume's root, and this build has no action that erases the
  index.
- `tags_enabled` is the separate switch for the tag Imprint may write on a file and read back as a lead (ADR-3019
  D10, D14). With it off the device tag key is never opened, no tag is read or written, and a file is hashed as
  it would be without tags; the one tag write that can finish after the switch is turned off is a set the
  operating system had already been handed. The switch changes nothing on Linux, where
  no tag is written. Turning it off removes no tag already on a file (section 4, "The tag"), and Imprint has no
  action that removes one. On macOS the system's `xattr -d com.yuzu.imprint <file>` removes the tag and moves the
  file's change time (measured once on one Mac, macOS 27.3.1, APFS, an ordinary user: it removed that attribute
  only, left a foreign attribute beside it, and changed neither the size nor the modification time).

## 7. Configuration

`configure` reads or sets five settings on a device:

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
(`AdminOrApproval`). Its rows are stored and read at `Forensics:Read` like every Imprint row, so a caller who
may send it and holds no global `Forensics:Read` reads nothing back from the server: the device applies the
change and the caller sees neither the `setting` rows nor the `indexing` and `store` rows. It is sent like any
other instruction, with the REST call `POST /api/v1/commands` (see [the REST API](user-manual/rest-api.md)):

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
sending `configure` to devices. It does not turn indexing off on a device; the `enabled` setting does. The same
call with `action=find` or `action=status` stops that action alone.

### 7.1 Finding files by digest

`imprint.find` answers "which files on this device have this SHA-256?" from the index, at once, with no walk.
It needs `FileRetrieval:Read` and is approval-gated for anyone but an administrator (`AdminOrApproval`); its
rows are stored and read at `Forensics:Read`, and a caller without it is not shown them.

| Parameter | Values |
|---|---|
| `digests` | 1 to 64 SHA-256 digests, 64 hex digits each (either case), written one after another with no separator. A length that is not a multiple of 64, a character that is not hex or more than 64 digests is refused. A digest named twice is read once. |
| `after` | With exactly one digest: the `at=` position of the last match row of the previous answer, `<file row>.<path row>`. The answer holds the names that follow it. |
| `sizes` | Up to 64 file sizes in bytes, whole numbers separated by commas. The worker hashes the files of exactly these sizes that wait for a hash before the answer is read. |
| `rehash` | `true` or `false` (default `false`). The worker reads each file held under a digest asked for again before it is reported. |

Any other value is refused with a trailer reading `find|invalid|<reason>`, where the reason is one closed token
(`no_digests`, `bad_digests`, `too_many_digests`, `bad_after`, `bad_sizes`, `too_many_sizes`, `bad_rehash`),
before the store is read. A refusal names nothing of the request. A request sent again from the server's
record carries no digests, since the server erased them (see "What is kept"), and answers
`find|invalid|no_digests`; the digests are sent again with the request.

**Rows.** Every free-text field is written through one name encoding, so a path holding `|`, a newline or an
invalid byte is one line and cannot forge a row. A reader decides whether it holds the whole answer from the
trailer.

| Row | Meaning |
|---|---|
| `match\|<digest>\|<path>\|<size>\|<hashed_at>\|vol=\|gen=\|at=<file row>.<path row>\|<indexed or verified>\|more=<0 or 1>` | A stored name of a file hashed to the digest, with its size and hash time as stored. `indexed`: the digest is the one the index stored. `verified`: the device read the file again to that digest. `more=1` on the last shown row of a digest that has further stored names. The path is empty when it does not fit a row; `at=` finds it. |
| `unverified\|<digest>\|<path>\|-\|-\|vol=\|gen=\|at=\|<reason>\|more=` | With `rehash`: a file the index holds under the digest that was not read again to it. It carries no size. The reason is one of `mismatch`, `unstable`, `unreadable`, `busy`, `timeout`, `volume_not_attached`, `scope_unavailable`, `excluded`, `budget`, `interrupted` or `not_running`. `not_running` also answers a lookup posted to a queue that was closed (the plugin is stopping). |
| `resume\|<digest>\|\|-\|-\|-\|-\|at=\|excluded\|more=1` | One row for a digest whose read went past its share and whose every row an exclusion hid, so none is shown: it carries the position of the last row read in `at=` and no path, size, time, volume or generation. It counts in `cut`. |
| `volume\|<mount>\|<fstype>\|<state>\|gen=\|reconciled=\|changed=` | One volume the index knows, at most 16 shown, then `volumes_dropped\|<n>`. |
| `gap\|<scope>\|<reason>\|entries=<n or unknown>` | One scope the answer cannot vouch for, at most 24 shown, then `gaps_dropped\|<n>`. |
| `not_indexed\|other_streams` | One row, after `gaps_dropped`, when any volume the index stores keeps content streams other than the default data stream. The index holds each file's default data stream and no other. It is a fact about the index, not a gap, so it never makes `coverage` partial. An `ok` answer carries it; a refused or failed answer is the trailer alone. |
| `coverage\|<complete or partial>\|<reason>=<n>,...` | The verdict, with every reason and its count (`truncated`, `unverified`, `off=1` and `loss_unrecorded=<volumes>` are the answer's own). |
| `find\|<ok, invalid or failed>\|<reason>\|digests=\|matches=\|unverified=\|cut=\|unnamed=\|volumes=\|gaps=\|rows=` | The trailer: last, exactly one, and the counts of the rows before it. |

**Reading an answer.** An answer is whole when its trailer reads `ok` and every count in it equals the rows
the reader holds, `rows=` included. A reader that holds a different number holds a cut answer, and reads it as
unknown, never as "not found". A row of a kind the reader does not know, and a trailer that states one count twice (whether or not the two agree), also read the answer unknown. An answer with no match row means the digest is not held only when the `coverage`
row reads `complete`; while it reads `partial`, the `gap` rows say what a search of the index would still have
to walk: excluded, placeholder, evicted, unadmitted, unsupported, reconciling, failed and pending scopes and
files. A volume still being walked, or one the index does not cover, is one volume-wide `gap` row with its
state as the reason. The index finds only a file the device finished hashing, so a file waiting for a hash is
in the remainder. A volume the answer cannot show, or whose scopes do not fit its share of the gap rows, turns
its scopes into one volume-wide row, and a volume dropped from the answer makes the remainder the whole
device, as does a store that holds no volume at all: the answer names a larger scope, never a narrower one. A
stopped baseline does not make an answer partial by itself; the scopes it has not covered do.

**Which devices carry `not_indexed`.** The row is present when any volume the index stores, shown or dropped
and in any state, has a filesystem kind outside a closed list of the kinds that keep one stream: `ext2`,
`ext3`, `ext4`, `xfs`, `btrfs`, `f2fs`, `overlay` and the FAT family, compared without regard to case. Every
other kind carries the row (NTFS, ReFS, APFS, HFS+ and ZFS among them, and a kind this build does not name); a
device holding only the listed kinds, or no stored volume, carries none. A digest with no match row
is absent from the default data streams the index holds; content held only in another stream is not in the
index. A reader takes `not_indexed` only as exactly the two fields `not_indexed|other_streams`, at most once:
any other spelling, an extra field or a second row reads the answer unknown, and a deleted row differs from
the `rows=` count of the trailer.

**Bounds.** At most 200 match and `unverified` rows are shown, shared equally among the digests asked for (at
least 3 each). Rows of an answer: 200 + 16 volume + 24 gap + the two dropped counts, the `not_indexed` row, the `coverage` row and the
trailer, 245 at most, under the 256 rows the server keeps for one device and instruction, so the trailer is
never the row a cap drops, and under the 2 MiB the server keeps for one stored row. An answer is at most 1 MiB
(245 rows of at most 4 KiB, a newline after each). The 256 rows are the server's default per device and
instruction: where that cap is set lower, the tail of an answer is dropped, the trailer with it, and the answer
reads unknown, never whole. A row longer than 4 KiB is not written and is counted as cut. A digest with more
stored names than its share ends on a row marked `more=1`, and the answer reads partial (`truncated`). A cut digest
always carries such a row: the last shown name, or, when an exclusion hid every row the read held, a `resume` row.

**Continuing a cut digest.** Send the request again with that one digest and `after` set to the `at=` of its
last shown row (a `resume` row included). It is a request of its own and is approved on its own, because `after` is part of what is
approved; this build declares no continuation parameter for `find`.

**With the switch off.** While Imprint is switched off on the device (`enabled=false`) nothing is read from
the index: the answer has no match row and its `coverage` row reads `partial` with `off=1`.

**With lost records unstored.** A volume whose lost change records the store has not taken reads `reconciling`
with its volume-wide gap, and the `coverage` row reads `partial` with `loss_unrecorded=<volumes>` (section 4,
"Lost records").

**Work before the answer.** With no `sizes`, no `rehash` and no pending file led by a tag, the call reads the
store and returns; it never waits for the background hashing. With `tags_enabled` on, a lookup of digests also asks
the worker for the pending files whose tag led to one of those digests (a lead, section 4, "The tag"): the worker
hashes them first, in batches, before it hashes any file by size, the lookup waits for it for up to 30 seconds
within its 60-second hold (below), and the answer reads the store afterwards. A file is a match only
when its own hash says so; a lead that the hash refutes is counted as a miss. The digests wait in the queue's
ticket in memory only, until the ticket ends. With `sizes`, the device's one worker hashes, before the index is read, the
pending files of exactly those sizes under the same bounds, exclusions and
load rules; the lookup holds its place in a queue of four. With `rehash`, the worker reads each file held under
a digest asked for again, a batch of at most 32 files, and the answer says what became of each one: a match row
marked `verified`, or an `unverified` row with its reason. A file read again goes back to waiting for a hash
until the device has hashed it. When the batch is cut short (a stop, a busy device or a committed settings
change), the file it ended on is hashed at the worker's next free step; at most 32 such files are held, none
twice, a file beyond that waits for the device's own pass, and a restart leaves them to the pass, which a fresh
load runs at once. An in-flight hash that the lookup abandons runs to its own deadline. A lookup is held to 60 seconds: it waits
up to 30 seconds for the worker and then reads the store, one store call of at most 30 seconds. The 60 seconds
is not absolute: a store call on a disk that does not answer lies outside it, because a system call blocked
inside SQLite or the file system is ended by neither the call's deadline nor the lookup's. A worker that does
not answer within the lookup's time gives `rehash` rows reading `budget`; `timeout` is one file's own hash
deadline. The answer holds what the store held.

**What is kept.** The digests of a request are never logged, echoed or stored: the server erases the parameter
`digests` from the execution record and from an approval's recorded arguments, so one approval covers a lookup
of any digests, and a scheduled `imprint.find` is refused, since its digests would have to be kept. `sizes`,
`rehash` and `after` stay in the execution record.

### 7.2 Reading the index's state

`imprint.status` reports the index from the store, in place. It needs `FileRetrieval:Read`, no approval, and its
rows are read at `Forensics:Read`. It starts no walk and hashes nothing. It reads the store and asks once, through
agent core's bounded call, for the free space of the store's volume, which the `indexing|state` row needs. Its rows
are `indexing|state`, the store's `data_bytes`, `physical_bytes` and `entries` (`unknown` when a figure could not
be read), `baseline|<note>` (why the baseline is not indexing, as the maintenance worker's latest baseline step
found it; the note is one of `starting`, `running`, `off`, `store_dir_unnamed`, `fs_scope_unavailable`,
`plan_unreadable`, `plan_partial` and `store_error`, and it can trail a `configure` until the next baseline step
runs, which is later when a tick first spends itself on budget eviction or fails), one `exclusion` row for each
excluded directory no walk has reached (32 at most, then `exclusions_dropped`), the `volume`, `gap`, `not_indexed`
and `coverage` rows of section 7.1 with the same caps, and the trailer
`status|<ok or failed>|<reason>|volumes=|gaps=|exclusions=|rows=`.
An answer has at most 116 rows. One `notify|<mount>|<live or reconcile_only>` row for each volume shown says
whether a change-journal position is stored for the volume (`live`, Windows) or the volume is current only after
a reconcile pass (`reconcile_only`). `live` does not say the journal is being read now: the `indexing` row and
the volume's state say that. Two more row kinds state the tag work: `tags|key|<state>`, the device tag key's
state (`off` while `tags_enabled` is false, `pending` until the worker has tried to open it, then `ready`,
`unsupported` (Linux), `timeout`, `busy` or `unavailable:<reason>`), and one `tags|<mount>|capable=<yes|unproven>|written=|hits=|misses=|refused=`
row for each volume shown: `capable=yes` once a tag write has succeeded there, then the count of tags written, of
tags a hash confirmed (a lead it matched, or a tag already right), of leads a hash refuted and of tag writes that
set no tag (refused by the file or volume, failed, timed out or busy; section 4, "The tag"). No line is logged
for a tag read or write, on either system: these counts are the record. While the switch
is off the `coverage` row reads `partial` with `off=1`, and while a volume's lost change records are not stored
that volume reads `reconciling` and the row carries `loss_unrecorded=<volumes>`.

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
| `imprint_plugin.cpp` | The ABI shell: `init` opens the store and starts the worker, `shutdown` closes the lookup queue, sets the cancel flag and joins the worker, `execute` answers `configure`, `find` and `status` inside one exception containment; the worker's tick runs the budget's maintenance and then one baseline step, serving a waiting lookup first |
| `imprint_find.hpp` | Pure: the lookup request and its parsing, the answer built from a snapshot of the store, the bounded queue that hands a lookup's work to the worker and the one deadline a lookup is held to; no log call and no filesystem call (`tests/test_imprint_source_tripwire.py`) |
| `imprint_rows.hpp` | Pure: the row bounds, the volume, gap, coverage and trailer rows, the remainder as scopes, the status answer and the reader's check of an answer against its trailer |
| `imprint_budget.hpp` | Pure decisions: the ceilings, the admission target, the floor, the minimum budget, the indexing state and which sibling group to coalesce |
| `imprint_db.hpp`, `imprint_db.cpp` | The store: the open path, schema 4, the pragmas, byte accounting, admission, eviction, coalescing, trimming, the pass counters, the removal marks and the settling of a volume's state |
| `imprint_evidence.hpp` | Pure: the one decision that a file is unchanged since the index last saw it, and what it rested on |
| `imprint_verdict.hpp` | Pure: when a pass is due, a volume's state from counted facts, and an answer's verdict with its reasons and counts |
| `imprint_maintenance.hpp`, `imprint_maintenance.cpp` | The worker thread, the tick it runs, the wait a stop request ends, and the containment template `execute_contained` |
| `imprint_exclusions.hpp` | Pure: the exclusion list's parsing, its normalised spelling and the match of a walked path against it |
| `imprint_volumes.hpp` | Pure: the plan of a device's volumes from its mount table or volume list, with a stable key for each |
| `imprint_baseline.hpp`, `imprint_baseline.cpp` | The baseline: how a walk's answers become rows, and the step that syncs volumes, walks, hashes and keeps the position, over an injected boundary |
| `imprint_fs.hpp`, `imprint_fs_posix.cpp`, `imprint_fs_win.cpp` | The operating system's side: the plan, and one volume's listings, stamps and hashes through agent core's bounded reads (`agents/core/src/walk_read.cpp`) |

- **One thread.** The worker owns the plugin's one `std::thread` and joins it in its destructor, so no
  thread that runs the plugin's code outlives the plugin. An agent-core worker left in a read that never
  returned can outlive it: it runs agent-core code, never the plugin's. A tick is a bounded number of batches that checks for a stop between batches,
  so a join returns within one batch, or within one merge of coverage rows (at most 4096 names). A step of
  the baseline waits only through the worker's own wait, which a stop request ends, and the step's own
  cancel flag, set by a committed `configure` and by a shutdown, ends a hash in flight and the wait for a
  stalled disk read (section 4, Limits). Each batch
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
  each directory listing, stamp and hash only through agent core's bounded reads
  (`agents/core/src/walk_read.cpp`); the plugin's operating system shells fill the baseline's boundary with
  them and open nothing of the volumes. A source tripwire pins those homes, one thread and no process spawn
  (`tests/test_imprint_source_tripwire.py`).
- **Storage rules.** Eviction and trimming read their selection with `RETURNING`, never
  `sqlite3_changes()`, and their query plans use no temporary b-tree. `PRAGMA max_page_count=0` is a read,
  so lowering the ceiling below the page count keeps the current count.

## 9. Capability by OS

All three actions are supported on every OS the plugin supports; the answers of `find` and `status` come from the store; on Windows and macOS with tags on, a `find` may first hash the pending files a tag led to. The `configure` leg per OS:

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
opened only when it can be made so. `find` and `status` answer from it; the answers are stored and read at
`Forensics:Read` (every imprint catalogue row carries that tier, because the tier is per plugin), `find` needs
`FileRetrieval:Read` and approval for anyone but an administrator, and nothing but those answers leaves the
device. The digests of a lookup are never kept, and an answer's paths are written through the one name
encoding. On Windows the change journal Imprint reads names every changed file on the volume, excluded ones
included; an excluded name is dropped in memory and is never stored or logged. **Proposed (ADR-3019 D16, not built):** an audited search over the index.

## Routed-concern invariants

The full text behind the `imprint` row of `.claude/routed-concerns-security-posture.md`. A change that breaks one of these is a blocking defect.

1. `ImprintDb::open` quarantines the store ONLY on positive corruption (`SQLITE_CORRUPT`, `SQLITE_NOTADB`, a non-`ok` integrity row) and every other open or read failure (busy, I/O, permission, cannot open) fails closed with nothing moved, pruned or recreated; a link at `imprint.db` or one of its three sidecar names (`-wal`, `-shm`, `-journal`) is refused, the data directory is resolved once and the store is opened through the resolved path (a link at the directory itself is followed); a store that cannot be made owner-only is NOT opened (POSIX: the mode cannot be set; Windows, through `secure_db_files`: foreign-owned, multi-name or `hardening_incomplete`)
2. the byte budget is a hard ceiling: `ImprintDb::admit` refuses at the admission target, eviction (`evict_coldest`, coldest directory first, `RETURNING` never `sqlite3_changes()`) and trim run even with the store full and the disk under the floor, and a failed size measurement is `measurement_failed`, never zero bytes; the baseline evicts only through `make_room_for`, while the store reads capped; the ceiling is the budget less a 16 MiB log allowance and each transaction's log is bounded by its own row limits (a slice at most 400 names, an eviction or removal batch at most 500, "What one transaction can add" above); the names directly in a volume's root are never evicted, and a store that holds nothing else over its budget is left as it is and logged
3. the maintenance worker is the plugin's ONE thread, owned by `MaintenanceWorker` and joined in its destructor and in `shutdown`, checks for a stop between bounded batches and waits only through `TickEnv::nap`, which a stop ends; plugin text has no `.detach(`, no process spawn, no file open or hash and no permission or metadata write on an indexed file (one `permissions(` call: the store's); the one metadata write Imprint causes is the tag of section 4, set by agent core's walk (`walk_read.cpp`) on the handle it hashed, and plugin text includes no tag rule or codec, calls no `mac(` or `verify(` on a key and names no privilege (`tests/test_imprint_source_tripwire.py`); each listing, stamp, hash and mount table read is a bounded agent-core call (`walk_read.cpp`, ADR-3008: the POSIX hash opens only through `open_checked`, Windows makes no data-right open by name, an unanswered read stores nothing), and the walk, the baseline and every reconcile pass alike, is the one `walk_ordered` call, pinned by `tests/test_imprint_source_tripwire.py`; with `enabled=false` the plugin performs no write, and every baseline write is fenced on the settings it ran under, so a switch turned off or an exclusion list changed mid-step stores nothing
4. `imprint.configure` validates every parameter before storing any, in one transaction, and no exception crosses the plugin ABI (`execute_contained`)
5. the baseline: a directory the operator excludes, the store's own directory and the four fixed categories (network mounts, cloud placeholders, pseudo-filesystems, the macOS system and data duplicates; no switch for any) are never entered and are always reported by their own `excluded` coverage row, and the entries stored under a directory are purged by row, in bounded batches, before a new list takes effect; a digest is recorded only from a hash taken on one held handle or descriptor whose stamp is equal before and after the read, only on the row that was hashed, and a file that changed under the read stays pending; a tag is a lead and never a proof: a digest is never stored or answered from a tag, a file whose tag was set is hashed again and only that hash is recorded, and a file whose change time moved since its row was recorded is hashed again; a cloud placeholder and a network mount are never read; on Windows the reads use `ReparseDirs::allow_populated_cloud` and attribute-only opens (`open_file_attributes_at`); device load is the only pace (no setting). EXTEND these, never add a second open path, thread, budget rule, walker or hasher.
6. a volume's state and an answer's verdict come from counts the store holds, never from a clock: `volume_state_after` reads `current` only for a pass after the baseline that reached its end with no directory marked for removal and no gap, failed, evicted or unadmitted row written in it, and `reconcile_due` only schedules a pass (a clock set back starts a pass at once); a file waiting for a hash, unreadable, unstable or skipped makes an answer partial and never changes a state; ONE decision, `judge_unchanged`, says a file is unchanged, for the walk and the digest batch alike, and an answer that rests on `times_only` evidence is never described as resting on an incarnation
7. a removal that takes several transactions (an exclusion change, a directory a pass found absent, a replaced volume) is a durable mark on the top of the subtree (`dirs.doomed`), stored in the one fenced transaction that records its cause and removed a bounded batch (`kPurgeBatchRows`) a step; a volume that holds a mark is not walked and cannot read `current`; a hash is recorded only for a file read from the device of the row's own volume
8. `imprint.find` and `imprint.status` read the store and start no walk: a request is parsed and bounded before the store is read, its digests are never logged, echoed, stored or kept by the server (`digests` is in `kUnretainedInstructionParamKeys`), and a refusal names a closed token; the answer is built by pure code (`imprint_find.hpp`, `imprint_rows.hpp`: no log call, no filesystem call), holds at most 245 rows (`find`) or 116 (`status`) under the store's 256, and ends with one trailer whose counts the reader checks, so a cut answer reads unknown, never "not found"; the remainder errs wide (a scope it cannot state is a larger one, a dropped volume is the whole device) and a stopped baseline never reads as complete coverage; `find` answers from one store snapshot, and `status` reads its volume, notify, gap and coverage rows from one snapshot and then the indexing state, the store's bytes and the entry count in three further calls, so those figures can be from a later moment than the rows; they are counters about the store and no verdict is derived from them; `complete` means every default data stream is covered, and an `ok` answer from a device whose filesystems keep other content streams states them in one `not_indexed|other_streams` row, which is not a gap
9. the work a lookup hands the worker (`sizes`, `rehash`) goes through one bounded queue of four tickets served by the plugin's one worker thread, ahead of the digest pass and under the same admission, exclusions, pacing and fences as the pass; a lookup is held to one 60 s deadline (a wait of at most 30 s, then one store call of at most 30 s), a waiter that leaves abandons its ticket, and the queue is closed at shutdown; a file read again is re-armed only if it still matches the digest and fence it was found under, and its digest is recorded only from a stable hash of that file (clause 5)
10. the Windows change journal is a lead to list a directory again, never evidence about a file; the stored position is written only in a fenced transaction: taken before a walk's first listing, or moved past records once every listing they call for is stored in that transaction or an earlier one and the names those listings lack are removed (an extended-attribute change, and a change under an excluded or too-deep scope, calls for none); lost records are a `notify_gap` coverage row, a dropped position and a pass, and while the store will not take that row the volume reads `reconciling` in answers, with `loss_unrecorded`, and is neither read nor listed; an excluded name is dropped in memory, never stored or logged; no journal is created or resized and no privilege is enabled, so an agent that cannot open the volume device reconciles only (`dispose_notify`, `ImprintDb::apply_enumeration`, `ImprintDb::record_notify_gap`, `show_unrecorded_loss`)
