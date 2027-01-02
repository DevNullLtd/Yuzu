---
status: proposed
date: 2026-12-12
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the engineering
  colleagues under the dev-branch protection rule (at least one non-author approval).
effective: >-
  Binding once accepted, for the Imprint capability: a new agent plugin, its local index, the identity tag it
  writes to files, and the server search that queries it. The disk walk is outside this ADR.
scope: >-
  agent, server: why each device keeps a retained index of the identity of every file it holds, what that
  index and the tag on each file carry, how the index is kept current and bounded, how it is queried
  across the estate, and how it relates to the on-demand disk walk and to Echo.
builds-on: >-
  ADR-0006 (the agent's stores are SQLite), ADR-3002 (acquisition ladder), ADR-3005 (plugin kill switch),
  ADR-3006 (plugin enablement defaults), ADR-3008 (bounded OS calls in agent core), ADR-3009 (capabilities of the packaged Linux agent),
  ADR-0033 (access-control spine)
related: ["3007-os-activated-read-helpers", "3010-on-demand-certificate-discovery", "0016-agent-daily-sync-framework"]
context-refs: ["agents/plugins/files/README.md", "agents/plugins/echo/README.md", "docs/agent-privilege-model.md"]
---

# ADR-3019: Imprint — a retained file identity index on every device

## Context

During an incident the first question is often: **which devices hold this exact file, and where?** The
responder has a sample, or a hash from an advisory, a supplier or a threat report, and needs every copy on
the estate, quickly.

Today every answer to that question is a disk walk. The walk is correct and bounded, but the cost of a
question is proportional to the disks it covers, on every device, every time it is asked. An estate-wide
exact-file question is the most expensive question Yuzu can be asked, and it is asked under the most time
pressure.

Package and component inventory answers "what software is installed" from package databases and
manifests. It does not see a file that was copied, vendored, unpacked or dropped outside a package, which
is what an incident usually hunts.

Software bills of materials point the same way. A supplier's SBOM can list the SHA-256 of every file it
ships. It says **what** a product contains; nothing today says **where** on the estate those exact files
are.

Filesystems can store small metadata beside a file (extended attributes on Linux, macOS and NTFS), but
none of them can be asked "which files carry this value" without visiting every file. A tag alone is not
an index.

The operating systems already use the pattern this ADR adopts. Linux's integrity subsystem keeps a file's
content hash in an extended attribute and protects it with a keyed MAC over the file's metadata, inode
number and filesystem identity included. Windows lets kernel components cache a verdict about a file in
an extended attribute that NTFS deletes as soon as the file's data changes, keyed to the volume's change
journal. Both cache identity on the file and trust it only while the file is provably unchanged.

## Decision

**Goal.** Yuzu must always be able to find every copy of a known file on the estate, through the index
and the disk walk together. Imprint's part, and the whole of this ADR, is to answer from its index at once
and to name exactly what it did not cover, so that a walk can be targeted at that remainder (D13). The
walk's own design is decided elsewhere.

**What drives the decision.**

1. Speed under incident pressure: an estate-wide exact-file question answered in seconds, not walks.
2. Honesty: an answer never implies "not present" beyond what was actually covered.
3. Bounded cost on the device: disk, I/O, CPU and battery, with an operator's hand on the limits.
4. Any file can matter: no built-in judgement about which files are worth knowing.
5. The agent's existing architecture: its stores, primitives, access control and privilege model.

### D1. Imprint is a retained index of file identity, kept on each device

Each device keeps a local index of the files on its local volumes: where each file is, its basic metadata,
and the SHA-256 of its content. The index is built once, kept current from the operating system's own
change notifications and from reconciliation, and queried in place. A question is answered by index
lookup, with an explicit statement of how fresh and how complete the answer is (D7); it does not walk the
disk.

### D2. The disk walk stays; the two have distinct roles

| | Disk walk (`file_search` and the related plugins) | Imprint |
|---|---|---|
| Role | Point in time; granular, rough-and-ready searches | Retained; fast; estate-wide |
| Matches on | Name, glob, extension, package, version metadata | Exact content digest, optionally narrowed by size |
| Cost | Paid on every search | Paid once to build, then per changed file |
| Answer | Exact at the time of the walk | As of the observation times it states (D7) |

Imprint does not replace the walk, and never answers a question it cannot answer exactly: name, pattern,
package and version searches stay with the walk. Where Imprint's coverage is incomplete, its answer names
the uncovered scopes (D13). Imprint never starts a walk itself.

### D3. Scope is every file on local volumes, less what an operator excludes

Imprint does not judge which files matter: an incident can hunt any file. It covers every file on each
eligible local volume, each volume enumerated in its own right, except:

- directories an operator has excluded from indexing (D8), which is distinct from forbidding a search
  there;
- remote and network mounts, which belong to the device that serves them;
- cloud placeholder files, which are never recalled to be read;
- pseudo-filesystems that expose no stored content;
- Imprint's own store.

A removable volume is indexed while attached on macOS and Linux. On Windows, Imprint indexes fixed NTFS
drives that have a drive letter; removable drives, other fixed filesystems and volumes mounted only on a
folder are not indexed and are reported. While detached a volume reports `detached` and its retained
entries are labelled historical; it is never reported as "not present", and Imprint never spins up media
to read it.

### D4. Identity is the SHA-256 of a file's content; meaning lives centrally

- **Identity.** A file's identity is the digest of its content, keyed by file, not by path: one identity
  per file on a volume (including its incarnation, so a reused file id is not mistaken for the old file),
  with every path that names it, so a hard-linked file is one identity under each of its names. Imprint
  indexes the default data stream of a file. Where a filesystem keeps other content streams, they are not
  indexed, and an answer's remainder names them (D13). Imprint's own tag is never part of content identity.
- **Digest.** SHA-256 is the only digest Imprint computes, stores, tags or accepts in a query. No weaker
  digest is computed alongside it.
- **The contract** is SHA-256 equality. Imprint does not infer product, version, vulnerability or
  similarity. Which product, SBOM or advisory a digest belongs to is held centrally; a device holds only
  the identity of its own files.

### D5. Three layers: the tag carries provenance, the device index finds, the server explains

| Layer | Holds | Role |
|---|---|---|
| Tag on the file | The file's SHA-256, authenticated and bound to that file | Provenance: a digest this agent computed for this file |
| Device index | Every indexed file's location, metadata, SHA-256, continuity record and state | Discoverability and freshness: the authority on the device |
| Server | What digests mean; which devices to ask | Meaning, and the estate-wide search |

### D6. The index is kept current by notification and established by reconciliation

- **Notification accelerates; reconciliation establishes coverage.** Each platform's change notification
  (the change journal on Windows, file events on macOS, filesystem-wide notification on Linux) marks
  changed files promptly. Coverage is established by reconciliation, which rehashes wherever metadata
  cannot show the content unchanged.
- **Build without a gap.** Notification capture starts before baseline enumeration, changes made during
  enumeration are replayed, and the notification position is committed in the same transaction as the
  index updates it covers. On Windows, this build captures and replays the change journal for each NTFS
  volume it can open; a volume reads `current` only while nothing is lost, and after a gap only once a later
  reconcile pass ends cleanly. On other platforms it captures no notifications, and `current` rests on a
  reconcile pass.
- **Recover.** Where notification is lost (an overflow, a wrapped journal, a platform that keeps no
  journal across an agent restart), the volume is reconciled and the gap recorded. A slow periodic
  reconcile also runs when no gap is reported, to bound the life of an event the platform dropped without
  saying so.
- **Hash safely.** Files are read and tagged through held handles, never by re-resolving a path; the
  file's identity and stability are checked across hashing and tagging, and a failed check leaves the work
  pending. Imprint never changes a file's permissions to read or tag it. A file is hashed after it closes
  and stops changing; under backlog that delay grows, and answers say so. This build cannot see a file
  close: a file is hashed when its identity, size and times are unchanged since an earlier maintenance step
  and across the read.
- **Bound everything.** Every blocking call (enumeration, opens, reads, metadata writes, notification
  reads, store waits) is bounded under ADR-3008, queues are bounded, and hashing runs at low priority
  within a budget that yields to the device's load and power state. A crash resumes from the last
  committed position. A policy change (exclusions, the cap) takes effect by invalidating what it
  affects. Amended 2026-12-16: file and database calls on a disk that never answers are not
  time-limited per call. The calls with no per-call limit are SQLite's reads, writes, syncs and checkpoints
  of the store files, the resolution and owner-only securing of the store at open, and the quarantine
  rename. Agent shutdown is bounded by the agent's shutdown deadline; a command still
  running is waited for outside that deadline, and a thread inside an uninterruptible operating system
  disk wait can still delay process exit.
- **State.** Each volume reports one of `building`, `current`, `reconciling`, `capped`, `unsupported` or
  `detached` to the server.

### D7. Every answer states its coverage

An Imprint answer is matches **plus** an explicit verdict: `complete` or `partial`, relative to the
observation times and coverage generation it states, never to the instantaneous state of the disk. A
partial answer gives its reasons, with counts where known: hashes pending, files unreadable or unstable,
directories excluded, cloud placeholder files not covered, volumes unsupported, reconciling, capped or detached, work timed out or failed. "Not present" is only ever said within stated complete coverage. A partial answer
also states its **remainder** (D13).

Size, where the requester supplies it, is untrusted and only orders the work, never a filter: files of
that size not yet hashed are hashed first within a budget, an answer that has not finished them is
partial, and a digest match is never discarded for its size.
A query may carry many digests (an advisory or SBOM carries thousands); the digests per query and the
paths returned per device are bounded, and truncation is reported as partial. Results are retained for a
bounded time, and a submitted digest list is treated as sensitive: it is held only in the request, and is not retained in execution or approval records.

### D8. The index is bounded by operator exclusions and a hard byte budget

Like Echo, Imprint's storage is operator-configurable. The lever is **directories**, not file size:

1. **Excluded directories.** An operator names directories Imprint must not index, to reduce its size or
   keep it out of places it should not be. They are reported in coverage (D7), so a search can walk them.
2. **A hard byte budget** on the store, 4 GiB by default, which an operator can set to any size, reported
   with the entry count. The default is sized from the one measured Windows host (about 3.8 million file
   records, 0.8 to 1.3 GiB) and does not scale with disk size. It covers the database, its log and its temporary space, and keeps reserved
   headroom for correctness maintenance (invalidation, deletion, coverage records) that is never spent on
   admission. A free-disk floor pauses admission when the volume is nearly full.
3. **While the budget binds**, a new or changed file is admitted by evicting the coldest directory: the
   one whose newest change is oldest, ties broken in a stable order, so the index is never blinded to newly
   dropped files. The unit of eviction is a directory, so what is dropped is named as a directory and not
   as a scatter of files. Each eviction writes one coverage row naming the directory. Where a volume's
   coverage rows reach their ceiling, a group of sibling rows is replaced by one row naming their parent,
   which also evicts the parent's remaining entries; a volume root is never named by a coverage row, so a
   binding cap degrades by named subtrees and never collapses to the whole volume. If eviction cannot keep
   pace with churn, or nothing more can be coalesced, admission stops and the volume reports `capped`.
   Evicted and unadmitted scope is always reported, so every answer is partial while the cap binds. Because
   the remainder widens to the enclosing subtree or volume where a precise gap cannot be represented (D13),
   a binding cap can leave most of a disk in the remainder; that is reported, not hidden. This eviction
   order is an operator-visible default, not a judgement of which files matter.
4. **Lowering the budget** trims in the same order in bounded background batches until physical usage
   complies, and reports the reduction as pending until it does. A budget below the smallest workable
   store disables indexing explicitly.

### D9. Imprint is its own plugin with its own store, distinct from Echo

Echo is a time-series record: it folds changes into hourly, daily and monthly tiers, trims them to a byte
budget by age, and exposes them to SQL queries. Imprint shares none of that:

- an index's coverage cannot be cut silently: every eviction is reported (D8);
- the index lists every path on the device, so it sits behind its own action and access control, not
  Echo's SQL surface;
- building and refreshing an index writes heavily, and must not contend with Echo's collectors for one
  database;
- the index is derived state that can be rebuilt, where Echo's history cannot, so it can be deleted and
  rebuilt without touching Echo.

Imprint therefore has its own plugin, its own database file with owner-only permissions, and its own
enable switch. It reuses the agent's existing primitives (the one walker, bounded hashing, bounded OS
calls, command fan-out). Its change-notification readers live inside Imprint; they move to shared code
only when a second consumer needs the same reader.

### D10. The tag is on by default, authenticated, and never trusted alone

- Imprint writes a small tag to each file it indexes, as an extended attribute on filesystems that
  support one (an ordinary extended attribute on NTFS, not an alternate data stream, so the change journal
  records an attribute change rather than a data change). It is on by default; an operator can switch it
  off, and Imprint then works from the device index alone.
- The tag is a cache of the index's knowledge that travels with the file, not a source of truth. Copying to
  a filesystem or service that drops attributes loses it, and the cost is only a rehash. This is why the
  carrier is the lightest one each platform offers and why nothing depends on the tag surviving.
- The tag changes a file's metadata, never its content or its SHA-256. File-integrity monitoring will see
  that metadata change; that is an accepted consequence.
- The tag is authenticated with a key held only by the agent on that device, in the agent's protected
  secret store, and bound to the file it was written for (its volume, file id and incarnation), so it
  cannot be forged without the key, and a copied tag fails on the copy. Losing or rotating the key fails
  closed to rehashing.
- **A tag proves provenance, not freshness.** It is relied on only where the device index holds a
  continuity record that binds content, file incarnation and volume, captured around hashing and
  tagging, and that record still holds. A tag without one, as after the index is lost, is a lead that
  surfaces a likely match early and is confirmed by rehashing; complete coverage after a rebuild comes
  from rehashing.
- **No history survives a copy of the device.** A restore from backup, a cloned image, a snapshot revert
  or a volume reattached elsewhere never inherits a continuity record: the affected volume is rebuilt by
  rehashing. No guarantee is made that the tag's key stays out of an image: a copied key proves nothing, so a
  tag is relied on only with a continuity record, and a device that cannot show its continuity records are
  its own, or finds its key missing, treats every tag as a lead.
  This build's continuity record is the file's row in the device index: the volume, the file id, the
  incarnation, the size, the modification time and the change time that a hash of the file held stable, kept
  beside the digest. Setting a tag moves the change time, so a file whose tag was set is hashed once more
  through the same handle and the row records what that hash proved; a tag that already holds the right
  bytes is not set again. A digest is stored only from a hash of that file, so a tag never confirms a
  digest: a tag whose MAC verifies is a lead that orders the hashing. The index tells a copy by the volume's
  root identity: a volume whose root answers with another identity is rebuilt by rehashing, and a restore
  that keeps the root identity is judged file by file, so a file whose size or times differ is hashed again
  and a file that matches keeps its row and its digest. A writer that sets a file's change time back is not
  seen by this check.
- Where the platform has an attribute namespace that only privileged processes can read or write, the
  tag lives there, so a standard user can neither strip it nor copy it.
- A failure to write a tag never stops a file being indexed; it is reported.

### D11. Searching the estate

The server sends a search (one or more digests, and size where known) to the devices in scope through the
existing fan-out. The target membership is fixed when the search starts and each device is tracked to a
terminal outcome (answered complete, answered partial, failed) or a deadline; devices that do not answer
are unknown, never absent. There is no server-side summary of device contents: every search is asked in
place. An Imprint search takes the same permission and approval gate as the walk's search, its stored
results sit in the same restricted read tier, and every search is audited (ADR-0033).

### D12. Trust boundary

Imprint's answers hold against a standard user on the device and against forged or copied tags. An
attacker with administrative control of the device controls the agent's environment, so no local record
is trustworthy in that case and Imprint does not claim otherwise. A search can ask for matches to be
rehashed before they are reported, which defends against a stale or tampered entry below that bar, not
against an administrator.

### D13. Imprint hands the walk a precise remainder

Imprint's side of the combined search is a contract on what its answers say; how the walk consumes it is
decided with the walk.

- **The remainder is everything without verified coverage**, stated as concrete scopes: excluded
  directories; cloud placeholder files (D3); evicted or unadmitted subtrees; unsupported volumes; volumes or subtrees being reconciled,
  or whose records reconciliation invalidated; content streams other than the default data stream, which are
  not indexed; scopes whose work timed out or failed; and files Imprint
  knew but had not finished hashing when its query budget ran out. Imprint first hashes the pending files
  it can within its budget (D7), so the remainder is only what is left. Where a precise gap cannot be
  represented, the remainder names the enclosing subtree or volume, erring wide, never narrow.
- **Not everything partial is in the remainder.** A detached volume stays `detached` and unknown until it
  is attached. A file that could not be read or would not stay stable stays partial with its reason. A
  truncated result is resolved by continuing the result.
- **A confirmed match carries its size**, so a search elsewhere can be narrowed by it. Size from an
  unconfirmed tag lead or an unverified entry is never offered for narrowing.
- **A device is `complete` only when nothing is left out.** Imprint reports its own coverage; it never
  marks a scope covered on the strength of work it did not do.
- **Imprint's index and tags have one writer.** Nothing outside Imprint writes them.

### D14. On by default; what switching off does

- Imprint is on by default, from the release that ships its plugin, with its own switch on each device
  (ADR-3006 D2: no other release condition gates a default). It is behind its plugin kill switch
  (ADR-3005), which stops the server sending Imprint commands; stopping Imprint's own indexing is the
  Imprint switch below. Tagging has its own switch (D10).
- Switching tagging off stops Imprint writing tags and relying on them. Tags already written are inert;
  a separate operator action removes them.
- Switching Imprint off stops indexing and keeps the index, which is inert while off. Deleting the stored
  index is a separate purge with its own permission, targeting, confirmation and audit record (ADR-3006
  D11); deleting stored data is not an enablement change. A purged index is derived state: switching Imprint
  on again rebuilds it.

### D15. Personal data

- The index names every file on the device, including files in people's own folders, and holds the digest
  of each. A digest search can therefore establish that a particular person holds a particular document.
- The index never leaves the device. What leaves is the answer to an authorised, audited search, into the
  restricted read tier (D11): its matches, and the scopes it names as not covered (D13), which can
  reveal paths.
- Excluded directories (D8) are the operator's lever to keep Imprint out of places it should not be.
- Where a works council or similar process must agree to this kind of processing, an operator switches
  Imprint off until it has.

### D16. Privilege

Imprint needs three things of the operating system: to read every file, to write one metadata attribute
on files the agent does not own, and to receive filesystem-wide change notification.

- **Linux.** The packaged agent can already read every file. It cannot write that attribute or receive
  filesystem-wide notification, and ADR-3009 forbids adding a capability to the unit without a recorded
  security review. This build therefore runs on Linux without tags and keeps current by reconciliation.
  Adding either is a separate decision record and security review, which prefers a narrow OS-activated
  helper (ADR-3007) to a wider agent.
- **Windows and macOS.** Today the agent's service account holds what Imprint needs, because the Windows
  service runs as LocalSystem (#1442) and the macOS agent as root (#1455); both are known privilege defects,
  and the accounts they are meant to move to are not shown to read every file or write attributes on files
  they do not own. Imprint's readiness on these systems is measured under the intended accounts. A folder the
  operating system's privacy controls refuse to the agent is reported as unreadable (D7), never as empty.
- Imprint uses only native operating-system interfaces (ADR-3002, rung 1): it starts no process.

## Initial shape

This section illustrates the decisions above. The decisions bind; the exact fields can change as the
capability is built.

### The tag on each file

| Field | Size | Purpose |
|---|---|---|
| Format version | 1 byte | Lets the format change |
| Flags | 1 byte | Bits 0 and 1 carry the device key's generation; the other six bits are zero |
| SHA-256 of the content | 32 bytes | The identity |
| Authentication code | 16 bytes | A keyed MAC, under the device's key, over the fields above and the file's own volume, file id, incarnation, size and modification time, which are read from the file when the tag is checked and never stored in it |

About 50 bytes, small enough to live inside the filesystem's own per-file record.

| Filesystem | Carrier |
|---|---|
| Linux (ext4, XFS, Btrfs) | An extended attribute in the privileged-only namespace |
| macOS (APFS) | An extended attribute |
| Windows (NTFS) | An ordinary extended attribute |
| Filesystems with no attribute support, read-only and sealed system volumes | None: indexed without a tag |

### The device index

| Table | One row per | Holds |
|---|---|---|
| Volumes | Local volume | Volume identity, filesystem, whether it can carry tags, the change-notification position, state (D6), last reconcile time |
| Files | File content stream | Volume, file id and incarnation, size, modification time, the continuity record, SHA-256, hash state (hashed, pending, unstable, unreadable, skipped and why), when hashed, when last changed, tag state |
| Paths | Name of a file | The directory and name; a hard-linked file has several |
| Coverage | Scope not covered | Excluded directories, evicted or unadmitted subtrees, notification gaps and failed scopes: the source of the remainder (D13) |

Lookups are by SHA-256, and by size for files not yet hashed.

### Where it sits

| | |
|---|---|
| Engine | SQLite, as for every agent store (ADR-0006) |
| Location | Its own database file in the agent's data directory, beside Echo's and separate from it (D9) |
| Access | Owner-only file permissions; read and written only by the Imprint plugin |
| Writer | One: Imprint. Echo, the walk and the server never write it |
| Size | Within the hard byte budget (D8) |
| Durability | Derived state. A corrupt database is set aside and rebuilt, never repaired and trusted |
| Server | Holds no copy. It receives each volume's state and the matches of a search |

### What the metadata is for

| Metadata | Why it is worth keeping | How it is used |
|---|---|---|
| SHA-256 in the index | The question "who has this exact file" becomes a lookup | An estate search matches it on every device |
| Size | Narrows a search to a few files; finds candidates not yet hashed | Pending files of the asked size are hashed first |
| File id and incarnation | Identity survives renames and moves; a reused id is not mistaken for the old file | A rename updates a path, with no rehash |
| Every path of a file | The answer says where the file is, under every name | Returned with each match |
| Continuity record | Shows the file is unchanged since it was hashed | Decides between trusting the stored hash and rehashing |
| State and coverage | An answer can say exactly what it did not cover | Produces the verdict (D7) and the remainder (D13) |
| Tag on the file | The identity survives loss of the index, and travels with a volume | Surfaces likely matches early during a rebuild; confirmed by rehashing |
| Tag's authentication code | A tag cannot be forged, or copied to another file | Checked before any tag is considered at all |

## Standing invariants

Breaking any of these makes Imprint's answers untrustworthy.

1. "Not present" is said only within stated complete coverage. Every eviction, exclusion, gap and failure
   is reported; coverage is never cut silently.
2. SHA-256 is the only digest computed, stored, tagged or accepted.
3. A tag is never trusted alone, and never the basis for reporting a file absent.
4. Imprint writes file metadata only: never content, never permissions.
5. Imprint's index and tags have one writer.
6. A cloud placeholder is never recalled, and a network mount never read.
7. Blocking calls are bounded (ADR-3008) except as D6 states; no thread running plugin code
   outlives the plugin.

## Alternatives considered

- **Walk for every question (today).** Kept as the fallback and for pattern searches; rejected as the
  primary route for exact-file questions because its cost is paid on every question.
- **Tags without an index.** Filesystems cannot find files by tag value without visiting every file.
- **An index without tags.** Workable, and what Imprint does when tags are switched off.
- **Upload every digest to the server.** Rows grow as devices times files, and the server would hold a
  path list of every device. Questions are asked in place instead.
- **A compact per-device summary on the server** (a probabilistic filter) to route searches and answer
  for offline devices. It needs every insert and delete streamed centrally, cannot prove presence, and
  risks stale negatives; revisit only with measured fan-out pressure.
- **An alternate data stream as the NTFS tag.** Its writes are journalled as data changes, so every tag
  write would look like a content change to the change journal Imprint reads; streams are shown, scanned
  and treated with suspicion by more tools, and are commonly dropped by copies to filesystems and services
  that do not support them; and a stream is a separate allocation where about 50 bytes fits in the file's
  own record. An extended attribute is journalled as an attribute change, which Imprint can tell from a
  content change. Both carriers can be lost in a copy, which the tag's role as a cache absorbs (D10).
- **Filesystem-native integrity features** (a verified-file feature on Linux, integrity streams on a
  Windows resilient filesystem, checksumming filesystems). Rejected as the identity: they hold block-level
  checksums or a tree root, not a plain SHA-256 of the file's content that a hash lookup can use; each exists
  on one filesystem, where the fleet runs several and enabling one can mean reformatting, which Yuzu cannot
  do to an endpoint; one makes the file read-only once enabled, so it cannot cover files that change; and
  none can answer "which files have this hash" without visiting every file, so the index is still needed.
  Imprint does not depend on them and does not disturb them.
- **Inside Echo.** Rejected under D9.
- **The operating system's own search indexer.** It indexes names and words, not digests; it skips
  system locations by default and a user can reconfigure or disable it.
- **Executables only.** Rejected: an incident can hunt any file.

## Consequences

- An estate-wide exact-file question becomes an index lookup on each device instead of a disk walk, with
  an explicit verdict on its coverage.
- The guide and architecture overview, with the configuration of the budget and the switch, is
  `docs/imprint.md`.
- Each device holds the index on disk: measured at about 230 bytes per file on a synthetic million-file
  index, so roughly 100 to 300 MB for a typical end-user device, within the default budget.
- The first build reads every byte on the device once, within a budget; afterwards only changed files are
  read, plus what reconciliation must rehash.
- The agent writes metadata to files it does not own. File-integrity monitoring will report it, and the
  agent's own protection must be strong enough to hold that capability.
- Linux keeps no persistent change journal, so a restart is followed by a reconcile. On macOS the
  operating system may restrict change notification, and reconciliation is then the fallback.
- Reading every file once invites the device's anti-malware scanner to scan what Imprint opens, and a
  tag write can make backup and sync tools treat a file as changed once. Both are measured before Imprint
  is relied on (Confirmation).
- On Linux, this build has neither tags nor live notification (D16).
- The walk keeps every search Imprint cannot answer. Using Imprint's remainder to target a walk is work
  for the disk walk, outside this ADR.
- Mechanism-level questions raised in review (the per-platform evidence for "unchanged", space accounting
  inside the byte budget, overlay and mount views, numeric thresholds, fleet latency targets) belong to
  the engineering plan.

## Confirmation

Imprint is not called ready on any operating system until, on a real device of that system:

1. A planted file is found by its SHA-256 from the index at depth 1, at depth 12 and in a user folder; and
   after it is renamed, moved, hard-linked and modified, each answer is right.
2. A file planted in an excluded directory, on a capped volume and during a reconcile is never answered
   "not present": the answer is partial and names the scope.
3. The first build and the steady state are measured for disk read, CPU, battery and elapsed time on
   representative devices, against stated budgets, and the index size against the default budget.
4. A forged tag and a copied tag are each refused: neither is a lead. A tag on a file changed with its
   size and modification time restored is never taken as proof of the file's content: it is at most a
   lead, the file's change time no longer matches its continuity record, and the file is hashed again <!-- cutover-ok: a file's change time against its record, not an earlier build -->
   before a digest is stored or answered for it.
5. After a restore from backup, a cloned image and a snapshot revert, every tag is a lead and none is
   trusted. A volume whose root answers with another identity is rebuilt by rehashing. A restore that keeps the
   root identity is judged file by file: a file whose size or times differ is hashed again, and a file that
   matches keeps its row and its digest.
6. The effect of tag writes on backup, sync, file-integrity and signature-verification tools is recorded.

## Review record

Two independent architecture reviews, in three rounds: each reviewed alone, then cross-examined the
other, then confirmed a synthesis. Adopted from that review: explicit freshness and coverage verdicts
(D7); provenance-not-freshness for tags and rehash-backed rebuilds (D10); the NTFS extended attribute as
the tag carrier; a byte budget with reserved headroom (D8); a gap-free baseline with transactional
notification positions (D6); handle-based hashing and tagging; per-volume state; frozen search membership
with per-device terminal outcomes (D11); no server-side summary; change-notification readers kept inside
Imprint until a second consumer exists.

The owner then made SHA-256 the only digest and asked for the combined search to be stated; a fourth
review round supplied the remainder rules in D13. The walk's side of that search is left to the disk-walk
work. The owner accepted the recommended default budget, eviction order and removable-volume behaviour.

A final pass against this repository's other decision records added the decision drivers, D14 to D16,
the initial shape, the standing invariants and the confirmation criteria.

2026-12-13: D14 states that Imprint is on by default from the release that ships its plugin, with its own
switch and no other release condition. D8 sets the default byte budget at 4 GiB, which an operator can set
to any size. D4 limits what is indexed to a file's default data stream under every name the file has.
2026-12-13 (D8 item 3): the unit of eviction is the coldest directory, with a bounded coalescing rule and a
ceiling on coverage rows, so a binding cap degrades by named subtrees.
2026-12-29: D6 states that on Windows this build captures and replays the change journal of each NTFS volume it
can open, and when such a volume reads `current`; on other platforms `current` rests on a reconcile pass.
