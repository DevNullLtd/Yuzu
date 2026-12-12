---
status: proposed
date: 2026-12-12
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the engineering
  colleagues under the dev-branch protection rule (at least one non-author approval).
effective: >-
  Binding on merge for the Imprint capability (a new agent plugin, its local index, the identity tag it
  writes to files, and the server search that queries it) and for the digest-matching walk action it
  relies on (D13).
scope: >-
  agent, server: why each device keeps a retained index of the identity of every file it holds, what that
  index and the tag on each file carry, how the index is kept current and bounded, how it is queried
  across the estate, and how it relates to the on-demand disk walk and to Echo.
builds-on: >-
  ADR-3008 (bounded OS calls in agent core), ADR-0033 (access-control spine)
related: ["3010-on-demand-certificate-discovery", "0016-agent-daily-sync-framework", "0028-agent-component-inventory-collection"]
context-refs: ["agents/plugins/file_search/README.md", "agents/plugins/filesystem/README.md", "agents/plugins/echo/README.md"]
---

# ADR-3012: Imprint — a retained file identity index on every device

## Context

During an incident the first question is often: **which devices hold this exact file, and where?** The
responder has a sample, or a hash from an advisory, a supplier or a threat report, and needs every copy on
the estate, quickly.

Today every answer to that question is a disk walk. `file_search` walks on demand, within budgets, and
resumes from a cursor; `filesystem.find_by_hash` reads and hashes the files a walk turns up. Both are
correct and bounded, but the cost of a question is proportional to the disks it covers, on every device,
every time it is asked. An estate-wide exact-file question is the most expensive question Yuzu can be
asked, and it is asked under the most time pressure.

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

**Goal.** Yuzu must always be able to find every copy of a known file on the estate. Imprint and the disk
walk do that together: Imprint answers most of the question from its index at once, and names exactly
what it did not cover; a targeted walk covers that remainder. Neither alone is the answer. Together they
leave nothing unaccounted for: every scope on every device in the search is either covered or reported as
unresolved with its reason, and is never silently assumed empty (D13).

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
package and version searches stay with the walk. Where Imprint's coverage is incomplete, the answer names
the uncovered devices and scopes. No walk runs unless the request asked for one: a request may ask up
front for the uncovered remainder to be walked, and that walk runs under the walk's own approval gate and
budgets (one approval covers it; none is added), concurrency-bounded, with unfinished work reported as
partial. Offline devices stay unknown, and deferred work expires.

### D3. Scope is every file on local volumes, less what an operator excludes

Imprint does not judge which files matter: an incident can hunt any file. It covers every file on each
eligible local volume, each volume enumerated in its own right, except:

- directories an operator has excluded from indexing (D8), which is distinct from forbidding a search
  there;
- remote and network mounts, which belong to the device that serves them;
- cloud placeholder files, which are never recalled to be read;
- pseudo-filesystems that expose no stored content;
- Imprint's own store.

A removable volume is indexed while attached. While detached it reports `detached` and its retained
entries are labelled historical; it is never reported as "not present", and Imprint never spins up media
to read it.

### D4. Identity is the SHA-256 of a file's content; meaning lives centrally

- **Identity.** A file's identity is the digest of its content, keyed by file, not by path: one identity
  per file on a volume (including its incarnation, so a reused file id is not mistaken for the old file),
  with every path that names it. Where a filesystem keeps more than one content stream, each is its own
  identity. Imprint's own tag is never part of content identity.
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
  index updates it covers.
- **Recover.** Where notification is lost (an overflow, a wrapped journal, a platform that keeps no
  journal across an agent restart), the volume is reconciled and the gap recorded. A slow periodic
  reconcile also runs when no gap is reported, to bound the life of an event the platform dropped without
  saying so.
- **Hash safely.** Files are read and tagged through held handles, never by re-resolving a path; the
  file's identity and stability are checked across hashing and tagging, and a failed check leaves the work
  pending. Imprint never changes a file's permissions to read or tag it. A file is hashed after it closes
  and stops changing; under backlog that delay grows, and answers say so.
- **Bound everything.** Every blocking call (enumeration, opens, reads, metadata writes, notification
  reads, store waits) is bounded under ADR-3008, queues are bounded, and hashing runs at low priority
  within a budget that yields to the device's load and power state. A crash resumes from the last
  committed position. A policy change (exclusions, the cap) takes effect by invalidating what
  it affects.
- **State.** Each volume reports one of `building`, `current`, `reconciling`, `capped`, `unsupported` or
  `detached` to the server.

### D7. Every answer states its coverage

An Imprint answer is matches **plus** an explicit verdict: `complete` or `partial`, relative to the
observation times and coverage generation it states, never to the instantaneous state
of the disk. A partial answer gives its reasons, with counts where known: hashes pending, files
unreadable or unstable, directories excluded, volumes unsupported, reconciling, capped or detached, work
timed out or failed. "Not present" is only ever said within stated complete coverage. A partial answer
also states its **remainder** as walkable scopes (D13).

Size, where the requester supplies it, is untrusted narrowing information, never a prerequisite: files of
that size not yet hashed are hashed within a budget, and an answer that has not finished them is partial.
A query may carry many digests (an advisory or SBOM carries thousands); the digests per query and the
paths returned per device are bounded, and truncation is reported as partial. Results are retained for a
bounded time, and a submitted digest list is treated as sensitive.

### D8. The index is bounded by operator exclusions and a hard byte budget

Like Echo, Imprint's storage is operator-configurable. The lever is **directories**, not file size:

1. **Excluded directories.** An operator names directories Imprint must not index, to reduce its size or
   keep it out of places it should not be. They are reported in coverage (D7), so a search can walk them.
2. **A hard byte budget** on the store, which an operator can raise or lower, reported with the entry
   count. It covers the database, its log and its temporary space, and keeps reserved headroom for
   correctness maintenance (invalidation, deletion, coverage records) that is never spent on admission.
   A free-disk floor pauses admission when the volume is nearly full.
3. **While the budget binds**, a new or changed file is admitted by evicting the entry whose file has been
   unchanged longest, ties broken in a stable order, so the index is never blinded to newly dropped files.
   If eviction cannot keep pace with churn, admission stops and the volume reports `capped`. Evicted and
   unadmitted scope is always reported, so every answer is partial while the cap binds. This eviction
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
- A failure to write a tag never stops a file being indexed; it is reported.

### D11. Searching the estate

The server sends a search (one or more digests, and size where known) to the devices in scope through the
existing fan-out. The target membership is fixed when the search starts and each device is tracked to a
terminal outcome (answered complete, answered partial, failed) or a deadline; devices that do not answer
are unknown, never absent. There is no server-side summary of device contents: every search is asked in
place. Results carry file paths, which can identify people, so Imprint results are access-controlled like
walk results under ADR-0033.

### D12. Trust boundary

Imprint's answers hold against a standard user on the device and against forged or copied tags. An
attacker with administrative control of the device controls the agent's environment, so no local record
is trustworthy in that case and Imprint does not claim otherwise. A search can ask for matches to be
rehashed before they are reported, which defends against a stale or tampered entry below that bar, not
against an administrator.

### D13. Imprint and the walk work as one search

- **The remainder is everything without verified coverage**, stated as concrete roots a walk can take:
  excluded directories; evicted or unadmitted subtrees; unsupported volumes; volumes or subtrees being
  reconciled, or whose records reconciliation invalidated; scopes whose work timed out or failed; and the
  files Imprint knew but had not finished hashing when its query budget ran out. Imprint first hashes the
  pending files it can within its budget (D7), so the walk covers only what is left, which keeps it
  targeted. Where a precise gap cannot be represented, the remainder names the enclosing subtree or volume
  instead, erring wide, never narrow.
- **Not everything partial is walkable.** A detached volume stays `detached` and unknown until it is
  attached; a walk never completes it. A file that could not be read or would not stay stable stays
  partial with its reason; a walk does not pretend to resolve it. A truncated result is resolved by
  continuing the result, not by walking again.
- **The walk matches the digest.** The disk-walk family gains one action that walks the given scopes on
  the `file_search` engine (the one walker, its budgets, its resumable cursor, its NTFS source and its
  coverage rows) and matches files by SHA-256. It takes several roots in one request, the SHA-256, and an
  optional exact size, so only files of that size are ever read. It covers every content stream and every
  path that D4 counts. It runs only when the request asked for it, under one walk approval, with bounded
  concurrency, and its deferred work expires (D2). It is a new action with its own catalogue
  row and approval gate, under the disk-walk banner; `file_search.search` keeps its rule of never hashing.
- **Size makes it cheap, but is never required.** Where the requester does not supply the size, the
  server takes it from the first match confirmed by rehashing (never from an unconfirmed tag lead or an
  unverified entry) and narrows later walks with it. With no size, the walk reads every file in its
  scopes.
- **One verdict.** The server merges Imprint answers and walk answers per device into one result. A device
  is `complete` only when Imprint's coverage and the walk's coverage, at compatible observation times,
  together leave nothing out and every result was delivered; anything
  else is `partial` with the reasons of whichever side left it, and offline devices are unknown.
- **The walk stays read-only.** A walk never writes to Imprint's index or tags. Imprint indexes those
  files itself in due course, so the two never contend for one store or one authority.

## Open questions

- **Q1. Default budget.** Recommended: 1 GiB, provisional until measured on representative devices,
  operator-tunable, not scaled by disk size.
- **Q2. Eviction order at the cap.** Recommended: longest-unchanged first (D8.3), so new files stay
  visible. The alternative, stopping admission at the cap, keeps old coverage and loses new files.

## Alternatives considered

- **Walk for every question (today).** Kept as the fallback and for pattern searches; rejected as the
  primary route for exact-file questions because its cost is paid on every question.
- **Tags without an index.** Filesystems cannot find files by tag value without visiting every file.
- **An index without tags.** Workable, and what Imprint does when tags are switched off.
- **Upload every digest to the server.** Rows grow as devices times files, and the server would hold a
  path list of every device. Questions are asked in place instead.
- **Extending `filesystem.find_by_hash` as the remainder walk.** It walks one directory to a fixed depth
  in one bounded slice with no cursor, so it cannot cover a remainder; the `file_search` engine already
  can.
- **A compact per-device summary on the server** (a probabilistic filter) to route searches and answer
  for offline devices. It needs every insert and delete streamed centrally, cannot prove presence, and
  risks stale negatives; revisit only with measured fan-out pressure.
- **An alternate data stream as the NTFS tag.** Its writes are journalled as data changes and are more
  visible to tools; an extended attribute is not.
- **Inside Echo.** Rejected under D9.
- **The operating system's own search indexer.** It indexes names and words, not digests; it skips
  system locations by default and a user can reconfigure or disable it.
- **Executables only.** Rejected: an incident can hunt any file.

## Consequences

- An estate-wide exact-file question becomes an index lookup on each device instead of a disk walk, with
  an explicit verdict on its coverage.
- Each device holds the index on disk: measured at about 230 bytes per file on a synthetic million-file
  index, so roughly 100 to 300 MB for a typical end-user device, within the default budget.
- The first build reads every byte on the device once, within a budget; afterwards only changed files are
  read, plus what reconciliation must rehash.
- The agent writes metadata to files it does not own. File-integrity monitoring will report it, and the
  agent's own protection must be strong enough to hold that capability.
- Linux keeps no persistent change journal, so a restart is followed by a reconcile; the best macOS route
  needs an entitlement the operating system restricts, with a fallback.
- The walk keeps every search Imprint cannot answer, and covers what Imprint reports as uncovered when a
  request asks it to, through one new digest-matching action on the `file_search` engine.

## Review record

Two independent architecture reviews, in three rounds, each reviewing alone, then cross-examining the
other, then confirming a synthesis. Adopted from that review: explicit freshness and coverage verdicts
(D7); provenance-not-freshness for tags and rehash-backed rebuilds (D10); the NTFS extended attribute as
the tag carrier; a byte budget with reserved headroom (D8); gap-free baseline with transactional notification positions (D6); handle-based hashing and
tagging; per-volume state; frozen search membership with per-device terminal outcomes (D11); no
server-side summary; change-notification readers kept inside Imprint until a second consumer exists. The owner then removed
every digest but SHA-256 and made the combined search an explicit decision (D13); both reviewers
reviewed it in a fourth round: both accepted the combined search and supplied the remainder rules adopted
in D13 (verified coverage, not index records, defines the remainder; detached, unreadable and truncated
scopes are not walk work; size narrows only from a confirmed match).
