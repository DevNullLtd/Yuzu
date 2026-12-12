---
status: proposed
date: 2026-12-12
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the engineering
  colleagues under the dev-branch protection rule (at least one non-author approval).
effective: >-
  Binding on merge for the Imprint capability: a new agent plugin, its local index, the identity tag it
  writes to files, and the server search that queries it.
scope: >-
  agent, server: why each device keeps a retained index of the identity of every file it holds, what that
  index and the tag on each file carry, how the index is kept current and bounded, how it is queried
  across the estate, and how it relates to the on-demand disk walk and to Echo.
builds-on: >-
  ADR-3008 (bounded OS calls in agent core), ADR-0033 (access-control spine)
related: ["3010-on-demand-certificate-discovery", "0016-agent-daily-sync-framework", "0028-agent-component-inventory-collection"]
context-refs: ["agents/plugins/file_search/README.md", "agents/plugins/filesystem/README.md", "agents/plugins/echo/README.md", "agents/core/include/yuzu/agent/guard_file.hpp"]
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

Filesystems can store small metadata beside a file (extended attributes on Linux and macOS, named streams
on NTFS), but none of them can be asked "which files carry this value" without visiting every file. A tag
alone is not an index.

The operating systems already use the pattern this ADR adopts. Linux's integrity subsystem keeps a file's
content hash in an extended attribute and protects it with a keyed MAC over the file's metadata, inode
number and filesystem identity included. Windows lets kernel components cache a verdict about a file in
an extended attribute that NTFS deletes as soon as the file's data changes, keyed to the volume's change
journal. Both cache identity on the file and trust it only while the file is provably unchanged.

## Decision

### D1. Imprint is a retained index of file identity, kept on each device

Each device keeps a local index of the files on its local volumes: where each file is, its basic metadata,
and the SHA-256 of its content. The index is built once, kept current from the operating system's own
change notifications, and queried in place. It is retained: a question asked today and the same question
asked next week cost the same, and neither walks the disk.

### D2. The disk walk stays; the two have distinct roles

| | Disk walk (`file_search` and the related plugins) | Imprint |
|---|---|---|
| Role | Point in time; granular, rough-and-ready searches | Retained; fast; estate-wide |
| Matches on | Name, glob, extension, package, version metadata | Exact content identity (SHA-256), narrowed by size |
| Cost | Paid on every search | Paid once to build, then per changed file |
| Answer | Exact at the time of the walk | Current to within the settle delay (D6) |

Imprint does not replace the walk. Where Imprint's coverage is incomplete for a question (D7), the server
walks the remainder. Imprint never answers a question it cannot answer exactly: name, pattern, package and
version searches stay with the walk.

### D3. Scope is every file on local volumes, less what an operator excludes

Imprint does not judge which files matter: an incident can hunt any file. It covers every file on the
device's local volumes, except:

- directories an operator has excluded (D8);
- remote and network mounts, which belong to the device that serves them;
- cloud placeholder files, which are never recalled to be read;
- pseudo-filesystems that expose no stored content.

### D4. Identity is the SHA-256 of a file's content; meaning lives centrally

The contract is exact match. Imprint does not infer product, version, vulnerability or similarity from a
file. Which product, which SBOM, which advisory a hash belongs to is held centrally; a device holds only
the identity of its own files. One hash can belong to many products, and that many-to-many relation is
the server's to keep.

### D5. Three layers: the tag caches, the device index finds, the server explains

| Layer | Holds | Role |
|---|---|---|
| Tag on the file | The file's hash, authenticated and bound to that file | A cache: the identity survives loss or rebuild of the device index, so a rebuild reads tags instead of every byte |
| Device index | Every indexed file's location, metadata, hash and state | Discoverability: answers "which of my files have this hash" by index lookup |
| Server | What hashes mean; which devices to ask | Meaning, and the estate-wide search |

The device index is authoritative on the device. The tag is never the only evidence for an answer.

### D6. The index is kept current from operating-system change notification

- **Build:** one baseline pass over each volume records every file; hashing follows in the background.
- **Keep current:** each platform's change notification (the change journal on Windows, file events on
  macOS, filesystem-wide notification on Linux) marks changed files. A file is hashed once it is closed
  and has stopped changing (the settle delay), never on every write.
- **Recover:** where notification is lost (the stream overflowed, a journal wrapped, the agent was not
  running and the platform keeps no journal), the volume is reconciled against the index and every
  difference is re-examined. The gap is recorded, never hidden.
- **Safety net:** a slow periodic reconcile runs even when notification reports no gap, so an event
  the platform dropped without saying so is found within a bounded time.
- **Cost:** hashing runs at low priority within a budget, and yields to the device's load and power
  state. The first build reads every byte once; after
  that only changed files are read.

### D7. Every answer states its coverage

An Imprint answer is matches **plus** what it did not cover: volumes being reconciled, files of the
requested size not yet hashed, excluded directories, and whether the index is at its cap (D8). An empty
answer with incomplete coverage is never presented as "not present". Files of the requested size that are
not yet hashed are hashed when the question arrives, so the size narrows the work to a handful of files.

### D8. The index is bounded by operator exclusions and a hard cap

Like Echo, Imprint's storage is operator-configurable. The lever is **directories**, not file size:

1. **Excluded directories.** An operator can name directories Imprint must not index, to reduce its size
   or keep it out of places it should not be. Excluded directories are reported in coverage (D7), so a
   search can walk them.
2. **A hard cap on indexed entries**, which an operator can raise or lower. At the cap Imprint stops
   admitting new files and reports itself `capped`, with a count of what it could not admit. It never
   evicts entries to make room: eviction would turn into silent false negatives. Lowering the cap below
   the current size rebuilds the index within the new cap, reading tags rather than content where they
   are valid.

The cap is counted in entries because an entry has a predictable size; the index also reports its size on
disk.

### D9. Imprint is its own plugin with its own store, distinct from Echo

Echo is a time-series record: it folds changes into hourly, daily and monthly tiers, trims them to a byte
budget, and exposes them to SQL queries. Imprint shares none of that:

- an index cannot be trimmed: a trimmed index gives false negatives;
- the index lists every path on the device, so it sits behind its own action and access control, not
  Echo's SQL surface;
- building and refreshing an index writes heavily, and must not contend with Echo's collectors for one
  database;
- the index is a rebuildable cache, where Echo's history is not, so it can be deleted and rebuilt without
  touching Echo.

Imprint therefore has its own plugin, its own database file with owner-only permissions, and its own
enable switch. It reuses the agent's shared primitives (the one walker, bounded hashing, bounded OS
calls); the per-platform change-notification readers it needs are built as shared code, because the
agent's file guard needs the same readers.

### D10. The tag is on by default, authenticated, and never trusted alone

- Imprint writes a small tag to each file it indexes, on filesystems that support one. It is on by
  default; an operator can switch it off, and Imprint then works from the device index alone.
- The tag changes a file's metadata, never its content or its content hash. File-integrity monitoring
  will see that metadata change; that is an accepted consequence.
- The tag is authenticated with a key held only by the agent on that device, protected by the
  platform's hardware-backed key store where one exists, and bound to the file it was written for (its
  volume, its file id and its metadata), so it cannot be forged without the key or copied to another file.
- After writing a tag the device index records the operating system's change marker for the file, which
  the file's owner cannot set back. A tag whose file has changed since is treated as stale and the file
  is re-hashed.
- A tag found without a matching device-index record is a lead, confirmed by re-hashing before it is
  reported as a match, and never used to report a file absent.
- The tag is small enough to stay inside the filesystem's own per-file metadata record, so it adds no
  storage allocation per file.

### D11. Searching the estate

The server sends a search (hash, and size where known) to the devices in scope. Each device answers from
its index under D7. The server merges the answers and walks, with `file_search`, the devices and volumes
whose coverage was incomplete, including devices that were offline. Results carry file paths, which can
identify people, so Imprint results are access-controlled like walk results under ADR-0033.

### D12. Trust boundary

Imprint's answers hold against a standard user on the device and against tampering with tags. An attacker
with administrative control of the device can alter any local record, including the index; for that case
the search can require candidates to be re-hashed before they are reported, at the cost of reading them.

## Open questions

- **Q1. Default cap.** The default hard cap (D8) and whether it scales with the device's disk size.
- **Q2. Trust bar.** Whether D12's bar (a standard user; administrators need forced re-hashing) is the
  one the product commits to.
- **Q3. Removable volumes.** Whether a removable volume is indexed while attached, and kept while
  detached.

## Alternatives considered

- **Walk for every question (today).** Kept as the fallback and for pattern searches; rejected as the
  primary route for exact-file questions because its cost is paid on every question.
- **Tags without an index.** Filesystems cannot find files by tag value without visiting every file.
- **An index without tags.** Workable, and what Imprint does when tags are switched off; tags are kept on
  by default because they make rebuilds cheap.
- **Upload every hash to the server.** Rows grow as devices times files, and the server would hold a
  path list of every device. Questions are asked in place instead.
- **Inside Echo.** Rejected under D9.
- **The operating system's own search indexer.** It indexes names and words, not hashes; it skips system
  locations by default and a user can reconfigure or disable it.
- **Executables only.** Rejected: an incident can hunt any file.

## Consequences

- An estate-wide exact-file question becomes an index lookup on each device instead of a disk walk.
- Each device holds the index on disk: measured at about 230 bytes per file on a synthetic million-file
  index, so roughly 100 to 300 MB for a typical end-user device.
- The first build reads every byte on the device once, within a budget; steady state reads only changed
  files.
- The agent writes metadata to files it does not own. File-integrity monitoring will report it, and the
  agent's own protection must be strong enough to hold that capability.
- Per-platform change notification is new shared work. Linux keeps no persistent change journal, so a
  restart is followed by a reconcile; the best macOS route needs an entitlement the operating system
  restricts, with a fallback.
- Answers lag changes by the settle delay; a file still being written is reported as not yet hashed.
- The walk keeps every search Imprint cannot answer.
