---
status: proposed
date: 2026-12-13
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the engineering
  colleagues under the dev-branch protection rule (at least one non-author approval).
effective: >-
  Binding on merge for every agent plugin that walks a disk to answer a question, and for the server
  surfaces that start, continue and read those walks. Fixed-location readers (package databases, registry
  hives, OS configuration stores) are outside this ADR.
scope: >-
  agent, server: why one shared framework walks a disk for every plugin that needs to, what that framework
  owns and what a plugin may add, how it bounds itself and protects the device, how it reports what it did
  not cover, who may choose where it walks, and how a walk is run across the estate.
builds-on: >-
  ADR-3002 (acquisition ladder), ADR-3005 (plugin kill switch), ADR-3008 (bounded OS calls in agent core),
  ADR-3009 (capabilities of the packaged Linux agent), ADR-3010 (on-demand certificate discovery),
  ADR-0033 (access-control spine)
related: ["3010-on-demand-certificate-discovery", "3012-open-descriptors-of-a-process"]
context-refs: ["agents/plugins/file_search/README.md", "agents/plugins/certificates/README.md", "agents/plugins/filesystem/README.md", "agents/plugins/component_inventory/README.md", "agents/shared/fs_walk.hpp", "docs/agent-privilege-model.md"]
---

# ADR-3013: The shared walker: one framework for walking a disk

## Context

Several questions Yuzu is asked can only be answered by looking through a device's disks: which files carry
this name, which copies of this component are installed, which certificates and keystores are lying
around, which file has this content. Four agent plugins answer them today, and they do not walk the same
way.

- `file_search` walks in a fixed, sorted, resumable order, spends a bounded budget per call, resumes from a
  cursor, protects the device from its own load, names every directory it could not search, and states
  whether the answer is complete.
- `certificates` runs on the same walker for its on-demand discovery, with its own governor and paging.
- `filesystem` has a walk of its own for directory search and for finding a file by content hash. It folds
  no case and has no resumable position. It reports some bounds and failures, but has no shared coverage
  statement, and a file beyond its depth limit is absent from the answer without a word.
- `component_inventory` has a walk of its own, breadth-first, shaped for archives.

A real-host incident-response drill across a Windows, macOS and Linux fleet showed what the difference
costs. The same name, asked of two plugins on the same device, gave different answers because one
plugin folds case and the other does not. A search that missed a file for depth reported a gap in one
plugin and nothing in another. Two plugins could not be pointed at a directory at all. A search on a
container reported nothing found, when its root filesystem was never searched. None of these is a bug in
one plugin; each is what happens when the rules for walking a disk are written more than once.

The questions also grow. Yuzu needs to ask them of the whole estate in one action, to find a file by
name, content or version, and to hand the answer to an automated colleague that cannot tell a negative
from a search that did not finish. An answer is only as trustworthy as the weakest walk behind it.

## Decision

**Goal.** Every question Yuzu answers by walking a disk is answered by one framework, with one set of
rules for order, bounds, device protection and honesty about coverage, so that a plugin differs from
another only in what it looks for and what it reads, never in how it walks.

**What drives the decision.**

1. Honesty: an answer never implies "not present" beyond what was searched, whichever plugin answered.
2. The device comes first: no walk may burn the machine it runs on.
3. Bounded, resumable work: every call ends, and a search that needs many calls can be continued.
4. One set of rules: the same name, root and device give the same answer from every plugin.
5. Authority is decided where the caller chooses where to look.
6. The agent's existing architecture: its primitives, bounds, access control and privilege model.

### D1. One shared walker; plugins supply what to look for, not how to walk

A single framework owns the walk of a disk. A plugin that needs to walk one uses it and adds only its own
question (what counts as a match) and its own reading (what, if anything, is read from a match). A plugin
does not carry a walk of its own. Where a plugin's shape needs something the framework does not offer, the
framework is extended for every consumer; the plugin does not fork it.

### D2. What the framework owns

| Owned by the framework | Supplied by a plugin |
|---|---|
| Order of the walk, and a position a walk can resume from | The question: a name, a content digest, a component, a certificate |
| The volumes a search covers, and what makes one eligible | What is read from a match, within the framework's rules for reading (D8) |
| Per-call budgets, the load checks and the pacing between them | The rows it returns for a match |
| What a call reports: matches, volumes, gaps, coverage, the cursor | |
| The rules for names, case, links and mounts | |
| Operating-system legs that list directories safely | |

A plugin never reorders a walk, widens a bound, skips the load checks, or answers without the framework's
coverage statement.

### D3. Every answer states what it covered

Nothing that hides rows may read as complete. The framework names every part of a search it did not do:
a directory it could not read, a bound that ended the call, a mount it does not search, a volume it
declined and why. An answer is complete only when nothing was left out. "Not found" is said only inside
complete coverage; otherwise the answer is partial or unknown, and says why. A search that searched
nothing says so, and is never presented as a clean negative. Completeness is relative to what the walk
observed: a search that continues across slices is not a snapshot, and an entry created behind its position
between slices can be missed without a gap, so a complete negative says the traversal found nothing, not
that the file did not exist at one instant. This rule holds for every plugin and every
surface, including the answer an automated colleague reads.

### D4. A call is one bounded slice; a search is a sequence of slices

A call does a bounded amount of work and stops at a budget of entries or time. It returns a position that
continues the same search. The position is tied to the plan it came from, so it cannot be replayed against a
different question, root or volume set. Whoever drives the search, an operator by hand or the server on a
timer, continues it with the position until a slice returns none. A slice that stops early for any reason
says so; it does not look finished.

### D5. The walk protects the device it runs on

Before and during a slice the framework judges the device's load (processor, disk response, memory
pressure, battery). A busy device slows the walk, then ends the slice early with the position intact and a
reason that says the device was busy; a busy answer is an answer, and the search resumes later. There is no
override: a device that stays busy is not searched until it is not. Plugins inherit this and cannot opt
out.

### D6. A search starts from a root the caller names, or from every local volume

A search covers either one root the caller names, or every eligible local volume on the device. Both are
spelled the same way on every operating system. The framework decides which volumes are eligible: local
filesystems on an allow-list; never a network mount, a pseudo-filesystem or a cloud placeholder it would
have to recall. A volume it cannot search is reported as not searched, with its cause, so a device whose
only volume is unsupported is visibly different from one with nothing to find. Where an operating system
presents one disk under several names (snapshots, firmlinked data volumes, bind mounts), the framework
searches each distinct searchable tree once. Equivalent views of the same tree are searched once; separate
volumes or subvolumes on one disk stay separate, and any snapshot it declines is reported as not searched.

### D7. Choosing where to look is a privileged act

A walk that returns names reveals the contents of a directory tree to whoever reads the answer. The
authority to pick the root, or to ask for every volume, is therefore decided at the point the caller
chooses it, and it is the same for every plugin that accepts a root: the same dispatch gate, and stored
results in the same restricted read tier. A plugin that runs a fixed sweep with no caller-chosen root may
keep a lighter gate for that sweep alone; adding a root parameter to it re-decides the gate. Every search is
audited under the access-control spine (ADR-0033).

### D8. The walk lists; reading a file is a separate, bounded act

The framework lists directories and never opens a file. A plugin that reads a match (a header for a
version, bytes for a digest, an archive for its members) does so through bounded operating-system calls
(ADR-3008) and opens each file in a way that a directory swapped for a link during the walk cannot redirect:
relative to the directory the walk is holding, or by an equally link-refusing acquisition owned by the
bounded call. Holding the directory is the preferred model; how the bounded calls adopt it is an
engineering decision under ADR-3008. Reading is optional, is
declared by the plugin, and its failures are reported as gaps in the answer.

### D9. One vocabulary for answers

Every consumer reports the same kinds of fact in the same way: a match, the volume it was found on, a gap,
a coverage statement, the position to continue from, and a closing status that says whether the slice ran.
Names follow the volume's own rule for case. Links are not followed, and are counted. A new consumer adds
its own match rows; it does not add its own words for coverage.

### D10. A walk across the estate is run by the server

One question asked of many devices is a job the server owns. It fixes its target set when it is created,
sends the first slice to each device, continues each device's search from its position, and records each
device's outcome, including a device that stayed busy, was unreachable or ended partial. The job is
complete only when every device has reached an outcome, and it does not read a stored answer without a
closing status as a success. What the server keeps of the matches is bounded, and the answer keeps two
things apart: how far the search got (coverage), and how much of the result was retained (completeness of
the stored matches). Starting a job takes the same authority as D7 and an additional confirmation above a
set device count.

### D11. Every surface reaches the same walk

The operator console, the REST routes, the MCP tools and a workflow definition all start and read the same
jobs through the same checks. A surface does not add behaviour of its own to a search and does not report a
step as done before the devices have answered.

### D12. Relation to other capabilities

- **A retained index of file identity** (a separate decision) can answer an exact-content question without a
  walk. It does not replace the walk: name, pattern, component and version questions stay with the walk, and
  where an index answer is partial the walk is the means of covering what it names. The walk does not
  assume such an index exists.
- **Fixed-location readers** (package databases, registry hives, OS configuration) are not walks and are
  outside this decision.

### D13. Consumers move to the framework wholesale

Every plugin that walks a disk does so on the framework alone. The `filesystem` plugin's disk-search actions
and the `component_inventory` plugin are rewritten onto it and carry no walk of their own, and the
certificate discovery's remaining differences from the framework are removed. Where a consumer's behaviour
differs from D3, D7 or D9 it changes to meet them; there is no mode that keeps a plugin's own rules.

## Initial shape

The framework is layered, so that most of it can be tested without a disk.

```
  Surfaces   console · REST · MCP · workflow definition            (D11)
      │
  Server job   target set · slice dispatch · outcomes · retention   (D10)
      │  one slice per call, a position to continue
  Plugin      the question and the rows for a match                  (D1, D2)
      │
  Walker      order · bounds · load checks · coverage · position     (D2–D5, D9)
      │
  OS leg      safe directory listing, volume identity, held handles  (D6, D8)
```

- **The walker is pure.** It does no I/O of its own: every directory listing and clock read comes through
  a seam, so its rules are tested over an in-memory tree. The OS legs fill the seam: one for Linux and
  macOS (`PosixFs`) and one for Windows (`WinDirLeg`, one per volume, over agent core's handle-relative
  directory opens). Every consumer of the walker lists through that one leg for its OS; a consumer chooses
  only how a reparse point is treated (refused outright, or a populated cloud folder listed) and never
  carries a listing of its own. On an NTFS volume a faster source of file names can stand behind the same
  answer.
- **There is one reader of the mount table.** `read_mount_table` (`agents/shared/mount_table_read.hpp`) is the
  one bounded read of the host's table per OS, and the one path matcher of `network_fstype.hpp` is the one
  test of a path against it. The file search, the component inventory and the certificates walk read their
  volumes through the reader; the path guard reads its strict form (a table it cannot take in full or a row it
  cannot parse is a refusal, never "no network mounts"); a plugin that only judges a path against the table
  uses the same matcher and carries no copy of either.
- **A walk is planned before it starts.** The plan fixes the volumes and the order; the position names its
  place in that plan, which is how a continuation is refused if the question changed.
- **A plugin is a thin consumer.** Its code is a matcher, an optional reader and the shape of its rows.
- **The server job is the only place a search spans devices.** An agent never talks to another agent.

## Standing invariants

Breaking any of these makes a walk's answer untrustworthy.

1. Nothing that hides rows reads as complete; every unsearched part is named.
2. "Not found" is said only within complete coverage; a search that searched nothing says so.
3. A call is bounded and ends with a position or none; a position is never usable for a different plan.
4. The device's load is judged before and during a slice; there is no override.
5. The walk never opens a file; a reader cannot be redirected by a link swapped in during the walk.
6. Links and network mounts are never followed or entered.
7. Choosing the root is an authorised act, gated and audited the same way for every plugin.
8. No plugin carries a walk of its own.

## Alternatives considered

- **Each plugin keeps its own walk (today's `filesystem` and `component_inventory`).** Rejected: it is the
  source of the differing answers. The rules for case, depth, coverage and device protection are written
  more than once, and every fix has to be made more than once.
- **Merge the plugins into one.** Rejected as the means. Plugins differ in what they ask and what they
  read, and in authority; the shared part is the walk. The framework is the unification; which plugin owns
  which action is a separate, smaller decision.
- **A retained index only.** A retained identity index answers exact-content questions in seconds and is
  complementary (D12); it cannot answer name, pattern, component or version questions, so the walk remains.
- **The operating system's own search indexer.** It indexes names and words for users, skips system
  locations by default, can be disabled, and states no coverage.
- **A long-running walker service on each device.** Rejected: a service that outlives the question adds a
  privileged background process and a standing cost; a bounded call that stops when its budget ends does
  neither.
- **The server walks over a remote filesystem.** Rejected: it moves the whole directory tree of every device
  across the network and trusts a remote listing the server cannot bound.

## Consequences

- The same question gets the same answer from every plugin. Where two plugins differ (case, depth gaps,
  coverage, the default kind of match), one of them changes.
- `filesystem`'s disk-search actions and `component_inventory` are rewritten onto the framework; the work
  lands in separate changes, each one area.
- A plugin that gains a caller-chosen root gains a gate and a restricted stored-result tier at the same
  time (D7). The component and certificate plugins' fixed sweeps keep theirs. Because the stored tier is
  decided per plugin today, this also tightens `filesystem`'s existing root-taking actions: callers that run
  `search_dir` ungated now need approval, and its stored results leave live output and result sets, unless
  action ownership is separated by a later decision.
- The bounded content readers move to a held-directory model where the walk can offer one; this changes the
  accepted path-based reading model of ADR-3008 and ADR-3010 and is carried out under them.
- The agent's daily inventory sync is a consumer of the component sweep. Its migration keeps one useful
  inventory per cycle, so the sync drives continuation and applies the shared coverage words instead of
  keeping its own completeness rules.
- An estate-wide search becomes one server job; its results are bounded, and the answer says whether it was
  cut for coverage or for retention (D10).
- A search of a device whose volumes are all unsupported is visibly empty of coverage, not of matches.
- The walk is slower than an index on a large, cold disk. That cost is accepted: it is bounded, paced and
  honest, and an index (D12) is the means of avoiding it for the one question it can answer.
- Mechanism-level questions raised in review (the numeric budgets, the exact load thresholds, the volume
  identity rules per platform, the row grammar, the retention limit of the stored matches) belong to the
  engineering plans, not to this decision.

## Confirmation

The framework is not called complete until, on a real device of each operating system:

1. The same planted names, in upper and lower case, at depth 1, depth 5 and past the depth limit, in a
   dot-directory, under a name with spaces and non-ASCII characters, and as a directory named like a file,
   give identical answers from every plugin that walks, and the file past the limit is named as a gap.
2. A search of a device whose root is never searched (an unsupported filesystem) reports no coverage, never
   an empty complete answer.
3. A busy device ends a slice early with its position intact, and the search resumes to the same answer.
4. A position cannot be replayed against a different question or root.
5. A directory replaced by a link during a walk does not redirect a read of a match.
6. A search of every volume from the server ends at an outcome for every device, including one that was
   busy, and says whether the stored matches were cut.
7. A caller without the authority to choose a root is refused by every plugin that accepts one.

## Review record

Drafted from a real-host drill on five devices over three operating systems, the plugins' own
documentation, and a review of the open issues against the walk. An independent plan review adopted: that
choosing a root is an authorisation decision to be made for every plugin that accepts one (D7); that reading
a match must not rebuild its path (D8); that a job reports a step by the devices' answers, not by the
dispatch (D10, D11); and that the stored result of a job separates how far a search got from how much was
kept (D10).

A two-reviewer adversarial pass at strategy level then adopted: that a search resumed across slices is not a
snapshot, so a complete negative is relative to what the walk observed (D3); that only equivalent views of
one tree are searched once, not every volume on one disk (D6); that the held-directory read is a property to
meet, not a fixed mechanism (D8); the filesystem plugin's actual baseline (Context); and three consequences
(plugin-wide stored tier, the content-reader model, the daily inventory sync). One reviewer rated the D7 and
D8 points as blocking and the other as non-blocking; they were resolved by wording, because neither
mandated an implementation choice the ADR does not make.
