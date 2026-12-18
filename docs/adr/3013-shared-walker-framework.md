---
status: accepted
status-note: >-
  Ratified by the non-author approval of the pull request that added this ADR, as the `deciders` clause
  provides. Implementation is partial: the `files` plugin's searches and the server job meet most of the
  decisions, and the places where shipped code does not meet one are listed under Migration debt.
date: 2026-12-13
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the engineering
  colleagues under the dev-branch protection rule (at least one non-author approval).
effective: >-
  Binding on merge as the direction for every change to an agent plugin that walks a disk to answer a
  question, and to the server surfaces that start, continue and read those walks. Nothing in the product
  changes on merge: the plugins and routes stay as they are until the work that moves them lands, and
  the shipped behaviour that does not meet this ADR is listed under Migration debt. Fixed-location
  readers (package databases, registry hives, OS configuration stores) are outside this ADR.
scope: >-
  agent, server: why one shared framework walks a disk for every plugin that needs to, what that framework
  owns and what a plugin may add, how it bounds itself and protects the device, how it reports what it did
  not cover, who may choose where it walks, and how a walk is run across the estate.
builds-on: >-
  ADR-3002 (acquisition ladder), ADR-3005 (plugin kill switch), ADR-3008 (bounded OS calls in agent core),
  ADR-3009 (capabilities of the packaged Linux agent), ADR-3010 (on-demand certificate discovery),
  ADR-0033 (access-control spine)
related: ["3010-on-demand-certificate-discovery", "3012-open-descriptors-of-a-process"]
context-refs: ["agents/plugins/files/README.md", "agents/plugins/certificates/README.md", "agents/plugins/components/README.md", "agents/shared/fs_walk.hpp", "docs/agent-privilege-model.md", "docs/shared-walker.md"]
---

# ADR-3013: The shared walker: one framework for walking a disk

## Context

Several questions Yuzu is asked can only be answered by looking through a device's disks: which files carry
this name, which copies of this component are installed, which certificates and keystores are lying
around, which file has this content. Three agent plugins answer them today, and they do not walk the same
way.

- The `files` plugin's `search`, `search_dir` and `find_by_hash` walk in a fixed, sorted, resumable order, spend a bounded budget per call, resume from a
  cursor, protect the device from its own load, account for every directory they could not search, and state
  whether the answer is complete.
- `certificates` lists directories for `scan` and `walk` through the same ordered walk. `walk` plans volumes
  through the same plan and is paced by the same slice governor and load checks; its cursor and stages, its
  user-directory rule and the absence of an operator-chosen root are its own.
- `components` lists directories through the same ordered walk and is paced by the same slice governor and load checks. Its four kinds' per-entry rules, its operator root and its cursor are its own.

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

Nothing that hides rows may read as complete. The framework accounts for every part of a search it did not
do: a directory it could not read, a bound that ended the call, a mount it does not search, a volume it
declined and why. Each omission is named, up to a bound, and counted beyond it; an omission with no
recoverable path is counted. An answer that named or counted any omission is partial, and it is complete
only when nothing was left out. "Not found" is said only inside
complete coverage; otherwise the answer is partial or unknown, and says why. A search that searched
nothing says so, and is never presented as a clean negative. Completeness is relative to what the walk
observed: a search that continues across slices is not a snapshot, and an entry created behind its position
between slices can be missed without a gap, so a complete negative says the traversal found nothing, not
that the file did not exist at one instant. This rule holds for every plugin and every
surface, including the answer an automated colleague reads.

### D4. A call is one bounded slice; a search is a sequence of slices

A call does a bounded amount of work and stops at a budget of entries or time. It returns a position that
continues the same search. The position is tied to the plan it came from, so it cannot be replayed against a
different question, root or volume set. A position is authenticated under a key that only the issuing agent
process holds, and its body is sealed, so a copy of a request that carries it discloses no name the search
found. It is bound to the plan and the source that issued it, is refused before any work is done, and does
not outlive the agent process that issued it. The server never keeps a position in an execution record or
in the arguments of an approval. Whoever drives the search, an operator by hand or the server on a
timer, continues it with the position until a slice returns none. A slice that stops early for any reason
says so; it does not look finished.

A walker leg that outlives a slice may keep the one directory pass a slice's stop cut. The pass is leg state,
never part of the position: a call for the same directory, opened identity and floor continues it, a call
for a directory above it leaves it (a resumed walk lists each directory above the one it resumes in), and any
other call drops it. While it is kept, its stream or handle is held open; the owner of the leg releases it on a
plan change, at an idle limit (the next call that finds the leg expired) and at shutdown, and no plugin timer
thread does. The names and types a kept pass serves may be as old as the idle limit.

### D5. The walk protects the device it runs on

Before and during a slice the framework judges the device's load (processor, disk response, memory
pressure, battery). A busy device slows the walk, then ends the slice early with the position intact and a
reason that says the device was busy; a busy answer is an answer, and the search resumes later. There is no
override: a device that stays busy is not searched until it is not. Plugins inherit this and cannot opt
out. Admission across consumers belongs to the framework too: one bound on walk slices running at once on a
device, shared by every plugin that walks, and a caller it refuses gets the busy answer. The value is an
engineering choice.

### D6. A search starts from a root the caller names, or from every local volume

A search covers either one root the caller names, or the eligible local volumes on the device (at most 64 per search). Both are
spelled the same way on every operating system. The framework decides which volumes are eligible: fixed
local disks whose filesystem is on an allow-list; never a network mount, a pseudo-filesystem or a cloud placeholder it would
have to recall. A volume it cannot search is reported as not searched, with its cause, while it is inside the cap (a volume past the cap is counted and makes the verdict partial, with no row), so a device whose
only volume is unsupported is visibly different from one with nothing to find. Where an operating system
presents one disk under several names (snapshots, firmlinked data volumes, bind mounts), the framework
searches each distinct searchable tree once. Equivalent views of the same tree are searched once; separate
volumes or subvolumes on one disk stay separate, and any snapshot it declines is reported as not searched. On macOS the volumes of one disk container are one
unit. The overlay root filesystem of a container is searched as that device's root, so a search of a
container never reports an empty answer for a root it did not look at.

### D7. Choosing where to look across a tree is a privileged act

A search across a directory tree discloses the names in it to whoever reads the answer. D7 governs the
actions that search across a tree from a caller-chosen root, or across every volume, and return names:
search by name and search by content hash. For every such action, wherever it is offered, the authority to
choose the root is decided at the point the caller chooses it, and it is the same: one dispatch gate (an
administrator or an approval, `AdminOrApproval`). Its stored results are ordinary rows, read at `Response:Read`
under the device scope that applies to any response. Every such
search is audited under the access-control spine (ADR-0033).

Outside D7, each for its own reason:

- **A one-level listing of one named directory.** One call returns the names of one directory the caller
  already named, capped, as its own audited dispatch under `FileRetrieval:Read`. Reading a tree this way
  takes one audited call per directory, where a cross-tree search discloses a whole tree in one act.
- **The component and certificate actions with an operator-chosen root.** They return only what the plugin
  recognises (component identities, certificate objects), not the names in the tree. D7 adds no gate to
  them: `scan` and `walk` keep their own approval gate, and every certificates row stays in the restricted
  read tier.
- **A fixed sweep with no caller-chosen root.**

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
Names follow one rule per operating system: on Linux, byte for byte; on macOS, normalised to Unicode form C
and case-folded whatever the volume's own rule; on Windows, upper-cased. A name that is not well-formed
UTF-8 compares as its bytes, and the answer names the rule that ran. Links are not followed, and are
counted; where a volume's file records are the source, a link whose own name matches is reported as itself
and is never followed. A new consumer adds
its own match rows; it does not add its own words for coverage.

### D10. A walk across the estate is run by the server

One question asked of many devices is a job the server owns. It fixes its target set when it is created,
sends the first slice to each device, continues each device's search from its position, and records each
device's outcome, including a device that stayed busy, was unreachable or ended partial. The job is
complete only when every device has reached an outcome, and it does not read a stored answer without a
closing status as a success. What the server keeps of the matches is bounded, and the answer keeps two
things apart: how far the search got (coverage), and how much of the result was retained (completeness of
the stored matches). The job stores each device's position as the sealed token the device issued, unread and
unaltered, and restarts a device's search once when the device refuses it. The target set comes from named
devices, or from a scope, a group or all devices, and is fixed when the job is created; an empty set is
refused. A device's search continues past the retained bound and the job keeps a bounded page of matches.
Starting a job takes the same authority as D7. Above 100 devices the sender also confirms on the create
request, once: that confirmation is the sender's own, not an approval, and neither it nor the approval is
asked for again per slice. The approval a non-administrator needs is bound when the job is created, through
the one core-owned approval primitive (ADR-1005), and no new gate is added.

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

Every plugin that walks a disk does so on the framework alone. The `components` plugin walks on it and carries
no walk of its own, and so does the `files` plugin: its `search`, `search_dir` and `find_by_hash` are one walk. The certificate
plugin's `scan` and `walk` list directories through the shared ordered walk, and `walk` plans volumes through
the shared plan and is paced by the shared slice governor and load checks. What is its own (its cursor and
stages, its user-directory rule and having no operator-chosen root) and what `scan` does not take from the
framework (the governor and the load checks during the slice) are listed under Migration debt. The
`components` plugin's own parts are its four kinds' reading rules, its operator root and its `cc1` cursor, which
seals the framework's position together with the plan; the admission bound across plugins stays named under
Migration debt. Where a
consumer's behaviour differs from D3, D7 or D9 it changes to meet them; there is no mode that keeps a plugin's
own rules.

The plugins ship under three names. `files` carries every action on files (search and by path),
`components` carries the component inventory, and `certificates` carries the certificate discovery. No alias
is kept for a name that goes.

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
- **The mount table is read through one bounded reader by the consumers named here.** `read_mount_table`
  (`agents/shared/mount_table_read.hpp`) is the bounded read of the host's table per OS for the file search, the
  component inventory, the certificates walk (its volumes) and the runtimes and middleware inventories, the
  path actions of `files` and the remote_access_audit plugin on Linux, and the
  virtualization plugin's `runtime_posture` (their network mounts, through `read_network_mounts`; each of them takes
  a table it cannot have in full, or has a row it cannot parse, as unreadable, never "no network mounts"). The path guard and the Linux certificates `discover`, `scan` and
  `protocols` reads take its strict form, `read_strict_network_mounts` (a table they cannot take in full or a row
  they cannot parse is a refusal, never "no network mounts"). The runtimes, middleware, files,
  remote_access_audit, pkg_inventory and privacy_permissions plugins judge a path against the table with the
  matcher of `network_fstype.hpp` (`under_network_mount`, `touches_network_mount`) and keep none of their own.
- **A walk is planned before it starts.** The plan fixes the volumes and the order; the position names its
  place in that plan, which is how a continuation is refused if the question changed.
- **A plugin is a thin consumer.** Its code is a matcher, an optional reader and the shape of its rows.
- **The server job is the only place a search spans devices.** An agent never talks to another agent.

The guide and architecture overview, with the file map of each layer, is `docs/shared-walker.md`.

## Standing invariants

Breaking any of these makes a walk's answer untrustworthy. They bind every change from merge. Shipped
code that does not meet one is listed under Migration debt, and that list only shrinks.

1. Nothing that hides rows reads as complete; every omission is accounted for, named up to a bound and counted beyond it.
2. "Not found" is said only within complete coverage; a search that searched nothing says so.
3. A call is bounded and ends with a position or none. A position is authenticated, sealed, bound to its plan and its source, refused before any work, valid only in the agent process that issued it, and never kept by the server in an execution record or an approval's arguments.
4. The device's load is judged before and during a slice; there is no override.
5. The walk never opens a file; a reader cannot be redirected by a link swapped in during the walk.
6. Links and network mounts are never followed or entered.
7. Choosing the root of a cross-tree search is an authorised act, gated and audited the same way for every plugin.
8. No plugin carries a walk of its own.

## Migration debt

Shipped behaviour that does not meet a decision above. Each row is a fact about this build, with the place
it lives. A change that removes a row deletes it; a row is never added for new code, and a plugin never
gains a caller of a walk listed here.

| Decision | Shipped behaviour that does not meet it | Where |
|---|---|---|
| D3, D6, D9, D13 | `certificates` `scan` and `walk` list directories through the shared ordered walk, and `walk` plans volumes through the shared plan and paces on the shared slice governor. Their cursor and stages are their own, they take no operator root, their coverage rows use words of their own (`inaccessible`, `not_attempted`), a directory they cannot list is a reason on its source's row and not a named path, a link seen on Linux or macOS is not counted, and `walk` makes no read of the macOS firmlink list, so the data volume under a root of `/` reads `firmlinks_only` and the part of it that no firmlink names is not walked. | `agents/plugins/certificates/src/certificates_discover.hpp`, `certificates_walk.hpp` |
| D6 | On Linux, `files` `search`, `search_dir` and `find_by_hash` judge a mount by its filesystem type alone, so a removable volume or disk image whose type is on the allow-list is searched under a root of `/` or `*`. On macOS the kernel's removable and do-not-browse marks refuse such a volume; Windows takes only fixed drives. The word "fixed" of D6 is not met on Linux. | `agents/shared/file_search_volume_plan.hpp` (`build_plan`) |
| D5, invariant 4 | `certificates` `scan` takes one device-load reading, with no baseline, before its first stage; it is not paced by the shared slice governor, and load is not judged again during the slice. | `agents/plugins/certificates/src/certificates_plugin.cpp` (`run_slice_action`, `discover_device_busy`) |
| D5 | `files` (`search`, `search_dir` and `find_by_hash` share one slot), `certificates` `walk` and `components` each keep a slot of their own that admits one walk at a time on a device, and a second call is answered busy (`components` answers `walk_in_progress`). No bound on walk slices running at once spans plugins: a slice of one plugin does not wait for, or count, a slice of another. | `agents/plugins/files/src/file_search_driver.hpp` (the atomic slot), `agents/plugins/certificates/src/certificates_plugin.cpp` (`with_walk_slot`), `agents/plugins/components/src/components_plugin.cpp` (`walk_slot`) |
| D9, invariant 6 | `components` answers in its own words: the first row of an answer is `status\|<action>`, a slice ends with a `coverage` row (and a `cursor` row while work remains), and the sweep status row carries `slice_end` as its cause, a walk a held slot refuses reads `walk_in_progress`, a `comp` row names no volume, and no framework closing status row ends the answer. A network mount attached after the run-start mount table was read is reached by the open and `fstat` of its directory before the device check refuses it (#8442); `files` has the same gap. | `agents/plugins/components/src/components_plugin.cpp`, `agents/plugins/components/src/component_scan.hpp`, `docs/adr/0028-agent-component-inventory-collection.md` (the "Not built" paragraph) |
| D6 | On Linux, `file_search` judges a mount by its filesystem type alone, so a removable volume or disk image whose type is on the allow-list is searched under a root of `/` or `*`. On macOS the kernel's removable and do-not-browse marks refuse such a volume; Windows takes only fixed drives. The word "fixed" of D6 is not met on Linux. | `agents/shared/file_search_volume_plan.hpp` (`build_plan`) |
| D5, invariant 4 | `filesystem` judges no device load before or during a walk. `certificates` `scan` takes one baselined device-load check (two readings about a second apart) ahead of any plan; it is not paced by the shared slice governor, and load is not judged again during the slice. | `agents/plugins/filesystem/src/filesystem_find_by_hash.hpp` (`walk_bounded`), `agents/plugins/certificates/src/certificates_plugin.cpp` (`run_slice_action`, `device_refuses_call`) |
| D5 | `file_search` and `components` each keep a slot of their own that admits one walk at a time on a device, and `certificates` keeps one slot per action (`discover`, `scan`, `walk` and `protocols`, agent-core's `action_slot.hpp`); a second call is answered busy (`components` answers `walk_in_progress`). `filesystem` has no such slot. No bound on walk slices running at once spans plugins: a slice of one plugin does not wait for, or count, a slice of another. | `agents/plugins/file_search/src/file_search_driver.hpp` (the atomic slot), `agents/plugins/certificates/src/certificates_plugin.cpp` (`run_walk`, `try_hold_action_slot`), `agents/plugins/components/src/components_plugin.cpp` (`walk_slot`) |
| D9, invariant 6 | `components` answers in its own words: the first row of an answer is `status\|<action>`, a slice ends with a `coverage` row (and a `cursor` row while work remains), and the sweep status row carries `slice_end` as its cause, a walk a held slot refuses reads `walk_in_progress`, a `comp` row names no volume, and no framework closing status row ends the answer. A network mount attached after the run-start mount table was read is reached by the open and `fstat` of its directory before the device check refuses it (#8442); `file_search` has the same gap. | `agents/plugins/components/src/components_plugin.cpp`, `agents/plugins/components/src/component_scan.hpp`, `docs/adr/0028-agent-component-inventory-collection.md` (the "Not built" paragraph) |
| D3, D4 | On a search on any OS, a volume past the plan cap of 64 is reported in `volumes_dropped` and reads `partial`, but the cursor carries only the trees it counted: the dropped volumes are not part of a resumed search's position, so no later slice reaches them (each later slice reads `partial`). | `agents/shared/file_search_volume_plan.hpp` (`kMaxVolumes`, `volumes_dropped`) |
| D10 | A job takes explicit `agent_ids` only: it has no group, scope or all-devices form. | `docs/user-manual/rest-api.md`, "File Search Jobs" |
| D10 | A device ends `capped` when a match does not fit the job's retained bound, and its search is not continued past that point. | `server/core/src/file_search_job_store.hpp` (`record_answer`, `kMaxMatchRows`) |
| D11 | A workflow step carries no parameters, so a step cannot supply the search's mandatory root and pattern. The one wired step dispatch returns a fixed-shape acknowledgment and does not correlate the agent's response, so a step is recorded as done from the dispatch and not from the answers of the devices. | `server/core/src/workflow_engine.cpp` (step parsing and step dispatch) |
| D11 | No page of the operator console starts or reads an estate job; the job is reached through the REST routes and the MCP tools. | `server/core/src/file_search_job_routes.cpp`, `server/core/src/mcp_file_search_job.cpp` |

## Alternatives considered

- **Each plugin keeps its own walk.** Rejected: it is the
  source of the differing answers. The rules for case, depth, coverage and device protection are written
  more than once, and every fix has to be made more than once.
- **Merge the plugins into one as the means of unifying the walk.** Rejected. Plugins differ in what they
  ask, what they read and in authority; the shared part is the walk, and the framework is the unification.
  Separately, every action on files is in one plugin, `files` (D13), because all answer questions about
  files; that is a decision about names and ownership, not the means.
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
- The `files` plugin's `search_dir` and `find_by_hash` walk on the framework, as `components` does; every
  action on files is offered by one plugin, `files` (D13).
- A cross-tree search action carries the dispatch gate (D7), wherever it is offered: a caller who is not an
  administrator needs an approval to run it, `search_dir` included. A
  one-level listing keeps its gate, and the component and certificate plugins keep their own gates and tiers.
- A reader meets the property of D8: a directory swapped for a link during the walk cannot redirect it. This
  ADR amends neither ADR-3008 nor ADR-3010. A change that moves a reader to a held-directory model amends
  ADR-3008 D3, D5 and D6 and ADR-3010 D10f, in its own pull request with its own `amends` field.
- The agent's daily inventory sync is a consumer of the component sweep. It keeps one useful inventory per
  cycle: the sync drives continuation, at most 8 slices and 6 minutes for one collection, and reads the
  shared `gap`, `gaps_dropped` and `coverage` rows instead of keeping completeness rules of its own. A pass
  still going at either bound, or whose next slice is refused, is reported partial.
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
   an empty complete answer, and a search of a container searches its overlay root filesystem as the
   device's root.
3. A busy device ends a slice early with its position intact, and the search resumes to the same answer.
4. A position cannot be replayed against a different question or root.
5. A directory replaced by a link during a walk does not redirect a read of a match.
6. A search of every volume from the server ends at an outcome for every device, including one that was
   busy, and says whether the stored matches were cut; a device with more matches than the retained page still ends
   at a coverage outcome.
7. A caller without the authority to choose the root of a cross-tree search is refused by every plugin that
   offers one.
8. The stored results of a cross-tree search action of `files` are ordinary rows: a caller holding
   `Response:Read` over the device reads them, and no other grant is asked.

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

The merging review of the pull request that added this ADR approved it with six medium and three low
findings, and each is adopted: every omission is accounted for, not named without bound (D3, invariant 1);
whether a one-level listing is in scope (D7); the per-operating-system name rule (D9); the shipped position
requirements (D4, invariant 3, D10); the status and the listed shipped exceptions (front matter, invariants,
Migration debt); the reader consequence, stated so that it amends neither ADR-3008 nor ADR-3010 (D8,
Consequences); admission across plugins (D5); the confirmation above a set device count as the sender's own
step beside the core-owned approval (D10); and a confirmation item for the restricted stored tier.

The owner then ruled on the open points on 2026-12-13: D7 governs cross-tree search only, with the reasons above; the
plugin names `files`, `components` and `certificates` (D13); the volume rule, with a macOS disk container as
one unit and the overlay root filesystem of a container searched (D6); the target set and the confirmation
above 100 devices (D10); and the retained page of matches, with coverage and retained-result completeness
reported apart (D10).

The owner ruled on 2026-12-15 that D7 is the dispatch gate alone: stored `files` results are ordinary rows, read
at `Response:Read`. The `certificates` rows keep the restricted read tier.
