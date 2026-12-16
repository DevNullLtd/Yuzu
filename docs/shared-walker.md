# The shared walker

How Yuzu searches the disks of a device: what you can ask, how to read the answer, and how the
framework behind it is built. Part A is the guide for people who run searches. Part B is the
architecture overview for people who change the code.

Decision record: [ADR-3013](adr/3013-shared-walker-framework.md). The plugin reference for the one
search that is fully on the framework is [file_search](../agents/plugins/file_search/README.md). This
page does not restate its numbers (budgets, load limits, caps); each section links to the page that owns
them.

**How to read this page.** Everything describes this build, with two exceptions. A paragraph that starts
`**Proposed (ADR-3013 Dn, not built):**` states a decision of the ADR that no code meets yet; the ADR's
Migration debt table lists the same gaps from the decision side. A paragraph that starts
`**Proposed (no ADR decision, not built):**` states a change that no code makes and the ADR does not decide.

# Part A. Using the walker

## 1. Which action answers which question

Four plugins look through a disk. Only `file_search` runs entirely on the shared walker; the other three
share parts of it and are listed in section 13.

| Question | Action | Who may run it | Where the stored rows are readable |
|---|---|---|---|
| Which files or directories have a name matching this pattern, under this root? | `file_search` `search` | An administrator, or anyone holding an approval | The restricted read tier (`Forensics:Read`) |
| Which files does this installed package own, and are they on disk? (Linux only) | `file_search` `package_files` | An administrator, or anyone holding an approval | The restricted read tier |
| Where is a directory or file named like this, within a fixed budget? | `filesystem` `search_dir` | Anyone with `FileRetrieval:Read` | The ordinary tier |
| Is there a file with this SHA-256 under this directory? | `filesystem` `find_by_hash` | An administrator, or anyone holding an approval | The ordinary tier |
| What is in this one directory? | `filesystem` `list_dir` | Anyone with `FileRetrieval:Read` | The ordinary tier |
| Which components are installed under the standard roots, or under one directory? | `components` `java`, `native`, `python`, `node` | Anyone with `Inventory` read | The ordinary tier |
| Which certificates and keystores are on the device? | `certificates` `discover` (stores), `scan` and `walk` (files) | `discover`: `Security` read; `scan` and `walk`: an administrator or an approval | The restricted read tier, every row |

`search` and `search_dir` ask a similar question of different engines, and they can disagree: `search_dir`
compares the bytes of a name on every operating system and has no resumable position, where `search`
follows the name rule of section 5.

**Proposed (ADR-3013 D13, not built):** the actions of `file_search` and `filesystem` are offered by one
plugin named `files`; `components` and `certificates` are named as they are. No alias is kept for a name
that goes.

## 2. Root, pattern and kinds

`search` takes a mandatory absolute `root`, a mandatory leaf-name `pattern` and an optional `kinds`
(`files`, the default, `directories` or `both`). The pattern is matched against each entry's own name, never
the whole path. The exact rules for each parameter, and the closed list of refusal tokens a bad request
answers with, are in the plugin's
[request table](../agents/plugins/file_search/README.md#the-request).

- A root is one directory on the local disks of one device. A search may cross several mounts below it;
  each searched mount is one unit.
- A search never follows a link, never enters a network mount or a pseudo-filesystem, and never opens a
  cloud placeholder it would have to recall. What it skips is named in the answer (section 5).
- Roots on Windows are a drive path, a volume GUID path or the label spelling the rows carry (`/C:/dir`,
  `/Volume{guid}/dir`); section 9 shows how the paths in the rows map back to them.
- The root `*` alone is every eligible local volume of the device, at most 64 per search. It is not a path on any OS: on Linux and
  macOS it plans exactly as `/`, and on Windows every volume the system lists is its own unit, discovered
  inside one 10 second budget. A container's overlay root, the volumes of one macOS container, the
  macOS data volume and a snapshot follow the volume plan's rules in the
  [file_search README](../agents/plugins/file_search/README.md#what-is-searched-and-what-is-not).

## 3. Version and product filters

Adding `version` or `product` keeps only the name matches whose own executable header declares the version
or product asked for. This is the one place a search reads a file: one bounded read of the header of each
name match, and no byte of it is returned or hashed. Each kept match is followed by a `version` row, and
every row ends `signature=not_checked`: a declared value is what the file says about itself, not a verified
fact.

- `version` takes an operator and one to five dot-separated numbers; `=` compares the components given.
- `product` is Windows only. A value with no wildcard is exact equality after ASCII case folding. With a
  wildcard it is a glob over the declared product name, folded the same way: `*` is any run of characters
  and `?` any one character, with at most four `*`, at most 128 bytes and no control byte. A name that
  matches nothing still answers `ok` (#10280). A declared product name over 256 bytes cannot be judged
  and is a `version_unreadable` gap, never a miss.
- A file whose header could not be judged is never silently dropped: it is a `version_unreadable` gap and the
  answer is partial.

The grammar, what each executable format declares and the full list of unjudgeable cases are in
[The version and product filters](../agents/plugins/file_search/README.md#the-version-and-product-filters).

## 4. One call is one slice

A call does a bounded amount of work and stops. If the walk did not finish, the answer carries a `cursor`
row; repeat the same call with that token as `cursor` until a slice answers without one.

- A cursor is valid only for the same root, pattern, kinds and filters, and only in the agent process that
  issued it. A token the agent did not issue, or one from before an agent restart, answers `bad_cursor`
  before anything is read; start the search again without it.
- A `busy` answer means the device was too loaded to start. It searched nothing and does not end the search:
  repeat the same call later.
- A slice that fails without a cursor is retried with the previous cursor, a bounded number of times by the
  caller. After an agent restart no earlier cursor works.
- A plan of more than 64 volumes reports the rest in `volumes_dropped` and reads `partial`; the cursor carries only the volumes the plan kept, so a resumed search never reaches a dropped volume, and every later slice reads `partial`.
- The search is not a snapshot. An entry created behind the resume point between two slices can be missed
  without a gap (section 5, `consistency`).

The runbook for each answer is in the plugin's
[how it works](../agents/plugins/file_search/README.md#how-it-works).

## 5. Reading the answer

Every answer ends with exactly one `search` row. An answer without one was cut short; read it as unknown,
never as an empty result.

| Word | Where | Meaning |
|---|---|---|
| `complete` | `volume` row | That mount's walk finished. A gap inside it shows in the `gap` rows and on the `coverage` row, so read those before treating the mount as fully searched |
| `complete` | `coverage` row | Everything under the root was searched: no gap, no dropped gap, no mount left unsearched and no cursor to continue from |
| `partial` | `volume` and `coverage` rows | Something was not searched or the call stopped early; the `gap` rows and the reason say what |
| `not_searched` | `volume` row | A mount that was refused, with its reason (for example a network mount, a filesystem type not on the allow-list, or a disk beneath a network mount) |
| `gap` | row | One path that could not be read or searched, with its cause |
| `gaps_dropped` | row | How many gaps were left out of the answer after the list of named gaps was full |
| `consistency` | `coverage` row | `single_pass` when the search finished in one slice, `not_a_snapshot` otherwise |

Three rules for a reader, human or automated:

1. **"Not found" is only said inside complete coverage.** A `partial` or `not_searched` answer is not a
   negative. A `complete` answer over more than one slice says the traversal found nothing, not that the
   file did not exist at one instant.
2. **Every omission is accounted for.** A gap is named up to a bound and counted beyond it, so a long list
   of `gap` rows is followed by `gaps_dropped`. An answer that named or counted any omission is partial.
3. **A name is compared by the rule of the operating system the agent runs on**: byte for byte on Linux,
   normalised and case-folded on macOS whatever the volume's own rule, upper-cased on Windows. The `search`
   row names the rule that ran.

**Names and paths are encoded in every column, on every operating system.** A name or path is written with a
`%XX` escape (two upper-case hex digits) for `%`, `|`, a backslash, byte 127, every byte below 32, and every
byte that is not part of well-formed UTF-8. A `/` is never escaped. So a column never holds the row
delimiter, and a reader recovers the exact name by decoding every escape exactly once before it uses the name
(`%25` is one percent sign, and `%2541` is the three characters `%41`). Decode each name one time and no more:
a second pass changes a name that legitimately contains `%`.

The full row grammars are under
[Outputs](../agents/plugins/file_search/README.md#outputs) in the plugin reference.

## 6. Device load checks

Before and while a slice runs, the agent judges how busy the device is: processor, disk response, memory
pressure and battery. A busy device slows the walk, then ends the slice early with its position intact, or
refuses to start it. There is no parameter or setting that skips the check, so a device that stays busy is
not searched until it is not.

As an operator you see this in three places: a `busy` answer with reason `device_busy`, a slice that ends
early with `partial` and `device_busy` and a cursor to continue, and the `load_busy` and `load_unchecked`
sets on the `coverage` row. Limits and per-OS differences are under
[Device load checks](../agents/plugins/file_search/README.md#device-load-checks); the numbers are not
restated here because they are defaults pending load testing.

## 7. Searching many devices

A job runs one `search` on each of a named list of devices, in slices, as the account that created it, and
goes on across scheduler turns until every device has settled or the job's window ends it. The server keeps
each device's position, restarts a device's search once if the device refuses its position, and records each
device's outcome.

| Surface | Create | Read state | Read results | Cancel |
|---|---|---|---|---|
| REST | `POST /api/v1/file-search/jobs` | `GET /api/v1/file-search/jobs/{id}` | `GET /api/v1/file-search/jobs/{id}/results` | `POST /api/v1/file-search/jobs/{id}/cancel` |
| MCP | `create_file_search_job` | `get_file_search_job` | `get_file_search_job_results` | `cancel_file_search_job` |

- **Trial.** A job of up to five devices starts running; a larger one first runs on five devices as a trial.
- **Confirmation.** A job over 100 distinct devices needs `confirm: true` on the create request, once.
- **Root.** A job's root is a search's root: an absolute path, or `*` for the eligible local volumes of each device, at most 64 of them: a volume past the cap, or one that cannot be placed in the plan, is counted and makes the verdict partial, without a row of its own.
- **Approval.** An administrator's job starts at once. Anyone else makes two requests: the first returns an
  `approval_id`, a different person approves it, and the second spends it. One approval covers the job's
  slices for the cover window stated in the REST reference.
- **Results.** The creator reads its own job and an administrator any job. Reading the matches needs the
  global `Forensics:Read` grant on every call, and a page read is audited.
- **Reading the verdict.** Job status `complete` means every device settled, not that every device
  answered. Read each device's `state` and `coverage` before treating a complete job as a full answer.
- **A device ending `capped`.** The job keeps a small, fixed page of matches per device. A device whose
  matches do not fit ends `capped` and its search is not continued; `row_capped` says so on the page.

Every field, reason token, limit and audit row is in the REST reference under
[File Search Jobs](user-manual/rest-api.md#file-search-jobs), and each MCP tool's gates are in
[mcp.md](user-manual/mcp.md).

**Proposed (ADR-3013 D10, not built):** a job's target set may come from a scope, a group or all
devices. A device's search continues past the retained page and the answer reports coverage and the
completeness of the retained matches as two separate facts.

## 8. From YAML

The definition `crossplatform.file_search.search`
([content/definitions/file_search.yaml](../content/definitions/file_search.yaml)) runs the same search with
parameters through `POST /api/v1/instructions/{id}/execute`, with `root` and `pattern` as its parameters.

A workflow step carries no parameters in this build: the workflow parser reads a step's instruction, label,
condition, loop source, failure rule and retry settings and nothing else, so a step cannot supply the
search's mandatory `root` and `pattern`. A step's status is read when the command is dispatched, not from the
typed result the agent returns (#10284). Saving a definition from YAML has known defects that can let a
required parameter go unenforced (#10277, #10278, #10279).

**Proposed (ADR-3013 D11, not built):** a workflow step carries the search's parameters and reads its
outcome from the typed result.

## 9. Windows paths in rows

On Windows a row names a path in the volume-label form, not as Windows opens it: `/C:/Program Files/x` for a
drive and `/Volume{guid}/dir` for a volume GUID path. The drive letter is upper-cased and the GUID
lower-cased. To open the file a row names, convert the label in four ordered steps. The conversion is the
one the plugin itself applies to a label
(`agents/plugins/file_search/src/file_search_win_rules.hpp`, `split_label` and `volume_root_path`).

1. **Split.** Split the label at `/`. The first piece is the volume; the rest are the path components.
2. **Make the root.** A drive `C:` becomes `C:\`. A volume GUID `Volume{guid}` becomes `\\?\Volume{guid}\`.
   The GUID case is **not** "drop the leading slash": that would give a relative path.
3. **Decode each component, once.** Turn every `%XX` into its byte, per section 5. Do not decode only `%5C`
   and do not decode twice. Decode each component on its own, before you join.
4. **Join.** Join the decoded components with `\` after the root. A backslash that came from `%5C` is part of
   one name, not a separator. This page makes no claim about which Windows tools accept such a name.

Two worked examples (`{guid}` stands for a real volume GUID):

| Label in a row | Native path |
|---|---|
| `/C:/Program Files/100%25/a.txt` | `C:\Program Files\100%\a.txt` |
| `/Volume{guid}/dir/a.txt` | `\\?\Volume{guid}\dir\a.txt` |

In the first, `100%25` decodes once to `100%`. In the second, step 2 supplies the whole `\\?\Volume{guid}\`
prefix.

**Proposed (no ADR decision, not built):** a separate native-path field on each row, so no reader converts a
label by hand.

## 10. Who may run it and who may read the results

Launching and reading are separate decisions. The launch gate is in the table of section 1: for a search
across a tree it is an administrator or an approval, and an approval, once spent, covers the later slices of
that one search for a bounded window. Reading what a search stored needs the global `Forensics:Read` grant, so
a person who launched a search under an approval but does not hold it cannot read the rows.

The decision behind this is [ADR-3013 D7](adr/3013-shared-walker-framework.md): the same gate and the same
stored tier for every action that searches across a tree from a caller-chosen root. A one-level listing, the
component and certificate actions and fixed sweeps are outside it, each for the reason the ADR gives. Today
`search_dir` has no gate and its stored rows are in the ordinary tier; that is Migration debt in the ADR.

# Part B. Architecture

## 11. Layers

The framework is layered so that most of it can be tested without a disk. The layer names are the ADR's.

```
  Surfaces     console, REST, MCP, workflow definition
               server/core/src/file_search_job_routes.cpp, mcp_file_search_job.cpp,
               instruction execute routes
      |
  Server job   target set, slice dispatch, outcomes, retention
               server/core/src/file_search_job_{api,rules,store,runner}.*
      |        one slice per call, a position to continue
  Plugin       the question and the rows for a match
               agents/plugins/file_search/src/
      |
  Walker       order, bounds, load checks, coverage, position
               agents/shared/fs_walk.hpp, agents/shared/file_search_*.hpp
      |
  OS leg       safe directory listing, volume identity, held handles, bounded OS reads
               agents/shared/fs_walk_{posix,win}.hpp, agents/core/src/
```

Three properties hold the layers together:

- **The walker is pure.** It does no I/O of its own: every directory listing and clock read comes through a
  seam, so its rules are tested over an in-memory tree. The OS legs fill the seam for Linux, macOS and
  Windows.
- **A walk is planned before it starts.** The plan fixes the volumes and their order, and a position names its
  place in that plan, which is how a continuation is refused when the question changed.
- **The server job is the only place a search spans devices.** An agent never talks to another agent.

## 12. The pieces

| Piece | What it owns | File |
|---|---|---|
| Ordered walk (`walk_ordered`) | Sorted depth-first traversal, per-slice bounds, resume from a position, gaps for what it could not list | `agents/shared/fs_walk.hpp` |
| OS legs | Safe directory listing and entry facts on POSIX and on Windows; the directory pass a slice's stop cut, kept for the next slice; on POSIX an opt-in device pin (`only_device`) that refuses a directory on another device before any name of it is read | `agents/shared/fs_walk_posix.hpp`, `agents/shared/fs_walk_win.hpp` |
| Kept walk leg (`KeptLeg`) | The one leg a plugin keeps between its dispatches: reused for the same plan inside an idle limit, destroyed before a new one is built, dropped at shutdown | `agents/shared/fs_walk_kept.hpp` |
| Volume plan (`build_plan`) | Which mounts a search covers, the allow-list, and why a mount is refused | `agents/shared/file_search_volume_plan.hpp` |
| Slice governor (`SliceGovernor`) | Pacing inside a slice and the stop decisions | `agents/shared/file_search_governor.hpp` |
| Load limits and tracker (`LoadLimits`, `LoadTracker`) | The four device-load signals, their hysteresis, and how many busy readings end a slice | `agents/shared/file_search_load.hpp` |
| Cursor and position | The resumable position and the token that carries it | `agents/shared/file_search_cursor.hpp`, `agents/shared/file_search_position.hpp` |
| Coverage | Volumes, gaps, the bound on named gaps, the verdict | `agents/shared/file_search_coverage.hpp` |
| Query | The validated request a position is bound to | `agents/shared/file_search_query.hpp` |
| Names | The reversible name encoding and the match row | `agents/shared/file_search_names.hpp` |
| Bounded agent-core reads (ADR-3008) | Device load, executable-header version, NTFS file records, handle-relative opens | `agents/core/src/device_load_read.cpp`, `binary_version_read.cpp`, `win_ntfs_enum.cpp`, `confined_fs_*.cpp` |
| Server job | Target set, slice dispatch, device outcomes, retained matches, the four routes and four tools | `server/core/src/file_search_job_*.{hpp,cpp}`, `server/core/src/mcp_file_search_job.*` |

A leg that is built once and called for several slices keeps the one directory pass the slice's stop cut, in the leg and
not in the position, and continues it at the next name when the next call names the same directory, opened identity and
floor; a call for a directory above it leaves it (a resumed walk lists each directory above the one it resumes in),
and any other call drops it. While it is kept its stream or handle is open, so the directory cannot be unmounted
(POSIX) or renamed (Windows). `certificates` `walk` keeps its leg between slices through `KeptLeg` and releases it on a
plan change, after five minutes unused (the next walk call finds it expired), when a pass ends refused or failed, and at
shutdown. A page a kept pass serves may be as old as the pass.

## 13. Consumers in this build

| Plugin | Takes from the framework | Carries itself |
|---|---|---|
| `file_search` | All of it: ordered walk, plan, governor, load checks, cursor, coverage, names | The question (a name, with optional version and product filters) and the shape of its rows |
| `certificates` | `scan` and `walk` list directories through the ordered walk; `walk` plans volumes with the shared plan and paces on the shared governor and load tracker | Its own cursor and stages, its user-directory rule, no operator-chosen root, and a link seen on Linux or macOS is not counted |
| `filesystem` | Nothing of the walk | Its own `walk_bounded` behind `search_dir` and `find_by_hash` |
| `components` | The ordered walk, the slice governor and load tracker, the cursor's position, the sealed token and the coverage rows | Its four kinds' per-entry rules and readers, its operator root, and its `cc1` cursor, which binds the position to the plan hash and carries each kind's state across slices |

## 14. Shipped and proposed, side by side

The same facts as the ADR's Migration debt table, read by decision.

| ADR decision | This build | Proposed |
|---|---|---|
| D3 Every answer states what it covered | `file_search` states coverage and names gaps up to a bound, counting the rest. `certificates` gives a reason on the source for a directory it could not list, and names no path. `filesystem` reports with words of its own. `components` states `gap`, `gaps_dropped` and `coverage` rows. | Every plugin uses the framework's coverage statement. |
| D4 A call is one slice | `file_search` and `certificates` slice with a sealed, authenticated cursor. `components` slices with a sealed `cc1` cursor over the framework's position. `filesystem` has no resumable position. | Every walk is resumable. |
| D5 The walk protects the device | Load checks run in `file_search` and in `certificates` `walk`; `certificates` `scan` takes one load reading before its first stage, and `filesystem` takes none; `components` reads the load before each slice and paces on the shared governor. `file_search`, `certificates` `walk` and `components` each keep a per-device slot of their own; `filesystem` has none. | One bound on walk slices at once on a device, shared across plugins. |
| D7 Choosing where to look | `search`, `package_files`, `find_by_hash`, `scan` and `walk` need an administrator or an approval. `search_dir` has no gate and its stored rows are in the ordinary tier. | One gate and the restricted tier for every cross-tree search action. |
| D8 The walk lists; reading is separate | The header read of `file_search` re-opens each name match by its path from the root, one open per directory level. `find_by_hash` opens by path. | A held-directory model where the walk can offer one, under ADR-3008 and ADR-3010 in their own change. |
| D9 One vocabulary | `file_search` compares names by the per-OS rule and states it in its `search` row. The other plugins compare in their own way. | Every consumer reports the same kinds of fact in the same way. |
| D10 A walk across the estate | A job over an explicit list of devices; a device ends `capped` at the retained bound. | A target set from a scope, a group or all devices; the search continues past the retained page. |
| D11 Every surface reaches the same walk | REST, MCP and the YAML definition start and read the search. No console page starts or reads an estate job. A workflow step carries no parameters and is recorded from the dispatch acknowledgment, not from the devices' answers. | The console reaches the job. A step carries parameters and reads the typed outcome. |
| D13 Consumers move wholesale | `file_search` is wholly on the framework; `certificates` partly; `components` is on it; `filesystem` is not. | Every plugin that walks does so on the framework alone, under the names `files`, `components` and `certificates`. |

## 15. Rules for a new consumer

A plugin that walks a disk uses the framework and adds only its question and its reading. The eight
[standing invariants](adr/3013-shared-walker-framework.md#standing-invariants) are the checklist, and the
[Migration debt](adr/3013-shared-walker-framework.md#migration-debt) table lists the walks no new caller may
use. A change that touches one of those invariants is a change to the ADR first.

## 16. Where the code and tests are

- Walker and shared pieces: `agents/shared/fs_walk*.hpp`, `agents/shared/file_search_*.hpp`.
- The plugin: `agents/plugins/file_search/` (README, `src/`).
- Bounded reads: `agents/core/src/` and `agents/core/include/yuzu/agent/`.
- Server job: `server/core/src/file_search_job_*`, `server/core/src/mcp_file_search_job.*`.
- Agent tests: `tests/unit/test_file_search_*.cpp`, `tests/unit/test_certificates_walk.cpp`,
  `tests/unit/test_confined_fs_walk.cpp`, and the fixtures `tests/unit/fs_walk_fixture_tree.hpp` and
  `tests/unit/file_search_test_support.hpp`.
- Server tests: `tests/unit/server/test_file_search_job_*.cpp`, `tests/unit/server/test_mcp_file_search_job.cpp`.
- Source and tier tripwires: `tests/test_file_search_source_tripwire.py`, `tests/test_file_search_read_tier_tripwire.py`.
