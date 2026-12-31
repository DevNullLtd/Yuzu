# ADR-0082: Outbound pack store on PostgreSQL

- **Status:** Accepted (by merge of the PR that adds it, per `docs/agents/domain.md`, ADR Acceptance
  Convention; no further acceptance gate).
- **Date:** 2026-12-30
- **Authors:** jcass931 (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner. The decisions below were ruled on 2026-12-30.
- **Related:** ADR-0006/0007/0008 (substrate), ADR-0012 (store contract), ADR-0036 (errors are never
  an empty answer), ADR-0077 (connection store), ADR-0078 (request store); `docs/outbound-pack-format.md`,
  `docs/outbound-runbook.md`.

## Context

A request pack is a JSON file that is built into the server. The server parses and
checks every shipped pack at start, and the sender, the connection checks and the replay preview use
those parsed copies. Each stored request records the name, version and digest of the pack it was
made against, but no database holds a pack's bytes, or a version that no request used.

Later work (importing a pack, choosing a version for a connection) needs a record of every pack
version, with its exact bytes, that ordinary SQL cannot edit. This ADR adds the record and nothing
that reads it. It claims no control: the store is a record, not an integrity control (decision 4).

## Decision

1. **A new store, born on Postgres, authoritative.** `OutboundPackStore`, schema
   `outbound_pack_store`, version 1, two tables: `pack` (one row per stored version, with the exact
   bytes) and `definition` (one row per definition of a stored version: its id, its position, its
   effect and its guarantee class). It follows ADR-0012 and is opened after the shipped packs are
   loaded and before the connection store. The bytes stay the authority; `definition` lets a later
   reader list a version without parsing it.
2. **Recording at start.** For each shipped pack the server hands the store the file name and the
   exact bytes. The store parses them with the engine's one pack parser, so nothing that parser
   refuses is stored. In one transaction, one statement looks up the `shipped` row of that name and
   version and any row that holds the digest. It is one statement so that both answers come from one
   snapshot: with two, a row that another server commits between them would read as the same bytes
   under another entry. If a row of that name and version exists, it compares the stored bytes and digest with the server's. If only the digest exists, the
   result is a mismatch with no stored digest. If neither exists, it inserts the pack and its
   definitions, then looks up again the same way. So a start whose packs are all stored writes nothing, takes no
   row or insert lock and uses no identity value. Two servers that both find nothing both insert:
   the second waits for the first to commit, then reads the committed row and compares; if the
   first has not committed within the pool's 10 second lock timeout, the second start is refused. An insert that stored no row, when no
   row holds the version or the bytes, is a database fault and refuses the start (the sequence of
   `pack.id` is behind the stored ids). The file name and the server version are recorded with a new
   row only. Each pack that matches is logged at info level with its digest.
3. **The rules in the database.**
   - `pack` is unique on (`source`, `name`, `version`), so an imported pack never blocks a shipped
     pack of the same name and version. `digest` is unique across both sources, by decision: the
     same bytes cannot be stored twice. The bytes contain the name and version, so equal digests mean
     equal name and version, and the digest key only acts across sources. When import exists, an
     imported pack whose bytes a later release ships would hold the digest: the shipped row could
     not be stored, and every start would report a mismatch with no stored digest although the
     contents are identical. The change that adds import must handle that case, by a migration that
     makes the key per source together with a look-up by digest that reads `shipped` rows only, or in
     another way it justifies.
   - A CHECK ties `digest` to `content` (SHA-256 computed by PostgreSQL), and `content` is 1 to
     1,048,576 bytes.
   - `source` is `shipped` or `imported`. A CHECK makes `source = 'shipped'` exactly when
     `recorded_by` is empty. `version`, `pack_format` and `registry_version` are 1 or more.
     `recorded_at` is the database clock; no process clock value is bound into a statement.
   - `definition` has the key (`pack_id`, `definition_id`), is unique on (`pack_id`, `position`),
     and has a foreign key to `pack` with no cascade. `effect` and `guarantee_class` are limited by
     CHECKs to the closed lists of the engine.
   - Triggers refuse UPDATE, DELETE and TRUNCATE on both tables.
4. **True strength.** The triggers stop mistakes and ordinary SQL. They do not stop the database
   role that owns the tables, which can switch a trigger off or drop it, and the server writes no
   record when it does. No control is claimed from this store. The comparison at start covers the
   bytes and digest of the versions this server ships, and nothing else:
   - it does not compare the other columns (`pack_format`, `registry_version`, `source_ref`,
     `recorded_by`, `recorded_build`, `recorded_at`);
   - it does not look at a version this server does not ship;
   - it does not notice a removed row of a shipped version: the version is recorded again, with the
     new start's time and build.

   Definition rows are written once with their pack and are not compared at start. A definition row
   is derived data that the triggers also keep from being corrected, so a later change that adds a
   derived column cannot fill it by UPDATE unless its migration switches the trigger off. The change
   that adds import must take that cost into account.
5. **The structure is checked at every start.** The store is open only when the schema migrated and
   every table, column, key, CHECK and trigger is present, each trigger is in its ordinary state,
   and the two tables have no other trigger. A migration that fails, a part that is missing or
   changed, an added trigger, a failed statement or a pack the parser refuses refuses the whole
   server start, as for the other outbound stores. A read that fails is an error, never "not
   stored". The check reads the columns, then the keys and checks, then the triggers, and stops at
   the first kind that fails: the log names each part of that kind that is missing or altered, and
   each trigger that is found but not expected. A CHECK is known by its name, not its expression. The
   ordinary state of a trigger is `O`, which `ALTER TABLE ... ENABLE TRIGGER` restores.
6. **A stored pack with different contents does not refuse the start.** When the stored row for a
   shipped name and version holds other bytes than the server's copy, or the server's bytes are
   stored under another entry, the server logs an error that names the pack, the version, the
   server's digest and the stored digest (`none` when no shipped row has that name and version),
   counts it in the gauge `yuzu_server_outbound_stored_pack_mismatch`, and starts. Nothing reads the
   stored copy, so refusing would stop the whole server, and every other feature with it, to protect
   nothing. The sender, the connection checks and the replay preview use the server's copy. The
   sample alert `YuzuOutboundStoredPackMismatch` reads the gauge. A mismatch writes no audit row: the
   server takes no action on it and no person acts, the store claims no control, and its signals are
   the error log line, the gauge, and the sample alert if an operator loads it; how long the
   log is kept is the operator's choice. A later feature that sends from a stored version must
   check that version when it uses it, refuse a bad one, and decide whether that refusal is audited.
   The parser accepts registry versions 6, 7 and 8 (`kMinOutboundRegistryVersion` to
   `kOutboundRegistryVersion`), so it refuses a stored version that states a number outside that
   range, and raising the minimum refuses more of them. A later feature that parses a stored
   version must expect that, and an imported pack that states a refused number must be revised and
   stored as a new pack version.
7. **Provenance means "first recorded by this database".** `recorded_at` and `recorded_build` say
   when and by which build this database first stored the version. A version that this database
   does not hold is stored at the next start, with that start's time and build. For a shipped row
   `recorded_by` is empty and the row holds no personal data: a pack describes a vendor request
   shape and holds no host, credential or variable value.
8. **No removal path in this build.** There is no way to remove or replace a stored version
   through the server. The triggers refuse it, and the server has no code that tries; no procedure
   to remove a row is documented. Whether and how an imported pack may be removed is for the change
   that adds import. That change must also settle what an account name in `recorded_by` is (it is
   personal data) and how it is erased, before it writes one.
9. **Storage only.** There is no REST route, MCP tool, screen, import, activation or deletion, and
   nothing sends from the store. The store is shown as `outbound_pack_store` on `/health` and
   `/readyz` (open or not, latched at start); a content mismatch does not show there, it shows in
   the gauge.
10. **A digest list in the repository.** `tests/outbound_pack_digests.json` lists the name, version
    and SHA-256 of every `*.json` file under `content/packs/`, in any subfolder. A gate fails when a
    shipped pack is not listed or is listed with other bytes, when a name and version is listed
    twice, or when the list is malformed. In the CI job `docs-lint-changelog-docs` the gate also
    reads the list at the first parent of the merge commit the job checked out and fails when an
    entry there is changed or missing; the run prints how many entries it compared. So a pack whose
    bytes change needs a new version and a new entry, and an existing entry is never edited. An entry
    that the base does not list yet can be edited together with its pack; that shows in review.

## Consequences

- A database that has started this build holds every pack this build ships, except one that is
  reported as a mismatch. The first start adds
  the current ServiceNow table pack, version 3.
- A shipped pack whose bytes change under an existing version makes every database that holds the
  stored bytes report a mismatch at each start, until a build with a new version is installed. The
  stored row changes no send. The pack does: a request records the pack's digest when it is queued,
  and a request whose pack has another digest when it is about to be sent ends `dead` with `pack_changed`
  and is not sent. So installing a build that ships a pack with a new version also ends the requests
  still to be sent for that pack; let the requests of that pack finish first. The digest list gate
  exists to keep a changed pack from being shipped by accident.
- A start is refused when the pack store cannot migrate or be checked, or a pack cannot be recorded
  or read back. There is no switch to skip it. The runbook lists the lines and the safe repairs.
- The gauge is set once, when the server starts. It clears only on a start that finds no mismatch.
- The store adds no audit row: no person records a shipped pack, and a mismatch is not an action
  (decision 6).

## Alternatives considered

- **Refuse the start on a mismatch.** Rejected: nothing reads the stored copy, so the refusal
  protects nothing and a bad row would stop the whole server.
- **Store only the digest.** Rejected: later work needs the exact bytes to show and to send from.
- **Unique on name and version alone.** Rejected: an imported pack could then block a later release
  that ships the same name and version.
- **Digest unique per source.** Not chosen for this build: with no import path it changes nothing,
  and the import change decides it (decision 3).
- **Compare the definition rows at every start.** Rejected: the bytes are the authority, the
  definition rows only index them, and the comparison would repeat the parser's work.
- **Put the tables in a shared `outbound_store` schema.** Rejected: each outbound store has its own
  schema named after it, so each counts its own versions.
- **Make the tables append-only through grants alone.** Rejected as the only control: the
  application role owns the tables, so triggers and CHECKs are what stop its own mistakes. A
  separate role would be a deployment change this ADR does not make.
- **Insert first and compare after.** Rejected: it writes, takes a lock and uses an identity value at
  every start, so a held lock could refuse the start of a database that already holds every pack.
