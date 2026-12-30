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

A request pack is a JSON file that the server ships inside the program. The server parses and
checks every shipped pack at start, and the sender, the connection checks and the replay preview use
those parsed copies. No database holds a pack, so a database has no record of which pack versions
and which exact bytes the server it belongs to has ever shipped.

Later work (importing a pack, choosing a version for a connection) needs a record of every pack
version, with its exact bytes, that cannot be edited. This ADR adds the record and nothing that
reads it.

## Decision

1. **A new store, born on Postgres.** `OutboundPackStore`, schema `outbound_pack_store`, version 1,
   two tables: `pack` (one row per stored version, with the exact bytes) and `definition` (one row
   per definition of a stored version: its id, its position, its effect and its guarantee class).
   It follows ADR-0012 and is opened after the shipped packs are loaded and before the connection
   store. The bytes stay the authority; `definition` lets a later reader list a version without
   parsing it.
2. **Recording at start.** For each shipped pack the server hands the store the file name and the
   exact bytes. The store parses them with the engine's one pack parser, so nothing that parser
   refuses is stored. If no `shipped` row of that name and version exists, it inserts the pack and
   its definitions in one transaction. Either way it then reads the row back and compares the
   stored bytes and digest with the program's. Two servers starting at once need no lock: one adds
   the row, the other waits for it and compares. The file name and the server version are recorded
   with a new row only.
3. **The rules in the database.**
   - `pack` is unique on (`source`, `name`, `version`), and `digest` is unique. A later import
     therefore cannot collide with a shipped pack of the same name and version, while the same bytes
     cannot be stored twice.
   - A CHECK ties `digest` to `content` (SHA-256 computed by PostgreSQL), and `content` is 1 to
     1,048,576 bytes.
   - `source` is `shipped` or `imported`. A CHECK makes `source = 'shipped'` exactly when
     `recorded_by` is empty. `version`, `pack_format` and
     `registry_version` are 1 or more. `recorded_at` is the
     database clock; no process clock value is bound into a statement.
   - `definition` has the key (`pack_id`, `definition_id`), is unique on (`pack_id`, `position`),
     and has a foreign key to `pack` with no cascade. `effect` and `guarantee_class` are limited by
     CHECKs to the closed lists of the engine.
   - Triggers refuse UPDATE, DELETE and TRUNCATE on both tables.
4. **True strength of the triggers.** They stop mistakes and ordinary SQL. They do not stop the
   database role that owns the tables, which can switch a trigger off or drop it. For a shipped pack
   the comparison at start still catches a changed row. For a definition row nothing does:
   definition rows are written once with their pack and are not compared at start.
5. **The structure is checked at every start.** The store is open only when the schema migrated and
   every table, column, key, CHECK and trigger is present and switched on. A migration that fails,
   a missing or disabled part, a failed statement or a pack the parser refuses refuses the whole
   server start, as for every other store. A read that fails is an error, never "not stored".
6. **A stored pack with different contents does not refuse the start.** When the stored row for a
   shipped name and version holds other bytes than the program's copy, or the program's bytes are
   stored under another entry, the server logs an error that names the pack, the version, the
   program's digest and the stored digest (`none` when no shipped row has that name and version),
   counts it in the gauge `yuzu_server_outbound_stored_pack_mismatch`, and starts. Nothing reads the
   stored copy, so refusing would stop the whole server, and every other feature with it, to protect
   nothing. The sender, the connection checks and the replay preview use the program's copy. The
   alert `YuzuOutboundStoredPackMismatch` fires on the gauge. A later feature that sends from a
   stored version must check that version when it uses it and refuse a bad one.
7. **Provenance means "first recorded by this database".** `recorded_at` and `recorded_build` say
   when and by which build this database first stored the version. A database restored from a
   backup that lacks a version stores it at the next start, with that start's time and build.
8. **No removal path in this build.** There is no way to remove or replace a stored version
   through the server. The triggers refuse it, and the server has no code that tries. Whether and
   how an imported pack may be removed is for the change that adds import.
9. **Storage only.** There is no REST route, MCP tool, screen, import, activation or deletion, and
   nothing sends from the store. The store is shown as `outbound_pack_store` on `/health` and
   `/readyz` (open or not, latched at start); a content mismatch does not show there, it shows in
   the gauge.
10. **A digest list in the repository.** `tests/outbound_pack_digests.json` lists the name, version
    and SHA-256 of every file under `content/packs/`. A gate fails when a shipped pack is not listed
    or is listed with other bytes, when a name and version is listed twice, or when the list is
    malformed. In CI the gate also reads the list at the base branch and fails when an entry there
    is changed or missing. So a pack whose bytes change needs a new version and a new entry, and an
    existing entry is never edited. A person can still edit the list in the same change as the pack;
    that shows in review.

## Consequences

- Every database that starts this build holds the shipped packs it has seen. The first start adds
  the current ServiceNow table pack, version 3.
- A shipped pack whose bytes change under an existing version makes every database that recorded the
  old bytes report a mismatch at each start, until a build with a new version is installed or the
  database is replaced. Sends are not affected. The digest list gate exists to keep this from being
  shipped by accident.
- A start is refused when the pack store cannot migrate or be checked, or a pack cannot be recorded
  or read back. There is no switch to skip it.
- The gauge is set once, when the server starts. It clears only on a start that finds no mismatch.
- The store adds no audit row: no person records a shipped pack. The error log line is the record
  of a mismatch.

## Alternatives considered

- **Refuse the start on a mismatch.** Rejected: nothing reads the stored copy yet, so the refusal
  protects nothing and a bad row would stop the whole server.
- **Store only the digest.** Rejected: later work needs the exact bytes to show and to send from.
- **Unique on name and version alone.** Rejected: an imported pack could then block a later release
  that ships the same name and version.
- **Compare the definition rows at every start.** Rejected: the bytes are the authority, the
  definition rows only index them, and the comparison would repeat the parser's work.
- **Put the tables in a shared `outbound_store` schema.** Rejected: each outbound store has its own
  schema named after it, so each counts its own versions.
- **Make the tables append-only through grants alone.** Rejected as the only control: the
  application role owns the tables, so triggers and CHECKs are what stop its own mistakes. A
  separate role would be a deployment change this ADR does not make.
