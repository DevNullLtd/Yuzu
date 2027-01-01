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
   The parser accepts registry versions 6 and 7 (`kMinOutboundRegistryVersion` to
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

## Update, 2026-12-31: the stored packs can be read, and the start check reads trigger columns, key triggers and defaults

**Decisions this update changes.** Decision 9 (storage only), decision 8 (no removal path: the runbook documents
one removal, of definition rows that have no pack, in its foreign-key repair, and no procedure removes a stored
version), the statement in the Context that this ADR adds nothing that reads the record, and the statements in
decision 6 and in the alternatives that nothing reads the stored copy are changed as written below. The stored
versions can be read over REST and MCP; nothing sends from the store, and decision 6's reasoning holds with
"sends" in place of "reads". This update is dated, and the text above stays as it was ruled.

**Reads.** A securable type, `OutboundPack`, has one operation in use, `Read`. It is seeded to
`Administrator` only and `OutboundPack:Read` is in the authorization topology floor, so with RBAC off the
reads need an administrator session. A service-scoped token is refused. Three REST routes and two MCP tools
read the store:

| REST | MCP | Answer |
|---|---|---|
| `GET /api/v1/outbound/packs` | `list_outbound_packs` | the stored versions, newest first, at most 1000, with the total |
| `GET /api/v1/outbound/packs/{id}` | `get_outbound_pack` | one version with its definitions |
| `GET /api/v1/outbound/packs/{id}/content` | none | the exact stored bytes, as an attachment |

A read changes nothing and sends nothing. Both surfaces build their answers from the same two reads of
`OutboundPackStore` and the same view functions (`outbound_pack_admin.hpp`), so they show the same fields
except the three below.

- **REST shows every field.** MCP leaves out three kinds of text that a person outside this server may have
  written: the account in `recorded_by`, the `source_ref`, and the request path of each definition. The MCP
  answer names what it left out (`omitted_fields`) so that a reader does not take the absence for an empty
  value. This server records only shipped packs, so `recorded_by` is empty on every row it writes.
- **The content route has no MCP twin.** The bytes are a file of up to 1 MiB that carries text the pack's
  author wrote, and MCP answers with structured results, not downloads. It is an exception recorded in the
  ADR-1005 ledger (#10490, revisit 2027-03-31), with ADR-owner acceptance pending.
- **A version that cannot be read as a pack is shown, not hidden.** When the pack parser refuses the stored
  bytes, the answer is `200` with `readable` false, the parser's fault and the definition rows as stored. A
  version that states a registry version below the lowest one that the server accepts reads that way
  (`registry_version_too_old`), as decision 6 says a reader of stored versions must expect; none of its name, version,
  pack format, registry version or definition rows is compared then. When the bytes do not match the stored digest, or the pack parses and
  its name, version, pack format or registry version differ from the stored columns, or its definitions differ
  from the stored definition rows (count, order, id, effect or class), or a row, in the list or in one version, has a
  value this store never writes, the answer is `damaged`: `500` on REST, an internal error on MCP, with no retry hint on either. A
  fault of the server's own parser is not a property of the bytes and is answered as an unavailable store. A store
  that cannot answer is `503` with a retry hint on REST and an internal error with `retry_after_ms` on MCP. A read
  does not answer with a partial or empty list in place of an error it detects (ADR-0036); what the checks do not
  detect is listed in the runbook ([what no read check
  shows](../outbound-runbook.md#a-stored-pack-reads-as-damaged)), and an answer that is not an error is not proof that a
  row is unaltered. `recorded_at` and `recorded_build` say when and by which build this database first recorded
  the version, not when it first shipped. The list shows the digest column as stored and does not compare it with the
  bytes.
- **Audit.** A successful read writes no audit row on REST, as the connection reads write none; a caller
  refused `OutboundPack:Read` gets the usual `auth.permission_required` row. An MCP read writes the usual
  `mcp.<tool>` row. A read shows no
  credential, no variable value and no personal data of a shipped pack. The change that adds import decides the
  read audit on REST, at the time it settles the account name and its erasure (decision 8), because an imported row
  holds an account name and author text that the content route returns. That change reviews
  `OutboundPack:Write` and `OutboundPack:Delete` as authority that is held and unused: the seed gives `Administrator` all five operations
  of the type, and only `Read` is used.
- **Failures are in the log.** The reads have no degrade counter, unlike the connection and request stores. A
  failed or damaged read writes an error line to the server log (`OutboundPackStore:` or `Outbound packs:`): it
  holds the pack id where one version is concerned (a connection or statement failure can have none), the column
  name for a row with a value this store never writes, and both digests for bytes that do not match their digest,
  and never the bytes or any text of a row. Those lines are the signal. A REST failure counts in the HTTP 5xx
  rate; an MCP failure is a JSON-RPC error that is not a 5xx, so it is in no 5xx count and writes a `failure` row of the audit log
  (`mcp.<tool>`).
- **Operators can look up definition names.** The definitions of a version give the pack name and the
  definition id that a connection's allowed list takes (#10490). The stored list is every version this database
  holds, and the start log line `OutboundPackStore: pack <name> version <n> recorded|already recorded, digest <hex>`
  names the version and digest the running server ships.

Decision 9's remaining limits: nothing imports, activates or removes a stored version, and the sender,
the connection checks and the replay preview use the packs in the server.

**The start check** (decision 5; issue #11281) reads these parts of the tables, with the others that decision 5
lists. The store is open only when:

1. no guard trigger is limited to some columns: a trigger that fires only on `UPDATE OF <columns>` would let
   an update of any other column pass;
2. the four internal triggers that the database made for the foreign key of `definition`, which run the database's
   own functions, are present and in their ordinary state: with them switched off, a definition row could be
   written for a pack that does not exist. One of the four that is replaced by a trigger of the same name that
   runs a function of another schema leaves its expected row missing and is refused. The check reads only the key
   triggers whose function is the database's own (`pg_catalog`): an extra trigger on the key that runs another
   function is not seen while the four are present;
3. `pack.id` is an identity column of the `always` kind, `recorded_at` has the default `now()`, and every
   other column has neither an identity nor a default.

A start that finds any of these changed is refused, with the log lines that the runbook lists. The check
does not stop the database role that owns the tables, which can alter a table, switch a trigger off and put
it back between two starts; the check runs at start and no more often. Decision 4's statement of true
strength covers these checks as it covers the others. The repair of a switched-off foreign-key trigger is the table
owner's, in one transaction (the runbook), and needs no superuser.

## Update, 2027-01-01: an administrator can import a pack

**Decisions this update changes.** Decision 9 (storage only: an import route exists; there is no
activation and no removal, and nothing sends from the store), decision 3 (the open question of an imported pack whose
bytes a release ships), decision 4 (the cost of derived columns), decision 8 (the account name and its erasure, and removal of an imported version),
the sentence in the update of 2026-12-31 on looking up definition names, which holds for a shipped pack only,
the statement in that update that this server records only shipped packs, so that `recorded_by` is empty
on every row it writes (an imported row holds the importing account's name), and the statement in that update that the
change that adds import decides the read audit and reviews `OutboundPack:Write`. The text above is the record of its own
dates; this update names each statement it changes.

**Import.** `POST /api/v1/outbound/packs?sha256=<64 hex>&origin=<text>` takes the pack file as the raw body (no MCP tool:
no MCP tool imports, and the ADR-1005 ledger records it). The server checks, in this order and before it stores a byte:
the size (256 KiB), the form of `sha256` and `origin`, the SHA-256 of the body against `sha256`, the engine's one pack
parser, and the name. Imports take turns in two places. One server runs one import at a time: a second import waits up to 4
seconds for its turn, holds no database connection while it waits, and is then answered `store_unavailable`. One
advisory lock makes the servers of one database take turns, and a wait for it ends after 3 seconds with the same
answer. The store then looks up the version in one transaction, refuses a clash or the limit of 200 imported
versions, stores the row and its definition rows, reads them back and commits. The same bytes sent again answer the
stored row (`already_stored`), so a lost answer is safe to repeat. The same name and version with other bytes is
refused and never overwritten. The store's schema is version 1: the import adds no migration. The answer
`store_unavailable` means that this request stored nothing; if an earlier request with the same file had no clear
answer, that one may have stored it, so the caller sends the same file again. An `outbound.pack.import` audit row
`attempted` is written before the store is touched (no row, no write), then a row for the result.

**Decision 3, answered by a name rule.** The name of an imported pack must start with `custom_`, and no shipped pack's
name may (the digest gate in the repository refuses one). The name is inside the bytes, so an imported pack and a
shipped pack can never hold the same digest: the unique key on `digest` is the only key on it, with no per-source key and no migration.
A release can never ship a name that an imported pack holds, so a connection that allows a pack by its name can never
end up running an imported pack. A copy of a shipped pack must be renamed.

**Decision 4, the cost of definition rows.** The import adds no derived column, so that cost does not arise. An
imported version has no copy in the server to compare with: a read checks its bytes against the
stored digest, and it does not notice a change that the owner of the tables makes to both.

**Decision 8, the account name.** For an imported row `recorded_by` holds the account name of the administrator who
imported it, so that the record outlives the audit row, which expires. The name is personal data. It is erased by a
database administrator, on the table owner's role, by one `UPDATE` in a transaction that switches the row guard
off and on again; the runbook gives it, following the access-review redaction procedure, and says what it does not
change and that database backups keep a copy. The statement was tried on PostgreSQL 18 on a throwaway database: the
update ran, both triggers were back on, and a later update was refused; the server's start check after it was not
tried. Yuzu writes no audit row for the erasure, so the operator keeps a change record. No route removes an
imported version and none is written: the limit of 200 bounds the growth, and the runbook says what to do when an
imported file holds a secret (change it at the vendor). Nothing in the product removes an imported version or raises
the limit: once 200 are stored, every further new version answers `pack_limit` on that database (a file that is already stored still answers `already_stored`). `GET /api/v1/outbound/packs`
shows how many are stored: count the entries whose `source` is `imported` (exact while `truncated` is false; `total`
counts shipped versions too). When an import adds a pack and 160 or more imported versions are stored, the server
writes one WARN line to its log that says how many of the 200 are stored. A removal, or a higher limit, is not decided
here.

**Read audit.** A successful read of the stored packs writes no audit row on REST, as for the connection reads: the
reads need `OutboundPack:Read`, held by `Administrator` only and in the authorization topology floor, so the readers
of an imported row's account name, origin text and bytes are administrators. A refused read writes the usual
`auth.permission_required` row. The MCP reads write their usual `mcp.<tool>` row and leave out the account name, the
origin text and the request paths.

**`OutboundPack:Write`: held authority, and a real administrator.** `Write` is used by the import only.
Holding it is not enough: the import also needs the shared administrator decision that the certificate revocation
sources use, which admits an active local account that holds `Administrator` directly and, while RBAC is on,
an active OIDC account with the same direct grant. It is asked after the permission
and again after the file's checks, before the `attempted` row and the store step. An administrator who is demoted
after the second read, while the `attempted` row is written and the import waits for its turn, a connection or the lock, which can take several seconds, is not
seen, and the pack is stored under that account. A custom role that holds `Write` is refused. So is an administrator
who holds the role only through a group or a temporary elevation, and so is a SAML session.
A service-scoped token and an MCP-tier token are refused before the permission is asked, and an engine principal is
refused by the step-up stage before the handler runs (its row is `mfa.step_up.required`). The route is a `kRequired`
MFA step-up row, and an administrator's own API token passes that step as on every such route, so a program that holds
such a token can import. One person is enough only because nothing can use the pack: a change that lets a stored pack
be used has to decide again whether one person, a second person or the approval flow is needed, and has to change
together the repository check that keeps stored packs out of the definition catalogue and the routed-concern row that says so. `Delete` is held by
`Administrator` and is used by nothing.

**What "imported" means.** The parser checks the shape of the file, and the digest shows that it arrived as sent.
Neither shows who wrote it or that what it declares is true: which fields leave Yuzu, what counts as delivered, whether a
write is safe to repeat and which variables are personal are the file's statements. Every list and version answer, on
REST and MCP, carries `source_note`, which says `imported, not checked by Yuzu` for an imported pack; the content
download has no such field. The bytes are stored for good, a secret in a file is not found by any scan, and backups
keep them. The `origin` text is kept for good too (`source_ref`), is shown to every REST reader and is copied into the audit
rows, so it holds no secret and no personal name.

**Nothing uses an imported pack.** The catalogue that the sender, the connection checks, the connection allowed lists
and the replay preview use is built from the packs that ship with the server, and the import does not add to it. The
start comparison does not look at an imported version. An imported pack is never overwritten, never has a shipped
name, and is used by nothing that sends. No connection accepts a `custom_` definition id.

**No import counter.** The import adds no metric of its own. The caller sees every answer at once, the audit rows are the record
(an `attempted` row with no result row is an unknown outcome), and a store fault writes an ERROR line to the log with
the digest of the file and none of its bytes. A counter and an alert are not decided here.
