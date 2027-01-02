# Postgres store playbook — adding (or migrating) a server store

This is the step-by-step recipe for putting a store into the server's PostgreSQL substrate.
It is the *how*; the *why* lives in the ADRs — **read these first**:

| ADR | What it fixes |
|---|---|
| [0006](adr/0006-server-postgresql-substrate.md) | Postgres is the server substrate; **every** server store migrates (2026-06-22 Update) — none stays SQLite. Agent stays SQLite. |
| [0007](adr/0007-server-single-backend-no-sqlite-fallback.md) | Single backend, **fail closed** — no SQLite fallback. |
| [0008](adr/0008-postgres-substrate-architecture.md) | libpq + in-house RAII, one shared `PgPool`, schema-per-store, `PgMigrationRunner`; **schema naming**, non-transactional-migration rule, thin helper (2026-06-22 Update). |
| [0009](adr/0009-per-store-first-boot-backfill-cutover.md) | How a store cuts over from legacy SQLite — **fresh-start-by-default since the 2026-08-25 amendment**, and hard-cutover since the 2026-09-04 Update: `migrate_from_sqlite()` is retired for all 19 stores that ever had one (#3623 PR A/B/AuditStore), none remaining. |
| [0010](adr/0010-secrets-at-rest-envelope-encryption.md) | Secret-bearing stores use `SecretCodec`, never plain columns. |
| [0012](adr/0012-server-postgres-store-contract.md) | The author-facing **contract**: failure posture, lease discipline, cross-store seam. |

The substrate code is `server/core/src/pg/`: `pg_raii.hpp` (`PgConn`/`PgResult`/`PgTxn`),
`pg_pool.{hpp,cpp}` (`PgPool`, `Lease`, `with_txn`, `Observer`), `pg_migration_runner.{hpp,cpp}`,
`pg_exec.hpp` (`exec_params`). `offline_endpoint_store.{hpp,cpp}` is the reference store.

---

## Decisions you must make up front

1. **Posture** (ADR-0012 §1) — is the store **authoritative** (the DB is the source of truth;
   a runtime error is *surfaced*, never a silent empty result) or **durability-on-top**
   (an in-memory layer is authoritative; a DB blip returns empty/`false` and degrades only
   durability)? Most stores are authoritative. State it in the header comment and the per-store
   ADR.
2. **Schema name** (ADR-0008 Update) — `snake_case(FullClassName)`, the `Store` suffix
   **included**: `WidgetStore` → `widget_store`, `ApiTokenStore` → `api_token_store`. Acronyms
   are one word (`RbacStore` → `rbac_store`); do not give a store class an all-caps acronym.
3. **Secrets?** (ADR-0010) — if any column holds secret material, it is verify-only hash or
   `SecretCodec` envelope-encrypted blob, never plaintext. `api_token`/`ca`/`scim_store` are
   hash-/key_ref-only; `webhooks`, `offload_targets`, `runtime_config` are queued as
   codec-requiring. **`auth` (`auth_db.{hpp,cpp}`) shipped as `SecretCodec`'s first production
   consumer (2026-07-16)** — read it as the worked example. Its actual construction order is
   the opposite of a naive "`init()` before the store opens" reading: `SecretCodec` is
   *constructed* first, but `AuthDB`'s own constructor is what **registers**
   `mfa_totp_secret` as a secret column (schema+table+column+PK-column tuple), and
   `SecretCodec::init(conn)` runs **after** that — `init()` verifies/generates the KEK-wrapped
   DEK for whatever is registered at that point.

   **Instance model — one `SecretCodec` per consuming store, not a shared/fleet-wide
   instance.** `server.cpp`'s construction order is `FileKeyProvider → SecretCodec
   (`auth_secret_codec_`, ctor only) → AuthDB (ctor registers `mfa_totp_secret`) →
   SecretCodec::init() → ScimStore`. `ScimStore` is constructed *after* but takes **no
   `SecretCodec` reference** — it has no secret columns (SCIM tokens stay verify-only hashes),
   so it is never a registrant. A new store with its own secret column(s) should give itself
   its **own** `SecretCodec` instance and follow the same three-step shape end-to-end: construct
   the codec → your store's constructor registers its column(s) → your store's own `init()`
   call runs immediately after (register-before-init, scoped to that one store). Sharing a
   single codec instance across multiple stores is possible in principle, but it requires
   sequencing *every* registrant's construction ahead of one deferred `init()` call — don't
   reach for it without a specific reason; the per-store model is the one this ADR/playbook
   actually prescribes and the one `AuthDB` demonstrates. See ADR-0010's "Instance model" note
   for the full rationale.

   **Five lessons from `WebhookStore` (ADR-0057, `SecretCodec`'s second production consumer)
   for `OffloadTargetStore`/`RuntimeConfigStore` — only the second still applies as written
   under ADR-0009's 2026-08-25 fresh-start-by-default amendment (see the Backfill bullet
   above): those two stores skip `migrate_from_sqlite()` by default, so the first lesson
   below — WebhookStore's backfill-fingerprint design — is not a template to copy unless you
   land in that bullet's documented-exception case. Kept here, not deleted, because it's still
   the right answer IF that exception applies. The third, fourth, and fifth are checklist
   items every new secret-bearing store MUST do, added after `RuntimeConfigStore`'s own
   migration (ADR-0060) shipped without them and an external adversarial review caught all
   three on PR #3632, after the identical pattern had already been correctly followed once
   for `WebhookStore` — a demonstrated, not hypothetical, 1-of-2 miss rate on these steps when
   they live only in sibling source rather than in this checklist:**
   - **(Only if you build a backfill under the documented-exception case.) A backfill
     idempotency fingerprint over a secret-bearing legacy table must hash only a has-secret
     bit, never the plaintext or a hash of it.** A stored hash of the secret would be a
     SQL-insider brute-force oracle against every legacy signing secret; ADR-0057's fingerprint
     deliberately excludes the secret bytes entirely from what gets hashed for fingerprint-set
     idempotency, while the per-row IDENTITY/LIFECYCLE conflict rule (unaffected by this) still
     protects the row itself.
   - **A secret-bearing store's `KeyProvider`/`SecretCodec` reset in `stop()` must run only
     AFTER that store's own delivery/worker-pool drain completes** — not at the shared top of
     the teardown block alongside every other store's reset. `WebhookStore`'s first fix-round
     attempt got this wrong (the codec reset ran before the delivery-pool drain, silently
     dropping in-flight decrypt-failure audit events during shutdown); the corrected ordering is
     `server.cpp`'s webhook teardown block. Copy that block's *shape*, not necessarily its
     literal position — a store with no worker-pool/background-delivery surface may not need
     this reordering at all.
   - **Enroll your new `SecretCodec` instance in `server.cpp`'s `kek_enrolled_codecs()`.** Every
     KEK rotate/rewrap/status route iterates this list; a codec missing from it silently never
     gets re-wrapped on rotation while `/kek/status` reports `rotation_complete: true` — the
     secret becomes permanently undecryptable once the pre-rotation KEK version is later
     retired, and the same list also drives the `yuzu_server_secret_decrypt_failures_total`
     metrics export loop, so an omission is invisible on that signal too. One line, appended
     next to the existing entries, matching `webhook_secret_codec_`'s. `RuntimeConfigStore`'s
     initial migration missed this; only an external adversarial review caught it (PR #3632).
   - **If your store retains a legacy SQLite file post-migration (backfilled OR warn-only),
     force it — and any `-wal`/`-shm`/`-journal` sidecar — to 0600 (POSIX-only) BEFORE the
     first open, every time you touch it, not just once.** ADR-0010 §Consequences (a): a file
     you're about to read that may hold a plaintext secret column needs this regardless of
     whether you then backfill from it or only detect-and-warn over it. An unclean pre-migration
     shutdown can leave pre-checkpoint plaintext sitting in a sidecar the main file's own
     hardening never touches — `-wal`/`-shm` under `journal_mode=WAL`, `-journal` under the
     rollback-journal default. **Call `legacy_sqlite_probe::harden_legacy_file_0600` (this
     header, above) — do not hand-roll this.** `webhook_store.cpp`'s own inline
     `migrate_from_sqlite_impl` block this helper was originally extracted from (PR #3563) no
     longer exists — it was retired along with the rest of that function (#3623) — so
     `harden_legacy_file_0600` is the ONLY current reference implementation, not a copy target
     alongside it. For a warn-only store with no secret material, `runtime_config_store.cpp`'s
     `warn_if_legacy_data_present` remains a valid model for the detection half only; its own
     0600-hardening block is NOT yet consolidated onto the shared helper (tracked: #3959) and
     should not be copied for NEW code — call `harden_legacy_file_0600` instead.
     `RuntimeConfigStore`'s initial migration missed the warn-only variant of this; same PR
     #3632 catch.
   - **Never sanitize a secret value before encrypting it.** `sanitize_pg_text()` (or any
     TEXT-column sanitizer) exists to make free-text safe for a PostgreSQL TEXT column; your
     secret's ciphertext column is BYTEA, so there is no storage reason to touch the plaintext's
     bytes at all before sealing them — doing so silently corrupts an embedded NUL byte or
     invalid-UTF-8 sequence in the credential, which then reports `set()` success while storing
     the wrong value. Encrypt the raw value; sanitize only the non-secret metadata fields
     (`updated_by`, free-text labels) that actually land in a TEXT column. `RuntimeConfigStore`'s
     initial migration got this backwards on its secret-key path; same PR #3632 catch.
4. **Authoritative reads must be type-distinguishable (2026-07-25 program policy, ADR-0036).**
   On an **authoritative** store, every read whose result can feed a grant/target/enforce/skip
   decision MUST make a runtime DB error TYPE-DISTINGUISHABLE from "no rows" at the call site —
   `std::expected<T, YourStoreError>` (an `unexpected` for the DB-error case), or
   `std::optional<Container>` where `nullopt` means "degraded, could not read" and an
   empty container means "read fine, genuinely nothing here". **Logging the error is never a
   substitute** — the caller still sees the same empty/false value either way. The store exposes
   the typed channel unconditionally; the *caller* then applies the reviewer test: **"if this
   value were silently empty/false, could any downstream branch grant / target / enforce / skip
   / invert (`NOT`) / report success? If yes, treat a DB error as fail-closed (abort the
   operation / return 503) — never as an empty result."** Pure render/telemetry callers (a
   dashboard preview, a metrics gauge) may legitimately render degraded with the error in hand —
   they don't feed a decision. The concrete motivating bug (`ResultSetStore::member_set_owned`,
   ADR-0036): a `NOT from_result_set:<id>` scope resolves a missing preload entry to "no match",
   and `NOT` inverts "no match" to "matches every agent" — so a transient Postgres blip that used
   to come back as a silently-empty membership set turned into a fleet-wide command-dispatch
   fail-open, not a theoretical one. Reads whose failure mode is deny-or-benign (a sidebar list
   comes back empty, a lineage breadcrumb trail is short) may defer widening to a follow-up — but
   say so explicitly in the PR/issue, don't just leave it unstated.

---

## Recipe — a new (greenfield) store

1. **Header** declares the substrate contract (copy `offline_endpoint_store.hpp`): the store
   holds a `pg::PgPool&` (not a `sqlite3*`), runs its migration at construction on a pinned
   lease, schema-qualifies every runtime statement, and uses `RETURNING` for mutate-and-return.
   State the posture in the doc comment.

2. **Migrations** — a `static const std::vector<pg::PgMigration>` of `{version, sql}`. DDL is
   **unqualified** (the runner sets `search_path` to your schema for the migration txn). One
   schema per store; `CREATE TABLE foo (...)` lands in your schema. See the
   non-transactional-migration rule below before adding an index to a table that will be large.

3. **Construct** — acquire a lease, run
   `PgMigrationRunner::run(lease.get(), "<schema>", migrations())`, release the lease, set
   `open_`; `is_open()` is false if the lease was empty or the migration failed.
   **Correction (2026-08-28): the "thin helper" (`open_with_migrations`) this step used to name
   does not exist anywhere in the tree.** Every shipped store hand-rolls this exact
   acquire/run/release sequence instead — `runtime_config_store.cpp`'s own doc comment records
   this directly ("the playbook names this sequence 'the `open_with_migrations` helper', but no
   such helper exists anywhere in the tree; every store … hand-rolls this exact acquire/run/
   release sequence"). `offload_target_store.cpp` (construction block) is a clean current example
   to copy; `offline_endpoint_store.cpp`, `auth_db.cpp`, `plugin_config_store.cpp`, and
   `tag_store.cpp` are others. Hand-roll it — don't go looking for a helper that isn't there.

4. **Runtime statements** schema-qualify the table (`SELECT ... FROM widget_store.widgets`) —
   pooled connections carry **no** per-store `search_path`. Bind parameters with
   `pg::exec_params` (`$1..$N`); never string-concat SQL. Mutate-and-return uses `RETURNING`
   (the #1033-banning idiom), never `sqlite3_changes()`.
   `pg::exec_params` refuses a bound text parameter that contains an embedded NUL byte (a failed
   result, SQLSTATE 22021, statement not executed) instead of letting libpq cut it at the NUL, so a
   store that accepts free text still validates or sanitizes first, and treats that failed result as
   an error, never as "not found" or "not denied". Where the caller logs the Postgres error, a
   refusal shows up as the store's query-error reason plus the text "parameter $N contains a NUL
   byte".

5. **Lease discipline** (ADR-0012 §2): every runtime acquire is **bounded**
   (`try_acquire_for(deadline)`) — pick the deadline from posture (hot-path fail-soft: short,
   e.g. 250 ms; user-facing authoritative: longer, e.g. 2 s). Unbounded `acquire()` is
   construction-only. Never hold a lease across network/disk/external work. Never call another
   store while holding a lease (one lease per logical operation). Your chosen deadline is a
   ceiling, not a guarantee of how long a saturated pool will hold you: `try_acquire_for` itself
   clamps the wait once it observes the pool already saturated at entry (`Options::
   saturated_fast_fail`, ADR-0012's 2026-09-20 Update), so a caller arriving after saturation has
   its calling thread (often an httplib worker for a REST route, but any caller of a bounded
   acquire) freed quickly rather than pinned for your deadline's full length.

   *Caching an authoritative read?* Do not invent the rules — **ADR-0012 §4** ("Read caching on
   an authoritative store") encodes the five that this seam demands: positive-only, invalidate
   synchronously on your own writes under a generation guard, report provenance, never serve a
   fresh authorization decision from cache, and bound every map on its own insert path.
   `EnginePrincipalStore`'s liveness cache (#2367) is the worked example.

   *Degrade log level* (gov consistency-auditor, adversarial review 2026-08-28): a lease-timeout/
   query-failure log line's level follows the SAME path-hotness judgment as the acquire deadline
   above, not a per-store arbitrary pick — `spdlog::debug` for a heartbeat-adjacent best-effort path
   the caller retries every cycle regardless (`OfflineEndpointStore`'s upsert), `spdlog::error` where
   the caller has no retry of its own and an operator needs to know (`UpdateRegistry`'s admin-driven
   writes). State the choice's rationale in the store's own file, since the two shapes read
   identically from the log line alone. **Judge per METHOD, not per store** — `UpdateRegistry` itself
   keeps all five methods at `error` uniformly (a coarser split than ideal: `latest_for` feeds the
   agent-driven, heartbeat-retried `CheckForUpdate`/`DownloadUpdate` path and could plausibly justify
   `debug` by this same rationale, while `list_packages` is genuinely admin-driven like the writes) —
   don't cite `UpdateRegistry` as a worked example of the per-method split, only of the store-vs-store
   one (docs-writer finding, adversarial review 2026-08-28). Pair every degrade log with a
   `yuzu_server_<store>_{read,write}_degrade_total{reason}` counter (`InstructionStore`'s #1675
   convention) — the log level decides operator noise, the counter is what an alert keys on, and a
   store needs the counter regardless of which log level it picks.

6. **Wire into `server.cpp`** via the construction helper, after the `PgPool` probe and inside
   the `if (pg_pool_ && !startup_failed_)` guard. A Postgres store that cannot open is a **fatal
   startup error** — the helper flips `startup_failed_` on `!is_open()`. Member-declare the
   store so it destructs *before* the pool (declaration order governs destruction order; the
   pool resets last in `stop()`).

7. **Tests** use `PostgresTestDb` + `YUZU_REQUIRE_PG_DB(var)` (behind `YUZU_TEST_ENABLE_PG`,
   server suite only). Skip-vs-fail contract: env unset → skip cleanly; env set but broken →
   fail. Local: `docker run -d -e POSTGRES_USER=yuzu -e POSTGRES_PASSWORD=yuzu -e
   POSTGRES_DB=yuzu -p 5433:5432 postgres:18` then
   `export YUZU_TEST_POSTGRES_DSN=postgresql://yuzu:yuzu@localhost:5433/yuzu`.

   **Store-behaviour tests must use the pre-migrated template variant** — declare a
   `PgTestTemplate` per file whose setup constructs the store(s) under test (files needing the
   exact same store set may share a template key — the registry builds each key once, and every
   additional setup attaching to the key is replay-verified against a fresh scratch database —
   a structurally divergent setup, additive OR subset, fails its tests loudly instead of
   inheriting the wrong template), and open each test with `YUZU_REQUIRE_PG_DB_TPL(var, tpl)`: the ephemeral database is then cloned
   (`CREATE DATABASE … TEMPLATE`) with every migration already applied, instead of re-running
   the store's migration DDL per test — per-test migrations were the dominant, worst-scaling
   cost of the `[pg]` set on the contended Windows runners (2026-07-12 server-suite timeout).
   Keep plain `YUZU_REQUIRE_PG_DB` only for tests that exercise fresh/empty-database or
   pg-substrate behaviour itself (pg_pool/pg_raii/pg_hardening need no migrations, so a
   template buys them nothing). Full contract: the `PgTestTemplate` doc comment in
   `tests/unit/test_helpers.hpp`.

   **Migration-in-substance tests use `YUZU_REQUIRE_PG_MIGRATION_DB(var)` instead**
   (#2354, #3443) — a real from-scratch migrate, `!is_open()`-on-migration-failure,
   backfill/upgrade, or drift-detection test genuinely needs to run the migration DDL
   itself (a `PgTestTemplate` clone would hide the exact behaviour under test), but paying
   that cost is Windows-specific EXEC_BACKEND overhead the same coverage on Linux already
   proves. The macro is a drop-in `YUZU_REQUIRE_PG_DB` replacement — SKIPs on Windows by
   default (fail-closed; `YUZU_TEST_PG_MIGRATION_DDL=1` forces it back on locally), runs
   unconditionally everywhere else. A new store's own migration test belongs on this macro,
   not plain `YUZU_REQUIRE_PG_DB` — using the plain macro re-adds the per-test Windows DDL
   cost this mechanism exists to remove, one store at a time. Contract: the doc comment
   immediately above `YUZU_REQUIRE_PG_MIGRATION_DB`'s definition in
   `tests/unit/test_helpers.hpp`.

   High-volume store-behaviour files may instead keep one template clone and pool for the
   file, then completely reset its rows with `TRUNCATE … RESTART IDENTITY CASCADE` before
   each case. The fixture owns the pool in `std::optional<PgPool>` and passes a non-throwing
   reset callback to `PostgresTestDb::keep_until_run_end()`; the Catch2 run-end listener
   drains that pool before dropping the clone while libpq is still alive. Use this only when
   the reset names every mutable table and no state escapes through a lease or background
   thread. Tests that alter DDL or `public.schema_meta`, retain session/advisory-lock state,
   or otherwise cannot be restored by `TRUNCATE` remain on their own per-test clone. Filtered
   and randomized runs must pass, and the lifecycle regression in
   `test_pg_template_cleanup.cpp` must continue to prove drain-before-drop ordering.

8. **`meson.build`** — add the new `.cpp` to the server target (and the test). `libpq_dep` is
   already gated on `build_server`.

9. **Docs** — per-store ADR (schema + posture + secrets), user-manual touch if operator-facing,
   and tick the store off `docs/postgres-migration-ladder.md` (greenfield stores are added to
   the ladder as "born-on-Pg, no backfill").

## Extra steps when migrating an existing SQLite store

- **Backfill — fresh-start-by-default (ADR-0009, amended 2026-08-25): do NOT build
  `migrate_from_sqlite()` for a new migration unless you have a specific, documented reason to.**
  No production fleet has ever run a pre-Postgres build of any Yuzu store, so the original
  "mandatory for config/reference and audit" default assumed real legacy data that has never
  existed — skip the legacy-file *copy* entirely, the same unconditional way `ResponseStore`
  already does (no flag, no `migrate_from_sqlite()`, no legacy-file read). **Log a one-time
  fresh-start line at construction** — `OffloadTargetStore` is now the model to copy
  (`offload_target_store.cpp`: `"<Store> initialized (schema {}) — fresh start, no legacy
  backfill"`); `ResponseStore` predates this convention and only logs its generic "initialized"
  line, so don't copy `ResponseStore` for this specific detail. **New requirement, not inherited
  from that precedent: for a store holding real operator-authored config or secrets (this bites
  hardest for the two Wave 3 stores below), skip the data copy but do NOT skip detection** — check
  whether the legacy file exists and is non-empty, and if so `spdlog::warn` a row/key count
  before proceeding fresh-started, so an environment where the "no production fleet" premise
  turns out to be locally wrong gets a loud signal instead of the silent loss `ResponseStore`'s
  actual (undetected) behavior would otherwise reproduce for stateful config. **Prefer the
  shared `legacy_sqlite_probe::warn_if_legacy_rows`
  (`server/core/src/legacy_sqlite_probe.hpp`, introduced by ADR-0061) over hand-rolling this
  check** — it generalizes `RuntimeConfigStore::warn_if_legacy_data_present`'s single-table logic
  to an arbitrary table list. **A secret-bearing store additionally calls the same header's
  `harden_legacy_file_0600` FIRST** (0600 on the legacy file plus its `-wal`/`-shm`/`-journal` sidecars, via
  a single `open()`+`fstat()`+`fchmod()` on one fd — no path re-resolution between check and
  chmod, closing a symlink-TOCTOU gap two adversarial-review rounds found in an earlier revision;
  #3623/WebhookStore is the first consumer). Do NOT model a new secret-bearing store's hardening
  on `RuntimeConfigStore`'s own hand-rolled block any more — it still chmods by re-resolved
  *path* (`std::filesystem::permissions()`), which carries that same unfixed TOCTOU shape
  (tracked separately; not yet ported onto the shared helper). This default
  holds only while "no production fleet" stays true — if a real external deployment exists or
  is committed to before your store migrates, re-derive whether backfill is actually needed for
  THIS store in its own per-store ADR; don't cite this bullet as blanket cover once the premise
  has changed. (Historical note: the original mandatory-backfill mechanism this bullet used to
  describe — a one-time, idempotent `migrate_from_sqlite()` running at startup, before serving,
  failing closed on any error — is what every store that built one built UNTIL ADR-0009's
  hard-cutover Update (2026-09-04, #3623) withdrew it fleet-wide, including AuditStore's
  previously-permanent exception. No store on this ladder has a `migrate_from_sqlite()` today —
  see the ADR-0040-round-3 discussion further below for the retirement history. See ADR-0009's
  2026-09-04 hard-cutover Update, not the earlier 2026-08-25 amendment, for the rationale.)
- **Secret columns transform, never copy** (ADR-0010): applies only if you DO build a backfill
  under the documented-exception case above — a backfill that touches secret material
  encrypts/hashes on the way in, a plain column copy of a secret is forbidden. For the
  skip-by-default case, this bullet doesn't apply (there's no column copy to transform); see the
  detect-and-warn requirement above instead for that case's own obligation on secret-bearing
  legacy files.
- **Rollback window** — applies only if you DO build a backfill under the documented-exception
  case above; **historical, no live target today** (see below): retain the legacy `<name>.db`
  for exactly one release, then remove it. Backfill opens it read-only; a wired subject/device
  erasure path must delete that identity from the rollback copy so rollback cannot resurrect
  erased data. The upgrade-test (`scripts/test/test-upgrade-stack.sh` — the assertions live in the
  script, not in `docker-compose.upgrade-test.yml`) used to assert config/reference/audit data
  survives previous-release-SQLite → new-release-Postgres. ADR-0009's hard-cutover Update
  (2026-09-04, #3623) retired every remaining backfill on this ladder, AuditStore's included, so
  there is currently no store this requirement applies to — the last stale assertion of this
  shape was removed from the harness in #3997. This was already superseded for the skip-by-default
  case (ADR-0009's earlier 2026-08-25 amendment) for the same reason: there is no transition to
  assert when nothing is copied across. If a future store's own per-store ADR reintroduces a
  documented-exception backfill, its upgrade-test assertion belongs here again.
- **Port the transaction owner**: `SqliteTxn`/`SqliteStmt` → `pool.with_txn` (multi-statement
  invariants) or a single autocommit statement (single-statement mutate-and-return).
- **Local source absence never creates terminal migration state on its own** (ADR-0040 round 3,
  Sol's diagnosis, #2697). A process that finds no legacy SQLite file at its configured path
  cannot distinguish "this is a genuine fresh install" from "this replica just doesn't hold the
  file — a sibling does." Marking a migration COMPLETE from that observation alone is silently
  unsound: it forecloses the real migration for whichever host does hold the file, and no
  amount of guarding on the sourceless side closes the gap, because the sourceless process is
  telling the truth about what IT knows, not about the fleet. The fix has two parts, and the
  first alone is insufficient: (1) restrict *which* callers may declare "no source, nothing to
  migrate" — a one-shot CLI is never trusted to, only a full boot; (2) **on the HOLDER side**, a
  process that finds the completion marker already set but still holds its own legacy file must
  not trust that marker blindly — verify the file's content was actually what got migrated
  (`AuditStore` does this by fingerprint: a durable hash-shaped value written in the SAME
  transaction as the completion marker, re-derived from the file and compared at every later
  boot that still finds it) and refuse to serve on a mismatch, rather than silently reporting
  success over a trail nobody streamed. `ManagementGroupStore` and `ResultSetStore` shared the
  first-generation `if (!legacy_exists) → mark complete` shape this closes; porting the
  holder-side check to them was tracked but is now moot — both stores' `migrate_from_sqlite()`
  has since been retired entirely (`ResultSetStore` in #3898, `ManagementGroupStore` in #3623),
  so there is no backfill left to port the check into. `RbacStore` independently discovered and
  fixed the identical shape (#2703, git-blamed to its original migration commit, not caught by
  that migration's own governance pass or two rounds of external review — only surfaced by a
  wider-scope adversarial review), right-sized for a small, non-resumable, single-transaction
  legacy dataset rather than `AuditStore`'s larger resumable-streaming one — but `RbacStore`'s
  own `migrate_from_sqlite()` has since been retired (#3623), so that implementation is no
  longer live code; find it via `git log`/the PR history if you need the worked example, but do
  not expect to find it in `rbac_store.cpp` today. `AuditStore::stamp_complete` — the last
  backfill-marker implementation on this ladder, retired 2026-09-04 (#3623, ADR-0009's
  hard-cutover Update withdrew the permanent exception AuditStore held) — is no longer live
  code either; no store on this ladder has a `migrate_from_sqlite()` today. **Trap a future
  port hits if it works from this paragraph's prose instead of the actual code:**
  `stamp_complete` had two exemptions this description doesn't spell out, and `RbacStore`'s own
  first port missed both when it was live — (1) a **sourceless** writer losing the trust-anchor
  race is NOT an error (it has no evidence worth protecting, so whichever writer's `"sourceless"`
  value won is fine); (2) a **real** writer's content that fingerprints as having nothing to
  protect (an empty/schema-less local file) should trust the marker rather than refuse. Find the
  reference code via `git log`/the PR history (`git show 8992b5274:server/core/src/audit_store.cpp`
  is the pre-retirement `origin/dev` HEAD) and diff your port against it line by line — not this
  summary — if a future store ever needs this shape again.
- **Long-lived migration branches accumulate test-file drift against the pre-migration API —
  budget for it on every `dev`-merge, not just the first.** Any test file that constructs the
  store via its old constructor fails to compile once the branch merges current `origin/dev` —
  whether that file already existed and gained new cases in `dev` while the migration branch was
  in flight, or is brand new, added by an unrelated, already-merged PR that forked before the
  migration branch did. The CI merge-ref build fails on all platforms either way; this is not a
  defect in the migrating branch's own work, and it recurred twice within `AuditStore`'s own
  migration (#2697): once against an existing file gaining cases in `dev`, once against a
  brand-new file from an unrelated already-merged PR. The fix is always the same mechanical
  shape: migrate the test's construction to `PgTestTemplate`/`PgPool` following an established
  Harness in the same directory, reconcile any call site relying on the old return type (the
  previous bullet's decision on authoritative-read typing), give the migrated fixture its own
  explicit `if (pg_admin_dsn_env() == nullptr) SKIP(...)` guard if it has no earlier-constructed
  PG member to inherit one from (copying a Harness's SKIP-via-earlier-member shape onto a
  fixture that lacks that earlier member silently turns "skip locally" into "hard-fail
  locally"), and tag `[pg]` on exactly the `TEST_CASE`s whose bodies construct the migrated
  fixture — verified per case, never blanket-applied to the file. A branch expected to outlive a
  single `dev`-sync cycle should re-sync frequently: a smaller delta is easier to triage for
  which changed test file touches the store's old constructor.

## Registry-backed tables (a migration must not be generated from a live table)

Some stores drive their tables from a compile-time registry (the device-CI section registry
`kDeviceCiSections` in `device_ci_kinds.hpp`, one child table per kind). The registry is the
right source for the RUNTIME (ingest and read both iterate it). It is the wrong source for a
MIGRATION, because the runner skips a version it has already recorded: a migration generated
from the registry changes what a FRESH database gets and nothing about a deployed one (#7164).

- **A migration is a literal.** `kMigrationV2Sql` in `device_inventory_store.cpp` is the checked-in
  text of what v2 creates, marked FROZEN. Never edit it, and never rebuild it from the registry.
  (A migration that has not shipped in a release tag may be frozen as it stands; one that has
  shipped may not be edited at all.)
- **A new table-backed kind ships its own migration** (the next free version) that creates its
  table, in the same change that adds the registry entry.
- **A column change ships a migration that ALTERs the table AND sets `row_count` and
  `content_digest` to NULL for that kind** (or bumps `kSectionDigestPrefix`), because the stored
  digest binds `n_fields`, the section name and the cell order. Append new columns to the END of
  the registry list and ADD them by migration: a migration appends the column at the end of the
  table, and the schema test compares column order.
- **Two guards enforce it**, and both fail when the registry moves without a migration: the
  schema test in `test_device_inventory_store.cpp` ("schema created by the frozen migrations
  matches the section registry"), and the post-migration projection check in the store's
  constructor (a `LIMIT 0` SELECT of every table and column the runtime reads, which refuses to
  open the store and names the table, so a registry ahead of its database fails at boot and not
  as `42P01`/`42703` on the first sections read).
- **This is not the runner's drift detection** (#7158). The runner now refuses a store whose
  recorded migration hash differs from this build's text (see "Recorded-hash drift guard (#7158)"); the projection
  check asks a different question (does the schema carry every column this build reads) and
  does not replace it: do not consolidate the two. The projection is column PRESENCE only (an
  extra column is tolerated, in line with the ahead-database stance of #3894); names, types,
  nullability, order and the key shape (primary key, cascading foreign key) are pinned for the
  shipped literals by the schema test, and column defaults are pinned by nothing. A third test
  pins each registry kind's column list to the stored digest layout, so a column change cannot
  land without this rule.
- **The refusal is a boot failure.** The store's `is_open()` is checked in `server.cpp` and a
  closed store stops the server from starting, so a registry ahead of its database never runs
  degraded. The log message distinguishes SQLSTATE 42P01/42703 (a schema defect) from any other
  failure (a restart is the retry) and names no destructive step; the reset recipe for a dev/UAT
  database lives in `docs/user-manual/upgrading.md`.

## Anti-patterns reviewers reject

- An **authoritative** store that returns an empty result on a DB error (fail-open). Surface it.
- Unbounded `acquire()` on a runtime path. Bound it.
- Holding a lease across an HTTP call, file I/O, or a second store call (deadlock / starvation).
- Calling `PgPool::with_txn_on(lease, fn)` with a lease from the blocking `acquire()`, or with
  ANY work between the acquire and the call. Unlike `with_txn_for`, this overload takes an
  already-acquired lease and has no timeout of its own — it exists specifically so a caller can
  tell "the acquire itself failed" from "a held connection's transaction body failed" (needed
  when failure-handling includes a destructive step that must not run on an ambiguous signal —
  `ProductPackStore::install`'s compensating rollback, gov Gate 5 CHAOS-1, #3481, is the worked
  example), so the bounded-acquire discipline is on the CALLER, not baked into the call.
- Unqualified runtime table names (works in a migration, breaks on a pooled connection).
- `sqlite3_changes()`-style mutate-then-count. Use `RETURNING`.
- Trusting `PQresultStatus() == PGRES_COMMAND_OK` on an `INSERT ... ON CONFLICT DO NOTHING` to mean
  YOUR value won. It only means the statement executed — true whether the row inserted or silently
  no-opped on conflict. A "first writer wins" contract (a completion marker, a trust-anchor
  fingerprint, an idempotency key) needs `PQcmdTuples()` (`"0"` = lost the race) or `RETURNING` +
  `PQntuples()` to actually answer "did MY write land". `AuditStore::stamp_complete` (ADR-0040,
  #2697) is the worked example: checking only statement status let a real backfill that lost this
  exact race report success while a different writer's value sat at the trust anchor — the same
  silent-discard shape as the `sqlite3_changes()` pitfall above, just on `ON CONFLICT DO NOTHING`
  rather than a mutate-then-count. **When "first writer wins" is too strict** — some values carry
  no evidence worth protecting (a sourceless placeholder) or two writers can legitimately agree
  (identical content from a shared volume) — plain `DO NOTHING` can't express that; use `DO
  UPDATE ... WHERE <promotable-condition> RETURNING <col>` instead, and read success via
  `PQntuples() == 1` (the WHERE matched: fresh insert, a promotion, or an already-equal value),
  never `PQcmdTuples()` on a `DO UPDATE` (it reports rows affected by the WHOLE statement,
  conflating "this row was promoted" with "this row already held my value" — both fine, but
  neither is a `DO NOTHING`'s simple insert/no-op binary). `RbacStore::stamp_complete` (#2703) is
  the worked example: a real fingerprint may promote a stored `"sourceless"` value; a stored real
  value is never overwritten by anyone; a writer whose value already equals what's stored counts
  as success rather than a spurious lost-race failure. Verify the exact upsert against a live
  Postgres instance before shipping it — `ON CONFLICT ... DO UPDATE ... WHERE` semantics are easy
  to get subtly wrong by reasoning alone.
- A plaintext secret column. Use `SecretCodec` / verify-only hash.
- A new server **SQLite** store (ADR-0006 forbids it without an exception ADR).
- **Editing an already-shipped migration's DDL in place.** `PgMigrationRunner` gates on the integer
  `version` per store in `schema_meta`, so an in-place edit to a migration that already ran
  against a real deployed database never runs there and diverges that deployment's schema from
  what a fresh install now creates. Since #7158 the runner records each applied migration's
  SHA-256 in `public.yuzu_schema_migrations` and REFUSES to start the store when a recorded hash
  differs from this build's text, so the edit is now caught at boot on any database that
  recorded the old text after that change landed (a database that predates the table is
  recorded as first seen and cannot be checked retroactively). It is still wrong, and the
  refusal is a boot failure. Safe **only** when the migration has never shipped to any real
  deployment (confirm via `git merge-base --is-ancestor <the-migrating-PR> origin/main` returning false, or an equivalent
  release-history check) — PolicyStore's `sqlite_backfill_source` table removal (ADR-0009's
  fresh-start-by-default retirement, 2026-08-25) is the reference case: its PG migration never
  reached a release, so the edit carried no drift risk. Every other case needs a proper
  version-bumped migration, never a copy of that shortcut.
- A `CREATE INDEX CONCURRENTLY` / `VACUUM` / `ALTER TYPE ADD VALUE` smuggled into a
  `PgMigration` — it cannot run in the runner's transaction (see below).
- A **counting aggregate** (`count(*)`, `count(*) FILTER (...)`) where the question is only
  "does at least one row exist?" (`AuditStore`'s retention probe, ADR-0040). A count with no
  statement-level `WHERE` visits every row before either count is known, including rows that sit
  outside a partial index built for the "any?" question — full-scanning the one table designed
  to grow without bound, on every pass. Use `EXISTS(SELECT 1 FROM t WHERE cond)` (or, when the
  predicate is a range and the planner's selectivity estimate for that range cannot be trusted —
  a wide window with real matches sparse and clustered at one end — `ORDER BY <indexed column>
  LIMIT 1 ... IS NOT NULL`, which is plan-independent: a Seq Scan would need a full sort before
  applying the `LIMIT`, so the index-ordered path wins regardless of the estimate). When a top-1
  over a different index would otherwise be chosen (a backwards walk of a per-instruction index
  filtering on a second key), writing the `ORDER BY` column as `<col> + 0` is the repo's one
  sanctioned planner steer: it forces the access path onto the key-prefix index. `ResponseStore`'s
  row-cap marker UPDATE (#561) is the worked example; measure any such steer with `EXPLAIN
  (ANALYZE, BUFFERS)` before relying on it.
- A **fixed re-arm interval** on a capped, paced background pass (a retention sweep, a rollup, a
  reconciliation loop) that never shortens when the cap keeps binding. If a pass hits its cap AND
  a genuine backlog remains, the NEXT pass should re-arm on a short floor (seconds, not the full
  interval) and keep doing so until a pass clears the backlog — otherwise the cap silently
  becomes a permanent drain ceiling far below what the pass could actually sustain (`AuditStore`
  measured this at ~700x: a docs section that quoted only the full-interval cadence as "the"
  sustained ceiling was off by roughly three orders of magnitude once the re-arm floor was
  accounted for). Document BOTH cadences wherever a "ceiling" figure is quoted — the quiet-
  operation rate and the backlog-recovery rate are different numbers with different meanings,
  and quoting only the first as a hard limit understates real capacity.
- Assuming a per-operation `timeout` parameter (a `with_txn_for(kFooTimeout, ...)` call, or any
  similarly-named constant) bounds **statement execution**. It only bounds the pool-ACQUIRE wait
  (see "Pool connection setup†" below) — every connection the pool hands out carries the same
  fixed, pool-wide `statement_timeout` GUC for actual query execution regardless of what the
  caller's own timeout constant is named or documented to mean. An unqualified long-running query
  (a full-table scan, an unindexed aggregate) needs its OWN explicit `SET LOCAL statement_timeout
  = '<ms>'` as the first statement inside a `pool.with_txn`/`with_txn_for` callback — never a bare
  `SET`, which leaks the widened deadline onto the connection's next, unrelated caller once it's
  returned to the pool. This mismatch has recurred twice in this codebase without ever being
  written down here: #2530 (a metrics sampler assuming a bounded-`acquire()` deadline also bounded
  its query) and `AuditStore::migrate_from_sqlite`'s whole-file reconciliation scan (ADR-0040,
  #2697 round 3) — the second one initially repeated the first's mistake even while citing it as
  precedent, and initially hand-rolled `BEGIN`/`SET LOCAL`/`COMMIT`/`ROLLBACK` instead of using the
  already-available `pool.with_txn` + `pg::PgTxn` RAII guard before a second review round caught
  it. `SoftwareLicensingStore::count_stale_agents` is the clean reference implementation of the
  correct shape.
- A hard `DELETE` to revoke a row that an unconditional reseed pass (a `seed_defaults()`-style
  step re-run on every construction, `ON CONFLICT DO NOTHING`) can silently reinsert. A deleted
  row leaves nothing for the reseed's conflict target to match, so the very next restart
  resurrects the seeded default — the operator's revocation is undone on ordinary
  restart/redeploy, no attacker required. `RbacStore::remove_permission` (#2703, fjarvis) is the
  reference case, and it took THREE rounds to land correctly — the wrong two are as instructive as
  the right one. Round 1 (bare `DELETE`) had exactly this bug. Round 2 upserted an explicit `deny`
  row instead, on the theory that "the authorization outcome is identical either way (no matching
  allow → deny)" — **false when the row's table feeds anything beyond a single positive/negative
  check.** `RbacStore`'s reader applies "deny overrides everything, across ALL of a principal's
  held roles" (a pre-existing invariant, not new), so a real deny row from the revoked role vetoed
  an allow the SAME principal held via a DIFFERENT role — an authorization change nobody
  authorized, on both the global check and a management-group-scoped visibility read. Round 3
  (shipped): DELETE the row (so the read path sees exactly what the operator authored — absence,
  same as if the grant never existed) and record the revocation SEPARATELY, in a dedicated
  bookkeeping table (`revoked_seed_defaults`) consulted ONLY by the reseed step's own grant
  helper — never by anything that makes an authorization decision. **The general rule: don't
  represent "suppress the next reseed" as a fact your read path can see.** A tombstone using the
  same effect/value the read path already interprets is only safe if that value is neutral
  everywhere it can be read — verify this for every reader (a scoped/confinement path is easy to
  miss when the store also has a "global" check), not just the one you're staring at. When in
  doubt, a separate table costs one migration and guarantees it structurally.

  Round 3 shipped a FOURTH bug on top, chaos-tested and closed the same week: `INSERT ... SELECT
  ... WHERE NOT EXISTS (marker) ... ON CONFLICT DO NOTHING` — a reseed step checking the
  bookkeeping table above before granting — is **not safe against a concurrent writer of that
  bookkeeping table** without an explicit lock. A statement's READ COMMITTED snapshot is fixed
  ONCE, at that statement's start, before any of its own function calls run. If the reseed's
  snapshot is taken before a concurrent revoke's marker-insert commits, but the reseed's `INSERT`
  then blocks on the `ON CONFLICT` arbiter waiting for that SAME revoke's uncommitted `DELETE` of
  the conflicting row, Postgres — once the revoke commits — only re-checks the CONFLICT TARGET
  (now gone); it does NOT re-evaluate the `WHERE NOT EXISTS` subquery, which is still reading the
  pre-revoke snapshot. The reseed's already-computed row lands anyway: the marker AND the
  resurrected row both end up present, permanently — nothing ever re-syncs the data table against
  the bookkeeping table. Verified empirically (two real connections, one held open uncommitted,
  the other genuinely blocked and measured). **The lock must be its own statement, in an explicit
  transaction, strictly BEFORE the statement that checks-and-mutates** — a `pg_advisory_xact_lock`
  embedded via a CTE in the SAME statement as the check does NOT work, for the identical
  fixed-snapshot reason: blocking mid-statement never refreshes that statement's snapshot. Fix
  shape: `BEGIN; SELECT pg_advisory_xact_lock(...); <check-and-mutate>; COMMIT;` in every writer of
  both the data table and the bookkeeping table, all keyed to the same lock (a fixed/coarse key is
  fine — this class of write is never a hot path). `RbacStore`'s three writers
  (`seed_defaults()`'s grant, `remove_permission`, the backfill's revoke block) are the reference
  case (`kRevokeCoordLockSql`).

## Non-transactional migrations (the deferred kind)

`PgMigrationRunner` runs every migration in a transaction (`SET LOCAL search_path` requires it),
so statements that cannot run in a transaction block — `CREATE INDEX CONCURRENTLY`, `VACUUM`,
`ALTER TYPE ... ADD VALUE` — **cannot** be a `PgMigration` today. The non-transactional migration
kind is **deliberately not built yet** (no store needs it). The rule:

- Initial DDL on a **new/empty** table uses normal transactional migrations — a plain
  `CREATE INDEX` on an empty table takes a trivial lock and is fine.
- An index/DDL added to an **already-large** table during a live rolling upgrade would take a
  multi-minute `SHARE` lock (writes blocked, reads allowed) with a plain `CREATE INDEX`. That requires the
  non-transactional kind, which **must be built** (self-schema-qualifying, runs outside a txn)
  *before* such a migration ships. Do not weaken the transactional default to sneak one in.

Recorded exception: three plain transactional index builds are accepted for now
(`SoftwareInventoryStore` v7 and `ca_issued`, ADR-0053 "Update (2026-10-20)"; `agent_routes`,
ADR-2002 §7f "Update (2026-10-22, #5683)"), on the maintainer's no-rolling-upgrade decision. It
ends when rolling upgrades are supported or #4432 delivers the non-transactional kind. It does not
change the rule for new work.

A fourth plain build, `ExecutionTracker` `command_execution` v7 (#4990), rests on a different
basis and has a different end: the owner's 2026-10-24 hard-cutover ruling, recorded in
`docs/user-manual/upgrading.md` "Deployment contract". The contract is a fresh database only, so
the table is empty when the index is built and the empty-table rule above already applies; what
the entry records is that the contract is procedural (the executable does not verify it). On a
populated table the build would hold a `SHARE` lock and could hit the pool's lock or statement
timeout, which rolls the migration back and makes the server refuse to start. It ends with the
contract (a boot guard, tracked as a follow-up, would enforce it). An earlier plain index on
`executions` was removed from this store as a policy-floor violation (the v6 comment block in
`execution_tracker.cpp`); the difference is that this table is created empty by the same boot.

A fifth plain build, `ResponseStore` `responses` v4 (#561, `idx_resp_instr_agent_status` on
`(instruction_id, agent_id, status)`, which serves the per-pair row cap's count and terminal probe),
rests on the same basis as the fourth: the 0.15.0 deployment contract is a fresh database only
(`docs/user-manual/upgrading.md` "Deployment contract"), so `responses` is empty when v4 runs and
the empty-table rule above already applies. What the entry records is that the contract is
procedural (the executable does not verify it). On a carried-forward database the build would hold a
`SHARE` lock on this high-write table (writes blocked, reads allowed) for its duration; the
migration's own `SET LOCAL statement_timeout = 0` keeps the pool's statement timeout from rolling it
back, and `IF NOT EXISTS` keeps a re-run after a rewound version stamp safe. The pool's 10 s
`lock_timeout` still applies: if the `SHARE` lock cannot be taken (writers active), the migration
rolls back and the server refuses to start; retry when writers are quiescent, or build the index by
hand with `CREATE INDEX CONCURRENTLY` (`IF NOT EXISTS` makes the re-boot safe). It ends with the
contract. ADR-0039's "Update (2026-11-02) — migration v4" section records the index.

ResponseStore v6 also creates a plain transactional index, `idx_resp_attempt_terminal_marker`, over
`(instruction_id, agent_id, execution_id, response_attempt_id)` for numbered terminal-marker rows.
The checked position, count and declaration columns and this unique index install together. The
deployment contract starts with an empty response store. On a populated table the constraint
validation and index build hold writes until the migration transaction commits. ResponseStore v7
adds the per-frame repair indicator and conservatively marks previously stamped Partial data rows
before the updated readers can use them.


A sixth entry: `SoftwareInventoryStore` v10 (`installed_software_instance_idx`, a partial
unique index on `(agent_id, instance_key) WHERE instance_key <> ''`, and
`installed_software_purl_idx`, a partial btree on `(purl) WHERE purl <> ''`) builds two plain
transactional indexes, each holding `ACCESS EXCLUSIVE` on `installed_software` (the table already
holds rows on a carried-forward database) for the whole migration transaction. Its basis is the
2026-10-24 fresh-database hard-cutover ruling recorded in `docs/user-manual/upgrading.md`
"Deployment contract (hard cutover)": the table is empty when v10 runs, so the build returns at
once. It is not the v7 entry's basis (v7 rests on the no-rolling-upgrade decision, and its own
text says a later build on a large table must be online). What the entry records is that the
contract is procedural (the executable does not verify it): on a populated table the two builds
would hold the lock through two heap scans (measured in the ladder row, about 0.15 s with no keys
set and up to about 3.5 s with every row keyed, at 1.8M rows), the migration's
`SET LOCAL statement_timeout = 0` keeps the pool's statement timeout from rolling it back, and the
pool's 10 s `lock_timeout` bounds only the wait for the lock, so a migration queued behind a long
reader rolls back and the server refuses to start. It ends with the contract. It does not change
the rule for new work.

A seventh plain build, `WorkflowEngine` `workflow_executions` v3 (#2146, `idx_wf_exec_idem`, a partial UNIQUE index on `(principal, idempotency_key) WHERE idempotency_key IS NOT NULL`, with four nullable columns (`principal`, `idempotency_key`, `request_fingerprint`, `correlation_id`) and a CHECK added in the same migration; `principal` and `correlation_id` are stored on every run the execute twins start, keyed or not, and only the CHECK ties `principal` to a key), rests on the same basis as the fourth and fifth: the deployment contract is a fresh database only (`docs/user-manual/upgrading.md` "Deployment contract"), so `workflow_executions` is empty when v3 runs and the empty-table rule above already applies; the entry records that the contract is procedural. The migration is re-run safe (`ADD COLUMN IF NOT EXISTS`, `DROP CONSTRAINT IF EXISTS` before `ADD CONSTRAINT`, `CREATE UNIQUE INDEX IF NOT EXISTS`), so a rewound version stamp, or an index built by hand ahead of it, does not fail it. On a carried-forward table the migration would be heavier than the index build alone: `ADD COLUMN` and `ADD CONSTRAINT` each take `ACCESS EXCLUSIVE` on `workflow_executions` (reads and writes blocked, and `ADD CONSTRAINT` validates every existing row under it), and the non-concurrent `CREATE UNIQUE INDEX` takes `SHARE` (writes blocked, reads allowed). The migration is one transaction, so the `ACCESS EXCLUSIVE` locks are held to its end, and the pool's 10 s `lock_timeout` could roll it back when the lock cannot be taken so the server refuses to start; retry when the table is quiescent. Building the index by hand with `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS` shortens only the `SHARE` part, and the migration then skips it; the index names `principal` and `idempotency_key`, so those columns have to be added by hand first (the migration's `ADD COLUMN IF NOT EXISTS` then skips them); check `pg_index.indisvalid` first, because a failed concurrent build leaves an INVALID index that `IF NOT EXISTS` also skips, so the migration would succeed with no working constraint. The index is partial, so a keyless run never touches it. It ends with the contract.

An eighth plain build, `device_inventory_store` v4 (the bulk device-CI read; `device_ci_agent_id_c_idx` on `device_ci ((agent_id COLLATE "C"))`), rests on a third basis: the table is populated (one row per device), and the build is measured rather than assumed empty. At one million rows on PostgreSQL 18.4 (agent ids of about 36 characters) it took 0.44 to 0.64 s and 36 to 73 MB, holding a `SHARE` lock on `device_ci` (writes blocked, reads allowed) for that long: a sub-second lock, not the multi-minute case the rule above exists for. Id length changes the size and storage speed changes the build time, so the figures are an order of magnitude, not a bound. The migration text begins `SET LOCAL lock_timeout = '30s'; SET LOCAL statement_timeout = 0;`, so the pool's 30 s statement timeout cannot roll the build back and a wait behind a long writer is bounded at 30 s instead of the pool's 10 s; while it waits, new `device_ci` writers queue behind it, and a lock wait that expires rolls the migration back so the server refuses to start. `IF NOT EXISTS` keeps a re-run, and an index built by hand ahead of it, safe, and a runtime check at open WARNed when the index was missing, invalid or defined differently (the read stays correct without it, at one table scan and sort per page); migration v6 later drops this index and the check now covers its replacement (see the eleventh entry). It ends on the same condition as the recorded exception above: when rolling upgrades are supported or #4432 delivers the non-transactional kind, the index moves to it. It does not change the rule for new work.

A ninth plain build, `QuarantineStore` `quarantine_records` v4 (`idx_quarantine_release_owed`, a partial index on `(agent_id, id) WHERE status = 'released' AND device_release_owed_at <> 0`, with two `BIGINT NOT NULL DEFAULT 0` columns, `release_requested_at` and `device_release_owed_at`, added in the same migration), is recorded as shipped (#7636). Its basis is the table: `quarantine_records` holds manually curated security events, one row per quarantine episode of a device, not a telemetry stream, so it is small, and the deployment contract is a fresh database (`docs/user-manual/upgrading.md` "Deployment contract"). On a populated table each `ADD COLUMN` takes `ACCESS EXCLUSIVE` and the non-concurrent `CREATE INDEX` takes `SHARE` (writes blocked, reads allowed); the migration is one transaction, so the locks are held to its end and the pool's 10 s `lock_timeout` could roll it back so the server refuses to start, which is cheap to retry on a table this size. The index is partial and holds only force-ended records whose device has not confirmed a release, so it stays tiny and serves the owed list the reconciler reads every tick. The v4 text has no `IF NOT EXISTS`, and **v4 is not edited**: `PgMigrationRunner` pins each applied migration's SHA-256, and v4 is on `dev` before this record, so changing its text would fail the pin check on every database that already ran it. `IF NOT EXISTS` is the idiom for a migration that is written now; v5 (`apply_gen` and `apply_claimed_at`, two `BIGINT NOT NULL DEFAULT 0` columns, #7613) follows it. This entry ends with the contract, or when the table is next rebuilt. The index count in ADR-0047 is updated with it.

A tenth plain build, `device_inventory_store` v5 (the `changed_since` delta filter; `device_ci_changed_at_idx` on `device_ci (changed_at)`, with the `changed_at BIGINT NOT NULL` column added in the same migration), rests on the same measured basis as the eighth. The `ADD COLUMN ... DEFAULT (EXTRACT(EPOCH FROM now()))::bigint` default is stable, so PostgreSQL 11 and later add the column without rewriting the table (0.6 ms at one million rows on 18.4, with an unchanged `relfilenode`). The difference from v4 is the lock: the `ALTER TABLE` takes `ACCESS EXCLUSIVE` and the migration is one transaction, so that lock is held through the plain `CREATE INDEX` and blocks reads AS WELL AS writes of `device_ci` for the whole migration (684 ms at one million rows, 107 ms at 300,000; the index is about 7 MB at one million rows). The migration text begins with the same `SET LOCAL lock_timeout = '30s'; SET LOCAL statement_timeout = 0;` prefix, so a wait behind a long reader or writer is bounded at 30 s, every new access to `device_ci` queues behind a waiting migration, and an expired wait rolls the migration back so the server refuses to start (log line `PgMigrationRunner: migration v5 failed for device_inventory_store`). `ADD COLUMN IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` keep a re-run safe, and because `IF NOT EXISTS` would also skip a column that already exists with another type, the migration then checks that `changed_at` is `bigint NOT NULL` and raises an exception (the migration fails and the server refuses to start) when it is not. A runtime check at open WARNs when this index is missing, invalid or defined differently (added with v6, below). It ends on the same condition as the eighth entry. It does not change the rule for new work.

An eleventh plain build, `device_inventory_store` v6 (`device_ci_agent_id_c_changed_idx` on `device_ci (agent_id COLLATE "C", changed_at)`, replacing v4's `device_ci_agent_id_c_idx`, which the same migration drops after building the new one; it first drops any same-named index, so a leftover of a cancelled hand build is replaced and never trusted), extends the measured basis of the eighth. At one million rows on PostgreSQL 18.4 the swap took about 0.6 s idle and about 1.9 s with eight concurrent writers; the new index is about 65 MB against 56 MB for the one it replaces (net +9 MB at rest, about +65 MB per million rows of free disk while both exist until the commit, plus write-ahead log of about the index size). The migration text begins with the same `SET LOCAL lock_timeout = '30s'; SET LOCAL statement_timeout = 0;` prefix and then `LOCK TABLE device_ci IN ACCESS EXCLUSIVE MODE`, taken FIRST on purpose: a build that took `SHARE` and upgraded to `ACCESS EXCLUSIVE` at the drop deadlocked against a session that had read the table and then written it (reproduced on PostgreSQL 18.4, and the migration could be the victim), as `gateway_route_store`'s migration also records. Reads and writes of `device_ci` therefore wait for the whole swap, as they already do for v5. The drops are schema-qualified because the runner's `search_path` is `"<store>", public` and an unqualified `DROP INDEX IF EXISTS` falls through to `public` (a deliberate local exception to the unqualified-DDL convention). A re-run drops and rebuilds the index, an expired lock wait rolls the migration back so the server refuses to start (log line `PgMigrationRunner: migration v6 failed for device_inventory_store`). It is a separate migration, not an edit of v5. The runtime check at open covers both read indexes. It ends on the same condition as the eighth entry. It does not change the rule for new work.

A twelfth plain build, `InventoryStore` `inventory_data` v6 (`inventory_data_walk_idx` on `(agent_id COLLATE "C", plugin COLLATE "C")`, the order the paged generic inventory reads walk in), rests on the same basis as the fourth: the fresh-database deployment contract (`docs/user-manual/upgrading.md` "Deployment contract"), so the table is empty when v6 runs; the contract is procedural. On a populated table the build holds a `SHARE` lock (writes blocked, reads allowed); measured at 0.39 s and 65 MB for one million rows (36-character agent ids, 200-byte data, PostgreSQL 18.4, an idle database), an order of magnitude and not a bound. The migration text begins `SET LOCAL lock_timeout = '30s'; SET LOCAL statement_timeout = 0;`, so the pool's 30 s statement timeout cannot roll the build back and the wait for the lock is bounded at 30 s; an expired wait rolls the migration back and the server refuses to start. It ends with the contract. It does not change the rule for new work.

A thirteenth entry covers the plain index builds of `OutboundRequestStore` on `request`: v3 (`request_prune_idx`), v4 (`request_payload_drop_idx`), v5 (the ordering-key indexes and the recreated prune, payload-drop and per-submitter queue indexes), v6 (`request_probe_idx`, a partial index on `(probe_next_at) WHERE probe_deadline IS NOT NULL`, with six columns and four named checks added in the same migration) and v7 (`request_duplicate_look_idx`, a partial index on `(updated_at) WHERE state = 'delivered' AND effect_sends >= 2 AND dup_result IS NULL AND NOT duplicate_found`, with five columns and four named checks added in the same migration). It rests on the basis of the fourth entry: the deployment contract is a fresh database only (`docs/user-manual/upgrading.md` "Deployment contract"), so `request` is empty when these migrations run and the empty-table rule above already applies; the entry records that the contract is procedural. On a carried-forward table each `ALTER TABLE` of v6 and v7 takes `ACCESS EXCLUSIVE` and each migration is one transaction, so the lock is held through the check validation scan and the plain index build and blocks reads and writes of `request` to the end; measured for v6 at 210,000 rows on PostgreSQL 18.4 the four checks took 162 ms and the index build 31 ms (v7 is not measured; its columns have constant defaults, and its four checks and index are of the same kind), so a few seconds at millions of rows, an order of magnitude and not a bound. The pool's 10 s `lock_timeout` bounds the wait for the lock: an expired wait rolls the migration back and the server refuses to start; retry when the table is quiescent. v5 recreates three indexes with `DROP INDEX IF EXISTS`, and v6 and v7 use no `IF NOT EXISTS`, so a hand-built index of the same name makes it fail. It ends with the contract. It does not change the rule for new work.

**These exceptions end at the first production release.** Every entry above whose basis is the fresh-database deployment contract, or the no-rolling-upgrade decision, covers only a migration that shipped before the first production release (`docs/user-manual/upgrading.md`, "Deployment contract amendment", owner ruling 2026-12-05). From that release onward a migration must be correct on a populated table holding the previous production release's data and must bound the locks it takes, with the release's notes stating the start-up time it adds, a migration that has shipped is never edited in place (the `workflow_engine` v3 edit described in the upgrade guide's contract is the failure this prevents), and no new entry may rest on the fresh-database contract. ADR-0012's schema-drift check does not cover a database that two build lineages touched, so a release whose notes allow a mixed-release window or a return states how drift is checked.

`device_inventory_store` v7 (the device removals feed) needs no plain-build entry: it creates two new tables (`device_removal` and `retention_meta`) and the `removed_at` index on `device_removal` in the same migration, so the index is built on a table that is created empty in that same migration.

## Substrate quick facts (pool / runner / helpers)

Design facts every store author inherits (previously recorded only in CLAUDE.md and the
2026-06-18 conformance register; #1368 readiness items marked †):

- **Pool connection setup†**: `statement_timeout`/`lock_timeout` GUCs injected on every pooled
  connection (also beside a DSN's other `options` or `PGOPTIONS`: the pool's two settings go FIRST
  and the operator's text after them, so the server keeps the operator's own value for a timeout they
  name; `merge_pool_timeout_options`, shared with the leader elector's dedicated connection);
  TCP keepalives enabled.
- **Connect-failure circuit breaker†**: exponential backoff + jitter; while open, acquires
  fail fast (no connection storm against a down Postgres).
- **Observability†**: `PgPool::Observer` hooks feed `yuzu_pg_pool_{in_use,open,size}` gauges,
  `yuzu_pg_{connect_failed,acquire_timeout,unhealthy_discard}_total` counters, and the
  `yuzu_pg_acquire_wait_seconds` histogram. Pool live-probe + every store's `is_open()` join
  the `/readyz` conjunction. Chaos coverage: CH-9/10/11 (pool exhaustion, PG down at boot,
  PG lost at runtime).
- **`is_open()` is BOOT STATE — recorded decision (#3061, HA WS-8)**: a store latches `open_`
  at the end of its constructor and never clears it, and construction failure is already
  fail-closed (`startup_failed_`). So a store's `/readyz` row reports whether it opened and
  migrated at boot, nothing more — do not describe it as catching a "runtime `is_open()`
  flip", and do not add a per-store runtime probe. RUNTIME reachability is ONE shared
  signal: `/readyz`'s `pg_reachable` row, fed by `PgReachabilityProbe`
  (`server/core/src/pg_reachability_probe.hpp`) on its own dedicated connection. Per-store
  runtime degradation (a revoked grant, a dropped table) is deliberately out of scope for
  `/readyz`: every replica shares the database, so evicting one fixes nothing — it surfaces
  as the store's own request-path 503s (or, for a store that fails open, its degraded answers)
  and, where the store emits one, its `*_read_degrade_total` counter; several existing stores
  (e.g. `deployment_store`, `result_set_store`, `notification_store`) have no
  such counter, so only the HTTP 5xx rate shows it. A NEW store adds its `/readyz` (and
  `/health`) row for boot-state parity AND a `*_read_degrade_total{reason}` counter, so this
  decision holds for it.
- **Version-ahead warning (#3894):** when a store's recorded `schema_meta` version is HIGHER than
  the highest version in the calling binary's own `migrations()` vector (an older build started
  against a database a newer one already migrated), `run()` logs one `warn` per call naming the
  store and both versions, applies nothing and the ahead check itself still returns true (the #7158 hash
  check that follows can still refuse, including for a database that is ahead AND carries edited
  text for a version this binary knows: a second failure, refused on purpose, pinned by a test,
  see the `PgMigrationRunner::run` header; `PgMigrationRunner::is_schema_ahead` is the pure decision). It is **warn-only on purpose**, not
  a refusal: the situation is already outside the supported procedure (rolling upgrades and a
  return to an earlier build are not supported at this stage; see the "Recorded exception" in the
  migrations section above and ADR-0053 "Update (2026-10-20)"), and a refusal would add a second
  failure to it. It fires per `run()` call, not per store per process: the auth and secrets stores
  are opened twice at start-up (`main.cpp` bootstrap stack, then `ServerImpl`'s own) and
  `LeaderElector` re-runs the migration on every reconnect. It is log-only (the `pg/` layer has no
  metrics registry), protects only binaries that contain it (builds shipped earlier are silent),
  and must not be cited as a compensating control. A store's own constructor can still refuse
  afterwards (a projection smoke-check, `RbacStore`'s `load_enabled_flag`). A migration that drops
  or reshapes a table is still a hazard for an older build: say so in that release's `upgrading.md`
  section. Operator text: `upgrading.md` "When a server build finds its database ahead of it
  (every Postgres store)".
- **Recorded-hash drift guard (#7158)**: every applied migration's SHA-256 (exact bytes of the
  SQL, no normalisation) is written to `public.yuzu_schema_migrations` in the same transaction that
  bumps `schema_meta`, as an UPSERT (a rewound `schema_meta` re-applies and overwrites the row:
  the text that just ran is the authority). On every `run()` the hash of each version at or
  below the recorded schema version is compared with this build's; a difference makes `run()`
  return false with one error line (store, version, the first 12 characters of both hashes) and the
  store does not open.
  It fails closed, with no override, because it is on-procedure (same build lineage) and the
  refusal is the first failure, unlike the ahead-database case (#3894, WARN-only). A version
  applied before the table existed has no row and is recorded as first seen
  (`recorded_by = 'tofu'`, under the per-store lock with a re-read); that cannot detect drift
  that predates the table, and it assumes ONE build lineage per database (a binary that applied
  different text and was then replaced is recorded as whatever the current build holds, which
  the hard-cutover deployment contract excludes). Steady state is one lock-free read. A migration's
  SQL must therefore be byte-identical across processes and deployments: never interpolate a
  config value, environment variable, timestamp or random value into it (a deterministic
  generator over fixed text is fine). That includes a constant the runtime SQL also uses when a
  migration is built from it: `kV4ShapeCheck` and `kV5ShapeCheck` (`guaranteed_state_store.cpp`,
  concatenated into v4's and v5's text and also executed by `ordering_schema_defect`) and `kDbNowEpochSql`
  (`approval_manager.cpp`, concatenated into v2's text and also used by runtime queries) are part
  of the hashed migration text, so tightening one for a runtime reason makes every database at
  that version refuse to boot. This detects accidental or procedural drift, not
  tampering: whoever can write the table can rewrite `schema_meta`, and a deleted row is recorded
  again as `'tofu'`. Nor does it see drift in a version recorded by a build that predates the
  table. A test that hand-copies a migration vector under a SHIPPED store name and then
  opens the real store will be refused as drift: use a unique store name, slice the store's own
  vector, or delete that store's `public.yuzu_schema_migrations` rows to model a database that
  predates the table. The per-store
  projection smoke-read below remains the second line of defence (column presence, which a hash
  cannot tell you); it is not mass-adopted by this change.
- **Runner guards**: schema-drift guard — a schema whose version is still 0 on a re-read, yet already
  contains tables, is refused (never blindly re-run migration 1); a concurrent first boot that
  commits between the two reads is adopted, not refused. Concurrent runners (multi-process boot) are
  serialized by a cluster-wide `pg_advisory_xact_lock`. Store/schema names must match
  `[a-z_][a-z0-9_]{0,62}` and must not be `public`/`information_schema`/`pg_*`. **Duplicate/
  non-monotonic version guard (#3013, #2961/#2964):** `run()` checks a store's own
  `migrations()` vector up front — strictly increasing by `version`, first version `> 0` —
  and refuses the WHOLE call (nothing applied) on a duplicate, a descending pair, or a
  non-positive first version, rather than letting the apply loop's `version <= current` skip
  silently swallow whichever migration collided. This catches a collision baked into the
  CALLING binary's own vector; it cannot see a version already recorded in `schema_meta` by a
  DIFFERENT binary that shipped before the guard existed — a second, independent line of
  defence for that case is a post-migration projection smoke-read at the store's own
  construction site (a `LIMIT 0` SELECT of every column the store's runtime queries actually
  select, including any column masked to `''` in read-only projections — see
  `ApiTokenStore`'s constructor for the reference shape), which fails the store closed
  (`!is_open()`) rather than surfacing an `undefined column` on whichever request runs first.
- **Error/RAII hygiene**: malformed-conninfo errors are reported as a fixed string (never
  libpq's token-quoting parse error, which can echo credential fragments); libpq-allocated
  buffers are freed only with `PQfreemem`/`PQconninfoFree`.
- **`pg/pg_array.hpp` `pg::to_text_array`**: serialises a string sequence to a Postgres
  text-array literal for `unnest()`-style batched inserts. Always-quotes, escapes `\` and `"`,
  and **drops `0x00`** — NUL is not transmittable in libpq text format, so callers must not
  rely on NUL surviving the round-trip.

## Routed-concern invariants

Moved verbatim from the `Server storage substrate — PostgreSQL` row of `.claude/routed-concerns.md` on 2026-11-12, when that always-loaded row was compressed to its catastrophic clauses plus a pointer here. This text is the authoritative long form of that row.

**Server storage substrate — PostgreSQL**; agent stays SQLite (`agent.db` + federated edge warehouse). Server fails closed at boot — NO SQLite fallback — when `--postgres-dsn`/`YUZU_POSTGRES_DSN` is unset/unreachable (ADR-0006/0007). New server stores default to Postgres (no new server SQLite store without an exception ADR); ALL existing server stores migrate — none stays SQLite (ADR-0006 Update). **Auth is now Postgres too (2026-07-16)** — `AuthDB` (schema `auth`) + `ScimStore` (schema `scim_store`) migrated off the former SQLite `auth.db`, closing the last major server-side SQLite exception; fresh-start/no-backfill (matches `ApiTokenStore`'s 4.1 precedent — a legacy `auth.db` is never read on upgrade). Secrets are NEVER a plain Postgres column — verify-only hash or `SecretCodec` envelope blob (SHIPPED, ADR-0010; `AuthDB`/`mfa_totp_secret` is the **first production consumer**); `security-guardian` review on every secret-column migration. Author contract: ADR-0012; recipe: `docs/postgres-store-playbook.md`; ordered queue: `docs/postgres-migration-ladder.md`.
