# Authentication & Authorization — Yuzu Server

Reference for the authentication and authorization features implemented in the Yuzu server. CLAUDE.md keeps only the hard invariants; this document is the implementation history and feature inventory.

## Transport and identity

- **mTLS** for agent ↔ server gRPC connections. gRPC is the permanent transport (ADR-0066; the QUIC migration, #376, was withdrawn).
- **Windows certificate store integration** — agent can read mTLS client cert + private key from the Windows cert store instead of PEM files. Uses CryptoAPI/CNG (`CertOpenStore`, `CertFindCertificateInStore`, `NCryptExportKey`). Searches Local Machine first, falls back to Current User. Exports full certificate chain (leaf + intermediates) as PEM. CLI flags: `--cert-store MY --cert-subject "yuzu-agent"` or `--cert-thumbprint "AB12..."`.
- **Certificate hot-reload** — HTTPS cert/key PEM files are polled for changes (default 60s interval) and hot-swapped without server restart. Validates PEM parse, cert/key match, and key file permissions before applying. gRPC TLS reload not supported. CLI: `--no-cert-reload`, `--cert-reload-interval`. Audit action: `cert.reload`. Metrics: `yuzu_server_cert_reloads_total`, `yuzu_server_cert_reload_failures_total`.

Certificate setup instructions: `scripts/Certificate Instructions.txt`.

## Login and session management

- **RBAC login** — session-cookie auth with PBKDF2-hashed passwords stored in the AuthDB (Postgres schema `auth`, `auth.users`). `yuzu-server.cfg` is a **seed only**: it provisions the first administrator into an empty `auth` schema and is never consulted for an existing account's credentials (#5274 — see "Local password change and reset" below). Legacy roles: `admin` (full access) and `user` (read-only). First-run interactive setup prompts for credentials and writes the seed file.
- **Login page** — the landing page at `/home` (`GET /login` redirects there), dark-themed, with a single-sign-on button when an OIDC or SAML provider is enabled. Yuzu does not support Light Mode.
- **Settings page** (admin-only) — TLS toggle, PEM cert upload, user management, enrollment tokens, pending agent approvals, AD/Entra section.
- **Hamburger menu** — upper-right dropdown with Settings, About (popup), and Logout.
- **Auth middleware** — `set_pre_routing_handler` redirects unauthenticated page requests to `/home` (carrying the validated `next` screen key; `/login` itself now redirects there), and returns 401 for API calls and htmx panel requests (with `HX-Redirect`).
- **HTMX paradigm** — Settings page uses HTMX for server interactions; server renders HTML fragments. Vanilla JS is reserved for what htmx cannot do CSP-safely: clipboard copy and `fetch()` to JSON REST v1 routes (engine principals, password change/reset). Never `hx-on` (the CSP has no `unsafe-eval`). Dominant UI pattern going forward.
- **Session revocation REST surface (CC6.3 revocation, CC6.7 disposition, CC6.8 termination).**
  - `DELETE /api/v1/sessions?username=<name>` — admin-only via `UserManagement:Write`. Cookie sessions only; API tokens deliberately not revoked.
  - `DELETE /api/v1/sessions/me` — any interactive authenticated principal. Wipes cookie sessions AND revokes the caller's API tokens (lost-laptop UX). MCP-tier and service-scoped tokens rejected with 403. Response sets `Set-Cookie: yuzu_session=; Max-Age=0` so the client side completes the disposition.
  - Both wrap `AuthManager::invalidate_user_sessions`, which returns `RevokeResult { count, db_persisted }`. Since HA WS-1/1a (ADR-2002 §4) sessions ARE durable (`SessionStore`, see "Durable operator sessions" below): with a store wired it deletes every durable row for the user FIRST (bumping the write-generation so all replicas drop their cached copies), then wipes this replica's cache — `count` is the fleet-wide total killed and `db_persisted` reflects the durable-delete outcome (false on a store error, with the local wipe still done so the operator's "kill NOW" intent is honored — the REST handler's `result="partial"`/`db_error=true` audit path). On a legacy config-file-only deployment (no store) it stays an in-memory wipe with `db_persisted=true`.
  - Audit actions split for SIEM correlation: `session.revoke_all` (cross-user) vs `session.revoke_all.self` (self via either route, including admin self-target through the admin path). Both use `target_type=User` (project PascalCase convention). `result` ∈ {`success`, `partial`, `denied`}.
  - Prometheus counter `yuzu_auth_sessions_revoked_total{caller, result, scope}` for CC7.2 anomaly detection.
  - Self-target guard distinction (DO NOT CONFLATE WITH `#397/#403`): the existing `#397/#403` self-target guard on `DELETE /api/settings/users/<self>` and role demotion is a hard 403 to prevent admin-role self-lockout (an unrecoverable state). Session revocation self-target is recoverable (re-auth) and is permitted but audited as `.self`. Future refactors must not "fix" the session-revocation self-target into a hard 403.

### Durable operator sessions (HA WS-1/1a, ADR-2002 §4)

Operator sessions are durable Postgres rows so a session survives a core-replica
restart/failover and — with DB-clock authority (#3715, below) — validates
identically on any replica under arbitrary cross-host clock skew, a prerequisite
of the HA "safe-to-scale" gate. The design:

> **DB-clock authority (ADR-2002 §4, completed — WS-1/1a, #3715).**
> Durable timestamps are **authored from PostgreSQL `now()`** (in the store, in
> SQL — `SessionStore::create`/`set_elevation`/`mark_mfa`/`touch_activity`), NOT
> the calling replica's `system_clock`, so every replica dates a session in the
> ONE DB clock domain — the fix for cross-host skew. Reads (`find`) return
> `db_now_ms` in the **same atomic SELECT**; `AuthManager` adjudicates absolute
> expiry / idle / elevation / MFA against `db_now_ms` and then derives a **local
> monotonic (`steady_clock`) remaining-duration deadline** at cache-populate
> (`derive_session_deadlines`), so the per-request hot path touches neither the DB
> nor the local wall clock and is immune to local skew/steps.
>
> A backward `now()` on the DB primary is the residual the reversal admits
> (ADR-2002 §4). Four layered defences bound it: **(1)** every derived remaining
> is CLAMPED so a lowered `now` cannot inflate the LIVED duration past its
> authored maximum — elevation against `elevation_issued + kMaxElevationWindow`,
> the base session against `created_at`, MFA against its window ceiling; **(2)**
> the authored-width ceilings still REJECT an over-`kMaxElevationWindow` (24 h)
> elevation and a future-dated MFA proof outright; **(3)** a generous
> `kWallSanitySkew` (5 min) wall-clock ceiling backstops `steady_clock`'s
> suspend-blindness (a suspended replica's monotonic clock pauses); **(4)**
> DB-primary clock integrity is monitored — `reap_expired()` reads `now()` itself
> and declines + raises `yuzu_auth_session_reap_clock_anomaly_total` (distinct
> from the local host-clock `yuzu_auth_local_clock_backward_total`) on a backward
> step, alerted by `YuzuSessionReapClockAnomaly`. So "validates identically on any
> replica" now holds under arbitrary cross-host skew (the steady deadline is
> derived from the shared DB clock), with the wall ceiling assuming replicas stay
> roughly NTP-synced for the suspend backstop only.

- **Store.** `SessionStore` (`server/core/src/session_store.{hpp,cpp}`, schema
  `session_store`) is a born-on-PG, fail-closed store (ADR-0012). The row key is
  the **SHA-256 of the bearer token**, never the raw token (secret-at-rest); the
  raw token is hashed at every store boundary. Rows carry the authz-relevant
  `Session` fields in wall-clock epoch-millis.
- **Write-through + validate cache.** `AuthManager` write-throughs every session
  op to the store and validates against it, with the in-memory `sessions_` map
  as a **generation-gated process-local cache**: a durable `write_generation`
  counter is bumped in the same txn as every authz-affecting mutation (create,
  invalidate, elevate, revoke-elevation, mfa-verify — but **not**
  `touch_activity`, a sliding idle update). `validate_session` polls the
  generation on a ~1s interval (single-flight); when it changes (a mutation
  landed, possibly on another replica, or the counter regressed after a restore
  or a failover) the whole cache is cleared and the next lookup re-reads
  authoritative state. A counter restored to exactly the cached value is not
  detected; see `auth-db-recovery.md`, "A restore rolls credentials and sessions
  back". Operator sessions number in the tens, so a
  global generation whose bump clears the whole cache is cheap. **Two distinct
  staleness bounds:** in NORMAL operation a mutation propagates within the ~1s
  refresh interval. During a refresh OUTAGE (PG brownout, failed
  `read_generation`) the cache is served UNCHANGED only within a bounded
  stale-serve budget — `kSessionGenStaleServeBoundMs` (30s) from the last
  SUCCESSFUL refresh (the `rbac_store` pattern the ADR names). Past that budget
  the generation view is "stale" and NO cache hit is trusted: every validate —
  including a locally-minted session — falls through to the authoritative store
  and **fails closed (401)** while the store stays degraded. So a
  revoked/demoted/elevated session cannot ride the cache past ~30s of outage,
  not to its 8h absolute expiry.
- **Account state at session validation.** A session built from a durable
  row is served only while its LOCAL account is active. `validate_session_durable`
  applies one account gate at both places a session is built from a store row
  (the cold read and the idle-expiry re-read). The gate is a closed three-way
  decision on the row's `auth_source`: `local` reads `AuthDB::user_exists`
  (active-only) and refuses (401) when the account is inactive or deleted or when
  the read fails; `oidc` and `saml` pass without an account read; any other stored
  source is refused and counted by `yuzu_auth_session_unknown_source_total`
  (expected 0). A refusal also drops any cached copy of that session, and nothing
  is cached on a refusal. Three parts hold this together. (1) The account
  deactivation transaction (`RbacAdminAuthorityOwner::deactivate_account`, when a
  `SessionStore` is wired) bumps the session write-generation as its last
  statement, so every replica clears its validate cache on its next poll whether
  or not the later session wipe succeeded. The bump is part of the deactivation
  transaction: if it cannot complete (the `session_meta` row stays locked past the
  lifecycle `lock_timeout`, or the session store cannot be reached from the
  owner's pool) the transaction aborts, the account stays active and the caller
  sees a store failure (`503`), which the response does not tell apart from a lock
  timeout elsewhere in the transaction. (2) The validate cache carries an epoch
  (`session_cache_epoch_`, under `mu_`) incremented by the generation poll's
  `sessions_.clear()`, by every targeted erase (sign-out, deactivation,
  reactivation, password change, role change and a gate refusal) and by the
  in-place edits of a cached entry on this replica that are listed here (#8010): the
  MFA-proof edits (the drop of a cached proof, the post-stamp re-derive and the durable
  stamp, whether or not the entry is cached) and the elevation clears
  (`revoke_elevation` and `revoke_user_elevations`; the elevation clears were fixed in
  the same change). So a validation held across one of those edits is served to its one
  request but not cached. `elevate_session`'s re-derive and the legacy no-store stamp
  deliberately do not move it: a stale pre-elevation copy under-grants and self-heals
  at the next generation poll. The expiry and
  idle evictions inside validation and the legacy in-memory reap do not move it. A
  validation captures the epoch before any store read and inserts its session at
  the tail only if it is unchanged (ADR-0012 section 4, rule 2). On a mismatch the
  session is still returned to that one request, uncached. The mint insert is
  deliberately unguarded: the post-mint recheck re-reads the role, the credential hash and the active state (and, for a mint carrying a bound MFA proof, the factor generation) and erases
  this replica's entries when they changed. (3) `AuthManager::reactivate_user`
  erases the account's cached sessions and wipes its durable ones first (also for
  an account that is already active), erases the cache a second time once that wipe
  has persisted, and leaves the account inactive when the wipe does not persist. A sign-in that completes after the reactivation is not
  always a new sign-in: see the residual under "Deprovision and reactivation". The
  lock order for (1) is `rbac_enabled`, the grant rows, one `auth.users` row, then
  the `session_meta` row last; each lock wait is bounded by the lifecycle
  `lock_timeout` (2000 ms), so a deactivation can wait several times that, plus the
  pool acquire. Limits:
  federated (OIDC, SAML) sessions are keyed on a principal that need not be an
  `auth.users` account and are not gated here: they are ended by the principal-link
  revoke at deprovision. API-token, MCP-token and engine-token sessions are
  unchanged. These are known limits that this change does not close. An out-of-band
  SQL change to `auth.users` bumps no generation, so a replica with a warm cache
  keeps the session until the next generation change (a cold read refuses it). The
  gate keys on the username only, so deleting an account and recreating it under
  the same name does not end a surviving session of the old account. Mixed-version
  operation is outside the guarantee: the guarantee holds once every replica runs
  this build, and a deactivation committed by a replica on an earlier build bumps
  no generation. A session whose role is stale after a failed wipe on demotion is
  a separate case and is not addressed here. A reactivation or a role change
  erases the user's cached sessions, then removes the durable rows, then erases the
  cache again and advances the cache epoch a second time (for a reactivation, once
  the durable wipe has persisted: a failed wipe leaves the account inactive and the
  gate refuses). A validation that started between the first erase and the durable
  wipe, whether it has already cached the pre-change session or is still in flight,
  therefore cannot leave that session cached on the originating replica; other
  replicas clear theirs at their next generation poll. A password change deletes
  the sessions inside its own transaction before the local erase, so it has no such
  window. The refusal is bounded by the generation poll: about one second on a healthy poll, at most about 30 seconds
  while a replica's poll fails (the stale-serve bound above). A refusal is logged
  at debug level and counted by `yuzu_auth_session_account_inactive_total`; the
  count is not evidence of a failed wipe (a healthy deactivation can increment
  it). An unreadable account store counts
  `yuzu_auth_session_store_degrade_total{op="account_state"}`. No audit row is
  written at validation: the evidence is the deactivation audit row plus the
  aggregate counter.
- **Authoritative reads.** A `SessionStore::find` returns
  `expected<optional<Row>>`: `nullopt` = definitively absent, `unexpected` = DB
  degraded. `validate_session` never treats a degraded read as "no valid
  session" in a way that grants — a degraded lookup **fails the request (401)**.
  A locally-minted session is served from the cache during a brief blip (within
  the stale-serve budget above); once the budget is exceeded even it falls to the
  authoritative read and fails closed until PG recovers.
- **Wall-clock (the reversal) + ceilings.** The `Session` lifetime fields
  (`expires_at`, `mfa_verified_at`, `elevated_until`, `last_activity_at`) moved
  from `steady_clock` (monotonic) to `system_clock` (wall-clock), because a
  durable row is compared against absolute wall time on any replica. The
  NTP-step resistance the monotonic clock gave is replaced by two
  defense-in-depth wall-clock controls: (1) `is_elevated()` enforces a hard
  `kMaxElevationWindow` (24 h) ceiling anchored by `Session::elevation_issued_at`
  (stamped with `elevated_until` at every grant, cleared with it on revoke), so
  a forward clock corruption or an anchor-less `elevated_until` cannot extend
  admin past the ceiling; (2) the MFA step-up gate treats a **future-dated**
  proof (`mfa_verified_at > now`, i.e. a backward step) as no proof — fail
  closed. DB-primary clock integrity is a monitored security dependency (HA
  WS-11).
- **Retention.** `SessionStore::reap_expired` is a wall-clock bulk delete, so it
  joins the clock-guarded-retention set (routed concern #2360/#2361): an
  advisory lock taken as its own statement, a persisted `reap_anchor_ms`
  sanitised against implausible forward *and* backward skew (declined, not acted
  on), an unconditional per-pass cap, and a recorded missing-anchor decision
  (proceed — sessions are re-mintable). It **deliberately carves out** two of the
  seven parts, the `api_token_store` precedent (recorded here per the rule's
  "record which way you went"): part (1) the would-wipe probe — sessions reach
  100% expiry as routine drain, so it cannot separate a true from a false
  positive; and part (4) fact-set anomaly dedup — a declined pass is logged and
  surfaced as `yuzu_auth_session_reap_clock_anomaly_total` (the DB-clock-integrity
  monitor) rather than deduped by fact identity. Single-writer today (one
  server); it becomes PG-shared state under the ADR-0012 advisory lock when a
  second replica lands.
- **Legacy path.** Config-file-only deployments (no `--postgres-dsn`, so no
  pool) leave `AuthManager::session_store_` null and keep the pre-HA in-memory
  sessions unchanged. The store is wired at boot only when the PG substrate is
  up; a wired store that fails to migrate/open is a **fail-closed boot error**
  (ADR-0007) and is surfaced at `/readyz` + `/healthz` via
  `AuthManager::is_session_store_ok()`.

## Same-site gate for cookie-session writes

Cookie-session writes require a same-site `Origin` or `Referer`, and so do the guarded
reads, the cookie-session requests that dispatch work, persist state or force a refresh of
server state (for those, a `Sec-Fetch-Site` header that is present decides alone). One decision,
`evaluate_same_site_write` (`same_site_write_policy.hpp`), is applied by one
caller, `apply_same_site_write_gate` (`same_site_write_gate.hpp`), invoked once
from `server.cpp`'s pre-routing handler.

- **Placement.** After `resolve_session` and its `401` block; before step-up
  evaluation, step-up challenge emission, the engine-principal stash and every
  route handler. For a request the gate refuses, the refusal happens after
  authentication and before step-up evaluation, challenge emission and
  route-handler effects. Coverage is by placement: every request that reaches
  session resolution is covered, whether or not a route is registered.
- **Keying.** The decision keys on the RESOLVED session's `auth_source`, never on
  header presence. A request resolving to `api_token`, `mcp_token` or
  `engine_token` is not gated; one resolving to a cookie source is gated even if
  it also carries a token.
- **Guarded reads.** Cookie-session requests that dispatch work, persist state or force a
  refresh of server state are held to the same rule whichever method they use.
  `is_guarded_read(method, path)` (`GET` or `HEAD`, exact path in the reviewed table
  `kFetchMetadataGuardedPaths`, both in `same_site_write_policy.hpp`) widens the gate's
  first statement; the exact path, never a query flag, selects the gate. `OPTIONS` is never
  guarded and a path off the table is not checked. For a guarded request token sources
  are admitted; a cookie source is decided by `Sec-Fetch-Site` first (`same-origin` or
  `none` admitted, any other value refused `origin_mismatch`) and by the `Origin`/`Referer`
  rule only when that header is absent. A repeated `Sec-Fetch-Site` header counts as a
  non-matching value (`origin_mismatch`). Browsers send fetch metadata only to
  potentially trustworthy origins (HTTPS, loopback), so a plain-HTTP non-loopback
  listener, and Safari before 16.4, fall to the `Origin`/`Referer` rule, which for a
  same-origin `GET` depends on `Referer` (the default `Referrer-Policy` supplies it).
  Token callers stay exempt. No new refusal reason, metric or alert. Residuals: header
  checks cannot tell a browser's own prefetch, prerender or link preview from a user
  action; a client that sends neither fetch metadata nor `Origin`/`Referer` is refused; and
  cookie-reachable reads outside the list remain there by decision. Rationale: the design record linked at the end of this section.
- **Exemptions** are by placement only: the pre-session set in
  `is_login_exempt_path`, the health probes and the metrics endpoint return
  before session resolution and never reach the gate. There is no second list.
- **Refusal shape.** `403` `cross-site request refused` in the standard error
  envelope (A4) with a `remediation` and no `permission`; one `csrf.denied` audit
  row (`result=denied`, `target_id` the sanitised `METHOD path`, `detail` the fixed
  text plus a closed-set `reason=<token>`); `yuzu_server_csrf_denied_total{path_class,reason}`
  ([observability conventions](observability-conventions.md)), watched by the
  `yuzu-web-writes` alert rules. The check fails closed: an internal failure
  refuses the request and counts it as `reason=gate_error`.
- **Accepted limits.** The same-host comparison (`origin_is_same_site`) is
  scheme-aware only where the scheme is known: on a listener that terminates TLS
  itself (`Config::https_enabled`) the source must be `https://` and `:443` is the
  only default port; on a plain listener behind a TLS-terminating proxy a declared
  `https://` entry in `--csrf-trusted-origin` pins the scheme for that host, and
  without one an `http://` source naming the same host and port is still treated as
  same-site; the pre-session exempt endpoints are outside the check; `resolve_session`'s
  own side effects (idle-timer slide, expired-elevation reaping and its audit row) run
  before a refusal, as they do for any request; each refusal writes one synchronous audit
  row, so the per-IP rate limiter (which runs before the gate and is shared by every
  client behind one proxy) is the only flood bound and rows are not yet coalesced; the
  control relies on the browser sending `Origin` or `Referer`.
- **Trusted origins.** `--csrf-trusted-origin` entries are normalised once at
  boot; the gate receives the post-normalise set. The gate is also handed the web
  listener's TLS state (`Config::https_enabled`), which selects the scheme-aware
  same-host comparison.
- **Tripwires and closure evidence.** The live-stack category in
  `scripts/e2e-security-test.sh` (run by the `/test` pipeline against a real server) is
  the closure evidence that cookie-session writes are refused. Two source-text scans
  are best-effort tripwires with limits stated in their headers:
  `tests/test_same_site_wiring_lexical.py` pins the one call site and the early returns
  ahead of it, and `tests/unit/server/test_same_site_exempt_inventory.cpp` fails on a
  mutating registration that a pre-session bypass would carry unless a reviewed entry
  exists, and a second scan there fails on a stale table entry or on a read-method
  registration whose handler dispatches work or changes state but is not on the table or a reviewed ledger. Design record:
  [`docs/security-reviews/central-same-site-write-gate-2026-10.md`](security-reviews/central-same-site-write-gate-2026-10.md).

## Account lockout (SOC 2 CC6.3)

Brute-force / credential-stuffing protection on the **local-password** login
path (`POST /login`). OIDC delegates throttling to the IdP; the MFA
code-verification path has its own per-token failure rate-limit — neither is in
scope here.

- **Two tiers (#10879).** Each attempt is counted twice:
  - per **(account, source)**, in `auth.login_source_attempts` (auth migration
    v6). The source is the resolved login client key (see "One login client
    key": canonical IPv4, IPv6 /64, a declared proxy's `X-Forwarded-For` entry,
    or `unattributed`). The source threshold locks that source out of the
    account.
  - per **account**, in `auth.users.failed_login_count` /
    `last_failed_login_at` / `locked_until`. The account threshold refuses every
    source the account does not recognise.

  A non-existent username has no row in either, so spraying random usernames
  neither locks a non-existent account nor grows storage (anti-enumeration).
- **Recognised addresses.** A source that completed a password sign-in to the
  account (the session mint, after MFA where MFA applies) is recognised for 30
  days; up to 16 are kept per account. An account lock does not refuse a
  recognised source, which is still bound by the source threshold.
  `unattributed` is never recognised.
- **Policy** is config, not schema, so operators retune without a migration:
  - `--auth-lockout-threshold` (`YUZU_AUTH_LOCKOUT_THRESHOLD`, default `5`,
    `0` disables both tiers): failures from one source before it is locked.
  - `--auth-lockout-account-threshold`
    (`YUZU_AUTH_LOCKOUT_ACCOUNT_THRESHOLD`, default `100`): failures on one
    account, from all sources, before unrecognised sources are refused. Boot
    fails when it is below the source threshold while that is above 0.
  - `--auth-lockout-window-secs` (`YUZU_AUTH_LOCKOUT_WINDOW_SECS`, default
    `900`): the lock duration of both tiers, the idle time after which a source
    count restarts, and the length of the account window. A lock **auto-expires**; it is never permanent. The
    posture is logged once at boot for CC6.3 evidence.
- **Concurrency: the attempt is reserved in the database before it is verified
  (#8215).** A *check-then-act* flow would let a synchronized burst for one
  username all pass a stale check. `AuthDB::reserve_password_attempt` instead
  runs one transaction: `SELECT ... FOR UPDATE` on the `auth.users` row, then
  one CTE statement (`kReservePasswordAttemptSql`) that reads the source row,
  decides, writes both tiers and evicts, all on the database `now()` (#3715).
  A live source lock refuses. A live account lock refuses an unrecognised
  source. Otherwise both counters go up, each arming its lock at its threshold
  and each restarting at 1 when its lock expired. The source count also restarts
  when its last attempt is older than the window. The account count restarts
  when it is 0 or its first counted attempt is older than the window
  (`auth.users.failed_login_window_started_at`), so the account threshold means
  that many within one window. A live account lock is never extended.
  `verify_password_with_lockout` order is: sso-only gate, PBKDF2 lane slot,
  reserve, verify, refund. A refused attempt answers the uniform `401` with no
  hash and no strike; an unknown or inactive name writes nothing and takes the
  dummy-hash path; **a reserve error is fail CLOSED (`503`, nothing verified)**.
  The row-lock wait is bounded by a transaction-scoped `lock_timeout` (150 ms,
  mapped to `RowLockTimeout`, 503 degrade label `row_lock_timeout`). There is no
  per-process lock.
- **Refund.** A verified password subtracts the source count the reserve
  returned from the source row, and what the source row lost from the account,
  clamped at 0, lifting a lock only when its count is under its threshold. A
  transient verify failure or an exception between reserve and verdict (the
  `ReservationGuard`) refunds exactly 1 from both. A correct password retries a
  failed refund once (StoreBusy / RowLockTimeout, no sleep).
- **Skipped entirely** for the sso-only break-glass account (no read or write in
  either tier) and when the source threshold is 0.

### What bounds guessing, and what denial remains

Defaults T = 5 (source), A = 100 (account), up to 16 recognised addresses.

- A locked source adds nothing to the account counter, so one address
  contributes at most T per window while no sign-in from it succeeds. A success
  gives back that address's attempts, so a guesser sharing an address with a
  user who keeps signing in gets up to T - 1 more after each sign-in.
- Unrecognised sources together get at most A attempts, then the account refuses
  them all for one window.
- Each recognised source gets at most T per window, and becoming recognised
  needs the password (and the second factor where MFA applies).
- So one account sees about **A + 16 x T = 180 guesses per window**, whatever
  the number of addresses. A one-tier lock at T allows 5; this design allows
  about 20 times that (100 + 16 x 5 against 5), in exchange for moving the
  denial off the account.
  The account window is fixed from its first attempt, so a burst that straddles
  two windows can reach about 2 x A from unrecognised sources in a shorter span.
- A success gives back only its own source's strikes. Where the two counters
  restarted at different times, the account can also lose up to T - 1 strikes
  that other sources made, per success.
- **Denial is moved, not removed.** Users behind one shared address (NAT, a VPN
  egress, a proxy that is not declared) share one source, and 5 wrong passwords
  from there lock that address out of the account. A source the account has not
  recognised can be refused by 100 failures within 15 minutes of the first,
  which takes at least 20 source keys (an IPv6 /64 is one key, so one larger allocation supplies many). A guesser can stay just under 100 in every
  window and never lock the account. A password reset forgets every recognised address, so until the
  owner signs in again they are one more unrecognised source.

### Rows, retention and eviction

- Rows are created only for existing active accounts, and only for an admitted
  attempt or a completed sign-in.
- Each admitted attempt keeps the newest A unrecognised rows of the account
  (deleting at most 64 per attempt); a sign-in keeps the newest 16 recognised.
  An account therefore holds at most A + 16 rows.
- Every password attempt on an account, admitted or refused, deletes that
  account's rows whose last attempt and recognition are both older than 30 days
  and which hold no live lock. No background job deletes rows, so an account
  nobody signs in to keeps its rows until a password reset or change, or
  deactivation. With lockout off (`--auth-lockout-threshold=0`) no attempt is
  recorded and none is deleted by age.
- That age delete carries no `docs/clock-guarded-retention.md` guard, by
  decision: it reaches one account's bounded set of throttle rows. A forward
  database clock step ends locks early and makes an account forget its
  recognised addresses.
- A source is recognised only while the password its sign-in verified is still
  the account's, so a reset that commits during a sign-in is not undone.
- A self-service password change forgets every source except the one making the
  change, which stays recognised. An administrative reset forgets every one.
- A success can lift a live account lock: it gives back that source's own
  attempts, and the count can then be under the threshold again.
- Every replica must run the same `--auth-lockout-*` and trusted-proxy settings.
- Evicting a locked source row is harmless: its next attempts still count
  against the account threshold.

### Standing invariants

1. **Every write to `auth.login_source_attempts` happens under the account's
   `auth.users` row lock** (reserve, refund, recognised-address trim, eviction,
   every clear). Lock order: users row, then source rows. The SQL that writes
   the table lives in `auth_db_sql_helpers.hpp`.
2. The reserve is the lock statement followed by ONE statement. No client-side
   branching decides anything under the lock.
3. Recognition is set at the session mint, or by a self-service password change
   for the address making it; never at the password step, and never for
   `unattributed`.
4. Every path that clears a lockout reaches the source rows: admin unlock
   (counts and locks, recognition kept); password reset, reactivation and soft
   delete (rows deleted); self-change (every row deleted but the one for the
   address making it).

### Evidence

- **Admin unlock**: `POST /api/v1/users/<name>/unlock`, gated by
  `UserManagement:Write` and the MFA step-up gate. Self-target is permitted.
- **Audit**: `auth.lockout.applied` once per lock, detail
  `threshold=<N> window_secs=<S> scope=source|account source=<key>`, written
  after the arming attempt's password failed, or with `lock stands` /
  `refund failed, lock stands` when it did not fail and the lock is still in
  force. `auth.lockout.cleared` when a success gave back earlier failures
  (detail ends `scope=source source=<key>`, also when that success lifted the
  account lock), or on admin unlock and password reset. A refused attempt is counted in the metric, **not** audited
  (flood amplification).
- **Metrics**: `yuzu_auth_lockout_applied_total{scope}` and
  `yuzu_auth_lockout_blocked_total{scope}`, `scope` = `source` or `account`.
- **Residuals**: a failed refund (reason `lockout_refund_failed`) or a crash
  between reserve and refund leaves a correct-password attempt counted. A lock
  can exist with no `applied` row after (a) a crash between the arming reserve
  and the write, (b) an exception unwind whose refund fails, (c) a failed audit
  write, logged at error. The second-factor budget is separate and per account:
  someone who holds the password can lock the second factor for one window from
  any address.

## Local password change and reset (#5342, #5274)

Two REST v1 routes write a local account's password; the dashboard's Settings
→ User Management buttons call them with `fetch()` (no `hx-on` — CSP). Full
wire contract: `docs/user-manual/rest-api.md` "Users".

- `POST /api/v1/users/me/password` `{current_password, new_password}` — self-service.
- `POST /api/v1/users/{name}/password` `{new_password}` — administrative reset
  (the canonical durable-Administrator gate + MFA step-up — see "Route gates").

**One writer, one transaction.** `CredentialChangeOwner`
(`credential_change_owner.{hpp,cpp}`, #5342 Gate 8) is the only writer of
`password_hash` on an existing row — `AuthDB` has no credential-write method
(`upsert_user` is INSERT-only — `ON CONFLICT DO NOTHING`; the first-boot seed
paths only INSERT a new row). It is an ADR-0012 §3 query owner (see that ADR's
2026-10-04 Update): one pool lease, one `with_txn_for`, schema-qualified SQL
across `auth`, `session_store` and `audit_store`. Both routes reach it through
`AuthManager::commit_password_change`, which on success refreshes only this
process's caches (`users_` hash/salt, `sessions_`).

**The invariant.** A local account's credential, its session set, its
provisional MFA state, its lockout state (admin reset) and the audit evidence
for the change commit or abort TOGETHER, in one transaction holding the
`auth.users` row lock first — and every LOCAL session mint re-reads that row
under the same lock after persisting (below). Nothing proven under a retired
credential is honoured. Every enrolment
write is anchored the same way (F4, below), so the store never honours a
credential proven before the change; the only remaining window is a request a
replica admitted on a session the change is revoking before its caches saw the
revocation — the generic session-revocation propagation window (R14), not a
credential-specific one — and no compensating write exists.

The transaction, in order: `set_config('lock_timeout', …, true)` (every lock
wait bounded, txn-scoped); `SELECT … FROM auth.users WHERE username=$1 AND
is_active FOR UPDATE` — classification **under the lock**: no row → `404`;
non-local identity or provisioning source → `409 not_local`; the self route's
verified hash (`VerifiedCredential::hash_hex`, from the lockout-accounted
`verify_password` — no second PBKDF2) no longer the stored one → `409
conflict`. Then one guarded `UPDATE auth.users` (new hash/salt, `updated_at`,
the provisional TOTP secret wiped, and, on an admin reset, the account lockout
columns cleared); the account's `auth.login_source_attempts` rows are deleted
(a reset deletes all; a self-change keeps the one for the address making it); `DELETE FROM session_store.sessions WHERE username=$1`
(`session_store_sql_helpers.hpp`, the ONE copy, shared with
`SessionStore::invalidate_user` and `MfaDisableOwner`); the success audit row(s) via
`AuditStore::log_in_txn` — `user.password_change` / `user.password_reset`
(detail `sessions_revoked=N provisional_mfa_cleared=…`) and, for an admin reset
of an account that had a lockout, on the account or on any address
(`locked_until` set — even if the lock has since expired — or a non-zero
failure count), `auth.lockout.cleared` (detail
`password_reset`); and LAST the `session_meta` write-generation bump (same
helper file). An
audit INSERT failure aborts everything → `503 audit_unavailable` +
`Sec-Audit-Failed`; any other failure (lease, lock timeout, statement, COMMIT)
→ `503 store_unavailable`. A refusal changes NOTHING — the caller's session,
the target's sessions and the lockout are exactly as they were. The `503`
bodies say what is true: nothing was changed unless the server lost contact
with the database at commit; a successful sign-in with the new password
confirms the change, which is audited either way (the audit row is in the same
commit).

**Lock order** (documented in the `CredentialChangeOwner` header, and shared by
`MfaDisableOwner`; a change inverting it can deadlock in either): the `auth.users` row → `session_store.sessions` rows →
`audit_store.audit_events` (INSERT) → the `session_store.session_meta`
`write_generation` row → COMMIT. The generation row is last because every
session create and revoke in the fleet takes it: holding it while waiting on
anything else (formerly the audit INSERT, behind a lock someone held on
`audit_events`) stalled every unrelated sign-in and sign-out until the owner's
`lock_timeout` (T1′). Nothing holds `session_meta` or a `sessions` row and then
waits on `auth.users` or `audit_events`: no `session_store` transaction touches
another schema, no audit writer touches `session_store`, and the post-mint
re-read takes `auth.users` only after its session INSERT committed.
`RbacAdminAuthorityOwner` takes `principal_roles` → `auth.users` and no audit
lock; when a `SessionStore` is wired it also reaches `session_store`, only through
the `session_sql::` helpers. `deactivate_account` takes the
`session_store.session_meta` `write_generation` row last, the same position
`CredentialChangeOwner` and `MfaDisableOwner` take it in, before COMMIT. The unassign of a USER
`Administrator` grant additionally takes ALL of the target's
`session_store.sessions` rows FOR UPDATE (ordered by `token_hash`) after the
`auth.users` row and before the `rbac_meta` write-generation row, to end the
target's elevation in the same transaction, and takes `session_meta` last only
when it cleared at least one elevation (the ADR-0012 Update titled "the user `Administrator` unassign takes the target's `session_store.sessions` rows" and
the A2/A1 RBAC administration clause 1 below carry the full order). That edge is
acyclic because no single-row session writer takes an RBAC or account lock; two
multi-row writers on one user's sessions can still deadlock on row order, in
which case Postgres aborts one victim, which can be the other writer (the session reaper,
for example) and not the unassign; when it is the unassign it rolls back as a
retryable store failure. While the unassign waits on `session_meta` it holds the counted
grant rows and, once the clear changed a row, the `rbac_meta` write-generation row, so other
RBAC writes that bump the RBAC generation queue behind it for that wait, which its own
2000 ms `lock_timeout` bounds. The owner requires AuthDB, SessionStore and AuditStore on
ONE pool/database (ADR-0006; server.cpp builds all three on `*pg_pool_`); a
split fails every statement closed, never a partial write.

**A sibling owner for the factor clear (#6079 PR 2c).** `MfaDisableOwner`
(`mfa_disable_owner.{hpp,cpp}`) is the second owner that deletes session rows in its own
transaction, in the same ADR-0012 §3 cross-store owner family, and copies `CredentialChangeOwner`'s shape: one pool
lease, one `with_txn_for`, schema-qualified SQL across `auth`, `session_store`
and `audit_store`, built in `server.cpp` on the same `*pg_pool_` and audit store.
The Settings disable and `yuzu-server --mfa-reset` are its only callers (see
"Sessions ended when the CLI or Settings clears a factor" below). Its lock order
is the one above with the same acyclicity argument: the `auth.users` row (the
clear, with the recovery-code DELETE) → the `session_store.sessions` rows →
`audit_store.audit_events` (INSERT only) → the `session_store.session_meta`
`write_generation` row LAST → COMMIT. A clear of an account with no verified
factor that leaves its sessions alone (the Settings shape) takes a strict prefix
of that order: the `auth.users` row, then the audit INSERT. Like its sibling it
is safe only while AuthDB, SessionStore and AuditStore share ONE pool/database; a
split fails every statement closed (a SQL error rolls the transaction back),
never a silent partial write, but the owner would then need re-plumbing.

**The locking post-mint read.** `create_local_session(username, role,
mfa_verified, expected_hash_hex)` takes the verified hash (no default; the MFA
pending entry carries it across the TOTP round trip). After the session is
persisted, `post_mint_role_recheck` re-reads the row with
`AuthDB::recheck_role_locked` (`SELECT … FOR UPDATE`, bounded `lock_timeout`
(deliberately longer than the owner's own `lock_timeout`, so a same-account mint
queued behind a stalled change waits out its abort instead of failing closed —
R22e)) and revokes-and-denies when the role or the stored hash diverged. Because the
read is LOCKING, a credential change whose UPDATE has executed but not yet
committed makes the mint wait for that commit and then see the new hash; a
change that has not yet taken the lock will DELETE the (already committed)
session row; one that committed earlier is simply seen. A plain read here
would see the old hash past an uncommitted UPDATE whose session DELETE had
already run — the Gate 8 defect this closes. An empty anchor denies.

**MFA.** The transaction wipes a provisional (never-enrolled) TOTP secret on
both routes, so an enrolment begun under the retired credential cannot be
finished and the account's next enrolment gets a fresh secret (F1). Every
enrolment WRITE is anchored to a credential (F2/F4): the mint in
`mfa_init_enrollment` (`… WHERE mfa_totp_secret IS NULL AND mfa_enrolled_at IS
NULL AND password_hash = <anchor>`) and the enrol in `mfa_verify_enrollment`
(`… AND password_hash = <anchor>`), both with a REQUIRED anchor argument. The
login-enforcement path passes the hash its password was PROVEN against — the
bootstrap init in `POST /login` and the confirm in `POST /login/mfa/enroll`
(the pending entry carries it); Settings passes `std::nullopt`, which the store
resolves to the hash it read in the SAME call. A stale proven anchor is refused
before any reveal or mint, and a write that queued behind the credential
change's row lock re-evaluates against the committed row and lands as
`AuthDBError::CredentialChanged` — never a secret written, or an enrolment
completed, over the change. At login that is the generic `401` with nothing
revealed and no pending token kept; in Settings the fragment says "Your
password changed during enrolment — sign in again"; every site audits
`mfa.enroll.failed` result `error` detail `credential_changed`. (The `IS NULL`
pair also stops a slow init overwriting a secret a concurrent init or verify
just wrote — it re-reveals a concurrent init's secret instead.)
An ENROLLED second factor and its recovery codes are not touched by a change or
reset (F3); clearing one is `yuzu-server --mfa-reset` (an optional admin-reset
flag is a follow-up).

**Accepted residual (R11).** The admin route's durable-Administrator gate runs
before the transaction; an Administrator grant revoked in the PBKDF2 window
between the gate and the commit lets that one in-flight reset complete under
the revoked authority (the next request is refused) — the same lock-free regime
check the A2/A1 handlers accept.

**Accepted residual (R14).** A Settings MFA init or verify admitted on a
session that a credential change is revoking — on the same replica between the
change's COMMIT and its erase of the cached session, on another replica before
its next session-generation refresh (≤1 s), or a request admitted before the
COMMIT whose own store reads land after it, bounded by the store's read timeout
plus its one retry, ≈4.2 s — mint only — anchors to the NEW hash it reads and so
can mint and, with a second such request, enrol a secret. A mint alone makes the
account's next enrolment re-reveal that provisional secret, so a secret the
revoked session's holder saw can be enrolled by the legitimate user. The same
window also covers `POST /api/settings/mfa/recovery-codes` and `/disable`. That
is the generic session-revocation propagation window, not a credential-specific
one. The controls are the compromise runbook (`yuzu-server --mfa-reset`) and
the `mfa.enroll.*` audit rows adjacent to `user.password_reset`; full closure
is a fifth credential-change owner step or a current-password field on the
Settings enrolment form (#5392).

**Route gates** (`rest_api_v1.cpp` `register_password_routes`): interactive
cookie sessions only — any MCP tier, service-scoped token, engine principal or
non-interactive `auth_source` is `403 token_session`; the self route
additionally requires `auth_source == "local"` (`409 not_local` for OIDC/SAML).
CSRF: `Origin`/`Referer` must be same-site (`origin_is_same_site`, honouring
`--csrf-trusted-origin`) and a cookie request lacking **both** headers is
refused. Both are decided centrally, in `server.cpp`'s pre-routing handler
(`same_site_write_gate.hpp`, after authentication and before any route; see
[Same-site gate for cookie-session writes](#same-site-gate-for-cookie-session-writes));
the per-route copies, this one included, are defence in depth. Invariants: the
header banner of `same_site_write_policy.hpp`. `Content-Type` must be `application/json`
(`415`). The admin route then runs the **canonical durable-Administrator gate**
— `is_rbac_administrator(kRest)` (`rbac_admin_predicate.hpp`, the A2/A1
predicate) followed by `check_caller_authorized_under_current_regime`,
REPLACING `perm_fn`, for every target: RBAC off, the caller's own local account
must hold the admin role (an OIDC session whose `admin` role came from IdP
group mapping does not — its `auth.users` row says `user`); RBAC on, the caller
must hold a user-principal `Administrator` grant. A JIT elevation or a custom
role holding `UserManagement:Write` is `403 durable_admin_required`; a store
that cannot confirm is `503 admin_gate_unavailable`. It refuses a self-target
(`403 self_target`, via the shared `is_self_target`) so a hijacked admin cookie
cannot re-key its own account without the current password, and the configured
break-glass account (`403 break_glass_target`) so a compromised IdP cannot
invalidate the sealed escape hatch — both before step-up. The body is parsed
with a non-throwing, type-guarded parse and never echoed; body/policy `400`s
are not audited; passwords, hashes and lengths never reach a log or audit row.
Every audit row both routes write names the principal captured at the start of
the request (refusals via `AuthRoutes::audit_log_for_principal`; the
in-transaction success rows from `make_audit_event_for_principal`'s template). (The session-revoke routes
`DELETE /api/v1/sessions/me` and `DELETE /api/v1/sessions?username=` still
write their row after revoking the caller's own session, with an empty
principal — #5358.)

**Lockout.** The self route's current-password check runs through
`AuthRoutes::verify_password_with_lockout` — the database-reservation
lockout section extracted from `/login`, behaviour-preserving, and the ONE copy
(no second reservation section). A wrong current password is counted at its
reservation exactly like `/login`; a locked account answers the SAME `403` "current
password is incorrect" as a wrong password (audit detail `account_locked` vs
`wrong_current` records the truth). Its store-unavailable branches count under
`yuzu_auth_secret_unavailable_total{route="password_change"}` /
`yuzu_auth_read_degrade_total{route="password_change",reason}`. Under
`--auth-mode=sso-only` the same section runs `/login`'s hardened-mode gate
(`AuthRoutes::sso_only_local_password_gate`) before PBKDF2: only an ARMED
break-glass account may change its password; a disarmed one gets
`403 sso_only_local_disabled` with no password evaluated and no strike. A
verified current password clears a non-zero failure counter exactly as a
successful login does (`auth.lockout.cleared`, detail
`reset_on_password_change`) — before the write, so it stays cleared even if the
write is then refused. Response timing can still tell a locked account from a
wrong password, on `/login` and here alike (#5364).

**Sessions and lockout.** The self route issues **no** replacement session: on
success it answers with a clearing `Set-Cookie` (`Max-Age=0`) and
`session_reissued:false` — the user signs in again with the new password (a
refusal never clears the cookie: nothing changed). The admin reset clears the
target's lockout inside the same transaction; `lockout_cleared` is `true` only
when a lockout existed and was cleared (then an `auth.lockout.cleared` row is in
the same commit). It reports `api_tokens_active`
(`ApiTokenStore::list_active_for_principal_checked`; `null` +
`api_tokens_unknown` when the read fails) — tokens are deliberately not
auto-revoked.

**#5274 — the config file can no longer shadow the AuthDB.** Before this change
`find_user_or_hydrate` was cache-first, and `users_` is seeded from
`yuzu-server.cfg` at boot (before `set_auth_db`) and never overwritten by a
hydrate; the post-verify recheck compared role/active, never the hash. So after
a password change (a) every restart re-seeded the OLD cfg hash, which then won,
and (b) a second replica kept its cached old hash until restart. Now, with an
AuthDB wired, `find_user_or_hydrate` reads the AuthDB and **never consults
`users_` for credentials** (the `get_user_role` "always authoritative"
precedent); `users_` remains the store only in cfg-only (no-AuthDB) mode. And
`recheck_role_locked`'s row-locked `SELECT ... FOR UPDATE` now also returns
`password_hash`; the credential check **denies** if it differs from the hash
just verified: `verify_password` returns `kCredentialChanged` (a change
committed mid-login), which is transient — `/login` answers `503` +
`Retry-After` with no lockout strike and no `auth.login_failed` row, and the
user retries; no re-verify. Counted by
`yuzu_auth_credential_changed_during_verify_total`. The cfg file is therefore
seed-only by construction: an operator can no longer reset a password by
editing it, and a password rotated that way before this change reverts on
upgrade to the stored one (behaviour change — see
`docs/user-manual/upgrading.md`). The Windows server installer, while it
shipped (it was discontinued by ADR-0035), refused a password on an upgrade
for the same reason (exit code 11). cfg-only non-admin accounts are a
separate gap, mitigated by #5343: only the cfg admin is provisioned on a fresh
database, so the second first-run account and the installer's `/OPERATOR_USER`
could never sign in on Postgres, and both generators were removed (a hand-written
cfg-only entry still cannot sign in, and is named in a boot warning) (first-run setup
creates the administrator only; further accounts come from Settings → User
Management). A cfg entry that has no `auth.users` row is named in a warning at
boot (`AuthManager::report_stale_cfg_credentials`; no metric).

**The cfg file is still a bootstrap credential.** It seeds the first
administrator whenever the `auth` schema is empty, so an empty-database
rebuild (a lost or recreated Postgres, a restore onto a fresh database)
re-seeds whatever password hash the file holds — typically the original
first-boot password, not the current one. Protect the file like the
credential it is (the Windows installer locks it to Administrators and SYSTEM),
and change the administrator password in the product after any rebuild. At
boot, after `set_auth_db`, `AuthManager::report_stale_cfg_credentials` compares
each cfg entry's hash with its `auth.users` row and logs a WARN naming every
account whose stored credential differs ("#5274 cfg is seed-only; stored
credential wins"), setting the gauge `yuzu_auth_cfg_credentials_stale` to their
count. It writes no audit row (#5361).

**Password policy.** `password_policy.hpp` is the ONE length policy:
`kMinPasswordBytes = 12`, `kMaxPasswordBytes = 1024` (bytes). It replaces the
three hand-copied `< 12` checks; `/login` answers an over-max password like a
wrong one without running PBKDF2. Body cap: `kBodyCapTable` row `/api/v1/users`
(any method, 16 KiB, `path_class="users"`). The Compose Wizard does not yet
enforce it (#5363). (The discontinued Windows server installer enforced it.)

**No MCP twin** (ADR-1005 parity-ledger `exception:` rows,
`docs/api-parity-ledger.md`). Self-service change is permanently excluded: an
MCP caller is a token, not the human, so a token able to change its owner's
password converts token compromise into account takeover. Admin reset is
deferred: `UserManagement:Write` is approval-gated at the supervised MCP tier,
and an approval ticket persists the tool's `canonical_args` in plain text
(`approvals.scope_expression`) and renders them to approvers — a password
argument would be stored and displayed. The intended follow-up is a
temp-password MCP tool that takes no password argument (a server-generated
temporary password plus a must-change-at-next-sign-in flag, auth schema v3 —
#5357).

**Metric.** `yuzu_auth_password_changes_total{kind="self"|"admin", result="ok"|"denied"|"error"}`.

## Inactivity (idle) session timeout (SOC 2 CC6.3)

`/auth-and-authz` skill gap matrix P1 #8. A **sliding** idle window that
invalidates an operator dashboard cookie session after a period of inactivity,
*under* the absolute 8-hour session lifetime (`kSessionDuration`). Wires the
previously-reserved `sessions.last_activity_at` column end-to-end.

- **Config** — `--session-inactivity-secs` (`YUZU_SESSION_INACTIVITY_SECS`),
  `Config::session_inactivity_secs`. **Default 0 = disabled** (opt-in): the
  absolute lifetime already exists and an idle-logout that drops a legitimate
  user mid-coffee-break is a behaviour change, so it is off unless an operator
  turns it on (recommended `900` = 15 min). Boot posture is logged for CC6.3
  evidence. Enabling it satisfies the CC6.3 inactivity-timeout control.
- **Durable since HA WS-1/1a (ADR-2002 §4).** Operator sessions are durable
  Postgres rows in `SessionStore` (schema `session_store`); `AuthManager`
  write-throughs every session and validates against it, with the in-memory
  `AuthManager::sessions_` map serving as a generation-gated process-local
  cache (see "Durable operator sessions" below). The idle state
  (`last_activity_ms`) is a durable row column **authored from Postgres `now()`**
  (GREATEST-clamped, monotonic) via `SessionStore::touch_activity`, which
  deliberately does NOT bump the write-generation (a slide is not an authz change,
  so it never invalidates any replica's cache). The idle window is adjudicated
  against a **local monotonic (`steady_clock`) anchor** derived from the DB clock
  at cache-populate (`derive_session_deadlines`), so it survives a replica
  restart/failover and ages identically on any replica under arbitrary cross-host
  skew (DB-clock authority, #3715). (Before HA WS-1/1a the idle state lived only
  in-memory on a monotonic `steady_clock`; it is now a durable DB-clock-authored
  column adjudicated on a derived steady deadline, with the JIT-elevation/MFA
  windows carrying the same treatment plus hard authored-width ceilings — see
  below.) `AuthManager::session_inactivity_` holds the configured window (set once
  at startup via `set_session_inactivity`).
- **Only the operator's own requests slide the window.** `AuthRoutes::resolve_session`,
  the cookie chokepoint, reads the session with `session_touch_for_request`
  (`request_activity.hpp`): `SessionTouch::kNone` (same verdict, no slide, no
  durable touch) for a request carrying `X-Yuzu-Automatic` and for the three
  event-stream paths (a browser `EventSource` cannot set a header), else
  `kSlide`. The header is client-supplied and never changes what is admitted:
  it can only stop a session being extended and turn the refusal of an unreadable
  session into a `503` (below). The one client-side place is the shell's `kActivityScript`
  (`app_shell.cpp`): it wraps `XMLHttpRequest` and `fetch` and marks a
  same-origin request made more than 5 s after the last trusted input event (or
  accepted `confirm`/`prompt`). A marked `GET` answered `401` sends the page to
  `/login`; htmx requests follow their `HX-Redirect` instead.
- **An unreadable session is not a signed-out one.** When a request the page made
  by itself (marked, or an event-stream path) carries a cookie whose session row
  or account state cannot be read, the pre-routing handler and
  `AuthRoutes::require_auth` answer a retryable `503` (`retry_after_ms` 5000), with
  no `HX-Redirect`, so the page stays and typed input is kept
  (`AuthRoutes::session_unreadable`, `respond_session_unreadable`). A session
  known to have ended (absent, expired, idled out on a row that was read, account
  inactive, or one this server was told to end: Open streams, item 5) is still `401`, and the operator's own requests are answered `401` in
  both cases (`POST /logout` aside, below).
  `tests/test_session_activity_marker.py` fails a page without the shell, a
  request mechanism the script does not wrap, and an unlisted stream URL.
- **Sign out reaches its handler.** The pre-routing handler resolves through
  `AuthRoutes::resolve_session_or_sign_out`: `POST /logout` with a session cookie
  that cannot be resolved, but is in this server's record of admitted sessions
  (ended entries included), passes with a placeholder that names no principal and
  has an empty `auth_source`, so the same-site gate treats it as a cookie
  session. Any other unresolved cookie gets the ordinary unauthenticated answer:
  no audit row and no store write; the only thing that can be kept is the
  in-memory record described next. So while the store cannot be read, a
  server that has not admitted the session (restart, another replica, record
  full) cannot complete the sign-out: it answers a `503` that says so
  (`SignOutUnreadable503`), not the sign-in redirect, and writes no audit row or
  analytics event. If the request passes the same-site predicate
  (`browser_write_is_cross_site`) it records the token hash in memory
  (`AuthManager::record_unadmitted_sign_out`): at most 10,000 entries, each
  expiring after 8 hours, the longest a session can live (an expired one is removed
  only when room is needed), live ones never evicted, nothing
  changed when full (one warning log), no session-cache epoch bump. Such a
  session is then refused on every read but the sign-out's own, so once the store
  answers a retry deletes the row and is audited. A restart forgets the record,
  and no other server has it.
  `AuthManager::sign_out_session` then deletes the
  row. If the delete fails, a server with a record of the session refuses it
  outright, readable store or not, until its absolute expiry or a restart, and
  answers `503` with the cookie kept; a retry deletes the row. Only this explicit
  sign-out refuses a session that way: a failed revoke-all, role change or the
  undo of a refused sign-in does not. A cookie that names no row is not deleted, except
  that a sign-out whose handler could not read the session or its account skips
  that check and deletes regardless, so an absent row then reads as signed out and the
  delete advances the store generation.
- **Enforcement is in `validate_session`** (the same place the absolute
  `expires_at` is checked, and which already conditionally upgrades its shared
  lock for the opportunistic reap). When the feature is on: a session idle
  longer than the window is **rejected and evicted** (the reap re-reads
  `last_activity_at` under the write lock so a concurrent touch at the boundary
  doesn't kill a now-active session); an active one has `last_activity_at`
  **slid forward** (the window slides). **The touch is throttled** — the window
  is advanced (which needs the exclusive lock) at most once per
  `touch_granularity` (a quarter of the idle window, capped at 30 s), so a burst
  of requests for an active session stays on the **shared** lock rather than
  serialising on `mu_`; `last_activity_at` therefore lags real activity by at
  most the granularity (far inside any minutes-scale window, so an active session
  is never wrongly evicted — idle-out fires within `[window − granularity,
  window]`). The idle-*disabled* small-map read stays a pure shared-lock path (no
  behaviour change for deployments that leave it off).
- **A stream re-check is not activity.** `AuthRoutes::stream_authority` reads the
  cookie session with `SessionTouch::kNone`: the same verdict, with no slide, no
  `touch_activity` write and no cached entry replaced. A synchronous workflow
  run's per-step check still counts.
- **Open streams.** The three event streams are re-checked by `stream_revalidate` (the bound and
  the close reasons are in "SSE stream revalidation and lifetime" in
  `docs/executions-history-ladder.md`). A cookie session this server was told to end (sign-out,
  revoke-all, account removal, role or password change, MFA disable, deprovision), or has itself
  read as absent, idled out on its row or belonging to an inactive account, gets no
  unreadable-store grace: the next re-check closes it, whether or not the durable delete
  succeeded. An elevation clear ends no session and keeps the grace. For this `AuthManager`
  records each admitted session's token key and account until the session's absolute expiry, at
  most 100,000 per server; an entry for a session that has ended (signed out, revoked) is kept
  until that session's original expiry, so sign-in and sign-out churn consumes the bound for up to
  8 hours; a session that does not fit is still admitted but not recorded (one warning per such
  period, no metric), and until it would have expired a session without a record gets no grace. A
  session whose admission overlapped a cache invalidation also gets none until a later undisturbed
  read of its row. A sign-out or revoke made on another replica, or by `yuzu-server --mfa-reset`,
  that this server has not read before the store stopped answering cannot be known, and that
  session's stream gets the grace. An open stream does not keep an idle session alive, and closes
  once it idles out.
- **Scope: cookie sessions only.** API tokens and MCP tokens resolve through
  `synthesize_token_session` (their own store), never `validate_session`, so a
  long-lived automation token is **never** idle-timed-out. OIDC sessions are
  subject to the same idle window but the user simply re-authenticates via SSO.
- **Durable mirror (HA WS-1/1a).** A throttled touch advances the durable
  `last_activity_ms` column via `SessionStore::touch_activity`, at most once per
  session per `kActivityPersistGranularity` (60 s), so the sliding update is not
  a per-request SQL write and — because it does NOT bump the write-generation —
  never invalidates any replica's validate cache. `last_activity_at` therefore
  survives a restart (unlike the pre-HA in-memory state, which reset on
  restart). The session surface lives on the dedicated `SessionStore`, never on
  `AuthDB` (which has no session table — see "AuthDB — persistent authentication
  store" below). Idle expiry is not separately audited (neither was absolute
  expiry) and emits **no Prometheus counter** — the observable signal is the
  `auth.login` audit row on re-authentication.

## MFA / TOTP (v0.12+, SOC 2 CC6.6)

Full design: `docs/auth-mfa-design.md`. Summary:

- **RFC 6238 TOTP** (HMAC-SHA1, 30 s step, 6 digits, ±1 step skew with
  replay protection). 10 single-use base32 recovery codes per
  enrollment, PBKDF2-SHA256 hashed.
- **Enrolment by an administrator for its own account** via Settings → Security and sign-in → Two-factor sign-in (the Settings enrolment routes are administrator-only; a non-admin enrols only at sign-in, when `--mfa-enforcement` protects it).
  One-time `otpauth://` reveal in the same `<div class="token-reveal">`
  pattern as API-token issuance.
- **Login challenge** — `POST /login` returns HTTP 202 +
  `mfa_pending_token` (opaque, in-process, `cfg.mfa_login_pending_secs`
  TTL) when the user has TOTP enrolled; browser swaps to a TOTP form
  and posts to `POST /login/mfa`. Recovery codes share the same
  endpoint.
- **Storage — encryption-at-rest SHIPPED (ADR-0010).** `auth.users.mfa_totp_secret`
  (BYTEA) is envelope-encrypted via `pg::SecretCodec` — AES-256-GCM, DEK
  wrapped by the `FileKeyProvider`-custodied install KEK, AAD-bound to
  `{"auth", "users", "mfa_totp_secret", <row id>}` so a ciphertext blob
  cannot be swapped between rows. This landed with the `auth`/`scim_store`
  Postgres cutover (ADR-0006 Wave 3) and is `SecretCodec`'s **first real
  consumer** (ADR-0010 was accepted with no production caller until this).
  The SQLite-era `auth_kv` scaffolding table this doc previously described as
  the planned mechanism was **not** carried into the Postgres schema — it was
  unused scaffolding, superseded outright by `SecretCodec`. A store/decrypt
  failure on this column (tamper, wrong/rotated KEK, corrupt blob) surfaces
  as the distinct `AuthDBError::SecretUnavailable` and every MFA reader fails
  **closed** on it — see "MFA fails closed on secret-read failure" below;
  this is a hard invariant, not an implementation detail.
- **Everything else stays a verify-only hash** — password hashes, recovery
  codes, enrollment tokens, and SCIM bearer tokens are unaffected by
  `SecretCodec`; there is nothing to decrypt for a one-way hash.
- **CLI flags / Config** — `--mfa-enforcement <optional|admin-only|required>`
  (PR 1 honours `optional` only), `--mfa-step-up-window-secs` (default
  300), `--mfa-login-pending-secs` (default 120).
- **Step-up on high-risk surfaces** — `cfg.mfa_step_up_window_secs` (300 s
  default) controls how long after a TOTP proof high-risk endpoints
  accept the session as "stepped up." PR 2 introduced the gate on 11
  sites and the `/login/mfa/stepup` proof route; it covers 65 mutating
  routes (62 enforced by the chokepoint plus the 3 JIT-elevation routes) (user delete and role change, token, session, engine-principal,
  RBAC-assignment and enforcement-toggle lifecycle, password reset and
  unlock, Guardian rule write / push / policy-generation raise and guard update / delete,
  Guardian Baseline create / update / deploy / delete,
  removals-feed epoch bump, outbound request submit, outbound batch submit,
  outbound pack import, software-package write, software-deploy start, approval approve and reject
  (`POST /api/approvals/{id}/approve|reject`), MFA recovery-code
  regeneration and MFA disable, JIT elevation). 62 are enforced by the
  central chokepoint described under "MFA step-up chokepoint" below (60
  `kRequired` rows and the 2 `kFactorCredential` rows, MFA recovery-code
  regeneration and MFA disable); the three JIT-elevation routes apply their
  own stricter gate in the handler.
  Other mutating routes and all MCP tools are not MFA-step-up gated in
  this release.
- **OIDC `amr` short-circuit** (PR 3) — `IdTokenClaims.amr` parsing so
  IdP-asserted MFA skips the local TOTP step.
- **MFA fails CLOSED on a secret-read/decrypt failure (ADR-0006/0010
  hardening, shipped with the Postgres cutover).** `AuthDBError::SecretUnavailable`
  is a distinct outcome from both "not enrolled" and "code rejected" — it
  means `mfa_totp_secret`'s envelope could not be read/decrypted (Postgres
  outage mid-read, tamper, an unresolvable/rotated KEK, a corrupt blob) while
  `mfa_enrolled_at` says the account IS enrolled. Every reader that touches
  the secret (`mfa_status`, `mfa_verify_login_code`, `mfa_verify_enrollment`,
  `mfa_init_enrollment`'s provisional-reuse arm) returns this distinctly, and
  every caller (`auth_routes.cpp`'s `/login/mfa` + `/login`'s MFA-pending
  branch, `mfa_step_up.cpp`'s `require_mfa_step_up`, `settings_routes.cpp`'s
  MFA fragment + enrollment routes) maps it to a **503** (retry/alert) —
  **never** to "not enrolled" (which would silently drop an enrolled
  privileged account's second factor and let a password-only login mint a
  session) and **never** to "code rejected" (which would burn one of the
  user's limited verification attempts against a transient outage). This
  closes a pre-existing latent MFA-bypass class: before this hardening, ANY
  read failure on the enrollment state collapsed to "not enrolled" by
  omission, and a Postgres substrate makes read failures during a network
  partition or failover materially more likely than a local SQLite file ever
  did — the fail-closed handling was bundled into this migration precisely
  because the substrate change made the gap exploitable, not merely
  theoretical.

### MFA step-up chokepoint

Whether a mutating route needs a fresh MFA proof is decided in one place, not
by each handler.

- **One table.** `step_up_policy.hpp`'s `kStepUpPolicy` classifies every
  mutating (`POST`/`PUT`/`PATCH`/`DELETE`) route by its exact `(method,
  registered pattern)`; there are no prefixes or wildcards. The classes are
  `kRequired` (a fresh proof is needed; 60 rows), `kFactorCredential` (the two
  rows that issue or retire a second factor, recovery-code regeneration and MFA
  disable: a fresh proof bound to the current factor, a local interactive
  session only, and never the window-0 hatch; a `static_assert` closes the class
  to those two rows, which together with the 60 are the 62 enforced routes),
  `kOwnGate` (the three JIT-elevation routes,
  whose handler applies a stricter gate that the chokepoint leaves alone),
  `kExempt` (a recorded reason: pre-session, self-service, read-shaped,
  execution governed by the dispatch ladder, and so on) and a transitional
  class (`kPendingRuling`) for routes whose classification is still being
  decided, which the chokepoint treats as exempt: 73 REST rows today, a count
  pinned in a `static_assert` (`kPendingRulingMax`) that can only shrink. The
  table has 289 mutating REST rows: 60 `kRequired`, 2 `kFactorCredential`, 3 `kOwnGate`,
  151 `kExempt` and 73 `kPendingRuling`. Policy fragment create and re-approve, the two routes
  that store a fragment's authorised-pair record, are exempt under their own class
  (`kPolicySnapshotApproval`, owner ruling 2026-12-02); the rest of the policy routes are
  `kPolicyLifecycle`.
- **Where it runs.** In `run_post_read_stage` (`step_up_wiring.hpp`), the
  body of the post-read stage `server.cpp` installs through
  `PostReadStageRegistry` and the route sink runs in front of every handler
  registered through the sink: after the route is matched and the body is read
  (and after the post-read body cap, which lives in the same function), before
  the handler. Coverage is per route registered through the sink, not
  server-wide: the stage is installed before the first route (`install` throws
  if the server already has a route recorded, and `ScopedPostReadStage` owns the
  registration), and the sink fails closed, so registering a route on a server
  with no stage installed throws and a route owner on such a server cannot serve
  an ungated route; the plaintext redirect listener is the one production
  server built with the explicit `StageRequirement::ExemptNoStage`. A route
  registered on the server outside the sink would be neither wrapped nor
  inventoried; a best-effort source scan flags literal verb calls on `web_server_->` and
  `redirect_server_->`, literal-path mutating registrations (Post, Put, Patch, Delete) on any
  receiver other than `sink` in sources, any literal mutating registration in a header (so an alias
  with a literal path is seen), and any second `ExemptNoStage`. It does not see an alias with a variable path, a
  `ContentReader` overload or a custom-method route (a review concern). The stage is not
  httplib's `set_pre_request_handler`, which runs before the body is read from
  cpp-httplib v0.47.0. The order for a `kRequired` route is therefore: session
  resolution (`401` when there is none), for a cookie session the server-wide
  same-site gate (`403` `cross-site request refused`; pre-routing, see
  [Same-site gate for cookie-session writes](#same-site-gate-for-cookie-session-writes);
  a token caller skips it), step-up (which reads neither `Origin` nor
  `Referer`), then the handler's own checks (permission or durable-administrator
  check, the route's own same-site copy as defence in depth, self-target and
  break-glass-target checks, body policy). A caller
  with a stale or absent proof is answered with the step-up envelope before
  the handler's `403` would have fired; an MFA-enrolled non-administrator who
  calls an administrator route directly is asked to step up first and then
  receives the handler's `403`. The decision depends only on the caller's own
  session, so it discloses nothing about the target.
- **Outcomes.** The proof semantics are those of `require_mfa_step_up`,
  unchanged apart from the engine denial below: API-token and MCP-token
  sessions pass without a proof; a SAML session gets `403` (no SAML MFA
  attestation in this release, #4935; the remediation says SAML sessions
  cannot satisfy step-up (re-authenticating does not help) and to use an
  existing untiered, unscoped API token where the route accepts one, or ask
  an administrator); a
  local account with no enrolled factor passes; a local account WITH an enrolled
  factor is judged on the proof stored with its session as well (see
  "Factor-generation binding of MFA proofs" below): a missing, unbound or
  other-factor proof is `401`, and an unreadable stored proof or an unenforced
  binding trigger is `503`; an OIDC session is judged on
  its `amr` proof and `--mfa-enforcement`; a stale proof is `401` with
  `meta.challenge_url`; a store or decrypt failure while reading enrollment
  state is `503`. On the two `kFactorCredential` rows only a LOCAL session can
  pass: an API-token or MCP-token session (which passes every other row, because
  issuing the token was its step-up moment), an OIDC session and a SAML session
  are refused `403` `managing an account's second factor requires a local
  interactive session` (audit `reason=factor_credential_requires_local_session`),
  because a bearer that passes would hand an administrator token a current-factor
  recovery set with only a password. Engine principals are refused `403` on every `kRequired`
  route (verdict `kEngineDenied`, audit `reason=engine_principal_denied`),
  before any RBAC grant is consulted and without an MFA store read, once the
  engine's credential has resolved and the pre-routing gates (on-behalf
  rejection, rate limit, the `401` for no session, the engine quota `429`) and
  the null-store check below have passed. The credential is resolved by
  pre-routing authentication, which reads the store: during a database outage
  an engine token is not resolved (like a session) and the request gets the
  unauthenticated `401` `unauthorized`, with no step-up envelope, no engine
  quota and no step-up audit row (fail-closed, but a different status class
  from the denial): a non-interactive bearer cannot satisfy a TOTP challenge, and the
  refusal does not depend on the grants it holds. This changes the engine
  audit shape on these routes: the denial is the generic
  `mfa.step_up.required` row (`result=error`), and the per-route handler row
  (`result=denied`, detail `engine_session_denied`) and its older body text
  are no longer produced there, so SIEM rules keyed on them need updating.
  `--mfa-step-up-window-secs 0` (or less) disables the stale-proof requirement and
  the binding check on the 60 `kRequired` rows, but neither the engine denial nor
  the null-store check below. The escape hatch precedes the SAML denial and the
  store read in `decide_step_up`, so at a window of 0 or less SAML sessions pass
  all 60 `kRequired` routes and the authentication store is not read; no stale
  proof is refused (so none is recorded), while engine denials and unwired-store
  refusals are still recorded. The two `kFactorCredential` rows ignore the hatch:
  they always use the approver window (`min(window, 300)`, and 300 when the
  setting is 0 or less), so a password-only or surviving single-factor session
  cannot regenerate or retire a factor while the gate is switched off. The elevation routes use the global window when it is positive
  and substitute 300 s when it is not (`kElevationStepUpWindow` in
  `auth_routes.cpp`); a positive window below 300 s is used as it is, so this
  is a substitution, not a floor.
- **Fail closed.** A `kRequired` route reached with no wired authentication
  store (a null `AuthDB`) answers `503` and writes an `mfa.step_up.required`
  audit row with `result=error` and `reason=auth_store_unwired`; it never
  passes. This is a defensive state (a boot-wiring fault, or a build that wires
  no store), not a condition an operator sees after a normal boot. That check runs before the verdict, so it applies to any caller that
  reaches it and even when the window is disabled. A store that is wired but
  unreadable (an `mfa_status` failure) answers `503` only to local sessions,
  the one class that reads it, with `reason=mfa_status_unavailable`; token
  callers pass before any store read, OIDC never reads the store, SAML gets
  its `403`. Any other read failure of a local session is a `401` whose
  remediation names the store, counted as `refused`. An
  unexpected exception while the check evaluates a row, or a session that cannot be
  fingerprinted, is the same `503`,
  rendered for the request's surface like any other refusal, with
  `reason=chokepoint_exception` in a best-effort audit row and the session's
  own source on the metric (`other` only when no session resolved). A local
  enrolled session whose stored proof cannot be read (a degraded read, or the session store's
  rebind guard not in force), whose account's factor generation is not positive, or whose binding
  trigger is not observed in force, is the same `503` with `reason=mfa_proof_unavailable` or
  `reason=mfa_binding_unenforced`, counted
  `yuzu_auth_secret_unavailable_total{route="mfa_binding"}`; a chokepoint built
  without the stored-proof reader answers such a session `503` with
  `reason=auth_store_unwired`. A `503`
  is never conflated with the `403` of a SAML session or the `401` of a stale
  proof.
- **Decide and render are separate.** `decide_step_up` is pure: it returns a
  verdict and writes no response. `render_step_up_refusal` writes the refusal
  for an explicit `StepUpSurface` (REST/dashboard envelope; there is no
  default surface). For an htmx request (`HX-Request`) on any surface but MCP (a dashboard
  control may call an `/api/v1/` route, as Settings > Users "Revoke sessions" does) the
  refusal also carries an `HX-Trigger` error toast (the envelope's `message`, never its
  remediation), because htmx swaps no 4xx/5xx body. A `fetch` request sends no `HX-Request` header and gets no toast. The
  Guardian page's Edit and Delete controls are of that kind: they use
  `YuzuDialog.request` (`static/yuzu-dialog.js`) to call
  `POST /fragments/guardian/guard/{id}/update` and `/delete`. On a `401` with
  `meta.mfa_step_up_required` and the `/login/mfa/stepup` challenge the dialog
  opens a nested "Confirm it is you" modal and replays the original request
  once on a valid code; a wrong code shows "That code was not accepted. Check
  it and try again." in the modal, a `503` from `POST /login/mfa/stepup` shows the server's own
  `error.message` instead (before verification, "authentication store is temporarily unavailable" or
  "auth_db unavailable": the code was not checked and an immediate retry is fine; after it, "Your code was
  accepted but could not be recorded. Wait for the next code and try again.": the code is spent, so the
  same code is refused as a replay and the response carries no `retry_after_ms`; the dashboard and Settings
  prompts show the same text), and Cancel returns to the outer dialog with
  the envelope message ("MFA step-up required"). A `403` or `503` is shown by
  the dialog as the envelope's `error.message`, with no toast and no prompt;
  the OIDC challenge, like any `401` without a step-up envelope, sends the
  browser to `/login`. The Console's htmx intercept (`kDashJs8`) is a separate
  path, described in `docs/user-manual/authentication.md`. Every refusal
  carries an `X-Correlation-Id`
  response header equal to the body's `correlation_id`. The step-up check's own
  refusal log lines are sampled, one in 100 per site; the counter and the audit rows are not.
  The audit store's per-event failure log (`audit_store.cpp`, the failed-insert and no-connection
  branches) and the `audit_log` wrapper's warning (`auth_routes.cpp`) are not sampled; the audit
  store's not-open branch only counts the failure and logs nothing (the wrapper's warning still
  fires).
- **Per request.** The verdict is never cached across requests: the
  `rotate`/`confirm` routes re-evaluate on every call, including an
  idempotent re-serve. A per-request stash lets the handler's own
  `step_up_fn` call (kept as a second, identical check) reuse the verdict
  instead of reading enrollment state a second time. One credential per
  request ("One credential per request" below) holds every later resolution to the
  credential the request was authenticated with,
  and a pass is honoured only for the principal that earned it. The stash is
  bound to the principal the central check decided on (principal class exactly, plus
  a fingerprint of principal kind, auth source and username) as well as to the
  request and the action label: a handler whose own resolved session is a different
  principal does not consume it, the pass is spent, and that session is evaluated
  afresh. For the two `kFactorCredential` rows the pass also carries the factor
  generation the check admitted (`StepUpAdmission`), handed to the handler under
  the same identity check, so only the principal that earned the pass can claim it. The request credential pin outlives the pass until the end of the
  request, so a resolution that would land on another credential returns no session
  and the route answers its ordinary no-session response (usually `401`; approve and
  reject answer `503` with `retry_after_ms` 5000 when the change falls between the
  handler's two resolutions). The documented direct validators (the elevation routes, the
  login and SSO callbacks, the MFA enrolment confirm, the SCIM bearer, stream
  revalidation) do not authorise a gated handler. The stash and the pin are
  thread-local: a resolution made on another thread is unpinned (admitted, as for any
  non-gated request), and no `kRequired` route resolves off the worker thread today.
  The pass, its consumer (`consume_step_up_pass`), the `handler_skipped` outcome (a
  report-only tripwire raised when a 2xx follows an unspent pass) and the in-handler
  calls themselves are transitional. Chokepoint PR 2: the pass and the in-handler
  calls may be deleted once handlers consume the centrally resolved session or the
  repeated resolves are removed (#6200); the pin stays until then. Until then
  the in-handler calls remain
  as defence in depth (64 distinct labels: one per enforced row, 62 (60
  `kRequired` and 2 `kFactorCredential`), plus the two the elevation path uses).
- **Audit.** Refusals written by the chokepoint go through
  `AuthRoutes::audit_log`, so the actor is the resolved session. Every row is
  `mfa.step_up.required` with `result=error` (a policy denial is not
  `result=denied`). For a stale or absent proof its `detail` is
  `user=<name> age_secs=<n> window_secs=<n> cid=<id> stage=pre_authz`
  (`age_secs=-1` when the session has no proof), with ` reason=<token>` appended
  when the proof was refused for its binding rather than its age
  (`mfa_proof_missing`, `proof_factor_unbound`, `proof_factor_mismatch`; then
  `age_secs` is the stored proof's own age on the database clock, `-1` when it has
  none); for every other refusal it is
  `user=<name> reason=<token> cid=<id> stage=pre_authz` (the 503 binding reasons
  are `mfa_proof_unavailable` and `mfa_binding_unenforced`; the non-local
  factor-credential 403 is `factor_credential_requires_local_session`). The
  `user=` value is the session username after the CWE-117 neutraliser: control
  bytes, DEL, space, `=` and `,` become `_`, while bytes at or above 0x80 pass
  through and there is no length cap. `cid` equals the
  `X-Correlation-Id` header and the body's `correlation_id`, so a reported
  refusal joins to its row, and `stage=pre_authz` lets evidence queries tell a
  refusal made before the handler's authorization from one made after it. The
  join by correlation id is a property of chokepoint rows only: the gate the
  three JIT-elevation routes apply in their own handler, and the unwired-store
  refusal made inside a handler, write the same fields without `cid=` or
  `stage=`. Every chokepoint refusal writes a best-effort row (lost if the
  audit store is also down), except the defensive no-session `401`, which
  counts the metric but writes none because pre-routing answers anonymous
  requests first.
- **Where a proof comes from.** The proof the gate reads is the session's
  `mfa_verified_at`, written by four mechanisms across five routes: `POST /login/mfa` and the login
  bootstrap `POST /login/mfa/enroll` mint the session already stamped;
  `POST /login/mfa/stepup` refreshes it (`stamp_session_mfa_proof`); the
  OIDC callback seeds it when the IdP `amr` claim attests MFA; and a Settings enrolment
  confirm (`POST /api/settings/mfa/verify`) stamps the confirming local cookie
  session through the same `stamp_session_mfa_proof`, so a just-enrolled
  administrator is covered inside the window for that session only. The
  confirm itself needs a durable session row (a bearer or cookie-less caller is
  refused `401` before the code is checked, see "Settings enrolment confirm needs
  a durable session"), so the session fails to stamp only when it ended between
  that check and the commit, the stamp is refused (`;factor_changed`,
  `;verification_future_dated`) or the stamp's store write fails, and the
  enrolment stands unstamped. It writes no
  `mfa.step_up.passed` row: the evidence is the `step_up_proof=` detail on
  `mfa.enroll.verified`. Every one of these writes stores the proof together with the factor generation
  and the database instant the verifier produced (see "Factor-generation binding
  of MFA proofs" below), never the write's own clock. The Settings MFA panel
  cannot yet prompt for a code,
  so once the window passes its regenerate and disable buttons only show a
  refusal toast until the operator signs in again or steps up out of band.
- **Settings enrolment confirm needs a durable session (#6079 PR 2c).** The confirming code
  commits the factor, so `POST /api/settings/mfa/verify` first requires the caller's session to
  be a durable, valid row, read with `AuthManager::read_durable_mfa_proof` (row existence and
  ownership only) BEFORE `mfa_verify_enrollment`. A session that is not a durable row (ended,
  wiped, never persisted) and any API-token (bearer) or cookie-less caller is refused `401` with
  audit `mfa.enroll.failed` and detail `session_not_durable` (the toast says "This action needs a
  signed-in browser session. Nothing was enrolled." when the request carries no session cookie at
  all, and "Your session is no longer valid. Nothing was enrolled; sign in again." when a cookie
  is present but has no durable row for the user). This is a deliberate fail-closed narrowing and
  a behaviour change for API-token callers, who used to enrol and end as
  `step_up_proof=not_stamped`: they must confirm from a signed-in browser session. A session
  store that cannot be read is refused `503` with `Retry-After: 5` and detail
  `session_store_unavailable`, and counts `yuzu_auth_session_store_degrade_total{op="validate"}`.
  Either way nothing is enrolled, no recovery codes are issued and the provisional secret is
  untouched. After a `401` the operator signs in again, presses Set up (which shows the SAME
  provisional secret again) and enters a CURRENT code from the same authenticator entry (codes
  rotate every 30 seconds, so the code typed before is not the one to retry); after the `503` the
  form is kept and a current code works on retry. The two refusals reuse the action
  `mfa.enroll.failed`, so a rule that counts it as bad-code attempts must filter on the detail.
  The check applies only when a session store is wired (a no-store wiring, tests and legacy
  only, skips it). It runs outside the `auth.users` row lock, because `AuthDB` never reads the
  session store, so with a store wired the remaining `step_up_proof=not_stamped` causes on
  `mfa.enroll.verified` are a session that ended between the check and the commit (the
  enrolment stands and the operator signs in again), a stamp refusal (`;factor_changed`,
  `;verification_future_dated`) and a stamp store failure.
- **Classification is enforced three ways.** A compiled test registers every
  route owner it can construct with null dependencies on a `TestRouteSink` and
  asserts that each mutating `(method, pattern)` has a row, comparing the
  compiled pattern strings; a second, lexical test scans the source for
  registrations the first cannot construct and for rows no registration
  matches (a stale row); and at boot the server walks every mutating route
  registered through `HttplibRouteSink` and **refuses to start** (exit status
  `1`, before the web listener binds), logging each unclassified method and
  pattern. A route registered on the raw `web_server_` rather than through the
  sink is caught only by the lexical test, not by the boot walk. The boot
  refusal can only trigger on a fork or custom build, since stock builds are
  covered by the two tests; under a restart policy it is a restart loop, and
  recovery is a rollback or adding the row. Once that walk has passed, the main web
  server's route table is sealed: a later mutating registration through the
  route sink that has no row is not registered, is logged as critical and
  makes the sink throw. Adding a mutating route therefore means adding a row.
- **Scope.** A fresh MFA proof is required on 62 named high-risk routes (plus
  the three JIT-elevation routes, whose handlers apply their own gate) for
  MFA-enrolled local accounts and OIDC sessions per `--mfa-enforcement`;
  un-enrolled accounts and API/MCP tokens pass (except on the two
  `kFactorCredential` rows, which refuse every non-local session); engine
  principals are denied.
  "High-risk" names these 62 routes; it is not a completeness claim. Other
  mutating routes and all MCP tools are not MFA-step-up gated in this release:
  73 REST rows are still `kPendingRuling` (among them CA revoke and
  issue-code-signing, and `PUT /api/config/*`), and MCP is governed by the MCP tier
  and approval ladder (`docs/mcp-server.md`). The MCP tools are classified in
  a second table, `step_up_mcp_policy.hpp` (102 rows: 42 `kExempt`, 60
  `kPendingRuling`, none `kRequired`), which is data only and changes no MCP
  behaviour. The exempt rows draw on a closed list of 11 reasons; the two newest
  (`kLifecycleRules`, `kReferenceDataReplace`) are the REST twins' own reasons,
  carried by six software lifecycle-rule, curation and product-governance writes, whose
  REST rows are exempt pending an owner ruling on MFA step-up: when it comes, the
  REST and MCP rows move together. The pending rows are a frozen baseline of 44 whose count only goes down,
  plus a separate list of tools added after it (today sixteen), legal only for a tool
  whose REST twin is `kRequired`, which a compile-time check ties to the REST
  table. Every pending tool with a `kRequired` twin is pending because no MCP
  consumer enforces `kRequired` yet. PR 2 promotes pending rows; how it resolves the MCP rows
  (no MCP `kRequired` row, because `decide_step_up` passes an `mcp_token`
  caller unconditionally) is the decision recorded in the next bullet.
- **Decision for the MCP arm (#6306, recorded 2026-10-29 for #6305 PR 2; a
  decision record, no code change).** The MCP arm of this chokepoint is not
  MFA step-up. An MCP caller presents a bearer credential with no browser
  session and no factor proof, and `decide_step_up` passes `api_token` and
  `mcp_token` sessions and denies engine principals, so a step-up proof is
  never asked of an MCP caller. The controls for an MCP caller are the token
  tier (`tier_allows`, evaluated before RBAC) and the one core-owned approval
  primitive (`requires_approval` into the `ApprovalManager`
  ticket-then-recall, decided by a person on an interactive session under
  #6061/#6079; see "Approver assurance"). #4309 makes the tier total:
  `/mcp/v1/` refuses every credential whose MCP tier is empty, so no cookie
  session and no tierless token reaches a tool (`docs/mcp-server.md`,
  "Admission: an MCP tier is required"). The table shape is unchanged:
  `kMcpStepUpPolicy` stays data. PR 2 of #6305 resolves each pending row
  whose REST twin is `kRequired` in one of two ways: (a) its
  `(securable, operation)` pair is ticketed by `requires_approval`'s supervised
  rule (every non-read pair not on `kApprovalExemptPairs`), and the row is classified with a new MCP-only class (working name
  `kApprovalGated`) whose compile-time check proves the pair is
  approval-gated; or (b) the pair is on the exempt table, which is a
  per-tool security decision (record a `kExempt` reason). `kRequired` never appears in the MCP table. The
  second-list and consistency-test criterion is already met by
  `step_up_mcp_policy.hpp` and its test. Engine principals are out of scope
  of this decision.
- **Metrics and alerts.**
  `yuzu_auth_mfa_step_up_gate_total{outcome,source,surface}` (96 series
  pre-seeded to 0), the gauge `yuzu_auth_mfa_step_up_window_seconds`, and the
  alerts `YuzuStepUpGateUnavailable` and `YuzuStepUpWindowDisabled`; the binding
  series (`yuzu_auth_mfa_binding_enforcement_ok{store}` and the alert
  `YuzuMfaBindingNotEnforced`) are described under "Factor-generation binding of
  MFA proofs" below; see `docs/observability-conventions.md`.

Hard invariants live in §"Hard invariants" of `docs/auth-mfa-design.md` —
do not regress them when shipping PR 2 / PR 3.

### Factor-generation binding of MFA proofs (#6079)

A step-up proof is only worth what it proves, so a local proof is bound to the factor it was earned
with. A proof satisfies a step-up-gated route, JIT elevation or an approval decision only if the
account is enrolled now, the proof records the factor generation read when it was verified, that
generation equals the account's current one read for **this** request, and the proof is inside the
gate's window on the database clock. This replaces the earlier comparison of the proof instant with
the enrolment instant, which a repeated or skewed timestamp could defeat and which only the approver
gate applied.

- **The generation is database-owned.** `auth.users.mfa_factor_gen` (auth migration v3) is assigned
  by the row trigger `users_mfa_factor_gen` (`BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen`, created
  `ENABLE ALWAYS` so it fires under every `session_replication_role`) a fresh random positive value (about
  60 bits, from `gen_random_uuid`, always different from the value it replaces; the function is created with
  `SET search_path = pg_catalog, pg_temp`, so `replace()`, `gen_random_uuid()` and the types it names resolve to the
  system objects whatever the writing session's `search_path`, temp objects included: `pg_temp` is listed last) whenever
  `mfa_enrolled_at` changes: enrolment, clear, soft delete, or a direct UPDATE by any binary. It is not a
  counter, so a value is never reissued in practice: after an auth-only restore over a newer session store,
  a re-enrolment cannot land on a generation a surviving stored proof carries. A logical-replication or
  apply-based consumer would fire this `ENABLE ALWAYS` trigger on the subscriber and draw its own value
  there; that fails closed (proofs bound on the publisher mismatch and users prove MFA again), and
  physical streaming replication is unaffected. Application
  code never writes it, and the trigger reverts a direct write. It is not changed by a provisional secret, a TOTP counter advance, recovery-code
  regeneration or a `SecretCodec` re-encryption. The migration seeds nothing (a hard cutover, see "Rollout and cutover" below): every existing row
  starts at `0` ("never assigned") and the trigger assigns a value from the next enrolment change, so an enrolled account in a database an earlier build
  wrote (unsupported) reads generation `0`, is refused `503` (audit `reason=mfa_proof_unavailable`), and
  must have its factor cleared with `yuzu-server --mfa-reset <user>` (under `--mfa-enforcement=required`, or `admin-only` for an administrator, the user enrols again at next sign-in).
- **Decisions are not re-checked under the row lock.** The approve and reject decision, the 60 ordinary
  step-up routes and the JIT elevation routes compare the generation once, at the gate read; only the
  factor-changing operations (Settings disable, recovery-code regeneration, the sign-in stamp) compare it
  again under the `auth.users` row lock. A clear that commits between the gate read and the decision lets
  that one decision stand: it linearises before the clear. Re-checking would nest locks across the approval
  store and `AuthDB`, and the exposure is the same class as the accepted residuals of the hard-cutover entry.
- **The session side is guarded too.** `session_store.sessions.mfa_factor_gen` and `mfa_bind_seq`
  (session_store migration v3) hold the bound proof. The trigger `sessions_mfa_rebind_guard`
  (`ENABLE ALWAYS`) sets `mfa_factor_gen` to `0` ("unbound") on any write of a proof or identity column
  (`mfa_verified_ms`, `mfa_factor_gen`, `username`, `auth_source`, `principal_kind`) that does not raise
  `mfa_bind_seq` in the same statement. A writer that knows about binding always raises it with the proof,
  so only a writer that does not (a legacy stamp, an `ON CONFLICT` rewrite)
  leaves an unbound proof, which no gate admits.
- **The verification instant is captured before the check.** It is the database `now()` read by the
  statement that loads the TOTP secret (the provisional secret for an enrolment, the unconsumed candidates
  for a recovery code), before any cryptographic work, so every pause after that point counts as proof
  age. The session write stores this carried instant and generation, never its own `now()`. An instant
  later than the write's own `now()` (the database clock stepped back in between) stores **no proof and no
  binding** rather than a clamped age-zero proof; the mint or stamp is refused
  (`yuzu_auth_mfa_verification_future_dated_total`). A verifier reports success only after COMMIT: a commit
  that fails, or whose acknowledgement is lost, answers `503` with no proof, and after a lost
  acknowledgement the code or TOTP counter stays consumed, so a retry of the same code is refused as a
  replay and the user continues with the next one.
- **One decision.** `judge_local_mfa_binding` (`mfa_factor_state.hpp`) is the single binding decision for
  the central chokepoint, the in-handler gate (JIT elevation included) and the approver gate; a second
  copy in any gate is a defect. Precedence is fixed:

  | Condition | Answer | `reason` |
  |---|---|---|
  | stored proof unreadable (degraded read, row unusable, or the session store's rebind guard not in force) | `503` | `mfa_proof_unavailable` |
  | binding trigger not observed in force (or a recovery bypass) | `503` | `mfa_binding_unenforced` |
  | enrolled account whose factor generation is not positive (a tampered row, or an enrolled account in a database an earlier build wrote, which is unsupported; see "Rollout and cutover"); decided after the unenforced arm | `503` | `mfa_proof_unavailable` |
  | no stored proof (row absent, another principal's, or no instant) | `401` | `mfa_proof_missing` |
  | proof has no generation | `401` | `proof_factor_unbound` |
  | proof generation differs from the account's | `401` | `proof_factor_mismatch` |
  | generation equal | continue to the freshness test | none |

  It applies only to a local session whose account is enrolled; OIDC, SAML, token and engine principals
  take the branches they always took and never reach the stored-proof read. The stored proof is read
  per request (one primary-key SELECT on `session_store.sessions`, next to the `mfa_status` read) and is
  never cached, because presence and binding must be current; the freshness test then needs the cached
  monotonic age **and** the millisecond database-clock age to be inside the window.
- **A factor change during a verification is caught at both ends.** At login, `recheck_role_locked`
  returns `mfa_factor_gen` from the same row lock as the role and credential recheck; a difference revokes
  the session before the token is released and the login answers `401` with audit
  `reason=session_mint_failed;cause=factor_changed`
  (`yuzu_auth_role_recheck_post_mint_denied_total{reason="factor"}`). At a step-up stamp,
  `post_stamp_factor_recheck` runs after the stamp commits; if the generation changed, the proof just
  stamped is cleared and the route answers `401` `factor_changed_during_step_up`
  (`yuzu_auth_mfa_stamp_denied_total`); a Settings enrolment confirm records
  `step_up_proof=not_stamped;factor_changed` and the enrolment still stands. A clear that fails after the
  recheck is logged and counted (`yuzu_auth_session_store_degrade_total{op="clear_mfa_proof"}`) and has two
  arms. After a CHANGED factor the stored proof stays bound to the old generation, which every gate refuses
  by equality. After an UNVERIFIABLE recheck (the generation could not be read) it stays bound to the
  verifier's own generation, which is the current one unless a change raced, so a binding gate would admit
  that proof: benign, because it was earned with a valid code, and the withdrawal is best-effort.
- **Credential-issuing rows carry the admitted generation to the mutation.** `kFactorCredential` rows
  (`POST /api/settings/mfa/recovery-codes`, `POST /api/settings/mfa/disable`) admit only a local session,
  use the approver window and are never hatch-exempt. The gate hands the generation it judged to the
  handler (`StepUpAdmission`, for an un-enrolled account the generation read at the gate), and
  `mfa_regenerate_recovery_codes` and the disable's `MfaDisableOwner` (through `auth_sql::clear_mfa_factor_in_txn`,
  the one copy of the clear statements, which `AuthDB::mfa_disable_report` also uses but no production caller does now)
  compare it with `auth.users.mfa_factor_gen` under the same `auth.users` row lock, in the same transaction as the write.
  A different value returns `AuthDBError::FactorChanged` (recovery codes) or `MfaDisableResult::kFactorChanged` (disable)
  and writes nothing: the handler answers `409`,
  records `denied` with detail `reason=factor_changed expected_gen=<n>` on `mfa.recovery_codes.generated`
  or `mfa.disabled`, and counts `yuzu_auth_mfa_factor_changed_total{route}`. The recovery-code compare is one `auth`
  transaction; the disable's compare is inside the owner's one transaction. An account admitted un-enrolled at generation `g` that was
  enrolled in between reads a different generation and is refused, so a cancel can never strip a factor that did not exist
  when the request was admitted. Enrolment init and confirm have their own identity predicates and are not
  gated; `--mfa-reset` and tests pass no generation (break-glass, no gate).
- **Enforcement of the triggers is checked, not assumed.** At boot each store verifies that its trigger
  exists, is `ENABLE ALWAYS`, fires per row `BEFORE UPDATE` on the watched columns, and that the function
  body equals the pinned text (for the `auth` function, also that its `pg_proc.proconfig` is exactly
  `search_path=pg_catalog, pg_temp`, so a `CREATE OR REPLACE FUNCTION` without the `SET` clause, or with another path, is refused); if not, the store does not open and the server refuses to start. The one
  exception is the two host recovery one-shots, `--mfa-reset` and `--break-glass-arm`: each passes
  `MfaBindingCheck::kBypassForRecovery` to its bootstrap `AuthDB` (and `--mfa-reset` also to the
  `SessionStore` it opens so the owner's session delete finds its migrated tables), logs
  a WARN naming the trigger state it found, and reports the
  binding as not enforced for the life of that process, so any binding decision made through them fails
  closed (login still requires the TOTP code; it is not an MFA bypass). Serving and every other mode
  that opens the bootstrap store, `--generate-tokens` for example, still refuse. After boot the same
  check re-runs only when a request needs it (`AuthDB::mfa_status`, `SessionStore::find`),
  behind a 60 second steady-clock memo; the cleanup cadence and the session reap pass play no part. A
  query that could not run does not set the sticky flag. On the `auth` side it latches `binding_inconclusive`:
  EVERY read then reports the binding not enforced (the local binding decision fails closed) until a later check
  returns Valid; the next read retries the check at once, the Unknown transition logs a warning once per episode
  naming the inconclusive trigger validation, and a compare-exchange loser that arrives while the first-ever
  inconclusive check is still in flight reads the previous state (a window bounded by one catalog query). The
  gauge `yuzu_auth_mfa_binding_enforcement_ok` still reads 1 during the latch, so only `YuzuStepUpGateUnavailable`
  fires. A query that ran and found the trigger not in force sets a sticky flag: every local binding
  decision answers `503` until the server restarts and its boot check passes, because generation changes
  made while the trigger was not firing cannot be reconstructed. The token differs by store:
  `mfa_binding_unenforced` for the account-store trigger, and `mfa_proof_unavailable` (with
  `yuzu_auth_session_store_degrade_total{op="rebind_guard"}`) for the session store's rebind guard, which
  reaches a local session as an unreadable stored proof; SSO sessions are not affected by the
  session-store case, because `AuthManager::read_durable_mfa_proof` returns the row as read and only
  `AuthRoutes::durable_mfa_proof_for` applies `AuthManager::stored_binding_trustworthy()` to a local
  session. A SIEM rule must key on both tokens. **Sticky versus transient at the approver:** the approver
  `503` carries no `retry_after_ms` and a remediation that points at the MFA binding enforcement runbook
  (an account whose factor generation is not positive is reset with `yuzu-server --mfa-reset <user>` after checking
  `mfa_factor_gen <= 0`; otherwise restore the auth store's MFA binding triggers and restart)
  for the three causes that do not clear by themselves, namely an auth trigger observed not in force (or
  a recovery bypass), the session store's rebind guard latched not in force, and an enrolled row whose
  factor generation is not positive; every transient cause (an unreadable enrolment or stored-proof read,
  or an inconclusive trigger validation: on the `auth` side for as long as the latch is set, on the session store for the read whose
  check could not run and any read that overlaps it before a check succeeds) keeps `retry_after_ms` 5000; session validation itself is unaffected and the session store
  retries the check on the next read. At the central gate the
  not-positive generation is a `503` (audit `reason=mfa_proof_unavailable`), decided after the unenforced arm. Sign-in
  and step-up proving keep working. `yuzu_auth_mfa_binding_enforcement_ok{store="auth"|"session"}` drops
  to `0` and `YuzuMfaBindingNotEnforced` fires; the operator procedure is
  `docs/ops-runbooks/auth-db-recovery.md` "MFA binding enforcement failed". What this does not cover: a
  tampering that is in place when a validation runs makes every local binding decision fail closed until
  the server restarts, and the boot check must pass before it serves again. A disable, change and
  re-enable completed entirely between two validations is not observable by this mechanism, and shortening
  the memo does not change that. The control's trust boundary is the database role: a principal who can
  alter triggers can alter the generation itself.

#### Rollout and cutover

This build is a hard cutover. It supports a fresh database only: it has no upgrade path, no rolling or
mixed-version window, no rollback, and no supported carry-over of an earlier build's database (the deployment
contract in `docs/user-manual/upgrading.md`). An enrolled account that reads generation `0` can exist only in a
database an earlier build wrote; the server refuses it (`503`) until `yuzu-server --mfa-reset <user>` clears its
factor, which is the repair for that account and not a documented upgrade step.

| State | Behaviour |
|---|---|
| Fresh database | Full closure on every gate. Every row starts at generation `0` and the trigger assigns a fresh random value at the first enrolment. |
| Enrolled account at generation `0` (a database an earlier build wrote, which is unsupported) | The `auth` v3 migration seeds nothing, so the account reads generation `0` and is refused `503` (audit `reason=mfa_proof_unavailable`) until `yuzu-server --mfa-reset <user>` clears its factor (under `--mfa-enforcement=required`, or `admin-only` for an administrator, the user enrols again at next sign-in). |
| Trigger dropped, disabled, replica-only or body replaced | Boot refuses (only `--mfa-reset` and `--break-glass-arm` open their bootstrap `AuthDB` past it, and report the binding not enforced). While running, a validation that observes it fails every local binding decision closed (sticky). Changes made while it was not firing are not reconstructable: end the affected accounts' sessions (runbook). |
| Coherent offline restore | The accepted ADR-2002 checkpoint class. After ANY restore of the auth schema end every session (a restart does not). |

### Approver assurance (maker-checker, #6061)

Reviewing an approval ticket is a human-review act, so approve and reject carry more than the
`Approval:Approve` permission. `POST /api/approvals/{id}/approve`, `POST /api/approvals/{id}/reject`,
the dashboard Approvals page (which posts to the same routes) and the MCP tools `approve_request` /
`reject_request` require all of:

- an **interactive cookie session** (local or OIDC); API-token and MCP bearer sessions are refused
  with a typed `403` (A4 envelope);
- an **enrolled MFA factor with a fresh proof** (#6079). The central step-up check (see
  "Two layers, one proof" below) runs first on these routes, as on the other step-up endpoints, but it can only ask
  for a factor the account has and so passes an unenrolled caller. On top of it the handler runs
  `require_enrolled_fresh_mfa` (`mfa_step_up.{hpp,cpp}`), which first probes the factor of the
  **session's own identity** (never a namesake row that happens to share a username) and refuses
  before any proof is judged:
  - a **local** session needs a currently enrolled TOTP factor read from `AuthDB`, and a proof
    (`mfa_verified_at`) within the approver window that is **bound to the factor enrolled now**: the
    generation stored with the proof must equal the account's current `mfa_factor_gen`, both read
    from Postgres for this request (see "Factor-generation binding of MFA proofs" above). Disabling
    MFA and enrolling again gives the account a fresh generation, so older proofs no longer match. The three
    refusals are the step-up `401` with a `reason=` token in the audit detail: `mfa_proof_missing`
    (the session has no stored proof), `proof_factor_unbound` (the proof has no generation: unbound by
    the session rebind guard) and
    `proof_factor_mismatch` (bound to a factor that has since been replaced). Generations are only
    compared for equality, never ordered, so a repeated or forward-skewed enrolment instant cannot
    satisfy or defeat the check;
  - an **OIDC** session has no local enrolment to check. Its proof is "fresh" only in this sense: the
    identity provider issued an ID token with an MFA-method `amr` within the window (the server ages the
    token's `iat`, clamped to the server's own clock at sign-in). The MFA itself may predate the token,
    because the provider can reuse its own session: `oidc_provider.cpp` sends neither `prompt=login` nor
    `max_age`. It does **not** mean a second factor was presented again at approval time, and any single MFA-method
    `amr` value the gate accepts counts. Real re-authentication (`auth_time` with `max_age`) is a named
    follow-up. An OIDC session with no MFA `amr` proof (no MFA `amr`, or `iat` missing or not positive,
    so no proof was seeded at sign-in) is refused `403` `mfa_proof_missing` by the approver rule; a proof that is present but
    older than the window is the step-up `401` with `challenge_url=/auth/oidc/start`. With the step-up window
    above `0` and `--mfa-enforcement` protecting the role (`required`, or `admin-only` for an administrator), the
    central check answers a session with no `amr` proof first, with that same `401` and no ticket row, so an
    identity provider that never asserts an MFA `amr` loops through re-sign-in instead of seeing
    `mfa_proof_missing`;
  - a **SAML** session is refused (#4935), in every configuration, with `saml_mfa_unsupported` from the approver rule;
    with the window above `0` the central check answers it first with its generic `403`, and the typed refusal
    appears only with `--mfa-step-up-window-secs=0`;
  - a **local** session whose `auth.users` row is deleted, deactivated or has an invalid username is
    refused `account_unavailable` (a different remedy from "not enrolled"; the refusal never passes). The typed
    `403` is reached only when the central check does not answer first: with the step-up window above `0` the
    central check's own `mfa_status` read fails for such an account and answers `401` `MFA step-up required`
    (remediation `auth_db unavailable: retry shortly or contact an administrator`), so the typed refusal is what a
    window of `0` returns, or an account that disappears between the two reads;
  - any other non-local session is refused as non-interactive.

  **The approver window** is `min(--mfa-step-up-window-secs, 300)`, and 300 when that setting is `0` or
  negative. It is independent of `--mfa-enforcement`, of `--jit-oidc-amr-elevation` and of
  `--mfa-step-up-window-secs=0`, so no configuration lengthens it past 300 seconds or switches it off.
  The ceiling is enforced against the durable proof timestamp (`session_store.sessions.mfa_verified_ms`) on the
  database clock: the gate reads the row and `db_now_ms` in one SELECT and requires `0 <= db_now_ms - mfa_verified_ms <= window`,
  with no `kWallSanitySkew` allowance, in addition to the cached monotonic check. A suspended host or paused VM freezes the
  monotonic anchor, so the cached check alone is not a ceiling; the replica's own `system_clock` is never the authority.
  A degraded read is `503`; so is a binding trigger that is not observed in force, the session store's rebind guard
  not in force, or an enrolled account whose factor generation is not positive (the answer cannot be
  decided); a missing or future-dated proof is a step-up `401` for a local session. An OIDC session with no usable cached proof is refused earlier, `403` `mfa_proof_missing`, with one exception: when the cached anchor is empty because the stored proof is dated after the database clock (the replica that took the sign-in ran ahead of the database; the sign-in clamps the ID-token `iat` to that replica's own clock, so an identity provider running ahead cannot future-date the proof by itself; `derive_session_deadlines` drops such a proof), the refusal is its own `503` while the database clock is still behind that instant, because signing in again cannot fix it (see below). With no SessionStore attached (a wiring fault: a serving process always has one) the
  gate answers `503` and nothing is decided; the replica's wall clock never stands in for the database clock.
  Once the central check has passed (or with the window at `0`), a refusal for an unenrolled or proof-less caller is a `403`
  (`approver_assurance_required:mfa_not_enrolled`, `mfa_proof_missing`, `saml_mfa_unsupported`,
  `account_unavailable`), not a step-up prompt. These typed reasons are not all reachable in every configuration:
  `mfa_not_enrolled` is the one that is typed at every window, while at the default window `mfa_proof_missing`
  is typed only when `--mfa-enforcement` does not protect the role, and `saml_mfa_unsupported` and
  `account_unavailable` are typed only with the window at `0` (`account_unavailable` also when the account disappears between two reads); a stale, missing, unbound or other-factor proof is the step-up `401`; and when the
  approver rule's own read fails (an unreadable stored proof or an MFA-store fault at its own read) the answer is a
  `503` with `retry_after_ms` 5000 and `yuzu_auth_secret_unavailable_total{route="approval"}`; the three causes that do
  not clear by themselves (a binding trigger observed not in force, the session store's rebind guard latched not in force,
  and an enrolled row whose factor generation is not positive) are the same `503` and counter but carry no
  `retry_after_ms`, and their remediation points at the MFA binding enforcement runbook, because they persist until an
  operator repairs the trigger or the account's MFA state (and restarts, for the triggers). An inconclusive trigger validation
  (a catalog check that could not run) is not one of them: it latches `binding_inconclusive`, so every read reports the binding
  not enforced until a later check returns Valid, the next read retries at once, and it keeps the transient answer (a reader that
  arrives while the first inconclusive check is still in flight reads the previous state, a window bounded by one catalog query).
  The clock-skew refusal is a separate outcome
  (`ApproverMfaOutcome::Kind::kProofClockSkew`): `503`, audit `result=error` with detail `approver_assurance:mfa_proof_clock_skew`, an A4
  error naming the database clock and a remediation to correct clock synchronisation, `retry_after_ms` null (the key is present), and no increment of the
  `route="approval"` counter, which stays a store-fault signal; the server logs an error line. A degraded durable-proof read is decided
  first and answers the ordinary store-unavailable `503`. This `503` is typed only when the central check does not answer first (default `--mfa-enforcement=optional`, `admin-only` for a non-administrator approver, or the window at `0`). Once the database clock has passed the stored instant (after at most as long as the skew is large, even while
  the skew persists), a session whose cached proof was dropped keeps an empty anchor until its cache re-derives (a session create, MFA mark, elevation or delete by any user clears it; an activity touch does not; so does a server restart) and answers `403` `mfa_proof_missing`, whose remediation always ends by asking the administrator to check clock
  synchronisation; signing in again re-creates the same state while the skew persists. Under `required` (or `admin-only` for an administrator)
  with the window above `0` the central check answers first: the OIDC approver sees a repeating `401` step-up challenge, no `approval.*` skew row
  and no skew log line, and `yuzu_auth_mfa_step_up_gate_total{outcome="refused"}` rises. With the window above `0`
  the central check answers first for a SAML session (generic `403`), for a deleted or deactivated local account
  (`401` `MFA step-up required`), for a stale, missing, unbound or other-factor
  proof of a local session (`401`, with the reason token on its `mfa.step_up.required` row) and for an unreadable
  stored proof, an unreadable local MFA store, an unenforced binding or a non-positive factor generation (`503`: `retry_after_ms` 5000 for a failed read, `null` for an unenforced binding or a non-positive factor generation, counted
  `route="mfa_binding"` or `route="mfa_stepup"`). For a local session both gates apply the same millisecond
  database-clock ceiling, so the ticket-specific `approver_assurance:mfa_proof_stale` row exists only when the
  configured window exceeds 300 (or is `0` or less, where the central check is off); an OIDC session is still
  judged by the central check on the cached anchor in whole seconds only, so for OIDC a band of about a second
  remains between the central test and the approver's millisecond ceiling. Break-glass accounts get no exemption: they
  are enrolled by validation and are judged like any local account;
- a **human principal**, never an engine principal;
- a reviewer that is **not the submitter** (unchanged, enforced in `ApprovalManager`). The comparison is
  reviewer account name against submitter account name, so one person holding two identities counts as two
  reviewers; this is a recorded exception (ADR-1005, 2026-10-19 addendum), not a guarantee of distinct people;
- on the REST routes (the dashboard page included), a **same-site `Origin` (or `Referer`)** on the
  cookie `POST`, decided centrally by the server-wide check (after authentication and before step-up
  evaluation, challenge emission and route-handler effects; the route's own copy, after the permission
  gate, is defence in depth), so a cross-site request spends no step-up and writes no `attempted` row
  (`403`, audited as `csrf.denied`; trusted proxies are declared with `--csrf-trusted-origin`).

Consequences, each deliberate:

- **Two layers, one proof.** Both routes are `kRequired` rows in the central step-up table (labels
  `POST /api/approvals/{id}/approve` and `POST /api/approvals/{id}/reject`), so the proof check also
  runs in the request pipeline before the handler: a session with a stale proof sees the `401`
  step-up envelope before the handler's own `403`s, and an engine principal receives `403`
  `engine_principal_denied` (audited as `mfa.step_up.required`) in place of the handler's approver-class
  refusal. The central check passes an API-token or MCP-token session (it has no MFA factor), so the
  handler's refusal of those sessions is unchanged. The handler keeps its own step-up call, which consumes the central pass
  and normally evaluates nothing again (it evaluates afresh when no pass was consumed, for example when the
  central check is switched off with `--mfa-step-up-window-secs=0`), and then applies the approver rule on top.
- **MCP can never approve.** The refusal is unconditional on the MCP transport, which runs no MFA step-up: the two MCP tools always
  return the typed refusal, whatever tiered bearer token the caller used (a cookie session no longer reaches `/mcp/v1/` at all: it has no MCP tier and is refused at admission, #4309). This is an exception recorded in ADR-1005's exception ledger (entry 2026-10-18, "human review
  is a human-session act"; legacy REST rows `exception:#6061 revisit:2027-01-18`). The tools remain registered; listing pending approvals via MCP is unchanged. The MCP
  tier/permission mapping for both tools is `Approval:Approve` (it was mapped as `Approval:Write`;
  #3151).
- **SAML approvers are blocked.** SAML sessions can never pass step-up (#4935), so a SAML-authenticated
  user cannot approve, whatever `--mfa-step-up-window-secs` is set to. The approver rule refuses SAML
  itself (it does not rely on the generic gate's SAML branch described in "MFA enforcement with SAML"
  below). Before #6079, `--mfa-step-up-window-secs=0`
  returned before the SAML branch and admitted a SAML approver; it no longer does. A SAML-only
  deployment therefore has no working approver path until #4935 is decided (known limitation, tracked
  in #6098).
- **`--mfa-step-up-window-secs=0` no longer lowers approval assurance.** The approver window is 300
  seconds when the setting is `0`, so approvals keep their enrolled-factor and fresh-proof requirement
  while the 60 `kRequired` step-up endpoints are switched off (the two `kFactorCredential` rows keep the same 300-second
  window and their binding check). Decisions recorded before this control existed (including
  any made with the setting at `0`) gain no retroactive assurance; see
  `docs/user-manual/upgrading.md`.
- **A non-admin approver cannot enrol itself.** On the shipped default (RBAC enforcement off, `--mfa-enforcement=optional`)
  the only approvers are administrators and none is forced to enrol, so each administrator is refused
  `mfa_not_enrolled` until it enrols itself in Settings (another administrator cannot enrol it). Local MFA enrolment fires at sign-in only when
  `--mfa-enforcement` protects the account (`optional` protects nobody, `admin-only` protects
  administrators), and the Settings enrolment routes are administrator-only. The seeded `Operator` role
  holds `Approval:Approve`, so with RBAC enforcement on and `--mfa-enforcement` at `optional` or
  `admin-only` a non-admin approver is refused `mfa_not_enrolled` until an administrator runs an enrolment sign-in window or promotes the account
  to administrator long enough to enrol and then demotes it
  (`docs/ops-runbooks/auth-db-recovery.md`, "Enrolling a non-admin approver"). Self-service enrolment
  for non-admins is a named follow-up. With RBAC enforcement off (the shipped default) the legacy gate
  in `AuthRoutes::require_permission` requires the `admin` role for `Approval:Approve`, so a non-admin
  is refused `403` "admin role required" before the MFA gate, and the enrolment paths achieve nothing
  until enforcement is turned on.
- **Sessions ended when the CLI or Settings clears a factor (API tokens are not; one transaction, #6079 PR 2c).** `MfaDisableOwner`
  (see "A sibling owner for the factor clear" above) commits the factor clear (secret, enrolment marker, replay
  counter), the deletion of the account's recovery codes, the deletion of EVERY durable session of the account, the
  session write-generation bump and the OUTCOME audit row in ONE database transaction: they all commit or all roll back,
  and there is no compensating write. A clear whose session delete fails, or whose outcome row cannot be stored, rolls
  back whole and leaves the factor as it was, so the older residual (a failed delete or a process kill between two
  commits leaving the factor cleared with sessions live, or a cleared factor with no outcome row) no longer exists, and
  neither path has a `partial` outcome. The generation bump makes every replica drop its cached copies of those sessions on its next
  poll; the Settings path also drops this process's in-memory copies after the commit. Both paths still audit a clear in two phases. An `attempted`
  intent row (`mfa.reset.breakglass` or `mfa.disabled`) is written FIRST, outside the transaction, and fails closed: the CLI
  prints `error: audit store did not accept the intent row; nothing was changed` and exits `1`, and Settings answers `503`
  with `Sec-Audit-Failed: true`, in either case with nothing changed. No factor is cleared unless the intent row is
  durable (on the Settings route that relies on the audit store having opened and the audit writer being wired in, which
  server boot requires; the CLI checks the write result directly). Because the outcome row now commits with the clear, an
  `attempted` row with no outcome row means the clear did NOT commit and the factor is intact: the request was refused
  or failed before the clear, the transaction rolled back, or the process died first (the database aborts a
  transaction whose connection drops). The one indeterminate case is a connection lost exactly at COMMIT, where the
  acknowledgement is lost: the transaction may have committed, and if it did the clear, the session delete and the
  outcome row all landed together; the caller then reports a failure and says the account should be checked.
  `yuzu-server --mfa-reset` opens a `SessionStore` (so the owner's session statements find their migrated tables) and
  drives the owner directly with no expected generation, always ending the account's sessions. Its outcome row is
  `success` with `sessions_ended=<n>`, written inside the transaction; every failure exits `1`, writes a best-effort `error` row
  (the intent row already records that a clear was requested) and says nothing was changed: the session store did not
  open, no active account at the clear, the audit store refused the outcome row, or the transaction rolled back
  (the last also says to check the account's status and re-run, because of the COMMIT-loss case). The session-store,
  owner-failure and outcome-row refusals also print the runbook's "Fallback: direct SQL" pointer as an extra stderr line after
  the error line; the no-active-account refusal does not. Disabling MFA from Settings
  (`POST /api/settings/mfa/disable`, through `AuthManager::commit_mfa_disable`) compares the factor generation the step-up gate admitted
  under the `auth.users` row lock inside the same transaction, deletes EVERY session of the account, the caller's
  included, clears the cookie and sends the browser to `/home`; the outcome row records `ok` with `sessions_ended=<n>`.
  Cancelling an enrolment that was never verified clears no usable factor, so it ends no session and takes no
  session write-generation lock: the row is `ok` with `no verified factor to clear` and the caller stays signed in.
  A factor that changed after the gate admitted the request is refused `409` with nothing cleared and no session ended
  (audit `denied`, `reason=factor_changed expected_gen=<n>`, written by the handler). A store fault, or an account that went
  away mid-request (owner result `kStoreUnavailable` or `kNotFound`), answers `503` with `Retry-After: 5`, a toast saying MFA
  may not have been changed and an `error` audit row with detail `disable failed` (written by the handler and, if it also fails
  to store, logged only); nothing was changed except in the one indeterminate case, a connection lost exactly at COMMIT, which
  can leave the clear committed (an `ok` row then sits beside the `error` row), and on that case this replica also drops its
  cached sessions of the account. An outcome row the transaction could not insert (`kAuditUnavailable`) rolls the whole clear
  back and answers `503` with `Sec-Audit-Failed: true`, nothing changed and NO `error` row, so only the lone `attempted` row
  remains. Neither path calls `SessionStore::invalidate_user` any more, so neither is counted on
  `yuzu_auth_session_store_degrade_total{op="invalidate_user"}`; their failures are the `503` / `error` rows and log lines (an
  outcome-row refusal also moves `yuzu_server_audit_emit_failed_total`), and no replacement metric exists yet. The Settings intent, `denied` and `error` rows are written
  through the session-bound audit writer, and the success row is built with the same identity builder inside the
  transaction, so the actor's principal, role and session are recorded even though that session is deleted by the
  clear. `sessions_ended` counts the durable session rows deleted, expired rows the reaper has not yet removed included.
  Neither path ends API tokens. These are the only operator-initiated paths that clear an ENROLLED factor while leaving the account active (account deactivation clears it incidentally through `soft_delete_user_in_txn` and ends sessions in a separate step). The factor-generation comparison above remains the second line, and it reads no clock: a
  database clock step cannot make a proof of a replaced factor match. The proof's age ceiling does rest on
  the database primary clock not stepping backward (ADR-2002 section 4 treats database clock integrity as
  a security dependency; the shipped control is the `YuzuSessionReapClockAnomaly` alert, which fires only when a
  session reap pass declines: it sees a backward step only when it exceeds the time since the last accepted
  pass, about 15 minutes at most, and a forward step only when it exceeds about a year). The check is an admission boundary: a clearance committed before the read is honoured, one
  committed after it is seen from the next request, and the two session resolves on the route are not
  atomic.
- **Cutover.** The enrolled-factor requirement is a property of this build. This build is a hard
  cutover: there is no upgrade, mixed-version or rollback path, and the rollout rules for the factor-generation
  binding are listed in "Rollout and cutover" under "Factor-generation binding of MFA proofs" above.
  Endpoint agents are unaffected.
- **The gate decides at the gate instant.** The factor, role and session reads happen before the `attempted` audit
  row and the ticket update, and nothing holds them across those two writes. A factor clear, role change or session
  end that commits after the gate and before the ticket update does not undo that decision: the ticket is decided
  with `detail` `approver_assurance:enrolled_fresh_mfa`, and a clear that commits just before the gate is refused
  (`mfa_not_enrolled`). The window is the time the audit write and the ticket update take: the audit write waits at most 4 s for a
  pooled connection, the ticket update at most 1.5 s for its read and 2 s for its write, and each statement then runs
  under the pool's statement timeout (30 s by default), so under a database brownout the window is bounded by those
  waits and statement times and can be seconds, and normally it is a few short queries. Order the rows by the audit `id` (`timestamp` is whole seconds) to read the interleaving, for example
  `approval.approve` `attempted`, `mfa.disabled` `attempted`, `mfa.disabled` outcome, `approval.approve` `success`.
  Making the clear atomic with the session delete does not close this window.
- **Fail closed.** An unresolvable session (the "degraded session read", #4128) answers `503` and the
  ticket stays pending; it is no longer recorded with the reviewer `unknown`. The approval attempt
  is audited before the decision is applied, and an audit-write failure answers `503` with nothing
  changed (#5823).
- **Expiry at consume.** An approved ticket older than the 7-day window (measured from review) is
  refused at consume using database time, even if no later submit has swept expiry.

Operator-facing description: `docs/user-manual/instructions.md`, "Who can approve".

## JIT admin elevation (SOC 2 CC6.3/CC6.6)

`/auth-and-authz` skill gap matrix P1 #9. Reduce **standing** privilege: a
pre-authorized operator holds a non-admin base role day-to-day and **activates**
admin **just-in-time** for a bounded, justified, MFA-gated window, then
auto-reverts — so a compromised everyday session is not a standing admin session.

- **Eligibility is a per-user flag** — `users.elevation_eligible`
  (originally SQLite `auth.db` migration v5; now a column on the single-migration
  Postgres `auth.users` schema, ADR-0006), distinct from holding standing admin and trivially enumerable
  for access reviews. Admin-managed (and MFA-step-up-gated) via
  `POST /api/v1/users/<name>/elevation-eligibility` `{"eligible": bool}`
  (`AuthDB::set_elevation_eligible`/`is_elevation_eligible`, parameterised,
  `RETURNING` — no `sqlite3_changes()`, #1033). Default 0 (not eligible) — nobody
  gains elevation rights silently. **Self-grant is blocked** (an operator — even
  one acting under an active elevation — cannot set their own eligibility, so a
  temporary admin window can't manufacture a durable self-elevation right).
  **Granting is also refused to an elevated session**: `eligible=true` needs the caller's
  own `session->role == admin` (`403`, audit `elevated_session_eligibility_grant_blocked`);
  revoking stays open. The same rule bars `POST /api/settings/users/{username}/role`
  (`elevated_session_role_change_blocked`).
  **Revoking eligibility terminates any in-flight elevation** for
  that user (`AuthManager::revoke_user_elevations`, symmetric with the session
  wipe on demote/delete) — an incident-response "revoke now" drops admin access
  rather than leaving it standing for the window. It ends the elevation at once on
  the replica that handled the call and on the other replicas on their next poll of
  the session generation (about 1 s; up to about 30 s while that read is failing or
  slow; the restore caveat in the next bullet applies).
  **An in-flight `POST /api/v1/elevate` is covered by an ordering argument.** The revoke
  flips the `elevation_eligible` flag durably BEFORE it clears the user's durable
  elevations, and `POST /api/v1/elevate` re-reads eligibility (fail closed) AFTER
  `elevate_session` has committed and before it writes `role.elevation.granted`.
  Either the re-read sees the flipped flag, and the route
  compensates with `revoke_elevation` and answers `403` (`503` when the re-read fails;
  `500` plus a CRITICAL log when the compensation itself fails, with a
  `role.elevation.denied` row carrying `rollback_failed=true`; the elevation may then be
  live until the user ends it with `POST /api/v1/elevate/revoke` from the session that
  holds it, which needs only that session, or an administrator sends the eligibility
  revoke (which also removes eligibility), and the 500 body names both; beyond the generic session-store degrade counter,
  no dedicated counter or alert rule ships for that arm), or the flip comes after
  the re-read, which puts the revoke's clear after the elevation committed so the clear
  matches the row and ends it. The check before `elevate_session` alone left a window in
  which the clear matched no row and the elevation then committed and stood with
  `eligible=false`. No `role.elevation.granted` row is written in the rolled-back cases.
  Across replicas the same bound as above applies: the replica that served the revoke
  converges at once, the others at their next generation poll.
- **What ends a live elevation, and what does not.** An elevation is two
  durable columns on the user's `session_store.sessions` rows (`elevated_until_ms`,
  `elevation_issued_ms`); anything that zeroes them or deletes the row ends it.
  Per session: the window lapsing (the lapsed window's durable zero is written by
  `AuthManager::reap_expired_elevation`, which clears a window that has already ended and,
  judged on this replica's cached copy, ends no live one: the clear is by session row with
  no predicate on the durable window, so on a replica whose cache has not yet converged it
  can also end a window another replica has just opened, which loses elevation early and
  never adds access), `POST /api/v1/elevate/revoke` and logout. Per
  user: revoking eligibility (`revoke_user_elevations`: the eligibility flag is
  written durably FIRST, then the durable clear, then this replica's cached sessions of
  the user are dropped, advancing the cache epoch, rather than zeroed in place, so a
  validator that read an elevated row before the clear cannot re-cache it; other replicas
  converge on their next generation poll, about 1 s, up to about 30 s while that read is
  failing or slow, with the restore caveat below; if the clear
  fails the route answers `503` with the flag already flipped, which is partial
  containment: no new elevation can open, a live window may stand until it lapses,
  and repeating the call retries the clear), the session
  wipes on local demote, delete and deactivation (SCIM deprovision deactivates), an
  administrator force-logout (`DELETE /api/v1/sessions?username=`), a user's own
  sign-out everywhere (`DELETE /api/v1/sessions/me`), the session revoke of a
  deprovision (`deprovision_revoke`) and clearing an account's verified MFA factor
  (Settings, which ends every session of the account); those four go through
  `AuthManager::invalidate_user_sessions`, which deletes the durable rows and reports
  `db_persisted=false` when that delete fails, a credential change (a password change or an administrator password reset: the credential
  change owner deletes every durable session of the account in its own transaction),
  `yuzu-server --mfa-reset` (which ends the account's durable sessions after clearing its
  MFA enrolment), and **removing a user's `Administrator` grant** through `DELETE
  /api/v1/rbac/roles/{name}/assignments/{principal_id}` or MCP `unassign_rbac_role`.
  The last one is a clear inside the unassign transaction (see "RBAC administration
  surface invariants (A2/A1)" clause 1, which owns the lock order): the grant
  removal and the clear commit together, a failure of the clear rolls the removal
  back (REST `503`), and this replica's cached sessions of the user are dropped
  after the commit (`AuthManager::drop_local_sessions_of_user`, wired as the
  `RbacStore` local-drop callback in `server.cpp`; set once, never cleared). **The
  clear runs only when a grant row was actually removed.** A just-in-time user who
  elevates through eligibility alone holds no `Administrator` grant, so
  unassigning `Administrator` for that user is an idempotent no-op (success,
  audit `removed=false`, no clear, no local drop) and the elevation stays; the way
  to end that user's access is to revoke eligibility (the no-op unassign case in
  `test_rbac_account_lifecycle_guard.cpp` pins it). Other replicas converge
  on their next generation poll (about 1 s). While a replica's generation read is
  failing or slow it keeps serving its cached elevation until the 30 s stale-serve
  bound after its last successful read (`kSessionGenStaleServeBoundMs`); this is an
  accepted, documented residual. Neither bound holds after a database restore
  or a failover to a lagging standby: the restore can bring the cleared elevation back, and
  a session-generation value restored to exactly the one a replica has cached looks
  unchanged to it, so restart every replica (the "Sessions are durable" section of
  `docs/ops-runbooks/auth-db-recovery.md`). Does NOT end it: **removing a group-held
  `Administrator` role**, IdP group reconciliation and the RBAC enforcement toggle
  (an elevation is independent of every RBAC grant, and `POST /api/v1/elevate` checks
  `users.elevation_eligible`, not a grant), and **a later re-elevation**: the unassign
  leaves eligibility untouched, so an eligible user can elevate again. Operator kill
  order for a full stop: revoke eligibility (it clears the live window; REST only,
  because that route refuses MCP-tier and service-scoped tokens and no MCP tool
  for it exists yet), then unassign if the user holds the grant.
  Residuals: a request already past its authorization check when the clear lands is
  not recalled; a `POST /api/v1/elevate` that already passed its eligibility check
  can wait on the unassign's session-row lock and complete just after the unassign
  commits (an accepted, documented residual in the same family as re-elevation); an
  open MCP stream revalidates its attach credential only, not elevation
  (`AuthRoutes::revalidate_stream`), whereas the three execution event streams close when an
  elevation change alters their fleet-read answer (`docs/executions-history-ladder.md`); a throw from the post-commit local drop is
  caught in `RbacStore` (logged and counted in `RbacStore::local_session_drop_failures`,
  a test and defence signal that is not an exported metric), but the production
  callback `drop_local_sessions_of_user` is `noexcept` and swallows and logs its own
  errors, so that catch is a backstop production cannot reach; either way the replica
  converges on the poll. The audit shape is ` elevations_cleared=N` on the
  `rbac.role.unassigned` detail (joined to `removed=<bool>` by a space, not `; `)
  plus one `role.elevation.revoked` row (`reason=administrator_unassign
  cleared=N role=Administrator`), both only when N > 0, where N counts session rows
  with a nonzero window (an expired but unreaped window is counted). A retry after a
  lost COMMIT acknowledgement finds the grant gone, reports `removed=false` and
  writes neither. Eligibility revoke writes `user.elevation_eligibility.set` only,
  not `role.elevation.revoked`. The elevate and MFA-stamp
  writers (`elevate_session`, `stamp_session_mfa_proof`) now drop the cached session
  after their durable write instead of re-deriving it from the row they wrote, so a
  writer stalled across an unassign cannot put its pre-revocation elevation back
  into a cache entry a validator had just repopulated from the cleared row (on the next request of that
  session the replica re-reads the session row, and for a local account also checks that
  the account is active);
  `post_stamp_factor_recheck` keeps its in-place derive. Because the elevate writer
  now leaves the cache cold, `revoke_elevation` (the self-service step-down and the
  `/elevate` audit-failure compensating revoke) no longer lets a failed durable
  read stop the clear: it still attempts the clear and, when that succeeds, answers
  true if a session row existed and flags the lookup as degraded (`was_elevated` is then
  unknown: an elevation, if there was one, has been ended; `POST /api/v1/elevate/revoke`
  then audits `was_elevated=unknown` rather than `true`); a failed read AND a failed clear still
  fail closed. After a successful durable clear it drops this replica's cached session
  (advancing the cache epoch) instead of zeroing it in place, so the next request on that
  session re-reads the cleared durable row and a validator that read the elevated row
  before the clear cannot re-cache it.
  If the compensating revoke itself fails the request answers `500` with
  `Sec-Audit-Failed` and logs at CRITICAL (`manual revocation required`); beyond the
  generic session-store degrade counter, no dedicated counter or alert rule ships
  for that compound state. In that state the elevation stays live and unrecorded until
  it is revoked or lapses. The compensating revoke is keyed by the session, so it also
  ends a window that a concurrent successful elevate on the same session had just opened
  (that call's `200` and `granted` row then describe a window that no longer exists); it
  loses elevation early and never adds access. `revoke_elevation` reads whether the
  session was elevated from this replica's cached copy first, so `was_elevated` in the
  `role.elevation.revoked` row can lag another replica's change by the generation poll
  lag; the clear does not depend on that read. These residuals are known and are not
  closed here.
- **Activation** — `POST /api/v1/elevate`
  `{"justification": <required>, "duration_secs": <int>}`. Requires the caller to
  be eligible **and** present a mandatory second factor **and** pass a fresh MFA
  step-up. The mandatory second factor is **local TOTP enrollment** for a local
  session, or a **fresh IdP-attested MFA `amr` proof** for an OIDC session when
  `--jit-oidc-amr-elevation` is enabled (OIDC elevation is **restored** by #1852's
  durable SSO identity provisioning — an OIDC session's stable principal now has a
  `users` row to key eligibility on; see "OIDC-amr elevation" below). This
  requirement is mandatory **unconditionally** here, NOT gated on
  `--mfa-enforcement`: elevation is the privilege-crossing boundary (non-admin →
  full admin), so — unlike the other step-up sites where the actor is already
  admin — an eligible operator who presents no second factor (a local session
  with no enrolled TOTP, or an OIDC session with no `amr` proof / the toggle
  off) is refused (403, `role.elevation.denied`). Sets
  `Session::elevated_until = min(now + min(duration, --jit-max-elevation-secs), session.expires_at)`
  (default cap 1h, max 24h; an absent/0 `duration_secs` defaults to the cap, a
  negative one is a 400, a present-but-wrong-typed field is a 400). **The window
  is also clamped to the session's own absolute `expires_at`** (follow-up B,
  shipped) — an elevation can never outlive the cookie session that carries it,
  even when the requested/capped duration would otherwise extend past it.
  **A session already AT or PAST its own `expires_at` — e.g. one that crosses
  its absolute lifetime in the window between `validate_session` and
  `elevate_session` — is REJECTED (401), not granted a zero-or-negative-length
  window** (governance hardening round, UP-1/UP-4 dead-window guard): a `200
  ok` response with `expires_in:0` would mislead a scripted caller into
  believing it holds admin, and the lapsed window would later mint a spurious
  `role.elevation.expired` for privilege that was never actually conferred.
  `AuthManager::elevate_session` computes this and leaves the session
  unmutated when it applies; the handler's existing nullopt→401 path (already
  used for "session vanished between validate and elevate") covers it, no
  separate branch needed. The response reports the TRUE remaining time as
  `expires_in` (seconds, computed after any clamp — always `<=` the
  requested/capped duration) alongside an absolute `expires_at` (RFC3339 UTC —
  read directly off the `system_clock` `elevated_until`, which since HA WS-1/1a
  (ADR-2002 §4) is a durably-persisted wall-clock instant, so it carries the
  same meaning across a restart and off-process). The justification is
  sanitised (control bytes incl. DEL →
  space) and capped (1 KiB) into the audit detail. The `role.elevation.granted`
  audit is **fail-closed**: if it can't persist, the elevation is rolled back
  (compensating `revoke_elevation`) and the call 500s with `Sec-Audit-Failed`
  — a privileged activation never stands without a record. Before that audit row, and
  after `elevate_session` has committed, the handler re-reads eligibility once more (fail
  closed) and compensates the same way when it was revoked (`403`) or cannot be read
  (`503`); see the ordering argument in the eligibility bullet above. Audits
  `role.elevation.granted` (justification + the true post-clamp duration +
  `expires_at` — kept in sync across the audit row, the JSON response, and the
  analytics event); `role.elevation.denied` for an ineligible /
  failed-eligibility / not-MFA-enrolled caller.
- **Effective role** — `auth::effective_role(session)` returns `admin` while
  `is_elevated(session)` holds, else the base `role`. THE authorization functions
  gate on it: `require_admin` checks `effective_role`, and
  `require_permission`/`require_scoped_permission` **short-circuit to allow** an
  elevated session (full admin for the window), except role changes and eligibility grants,
  which need the caller's own account (or IdP-mapped) admin role. Since HA WS-1/1a (ADR-2002 §4)
  `elevated_until`/`elevation_issued_ms` are **durably persisted** to
  `SessionStore` and authored from Postgres `now()` (#3715), so the elevation
  **survives a server restart** and adjudicates identically on any replica.
  `is_elevated` decides against a **local monotonic (`steady_clock`) deadline**
  derived from the DB clock at cache-populate (`derive_session_deadlines`) — with
  a generous `kWallSanitySkew` wall backstop for `steady_clock`'s suspend-
  blindness — and REJECTS a grant whose authored width exceeds the hard
  `kMaxElevationWindow` (24 h) ceiling or whose issued-at is in the future
  (a backward clock step below the grant). It is also bounded by the session's own
  absolute expiry, and auto-reverts when the window lapses or on explicit
  revoke/logout, but **not** on restart. See `docs/auth-architecture.md` →
  "Durable operator sessions (HA WS-1/1a, ADR-2002 §4)". The session reports its
  own elevation state on `GET /api/me` and `GET /api/v1/me` (`effective_role`,
  `elevated`, `elevated_until`, `can_access_settings`); `role` there stays the
  persisted role. `can_access_settings` comes from `authz::admin_gate_verdict`
  (`admin_gate.hpp`), the same function `require_admin` applies.
- **Scope: interactive cookie sessions only.** `/api/v1/elevate` reads the
  session cookie and `elevate_session` keys on the cookie token; API and MCP
  tokens resolve through `synthesize_token_session` (no cookie, no
  `elevated_until`), so a long-lived automation credential can **never** be
  elevated.
- **Sign-in provider settings need the caller's own role.** `POST /api/settings/oidc`
  and `PUT /api/config/{key}` for the `oidc_*` keys refuse (`403`) a session whose own
  `session->role` is not `admin`, even though `require_admin`/`require_permission`
  admit the elevated session: the provider's administrator group decides who is an
  administrator at SSO login, so it is a standing grant. Audit
  `oidc.configure / denied / elevated_session_oidc_change_blocked` and
  `config.update / denied / elevated_session_oidc_setting_blocked` (or
  `admin_role_required_oidc_setting_blocked` when the caller was not elevated). The
  `oidc_*` config rule refuses an MCP-tier token whatever its creator's role, audited
  `token_session_oidc_setting_blocked`; the handler also refuses a
  service-scoped token the same way (defence in depth; the permission gate already does).
- **Administrator-only runtime-config keys.** `PUT /api/config/{key}` for
  `plugin_signing_required`, `dex_alert_routing`, `dex_blast_min_devices`,
  `dex_blast_window_seconds`, `dex_blast_cooldown_seconds`, `dex_cohort_export_key` and
  `audit_retention_days` applies one caller rule. For the first six it is the rule of the
  Settings routes that also write them; `audit_retention_days` has no Settings route
  (the generic PUT is its only writer) and is in the class by design, because
  it is the stored audit-retention setting (reported by `GET /api/config`, evidence-bearing,
  and the lever that will govern enforcement once #483 lands); the stored value is not
  enforced today, the enforced window being `--audit-retention-days` plus a restart. The Settings
  routes are behind `require_admin`; the generic route uses the same predicate: `authz::admin_gate_verdict` (`admin_gate.hpp`) refuses a
  service-scoped token and an MCP-tier token whatever the creator's role, and otherwise
  requires the EFFECTIVE role to be `admin`. That role is the account's legacy
  `Session::role`, or a live JIT elevation, never an RBAC grant: an RBAC Administrator
  grant alone does not count (the one exception is an eligible OpenID Connect administrator
  token, which resolves `admin` through its `Administrator` grant, see "SSO administrator
  token authority"), and an engine principal is refused. Any administrator account session passes,
  including an administrator API token that is not MCP-tier. Unlike the `oidc_*` rule
  above, an active JIT elevation is admitted, as it is on those Settings routes. `Infrastructure:Write` alone
  does not suffice. The refusal precedes the store-open check and the body parse and is
  audited `config.update / denied` on `RuntimeConfig` with `target_id` = the key, no
  `attempted` row, and `detail` `token_session_admin_setting_blocked` (token) or
  `admin_role_required_setting_blocked` (effective role not `admin`); the Settings routes
  audit their denials as `auth.admin_required` instead. In production a service-scoped
  token and a `readonly` or `operator` MCP token are refused earlier by the permission
  gate, so the callers that reach this rule are a supervised-tier MCP token and, with RBAC
  on, a non-administrator holding `Infrastructure:Write`. Every other key
  (`response_retention_days`, `guardian_event_retention_days`, `log_level`,
  `heartbeat_timeout`, `auto_approve_enabled`) stays under `Infrastructure:Write`.
- **OIDC-amr elevation — RESTORED by durable SSO identity (#1852).** As of the
  `oidc:<iss>#<sub>` principal re-key (#1837/#1857), an OIDC session's principal
  is not a local-charset `users` username (it contains `:`/`#`), and before #1852
  the OIDC login path wrote **no `users` row at all** — so `is_elevation_eligible`
  fail-closed and OIDC operators could not JIT-elevate. #1852 auto-provisions a
  durable `users` row for the stable principal (`AuthDB::upsert_sso_identity`,
  migration v6 — see "Durable SSO identity" below), and the elevate route's
  target-lookup chokepoints now validate through `is_valid_principal` (a strict
  superset of `is_valid_username` that additionally accepts a reserved-prefixed
  `oidc:`/`saml:`/`ad:` principal), so an admin can grant `elevation_eligible`
  against the SSO principal and the eligibility gate passes. This does **not**
  resurrect the pre-#1837 accident where an SSO display name that coincidentally
  equalled a *local* username borrowed that local user's eligibility + TOTP — the
  principal is now the immutable `oidc:<iss>#<sub>`, bound to its own provisioned
  row.
- **OIDC-amr elevation (design).** An OIDC operator whose SSO
  session was authenticated with IdP MFA — asserted via the OIDC `amr` claim
  at `/auth/callback`, which seeds `Session::mfa_verified_at` when
  `amr_asserts_mfa(claims.amr)` is true (see `docs/auth-mfa-design.md` "OIDC
  interop") — CAN elevate without local TOTP enrollment. **Prerequisite:**
  eligibility is keyed on the `users` table row, which the OIDC login path now
  **auto-provisions** for the stable principal (`upsert_sso_identity`, #1852 —
  see "Durable SSO identity" below); an admin grants `elevation_eligible` against
  that SSO principal directly, no manual `POST /api/v1/users` step. MFA status is
  **not** consulted for an OIDC session — its second factor is the IdP `amr`
  proof, checked below, never a local TOTP secret. The mandatory-second-factor
  check at
  `POST /api/v1/elevate` (`auth_routes.cpp`) branches EXPLICITLY on identity
  source, not a single "skip the local check" flag:
  ```cpp
  const bool oidc_amr_proof = session->auth_source == "oidc" &&
                              session->mfa_verified_at.time_since_epoch().count() != 0;
  const bool oidc_amr_elevation = cfg_.jit_oidc_amr_elevation && oidc_amr_proof;
  if (session->auth_source == "oidc") {
      if (!oidc_amr_elevation) { /* 403 — distinct reason for no-amr vs toggle-off */ }
      // else fall through to elevation_step_up (freshness on the amr seed)
  } else {
      if (auto st = db->mfa_status(session->username); !st || !st->enrolled) { /* 403 */ }
  }
  ```
  **LOAD-BEARING (security-F1, hardening-round consistency S-2):** an OIDC
  session must **never** fall through to the local `mfa_status` lookup. A
  local *namesake* account (same username, unrelated identity) might be
  TOTP-enrolled, and an earlier draft that used a single `if (!oidc_amr_elevation)
  { <local enrollment check> }` guard let an OIDC caller with no amr proof
  inherit that namesake's enrollment — passing the enrollment gate on a factor
  the OIDC caller never actually presented, then possibly clearing
  `elevation_step_up` too (its no-proof-OIDC branch PASSes under
  `--mfa-enforcement=optional`), granting elevation with a **mislabeled**
  `mfa=local_totp` audit row. The disjoint `auth_source` branch above closes
  that: OIDC sessions have exactly one path to "second factor satisfied" (a
  seeded amr proof with the toggle on) and never consult the `users` MFA
  column at all. This seam remains the ONLY place that unconditionally blocks
  a single-factor (no-amr) OIDC session from elevating — `require_mfa_step_up`
  alone cannot, per the note above. **SAML** sessions carry no `amr` equivalent
  yet: they are provisioned but cannot elevate (no local TOTP to check either;
  SAML-MFA is a future workstream).
  A seeded-but-stale proof still falls through to the **same**
  `elevation_step_up` freshness gate every other session goes through — never
  a silent grant. The granted audit row records which factor source was used:
  `role.elevation.granted` detail is `duration_secs=<n> mfa=<oidc_amr|local_totp>
  expires_at=<rfc3339> justification=<text>` — `duration_secs` is the TRUE
  post-clamp window (follow-up B), and BOTH machine-parsed tokens (`mfa=` and
  `expires_at=`) are placed **before** the free-text `justification=` field
  (hardening-round consistency S-3) so a crafted justification containing a
  forged `mfa=...`/`expires_at=...` token can never be mistaken for the
  genuine, code-emitted values by a first-match grep.
  Toggle: **`--jit-oidc-amr-elevation`** (`YUZU_JIT_OIDC_AMR_ELEVATION`,
  default **true**; `--no-jit-oidc-amr-elevation` to disable). Disabling it
  means **OIDC sessions cannot use JIT elevation at all** — an operator must
  elevate from a local-authenticated session with local TOTP instead. This is
  NOT "OIDC sessions fall back to requiring local TOTP": an OIDC session has
  no way to present a local TOTP step-up (its step-up challenge is re-SSO, not
  a TOTP code), so the toggle-off denial is unconditional for that identity
  source, with its own distinct audited reason from the no-amr-assertion case.
  A one-time INFO log line is emitted at boot when OIDC is configured and the
  toggle is on, so an incident responder can discover the posture without
  reading source or an individual audit row.
- **`--mfa-step-up-window-secs` governs the OIDC-elevation proof-freshness
  bound too.** The elevate route's shared `elevation_step_up` gate (which
  every session — local and OIDC — must additionally clear after the
  unconditional enrolled/amr checks above) uses
  `cfg.mfa_step_up_window_secs` as its window when it is positive (default
  300 s), and 300 s when the operator has globally disabled step-up via
  `<= 0`, so the privilege boundary always requires a fresh proof. A positive
  value below 300 is used as-is; this is a substitution, not a floor. For an OIDC session this is the
  same `Session::mfa_verified_at` freshness check the local branch uses —
  there is no separate OIDC-specific timer; an operator narrows the window
  operator-wide with the one flag.
- **Incident response for a compromised SSO operator (no reaper/SCIM yet —
  #1859, tracked).** Until a deprovisioning sweep ships, stopping a
  compromised SSO operator's privileged access is two manual levers, both
  immediate on the replica that handles the call (other replicas converge on their next
  session-generation poll, about 1 s, up to about 30 s while that read is failing or slow;
  neither bound holds after a database restore or a failover to a lagging standby, which can
  bring a cleared elevation back: restart every replica, as the "Sessions are durable"
  section of `docs/ops-runbooks/auth-db-recovery.md` says):
  (1) `POST /api/v1/users/{principal}/elevation-eligibility
  {"eligible":false}` — stops future JIT elevation and drops any
  currently-active elevation window (`AuthManager::revoke_user_elevations`);
  (2) `DELETE /api/v1/sessions?username=<principal>` — force-logs-out the
  operator's current cookie session(s). Neither lever deactivates the
  `auth.users` row itself or stops the IdP from minting the operator a fresh
  session on next login (that requires IdP-side deprovisioning today); (1)+
  (2) together are the full standing-access kill switch available in this
  slice. #1859 will add a durable-side deactivation/reaper so a stale IdP
  removal ages the row out even without an admin doing this manually.
- **Step-down** — `POST /api/v1/elevate/revoke` clears the window
  (`role.elevation.revoked`). **Passive expiry on lapse is now audited too
  (follow-up A, shipped)** — `role.elevation.expired` — but LAZILY, not via a
  background reaper thread: there is no standing timer, so the row is emitted
  by `AuthManager::reap_expired_elevation` at the `AuthRoutes::resolve_session`
  cookie chokepoint, on the FIRST authenticated request the operator makes
  *after* the window has lapsed. `elevated_until` is cleared to the sentinel on
  that first observing call, so on a single server replica emission is exact (the
  clear is rechecked under the exclusive session lock); with several replicas a rare
  duplicate is possible (effectively-once, ADR-2002). A request that finds
  the sentinel already cleared (a prior reap, or a manual
  `revoke_elevation`/`revoke_user_elevations`, which clear the durable window to the same
  sentinel) emits nothing, so a manual step-down never ALSO produces a spurious
  `expired` row. **The `role.elevation.expired` emission is itself best-effort:
  it is never retried, so it can be lost** (governance hardening round, UP-3). `elevated_until` is
  cleared to the sentinel BEFORE the audit call, so a store failure loses only
  the confirmatory `expired` row, never the reap itself (the session still
  correctly reverts to base role) — and the window's end remains
  reconstructible from the earlier, fail-closed `role.elevation.granted` row's
  `duration_secs`/`expires_at`. **Boundary: an operator who elevates and never
  issues another authenticated request before abandoning the session (closing
  the browser, letting the tab idle) never triggers the lazy reap** — there is
  no event for that lapse, only the deterministic `granted` row + its
  `duration_secs`/`expires_at`, from which the window's end is still
  computable for audit reconstruction. **The same boundary applies to idle
  (inactivity) eviction** — see "Inactivity session timeout" below: if the
  idle reaper evicts the session (erases it from `sessions_`) before the
  operator's next request, that request never reaches `resolve_session`'s
  cookie-found branch at all, so the lazy reap likewise never fires; the
  window's end is, again, reconstructible from the `granted` row rather than
  from a live `expired` event. Implementation: `Session::elevated_until` +
  `AuthManager::elevate_session`/`revoke_elevation`/`reap_expired_elevation`
  (auth.cpp); the three
  endpoints in `auth_routes.cpp`; `Config::jit_max_elevation_secs`.

## Hardened mode (sso-only) + break-glass (SOC 2 CC6.3/CC6.6)

`/auth-and-authz` skill gap matrix P0 #3. Closes Workstream B *"Disable
local-password fallback in hardened mode (or tightly constrain break-glass
account policy)"* — this ships **both** halves.

- **`--auth-mode <standard|sso-only>`** (`YUZU_AUTH_MODE`, default `standard`).
  Under `sso-only` the local-password login path is disabled fleet-wide — only
  an SSO provider mints a session: OIDC (`/auth/callback`) or SAML (`/saml/acs`),
  both untouched by the gate (the `POST /login` gate keys on `auth_mode` alone,
  never on which provider is wired). The rejection at
  `POST /login` returns the **same generic 401** as a bad password (no
  "disabled"/"sso-only" wording, no `Retry-After`) so the response BODY carries
  no enumeration/mode/arm-state oracle, and `verify_password` (PBKDF2) is
  skipped for the rejected names — same posture as the lockout pre-check, with
  this accepted *timing* residue: during an arm window the armed break-glass name
  hashes (about 100 ms) and every other name does not, so timing can still show
  that the account is armed, and while it is armed the same hash identifies WHICH name is the
  break-glass user (while it is disarmed nothing in timing identifies the name). The arm-state READ is not name-dependent (#8632
  Step A, part of #8632): every sso-only `/login`, whatever name it submits,
  runs the same shared refresh of the configured break-glass user's arm state
  (see "Uniform arm-state read" below). The denial is recorded as a **metric, not a per-attempt audit row**
  (`yuzu_auth_local_disabled_total{target=break_glass|other}`) — a credential
  spray would otherwise grow `audit.db` without bound, the exact amplification
  the lockout *blocked* path avoids; the CC6.3 evidence is the boot-posture
  banner + this counter (the `{target}` label, cardinality 2, flags probing of
  the break-glass account itself for SIEM alerting).
- **Boot guard (fail-closed).** `sso-only` **refuses to start** unless at least
  one SSO provider is configured well enough to actually mint a session —
  otherwise every operator is locked out (the break-glass account is for an IdP
  **outage**, not for never wiring SSO). The testable core is
  `sso_only_boot_guard_ok` (`sso_boot_guard.{hpp,cpp}`), mirroring the SCIM boot
  guard; it accepts **either**:
  - **OIDC** — both `--oidc-issuer` **and** `--oidc-client-id` (the same
    predicate the OIDC provider's `is_enabled()` uses; issuer-without-client-id
    leaves SSO silently non-functional, review #1735 HIGH-1); **or**
  - **SAML** (non-Windows) — all five SAML settings (`--saml-idp-sso-url`,
    `--saml-idp-cert`, `--saml-sp-entity-id`, `--saml-sp-acs-url`,
    `--saml-idp-entity-id`) **and HTTPS enabled**. HTTPS is part of the gate, not
    deferred to runtime: `server.cpp` leaves the SAML provider disabled under
    `--no-https` (its Secure browser-binding cookie is dropped over plain HTTP,
    so `/auth/saml/start` would 404), so a SAML-only `--no-https` deployment would
    otherwise pass a presence-only gate and boot straight into a fleet-wide
    lockout. SAML is excluded on Windows because the provider is a compile-time
    stub there (it can never mint a session; running the *server* on Windows is
    out of scope regardless).

  That first gate (in `main.cpp`, before the server is built) checks config
  **presence** only. A second, runtime-wiring check (#4160) runs inside the
  `ServerImpl` constructor once the providers have been wired:
  `sso_only_runtime_providers_ok` (same file) takes the *outcome* — provider
  constructed and `is_enabled()` — and the server **refuses to start**
  (`startup_failed_`, non-zero exit, `[SSO] Refusing to start` in the log) when
  **no** provider is up. In practice this is the SAML leg: an IdP certificate
  that is unreadable, over 64 KiB, not a PEM certificate, or of a key type
  xmlsec cannot verify with (for example Ed25519), a bad or non-RSA SP signing
  key, would otherwise leave a sole SAML provider that looks enabled while every
  assertion fails. The cause is the preceding `error` log line. The certificate
  is judged by the **verifier's own loader**: `SamlProvider` loads the pinned
  certificate once at construction through the same `load_idp_key` helper that
  `validate_response` uses on every assertion, and exposes the result as
  `idp_cert_configured_but_broken()` (deliberately separate from
  `is_enabled()`, a config-presence test that existing tests satisfy with
  placeholder certificate strings). An earlier draft parsed the file with a
  different loader and disagreed with the verifier in both directions
  (`BEGIN TRUSTED CERTIFICATE` rejected, Ed25519 accepted), so the single shared
  helper is load-bearing: do not add a second certificate probe. The helper also refuses a key type outside the verifier's algorithm allowlist (RSA and EC key data), so a key that xmlsec can adopt but the verifier would refuse (Ed25519 and Ed448 on xmlsec 1.3.12) is reported broken at start-up, not at the first sign-in.

  Deliberate limits of that second check:
  - **Local only — no network.** OIDC discovery and signing-key fetches stay
    lazy (first use, #5692), so OIDC issuer/JWKS *reachability* is **not**
    probed at boot. An IdP outage during a restart must not stop the server
    booting: break-glass is the documented recovery for exactly that outage,
    and this check does not regress it.
  - **OIDC credential *readability* is already fail-closed elsewhere.** An
    unreadable, oversized or empty `--oidc-client-secret-file` makes the server
    refuse to start at flag-resolution time (`main.cpp`, `secret_file.hpp`),
    in every auth mode. That, not this runtime check, is the OIDC counterpart
    of the SAML certificate check; an empty secret supplied directly is a
    legitimate public client and is not refused.
  - **The OIDC leg of the runtime check is thin by construction.** In the shipped binary
    `--oidc-nat64-prefix` is validated at flag-parse time (`main.cpp`), so
    wiring leaves OIDC null only for a `Config` assembled outside the CLI. OIDC
    and SAML are still judged by the *same* predicate (did wiring leave a usable
    provider) so neither is treated as more trustworthy, but the practical
    coverage is on the SAML side.
  - **It proves the certificate LOADS, not that it is the right one.** A valid
    but stale (pre-rotation) certificate, the wrong certificate (for example the
    SP's own), or a certificate bundle (which may load using only its first certificate), loads fine and
    still fails every sign-in. On the OIDC side `enabled` means issuer and client
    id are set; a wrong client secret or redirect URI is found only at sign-in.
    Both belong to the IdP-validated class the local-only rule excludes.
  - **Break-glass cannot recover a refused start.** There is no running server to
    sign in to; arming covers an IdP outage *after* a successful start. After a
    refusal: fix the file and restart, or use `--auth-mode=standard` as a last
    resort (which brings local-password login back for every account, stale ones
    included, so rotate or disable leavers' passwords afterwards).
  - **Replicas sharing one certificate fail together.** A bad file stops every
    replica that reads it; validate the file before a rolling restart.
  - **One working provider is enough.** With both providers configured and one
    broken, the server starts, logs the failure loudly, and the broken one
    reports `..._provider_configured 1` / `..._provider_enabled 0`.
  - **Break-glass is not an SSO provider.** Configuring it does not satisfy the
    check.
  - **The refusal stops the whole server**, including the agent gRPC plane and
    API-token automation, not only operator sign-in (it uses the same
    `startup_failed_` mechanism as the other boot refusals). Under a restart
    policy a late-mounted certificate volume therefore shows as a short restart
    loop; the refusal text names `--auth-mode=standard` as a last resort and
    states that it re-enables local-password login for every account.

  `yuzu_auth_{oidc,saml}_provider_configured` / `..._enabled` (four unlabelled
  0/1 gauges, see `docs/user-manual/metrics.md`) expose "configured but disabled
  at runtime" for alerting: **`configured 1, enabled 0`** is the alertable state,
  because a bare `enabled 0` is also "not configured" (normal in `standard`
  mode). One shared publisher (`publish_*_provider_gauges`) writes them at
  startup, and the Settings OIDC save republishes the OIDC pair so it cannot go
  stale. They are startup/reconfigure state, not IdP health. Not wired into
  `/readyz`: a refused sole provider never reaches it, and a broken *secondary*
  provider is degraded, not unready. No alert rule ships yet (tracked as #6821) — it would read
  `configured == 1 and enabled == 0` and still needs a decision on the
  standard-mode case. The active SSO path(s) are named in the boot banner for
  CC6.3 evidence.
- **Break-glass account.** `--break-glass-user <name>` (`YUZU_BREAK_GLASS_USER`)
  designates the single local account exempt from `sso-only`, exempt **only
  while armed**. "Armed" is `users.break_glass_armed_until` (migration v4) — a
  future timestamp evaluated in SQL against `CURRENT_TIMESTAMP` exactly like
  `locked_until`, so the exemption **auto-expires** (default 24h,
  `--break-glass-window-secs` / `YUZU_BREAK_GLASS_WINDOW_SECS`, `86400`) and can
  never be a permanent standing bypass. A non-exempt or un-armed attempt gets
  the same generic 401 + `auth.local_disabled`.
- **Mandatory MFA, enforced two ways.** (1) Boot **fails closed** if the
  break-glass user doesn't exist or has no MFA enrolled
  (`break_glass_account_problem` in `auth_db`, shared by the boot guard and the
  arm one-shot; because `mfa_status` filters `is_active=1`, a soft-deleted user
  also reads as un-enrolled and is rejected). (2) If MFA is cleared out-of-band
  between boot and login, the login handler **hard-denies** the break-glass login
  (`403` + `auth.breakglass.denied`, `Severity::kCritical`) — it does **not**
  fall through to TOTP *enrollment*, because enrollment would hand a fresh secret
  to whoever proved the password and let a password-only adversary self-enrol and
  break the glass with no real second factor (governance UP-1). An enrolled
  break-glass login that proceeds emits `auth.breakglass.login` (`result=ok`,
  `kCritical` — `result=ok` means the *password* was accepted; the row's `detail`
  is explicit that the mandatory TOTP challenge still runs before a session is
  minted) + the metric `yuzu_auth_break_glass_login_total` + a `warn` log.
- **Lockout-exempt under sso-only (availability).** The break-glass account is
  exempt from failed-login lockout while `--auth-mode=sso-only`, so an attacker
  who learns its username cannot spray wrong passwords to keep it locked and
  render the escape hatch unreachable during an IdP outage (governance Hermes-F /
  UP-13). Safe because the second factor is still mandatory and, while un-armed,
  the password is never evaluated; wrong attempts are still audited
  (`auth.login_failed`) + per-IP rate-limited. Normal lockout still applies in
  standard mode.
- **One login client key (#8307 part A).** `server/core/src/client_key.hpp` is the ONE
  pure resolver (`resolve_client_key`; httplib glue in `client_key_http.hpp`) of "which
  client is this login request". It keys three things and nothing else: the LOGIN bucket of
  the pre-routing per-address rate limiter (`server.cpp`), and the per-source and
  break-glass keys of `AuthRoutes::acquire_pbkdf2` (all four callers). The API and
  health-probe rate-limit buckets do NOT use the trust-resolved key: they use the pure
  `canonical_peer_key` (the same IPv6 /64 collapse of the TCP peer, no trust logic, the header
  is never read), and every audit `source_ip` is the raw TCP peer (`req.remote_addr`). The result is a canonical parsed address only, never header text:
  IPv4-mapped IPv6 collapses to IPv4, IPv6 is truncated to a fixed /64
  (`kIpv6PrefixBits`, deliberately not a flag). Trust mirrors the gateway origin rules
  (ADR-0074; `yuzu_grpc_origin.erl`): decided by WHO CONNECTED. With nothing configured
  the header is never read. A peer inside a boot-time `--auth-trusted-proxy-cidr` list is
  a trusted proxy and its key is the `X-Forwarded-For` entry `--auth-trusted-proxy-count`
  places from the right (the NUMBER of proxies, 1 = the last entry; the gateway's
  `trusted_hops` is 0-based, which is why this flag is not called `hops`); entries to
  its left are never examined. A trusted peer's missing or short claim, or an empty or
  non-IP selected entry, is the single `unattributed` bucket, NEVER the proxy's own address (the one exception is a reserved proxy that sends no header, below). A peer
  outside the list is keyed on itself (counted `untrusted_source`) and its claim ignored.
  Boot validation (`TrustedProxyConfig::make`, called in `main.cpp` and again in
  `server.cpp`): the count and the CIDRs come together, no `0.0.0.0/0` or `::/0`, count at most 16 (a range wider than /16 or /48 is a boot WARN).
  EXTEND the one resolver and the one helper; a third resolution site would let the
  limiter and the PBKDF2 budget disagree about who a client is. The key for the limiter is
  built by ONE function (`limiter_key_for`, `client_key_http.hpp`) that the unit tests call and
  the lexical gate pins; the API and probe buckets use its pure `canonical_peer_key` (the /64
  collapse, no trust logic, no header read). A flood from many distinct keys still fills the
  unauthenticated lane; a returning browser gets past it with the known-device cookie, below.
  The limiters' key space is client-influenced, so `RateLimiter::purge_stale()` runs from the
  15 s sweep in short batches (the mutex is released between them), and each limiter is capped
  at `kMaxBuckets` keys: an at-cap miss runs at most one batch per second, and a still-full
  map serves a NEW key from one shared overflow bucket (never an unconditional refusal of every new key, never
  a scan per miss). Counted in `yuzu_rate_limiter_overflow_total{limiter}`.
- **Known-device cookie and lane (#8307).** `server/core/src/device_cookie.hpp` mints and
  verifies `v1.<key_id>.<user_id>.<issued>.<pw_tag>.<mac>` (HMAC-SHA256; the username is not
  signed, the body is unread before routing). Standing invariants: (1) it is never a credential:
  `resolve_session` and the request credential pin do not read it; (2) it is set only where a
  completed local sign-in sets the session cookie, never under sso-only or for the break-glass
  account; (3) a cookie only ADDS admission: the source's limiter bucket is charged first and
  the cookie's bucket only when it refuses, and the hash lanes go reserved, ordinary, device
  (`Pbkdf2Budget::try_acquire_device`, outside the cap, one in flight and one admission per
  second per key); both keys are `user_id` plus the MAC-verified `pw_tag`, so a cookie for an
  older password spends nothing of the current one; (4) extra allowance is for the cookie's
  account only: a request the cookie's bucket alone admitted (`Admission::device_only`, handed
  to the route per worker thread) is judged on the submitted or pending account before anything
  else, and in the lane the database is read only after the slot is held; a mismatch or read
  error answers exactly the ordinary `429`, so there is no name oracle; (5) the limiter fallback
  is only for `POST /login` and `/login/mfa` with a verified MAC and expiry, no database; (6)
  lockout is unchanged; (7) the key is stored only as a `SecretCodec` envelope (`auth.device_cookie_keys`, in the KEK scan), loaded once at
  boot; a load failure turns the lane off and never fails boot. `pw_tag` is what makes a
  password change or reset end the cookie. Operator text: `docs/user-manual/authentication.md`
  "Known-device sign-ins during a login flood".
- **Reserved sources: the break-glass path (#10879).** The pre-routing limiter cannot know the
  submitted name, and a path open to every address can be flooded, so admission that survives a
  flood has to depend on where the request comes from. `--auth-reserved-source-cidr` (default
  loopback; `ReservedSources` in `client_key.hpp`) gives such a source its own limiter instances
  (`admit_rate_limit` / `limiter_for`, `client_key_http.hpp`) and `kReservedLaneSlots` (2) PBKDF2
  slots outside the cap (`Pbkdf2Class::kReserved`, tried first by `acquire_pbkdf2` for the `login`
  and sign-in `mfa_recovery` routes (not the authenticated step-up), falling back to the ordinary class). Standing invariants:
  (1) reservedness only ADDS capacity; it never skips authentication, lockout, MFA, the arm check
  or audit; (2) it is a property of the address the bucket is keyed on: the login bucket judges
  the resolved client (a claimed loopback address counts only when the peer is loopback
  too), the API and probe buckets judge the TCP peer and never read `X-Forwarded-For`; (3) a trusted, reserved peer with no claim is keyed on the peer
  (`no_claim_reserved_peer`, counted and WARNed), never reserved on `unattributed`; (4) the list
  is width-bounded (/16, /48; loopback excepted) and each reserved limiter is capped at
  `kReservedMaxBuckets`; (5) the lane does not depend on the submitted name, so it adds no name
  oracle; (6) with every client on one loopback address no bound is looser than for one source,
  apart from the 2 slots. Rejected alternatives: a separate break-glass login path or limiter
  (floodable by many keys), deferring the overflow `429` until the body names the user (a name
  oracle and pre-auth body reads), a separate listener (much more surface), a larger cap (does
  not admit an unseen address). Limits and operator guidance:
  [user manual](user-manual/authentication.md#reserved-sources-break-glass-during-a-login-flood).
- **The second-factor failure budget is NOT exempted for break-glass (WP03).** The
  lockout exemption above covers failed *passwords* only. Wrong TOTP/recovery codes
  count against the durable per-account MFA budget (`auth.users.mfa_failed_count` /
  `mfa_locked_until` / `mfa_last_attempt_at`; reserve-before-verify in ONE row-locked DB
  statement, so an attempt that cannot be counted is never verified and answers 503;
  a verified code refunds only its own reservation) for the break-glass account like
  any other, because exempting it would leave the only protected factor of the
  highest-value account open to online guessing by anyone who knows the password.
  Accepted trade-off: an attacker who already knows the break-glass PASSWORD can keep
  its MFA locked for one window at a time (`auth.mfa.lockout.applied`). The lock is
  time-boxed and self-clearing. What clears it early: an operator unlock
  (`POST /api/v1/users/{name}/unlock` / MCP `unlock_account`), an administrative
  password reset, reactivation, `--mfa-reset`, and **`--break-glass-arm`** (the
  out-of-band recovery: it resets the budget in the same statement that arms, and its
  `auth.breakglass.armed` audit row says so). A self-service password change does NOT
  clear it. Sole-administrator wedge (sole admin, enrolled factor, no API token, locked
  at step-up): the only host-CLI remedies are `--break-glass-arm` (if that account is the
  configured break-glass user) or `--mfa-reset <user>` then re-enrol; otherwise wait out
  the window.
- **Lock windows follow the database clock.** The MFA failure budget's `mfa_locked_until` and
  `mfa_last_attempt_at` are authored from, and compared against, the Postgres `now()` (DB-clock
  authority, #3715) like the password lockout and the sessions. A forward step of the database
  clock of at least the remaining lock time ends a live lock early and starts a fresh failure
  count (a new set of guesses); a backward step lengthens the lock. This is a limit of
  database-clock authority shared with the password lockout; an operator unlock still clears a
  lock. Accepted by the owner (2026-11-18) as a documented residual.
- **Arming is an out-of-band host operation, never a session route.** The IdP
  being down is *why* you break the glass, so arming cannot depend on a login.
  `yuzu-server --break-glass-arm` (with `--break-glass-user` + `--postgres-dsn`
  for the auth store, and `--data-dir` for the audit-store write below — the
  auth store itself moved to Postgres/ADR-0006 and no longer needs
  `--data-dir`, but the one-shot still verifies the SQLite `audit.db` under
  `--data-dir` before mutating) arms the account for the window and exits —
  mirroring the `--mfa-reset` break-glass contract (#1226): it validates the
  account (exists + MFA), verifies the audit store is **writable before**
  mutating, and writes
  `auth.breakglass.armed` attributed to the **kernel-authoritative OS identity**
  (`resolve_os_principal`, not the forgeable `USER` env var), `principal_role =
  break-glass`. Refuses to arm — and exits non-zero — if any check fails or the
  audit row can't persist.

The gate is tri-state (`SsoOnlyGateResult`: `kOpen`, `kBreakGlassArmed`, `kRefused` for a
definitive answer, `kTransient` when the arm state could not be established) and has four
callers: `POST /login`, the password-change verify function, and the MFA step
(`POST /login/mfa`) before a code is spent and again before the session is minted.
Standing invariants, pinned by `tests/test_mfa_budget_wiring_lexical.py`: (1) the ONE admit set
is `SsoOnlyGateResult::admits_password_evaluation()` (open or armed), and `kTransient` is a
refusal for every caller except the MFA step's second check; (2) a failed, stale or
in-flight read is never recorded as "not armed" and never cached, and an "armed" snapshot whose read
started at or before a "not armed" read this server holds is never served from the cache, and the first MFA
check refuses such an answer as a disarm before anything is verified or spent; the second check applies the
same test to its own read, so an "armed" own read is refused as a disarm when the "not armed" time this server
holds is at or after that read started. That time only moves forward (`bg_last_not_armed_at_`): an own read
records when it ENDED, a shared refresh when it STARTED (recording the end there would refuse re-armed logins
after their recovery code is spent). The residual, pinned by a test: a shared "not armed" read that started
before the own read, but finished during it, does not refuse that own read's "armed" answer; (3) no "armed" read is
honoured more than `kArmSnapshotMaxAge` (4.5 s) after it started, one comparison
(`arm_observation_fresh`, on the steady clock) at every site; (4) the first MFA check uses the cached
single-flight mode (its snapshot is what the second check's bounded rule relies on) and puts
the pending token back on a transient answer; the second check reads the arm state itself
(`SsoOnlyArmRead::kOwnFreshRead`), never writes the armed cache, and may admit on a failed read
only inside that bounded rule (before the first snapshot's window end, at most 4.5 s after that
read started, the same non-empty arm id, no "not armed" read recorded on this server
since, and at most 4.5 s of WALL time since that read started), with one sample of each clock taken
after the gate returns. The steady clock does not advance while the host is suspended, so every
bound above except the wall-time one is measured on it and cannot see a suspend; the wall clock is therefore sampled
when each shared read starts (the first check carries that sample) and once after the second
gate call, ONLY to refuse (a wall clock that moved backward changes nothing, and wall time
never admits). It sees a suspend only if the wall clock moves forward across it. Operator
text: [Authentication](user-manual/authentication.md) and the break-glass runbook.

**Uniform arm-state read (#8632 Step A; part of #8632, which stays open).** In the cached
single-flight mode under `sso-only`, EVERY gate call, whatever name was submitted, runs the same
shared refresh (`break_glass_arm_shared_gate`), and the refresh's query argument is always
`cfg_.break_glass_user`, never the submitted name. Another name is then answered
`kRefused`/`kNotBreakGlass` without reading or writing anything name-dependent, and it is never
given `kTransient`. The `cfg_.break_glass_user.empty()` early return (no account, no read) and the
`kOwnFreshRead` path (still only for the break-glass pending entry) are unchanged. Callers: `/login`
and the password-change verify function now refresh for every name; the MFA step's two checks are
reached only with a break-glass pending entry, so their behaviour is unchanged. Consequences, all
accepted: (a) whichever request first follows a cache expiry pays the read, and the name does not
predict who pays; (b) any anonymous `/login` can now trigger the arm-state read, so the
`refresh_busy` refusal is reachable without knowing the name (bounded by the single flight and the
1 s cache, and the wire answer is the same generic 401); (c) `yuzu_auth_break_glass_arm_gate_total{result}`
and the "arm-state read failed" warning are now driven by all sso-only login traffic, not only
traffic naming the break-glass user, so their rate is no longer a signal of break-glass probing
(`yuzu_auth_local_disabled_total{target=break_glass}` still is); no shipped alert rule keys on them.
Residual, not closed: during an arm window the armed name hashes (PBKDF2, about 100 ms) and others
do not. A dummy PBKDF2 for rejected names was rejected: it cannot reach equal work, the lane and
status differences would create a name oracle of their own, and it imports the #8307 slot
starvation. An MFA-step dummy verify was rejected too: `mfa_verify_login_code` takes a row lock,
decrypts and burns a matching code, so it is not side-effect free. Lockout parity at the MFA step
(a refusal by the arm check reserves nothing, a wrong code is counted) stays the owner-ruled
residual (ledger `governance.d/wp03-mfa-login.EY418w.jsonl`, rows `r8-r1-breakglass-name-timing-differential`
and `r10-mfa-step-arm-state-observable-and-lockout-parity`). The maintainers' rationale, pending
owner confirmation: counting arm refusals toward the second-factor budget would let a holder of a
break-glass pending token lock the account's second factor while it is disarmed.

Further residuals of Step A, recorded by governance rounds 1 and 2. (0) A refused break-glass attempt (`refresh_busy` or not armed) leaves a metric and a log line but no audit row; an auditor cannot distinguish an anonymous-flood refusal from an operator locked out. This is the long-standing metric-only denial design; adding a row is a production change and is owner decision (e), pending. (0b) The "arm-state read failed" warning is rate-limited per failure episode: during a flapping database it can repeat (a successful read re-arms it), and two threads that both see the first failure can log twice; both are benign and the counter is the authoritative volume. (1) A `refresh_busy` refusal is a
slightly faster refusal than a hashing one, so, over many samples, it is a weak probabilistic timing
signal for the break-glass name too; it needs a refresh in flight, which any sso-only traffic can
cause. (2) Each server replica has its own cache and single flight, so N replicas read the arm state
up to N times a second, and a disarm can lag by up to one cache window on each. (3) How long can one
refresh hold the in-flight flag (#8632 UP-4)? The flag is released by RAII (`Done`) when the read
returns or throws, so it is never held past the read. The read is bounded by the pool acquire
(`kReadTimeout`, 1.5 s), `lock_timeout` 1 s and `statement_timeout` 1 s, which the SERVER enforces; the
libpq calls have no client-side timeout. Measured (unless the DSN sets its own `connect_timeout` or `tcp_user_timeout`, in which case `pg_pool.cpp:120-134` skips the injection and the bound is the operator's) from `pg_pool.hpp`/`pg_pool.cpp` (`Options`
defaults, `connect_one`): `connect_timeout` 10 s, `keepalives_idle` 30 s and `tcp_user_timeout` 10 s,
and `server.cpp` leaves them at the defaults. So on a DARK path (a dropped socket) the calling thread waits
at most about `tcp_user_timeout` (10 s on Linux) plus a connect of up to 10 s, then the connection
fails and the flag is released: bounded, and fail closed (the break-glass name is refused as
`refresh_busy` meanwhile, and an armed answer is never honoured past 4.5 s). Two cases are NOT
bounded by this change: macOS, where `tcp_user_timeout` is a no-op (keepalive detection only), and a
backend or pooler that stays reachable and ACKs at the TCP level but never answers (nothing in libpq
or the pool times it out). Both hang every store on that pool, not only this gate, so the gate does
not add a deadline path of its own; the follow-up that moves the refresh to a background worker with
its own deadline closes it.

Implementation: the gate runs first inside `verify_password_with_lockout`
(order: gate, PBKDF2 slot, reserve, verify, refund); accessors `AuthDB::break_glass_status` /
`arm_break_glass` (single `UPDATE ... RETURNING`, no `sqlite3_changes()` —
#1033); the boot guard's testable core is `sso_only_boot_guard_ok`
(`sso_boot_guard.{hpp,cpp}`, shared with `server.cpp` via `saml_config_complete`),
called from a thin wrapper in `main.cpp` alongside the flags + arm one-shot;
`Config::auth_mode` / `break_glass_user` / `break_glass_window_secs` in
`server.hpp`. Tests: `tests/unit/server/test_auth_break_glass.cpp` (DB
accessors) + `test_auth_routes_hardened.cpp` (login-gate wire path) +
`test_sso_boot_guard.cpp` (boot-guard predicate — OIDC/SAML/HTTPS/platform —
and the runtime-wiring decision table, #4160).

## RBAC group provisioning (#1832)

Every OIDC `/auth/callback` login reconciles the IdP's `groups` claim into the
RBAC store (`RbacStore::reconcile_idp_memberships`), so group-scoped role
assignments made against an IdP-sourced group stay in sync with the IdP's
current membership. Mirrors the break-glass metric/audit treatment above.

- **Namespacing (confused-deputy fix).** Every IdP-asserted group is written
  as `<source>:<group-id>` (`entra:8f3c...`, via `namespaced_group_name`) —
  never the raw IdP id. A locally-created RBAC group can therefore never
  collide with (or be impersonated by) a same-named IdP group; `create_group`
  additionally rejects a `source='local'` create whose name starts with a
  reserved IdP prefix (`local:`/`entra:`/`saml:`/`ad:`, derived from the same
  list of recognized IdP sources `reconcile_idp_memberships` accepts — adding
  a future IdP there automatically reserves its prefix too).
- **Reconcile, not append-only (deprovisioning fix).** The transaction upserts
  every asserted `{external_id, display}` AND deletes any of the user's
  memberships in a `source`-owned group that was NOT re-asserted this login —
  scoped to `groups.source = ?`, so it is structurally incapable of touching a
  `source='local'` membership. An empty asserted set (the IdP now reports zero
  groups) removes ALL of the user's `source`-owned memberships — full
  deprovisioning takes effect on the user's next SSO login (residual: a live
  session/token retains its prior roles until re-authentication, tracked in
  #1836 — see the session-revocation REST surface above for the manual
  interim mitigation).
- **Source-verify guard.** Before joining a membership to a namespaced group
  row, the reconcile checks that row's `source` column matches the call's
  `source`. A pre-existing row of a DIFFERENT source occupying the same
  namespaced name (e.g. a local group literally named `entra:<gid>`, created
  before the `create_group` reserved-prefix guard existed) is never joined —
  closes a residual confused-deputy path the namespacing alone doesn't cover
  on an upgraded deployment carrying pre-guard data.
- **Group-overage skip (UP-1).** Entra omits the `groups` claim entirely
  (replacing it with a `_claim_names`/`_claim_sources` indirection pointer)
  once a user belongs to more groups than fit in the token. Treating the
  resulting empty claim as "zero groups" would delete every one of the user's
  existing memberships on that login — a silent mass-deprovision of a
  legitimate, heavily-grouped user. `OidcProvider::parse_id_token` sets
  `groups_claim_present`/`groups_overage` on `IdTokenClaims`; the free
  function `groups_claim_reconcilable(claims)` (mirrors `amr_asserts_mfa`,
  unit-testable without a live route) gates whether `/auth/callback` calls
  the reconcile at all. When it doesn't, existing memberships are left
  untouched and the login still proceeds — fail-OPEN on membership, never on
  authentication.
- **Cap + input validation (fail-closed on abuse, fail-soft on garbage).** An
  assertion of more than `RbacStore::kMaxIdpGroupsPerLogin` (200) groups
  denies the login outright (no session minted) before any mutation — defends
  against a compromised/misconfigured IdP turning one login into an unbounded
  write storm. Within the cap, an individual asserted entry with a blank or
  implausibly long (`>512` byte) `external_id` is silently dropped rather than
  seeding a garbage group.
- **Source contract.** `reconcile_idp_memberships` rejects `source == "local"`
  or an empty source outright (`unexpected`, no mutation) — the
  stale-membership DELETE's `source`-scoping is safe only for a real IdP
  source; a miswired call passing `"local"` would mass-delete every local
  group membership fleet-wide.
- **Fail-closed on the login.** An over-cap assertion or a reconcile-store
  failure (e.g. an unreachable/degraded PostgreSQL `rbac_store` — pool-acquire
  timeout or query error, ADR-0041) denies the login outright before a
  session is minted — a heavily-loaded or unhealthy `rbac_store` degrades
  availability (SSO logins fail) rather than integrity (a session with
  stale/unreconciled roles). The break-glass/local-password escape hatch
  (`/login`, hardened-mode) is unaffected — it never calls `/auth/callback`
  and so never touches group reconciliation.
- **Audit + metrics.** `auth.sso_group_provision` (`result=ok|skipped|error`)
  — `ok` only when the reconcile actually changed something
  (`detail=source=entra;added=N;removed=M`, `added+removed>0`; a no-op login
  writes no row), `skipped` for the group-overage/absent-claim case
  (`detail=reason=groups_overage|groups_absent;source=entra`), `error` for a
  denied login (`detail=reason=<cause>;source=entra`). An `error` result also
  emits the shared `auth.oidc_login_failed` audit row + analytics event (the
  same ones the token-exchange-failure branch emits) so a SIEM query counting
  failed OIDC logins by that action doesn't miss a provisioning-denied one.
  Metric: `yuzu_auth_sso_group_provision_total{source, result}` (same
  `result` vocabulary). See `docs/user-manual/audit-log.md`.

Implementation: `RbacStore::reconcile_idp_memberships` /
`namespaced_group_name` (`rbac_store.{hpp,cpp}`); the callback gate in
`auth_routes.cpp` `/auth/callback`; the claim parsing + gating decision in
`oidc_provider.{hpp,cpp}` (`IdTokenClaims::groups_claim_present` /
`groups_overage`, `groups_claim_reconcilable`). Tests:
`tests/unit/server/test_rbac_store.cpp`, `test_oidc_provider.cpp`.

**SAML now rides this same reconcile path (source `"saml"`).** The
`/saml/acs` handler reconciles `--saml-group-attribute`'s asserted values
the same way, before minting the session — see
`docs/user-manual/authentication.md` "SAML Fine-Grained RBAC" for the
operator-facing detail. Two SAML-specific differences from the OIDC shape
above: (1) SAML has no `groups_claim_present`/`groups_overage` equivalent —
it cannot distinguish "attribute absent" from "attribute present, zero
values" — so an EMPTY asserted set skips reconciliation unconditionally
(never reconciles zero groups), rather than gating on a presence signal;
(2) the cap is enforced by the SAML verifier itself
(`saml::kMaxGroupValues`, 200 — aligned with, and independent of,
`RbacStore::kMaxIdpGroupsPerLogin`) via a `group_cap_truncated` flag on the
parsed assertion, and a truncated assertion denies the login before
`reconcile_idp_memberships` is ever called (never a partial/truncated
reconcile).

## Stable principal vs. display name (#1837)

`Session` carries two separate identity fields with different jobs:

- **`username`** — the STABLE authorization principal. `check_permission`,
  `reconcile_idp_memberships`, elevation eligibility, and every audit
  `principal` field key on this value. It must be immutable for the
  lifetime of the identity it represents.
- **`display_name`** — a human-readable label for UI/audit-DETAIL
  rendering ONLY. Never consulted for authorization; safe to change on
  every login.

**Why this split exists.** Before #1837, `create_oidc_session` keyed
`username` on `claims.name` (falling back to `claims.email`) — an
IdP-editable, non-unique display label. Two different SSO users who
happened to share a display name (a common collision in orgs with
duplicate names, or after a legal name change re-used an old name)
collided onto ONE authorization principal. Once #1832 shipped
`reconcile_idp_memberships` — which deletes a principal's un-reasserted
IdP-sourced group memberships on every login — that collision became
destructive: user B's login could silently delete user A's group
memberships (and, in the group-membership window between the two
logins, inherit A's roles).

**The fix.** OIDC sessions now key `username` on:

```
"oidc:" + iss + "#" + sub
```

`sub` (the OIDC subject claim) is only guaranteed unique **per issuer**
(RFC 7519) — a bare `sub` from two different IdPs (or two tenants of the
same IdP product) could theoretically collide, so `iss` (the token
issuer) scopes it. This is an OPAQUE id — never render it as a human
name. `display_name` is set to `claims.name` (falling back to
`claims.email`), exactly as `username` used to be computed, and is
free to change on every login without touching the stable principal or
the RBAC memberships/roles bound to it.

`sub` is now authorization-load-bearing (it is half of the RBAC
principal), so `OidcProvider::validate_claims` — the same chokepoint that
already rejects `iss`/`aud`/`exp`/`nonce` mismatches — also rejects a
token whose `sub` is empty, contains a control character (byte `< 0x20`
or `== 0x7F`, including CR/LF/tab), or exceeds 255 bytes, and rejects an
empty `iss` defensively. Without this, an IdP token that omits `sub`
would collapse every such login onto the single principal `oidc:<iss>#`
(destructive under the #1832 reconcile), and a control/newline byte in
`sub` would corrupt the audit `principal` column. Rejection is
fail-closed — the login is denied (`auth.oidc_login_failed`), no session
minted.

**Recovering a human name without a live session.** There is no
persistent principal→display-name directory. The audit `principal`
column is the authoritative stable id (`oidc:<iss>#<sub>`) for every SSO
audit row; the human name for that same login is carried alongside it in
that row's `detail` field (`display=<sanitized name>;email=<sanitized
email>` — see `/auth/callback`'s `audit_log_for_principal` calls, which
attach this to every SSO audit action: `auth.oidc_login`,
`auth.oidc_login_failed`, `auth.sso_group_provision`). A live session's
`Session::display_name` is the other source, for the currently-signed-in
user only. Rendering a principal for which no session is live and no
audit row is being inspected (e.g. an admin-facing user list keyed on raw
`username` strings) has no name to show today — a durable
principal→display-name directory (persistent, survives restart, joinable
outside an audit row) is tracked as a fast-follow in **issue #1852**. An
earlier revision of this section documented an in-memory
`AuthManager::sso_identities_` resolution map upserted on every
`create_oidc_session` call; it had zero production callers (every render
site used a live session or an audit-row detail instead) and was removed
as dead code in the #1837 governance hardening round.

**Render sites.** `GET /api/me` (the "who am I" read, consumed by the
app shell's script, `app_shell.cpp`, which fills `nav-user`/`context-user` on
every page) and
`GET /api/v1/me` both now return `display_name` alongside the stable
`username`; the shell script shows `display_name`, falling back to
`username` for a legacy/local session predating this field.

**SAML was unaffected this slice; since resolved (ADR-2001 PR4a).** At the
time of the #1837 hardening round documented above, `create_saml_session`
still keyed `username` on the raw NameID (`display_name` set to the same
value, purely for render-site parity) — SAML did not sync to `rbac_store`
yet (dropped in #1827; it now does, under source `"saml"`, see #1832
above), so the collision risk this fix closes was dormant there. ADR-2001
PR4a has since closed the SAML side of the same gap:
`create_saml_session` now keys `username` on the stable
`saml_principal_id(entity_id, name_id)` (`"saml:" + entity_id + "#" +
name_id`, `saml_principal.hpp`), mirroring the OIDC split above
byte-for-byte; `display_name` still carries the raw NameID for render-site
parity. This unlocks force-logout (`DELETE /api/v1/sessions?username=
saml:<entity_id>#<NameID>`, `is_valid_principal` accepts the `saml:`
reserved prefix on the same wider SSO charset as `oidc:`) and SCIM
deprovision-time session revocation for linked SAML identities (see
`docs/user-manual/scim-provisioning.md` "SCIM ↔ SAML identity linkage").
JIT elevation is **not** part of this fix: a SAML session cannot elevate
(a SAML sign-in writes an `auth.users` row through
`AuthManager::provision_saml_identity`, but the elevation endpoint refuses
every SAML session before any eligibility read).

**Audit-detail-field injection defense (`sanitize_detail_value`).** Every
IdP-supplied value that reaches an audit `detail` string or an
`emit_event` JSON attribute — `name`/`email`/`sub` (and the derived
`display`) — is untrusted: a hostile or misconfigured IdP, or a
user-editable IdP profile field, controls it. `detail` is a flat
`"k=v;k=v"` string parsed by SIEM tooling, so an unsanitised value could
inject `;`/`=` to forge additional fields or `\r`/`\n`/other control
bytes to inject fake log lines. `detail::sanitize_detail_value`
(`auth_routes.hpp`/`.cpp`) is the single chokepoint that neutralises
this: it first folds the value through `log_key_token` (C0, DEL, well-formed C1
(U+0080-U+009F), U+2028 and U+2029 become `_`; input over 256 bytes is shortened
before the 128-byte head clip), then replaces `;`, `=`, `\r`, `\n` and any
remaining control byte with `_`, then truncates to 128 bytes on a UTF-8
code-point boundary.
Every `display=`/`email=`/`oidc_sub`/`name` value attached in
`/auth/callback` is run through it before concatenation. **It is
audit-detail-field-injection defense only — it does NOT strip HTML
markup and is not a stored-XSS defense by itself.** A value with no
control bytes (e.g. a display name containing `<script>`) passes through
unchanged; if that value is later rendered into HTML, the render layer's
own escaping (`html_escape`) is what neutralises it. See the docstring on
`detail::sanitize_detail_value` in `auth_routes.hpp` for the full contract.

**Migration.** `RbacStore` **legacy SQLite** schema v3 (distinct from the PG
schema's own v3, ADR-0041 — different migration sequences, same file)
deletes every `group_members` row
belonging to an IdP-sourced group (`groups.source != 'local'`) on
upgrade — those rows were keyed on the OLD display-name principal and
would otherwise be BOTH orphaned (never re-referenced by the new
stable-keyed principal) AND a resurrected confused-deputy hazard: a
LOCAL user who later takes the old display name as their username would
silently inherit whatever roles the stale row's group grants. The purge
is additive/safe — only `group_members` rows for non-local groups are
removed; `groups`/`roles`/`role_permissions`/local memberships are
untouched, and IdP membership re-populates under the new stable key on
each affected user's next SSO login via `reconcile_idp_memberships`.

**Resolved — durable SSO identity restores OIDC JIT admin elevation
(#1852).** `AuthDB::set_elevation_eligible`/`is_elevation_eligible` key on
`users.username` and were gated through `is_valid_username`, which allows
only alphanumerics plus `. _ -` and explicitly rejects `:` (comment:
"prevent config file format injection"). The stable OIDC principal shape
(`oidc:<iss>#<sub>`) contains both `:` and `#`, so it failed that check
unconditionally — `POST /api/v1/users/{name}/elevation-eligibility` 400'd
before reaching the store, and `is_elevation_eligible(session->username)`
for a live OIDC session returned `InvalidUsername`, treated as
fail-closed/denied by the caller. Widening `is_valid_username`'s charset
alone would not have been sufficient: an OIDC login provisioned **no
`users` row at all** — `elevation_eligible` is a column on `users`, and
there was no row for an SSO principal to set it on. Both halves are now
fixed:

- **Durable identity row.** `/auth/callback` calls
  `AuthManager::provision_sso_identity` immediately after
  `create_oidc_session` mints the session — a new, independent call, not
  folded into `create_oidc_session` itself (that method holds `mu_` for the
  in-memory session map; provisioning does unrelated auth-store I/O that must
  not serialize behind it). It forwards to `AuthDB::upsert_sso_identity`
  (originally SQLite `auth.db` migration v6, now columns on the Postgres
  `auth.users` schema: `identity_source`, `external_iss`,
  `external_sub`, `display_name`, `last_seen_at`), which `INSERT ... ON
  CONFLICT(username) DO UPDATE`s a row for the stable principal —
  `password_hash`/`salt_hex` are `''` (never resolvable on the local login
  path — see the constant-time-compare note at the top of this document),
  `role` defaults `'user'` on first insert only. The `ON CONFLICT` refresh
  arm updates **only** `display_name`/`last_seen_at` and the
  two administrator-group columns (`idp_admin_group`, `idp_admin_asserted_at`,
  set from this sign-in's group decision, both cleared when it resolved user;
  `last_seen_at` never moves back, and the two exceptions for an asserting
  sign-in are in "SSO administrator token authority");
  it deliberately never touches `role` or `elevation_eligible`, so a standing
  admin grant and elevation eligibility survive every re-login. **A failed
  write refuses the sign-in:** `provision_sso_identity` answers `kWriteFailed`,
  the session just minted is invalidated by its own token, no cookie is set and
  the callback audits `auth.oidc_login_failed` with
  `reason=identity_fact_write_failed`, because a demoting sign-in whose write
  failed would leave an earlier administrator record in place. An id the store
  cannot hold (`kInvalidPrincipal`) has no row and still signs in. The callback runs
  `reconcile_idp_memberships` (when group provisioning applies; its own committed transaction)
  before the session mint and this write, so a refusal here leaves the IdP-synced
  memberships already applied, with no
  session, SCIM link or login observation written.
  IdP-side deprovisioning has no push signal into Yuzu today
  — a removed IdP account's row goes stale, aged by `last_seen_at`; a
  reaper/SCIM-driven sweep of long-unseen SSO rows is a tracked follow-up,
  not built in this slice.
- **`is_valid_principal` at the elevation-cluster target-lookup
  chokepoints.** A strict SUPERSET of `is_valid_username` (any string the
  strict validator accepts is accepted unchanged) that additionally accepts
  a reserved-prefixed (`oidc:`/`saml:`/`ad:`) principal after a narrow
  control-byte/SQL-metacharacter blocklist (rejects `< 0x20`, `0x7F`, `;`,
  `=`, `\`, `'`, `"`, `` ` ``, space; caps at 255 bytes; permits `: # / . _
  - @ ~ % |` — the alphabet a real issuer URL + opaque sub actually need).
  Replaces `is_valid_username` at exactly four call sites, all
  target-lookups on an EXISTING row, never a create path:
  `AuthDB::set_elevation_eligible`, `AuthDB::is_elevation_eligible`, the
  `POST /api/v1/users/{name}/elevation-eligibility` target parameter, and
  `DELETE /api/v1/sessions?username=`'s target parameter. Every other
  `is_valid_username` call site — local user create (`upsert_user`),
  delete, role-change, `mfa_status`, account-unlock (a lockout-domain
  action; SSO logins never accumulate lockout state, so there is nothing to
  unlock), and all password/lockout sites — is deliberately left untouched.
- **The elevate route's mandatory-MFA gate branches on `auth_source`.**
  See "JIT admin elevation" above for the local-vs-OIDC split and the
  dedicated unconditional amr-proof gate that prevents the restoration from
  accidentally granting elevation to a never-MFA'd SSO login under the
  default `--mfa-enforcement=optional`.
- **Settings → Users surfaces SSO rows.** `AuthDB::list_users` now selects
  `identity_source`; the fragment renders an `SSO` badge and suppresses the
  Remove button for a non-local row (`DELETE
  /api/settings/users/:username` stays on the strict validator, so it would
  always 400 against a `oidc:<iss>#<sub>` target — there is no local-delete
  equivalent for a durable SSO identity; its lifecycle is IdP-driven).
  Revoke-sessions stays available (principal-keyed, per the previous
  bullet).
- **A side effect, not the goal: `users.display_name` is now a durable
  record for a provisioned principal.** The "Recovering a human name
  without a live session" gap described above is *narrowed* by this — a
  future render site could join `users.display_name` by principal instead
  of relying only on a live session or an audit-row `detail` field — but no
  such render site is wired in this slice; that remains a fast-follow.

**Governance hardening round (2026-07-03) — see
`docs/security-reviews/sso-durable-identity-2026-07-03.md` for the full
record.** Four fixes on top of the base restoration above:

- **Source-scope guard on the eligibility grant.** `is_elevation_eligible`
  keys on the raw principal string alone, which is a landmine: a crafted SAML
  NameID equal to a provisioned OIDC principal, or a legacy
  `identity_source='local'` row that happens to be named `oidc:<iss>#<sub>`
  with `elevation_eligible=1`, would otherwise let a session borrow a grant
  never made against its own identity source. The elevate handler now fetches
  the target row's `identity_source` (`AuthDB::get_user`, which selects it)
  immediately after the eligibility check and requires it EQUAL the session's
  `auth_source` — a direct mapping (`local`↔`local`, `oidc`↔`oidc`,
  `saml`↔`saml`), not "oidc-or-else-local" — denying with
  `role.elevation.denied` / `detail=identity-source mismatch` otherwise.
- **`upsert_sso_identity` no longer resurrects a deactivated row.** The
  `ON CONFLICT` refresh arm dropped `is_active = 1` from its `SET` clause — a
  re-login against a row a future deprovisioning sweep (#1859) had
  soft-deleted no longer silently reactivates it.
- **`AuthDB::invalidate_all_sessions` moved to `is_valid_principal`.** Force-
  logging-out an SSO principal via `DELETE /api/v1/sessions?username=`
  previously hit `InvalidUsername` at this inner call even though the REST
  layer had already accepted the principal — corrupting the audit trail with
  `result="partial"`/`db_error=true` for an action that fully succeeded (OIDC
  sessions are never persisted to any AuthDB `sessions` table — durable sessions
  live in the separate `SessionStore`, HA WS-1/1a — so 0 matched rows at this
  AuthDB call IS success).
- **Settings → Users "Revoke sessions" URL-encodes the principal.** The
  button previously built its `hx-delete` URL with `html_escape` alone, which
  does not touch `#` — a durable SSO principal's `#` was silently truncated
  by the browser's URL-fragment parsing before the request left the client.

SAML still cannot elevate, though the reason has narrowed since ADR-2001
PR4a (see "SAML was unaffected this slice; since resolved" above):
`create_saml_session` now keys `username` on the reserved-prefix stable
principal `saml:<entity_id>#<NameID>`, so `is_valid_principal` DOES
recognise it as an SSO principal (unlocking force-logout, per that section),
and the SAML ACS handler writes an `auth.users` row for it
(`AuthManager::provision_saml_identity`: source `saml`, role `user`, not
elevation-eligible; a principal id the account store cannot hold gets no row).
A SAML session still cannot elevate: `/api/v1/elevate` refuses every SAML
session (`403`, audit detail `SAML sessions cannot elevate`) before any
eligibility read, because SAML carries no second-factor proof of its own.

**This is not a regression of a previously-supported flow.** Before #1837,
`Session::username` for an OIDC session was the mutable display name
(`claims.name`, falling back to `claims.email`), and `is_elevation_eligible`
looked that string up directly in `users.username`. Elevation for an SSO
operator therefore only ever "worked" by accident, and only when **both**
of two coincidences held: the IdP-asserted display name had to consist
solely of `is_valid_username`'s narrow charset (no space, no `@` — so most
real display names/emails already failed this silently), **and** it had to
exactly match an existing *local* `users.username`. When both held, the SSO
login's principal silently **borrowed that local principal's
`elevation_eligible` flag and `mfa_totp_secret` enrollment** — a latent
cross-principal grant with zero cryptographic binding between the SSO
identity and the local account it happened to name-collide with: anyone
the IdP would authenticate under that same display name inherited that
local account's admin-elevation path. #1837 severs this borrowing as a
direct, correct consequence of closing the display-name collision it rode
on (see above) — it is closing an unsafe accident, not breaking a supported
capability. #1852 is the deliberate, durable restoration.

**Session-revocation-by-username is a narrower, structurally different
gap.** The operationally-critical kill step
(`AuthManager::invalidate_user_sessions`'s in-memory sweep, keyed by plain
string equality over `sessions_`) carries no `is_valid_username` gate and
revokes any principal string, `oidc:<iss>#<sub>` included — there is no
missing-row problem here, unlike elevation. `DELETE
/api/v1/sessions?username=`'s own query-parameter check does still run
`is_valid_username` at the REST layer, so an admin typing the literal
`oidc:<iss>#<sub>` string still gets a 400 today from that endpoint — but
that charset-only validator predates #1837 and would already have rejected
most OIDC display-name-keyed usernames (spaces, `@`) before this change
too, so this is a narrow, pre-existing, easily-widened validator gap, not a
new #1837 regression and not gated on #1852. Separately, the historical
`auth.db`-persisted half of revocation
(`AuthDB::invalidate_all_sessions`'s `DELETE FROM sessions`, surfaced as
`db_persisted=false` for an SSO target) was **already** a no-op for OIDC
before #1837 too: `AuthDB::create_session` was never called for an OIDC
login — SSO sessions have always been in-memory-only and were never
written to `auth.db`'s `sessions` table in the first place. **This whole
distinction is now moot for every login path, not just OIDC:** the ADR-0006
Postgres cutover dropped `AuthDB::invalidate_all_sessions`/`create_session`
and the `sessions` table entirely (see "AuthDB — persistent authentication
store" below) — `invalidate_user_sessions` today is purely the in-memory
sweep described at the top of this bullet, for every `auth_source`.

Implementation: `Session::username`/`display_name`
(`auth_types.hpp`), `AuthManager::create_oidc_session` (`auth.cpp`), the
stable-id construction and per-audit-row `display=`/`email=` detail
attachment in `auth_routes.cpp` `/auth/callback`, `RbacStore` legacy SQLite
migration v3 (`rbac_store.cpp`; distinct from the PG schema's own v3,
ADR-0041). Tests: `tests/unit/server/test_oidc_principal_key.cpp`.

## SAML 2.0 SP

`/auth-and-authz` skill gap matrix P1 #6. Thin first slice: SP-initiated login
against a single, statically-pinned IdP. Mirrors the OIDC SSO session seam
(same cookie / `auth_source` / RBAC funnel) but uses the SAML 2.0 protocol.
**Linux and macOS only — SAML is unsupported on Windows *server* builds and
fails closed there** (a Windows server logs an error at startup and does not
enable SAML regardless of flag values). This is a deliberate non-gap, not
unfinished work: running the Yuzu **server** on Windows is out of scope, so a
Windows-server SAML port is not planned. (The Yuzu **agent** on managed
Windows endpoints is a separate binary and is unaffected.)

### Configuration

SAML is enabled only when **all five** required flags below are set; supplying
any subset produces a startup warning (naming the missing flag) and SAML is
disabled (fail-closed). All five are validated at startup as one unit — a
partial configuration never yields a "SAML SP initialized" log. The two
group→role flags are optional and independent of the enable gate (see Group→role
mapping below).

| Flag | Env var | Description |
|---|---|---|
| `--saml-idp-entity-id` | `YUZU_SAML_IDP_ENTITY_ID` | Entity ID URI of the IdP (e.g. `https://idp.example.com/saml`) |
| `--saml-idp-sso-url` | `YUZU_SAML_IDP_SSO_URL` | IdP's HTTP-Redirect SSO endpoint URL |
| `--saml-idp-cert` | `YUZU_SAML_IDP_CERT` | Filesystem path to the IdP's signing certificate (PEM) |
| `--saml-sp-entity-id` | `YUZU_SAML_SP_ENTITY_ID` | Entity ID URI the SP advertises to the IdP |
| `--saml-sp-acs-url` | `YUZU_SAML_SP_ACS_URL` | Full URL of this server's Assertion Consumer Service (`POST /saml/acs`) |
| `--saml-group-attribute` *(optional)* | `YUZU_SAML_GROUP_ATTRIBUTE` | `<Attribute Name="...">` in the assertion's `<AttributeStatement>` whose `<AttributeValue>`s are group identifiers (e.g. Entra's `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`) |
| `--saml-admin-group` *(optional)* | `YUZU_SAML_ADMIN_GROUP` | Group value (from `--saml-group-attribute`) that grants `role=admin` |
| `--saml-name-attribute` *(optional)* | `YUZU_SAML_NAME_ATTRIBUTE` | `<Attribute Name="...">` whose first `<AttributeValue>` is the user's human display name (e.g. Entra's `http://schemas.microsoft.com/identity/claims/displayname`). Empty leaves the display as the raw NameID. See "Attribute-based display" below |
| `--saml-email-attribute` *(optional)* | `YUZU_SAML_EMAIL_ATTRIBUTE` | `<Attribute Name="...">` whose first `<AttributeValue>` is the user's email (e.g. Entra's `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`). Used only as a display fallback (session display name for the life of that session) and logged; never written to the SAML account row |
| `--saml-sp-key` *(optional)* | `YUZU_SAML_SP_KEY` | Filesystem path to an SP AuthnRequest signing private key (PEM, **RSA only**); when set, AuthnRequests are signed (see AuthnRequest signing below) |

Example startup:

```bash
./yuzu-server \
  --https-cert         /etc/yuzu/server.crt \
  --https-key          /etc/yuzu/server.key \
  --saml-idp-entity-id "https://idp.example.com/saml" \
  --saml-idp-sso-url   "https://idp.example.com/saml/sso" \
  --saml-idp-cert      /etc/yuzu/idp-signing.pem \
  --saml-sp-entity-id  "https://yuzu.example.com" \
  --saml-sp-acs-url    "https://yuzu.example.com/saml/acs"
```

> **HTTPS is required.** The `__Host-yuzu_saml_bind` browser-binding cookie is
> `Secure`-only; browsers silently drop `Secure` cookies over plain HTTP. If
> `--https-cert`/`--https-key` are not configured, the server logs an error at
> startup and leaves SAML disabled (fail-closed). Do not run SAML over HTTP.

### Login flow

SP-initiated via HTTP-Redirect binding; assertion consumed via HTTP-POST
binding.

1. The operator navigates to `GET /auth/saml/start`, or clicks the single-sign-on
   button on the sign-in page (`/home`), which links there when SAML is enabled
   and no OIDC provider is.
2. The server builds a `<samlp:AuthnRequest>` (SP entity ID, ACS URL,
   `ID`=random, `IssueInstant`, `ForceAuthn=false`) and redirects the browser
   to the IdP's SSO URL via HTTP-Redirect binding (deflate-compressed,
   URL-encoded `SAMLRequest` query parameter). When `--saml-sp-key` is
   configured, the request is signed (see AuthnRequest signing below);
   otherwise it is unsigned — the IdP must be configured to accept unsigned
   requests in that case.
3. The user authenticates at the IdP.
4. The IdP POSTs a `<samlp:Response>` containing a signed `<saml:Assertion>`
   to the ACS endpoint (`POST /saml/acs`).
5. The server validates the response (see Security posture below) and, on
   success, mints an ephemeral session cookie.

```
Browser           Yuzu Server               IdP
  |                    |                          |
  |-- GET /auth/saml/start -->                    |
  |                    |-- 302 SAMLRequest? ---->|
  |                    |                          |
  |                    |      (user authenticates)|
  |                    |                          |
  |                    |<--- POST /saml/acs ------|
  |<-- Set-Cookie -----|                          |
```

### Session

The minted session is **durable** — since HA WS-1/1a (ADR-2002 §4)
`AuthManager::create_saml_session` write-throughs to `SessionStore` exactly as
OIDC does, so it **survives a server restart** (for Postgres-backed
deployments; config-file-only deployments keep the old in-memory-only
behavior). It has the identical lifetime to OIDC sessions — 8-hour absolute,
subject to `--session-inactivity-secs`. See `docs/auth-architecture.md` →
"Durable operator sessions (HA WS-1/1a, ADR-2002 §4)". Session fields:

- `auth_source = "saml"`
- `role = admin` when `--saml-admin-group` is configured and the assertion's
  IdP-attested groups (see Group→role mapping below) contain it, `role = user`
  otherwise — including every login when the two group→role flags are unset
  (the unconfigured default). JIT elevation is non-functional for SAML users
  regardless of role: the elevation endpoint refuses every SAML session (`403`)
  before any eligibility read, and the `auth.users` row a SAML sign-in writes is
  never eligible. A SAML admin
  therefore gets `role=admin` permissions immediately at login, not via
  elevation.

### Group→role mapping

SAML admin access is available via IdP-attested group membership, mirroring
the OIDC `--oidc-admin-group` mechanism:

- `--saml-group-attribute` names the `<Attribute Name="...">` element inside
  the assertion's `<AttributeStatement>` whose `<AttributeValue>` children are
  read as group identifiers.
- `--saml-admin-group` is the single group value that grants `role=admin`.
  Matching is **exact string equality only** — no wildcard, prefix, or regex
  matching.
- If either flag is empty (the default), no group is ever eligible for admin
  and every SAML login is `role=user` — identical to the original thin slice.

**Security:** admin is granted **only** from the configured group attribute's
values — **never** from `NameID`, email, or display name, all of which are
attacker-controlled fields that ride in the same assertion (mirrors the C3 fix
in `create_oidc_session`). Group values are parsed from the **same
XSW-verified assertion node** that `NameID` is read from — never a second,
unverified document-wide search — so a signature-wrapping attack cannot inject
groups the IdP didn't attest to. Parsing is capped at 64 `<AttributeValue>`
entries (across however many `<Attribute>` elements carry the configured
Name) as a DoS guard; values beyond the cap are silently ignored rather than
rejecting the assertion.

### Attribute-based display (name / email)

By default a SAML session's `display_name` is the raw `NameID` — often an
opaque `persistent` identifier. `--saml-name-attribute` and
`--saml-email-attribute` let the operator name the `<Attribute>` elements that
carry the user's display name and email, so the dashboard and audit rows show
a human name instead. The session display is derived exactly like OIDC's
(`create_oidc_session`): **name attribute → email attribute → raw NameID**.

- Both values are read from the **same XSW-verified assertion node** as the
  `NameID` and groups (never a second document-wide search), via the same
  namespace-checked walk — a signature-wrapping attack cannot inject a display
  name or email the IdP didn't attest to. The first non-empty `<AttributeValue>`
  wins; empty values are skipped.
- They are **display enrichment only**. The name attribute is also kept as the
  display name of the SAML account row (else the raw NameID). Email is used as a
  display fallback and logged; it is never written to the account row and has no
  session field of its own, so it persists only as the session's display name
  for the life of that session. Neither value is ever an identity,
  authz, or SCIM-linkage input — the SAML identity key stays `NameID`-only
  (`saml_principal_id`), and admin is still granted **only** from the group
  attribute, never from the name/email attributes (the security note above
  continues to hold — these attributes are attacker-controlled labels).
- Both flags empty (the default) reproduces the raw-`NameID` display exactly —
  a fully backward-compatible addition.

> **PII in operational logs (data-handling note, CC6.7).** When configured, the
> parsed display name and email appear in the **operational** log (`spdlog`) at
> `info` on session creation — the same posture OIDC already has (its
> `create_oidc_session` logs the resolved display + email identically). These
> are IdP-attested values, are **not** written to the audit store (the SAML
> audit row keys on the stable NameID-derived principal only), and are not
> otherwise persisted. Operational logs inherit the deployment's general
> log-access and retention controls; a first-customer questionnaire asking
> "where does user PII appear in logs" is answered here for both SSO paths.
> Tightening this to a hashed/omitted form across OIDC and SAML consistently is
> tracked as a follow-up.

Because role is computed fresh at every session mint (no persisted mapping),
there is no schema or migration involved, and changing `--saml-admin-group`
takes effect on the next login after a server restart (see Rotating the IdP
signing certificate below for the general "no hot-reload" caveat that also
applies to these two flags).

### Audit actions

| Action | Result | When |
|---|---|---|
| `auth.saml_login` | `ok` | ACS validation passed; session minted |
| `auth.saml_login_failed` | `error` | ACS validation failed (signature, audience, expiry, replay, etc.). Detail = `detail::neutralise_saml_error`: `log_key_token` (folds C0/C1/Unicode line separators, caps 256) then `sanitize_detail_value` (`;`/`=` to `_`, head-only clip to 128 bytes, no marker); the log line uses `log_key_token` alone (256) |

### Security posture

- **Assertion signature verified against the pinned IdP cert only.** The cert
  at `--saml-idp-cert` is the sole trusted signing authority. In-document
  `<KeyInfo>` values are ignored — the IdP cannot nominate its own trust
  anchor.
- **XML signature-wrapping (XSW) defended.** The server locates the signed
  element by `ID` attribute and verifies that the element under the
  `<Signature>` is the one that was actually consumed, preventing a wrapped
  unsigned sibling from being treated as validated.
- **Audience validated.** The `<saml:AudienceRestriction>` must include
  `--saml-sp-entity-id`.
- **Recipient validated.** The `<saml:SubjectConfirmationData Recipient>` must
  equal `--saml-sp-acs-url`.
- **Expiry validated.** `NotOnOrAfter` on `<saml:Conditions>` and
  `<saml:SubjectConfirmationData>` are enforced.
- **Solicited-only + single-use `InResponseTo` (replay-protected).** The
  server generates a random `ID` for each `AuthnRequest`, stores it in memory,
  and requires the `<samlp:Response>` `InResponseTo` to match exactly. The ID
  is consumed on first use; a replayed response is rejected.

### MFA enforcement with SAML

**MFA step-up is not supported for SAML sessions in this release.** A SAML
session hitting any step-up-gated route (the 62 listed in the REST API
reference under "Step-up envelope on high-risk endpoints": token, session,
engine-principal and RBAC lifecycle, Guardian rule and guard writes, software
deploy, approval approve/reject, user delete/role change, MFA recovery-code regeneration and disable),
or any of the three JIT-elevation routes (65 routes in all; the elevation routes apply the same check in their own handler),
receives a `403` with `"MFA step-up is not available for SAML sessions in this
release"`, regardless of `--mfa-enforcement` mode (the one exception is a disabled window: with
`--mfa-step-up-window-secs` at `0` or less, SAML sessions pass the 60 `kRequired` routes enforced by the
central check, but not the three JIT-elevation routes, which own their gate and substitute a
300 s window, so those still deny SAML, and not the two `kFactorCredential` rows, which refuse every
non-local session whatever the window, with their own `403` `managing an account's second factor
requires a local interactive session`). Approval approve/reject are among the 60 `kRequired` central
routes, so with the window enabled the central check answers a SAML session first with this
generic 403, and the handler never runs. They also carry their own, stricter approver gate
(#6079), which refuses a SAML session in every configuration; the typed
`approver_assurance_required:saml_mfa_unsupported` is what it answers with
`--mfa-step-up-window-secs=0` (where the central check passes SAML through), and the
generic `403` above answers first otherwise. The step-up decision
(`decide_step_up` in `step_up_gate.cpp`, shared by the chokepoint and
`require_mfa_step_up` in `mfa_step_up.cpp`) exits with an honest denial
before reaching the local
`mfa_status` lookup, which would fail anyway (the `auth.users` row a SAML sign-in
writes holds no MFA enrollment). This means:

- `--mfa-enforcement=required` — SAML users are denied at every step-up gate.
- `--mfa-enforcement=admin-only` — the SAML-specific early exit fires on
  `auth_source == "saml"` before role is even consulted, so this applies
  equally to a `role=user` SAML session and a `role=admin` SAML session minted
  via group→role mapping (see Group→role mapping above) — both are denied.
- `--mfa-enforcement=optional` — same: the SAML-specific exit fires before
  enforcement mode is consulted.

A SAML user cannot approve or reject approval tickets in any configuration (the generic `403` above
with the window above `0`, `approver_assurance_required:saml_mfa_unsupported` with it at `0`; see "Approver
assurance" above).

**Recommendation:** Use `--mfa-enforcement=optional` or `--mfa-enforcement=admin-only`
when SAML is in use, and configure your IdP to enforce MFA at login time. Avoid
`required` unless you are prepared for SAML users to be denied at all step-up
gates. The recommended pattern for a SAML deployment is `optional` with IdP-side
MFA enforcement.

### `--auth-mode=sso-only` covers SAML (SOC 2 CC6.3)

A SAML-only deployment **can** run under `--auth-mode=sso-only`: the boot guard
accepts a complete SAML SP config (all five `--saml-*` fields) **with HTTPS
enabled** as an SSO path, exactly as it accepts a complete OIDC config — see the
Hardened-mode boot-guard bullet above for the full predicate. A dual OIDC+SAML
deployment satisfies it via either provider. On Windows the SAML provider is a
stub, so a Windows *server* still needs OIDC for `sso-only` (running the server
on Windows is out of scope regardless).

Two limitations a SAML-only `sso-only` operator should know (neither is new to
this change; both are pre-existing SAML properties that simply become more
visible without a local-password fallback):

- **No privilege elevation for SAML operators.** A SAML session cannot perform a
  local TOTP step-up and has no OIDC `amr` proof, so JIT admin elevation
  (`POST /api/v1/elevate`) is unavailable to it. A SAML-only deployment that
  needs elevation should grant standing admin via the group→role mapping
  (`--saml-admin-group`) rather than rely on JIT.
- **SAML button on the sign-in page only without OIDC.** `/home` renders the
  password form (which always returns the generic 401 under `sso-only`) and one
  SSO button: OIDC when an OIDC provider is enabled, otherwise SAML; with both
  enabled SAML operators navigate to `GET /auth/saml/start` directly.

### OIDC browser binding

The OIDC sign-in is bound to the browser that started it, in the same way the SAML
binding cookie above binds the ACS POST. `GET /auth/oidc/start` sets a 10 minute
`HttpOnly` cookie (`__Host-yuzu_oidc_bind` on an HTTPS listener, `yuzu_oidc_bind` on
plain HTTP) holding a random 256-bit secret; the pending flow keeps only its SHA-256
digest, compared in constant time at `GET /auth/callback`. Deliberate differences from
SAML: `SameSite=Lax` rather than `None` (the OIDC return is a top-level GET, and the
server requests the default `query` response mode); the cookie name follows the
server's own HTTPS flag, as the session cookie does, instead of being HTTPS-only; and a
refusal is non-consuming, so the pending flow stays available to the initiating browser.
A digest failure fails closed (`browser_binding_unavailable`, or a 500 with no cookie at
start). The cookie is host-bound, so the sign-in must start on the host name of
`--oidc-redirect-uri`. Operator-facing detail: `docs/user-manual/authentication.md`
"Browser binding".

### HA / multi-replica

Pending `AuthnRequest` state (the random `ID` stored for replay protection) is
kept in process memory. In a multi-replica deployment, load-balancer **sticky
sessions (session affinity)** must be configured on `GET /auth/saml/start` and
`POST /saml/acs` so the ACS POST for a given request is always routed to the
replica that generated it. Without affinity, approximately `(N−1)/N` of logins
fail as "unsolicited" (no matching pending ID). OIDC shares this limitation via
its in-process PKCE state and its browser-binding digest.

### Rotating the IdP signing certificate

Update `--saml-idp-cert` and **restart the server** — there is no hot-reload
for the IdP cert in this release. **Validate the replacement file first** (a PEM
certificate, at most 64 KiB, with a key type the SAML verifier can load; RSA
works, Ed25519 does not): on an
`--auth-mode=sso-only` server whose only SSO provider is SAML, an unloadable
certificate now stops the whole server at start-up (#4160, "Boot guard" above).

### AuthnRequest signing

Optional and independent of the five-flag enable gate: `--saml-sp-key`
points at a filesystem PEM containing the SP's AuthnRequest signing private
key. Design:

- **Binding and algorithm.** Signs over the **HTTP-Redirect binding** only
  (the only binding the SP uses for AuthnRequest) with **RSA PKCS#1 v1.5 +
  SHA-256** (`SigAlg` `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`),
  carried as the `SigAlg`/`Signature` query parameters alongside
  `SAMLRequest` — per the standard query-string signing scheme for this
  binding.
- **RSA only.** EC and RSA-PSS keys are rejected; only a plain RSA key
  parses.
- **Pinned single signing key, parsed once at boot.** `server.cpp` reads the
  key file, and `SamlProvider`'s constructor parses it once into an owned
  `EVP_PKEY`, retained for the process lifetime — mirrors the IdP cert's
  pinned-at-boot posture (N1 above), applied here to the SP's own key
  instead of the IdP's — the key is not re-read per request.
- **Fail-closed, never a silent downgrade.** The key file passes the same
  private-key permission check used for the HTTPS/gateway TLS keys (not
  group/other-readable), then the same 64 KiB read-and-cap the IdP cert PEM
  uses. A permission failure, unreadable file, oversize file, malformed PEM,
  or non-RSA key disables SAML **entirely** at startup (the provider is not
  constructed / is reset) rather than silently falling back to unsigned
  AuthnRequests. A per-request signing failure fails `/auth/saml/start`
  rather than emitting an unsigned redirect.
- **Backward-compatible default.** Left unset, AuthnRequests remain
  unsigned, same as prior releases.

### Deferred items (not in this slice)

- **Login-page SSO button for both providers.** The sign-in page shows one SSO
  button (OIDC, else SAML); a second button when both are enabled is not built.
- **AttributeStatement parsing beyond group/name/email.** Group→role mapping
  (`--saml-group-attribute`) plus the display-name/email session-enrichment
  attributes (`--saml-name-attribute`/`--saml-email-attribute`, see
  "Attribute-based display" above) are read; no *other* assertion attributes
  (department, title, custom claims, …) are stored or surfaced.
- **SP metadata endpoint.** No `GET /saml/metadata` endpoint is provided; IdP
  registration uses the manual flag values.
- **Windows server support — out of scope, not deferred.** Running the Yuzu
  server on Windows is not a targeted deployment, so SAML on a Windows server
  is intentionally not built: the server detects Windows at startup, logs an
  error, and does not enable the SAML routes. (Correction: this was previously
  documented as blocked on an XML processing library missing from the vcpkg
  manifest — that is inaccurate; libxml2/xmlsec are already in the manifest.
  The exclusion is a product-scope decision, not a dependency gap.)
- **IdP-metadata auto-fetch.** The IdP cert and SSO URL are supplied statically
  via flags; SAML metadata XML auto-discovery is not implemented.
- **Settings-UI runtime reconfigure.** SAML can only be configured via CLI
  flags or environment variables; there is no dashboard panel for it in this
  slice. A server restart is required to change the configuration.

## SCIM v2 provisioning (SOC 2 CC6.2/CC6.7/CC6.8)

`/auth-and-authz` skill gap matrix P1 #7. RFC 7643 (Core Schema) / RFC 7644
(Protocol) — lets an enterprise IdP (Okta/Entra/OneLogin) auto-provision and
auto-deprovision Yuzu operators via its SCIM connector, rather than an admin
managing accounts by hand. Slice 1 (Users) shipped every SCIM-provisioned
account at the fixed, floor-privilege `user` role; slice 2 (this section's
"Groups → role mapping" below, issue #2021, SOC 2 **CC6.7**) lets an IdP grant
`role=admin` to members of a configured admin group.

### Configuration (fail-closed)

| Flag | Env var | Description |
|---|---|---|
| `--scim-enable` | `YUZU_SCIM_ENABLE` | Enable the `/scim/v2/*` route surface. Default `false` — SCIM is entirely inert when disabled (no routes registered, no boot-log line). |
| `--scim-token` | `YUZU_SCIM_TOKEN` | The bearer credential the IdP's SCIM connector authenticates with. Secret — treat like a password. |
| `--scim-admin-group` | `YUZU_SCIM_ADMIN_GROUP` | `displayName` of the SCIM group whose members are granted `role=admin`. Default empty — no SCIM group grants admin; every SCIM-provisioned user stays `role=user`. The value is whitespace-trimmed at load. Mirrors `--saml-admin-group`. **Requires a server restart to take effect** — there is no Settings-UI/live-reload path; renaming the group's `displayName` in the IdP likewise requires updating this flag and restarting. |

**Prefer `YUZU_SCIM_TOKEN` over `--scim-token`.** A value passed on argv is
visible to any local user via `ps`/`/proc/<pid>/cmdline`; the environment
variable does not appear there. `YUZU_SCIM_TOKEN` is the recommended
delivery method — the flag remains supported for parity with the other
`--scim-*` options and local/manual testing.

Two fail-closed startup guards, both refusing to start (`EXIT_FAILURE`):

- **`--scim-enable` without `--scim-token`.** There is no way to gate the
  surface without a credential, so the server does not boot rather than
  expose an unauthenticated provisioning API.
- **`--scim-enable` together with `--no-https`.** The bearer token is a
  long-lived, high-privilege credential (it can create/delete operator
  accounts); it must never cross the wire in plaintext. This mirrors the
  `--auth-mode=sso-only` boot posture — a security-relevant flag combination
  is rejected at boot, not silently degraded.

The active SCIM posture (enabled/disabled, and — if enabled — that a token is
configured) is logged **once at boot** as CC6.2 evidence, the same pattern as
the `sso-only` boot-posture banner.

### Auth

Every `/scim/v2/*` route — **including the discovery endpoints** — requires
`Authorization: Bearer <token>`, validated **constant-time** (`CRYPTO_memcmp`)
against the SHA-256 hash stored at `--scim-enable` time (mirrors
`ApiTokenStore`'s token-hashing pattern). A missing, malformed, or invalid
token is a `401` + `WWW-Authenticate: Bearer` — the same envelope regardless
of *why* it failed (no oracle distinguishing "wrong token" from "no token
configured"). SCIM tokens are their **own credential type**, entirely
distinct from operator API tokens and session cookies — there is no cookie,
no session, no shared token store. Every authenticated SCIM request maps to
a fixed `scim-service` audit principal (there is no notion of "which
operator" made a SCIM call; it is the IdP connector, always).

### Endpoints

All responses (and the accepted PATCH/PUT bodies) use
`Content-Type: application/scim+json`.

`ServiceProviderConfig` advertises **`etag.supported: false`** — there is no
conditional-write enforcement (`If-Match`/`If-None-Match` are not honored);
the `ETag`/`meta.version` a client sees back is informational only, not a
concurrency-control token.

| Endpoint | Purpose |
|---|---|
| `GET /scim/v2/ServiceProviderConfig` | Discovery — capability document |
| `GET /scim/v2/ResourceTypes` | Discovery — describes the User and Group resource types |
| `GET /scim/v2/Schemas` | Discovery — the core User and Group schemas |
| `POST /scim/v2/Users` | Provision a new user |
| `GET /scim/v2/Users/{id}` | Read a single user (`404` if unknown) |
| `GET /scim/v2/Users?filter=userName eq "x"&startIndex=&count=` | Existence check + pagination (SCIM `ListResponse`) |
| `PUT /scim/v2/Users/{id}` | Replace (`externalId`, `active`) |
| `PATCH /scim/v2/Users/{id}` | Primary lifecycle path — deactivate / reactivate |
| `DELETE /scim/v2/Users/{id}` | Deprovision |
| `POST /scim/v2/Groups` | Create a group (`displayName`, optional `members[]`) |
| `GET /scim/v2/Groups/{id}` | Read a single group |
| `GET /scim/v2/Groups?filter=displayName eq "x"&startIndex=&count=` | List groups (SCIM `ListResponse`, pagination) |
| `PUT /scim/v2/Groups/{id}` | Replace a group |
| `PATCH /scim/v2/Groups/{id}` | Add/remove members (RFC 7644 §3.5.2 PatchOp on `members`) |
| `DELETE /scim/v2/Groups/{id}` | Delete a group |

`Group` is now advertised alongside `User` in `/scim/v2/ResourceTypes` and
`/scim/v2/Schemas` (schema urn `urn:ietf:params:scim:schemas:core:2.0:Group`).

### Provisioning model

`POST /scim/v2/Users` creates the account with a discarded
CSPRNG-generated password — a SCIM-provisioned user never authenticates
with a local password; they sign in via the IdP/SSO. Role defaults to
`user` and is recomputed immediately against the current
`--scim-admin-group` membership (see Groups → role mapping below) — so a
user who already appears in the admin group's `members[]` at the moment
they are provisioned is created `role=admin`, not `user`-then-promoted. A
duplicate `userName` is rejected `409` (`scim_type=uniqueness`) rather than
silently upserting. Success is `201` + `Location` (the resource's canonical
URL) + `ETag` (the resource's `etag_version`, bumped on every mutation).

**Reprovisioning a returning employee works.** If the `userName` collision is
against an existing SCIM-provisioned account that is currently **deactivated**,
`POST` revives that account rather than rejecting `409` — this is the
"left, then rejoined" case an IdP connector replays automatically when a
person is re-added and re-assigned the app. The `409 uniqueness` rejection is
reserved for a `userName` collision against a **currently-active** account.

### `userName` charset — must be a slug, not an email address

Yuzu account usernames are slug-shaped: alphanumeric plus `.`, `_`, `-`
only — **no `@`**. Stock Okta/Entra provisioning defaults `userName` to the
user's email address, which contains `@` and is rejected `400` at
`POST /scim/v2/Users` (and at any subsequent identity-touching `PUT`/`PATCH`).
**Operators must remap `userName` to a non-email slug attribute** in the
IdP's provisioning/attribute-mapping configuration before assigning any
users — the `400` response carries an error-message hint calling out the
rejected character(s) to speed up this diagnosis. Native support for an
email-shaped `userName` (deriving a slug server-side) is a planned follow-up
— see Deferred below.

`GET .../Users?filter=userName eq "x"` is the connector's standard
existence-check-before-create call. **Only the `userName eq "..."` filter is
supported** (attribute + operator case-insensitive, value double-quoted);
any other attribute or operator is rejected `400` (`scim_type=invalidFilter`)
rather than silently ignored or partially matched.

`PUT /scim/v2/Users/{id}` replaces the mutable identity fields (`externalId`,
`active`). A `userName` change is rejected `400`
(`scim_type=mutability`) — **rename is out of scope this slice**; deleting
and re-provisioning is the only supported path for a IdP-side username
change today.

### Deprovision and reactivation

`PATCH /scim/v2/Users/{id}` is the primary lifecycle path (both the pathless
`{"value":{"active":false}}` and explicit `{"path":"active","value":false}`
PatchOp forms are accepted). **`PUT /scim/v2/Users/{id}` triggers the
identical deactivate/reactivate semantics** whenever its body's `active`
value differs from the account's current state — some IdP connectors issue a
full `PUT` rather than a `PATCH` for lifecycle changes, and that path gets
the same audit behavior described below, not a silent no-op:

- **`active:false` deprovisions** — soft-deletes the underlying auth account
  and **cascades session revocation** (an in-flight session for a
  just-terminated employee does not outlive the IdP's deprovisioning call).
- **`active:true` reactivates** — first revokes the API tokens and sessions of
  the account and its linked `oidc:`/`saml:` identities (the deprovision's own
  `revoke_deprovision_credentials`; the `POST /Users` revive covers the
  account's own), and leaves the account inactive if that cannot complete
  (`500`, or `503` when the API token store is unavailable). It then restores
  the account and **clears any
  stale lockout** (`failed_login_count`/`locked_until`), so a re-hire isn't
  stuck behind a lockout window from before their termination. **MFA is
  NOT restored** — a reactivated user re-enrolls TOTP from scratch on next
  login, the same posture as any other de-enrolled account; SCIM never
  resurrects a stale second factor. Reactivation also **ends the user's
  existing sessions first** (their cached and durable rows), and also when the
  account is already active (a retry after a failed mirror write signs the
  user out again). If that session removal does not persist, the call answers
  `500` and the account stays inactive. A sign-in after the reactivation is a
  new sign-in, with one residual: a login that carries no bound MFA proof,
  whose first factor was verified before the deactivation, can still mint after
  the reactivation, because the post-mint recheck compares the role, the
  credential hash and the active state, and for a login whose bound MFA proof was earned
  before the deactivation also the factor generation (a deactivation changes
  it, so such a login is denied).
  Deactivation clears the TOTP secret and recovery codes, so a pending MFA
  login cannot complete unless the user re-enrols inside the pending window
  (`--mfa-login-pending-secs`, default 120).

`DELETE /scim/v2/Users/{id}` is the equivalent one-shot deprovision (`204`),
for IdPs that issue a hard delete rather than a PATCH/PUT-to-inactive.

**All lifecycle audit writes are set-and-proceed; evidence integrity is
enforced by an alert on the failure metric.** Every action (provision,
update, deactivate, reactivate, delete) completes even if its audit write
fails, and each failure unconditionally bumps
`yuzu_scim_audit_write_failures_total`. A fail-closed `500` on a
*termination* audit-write failure was considered and **rejected**: because
the account is already mutated, the IdP's retry re-reads the terminated
post-state, takes the non-termination (no-op / `404`) branch, and never
re-attempts the missing audit — the `500` fails the request without ever
re-landing the evidence row it was meant to guarantee. The correct CC6.8
control is therefore an **alert on `yuzu_scim_audit_write_failures_total`**
(same-day follow-up on a missed termination record); deploy that rule when
you enable SCIM.

### 🔴 Provenance guard (the load-bearing security invariant)

**SCIM may only ever mutate accounts that SCIM itself provisioned, and only
while they are still floor-privilege.** Every deactivate / reactivate /
delete / update re-verifies **both**
`provisioning_source == "scim"` (a `users` column,
`AuthDB::set_provisioning_source`/`get_provisioning_source`; originally
SQLite `auth.db` migration v7, now a column on the Postgres `auth.users`
schema) **and** `role == "user"` **immediately before** touching
the auth account — not at lookup time, at the mutation site. Either mismatch
(the target `scim_id` maps to a username whose `provisioning_source` is
`local` or anything else, **or** whose `role` has since been elevated, e.g.
by a dashboard admin promoting a former SCIM user) refuses with **`404`,
never `403`** — a `403` would be an existence oracle (it confirms the
resource exists but is protected); a `404` is indistinguishable from "no
such SCIM resource" — plus a `scim.user.provenance_denied` audit row so the
attempt is still recorded even though the caller sees a plain not-found.

This is the invariant that makes it safe to point a third-party IdP
connector at this endpoint at all: **a locally-created admin account, or the
`--break-glass-user` break-glass account, can never be deactivated by an IdP
push** — even if an attacker who compromises the IdP (or a misconfigured
connector) knows or guesses that account's SCIM-facing `id`. The `role`
half of the check adds a second belt: **an operator-elevated SCIM account is
not SCIM's to tear down** — once a SCIM-provisioned account has been
promoted (e.g. to `admin`) by a human through the dashboard, it drops out of
SCIM's write authority entirely, the same as if it had never been
SCIM-provisioned. **The one code path from a SCIM request to `role=admin`
is Groups → role mapping (below), and it is bounded by design:** admin is
granted only while the user is a current member of the single group named
by `--scim-admin-group` — there is no other field or code path by which a
SCIM request can set `role=admin`, so a compromised IdP can elevate a SCIM
account only as far as that one configured group, never past it, and (via
this guard) can still never touch a local or already-elevated-and-thus-
out-of-scope account, whether that account was always local or was
originally SCIM-provisioned and later promoted.

### Groups → role mapping (SOC 2 CC6.7, issue #2021)

`/scim/v2/Groups` lets an IdP push SCIM Group resources
(`POST`/`GET`/`PUT`/`PATCH`/`DELETE`, list with `startIndex`/`count`
pagination and an optional `filter=displayName eq "..."`; `PATCH` follows
RFC 7644 §3.5.2 PatchOp semantics on the `members` path). `Group` is
advertised alongside `User` in `/scim/v2/ResourceTypes` and
`/scim/v2/Schemas` (schema urn
`urn:ietf:params:scim:schemas:core:2.0:Group`).

**Role resolution reuses the existing machinery, not a parallel
implementation.** Because the auth store's role model (`auth.users.role`) is
binary (`admin` | `user`), granting admin via group membership is a parity check, not a
richer mapping: a SCIM-provisioned user is `role=admin` **iff** they are
currently a member of the group whose `displayName` equals
`--scim-admin-group` (`YUZU_SCIM_ADMIN_GROUP`, default empty — no SCIM
group grants admin). This calls the same `resolve_role_from_groups`
(`server/core/include/yuzu/server/auth_types.hpp`) helper SAML (#1826) and OIDC
already use for their own `--saml-admin-group`/`--oidc-admin-group`
mapping — one role-resolution function, three callers, not three
divergent implementations. Role is recomputed (never left stale) at every
point membership could have changed: on user creation, and on any Group
`POST`/`PUT`/`PATCH`/`DELETE` that could add or remove a user from the
admin group. Removing a user from the admin group demotes them back to
`user` on the next recomputation — there is no separate "apply pending
role change" step.

**The provenance guard is preserved, not bypassed, for group-driven role
changes.** A role recomputation triggered by a Group mutation only ever
writes to accounts with `provisioning_source == "scim"` — exactly the same
guard that already protects deactivate/reactivate/delete (see Provenance
guard above). If a Group's `members[]` includes the SCIM `id` of a
non-SCIM account (a locally-created admin, or the `--break-glass-user`
account), that member is silently skipped for role purposes — never
role-changed. A compromised or misconfigured IdP therefore cannot use
Group push to elevate, demote, or otherwise touch a local principal, even
by naming its SCIM-facing id in a group's membership list.

**`deprovision_role_ok` is a demote-before-delete ordering gate, not a
"manual elevation is protected" guarantee.** `deprovision_role_ok`
(`server/core/src/scim_routes.cpp`) refuses to delete/deactivate any
account whose DB-authoritative role is not `user`, returning `404` (never a
`403` existence oracle) — regardless of *how* that account came to be
non-`user` (a dashboard promotion or Groups → role mapping). Its job is
purely sequencing: SCIM must never be able to deprovision an elevated
account without an explicit, auditable demotion happening first. It is not
a promise that a manually-elevated account stays elevated — see Model A
below for what actually governs durability of a manual role change on a
SCIM account. Because Groups → role mapping can now put a SCIM-provisioned
user at `role=admin` through ordinary group membership (not just a manual
dashboard promotion), **a user who is admin via group membership cannot be
SCIM-deprovisioned until the IdP first removes them from the admin
group** — that removal demotes them back to `user` via the next
`recompute_scim_user_role` call, at which point the next deactivate/delete
call proceeds normally. If that user is the last protected administrator the
demotion is refused instead: the role stays `admin` and the `404` persists until
another active local administrator account (`role` `admin`) exists AND the user's role is demoted by hand, signed in as that other administrator (`POST
/api/settings/users/{username}/role` with `{"role":"user"}`; a re-send of
the Group change cannot do it: the member has already left the group) or by a
later change that names the user (see `docs/user-manual/rbac.md`, "Last-Administrator
guard for account deactivation and demotion" and "Group role recompute"). This was evaluated and accepted rather than
special-cased: standard Okta/Entra offboarding already removes a departing
employee from all group assignments (including any admin group) as part of
unassigning the app, ahead of or alongside deactivating the user, so the
required ordering matches the normal IdP-side offboarding flow rather than
imposing an unusual one. Operator-facing guidance is
`docs/user-manual/scim-provisioning.md` "Deprovisioning order matters for
group-granted admins".

**Model A — IdP group membership is authoritative for a SCIM account's
role.** For any SCIM-provisioned account, `--scim-admin-group` membership,
not a manual dashboard edit, is the durable source of truth for role. A
manual (out-of-band, e.g. dashboard) role change to a SCIM-provisioned
account is **reverted to the group-derived role on the next event that
recomputes that user's membership** — i.e. a Group `POST`/`PUT`/`PATCH`/
`DELETE` that resolves to this user via `recompute_scim_user_role`, or a
`User` reprovision (`POST` reviving a deactivated account) — **not** on a
plain deactivate/delete (`deprovision_role_ok` blocks those against a
non-`user` account outright, so they never reach a recompute), and **not**
on server restart or on changing `--scim-admin-group` itself (both require
a subsequent Group mutation to actually re-evaluate membership — see
Recovery/alerting in `docs/user-manual/scim-provisioning.md`). **Residual
(carried from the Users slice, not new here):** a manually-promoted SCIM
account that is a member of **no** SCIM group is neither reverted by this
mechanism nor SCIM-deprovisionable (`deprovision_role_ok` still blocks it)
until an operator demotes it by hand — there is no membership-recompute
event that would ever touch it, because `recompute_scim_user_role` only
acts on users a Group mutation or reprovision actually resolves to.

**Architectural constraints, by design (not gaps):**

- **`displayName`-keyed, not stable-ID-keyed.** `--scim-admin-group` matches
  against a SCIM Group's mutable, non-unique-at-create `displayName` —
  unlike OIDC's `sub`+`iss` stable-identity keying (#1837), there is no
  IdP-durable group identifier in play here. A `displayName` rename in the
  IdP requires the operator to update `--scim-admin-group` to match and
  restart (see Configuration above) — the mapping does **not** follow a
  renamed group automatically. Group `POST`/`PUT` now reject `409` (create
  on an existing `displayName`, or a `PUT` rename onto one) rather than
  silently permitting a second same-named group, but this only prevents
  *duplicate* names — it does not make `displayName` a stable key.
- **Binary `admin`|`user` only.** The auth store's role model (`auth.users.role`) has exactly two
  values; Groups → role mapping cannot express anything finer even if a
  future RBAC expansion introduces more roles — the same constraint SAML
  and OIDC group→role mapping already operate under.
- **Deliberately does not reuse `directory_group_role_mappings`
  (`directory_sync.cpp`).** That table is stable-`group_id`-keyed storage
  built for the AD/Entra directory-sync path and does not apply here: SCIM
  Groups → role mapping resolves live, per-request against
  `--scim-admin-group` via `resolve_role_from_groups`, with no persisted
  mapping row of its own. This was evaluated and rejected rather than
  overlooked — reusing a stable-ID-keyed table for a `displayName`-keyed
  mapping would either force a fabricated stable id onto SCIM Groups or
  quietly change the matching semantics; a dedicated (if narrower)
  resolution path was judged clearer than overloading a table built for a
  different keying model.
- **Bounded Group membership.** Each Group operation enforces a bounded
  maximum on `members[]` size, refusing an unbounded membership push rather
  than accepting an arbitrarily large list in one call.

**Threat model addition: a compromised IdP cannot elevate a local
account.** The provenance guard bounds Groups → role mapping to SCIM's own
accounts (see above); the group-parity design bounds it to exactly one
configured group (see Role resolution above). Combined, a compromised or
malicious IdP connector can grant admin only to accounts it itself
provisioned, only via the single group an operator explicitly configured
as `--scim-admin-group`, and never to a local admin or the break-glass
account regardless of what it puts in a group's membership list. Full
change record: `docs/security-reviews/scim-groups-role-2026-07-13.md`.

### Audit actions

Audit `result` is one of **`success` | `failure` | `denied`** — not
`ok`/`error`. `success` is a completed mutation; `denied` is a guard
refusing an otherwise-well-formed request (409 uniqueness, provenance/role
mismatch, bad bearer token); `failure` is an internal error after the
request was otherwise accepted (e.g. an audit-write or transaction failure
that triggers a `500`).

**A store fault that blocks a check is not a `denied` (#6835).** When the bearer-token check,
or a User/Group lookup that would otherwise answer `404`/`409`/"no duplicate", cannot read the
SCIM store, the route answers `503` + `Retry-After: 2`, counts
`yuzu_scim_guard_store_unavailable_total{guard="bearer"|"resource"}` and logs an `ERROR`
(naming the target id; the bearer line is throttled to one per minute at `ERROR`, the rest at
`debug`, while the counter stays exact). Audit policy is split. A *mutating* request (`POST`,
`PUT`, `PATCH`, `DELETE`) whose lookup fails is audited under its own verb
(`scim.user.provisioned` / `updated` / `deleted`, `scim.group.created` / `updated` / `deleted`)
as `failure` with detail `store_unavailable: lookup (<site>)`, like the #6836 guards below; the
row is best effort, since the audit store is usually the same database that just failed (a
drained pool loses it; a fault confined to `scim_resources` or `scim_groups` keeps it). **No
audit row** is written for `GET /Users/{id}`, `GET /Groups/{id}`, the two list filters or the
bearer-token `503`: a read has no audit verb of its own, the bearer check has no verb or
identity, and a row per polled `GET` would trip `YuzuScimAuditWriteFailures` ("a committed
mutation lost its evidence") for requests that changed nothing. The deprovision guards of #6836
sit inside a mutation and are audited as `failure` on the request's own action. Evidence
limits: the audit store is the same database, so in a FULL outage no row can be written for
any of these `503`s (the trail is the `ERROR` log plus the counter, and a bearer `503` is never
audited); a lookup `503` whose audit write fails moves `yuzu_scim_audit_write_failures_total`,
so `YuzuScimAuditWriteFailures` can fire for a request that changed nothing. The
`YuzuScimGuardStoreUnavailable` rule needs a working scrape, as do the Postgres alerts, so
the backstops for a TOTAL outage are `/readyz` and the shipped `YuzuServerMetricsScrapeDown` alert (`up == 0` on a job named `yuzu-server`). The
operator-facing matrix of every case, including what is not covered, is in
`docs/user-manual/scim-provisioning.md` "SCIM failure-mode matrix".

| Action | Result | When |
|---|---|---|
| `scim.user.provisioned` | `success` | `POST /scim/v2/Users` succeeds (new account, or a revived reprovision) |
| `scim.user.provisioned` | `denied` | `POST` rejected `409`: `userName` collision against a currently-active account, an `externalId` held by another resource, or a revive that lost a `userName` race (`userName already exists (concurrent revive/create)`) |
| `scim.user.provisioned` | `partial` | `POST /scim/v2/Users` with `active:false`: the credential revoke before the immediate deactivation did not persist its API tokens (`500`, detail `api_tokens_db_error=true`; the account was already created or revived and mapped, so the IdP's retry meets `409`). `target_id` is the new resource's SCIM id, where the rollback `failure` rows below use the userName. A `success` row for the same request can carry `sessions_db_error=true session_leg_backstopped=true` (the session delete did not persist and the account removal's own wipe covered it); a deactivation whose wipe also failed is `failure` with `account deactivated; durable session wipe failed` |
| `scim.user.provisioned` | `failure` | `POST` rolls back after a `500` (e.g. the account-creation transaction fails); a fresh create whose undo did not complete carries `detail` `undo did not complete; see scim.user.compensation_failed`. A revive whose mapping write fails for another reason leaves the account active: `failure` / `500`, `detail` `revived account left active; mapping not confirmed absent`. A revive refused for an `externalId` another resource holds, whose account is active with no mapping and whose undo did not complete, is `failure` / `500` with `detail` `externalId held by another resource; undo did not complete; see scim.user.compensation_failed`; one that loses the `externalId` race after its reactivation and cannot undo it carries `externalId collision; undo did not complete; see scim.user.compensation_failed`. A revive whose reactivation could not remove the user's existing sessions first (the durable session wipe did not persist) is `failure` / `500` with no detail, and the account stays inactive. (#6836) A revive whose post-reactivation role re-check could not be read is `failure` / `503` with `detail` `store_unavailable: revive role check` (`target_id` is the userName; the reactivation was undone and the account stays down); if the undo did not complete it is `failure` / `500` with `detail` `store_unavailable: revive role check; undo did not complete; see scim.user.compensation_failed` |
| `scim.user.updated` | `success` / `failure` | `PUT /scim/v2/Users/{id}` succeeds / fails `500`; `failure` / `503` (#6836) with `detail` `store_unavailable: provenance check` or `store_unavailable: role check` when the provenance re-check, or the role re-check on an active resource (including straight after a reactivation), that a `PUT` (always) or a `PATCH` with `externalId` runs before its `externalId` write could not read the user store; when it follows an `active` change, that change was already applied and has its own `success` row |
| `scim.user.deactivated` | `success` / `failure` / `partial` | `PATCH`/`PUT`/`DELETE` sets the account inactive; `failure` (set-and-proceed) if the audit write could not persist. (#4966) A guarded deactivation that hit a store failure is also `failure`, answered `503`, with `detail` starting `account_state=unknown credentials_revoked=true` (the linked credentials were revoked; the account may or may not be deactivated), and a failed durable session wipe after the deactivation is `failure` with `account deactivated; durable session wipe failed` (`500`). (#6836) A provenance or role re-check that the user store could not answer is `failure` / `503` with `detail` `store_unavailable: provenance check` or `store_unavailable: role check`, on the request's own action; it is not a `scim.user.provenance_denied` and is counted on `yuzu_scim_guard_store_unavailable_total{guard}`. (#4772) `partial` / `500`: the credential revoke did not persist (`api_tokens_db_error=true` and/or `sessions_db_error=true` in `detail`); the account stays active, the SCIM resource and links are untouched (credentials that did revoke stay revoked) and a retry completes. |
| `scim.user.reactivated` | `success` / `failure` | `PATCH` or `PUT` sets `active:true`. The credentials are revoked first and the `success` detail counts them; a revoke that cannot complete is `failure` (`identity_link_resolution_failed`, `api_token_store_unavailable`, or the revoke summary with `api_tokens_db_error=true` / `sessions_db_error=true`). `failure` causes (#4966): the tombstone's role could not be read (`500`, `tombstone role unreadable before reactivation`), the Administrator-grant read was unavailable (`503`, `administrator grant check unavailable`), or the durable session wipe before the reactivation did not persist (`500`; the account stays inactive), or the account or mirror write failed (`500`). An elevated tombstone or a name holding an Administrator grant is a `scim.user.provenance_denied` (`404`), not a `reactivated` row. (#6836) The provenance check inside the reactivation, when the user store could not answer it, is `failure` / `503` with `detail` `store_unavailable: provenance check`; it is not a `scim.user.provenance_denied` and is counted on `yuzu_scim_guard_store_unavailable_total{guard="provenance"}`. The role re-check that a `PUT`/`PATCH` carrying `externalId` runs straight after a reactivation is audited as `scim.user.updated`, not `scim.user.reactivated`. |
| `scim.user.deleted` | `success` / `failure` / `partial` | `DELETE /scim/v2/Users/{id}` succeeds / audit-write failure (set-and-proceed). (#4966) A guarded deactivation that hit a store failure is also `failure`, answered `503`, with `detail` starting `account_state=unknown credentials_revoked=true` (the linked credentials were revoked; the account may or may not be deactivated), and a failed durable session wipe after the deactivation is `failure` with `account deactivated; durable session wipe failed` (`500`). (#6836) A provenance or role re-check that the user store could not answer is `failure` / `503` with `detail` `store_unavailable: provenance check` or `store_unavailable: role check`, on the request's own action; it is not a `scim.user.provenance_denied` and is counted on `yuzu_scim_guard_store_unavailable_total{guard}`. (#4772) `partial` / `500`: the credential revoke did not persist (`api_tokens_db_error=true` and/or `sessions_db_error=true` in `detail`); the account stays active, the SCIM resource and links are untouched (credentials that did revoke stay revoked) and a retry completes. |
| `scim.user.provenance_denied` | `denied` | A deactivate/reactivate/delete/update targets an account whose `provisioning_source != "scim"`, **or** whose current `role != "user"`; **or** (#4966) a `POST /Users` or an `active:true` reactivation names a username that already holds an `Administrator` grant or a deactivated record whose role is not `user`. Counted on `yuzu_scim_provenance_denied_total` for the same causes (including the group-recompute provenance skip, which writes no audit row; a FAILED provenance read in the recompute is not a provenance refusal and is recorded as an undetermined member instead). For a deactivate, delete, reactivate, update or a `POST` that revives a removed account, a store fault is not a denial (#6836): when the user store cannot answer the provenance or role read (a `POST` revive re-reads only the role), no `scim.user.provenance_denied` row is written, `yuzu_scim_provenance_denied_total` does not move and the linked-identity escalation does not fire; the request answers `503` and is audited as its own action with `store_unavailable`. The `POST` create's provisioning-source read answers the `503` (counted on `guard="provenance"`); its duplicate/race reads are tracked in #6837; the tombstone-role `500` in the revive pre-check (`POST` revive and `PATCH`/`PUT` `active:true`; the grant-read fault in the same pre-check already answers `503`) and the `500` when the reactivation's own post-commit re-read fails (`failed to revive the underlying account`, no undo) are not covered by this change either (same defect class as #6837, which does not list them). |
| `scim.user.last_administrator_refused` | `denied` / `partial` | (#4966) The last-Administrator guard refused a deactivation, delete, `POST` with `active:false` or group-derived demotion (`409` `mutability` on the Users routes; a refused group-derived demotion is not a `409`: the Group request keeps its `2xx` and the member keeps the role). `partial` for a LATE refusal (the linked credentials were revoked before the guard refused); `denied` for an early refusal and for a refused demotion. Every refusal also raises a critical analytics event. Counted on `yuzu_server_rbac_last_admin_guard_refused_total{transport="scim"}` |
| `scim.user.compensation_failed` | `failure` | (#4966) The guarded undo of a half-finished create/revive was refused or failed (`outcome` = `guard_refused_last_administrator` / `deactivated_but_session_wipe_failed` / `store_failure`). Written with a critical analytics event and `yuzu_scim_compensation_failed_total{outcome}`; the account is left active only for the guard refusal |
| `scim.auth.denied` | `denied` | Bearer-auth validation fails (missing/malformed/wrong token) on any `/scim/v2/*` route, including discovery. (#6835) NOT written when the token check could not read the store: that is a retryable `503` (no audit row, `guard="bearer"` counter, `ERROR` log), because an outage is not a credential-guess signal and the request has no verb or identity to audit |
| `scim.group.created` | `success` / `denied` / `failure` | `POST /scim/v2/Groups` succeeds / rejected `409` - `displayName` collision against an existing group / fails `500`. On `success`, `detail` is `recompute=complete` or `recompute=incomplete`. (#6835) A store fault in the duplicate-`displayName` lookup or in member resolution is `failure` / `503` with an empty target id (best effort); member resolution runs before the group row is created, so nothing is created |
| `scim.group.updated` | `success` / `denied` / `failure` | `PUT`/`PATCH /scim/v2/Groups/{id}` succeeds / rejected `409` - rename onto an existing `displayName` / fails `500`. On `success`, `detail` is `recompute=complete` or `recompute=incomplete` |
| `scim.group.deleted` | `success` / `failure` | `DELETE /scim/v2/Groups/{id}` succeeds / audit-write failure (set-and-proceed). On `success`, `detail` is `recompute=complete` or `recompute=incomplete` |
| `scim.group.recompute_incomplete` | `partial` | (#4966, target type `Group`) A Group request's role recompute did not apply every member as intended (a refused or failed demotion, an undetermined member whose read failed, or promotions skipped after a failed guarded write): the member count and, per class, the count and up to 20 usernames (the first 20 are named; the count is exact). Counted on `yuzu_scim_group_recompute_skipped_total{cause}`. The Group's `created`/`updated`/`deleted` success row then says `recompute=incomplete` (`recompute=complete` otherwise) |
| `scim.user.role_changed` | `success` / `failure` | A user's role is recomputed to a new value (user create, or a Group create/replace/patch/delete affecting admin-group membership); records `old_role`→`new_role`, `reason=group`; a `failure` row for a role that WAS applied but whose durable session wipe failed carries `role_changed=true session_wipe_failed=true`, and a `failure` row for a guarded write whose outcome is not known (it may have committed) carries `role_applied=unknown` |

All rows carry `principal = "scim-service"`, `principal_role = "scim-service"`.
`target_type` is `"User"` for the user-lifecycle and `role_changed` rows,
`"Group"` for the group-lifecycle rows.

### Metrics

Prometheus counters (all in the `yuzu_scim_*` namespace):

| Metric | Labels | Meaning |
|---|---|---|
| `yuzu_scim_requests_total` | `op`, `status` | Every `/scim/v2/Users` **and now `/scim/v2/Groups`** request, by operation (`op` = `create`\|`get`\|`list`\|`replace`\|`patch`\|`delete` — the literal wire values `scim_routes.cpp` passes to `record_request`) and outcome bucket (`status` = `2xx`\|`4xx`\|`5xx`). The three discovery documents (`ServiceProviderConfig`/`ResourceTypes`/`Schemas`) are NOT counted here (they carry no lifecycle op) — a rejected bearer against them still surfaces via `yuzu_scim_auth_failures_total`. |
| `yuzu_scim_auth_failures_total` | — | Bearer-auth failures (a missing, malformed or wrong token) on any `/scim/v2/*` route; pairs with `scim.auth.denied` audit rows. (#6835) A store fault while checking the token is a `503` and does not move it: the credential was not checked. |
| `yuzu_scim_audit_write_failures_total` | — | An audit-log write itself failed. All lifecycle actions (provision, update, deactivate, reactivate, delete, group create/update/delete, role change) are set-and-proceed on this failure mode — the SCIM call still succeeded and the bump is the only record that the evidence row is missing; alert on this counter rather than expecting a `500` (see "All lifecycle audit writes are set-and-proceed" above). |
| `yuzu_scim_provenance_denied_total` | — | Provenance- or role-guard refusals; pairs with `scim.user.provenance_denied` audit rows. Not moved by a store fault in a deactivate, delete, reactivate, update or a `POST` that revives a removed account (#6836); the `POST` create reads (the provisioning-source read and the duplicate/race reads) are tracked in #6837; the tombstone-role `500` in the revive pre-check (`POST` revive and `PATCH`/`PUT` `active:true`; the grant-read fault in the same pre-check already answers `503`) and the `500` when the reactivation's own post-commit re-read fails (`failed to revive the underlying account`, no undo) are not covered by this change either (same defect class as #6837, which does not list them). |
| `yuzu_scim_guard_store_unavailable_total` | `guard` (`provenance`\|`role`\|`bearer`\|`resource`) | (#6836) The provenance or role re-check before a SCIM deactivate, delete, reactivate or update (and the role re-check after a `POST` revive's reactivation, and the account-state read of a `POST`'s elevated-tombstone and `externalId` refusals) could not be answered by the user store, so the request answered a retryable `503` instead of `404` or `409`. Pre-seeded at 0; the `YuzuScimGuardStoreUnavailable` alert fires on any increase over an hour. Distinct from `yuzu_scim_provenance_denied_total`, which counts only real refusals. (#6835) Two more guards use the same counter and the same retryable `503` + `Retry-After: 2`: `bearer` (the SCIM bearer-token check could not read the store; was a false `401`) and `resource` (a User or Group lookup, duplicate check or filter query could not read the store; was a false `404`/`409`/empty result). Both are pre-seeded at 0 and are also covered by the `YuzuScimGuardStoreUnavailable` alert. `bearer` and the `GET`/list-filter `resource` faults write no audit row; a mutating request's `resource` fault writes a best-effort `failure` row on its own verb (see the audit-policy paragraph above). The counter is in memory, so it moves during an outage, but the rule fires only when Prometheus manages to scrape `/metrics`: a scrape of the authenticated `/metrics` resolves its session or API token against Postgres and the handler reads Postgres, so it can fail during a full outage (`--metrics-no-auth`, a direct loopback scrape under `--metrics-trust-loopback`, or a still-cached token works). `YuzuServerPostgresUnreachable` (`yuzu_server_pg_reachable`) and `YuzuPgConnectFailing` need a working scrape too, so they are not an honest backstop for a total outage: the backstops are the `/readyz` probe and the shipped `YuzuServerMetricsScrapeDown` alert (`up == 0` on a job named `yuzu-server`). The SCIM alert then fires after recovery (from the increase over the gap) or at once for a partial fault. |
| `yuzu_scim_role_changes_total` | — | A user's role was recomputed to a new value via Groups → role mapping; pairs with `scim.user.role_changed` audit rows (`success`). |
| `yuzu_scim_group_recompute_skipped_total` | `cause` | (#4966) Group role-recompute members not applied in one request: `promotion` (skipped after the first failed guarded write; demotions are always attempted) or `undetermined` (a read the decision needed failed, so the role was left untouched); pairs with one `scim.group.recompute_incomplete` audit row per request. |
| `yuzu_scim_role_change_failures_total` | - | `recompute_scim_user_role`'s `AuthManager::update_role_checked` call reported a genuine AuthDB write failure, a role change that was decided but did not complete: the guarded write failed (the role may not have changed), or the role did change but its durable session wipe failed; pairs with `scim.user.role_changed` audit rows (`failure`). A sustained non-zero rate means role changes are silently not taking effect, alert on it distinctly from `yuzu_scim_audit_write_failures_total` (that counter covers a lost *evidence row* for an otherwise-successful mutation; this one covers the mutation itself failing). |

**Critical analytics events (#4966).** Besides the audit rows, the last-Administrator
work raises critical analytics events: `scim.user.last_administrator_refused`
(a refused deprovision or group-derived demotion), `scim.user.role_demotion_incomplete` (a
group-derived demotion that failed with a store failure or a failed durable session wipe) and
`scim.user.compensation_failed`. The `scim.user.role_demotion_incomplete` event carries the
fields `role_applied` and `session_wipe_failed`, each `true`, `false` or the string `"unknown"`
(unknown when the guarded write may have committed and its outcome is not known; the matching
audit row then carries `role_applied=unknown`). They are a no-op under `--no-analytics`; the
audit rows and the counters are written every time.

### Storage

**SHIPPED (ADR-0006 Wave 3): `ScimStore` is now its own born-on-Postgres
store, schema `scim_store`, alongside `AuthDB`'s `auth` schema — not a table
riding inside `auth.db` any more.** `ScimStore`'s resource-mapping table
(`scim_resources` — the IdP-facing `id`/`externalId` ↔ Yuzu `username`
mapping), its bearer-token table (`scim_tokens` — sha256 hashes only), and
its Group tables (`scim_groups`/`scim_group_members`) all live under the
`scim_store` Postgres schema, migrated by `ScimStore`'s own
`PgMigrationRunner` instance, independent of (but constructed alongside)
`AuthDB`'s `auth`-schema migration. `ScimStore(pg::PgPool&)` takes the same
shared server `PgPool` `AuthDB` does — a distinct schema, not a distinct
database or connection identity. This closed out the former SQLite-era
`auth.db`-cohabitation design (see history below) as part of the same
migration that moved `AuthDB` itself.

**History (pre-migration; kept for context).** Before ADR-0006 Wave 3,
`scim_resources`/`scim_tokens` were a deliberate, dated, eyes-open exception
to ADR-0006's "no new server-side SQLite store" rule — they rode the
existing SQLite `auth.db` file (their own `"scim"` `MigrationRunner`
component) rather than standing up a new Postgres store, pending `auth.db`'s
own eventual Postgres cutover. That cutover has now happened for both stores
in lockstep — the exception is retired, not carried forward. See
`docs/postgres-migration-ladder.md`'s auth/SCIM row for the shipped record.

### SCIM ↔ OIDC identity linkage for deprovision (ADR-2001, CC6.8)

`docs/adr/2001-scim-oidc-identity-linkage.md` (Accepted). Closes a gap in the
CC6.8 termination control above: a SCIM-provisioned user and their OIDC login
identity are **two disjoint `auth.users` rows** (SCIM provisions
`username=<slug>`; OIDC login always mints `username="oidc:" + iss + "#" +
sub` and never adopts the slug), and every API/MCP token a federated user
holds is minted on the **`oidc:` principal**, never the slug. Deprovisioning
the slug alone (the pre-ADR-2001 behavior) therefore revoked **zero** of a
federated user's tokens while reporting a clean success — the exact
silent-under-revocation gap this ADR closes. **PR1+PR2+PR3 of the ADR's
delivery plan are all shipped** (link formation, the revoke seam, D1, D2,
and the deny-at-login backstop, ADR §4) — a deprovisioned linked identity
can no longer re-authenticate via OIDC and mint a fresh session; see
"Deny-at-login backstop" below for the exact deny sites, the fail-closed
store-unavailable posture, and the honest (narrowed-not-eliminated) scope
of the in-flight-deprovision race it self-heals.

**Join key: `--oidc-scim-link-claim`.** Configures which validated ID-token
claim is compared against a SCIM resource's `externalId` to form the link at
login. Default `sub`; boot rejects any value outside the allow-list `{sub,
oid}` fail-closed (`main.cpp`, `CLI::IsMember`) — never a silent fallback to
an unvalidated claim. This is an **operator decision per IdP**, not a
universal default:

| IdP | Typical `externalId` source | Correct `--oidc-scim-link-claim` |
|---|---|---|
| Okta | The OIDC `sub` claim | `sub` (default — no flag needed) |
| Microsoft Entra ID | The AAD object id, which rides the ID token as the `oid` claim, **not** `sub` | `oid` (`--oidc-scim-link-claim=oid`) |

Getting this wrong is not silent: it is exactly the condition the D2
detector (below) exists to surface. An IdP whose SCIM `externalId` shares no
value with any OIDC claim Yuzu validates **cannot** have its federated
tokens revoked by SCIM at all — there is no join key available for any
`--oidc-scim-link-claim` setting to select; this is a fundamental limitation
of the design (single trusted-issuer join on IdP-asserted claims only, ADR
constraint 3), not a configuration mistake, and it too is surfaced via D2
rather than failing silently.

**Link formation (login-time; the write is fail-open).** On a successful OIDC login,
Yuzu compares the configured claim's value against `scim_resources
.external_id`. A link is recorded (in `ScimStore`'s dedicated
`identity_links` table, keyed `(iss, sub)` unique, secondary-indexed on
`scim_id`) **only when exactly one active SCIM resource matches** —
zero matches is normal (no link, nothing to do); more than one match is
treated as **no link**, not an arbitrary pick (`ScimStore::
find_unique_active_by_external_id_checked`; the mis-link-prevention guard, ADR §2).
The link write itself is fail-open — a write failure never fails the login,
because a missing link is caught by the D2 detector below. A failed READ of
what decides the write (that lookup, or the existing link's state) refuses the
sign-in instead: the session just minted is deleted, no cookie is set, and
`auth.oidc_login_failed` is written `denied` with
`reason=identity_link_read_failed` (ADR-2001, 2026-12-14 update; counted in
`yuzu_scim_oidc_link_write_failures_total`). Independently of
whether a link formed, **every OIDC login also records a durable
observation** of the claim value it presented (`ScimStore::
record_login_observation`) — this is what makes D2 possible at all.

**Deprovision-time revoke.** SCIM `active:false` (PATCH/PUT), SCIM `DELETE`,
and the dashboard's `DELETE /api/settings/users/{username}` all resolve the
full principal set — the slug **plus every `oidc:<iss>#<sub>` identity
currently linked to it** — and revoke API tokens (`ApiTokenStore::
revoke_for_principal`) and sessions for **each** principal in that set,
**before** the account is marked inactive/deleted. On any revoke (API tokens or sessions) that fails
to persist, the caller does **not** report a clean success: SCIM returns
`500` (so the IdP retries, and the retry converges because the account
stays active) and the audit result is `partial`; the dashboard
delete likewise refuses to proceed to `remove_user`. SCIM `POST /Users` with
`active:false` is the exception, described under "That bound holds only once
the durable session delete has persisted" below. This mirrors `/me`'s
own `api_tokens_revoked=N`/`sessions_revoked=N` detail-string pattern.
Implementation: `deprovision_revoke.{hpp,cpp}` (the shared
resolver/orchestrator, deliberately **not** a reuse of `session_revoke_fn`,
which carries unrelated `caller=self|admin` metric semantics) and
`oidc_principal.hpp` (the single `oidc_principal_id(iss, sub)` builder every
call site uses — a hand-built format would silently miss every token for a
principal built the "wrong" way).

**A second sweep runs after the removal.** Once the account is removed and the
SCIM resource is deactivated, the same chokepoint
(`revoke_deprovision_credentials`, through `post_removal_sweep_or_respond`) runs
over the union of the pre-removal principal set and a fresh resolution of the
identity links by SCIM id (an identity linked by a first-ever SSO login in the
window is swept too; the detail gains `post_removal_new_principals=N` when the
set grew), so a token minted by a still-cached browser
session in between is revoked too (detail ` post_removal_tokens_revoked=N post_removal_sessions_revoked=M` on a
success row). A sweep that does not persist, including one whose fresh link resolution
failed (detail `post_removal_link_resolution_failed=true`), answers `500` with
audit `partial` and `post_removal_sweep_not_persisted=true`; the account is
already down. The retry of a `PATCH`/`PUT` `active:false`, or of a `DELETE`, runs the sweep again
(`converge_inactive_sweep_or_respond`) and answers success only once it
persists: a `DELETE` of an ACTIVE user writes the SCIM mirror inactive before its
second sweep and before it deletes the mapping row, so after a `500` `partial`
(or a failed conditional mapping delete, `500` `failed to remove the SCIM resource mapping`, audit
`scim.user.deleted` `failure`, detail `account_removed=true mapping_delete_failed=true` then the revoke
summary including the second sweep's counters) its retry finds an inactive resource and takes the same
branch as a `DELETE` of an already-deactivated user. Every `DELETE` except the failed-mirror-write removal removes the mapping with ONE
conditional statement (`ScimStore::delete_inactive_by_scim_id`, `... WHERE scim_id = $1 AND active = FALSE`),
so a concurrent `PUT`/`PATCH` `active:true` that lands after the last check leaves the live mapping alone.
A delete that matched no row is resolved by one re-read: the row gone (a concurrent duplicate `DELETE`
finished first) is an idempotent success, never a `500`; the resource active again answers `409` `resource
was reactivated during the delete` (audit `scim.user.deleted` `failure`, detail
`reactivated_during_delete=true` then the revoke detail; no erasure runs, the user is live again); an
unreadable mirror answers `500` `failed to remove the SCIM resource mapping` (detail
`mirror_reread_failed=true` then the revoke detail; no erasure runs, because the row was either removed by the
request that owns the follow-ups or revived, and the retry answers `404` when the row is gone). The third outcome
of a delete that matched no row is the resource present and inactive again (a reactivation and a second
deactivation interleaved): nothing was removed, the call answers the same `500` with detail
`account_removed=true mapping_delete_raced=true` then the revoke summary and a warn log, no erasure runs from
this request, and the retry converges through the already-inactive branch. When a `DELETE`
of an active user cannot write the mirror (`set_active(false)` fails), it re-reads the mapping first. A
mirror that reads inactive (the write committed and only its acknowledgement was lost) keeps the mapping and
goes on to the second sweep. A mapping already gone is the idempotent tail. Otherwise it removes the mapping
itself (an orphaned link also refuses the issuance gate) with ONE statement conditional on the row's
`etag_version` still being the one the request read (`ScimStore::delete_by_scim_id_if_version`; every write
bumps it), logs at error level, runs the second sweep and answers `204` when that persists, the success row
carrying the detail prefix `mirror_write_failed=true mapping_removed_instead=true`. A row whose version moved
(the write landed with its acknowledgement lost, then a concurrent `PUT`/`PATCH` `active:true`) is not
removed: the arm logs a warning and the tail answers `409` while the mirror reads active. The
lost-acknowledgement path's `204` carries no marker, only a warn log line.

Six shapes do not converge on retry. (1) A `POST /Users` with `active:false` retry meets `409` (the
user exists and is mapped). A failure after the account is removed that stops the call before the second
sweep is the next four: (2) a lost commit acknowledgement of the account removal (`503`, the account
state may be indeterminate; the retry meets the `404` role guard on the deactivated account, or `409` for
a `POST`); (3) the mirror write answering `500 failed to persist the deactivated state` on a
`PATCH`/`PUT` `active:false` or a `POST /Users` with `active:false` (audit detail
`auth account deactivated but scim_resource mirror write failed; ` then the first revoke's detail; the
mirror still reads active and the issuance gate keys on the mirror, so no best-effort sweep can follow;
retry `404`, or `409` for the `POST`); (4) a failed durable session wipe (`500 failed to deactivate the
underlying account`; retry `404`, or `409` for the `POST`); (5) a `DELETE` of an active user whose mirror
write failed and whose mapping re-read or removal failed too (the same `500 failed to persist the
deactivated state`; retry `404`); (6) a `DELETE` of an active user whose mirror write failed, whose
mapping was removed (or already gone), and whose second sweep then did not persist (`500` `partial`, detail
`account deactivated; post_removal_sweep_not_persisted=true; mapping_removed=true; ...`; the sweep ran and
failed, and the mapping is gone, so the retry answers `404` `resource not found`, and the resource row is
gone too: the username is in the server error log line for the failed sweep, not in `scim_resources`). The
retry status (`404` against a converging `204`) and `mapping_removed=true` tell the two `partial` cases
apart. After a
mirror-write failure of a `PATCH`/`PUT`, and on both `DELETE` arms of (5) and (6), the owner flag and the
erasure hook still run (the account is down); a `POST` runs the erasure hook alone (the create-inactive route has no owner flag). A process kill between the writes leaves the same states and no audit row. No alert
fires for these shapes; the audit query in `docs/ops-runbooks/auth-db-recovery.md` is the only signal. A lock-timeout failure of the account removal itself (`503`, nothing committed) does converge on retry of a `PATCH`, `PUT` or `DELETE` (a `POST /Users` with `active:false` retry meets `409`). In any non-converging case the administrator deletes each leftover token by id (`DELETE /api/v1/tokens/{token_id}`: an administrator or elevated session, behind the MFA step-up, which does not challenge an API-token session, so an administrator API token is the simplest way to run the remedy; a local cookie session needs a fresh proof only if its account has an enrolled factor, an OIDC cookie session needs the identity provider's `amr` proof, and a SAML cookie session is refused (`step_up_gate.cpp`); a step-up window of 0 or less (`--mfa-step-up-window-secs`) turns the gate off), and when the `500` names sessions ends them with `DELETE /api/v1/sessions?username=<principal>` (`UserManagement:Write`, the same step-up; an `oidc:` or `saml:` principal id is accepted). The only operator route that revokes a human user's tokens in one step is the Settings user delete (`DELETE /api/settings/users/{username}`), which runs `revoke_deprovision_credentials` over the slug and its linked identities BEFORE it removes the account; no API route revokes a human user's tokens without removing the account (`DELETE /api/v1/engine-principals/{id}` calls `revoke_for_principal` and ends an engine identity, which is not a user). The already-inactive
branch resolves the link set first and fails closed like the first revoke: an
unreadable read answers `500` `failed to resolve linked identities` (ADR-2001
section 1), and a retry after it recovers converges the sweep and then the
erasure.

**The last-Administrator guard sits after the revoke (#4966).** The account
removal itself is `AuthManager::remove_user_checked`, which runs the guarded
soft delete (`RbacStore::deactivate_account`) AFTER the credentials-first
revoke above. A best-effort, lock-free **early check**
(`would_strand_last_administrator`) runs BEFORE the revoke and, when it already
shows the account is the last member of a protected administrator population,
refuses with nothing revoked. When that check passes (or cannot answer) and the
guard then refuses, the outcome is a **late refusal**: the credentials were
revoked, the account stays active, the response and audit row say so (SCIM
`409` `mutability`, dashboard `409` and a `partial` audit result). In both
forms the person the identity provider terminated is not terminated here: after
an early refusal their API tokens and sessions are still live, after a late one
the account remains active in Yuzu, so any credential the identity provider
still accepts for it works. A refused SCIM
deprovision therefore raises a critical analytics event and the
operator revokes manually or lets the identity provider retry once another
active local account holds the Administrator grant; see `docs/user-manual/rbac.md`, "Last-Administrator guard
for account deactivation and demotion". The guard stays a recovery rule, not a
proof that anyone can sign in.

**The ~60s residual, stated honestly.** A previously-issued API/MCP token
may keep *validating* for up to `ApiTokenStore`'s validate-cache
TTL (~60s) after the underlying `revoke_for_principal` call has already
persisted. The revoke is durable, but that cache is **process-local**
(`token_cache_` / `revoke_generation_`), and `revoke_token` /
`revoke_for_principal` invalidate only on the replica that served the call —
so on that replica this is a narrow race against the eviction, while on every
*other* replica holding a cached entry it is a deterministic window lasting
out that replica's own TTL. Add the (irreducible) IdP→SCIM propagation lag on
top. **Cookie sessions are not instant either, since HA WS-1a**:
`validate_session` routes to `validate_session_durable`, a generation-gated
cache bounded by the 1 s generation refresh (`kSessionGenRefreshMs`) and
widening to the 30 s stale-serve ceiling (`kSessionGenStaleServeBoundMs`) for
as long as a Postgres brownout blocks refreshes. The honest guarantee is
**"revoked within ~60s of the deprovision reaching Yuzu,"** not instant —
do not describe this as instantaneous revocation. **That bound holds only
once the durable session delete has persisted** (#4772), exactly as the
token sentence above holds only after `revoke_for_principal` has persisted:
`revoke_deprovision_credentials` folds every principal's
`invalidate_user_sessions(...).db_persisted` into
`DeprovisionRevokeResult::sessions_persisted` (and the token results into
`api_tokens_persisted`). At the three "required" sites — SCIM `PATCH`/`PUT`
with `active:false`, SCIM `DELETE` of an active resource and the dashboard
`DELETE /api/settings/users/{username}` — a `false` on either leg fails the
deprovision closed: HTTP 500, the account stays active, the SCIM resource and
links are untouched (credentials whose revoke did persist stay revoked, so a
sessions-only failure leaves the API tokens already revoked and, across several
linked principals, the other principals' sessions stay deleted), the audit result is `partial` and the detail carries
`api_tokens_db_error=true` and/or `sessions_db_error=true`. A retry after the
store recovers completes it. If the delete fails, the durable row survives
and another replica, or this one after a restart, rehydrates it.

The session leg was not always checked. Before #4772 the result of the
session delete in the revoke step was dropped. For the local username the
wipe inside the account removal (`remove_user_checked`) repeated the delete
after the deactivation and failed closed, so a silent success needed both
deletes to fail. For a linked `oidc:`/`saml:` principal that later wipe
covers only the SCIM slug, so the revoke step was the only session delete
and a failure there was silent.

**SCIM `POST /Users` with `active:false` is deliberately different.** Its
token leg fails closed as above (500, `scim.user.provisioned` / `partial`,
`api_tokens_db_error=true`). Because the account was created or revived a
moment earlier under a fresh `scim_id`, the IdP's retry meets `409`; the
connector has to reconcile with `GET` and `PATCH` `active:false`, so the
retry convergence promised for the three sites above does **not** apply
here. Its session leg is not gated when the principal set is only the local
username: a fresh `scim_id` has no sessions of its own, and the account
removal that follows runs its own post-deactivation session wipe, which fails
closed. If the set has any additional linked `oidc:`/`saml:` principal, the
session leg is gated like the three sites above. A non-persisted session delete in the
revoke step is recorded as `sessions_db_error=true
session_leg_backstopped=true` (so a `success` row can carry it), and the call
succeeds only if that later wipe persisted. If the wipe also fails, the
account is deactivated and the call returns 500 with audit result `failure`
and detail `account deactivated; durable session wipe failed`.

**Residual after a failed wipe.** If that post-deactivation wipe itself fails
(`RemovedSessionWipeFailed`), the account is deactivated and the durable session
row survives, but session validation no longer serves it: a session whose
local account is inactive or deleted is rejected (see the "Account state at session
validation" bullet under "Durable operator sessions" near the top of this
document). The row stays until the account is reactivated (which removes it) or
it expires; a SCIM retry of an already-deactivated resource does not re-run the
wipe. The narrower limits are listed in that bullet.

**Audit vocabulary.** Three tokens mean "the durable session delete did not
persist", and each is kept where it is documented: `db_error=true` (logout,
`session.revoke_all`, `/me`), `;db_persisted=false` (the OIDC/SAML
post-mint re-check) and `sessions_db_error=true` (deprovision). Do not
rename one to match another. `session_leg_backstopped=true` is a modifier on
`sessions_db_error=true`, not a fourth token: it appears only on the SCIM
create-inactive (`POST /Users` with `active:false`) `scim.user.provisioned`
rows, and only when the call goes on to the account removal: the `success`
row, and the later refusal rows of that request (the `failure` row `account
deactivated; durable session wipe failed`, the `503` store-failure row, a rare
late last-administrator refusal). It is not written on the row for a refused
API-token revoke.

**D1 — a SCIM slug elevated to admin outside SCIM (the #2021 guard
interaction).** `deprovision_role_ok` still refuses (404, per the
provenance/role guard above) to deprovision a slug whose current role is not
`user` — including when that elevation happened via Groups→role mapping or
a manual dashboard promotion. Post-linkage, that refusal now has a new
consequence: the linked federated identity's tokens are **not**
auto-revoked either (auto-revoking on the IdP's unilateral say-so would
reopen exactly what #2021 defends against — a compromised or racing IdP
tearing down an admin). ADR-2001 D1 keeps the refusal, but makes it loud
whenever a linked identity actually exists to be missed: a human must
terminate the federated identity manually (revoke its tokens from the
dashboard, or demote-then-redeprovision). **What actually fires, precisely
(this is a real divergence from the ADR's `kCritical` shorthand worth
naming explicitly — see below):**

1. An `AuditStore` row, action `scim.user.deprovision_role_refused_with_link`,
   **`result="failure"`** — always, and no different in kind from any other
   audit row on this surface. `AuditEvent` has **no severity column**; a
   D1 audit row cannot itself be "critical" any more than a break-glass-login
   audit row can (same pattern there).
2. The Prometheus counter `yuzu_scim_deprovision_role_refused_with_active_link_total`
   — always, unconditionally, alongside the audit row.
3. A `Severity::kCritical` `AnalyticsEvent` (`emit_scim_critical_event`,
   `scim_routes.cpp`) — **only when `AnalyticsEventStore` is wired**, i.e.
   only when analytics event collection is enabled (`--no-analytics` is
   opt-*out*, so this is on by default unless explicitly disabled, but it is
   a product-analytics pipeline, not a dedicated security-alert channel, and
   a deployment that disables analytics loses this signal entirely).

**Operator guidance: alert on (1)+(2), the metric and the `result="failure"`
audit row — that is the primary, always-on D1 signal regardless of the
analytics-collection setting.** The `kCritical` analytics event is
enrichment on top for a deployment that has analytics wired, not the
detection mechanism itself. Do not build a detection rule that assumes an
audit row can itself carry a severity level — filter on `action=
"scim.user.deprovision_role_refused_with_link"` (or the metric), not on any
notion of a "critical audit."

**D2 — the fail-loud detector for a mismatched/misconfigured link claim.**
Every OIDC login records **both** the `sub` and `oid` candidate claim
values it observed, not only the value of the claim `--oidc-scim-link-claim`
is currently configured to use. When a deprovision resolves a principal set
of size 1 (slug only — no linked identity) but a recorded login observation
shows the slug's `externalId` matches **either** candidate value at some
prior OIDC login, that is a real signal: the user **did** authenticate via
OIDC, but the link never formed — almost always a misconfigured
`--oidc-scim-link-claim` (or, per the worked-examples table above, an IdP
whose `externalId` has no matching OIDC claim at all). Recording both
candidates (rather than only the configured one) is what makes D2 able to
catch the specific, common failure mode where the *wrong* claim is
configured — e.g. an Entra deployment left on the default `sub` whose
`externalId` actually matches `oid` — instead of a case where the
configured-but-wrong claim's value happens never to have been observed at
all. This bumps `yuzu_scim_deprovision_unlinked_total`
(`ScimRoutes::maybe_flag_d2_unlinked`). **A non-zero rate here means some
federated population's tokens are NOT being revoked by SCIM deprovision
today** — investigate the flag value before trusting the CC6.8 claim for
that population. D2 is a detection signal conditioned on a login-then-
deprovision pair actually occurring in the observed window, not a
standing guarantee — a zero rate means "nothing detected yet," not
"every federated user is provably linked."

**Deny-at-login backstop (ADR-2001 §4, PR3 — shipped).** An OIDC login whose
linked SCIM resource is deprovisioned is refused. `ScimStore::
linked_resource_active(iss, sub)` resolves the identity in one query — a
LEFT JOIN from `identity_links` to `scim_resources` — and returns a
`LinkedResourceState{scim_id, active}` tri-state: store-unavailable (the
query itself could not be answered) is treated identically to a resolved
inactive/orphaned link — **fail-closed, deny**; no `identity_links` row at
all is a genuine non-match — **proceed**; a linked row whose `scim_resources`
counterpart is gone (hard-DELETEd by a SCIM `DELETE` — `identity_links` is
**not** FK-cascaded) or explicitly `active=false` — **deny**, naming the
`scim_id` that drove it; a linked row with `active=true` — **proceed**. The
LEFT JOIN is load-bearing: an INNER join would collapse the orphaned-link
case into "no rows," which reads as "no link" and would let a
fully-deprovisioned identity re-authenticate — exactly the bypass this join
shape exists to close.

**Revoke before an orphaned link is repointed.** When the primary check finds an
orphaned link with an active re-provisioned resource, the OIDC or SAML login
first revokes that principal's API tokens and sessions
(`AuthRoutes::revoke_before_relink`, audit `auth.sso.relink_revoke`), before its
own session is minted. The link writers repoint an orphaned or unreadable link
only after a completed revoke (`orphan_relink_withheld`,
`deprovision_revoke.hpp`). If the revoke cannot complete (it does not persist,
or there is no usable API token store, or the link became orphaned after the revoke decision so no revoke ran) the sign-in is refused, the same way a
deprovisioned login is: no session is minted, the link is not moved, the audit
row is `auth.oidc_login_failed` or `auth.saml_login_failed` with
`result=denied`, `detail=reason=relink_revoke_failed`, and the login counter
moves (`yuzu_auth_oidc_login_total` or `yuzu_auth_saml_login_total`,
`result="error"`). The next sign-in tries again.

`oidc_login_denied_deprovisioned(scim_store, iss, sub)`
(`oidc_scim_link.{hpp,cpp}`) is the single pure decision function both call
sites in `/auth/callback` share:

1. **Primary check**, immediately after the OIDC principal is built and
   strictly **before** any mutation below it (group reconcile, session mint,
   `provision_sso_identity`, the ADR-2001 §2 link/observation writes, MFA
   `amr` seeding) — a denied login leaves no side effect behind.
2. **Post-mint re-check**, run again immediately after `create_oidc_session`
   and strictly **before** the `Set-Cookie` header is written. If a
   concurrent SCIM deactivate/DELETE landed in the window between the
   primary check and the mint, this re-check catches it: it calls
   `AuthManager::invalidate_user_sessions` on the session just minted and
   denies — self-healing the check-then-mint race **without** holding a
   cross-store lock over the mint (which would violate the "never hold one
   store's pool lease while calling another" discipline in §3 above).

Both deny sites emit the **byte-identical** `/login?error=sso_failed`
redirect the existing token-exchange-failure branch uses (no
"deprovisioned" wording reaches the browser — no oracle), a server-side
audit row `auth.oidc.deprovisioned_denied` (`result=failure`, principal =
the OIDC username), and increment the pre-seeded counter
`yuzu_auth_oidc_deprovisioned_denied_total`. `detail` distinguishes the two
denial causes rather than folding them into one reason: `reason=
linked_scim_resource_inactive` plus `;scim_id=<id>` when an actually
resolved (deactivated or orphaned) SCIM resource drove the denial, versus
`reason=scim_store_unavailable` (no `scim_id` — there is no resource to
name; the store itself could not be asked) on the fail-closed
store-unavailable path — this path denies **every** OIDC login while it
persists, not only deprovisioned ones (`docs/user-manual/scim-provisioning.md`
"Availability: a ScimStore/Postgres outage denies ALL OIDC logins"). On the
post-mint re-check path only, `detail` additionally carries
`;post_mint_recheck=true;sessions_invalidated=<N>`, and
`;db_persisted=false` if the session-revoke write itself did not persist.

**The honest guarantee — read this before describing CC6.8 as fully
closed.** Deny-at-login **fully closes** the dominant case: a re-login
against an **already-completed** deprovision is refused, unconditionally —
there is no window left to race once the deprovision itself has landed. It
**narrows, but does not eliminate by construction**, the rarer
**in-flight-deprovision** race: a login that authenticates and
mints/refreshes its link strictly *inside* the gap between the primary
check and the mint, concurrently with a deprovision landing in that same
gap, is caught by the post-mint re-check in the overwhelming majority of
timings — but a microsecond check-then-mint window remains theoretically
possible and is **deliberately not closed by lock-serialization** (the
cross-store-lock deadlock hazard above). **That residual's bound differs by
credential kind — the two must not be collapsed into one figure.** An
API/MCP token caught in the race is bounded by the existing ~60s
`ApiTokenStore` validate-cache window. A session that slips through is
**not** on the same clock: `AuthManager::validate_session` re-checks only
the session's own expiry/idle timeout on every request, never SCIM-linked
deprovision state, so a slipped session remains valid for up to the
**session's own TTL** (the absolute `kSessionDuration`, 8h by default, or a
shorter configured `--session-inactivity-secs` idle timeout) — it is cut
short early only if a *subsequent* deprovision call happens to land against
the same identity, which an IdP is not guaranteed to send again once it
believes the resource is already deactivated. Do not describe a slipped
session as bounded by ~60s, and do not describe this residual overall as
"the race has nothing left to win" — that overclaims what a lock-free,
cross-store design can guarantee; see
`docs/adr/2001-scim-oidc-identity-linkage.md` "Known residuals" for the
full statement, including the forward caveat on single-primary Postgres
reads (this guarantee assumes no read-replica routing).

### New audit actions (ADR-2001)

| Action | Result | When |
|---|---|---|
| `scim.user.deprovision_role_refused_with_link` | `failure` | D1: a role-refused deprovision (`deprovision_role_ok` 404) for a slug with ≥1 active linked OIDC identity that was NOT auto-revoked |
| `auth.oidc.deprovisioned_denied` | `failure` | §4/PR3: an OIDC login was refused because its linked SCIM resource resolved deprovisioned (deactivated, orphaned) or because `ScimStore` could not answer at all (fail-closed). Emitted from `/auth/callback`, not a `/scim/v2/*` route. `detail` carries `reason=linked_scim_resource_inactive;scim_id=<id>` when an actually resolved resource drove the denial, or `reason=scim_store_unavailable` (no `scim_id`) when the store itself could not be asked, and on the post-mint re-check path only, `post_mint_recheck=true;sessions_invalidated=<N>` (+`db_persisted=false` if that revoke itself failed to persist) |

The existing `scim.user.deactivated`/`.deleted` rows (see Audit actions
above) now also carry `api_tokens_revoked=N sessions_revoked=N
principals=N` in `detail` on success, and `partial` is now a possible
`result` for those two actions (a non-persisted credential
revoke, detail `api_tokens_db_error=true` and/or `sessions_db_error=true` —
see "Deprovision-time revoke" above; `target_id` is the resource's SCIM id),
in addition to the existing `success`/`failure`. `scim.user.provisioned` can
also carry `partial` for a `POST` with `active:false` whose token revoke did
not persist (`target_id` is again the SCIM id). When the detail lists the revoked principals
(`revoked_principals=a,b,c`), each principal string is tokenized before it is
written (#4966, CWE-117): `,`, space, `=`, control bytes and every byte
>= 0x80 become `_`, and a string over 256 bytes is shortened. The tokenization
is **lossy**: two distinct principals (for example two OIDC subjects differing
only in a non-ASCII character) can collapse into one token, so a SIEM rule
must not treat the list as an identity key; the exact identities are in the
`identity_links` rows.

### New metrics (ADR-2001)

| Metric | Meaning | Operator action on non-zero |
|---|---|---|
| `yuzu_scim_deprovision_role_refused_with_active_link_total` | D1: a deprovision was refused (role != `user`) for a slug with an active linked federated identity — that identity's tokens were NOT auto-revoked | A human must terminate the linked federated identity's credentials manually (revoke its tokens, or demote the account then let the next deprovision proceed normally). Alert on this alongside the existing `yuzu_scim_provenance_denied_total`. |
| `yuzu_scim_deprovision_unlinked_total` | D2: a deprovision found a login observation matching the slug's `externalId` but resolved no formed link — almost certainly a misconfigured `--oidc-scim-link-claim`, or an IdP whose `externalId` has no corresponding OIDC claim (see the worked-examples table) | Re-check `--oidc-scim-link-claim` against your IdP (Okta: `sub`; Entra: `oid`). If neither matches, this population's federated tokens are not reachable by SCIM revoke by design — treat their manual revocation as a required step of the offboarding runbook until a shared claim exists. |
| `yuzu_auth_oidc_deprovisioned_denied_total` | §4/PR3: an OIDC login was denied at `/auth/callback` because its linked SCIM resource resolved deprovisioned (deactivated, orphaned, or the store degraded) — the deny-at-login backstop actually firing | A deprovisioned federated identity attempted to re-authenticate; confirm the deprovision was intentional. A sustained non-zero rate against one identity may indicate a termination the user (or their IdP session) has not yet noticed, or a store-degrade making the check fail closed — correlate with ScimStore/Postgres availability. |

### Residual risks / deferred (next slice)

- **Crash-window non-atomicity in the two-store deactivate/reactivate
  path — still applies on Postgres.** `ScimStore` and `AuthDB` are separate
  stores (separate schemas, separate per-call leases/transactions off the
  shared `PgPool`) even though both are now Postgres; a deactivate that
  soft-deletes the auth account and touches SCIM state is not one atomic
  cross-schema transaction. A crash between the two steps remains an
  **irreducible** window given the two-store design — it is reconciled by
  the IdP's own periodic re-sync (a deactivated user whose session row survived
  the crash, and is no longer served, gets a follow-up deactivate call on the
  next sync cycle), not by
  a code-level fix. The Postgres migration changed the storage engine under
  each store, not this cross-store boundary.
- **No per-route SCIM rate limit.** SCIM calls share the server's global
  rate-limit only — there is no SCIM-specific throttle tuned to expected IdP
  connector call patterns.
- **`userName` is email-incompatible.** Yuzu usernames are slug-shaped
  (alnum, `.`, `_`, `-` — no `@`); a stock Okta/Entra `userName=email`
  mapping 400s. Operators must remap `userName` to a slug attribute (see
  above). Native email-shaped `userName` support is a planned follow-up.
- **Deprovision-ordering constraint on group-granted admins.** A
  SCIM-provisioned user who is `role=admin` via Groups → role mapping cannot
  be SCIM-deprovisioned until the IdP first removes them from the admin
  group (see Groups → role mapping above) — accepted as matching normal IdP
  offboarding order, not tracked as a defect.
- **`userName` rename via `PUT`.** Rejected `400 mutability` this slice;
  delete + re-provision is the only path for a username change.
- **The SCIM token stays a verify-only sha256 hash, unaffected by the
  `SecretCodec` rollout.** Like `ApiTokenStore`, there is nothing to decrypt
  — a reversible encrypted form was never planned and is not needed; the
  `mfa_totp_secret` envelope-encryption (shipped, see MFA/TOTP above) is a
  genuinely different case because TOTP verification needs the *plaintext*
  secret back, not just a compare.
- **ADR-2001 deny-at-login backstop (§4/PR3) has SHIPPED — the
  login-vs-deprovision TOCTOU is now closed for OIDC, honestly scoped.** A
  federated identity whose linked SCIM slug is **already** deprovisioned is
  refused at OIDC login, unconditionally — the simpler "re-login after
  deprovision" case is fully closed, no exceptions. The rarer **in-flight**
  race — a login that authenticates and forms/refreshes the identity link
  concurrently with a deprovision landing in the same narrow window — is
  **narrowed, not eliminated by construction**: a post-mint re-check
  self-heals the overwhelming majority of timings by invalidating a session
  minted during the race, but a microsecond check-then-mint gap remains
  theoretically possible and is deliberately not closed via cross-store
  lock-serialization (a deadlock hazard against this codebase's store
  discipline). That residual is bounded by the eager revoke PR1/PR2 already
  provide plus the ~60s `ApiTokenStore` validate-cache window. See "Deny-at-
  login backstop" above and "Known residuals" in
  `docs/adr/2001-scim-oidc-identity-linkage.md` for the precise guarantee —
  do not describe it as "the race has nothing left to win." **The remaining
  named residuals for the federated population are: (1) the ~60s
  validate-cache window (unaffected by PR3 — it bounds API/MCP token
  validation staleness after a *successful* revoke, a different mechanism
  from the login-path deny); and (2) a SAML identity whose IdP asserts an
  **unstable NameID Format** (`transient`/`unspecified`, or a missing
  Format) is deliberately not SCIM-linked** — SAML link formation (PR4a)
  and the SAML deny-at-login backstop (PR4b, issue #3066) now cover SAML on
  par with OIDC (see "SAML ↔ SCIM identity linkage" below), but linkage
  forms ONLY for a **stable** NameID (`persistent` or SAML 1.1
  `emailAddress`); an unstable-NameID SAML login still succeeds and is
  simply unrevocable via SCIM, and Yuzu never normalizes it into a linkable
  identity — a deliberate, documented residual, not an oversight in this
  ADR's scope. **ADR-2001 is also fundamentally unable to revoke a federated
  population whose IdP SCIM `externalId` shares no value with any OIDC claim
  Yuzu validates** — no `--oidc-scim-link-claim` setting helps in that case;
  see the "SCIM ↔ OIDC identity linkage" subsection above for the D2 metric
  that surfaces this.

Implementation: `server/core/include/yuzu/server/scim_store.hpp` +
`server/core/src/scim_store.cpp` (storage layer), `server/core/include/yuzu/
server/scim_json.hpp` + `server/core/src/scim_json.cpp` (JSON codec +
discovery documents), `server/core/src/scim_routes.{hpp,cpp}` (HTTP routes).
Tests: `tests/unit/server/test_scim_store.cpp`,
`test_scim_json.cpp`, `test_scim_routes.cpp`.

### SAML ↔ SCIM identity linkage (ADR-2001 PR4a+PR4b, CC6.8)

`docs/adr/2001-scim-oidc-identity-linkage.md` (Accepted, SAML addendum). The
SAML analogue of "SCIM ↔ OIDC identity linkage for deprovision" above, shipped
as **PR4a** (link formation + deprovision-time revoke — the SAML counterpart
of that section's PR1+PR2) **and PR4b** (deny-at-login — the SAML counterpart
of that section's §4/PR3). Before PR4a, a SAML login's session was keyed on
the raw NameID alone, and no link to any SCIM resource was ever recorded, so
a SCIM deprovision could not reach a SAML-authenticated identity's session at
all.

**Stable principal: `saml:<entity_id>#<NameID>`.** `AuthManager::
create_saml_session` now keys the session's `username` (the authorization/
audit/revoke principal) on `saml::saml_principal_id(entity_id, name_id)`
(`server/core/src/saml_principal.hpp`) — `"saml:" + entity_id + "#" +
name_id`, mirroring `oidc_principal_id(iss, sub)`'s shape byte-for-byte and
built through the same kind of single shared builder (both the session-mint
site and the deprovision resolver route through it, so a hand-built copy at
either site cannot drift from the other and silently miss a session on
revoke). `display_name` stays the raw NameID — human-readable rendering
only (dashboard, audit detail), never the authorization key. Both the NameID
and the `entity_id` are sanitised at the ACS handler (non-empty, ≤255 bytes,
no control bytes — the same rule `OidcProvider::validate_claims` applies to
`sub`/`oid`) **before** either value enters the principal string or the link
store; a malformed value fails the SAML login outright (redirect
`/login?error=saml`, no session minted) — fail-closed, the same posture OIDC
takes for the same class of durable-join-key input.

**Single-IdP precondition — stronger than the OIDC side.** SAML's join key
is the assertion's NameID; unlike OIDC's `--oidc-scim-link-claim` (which
selects among candidate claims), there is exactly one candidate value and no
per-issuer partitioning question, because Yuzu accepts assertions from
exactly one pinned IdP (`--saml-idp-cert` + `--saml-idp-entity-id`, both
already required — `SamlProvider::is_enabled()`). `--saml-idp-entity-id` is
now additionally load-bearing for the principal build itself: it is the
`entity_id` half of every `saml:<entity_id>#<NameID>` string, verified by
`SamlProvider::validate_response` to equal the assertion's signed
`<saml:Issuer>` before the ACS handler ever reads it. This single-pinned-IdP
shape is what makes a bare NameID→`externalId` match safe by construction —
the multi-IdP partitioning caveat the OIDC section's constraint 5 states does
not apply here as written, because there is only ever one IdP to partition
against.

**The NameID Format contract — a NameID is a safe join key ONLY when it is
STABLE and equals the SCIM `externalId`.** SAML's `<NameID>` element carries
an optional `Format` attribute; `SamlProvider::validate_response` now reads
it into `SamlAssertion::name_id_format` from the same XSW-verified assertion
node as the NameID itself. A link to a SCIM resource forms **only** when the
Format is one of the two STABLE URIs Yuzu treats as safe —
`urn:oasis:names:tc:SAML:2.0:nameid-format:persistent` or the SAML 1.1
`urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`
(`saml::is_linkable_name_id_format`, `saml_scim_link.hpp`). A `transient`
Format — re-minted per login by design — or an `unspecified`/missing Format
is conservatively treated as **not linkable**; Yuzu never coerces or
normalizes an unstable NameID into a linkable one. **This is an operator
configuration obligation, not something Yuzu can enforce on the IdP's
behalf: the operator must configure their IdP to emit a NameID that is both
a stable Format and equal to the SCIM `externalId` it provisions that same
user with.** A NameID that is stable-Format but numerically different from
the SCIM `externalId` (or an IdP left on `transient`) simply never forms a
link — the SAML login still succeeds, but that identity is **unlinkable, and
therefore unrevocable via SCIM deprovision**. This is the direct SAML
analogue of the OIDC section's D2 case (a mismatched/misconfigured join
claim), and — as of **#3072 (2026-08-14), SHIPPED** — SAML now has its own
D2-style observability, described in "SAML D2 observability (#3072)" below.
Unlike OIDC there is still no `--saml-scim-link-claim` knob to misconfigure
among several candidates (SAML has exactly one candidate join key, the
NameID itself), so #3072's detector shape necessarily differs from OIDC's
D2 — see that section for the honest scope of what it can and cannot
attribute.

**Link formation (login-time; the write is fail-open).** On a successful SAML login with a
linkable NameID Format, Yuzu compares the NameID against
`scim_resources.external_id` using the same `find_unique_active_by_external_id_checked`
exactly-one-active-match rule the OIDC side uses (`ScimStore`) — zero matches
is normal (no link), more than one match forms no link (never an arbitrary
pick). A formed link is recorded in a **dedicated `saml_identity_links`
table** (`ScimStore` migration v4 — a separate table from OIDC's
`identity_links`, deliberately not a generalization of it, keeping this PR
off the OIDC linkage schema surface), keyed `(entity_id, name_id)` unique
with a secondary index on `scim_id`. The link write itself is fail-open — a
write failure never fails the login, mirroring the OIDC side's posture
exactly (`saml::link_saml_login_to_scim`, `saml_scim_link.{hpp,cpp}`). A failed
READ of what decides the write (the lookup, or the existing link's state)
refuses the sign-in before any session is minted: `auth.saml_login_failed`
`denied`, `reason=identity_link_read_failed` (ADR-2001, 2026-12-14 update).

**Residual — rotating the pinned trust anchor orphans existing links.**
Because a link row is keyed on the pinned IdP identifier (`entity_id` for
SAML, `iss` for OIDC — part of the principal identity itself), rotating
`--saml-idp-entity-id` (or, symmetrically, the OIDC `--oidc-issuer`) leaves
every existing `saml_identity_links`/`identity_links` row keyed on the *old*
value. `saml_linked_resource_active(new_entity_id, name_id)` then matches
zero rows and reads as "no link → proceed", so the deny-at-login backstop
does **not** fire for an already-deprovisioned identity logging in under the
new identifier. Crucially the backstop **cannot re-arm itself via SCIM** for
such an identity: `link_saml_login_to_scim` re-forms a link only against an
*active* SCIM resource (`find_unique_active_by_external_id`), and a
deprovisioned resource is inactive — so the login keeps proceeding, and
re-running SCIM deprovision does nothing (there is no active resource to
re-link to). This is a deliberate, documented residual of the
single-pinned-IdP linkage model, in the same family as the unstable-NameID
residual below: within the designed envelope — one stable pinned identifier
— the control holds; rotating that identifier is re-establishing the trust
anchor. Across such a rotation the operator relies on the **primary**
termination control — the IdP no longer issuing assertions for a terminated
user — since the deny-at-login backstop (which exists precisely for the case
where SCIM deprovision and IdP de-authorization are decoupled or lagging) is
blind to a pre-rotation-deprovisioned identity until it is re-provisioned
and re-links on a subsequent login. It is not a code gap the deny logic can
close without abandoning the `entity_id`/`iss`-scoped link key (which is
what keeps a SAML `saml:` principal and an OIDC `oidc:` principal from ever
colliding on a shared NameID/subject).

**Deprovision-time revoke: SAML has no API tokens, so revoke = session
invalidation.** `resolve_deprovision_principals`
(`deprovision_revoke.cpp`) now runs a second pass alongside the existing
OIDC one: for every row `ScimStore::saml_links_for_scim_id(scim_id)` returns,
it adds `saml::saml_principal_id(entity_id, name_id)` to the principal set a
deprovision revokes — fail-**closed** on that lookup's own `nullopt`, exactly
like the OIDC pass (a store blip must never be read as "no linked SAML
identity"). Because SAML never mints API/MCP tokens (there is no
`revoke_for_principal` call site keyed on a `saml:` principal — only
`create_saml_session` mints anything for one), the practical effect of
resolving a `saml:` principal into the revoke set is **session
invalidation only**: the linked SAML session (if still live) is torn down;
there are no SAML-keyed tokens to revoke.

**Deny-at-login backstop — PR4b (#3066), SHIPPED.** PR4a alone closed only the
*deprovision-time* gap: an existing SAML session for a deprovisioned, linked
identity is revoked. PR4b closes the login-time gap the same way §4/PR3
closes it for OIDC above — a deprovisioned SAML identity is now refused *at*
`/saml/acs`, not merely torn down on the next deprovision pass.
`ScimStore::saml_linked_resource_active(entity_id, name_id)` is the SAML
analogue of `linked_resource_active(iss, sub)`: a LEFT JOIN from
`saml_identity_links` to `scim_resources` in one query, reusing the OIDC
side's `LinkedResourceState` tri-state shape — store-unavailable is
fail-**closed** (deny), no linked row is a genuine non-match (proceed), an
orphaned link (the `scim_resources` row hard-deleted) denies unless an active
reprovision sibling exists for the same NameID
(`find_unique_active_by_external_id`, the same reprovision rule §4 uses), and
an explicitly-deactivated link denies unconditionally. `saml::
saml_login_denied_deprovisioned(scim_store, entity_id, name_id)`
(`saml_scim_link.{hpp,cpp}`) is the single pure decision function both call
sites in `/saml/acs` share — a **primary check** immediately after
`saml_principal` is built and strictly before any mutation (link formation,
session mint), and a **post-mint re-check** immediately after
`create_saml_session` and strictly before `Set-Cookie`, which invalidates the
just-minted session via `AuthManager::invalidate_user_sessions` and denies if
a concurrent deprovision landed in the check-then-mint window — the identical
self-healing shape §4 uses for OIDC. Unlike the OIDC side there is no
separate link-claim parameter: SAML's join key is always the NameID itself
(see the NameID Format contract above), so the orphaned-branch reprovision
check resolves against `name_id` directly.

Both deny sites emit the **byte-identical** `/login?error=saml` redirect
every other SAML failure branch uses (no oracle), a server-side audit row
`auth.saml.deprovisioned_denied` (`result=failure`, principal = the
`saml:<entity_id>#<NameID>` string), and increment the pre-seeded counter
`yuzu_auth_saml_deprovisioned_denied_total`. `detail` distinguishes the two
denial causes exactly like the OIDC row: `reason=
linked_scim_resource_inactive;scim_id=<id>` when a resolved (deactivated or
orphaned-not-reprovisioned) SCIM resource drove the denial, versus `reason=
scim_store_unavailable` (no `scim_id`) on the fail-closed store-unavailable
path; the post-mint re-check path additionally carries `;post_mint_recheck=
true;sessions_invalidated=<N>` (+`;db_persisted=false` if that session
invalidation itself failed to persist). PR4b inherits the `--scim-enable`
gate for free — `/saml/acs` reads the same `AuthRoutes::scim_store_` member
the SCIM routes already null-check, so with SCIM off the decision function
receives a null store and unconditionally proceeds; there is no new
feature-off SAML login outage, only the same store-availability coupling §4
already documents for OIDC while `--scim-enable` is on.

**The honest guarantee — read this before describing SAML CC6.8 as fully
closed, exactly as the OIDC section above asks.** Deny-at-login fully closes
the dominant case for SAML too: a re-login against an already-completed
deprovision is refused, unconditionally. It narrows, but does not eliminate
by construction, the same in-flight-deprovision race described for OIDC
above, for the identical reason (the cross-store-lock deadlock hazard) — the
post-mint re-check self-heals the overwhelming majority of timings, and a
microsecond check-then-mint gap remains theoretically possible. SAML mints no
API/MCP tokens, so there is no ~60s validate-cache bound to lean on for a
slipped session on this side; a SAML session that does slip through the race
is bounded only by the session's own TTL (the absolute `kSessionDuration` or
a configured `--session-inactivity-secs`), the identical residual the OIDC
section states for a slipped session. **Test coverage caveat, shared by both
providers, stated once:** this codebase has no mock-IdP integration harness
exercising a live `/saml/acs` or `/auth/callback` round trip end to end —
`saml_login_denied_deprovisioned` and `oidc_login_denied_deprovisioned` are
each covered by direct unit tests against the decision function
(`test_saml_scim_link.cpp`, `test_oidc_scim_link.cpp`), and each call site's
wiring into its route handler (ordering relative to link formation, mint, and
`Set-Cookie`; the audit-detail construction; the redirect) is verified by
code inspection rather than an end-to-end test — an existing limitation of
both backstops, not something PR4b newly introduced. See
`docs/adr/2001-scim-oidc-identity-linkage.md`'s SAML addendum item 8 for the
full statement.

Implementation: `server/core/src/saml_principal.hpp` (the single
`saml_principal_id(entity_id, name_id)` builder), `server/core/src/
saml_scim_link.{hpp,cpp}` (login-site link orchestration + the NameID Format
gate), `server/core/include/yuzu/server/scim_store.hpp` + `scim_store.cpp`
(the `saml_identity_links` table, migration v4), `server/core/src/
deprovision_revoke.cpp` (the SAML second pass), `server/core/src/
saml_provider.{hpp,cpp}` (`SamlAssertion::name_id_format` extraction).
Tests: `tests/unit/server/test_saml_principal.cpp`,
`test_saml_scim_link.cpp`, `test_saml_provider.cpp`, `test_saml_routes.cpp`,
`test_scim_store_pg.cpp`, `test_scim_routes.cpp`,
`test_auth_sso_identity.cpp`.

### SAML D2 observability (#3072, SHIPPED 2026-08-14)

Before #3072, SAML's version of D2 was a genuine, stated gap: unlike OIDC —
which has a `--oidc-scim-link-claim` knob an operator can misconfigure among
several candidate claims, and therefore a candidate to detect a mismatch
against — SAML has exactly one join key (the NameID), so there was nothing
to record a "should-have-matched" observation about. #3072 closes that gap
with a SAML-shaped detector, not a copy of OIDC's: it splits the signal
across **login time** (three new, always-on signals; a failed lookup also
refuses the sign-in, ADR-2001 2026-12-14 update)
and **deprovision time** (one D2-style tripwire), because the two catch
genuinely different failure shapes on SAML — see "Honest scope" below.

**New table: `saml_login_observations` (`ScimStore` migration v5).** The
SAML analogue of `oidc_login_observations` (§"D2" above) — keyed
`(entity_id, name_id, name_id_format)` **unique**, secondary-indexed on
`name_id` (`saml_observation_matches` looks up by `name_id` alone, which the
3-column unique key does not serve). `name_id_format` is deliberately part
of the uniqueness key rather than folded into `(entity_id, name_id)` alone:
a later login presenting the same NameID value under a **stable** Format
must not silently overwrite — and so erase — an earlier observation
recorded under an **unstable** Format; each `(entity_id, name_id, format)`
triple is its own row. Bounded upsert (`seen_at` refreshed on every login,
one row per distinct NameID+Format pair) — no GC/retention obligation,
matching `oidc_login_observations`' no-GC posture.

`ScimStore::record_saml_login_observation(entity_id, name_id,
name_id_format)` records **every** SAML login's NameID observation,
including an unstable-Format one — it is called **before** the
linkable-Format gate in `link_saml_login_to_scim`, unconditionally.
Observe-only: the NameID is never normalized here, and this call never
influences whether a link forms. `ScimStore::saml_observation_matches(name_id)`
returns a tri-state `std::optional<bool>` mirroring `observation_matches`'
OIDC contract: `nullopt` means the store could not answer (closed, lease
timeout, failed statement) and the caller **must** skip rather than
false-positive a "never seen"; engaged `true`/`false` are a genuine
seen/not-seen answer.

**`find_unique_active_by_external_id_checked` — the store-error-aware
lookup #3072 needed to build the login-time signals.**
`ScimStore::find_unique_active_by_external_id` (at #3072 used by both OIDC and
SAML link formation) always collapsed "zero matches", "ambiguous (>1) matches",
and "the store could not answer" into the same `nullopt` — sufficient for
link formation's fail-open posture, but not enough to drive a distinct
audit verb per cause. The new `find_unique_active_by_external_id_checked`
returns a 4-state `ActiveExternalIdLookupResult{status, resource}` —
`matched` / `no_match` / `ambiguous` / `store_error` — with the identical
underlying query and the identical ADR-2001 §2 mis-link guard (no `LIMIT 1`;
more than one row is `ambiguous`, never an arbitrary pick). The plain
`find_unique_active_by_external_id` is now a thin, byte-unchanged
compatibility wrapper over it (`matched` → the resource, every other status
→ `nullopt`). Its production callers are both providers' orphan/reprovision
checks in deny-at-login. OIDC and SAML link formation call the checked variant
and refuse the sign-in on `store_error` (ADR-2001, 2026-12-14 update).

**`link_saml_login_to_scim` now returns a typed `SamlScimLinkOutcome`**
(`saml_scim_link.hpp`) instead of `void` — `not_linkable` / `linked` /
`no_active_match` / `ambiguous_match` / `lookup_store_error` /
`link_write_error` — so `POST /saml/acs` can drive per-outcome audit/metric
signals without re-deriving the cause. `lookup_store_error` refuses the
sign-in (ADR-2001, 2026-12-14 update); every other value is a **proceed**
outcome. The other SAML-side refusals are the PR4b deny-at-login backstop
above and the relink revoke.

**Two new login-time audit verbs at `POST /saml/acs`.** The SAML login still
succeeds on `link_unmatched`; `link_lookup_failed` is followed by a refusal
(ADR-2001, 2026-12-14 update):

- `auth.saml.link_unmatched` (`result=failure`) — fires on
  `SamlScimLinkOutcome::no_active_match` (`reason=
  no_active_external_id_match;name_id_format=<format>`) **or**
  `::ambiguous_match` (`reason=
  ambiguous_active_external_id_match;name_id_format=<format>`). The two
  causes share one audit action but bump **separate** counters
  (`yuzu_scim_saml_link_unmatched_total` vs
  `yuzu_scim_saml_link_ambiguous_total`) — an ambiguous `externalId` is a
  distinct, more actionable misconfiguration (duplicate/stale SCIM data)
  than ordinary IdP/SCIM drift, and stays separately countable in metrics
  even though the audit `detail` already distinguishes the two by `reason=`.
- `auth.saml.link_lookup_failed` (`result=failure`,
  `reason=scim_store_unavailable`) — fires on `::lookup_store_error`: a
  `ScimStore` read that decides the link write could not answer, and the
  sign-in is refused. Distinct from `link_unmatched` so a store outage is
  never misread as "the identity has no matching SCIM user."

`::linked`, `::not_linkable`, and `::link_write_error` keep the pre-#3072
behaviour — no new login-time audit row (`link_write_error` still bumps the
pre-existing `yuzu_scim_saml_link_write_failures_total` inside
`link_saml_login_to_scim` itself, unchanged).

**Deprovision-time D2: `maybe_flag_saml_d2_unlinked`.** The SAML analogue of
`maybe_flag_d2_unlinked` (§"D2" above) — fires when a deprovisioned
resource's `externalId` has **zero** linked SAML identities
(`ScimStore::saml_links_for_scim_id`) but a recorded SAML login observation
shows a NameID matching that `externalId`. It queries
`saml_links_for_scim_id` **specifically** — never OIDC's `links_for_scim_id`
or a `principals.size()` proxy — mirroring the PR4a C2 lesson
`maybe_flag_d2_unlinked` already learned: an OIDC link coexisting on the
same `scim_id` must never mask a missing SAML link, and vice versa. Bumps
the new `yuzu_scim_deprovision_saml_unlinked_total` counter; a store-error
`saml_links_for_scim_id`/`saml_observation_matches` read is skipped rather
than risking a false positive off an unconfirmed read (the identical
fail-safe posture `maybe_flag_d2_unlinked` takes).

**Honest scope — read this before treating #3072 as SAML's D2 in full.**
The login-time signals and the deprovision-time D2 tripwire are
**complementary, not overlapping**, because SAML's single-candidate-NameID
model forces a split OIDC's multi-candidate-claim model does not need:

- The **login-time signals** catch a **stable-Format** NameID that failed
  to link — no active match, an ambiguous match, or a store error — at the
  moment it happens, because at that moment the store lookup that would
  answer "does this NameID match any active `externalId`" has already run
  as part of ordinary link formation.
- The **deprovision-time D2 tripwire** catches the complementary case: an
  **unstable-Format** NameID (`transient`/`unspecified`/missing) whose
  *value* nonetheless matches the deprovisioned resource's `externalId` —
  a login that was never even attempted as a link (the Format gate skipped
  the lookup entirely), but whose observation record still lets deprovision
  time notice the value would have matched.
- **What neither one attributes: a stable-Format NameID that never matches
  any `externalId`, discovered only at deprovision time.** SAML has no
  second candidate the way OIDC's `sub`/`oid` pair does, so there is no
  second value to re-check against the deprovisioned resource's
  `externalId` after the fact — attributing that case at deprovision time
  would mean guessing, and a guessed CC6.8 attribution is worse than an
  honestly-absent one. This case is caught at **login time instead** (via
  `link_unmatched`/`link_lookup_failed` above, which fire at the moment the
  mismatch is observable) — true **deprovision-time** attribution for a
  pure stable-Format drift case is deferred to **issue #3098** (a second
  SAML join attribute, or an operator-configured mapping, would be needed
  to give deprovision time a second candidate to check the way OIDC's `oid`
  gives D2 one).

**Two further residuals (governance hardening round, UP-2/UP-3).**
**UP-2 — the observation write is fail-open, like every other write on this
path.** If `record_saml_login_observation` itself fails (a `ScimStore`
blip during the login window), the login still proceeds and that login is
simply never recorded, so a later deprovision's D2 tripwire cannot fire
for it — the same shape as a missed link write. Not a security regression
versus pre-#3072 (D2 is a detective control; deprovision-time revocation
itself is unaffected), and it is itself surfaced: the observation write
and the link write share `yuzu_scim_saml_link_write_failures_total`, so a
sustained non-zero rate there is the honest signal that D2 coverage — not
only linkage — is degraded for that window. **UP-3 — no GC, and the
deprovision-time match is entity/format-agnostic.** `saml_login_observations`
rows are never pruned, a deliberate choice mirroring `oidc_login_observations`:
the table is a bounded upsert keyed on distinct identities, not one row
per login event, and it is durable CC6.8 evidence rather than regenerable
scratch data — the `ResultSetStore` pruning model does not apply here.
Separately, `saml_observation_matches` matches on `name_id` **value
alone** (`WHERE name_id = $1`, no `entity_id`/`name_id_format`
predicate) — safe under the single-pinned-IdP precondition already stated
for this addendum, but worth naming explicitly: `maybe_flag_saml_d2_unlinked`
therefore fires on *any* recorded NameID-value match regardless of the
Format it was observed under, which makes the tripwire slightly
**broader** than "catches the unstable-Format-but-value-matches case"
alone — an under-statement in the framing above, not a false guarantee,
since the detector is strictly more protective than described (it would
also, for example, catch a stable-Format value-match whose link write
itself failed). A future multi-`entity_id` SAML deployment would need an
`entity_id` predicate added to `saml_observation_matches` before this
match stays safe, the same way constraint 5's forward caveat already
requires for OIDC's issuer partitioning.
`yuzu_scim_deprovision_saml_unlinked_total` remains a **review** signal,
not a hard alarm with one root cause.

New metrics: `yuzu_scim_saml_link_unmatched_total`,
`yuzu_scim_saml_link_ambiguous_total`,
`yuzu_scim_saml_link_lookup_failures_total`,
`yuzu_scim_deprovision_saml_unlinked_total` — see
`docs/user-manual/metrics.md` "SCIM deprovision-linkage metrics" for the
operator-facing description of each, and
`docs/user-manual/rest-api.md`'s SCIM audit-actions table for the two new
audit verbs.

Implementation: `server/core/include/yuzu/server/scim_store.hpp` +
`scim_store.cpp` (`saml_login_observations` table migration v5,
`record_saml_login_observation`, `saml_observation_matches`,
`find_unique_active_by_external_id_checked`), `server/core/src/
saml_scim_link.{hpp,cpp}` (`SamlScimLinkOutcome`, the unconditional
observation write), `server/core/src/auth_routes.cpp` (the two login-time
audit/metric branches at `/saml/acs`), `server/core/src/scim_routes.cpp`
(`maybe_flag_saml_d2_unlinked`), `server/core/src/server.cpp` (the four
counter registrations). Tests: `tests/unit/server/test_saml_scim_link.cpp`,
`test_scim_routes.cpp`, `test_scim_store_pg.cpp`.

## Granular RBAC (Phase 3)

- 8 roles (adds `ForensicsAnalyst`, the read-only delegable Forensics tier, #4990), 43 securable types, per-operation permissions, deny-override logic.
- **OIDC SSO**: Full PKCE flow, OIDC Discovery, JWT validation, group-to-role mapping. Endpoints and `jwks_uri` are never derived from the issuer: `OidcProvider::ensure_discovered` reads them lazily from the issuer's discovery document (an explicit `OidcConfig` field is authoritative for that one field), fails closed with no fallback, and applies one validation, shared with the Settings "Test Connection" button: `issuer` byte-equal to the configured issuer (OIDC Discovery 4.3, the mix-up defense) and every endpoint an absolute URL on the issuer's scheme, at most 2048 bytes, with a well-formed `host[:port]` authority. Test Connection shares only the fetch and validation functions: it never reads or clears the provider's discovery state, so it is a connectivity check and not a guarantee of what a sign-in will hit.
  - All IdP GETs go through one bounded primitive (`http_get_bounded`): 5 s per-operation timeouts and a total bound of 2 x that timeout, 10 s by default, from the start of the request, covering name resolution on Windows and on POSIX (Linux and macOS): there `resolve_host_addresses_status` runs the lookup on a detached worker through `bounded_resolve` (`bounded_resolver.hpp`) with an OIDC-owned pool (cap 16, gauge `yuzu_server_oidc_resolver_in_flight`) and the caller stops waiting at the per-lookup bound, so the IdP GETs, the check before the token-exchange POST connects (`exchange_code` -> `vet_egress_target`) and the one-time NAT64 probe lookup, and with them sign-in and Test Connection, are held to the 10 s figure (on a glibc build the OIDC name lookups could wait about 30 s past the intended 10 s bound; they now stop waiting at the bound). A lookup still running keeps its slot until the resolver returns, and a full pool fails closed at once as "the host name lookup was not started" instead of waiting, as does a name whose lookup was refused or timed out in the last 3 s (`HostLookupAdmission`, `resolver_host_admission.hpp`: at most 8 lookups outstanding per name and 64 names tracked, the count held by the lookup until the resolver returns; a refused name remembered for 3 s, at most 32 names, the refusal never extended, no success cached, the NAT64 probe exempt from both the limit and that memory, so only the pool's cap bounds it; the pool, the limit and the memory are per process, so per replica under high availability; discovery does not remember that refusal: the next attempt looks the name up again, where any other failed discovery arms the 30 s no-retry window). On Windows `resolve_host_addresses` runs its own overlapped `GetAddrInfoExW` lookup, canceled at that timeout rounded up to whole seconds, with up to 5 s more for the canceled lookup to complete; a lookup still not complete then is not freed (the OS may still write into it) but handed to a process-wide ledger that destroys it once its event is signaled, holds at most 16 such requests plus lookups in flight, and makes a new lookup fail closed with "the host name did not resolve" while 16 are stuck: `oidc_abandoned_ledger.hpp`), connect and the response; 256 KiB body cap, redirects not followed.
  - A watchdog thread shuts the socket down at that deadline, and again every 50 ms because a pre-connect shutdown does not persist on macOS (measured), so the bound also covers the TLS handshake, which httplib's own `set_max_timeout` does not. On POSIX the watchdog holds a descriptor it reserved before the client existed (an alias of the socket, made by dup2 from httplib's socket-options callback, so exhaustion fails the request closed with `request failed: no file descriptor available` rather than leaving it unwatched). On Windows it takes a private duplicate of the socket (`WSADuplicateSocketW`, so it never touches a socket number httplib may close and Windows may reuse), and a duplicate that cannot be taken fails the request closed with the same text; from the deadline it calls `CancelIoEx` on the duplicate and shuts the connection down every 50 ms, and after 10 such cuts (500 ms) closes the duplicate with `SO_LINGER` zero, an abortive close that resets the connection (the count restarts for each socket httplib hands it). httplib (0.37.1 and 0.59.0) waits with `WSAPoll` on Windows; the evidence for the cut is the end-to-end Windows drip test. Per-OS test provenance is in `docs/test-coverage.md`.
  - The token-exchange POST has per-operation timeouts only (10/15/15 s on Linux and macOS; Windows uses the WinHTTP defaults) and no total bound. Its response is capped at 256 KiB on every platform (on Windows the size of each chunk is checked against the remaining allowance before it is allocated), and the Windows request sets the WinHTTP redirect policy to never and accepts only HTTP status 200 (`WinHttpQueryHeaders`), so a 3xx answer fails the sign-in instead of being followed to an unchecked host or parsed as a token response.
  - Every IdP-directed fetch is vetted first (`oidc_egress_policy.hpp`): the host is resolved, every address classified, and the connection pinned to a permitted address; the Windows token POST is only pre-checked, and because WinHTTP may pick any address of its own answer the pre-check is strict there: one refused address in a mixed answer refuses the request outright (the other paths pin the permitted member instead). DNS rebinding between the check and WinHTTP's own lookup is not covered there (it does not follow redirects). Classification also treats the non-global parts of `2001::/23` (Teredo `2001::/32`, benchmarking `2001:2::/48`, ORCHID `2001:10::/28`, the unallocated rest) as non-global, except the sub-ranges the IANA IPv6 special-purpose registry marks globally reachable (`2001:1::1`-`2001:1::3`, `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28`, `2001:30::/28`). NAT64 prefixes learned from `ipv4only.arpa` are only ever added (union across answers, kept for the process lifetime; the TTL controls when to look again, never what is kept), at most 64: an answer that would exceed that is not installed partially, the fetch is refused with a fixed reason. A configured `--oidc-nat64-prefix` is trusted to describe a translator and may therefore permit a destination its own address class would otherwise gate; only the always-refused tier is immutable. SIIT (`::ffff:0:0:0/96`) and IPv4-compatible (`::/96`) addresses are classified by the embedded IPv4 address but never wider than non-global (`embeds_public_ipv4` makes the cleartext rule treat such a form of a public address as public), and a local-use NAT64 address (`64:ff9b:1::/48`) that no configured or learned prefix covers is refused in `vet_egress_target`, since it cannot be decoded. Host names are ASCII only (`authority_well_formed` refuses a byte >= 0x80; an internationalized name is given as punycode), so the check and WinHTTP cannot be asked for different names. The process flag `--oidc-allow-private-networks` is the general private-network override (a configured NAT64 prefix has the classification exception above); see `docs/user-manual/authentication.md` "Network and trust".
  - Exactly one thread fetches discovery at a time (the in-flight mark is cleared by an RAII guard on every exit) and any other caller that needs it fails fast; a failed attempt is remembered for 30 s and a success for the provider's lifetime. Signing keys are not cached: every verification calls `fetch_jwks_snapshot()` and works from the answer it just obtained, so a key the IdP stops publishing stops verifying at the next login (#1901 UP-19; a failed or non-JWKS answer is `kJwksUnavailable`, with no stale-key fallback; related: #1900, #5983), and a token naming a `kid` the key set lacks is refused rather than checked against another key, while a token with no `kid` is checked against each usable key in turn (at most the first 16, in the order published). An RSA key with a modulus under 2048 bits, or an exponent below 3, even or over 32 bits, is skipped at parse: defence in depth against a weak IdP key, not against a tampered JWKS. Provider swaps: a Settings save is serialized by `oidc_save_mu_` (stored-secret read, provider build, swap, persist), replaces the provider under the exclusive `oidc_mu_`, and retires the old one after the lock drops; `/auth/oidc/start` and `/auth/callback` hold a `Lease` (taken under the shared lock) instead of the lock, and the callback compares the published provider with its leased one right after `handle_callback` (lease still held, so the address cannot be reused) and refuses with audit reason `provider_replaced` before any group, role or session work.
  - Verified end to end against Keycloak 26.4.0 (Linux test host, plain `http` and `https` via a TLS-terminating proxy); Entra ID is supported by the standard but not verified by the project.
- **AD/Entra integration** — Microsoft Graph API for user/group import.

### `ProductPack` securable seeding fix (#4029)

`ProductPack` was used as an RBAC securable-type string by the shipped
`/api/product-packs*` routes (`workflow_routes.cpp`, `perm_fn(req, res,
"ProductPack", "Read"/"Write"/"Delete")`) but was never seeded into
`RbacStore::seed_defaults()`'s `types[]` array or `mcp_server.cpp`'s
mirrored `kRbacSecurables[]`. `role_permissions.securable_type` carries a
hard FK to `securable_types(name)`, so no role — not even Administrator —
could ever be granted `ProductPack:*` while RBAC was enabled; the routes
were reachable only via the RBAC-off legacy fallback or an elevated-session
bypass. Fixed as part of #4029 (the same class of gap #2376's
`EnginePrincipal` cut fixed for a different securable, see above): `types[]`
now includes `ProductPack` (Administrator gets full CRUD for free via the
existing cross-type loop), and `Read` is additionally granted to
Operator/PlatformEngineer/Viewer — the same population that already holds
`InstructionDefinition:Read`, for consistency across the content/catalog
domain. Write/Delete stay Administrator-only (the issue's ask was scoped to
the read twins; a follow-up could widen this if an operator role needs to
author/uninstall packs directly). `#4032` tracks the identical gap for
`Workflow` and `Directory`, fixed by sibling issues in their own PRs — this
fix touches `ProductPack` only.

## The authorization topology floor (#2376)

**The defect.** `RbacStore::rbac_enabled_` defaults `false`, so a fresh
install runs with RBAC off — the default posture, not an edge case. With
RBAC off, `AuthRoutes::require_permission`/`require_scoped_permission` fall
through to a legacy branch (`server/core/src/auth_routes.cpp`, both
functions, ~:713/~:919) that allows every `Read` to any authenticated
non-engine session (see the `rbac_enforcement_in_effect` gate at ~:699,
which is the branch above the legacy fallback — a live RBAC grant is always
consulted first and returns before the legacy branch is ever reached; the
legacy branch is reachable only when RBAC is disabled or the store is
unwired). On a default install that gave a plain `user` session read access
to the authorization TOPOLOGY itself: the fleet-wide access-review export
(the surface that exists to **be** SOC 2 CC6.2 evidence — see "Periodic
access reviews" below), `GET /api/v1/rbac/roles` (the RBAC role graph), and
the engine-principal grant graph (`GET /api/v1/engine-principals*` and its
MCP twins).

**The fix has three parts**, all keyed off the single
`server/core/src/authz_topology_floor.hpp` chokepoint:

1. **A new `EnginePrincipal` securable** (`Read` only, so far), cut away
   from the over-broad `Security:Read`. The engine-principal inventory and
   grant-graph reads moved onto it: REST `GET /api/v1/engine-principals`,
   `GET /api/v1/engine-principals/{id}`, `GET
   /api/v1/engine-principals/{id}/roles`, and the MCP twins
   `list_engine_principals`, `get_engine_principal`, `list_engine_roles`.
   The dashboard fragments gate on the same permission with the quiet
   `probe_permission` (a refused cookie session leaves no denial row, because
   the panels auto-load), then read the session, then refuse an engine-classed
   or MCP-tier session with an audited 403 (`engine_session_denied` /
   `mcp_session_denied`, `Cache-Control: no-store`): the Settings Engine
   Principals fragment (`GET /fragments/settings/engine-principals`, #5882)
   and the Access page's principals list and detail fragments
   (`GET /fragments/access/principals/list` and `/detail`). A sibling, not a
   consumer of this securable: the Access page's role-assignments fragment
   (`GET /fragments/access/roles/assignments`) lists the fleet-wide grant table and
   gates on `AccessReview:Read` through the loud `require_permission` (a refusal
   writes its denial row, unlike the quiet probes above), then reads the session,
   then refuses an engine-classed session with an audited 403 (`rbac.assignments.list`,
   `engine_session_denied`, `Cache-Control: no-store`); it has no MCP-tier arm.
   This is the same move #2324 made cutting `AccessReview` away from
   `AuditLog:*` (see "Periodic access reviews" → "#2225 round 2" below) —
   the same shape of over-broad-securable defect, closed the same way.
   Seeded (`RbacStore::seed_defaults()`) to `Administrator` (full CRUD via
   the existing cross-type loop) and `Viewer` (`Read`) — exactly the two
   built-in roles that reached these routes via `Security:Read` before the
   cut, so no built-in role's authority widens or narrows under
   RBAC-enabled enforcement; only the RBAC-off legacy posture changes (see
   below).
2. **The topology floor itself**: `{AccessReview:Read, UserManagement:Read,
   EnginePrincipal:Read}` — plus, as of #4028, `{TlsConfig:Read,
   PluginSigning:Read, ServerConfig:Read, AnalyticsConfig:Read}` (see
   "Settings read-twins" below), as of #4031, `{Enrollment:Read,
   OidcConfig:Read}`, as of Wave 7 PR7.2, `{Forensics:Read}`, and as of
   #5771, `{AuditLog:Read}` (see "The audit trail" below) — require the
   `admin` session role regardless of the RBAC on/off toggle, via
   `authz_topology_floor.hpp`'s `topology_floor_applies()`. The groups are
   different categories that happen to share this one mechanism: the
   original three are authorization-topology reads (the RBAC role graph, the engine-principal
   grant graph, the access-review export) that intentionally stay reachable
   by an admin-owned session on ANY transport, MCP tokens included, per the
   legacy-role-fallback note below; the #4028 four and #4031 two are
   server-administration reads that #520 additionally excludes from every
   MCP tier outright (`mcp_policy.hpp`'s `tier_allows()`), so an admin-owned
   MCP token cannot reach them even though it would otherwise satisfy this
   same floor check. `AuditLog:Read` is a further class — evidence-grade
   data, neither topology nor a gate migration — and, like the original three
   and unlike the #4028/#4031 reads, is NOT excluded from MCP tiers: an
   admin-owned MCP token still reads it through `query_audit_log` where its
   tier already allowed that. (`Directory` deliberately has no floor entry, since it
   was never `admin_fn_`-gated to begin with — `list_directory_users` and
   most of `get_directory_status`'s payload stay reachable at Viewer role
   and readonly MCP tier. **One field is the exception:**
   `groups[].mapped_role` on `get_directory_status` — the AD-group ->
   Yuzu-role authorization map, the same data class as the floored
   `OidcConfig` `admin_group` field (colleague review on #4176 caught this
   inconsistency: `mapped_role` was newly MCP-reachable at readonly tier and
   newly Viewer-reachable under RBAC-on with no floor treatment at all,
   despite the sibling `OidcConfig` field being floored in this same PR).
   Flooring all of `Directory:Read` was rejected — it would also demote
   `list_directory_users` (lower-sensitivity PII, not authorization
   topology) to admin-only under RBAC-off. Instead
   `directory_status_json`'s `reveal_mapped_role` parameter redacts just
   that field to the empty string for a non-admin caller, checked via the
   same `auth::effective_role(session) == auth::Role::admin` test the
   topology floor itself uses — REST v1, the legacy route, and the MCP tool
   all compute it independently at their own call site, since the floor
   mechanism only gates whole-route `(securable, operation)` pairs, not
   individual response fields.) It is consulted **only**
   inside the legacy (RBAC-off) fallback of
   `require_permission`/`require_scoped_permission`
   — never ahead of, or instead of, the live-RBAC branch. That ordering is
   load-bearing, not incidental: #2324 cut the dedicated `AccessReview`
   securable specifically so a non-admin `Reviewer` role could be seeded
   `AccessReview:Read` and reach the export without being `admin`. If the
   floor ran ahead of the live-RBAC branch (or replaced it), it would deny
   that seeded `Reviewer` grant and destroy the entire reason the
   `AccessReview` securable exists. Because the live-RBAC branch in both
   functions always `return`s (true or false) before the legacy branch's
   code is reached, "floor only in the legacy branch" is structural, not a
   convention that could silently drift — there is only one path into the
   floor check.
3. **Observability.** A floored denial gets a distinct audit reason —
   `"topology floor: non-admin role denied <securable>:<operation>"` on the
   `auth.permission_required`/`auth.scoped_permission_required` audit
   actions, `result=denied` — instead of the generic `"non-admin role
   denied ..."` an ordinary legacy write/delete/execute/approve denial
   gets. It is also counted separately in
   `yuzu_auth_topology_floor_denied_total{permission}`, so an operator can
   alert on floored denials specifically rather than parsing audit-log
   text.

**The audit trail (#5771).** `AuditLog:Read` was the one evidence store left
open by default: with RBAC off, any signed-in session read the full trail
through seven surfaces — `GET /api/audit` (which also returns the actor's role
and source IP), `GET /api/v1/audit`, `GET /api/v1/audit/auth-sample`,
`GET /api/v1/engine-principals/audit/no-admin`, MCP `query_audit_log` /
`audit_engine_no_admin`, and the `yuzu://audit/recent` resource. All seven gate
on the same `("AuditLog", "Read")` pair through `require_permission`, so the
single floor entry covers them; there is no per-route change and no second
list. Engine principals and service-scoped tokens were already refused with
RBAC off and are unchanged. With RBAC on nothing changes: every seeded holder
(`Administrator`, `PlatformEngineer`, `Operator`, `ITServiceOwner`, `Viewer`)
and any custom role granted the pair is admitted, and — as before — a holder
reads every row, because the audit surfaces are not yet management-group
confined (ADR-0017 lists them as a later step). Deliberately NOT done here: a
dedicated securable for the sensitive fields (source IP, actor role) so a
`Reviewer`-style role could read audit evidence under RBAC, and field-level
redaction by caller role — both are separate, separately-decidable follow-ons.

**Deliberately NOT floored, on purpose:**

- **`Security:Read`** — considered and excluded because it is too coarse
  for this purpose. It also gates quarantine visibility, CA issued-certs
  (`GET /api/v1/ca/issued` and its `list_issued_certs` MCP twin),
  `/ca/root-csr`, and KEK status — all operational reads, not authorization
  topology. Flooring `Security:Read` wholesale would have swept those four
  in too, denying them to non-admins on RBAC-off installs where they
  currently work. This is exactly why the engine-principal reads were cut
  to their own `EnginePrincipal` securable rather than floored on
  `Security:Read` directly — a floor can only be as narrow as the
  securable it keys on.
- **`ApiToken:Read`** and **`ManagementGroup:Read`** — considered and
  excluded for the same reason: they are operational data, not
  authorization topology.

The floor is **not configurable** — there is no toggle that widens it back
open; a footgun that can re-open a security floor is not a feature. See
`docs/security-reviews/authz-topology-floor-2026-08-05.md` for the full
recorded decision, including why the floor is keyed on `(securable,
operation)` rather than route path (an MCP tool call and an unrelated MCP
tool call share the same `/mcp/v1/` wire path, so a route-keyed floor
cannot distinguish `list_engine_roles` from `list_issued_certs`), and why
`Viewer` keeps `EnginePrincipal:Read` under RBAC-enabled enforcement (a
narrower RBAC-on role model is a separate decision from closing the
RBAC-off gap, not taken here).

**No schema migration.** `seed_defaults()` runs unconditionally on every
`RbacStore` construction and its seed loops are `INSERT OR IGNORE`, so an
existing deployment picks up the `EnginePrincipal` securable and its grants
on the next boot with no migration required — the same mechanism that
introduced `AccessReview` and `SoftwareLicensing`. A migration is needed
only when a change cannot be expressed as an idempotent additive re-seed
(`rbac_store.cpp`'s legacy SQLite v4 migration *deletes* rows, which is why
it needed one — distinct from the PG schema's own migration sequence,
ADR-0041, currently at v3).

### The revocation-source surface: a registered-egress-target floor class and a further administrator-predicate call site (ADR-0070 R1)

`RevocationSource:Read` is floored (`authz_topology_floor.hpp`) under a class the header's inclusion test now names: **the read discloses operator-registered egress targets** (registered CRL URLs, their confirmed address classes and fetch status map internal network topology). It fits none of the earlier classes, and the header says so rather than stretching one. The floor is only the RBAC-off half: the whole surface (`/api/v1/crypto/revocation-sources*` and the six `*_revocation_source*` MCP tools) is **also** gated on the durable-administrator predicate in **both** RBAC states, through `revocation_source_admin_gate.hpp`'s `decide_admin`, which composes `is_rbac_administrator` (`RbacAdminSurface::kRest` for the REST routes, `kMcp` for the tools) and, for a write, `RbacStore::check_caller_authorized_under_current_regime`. It adds no rule to the predicate (EXTEND it, never fork it). Consequences, each tested:

- **Not grantable.** `RevocationSource` is seeded to `Administrator` only, but a custom role can still be granted `RevocationSource:Read`/`:Write` under RBAC on; such a holder is refused on every route and tool, because the securable is necessary and never sufficient. The access-review export lists any such grant. The reason the grant is refused: the fetch-status fields would otherwise make the fetcher a blind request-forgery and port-scan oracle for whoever holds it.
- **Service-scoped tokens** are refused by the securable gate (neither pair is in `kServiceScopeGlobalSafe`) and by the predicate; **MCP-tier bearer tokens** are refused on REST by the predicate (`kRest`).
- **`RevocationSource:Write` is a deliberate entry on `mcp::requires_approval`'s supervised list** (`mcp_policy.hpp`): removal, reset and registration are all a `Write`, never a `Delete`, so without the entry a supervised MCP token held by an administrator would change the registry with no ticket. On REST an MCP-tier token is refused outright (the predicate with `kRest` denies any non-empty `mcp_tier`), so the entry gates MCP only.
- The four mutations are `kRequired` rows in `step_up_policy.hpp` (and `pending` on the MCP side with a `kRequired` twin).
### Outbound connections

`OutboundConnection` (`/api/v1/outbound/connections*`, the MCP reads `list_outbound_connections` and `get_outbound_connection`) is seeded to `Administrator` only and may be granted to a custom role; there is no second administrator check. `OutboundConnection:Read` is in the authorization topology floor (the list names egress targets). The nine REST calls (create, replace, delete, pause, resume, and stage, promote, discard and test of a next credential) are `kRequired` step-up rows; an MCP-tier token is refused `403` on them by the route, and MCP has no write tool. API tokens are step-up exempt, as on every step-up route.

### Outbound packs

`OutboundPack` (`/api/v1/outbound/packs*`, the MCP tools `list_outbound_packs` and `get_outbound_pack`) is seeded to `Administrator` only and may be granted to a custom role. `Read` and `Write` are used (`Delete` is held and used by nothing), and `OutboundPack:Read` is in the authorization topology floor: with RBAC off the three reads need an administrator session. The list shows each stored version's digest as stored, the build and time with which this database first recorded it and its definition count, and the get read shows its definitions; REST adds each definition's request path, the version's source reference and the recording account, which MCP leaves out because a person outside this server may have written that text. The exact bytes of a version are served by REST only (`GET /api/v1/outbound/packs/{id}/content`, an attachment), by the same permission. A successful read writes no audit row on REST (as the connection reads) and the usual `mcp.<tool>` row on MCP; a refusal writes the usual `auth.permission_required` row. A service-scoped token is refused. The reads change nothing. The import, `POST /api/v1/outbound/packs`, stores a pack file for good and is the only write; no route removes a pack. It needs: a fresh MFA proof, as the central step-up row labelled `POST /api/v1/outbound/packs` asks (an administrator's own API token passes that step as on every such row, so a program can import; an engine principal is refused there first, and its row is `mfa.step_up.required`, not an `outbound.pack.import` row); a same-site request for a cookie session; a caller that is not a service-scoped token or an MCP-tier token of any tier (the handler refuses each `403` with its own audit reason; MCP has no import tool); `OutboundPack:Write`; and the shared administrator decision that the revocation sources use (`revocation_source::AdminDecision`), which admits an active local or OIDC account that holds `Administrator` directly (an OIDC account only while RBAC is on). That decision is asked after the permission and again after the file's checks, before the `attempted` row and the store step: a demotion that lands after the second read, while the import waits for its turn, a connection or the lock, is not seen. Administrator rights held only through a group or a temporary elevation, a custom role that holds `Write`, a SAML session and, while RBAC is off, an OIDC session are refused. One person is enough, because nothing can use the imported pack. The action `outbound.pack.import` writes an `attempted` row before the store is touched (no row, no write) and then a `success`, `denied` or `failure` row. `denied` is every refusal of the caller's authority or input, the administrator decision's 503 included (an authority that cannot be read is a refused access); `failure` is a fault of this server. A refusal before the `attempted` row writes that row alone, and a refusal by the permission check, the same-site check or the step-up check writes that check's own row. The `attempted` and `success` rows hold the origin text the caller gave (made log-safe) and the pack's name, version and registry version, which the parser restricts, and no other text from the file. The account name of the importer is stored in the pack's row as personal data ([runbook](outbound-runbook.md#erasing-the-name-of-the-account-that-imported-a-pack)).

### Outbound requests

`OutboundRequest` (`/api/v1/outbound/requests*`, the MCP tools `submit_outbound_request`, `submit_outbound_request_batch`, `list_outbound_requests` and `get_outbound_request`) is seeded to `Administrator` only. `Read` is in the authorization topology floor. `OutboundRequest:Read` reads the requests the caller submitted: ownership is the account name stored at submit, and another submitter's id answers as an unknown id (`404` on REST, not found on MCP). `OutboundRequestAll` (only `Read` is used; seeded to `Administrator` only; `Read` is in the topology floor) lets a holder of `OutboundRequest:Read` read every submitter's requests. `OutboundRequestAll:Read` is decided by `resolve_request_read_scope` (`outbound_request_visibility.cpp`), the one function the REST list and get routes and the MCP tools call: an unavailable authorization store or a missing resolver answers `503` (an internal error with `retry_after_ms` on MCP) and no request is read, and a service-scoped token never reads all. Only a definitive refusal (403) reads as own: a second session lookup that cannot confirm the caller (401) is unavailable as well. The check runs the gate's own decision through `probe_permission_for_read_tier`, so it writes no audit row for any credential class; the `OutboundRequest:Read` gate before it writes its denied row as every gate does. The preview (`OutboundRequest:Write`) takes the same scope. With RBAC off, administrators read all. The health read (`GET /api/v1/outbound/connections/health`, `list_outbound_connection_health`) and the Integrations page panel show every submitter's queue counts and held requests, so each needs `OutboundConnection:Read` and `OutboundRequestAll:Read`. The REST submit and the REST batch submit (`POST /api/v1/outbound/requests/batch`) are `kRequired` step-up rows, and the two routes share one gate function, so their checks run in the same order (session, no engine principal, `OutboundRequest:Execute`, no federated principal, same-site, step-up); the MCP submit and the MCP batch submit are `kPendingRuling` rows (data only, not MFA enforcement) and are held for an approval ticket on the supervised tier, whose approver must hold `OutboundRequest:Execute` (`kApproverPermissions` has a row for each tool). The batch tool's handler refuses a call that did not come through the approval gate, which hands it the remaining lifetime of the approval. A supervised tier token on the REST batch route is refused with `403` `approval_required`, as on the single submit. A supervised tier token on the REST submit is refused with `403` `approval_required`; operator and readonly tier tokens are refused by the tier policy. A federated principal (an id containing a colon) cannot submit, on REST or MCP; the sender ends a queued request from one `dead` (`submitter_not_permitted`). At send time, with RBAC enforcement on, the sender asks the same RBAC check whether the stored submitter still holds `OutboundRequest:Execute` (a store error, or a missing grant while the stored RBAC setting read with it is not on, holds the request); with it off, it asks whether the account's stored local role, read with `AuthManager::holds_local_admin_role`, is still admin (a temporary elevation of the submitter's session does not count). For a local user it also checks that the account is active. `OutboundRequest:Write` gates the cancel, resolve and replay routes (`POST /api/v1/outbound/requests/{id}/cancel`, `.../resolve` and `.../replay`, all `kRequired` step-up rows), the preview route (`GET /api/v1/outbound/requests/{id}/preview`, a read with no step-up that needs `Write` because it shows rendered values the read views never show) and the MCP tools `cancel_outbound_request`, `resolve_outbound_request` and `replay_outbound_request` (all `kPendingRuling` rows) and `preview_outbound_request` (step-up exempt, a read), each held for an approval ticket on the supervised tier, whose approver must hold `OutboundRequest:Write`; a supervised or lower tier token on the REST routes is refused with `403`, and a federated principal holding the permission may act. API tokens are step-up exempt and need no approval: protect them like administrator credentials.

## Enforcement-state read (#6033)

`GET /api/v1/rbac/enforcement` and the MCP tool `get_rbac_enforcement` are the machine twins of
the enforcement fragment (`GET /fragments/access/enforcement`). Both call ONE builder,
`read_rbac_enforcement` (`rbac_enforcement_read.hpp`), and return `enabled`, `unconfirmed` and
an advisory `administrator` verdict (`may`, `may_not`, `unconfirmed`); the MCP tool adds
`audit_persisted`.

- **Two groups answering different questions.** `enabled`/`unconfirmed` are the serving replica's
  cached view (`is_rbac_enabled()` and `rbac_enabled_view_degraded()`, read through the two display
  accessors only, never `rbac_enforcement_label()`, which routed clause 4 of the A2/A1 row
  reserves). **Client rule: when `unconfirmed` is true, treat enforcement as ON whatever `enabled`
  says** (a stale off is treated as on; a stale on is on either way). `administrator` is
  `rbac_admin_hint` on the caller's own surface (`kRest` for the route, `kMcp` for the tool; the
  surface has no default, clause 5). The builder calls it once and neither forces nor suppresses
  the result when the view is degraded. The predicate behind it does consult the cached enforcement
  label, but only to choose which durable source answers (Administrator grant rows when enforcement
  is on or unconfirmed, the local account role when it is off); the answer itself is read from those
  rows and then the regime check. So it is not independent of cache state. While the cached value
  is a stale off (`enabled:false` with `unconfirmed:true`), an account with no Administrator grant
  row reads `administrator:"unconfirmed"`, because the predicate cannot tell a missing grant from
  a stale view. While it is a stale on (`enabled:true` with `unconfirmed:true`), the same account
  reads `administrator:"may_not"`, because enforcement is on and a missing grant row is a
  confirmed absence.
  The two uses of "unconfirmed" (the boolean about the view, the value about the verdict) can
  appear in any combination. The hint now has two production callers, the `rbac_admin_hint_fn`
  wiring in `server.cpp` and `read_rbac_enforcement`; the read consumes the answer and changes no
  admission input of either function. The HTML fragment's habit of skipping the hint when the view
  is degraded is a rendering decision and is deliberately not copied.
- **`administrator` defined.** `may` = the RBAC administration routes (role assignment and
  `PUT /rbac/enforcement`) would admit this credential's durable authority now; `may_not` = they
  would refuse it; `unconfirmed` = a required store could not answer, retry. A client treats any
  value it does not recognise as `unconfirmed`. Engine and (on REST) MCP-tier credentials are
  `may_not` from structural checks before any store is read (a service-scoped token never receives
  a verdict: it is refused 403 before any verdict, by the explicit REST deny and the C8 gate on
  MCP). An account whose Administrator authority is not a durable grant on an active local
  account (for example a SAML sign-in, a SCIM-deactivated account, a temporarily elevated
  session, or an Administrator held only through a group) reads `may_not`, because only durable
  user-type grants count with enforcement on, and the local account role with it off (clause 3).
  An OpenID Connect principal reads `may` with enforcement on once it holds a durable
  Administrator grant (the assignment routes accept the `oidc:` id, `rbac_assignable_principal.hpp`)
  and has an active `auth.users` row; a principal id the store cannot hold has no account row
  (`provision_sso_identity` answers `kInvalidPrincipal` and the login proceeds)
  and reads `may_not`, as does a SAML principal (its sign-in row is excluded from the authenticatable-administrator population, see #5182). An OpenID Connect
  administrator's `may` under enforcement on does not mean it can switch enforcement off: disabling is refused at
  the destination check unless the caller is an active local `role=admin` account. A just-revoked Administrator
  reads `may_not` on a fresh read; what can lag on another replica is the cached `enabled` value,
  which only selects which source applies.
- **Advisory, not a promise.** `may` means the RBAC administration routes would admit this
  credential's durable authority now. It is not a go signal for a mutation. It excludes REST MFA step-up, the MCP tier and approval
  ladder (a readonly-tier administrator reads `may` on MCP and `set_rbac_enforcement` still
  refuses it), and the enforcement PUT's destination-regime `409`. On REST an MCP-tier token reads
  `may_not` because the predicate denies it structurally on `kRest`: "this credential cannot
  administer RBAC through REST", not "its owner lacks Administrator". The REST route does not add
  `deny_mcp_token_session` or `deny_engine_session` to a read that discloses nothing about
  anyone else.
- **Gate (owner ruling, ADR-1005 2026-11-03 entry).** The REST route is session-only (`auth_fn`),
  with no `perm_fn`, for parity with its fragment and `GET /api/v1/me`: a
  `perm_fn(Infrastructure, Read)` gate would make the machine twin stricter than the fragment
  and invent an authority the route does not have. It is therefore not RBAC-gated, the same
  class as `GET /api/v1/me` and `POST /api/v1/rbac/check`, and is recorded as one
  `GATE_PARITY_NO_GATE_ALLOWED` entry. A service-scoped token is refused on both transports
  (REST `deny_fleet_wide_service_scoped` with no permission named, per clause 5 of the
  service-scope row; MCP `ServiceScopeClass` `denied`) and the pair is never added to
  `kServiceScopeGlobalSafe`. Nothing about other principals is returned, so the topology floor
  (`kTopologyFloor`) is not engaged.
- **Audit.** Every successful read writes `rbac.enforcement.read` with a server-derived detail
  (`enabled=...; unconfirmed=...; administrator=...`) and nothing taken from the session. REST
  fails closed (`503` plus `Sec-Audit-Failed`, body never sent); MCP also writes the generic
  `mcp.get_rbac_enforcement` row, attempts both independently and reports
  `audit_persisted:false` if either drops. An empty audit callback is audit-off and the read
  succeeds, so "every read is audited" holds for a deployment with a wired sink. The null or
  closed RBAC store `503` and a bare `401` write no row (matching the PUT and the fragment). A REST service-scoped refusal does write a `denied` row. The fragment and `GET /api/v1/me` read the same state unaudited.
- **Residual: a cached view.** A replica that never observed an enable can read
  `enabled:false, unconfirmed:false` while another replica enforces, bounded by the stale-serve
  window (#2703). The access-review export's `rbac_enforcement` label is the stronger read.

## Periodic access reviews (SOC 2 CC6.2)

Grant export, listing role grants held fleet-wide and on a management group, plus a durable
attestation-campaign lifecycle (`open` freezes the complete grant population as `pending` rows, a reviewer records `attested` or `flagged_revoke` per grant, `close` ends the
campaign) across all three RBAC principal types (user, group, engine). Routes: `/api/v1/access-reviews*` and
the MCP twins `export_access_review`, `open_access_review`, `record_attestation`, `get_access_review`,
`list_access_reviews`, `close_access_review`. The routed-concern row in
`.claude/routed-concerns-access-control.md` carries the five catastrophic-if-violated clauses in short form;
this section holds them in full, with the reasoning the row no longer carries. Per-surface reference:
`docs/user-manual/rest-api.md` "Access Reviews", `docs/user-manual/mcp.md`; the original decision record is
`docs/security-reviews/access-reviews-2026-07-21.md`.

**#2225 round 2: the gate is the dedicated `AccessReview` securable, never `AuditLog:*`.** The gate is global
and deliberately not `authorize_list_read` (clause 1 below). Its first implementation reused
`AuditLog:Read`/`AuditLog:Attest`, assuming those were effectively `Reviewer`-only. They are not:
`AuditLog:Read` is also seeded to `Operator` and `PlatformEngineer` for unrelated audit-log reads, and
neither role holds `UserManagement:Read` (the permission gating `GET /api/v1/rbac/roles`) or
`EnginePrincipal:Read` (gating the engine-principal grant reads, which moved off `Security:Read` in #2376).
Under the first gate those two roles could still pull the whole grant population through the export, a wider
disclosure than the routes they are deliberately refused. The fix cut a dedicated securable, `AccessReview`,
with two operations: `Read` (export, get, list) and `Attest` (open, attest, close). It is seeded only to
`Administrator` and the `Reviewer` role (`AccessReview:Read` plus `AccessReview:Attest`, nothing else), and
`AuditLog:Read` alone no longer reaches any access-review route. Do not revert to `AuditLog:*`. Under RBAC
off, `AccessReview:Read` is floored to the `admin` session role by the topology floor (see "The authorization
topology floor" above); `AccessReview:Attest` is admin-only through the legacy rule, not through the floor.

**The five clauses.**

1. **Global gate, not `authorize_list_read` (#2225).** The export has no boundary to FILTER by: a
   group-scoped grant has a management-group DIMENSION and is listed with it (`scope`, `scope_group_id`,
   `scope_group_name`), never filtered by it, and a confinement-filtered slice would be worthless as CC6.2
   evidence: an auditor needs the complete grant population every time. The dedicated-securable gate is the stronger
   least-privilege posture, because a read-only reviewer can be appointed without `Administrator`.
2. **Flag is not revoke.** `decision: "flagged_revoke"` records evidence only. It is never wired to an RBAC
   or `EnginePrincipalStore` mutation; acting on a flag stays a separate, explicit, separately gated operator
   action.
3. **Grant-table-driven completeness (UP-1), never a roster walk.** `build_access_review` reads BOTH grant
   tables, `rbac_store.principal_roles` (fleet-wide) and `management_group_store.management_group_roles`
   (management-group scope, with the group's name), through `AccessReviewGrantOwner::read_all_checked()`: one
   statement, one snapshot. A grant belonging to a principal outside every roster (a deleted user, a stale IdP
   row, an orphan SSO principal) is surfaced as `source="orphan"` and never silently omitted. A null owner, a
   pool-acquire timeout, a failed query or a management-group role row with an empty group id is an error, never a fleet-only or partial list. The one-snapshot
   guarantee covers the grant spine only: the role-permission memo and the roster reads are separate
   statements, so a roster read a moment older changes a row's display metadata, never whether a grant appears.
4. **Deliberate no-prune.** A closed campaign is the compliance evidence and persists indefinitely. No retention
   pass is adopted; the disposition is recorded in `docs/clock-guarded-retention.md`, and any retention policy is
   a separate, explicit, separately reviewed decision. The per-grant decision history
   (`access_review_attestation_history`) is append-only against the application path by a database guard, with
   the limits stated under "The decision history" below. It is not owner-proof. Nothing prunes it, so growth is
   bounded only by the per-grant limit of 100 decisions; avoid scripted re-attest loops. Personal-data
   redaction has no application path: it is a database-administrator procedure that must cover the state row's
   latest reviewer and justification, the history rows, the subject id (part of a primary key and of a
   restricted foreign key, so redacting key columns is not feasible without rewriting keys and the frozen
   snapshot), the frozen `grant_snapshot` of each grant (it holds `display_name` and `owner_or_email`, an
   email address for a user; the state row's guard trigger pins it as immutable, so redacting it needs that
   trigger disabled too), the campaign's `title` (free text), `created_by` and `closed_by`, and the audit rows
   (kept for the audit retention period); "re-verify" means checking that the guard triggers are enabled again and that the consistency
   trigger holds. The procedure has not been exercised (SOC 2 data-inventory row in
   `docs/enterprise-readiness-soc2-first-customer.md`).
5. **The reviewer must differ from the subject of the grant (#4752).** The rules, the window and the residuals
   are under "Separation of duties" below. Every decision is appended with the value it replaced, never
   overwritten, per grant, where a grant is the five-part key `(campaign_id, principal_type, principal_id,
   role_name, scope_group_id)`; REST and MCP share one refusal helper, `server/core/src/access_review_attest_gate.hpp`.
   Extend that header; do not write a second per-surface copy.

**Scope of the population (#6969).** The export has one row per `(principal_type, principal_id, scope)`, ordered
by principal and then scope with the fleet-wide row first. A role granted on a management group is a grant at
that group's scope, so a principal whose only grant is a group role appears. `effective_permission_count` is per
row: the distinct allow permissions of THAT row's roles. A group row's permissions apply to that group's devices
and to its descendant groups' devices, except for a built-in role other than `Operator` or `Viewer`, which confers nothing on a group and is not counted (#7858);
the export is assignment evidence, not a historical device-reach record
(it freezes neither the hierarchy nor the membership). An IdP or RBAC group that holds a grant appears as ONE
row; its members are not listed, so access reached through membership of such a group is not on the member's
own row. A group's id is not a permanent group incarnation: an id can be reused after the group is deleted and
created again, so a frozen group grant is identified by its id AND the name frozen in `grant_snapshot` at open
AND the campaign's open time; nothing dereferences the live group after open. A group role row with no group
row (the foreign key forbids it) is kept with an empty name. `GET /api/v1/rbac/roles/assignments` and the MCP
`list_rbac_role_assignments` read `rbac_store.principal_roles` only and stay fleet-wide.

**Separation of duties.** `evaluate_attestation_sod` runs as the last call before the store, after the
permission, session, engine-session and (REST) browser-write checks, on both surfaces. By `principal_type`:

- `user`: the reviewer is the subject when `session->username == principal_id`, compared byte-exact (the same
  comparison `ApprovalManager::same_human_root` makes). This rule is decided in C++ from the arguments, before
  any lease is taken: in the gate, and again in the store (a `forbidden:` result), so it holds even for a caller
  that skips the gate, and it is answered before `not_found`. The UPDATE predicate and the history `CHECK` are
  backstops. A self-subject attempt against a closed campaign is therefore refused with 403, not 404.
- `engine`: refused when the reviewer owns the engine principal now, or owned it when the campaign opened (`owner_username`), revoked engines included.
  The rule has two parts. The route layer reads the LIVE owner before the write (the window below applies to
  it). The store then also refuses, inside the locked attest transaction, a reviewer who equals the owner frozen
  into the grant at campaign open (`grant_snapshot` `owner_or_email`; `kStoreForbiddenEngineOwner`), answered
  with the same 403 body, the audit reason `sod_engine_owner` and the metric reason `engine_owner` (these cover both the live-owner and the frozen-owner refusal and cannot tell them apart). So a FORMER
  owner stays refused after an ownership transfer (refused when the reviewer was the owner at open OR is the
  owner now). The way out is to ask another reviewer to record the decision, or to open a new campaign, which freezes the current owner as the grant's owner. An engine id with no row (an orphan grant), or a snapshot that is empty or cannot be parsed, has
  no owner to compare against and is admitted.
- `group`: refused when the reviewer is a member of the group. A group with no row, or one the reviewer is not
  in, is admitted. Membership is read with `RbacStore::user_rbac_group_names_checked` from Yuzu's stored
  membership, which also holds memberships reconciled from an identity provider at login
  (`reconcile_idp_memberships`); see "How fresh the engine and group reads are" below.

The group rule and the live-owner part of the engine rule are a pre-read through the owning stores (the frozen
owner comparison is inside the store transaction and reads no other store). A lookup that cannot be answered fails
CLOSED: REST answers 503 with `retry_after_ms`, MCP answers `kInternalError` with
`mcp::kMcpStoreFaultRetryMs`, the audit row is `failure`, and nothing is written. It is never read as "not the
owner" or "not a member". `get_group_members` is deliberately not used for this: it collapses a read failure
into an empty list.

The refusal is a 403 whose body names no `permission`: the caller already holds `AccessReview:Attest`, so
naming it would claim a self-remediation grant that cannot help (clause 5 of the service-scope confinement
row). The message is self-contained, because the browser renders only `error.message`. Both outcomes write one
audit shape (see `docs/user-manual/audit-log.md`) and a refusal moves
`yuzu_access_review_attestation_refused_total{surface,reason}`.

Who reaches the gate: under RBAC on, `Administrator` and `Reviewer` both do, and the rule applies to both.
Under RBAC off only administrators do, and the rule still applies: an administrator attesting their own
`Administrator` grant is refused. Service-scoped tokens are refused earlier (the empty `kServiceScopeGlobalSafe`
allow-list) and the MCP tier check precedes the gate. Engine principal sessions are refused before the gate.

**The window (stated as a limit, not a guarantee).** The group-member rule, and an engine ownership acquired
after the campaign opened, are decided by a read BEFORE the store's write transaction, not inside it. ADR-0012 s2(c) forbids a store method from calling
another store, or re-entering the pool, while it holds a lease, so the attest transaction does not consult the
engine or RBAC store. ADR-0012 s2(c) itself sends cross-store work to s3, a dedicated query owner that takes one
lease and issues schema-qualified SQL across the schemas; the project chose the pre-read with a documented window
instead of building one. The window runs from that read to the commit: a pool acquire of up to the store's 4 s
write budget (spent before any lease exists), then, on the leased connection, row-lock waits and the
statements themselves. The store sets `SET LOCAL lock_timeout = '3s'` as the first statement of the attest
transaction, so the bound does not depend on the DSN (it replaces a stricter DSN value). It applies to each
lock wait separately: the pre-read is one statement (`FOR UPDATE OF a FOR SHARE OF c`) that can wait up to
3 s on the grant row and then up to 3 s on the campaign row (the second wait only behind a queued close), so
lock waits can total about 6 s plus statement time while holding the connection, and the worst-case caller
latency is about 4 s + 6 s.
It is normally milliseconds but is not a bound the code promises. A membership change, or an engine ownership
the reviewer acquired, that lands inside it is not seen, and there is no re-read after the commit. The frozen engine
owner (checked inside the transaction) has no window; only an ownership the reviewer acquired after the campaign
opened AND after the route layer's read is not seen, until the next read. The user rule also has no window. Revisit under the four-eyes primitive work (epic #6060).

**How fresh the engine and group reads are.** This is separate from the window above. Both pre-reads see the
state at the moment of the attest, not at the moment the campaign opened: a member who left a group before
attesting is admitted, and a reviewer who owns the engine principal now is refused even if they did not own it
at open. An owner who transferred the engine away is still refused, by the frozen owner comparison in the
store. The way out is to ask another reviewer to record the decision, or to open a new campaign, which freezes the current owner as the grant's owner. The current owner is a live read (`EnginePrincipalStore::get` selects the current row). Group membership is read from Yuzu's stored membership
(`rbac_store.group_members`), which an identity provider updates only when that member signs in (the Entra and
SAML login paths call `reconcile_idp_memberships`). A change at the identity provider is not seen by the group
rule until that member next signs in interactively (a long-lived API or MCP token can outlast it), and a sign-in whose token skips the
membership refresh (for example an Entra groups-overage token) does not refresh it. For identity-provider-
governed groups the rule is therefore not a current-membership check. The compensating step is a review of
those groups at the identity provider at campaign close.

**Recorded acceptance (owner, 2026-11-07).** Accepted by Dave Rae (project owner), questions-window ruling 2026-11-07, for the release
carrying #4752. (1) The group-member check, and an engine ownership acquired after the campaign opened, are
decided from a read made before the attest transaction; a membership or ownership change committed between that
read and the attest COMMIT is not seen. Normally milliseconds; worst case about 4 s acquire plus up to 6 s of
lock waits plus statement time; no bound is promised. (2) "Member" means a row in `rbac_store.group_members`.
For identity-provider groups (entra, saml) that row is written only when the member signs in interactively;
token sessions and groups-overage tokens do not refresh it. Precision notes (drafted by the session, from the code): membership held only at the provider or in the
SCIM store is not consulted and bears no Yuzu role grant. This is not a current-membership check. Not covered by
this acceptance: the user rule and the frozen engine owner (no window), in-flight reviewer revocation, anything
after COMMIT. Compensating control: review of provider-governed groups at the provider at campaign close,
procedural, not enforced by Yuzu. Precision notes (drafted by the session, from the code): the evidence of independence is the set-and-proceed `sod=pass` audit row only.

**Evidence of independence for engine and group grants.** For these two types the history row does not record
the ownership or membership basis. Independence is evidenced by the `sod=pass` audit row, which is written
set-and-proceed and kept for the audit retention period, so export audit rows to the evidence store within
that period. If that row was not persisted (`audit_persisted:false` on MCP, `Sec-Audit-Failed` on REST), an
assessor should treat that grant's independence as unevidenced. Recording the basis in the history row is
tracked under #6060.

**Two identities of one person.** `Session::username` is the stable principal (a local name, `oidc:<iss>#<sub>`
or `saml:...`; a token session carries its owner's). A person who holds a local account and an SSO identity, or
two SSO identities, counts as two reviewers. This is the maintainer-accepted exception recorded in
`docs/enterprise-readiness-soc2-first-customer.md` (the addendum "approver assurance for approve and reject",
residual risk (e)); it is not a guarantee across identities.

**It needs at least two people able to attest.** A sole Administrator (RBAC off, the default, admits only
administrators) cannot decide that administrator's own grants. They stay `pending` until someone closes the
campaign, and `close` has no separation of duties, so the campaign closes with unreviewed rows. Assign
`Reviewer` to a second person.

**It is not four-eyes.** Nothing stops two colluding reviewers deciding each other's grants. Four-eyes on
distinct human roots is a separate control (ADR-0033 section 7 reserves human-root resolution for it); this
rule compares usernames only, the same limit ADR-1005's 2026-10-19 addendum records for approvals. No separate
acceptance of that limit is recorded for access reviews.

**Open and close have no separation of duties.** The holder of `AccessReview:Attest` who is the subject of a
grant can still open or close a campaign.

**The completeness test an auditor should use.** A campaign is complete only when it is closed AND `GET /api/v1/access-reviews/{id}` (MCP `get_access_review`) shows `pending_count` 0; a campaign closed with `pending_count` above 0 is recorded as incomplete evidence, and the campaign list (metadata only) cannot show which of the two a campaign is.

**"Reviewer" is an account, not proof of a person.** Engine principal sessions are refused (REST and MCP), as
are service-scoped tokens (403) and the MCP read-only and operator tiers. An API-token caller acts as its owning
user, so an API-token caller and a supervised-tier MCP token can still record a decision. The three write routes
(open, attest, close) are step-up exempt (`kEvidenceCapture` in `step_up_policy.hpp`), so no fresh MFA proof is
required; that exemption covers the REST and dashboard path only, because MCP is not step-up gated at all and
token principals do not take the MFA path. The history row stores only `reviewer`. On the audit side, `principal_class` is a persisted column stamped only by how the credential was presented (an `Authorization` or `X-Yuzu-Token` header gives `agent`, a `yuzu_session` cookie gives `human`), so an API-token caller and an MCP-token caller cannot be told apart on the `access_review.attested` row, and there is no auth-source field. `AuditEvent::mcp_tool` is never persisted: on MCP the tool name is on the separate companion row `mcp.record_attestation` (`target_type=mcp_tool`). The domain row is set-and-proceed, so it can be absent (`Sec-Audit-Failed` on REST, `audit_persisted:false` on MCP). Audit rows are kept for the audit retention period (365 days by default). Do not describe a decision
as signed by a human.

**Revocation and timing limits.** A reviewer whose authority is revoked while their attest is in flight can
still commit it (the same window as the engine and group reads above, and the documented revocation latency).
`created_at_ms`, `decided_at_ms` and `closed_at_ms` are authored by the database clock (the write transaction's `now()`, in epoch milliseconds), not by each replica's system clock. A decision's stamp is the transaction START time, so it can precede the COMMIT by the lock wait, and the history entry and the state row carry the identical value. `decision_seq` is the ordering authority for the decisions on one grant: a decision queued behind a lock can carry an earlier stamp than the one it follows. A decision stamp later than the campaign's `closed_at_ms` is not a post-close decision: both stamps are the transaction START time, so an attest that begins after a close has begun can take its `FOR SHARE` lock on the campaign row and commit first while the close waits, and that decision then carries a `decided_at_ms` later than `closed_at_ms`. `decision_seq` and commit order, not the stamps, order decisions against each other and against the close. This holds for rows written by this build; rows imported or restored from an earlier build, and legacy rows that predate the history table, keep the replica-clock stamps they were written with. Audit rows are still stamped from the server replica's own system clock (epoch seconds), so comparing a `decided_at_ms` with the audit row's timestamp can differ by the clock skew between the application host and the PostgreSQL host. On an RBAC-off install a sole Administrator
cannot decide their own user grant or a group they belong to, so the campaign can only close with those
grants `pending`.

**The decision history.** The current-state row in `access_review_attestation` is keyed by the five-part grant
identity `(campaign_id, principal_type, principal_id, role_name, scope_group_id)` (schema v4 added
`scope_group_id TEXT NOT NULL DEFAULT ''` to both tables; `''` is fleet-wide, and a
management-group grant carries its group id) and
holds the latest decision plus `decision_seq` (0 while pending). The table
`access_review_attestation_history` holds one row per recorded decision, keyed by the same five parts and
`seq`, with the decision it replaced (`previous_decision`; `pending` for the first). Ordering is by `seq`, never by time.
The store writes the history row in the same transaction as the state change; the database only guards:

- a trigger on the state table refuses an insert that is not `pending` at seq 0, any delete, and any update
  that is not exactly one appended, matching history row with `decision_seq` advanced by one;
- a trigger on the history table refuses every update and delete;
- a deferred constraint trigger refuses a commit in which a history row was written without the state
  advancing to match;
- both foreign keys are `ON DELETE RESTRICT`, and a `CHECK` on the history table refuses a `user` decision
  whose reviewer is the subject.

A bare UPDATE from an earlier binary against a migrated schema fails (SQLSTATE class 23) and does not bypass
the reviewer rule; the deployment contract excludes earlier binaries, so this is a backstop, not a supported
configuration. That is the claim, and its limits are part of it: append-only against the application path and
ordinary SQL. It is NOT held against the application credential: the migration runner creates the schema under that
role, so the owner can disable a trigger, drop a trigger, replace the guard function, forge a matching history row,
truncate or drop the table. On these tables, which have foreign keys (whose system triggers a non-superuser cannot
disable), `ALTER TABLE ... DISABLE TRIGGER ALL` is refused to a non-superuser while `DISABLE TRIGGER USER`
succeeds, after which updates and deletes go through; `DROP TABLE` also succeeds. This is stated as a limit of the
claim, not as a procedure. A role granted TRUNCATE can truncate, and a database administrator can do anything. A
data-only restore into a migrated schema is refused by the guard; restore schema and data together. A future
migration that touches attestation rows must run `DISABLE TRIGGER USER` on the table inside its own transaction.
The guard triggers protect the frozen grants, the decisions and the history. The campaign row (`status`,
`closed_at_ms`, `closed_by`, `title`) is protected by the application only, which refuses further decisions on a
closed campaign, so a database credential holder can reopen one.

**Evidence outside these tables, and detection.** The audit rows are evidence independent of THESE tables, not of the
database credential: the audit store is in the same database and has no guard triggers (`audit_store.cpp` defines
none), so a holder of the application or owner credential can edit audit rows as well. They are independent of that
credential only to the extent audit rows are exported off the database (the audit export, or a log shipper). For a
recorded decision the audit trail holds the `access_review.attested` / `access_review.flagged` row: the actor, the
campaign, the grant, the decision, the previous decision and `seq` (and `sod=pass`); the justification text is not in
it. Retention differs between the two records: a closed campaign and its history persist indefinitely, while audit
rows are kept for the audit retention period (365 days by default), so after that period the campaign tables are
the only on-database record of a decision unless the audit rows were exported. Nothing in Yuzu records a `DISABLE
TRIGGER` or a `TRUNCATE`. Detection is outside the product: database statement logging (`pgaudit` classes `ddl` and `write`, or
`log_statement = mod`; `log_statement = ddl` and the `ddl` class alone do not log a `TRUNCATE` or the INSERT of a forged
history row), and reconciling each grant's `decision_seq` against its history row count and against the `seq` values in
the audit rows. The reconciliation is the check that does not depend on database logging having been enabled, but it compares only
counts and `seq` values: it cannot see an in-place edit of a history row's decision, reviewer or justification, or a
forged matching row, and its audit half needs audit rows that are still within retention or were exported. The queries
are under "Obtaining the full justification of a superseded decision" below. The authorised data-redaction procedure
(see the erasure statement under "Deliberate no-prune" above) also disables the triggers, and Yuzu does not audit it.

**Obtaining the full justification of a superseded decision.** The API and the Access page return a 64-character
preview of a superseded entry, never the full record. The full text is in the table
`access_review_store.access_review_attestation_history` (schema-qualified), one row per decision, with the key columns
`campaign_id`, `principal_type`, `principal_id`, `role_name`, `scope_group_id` and `seq`, and the columns `decision`,
`previous_decision`, `reviewer`, `justification` and `decided_at_ms`. For one grant, in decision order:

```sql
SELECT seq, decision, previous_decision, reviewer, decided_at_ms, justification
  FROM access_review_store.access_review_attestation_history
 WHERE campaign_id = '<campaign id>' AND principal_type = 'user'
   AND principal_id = '<principal id>' AND role_name = '<role name>'
   AND scope_group_id = ''
 ORDER BY seq;
```

To reconcile a campaign, list every grant whose `decision_seq` does not equal its number of history rows (or whose
highest `seq` is not its `decision_seq`); an empty result is the expected answer:

```sql
SELECT a.principal_type, a.principal_id, a.role_name, a.scope_group_id, a.decision_seq,
       count(h.seq) AS history_rows, coalesce(max(h.seq), 0) AS highest_seq
  FROM access_review_store.access_review_attestation a
  LEFT JOIN access_review_store.access_review_attestation_history h
    ON h.campaign_id = a.campaign_id AND h.principal_type = a.principal_type
   AND h.principal_id = a.principal_id AND h.role_name = a.role_name
   AND h.scope_group_id = a.scope_group_id
 WHERE a.campaign_id = '<campaign id>'
 GROUP BY a.principal_type, a.principal_id, a.role_name, a.scope_group_id, a.decision_seq
HAVING count(h.seq) <> a.decision_seq OR coalesce(max(h.seq), 0) <> a.decision_seq;
```

The audit side of the comparison is the `access_review.attested` and `access_review.flagged` rows, read with
`GET /api/v1/audit` (`AuditLog:Read`) once per verb: `action=access_review.attested`, then
`action=access_review.flagged`, each with `target_type=AccessReview` and `target_id=<campaign id>` (a result of up to
1000 rows per request; page with `offset` or narrow with `since`/`until`). The `detail` of a success row carries
`seq=<n>` and the grant, so a grant's `seq` values can be matched against its history rows; rows written before the
build that introduced the history carry the earlier `target_id` shape and are not matched by that filter. Both
queries were run for syntax and result, in their earlier form without `scope_group_id`, against a throwaway PostgreSQL 18
database built from the schema DDL of migrations v1 to v3 (they returned the expected rows, and the reconciliation
returned the grant after a history row was deleted with the guard trigger disabled). The forms shown here name
`scope_group_id`, which exists only from schema v4 (migrations v1 to v4); that is the only difference, and this page does
not claim a run of the scope-aware forms. Neither form was run against a populated production database. Three caveats.
This read is outside the product, and Yuzu does not audit it. It needs a database credential, the same trust class that
could edit these rows, so it shows what the tables hold, not that they were never altered; the audit rows exported off
the database and the reconciliation are the independent comparison. And the API and the Access page do not return the
full text of a superseded decision at all: only this database read does.

**Scope.** An attestation request must name the scope of the grant: `scope` is `fleet` or `management_group`, and
`scope_group_id` is `""` (or absent) for `fleet` and a nonempty string of at most 256 bytes without a NUL byte
(the management-group id limit) for `management_group`. A missing, mistyped or contradictory scope is a `400` / invalid-params before the gate. A campaign
freezes fleet-wide and management-group grants, so send `scope` and `scope_group_id` exactly as the attestation row shows them.

**Bounds.** `principal_type`, `principal_id` and `role_name` are 1 to 1024 bytes without a NUL byte (the
longest ids the identity stores produce are about 520 bytes: `oidc:<iss>#<sub>` with each part capped at 255,
and an IdP group `<source>:<external_id>` with an external id of up to 512) and
`justification` is at most 4096 bytes and, when present, a string (any other type is refused with `400` /
invalid-params and no audit row, because an entry cannot be corrected once recorded; `null` counts as absent). A
campaign `title` is at most 256 bytes without a NUL byte (a longer or NUL-bearing one is refused in the handler with
`400` / invalid-params and no audit row, with the store checking again as a backstop). The REST and MCP handlers
enforce the grant-field limit before the gate (a `400` / invalid-params with the message `principal_type, principal_id and role_name must be 1-1024 bytes
without NUL`, no audit row, and the same for all three grant types because it is decided before any lookup),
and the store checks it again as a backstop; the schema `maxLength` values are discovery metadata only. A grant
keeps at most 100 decisions: the 101st is refused inside the transaction with `400` / invalid-params and the
message `this grant already has the maximum number of recorded decisions (100) in this campaign; no further
decision can be recorded on it. To review it again, open a new campaign (closing this one is a separate choice: it leaves every undecided grant pending). If an earlier attempt
may have been recorded, read the campaign first` (the store returns it with a `bad_request: ` classification
prefix that the handlers strip, so it is not on the wire), nothing is written, and a `failure` audit row is
written. The 100th decision is final: the grant takes no further decision in that campaign, the history and
the audit rows identify who wrote the entries, and the remedy is to open a new campaign, which re-freezes the whole population as pending (closing the old one is a
separate choice that leaves every undecided grant pending). A history read returns at most the latest
100 entries of a grant; `decision_seq` stays the total, so `decision_seq` greater than the number of entries
means earlier ones are not shown. That bound holds for rows written through the application path; rows added by
other means (owner-level SQL with the guard triggers disabled, for example a forged pending state row with more than
100 history rows) are outside the guarantee and are returned as they stand. The entry count alone does not bound the
response of a campaign with many grants (100 entries of 4096 bytes each, per grant), so every entry except the
grant's latest also returns at most its first 64 characters of justification, cut in SQL (`left()` counts
characters, so on a UTF8 database a multibyte sequence is never split; see "Database encoding" below) and flagged by
`justification_truncated`; the latest entry is whole and equals the state row. The full text of a superseded entry
stays in the database and is not returned, so an export of it is a database read of
`access_review_attestation_history` (see "Obtaining the full justification of a superseded decision" above). A grant
adds at most 99 entries of 64 characters plus one whole entry to a response, and the latest text appears twice (once
in the grant's own `justification`, which is the state-row copy, and once as the latest `history` entry). The
response therefore grows linearly with the number of frozen grants: the per-grant ceiling is a bound on one grant, not
on the response, because there is no cap on the factor. There is no per-campaign budget and the number of frozen grants
is not capped (a recorded residual, accepted by the project owner on 2026-11-04 at the measured figures).

*Measured response sizes.* On 2026-11-04, on Linux (glibc), with a FRESH server process for each case (baseline
server peak RSS about 104 to 105 MB), one `GET /api/v1/access-reviews/{id}` against a campaign of 1000 frozen grants with 100
decisions each (built by inserting rows directly into a throwaway database, not by 100,000 attest calls), with the
64-character preview: 4096-character ASCII text gave a 32.3 MB response and a server peak (`VmHWM`) of about 331 MB;
1024 four-byte (emoji) characters gave 51.3 MB and about 464 MB; 4096 control characters, each of which JSON escapes
to six bytes, gave 105.0 MB and about 779 MB. 200 grants of ASCII text gave 6.47 MB and about 154 MB. For comparison,
the same measurement with the former 512-character preview gave 76.7 MB and about 716 MB (ASCII) and 371.1 MB and
about 2.4 GB (control characters). For the three 1000-grant cases the server peak was about 7 to 10 times the response,
baseline included (10.2 times for ASCII, 9.0 for emoji, 7.4 for control characters); the 200-grant case, which is mostly baseline, was about 24 times. The
ratio depends on the allocator. (A response is in units of 10^6 bytes and a peak is `VmHWM` divided by 1024, so the
ratios are approximate.) The 64-character cases were run three times each, in fresh processes, and their peaks agreed
within about 1 percent; the 512-character comparison is one run per case. These are measurements on one host, not a
guarantee.
Reviewer ids of about 520 bytes would add about 50 MB (100,000 history entries of about 520 bytes each; an estimate,
not measured, because the measured campaigns used short reviewer names).

The response is built whole in memory: the REST handler holds the store result, the view structures, the JSON
builders and the serialised body at once, and there is no per-campaign budget, no cap on the frozen grant count and
no concurrency limit on the route itself, so each request in flight holds its own copies. The grant's top-level
`justification` repeats its latest history entry, so the latest entry's text is in the response twice. The MCP twin
puts its payload in the tool result twice (the `content` text and `structuredContent`), so its response is larger than
the REST body: measured at 2.04 to 2.16 times its bytes, and at about 1.3 to 1.5 times its peak memory for 1000
grants with 100 decisions each (about 453 MB against 323 MB for the 32 MB ASCII case, 1.09 GB against 0.75 GB for the
105 MB control-character case; at 200 grants the ratio is about 1.14 because the baseline dominates; the growth above
the baseline is about 1.4 to 1.6 times the REST growth, the figure to scale by when sizing for concurrent requests). These were
fresh processes on one host, three runs for each MCP figure and one run for each REST figure in the comparison, on the
`VmHWM` divided by 1024 convention above; the three-run REST figures above agree with those single runs within about 3
percent at 1000 grants (about 7 percent at 200 grants, where the baseline is most of the peak). The Access page's campaign fragment, measured the same way, peaks at about 195 MB for 1000 grants with 100
decisions each (about 255 MB with four-byte characters), and the page renders at most 1000 grants: it shows only the
latest justification whole and 64 characters of each earlier one, so its body is 27 to 46 MB. The browser's own cost
for a document of that size was not measured. No shipped deployment configuration (the `deploy/docker` compose files, the `deploy/systemd` unit, the HA compose file)
sets a memory limit, and the only shipped server-restart alert is `YuzuServerRestartLoop` (more than 3 resets of
`yuzu_server_uptime_seconds` in 3 hours, sustained for 15 minutes, `docs/prometheus/yuzu-alerts.yml`). One out-of-memory
kill is one uptime reset, below that threshold, so that alert will not fire on a single kill. Size the server's memory
for several times the response per concurrent request, set an explicit memory limit above that, and alert on server
memory and restarts yourself. The server already exports its resident memory as `yuzu_server_memory_bytes{type="rss"}`
on `/metrics`; it is a sampled gauge and the measured reads took about 2 to 3 seconds, so a scrape can miss the peak of
one read.

*Scaling (scaled from the 1000-grant measurement, not measured).* The measured net cost (peak minus the baseline) was
about 690 kB per grant for the control-character text and about 233 kB per grant for the ASCII text (about 368 kB for
the four-byte characters); the 200-grant ASCII case gave about 255 kB per grant (251 to 257 over three runs), so the cost is roughly linear in the
number of grants over that range. On that scaling one request alone would reach 1 GiB of server memory at about 1,400
frozen grants of control-character text or about 4,000 of ASCII text, and with several requests in flight the per-request
costs are assumed to add: two concurrent reads at 1000 control-character grants would exceed 1 GiB. The assumption that
concurrent peaks add, and the extrapolation beyond 1000 grants, were not measured. The only limit on how many such
requests run at once is the server's shared HTTP worker pool; the route has no limit of its own, and the pool is not a
memory bound.

The Access page marks a cut entry "(truncated)" and never labels a pair in which either entry was cut as a
re-recording, because a cut text cannot be shown equal to the next one. With a 64-character preview an earlier entry is
cut whenever its justification is longer than 64 characters, so a lost-answer retry that appended an identical decision
is labelled "superseded" rather than "re-recorded" on the Access page for any such justification; compare
`decided_at_ms` and the full text with the database read above. A successful attest answers
`{recorded, decision_seq, previous_decision}`.

**Database encoding.** The truncation counts characters and assumes a UTF8-encoded database. The server neither
checks nor sets the encoding. Measured on 2026-11-04: the image the compose files build from `Dockerfile.postgres`
(`docker-compose.yml`, `docker-compose.full-uat.yml`, `docker-compose.sanitizer-uat.yml`, `docker-compose.viz-uat.yml`;
the reference, reference-gateway and demo compose files and the root `docker-compose.uat.yml` pull the published
`yuzu-postgres` image instead), the `postgres:18.4-bookworm` image that `scripts/ci/ensure-postgres.sh` pins for the
Linux Docker CI leg and the `postgres:18` image the playbook names all create UTF8 databases (`en_US.utf8`), and the HA
entrypoint (`deploy/docker/ha-postgres/patroni-entrypoint.sh`) sets `encoding: UTF8` explicitly.
`install-server-postgres.sh` creates a DATABASE in an existing cluster (`CREATE DATABASE`, which inherits the
encoding of `template1`) and creates no cluster; only `setup-rhel9.sh` runs `initdb` (`postgresql-setup --initdb`),
and it sets no encoding, so that cluster follows the host's locale, and a host in the `C` locale yields `SQL_ASCII`.
To check, run `SHOW server_encoding;` in the Yuzu database: it must answer `UTF8`. A database in another encoding
cannot be converted in place (`ALTER DATABASE` has no encoding option). Back up first, then create a NEW database
under a different name, for example
`CREATE DATABASE yuzu_utf8 OWNER yuzu ENCODING 'UTF8' TEMPLATE template0;` (the same command against the existing
name fails with "already exists"; the command was verified on a `postgres:18` cluster initialised with the `C` locale,
and a cluster whose locale is not compatible with UTF8 may need locale options as well, not tested), move the data
across, and repoint the server's DSN at the new database. A dump taken from a single-byte database can contain bytes
that are not valid UTF8 and may need cleaning before it loads; that step was not verified in detail. On a database
with a single-byte encoding `left()` counts bytes, so a cut can fall inside a multibyte sequence; what that does to
the validity of the JSON response was not verified.

**Grants whose ids are empty or exceed 1024 bytes.** The group role assignment write refuses a
`principal_id` over 1024 bytes on REST, and on MCP a `principal_id` over 256 bytes and an empty or over-long `principal_type`
(on REST an empty `principal_id`, a `principal_type` outside user, group and engine and a `role_name` other than Operator or Viewer are refused earlier), so that route cannot produce one. The other sources (a custom role name, an engine principal id) have no cap of their own but cannot reach the grant table today: no route creates a role, and an engine principal cannot hold a built-in (system) role, so the only role it could hold is a custom one that no route can create. If
a grant held one, opening a campaign is refused with `400` (`bad_request: principal_type, principal_id and
role_name must be 1-1024 bytes without NUL`, followed by the first such grant: its position among the frozen grants, which is not an export row, its fields and scope each cut to
64 bytes, and, when there are several, how many in all) and no campaign is created, because a frozen grant like that could never be attested. The grant is
never dropped or shortened, and the export still lists it, so it can be found there and corrected (a group role is removed with `DELETE /api/v1/management-groups/{id}/roles`, taking the group id from the export's `scope_group_id`; a fleet-wide user grant is removed with the path form of `DELETE /api/v1/rbac/roles/{name}/assignments/{principal_id}`, which carries a plain id (`[A-Za-z0-9._-]`) and applies no length check of its own, only the request-target limit of 8192 bytes).

**Lost COMMIT.** One history event is one committed decision transaction. When the connection drops after
COMMIT was sent, the server cannot tell whether the decision was recorded and answers a write failure (503 on
REST). Before retrying, GET the campaign and compare `decision_seq`. A retry after an unacknowledged commit
appends an identical decision at seq+1; it is kept and visible, not an error, until the grant reaches its
limit of 100 decisions, after which the request is refused (read the campaign first if your earlier attempt
may have been recorded). The first attempt writes a
`result=failure` audit row whose fixed text says the decision store is unavailable or the decision may not have
been committed (`kStoreFailureMessage`), so an auditor sees a failure row next to a committed decision. To tell
whether a decision landed, read the campaign, compare `decision_seq` with the value you last saw and match your
entry on reviewer, justification (an earlier entry shows at most its first 64 characters) and `decided_at_ms`. A
store failure that is not the caller's is answered with that fixed message and `retry_after_ms` 5000 (`503` on REST,
an internal error on MCP), never database text, which goes to the server log. There is no idempotency key yet.
A close has the same ambiguity: if its COMMIT acknowledgement is lost the campaign may already be closed while the
caller sees the 503, and a retry then answers 404 `not_found`, so read the campaign before retrying the close.

**Close starvation.** A queued `close_campaign` does not block a new attestation's lock on the campaign row, so
under a continuous stream of attestations a close can wait up to 3 s (`SET LOCAL lock_timeout = '3s'`, set
inside the close transaction so the bound does not depend on the DSN; a close has one lock wait) and answer
503 (an internal error with `retry_after_ms` 5000 on MCP). The fixed store-failure message belongs to attest
only: a close fault returns the store string unchanged (`close_campaign lock_timeout failed`,
`close_campaign write failed`, or `database unavailable — try again`), and its server log has only the
`AccessReviewStore::close_campaign: failed (campaign=..., sqlstate=...)` line (SQLSTATE 55P03 for the lock
wait). Nothing was committed on that path, so retry the close. An attestation queuing on its grant row is
bounded by the same 3 s per wait (it can wait on the grant row and then on the campaign row). A close whose
COMMIT acknowledgement is lost may leave the campaign closed while the caller sees the 503; a retry then
answers 404 `not_found` (campaign missing or already closed), so read the campaign before retrying.

**Hard cutover.** A database that holds a `user` grant decided by the account it names (an earlier build
allowed it) makes the schema v3 migration fail, the store stay closed at version 2, and the server refuse to
start (`server.cpp` treats a store that did not open as a startup failure) with a message that names the cause.
It refuses again on every boot until the database is replaced. Deploy into a fresh database. Only that one case
is detected: decisions on engine or group grants made by earlier builds are not checked and read as "previous:
not recorded". This is the project's "Deployment contract (hard cutover)" posture, a decision of the project
owner recorded in `docs/user-manual/upgrading.md`; the executable refuses a schema state, it does not verify
where the database came from.

## Render-time permission probes (capability hints)

Seven `AuthRoutes` methods answer a permission question without writing a denial row for an
interactive sign-in (the seventh, `probe_permission_for_read_tier`, withholds it for every
credential class), for pages
that decide what to DRAW: `has_permission` (the verdict only), `probe_permission` (the verdict
with the gate's own response kept: it receives the 401/403/503 the gate wrote, and the 503 appears
only where the gate itself writes one, such as an engine principal with the store not open; an RBAC
read that fails (breaker open, pool timeout, a failed role or permission query) is a `403` here and
cannot be told apart from a refusal), `probe_permission_unavailable_aware` (`probe_permission`
with one difference: a refusal that is not definitive is answered with a retryable `503`,
`retry_after_ms` 5000 and no `permission` field. Three cases are not definitive: the RBAC read fails;
the read finds no grant while this server cannot confirm that RBAC enforcement is on (the enforcement
label chooses the branch; a missing grant is settled by `RbacStore::check_permission_confirmed`,
which reads the stored RBAC setting in one statement with the caller's roles and their effects, without
the permission cache, so a role change shows at once: a found grant admits, and a missing grant is a
`403` only when that stored setting is on, otherwise the `503`. A setting that is off, missing or not
exactly `true` or `false` is unconfirmed; so is RBAC off on a server that has gone about 5 seconds without
reading the setting, for a request that overlaps the refresh (the retry succeeds). While the stored setting
is on, a stale cached view alone gives no `503`. An engine principal is not one of these callers: its check
is `engine_grant_checked`, through the permission cache; a stale view whose cached setting is off
refuses it, and one whose cached setting is on still reads the grant); and,
with RBAC off, the account role of an API or MCP token's owner could not be read, so the session
holds the user floor and the legacy rule refuses for lack of the administrator role. A grant that is
found admits in every case. It exists for the consumers whose correctness depends on telling
"could not determine" from "definitively denied": the Forensics-tier resolver, where a collapsed
answer would serve a `200` with the Forensics rows silently missing; the software collection
settings per-group read and write (`software_collection_settings_routes.cpp`), where a collapsed
answer would record an RBAC outage as a refused or withdrawn grant; and, through
`probe_permission_for_read_tier`, the approval read tier, where a collapsed answer would show
reduced rows as if that were all there is, and the outbound request read scope
(`outbound_request_visibility.cpp`), where a collapsed answer would show a caller only their own
requests as if that were all there is. A new caller needs the same
justification, and `require_permission` itself stays a `403` on a degrade, ADR-0041), `probe_admin` (`require_admin`'s decision), `probe_fleet_read` (`require_fleet_read`'s decision and
scope), `probe_global_list_read` (`require_list_read`'s decision, with a management-group-
confined admission refused as a denial, for a resource that is not agent-scoped; its loud twin
`require_global_list_read` is the gate of the plugin-config REST list) and
`probe_permission_for_read_tier` (the `require_permission_impl` decision with the response
discarded, answering allowed, denied or unavailable, where a 503 and a 401 from the probe's own
second session lookup are both unavailable; unlike the others it withholds the denial row for EVERY
credential class, #4654 owner ruling R6; it is used by the approval read tier, by owner
admission and by the outbound request read scope, where the answer chooses between the caller's own
requests and every submitter's (owner approval given), it is never a gate, and a new caller needs the
same justification). Each runs the gate's own
code under the thread-local `AuditProbeScope`. `require_auth`, the first step of every gate,
records the session the gate authenticated in that scope, and `audit_log` withholds a row **only
when that session is an interactive cookie sign-in** (`denial_row_may_be_withheld`: `local`,
`oidc` or `saml` and not an engine principal). The decision rests on the one lookup that decided
the verdict, never on a second one; the `role.elevation.expired` lifecycle row, written through
`audit_log_for_principal`, is still written. A request whose gate session is a token or an engine
principal keeps its row, except through `probe_permission_for_read_tier`; the approval read route's own `approval.read` row (tier, counts and `admission=owner`) is what is audited there.

What is withheld is the audit row. The denial counters (`yuzu_auth_topology_floor_denied_total`,
`yuzu_auth_service_scope_default_denied_total`, `yuzu_server_rbac_read_degrade_total`) still tick,
and the store's own read telemetry is untouched.

A probe is a rendering hint unless a route deliberately binds it as its gate: the Dashboard panel
fragments and the Plugins and updates fragments do (a refused sign-in is shown a note and
leaves no row), while an action route must
re-check through `require_permission` or `require_scoped_permission`. An earlier design that
threaded a `Quiet` argument through `require_permission` was dropped because nothing called it and
it did not cover `require_fleet_read`.

## Settings read-twins (#4028, api-parity programme #2146)

Eight `/fragments/settings/*` dashboard sub-areas (TLS, HTTPS, gateway, server-config, MCP,
data-retention, analytics, plugin-signing) were gated **only** by `AuthRoutes::require_admin` — a
whole-route role check, not an RBAC securable/operation pair, with no REST v1 twin and no RBAC-off
fallback at all. #4028 migrated all eight onto four new securables, split along sensitivity lines
rather than one blanket `Settings:Read` (the same reasoning `EnginePrincipal` above was cut for):

- **`TlsConfig`** — the `tls` and `https` fragments (mTLS/HTTPS listener posture, cert/key/CA file
  paths).
- **`PluginSigning`** — the `plugin-signing` fragment and its REST twin, the hardened
  `GET /api/v2/agent/plugin-policy` (deliberately distinct from the unrelated `PluginConfig`
  securable, which gates per-plugin runtime kill-switch config — a different domain). Its
  deprecated `/api/v1/` predecessor is frozen on `require_admin`, not this securable — see
  `docs/api-versioning-policy.md` and #4144.
- **`ServerConfig`** — the `gateway`, `server-config`, `mcp`, and `data-retention` fragments
  (operational/infra config, "nothing secret" per #4028's own evidence).
- **`AnalyticsConfig`** — the `analytics` fragment (ClickHouse integration; embedded-credential
  risk, see below).

Each is `Read`-only today, seeded to `Administrator` only (via the existing cross-type CRUD loop in
`seed_defaults()` — matching every other admin-only securable's precedent, e.g. `PluginConfig`,
`PluginSecret`, `UploadGrant`, `PowerManagement` above), deliberately absent from `Viewer`'s blanket
read-list and every other role's explicit grant list — this is a mechanical RBAC-ification of an
already-admin-only gate, not a broadening. All four `(securable, "Read")` pairs are also added to
`authz_topology_floor.hpp`'s `kTopologyFloor[]` (see that file's own doc comment for why: migrating
an admin-only gate onto a Read securable without flooring it would silently widen every one of these
eight routes from admin-only to any-authenticated-user on an RBAC-off install, the out-of-the-box
default) — extending that file's floor beyond its original "authorization topology" framing to a
second, related case: preserving an *existing* admin-only posture across the RBAC-off toggle.

**The MCP question (#520).** `require_admin`'s own comment states the deliberate design this issue
had to resolve explicitly, not silently override: "MCP tokens are for fleet management (queries,
instruction execution) and must not be used to administer the server itself (settings, users, TLS,
OIDC)." #4028 ships all eight sub-areas **REST-only** — no MCP tool touches any of them — treating
read-only settings visibility as a meaningfully different exposure than the fleet-query surface #520
was written to keep MCP confined to, but one that still requires its own reviewed amendment to #520
rather than a side effect of a routine twin PR. See [MCP Server](mcp-server.md) for the policy
itself.

Shipping no MCP *tool* is not, by itself, sufficient to preserve #520's intent, because these eight
routes are also reachable over REST, and an MCP *token* can call any REST route its tier and role
admit — an MCP tool registration and an MCP token's REST reach are two independent things. The
topology floor above requires `admin` role in the RBAC-off legacy fallback, but `require_permission`
does not otherwise distinguish an admin-owned MCP token from an ordinary admin session: an MCP token
carries its **creator's** real legacy role there by design (see "The authorization topology floor"
above), so an admin-owned MCP token — at any tier, including `readonly` — would satisfy the floor
exactly like an interactive admin session would, unless something stops it earlier. Hardening
this route off `require_admin` (which rejected every `mcp_tier` token
outright, regardless of role) onto `require_permission` — now `GET /api/v2/agent/plugin-policy`,
split from the still-`require_admin`-gated, deprecated `/api/v1/` shape by #4144 — would have
silently reopened it to admin-owned MCP tokens without an explicit second control. #4028's actual enforcement point is
`mcp_policy.hpp`'s `tier_allows()`: `TlsConfig`, `PluginSigning`, `ServerConfig`, and
`AnalyticsConfig` are denied at **every** tier there (readonly/operator/supervised) for **every**
operation, so `require_permission`'s tier check 403s an MCP token before it ever reaches the
topology-floor/legacy-role fallback that would otherwise admit it. This deliberately puts these four
securables in a different category from the pre-existing three topology-floor pairs
(`AccessReview`/`UserManagement`/`EnginePrincipal`), which keep the admin-owned-MCP-token
reachability described above by design (see the topology floor section) — those are
authorization-topology reads, not server-administration reads, and #520's language is specific to
the latter. Coverage: `test_mcp_server.cpp` ("no tier admits the #4028 server-administration
securables") pins `tier_allows()` directly; `test_auth_routes.cpp` ("no MCP tier ... reaches the
#4028 settings-administration securables") exercises the same guarantee through the real
`require_permission()` end-to-end path, with an admin-owned readonly-tier token and RBAC disabled —
the exact combination that would otherwise have passed.

**Analytics also fixed a leak, not just added RBAC.** `render_analytics_fragment` (and the new
`GET /api/v1/settings/analytics` twin) previously rendered the ClickHouse URL verbatim, masking only
the separate `clickhouse_password` field — a URL with embedded userinfo credentials
(`clickhouse://user:pass@host:9000/db`) leaked the credential regardless. The shared builder now
strips URL userinfo unconditionally (`settings_model::sanitize_url_userinfo`) before either surface
ever sees it, and never reads the raw password into a response at all — only a
`clickhouse_password_set` bool. Fix-round hardening (governance Gate 2-8, three rounds, plus two
external adversarial-review passes, `/home/<user>/advrev-4028`) found the initial strip itself
incomplete: an unescaped `@`, `/`, or `?` inside the userinfo let part or all of a credential
through, and a query-string credential form (`?password=...`, no `@` at all) was not modeled. A
first attempt tried to locate the authority boundary (the path-starting `/`) and search for `@`
only within it, widening past an embedded `/` via a "does this look like a `host[:port]`"
heuristic — governance re-review found that unfixable (a digit-only password segment before the
`/` is lexically identical to a real port, so the heuristic cannot tell them apart) and it shipped
a regression on top of the bypass it was meant to close. A second design deleted that heuristic
entirely — the userinfo delimiter became simply the LAST `@` anywhere in the URL, with the query
string or fragment dropped afterward — which deliberately over-strips when the path itself
contains a later, harmless `@` (`.../db@table` becomes `.../table`), an accepted trade-off since
the alternative is a heuristic that can be fooled into leaving a real credential in place. That
second design itself shipped with two further bypasses an adversarial-review round found: a
schemeless URL whose query string contains a nested `://` could fool scheme-boundary detection
into skipping the strip entirely, and a query string that itself contains an `@` could make the
query-strip (which ran against the already-userinfo-stripped string) miss its own delimiter and
leave a password fragment exposed.

**Current (third) design closes both, plus one further gap the fix itself introduced.**
`sanitize_url_userinfo` bounds the scheme scan to a genuine RFC 3986 §3.1 grammar match
(`ALPHA *(ALPHA/DIGIT/"+"/"-"/".")` immediately followed by `"://"`, evaluated from position 0
only — never an unbounded search), and computes both the userinfo-ending `@` and the
query/fragment-start cut points against the ORIGINAL string, unioning the two removal ranges
rather than mutating sequentially; when the two ranges overlap (an inherently ambiguous shape —
a real `?`-corrupted password vs. no userinfo at all with the query containing its own `@`), it
over-strips to the scheme prefix, the same conservative resolution the design already applies
elsewhere. A subsequent adversarial-review round of this exact fix (finding CDX-01) found the
scheme scan itself accepted a DIGIT (or `+`/`-`/`.`) as the *first* scheme byte, contrary to RFC
3986's ALPHA-first requirement — a schemeless credential URL whose "username" happened to be
scheme-shaped and digit-led (e.g. `9name://pass@host:9000/db`) had that digit-led prefix wrongly
preserved as if it were a real scheme. Requiring the first scheme byte be a letter closed this.
All three findings (`g8b-sanitizer-scheme-boundary`, `g8b-sanitizer-query-at-ordering`, and
CDX-01) are closed and verified — compiled, linked against the real object, and exercised against
every adversarial shape either external reviewer or this fix round constructed, including a
2,000,000-case fuzz run under ASan/UBSan. Regression tests for all three shapes live in
`tests/unit/server/test_settings_model.cpp`. Treat this sanitizer as a hand-rolled, adversarially
verified deny-list transform, not an RFC-3986-conformant parser — it has been through four design
iterations and three rounds of independent review specifically because ad hoc string surgery on
URLs is a narrow, easy-to-misjudge problem; a future editor changing this function should read its
full round-by-round history in `settings_model.cpp`'s header comment before touching it again.

## On-behalf-of assertions rejected (ADR-1005 Interim rules)

Until server-verifiable delegation ships (ADR-1005 auth follow-up), the server
accepts **no** on-behalf-of assertion on **any** ingress surface — any such
header or metadata key is **rejected, not ignored**. Five names are reserved
(case-insensitive; source of truth `server/core/src/on_behalf_guard.hpp`, and
the list only ever grows): `On-Behalf-Of`, `X-On-Behalf-Of`,
`X-Yuzu-On-Behalf-Of`, `X-Yuzu-Delegated-Operator`,
`X-Yuzu-Delegation-Artifact`.

Enforcement: **HTTP** — checked in the pre-routing chokepoint (`server.cpp`)
before auth, the allowlist, and the rate limiter, so REST, MCP, dashboard
fragments, and static files all reject with `403` + the A4 error envelope.
**Recorded exception (the only one):** the four liveness/readiness probe
paths (`/livez`, `/readyz`, `/health`, `/api/health`) are exempt — a
mesh/SSO proxy that stamps a reserved header on every request must not be
able to fail the probes and crash-loop the server (governance CH-3/UP-5); a
probe performs no identity-bearing action and nothing consumes the header on
that path. The same four paths are also served (GET and HEAD only, no
request body) on the plaintext HTTP→HTTPS redirect listener, with session
resolution bound to none there: `/health` and `/api/health` always return the
unauthenticated shape, no on-behalf-of guard runs on that listener either, and
every other request 301s to the guarded main listener. This exception is
recorded in ADR-1005's exception ledger (2026-07-07, amended 2026-10-15). **gRPC** — a single server interceptor on the
one `ServerBuilder` (`grpc_on_behalf_interceptor.hpp`) covers the agent,
management, and gateway-upstream services and every future RPC method by
construction; a call carrying a reserved metadata key is cancelled via
`ServerContext::TryCancel()` (client observes `CANCELLED`). `TryCancel()`
alone does not stop a handler from running, so it is paired with an
enforcement seam (`grpc_on_behalf_enforce.hpp`): the first statement of every
RPC handler on `AgentServiceImpl` and `GatewayUpstreamServiceImpl`
independently re-derives the same reserved-key check from
`context->client_metadata()` (not `ServerContext::IsCancelled()` — its
propagation from `TryCancel()` is not synchronous with handler dispatch,
confirmed by an end-to-end test) — the call is a true no-op on that surface,
not merely a wrong status code on an already-committed side effect. **Gateway
note:** the Erlang gateway's
own agent-facing listener reads only its known metadata keys and mints fresh
upstream calls, so a reserved key sent to the gateway is dropped rather than
rejected — tracked as a follow-up (Erlang-side reject, #1974) rather than an
exception. **Consequence for `GatewayUpstreamServiceImpl`'s own enforcement:**
today's gateway never forwards the agent's original gRPC metadata onward, so
an agent cannot smuggle a reserved key through it — the `ProxyRegister`/etc.
handlers' `onbehalf::enforce()` guard is currently defense-in-depth against
the gateway's own client, not a proven end-to-end control against relayed
agent metadata. If a future change adds metadata passthrough (e.g. for
tracing), it must re-derive the reserved-key check against the forwarded
metadata explicitly — the guard does not do this automatically. Rejections
are counted in
`yuzu_onbehalf_rejected_total{surface,event="security"}`; there is
deliberately **no audit row** (the rejection fires pre-auth, so there is no
resolved principal to attribute — the metric is the signal). **Accepted
evidence limit:** the warn log is sampled (1 per 100 rejections per surface,
a deliberate pre-rate-limiter flood defence), so the counter proves *how
many* attempts occurred while only ~1% carry a forensic log line with
timestamp/source — state this plainly if asked "can you show every attempt". When delegation
ships it will use a **server-issued artifact**, never a client-asserted
header, so these names stay rejected on client ingress permanently.

## One credential per request (#7815)

A request can carry more than one credential: a session cookie, `Authorization: Bearer`
and `X-Yuzu-Token`. `AuthRoutes::resolve_session` takes the first that works, and each gate
and handler resolves again. One principal per request is therefore enforced as one
**credential** per request (`server/core/src/request_credential_pin.hpp`):

- The first resolution that succeeds in a request scope pins its credential. Every later
  resolution of that request yields the same credential or nothing. A second credential of
  the same user is a different credential.
- A credential is what `stream_attach::credential_id` reads: principal kind, auth source,
  API token id, MCP tier, service scope and username. Role, JIT elevation and MFA proof
  age are not part of it, so a step-up or an elevation does not change it.
- Pre-routing opens the scope and post-routing ends it, per worker thread. `TestRouteSink`
  opens one per dispatch.
- The pin is applied in `resolve_session`, and also in the in-request credential check
  behind `revalidate_stream` (the workflow run's step boundary) and in the elevation routes,
  which validate the cookie directly.
- `mcp::revalidate_attached` opens a scope for each recheck of an MCP stream, pinned to the
  attach credential.
- An audit row or analytics event written after the pinned credential stopped resolving
  still names the request's first actor. That record is never an authorization input.

Behaviour: if the first credential stops working part-way through a request (revoked,
signed out, expired or unreadable), the rest of that request is refused (`401`, or `503`
where the handler resolves the caller separately) even though the request also carries a
second, valid credential. A new request is authenticated with whatever still works.

When the refused credential names a different account, the quarantine, command dispatch and
file search job routes still write their `denied` principal-change row, and the live device
reads and their MCP twin add ` now=<account>` to their `failure` row
(`request_pin::refused_principal`, audit only). Each route's own comparison of two look-ups
remains but the pin answers first. A route with no such row writes none.

Not covered by the pin: held-open response providers (they run after post-routing; the three
SSE execution streams compare the attach credential themselves, and the MCP stream pumps open
their own scope for each recheck), background threads, a resolution made on
another thread during a request, and the credential classes that do not resolve a session
through `resolve_session` (SCIM bearer, device tokens, agent gRPC).

## API tokens and automation

- **API tokens** — Bearer token and `X-Yuzu-Token` header auth for automation. MCP tokens (see `docs/mcp-server.md`) use the same table with mandatory expiration (max 90 days).
- **Ownership-scoped revocation** — `DELETE /api/v1/tokens/{id}` and `DELETE /api/settings/api-tokens/{id}` both require the caller to own the token; an effective `admin` role (the global `admin` role, or a session holding a JIT admin elevation) is the sole bypass. Cross-user revoke returns `404 token not found` (identical to unknown-id, to prevent enumeration). Denied attempts are recorded with `result=denied`, `detail=owner=<principal>`. See #222 and `docs/user-manual/server-admin.md` "Upgrade Notes".

### Device tokens (`DeviceTokenStore`, ADR-0052, capability 18.8) — currently dormant, docs/user-manual/rest-api.md "Device Tokens"

Standing invariant: **token presenter MUST equal token subject** — a device token's `device_id`
(the agent it is bound to) is the only identity `validate_token` checks a presenter against;
`principal_id` (the operator who issued it) is never part of that check. #823's re-registration
defence — every token bound to an agent's `device_id` is revoked when that agent re-registers,
closing the window an mTLS-disabled impersonation (#779) could otherwise exploit to replay a
stolen token — is keyed on this same `device_id` column (`revoke_by_device`, #3401). Fails closed
on a genuine revoke failure (ADR-0012 §1): the registration is refused, not merely logged.

### Service-scoped token fleet-wide confinement — durable default-deny (guardian-confinement-2298 PR 3, "the flip")

A **service-scoped API token** is bound to one IT service's agents (`session->token_scope_service` non-empty on the resolved session) — created so an integration's credential reaches only the devices tagged to its own service, not the whole fleet. A recurring gap closed across several earlier branches: a confinement check keyed on username, role, or resource ownership never actually consulted the token's *own* service-tag scope, so a service-scoped token could reach fleet-wide data or, on a few mutating surfaces, fleet-wide actions. Those earlier fixes (PR 1 role cap, PR 2 Phase 0 primitives, PR 2 gate renames) capped the blast radius and built the primitives; **this PR flips the underlying security posture from admit-by-default to deny-by-default**, closing the pattern structurally rather than instance-by-instance.

**Two authority axes compose, never supersede.** Management-group visibility (`RbacStore::authorize_list_read`, ADR-0017) and service-scope visibility are independent — a session's effective reach is the **intersection**, via `authz::meet`, never one axis overriding the other. Service scope is never left unfiltered because "some other axis already checked." The token is further bounded by the account that created it (clause (8) below).

**The default-deny flip, `AuthRoutes::require_permission`'s service-scoped branch:** ITServiceOwner remains the **authority ceiling** — a service token can never exceed what that role grants — but is no longer the sole gate. A `(securable_type, operation)` pair must *also* clear the seeded-**empty** `kServiceScopeGlobalSafe` allow-list (`service_scope_policy.hpp`) to be exercised fleet-wide/unconfined; everything else `403`s by default now. The per-device live read (`POST /api/v1/dex/devices/{id}/live` and the MCP tool `get_device_live`) is a route a service-scoped token can use and that reaches the dispatch chokepoint. The chokepoint decides a kind's own pair on the minter's grant and never sees the token's scope, so the live read runs this same ceiling over every pair its kind dispatches (`live::kind_grant_pairs`, `decide_live_service_ceiling`, through `AuthRoutes::service_ceiling_pair`), on REST, on MCP and on the dashboard Get live info cards (which dispatch as the system, so no minter grant decides the kind's pairs there), before the `requested` audit row and again at the re-decision (the cards decide once, with no `requested` row). On REST and MCP a service-scoped token's effective read is the intersection of the ceiling and its minter's grant on each pair, and the two scoped gates also require the minting account to be active and to hold `GuaranteedState:Read` and `Execution:Execute` for the device (clause (8)). A service-scoped token cannot run a dashboard card: after the ceiling and the scoped gates the run step refuses it before anything is dispatched (#9163). The ceiling is enforced for the per-device live read and for bundle steps: `POST /api/v1/bundles` and the MCP tool `execute_bundle` stamp `DispatchCaller::service_scoped`, `BundleOrchestrator::dispatch` threads it to every step, and the dispatch chokepoint's permission binder (`visibility::dispatch_permission_for_caller`) then requires the ceiling as well as the minter's grant, failing closed on an unreadable ceiling (#9162). MCP `execute_bundle` also checks the ceiling for `Execution:Execute` itself. A NEW surface that dispatches caller-chosen pairs for a service-scoped token must stamp the field. On the live read, under the seeded roles `users` is refused for a service-scoped token whatever its minter holds, and a ceiling that cannot be read is a retryable `503`. Branch order is fixed and load-bearing — `elevated → engine → mcp_tier → service → RBAC-enforced-legacy → legacy` — and **must not be reordered**: the elevated branch is guarded (`is_elevated && token_scope_service.empty()`) so an elevated service-scoped session can't bypass the flip; the engine branch gets its own belt-and-braces default-deny consult (mint already rejects a non-empty `scope_service` on an engine token — this guards a corrupted row only); and the `mcp_tier` branch never `return true`s on its own — it only denies or falls through into the service branch below it, so a token carrying *both* `mcp_tier` and `scope_service` still hits the same default-deny check (verified during PR 3 review — see the commit history on this file for the specific trace). A small testonly override seam (`AuthRoutes::set_service_scope_global_safe_override_for_test`) exists because the allow-list ships empty, which would otherwise leave the admit branch of both this check and MCP's mirror (below) untestable dead code.

`AuthRoutes::require_scoped_permission`'s service branch and `AuthRoutes::require_fleet_read` both apply the same standardized `rbac_enforcement_in_effect` predicate (not raw `is_rbac_enabled()`) and the same RBAC-off hard-`403` posture for a service-scoped session — **`require_fleet_read` deliberately does NOT narrow to a tag-scoped view when RBAC is off; it denies outright**, matching `require_permission`'s posture rather than diverging from it.

**Two deliberately separate route classes (closes #3218 — do not merge these gates):** `require_list_read` is the sole gate on fleet-wide rollup routes and refuses a service-scoped session outright (no per-service slice to narrow a rollup to). `require_fleet_read` **REPLACES** `require_permission` (never pairs with it — see its own doc comment's BLOCKING falsifier) on routes migrating toward real per-request confinement (Phase 2 — see below); its own doc comment and `require_list_read`'s cross-reference each other's route class so a future reader doesn't reach for the wrong one. `require_fleet_read` never consults `kServiceScopeGlobalSafe` — a migrated route serves confined service-scoped tokens directly through the gate's own `meet(management-group, service-scope)` composition, instead of the flip's allow-list route.

**MCP's mirror: the C8 `ServiceScopeClass` chokepoint (§3c).** Every `tools/call` dispatch consults a third field on the tool's `kToolSecurity` row — `denied` (the default), `confined` (a real downstream confinement mechanism exists — `deny_fleet_wide_service_scoped`, a `scoped_perm_fn` check, a fail-closed `exec_visible` derivation, or (as of #3290) `fleet_read_fn_`/`require_fleet_read`'s `meet(management-group, service-scope)` composition), or `global_safe` (boot-validated against the same `kServiceScopeGlobalSafe` table `require_permission` reads). `confined` is **not** a claim that the tool is actually usable by a service-scoped caller — most `confined` tools still deny downstream via their own `perm_fn`/`scoped_perm_fn` under the seeded-empty allow-list; it only means the C8 layer itself doesn't short-circuit before the tool's own (pre-existing) confinement runs. `query_installed_software` and, as of #1700, `get_agent_details` are the tools so far where `confined` means real usability, not just a non-short-circuiting label — see the Phase 2 progress note below. `resources/read` bypasses C8 structurally but calls `perm_fn` directly, so it is covered by the flip the same way any REST route is.

**Explicit denies for gate-less routes (§3e).** A route that never calls `require_permission`/`require_scoped_permission`/C8 at all is untouched by the flip regardless of how the flip itself is tuned — these needed their own deny. `AuthRoutes::deny_service_scoped_session` is `server.cpp`'s shared gate for this shape (health-summary fragment, the legacy `/events` SSE stream, the instructions-list fragment, and the six result-set HTMX fragments); `ComplianceRoutes` and `WorkflowRoutes` carry their own file-local equivalents for the same reason every other route-owner class in this list does (below). `GET /mcp/v1/` (the MCP SSE stream channel) is on this list too (#4754): it refuses a service-scoped token with `403` / JSON-RPC `-32003` and no `permission` field, before any session lookup or stream-budget lease, audited as `mcp.session.reject` with `reason=service_scoped`; `POST` (still confined per tool by C8) and `DELETE` are unchanged, and the session is separately bound to its principal and credential class, not including elevation state (`docs/mcp-server.md`, "Session binding"). A residual grep sweep of every `auth_fn`/`perm_fn` call site in `rest_api_v1.cpp` (74 sites) and `mcp_server.cpp` (3 sites) found four more real instances — three sharing one shape (`management-groups/{id}/roles` GET/POST/DELETE, plus the `POST /api/v1/tokens` service-scope minting check, all bypassing `require_permission` via a **direct** `rbac_store->check_permission` call) and the eight-route `/api/v1/result-sets*` REST family (the twin of the HTMX fragments above) — plus one **distinct, more severe, not service-scope-specific** bug in the same pass: `POST /api/v1/result-sets/from-inventory-query` had no authorization check of any kind (CWE-862), missed by an earlier fix that gated its three dispatch siblings. Full inventory, including document-only dispositions and the sweep's own accounting: `docs/security-reviews/service-scope-flip-route-inventory-2026-08.md`.

**The per-file `deny_service_scoped_*`/`deny_fleet_wide_service_scoped` helpers are now a SECOND, largely-redundant layer, not the primary defense.** For any route that also calls `require_permission`/`require_scoped_permission` (the vast majority), the flip above already denies a service-scoped token structurally — four of the remaining original in-handler deny sites (`list_schedules`, `list_dex_perf_devices`, `compare_app_perf_versions`, `list_network_devices`) are still double-denies, kept for now and scheduled for Phase 2 retirement. Two are retired: `query_installed_software`'s in the first Phase 2 migration (below) and `get_dex_group_app_perf`'s in #3290 Phase 2 bucket 1a (both were provably dead, fired after their route's own `perm_fn`). A THIRD group — `GET /api/v1/dex/signals/{obs_type}`+`GET /api/v1/dex/app`+`GET /api/v1/dex/overview` (REST) and their MCP twins `get_dex_signal_detail`/`get_dex_app`/`get_dex_overview` — stays on `perm_fn` + `deny_fleet_wide_service_scoped` (WS-A4 PR-1): these three routes' fields are all fleet-wide aggregates not yet confined per caller (ADR-0017 INV-3), so they stay global-only rather than moving onto `AuthRoutes::require_fleet_read` — see `docs/presentation-core-split-delivery-matrix.md`'s WS-A4 row; their `deny_fleet_wide_service_scoped` call sites are therefore LIVE again, fired BEFORE `perm_fn`/`tier_allows`, same class as the four sites below. The four sites that remain are live-but-redundant (their deny fires BEFORE `perm_fn`, so retiring them changes the observable response, not just deletes unreachable code — a different, more cautious backlog item). Same bucket-1a pass also retired `deny_service_scoped_schedule` (`schedule_routes.{hpp,cpp}`) entirely — its four call sites (`schedule.create`/`.list`/`.delete`/`.enable`) all fired after their route's own `require_permission`. The remaining per-file helpers (below) stay in place; they remain load-bearing **only** for routes with no other RBAC gate call at all (the §3e class above) — `EXTEND the pattern, do not fork a new copy` still applies to *that* subset. Current call sites, including this PR's additions: `deny_service_scoped_`/`deny_service_scoped_mutation_` (`guardian_routes.{hpp,cpp}`), `deny_service_scoped_` (`dex_routes.{hpp,cpp}`, `deployment_routes.{hpp,cpp}`, `preflight_routes.{hpp,cpp}`, and the new `compliance_routes.{hpp,cpp}`), `deny_service_scoped_schedule_list` + the new `deny_service_scoped_scope_estimate` (both local lambdas in `workflow_routes.cpp`), the shared `deny_fleet_wide_service_scoped` lambda in `rest_api_v1.cpp` (now covering the result-set REST family too), in `mcp_server.cpp` the file-scope `is_service_scoped_caller` / `write_service_scoped_denial` pair (the predicate and the audit-and-write sink, shared by the `POST` handler and `build_get_handler`, #4754; the `POST` lambda `deny_fleet_wide_service_scoped` there is now a thin wrapper that supplies the id-echoing envelope), the new `AuthRoutes::deny_service_scoped_session` (`server.cpp`'s shared gate for its own gate-less routes), plus inline checks in `device_routes.cpp` / `network_routes.cpp` / `inventory_routes.cpp` / `echo_tree_routes.cpp`.

**Phase 2 progress (#3290).** The first migration landed: `GET /api/v1/inventory/software` + its MCP twin `query_installed_software` are now on `require_fleet_read` — both surfaces' `deny_fleet_wide_service_scoped`/blanket-deny call sites are retired for this tool pair (the REST call was already provably dead, firing after `perm_fn`; the MCP call was live and is now gone). `require_fleet_read` itself gained the elevated/engine/mcp_tier caller-class branches it was missing at Phase 0 (mirroring `require_list_read`'s ladder — see its own doc comment). Prioritization for this and future migrations is **documented reasoning, not the metric** — no production fleet exists yet, so `yuzu_auth_service_scope_default_denied_total` has no real traffic to rank by; the criterion-1 substitute and the ranked backlog live in `docs/security-reviews/service-scope-phase2-migrations-2026-08.md`. The §3d `authorize_list_read` supersede→intersect migration (below) is a separate, not-yet-started stream.

**Second migration (#1712/#1700, this ADR-0017 continuation).** Closes the "World A" gap this ADR flagged (`Fail-closed list-read gate (HIGH)` finding) for three readers that previously had NO per-agent filter at all: dashboard `/fragments/results`, the workflow executions-drawer detail route (its responses section AND its per-agent status grid/table — both read per-agent data, from `ResponseStore` and `ExecutionTracker` respectively, and the route's gate migration admits the same newly-in-scope caller to both), and MCP `get_agent_details` — all three routes migrated onto `require_fleet_read` as their sole gate, replacing `perm_fn`/`perm_fn_`/`tier_allows`+`perm_fn` outright. `get_agent_details` is reclassified from `ServiceScopeClass::denied` to `confined` (`kToolSecurityRows`, `mcp_server.cpp`) since it now has this same real confinement mechanism; a correctly-confined service-scoped token gets a real filtered/404-collapsed answer instead of a blanket 403.

Out of scope for this migration, flagged not fixed (none newly reachable by this migration's admission change — unlike the status grid above, these were already reachable by their current caller class before #1712, so leaving them unmigrated does not widen anything): MCP `list_agents` (same unscoped-fleet-read shape `get_agent_details` had; since moved onto `require_fleet_read`, #4041), the dashboard results workflow's sidecar routes — `/fragments/results/filter-bar`, `/fragments/create-group-form`, and `POST /api/dashboard/group-from-results` (all still on flat `perm_fn_`, reading unscoped `ResponseStore` facet queries — tracked as #3489, #3525 tracked the same finding and was closed as its duplicate; see ADR-0017's "In scope" Responses bullet for the detailed reachability analysis distinguishing `filter-bar`'s latent-only exposure from `group-from-results`' real, pre-existing `ManagementGroup:Write`-vs-`Response:Read` privilege-crossing risk — this same risk is why the dashboard's "Create Group from N Agents" button is now withheld from a confined caller entirely, #1712 hardening round), REST `GET /api/v1/execution-statistics/agents` (was on the same flat `perm_fn(Execution,Read)` gate, returning per-agent execution stats with no confinement — found by Gate 4 consistency-auditor's re-derivation of the sibling-handler check on this PR's exact `(securable, operation)` pairs, tracked as #3526; **now migrated onto `fleet_read_fn`, see "Execution-statistics per-agent rollup (#3526)" below**; the workflow executions LIST fragment `/fragments/executions`, noted in the same issue, has since been migrated onto `require_fleet_read` too - see the Sixth migration paragraph below). `/sse/executions/{id}` and REST `/api/v1/events` (formerly tracked here as #3699) are now migrated — see the Third migration paragraph below.

**Third migration (#1634, this ADR-0017 continuation).** Closes the systemic gap #1634 tracked since 2026-06-23: the legacy REST `/api/responses/{id}/aggregate`/`/export`/catch-all-list routes (`server.cpp`), MCP `query_responses`/`aggregate_responses`, and REST `GET /api/v1/executions/{id}/visualization` all carried a per-row post-filter (`response_agent_in_scope`/`response_scope_fn`) that sat BEHIND a still-flat global gate — the exact "inert filter" shape #1711/#1550 shipped and this ADR names as the systemic defect. All five migrated onto `require_fleet_read`/`fleet_read_fn_` as their sole gate; the response list/export routes and `query_responses` additionally push the resolved visible-agent set into `ResponseStore::query`/`query_by_execution` as SQL `agent_id = ANY(...)` **before** `LIMIT`/`OFFSET` (a new optional scope parameter, ADR-0017 INV-3) rather than post-filtering a capped/paginated read — the INV-3-compliant fix an adversarial review (Kimi + Codex) found the first migration pass had missed. `GET /api/v1/executions/{id}` (REST final-state lookup), `GET /api/v1/events` (REST SSE), `GET /sse/executions/{id}` (dashboard SSE — closing the #3699 gap above), and MCP `get_execution_status`/`list_executions` also migrated: all four collapse an invisible execution to the same 404/not-found shape a genuinely nonexistent one gets (no existence oracle), and a confined non-dispatcher's view is a redacted projection (recomputed per-agent counts from only the visible agent-status rows, `scope_expression`/`parameter_values` replaced with a fixed placeholder) — dispatcher ownership admits VISIBILITY only (avoids a false 404 on a just-dispatched execution with zero responses yet) and never bypasses this projection, a distinction the same adversarial-review round caught the first attempt getting wrong. `list_executions` has a weaker mechanism than the others — execution rows carry no single `agent_id` to filter by, so a confined caller is restricted to `dispatched_by = session->username` (`ExecutionQuery::dispatched_by`) rather than a real visible-agent intersection. As of the PR #3793 review round, `agents_targeted`/`agents_responded` on this route ARE now projected (a batched, non-N+1 `get_agent_statuses_for_executions` call) the same way `get_execution_status` projects them, closing that specific gap; the confinement AXIS itself remains own-dispatches-only, not a real visible-agent intersection. **Disclosure gap (found in the same review round, not fixed):** `dispatched_by = session->username` is scoped to the minting principal, not intersected against a service-scoped token's own service-tag scope — an admitted service token sees its minting user's full dispatch-history metadata (status/timing/lineage, no agent identities), not narrowed to its own service. Recorded here as disclosed, not fixed. The two SSE routes share one event projector (`execution_event_scope.hpp`): `agent-transition` events are filtered by `agent_id`, `execution-progress` is dropped for confined subscribers (execution-wide counts, no `agent_id`), and `execution-completed` is sanitized (real `status` field preserved, counts stripped) rather than dropped, so the client still closes its stream. `query_responses`/`aggregate_responses`/`get_execution_status`/`list_executions` are reclassified `ServiceScopeClass::confined` (`kToolSecurityRows`), matching the real `fleet_read_fn_` mechanism they now have.

**Fourth migration (#3789, this ADR-0017 continuation).** Closes the gap #1634's own Gate 2 review found and deliberately deferred: the legacy pre-v1 `/api/executions` (list), `/{id}` (detail), `/{id}/summary`, `/{id}/agents`, `/{id}/children`, `POST /{id}/rerun`, and `POST /{id}/cancel` routes (`execution_routes.cpp` as of #2542 PR-7, extracted from `server.cpp`) carried NO management-group confinement at all — a bare `require_permission(Execution, Read/Execute)`, unlike every other execution-reading surface migrated above. All five GET routes now gate on `require_fleet_read(..., "Read")`, mirroring the `GET /api/v1/executions/{id}` shape: an invisible or nonexistent execution collapses to one 404 (no oracle) for EVERY caller — but the audit row is written only when the caller's scope was actually engaged (`gate.scope`). A confined caller failing this check writes `execution.read`/`denied`; an unconfined caller's genuinely-nonexistent id is ordinary "not found", not a confinement decision, and writes no row at all — auditing it as `denied` would have inflated the CC7.2 denial-rate metric with routine 404 traffic (compliance-officer, #3789 Gate 6 finding F2, corrected before merge). The caller-visible 404 response is identical either way; only the server-side audit trail distinguishes the two. A confined view redacts `scope_expression`/`parameter_values` and recomputes the four agent counts from only the in-scope, terminal-status rows. `/agents` — the worst pre-migration leak, returning raw agent identities and `error_detail` fleet-wide — filters its row list to `authz::in_scope`. `/children` does NOT inherit the detail route's "keep lineage truthful" precedent: a visible parent does not authorize enumerating separate child execution records, so each child is checked against the same visibility predicate independently. (#2146 A2-R1 gave `/children` a REST v1 twin, `GET /api/v1/executions/{id}/children`, and an MCP twin, `get_execution_children` - both reuse this exact confinement logic via `execution_scope_rules.hpp`, never re-derived, and share a new `execution_child_row_json` builder with the legacy route.) The LIST route goes further than every sibling migrated above (including `list_executions`, next paragraph): rather than a post-fetch drop or an own-dispatches-only filter, the confinement predicate is pushed into the `WHERE` clause itself, before `LIMIT` (ADR-0017 INV-3) — `dispatched_by = $owner OR EXISTS (SELECT 1 FROM agent_exec_status WHERE agent_id = ANY($visible))`, one statement, no N+1 (`ExecutionTracker::query_executions_checked`'s new `ExecutionScope` parameter). The owner disjunct is load-bearing, not cosmetic: `agent_exec_status` rows are written only on response arrival, so an agent-membership-only predicate would make a caller's own just-dispatched execution invisible to them until the first agent replies.

The two mutating routes (`rerun`/`cancel`) keep `require_permission(Execution, Execute)` ahead of the fleet gate — `require_fleet_read` structurally rejects any operation but `Read` (its legacy-open `AdmitAll` branch has no MCP approval-ticket check, so a mutation must never reach it) — then additionally take `require_fleet_read(..., "Read")` purely for scope. Mutation admission is stricter than read visibility: an adversarial review (external model, Sol/gpt-5.6-sol) found that "every EXISTING agent-status row is in scope" is a false-admission path, because those rows are response-arrival-seeded — an execution targeting agents A and B can have only A's row while B, still pending, might be out of scope. The rule implemented instead: zero status rows (the just-dispatched window) admits ONLY the dispatcher; one or more rows requires the row count to equal `agents_targeted` (a complete ledger) AND every row's agent to be in scope — dispatcher ownership is not a bypass once rows exist. Nonexistent, zero-visible, partial-visibility, and incomplete-ledger all collapse to the identical 404 + non-distinguishing audit detail (a distinct status for "partial visibility" would itself be a hidden-cohort disclosure). `mark_cancelled`'s pre-existing false-success-on-nonexistent-id behavior (an `UPDATE` matching zero rows still reports `PGRES_COMMAND_OK`) is fixed as a side effect: an explicit existence check now runs before every cancel attempt, for confined and unconfined callers alike.

New degrade-distinguishable tracker accessors (`get_execution_checked`, `get_children_checked`, `get_agent_statuses_for_executions_checked`, `query_executions_checked`) fail closed (503, `retry_after_ms`) on a transient read failure rather than collapsing it into "absent"/"empty" the way their pre-#3789 plain twins do — required because these five routes now write `denied` audit rows and 404 responses off these results, which the old degrade-collapsing methods cannot safely feed. `execution_scope_rules.hpp`'s `execution_visible` and `admit_confined_mutation` deliberately scan every status row with no early exit, even after a match is found — an early return makes wall-clock time a function of WHERE in the row list the first in-scope agent falls, a residual timing side-channel on the admit path (cpp-expert, #3789 Gate 3). **Behavior changes accepted, not oversights:** `/summary`'s nonsense zero-filled-200 response for an unknown id is now a 404 for every caller, confined or not; `/agents` and `/children` similarly now 404 on an unknown id instead of an empty-array 200; a caller holding `Execution:Execute` but not `Execution:Read` can no longer rerun/cancel (the mutation routes need both); gate-failure responses on a degraded RBAC/management-group store are now 503 (`retry_after_ms`) where the old flat gate failed closed 403. Coverage: `tests/unit/server/test_legacy_executions_scope_authz.cpp` (pure-function unit tests for the shared `execution_scope_rules.hpp` predicates, a real-rig PG confinement test, and per-route source tripwires) plus new `[pg][execution_tracker]` cases in `test_execution_tracker.cpp` for the SQL pushdown and the new checked accessors.

Deferred, not fixed here (flagged for a follow-up, not swept into #3789): MCP `list_executions` still uses the weaker own-dispatches-only axis this migration's LIST route improves on for a management-group-confined caller (a service-scoped caller has been the exception since #5557: it takes the same agent-evidence admission as the REST list, and no owner filter) - worth backporting the same SQL-pushdown shape; `workflow_routes.cpp` still calls the degrade-collapsing plain `get_agent_statuses` at one site.

Still open after this migration (unrelated files, tracked separately, not swept into #1634): the #3526 surfaces named in this section are migrated and no longer open here (REST `GET /api/v1/execution-statistics/agents` and MCP `get_execution_statistics_by_agent` were migrated afterwards, see "Execution-statistics per-agent rollup (#3526)" below, and the workflow executions LIST fragment is migrated, see the Sixth migration paragraph below); three reliability gaps on the workflow detail route — legacy-fallback starvation, untested store-degrade banner, `get_execution` error-vs-absent ambiguity (#3527); `/fragments/results` has no audit trail at all (#3528); no `[pg]` end-to-end test proves the real `require_fleet_read`/`RbacStore`/`ManagementGroupStore` composition for the #1712 call sites (#3529). **Staleness of an already-open SSE stream (compliance/sre finding, this round; closed by #7815):** `require_fleet_read`/`fleet_read_fn` was originally evaluated once, at subscribe time, so a scope narrowed or a session revoked mid-stream did not disconnect an open subscriber. The three execution streams (`/sse/executions/{id}`, `/api/v1/events` and the legacy `/events`) now re-run the same gate while open and close when the answer or the scope differs; the rule, the bound and the reasons are stated once, in "SSE stream revalidation and lifetime" in `docs/executions-history-ladder.md`, and the mechanism (a pre-validated session handed to the unchanged gate through the existing audit probe, with the gate's own denial rows suppressed during a recheck) is recorded in `docs/security-reviews/sse-stream-revalidation-injection-2026-12.md`. A recheck of a cookie session reads the session through a non-touching mode of `AuthManager::validate_session`: the same adjudication (absolute expiry, idle verdict, account gate), skipping only the activity slide, so a recheck never keeps an idle session alive.

**Execution-statistics per-agent rollup (#3526).** REST `GET /api/v1/execution-statistics/agents` and the MCP twin `get_execution_statistics_by_agent` returned one row per agent across every execution of every operator behind a bare `perm_fn(Execution, Read)`, so a caller holding the flat permission saw every agent's counts, success rate and `last_execution_at` with no per-agent filter. Both now gate SOLELY on `fleet_read_fn` (the admit-then-filter chokepoint, like `GET /api/v1/executions` and MCP `list_executions`) and thread the resulting `VisibleSet` into `ExecutionStatsQuery::visible_agents`, which `ExecutionTracker::get_agent_statistics` applies as `a.agent_id = ANY(...)` in SQL BEFORE the GROUP BY and LIMIT (present-empty is deny-all and answers an empty page, never "no filter"). A confined caller sees only its visible agents; a global grant is unchanged. The old gate admitted only a holder of a global grant, so a management-group-scoped-only operator received `403`; the fleet-read gate admits that operator as a confined `200`, which widens admission and narrows what is read. The gate fails closed: when the RBAC or management-group store is not open the route answers a retryable `503` (`retry_after_ms` 5000) even to a global admin, where the bare check answered `200`. **Confinement here is effective only with RBAC enforcement ON:** with RBAC off (the shipped default) the rollup is unfiltered for every authenticated non-service, non-engine caller whose tier allows it (an engine principal is refused with `403`), identical to `GET /api/v1/executions`, and a service-scoped token is refused with `403` on both surfaces. The MCP tool stays `denied` for a service-scoped token (the generic C8 gate refuses it before the handler runs), so this does not widen service-scoped reach; on REST a service-scoped token now gets the chokepoint's confined view where the bare gate used to refuse it outright, the same posture as every other `fleet_read_fn` route (so, like the others, only with RBAC enforcement ON and subject to the `ITServiceOwner` ceiling described below). REST also rejects a negative `since` with `400`. Two siblings keep the plain `Execution:Read` gate on purpose and are NOT confined: `GET /api/v1/execution-statistics/definitions` (and MCP `get_execution_statistics_by_definition`) and the fleet summary `GET /api/v1/execution-statistics` return definition-level and fleet-level aggregates with no agent identity, although the fleet summary carries `active_agents`, a fleet-wide count.

`GET`/`PUT`/`DELETE /api/agents/:id/properties[/:key]` — found in this same governance re-review, bare `require_permission(Infrastructure,Read/Write)` with no per-agent scope filter at all (including a WRITE path) — is now **fixed** (#3700): all three routes migrated to `require_scoped_permission("Infrastructure", "Read"/"Write", agent_id)`, the same per-target gate the Tag routes (`/api/tags/set`, `/api/tags/delete`) use. RBAC-off behavior is unchanged, since `Infrastructure` is not in `kTopologyFloor`. Coverage: `tests/unit/server/test_agent_properties_scope_authz.cpp`.

**Fifth migration (#4031 hardening round, adversarial review of the branch before push).** `GET /api/v1/enrollment/pending-agents` — a new REST v1 route, not a legacy one — was gated on bare `require_permission(Enrollment, Read)` (`perm_fn`) in an earlier revision of this branch, the exact anti-pattern this ADR's Consequences section names as forbidden for a new list/fan-out read of per-agent data: `pending_agent_row_json` rows carry a genuine `agent_id` plus hostname/os/arch/agent_version (`auth::PendingAgent`). Migrated onto `require_fleet_read("Enrollment", "Read")` as the route's sole gate, filtering with `authz::in_scope(gate.scope, agent.agent_id)` — the same idiom `GET /api/v1/inventory/software` uses. The defect this closed was **under-admission, not disclosure**: `require_permission`'s ordinary RBAC branch resolves authority via `RbacStore::collect_roles` (direct/group-role grants only) and never consults `ManagementGroupStore`, so a caller holding *only* a management-group-scoped `Enrollment:Read` grant — a combination the product's own docs (`docs/user-manual/rbac.md`) instruct operators to configure — was denied outright (403) rather than admitted with a real, correctly confined result. That result is typically empty under the intended enrollment workflow (a pending/not-yet-approved agent normally has no management-group membership yet — group assignment follows approval), but this is **not enforced by the data model**: `management_group_members.agent_id` carries no enrollment/agent-registry foreign key, and `POST /api/v1/management-groups/{id}/members` accepts any non-empty caller-supplied id with no existence check, so a pre-assigned membership row yields a non-empty, correctly-confined result via the same filter — never a widening. No live exploit path existed under the default seed (`Enrollment:Read` grants to Administrator only, resolved via `check_permission`'s global-grant branch regardless of which primitive gates the route), which is why this passed the branch's 7-pass, multi-agent governance run before an adversarial review of the branch caught it.

This migration also closed a **second, load-bearing gap it exposed**: `Enrollment:Read` is the first `kTopologyFloor`-floored securable ever routed through `require_fleet_read`. Unlike `require_permission`'s legacy (RBAC-off) branch, `require_fleet_read`'s subordinate primitive, `RbacStore::authorize_list_read`, has no floor concept of its own by design (a data-layer primitive must not depend on `Session`) — its own legacy-open branch returns `AdmitAll` unconditionally once RBAC enforcement is off, with no way to distinguish an admin session from any other authenticated one. Every prior `require_fleet_read` caller (`Inventory`/`Execution`/`Response`/`Schedule:Read`) is unfloored, so this gap was latent, not exercised, until now — and `require_list_read`'s own doc comment (`auth_routes.hpp`) had already named the identical risk as something "a FUTURE floored securable... must re-apply explicitly." Fixed inside `require_fleet_read` itself (`authz_gates.cpp`), not as a route-level bolt-on: a pre-check mirroring `require_permission`'s own legacy-branch floor logic (same audit-reason prefix `"topology floor: "`, same `yuzu_auth_topology_floor_denied_total` counter) now runs before the management-group axis whenever RBAC enforcement is off, denying a non-admin session on any floored pair. Coverage: `tests/unit/server/test_authz_gates.cpp` (RBAC-off + floored securable, non-admin-denied and admin-admitted); `tests/unit/server/test_enrollment_directory_routes.cpp` (route-level scope-filtering, including the admitted-empty-not-403 case that is the whole point of the fix).

**Sixth migration (the #3526 workflow executions LIST fragment and MCP `summarize_working_set` `kind=execution`, #4753): hardening plus a capability change, NOT the closure of a reachable confinement leak.** An author-run reachability probe (run by a subagent of the authoring session, not independently adjudicated; the JIT-elevated case was checked by code reading only; committed as evidence: `docs/security-reviews/3526-confinement-reachability-probe-2026-10-05.md`, with its `.patch` and `.results.txt`) drove the real `require_permission`/`require_fleet_read` and found nothing served through the old gate on either surface that the unconfined `GET /api/v1/executions` would not serve the same principal, with RBAC on or off (with RBAC off every non-service, non-engine caller whose tier allows it is unconfined by design; an engine principal is refused with 403); the committed tests below prove only the NEW behaviour. **Confinement on these two surfaces is effective only with RBAC enforcement ON:** with RBAC off (the shipped default) both are unconfined for every authenticated non-service, non-engine caller whose tier allows it (an engine principal is refused with 403 with RBAC off), identical to `GET /api/v1/executions`, and a service-scoped token is refused (`403` on the REST and MCP surfaces; the fragment renders the permission note described below). The analysis is that both sat behind a plain `(Execution, Read)` gate that only a principal holding a GLOBAL grant passes (it reads `principal_roles`/group membership and never joins management-group assignments), and a global grant is unfiltered under `authorize_list_read` (#1715(b)) in any case, so every caller the old gate admitted already received exactly what the v1 twin serves. Earlier wording in the `GET /api/v1/executions` source comment (`rest_api_v1.cpp`) and in its served OpenAPI description called the fragment "a real, documented confinement gap"; that overstated it. What existed was a capability gap (a group-scoped-only operator got 403 where the v1 twin served them a confined view) and a latent trap (if #2665, a group DENY overriding a global ALLOW, is ever scheduled, "plain-admit" stops being a subset of "admit-all" and the unconfined read would become live). Both surfaces now use `fleet_read_fn`/`fleet_read_fn_` (`require_fleet_read`) as the SOLE gate on that pair, with the `execution_scope_rules.hpp` owner-or-visible rule and `confined_projection` counts the v1 twin uses. The fragment pushes the scope into SQL before its LIMIT (`query_executions_checked`), recomputes counters and `last_error_detail` (preview AND `title=` attribute) from in-scope agent rows, and answers a store failure with an honest degrade note, never "No executions yet" (rendered at HTTP 200 with a `data-degraded` attribute, because the dashboard htmx config drops `4xx`/`5xx` bodies and a refusal left the panel on "Loading..."). When the gate itself refuses, it still writes its audit row, and the fragment then replaces the response: a gate `503` (RBAC, management-group or tag store unavailable, or the `ITServiceOwner` ceiling read degraded) becomes an HTTP `200` `data-degraded="gate"` note and a gate `403` becomes an HTTP `200` `data-denied="true"` note with no reason text; a `401` passes through unchanged. `GET /api/v1/executions` and the MCP twins keep the real `403`/`503`, so an HTTP-status monitor of the fragment no longer sees gate refusals (the audit rows and `yuzu_server_rbac_read_degrade_total` for the ceiling case are the signals). It also bounds the per-execution agent-status read to the caller's visible agents in SQL (`get_agent_statuses_for_executions_checked`'s optional `visible_agents`), so a confined caller does not read every agent row of a fleet-wide execution; the served result is identical because `execution_visible`/`confined_projection` ignore out-of-scope rows. MCP `summarize_working_set` reads through `get_execution_checked` (a degrade is an error with `retry_after_ms`, not "was not found") and a confined-out execution reads exactly like an absent one: same narrative, a `denied` audit row, no `success` row, for a CONFINED caller (the absent case now also audits `denied` for them, matching `get_execution_status`'s audit row, although that twin returns an error where this tool returns a success-shaped "was not found" result). An UNCONFINED caller's absent id stays an audited `success`: no denial occurred, and the caller never sees the audit row, so the split is not an existence oracle. The `denied` row's id is passed through `audit_token` and capped at 128 bytes. **Admission change, stated plainly, and different on the two surfaces.** On the FRAGMENT, a group-scoped-only operator now gets a confined 200 where it got 403, and a service-scoped token gets a confined 200 where the flip gave it 403 (the same admission shape `/fragments/executions/{id}/detail` already has), limited to executions that touched an in-scope agent (see the owner-disjunct point below), but the service-token 200 holds only with RBAC enforcement ON (`authz_gates.cpp` still refuses with 403 "service-scoped tokens require RBAC to be enabled" with enforcement off, shown on the fragment as the permission note) and a reachable `TagStore` (a missing or degraded one is a 503, `retry_after_ms` 5000, shown on the fragment as the `gate` note; `server.cpp` refuses to boot without it in production). On MCP `summarize_working_set` the plain `perm_fn(Infrastructure, Read)` stays the FIRST gate, so a group-scoped-only operator still gets 403 there; only a caller with a GLOBAL `Infrastructure:Read` plus a group-scoped `Execution:Read` is newly admitted to the confined execution view. **There is no admission change for a caller holding a global grant; the degrade and audit behaviour changes for every caller, and so does one new prerequisite:** `require_fleet_read` answers a retryable 503 whenever the RBAC store is not open (to every caller except a JIT-elevated non-service session, which returns before any store check) or the management-group store is not open (to every caller except an elevated session and an engine principal, which returns before that check), including to a global administrator; the old plain gate never needed the management-group store. Two smaller points: ordinary callers keep the owner disjunct (`dispatched_by == username`) on the fragment, but it is SUPPRESSED for service-scoped sessions, because a service-scoped token's session username is its MINTER and the disjunct would otherwise list every execution the minter dispatched, outside the service scope (the empty-username fail-closed guard is kept); the same minter-keyed disjunct was live for service-scoped tokens on every other execution surface until #5557 closed it there too, by taking the ownership key from `execution_owner_key(session)` (empty for a service-scoped session; see clause (7) at the end of this section), so a service-scoped token sees an execution only once an agent in its service scope has a status row for it, with no dispatch-time attribution; and the row status badge stays the fleet aggregate while the counters are projected (parity with the REST twin, SSE and the MCP detail view). A service-scoped token is also subject to the `ITServiceOwner` authority ceiling that `require_fleet_read` applies on this gate (PR #5546; see the next paragraph), which the Sixth migration relies on and does not add. MCP `summarize_working_set` stays `ServiceScopeClass::denied` (pinned by a test) because `kind=agent` and `kind=fleet` have no real mechanism on the service-scope axis and `confined` requires one for EVERY kind (clause 3). **Still unconfined, tracked:** `summarize_working_set` `kind=fleet` and `kind=result_set` return the whole-registry agent count from `agents_fn()` with no per-caller scope (the tool's top gate is `Infrastructure:Read`; tracked in #4753, whose checklist, including `kind=fleet` and `get_fleet_posture_fast`, stays open: the Sixth migration covers only `kind=execution`). The same whole-registry branch is also reached by `kind=execution` or `kind=agent` with an EMPTY id, or when the execution tracker is unavailable (not separately tracked). REST `GET /api/v1/execution-statistics/agents` and its MCP twin `get_execution_statistics_by_agent` are #3526's other half, migrated onto the same chokepoint (see "Execution-statistics per-agent rollup (#3526)" above). Coverage: `tests/unit/server/test_workflow_executions_list_authz.cpp` drives the real `require_fleet_read` over a real `RbacStore`/`ManagementGroupStore`/`ApiTokenStore`/`TagStore`.

**Operate pages built on the same gate (Executions and Approvals).** The `/executions` page's fleet statistics strip (today, all time, device success rate, average duration) is rendered only when `require_fleet_read` returns no scope, i.e. for unconfined operators, because `ExecutionTracker::get_fleet_summary_checked` is fleet-wide and cannot be projected to a scope; a confined caller gets no strip and a store failure omits it rather than printing zeros. The page's Cancel button is rendered enabled for a live execution only when a render-only probe of `Execution:Execute` passes (the detail read itself already required `Execution:Read`); a caller without the grant sees it disabled, an unprobed render leaves it enabled, and the cancel route re-checks both permissions, so the probe is never an authorization decision. The list route does not audit, so the strip adds no audit row.

**Operate pages (`view=page`).** The Executions and Approvals page views sit behind the same admission prelude as the fragments they extend and receive only projected rows and the redaction constant; the Approvals page keeps the bare `Approval:Read` namespace gate, since approvals are workflow rows and not per-agent fleet data. The Workflows page's definitions fragment is gated by `Workflow:Read` through `perm_fn` alone (never stacked with `fleet_read_fn`) and reads the instruction store only behind a render-only `InstructionDefinition:Read` probe, so a role holding `Workflow:Read` without it is shown ids and labels only (the run detail follows the same rule for step titles). The same fragment probes `Workflow:Execute`, `Workflow:Write` and `Workflow:Delete` once per render to decide which controls to offer (Run now, New workflow, Delete workflow); a probe is never an authorization decision and each write route re-checks its own grant, with one `auth.permission_required` audit row per refused probe (a supervised-tier MCP token's approval-gated pairs, Execute and Delete, are decided from the session without probing, so a render writes no `auth.approval_required` row for it, and Run now is disabled with the tier as its reason; the execute route itself writes the one `auth.approval_required` row for the refusal); its Schedules panel is the existing two-stage schedule gate, with the owner decision made server-side and only a boolean sent to the page, and probes `Schedule:Write`, `Execution:Execute` and `Schedule:Delete` once per render for the Enable, Disable, Delete and New schedule controls (the owner-scoped write routes remain the gate and answer 200 when they change nothing, so the page re-reads the stored state). The run fragments (`/fragments/workflow-runs`, `/fragments/workflow-runs/{id}`) are gated by `fleet_read_fn(Workflow, Read)` alone, never stacked with `perm_fn`, hand its scope to the store (list) or to `workflow_execution_visible` and the confined projections (detail), answer a hidden and an unknown run id with identical bytes, and audit the detail read as `workflow_execution.detail.fetch`.
**Seventh migration (the workflow RUN list, `GET /api/v1/workflow-executions` + MCP `list_workflow_executions`): a new surface born on the chokepoint, not a migration of an existing one.** `Workflow:Read` through `require_fleet_read` is its sole gate (never stacked with `perm_fn` on the same pair), and the composed scope is passed to the `WorkflowApi` seam as a required argument, where `WorkflowEngine::query_executions_page` applies it in SQL BEFORE `ORDER BY`/`LIMIT` (ADR-0017 INV-3): a run is returned only if at least one string element of its `agent_ids_json` is in scope, so a hidden run never takes a page slot, and `next_cursor` is always the position of a row the caller was served. The SQL image of `workflow_execution_visible()` fails closed the same way (malformed, empty or non-array `agent_ids_json` is invisible to a confined caller) and is pinned against the C++ predicate over a corpus; it is not a byte-for-byte image, because PostgreSQL's jsonb and nlohmann accept different JSON, and each divergence is recorded with its direction in the store's tests. A document jsonb refuses (a `\u0000` escape, a UTF-8 byte-order mark) is invisible to a confined caller in the list while the detail route's nlohmann parse would still show it, the safe direction. A document jsonb accepts but nlohmann rejects (a number past double range, `["a1",1e400]`) is shown by the list to a caller whose scope holds `a1` while the detail route answers not-found for it: a listed run the caller cannot open, never an out-of-scope run, since the shown run always names an in-scope agent; in `latest_per_workflow` mode it can also change which run a workflow's latest is. Only a write that bypasses the engine can store either shape (`execute()` writes a JSON array of strings, which both parsers read identically). Workflow runs carry no dispatcher column, so there is no owner disjunct and #5557's defect class (a service token inheriting its minter's own runs) cannot occur. Rows are metadata only (no agent ids, step results, `agents_reached`), and `pagination.total` is the page's row count, never a fleet-wide count, so neither leaks fleet size or out-of-scope existence. `kServiceScopeGlobalSafe` stays empty; the MCP row is `ServiceScopeClass::confined` (a real downstream mechanism exists), and `Workflow:Read` is deliberately NOT in the authorization-topology floor: a run list is operational metadata, not authorization topology. A successful list writes no audit row (metadata, like `GET /api/v1/executions`); a refusal is audited by the gate as `auth.fleet_read_required`; MCP writes only the generic `mcp.list_workflow_executions` row. The confined predicate parses `agent_ids_json` per candidate row and `workflow_executions` has no `started_at` index, so the read runs under a 1.5 s `SET LOCAL statement_timeout` and a timeout is an honest `503`, never a short or empty page.

**`require_fleet_read` now applies the `ITServiceOwner` authority ceiling on its service axis (found while working #3526, which stays open for other surfaces).** Before this change `require_fleet_read`'s service-scoped branch checked only that RBAC enforcement is in effect and then met the minter's `authorize_list_read` result with the service tag set; unlike `AuthRoutes::require_permission` it never asked whether the `ITServiceOwner` role itself holds the pair. It now does, at `authz_gates.cpp` right after the "service-scoped tokens require RBAC to be enabled" check, through ONE shared helper, `authz::service_ceiling_check` (declared in `authz_gates.hpp`, defined in `authz_gates.cpp`), which `require_permission` and `require_scoped_permission` (`auth_routes.cpp`) now call too. The helper asks `RbacStore::role_permission_allowed_checked("ITServiceOwner", ...)`, the one read, which fetches the single `role_permissions` row for the pair (`SELECT effect` keyed by role, securable and operation, the table's primary key) rather than every row of the role, and returns a tri-state: Admit (an `allow` row), Deny (an explicit `deny` row, any other effect text, or the pair absent, which is also how an operator revoke looks), Degraded (the checked read failed). **That read is breaker-gated and short-budget:** it asks the RBAC authz breaker for admission first, acquires with `kAuthzAcquireTimeout` (250 ms) and reports its outcome to the breaker, so a degraded store fails fast and, once the breaker is open, requests are answered without touching the pool. Before this change the read acquired with `kReadTimeout` (2000 ms) and was not breaker-gated, but `PgPool` clamps a bounded acquire to `min(timeout, 500 ms)` when the pool is already saturated at entry (`saturated_fast_fail`, `pg_pool.hpp`), so on a saturated pool the wait was about 500 ms, not 2 s (a pool that saturated only after the call entered it was bounded by the full 2 s). The change therefore lowers that bound from up to 500 ms to up to 250 ms and adds breaker shedding. An open breaker is reported as "circuit breaker open", which `authz::ceiling_degrade_reason` counts under `pool_acquire_timeout`. The breaker bounds how many requests wait, not how long an already admitted read holds its connection: a read that has acquired one can still wait up to the pool's `lock_timeout` (10 s default) or `statement_timeout` (30 s default) before failing; on a dark network path (no reply at all) the wait is bounded instead by the pool's `tcp_user_timeout` (10 s, per `pg_pool.hpp`: confirmed on Linux, unconfirmed on Windows, a no-op on macOS), and until two failures have returned, up to the pool size (16 by default, `--postgres-pool-size`) of these reads can each hold a connection for that long. **The breaker is shared with operator permission checks:** the ceiling read's failures feed the same per-replica RBAC authz breaker as `check_permission`, `user_rbac_group_names_checked` and `role_effects_for`, so a degraded store seen through service-scoped tokens can open it, and an open breaker denies operators' cache-miss permission checks too (fail closed; a cache hit is still served). The `require_permission` and `require_scoped_permission` sibling gates use the same 250 ms budget behind that breaker; before, they acquired with `kReadTimeout` (2000 ms), clamped by the pool to 500 ms when it was saturated at entry, and were not breaker-gated. **Degraded is a retryable `503` only where a retry can succeed.** On `require_fleet_read` and `require_scoped_permission`, a Degraded verdict (the checked read failed) is a retryable `503` (`retry_after_ms` 5000, no `.permission`, `yuzu_server_rbac_read_degrade_total{reason}` incremented with `pool_acquire_timeout` or `query_error`, and an audit row whose detail says the read degraded: `auth.fleet_read_required` / "fleet read blocked: RBAC read degraded resolving the ITServiceOwner ceiling for <pair>", `auth.scoped_permission_required` / "service-scoped token blocked: RBAC read degraded resolving the ITServiceOwner ceiling"), produced by ONE shared private helper, `AuthRoutes::respond_ceiling_degraded` (`authz_gates.cpp`), because an outage is not a missing grant and the caller can retry. Before this change `require_scoped_permission` answered Degraded with the same `403` as Deny and recorded no degrade metric. `require_permission` does NOT answer `503`: its service-scope allow-list (`kServiceScopeGlobalSafe`) is empty, so no pair is admitted whatever the ceiling read returns, and a retry hint would advertise a recovery that cannot happen. A Degraded verdict there continues to the allow-list check and is answered by the same default-deny `403` (audit "service-scoped token blocked: default-deny (<pair> not on the service-scope global-safe allow-list)", `yuzu_auth_service_scope_default_denied_total` incremented) as a healthy read, with no `retry_after_ms` and no `yuzu_server_rbac_read_degrade_total` increment; the one difference is in the audit detail, which ends with "; ceiling read degraded" after a failed read and does not after a healthy one, so an outage is visible in that row. A guard at the point where the allow-list would admit answers the `503` instead, so a future populated allow-list can never admit on a failed ceiling read; it is unreachable in production (the allow-list is empty) and is pinned by a test that populates the allow-list through its test override. Every case fails CLOSED; a definitive deny stays `403` on all three gates with different bodies and audit rows (`require_fleet_read`: "does not grant <pair> (the ITServiceOwner role does not hold it)" / `auth.fleet_read_required`; `require_permission` / `require_scoped_permission` keep their own bodies and the audit detail "service-scoped token blocked: lacks ITServiceOwner permission"). The `403` body reads `service-scoped token does not grant <securable>:<operation> (the ITServiceOwner role does not hold it)` and omits `.permission` (clause 5: granting the pair to the minter would not admit this caller); the audit row is `auth.fleet_read_required` / `denied` / `fleet read blocked: service-scoped token lacks ITServiceOwner permission <pair>`. Branch order is unchanged (elevated, engine, mcp_tier, service, RBAC, legacy; the `mcp_tier` branch still never admits on its own), and `kServiceScopeGlobalSafe` is neither applied nor widened here: that allow-list guards routes that return fleet-wide data UNCONFINED, whereas this gate's service axis always narrows to the tagged set. **Behaviour with the seeded defaults:** unchanged for every securable the seeded `ITServiceOwner` role holds (`Infrastructure`, `Execution`, `Response`, `Policy`, `GuaranteedState`, `Inventory` and `Tag`, all five CRUD operations, plus `Workflow:Read`), which is eight of the nine pairs the routes below pass: `Enrollment:Read` is the one not seeded (`ITServiceOwner` does NOT hold it), so a service-scoped token is now refused (`403`) on `GET /api/v1/enrollment/pending-agents`, where before it received the minter's pending-agent view narrowed to the service's tagged agents (a deliberate tightening, the same answer `require_permission` gives). **Behaviour under a non-default revocation** (a pair absent from `ITServiceOwner`: `RbacStore::remove_permission` records the removal in `revoked_seed_defaults` so a reboot does not re-seed it, but no REST, MCP or CLI surface calls it today, and a direct database `DELETE` of the row is re-seeded at the next boot unless the pair is recorded in `revoked_seed_defaults`): service-scoped tokens are refused on EVERY route that gates on that pair through `require_fleet_read`, even when the minter keeps the grant and the tag meet would admit; non-service callers, elevated sessions and engine principals are unaffected. The constrained callers are every call site of `fleet_read_fn`/`require_fleet_read` in `server/core/src` (grep for those two names; over 50 sites). The securables they pass, all with `Read`, are `Execution` (the executions drawer's `/fragments/executions/{id}/detail` fragment, the legacy `/api/executions*` routes (the GET routes, and the POST `/rerun` and `/cancel` routes, which call `fleet_read_fn` after `perm_fn("Execution", "Execute")`; a service token never gets past that first gate because `kServiceScopeGlobalSafe` is empty), `GET /api/v1/executions` and its `/{id}`, `/children` and `/api/v1/events` twins), `Response`, `Inventory`, `Infrastructure`, `Policy`, `GuaranteedState`, `Workflow`, `Tag` (the fleet-wide tag reads of the ninth migration below) and `Enrollment`. MCP tools on `fleet_read_fn_` whose C8 class is `confined` reach the same check; the ones that are `denied` at C8 never get that far for a service token. Coverage: `tests/unit/server/test_authz_gates.cpp` (ceiling absent is `403` although the minter holds the grant and the tag meet would admit, with a non-service control and a pair-specific control; a degraded permission read is `503` with `retry_after_ms`, the degrade metric and a truthful audit row on `require_fleet_read` and `require_scoped_permission`, while `require_permission` answers its default-deny `403` with no retry hint and no degrade count, and its audit detail ends with the "; ceiling read degraded" marker that the healthy default-deny row lacks; a definitive deny stays `403` on all three (explicit `deny` row included), a service token through an MCP tier is not admitted by the ceiling on its own, and a table-driven pass over the nine fleet-read securables (`Tag` included) incl. the `Enrollment:Read` refusal, and a starved pool that trips the authz breaker so the real gate answers `503` under the `pool_acquire_timeout` label) and `tests/unit/server/test_fleet_read_ceiling_routes_authz.cpp` (the same revocation through three real `(Execution, Read)` routes: the detail fragment, legacy `/api/executions` and `GET /api/v1/executions`; the `Enrollment:Read` refusal through the real enrollment route; and one real route each for `Response`, `Inventory`, `Infrastructure` and `GuaranteedState`, each answering the ceiling for exactly its own pair).

**`GET /api/v1/upload-grants` refuses a service-scoped token (found while working #3526).** That route's only gate was `list_read_fn(session->username)`, which evaluates the MINTER's username, so a service-scoped token inherited its minter's `UploadGrant:Read` view (every grant, for a minter holding a global grant); it is not a `require_fleet_read` route. `file_retrieval_routes.cpp`'s `register_list` now refuses a service-scoped session with `403` before the store or the list-admit resolver is touched, through the shared `deny_service_scoped_session` closure (audit `upload_grant.list.access_denied`; no `.permission`, because no grant would admit the caller; `register_file_retrieval_routes` throws `std::invalid_argument` at registration if the closure is unbound, and a bound closure that writes no response still gets the route's generic `403`). It matches the MCP twin `list_upload_grants`. Coverage: `tests/unit/server/test_upload_grants_service_scope.cpp`. This is an explicit service-scope deny on one `authorize_list_read` caller, shaped like the ADR-1006 §3e explicit denies (although this route did have a gate: it evaluated the minter's username, so the service token inherited the minter's view). It is not the §3d supersede-to-intersect migration, which stays deferred for the `authorize_list_read` callers, this one included (see `docs/security-reviews/service-scope-phase2-migrations-2026-08.md`).

**`GET /api/v1/upload-grants` applies the engine default-deny gate, and the username-keyed visibility resolvers are engine-aware.** An engine principal's only authority is an explicit RBAC grant, so the legacy-open fallback (RBAC off) must never apply to it. `register_list` clears `require_permission(UploadGrant, Read)` for an engine session before the list resolver runs (`403` RBAC off or no grant, including a stale cached-disabled view (this plain `require_permission` gate is deny-on-degrade, #6437), `503` store unavailable, `403` when `perm_fn` is unwired), matching the MCP twin. The shared resolvers carry the same rule so a route that reaches one without a gate in front inherits it: `authz::compose_exec_visible` (`ExecVisibleFacts::principal_is_engine`) returns deny-all, and `RbacStore::authorize_list_read`, `ManagementGroupStore::get_visible_agents`, `schedule_arming_permitted`, and the resolvers in `engine_aware_visibility.hpp` (`dispatch_permission`, `response_agent_in_scope`, `visible_agents_json`, `infrastructure_visible_set`, `response_visible_set`, bound by `server.cpp`, plus the exec-visible derivations) refuse or return no agents. The engine test for a username is structural: `authz::is_engine_principal_name` (the reserved `engine:` prefix, which no human account can hold); a new username-keyed resolver must take the same fact. The sweep for remaining resolvers was by `rbac_enforcement_in_effect`, `authorize_list_read` and `get_visible_agents` call sites, not an exhaustive proof. Coverage: the resolver bodies for `dispatch_has_permission`, `response_agent_in_scope`, `get_visible_agents_json`, `visible_set_fn` and `response_visible_set_fn` live in `engine_aware_visibility.hpp` (free functions over the stores, bound into the route seams by `server.cpp`) and are tested behaviourally against real stores in `test_engine_aware_visibility.cpp`: with RBAC off each case compares an engine with a human under the same facts, and with RBAC on the cases pin the grant-versus-no-grant behaviour. The pure composer, `authorize_list_read`, `get_visible_agents` and `schedule_arming_permitted` have behavioural tests (`test_authz_model.cpp`, `test_management_group_store.cpp`, `test_operator_surface_twins.cpp`). Those cases also cover an absent RBAC store (no resolver returns the whole fleet: the permission resolvers deny, and a group member sees at most their group's agents) and pin the two store refusals that keep an engine from ever holding a confined view (scoped role assignment and group membership). Each resolver makes one enforcement read of its own, so its own admission branch uses one snapshot (`ManagementGroupStore::get_visible_agents` keeps its own RBAC probe, so for a human the two reads can still differ across a toggle, as before; an engine stays empty on both because that method refuses the `engine:` prefix when RBAC is off); `test_store_wiring_order.cpp` pins that read count per function in the header (counting `rbac_enforcement_in_effect`, `rbac_enforcement_label` and `is_rbac_enabled`, so a read through another helper would not be seen), because a timing test could not fail on the defect. `server.cpp` itself, which is not unit-constructible, is pinned by a source-presence test in the same file that matches each seam as a whole (the enclosing member or lambda, then its single delegation with the rbac and management-group stores in order); the same file counts the places each seam is handed on (the two route registrations that take `visible_set_fn`, the two dispatch lambdas that take `dispatch_has_permission`, and the response-visible-set seam through its own case); that catches a dropped or re-inlined binding, a wrong or swapped store, and a delegation in dead code, but not a delegation wrapped in a block comment or `#if 0`, and not a route rebound to a different resolver that keeps the same use-site count. With enforcement on and no management-group store, a caller without a global grant gets deny or empty (a global grant still sees the fleet). Not covered: a fresh run of the header under MSVC outside CI.

**Eighth migration (the generic inventory reads: `GET /api/v1/inventory/tables`, `GET /api/v1/inventory/{agent_id}/{plugin}`, `POST /api/v1/inventory/query`, `POST /api/v1/inventory/evaluate`, the legacy `/api/inventory/*` routes, and MCP `query_inventory`, `list_inventory_tables` and `get_agent_inventory`): onto `require_fleet_read` for the management-group axis only, NOT a service-scope `confined` mapping.** Each is gated solely by `require_fleet_read` on `Inventory:Read` (the MCP tools moved from `Infrastructure:Read`), and the gate's scope is pushed into the store query as the `InventoryAgentScope` argument (an `std::optional<std::vector<std::string>>`, required with no default on `query`, `get`, `get_agent_inventory` and `list_tables`; `nullopt` is unrestricted and a present empty list is deny-all), so the keyset position and LIMIT apply after confinement and a group-only caller is admitted with a filtered answer instead of a `403`. The generic blob store has no per-service confinement mechanism, and `Inventory` is inside the `ITServiceOwner` ceiling, so the gate alone would ADMIT a narrowed service-scoped token: every REST handler therefore runs the service-scoped deny FIRST (audit action `inventory.generic.access_denied`), `POST /api/v1/inventory/evaluate` included (it used to admit one), `kServiceScopeGlobalSafe` stays empty and the MCP `ServiceScopeClass` of all three tools stays `denied`. The deny-first order (deny, unwired gate, gate) is pinned by the real-gate tests in `test_rest_inventory_real_gate_authz.cpp` and `test_mcp_server.cpp`. Confinement exists only while RBAC enforcement is on: with it off the gate admits every non-engine caller unconfined, as on every `require_fleet_read` route. One reader is deliberately not on the gate: the Software page's "Inventory sources" panel (`GET /fragments/inventory/sources`, the HTML twin of `GET /api/v1/inventory/tables`) asks a GLOBAL `Inventory:Read` probe and then reads the unconfined `list_tables(std::nullopt)`, so a management-group-confined caller gets a note instead of a scoped list; `tests/test_inventory_scope_wiring_lexical.py` allow-lists that one site and fails a new unconfined call elsewhere (a best-effort lexical check, not a control-flow proof).

**Ninth migration (the fleet-wide tag reads: `POST /api/tags/query`, `POST /api/v1/tags/query`, `GET /api/v1/tag-compliance` and MCP `search_agents_by_tag`): onto `require_fleet_read` for the management-group axis only, NOT a service-scope `confined` mapping.** Each is gated solely by `require_fleet_read` on `Tag:Read` (never stacked with `perm_fn`, whose global-only check would refuse the group-scoped holder the gate admits). The tag store answers fleet-wide and the handler filters the returned ids through `authz::in_scope` against the gate's scope (`nullopt` unrestricted, a present empty set deny-all); the scope is not pushed into the tag store query, so the keyset and the cost are those of the unconfined read. `Tag` is inside the `ITServiceOwner` ceiling, so the gate alone would ADMIT a narrowed service-scoped token: the REST handlers therefore run the service-scoped deny FIRST (`deny_fleet_wide_service_scoped`, audit actions `tag.query.access_denied` and `tag.compliance.access_denied`; the legacy route's `deny_service_scoped_fn` writes `tag.query.access_denied`), `kServiceScopeGlobalSafe` stays empty and the MCP `ServiceScopeClass` of `search_agents_by_tag` stays `denied` (the two-element permission row), so REST and MCP agree on the gate pair and the confinement class. The deny-first order holds on the two v1 surfaces and is pinned by the route tests: v1 REST runs (deny, unwired gate, gate) and MCP runs (the C8 class gate, unwired gate, gate); the legacy `POST /api/tags/query` runs (either closure unwired, deny, gate), so an unwired closure answers `503` before the deny is consulted. All three orders fail closed. Existence signal: `GET /api/v1/tag-compliance` reports `devices_omitted` (a count of withheld agents with a gap, never an identity; `0` for an unconfined caller; its output is not built from a caller-chosen predicate); the two tag queries report no count, because the match predicate is the caller's own and a count would be an oracle for tags on agents outside its scope (owner ruling 2026-12-15): `POST /api/v1/tags/query` and MCP report `scope_basis: "authority_scoped"` only, the `list_agents` precedent, and the legacy route reports none (frozen shape). A tag store that cannot be read is a `503`, never an empty list (#3097: the answer feeds targeting decisions); `GET /api/v1/tag-compliance`, `POST /api/v1/tags/query` and the MCP tool carry `retry_after_ms: 5000` on it, and the frozen legacy `POST /api/tags/query` keeps its old body without one. The migration adds one failure mode for every caller except an engine principal or a JIT-elevated session (an elevated session returns unrestricted authority at the top of `require_fleet_read`, before the store is consulted): a null or not-open management-group store makes the gate answer `503` where the bare `Tag:Read` check used to answer from the tag store alone. The single-agent reads (`GET /api/tags`, `GET /api/v1/tags`, MCP `get_tags`) are deliberately NOT migrated and stay on the global `Tag:Read` check; they are the same defect class and are left to a follow-up. The dashboard panel behind Settings, Compliance by tag (`/fragments/settings/tag-compliance`) is not migrated either and keeps the global `Tag:Read` check, so a group-scoped operator is admitted to `GET /api/v1/tag-compliance` but refused by that panel: stricter than the REST twin, so safe, and tracked as a follow-up. **Rulings (owner, 2026-12-15):** service-scoped tokens stay DENIED on all four reads, and the two tag queries return no withheld-agent count (`scope_basis` only), while `GET /api/v1/tag-compliance` keeps `devices_omitted`. Confinement exists only while RBAC enforcement is on: with it off the gate admits every non-engine caller unconfined, as on every `require_fleet_read` route.

**Consequences accepted for v1 (recorded, not oversights):** fleet-wide aggregates with no per-agent identity (e.g. `get_dex_perf_fleet`, `get_network_fleet`) stay `denied` at C8 — a `confined` label with no real downstream mechanism would be an unenforced claim; re-admission is a Phase 2 `kServiceScopeGlobalSafe` entry with security-guardian sign-off, not an inferred-safe classification during a routine change. Service-tag writes (whoever sets an agent's `service` tag moves scope) are hardened as of #3289 — a service-scoped session is denied, value-blind, before writing/deleting the `service` key at every REST/legacy-dashboard/MCP tag-mutation site, and the agent's own gRPC `Register` sync path no longer accepts an agent-claimed `service` value at all; plain `Tag:Write`/`Tag:Delete` remains sufficient for non-service-scoped (already fleet-scoped) holders. A related but distinct gap — a live agent's in-memory self-reported tags shadowing the store during scope-DSL evaluation — was tracked separately as #3295 and is now closed: `evaluate_scope`'s `tag:<key>` resolver is store-first (a TagStore row of any source wins over a connected agent's live claim; the session value answers only when the store has no row at all), and `register_agent` drops an agent-claimed `service` key from the session at ingest. No cached derived confinement sets. Dispatch's supersede→intersect migration (§3d, four `authorize_list_read` callers) is deferred, not part of this PR. **Bootstrap note:** an empty-cohort service token cannot bootstrap its own scope via any route — and since #3289, neither can an agent via its own Register sync; onboarding a brand-new service still needs an interactive/unscoped path; see `docs/user-manual/authentication.md`.

**Known-but-unfixed instances predating this PR** were tracked as GitHub issues #3123 (device discovery), #3124 (response/execution data), #3125 (inventory data) — this PR proposes closing them as fixed-by-flip (every instance they list reaches `require_permission`/`require_scoped_permission`, which now denies by default), pending review; per the issue-standard, automation does not close a `security`-labelled issue unilaterally. Check each issue's current body before citing an instance count from it historically — issues were edited down as fixes landed elsewhere.

**Clause (7): execution ownership is never keyed on a service-scoped session's `username`, and neither list gate returns unrestricted authority to a service-scoped session (#5557).** A service-scoped token's resolved session carries its MINTING account as `username` (`synthesize_token_session` sets `synth.username = api_token.principal_id`). Every ownership-based admission to an execution (the "the caller dispatched it" disjunct) compared `Execution::dispatched_by` with that name, so a service-scoped credential saw every execution its minter had dispatched, including executions on agents outside the service scope (id, definition, status, `dispatched_by` and timing; the counters were projected). The invariants that close it and must stay closed:
1. **One key.** Every execution VISIBILITY or MUTATION-ADMISSION decision takes its ownership key from `execution_owner_key(session)` (`execution_scope_rules.hpp`) and nothing else. The key is empty for a session with a non-empty `token_scope_service` (the service scope is tested first, so a corrupted engine row that also carries a scope gets the empty key too) and for an empty username; otherwise it is the session's own `username`. `ExecutionOwnerKey` has no public constructor from a string, so a route cannot build a key from `session->username`, and the engaged scope a list or children read pushes into SQL is built only by `confined_list_scope(owner, scope)`, never by filling `ExecutionListScope::owner` in a route. The one other exit from the key to a string is `owner_only_filter(owner)`, the value for `ExecutionQuery::dispatched_by` (an exact-match narrowing, where an empty key would mean no filter at all), used only for a confined caller whose key is known non-empty; a service-scoped session never takes it. The surfaces keyed on it: legacy `GET /api/executions` and its `{id}`, `/summary`, `/agents` and `/children`; `GET /api/v1/executions`, `/{id}`, `/children` and `/targets`; `GET /api/v1/events`; the executions list and detail fragments and `GET /sse/executions/{id}`; MCP `get_execution_status`, `get_execution_children`, `get_execution_targets`, `list_executions` and `summarize_working_set` `kind=execution` (a service-scoped token is denied that last tool by its service-scope class, so the key there only serves other callers); and the cancel and rerun admission (`ExecutionMutationRequest::owner`, read by `apply_execution_mutation` and the two legacy routes).
2. **Real identity is unchanged.** `session->username` stays the real principal for audit rows, for `dispatched_by` on writes (`mark_cancelled`, `create_rerun`), for the empty-username fail-closed guards and for stream budgets. The key is a visibility input, not an identity, and an empty-username guard is never moved onto `key.empty()`.
3. **What a service-scoped credential sees.** Only an execution with a status row (`agent_exec_status`, written when an agent's response arrives) for an agent in its service scope, with the counters and error text projected to those agents. An execution that has no in-scope status row yet, including one the minting account has just dispatched, reads as not found on each surface (the same response an execution that does not exist gets), except on the per-target list below. A service scope with no tagged agent is admitted with an engaged-empty scope and sees nothing. The per-target list (`GET /api/v1/executions/{id}/targets` and MCP `get_execution_targets`) is the one read that also admits a service-scoped credential on a target row (`execution_target`) of an agent in its service scope, because a device dispatch never reached has a target row and no status row (`execution_targets_visible`, `execution_scope_rules.hpp`): it serves only the rows of in-scope agents, with `population` null, and a run with no in-scope target row reads as not found there too. A confined caller admitted by owning the run, its dispatcher, who sees none of its targets is the exception: it gets an empty page (`targets_state` `recorded`), not a not-found answer. This is deliberate and adds no dispatch-time attribution. An execution it can see still carries the dispatching operator's username in `dispatched_by` (REST v1, the dashboard and a management-group-confined caller already showed it, and MCP `list_executions` and `get_execution_status` now match), and `rerun_of` and `parent_id` can name an execution it cannot see. Visibility is evidence-based and decided per request against the agents currently tagged with the service (`tag_store_->agents_with_tag` in `authz_gates.cpp`), so it is retroactive when an agent is retagged into the service, and a list read and a detail read are not snapshot-consistent. Each not-found answer writes a `denied` audit row under the surface's own verb (`execution.detail.fetch`, `execution.read`, `execution.detail.view`, `execution.live_subscribe`, `api.v1.events.subscribe`, `execution.targets.fetch`, `mcp.get_execution_status`), one per request with no throttle. **Widening `kServiceScopeGlobalSafe` for `Response:Read`, `Schedule:Read` or `Execution:Execute` must re-review three sites that rest on it being empty:** the bundle collation ownership compare in `bundle_orchestrator.cpp` (`it->second.dispatched_by != principal`, the one read-side `dispatched_by` exception the tripwire documents), the schedule list's `row.owner` display flag in `workflow_routes.cpp` (`created_by == session->username`) and the rerun path's scope-ladder principal in `dispatch_scope_ladder.hpp` (`principal = ex->dispatched_by`). The routes that dispatch a command or a stored instruction (`POST /api/command`, `POST /api/v1/commands`, `POST /api/v1/instructions/{id}/execute`) and MCP `execute_instruction` check `Execution:Execute` with `require_permission`, whose service-scoped branch refuses every pair while `kServiceScopeGlobalSafe` is empty, as do the cancel and rerun routes, so a service-scoped credential has no own dispatch to lose sight of on them; routes gated per target by `require_scoped_permission` were not enumerated.
4. **The key never constrains an unrestricted scope, so no list gate may hand one out.** `execution_visible` returns true for an unrestricted (`nullopt`) scope whatever the key is, so the key is safe only because a service-scoped session always arrives with an ENGAGED scope. `require_fleet_read` (`authz_gates.cpp`) and `require_list_read` (`auth_routes.cpp`) therefore never return unrestricted authority to a service-scoped session, engine sessions included: ONE predicate (`authz::service_scope_authority_ok`, `authz_gates.hpp`) and ONE responder (`AuthRoutes::refuse_service_scoped_unrestricted`) serve both gates, and a second copy of either is a defect. Each gate refuses twice. The ENTRY refusal is the first statement inside the engine branch (so the order `elevated -> engine -> mcp_tier -> service -> RBAC` is unchanged): a service-scoped engine session, which minting forbids and so only a corrupted row can be, is answered `403` with no store read and no `.permission` field (clause 5; the message text still reads `permission denied: <permission>` although no grant of it admits the caller), the same whether RBAC is on or off and whether or not the engine holds a grant. The POSTCONDITION is the backstop on every admit: `require_fleet_read` mints its `ListAuthority` in one funnel (`admit_fleet_read`), and `require_list_read` is a thin wrapper over `require_list_read_unchecked` (which it alone may call) that re-checks the predicate on whatever the body admitted; a violation is an audited `500` (`GateFailure::InvariantViolated`, no retry hint) that clears the scope. The service axis of `require_fleet_read` always yields an engaged scope (`authz::meet` of the management-group scope and the engaged service scope), and a service-scoped human token is already refused outright by `require_list_read`'s blanket deny, so for every credential the minting code can produce neither refusal changes behaviour; only a corrupted row does, from an unfiltered admit to a refusal. Each refusal counts `yuzu_server_authz_service_scope_unrestricted_refused_total{gate,site}` and writes one audit row under the gate's own verb with fixed text (the scope value is never echoed). The two postcondition arms (one per gate; the `require_list_read` arm also refuses an admit that carried no session) are not reachable at runtime without a test hook, so they are covered by the pure predicate test and the lexical check below, not end to end. MCP `list_executions` additionally carries a local fail-closed for a service-scoped session admitted without a scope (defence in depth: pinned by the tripwire and runtime-tested through an injected fleet-read seam); the other MCP tools gated by `fleet_read_fn_` rely on the gate postcondition alone, so there is no MCP-wide local fail-closed.
5. **Backstop.** `tests/test_execution_owner_key_tripwire.py` (with its self-test) is a best-effort LEXICAL check that no route compares `dispatched_by` with a username, builds a scope owner by hand, or drops the scope argument of a confined tracker read, and that both gates keep their refusal. It is not a control-flow proof: aliases, macros and a scope built in one function and passed through another are not detected. The behaviour tests (exact id sets per surface, the corrupted-engine-row cases on both gates) are the primary evidence. A change to the tripwire's frozen sets is a reviewed act (`security-guardian`).

**The dispatch record's owner (#9163).** `command_execution.owner_key` is derived from the same key: `ServerImpl::derive_dispatch_caller` and `ServerImpl::derive_live_dispatch_caller` (the system-authorized caller of the DEX perf panels and the device live cards, owner only) stamp `DispatchCaller::record_owner` through the one helper `stamp_record_owner` (`execution_scope_rules.hpp`), which calls `record_owner_of(execution_owner_key(session))` (the fourth friend of `ExecutionOwnerKey`, a record-stamping adapter and not a general string extractor), so it is empty for a service-scoped session and for an empty username, and a record with an empty owner owns nothing (`ExecutionOwnerKey::owns(const CommandRecord&)`). It is read at one place, the record call in `build_classified_command` (`tests/test_record_owner_read_site_lexical.py`), and is never an authorization input: the owner bind is a display control on the Echo tree, Hardware Actions, DEX perf and process-perf and device live card result polls, applied with RBAC on or off, and the same rows stay readable by command id through the generic response readers (gated by `Response:Read`, agent visibility and audit, not by the owner). The Echo tree run arms (`/run`, `/device-net` and `/capture-sources/load` on their first call) refuse a service-scoped session before dispatching, and the cached `/process-tree/detail` refuses it with the same note a principal mismatch gets; the DEX perf and process-perf run arms and the device live run arm refuse it the same way before dispatching, with one `failure` audit row (`detail` `service_scoped_refused`). The tripwire's INERT inventory (`INERT_OWNER_KEY_HANDLERS`) carries one anonymous use in `server.cpp`, the one `execution_owner_key(sess).owns(rec)` owner-admits closure the result polls share, and one in `execution_scope_rules.hpp`, the `record_owner_of(execution_owner_key(` call inside `stamp_record_owner`, each frozen at one: a second of either is a reviewed act, like any change to the frozen sets.

The adjacent surfaces were read and are gated before the owner key matters rather than leaking it: the REST bundle collation (`GET /api/v1/bundles/{id}`) and the schedules list sit behind `Response:Read` and `Schedule:Read` checks through `perm_fn` (`require_permission` in production), which default-denies a service-scoped session; the home page's failed-execution figure is withheld as limited under an engaged scope rather than read through the unfiltered list; and the MCP stream bridge's `subscribe` takes no owner key while `GET /mcp/v1/` refuses service-scoped callers.

**Clause (8): the minting account bounds a service-scoped token.** A service-scoped token may do to a device only what the account that created it can do to that device at the time of the request, and never more than the `ITServiceOwner` ceiling. ONE decision, `service_minter_authority.{hpp,cpp}` (`minter_account_state`, `service_minter_check`): extend it, never add a second account-state or minter-grant rule at a route.
1. **Active first, then the grant.** A local-style username is active when `AuthManager::get_user_role` finds an active account. An `oidc:` or `saml:` identity takes the issuance gate's own decision (`decide_issuance`, "Token issuance hardening" below): a linked SCIM record that is deactivated or hard-deleted refuses, an unreadable one is retryable, and an identity the server holds no SCIM record for (never linked, or SCIM not enabled) passes that check. An `oidc:` or `saml:` identity that passes it must also have an active account row (`auth.users`, written at sign-in): a deactivated or removed row refuses, an unreadable one is retryable. A SAML identity with no account row reads inactive until it signs in. An `oidc:` or `saml:` id the account store cannot hold (`is_valid_principal`: a SAML NameID with a space, `=`, `;`, a backslash, a quote or a backtick, or an id over 255 bytes) gets no row and is decided by its SCIM record alone (owner ruling 2026-12-22). A SAML row grants nothing else: `kAuthenticatableAdminGrantsFrom` excludes `identity_source = 'saml'`, so a SAML Administrator grant is never a counted administrator or an authorised regime caller, and `/api/v1/elevate` refuses a SAML session outright. The grant half is `RbacStore::check_scoped_permission_checked` on the minting account (fleet-wide, group-held, management-group and deny rules as for its own requests; a JIT elevation is not consulted).
2. **Where.** `require_scoped_permission`, last, after the ceiling and the service tag: active AND holds the pair for the device. `require_fleet_read`, after the ceiling: active only, because `authorize_list_read` applies the grants. `require_permission`'s allow-list branch: both halves, fleet-wide form (unreachable while the allow-list is empty). Dispatch reach (`compose_exec_visible`, its facts read by `gather_exec_visible` in `exec_visible_facts.{hpp,cpp}`, to which `ServerImpl::derive_exec_visible` forwards): the service's tagged agents intersected with the minting account's `Execution:Execute` reach, empty when the account is not active or cannot be read, when the service tags cannot be read, or when RBAC enforcement is off; a failed grant read never widens it.
3. **Fail closed, and say why.** Missing grant at the per-device gate: `403`, `reason=minter_grant_missing`, `.permission` named (ceiling, tag and account state have passed, so granting it admits unless an explicit deny applies). On a fleet-read route the grant is applied by `authorize_list_read`, whose ordinary refusal carries no `reason` and is not counted here. The allow-list form carries no `reason`. Account not active: `403`, `reason=minter_account_inactive`, no `.permission`. Any failed read at a gate: `503` with `retry_after_ms` 5000, no `.permission`. One responder, `AuthRoutes::refuse_service_minter`, which writes the audit row and counts `yuzu_auth_service_token_minter_refused_total{reason}` (`grant_missing`, `account_inactive`, `read_degraded`). It does not bump `yuzu_server_rbac_read_degrade_total`: the RBAC and management-group stores count their own failed reads.
4. **Limits.** For an SSO identity that passes the SCIM check and whose account row is active, removal at the identity provider does not by itself stop the token: revoke it, or deactivate or delete the linked SCIM record (an SSO account cannot be deactivated through `deactivate_account`, which rejects `:` names; an identity with no SCIM record passes the SCIM check: an owner ruling, 2026-12-13, ADR 1006 "Update (2026-12-13)"; the account-row check was added on the owner's ruling of 2026-12-22). Group memberships taken from the identity provider are as of the account's last sign-in.
5. **Open streams.** The three event streams are re-checked by `stream_revalidate` (the bound and the close reasons are in "SSE stream revalidation and lifetime" in `docs/executions-history-ladder.md`). The re-check re-runs `require_fleet_read`, so a service-scoped caller's stream also closes when the minting account stops being active. The MCP streamed `POST` of `execute_instruction` is never streamed for a service-scoped session (it answers with plain JSON); no service-scoped session reaches it today, because that tool's `Execution:Execute` gate refuses one.
6. **Approval binding keys on the username.** `execute_instruction` passes `session->username` to `ApprovalManager::covers_continuation` and to `approval_binding`, and a service-scoped session's username is its creating account, so a ticket and a continuation cover would not tell that account's own session from its service-scoped tokens. The MCP approval block sits above the handler's `Execution:Execute` gate, so for this tool and for `create_result_set_from_echo_query` (the two whose handler's first check is that global gate) the block itself runs that gate first for a service-scoped session (the pre-mint check at the top of the approval flow in `mcp_server.cpp`): a refused session mints no ticket, spends none and reaches neither call, pinned by the `MCP execute_instruction: a service-scoped supervised session is refused before an approval ticket is minted` test. Tools whose handler gates per target (`execute_bundle`, `delete_tag`, `quarantine_device`) are not refused there, so a service-scoped session on a supervised token can mint tickets for them under the creating account's name. If the `Execution:Execute` pair is ever added to the global-safe set, or the approval block is reached by a service-scoped session in another way, key both calls on the credential (`api_token_id`) first.

**ADR:** `docs/adr/1006-service-scope-default-deny.md` records the design-of-record — the two-axis composition, the branch-order rule and the two rejected hoists, the two enforcement shapes behind one composer, why `RbacStore` stays single-axis, and the four decisions above (RBAC-off hard-`403`, the two-gate split, explicit-deny for §3e, ADR-in-same-PR).

## Engine principals & delegation (ADR-1005 — design)

**Stream liveness is cached; authorization is not** (#2367). The per-tick
re-check that keeps a held-open MCP/SSE stream alive reads the engine principal
through `EnginePrincipalStore::get_for_auth_revalidate` — a 15 s, Active-only
liveness cache with exactly one caller, the private
`AuthRoutes::engine_credential_state`. Every *fresh* authorization decision —
session synthesis, and the REST/MCP on-behalf-of target checks — still calls the
authoritative `get_for_auth` and reads through to Postgres on every call, so a
revoked principal cannot obtain a new session or a new delegation at any point.
A cached answer is reported as `auth::CredentialCheck::kValidStale` rather than
`kValid`, which is what stops a stream from riding the cache and then collecting
a full fresh outage-grace window on top of it. See ADR-0031 Consequences for the
invalidation and bounding rules, and `docs/mcp-server.md` "Revocation." for the
resulting latency bounds.

- **Design doc:** `docs/auth-engine-principals-design.md` (execution-plan item
  2b, feeds Phases 4–5). **Shipped (PR 4.1–4.3):** the identity store + RBAC
  resolution (PR 4.1–4.2) and the operator-facing REST + MCP + admin-console
  lifecycle surface (PR 4.3) below are live. Delegation (Phase 5, RFC 8693
  token exchange) remains design-only — not yet implemented.
- Third principal class (`engine`) for use-case-engine hosts: dedicated
  born-on-Postgres `EnginePrincipalStore` (named human owner, justification,
  required `internal`/`external` classification, soft-retained after revoke),
  reserved `engine:` id namespace, per-module granularity.
- Token sessions branch on a persisted `ApiToken.principal_kind`
  (`human`|`engine`) — an engine token attributes to the engine principal
  itself (`auth_source="engine_token"`), never to its creating human. Engine
  tokens are referentially checked against `EnginePrincipalStore` at mint
  time, always `mcp_tier=readonly`, and always carry a ≤90-day expiry.
- **Session-authorization semantics — RBAC-only, no fallback (PR 4.2 fix
  round).** `AuthRoutes::require_permission`/`require_scoped_permission`/
  `require_list_read` (the last is the ADR-0017 admit-then-filter list-read
  gate, #3038 — see the Authentication/RBAC row in
  `.claude/routed-concerns-access-control.md`) all
  branch on `session->is_engine()` (the stored `principal_kind` or an engine-token
  `auth_source`, #2343) **before** falling through
  to the legacy pre-RBAC path or the MCP-tier/service-scoped resolution used
  for human and agent sessions. An engine session's authority is resolved
  **exclusively** against `RbacStore`:
  - `rbac_store_` unavailable — null/unopened, or a runtime degrade of the
    PostgreSQL `rbac_store` substrate (pool-acquire timeout / query error,
    ADR-0041) — → **`503`** (cannot evaluate authority; retryable, never a
    silent allow — the deny-on-degrade contract).
  - RBAC disabled, or no matching `(principal="engine:<slug>", role, scope)`
    grant → **`403`**.
  - A matching grant → allowed.

  This closes the gap where an engine credential — before this fix — inherited
  fleet-wide `Read` the moment RBAC was off (the historical default), via the
  same legacy fallback human sessions still use. Engine principals now get
  **no** legacy fallback and **no** service-scoped fallback under any
  circumstance; the only path to authority is an explicit assignment. This is
  the concrete mechanism behind design §4.2's promise: *"An engine principal
  with no assignments can do nothing."*
- **Audit attribution.** `AuthRoutes::make_audit_event` re-stamps
  `principal_class="engine"` when the resolved session `is_engine()`
  after the generic (credential-presentation-based) classification runs —
  an engine principal's bearer-token requests previously mislabelled as
  `"agent"` in the audit trail (design §6 / `adr-1005-execution-plan.md`
  Decision 9) now attribute truthfully.
- **Reserved-namespace fail-closed guards.** `find_local_groups_with_prefix`
  returns `std::nullopt` (not an engaged-empty optional) when the RBAC store
  can't be read, and the `server.cpp` boot-time `engine:`-collision preflight
  requires `rbac_store_->is_open()` before trusting a clean scan — a degraded
  or unreachable `rbac_store` (PostgreSQL substrate, ADR-0041) now fails the
  boot closed rather than booting "clean" past a reserved-namespace collision
  it could not actually see. `upsert_sso_identity`
  separately rejects any `engine:`-prefixed write at the SSO identity-sync
  surface (design §3.3), sharing the `kEngineReservedPrefix` constant with the
  store's own create-path guard.
- **Fleet-wide role-assignment authoring (PR 4.2 deliverable, design §4.1).**
  `GET`/`POST`/`DELETE /api/v1/engine-principals/{id}/roles` (+ MCP twins
  `list_engine_roles`/`assign_engine_role`/`unassign_engine_role`) are the
  authoring surface that makes `RbacStore::assign_role(principal_type="engine")`
  reachable in production — see `docs/user-manual/rest-api.md` "Engine
  Principals" for the full contract. Mutations require admin + MFA step-up;
  the `admin`/`Administrator` roles and every built-in role are rejected as `4xx`,
  never silently narrowed or a `500` (design §4.2 "no admin, ever"). A custom role
  whose grants cover everything is not rejected at assignment; the no-admin audit
  route reports it afterwards.
- Authorization model: scoped role assignments `(principal, role, scope)`
  for **all** principal classes, evaluated permissions ∩ scope through
  ADR-0017's `authorize_list_read` chokepoint for list/fan-out reads and
  the per-device scoped-permission path for single-target operations
  (ADR-0017 PR-A is a named prerequisite, its charter to be amended or
  extended for the `engine` principal type). Engine principals are
  default-deny, structurally barred from `admin`. **Today (PR 4.2) grants are
  fleet-wide only** — scoped (management-group) engine assignment is rejected
  pending that Phase-5 chokepoint.
- Delegation (Phase 5): RFC 8693 token-exchange shape — server-issued
  opaque, audience-bound, short-TTL artifact; effective authority = engine
  principal's assignments ∩ operator's assignments ∩ operator's scope
  (decision-level intersection — a delegation only ever narrows);
  self-asserted delegation stays rejected permanently.
- Engine credentials: 90-day ceiling, overlap-pair rotation (≤2 active),
  minted **credentials** are MCP tier hard-locked `readonly` for v1. This is
  distinct from the tier a *human/automation caller* needs to invoke the
  lifecycle surface itself — see "Lifecycle surface (PR 4.3)" below.


#### Catastrophic invariants (routed-concern detail)

These are the clauses `.claude/routed-concerns-access-control.md` routes here. A service-scoped API
token (`session->token_scope_service` non-empty) **must never reach fleet-wide data or actions
unfiltered.**

1. **`AuthRoutes::require_permission`'s service-scoped branch is the PRIMARY closure mechanism.**
   ITServiceOwner is the authority ceiling only; a `(securable_type, operation)` pair must ALSO clear
   the seeded-EMPTY `kServiceScopeGlobalSafe` allow-list (`service_scope_policy.hpp`) or it 403s.
   **Widening that allow-list is a security decision** — security-guardian sign-off plus a
   policy-table entry, never inferred from one route being changed. The ceiling half is ONE shared
   check, `authz::service_ceiling_check` (`authz_gates.{hpp,cpp}`), called by `require_permission`,
   `require_scoped_permission` and `require_fleet_read` alike: extend it, never fork it. A Degraded verdict is a retryable `503` on the last two; `require_permission` lets it fall through to its allow-list instead (see the fleet-read ceiling paragraph above).
   A new service-token gate calls `authz::service_ceiling_check`, which keeps a failed read distinct
   from a deny; there is no `bool` wrapper over the role-permission read that would fold the two.

2. **Branch order in `require_permission`/`require_scoped_permission` is fixed — `elevated → engine →
   mcp_tier → service → RBAC-enforced → legacy` — never reorder it.** The elevated branch is guarded
   (`is_elevated && token_scope_service.empty()`); the `mcp_tier` branch must never `return true` on
   its own (deny, or fall through into the service branch only). A tier-admit that bypasses the
   service check reopens the flip on every route at once.

3. **MCP's mirror is C8's `ServiceScopeClass`** — `denied` by default; `confined` requires a REAL
   downstream confinement mechanism (a label with none is the same lie this concern exists to
   prevent); `global_safe` boot-validates against the same allow-list.

4. **A route reaching agent/fleet data via NO `require_permission`/`require_scoped_permission`/C8 call
   at all is untouched by the flip and needs its OWN explicit deny — EXTEND an existing per-file
   helper, never fork a new one.** The helpers: `AuthRoutes::deny_service_scoped_session`
   (`server.cpp`), `ComplianceRoutes::deny_service_scoped_`, `WorkflowRoutes`' local
   `deny_service_scoped_schedule_list`/`deny_service_scoped_scope_estimate`,
   `deny_service_scoped_`/`deny_service_scoped_mutation_` (`guardian_routes.*`), `deny_service_scoped_`
   (`dex_routes.*`, `deployment_routes.*`, `preflight_routes.*`), the shared
   `deny_fleet_wide_service_scoped` lambda (`rest_api_v1.cpp`, `mcp_server.cpp`), plus inline checks in
   `device_routes.cpp`/`network_routes.cpp`/`inventory_routes.cpp`/`echo_tree_routes.cpp`.

   These per-file helpers are now a SECOND, largely-redundant layer for routes the flip already
   covers — scheduled for Phase 2 retirement, not removed here. `schedule_routes.*`'s
   `deny_service_scoped_schedule` was the first FULLY retired (#3290 Phase 2 bucket 1a, 2026-08-21):
   all four of its call sites were provably dead (they fired *after* `require_permission`), unlike the
   still-live-but-redundant helpers above, which fire *before* their route's gate and so are a
   different, more cautious retirement class.

5. **A blanket deny's A4 error body MUST NOT name a `.permission` the caller does not currently hold**
   if holding it would not, by itself, admit the caller — omit the field rather than claim a false
   self-remediation grant. (Found live in PR 3's own `require_permission`/`require_scoped_permission`
   service branches, and fixed in the same round that wrote the clause.)

   This MUST binds: every branch inside the service-scoped path of
   `require_permission`/`require_scoped_permission`; every NEW gate-less-route deny added after this
   clause was written; and every site in (4) already migrated to the no-`.permission` `a4_denial`
   shape — as of that round: `AuthRoutes::deny_service_scoped_session`,
   `ComplianceRoutes::deny_service_scoped_`, `WorkflowRoutes`'
   `deny_service_scoped_schedule_list`/`deny_service_scoped_scope_estimate`,
   `GuardianRoutes::deny_service_scoped_`/`deny_service_scoped_mutation_`,
   `DexRoutes::deny_service_scoped_`, `DeploymentRoutes::deny_service_scoped_`, and `AuthRoutes::require_list_read`'s inline service-scoped deny (it refuses the whole credential class, so its body carries no `.permission`). #3167 closed the
   remainder — `PreflightRoutes::deny_service_scoped_`'s 3 call sites plus its separate inline deny on
   the MUTATING `POST /fragments/auto/run`, `schedule_routes.*`'s `deny_service_scoped_schedule` and
   its 4 call sites (each already passed a correctly-typed permission per operation — the defect was
   unactionability, not a wrong permission TYPE, a claim the routed row previously made in error), and
   the inline checks in `device_routes.cpp`/`network_routes.cpp`/`inventory_routes.cpp` (×2)/
   `echo_tree_routes.cpp` (×2). #5047 added `AuthRoutes::require_tier_policy`'s
   `actionable_permission` parameter — a THIRD shape, not a fourth call-site-by-call-site migration:
   a single production factory, `AuthRoutes::gateless_tier_policy_fn()`, is the ONE place all 8
   gate-less-route call sites (the 4 result-set REST write routes plus their 4 dashboard-fragment
   twins) source their `TierPolicyFn` from, with `actionable_permission=false` baked in there once —
   `require_permission`'s own call (RBAC-gated, the grant WOULD admit the caller) passes `true`
   explicitly at its one call site. `actionable_permission` deliberately carries no default value,
   so a future 9th gate-less caller cannot inherit `true` by omission the way the original violation
   this clause exists to prevent did.

   **One known, tracked exception, not retroactively bound:** pre-existing
   `deny_fleet_wide_service_scoped` call sites that fire AFTER the route's own `perm_fn` already
   confirmed the caller holds that exact grant, where `.permission` names a grant the caller
   demonstrably already has — a different, informational claim. `GET /api/v1/inventory/software` no
   longer illustrates this (#3290 retired its after-gate deny entirely, migrating the route onto
   `require_fleet_read`). **NO LIVE EXAMPLE CURRENTLY EXISTS:** an exhaustive check of every remaining
   `deny_fleet_wide_service_scoped` call site — 27 in `rest_api_v1.cpp` and 14 in `mcp_server.cpp`
   (live counts measured by grep `deny_fleet_wide_service_scoped(` against each file, excluding the
   shared lambda's own definition and comment mentions — these counts drift as routes are added or
   migrated onto `require_fleet_read`, and are not a maintained invariant) — found every REST site
   fires BEFORE its route's
   `perm_fn`, not after (see `docs/security-reviews/service-scope-phase2-migrations-2026-08.md`'s
   migration checklist). `deny_service_scoped_schedule` (previously 4 sites, `permission` param
   defaulting empty) and the one MCP site whose surrounding `perm_fn` fired first
   (`get_dex_group_app_perf`) are no longer part of this count at all — both were retired outright in
   bucket 1a as provably dead, not merely candidates that failed to match the exception shape.

   Do not read "no current instance" as "no longer needed": the next route to add an after-gate
   `deny_fleet_wide_service_scoped` call with a non-empty `.permission` becomes the example, and this
   clause still governs it. **A gate-less-route deny not yet audited against this clause is NOT
   assumed compliant.**

6. **The tag being read to decide admission must never be mutable by that same admission (#3289).**
   `require_scoped_permission`'s service branch reads the target agent's `service` tag to decide
   whether to admit a `Tag:Write`/`Tag:Delete` — so without a separate guard it would authorize the
   very write that changes that tag, letting a service-scoped token move an agent out of (or a
   different agent into) its own confinement.

   **EXTEND `authz::service_scope_may_mutate_tag_key`** (`service_scope_policy.hpp`) at every
   tag-mutation site — REST v1 PUT/DELETE `/api/v1/tags`, the legacy dashboard
   `/api/tags/set`/`/api/tags/delete` (via `AuthRoutes::deny_service_scoped_service_tag_mutation`), and
   MCP `set_tag`/`delete_tag` — checked BEFORE the scoped gate, **value-blind** (no read-compare
   TOCTOU: even a no-op rewrite of the token's own current value is denied).

   The agent's own gRPC `Register`→`TagStore::sync_agent_tags` path is the same class of gap on a
   DIFFERENT axis (no gate at all, not a TOCTOU) — `authz::is_service_tag_key` is filtered there too,
   silently dropping an agent-claimed `service` value rather than refusing the whole sync (a
   pre-existing agent-authored row self-heals on the next sync).

   A live agent's in-memory self-reported tags shadowing the store during scope-DSL evaluation
   (`agent_registry.cpp`) was a THIRD, distinct mechanism this clause did not cover, tracked separately
   as #3295 — now CLOSED: the `tag:<key>` resolver is store-first (a TagStore row of any source wins
   over a connected agent's live claim; the session value answers only when the store has no row at
   all), and `register_agent` drops an agent-claimed `service` key from the session at ingest,
   mirroring this clause's own store-side purge.

Full design, decisions, and the closed route inventory: `docs/adr/1006-service-scope-default-deny.md`
and `docs/security-reviews/service-scope-flip-route-inventory-2026-08.md`.
### Lifecycle surface (PR 4.3)

Operator-facing CRUD for engine-principal identities and their credentials —
full reference: `docs/user-manual/rest-api.md` "Engine Principals" section,
`docs/user-manual/mcp.md` tools 55–63 (52–54 are the role-assignment tools), `docs/user-manual/engine-principals.md`
walkthrough.

- **Surfaces:** 9 REST routes under `/api/v1/engine-principals` (create, list,
  get, delete, credential mint/rotate/confirm, transfer-owner, and the
  `GET /audit/no-admin` auditor), 9 MCP twin tools, and an "Engine Principals"
  section in the Settings admin console (create form, list, mint/rotate buttons
  behind a one-time secret-reveal panel, revoked rows showing `superseded_by` +
  revoke detail).
- **REST gating:** every *mutating* route is human-admin + MFA-step-up gated;
  the read routes are human-admin + RBAC gated but not step-up gated: list,
  get and the roles list on `EnginePrincipal:Read` (moved off the over-broad
  `Security:Read` by #2376, see "The authorization topology floor" above), and
  `audit/no-admin` on `AuditLog:Read` (floored under RBAC-off by #5771, so
  the auditor route is admin-only on a default install). Every route, reads
  included, structurally denies a caller whose own session is
  engine-classed (`principal_kind="engine"` / `auth_source="engine_token"`, the
  §9 belt), with one exception: `GET /engine-principals/{id}/roles` (list)
  relies on `EnginePrincipal:Read` alone, and the role assign and unassign
  routes are refused at the central step-up check. Apart from that list, an
  engine principal can never read or mutate its own or another engine
  principal's lifecycle surface.
- **MCP gating:** the 6 mutating tools all gate on `Security:Write`
  (`mint_engine_credential`/`rotate_engine_credential` included — aligned with
  their REST twins, not `Security:Execute`), require the `supervised` tier,
  and are maker-checker approval-gated (approver ≠ submitter), same posture
  as every other destructive MCP op. The 3 read tools (`list_engine_principals`,
  `get_engine_principal`, `audit_engine_no_admin`) are plain `Read`-class RBAC
  checks available on every MCP tier including `readonly`, and are not
  approval-gated. **All 9 tools**, mutating and read alike, carry the same §9
  engine-session denial belt as their REST twins — an engine-classed MCP
  caller is denied on every one of them, including the three reads.
- **Overlap-pair credential rotation** (design §7): at most 2 active
  credentials per principal, a 24-hour minimum overlap window (rejected
  outright, never truncated, below the floor), a ~120-second grace window
  that re-serves the same successor secret on a same-caller retry, and a
  60-second background sweep that auto-revokes the predecessor once its
  overlap window elapses — **unless the successor was never presented at
  all** (governance UP-5): a dropped/lost successor secret must never leave
  the principal at zero usable credentials, so that predecessor is left
  active and the operational, non-security `successor_unused` warning is
  raised again past the window's own end. Note the three signals do NOT
  share a cadence (`rotation_warn_dedup.hpp`): the **log line** repeats
  every tick for as long as the pair stays stuck, while the **audit row and
  its metric** fire once per pair per state — once pre-elapse, once more on
  crossing into elapsed. The row records that the decline happened; an
  un-throttled row would be ~1440/day per stuck pair into the audit store,
  which is itself a retention hazard. Do not build a stuck-pair alert on
  `increase(...{reason="successor_unused"})` — it will fire once and never
  again; the alertable signal is tracked in #2969. The sweep's per-tick
  auto-revoke is bounded
  (`kMaxAutoRevokesPerTick`) so a clock jump degrades to a multi-tick drain
  rather than a fleet-wide cutover in one tick.
  **Confirm replay classification (#2404):**
  a `confirm` replayed after its own rotation already resolved returns a
  *terminal* conflict (REST `409` / MCP `kInvalidParams`), never a retryable
  `503`, so an agentic client honouring the tool's `idempotentHint` stops
  instead of retrying a permanently-failing call; the decision is made by a
  positive-read state classifier (`rotation_confirm_state.hpp`) that keeps
  `success` a one-time effect. The confirm is never a silent success no-op:
  the initiator grace binding is evicted post-confirm, so a success answer
  would attest without verifying initiation.
- **Confirm-identity binding survives a server restart (#2961).** The
  maker-checker check that only the operator who called `rotate` may
  `confirm` used to be resolvable **only** from the in-process
  `rotation_grace_cache_` — a restart mid-overlap (default window 7 days)
  silently and permanently forfeited it, so `confirm` 409'd forever for that
  pair and the sweep cut over on the timer with no error surfaced at cutover
  time (filed as #2961; affects both arms). Migration v3 adds a durable
  twin, `api_tokens.rotation_initiator`, stamped on the successor row
  **inside the same advisory-locked mint transaction**. Both
  `confirm_rotation` (engine arm) and `confirm_token_rotation` (human arm,
  below) now resolve the identity check through the single chokepoint
  `ApiTokenStore::resolve_rotation_initiator`: RAM first, the durable column
  as the RAM-absent recovery path, **fail closed** if the two disagree, and
  an empty durable value is **never** treated as a wildcard. That last point
  is deliberate: a rotation already in flight when this migration is
  applied has no durable initiator and stays unconfirmable after a restart
  — an operator upgrading mid-rotation should confirm it first if possible.
  If not, the T12 sweep resolves the pair on its own timer **provided the
  successor was presented at least once** (the same UP-5 carve-out that
  gates every sweep auto-revoke — "never presented" leaves both credentials
  active indefinitely, sweep or no sweep); only in that presented case is no
  action required. If the successor was never presented, or the pair must
  be resolved by hand for any other reason, revoke the specific credential
  no longer trusted via `DELETE /api/v1/tokens/{token_id}` (an engine
  credential is an ordinary API token row), **never** the principal-level
  revoke route, which is terminal and destroys both credentials plus the
  principal. **Unaffected
  — deliberately:** the 120-second raw
  successor secret re-serve (bullet above, F4) stays RAM-only; a one-time
  reveal must never become durable, so a restart still forfeits that
  capability. Design record: `docs/security-reviews/human-token-rotation-2026-08-10.md`
  "Open risks" (#2961, marked resolved).
- **No-admin auditor** — `GET /api/v1/engine-principals/audit/no-admin` /
  MCP `audit_engine_no_admin`: one shared implementation
  (`engine_no_admin_audit.hpp`) over CHECKED reads of the grant table, the roles
  and the role permissions. It is the DETECTIVE control for a wildcard custom
  role, which assignment deliberately permits (maintainer ruling 2026-10-23,
  #2485). It reports a detected `admin_role`, `system_role` or `wildcard_grant`
  (a role, or the union of a principal's roles, allowing every securable ×
  operation pair of the grid at run time; a role granting all but one pair is
  not reported). Point-in-time and pull-only: no schedule, no alert. Fails
  closed (`503` / retryable MCP error, a `failure` audit row, no `success` row,
  no partial list) when any read cannot be answered, so a degraded read never
  reads as `ok:true`.
- **Audit-persist posture (#2466/#2406 + #3937, ADR-1005 "mutations fail closed
  on audit failure"):** every *mutating* engine-principal REST route fails closed
  — `503` + `Sec-Audit-Failed: true` — if its audit row cannot persist, so a
  privileged mutation never reports success on an unrecorded action (mint/rotate
  additionally withhold the one-time secret). **Since #3937 the MCP mutation twins
  fail closed too** — a JSON-RPC `503` error (with `audit_persisted:false` in
  `error.data`, not on a success result), matching the REST posture and the
  in-MCP plugin-config precedent; mint/rotate withhold the secret there as well.
  (The human-token twins + the ~20 other set-and-proceed MCP write tools are a
  separate, tracked decision.) The *reads* instead set the header
  and proceed: they commit no state and disclose only authorization **topology
  metadata** (principal ids, owners, role grants), not per-person behavioural
  PII — so the fail-closed-on-read posture that governs the device/network PII
  reads (which exists to keep individual-identifying data off an unaudited
  response) does not apply. Full contract: `docs/user-manual/rest-api.md`
  "Engine Principals" → *Audit-persist failure*.
- **Owner-delete interlock (two-mode enforcement):** a user who owns an
  active engine principal must not be silently removed, or the principal's
  audit trail loses its named responsible human. Enforcement mode is chosen
  by whether an operator is in the loop (enterprise-architect ruling, PR 4.3
  governance):
  - **Interactive dashboard delete → prevention.** `DELETE
    /api/settings/users/{username}` (`settings_routes.cpp`) is blocked with
    `409` until ownership is transferred (`count_active_owned_by`,
    fail-closed on a store-unreachable read). An admin is present and can
    transfer first.
  - **Automated SCIM deprovision → detection.** SCIM deactivate/delete
    (`scim_routes.cpp` `deactivate()` + inline `DELETE`) is a CC6.8-mandated
    termination with no operator to transfer-first. Refusing it would leave a
    terminated employee **active** (a worse control failure); cascade
    auto-revoke is rejected because `revoke()` is terminal/irreversible (an
    IdP flap would destroy machine identities). So the deprovision **always
    succeeds** and a shared `flag_owner_deprovisioned` helper emits a
    high-signal audit `engine_principal.owner_deprovisioned` + increments
    `yuzu_engine_principal_owner_deprovisioned_total` when the departing user
    owned active principals (or ownership can't be verified), for out-of-band
    reassignment. It fires ONLY on the two genuine deprovision paths — never
    on SCIM undo/rollback (`remove_user` used to clean up a just-created or
    revived account). The orphaned principal keeps authenticating on its own
    `principal_type='engine'` credential and never derived authority from the
    owner, so the departed user gains nothing. Alert on the metric.

## Human API-token rotation (P2 #11, SOC 2 CC6.3)

Self-service overlap-pair rotation for **human-owned** API tokens —
`ApiTokenStore::rotate_token`/`confirm_token_rotation`
(`server/core/src/api_token_store.hpp`), the human-arm sibling of
`rotate_engine_credential`/`confirm_rotation` documented under "Engine
principals & delegation" → "Overlap-pair credential rotation" above. This
section covers the capability's design rationale; the wire surface, error
matrix, and telemetry are documented once each, cross-referenced below —
this section does not restate them.

- **Token-keyed, not principal-keyed — because a human is not an engine
  principal.** The engine arm arbitrates on a **≤2-active-credentials-PER-
  PRINCIPAL** ceiling, which is sound because an engine principal has
  exactly one credential by design. That invariant is **false** for a human:
  `principal_id` is a username, and one person routinely holds several
  unrelated named tokens at once (a CI token, a personal automation token, an
  MCP token). A principal-wide ceiling would therefore block rotating *any*
  one of those tokens the moment the user held a third, unrelated one — a
  defensive rejection that has nothing to do with the token actually being
  rotated. `rotate_token`/`confirm_token_rotation` instead key on the TOKEN
  being rotated and enforce the ≤2 ceiling **per `rotation_group`** — a
  human's other, unrelated active tokens never count against it
  (`api_token_store.hpp` "Human arm" doc block). The advisory lock is still
  taken on the per-principal 64-bit key (`hashtextextended('api_token_store:principal:' ||
  principal_id, 0)`), the same key the engine arm and the
  T12 maintenance sweep use, so all rotation activity for one principal
  — human or engine — still serializes.
- **This distinction was caught at plan review, before any code existed** —
  a copy of the engine arm's principal-keyed ceiling would have shipped a
  control that silently blocked rotation for any user with more than two
  tokens. See `docs/security-reviews/human-token-rotation-2026-08-10.md` for
  the review record.
- **The identical class of defect then recurred one layer up, in the REST
  route, and was caught a second time.** The route's successor lookup
  (needed to return the freshly-minted token's `token_id`/`expires_at`)
  initially copied the engine rotate route's inline "linked-row" loop —
  sound only under that route's own per-principal ≤2 ceiling, unsound here,
  where several independent in-flight rotations can exist per principal.
  Reproduced against live Postgres and fixed by extracting the derivation
  into one shared, DB-free, unit-testable seam — `derive_rotation_successor`
  (`server/core/src/token_rotation_lookup.hpp`) — so the REST route today
  and the MCP twin landing separately both call the same function, rather
  than each risking its own copy of the same defect. Full reproduction
  narrative and reviewer attribution:
  `docs/security-reviews/human-token-rotation-2026-08-10.md`.
- **Self-service only, enforced at the store seam — not merely the route.**
  Both `rotate_token` and `confirm_token_rotation` reject unless
  `requesting_user` equals the resolved token row's own `principal_id`,
  checked inside the store itself (both in a pre-transaction lookup and
  again, authoritatively, on the fresh re-read under the advisory lock — the
  route-level ownership check that runs first is defense-in-depth on top of
  this, not a substitute for it). This is a deliberate asymmetry with the
  engine arm, where the requesting caller is a third-party admin by design:
  a **human** token's raw successor secret authenticates *as that user*, so
  an admin re-serving or confirming another user's rotation would be handed
  (or would complete the cutover of) a credential that impersonates someone
  else — identity takeover, not a permission gap an admin override could
  legitimately cross. An admin who needs to act on another user's token has
  `revoke_token`/`revoke_for_principal` instead; there is no rotate-as-admin
  path, by design.
- **Under RBAC-on, this composes into an effectively admin-only rotation
  path — a pre-existing property of the surface, not a new caveat.** REST
  rotate/confirm gate on `ApiToken:Rotate` — deliberately its own operation,
  distinct from `ApiToken:Write`'s create/list/revoke axis (round-3 security
  finding; see the `mcp_policy.hpp` `tier_allows()` operator-tier comment for
  the full narrative on why a shared op string was rejected) — which the
  RBAC seed data (`rbac_store.cpp:397,480,662`) grants only to
  `Administrator` and `ApiTokenManager` — no other built-in role (`Operator`,
  `PlatformEngineer`, `Viewer`, `ITServiceOwner`) holds it. Composed with the
  self-service-only requirement immediately above (no admin override), an
  `Operator`- or `Viewer`-role user who owns a token has **no** RBAC-on path
  to rotate it themselves, and no admin can do it on their behalf either —
  the token cannot be rotated by anyone until its owner is separately
  granted `ApiToken:Rotate`. This mirrors the posture of the surface's other
  operations — `POST /api/v1/tokens` (create) is gated on `ApiToken:Write`;
  `DELETE /api/v1/tokens/{id}` is gated on the sibling `ApiToken:Delete`
  operation (`rest_api_v1.cpp:2624`) — and the RBAC seed data grants all
  three operations to the same two roles (`Administrator`,
  `ApiTokenManager`) and to no others, so the admin-only conclusion holds
  identically across create, delete, and rotate. It is stated here because
  "self-service" throughout this section means *self-service subject to
  holding the relevant `ApiToken:*` grant*, never *available to any
  authenticated owner*.
- **Under the shipped RBAC-OFF default, self-rotate was admin-only for
  everyone else until #2963 fixed it — composed with the self-service-only
  ownership check, the feature was reachable by nobody but an admin in the
  actual out-of-the-box configuration.** RBAC ships off, so before this fix
  `AuthRoutes::require_permission`/`require_scoped_permission`'s legacy
  fallback denied every non-`Read` operation — `ApiToken:Rotate` included —
  to a non-admin caller, exactly like `ApiToken:Write`/`Delete` above. But
  rotation is inherently self-targeted in a way create/delete are not: the
  store already refuses any `requesting_user` other than the resolved
  token's own `principal_id`, so gating the ATTEMPT on an admin role added
  no safety, only unreachability. The decision (#2963): `ApiToken:Rotate` is
  now on the legacy self-service allowlist
  (`server/core/src/legacy_self_service_allow.hpp`) — the ONLY (securable,
  operation) pair on it today — so a plain non-admin, non-MCP-tier caller
  (a cookie session or an untiered PAT) may attempt rotate/confirm under
  RBAC-off; the store's ownership check is what actually decides whether it
  succeeds. This is the mirror image of `authz_topology_floor.hpp`'s
  `kTopologyFloor` (which narrows the legacy fallback for authorization-
  topology reads regardless of the toggle) — one list widens a single
  self-targeted exception, the other floors a fixed admin-only set; neither
  overrides a live RBAC grant, and both apply strictly inside the legacy
  branch, below it. The exemption does **not** widen to `ApiToken:Write`/
  `Delete` or any other operation — see that header's own criteria for what
  else could ever join it.
- **Not an ownership-enumeration oracle.** The non-owner rejection is folded
  into the exact same wording the genuinely-nonexistent-token case uses
  (`"no such token to rotate"` / `"no such token to confirm"`) — a caller
  cannot distinguish "this token doesn't exist" from "this token exists but
  isn't yours" from the error text alone. Mirrors the posture the human
  `DELETE /api/v1/tokens/{id}` route already takes for a non-owner.
- **Lifetime-neutral by deliberate choice — rotation cannot be used to
  extend a grant.** The successor's absolute `expires_at` always inherits
  the predecessor's verbatim (a perpetual token stays perpetual; a 30-day
  token stays a 30-day token measured from its own original grant) — never
  recomputed as `now + 90d`, which would silently extend authorization
  lifetime through what should be a lateral credential swap. The store-level
  API retains an internal `successor_expires_at` override parameter, but the REST route
  deliberately does not expose it — a senior-architecture ruling, recorded
  in the security review, that rotation must read as lifetime-neutral in
  CC6.3 evidence with no caller-controlled escape hatch. A caller that
  genuinely needs a longer-lived replacement mints a fresh token via `POST
  /api/v1/tokens` instead, which is a distinct, separately-audited action.
- **Confirm error taxonomy is adjudicated, not ad hoc** — the state
  classifier (`rotation_confirm_state.hpp`'s
  `classify_confirm_state_in_group`, the group-scoped sibling of the
  engine arm's `classify_confirm_state`) distinguishes a POSITIVE fact
  (`kGroupEmpty` — the principal-wide active read succeeded and returned
  rows, but none carry the pinned `rotation_group`: the rotation has
  already resolved) from a genuinely AMBIGUOUS one (`kAmbiguousEmpty` — the
  principal-wide read came back empty, indistinguishable from a swallowed
  `SELECT` failure). `kGroupEmpty` classifies `Conflict` (REST `409` / MCP
  `kInvalidParams`, terminal — "rotate again if a new rotation is needed",
  never retry the same confirm); `kAmbiguousEmpty` stays `Transient` (REST
  `503`, retryable). An earlier round had this backwards — `kGroupEmpty` as
  `Transient` — which independent architect adjudication corrected before
  merge: reusing a retryable classification on a permanently-failing state
  would make a conforming agentic client (one that honours the tool's
  `idempotentHint`) retry that exact call forever. See the "Confirm replay
  classification (#2404)" bullet under the engine arm above for the
  precedent this decision follows, and
  `engine_store_error_class.hpp`'s file-level doc comment for the shared
  classifier both transports read through.
- **Store-layer scope only in this branch.** REST:
  `POST /api/v1/tokens/{id}/rotate` / `.../confirm`
  (`docs/user-manual/rest-api.md` "API Tokens" for the REST reference,
  `docs/user-manual/authentication.md` "Rotating a Token" for the operator
  walkthrough) — self-service, gated on
  `ApiToken:Rotate` (the human permission axis, distinct from
  `ApiToken:Write`'s create/list/revoke axis; **not** `Security:Write`,
  which gates the engine admin surface), MFA step-up re-validated on every
  call including an idempotent grace-window re-serve. Telemetry:
  `docs/observability-conventions.md` + `docs/user-manual/metrics.md`
  "Human API-token confirm metric (P2 #11)" (`yuzu_api_token_rotation_*`,
  `yuzu_api_token_confirm_total`, both kind-discriminated from the engine
  family at the one `rotation_sweep_names_for_kind` chokepoint,
  `rotation_sweep_naming.hpp`). Audit:
  `docs/user-manual/audit-log.md` (`api_token.rotate`, `api_token.confirm`,
  `api_token.reveal`, `api_token.rotation.auto_revoke`,
  `api_token.rotation.successor_unused`). **MCP tool twins
  (`rotate_api_token` / `confirm_api_token_rotation`) have shipped as of
  this section** — see `docs/mcp-server.md` "Human API-token rotation
  tools" and `docs/user-manual/mcp.md` rows 70–71 for the MCP-side
  reference; REST and MCP now have full parity on this surface.
- **The authority-inheritance guard closes the escalation direction, but is
  not equivalent to gating `Rotate` the way `Delete` is gated (governance
  Gate 8 follow-up).** The caller's own current
  `mcp_tier`/`scope_service` must equal the predecessor's (a plain cookie
  session holding neither is the one exception), and the successor keeps the
  predecessor's tier and scope. That does not bound
  the lineage lifetime: for a token caller the bearer lifetime rule (see
  "Token issuance hardening" below) does. The tier check does not, on its own, make `rotate`/`confirm` net-neutral with
  `revoke`/`delete`: `mcp_policy.hpp`'s `requires_approval()` ticket both at the
  `supervised` tier like every non-read pair, but `tier_allows()` admits
  `ApiToken:Rotate` at the `operator` tier and `requires_approval()` asks that
  tier for no ticket. An operator-tier caller can therefore rotate-then-confirm
  a same-principal sibling token of equal tier and scope (destroying its
  predecessor and revealing a fresh successor secret to themselves) with
  neither `ApiToken:Delete` nor an approval. The successor keeps the sibling's own tier, scope and
  lineage lifetime, and a real residual remains:
  availability (the sibling's predecessor is destroyed) plus cross-consumer
  credential capture, within one principal's own tokens. **#2963 widens this
  residual's reach, not its shape** (governance Gate 4 UP-3): a full-authority
  session (empty tier/scope) can now rotate-then-confirm a same-principal
  SIBLING that carries a tier or scope, not only an untiered/perpetual one —
  previously the bare tier-equality guard blocked that combination
  structurally. Concretely: a caller who compromises only a principal's
  cookie session (e.g. via XSS/CSRF) can now silently rotate/confirm a
  *different*, genuinely MCP-tiered automation token belonging to the same
  principal, breaking whatever consumes it. Still no privilege gain — the
  successor inherits the sibling's own tier/scope, never the attacker's — so
  this stays an availability/credential-capture residual, not an
  authorization one, and the disposition is unchanged: `ApiToken:Rotate`
  remains deliberately not approval-gated at the operator tier (the supervised tier
  asks for a ticket, see above), and this is accepted, not fixed, by this decision.
- **The guard's blocking of the DE-escalating direction was decided and
  fixed by #2963 — a single full-authority exception, not a tier lattice.**
  The guard was originally bare equality, not "no broader than": a cookie
  or JIT-elevated interactive session carries an empty `mcp_tier`/
  `scope_service`, which matched an untiered predecessor but did **not**
  match a token that itself carried a tier or scope — so the owner of an
  MCP-tiered or service-scoped token could not rotate or confirm it from
  the dashboard or a plain interactive REST session at all, only the
  holder of that token's own secret (or an equally-tiered session) could.
  This was backwards precisely when the token's secret is the thing under
  suspicion, which is the main reason anyone rotates. The decision: a
  caller presenting empty `""`/`""` — no standing tier/scope authority at
  all — may now rotate/confirm ANY of its own tokens regardless of that
  token's tier/scope (`caller_may_act_on_tiered_token`,
  `api_token_store.cpp`). This is deliberately a single special case, never
  a general "no broader than" ordering: such a caller already holds a
  strict superset of what any tiered/scoped token can do, and the
  successor still inherits the TOKEN's own narrower tier/scope verbatim,
  never the caller's, so nothing is escalated. A caller holding SOME
  non-empty tier/scope still refuses on exact equality against a
  DIFFERENT one — no lattice comparison was introduced. See
  `docs/user-manual/authentication.md` "Rotating a Token" for the
  operator-facing statement, and `docs/user-manual/rest-api.md`'s
  rotate/confirm error matrices for the wire-level behavior. The
  `"no such token to rotate"`/`"...to confirm"` wording stays identical
  for absent/not-owned/genuinely-mismatched-tier and is still not an
  authority-probing oracle — it no longer needs to also cover the
  full-authority-caller case, since that case now succeeds instead of
  being folded into the same denial.
- **A token within 24h of its own expiry cannot be rotated — by design, not
  a gap, decided explicitly by #2963.** The overlap window has a 24h floor
  (`kOverlapFloorSecs`, `api_token_store.cpp`) and rotation is deliberately
  lifetime-neutral (the successor inherits the predecessor's `expires_at`
  verbatim, per the bullet above) — so `now + overlap_secs` cannot be made
  to fit inside a window shorter than 24h without either extending the
  token's lifetime or shrinking the overlap floor, and neither is
  acceptable: the floor exists so both the old and new secrets are
  verifiably live long enough for a controlled cutover. The store already
  refuses this case with a specific, non-generic error
  (`"overlap window would exceed the predecessor credential's expiry"`),
  and #2963 confirms that message is the intended terminal answer, not a
  bug to patch — rotation is not a renewal mechanism. The path for a token
  nearing expiry is to mint a fresh one via `POST /api/v1/tokens` before
  the old one lapses, exactly as for a caller wanting a longer-lived
  replacement (the bullet above). No code change; this bullet exists so
  the boundary is stated plainly instead of only discoverable from the
  error text.
- **A non-admin rotation caught mid-flight by an RBAC-off→on toggle can strand
  at `confirm`, and can require MANUAL operator resolution, not merely a
  delay — corrected 2026-09-17 after PR #4470 review, governance Gate 4 UP-6
  originally understated this.** `ApiToken:Rotate` is granted only to
  `Administrator`/`ApiTokenManager` under RBAC-on (`rbac_store.cpp`'s seed
  data) — before #2963 only an admin could start a self-service rotation at
  all, so this toggle race could only ever strand an admin, who already
  holds the RBAC-on grant and is unaffected. Now a non-admin owner can start
  one under the RBAC-off legacy allowlist; if an operator enables RBAC
  before that caller confirms, `confirm` hits the RBAC-enforced branch and
  403s for a non-admin role lacking the grant. **Whether this self-heals
  depends entirely on whether the successor secret is ever actually
  presented for authentication** — the background sweep's eligibility
  predicate (`kRotationEligiblePredicate`, `api_token_store.cpp`) requires
  the successor's `last_used_at <> 0`, which `confirm` never sets and which
  only a real authenticated request using the new secret sets. A caller
  whose automation is still waiting on a successful `confirm` signal before
  switching to the new secret — precisely the shape of this stranded case —
  may never present it, in which case the pair is **PERMANENTLY ineligible**
  for the sweep (the same "dropped/lost secret" case documented above for an
  ordinary rotation, not a special one), and requires an operator to revoke
  one of the two credentials manually; it does not resolve on any documented
  timescale on its own. There is no admin-override confirm path
  (rotate-as-admin/confirm-as-admin is deliberately not offered, per the
  identity-takeover rationale above). Accepted, not fixed, by this decision:
  enabling RBAC mid-flight against in-progress self-service rotations is an
  operator action outside this feature's scope to guard against, but the
  operator-facing guidance must state the manual-resolution possibility
  plainly rather than imply automatic recovery.
- **Known residual gaps, tracked, not fixed by this capability:** three
  pre-existing issues were surfaced while building this feature and filed
  rather than folded in silently — `#2943` (a confirm-path fallthrough
  shared by both arms that the human arm inherits), `#2944` (an
  engine-only defect; this feature's own REST route does not have it), and
  `#2945` (security-labelled, an open credential-**minting** escalation on
  the `ApiToken:Write` chokepoint — distinct from this feature's own
  rotate/confirm routes, which now gate on the separate `ApiToken:Rotate`
  operation seeded to the SAME two roles). None is a defect *in* the shipped
  rotation code itself. Full
  detail, mechanism, and compensating-control status — `#2945` in
  particular is **not** merely "unrelated and tracked separately"; it is
  recorded as an open risk against the sibling `ApiToken:Write` mint
  surface — are in the security review's "Open risks" section:
  `docs/security-reviews/human-token-rotation-2026-08-10.md`.

## Agent enrollment (3 tiers)

- **Tier 1 (manual approval)** — agents without a token enter a pending queue; admin approves/denies via Settings page. Agents retry and are accepted once approved.
- **Tier 2 (pre-shared tokens)** — admin generates time/use-limited enrollment tokens via the dashboard; agents pass `--enrollment-token <token>` (or `--enrollment-token-file <path>`, which keeps the token off the command line) at startup for auto-enrollment.
- **Tier 3 (platform trust)** — proto fields reserved (`machine_certificate`, `attestation_signature`, `attestation_provider`) for future Windows cert store / cloud attestation enrollment.
- **Enrollment token persistence** — Postgres-authoritative since HA WS-6 6.2 (`auth.enrollment_tokens` / `auth.pending_agents`, shared by every server replica), not per-replica `.cfg` files. `AuthManager`'s file mode is deleted, not deprecated: `consume_and_enroll` is a single guarded-UPDATE transaction (exactly-N winners across pooled connections AND across separate server processes — a max_uses=1 token race never double-accepts), and every enrollment/pending call fails CLOSED with no `AuthDB` attached. A pre-6.2 install's `enrollment-tokens.cfg` / `pending-agents.cfg` are imported exactly once, at the first 6.2 boot, under a per-file content-fingerprint marker (`auth.import_meta`) that never resurrects an already-removed/denied/revoked row and refuses (never merges) a mismatched-fingerprint file; see `docs/adr/2002-high-availability-architecture.md` §8.
- **Agent `--enrollment-token` CLI flag** — passes token in `RegisterRequest.enrollment_token`. **`--enrollment-token-file <path>`** (env `YUZU_ENROLLMENT_TOKEN_FILE`) supplies the same value from a file: read once at start (under a 5 s deadline) without following a link, accepted only if the first line is a 64-hex token and the opened file is owned by SYSTEM/root, Administrators or the account the agent runs as (on POSIX also not group- or other-writable), takes precedence over `--enrollment-token`, and removed after the first accepted registration or when the server refuses the token. The Windows installer uses it so a service registered by it no longer carries the token on its command line; a service registered by an earlier installer keeps its earlier command line until the installer is run again.

## Per-session peer binding and NAT-aware relaxation

`Register` and `Subscribe` are separate gRPC connections correlated by a
`session_id`. To stop a sniffed `session_id` from being replayed from another
host, Subscribe is bound to the Register connection by **two layers**:

- **Peer-IP binding (#826, hardened #1058/#1059)** — Subscribe's source IP must
  equal the IP recorded at Register (or, under `--gateway-mode`, a trusted
  gateway IP). A mismatch increments
  `yuzu_grpc_subscribe_peer_mismatch_total{event="security"}` and emits a
  `session.peer_mismatch` audit row (`result="denied"`).
- **Identity binding (authoritative)** — the `agent_id`↔session binding (#827)
  and, under mTLS, the client-identity binding (#1118,
  `yuzu_grpc_subscribe_identity_mismatch_total`). These are *stronger* than
  source IP.

**NAT-aware relaxation (#1128).** Exact-IP binding false-rejects a legitimate
agent whose Register and Subscribe egress *different* public IPs (multi-egress
NAT, proxy pool, CG-NAT, SD-WAN). Strict exact-match is the **default**; two
**opt-in** accommodations downgrade a mismatch to *advisory* (audit + metric, no
reject) instead:

1. **mTLS-advisory — `--nat-trust-mtls-identity`** (`Config::nat_trust_mtls_identity`,
   **default off**) — when enabled, a verified client identity matching the one
   bound at Register treats the IP as defence-in-depth only, so the mismatch is
   tolerated. **Opt-in because it is safe ONLY with per-agent client certs:** a
   shared/fleet-wide cert makes every identity "match", which would let an
   insider agent replay another agent's session from its own IP (gov UP-2). Off
   by default — identity-match never relaxes the IP binding unless the operator
   affirms per-agent certs via this flag.
2. **`--trusted-nat-cidr <cidr>[,…]`** (`Config::trusted_nat_cidrs`) — when the
   Register *and* Subscribe IPs both fall inside one operator-declared range
   (analogous to `--gateway-mode`, but for direct-connect NAT). Declaring a
   range asserts the hosts in it are mutually trusted not to replay each other's
   sessions — keep ranges narrow (never `0.0.0.0/0`). Malformed entries are
   logged and ignored at startup.

A mismatch *outside* both accommodations is still a hard reject — the replay
guard is intact, and an empty/malformed extracted IP is always reject (#826:
empty is a mismatch, never a wildcard). A tolerated mismatch emits
`yuzu_grpc_subscribe_peer_advisory_total{event="security",reason=…}` plus a
`session.peer_mismatch` audit row with `result="ok" outcome=advisory`. The pure
decision lives in `AgentServiceImpl::evaluate_peer_binding` (unit-tested);
CIDR containment in `cidr_match.{hpp,cpp}`.

**Gateway origin-IP attribution (#1064).** On the gateway `ProxyRegister` path
the server's transport peer is the *gateway's* IP, so audit rows would
mis-attribute the source (SOC 2 CC7.2). `RegisterRequest.gateway_observed_peer`
(an optional, gateway-authoritative, transport-agnostic field — carried in the
message, not in transport metadata) carries the agent's origin IP; the server records
`source_ip`=agent origin and `gateway_ip`=transport peer, falling back to the
gateway IP (`origin_observed=false`) when absent. The *direct* Register path
ignores the field, so a *direct* agent cannot forge a source IP. It is **not** a
defence against a compromised gateway (which is inside the trust boundary and
can set any value) — both `source_ip` and the gateway's `gateway_ip` are
recorded so an auditor can cross-check. **The gateway sets the field itself and
discards whatever the agent sent** (`yuzu_gw_agent_service:register/2`): the value
is the call's origin address as the gateway's own gRPC layer decides it — the
transport peer by default, or the address a trusted proxy vouched for when the
listener is configured with an `origin` mode (`proxy_protocol` or `forwarded_for`,
judged by who connected, never by whether the claim matches; a claim from a peer
that is not a configured proxy is ignored, and attributed to its TCP peer) — as a
bare IP text. Empty means no observation: on a listener configured as proxied, a
trusted proxy that gave no usable address (a PROXY `LOCAL`, a missing or unusable
`x-forwarded-for`) is sent as empty rather than attributed to the proxy itself, and the
server then records `source_ip`=the gateway node with `origin_observed=false`. A
listener left in `transport` mode behind a proxy that was never configured records the
proxy's address and nothing flags it. The server cannot tell a gateway that overwrites
the field from an older one that forwards the agent's value, so all gateways must be
upgraded before `source_ip` is relied on. See `docs/user-manual/gateway.md`,
"Client addresses behind a proxy".

## HTTPS and bind defaults (hard invariants)

- **HTTPS by default** — `https_enabled` defaults to `true`. Operators must provide `--https-cert` and `--https-key`, or use `--no-https` for development. The `--https` flag was replaced with `--no-https`.
- **Secure bind default** — Web UI binds to `127.0.0.1` by default (not `0.0.0.0`). A startup warning is logged if overridden to all interfaces.
- **Metrics auth** — `/metrics` requires authentication from every peer by default; a loopback peer is NOT exempt (a same-host proxy or sidecar makes remote callers look loopback). `--metrics-trust-loopback` is the explicit opt-in for a direct loopback peer (still refused when a forwarding header is present); `--metrics-no-auth` overrides for monitoring infrastructure. The one decision is `metrics_loopback_peer_exempt` in `web_utils.hpp`, called from the pre-routing handler.
- **Private key permission validation** — Server refuses to start if TLS private key files are group/others-readable on Unix. Uses `std::filesystem::perms` check. Skipped on Windows.
- **CORS on all API endpoints** — CORS headers applied via `set_post_routing_handler` for all `/api/` paths.
- **JSON error envelope** — All error responses use structured `{"error":{"code":N,"message":"..."},"meta":{"api_version":"v1"}}` envelope. Health probes (`/livez`, `/readyz`) use `{"status":"..."}` contract.

## Default certificates (PKI PR2, v0.13.0+)

A fresh install no longer refuses to start without operator certs. On first boot
the server generates a per-install internal CA (ECDSA P-384, 10-year) and P-256
leaves for the HTTPS, agent-gRPC, and management-gRPC listeners under the cert
directory (`auth::default_cert_dir()`; override with `--ca-dir`), recorded in
`ca_store` (Postgres, ADR-0053). Implementation: `default_certs.{hpp,cpp}` on the
`x509_ca`/`key_provider`/`ca_store` engine. Behaviour:

- **Per-surface, partial-override.** Defaults fill only the surfaces the
  operator left empty; an explicit `--https-cert`/`--cert` still wins. A surface
  with a cert but no key (or vice-versa) is a hard error (refuse to start) —
  operator and generated material are never mixed.
- **Agent-listener posture.** While the agent surface is on default certs the
  agent (and the management listener when it reuses agent creds) runs
  `REQUEST + VERIFY but NOT REQUIRE` client certs — encrypted +
  server-authenticated, so a first-boot agent with no client cert can connect
  and bootstrap one (per-agent mTLS, below). An operator-supplied agent surface
  keeps the strict `REQUEST_AND_REQUIRE` posture (the relaxation is gated on
  `using_default_agent_certs`, never the global `using_default_certs`).
- **Loud, impossible-to-miss notification (six surfaces):** ERROR startup banner
  with the CA SHA-256 + expiry; one-shot audit `server.default_certs_generated` (plus `server.default_certs_server_identity_upgraded` on the one boot that adds the server identity URI to an existing set, #6016);
  a 300 s periodic reminder + audit `server.default_certs_in_use`; Prometheus
  `yuzu_server_default_certs_active`; `/health` `tls.default_certs_active` +
  `ca_fingerprint` + `ca_expires_at` (unauthenticated — the CA is already in the
  TLS handshake); `/readyz` gains `ca_store`/`ca_root` checks (load-bearing only
  while on default certs).
- **Opt out** with `--no-default-certs` (legacy refuse-to-start). The CA root
  key is a 0600 file (HSM seam in `key_provider`); the threat model is local-host
  compromise — replace defaults with operator/HSM-backed certs for production.

## Per-agent mTLS (PKI PR3, v0.13.0+)

When the server runs with its built-in CA, agents are issued their own client
certificate at enrollment, so the agent↔server data plane is full mutual TLS with
a cryptographic identity bound to `agent_id`. This makes the existing
peer-identity binding (`#1118`) cryptographic with no new binding mechanism — the
issued leaf's `CN` *is* the `agent_id` the server already checks.

Issuance happens on **both** the direct `Register` and the gateway-proxied
`ProxyRegister` paths (PKI PR5d — both share one `sign_agent_csr` chokepoint); see
`docs/pki-architecture.md` "Per-agent enrollment through the gateway" for the
gateway specifics (the agent↔gateway hop is one-way TLS in M1, so through the gateway the
agent's address is attributed by the app-layer `gateway_observed_peer` — attribution, not
authentication — until gateway mTLS lands).

**Re-registration proof (WP01).** An already-`approved` agent id is not re-admitted on the caller's say-so: when the id holds a live leaf in `ca_issued`, `Register` and `ProxyRegister` require the current leaf (direct: the mTLS peer certificate; through the gateway: the certificate the gateway witnessed, `RegisterRequest.gateway_attested_peer_cert_pem`) or a fresh single-use enrollment token, and refuse a revoked identity, with a gRPC status before any session state is touched. One shared decision (`agent_reregistration_gate.hpp`); `--agent-reregistration-proof off|audit|enforce` (default `audit`). Full statement and the not-covered list (`--no-tls`, plain TLS, operator-CA agents, expired leaves): `docs/pki-architecture.md` "Re-registration proof (WP01)".

**Bootstrap (chicken-and-egg) — resolved on one port.** The agent has no client
cert on first boot, but the data plane requires one. Resolution:

1. The agent connects server-authenticated TLS (verifies the server leaf against
   the CA cert it was given via `--ca-cert`), presenting **no** client cert.
2. The agent generates an EC P-256 keypair + a PKCS#10 CSR and sends the CSR in
   `Register` (`RegisterRequest.csr_pem`). The agent's private key never leaves
   the host.
3. When enrollment is approved (token / attestation / admin-approve — unchanged)
   **and** the built-in CA is active, the server verifies the CSR's
   proof-of-possession, signs a client leaf — `CN=<agent_id>` + URI SAN
   `yuzu://<ca-fingerprint>/agent/<agent_id>` — sized to ≤ the CA's `notAfter`,
   records it in `ca_store` (`purpose=agent`), and returns it in
   `RegisterResponse.issued_certificate` + `issued_ca_chain`. **The CSR's own
   subject/SAN are ignored** — identity is set by the server from the
   authenticated enrollment, never from attacker-controlled CSR fields (this is
   what stops an enrolling agent requesting another agent's identity).
4. The agent persists the leaf + key (`0600`) + chain under `--cert-dir`
   (default `<data-dir>/certs`), rebuilds its channel, and **re-Registers
   presenting the leaf** — a fresh session whose bound identity is the leaf's
   `CN`. (The first, no-cert session bound an empty identity, so the data plane
   would reject it; re-registering binds `CN=<agent_id>`.)

**App-layer enforcement.** `Register` is the only RPC permitted without a verified
client identity (it is how an agent obtains one). Enforcement is **gradual**, so
per-agent mTLS rolls out without breaking a heterogeneous or mid-upgrade fleet:

- `Register` is bootstrap-exempt but, if a client cert *is* presented (re-auth /
  renewal) and it is one of **ours** (issuer-scoped via `is_yuzu_issued`), it must
  match `agent_id` and must not be revoked. A foreign cert (multi-CA bundle) falls
  through to bootstrap.
- `Subscribe` rejects a presented leaf whose serial is on the CRL before taking
  the agent-plane lock (`yuzu_grpc_revoked_cert_total{rpc=subscribe}`), then
  enforces the `#1118` identity overlap **only when the session bound a client
  identity at Register** (i.e. the agent presented a cert). A provisioned agent
  therefore MUST present its leaf on `Subscribe` (a no-cert `Subscribe` against a
  cert-bound session fails the overlap → reject, so the stolen-session guard
  holds); a not-yet-provisioned or legacy (pre-PR3) agent has no bound identity
  and continues on the prior posture (session + `#826` peer-IP binding) rather
  than being hard-rejected.
- `Heartbeat`, `DownloadUpdate`, and `CheckForUpdate` reject a presented
  **revoked** leaf (`yuzu_grpc_revoked_cert_total{rpc=heartbeat|download_update|check_for_update}`)
  so a revoked agent is denied liveness, OTA download, *and* OTA version
  discovery — not just the command channel. `DownloadUpdate` also emits an audit
  row (`session.cert_revoked`); `Heartbeat`/`CheckForUpdate` are metric-only
  (high-frequency). `is_yuzu_issued` results are cached (immutable per cert) so
  the per-heartbeat check is not an ECDSA chain verify fleet-wide.
- **Open-stream revocation sweep (H-1).** The `Subscribe` gate above only runs at
  stream establishment, so a long-lived command channel would keep dispatching to
  an agent revoked *after* it connected (a hostile agent never voluntarily
  reconnects). The server's reaper thread therefore runs a periodic
  `AgentRegistry::sweep_revoked` (~15 s, well inside any CRL validity window) that
  re-evaluates every live Subscribe stream's stored leaf against the CRL and
  `TryCancel`s the stream of any now-revoked agent
  (`yuzu_grpc_revoked_cert_total{rpc=stream_sweep}`); the cancelled agent must
  reconnect, where the establishment gate refuses it. The presented leaf is
  stashed on the session only when a revocation checker is wired (CA active), so a
  non-PKI deployment stores nothing. PR4's operator-revoke handler calls the same
  sweep immediately so a dashboard/REST revoke tears the stream down promptly
  rather than waiting for the next tick. The revocation predicate runs off the
  per-session lock (it reads `ca_store`), and teardown re-checks the cert is
  unchanged so a reconnection mid-sweep is not cancelled by mistake.
- `require_client_identity_` is recomputed *after* the default-cert bootstrap
  (`tls_enabled && !tls_ca_cert.empty()`), since it is baked at construction
  before the CA exists.

**Rollout / upgrade.** Because enforcement is gradual, upgrading a fleet to PR3 is
non-breaking: agents that have not yet auto-provisioned (or run
`--no-auto-provision-cert`, or a pre-PR3 binary) keep connecting on session +
peer-IP binding, while provisioned agents get strict mTLS. Once a fleet is fully
provisioned, a future `--require-agent-identity` flag (tracked follow-up) can
harden this to require a bound identity for *every* agent and reject the
unprovisioned fallback. Folding revocation + identity into a single gRPC
interceptor so every identity-requiring RPC enforces them uniformly is the related
follow-up (today they are enforced at `Register`, `Subscribe`, `Heartbeat`,
`DownloadUpdate`).

**Custody & renewal.** The CA issuing key is loaded transiently per signature via
`FileKeyProvider` and zeroed (RAII) so the crown jewel is not resident for the
process lifetime. Server issuance is fail-closed: a cert that cannot be recorded
in `ca_store` (so it could never be revoked) is not handed out, and per-agent
issuance is rate-limited (one signature per `agent_id` per 30 s) so a holder of a
valid enrollment credential cannot spam the signer. Agent leaves are ~1-year and
auto-renew once two-thirds of their lifetime has elapsed (evaluated at agent
start; a fresh CSR rides the next `Register`). Issuance is audited
(`ca.cert.issued`). On the agent, the leaf key is written `0600` via an atomic
`O_EXCL` stage-and-rename on POSIX; **on Windows the key falls back to
`std::ofstream` with no DACL tightening — an explicit owner-only
ACL (`SetNamedSecurityInfoW`) is a tracked follow-up shared with the server's
`FileKeyProvider`, so on Windows run the agent under a dedicated service account
with no inherited group-read on the cert directory until then.**

**Trust scoping.** Presented client certs are accepted as agent identities only
when they signature-verify to *our* issuing CA (`verify_chain`), so in a
multi-CA trust bundle a foreign cert carrying a matching `CN` is not mistaken for
a Yuzu agent (nor conflated with a revoked Yuzu serial). If the server signs but
the agent never receives the cert (an active MITM stripping the field, or a
persistent signer outage), the agent bounds its retries and gives up
auto-provisioning for that run rather than looping.

**Agent CA pinning is fail-closed (#1303).** When the agent has TLS on but no CA
to pin — no `--ca-cert` **and** no install CA auto-discovered at any standard
shared-cert path (`/etc/yuzu/certs/default-ca.pem`, ProgramData on Windows, or
`~/Library/Application Support/Yuzu/certs/default-ca.pem` for a non-root agent
on macOS) — it **refuses to connect** rather than silently falling back to the
system trust store. An empty root set makes gRPC verify against the OS roots, which do **not**
trust a Yuzu self-signed install CA, so with the gateway one-way-TLS edge live any
publicly-trusted impostor cert for the dial host would be accepted — a fail-open
MITM on the command fan-out plane. The deliberate escape hatch is
`--tls-system-roots` / `YUZU_TLS_SYSTEM_ROOTS`, for the legitimate case where the
server certificate chains to a public or corporate CA already in the system store;
it logs a loud warning and is never the default. (`--no-tls` remains the dev/demo
opt-out.)

**Operator surface.** Server: `--ca-dir` (shared with the default-cert
bootstrap). Agent: `--cert-dir` / env `YUZU_CERT_DIR` (where the provisioned
credential lives) and `--no-auto-provision-cert` (disable the CSR-at-enrollment
flow — e.g. when supplying an operator-minted client cert via `--client-cert` /
`--client-key`, or an OS-store cert). The provisioned credential is written under
`--cert-dir` as `agent-client.key` (private key, `0600`), `agent-client.pem`
(the issued leaf), and `agent-ca.pem` (the issuing CA chain the agent pins the
server against). Deleting these files makes the agent **auto-re-provision** on
its next enrollment: it generates a fresh keypair + CSR and the server signs a
NEW leaf with a NEW serial. The previously-issued serial stays in `ca_store`
inventory as a now-orphaned `agent` row that no live agent holds — harmless, but
operators reconciling the issued-cert inventory should expect one orphan row per
key-loss event (revoke the orphan if a strict inventory is required).
**Revocation-bypass guard (#1239 H-2):** auto-re-provision is refused when the
agent's prior cert is *revoked* (not merely orphaned). `sign_agent_csr` scans
`ca_store` for a revoked, non-expired cert with `subject==agent_id` and, if found,
returns `nullopt` (audit `ca.cert.reissue_blocked`, metric
`yuzu_server_ca_reissue_blocked_total{reason=revoked_identity}`) — so a
compromised endpoint cannot drop its key and re-enroll its way back onto the data
plane. Clearing a revocation is a deliberate operator re-approval, never an
automatic consequence of key loss.
Implementation: server signer in `server.cpp`
(`sign_agent_csr` / `is_peer_cert_revoked`) on the
`x509_ca`/`key_provider`/`ca_store` engine; agent provisioning in
`agents/core/src/agent_csr.{hpp,cpp}` (self-contained OpenSSL) wired into the
`agent.cpp` connect/register loop.

**Gateway-proxied agents: revocation scope (known limitation).** Per-agent mTLS
identity and revocation enforcement are **authoritative on direct connect only**.
A gateway-proxied agent terminates its TLS at the *gateway*; on the
gateway→server hop the server's transport peer is the **gateway's** cert, not the
agent's leaf — so the server-side revocation gate and the open-stream sweep above
never see the proxied agent's serial, and a revoked agent behind a gateway stays
functional on the data plane. PR5d closes the *issuance* half of this gap
(gateway-proxied agents now obtain a per-agent leaf via `ProxyRegister`
CSR-signing, so the identity exists and is recorded/revocable in `ca_store`), but
*enforcing* that revocation at the gateway edge is future work: durable
cryptographic through-gateway identity (and therefore through-gateway revocation)
arrives with the gRPC gateway-hop identity design, #5578 (ADR-0066; the
QUIC migration, #376, was withdrawn). Until then, to revoke a
gateway-proxied agent promptly, revoke at the gateway/management layer (disconnect
the agent) in addition to `POST /api/v1/ca/revoke`. This is the same
direct-connect-authoritative caveat called out in `docs/pki-architecture.md`
("Gateway path identity").

**Gateway CSR-swap forgery (R-5, accepted M1 residual).** Wiring `ProxyRegister`
to sign forwarded CSRs makes the gateway a bounded **confused deputy**. The
server signs the relayed CSR's public key under the **gateway-supplied**
`agent_id` (through the gateway the `agent_id` is a gateway-supplied message field and the
agent's address is the app-layer `gateway_observed_peer`: attribution, not authentication,
and not a transport-cryptographic binding in M1), so a compromised or on-path gateway
can relay a *victim's* `agent_id` paired with its *own* CSR and obtain a real
CA-signed leaf for that `agent_id`. Worse than a transient relay: that leaf is a
durable credential the attacker can present for **persistent direct mTLS
reconnect**, bypassing the gateway entirely — it **survives gateway eviction**.
Compensating controls (why this is accepted for M1, not a live break):

- Every forged leaf is recorded in `ca_issued` and is **revocable** — and #1290
  stamps `via=gateway_proxy` on the `ca.cert.issued` audit + issuance metric, so
  an incident responder can **scope and bulk-revoke the gateway-issued population**
  after a gateway compromise (the row the forensic control depends on).
- The gateway-upstream service admits only an authorized gateway: the caller
  must present a certificate whose SPKI public-key pin is configured on the
  server (plus the `serverAuth` EKU, and a validity window that covers the call)
  before any request is processed, and anything else is refused with
  `UNAUTHENTICATED`. Pins are fixed at server boot; withdrawal is removing the
  pin and restarting, with no revocation read on this path. The pin establishes
  WHICH gateway is calling. It does not restrict which agents a gateway may relay
  for, so a compromised pinned gateway can still assert identities and events for
  the agents behind it: this residual stays accepted, and per-gateway scoping is
  the tracked remediation below. Operator configuration: `docs/user-manual/server-admin.md`.
  Decision record: `docs/security-reviews/gateway-peer-authz-minimal-2026-10-07.md`.
- PR5c **one-way TLS** on the agent↔gateway edge mitigates the *on-path* (non-gateway-
  compromise) variant.

The actual cryptographic remediation — gateway agent-identity **attestation** +
per-gateway issuance **scoping** so a gateway can only obtain leaves for the
`agent_id`s it legitimately fronts — is tracked in **#1292** (cryptographic
through-gateway binding is the gRPC gateway-hop identity design, #5578, ADR-0066). Full threat model:
`docs/security-reviews/pki-pr5-gateway-tls.md`; also summarised in
`docs/pki-architecture.md`.

## HTTP security response headers (SOC2-C1)

All HTTP responses (dashboard, REST API, MCP, metrics, health probes) carry six headers (the plain-HTTP redirect listener sends the first five): `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` (deny-all baseline for camera/mic/geo/usb/etc.), and `Strict-Transport-Security: max-age=31536000; includeSubDomains` (HTTPS only, per RFC 6797).

The CSP is fully `'self'`-only with no external CDN allowance because the HTMX runtime and SSE extension are embedded in the server binary (`server/core/src/static_js_bundle.cpp`) and served from `/static/htmx.js` and `/static/sse.js` — the dashboard works in air-gapped deployments.

The CSP uses `'unsafe-inline'` for `script-src`/`style-src` because the dashboard has inline `<script>`, `onclick=` handlers, and `<style>` blocks; tightening to nonce-based CSP requires a separate dashboard refactor. `upgrade-insecure-requests` is appended to the CSP only on HTTPS deployments.

Operators can extend the CSP via `--csp-extra-sources "https://cdn.example.com https://beacon.example.com"` (space-separated, validated at CLI parse — control bytes / semicolons / `'unsafe-eval'` are rejected at startup with a clear error). The flag's value is appended to `script-src`/`style-src`/`connect-src`/`img-src` only.

Header construction lives in `server/core/src/security_headers.{hpp,cpp}` (`yuzu::server::security` namespace) — the production server and the unit/integration tests in `tests/unit/server/test_security_headers.cpp` (38 cases) share the same `HeaderBundle::make()`/`apply()` code path. The resolved bundle is logged at INFO at startup so operators can confirm activation: `Security headers active: CSP=N bytes, HSTS=on/off, Referrer-Policy="...", Permissions-Policy=N bytes`.

### Close rule for an unread request body (cpp-httplib 0.59)

The main listener's post-routing handler calls `close_if_unread_framed_body`
(`server/core/src/body_cap_httplib.hpp`) on every response, a pre-routing `Handled`
answer included: a response below `400` that left a declared request body
unread carries `Connection: close` (httplib closes a `400`-or-above response
itself). Keep that single call in the post-routing handler: never add a
per-return `set_header` in the pre-routing handler, where a new early return
would forget it, and never move `close_if_unread_framed_body` to
`set_pre_request_handler`, which runs before the body is read. The plain-HTTP
redirect listener closes its redirect answer unconditionally instead (`health_routes.cpp`). The
wiring is pinned by a lexical case in `test_step_up_wiring.cpp`. This rule is
not part of the MFA step-up chokepoint: it sits next to the security-headers
call because both run in the same post-routing handler.

## Self-target principal-destruction guard (hard invariant, #397/#403/ca-B1)

Any handler that destroys, demotes, or otherwise revokes a principal's privileges MUST reject the case where the URL/form target equals the caller's `session->username` (or differs from `session->role` for upserts that demote). UI suppression alone is insufficient — a hand-crafted HTTP request bypasses the dashboard.

**Load-bearing routes today:**

- `DELETE /api/settings/users/:name` — self-delete
- `POST /api/settings/users` — self-demote via role change

**Pattern requirements:**

1. Compare against `session->username` byte-exact. Fail closed when `session->username.empty()`.
2. Emit `audit_fn_(req, "<noun>.<verb>", "denied", "User", target, "<reason>_blocked")` on the rejection branch — `spdlog::warn` alone breaks the SOC 2 CC7.2 evidence chain.
3. Corresponding fragment renderers must accept the session username and suppress destructive controls on the matching row (see `render_users_fragment(const std::string& current_username)` — no default arg, every caller must pass explicitly so a future caller forgetting it is a compile-time failure rather than a silent UI regression).

**Scaling note:** when the third such handler ships, lift the comparison logic into a helper.

## AuthDB — persistent authentication store (Postgres, ADR-0006 — v0.12.0
SQLite retired)

`AuthDB` is **born-on-Postgres**, schema `auth` (`AuthDB(pg::PgPool&,
pg::SecretCodec&)`, migrated via `PgMigrationRunner`, fail-closed
construction — `is_open()`/`is_ready()` false means the server refuses to
start, ADR-0012 §1). It replaced the v0.12.0 SQLite `auth.db` file (itself
the replacement for the original in-memory + on-config-flush model that lost
users on every restart, #618/#388/#527) in the ADR-0006 Wave 3 substrate
migration. Tables: `users`, `enrollment_tokens`, `pending_agents`,
`mfa_recovery_codes`. **Dropped, not migrated:** the SQLite-era `sessions`
table (at the time of this cutover sessions were in-memory-authoritative in
`AuthManager::sessions_`, and that SQLite `sessions` mirror had been a permanent
v1 dead-write, never read back — since HA WS-1/1a (ADR-2002 §4) `sessions_` is a
validate cache in front of the durable Postgres `SessionStore`; see "Durable
operator sessions (HA WS-1/1a, ADR-2002 §4)") and `auth_kv`
(unused scaffolding, superseded outright by `pg::SecretCodec`, ADR-0010).
`ScimStore` migrated in lockstep to its own `scim_store` Postgres schema —
see "Storage" under SCIM v2 provisioning above.

**This was a fresh-start cutover — NOT a backfill.** On first boot against a
Postgres database whose `auth.users` table is empty, `main.cpp` seeds the
config-file admin AND grants it a durable fleet-wide Administrator role, in
one transaction, via `RbacStore::provision_first_admin` (docs/adr/1008-rbac-management-groups-target-architecture.md,
"Delivery note (fresh-install bootstrap)") — `AuthDB::seed_admin_if_empty`'s
own `INSERT ... SELECT ... WHERE NOT EXISTS` is the same TOCTOU-free shape
but is no longer called in production at all (a redundant second call was
removed; it stays exported for its own tests) — and logs a loud "RBAC
BOOTSTRAP" warning plus a durable `rbac.bootstrap.first_admin` audit row.
**A legacy SQLite `auth.db` is never read** — any prior
local accounts, roles, and MFA enrollments that existed only in a pre-cutover
`auth.db` are gone on upgrade; SCIM self-heals on the IdP's next sync cycle;
humans re-enroll MFA. This is a breaking upgrade by design, matching the
`ApiTokenStore` fresh-start precedent (4.1) rather than attempting a
cross-substrate data migration.

`mfa_totp_secret` is `SecretCodec`'s first production consumer (ADR-0010) —
see "MFA / TOTP" above for the envelope-encryption shape and the
`AuthDBError::SecretUnavailable` fail-closed contract. Everything else
(password hashes, recovery codes, enrollment/SCIM tokens) stays a
verify-only hash, unaffected by `SecretCodec`.

Operator recovery: `docs/ops-runbooks/auth-db-recovery.md` (rewritten for
the Postgres substrate — detection signals, the KEK backup-pairing rule, and
the break-glass one-shots' `--postgres-dsn`/`--ca-dir` requirements).
Security review record: `docs/security-reviews/authdb-2026-04-30.md`
(SQLite-era baseline).

The hard invariants for AuthDB-touching changes (schema/`PgPool`
construction, fail-closed posture, `SecretCodec` registration,
config-as-seed-only / fresh-start, role-field ignored, gate-level audit,
MFA fail-closed on secret-read failure, cleanup cadence, snapshot-and-release
publishing) live in `.claude/agents/authdb.md` — the AuthDB review agent
loads them on any change to `auth_db.{hpp,cpp}` / `auth_routes.{hpp,cpp}` /
`auth.{hpp,cpp}` / `auth_types.hpp`.

### Availability coupling and the transient-blip ride-out (#2396)

Every password login makes several PostgreSQL-backed AuthDB calls — the
lockout reserve/refund (`reserve_password_attempt`/`refund_password_attempt`),
and `mfa_status`. Under ADR-0006 the auth substrate is **fail-closed with no
SQLite fallback**, so a store error on the MFA read or the lockout reserve
returns a `503` and mints no session — deliberately, because collapsing an
unreadable enrolled-MFA state to "not enrolled" would silently strip a
privileged account of its second factor (see "MFA / TOTP" above). The cost is
that a *transient* Postgres outage — most commonly the shared pool's
**connect-backoff breaker** fast-failing every acquire for its 200 ms–5 s
window after one connectivity hiccup — could deny **all** logins until it
cleared.

To keep a momentary blip from becoming a console lockout, the **login-decision
reads** `mfa_status` and `load_mfa_row` retry the acquire within a small bounded
budget (`acquire_with_retry` in `auth_db.cpp`: the first acquire is attempted with
`kReadTimeout` (1500 ms), then up to `kAcquireRetries` short retries; worst-case
≈600 ms extra on top of the first attempt). **Since #2146 A2-R1 Gate 8's
fast-fail-on-saturation clamp landed at the shared `PgPool` chokepoint
(`pg_pool.hpp`'s `Options::saturated_fast_fail`, ADR-0012's 2026-09-20 Update),
the first acquire no longer necessarily gets its full `kReadTimeout` budget: if
the pool is already saturated at that instant, the wait is clamped to `min(1500
ms, 500 ms)` = 500 ms instead. This makes the worst case FASTER under
saturation (≈1100 ms total instead of ≈2100 ms), not slower; the `150 ms`
`kAcquireRetryTimeout` retry leg was already below the 500 ms clamp and stays
unaffected.** `mfa_status` is the exact call #2396 names as denying **all**
logins: it `503`s a legitimate, correct-password login on a blip. This **never
weakens fail-closed**: only the *acquire* is retried (a query that ran and
errored is not retried — it will not self-heal in milliseconds), and on budget
exhaustion the call still returns a store-unavailable error
(`AuthDBError::StoreBusy`, which `is_store_unavailable()` treats as unavailable)
→ `503`, no session.

The retry is **deliberately not applied to the lockout reserve / refund**
(`reserve_password_attempt`, `refund_password_attempt`), which run while the
request holds a PBKDF2 slot and a worker: sleeping there during an outage would
let a login pile-up pin one HTTP worker per attempt, starving unrelated routes
(worker-pool starvation, closed in governance review). A failed reserve is
itself the fail-closed `503` and the client retries; a failed refund only leaves
the attempt counted. So no `acquire_with_retry` call ever sleeps while a PBKDF2
slot is held.

The remaining `503`s are made honest and observable: they carry a
`Retry-After` header and a `retry_after_ms` body field, and each fail-closed
refusal **in the initial `POST /login` handler** increments
`yuzu_auth_read_degrade_total{route,reason}` alongside the existing
`yuzu_auth_secret_unavailable_total{route}`. The `reason` label distinguishes a
transient acquire outage (`pool_acquire_timeout`) from a query that ran and
errored (`query_error`) and from an undecryptable/absent secret
(`secret_unavailable`), so SRE can tell a retry-storm apart from a uniform
outage. **Use `yuzu_auth_read_degrade_total{reason="secret_unavailable"}`, not
the coarser `yuzu_auth_secret_unavailable_total`, to alert on a KEK/secret
outage** — the latter also moves on a plain pool blip (it counts every
store-unavailable `503` on the secret path, not only secret-decrypt failures).
The approve and reject routes (`route="approval"`) increment only the coarser counter, never
`yuzu_auth_read_degrade_total`, so that series does not cover them.
One refusal in the initial `POST /login` handler is deliberately in NEITHER of those two
counters: an MFA enrol-init that fails because the host's random-number generator failed
(`AuthDBError::EntropyUnavailable`, #6995). No query failed, so it is counted in
`yuzu_secure_random_failure_total{reason="prng_failure",site="mfa_enroll"}` instead; it is still
the same fail-closed `503`. Test `is_entropy_failure()` before `is_store_unavailable()` at any site
that attributes a refusal to a metric (`is_store_fault()` is the "count as a store outage"
predicate).
The other `is_store_unavailable`→`503` auth sites (`/login/mfa`, step-up,
enrollment, elevate) are not yet reason-instrumented (finer cardinality and
wider coverage tracked as #2401).

**Not addressed here, by design:** break-glass arming (`--break-glass-arm`)
and `--mfa-reset` are host-CLI one-shots that also require a reachable
Postgres and have no PostgreSQL-free local escape hatch — that is inherent to
the ADR-0006 fail-closed posture, and the mitigation for a *sustained*
database outage is Postgres high availability (the `/ha` workstream), not a
local bypass that would itself weaken the fail-closed guarantee.
`--postgres-pool-size` is the operator lever for reducing acquire contention
on the live server (the login path runs on the shared server pool).

### Role recheck at login — row-lock plus post-mint recheck (#4107)

Local-auth credential checks (`authenticate()`/`verify_password()`) re-verify
role against AuthDB *after* the password check, rather than trusting the
in-process cache: `AuthManager::recheck_role_after_credential_check` calls
`AuthDB::recheck_role_locked`, which takes a `SELECT ... FOR UPDATE` row lock
on the user's row and holds it across the in-process cache write — the same
technique `mfa_verify_login_code` already uses to close its own replay race.
This closes the same-process AND cross-replica divergence residual an
earlier, now-retired in-memory version counter could only narrow (a version
counter can tell you something changed since you looked; it cannot make your
look happen atomically with the change) — Postgres row locks serialize at the
database-engine level, not per-process, so a racing `update_role()`/
`reactivate_user()` from a different replica sharing the same Postgres
primary is serialized against this read exactly like a same-process writer.

**What the row lock alone does NOT close: the check-then-mint gap.** A role
this call observes under the row lock is provably fresh at the moment of the
read — but `persist_new_session` (the actual session mint) is a separate,
later step, outside the row lock (external adversarial review, fjarvis, PR
#4076 — "an inherent check-then-mint gap no non-serialized recheck can
close"). A demotion committing in the window between this function returning
and the mint completing would otherwise mint a session at the pre-demote
role, surviving that demotion's own session sweep (`update_role`'s
`std::erase_if(sessions_, ...)`, which already ran before the new session
existed).

Closing that gap by holding AuthDB's row lock across the mint was considered
and rejected — `persist_new_session` calls `SessionStore::create` in durable
mode, and holding one store's pool lease while calling another is exactly
the cross-store-lock deadlock hazard §3 above names for the structurally
identical OIDC/SAML deprovision race (`SessionStore`'s shared write-
generation row is the concrete instance: this row lock could end up waiting
on that row while some other path holds the gen row and needs this row
lock). Closed instead via the SAME pattern already used for OIDC/SAML: mint
normally, then a **post-mint re-check** (`AuthManager::post_mint_role_recheck`)
immediately re-verifies the just-minted role against a fresh AuthDB read and,
on divergence, a store error, or the account having no active AuthDB row at
all (never provisioned, or removed - the same `UserNotFound` branch
`recheck_role_after_credential_check` uses), revokes the session
(`invalidate_user_sessions`) and denies. Wired into both `authenticate()` and `create_local_session()` —
the latter also closes the same gap for the MFA login-challenge (TOTP/
recovery verify at `/login/mfa`) and enrollment-confirm routes, whose
caller-supplied role can be stale across an entire TOTP round trip, a
wider window than `authenticate()`'s own — NOT `/login/mfa/stepup`, which
re-proves MFA on an existing session and never calls `create_local_session`.

**The honest guarantee.** For the SAME-PROCESS/single-primary-Postgres case
this is airtight, not merely narrowed: a racing `update_role()` commits its
AuthDB `UPDATE` before taking `mu_` to sweep `sessions_`, and the mint's own
`mu_` write is mutually ordered against that sweep, so either the sweep
(running after the mint) removes the just-minted session, or the post-mint
recheck (running after the demote's already-committed write) catches the
divergence directly — one of the two always fires. Ordinary READ COMMITTED
visibility extends the same guarantee across replicas sharing one primary,
with no per-replica coordination needed. **Not closed:** a demote landing
strictly between the post-mint recheck's own read and the response/
`Set-Cookie` actually reaching the client is invisible to this mechanism —
closing that would mean holding the mint's transaction open all the way to
the HTTP response, a larger change than a role recheck (the same residual
OIDC/SAML's own post-mint recheck discloses, `docs/adr/2001-scim-oidc-identity-linkage.md`
"Known residuals").

A denied mint is audited via `auth.login` `result=failure`,
`detail=reason=session_mint_failed;cause=<cause>[;method=...]`
(`auth_routes.cpp`) and counted in `yuzu_auth_login_session_mint_denied_total`.
The plain password sign-in (`POST /login`) still writes the literal
`cause=undifferentiated` with no `method`: it does not receive the mint's
denial, so a genuine role divergence, a post-mint store error and a plain
`SessionStore` persist failure (an ordinary availability event, unrelated to
the role recheck at all) all look the same there, since `create_local_session`'s
empty-string return collapses them. The MFA mints (`POST /login/mfa`, with `method=password+totp` or
`password+recovery`, and `POST /login/mfa/enroll`, with `method=password+totp-enroll`) pass the mint's `MintDenial` through
`mint_denial_cause` and name the cause: `persist_failed`,
`verification_future_dated`, `role_changed`, `credential_changed`,
`factor_changed` or `recheck_unavailable` (`undifferentiated` only for a denial
the mint did not name). Unlike the OIDC/SAML counters' genuine-vs-store-unavailable
split, this counter is not a role-recheck-specific signal and must not be
alerted on as one.

## RbacStore — the authorization substrate (Postgres, ADR-0041 — SQLite `rbac.db` retired)

`RbacStore` (`server/core/src/rbac_store.{hpp,cpp}`) is the **authorization
substrate**: role definitions, role→permission grants, principal→role
assignments, RBAC groups + membership, and the global `rbac_enabled` flag.
`require_permission` / `require_scoped_permission` / `authorize_list_read`
(World-A confinement, ADR-0017) / the engine-principal default-deny path
(ADR-0031) all resolve through it. It moved from the SQLite `rbac.db` file to
the server's PostgreSQL substrate in the ADR-0041 (Wave 2.1) migration, schema
**`rbac_store`**, born-on-Postgres on the shared server `PgPool` with
fail-closed construction (`!is_open()` → the server refuses to start,
ADR-0007/0012 §1). It is the **highest-blast-radius store** on the migration
ladder — a defect here is a fleet-wide authorization failure — and reuses the
shared pool, so it adds **no new flag or environment variable**.

**Reads FAIL CLOSED — deny-on-degrade (the load-bearing invariant).** Every
authz read keeps its `bool`/deny-on-error contract: a store-not-open,
pool-acquire timeout, or query error returns **deny** (`false` for the
`check_permission` / `check_scoped_permission` / `holds_permission_via_any_group`
bool checks; the empty/most-restrictive result for
the list/scope reads), NEVER allow. Where a caller needs to distinguish "denied"
from "store degraded" for a 403-vs-503 decision (e.g. `authorize_list_read`),
that is exposed via a **separate** tri-state / `std::expected` accessor — the
plain `bool` path stays deny-on-error so no existing chokepoint can regress to
fail-open. `RbacStore::check_scoped_permission_checked` (#3739) is that accessor for the
per-agent scoped gate: `true` is granted, `false` is a definitive denial, and
`unexpected(msg)` means the answer is a deny *because a read failed* (the first
failed read wins; an allow and an explicit deny-group hit are returned as such).
`check_scoped_permission` is its `value_or(false)` wrapper, so every other
caller is unchanged. `AuthRoutes::require_scoped_permission_outcome` uses it to
label the `auth.scoped_permission_required` audit row `(read degraded:
mgmt_group_store|rbac_store)` and also returns that class to its caller as a
typed `ScopedGateOutcome` (`scoped_gate_outcome.hpp`: `Denied`, `Unauthenticated`,
`Unavailable`, `MgmtGroupReadDegraded`, `RbacReadDegraded`, `Admitted`); the
Boolean `require_scoped_permission` is that function compared with `Admitted`,
so every other caller is unchanged and the response stays a fail-closed 403
whatever the class. The two typed callers today are the Echo purge and re-enable
fragments and the REST Echo purge. The fragments use the class to tell an outage
from a denial (503 and `store_unavailable`, not the 404 and `scope_violation`).
The REST purge keeps the gate's own status (the fail-closed 403 for a degraded
read) and uses the class only for the metric result and, at the recheck, the
failure row's detail. The
engine-principal branch of the gate deliberately keeps the unchecked read, so an
engine caller's degraded read is the plain `Denied` class. This **closes the prior "fails open on a corrupt `rbac.db`" hole**:
under SQLite a corrupt/unreadable RBAC store could fall through to an engaged
allow at some call sites; the PostgreSQL `rbac_store` now denies on any degrade.

**Cross-replica coherence — durable generation token.** Each replica keeps its
in-process permission cache (`perm_cache_`) but validates it against a **durable
`rbac_meta.write_generation` counter** bumped in the same transaction as every
mutation (`assign_role`, `unassign_role`, `set_permission`, role/group changes,
`set_rbac_enabled`). A read refreshes its cached view of the durable generation
at most once per `kRbacGenerationRefreshMs` (1000 ms — one cheap indexed
single-row `SELECT`, not a permission re-query) and clears `perm_cache_` on a
change; a local mutation bumps the counter and clears its own cache immediately.
This bounds cross-replica staleness to the refresh interval under normal
conditions: a revoke on replica A is typically visible on replica B within
~1 s. **That bound is a target the refresh loop aims for, not a hard
guarantee**: the interval-gating timestamp is claimed BEFORE the query runs
(deliberately, to prevent a refresh stampede), so a concurrent reader that
lands while a refresh is genuinely slow (pool saturation, a Postgres blip)
can observe staleness beyond the interval. That condition is now measured,
not silently assumed: a durable-completion timestamp tracks only actual
refresh successes (separately from the stampede-gating timestamp), and a
reader who misses the gate while already past the bound counts a
`stale_beyond_accepted_bound` degrade (fjarvis #2703 F3) — the read still
proceeds from the existing cache; nothing is denied. **Updated 2026-08-11
(#2703 Gate 7 merge-slice, ADR-0041 "Update" section — supersedes the
original "assume changed" text below it):** a failed generation refresh no
longer clears the cache immediately. Trust is extended for a bounded **~5 s**
window (`kRbacStaleServeBoundMs`) past the last confirmed-good refresh — a
deliberate bounded-staleness-for-continuity tradeoff, layered underneath the
~1 s propagation target above. Only once that 5 s bound is exceeded is the
failure treated as "assume changed" (cache cleared) and counted as a
`generation_refresh_failed` degrade. A separate fail-fast circuit breaker
(2 consecutive pool-acquire/query failures, including those of the
`ITServiceOwner` ceiling read behind service-scoped tokens) independently bounds how long an
**uncached** check can block on a doomed pool — it denies such checks
immediately once open, but it does not itself clear the cache or shorten the
5 s bound; a cache hit is served regardless of breaker state. The breaker counts
*consecutive* failures and any successful authz read, a ceiling read included, resets the count, so a
partial fault that lets the `role_permissions` read succeed while other authz reads fail can delay the
breaker opening for operators' cache-miss checks. **The bound is
tight only for pool-acquisition failure** (no connection available within
the 250ms acquire budget — well under a second for 2 consecutive attempts).
A query that acquires a connection and then blocks on a PostgreSQL-side lock
inherits `PgPool`'s `lock_timeout` (10s default) instead — measured ~18.5s
for 2 such attempts against a live held `ACCESS EXCLUSIVE` lock on
`rbac_meta` (#3016); both modes still converge on a fail-closed deny, just
not at the same speed. See
`docs/enterprise-readiness-soc2-first-customer.md`'s "Availability posture
under PostgreSQL degradation" note for the full mechanism and its CAIQ
characterization. **The `rbac_enabled` flag propagates on the same durable
path.** The ~1 s bounded stale-allow window is an **accepted, gate-recorded
residual risk** (well inside the fleet's minutes-scale revocation-latency
envelope); `LISTEN/NOTIFY` (window → 0) is the named follow-up. **The 5 s
stale-serve bound above covers this flag's cached view too, not just
`perm_cache_`:** `rbac_enforcement_in_effect()` — the fail-closed accessor
every confinement-critical caller MUST use instead of the raw
`is_rbac_enabled()` — consults `rbac_enabled_view_degraded()`, which is
gated by the same `kRbacStaleServeBoundMs` window as the permission cache.
A refresh failure inside the bound therefore keeps trusting the
last-known-good `rbac_enabled` state exactly as it keeps trusting cached
permission verdicts; only past the bound does the view count as degraded
and `rbac_enforcement_in_effect()` fail closed (treats degraded the same as
enabled) regardless of what the raw flag last read. **Two callers answer from one statement instead of
the permission cache:** the retryable-503 mapping of `require_permission_impl` (the Forensics tier, the
approval read tier, the software collection settings of one group and the outbound request reads) and
the outbound sender's check of the submitter call `RbacStore::check_permission_confirmed`, which reads
the caller's roles, their effects and the stored RBAC setting together. During a short database fault
they do not serve a cached verdict inside the 5 s bound: a busy pool answers `503` (or holds the
request) after 250 ms per attempt and the failure counts toward the shared breaker. The cost is one
database query per check while RBAC is on. Engine principals (`engine_grant_checked`) keep the permission cache.

**Terminology note:** every "the bound" reference in this paragraph and the
ones above it means `kRbacStaleServeBoundMs` (~5 s, the trust/staleness
bound governing when cached state stops being trusted) — a DIFFERENT
constant from `kRbacGenerationRefreshMs` (~1 s, the propagation-target
interval discussed earlier in this section, which only governs how often a
refresh may even be attempted and carries no trust semantics of its own).

**Addendum (2026-08-11, same day, pre-merge, never shipped, G11-CPPEXPERT-B2):**
"a failed generation refresh" above describes only a refresh attempt that
*ran to completion* and then failed. Gate 8 re-review found the fix missed a
second trigger the same 5 s bound needs to cover just as strictly: a refresh
attempt stuck in flight and never completing at all — e.g. blocked on the
`ACCESS EXCLUSIVE`-class lock contention discussed above, for up to the full
~10 s `lock_timeout`. Every concurrent caller during that stall either takes
the gated fast-return path (no state touched) or is itself blocked inside its
own query, so the completed-failure code path that degrades the cache never
ran — trust could be extended for the whole stuck-in-flight duration, not
just the intended 5 s. Fixed same-day: the staleness check now measures
elapsed time directly rather than depending on a refresh attempt's own
completion, at all three sites that decide whether cached state is still
trustworthy (now one shared chokepoint, `generation_view_stale_locked()`).
Never shipped; no SOC 2 assessment period or deployed fleet carried the gap.

**Fail-closed BOOT on the `rbac_enabled` flag.** The `rbac_enabled` flag is
durable in `rbac_meta`. An unreadable OR non-canonical flag at boot **refuses
to start** — the server never serves RBAC-**off** on a fleet that had enabled
it (which would silently make every confined operator fleet-wide-authorized:
a catastrophic fail-open). "Non-canonical" means any value other than the
exact strings `"true"`/`"false"` (fjarvis #2703 F2) — a query error or a
missing row was always fail-closed, but a *readable* value that wasn't
exactly one of those two strings previously coerced silently to `false`. A
schema-level `CHECK` constraint on `rbac_meta.value` for this key rejects a
non-canonical write outright as defense in depth; the application-level
strict parse is what refuses to boot if a bad value ever lands regardless.

**`migrate_from_sqlite()` retired (2026-09-03, #3623, ADR-0041 Update).** No production Yuzu
fleet has ever run a pre-Postgres build of this store (ADR-0009's 2026-08-25
fresh-start-by-default amendment), so the mandatory, single-shot, fingerprint-verified backfill
this section previously described in full — seed-then-backfill via `ON CONFLICT DO NOTHING`,
the `rbac_enabled`-flag-first read-back-verified transfer, the `revoked_seed_defaults`
suppression table (still live and unaffected by this retirement — `seed_defaults()`'s reseed
still consults it), the CHAOS-1 concurrency fix (`pg_advisory_xact_lock`, still live —
`seed_defaults()` and
`remove_permission()` both still take it, only the backfill's third writer is gone), and the
SHA-256 cross-replica marker fingerprinting — is gone. `RbacStore::migrate_from_sqlite()` and
its backfill-only helpers are removed; the two backfill-only rows in `rbac_meta`
(`backfill_complete`/`backfill_source_fingerprint`) are POISONED, not dropped, via a
version-bumped migration — `backfill_source_fingerprint` is forced to the retired code's own
`kSourcelessFingerprint` sentinel (`"sourceless"`), never deleted; `rbac_meta` itself stays,
still holding `rbac_enabled`/`write_generation`. This is the one store in the retirement batch
whose marker is ROWS rather than a whole table, and a bare `DELETE` (the first version of this
migration, caught by governance unhappy-path before merge) would have let a pre-#3623 binary
rolling back read the resulting absence as "never migrated" and fall straight through its own
fingerprint-verification safety net into an unconditional overwrite of the live `rbac_enabled`
flag from a local legacy file — see ADR-0041's Update for the full trace. `server.cpp`'s boot
path now runs `legacy_sqlite_probe::warn_if_legacy_rows` over `rbac_config` (the legacy table
that held the enabled flag), `securable_types`, `operations`, `roles`, `role_permissions`,
`principal_roles`, `groups`, and `group_members` instead — WARN-only, never refuse-boot, a
posture reopened and explicitly reconfirmed for this store given the enabled-flag stakes rather
than defaulted by uniformity with the rest of this retirement batch (see ADR-0041's Update for
the full reasoning). `docs/ops-runbooks/rbac-store-backfill-recovery.md`, which documented this
mechanism's failure modes, is deleted along with it.

**Metrics.** `yuzu_server_rbac_read_degrade_total{reason}` — three
DENYING reasons (`pool_acquire_timeout` / `query_error` /
`generation_refresh_failed`): each failed read denies the request that
needed it (operator permission and list-read checks on a permission-cache
miss, service-scoped tokens on every `require_fleet_read` or
`require_scoped_permission` request whose `ITServiceOwner` ceiling read fails). A failed role query, the read that precedes a permission check, counts `query_error` and books a breaker failure on every path that makes it (`require_permission`'s RBAC branch included; `get_effective_permissions`, a display read that denies nobody, counts it too), while the `ITServiceOwner` ceiling read inside `require_permission` is uncounted. So a non-zero rate on one of these is an authorization-availability
event, though not necessarily one that denies every caller, and the
`YuzuRbacReadDegraded` alert pages on exactly this subset.
Two OBSERVE-ONLY reasons share the same metric but deny nothing — the read
still proceeds — and are deliberately excluded from that alert:
`rbac_enabled_non_canonical` (a periodic refresh saw a non-canonical value;
the cached enabled-state is left unchanged rather than coerced) and
`stale_beyond_accepted_bound` (the bounded-stale-serve paragraph above). See
`docs/user-manual/metrics.md` and the `YuzuRbacReadDegraded` alert in
`docs/prometheus/yuzu-alerts.yml`.

**Read split for reviewers.** The plain `bool` authz checks fail closed
(deny-on-error) so no chokepoint can regress to fail-open; the tri-state
`_checked` / `std::expected` accessors are the ONLY place a caller may learn
"degraded" (503) as distinct from "denied" (403). A new read must land on the
correct side of this split — see ADR-0041 and
`docs/adr/0017-management-group-confinement-list-reads.md`.

## RBAC administration surface invariants (A2/A1)

The canonical full statement of these catastrophic-if-violated invariants. The always-loaded routed-concern table carries only a compressed trigger for them.

**A2/A1 RBAC administration surface — `is_rbac_administrator()` (`rbac_admin_predicate.hpp`) + the closed assignable-role list (`rbac_assignable_roles.hpp`).** `POST/DELETE /api/v1/rbac/roles/{name}/assignments` + MCP twins `assign_rbac_role`/`unassign_rbac_role` mint or revoke a DURABLE Administrator (or one of 6 other built-in roles) fleet-wide; `PUT /api/v1/rbac/enforcement` + MCP `set_rbac_enforcement` (A1) switch enforcement on/off fleet-wide. These, the policy-generation raise (`POST .../policy-generation/raise` + MCP `raise_guardian_policy_generation`), the removals-feed epoch bump (`POST /api/v1/inventory/removals/epoch-bump` + MCP `bump_device_removals_epoch`, through `revocation_source::decide_admin`: an Administrator held only through a group does not pass) and the REST-only #5342 reset `POST /api/v1/users/{name}/password` (+ regime check, `is_self_target`) gate on it INSTEAD OF `perm_fn`/`require_permission` (EXTEND, never fork). The REST-only pack import `POST /api/v1/outbound/packs` asks `OutboundPack:Write` first and then `revocation_source::decide_admin(kRest, write)` (so it gates on both, not instead), and asks the decision again after the file's checks and before the store step: an Administrator held only through a group, a temporary elevation or a SAML session, and a custom role that holds `Write`, do not pass. CATASTROPHIC-IF-VIOLATED: (1) the last-Administrator guard (`RbacAdminAuthorityOwner::unassign_role`, `rbac_admin_authority_owner.cpp`, which `RbacStore::unassign_role` delegates to) is the ADR-0012 §3 query owner for cross-schema "authenticatable Administrator" SQL: that SQL lives ONLY there, never in a per-store class, and its JOIN fragment (`kAuthenticatableAdminGrantsFrom`) has ONE production copy, reused by `set_enforcement` and `regime_authority` (clause 9) — never a second copy in `rbac_store.cpp`; `provision_first_admin` alone skips it (two plain INSERTs, own banner); lock order is documented in the owner header's own banner (`rbac_meta('rbac_enabled')` → `principal_roles` FOR UPDATE OF pr → one `auth.users` row, taken by the unassign only when the removed grant was not already in the locked set → for a USER `Administrator` unassign, ALL of the target's `session_store.sessions` rows FOR UPDATE, ordered by `token_hash` → `rbac_meta('write_generation')` → for that unassign, only when it cleared at least one elevation, the `session_store.session_meta` row LAST; `deactivate_account`, which never bumps `rbac_meta`, instead takes `session_meta` last when a session store is wired) — a change inverting it can deadlock (#4966). The user `Administrator` unassign also ends the target's JIT elevation in that same transaction, but only when its DELETE removed a grant row (an unassign of a grant the user does not hold is an idempotent no-op that clears nothing): `set_txn_timeouts` (the 2000 ms lifecycle `lock_timeout` and the 15 s idle-in-transaction bound) is its FIRST statement, then the session-row lock and the elevation clear as two SEPARATE statements, then the RBAC bump, then at most one `session_meta` bump, and any failure aborts the transaction so the grant removal rolls back (fail closed). ALL of that session SQL lives in `session_store_sql_helpers.hpp` (`session_sql::lock_user_session_rows_in_txn`, `clear_user_elevations_in_txn`, `bump_generation_in_txn`), never in the owner or a `session_store.` literal there. The durable clear is the `RbacStore` DEFAULT (a missing `session_store` schema fails the statement and rolls the unassign back); the one opt-out, `RbacStore::use_no_session_store_for_test()`, is test-only and `server.cpp` never names `kNoSessionStore` (a production store without the clear would answer success while the elevation survives); the post-commit local-drop callback (`set_local_session_drop`) is set once, refuses a second set, is never cleared at teardown, and a throw from it is caught in `RbacStore` and counted (`local_session_drop_failures`) without changing the result, a defensive backstop that production cannot reach because the production callback `AuthManager::drop_local_sessions_of_user` is `noexcept` and swallows and logs its own errors (the count is a test and defence signal, not an exported metric); `server.cpp` already refuses to boot when the `SessionStore` fails to open (the SessionStore construction block), and the unassign wiring repeats that check as a backstop and also refuses to boot if the callback was already set. `tests/test_session_account_gate_wiring.py` pins this as rule (ix) (the unassign body: no `session_store.` literal, `set_txn_timeouts` before the first lock, then the session lock, the clear, the RBAC bump and exactly one `session_sql::bump_generation_in_txn` last, nothing after it) and rule (x) (no production call of `use_no_session_store_for_test(`, no `kNoSessionStore` in `server.cpp`), both lexical tripwires, not proofs. Two multi-row writers on one user's sessions (the unassign's row lock, `invalidate_user`, the reaper's DELETE, `delete_user_sessions_in_txn`, `SessionStore::clear_user_elevations`, which the eligibility revoke runs) can still deadlock on row order; Postgres aborts one victim, which can be the other writer (the session reaper, for example) and not the unassign, and an aborted unassign rolls back as a retryable store failure. No per-user cap exists on session rows, so the row lock and the clear touch every session row the user holds; that count is bounded only by the 8 h absolute session lifetime (`AuthManager::kSessionDuration`), the session reaper and the per-IP login rate limit, and was not measured. The full lock order is also recorded in the 2026-11-16 Update of ADR-0012. The guard is safe ONLY under the ADR-0006 assumption that `RbacStore` and `AuthDB` share ONE PgPool/database in production — a split onto separate connections fails the JOIN closed (SQL-error), never a silent bypass, but still needs this guard re-plumbed; (2) every audit-embedded caller-supplied field on this surface (`principal_id`, `principal_type`, and `unassign_rbac_role`'s `role`, any name within the clean-text rule `rbac_text_is_clean`: NUL, control and DEL bytes refused) MUST route through `audit_token`/`log_token` (CWE-117), and the id used as an audit row's `target_id` goes through `rbac_audit_target` (`rbac_assignable_principal.hpp`, the ONE copy: `log_token` of an id up to 256 bytes, else its first 256 bytes plus `...len=<byte length>`) because `target_id` sits under a btree index that refuses a key of about 2.7 KB and a bare `audit_token(principal_id)` there fails the audit write after the removal has committed — `role` has NO schema `enum` on MCP (by design, so it can clean up an out-of-band grant `assign_rbac_role` could never have created), so it is the one MCP-reachable raw-embed site; (3) `is_rbac_administrator` does NOT consult JIT elevation or a group-held Administrator row (`principal_type="user"` only) — widening either is a privilege-escalation decision; (4) `RbacEnforcementLabel`/`rbac_enforcement_label()` is READ-ONLY except for a consumer proving its use does not change the admission input set — `is_rbac_administrator`, `engine_grant_checked`, `schedule_arming_permitted`, the outbound sender's check of the submitter (the label lambda in `server.cpp`: it only chooses which send-time check applies, and Unknown holds the request; a missing grant that `check_permission_confirmed` cannot confirm also holds it) and `AuthRoutes::require_permission_impl` under its retryable-503 mapping (the outbound request read scope, the Forensics tier, the approval read tier and the software collection settings: it reads the label once to choose its branch, and a missing grant is definitive only when the stored RBAC setting, read in the same statement as the grant, is on (`RbacStore::check_permission_confirmed`, used by the 503-aware gate and by the outbound sender's check of the submitter, answers from that one statement without the permission cache); that decides only between the two refusals) are the sanctioned non-export consumers; a NEW one needs the same proof. ONE EXCEPTION does not meet it: `AuthRoutes::read_stream_scope`, the scope half of the recheck of an already open SSE stream (#7815). While the view is stale a `Forbidden` becomes `Degraded` and a narrowed admit is marked; a marked admit equal to the attach-time scope confirms the stream and a different one is not acted on. So it changes what is acted on and can continue an open stream with its attach-time scope, never a wider one, until the grace runs out (about 40 s from the last good refresh); it adds no admit at attach, and it is not a precedent for another consumer (`docs/security-reviews/sse-stream-revalidation-injection-2026-12.md`); (5) `is_rbac_administrator`'s `RbacAdminSurface` parameter (`kRest`/`kMcp`) has NO default value, BY DESIGN (#520/PR #4985, CRITICAL: the predicate once ignored `session.mcp_tier`, letting an MCP token of ANY tier reach the REST pair with no MFA step-up or approval ticket) — a NEW caller passing `kMcp` from a REST route, or a default argument, reopens that gap; `kRest` structurally denies any non-empty `mcp_tier` (belt-and-suspenders with `deny_mcp_token_session`, called BEFORE the predicate at all FOUR REST routes for accurate audit wording), `kMcp` applies no tier rule (MCP's own tier/approval/#4309 ladder governs it) — never revert to a per-call-site helper; (6) `RbacStore::set_rbac_enforcement` is the ONLY route/MCP-callable toggle — `set_rbac_enabled` is the UNGUARDED seed/test primitive and must NEVER gain a production caller (own `with_txn_for`, NOT an owner wrapper); `set_rbac_enforcement` and `check_caller_authorized_under_current_regime` are the two thin wrappers over `RbacAdminAuthorityOwner::set_enforcement`/`regime_authority` respectively (clause 1); the caller-survives guard runs INSIDE the toggle transaction under the `rbac_meta` row lock, and ONLY the ENABLE direction's destination check additionally takes the FOR UPDATE OF pr lock (clause 1), with BOTH its admit decision and its `post_transition_administrators` count read from THAT SAME locked result, never a second query that could observe a different set — every OTHER check in the guard is lock-free; (7) the guard is caller-inclusive by design, stricter than a fleet-wide "at least one survives" count — relaxing it to fleet-wide-only is a lockout-surface decision; (8) `rbac_enabled_` is adopted ONLY from a `(generation, flag)` pair not behind its OWN `flag_generation_` (`publish_local_toggle` and the gated adopt in `maybe_refresh_generation`) — separate from the shared `cached_generation_` `perm_cache_` uses (an unrelated writer's bump could otherwise mask a toggle's own publish) — a regression onto the shared counter is a one-refresh-interval fail-OPEN window; (9) `set_enforcement` also runs a SOURCE-regime authority check before the destination-regime survival check on every real transition (lock-free `kAuthenticatableAdminGrantsFrom` read for the disable direction) — closing a cross-replica cache-staleness gap in the outer gate (removing it lets a stale-view caller flip enforcement) The SAME fix covers `assign_role`/`unassign_role` (no caller identity of their own) via `regime_authority` (`check_caller_authorized_under_current_regime`), called at all SIX handler sites (REST+MCP) right after `is_rbac_administrator` and before the mutation — a caller admitted under a stale read who mints/revokes a DURABLE grant persists indefinitely, unlike the toggle's transient window. (10) the `principal_id` of the assign and unassign surfaces (REST `POST`, the `DELETE` query form, and both MCP twins) is validated by ONE helper, `is_rbac_assignable_principal` (`rbac_assignable_principal.hpp`): a strict local username, or an exact lower-case `oidc:`/`saml:` id that is valid UTF-8 and passes `is_valid_principal`; `engine:`, `ad:` and upper- or mixed-case prefixes are refused (`is_valid_principal` alone accepts the first two and folds case, while `RbacStore::validate_assignment`'s engine check is case-sensitive, so a case variant would land as a shadow `user` row). EXTEND it, never fork it; the unassign path-form and query-form routes share ONE handler body (each form has its own MFA step-up row and label), and the `DELETE` path form is the one exception to the shared validator: its route pattern limits the id to `[A-Za-z0-9._-]` and it does not run `is_rbac_assignable_principal`, so it applies no length check and can remove a stored plain id over 64 bytes that the other four refuse; and a refused id is audited neutralised and bounded through `rbac_audit_target`. `RbacAdminAuthorityOwner::would_strand_last_administrator` accepts an SSO principal id and reuses `kAuthenticatableAdminGrantsFrom`; `deactivate_account` and `set_local_role` stay local-username-only. The grant floor counts an `auth.users` row that is active. No product path deactivates an SSO row (SCIM deprovisioning, `deprovision_revoke.cpp`, revokes tokens and sessions and denies login through `oidc_scim_link`, and leaves the row), so an SSO administrator who has left the identity provider stays counted as a survivor until the row is deactivated by other means; an active row says nothing about current membership of the identity provider's administrator group and does not show that the person has not been deprovisioned. The SAML arm never counts (a SAML sign-in writes a row, but `kAuthenticatableAdminGrantsFrom` excludes `identity_source = 'saml'`) and a SAML session is refused by the regime check. Residuals, accepted and documented (`rbac.md`, `authentication.md`, the auth store recovery runbook): `principal_roles` rows are never removed by deprovision, soft-delete or re-login, so a recycled IdP subject or SAML NameID inherits a grant and a grant made before first sign-in goes live at it; an API token minted for an SSO administrator keeps its authority, on the A2 routes too with no step-up, until it expires or is revoked unless SCIM-linked deprovisioning revoked it (offboarding is unassign, then revoke tokens); with enforcement off an SSO grant affects only the principal's eligible API tokens and only a local administrator can make it, and enabling later makes pre-staged grants live; with enforcement on and only SSO administrators, disabling is refused at the destination check (recovery is the break-glass account or direct SQL). The unassign answer carries `removed` so a no-op on a mistyped or fragment-truncated id is visible. The SSO arm of `would_strand_last_administrator` is an advisory twin of the unassign guard with no production SSO-id caller today; it is kept in lockstep with the guard's counted population.

## Authentication and RBAC chokepoint invariants

The canonical full statement of these catastrophic-if-violated invariants. The always-loaded routed-concern table carries only a compressed trigger for them.

Authentication, RBAC, headers, tokens, self-target principal-destruction guard (#397/#403). Every new list/fan-out read of per-agent data MUST use the admit-then-filter `authorize_list_read` chokepoint (World A, ADR-0017) — never a bare global `require_permission` (inert for confined operators; `require_permission`/`require_scoped_permission` fail **closed** on any `rbac_store` degrade: Postgres denies on acquire timeout/query error/store-not-open, deny-on-degrade ADR-0041, `yuzu_server_rbac_read_degrade_total` — but a bare gate still discloses the whole fleet to any global-permission holder). **Engine principals** (ADR-1005 class; ADR-0031) are default-deny: they resolve authority RBAC-only in `require_permission`/`require_scoped_permission` (never pre-RBAC legacy or service-scoped fallback; 403 no-grant or fresh RBAC-off, 503 store-unavailable; the gates but `require_scoped_permission` decide through `engine_grant_checked`, which refuses a degraded view; that one keeps raw `is_rbac_enabled()`, deny-only; the visibility resolvers keep `rbac_enforcement_in_effect`), cannot hold a system role (`assign_role`'s `is_system` bar; a hand-made namesake role is not barred); a wildcard custom role is permitted, detected afterwards by the fail-closed `audit/no-admin` auditor (ruling 2026-10-23, #2485). Grants: `/api/v1/engine-principals/{id}/roles` + MCP twins; boot-time `engine:` collision scan fails **closed** (degraded `rbac_store` refuses boot). **CATASTROPHIC-IF-VIOLATED (#3623/#3952): `rbac_meta.backfill_complete`/`backfill_source_fingerprint` must be POISONED, never DELETEd.** `rbac_store.cpp`'s `migrations()` v4 step forces `backfill_source_fingerprint` to `"sourceless"` (`kSourcelessFingerprint`), never removing the rows — a bare `DELETE` reproduces "marker absent," read by the retired idempotency check as "never migrated," bypassing its fingerprint check into an UNCONDITIONAL overwrite of live `rbac_enabled` from any legacy `rbac.db` a rolled-back binary finds (`up-1`, #3952). The other 5 retired stores are safe with a bare `DROP TABLE` (42P01); only live `rbac_meta` must poison.

**The scoped gate has ONE body (#2532).** `AuthRoutes::require_scoped_permission_outcome` holds every check, status, response body, audit row and metric of the per-device scoped gate and returns a `ScopedGateOutcome`; `require_scoped_permission` is `return require_scoped_permission_outcome(...) == ScopedGateOutcome::Admitted;` and nothing else. Never add a second body (a typed twin that re-implements the checks is how the two drift), and never add a second admitting value: a caller admits ONLY on `== Admitted`. The zero value of the enum is `Denied`, so a value-initialised or out-of-range outcome refuses, and `enum class` has no bool conversion, so a stray `return true` in the body is a compile error. The class never changes what the gate answers: a degraded RBAC or management-group read is still the ADR-0041 fail-closed 403, and the class only tells a caller why. `tests/test_echo_security_wiring_lexical.py` pins the wrapper's exact form and the order of the typed lambda's two wirings in `server.cpp` (the REST setter must precede `register_routes`).

## Token issuance hardening

Applies to the human API-token issuance paths: `POST /api/v1/tokens`, the dashboard token-create form, MCP `create_api_token`, and the rotate routes and tools (`POST /api/v1/tokens/{id}/rotate`, MCP `rotate_api_token`). Engine credential mint and rotate are deliberately not covered (see Not covered).

**Standing invariant.** Every production issuance goes through `ApiTokenStore::create_token_for` / `rotate_token_for` with an `IssuanceCaller` built by `IssuanceCaller::from_session_fields(session.auth_source, session.api_token_id)`: extend that constructor, never hand-construct an `IssuanceCaller` at a call site. The bearer recheck runs under the principal advisory lock in a transaction pinned to READ COMMITTED. The gate runs before the lock and holds no pool lease. An unwired gate admits, so the boot assertion at the serve point in `Server::run()` and the lexical tripwire are what guard its wiring. Every `INSERT INTO api_tokens` in the issuance paths sets `lifetime_origin_at`.

**One caller-aware entry point.** `ApiTokenStore::create_token_for` and `rotate_token_for` take an `IssuanceCaller` (`token_issuance_caller.hpp`) built by `IssuanceCaller::from_session_fields(session.auth_source, session.api_token_id)`. `api_token`, `mcp_token` and `engine_token` sessions are bearers (the id comes from `auth::Session::api_token_id`, set in `synthesize_token_session`); `local`, `oidc` and `saml` are interactive; any other `auth_source` is refused. A bearer with an empty id is refused. `tests/test_token_issuance_tripwire.py` is a best-effort lexical pin of every production route to the `_for` forms and `from_session_fields` (an alias or a rename can slip past a lexical check); the unchecked `create_token` and `rotate_token` remain as thin interactive delegates for the engine arm and for tests.

**Also read at use.** The same `decide_issuance` answers the minting-account check on service-scoped tokens at the permission gates ("Service-scoped token fleet-wide confinement" clause (8)).

**Order of checks.** (1) The pre-transaction principal-state gate (`IssuanceGateFn`, `token_issuance_gate.cpp`), applied only while SCIM is enabled (with SCIM disabled the gate admits): an `oidc:` or `saml:` principal linked to a deactivated, hard-deleted (orphaned) or unreadable SCIM resource is refused or answered as unavailable; non-SSO principals and an unlinked identity are admitted. It holds no pool lease across another store (ADR-2001 section 3) and runs before any secret is generated. The dashboard create form is gated here only: a browser session has no token row to re-read. (2) Inside the issuance transaction, the first statement pins READ COMMITTED (a server, role or DSN default of a higher isolation level would otherwise take the snapshot before the lock wait) and the next is `pg_advisory_xact_lock(hashtextextended('api_token_store:principal:' || principal_id, 0))` (a 64-bit key: two unrelated principals do not share it, which a 32-bit `hashtext` key let them do), the same lock `revoke_for_principal`, `rotate_token`, `confirm` and the sweep take, each of them under the same READ COMMITTED pin through one helper, so the pin and the lock cannot be separated. (3) For a bearer, its own token row is re-read under that lock (live, not revoked, not expired, owned by the issuing principal, human kind). Under READ COMMITTED the read after taking the lock sees every committed revoke, and a `revoke_for_principal` that queues behind the issuance also runs at READ COMMITTED, so its statements see the committed mint and cover it whatever isolation level the database defaults to; so a token revoked on another replica cannot mint or rotate from this replica's 60 s validate cache. A single-token revoke (`revoke_token`) takes no principal lock and covers one token. (4) For a rotation, the bearer lifetime rule. (5) The INSERT. Engine credential mint takes the same lock and stamps `lifetime_origin_at`; it is not gated or rechecked.

**Lineage lifetime.** Schema v5 adds `lifetime_origin_at`: the instant the lineage was first granted. A rotation successor inherits the predecessor's `lifetime_origin()`, so `expires_at - lifetime_origin_at` is stable across rotate, confirm and the sweep (`token_lifetime_policy.hpp`, pure code, a corrupt row compares as incomparable and refuses). The bearer lifetime rule: a bearer may rotate itself, or a plain-class sibling (no `mcp_tier`, no `scope_service`) whose lineage lifetime is at least its own, compared in whole seconds ("equal" means equal in seconds). A refusal answers `no such token to rotate` (400), the same wording the authority-inheritance guard uses; the target is the caller's own token. Tiered and scoped siblings keep the authority-inheritance guard instead. The re-serve arm is covered by the same rule. The rule is lineage-neutral, not holder-neutral: a 30-day plain bearer rotating a perpetual plain sibling receives a perpetual secret, because the successor keeps its own lineage, unless the successor could carry SSO administrator authority: that one may not expire later than the calling token (same refusal).

**Errors.** A refusal reads `token issuance refused; if this persists, ask your administrator to confirm your account and the calling token are active` and classifies as `EngineStoreErrorClass::IssuanceRefused` (REST 403, MCP permission denied); one message for every cause. Create and rotate audit a refusal as outcome `denied` with detail `issuance_refused`; a gate, lock, caller-row read or INSERT failure is a retryable 503 (REST `Retry-After: 2`, MCP internal error `-32603` with `retry_after_ms`) with a fixed message (the database text goes to the log only), audited as outcome `failure` with detail `store_unavailable`; a permanent INSERT rejection (SQLSTATE class 22, 23 or 42) is instead a non-retryable 500 with no retry hint, audited as `failure` with detail `store_rejected`. The bearer-lifetime refusal audits `failure`. A store-side validation error is a 400. An unwired gate admits (the store is usable without a SCIM store in tests), so `Server::run()` refuses to serve if `issuance_gate_wired()` is false at the serve point, and the tripwire pins the wiring.

**Not covered, stated plainly.**
- A cookie, OIDC or SAML session is not rechecked under the lock: there is no token row to read, and the session store is a different store, so a lease across both is forbidden. A browser session that another replica has just ended can still mint for about 1 second, and up to about 30 seconds while that replica's session-generation poll is failing (`kSessionGenRefreshMs`, `kSessionGenStaleServeBoundMs`). A SCIM deprovision revokes the principal's credentials a second time once the account is removed and the SCIM resource is deactivated, through the same chokepoint and over the union of the pre-removal set and a fresh resolution of the identity links (so an identity linked by a first-ever SSO login in the window is swept too), so a token minted in that window by a still-cached session is revoked too; the residual is a mint landing after that second revoke within the cache bound, or a deprovision whose SCIM mirror write failed and could not be followed by a mapping re-read or removal (no second revoke runs). A second sweep that does not persist answers `500` with audit `partial` and detail `post_removal_sweep_not_persisted=true`; the retry of a `PATCH`/`PUT` `active:false`, or of a `DELETE` (an active user's `DELETE` writes the SCIM mirror inactive before its second sweep and before the mapping row is deleted), runs the sweep again (through `converge_inactive_sweep_or_respond`) and converges, while a `POST /Users` with `active:false` (the retry answers `409`) does not, nor does a failure after the account is removed that stops the call before the second sweep (a lost commit acknowledgement of the removal, `503`; the mirror write answering `500 failed to persist the deactivated state` on a `PATCH`/`PUT`/`POST`; a failed durable session wipe; or a `DELETE` of an active user whose mapping re-read or removal failed too; no second sweep runs and the retry answers `404`, `409` for a `POST`; a `DELETE` whose mirror write failed but whose mapping removal succeeded runs the sweep, and if it does not persist the retry answers `404` `resource not found`): the administrator deletes each leftover token by id with `DELETE /api/v1/tokens/{token_id}` (an administrator or elevated session, behind the MFA step-up, which does not challenge an API-token session, so an administrator API token is the simplest way to run the remedy; a local cookie session needs a fresh proof only if its account has an enrolled factor, an OIDC cookie session needs the identity provider's `amr` proof, and a SAML cookie session is refused; a step-up window of 0 or less (`--mfa-step-up-window-secs`) turns the gate off) and, when the `500` names sessions, ends them with `DELETE /api/v1/sessions?username=<principal>` (the only route that revokes a human user's tokens in one step is the Settings user delete, which also removes the account). If a deprovision completed with another error, delete the principal's remaining tokens by id after the window. The exact fix is a durable per-principal revoked-at fence read under the same lock; it is tracked as a follow-up.
- Engine credential rotation (`rotate_engine_credential`) is not hardened here: it is not gated or rechecked. Engine credential mint takes the principal lock and stamps `lifetime_origin_at` but is not gated or rechecked either.
- An IdP offboarding without a SCIM deprovision is invisible to the gate.
- Lineage origin backfill: schema v5 stamps only a rotation successor that is still linked to its predecessor (`supersedes_token_id` set, so the pair is unconfirmed), taking its direct predecessor's `created_at` (a single hop). Every other row, including a successor whose link was cleared by a confirm or the sweep and one whose predecessor row has been deleted, stays unstamped and reads as its own `created_at`, so such a lineage reads as shorter than it was granted: an under-read, accepted.
- A bearer creating a fresh token with `POST /api/v1/tokens` is not bounded in lifetime by its creator's. It is bounded in class: see "Bearer class rule" below.

**Bearer class rule.** Under the principal lock, after the caller row is re-read and before the INSERT: if the new token would be `kEligible` (`token_admin_eligibility`, "SSO administrator token authority"; with the authority off, a target of any lifetime counts) and the calling row is not, the create is refused with `kIssuanceBearerIneligibleMsg` (classified as `IssuanceRefused`; audit detail `bearer_not_admin_eligible`; counter `yuzu_server_token_issuance_bearer_admin_ineligible_total`). It reads no grant and no group record, and adds no read under the lock. Interactive callers are not subject to it. Rotation applies the expiry half of this rule; the class half already holds on the routes.

Counters (per replica, not fleet-aggregated): `yuzu_server_token_issuance_caller_invalid_total`, `..._gate_refused_total`, `..._gate_unavailable_total`, `..._bearer_lifetime_refused_total`, `..._store_unavailable_total` and `..._bearer_admin_ineligible_total`.

## SSO administrator token authority

An API token of an `oidc:` principal is resolved to `admin` by `AuthRoutes::synthesize_token_session`, the only production site. It runs in the human, non-service-scoped branch after the account role read, only when that read succeeded and answered `user`. It only raises the role.

**Invariants.**

- **Four durable facts, all read at use time.** (1) The token is eligible (`token_admin_eligibility.hpp`, pure: human, exact lower-case `oidc:` prefix, no scope, no MCP tier, lineage lifetime within `--sso-admin-token-max-lifetime-days`; an untrustworthy lineage is ineligible under every setting). (2) and (3) One statement on `RbacAdminAuthorityOwner::sso_principal_admin_authority`, reusing `kAuthenticatableAdminGrantsFrom`: a user-type `Administrator` grant, an active `identity_source = 'oidc'` row, and a sign-in record asserted within the freshness window on the database clock, under the configured issuer, naming the configured group by the same exact-byte rule as `resolve_role_from_groups` (compared in C++). The window is the lifetime option, or 90 days when it is `0`; with `-1` no token is eligible. (4) `ApiTokenStore::token_row_authoritative`, a primary-key read of this session's own token row; the fresh row must still be eligible and name the same principal.
- **Fail to `user`; a dead token is `401`.** An unanswered or negative read leaves `user`. A revoked, expired or missing token row gives no session.
- **Two sequential leases, never nested, no lock, no cache, no request-local reuse.** A reused yes would keep authority after it was withdrawn.
- **The record has three writers.** The OIDC sign-in upsert writes it, and `clear_sso_admin_fact` and `soft_delete_user_in_txn` clear it (`tests/test_idp_admin_fact_write_seam.py`). A sign-in that resolves `user` always clears, first in `clear_sso_admin_fact` before the refusal checks and again in the upsert. A failed early clear is counted and audited, and the upsert tries again. **Residual:** if the upsert also fails or is never reached, the earlier record stays until a later write removes it, it ages out, or an operator unassigns the grant or revokes the tokens. An asserting sign-in does not write to an inactive row, and keeps a newer record when its transaction began before the last write. The write is serialised per principal by an advisory lock.
- **One policy, one setting.** `server.cpp` gives the token store the same Config value the synthesis reads, and `run()` refuses to serve if it is unwired. `tests/test_token_admin_authority_tripwire.py` is a best-effort lexical pin of the call sites.

**Bearer creation rule.** A token that could carry administrator authority is created or rotated by a bearer only if the bearer could carry it too and the new token expires no later than the bearer, so a chain of tokens ends when its first one would have. With the option at `-1` the next paragraph applies instead.

**Off switch.** `--sso-admin-token-max-lifetime-days=-1` makes every token ineligible. The limit at switch-on is unknown, so while off the create and rotate rules count a target of any lifetime as able to carry the authority, and no bearer as able to: no bearer creates an `oidc:` token with no scope or MCP tier, and rotation by a bearer never gives one a later expiry than the bearer's. Judging the bearer at any fixed limit instead would let it create a token that gains authority if the authority is switched back on at a shorter limit. Tokens that already exist, or that a signed-in session creates, are judged at the limit in force after the restart.

**One setting per replica.** The lifetime option is read at boot by each replica; replicas with different values decide differently.

**Audit labelling.** A token request's audit rows take `principal_role` from the resolution a gate admitted, not from a later one.

**Held-open streams.** The execution event streams (`GET /api/v1/events`, the dashboard execution stream, `GET /events`) resolve the session again at each authority recheck, so no role captured at open authorizes anything on them; an administrator token costs the two reads per recheck there. The role captured at open only names the actor on the stream's close audit row. The MCP `GET` stream rechecks that the credential is live and takes no role decision after attach. A workflow run already started keeps the authority it was admitted with: its step boundary check is credential liveness only, and the run is bounded to 60 seconds.

**Cost.** Added reads measured per request with an administrator token (`test_token_admin_authority.cpp`): 6 for `GET /api/v1/tokens`, 8 for an admin-only mutating route, 10 for `POST /api/v1/tokens`. A request resolves its session several times and each audit row resolves it again. Each read takes its own short lease from the shared pool. The cost is accepted; there is no cache. An eligible token with no grant or no fresh record costs one read per resolution, and other tokens cost none.

**Signals.** `yuzu_auth_token_admin_authority_total{result}` (closed label set, not counted on a stream recheck) and the alert `YuzuTokenAdminAuthorityUnavailable`. An unanswered account role read on an eligible token is counted `unavailable` too.

**Residuals, stated plainly.**

- Replicas can disagree on the configured admin group or issuer after a Settings save, until they restart. The grant and freshness conditions still apply on each.
- The stale-ordering guard orders sign-ins by the start of their database transaction, not by the identity provider's sign-in time, so an older identity-provider sign-in whose transaction starts later can restore a record. A database clock that steps back makes administrator sign-ins not replace the record until the clock passes the stored time; non-administrator sign-ins still clear it.
- Group removal at the identity provider is seen at the next sign-in or when the record ages out. A person who never signs in again keeps the authority until then, subject to the grant, expiry and revocation.
- SCIM deprovisioning revokes tokens (seen at once for these tokens) but leaves the grant, the active `oidc:` row and the record. A deprovision whose token sweep did not converge is not caught here: the recheck does not read the SCIM link.
- A sign-in refused after its write, or whose commit acknowledgement was lost, can leave a fresh record with no session.
- An identity provider that reuses a subject passes the grant to the new holder; their first sign-in rewrites the record.
- A revoke or grant removal that commits while a request is in flight does not stop work that request has already admitted. Audit rows keep the actor; `principal_role` is the role a gate admitted the request with when one ran, otherwise the role when the row is written.
- A request with both an `Authorization: Bearer` and an `X-Yuzu-Token` header is answered by the Bearer token once it validates: a dead administrator row gives `401` without trying the other header, although the stream recheck tries both.
- With RBAC enforcement off, an administrator token passes the topology-floor reads (`Forensics:Read`, `AuditLog:Read`, app-usage).
- Raising the lifetime option, or setting `0`, makes already-issued tokens eligible after restart. A rotated lineage with no recorded origin reads as shorter than it was granted.
- Tokens that do not resolve as administrator keep the 60 second validate cache.

## Periodic access review invariants (full statement)

The canonical full statement of these catastrophic-if-violated invariants. The always-loaded routed-concern table carries only a compressed trigger for them.

Periodic Access Reviews (SOC 2 CC6.2): grant export (fleet-wide and management-group role grants) + attestation-campaign lifecycle across all three RBAC principal types. CATASTROPHIC-IF-VIOLATED: (1) **#2225 global gate is deliberate, do NOT "fix" it onto `authorize_list_read`**: the export has no boundary to FILTER by (a group-scoped grant has a group DIMENSION and is listed with it, not filtered by it), and a confined slice is worthless as CC6.2 evidence (an auditor needs the complete population). The gate is the **dedicated** `AccessReview:Read`/`AccessReview:Attest` securable (seeded ONLY to Administrator + Reviewer), **never** `AuditLog:*`: an earlier round used it and over-disclosed the grant population to `Operator`/`PlatformEngineer`; do NOT revert (#2225 round 2: routed doc, "Periodic access reviews (SOC 2 CC6.2)" > "#2225 round 2"). (2) **flag != revoke.** `record_attestation`'s `decision:"flagged_revoke"` records evidence ONLY; never wire it to an RBAC/`EnginePrincipalStore` mutation; acting on a flag stays a separate, explicit, separately-gated operator action. (3) **Grant-table-driven completeness (UP-1), never a roster walk.** `build_access_review` reads BOTH grant tables (`rbac_store.principal_roles` and `management_group_store.management_group_roles`) through `AccessReviewGrantOwner::read_all_checked()` (one statement, one snapshot; a failed read is an error, never a fleet-only list) so a grant outside every roster (deleted user, stale IdP row, orphan SSO principal) is surfaced as `source="orphan"`, never silently omitted. One row per principal per scope; an IdP or RBAC group that holds a grant is one row, its members are not listed; a group id is not an incarnation (identify a frozen group grant by id, frozen name and campaign open time). (4) **Deliberate no-prune; never copy the `/auto` Preflight 14-day cadence.** A closed campaign IS the evidence and persists indefinitely; `access_review_attestation_history` is append-only against the application path by a DDL guard (not owner-proof); its only growth bound is the per-grant limit of 100 decisions; any retention policy is a separate, explicit, separately-reviewed decision. (5) **Reviewer != subject (#4752).** The user rule is decided in C++ from the arguments before any lease (the UPDATE predicate and history CHECK are backstops); the engine-owner and group-member rules are a gate pre-read through the owning stores' degrade-aware reads, failing CLOSED, with a documented window (no nested lease, ADR-0012). Every decision is APPENDED with its prior value, never overwritten; REST and MCP share ONE refusal helper.
