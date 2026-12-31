# Auth Store Recovery Runbook

Operator runbook for recovering a Yuzu server when authentication is broken or
an operator is locked out. Auth data lives in the server's **PostgreSQL
substrate, schema `auth`** (ADR-0006/0007) — there is no `auth.db` file, and
there is nothing to move aside.

**Read this first if you are mid-incident:** the two facts that change how you
recover, relative to the SQLite era, are

1. **The server fails closed without Postgres.** No SQLite fallback, no
   degraded mode. If Postgres is unreachable, `yuzu-server` refuses to start —
   so "auth is broken" is usually "Postgres is broken", and the fix is a
   Postgres fix, not a Yuzu fix.
2. **TOTP secrets are encrypted with a key that is NOT in the database.** A
   Postgres backup on its own cannot restore working MFA. See
   [Backup — the KEK pairing rule](#backup--the-kek-pairing-rule). This is the
   single most common way to turn a recoverable incident into an unrecoverable
   one.

This runbook assumes a single-node Yuzu deployment. For HA, coordinate with the
active leader; see `docs/architecture.md`.

> **Looking for the SQLite procedure?** It is gone, deliberately. Every
> file-based step (`sqlite3 .backup`, moving `auth.db`/`-wal`/`-shm` aside,
> `UPDATE`/`DELETE` against `auth.db`, the Windows Defender exclusion for those
> files) is inapplicable and will not work. Git history has it if you are
> recovering a pre-migration release.

## Detection signal

`yuzu-server` exits non-zero at startup. `journalctl -u yuzu-server` (Linux) or
the Windows event log shows one of these, and they mean different things:

| Log line | Meaning | Go to |
|---|---|---|
| `[PG] Refusing to start: no PostgreSQL DSN` | `--postgres-dsn` / `YUZU_POSTGRES_DSN` is unset | [Config](#no-dsn-configured) |
| `[PG] Refusing to start: cannot reach PostgreSQL substrate: …` | Postgres down, wrong DSN, network/auth failure | [Substrate down](#postgres-substrate-unreachable) |
| `[PG] Refusing to start: auth store (AuthDB) migration/open failed` | Database reachable, `auth` schema could not be created/opened. In practice `main()` opens its own bootstrap `AuthDB` first and exits with `Failed to open the Postgres auth store (migration or MFA trigger check failed; see the preceding AuthDB log line)`, so you normally see that line instead and this one only when the bootstrap open succeeded and the server's own open then failed. Read the `AuthDB:` line before either one: it says whether the migration failed or the MFA trigger check did | [Migration failure](#auth-schema-migration-failure), or [MFA binding enforcement failed](#mfa-binding-enforcement-failed) when the `AuthDB:` line names the MFA trigger |
| `SecretCodec::init() failed for the auth store bootstrap — …` or `[PG] Refusing to start: SecretCodec::init() failed — …` | The secrets seam could not initialise — usually a missing or unreadable KEK | [KEK problems](#kek-missing-or-unreadable) |
| `SecretCodec::init() failed` … `kek_orphaned: stored secret blobs reference KEK version(s) […] absent from kek_meta` | A stored secret blob (for example one account's TOTP secret) names a key-encryption-key version that is not registered in `secrets.kek_meta` | [Stored secret names an unregistered KEK version](#stored-secret-names-an-unregistered-kek-version) |
| `AuthDB: the MFA factor-generation trigger (auth.users_mfa_factor_gen) is missing, not ENABLE ALWAYS, or altered - auth store disabled`, followed by `Failed to open the Postgres auth store (migration or MFA trigger check failed; see the preceding AuthDB log line)` | The trigger that binds an MFA proof to the account's factor generation is not in force | [MFA binding enforcement failed](#mfa-binding-enforcement-failed) |
| `SessionStore: sessions_mfa_rebind_guard is missing, not ENABLE ALWAYS, or altered; refusing to open …`, followed by `[PG] Refusing to start: session store migration/open failed` | The session rebind guard trigger is not in force | [MFA binding enforcement failed](#mfa-binding-enforcement-failed) |
| `PgMigrationRunner: migration v3 failed for auth: …`, `PgMigrationRunner: migration v4 failed for auth: …`, `PgMigrationRunner: migration v5 failed for auth: …` or `PgMigrationRunner: migration v3 failed for session_store: …`, ending `canceling statement due to lock timeout` (SQLSTATE `55P03`), followed by the refusal line for that store; or the same line printed by the first `yuzu-server --mfa-reset` | The migration could not get its table lock within 3 seconds because another session holds a lock on `auth.users` or `session_store.sessions`; it rolled back whole and changed nothing | [Migration lock timeout](#migration-lock-timeout) |
| `[auth] Refusing to start: the 'engine:' namespace …` | An `engine:`-prefixed principal collides with the reserved namespace | `docs/ops-runbooks/engine-principal-store-recovery.md` |

A server that refuses to start serves no `/metrics`, so the two binding gauges below cannot report this
state: alert on the unit being `failed` or on `up == 0` for the instance. The one-shot modes
`--mfa-reset` and `--break-glass-arm` open their bootstrap `AuthDB` **without** the binding refusal and
print a loud `WARN` naming the bypass and the trigger state, so they remain usable while the serving
process refuses to start; only those two recovery one-shots open without the refusal (`--mfa-reset` also
for the `SessionStore` it opens to end the account's sessions), and serving and every other mode that opens
the bootstrap store (for example `--generate-tokens`) still refuse.

A server that is **running** and `/readyz` is green but refuses MFA enrolment or recovery-code
regeneration with a `503` "Authentication store is temporarily unavailable" is a different case: the
host's random-number generator may have failed, not the database. See
[MFA enrolment refused: random-number failure](#mfa-enrolment-refused-random-number-failure-503).

If the shipped systemd unit is in use it retries `StartLimitBurst=3` times
within `StartLimitIntervalSec=60`, then enters `failed`:

```
$ systemctl status yuzu-server
● yuzu-server.service - Yuzu Endpoint Management Server
     Active: failed (Result: start-limit-hit) since ...
```

That `failed` state is deliberate — it stops a crash-loop from drowning the
journal. Clear it with `systemctl reset-failed yuzu-server` once fixed.

## Recovery procedures

The `psql "$YUZU_POSTGRES_DSN"` blocks in this runbook assume the DSN is set in your shell. On a Linux package
install it lives only in the env file (`/etc/yuzu/yuzu-server.env`, mode `0600`, readable only by root and the
`yuzu` account), so an interactive shell does not have it. Read the value into a shell variable instead of sourcing
the file, because a DSN containing `&` or spaces breaks as shell:
`YUZU_POSTGRES_DSN=$(sudo sed -n 's/^YUZU_POSTGRES_DSN=//p' /etc/yuzu/yuzu-server.env)`, then run the blocks as
written. The installer writes the line unquoted; if you edited it to add quotes, strip them from the value first.

### No DSN configured

The server has no auth store at all. Set the DSN and restart:

```bash
# Either the flag, in /etc/yuzu/yuzu-server.cfg …
--postgres-dsn postgresql://yuzu:...@db.internal:5432/yuzu
# … or the environment variable (preferred for secrets — keeps the password
# out of `ps` output and the config file).
sudo systemctl edit yuzu-server   # Environment=YUZU_POSTGRES_DSN=postgresql://…
sudo systemctl restart yuzu-server
```

### Postgres substrate unreachable

Yuzu is the symptom, not the cause. Confirm from the Yuzu host, as the service
account, using the same DSN the server uses:

```bash
sudo -u _yuzu psql "$YUZU_POSTGRES_DSN" -c 'SELECT 1'
```

Work the usual causes in order: Postgres service down; `pg_hba.conf` rejecting
the host/user; TLS requirement mismatch; network path (firewall, security
group, DNS); credential rotation that did not reach Yuzu; connection limit
exhausted (`FATAL: sorry, too many clients already`). The Yuzu server log names the
connect-phase cause only as a fixed phrase (for example `no free connection slots ...`,
`authentication failed ...`, `server not reachable ...`), never libpq's own text; the
`psql` check above and the PostgreSQL server log carry the detail.

Yuzu restarts cleanly once Postgres is reachable — no Yuzu-side repair is
needed, and **no auth data is lost by the outage itself**. Sessions are
durable rows in Postgres (see [Sessions](#sessions-are-durable)), so an
operator whose session did not reach its absolute lifetime or idle timeout
during the outage does not need to sign in again after the restart.

### `auth` schema migration failure

The database is reachable but the `auth` schema could not be created or
opened. Usual causes, in likelihood order:

1. **Insufficient privilege.** The DSN's role needs `CREATE` on the database
   to run migrations. Verify:
   ```bash
   psql "$YUZU_POSTGRES_DSN" -c "\du"        # role attributes
   psql "$YUZU_POSTGRES_DSN" -c "SELECT has_database_privilege(current_user, current_database(), 'CREATE');"
   ```
2. **Schema drift** — a partially-created `auth` schema from an interrupted
   migration, or hand-made objects colliding with migration DDL. Inspect
   before touching anything:
   ```bash
   psql "$YUZU_POSTGRES_DSN" -c "\dt auth.*"
   psql "$YUZU_POSTGRES_DSN" -c "SELECT * FROM public.schema_meta WHERE store = 'auth';"
   ```
   The migration runner refuses to proceed on drift rather than guessing —
   that refusal is the fail-closed behaviour working, not a bug. Resolve by
   restoring from backup (preferred) or, on a deployment with no auth data
   worth keeping, dropping the schema so it rebuilds from the seed config.
   **If the preceding `AuthDB:` log line names the MFA trigger, do NOT drop the schema:**
   go to [MFA binding enforcement failed](#mfa-binding-enforcement-failed).
   ```bash
   # DESTRUCTIVE — every local account, MFA enrolment and enrollment token in
   # this schema is discarded. Take a dump first even if you think it is empty.
   pg_dump "$YUZU_POSTGRES_DSN" --schema=auth > /var/backups/yuzu/auth-before-drop-$(date +%s).sql
   psql "$YUZU_POSTGRES_DSN" -c 'DROP SCHEMA auth CASCADE;'
   psql "$YUZU_POSTGRES_DSN" -c "DELETE FROM public.schema_meta WHERE store = 'auth';"
   sudo systemctl restart yuzu-server
   ```
   On restart the server re-seeds the admin account from `yuzu-server.cfg`.
   Then end every session before anyone signs in (the "End every session after any
   restore of the `auth` schema" rule in [Backup - the KEK pairing rule](#backup--the-kek-pairing-rule)): the
   proofs in `session_store.sessions` survive the drop. A rebuilt `auth.users` starts every account at
   generation `0` and assigns a fresh random value at its next enrolment, so no earlier proof can match it,
   but the surviving sessions belong to accounts and credentials the rebuild discarded.

### Migration lock timeout

The `PgMigrationRunner` line above means another session held a lock on `auth.users` (the `auth` v3, v4 or v5 migration) or
`session_store.sessions` (the `session_store` v3 migration) for longer than the migration's 3 second wait. Nothing
was applied. Find the holder:

```bash
psql "$YUZU_POSTGRES_DSN" -c "SELECT a.pid, a.usename, a.application_name, a.state, a.wait_event_type,
       a.xact_start, l.relation::regclass AS locked_table, l.mode, left(a.query, 80) AS query
  FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
 WHERE l.granted AND l.relation IN ('auth.users'::regclass, 'session_store.sessions'::regclass)
   AND a.pid <> pg_backend_pid()
 ORDER BY a.xact_start;"
```

Typical holders are a running `pg_dump`, a report or an open `psql` transaction (`state = 'idle in transaction'`).
A prepared transaction has no `pid`, so it does not appear in that result: check `pg_prepared_xacts` as well. Let the
holder finish, or end it with your usual procedure (`pg_terminate_backend(<pid>)` only for a session you know is
safe to cut), then start the server again or re-run the `--mfa-reset`. Under the shipped systemd unit three failed
starts within 60 seconds leave it `failed`: run `systemctl reset-failed yuzu-server` once the holder is gone, then
`systemctl restart yuzu-server`. For a failed `--mfa-reset`, read its exit status and audit row first: see
"Finding a clear that ended `error`" under [Emergency MFA disable](#emergency-mfa-disable-break-glass).

### KEK missing or unreadable

`SecretCodec::init()` failed. The key-encryption key (KEK) that protects
envelope-encrypted columns lives on the **filesystem, not in Postgres**:

| | Path |
|---|---|
| Linux / macOS | `/etc/yuzu/certs/secrets-kek-v<N>.key` |
| Windows | `C:\ProgramData\Yuzu\certs\secrets-kek-v<N>.key` |

The directory is the one given by `--ca-dir`, falling back to the platform
default above. Files are `0600`, the directory `0700`, owned by the service
account (a restrictive DACL on Windows).

Check, as the service account:

```bash
sudo -u _yuzu ls -l /etc/yuzu/certs/secrets-kek-v*.key
```

- **Present but unreadable** → ownership/permissions drifted (a restore that
  did not preserve them, or a `chown -R` that overreached). Fix ownership to
  the service account; leave the modes at `0600`/`0700`.
- **Absent on a fresh install** → normal. The server generates
  `secrets-kek-v1` on first boot and logs
  `key_provider: generated KEK 'secrets-kek-v1' (0600, fsynced)`.
- **Absent on an existing install** → the KEK has been lost. Do **not** let the
  server generate a new one and consider it fixed: a new KEK cannot decrypt
  existing blobs. Go to [KEK permanently lost](#kek-permanently-lost).

**Docker Compose.** In the container the directory is `/etc/yuzu/certs` (the
images pass no `--ca-dir`), and it must sit on a named volume: `server-certs`
in the shipped composes from 0.14.1, `certs` in the two reference composes.
Check it with `docker compose exec server ls -l /etc/yuzu/certs`; while the
server is restart-looping, use
`docker compose run --rm --no-deps -T --user 0 --entrypoint ls server -ln /etc/yuzu/certs`
(as root, so a wrong owner shows as such instead of `Permission denied`).
In the affected 0.14.0 stacks there was no volume there, so recreating the
container (an image upgrade, `down` then `up`, `--force-recreate`) deleted the
key files, and `kek_unresolvable` follows on the next start (#5370).
Affected: a 0.14.0 Docker Compose stack whose server has no named volume on `/etc/yuzu/certs` while Postgres has one — `deploy/docker/docker-compose.yml` (the 0.14.0 README quickstart), `docker-compose.uat.yml`, `docker-compose.full-uat.yml`, `docker-compose.viz-uat.yml`, `docker-compose.demo.yml` used with `--keep`, any compose copied from them, and Compose Wizard output from before 0.14.1 in Plaintext mode, with 'Persist generated certs' unticked, or with named volumes off and an external Postgres. Not affected: `docker-compose.reference.yml` (which the README quickstart saves as `docker-compose.yml` since #5419) and `docker-compose.reference-gateway.yml` (their `certs` volume).
A `kek_unresolvable` there does not always mean the files are gone: a compose
that lost its volume line, files owned by the wrong uid, or keys left behind on
a dangling anonymous volume give the same error.
The diagnostic order, the copy-out procedure, and the options if the files are
already gone are in `docs/user-manual/upgrading.md`, "Docker Compose: copy
`/etc/yuzu/certs` out of the server container before you recreate it". Run the
diagnostics before anything destructive.

## Backup — the KEK pairing rule

**A Postgres dump alone is not a complete auth backup.** TOTP secrets in
`auth.users.mfa_totp_secret` are envelope-encrypted (ADR-0010); the wrapped
data key travels with the row, but the KEK that unwraps it is a file. Restore
the dump next to a *different* KEK and every MFA decrypt fails closed — users
are not silently downgraded to password-only, they are locked out of MFA with
`SecretUnavailable` errors and a `yuzu_server_secret_decrypt_failures_total{failure_class="kek_unresolvable"}`
counter climbing.

So: **capture the database dump and the keys directory as a pair, from the same
point in time, and restore them as a pair.**

Capture order: take the `pg_dump` first, then the keys directory; do not rotate the KEK between the two (key files only accumulate, so the archive stays a superset of what the dump references). Stopping the server for the pair guarantees it.

**Linux.** Both halves go to `/var/backups/yuzu`, which the block makes a root-owned `0700` directory, and both are written under `umask 077`, so the dump and the key archive are `0600` and owned by root. They stay root-owned: copy them off with `sudo`, keep them together, and encrypt the pair at rest. Use a directory that holds nothing else, since files already in it keep their own permissions. The block prints `OK:` only if both halves were written.

```bash
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
sudo install -d -m 0700 -o root -g root /var/backups/yuzu
( set -o pipefail
  sudo -u _yuzu pg_dump "$YUZU_POSTGRES_DSN" --format=custom \
    | sudo sh -c "umask 077; cat > /var/backups/yuzu/yuzu-$STAMP.dump" &&
  sudo sh -c "umask 077; tar -czf /var/backups/yuzu/yuzu-keys-$STAMP.tar.gz -C /etc/yuzu certs" ) &&
  echo "OK: pair written to /var/backups/yuzu"
```

**Docker Compose.** Run from the compose directory. The keys directory is the server container's `/etc/yuzu/certs` volume. Both halves go to an owner-only directory outside any git checkout, because the key archive holds the CA private key and the KEK. The server is stopped for the pair, and `docker cp` reads the volume from the stopped container, so this works on the chiselled image too. The last line starts the server again whether or not the backup succeeded.

```bash
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BK="$HOME/yuzu-keys-backup"; mkdir -p "$BK" && chmod 700 "$BK"
docker compose stop server
( umask 077; set -o pipefail
  docker compose exec -T postgres pg_dump -U yuzu --format=custom yuzu < /dev/null \
       > "$BK/yuzu-$STAMP.dump" &&
  docker cp "$(docker compose ps -aq server)":/etc/yuzu/certs - | gzip \
       > "$BK/yuzu-keys-$STAMP.tar.gz" ) && echo "pair written to $BK"
docker compose start server
```

**Windows** (elevated PowerShell). The Windows installer stores the connection string in a file only Administrators and SYSTEM can read; a hand-configured server may use the `YUZU_POSTGRES_DSN` environment variable instead. The block first locks the backup directory to Administrators and SYSTEM (owner Administrators, inheritance removed, full control for those two only), the same grant the installer gives its own directories, so both halves inherit it. Each run writes to a new, timestamped directory (files already in a directory keep any permissions set on them directly, so the block refuses to reuse one). `pg_dump --file` writes the dump itself, because in Windows PowerShell 5.1 (and PowerShell before 7.4) `>` re-encodes a native command's output as text, which corrupts a custom-format dump.

```powershell
& {
  $Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
  $Bk = "C:\Backups\Yuzu-$Stamp"
  if (Test-Path -LiteralPath $Bk) { throw "$Bk already exists: use a new, empty folder" }
  New-Item -ItemType Directory -Path $Bk | Out-Null
  icacls $Bk /setowner '*S-1-5-32-544' /L /Q | Out-Null
  if ($LASTEXITCODE) { throw 'icacls failed: the backup folder is not locked down, stop here' }
  icacls $Bk /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /L /Q | Out-Null
  if ($LASTEXITCODE) { throw 'icacls failed: the backup folder is not locked down, stop here' }
  $DsnFile = "C:\ProgramData\Yuzu Server\postgres.dsn"
  $Dsn = if (Test-Path $DsnFile) { (Get-Content -LiteralPath $DsnFile -Raw).Trim() } else { $Env:YUZU_POSTGRES_DSN }
  pg_dump --format=custom --file "$Bk\yuzu-$Stamp.dump" $Dsn
  if ($LASTEXITCODE) { throw 'pg_dump failed: no pair was written, stop here' }
  Compress-Archive -Path C:\ProgramData\Yuzu\certs -DestinationPath "$Bk\yuzu-keys-$Stamp.zip" -ErrorAction Stop
  Write-Output "OK: pair written to $Bk"
}
```

The block is one `& { ... }` script block, so a failure stops everything after it however it is pasted. Go on only after `OK: pair written to ...`.

Rules that follow from the pairing:

- **Encrypt the key archive at rest**, separately from the dump if your threat
  model allows — an attacker with both has every stored secret.
- **Never restore a dump onto a host whose keys directory came from a
  different backup generation.** If you cannot prove they are paired, treat the
  MFA enrolments as lost and plan a re-enrolment.
- **Retain old KEK versions.** After a KEK rotation, older versions are still
  needed to read any backup taken before the rotation completed. Do not prune
  key files on a schedule that is shorter than your backup retention.
- **Drill it.** A restore you have never rehearsed is a hypothesis. Restore
  into a scratch database + scratch keys directory, start a throwaway server,
  and verify a real TOTP login succeeds.

Postgres backup mechanics (PITR/WAL archiving, base backups, retention) are
your Postgres platform's concern and out of scope here; what is in scope is
that the keys directory rides along with whatever you choose.

**A restore rolls credentials and sessions back to the dump.** Passwords live
only in the auth store (#5274), so restoring a dump puts every local account's
password back to what it was when the dump was taken — including a password
changed since because it was exposed — and brings back the session rows and
lockout state of that moment, so sessions revoked since the dump (a password
change, **Sign out everywhere**, an admin force-logout) become valid again
until they expire. A failover to a standby that was behind loses the same recent changes.

The RBAC setting, roles and grants can come back older too (a whole-database restore, or such a
failover). Do step 1 of
"RBAC after a restore or promotion" in
[Server administration](../user-manual/server-admin.md#backing-up-postgresql-state) before the
restarts below, and its steps 3 and 4 after them: a restarted server takes the stored RBAC setting,
and a stored setting that is off leaves enforcement off. If that step has you start or restart a
server, check the two binding triggers first, as for the restarts below.

After any restore of the auth schema, or such a failover:

1. **Restart every server replica.** A running replica polls the session
   write-generation about once a second and drops its whole session cache when
   the stored value differs from the one it holds, a lower value included. After
   a point-in-time restore, or a failover to a standby that was behind, the
   counter can be lower than a replica's cached value; in the common case the
   replica notices at its next poll and rebuilds each session from its row, so a
   revocation takes effect within about that interval. The restart stays as
   defence in depth for the case the poll cannot see: a counter that is exactly
   equal to the replica's cached value at its next poll (restored to that value,
   or regressed and climbed back to it between two polls) looks unchanged, and
   that replica keeps serving the sessions it cached. A restart empties the cache. Until every
   replica has restarted, revoking a session (a password change, **Sign out
   everywhere**, an admin force-logout, or the SQL below) is not guaranteed to
   take effect on all replicas in that case; the worst case is bounded by the
   8-hour absolute session lifetime.
   Check the two binding triggers first (the "Check that both MFA binding triggers survived the
   restore" paragraph below): a replica restarted over a demoted trigger refuses to start.
2. Revoke every operator session (`DELETE /api/v1/sessions?username=<name>` per
   account, or the SQL in [Sessions are durable](#sessions-are-durable)). Do it
   straight after the restarts: a session row restored from the dump is valid
   again from the moment a replica rebuilds it until this step runs.
3. Re-apply every password change or reset made since the dump — at minimum
   any made because a password was exposed — in the product.
4. Review the audit log for `user.password_change` / `user.password_reset`
   rows after the dump's timestamp to find them, but do not assume the rows
   are there. The audit store lives in the same database (schema
   `audit_store`), so a point-in-time restore, a failover to a standby that
   was behind, and a restore of a whole-database dump (the backups in this
   runbook are whole-database dumps) roll it back with the rest, and every
   audit row written after the dump is gone. Only a restore limited to the
   `auth` schema leaves it intact. After a whole-database restore an absent row
   proves nothing: use your change tickets, or a SIEM copy of the audit stream
   forwarded before the restore (see [Audit Log](../user-manual/audit-log.md)),
   as the record of what changed.
5. A restore of the auth schema also rolls back each account's MFA enrolment,
   its stored TOTP secret and its recovery codes to the dump. A factor cleared
   since the dump (a lost or compromised device) comes back, an approver
   enrolled since the dump is no longer enrolled (their approval is refused
   until they enrol again), and a recovery code consumed since the dump is
   unconsumed again and can be used. Do not rely on the audit log to find
   these changes: after a whole-database restore, point-in-time restore or
   failover the rows are gone (step 4), and a clear done with the direct SQL
   fallback (see [Fallback: direct SQL](#fallback-direct-sql)) writes no audit
   row at all. Compare the current state of `auth.users` for each account with
   your change tickets or the forwarded SIEM copy: `mfa_enrolled_at` (null
   means no enrolled factor), `mfa_disabled_at`, `role`, `is_active` and
   `password_hash` (the table holds no password-change time, so a password
   changed since the dump has reverted unless step 3 re-applied it). Where the
   audit store survived, or in the SIEM copy, also look for `mfa.disabled` (an
   administrator cleared their own factor; each clear writes an `attempted` row first and an outcome row that commits
   with the clear, so an `ok` row marks a clear that committed and a failed attempt writes `result=error` with nothing
   changed), `mfa.reset.breakglass` (an operator cleared one with
   the `--mfa-reset` CLI, with the same two rows), `mfa.enroll.verified` and `mfa.recovery_code.used`
   rows after the dump's timestamp. Then clear again or enrol again as
   intended (see "Enrolling a non-admin approver" below). The same restore can
   bring back other account state changed since the dump, such as a role
   change or a deactivation; check the accounts you changed against the same
   records.

   **End every session after any restore of the `auth` schema (a restart is not
   enough).** An account's factor generation lives in `auth.users`, so a table-scoped
   restore of `auth` rewinds it, while the MFA proof a session holds is a durable row
   in `session_store.sessions` that the restore does not touch. The generation is a
   fresh random value assigned at each enrolment change and never reissued in practice,
   so the restore cannot walk it back onto the value a surviving stored proof carries:
   a re-enrolment after the restore gets a value no earlier proof has. The rule stays
   because the restore still rolls passwords, lockout state and MFA enrolments back
   under sessions that survive it. A restore of both stores to one consistent point
   returns proofs and generations together. Ending every session (step 2, or the emergency procedure in
   [Sessions are durable](#sessions-are-durable)) makes each operator prove again;
   restarting a replica does not, because the proof is a row, not a cache entry.

   **Check that both MFA binding triggers survived the restore.** `pg_restore
   --data-only --disable-triggers`, and any `ALTER TABLE ... ENABLE TRIGGER ALL`
   issued afterwards, demote `users_mfa_factor_gen` and `sessions_mfa_rebind_guard`
   from `ENABLE ALWAYS` (`tgenabled = 'A'`) to `ENABLE` (`'O'`); the next boot then
   refuses to start. The repair, run as the table owner, is:

   ```bash
   psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" \
     -c "ALTER TABLE auth.users ENABLE ALWAYS TRIGGER users_mfa_factor_gen;" \
     -c "ALTER TABLE session_store.sessions ENABLE ALWAYS TRIGGER sessions_mfa_rebind_guard;"
   ```

   The query in "Post-restore verification" shows the state. A restore that rewrote the
   trigger functions or dropped the triggers needs the fuller repair in
   [MFA binding enforcement failed](#mfa-binding-enforcement-failed). The same demotion
   happens to a server that is already running when `ALTER TABLE ... DISABLE TRIGGER ALL` and
   `ENABLE TRIGGER ALL` (or `pg_restore --disable-triggers`) run against these tables: every
   running replica notices at the next MFA status read (or session lookup) after its 60 second memo has lapsed (detection is request-driven, not wall-clock), latches the binding as
   not enforced and answers `503` until every replica is restarted, as described there.

**Restoring onto an empty database instead re-seeds `yuzu-server.cfg`.** If the
`auth` schema is empty when the server starts (a recreated Postgres, a dump
that did not include it), the server provisions the first administrator from
the password hash in `yuzu-server.cfg` — usually the original first-boot
password, not the current one. Keep that file protected, and change the
administrator password in the product right after such a rebuild.

## Post-restore verification

After any restore, before declaring the incident closed:

```bash
# 1. The server started and is serving. (/health and /readyz are on the web
#    port — --web-port, default 8080; https:// if TLS is enabled.)
systemctl status yuzu-server
curl -fsS http://127.0.0.1:8080/health

# 2. The auth schemas are at the expected migration versions: auth 3 and
#    session_store 3 (the MFA factor binding, #6079).
psql "$YUZU_POSTGRES_DSN" -c "SELECT store, version FROM public.schema_meta WHERE store IN ('auth','scim_store','session_store');"

# 3. The KEK resolved — this must be ZERO, or absent entirely. A non-zero
#    kek_unresolvable count is the signature of a dump restored against the
#    wrong keys directory. /metrics requires a bearer token from EVERY peer,
#    loopback included (docs/user-manual/metrics.md, "Scraping /metrics with
#    a bearer token"), so a bare curl is answered 401 and its body matches
#    nothing: that would read as "absent entirely", a false pass. This step
#    therefore (a) sends the token, (b) requires HTTP 200, and (c) requires a
#    series that exists on every healthy server (yuzu_server_uptime_seconds)
#    before the zero check means anything. If any of the three fails, STOP:
#    the check did not run.
#    With HTTPS on (the default) /metrics is on the HTTPS port, 8443, not on
#    8080 (which only redirects); -k is for the self-signed default certificate
#    (use --cacert with your CA otherwise).
METRICS=$(curl -sSk -o /tmp/yuzu-metrics.txt -w '%{http_code}' \
  -H "Authorization: Bearer $YUZU_METRICS_TOKEN" https://127.0.0.1:8443/metrics)
[ "$METRICS" = "200" ] || { echo "FAIL: /metrics answered $METRICS, not 200; the KEK check did not run"; false; }
grep -q '^yuzu_server_uptime_seconds' /tmp/yuzu-metrics.txt \
  || { echo "FAIL: no yuzu_server_uptime_seconds: the scrape is not a real /metrics"; false; }
grep secret_decrypt_failures_total /tmp/yuzu-metrics.txt   # zero or absent: pass

# 4. Both MFA binding triggers are in force: two rows, both with tgenabled = 'A'.
#    Any other value means the server will refuse to start, or has already
#    started failing MFA decisions closed.
psql "$YUZU_POSTGRES_DSN" -c "SELECT tgrelid::regclass AS tbl, tgname, tgenabled
    FROM pg_trigger WHERE NOT tgisinternal
     AND tgname IN ('users_mfa_factor_gen', 'sessions_mfa_rebind_guard');"

# 5. The server's own view of the same fact: both series read 1.
#    Same rule as step 3: both series must be PRESENT with value 1; an empty
#    result (a 401 body, a missing series) is a failure, not a pass.
grep yuzu_auth_mfa_binding_enforcement_ok /tmp/yuzu-metrics.txt

# 6. A real MFA login works end-to-end (not just "the page loads").

# 7. The stored RBAC setting is the one you expect: one row, true or false.
psql "$YUZU_POSTGRES_DSN" -c "SELECT value FROM rbac_store.rbac_meta WHERE key = 'rbac_enabled';"
```

Step 3 is the one people skip. It is the only cheap check that distinguishes
"restored correctly" from "restored, and every MFA user will be locked out the
moment they try to log in".

**Enrolled accounts at generation 0 (#6079).** An enrolled account whose factor generation is not positive (`SELECT username FROM auth.users WHERE mfa_enrolled_at IS NOT NULL AND mfa_factor_gen <= 0;`) is refused `503` (audit `reason=mfa_proof_unavailable`) on the 60 step-up routes and on the 3 JIT-elevation routes (they probe the same factor state) until `yuzu-server --mfa-reset <user>` clears its factor (under `--mfa-enforcement=required`, or `admin-only` for an administrator, the user enrols again at next sign-in). The 60 are the 58 ordinary rows, approve and reject among them, and the 2 factor-credential routes (Settings recovery-code regeneration, `POST /api/settings/mfa/recovery-codes`, and MFA disable, `POST /api/settings/mfa/disable`). The 58 ordinary routes refuse only while `--mfa-step-up-window-secs` is above 0 (at 0 they pass without reading the store); approve and reject, the 2 factor-credential routes and the elevation routes refuse regardless. The command needs a host shell, the Postgres DSN and the keys directory, so an affected user cannot recover on their own. An administrator API token is no substitute for the reset: such a token is refused `403` on the two factor-credential routes, cannot approve or reject, and a generation-0 administrator cannot mint one while the window is above 0 (creating a token is itself an ordinary step-up row).

## Sessions are durable

Operator sessions are rows in the Postgres `session_store.sessions` table
(`SessionStore`, HA WS-1/1a, ADR-2002 §4). `AuthManager`'s in-memory
`sessions_` map is only a per-replica validate cache in front of those rows:
on a cache miss the server re-reads the row and rebuilds the session from it.
So:

- **A server restart is NOT a revocation.** The restart empties the cache, and
  the next request rebuilds each session from its row. The same holds for a
  crash or a failover to another replica.
- A row is removed only by an explicit revoke (sign-out, or the REST calls
  below, which delete by token or by username), by clearing the account's MFA
  factor (`yuzu-server --mfa-reset`, or Disable in Settings; see
  [Emergency MFA disable](#emergency-mfa-disable-break-glass)), or by the reaper once the
  session passes its absolute lifetime (8 hours). An idle-timed-out session
  is refused on every replica, but its row stays until the reaper removes it.

To revoke sessions, use the REST surface:

```bash
# Revoke every session for one operator (admin).
curl -fsS -X DELETE "https://yuzu.internal/api/v1/sessions?username=alice" \
     -H "Authorization: Bearer $TOKEN"

# Revoke your own (self-service).
curl -fsS -X DELETE https://yuzu.internal/api/v1/sessions/me \
     -H "Authorization: Bearer $TOKEN"
```

**Check that the revoke persisted.** Both calls delete the durable rows first,
then clear this replica's cache. If the response body reports
`db_persisted: false` (the audit row shows `result=partial` with
`db_error=true`), only this replica's cache was cleared. The rows survive, and
any replica that misses its cache, including this one after a restart, will
rebuild those sessions from them. Retry the revoke once the database is
healthy. A session whose local account is inactive or deleted is refused at
validation regardless, so a surviving row of a deactivated account does not
serve once each replica's generation poll has run (about one second on a healthy
poll, at most about 30 seconds while a replica's poll fails; see
`docs/auth-architecture.md`, "Account state at session validation").

API tokens are a separate credential class. The admin `?username=` call does
**not** revoke them, and neither does a restart. `/sessions/me` ("Sign out
everywhere") revokes the caller's API tokens as well as their sessions (check
`api_tokens_db_persisted` in its response). Otherwise revoke tokens explicitly
via the token endpoints.

**Emergency fleet-wide revocation.** There is no single admin route that
revokes every operator's sessions. The audited path is the admin
`?username=` call above, once per operator. If that is not practical, delete
the rows directly in Postgres. This is a direct database operation: it
bypasses the server, **writes no audit row** (record it manually), and signs
out every operator including you. Take a backup first (see
[Backup — the KEK pairing rule](#backup--the-kek-pairing-rule)).

```bash
psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" <<'SQL'
BEGIN;
DELETE FROM session_store.sessions;
-- Bump the write-generation exactly as SessionStore does, so every
-- replica that tracks this counter drops its cached sessions on its next
-- generation poll (~1s). After a restore or a failover to a lagging standby
-- a replica still notices a changed counter, but restart every replica as
-- well (see "A restore rolls credentials and sessions back" above).
INSERT INTO session_store.session_meta (key, value) VALUES ('write_generation', '1')
ON CONFLICT (key) DO UPDATE SET value = (session_store.session_meta.value::bigint + 1)::text;
COMMIT;
SQL
```

The generation bump is required. A running replica serves a cached session
without re-reading its row, and clears its cache only when it sees the
write-generation change. A bare `DELETE` therefore leaves every cached
session valid on the replica that holds it, until some later session change
moves the generation, the session expires, or that replica restarts.
After a point-in-time restore or a failover to a standby that was behind, a
replica also clears its cache when the counter is lower than the value it
cached, so the bump reaches it within about the poll interval. The exception is
a counter that is exactly equal to the replica's cached value at its next poll:
that looks unchanged and is not detected. The bump moves the counter by one, so
if the restored value was one below a replica's cached value, the bump lands
exactly on it. Restart every server replica to be sure the revocation reaches
all of them.

`ON_ERROR_STOP` makes `psql` exit non-zero if any statement fails, in which
case the whole transaction has rolled back and nothing changed. Afterwards,
confirm `SELECT count(*) FROM session_store.sessions;` returns 0 and that
`write_generation` in `session_store.session_meta` went up. This revokes
sessions only: API tokens stay valid and must be revoked through the token
endpoints.

## Account lockout recovery

An operator is locked out by failed-login lockout. There are two locks: one
address locked out of one account (`auth.login_source_attempts`,
`--auth-lockout-threshold`, default 5) and an account refusing the addresses it
does not recognise (`auth.users`, `--auth-lockout-account-threshold`, default
100), each for `--auth-lockout-window-secs` (default 900). The window
auto-expires, so the first question is whether you need to act at all: waiting it
out is the zero-risk path.

**Under a continuing attack, waiting may not help**: the lock can be armed again each window.

1. Do not reset the password just to clear a lock. A reset forgets every recognised address.
2. Block the attacking addresses at the edge. Find them in `source=` of the `auth.lockout.applied` rows.
3. Unlock, and have the user sign in at once. That makes their address recognised, and an unlock keeps the addresses already recognised.
4. Under `--auth-mode=sso-only`, the break-glass account takes no lockout (see "After the break-glass login" below).

**Preferred — admin API** (audited, no database access needed):

```bash
curl -fsS -X POST "https://yuzu.internal/api/v1/users/alice/unlock" \
     -H "Authorization: Bearer $TOKEN"
```

Requires `UserManagement:Write` (plus MFA step-up when the caller is enrolled).
Self-target is allowed.

**Fallback — direct SQL**, when every admin is locked out and no valid token
exists (see [Fallback: direct SQL](#fallback-direct-sql)):

```bash
# Inspect first.
psql "$YUZU_POSTGRES_DSN" -c \
  "SELECT username, failed_login_count, failed_login_window_started_at, last_failed_login_at, locked_until, mfa_failed_count, mfa_locked_until FROM auth.users WHERE username = 'alice';"
psql "$YUZU_POSTGRES_DSN" -c \
  "SELECT username, failed_login_count, last_failed_login_at, locked_until FROM auth.users WHERE locked_until > now();"
psql "$YUZU_POSTGRES_DSN" -c \
  "SELECT s.source, s.failed_count, s.locked_until, s.known_at FROM auth.login_source_attempts s
   JOIN auth.users u ON u.id = s.user_id WHERE u.username = 'alice' ORDER BY s.source;"

# Clear one account. The users UPDATE comes first: it takes the row lock every
# write to the address rows is made under.
psql "$YUZU_POSTGRES_DSN" <<'SQL'
BEGIN;
UPDATE auth.users SET failed_login_count = 0, last_failed_login_at = NULL, locked_until = NULL,
  mfa_failed_count = 0, mfa_locked_until = NULL, mfa_last_attempt_at = NULL WHERE username = 'alice';
UPDATE auth.login_source_attempts SET failed_count = 0, locked_until = NULL
  WHERE user_id = (SELECT id FROM auth.users WHERE username = 'alice');
COMMIT;
SQL
```

Neither statement writes an audit row; record the change in your change-management system.

Mass-unlock is a threshold-misconfiguration remedy only (e.g. someone deployed
`--auth-lockout-threshold=1`). Fix the flag in the same maintenance window, or
you will be back:

```bash
psql "$YUZU_POSTGRES_DSN" <<'SQL'
BEGIN;
UPDATE auth.users SET failed_login_count = 0, last_failed_login_at = NULL, locked_until = NULL,
  mfa_failed_count = 0, mfa_locked_until = NULL, mfa_last_attempt_at = NULL;
UPDATE auth.login_source_attempts SET failed_count = 0, locked_until = NULL;
COMMIT;
SQL
```

To see which accounts have address locks:

```bash
psql "$YUZU_POSTGRES_DSN" -c \
  "SELECT u.username, s.source, s.failed_count, s.last_attempt_at, s.locked_until
   FROM auth.login_source_attempts s JOIN auth.users u ON u.id = s.user_id
   WHERE s.locked_until > now() ORDER BY u.username, s.source;"
```

The
locks expire on their own after `--auth-lockout-window-secs`, so waiting is
still the zero-risk choice.

## Second-factor (MFA) lock, `429` and `503` on sign-in

**Second factor locked.** Wrong TOTP or recovery codes spend a durable per-account budget
(`auth.users.mfa_failed_count` / `mfa_locked_until` / `mfa_last_attempt_at`, added by schema
migration **v4**). A locked account answers the uniform `401` at `/login/mfa` and `/login/mfa/stepup`
until `--auth-lockout-window-secs` passes (audit: `auth.mfa.lockout.applied`, then
`mfa.login.failed` / `mfa.step_up.failed` with detail `mfa locked`). Remedies, cheapest first:

1. **Wait the window** (default 900 s): zero risk.
2. **Another administrator**, or an admin API/MCP token **minted beforehand** (you cannot mint one
   while locked out): `POST /api/v1/users/{name}/unlock` or the MCP `unlock_account` tool (clears the
   password locks (account and every address) and the MFA lock in one transaction).
3. **Host CLI**: `yuzu-server --break-glass-arm` resets the lock, but ONLY for the configured
   break-glass user; `yuzu-server --mfa-reset <user>` removes the factor (and the lock) and the user
   re-enrols.
4. **Direct SQL** (last resort, writes no audit row; see the fallback above, which clears the
   three MFA columns too).

**Clock note.** Lock windows are measured by the Postgres clock (`now()`), so a step of the database clock shifts them: a forward step of at least the REMAINING lock time ends a live lock early and starts a fresh failure count (a new set of guesses), and a backward step lengthens it. An operator unlock still clears a lock. Accepted by the owner (2026-11-18) as a documented residual.

**Sole-administrator wedge.** If the only administrator's second factor is locked, they hold no API
token and no break-glass account is configured, options 2 and `--break-glass-arm` are unavailable:
use `--mfa-reset <user>` and re-enrol, or wait out the window. A self-service password change does
**not** clear the lock; an administrative reset does.

**`503` with `Retry-After` and audit detail `mfa attempt could not be counted`.** The attempt could
not be reserved in the auth store, so the code was deliberately NOT checked (fail closed). Treat it
as an auth-store outage (see the store sections above), not a wrong code.

**`429` with `Retry-After: 2` at `/login`, `/login/mfa` or the password-change proof.** A concurrency limit refused the request before any password was checked or counted. Read `reason` on `yuzu_auth_pbkdf2_budget_rejected_total{route,class,reason}`: `per_source` / `per_principal` / `class_full` / `global_full` (a hashing lane is full). A sustained rate from many addresses is login load, not a store fault; behind a proxy, declare it (`--auth-trusted-proxy-cidr` with `--auth-trusted-proxy-count`) so each client is keyed separately, or raise `--auth-pbkdf2-per-source-cap`. The lanes are per server process; the password lockout itself is database-atomic and holds across replicas.

**`429` for new clients while `yuzu_rate_limiter_overflow_total` rises (#8307).** The login or API per-address limiter is at its key cap (1,048,576) and NEW keys are sharing one overflow bucket. (1) Read `rate(yuzu_rate_limiter_overflow_total[5m])` by `limiter`. (2) Compare with `yuzu_auth_client_key_degraded_total{reason}`: `no_claim` or `bad_claim` rising together with the overflow means a proxy or count misconfiguration (the proxy is not appending, or `--auth-trusted-proxy-count` is wrong, so clients choose their own key); a flat degraded counter means a real many-address attack. (3) Check that `--auth-trusted-proxy-cidr` and `--auth-trusted-proxy-count` match the real proxies (the boot log line `Login client key: ...` shows what is configured). (4) Mitigate at the edge (per-/48 or per-ASN limits, a WAF). Legitimate NEW users may be refused while it lasts; clients whose key was active in the last 60 seconds are unaffected. During a flood of about 1,048,576 keys or more, new clients are denied almost entirely (per replica). Reserved sources (`--auth-reserved-source-cidr`, loopback by default) have their own limiter instances: sign in from one (see [Break-glass arm](#break-glass-arm-idp-outage-under---auth-modesso-only)). `limiter="login_reserved"` or `"api_reserved"` rising means more than 65,536 client keys inside the reserved list were tracked at once: check for a local process on the server host using many loopback addresses, or narrow `--auth-reserved-source-cidr`. Sweep timing, measured (2^20 keys, 4 request threads, one full pass): the sweep sleeps 150 microseconds between batches, and the measured worst request wait is 1-4 ms. The overflow clears by itself once the flood stops and the 15 s sweep has purged the idle keys. If the counter does not move but the symptom persists, look for `rate limiter sweep failed` in the server log.

**`503` with `Retry-After: 2` at `/login` or the password-change proof, with `yuzu_auth_secret_unavailable_total{route="login"}` rising.** The attempt could not be reserved in the auth store, so the password was not checked, even a correct one: this is fail closed, and it is the same series as every other store-driven `503` on the route. Login needs a WRITABLE primary: a read-only replica or a failover window answers `503` to every local-password login (break-glass takes no reservation but still reads the account, so it can answer `503` when the pool is saturated). Read the reason on `yuzu_auth_read_degrade_total{route,reason}`: `pool_acquire_timeout` (no connection: pool saturated, or the pool's connect back-off is open; an unknown-name flood can saturate the shared pool), `row_lock_timeout` (one account's row was held for more than 150 ms: a stuck or idle-in-transaction session holding a lock on that user, so that user's logins `503` until the holder ends; no `idle_in_transaction_session_timeout` is set on the auth pool, so clear the holder with `pg_terminate_backend`; find it with `SELECT pid, usename, state, now() - xact_start AS held, pg_blocking_pids(pid) AS blocked_by, left(query, 80) FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0 OR pid IN (SELECT unnest(pg_blocking_pids(pid)) FROM pg_stat_activity) ORDER BY xact_start`), `query_error` (the write itself failed: read-only, permissions, a trigger), and `lockout_refund_failed` (not a refusal: a refund after a correct password failed and the attempt stayed counted). **Reconcile locks against their audit evidence** (a lock can exist with no `auth.lockout.applied` row after a crash between the arming reservation and the write, an exception unwind whose refund failed, or a failed audit write): list account locks with `SELECT username, locked_until FROM auth.users WHERE locked_until > now()` and address locks with `SELECT u.username, s.source, s.locked_until FROM auth.login_source_attempts s JOIN auth.users u ON u.id = s.user_id WHERE s.locked_until > now()`, and compare both with the applied rows in the audit log for the same window (match `scope` and `source` in the detail); a lock with no row is that residual, and an operator unlock clears it. Fix the store (see the sections above); logins resume by themselves. While the store was failing, a refund that could not be written leaves a correct-password attempt counted: after a brownout an account can be locked with no wrong password sent. Clear it with an operator unlock (`POST /api/v1/users/{name}/unlock`) or wait out `--auth-lockout-window-secs`.

**Pinned worker pool with no `429`s.** If `/metrics`, `/livez` or `/readyz` time out while the process is alive and no `yuzu_auth_pbkdf2_budget_rejected_total` series moves, the HTTP worker pool may be saturated by requests the budget does not count (requests waiting on a database connection, or a stalled store). Check: (1) the rate of `yuzu_http_requests_total{status="401",principal_class="none"}` against baseline, (2) `yuzu_auth_pbkdf2_budget_in_flight_peak` against `yuzu_auth_pbkdf2_budget_capacity`, (3) login failure audit rows per second by source, (4) Postgres pool lease waits; the pool size is `yuzu_http_worker_pool_size` and there is no worker-busy gauge yet. Mitigate at the edge with per-source or /64 rate limits and request-body limits.

**An auth migration (v3, v4 or v5) did not apply** ("Migration lock timeout" above): the
migration's DDL uses a 3 s `lock_timeout` and the next boot retries it. Until it applies the auth store does not open and the server refuses to start (fail closed).

## Password reset

A local account's password lives **only** in the PostgreSQL auth store
(`auth.users.password_hash`/`salt_hex`). `yuzu-server.cfg` seeds the first
administrator into an *empty* `auth` schema and is never consulted for an
account that already exists there (#5274) — so **editing or regenerating
`yuzu-server.cfg` no longer resets anyone's password**, and neither does
re-running an installer with a new admin password. (Before #5274 a cfg hash
silently shadowed the stored one on the replica that loaded it, which made a
cfg edit look like a reset; that path is gone.)

**Preferred — in the product** (audited, no database access):

- An administrator resets it: Settings → User Management → **Reset
  password**, or
  ```bash
  curl -fsS -X POST "https://yuzu.internal/api/v1/users/alice/password" \
       -H "Cookie: yuzu_session=$COOKIE" -H "Origin: https://yuzu.internal" \
       -H "Content-Type: application/json" \
       -d '{"new_password":"<12-1024 bytes>"}'
  ```
  This needs an interactive dashboard session of a **durable
  Administrator** — with RBAC off, an account whose own role is `admin`;
  with RBAC on, a user `Administrator` grant. A JIT elevation, an IdP-group
  admin role or a custom role holding `UserManagement:Write` is refused
  (`403 durable_admin_required`), as are API and MCP tokens; MFA step-up
  applies when the caller is enrolled. The configured break-glass account
  cannot be reset this way (`403 break_glass_target`). The new password, the
  sign-out of the user's sessions, the discarding of an unfinished MFA
  enrolment, the lockout clear and the audit row are one database
  transaction — all of it lands, or none of it. Their API tokens and any
  ENROLLED second factor are **not** touched (the response reports how many
  tokens remain active); for a compromised account also run
  `yuzu-server --mfa-reset <user>` and revoke the tokens.
- A user who still knows their password changes it themselves: Settings →
  User Management → **Change password**, or `POST /api/v1/users/me/password`.
  They are signed out everywhere and sign in again with the new password.

Audit: `user.password_reset` / `user.password_change`, written in the same
transaction as the change (an audit failure makes no change: `503`). A reset
also clears the account's lockout, recording `auth.lockout.cleared`
(`detail=password_reset`) only when there was a lockout to clear. There
is no MCP tool for either (#5357 tracks a temporary-password reset tool).

**Re-running an installer is not a reset.** The config file seeds an empty
database only. (The Windows server installer, discontinued by ADR-0035,
refused `/ADMIN_PASS=` on an upgrade with exit code 11 for that reason.)

**Fallback — direct SQL**, when no administrator can sign in at all (the only
admin forgot their password). This writes no audit row and revokes no
sessions; record it in your change-management system, as described under
[Fallback: direct SQL](#fallback-direct-sql). Like the in-product
reset, it discards an unfinished (never-enrolled) TOTP enrolment so nobody can
complete it under the old password; an enrolled second factor is kept. It also
deletes the account's address rows (address locks and recognised addresses). Generate
the hash the way the server does (PBKDF2-HMAC-SHA256, 100 000 iterations, 32-byte key,
16-byte random salt, both hex-encoded):

```bash
read -rs NEWPW   # 12-1024 bytes; not echoed, not in shell history
# Passed via the environment, not argv (argv is visible to every local user in ps).
NEWPW="$NEWPW" python3 - <<'PY'
import hashlib, os
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac('sha256', os.environ['NEWPW'].encode(), salt, 100000, dklen=32)
print(f"UPDATE auth.users SET password_hash = '{dk.hex()}', salt_hex = '{salt.hex()}', "
      "failed_login_count = 0, last_failed_login_at = NULL, locked_until = NULL, "
      "mfa_totp_secret = CASE WHEN mfa_enrolled_at IS NULL THEN NULL ELSE mfa_totp_secret END, "
      "mfa_last_counter = CASE WHEN mfa_enrolled_at IS NULL THEN 0 ELSE mfa_last_counter END, "
      "updated_at = now() WHERE username = 'admin' AND identity_source = 'local' "
      "AND provisioning_source = 'local' AND is_active; "
      "DELETE FROM auth.login_source_attempts "
      "WHERE user_id = (SELECT id FROM auth.users WHERE username = 'admin');")
PY
# Review the printed statement, then run it:
psql "$YUZU_POSTGRES_DSN" -c "<the printed statements>"
```

The same on Windows (elevated PowerShell; needs Python 3 and `psql` on
`PATH`). The connection string is read from the installer's locked file, as in
the backup example above:

```powershell
$Secure = Read-Host -AsSecureString 'New password (12-1024 bytes)'
$Env:NEWPW = [System.Net.NetworkCredential]::new('', $Secure).Password
@'
import hashlib, os
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac('sha256', os.environ['NEWPW'].encode(), salt, 100000, dklen=32)
print(f"UPDATE auth.users SET password_hash = '{dk.hex()}', salt_hex = '{salt.hex()}', "
      "failed_login_count = 0, last_failed_login_at = NULL, locked_until = NULL, "
      "mfa_totp_secret = CASE WHEN mfa_enrolled_at IS NULL THEN NULL ELSE mfa_totp_secret END, "
      "mfa_last_counter = CASE WHEN mfa_enrolled_at IS NULL THEN 0 ELSE mfa_last_counter END, "
      "updated_at = now() WHERE username = 'admin' AND identity_source = 'local' "
      "AND provisioning_source = 'local' AND is_active; "
      "DELETE FROM auth.login_source_attempts "
      "WHERE user_id = (SELECT id FROM auth.users WHERE username = 'admin');")
'@ | python -
Remove-Item Env:NEWPW
# Review the printed statement, then run it:
$DsnFile = "C:\ProgramData\Yuzu Server\postgres.dsn"
$Dsn = if (Test-Path $DsnFile) { (Get-Content -LiteralPath $DsnFile -Raw).Trim() } else { $Env:YUZU_POSTGRES_DSN }
psql $Dsn -c "<the printed statements>"
```

With the Docker Compose reference stack, generate the statement on the host
as above (the server image has no Python), then run it inside the `postgres`
service, which needs no published port or password:

```bash
docker compose exec -T postgres psql -U postgres -d yuzu -c "<the printed statements>"
```

Run it from the directory holding your compose file (or add `-f <file>`);
adjust `-d` if your server's DSN names a different database.

Expect `UPDATE 1`, then a `DELETE` count. No restart is needed: login reads the auth store directly.
Then sign in, revoke the account's old sessions
(`DELETE /api/v1/sessions?username=admin`, or **Sign out everywhere**), and
consider enrolling a second administrator so the in-product reset is
available next time.

## SCIM / dashboard deprovision returns 500 (`sessions_db_error`)

**What it means.** Deprovisioning a person (SCIM `PATCH`/`PUT` with `active:false`, SCIM `DELETE` of an active user, or the dashboard user delete) first revokes their API tokens and deletes their durable cookie-session rows, then deactivates the account. If either revoke did not persist, the call answers `500` and leaves the account active; for SCIM the resource and identity links are untouched. Credentials whose revoke did persist stay revoked (a sessions-only failure leaves the API tokens already revoked, and in a multi-principal call the other principals' sessions stay deleted). The audit row has result `partial` and a detail with `api_tokens_db_error=true` and/or `sessions_db_error=true`. The usual cause is a Postgres brownout or failover; see [Sessions are durable](#sessions-are-durable) and [Postgres substrate unreachable](#postgres-substrate-unreachable).

**There is no break-glass.** While the session store is degraded a deprovision cannot complete. Do not disable the identity provider connector's retry. Wait for Postgres to recover, then let the connector retry or run the deprovision again (for the dashboard, delete the user again). Until it completes, treat the person's Yuzu sessions as live.

**Finding the affected accounts.** `YuzuSessionStoreDegraded` is `increase(yuzu_auth_session_store_degrade_total[10m]) > 0` held `for: 10m`, with no `op` filter (any operation counts), so a short outage may never fire it. The audit rows are the interim signal. This query lists the last seven days of deprovisions that did not complete: a failed token or session leg, a second sweep that did not persist, a SCIM mapping delete that failed after the account was removed, a mirror re-read that failed after the conditional mapping delete matched no row, a SCIM mirror write that failed after the account was deactivated (a `PATCH` or `PUT` of the user, a `POST /Users` with `active:false`, or a `DELETE` of an active user whose mapping re-read or removal failed too), a `DELETE` whose failed mirror write was answered `204` by removing the mapping instead, a `DELETE` that stopped because a concurrent reactivation made the resource active again, and a failed durable session wipe. No alert fires for any of these shapes (the only alert in this area, `YuzuSessionStoreDegraded`, is the caveat above and covers the session store alone), so this query is the only signal, and an empty result is not proof that nothing is outstanding: the audit row is best effort (it is written to the database that may be failing, and a crash between the account deactivation and the mirror write leaves no row), so after a database outage or a crash during a deprovision also list the SCIM resources that read inactive while their account is still active (`scim_store.scim_resources` with `active = false`, joined on `username` to `auth.users` with `is_active = TRUE`), and re-send `active:false` from the identity provider (the SCIM provisioning guide describes this check):

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SELECT to_timestamp(timestamp) AT TIME ZONE 'UTC' AS at_utc, principal, action, result, target_id, detail
     FROM audit_store.audit_events
    WHERE action IN ('scim.user.deactivated', 'scim.user.deleted', 'scim.user.provisioned', 'user.delete')
      AND ((result = 'partial' AND (detail LIKE '%sessions_db_error=true%' OR detail LIKE '%api_tokens_db_error=true%'
                                    OR detail LIKE '%post_removal_sweep_not_persisted=true%'))
           OR (action = 'scim.user.deleted' AND result = 'failure' AND detail LIKE 'account_removed=true mapping_delete_failed=true%')
           OR (action = 'scim.user.deleted' AND result = 'failure' AND detail LIKE 'account_removed=true mapping_delete_raced=true%')
           OR detail LIKE '%durable session wipe failed%'
           OR detail LIKE '%scim_resource mirror write failed%'
           OR detail LIKE 'reactivated_during_delete=true%'
           OR detail LIKE 'mirror_reread_failed=true%'
           OR detail LIKE 'mirror_write_failed=true mapping_removed_instead=true%'
           OR detail LIKE 'account_state=unknown%'
           OR detail LIKE 'store_failure%')
      AND timestamp >= extract(epoch FROM now() - interval '7 days')
    ORDER BY timestamp DESC;"
```

`target_id` is the username for `user.delete` and for a `scim.user.provisioned` `failure` row, and the SCIM id for the other SCIM rows; for those the username is in `scim_store.scim_resources` (`SELECT username FROM scim_store.scim_resources WHERE scim_id = '<target_id>';`), except when the row carries `mapping_removed=true` (below): that resource row is gone, so the lookup returns nothing, and the username comes from the server error log line `the post-removal credential sweep did not persist ... for '<username key token>' (scim_id=<target_id>)` or from the identity provider. A `partial` row with `post_removal_sweep_not_persisted=true` means the account is already deactivated and the second credential sweep did not persist (the `500` text `account deactivated; failed to revoke <API tokens | sessions | API tokens and sessions> minted during the deprovision` names the legs). The retry status tells the two `partial` cases apart: without `mapping_removed=true` the mapping stays, the mirror reads inactive and the retry converges (`204`); with `mapping_removed=true` (a `DELETE` whose mirror write failed and whose mapping is gone) the retry answers `404`, nothing converges, and the leftover token needs the remedy below. A `scim.user.deleted` `failure` row whose detail starts `account_removed=true mapping_delete_failed=true` means the account was removed and its credentials revoked but the SCIM mapping delete failed (`500` `failed to remove the SCIM resource mapping`; the revoke summary follows the two tokens, and is absent when the user was already deactivated); the SCIM resource reads inactive, so its retry runs the sweep again and removes the mapping. A `failure` row whose detail starts `account_removed=true mapping_delete_raced=true` (the same `500`) means the delete did not fail: it matched no row, and the re-read found the resource present and inactive again (a reactivation and a second deactivation interleaved around it). Nothing was removed, the mapping stays, no erasure ran from this request, and the retry converges through the already-inactive branch, which runs the erasure then. A `failure` row whose detail starts `mirror_reread_failed=true` (`500` `failed to remove the SCIM resource mapping`) means the conditional mapping delete matched no row and the re-read of the mirror then failed: the account is removed and no erasure ran from this request: the row was either deleted by a concurrent `DELETE`, which runs its own erasure, or made active again. Check the SCIM resource with a `GET`: a `404` means the removal completed, an active resource means the user was revived, and the `DELETE` can be sent again if it should still be removed. A row whose detail contains `scim_resource mirror write failed` (the detail starts `auth account deactivated but scim_resource mirror write failed;` and the first revoke's detail follows) means the account was deactivated but the SCIM resource still reads `active=true`; it is on the request's own action (`scim.user.deactivated` for a `PATCH` or `PUT`, `scim.user.deleted` for a `DELETE`, or `scim.user.provisioned` for a `POST /Users` with `active:false`), and the `500` text is `failed to persist the deactivated state`. A `DELETE` of an active user whose mirror write fails re-reads the mapping: when the mirror reads inactive after all (the write committed and only its acknowledgement was lost) it keeps the mapping and goes on to the second sweep, and a `500` `partial` there converges on retry; when the mapping is already gone (a duplicate `DELETE` finished first) it goes on; otherwise it removes the mapping itself (an error-level log line, and a `204` success row whose detail starts `mirror_write_failed=true mapping_removed_instead=true`), runs the second sweep and answers `204` when that persists. The `500` `failed to persist the deactivated state` row means that re-read or removal failed too, and its retry answers `404`. The final mapping delete is conditional on the mirror reading inactive, so a reactivation that lands after the last check cannot remove a live mapping. A `scim.user.deleted` `failure` row whose detail starts `reactivated_during_delete=true` (`409` `resource was reactivated during the delete`) means a concurrent `PUT`/`PATCH` `active:true` made the resource active again before the mapping delete; the mapping and the user stay, and nothing needs repair unless the user should still be removed (send the `DELETE` again). A retry of a `PATCH`/`PUT` `active:false`, or of a `DELETE` (this covers the mapping-delete failure above), runs the sweep again; a retry of a `POST /Users` with `active:false` does not (it answers `409`), and neither does a failure after the account is removed that stopped the call before the second sweep (a lost commit acknowledgement, `503`; the mirror write failing on a `PATCH`/`PUT`/`POST`; a failed durable session wipe; a `DELETE` whose mapping re-read or removal failed too; the retry answers `404`, or `404` `resource not found` once a `DELETE` removed the mapping but its second sweep did not persist, the `mapping_removed=true` row). The owner flag and the erasure hook run after every failed mirror write once the account is down (a `POST /Users` runs the hook alone). A process kill between the writes leaves the same states and writes no audit row. For those, an administrator deletes each leftover token by id (`DELETE /api/v1/tokens/{token_id}`; the ids are on the dashboard Settings API-tokens list; the route needs an administrator or elevated session, and the MFA step-up does not challenge an API-token session, so an administrator API token is the simplest way to run the remedy: a local cookie session needs a fresh proof only if its account has an enrolled factor, an OIDC cookie session needs the identity provider's `amr` proof, and a SAML cookie session is refused; a step-up window of 0 or less (`--mfa-step-up-window-secs`) turns the gate off), and ends any session the `500` named with `DELETE /api/v1/sessions?username=<principal>` (`UserManagement:Write`, the same step-up; an `oidc:` or `saml:` principal id is accepted). A `scim.user.provisioned` row is a `POST /Users` with `active:false`: the account already exists and the IdP's retry meets `409`, so deactivate it by a `PATCH` with `active:false` (or from the dashboard) once the store has recovered. A `scim.user.provisioned` `success` row with `session_leg_backstopped=true` is not a failure: the account removal's own session wipe covered the delete. A `failure` row with `account deactivated; durable session wipe failed` means the account is down and its session row may survive; the row is not served once each replica's generation poll has run (a session whose local account is inactive is rejected at validation: about one second after the deactivation commits on a healthy poll, at most about 30 seconds while a replica's poll fails), and you can remove it with `DELETE /api/v1/sessions?username=<name>`. `yuzu_auth_session_account_inactive_total` counts those refusals; it is not evidence of a failed wipe, because a healthy deactivation can increment it too. That call writes to the same session store, so it works only once PostgreSQL is healthy; it needs `UserManagement:Write` and asks for an MFA step-up only of a cookie session (see "Ending the sessions by hand" below).

A `failure` row whose detail starts `account_state=unknown` (SCIM, `503`) or `store_failure` (dashboard `user.delete`, `503`) means the guarded deactivation did not complete and the account may still be active; the response does not tell you why. Besides a lock wait on the `rbac_enabled`, grant or account rows, the cause can be the deactivation's own write of the session write-generation: the transaction takes the fleet-shared `session_store.session_meta` row last, and it aborts (the account stays active) when that row cannot be locked within the 2000 ms lifecycle lock timeout (a stuck or slow-committing session writer holds it) or when the session store cannot be reached from the owner's pool. That cause cannot be told apart from a lock timeout in the response. Retry once the store is healthy. While it persists, deactivations keep failing; a session writer's transaction sets no timeout of its own and runs under the pool's default lock timeout (10 seconds unless the DSN sets its own) and statement timeout (30 seconds).

**Confirming it converged.** After the retry succeeds, the matching `scim.user.deactivated`, `scim.user.deleted` or `user.delete` row has result `success`, and no session row is left for the account:

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SELECT count(*) FROM session_store.sessions WHERE username = 'alice';"
```

The count must be 0. For a person who signs in through OIDC or SAML, also check the linked principal names (`oidc:...`, `saml:...`; they are listed in the success row's `revoked_principals=` detail). If the count is not 0, end the sessions with `DELETE /api/v1/sessions?username=<name>` and run the check again.

### Sessions of deactivated accounts

A durable session row of a deactivated local account can linger (a failed wipe, or a deactivation by SQL). This query lists them by username:

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SELECT s.username, count(*) FROM session_store.sessions s
     JOIN auth.users u USING (username)
    WHERE NOT u.is_active AND s.auth_source = 'local'
    GROUP BY 1;"
```

For a deactivation made through the product, these rows are refused at validation once each replica's generation poll has run (about one second on a healthy poll, at most about 30 seconds while a replica's poll fails; see `docs/auth-architecture.md`, "Account state at session validation"). A deactivation made by direct SQL bumps no generation, so a replica with a warm cache keeps serving the session until the next generation change, and only a cold read refuses it: end those users' sessions with `DELETE /api/v1/sessions?username=<name>` or restart the replicas. The reaper removes these rows at expiry, and you can remove them at once with the same `DELETE`. The query matches local sessions of accounts that still have an `auth.users` row; a hard-deleted account has none. Returning to an earlier build is not supported, and an earlier build does not refuse these rows; if it happens regardless, run the query and end those sessions first (see `docs/user-manual/upgrading.md`, "Rollback").

## Emergency MFA disable (break-glass)

**When to use.** An operator has lost both their authenticator device *and*
every recovery code — or has been locked out by MFA enforcement (the IdP not
asserting `amr`, a sole admin who could not enroll). The Settings → MFA panel
is behind login, so the dashboard path is unreachable.

A different symptom with the same remedy: an enrolled account in a database an earlier build wrote (which this build does not support)
reads factor generation `0` and is refused `503`
`mfa_proof_unavailable`. See [Enrolled accounts at generation 0](#post-restore-verification)
for the detection query; `--mfa-reset <user>` below is the fix.

### The `--mfa-reset` CLI (audited)

`yuzu-server --mfa-reset <username>` clears the user's MFA enrolment and exits
**without starting the server**. It also ends the account's sessions, and it
writes audit rows (`mfa.reset.breakglass`, principal = the OS account that ran
it): an `attempted` intent row before it clears anything, and an outcome row that
commits in the same transaction as the clear.

**It needs the Postgres DSN and the keys directory.** This changed with the
Postgres migration and is the most common reason the command fails today:

```bash
sudo -u _yuzu yuzu-server \
  --config /etc/yuzu/yuzu-server.cfg \
  --postgres-dsn "$YUZU_POSTGRES_DSN" \
  --ca-dir /etc/yuzu/certs \
  --mfa-reset alice
# {"status":"ok","user":"alice","action":"mfa.reset.breakglass"}
```

- `--postgres-dsn` is **required** — without it the one-shot exits non-zero
  with "requires the Postgres auth store". The mandatory audit row is written
  through the SAME `--postgres-dsn` (ADR-0040: audit is Postgres-backed,
  schema `audit_store`) — there is no `<data-dir>/audit.db` write path
  anymore. Point `--postgres-dsn` at the real production database or the row
  lands somewhere nobody is looking (SOC 2 CC6.6), same risk as before, wrong
  flag.
- `--data-dir` is not needed. There is no legacy `audit.db` backfill gate any
  more (retired by the ADR-0009 hard cutover, 2026-09-04), so the one-shot also
  works on a database that has never seen a server boot. If a data directory
  is set (`--data-dir` or `YUZU_DATA_DIR`), it is still created and checked
  writable, and a failure there aborts the command.
- `--ca-dir` is required whenever the KEK is not in the platform default
  location, because the command builds the full auth stack (pool → key
  provider → codec → AuthDB) exactly as the server does.
- No TLS/HTTPS flags are needed; the command never serves.

**Authorisation — read the threat model.** `--mfa-reset` strips a second factor
with **no MFA, admin-password, or token check of its own**. The only enforced
control is OS-level access: anyone who can run a `yuzu-server` binary with the
DSN and the keys directory can downgrade **any** account, including the sole
admin. It does not verify it is running as the service account — that is an
operational expectation, not a code-enforced gate. Treat *DSN + keys-directory
access* as equivalent to MFA-reset authority over every account:

- Run on the server host as the service account (`_yuzu` / `yuzu` /
  `NT SERVICE\YuzuAgent`; see `docs/agent-privilege-model.md`).
- Keep the keys directory `0700` and its contents `0600`, service-account
  owned. Keep the DSN out of world-readable config and out of `ps` (prefer
  `YUZU_POSTGRES_DSN` in a `0600` environment file).
- Gate the invocation behind a narrow `sudoers` entry — ideally a dedicated
  break-glass group with a separate approver. The audit principal is the real
  OS identity (`getpwuid`/`GetUserNameA`, **not** the forgeable `$USER`), so a
  tight sudoers entry gives trustworthy attribution.

**Audit is mandatory and fail-closed.** The CLI first checks that the audit store opens (if it does not, it prints
`error: audit store unavailable; refusing to clear MFA without an audit record` and exits `1` without touching the account;
the server log adds a pointer to your documented break-glass SQL path), then writes the
`attempted` intent row (`MFA clear requested via --mfa-reset CLI (os_identity=<account>)`) BEFORE it clears any MFA. If
the audit store does not accept that row, the command prints `error: audit store did not accept the intent row; nothing
was changed` and exits `1` without touching the account; a second stderr line points at "Fallback: direct SQL" below, for the
case where an operator is locked out and the audit store cannot be restored. The whole point is to replace the unaudited SQL path. A
`{"status":"ok",…}` line with exit code 0 means both the intent row and the outcome row persisted.

**It clears the factor and ends the account's sessions in ONE transaction.** The factor clear, the deletion of the
account's recovery codes, the deletion of the account's durable sessions, the bump of the session write-generation
(so every replica drops its cached copy on its next refresh, and the account is signed out everywhere) and the
outcome audit row commit or roll back together (`MfaDisableOwner`, #6079 PR 2c). There is no `partial` outcome:
a failed session delete or a refused outcome row rolls the whole clear back and leaves the factor as it was.
The number of sessions deleted is
recorded as `sessions_ended=<n>` at the end of the outcome row's `detail`
(`... (os_identity=<account>, sessions_ended=<n>)`, `result=success`); `<n>` counts every durable
session row deleted for the account, rows that had already expired but were not yet
reaped included, so it is not a count of sessions that were still usable. The
command's stdout line is unchanged. Every failure exits `1`, says that nothing was changed and writes a
best-effort `result=error` outcome row (the intent row already records that a clear was requested):

| stderr | outcome row `detail` (each ends `(os_identity=<account>)`) | Meaning | Operator step |
|---|---|---|---|
| `error: session store unavailable; nothing was changed` | `MFA clear refused; session store did not open, nothing changed` | The session store did not open. | Restore the database and re-run; use the direct SQL fallback only when you cannot restore it. A second stderr line points at it. |
| `error: no active account '<user>'; nothing was changed` | `MFA clear refused; no active account, nothing changed` | The account was removed or deactivated after the existence check. | None for the factor: the account is gone or inactive (deactivation clears the factor). No fallback pointer is printed. |
| `error: audit store did not accept the outcome row; nothing was changed` | `MFA clear failed; audit store refused the outcome row, nothing changed` | The clear rolled back with its outcome row (that `error` row is best effort and may fail too). | Restore the audit store and re-run; use the direct SQL fallback only when you cannot. A second stderr line points at it. |
| `error: failed to clear MFA; nothing was changed (unless the connection was lost at commit): check the account's status and re-run` | `MFA clear failed; rolled back, re-run after checking status` | Lease, lock, statement or COMMIT failure. | Check `auth.users.mfa_enrolled_at` (null means it landed), then re-run only if still needed. A second stderr line points at the direct SQL fallback. |

Each refusal or owner failure above except the no-active-account one prints a second stderr line pointing at "Fallback: direct
SQL" (below), for an operator who is locked out and cannot restore the database in time. The last row is the one indeterminate case: a database connection lost exactly at COMMIT can leave the transaction
committed with its acknowledgement lost, and then the clear, the session delete and the `success` outcome row all
landed together. Check the account's `mfa_enrolled_at` (null means the clear landed) before re-running; if it landed,
the sessions are already ended. A re-run clears again idempotently and ends the account's sessions, and needs no admin
session (do it only if the account has not re-enrolled since, because a re-run also clears a newly enrolled factor).
Disabling MFA from Settings ends **every** session of the
account, the caller's included, and sends the browser to the landing page, in the same single transaction. If
that transaction fails the page answers `503` (`Retry-After: 5`) with a toast ("Could not confirm MFA was disabled; it
may not have been changed. Check its state.") and the message "Could not disable MFA. It may not have been changed; check
its state and try again. If you were signed out, sign in and check its state."; the audit row is `mfa.disabled` with
`result=error` and `disable failed`. Nothing was changed apart from the COMMIT-loss exception (a connection lost exactly
at COMMIT can leave the clear committed, with an `ok` row beside the `error` row; this replica then also drops its cached
sessions of the account). If the outcome row cannot be stored the whole clear rolls back and the response is `503` with
`Sec-Audit-Failed: true` and NO `error` row: only the lone `attempted` row remains. A factor
that changed between the step-up check and the clear is refused with `result=denied` and
`reason=factor_changed expected_gen=<n>`, clearing nothing. Cancelling an enrolment that was never
verified ends no session (`result=ok`, `no verified factor to clear`). Settings
writes the same two rows. The `attempted` intent row (`MFA clear requested via Settings`) is written first, outside the transaction, and fails
closed: if the audit store does not accept it, the response is `503` with `Sec-Audit-Failed: true` and `Retry-After: 5`, the
message "Audit store unavailable; MFA was not changed." is shown as a toast on both Settings pages (an error toast has a close button; on Security and
sign-in the message also appears in the Two-factor sign-in panel) and nothing is cleared. Retry once the audit store has recovered, or tell the operator that the audit store needs attention. This guarantee on the Settings route relies on the audit store having opened and on the audit writer being wired into the route; server boot requires both (it refuses to start when the audit store cannot open, and binds the writer at boot). The CLI checks the intent write's result directly. A failed audit write also increments
`yuzu_server_audit_emit_failed_total`, which the `YuzuAuditPersistFailures` alert (critical) fires on. Because the outcome row commits with the clear, an
`attempted` row with no outcome row means the clear did not commit and the factor is intact (apart from the COMMIT-loss case above). Neither path
ends API tokens: an administrator revokes a token with
`DELETE /api/v1/tokens/{token_id}` (the global administrator role may revoke any
token; the owner lists token ids with `GET /api/v1/tokens`).

**The one-shots bypass the binding refusal.** `--mfa-reset` and `--break-glass-arm` open their bootstrap
`AuthDB` without refusing on a missing or altered binding trigger, and `--mfa-reset` opens the `SessionStore`
(whose migrations the owner's session delete runs against) the same way. Each prints a loud `WARN` naming the bypass and the trigger state (`AuthDB:
recovery bypass of the MFA factor-generation trigger check (trigger state: <in force | missing, not ENABLE ALWAYS,
or altered | unreadable>); this one-shot process does not enforce factor binding`, and the `SessionStore:` twin for
the rebind guard), so they stay usable when the serving process refuses to start. While the factor trigger is
absent a clear made here does not change the factor generation, so the session delete in the same transaction is the only
barrier: a TOTP sign-in made under the old factor that completes after the delete would pass, because nothing then
distinguishes the old factor from the cleared one. Repair the trigger first when you can
([MFA binding enforcement failed](#mfa-binding-enforcement-failed)); otherwise repair it straight afterwards
and then end every session of every account you cleared in that window (step 3 of that section). A bypassed process reports the binding
as not enforced for its whole life; it is not an MFA bypass for login (login still requires the TOTP code).
Serving mode, and every other mode that opens the bootstrap store (for example `--generate-tokens`), still
refuses to start on a missing or altered trigger; only these two one-shots bypass.

**Re-running `--mfa-reset`.** Running it again is safe for sessions (the delete is idempotent), but it also
clears any factor the user has enrolled in the meantime. After a failed run that said nothing was changed, re-run it
once the cause is fixed; after the COMMIT-loss message, check `mfa_enrolled_at` first. Re-run it only before the user
enrols again; once they have, end the sessions with `DELETE /api/v1/sessions?username=<name>` instead.

**Ending the sessions by hand.** `DELETE /api/v1/sessions?username=<name>` needs
`UserManagement:Write`. Calling it on your own username is permitted (the audit row
is `session.revoke_all.self`). It asks for an MFA step-up only of a cookie session: a local
session needs a fresh proof only if its account has an enrolled factor, an OIDC session needs
the identity provider's `amr` proof, and a SAML session is refused; an API-token caller (an
administrator API token is the simplest way to run it) is not challenged. A sole administrator who has just
cleared their own factor cannot use their own session for this (the clear deleted it), so they need an API
token or another administrator. A
sole-administrator lockout where no administrator session or token is left is covered
by re-running `--mfa-reset` (before the user enrols again) or, if no `yuzu-server`
binary is available, by the single transaction under
[Fallback: direct SQL](#fallback-direct-sql). Treat `db_persisted: false` in the
response as a failed delete and call it again.

**Check that no session remains.** After ending the sessions, confirm that no live
row is left for the account:

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SELECT count(*) FROM session_store.sessions WHERE username = 'alice';"
```

The count must be 0. A session the user opens after the reset (a fresh sign-in) shows
as a new row, so run the check straight after the delete. The delete bumps the session
write-generation, and each replica polls that counter about once a second
(`kSessionGenRefreshMs`, 1000 ms) and drops its cached sessions when it
changes (a lower value after a restore or failover included), so the account is
signed out on every replica within about a second. If a replica's poll is
failing, it trusts its cache for at most 30 seconds from its last successful
poll (`kSessionGenStaleServeBoundMs`) and then falls back to the store, which no
longer holds the row. After a restore or a failover to a lagging standby a lower
counter is also detected at the next poll; only a counter exactly equal to a
replica's cached value goes undetected. The poll must read the primary: a
reader answered by nodes holding different counters clears the cache on every
flip, at most once per replica per second; see
[Sessions are durable](#sessions-are-durable).

**There is no partial result.** The clear and the session delete are one transaction, so neither `mfa.disabled`
nor `mfa.reset.breakglass` has a `partial` outcome and a failed session delete cannot leave the factor cleared with
sessions live. A failed Settings clear does not increment
`yuzu_auth_session_store_degrade_total{op="invalidate_user"}` any more (the disable no longer calls the session
store's own delete); a database fault surfaces as the `503` / `error` row described above and, where the audit
store is affected too, in `yuzu_server_audit_emit_failed_total`.

**Finding a clear whose outcome is unknown.** Every clear writes an `attempted` intent row first. The outcome row commits
with the clear, so an `attempted` row with no outcome row means the clear did not commit and the factor is intact (the
request was refused or failed, the transaction rolled back, or the process died first), except in one case: a database
connection lost exactly at COMMIT. This query lists, per action and account, the `attempted` rows that
outnumber the outcome rows over the last seven days, leaving out the last minute, where a request may simply be in
flight. A `blocked:` row (the Settings self-target guard) is written with no `attempted` row, so it is not counted as an
outcome:

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SELECT action, target_id,
          count(*) FILTER (WHERE result = 'attempted') AS attempted,
          count(*) FILTER (WHERE result <> 'attempted' AND detail NOT LIKE 'blocked:%') AS outcome,
          to_timestamp(max(timestamp)) AT TIME ZONE 'UTC' AS last_at_utc
     FROM audit_store.audit_events
    WHERE action IN ('mfa.disabled', 'mfa.reset.breakglass')
      AND timestamp >= extract(epoch FROM now() - interval '7 days')
      AND timestamp <  extract(epoch FROM now() - interval '1 minute')
    GROUP BY action, target_id
   HAVING count(*) FILTER (WHERE result = 'attempted')
        > count(*) FILTER (WHERE result <> 'attempted' AND detail NOT LIKE 'blocked:%')
    ORDER BY max(timestamp) DESC;"
```

A listed account is almost always one whose clear did not happen: read its rows in `id` order (`timestamp` is whole seconds)
and check `auth.users.mfa_enrolled_at` (null means the factor is cleared; only the COMMIT-loss case can leave it cleared
here, and then the sessions were ended in the same transaction). The comparison is by count, so an old row from before the
window can offset a lost one; it also lists a pair whose `attempted` row falls inside the window and whose outcome row falls
just after it. Read an `attempted` row with no outcome row as "requested, did not commit", not as proof that the factor was
cleared. That query does **not** list a pair whose outcome row is `error`, because an `error` row counts as an outcome there;
the next query does.

**Finding a clear that ended `error`.** A `result=error` outcome row means the clear failed and rolled back, so nothing was
changed (the Settings row's detail is `disable failed`; the CLI's are listed above). The one case where the factor may still be
cleared is a database connection lost exactly at COMMIT, where an `error` row can sit beside a committed `ok` (Settings)
or `success` (CLI) row. This query lists the last seven days of `error` rows, for either action, leaving out the `blocked:`
self-target refusals (which are `error` rows for a request that changed nothing) and never matching the `attempted` intent rows:

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SELECT to_timestamp(timestamp) AT TIME ZONE 'UTC' AS at_utc, principal, action, result, target_id, detail
     FROM audit_store.audit_events
    WHERE action IN ('mfa.disabled', 'mfa.reset.breakglass')
      AND result = 'error'
      AND detail NOT LIKE 'blocked:%'
      AND timestamp >= extract(epoch FROM now() - interval '7 days')
    ORDER BY timestamp DESC;"
```

For each listed account check `auth.users.mfa_enrolled_at`. If it is not NULL the factor is intact and nothing more is needed;
re-run the clear only if it is still wanted. If it is NULL, either the clear was completed by a later attempt or the COMMIT-loss
case applies. The sessions were ended inside the clear's own transaction, so a session row created AFTER the clear is a
legitimate sign-in and needs no action; only a session row OLDER than the `success` / `ok` row (or, with no such row, older
than the clear) indicates a fault, and you end it with `DELETE /api/v1/sessions?username=<name>`. To
compare, list the rows' creation times (`SELECT to_timestamp(created_at_ms / 1000.0) AT TIME ZONE 'UTC' AS created_utc FROM
session_store.sessions WHERE username = '<name>';`) and read them against the outcome row's time. A SIEM rule can use the same
predicate. Two other real causes of an `error` row beside a NULL `mfa_enrolled_at` are a concurrent deactivation of the account
(the deactivation clears the factor itself, so the clear found no active account or lost the row) and a concurrent
`--mfa-reset` of the same account that cleared it first; neither is a fault, and neither needs a re-run.

**Detective control.** Because the CLI exits without serving, it emits no
Prometheus metric — the audit row is the only signal. Alert on
`mfa.reset.breakglass` in `audit_events`; an unexpected one is an
authentication-downgrade event and should page on-call. A `result=error` row for either action is a clear that failed and
rolled back (nothing was changed, apart from the COMMIT-loss case above); if `YuzuAuditPersistFailures` fired in the same minutes,
the outcome row, and with it the whole clear, may have been refused, so check the account.

Rows written by 0.15.x builds can carry `result=partial` and `sessions_ended=failed` (those builds cleared the factor and
ended the sessions in two commits), so keep those values in any query or rule over retained history; this build never writes
them.

Every clear writes two rows, the `attempted` intent row and then the outcome row, so a SIEM rule that counts these
actions once per clear counts twice, and a rule written as `result <> 'success'` (or `result != 'ok'`) matches every
intent row and every `blocked:` row. Exclude `result = 'attempted'` and `detail LIKE 'blocked:%'` from rules that look for
failures, and key failure rules on `result = 'error'` as in the query above. Order the two rows by the audit
`id` (`timestamp` is whole seconds).

It is safe to run while the server is up: the one-shot opens its own pool and
does not talk to the running process.

### Fallback: direct SQL

Use it in three cases: no `yuzu-server` binary is available on the host;
`--mfa-reset` fails with `kek_orphaned` because the stored secret's header names a
key version that is not registered and that header is corrupt (see
[Stored secret names an unregistered KEK version](#stored-secret-names-an-unregistered-kek-version),
where a restore of the paired backup comes first when the version once existed); or
`--mfa-reset` refuses because the audit store does not open or does not accept the intent row
(`error: audit store unavailable; refusing to clear MFA without an audit record`, or
`error: audit store did not accept the intent row; nothing was changed`), because it does not accept the outcome row
(`error: audit store did not accept the outcome row; nothing was changed`), or because the session store did not open
(`error: session store unavailable; nothing was changed`), while an
operator is locked out and that store cannot be restored in the time available.
**Last resort. It writes no audit row.** In the third case restore the audit store or the session store first
and re-run `--mfa-reset`, which is the audited path; use this SQL only when you cannot restore first,
because it removes exactly the audit guarantee the CLI's refusal exists to keep. The CLI prints a second stderr line
pointing here after each of those refusals.

Because the database leaves no record of this path, the change-management record that
follows it is the only evidence. It must state: who ran it (the OS account and the named
person), when (date, time and time zone), why (the lockout and why neither `--mfa-reset` nor
an audit-store restore was possible), the ticket reference, the account that was changed,
the full SQL transcript (the `psql` session output, including the `COMMIT`), and who approved
running it. The approver must be a different person from the one who ran the SQL. Approval comes before execution; where it
could only be given afterwards, record it as a retroactive exception. Record the post-change verification too: the
account's `mfa_enrolled_at` is NULL and the "Check that no session remains" query returns 0. The transcript is
self-reported, so corroborate it with Postgres statement logging (or pgaudit) where it is enabled. Where the audit store
later recovers, insert the reconciling audit row described below and add a note to that ticket saying that the
row was written by hand.

```bash
psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" <<'SQL'
BEGIN;
UPDATE auth.users
   SET mfa_totp_secret  = NULL,
       mfa_enrolled_at  = NULL,
       mfa_disabled_at  = now(),
       mfa_last_counter = 0,
       updated_at       = now()
 WHERE username = 'alice';
DELETE FROM auth.mfa_recovery_codes WHERE username = 'alice';
DELETE FROM session_store.sessions WHERE username = 'alice';
INSERT INTO session_store.session_meta (key, value) VALUES ('write_generation', '1')
ON CONFLICT (key) DO UPDATE SET value = (session_store.session_meta.value::bigint + 1)::text;
COMMIT;
SQL
```

These run in ONE transaction on purpose, as the server's own clear does (`MfaDisableOwner`, which also inserts the audit
row in that transaction): an interruption cannot leave the factor
cleared with the sessions live, or the secret cleared with the old recovery codes
still valid. `ON_ERROR_STOP` makes `psql` stop and exit non-zero if a statement
fails, so a failed statement cannot turn the `COMMIT` into a silent rollback with
exit status 0. A session made under the old factor may hold an MFA proof from it,
which is why the session delete is part of the same transaction.

The generation bump is required for the same reason as in
[Sessions are durable](#sessions-are-durable). API tokens are not touched. Run the
"Check that no session remains" query above afterwards.

Clearing the secret needs no KEK (you are writing NULL, not reading
ciphertext), so this works even when the KEK is unavailable.

**Record the clear afterwards.** The statements above write no audit row. Once the audit store accepts writes
(at once, when only the binary was missing), insert one by hand so the clear is in the trail and a reconciliation
of `mfa.reset.breakglass` rows against `mfa.enroll.verified` rows per operator finds it. Use the real account you ran
the SQL as, the change ticket in `detail`, and the INSTANT OF THE CLEAR for `timestamp` (epoch seconds: note
`date -u +%s` when you run the SQL, or take it from the ticket), not `now()` at the time of the insert. The
reconciliation query below lists a reset with no enrolment at or after its `timestamp`, so a row stamped
later than a re-enrolment would report a false "no enrolment since":

```bash
CLEAR_EPOCH=<epoch seconds of the clear>
psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" -c \
  "INSERT INTO audit_store.audit_events
     (timestamp, principal, principal_role, action, target_type, target_id, detail, result)
   VALUES ($CLEAR_EPOCH, '<the OS or database account you ran as>', 'break-glass',
           'mfa.reset.breakglass', 'User', 'alice', 'manual-sql ticket=<id>', 'success');"
```

The `audit_events` table has no `updated_at` column, so there is nothing further to set. The other columns take their
defaults, including `ttl_expires_at = 0`, which keeps the row outside the retention pass that reaps rows with a
positive expiry: **unlike the rows `--mfa-reset` writes (which get the configured `--audit-retention-days`), a hand-written row never expires.** Delete it
yourself when your retention policy says to, or set `ttl_expires_at` to an epoch-seconds expiry in the same `INSERT`. A hand-written row is distinguishable from the CLI's by its
`detail` (`manual-sql ticket=...` instead of `MFA enrollment cleared via --mfa-reset CLI ...`). It is also self-asserted free text
(`principal` is whatever you typed) and inserting it by hand does not increment the audit counters, so the change ticket, not this row, is the real evidence
of the clear.

**Reconciliation query.** This lists every operator with a reset (`success`) and no enrolment since. Expect
entries under `--mfa-enforcement=optional`; under `required` (or `admin-only` for an administrator) the list should empty
as people sign in. A reset that ended `error` is not listed because it rolled back and changed nothing (see the COMMIT-loss
case above): find those with "Finding a clear that ended `error`" above.

```sql
SELECT r.target_id AS operator, to_timestamp(max(r.timestamp)) AT TIME ZONE 'UTC' AS last_reset_utc
  FROM audit_store.audit_events r
 WHERE r.action = 'mfa.reset.breakglass' AND r.result = 'success'
   AND NOT EXISTS (SELECT 1 FROM audit_store.audit_events e
                    WHERE e.action = 'mfa.enroll.verified' AND e.result = 'ok'
                      AND e.target_id = r.target_id AND e.timestamp >= r.timestamp)
 GROUP BY r.target_id ORDER BY max(r.timestamp) DESC;
```

**After a restore the rows and the enrolments disagree.** A restore of the `auth` schema rolls enrolments back to the dump while the
`audit_store` rows for resets made after the dump remain, so the reconciliation query lists those operators as "reset, not
enrolled since" although their factor has returned. Read its output against the restore date before acting on it.

### Stored secret names an unregistered KEK version

A stored secret blob carries its key-encryption-key (KEK) version in its header: a
one-byte format marker, then the version as a four-byte big-endian number. If that
version is not registered in the `secrets.kek_meta` table, the secret cannot be
read, and the usual recovery is closed:

- The step-up gated routes answer `503` for that account, as for any unreadable
  secret. While the secret stays unreadable the account's password sign-in also
  answers `503` (measured for a truncated blob; expected for any unreadable
  secret), so the user cannot sign in at all until it is recovered.
- `yuzu-server --mfa-reset <username>` fails with exit status 1 and
  `SecretCodec::init() failed for the auth store bootstrap` naming `kek_orphaned`,
  because the secrets seam refuses to initialise while any stored blob names an
  unregistered key version. It never gets as far as clearing the account.
- A server restart refuses to start for the same reason. A server that is already
  running keeps serving until it is restarted, so fix this before any restart.

**The boot check covers every secret column, not only TOTP.** It scans each
registered secret column for blob headers that name a version absent from
`kek_meta`: `auth.users.mfa_totp_secret`, `auth.device_cookie_keys.secret`
(the known-device cookie key; if it alone is the orphan, delete its row), `webhook_store.webhooks.secret`,
`plugin_config_store.secrets.sealed_value`,
`offload_target_store.offload_targets.auth_credential`,
`runtime_config_store.runtime_config_secrets.sealed_value`,
`outbound_connection_store.connection.credential` and
`outbound_connection_store.connection.next_credential`
(`scan_orphaned_versions` in `pg/secret_codec.cpp`, run for every registered
column). The refusal line names the version number or numbers (`v<N>`), not the
table or the account. Each store has its own codec and its own scan, and the
refusal line names the store (for example `webhook_store SecretCodec::init()
failed`; the auth store's own line carries no store name). Apart from the
known-device cookie key's row, which can simply be deleted, the SQL in this
runbook clears MFA enrolment only: clearing an account's TOTP secret therefore
fixes an orphan only if that orphan lives in `auth.users`, and an orphan in any
other store is recovered by restoring the paired `kek_meta` and keys backup, not
by SQL here (the server otherwise keeps refusing with the same line).

**Identify the affected accounts first (read-only).** The query below reads the
same four header bytes the boot check reads and lists the accounts whose TOTP blob
names a version that is not in `kek_meta`. It changes nothing.

```sql
SELECT username, blob_kek_version
  FROM (SELECT username,
               ('x' || encode(substring(mfa_totp_secret from 2 for 4), 'hex'))
                 ::bit(32)::bigint AS blob_kek_version
          FROM auth.users
         WHERE mfa_totp_secret IS NOT NULL
           AND length(mfa_totp_secret) >= 5) AS blobs
 WHERE blob_kek_version NOT IN (SELECT kek_version FROM secrets.kek_meta)
 ORDER BY username;

-- For comparison: the registered versions (retired ones count as registered).
SELECT kek_version, created_at, retired_at FROM secrets.kek_meta ORDER BY kek_version;
```

The `length(...) >= 5` filter mirrors the boot check, which skips a blob too short to
have a four-byte version. A zero-row result for `auth.users` while the server still
refuses to start means the orphan is in one of the other columns. To check one,
repeat the first query with that table and column, for example
`webhook_store.webhooks` and `secret`.

**Choose the remedy by the version number the log names.** Versions are small
integers: the first is `1` and each KEK rotation adds one.

- **The version legitimately existed** (a small number that a real rotation could
  have produced, for example one missing from the middle of the `kek_meta` list or
  one above its highest entry): a registration row was deleted, or the database was restored against a
  mismatched `kek_meta`. This is the first-choice case, and the server's own
  message prescribes the fix: restore `kek_meta` **and** the keys directory from the
  paired backup (see [Backup, the KEK pairing rule](#backup--the-kek-pairing-rule)
  and [KEK permanently lost](#kek-permanently-lost)). It recovers every affected
  account and every other store at once without discarding enrolments, and it is the
  remedy for an orphan outside `auth.users`, where this runbook offers no clearing
  statement. Do not clear secrets that a correct restore would have kept.
- **The blob header is corrupt** (a version number that cannot be real, such as
  `2880154539`, which is what a damaged or garbage blob header decodes to): the
  secret is not recoverable by any backup of the keys. The
  [direct SQL fallback](#fallback-direct-sql) is the remedy, because writing NULL
  needs no key. Run it only for the accounts the identification query listed with
  such a version, not for accounts whose blob is intact. Keep the existing warnings:
  it writes no audit row, so record it by hand. The account can re-enrol afterwards.

If the identification query lists more than one account, or the missing version is
one in use by many blobs, the cause is probably a `kek_meta` and keys-directory pair
that no longer match, which points to the restore rather than to clearing accounts
one by one.

## The known-device cookie key

`auth.device_cookie_keys` holds one row: the key that signs the known-device sign-in cookie, stored
as a `SecretCodec` envelope. Losing it costs no account anything: browsers lose their extra sign-in
capacity during a login flood until their next completed sign-in. What the cookie does is in
[Authentication](../user-manual/authentication.md#known-device-sign-ins-during-a-login-flood).

**Signal.** `yuzu_auth_device_key_ready` is `0` on a replica (alert `YuzuAuthDeviceKeyNotReady`) and
its log says `known-device cookie key could not be loaded`, with the reason. The key is read only at
process start.

- **The store was unavailable at start:** restart the replica once the store is healthy.
- **The row cannot be read** (damaged, or under a retired KEK version): a restart does
  **not** heal it, because the server never overwrites a stored row. Delete it
  (`DELETE FROM auth.device_cookie_keys;`), then restart **every** replica; the first one up creates
  a new key (logged `known-device cookie key created`).
- **A KEK rotate or rewrap fails on `auth.device_cookie_keys`:** delete the row, run the rewrap
  again (`POST /api/v1/secrets/kek/rewrap`), then restart **every** replica.
- **Revoking all cookies** is the same delete and restart. A database backup taken before the delete
  still holds the old row: after restoring one, repeat the delete and the restarts.

## Break-glass arm (IdP outage under `--auth-mode=sso-only`)

Under `--auth-mode=sso-only` only an SSO provider (OIDC or SAML) mints a session. If the IdP is down, the
`--break-glass-user` account is the way back in — but it is exempt **only while
armed**, and arming is an out-of-band host CLI operation so it works when the
IdP does not.

```bash
sudo -u _yuzu yuzu-server \
  --config /etc/yuzu/yuzu-server.cfg \
  --postgres-dsn "$YUZU_POSTGRES_DSN" \
  --ca-dir /etc/yuzu/certs \
  --break-glass-user alice \
  --break-glass-arm
# → arms the named --break-glass-user for --break-glass-window-secs
#   (default 24h, auto-expiring), prints {"status":"ok",…,"armed_until":"…"}
#   and EXITS without serving.
```

`--break-glass-arm` **requires** `--break-glass-user` (or the
`YUZU_BREAK_GLASS_USER` env var) to name the account. It is a CLI/env option
only — it does not come from `yuzu-server.cfg`, so the one-shot must repeat
whatever the running service passes in its unit file. Omit it and the command
exits non-zero with `error: --break-glass-arm requires --break-glass-user`,
arming nothing.

**Where to sign in from during a login flood.** Use a reserved source (`--auth-reserved-source-cidr`, default loopback): on the server host use `localhost`, or tunnel to it with `ssh -L 8443:127.0.0.1:8443 <server>`. The server runtime image has no HTTP client, and a published container port does not arrive as loopback, so for a container or Kubernetes install the management range has to be in the list beforehand (it is read at start), and it works only where that range is distinguishable from ordinary traffic. A proxy on the same host that is not declared makes every client loopback, which removes the reservation. `kubectl port-forward`, or a debug container sharing the server's network namespace, normally arrives as loopback. A reserved source tries 2 extra hash slots first, so it is refused for lack of a slot only when both are busy and no break-glass lane slot is free for its key. See [Authentication, Reserved sources](../user-manual/authentication.md#reserved-sources-break-glass-during-a-login-flood) for the limits.

**After the break-glass login: revoke its sessions.** The arm window authorises the sign-in. The password step and the MFA step both check it (the arm being removed or the window ending between them, within the pending-token life of 120 seconds by default, ends the login with the generic `401`). A session that was already minted inside the window lives its full 8 hours and is NOT revoked when the window ends, and an API token minted from that session stays valid until its own expiry or revocation (token use does not check the arm state). So, after the incident, end the break-glass user's sessions AND revoke its API tokens. Before leaving the break-glass session, call `DELETE /api/v1/sessions/me` (with the session cookie the request needs a same-site `Origin` header) and read its answer: it ends every session of the user and revokes every API token it owns, and `db_persisted` and `api_tokens_db_persisted` must both be `true`. The answer is `200` even when a write did not persist. The Settings button **Sign out everywhere** makes the same call but sends the browser to the sign-in page whatever the answer was, so after using it read the `session.revoke_all.self` audit row instead: `result=success` means both writes persisted, and `result=partial` means one did not (`db_error=true` or `api_tokens_db_error=true` in its detail), so repeat the call (your cookie was cleared, so this needs a new break-glass sign-in, and a new `--break-glass-arm` if the window has ended), or, as an administrator, end the sessions (`db_error=true`) or revoke the tokens (`api_tokens_db_error=true`) as below. If there is no such row at all, the audit write failed (the API answer then carries `audit_emitted=false`): repeat with `DELETE /api/v1/sessions/me` and read its answer. `POST /logout` ends only the current session and leaves API tokens valid. An administrator with `UserManagement:Write` and a fresh MFA proof can run `DELETE /api/v1/sessions?username=<break-glass user>`, which also leaves API tokens valid. To revoke them as an administrator, open Access, Tokens and principals (`/access/tokens`, from a signed-in browser session): an administrator sees every owner's tokens there. Use **Revoke** on each token owned by the break-glass user, then check that it is no longer listed under Active (it is listed as Revoked under All). A revoke needs `ApiToken:Delete`, an effective administrator (or a just-in-time elevation) and a fresh MFA proof. `DELETE /api/v1/tokens/{token_id}` takes the token's id as that page shows it, not its name (the `api_token.create` audit row records the name), and it answers `404 token not found` for an id that does not exist or that you may not revoke; revoking a token that is already revoked answers `200`, so, for an administrator, a `404` means the id is wrong, not that the token is already revoked. There is no host-side command that ends sessions only. Do NOT use `--mfa-reset` for this: it also clears the account's MFA, and the next `--auth-mode=sso-only` start then refuses to boot.

**Arm-state lag and read failures.** Triage order: (1) `result="read_failed"` above zero means an auth store problem (slow, unreachable, or no store); (2) `result="refresh_busy"` rising while reads succeed means any `sso-only` sign-in traffic or a slow store, so retry after 1 to 2 seconds; (3) refusals that persist beyond a few seconds mean the auth store is hung, which the read's own timeouts do not always end (see auth-architecture.md, "Uniform arm-state read" (3), UP-4: macOS and a backend that answers at the TCP level but never replies are not time-bounded). The gate that decides whether the break-glass user is armed reads the database about once per second, one read at a time (a request that checked the cache just before it was refreshed can occasionally cause one extra read), and fails closed. There is no disarm command: the window ends by itself at its authored end, which the server enforces locally on its monotonic clock. A change before that end (a later `--break-glass-arm`, which writes a new window end; the automatic un-arm when the arming audit row cannot be written; a deactivated account) stops being honoured within about 2 seconds when the database answers inside its caps (a read of at most 1 second plus the 1 second cache), and within 4.5 seconds otherwise: the server stops honouring an "armed" answer once 4.5 seconds have passed, on its monotonic clock, since the start of the read that produced it. That clock does not advance while the host or virtual machine is suspended, and the local end of the window and the life of the cache are measured on it too: after a resume, the password step and the first MFA check can still be answered "armed" from a cache entry that is up to one second old on that clock, even though the authored end has passed. When the second MFA check can read the database, the database's answer decides, on its own clock, with one exception: an "armed" answer is still refused, as a disarm, when this server has recorded a "not armed" read after that check's own read started; a suspend after it has answered and before the session is created is not seen. When that read fails, the login is admitted only if the wall clock also shows at most 4.5 seconds since the read behind the first check started (a wall clock that moved backwards changes nothing, and wall time is never used to admit). That check sees a suspend only if the wall clock moves forward across it, as it does for a host suspend; a virtual machine that its hypervisor pauses may stop the wall clock together with the monotonic clock until time is synchronised again, and then neither clock can see the pause. The 4.5 seconds bound the DECISION to admit; creating the session follows that decision and takes its own bounded database writes, which the figure does not include. If `yuzu_auth_break_glass_arm_gate_total{result="read_failed"}` rises (the server also logs `break-glass arm-state read failed`, about once per failure episode and then at most once every 10 seconds while the reads keep failing; during a flapping database it can repeat, and a burst of two lines can occur on the first failure, which is benign, so the counter, not the log, shows the volume), the auth store is slow or unreachable and a break-glass login is refused at the password step until a read succeeds; `result="refresh_busy"` counts answers given while a refresh was in flight and the cache was older than 1 second (any `--auth-mode=sso-only` sign-in traffic, whatever name it submits, or a database answering slowly: every such sign-in request now shares the one arm-state read, so a refusal of a break-glass sign-in as `refresh_busy` needs no knowledge of the name; the same refusal applies to the self-service password change, which answers `403 sso_only_local_disabled`; retry after 1 to 2 seconds), and `result="stale_read"` counts "armed" reads that started more than 4.5 seconds earlier. While any of the three is rising, break-glass logins are being refused, and the cause to fix is the auth store's latency or reachability. None of the three is recorded as "not armed". `yuzu_auth_break_glass_pending_refused_total{reason,stage}` counts logins refused at the MFA step: `reason="disarmed"` (the arm was removed, or this server read it as not armed during the login), `"window_ended"`, or `"transient"` (the arm state could not be read); `stage="pre_verify"` (nothing was verified or spent, and for `transient` the pending token stays usable, so retry) or `"pre_mint"` (after the code was verified). `yuzu_auth_break_glass_pending_transient_admitted_total` counts logins completed while the arm state could not be re-read, inside the bound taken from the read made before verification. The second check at the MFA step reads the arm state itself (it does not wait for another request's read). A `transient` refusal at `pre_mint` needs that read to fail, or to take longer than 4.5 seconds, and either more than 4.5 seconds to have passed since the first check's read started (a slow or failing step in between: the auth store, the recovery-code hash scan, the audit write or the event emission) or this server to have seen a different arm window during the login (a "not armed" read seen in that time is counted as `disarmed`, not `transient`), or the wall clock to have moved forward by more than 4.5 seconds since that read started (a host suspend or a forward clock step). No shipped alert rule covers these series or the login concurrency caps.

**Recovery codes at a break-glass login.** Prefer the TOTP code. A recovery code is consumed as soon as it is checked, so ANY refusal after that (`stage="pre_mint"`: `disarmed`, `window_ended` or `transient`), and a session that cannot then be created because the auth store fails, leaves the code spent behind the same `401` as a wrong code. Each `mfa.recovery_code.used` audit row is one spent code: it is written, best effort, right after the code is consumed, so it also counts a code spent when the server restarted or the connection dropped before any answer reached you (a server killed before even that row was written, or an audit write that failed, spends a code with no row, so when in doubt strike it). After ANY answer other than a success at the code step, a `401` or a dropped connection included, strike that code off and never resubmit it; after a refusal that follows a TOTP code, wait for the next code, because a TOTP code is single-use too. A spent code that is resubmitted counts as a wrong code, and `--auth-lockout-threshold` of them (5 when `0`) lock the second factor (`--break-glass-arm` clears that lock). While `yuzu_auth_break_glass_arm_gate_total` is rising or the Postgres alerts are firing, do not try another recovery code: wait until the auth store answers normally, or use TOTP. For a `window_ended` or `disarmed` refusal, re-arm first. The account has 10 recovery codes; keep them with this runbook, and regenerate them after the incident (Settings, Two-factor sign-in, Regenerate recovery codes). A `disarmed` refusal can also happen while the account is armed: when another break-glass sign-in read the account as not armed just before a `--break-glass-arm` took effect, this server keeps that read, and a sign-in whose own check started before that read was recorded is refused. Re-arming again is harmless, but what clears this case is time: after `--break-glass-arm`, wait at least 5 seconds (longer than the 4.5-second bound on an arm-state answer) before signing in, do not run two break-glass sign-ins at once, and sign in with TOTP rather than a recovery code. Before each retry, count the codes spent: each `mfa.recovery_code.used` row is one, but a spent code can leave no row (see above), so the rows give the fewest codes spent, not the most.

Break-glass password attempts are bounded without a lockout: they keep no lockout counter, so they take no lockout reservation; each attempt takes a non-blocking slot in the break-glass lane (one per client key: the TCP peer address, IPv6 on its /64, or the `X-Forwarded-For` client behind a proxy declared with `--auth-trusted-proxy-cidr`; so everyone behind an undeclared proxy shares one; so a second request from the same address is refused at once with the generic `401`, the same answer as a wrong password; `yuzu_auth_pbkdf2_budget_rejected_total{route="login",class="break_glass"}` with `reason` `per_source` or `class_full`). The lane is `min(4, cap/4)` slots: 4 from a pool of 64, 2 on pools of 16-47, and ONE on pools of 10-15, where a single address that keeps an attempt in flight makes the operator's own attempt be refused with that same generic `401` until it stops (a refused attempt is indistinguishable from a wrong password; read the metric above); retry, nothing is locked. A change to the arm state made with `--break-glass-arm` is honoured within about 2 seconds, and within 4.5 seconds at most (see "Arm-state lag and read failures" above). The lane is per server process (N replicas allow N times as many concurrent attempts). The break-glass exemption is from the **password lockout only**: wrong TOTP or recovery codes still
spend the per-account second-factor failure budget, so a break-glass login can be refused with the
uniform `401` while that account's second factor is locked. Arming resets that lock in the same
statement (the audit row says so), which is the host-side remedy; see
[Second-factor (MFA) lock, `429` and `503` on sign-in](#second-factor-mfa-lock-429-and-503-on-sign-in).

Arming is fail-closed on audit: the audit store is checked reachable and
migrated *before* the mutate, and if the row fails to persist afterwards the
arm is rolled back (the account ends up NOT armed). If the rollback also fails,
the command exits non-zero and says so on stderr: the account may still be
armed, with no audit row. That makes the `--postgres-dsn` note above
load-bearing here too — point it at the real production database, or you
will arm the glass and record it somewhere nobody is looking.

Same flag requirements and the same threat model as `--mfa-reset` above. The
arm is audited at `kCritical` as `auth.breakglass.armed`, attributed to the OS
identity; the subsequent login is audited as `auth.breakglass.login` and
increments `yuzu_auth_break_glass_login_total`. The window auto-expires — you
do not need to disarm.

The break-glass account **must** have MFA enrolled: boot fails closed if it
does not, and an un-enrolled break-glass account is hard-denied at login
(enrolment is never offered on that path, since that would defeat the second
factor).

**Do not disable MFA on the armed break-glass account** (Settings → Two-factor sign-in → Disable, or `--mfa-reset`)
**while the IdP is unavailable.** The Settings disable signs the actor out, and under `--auth-mode=sso-only` the account
can then no longer sign in until its factor is enrolled again, which needs a restart with `--auth-mode=standard` (below),
a step you want to avoid during an IdP outage. A restart under `sso-only` also refuses to boot
until the account is enrolled.

To enrol the break-glass account, restart the server with `--auth-mode=standard`
and sign in as that account. This re-enables local-password login for every local
account, so keep the window short: on bare metal consider `--web-address
127.0.0.1`; in a container, restrict the published port instead (the image binds
0.0.0.0). The break-glass lockout exemption does not apply in standard mode, so
failed password attempts can lock the account for `--auth-lockout-window-secs`.
Only with the listener restricted as above, consider `--auth-lockout-threshold=0`
for the window (it disables throttling for every local account); otherwise an SSO
admin, if the IdP is up, can clear a lock with `POST /api/v1/users/{name}/unlock`.
Under
`--mfa-enforcement=required` the sign-in itself enrols MFA; otherwise enrol at
Settings → Security and sign-in → Two-factor sign-in, which needs the admin role. For a
non-admin break-glass account, also pass `--mfa-enforcement=required` for that
restart, and note that it applies to every user for the window: un-enrolled local
users are enrolled at login, and SSO users whose IdP sends no `amr` cannot pass
step-up. Then restore `--auth-mode=sso-only` and your usual `--mfa-enforcement`.
If the arm has lapsed by then and you still need break-glass access (the IdP is
still down), re-run `--break-glass-arm`; do not re-arm for a planned rotation.
The mode switch itself writes no audit row, so record the window in a change
ticket; the evidence is the startup WARN that `--break-glass-user` is ignored under
standard mode, the missing sso-only boot banner, the
`auth.login` and `mfa.enroll.verified` rows inside the window, and the banner
returning on the final restart.

To rotate the break-glass TOTP, clear it first with `--mfa-reset <user>` (an
enrolled account gets a challenge at sign-in, not enrolment, and cannot re-enrol
from Settings), then follow the enrolment sequence above. Do not restart under
sso-only between the reset and the re-enrolment: boot refuses until the account
is enrolled again.

## Locked out by MFA enforcement misconfiguration

`--mfa-enforcement=required` (or `admin-only`) with no enrolled accounts locks
everyone out. Enforcement is read from configuration at startup, not from the
database, so the fix is a restart with the flag relaxed — no data surgery:

```bash
# 1. Relax enforcement and restart. The auth schema is untouched.
sudo systemctl edit yuzu-server     # --mfa-enforcement=optional
sudo systemctl restart yuzu-server

# 2. Log in with password alone, enroll via Settings → Security and
#    sign-in → Two-factor sign-in, and SAVE the recovery codes.

# 3. Restore enforcement and restart.
```

To enrol a non-admin approver deliberately (rather than recover from a lockout), see the next section.

**Security note for this procedure.** While the flag is relaxed, every account that has no enrolled second
factor, administrators included, signs in with its password alone, and an attacker holding such a password
can enrol their own authenticator. Do it for the shortest possible window, from a restricted network, with
the security owner's approval and a ticket recording the start and end time (no audit row covers the
window), enrol the affected administrators first, and afterwards review the `auth.login` and
`mfa.enroll.verified` rows from the window for accounts you did not expect. Enforcement is read per replica
at startup, so restart every replica.

If new enrolments are being refused under `--mfa-enforcement=required` and the cause is the host's
random-number generator (not a misconfiguration), do **not** start here: see
[MFA enrolment refused: random-number failure](#mfa-enrolment-refused-random-number-failure-503), because
relaxing the flag does not help when the fault is host-wide.

## MFA enrolment refused: random-number failure (503)

The server draws random values for MFA secrets, recovery codes and their salts, and for session and
sign-in tokens. When the host's random source fails you will see one of two shapes.

**Shape 1: the MFA secret or recovery-code draws fail (audited, counted).** MFA enrolment (sign-in under
`--mfa-enforcement`, or Settings → Security and sign-in → Two-factor sign-in) or **Regenerate recovery
codes** is refused. The operator sees "Authentication store is temporarily unavailable — retry shortly"
(a `503` at sign-in), but the database is fine:

- `/readyz` is green, and `yuzu_auth_secret_unavailable_total` and `yuzu_auth_read_degrade_total` are flat;
- `yuzu_secure_random_failure_total{site="mfa_enroll"}` (the TOTP secret) or `{site="mfa_recovery"}`
  (a recovery code or its salt) is rising;
- the audit row (`mfa.enroll.required` at sign-in enrolment, `mfa.enroll.initiated` or `mfa.enroll.failed`
  in Settings, `mfa.enroll.failed` at the sign-in confirm step, or `mfa.recovery_codes.generated`) has a
  `detail` starting `csprng_unavailable: `. Only the sign-in confirm step also emits the
  `mfa.enroll.failed` event, with `reason=csprng_unavailable`; a refusal at sign-in enrol-init is audit-only;
- the server log has a `CSPRNG failure` line.

Nothing was issued or changed: no TOTP secret, no recovery codes and no partial enrolment, and stored
enrolments and recovery codes are untouched.

**Shape 2: the whole random source is dead (not audited, not counted).** The same source also mints sign-in
pending tokens and session tokens, and those draws are not covered by the counter or the audit trail. If the
source is wholly dead, sign-in itself, including for already-enrolled accounts, fails with a bare `500`, and
you will see **no audit row for the failure and flat counters**. A bare `500` at sign-in with the
`RAND_bytes failed` log line is this shape. These draws are tracked follow-ups (#6996, #7018); until then
the signals are the sign-in 5xx rate and that log line. If `site=api_token`, `device_token` or
`engine_principal` is moving as well, the fault is host-wide and not specific to MFA.

One ordering matters: at the sign-in enrolment confirm step the session-token draw runs *after* the
enrolment has committed and its success audit rows (`mfa.enroll.verified`, `mfa.recovery_codes.generated`)
have been written. If that draw fails the account is enrolled, the user never saw the recovery codes, and
the response is a bare `500`; once the host recovers, the user signs in and regenerates the codes from
Settings (#7018). PBKDF2 hashing of a recovery code can also throw (a provider failure, not a random draw;
#7012).

**Cause.** The host's random source failed: `getrandom` or `/dev/urandom` blocked or denied in a container
(seccomp, a read-only `/dev`), a FIPS or OpenSSL provider that did not initialise, or an entropy shortage
in a very early boot or a freshly cloned VM. Check as the service user:

```bash
openssl rand -hex 8                      # must print 16 hex characters
python3 -c "import os; os.getrandom(8)"  # must not raise (Linux)
```

**Fix: restore the entropy source first.** Do not restart the server until `openssl rand -hex 8` works for
the service user: a server whose random source is dead can fail to boot as well, which turns a degraded
server into an outage. Once the source is back, retry; no change to the auth store is needed.

**Keeping sign-in working under `--mfa-enforcement=required`.** While the fault lasts no *new* account can
enrol, and under `required` an un-enrolled account cannot sign in. `--mfa-reset` does **not** help: it clears
an enrolment, and the blocked account has none. Relaxing `--mfa-enforcement` can help only in Shape 1, when
sign-in itself still works. If sign-in returns `500` (Shape 2), no flag change helps: restore entropy.
If you do use the lever, follow the security note in
[Locked out by MFA enforcement misconfiguration](#locked-out-by-mfa-enforcement-misconfiguration)
(shortest possible window, approval, restricted network, enrol administrators first, restart every
replica, review the window's `auth.login` and `mfa.enroll.verified` rows afterwards).

**During a rolling upgrade.** Counters are per replica. An un-upgraded replica still reports a Shape 1
fault as `yuzu_auth_secret_unavailable_total{route="mfa_enroll"}` (and at sign-in also
`yuzu_auth_read_degrade_total{route="login"}`) with a `store_unavailable` audit detail. Alert on both signals
until every replica runs the same build. This applies to the #6995 signals only: the #6079 build is a hard cutover with no rolling or mixed-version window (see "Deployment contract (hard cutover)" in [Upgrading](../user-manual/upgrading.md)).

## Enrolling a non-admin approver

Approving or rejecting an approval request requires the approver's own account to have an enrolled MFA factor
(#6079); a local account without one is refused `403` with
`approver_assurance_required:mfa_not_enrolled`. An administrator can enrol its own account under Settings
→ Security and sign-in → Two-factor sign-in, but a **non-admin cannot enrol itself** in the default modes:
the Settings enrolment routes are administrator-only, and sign-in enrols an account only when
`--mfa-enforcement` protects it (`optional` protects nobody; `admin-only` protects administrators). The
seeded `Operator` role holds `Approval:Approve`, so on a fresh `optional` deployment with RBAC enforcement on
the non-admin approvers are exactly the accounts that cannot enrol. The seeded administrator is also un-enrolled under
`optional`, so a deployment that has not enrolled anyone has no approver at all. An administrator cannot
enrol another user's account on its behalf: Settings enrolment always enrols the signed-in account.

**This section applies only with RBAC enforcement on.** With RBAC enforcement off (the shipped default) the legacy
permission gate requires the `admin` role for `Approval:Approve`, so a non-admin is refused `403`
"admin role required" before the MFA check is reached, and enrolling a non-admin by path A or path B changes
nothing about that refusal. Turn RBAC enforcement on (and confirm the approver holds `Approval:Approve`) first.

There are two ways to enrol a non-admin, and neither is self-service:

| | Enrolment sign-in window (path A) | Promote, enrol, demote (path B) |
|---|---|---|
| Mechanism | Restart with `--mfa-enforcement=required`; each approver is enrolled at sign-in | An administrator raises the account's role to `admin`; the user enrols in Settings; the administrator sets the role back to `user` |
| Restarts | Two (open and close the window) | None, except under `--auth-mode=sso-only`, where local password sign-in is off: restart into `--auth-mode=standard` first and back afterwards (two restarts, as in path A) |
| Blast radius | Deployment-wide: every un-enrolled local user is forced to enrol, and SSO users without an MFA `amr` are gated | One account, for the minutes between promote and demote |
| Suits | Many approvers, planned maintenance | One or a few approvers, or an urgent decision |

**Both paths are trust-on-first-use.** Whoever completes the enrolment first becomes the account's enrolled
factor, and the approver check accepts that factor without knowing who holds the device. Anyone who
knows the account's password when the window opens, and signs in first, enrols their own authenticator;
the real user is then locked out of enrolment (the account is already enrolled, and only
`--mfa-reset <user>` clears it). Treat the enrolment as an identity-proofing step, not a formality:
establish who holds the password before the window, and verify who enrolled afterwards.

### What the step-0 query shows

The query in path A step 0 lists the **active local accounts with no enrolled factor** at the moment you run
it, with their legacy `role` column. It does **not** show who holds `Approval:Approve` (RBAC grants live
elsewhere; list them as described in [Upgrading](../user-manual/upgrading.md)), it does not cover OIDC or SAML
accounts (they are not local), and run afterwards it shows only that some enrolment happened for an account,
**never who performed it**. Do not read an empty result as proof that every enrolment was by the intended person.
That proof is the verification in step 4.

### Seeing that approvals are being refused, and why

Every approver refusal by the approver gate (not the central step-up check) leaves a `denied` row, or an `error` row for
an unreadable MFA store or for the clock-skew refusal, whose `detail` starts with `approver_assurance:` followed by the reason. This query, read-only, shows
how to see that approvals are currently being refused, and why, over the last hour:

```sql
SELECT detail, result, count(*) FROM audit_store.audit_events
 WHERE action IN ('approval.approve','approval.reject')
   AND detail LIKE 'approver_assurance:%' AND result IN ('denied','error')
   AND timestamp >= extract(epoch FROM now() - interval '1 hour')
 GROUP BY detail, result ORDER BY 3 DESC;
```

Run it with `psql "$YUZU_POSTGRES_DSN"`. A large count of `approver_assurance:mfa_not_enrolled` after an upgrade means
the approvers still have to enrol (this section); a row `approver_assurance:mfa_proof_clock_skew` with `result=error` is the
next entry. The central step-up check's own refusals (a stale proof, SAML, an
engine principal) are `mfa.step_up.required` rows, not `approval.*` rows, so they do not appear here.

### OIDC approvers refused with a clock-skew 503

**Symptom.** An OIDC approver is refused with `503` and the message `the approver's identity-provider MFA proof is
dated after the database clock`, and signing in again does not help. The body carries `retry_after_ms: null` (the key
is present with a null value, so there is no retry hint) and the A4 remediation says an administrator must correct clock
synchronisation. Local-account approvers do not get this answer. The dashboard shows the message and the remediation together to the
approver for a `503`, in the approve dialog and on the Approvals tab. What the approver sees depends on the
configuration (derived from the code path; not reproduced against a deliberately skewed rig), so do not rely on the `503` alone:

- **Default `--mfa-enforcement=optional`, `admin-only` with a non-administrator approver, or the step-up window at `0`.** The approver gets the `503` until the
  database clock reaches the stored proof instant, which is after at most as long as the skew is large. After that the
  cached proof stays dropped and the approver gets `403` `mfa_proof_missing` (its remediation names both causes, the
  identity provider sending no MFA `amr` and the Yuzu server and its database disagreeing about the time, and always ends
  by asking the administrator to check clock synchronisation) until the session cache re-derives (a session create, MFA mark, elevation or delete by any user clears it; an activity touch does not; so does a server restart). Signing in again re-creates the same state while the skew persists.
- **`--mfa-enforcement=required`, or `admin-only` for an administrator approver, with the window above `0`.** The central
  step-up check answers first (unchanged by this release). The OIDC approver sees a repeating `401` step-up challenge,
  there is no `approval.*` skew row and no skew log line, and `yuzu_auth_mfa_step_up_gate_total{outcome="refused"}`
  rises. Check clock synchronisation first, then the provider's `amr`.

**What to look for.** The audit trail has `approval.approve` / `approval.reject` rows with `result=error` and `detail`
`approver_assurance:mfa_proof_clock_skew` (the "Seeing that approvals are being refused" query above lists them). The
server log has error lines (one from the MFA check, one from the approval route) that contain `dated after the database clock`; grep for it:

```bash
journalctl -u yuzu-server | grep 'dated after the database clock'
# a container deployment:
docker logs <container> 2>&1 | grep 'dated after the database clock'
```

`yuzu_auth_secret_unavailable_total{route="approval"}` does **not** move for this refusal, because that counter stays a
store-fault signal. Do not conclude that the approval path is healthy from a flat counter.

**Cause.** The proof timestamp stored with an OIDC session is the ID token's `iat`, clamped at sign-in to the clock of the
Yuzu replica that took the sign-in (so an identity provider running ahead cannot by itself future-date the stored proof;
the provider is only the origin of the timestamp). The approver gate compares the stored proof with the database clock.
The refusal therefore means the replica's clock was ahead of the database clock: a database clock that is behind the
replica (a failover to a standby with a drifted clock, an NTP step, a resumed virtual machine, hosts synchronised to
different time sources) makes the stored proof read as dated in the future, so the gate refuses it.

**Fix.** Synchronise the clocks of the Yuzu server hosts and of the database host to the same time source (NTP or the
platform's time service), then have the approver sign in again. The remediation text also names the identity provider, which
is only the origin of the timestamp: because of the clamp it cannot cause this refusal alone. There is no retry hint because
retrying cannot help until the clocks agree. If the approver still gets `403`
`mfa_proof_missing` once the clocks agree, configure the provider to require MFA for approvers and to report it in `amr`
only when MFA was performed; Yuzu trusts the `amr` claim, so one asserted unconditionally defeats the control.

### Path A: an enrolment sign-in window

This uses the same enforced-login mechanism as the lockout recovery above. It costs two restarts, and
`--mfa-enforcement=required` applies to the whole deployment for as long as it is set.

```bash
# 0. Find who needs enrolling: local, active accounts with no enrolled factor.
#    Compare the list with who holds Approval:Approve (role is the legacy role column).
psql "$YUZU_POSTGRES_DSN" -c \
  "SELECT username, role FROM auth.users
    WHERE is_active AND identity_source = 'local' AND mfa_enrolled_at IS NULL
    ORDER BY username;"
```

**1. Prove who holds each password.** Every account on the step-0 list, not only the approvers, can be
enrolled by whoever signs in first. For each approver (and for any other account on the list whose password
you cannot vouch for), immediately before the window opens, reset the
password (Settings → User Management → **Reset password**, or `POST /api/v1/users/{username}/password`; see
[Changing and resetting a local password](../user-manual/authentication.md#changing-and-resetting-a-local-password))
and give the temporary password to that person out of band: in person, or on a channel you have already
verified belongs to them. The administrator must not sign in as the approver. The reset needs a durable
Administrator signed in locally, which an `--auth-mode=sso-only` deployment does not have (only the armed
break-glass account signs in locally): there, restart in `--auth-mode=standard` with your usual enforcement
first, reset the passwords, and only then restart with `required` in step 2, which adds a restart. Between that
first restart and the reset, the old passwords work again, so keep the interval short. The reset also signs the account
out everywhere and discards an unfinished enrolment. Ask the approver to be ready to sign in as soon as the window
opens, and to change the password afterwards (a non-admin cannot open Settings: use **Access → Users and roles → Your
account → Change password**, or `POST /api/v1/users/me/password`; once enrolled, that step needs a fresh code).

**2. Open the window.**

```bash
# systemd: add the setting in a drop-in, then restart.
sudo systemctl edit yuzu-server
sudo systemctl restart yuzu-server
```

In the editor that `systemctl edit` opens, add these two lines (they are file content, not shell input):

```ini
[Service]
Environment=YUZU_MFA_ENFORCEMENT=required
```

For the reference compose deployment, set the variable on the `server` service (for example in a
`docker-compose.override.yml`) and recreate the container:

```yaml
services:
  server:
    environment:
      YUZU_MFA_ENFORCEMENT: required
```

```bash
docker compose up -d server
```

If the unit's `ExecStart`, the container command or the config file already sets `--mfa-enforcement`, that
setting may take precedence over the environment variable; change it there instead. Do not assume either way:
confirm the window is open from the startup log, `MFA enforcement active: mode=required`. With more than one server replica, **every serving replica must carry the
setting**: enforcement is read per process, so a replica you did not restart does not force enrolment. The
enrolment-pending state is also per process (see `--mfa-login-pending-secs`), so keep each approver's
enrolment on one replica (session affinity, or run the window on a single replica). Under `--auth-mode=sso-only`
the window needs local password sign-in, so it also needs `--auth-mode=standard` for its duration (see the
break-glass section above for what that re-enables).

**3. Each approver signs in**, with the temporary password. Sign-in shows the enrolment step; they scan the
code, confirm it, and SAVE the recovery codes. Keep the window attended and as short as you can: close it as soon
as every approver you expect has enrolled. While it is open, watch the `mfa.enroll.required` and
`mfa.enroll.verified` audit rows come in, and have each approver confirm out of band (a call or message) that
they just enrolled.

**4. Close the window and verify it is closed.** Restore your usual enforcement (remove the
`Environment=` line, or the compose setting, or set `optional` / `admin-only`) and restart or recreate the
container. Then check all of the following:

- The startup log no longer says `MFA enforcement active: mode=required` (under `optional` there is no such
  line; under `admin-only` it names that mode). Under `--auth-mode=sso-only` the `Hardened auth mode ACTIVE
  (--auth-mode=sso-only)` startup WARN is back, which also shows local password sign-in is disabled again.
- Re-run the step-0 query: none of the approvers you enrolled still appears.
- Match every enrolment to a person. This is the evidence, and it must be compared against the change ticket
  rather than counted:

  ```bash
  psql -q "$YUZU_POSTGRES_DSN" -c \
    "SET TIME ZONE 'UTC';
     SELECT to_timestamp(timestamp) AS at, principal, source_ip, user_agent, detail
       FROM audit_store.audit_events
      WHERE action = 'mfa.enroll.verified'
        AND timestamp >= extract(epoch FROM timestamptz '<window start in UTC, e.g. 2026-10-20 09:00+00>')
      ORDER BY timestamp;"
  ```

  Each row is the account that enrolled, with the time, source address and browser it came from. `source_ip` is
  the address of the connection the server saw: behind a load balancer or reverse proxy it is the proxy's address
  for every row (the server does not read forwarded-address headers here), so the real client address is in the
  proxy's own access log, which you match to the row by time. Confirm that the
  time and source fit the person who was meant to enrol that account, and record the result in the change ticket.
  An account that enrolled when its owner did not, or from an address that is not theirs, was pre-empted.
- A test approval succeeds on a signed-in session (see "Verify approvals on a test request" in
  [Upgrading](../user-manual/upgrading.md)).

**To abort.** If you stop before step 3, or decide not to continue, restore the enforcement setting and
restart or recreate the container as in step 4. The window itself changes no data, but step 1 does and an abort
does not undo it: the approvers' passwords were reset (you know the temporary ones), their sessions were ended and
any unfinished enrolment was discarded. Have each approver change the temporary password at their next sign-in, or
reset it again and hand over a new one only when you try again; an account that already enrolled stays enrolled
(clear it with `--mfa-reset <user>` if it should not be). Do not leave the deployment on `required` by accident, because
that keeps forcing enrolment on every un-enrolled local user, gates SSO users whose provider sends no MFA `amr`
at every step-up endpoint with no alert, and, if you also switched to `--auth-mode=standard` for the window,
keeps local password sign-in on.

**If an account was pre-empted.** Clear the enrolment on the server host with `--mfa-reset <user>` (see
[The `--mfa-reset` CLI (audited)](#the---mfa-reset-cli-audited); reset the password first, and treat any API
tokens the account holds as possibly exposed), then enrol again with a fresh window or path B.
Then review what the account did while it was enrolled by the wrong person. An approved ticket cannot be
withdrawn (see [Upgrading](../user-manual/upgrading.md)), so list the decisions it made and have an authorised
approver check each ticket's status and, where the decision was not the intended person's, deal with it as a
security incident:

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SET TIME ZONE 'UTC';
   SELECT to_timestamp(timestamp) AS at, action, result, target_type, target_id, source_ip, detail
     FROM audit_store.audit_events
    WHERE principal = '<pre-empted account>'
      AND (   (action IN ('approval.approve', 'approval.reject')
               AND result IN ('attempted', 'success'))
           OR (action IN ('mcp.approve_request', 'mcp.reject_request')
               AND result = 'success'))
      AND timestamp >= extract(epoch FROM timestamptz '<lower bound in UTC, a few minutes before the wrong enrolment, e.g. 2026-10-20 09:55+00>')
    ORDER BY timestamp;"
```

**The lower bound is UTC.** The first statement pins the session to UTC, because `psql` otherwise reads a bare
`timestamptz` literal in the session's own time zone (the server default, the role's setting, `PGTZ` or a DSN
option), which moves the bound by whole hours and returns no rows without any error. Write the bound with an
explicit `+00`, and convert a time you read in local time to UTC first. The `timestamp` column is the writing replica's clock, so put the lower bound a few minutes
before the wrong enrolment to cover NTP skew between replicas; that margin covers clock skew only, not a time-zone
offset.

**An empty list is not evidence that the account did nothing.** The same output appears when the bound is wrong,
when the audit store was restored or purged, and when an audit write was lost (the `success` row of a REST decision
is best effort). Run this control over the SAME lower bound:

```bash
psql -q "$YUZU_POSTGRES_DSN" -c \
  "SET TIME ZONE 'UTC';
   SELECT count(*), to_timestamp(min(timestamp)) AS earliest, to_timestamp(max(timestamp)) AS latest
     FROM audit_store.audit_events
    WHERE timestamp >= extract(epoch FROM timestamptz '<lower bound in UTC, a few minutes before the wrong enrolment, e.g. 2026-10-20 09:55+00>');"
```

For a deployment that has been running since the wrong enrolment, `count` must be above zero (it counts every audit
row of every action and principal) and `earliest` must be at or after the bound. A `count` of zero means the bound
or the audit store is wrong, not that the account did nothing. A non-zero count shows the bound selects audit rows,
not that every decision left one; check the approvals the account could have decided against the tickets too.

The server writes an `attempted` row and then an outcome row for each REST decision, and the
`success` rows are the decisions that took effect; an `attempted` row with no outcome row means the decision may or
may not have been applied (it was refused, the outcome row was lost, or the server stopped), so check each ticket's
status. MCP decisions are refused: an `mcp.approve_request` or `mcp.reject_request` row carries
`result=denied` (`docs/user-manual/mcp.md`).

Consequences to plan for, because `--mfa-enforcement=required` applies to the whole deployment for as long
as it is set:

- **Every un-enrolled local user is forced to enrol at their next sign-in**, not only the approvers, and
  cannot reach the dashboard until they do. Run the window when those users are expected, and keep it short.
- **SSO users whose identity provider sends no MFA `amr` are gated** at every step-up endpoint (a `401` that
  loops through re-sign-in), not only at approval. Verify `amr` first, as in
  [Locked out by MFA enforcement misconfiguration](#locked-out-by-mfa-enforcement-misconfiguration).
- **Both restarts interrupt the server** (connected agents reconnect afterwards), and enforcement is read from
  configuration at startup, so there is no way to open or close the window without one. Existing sessions are
  durable and are not ended by a restart. A decision that cannot wait for two restarts is a case for path B.
- **Record the window in a change ticket**: when it opened and closed, the step-0 list, and the result of
  matching each `mfa.enroll.verified` row to a person.

### Path B: promote, enrol, demote

This needs no restart and no deployment-wide setting, except under `--auth-mode=sso-only`, where local password sign-in is off: restart into `--auth-mode=standard` before step 1 (the password reset needs it, as in path A) and back after step 5. It is the better choice for a few approvers or an urgent
decision. The administrator needs its own `admin` role (a JIT elevation does not qualify), and each role change
is step-up gated (a fresh proof when that administrator is enrolled).

1. Deliver a known password to the approver out of band, as in path A step 1.
2. An administrator raises the account to `admin` with `POST /api/settings/users/{username}/role` and the body
   `{"role":"admin"}`, from a signed-in administrator dashboard session. This ends the account's existing
   sessions.
3. The approver signs in and enrols, and SAVES the recovery codes. Under `--mfa-enforcement=optional` they enrol
   under Settings → Security and sign-in → Two-factor sign-in; under `admin-only` the sign-in itself walks the
   now-administrator account through enrolment. The administrator waits for the `mfa.enroll.verified` row, checks its time and source, and records in the
   change ticket the out-of-band handover and whether that row matched the person who was meant to enrol (see the
   `mfa.enroll.verified` query in path A's verification list). If it did not match, the account is a full
   administrator held by the wrong person at this moment: do step 4 immediately to end that exposure, then
   follow "If an account was pre-empted" above (reset the password, then clear the enrolment with `--mfa-reset`) and
   review what the account did while it held the `admin` role, from the `user.role_change` row of step 2 onward.
4. An administrator sets the role back with the body `{"role":"user"}`. This ends the account's sessions again, so the
   approver signs in once more (now with a code), and that sign-in carries the proof the approval check needs.
   Under `--auth-mode=sso-only` that sign-in is a local one, so keep `--auth-mode=standard` until it is done.
5. Verify the demote took effect. If the role change failed, the account stays a full administrator, and the
   sessions it already holds stay valid for up to their 8-hour lifetime:

   ```bash
   psql "$YUZU_POSTGRES_DSN" -c \
     "SELECT username, role FROM auth.users WHERE username = '<approver>';"
   psql "$YUZU_POSTGRES_DSN" -c \
     "SELECT to_timestamp(timestamp) AS at, principal, result, detail
        FROM audit_store.audit_events
       WHERE action = 'user.role_change' AND target_id = '<approver>'
       ORDER BY timestamp DESC LIMIT 5;"
   ```

   `role` must read `user` and the latest `user.role_change` row must be `result=success` with
   `new_role=user` in its `detail`. A `partial` row (`session_wipe_failed=true`) means the role changed but a
   session at the old role may survive. If the role is not `user`, repeat step 4; in every failing case end the
   account's sessions (`DELETE /api/v1/sessions?username=<approver>`). Under `--auth-mode=sso-only`, then restore
   that mode with a restart and record both restarts in the change ticket.

Consequences: for the minutes between steps 2 and 4 the account is a full administrator, with every
administrator-only page and route, and under the `role-gated` approval mode an administrator's own submissions
execute directly instead of waiting for approval. Keep the approver attended and the interval short. Both
role changes are audited (`user.role_change`). As a rough planning figure, allow about ten minutes of attended
administrator time per approver (an estimate, not a measurement), against the two restarts and the
deployment-wide effects of path A.

Afterwards, confirm each approver in the query from step 0 no longer appears and that a test approval
succeeds on a signed-in session (see "Verify approvals on a test request" in
[Upgrading](../user-manual/upgrading.md)). Also check that at least one enrolled, authorised approver exists
who is not the submitter of each request you expect to be decided: a request cannot be decided by its own
submitter, and an administrator who is the only enrolled approver cannot approve their own request.
Break-glass accounts are enrolled by validation and get no exemption. OIDC approvers are not enrolled in
Yuzu at all; they need their identity provider to assert an MFA-method `amr`. SAML approvers cannot approve
(#4935). A proof belongs to the factor it was earned with, so an approver who was
re-enrolled signs in or steps up again before approving (the refusal is a `401` with
`reason=proof_factor_mismatch` in the audit detail). A non-admin approver who loses a device is in the same
position as before enrolment: `--mfa-reset <user>` removes the factor and the account must be enrolled again by
one of the two paths above.

## Step-up returns 503 while the authentication store is unavailable

The 60 routes that need a fresh MFA step-up (token, session, engine-principal,
RBAC and Guardian writes, password reset and the others listed in the
[REST API reference](../user-manual/rest-api.md#step-up-envelope-on-high-risk-endpoints))
check the caller's MFA state before the route runs. Other mutating routes and all
MCP tools are not step-up gated in this release, so this incident does not close
them. A gated route answers **`503`** and does not run in four cases:

- the server has **no wired authentication store** (reason
  `auth_store_unwired`). This is a defensive state (a boot-wiring fault, or a
  build that wires no store), not a field condition you should see after a
  normal boot. It answers `503` for any caller that reaches the check, a token
  caller included, and even when the step-up window is disabled;
- the store is wired but **cannot be read, or an enrolled account's stored second
  factor cannot be decrypted** (reason `mfa_status_unavailable`). This answers
  `503` to **local (password) sessions only**, since those are the only sessions
  whose enrollment is read from the store. API-token and MCP-token callers pass
  before any store read, OIDC sessions are judged on the identity provider's
  assertion, SAML sessions get their `403`, and engine principals get `403`;
- for a local session with an **enrolled** factor, the proof stored with its session **cannot be
  read or trusted**. Reason `mfa_proof_unavailable`: an ordinary session-store read fault, the
  session store's rebind guard not in force (which also counts
  `yuzu_auth_session_store_degrade_total{op="rebind_guard"}`), or the account is enrolled but its factor
  generation is not positive (a tampered row, or a database an earlier build wrote, which is unsupported; see
  [Post-restore verification](#post-restore-verification)). Reason `mfa_binding_unenforced`: the
  database trigger that binds a proof to the factor generation is **not observed in force** on the
  account store. The ordinary read fault is transient, and so is an inconclusive trigger validation (a
  catalog query that could not run: on the account store it is answered with `mfa_binding_unenforced` until a later check
  succeeds; on the session store it is answered with `mfa_proof_unavailable` for the read whose check could not run and
  counts `yuzu_auth_session_store_degrade_total{op="validate"}`). The remaining causes are sticky and do not clear by themselves: the two trigger failures are the incident in
  [MFA binding enforcement failed](#mfa-binding-enforcement-failed) (a SIEM rule for it must key on both
  tokens, and `mfa_proof_unavailable` also covers the ordinary read fault, so read the gauges before
  concluding), and a non-positive generation is repaired per account as described under
  Post-restore verification. All are counted
  `yuzu_auth_secret_unavailable_total{route="mfa_binding"}`, and the window lever below does not
  repair them (see its limits);
- the check itself **threw an unexpected exception**, or could not fingerprint the session
  (reason `chokepoint_exception` for both). An exception can arise for any caller class; a
  fingerprint failure is reached only after the decision has passed, so an engine principal or a
  SAML session still gets its `403`. This is a fault in the server rather than in the store: the
  server log (sampled, one line in 100) holds the exception text for a thrown exception, or
  `could not fingerprint the session for <route label>` for a fingerprint failure, and the
  window lever below is not a fix for either.

```json
{"error": {"code": 503, "message": "authentication store is temporarily unavailable", ...},
 "meta": {"api_version": "v1", "mfa_step_up_required": true}}
```

There is no `challenge_url`: this is a server-side outage, not a request to
re-prove, so entering a TOTP code cannot clear it. The envelope's `meta` still
carries `mfa_step_up_required: true`, so a client must treat this `503` as "retry
shortly" only while `error.retry_after_ms` is a number (`5000`), stop on `null`, and prompt for a code only on a `401`. **A `503` whose message starts `this account's
second-factor state cannot be verified` may or may not be transient.** It is the binding refusal (audit
`reason=mfa_proof_unavailable` or `mfa_binding_unenforced`, and its envelope carries `mfa_step_up_required: false`). It is persistent for an account that
still reads factor generation `0` (only a database an earlier build wrote holds one) or for a binding trigger that is not in force, and transient for a failed read, an inconclusive trigger validation (the `binding_inconclusive` latch, which clears on the next valid check) or an unusable database clock reading. The message does not say which: the audit `reason=` token, the server log (a warning once per inconclusive episode), the gauge `yuzu_auth_mfa_binding_enforcement_ok` (it shows only the sticky not-in-force case, not the latch) and the generation query in [Post-restore verification](#post-restore-verification) (`mfa_factor_gen <= 0`, which shows only accounts with a non-positive generation) tell them apart. The message ends "if it persists, ask an administrator to follow the MFA binding enforcement runbook", and the client remediation says retrying helps only if the read failed transiently; retry once, do not loop on it, and do not run `--mfa-reset` for an account on the strength of the message alone (see [MFA binding enforcement failed](#mfa-binding-enforcement-failed)). Each refusal writes an
`mfa.step_up.required` audit row, best effort (every refusal has `result=error`;
the `reason=` token in `detail` tells them apart: a missing store is
`reason=auth_store_unwired`, an unreadable enrollment
`reason=mfa_status_unavailable`, an unexpected failure inside the check itself
`reason=chokepoint_exception` (also written when the session could not be fingerprinted); the `detail` also carries `cid=<id>`, equal to the
response's `X-Correlation-Id` header, and `stage=pre_authz`), and
`yuzu_auth_mfa_step_up_gate_total{outcome="unavailable"}` counts the 503s. If the
audit store is down too, the rows are lost and the counter is the only record. A
read failure the store does not classify as unavailable is answered `401` instead,
with the same `mfa_status_unavailable` reason and a remediation that says the
authentication store is unavailable; it is counted as `refused`, not
`unavailable`, so the alert below does not see it. A `503` is never a pass: the
gated route stays closed until the cause is fixed. Approve and reject add their own
check after this one. An approver whose stored session proof cannot be read, whose binding trigger
is not observed in force, whose account's factor generation is not positive, or a local
approver whose MFA state cannot be read at that check (the window is `0` or less, or the
fault falls between the two reads), can still receive a `503` from that check (A4 envelope,
counted `route="approval"` on `yuzu_auth_secret_unavailable_total`, audit
`approval.approve` or `approval.reject` with `result=error` and `detail`
`approver_assurance:mfa_store_unavailable`). The envelope carries `retry_after_ms: 5000` for the
transient causes (an unreadable enrolment or stored-proof read, or, on the `auth` side only, an inconclusive
trigger validation) and **no** retry hint for the three sticky causes, whose remediation points at the MFA binding
enforcement procedure below: the account-store trigger observed not in force
(`mfa_binding_unenforced`), the session store's rebind guard latched not in force
(`mfa_proof_unavailable`), and an enrolled account whose factor generation is not positive
(`mfa_proof_unavailable`). None of those three clears by retrying. The remediation text says what to do for each: an
account whose factor generation is not positive is repaired by an administrator with
`yuzu-server --mfa-reset <user>` after checking `mfa_factor_gen <= 0` (check first, then reset); otherwise restore the
auth store's MFA binding triggers and restart the server. A different `503` from the same route is the clock-skew refusal of an
OIDC approver (`retry_after_ms` is null, audit `result=error` with `detail` `approver_assurance:mfa_proof_clock_skew`, not
counted on `route="approval"`); it is not a store fault, and its entry is
[OIDC approvers refused with a clock-skew 503](#oidc-approvers-refused-with-a-clock-skew-503).

**The alert is slow by design.** `YuzuStepUpGateUnavailable` fires when the
`unavailable` outcome counts at least **3** refusals in a 10-minute window for one
instance and surface, held for 5 minutes. Expect it **no earlier than about 5
minutes after the third `503`**, plus scrape and evaluation delay, and it clears
up to 10 minutes after the last `503`. One or two stray `503`s never fire it, so a
quiet alert does not prove the check is healthy: on a low-traffic instance, read
the counter and the audit rows directly. The threshold is per (job, instance,
surface), so a few `503`s on each of many replicas (or spread across both
surfaces) may never reach 3 on any one series and not fire at all; during a
suspected outage, sum the counter across replicas yourself.

### When Postgres is stalled rather than down

A database that accepts connections but answers slowly or not at all (a frozen
host, a saturated disk, a paused container) behaves differently from one that
refuses connections. The measurements below come from one test rig: the database
container was paused for 30 seconds (the longer run is noted where it matters),
so the transport kept acknowledging packets while the database process answered
nothing. No gated request was admitted during any stall. Each figure below is
marked as measured or as derived from the code, because the two are not equally
firm.

- **Gated requests that already hold a database connection wait until the stall
  ends** (measured). The statement timeout does not cut them short, so they can
  stay open for the whole stall. That holds while the transport still
  acknowledges packets, as with a paused or hung database process. Over a dead
  network path the 10 second `tcp_user_timeout` on the pool's connections bounds
  the wait instead (`pg_pool.hpp`, derived from the code, not measured).
- **New requests fail with `503`** in about 1.6 to 10.3 seconds (measured over
  three runs: most failed within about 1.6 seconds, a second group took about 10.3
  seconds). The slower group is the requests that had to open a fresh connection
  and waited out the pool's 10 second connect timeout (`connect_timeout_s`,
  `pg_pool.hpp`).
- **After about 30 seconds of a long stall, cookie sessions begin to answer `401`
  `unauthorized` before the step-up check runs**, instead of `503`. The 30 second
  figure is derived from the code, not measured: the session validation cache is
  trusted for 30 seconds after the last successful refresh
  (`kSessionGenStaleServeBoundMs`, `auth.cpp`), after which a session has to be
  re-read from the database. It was seen only in a longer run (70 second stall),
  where the first `401` arrived after the first request had itself been held for
  60 seconds, so that run does not pin the onset. A `401` is still a refusal (the
  route does not run), but the status class changes from `503` to `401`. A client
  or monitor that reads every `401` as "re-authenticate" will misread the outage;
  check the database first.
  A cookie session whose cache entry is cold also gets a `401` when the read of the account
  that gates a durable local session (`auth.users`) fails; that failure is counted as
  `yuzu_auth_session_store_degrade_total{op="account_state"}`. The authentication store and
  the session store share one connection pool. A cold session reads its session row first, so a
  full pool outage raises `op="validate"` and stops there; `op="account_state"` rises only when
  the session read succeeded and the `auth.users` read then failed (an intermittent fault, or a
  fault of the `auth.users` table alone such as a lock or a privilege fault). A rising
  `validate` with a flat `account_state` therefore does not mean the session store alone is at fault. Warm sessions that reach a
  step-up route instead get the `503` described above. The two are one fault seen by
  different callers; `YuzuSessionStoreDegraded` carries the `op` label.
- **Engine principals get `401` too** (measured). An engine token is resolved by
  the same pre-routing authentication as a session, so while the database cannot
  answer it is not resolved and the request is refused `401` `unauthorized`: no
  step-up envelope, no per-principal quota check and no step-up audit row. The
  `403` `engine_principal_denied` answer needs the credential to resolve first; the
  denial itself never reads the MFA store.
- **The server recovers without a restart** (one measurement: about 3 seconds
  after the database answered again, a gated request reached the step-up check
  and got its normal `401` challenge instead of `503`, and `/readyz` returned
  `200`). The wait is the pool's connect circuit breaker, whose
  window is capped at 5 seconds with jitter (`connect_backoff_cap`, `pg_pool.hpp`),
  so a slower recovery within that cap is expected.
- **The step-up refusal audit rows for requests during the stall are lost**
  (measured), as the audit store is the same database.

**What the counters record.** `yuzu_auth_mfa_step_up_gate_total` and
`yuzu_server_audit_emit_failed_total` count what happened, with two limits.
First, the gate counter records only refusals the step-up check itself decides.
A refusal decided before the gate is not counted there: the `401`
`unauthorized` that cookie sessions get once the session cache lapses, and an
engine credential that does not resolve during the outage, never reach the check.
Second, `yuzu_server_audit_emit_failed_total` is exposed with the type `counter`
(its `# TYPE` line comes from the metric's description, `server.cpp`), but the
server refreshes its value by a sweep every 15 seconds (the fleet health
recomputation thread in `server.cpp`), so it lags a burst by up to that long.
See the alert note above for the gate counter's own alert.

**An audit-only outage looks different.** If the audit store fails while the
authentication store is healthy, no step-up refusal is `unavailable`: the audit
write is best effort and never changes the refusal, so the refusals keep their
normal answer (for example a `401` challenge, counted `refused`) and `YuzuStepUpGateUnavailable` does not fire. The alert that
covers it is `YuzuAuditPersistFailures` (`docs/prometheus/yuzu-alerts.yml`), which
fires on `increase(yuzu_server_audit_emit_failed_total[5m]) > 0` held for 2
minutes, so allow for the 15 second refresh plus that hold. In that outage the
refusal rows are lost and the counters are the only record. The same alert covers the audit rows of an MFA clear
done in Settings: an intent row the audit store refuses (the disable answers `503` and changes nothing) and an outcome
row that is lost after a clear both increment `yuzu_server_audit_emit_failed_total`. `yuzu-server --mfa-reset` runs as
its own process and exports no metric, so a refusal there is seen only in the command's output and exit status.

**Probes during a stall.** `/livez` and `/login` stay fast (milliseconds,
measured). `/readyz` does not flip at once. It answers from the latest result of
a background reachability probe, not from a live query: the probe runs every 2
seconds, each query has a 2 second deadline, and the replica reports not ready
after 2 consecutive failures (`pg_reachability_rules.hpp`), so it flips within
about 10 seconds. In the measurements `/readyz` kept answering `200` for the first
9 seconds of the stall and `503` after. If no probe succeeds for 15 seconds the
verdict reads stale, which is also not ready, whatever the failure count says.
`/health` can wait on the database: it resolves a session only when the request
carries a credential header (`Cookie`, `Authorization` or `X-Yuzu-Token`;
`resolve_session_fn` in `health_routes.cpp`), and a session lookup that the
in-memory cache cannot answer is a database read, which during a stall can wait
for the pool's 10 second connect timeout when it has to open a connection
(derived from the code; not measured on this path). That figure is not an upper
bound: a request that already holds a database connection waits until the stall
ends (see the first bullet of the list above; measured there for gated requests,
not on this path). A request with no credential header resolves no session.
`/livez` does no session or database work. Point **liveness** probes at `/livez`
and **readiness** probes at `/readyz`, not at `/health`: a liveness probe that
waits on the database during a stall can fail repeatedly and restart a server
that would have recovered by itself; the restart then makes the incident longer.

### Precondition: Postgres must be reachable

Everything below assumes the server is running, which means it reached Postgres at
boot (the server refuses to start otherwise; see
[Postgres substrate unreachable](#postgres-substrate-unreachable)). If the server
is down, this section does not apply: use the boot procedures above.

### Work through the cause, not the route

1. Is Postgres reachable from the server now? See
   [Postgres substrate unreachable](#postgres-substrate-unreachable). Logins
   fail at the same time, so this is usually the same incident.
2. Did the KEK resolve? A non-zero `secret_decrypt_failures_total` for the
   `auth` store means enrolled accounts cannot be read; see
   [KEK missing or unreadable](#kek-missing-or-unreadable).
3. Check `yuzu_auth_secret_unavailable_total{route="mfa_stepup"}` against the
   other `route` values: if only `mfa_stepup` moves, look at the one account
   named in the audit rows' `detail`.

### Single account: prefer `--mfa-reset`

If one account's second factor is the problem (a corrupt or undecryptable
secret), reset that account with
[`yuzu-server --mfa-reset <username>`](#the---mfa-reset-cli-audited). It is
audited (`mfa.reset.breakglass`), needs the Postgres DSN and the keys directory,
and does not touch any other account or the rest of the fleet's step-up
protection. The account can re-enrol afterwards. Prefer it over the window
lever below. If `--mfa-reset` fails with `kek_orphaned`, the stored secret names
a key version that is not registered: see
[Stored secret names an unregistered KEK version](#stored-secret-names-an-unregistered-kek-version),
which makes restoring the paired `kek_meta` and keys backup the first choice and
keeps the [direct SQL fallback](#fallback-direct-sql) for a corrupt blob header.

### Last resort: disable the proof requirement fleet-wide

`--mfa-step-up-window-secs 0` (or less) makes the check pass without reading the
enrollment, so one of the 58 ordinary gated routes runs again for a local session. It is a deliberate
security reduction for those 58 routes and every account (see
[Locked out by MFA enforcement misconfiguration](#locked-out-by-mfa-enforcement-misconfiguration)
for the other recovery lever), so use it only when you cannot restore the
authentication store or reset the affected account. Know its limits:

- **It does not help the `auth_store_unwired` reason.** The null-store check
  runs before the window is consulted, so a server with no wired store answers
  `503` at any window value. That is a defensive state (a boot-wiring fault or
  a build that wires no store); restart the server with the store configured. The window lever only helps the
  `mfa_status_unavailable` case, and then only for the routes the check guards.
- **It is per process.** Set it on every replica that is failing, by restarting
  each with the flag; a replica you did not restart keeps refusing. The same holds
  for the revert: restore the window (default `300`) and restart **each** replica
  once the store is back. A replica left at `0` is a silent hole in step-up
  protection for as long as it runs.
- **The JIT-elevation routes ignore it.** They substitute a 300 s window, so
  elevation still asks for a fresh proof and still fails if the store cannot be
  read. The two factor-credential routes (`POST /api/settings/mfa/recovery-codes` and
  `/disable`) ignore it too, with a window of at most 300 s.
- **It also switches the binding check off, and does not fix a binding fault.** At a window of `0` or
  less the 58 ordinary routes do not read the stored proof, so the factor-generation binding is not
  applied to them either; that stops them answering `503` for a failing binding only by turning the
  control off for them. Approvals, the two factor-credential routes and JIT elevation still answer
  `503` in that state, so the lever is not a remedy for
  [MFA binding enforcement failed](#mfa-binding-enforcement-failed): repair the trigger instead.
- **SAML sessions pass too.** The window check precedes the SAML denial, so while
  the window is `0` or less a SAML session reaches the 58 ordinary central routes instead of
  getting its `403` (the two factor-credential routes, recovery-code regeneration and MFA disable,
  ignore the lever and refuse every non-local session), except approve and reject (`POST /api/approvals/{id}/approve` and
  `/reject`), which keep their own gate whatever this value is (next bullet).
- **Approval approve and reject keep a gate of their own.** The approver gate
  (#6079) ignores this flag: an approver still needs an enrolled factor and a
  proof no older than the approver window on the database clock, a SAML session is still refused
  `approver_assurance_required:saml_mfa_unsupported`, and an unreadable enrolment is
  still a `503`. The lever does not unblock approvals.
- **Step-up evidence thins out.** While the window is `0` or less, no stale proof
  is refused, so none is recorded as a `mfa.step_up.required` row (passes never
  write one); the SAML refusal and the store read are skipped as well. Engine
  denials and unwired-store refusals still apply and are still recorded. Write the start and end times of the
  window into your incident record; the audit log cannot reconstruct them.
- **The reminder is slow too.** `YuzuStepUpWindowDisabled` fires after the gauge
  has read `0` or less for 10 minutes, so a short-lived window passes without an
  alert.

The server logs a startup `WARN` while the flag is in force. Restore the window and
restart once the store is back.

## MFA binding enforcement failed

**Triage first.** If `yuzu_auth_mfa_binding_enforcement_ok` reads `0` and `YuzuMfaBindingNotEnforced` is firing, continue here. If the gauge reads `1`, no alert fires, and an approver or step-up request is refused `503` `mfa_proof_unavailable`, do not reset anyone yet: run the generation query in "Enrolled accounts at generation 0" under "Post-restore verification". Only an account that query returns needs `yuzu-server --mfa-reset <user>`. A refusal that carries `retry_after_ms` `5000`, or one for an account the query does not return, is a transient read fault: retry once, then check `YuzuSessionStoreDegraded` (read its `op` label: `validate` is a failed session-row or stored-proof read, `account_state` a failed read of `auth.users`, and the two share one connection pool, so a full pool outage raises `validate` first and `account_state` only when the session read succeeded; see "Step-up returns 503") and pool health.

`YuzuMfaBindingNotEnforced` fires (critical) when `yuzu_auth_mfa_binding_enforcement_ok{store}` reads `0`
for a minute. A validation on this replica has observed that one of the two database triggers that
bind an MFA proof to the account's factor is no longer in force:

| `store` | Object | Healthy state |
|---|---|---|
| `auth` | trigger `users_mfa_factor_gen` on `auth.users` (assigns a fresh random `mfa_factor_gen` on every change of `mfa_enrolled_at`) | `pg_trigger.tgenabled = 'A'` |
| `session` | trigger `sessions_mfa_rebind_guard` on `session_store.sessions` (unbinds a proof written without a rebind) | `pg_trigger.tgenabled = 'A'` |

**What stops, what keeps working.** While the gauge reads `0`, every binding decision for a local
session with an enrolled factor answers `503`: approvals (`approve` and `reject`), the step-up-gated
routes, the two Settings routes that issue or retire a second factor, and JIT elevation. Sign-in,
the step-up prompt itself (`/login/mfa/stepup`), accounts with no enrolled factor, API tokens and SSO
sessions are not affected by this. The state is **sticky**: the server never returns to `1` on its
own, because the changes a disabled trigger missed cannot be reconstructed. Repairing the trigger is
not enough; the restart is the gate back in.

**A trigger demoted to `ENABLE` is a failure too, and it can happen while the server is running.**
`ALTER TABLE ... DISABLE TRIGGER ALL` followed by `ENABLE TRIGGER ALL`, and `pg_restore --disable-triggers` (which
issues the same pair), leave each trigger enabled but demoted from `ENABLE ALWAYS` (`tgenabled = 'A'`) to the
default (`'O'`). Each running replica sees this at its next validation, which is request-driven (at the next MFA status read, or session lookup for the session store, after the 60 second memo lapses; an idle replica notices later), and latches
the binding as not enforced (the gauge reads `0` and `YuzuMfaBindingNotEnforced` fires after a minute) and from then on
answers `503` on every enrolled-local step-up route, on the 3 JIT-elevation routes and on approve and reject. Repairing
the trigger alone does not clear the latch: **every replica must be restarted**, and a restarted replica refuses to
start until the trigger reads `A` again. Do the session step below **before** the restarts: a clear and re-enrolment
made while the trigger did not fire (disabled, or skipped under `session_replication_role = replica`) did not change
the factor generation, so a proof earned before that window would count again once the trigger is repaired and the
replicas are back. `DELETE /api/v1/sessions` is itself a step-up row, so while the latch is set an enrolled-local
administrator gets `503` on it: end the sessions with the SQL path in [Sessions are durable](#sessions-are-durable)
(`DELETE FROM session_store.sessions ...` plus the write-generation bump) or with a pre-minted administrator API token.

**The two stores show different tokens.** The `503` carries `reason=mfa_binding_unenforced` only for
`store="auth"`. A failure of the session store's rebind guard reaches a **local** session as
`reason=mfa_proof_unavailable` (the stored proof is treated as unreadable), together with
`yuzu_auth_session_store_degrade_total{op="rebind_guard"}`, and `YuzuSessionStoreDegraded` fires
alongside `YuzuMfaBindingNotEnforced`. SSO sessions are not affected by the session-store case. The
gauge and its alert cover both stores, so use them as the signal; a SIEM rule on the audit rows must
key on **both** tokens (`mfa_binding_unenforced` and `mfa_proof_unavailable`), and
`mfa_proof_unavailable` also covers an ordinary session-store read fault and an enrolled account whose
factor generation is not positive (see [Post-restore verification](#post-restore-verification)), so a rise with both gauges at `1` is not by itself a session-store read fault:
check the gauges, then the generation query there. The approver routes answer these differently:
three causes are sticky and carry no `retry_after_ms` on the approver rule (the remediation points here; the central check answers `null` for the unenforced-trigger case even when it is transient, because it cannot tell the two apart): the account-store
trigger observed not in force (`mfa_binding_unenforced`), the session store's rebind guard latched not in
force (`mfa_proof_unavailable`), and an enrolled row whose factor generation is not positive
(`mfa_proof_unavailable`). A transient cause (an unreadable enrolment or stored-proof read, or an inconclusive trigger validation, a catalog query
that could not run, on either store) keeps `retry_after_ms: 5000`. That
inconclusive validation latches `binding_inconclusive`: EVERY read reports the binding not enforced until a later check
returns valid, and the next read retries the check at once. A reader arriving while the first-ever inconclusive check
is still in flight sees the previous state, a window bounded by one catalog query. The transition logs a warning
naming the inconclusive trigger validation once per episode, and the gauge `yuzu_auth_mfa_binding_enforcement_ok{store="auth"}`
still reads `1` while the latch is set (only `YuzuStepUpGateUnavailable` fires, and only when the refusals hold its rate: at least 3 in 10 minutes on one `surface`, sustained for 5 minutes, so a replica with less MFA traffic than that raises no alert while the latch is set). On the session store the same
query does not refuse session validation (the row is served), but that read (and any read that overlaps it before a check succeeds) is flagged unverified, so a local binding
read is refused as a transient `mfa_proof_unavailable`, counted as `yuzu_auth_session_store_degrade_total{op="validate"}` with
both gauges still `1`; the next read retries the check, and the server log names it ("rebind-guard check could not run").

**What the gauge can and cannot tell you.** It reads an in-process flag that a request-driven
validation sets (at most one catalog query per minute per process while checks succeed, on an MFA
status read for `auth` and a session lookup for `session`; a check that could not run is retried on the
next read until one succeeds, and meanwhile latches the binding as not enforced without moving the gauge). A tampering that is in place when a validation runs (the trigger
missing, disabled, replica-only, its column list widened or narrowed, or its function altered) makes every local binding decision fail
closed until the server restarts, and the boot check must pass before it serves again. A disable,
change and re-enable completed entirely between two validations is not observable by this mechanism,
and shortening the memo does not change that. The control's trust boundary is the database role: a
database role that can alter these triggers, or write `auth.users` directly, can change the factor
generation with no audit row and no signal from this control. The server log line
(`AuthDB: the MFA factor-generation trigger is no longer in force ...` or `SessionStore:
sessions_mfa_rebind_guard is missing, not ENABLE ALWAYS, or altered ...`) records when the failure was
observed, not when the trigger was changed. A process that refuses to start serves no `/metrics`;
alert on the unit being `failed` or on `up == 0` as well.

1. **Find the cause.** Ask the database which state the triggers are in:

   ```bash
   psql "$YUZU_POSTGRES_DSN" -c "SELECT tgrelid::regclass AS tbl, tgname, tgenabled,
          tgtype, tgqual IS NULL AS no_when_clause,
          (SELECT proconfig FROM pg_proc WHERE oid = tgfoid) AS function_settings
       FROM pg_trigger WHERE NOT tgisinternal
        AND tgname IN ('users_mfa_factor_gen', 'sessions_mfa_rebind_guard');"
   ```

   Two rows with `tgenabled = A` are **necessary, not sufficient**: the boot check also requires the
   trigger to be a `BEFORE UPDATE` row trigger over the guarded columns with no `WHEN` clause (`tgtype` must be
   `19`: row, before, update, and nothing else; `no_when_clause` must be `t`), calling a function of the pinned
   name, in the same schema as the table, in language `plpgsql`, whose body is byte-identical to the pinned text. For the `auth` trigger the function must also
   carry the setting `search_path=pg_catalog, pg_temp` and no other (`function_settings` must read `{"search_path=pg_catalog, pg_temp"}`, the
   array text quoting the one element; the `session` function carries none and reads empty), so a `CREATE OR REPLACE FUNCTION` without
   `SET search_path = pg_catalog, pg_temp`, or with `pg_catalog` alone, is refused at boot even when its body is correct. So
   `A` and `t` alone do not prove the boot check will pass, and the body comparison below checks the body and,
   for the `auth` function, its settings in a separate statement. If
   `tgtype` is not `19`, or the function's name, schema, language or settings is in doubt, use the repair below: it recreates the
   function schema-qualified in the right schema, drops the trigger and creates it again. A missing row, or `O`, `R` or `D`, is a
   fault. For a row that reads `A`, compare the function bodies with the statements under
   [Function body comparison](#function-body-comparison) below. If you cannot tell, the repair
   below is idempotent and the boot check is the judge. Find out who changed
   the object (database audit or `log_statement` output, if you have it) before you repair it: this is a
   privileged change to a security control. **Record the repair, the trigger state you found and who
   changed it in the change or incident ticket.**
2. **Repair the trigger.** For a trigger that is merely disabled or not `ENABLE ALWAYS`, run as the
   table owner, only the statement for the store that failed (the second statement is the `session` store):

   ```bash
   # store="auth"
   psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" \
     -c "ALTER TABLE auth.users ENABLE ALWAYS TRIGGER users_mfa_factor_gen;"
   # store="session"
   psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" \
     -c "ALTER TABLE session_store.sessions ENABLE ALWAYS TRIGGER sessions_mfa_rebind_guard;"
   ```

   For a trigger that was dropped, or whose function body, columns or timing were changed, restore
   the function and the trigger as they are in the migrations. If the trigger exists but is altered,
   `DROP TRIGGER` first and then re-create it; `CREATE OR REPLACE FUNCTION` is safe whether or not
   the function still exists, provided the `auth` function is created with `SET search_path = pg_catalog, pg_temp` (the
   repair statements below carry it; a replacement without it resets the setting and the boot check refuses). The function bodies must match the pinned text **byte for byte**, or the
   boot check still refuses: the `auth` body begins with a newline directly after `$$` and ends with a
   newline before the closing `$$`; the `session` body begins the same way and ends `END $$`, with a
   space after `END`. Do not run the migrations' `ALTER TABLE ... ADD COLUMN`: in a database the new build has migrated
   the columns exist. If the tables came back from a database an earlier build wrote they do not, and this section
   is the wrong tool: a database in that state was written by an earlier build, which this build does not support
   (`docs/user-manual/upgrading.md`, "Deployment contract"); deploy a fresh database and re-provision, and do not repair it in place. The full statements for each store are under [Repair statements](#repair-statements) below.
3. **End the sessions that cannot be trusted.** Factor changes made while the trigger was not
   firing did not change the generation, so a proof bound before such a change still equals the unchanged
   generation. End the sessions of **every account whose factor changed in the window**
   (`DELETE /api/v1/sessions?username=<name>`; see [Sessions are durable](#sessions-are-durable)). The
   window cannot have begun before the last start of a server whose boot check passed (that
   check proves the triggers were in force then); the log line records when the fault was observed,
   not when it began. Accounts whose
   factor changed through the product are in the audit log (`mfa.enroll.verified`, `mfa.disabled`,
   `mfa.reset.breakglass`); a change made by a direct database write has **no** audit row. If the
   window cannot be bounded, end every operator's sessions with the emergency procedure in the same
   section.

   **A clear made while the `users_mfa_factor_gen` trigger was absent or disabled needs this step even
   though the clear also deleted the account's sessions.** If a clear (Settings Disable or
   `--mfa-reset`) ran in that window, the factor generation did not change. The clear ends the account's
   sessions in its own transaction, and a TOTP sign-in that was in flight when that delete ran (made under the old
   factor) can survive it and hold a proof equal to the unchanged generation; once the
   trigger is repaired that proof reads as bound to the cleared factor. After repairing the trigger, END EVERY
   SESSION of every account whose factor was cleared in that window. The simplest way is to end all sessions with
   the emergency procedure in [Sessions are durable](#sessions-are-durable); per account,
   use "Ending the sessions by hand" under [The `--mfa-reset` CLI](#the---mfa-reset-cli-audited). A restart does not do this, because the proof is a
   durable row, not a cache entry. The Settings clears in the window are the `mfa.disabled` rows with
   `result=ok` and the CLI clears are the `mfa.reset.breakglass` rows; a clear by direct SQL has no row.

   Revoking sessions needs an administrator **API token**, a session that the binding decision does not
   apply to, or the SQL in that section, because while the binding is not enforced a local cookie
   session with an enrolled factor is refused `503` on the step-up-gated session revoke whatever proof it
   holds. A session the binding decision does not apply to is an SSO session holding a fresh proof, or a
   local session of an account with no enrolled factor. Mint a token before the incident if you can; the
   SQL path writes no audit row, so record it manually.
4. **Restart one replica first.** Restart a single replica and wait for it to report Ready
   (`/readyz`) before restarting the others. The boot check re-validates the trigger and the pinned
   function body for each store. If it still fails, the process refuses to start with `Failed to open
   the Postgres auth store (migration or MFA trigger check failed; see the preceding AuthDB log line)`
   (`auth`) or `[PG] Refusing to start: session store migration/open failed` (`session`); go back to
   step 2. Restart the remaining replicas once the first one is Ready.
5. **Confirm.** `yuzu_auth_mfa_binding_enforcement_ok` reads `1` for both stores on every replica, and
   an approval or a gated mutation by a re-proved operator succeeds.

Accounts whose proofs were unbound or mismatched are not affected by this: they simply re-prove once
through `/login/mfa/stepup`.

### Function body comparison

Each body statement must return `t`. For the `auth` function, a separate check applies: `SELECT p.proconfig FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid WHERE t.tgrelid = 'auth.users'::regclass AND t.tgname = 'users_mfa_factor_gen' AND NOT t.tgisinternal;` must return exactly `{"search_path=pg_catalog, pg_temp"}`. The session body ends with `END` followed by one space; the `E'...'` form keeps it visible.

```bash
psql "$YUZU_POSTGRES_DSN" <<'SQL'
SELECT p.prosrc = E'\nBEGIN\n  IF NEW.mfa_enrolled_at IS DISTINCT FROM OLD.mfa_enrolled_at THEN\n    NEW.mfa_factor_gen := (''x'' || substr(replace(gen_random_uuid()::text, ''-'', ''''), 18, 15))::bit(60)::bigint + 1;\n    IF NEW.mfa_factor_gen = OLD.mfa_factor_gen THEN\n      NEW.mfa_factor_gen := OLD.mfa_factor_gen + 1;\n    END IF;\n  ELSE\n    NEW.mfa_factor_gen := OLD.mfa_factor_gen;\n  END IF;\n  RETURN NEW;\nEND\n' AS auth_body_exact
  FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
 WHERE t.tgrelid = 'auth.users'::regclass AND t.tgname = 'users_mfa_factor_gen' AND NOT t.tgisinternal;
SELECT p.prosrc = E'\nBEGIN\n  IF NOT (NEW.mfa_bind_seq > OLD.mfa_bind_seq) THEN\n    NEW.mfa_factor_gen := 0;\n  END IF;\n  RETURN NEW;\nEND ' AS session_body_exact
  FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
 WHERE t.tgrelid = 'session_store.sessions'::regclass AND t.tgname = 'sessions_mfa_rebind_guard' AND NOT t.tgisinternal;
SQL
```

### Repair statements

Run as the table owner, only for the store that failed. These are the statements of `migration_v3_sql()` (`server/core/src/auth_db.cpp`) and `migration_v3_sql()` (`server/core/src/session_store.cpp`), schema-qualified, with the `DROP TRIGGER` added. Copy them from this file's source rather than from a rendering that may strip the trailing space after `END` in the session function.

Start each block with `SET lock_timeout = '10s';` (already in the blocks below). `DROP TRIGGER` and `ALTER TABLE ... ENABLE ALWAYS TRIGGER` queue behind a long transaction such as a running `pg_dump`, and without a timeout the repair waits silently while every other query on the table queues behind it; with it the statement fails after 10 seconds, `ON_ERROR_STOP` rolls the transaction back and nothing has changed, so retry once the backup has finished.

For `store="auth"`:

```bash
psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" <<'SQL'
SET lock_timeout = '10s';
BEGIN;
CREATE OR REPLACE FUNCTION auth.users_mfa_factor_gen() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.mfa_enrolled_at IS DISTINCT FROM OLD.mfa_enrolled_at THEN
    NEW.mfa_factor_gen := ('x' || substr(replace(gen_random_uuid()::text, '-', ''), 18, 15))::bit(60)::bigint + 1;
    IF NEW.mfa_factor_gen = OLD.mfa_factor_gen THEN
      NEW.mfa_factor_gen := OLD.mfa_factor_gen + 1;
    END IF;
  ELSE
    NEW.mfa_factor_gen := OLD.mfa_factor_gen;
  END IF;
  RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS users_mfa_factor_gen ON auth.users;
CREATE TRIGGER users_mfa_factor_gen BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen
  ON auth.users FOR EACH ROW EXECUTE FUNCTION auth.users_mfa_factor_gen();
ALTER TABLE auth.users ENABLE ALWAYS TRIGGER users_mfa_factor_gen;
COMMIT;
SQL
```

For `store="session"`:

```bash
psql -v ON_ERROR_STOP=1 "$YUZU_POSTGRES_DSN" <<'SQL'
SET lock_timeout = '10s';
BEGIN;
CREATE OR REPLACE FUNCTION session_store.sessions_mfa_rebind_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT (NEW.mfa_bind_seq > OLD.mfa_bind_seq) THEN
    NEW.mfa_factor_gen := 0;
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS sessions_mfa_rebind_guard ON session_store.sessions;
CREATE TRIGGER sessions_mfa_rebind_guard
  BEFORE UPDATE OF mfa_verified_ms, mfa_factor_gen, username, auth_source, principal_kind
  ON session_store.sessions FOR EACH ROW EXECUTE FUNCTION session_store.sessions_mfa_rebind_guard();
ALTER TABLE session_store.sessions ENABLE ALWAYS TRIGGER sessions_mfa_rebind_guard;
COMMIT;
SQL
```

## OIDC sign-ins refused: auth store write failed

**Symptom.** OIDC users finish the identity provider's steps and land on `/login?error=sso_failed`. The identity
provider is healthy and the same users' earlier sign-ins worked. Local-password sign-in and sessions already open are
unaffected. The server log carries `OIDC callback refused after the session was minted: the identity fact for '<user>'
could not be written`.

**What it is.** Every OIDC sign-in writes the administrator-group record on the principal's `auth.users` row. If that
write fails, the sign-in is refused: the session just minted is ended by its own token (the user's other sessions are
left alone) and no cookie is set.

**A removal that failed without a refusal.** A sign-in that resolved `user` first removes an earlier administrator
record. If that removal fails, it is counted as `failed` and audited as `auth.oidc_admin_fact`, `result=failure`,
`transition=clear_failed`; the identity write tries again. If the identity write also fails or is never reached, the
earlier record stays: for a demoted administrator, unassign the grant or revoke the tokens.

**Where to look.**

- Audit: `auth.oidc_login_failed` rows with `detail=reason=identity_fact_write_failed` (`;db_persisted=false` is
  appended when the delete of the session just minted also failed).
- Metric: `yuzu_auth_sso_admin_fact_write_total{result="failed"}` rising (also counted under `result="error"` in
  `yuzu_auth_oidc_login_total`).
- Alert: `YuzuOidcSignInAuthStoreWriteFailed` (warning). A single refused sign-in fires it after its 2 minute hold.

**Triage.**

1. Check that the auth database is reachable and that the connection pool is not exhausted: see "Postgres substrate
   unreachable" above, and `yuzu_auth_session_store_degrade_total` in `/metrics` (it rises when a durable session
   operation finds the store degraded).
2. Tell one principal from the whole fleet. In the audit rows, count the distinct principals on the refused rows. Many
   different principals refused over the same minutes point to an outage of the auth store: recover it through the
   sections above. One principal refused every time while others sign in points to that principal's own row
   rather than an outage; keep the audit rows for that principal and its
   `auth.users` row as they are and escalate with them. A refusal can also be a lock wait: the write waits at
   most 2 seconds for each of two locks, one that serialises the principal's sign-ins and then the principal's
   `auth.users` row, so a long transaction holding that row (a deactivation or role change in progress) refuses that
   principal's sign-in until it ends. To tell the two apart, read the server
   log line `upsert_sso_identity failed for '<principal>' (sqlstate <code|none>)`. `55P03` means the 2 second row
   wait expired (the Postgres server log then says `canceling statement due to lock timeout`): another transaction
   holds that principal's `auth.users` row, so find the holder in `pg_stat_activity` and `pg_locks`; the refusal
   clears once it ends, with no repair. Any other code, or `none`, points to the row or the store.
3. Do not edit `auth.users` by hand to clear the alert. Nothing needs repairing afterwards.

**Recovery.** A refused sign-in leaves nothing to repair in `auth.users`, apart from an administrator record a demoting sign-in could not remove (above). When group provisioning applied, the refused sign-in has already synced this user's identity-provider group memberships (additions and removals), which is correct and needs no repair. Sign-ins succeed again as soon as the write can land, and each refused user
only needs to sign in again. The alert clears once no write has failed for 10 minutes.

**SAML sign-ins.** A SAML sign-in writes the principal's `auth.users` row before the session is minted, and the same failure refuses it: no session is created, and the browser lands on `/login?error=saml`. The server log carries `SAML callback refused before a session was minted: the identity row for '<principal>' could not be written`. The audit row is `auth.saml_login_failed` with `detail=reason=identity_fact_write_failed`, and the metric is `yuzu_auth_saml_login_total{result="error"}`. `YuzuOidcSignInAuthStoreWriteFailed` watches only the OIDC counter `yuzu_auth_sso_admin_fact_write_total` and does not fire for SAML, so watch the SAML counter or the audit row. Triage and recovery are as above. A principal id the account store cannot hold (a NameID with a space, `=`, `;`, a backslash, a quote or a backtick, or a principal over 255 bytes) is not refused: it gets no row and signs in.

## SSO administrator API tokens answered 403

**Symptom.** Automation using an API token owned by a single sign-on administrator gets `403` on admin-only calls,
while the same person's dashboard session works. The alert `YuzuTokenAdminAuthorityUnavailable` may be firing.

**What it is.** Such a token acts as administrator only when the server can read the owner's `Administrator` grant
and recorded administrator group, and then the token's own row, at the time of the request. A read that cannot be
answered serves the request with role `user`, which admin-only routes refuse with `403` rather than `503`. Nothing
is cached, so the next request after the database recovers is decided normally.

**Where to look.** `yuzu_auth_token_admin_authority_total` in `/metrics`, by `result`:

- `unavailable` or `token_unavailable` rising: a database fault. The server log carries `SSO administrator token
  authority: the grant read could not be answered` or `... the token row read ...` or `... the account role read ...` (at most one line a minute for
  each). A failed account role read also logs `get_user_role: AuthDB lookup` and counts
  `yuzu_auth_get_user_role_store_error_total`. Check that the database is reachable and the connection pool is not exhausted (see
  [Postgres substrate unreachable](#postgres-substrate-unreachable)).
- Any other value rising: a definitive answer, not a fault. The meaning of each is in
  [the metrics reference](../user-manual/metrics.md). `no_group_fact` clears when the owner signs in again through
  OIDC with the configured administrator group.

**Recovery.** There is no data to repair. Do not edit `auth.users` to restore a token's authority.

## The last-Administrator guard counts a departed SSO administrator

**Symptom.** An `Administrator` grant held by a signed-in-through-OIDC principal (`oidc:...`) is counted by the
last-Administrator guard, and removing the last other administrator's grant is allowed, or
`PUT /api/v1/rbac/enforcement` reports a `post_transition_administrators` that includes a person who has left
the identity provider. Either way the guard is counting an account nobody can sign in to as an administrator.

**Cause.** The guard counts every `Administrator` grant whose `principal_id` names an active `auth.users` row. An
OpenID Connect sign-in provisions that row, and no product path deactivates it: SCIM deprovisioning revokes the
API tokens and sessions of the linked identity and denies its login, but leaves the row active. A SAML sign-in also writes a row, but it is
never counted. Nothing removes the grant either: a grant is deleted only by an explicit unassign.

**Find the principal.** List every account row that holds the `Administrator` grant (SSO rows have a `username` starting `oidc:`), and compare them with the identity provider:

```bash
psql "$YUZU_POSTGRES_DSN" -c \
  "SELECT u.username, u.is_active, u.last_seen_at
     FROM rbac_store.principal_roles pr
     JOIN auth.users u ON u.username = pr.principal_id
    WHERE pr.role_name = 'Administrator' AND pr.principal_type = 'user'
    ORDER BY u.username;"
```

**Remedies, in the order to prefer them.**

1. **In-band, while a counted administrator you trust remains.** Unassign the departed person's grant with the query
   form (`DELETE /api/v1/rbac/roles/Administrator/assignments?principal_id=<percent-encoded id>`, or the
   `unassign_rbac_role` MCP tool) and check that `removed` is `true`, then revoke the person's API tokens. This
   removes the grant; it does not deactivate the row, but a row with no grant counts for nothing.
2. **No trusted administrator is left (or enforcement is on and only SSO administrators remain).** Arm the
   break-glass account (see [Break-glass arm](#break-glass-arm-idp-outage-under---auth-modesso-only)) and sign in as
   it. With enforcement on, the assignment routes also need the caller's own `Administrator` grant on an active
   account, and a local `role=admin` account without that grant is refused with `403`. Insert the grant directly (see
   "If the guard refuses an action you intend" in [RBAC](../user-manual/rbac.md)), then grant `Administrator` to a
   local user and do remedy 1.
3. **Direct SQL, when neither is possible.** First check that another counted administrator, or a local `role=admin`
   account, will remain: deactivating the departed row can leave none. Then deactivate the departed principal's row so
   the guard stops counting it:

   ```bash
   psql "$YUZU_POSTGRES_DSN" -c \
     "UPDATE auth.users SET is_active = FALSE, idp_admin_group = NULL, idp_admin_asserted_at = NULL,
            updated_at = now()
       WHERE username = '<the oidc: principal id>';"
   ```

   Like the other direct SQL here this writes no audit row: record who ran it, when, why and who approved it. It does
   not end live sessions or API tokens (see [Sessions of deactivated accounts](#sessions-of-deactivated-accounts));
   revoke the tokens too. It does not remove the grant, so unassign it as well: a grant on a deactivated row counts for
   nothing but stays on record, and goes live again if the row is ever reactivated.

A grant is also never cleaned up when an identity provider reuses a subject, or a SAML NameID is reused: the new
holder inherits the old grant. Unassign it when the person leaves.

## What you cannot recover from

- **Lost `yuzu-server.cfg` and an empty `auth` schema.** The config is the seed
  for the admin account on first boot. If both are gone, start `yuzu-server`
  interactively on a terminal with no `yuzu-server.cfg` at the configured path
  (`--config`): it runs first-run setup, prompts for a new administrator and
  writes a fresh config. (There is no `--first-run-setup` flag; setup runs
  whenever the config file is absent and needs a TTY.)

- <a id="kek-permanently-lost"></a>**KEK permanently lost.** First, the server
  **will not start** on a database that still registers the lost version.
  Every boot verifies each registered KEK and stops with `kek_unresolvable`.
  The one-shot modes `--mfa-reset` and `--break-glass-arm` run after that check
  and fail the same way, and there is no supported way to deregister a KEK
  version. Without the key file, this database cannot be brought back by any
  supported means; it is usable again only with the key file restored from a
  backup. **Do not delete rows from `secrets.kek_meta` to force a start.** The
  server then mints a new key under the same version number, every secret
  sealed under the lost key (webhook secrets, plugin and runtime config
  secrets, offload credentials) becomes permanently undecryptable with no error
  at boot, and a key file you later find cannot be used (#5421). Take a
  `pg_dump` before you discard the database: it holds the audit log and
  configuration, but never restore it into a new install, because it registers
  the lost KEK. Otherwise you start over with a fresh database, and the CA in
  the same directory is usually gone too, which means a full agent
  re-enrolment. The Docker Compose case is worked through in
  `docs/user-manual/upgrading.md` (#5370). What the KEK does and does not
  protect:
  - **Not sealed under the KEK:** password hashes and MFA recovery codes are
    verify-only PBKDF2 hashes. They are lost only if you start over with a
    fresh database.
  - **Sealed, and unrecoverable without the key file:** TOTP secrets, so every
    enrolled user must re-enroll, and the other secret columns listed in
    `docs/user-manual/server-admin.md` "Key management (secrets KEK)", such as
    webhook signing secrets.
  - Any future envelope-encrypted column follows the same rule: re-enrollable
    or re-issuable by design, which is why ADR-0010 requires it.

  Do **not** delete the old key file until you are certain no backup you intend
  to honour still contains blobs wrapped under it.

- **Backups whose encryption key is lost.** Standard; nothing Yuzu-specific.

## Cross-references

- `docs/auth-architecture.md` — auth model, hardened mode, break-glass design
- `docs/user-manual/server-admin.md` — KEK lifecycle, rotation, secrets at rest
- `docs/adr/0006-server-postgresql-substrate.md` — fail-closed substrate
- `docs/adr/0010-secrets-at-rest-envelope-encryption.md` — envelope encryption
- `docs/postgres-store-playbook.md` — store authoring contract
- `docs/agent-privilege-model.md` — service accounts and sudoers
- `docs/ops-runbooks/engine-principal-store-recovery.md` — `engine:` namespace
