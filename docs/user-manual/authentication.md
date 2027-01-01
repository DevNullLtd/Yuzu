# Authentication

Yuzu supports multiple authentication methods: local password auth with session cookies, OIDC single sign-on, and API tokens for automation. All methods funnel into the same RBAC system once a principal is identified.

## Local Password Authentication

### First-Run Setup

On first launch, the server prompts interactively for admin credentials. These are stored in `yuzu-server.cfg` with PBKDF2-hashed passwords.

> **The config file is a seed, not the password store.** On the first boot against an empty PostgreSQL `auth` schema the server provisions the config file's admin into the AuthDB (`auth.users`). From then on the AuthDB row is the only credential that is checked at login: editing a hash in `yuzu-server.cfg` (or regenerating the file) no longer changes an existing account's password (#5274). Change or reset passwords in the product instead — see [Changing and resetting a local password](#changing-and-resetting-a-local-password).

```
$ ./yuzu-server
No admin account found. Let's create one.
Username: admin
Password: ********
Confirm:  ********
Admin account created.
```

### Login

Authenticate by posting credentials to `/login`. The server returns a `yuzu_session` cookie.

```bash
curl -s -c cookies.txt -X POST http://localhost:8080/login \
  -d "username=admin&password=s3cret"
```

On success the response is a `200 OK` with a JSON body `{"status":"ok"}` and a `Set-Cookie` header containing the `yuzu_session` token. **For users enrolled in TOTP MFA the response is HTTP 202** with body `{"status":"mfa_required","mfa_pending_token":"<opaque>","expires_in":120}` and no cookie — the operator must complete the challenge by posting the pending token + a 6-digit TOTP code (or a `XXXX-XXXX-XXXX-XXXX` recovery code) to `/login/mfa`, which then mints the session cookie. Under MFA enforcement (`--mfa-enforcement=admin-only|required`) an **un-enrolled** user instead receives a 202 with `{"status":"mfa_enrollment_required", ...}` and must enroll via `/login/mfa/enroll` first — distinguish the two 202 cases by the `status` field. See the [Multi-Factor Authentication (TOTP)](#multi-factor-authentication-totp) section below for the full flow. The `cookies.txt` file now contains the session cookie. Use it on subsequent requests:

```bash
curl -s -b cookies.txt http://localhost:8080/api/v1/me
```

```json
{
  "data": {
    "username": "admin",
    "role": "admin"
  },
  "meta": {
    "api_version": "v1"
  }
}
```

All REST API v1 responses are wrapped in this envelope. The `data` key holds the payload, and `meta` contains the API version. List endpoints also include a `pagination` key.

State-changing examples (POST, PUT, DELETE) that authenticate with a session cookie send a same-site `Origin` header (the scheme, host and port of the server you are calling); API-token requests do not need it.

### Changing and resetting a local password

Local accounts (created in Settings → User Management, by `POST /api/settings/users`, or the first administrator provisioned from the config file on first boot) have a password that can be changed in the product (#5342). SSO accounts (OIDC/SAML principals) and SCIM-provisioned accounts have no local password; their credentials are managed at the identity provider, and both routes below refuse them with `409` "not a local account". (First-run setup creates the administrator only, and the Windows installer no longer accepts `/OPERATOR_USER`/`/OPERATOR_PASS` (#5343): a second account written to the config file alone is never provisioned into the auth store and cannot sign in. A leftover config entry with no stored account is named in a warning at boot.)

**`yuzu-server.cfg` does not change a password (#5274).** Login reads the PostgreSQL auth store only. The config file seeds the first administrator into an **empty** database and is otherwise ignored for credentials, so editing it, regenerating it, or re-running the Windows installer does not change an existing account's password (the installer refuses `/ADMIN_PASS` on an upgrade). Because it re-seeds an empty database, a rebuild onto a fresh database brings back the password the file holds — change it in the product afterwards.

**Password policy.** A new password must be **12 to 1024 bytes** (UTF-8 bytes, not characters). The same bounds apply to account creation, and `/login` answers a password over 1024 bytes exactly like a wrong one (or `429` when a hashing lane is full), without hashing it.

**Change your own password.** In the dashboard: **Access → Users and roles → Your account → Change password**, or Settings → User Management → **Change password** on your own row (current password, new password, confirmation). Over REST: `POST /api/v1/users/me/password` with `{"current_password": "...", "new_password": "..."}`. Only a signed-in **local** dashboard session can do this — an OIDC/SAML session gets `409`, and an API, MCP, engine or service-scoped token gets `403`. If your account has MFA enrolled, a fresh step-up proof is required (see below).

- A wrong current password counts as a failed login attempt for [account lockout](server-admin.md#server-cli-flags), exactly like a wrong password at `/login`. Wrong password and locked account both answer `403` "current password is incorrect" — there is no lock-state oracle; the audit row records which it was. If the password could not be checked at all (the auth store could not be read, or the password changed at that moment), the answer is a retryable `503` and nothing counts toward lockout.
- **The new password and the sign-out of every session of the account — including the one you are using, and on every server in an HA cluster — happen in one step**, together with the audit record: all of it is saved, or none of it. No replacement session is issued: the response clears your cookie and you sign in again with the new password (the dashboard sends you to the sign-in page). If the change is refused or fails, nothing changed and your session still works. An unfinished MFA enrolment (a TOTP secret issued but never confirmed) is discarded (except the narrow revoked-session window described as R14 in [docs/auth-architecture.md](../auth-architecture.md)); an enrolled second factor is kept. API tokens are not affected.
- Under `--auth-mode=sso-only` only the configured break-glass account, and only while it is armed, can change its own password; any other local account — or the break-glass account once disarmed — gets `403` without its password being checked.

**Reset another user's password (admin).** In the dashboard: Settings → User Management → **Reset password** on any other local account's row (new password and confirmation). Over REST: `POST /api/v1/users/{username}/password` with `{"new_password": "..."}`. It requires a **durable Administrator**, checked the same way as RBAC role assignment — not an ordinary permission:

- With RBAC off, your own account (re-read from the auth store) must hold the `admin` role. An OIDC session whose admin role comes only from IdP group mapping does not qualify.
- With RBAC on, you must hold an `Administrator` grant as a user principal. A group-held grant, a JIT elevation, or a custom role holding `UserManagement:Write` does not qualify.

A caller who does not qualify gets `403` (`durable_admin_required`); if the stores cannot confirm your authority, `503`. The same rule applies whatever the target's role. The request must come from an interactive dashboard session (tokens of every kind are refused) and passes the shared MFA step-up gate (a fresh proof when you are MFA-enrolled; a SAML session is refused `403` there, as SAML has no MFA attestation yet, unless `--mfa-step-up-window-secs` is `0` or less, which lets SAML sessions through on the 60 ordinary step-up routes).

- You cannot reset your **own** password this way (`403`); use the change route above, which requires your current password.
- You cannot reset the configured break-glass account (`403`): it is re-keyed out of band, or by signing in as it while armed and changing its own password.
- In one step, all-or-nothing together with the audit record: the new password is written, every dashboard session of the target is signed out, an unfinished MFA enrolment is discarded (except the narrow revoked-session window described as R14 in [docs/auth-architecture.md](../auth-architecture.md)), and any lockout on the account is cleared (`lockout_cleared` is `true` only when there was a lockout to clear). A refused or failed reset changes nothing. **The target's API tokens are NOT revoked**; the response reports how many are still active (`api_tokens_active`, or `null` with `api_tokens_unknown` when it could not tell), and the dashboard toast says so.
- **If the account may be compromised**, a reset alone is not enough: an attacker may hold an **enrolled** second factor (a reset deliberately keeps an enrolled TOTP secret and its recovery codes) and API tokens. Also clear MFA on the server host with `yuzu-server --mfa-reset <username>` (see [Emergency MFA disable](../ops-runbooks/auth-db-recovery.md#emergency-mfa-disable-break-glass)) and revoke the account's tokens with `DELETE /api/v1/tokens/{id}`. `--mfa-reset` removes the enrolled second factor and its recovery codes and leaves the account **password-only**: the user is walked through a fresh enrolment at their next sign-in only when `--mfa-enforcement` covers them (`required`, or `admin-only` for an admin account). Under the default `optional` nobody is prompted — an admin re-enrols in Settings → Security and sign-in → Two-factor sign-in, and a non-admin account has no self-service enrolment page (#5353), so it stays password-only until enforcement is turned on.

**Both routes:** the request must come from the dashboard's own origin (`Origin`/`Referer` checked; `403` otherwise) with `Content-Type: application/json` (`415` otherwise); the password is never logged, audited or echoed back. Setting the **same** password as the current one is accepted: it is stored with a fresh salt and, like any change or reset, signs out every session of the account. The change is recorded as `user.password_change` (self) or `user.password_reset` (admin) in the same database transaction as the change: if that audit row cannot be written, nothing is changed and the request fails with `503` (`audit_unavailable`, `Sec-Audit-Failed: true`) — there is no "changed but unrecorded" state. A `503` from either route means nothing was changed unless the server lost contact with the database at the very moment of saving; a successful sign-in with the new password confirms the change, which is then audited too. There is deliberately **no MCP tool** for either action — see `rest-api.md` for the full contract and the parity exception (#5357 tracks a temporary-password reset tool).

Non-admin users cannot open Settings. A signed-in user changes their own local-account password from **Access → Users and roles → Your account → Change password**, which calls `POST /api/v1/users/me/password`. In the dialog, a refusal (wrong current password, a new password outside 12 to 1024 bytes) keeps it open with the server's message and clears the password fields. Single sign-on accounts have no local password, so the panel offers no Change password for them. When the server asks for a second-factor code, the dialog asks for it in place and repeats the change once; for a session that signed in with single sign-on, the dialog instead explains that you must sign in again at your identity provider and repeat the action afterwards (the original action is not replayed).

### Multi-Factor Authentication (TOTP)

Yuzu supports RFC 6238 TOTP (Time-based One-Time Passwords) as a second factor for operator login. Works with every standard authenticator app (Google Authenticator, 1Password, Authy, Microsoft Authenticator). SOC 2 CC6.6 — see `docs/auth-mfa-design.md` for the full design.

#### Enrollment

1. Sign in as an admin. Navigate to **Settings → Security and sign-in** and find the **Two-factor sign-in** panel.
2. Click **Set up two-factor**. The server generates a fresh 20-byte secret and renders it as an **inline QR code** in the page, plus the base32 secret and `otpauth://` URI as text for manual entry — a one-time reveal (`Cache-Control: no-store` is set so the response will not be cached by browsers or proxies).
3. Scan the QR code with your authenticator app, or type the base32 secret in manually if you can't scan.
4. Enter the next 6-digit code shown by your authenticator app and click **Confirm**.
5. The server confirms enrollment and reveals 10 single-use recovery codes in the format `XXXX-XXXX-XXXX-XXXX` (80 bits of entropy). **Save the codes somewhere safe** — they are shown exactly once.

   If the server cannot draw random numbers at that moment, it refuses the enrolment, issues no codes and leaves you not enrolled; retry later. See [Random-number failure during MFA enrolment](security-hardening.md#random-number-failure-during-mfa-enrolment).
6. From now on, every login by this account will prompt for a TOTP code after the password.

The confirming code counts as a fresh step-up proof, so a just-enrolled administrator can regenerate recovery codes or disable two-factor straight away, but only inside the factor-credential window (`min(--mfa-step-up-window-secs, 300)` seconds, 300 when the setting is `0` or less; default 300 s) and only from the session that confirmed. Any other session, and this one once the window has passed, needs a fresh proof (see the next two sections). The session is stamped only while it is still your stored session at the moment of the commit; a session that ended in that instant, a factor that changed again, a database clock that stepped back, or a store failure leaves it unstamped, which `mfa.enroll.verified` records in its detail (`step_up_proof=stamped` or `step_up_proof=not_stamped`; `not_stamped;factor_changed` when the factor changed again while the code was being confirmed, `not_stamped;verification_future_dated` when the database clock stepped back in between). The proof is stored with the generation of the factor just enrolled, so it counts as belonging to that factor straight away.

**Confirming needs a live session.** Before the confirming code can enrol the account, the server checks that your session is still a valid stored session. If it is not (it ended, was signed out by an administrator or a password change, or was never stored), **Confirm** answers `401` with the message "Your session is no longer valid. Nothing was enrolled; sign in again." and the audit row `mfa.enroll.failed` has detail `session_not_durable`. Confirming is possible only from a signed-in browser session: an API-token caller, or any request with no session cookie, is refused `401` with "This action needs a signed-in browser session. Nothing was enrolled." (same detail). API tokens could confirm an enrolment in earlier builds; they no longer can. If the session store cannot be read, it answers `503` with `Retry-After: 5` and the message "Session store is temporarily unavailable. Nothing was enrolled; retry shortly." (detail `session_store_unavailable`). In every case nothing is enrolled, no recovery codes are issued and the pending secret is left as it was. After a `401`, sign in again, press **Set up** (it shows the same pending secret again) and type a current code from the same authenticator entry; the code you typed before has probably rotated, because codes change every 30 seconds. After the `503` the form stays open and a current code works on retry. The check applies when a session store is configured, and it is made just before the enrolment commits, not inside it: a session that ends in that instant still leaves the account enrolled, with the session simply not stamped (`step_up_proof=not_stamped`), and you sign in again.

#### Login with MFA enrolled

Browser flow: the login page automatically detects the 202 response and swaps to a TOTP code prompt. Programmatic / `curl` flow:

```bash
# Step 1 — post credentials. Response is 202 + mfa_pending_token if MFA enrolled.
curl -s -X POST http://localhost:8080/login \
  -d "username=admin&password=s3cret"
# {"status":"mfa_required","mfa_pending_token":"abc…64hex","expires_in":120}

# Step 2 — post the pending token + TOTP code (or a recovery code) to /login/mfa.
curl -s -c cookies.txt -X POST http://localhost:8080/login/mfa \
  -d "mfa_pending_token=abc…64hex&code=123456"
# {"status":"ok"}  — cookies.txt now has the session cookie.
```

Recovery codes work on the same endpoint — paste the `XXXX-XXXX-XXXX-XXXX` form. The server distinguishes by shape: exactly 6 ASCII digits is interpreted as TOTP, anything else routes through recovery-code validation. Each pending token allows at most 5 attempts before being invalidated.

#### Regenerating recovery codes

Settings → Security and sign-in → Two-factor sign-in → **Regenerate recovery codes**. The 10 prior codes (consumed or not) are deleted atomically and 10 fresh codes are revealed.

This is a step-up-gated route: an MFA-enrolled account needs a proof no older than the step-up window that belongs to the factor enrolled now (see "Step-up on high-risk surfaces"). This route and Disable are the two *factor-credential* rows: the window is `min(--mfa-step-up-window-secs, 300)` seconds, and 300 when that setting is `0` or less, so `--mfa-step-up-window-secs=0` does not switch them off. Only a signed-in local session can use them: an API token, an SSO identity and an engine principal are refused `403` (`managing an account's second factor requires a local interactive session`). The Settings MFA panel cannot yet prompt for a code. When the proof is stale the button shows an error toast ("MFA step-up required") and nothing changes; sign in again once the window has passed (a fresh MFA login carries a fresh proof), or `POST /login/mfa/stepup` on the same session cookie, then retry. If the account's factor changes while the request is in flight (for example another session disabled MFA and enrolled again), the request is refused `409`, nothing is regenerated and the page asks you to reload; the new factor's codes are untouched. The audit row is `mfa.recovery_codes.generated` with result `denied` and detail `reason=factor_changed expected_gen=<n>`.

#### Disabling MFA

Settings → Security and sign-in → Two-factor sign-in → **Disable two-factor**. Clears the secret + all recovery codes. After disable, the user falls back to password-only login. Disabling also ends every session of the account, the one you are using included, so the browser is sent to the landing page and you sign in again; API tokens are not ended. The factor clear, the deletion of the recovery codes, the end of the sessions and the audit outcome row are one all-or-nothing step: if any part fails, nothing changes, the factor stays enrolled and every session stays signed in, and the page answers `503` with a toast ("Could not confirm MFA was disabled; it may not have been changed. Check its state.") and the message "Could not disable MFA. It may not have been changed; check its state and try again. If you were signed out, sign in and check its state." The wording is hedged because of one rare case, a database connection lost at the very moment of commit, where the disable may have gone through although the server could not confirm it; if you were signed out, it did. **Cancel setup** on an enrolment you never finished clears no usable factor, so it ends no session and does not sign you out.

The disable is audited in two phases: an `mfa.disabled` row with `result=attempted` is written before anything changes, and if the audit store does not accept it the response is `503` with `Sec-Audit-Failed: true` and `Retry-After: 5`, the message "Audit store unavailable; MFA was not changed." is shown as a toast on both Settings pages (an error toast has a close button; on Security and sign-in the message also appears in the Two-factor sign-in panel) and nothing is cleared. Retry once the audit store has recovered, or tell the operator that it needs attention. The outcome row is written inside the same all-or-nothing step as the clear: if the audit store cannot take it, the disable is rolled back and the response is the same `503` with `Sec-Audit-Failed: true`, with MFA unchanged and no `error` audit row (only the `attempted` row remains).

**Do not disable MFA on the armed break-glass account while the identity provider is unavailable.** Disabling it signs the actor out, and under `--auth-mode=sso-only` the account can no longer sign in until a factor is enrolled again, which needs a standard-mode restart (see the [recovery runbook](../ops-runbooks/auth-db-recovery.md#emergency-mfa-disable-break-glass)).

This route is step-up-gated in the same way as regeneration, with the same limit: the Settings MFA panel cannot yet prompt, so a stale proof shows an error toast and the secret stays in place until you sign in again or step up with `POST /login/mfa/stepup`. The same local-session-only rule and the same `409` apply: if the factor changed after the request was admitted, nothing is cleared and the page asks you to reload (audit `mfa.disabled`, result `denied`, detail `reason=factor_changed expected_gen=<n>`). Cancelling an unfinished enrolment is refused the same way if the account was enrolled in the meantime, so a cancel can never remove a factor that did not exist when it was requested.

#### Recovery when locked out

If a user loses both their authenticator and all 10 recovery codes (or is locked out by MFA enforcement), an operator clears their MFA on the server host with the audited break-glass command `yuzu-server --mfa-reset <username>`, which also ends every session of the account (API tokens are untouched). See `docs/ops-runbooks/auth-db-recovery.md` "Emergency MFA disable" for the full procedure (it writes an `mfa.reset.breakglass` intent row before it clears anything, and an outcome row inside the same all-or-nothing transaction as the clear and the session delete; a direct-SQL fallback is documented for hosts without the binary).

If nobody can sign in or enrol and the cause is the host's random-number generator rather than a lost authenticator, `--mfa-reset` does not help (it clears an enrolment, and the blocked account has none). See [MFA enrolment refused: random-number failure](../ops-runbooks/auth-db-recovery.md#mfa-enrolment-refused-random-number-failure-503).

#### Configuration flags

| Flag | Default | Description |
|---|---|---|
| `--mfa-enforcement` | `optional` | `optional`: login never requires it; an administrator can enrol its own account in Settings, but the Settings enrolment routes are administrator-only, so a non-admin cannot enrol itself (see [Enrolling a non-admin approver](../ops-runbooks/auth-db-recovery.md#enrolling-a-non-admin-approver)). `admin-only`: an admin without MFA must enroll before login completes. `required`: every role must enroll. Under `admin-only`/`required` an un-enrolled login is redirected through TOTP enrolment (`POST /login/mfa/enroll`) before a session is minted; the startup log emits an `INFO` line naming the active mode. **Breaking:** in releases before this one these values were accepted but a no-op: see `docs/user-manual/upgrading.md` before enabling. For SSO users see "MFA on SSO sessions" below: your IdP must assert an `amr` MFA method. |
| `--mfa-step-up-window-secs` | `300` | Seconds after a TOTP proof during which high-risk endpoints accept the session as "stepped up" without re-prompting. Set to `0` to disable the stale-proof requirement on the 60 ordinary gated endpoints (escape hatch, emits a startup `WARN`); JIT elevation (`POST /api/v1/elevate` and the elevation-eligibility routes) keeps a 300s window. While it is `0` or less no stale proof is refused on those 60 (so none is recorded), and the SAML refusal and the authentication-store read are skipped as well, so a SAML session also passes them; engine denials and the unwired-store `503` still apply and are recorded. It does **not** switch off two other things. The two factor-credential rows (`POST /api/settings/mfa/recovery-codes` and `/disable`) always require a local session and a proof made within the approver window (300 seconds when this is `0` or negative, otherwise the smaller of this value and 300), and a SAML, OIDC or token session is refused `403` there. Approval approve/reject likewise always require an enrolled factor and a proof inside that window, and still refuse a SAML session, see "Approver MFA requirement" below. |
| `--mfa-login-pending-secs` | `120` | Lifetime of the intermediate `mfa_pending_token` between password success and TOTP submission. The pending state lives in process memory and is lost on server restart. |

Each flag also accepts the matching `YUZU_MFA_*` environment variable.

#### Audit verbs

Every MFA state transition emits an audit row (`docs/user-manual/audit-log.md` lists the full vocabulary). The verbs are:

- `mfa.enroll.initiated` — secret generated, awaiting verify
- `mfa.enroll.required` — `POST /login` blocked an un-enrolled login under enforcement and issued an enrollment-pending token (PR 3)
- `mfa.enroll.verified`: first code accepted; enrollment is live (Settings or the `POST /login/mfa/enroll` bootstrap). A Settings confirm also stamps a step-up proof on the confirming session, recorded in the detail as `step_up_proof=stamped` or `step_up_proof=not_stamped`
- `mfa.enroll.failed` — first code rejected (Settings or login bootstrap). A Settings confirm refused before the code is checked because the caller's session is not a stored session records detail `session_not_durable` (`401`), or `session_store_unavailable` (`503`) when the session store could not be read; nothing is enrolled either way
- `mfa.enroll.race` — an already-enrolled account (a concurrent verify won the race); audited distinctly from a rejected code, kept out of the bad-code population (#3777, CC7.2)
- `mfa.enroll.cancelled` — the pending enrolment secret the first code was checked against was no longer the stored one when the enrolment was committed, so nothing was enrolled (#3808). The cause is not distinguished (a disable, a fresh enrolment, the stale-provisional sweep, `--mfa-reset` or a key rewrap all look the same), so the row names none. Audited apart from a rejected code and from a store outage. `POST /login/mfa/enroll` answers `409` and the pending token is spent: sign in again to start over
- `mfa.disabled` - an administrator cleared their own factor from Settings; `principal` and `target_id` are the account, and the row is attributed to the acting session even though that session was just deleted. A disable leaves two rows, ordered by the audit `id`: an intent row with `result=attempted` and detail `MFA clear requested via Settings`, written before anything changes (if the audit store does not accept it the request answers `503` and nothing is cleared), then the outcome row. A successful clear writes its `ok` row in the same transaction as the clear, so the row exists exactly when the clear committed. Outcome detail `sessions_ended=<n>` counts the account's sessions ended by it, the caller's included (`ok`); `no verified factor to clear` (`ok`) when an unfinished enrolment was cancelled, which ends no session; `denied` + `reason=factor_changed expected_gen=<n>` when the account's factor changed after the request was admitted (nothing was cleared); `error` + `disable failed` when the store failed or the account went away mid-request (`503`, nothing was changed); `error` + `blocked: mfa_enforcement=<mode>` when the self-target guard refuses a disable under enforcement. There is no `partial` outcome. If the outcome row cannot be stored, the clear is rolled back and the request answers `503` with `Sec-Audit-Failed: true`. An `attempted` row with no outcome row therefore means the clear did not happen and the factor is intact; the one exception is a connection lost at the instant of commit, where the clear and its `ok` row may both have landed. `sessions_ended` counts the durable session rows deleted, expired rows not yet reaped included.
- `mfa.login.required` — `POST /login` returned a 202 pending challenge
- `mfa.login.verified` — `POST /login/mfa` TOTP accepted, session minted
- `mfa.login.failed` — `POST /login/mfa` rejected the code or the pending token
- `mfa.recovery_codes.generated` — 10 codes issued (enrollment or rotation)
- `mfa.recovery_code.used` — one code consumed on login
- `mfa.step_up.required`: a step-up-gated endpoint refused the request (PR 2). The most common cause is a `401` because the session's MFA proof was stale. A row written by the central step-up check always has `result=error`, whatever the refusal (a policy denial is not `result=denied`). For a stale or absent proof its detail is `user=<name> age_secs=<n> window_secs=<n> cid=<id> stage=pre_authz`, where `age_secs` is `-1` when the session has no proof at all. A proof refused for its binding rather than its age appends ` reason=<token>` after `window_secs`: `mfa_proof_missing` (the session has no stored proof), `proof_factor_unbound` (the proof carries no factor generation) or `proof_factor_mismatch` (it belongs to a factor that has been replaced); `age_secs` is then the stored proof's age on the database clock, or `-1` when there is none. Every other refusal reads `user=<name> reason=<token> cid=<id> stage=pre_authz`, the token saying which refusal it was (`auth_store_unwired`, `mfa_status_unavailable`, `chokepoint_exception` for an unexpected failure inside the check itself, which is answered `503` and fails closed, `saml_session_no_mfa_this_release`, `engine_principal_denied` for an engine principal refused `403`, `mfa_proof_unavailable` and `mfa_binding_unenforced` for a local binding decision that could not be made (`503`: the stored proof could not be read, the session store's rebind guard is not in force, the account's factor generation is not positive, or the account-store trigger is not observed in force), `factor_credential_requires_local_session` for a non-local session on a recovery-code or MFA-disable row (`403`); `step_up_class_unsupported` is reserved for a route class that has no evaluator yet and is never written today). `cid` is the `X-Correlation-Id` response header and the body's `correlation_id`, so a refusal an operator was shown joins to its row. The gate that the three JIT-elevation routes apply in their own handler, and the unwired-store refusal made inside a handler, write the same fields without `cid=` and `stage=`. The row is best effort: it is lost if the audit store is also down, and the request with no session at all (a defensive branch, since pre-routing answers anonymous requests first) is counted in the metric but writes no row
- `mfa.step_up.passed`: `POST /login/mfa/stepup` accepted, session's MFA proof refreshed (PR 2). A proof is also granted by a Settings enrolment confirm, which writes no `mfa.step_up.passed` row: its evidence is the `step_up_proof=stamped` detail of `mfa.enroll.verified`
- `mfa.step_up.failed`: `POST /login/mfa/stepup` rejected the code (PR 2), or accepted it but could not leave a bound proof on the session (#6079): the detail is then `verification_future_dated` (the database clock stepped back after the code was checked), `factor_changed_during_step_up` (the account's factor changed while the code was being verified; the proof is cleared), `step_up_proof_store_error`, `step_up_proof_invalid` or `session vanished during step-up`; the answer is `401`, except for `step_up_proof_store_error` (the code was valid but the session store could not record it), which is a `503` with the message "Your code was accepted but could not be recorded. Wait for the next code and try again." and no `retry_after_ms` (the code is spent, and a retry with the same code is a `401` replay), and nothing is admitted
- `mfa.reset.breakglass` - MFA enrolment cleared via `yuzu-server --mfa-reset <username>`; principal is the OS account that ran the CLI (not an authenticated session). A reset leaves two rows, ordered by the audit `id`: an intent row with `result=attempted` and detail `MFA clear requested via --mfa-reset CLI (os_identity=<account>)`, written before the factor is touched (if the audit store does not accept it the command exits `1` with `error: audit store did not accept the intent row; nothing was changed`), then the outcome row. The outcome `detail` ends `(os_identity=<account>, sessions_ended=<n>)`, where `<n>` is the number of the account's durable sessions the command deleted, with `result=success`; the row is written in the same transaction as the clear, so it exists exactly when the clear committed. There is no `partial` outcome: when the clear, the session delete or the outcome row fails, everything rolls back, nothing is changed, the command exits `1` and a best-effort `result=error` row says why (a detail naming that nothing changed: the session store did not open, no active account, the audit store refused the outcome row, or the transaction rolled back). The one exception is a connection lost at the instant of commit: the `rolled back` message then asks you to check the account's status before re-running. Written to the audit store (Postgres) even when the server is not running in serving mode (#1226)

`auth.login` is also emitted on every successful MFA login alongside `mfa.login.verified` / `mfa.recovery_code.used`, so SIEM rules keying on `auth.login` for session-creation parity stay correct across password, OIDC, and MFA flows.

#### Step-up on high-risk surfaces (PR 2)

A fresh MFA proof is required on 62 named high-risk routes before the mutation lands (60 ordinary rows and the 2 factor-credential rows, recovery-code regeneration and MFA disable), for MFA-enrolled local accounts and OIDC sessions per `--mfa-enforcement`; un-enrolled accounts and API-token and MCP-token callers pass, except on the two factor-credential rows, which refuse every non-local session `403`; engine principals are denied. The routes are: token mint/revoke/rotate/confirm, admin session revoke, software package create / deployment start, Guardian rule create/update/delete/push, the Guardian policy-generation raise (`POST /api/v1/guaranteed-state/policy-generation/raise`) and Guardian dashboard guard update/delete, Guardian Baseline create, update, deploy and delete (`POST /api/v1/guaranteed-state/baselines`, `PUT /api/v1/guaranteed-state/baselines/{baseline_id}`, `POST /api/v1/guaranteed-state/baselines/{baseline_id}/deploy`, `DELETE /api/v1/guaranteed-state/baselines/{baseline_id}`), the full engine-principal lifecycle (create/delete, credential mint/rotate/confirm, role grant/revoke, transfer-owner), RBAC role assignment and unassignment and the RBAC enforcement toggle, account unlock, local password change and admin password reset, user delete, user role change, config key update (`PUT /api/v1/config/{key}`), registered CRL source registration, replacement, removal and anti-rollback reset (`POST /api/v1/crypto/revocation-sources`, `PUT` and `DELETE /api/v1/crypto/revocation-sources/{id}`, `POST /api/v1/crypto/revocation-sources/{id}/reset-high-water`), the removals feed epoch bump (`POST /api/v1/inventory/removals/epoch-bump`), outbound request submit, batch submit, cancel, resolve and replay and outbound connection create, replace, delete, pause, resume and credential stage, promote and discard (`/api/v1/outbound/requests` and `/api/v1/outbound/connections`), the outbound pack import (`POST /api/v1/outbound/packs`), approval approve and reject (`POST /api/approvals/{id}/approve|reject`, see [Who can approve](instructions.md#who-can-approve); these two also apply the stricter [approver rule](#approver-mfa-requirement-6079) inside the handler, on top of this check), and the Settings page's MFA recovery-code regeneration and MFA disable. The three JIT admin-elevation routes apply the same check in their own handler, with a 300s window when `--mfa-step-up-window-secs` is `0` or less (the global window is used when it is positive), so elevation always requires a fresh proof. Other mutating routes and all MCP tools are not MFA-step-up gated in this release: MCP tools apply no MFA step-up, and the supervised tier and approval tickets are the control. If the proof is older than `--mfa-step-up-window-secs`, the endpoint returns HTTP `401` with an A4 envelope:

```json
{
  "error": {
    "code": 401,
    "message": "MFA step-up required",
    "correlation_id": "req-...",
    "retry_after_ms": null,
    "remediation": "POST /login/mfa/stepup with current TOTP code or a recovery code, then retry"
  },
  "meta": {
    "api_version": "v1",
    "mfa_step_up_required": true,
    "challenge_url": "/login/mfa/stepup"
  }
}
```

The dashboard handles this envelope in three different ways, depending on how the control sends its request:

- **htmx requests in the Console shell** (the main dashboard page): the page script intercepts a `401` envelope and raises a native browser prompt (`window.prompt`, not a modal) for the TOTP or recovery code, posts it to the envelope's challenge URL, shows a browser alert if the code is refused, and replays the request on success. No control in the Console shell calls a step-up-gated route today, so you will not see this prompt in the shipped dashboard. A refused htmx request also carries an error toast (on a `/api/v1/` route as well as a dashboard one; never on MCP); toasts are never removed automatically, so one stays on screen after a successful retry (cosmetic).
- **fetch-based dialogs** (the Guardian page's Edit and Delete controls, which call `POST /fragments/guardian/guard/{id}/update` and `/delete`): there is no toast. On a `401` envelope the dialog opens a nested "Confirm it is you" modal asking for the code. A wrong code shows "That code was not accepted. Check it and try again." inside the modal; Cancel returns to the original dialog with the error "MFA step-up required"; a valid code replays the original request. A `403` or `503` refusal (a SAML session, or the authentication store unavailable) is shown inside the dialog as the server's message (for example "authentication store is temporarily unavailable"), with no prompt.
- **The Settings MFA buttons** (regenerate, disable) and the other Settings htmx buttons on gated routes (including Users > Revoke sessions, which calls `DELETE /api/v1/sessions`): no prompt. A stale proof shows only the error toast "MFA step-up required" (see "Regenerating recovery codes"), and a second click stacks another toast. The one exception on the Settings page is the local password change and reset forms: they use `fetch` and raise their own native prompt for the code.

**The proof belongs to the factor it was earned with (#6079).** For an MFA-enrolled local account the check also reads the proof stored with the session and requires it to belong to the factor enrolled now. If you disable MFA and enrol again, or an administrator resets the factor with `yuzu-server --mfa-reset`, every earlier proof stops counting, and the next gated request is a `401` that asks you to prove again with `POST /login/mfa/stepup`; nothing else changes for you. The audit row for such a `401` names the cause in `reason=` (`mfa_proof_missing`, `proof_factor_unbound`, `proof_factor_mismatch`). If the stored proof cannot be read, the database trigger that makes the binding possible is not observed in force, or the account is enrolled but its factor generation is not positive (a tampered row, or an account in a database an earlier build wrote, which this build does not support: it is refused until `yuzu-server --mfa-reset <user>` clears its factor and, under `--mfa-enforcement=required`, or `admin-only` for an administrator, the user enrols again at next sign-in), the answer is `503` with the message "this account's second-factor state cannot be verified; if it persists, ask an administrator to follow the MFA binding enforcement runbook" (and `mfa_step_up_required: false`, since proving again cannot help) and `reason=mfa_proof_unavailable` or `reason=mfa_binding_unenforced` in the audit row; re-proving cannot clear it. The message carries the step to take (ask an administrator to follow the MFA binding enforcement runbook), because some screens show only the message. The remediation says that retrying helps only if the read failed transiently, that an account whose factor generation is not positive is reset by an administrator with `yuzu-server --mfa-reset <user>` after checking, and that otherwise the administrator restores the MFA binding triggers and restarts per the runbook. The two tokens split by store: `mfa_binding_unenforced` is the account-store trigger (`auth.users`); the session store's own guard (`session_store.sessions`) appears to a local session as `mfa_proof_unavailable` (counted on `yuzu_auth_session_store_degrade_total{op="rebind_guard"}`), and SSO sessions are not affected by it; a non-positive factor generation is also `mfa_proof_unavailable`, decided after the unenforced case. These three causes persist until an operator repairs them (restoring the triggers and restarting, or repairing the account's MFA state), so at the approver routes they carry no `retry_after_ms`; an inconclusive catalog check, or an unreadable enrolment or stored-proof read, is transient and keeps `retry_after_ms: 5000`. The central check uses the same message for the persistent and the transient causes, so the message alone does not say which one you have: the audit `reason=` token, the server log, the `yuzu_auth_mfa_binding_enforcement_ok` gauge (it shows only the sticky not-in-force case, not an inconclusive validation) and the generation query (`mfa_factor_gen <= 0`, which shows only accounts with a non-positive generation) tell them apart (see the [recovery runbook](../ops-runbooks/auth-db-recovery.md#mfa-binding-enforcement-failed)). Do not run `--mfa-reset` for an account on the strength of this message alone. A SIEM rule for this condition must key on both tokens (see the [recovery runbook](../ops-runbooks/auth-db-recovery.md#mfa-binding-enforcement-failed)). A sign-in or a step-up whose code was verified but whose factor changed before the session could be written is refused `401` and has to be repeated. For a local session the check also holds the proof to the window on the database clock, to the millisecond, as well as on the server's own monotonic clock, so a paused virtual machine cannot extend a proof.

Programmatic clients should:

1. Detect the `401` + `meta.mfa_step_up_required == true`. Do not key on `mfa_step_up_required` alone: the plain `503` store-unavailable envelope also carries it as `true` (with no `challenge_url`). Treat that `503` (message "authentication store is temporarily unavailable") as "retry shortly" only while `error.retry_after_ms` is a number (`5000`); on `null` there is no retry hint, so stop and ask an administrator. A `503` whose message reads "this account's second-factor state cannot be verified" carries `mfa_step_up_required: false` and the same field: retry only on a number, and on `null` do not loop (the cause may still clear by itself when it is an inconclusive trigger validation, otherwise it will not clear until an administrator acts; see "The proof belongs to the factor it was earned with" above). Prompt for a code only on a `401`.
2. POST `code=<6-digit TOTP or recovery code>` (form-encoded) to `meta.challenge_url` (`/login/mfa/stepup` by default) on the same session cookie.
3. On `200 OK`, retry the original request — the session is now "stepped up" for `--mfa-step-up-window-secs` seconds.

API token / MCP token principals **pass the step-up check without a proof** on the 60 ordinary rows: the token itself was issued as a long-lived bearer credential through an authenticated session and does not re-prompt. The 2 factor-credential rows (recovery-code regeneration and MFA disable) accept a local session only and refuse a token with `403`. Engine principals are refused with `403` on every route the central check enforces, regardless of their grants and even with the step-up window disabled, once their credential resolves: they have no MFA factor to prove and no operator to prompt. During a database outage the pre-routing authentication cannot resolve the credential (an engine token reads the store on every request; a cookie session is served from the validation cache for about 30 seconds of a stall and is in the same position only once that cache lapses), so the request is answered as an unauthenticated one, `401` `unauthorized` (a JSON body on `/api`, `/events` and `/mcp` and the paths under `/api/` and `/mcp/`; other paths, such as `/fragments/`, get a redirect or `HX-Redirect`), without the step-up envelope, the engine quota or a step-up audit row; the denial itself never reads the MFA store. The checks that answer an engine first are the pre-routing gates (on-behalf rejection, the rate limit, the `401` for no session, the engine quota `429`) and the unwired-store `503` described below. The denial is audited as `mfa.step_up.required` (`result=error`, `reason=engine_principal_denied`); on these 62 routes it replaces the per-route handler denial row (`result=denied`, detail `engine_session_denied`), which is no longer written. Step-up therefore only ever asks a session-cookie principal for a proof. **Exception: approval approve and reject do not accept a bearer credential at all.** An API-token or MCP-token session passes the central check but is then refused `403 approver_assurance_required:<reason>` by the route, and the MCP tools `approve_request` / `reject_request` always return a typed refusal (the MCP transport runs no step-up); human review requires an interactive cookie session. These two routes also apply the stricter [approver rule](#approver-mfa-requirement-6079) on top of the central check: the central check passes an account with no enrolled factor and honours a disabled window, and the approver rule does neither. Under `required` (and under `admin-only` for an admin), an OIDC session without an MFA-method `amr` gets `401` and loops through re-sign-in at every step-up endpoint, approval included (see "MFA on SSO sessions" below).

**Order of checks and failure modes.** The central check runs after the session is resolved and after the server-wide same-site check, and before the route's own authorization and its own same-site copy, so a request is answered in this order: `401` (no session) → for a cookie session, `403` `cross-site request refused` when the `Origin`/`Referer` is cross-site or absent (token callers skip this) → the step-up outcome (which reads neither header) → the route's own checks (for approve and reject these include the [approver rule](#approver-mfa-requirement-6079)). An over-cap request body, or one over its route class's JSON value budget, is refused `413` before step-up (the body cap and the value budget run just before it, once the body is read). The step-up outcomes are: `401` with the envelope above (stale or absent proof), `403` (a SAML session, see [SAML 2.0 SSO](#saml-20-sso); or an engine principal), and `503` when the authentication store reports itself unavailable or the stored second factor cannot be decrypted (the body of the plain store-unavailable `503` still carries `meta.mfa_step_up_required: true`, with no `challenge_url`; every refusal of the central check carries `error.retry_after_ms`, `5000` where a retry may clear it and `null` where there is no retry hint (a cause only an administrator repairs, or one this gate cannot tell from a transient one), and a client retries only on a number, because re-proving cannot help; the `503` whose message reads "this account's second-factor state cannot be verified" carries `false` and is persistent until an administrator acts when its cause is an account with a non-positive generation or a trigger not in force; a client prompts for a code only on a `401`). Any other failure to read the enrolment state is a `401` whose remediation says the authentication store is unavailable. A server with no wired authentication store answers `503` on these routes for any caller, a disabled window and a token caller included; the check cannot tell what it would be passing, so it never passes. A store that is wired but unreadable answers `503` to local (password) sessions only, the one class whose enrolment is read from it. An MFA-enrolled non-administrator who calls an administrator-only route directly is therefore asked to step up first and then receives the route's `403`. A refused htmx button shows an error toast, whether its route is under `/fragments/`, `/api/settings/` or `/api/v1/`; a refused fetch-based dialog (the Guardian page's Edit and Delete) shows the server's message inside the dialog instead, as described above. The server refuses to start (exit status `1`) when a build registers a mutating route that is not classified in the step-up table; the log names each method and pattern. That can only happen on a fork or custom build, since every stock build is checked before release. **SAML-only deployments:** a SAML session cannot satisfy step-up in this release (the audit reason is `saml_session_no_mfa_this_release`; see #4935), so a SAML operator receives `403` on all 62 routes (unless `--mfa-step-up-window-secs` is `0` or less: the disabled window is checked before the SAML refusal, so SAML sessions then pass the 60 ordinary routes at the central check, though approval approve and reject still refuse a SAML session with `approver_assurance_required:saml_mfa_unsupported`; the two factor-credential rows refuse a SAML session whatever the window) and has no session route to any of them. The `403` remediation says SAML sessions cannot satisfy step-up in this release (re-authenticating does not help) and to use an existing untiered, unscoped API token where the route accepts one, or ask an administrator; a SAML session cannot mint a token, and a token helps only on a route that accepts a token session.

#### Approver MFA requirement (#6079)

The generic gate can only ask for a factor the account has, so it passes an account with no enrolled factor. Approve and reject therefore enforce a stricter rule of their own. The session must be interactive (local or OIDC) and its own identity must show a recent second-factor proof; nothing is looked up by username for an SSO identity, so a local account that happens to share a name with an SSO user is never consulted.

Both routes are among the 62 routes the central step-up check covers, and that check runs first. With `--mfa-step-up-window-secs` above `0`, a proof older than the configured window, a SAML session, an engine principal and a deleted or deactivated local account are answered there, with the generic `401` or `403` (an `mfa.step_up.required` audit row with `stage=pre_authz`) and no ticket-specific audit row. The approver rule then runs inside the handler, after the route's permission, session, same-site and credential-class checks, and decides what the central check lets through: an account with no enrolled factor, a proof older than 300 seconds but inside a longer configured window, and every case when the window is `0` (the central check also refuses a missing, unbound or other-factor proof, so those reach the approver rule only at window `0`). The typed refusals in the table below are what those cases see.

| Session | Requirement | Refusal |
|---|---|---|
| Local | Account has an enrolled TOTP factor, and a proof within the approver window that belongs to the factor enrolled now (disable then enrol again replaces the factor, so older proofs stop counting). | `403` `approver_assurance_required:mfa_not_enrolled`; `403` `approver_assurance_required:account_unavailable` when the session's account is deleted, deactivated or has an invalid username (sign in again or contact an administrator; typed only with the window at `0` or when the account is removed in the middle of the request: with the window above `0` the central check normally answers such an account first, `401` `MFA step-up required`, remediation `auth_db unavailable: retry shortly or contact an administrator`); a stale proof, a session with no stored proof, a proof with no binding and a proof of a replaced factor are each the `401` step-up envelope (`mfa.step_up.required` audit row; the detail carries `reason=mfa_proof_missing`, `reason=proof_factor_unbound` or `reason=proof_factor_mismatch` for the three binding cases) |
| OIDC | The identity provider issued an ID token with an MFA-method `amr` within the approver window (aged from the token's `iat`). The MFA itself may predate the token, because the provider can reuse its own session. This is **not** a second factor presented again at approval time. | `403` `approver_assurance_required:mfa_proof_missing` when no MFA `amr` seeded a proof (typed at the default window only when `--mfa-enforcement` does not protect the role; under `--mfa-enforcement=required`, or `admin-only` for an administrator, with the window above `0` the central check answers first with the `401` step-up and `challenge_url=/auth/oidc/start`, and a provider that never asserts an MFA `amr` loops); a stale proof is the `401` envelope with `challenge_url=/auth/oidc/start`. If the provider re-authenticates silently without an MFA `amr`, the retry is the same `403`; complete provider-side MFA (for example by signing out of the provider first) before retrying. A stored proof dated after the database clock is not this row while the database clock is still behind it: it is a `503` (see the clock-skew paragraph below), and once the database clock has passed that instant (after at most as long as the skew is large, even while the skew persists) a session whose cached proof was dropped answers this `403` until its cache re-derives; its remediation always ends by asking the administrator to check clock synchronisation. Real re-authentication at approval time is a planned follow-up. |
| SAML | Never admitted (#4935). | `403` `approver_assurance_required:saml_mfa_unsupported` (with the window above `0` the central check's generic `403` answers first) |

The approver window is `min(--mfa-step-up-window-secs, 300)` seconds, and 300 when that setting is `0` or negative. The proof age is compared in milliseconds, so a proof 300.5 seconds old is stale for an approval (for a local session the generic step-up gate applies the same millisecond database-clock ceiling; for an OIDC session it compares whole seconds). The ceiling is measured on the database clock against the proof timestamp stored with the session and read afresh for each decision, so a paused virtual machine or a resumed host cannot extend it. The generic step-up gate's cached check keeps its own five-minute tolerance for clock skew and suspend, but a local session must also be inside the window on the database clock, so that tolerance no longer lengthens a local proof; the approver gate has none. It does not depend on `--mfa-enforcement` or on `--jit-oidc-amr-elevation`, and `--mfa-step-up-window-secs=0` does not switch it off (before #6079 it did, and admitted a SAML approver). Any single MFA-method `amr` value counts, as for other SSO step-up; real re-authentication at approval time (`auth_time` with `max_age`) is a planned follow-up. When the approver rule's own read fails (a stored session proof that cannot be read, or an MFA-store fault at the approver's own read) it answers `503` with `retry_after_ms` and increments `yuzu_auth_secret_unavailable_total{route="approval"}`. Three conditions are also a `503` on these routes and are counted the same way, but they persist until an operator repairs them, so they carry no `retry_after_ms` and their remediation points at the [MFA binding enforcement runbook](../ops-runbooks/auth-db-recovery.md#mfa-binding-enforcement-failed): a binding trigger observed not in force (`mfa_binding_unenforced`), the session store's rebind guard latched not in force (`mfa_proof_unavailable`), and an enrolled account whose factor generation is not positive (`mfa_proof_unavailable`). A catalog check that could not run is not one of them: it latches the binding as not enforced, so EVERY read reports it not enforced until a later check returns valid (the next read retries the check at once, and the server logs a warning naming the inconclusive trigger validation), and the answer keeps `retry_after_ms: 5000`; a reader that arrives while the first inconclusive check is still in flight sees the previous state, a window of one catalog query. With the central step-up check active (window above `0`), a local approver whose MFA state is unreadable is refused by that check first: `503` (`retry_after_ms: 5000` for a failed read, `null` where there is no retry hint), counted `route="mfa_stepup"` and `yuzu_auth_mfa_step_up_gate_total{outcome="unavailable"}`; `route="approval"` counts the approver rule's own refusals.

Yuzu trusts the identity provider's `amr` claim for the OIDC approver proof, so the provider must emit an MFA-method `amr` only when MFA was actually performed for that login; configuring it to assert `amr` unconditionally defeats the control.

An OIDC approver whose stored MFA proof is dated after the database clock (the replica that took the sign-in ran ahead of the database clock; the sign-in clamps the ID token's `iat` to that replica's own clock, so an identity provider running ahead cannot cause this alone) is refused `503` with the A4 error `the approver's identity-provider MFA proof is dated after the database clock` and a remediation telling an administrator to correct clock synchronisation between the identity provider, the Yuzu server and its database. The body carries `retry_after_ms: null` (the key is present with a null value, so there is no retry hint), because retrying cannot help until the clocks agree, and the refusal is audited `result=error` with `detail=approver_assurance:mfa_proof_clock_skew`. It is deliberately not counted in `yuzu_auth_secret_unavailable_total{route="approval"}`, which stays a store-fault signal; find it by that audit detail or by the server's error log line. A degraded session-store read for such a session answers the ordinary store-unavailable `503`. This `503` is typed only when the central check does not answer first (the default `--mfa-enforcement=optional`, `--mfa-enforcement=admin-only` for a non-administrator approver, or the step-up window at `0`), and even then only until the database clock reaches the stored instant, which is after at most as long as the skew is large. After that the cached proof stays dropped and the approver gets `403` `mfa_proof_missing` until the session cache re-derives (a session create, MFA mark, elevation or delete by any user clears it; an activity touch does not; so does a server restart); signing in again re-creates the same state while the skew persists. Under `--mfa-enforcement=required`, or `admin-only` for an administrator approver, with the window above `0`, the central check answers first: the OIDC approver sees a repeating `401` step-up challenge, with no `approval.*` skew row and no skew log line, and `yuzu_auth_mfa_step_up_gate_total{outcome="refused"}` rises. In that case check clock synchronisation first, then the provider's `amr`. The dashboard shows the message and the remediation of a `503` together to the approver, in the approve dialog and on the Approvals tab. The runbook entry is [OIDC approvers refused with a clock-skew 503](../ops-runbooks/auth-db-recovery.md#oidc-approvers-refused-with-a-clock-skew-503).

Under `optional` and `admin-only` a non-admin local account cannot enrol itself: login enrolment fires only for accounts the mode protects, and the Settings enrolment routes are administrator-only. With RBAC enforcement on, such an approver is refused `mfa_not_enrolled` until an administrator enrols them; the procedure is in [Enrolling a non-admin approver](../ops-runbooks/auth-db-recovery.md#enrolling-a-non-admin-approver). With RBAC enforcement off (the shipped default) the legacy gate requires the `admin` role for approving, so a non-admin is refused `403` "admin role required" before the MFA check, and enrolling a non-admin approver achieves nothing until RBAC enforcement is turned on. Running `yuzu-server --mfa-reset` also ends the account's sessions, and disabling MFA in Settings ends every session of the account, the one you are using included, so you sign in again. Neither ends API tokens. Beyond that, the factor-generation comparison is what stops a proof of a replaced factor being reused after re-enrolment, and it reads no clock, so a database clock step cannot make such a proof match. The proof's age ceiling does assume the database primary clock does not step backward (ADR-2002 section 4 treats database clock integrity as a security dependency; the shipped control is the `YuzuSessionReapClockAnomaly` alert, which sees a backward step only when it exceeds the time since the last accepted session reap pass (nominally about 15 minutes while the session store is open, not a guarantee, plus the alert's 5 minute hold), and a forward step only when it exceeds about a year).

#### MFA on SSO sessions (PR 3)

OIDC/SSO sessions carry no local TOTP secret, so they cannot use `/login/mfa/stepup` (it returns `400` for an OIDC caller, pointing back to SSO). Instead, the step-up gate honours the IdP's RFC 8176 `amr` claim:

- If the IdP attested a multi-factor login (`amr` contains `mfa`, `otp`, `hwk`, `fpt`, `face`, `iris`, `sms`, `swk`, or `tel`), the session is treated as stepped-up. Once that proof ages past `--mfa-step-up-window-secs`, high-risk endpoints return `401` with `challenge_url=/auth/oidc/start` — the operator re-authenticates through SSO to refresh it.
- If the IdP did **not** attest MFA, the outcome depends on the enforcement mode, symmetric with how a local user is treated:
  - Under `optional` (or `admin-only` for a non-admin SSO user): the session **passes** the gate. Yuzu cannot mint a second factor for an externally-owned identity, so for the default posture MFA on SSO is the IdP's responsibility.
  - Under `required` (or `admin-only` for an admin SSO user): the session is **gated** — high-risk endpoints return `401` pointing to re-SSO. The operator required MFA for this principal, so an SSO login the IdP did not MFA must re-authenticate (just as a local `required` user is forced to enrol).

Approving or rejecting an approval request is the exception: it needs an MFA-method `amr` on an ID token issued within the approver window in every `--mfa-enforcement` mode (see [Approver MFA requirement](#approver-mfa-requirement-6079)), so `optional` does not remove the need for the identity provider to assert `amr` for approvers.

**Therefore, before turning on `--mfa-enforcement=required` (or `admin-only` for admin SSO users), configure your IdP to assert `amr` and verify it pre-flight** — otherwise those SSO users will be unable to reach high-risk endpoints (recoverable by restarting in `optional` temporarily (it weakens MFA fleet-wide, so restore your intended enforcement afterwards); see the runbook). Under `optional`, no IdP `amr` configuration is required.

#### Login-time enrollment (PR 3)

Under `--mfa-enforcement=admin-only|required`, an un-enrolled login does not 200. `POST /login` (after a valid password) returns a second 202 variant distinguished by `status`:

```json
{"status":"mfa_enrollment_required","mfa_pending_token":"<opaque>","otpauth_uri":"otpauth://...","secret_base32":"...","expires_in":120}
```

The browser shows the QR / secret, the operator scans it, and posts the pending token + the first 6-digit code to **`POST /login/mfa/enroll`**, which confirms enrollment, mints an MFA-verified session cookie, and returns the one-time recovery codes:

```bash
curl -s -c cookies.txt -X POST http://localhost:8080/login/mfa/enroll \
  -d 'mfa_pending_token=<from-202>&code=123456'
# {"status":"ok","recovery_codes":["XXXX-XXXX-XXXX-XXXX", ...]}
```

The recovery codes are revealed **once** here, exactly as in Settings enrollment — save them before continuing. The endpoint shares the `/login` rate-limit bucket and the 5-attempt-per-pending cap. If `auth_db` is unavailable the enforced login fails closed (`503`) rather than minting an unprotected session.

#### Second-factor failure budget

Wrong TOTP or recovery codes at `/login/mfa` and `/login/mfa/stepup` are counted **per account** in the auth store (database clock, shared by every replica), regardless of pending token, session or source address. After `--auth-lockout-threshold` failures within the `--auth-lockout-window-secs` window further code attempts for that account are refused with the same uniform `401` until the window passes, and `auth.mfa.lockout.applied` is audited once. **This budget cannot be disabled:** `--auth-lockout-threshold 0` turns off only the password lockout; the second-factor budget then falls back to 5 attempts, and to a 300 s window only if the window is configured `<= 0` (the default window is 900 s).

How it counts: the attempt is **reserved** in the store *before* the code is checked, so if the budget cannot be written the code is never verified and the request is refused with `503` + `Retry-After` (fail closed). A verified code (or a store outage that proved nothing) gives back **only its own reservation**; it does not reset the count, so earlier wrong codes stay counted until the window passes without a new attempt. A password success does not touch it. Only these clear a lock early: an operator unlock (`POST /api/v1/users/{name}/unlock` or the MCP `unlock_account` tool), an administrative password reset, reactivation, `--mfa-reset`, and `--break-glass-arm`. A self-service password change does **not**.

`/login/mfa/enroll` is not covered: it checks a code against a provisional secret the caller was just shown, so guessing gains nothing. The break-glass account is **not** exempt: someone who knows its password can keep its second factor locked for one window at a time. Recovery from the host: `yuzu-server --break-glass-arm` (resets the lock). If the **sole administrator** is locked at step-up with no API token, the host-CLI remedy is `--break-glass-arm` for a break-glass account, or `--mfa-reset <user>` followed by re-enrolment; otherwise wait out the window.

**Concurrent password hashing is capped, by lane.** The cap is a quarter of the HTTP worker pool, at least 8 but never more than half the pool. It is split so no class can starve another. Sizes by pool (`--http-worker-threads`; the default pool of 264 is the last row):

| Pool | Cap | Break-glass lane | Unauthenticated lane | Authenticated lane | Known-device lane (outside the cap) |
|---|---|---|---|---|---|
| 10 | 5 | 1 | 2 | 2 | 1 |
| 16-23 | 8 | 2 | 3 | 3 | 1 |
| 36 | 9 | 2 | 4 | 3 | 1 |
| 48 | 12 | 3 | 5 | 4 | 1 |
| 64 | 16 | 4 | 6 | 6 | 2 |
| 264 (default) | 66 | 4 | 31 | 31 | 4 |

- the **break-glass** lane (a `/login` naming the ARMED break-glass user under `--auth-mode=sso-only`) is `min(4, cap/4)` slots reserved for that lane (no other login takes them), taken without waiting and held to **one slot per client key** (see "The client key" below; a reserved source tries the 2 reserved slots first, see "Reserved sources"), and `--auth-pbkdf2-per-source-cap` does **not** apply to it. By default the key is the TCP peer address, so behind a reverse proxy, load balancer or NAT every client shares ONE slot (one request in flight from the proxy makes the next one be refused); declare the proxy with `--auth-trusted-proxy-cidr` / `--auth-trusted-proxy-count` and each client behind it gets its own slot, or run the break-glass login from an address that is not behind the proxy. An IPv6 client is keyed on its /64, so all of a /64's addresses hold ONE slot between them. It keeps no lockout counter, so it takes no lockout reservation (below); every other name does;
- the **unauthenticated** and **authenticated** lanes together are bounded at the rest of the cap; the unauthenticated lane (`POST /login` for any other name, and a recovery code behind a pending login token) also holds at most `--auth-pbkdf2-per-source-cap` slots per client address (default 4);
- the **authenticated** lane (step-up recovery, the password-change proof) is capped at its own share, and at most **3 per principal**; the split between the two shared lanes is fixed (no borrowing).

Every attempt takes a slot, **including a password over 1024 bytes**: its hash is skipped (it is answered like a wrong one), but the request still does a database statement (and, for every name except the break-glass user, the lockout reservation), so it counts against the lane like any other. When a lane is full the request answers `429` + `Retry-After: 2` (the password-change proof answers `429 pbkdf2_busy`) without hashing or counting anything, the same for a locked, unlocked or unknown account (`yuzu_auth_pbkdf2_budget_rejected_total{route,class,reason}`; `yuzu_auth_pbkdf2_budget_in_flight_peak`, `yuzu_auth_pbkdf2_budget_capacity`, and `yuzu_auth_pbkdf2_budget_break_glass_lane` show use and size). The `reason` says which limit refused: `per_source`, `per_principal`, `class_full` (a lane is full) or `global_full`. No request waits for a slot. The server logs the resolved sizes at start and warns when a small pool reduces them.

Under `--auth-mode=sso-only` the sign-in gate runs FIRST, before any slot, and refuses every name except an armed break-glass account with the usual `401`, without touching shared capacity, so other and unknown names (and an unarmed break-glass user) always answer the same `401` in status, body and headers. The gate's only database read, the arm state of the break-glass user, is cached for 1 second and refreshed by one request at a time, and it FAILS CLOSED: an `armed` answer is honoured only while the cache is younger than 1 second AND a local monotonic deadline (derived from the remaining arm time by the DATABASE clock when it was read, never the server's wall clock) has not passed; a request that arrives while a refresh is in flight and finds an older cache is refused; the read itself is capped at 1 second for the lock wait and for the statement, and an arm state that cannot be established admits nothing: a failed read, a refresh in flight with an older cache, and an "armed" read that started more than 4.5 seconds earlier are all refused, and none of them is recorded as "not armed". The end of an arm window is enforced locally, with no refresh at all, at its authored end as measured on the server's monotonic clock. A change to the arm state before its authored end (a later `--break-glass-arm`, which writes a new window end; the automatic un-arm when the arming audit row cannot be written; a deactivated account) stops being honoured within about 2 seconds when the database answers inside its caps (a read of at most 1 second plus the 1 second cache), and within 4.5 seconds otherwise: the server stops honouring an "armed" answer once 4.5 seconds have passed, on its monotonic clock, since the start of the database read that produced it. That clock does not advance while the host or virtual machine is suspended, and the local end of the window and the life of the cache are measured on it too: after a resume, the password step and the first MFA check can still be answered "armed" from a cache entry that is up to one second old on that clock, even though the authored end has passed. When the second MFA check can read the database, the database's answer decides, on its own clock, with one exception: an "armed" answer is still refused, as a disarm, when this server has recorded a "not armed" read after that check's own read started; a suspend after it has answered and before the session is created is not seen. When that read fails, the login is admitted only if the wall clock also shows at most 4.5 seconds since the read behind the first check started (a wall clock that moved backwards changes nothing, and wall time is never used to admit). That check sees a suspend only if the wall clock moves forward across it, as it does for a host suspend; a virtual machine that its hypervisor pauses may stop the wall clock together with the monotonic clock until time is synchronised again, and then neither clock can see the pause. The 4.5 seconds bound the DECISION to admit; creating the session follows that decision and takes its own bounded database writes, which the figure does not include. The MFA step re-checks the same gate before it spends a code and again before it creates the session, so the arm being removed or the window ending between the two steps (the pending-token life, 120 seconds by default) ends the login with the same generic `401` as a wrong code at that step. If the arm state cannot be read at the first check, nothing is verified or spent and the pending token stays usable, so the operator retries. The second check reads the arm state itself: it does not use the shared cache and does not wait for, or give up on, a read another request holds. If that read fails, the login completes only inside the bound the first check's read gives (before that window's end, at most 4.5 seconds after that read started, the same arm window, no "not armed" read recorded on this server since, and at most 4.5 seconds of wall-clock time since that read started); otherwise it is refused. Residual: a recovery code is consumed as soon as it is checked, so every refusal at the second check (`stage="pre_mint"`: the arm was removed, the window ended, or the arm state could not be read) leaves that code spent behind the same `401` as a wrong code, and so does a session that then cannot be created because the auth store fails at that point. The unreadable case needs the second check's own read to fail, or to take longer than 4.5 seconds, AND either more than 4.5 seconds to have passed since the first check's read started (a slow or failing step in between: the auth store, the recovery-code hash scan, the audit write or the event emission) or this server to have seen a different arm window during the login (a "not armed" read seen in that time is counted as `disarmed`, not `transient`), or the wall clock to have moved forward by more than 4.5 seconds since that read started (a host suspend or a forward clock step). Prefer the TOTP code at a break-glass sign-in, and while the auth store is slow or failing do not try further recovery codes (see the runbook, "Recovery codes at a break-glass login"); a session that was already minted inside the window lives its full 8 hours by design and is NOT revoked at the end of the window, and an API token minted from that session stays valid until its own expiry or revocation (token use does not check the arm state), so end the break-glass user's sessions and revoke its API tokens after use (see the runbook). A flood of sign-in requests, whatever names it uses, cannot park workers on the arm-state read. **Timing is not fully uniform.** Every sign-in request under `sso-only`, whatever name it submits, goes through the same arm-state refresh (the configured break-glass user's arm state is read; the submitted name is never the one looked up). Whichever request arrives first after each 1 second cache expiry pays the read latency, and the name does not predict which one that is. Two consequences: any anonymous sign-in request can now trigger that read, so the refusal while a refresh is in flight (`refresh_busy`) is reachable without knowing the break-glass name (bounded by the single refresh and the 1 second cache; the answer is the same generic `401`); and `yuzu_auth_break_glass_arm_gate_total{result}` and the "arm-state read failed" warning are now driven by all `sso-only` sign-in traffic, not only by requests naming the break-glass user. If a break-glass sign-in is refused this way, retry after 1 to 2 seconds (see the runbook, "Arm-state lag and read failures"). What is **not** closed: while the break-glass account is armed, a request naming it with a password runs the password hash (about 100 ms) and every other name is refused without one, so a client that times requests can still tell that the account is armed, and while it is armed the hash identifies which name is the break-glass user as well (while it is disarmed, timing identifies neither the name nor the arm state). A dummy hash for the other names was deliberately not added: it cannot give equal work, and it would let a spray burn server CPU. Status, body and headers do not differ. **A busy break-glass lane (a second request from the same address, or all slots taken) is answered with the SAME generic `401` and body as a wrong password, with no `Retry-After`**: the status does not depend on whether the name is the break-glass user. The cost is that the operator cannot tell a busy lane from a wrong password and simply retries; the refusals are counted in `yuzu_auth_pbkdf2_budget_rejected_total{route="login",class="break_glass"}`, a break-glass login refused at the MFA step in `yuzu_auth_break_glass_pending_refused_total{reason,stage}` (`reason` is `disarmed` (the arm was removed, or this server read it as not armed during the login), `window_ended`, or `transient` (the arm state could not be read); `stage` is `pre_verify`, before a code was verified, or `pre_mint`, after it), a login completed while the arm state could not be re-read in `yuzu_auth_break_glass_pending_transient_admitted_total`, and every gate answer where the arm state could not be established in `yuzu_auth_break_glass_arm_gate_total{result="read_failed|refresh_busy|stale_read"}` (a failed read also logs a warning).

**What the MFA step shows a caller who holds a pending token for the break-glass user.** Status, body and headers of a refusal are the same as for a wrong code. Four things still differ and are not closed: (1) timing: a refusal at the first check (the account is not armed, or its arm state could not be read) does no code verification, so it answers faster than a wrong code on an armed account. Measured (see the method below), medians over 40 attempts per case: a refusal answers in about 0.14 to 0.23 ms for either code shape; a wrong six-digit code on an armed account takes about 0.73 to 0.99 ms (p90 up to 1.6 ms); a wrong recovery-shaped code takes about 102 to 106 ms, because the recovery-code check hashes. So the refusal is distinguishable from a wrong code at this step, by a wide margin for a recovery-shaped code; the path lengths are not equalised, and this is a disclosed residual. Method: the hidden test case `MEASURE: MFA step time (arm refusal vs wrong code) is not a gate` in `tests/unit/server/test_auth_routes_hardened.cpp` (run `yuzu_server_tests "[mfa-arm-timing-measure]"`) drives the real `POST /login/mfa` handler in process (no network, no TLS) against a local Postgres, times only that request with a fresh pending token per attempt, and refunds the second-factor budget between attempts. Caveats: one Linux development machine (32 logical CPUs), a debug build, the database on the same host, five runs of 40 attempts each on a lightly loaded box (the ranges above span all five); the figures are not a CI gate and will differ with hardware, build type, database latency and the PBKDF2 iteration count, and a remote client adds network jitter that hides the TOTP-shaped difference far more easily than the recovery-shaped one; (2) while the auth store is failing: an armed account whose arm state is still served (from the 1 second cache, or by a read that worked) answers `503`, because the attempt cannot be counted, while an account that is not armed answers `401`; once the arm state itself cannot be read, both answer `401`; (3) the pending token: a wrong code leaves the token usable for up to 5 attempts, a refusal at the first check because the arm state could not be read leaves it usable without using one of them, and every other arm refusal consumes it; (4) the second-factor failure budget: a wrong code on an armed account is counted and can lock the second factor, while a refused attempt counts nothing, so after several wrong codes a later attempt is answered from the lock on one path and not on the other. Such a caller already holds the account's password; these differences show them whether the account is armed now. Lockout parity (item 4) is a residual that the owner ruling of 2026-11-22 left open and that review showed cannot be closed while a refused attempt spends nothing (ledger `governance.d/wp03-mfa-login.EY418w.jsonl`, rows `r8-r1-breakglass-name-timing-differential` and `r10-mfa-step-arm-state-observable-and-lockout-parity`). The maintainers' rationale, pending owner confirmation: counting arm refusals toward the second-factor budget would let a holder of a break-glass pending token lock the account's second factor while the account is disarmed.

**The client key (#8307).** The per-source budgets (the unauthenticated lane's per-address cap and the break-glass lane's one slot) and the per-address LOGIN rate limiter all key on one resolved client key, produced by one function from the connection and, only when you have declared a proxy, the `X-Forwarded-For` header:

- By default (no `--auth-trusted-proxy-*` flag) the key is the TCP peer address, normalised: an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address, and an IPv6 address is truncated to its **/64** (a fixed size, not a flag: one allocation would otherwise give one attacker 2^64 free keys). The header is never read.
- With `--auth-trusted-proxy-cidr` (repeatable) and `--auth-trusted-proxy-count N`, trust is decided by **who connected**: a peer inside one of the CIDRs is a trusted proxy and the key is the `X-Forwarded-For` entry `N` places from the RIGHT (`1` = the last entry, the one the nearest proxy appended; `N` is the number of proxies in front of the server, and every one of them must append to the header, not replace it). Entries to its left are never examined. A peer outside the CIDRs is keyed on its own address and its header is ignored, so a client that reaches the server directly cannot choose its key. A claim from a trusted proxy that is missing or has fewer entries than `N`, or where the selected entry is empty or not a bare IP address (no port, no brackets), lands in ONE shared `unattributed` bucket: it is never the proxy's own address. The one exception is a trusted proxy address that is also a [reserved source](#reserved-sources-break-glass-during-a-login-flood) and sends no header at all: that request is keyed on the address itself. Too large an `N` selects an entry the client wrote, and the key is then the client's choice.
- The key is only ever a canonical parsed address (or `unattributed`), never header text, and is never a metric label. `yuzu_auth_client_key_degraded_total{reason}` counts login-bucket requests that did not resolve to a plain client address (`untrusted_source`, `no_claim`, `bad_claim`, `bad_peer`, `no_claim_reserved_peer`).
- Boot validation refuses a count without a CIDR (or the reverse), a malformed CIDR, a count above 16, and `0.0.0.0/0` or `::/0`; it logs a WARNING for a trusted range wider than /16 (IPv4) or /48 (IPv6), because any host in it can then choose its own key. The resolved posture is logged at start. An EMPTY `YUZU_AUTH_TRUSTED_PROXY_*` environment variable is treated as unset.
- Scope: the trust-resolved key is used for the LOGIN bucket of the per-address rate limiter (`--login-rate-limit`), for the password-hash budget, and for password lockout: it is the address a lock is counted against, the address that is recognised and stored with the account, and the `source=` value in `auth.lockout.*` audit details. The general API rate limit and the health-probe limit key on the TCP peer with its IPv6 address collapsed to the /64 (no proxy trust, the header is never read, so a client cannot choose those keys). Every audit `source_ip` is the raw TCP peer: behind a proxy an audit row names the proxy, so a login `429` cannot be matched to an audit row by address. A lockout row carries the client in `source=` of its detail, beside the proxy in `source_ip`.
- **Default configuration.** With no flag set, all IPv6 clients inside one /64 share ONE login rate-limit bucket, ONE per-source password-hash cap and ONE break-glass slot, and (for the API and probe limits) one request budget. A site that hands a /64 to many users (a campus, a hosting provider, a carrier-grade NAT64 range) will see those users share the budget; the /64 size is fixed and is not a flag.
- **The `unattributed` bucket is ONE lane.** Every request from a trusted proxy that has no usable client entry shares one key: ONE break-glass slot, one per-source cap and one login bucket for all of them together, and that includes a load balancer health check that does not send `X-Forwarded-For`. Entries with a port suffix or brackets (`203.0.113.7:443`, `[2001:db8::1]`), as some Azure and IIS front ends write them, are not bare addresses and land here too (visible as `bad_claim`). Watch `yuzu_auth_client_key_degraded_total`.
- **Misconfiguration limits.** A count LARGER than the real number of proxies selects an entry the client wrote, so the client chooses its key (a boot check cannot know your topology). For lockout that means a client can rotate past the per-address lock (the account threshold still applies), lock out another address by claiming it, or be admitted as a recognised one. Every proxy must APPEND to `X-Forwarded-For`; a proxy that replaces it makes the count wrong in the other direction. A proxy whose address drifts out of the CIDR list silently reverts to the default (the proxy is then one key for everyone): the `untrusted_source` counter is the signal. Repeated `X-Forwarded-For` header lines are joined in order into one list. The flags are read at start and need a restart; replicas are independent, so replicas started with different settings key the same client differently.
- **Bounded key space.** The login and API rate limiters track at most 1,048,576 keys each (about 130-160 bytes per key, so on the order of 150 MB per limiter and 300 MB for both in the worst case) and drop keys idle for 60 seconds. At the cap, a request from a NEW key is served from ONE shared overflow bucket (the limiter's own rate and burst): it is admitted while that bucket has tokens and answered `429` once it is spent, so under a many-address flood new clients share one request budget between them, (their share is rate / (rate + attack rate): near-total denial for new clients while a fast flood lasts), while keys that were active within the last 60 seconds are unaffected (an idle key is purged and re-enters as a new one). During a flood of about 1,048,576 keys or more, new clients are denied almost entirely (per replica); [reserved sources](#reserved-sources-break-glass-during-a-login-flood) are not in this key space. This is per replica and in memory only. Each such request is counted in `yuzu_rate_limiter_overflow_total{limiter}` and logged (at most once per 15 seconds per limiter).

#### Known-device sign-ins during a login flood

A browser that has completed a sign-in keeps a cookie that lets that account's later sign-ins pass when other sources have filled the ordinary lane. It is on by default and has no flag.

- **The cookie.** `__Host-yuzu_device` (`Secure; HttpOnly; SameSite=Strict; Path=/`), or `yuzu_device` without `Secure` when the server serves plain HTTP. It lasts 30 days from the sign-in that set it, checked by the server. It holds a key id, the account's database id, the issue time, a short tag of the stored password and a MAC (HMAC-SHA256). It is **not** a credential: it signs nobody in, and the password, the second factor and the lockout apply as without it. One browser holds it for one account; the last sign-in wins.
- **When it is set.** Only when a local-password sign-in completes: after the TOTP or recovery code, and after forced enrolment, never at the password step. It is not set by SSO sign-ins, under `--auth-mode=sso-only`, or for the `--break-glass-user` account, and is not honoured in the last two cases.
- **What it does.** It only ever adds admission: a request with a cookie is never treated worse than one without. On `POST /login` and `/login/mfa`: (1) the address's login rate-limit bucket is charged first, as for any request; only when it refuses may the request spend a token of the cookie's own bucket (same `--login-rate-limit`), and then it goes on only if the submitted username (on `/login/mfa`, the pending sign-in's account) is the cookie's account with its password unchanged, else the same `429`; (2) if the ordinary hashing lane refuses it, it may take a slot in the **known-device lane**, `min(4, max(1, cap/8))` slots outside the cap, one at a time and at most one admission per second for that account and password. A reserved source uses its reserved capacity and no device bucket. In the lane the account is checked the same way, and a mismatch is answered with the same `429` as without a cookie. A password over 1024 bytes never takes a device slot.
- **Old and copied cookies.** The bucket and lane state belong to the account AND the password the cookie was issued under, so a cookie from before a password change spends nothing of a current one's. A copy of a current cookie can use up that account's extra allowance; the holder is then where they would be with no cookie.
- **What ends it.** A password change or reset ends it, as does its 30-day lifetime. Deactivating the account does **not** end it: the cookie is only refused while the account is inactive, and reactivating the account within the 30 days makes it work again. Logout, sign-out-everywhere, an administrator's force-logout and an operator unlock do not end it either. For a lost or stolen device, change the account's password.
- **Database work.** The limiter check is a MAC, with no database read. A sign-in adds one read to set the cookie. A request admitted only by the cookie's bucket does one account read (bounded by that bucket's rate). A request the ordinary lane refused does one account read only after it holds a device slot, so those reads are bounded by the lane size and one per second for each account and password. One sign-in can do all three (up to three account reads), and neither these reads nor the device lane counts against the hashing cap.
- **Why this gate does not reveal which names exist.** Separate lanes for known and unknown usernames would let anyone probe a name under load. Here the extra lane needs a MAC the server issued after a full sign-in to that account: without one, known and unknown names get the same answer, and with one, every name other than the holder's own does.
- **Replicas and keys.** The key is 32 random bytes stored in the auth store only as an encrypted envelope (KEK rotation re-wraps it; rotating the KEK does not end cookies), so every replica accepts the same cookies, also after a restart. There is no command that revokes all cookies. To do it, delete the row (`DELETE FROM auth.device_cookie_keys;`) and then restart **every** replica: a running replica keeps the key it loaded. A database backup taken before the delete still holds the old row, so after restoring one, repeat the delete and the restarts.
- **If the key cannot be loaded** at start, the server still boots (a missing KEK file or KEK registration is different: it stops the server from starting, as for any encrypted column); no cookie is set or honoured on that replica until it restarts, `yuzu_auth_device_key_ready` is `0` (alert `YuzuAuthDeviceKeyNotReady`) and a warning naming the reason is logged. Under `--auth-mode=sso-only` the gauge is not published. A store that was unavailable at start heals on the next restart. A stored row that cannot be read (damaged, or under a retired KEK version) does **not**: the server never overwrites it, so delete it first. The same applies when a KEK rotate or rewrap fails on `auth.device_cookie_keys`: delete the row, run the rewrap again, then restart every replica ([runbook](../ops-runbooks/auth-db-recovery.md#the-known-device-cookie-key)).
- **Metrics.** `yuzu_auth_device_lane_total{result}` (`admitted`, `lane_full`, `account_busy`, `rate_limited`, `mismatch`, `store_error`), counted only when the ordinary lane refused a request carrying a valid cookie, except that `store_error` also counts an account read that failed for a cookie-bucket request (the `429` of a cookie-bucket request naming another account is not counted here); `yuzu_auth_device_lane_size`; `yuzu_auth_device_key_ready`. The lane is not in `yuzu_auth_pbkdf2_budget_in_flight_peak`.

**Not helped:** a browser that has never signed in (or whose cookie expired or was cleared), API clients that keep no cookies, the break-glass account, and exhaustion of HTTP workers or database connections. The lane is per replica. A stolen cookie gives its holder extra allowance for that one account and no other, still subject to the lockout.

#### Reserved sources (break-glass during a login flood)

`--auth-reserved-source-cidr` (`YUZU_AUTH_RESERVED_SOURCE_CIDRS`, repeatable or comma-separated) names addresses that keep login capacity of their own. The default is `127.0.0.0/8,::1/128`. A list you give **replaces** the default, so include loopback if you still want it; `none` reserves nothing. A range wider than /16 (IPv4) or /48 (IPv6) is refused at start, except inside `127.0.0.0/8`.

A request from a reserved source:

- is rate limited by its own login and API limiter instances, at the same `--login-rate-limit` and `--rate-limit`. Keys created by other addresses cannot fill their maps (65,536 keys each) or spend their overflow buckets;
- may take one of **2 extra password-hash slots**, on top of the cap, for a `/login` or sign-in MFA recovery-code hash, and uses the ordinary lanes when both are busy.

Nothing else changes: the password, the second factor, the lockout and failure budgets, the sso-only arm check and the audit rows apply as for any other address.

**Which address counts.** For the login rate limit and the hash slots it is the resolved client key: the TCP peer, or the `X-Forwarded-For` entry of a declared proxy. For the general API and health-probe limits it is the TCP peer only, and the header is never read. A declared proxy address that is in the reserved list and sends no header (a direct `curl` on the proxy host) is keyed on itself, counted `no_claim_reserved_peer` and logged at WARN at most once a minute.

**Signing in during a flood.** On a bare-metal or VM install whose dashboard listens on loopback (the default, or a wildcard address), nothing needs configuring: run `--break-glass-arm` on the server host, then sign in through `localhost`, or through an SSH tunnel (`ssh -L 8443:127.0.0.1:8443 <server>`). For a remote management network, add its range to the list and keep loopback. Behind a proxy, declare the proxy and add the administrators' range; that covers the sign-in requests (`POST /login` and `/login/mfa`) only. The sign-in page and the dashboard use the API limiter, which is keyed on the proxy, so a flood through the proxy can answer them `429`: reach the server directly or through a tunnel instead. A proxy on the same host connects from loopback, so tunnel to an address the proxy does not connect from (for example `[::1]` when the proxy uses `127.0.0.1` and the server listens on both), or post to `/login` directly.

`kubectl port-forward` normally connects to the server inside the pod over loopback, and so does a debug container that shares the server container's network namespace; either then arrives as a reserved source. Check the boot log and your platform before relying on it. An IPv6 range shares one key per /64, so hosts in one listed /64 share one limiter key and one break-glass slot.

**What this does not guarantee.**

- An address that is not in the list is still refused when the limiter is full and its overflow bucket is spent, or when the hash lanes are full.
- It reserves no HTTP worker thread and no database connection. Exhaustion of either still answers `503` or `429`.
- The sso-only arm check can refuse for a moment while another request is refreshing it; retry.
- Any local process on the server host, privileged or not, can use the loopback reservation, and can occupy it.
- **Behind a proxy on the same host that is not declared, every client is loopback**, so every client is one reserved source and a flood through the proxy shares your budget. No limit is looser than for any single address, apart from the 2 hash slots, but there is no reservation for you until the proxy is declared. The server logs a WARNING at start when no proxy is configured and a reserved list or the account lockout is active.
- A `--auth-trusted-proxy-count` larger than the real number of proxies, or a proxy that forwards a client's `X-Forwarded-For` without appending to it, lets a client claim a reserved address, and so does a trusted range wide enough to include ordinary clients. Such a client can use up the reservation. A claimed loopback address is not treated as reserved unless the connection itself is loopback.
- **Containers and Kubernetes.** A connection to a published port does not arrive as loopback inside the container, and the server runtime image contains no HTTP client. Sign in once normally and read the `source_ip` of the audit row to see what address the server sees from your management path, and add that range only if ordinary traffic cannot arrive from it. With a userland proxy, rootless networking or node source NAT every connection can show the same address: the reservation exists only where your management traffic has an address that is distinguishable from everyone else's.
- It does not cover ordinary users on other addresses: see [known-device sign-ins](#known-device-sign-ins-during-a-login-flood) for browsers that have signed in before.

**Break-glass guesses are bounded without a lockout.** The break-glass account keeps no lockout counter (so a hostile source cannot lock out the escape hatch); its password attempts pass the sso-only gate and then the lane above (non-blocking, one per client key, after the 2 reserved slots for a reserved source). The online guess rate against the break-glass password is at most one guess in flight per client key (an IPv6 /64 is one key), or three for a reserved source (the 2 reserved slots, then its break-glass slot; all loopback clients behind an undeclared proxy share these three), so it is the number of keys the attacker controls divided by the time of one attempt (a hash plus two database reads, roughly 15-100 ms), further limited by the lane size (4 at the default pool, 1 on pools of 10-15) and the per-address login rate limit; a correct password must still pass the mandatory second factor, whose own failure budget (above) applies. Residual: as many distinct source addresses as the lane has slots (4 at a pool of 64 or more, **one on pools of 10-15**, and one for everyone behind a proxy that is not declared with `--auth-trusted-proxy-*`) that each keep an attempt in flight continuously can make the operator's attempt be refused with the generic `401` while the flood lasts; the operator retries, nothing is locked, and no admission percentage is promised. On a small pool this is cheap for an attacker, so size `--http-worker-threads` at 64 or more where break-glass matters.

**Two thresholds.** A wrong password is counted against the account **and the address it came from**. After `--auth-lockout-threshold` (default 5) failures from one address, that address is locked out of that account; other addresses can still sign in. After `--auth-lockout-account-threshold` (default 100) failures on the account from all addresses together within one window (which starts at the first of them), the account refuses every address it does not **recognise**. An address is recognised for 30 days after it completes a password sign-in (up to 16 per account); a recognised address is still held to 5. The server stores these addresses with the account: a password attempt on the account deletes the ones with no sign-in or attempt in the last 30 days, and an account nobody signs in to keeps them until a password reset, password change or deactivation. Both locks last `--auth-lockout-window-secs` (default 900) and end by themselves. The address is the same client key the login rate limit uses (see "The client key"), so declare your proxy or every user shares one address.

**What this means for guessing and denial.** One account can receive about 100 + 16 x 5 = 180 password guesses per 15-minute window, however many addresses an attacker has, about 20 times what a single per-account lock of 5 would allow. The window is fixed from its first attempt, so a burst that straddles two windows can reach about twice the account figure in a shorter span. In exchange, a few wrong passwords from elsewhere no longer lock you out. Denial is moved, not removed: everyone behind one shared address can be locked by 5 wrong passwords from it; an address the account has not recognised can be refused by 100 failures from about 20 addresses; an administrator password reset forgets all recognised addresses, and changing your own password forgets all of them except the one you change it from.

**The password attempt is reserved in the database before it is checked.** Lockout accounting runs in the auth store, not in the server process, so it is the same on every replica. For any name other than the armed break-glass account, whenever `--auth-lockout-threshold` is above 0, the server locks the account's row, checks both locks, counts the attempt and arms a lock when a count reaches its threshold, all on the database clock, and only then is the password hashed, however many requests race and on however many replicas. An attempt that finds a lock is answered with the uniform `401`, is neither hashed nor counted, and writes no count or lock (it still deletes address rows older than 30 days). An unknown or inactive name finds no row: it is hashed against a dummy salt, so it costs the same HASH work, and it creates nothing. A correct password gives the reservation back: it subtracts that address's count from the address and from the account, never resets (so failures from elsewhere stay; if the two counts restarted at different times a success can also take back up to 4 of them), clamps at 0, and lifts a lock only if its count is back under the threshold. A store fault that proved nothing, or an exception between the reservation and the verdict, gives back exactly one; so does a store error returned after the hash matched. A correct password retries a failed refund once (no sleep) when the failure is a pool or row-lock timeout. A verified wrong password keeps its strike. Threshold 0 and the break-glass account take no reservation.

Nothing waits on another request for the same name, and no lock is held in the server process: a request either takes a slot in its lane at once or answers `429`, and its reservation waits for the account's row for at most 150 ms (the same bound applies to the refund after a correct password). `auth.lockout.applied` is audited, evented and counted once per lock, naming the threshold crossed (`scope=source` or `scope=account`) and the address; a correct password on the threshold-th attempt writes no lock row and leaves no lock. `auth.lockout.cleared` is audited only when a success gave back earlier failures. Timing is not uniform: a known name also pays a committed reservation write and, on success, a refund, and a locked account skips the hash; this is the documented accepted timing residue. Status, body and headers do not differ.

**Fail closed when the attempt cannot be counted.** If the reservation cannot be written (the store is unreachable or read-only, the pool is exhausted, or the account's row stayed locked past 150 ms) the password is never checked and the request is answered `503` with `Retry-After: 2`, even if the password was right. Login therefore needs a writable primary; a store brownout stops local-password logins and the password-change proof for its duration. `yuzu_auth_secret_unavailable_total` and `yuzu_auth_read_degrade_total` move, with reason `pool_acquire_timeout` (no connection), `row_lock_timeout` (the account's row was held) or `query_error` (the write failed). Retry once the store recovers.

**Targeted denial of one account.** Someone who shares your address can lock that address out with 5 wrong passwords. Someone with about 20 addresses can make the account refuse every address it does not recognise, for one window at a time; your recognised addresses keep working. An IPv6 address is counted by its /64, so one allocation can supply many of those. Every attempt, refused ones included, briefly locks the account's row, so a heavy enough flood on one name can also make its owner's sign-in answer `503` when the 150 ms wait runs out. Both locks are audited and an operator unlock clears them.

**Honest limits.**

- The lanes bound concurrent work that takes a slot, and every login request that the `--auth-mode=sso-only` gate does not refuse takes one (including over-length passwords), so concurrent database work for logins is bounded by the cap (66 at the default pool), with two exceptions under `--auth-mode=sso-only`: every request that reaches the `--auth-mode=sso-only` gate, whatever name it submits, shares one arm-state read that runs one at a time outside the cap, and the MFA step's second arm check reads the arm state itself, once per break-glass login that already passed the password and a code. A refused name takes no slot and its only database work is that shared read. Nothing waits for a slot, and no request waits on another request for the same name, so a flood of one name pins no worker beyond the cap's own hashing and database work. A flood from many addresses occupies the cap's workers (66 of 264 at the default pool) and the workers in front of the lanes only until they are refused; while it lasts other sign-ins may answer `429`, and they recover when it stops. A stalled database can hold the whole cap at once, each reservation for at most 150 ms.
- **A flood from many sources still fills the unauthenticated lane.** A flood of distinct client keys takes its 31 slots at the default pool (about 8 keys holding their full share of 4 in flight at the default per-key cap; about 31 only at a cap of 1; a single key if `--auth-pbkdf2-per-source-cap` is raised to the lane size), and sign-ins without a [known-device cookie](#known-device-sign-ins-during-a-login-flood) from other keys answer `429`; as many keys as the break-glass lane has slots keep the break-glass login refused with the generic `401`. What the client key (#8307 part A) covers: (a) clients behind a DECLARED proxy are told apart (each has its own break-glass slot, not one for the whole population), (b) an IPv6 attacker cannot mint free keys inside its /64, and (c) a spoofed `X-Forwarded-For` from outside the declared proxies changes nothing. It does NOT stop an attacker who controls many addresses in different /64s (or many IPv4 addresses), and the proxy mode is only as strong as the proxy: a trusted proxy that passes the client's header through unchanged, or too large a hop count, lets the client choose its key. A proof-of-work step is not built. The lanes are per server replica: the per-address budget, the break-glass lane and the cap are each counted in one process, so with N replicas their effective limits are N times larger. The lockout itself is not per replica.
- By default the key is the TCP peer, so behind a reverse proxy, load balancer or NAT every user shares one per-address budget until you declare the proxy (`--auth-trusted-proxy-cidr` and `--auth-trusted-proxy-count`, see "The client key"). Raise `--auth-pbkdf2-per-source-cap` for the unauthenticated lane, but keep it BELOW the unauthenticated lane size (the table above): a cap at or above the lane hands the whole lane to one key, and therefore to everyone behind an undeclared proxy, and every other key's login answers `429`. The server warns at start when the cap is at or above the lane (it is at the default of 4 on pools under 44). The break-glass lane is not affected by the flag (one slot per key, plus the reserved slots for a reserved source).
- **The lockout is shared by every replica; the lane budgets are not.** Both thresholds hold across replicas.
- **A failed refund, a crash between the reservation and the refund, or an arming attempt whose refund fails, leaves a correct-password attempt counted.** The reservation is written before the check and the refund after it. If the refund write fails (counted as `yuzu_auth_read_degrade_total{reason="lockout_refund_failed"}`) or the server stops between the two, that correct attempt stays in the count until an operator unlock or the window clears it. An exception between the two refunds exactly one. A store brownout that fails refunds, or a restart storm, can therefore lock an account without any wrong password having been sent; and if the attempt that armed the lock is a correct password whose refund fails (on the success exit, or after a store fault during the check), it still writes the `auth.lockout.applied` row (detail ends `refund failed, lock stands`) because the lock is in force. A lock with no `auth.lockout.applied` row remains possible on three exits: (a) a crash or kill between the arming reservation and the write; (b) an exception unwind (the reservation guard's destructor) whose refund fails, since a noexcept destructor cannot write the row; (c) a failed audit write, which is logged at error level. An arming attempt whose refund fails on the success or the transient exit does write the row (marker `refund failed, lock stands`). These are disclosed CC6.3 residuals; reconcile with the runbook query (accounts and addresses with `locked_until > now()` against applied rows). `auth.lockout.cleared` is not written for a lock that expired before the successful attempt, and is written for an arming attempt whose own refund releases the lock in the same attempt. A success from the same address that races the attempt which armed the lock can lift that lock at once (the refund takes the count back under the threshold) while the failed attempt's `auth.lockout.applied` row is still written; the failure stays counted. A refund can also fail with the login having succeeded, so alert on `lockout_refund_failed` separately from the 503 reasons.
- Two mitigations were considered and rejected: separate lanes for known and unknown usernames would let a probe distinguish them under saturation (an account-enumeration oracle, the thing the equal-cost hash exists to prevent), and a longer wait trades slot exhaustion for worker-thread exhaustion on every other route.
- Under `--auth-mode=sso-only`, OIDC and SAML sign-ins never hash a password and are unaffected.

### Logout

```bash
curl -s -b cookies.txt -X POST http://localhost:8080/logout -H "Origin: http://localhost:8080"
```

Returns `200 OK` with `{"status":"ok"}`. The session is invalidated server-side and the `yuzu_session` cookie is cleared via `Set-Cookie` with `Max-Age=0`.

**When the session cannot be deleted** (the session store is unavailable), Sign out answers `503` with `"status":"partial"` and keeps the cookie so it can be retried. A server that has a record of the session refuses it from that moment and closes its open streams, also after the store recovers. Another server, or this one after a restart, may still accept it until a retry succeeds or it expires.

When the store cannot be read, a server that has not seen the session (another replica, one that has restarted, or one whose record of admitted sessions was full) answers `503` saying sign-out was not completed and keeps the cookie, because the stored session may still exist: retry. If the request passes the same-site check it also remembers the sign-out and refuses that session from then on (a page load goes to the sign-in page, even while the store cannot be read); sending the sign-out again once the store is back deletes the stored session. This record is in memory only (a restart forgets it, and other servers never have it), holds at most 10,000 entries, each expiring after 8 hours, and when full changes nothing for further sign-outs. These requests write no audit row; the retry that deletes the session does.

In the dashboard a failed Sign out normally shows no message. Where this server refused the session, the page goes to the sign-in page at its next refresh or navigation; do not read that as signed out everywhere. Once the store is back, sign in and use **Sign out everywhere** (it also revokes your API tokens), or ask an administrator to use **Revoke sessions** on your account.

### Session lifetime

Dashboard cookie sessions have an **absolute lifetime of 8 hours** from login. When this expires the operator is redirected to the sign-in page at `/home`, which remembers the screen that was requested (see `GET /home` in [server-admin.md](server-admin.md)). Sessions are also invalidated server-side by an **explicit action** — logout, session revocation (Settings → User Management → Revoke sessions, or "Sign out everywhere"), a role change, or removing elevation eligibility. For Postgres-backed deployments a session is a durable row (`SessionStore`, HA WS-1/1a, ADR-2002 §4) and therefore **survives a server restart** — a restart no longer drops it. Only config-file-only (non-Postgres) deployments keep the old behavior where a restart clears all sessions. See `docs/auth-architecture.md` "Durable operator sessions (HA WS-1/1a, ADR-2002 §4)".

An optional **idle (inactivity) timeout** can shorten this. When `--session-inactivity-secs` (`YUZU_SESSION_INACTIVITY_SECS`) is set to a positive value, a session idle longer than that window is invalidated server-side and the operator is prompted to log in again — regardless of the 8-hour absolute limit. The default `0` disables it (only the absolute lifetime applies). The window is **sliding**, and what resets it is a request that follows the operator's input: opening a page, or a request the dashboard sends within 5 seconds of a key press, click, tap, scroll-wheel turn or form change (or of accepting a confirmation box). Other requests the dashboard makes by itself do not: timer refreshes, panels that keep checking for a result, live-update streams and their re-checks. Input that sends no request (typing into a form, reading, scrolling) does not extend the session unless a request happens to go out within those 5 seconds. So a tab left open idles out, its next refresh, or the end of its live-update stream, sends it to the sign-in page, and unsent input is lost. When the server ends a live-update stream on a page that uses the dashboard's event-stream markup (the dashboard console, the Groups page and the Settings pending-agents section), the page asks the server who it is signed in as: a `401` sends it to sign-in, and any other answer, including a stream ended because the operator's access changed while the session stays valid, leaves it where it is with its live updates stopped until the page is reloaded. A tab that sends no request and has no such stream stays on screen, showing what it last loaded, until its next request, which the server refuses. If the server cannot read the session (a database outage), those automatic refreshes get a retryable `503` and the page stays where it is; it goes to sign-in only once the session is known to have ended. A click, or a refresh sent just after input, is still answered `401` and goes to sign-in, losing unsent input. A script that reuses a dashboard cookie resets the window with every request, except when it opens an event stream. Scope is **cookie sessions only** — API tokens and MCP tokens are never idle-timed-out, and OIDC users simply re-authenticate via SSO. A recommended hardened value is `900` (15 minutes).

See [Server Administration — CLI flags](server-admin.md) for configuration and `docs/auth-architecture.md` "Inactivity session timeout" for design detail.

**The record of admitted sessions is bounded.** Each server keeps an in-memory record of the sessions it has admitted (the token hash, the account and the state), which is what lets it refuse a session it was told to sign out or revoke while the session store cannot be read. The record holds at most 100,000 entries per server. An entry is kept until that session's original absolute expiry (8 hours after sign-in), including after the session ended by sign-out or revoke, so repeated sign-in and sign-out cannot free room sooner; expired entries are removed once every 1,024 new admissions. When the record is full, no sign-in or request is refused for that reason: the session is still admitted, but it is not recorded. The effect shows only while the session store cannot be read. For as long as the longest-lived unrecorded session would have lasted, a session without a record gets no outage grace: its request is answered as not signed in instead of the retryable `503`, and a stream it holds closes at its next check. Its sign-out is handled as for a session this server has not seen (see [Logout](#logout)). The server writes one warning (`admitted sessions recorded, the limit`) per such period; there is no dedicated metric for the record's size or for a session that did not fit.

### Auth Middleware Behavior

| Client type | Unauthenticated behavior |
|---|---|
| Page request (path is not `/api`, `/mcp`, `/events` or `/metrics` and does not start with `/api/` or `/mcp/`) | 302 redirect to `/home` (the sign-in landing page), with `?next=<screen key>` when the path is one of its screens |
| Machine request (path is `/api`, `/mcp`, `/events` or `/metrics`, or starts with `/api/` or `/mcp/`) | `401 Unauthorized` with the A4 JSON error envelope (`code`, `message`, `correlation_id`, `retry_after_ms`), an `X-Correlation-Id` header carrying the same id, and `WWW-Authenticate: Bearer`; see [REST API](rest-api.md#json-envelope) |

The middleware distinguishes browser from API by request path, not by the `Accept` header.

## HTTPS

Enable TLS for the dashboard and REST API with CLI flags:

| Flag | Default | Description |
|---|---|---|
| `--https` | off | Enable HTTPS listener |
| `--https-port` | `8443` | HTTPS listen port |
| `--https-cert` | (required) | Path to PEM certificate file |
| `--https-key` | (required) | Path to PEM private key file |
| `--no-https-redirect` | off | Disable automatic HTTP-to-HTTPS redirect |

Example:

```bash
./yuzu-server \
  --https \
  --https-port 8443 \
  --https-cert /etc/yuzu/server.crt \
  --https-key /etc/yuzu/server.key
```

When HTTPS is enabled (the default), plain HTTP requests are redirected to HTTPS by default, except `GET`/`HEAD` on the four health-probe paths (`/livez`, `/readyz`, `/health`, `/api/health`), which are served directly. Pass `--no-https-redirect` to not start the HTTP listener at all (HTTPS only; see server-admin.md).

```bash
# Verify HTTPS is working
curl -s --cacert /etc/yuzu/ca.crt https://localhost:8443/api/v1/me \
  -b cookies.txt
```

## OIDC Single Sign-On

Yuzu supports OpenID Connect with PKCE for browser-based SSO against a provider that serves OpenID Connect Discovery (`{issuer}/.well-known/openid-configuration`). Verified end to end against Keycloak 26.4.0 (Linux test host, plain `http` and `https` via a TLS-terminating proxy). Microsoft Entra ID is supported by the standard (endpoints and keys come from its discovery document) but has not been verified end to end by the project; use the manual procedure below.

Yuzu reads the authorization endpoint, token endpoint and `jwks_uri` from the discovery document the first time a sign-in needs them; it never derives them from the issuer URL.

- **The issuer must match byte for byte.** The configured issuer must match the discovery document's `issuer` and the tokens' `iss` byte for byte, including any trailing slash. Copy it from the IdP's discovery document. (Yuzu removes one trailing slash only to build the discovery URL.) An issuer holding a query (`?`) or a fragment (`#`) is refused (`the issuer must not contain a query or fragment`), because OpenID Connect Discovery defines an issuer with neither.
- **Endpoint rules.** Every endpoint in the document must be an absolute URL with the same scheme as the issuer, at most 2048 bytes, with no fragment (`#`, for every discovered endpoint including `jwks_uri`; a query is allowed and is kept: the sign-in redirect appends its parameters with `&`, and the authorization endpoint's query must not use the names of the OAuth request parameters Yuzu adds: `client_id`, `response_type`, `scope`, `redirect_uri`, `state`, `nonce`, `code_challenge` and `code_challenge_method`, compared ASCII case-insensitively after percent-decoding; a query on the token endpoint is kept too, and a test pins the request target the IdP receives on Linux, macOS and Windows), and a plain `host[:port]` authority (a host of at most 253 bytes, a port from 1 to 65535, no user info). An IPv4-mapped IPv6 literal such as `[::ffff:1.2.3.4]` is rejected on purpose: the HTTP client library cannot represent it. Use the IPv4 address or a host name. The document must list all three of `authorization_endpoint`, `token_endpoint` and `jwks_uri`.
- **Entra issuer.** Use the tenant-ID form, `https://login.microsoftonline.com/<tenant-guid>/v2.0`. A tenant domain name, `common` and `organizations` do not give an issuer that equals the document's, so they fail the exact issuer check.

**Test Connection.** In Settings, "Test Connection" fetches and validates the discovery document with the validation a sign-in applies, for the issuer typed in the form (the saved issuer when the field is blank), then fetches the `jwks_uri` and reports how many signing keys it found. The two requests run one after the other, each with its own total bound (see Timing below), so one click can take up to about 20 s in the worst case (a slow discovery document followed by a stalled JWKS fetch); a dead IdP fails at the discovery step. The typed issuer and the `jwks_uri` it leads to are subject to the same egress policy as a sign-in (see "Network and trust"): an internal address is refused with `address not permitted by the OIDC egress policy` unless the server runs with `--oidc-allow-private-networks`, and link-local and cloud-metadata addresses are always refused. It checks discovery and signing keys only: it does not exercise the token endpoint, the client secret, the redirect-URI registration, the audience or the group claims. Step 4 of the procedure below is the real sign-in test.

**Test Connection is a connectivity check, not a guarantee of what a sign-in will hit.**

- It makes its own requests and never reads or clears the running provider's state: the 30 s no-retry window after a failed discovery (except one refused with "the host name lookup was not started") and the mark that another sign-in is fetching discovery. It can be green while sign-ins are being refused by either.
- It uses the issuer typed in the form, which may differ from the issuer the running provider was built with.
- It skips TLS verification when the form's `skip_tls_verify` checkbox is ticked OR the server's current `skip_tls_verify` value is true (the value the form shows ticked), so unticking the box cannot turn verification on while that value is true. That value is the `--oidc-skip-tls-verify` flag at start, replaced by the stored Settings value once boot has applied it, and by the form's value after a save. The running provider keeps the value it was built with (the flag at start; the form's value after a save), so after a restart with a stored Settings value that differs from the flag the two disagree.

### Manual verification against a real IdP

The unit tests run against a loopback IdP, not a real one. To check a real provider, use this procedure (Keycloak is the quickest to stand up locally). The sign-in itself was verified against Keycloak 26.4.0, over plain `http` and over `https` on a Linux test host; the admin-console paths below follow that version's console, so correct them if your console differs:

1. Run Keycloak and create a realm. Create the client (Clients > Create client): in the wizard's Capability config step switch **Client authentication** On (that is what makes it a confidential client; the default is Off) and leave the standard flow enabled, and in the Login settings step enter `https://<yuzu-host>/auth/callback` (or your `--oidc-redirect-uri`) as a Valid redirect URI. After creating the client, open its Settings tab and check the stored Valid redirect URIs: the value must be exactly the callback URL you entered, with no `/*` appended. The client secret is on the client's Credentials tab. For the admin mapping, open Clients > your client > Client scopes > the `-dedicated` scope. While it has no mappers, click **Configure a new mapper**; once one exists the button is Add mapper > By configuration. Choose Group Membership and set Token Claim Name to `groups` (the form opens with it empty), switch **Full group path OFF** (it defaults to ON) and leave Add to ID token on (the default). Create a group (Groups > Create group, for example `yuzu-admins`) and add your test user to it (Users > the user > Groups > Join group: tick the group, then click Join).
2. Start the server with `--oidc-issuer https://<keycloak>/realms/<realm>`, the client id and secret, `--oidc-redirect-uri` (set it explicitly: when omitted it defaults to `http(s)://localhost:<port>/auth/callback`) and `--oidc-admin-group yuzu-admins` (the value of the entry in the token's `groups` claim; with Full group path off that is the group's name). The issuer must equal the `issuer` in `https://<keycloak>/realms/<realm>/.well-known/openid-configuration`. The sign-in page (`/home`) shows a "Sign in with single sign-on" link whichever OIDC provider is configured; it starts the same flow. Keycloak's stock endpoints (`/protocol/openid-connect/auth`, `/token`, `/certs`) need no proxy or rewriting: they come from the discovery document.
3. In Settings, click "Test Connection": it should report that it discovered the authorization, token and JWKS endpoints and how many signing keys it found.
4. Open `/auth/oidc/start`, sign in at the IdP and confirm you land in the dashboard as an administrator. Then remove the user from the group and confirm the next sign-in is not an admin session.

This procedure does not include a wrong-audience check. The refusal of a token minted for another client is covered by the unit tests (`test_oidc_provider.cpp`), and it was reproduced once against a real Keycloak through a fault proxy that swapped the client id; it is not a step of the procedure.

### Network and trust

- **Direct egress.** The Yuzu server itself must reach the issuer host, and also the hosts in the document's `jwks_uri` and `token_endpoint`, which may differ from the issuer host (some providers serve `jwks_uri` from another host). Only the authorization endpoint is visited by the browser alone.
- **ASCII host names only.** A host name that contains a byte outside ASCII is refused wherever it appears (the issuer, a discovered or a configured endpoint) with the same errors as any other malformed host (for example `the issuer has no well-formed host`), because the egress check and the Windows token request would otherwise ask the resolver for different names. Give an internationalized name in its punycode (`xn--`) form.
- **No proxy.** No HTTP(S) proxy is used on the discovery and JWKS path (no proxy setting is applied and the proxy environment variables are not read), so the server needs a direct route to those hosts. This is unchanged by the egress policy below. The one exception is the Windows token request: WinHTTP uses the system default proxy (`WINHTTP_ACCESS_TYPE_DEFAULT_PROXY`), so on a proxy-only Windows server the token step can work while discovery and the JWKS fetch fail.
- **Egress policy (which addresses the server will connect to).** Every OIDC request the server makes (discovery, the JWKS, Test Connection, and the token POST) first resolves the target host name itself and classifies EVERY address it gets, by the address bytes and not by the text (an IP-literal host is classified directly, without DNS, and an IPv4-mapped IPv6 address such as `::ffff:169.254.169.254` is classified by the IPv4 address inside it). If no address is permitted the request is not made, and the error is the fixed text `request failed: address not permitted by the OIDC egress policy` (`token endpoint request failed: ...` for the token POST), which names no address; the server log names the host and the address class. Two tiers, plus one rule on the scheme:
  - **Always refused, no switch:** unspecified addresses (`0.0.0.0/8`, `::`), link-local (`169.254.0.0/16`, `fe80::/10`, which holds the cloud metadata address `169.254.169.254`), the other cloud metadata addresses (`100.100.100.200`, `168.63.129.16`, `192.0.0.192`, all of `fd00:ec2::/32`, `fd20:ce::254` and `fd00:c1::a9fe:a9fe`), multicast, and the reserved block `240.0.0.0/4` including `255.255.255.255`. The rest of `192.0.0.0/24` is non-global and the rest of `fc00::/7` is unique-local; `--oidc-allow-private-networks` admits both.
  - **Refused unless the server operator sets `--oidc-allow-private-networks`:** loopback (`127.0.0.0/8`, `::1`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), carrier-grade NAT (`100.64.0.0/10`), IPv6 unique-local (`fc00::/7`), and other non-global blocks (documentation, benchmarking and IETF protocol-assignment ranges, and any IPv6 address outside `2000::/3`; inside it the IETF protocol-assignment block `2001::/23`, which holds Teredo `2001::/32`, IPv6 benchmarking `2001:2::/48` and ORCHID `2001:10::/28`, is non-global except the sub-ranges the IANA IPv6 special-purpose registry marks globally reachable: `2001:1::1`, `2001:1::2`, `2001:1::3`, `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28` and `2001:30::/28`; a range the registry does not positively mark globally reachable is refused).
  - **Plain http to a public address is refused, with no switch.** A request over `http://` whose target address is public (an IP-literal host or a name that resolves to one, including the SIIT or IPv4-compatible form of a public IPv4 address) is not made, and the error is the distinct fixed text `request failed: plain http is not permitted to a public address` (`token endpoint request failed: ...` for the token POST); a public address in a mixed answer list is skipped, never connected to. `https://` to a public address is unchanged. `http://` to a loopback, private, carrier-grade NAT or unique-local address is still governed by `--oidc-allow-private-networks` alone, and stays exposed to anyone on that network path: the keys, the token response and the client secret travel unencrypted there. This is the realistic internet man-in-the-middle case closed; it does not make a private-network `http` issuer safe.
  - **NAT64.** An IPv6 address inside a NAT64 prefix is classified by the IPv4 address embedded in it, so `Pref64 + 169.254.169.254` is link-local and `Pref64 + 10.0.0.5` is private, whatever the prefix looks like on its own. Every RFC 6052 section 2.2 layout is decoded (`/32`, `/40`, `/48`, `/56`, `/64`, `/96`, including the skipped reserved octet). The server learns prefixes two ways: from the operator (`--oidc-nat64-prefix`, below) and from RFC 7050, by resolving `ipv4only.arpa` and decoding the IPv6 answers that embed `192.0.0.170` or `192.0.0.171`. The `ipv4only.arpa` lookup is made only when a request is about to be pinned to an IPv6 address that would otherwise be permitted (never for an IPv4-only request), within the request's DNS timeout, and repeated after 10 minutes when it learned a prefix and after 1 minute when it learned none; a lookup that fails or times out counts as "none discovered" and does not fail the request, because most networks have no DNS64. On Linux and macOS the lookup runs through the OIDC name-lookup pool: if it times out or fails it is remembered as failed for 1 minute, and IPv6 destinations are classified with the prefixes already learned (none on a fresh start) until then; a lookup refused only because the pool was full or a worker could not be created is not remembered and is tried again on the next fetch; until then IPv6 destinations are classified with the prefixes already learned (none on a fresh start) and without a fresh probe, except that an address in the local-use prefix `64:ff9b:1::/48` that those prefixes do not cover is refused with the fixed reason "the host name lookup was not started"; that refusal is not remembered, so the next fetch probes again. This lookup is exempt from the per-name limit and the 3 s refusal memory described under "Timing" below: it takes no per-name count, is never refused by either, and only the pool's cap can refuse it. The pool's cap is its only bound. On a DNS64 network, set `--oidc-nat64-prefix` so that vetting does not depend on this lookup. A learned prefix is never forgotten: later answers (empty, A-only or different) only add to the set, which is kept until the server restarts, so a resolver cannot make the server unlearn a translator it already saw. The set holds at most 64 prefixes; an answer that would exceed that is never installed partially, and requests that need the learned prefixes are refused with the fixed text `the NAT64 prefix discovery answer exceeds the supported number of prefixes` until a later answer fits. A prefix, configured or learned, is trusted to describe a translator: the embedded IPv4 address decides, so a configured prefix may permit a destination its own address class (a unique-local prefix for a private-network NAT64, say) would otherwise gate; only the always-refused tier is never relaxed. A learned prefix is only consulted for an address the built-in rules would permit, so it cannot relax a refused one. The well-known prefix `64:ff9b::/96`, IPv4-mapped IPv6 and 6to4 are decoded without any lookup. So are SIIT (`::ffff:0:0:0/96`) and IPv4-compatible (`::/96`) addresses, which are classified by the IPv4 address they embed but never as more open than non-global: `::ffff:0:a9fe:a9fe` is link-local and always refused, `::7f00:1` is loopback, and `::808:808` stays non-global. Plain http to the SIIT or IPv4-compatible form of a public address is refused as plain http to a public address is, whatever the switch says. An address in the local-use NAT64 prefix `64:ff9b:1::/48` is decoded only through a configured or learned prefix that covers it; without one the destination behind it cannot be checked, so it is refused whatever the switch says (another, permitted member of the same answer is still used, except by the Windows token POST, which refuses a mixed answer outright). If your network translates through a local-use prefix, declare it with `--oidc-nat64-prefix`. Declare the translator's exact prefix and length, which may be longer than the `64:ff9b:1::/48` block itself: a prefix of the wrong length decodes the wrong IPv4 address and can make an internal address, the cloud metadata address included, read as public. **Operator warning:** a configured prefix asserts that a NAT64 translator lives there and can permit HTTPS connections to ULA addresses even when `--oidc-allow-private-networks` is off; declare only actual translation prefixes (native IPv6 services inside a declared prefix get the same embedded-IPv4 classification; always-refused addresses remain blocked).
  - **Residual: translators the server cannot see.** A translator whose prefix is neither discoverable (no DNS64 answer for `ipv4only.arpa` on the server's resolver) nor configured, a proxy, a VPN, or CLAT/464XLAT outside the host, is invisible: an address such a path maps to a private or link-local destination is classified from its own bytes, so it can read as public. TLS verification still uses the host name, so over `https` such a path is limited to a blind TCP connect, and plain `http` to a public-looking (translated) address is refused by the rule above.

  The switch is a process-level flag (`--oidc-allow-private-networks`, env `YUZU_OIDC_ALLOW_PRIVATE_NETWORKS`, default off). It cannot be set from the dashboard, from `POST /api/settings/oidc` or from any REST body: a Settings save rebuilds the provider with the value from the server's own configuration and ignores any field of that name. An IdP on a private network (a typical self-hosted Keycloak or ADFS) needs the switch; a public IdP does not. The check applies to each request's own host, so a `jwks_uri` or `token_endpoint` on another host is vetted when it is used, not when the issuer was. On Linux and macOS the connection is then PINNED to a vetted address (TLS server-name indication and certificate verification still use the host name), so a DNS answer that changes between the check and the connect cannot redirect the request. A host with several permitted addresses is tried address by address while the connect fails. **Windows token POST:** WinHTTP resolves the name on its own and cannot be pinned, so the token request is only pre-checked (the name is resolved and classified, then WinHTTP resolves it again). Because WinHTTP may connect to any address of its own answer, the pre-check is strict: if ANY address the name resolves to is refused, the request is refused outright, even when another is permitted (elsewhere a mixed answer is pinned to its permitted address). A DNS answer that changes between those two lookups (DNS rebinding) is NOT covered on that one request. The Windows token request does not follow redirects (the WinHTTP redirect policy is set to never) and accepts only HTTP status 200, as the other platforms do: a token endpoint that answers 3xx cannot send the request on to a host that was never checked, and the sign-in fails. A Windows name lookup that does not finish even after it is canceled is kept by the server until it completes and then freed; 16 stuck lookups at once make further name lookups fail closed ("the host name did not resolve") until one completes. Discovery and the JWKS use the portable HTTP client on every platform and are pinned there too.
- **Use an https issuer.** The JWKS fetched from the issuer is the trust root for every ID token, and the client secret is sent to the token endpoint, both over the issuer's own scheme. With an `http://` issuer anyone on the network path can substitute the keys and mint a sign-in for any user, or read the client secret. The server logs a warning at start-up and at every Settings save for an `http://` issuer on a non-loopback host. An `http://` issuer (or endpoint) whose address is PUBLIC is refused outright; one on a loopback or private address is allowed only with `--oidc-allow-private-networks`, and remains exposed to anyone on that network path: use `http://` for a loopback lab only. See [Security hardening -> OIDC](security-hardening.md#oidc-hardening).
- **TLS verification.** `--oidc-skip-tls-verify` now also governs the discovery and JWKS requests, as well as the token request on Linux and macOS. The Windows token request uses WinHTTP, which ignores it. A private CA is trusted through the server's operating-system trust store (on Windows see [TLS](tls.md#windows-outbound-https-trust-store) for what the discovery and JWKS requests now require); there is no OIDC-specific CA setting. On Linux the OpenSSL environment variable `SSL_CERT_FILE` also supplies trust for discovery, the JWKS request and the token POST (verified with a private CA and a failing run without it: `request failed: SSL server verification failed`); the operating-system store itself was not tested here.
- **When the IdP is contacted.** Nothing contacts the IdP at server start or when you save the OIDC settings: the first sign-in after a restart (or after a save, which rebuilds the provider) pays one discovery round trip. "Test Connection" checks reachability and trust before then, within the limits listed above.

### Server Configuration

OIDC can be configured in two ways:

**Option 1: Dashboard Settings** (convenient, but NOT durable on its own - see below; set Option 2 as well)

Navigate to **Settings → Security and sign-in** in the dashboard and use the **Single sign-on** panel (the older Settings page carries the same form under **Directory Integration / OIDC SSO**). Enter the issuer URL, client ID, client secret, and admin group ID. Fill in **Redirect URI**: it is required and must be exactly the callback URL registered at the IdP; a blank value is refused with a red message naming the field, because a provider without one never fetches discovery and `GET /auth/oidc/start` would answer `500` (only the startup flag path fills in the localhost default). Click **Test SSO** to check the issuer's discovery document and signing keys (it does not test the client ID or secret), then **Save SSO settings**; the confirmation names the admin group, because changing or clearing it signs SSO administrators in as ordinary users. The panel's status reads **Running** when the live provider is active, **Saved, not running** when the values are stored but no provider is running, and **Not configured**. Changes take effect immediately on the running server - but **only on the running server**. The provider is rebuilt at the next startup from the command-line or environment values, before the stored settings are read, and nothing rebuilds it afterwards. **If you configure OIDC only here, SSO stops working after the next restart** (the dashboard and `GET /api/config` will still show it as configured). Set the same values as CLI flags or environment variables per Option 2 as well, and see [Security hardening -> OIDC](security-hardening.md#oidc-hardening) before rotating a secret.

**Option 2: CLI flags**

| Flag | Description |
|---|---|
| `--oidc-issuer` | Issuer URL, exactly as the IdP's discovery document states it in `issuer` (e.g., Entra: `https://login.microsoftonline.com/<tenant-guid>/v2.0`; Keycloak: `https://<keycloak>/realms/<realm>`) |
| `--oidc-client-id` | Application (client) ID from the IdP |
| `--oidc-client-secret` | Client secret (required for Entra/Azure AD web apps) |
| `--oidc-redirect-uri` | Callback URL. If omitted it defaults to a localhost URL derived from the listen port (`http(s)://localhost:<port>/auth/callback`); set it explicitly for any real IdP. It must match the IdP's registration. The request `Host` header is never used |
| `--oidc-admin-group` | The value of the entry in the token's `groups` claim that maps to the admin role (the group object ID for Entra; the group name for Keycloak with Full group path off). The value is trimmed automatically, same as `--saml-admin-group` — #1830 |
| `--oidc-skip-tls-verify` | Disable TLS cert verification for OIDC discovery, JWKS and (Linux/macOS) token requests (insecure, dev only). The Windows token request ignores it |
| `--oidc-allow-private-networks` | Let the OIDC discovery, JWKS and token requests connect to loopback, RFC 1918, carrier-grade NAT and IPv6 unique-local addresses (an IdP on the internal network). Off by default. Link-local and cloud-metadata addresses stay refused either way. Env: `YUZU_OIDC_ALLOW_PRIVATE_NETWORKS`. Not settable from the dashboard (see "Egress policy") |
| `--oidc-nat64-prefix` | Comma-separated NAT64 prefixes (RFC 6052: `/32`, `/40`, `/48`, `/56`, `/64` or `/96`, for example `2001:db8:122:344::/64`) in use on this network. An IPv6 address inside one is classified by the IPv4 address it embeds (the prefix is trusted to describe a translator, so it may permit a destination its own address class would gate). Prefixes the network's DNS64 announces for `ipv4only.arpa` (RFC 7050) are learned without this flag; set it when the network does not announce them. Default: none. At most 16 entries; an unparsable entry, a length outside that set or non-zero bits after the prefix is a startup error. Env: `YUZU_OIDC_NAT64_PREFIXES`. Not settable from the dashboard (see "Egress policy"). Outbound connections read the same declared prefixes, and there a prefix can only refuse: an IPv6 address inside one must be accepted by its own class and by the IPv4 address it holds (see [Outbound connections](outbound-connections.md#the-host-check)) **Operator warning:** a configured prefix asserts that a NAT64 translator lives there and can permit HTTPS connections to ULA addresses even when `--oidc-allow-private-networks` is off; declare only actual translation prefixes (native IPv6 services inside a declared prefix get the same embedded-IPv4 classification; always-refused addresses remain blocked). |

Saving the OIDC settings in the dashboard, or writing an `oidc_*` key through `PUT /api/config/{key}`, needs the administrator role on your own account (the session's role must be `admin`: a local administrator, an administrator SSO session or an eligible SSO administrator API token; an RBAC Administrator grant alone does not count): a session that is administrator only through a temporary elevation is refused with `403`. A stored `oidc_admin_group` still applies after a restart.

The same applies, with a temporary elevation admitted, to the administrator-only keys `plugin_signing_required`, `dex_alert_routing`, `dex_blast_min_devices`, `dex_blast_window_seconds`, `dex_blast_cooldown_seconds`, `dex_cohort_export_key` and `audit_retention_days`: `Infrastructure:Write` alone no longer suffices to write them through `PUT /api/config/{key}`; the caller needs the administrator role, as on the Settings pages, and an MCP-tier token is refused. The role is the account's legacy role or a live temporary elevation, never an RBAC grant; an RBAC Administrator grant alone does not count. The one exception is an eligible OpenID Connect administrator token, which resolves `admin` through its `Administrator` grant (see [Tokens minted by an SSO administrator](#tokens-minted-by-an-sso-administrator)). `audit_retention_days` has no Settings page; it is in this class by design because it is the stored audit-retention setting, not because a `PUT` changes the retention applied today: the value is stored only, and the enforced window is `--audit-retention-days` (or `YUZU_AUDIT_RETENTION_DAYS`) plus a restart.

Example startup:

```bash
./yuzu-server \
  --https --https-port 8443 \
  --https-cert /etc/yuzu/server.crt \
  --https-key /etc/yuzu/server.key \
  --oidc-issuer "https://login.microsoftonline.com/abcd1234-.../v2.0" \
  --oidc-client-id "11111111-2222-3333-4444-555555555555" \
  --oidc-client-secret "your-client-secret" \
  --oidc-redirect-uri "https://yuzu.example.com:8443/auth/callback" \
  --oidc-admin-group "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
```

### OIDC Login Flow

1. User clicks "Sign in with single sign-on" on the sign-in page (`/home`; the link appears only when a provider is configured).
2. Browser is redirected to `GET /auth/oidc/start`, which generates a PKCE challenge, sets the browser-binding cookie, and redirects to the IdP's authorization endpoint.
3. User authenticates at the IdP.
4. IdP redirects back to `GET /auth/callback` with an authorization code. The browser presents the binding cookie.
5. Server checks the binding cookie, exchanges the code for tokens, validates the ID token, extracts claims, and creates a local session.

```
Browser           Yuzu Server               IdP
  |                    |                          |
  |-- GET /auth/oidc/start -->                    |
  |<-- 302 + Set-Cookie (binding) --|             |
  |                    |-- 302 authorize?... ---->|
  |                    |                          |
  |                    |          (user authenticates)
  |                    |                          |
  |                    |<--- 302 /auth/callback --|
  |<-- Set-Cookie -----|                          |
```

### OIDC sign-in fails

Run "Test Connection" in Settings first: it shows whether the server can fetch and validate the discovery document and the signing keys for the issuer typed in the form, which often points at the same cause as a failed sign-in but does not reproduce one (see "Test Connection" above for what it does not read). Then read the server log (a `--log-file` can trail the console output by several seconds, so give it time before concluding a line is missing).

| What you see | Log line (server log) | Meaning |
|---|---|---|
| `GET /auth/oidc/start` answers JSON `500` "could not start the SSO sign-in flow" | `OIDC auth flow could not start: OIDC discovery unavailable` | Discovery failed or is inside its 30 s no-retry window. The cause is on the earlier `OidcProvider: discovery failed for issuer <issuer>: <reason>` line. A reason of `the host name did not resolve` means the lookup ran and failed: an answered NXDOMAIN or SERVFAIL, or a lookup that outlived the per-operation timeout (5 s by default); this failure is remembered for the 30 s window. A reason of `the host name lookup was not started` means all 16 OIDC name-lookup slots were held by lookups still waiting on an unresponsive resolver, a worker could not be created, 8 lookups for the same name were already outstanding, lookups for 64 names were already outstanding, a lookup for the same name was refused or timed out in the last 3 s, or the admission check did not complete, so the lookup was refused at once without waiting; the sign-in does not remember this for the 30 s window, and the next sign-in tries again (a name refused from memory is refused for up to 3 s). The same texts appear for the JWKS fetch and the token exchange. See "Name lookups stuck on the resolver" below to tell them apart. Explicit endpoint values exist only as a test seam in the provider: no flag, environment variable or Settings field sets one, so a deployment always takes its endpoints from the discovery document. Or another sign-in is fetching discovery right now: that caller gets the same `500` and the same log line with NO cause line of its own (normal at the first sign-ins after a restart or a Settings save, even when the IdP is healthy; retry in a moment). That state ends when the fetch in progress returns, which is within the total bound (10 s by default: the 5 s per-operation timeout times 2) on every platform. If sign-ins keep getting this answer with no cause line well past that, restart the server: the in-flight mark is held in memory and a restart clears it. |
| The browser lands on `/home?error=sso_failed` (via `/login?error=sso_failed`) | `OIDC callback failed: OIDC discovery unavailable` | The token request needed discovery and it failed (same cause line as above, or another sign-in is fetching discovery right now and this one got no cause line). |
| Settings "Test Connection" shows `Discovery failed: request failed: the host name lookup was not started` | `OIDC egress: the name lookup for '<host>' was not started: ...` | The server did not start the lookup; the causes are listed under "Name lookups stuck on the resolver" below. It can be momentary, for example a name refused for 3 s after another lookup of it was refused or timed out; retry after about 3 s. If it persists, follow that section. |
| The browser lands on `/home?error=sso_failed` (via `/login?error=sso_failed`) after the user finished the identity provider's steps | `OIDC handle_callback: token exchange failed: token endpoint request failed: the host name lookup was not started` | The sign-in's pending state is single-use and is used up before the token request is made, so a refused token lookup ends that sign-in, and repeating the callback does not complete it. The user starts a new sign-in, which can ask for the identity provider's steps again, multi-factor included. A full pool did this before; it now also happens when the name was refused for 3 s, has 8 lookups outstanding, lookups for 64 names are already outstanding, or the admission check did not complete. |
| The browser lands on `/home?error=sso_failed` (via `/login?error=sso_failed`) | `OIDC callback failed: JWKS signing keys unavailable` | The signing keys could not be fetched; look for `OidcProvider: JWKS fetch failed: <reason>` (the reason is the same `HTTP <status>` or `request failed: <detail>` text as for discovery), `OidcProvider: JWKS response missing 'keys' array`, `OidcProvider: JWKS parse error: <detail>`, or `OidcProvider: discovery is unavailable, cannot fetch signing keys` (discovery failed, is inside its 30 s window, or another sign-in is fetching it; see the discovery rows above). |
| The browser lands on `/home?error=sso_failed` (via `/login?error=sso_failed`) | `OIDC callback failed: JWT signature verification failed: JWT signature verification failed ... token may be forged` (the second part carries a dash character between `failed` and `token`) | The token's signature does not verify against the key it is checked with. Every sign-in fetches the JWKS afresh and checks the token against that answer only, so a key rotation is not a failure. If a named `kid` is not in the key set just fetched, the token is refused with `...no matching JWKS key found for kid=<kid>` (a token from a different realm or tenant, or a key the IdP no longer publishes): it is never checked against another key. A token with NO `kid` member is checked against each usable key of the fetched set in turn (at most the first 16, in the order published); if none verifies it, the result is the `token may be forged` failure above, and with more than 16 usable keys the log adds `the token has no kid, matched none of the first 16 of the N usable keys, and the rest were not tried`. `no matching JWKS key found` can also mean the IdP's signing key was skipped at parse because it is an RSA key under 2048 bits or has an unusable exponent: look for the earlier `failed to parse JWK kid=...` line. A `kid` that is present but empty or not a string is refused (`JWT kid is not a non-empty string`). If the fetch itself fails (or the answer is not a JWKS), the result is `JWKS signing keys unavailable` instead (the row above); an answer with no usable keys gives the `no matching JWKS key found` refusal. |
| `GET /auth/oidc/start` or `GET /auth/callback` answers HTTP `429` with JSON `rate limit exceeded` and `Retry-After: 1` | None from the OIDC code; the request is refused before it reaches the provider | The source address is over the per-source login rate limit, a bucket shared with local login and SAML sign-in. One sign-in uses two requests from the browser's address, one for start and one for the callback. Raise `--login-rate-limit` (`YUZU_LOGIN_RATE_LIMIT`, default 10 per second). Behind a proxy or NAT that does not preserve the client address, all users share one source address and one bucket. A refused callback does not consume the pending sign-in (it stays valid for 10 minutes), so repeating the same callback URL after a moment can complete it. |
| The browser lands on `/login?error=sso_failed` (SAML: `/login?error=saml`) for a user whose SCIM record was deleted and provisioned again | `ADR-2001: revoking <what> of '<principal>' did not persist, so its orphaned identity link is not repointed`, or `ADR-2001: no usable API token store, so the orphaned identity link of '<principal>' is not repointed`, or `ADR-2001: identity link not written (...): it is orphaned and this sign-in did not revoke the identity's credentials; the sign-in is refused` (SAML: `ADR-2001: SAML identity link not written (...)`) | Before the sign-in moves the identity link to the new SCIM user, the server revokes that identity's API tokens and ends its sessions. That revoke did not complete, so the sign-in is refused: no session is created and the link is not moved. Audit rows: `auth.sso.relink_revoke` (`failure`) and `auth.oidc_login_failed` or `auth.saml_login_failed` (`denied`, `reason=relink_revoke_failed`). Restore the Postgres store named by the log line; the next sign-in tries again. The same `reason` with no `auth.sso.relink_revoke` row and the log line `the sign-in is refused` means no revoke ran, because the link became orphaned after the revoke decision (a SCIM delete landed in between); the next sign-in revokes first. |
| The browser lands on `/login?error=sso_failed` (SAML: `/login?error=saml`) on a sign-in that the identity provider accepted, while SCIM is enabled | `ADR-2001: identity link not decided`, or a SAML `auth.saml.link_lookup_failed` audit row | The server could not read the SCIM records that decide whether to link this identity, so the sign-in is refused: without the link a later deprovision would not reach this user. Audit: `auth.oidc_login_failed` or `auth.saml_login_failed` (`denied`, `reason=identity_link_read_failed`). Restore the Postgres store and sign in again. |
| The browser lands on `/login?error=sso_failed`, the same page as the identity-provider rows above, but the identity provider answered correctly | `OIDC callback refused after the session was minted: the identity fact for '<user>' could not be written` | The sign-in passed every check, but the write of the administrator-group record to the auth store failed, so the sign-in is refused: the session just minted is ended and no cookie is set. The cause is the auth store (the Postgres `auth` schema), not the identity provider. Look for the `auth.oidc_login_failed` audit row with `reason=identity_fact_write_failed`, the counter `yuzu_auth_sso_admin_fact_write_total{result="failed"}`, and the alert `YuzuOidcSignInAuthStoreWriteFailed`. A refused sign-in is not a no-op: when group provisioning applies, the identity-provider group memberships are reconciled before the session is minted, so memberships synced at that sign-in may already have been applied although no session was issued. The user signs in again once the store accepts writes. See "OIDC sign-ins refused: auth store write failed" in the [auth store recovery runbook](../ops-runbooks/auth-db-recovery.md#oidc-sign-ins-refused-auth-store-write-failed). |
| The browser lands on `/login?error=saml`, the same page as the identity-provider rows above, but the identity provider answered correctly | `SAML callback refused before a session was minted: the identity row for '<principal>' could not be written` | The sign-in passed every check, but the write of the principal's `auth.users` row to the auth store failed, so the sign-in is refused: no session is created and no cookie is set. The cause is the auth store (the Postgres `auth` schema), not the identity provider. Look for the `auth.saml_login_failed` audit row with `reason=identity_fact_write_failed` and the counter `yuzu_auth_saml_login_total{result="error"}`. The alert `YuzuOidcSignInAuthStoreWriteFailed` watches only the OIDC counter and does not fire for SAML; `yuzu_auth_sso_provision_total{source="saml"}` counts the successful row writes. A principal id the account store cannot hold gets no row and is not refused. The user signs in again once the store accepts writes. |

The `<reason>` of a discovery failure is one of: `issuer mismatch: the discovery document names "<value>"` (the document's `issuer` is not the configured issuer); `discovery document has no <field>`; `<field> is not an absolute https URL on the issuer's scheme` (also shown for an endpoint that is over 2048 bytes, has user info, has a fragment, has a malformed `host[:port]`, or (the authorization endpoint) has a query using a reserved parameter name); `HTTP <status>` (for example `HTTP 404` when the issuer URL is wrong); `request failed: address not permitted by the OIDC egress policy`, `request failed: plain http is not permitted to a public address` or `request failed: the host name did not resolve` (see the egress policy under Network and trust); `request failed: <detail>` (a refused or timed-out connection, a TLS failure, a connection cut at the total time bound, or a body over 256 KiB; a redirect is not followed and shows as `HTTP 302`); `request exception: <detail>` or `discovery exception: <detail>` (the HTTP client or the discovery code threw; the detail is the exception text); `discovery response is not valid JSON: ...` or `discovery response is not a JSON object`; `the issuer must be an http or https URL`, `the issuer must not contain a query or fragment`, `the issuer is longer than 2048 bytes`, `the issuer contains a space or control character`, or `the issuer has no well-formed host`. Because the reason can carry IdP-controlled text, it is passed through `log_key_token` before it is logged: control bytes, DEL and the Unicode line breaks NEL, U+2028 and U+2029 become `_`, and a reason longer than 256 bytes is shortened to its head and tail joined by `~`. The issuer inside `issuer mismatch: ...` is folded more strictly by `log_token` (it also turns spaces, `=` and `,` into `_`) and is cut at 200 bytes.

- **Timing.** Each discovery or JWKS request has per-operation timeouts of 5 s (connect, read and write) and a total bound of 2 x the per-operation timeout (10 s by default) from the start of the request. The bound covers name resolution on Windows (the server runs its own overlapped lookup and cancels it at that same timeout, then waits up to 5 s more for the canceled lookup to finish, so a name lookup there can add up to 5 s beyond the per-operation timeout), and on Linux and macOS. There the server runs each OIDC name lookup on a detached worker with its own pool of 16 slots and stops waiting at the per-operation timeout (5 s by default), so the bound applies to every OIDC egress lookup: discovery and JWKS fetches, the check made before the token-exchange POST connects, and the one-time NAT64 probe lookup (`ipv4only.arpa`), and therefore to sign-in and Test Connection. On a glibc build the OIDC name lookups could wait about 30 s past the intended 10 s bound; they now stop waiting at the bound. A lookup that is still running keeps its slot until the resolver returns, and a lookup the resolver never answers keeps it until the server is restarted. When all 16 slots are held, a new OIDC lookup fails at once with "the host name lookup was not started" instead of waiting, which shows as a discovery, JWKS or token failure and as a warning line in the server log, until a slot frees (a discovery refused that way arms no 30 s window). A name that already has 8 lookups for the same name outstanding is refused too: a lookup counts against its name until the resolver returns, even after its caller stopped waiting, at most 64 names are tracked, and a lookup refused that way fails at once, without taking a slot, with the same reason text and the same `busy` count (the NAT64 probe is exempt from this limit). A name whose lookup was refused or timed out is also refused for 3 s in the same way. At most 32 names are remembered, a refusal served from that memory does not extend the 3 s, a success or a not-found answer is never remembered, and the NAT64 probe neither reads nor feeds that memory. These limits apply to Linux and macOS builds; the Windows lookup is unchanged. The pool, the per-name limit and the refusal memory are per server process, so under high availability each replica has its own. The `yuzu_server_oidc_resolver_in_flight` gauge shows how many slots are held (see "Name lookups stuck on the resolver" below). The bound also covers the connect, the TLS handshake and the response. A host with several permitted addresses is tried one address at a time (at most four) while the connect fails, and each connect is bounded by the 5 s connect timeout. A dead or very slow IdP can therefore hold a sign-in for about 10 s per request.
- **Name lookups stuck on the resolver.** The reason text separates a lookup that was not started (a full pool, a worker that could not be started, 8 lookups for the same name already outstanding, lookups for 64 names already outstanding, a name whose lookup was refused or timed out in the last 3 s, or an admission check that did not complete: "the host name lookup was not started") from a lookup that failed or timed out ("the host name did not resolve"). The checks below separate the causes of "the host name did not resolve":
  - No warning line, gauge `yuzu_server_oidc_resolver_in_flight` at 0: the resolver answered (a real DNS result, for example a wrong issuer host name).
  - A warning line, gauge above 0: lookups are stuck on the resolver.
  - `yuzu_server_oidc_resolver_lookups_total{outcome="timeout"}` or `{outcome="busy"}` rising: lookups are backing up on this server. Neither shipped alert rule reads `timeout` or `temporary`, so watch those series directly. A timed-out lookup arms its name for 3 s, so `busy` can also rise in an outage where lookups only time out, but not reliably, and the alert on `busy` needs the refusals sustained (see below). The counter counts every lookup once, by outcome (`ok`, `not_found`, `temporary`, `timeout`, `busy`); `busy` is a lookup that was not started because the pool was full, a worker could not be started, 8 lookups for the same name were already outstanding, lookups for 64 names were already outstanding, a lookup for the same name was refused or timed out in the last 3 s, or the admission check did not complete, and `timeout` is counted when the caller stops waiting.
  - `{outcome="busy"}` rising while the gauge is well below the pool's cap: lookups are being refused without taking a slot. `busy` has four admission causes (8 lookups for the name outstanding, lookups for 64 names outstanding, the name refused or timed out in the last 3 s, an admission check that failed) plus a pool-level refusal (the pool at its cap, or a worker that could not be started). With the gauge well below the cap, the cause is one of the four admission causes or a worker that could not be started. 8 lookups for the same name outstanding: the warning names the number. An admission check that failed is refused because the check fails closed, and its warning says `the admission check did not complete`. A name refused for the 3 s is looked up afresh by a retry after that interval. A name at its limit is admitted again as soon as one of its outstanding lookups returns; if a lookup never returns, its count stays until the server is restarted.
  - The 3 s memory is also armed by a lookup the pool refused. A name that arrived while the pool was held by lookups for other names is refused for 3 s as well, although nothing is wrong with it, and after the resolver recovers a name with 8 stuck lookups stays refused until they return (30 s or more, or until a restart if the resolver never answers), because they still count against its limit, and not only for the 3 s.
  - A name stuck at its per-name limit (8 lookups that never return) reads about 8 of the 16 slots on `yuzu_server_oidc_resolver_in_flight` (a single name holds at most 8 slots, except the NAT64 probe name, which only the pool's cap bounds), with `busy` rising for that name. The configured issuer name now tolerates 8 stuck lookups, where it used to tolerate 16.
  - A warning line but the gauge reads 0: the stuck lookup already returned before the next 15 s sample (the gauge may already be back to 0).
  - The gauge stays at the pool's cap across many samples after the resolver is answering again, or a name stays refused after the resolver is answering again: a lookup the resolver never answered keeps its slot, and its name's count, until the server is restarted. First fix the resolver or shorten its timeouts (the last bullet). As a last resort, restart the server (under high availability, one replica at a time); that releases the held slots and counts, and a restart ends sign-ins in progress (see "Restarts and upgrades" below).
  - A hand-run `getent hosts <idp-host>` on the server host that is also slow: a resolver outage; fix the resolver. To shorten how long a stuck lookup holds its slot, lower the resolver's timeout and attempts (`RES_OPTIONS` timeout and attempts in the server's environment, or `timeout` and `attempts` in `/etc/resolv.conf`).

  On Linux and macOS, a lookup that outlives its bound keeps its slot until the resolver returns (can be 30 s or more; not measured, and longer with several nameservers, search domains or attempts); the slot then frees when the resolver returns. A lookup the resolver never answers keeps its slot until the server is restarted. When all 16 slots are held, or a worker thread cannot be created, new OIDC lookups fail at once with the fixed reason "the host name lookup was not started" (a discovery refused that way is not remembered, so the next sign-in tries again) and a warning line that starts `OIDC egress: the name lookup for '<host>' was not started: the lookup pool (16 slots) is full or a worker could not be created`. A lookup that times out writes `OIDC egress: the name lookup for '<host>' did not answer within <N> s; its slot is held until the resolver returns`. A refusal before the pool writes a warning that starts `OIDC egress: the name lookup for '<host>' was not started:` and then contains one of four causes, then the text `(this warning is written at most once per 60 s; ...)`: `8 lookups for this name are already outstanding` (the name is at its limit), `lookups for 64 names are already outstanding` (the table of names is full), `a lookup for this name was refused or timed out in the last 3 s` (the name was refused from memory) or `the admission check did not complete` (the check failed and the lookup was refused); none of them started a lookup. Another warning, `OIDC egress: the NAT64 prefix lookup (ipv4only.arpa) was not started`, means the prefix probe was refused because the pool was full or a worker could not be created (the per-name limit and the 3 s refusal memory never refuse it); it is retried on the next fetch. A plain resolver failure (NXDOMAIN, SERVFAIL) writes no lookup-level warning, only the failure line of the caller (for a sign-in, `OidcProvider: discovery failed for issuer ...`, `OIDC auth flow could not start: OIDC discovery unavailable` or `OIDC callback failed: ...`).

  There are four throttled warnings, each written at most once per 60 s per key: the pool-full warning, the NAT64 `was not started` warning, the refused-recent warning (a name refused from memory, and an admission check that did not complete, share one key) and the refused-name-limit warning (a name at its limit, and a full table of 64 names, share one key). Later occurrences in a window are written at debug level, so at the default log level only the first occurrence per key in each window is written: the line names one host, and another name's refusal in the same window, or a different cause sharing the key, is not written. The lookups counter has the full count, but it is held in memory, can lag by up to 15 s and is durable only if it is scraped. An operator who needs a per-event record runs the server at debug level or scrapes the counter. The timeout warning is written for every timeout. The gauge is sampled every 15 s per server replica, so it can lag; it never reads above the pool's cap (16, published as `yuzu_server_oidc_resolver_pool_capacity`). The sample alert rules `YuzuOidcResolverPoolHigh` (the pool above 75% for 5 minutes) and `YuzuOidcResolverLookupsRefused` (refused lookups for 10 minutes) in group `yuzu-oidc-resolver` of `docs/prometheus/yuzu-alerts.yml` read the gauges and the counter. `YuzuOidcResolverPoolHigh` needs 13 or more of the 16 slots held, so it sees a pool-wide fill and not one stuck name, which holds at most 8 slots (except the NAT64 probe name, which only the pool's cap bounds); the rule that sees one stuck name is `YuzuOidcResolverLookupsRefused`, and only once the refusals have been sustained (rate window 5 minutes, hold 10 minutes). A per-name signal is a follow-up. Because a failed discovery is not retried for 30 s (see Retry windows), the first sign-in after a resolver blip can fail for up to 30 s even though the resolver has recovered. The Settings "Test Connection" button is not subject to that window: it looks up the name afresh (a name at its limit of 8 outstanding lookups, or whose lookup was refused or timed out in the last 3 s, is still refused) and, on a failure, shows `Discovery failed: ` followed by the same reason text.
- **How the bound is enforced.** A watchdog shuts the socket down at the deadline and again every 50 ms, because a shutdown issued before the connection completes does not persist on macOS (measured). The token-exchange POST is not covered by the total bound (its name lookup before the connect is the same egress lookup, bounded as described under Timing): it has per-operation timeouts only (Linux and macOS: 10 s connect, 15 s read, 15 s write; Windows: the WinHTTP defaults) and no total bound; its response is capped at 256 KiB on every platform (a larger reply fails the sign-in with `token endpoint request failed: <detail>`, or `token endpoint request failed (WinHTTP)` on Windows). The watchdog on Windows works differently: it takes a private duplicate of the socket and, from the deadline, cancels the pending I/O on it and shuts the connection down every 50 ms; if that has not released the request after 10 re-issues (500 ms) it closes the duplicate abortively (`SO_LINGER` with a zero timeout), which resets the connection. httplib on Windows waits with `WSAPoll`; the evidence that this cut ends a stalled handshake is the end-to-end drip test, not a unit test of the mechanism. Which tests ran on which OS is in `docs/test-coverage.md`.
- **Retry windows.** A failed discovery (including one that failed because the server could not start a thread or, on Linux and macOS, had no descriptor to spare) is not retried for 30 s (except a discovery refused with "the host name lookup was not started"): calls inside that window fail at once with `OIDC discovery unavailable` and the cause line is not repeated. The window applies to discovery only; the JWKS is fetched afresh on every sign-in (nothing is cached or remembered), so a failed fetch is simply tried again at the next one. While one request is fetching discovery, any other sign-in that needs it fails at once rather than waiting (so the first sign-in after a restart pays one round trip, and sign-ins that arrive during it get the JSON `500` above).
- **Audit and metrics.** A failed callback is audited as `auth.oidc_login_failed` (no detail) and counted in `yuzu_auth_oidc_login_total{result="error"}`. That covers a callback that could not get discovery or the signing keys (it shares this generic row and counter with token-exchange and claim failures) and one where the provider hit an unexpected error handling the IdP's response (the failure text is the fixed `OIDC callback processing failed`). A sign-in whose session could not be stored writes the same action with `reason=session_create_failed`, in the same counter series. A sign-in refused because a Settings save replaced the provider while it was in flight writes it with `reason=provider_replaced` (`reason=provider_replaced;post_mint=true` when the refusal came after the session was minted and deleted again), also counted under `result="error"`. A sign-in refused because the administrator-group record could not be written (see Group-to-Role Mapping) writes it with `reason=identity_fact_write_failed`: the session just minted is ended, no cookie is set, and the refusal is counted in `yuzu_auth_sso_admin_fact_write_total{result="failed"}` and under `result="error"` in `yuzu_auth_oidc_login_total`. The shipped alert `YuzuOidcSignInAuthStoreWriteFailed` fires when that refusal counter rises; it does not watch SAML sign-ins.
- **A flow that fails to start leaves only a log line.** `GET /auth/oidc/start` failing (discovery unavailable, inside the 30 s window, or another sign-in fetching discovery) writes no audit row and increments no counter (tracked in #5704), so an outage that stops every sign-in at the start step shows in neither the audit trail nor `yuzu_auth_oidc_login_total`.
- **Log lines to watch.** These are the main OIDC lines and their exact prefixes in the server log (not every OIDC line): `OIDC auth flow could not start: ` (error; the suffix `OIDC discovery unavailable` is the discovery case), `OidcProvider: discovery failed for issuer ` (error; the cause), `OIDC callback failed: ` (warn; the suffix is the reason, for example `OIDC discovery unavailable`, `JWKS signing keys unavailable` or `OIDC callback processing failed`), `OidcProvider: JWKS fetch failed: ` (error), `OidcProvider: failed to parse JWK kid=` (warn; a key in a served set was skipped and its siblings kept; the suffix names the reason: `(RSA modulus under 2048 bits)`, `(RSA exponent is 1)`, `(RSA exponent is even)` or `(RSA exponent over 32 bits)`; it shares the 8-lines-per-document cap with `skipping JWK #`, so with 8 or more earlier skips it can be dropped and only the `JWKs were skipped in total` summary remains), `OidcProvider: the token has no kid, matched none of the first` (warn; an IdP with more than 16 usable keys and no `kid`, the token was not verified by the first 16), `OidcProvider: skipping JWK #` (warn; one malformed key in a served set was skipped and its siblings kept; at most 8 per document, then one `JWKs were skipped in total` summary line), `OidcProvider: the token names kid=` followed by `which the fetched key set does not hold` (warn; the sign-in was refused; a token with no kid and an empty key set logs `OidcProvider: the token has no kid and the fetched key set has no usable key`), `OIDC callback refused: a Settings save replaced the provider while this sign-in was in flight` and `OIDC callback refused after the session was minted: a Settings save replaced the provider` (warn; audit reason `provider_replaced`), `OidcProvider: ` followed by `replaced providers still have a request in flight` (warn; the reply to a Settings save is waiting for the oldest, the settings are already stored), `OidcProvider: discovery is unavailable, cannot fetch signing keys` (warn), `OIDC egress: refused host '` (warn; the request was not made), `OIDC egress: the issuer host of ` (warn at start-up and at every Settings save; the configured issuer is an IP address in a refused class), `OIDC issuer ` followed by `uses http:// on a non-loopback host` (warn at the same times), `OIDC egress: --oidc-allow-private-networks is set; ` (info at start-up), `OIDC handle_callback: unexpected ` (error; an unexpected failure while processing the IdP's response) and `OIDC callback: session could not be created for '` (error).
- **Log hygiene.** IdP-controlled values (subject, issuer, audience, display name, e-mail, key id, the token endpoint's status, response body, `error` and `error_description`, and JWT payload parse errors) are neutralized in the OIDC sign-in log lines written by the provider (the token-exchange lines included, and the first eight bytes of the callback `state` parameter, which any request can supply), in the `OIDC session created for ...` line, in the `provision_sso_identity failed` and session-persistence error lines (not in the group-provisioning lines, see below) and in the callback handler's line for the `error` and `error_description` query parameters of `/auth/callback` (a request needs no session and no IdP to send them). A control character or a Unicode line break (NEL, U+2028, U+2029) in one becomes `_` and cannot forge a second log line, and a value over 256 bytes is shortened in the log.
- **Audit values.** The audit detail of that callback row (`idp error: ...`) is sanitized the same way for control characters, `;` and `=`. The stored display name, the session and the audit principal keep the original value.
- **Not yet neutralized (tracked in #5704).** In the callback handler, the `OIDC login denied for ...` line and the group-provisioning skipped, exceeded and failed lines print the principal as received, the failed line also prints the raw store error text (`auth_routes.cpp`), and the failure path puts the database error text into the `reason=` field of its audit detail. The audit detail sanitizer (`display=`, `email=` and the rows above) neutralizes control characters, `;` and `=` but not NEL, U+2028 or U+2029. The equivalent SAML sign-in log lines are in the same state.
- **Keycloak hostname.** Keycloak builds the `issuer` in its document from its configured hostname (frontend URL). If the Yuzu server reaches Keycloak by an internal name but Keycloak's frontend URL is different, the configured issuer cannot be both reachable and equal to the document's issuer, and the log shows `issuer mismatch`. Configure the issuer as the URL Keycloak states in `issuer`, and make that URL reachable from the Yuzu server. Keycloak in `start-dev` mode derives the issuer from the request's Host header, so this mismatch only appears once a frontend URL is configured (for example `KC_HOSTNAME`).
- **A failed sign-in that "worked in Test Connection".** Test Connection does not exercise the token endpoint, client secret, redirect-URI registration, audience or group claims (see above); a failure there shows as `OIDC callback failed: ...` with the provider's own message. It also does not read the provider's discovery state, so a sign-in refused with `OIDC discovery unavailable` can follow a green Test Connection. A third cause is TLS verification: Test Connection skips it when the form's checkbox is ticked or the server's current `skip_tls_verify` value is true, while the running provider keeps the value it was built with, so after a restart with a stored Settings value that differs from `--oidc-skip-tls-verify` Test Connection can say Connected while the sign-in fails with `request failed: SSL server verification failed`. A fourth cause is a skipped key: the signing-key count Test Connection reports excludes any RSA key under 2048 bits or with an unusable exponent, so a count lower than the number of RSA signing keys the IdP publishes means keys were skipped (the server log names each one), and if the IdP signs with a skipped key every sign-in fails after a green Test Connection.

### Known limits

- A sign-in can stall for about 10 s per request (the total bound above) while the IdP is dead or trickling, and a failed discovery is not retried for 30 s (except one refused with "the host name lookup was not started"). The token-exchange POST has per-operation timeouts only (10 s, 15 s, 15 s on Linux and macOS; the WinHTTP defaults on Windows) and no total bound, so a token endpoint that trickles bytes can hold that sign-in for as long as it likes.
- A SIGTERM that arrives while a sign-in is stalled in such a token POST does not stop the server cleanly: the shutdown waits up to 15 s for the web listener thread (log line `Shutting down server: waiting up to 15s for the web listener thread to finish...`), then writes `ServerImpl::stop: web thread did not finish within the 15s shutdown grace bound (#2703 Gate 7 item 2) - force-exiting.` to stderr and exits with status 1, skipping the rest of the teardown.
- A Settings save does not wait for sign-ins, and a sign-in cannot be completed under configuration a save has replaced. `GET /auth/oidc/start` and `GET /auth/callback` take the OIDC lock shared only long enough to pick up the current provider and copy the settings they read (redirect URI, admin group, SCIM link claim), then run their network requests without it. When the callback's token exchange and JWKS fetch finish, it compares the provider it started with to the published one (under the shared lock, before any group, role or session work); if a save has replaced it in the meantime the sign-in is refused like any other callback failure (the user is sent to `/login?error=sso_failed`, the audit row is `auth.oidc_login_failed` with `reason=provider_replaced`, and the log line is `OIDC callback refused: a Settings save replaced the provider while this sign-in was in flight`), so no session is minted under the old admin group or issuer after the save returns. The callback checks twice: once before any group, role or session work, and again right after the session is minted (the group sync, the SCIM read and the session write between the two take as long as the database takes). A save that replaced the provider during that span makes the callback delete the session it just minted and set no cookie (audit `reason=provider_replaced;post_mint=true`, with `;db_persisted=false` if the durable delete failed). A save that lands after the second check is ordered after the sign-in, which is the same outcome as a sign-in that finished a moment before the save. The group sync that already ran is not undone; the next sign-in reconciles again. A session that is already live is not revoked by a save: after demoting an admin group, end the affected operators' sessions yourself with `DELETE /api/v1/sessions?username=oidc:<iss>#<sub>` or Settings > User Management > Revoke sessions (a restart does not end sessions). Every save rebuilds the provider, including one that changes nothing, so every sign-in in flight at that moment is refused, and every flow started before the save (including one waiting at the IdP's login page) cannot complete after it, because the new provider does not know the old one's pending state: those users start again, so save outside peak sign-in hours. The new provider and the saved settings take effect in the server process that handled the save; another replica picks up the stored settings at its next restart, as it did before this change. While a save waits for the OIDC lock, new sign-in and landing-page requests wait at a gate until it owns the lock (the lock itself prefers readers on glibc, so a steady stream of overlapping requests could otherwise keep a save out); the wait is the length of the requests already inside. The replaced provider is destroyed when the next Settings save runs or the server stops, once its last in-flight request has ended (until then a provider that still had a request keeps the old client secret in memory). The one wait left is rare: if more than 16 replaced providers are each still in a request (16 saves while sign-ins are stalled in token POSTs, which have no total bound, or in the database work after the exchange, which is bounded by the statement and pool timeouts; tracked in #5983), the save's reply waits for the oldest of them and the log says `OidcProvider: N replaced providers still have a request in flight`; the settings are already stored by then.
- **A Settings save whose reply does not come.** Saves run one at a time. Three causes, in the order to check: another save is ahead of it (each waiting save holds one HTTP worker); the database is slow, because the save writes six settings and an audit row before it answers (check the Postgres pool and statement timeouts); or more than 16 replaced providers are each still in a request (a token POST, or the database work after it), in which case the log says `OidcProvider: N replaced providers still have a request in flight` and the settings are already stored. Only the reply is delayed; sign-ins are never held by a save.
- JWKS fetches are not single-flight and not cached: each sign-in makes its own request, so a burst of N sign-ins makes N parallel JWKS requests (#1900, #5983).
- A successful discovery is cached for the life of the provider. If the IdP moves its endpoints or `jwks_uri`, save the OIDC settings again (which rebuilds the provider) or restart the server.
- Signing keys are fetched afresh for every sign-in and are not cached: a key the IdP has retired or revoked stops verifying at the next sign-in (#1901 UP-19). The price is one JWKS request per sign-in, and an IdP whose JWKS endpoint is down or answers something that is not a JWKS refuses every sign-in with `JWKS signing keys unavailable` until it answers again (there is no grace period for a previously fetched key; log line `OidcProvider: JWKS fetch failed: ...`). Confirm the server can reach `jwks_uri` and that your IdP's published rate limit for it covers your peak sign-in rate: every sign-in makes one request, and a 429 or 5xx logs `OidcProvider: JWKS fetch failed: HTTP <status>` and fails that sign-in with `sso_failed`, with no retry (the user starts the sign-in again; the authorization code is already used). Under `--auth-mode=sso-only` an outage locks out every operator who has no armed break-glass account (the local-password path does not use `/auth/callback`; see Hardened auth mode), so name one before relying on it. A sign-in also holds one HTTP worker of the pool shared with the dashboard and REST for up to about 10 s while its JWKS request runs (see "Hardened auth mode" in [upgrading](upgrading.md)). A token that names a `kid` the fetched key set does not contain, or carries a `kid` that is not a non-empty string, is refused; a token with no `kid` member is checked against each usable key in turn (the first 16 usable ones, in the order published), because some IdPs publish several signing keys without a `kid` while they rotate. An RSA key whose modulus is under 2048 bits, or whose public exponent is below 3, even or over 32 bits, is skipped when the key set is parsed (log line `OidcProvider: failed to parse JWK kid=... (RSA modulus under 2048 bits)`, or `(RSA exponent is 1)`, `(RSA exponent is even)`, `(RSA exponent over 32 bits)`) and its siblings are kept. A token that names that key's `kid` is then refused with `no matching JWKS key found`; a token with no `kid` that the skipped key signed is refused with `token may be forged`; and if every key the IdP serves is skipped no sign-in succeeds (Settings Test Connection reports no usable signing keys). These checks are defence in depth against an IdP publishing a weak or degenerate key; they do not defend a tampered JWKS, whose publisher can serve a key of their own that passes them. They are fixed in the code: no flag or setting lowers them, and rolling back to the previous release is the only way to accept such a key again (a weaker posture). Keys are parsed one by one: a served key that is not an object, has a `use`, `kid` or `alg` that is not a string, or has key material that does not parse is skipped (log line `OidcProvider: skipping JWK #<n>: ...`) and its siblings are kept, while a document that is not a JWKS at all (`keys` is not an array) fails as a whole. A served set with no usable key at all refuses the sign-in (no matching key). A fetch, once made, cannot be recalled: a key withdrawn at the IdP in the moments between the fetch and the signature check still verifies that one token.
- A discovered `jwks_uri` and `token_endpoint` may be on any host: the rules above restrict their scheme, length and authority, and the egress policy restricts the ADDRESS the server will connect to, not the host name (there is no allow-list of names, and no per-host setting). There is no operator override for the endpoints: they come from the discovery document or not at all, so an air-gapped IdP that does not serve its discovery document cannot sign in. When the policy refuses a request the server has not connected to anything; a hostname that resolves to both permitted and refused addresses is connected to a permitted one only.
- The Windows token request cannot pin the address WinHTTP connects to, so a DNS rebinding between the egress pre-check and WinHTTP's own lookup is not covered on that request, and a name whose answer mixes permitted and refused addresses is refused outright there (see "Egress policy"). It does not follow redirects and accepts only HTTP status 200, and its reply is capped at 256 KiB like every other IdP response. It also refuses a token endpoint whose host or port WinHTTP parses differently from the host and port the egress policy vetted (log line `WinHTTP: the URL's host or port is not the host and port the egress policy vetted`), which fails that sign-in; Test Connection does not use WinHTTP and cannot show this.
- No proxy support on the discovery and JWKS path (the Windows token request uses the system default proxy); the Windows token request ignores `--oidc-skip-tls-verify` (`winhttp_post`).
- Windows: discovery and the JWKS fetch use the portable HTTP client from handler threads, which was once found failing there for `https` issuers. The tree has an `https` test from a handler thread (`[https_handler_thread]`), but the project has not verified a real `https` sign-in on a Windows server: test one before relying on it; a failure shows as the log lines above.
- On Linux and macOS a request needs one spare file descriptor beyond its socket, reserved before the socket is opened. If none is available the request fails closed with `request failed: no file descriptor available` (and starts the 30 s discovery window), rather than running without its time bound.
- Deferred, tracked: #1900 (JWKS fetch resilience), #5983 (the token POST total bound, JWKS single-flight, discovery expiry), #5704 and #1902 (audit reason tokens, the audit row and counter for a failed start, and the log and audit lines listed under Log hygiene).

### Browser binding

The sign-in is bound to the browser that started it. `GET /auth/oidc/start` sets a short-lived (10 minute) `HttpOnly` cookie holding a random secret, and the server keeps only a SHA-256 digest of that secret beside the pending flow. `GET /auth/callback` refuses a request that does not present the matching cookie, so a callback URL only completes in the browser that began the flow. A refused callback does not consume the pending flow, so the original browser can still finish within the 10 minute window; the cookie is cleared once the flow it proved has been used.

- **Cookie name.** `__Host-yuzu_oidc_bind` (`Secure`, `Path=/`) when the server's own listener runs with HTTPS, and `yuzu_oidc_bind` on plain HTTP, the same rule the session cookie follows. A server behind a TLS-terminating proxy that itself listens on plain HTTP therefore uses the unprefixed, non-`Secure` name, the same posture as its session cookie and weaker than SAML's HTTPS-only stance.
- **Same host name.** The cookie is bound to the host name it was set on, so the sign-in must be started on the same host name as the configured `--oidc-redirect-uri`. A sign-in started on a different host name (an IP address, a short name) is refused with `sso_failed` until it is restarted on the configured host.
- **`SameSite=Lax`.** The identity provider returns by a top-level GET, which a `Lax` cookie accompanies (SAML needs `None` because its assertion arrives as a POST). This relies on the default `query` response mode, which is what Yuzu requests; it does not request `form_post`.
- **Multiple replicas.** The pending flow and its digest are held in server memory, so the callback must reach the replica that handled `GET /auth/oidc/start`. Configure session affinity on `GET /auth/oidc/start` and `GET /auth/callback`, as for SAML (see [SAML HA](../auth-architecture.md#ha--multi-replica)).
- **Restarts and upgrades.** A sign-in started before a server upgrade or restart cannot be completed afterwards; the user restarts it from the login page. Starting a second SSO sign-in in the same browser replaces the cookie, so the earlier unfinished sign-in in that browser must be restarted.
- **Audit.** Refusals are audited as `auth.oidc_login_failed` with `reason=browser_binding_missing` (no cookie), `reason=browser_binding_mismatch` (a cookie that does not match the flow) or `reason=browser_binding_unavailable` (the server could not compute the digest; the flow stays pending). A callback refused because a Settings save replaced the provider mid-exchange carries `reason=provider_replaced`. The browser sees the usual generic `sso_failed` error in every case.

### Group-to-Role Mapping

When the IdP includes group claims (e.g., Entra ID `groups` claim), Yuzu checks whether the user belongs to the admin group specified by `--oidc-admin-group`. If the user's group list contains that group ID, they receive the `admin` role. Otherwise they receive the default `user` role.

Every OIDC sign-in also records the outcome of this decision on the principal's durable row (`auth.users`): a sign-in that resolved `admin` by the configured group stores that group ID and the sign-in time (the database clock), and a sign-in that resolved `user`, for any reason (the group is not in the token, no admin group is configured, the claim is missing), clears both. A sign-in that resolved `user` removes the record before the later sign-in checks, so it is removed even when one of them refuses the sign-in; if the removal fails and the sign-in does not reach a successful identity write, the record stays. Two cases do not record a new administrator sign-in: a deactivated account holds no record, and a sign-in whose database write began before a write that already reached the row keeps the newer record. Deactivating an account clears it. A sign-in refused after its write (one whose linked SCIM account is found deprovisioned on the post-mint recheck) leaves the record it wrote in place, and a sign-in whose write failed is refused; the earlier record normally stays, but a write whose acknowledgement was lost may have committed, so the record states the last write the store accepted, not that the sign-in was admitted. The record is never changed by a role grant or by any route other than an OIDC sign-in and the deactivation that clears it. It does not change what a session can do; an API token reads it (see [Tokens minted by an SSO administrator](#tokens-minted-by-an-sso-administrator)). Each change of the recorded group writes an `auth.oidc_admin_fact` audit row. If the record cannot be written, the sign-in is refused (see Audit below) and the browser lands on `/login?error=sso_failed`; the refusal comes after the identity-provider group memberships are reconciled (when group provisioning applies to the token), so those memberships may already have been applied although no session was issued. A principal id the auth store does not accept as a user name (an `engine:`-prefixed value, or one that fails the principal-id format check) is the exception: there is no row to record on, and the sign-in proceeds as before. A server run from a config file only (no auth store) records nothing and is unchanged.

Admin via OIDC is granted **only** through explicit membership in the configured admin group. Email and display name are **never** used to elevate privileges — they are attacker-controllable values, so a match against a local admin account's name does **not** grant admin (enforced in `create_oidc_session`).

> **Note:** Only a single admin group mapping is currently supported via the `--oidc-admin-group` CLI flag. Multi-role group mapping (e.g., mapping different groups to Operator or Viewer) is planned for a future release and will use the RBAC store's group-scoped role assignments.

### RBAC Group Provisioning (#1832)

Independently of the `--oidc-admin-group` admin mapping above, every OIDC login reconciles the IdP's `groups` claim into the RBAC store so that group-scoped role assignments take effect for SSO users. There is no dedicated group-membership UI — a group-scoped role grant is made via the management-group role-delegation API, `POST /api/v1/management-groups/{id}/roles`, whose `principal_id` field is free text: set `"principal_type": "group"` and `"principal_id": "entra:<group-id>"` to delegate `Operator` or `Viewer` to everyone the IdP asserts is in that group. Each asserted group is written as `entra:<group-id>` — **namespaced** by identity source, never the raw IdP group id — so a locally-created RBAC group can never collide with (or be impersonated by) a same-named IdP group.
>
> **Do not confuse the two forms.** `--oidc-admin-group` (the admin mapping above) matches against the **raw** IdP group object id as it appears in the token's `groups` claim — configure it with the raw id (e.g. `a1b2c3d4-…`), *not* the namespaced `entra:<id>` form, or admin elevation silently fails. Only group-scoped RBAC role delegation (`principal_id`) uses the namespaced `entra:<id>` form.

The reconcile also removes any of the user's `entra:`-owned memberships that the IdP no longer asserts, so a group removal on the IdP side takes effect on the user's **next SSO login** — memberships are **not** revoked mid-session; a live cookie session or already-issued API token retains its prior roles until re-authentication (residual, tracked in #1836 — the operator's manual mitigation in the interim is `DELETE /api/v1/sessions?username=<name>`, "Session lifetime" above). A malformed or oversized (`>200` groups) assertion, or a reconcile-store failure, denies the login outright rather than granting a session with stale roles.

**Entra group overage.** Once a user belongs to more groups than fit in the ID token (Entra's documented threshold is 200 groups), Entra omits the `groups` claim entirely and sends a `_claim_names`/`_claim_sources` indirection pointer instead. Reconciliation is **skipped** for that login — existing memberships are left exactly as they were, and the login still succeeds — rather than reading the resulting empty claim as "this user is in zero groups" and deleting every one of their existing memberships. A heavily-grouped legitimate user simply doesn't get their SSO-driven roles updated on an overaged login until Entra can report the full set (out-of-band group lookup, e.g. via Microsoft Graph, is not implemented in this release).

See the `auth.sso_group_provision` audit action (`docs/user-manual/audit-log.md`) for the full `result=ok|skipped|error` contract and detail-field shape.

> **Upgrade note:** Before this fix, OIDC groups were synced under their raw (un-namespaced) id, so an operator may have assigned an RBAC role directly to a group named e.g. `8f3c...` (the raw Entra group id). Those role assignments do **not** automatically move to the new namespaced group. **Re-assign any such role to `entra:<group-id>`** via the same `POST /api/v1/management-groups/{id}/roles` API — the old raw-id group row is left in place (harmless, but no longer reachable by future logins) and can be deleted once you've confirmed the namespaced group has the role.

> **Operational note (fail-closed):** a transient `rbac.db` failure during an OIDC login denies the login outright (no session minted) rather than granting one under unreconciled roles (`docs/auth-architecture.md` "RBAC group provisioning (#1832)"). This does not affect the break-glass/local-password path (`/login`, hardened-mode escape hatch): break-glass logins never call `/auth/callback` and so never touch RBAC group reconciliation.

### Entra ID Setup Checklist

> Microsoft Entra ID is supported by the standard but has not been verified end to end by the project. Verify with the manual procedure above before relying on it.

1. Register an application in Entra ID (Azure Portal > App registrations).
2. Set the redirect URI to `https://yuzu.example.com:8443/auth/callback` (type: Web).
3. Create a client secret under Certificates & secrets.
4. Under Token configuration, add the `groups` optional claim to the ID token.
5. Grant `openid`, `profile`, and `email` API permissions.
6. Pass the tenant-ID issuer URL (`https://login.microsoftonline.com/<tenant-guid>/v2.0`), client ID, secret, and admin group ID to the Yuzu server flags (`--oidc-issuer`, `--oidc-client-id`, `--oidc-client-secret`, `--oidc-admin-group`).

## SAML 2.0 SSO

Yuzu supports SAML 2.0 SP-initiated single sign-on against a single, statically-configured IdP. This is an alternative to OIDC for enterprises whose identity infrastructure requires SAML rather than OpenID Connect.

> **Platform note:** SAML is supported on Linux and macOS only. A Windows server logs an error at startup and does not enable SAML regardless of flag values. If you need SSO on Windows, use OIDC.

> **Role note:** SAML sessions default to `role=user`. Configure `--saml-group-attribute` + `--saml-admin-group` to promote users in a specific IdP-attested group to `role=admin` — see [SAML Group-to-Role Mapping](#saml-group-to-role-mapping) below. Leave both flags unset (the default) and every SAML session lands as `role=user`, same as prior releases. JIT elevation is still non-functional for SAML users regardless of role (a SAML session is refused at the elevation endpoint however its `auth.users` row is flagged: SAML carries no second-factor proof) — a SAML admin gets `role=admin` directly at login via group mapping, not via the elevation endpoint.

> **HTTPS required:** SAML uses a `Secure` browser-binding cookie (`__Host-yuzu_saml_bind`). Browsers silently drop `Secure` cookies over plain HTTP. SAML fails closed at startup when `--https-cert`/`--https-key` are not configured. Do not run SAML over HTTP.

> **MFA step-up:** MFA step-up is not supported for SAML sessions in this release. A SAML session hitting any step-up-gated endpoint (token lifecycle, session revoke, Guardian rule write, software deploy, approval approve/reject, engine-principal lifecycle, RBAC role assignment, user management, JIT admin elevation) receives a `403` regardless of `--mfa-enforcement` mode (the one exception is a disabled window, `--mfa-step-up-window-secs 0`, which lets SAML sessions through the 60 ordinary gated routes only; the JIT-elevation routes and the two factor-credential rows (recovery-code regeneration and MFA disable) still refuse them, and approval approve/reject refuse a SAML session in that case too, with `approver_assurance_required:saml_mfa_unsupported`, #6079). This includes the Settings-page API-token Create and Revoke buttons. Use `--mfa-enforcement=optional` and rely on your IdP to enforce MFA at login time. Do not use `--mfa-enforcement=required` for SAML deployments: it denies SAML users at all step-up gates.

> **SCIM linkage and force-logout:** if SCIM provisioning is also enabled, a SAML login whose NameID resolves to a SCIM resource forms a durable link, and SCIM deprovisioning that resource revokes the linked SAML session automatically. A SAML session is also individually force-loggable by an admin via `DELETE /api/v1/sessions?username=saml:<entity_id>#<NameID>`. See [SCIM ↔ SAML identity linkage](scim-provisioning.md#scim--saml-identity-linkage-federated-session-revocation) for the NameID-Format contract this depends on.

### Registering the SP with Your IdP

Before configuring the server, register Yuzu as a Service Provider with your identity provider:

1. **SP Entity ID** — a URI that identifies this Yuzu installation to the IdP (e.g. `https://yuzu.example.com`). You choose this value; it must be unique within the IdP's SP registry.
2. **ACS URL** — the Assertion Consumer Service URL where the IdP will POST the SAML response. This is `https://yuzu.example.com/saml/acs` (or the equivalent for your host and port). Set this as the ACS / reply URL in your IdP.
3. **Bindings** — configure the IdP to use **HTTP-Redirect** for the AuthnRequest and **HTTP-POST** for the response to the ACS.
4. **IdP signing certificate** — download or copy the IdP's assertion-signing certificate in PEM format and store it on the Yuzu server host (e.g. `/etc/yuzu/idp-signing.pem`, readable by the `yuzu` service account).

### Server Configuration

SAML is enabled via CLI flags (or the matching environment variables). All five flags (`--saml-idp-entity-id`, `--saml-idp-sso-url`, `--saml-idp-cert`, `--saml-sp-entity-id`, `--saml-sp-acs-url`) are validated at startup as one unit — supplying any subset produces a startup warning that names the missing flag, and SAML is disabled (fail-closed). A partial configuration never logs "SAML SP initialized".

| Flag | Env var | Description |
|---|---|---|
| `--saml-idp-entity-id` | `YUZU_SAML_IDP_ENTITY_ID` | Entity ID URI of the IdP (must match what the IdP uses in its assertions) |
| `--saml-idp-sso-url` | `YUZU_SAML_IDP_SSO_URL` | IdP's HTTP-Redirect SSO endpoint URL |
| `--saml-idp-cert` | `YUZU_SAML_IDP_CERT` | Path to the IdP signing certificate PEM file on the server host |
| `--saml-sp-entity-id` | `YUZU_SAML_SP_ENTITY_ID` | Entity ID URI this SP advertises to the IdP |
| `--saml-sp-acs-url` | `YUZU_SAML_SP_ACS_URL` | Full public URL of the ACS endpoint (`https://<host>/saml/acs`) |
| `--saml-sp-key` | `YUZU_SAML_SP_KEY` | Optional. Path to an SP AuthnRequest signing private key PEM (**RSA only**). When set, AuthnRequests are signed — see [AuthnRequest Signing](#authnrequest-signing) below. Left unset (the default), AuthnRequests remain unsigned |
| `--saml-name-attribute` | `YUZU_SAML_NAME_ATTRIBUTE` | Optional. `<Attribute Name="...">` whose first value is the user's display name (e.g. Entra's `displayname` claim URI). The session display is then derived name → email → raw NameID. Empty (default) leaves it as the raw NameID. The SAML account row's display name is this value, else the raw NameID, never the email. Display/audit only, never identity or authz |
| `--saml-email-attribute` | `YUZU_SAML_EMAIL_ATTRIBUTE` | Optional. `<Attribute Name="...">` whose first value is the user's email (e.g. Entra's `emailaddress` claim URI). Used as a display fallback (so it can be the session's display name for the life of that session) and logged; it is never written to the SAML account row and never used for identity |

Example startup:

```bash
./yuzu-server \
  --https --https-port 8443 \
  --https-cert /etc/yuzu/server.crt \
  --https-key  /etc/yuzu/server.key \
  --saml-idp-entity-id "https://idp.example.com/saml" \
  --saml-idp-sso-url   "https://idp.example.com/saml/sso" \
  --saml-idp-cert      /etc/yuzu/idp-signing.pem \
  --saml-sp-entity-id  "https://yuzu.example.com" \
  --saml-sp-acs-url    "https://yuzu.example.com/saml/acs"
```

### SAML Group-to-Role Mapping

Two additional flags, both optional and independent of the five required
SAML flags above, let you grant admin access via IdP-attested group
membership:

| Flag | Env var | Description |
|---|---|---|
| `--saml-group-attribute` | `YUZU_SAML_GROUP_ATTRIBUTE` | Name of the `<Attribute Name="...">` in the assertion's `<AttributeStatement>` whose `<AttributeValue>`s are group identifiers (e.g. Entra's `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`) |
| `--saml-admin-group` | `YUZU_SAML_ADMIN_GROUP` | The single group value (from `--saml-group-attribute`) that grants `role=admin` |

When both flags are configured and the assertion's group list contains the
value in `--saml-admin-group`, the resulting session is `role=admin`.
Otherwise (including when either flag is left empty) the session is
`role=user` — the same default as prior releases.

Matching is **exact string equality only** — no wildcard, prefix, or regex
matching, and only a single admin group is supported (no multi-group /
multi-role mapping, same limitation as OIDC's `--oidc-admin-group`).

Admin via SAML is granted **only** through explicit membership in the
configured group. `NameID`, email, and display name are **never** used to
elevate privileges — mirrors the OIDC guard described above
(`create_oidc_session`) — and group values are read from the same
signature-verified assertion as `NameID`, so a forged or wrapped assertion
element cannot inject group membership that the IdP didn't attest to.

> **Configuring `--saml-admin-group` against a real IdP:**
>
> - The value must be the **exact identifier your IdP puts in the assertion**
>   — not a human-friendly display name. Entra ID, for example, sends group
>   **object ID GUIDs** (e.g. `4fb5b234-...`) in the group claim, not the
>   group's display name; configure the GUID, not "Admins".
> - Matching is **case-sensitive** — a value that differs only in case (or
>   has stray leading/trailing whitespace copy-pasted from a portal — the
>   admin-group value is trimmed automatically, but the group values inside
>   the assertion itself are compared as the IdP sent them) will not match.
> - **Entra ID "groups overage"**: a user who is a member of more than ~150
>   groups gets **no `groups` claim at all** in the assertion — Entra
>   substitutes a Graph API link instead. Such a user's assertion carries zero
>   group values, so `--saml-admin-group` can never resolve them to admin
>   regardless of actual group membership. Either keep the target admin's
>   group count under the overage threshold or use a dedicated,
>   low-membership group for the admin mapping.
> - At most **200 group values** from the configured attribute are considered
>   (a DoS guard, aligned with the RBAC reconcile cap below); an assertion
>   carrying more than 200 values is **rejected outright** when
>   `--saml-group-attribute` is configured and RBAC is enabled — see
>   [SAML Fine-Grained RBAC](#saml-fine-grained-rbac) below. The coarse
>   `--saml-admin-group` mapping on its own (RBAC disabled, or no RBAC store)
>   still just silently ignores a value beyond the 200th, same as before.

Changing either flag requires a server restart to take effect (no hot-reload,
same as the other SAML flags).

### SAML Fine-Grained RBAC

Beyond the coarse admin/user mapping above, SAML now reaches parity with
OIDC's group-to-role reconciliation: when RBAC is enabled and
`--saml-group-attribute` is configured, every value in the configured group
attribute is reconciled into the RBAC store as `saml:<value>` group
principals (source `"saml"`) on every login — the same
`RbacStore::reconcile_idp_memberships` mechanism OIDC's fixed `groups` ID
token claim uses for source `"entra"`. There is no dedicated group-membership
UI — a group-scoped role grant is made via the management-group
role-delegation API, `POST /api/v1/management-groups/{id}/roles`, whose
`principal_id` field is free text: set `"principal_type": "group"` and
`"principal_id": "saml:<value>"` to delegate `Operator` or `Viewer` (the only
two roles this route delegates) to everyone the IdP asserts is in that group;
no new configuration flag is needed —
reconciliation is driven entirely by `--saml-group-attribute`, which you
likely already have configured for the coarse admin mapping above.

Both mechanisms coexist: `--saml-admin-group` still grants the coarse
`role=admin`/`role=user` session role exactly as documented above,
independently of any RBAC-assigned fine-grained permissions.

Reconciliation happens **before** the session is minted, so a provisioning
failure denies the login outright (fail-closed) rather than granting a
session under stale or partially-reconciled roles. Three cases worth
knowing:

- **More than 200 asserted group values DENIES the login.** The verifier
  already truncates its parsed `groups` list to 200 entries (the DoS guard
  above) — reconciling that truncated, incomplete view would silently
  deprovision every membership beyond the 200th on the next login, so the
  login is refused instead (redirects to the login page with an error,
  same as any other SAML failure). This matches OIDC's
  `group_count_exceeded` behaviour exactly.
- **An empty or absent group attribute does NOT deprovision.** SAML cannot
  distinguish "the attribute was never asserted" from "the attribute was
  asserted with zero values" — both produce an empty group list. Unlike
  OIDC (which has an explicit `groups` claim presence signal from the
  token), reconciling an empty SAML group list would delete every one of
  the user's `saml:`-sourced memberships. Reconciliation is skipped
  entirely in this case — existing memberships are left untouched, and the
  login still proceeds normally. **SCIM deprovisioning remains the only
  full deprovisioning path** for a SAML-linked identity — see
  [SCIM ↔ SAML identity linkage](scim-provisioning.md#scim--saml-identity-linkage-federated-session-revocation).
- **A store error also denies the login** (fail-closed) — a reconcile call
  that cannot be answered (e.g. the RBAC store is unavailable) refuses the
  login rather than proceeding under an unknown authorization state.

> **Practical reach of the >200-group deny path.** `/saml/acs` receives the
> IdP's response as an `application/x-www-form-urlencoded` POST, and
> httplib's own form-parsing layer caps that body at 8 KiB
> (`CPPHTTPLIB_FORM_URL_ENCODED_PAYLOAD_MAX_LENGTH`) — enforced **before**
> the `/saml/acs` handler (and therefore this reconciliation logic) ever
> runs. A base64-encoded SAML response carrying more than roughly 180 group
> values typically exceeds that 8 KiB cap on its own, so in practice a real
> assertion this large is rejected with a bare `413` at the HTTP layer, not
> the SAML-specific deny-and-redirect-to-`/login?error=saml` path described
> above. Deployments whose IdP can assert that many groups see a generic
> `413`, not this section's denial. A follow-up tracks raising the cap for
> `/saml/acs` so the documented >200-group deny path is reachable at its
> full documented range.

Reconciliation only runs when a live RBAC store is wired in **and**
`--saml-group-attribute` is non-empty; with either condition unmet (RBAC
disabled, or the attribute unconfigured), this section is a no-op and only
the coarse `--saml-admin-group` mapping applies — group-scoped RBAC role
assignments do not reach SAML principals in that configuration.

### AuthnRequest Signing

One additional flag, optional and independent of the five required SAML
flags above, signs SP-initiated AuthnRequests over the HTTP-Redirect
binding:

| Flag | Env var | Description |
|---|---|---|
| `--saml-sp-key` | `YUZU_SAML_SP_KEY` | Path to the SP AuthnRequest signing private key PEM (**RSA only, 2048–16384 bits** — EC, RSA-PSS, and out-of-range keys are rejected) |

When configured, AuthnRequests are signed with RSA PKCS#1 v1.5 + SHA-256
(`SigAlg` `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`), carried as
the `SigAlg`/`Signature` query parameters on the redirect. The key file must
satisfy the same private-key permission check as the HTTPS/gateway TLS keys
(not group/other-readable). Left unset (the default), AuthnRequests remain
**unsigned** — a compliant IdP that accepts unsigned requests keeps working
unchanged.

**Fail-closed:** a configured key that is unreadable, over-permissioned,
exceeds 64 KiB, is malformed, encrypted/passphrase-protected, is not RSA, or
is outside the 2048–16384-bit range disables SAML **entirely** at startup (loudly — an `ERROR` log line, never a
silent fall-back to unsigned requests). A per-request signing failure fails
`/auth/saml/start` rather than emitting an unsigned redirect. Changing
`--saml-sp-key` requires a server restart (no hot-reload, same as the other
SAML flags).

**Registering the signing certificate with your IdP.** Yuzu does not yet
publish an SP metadata endpoint, so the IdP must be told about the signing
key's public half manually — otherwise the IdP receives a signed request it
cannot verify and rejects (or silently ignores) the signature even though
Yuzu booted cleanly. Generate an **unencrypted** RSA private key and a
self-signed public certificate, then register the certificate in your IdP's
SP/relying-party application as the **request-signing (AuthnRequest)
verification certificate**:

```bash
# Unencrypted RSA-2048 key (--saml-sp-key) + a self-signed public cert to hand the IdP
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /etc/yuzu/saml-sp-key.pem -out /etc/yuzu/saml-sp-cert.pem \
  -days 730 -subj "/CN=<your-sp-entity-id>"
chmod 600 /etc/yuzu/saml-sp-key.pem   # must not be group/other-readable
```

Point `--saml-sp-key` at `saml-sp-key.pem` and upload `saml-sp-cert.pem` to
the IdP (Okta, Entra ID, and PingFederate each expose a "request signature"
or "signing certificate" field in the SP app config). The key **must be
unencrypted** — a passphrase-protected key is rejected at boot rather than
prompting for the passphrase.

SAML is Linux/macOS only; AuthnRequest signing follows that same platform
scope — there is no signing support on Windows (SAML is disabled there
regardless of flag values).

### SAML Login Flow

1. The operator clicks "Sign in with single sign-on" on the sign-in page (`/home`), which links to `GET /auth/saml/start` when SAML is enabled and no OIDC provider is (when both are enabled the button starts OIDC), or navigates directly to `GET /auth/saml/start`.
2. The server generates a `<samlp:AuthnRequest>` and redirects the browser to the IdP via **HTTP-Redirect binding** (the request is deflate-compressed and URL-encoded in the `SAMLRequest` query parameter).
3. The operator authenticates at the IdP.
4. The IdP POSTs a `<samlp:Response>` containing a signed assertion to the ACS endpoint (`POST /saml/acs`) via **HTTP-POST binding**.
5. The server validates the assertion (signature, audience, recipient, expiry, and replay protection) and mints a session cookie on success.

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

The resulting session behaves identically to an OIDC session — it is subject to the same 8-hour absolute lifetime and the optional `--session-inactivity-secs` idle timeout. See [Session lifetime](#session-lifetime) for details.

### What Is and Is Not Supported

| Capability | Status |
|---|---|
| SP-initiated login (HTTP-Redirect AuthnRequest) | Supported |
| Signed assertion validation (pinned IdP cert) | Supported |
| Audience / recipient / expiry validation | Supported |
| Replay protection (`InResponseTo` single-use) | Supported |
| Group-to-role mapping | Supported — `--saml-group-attribute` + `--saml-admin-group`, exact-match only; both unset ⇒ all SAML users are `role=user` (see [SAML Group-to-Role Mapping](#saml-group-to-role-mapping)) |
| Fine-grained RBAC group provisioning | Supported — parity with OIDC; requires RBAC enabled + `--saml-group-attribute`, reconciles asserted groups into `saml:<value>` RBAC group principals (see [SAML Fine-Grained RBAC](#saml-fine-grained-rbac)) |
| Admin access for SAML users | Supported via group mapping above; JIT elevation is refused for every SAML session (`403`, before any eligibility read) — an admin session is granted directly at login, not via the elevation endpoint |
| Login-page SSO button | Not in this release — navigate directly to `GET /auth/saml/start` |
| MFA step-up at high-risk endpoints | Not supported: SAML sessions receive 403 at all step-up-gated endpoints regardless of `--mfa-enforcement` (unless the window is disabled with `--mfa-step-up-window-secs 0`, which passes the 60 ordinary routes only: approve/reject, the JIT-elevation routes and the two factor-credential rows still refuse); rely on IdP MFA. This includes approving or rejecting approval requests: a SAML user cannot approve in any configuration (`saml_mfa_unsupported`; while step-up is on, the central check's generic 403 answers first), and a SAML-only deployment has no working approver path until #4935 is decided (known limitation, tracked in #6098). |
| `--auth-mode=sso-only` with SAML-only | Supported (Linux/macOS) — a complete SAML SP config with HTTPS enabled, **and an IdP certificate that loads**, satisfies the hardened-mode start-up checks, so a SAML-only deployment can disable local-password login. If the certificate cannot be loaded the server refuses to start (`[SSO] Refusing to start`); see "Hardened auth mode" in `upgrading.md`. Whether SAML is up is visible as `yuzu_auth_saml_provider_enabled` / `..._configured` (`metrics.md`). Windows *server* still requires OIDC (SAML is a stub there; the server is out of scope on Windows regardless). SAML operators cannot use JIT elevation (see "Admin access" above) |
| Multi-replica / HA without sticky sessions | Not supported — pending AuthnRequest state is in-process; configure load-balancer session affinity on `/auth/saml/start` and `/saml/acs` |
| AuthnRequest signing | Supported — set `--saml-sp-key` to an RSA private key PEM; AuthnRequests are then signed over the HTTP-Redirect binding with RSA PKCS#1 v1.5 + SHA-256 (see [AuthnRequest Signing](#authnrequest-signing) above). Left unset (the default), AuthnRequests remain unsigned |
| AttributeStatement parsing | Only the configured `--saml-group-attribute` is read (for group-to-role mapping); no other assertion attributes are stored or surfaced beyond `NameID`, the name attribute (kept as the SAML account row's display name) and the email attribute (a session display fallback only) |
| IdP-metadata auto-fetch | Not in this release — cert and SSO URL are configured statically |
| IdP cert hot-reload | Not supported — update `--saml-idp-cert` and restart the server. Validate the new file first: under `--auth-mode=sso-only` with SAML as the only provider, an unloadable certificate stops the whole server at start-up |
| Runtime reconfigure via dashboard | Not in this release — a server restart is required to change SAML flags |
| SP metadata endpoint | Not in this release — register the SP manually using the flag values |
| Windows | Not supported — SAML is Linux/macOS only |

## API Tokens

API tokens provide non-interactive authentication for scripts, CI/CD pipelines, and integrations. Tokens are passed as Bearer tokens and bypass the session/cookie mechanism.

### Creating a Token

Requires `ApiToken:Write` RBAC permission.

```bash
curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/tokens \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "ci-pipeline",
    "expires_at": 1893456000
  }'
```

The `expires_at` field is a Unix epoch timestamp in seconds and must be in the future (the example value is 1 January 2030; use your own). Pass `0` or omit it for a non-expiring token. A negative, past or non-integer value is `400`.

```json
{
  "data": {
    "token": "yuzu_Ab3xK9m2...",
    "name": "ci-pipeline"
  },
  "meta": {
    "api_version": "v1"
  }
}
```

The `token` field (prefixed `yuzu_`) is returned only at creation time. Store it securely.

### Using a Token

Pass the token in the `Authorization` header:

```bash
curl -s -H "Authorization: Bearer yuzu_Ab3xK9m2..." \
  http://localhost:8080/api/v1/me
```

Alternatively, use the `X-Yuzu-Token` header:

```bash
curl -s -H "X-Yuzu-Token: yuzu_Ab3xK9m2..." \
  http://localhost:8080/api/v1/me
```

A plain, untiered, unscoped API token carries the creating user's own RBAC role and grants — it is
not automatically admin unless its creator is. Two mechanisms narrow a token below that: an
`mcp_tier` bounds what it can do through the MCP endpoint (see [MCP Token
Restrictions](#mcp-token-restrictions) below), and a `scope_service` floors its session role to
`user` regardless of the creator's role, so `ITServiceOwner` is its authority ceiling, and it
can do no more than its creating account can do at the time of the request (see
[Service-Scoped Tokens](#service-scoped-tokens) below).

#### Tokens minted by an SSO administrator

An API token acts as the principal that created it: for an OpenID Connect or SAML sign-in that is the `oidc:<iss>#<sub>` or `saml:<entity>#<name_id>` id, not the display name. An SSO account row carries the role `user`. A token of an **OpenID Connect** administrator is resolved to the role `admin` only when all of the following hold at the time of the request. Anything that is not a definite yes leaves it at `user`.

| Condition | Detail |
|---|---|
| The token is eligible | A personal token of an `oidc:` principal: no `mcp_tier`, no `scope_service`, and a lifetime within `--sso-admin-token-max-lifetime-days` (default 90). The lifetime is counted from the first token of its rotation lineage to `expires_at`. A token that never expires qualifies only when the option is `0`. With the option at `-1` no token is eligible. |
| The owner holds the `Administrator` role | A fleet-wide grant to the principal id itself (see [RBAC](rbac.md#fleet-wide-role-assignment-built-in-roles)), on an active OIDC account row. A group-held `Administrator` and a JIT elevation do not count. The grant is needed with RBAC enforcement off as well. |
| The owner's last administrator sign-in is recent | The sign-in record (see [Group-to-Role Mapping](#group-to-role-mapping)) names the admin group and issuer configured **now**, and is not older than the lifetime option in days. With the option at `0` the age limit is 90 days. |
| The token row is live | Read from the database on every use, not from the 60 second token cache. A revoked, expired or missing row is refused `401` at once. |

SAML, MCP-tiered, service-scoped, engine and local-account tokens never gain authority this way. The role is only ever raised from `user` to `admin`.

**What an administrator token reaches.** It passes the routes that require the administrator role (except those that require a signed-in session), including the Settings routes for local accounts and for the OpenID Connect configuration, the admin group itself among them. It dispatches actions that need an administrator or an approval without an approval ticket, runs role-gated instructions and workflow steps without an approval, and can revoke another account's token. With RBAC enforcement off it also passes the administrator-only writes and reads of that mode, including `Forensics:Read`, `AuditLog:Read` and the app-usage reads. An API token meets no MFA step-up. It cannot use the password routes, cannot decide an approval, and with enforcement off cannot use the role-assignment or enforcement routes. With enforcement on those routes are already open to any personal token of an `Administrator` grant holder, whatever its lifetime or sign-in record.

**What turns it off.** Unassigning the grant or revoking the tokens takes effect on the next request, and so does changing the admin group or issuer (see [Replica note](#replica-note-for-the-admin-group)). Removing the person from the identity provider's group takes effect at their next sign-in, or when the sign-in record ages past the limit; if that sign-in cannot write the database, the record can remain, so revoke the tokens or unassign the grant. No product action deactivates an OpenID Connect account.

**A token cannot create a more capable or longer-lasting one.** When the caller is itself a token, creating a token that could carry administrator authority needs the calling token to be eligible too (the first row above), and the new token may not expire later than the calling token. With the option at `-1` no calling token is eligible, so no token can create an `oidc:` token with no scope or MCP tier; rotating a token still works. A script therefore cannot renew its own administrator token: create the replacement from a signed-in dashboard session. Otherwise the answer is `403`, `token issuance refused: this API token cannot create that token; a token that can carry administrator authority needs a calling token that can carry it too and may not expire later than it. Create it from a signed-in dashboard session, or, if only the expiry is later, request an earlier one`, and the `api_token.create` audit row carries `detail=bearer_not_admin_eligible`. This judges the two tokens' own fields, so it applies to any `oidc:` principal, administrator or not. `expires_at` is compared with the server's clock: a client whose clock runs ahead can ask for "90 days" and receive a token over the limit, which acts as `user`. To contain a leaked administrator token, unassign the grant first, then revoke all of the principal's tokens. Creating from a signed-in session is not restricted this way. Rotation keeps the lineage, so a successor is of the same class as its predecessor. Rotation by a token follows the same expiry rule, answered `400` `no such token to rotate` and audited as `api_token.rotate` with `refused=bearer_lifetime`.

**Setting it up.** While enforcement is off, the assignment routes need a durable local administrator, so a local or break-glass administrator assigns `Administrator` to the SSO principal (the id is `username` in `GET /api/v1/me` after they sign in; percent-encode `#` as `%23` in the query form of the unassign route, and check `removed` in the answer). The person signs in through OIDC with the admin group, then uses a token within the lifetime limit. Check with `GET /api/v1/me` (`role`). With enforcement on, the token also carries the roles granted to the principal id and the roles its identity provider groups map to as of the last sign-in. Enabling enforcement makes every staged grant live, including a grant for an id that has never signed in.

To give an SSO administrator's automation less than full authority, grant a narrower role with enforcement on, or mint an MCP-tiered token.

**When a token reads `user` unexpectedly,** look at `yuzu_auth_token_admin_authority_total{result}`:

| `result` | Meaning and action |
|---|---|
| `no_grant` | Assign `Administrator` to the principal id. |
| `no_group_fact` | Sign in again through OIDC with the configured admin group. Also seen when no admin group is configured, the group or issuer changed, or the record is too old. |
| `lifetime_ineligible` | The token lives longer than the limit or never expires: create a shorter one from a signed-in session. With the option at `-1`, every otherwise eligible token is counted here. |
| `token_changed` | The token row no longer matches what authenticated. Retry. |
| `token_not_live` | Revoked or expired; the request is refused `401`. |
| `unavailable`, `token_unavailable` | A database read failed. See [the recovery runbook](../ops-runbooks/auth-db-recovery.md#sso-administrator-api-tokens-answered-403). |

Nothing is counted for a token that is MCP-tiered, service-scoped, SAML, engine or local.

##### Replica note for the admin group

A Settings save of the OIDC configuration changes the replica that handled it; the others apply it at their next restart. Until then replicas can disagree on the admin group or issuer, and answer the same token differently. The grant and the age limit still apply on every replica. Restart all replicas after changing the admin group.

Keep these limits in view:

- **The token outlives the person.** A token authenticates as its principal and keeps working until it expires or is revoked. SCIM-linked deprovisioning revokes the person's tokens and sessions and denies their login; nothing else does. It does not deactivate the OIDC account row, so where a deprovision could not revoke the tokens, only the grant and the age limit remain.
- **The grant outlives the person.** SCIM deprovisioning, a soft-deleted account and a later sign-in never remove a grant. A grant made before the person first signs in becomes live at that first sign-in, and an identity provider that reuses a subject, or a SAML NameID that is reused, inherits the grant its earlier holder left.
- **A departed SSO administrator stays counted.** The last-Administrator guard counts an `Administrator` grant held by a principal with an active account row, and nothing deactivates an OpenID Connect row, so the guard keeps counting the person until the row is deactivated by other means (see the Auth Store Recovery Runbook, `docs/ops-runbooks/auth-db-recovery.md`). A SAML sign-in writes a row, but it is never counted: a SAML grant is accepted but never counted, and a SAML session cannot use the assignment routes.
- **Offboarding an SSO administrator:** unassign the grant first (`DELETE /api/v1/rbac/roles/Administrator/assignments?principal_id=<percent-encoded id>`, or the `unassign_rbac_role` MCP tool), confirm `removed` is `true`, then revoke the person's API tokens.
- **Enforcement on and every administrator is an SSO principal:** turning enforcement off is refused unless an active local account has `role=admin`; recovery is the break-glass account or direct SQL. With enforcement on, a local `role=admin` account that holds no `Administrator` grant is also refused on the assignment routes, so the recovery needs a grant for it as well (see the Auth Store Recovery Runbook).

### Listing Tokens

Requires `ApiToken:Read` RBAC permission. Returns tokens owned by the authenticated user.

```bash
curl -s -b cookies.txt http://localhost:8080/api/v1/tokens
```

```json
{
  "data": [
    {
      "token_id": "a1b2c3d4e5f6",
      "name": "ci-pipeline",
      "principal_id": "admin",
      "created_at": 1742383800,
      "expires_at": 1750185000,
      "last_used_at": 1742397720,
      "revoked": false
    }
  ],
  "pagination": {
    "total": 1,
    "start": 0,
    "page_size": 1
  },
  "meta": {
    "api_version": "v1"
  }
}
```

Timestamps are Unix epoch seconds. The plaintext token value is never returned after creation.


### Token Length Limits

For DoS protection, Yuzu enforces maximum token lengths:

| Token type | Max length | Behavior on exceed |
|---|---|---|
| Session tokens (`yuzu_session` cookie) | 64 hex chars | 401 Unauthorized |
| API tokens (Bearer or X-Yuzu-Token) | 256 chars | 401 Unauthorized |

Tokens exceeding these limits are rejected before any cryptographic operations, preventing resource exhaustion attacks.

### Service-Scoped Tokens

Service-scoped tokens are API tokens with an additional `scope_service` field that restricts the token holder to operations within a specific service boundary. These tokens cannot access admin routes and require RBAC to be enabled.

```bash
curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/tokens \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "finance-svc-token",
    "scope_service": "finance",
    "expires_at": 1893456000
  }'
```

Service-scoped tokens:
- Cannot access any `/api/v1/admin/*` routes (403 Forbidden)
- Require RBAC to be enabled; rejected if RBAC is disabled (403 Forbidden)
- Can be minted only by a caller holding the global `ManagementGroup:Write`
  permission (a role held on a management group, `Service: <scope_service>`
  included, does not admit the caller; the refusal reads `minting a
  service-scoped token requires the ManagementGroup:Write permission`), and a
  service-scoped token cannot mint a token at all
- Carry a session role floored to the base `user` level regardless of the
  minting principal's own role. `ITServiceOwner` is the authority ceiling for
  a service-scoped token, applied by the permission gates and by the fleet-read
  gate alike; the minting account's role adds nothing to it, and what that
  account can do bounds it further (below)

**Default-deny (guardian-confinement-2298 PR 3 — "the flip").** Holding
`ITServiceOwner` for a given `securable:operation` is necessary but no
longer sufficient. A service-scoped token is denied fleet-wide access by
default — the operation must also appear on a server-side allow-list that
ships **empty**, so today a fresh install denies every fleet-wide
operation to every service-scoped token, full stop. This is the deliberate
opposite of the token's `service` tag acting as an automatic per-service
filter: there is no such filter today. A small, explicitly-reviewed set of
routes have their own real per-request confinement instead (checked
against a matching `service` tag on the target device) — the response
body's `error.permission` field, when present, names the missing grant;
its absence on a `403` means the route has no grant that would help at
all, and reaching it as a service-scoped token is not currently possible
by design. Widening what a service-scoped token can reach is a
security-reviewed change to the server, not a per-token configuration
option.

**Bounded by the account that created it.** A service-scoped token may do to a
device only what its creating account can do to that device at the time of the
request. On a per-device route the account must be active and hold the
permission for that device; on a fleet-wide read it must be active (its grants
already limit the result); the routes that send to a device for the token
(live-query bundles, the live device read) need the account to hold
`Execution:Execute` for that device. A service-scoped token cannot send a command
with `POST /api/v1/commands` or MCP `execute_instruction` (`403`). A JIT elevation does not count: a service
token created during an elevation by an account with no standing grant is
created, but is refused on each per-device call and on the routes that send to a device. `POST /api/v1/bundles` and the MCP tool `execute_bundle` put a
service-scoped token to the same per-device gate.

- `403` with `error.reason` `minter_grant_missing`: the account does not hold
  the permission, named in `error.permission`, for that device.
- `403` with `error.reason` `minter_account_inactive`: the account is
  deactivated, no longer exists, or is a single-sign-on account with no account
  row yet (its row is written when the person signs in). Revoke the token and
  create a new one from an active account.
- `503` with `retry_after_ms`: the account or its grants could not be read.

For an `oidc:` or `saml:` account with SCIM enabled, a deactivated or deleted
SCIM record refuses the token. An account never linked to one, or any account
when SCIM is not enabled, passes that check; an `oidc:` or `saml:` account is then also refused when its
account row (written at sign-in) is deactivated or gone, and an unreadable
account row is a retryable `503`. A SAML account with no row
is refused until it signs in. An `oidc:` or `saml:` id the account store cannot hold (a SAML NameID with a space, `=`, `;`, a backslash, a quote or a backtick, or a principal id over 255 bytes) gets no row and stays decided by its SCIM record alone. Removing the person at the identity provider does not by itself
stop the token, so revoke it, or deactivate or delete the linked SCIM record. An identity link that
cannot be read is a retryable `503` and logs a warning, at most once a minute.

Deleting or deprovisioning an account through the dashboard or SCIM already
revokes its tokens (`401`); the `403` above covers a token that was not revoked.
To find another account's token, see
[Finding service-scoped tokens](upgrading.md#%EF%B8%8F-breaking-a-group-row-of-a-built-in-role-other-than-operator-or-viewer-confers-nothing-and-group-roles-and-service-token-minting-need-the-fleet-wide-permission-7858)
(`GET /api/v1/tokens` lists only your own). Revoking another account's token
needs an effective `admin` role; an `Administrator` RBAC grant alone answers
`404`.

An open `GET /api/v1/events`, `GET /sse/executions/{id}` or `GET /events`
stream is re-checked while it is held and closes when its token or session ends,
its grant is removed or the account is deprovisioned; a service-scoped token's
stream also closes when the creating account is deactivated or removed. The
timing is stated once, in "SSE stream revalidation and lifetime" in
`docs/executions-history-ladder.md`. A
software export already being served is not re-checked; it ends within 900
seconds.

**A service-scoped token may never write or delete the `service` tag
itself (#3289)**, on any target device — in or out of its own scope. The
`service` tag is the confinement boundary the token is checked against, so
without this restriction a token could rewrite or delete its own cohort's
`service` tag and move a device out of (or a different device into) its
own confinement. Writing or deleting any OTHER tag key on an in-scope
device is unaffected — only the `service` key is restricted, and the
restriction applies regardless of the value being written (even
re-asserting the token's own current value is denied). This does not
affect a plain, non-service-scoped session's `Tag:Write`/`Tag:Delete`
grant, which remains sufficient to set or move any device's `service` tag.

**Bootstrap note.** A brand-new service token, on a brand-new install, has
no other credential to fall back on — it cannot use itself to discover or
claim a `service` tag for its own agents, or to widen its own reach. As of
#3289, an agent cannot self-claim a `service` tag on its own behalf either
(its gRPC `Register` sync silently drops any `service` value it reports).
Stand up a new service's automation using an interactive session (or a
plain, unscoped API token) for the one-time setup, and mint the
service-scoped token only once the agents it should reach already carry
the matching, operator-or-API-assigned `service` tag.

### Revoking a Token

Requires `ApiToken:Delete` RBAC permission. This performs a soft revoke (the token record remains but is marked revoked).

```bash
curl -s -b cookies.txt -X DELETE \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/tokens/a1b2c3d4e5f6
```

Returns `200 OK` with:

```json
{
  "data": {
    "revoked": true
  },
  "meta": {
    "api_version": "v1"
  }
}
```

Returns `404` if the token ID is not found. Returns `503 service unavailable` if the server's token store database failed to open at startup — a storage outage is never reported as `404` (see the API Tokens section of the [REST API reference](rest-api.md)).

### Token issuance checks and their limits

Creating a token (`POST /api/v1/tokens`, the dashboard form, MCP
`create_api_token`) and rotating one (the rotate routes and tools) are checked
at the moment of issuing:

- When the caller is an API or MCP token, the server re-reads that token under
  the principal's lock and refuses the issuance unless it is live (not revoked,
  not expired, owned by the same principal). A revoke committed on another
  replica is therefore seen at once, not after the 60 second validate cache.
- A token caller that may not carry SSO administrator authority cannot create a
  token that could (see [Tokens minted by an SSO administrator](#tokens-minted-by-an-sso-administrator)).
- When SCIM is enabled, an `oidc:` or `saml:` account whose linked SCIM
  resource is deactivated, or whose link points at a resource that no longer
  exists, is refused. With SCIM disabled the check admits. A `saml:` principal
  that two links build identically (a SAML entity id may contain `#`, so
  `a#b` with `c` and `a` with `b#c` are both `saml:a#b#c`) is refused whatever
  the state of the two links, because the string does not name one identity.
- A refusal is `403 token issuance refused; if this persists, ask your
  administrator to confirm your account and the calling token are active`, the
  same message for every cause. A check or store write that cannot complete is a
  retryable `503` with `Retry-After: 2` and `retry_after_ms: 2000` in the body;
  retry. A permanent database rejection of the insert (SQLSTATE class 22, 23 or
  42) is not retryable: it is a `500` with a fixed message, no `Retry-After` and
  no `retry_after_ms`, audited `failure` with `detail=store_rejected`. That is
  the REST and MCP behaviour (MCP answers an internal error, not an HTTP status). The dashboard create form answers HTTP
  `200` in both cases, because the dashboard drops an error status for that
  section: the refusal or `Token store unavailable, please retry.` is shown as a
  message in the page (a store fault also sets `Retry-After: 2`). The same holds
  for an entropy failure on that form (`Retry-After: 5`). A load balancer or SLO
  rule keyed on 5xx therefore does not see a dashboard-form store or entropy
  fault; the `yuzu_secure_random_failure_total` counter (entropy) and the audit
  row remain. A refused or failed issuance is audited
  (see the `api_token.create` and `api_token.rotate` rows of the
  [audit log](audit-log.md)).

Stated plainly, this does not cover:

- A token can still create further tokens, and the new token's lifetime is not
  bounded by its creator's (apart from the administrator-authority rules above). Revoking one token takes no principal lock and
  covers that token only, so it does not stop a stolen bearer from minting
  children: revoke by principal (a SCIM deprovision does this for every
  identity linked to the user, and `DELETE /api/v1/sessions/me` does it for the
  caller's own tokens) rather than token by token.
- A browser (cookie, OIDC or SAML) session is not rechecked under the lock.
  A session that another replica has just ended can still mint for about 1
  second, and up to about 30 seconds while that replica's session-generation
  poll is failing. A SCIM deprovision sweeps the principal's tokens a second
  time once the account is removed and the SCIM resource is deactivated,
  which also revokes a token minted in that
  window by a session that was still cached. A second sweep that does not
  persist answers `500`. Retrying a `PATCH`/`PUT` `active:false`, or a `DELETE`
  (of an active user too: it writes the SCIM resource inactive before the second
  sweep and the mapping delete), runs it again until it persists; a `POST /Users`
  with `active:false` (the retry answers `409`) and a failure after the account is
  removed that stops the call before the second sweep (a lost commit
  acknowledgement of the removal, `503`; the mirror write answering `500 failed to
  persist the deactivated state` on a `PATCH`/`PUT`/`POST`; a failed durable
  session wipe; or a `DELETE` of an active user whose mapping re-read or removal
  failed too) do not converge, and neither does a `DELETE` whose mirror write failed,
  whose mapping was removed and whose second sweep then did not persist (audit
  `mapping_removed=true`; its retry answers `404`). A `DELETE` whose mirror write fails removes the mapping itself (or keeps it when the mirror
  reads inactive after a lost acknowledgement) and sweeps. A mint that lands after that second sweep,
  inside the same cache bound, is the residual. In any case that does not
  converge, an administrator deletes each leftover token by id with
  `DELETE /api/v1/tokens/{token_id}` (ids are listed on the dashboard Settings
  API-tokens list; the route needs an administrator or elevated session and is
  behind the MFA step-up, which does not challenge an API-token session, so an
  administrator API token is the simplest way to run the remedy; a local cookie
  session needs a fresh proof only if its account has an enrolled factor, an OIDC
  cookie session needs the identity provider's `amr` proof, and a SAML cookie
  session is refused; a step-up window of 0 or less (`--mfa-step-up-window-secs`) turns the gate off), and when the `500` names sessions ends them with
  `DELETE /api/v1/sessions?username=<principal>` (`UserManagement:Write`, the
  same step-up; an `oidc:` or `saml:` principal id is accepted). The only
  operator route that revokes a human user's tokens in one step is the dashboard
  Settings user delete, which also removes the account.
- Engine credential mint and rotate are not covered by these checks.
- An identity-provider offboarding that is not delivered to Yuzu as a SCIM
  deprovision is not detected.
- The 60 second validate cache still applies to every request other than an
  issuance and a token that resolves as administrator (its row is read on every
  use): after a deprovision or revoke, an already-validated token can keep
  passing validation for up to about 60 seconds.
- Plain tokens (no `mcp_tier`, no `scope_service`) have no maximum lifetime
  unless `expires_at` is set. A token with an `mcp_tier` must carry an
  `expires_at` at most 90 days out, and a `scope_service` token must carry an
  `expires_at`.

### Rotating a Token

Rotation replaces a token's secret without a hard cutover, using the same
**overlap-pair** model as engine-principal credential rotation (see
[Engine Principals](engine-principals.md) "Rotate the credential"): a
**successor** token is minted while the existing (**predecessor**) token
stays valid for an overlap window, so whatever consumes the old secret has
time to pick up the new one.

Requires `ApiToken:Rotate` RBAC permission — a dedicated operation, distinct
from `ApiToken:Write` (which gates creating/listing/revoking a token; see
[Creating a Token](#creating-a-token) and [Revoking a Token](#revoking-a-token)
above). `{token_id}` is the **predecessor's** id:

```bash
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/tokens/a1b2c3d4e5f6/rotate \
  -H "Content-Type: application/json" \
  -d '{ "overlap_secs": 604800 }'
```

```json
{
  "data": {
    "token": "yuzu_Nm7pQ2z...",
    "token_id": "f6e5d4c3b2a1",
    "expires_at": 1750185000,
    "overlap_expires_at": 1742990600
  },
  "meta": { "api_version": "v1" }
}
```

The raw successor secret is returned exactly once, the same as at creation.
`overlap_secs` defaults to 7 days if omitted (24-hour floor, 10-year
ceiling). Once the new secret is installed wherever it's consumed, close
the loop explicitly instead of waiting on the auto-revoke sweep — `{token_id}`
here is the **successor's** id, from the `rotate` response above, and the
request body must now also carry the raw successor secret itself (`secret`,
below) as proof you actually received it:

```bash
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/tokens/f6e5d4c3b2a1/confirm \
  -H "Content-Type: application/json" \
  -d '{ "secret": "yuzu_Nm7pQ2z..." }'
```

`confirm` revokes the predecessor immediately and promotes the successor to
the token's sole active credential. If you skip it, a 60-second background
sweep does it for you, with this SLA: **a predecessor is revoked within one
60-second tick of its overlap window elapsing; on the first occurrence of a
given clock-guard anomaly the tick declines instead and revocation defers to
the next tick (roughly 120 seconds total), after which an identical anomaly
drains normally on the following tick; every decline is counted and
logged — a fresh deployment's first-ever bootstrap decline (no durable
clock reading yet) increments `yuzu_rotation_sweep_bootstrap_declines_total`,
any other decline (an implausible reading, or a big step since the last
accepted tick) increments `yuzu_rotation_sweep_declined_total`; the two are
deliberately separate series (see
[metrics.md](metrics.md#rotation-sweep-clock-guard-metrics-2964)).** A
big-step decline is **not necessarily a clock fault** — the sweep's 3600s
big-step threshold is crossed just as readily by a multi-tick gap with a
perfectly correct clock (a maintenance window, a database failover, an
instance left off overnight) as by an actual clock jump; see
[metrics.md](metrics.md#rotation-sweep-clock-guard-metrics-2964) for the
full caveat. One case
is not "eventually" but **never**, by design, until an operator acts: **the
successor was never presented at all** — the sweep leaves BOTH credentials
active indefinitely rather than revoke your only working token out from
under you (a dropped rotate response, or simply never picking up the new
secret, must not end in zero usable credentials). A **sustained clock
anomaly is NOT this case**, even though it sounds like it should be: the
guard suppresses only a *repeat of the identical* anomaly (the fact-set
dedup rule) and drains on the very next tick once it does, so a clock fault
that settles on one anomaly shape — even indefinitely — costs at most the
one extra declined tick already described above, and revocation then
proceeds on schedule against the (still bad) clock reading; do not read this
SLA as "credentials are held safe for the duration of a clock incident". The
genuinely open-ended **never**-until-an-operator-acts case on this axis is a
clock fault that keeps changing shape tick to tick (each distinct fact set
declines fresh, so dedup never gets a repeat to suppress) — indistinguishable
from a sustained fault using the counters above alone, which is exactly why
`docs/ops-runbooks/rotation-sweep-clock-guard.md` exists. The other
genuinely open-ended case is a **store-wide-lock fault** — every replica
losing the sweep's advisory lock to a wedged holder — which the same runbook
and the `YuzuRotationSweepNotRunning` alert exist to surface.

**That safeguard covers the automatic sweep only — it does not cover an
explicit `confirm`.** `confirm` is your attestation that you received and
retained the successor secret, and it revokes the predecessor straight away.
Since #3015, `confirm` proves that attestation instead of merely asserting
it: the request must carry the raw successor secret itself, verified
server-side against the stored hash before the predecessor is touched. A
lost rotate response can no longer be turned into a confirm by recovering
the successor's `token_id` out-of-band — without the secret, `confirm`
returns `403` and nothing is revoked. If the rotate response was lost, you
have no way to satisfy that check, so the recovery path is the same as
before: revoke the unknown successor (that keeps the predecessor working)
and start a new rotation. Proof of possession gates this immediate,
explicit `confirm` call only; it leaves the automatic sweep described above
untouched. If the successor secret did actually reach wherever it's
consumed (so it has been presented at least once, per the carve-out above),
the sweep still auto-revokes the predecessor on its own schedule with no
secret required, so waiting for it is also a valid recovery when you're
unsure whether `confirm` would succeed.

`confirm`'s check that you're the same operator who called `rotate` is
stored durably, not just in memory, so a server restart no longer blocks
confirming an in-flight rotation. The one exception is a rotation already
in flight *before* this durability guarantee was deployed to your server —
that pair has no durable record of who initiated it, and a restart still
leaves it permanently unconfirmable (it fails closed rather than accepting
just anyone). If you're mid-rotation during an upgrade, confirm before
restarting if you can. If you can't, the 60-second background sweep still
resolves the pair on its own timer — **provided the successor was
presented at least once** (the same carve-out described above): if so, no
action is required. If the successor was never presented at all, the sweep
never resolves this pair — both credentials stay active until you act. To
resolve it by hand — either because the successor was never presented, or
because you'd rather not wait — revoke whichever side (predecessor or
successor) you no longer trust with `DELETE /api/v1/tokens/{token_id}`
(see above), rather than retrying `confirm`.

**MFA step-up is required on every call, if you have MFA enrolled — and
that includes a repeat call.** Unlike most session activity, `rotate` and
`confirm` re-validate a *fresh* step-up proof **every time**, including a
same-caller retry that just re-serves the same successor secret within the
grace window — a repeat `rotate` is not treated as "already proved" just
because the first call succeeded. If your last MFA proof is stale (or you
haven't stepped up this session yet), you get a `401`:

```json
{
  "error": {
    "code": 401,
    "message": "MFA step-up required",
    "correlation_id": "req-..."
  },
  "meta": {
    "api_version": "v1",
    "mfa_step_up_required": true,
    "challenge_url": "/login/mfa/stepup"
  }
}
```

Follow `challenge_url` to present a fresh TOTP code (or recovery code) —
`/login/mfa/stepup` for a local session, `/auth/oidc/start` for an OIDC
session — then retry the `rotate`/`confirm` call. This only applies to the
interactive (cookie) session these examples use; a caller authenticated
with a bearer API/MCP token is exempt, since minting that token already
required MFA. See [Multi-Factor Authentication (TOTP)](#multi-factor-authentication-totp)
for enrollment and the step-up window.

**Self-service only — no admin override, and no delegate.** You can rotate
or confirm only a token **you own**; there is no admin bypass (a human
token's raw successor secret authenticates *as its owner*, so an admin
completing someone else's rotation would be identity takeover, not an
administrative convenience — an admin who needs to act on someone else's
token has [revoke](#revoking-a-token) instead). Rotating/confirming a token
you don't own returns the same `404 token not found` as a token that
doesn't exist. **Under RBAC-on, this composes to effectively admin-only**:
`ApiToken:Rotate` is granted only to the `Administrator` and
`ApiTokenManager` roles, so an `Operator`- or `Viewer`-role user who owns a
token has no path to rotate it themselves under RBAC-on, and no admin can
do it for them either — the same pre-existing property already applies to
creating a token ([`ApiToken:Write`](#creating-a-token)) and to
[deleting one](#revoking-a-token) (the sibling `ApiToken:Delete`
operation) — all three operations are held by the same two roles and no
others; rotation does not change it.

**Under the default RBAC-off configuration, self-rotate now works for any
owner.** RBAC ships off, and independently of the RBAC-on grant above, any
authenticated non-admin owner of a token — a plain cookie session or an
untiered personal access token — can rotate/confirm their own token in the
shipped default configuration. This was not always true: before a fix, the
same admin-only rule that gates create/delete also blocked self-rotate for
everyone but an admin under RBAC-off, which left the feature reachable by
nobody but an admin out of the box. Ownership is still the actual security
boundary either way — this only changes who may *attempt* the call, never
who it can succeed for.

**Lifetime-neutral by design.** The successor token always inherits the
predecessor's expiry exactly — a non-expiring token stays non-expiring, a
30-day token stays a 30-day token from its *original* grant. There is no
request field to extend it; rotating a credential is a lateral swap, never
a way to renew a grant. If you need a longer-lived replacement, create a
new token instead. The server records the instant a lineage was first
granted (`lifetime_origin_at`) and every successor carries it forward, so a
365-day token rotated on day 300 is still a 365-day lineage, not a 65-day
one.

**A token presenting itself can rotate only itself or an equal-or-longer-lived
sibling.** When the caller is an API or MCP token (not a cookie session), a
rotation of a plain sibling token (no `mcp_tier`, no `scope_service`) is
admitted only if the caller's own lineage lifetime is no longer than the
sibling's; otherwise the request fails with `no such token to rotate`, the
same wording the authority-inheritance guard uses (the target is the caller's
own token, so it discloses nothing about another principal's tokens). Lifetimes
are compared in whole seconds, and "equal" means equal in seconds. A perpetual
token therefore cannot be used to rotate a 30-day sibling, and a 30-day token
can rotate itself, or a longer-lived or perpetual sibling. The rule keeps the
*lineage* lifetime unchanged, not the *caller's*: a 30-day plain token that
rotates a perpetual plain sibling receives a perpetual successor secret. For an `oidc:`
principal one more rule applies: a successor that could carry SSO administrator authority may also not expire later than the calling token, including a successor already in flight. The answer and
audit row are the same as above.
Dashboard and cookie sessions are not subject to this rule.

**Rotate needs no `ApiToken:Delete` grant, and takes no ticket at the `operator` tier.** The caller's own
`mcp_tier`/`scope_service` must equal the predecessor's own values, except
that a plain cookie session holding neither may rotate any of its own tokens
(the authority-inheritance guard above), and the successor keeps the
predecessor's tier and scope. That closes the tier and scope direction, but
the lineage lifetime is a separate axis, bounded for a token caller by the rule
above, and rotation does not make `rotate`/`confirm`
equivalent to `revoke`/`delete`: they are `ApiToken:Rotate`, not
`ApiToken:Delete`. At the `supervised` tier both are ticketed like every
non-read pair, and at the `operator` tier neither takes a ticket. A
same-principal, equal-tier sibling token (for example two MCP agents both
minted at `operator` for one human) can therefore be rotated and confirmed
(destroying the sibling's predecessor and revealing a fresh successor
secret to the caller) with neither an `ApiToken:Delete` grant nor an
approval. The successor keeps the sibling's own tier, scope
and lineage lifetime, and the residual is availability (the
sibling's predecessor is destroyed) plus cross-consumer credential capture
(the caller sees the sibling's new raw secret) within one principal's own
tokens.

**You can now rotate your own MCP-tiered or service-scoped token from a
plain dashboard/cookie session.** The guard was originally bare EQUALITY,
not "no broader than": a cookie or JIT-elevated interactive session
carries an empty `mcp_tier`/`scope_service`, which matched an untiered
token but not one that itself carried a tier or scope — so you could not
rotate or confirm your own MCP-tiered or service-scoped token from the
dashboard at all, only a caller presenting that token's own credential (or
an equally-tiered one) could. That was backwards precisely when you
suspect the token's secret, which is the main reason anyone rotates a
credential. This is now fixed: a session holding **no** standing
`mcp_tier`/`scope_service` at all — a plain cookie or JIT-elevated
interactive session — may rotate or confirm ANY token it owns regardless
of that token's own tier/scope. This is a single special case, not a
general "no broader than" rule: such a session already holds a strict
superset of what any tiered/scoped token can do, and the successor still
inherits the *token's own* narrower tier/scope, never your session's — you
cannot use this to mint yourself a broader credential. A session holding
SOME tier/scope of its own still must match the target token's exactly.

**The `400` rejection text stays folded for a genuine mismatch.** A
non-owner and a genuine tier/scope mismatch (one non-empty tier/scope
against a different one) both still return the identical
`"no such token to rotate"` / `"no such token to confirm"` wording (by
design — see "Self-service only" above for why this is not an enumeration
oracle). This wording is deliberate and is not being changed to
disambiguate the two cases, since doing so would reopen the oracle it
exists to close.

**A token within 24 hours of its own expiry cannot be rotated.** This is
by design, not a gap: rotation is lifetime-neutral (see above) and the
overlap window has a 24-hour floor, so there is no way to fit a
lifetime-neutral overlap inside a shorter remaining window without either
extending the token's life or shrinking the floor below the point where
both secrets are reliably live for a cutover — neither is acceptable. The
store's `400` names this directly
(`"overlap window would exceed the predecessor credential's expiry"`).
Rotation is not a renewal mechanism; if a token is nearing expiry, create
a fresh one instead of trying to rotate the old one.

See the [REST API reference](rest-api.md) `POST /api/v1/tokens/{token_id}/rotate`
and `.../confirm` for the full error matrix.

## JIT Admin Elevation

To reduce **standing** privilege (SOC 2 CC6.3/CC6.6), an operator can hold a non-admin role day-to-day and **activate** admin **just-in-time** for a short, justified window — so a compromised everyday session is not a standing admin session. Two steps:

**1. An admin grants eligibility** (one-time, per operator). The granting administrator must hold the administrator role on their own account; a session that is administrator only through an elevation can revoke eligibility but not grant it:

```bash
curl -s -X POST -H "Cookie: yuzu_session=$ADMIN_COOKIE" \
  -H "Origin: https://yuzu.example.com" \
  -H "Content-Type: application/json" -d '{"eligible":true}' \
  https://yuzu.example.com/api/v1/users/alice/elevation-eligibility
```

Eligibility is the per-user `users.elevation_eligible` flag — distinct from holding standing admin, and enumerable for access reviews. An admin **cannot** grant their own eligibility (another admin must). Revoking it (`{"eligible":false}`) ends any elevation the user currently holds: at once on the replica that handled the call, and on the other replicas on their next session-generation poll (about 1 second, up to about 30 seconds while a replica's read is failing or slow; neither bound holds after a database restore or a failover to a lagging standby). An elevation request in flight at that moment is re-checked after its elevation commits and is rolled back (`403`) when eligibility was revoked meanwhile. Removing the user's `Administrator` RBAC grant also ends a live elevation, but only when that grant actually exists and is removed: a user who elevates through eligibility alone (no grant) is not affected, so revoking eligibility is the step that ends that access (see "Fleet-Wide Role Assignment" in [RBAC](rbac.md)).

**2. The eligible operator elevates** when they need admin (from the dashboard: **Access → Users and roles → Your elevation**, which shows the server's refusal text as it comes, formats the expiry it returns, and can **Step down**; the page cannot show whether the session is currently elevated, and a failed or unconfirmed elevation tells the user to step down to be sure). A second factor is **mandatory** to elevate, regardless of `--mfa-enforcement` — but which second factor depends on how the operator signed in:

- **Local (password) sessions** must have **MFA enrolled** and are challenged for a fresh **TOTP code** via the shared step-up gate.
- **OIDC/SSO sessions** are NOT challenged for a TOTP code (a durable SSO identity has no local TOTP secret to check against — see "SSO operators" below) — the second factor is the **IdP-attested `amr` claim** captured at login.

```bash
curl -s -X POST -H "Cookie: yuzu_session=$COOKIE" \
  -H "Origin: https://yuzu.example.com" \
  -H "Content-Type: application/json" \
  -d '{"justification":"prod incident #42","duration_secs":600}' \
  https://yuzu.example.com/api/v1/elevate
# -> {"status":"ok","expires_in":598,"expires_at":"2026-07-02T13:10:00Z"}
```

`expires_in` is the TRUE remaining seconds computed after the grant (always `<=` the requested `duration_secs` — it is clamped to `--jit-max-elevation-secs` **and** to the session's own absolute lifetime, so it is never an exact echo of the request), and `expires_at` is the same window as a wall-clock RFC3339 UTC timestamp. The session is now admin for the window (capped by `--jit-max-elevation-secs`, default 1h, and by the session's own absolute expiry). For Postgres-backed deployments the elevation is **durably persisted** (`SessionStore`, HA WS-1/1a, ADR-2002 §4), so it **survives a server restart**, bounded by a hard 24h wall-clock ceiling and the session's absolute expiry. It **auto-reverts** when the window lapses, on logout, and on explicit revoke — but no longer on a restart. Step down early with `POST /api/v1/elevate/revoke`. Every step (`role.elevation.granted`/`denied`/`revoked`/`expired`, `user.elevation_eligibility.set`) is audited — the `granted` row's detail records which factor was used (`mfa=local_totp` or `mfa=oidc_amr`). Technical invariants: `docs/auth-architecture.md` "JIT admin elevation".

### SSO operators

An OIDC/SSO operator elevates through the same two steps above, with the following differences:

- **Eligibility is granted on the durable, stable principal** — `oidc:<iss>#<sub>` (the IdP-issuer-scoped subject claim, never the display name) — via the **query form** of the eligibility endpoint, `POST /api/v1/users/elevation-eligibility?username=<principal>`, e.g.:

  ```bash
  curl -s -X POST -H "Cookie: yuzu_session=$ADMIN_COOKIE" \
    -H "Origin: https://yuzu.example.com" \
    -H "Content-Type: application/json" -d '{"eligible":true}' \
    'https://yuzu.example.com/api/v1/users/elevation-eligibility?username=oidc:https://idp.example.com/%23sub-4821'
  ```

  The path form (`POST /api/v1/users/{username}/elevation-eligibility`) remains for local usernames only — an SSO principal contains `/` and `#`, which a path segment cannot carry (the server percent-decodes and strips the URL fragment before route matching), so it must use the query form instead.

  The operator must have **logged in at least once** before an admin can grant eligibility — first login auto-provisions a durable row for the principal (`AuthDB::upsert_sso_identity`); granting eligibility against a principal with no row yet **404s** ("user not found"), since the grant is an `UPDATE` against an existing row, not an `INSERT`.
- **The second factor is the IdP-attested `amr` claim**, captured on the OIDC session at login — never a local TOTP challenge. A session created from a login where the IdP did not assert `amr` is denied elevation unconditionally (`403`, "elevation requires a second factor"), independent of the `--mfa-enforcement` setting. Disabling `--jit-oidc-amr-elevation` (default enabled) turns OIDC JIT elevation off entirely — an OIDC session cannot fall back to a local TOTP step-up (its step-up challenge is re-authenticating via SSO), so operators must elevate from a local-authenticated session with local TOTP instead.
- **Finding the principal string**: Settings → Users lists every durable SSO identity with an **SSO** badge next to its row; the row's displayed name IS the `oidc:<iss>#<sub>` principal to use in the eligibility-grant URL above.
- **SAML operators cannot elevate today** — the elevation endpoint refuses every SAML session (`403`) before any eligibility read and before any second-factor check; the row a SAML sign-in writes is never eligible (SAML also carries no `amr`-equivalent claim, which would stop it at the MFA gate later). SAML JIT elevation is a deferred workstream (see `docs/auth-architecture.md` "JIT admin elevation").
- **Cross-protocol identity-source scoping**: an elevation grant is scoped to the identity *source* that earned it, not just the principal string — the check is a **direct equality** between the session's own `auth_source` and the eligible row's `identity_source` (`local`↔`local`, `oidc`↔`oidc`, `saml`↔`saml`), not an "oidc-or-else-local" fallback. A local session can only spend a grant recorded against an `identity_source='local'` row; a SAML session (SAML JIT elevation is not yet provisioned) would need an eligible `identity_source='saml'` row; a SAML sign-in writes such a row but never marks it eligible, and the endpoint refuses every SAML session before this check, so SAML fails closed at this gate too. SAML principal strings always begin `saml:`, so a SAML NameID cannot by itself collide with an `oidc:` or local name; the check is defence in depth against a legacy local row (or a future source) that shares a principal string with a real OIDC identity.

## MCP Tokens

MCP (Model Context Protocol) tokens are API tokens with an additional `mcp_tier` field that controls what the token holder can do through the MCP endpoint (`POST /mcp/v1/`). MCP tokens enable AI models and automation tools to interact with Yuzu's fleet management capabilities via JSON-RPC 2.0.

### Authorization Tiers

| Tier | Access |
|---|---|
| `readonly` | Read-only tools only (list agents, query audit log, check compliance, etc.) |
| `operator` | Read-only tools + tag writes + auto-approved instruction executions |
| `supervised` | All operations, but every operation that is not a read requires admin approval via the approval workflow, except the closed exempt list of MCP tools (`cancel_execution`, `create_file_search_job` and `cancel_file_search_job`; see "Tier details" in `mcp.md`) |

Tier enforcement happens *before* RBAC checks. A tier can block an operation even when RBAC would permit it; conversely, if the tier permits but RBAC denies, the request is still blocked. Both layers must allow.

The `supervised` tier marks every non-read operation as approval-gated, except for the closed exempt permission pairs (`AccessReview:Attest` and `Approval:Approve`) and a closed list of exempt MCP tools (`cancel_execution`, which only marks a tracker record cancelled and sends nothing to a device, `create_file_search_job`, which asks for the file search job's own approval instead, and `cancel_file_search_job`; the exemption is MCP only, and "Tier details" in `mcp.md` explains it), and the behaviour now depends on the transport. On the MCP `/mcp/v1/` transport these run through the **ticket-then-recall** approval flow: the first call mints a pending approval, and after an admin approves it, a recall carrying the `approval_id` executes the operation. On a non-MCP transport (the REST API) an approval-gated operation is denied with an `auth.approval_required` audit; only Reads and trivially-allowed operations succeed there.

### Creating an MCP Token

MCP tokens are created via the same `POST /api/v1/tokens` endpoint as regular API tokens, with the addition of the `mcp_tier` field. MCP tokens **require** an expiration date, with a maximum lifetime of 90 days.

```bash
# expires_at: unix epoch seconds, in the future and at most 90 days out (here, 30 days).
# macOS: EXPIRES_AT=$(date -v+30d +%s)
EXPIRES_AT=$(date -d '+30 days' +%s)
curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/tokens \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d @- <<EOF
{
  "name": "claude-desktop-readonly",
  "mcp_tier": "readonly",
  "expires_at": $EXPIRES_AT
}
EOF
```

```json
{

### MCP Token Restrictions

MCP tokens have the following restrictions:

- Cannot access admin-only routes (user management, settings) — 403 Forbidden regardless of creator's role
- The tier restricts which operations are permitted (`readonly` → read only; `operator` → read + tag writes + execute; `supervised` → all ops with approval workflow)
- If RBAC is enabled, the creator's actual RBAC role applies after the tier check
- If RBAC is disabled, the creator's legacy role (user/admin) applies after the tier check

  "data": {
    "token": "yuzu_Ab3xK9m2...",
    "name": "claude-desktop-readonly"
  },
  "meta": {
    "api_version": "v1"
  }
}
```

The `mcp_tier` field accepts `"readonly"`, `"operator"`, or `"supervised"`. If `expires_at` is omitted or set to `0` for an MCP token, the server rejects the request, and so does a past or negative value. Maximum expiration is 90 days from creation.

MCP tokens can also be created via the Settings UI under the API Tokens section, which provides an MCP tier dropdown when creating a new token.

### Using an MCP Token

Pass the token in the `Authorization` header when making JSON-RPC 2.0 requests to the MCP endpoint:

```bash
curl -s -X POST http://localhost:8080/mcp/v1/ \
  -H "Authorization: Bearer yuzu_Ab3xK9m2..." \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "tools/call",
    "params": { "name": "list_agents", "arguments": {} },
    "id": 1
  }'
```

Send only the `Authorization` header: do not add a session cookie. `/mcp/v1/` refuses any credential with no MCP tier (`403`, `-32003`, counted on `yuzu_mcp_admission_refused_total` and audited as `mcp.session.reject` with `reason=tier_required`; the audit rows are rate-limited per principal, the counter is complete), and the server resolves a live session cookie before a Bearer token, so a request carrying both is classed as the cookie and refused.

### Server-Side Kill Switches

| Flag | Description |
|---|---|
| `--mcp-disable` | Reject all requests to `/mcp/v1/` with an error response |
| `--mcp-read-only` | Allow only read-only MCP tools regardless of the token's tier |

### Audit

Every MCP tool invocation is logged as an audit event with `action: "mcp.<tool_name>"` and includes the `mcp_tool` field on the `AuditEvent` record.


### Audit Log Actions

The following audit actions are emitted for authentication and authorization events:

| Action | Result | Description |
|---|---|---|
| `auth.admin_required` | `denied` | Token blocked from admin route (service-scoped, MCP, or non-admin). Not written for an interactive cookie session refused on an auto-loading dashboard panel (Access Users; the Enrollment Tokens, Pending Agent Approvals and Auto-Approve Policies fragments, whether shown on Settings or on Groups and enrolment; the Plugins and updates plugin-config, kill-switch and product-pack panels). A refused token or engine caller, and every refused write, always writes a row |
| `auth.permission_required` | `denied` or `failure` | Token blocked from permission-gated operation (`failure`: the authorization read itself failed, the call answered a retryable `503`, and no permission is named; the full list of `detail` forms is in the [audit log reference](audit-log.md#logged-actions)). A failed RBAC read on a role-checked route is also written here as an ordinary `RBAC denied` 403 (deny-on-degrade, ADR-0041), so `detail` alone cannot tell it from a missing grant. Not written for an interactive cookie session refused on an auto-loading dashboard panel (the probe-gated Dashboard, Access, Plugins and updates and Settings Engine Principals panels), though `yuzu_auth_topology_floor_denied_total` still counts a floored refusal; token and engine callers always are. When the authorization store cannot answer for a call that asks for a retryable outcome (the stored-response reads of Forensics-tier plugins and the software collection settings; the audit log reference lists the `detail` forms), the row has `result` `denied` (by verb) and `detail` `RBAC denied: RBAC unavailable resolving <Securable>:<Operation>` (`engine principal denied: RBAC unavailable resolving ...` for an engine principal) while the caller is answered a retryable `503`. That row signals an authorization-store outage, not a missing grant: do not read it as a permission failure in SIEM rules, and expect one such row per retry from a token or engine caller that honors `retry_after_ms` (an interactive sign-in writes none). A `denied` row can also be written for a call that was served: an API token that passes the Settings Engine Principals panel's `EnginePrincipal:Read` check but lacks `AuditLog:Read` writes one, naming `AuditLog:Read`, on a panel view that lists a revoked principal (the Detail check), and the panel still answers `200`. That served-but-denied row arises only with RBAC enabled: both permissions are in the topology floor, so with RBAC off only an effective administrator reaches the panel and holds both. For the Engine Principals panel the quiet probe's denial verb is `auth.permission_required`; before #5882 its administrator gate wrote `auth.admin_required` |
| `auth.scoped_permission_required` | `denied` | Token or user blocked from an agent-scoped operation. For the ordinary RBAC check, `target_type` is `Agent`, `target_id` the agent id, and `detail` reads `RBAC denied <Securable>:<Operation>`, with ` (read degraded: mgmt_group_store)` or ` (read degraded: rbac_store)` appended when a failed read means a missing grant could not be ruled out (still `403`; fail-closed, not a control failure; the source is the first failed read). Other forms of this action keep their earlier field placement (#3219). See the [audit log reference](audit-log.md) for the full row and the degrade counters to correlate with. A service-scoped token refused on its creating account writes `service-scoped token blocked: minting account lacks <Securable>:<Operation> for this agent`, `service-scoped token blocked: minting account is not active`, or `service-scoped token blocked: read degraded resolving the minting account's authority (source=...)`, each with `target_type` `Agent` and each ending `; token=<token id>; permission=<Securable>:<Operation>` |
| `auth.approval_required` | `denied` | Supervised-tier MCP token blocked from an approval-gated operation **on a non-MCP (REST) transport**. On the MCP `/mcp/v1/` transport there is no such denial — the operation runs through the ticket-then-recall approval flow (the first call mints JSON-RPC `-32006` `ApprovalRequired`; a recall with the approved `approval_id` executes). See `mcp.md`. Not written for a render of the compliance summary, the Guardian guard page or the workflow page. |
| `auth.login` | `success` | Successful local password login |
| `auth.login_failed` | `failure` | Failed login attempt |
| `auth.logout` | `success`, `partial` | User-initiated logout; `partial` when the stored session could not be deleted |
| `auth.oidc_login` | `success` | Successful OIDC SSO login |
| `auth.oidc_admin_fact` | `ok` | An OIDC sign-in changed the recorded administrator group (`transition=asserted`, `cleared` or `changed`) |
| `auth.oidc_login_failed` | `failure` | Failed OIDC login attempt; a refused browser-binding check carries `reason=browser_binding_missing`, `browser_binding_mismatch` or `browser_binding_unavailable`; a session that could not be stored carries `reason=session_create_failed`; a sign-in refused because a Settings save replaced the provider carries `reason=provider_replaced` (`;post_mint=true` when refused after the session was minted); a sign-in refused because its administrator-group record could not be written carries `reason=identity_fact_write_failed;fact=asserted` or `;fact=cleared` |
| `auth.saml_login` | `ok` | Successful SAML 2.0 SSO login |
| `auth.saml_login_failed` | `error` | Failed SAML login attempt (missing binding cookie, oversize body, missing SAMLResponse, or signature/audience/expiry/replay validation failure). A sign-in refused because the principal's `auth.users` row could not be written carries `reason=identity_fact_write_failed`. The `detail` carries the rejection reason folded (control and C1 characters, `;` and `=` become `_`) and clipped to its first 128 bytes with no truncation marker; the log line keeps 256 |

All `denied` results include a `detail` field explaining the reason. Examples per action:
- `auth.admin_required` → `"MCP token blocked from admin route"`, `"service-scoped token blocked from admin route"`, `"non-admin user blocked from admin route"`
- `auth.permission_required` → `"MCP token tier 'readonly' does not allow Execution:Execute"`, `"RBAC denied Execution:Execute"`
- `auth.scoped_permission_required` → `"MCP token tier 'readonly' does not allow Tag:Write"`, `"RBAC denied Tag:Write"`, `"RBAC denied Tag:Write (read degraded: mgmt_group_store)"`
- `auth.approval_required` → audit detail `"MCP token tier 'supervised' requires approval for Execution:Execute on a non-MCP transport"`, client-facing message `"operation requires approval for this MCP tier on this transport"` — this is the **non-MCP (REST) path** (`auth_routes.cpp`). On the MCP `/mcp/v1/` transport there is no `auth.approval_required` denial: the ticket-then-recall approval flow handles the operation (`mcp_server.cpp`), so the MCP tool call mints `-32006` `ApprovalRequired` and a recall with the approved `approval_id` executes.

### JSON Error Envelope

All authentication and authorization errors use the standard JSON envelope:

```json
{
  "error": {
    "code": 403,
    "message": "service-scoped token does not grant Agent:Execute (requires ITServiceOwner AND an explicit service-scope allow-list entry)"
  },
  "meta": {
    "api_version": "v1"
  }
}
```

HTTP status codes:
- `401 Unauthorized` — No valid authentication provided (missing/invalid token). Also returned when the token store itself is unavailable: authentication fails closed rather than revealing storage state. If valid tokens suddenly return `401`, check `/readyz` for `api_token_store` before rotating credentials.
- `403 Forbidden` — Authentication valid but operation not permitted (scope/tier/role restriction)
- `503 Service Unavailable` — Required backend unavailable: TagStore for scope verification, or the API token store database failed to open at startup (token CRUD routes)

## API Reference Summary

| Method | Endpoint | Auth required | Description |
|---|---|---|---|
| `POST` | `/login` | No | Authenticate with username/password; returns JSON `{"status":"ok"}` + session cookie |
| `POST` | `/logout` | Session | Invalidate current session; returns JSON `{"status":"ok"}` |
| `GET` | `/auth/oidc/start` | No | Begin OIDC PKCE login flow (302 redirect to IdP); sets the browser-binding cookie that `/auth/callback` requires (refusals: `browser_binding_missing` / `_mismatch` / `_unavailable`) |
| `GET` | `/auth/callback` | No | OIDC callback (IdP redirects here; creates session, 302 to `/`) |
| `GET` | `/auth/saml/start` | No | Begin SAML 2.0 SP-initiated login flow (302 redirect to IdP via HTTP-Redirect binding); Linux/macOS only |
| `POST` | `/saml/acs` | No | SAML Assertion Consumer Service — IdP POSTs the response here; validates and creates session; Linux/macOS only |
| `GET` | `/api/v1/me` | Any (session, Bearer, or X-Yuzu-Token) | Current user info and role |
| `POST` | `/api/v1/tokens` | RBAC `ApiToken:Write` | Create a new API token |
| `GET` | `/api/v1/tokens` | RBAC `ApiToken:Read` | List tokens owned by the authenticated user |
| `DELETE` | `/api/v1/tokens/{id}` | RBAC `ApiToken:Delete` | Revoke (soft-delete) an API token |
| `POST` | `/api/v1/tokens/{id}/rotate` | RBAC `ApiToken:Rotate`, self-service | Mint an overlap-pair successor for a token you own (see [Rotating a Token](#rotating-a-token)) |
| `POST` | `/api/v1/tokens/{id}/confirm` | RBAC `ApiToken:Rotate`, self-service | Maker-checker confirmation closing an in-flight rotation |
| `POST` | `/mcp/v1/` | Bearer token with MCP tier | MCP JSON-RPC 2.0 endpoint (22 read-only tools, 3 resources, 4 prompts) |

## Planned Features

| Feature | Phase | Status |
|---|---|---|
| AD/Entra directory sync (LDAP user/group import) | 7.5 | Stub |
