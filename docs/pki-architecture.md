# Yuzu PKI architecture

Yuzu ships a self-managed internal Certificate Authority so a fresh install is
encrypted and mutually authenticated out of the box, with no external PKI
required — while still letting enterprises root Yuzu in their own CA later
(subordinate mode, Milestone 2). This is the routed reference for the PKI
subsystem; the auth-facing detail lives in `docs/auth-architecture.md`
("Default certificates", "Per-agent mTLS").

**Algorithm policy (locked):** ECDSA P-256 leaves, P-384 root. *(→ 2026-12-08, later: the policy for the ADR-0074 design is no P-256 CA key and agent leaves on P-384 pending a handshake-CPU measurement; this line describes what ships today; ADR-0074, "Update (2026-12-08, later): response to the reported elliptic-curve weakness")* *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; ADR-0074, "Update (2026-12-09, after the measurement)")* *(→ 2026-12-09: in that design the server's and the gateway's leaves move to P-384 too, and a customer's root may be P-256; still not what ships today; ADR-0074, "Update (2026-12-09): elliptic-curve follow-ups")* *(→ 2026-12-09, later: the browser-facing HTTPS leaf moves to P-384 too, and a customer's own intermediates may be P-256; still not what ships today; ADR-0074, "Update (2026-12-09, later): the follow-ups confirmed")* TLS 1.3 (supported
end to end once #1293 lands; the floor stays 1.2 per #4722) treats `ecdsa_secp256r1_sha256` /
`ecdsa_secp384r1_sha384` as first-class, and ECDSA certs are smaller than RSA.
(Originally also chosen for a gRPC→QUIC move; that move was withdrawn by ADR-0066.)
The signature digest follows the *issuer* key strength (P-384 → SHA-384, P-256 →
SHA-256). **100% OpenSSL 3.x** — no hand-rolled cryptographic primitives. RSA and
a configurable key algorithm are explicit non-goals for Milestone 1.

## Trust model — one CA, many consumers

A per-install internal CA is generated on first boot (ECDSA P-384 root, 10-year
life; see "Default certificates" below). **Every install generates its own root
— no bundled or shared private keys, ever.** It signs:

| Leaf | Consumer | Key | Validity | Identity |
|---|---|---|---|---|
| `default-https` | Dashboard HTTPS listener | EC P-256 | sized to CA notAfter | SAN: `localhost`, `127.0.0.1`, `::1`, `<hostname>` |
| `default-server` | Agent + management gRPC listeners | EC P-256 | sized to CA notAfter | same DNS/IP SANs, **plus the server-only URI SAN `yuzu://<ca-fingerprint>/server`** (#6016) |
| `default-gateway` | Gateway listener + upstream client (PR5) | EC P-256 | sized to CA notAfter | same |
| per-agent leaf | Agent gRPC **client** cert (mTLS identity) | EC P-256 (agent-generated) | ~1y, auto-renew at 2/3 | `CN=<agent_id>`, URI SAN `yuzu://<ca-fingerprint>/agent/<agent_id>` |

The `default-server` leaf is the only leaf in the system that carries the URI SAN
`yuzu://<ca-fingerprint>/server` (the same colon-stripped, upper-case CA fingerprint the
agent URI uses; one shared helper, `install_id_from_fingerprint`). It is the identity a
peer can use to tell the **server** from a **gateway**, whose CA-signed leaf shares every
other SAN with it. Nothing an agent or gateway can send can obtain it: `sign_agent_csr`
ignores the CSR's subject, SAN and EKU and only ever emits `yuzu://<ca-fingerprint>/agent/<id>`
with clientAuth only, and `--cert-san` accepts DNS/IP values only. Operator-supplied
certificates, `--no-default-certs`, and a server given its own `--cert`/`--key` never carry it.
The gateway management plane admits the server by it (ADR-2004, #6016): see the
`server → gateway mgmt` row of the transport table below and "Authorizing the server by
its identity" in `docs/user-manual/gateway.md`. From release N+1 the
shipped reference gateway configs set `{mgmt_peer_auth_mode, identity}` with no pin; an unset
mode is still `pin`, so an installation with its own config stays on its SPKI pins until the
operator sets the key (the boot logs a WARN that it was defaulted). Bring-your-own certificates,
`--no-default-certs` and a server given its own `--cert`/`--key` carry no identity and must set
`pin` before they take a shipped config. The identity is only as strong as the issuing CA's refusal to mint it for anyone
else: it trusts the issuing CA's issuance policy, so it must not be enabled behind a CA that lets a
requester choose a URI SAN, and an identity over a `cacertfile` that is not demonstrably exactly
one readable certificate (a bundle, or an empty, unreadable or half-written file) needs mode
`identity` with a pin.

An install whose set predates the URI is upgraded **in place on the first boot of a build
that mints it**: only `default-server.pem` is re-issued, under the **same root and the same
key** (so every existing `mgmt_peer_pins` entry stays valid), signed with the on-disk CA
key; the superseded certificate's `ca_store` row is revoked (`superseded`), not purged,
and `default-marker.json` is untouched, so rolling back the **server** is safe (an older build ignores
the extra URI; rolling back the **gateway** is not the same, because a pre-#6016 gateway ignores
`mgmt_peer_denied` and the mode, see "Rolling back" in `docs/user-manual/gateway.md`). "Superseded" is bookkeeping, not a compromise signal: the new certificate
certifies the same key, so the revocation does not (and must not) be read as the key being
withdrawn. To keep that true, the CA store records an operator-typed revocation reason that
collides with a system marker (`superseded`, `unpublished`; compared trimmed and case-insensitively)
qualified as `operator-supplied: <text>`, and from this release on only the bootstrap itself writes the bare markers (a row revoked
earlier, or backfilled from a legacy `ca.db`, could carry an operator-typed bare `superseded`).
The upgrade is audited as `server.default_certs_server_identity_upgraded` (both serials in the
detail; `result=warning` and `superseded_revoked=false` when the old serial's revoke could not be
confirmed, in which case the old row may still be active and should be revoked from the CA page or
`POST /api/v1/ca/revoke`; that case is not retried, because the next boot finds the set intact).
If the old serial was revoked by an operator for a real reason (for example key compromise) in the
moments while the upgrade ran, the upgrade revokes the new certificate with the same reason (the key
is withdrawn). The audit row is then `result=warning` with `superseded_revoked=false` (the old row is
revoked, but not as `superseded`) and `replacement_withdrawn=true`, and the server keeps serving that
file until the set is re-keyed, exactly as if the operator had revoked the live leaf after boot. If
revoking the replacement also failed, the detail carries `replacement_withdraw_failed=true` and the NEW serial is still
active over a withdrawn key: revoke it from the CA page or `POST /api/v1/ca/revoke` and re-key the
set. The error log names the serial.
A failure before the new certificate is published is logged and retried on every boot; it never
blocks startup. The CRL carries no revocation reason code, so on the wire a `superseded` entry
reads like any other revocation; the reason is visible in the CA inventory only.

The URI format is stable: `yuzu://` + the SHA-256 of the root certificate's DER as 64 upper-case hex digits with no colons + `/server`. For an install's CA file it is
`echo "yuzu://$(openssl x509 -in default-ca.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :)/server"`.
Operator-supplied certificates never carry it, and this release does not consume it.

The upgrade is skipped on purpose, with a warning on **every** boot and `yuzu_server_identity_uri_present` at `0`, when: the server key was withdrawn (the current server certificate, or any other certificate over the same key, whatever its purpose, was revoked for a reason other than `superseded` (a same-key sibling: other than `superseded` or `unpublished`); re-certifying it would undo that revocation, so re-key the set instead, which also changes the server key every gateway `mgmt_peer_pins` entry refers to), or when anything stops the new certificate being signed or published (the CA key is not in the cert directory, the cert directory is not writable, the CA inventory is unreachable). An intentionally read-only cert directory therefore keeps the gauge at `0` and the warning harmless; the identity appears the first boot the directory is writable. The gauge describes the file `default-server.pem`, not what each listener serves: it is a readiness signal for the identity only when the agent and management listeners use the default certificates. Replicas that share one database should share one `--ca-dir`: a replica holding a separate copy of the pre-upgrade certificate upgrades it independently (its old serial is already revoked as `superseded`, which does not stop it).

The three server-side leaves otherwise share one SAN set: the base `localhost` / `127.0.0.1` /
`::1` / `<hostname>` plus any operator `--cert-san` extras (`dns:<name>`, `ip:<addr>`,
or a bare value auto-classified by IP-literal shape; repeatable, and a single value
may be comma-separated). `--cert-san` is the supported way to make the built-in certs
valid for a deployment name a client actually dials — e.g. `--cert-san dns:gateway` so
an agent reaching the gateway by that service name passes SNI hostname verification.
Changing `--cert-san` does **not** rotate an existing set (the marker fast path returns
the prior certs). For new SANs to take effect, rename `default-marker.json` in the cert dir aside
(moving it back undoes this) and restart (the leaves are re-minted under the SAME root), or replace the certs. Re-minting issues every default leaf with a **new key, the gateway's `default-gateway` leaf included**: the restarted server auto-pins the new gateway key (`docs/user-manual/server-admin.md`, "Gateway upstream peer authorization"), and a gateway that dialled before the restart keeps presenting its old certificate until it redials, so it is refused (`not_pinned`) until then. The server restart drops the connection and forces that redial, so first check whether the gateway already presents the new certificate (cause class B in that runbook; the circuit state does not decide it), and restart that gateway node, one node at a time, only if denials continue and its agents can take the disconnect, because unless the agents run a build with the #5183 fix (shipped in 0.15.0) released agents stay wedged afterwards. Never clear
the whole cert dir: it also holds the CA key and the secrets KEK (`secrets-kek-*.key`, #5370).
(Implementation: `parse_extra_sans` validates the flag/`YUZU_CERT_SAN` values,
`merge_sans` injects them into every default leaf, `pki::is_valid_ip_literal` does the
IP-shape check.)

Server-side leaves are long-lived because the threat model is "operator forgets to
rotate"; agent leaves are short-lived because they auto-renew over the existing
channel. The agent leaf's `CN` *is* the `agent_id`, so the existing #1118
client-identity binding becomes cryptographic with no new mechanism.

## Components

| Module | Responsibility |
|---|---|
| `server/core/src/x509_ca.{hpp,cpp}` (`yuzu::server::pki`) | Pure-OpenSSL engine: EC keygen, self-sign root, sign leaf from CSR (POP-verified, server-chosen subject/SAN/EKU), build CRL, SHA-256 fingerprint, parse, `verify_chain`. No SQLite / config / store deps — value types + PEM/DER strings only. |
| `server/core/src/key_provider.{hpp,cpp}` | `KeyProvider` interface + `FileKeyProvider` (0600 PEM in a 0700 dir). The HSM/PKCS#11 seam — `key_ref` is an opaque token (the absolute path today). |
| `server/core/src/ca_store.{hpp,cpp}` (Postgres schema `ca_store`, ADR-0053) | Inventory + lifecycle: `ca_root`, `ca_issued`, `ca_crl_versions`. **Metadata only — the root private key is never in the DB**, only its opaque `key_ref`. |
| `server/core/src/default_certs.{hpp,cpp}` | First-boot bootstrap: root + 3 server leaves + `default-marker.json`. Idempotent; regenerate-whole-set on corruption / clock-skew; re-issues only the server leaf in place when it predates the identity URI (#6016). |
| `agents/core/src/agent_csr.{hpp,cpp}` | Agent-side, self-contained OpenSSL (the agent cannot link `x509_ca`): EC P-256 keypair + CSR generation, 0600 key persistence (leaf and chain 0644), renew-at-2/3 inspection (a cert/key mismatch or unreadable key counts as missing and re-enrols). |
| `server/core/src/ca_routes.{hpp,cpp}` | The `/api/v1/ca/*` REST surface (PR4). |

## The `ca_store` Postgres schema (schema + invariants)

Postgres substrate (ADR-0006/0053), schema `ca_store`, migrated at construction via
`PgMigrationRunner`. Root-key custody is unchanged by the Postgres migration — this store never
holds key material, only metadata; see "Key custody + threat model" below. Tables:

- `ca_root(id=1, cert_pem, key_ref, algo, not_before, not_after,
  fingerprint_sha256, mode, created_at, chain_pem)` — a single root row.
  **First-boot establishment is race-safe** (`CaStore::try_insert_root`, `ON CONFLICT (id) DO
  NOTHING RETURNING`) — a shared Postgres substrate makes it possible for two server instances to
  race first-boot root generation, which per-instance SQLite never could; at most one instance's
  root is ever inserted, and every caller reads back whichever root is now canonical.
  `CaStore::set_root` (unconditional REPLACE) is reserved for PR6 subordinate-CA import — an
  explicit, single-writer, operator-triggered re-root of an ALREADY-established root — and test
  seeding; it must never be used for first-boot generation. See ADR-0053.
- `ca_issued(serial_hex PRIMARY KEY, subject, san, purpose, not_after, status,
  revocation_reason, revoked_at, issued_at, issued_by, enrollment_request_id,
  cert_pem, issuer_fingerprint, issuer_key_id)`.
- `ca_crl_versions(version PRIMARY KEY, der BYTEA, this_update, next_update,
  published_at, issuer_fingerprint, issuer_key_id, revoked_count)` — `revoked_count`
  (migration v3, nullable) is how many revoked certs the CRL was built from.
- Trigger `ca_issued_keep_revoked` (migration v4): any `DELETE`, or `UPDATE`, of a
  row whose `status` is `revoked` is rejected, so the revoked set is append-only in
  the database itself. Row triggers do not fire on `TRUNCATE`, so the clean
  re-root below still works. Because it blocks any update of a revoked row, a
  future migration backfilling a `ca_issued` column must skip revoked rows (or
  disable the trigger inside that migration's own transaction), and pruning
  expired revoked rows would need a deliberate change to the trigger.
  **Retention (decided 2026-12-06, not yet built):** a pass clears `cert_pem` on a
  non-revoked row 90 days after its `not_after`, only once a CA-signed daily issuance
  batch lists the row, and keeps the row; a second pass deletes a non-revoked row 13 months
  plus a 30-day margin after its `not_after` (later while a hold for a late-delivered result is live). Neither touches a revoked row, and both follow
  `docs/clock-guarded-retention.md`. ADR-0053's update of 2026-12-06 states them in full,
  with what the kept row must hold for ADR-0074 D5's 13-month window and how the signed
  batches (kept in `ca_issuance_batch` and in D5's export) keep it tamper-evident. The PEM
  pass does not merge before the batch job and the columns D5 needs exist. A batch lists
  only what the job read and verified from each certificate itself, never a row's columns,
  and is signed by a delegated batch signer issued by an issuing intermediate with a
  batch-signing extended key usage; a verifier refuses any other signer, every leaf included.
- One more index, WP01 (migration **v6**): the partial `idx_ca_issued_agent_subject` on
  `(subject, not_after) WHERE purpose = 'agent'`, behind `CaStore::agent_leaf_state`, the
  per-agent identity read every re-registration of an already-enrolled id makes (measured on
  200,000 rows: 0.057 ms with the index, 113.7 ms without). Additive; its plain `CREATE INDEX`
  blocks `ca_issued` writers while it builds, the same accepted exception as v5. In a fresh deployment the table is empty when v6 runs, so nothing blocks; an existing database is outside the Deployment contract (hard cutover).
- Three read-only indexes on `ca_issued` (Postgres migration v5, ADR-0070 D13), additive only:
  `(sort key, serial_hex)` range indexes on `not_after` (active rows), `revoked_at` (revoked rows)
  and `issued_at`, each including the columns its counts read. They back the Yuzu-issued
  certificate counts, which read only the active, recently revoked and recently issued rows
  rather than every certificate ever issued, and the keyset-paged certificate list behind them.
  The counts and the list are read-only `CaStore` queries over `ca_issued`, evaluated against the
  database clock (`now()`), and never write to the CA. The build blocks `ca_issued` writes while
  it runs, and the HTTP listener (health probes included) stays closed until it finishes (see
  `docs/user-manual/upgrading.md`).

Invariants: `key_ref` is opaque (pass to `load_key`, never parse). `revoke()` uses `RETURNING` for
change detection — never `sqlite3_changes()`-style counting (#1033's Postgres analogue: trust
`PQntuples()`/`RETURNING`, not a bare command-status). `serial_hex` is canonical uppercase
`BN_bn2hex` on both the issuance and parse sides, so revocation lookups match exactly.
`CaStore::is_revoked()` — the mTLS-accept security gate — is a plain `bool` that fails CLOSED
(`true`, "treat as revoked") on every degradation mode, including a Postgres lease/query failure,
not only a non-hex serial: degrade → error → treat as revoked / refuse, never silent-pass
(ADR-0053).

## Default certificates (PR2)

A fresh install no longer refuses to start without operator certs — on first boot
`ensure_default_certs()` generates the root + server leaves under the cert
directory (`auth::default_cert_dir()`, override `--ca-dir`) and the server is
encrypted + server-authenticated with zero operator action. It is impossible to
miss: ERROR startup banner, audit `server.default_certs_generated` +
`server.default_certs_in_use` (+ `server.default_certs_server_identity_upgraded` on the one boot that
re-issues the server leaf, #6016), Prometheus `yuzu_server_default_certs_active`,
`/health` `tls.*`, `/readyz` `ca_store`/`ca_root`. Opt out with
`--no-default-certs`. Full detail: `docs/auth-architecture.md` "Default
certificates".

## Per-agent mTLS (PR3)

> **Update (2026-12-06).** The gradual, request-but-do-not-require posture below is replaced, on the gateway and on the direct port, when mutual TLS becomes mandatory (ADR-0074's updates of 2026-12-06; "Catastrophic invariants", update of 2026-12-06, invariants 1 and 6). Until that flip merges, the text below describes the code.

Agents auto-enroll for their own client cert: generate keypair + CSR → server
signs (POP-verified, identity server-set, CSR subject/SAN ignored) → agent
persists (key 0600) + reconnects with mutual TLS. Bootstrap is on one port
(request-but-don't-require client certs + app-layer enforcement). Enforcement is
**gradual** — a provisioned agent must present its leaf, a not-yet-provisioned /
legacy agent falls back to session + #826 peer-IP binding (non-breaking rollout).
A certificate-less re-registration of an id that holds a live leaf is refused (see "Re-registration proof (WP01)" below). Revocation is enforced at `Register` re-auth, `Subscribe`, `Heartbeat`, and
`DownloadUpdate`, issuer-scoped via `is_yuzu_issued` (`verify_chain` against our
CA, so a foreign cert in a multi-CA bundle is never trusted as an agent). Full
detail incl. custody + the deferred `--require-agent-identity`:
`docs/auth-architecture.md` "Per-agent mTLS".

### Re-registration proof (WP01)

`Register` and `ProxyRegister` used to re-admit any already-`approved` `agent_id` on the caller's say-so:
the id is an identifier (shown to every operator role, present in audit rows and `agent.registered`
webhook payloads), not a secret, so a certificate-less caller could replace the real agent's live
session and be issued a CA-signed leaf in its name. Both paths now run ONE decision,
`server/core/src/agent_reregistration_gate.hpp` (applied by `agent_reregistration_apply.hpp`), before
`registry_.register_agent`:

| Evidence at re-registration of an `approved` id | Outcome |
|---|---|
| no live and no revoked leaf in `ca_issued` for the id (first enrolment completing, **expired** leaf, operator-CA agent) | unchanged, admitted |
| the current leaf (direct: the mTLS peer certificate; gateway: the certificate the gateway **witnessed**) | admitted |
| a fresh **single-use** enrollment token | admitted; audited `agent.reenrolled_with_token`; the agent's OLDER live leaves are revoked (reason `reenrolled`; one transaction under a per-agent advisory lock; only leaves OLDER than the new one by `(issued_at, serial_hex)`, never a newer one; the new leaf must itself be active) once the new one is issued; the CRL is published by the leader's freshness tick, never on the handler thread |
| a multi-use (fleet) token | refused INSIDE the token-consume transaction (`require_single_use`): a shared token is not proof of an existing identity, and its `use_count` is not incremented |
| a revoked, unexpired identity with nothing live, or a live leaf beside an operator-revoked one (decided BEFORE any token is spent: `sign_agent_csr`'s HIGH-2 guard would refuse the issuance) | refused, token or not (an operator-revoked leaf is irreversible for that agent id for its life: there is no un-revoke; recover by enrolling under a new agent id); only the current leaf passes |
| a CSR signed with the private key of a live leaf of the id (the answer that carried the leaf never reached the agent) | **not admitted**: the answer is the recorded certificate and NO session id, before any session state is touched (`answer_with_recorded_leaf`; the gateway relays it and stores nothing). The agent registers again with the certificate. A CSR carries no nonce, so this evidence must never admit: a replayed CSR gains only a public certificate. Same in `audit` and `enforce`; asked only when the caller shows no valid leaf, no operator-revoked leaf exists and the listener can witness certificates; audited `agent.reregistration_certificate_resent` (bounded); a failed lookup is `lookup_failed` |
| a live leaf and none of the above | refused with gRPC `UNAUTHENTICATED` (uniform message); never `accepted=false`, which the agent treats as permanent |

> **Update (2026-12-06).** From ADR-0074's slice S6, an enrolled id with no live leaf is refused unless it brings a proof, and that refusal keys on the enrollment record (today the `pending_agents` row; S6 may move it to a durable enrolled-id record), not on leaf state ("Catastrophic invariants", update of 2026-12-06, invariant 4). Until S6 merges, the paragraph below describes the code (governance review of 2026-12-06, to be confirmed at the wave 0 sign-off).

The gate keys on the **leaf state, not on the `pending_agents` row**: an id whose enrollment row was deleted but which still holds a live leaf runs the same decision (otherwise auto-approve or a token would issue a second live leaf without proof). Agent ids are byte-exact in the enrollment lookup, the `ca_store` read and the certificate CN match: a case, whitespace or unicode variant is a different id with no row and is never admitted as the victim (pinned by a test). Only a **live** leaf (active, unexpired by the database clock) triggers the gate (owner decision D2), so
an agent whose leaf expired is outside the gate: under `enforce` it is admitted with no token and no certificate (it is an `approved` id with no live leaf, outcome `no_leaf_on_record`) and is issued a new leaf if its Register carries a CSR. The read is `CaStore::agent_leaf_state`
(one indexed query, `idx_ca_issued_agent_subject`, schema v6, `purpose='agent'` only so a code-signing leaf
whose CN equals an agent id never counts); a read failure is `UNAVAILABLE` and never "no leaf".

> **Update (2026-12-06).** The witness-only posture and the `off`/`audit` modes below lose their premise when the gateway authorizes `:50051` by mutual TLS ("Catastrophic invariants", update of 2026-12-06, invariants 1 and 5). Until that flip merges, the text below describes the code.

**Gateway witness.** The gateway's agent listener (`:50051`) still has no `auth_fun` and still serves
certless peers. With `witness_client_cert => true` (`verify_peer`, `fail_if_no_peer_cert => false`; set in
`sys.config.prod` and the reference configs) it asks for a client certificate and does **not** abort the
handshake on one it cannot chain, so a stale or foreign leaf cannot lock an agent out; the TLS
CertificateVerify still proves the agent holds the leaf's key (verified empirically: a client presenting an agent leaf signed with a different key is refused with a `bad_certificate` alert in `wait_cert_verify`, `yuzu_grpc_client_tls_tests`). `yuzu_gw_agent_service:register_checked`
then sets `RegisterRequest.gateway_attested_peer_cert_pem` and `gateway_attests_peer_cert` **unconditionally** (the latter is whether the LISTENER can witness, `yuzu_grpc:witnessing/1`: false for plaintext and TLS without `witness_client_cert`, so the server reports `unattested_gateway`, not `no_proof`)
(the `gateway_observed_peer` pattern: whatever the agent sent is discarded; the direct `Register` ignores
both fields). The **server** is the verifier (`attested_leaf_proves_identity`): chains to our CA, inside
its validity window, an agent leaf (`.../agent/<id>` URI SAN), CN equal to the claimed id, not revoked.
Trust is the same as `gateway_observed_peer`: a compromised, pin-authorized gateway can assert any
certificate (the R-6 residual below is unchanged); this closes the unauthenticated-caller hole, not a
malicious gateway.

**Modes.** `--agent-reregistration-proof off|audit|enforce` (`YUZU_AGENT_REREGISTRATION_PROOF`). `audit`
is the default: it decides and counts (`yuzu_register_reregistration_total`) and admits as before, so
it does NOT close the takeover. `enforce` refuses. In `enforce` a gateway-relayed re-registration from a
gateway that does not witness (`gateway_attests_peer_cert` false: a plaintext listener, or TLS without
`witness_client_cert`) has no proof available and is refused (`outcome="unattested_gateway"`), so
`witness_client_cert` must be set on every gateway's agent listener before `enforce` is enabled.

**Token-holder residual (owner ruling, 2026-11-17; the agent-bound token design is a tracked follow-up).** Under `enforce`, any holder of an UNSPENT single-use enrollment token can re-enrol ANY live-leaf agent id: the server issues the holder a leaf for that id and revokes the victim's older leaf, after which the real agent is refused until it too holds proof. This is the accepted token-custody trust (D5), not a defect of the gate; it is bounded by token custody and expiry. **Recovery for the victim is NOT a fresh token alone:** the victim still holds a certificate file it believes valid, so, while that file is inside its first two thirds of life, it sends no CSR (the agent sends one only when it provisions its own certificate and that certificate is missing, unreadable, not matching its key, expired or past two thirds of its life; an operator-supplied client certificate or certificate store sends none). On the direct path it is refused at the mTLS gate before any token is read; on the gateway path the token is CONSUMED, no leaf is issued, the call answers `accepted=true` and the agent loops (`yuzu_register_reenrol_token_no_leaf_total{reason="no_csr"}`, alert `YuzuAgentReenrolTokenNoLeaf`). The recovery on BOTH paths is: remove the agent's `cert_dir`, restart it, and give it a fresh single-use token (`max_uses` 1); it then sends a CSR, re-enrols and supersedes the impostor's leaf. Refusing before consuming and agent-forced CSRs are #8252 and #8253. Every re-enrolment leaves `agent.reenrolled_with_token` and `ca.cert.revoked reason=reenrolled` audit rows.

**Unattested gateways under `enforce` (owner ruling, 2026-11-17).** `enforce` REFUSES a re-registration relayed by a gateway that cannot witness (`outcome="unattested_gateway"`): fail closed. `witness_client_cert` must be set on every gateway's agent listener BEFORE `enforce` is enabled (the gateway reads its configuration at boot, so a changed listener is in effect only on a gateway process started afterwards); in `audit` mode `yuzu_register_reregistration_total{outcome="unattested_gateway"}` and the `YuzuAgentReregistrationUnattestedGateway` alert show exactly which paths would be locked out.

**Residual under `enforce`:** the token-holder residual above (#8171); treat unspent re-enrolment tokens as secrets.

**Operator-revoked leaf (R12).** An operator-revoked leaf is irreversible for its agent id for the leaf's life (about 365 days): the revoked set is append-only and there is no un-revoke. If the revoked leaf is an OLD leaf of an id that also holds a newer live leaf, the id still counts as revoked: the agent cannot renew and cannot re-enrol with a token (`revoked_identity`) until the revoked leaf expires. Recovery is a NEW agent id; an audited clear-and-reissue route is #8255 (review by 2027-03-01).

**Supersede is best effort (D4, #8254).** After a token re-enrolment issues the new leaf the older live leaves are revoked in ONE statement under a per-agent advisory lock, never on the CRL path. A failure writes `ca.cert.supersede_failed`, a THROW writes only a log line and `yuzu_server_ca_supersede_failed_total` (alert `YuzuAgentLeafSupersedeFailed`; the manual revoke is in the alert runbook). Known residuals: a crash between issuance and the revoke leaves the older, possibly stolen leaf valid until it expires (no durable "supersede owed" marker); two leaves with the SAME `issued_at` order by serial, so a tie where the caller's serial is the lower one leaves both live; and there is no lock around issuance. Review by 2027-03-01.

**SOC 2 addendum (CC6.1 / CC6.3 / CC7.2).** CC6.1/CC6.3: in `enforce`, possession of the agent's current leaf (or a single-use token an operator issued) is required to re-register an enrolled id; in `audit` and `off` it is NOT, so the control is not in force. CC7.2: refusals (`agent.reregistration_refused`) and audit-mode admissions of an unproven re-registration (`agent.reregistration_unproven`) are written as audit rows, but rows are BOUNDED and can be dropped under load or attack (absence of a row is not proof; the authoritative count is `yuzu_register_reregistration_total`; dropped rows are counted in `yuzu_register_reregistration_audit_dropped_total` (rows, not ids), and, for `agent.reregistration_unproven` ONLY, their ids are named in chunked aggregate rows only when the flush that writes them succeeds: a process kill loses the open window and the unflushed chunks, ids are cut to 24 characters, and ids over the 20000 per window cap, or in a chunk dropped or never built, are unnamed and counted by id in `yuzu_register_reregistration_audit_ids_truncated_total`; an `agent.reregistration_refused` row that loses its older per-key budget (10 rows per outcome and id, 64 distinct keys, then one overflow allowance per outcome, per 10 s window) is counted only by action in `yuzu_register_reregistration_audit_dropped_total{action="agent.reregistration_refused"}` (alert `YuzuAgentReregistrationRefusalAuditDropped`) and its id is never named anywhere; the shipped alerts are sample rules that nothing this repo ships loads or routes, so they are not a live control until an operator wires them), token re-enrolments leave `agent.reenrolled_with_token`, and a superseded leaf leaves `ca.cert.revoked` with `reason=reenrolled`. The batch token mint route and `--generate-tokens` default `max_uses` to 1; the single-token form route defaults to 100.

**A superseded leaf and the CRL file.** The server's mTLS gate reads `ca_store`, so a superseded leaf is refused immediately. The CRL **file** is published by the leader's freshness tick (15 s, +1/5 min backoff, unbounded while no replica holds leadership), so a relying party that only reads the CRL sees the revocation later.

**Not covered, by design (owner decision D7):** `--no-tls`; plain TLS without a client CA (no client identity
is required, so the direct gate is inert); agents carrying operator-CA certificates (no `ca_issued` agent
leaf for the id, so nothing to prove against); an agent whose leaf has expired. An agent that lost its key
while its leaf is still live recovers with a fresh single-use token from an operator.

## CA REST surface (PR4)

`server/core/src/ca_routes.{hpp,cpp}`, registered in `server.cpp` alongside the
other route modules. The crypto (CRL build, CA-key access) is injected as a
callback so `ca_routes` links no `x509_ca`/`key_provider`.

| Route | Auth | Purpose |
|---|---|---|
| `GET /api/v1/ca/root` | **public** | CA root certificate (PEM). Public by definition — clients/browsers need it to trust the install. |
| `GET /api/v1/ca/crl` | **public** | Current CRL (DER, `application/pkix-crl`). Served from the latest *published* CRL (cheap + DoS-safe — not rebuilt/signed per request); built on first access. |
| `GET /api/v1/ca/issued` | `Security:Read` | Issued-cert inventory (JSON: serial, subject, SAN, purpose, status, expiry, issued_by; `meta` also carries `crl_version`, `crl_published_at`, `crl_next_update`, `crl_revoked_count`, `crl_stale`, mirrored at the top level of MCP `list_issued_certs`). `limit`/`offset` query params. Fleet-wide per-agent data, so a management-group-**confined** caller is refused `403` (no permission named) and the call is audited `crypto.ca.certificates.view` (`denied` / `success` / `failure`); a caller with no `Inventory:Read` grant at all is refused too (`withheld=refused`), and a read failure inside the access check is a retryable `503 access check unavailable`, never the list. With any of `kind`/`days`/`week`/`bucket`/`as_of`/`cursor` it is the filtered list behind one `/crypto` count. See [crypto.md](user-manual/crypto.md#access). |
| `GET /settings/pki` (page) with fragments `GET /fragments/settings/ca?view=pki` and `GET /fragments/settings/kek` | admin (page); `Security:Read` (fragments) | **Settings → Certificates and secrets**: CA, revocation (with a *Current* / *Out of date* / *Expired list* / *Not confirmed current* status) and issued-certificate panels, plus a read-only key-encryption-key status panel. Read-only views over the routes above (the issued-certificate list in the CA panel is withheld from a confined caller and from one holding no `Inventory:Read` grant, with a note in its place; the CA details, downloads and import form are still shown); the KEK fragment is the dashboard view of `GET /api/v1/secrets/kek/status` (MCP `get_kek_status`). Revoke and import keep their existing wrappers. |
| `POST /api/v1/ca/revoke` | `Security:Delete` | Revoke a serial (`{"serial_hex","reason"}`), then republish the CRL. |

**MCP parity (A1).** The inventory + revoke operations are also exposed as MCP
tools — `list_issued_certs` (`Security:Read`) and `revoke_certificate`
(`Security:Delete`) — so an agentic worker reaches the same surface as the
dashboard/REST (agentic-first principle A1). They are governed by the standard
MCP tier ladder: `list_issued_certs` (a `Read`) runs on every tier including
`readonly`; `revoke_certificate` (a destructive `Delete`) is allowed only on `supervised`,
where it is approval-gated exactly like every other destructive MCP op (so an
autonomous worker cannot revoke without the approval workflow — the same
platform-wide approval-gated-execution boundary, not a CA-specific carve-out).
`list_issued_certs` applies the same confinement check as the route (both forms): a confined
caller, or one with no `Inventory:Read` grant, gets permission-denied (-32003), an unavailable
check (including a read failure inside it) is a retryable internal error, and
each call writes `crypto.ca.certificates.view` plus `mcp.list_issued_certs`.

Audit actions: `ca.cert.issued` (PR3, at enrollment), `ca.cert.revoked`,
`ca.crl.published`, plus `ca.cert.reissue_blocked` (PR3 H-2 revoked-identity
re-provision guard). A revoke of a nonexistent/already-revoked serial audits
`ca.cert.revoked` `result=denied` (reject-without-state-change, idempotent
retry-safe — matches the destructive-sibling convention); `result=failure` is
reserved for an authorized-but-errored op (e.g. a `ca.crl.published` build/record
failure). Metrics: `yuzu_server_ca_cert_issued_total{purpose}`,
`yuzu_grpc_revoked_cert_total{rpc}`, `yuzu_server_ca_crl_publish_failures_total`,
`yuzu_server_ca_reissue_blocked_total`,
`yuzu_server_ca_revocation_sweep_read_failures_total` (ADR-0053 UP-1: the ~15s
revocation-sweep tick's `list_revoked_serials()` read failed, so that tick's sweep
was skipped entirely rather than treating every live agent as revoked — a sustained
Postgres outage shows here, not as a burst of `session.cert_revoked` audit rows).
Errors use the A4 envelope
(`docs/agentic-first-principle.md`). Revocation takes effect server-side
**immediately** (the mTLS accept gate reads `ca_store`, not the CRL); the CRL
republish propagates it to external consumers. A republish failure is honest:
`publish_crl()` returns failure (not the previously-built DER) when the CRL
cannot be persisted, so the response reports `crl_republished:false`, the
`ca.crl.published` `result=failure` audit fires, and the failure counter
increments — the revocation itself is NOT undone (already enforced server-side).

**CRL numbering across replicas (HA WS-6 slice 6.1).** Every CRL publish — the
boot-time pre-publish, an operator revoke (REST or MCP), a subordinate-CA import
(REST, MCP or dashboard), and the leader-gated freshness re-publish — goes through
`CaStore::publish_next_crl`, the single CRL publisher. It runs as one Postgres
transaction under `LOCK TABLE ca_store.ca_crl_versions IN SHARE ROW EXCLUSIVE MODE`,
re-checks that `ca_root` is still the root the caller loaded (a subordinate import
in between makes it retry once with the new root), and reads the revoked set only
after the lock is held. Server replicas sharing one database therefore publish
strictly increasing crlNumbers with no duplicates or gaps, and each CRL includes
every revocation the previous one did. The lock does not block `GET /api/v1/ca/crl`.

- **Failure.** A publish that waits more than 5 s for the lock (a transaction-scoped
  `lock_timeout`, so it holds even when the DSN's `options=` names its own
  `lock_timeout`) fails and consumes no number. A publisher frozen mid-transaction loses its
  session after 30 s idle (`idle_in_transaction_session_timeout`), releasing the
  lock for everyone else. Within one server process, concurrent publishes take a
  local lock first, so at most one pool connection waits on the table lock; any
  other publish (operator, import or startup) that cannot get the local lock
  within 7.5 s fails, and the background freshness pass skips instead of waiting. Every failed publish increments `yuzu_server_ca_crl_publish_failures_total` (a background skip is not a failure and does not) and
  the finer-grained, reason-labelled `yuzu_server_ca_crl_publish_failure_reason_total{reason}`
  sibling (#4830 — a bounded, closed cause set: `key_load`, `root_read_failed`,
  `no_connection`, `lock_timeout`, `number_read_failed`, `degraded_revoked_read`,
  `build_failed`, `insert_or_commit_failed`, `root_changed_twice`, `busy`,
  `exception` — see `docs/user-manual/metrics.md`). **Every CRL publish now writes
  a `ca.crl.published` audit row, success or failure (#4829)** — the two
  operator-triggered paths (revoke, import-chain, each on REST/MCP/dashboard as
  applicable) carry the caller's own request context and a `reason=` token
  (`revoke` or `import_chain`); the three paths with no live request — startup,
  the freshness re-publish, and the count-compare self-heal — are audited by
  `CrlPublisher` itself under a `principal=system` row with `reason=startup`,
  `reason=freshness`, or `reason=self_heal` respectively, so a self-heal that
  resolves an earlier revoke-triggered failure row leaves its own
  `result=success reason=self_heal` row as the resolution. A failure of the
  freshness pass's own unpublished-revocation *check* is not a publish failure:
  it is logged (warn, at most once a minute), not counted against either publish
  counter, and instead increments the separate
  `yuzu_server_ca_unpublished_revocation_check_failures_total` (#4830) — a
  sustained non-zero rate means self-heal is effectively disabled. Repeated
  subordinate-CA imports can make publishes fail with "CA root changed" (logged
  distinctly; admin-only) until the imports stop.
- **Self-heal.** Each CRL row records how many revoked certs it was built from
  (`revoked_count`, migration v3). The leader's freshness pass republishes, on its
  next 15 s tick (or up to 5 minutes later after a failed attempt), whenever that
  count differs from the current revoked count — so a revocation whose own publish
  failed reaches the served CRL without a second revoke (which would return
  "already revoked"). The check compares counts, never timestamps written by
  different replicas' clocks. It relies on the revoked set being append-only,
  which the database enforces (trigger `ca_issued_keep_revoked`, migration v4) —
  so even an older binary's unconditional default-cert purge during a rolling
  upgrade cannot delete a revoked row; that purge statement fails instead and the
  older binary logs "failed to purge prior default-cert inventory rows" and
  continues with a few stale non-revoked rows.
- **Boot.** Replicas booting together each publish once, leaving up to N
  consecutive CRL versions for N replicas — harmless.
- **What the lock does not cover.** Restoring the database to an earlier point in
  time, losing an asynchronously replicated commit in a failover, or the
  `default_certs` runbook clearing `ca_crl_versions`, all restart numbering from
  the surviving `MAX(version)+1`, which can reuse a crlNumber that was already
  served. Separately, **never delete a revoked `ca_issued` row by hand** (the
  database refuses it; disabling the trigger to force it un-revokes that
  certificate — `is_revoked()` no longer sees it, it drops out of every later CRL —
  and defeats the self-heal count). It does not affect numbering. During a rolling upgrade, a publish from an older binary does not take
  the lock. Until slice 6.3, the freshness pass runs only on the elected leader, so
  a leader whose CA directory lacks the CA key cannot keep the CRL fresh.
  `scripts/ha/ha-crl-publish-failover.sh` (WS-9, #4832) exercises the deterministic-lost-ack and
  connection-reset cases live against a real Patroni cluster — but its deterministic-lost-ack case
  catches the REVOCATION's own commit ack, not `publish_next_crl`'s CRL-publish transaction itself
  (see the script's own CORRECTNESS NOTE); a recipe targeting the publish transaction specifically is
  a disclosed follow-up (#5032). Its async-durability case confirms the `YUZU_PG_DURABILITY=async` toggle is
  real and reachable but does not live-exercise the asynchronously-replicated-commit-loss residual
  described above — that residual is asserted by this paragraph, not by a live repro. The
  connection-reset case's own final self-heal-coverage assertion timed out once at 60s (after three
  real script bugs preceding it were fixed) and has not yet been root-caused — a disclosed follow-up,
  #5031, tracked alongside #5032 in `docs/ha-delivery-matrix.md`'s WS-6 row.

**curl examples:**

```bash
# Issued-cert inventory (admin token):
curl -s -H "X-Yuzu-Token: $TOKEN" https://localhost:8443/api/v1/ca/issued | jq

# Revoke a compromised agent's cert (republishes the CRL):
curl -s -X POST -H "X-Yuzu-Token: $TOKEN" -H 'Content-Type: application/json' \
     -d '{"serial_hex":"AB12CD…","reason":"key compromise"}' \
     https://localhost:8443/api/v1/ca/revoke | jq
```

`POST /api/v1/ca/issue` — a **general** operator-chosen-CN, operator-chosen-EKU
signing route — is **deferred**: an operator-issued client leaf whose CN collides
with an `agent_id` could impersonate that agent at the #1118 identity gate, so a
general route needs a dedicated non-agent namespace + EKU policy before it can
ship. Tracked follow-up. Code-signing issuance specifically now ships as its own
narrowly-scoped route — see below.

### Code-signing certificate issuance (gap-matrix #10)

`POST /api/v1/ca/issue-code-signing` (`Security:Write`; MCP twin
`issue_code_signing_cert`, same tier + approval posture as every other
`Security:Write` MCP tool) issues a **code-signing-only** leaf from an
operator-submitted CSR, so operators can sign `agents/plugins/*.so` (see
`docs/user-manual/agent-plugins.md` "Plugin Signing") against the same
server-managed CA used for mTLS instead of hand-rolling one.

**CSR custody, not key minting.** The operator generates their own private key
and CSR locally (`openssl req -new -key signer.key -out signer.csr`) and submits
only the CSR (`{"csr_pem","label","validity_days"?}`); the server signs it and
returns `{"certificate_pem","chain_pem","serial_hex","not_after","purpose":
"code-signing"}` — it never sees, stores, or emits the private key. A
server-side key-minting CLI was deliberately **not** built: minting the key
server-side would mean the server holds (even transiently) a secret whose
compromise lets an attacker sign arbitrary plugins, which is exactly the custody
boundary this feature exists to avoid crossing.

**Why this is safe to expose when the general `/ca/issue` route is not.** The
general route stays deferred because an operator-chosen CN + operator-chosen EKU
could collide with an `agent_id` and impersonate that agent at the #1118
identity gate. This route sidesteps that risk for one narrow, non-agent-
impersonating case only, by construction rather than by policy:

- **Usage is hard-pinned** to `pki::LeafUsage{.code_signing=true}` — never
  `clientAuth`/`serverAuth`. A codeSigning-only EKU is rejected by the mTLS
  `SSL_CLIENT` purpose check, so a leaf issued here can never reach the #1118
  agent-identity gate regardless of what its CN is.
- **The subject CN is `label`**, a caller-supplied value validated against
  `^[A-Za-z0-9._-]{1,64}$` (`ca_routes.hpp::is_valid_code_signing_label`,
  shared byte-for-byte between the REST validation and `server.cpp`'s
  defense-in-depth re-check at the point the value is actually placed in the
  certificate) — **never** an agent-style `yuzu://…/agent/…` URI SAN; this
  leaf's SAN is left empty entirely.
- The response carries `purpose:"code-signing"` so a caller (or an auditor
  reading `ca.cert.issued`) can distinguish this leaf class from an agent
  enrollment leaf without inspecting the certificate.

The CSR's subject key must meet a strength floor
(`pki::subject_key_meets_code_signing_floor`): RSA 2048-16384 bits or EC
P-256/P-384/P-521 ONLY — Ed25519 and Ed448 are rejected, because `openssl cms
-sign` (the documented signing tool) cannot use them ("no default digest"),
so issuing one would hand the operator a leaf the shipped tooling cannot sign
with.

Validity defaults to 365 days, operator-selectable up to a hard 730-day
ceiling (`server.cpp::issue_code_signing_leaf`'s
`kDefaultCodeSigningValidityDays`/`kMaxCodeSigningValidityDays`) — a request
outside `[1, 730]` is refused outright rather than silently clamped. The leaf's
`not_after` is further clamped so it can never outlive the issuing CA (mirrors
`sign_agent_csr`'s `ca_not_after` clamp). Same key-custody discipline as
`sign_agent_csr` reusing the same signing seam: the CA private key is loaded
transiently via `FileKeyProvider` and zeroed on every exit path, including
exception unwind. Every issuance is recorded in `ca_store` (`purpose=
"code-signing"`) so it shows up in `GET /api/v1/ca/issued` and can be revoked
via the existing `POST /api/v1/ca/revoke`, and audits `ca.cert.issued` with
`target_type=CodeSigningCertificate` — DISTINCT from an agent-issuance event's
`target_type=AgentCertificate`, with `purpose` as a second, redundant
discriminator in the detail string. `POST /api/v1/ca/revoke` derives the same
`target_type` from the cert's own recorded `purpose` before emitting
`ca.cert.revoked`, so a code-signing revocation is never durably mis-audited
as `AgentCertificate` either — both the issue AND the revoke events are
distinguishable by `target_type` alone, without inspecting `purpose` at all.

**Revocation and expiry — read this before relying on it operationally.**
Revoking a code-signing leaf through `POST /api/v1/ca/revoke` records the
revocation in `ca_store` and republishes the CRL, same as revoking an agent
cert — but the **agent-side plugin-load verifier does not consult the CRL**
(`agents/core/src/detached_signature.cpp`; see `docs/user-manual/agent-plugins.md`
"Not yet supported"). Revoking a signer here does **not** stop it being usable
for *new* signatures: signing is an offline operation performed by the
operator with their own private key, and the server is never in the signing
path — a revoked signer can still be used to `openssl cms -sign` a new plugin
tomorrow. Revocation is recorded in the issued-cert inventory and reaches the
CRL, but the agent's plugin-load verifier does not consult it, so it does
**not** yet cause an agent to reject plugins already signed with that leaf at
the next restart — the same limitation a hand-rolled external signing CA has
today. Closing this is a tracked follow-up (`#4234`). Separately, signer **expiry**
already matters operationally: `CMS_verify` checks the signer leaf's validity
window at verify time, so once a code-signing leaf's `not_after` passes, plugins
it signed stop *loading* at the agent's next restart — track `not_after` from
the issuance response and re-sign before it lapses.

## Gateway TLS (PR5)

The Erlang gateway (`gateway/`) is an optional scale-out fan-out plane that sits
between agents and the server. It has two TLS roles, handled by two different
pieces of code:

> **Not covered by this PKI: gateway-to-gateway Erlang distribution.** The
> inter-node channel of a multi-node gateway cluster is plain TCP authenticated
> only by a shared cookie at connect time. It does not use the install CA or any
> certificate, and it provides no encryption or per-message integrity. The
> cluster network must be trusted and firewalled (see
> [Distribution Cookie](user-manual/gateway.md#distribution-cookie-required-in-production)).

- **Its two listeners** (agent `:50051`, management `:50063`) are served by the
  gateway's own gRPC layer over Cowboy/Ranch (`yuzu_grpc_listener`; ADR-0066
  amendment). TLS is the `tls` map of a `{yuzu_gw, grpc_listeners}` entry. A
  `tls` map requires `certfile`, `keyfile` **and** `cacertfile` (an incomplete
  map refuses to start; omit the map for plaintext). Without further keys the
  listener is **mutual** TLS (`verify => verify_peer`,
  `fail_if_no_peer_cert => true`); `verify => verify_none` gives one-way
  (server-authenticated) TLS, and `verify => verify_peer,
  fail_if_no_peer_cert => false` is the request-but-don't-require mode. TLS 1.2
  only, ALPN `h2`. The cipher suites follow the certificate's key type unless `ciphers`
  is set: ECDHE-ECDSA AEAD suites for an EC key (the generated certificates), ECDHE-RSA
  AES-GCM suites for an RSA key. FIPS mode is not claimed.
  `ktls => true` (agent listener only, off by default) moves the termination into
  OpenSSL plus Linux kernel TLS (`yuzu_gw_ktls`, a NIF); it changes no trust
  decision. It accepts only the agent listener's two postures, one-way and
  witnessing (`witness_client_cert`: the NIF requests a certificate, never requires
  or judges it, and still checks key possession, as on the `ssl` path), refuses a
  mutual-TLS map and the management listener at boot, and never falls back to
  `ssl`. It never carries an `auth_fun`, so the never-an-auth_fun-on-`:50051` rule
  is unaffected. It does change the cryptographic module: the handshake runs in
  the host's (in the image, the image's) OpenSSL with the default provider, and
  record encryption in the Linux kernel crypto API; FIPS mode is claimed for
  neither. It sends only the chain in `certfile`, so a leaf issued by an
  intermediate needs a full-chain `certfile`. Experimental, image-only. Details:
  `docs/user-manual/gateway.md`, "Kernel TLS on the agent listener".
- **Its upstream channel** to the C++ server is a channel of the gateway's own
  gRPC client (`yuzu_grpc_client` over gun, `{yuzu_gw, [{upstream_client, ...}]}`;
  until 2026-10-11 a grpcbox client channel under `{grpcbox, [{client, ...}]}`),
  which does TLS via `{https, Host, Port, SslOpts}`: gun advertises ALPN `h2`,
  sets the SNI to the dialled host and installs a hostname check, and
  hands `SslOpts` to the `ssl` application unchanged, so the channel honours
  `cacertfile`/`certfile`/`keyfile`/`verify`.
  **`{verify, verify_peer}` plus a `cacertfile` / `cacerts` of the endpoint's own
  are mandatory** — an ssl client does not verify the server otherwise, and gun
  injects the operating system's CA store when no CA is given, so `verify_peer`
  alone would trust any publicly trusted certificate for the name. The gateway
  refuses to boot if ANY `https` endpoint lacks either (unless
  `YUZU_GW_ALLOW_UNVERIFIED_UPSTREAM=1`), and if one channel lists both `http`
  and `https` endpoints (`mixed_upstream_endpoints`; calls are spread over every
  live connection of a channel). The server cert SAN must cover the dialled host.
  The boot log says `mutual-TLS` only when every endpoint also carries
  `certfile` + `keyfile`; otherwise `server-authenticated TLS (no client
  certificate)`. The gateway does not require the client certificate: the server
  does, with the SPKI pin.

**Kernel TLS invariants.** Binding for every change to the gateway's kernel TLS listener (`ktls => true`). OpenSSL runs the handshake in a NIF, the kernel does the records. CATASTROPHIC-IF-VIOLATED: (1) the witnessing posture is unchanged: the NIF requests a client certificate, never requires or judges its chain, still checks CertificateVerify, and the leaf reaches `yuzu_grpc:peer_cert/1` exactly as on the `ssl` path; (2) agent listener only, one-way or witnessing only: a mutual-TLS map, a management listener and an `auth_fun` are refused at boot, so the never-an-auth_fun-on-`:50051` rule (PKI row) is unaffected; (3) no session resumption, no tickets, no renegotiation, TLS 1.2 only today; (4) every unmet requirement refuses the listener, never an `ssl` fallback; (5) the last handshake flight is in the kernel (`yuzu_gw_ktls:flushed/1`) before TLS_TX is installed, and `delay_send` is refused; (6) the NIF parses unauthenticated peer bytes: it stays under the continuous fuzz job (`gateway-ktls-fuzz.yml`).

A leftover `{grpcbox, [{servers, ...}]}` or `{grpcbox, [{client, ...}]}` block refuses boot
(`yuzu_gw_app:check_legacy_grpcbox_servers/0`, `check_legacy_grpcbox_client/0`; the gateway
contains no grpcbox, so nothing would read either, and a `client` block left under that name
would be invisible to the VM), and a listener entry may carry only the
keys the layer reads: a legacy key such as `transport_opts` or `ssl`, or a misspelled one,
refuses boot by name, so a half-converted entry cannot leave certificates configured while
the listener runs plaintext. A listener without a `tls` map is plaintext by choice. Both
checks run before anything is bound, so a refused config opens no listener.

### M1 posture — upstream mutual TLS

| Hop | M1 TLS | Why |
|---|---|---|
| gateway → server upstream (`GatewayUpstream`, :50055) | **mutual TLS + SPKI peer pin on the server** | Both peers hold CA-issued certs (the gateway uses the `default-gateway` leaf, which has `serverAuth`+`clientAuth`). No bootstrap problem. The server authorizes the caller as a gateway before any request is processed: the leaf's public key (SPKI SHA-256) must be in the pin set and the leaf must carry `serverAuth` (a bring-your-own gateway leaf needs both `serverAuth` and `clientAuth`), and must be inside its validity window at the time of the call. Pins are fixed at server boot and withdrawn by removing the pin and restarting; there is no reload and no CRL or CA-store revocation read on this path. The pin is derived automatically only when the gRPC listener runs on the server's generated default certificates (it pins `default-gateway.pem`); with operator-supplied certificates the server refuses to start until a pin (`--gateway-peer-pin`, `--gateway-peer-pin-file`) is given. A plaintext (`--no-tls`) deployment can start only with the explicit `--insecure-gateway-peer` acknowledgement, which disables the check on every port the service is reachable on. See `docs/user-manual/server-admin.md`. |
| agent → gateway (:50051) | **one-way TLS (PR5c; live in the reference gateway compose, #1314)** | The agent listener's `tls` map sets `verify => verify_peer`, `fail_if_no_peer_cert => false` and `witness_client_cert => true` (WP01): **server-authenticated** TLS — encrypted + gateway-authenticated, **no client cert required**, and a client certificate that IS presented is only witnessed and forwarded to the server (see "Re-registration proof (WP01)" above), so an unenrolled agent still bootstraps. Enabled in `sys.config.prod` and shipped live in `docker-compose.reference-gateway.yml`: the gateway mounts the TLS `sys.config` (its `grpc_listeners` block) + the shared CA volume, and the agent auto-discovers the install CA at `/etc/yuzu/certs/default-ca.pem` (#1314). **Caveat (#1291):** the transport is driven by the mounted `sys.config`'s `grpc_listeners` entries, NOT the `YUZU_GW_TLS_*` env vars, which are still inert — an operator who only sets those env vars has NOT enabled gateway TLS. Agent identity stays app-layer, not transport. The agent's address reaches the server as `RegisterRequest.gateway_observed_peer`, which the gateway sets itself from the transport peer (or the address a trusted proxy vouched for, `origin` option; empty, recorded by the server as `origin_observed=false`, when a configured proxy gave no usable address) and overwrites whatever the agent sent (#1064; see `docs/user-manual/gateway.md`, "Client addresses behind a proxy"). A move to client certificates on this edge is staged: see "Moving the agent edge to mutual TLS" in the same manual (stage 2 is configuration only and enforces nothing; enforcement needs a separate design). Agent `Heartbeat` admission is bound to the HTTP/2 connection that opened the session's `Subscribe` stream (connection key = the connection process, not a certificate); the listener still does not authenticate agents. |
| server → gateway mgmt (:50063) | **strict mutual TLS + server identity and/or SPKI peer pin (#1314, #1422, #6016)** | The privileged command-fan-out plane. Strict mTLS (a `tls` map that omits `verify`/`fail_if_no_peer_cert` gets `verify_peer` + `fail_if_no_peer_cert => true`) admits only CA-issued client certs; the C++ server's command-forwarding client presents its server leaf and verifies the gateway against the install CA (`build_gateway_command_credentials`, fail-closed if the certs are missing). On top of that, the mgmt listener's `auth_fun` (`yuzu_gw_authz:check_mgmt_peer/1`, run by `yuzu_grpc_stream_h` before a handler exists) **admits only the server**, by the mode in `{yuzu_gw, mgmt_peer_auth_mode}` (below): the server's KEY (SPKI SHA-256 against `{yuzu_gw, mgmt_peer_pins}`), the server's IDENTITY (the URI SAN `yuzu://<install>/server` that only the `default-server` leaf carries), or either — and requires the `serverAuth` EKU (agent leaves are `clientAuth`-only by construction, so no agent leaf can ever qualify). This closes the #1314 M-1 residual: a stolen per-agent leaf, an enrollment-minted CN-collision leaf (`--agent-id` is endpoint-chosen and lands in the CN verbatim), and the group-readable `default-gateway` leaf all get `UNAUTHENTICATED` — pre-handler, so the RPC never executes. Pins: `{cert_file, Path}` (in `pin` mode the default is `default-server.pem` in the shared cert volume; the shipped reference configs from release N+1 set `identity` and list no pin; watched OFF the stream path by the `yuzu_gw_mgmt_pins` process, #5696, which re-reads the file every `mgmt_pin_refresh_ms` (default 5 s) with raw file operations, parses it again only when the SHA-256 of its contents changed (not its mtime or size: a same-type key rotation gives a PEM of the same size, and `cp -p` / `rsync -a` keep the mtime), and publishes the pinned key to `persistent_term`; the per-stream `auth_fun` reads that and does no file I/O, so a stalled cert volume stalls only the watcher. Server leaf rotation self-heals within one interval; until then the new leaf is refused (fail closed), and the server does not retry: each command forwarded in that window fails terminally as `gateway_unauthenticated` and must be submitted again (#5988 tracks a server-side retry). The pins are resolved once before the listeners start. The pin is the **first** certificate in the PEM, so REPLACE the file on rotation, never append the new leaf below the old) or `{spki_sha256, "hex"}` for bring-your-own-cert installs (`openssl x509 -in cert.pem -pubkey -noout \| openssl pkey -pubin -outform DER \| openssl dgst -sha256`); list two pins to overlap a rotation; empty/unresolvable pins fail **closed**. **Last known good:** a `{cert_file, Path}` pin that has resolved keeps its key when the file later becomes unreadable, blank or garbled (no time limit; `yuzu_gw_cert_file_readable{role="mgmt_peer_pin"}` = 0 and `YuzuGatewayMgmtPinUnresolved` report it), so **deleting, blanking or corrupting the pin file does NOT revoke the pinned key**. To revoke it, replace the file with the new certificate (picked up within one interval), or remove the entry and restart the gateway, only if its agents can take the disconnect (agents without the #5183 fix stay wedged after a gateway restart). Last known good never admits a key that was not pinned, and a pin file never readable since the gateway started pins nothing, so with no pin resolved every peer is refused (`no_pins_resolved`): that is what "unresolvable" means here. **Identity (#6016, ADR-2004).** `mgmt_peer_auth_mode` is `pin` (SPKI pins only: the behaviour before #6016, the default whenever the key is unset, and required for certificates that carry no identity), `identity_or_pin` (the identity or a pin; the explicit transition mode, never implied by a missing key) or `identity` (the identity, and a configured pin must also match; what the shipped reference configs set, with no pin; it is never implied by a missing key, so an unset mode with no pins still refuses to boot on an exposed listener). An unset mode logs a boot WARN that it was defaulted to `pin`; a later release may make the identity the default for an unset key. An own-certificate install that takes a shipped config is refused `no_uri_san` until it sets `pin`. If `mgmt_peer_identity` is set while the mode is `pin` it is ignored and the boot logs a warning. The identity is compared byte for byte against any URI SAN of the peer's leaf (no case folding, normalisation or prefix match) and is resolved once at boot: `mgmt_peer_identity` if set, else derived from the management listener's `cacertfile` only when that file holds exactly one certificate (upper-case hex SHA-256 of its DER, the value the server mints); a bundle or an empty, unreadable or half-written file leaves it unresolved, which refuses the peers that need it (`identity_unresolved`) and an exposed listener refuses to boot when nothing can admit the server (no pin in `pin`, no resolved identity in `identity`, neither in `identity_or_pin`). An identity over a `cacertfile` that is not demonstrably exactly one readable certificate (more than one, or empty, unreadable or half-written at boot, because the listener reads the file again when it starts) refuses to boot (`identity_over_ca_bundle`) unless the mode is `identity` and a pin is configured (the pin must also match). An explicit identity that differs from the one derived from the `cacertfile` boots with a warning (a typo, or a lower-case copy: the install id is upper-case hex). A server key renewal that keeps the identity needs no change on the gateway when no pin is configured (a pin kept in `identity` mode must follow the renewal; in `identity_or_pin` the identity admits the renewed key whatever the pin says). New closed reasons: `no_uri_san`, `identity_mismatch`, `identity_unresolved`, `revoked` and, with a CRL source, `revocation_unknown`, `revocation_stale`, `crl_revoked` (in `identity_or_pin` with pins configured, a peer that fails both paths because it has no identity is reported with the pin's reason, so `no_uri_san` and `identity_mismatch` appear only when no pin is configured; `identity_unresolved` and `revoked` are always reported as themselves, and a pin that never resolved is reported even while the identity admits the traffic); `yuzu_gw_mgmt_auth_admitted_total{method}` shows which path admitted. **Withdrawal:** `{mgmt_peer_denied, [{serial, "0A1B2C"}]}` (inside the `{yuzu_gw, [...]}` list of `sys.config`; the full hex serial, not the truncated dashboard text) refuses a certificate serial in every mode (`revoked`); it is keyed on the serial, never the key, because the server re-issues its leaf over the same key; it is read at boot, so a change takes effect when the gateway next restarts (which disconnects the node's agents); a gateway that sets `mgmt_crl_source` is also withdrawn by the CA's CRL, without a restart (below). **Trust:** a pin required the server's private key, the identity requires a certificate the install CA signed with that URI, so a CA-key holder no longer needs the server key, and the identity trusts the issuing CA's issuance policy (a corporate CA that lets a requester choose a URI SAN, or any CA in a bundle, could mint it); see `docs/security-reviews/gateway-mgmt-identity-2026-10-18.md`. Bring-your-own certificates, `--no-default-certs` and a server given its own `--cert`/`--key` carry no identity and stay on `pin`. A `yuzu_gw_app` boot guard refuses a network-reachable mgmt listener lacking this posture (loopback exempt; `{allow_insecure_mgmt, true}` is the lab-rig acknowledgement, seeded in the UAT/demo configs whose composes keep :50063 unpublished). **Residual (#1422, #6016):** no OCSP on this path, and the CRL only where a gateway sets `mgmt_crl_source` — without it a revoked-but-stolen *server* leaf passes in `pin` mode until rotation, and in the identity modes until its serial is in `mgmt_peer_denied` and the gateway has restarted. A plaintext stack (`--no-tls`) keeps the plane insecure and must stay on a trusted network. **CRL (#6016 PR 4b):** with `{yuzu_gw, mgmt_crl_source}` set the gateway reads the CA's public CRL (`GET /api/v1/ca/crl`), trusts it by signature only, and refuses a listed serial (`crl_revoked`) and every stream when it holds no usable CRL (`revocation_unknown`) or one past `nextUpdate` plus the grace (`revocation_stale`); fail-closed, in every mode, on every management stream it admits (a stream already running is not cut, and a gateway that starts afresh has forgotten the held CRL: see `docs/user-manual/gateway.md`, "Withdrawing a server certificate", Limits). |

> **⚠ SECURITY — do not expose the plaintext gateway agent edge to an untrusted
> network.** The gateway is the command fan-out plane: it pushes
> `CommandRequest`s that agents execute. A plaintext, internet-or-LAN-reachable
> agent listener (:50051) has **no confidentiality, no integrity, and no gateway
> authentication** — an on-path attacker can read all inventory and, worse,
> **inject commands → remote code execution across the fleet**, or impersonate the
> gateway. This is potentially CRITICAL for an internet-facing gateway. It is a
> *pre-existing* property (the gateway was fully plaintext before PR5; PR5 only
> encrypts the gateway→server upstream hop), but it is NOT acceptable on an
> exposed deployment. **Direct agent→server connections are already full mTLS
> (PR2/PR3) over any network — the gap is specific to the gateway edge.**
>
> **One-way TLS now closes this (PR5c), and the reference composes ship it live
> (#1314).** The listener's `tls` map makes `fail_if_no_peer_cert`/`verify`
> configurable, so the agent listener runs
> server-authenticated TLS (`verify_peer` + `fail_if_no_peer_cert=false`, with `witness_client_cert => true` so the server can see a presented certificate):
> encrypted + gateway-authenticated, no client cert required (bootstrap-safe). It
> is enabled in `sys.config.prod` and wired live in
> `docker-compose.reference-gateway.yml` (mounted `sys.config` + shared CA
> volume + agent CA auto-discovery). **But a deployment that still runs plaintext —
> the UAT/demo/sanitizer rigs (which pass `--no-tls` deliberately), a hand-rolled
> compose, or one that relied on the still-inert `YUZU_GW_TLS_*` env vars (#1291)
> instead of a mounted `sys.config` — has an unprotected `:50051`.** For any such
> gateway exposed to an untrusted network, MUST still do one of: (a) front the
> gateway at L4 or with TLS passthrough only (one TCP connection per agent end to
> end, with the gateway's own agent-listener TLS enabled; an HTTP/2-terminating
> reverse proxy is supported for heartbeat admission only when it is configured for
> connection affinity, one backend connection per client connection, and a proxy
> or service-mesh sidecar that pools backend connections is not, see
> [Heartbeat admission](user-manual/gateway.md#heartbeat-admission) and
> [Keeping each agent on one backend connection](user-manual/gateway.md#keeping-each-agent-on-one-backend-connection)); or (b) keep
> the agent port on a trusted network (VPN / private subnet / a mesh policy that does not
> terminate HTTP/2; see [Heartbeat admission](user-manual/gateway.md#heartbeat-admission)).
> Observed in a test with two agents: behind an HTTP/2-terminating proxy that was not
> pinning backend connections (nginx `grpc_pass`) every heartbeat was rejected as a connection mismatch (counted, never
> forwarded) while the agents still enrolled and received commands; behind an L4 TCP
> forwarder (nginx `stream`) there were no rejections. The agent sees the same
> `unknown session` for every rejection reason, so diagnose from the gateway
> counters and summary log. The gateway's own layer now exposes the transport peer to its handlers (`yuzu_grpc:peer/1`, `origin/1`; #1172); gRPC is the permanent transport (ADR-0066).

The canonical correct gateway TLS config is `gateway/config/sys.config.prod`
(upstream `{https,...}` mutual TLS + **one-way TLS on the agent listener** (PR5c) +
the strict-mTLS mgmt listener with its `auth_fun`). It is
unit-tested in `gateway/apps/yuzu_gw/test/yuzu_gw_mtls_tests.erl` — real EC
handshakes (P-384 CA / P-256 leaf) prove both the mutual-TLS option shape (certless
client rejected) **and** the one-way shape (certless client accepted, bootstrap-safe). `yuzu_gw_app:log_tls_state/0` reports the *actual* listener posture at
startup (the older `tls_enabled`/`tls` env is advisory only — the listeners read
their `grpc_listeners` entries, not that env).

**Operational notes:**
- **Fail-closed on misconfig** — the gateway refuses to boot if ANY `https` upstream
  endpoint is TLS-but-unverified: no `{verify, verify_peer}`, or no `cacertfile` /
  `cacerts` of its own (encrypted but MITM-able, or trusting the OS CA store);
  `evaluate_upstream_posture/2`, override `YUZU_GW_ALLOW_UNVERIFIED_UPSTREAM=1` for
  dev/CI. It also refuses a channel mixing `http` and `https` endpoints
  (`check_upstream_channel_mix/0`, no override). Plaintext upstream is still permitted
  (the UAT/dev posture). Production is `https`, `verify_peer`, a CA-pinned
  `cacertfile`, plus a client certificate and key (mutual TLS).
- **Cert SAN ↔ dial-name (checklist)** — OTP enforces SNI hostname verification under
  `verify_peer`, so the server cert SAN must include the name the gateway dials. The
  default certs carry `localhost` + `IP:127.0.0.1` + `IP:::1` + `gethostname()`; for
  cross-container/host dialing, either dial the server's hostname and set that service's
  `hostname:` so its SAN matches, or add the dialled name with `--cert-san dns:<name>`
  (shipped — extends every default leaf's SAN).
- **Leaf rotation.** The gateway's upstream client hands the cert/key/CA file paths to Erlang's `ssl`, which reads the files when a connection's handshake runs, so replacing `default-gateway.{pem,key}` on disk is picked up on the next upstream reconnect; an *established* connection keeps the old cert until it drops (measured on 2026-10-11 with the gun-based channel against a local TLS listener that requires a client certificate on OTP 28; before that date the claim was read from the grpcbox code and not tested). A redial can still present the previous certificate for up to about 2 minutes after the files change, because the Erlang ssl PEM cache cleans every 120 s (measured on OTP 28.4.2 with a stub by a reviewer, not on a Yuzu gateway); a node restart clears the cache. A `systemctl restart yuzu-gateway` therefore forces a rotation deterministically, but restart a gateway only if denials continue after the redial window and its agents can take the disconnect: unless the agents run a build with the #5183 fix (shipped in 0.15.0), released agents stay wedged afterwards (see the gateway peer-authorization runbook in `docs/user-manual/server-admin.md`).
- **Observability** — an upstream TLS-handshake failure surfaces as
  `yuzu_gw_upstream_tls_handshake_failures_total` (while the breaker is open it moves
  only at the breaker's probes), the channel's `connection <n> down (<alert>)` log line, and
  the circuit-breaker open state. A server-side pin refusal is not a handshake failure: the TLS session
  completes and the server answers with gRPC `UNAUTHENTICATED`, which the gateway counts
  as an `rpc_error` rather than a transport failure (server-side signal:
  `yuzu_server_gateway_peer_denied_total`). See the consolidated residual-risk register
  + follow-ups in `docs/security-reviews/pki-pr5-gateway-tls.md`.

### Per-agent enrollment through the gateway (proto regen)

The gateway vendors its own copies of the agent proto, and gpb emits
**self-contained** `_pb` modules — so the `yuzu.agent.v1` Register messages are
embedded in **three** generated modules: `agent_pb` (the agent-facing listener),
`gateway_pb` (the **`ProxyRegister` marshaller** used by `yuzu_gw_upstream:do_rpc/3`
— the load-bearing one for the gateway→server hop), and `management_pb`. Before
PR5 all three lacked `csr_pem`/`issued_certificate`/`issued_ca_chain`, so gpb
**dropped** them in transit and the gateway silently stripped the agent's CSR
while proxying `Register` — per-agent mTLS auto-provisioning only worked
direct-connect. PR5 regenerates **all three** modules (fields mirrored from the
canonical proto, same field numbers 7/7/8), so the gateway now forwards the CSR
and returns the issued cert verbatim. A field added to only one module is
silently stripped on the hop that marshals via another (`agent.proto:96`
documents this trap); per-module roundtrip tests now assert `agent_pb`,
`gateway_pb`, and `management_pb` — and a CI codegen-consistency guard is a
tracked follow-up.

**PR5d — the server actually issues on the proxied path.** PR5 made the *wire*
carry the fields, but `GatewayUpstreamServiceImpl::ProxyRegister` still never
called the signer, so a gateway-enrolled agent got no per-agent cert (it retried
then degraded to one-way TLS — surfaced by the PR5b boot-test). PR5d signs the
CSR in `ProxyRegister`, mirroring the direct `AgentServiceImpl::Register`: both
paths share **one** signer (`sign_agent_csr`) wired in `server.cpp`, so CA,
per-agent rate-limit, `ca_issued` recording, and the 16 KiB CSR-size cap are
identical and cannot drift. The Erlang gateway relays the `RegisterResponse`
verbatim (`yuzu_gw_agent_service:register/2`), so the issued cert reaches the
agent with no gateway change. **Revocation semantics:** issuance is *not* gated on
cert revocation on either path — revoke is serial-scoped (it invalidates a
presented leaf); **denying** the agent is what stops re-enrollment/re-issuance
(both paths reject a denied agent before signing). **M1 caveat:** the
agent↔gateway hop is one-way TLS (PR5c), so the issued leaf is presented to a
non-verifying listener for now — issuing it completes per-agent-mTLS day-one
(records the cert for inventory/revocation, future-proofs gateway mTLS), but
*cryptographic* through-gateway identity binding remains a follow-up (the gRPC
gateway-hop identity design, #5578, ADR-0066)
(across the gateway the agent's address is attributed by the app-layer `gateway_observed_peer`, which is attribution, not authentication).

### Distribution flip — shipped as #1314

Making a fresh **containerised** install encrypted-by-default (dropping
`--no-tls`/`--no-https` from the image CMDs + a shared cert volume + agent CA
auto-discovery) **shipped as #1314** (the original "PR5b" branch, #1271, was
closed and this work re-landed there). A container off the published image is now
encrypted + mutually authenticated out of the box: `Dockerfile.server`/`.chisel`
and `Dockerfile.agent.chisel` no longer bake `--no-tls`/`--no-https`; the server
serves HTTPS on 8443 (8080 → redirect, plus the health probes in cleartext) + (m)TLS gRPC; and the agent, given TLS
with no `--ca-cert`, discovers the install CA at `/etc/yuzu/certs/default-ca.pem`
before grpc falls back to system roots. `docker-compose.reference-gateway.yml` is
the worked end-to-end example. The container-integration requirements the flip
had to satisfy — all validated against a booted stack, since **no CI workflow
boots the `deploy/docker/*.yml` composes** — were:

- **Cert-dir ownership** — the runtime image runs as `yuzu`, but `/etc/yuzu` is
  root-owned; the cert dir must be writable by `yuzu` (chown, or a pre-created
  `0700` volume) or first-boot cert generation fails.
- **HTTPS healthcheck** — the compose healthchecks use a bash `/dev/tcp`
  plaintext HTTP GET against `/readyz`, which cannot complete a TLS handshake;
  switch to a TCP-connect liveness check or add `openssl s_client` (a
  TLS-verifying probe is available with `yuzu-server --healthcheck`, #5906;
  the shipped composes still TCP-connect).
- **Cert SAN ↔ dial name** — every name a client dials (e.g. the gateway dialing
  `server`, or an agent dialing `gateway`) must be in the dialled server's cert SAN.
  The default SAN is `localhost`/loopback/`gethostname()`; set the service `hostname:`
  to match, or add the dialled name(s) with `--cert-san dns:<name>` (e.g.
  `--cert-san dns:gateway --cert-san dns:server` so the cross-container service names
  validate). This is the per-agent-through-gateway enabler — the `default-gateway`
  leaf does not otherwise carry `DNS:gateway`.
- **Cert-volume timing** — the gateway must read certs from the shared volume
  *after* the server's first-boot generation; the gateway's plaintext listeners
  + lazy upstream channel make this benign, but it must be confirmed.

The server is encrypted-and-mutually-authenticated by default when run
**without** `--no-tls`/`--no-https` (PR2 generates the certs), and as of #1314 the
shipped **images** no longer pass those flags — only the deliberately-plaintext
dev/test rigs (`docker-compose.demo.yml`, `full-uat.yml`, `sanitizer-uat.yml`)
still do. Residual gaps are tracked separately: the `YUZU_GW_TLS_*` env toggle is
inert, so gateway TLS is set via a mounted `sys.config` (#1291); the compose
wizard still emits `--no-tls` + the inert env model (#1313); and an agent left
with TLS unconfigured falls back to plaintext with no cert pinning (#660).

## Subordinate-CA — root Yuzu's CA in an enterprise PKI (PR6, M2)

By default the install CA is a self-signed root (`CaMode::Builtin`). An enterprise
that already runs PKI can make Yuzu's issuing CA a **subordinate** of its own
root, so every Yuzu-issued certificate chains to the corporate trust anchor.

**Key invariant — the issuing key never changes.** The enterprise signs Yuzu's
*existing* public key into an intermediate. Because a leaf's
`authorityKeyIdentifier` is derived from the issuer **key** (unchanged) and the
issuer DN is kept identical, every certificate issued *before* the switch keeps
validating *after* it. Only the issuer's cert (and the chain above it) changes.

**Flow:**
1. **Export** — `GET /api/v1/ca/root-csr` runs `ServerImpl::export_ca_csr`:
   `make_csr` over the existing CA key, subject = the CA's current DN. The CA key
   is loaded transiently and `secure_zero`'d on every exit path (same custody as
   `sign_agent_csr`). The CSR carries only the public key (already public via
   `/ca/root`) — no secret.
2. **Enterprise signs** the CSR as a subordinate CA (must be
   `basicConstraints: CA:TRUE`, `keyUsage: keyCertSign,cRLSign`) — offline, with
   the enterprise's own tooling. Yuzu never signs CA intermediates itself.
3. **Import** — `POST /api/v1/ca/import-chain` runs
   `ServerImpl::import_subordinate_chain`, which is the security crux and validates
   **in order**:
   - `parse_certificate(intermediate)` — parseable;
   - `pki::cert_is_ca` — `X509_check_ca()==1` (explicit `CA:TRUE`), else it cannot
     issue;
   - `pki::cert_matches_key(intermediate, our CA key)` — `EVP_PKEY_eq` of the
     cert's public key against our private key. **This is the load-bearing check**:
     it proves the enterprise signed the exact CSR we exported and that we still
     hold the matching private key. Without it, an operator (or a compromised one)
     could re-root the install at an attacker-chosen hierarchy or at an issuing
     cert whose key we don't hold (silently breaking all future issuance);
   - `pki::verify_chain_to_bundle(intermediate, chain_pem)` — the intermediate
     verifies up to a trust anchor inside the uploaded parent chain (any depth).
   Only then `set_root(cert=intermediate, chain=parent_chain, mode=Subordinate)`
   — `key_ref` and `algo` unchanged; `not_before`/`not_after` + `fingerprint`
   adopted from the intermediate. The CRL is then re-published so it is served
   under the new issuer's fingerprint.

**Schema:** `ca_root.chain_pem` (migration v4) holds the parent chain above the
issuing cert (empty in Builtin). `CaRoot.mode` records `builtin`/`subordinate`.
Issued-cert `issuer_fingerprint` (v2) records the issuance-time **cert** fingerprint
as forensic metadata.

**Stable CA identity (`issuer_key_id`, migration v5, #1296).** `issuer_fingerprint`
hashes the whole issuer cert, so a subordinate re-key (same key, new cert) splits it
into two values over one signing key — an "issued by THIS CA" query keyed on the
*current* root fingerprint would silently orphan every leaf minted before the swap.
`issuer_key_id` (`pki::issuer_key_id` — SHA-256 of the issuer's `subjectPublicKey`)
depends only on the key, so it is **invariant across the re-key**. It is the correct
key for inventory grouping: `CaStore::list_issued_by_key_id(key_id)` returns leaves
minted both before and after an import with no rewrite (the import keeps the key, so
the id is unchanged). Stamped at every issuance site (agent enrollment, default
certs, CRL publish) and surfaced in `GET /api/v1/ca/issued` + the `list_issued_certs`
MCP tool. `issuer_fingerprint` is retained as issuance-time forensic metadata; an
empty `issuer_key_id` (pre-v5 / unpopulated rows) is the not-a-CA-identity sentinel
and never matches the query. **Neither field is ever an admission/revocation key** —
admission verifies by key+DN (`is_yuzu_issued`→`verify_chain`), revocation by serial.

**Issued chain:** `sign_agent_csr` returns `cert_pem + chain_pem` as the
`issued_ca_chain`, so a gateway/agent leaf receives a full path to the corporate
root (empty in Builtin → M1 single-cert behaviour unchanged).

**Surfaces:** REST `GET /api/v1/ca/root-csr` (`Security:Read`) + `POST
/api/v1/ca/import-chain` (`Security:Write`); the **Settings → Certificates and secrets** page (or the **Settings → Internal CA** panel)
shows a Trust-mode badge + the CSR download + an import form (the dashboard
wrapper `/api/settings/ca/import-chain` is CSRF-gated like revoke). Audit:
`ca.root_csr.exported`, `ca.subordinate.imported`.

**Bring-your-own-leaf** stays orthogonal: any surface with an explicit
`--cert`/`--key`/`--ca-cert` (or `--https-cert`/`--https-key`) flag bypasses the
internal CA entirely for that surface — supported, unchanged, independent of CA
mode. ACME and a configurable RSA key algorithm remain explicitly out of scope.

## Secure-by-default deployment (PKI #1289)

The PR2 engine generates the CA + leaves on first boot, but the **shipped Docker
images** historically baked `--no-tls`/`--no-https` into their default CMD, so a
container off the published image was plaintext. #1289 flips that: the
`yuzu-server(-chisel)` and `yuzu-agent(-chisel)` images drop those flags, so a
container is encrypted + mutually authenticated with zero configuration —
dashboard over **HTTPS:8443** (8080 → HTTP→HTTPS redirect, plus the health probes), agent/management/
gateway listeners over (m)TLS. Demo/UAT/test composes keep `--no-tls`
deliberately; native installs (deb/systemd, the Windows installer's opt-in
disable checkbox) were already secure-by-default.

**Agent CA auto-discovery.** The agent connects over TLS by default. With no
`--ca-cert` it checks the standard install-CA path
(`/etc/yuzu/certs/default-ca.pem`, or the Windows ProgramData path) — plus,
for a non-root agent on macOS,
`~/Library/Application Support/Yuzu/certs/default-ca.pem` — **before** grpc
falls back to the system trust store — a
Yuzu self-signed CA is not in the system roots, so without this an agent
pointed at a default-cert server silently fails the handshake.

**Fail-closed when no CA can be pinned (#1303).** If neither an explicit `--ca-cert`
nor a discovered install CA is present, the agent **refuses to start** (logs the
remediation and exits non-zero) rather than connecting against the system trust
store — which does *not* trust a Yuzu self-signed install CA, so with the gateway
one-way-TLS edge live an empty root set is a fail-open MITM window on the command
fan-out plane. The deliberate escape hatch is **`--tls-system-roots` /
`YUZU_TLS_SYSTEM_ROOTS`** (value-aware: `1/true/yes/on` enables, anything else incl.
unset/`0` disables), for the case where the server leaf chains to a public/corporate
CA already in the system store; it logs a loud warning and is never the default.
`--no-tls` remains the dev/demo opt-out.

**Cross-container cert sharing — `--cert-group`.** A multi-container deploy
(server + Erlang gateway + agents) runs the three as DIFFERENT non-root uids. The
server and the gateway share the `/etc/yuzu/certs` volume (the reference
compose also mounts it a third time, read-only, into a one-shot `ca-export`
service); the agent container mounts the `ca-public` volume, into which that
service copies `default-ca.pem`. The server creates the cert
dir `0700` and each leaf key `0600` owned by itself, so a different-uid sibling can
neither traverse the dir nor read its key (the gateway fails to read its key, `eacces`). The
**`--cert-group <name|gid>`** flag (`YUZU_CERT_GROUP`) fixes this at cert-gen
time: it chgrp's the cert dir (`0750`) and **only** `default-gateway.key`
(`0640`) to a shared group — the FIXED gid 2000 `yuzu-pki` group baked into all
three images. The gateway key is the credential that authorizes a gateway to the
server's gateway-upstream service: keep it readable only by the server and gateway
processes, never mount the key-bearing volume into other containers, and never
widen `--cert-group` membership beyond them. The CA key, server key,
and HTTPS key stay `0600` owner-only — never group-shared; the CA + leaf certs
are public `0644`. Empty (the default, single-host) keeps the tight 0700/0600
posture. POSIX-only (Windows uses ACLs). This is `apply_cert_group_share()` in
`default_certs.cpp`, applied on both the generate and idempotent-restart paths.

**Gateway TLS config** comes from the `{yuzu_gw, grpc_listeners}` entries
(listeners) and the `{yuzu_gw, upstream_client}` entry (upstream channel) — the
`YUZU_GW_TLS_*` env vars do NOT drive either (#1291); `YUZU_GW_AGENT_PORT` /
`YUZU_GW_MGMT_PORT` only change the matching listener's port. The secure reference mounts a TLS `sys.config`
(`reference-gateway-sys.config`: upstream mutual TLS to the `server` service,
one-way TLS agent listener). `--cert-san dns:gateway dns:server` puts the service
names on the default leaves so SNI verification succeeds across the hops.

**Reference composes:** `deploy/docker/docker-compose.reference.yml` (single
server, HTTPS + persistent CA volume) and
`deploy/docker/docker-compose.reference-gateway.yml` (server + gateway + agent,
the full mTLS topology with `--cert-group` + the mounted gateway sys.config).

## Key custody + threat model

The CA root key is a 0600 PEM in a 0700 directory via `FileKeyProvider`; it is
loaded transiently per signature (issuance, CRL build) and zeroed via RAII —
never resident for the process lifetime. The Milestone-1 threat model is
**local-host compromise**: an attacker who can read the 0600 key (or gain write access to the `ca_store`
database) is already past the boundary and holds the crown jewel regardless. For
stronger custody, replace the default certs with operator/HSM-backed material;
`KeyProvider` is the seam a future `Pkcs11KeyProvider` implements with
`key_ref` = a PKCS#11 URI and zero change to callers. On Windows the agent leaf
key currently relies on `std::filesystem::permissions` (an explicit owner-only
DACL via `SetNamedSecurityInfoW` is a tracked follow-up shared with
`FileKeyProvider`) — run the agent under a dedicated service account meanwhile.

## Operator runbook

- **Trust the dashboard cert in a browser:** download `GET /api/v1/ca/root` (or
  `<ca-dir>/default-ca.pem`) and add it to the OS/browser trust store. Verify
  with `openssl x509 -in default-ca.pem -noout -fingerprint -sha256` against the
  fingerprint in the startup banner / `/health`.
- **Distribute the CA to agents:** pass `--ca-cert <default-ca.pem>` (in container
  deployments the reference compose mounts the `ca-public` volume into the agent
  container, so this is automatic).
- **Inventory:** `GET /api/v1/ca/issued` (or the dashboard CA panel, PR4b).
- **Revoke a compromised agent:** `POST /api/v1/ca/revoke {"serial_hex":"…"}`, or
  use the **Settings → Internal CA** dashboard panel (find the agent's row in the
  inventory, optionally type a reason, and click **Revoke** — the panel refreshes
  in place with the new status; the dashboard POST — `POST /api/settings/ca/revoke`
  — is CSRF-gated. Implementation: `render_ca_fragment` + the fragment/revoke
  routes in `ca_routes.cpp`, output `html_escaped`). Either way it
  is effective immediately server-side; the agent is refused on its next
  Subscribe/Heartbeat/CheckForUpdate/OTA call (Register re-auth + the data-plane
  gates consult `ca_store` directly). An agent holding an **already-open** Subscribe
  stream is torn down by the server's periodic revocation sweep (~15s; PR3 H-1,
  `yuzu_grpc_revoked_cert_total{rpc=stream_sweep}`, audited `session.cert_revoked`
  `source=stream_sweep`) — it does not survive on the data plane until a voluntary
  reconnect. A revoked agent also cannot re-provision its way back: deleting its
  key and re-enrolling is refused (`ca.cert.reissue_blocked`) while the
  revocation stands. **Gateway-proxied agents are the exception** — the server
  sees the gateway's cert, not the agent's leaf, so revocation is not enforced on
  the gateway hop (disconnect at the gateway too; see `auth-architecture.md`
  "Gateway-proxied agents: revocation scope").
- **CRL distribution:** point external consumers at `GET /api/v1/ca/crl`. The
  server keeps the CRL fresh on its own — a background freshness check
  re-publishes when the latest CRL is missing or within 24h of `nextUpdate`. A CRL
  is valid for 48 hours from the moment it is built (`kCrlValidity`, #6016), so a
  fleet with no revocations gets a new CRL about once a day and a healthy leader
  keeps it from expiring. Headroom is exported on every replica's `/metrics` as
  `yuzu_server_ca_crl_next_update_timestamp_seconds` (the CRL's `nextUpdate`; remaining
  time is that value minus `time()`) with `YuzuCaCrlNearExpiry` (under 12 hours) and
  `YuzuCaCrlExpired` (past `nextUpdate`), so a stalled republish is visible from any
  scrape (#6527); `YuzuCaCrlFutureDated` covers a publisher clock stepped forward by more than
  about an hour (see "CRL dated in the future" below). The first two detect a stalled republish only, and none of the three detects a server that
  is down (use `up`), a clock stepped back or by under about an hour, or a consumer that fails to fetch,
  and an installation with its own certificates has no internal CA and so no series. See
  "CRL near expiry or expired" below. The same check lets a failed startup pre-publish self-heal
  on the next **successful leader** tick. That freshness
  re-publish is `FencedLeaderOnly` (WS-3, ADR-2002) — under a leadership pause (a
  lost coordination connection; look for `[HA] … FencedLeaderOnly background loops
  are PAUSED`) it does NOT run, so `/api/v1/ca/crl` can stay 503 (or serve a CRL
  past `nextUpdate`) until leadership is re-acquired. On a single-replica deployment
  a *transient* coordination loss is momentary, but a *persistent* one keeps it
  paused until leadership returns — investigate the coordination connection, don't
  wait it out: with no leader publishing, the served CRL passes its `nextUpdate`
  24 to 48 hours after leadership is lost (each CRL is valid for 48 hours from its
  own build, and a healthy leader rebuilds it at the 24-hour mark), and a consumer
  that refuses an expired CRL then fails closed. Restarting any server replica republishes the CRL at startup,
  independent of leadership. The *operator revoke* publish path is unfenced and republishes
  immediately. If that republish fails, it increments
  `yuzu_server_ca_crl_publish_failures_total` and audits `ca.crl.published`
  `result=failure` — alert on it: the public CRL is stale while server-side
  enforcement is already live. The leader's freshness pass then republishes on its
  next tick once the failure clears (it detects a revocation the latest CRL does
  not cover); a second revoke is not a retry path — it returns "already revoked".
- **Back up** `<ca-dir>/default-ca.key` (0600) to offline storage — losing the root key forces a
  full fleet re-enrollment. The issued-cert inventory + CRL history live in the server's Postgres
  substrate (`ca_store` schema) — back it up with the rest of the database (`docs/postgres-store-
  playbook.md`), not as a separate local file.
- **Deliberate clean re-root** (wipe an established root, e.g. after root-key compromise):
  `default_certs.cpp`'s B-2 guard refuses to regenerate while `ca_store.ca_root` already holds a
  row, so there is no in-product "reset" action. This procedure is for a root the fleet is
  actually enrolled under — a first boot that crashed before completing (no agents enrolled yet,
  same host, local `<ca-dir>` key material intact) self-heals automatically on the next start
  instead (ADR-0053, UP-2); you only need the steps below when that self-heal condition does not
  hold (different host, wiped `<ca-dir>`, or a root you deliberately want to retire). **Stop every
  server instance sharing this Postgres substrate first** — `ca_store` is live, shared state:
  `is_revoked()`/`list_revoked()` are read on the mTLS-accept hot path with no cache, so a
  `TRUNCATE` against a still-running server (or any OTHER replica still running against the same
  substrate) makes every previously-revoked certificate transiently read as not-revoked between the
  truncate and that process's restart — reopening exactly what `is_revoked()`'s fail-closed design
  exists to prevent. Take a fresh `pg_dump` of the `ca_store` schema immediately before truncating
  as a rollback point (the operation itself is irreversible). Then, with every instance stopped,
  the operator clears the store directly —
  `TRUNCATE ca_store.ca_root, ca_store.ca_issued, ca_store.ca_crl_versions` against the server's
  Postgres substrate (`docs/postgres-store-playbook.md` for connecting) — and removes the on-disk
  `<ca-dir>/default-*.{pem,key}` + `default-marker.json` on every instance, then restarts all of
  them together. This orphans every currently-enrolled agent (their leaves chain to the destroyed
  root); a full fleet re-enrollment follows, same as a root-key loss. On the Docker reference
  gateway compose, prefer `docker compose up -d`: the agent mounts
  the `ca-public` volume that the one-shot `ca-export` service fills, and the compose file's
  documented refresh path is that service re-running on every `up`, after the server is healthy
  (its `depends_on`). `restart` also restarts the one-shot container but without that ordering, so
  the agent can keep the OLD CA in `ca-public` (inferred from the compose file, not tested). The
  new gateway leaf also has a new key, which the restarted server auto-pins; a gateway presents
  its new certificate only after it redials (measured with the gateway's gun-based upstream client, see the leaf-rotation note above),
  so check first whether it has already redialled (a server restart forces one), and restart that
  gateway node, one at a time, only if denials continue and its agents can take the disconnect
  (unless the agents run a build with the #5183 fix, shipped in 0.15.0, agents older than 0.15.0 stay wedged
  afterwards), as cause class B of the gateway peer-authorization runbook describes. Prefer `POST /ca/import-chain`
  (Subordinate-CA, PR6) when the
  goal is re-keying under a new authority without an enrollment outage. **Not** when the goal is
  to stop trusting a leaf whose revocation was lost: import-chain keeps the issuing key, so that
  leaf still chains — only this clean re-root removes it. **Gateway server identity (#6016):** a
  clean re-root changes the install id inside `yuzu://<install>/server`. A gateway whose management
  `cacertfile` holds only the new root derives the new identity at its next restart; an explicit
  `mgmt_peer_identity` from before the re-root is stale (the boot warns that it differs from the
  derived one) and must be updated. If you keep the old and the new root together in that file for the
  transition, it is a bundle: a derived identity is unresolved and `identity_over_ca_bundle` refuses an
  explicit one unless the mode is `identity` and a pin is configured, so a gateway restart in that
  window with mode `identity` and no explicit identity plus pin refuses to boot. Stay in (or return
  to) `pin` for the duration, or set the explicit identity of the NEW root with mode `identity` and a
  pin (`docs/user-manual/gateway.md`, "During a CA re-root").
- **A bootstrap that seems permanently stuck** (multi-replica default-cert self-heal, ADR-0053
  C5-1/Gate 8 — an unsupported topology, `docs/user-manual/upgrading.md`'s HA note): check
  `pg_locks` for a lingering `yuzu:default_certs_bootstrap` session advisory lock —
  `SELECT pid, granted FROM pg_locks WHERE locktype = 'advisory' AND objid = <key>` (the lock key is
  `default_certs_bootstrap_lock_key()`'s fixed classid/objid pair). A host crash or network
  partition can leave the lock held with no live backend behind it until Postgres itself notices
  the dead session (TCP keepalive timeout, `idle_session_timeout` if set) — `SELECT
  pg_terminate_backend(pid)` on that `pid` releases it immediately rather than waiting. Every other
  replica's retry loop (`kBootstrapLockAcquireTimeout`/`kBootstrapLockRetryInterval`,
  `default_certs.cpp`) picks the now-free lock up on its own next attempt — no restart required.

### CRL near expiry or expired

`YuzuCaCrlNearExpiry` (under 12 hours of `nextUpdate` left) or `YuzuCaCrlExpired` (past it) means the
leader's freshness pass has stopped republishing; the server's own revocation check (`is_revoked`)
reads the database and is unaffected, but anything that reads `GET /api/v1/ca/crl` (a reverse proxy's
`ssl_crl`, a monitoring check) will start refusing this CA's certificates at `nextUpdate`.

1. **Confirm** what is served: `curl -s --cacert <install CA> https://<server>/api/v1/ca/crl | openssl crl -inform DER -noout -lastupdate -nextupdate`. A 503 means no CRL is published at all.
2. **Is there a leader?** `yuzu_server_leader_is_leader` and `YuzuLeaderNoLeader` (the zombie-lock steps are in `docs/user-manual/server-admin.md`, "Leader election: metrics and alerts"). A leader that reads `1` but is wedged is caught only by this alert.
3. **Is publishing failing?** `yuzu_server_ca_crl_publish_failure_reason_total{reason}` and `YuzuCaCrlPublishFailing` name the cause (key load, lock timeout, no connection).
4. **Is the leader's clock right?** The freshness pass compares `nextUpdate` with the leader's own clock, so a clock far from real time hides the problem from the leader while Prometheus still sees it.
5. **Restart only the single wedged or leaderless replica**, one at a time. Do not restart every replica (that is the re-root procedure above, not this), and do not restart while Postgres is unreachable: the server fails closed at boot without it, so a restart turns a degraded state into an outage. A booting server publishes a CRL (the boot pre-publish is not leader-gated); success is the gauge moving to about 48 hours of headroom and no `PKI: initial CRL publish failed` warning in its log.

What these two alerts do **not** cover: a server process that is down or an unreachable `/metrics` (both silence the series; `YuzuServerMetricsScrapeDown` covers them on a job named `yuzu-server`), a publisher clock stepped forward (a CRL dated in the future shows more than 48 hours of headroom and raises nothing here; `YuzuCaCrlFutureDated` covers it, below), and consumers failing to fetch the CRL. Both alerts exist only where the server exports the gauges.

### CRL dated in the future

`YuzuCaCrlFutureDated` (warning) fires when `yuzu_server_ca_crl_published_timestamp_seconds`, the publishing replica's clock when it built the newest CRL, stays more than 3600 seconds ahead of the Prometheus clock for 2 minutes. The CRL's `thisUpdate` is that time minus 300 seconds (the publisher backdates it), and a healthy CRL's gauge is always at or before the current time. A CRL is dated by the clock of the replica that published it, so this means a replica published while its clock was ahead of real time.

Read the timing exactly. The gap shrinks by one second per second, so after the 2 minutes it must still exceed 3600 seconds: the alert fires for every CRL published more than 3720 seconds (62 minutes) ahead, about 2 minutes after the first scrape. A gateway tolerates a `thisUpdate` up to one hour ahead (a gap of 3900 seconds) and refuses a CRL beyond that, from the moment of publish, as `future_dated` (`yuzu_gw_mgmt_crl_rejected_total{reason="future_dated"}`; it keeps the CRL it already holds). So every CRL a gateway refuses alerts within about 2 minutes, and a CRL published 3600 to 3720 seconds ahead, which gateways accept, does not alert. A strict verifier such as OpenSSL refuses any future `lastUpdate`, so it can refuse a CRL that is not alerted on. `YuzuCaCrlNearExpiry` and `YuzuCaCrlExpired` stay silent because `nextUpdate` is in the future as well.

1. **Confirm** what is served, against an independent clock: `curl -s --cacert <install CA> https://<server>/api/v1/ca/crl | openssl crl -inform DER -noout -lastupdate -nextupdate`, then compare `lastUpdate` with the time on a host you trust. `lastUpdate` is the future date (the gauge value minus 300 seconds). The alert compares with the Prometheus host's clock, so a Prometheus clock more than an hour behind pages on a healthy CRL and one that is ahead hides a real fault; check that clock first if `lastUpdate` is not in the future.
2. **Find the replica with the wrong clock.** Nothing records which replica published a CRL: the `ca.crl.published` audit row carries `reason=` but no replica, and only the freshness pass logs `PKI: CRL re-published`. Candidates are the leader (the freshness pass), a replica that was restarted (the boot publish is not leader-gated) and the replica that handled an operator revoke. Check the clock (`timedatectl`, `chronyc tracking`) on every replica, and use each replica's boot time and log to narrow it down.
3. **Correct that clock first.** Restarting the wrong-clock replica before it is fixed publishes another future-dated CRL.
4. **Then restart a replica whose clock is correct, promptly**, one at a time, never all of them and not while Postgres is unreachable (the server fails closed at boot without it). Its boot publish allocates the next `crlNumber` and dates the new CRL at the real time, and the newest row (highest `crlNumber`) wins, so the next scrape sees it; which replica is restarted does not matter once the wrong clock is fixed. The freshness pass does not do this by itself: it republishes only when less than 24 hours of `nextUpdate` remain, so a CRL dated X hours ahead would otherwise stay in force for about X plus 24 hours. An operator revoke also publishes a correctly dated CRL, but it revokes a certificate, so it is not a remedy for this. Do not wait for the gap to close by itself when the clock was far ahead: a gateway that enforces the CRL keeps the CRL it already holds, which expires about 48 hours after its own publish (plus the grace), and once it does every management stream is refused `revocation_stale` while the future-dated row is still in force, because the freshness pass will not replace it for about X plus 24 hours. A clock more than about a day ahead therefore turns into a management-path outage unless a replica with a correct clock publishes within the held CRL's remaining life.
5. **If the alert is still firing after the fix**, compare the gauge on each replica's own `/metrics` (`yuzu_server_ca_crl_published_timestamp_seconds`). A replica that cannot read Postgres keeps its old value and `max by (job)` selects it; restart that replica once Postgres is reachable from it (a restart while Postgres is unreachable fails closed at boot).
6. Success is the gauge falling back to at or below the current time, and the gateways loading the new CRL (`yuzu_gw_mgmt_crl_rejected_total{reason="future_dated"}` stops rising). The alert also clears by itself once the gap falls to 3600 seconds, whether or not anything was fixed, which is roughly an hour before a strict verifier stops refusing: the gauge, not the alert, is the proof.

Two more ways the alert goes quiet or flaps: a replica on a wrong-clock host that is crash-looping publishes another future-dated CRL at every boot and each failed scrape restarts the 2-minute `for:` timer, so also alert on `up` and on restart rate; and a restore of the CA tables from an older backup makes the gauge read healthy while gateways, which hold a higher `crlNumber`, refuse the restored CRL as `replay`.

What this alert does **not** cover: a clock stepped forward by less than about 62 minutes (gateways still accept the CRL, though a strict verifier such as OpenSSL refuses any future `lastUpdate`), the opposite direction (a gateway clock behind the CRL, tracked in #7068, and a publisher clock stepped back, tracked in #6916), and a server that is down or an unreachable `/metrics` (`YuzuServerMetricsScrapeDown` covers it on a job named `yuzu-server`). One effect of `max by (job)` goes the other way from the expiry alerts: after the fix, a replica whose reads keep failing keeps the old future-dated value, and `max` selects it, so the alert stays firing until that replica's reads recover or it restarts.

## Roadmap

| PR | Scope | Status |
|---|---|---|
| PR1 | `x509_ca` + `key_provider` + `ca_store` | shipped |
| PR2 | Default-cert bootstrap + server TLS wiring | shipped |
| PR3 | Per-agent mTLS issuance at enrollment | shipped |
| PR4 | CA REST surface + this doc | shipped |
| PR4b | Dashboard CA panel (inventory, revoke, root/CRL download, rotation CTA) | shipped |
| PR5 | Gateway TLS: upstream mutual TLS **reference config** (`sys.config.prod`) + `agent_pb`/`gateway_pb`/`management_pb` regen so per-agent mTLS enrollment forwards through the gateway + fail-closed-on-unverified startup guard + TLS-posture logging. (Shipped images/composes are now TLS by default — #1314.) | shipped |
| PR5c | One-way (server-authenticated) TLS on the agent listener — shipped with a vendored+patched grpcbox (`_checkouts/grpcbox`, since deleted) making `verify`/`fail_if_no_peer_cert` configurable, then replaced by the gateway's own listener layer whose `tls` map has the same options; agent listener enabled in `sys.config.prod`. Closes the plaintext agent↔gateway edge with no client cert required (bootstrap-safe). Live-wiring + CA distribution + boot-test shipped in #1314 (wired live in `docker-compose.reference-gateway.yml`). | shipped |
| PR5b → #1314 | Distribution flip — drop `--no-tls`/`--no-https` from the image CMDs + shared cert volume + **wire PR5c one-way TLS live + distribute the CA to agents** (HTTPS healthcheck, volume timing, `--cert-san`). The original PR5b branch (#1271) was **closed**; the deliverable **shipped as #1314** (secure-by-default images + agent CA auto-discovery; `docker-compose.reference-gateway.yml` is the worked example). Residuals tracked as #1291 (inert `YUZU_GW_TLS_*` env — use a mounted `sys.config`), #1313 (compose wizard), #660 (agent plaintext default). | shipped (#1314) |
| PR6 (M2) | Subordinate-CA — export the CA CSR (`GET /ca/root-csr`) + import an enterprise-signed intermediate (`POST /ca/import-chain`, validates carries-our-key + is-CA + chains-to-parent) → `CaMode::Subordinate`; issued leaves chain to the corporate root, issuing key unchanged. Engine `cert_matches_key`/`cert_is_ca`/`verify_chain_to_bundle`; `ca_root.chain_pem` (migration v4); dashboard import panel. See "Subordinate-CA" above. | in review |
| — (gap-matrix #10) | Code-signing certificate issuance — `POST /api/v1/ca/issue-code-signing` + MCP twin `issue_code_signing_cert`, CSR-custody, usage hard-pinned to `codeSigning`. See "Code-signing certificate issuance" above. CRL-distribution-to-agent-verifier enforcement and an optional operator CSR-mode `--out` CLI convenience remain tracked follow-ups. | shipped |

Deferred follow-ups tracked across the ladder: `POST /api/v1/ca/issue` (the
GENERAL operator-chosen-CN, operator-chosen-EKU route) with
namespace separation — code-signing issuance specifically now ships as its own
scoped route, see above; **gateway mgmt-listener mTLS for the server
command-forwarding client** (one-way TLS would leave the privileged mgmt plane
unauthenticated — use strict mTLS there, not the agent-listener one-way posture);
**MCP approval re-dispatch** — the `revoke_certificate`
tool's success path (revoke → CRL republish → `audit_persisted`) is fully
implemented but today the generic supervised-tier approval gate returns before
the dispatch body runs, so it has no end-to-end MCP coverage (the identical
logic IS covered on the REST path); building the approval re-dispatch unlocks
both the execution and its test (#1240 M3/M4/L4); centralized revocation/identity
gRPC interceptor + `--require-agent-identity`; **through-gateway revocation +
per-agent identity enforcement** (per-agent mTLS is direct-connect-authoritative
— a gateway-proxied agent presents the single `default-gateway` leaf upstream, so
the data-plane `is_revoked` gate cannot see its serial; revoking it does not cut
it off, and the gateway needs agent-identity *attestation* — not just transport
mTLS — before it forwards enrollment (the **R-6 confused-deputy** residual: a
compromised/on-path gateway can swap the agent's CSR for its own keypair and have
the server issue a CA leaf for the victim's `agent_id` — valid for persistent
direct gateway-bypassing reconnect — or strip `csr_pem` to downgrade the agent to
no-mTLS. **PR5d shipped the gateway-path signing without this gate, so the CSR-swap
forgery is now a LIVE, bounded, accepted M1 residual** — see R-5 in
`docs/security-reviews/pki-pr5-gateway-tls.md`; compensating controls are that the
gateway-upstream service authenticates its caller as an authorized gateway by SPKI
pin (which establishes WHICH gateway is calling, not which agents it may relay for)
and every forged leaf is recorded in
`ca_issued` + revocable, and a revoked `agent_id` is then re-issue-blocked by the
#1239 HIGH-2 guard. Closed durably by gateway-hop mTLS + attestation — #1292,
on the gRPC design #5578, ADR-0066); **gateway `_pb.erl` regen CI guard** — gpb generates
self-contained modules, so a field added to the agent-listener `agent_pb` but not
the `ProxyRegister` marshaller `gateway_pb` is silently stripped in transit (the
PR5 `csr_pem` catch; `agent.proto:96`); a per-module roundtrip test covers it but a
CI regen+diff job (elevated **before PR5d**) is the structural fix; **durable
cross-instance CRL numbering** — **done** in HA WS-6 slice 6.1 (#4126, #1240 UP-4),
except after a point-in-time restore, an async-failover commit loss or a runbook
clear of `ca_crl_versions`: see "CRL numbering across replicas" above; revoke-superseded-cert-on-renewal; the `is_revoked`
heartbeat hot-path in-memory revoked-set memoization (pairs with the open-stream
sweep); a distinct gateway **upstream TLS-handshake-failure metric**
(`yuzu_gw_upstream_tls_handshake_failures_total`, R-3) so cert-expiry / CA-rotation
/ wrong-SAN failures don't collapse into a generic circuit-open; an env-substituted
`sys.config.src` so `YUZU_GW_TLS_*` actually drive the listener and upstream cert paths (today
they set an advisory `yuzu_gw` env that nothing consumes, R-2);
`enrollment_request_id`→enrollment-decision correlation; `crlNumber` in the
`ca.crl.published` audit detail; a `yuzu_server_ca_cert_revoked_total` counter +
`/readyz` `ca_crl_published` signal; a dedicated public-CA rate-limit bucket;
dropping expired entries from the CRL; `ca_store` expired-row pruning;
`yuzu_server_ca_*_expiry_seconds` gauges + alerting; a `docs/security-reviews/`
PKI record + risk-register entries; ACME (P3).

**Closed by the #1240 review round:** active teardown of a live Subscribe stream
on revocation (the periodic sweep, PR3 H-1); periodic CRL re-publish before
`nextUpdate` + startup-503 self-heal (the freshness check); the revoked-identity
re-provision guard (PR3 H-2); `idx_ca_issued_issued_at` for the inventory sort.
**Addressed by the #1243/#1244 round:** the agent↔gateway edge encryption
(one-way TLS capability, PR5c — originally a vendored+patched grpcbox, now the gateway's own listener layer; agent listener enabled
in `sys.config.prod`) with live wiring + CA-to-agent distribution shipped in #1314;
`--cert-san` for cross-host default leaves; the PR5 over-claim corrected (gateway
CSR survives transit but is not signed until PR5d). (The plaintext-`:50051`
agent-listener bind-default was reviewed and kept at `0.0.0.0` — agents must
reach it; the plaintext exposure is gated behind the deliberate `--no-tls`
banner.)

## Catastrophic invariants

The canonical full statement of these catastrophic-if-violated invariants. The always-loaded routed-concern table carries only a compressed trigger for them.

The two paragraphs below are in force today. The update after them (2026-12-06) states what replaces several of their clauses when mutual TLS becomes mandatory, and when it binds.

PKI / internal CA — `ca_store` (`CaStore`, Postgres schema, ADR-0053; migrated off SQLite `ca.db`) holds cert metadata + CRL versions + the root key's opaque `key_ref` ONLY; the CA root **private key is never in the DB** (behind `KeyProvider`). `sign_agent_csr` is the single shared signer for direct `Register` AND gateway `ProxyRegister` — subject/SAN/EKU server-chosen, CSR ignored. Revoke is serial-scoped (DENY an agent to stop re-issuance). **`CaStore::publish_next_crl` is the SINGLE CRL publisher**: one txn under `LOCK TABLE ca_store.ca_crl_versions IN SHARE ROW EXCLUSIVE MODE` with the revoked set read AFTER the lock — EXTEND it, never compose `next_crl_number()`+`record_crl_for_test()` into a second path (it would read outside the lock and silently drop the each-CRL-is-a-superset guarantee), and never swap the table lock for an advisory lock. **The revoked set is append-only** (enforced by the `ca_issued_keep_revoked` trigger, migration v4 — never drop or disable it): `delete_issued_by` and any future prune/retention pass over `ca_issued` must NEVER delete a revoked row — that silently un-revokes the cert (`is_revoked()` accepts it, it leaves every later CRL) and defeats the freshness pass's count-based self-heal. `is_revoked()` — the mTLS-accept gate — is a plain `bool` that fails CLOSED (treat as revoked) on ANY degradation, including a Postgres lease/query failure. Shipped images + the reference composes are TLS secure-by-default (#1314 dropped `--no-tls`/`--no-https` from the image CMDs) — a **`--no-tls`/plaintext gateway `:50051` is a fleet-RCE edge, do not internet-expose it**. Gateway transport TLS is driven by the mounted gateway `sys.config`, NOT the still-inert `YUZU_GW_TLS_*` env vars (#1291). **Mgmt-plane peer pin (#1422):** `yuzu_gw_authz:check_mgmt_peer/1` (the :50063 `auth_fun`) is the SOLE authz gate on fleet command fan-out — SPKI pin (or #6016 URI-SAN identity: security-posture row) + serverAuth EKU, fail-CLOSED on empty/unresolvable pins; **never** install an auth_fun on the `:50051` agent listener (it rejects every certless peer — kills agent bootstrap fleet-wide); the `yuzu_gw_app` boot guard refuses a network-reachable `management_pb` listener lacking the full posture, and `{allow_insecure_mgmt, true}` is lab-rig-only.

**Re-registration proof (WP01).** The `approved -> enrolled` decision for an already-enrolled agent id is ONE decision shared by direct `Register` and gateway `ProxyRegister` (`agent_reregistration_gate.hpp` + `agent_reregistration_apply.hpp`): EXTEND it, never add a handler-local `goto enrolled` that skips it (`tests/test_reregistration_gate_wiring_lexical.py` pins this). It runs BEFORE `registry_.register_agent`, refuses by gRPC status (never `accepted=false`, a permanent rejection to the agent), and fails CLOSED: a `ca_store` read failure is `UNAVAILABLE`, never "no leaf". `RegisterRequest.gateway_attested_peer_cert_pem` / `gateway_attests_peer_cert` are gateway-authoritative: the gateway overwrites them unconditionally and the direct `Register` never reads them. Never give the `:50051` agent listener an `auth_fun` to get this (the gateway only WITNESSES a certificate; `witness_client_cert`). A leaf the server revoked as `reenrolled` is bookkeeping and is skipped by both `agent_leaf_state` and `sign_agent_csr`'s HIGH-2 guard (an operator-typed "reenrolled" is stored qualified and does not get the exemption). A multi-use token is never proof of an existing id.

### Update (2026-12-06): the invariants under mandatory mutual TLS with post-quantum cryptography

> **→ 2026-12-08:** ML-DSA is deferred (decided by Nathan Dornbrook on 2026-12-08; ADR-0074, "Update (2026-12-08): ML-DSA deferred; classical certificates, ML-KEM key exchange"). Invariant 7 and the ML-DSA phrases in invariant 2 and in "Unchanged by this update" are read through "Update (2026-12-08)" below; every other invariant stands. The text is kept as written.

On 2026-12-06 Nathan Dornbrook made mutual TLS, ML-KEM key exchange and ML-DSA certificates mandatory on every Yuzu gRPC hop, with one agent port that requires a client certificate on every connection, enrollment included (ADR-0074, its dated updates of 2026-12-06; ADR-0077). The invariants below are the canonical statement of what replaces, or adds to, the two paragraphs above. Text below marked as the governance review's of 2026-12-06, to be confirmed at the wave 0 sign-off, was confirmed by him on 2026-12-06 (ADR-0074, update of 2026-12-06, item 19, which says what the confirmation covers); the markers stay as provenance. Text changed after commit `0f01ba0501` (invariant 9, the Gate 8 edits to invariants 2 and 3, and the retention paragraph near the `ca_issued` schema) was signed off by him later on 2026-12-06, as of commit `b4ebf3fb9a` (ADR-0074, update of 2026-12-06, item 27); its later extension by items 24, 25 and 28 (the signed batches, the metadata delete and package retirement) is his decision, recorded as design text.

**When they bind.** The paragraphs above stay in force, and code follows them, until the flip (ADR-0074's slice S8) merges; from that merge the invariants below replace the clauses each one names. A change before the flip that builds part of this update must break neither set. In particular, no agent listener may refuse a certless peer while installers do not yet carry an enrollment package certificate: that is still the fleet-wide bootstrap outage the clause above guards against.

1. **The gateway authorizes `:50051` by mutual TLS.** *(Replaces "never install an auth_fun on the `:50051` agent listener" and its boot refusal `auth_fun_on_agent_listener`.)* Every connection presents a client certificate, and the TLS stack refuses in the handshake (OpenSSL on the kTLS NIF; OTP's `public_key` on the OTP `ssl` path, with `crl_check` `true`, which checks every certificate below the anchor and so needs the root's CRL over each intermediate in its CRL cache as well as each intermediate's own; never `best_effort`; `peer`, which checks the leaf only, only if wave 1 chooses leaf-only checking on both paths, ADR-0074 D7; governance review of 2026-12-06, to be confirmed at the wave 0 sign-off), on both paths, any peer whose certificate is absent, does not chain to the install's configured trust root through one of Yuzu's issuing intermediates (the direct-issuer check), is revoked on the held CRL, or is expired outside invariant 3. After the handshake and before any request, the Erlang identity check assigns exactly one class from the SPIFFE path and the leaf's validity, and each class reaches only its own calls: **agent** (a live agent leaf of the gateway's tenant; every agent RPC), **renewal** (invariant 3; a `Register` with a CSR for the leaf's own agent id and no token, which the server judges as a renewal, and the signed-time and direct-issuer-set calls), **bootstrap** (invariant 4; a `Register` carrying a CSR, and the enrollment challenge, signed-time and direct-issuer-set calls before it). Any other identity is refused. The class is a forwarding decision, never authority: the server derives the class again from the leaf it verifies itself and refuses a call outside it. The two TLS paths give the same accept or refuse answer for the same certificate (one shared suite, which includes a revoked leaf, a leaf expired by more than 30 days plus the edge's tolerance (invariant 3) and a leaf from a wrong direct issuer). The mechanism (an `auth_fun`, or the stack's verification plus the Erlang check) is the implementer's; the outcome is the invariant. A listener that does not enforce this refuses to start.
2. **One TLS policy on every Yuzu gRPC hop, set by the stack itself.** *(Replaces "a `--no-tls`/plaintext gateway `:50051` is a fleet-RCE edge, do not internet-expose it", and the TLS 1.2 cipher pin of `common/include/yuzu/tls_policy.hpp`.)* Agent to gateway, agent to server directly, gateway to server, and server to gateway management: TLS 1.3 only; the hybrid group `X25519MLKEM768` only, a peer with no hybrid key share refused and never downgraded *(→ 2026-12-09, after the measurement: "only" reads "by default": an install may be configured for `SecP384r1MLKEM1024`; "Update (2026-12-09, after the measurement)" below)* *(→ 2026-12-09, after the measurement, later: what "configured" means is decided: a client is to offer only its one configured group, with no fallback to another, and a listener is to accept a configured list of groups, `X25519MLKEM768` alone by default; the last paragraph of "Update (2026-12-09, after the measurement)" below)*; ML-DSA-65 leaves on both sides; the client certificate required and verified. It is set per listener and per channel (gRPC's experimental TLS credentials in C++, OTP `ssl` options and the NIF's own context at the gateway), never through an `OPENSSL_CONF` system default, which fails open on a mistake. Erlang distribution between clustered gateways follows the same policy from the wave 4 slice that builds distribution TLS (`ssl_dist_optfile`); until that slice merges this invariant does not cover distribution, and clustered gateways run their current distribution configuration as an accepted gap (accepted by Nathan Dornbrook on 2026-12-06, ADR-0074's Accepted risks, update of 2026-12-06), only while EPMD and the distribution ports are reachable only from the other gateway nodes on a private cluster network; a cluster whose distribution crosses any other network is outside the acceptance (this carve-out: governance review of 2026-12-06, to be confirmed at the wave 0 sign-off). No plaintext, one-way or request-only mode exists on these hops, and no switch to allow one (`--no-tls`, `--insecure-gateway-peer` and `{allow_insecure_mgmt, true}` are removed; lab rigs use generated certificates); a listener or channel that cannot meet the policy refuses to start. A change before the flip (slice S3's rewrite of `tls_policy.hpp`, for example) may offer this policy but refuses classical peers only from the flip (governance review of 2026-12-06, to be confirmed at the wave 0 sign-off).
3. **An expired agent leaf may renew, and do nothing else, for 30 days.** *(New. It is the single excused verification failure.)* A verifier at the agent edge (the gateway on both TLS paths, and the server's direct listener) admits an agent leaf whose only defect is that it is past its notAfter by at most 30 days on that verifier's clock; every other check still runs. Nothing else is excused: not a gateway, server or bootstrap leaf, not an intermediate, not a longer lapse. On the OTP path the verification callback excuses `cert_expired` only, only on the peer's own leaf (never an intermediate), only within the window and only for an agent SPIFFE path. The connection reaches a `Register` with a CSR for that leaf's own agent id, carrying no token, plus the signed-time and direct-issuer-set calls. Each edge admits up to 30 days plus its stated clock-skew tolerance, so a fast edge clock never refuses a leaf the server would renew, and an edge whose clock is off from the server's signed time by more than that tolerance stops admitting the renewal class (governance review of 2026-12-06, to be confirmed at the wave 0 sign-off). The edge's admission is never the authority to renew: the published CRL drops a revoked leaf one list after its notAfter, so the server decides from `ca_store` (never the published CRL), on the database clock's 30-day bound, with the renewal generation counter, and fails closed on any read failure. **Only the id's newest issued agent leaf may renew, and if the presented leaf is revoked for any reason it refuses, `reenrolled` included (governance review of 2026-12-06, to be confirmed at the wave 0 sign-off):** the `reenrolled` exemption that `agent_leaf_state` and `sign_agent_csr`'s HIGH-2 guard apply never applies to renewal, so a leaf superseded by a token re-enrollment, or stolen and then replaced, never renews. The agent DENY refuses too. *Added by the governance review of 2026-12-06, to be confirmed at the wave 0 sign-off:* a refusal in the renewal class is typed (`renewal_window_exceeded`, `superseded`, `revoked`, `denied`), an exception to the uniform refusal message of the re-registration decision that leaks nothing, since the caller already holds that id's key. The agent goes to the bootstrap class (invariant 4) when its own leaf's notAfter, by its clock rule, is past the window plus the edge tolerance, or on `renewal_window_exceeded`; never on a TLS alert or a failed connection (in TLS 1.3 the edge's refusal of a client certificate reaches the agent only as a failed connection), and never on a refusal for load. In the bootstrap class, an id whose newest leaf the server would still renew gets a typed answer sending the agent back to the renewal class, never to a fresh id, but only when the CSR's public key is that newest leaf's (so the caller has proved it holds the id's key; any other caller gets the answer it would get without this exception: for a caller with no proof for that id, the lapsed-id refusal); that answer carries the server's signed time and the leaf's remaining window, and the agent's own clock trigger stays off only until the resulting deadline (on a clock that counts through suspend, capped at the leaf's notAfter plus 30 days less the agent's most recent fresh signed time, one that answered a nonce it chose, advanced by the monotonic time since it was received, so a replayed answer cannot extend it) or a typed refusal, whichever comes first. The CSR's self-signature is verified before the keys are compared. The renewal class has its own concurrency cap, and a refusal for load by that cap carries a retry-after over a session in which the agent has verified the gateway (ADR-0074 D2's update), so a cohort that expired together during an outage recovers with jitter, not in one burst.
4. **A bootstrap certificate enrolls, and is never proof of an existing id.** *(New; ADR-0077.)* An enrollment package's certificate (`.../bootstrap/<package_id>`) reaches only `Register` with a CSR and the enrollment challenge, signed-time and direct-issuer-set calls before it. In the re-registration decision it has the standing of a multi-use token: no proof of an enrolled id. **An enrolled id whose newest agent leaf has expired, with no live leaf, is not `NoLeafOnRecord`:** re-registering it needs that leaf in the renewal class (invariant 3), a machine proof bound to that id (invariant 5), or a fresh single-use token an operator minted outside any package; a bootstrap certificate, a multi-use token or a package's token is refused (`RefuseNoProof`), so a package holder cannot claim an approved id that has lapsed. An id whose newest leaf is still within the renewal bound is the exception of invariant 3: a caller proving that leaf's key gets the answer that sends it back to renewal, not the lapsed-id refusal. The row is keyed on the enrollment record (today the id's `approved` row in `auth.pending_agents`; S6 makes the record survive decommission and every prune), never on surviving `ca_issued` rows, so a prune cannot reopen it. An operator's approval enrolls a new id and never re-admits a lapsed one. (This paragraph's lapsed-id rule, the keying and the approval rule: governance review of 2026-12-06, to be confirmed at the wave 0 sign-off.) A package never carries a multi-use token, and a package's token never satisfies the token rows for an existing id (ADR-0077). It grants no approval, and the enrolling agent's tenant is the package's. `sign_agent_csr` never issues a bootstrap identity, and the one package mint path never issues an agent, gateway or server identity. The server never stores a package's private key.
5. **The re-registration proof reads a verified leaf, which the gateway names by fingerprint.** *(Replaces "never give the `:50051` agent listener an `auth_fun` to get this (the gateway only WITNESSES a certificate)", and the decision of 2026-12-03 to keep the agent's certificate on the gateway's owner row.)* The decision is still ONE, in `agent_reregistration_gate.hpp`: extend it, never fork it, and `enforce` is its only mode. A machine proof (invariant 8) for the machine an id is bound to is a row of that decision, at least as strong as a single-use token; a machine proof for any other machine never reaches an existing id, and no machine proof overrides a revoked-unexpired identity or the agent DENY (governance review of 2026-12-06, to be confirmed at the wave 0 sign-off). The gateway's attestation marker is always true on a conforming gateway, so `unattested_gateway` is an alarm for a misconfigured gateway, never a mode. The gateway keeps only the SHA-256 fingerprint of the agent's verified leaf. The server keeps a durable copy of each agent leaf that has passed its own verification, written when it first sees that leaf, so a leaf the Yuzu CA did not issue could be matched as well as one in `ca_issued` if customer-issued agent certificates are ever built. A fingerprint alone is never proof: the server matches it to a leaf it holds and re-verifies that leaf (chain, validity, revocation, identity, tenant) every time, and an unmatched fingerprint is no proof. The fingerprint is an ADDED protocol field; the certificate and marker fields stay, gateway-authoritative and overwritten unconditionally as today.
6. **Agents that connect straight to the server get the same posture.** *(Replaces "Per-agent mTLS (PR3)": bootstrap on one port that requests but does not require, gradual enforcement, and the session plus peer-IP fallback for a not-yet-provisioned agent.)* The server's direct listener enforces invariants 1 to 5 itself: the classes, the policy, the expired-leaf exception and the limits. There is no fallback.
7. **ML-DSA-65 on every certificate of a gRPC hop, and on the CAs that issue them.** *(Edits the signer clauses; does not invert them.)* Every signing site (leaves, CSRs, CRLs, the agent's CSR) passes no digest for an ML-DSA key; a digest chosen from the key's size makes OpenSSL refuse. The browser-facing HTTPS leaf and code-signing leaves stay classical: `subject_key_meets_code_signing_floor` is not widened by this update (that goes through the artifact-signature row). An ML-DSA-65 Yuzu intermediate under a customer's classical root is allowed, and shown as not fully post-quantum.
8. **A customer CA anchors enrollment proofs only, never a connection, and only when registered for that purpose.** *(New; ADR-0077 section 7, W3. A narrow exception to "a registered CA is never a trust anchor", which the registered-CRL-source row keeps for every other use.)* For route B's computer-certificate proof, a classical customer issuing CA registered only through the registered-CRL-source path (admin-only in both RBAC states, not grantable, with that row's other invariants) with the explicit enrollment-proof-anchor purpose (a CA registered only as a CRL source never anchors a proof; governance review of 2026-12-06, to be confirmed at the wave 0 sign-off) may chain the certificate a machine signs its enrollment with, with that CA's CRL checked and fail-closed when stale. It never enters a trust store any TLS stack uses, and no listener, gateway or verifier admits a peer by it. Every agent leaf stays Yuzu-issued through `sign_agent_csr`; there are no customer-issued agent certificates (subordinate mode is the only customer-rooted trust). The Kerberos proof's keytab is a secret under ADR-0010 custody, AES-only and rotated, and is never in a log or a plain column.
9. **A second bootstrap issuance path: the kept credential's refresh.** *(New; ADR-0077 section 4; the design of a sub-slice of S6, for its review to confirm.)* The server issues a refreshed bootstrap certificate only on an agent's own agent-class session, through the package path (never `sign_agent_csr`), for a key the agent made, never for an id that is denied, quarantined or decommissioned or under a revoked package. A deny, quarantine or decommission revokes, by serial, every bootstrap certificate refresh issued to that agent, from the write path (or the quarantine reconciler), never only when the agent reconnects, with a durable revoke-owed marker, in the CA schema, committed in the same transaction as that write through an ADR-0012 section 3 query owner (for decommission, as the cascade's first committed step) and retried until the revoke commits; issuance, that revoke and a package revocation's sweep are serialised by one Postgres per-agent advisory lock taken by each, never by a transaction alone or an in-process lock; an unreadable containment state refuses the refresh; a revoked held serial counts as due only as recorded for that id, never as the agent reports it; a package revocation revokes every refreshed certificate issued under it, and retiring a package revokes nothing; accepting the enrollment of a new id (approval, token or auto-approval) that presented another id's refreshed certificate (verified by the server on that `Register`, never the agent's word) owes that serial's revoke in the transaction that accepts the enrollment, run under the issuing id's lock (no path takes two agents' locks at once). Issuance runs after registration, never inside `Register`.

**Unchanged by this update:** the private key is never in the database; `sign_agent_csr` is the single signer for `Register` and `ProxyRegister`, server-chosen subject, SAN and EKU, CSR ignored (only the key type changes); `CaStore::publish_next_crl` is the single CRL publisher (only the signer's key type changes); the revoked set is append-only; `is_revoked()` fails closed; the management port's `check_mgmt_peer/1` stays the sole fan-out gate (its CRL becomes ML-DSA-signed, and a pin is still the SPKI SHA-256). **Added on 2026-12-06, when Nathan Dornbrook decided the signed issuance batches (decision 135):** a delegated batch signer, a separate certificate class carrying only the batch-signing extended key usage, issued by the issuing intermediate through its own path (never `sign_agent_csr` or the package path), short-lived and rotated, used only to sign the daily issuance batches (ADR-0053, update of 2026-12-06).

**"Not covered, by design" (WP01, above) after the flip:** `--no-tls` and plain TLS without a client CA cease to exist (invariant 2); an expired leaf is covered by invariant 3 for its own agent, and invariant 4 keeps a package holder off a lapsed enrolled id; agents carrying customer-issued certificates are not offered (invariant 8). **Not covered until S6 adds a row:** today `decide_reregistration` returns `NoLeafOnRecord` for an enrolled id with no live and no revoked-unexpired leaf, and that outcome is admitted; invariant 4's refusal for a lapsed id needs a new row in the decision, and the flip may not merge before it (governance review of 2026-12-06, to be confirmed at the wave 0 sign-off).

### Update (2026-12-08): ML-DSA deferred; certificates stay classical, the hybrid key exchange stays

On 2026-12-08 Nathan Dornbrook dropped ML-DSA from the mandate until Microsoft supports it more widely, and kept ML-KEM (ADR-0074, "Update (2026-12-08): ML-DSA deferred; classical certificates, ML-KEM key exchange"). The invariants of 2026-12-06 bind as stated there, with these readings:

- **Invariant 2:** "ML-DSA-65 leaves on both sides" reads "ECDSA P-256 leaves on both sides, under the ECDSA P-384 CA" *(→ 2026-12-08, later: agent leaves move to P-384, pending a measurement; "Update (2026-12-08, later): no P-256 CA key, P-384 agent leaves, the hybrid-group evaluation" below)* *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; "Update (2026-12-09, after the measurement)" below)*, and "refuses classical peers only from the flip" reads "refuses peers without TLS 1.3 and `X25519MLKEM768`, or, on hops that do not already require one, without a verified client certificate, only from the flip" (an ECDSA certificate is not a classical peer in that sense); `:50063` and the gateway-upstream service keep requiring and verifying a client certificate throughout. TLS 1.3 only, `X25519MLKEM768` only and the client certificate required and verified on every hop are unchanged.
- **Invariant 7 is replaced by:** *Certificates use the CA's classical algorithm, and nothing assumes it.* A Yuzu-generated root and the issuing intermediate are ECDSA P-384 (the intermediate's curve as currently specified, pending ADR-0074's open point; in subordinate mode the root is the customer's RSA or ECDSA root) and every leaf on a gRPC hop is ECDSA P-256, as the CA issues today *(→ 2026-12-08, later: the intermediate is P-384, decided; agent leaves move to P-384 pending a handshake-CPU measurement; the other leaves are open; ADR-0074, "Update (2026-12-08, later): response to the reported elliptic-curve weakness")* *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; "Update (2026-12-09, after the measurement)" below)* *(→ 2026-12-09: the other leaves on a gRPC hop move to P-384 too; "Update (2026-12-09)" below)*. Every signing site chooses its digest from the key's type, never its size; key types are an extensible set, and every test that issues, verifies, pins or stores a certificate covers more than one key type, at least one of them not ECDSA and signing with no separate digest (Ed25519); each TLS stack's signature algorithms on the gRPC hops are stated explicitly (on OTP, both `signature_algs` and `signature_algs_cert`); every signer and verifier accepts only its configured key types and refuses any other, fail closed; stored formats are sized for an ML-DSA-65 certificate now, while pre-authentication size limits stay parameters raised only when ML-DSA is re-adopted. Re-adding ML-DSA is a new owner decision, gated on Microsoft's support and re-tested in the Windows lab. The browser-facing HTTPS leaf and code signing stay classical, and `subject_key_meets_code_signing_floor` is not widened.
- **"Unchanged by this update":** the signer's and the CRL publisher's key type does not change (it stays ECDSA P-384), and the management port's CRL stays ECDSA-signed.
- **Invariants 1, 3 to 6, 8 and 9 are unchanged,** including mandatory mutual TLS on `:50051`, enrollment included.

### Update (2026-12-08, later): no P-256 Yuzu CA key, P-384 agent leaves, the hybrid-group evaluation

Later on 2026-12-08 Nathan Dornbrook decided how Yuzu responds to a reported elliptic-curve weakness. A weakness in elliptic-curve cryptography found by AI models was reported in a joint OpenAI and Anthropic statement of 2026-12-05. These are reported claims, not facts: which curves are affected has not been disclosed, no public practical break of P-256 or Curve25519 exists, Chrome reportedly intends to stop trusting P-256 certificate-authority keys from 2027-03-15, Mozilla is reportedly evaluating the same, and an NSA advisory reportedly urges a faster move to post-quantum cryptography (sources and the uncertainty: ADR-0074, "Update (2026-12-08, later): response to the reported elliptic-curve weakness"). Invariant 7 as replaced above binds with these readings:

- **No Yuzu CA key is P-256.** A Yuzu-generated root and the issuing intermediate are ECDSA P-384, decided; the P-256 intermediate is withdrawn. Whether a customer's root in subordinate mode may be P-256 is open (ADR-0074). *(→ 2026-12-09: closed: it may, with a startup warning; "Update (2026-12-09)" below)*
- **Agent leaves (and the enrollment package's bootstrap certificate) move from ECDSA P-256 to ECDSA P-384,** subject to a handshake-CPU measurement on rocky9 (queued). *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; "Update (2026-12-09, after the measurement)" below)* Whether gateway, server and management-port leaves move too is open *(→ 2026-12-09: closed: they move too; "Update (2026-12-09)" below)*. Each TLS stack's signature-algorithm list names the CertificateVerify algorithm of every leaf curve in service (`ecdsa_secp384r1_sha384` once agent leaves move, `ecdsa_secp256r1_sha256` while any leaf is P-256). `ecdsa_secp256r1_sha256` is never accepted for a Yuzu CA's signature (a customer root in subordinate mode is the open point above) *(→ 2026-12-09: closed: it may be P-256, and in such an install the lists no longer enforce this; "Update (2026-12-09)" below)*: through the lists that needs `signature_algs_cert` set separately where a stack can (OTP can; gRPC's credentials and the kTLS NIF are for ADR-0074's S3 and S5 to state), since TLS 1.3 otherwise falls back to `signature_algs` for the chain, so the control that does not depend on the lists is each signer's and verifier's issuer-key-type check. ADR-0074's S7 owns the move, and the first renewal after it makes a new P-384 key pair. Until the gateway, server and management-port leaves are decided they stay P-256 *(→ 2026-12-09: decided: they move to P-384, and are P-256 until ADR-0074's S7 replaces them; "Update (2026-12-09)" below)*, and they carry the larger risk if the weakness reaches P-256: the server's `:50063` client leaf (each replica's, in an HA install) is what `check_mgmt_peer` admits before fleet command fan-out.
- **`X25519MLKEM768` only stays** (invariant 2), so a session stays protected if X25519 weakens; `SecP384r1MLKEM1024` is evaluated alongside it, and nothing changes until the owner decides. *(→ 2026-12-09: confirmed: not adopted until it has been measured; "Update (2026-12-09)" below)* *(→ 2026-12-09, after the measurement: not the default group; it stays a configurable choice; "Update (2026-12-09, after the measurement)" below)*
- **ML-DSA stays deferred, with a revisit trigger:** any official confirmation that the weakness affects P-256 or P-384, or Microsoft shipping broad ML-DSA support.
- **Crypto-agility is essential, not only desirable:** no certificate algorithm is fixed anywhere, so a weakness in a deployed curve is answered by configuration and re-issuance; the key-type-parameterised tests cover P-384 leaves as well as P-256 and Ed25519.
- **Today's shipped behaviour is unchanged** (P-384 root, P-256 leaves, the "Algorithm policy" line at the top); this binds the ADR-0074 slices.

### Update (2026-12-09): P-384 on every Yuzu-issued gRPC leaf, a customer root may be P-256, the second hybrid group measured first

On 2026-12-09 Nathan Dornbrook decided the three points that ADR-0074's later update of 2026-12-08 left open for him (ADR-0074, "Update (2026-12-09): elliptic-curve follow-ups"). Invariant 7 as replaced above binds with these further readings:

- **The gateway's and the server's own leaves move from ECDSA P-256 to ECDSA P-384 with the agent leaves** (the two certificates on `:50063` are these same leaves), subject to the same handshake-CPU measurement on rocky9; if it breaks ADR-0074's reconnect budget the question returns to the owner. *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; "Update (2026-12-09, after the measurement)" below)* After ADR-0074's S7, every certificate Yuzu issues on a gRPC hop is ECDSA P-384, and each TLS stack's signature-algorithm list names `ecdsa_secp384r1_sha384` alone for CertificateVerify once no P-256 leaf issued before the move is still accepted (in an install with no P-256 key in a customer's chain; the next bullet). Until S7 replaces them these leaves are P-256, as shipped, and a superseded P-256 leaf stays admissible until it has expired or is revoked with the revocation enforced at the verifier (where a pin is configured, also until that pin is replaced): S7 states how each is ended, and re-pins both directions (a gateway with a pin configured, and the server's gateway-peer pin, which is fixed at boot). Whether the browser-facing HTTPS leaf and the code-signing leaves follow is open (ADR-0074). *(→ 2026-12-09, later: the HTTPS leaf moves to P-384 too; code-signing certificates are not covered, and their key-type floor stays open as a separate decision; ADR-0074, "Update (2026-12-09, later): the follow-ups confirmed")*
- **"No Yuzu CA key is P-256" is a rule about the keys Yuzu generates. A customer's root in subordinate mode may be an ECDSA P-256 key,** and when it is, the server and the gateway each log a loud warning at startup that names the curve and the reason; it is to fire once for each P-256 CA certificate found in any trust source each is configured with, a customer's own intermediates included (confirmed by the owner later on 2026-12-09; ADR-0074, "Update (2026-12-09, later): the follow-ups confirmed"). In such an install each stack's certificate signature-algorithm list also names the algorithm that key signed the next certificate with (`ecdsa_secp256r1_sha256` for an ecdsa-with-SHA256 signature). A list cannot tell a customer's signature from a Yuzu CA's, so there the lists no longer keep `ecdsa_secp256r1_sha256` from a Yuzu CA's signature or refuse a P-256 leaf: the control is each signer's and verifier's key-type check, which admits a P-256 CA key only above Yuzu's issuing intermediate in that install's configured chain. **The warning is not implemented:** today `import_subordinate_chain` checks that the uploaded intermediate is a CA, carries the install's own CA key and verifies to the uploaded parent chain, and checks no key type in that chain; nothing at server or gateway startup inspects a CA certificate's curve (read at `DevNullLtd/Yuzu@988466a0f1`). So a customer's P-256 root is accepted silently today. ADR-0074 records the follow-up as owed (#10047) and carries the accepted-risk row.
- **`SecP384r1MLKEM1024` is not adopted until it has been measured** next to `X25519MLKEM768`; `X25519MLKEM768` only stays (invariant 2) until the owner decides on the numbers *(→ 2026-12-09, after the measurement: decided: not the default group; "Update (2026-12-09, after the measurement)" below)*.
- **Today's shipped behaviour is unchanged** (P-384 root, P-256 leaves, the "Algorithm policy" line at the top); this binds the ADR-0074 slices.

### Update (2026-12-09, after the measurement): P-384 leaves confirmed, `X25519MLKEM768` the default group

On 2026-12-09, after the handshake-cost measurement ran, Nathan Dornbrook confirmed the move of the leaves to ECDSA P-384, so the condition in the two updates above is discharged (measured: +0.36 to +0.42 ms of gateway CPU per reconnect, 6 to 7%, on the kTLS listener with `X25519MLKEM768`). `SecP384r1MLKEM1024` is not the default group: invariant 2's "`X25519MLKEM768` only" reads "`X25519MLKEM768` by default; an install may be configured for `SecP384r1MLKEM1024`, also a post-quantum hybrid group; a peer that offers no post-quantum hybrid group is still refused". Each stack is to offer and accept only the group or groups it is configured with, `X25519MLKEM768` alone by default, so a hop whose two ends share no configured group is to fail its handshake and is never to fall back to a group that one end was not configured for (ADR-0074's reading, to be confirmed). *(→ 2026-12-09, after the measurement, later: confirmed by the owner and made exact; next paragraph)* No such setting ships today. The 60-second reconnect budget was not demonstrated by that measurement and is open, and nothing here claims it is met (ADR-0074, "Update (2026-12-09, after the measurement): P-384 leaves confirmed, the reconnect budget open"). Today's shipped behaviour is unchanged.

Later on 2026-12-09 Nathan Dornbrook decided what "configured" means here (ADR-0074, "Update (2026-12-09, after the measurement, later): one sentence on the reconnect budget, and what a configured group means"): a client (agent to gateway, agent to server directly, gateway to server, server to gateway management) is to offer only its configured group, with no fallback to another, and a listener is to accept a configured list of groups, which by default holds `X25519MLKEM768` alone. This confirms the no-fallback reading above and makes it exact: a client has one group and a listener has a list. Moving an install to another group is done listener first: the new group is added to the list of every listener the clients connect to, then every client of those listeners is configured for it, then, once none of them offers the old group, the old group is removed from the lists. A client configured for a group that its listener does not list fails the handshake and does not fall back. The decision does not change the refusal of classical groups, nor when it starts: until the flip a stack may offer this policy and still accept classical peers (invariant 2, as the updates above read it), and the rule here governs which post-quantum hybrid group is offered and listed (ADR-0074's reading, to be confirmed). *(→ 2026-12-09, after the measurement, third decision: confirmed by Nathan Dornbrook on 2026-12-09, with the condition that a connection which completes on a classical group is to be counted and visible per hop before the flip; last paragraph below)* Under that reading the no-fallback rule is, before the flip, a rule about hybrid groups: a hop whose two ends are configured for different hybrid groups and both still accept classical peers does not fail its handshake, it completes on a classical group; the failure described here is seen only where classical groups are refused (the same reading). *(→ 2026-12-09, after the measurement, third decision: confirmed with it; last paragraph below)* That completion is not a way to change group: the hop has no post-quantum key exchange while it lasts, and it fails at the flip. No such setting ships today, and today's shipped behaviour is unchanged.

Later again on 2026-12-09 Nathan Dornbrook confirmed the reading above on when the rule binds, with one condition (ADR-0074, "Update (2026-12-09, after the measurement, third decision): the group rule binds from the flip, with a count of classical completions; a list may hold both groups for good"): the no-fallback rule binds to hybrid-only from the flip, and before it holds among hybrid groups; before the flip a connection that completes on a classical group is to be counted and visible per hop, with a closed label set (the hop, one of the four gRPC hops, and the class of the negotiated group, never a peer identity), so that a mismatch of groups cannot stay hidden until the flip turns it into an outage. A TLS 1.2 connection is to be counted too, and never as post-quantum hybrid. ADR-0074 places the count with its slices S3, S4 and S5, each for its own listeners, and makes it an entry condition of S8; the check each install makes before the flip is ADR-0074's reading, to be confirmed. *(→ 2026-12-10: decided by Nathan Dornbrook on 2026-12-10: the count is an entry condition of the flip (S8), checked on each install, and each of S3, S4 and S5 builds it before the flip; ADR-0074, "Update (2026-12-10)")* He also decided that a listener's list may hold both hybrid groups for good, as the operator's choice; the default stays `X25519MLKEM768` alone, and a client still offers exactly one. No such setting or count ships today, and today's shipped behaviour is unchanged.
