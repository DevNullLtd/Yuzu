# ADR-0081: Agent proof of key possession at registration, independent of the TLS hop

- **Status:** Proposed. It stays Proposed after merge until the `security-guardian`, `architect`
  and `gateway-erlang` reviews named under Deciders are recorded as passed. Owner decisions 1 to 4
  below are taken; the ADR-0074 S8 question under "Open questions" is not.
- **Date:** 2026-12-29
- **Authors:** Nathan Dornbrook (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner, after `security-guardian`, `architect`, `gateway-erlang` and
  `cpp-safety` review.
- **Related:** `server/core/src/agent_reregistration_gate.hpp` and
  `agent_reregistration_apply.hpp` (the one re-registration decision, WP01);
  `docs/pki-architecture.md` "Catastrophic invariants"; ADR-0053 (`ca_store`); ADR-0074 D5, item 1
  ("Per session": the per-session agent signature), S6 and S8;
  `docs/adr/0077-enrollment-packages-and-bootstrap-credential.md` (its enrollment challenge; open
  PR #11140 renumbers it 0080); ADR-0010 (secrets at rest); ADR-0012 (server store contract);
  ADR-2002 (several servers); `docs/clock-guarded-retention.md`; `docs/user-manual/gateway.md`
  "Client addresses behind a proxy".

## Context

When an agent whose id is already enrolled registers again, the server decides whether the caller
is that agent (`decide_reregistration`). Under `--agent-reregistration-proof=enforce` it admits
the caller only with one of these proofs:

1. the agent's current Yuzu-issued leaf, seen on the TLS connection: by the server on the direct
   path, or by the gateway on a witnessing listener (`gateway_attested_peer_cert_pem`);
2. a fresh single-use enrolment token.

A third case, a CSR signed with the key of a live leaf, proves the caller holds the key, but a CSR
carries no nonce and can be copied, so it only earns a resend of the recorded certificate and never
a session.

Proof 1 depends on the TLS session reaching a Yuzu component unbroken. Some deployments put a proxy
in front of the gateway that terminates TLS: a Kubernetes or OpenShift ingress router in
re-encrypt or edge mode, or a load balancer that inspects traffic. There, the certificate the
gateway sees is the proxy's, the gateway cannot witness the agent's leaf, and every re-registration
of a certificate-holding agent reads `unattested_gateway`. `enforce` then refuses every agent, so
such a deployment can only run `audit`.

| Agent edge | Proof 1 works? | Needs this ADR? |
|---|---|---|
| Direct to the server, or to a gateway with no proxy | yes | no |
| L4 load balancer, or an OpenShift **passthrough** route, to a gateway listener with `witness_client_cert => true` | yes | no |
| A proxy that terminates TLS: OpenShift **re-encrypt** or **edge** route, an inspecting load balancer | no | **yes** |

ADR-0074 D5, item 1 already commits Yuzu to an application-layer proof: "the agent signs a
server-issued challenge at the start of every session with its own key". Neither it nor S6's
enrollment challenge is built. This ADR builds the registration-time proof for the third row
above. D5 item 1's in-session challenge and S6's enrollment challenge, when they land, may reuse
this ADR's nonce layout and spent store, each with its own domain string; whether they do is
settled with those slices (both ADRs are Proposed), not here.

## Decision

The agent proves possession of its leaf's private key **inside the registration request**, by
signing a fresh, single-use, server-issued challenge. The server verifies the signature against a
live leaf it has on record for that agent id.

What this buys, stated at its true strength:

- A party that is **not** on the path between the agent and the server cannot register as the agent
  without the agent's private key, whichever proxy decrypted the connection.
- A party that **is** on the path (the terminating proxy, or a compromised gateway) cannot create a
  proof, but it can **relay** one: it can hand the agent a challenge it fetched itself, keep the
  signed `Register`, and present it on its own connection. Behind a terminating proxy nothing can
  bind the proof to the agent's channel. Such a party already reads and can alter the whole
  session, so this adds no capability it lacks, but the proof is not a defence against it.
- The gateway remains trusted for proof 1 (the witnessed leaf): this ADR does not change that.

### D1. Two steps: ask for a challenge, then register with a signature

1. An agent that holds a usable leaf (`CertState` `Valid` or `NeedsRenew`) calls a new unary RPC,
   `AgentService.GetRegistrationChallenge`, naming its agent id, **once per `Register` attempt**,
   after the channel is built or rebuilt and immediately before the `Register`. A challenge is never
   reused, so a retry after a lost answer never reads `proof_replayed`.
2. The server answers with a challenge (D3).
3. The agent signs the proof statement (D2) with the private key of the leaf it presents: at a
   renewal, the current (older) leaf's key, with the CSR bound; on the `Register` that follows an
   issuance, the new leaf's key, with no CSR.
4. The agent sends `Register` with a new `RegistrationProof` message carrying the challenge, that
   leaf's certificate (DER) and the signature. The server verifies it inside the gate (D4).

An agent with no leaf (first enrolment, expired leaf) skips step 1, as it has nothing to sign with.

**Compatibility.** Old agents never call the RPC and send no proof, so their outcomes are exactly
today's. A gateway that predates the new fields drops them: gpb (4.21.7, as built) silently
discards an unknown field on decode, and the gateway re-encodes the decoded map for `ProxyRegister`
(verified on a scratch decode in review). An old gateway answers `UNIMPLEMENTED` for the new method.
**On any failure of step 1** (`UNIMPLEMENTED`, `UNAVAILABLE`, `RESOURCE_EXHAUSTED`, a deadline, a
malformed answer) the agent registers without a proof, logs it once per process, and keeps its
existing jittered exponential backoff. Every version mismatch therefore fails to "no proof", never
to "proved".

### D2. What is signed

A byte string with a fixed layout, built identically by the agent and the server:

```
"yuzu-registration-proof-v1" 0x00
len16(agent_id)  agent_id                  (UTF-8, the id the request claims)
len16(nonce)     nonce                     (the challenge, as issued)
32 bytes         SHA-256(leaf DER)         (the leaf whose key signs)
32 bytes         SHA-256(csr_pem)          (the request's own csr_pem; all zero when it has none)
```

- The **domain string** stops a signature made for any other purpose with the same key (a CSR, a
  TLS CertificateVerify, ADR-0074 D5 item 1's later per-session signature, which uses its own
  string) from being presented as this proof, and versions the layout.
- **Binding the CSR** stops a relaying party from replacing the CSR in a request whose proof it
  copied, so a renewal cannot be redirected to a key the relayer chose. The server hashes the CSR
  it actually received, never a value the request states.
- The install is bound through the leaf: D4 step 3 checks it chains to this install's CA root.
  Tenant binding (ADR-0074 D3) is added to the statement, as a new version, when tenants exist.

Signature: ECDSA with SHA-256 for a P-256 leaf, SHA-384 for P-384 (the curve decides the hash,
never the request). Other key types are refused (`unsupported_key`). The agent signs through
OpenSSL `EVP_DigestSign` with the key it already loads for TLS: the provisioned key file, or the key
the Windows certificate store reader already returns. Non-exportable and hardware keys are out of
scope (owner decision 4).

### D3. The challenge: stateless to issue, single use to spend, judged on the database clock

An unauthenticated caller can ask for challenges, so issuing one writes nothing and reads nothing
from the database. Only a verified proof writes a row. Every time decision is made by the database
clock, never a replica's: the DB-clock authority rule of #3715 (`docs/auth-architecture.md`,
AuthDB invariants).

- **Issue.** `nonce = random(16) || not_after_ms(8) || HMAC-SHA256(K, "chal-v1" || agent_id ||
  random || not_after_ms)`. `not_after_ms` is the database's time plus 60 s, computed from the
  replica's monotonic clock and the database-clock offset the replica measures on its key refresh
  timer (below); it is still only a claim, checked at spend time. The answer has the same shape
  whether or not the id exists or has a leaf, so there is no oracle. When `K` is not in memory the
  RPC answers `UNAVAILABLE`, never a challenge under a guessed key.
- **Spend.** One statement, after the signature verifies (D4):
  `INSERT INTO registration_proof_spent (nonce_id, agent_id, not_after)
   SELECT $1, $2, to_timestamp($3/1000.0)
   WHERE to_timestamp($3/1000.0) > now()
     AND to_timestamp($3/1000.0) <= now() + interval '60 seconds' + <skew_allowance>`.
  Zero rows means expired or minted too far ahead; a unique violation means already spent
  (`proof_replayed`). The skew allowance is a named constant (30 s), so even a holder of `K`
  cannot mint a long-lived challenge.
- **Prune.** A `ReplicaSafe` job (`background_jobs.hpp`, job id `registration_proof_spent.prune`),
  every 60 s on every replica, deletes rows with `not_after < now() - <prune_margin>` (10 min,
  larger than the skew allowance) on the database clock, in capped batches of 10,000 rows per
  statement, at most 20 batches per pass, each batch selecting its rows with `FOR UPDATE SKIP
  LOCKED` over an index on `not_after`, so passes on several replicas take different rows instead of
  waiting on each other. The delete is idempotent and takes no advisory lock (deliberately,
  recorded below). A row is never pruned while any replica could still accept its challenge.
- **Retention decisions** (recorded in `docs/clock-guarded-retention.md`'s per-store adoption
  register when built): the cutoff is each row's own authored `not_after`, read against the
  database clock, so a forward clock step deletes only rows that are already unspendable and a
  backward step only delays the prune. The persisted-reading, sanitising and suppression parts are
  declined for that reason. The table is operational replay state, not audit evidence (the audit
  rows of D4 are the evidence), so its horizon is short by design. A stalled prune is visible
  through `yuzu_register_proof_prune_lag_seconds` and its alert. Residual: a database clock that
  steps backward by more than the prune margin can re-admit a pruned challenge within a band of 90 s
  (lifetime plus skew allowance); the database clock is the authority for every control that uses
  it, and this is the same residual.
- **Size.** Live rows are about (proven reconnects per second) × (60 s + 30 s + 10 min + 60 s):
  about 5,700 at 5,000 agents reconnecting within a minute, about 1.3 million at ADR-0074 D14's
  1,667/s sustained for 13 minutes. Each row is under 100 bytes.
- **The key `K`.** One install-wide key, held in Postgres through `SecretCodec` (ADR-0010; a secret
  column, reviewed by `security-guardian`). First boot follows the `try_insert_root` contract of the
  install CA: insert if absent, and a replica that loses the race re-reads and adopts the stored
  key, never keeps its own. Each replica holds the keys in memory and re-reads them every 10 s (the
  same read measures the database-clock offset), so issuing and checking challenges survives a
  database blip and costs no database read. A challenge verifies under any key the replica holds.
  A replica whose last good read is older than 60 s treats `K` as not in memory (`UNAVAILABLE`,
  `cause=proof_key`), so a partitioned replica never keeps a key a rotation retired. A refresh that
  finds no key row (a database failover that lost the first-boot insert) does not create one
  outside the first-boot path at once: it alerts, and if the row is still absent once its keys have
  aged out it runs the first-boot insert-if-absent again (audited as `.recreated`), so a failover
  that lost the row heals itself; challenges issued under the lost key read `bad_mac` and their
  agents retry with a fresh challenge.
- **Rotation.** The leader rotates `K` every 30 days (`FencedLeaderOnly`, job id
  `registration_proof_key.rotate`), in stages, each write a compare-and-swap on a key generation
  number so two rotations never interleave: first a `next` key is published and accepted for
  checking but not yet used to issue; after at least the maximum key age plus one refresh interval
  (70 s) it becomes current and the old
  current becomes previous; the previous key is dropped after one lifetime plus the skew allowance
  plus one refresh interval, on the database clock. So no replica ever checks a challenge under a key
  it has not yet read. Creation, adoption by a losing replica, each rotation stage and drop write an
  audit row (`registration_proof.key.created`, `.adopted`, `.rotated`, `.dropped`). A suspected
  compromise of `K` lets its holder mint challenges for any id, but not forge a proof; the response
  is a forced rotation. The operator surface for a forced rotation is not in this ADR: when added,
  it carries a REST and MCP twin with audit (ADR-1005) and uses the same compare-and-swap; until
  then the runbook is to restart one replica with a one-shot rotate flag (named at implementation),
  which also goes through the compare-and-swap.
- **Owner.** The key and the spent table belong to one store, `RegistrationProofStore`, under the
  ADR-0012 contract: fail-closed construction (it joins `failed_stores` at boot), its own schema and
  migrations, named in the substrate row and `docs/postgres-migration-ladder.md`. A runtime failure
  of the store does not flip `/readyz` (every replica shares the one Postgres, so it would take the
  operator surface down with the agent path, and `pg_reachable` already covers a primary outage);
  it is reported as degraded and by the alerts of D8.

### D4. Verification, inside the one gate

Verification runs in `apply_reregistration_gate` (`agent_reregistration_apply.hpp`), which already
sets `csr_matches_live_leaf`; a handler never sets `key_proves_identity` itself. So the gate stays
the ONE decision for `Register` and `ProxyRegister`. It runs only when the certificate does not
already prove the identity (no spend insert, no signature check when `cert_proves_identity` is
true), in this order:

1. The proof is well formed and size-bounded (signature at most 132 bytes, certificate at most
   4 KiB).
2. The challenge's HMAC verifies under a key the replica holds (constant time) and names this agent
   id.
3. The certificate in the proof parses, names this agent id the way Yuzu agent leaves do, has an
   accepted key type, is inside its validity period widened by the 30 s skew allowance (the database
   clock decides at step 6.2), and chains to this install's CA root, the same anchor
   `attested_leaf_proves_identity` uses (`agent_ca_cert_pem_`, never the TLS layer's multi-CA
   bundle, which may hold foreign CAs), checked in memory through one shared accessor. So the key
   proof and proof 1 trust exactly the same anchor. No CA rollover set exists today; when one is
   added it is added to that accessor, and both proofs follow it. No database
   read happens here. A certificate is public, so carrying it costs the agent nothing.
4. The signature verifies over D2's statement (which binds the certificate's SHA-256) with that
   certificate's public key.
5. Only now, with a valid signature in hand, does the database see the proof. A junk proof costs the
   server a parse of at most 4 KiB of DER and two ECDSA verifications (the chain and the statement,
   roughly 100 to 200 µs) and no database work. A challenge is spent only on success, so one valid
   challenge can carry many junk `Register` attempts for its 60 s: this cost is per `Register`,
   bounded by `Register` admission (D5), not by the challenge limit. Each replica stops verifying
   a nonce after 3 failed verifications (in memory, bounded by the nonce lifetime). There is no leaf
   cache and no read limiter.
6. The transaction, on one pooled connection, through the cross-store owner named below:
   1. take the per-agent advisory lock `pg_try_advisory_xact_lock(hashtextextended('ca_agent_leaf:'
      || agent_id, 0))`, the lock `CaStore::revoke_older_agent_leaves` already takes, retrying for at
      most 2 s; a lock not taken in time is `LookupFailed` (`cause=proof_spent`);
   2. read the leaf's `ca_issued` row by its SHA-256 and agent id: it must be active, unexpired on
      the database clock, `purpose = 'agent'`, and not retired (below). A row that is absent or
      revoked is `no_matching_leaf`; one that is retired is `retired_leaf`;
   3. the spend statement (D3);
   4. the proven-leaf bookkeeping below;
   5. the issuance decision and, when it issues, the recording of an already-signed leaf
      (`record_issued`), all on this same connection.

   Any failure rolls the whole transaction back, so nothing is stamped, retired, spent or recorded,
   and is `LookupFailed` (`cause=proof_spent`); the next proof retries it. A connection not
   acquired within the pool's acquire timeout is the same. The transaction does no disk, key or
   network work and takes no second lease (ADR-0012 rules 2(b) and 2(c)): every `CaStore` read it
   needs is a variant that takes the caller's connection, and its audit row is written after commit.
   At ADR-0074 D14's 1,667/s with a 50 ms p99 it holds about 80 connections; the pool is sized for
   that and the storm test measures it.

**Issuance is split: sign outside, record under the lock, on every path.** Today `sign_agent_csr`
(the single signer) takes no lock; only the token re-enrolment revoke does (`ca_store.cpp`,
residual #8254), and it reads the root and the revoked set, loads the CA key through `KeyProvider`
(disk, or network for a remote provider), signs, records and audits, each on its own lease. The
implementation splits it, on the certificate path and the token path too:

1. **Sign, holding no lease and no lock.** The server-chosen subject, SAN and EKU (the CSR's are
   still ignored), a fresh random serial, the `KeyProvider` load and the signature. A slow or failing
   key provider therefore holds no connection and no lock; signing is bounded by its own timeout
   (5 s) and its own concurrency cap (64 per replica, so a renewal wave cannot hold every worker),
   and a timeout or a full cap is `LookupFailed` (`cause=ca_signer`). A leaf signed and never
   recorded is never sent (the answer is built only after commit, pinned by a test), and on the key
   path no row means `no_matching_leaf`. It is not, however, refused by TLS: `is_revoked` looks only
   for revoked rows, so a CA-signed serial with no row reads as not revoked. That is harmless while
   such a leaf never leaves the server (only the CSR's key holder could use it), and the
   implementation makes the agent-leaf admission refuse an agent-purpose serial with no row, closing
   it outright. Until then a discarded signed leaf is valid by its chain until it expires, so it
   never leaves the process and is never logged.
2. **Record under the lock**, in the transaction above: re-check that the issuance decision still
   holds (the proving leaf is still the newest proven live leaf, and nothing else was recorded for
   the agent since the decision), run today's revoked-identity check (`sign_agent_csr`'s HIGH-2) and
   the agent DENY check on this connection under the lock, as ADR-0074 D6 requires of issuance, and
   insert the row. A revocation or DENY that commits while the leaf was being signed is therefore
   seen here. If it no longer holds, the signed leaf is
   discarded and the answer is `accepted` without a certificate.
3. **Audit after commit**, as today.

What today's signer does stays, placed explicitly: the CSR size cap (`kMaxCsrPemBytes`) and the
`not_after` clamp to the root's `not_after` stay in step 1; the root and its `key_ref` come from the
in-memory anchor in step 1 (no database read), and step 2 re-checks that the root is unchanged; the
per-agent 30 s issuance interval is checked before step 1 and stamped only after commit; and the
`ca.cert.reissue_blocked` audit row and metric move with the HIGH-2 check and are written after the
rollback. The refusal of an agent-purpose serial with no row is folded into `is_revoked`'s existing
per-accept query, so the mTLS accept path gains no second database read.

So issuance, retirement and the proven-leaf stamp are serialised per agent across replicas, and the
signing work is outside every transaction. This is a change to the single signer, under the PKI row;
the lock order against today's `ca_store` writers is tested at implementation.

**Cross-store owner.** Step 6 writes `registration_proof_spent` (owned by
`RegistrationProofStore`) and `ca_issued` (owned by `CaStore`) in one transaction, so it goes
through one named ADR-0012 cross-store owner, `RegistrationProofAdmissionOwner`, valid only while
both stores share one PgPool. Its lock order is: the advisory lock, then the `ca_issued` rows, then
the spend insert. Its `ca_issued` writes are `CaStore` methods that take the caller's transaction.
It is listed in the substrate row.

**Renewal: a new leaf counts once the agent proves it holds it.** A leaf the server issued is
*unproven* until a key proof first proves possession of it; that proof, inside step 6's
transaction and before the issuance decision, sets `first_proven_at` on the leaf's `ca_issued` row
(database clock; a new, nullable column, NULL meaning unproven, no backfill; the update is guarded
`WHERE status = 'active'`, so the append-only revoked-row trigger never fires). In the same
transaction:

- **Retirement:** every older live leaf of that agent gets `retired_at` set (a second new, nullable
  column). A retired leaf is **not revoked**: it stays out of the CRL, and the TLS layer and proof 1
  still admit it exactly as today; this ADR's key proof refuses it (step 6). Issuance refuses it on
  every path (below), and a proof 1 that presents a retired leaf is counted and alerted
  (`retired_leaf_presented`, counted per presentation but alerted once per serial per day), because
  it is either a restored agent or a stolen key. So the CRL and
  TLS admission do not change, and ADR-0074 D6's plan for two valid leaves after a renewal
  and its renewal generation counter stay its own decision; when D6 lands, its rule replaces this
  one for both proofs.
- **Issuance:** on every path (key proof, proof 1, token re-enrolment excepted), a CSR is refused
  when the leaf that proves the caller is retired, and on the key path it is honoured only when the
  proving leaf is, after that stamp, the newest proven live leaf. Because older leaves were just retired, that holds unless a newer leaf was proven
  earlier, which means the caller holds a superseded key (an agent restored from a backup, or a
  stolen key): then nothing is issued. When a renewal is issued, any unproven leaf newer than the
  proving leaf (an answer that never reached the agent) is retired the same way.
- **Upgrade:** an id that holds several live leaves, none yet proven (normal today, since a renewal
  never revokes the older leaf), may be stamped only through its newest live leaf (by `issued_at`,
  database clock). A key proof with an older unproven leaf is admitted, stamps nothing, retires
  nothing and issues nothing (counted `older_unproven`), so a holder of an old key (a backup or a
  stolen key) cannot win the first stamp and retire the real leaf. No CRL entry is written, so there
  is no revocation spike. The residual: an agent whose newest leaf is an orphan from before the
  upgrade (an answer that never arrived) cannot renew by key proof until that orphan expires or a
  token re-enrols it.

When nothing is issued, the server answers `accepted` without a certificate. The agent's existing
path then retries the same CSR up to `kMaxCsrAttempts` (5) times, at least 30 s apart, drops the CSR
and runs on its current leaf; renewal is considered again only at its next process start, so a leaf
that expires first needs a token. An agent restored from a backup holding a retired leaf reads
`retired_leaf` (a reason of its own, counted and alerted, because a proof with a retired key is
either a restored agent or a stolen key) and needs a single-use token; it sees only the uniform
refusal message, so it retries until one arrives. `server-admin.md` carries the runbook. A CSR made
with a retired leaf's key can still earn a resend of that retired certificate through
`recorded_leaf_for_csr`; that admits nobody (the certificate is public, and its next key proof reads
`retired_leaf`). Retired leaves still count toward the 8-leaf read and are shown as active on the
`/crypto` dashboard, with a retired marker. An agent restored from a backup on a direct or
witnessing listener is still admitted by proof 1 but can never renew; its CSR answer carries the
distinct refusal `renewal_superseded` (counted, and named in the runbook as "re-enrol this device
with a token"), so the operator can find it before its leaf expires, and the alert fires once per
serial per day rather than on every connection.

So an agent whose renewal answer was lost, or that restarted before saving the new leaf, still holds
the newest proven leaf and renews again; and the key of a leaf that a proven successor has replaced
no longer proves anything on the key path.

**Outcomes are split by cause**, as the gate header requires (a read failure is "NEVER folded into
no leaf"):

- A failure of steps 1 to 4, a leaf row refused at step 6.2, or zero rows / a unique violation at
  step 6.3's spend, is **no key proof**, with one of ten closed reason labels: `malformed`,
  `bad_mac`, `bad_certificate`, `no_matching_leaf`, `retired_leaf`, `bad_signature`, `expired`,
  `proof_replayed`, `unsupported_key`, `no_proof` (none sent). The outcome `older_unproven` is an
  admission, not a refusal.
- A failure to read `K` (or a `K` older than its maximum age, D3), or a database error, lock
  timeout or pool timeout in step 6's transaction is **`LookupFailed`**: answered `UNAVAILABLE`
  under `enforce`, and under `audit` counted as `lookup_failed`, never as an unproven
  re-registration. `lookup_failed` gains a `cause` label (`ca_store`, `proof_key`,
  `proof_spent`, `ca_signer`), seeded only on that outcome, so the existing alert and runbook
  name the right store.
- A challenge the server failed to issue (`K` not in memory, capacity shedding) is counted on the
  server (`yuzu_register_challenge_total{result}`); the alerts and the soak read that count, not an
  agent's report of it.

`ReregistrationEvidence` gains `key_proves_identity`. A key proof is admitted exactly where the
current-leaf proof is, including the revoked-identity exemption of the UP-5 case
(`has_revoked_unexpired && !proven`): step 6.2 already requires the proving leaf to be live and
unrevoked, the same condition the leaf-presenting path relies on. It is decided **before**
`RefuseUnattested`, because it needs nothing from the transport. When both proofs hold,
`ProvenByLeaf` wins, so direct-path counts do not move. The new outcome `ProvenByKey` (label
`proven_by_key`) joins the closed label set registered at server start, and every new label is
pre-seeded to zero.

**Audit.** Every re-registration writes one audit row, proven ones included: a new action,
`agent.reregistration_proven`, carrying the method (`leaf`, `key`, `token`), the proving leaf's
SHA-256, the gateway's observed peer and authenticated SPKI (gateway path), a SHA-256 of the
session id (never the id itself), and, when the admission issued a renewal, the new leaf's serial
and the serials it retired, so a key-proven renewal can be traced from one row. `lookup_failed`
gets its own audit result, and a failed key proof records its reason on the existing
`agent.reregistration_unproven` row. A replay admitted under `audit` without a proof writes an
`agent.reregistration_unproven` row with the result `replay_unproven`; a replay refused under
`enforce` writes the same row with `proof_required`. Rows are not sampled: one per re-registration.
That is about 5,000 rows per server restart at 5,000 agents, and about 1.3 million per 13-minute
storm at ADR-0074 D14's rate; the storm measurement checks that the audit store's capped retention
drain keeps up with that volume over its retention window. A failed
audit write does not refuse the registration (an audit outage would otherwise become a fleet
outage); it is counted (`yuzu_register_reregistration_audit_write_failures_total`) and alerted,
and a soak with any such failure is not a passing soak. The D6 soak is read from the audit table,
not from counters that reset on restart.

### D5. The gateway carries the proof; replays never rest on it

- `RegistrationProof` is agent-authored. The gateway passes it through unchanged, unlike the
  `gateway_*` fields it overwrites; it never logs it, and crash-report redaction covers it as it
  covers `register_req`.
- **Replays.** The gateway re-sends a stored `RegisterRequest` after a server restart, a replica
  loss or an owner restart. A proof in it would be spent or expired by then, so:
  1. The gateway removes `registration_proof` from the request before it stores it (one site,
     before `store_pending`, so the targeted replay, the full replay and the owner-restart
     re-presentation all read the stripped copy; pinned by a test).
  2. A replay runs the gate exactly as today, before the replay-adopt decision, so the revoked,
     denied and lookup checks all hold. A witnessed leaf in the stored request still proves.
  3. A replay that the gate would refuse for want of a proof is answered `FAILED_PRECONDITION`
     with the message "re-registration proof required; reconnect". The gateway disconnects the
     agent on it (as it does on `FAILED_PRECONDITION` today), records the replay outcome
     `proof_required` (not `superseded`, matched on the message, held as one shared constant on
     both sides) and logs it through `warn_limited`. The owner-restart re-presentation
     (`present_again`) maps it the same way. The agent reconnects and registers with a fresh
     challenge. Under `audit` the replay is admitted. In both modes the server counts it with the
     outcome `replay_unproven`, which the soak reading and the `YuzuAgentReregistrationRefused`
     alert exclude, so a routine server restart behind a proxy pages nobody.
  4. The server ignores `csr_pem` on a replay (a request presenting a session id) and issues no
     leaf from it.

  So after a server restart under `enforce` (including each step of a rolling upgrade or of the
  rollback in D6), every agent behind a terminating proxy reconnects once. The disconnects are
  paced by the gateway's replay concurrency (`upstream_replay_concurrency`, default 24); the
  owner-restart path is paced by register permits instead. Waiting live registrations are served
  before replays, so the reconnecting agents' `Register` calls slow the remaining replays, and the
  agents' own reconnect jitter spreads them. The acceptance bound is under Consequences.
- `GatewayUpstream` gains `ProxyGetRegistrationChallenge`. Under the gateway-upstream peer
  authorization row it is an explicit override calling `gateway_peer::decide` before delegating,
  with its own `rpc` label and test row. On the gateway it needs: a route table entry and handler
  (`get_registration_challenge/2`), the agent-id bound check before the upstream call,
  owner-admission shedding, its own regulator class with stated concurrency and queue bounds (so
  it does not take `Register` capacity in a storm), telemetry `rpc_name`, and crash redaction. It
  creates no session, so the per-connection session cap and heartbeat admission do not apply. A
  shed challenge, or any challenge the server cannot issue (a `K` outage included), means the agent
  registers without a proof; under `enforce` behind a terminating proxy that is a refusal of every
  reconnect for as long as it lasts, and the agent retries with backoff. That is why `K` unreadable
  and challenge-issuance failures are alerts (D8).
- **The breaker.** On this RPC only, `UNIMPLEMENTED`, `UNAVAILABLE` and `RESOURCE_EXHAUSTED` are
  neutral to the upstream breaker and are passed to the agent unchanged. The result is classified
  at the call site, because `record_result/3` does not know the method; the request-fault set is not
  widened for other RPCs. Without this, a gateway newer than one server replica, or a `K` outage,
  would open the breaker and take registration down.
- **Rate limiting.** `RegistrationChallengeRequest` gains a gateway-authoritative
  `gateway_observed_peer`, overwritten unconditionally as in `RegisterRequest`. The server limits
  challenges by total capacity with headroom (the "Reserved sources: capacity only" rule), not by
  source; so a challenge flood on the server's direct port can spend capacity that gateway-path
  agents need, a residual the direct port shares with every other unauthenticated call on it. The
  gateway applies two buckets: one per agent connection, and one per observed source;
  an empty observation (a trusted peer with an unusable claim) uses the connection bucket only.
  Residual: a proxy that multiplexes many agents onto few upstream connections shares those
  buckets among them, so on such a proxy one agent's flood can still delay others' challenges.
- The gateway's vendored protos are regenerated. Fields are added only, never removed.

### D6. Rollout

This sequence is written for a fresh deployment (the deployment contract in
`docs/user-manual/upgrading.md`); the release that first ships it states the upgrade path for an
existing install.

1. Deploy the server, then every gateway, then the agents. Each step is safe on its own under
   `audit`: every mismatch is "no proof" (D1), and the breaker stays closed (D5).
2. Run `audit` and read the soak from the audit table: every re-registration of a
   certificate-holding agent is `agent.reregistration_proven`, and none is unproven, for a full
   reconnect cycle that includes one server restart. Read `lookup_failed` and
   `yuzu_register_challenge_total{result!="issued"}` alongside it. Record the measurements under
   Consequences, including the spend insert's p99 latency (target under 50 ms).
3. Switch to `enforce`, only once no gateway or agent of an older build is left (an old gateway
   drops the proof, and under `enforce` its agents are refused). Nothing enforces this later: a
   gateway rolled back after the switch refuses its proxy-path agents, which shows as a rise in
   `no_proof` from that gateway's observed peer.

**Rollback.** The mode is read at process start. To go back from `enforce` to `audit`, restart the
replicas one at a time with `--agent-reregistration-proof=audit`; each restart drops that replica's
agent streams, which reconnect. Going back reopens the takeover window that `enforce` closes, and
the audit soak signal resumes. An agent whose leaf has expired still needs a single-use token, as
today.

### D7. Wire additions (additive only)

```proto
// agent.proto
rpc GetRegistrationChallenge(RegistrationChallengeRequest) returns (RegistrationChallengeResponse);

message RegistrationChallengeRequest  {
  string agent_id              = 1;
  string gateway_observed_peer = 2;   // gateway-authoritative, overwritten by the gateway
}
message RegistrationChallengeResponse { bytes challenge = 1; int64 expires_in_ms = 2; }

message RegistrationProof {
  bytes challenge        = 1;
  bytes leaf_certificate = 2;   // DER, the leaf whose key signs (public)
  bytes signature        = 3;   // DER ECDSA
}
// RegisterRequest
RegistrationProof registration_proof = 10;

// gateway.proto
rpc ProxyGetRegistrationChallenge(yuzu.agent.v1.RegistrationChallengeRequest)
    returns (yuzu.agent.v1.RegistrationChallengeResponse);
```

`RegisterRequest` fields 3 to 5 (`machine_certificate`, `attestation_signature`,
`attestation_provider`) carry cloud machine attestation and are not reused.

### D8. Metrics and alerts

All are pre-seeded and closed-label (`docs/user-manual/metrics.md`):

- `yuzu_register_challenge_total{result=issued|unavailable|limited}` (`limited` here is the
  challenge capacity limit)
- `yuzu_register_proof_total{outcome=proven_by_key|older_unproven|<the ten reasons>}`
- `yuzu_register_reregistration_total`: the new outcomes `proven_by_key` and `replay_unproven`;
  `lookup_failed` gains `cause`, seeded only on that outcome.
- `yuzu_register_reregistration_audit_write_failures_total`
- `yuzu_register_proof_spent_rows` (gauge), `yuzu_register_proof_prune_lag_seconds` (oldest
  unpruned `not_after` minus the database's now), `yuzu_register_proof_sign_seconds` (histogram of the signing step outside the transaction),
  `yuzu_register_proof_spend_seconds` (histogram
  of step 6's transaction), `yuzu_register_proof_key_age_seconds`.
- Gateway: challenge RPC counters by result, including the breaker-neutral count, bucket refusals
  by bucket, and the replay outcome `proof_required`.

Alerts (`docs/prometheus/yuzu-alerts.yml`): prune lag above 30 min; `K` unreadable; key age above
35 days (rotation stalled, for example no leader); any `proof_replayed` and any `retired_leaf`
and any `retired_leaf_presented` (security signals); a burst of `bad_mac`; challenge-issuance failures; any audit write failure; a
sustained `UNIMPLEMENTED` challenge rate (version skew). `YuzuAgentReregistrationLookupFailed` and its runbook name the store from
`cause`. `YuzuAgentReregistrationUnattestedGateway`'s runbook gains the terminating-proxy case
(this ADR), beside "set `witness_client_cert`".

## What this does not change or protect

- Agents with no Yuzu-issued leaf get no protection: `--no-tls`, operator-CA certificates, and an
  expired leaf, exactly as `docs/pki-architecture.md` states for the gate today.
- Anyone who holds the agent's private key is the agent, until a proven successor leaf retires it
  on the key path. On the certificate path (proof 1) a superseded leaf stays valid as today, until
  ADR-0074 D6 decides renewal for both. A thief who holds the current key and renews retires the
  real agent's leaf; the real agent then reads `retired_leaf`, which is alerted. Key custody on the
  endpoint is unchanged.
- An on-path party can relay a live proof (Decision, above) and can block registrations. Under
  `enforce` blocking is a denial of service.
- The gateway is still trusted for the witnessed-leaf proof.
- It authenticates registration only. Heartbeat and Subscribe stay bound as today. A key-proven
  session is **not** identity-bound for ADR-3011 secret delivery: `stream_identity_bound` stays
  computed from the Subscribe call's own certificate. So behind a terminating proxy, secret-bearing
  commands are never delivered; that is a functional limit of this topology, not a gap to close
  here.
- The single-use enrolment token residual (a holder of an unspent token can re-enrol a live id) is
  unchanged.
- **ADR-0074 S8.** As ADR-0074 stands, S8 requires a client certificate at the TLS layer on the
  agent port, which a terminating proxy cannot pass. This ADR therefore helps a terminating-proxy
  deployment until S8, and not after, unless ADR-0074 is amended (see "Open questions").

### Risks accepted with this design

| Risk | Rationale | Owner | Review |
|---|---|---|---|
| An on-path proxy or compromised gateway relays a live proof | It already holds the session; nothing can bind the proof to the channel behind a terminating proxy | platform owner | at `enforce` sign-off |
| An on-path party blocks registrations under `enforce` | Same position; a proxy that drops traffic is an outage the operator owns | platform owner | at `enforce` sign-off |
| The gateway stays trusted for proof 1 | Unchanged by this ADR | platform owner | ADR-0074 S8 |
| Behind a terminating proxy, ADR-3011 secrets are never delivered | Secret delivery must stay bound to a certificate seen on the stream | platform owner | when ADR-0074 D5 item 1 lands |
| Renewal by key proof without a token (owner decision 2) | Parity with the certificate path; bounded by the proven-leaf rule | platform owner | at `enforce` sign-off |
| A holder of an unspent enrolment token can re-enrol a live id | Unchanged from today (WP01) | platform owner | at `enforce` sign-off |
| A stolen superseded key still passes proof 1 over mutual TLS until it expires | Today's behaviour; ADR-0074 D6 decides renewal and retirement for both proofs. It can no longer renew, and its use is alerted | platform owner | ADR-0074 D6 |

## Alternatives considered

- **The proxy forwards the client certificate in a header.** Rejected: the gateway would have to
  trust a header that anything reaching it without passing through the proxy can set, and the proxy
  would have to verify the chain against Yuzu's CA.
- **Sign a timestamp instead of a challenge (one round trip).** Rejected: a captured signature
  replays for the whole clock-skew window, endpoint clocks are not trustworthy, and single use would
  still need a spent table.
- **Keep issued challenges in a table.** Rejected: an unauthenticated caller could fill it.
- **Carry the challenge in a refused `Register`'s trailing metadata.** Rejected: today's agents
  read every refusal as a reason to back off, and whether a status's metadata survives the gateway
  relay is not pinned.
- **Admit a replay on the admission recorded for its session** (reviewed and withdrawn). It skips
  the gate's live checks (a leaf revoked or an agent denied since admission would come back after a
  restart), and the directory row it rests on is re-armed, reclaimed and tombstoned by paths that
  would each have to keep the record exact. A reconnect after a restart costs one round trip per
  agent and keeps one decision.
- **Wait for ADR-0074 D5 item 1 and S8.** Not possible where the deployment's own proxy terminates
  TLS.

## Consequences

- One extra round trip per reconnect of a certificate-holding agent, plus one HMAC, one ECDSA
  verification and a certificate parse in memory, then one transaction and one audit row on the primary database.
  Measured before `enforce` is recommended: a 5,000-agent reconnect storm, a server restart under
  `enforce` behind a terminating proxy, three replica restarts in a row (a rolling upgrade), and
  ADR-0074 D14's reconnect rate, counting challenge calls against the gateway's regulator and the
  server's stream limit, and checking that a challenge's 60 s lifetime is not exhausted by
  queueing. Acceptance bound at 5,000 agents behind a terminating proxy under `enforce`: after a
  server restart and after each of three rolling restarts, 95% re-admitted (by audit row) within
  3 minutes and all within 8 minutes; `proof_replayed` 0, `expired` at most 0.1%, `lookup_failed`
  0 outside injected faults; step 6's p99 under 50 ms and the gate's under 250 ms; the upstream
  breaker never opens; audit rows equal re-registrations. The
  fault-injection scenarios this must pass are designed in the governance record for this ADR and
  become the implementation's test plan.
- New: `RegistrationProofStore` (a secret column and a retained table), the nullable
  `first_proven_at` and `retired_at` columns on `ca_issued` (no CRL change), one RPC on each of two
  services, two background jobs, one gate outcome, one replay outcome, ten reason labels, a lock taken around every agent-leaf
  issuance, and the cross-store owner `RegistrationProofAdmissionOwner`.
- The implementation updates, in the same change: the PKI routed-concern row and
  `docs/pki-architecture.md` (a third proof in the one gate, the proven-leaf rule), the
  gateway-upstream peer authorization row (a new override and `rpc` label), the substrate row and
  `docs/postgres-migration-ladder.md` (a new store and secret column), the clock-guarded retention
  adoption register, `docs/user-manual/metrics.md`, `docs/prometheus/yuzu-alerts.yml` and its tests,
  `docs/user-manual/security-hardening.md` (the re-registration runbooks),
  `docs/user-manual/audit-log.md` (the new action and results), `docs/user-manual/server-admin.md`
  (the re-registration section, a "why was my agent refused" table mapping each reason to an
  action, the restored-from-backup runbook, and the key rotation runbook), `docs/user-manual/gateway.md` (the topology table above),
  `docs/user-manual/upgrading.md` (the re-registration soak steps, and the replay disconnect under
  `enforce`), `docs/enterprise-readiness-soc2-first-customer.md` (the re-registration evidence), and
  ADR-0074 D5 / S6 and the enrollment-packages ADR (a dated pointer to this ADR, by the file name in
  force then).

## Owner decisions (2026-12-29)

1. **Challenge lifetime: 60 s.** As D3 states.
2. **Renewal: yes.** An agent proven by its key may renew its leaf over one-way TLS without a token,
   as a caller proven by its TLS certificate can, with the CSR bound by D2 and the proven-leaf rule
   of D4.
3. **Spent challenges live in the shared database** (D3), not in a per-replica cache.
4. **Non-exportable or hardware-held keys (TPM, smart card): not yet.** An agent whose key cannot
   sign through `EVP_DigestSign` sends no proof and is judged as today.

The owner also stated, 2026-12-29: "We are going to need to support both mTLS and one way, just
because of the HAProxy issue." That sets the requirement behind the open question below; it does not
decide it.

## Open questions

1. **One-way TLS at the agent edge after ADR-0074 S8.** Owner to decide, as an amendment written into
   ADR-0074 itself, not here. An amendment that keeps a one-way agent listener after S8 needs, at
   least: a per-listener mode, not the install-wide `--agent-reregistration-proof`; a
   gateway-authoritative marker telling the server which listener a request came through; the server
   refusing, whatever the mode, any re-registration from that listener without a key proof or a
   token; a gateway boot guard that requires an explicit acknowledgement for a one-way agent
   listener; how a bootstrap-class enrollment (ADR-0074 D2, the enrollment-packages ADR) works on
   it; and a manual statement that such a port is reachable only through the proxy. Until it is
   decided and dated, nothing in this ADR relaxes S8.
