# ADR-0081: Agent proof of key possession at registration, independent of the TLS hop

- **Status:** Proposed. It stays Proposed after merge until the `security-guardian`, `architect`
  and `gateway-erlang` reviews named under Deciders are recorded as passed; the owner's decisions
  below are already taken.
- **Date:** 2026-12-29
- **Authors:** Nathan Dornbrook (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner, after `security-guardian`, `architect`, `gateway-erlang` and
  `cpp-safety` review.
- **Related:** `server/core/src/agent_reregistration_gate.hpp` and
  `agent_reregistration_apply.hpp` (the one re-registration decision, WP01);
  `docs/pki-architecture.md` "Catastrophic invariants"; ADR-0053 (`ca_store`); ADR-0074 D5.1
  (the per-session agent signature), S6 and S8; ADR-0077 (enrollment packages, its enrollment
  challenge; open PR #11140 renumbers it 0080); ADR-0010 (secrets at rest); ADR-0012 (server
  store contract); ADR-2002 (several servers, the session directory); `docs/clock-guarded-retention.md`;
  `docs/user-manual/gateway.md` "Client addresses behind a proxy".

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
re-encrypt mode, or a load balancer that inspects traffic. There, the certificate the gateway sees
is the proxy's, the gateway cannot witness the agent's leaf, and every re-registration of a
certificate-holding agent reads `unattested_gateway`. `enforce` then refuses every agent, so such a
deployment can only run `audit`.

ADR-0074 D5.1 already commits Yuzu to an application-layer proof: "the agent signs a
server-issued challenge at the start of every session with its own key", and S6 / ADR-0077 add an
enrollment challenge RPC through the gateway. Neither is built. This ADR brings the
registration-time half of D5.1 forward, for the case above, and fixes the one challenge format
and spent store that D5.1 and S6 reuse when they land.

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

1. An agent that holds a usable leaf (`CertState` `Valid` or `NeedsRenew`) first calls a new unary
   RPC, `AgentService.GetRegistrationChallenge`, naming its agent id.
2. The server answers with a challenge (D3).
3. The agent signs the proof statement (D2) with the private key of the leaf it holds, and sends
   `Register` with a new `RegistrationProof` message carrying the challenge, the SHA-256 of its
   leaf (DER) and the signature.
4. The server verifies (D4) inside the gate.

An agent with no leaf (first enrolment, expired leaf) skips step 1, as it has nothing to sign with.

**Compatibility.** Old agents never call the RPC and send no proof, so their outcomes are exactly
today's. A gateway that predates the new fields drops them: gpb (4.21.7, as built) silently
discards an unknown field on decode, and the gateway re-encodes the decoded map for `ProxyRegister`
(verified on a scratch decode for this review). An old gateway answers `UNIMPLEMENTED` for the new
method. **On any failure of step 1** (`UNIMPLEMENTED`, `UNAVAILABLE`, a deadline, a malformed
answer) the agent registers without a proof, logs it once per process, and keeps its normal
backoff. Every version mismatch therefore fails to "no proof", never to "proved".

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
  TLS CertificateVerify, D5.1's later per-session signature, which uses its own string) from being
  presented as this proof, and versions the layout.
- **Binding the CSR** stops a relaying party from replacing the CSR in a request whose proof it
  copied, so a renewal cannot be redirected to a key the relayer chose. The server hashes the CSR
  it actually received, never a value the request states.
- The install is bound through the leaf: D4 step 3 checks it chains to this install's current CA.
  Tenant binding (ADR-0074 D3) is added to the statement, as a new version, when tenants exist.

Signature: ECDSA with SHA-256 for a P-256 leaf, SHA-384 for P-384 (the curve decides the hash,
never the request). Other key types are refused (`unsupported_key`). The agent signs through
OpenSSL `EVP_DigestSign` with the key it already loads for TLS: the provisioned key file, or the key
the Windows certificate store reader already returns. Non-exportable and hardware keys are out of
scope (owner decision 4).

### D3. The challenge: stateless to issue, single use to spend, judged on the database clock

An unauthenticated caller can ask for challenges, so issuing one writes nothing. Only a verified
proof writes a row. Every time decision is made by the database clock, never a replica's
(the #3715 rule).

- **Issue.** `nonce = random(16) || not_after_ms(8) || HMAC-SHA256(K, "chal-v1" || agent_id ||
  random || not_after_ms)`. `not_after_ms` is the replica's clock plus 60 s; it is only a claim,
  checked at spend time. The answer has the same shape whether or not the id exists or has a leaf,
  so there is no oracle. When `K` cannot be read the RPC answers `UNAVAILABLE`, never a challenge
  under a guessed key.
- **Spend.** One statement, after the signature verifies (D4):
  `INSERT INTO registration_proof_spent (nonce_id, agent_id, not_after)
   SELECT $1, $2, to_timestamp($3/1000.0)
   WHERE to_timestamp($3/1000.0) > now()
     AND to_timestamp($3/1000.0) <= now() + interval '60 seconds' + <skew_allowance>`.
  Zero rows means expired or minted too far ahead; a unique violation means already spent
  (`proof_replayed`). The skew allowance is a named constant (proposed 30 s), so even a
  holder of `K` cannot mint a long-lived challenge.
- **Prune.** Rows are deleted only when `not_after < now() - <prune_margin>` (proposed 10 min,
  larger than the skew allowance), on the database clock, so a row is never pruned while any
  replica could still accept its challenge. The prune follows `docs/clock-guarded-retention.md`
  and records its decisions in that doc's adoption register. It is a database-clock delete, idempotent and
  needing no epoch fence, so it is classified `ReplicaSafe` in `background_jobs.hpp`: the table
  keeps shrinking while no replica is leader.
- **Size.** Live rows are about (proven reconnects per second) × (60 s + skew + prune margin + the
  prune interval): about 5,500 at 5,000 agents reconnecting within a minute, about 1.2 million at
  ADR-0074 D14's 1,667/s for 10 minutes. Each row is under 100 bytes.
- **The key `K`.** One install-wide key, held in Postgres through `SecretCodec` (ADR-0010; a secret
  column, reviewed by `security-guardian`). First boot follows the `try_insert_root` contract of the
  install CA: insert if absent, and a replica that loses the race **re-reads and adopts** the stored
  key, never keeps its own. Rotation keeps a current and a previous key; a challenge verifies under
  either, and the previous key is dropped after one lifetime plus the skew allowance.
- **Owner.** The key and the spent table belong to one store, `RegistrationProofStore`, under the
  ADR-0012 contract: fail-closed construction, its own schema and migrations, named in the substrate
  row and `docs/postgres-migration-ladder.md`.

### D4. Verification, inside the one gate

Verification runs in `apply_reregistration_gate` (`agent_reregistration_apply.hpp`), which already
sets `csr_matches_live_leaf`; a handler never sets `key_proves_identity` itself. So the gate stays
the ONE decision for `Register` and `ProxyRegister`. It runs only when the certificate does not
already prove the identity (no spend insert, no signature check when `cert_proves_identity` is
true), in this order:

1. The proof is well formed and size-bounded (signature at most 132 bytes, hash exactly 32).
2. The challenge's HMAC verifies under the current or previous `K` (constant-time) and names this
   agent id.
3. One of `CaStore::live_agent_leaf_pems(agent_id)` (at most 8, newest first; past 8 the proof
   fails closed) has the stated SHA-256, and that leaf chains to this install's current CA. That
   read already filters active, unexpired (database clock), `purpose = 'agent'` leaves.
4. **If the request carries a CSR, the proving leaf must be the newest live leaf.** A normal
   renewal does not revoke the older leaf today, so without this rule the key of a leaf already
   replaced by renewal could renew to a key the caller chooses. Without a CSR, any live leaf
   proves.
5. The signature verifies over D2's statement with that leaf's public key.
6. The spend statement (D3) inserts one row.

Outcomes are split by cause, as the gate header requires (a read failure is "NEVER folded into no
leaf"):

- A failure of steps 1, 2, 3, 4 or 5, or zero rows / a unique violation at step 6, is **no key
  proof**, with a closed reason label (`malformed`, `bad_mac`, `no_matching_leaf`, `not_newest`,
  `bad_signature`, `expired`, `proof_replayed`, `unsupported_key`).
- A failure to read `K`, a failed `live_agent_leaf_pems` read, or a database error on the spend
  insert is **`LookupFailed`**: answered `UNAVAILABLE` under `enforce`, and under `audit` counted as
  `lookup_failed`, never as an unproven re-registration.

`ReregistrationEvidence` gains `key_proves_identity`. A key proof is admitted exactly where the
current-leaf proof is, including the revoked-identity exemption of the UP-5 case
(`has_revoked_unexpired && !proven`): D4 step 3 already requires the proving leaf to be live and
unrevoked, the same condition the leaf-presenting path relies on. It is decided **before**
`RefuseUnattested`, because it needs nothing from the transport. When both proofs hold,
`ProvenByLeaf` wins, so direct-path counts do not move. The new outcome `ProvenByKey` (label
`proven_by_key`) joins the closed label set registered at server start.

### D5. The gateway carries the proof, and replays do not re-spend it

- `RegistrationProof` is agent-authored. The gateway passes it through unchanged, unlike the
  `gateway_*` fields it overwrites; it never logs it, and crash-report redaction covers it as it
  covers `register_req`.
- **Replays.** The gateway re-sends a stored `RegisterRequest` after a server restart, a replica
  loss or an owner restart. The proof in it is spent or expired by then. So:
  1. The gateway removes `registration_proof` from the request it stores; a stored request never
     carries one.
  2. On the server, a `ProxyRegister` that presents a server-minted session id is admitted on that
     session's original admission, without the gate, only when **all** hold: the session directory
     row is this agent id's, under this session id; the row records the authenticated gateway peer
     (its pinned SPKI) that holds it, and that is the caller; the row records that the session was
     admitted with a proof (`proven_by_leaf`, `proven_by_key` or `via_token`); and the row is live
     or still reclaimable under ADR-2002's rules. The two recorded fields are new, additive columns
     on the directory row. Anything else runs the gate as a fresh registration.
  3. A replay the gate refuses is answered `FAILED_PRECONDITION` ("reconnect"), which the gateway
     already treats as "disconnect the agent", so the agent registers again with a fresh challenge
     instead of looping.
- `GatewayUpstream` gains `ProxyGetRegistrationChallenge`. Under the gateway-upstream peer
  authorization row it is an explicit override calling `gateway_peer::decide` before delegating,
  with its own `rpc` label and test row. On the gateway it needs: a route table entry and handler
  (`get_registration_challenge/2`), the agent-id bound check before the upstream call,
  owner-admission shedding, its own regulator class (so it does not halve `Register` throughput in
  a storm), telemetry `rpc_name`, and crash redaction. It creates no session, so the per-connection
  session cap and heartbeat admission do not apply.
- **The breaker.** `UNIMPLEMENTED` (12) on this RPC is neutral to the upstream breaker, as the
  re-registration refusal is, and is passed to the agent unchanged. Without this, a gateway newer
  than one server replica would open the breaker on every reconnect and take registration down.
- **Rate limiting.** `RegistrationChallengeRequest` gains a gateway-authoritative
  `gateway_observed_peer`, overwritten unconditionally as in `RegisterRequest`. The server limits
  challenges by total capacity with headroom (the "Reserved sources: capacity only" rule), not by
  source; the gateway applies its own per-source bucket on the address it observes. A flood from one
  source behind a gateway therefore spends that source's bucket, not the gateway's.
- The gateway's vendored protos are regenerated. Fields are added only, never removed.

### D6. Rollout

1. Upgrade the server, then every gateway, then the agents. Each step is safe on its own: every
   mismatch is "no proof" (D1), and the breaker stays closed (D5).
2. Run `audit`. The soak reading is that `proven_by_key` + `proven_by_leaf` covers every
   re-registration of a certificate-holding agent, and `no_proof` / `unattested_gateway` are zero
   for a full reconnect cycle, including one server restart (to exercise D5's replays).
3. Switch to `enforce`. Behind a terminating proxy this is the first time `enforce` is usable.

An agent whose leaf has expired still needs a single-use token, as today.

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
  bytes challenge   = 1;
  bytes leaf_sha256 = 2;
  bytes signature   = 3;   // DER ECDSA
}
// RegisterRequest
RegistrationProof registration_proof = 10;

// gateway.proto
rpc ProxyGetRegistrationChallenge(yuzu.agent.v1.RegistrationChallengeRequest)
    returns (yuzu.agent.v1.RegistrationChallengeResponse);
```

`RegisterRequest` fields 3 to 5 (`machine_certificate`, `attestation_signature`,
`attestation_provider`) carry cloud machine attestation and are not reused. S6's enrollment
challenge, when it lands, uses this RPC and this challenge format with its own domain string.

## What this does not change or protect

- Agents with no Yuzu-issued leaf get no protection: `--no-tls`, operator-CA certificates, and an
  expired leaf, exactly as `docs/pki-architecture.md` states for the gate today.
- Anyone who holds the agent's private key is the agent. Key custody on the endpoint is unchanged.
- An on-path party can relay a live proof (Decision, above) and can block registrations. Under
  `enforce` blocking is a denial of service.
- The gateway is still trusted for the witnessed-leaf proof.
- It authenticates registration only. Heartbeat and Subscribe stay bound as today, and a
  key-proven session is **not** identity-bound for ADR-3011 secret delivery: `stream_identity_bound`
  stays computed from the Subscribe call's own certificate, so a secret-bearing command is never
  written to a session that only a key proof admitted.
- The single-use enrolment token residual (a holder of an unspent token can re-enrol a live id) is
  unchanged.
- **ADR-0074 S8.** As ADR-0074 stands, S8 requires a client certificate at the TLS layer on the
  agent port, which a terminating proxy cannot pass. This ADR therefore lasts until S8 unless
  ADR-0074 is amended. Proposed amendment (owner decision 5): after S8, a one-way listener behind a
  TLS-terminating proxy stays allowed, on the condition that `enforce` and the key proof are required
  for every enrolled agent on it.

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
- **Wait for ADR-0074 D5.1 and S8.** Not possible where the deployment's own proxy terminates TLS.

## Consequences

- One extra round trip per reconnect of a certificate-holding agent, plus one HMAC, one ECDSA
  verification and one insert on the primary database. Measured before `enforce` is recommended: a
  5,000-agent reconnect storm, and ADR-0074 D14's reconnect rate, counting challenge calls against
  the gateway's upstream register concurrency and the server's stream limit.
- New: `RegistrationProofStore` (a secret column and a retained table), two directory-row columns,
  one RPC on each of two services, one gate outcome and nine reason labels.
- The implementation updates, in the same change: the PKI routed-concern row and
  `docs/pki-architecture.md` (a third proof in the one gate), the gateway-upstream peer
  authorization row (a new override and `rpc` label), the substrate row and
  `docs/postgres-migration-ladder.md` (a new store and secret column), the clock-guarded retention
  adoption register, the metric label table in `docs/observability-conventions.md`,
  `docs/user-manual/server-admin.md` (the re-registration section), `docs/user-manual/gateway.md`,
  `docs/user-manual/upgrading.md` (the re-registration soak steps) and ADR-0074 D5.1 / S6 and
  ADR-0077 (a dated pointer to this ADR).

## Owner decisions (2026-12-29)

1. **Challenge lifetime: 60 s.** As D3 states.
2. **Renewal: yes.** An agent proven by its key may renew its leaf over one-way TLS without a token,
   as a caller proven by its TLS certificate can, with the CSR bound by D2 and only by the newest
   live leaf (D4 step 4). `sign_agent_csr`'s guards agree: a revoked-unexpired leaf still refuses the
   renewal, as on the certificate path.
3. **Spent challenges live in the shared database** (D3), not in a per-replica cache.
4. **Non-exportable or hardware-held keys (TPM, smart card): not yet.** An agent whose key cannot
   sign through `EVP_DigestSign` sends no proof and is judged as today.
5. **Both mutual TLS and one-way TLS are supported at the agent edge** (owner, 2026-12-29: "We are
   going to need to support both mTLS and one way, just because of the HAProxy issue"). The
   amendment to ADR-0074 S8 under "What this does not change or protect" follows from it and is to
   be confirmed.
