# ADR-0081: Agent proof of key possession at registration, independent of the TLS hop

- **Status:** Proposed. Design for security review; no code yet.
- **Date:** 2026-12-29
- **Authors:** Nathan Dornbrook (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner, after `security-guardian`, `architect`, `gateway-erlang` and
  `cpp-safety` review.
- **Related:** `server/core/src/agent_reregistration_gate.hpp` (the one re-registration decision,
  WP01); `docs/pki-architecture.md` "Catastrophic invariants"; ADR-0053 (`ca_store`); ADR-0074
  (gateway transport security and topology); ADR-0010 (secrets at rest); ADR-2002 (several
  servers); `docs/user-manual/gateway.md` "Client addresses behind a proxy".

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
re-encrypt mode, or a corporate load balancer that inspects traffic. There, the certificate the
gateway sees is the proxy's, the gateway cannot witness the agent's leaf, and every re-registration
of a certificate-holding agent reads `unattested_gateway`. `enforce` then refuses every agent, so
such a deployment can only run `audit`, which admits an impostor who knows an enrolled agent id and
only counts it.

Forwarding the agent's certificate in an HTTP header from the proxy was considered and rejected
(Alternatives): it makes the gateway trust whatever the proxy, or anything that can reach the
gateway without passing through the proxy, asserts.

## Decision

The agent proves possession of its leaf's private key **inside the registration request**, by
signing a fresh, single-use, server-issued challenge. The server verifies the signature against the
live leaf it has on record for that agent id. The proof is end to end from the agent to the
server. No TLS hop, gateway or proxy on the path can create it, and a compromised gateway or proxy
can withhold it but not forge it.

### D1. Two steps: ask for a challenge, then register with a signature

1. An agent that holds a usable leaf (state `Valid` or `NeedsRenew`) first calls a new unary RPC,
   `AgentService.GetRegistrationChallenge`, naming its agent id.
2. The server answers with a challenge (D3).
3. The agent signs the proof statement (D2) with the private key of the leaf it holds, and sends
   `Register` with a new `RegistrationProof` message carrying the challenge, the SHA-256 of its
   leaf (DER) and the signature.
4. The server verifies (D4) and, on success, sets new evidence `key_proves_identity` for the gate.

An agent with no leaf (first enrolment, expired leaf) skips step 1, as it has nothing to sign with.

**Compatibility.** Old agents never call the RPC and send no proof, so their outcomes are exactly
today's. A new agent talking to an old server or old gateway gets `UNIMPLEMENTED` from step 1,
registers without a proof, and logs that once per process. A gateway that predates the new fields
drops them (gpb discards unknown fields), so the proof is simply absent. Every mismatch fails to
"no proof", never to "proved".

### D2. What is signed

A byte string with a fixed layout, built identically by the agent and the server:

```
"yuzu-registration-proof-v1" 0x00
len16(agent_id)  agent_id                  (UTF-8, the id the request claims)
len16(nonce)     nonce                     (the challenge's random bytes)
32 bytes         SHA-256(leaf DER)         (the leaf whose key signs)
32 bytes         SHA-256(csr_pem)          (all zero when the request carries no CSR)
```

- The **domain string** stops a signature made for any other purpose with the same key (a CSR, a
  TLS CertificateVerify) from being presented as this proof, and versions the layout.
- **Binding the CSR** stops a relaying party from replacing the CSR in a request whose proof it
  copied, so a renewal cannot be redirected to a key the relayer chose.
- The install is bound through the leaf: the leaf was issued by this install's CA (checked in D4),
  so a proof for one install's leaf verifies nowhere else.

Signature: ECDSA with SHA-256 over the statement for a P-256 leaf, SHA-384 for P-384 (the curve
decides the hash, never the request). Other key types are refused (`unsupported_key`). The agent
signs through OpenSSL `EVP_DigestSign` with the key it already loads for TLS: the provisioned key
file, or the key the Windows certificate store reader already returns. A non-exportable or hardware
key that cannot sign through that path is out of scope for this ADR (open question 4).

### D3. The challenge: stateless to issue, single use to spend

An unauthenticated caller can ask for challenges, so issuing one must write nothing. Only a
verified proof writes a row:

- **Issue.** `nonce = random(16) || expires_at_ms(8) || HMAC-SHA256(K, "chal-v1" || agent_id ||
  random || expires_at_ms)`, with lifetime 60 s. `K` is one install-wide key shared by every
  server replica: stored once in Postgres through `SecretCodec` (ADR-0010, a secret column, so
  `security-guardian` reviews the migration) and created once at first boot, with the race between replicas settled
  by a unique insert in the database. The answer has the same shape whether or not the id exists or has a
  leaf, so there is no oracle.
- **Spend.** After the signature verifies (D4), the server inserts the nonce's random part into a
  `registration_proof_spent` table under a unique key. A second use of the same challenge is a
  unique violation and reads as no proof (`proof_replayed`). Expired rows are pruned under the
  clock-guarded retention pattern (`docs/clock-guarded-retention.md`), on the database clock,
  leader-only.
- **Several servers.** Any replica can verify any challenge (shared `K`) and the spent table is
  shared, so a reconnect that lands on another replica works.
- **Bounds.** The spent table grows only with proofs that a live leaf's key signed, so at most one
  row per real reconnect per 60 s. The RPC gets its own per-source rate limit and counts refusals.

### D4. Verification on the server, inside the one gate

Run on both `Register` (direct) and `ProxyRegister` (gateway), in this order; any failure is "no
key proof" with a closed reason label, never an error to the caller:

1. The proof is well formed and size-bounded (signature at most 132 bytes, hash exactly 32).
2. The challenge's HMAC verifies under `K` (constant-time), it names this agent id, and it has not
   expired on the server's clock.
3. One of `CaStore::live_agent_leaf_pems(agent_id)` has the stated SHA-256. That set is already
   active, unexpired (database clock), `purpose = 'agent'` and this install's CA, so revocation and
   expiry come from the same read the gate already trusts.
4. The signature verifies over D2's statement with that leaf's public key.
5. The spend insert succeeds.

`ReregistrationEvidence` gains `key_proves_identity`. In `decide_reregistration`, wherever
`cert_proves_identity` admits or bypasses a check, `cert_proves_identity || key_proves_identity`
does the same. In particular, it is decided **before** `RefuseUnattested`: a key proof needs nothing
from the transport, which is the point. The new outcome `ProvenByKey` (label `proven_by_key`)
keeps the two proofs apart in `yuzu_register_reregistration_total` and in the audit row. The gate
stays the one decision; no handler judges the proof on its own.

### D5. The gateway carries the proof and never authors it

- `RegistrationProof` is agent-authored. The gateway passes it through unchanged, unlike the
  `gateway_*` fields it overwrites. Since the server verifies the signature, a gateway that
  alters it only turns a proof into no proof.
- `GatewayUpstream` gains `ProxyGetRegistrationChallenge`, relayed like `ProxyRegister`. Under the
  gateway-upstream peer authorization row it is an explicit override calling
  `gateway_peer::decide` before delegating, with its own `rpc` label and test row.
- The gateway's vendored protos are regenerated. Fields are added only, never removed.

### D6. Rollout

1. Upgrade the server, then every gateway, then the agents. Each step is safe on its own (D1
   compatibility).
2. Run `audit`. The soak reading is that `proven_by_key` + `proven_by_leaf` covers every
   re-registration of a certificate-holding agent, and `no_proof` / `unattested_gateway` are zero
   for a full reconnect cycle.
3. Switch to `enforce`. Behind a terminating proxy this is the first time `enforce` is usable.

An agent whose leaf has expired still needs a single-use token, as today.

### D7. Wire additions (additive only)

```proto
// agent.proto
rpc GetRegistrationChallenge(RegistrationChallengeRequest) returns (RegistrationChallengeResponse);

message RegistrationChallengeRequest  { string agent_id = 1; }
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
`attestation_provider`) carry cloud machine attestation and are not reused.

## What this does not change or protect

- Agents with no Yuzu-issued leaf get no protection: `--no-tls`, operator-CA certificates, and an
  expired leaf, exactly as `docs/pki-architecture.md` states for the gate today.
- Anyone who holds the agent's private key is the agent. Key custody on the endpoint is unchanged.
- A party on the path (the proxy, or a compromised gateway) can block registrations or withhold the
  proof. Under `enforce` that is a denial of service, never an admission.
- It authenticates registration only. Commands on the session that follows ride the session as
  today; a terminating proxy still sees the traffic in clear.
- The single-use enrolment token residual (a holder of an unspent token can re-enrol a live id) is
  unchanged.

## Alternatives considered

- **The proxy forwards the client certificate in a header.** Rejected: the gateway would have to
  trust a header that anything reaching it without passing through the proxy can set, and the proxy
  would have to verify the chain against Yuzu's CA. It proves nothing end to end.
- **Sign a timestamp instead of a challenge (one round trip).** Rejected: a captured signature
  replays for the whole clock-skew window, endpoint clocks are not trustworthy, and single use would
  still need a spent table.
- **Keep issued challenges in a table.** Rejected: an unauthenticated caller could fill it. D3
  writes only after a verified proof.
- **Carry the challenge in a refused `Register`'s trailing metadata.** Rejected: today's agents
  read every refusal as a reason to back off, and whether a status's metadata survives the gateway
  relay is not pinned. A separate RPC is explicit and degrades to `UNIMPLEMENTED`.
- **Require mutual TLS on every hop instead (ADR-0074 S8).** Still the long-term direction, but not
  possible where the deployment's own proxy must terminate TLS. This ADR makes `enforce` work there
  too and does not conflict with S8.

## Consequences

- One extra round trip per reconnect of a certificate-holding agent, plus one HMAC, one ECDSA
  verification and one insert on the server. To be measured on a 5,000-agent reconnect storm before
  `enforce` is recommended.
- A new secret column and a new retained table, each with its own review row.
- `docs/pki-architecture.md`, `docs/user-manual/server-admin.md` (the re-registration section),
  `docs/user-manual/gateway.md` and the alert and metrics tables change with the code.

## Owner decisions (2026-12-29)

1. **Challenge lifetime: 60 s.** As D3 states.
2. **Renewal: yes.** An agent proven by its key may renew its leaf over one-way TLS without a token,
   as a caller proven by its TLS certificate can. The CSR must be bound by D2. The implementation
   must check that `sign_agent_csr`'s guards agree, and must test it.
3. **Spent challenges live in the shared database** (`registration_proof_spent`, D3), not in a
   per-replica cache, so a challenge cannot be spent twice on two replicas. The insert's cost
   during a reconnect storm is measured before `enforce` is recommended (Consequences).
4. **Non-exportable or hardware-held keys (TPM, smart card): not yet.** Out of scope for this ADR.
   An agent whose key cannot sign through `EVP_DigestSign` sends no proof and is judged as today.
