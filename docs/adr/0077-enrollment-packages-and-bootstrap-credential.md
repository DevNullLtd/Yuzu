# ADR-0077: Enrollment packages: the certificate an agent carries before its first connection

- **Status:** Proposed. Decisions taken by Nathan Dornbrook on 2026-12-06; the ADR is ratified with ADR-0074's wave 0 sign-off.
- **Shipped:** nothing. Today an agent enrolls over a port that does not require a client certificate (see Context). Do not cite this ADR as a current capability.
- **Date:** 2026-12-06
- **Authors:** Nathan Dornbrook
- **Supersedes:** nothing. Supplies the credential that ADR-0074's update of 2026-12-06 (one mutual-TLS agent port, D2) requires.
- **Related:**
  - ADR-0074 (gateway transport security and topology), its updates of 2026-12-06 to D2, D3, D4, D6, D7 and D8.
  - ADR-0053 (the CA store on Postgres), ADR-0010 (secrets at rest), ADR-1005 (headless platform: REST and MCP twins, audit at the API).
  - `docs/pki-architecture.md` ("Per-agent mTLS (PR3)", "Re-registration proof (WP01)", and "Catastrophic invariants", update of 2026-12-06).

## Context

Today an agent's first connection carries no certificate. The gateway's agent listener (`:50051`) and the server's direct listener ask for a client certificate but do not require one, so an agent with nothing but an enrollment token can reach `Register`, send a CSR and be issued its leaf (`sign_agent_csr`). The token is a secret an operator mints, single-use or multi-use; the agent deletes its token file once a registration is accepted. An agent with no token lands in the approval queue.

On 2026-12-06 Nathan Dornbrook made mutual TLS mandatory on every Yuzu gRPC hop, with ML-DSA-65 certificates and the hybrid ML-KEM group, and chose one agent port that requires and verifies a client certificate on every connection, enrollment included (ADR-0074, D2 and D8 updates). He also decided that an agent holds its certificate before its first connection. So an installer must carry a certificate and its key. This ADR decides what that certificate is, who mints it, what it can do and what it can never do.

Four forms were weighed (Alternatives considered). One credential baked into every installer of an install is a multi-use token anyone can extract, and revoking it strands every machine not yet enrolled. A per-device credential exchanged for a token at install time needs a certless channel to do the exchange, which is what was just removed. A customer machine certificate cannot be the TLS key while gRPC is built on OpenSSL (ADR-0074 D4). The remaining form is one credential per enrollment package.

## Decision

### 1. An enrollment package carries a bootstrap certificate

An **enrollment package** is an object an operator creates on the server. It holds:

- an opaque **package id**, server-assigned;
- the **tenant** the package enrolls agents into (ADR-0074 D3; the one tenant in a single-tenant install);
- a **bootstrap certificate** and its private key, ML-DSA-65 (ADR-0074 D3's update), whose URI SAN is `spiffe://<trust-domain>/tenant/<tenant_id>/bootstrap/<package_id>`, issued by the install's issuing intermediate so that every verifier chains it with the direct-issuer set it already holds;
- optionally, an enrollment **token** with today's semantics, minted with the package;
- an operator's display label, which never enters a certificate.

The installer for that package embeds the certificate, the key and the token if there is one. One package can serve many installers and many machines; an operator creates as many packages as they want blast radii (per site, per build, per imaging run).

### 2. What the bootstrap certificate admits

- **The bootstrap class only (ADR-0074 D2's update).** After the handshake the gateway admits a bootstrap identity to the enrollment call alone: a `Register` that carries a CSR. Never `Subscribe`, `Heartbeat`, a result, a download or any other RPC. The server derives the class again from the leaf it verifies itself, and refuses any other call, whatever the gateway forwarded. The server's direct listener applies the same rule.
- **It is never proof of an existing agent id.** In the re-registration decision (`agent_reregistration_gate.hpp`) a bootstrap certificate is treated exactly as a multi-use token is today: it proves nothing about an enrolled id. Re-enrolling an id that holds a live leaf still needs that leaf or a fresh single-use token, as the WP01 table says. The table gains that row in slice S6.
- **It confers no approval.** Approval comes, as today, from a token, a machine-certificate challenge signed through the platform key store (ADR-0074 D4), an operator in the approval queue, or auto-approval where an install enables it. A package without a token puts its agents in the approval queue.
- **The tenant comes from the package.** The server enrolls the agent into the package's tenant, never one from the request. A token presented in the bootstrap class whose tenant differs from the package's is refused.
- **One identity per certificate.** `sign_agent_csr` never issues a bootstrap identity, and the package mint path never issues an agent, gateway or server identity. A renewal never turns one into the other.

### 3. One mint path, and the key is never kept

- **One server path mints, re-issues and revokes packages,** reachable by REST and MCP twins (ADR-1005: no UI-only capability), audited at the API, behind the `Enrollment` securable that governs tokens today. Its step-up classification is decided in slice S6 and is never weaker than the token mint's.
- **The server generates the key pair, returns the private key once, in the package, and never stores it:** not in `ca_store`, not in any other store, not in a log or an audit row (ADR-0010: a secret is never a plain column, and this one is not kept at all). Losing a package's key means re-issuing the package.
- **The certificate is recorded in `ca_issued`** under its own purpose, so revocation, the revoked set and the CRL work as for any leaf, and the agent-leaf reads (`agent_leaf_state`, which counts `purpose='agent'` only) never count it.
- **Installers treat the key as a secret:** it is written owner-only into the agent's certificate directory at install and never passed on a command line, where other local users could read it. The key is a file (ADR-0074 D4's update).

### 4. Lifetime, re-issue and revocation

- **About one year by default (decided by Nathan Dornbrook on 2026-12-06);** an operator may choose a shorter lifetime per package.
- **Re-issue for golden images.** A machine imaged months after its package was minted may hold a certificate near or past its notAfter. Re-issuing gives the package a new certificate (new serial, new notAfter) under the same package id; the operator rebuilds the image or replaces the credential files. The old certificate stays valid until it expires or is revoked.
- **Revocation per package, by serial,** through the revoked set and the CRL, which keeps it until one list after its notAfter (ADR-0074 D7). Revoking a package stops new enrollments under it at once; agents already enrolled hold their own leaves and are not affected.
- **An expiry warning** reaches the operator well before a package expires (wave 2 sets the lead time), because machines imaged with it stop enrolling on that day.

### 5. At the edge

- Every check of ADR-0074's updated D2 and D8 applies: TLS 1.3, the hybrid group, ML-DSA-65, the chain to the trust root through an allowed direct issuer, the CRL, the tenant.
- A bootstrap certificate past its notAfter is refused. ADR-0074 D6's 30-day exception covers agent leaves only.
- The pre-handshake per-source limit and the bootstrap class's own concurrency cap (ADR-0074 D2's update) bound what a holder of a package, or anyone without one, can make the gateway spend.
- A draining gateway refuses the bootstrap class from the start of its drain window.

### 6. Audit and observability

The mint, re-issue, revocation and download of a package are audit rows naming the operator and the package id, never the key. Wave 2 names the verbs and adds them to its Done-when, with metrics for bootstrap-class handshakes and refusals by reason (per package only if the package count stays bounded) and the expiry alert above.

## Alternatives considered

| Alternative | Why not |
|---|---|
| One bootstrap certificate per install, baked into every installer | Anyone with any installer holds it, as with a fleet token, and revoking it strands every machine not yet enrolled at once. |
| A per-device certificate, exchanged for a token at install time | The exchange needs a channel without a client certificate, which ADR-0074's update removes, or a second, HTTPS, way in. |
| The customer's machine certificate as the TLS client credential | gRPC on OpenSSL cannot use a key held in CNG, a TPM or the Keychain, and a customer CA is not ML-DSA today. It stays an application-layer proof made inside the bootstrap class (ADR-0074 D4). |
| No certificate for enrollment (keep a certless door) | Contradicts the decision that every connection is mutual TLS, and keeps the PKI rule that forbids authorizing `:50051`. |

## Consequences

- Every installer now carries a secret: the package's key. Its exposure is bounded by the package's scope, the bootstrap class, approval, and revocation or expiry (ADR-0074's Accepted risks, update of 2026-12-06).
- The approval queue stays the gate for a package without a token, so an extracted key gives no more than a queue entry the operator must approve.
- Operators manage packages as they manage tokens today, plus their expiry. Imaging pipelines rebuild images or replace credential files when a package is re-issued.
- `docs/user-manual/` gains the package lifecycle with slice S6; `docs/pki-architecture.md` gains the bootstrap purpose in `ca_issued`.

## Open questions

- **The domain-joined Windows route** (ADR-0074 D4's update): customer AD CS (route A) or Kerberos-authenticated Yuzu enrollment (route B). A separate study is running. Either route may give such estates a credential other than a package; this ADR does not rule out either.
- **Whether an agent keeps its package credential after its first enrollment,** so that an agent offline for more than 30 days past its leaf's expiry can re-enroll without a reinstall. Keeping it widens what a stolen machine's files give; deleting it, as today's token file is deleted, makes a long-off laptop need a new install or new credential files.
- **Whether a package's token is bound into its certificate** (for example the token id in the certificate) or only shipped beside it.
- **Whether a package can be refreshed on an installed machine that has not enrolled yet,** without a reinstall.
- **The step-up tier of the mint route** (section 3).
