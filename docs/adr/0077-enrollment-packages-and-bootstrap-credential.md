# ADR-0077: Enrollment packages: the certificate an agent carries before its first connection

- **Status:** Proposed. Decisions taken by Nathan Dornbrook on 2026-12-06 (the package itself, and later the same day the domain-joined Windows route and the credential's life after enrollment); the ADR is ratified with ADR-0074's wave 0 sign-off.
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
- **It confers no approval.** Approval comes from a machine proof or a fallback, in the order of section 7, or from auto-approval only where an operator has enabled it for that kind of proof. A package with no token, on a machine that offers no machine proof, puts its agents in the approval queue.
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
- **The agent keeps its package credential after enrollment (decided by Nathan Dornbrook on 2026-12-06).** It stays enroll-only for its whole life: it never reaches any class but bootstrap, and is never proof of the agent's own id. An agent whose own leaf is lost, or has been expired for more than 30 days (ADR-0074 D6's update), uses it to enroll again with a fresh proof, without a reinstall. A machine's files therefore give whoever copies them the package's bootstrap access as well as the agent's leaf; revoking the package ends the first.
- **An expiry warning** reaches the operator well before a package expires (wave 2 sets the lead time), because machines imaged with it stop enrolling on that day.

### 5. At the edge

- Every check of ADR-0074's updated D2 and D8 applies: TLS 1.3, the hybrid group, ML-DSA-65, the chain to the trust root through an allowed direct issuer, the CRL, the tenant.
- A bootstrap certificate past its notAfter is refused. ADR-0074 D6's 30-day exception covers agent leaves only.
- The pre-handshake per-source limit and the bootstrap class's own concurrency cap (ADR-0074 D2's update) bound what a holder of a package, or anyone without one, can make the gateway spend.
- A draining gateway refuses the bootstrap class from the start of its drain window.

### 6. Audit and observability

The mint, re-issue, revocation and download of a package are audit rows naming the operator and the package id, never the key. Wave 2 names the verbs and adds them to its Done-when, with metrics for bootstrap-class handshakes and refusals by reason (per package only if the package count stays bounded) and the expiry alert above.

### 7. Domain-joined Windows estates: Yuzu issues after a machine proof (route B now, route A later)

**Decided by Nathan Dornbrook on 2026-12-06.** Customers who are not crypto-aware are expected to be domain-joined Windows estates. Two routes were weighed. In route A the customer's AD CS issues the certificate the agent presents. AD CS issues ML-DSA-65 only from a newly installed Windows Server 2025 CA to Windows 11 24H2 or later clients, and its keys live in Windows key storage, which gRPC on OpenSSL cannot use except by exporting the key. Route A would also move issuance outside `sign_agent_csr`, put the fleet in WP01's uncovered row, and make revocation depend on the customer's CRL. In route B the agent makes its own ML-DSA-65 key and CSR with its own OpenSSL, proves the machine's identity to the server, and Yuzu issues the leaf as it does today. Route B works on every Windows version the agent supports and keeps the signer, the CRL publisher and `is_revoked()` unchanged.

- **W1. First-start enrollment is pre-provisioning.** An agent that starts with its installed package credential and enrolls through the bootstrap class on its first connection counts as pre-provisioned (ADR-0074, D2's update). No enrollment step runs inside the installer.
- **W2. The proof order** is: a Kerberos ticket for the machine's computer account, then a signature by a computer certificate the customer already issued to that machine, then a single-use enrollment token or an operator's approval. The first proof the machine can offer is used. Auto-approval can be enabled per proof type, and is off by default for every type.
  - **The Kerberos proof.** The agent's service account reaches the network as the computer account, so the agent obtains a service ticket for Yuzu's service principal through SSPI with no secret of its own. The ticket is bound to the enrollment (the server's nonce and the CSR's public key) so it cannot be replayed for another key. It needs a domain controller, or a KDC proxy, at first enrollment only; after that the agent renews its Yuzu leaf from anywhere (ADR-0074 D6).
  - **The computer-certificate proof.** The agent signs the server's nonce and its CSR's public key through CNG with a computer certificate the customer already deploys (for Wi-Fi or VPN, for example). CNG makes the signature, so a non-exportable or TPM-held key works. The certificate is classical; it is a proof, never a TLS certificate.
  - **Binding a machine to an agent id.** A machine proof binds the agent id to the machine's domain identity (the domain and the computer account's SID; for the certificate proof, the identity the server pins from that certificate at first sight), never to a host name. The first proof for a machine creates the binding. A later proof for the same machine may re-issue for the bound id; that is a new row in the re-registration decision, at least as strong as a single-use token. A proof for a different machine never reaches an existing id. A cloned machine that was not re-joined shares its SID and is treated as the same machine (Consequences).
- **W3. A narrow exception to "a registered CA is never a trust anchor" (the registered-CRL-source routed concern), for enrollment proofs only.** For the computer-certificate proof, an operator may register a classical customer issuing CA, and the server may chain a proof's certificate to it, with that CA's CRL checked and fail-closed when stale. Such a CA is never a trust anchor for connection authorization: no listener, gateway or verifier admits a TLS peer by it, and it never enters the CA store a TLS stack uses. The routed-concern row is amended with this exception, with `security-guardian`, in the slice that builds the proof; until then the row stands as written.
- **W4. Kerberos is opt-in.** An install that enables it gives Yuzu a keytab for its service principal. The keytab is a long-term domain secret: whoever holds it can mint a ticket for any computer and so ask for any machine's agent leaf. It is held under ADR-0010 custody (never a plain column, never in a log), carries AES keys only, and is rotated on a schedule the operator can see.
- **W5. Disabling or deleting a computer account in AD revokes that machine's Yuzu leaf.** A recorded requirement for a later slice, not built with route B's first slice. Until then, decommissioning needs a Yuzu revoke as well; disabling the account stops new Kerberos proofs only.
- **W6. Entra-only laptops** (no on-premises computer account, so no Kerberos proof) use the computer-certificate proof with a classical certificate Intune delivers, plus a token or an operator's approval. First-class Entra device identity is not required.
- **W7. No customer-issued agent certificates for now.** Customer-rooted trust is subordinate mode only (ADR-0074 D4). Route A is built only when a customer asks for it and its preconditions hold: an ML-DSA AD CS hierarchy, confirmed autoenrollment of an ML-DSA computer template, a key path gRPC can use, and its own ADR for an external-issuer admission chokepoint.
- **W8. An exportable software key and a key file are the same custody class.** Route A would bring no hardware-backed key today; hardware-backed agent keys remain a later requirement (ADR-0074 D4's update).

Owed before route B's slices: spikes on a small Windows domain, to confirm that the Windows Kerberos provider carries application-chosen channel-binding data and that a Linux GSSAPI acceptor checks it, and which field AD CS writes as a computer certificate's SID.

## Alternatives considered

| Alternative | Why not |
|---|---|
| One bootstrap certificate per install, baked into every installer | Anyone with any installer holds it, as with a fleet token, and revoking it strands every machine not yet enrolled at once. |
| A per-device certificate, exchanged for a token at install time | The exchange needs a channel without a client certificate, which ADR-0074's update removes, or a second, HTTPS, way in. |
| The customer's machine certificate as the TLS client credential | gRPC on OpenSSL cannot use a key held in CNG, a TPM or the Keychain, and a customer CA is not ML-DSA today. It stays an application-layer proof made inside the bootstrap class (ADR-0074 D4). |
| Route A now: the customer's AD CS issues the agent's TLS certificate | Needs a new Windows Server 2025 CA and Windows 11 24H2 or later clients, and a key gRPC on OpenSSL can use only by exporting it; moves issuance outside `sign_agent_csr`, leaves the fleet outside the WP01 proof, and makes revocation depend on the customer's CRL (section 7, W7). |
| No certificate for enrollment (keep a certless door) | Contradicts the decision that every connection is mutual TLS, and keeps the PKI rule that forbids authorizing `:50051`. |

## Consequences

- Every installer now carries a secret: the package's key. Its exposure is bounded by the package's scope, the bootstrap class, approval, and revocation or expiry (ADR-0074's Accepted risks, update of 2026-12-06).
- Route B adds a keytab to what an install may hold (W4), a machine-to-agent-id binding the server keeps, and a registered customer CA for enrollment proofs only (W3). A cloned machine that was not re-joined to the domain shares the original's SID, so its proof re-issues the original's agent id; this residual is stated, not closed.
- The approval queue stays the gate for a package without a token, so an extracted key gives no more than a queue entry the operator must approve.
- Operators manage packages as they manage tokens today, plus their expiry. Imaging pipelines rebuild images or replace credential files when a package is re-issued.
- `docs/user-manual/` gains the package lifecycle with slice S6; `docs/pki-architecture.md` gains the bootstrap purpose in `ca_issued`.

## Open questions

Resolved on 2026-12-06 by Nathan Dornbrook: the domain-joined Windows route (section 7); the agent keeps its package credential after enrollment (section 4).

- **Whether a package's token is bound into its certificate** (for example the token id in the certificate) or only shipped beside it.
- **Whether a package can be refreshed on an installed machine that has not enrolled yet,** without a reinstall.
- **The step-up tier of the mint route** (section 3).
- These, and the slice placement, are settled in review (decision of 2026-12-06).
