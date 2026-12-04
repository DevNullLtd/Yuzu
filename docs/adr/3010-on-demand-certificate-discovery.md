---
status: accepted
date: 2026-12-04
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision; scoping rulings of 2026-12-03 and
  2026-12-04). Ratified by PR approval from the engineering colleagues under the dev-branch
  protection rule (at least one non-author approval).
effective: >-
  Binding on merge for the `certificates` plugin: the `discover` action, the restricted stored-row
  tier of every certificates action, and the shared extractor under `agents/shared/cert_*.hpp`.
scope: >-
  agent, server: how certificates held in operating-system stores are discovered on demand, who
  may read the stored answer, how long it is kept, what personal data it carries, and the bounds
  every read keeps
builds-on: >-
  ADR-3008 (bounded OS calls in agent core), ADR-0033 (restricted tier for stored rows)
related: ["3008-bounded-os-calls-in-agent-core", "0070-certificate-inventory-daily-sync"]
context-refs: ["agents/plugins/certificates/README.md", "agents/shared/cert_object.hpp", "agents/shared/cert_rows.hpp", "agents/core/include/yuzu/agent/win_cert_store_read.hpp", "agents/core/include/yuzu/agent/keychain_read.hpp", "server/core/src/capability_decls/plugin_action_catalogue_certificates.hpp", "docs/crypto-slice2-certificate-design.md"]
---

# ADR-3010: On-demand certificate discovery

## Context

Nothing reports certificates fleet-wide today. `certificates.list` answers for one store and
drops most of a certificate; the daily-sync inventory of ADR-0070 (#9309) stores a fixed subset on
a schedule. An operator who asks "which devices hold a certificate signed with SHA-1, or issued by
this CA, or expiring in 30 days" has no answer that does not wait for a sync.

## Decision

### D1. `discover` is an on-demand action beside the ADR-0070 daily sync

`certificates.discover` reads the operating-system stores of the device that runs it, on request,
and answers with every data point the extractor decodes (`agents/shared/cert_*.hpp`). It does not
replace the daily sync and does not write to its store. Both will share the extractor: the daily
sync's collector is rebased on `cert_x509.hpp` in a later change. This is the decision #9309 asked
for.

The action is `ReadOnly`, `Security:Read`, risk `Low`, with no approval gate, and ships on with no
kill-switch seed. It declares no `continuation_param`: the answer is paged by a sealed `cursor`
that the agent issues and checks, and that the server never retains.

### D2. Access: every certificates result is restricted

Every row of the plugin (`list`, `details`, `delete`, `discover`) carries
`StoredRowTier::ForensicsRead`. The tier is per plugin because the response store records the
plugin, not the action, and `derive_forensics_plugin_set` refuses a plugin whose rows disagree. No
new read path, permission or audit verb is added: a stored certificates result is read through
the paths every restricted plugin uses, which need the global `Forensics:Read` permission and
write `response.forensics.read`. The change applies to results already stored. With RBAC off,
which is how it ships, the reader is an Administrator. RBAC controls are out of scope here.

### D3. Retention

Stored rows follow the normal response retention. No separate retention is introduced.

### D4. Personal data

A per-user row carries the user (a name on Linux and macOS, a SID and profile name on Windows) in
the `user` column of its `occ` row, and the container name for a per-user store. Subject and issuer
names of a certificate can hold a person's name or e-mail address; they are the certificate's own
content and are stored as read. Properties are bounded and never include key material (D6).

### D5. Sources, and what is not attempted

| OS | Read | Not attempted, and its coverage reason |
|---|---|---|
| Windows | Every system store of every location the system enumerates (`CertEnumSystemStore`), opened read-only and existing-only; the `My` store on disk of each profile whose hive is not loaded | The other hive-backed stores of an unloaded profile: `not_attempted: profile_hive_not_loaded`. No hive is ever mounted. |
| Linux | The trust roots of `docs/crypto-slice2-certificate-design.md` and the p11-kit source directories, depth 2, links never followed, network mounts refused | A root that is a link: `not_attempted: root_is_link`. An absent root: complete, reason `absent`. |
| macOS | System and common keychains, and every `*.keychain`, `*.keychain-db` under `/Library/Keychains`; the console user's login keychain through the existing helper hop; trust settings of the system and admin domains | Other users' login keychains and the user trust domain: `not_attempted: needs_user_session`. |

A source is never removed from the plan because a device lacks it; it answers its own coverage
row.

### D6. Windows certificate properties

A property is copied raw, bounded at 64 KiB, and written as one `prop` row. A property that yields
or transfers a key handle, or carries smart-card or key-container data, is refused by its id; the
rule is a pure function (`cert_prop_readable`, `agents/core/include/yuzu/agent/win_cert_store_read.hpp`)
and the refused ids are the only place their symbols are spelled (`tests/test_certificates_no_key_material.py`).
Enumerated against the Windows SDK header (`wincrypt.h`):

| Id | Symbol | Rule |
|---|---|---|
| 1 | `CERT_KEY_PROV_HANDLE_PROP_ID` | refused (key handle) |
| 5 | `CERT_KEY_CONTEXT_PROP_ID` | refused (key handle) |
| 6 | `CERT_KEY_SPEC_PROP_ID` | refused (read from the key provider information instead) |
| 16 | `CERT_SMART_CARD_DATA_PROP_ID` | refused (smart-card data) |
| 18 | `CERT_FORTEZZA_DATA_PROP_ID` | refused (smart-card data) |
| 76 | `CERT_SMART_CARD_ROOT_INFO_PROP_ID` | refused (smart-card data) |
| 78 | `CERT_NCRYPT_KEY_HANDLE_PROP_ID` | refused (key handle) |
| 79 | `CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID` | refused (key handle) |
| 90 | `CERT_SCARD_PIN_ID_PROP_ID` | refused (smart-card data) |
| 91 | `CERT_SCARD_PIN_INFO_PROP_ID` | refused (smart-card data) |
| 99 | `CERT_NCRYPT_KEY_HANDLE_TRANSFER_PROP_ID` | refused (key handle transfer) |
| 100 | `CERT_HCRYPTPROV_TRANSFER_PROP_ID` | refused (key handle transfer) |
| 2 | `CERT_KEY_PROV_INFO_PROP_ID` | never copied raw (it holds pointers); read once and flattened to provider, container, type and key spec text |
| every other | | sized first, copied when at most 64 KiB; an id the extractor has no name for is emitted as `win.prop.<id>` with its raw value |

Key association is the presence of id 2 in the enumerated ids. No key API is called on any
operating system.

### D7. Bounds

- An object over 4 MiB (`kMaxObjectBytes`) is the most the agent holds in memory to hash and
  decode. It is reported with decode `skipped`, note `over_object_bound`, no `bytes` rows, and
  makes its source's coverage `partial`.
- A property over 64 KiB (`kMaxPropBytes`) is a `prop` row with value `-`, its real length and
  note `prop_over_bound`, and makes coverage `partial`.
- A slice is 8 MiB less a 1 MiB tail reserve (`kSliceBytes`, `kTailReserve`); the largest row is
  192 KiB, and a `static_assert` proves a fresh slice always writes at least one row, so no
  cursor can repeat forever.
- Every new blocking read is an exported agent-core function on `detail::bounded_single_flight`
  with its own slot and deadline (ADR-3008 D1, D2); the D6 table of that ADR lists them.

Streaming delivery of objects over 4 MiB and of properties over 64 KiB is a follow-up.

### D8. Paging is replayable, not a snapshot

A cursor is valid only in the agent process that issued it. A keyed source (a store, a keychain)
resumes strictly above the floor identity it last delivered, so a certificate added below the floor
between two slices is missed and one added above it is seen. A directory that is paged keeps its
identity only while it is unchanged: an entry created below the cursor floor between two pages is
not visited, and nothing reports a gap. A replayed cursor repeats its slice and never skips. The
`(id, occ_id)` pair is the dedupe key of an `occ` row and the join key of its `prop` rows.

## Consequences

- A reader of stored certificates results who does not hold global `Forensics:Read` loses the
  read; `docs/user-manual/upgrading.md` records it.
- A later reader of the daily sync can reuse the extractor without a second decoder.
- A source whose root a lab host lacks is proved by seeding it there, not by removing it.
