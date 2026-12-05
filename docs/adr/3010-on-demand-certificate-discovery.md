---
status: accepted
date: 2026-12-04
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision; scoping rulings of 2026-12-03 and
  2026-12-04). Ratified by PR approval from the engineering colleagues under the dev-branch
  protection rule (at least one non-author approval).
effective: >-
  Binding on merge for the `certificates` plugin: the `discover` action, the `protocols` action
  (D10), the restricted stored-row tier of every certificates action, and the shared extractor
  under `agents/shared/cert_*.hpp`.
scope: >-
  agent, server: how certificates held in operating-system stores are discovered on demand, who
  may read the stored answer, how long it is kept, what personal data it carries, and the bounds
  every read keeps; and (D10) what a device is configured to speak and which certificate each of
  its services presents
builds-on: >-
  ADR-3008 (bounded OS calls in agent core), ADR-0033 (restricted tier for stored rows)
related: ["3008-bounded-os-calls-in-agent-core", "0070-cryptographic-asset-inventory-placement"]
context-refs: ["agents/plugins/certificates/README.md", "agents/shared/cert_object.hpp", "agents/shared/cert_rows.hpp", "agents/core/include/yuzu/agent/win_cert_store_read.hpp", "agents/core/include/yuzu/agent/keychain_read.hpp", "agents/plugins/certificates/src/protocols_action.hpp", "agents/plugins/certificates/src/protocols_model.hpp", "server/core/src/capability_decls/plugin_action_catalogue_certificates.hpp", "docs/crypto-slice2-certificate-design.md"]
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
kill-switch seed (an operator can still turn it off through the plugin-config kill switch, as for
`file_search`; the plugin README says how). It declares no `continuation_param`: the answer is paged by a
sealed `cursor` that the agent issues and checks. The server never retains the `cursor` request
parameter (it erases it from the execution record and from approval arguments). The `cursor` row an
answer carries is the sealed token, stored like every other row of the plugin, in the restricted tier.

### D2. Access: every certificates result is restricted

Every row of the plugin (`list`, `details`, `delete`, `discover`, `protocols`) carries
`StoredRowTier::ForensicsRead`. The tier is per plugin because the response store records the
plugin, not the action, and `derive_forensics_plugin_set` refuses a plugin whose rows disagree. No
new read path, permission or audit verb is added: a stored certificates result is read through
the paths every restricted plugin uses, which need the global `Forensics:Read` permission and
write `response.forensics.read`. The tier of a stored row is decided when the row is read, by the
plugin that wrote it. With RBAC off, which is how it ships, the reader is an Administrator. RBAC controls
are out of scope here.

What the tier means for a certificates action, stated once:

- Nothing is published to the live output stream for any caller, and the text of a failure is reduced
  before it reaches a sink.
- A policy check on a certificates action is dispatched, but its answer is withheld from the evaluator, so
  the target reads `unknown`; a refusal reason that shows such a check as `blocked` is a separate change
  to the policy engine.
- A certificates result cannot seed a result set.
- The demo pack's certificates chart is empty for a reader without `Forensics:Read`.

### D3. Retention

Stored rows follow the normal response retention. No separate retention is introduced.

### D4. Personal data

A per-user row carries the user (a name on Linux and macOS, a SID and profile name on Windows) in
the `user` column of its `occ` row, and the container name for a per-user store. Subject and issuer
names of a certificate can hold a person's name or e-mail address; they are the certificate's own
content and are stored as read. Properties are bounded and never include key material (D6). The `protocols`
action (D10) adds connection, site, instance and listener names and certificate paths, stored as the
configuration writes them: the owner ruled on 2026-12-04 that they stay in the rows, at the Forensics read
tier, with the wording in the plugin README.

### D5. Sources, and what is not attempted

| OS | Read | Not attempted, and its coverage reason |
|---|---|---|
| Windows | Every system store of every location the system enumerates (`CertEnumSystemStore`), opened read-only and existing-only | A profile whose hive is not loaded is one row, `win:profile:<sid>`: `not_attempted: profile_hive_not_loaded`, for its hive-backed stores and its file-backed `My` store alike. No hive is ever mounted and no file of a profile is read. A profile HKEY_USERS calls loaded that the Users location did not carry (a logon between the two reads) is one row, `partial: store_changed_during_read`, and nothing of it is read. A profile list that cannot be read says why (a cut list, an unreadable list): never a silent skip. |
| Linux | The trust roots of `docs/crypto-slice2-certificate-design.md` and the p11-kit source directories, depth 2, links never followed, network mounts refused | A root that is a link: `not_attempted: root_is_link`. An absent root: complete, reason `absent`. |
| macOS | The keychains on the system and common domain search lists, and every `*.keychain`, `*.keychain-db` under `/Library/Keychains`; the console user's login keychain through the existing helper hop; trust settings of the system and admin domains | Other users' login keychains and the user trust domain: `not_attempted: needs_user_session`. |

A source is never removed from the plan because a device lacks it; it answers its own coverage
row.

The first build of this decision also read the `My` store of an unloaded profile from its directory on
disk. The owner ruled on 2026-12-04 that this change does not read an unloaded profile's `My` store from
disk: the content reader's behaviour on user directories is not yet measured (#9317) and the reads that
list the profiles are not bounded (#9401). The leg is deferred to #9440 and returns only after both.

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

- An object over 4 MiB (`kMaxObjectBytes`) is the most the agent decodes and keeps after hashing it. It is
  reported with decode `skipped`, note `over_object_bound`, no `bytes` rows, and
  makes its source's coverage `partial`. An object up to that size is delivered with its exact bytes,
  as the content reader read them: discover adds no control against a torn read beyond the reader's own
  stamp check (#9364), so a file over one 1 MiB chunk can be spliced by a rewrite the stamp cannot see,
  and the `id` and the `bytes` rows then describe the spliced read.
- The bounds limit what is reported, not the transient memory of a read. A reader holds the object it is
  hashing before the bound is judged: a Linux file is read in 1 MiB chunks into a window of at most 16 MiB
  and its PEM body is stripped and decoded from that window; a macOS query returns its whole result from
  Security.framework before the 20,000-item cap truncates it, and each certificate is hashed in place in
  the buffer Security.framework made. An over-bound object is hashed, identified and dropped, never
  walked as X.509 or delivered. The macOS key-attribute query and the label read (`cfstring_utf8`) also build
  their whole result before a bound is judged. Where a count or byte cap can be enforced before a copy it is (the Windows page
  copies no more contexts than its first pass counted, the trust-settings page has a byte budget, and a
  p11-kit value over 64 KiB is measured before it is copied); where it cannot, the peak is a small multiple
  of the read window.
- One walk keeps at most 65,536 records (`kMaxWalkRecords`: fields, name attributes, alternative
  names and extension records counted together), because a record costs several times the bytes it
  came from. Past it the walk stops with note `walk_stopped:record_cap`, decode is `failed`, and the
  object is still delivered with what was read and its exact bytes. The limit is one constant.
- A property over 64 KiB (`kMaxPropBytes`) is a `prop` row with value `-`, its real length and
  note `prop_over_bound`, and makes coverage `partial`.
- A slice is 8 MiB less a 1 MiB tail reserve (`kSliceBytes`, `kTailReserve`); the largest row is
  192 KiB, and a `static_assert` proves a fresh slice always writes at least one row, so no
  cursor can repeat forever.
- Every new blocking read of a store or a keychain, and the read of a file's content, is an exported
  agent-core function on `detail::bounded_single_flight` with its own slot and deadline (ADR-3008 D1, D2);
  the D6 table of that ADR lists them. Two kinds of read are not on the driver and run on the action
  thread under the action's cooperative 60 second deadline: the Windows registry reads that list the
  profiles (`enumerate_profile_list`, `enumerate_hku_subkeys_checked`, shared with nine other plugins)
  and the walker's directory listings (the trust roots, and `/Library/Keychains` on macOS). A shared
  bounded profile and HKEY_USERS reader in agent-core is a follow-up (#9401), not part of this decision.
- A property over its bound on any occurrence, whichever shell produced it, makes its source `partial`
  with reason `prop_over_bound`; an object neither reader reads as a certificate through its validity
  period is not delivered (D9).

Streaming delivery of objects over 4 MiB and of properties over 64 KiB is a follow-up.

### D8. Paging is replayable, not a snapshot

A cursor is valid only in the agent process that issued it. A keyed source (a store, a keychain)
resumes strictly above the floor identity it last delivered, so a certificate added below the floor
between two slices is missed and one added above it is seen. Inside a run of identical certificates
the position carries the run's identity and length with the count already delivered; the count is
used only while the run is still that run at that length, and otherwise the whole run is delivered
again (a duplicate, never a skip). The console user's login keychain resumes by object identity and
restarts from its first certificate when the recorded one is gone. A file source lists a directory
whole, at most 50,000 names (`WalkLimits::max_dir_entries`, the cap the file search uses): a directory
over it is skipped whole, none of its entries is read, and its source is `partial` with `walk_budget`.
Paged listing is not used. It was first set here, and the owner ruled on 2026-12-04 that this change does
not set `paged_dirs`, because the shared walker's own acceptance criterion (#9314) is that no consumer
sets it before the page listing is interruptible and filters names before decoding; turning it on is one
line once #9314 lands. A file source resumes by name between two slices, so an entry created below the
resume point between two slices is not visited, and nothing reports a gap. A replayed cursor repeats
its slice and never skips. The
`(id, occ_id)` pair is the dedupe key of an `occ` row and the join key of its `prop` rows.

### D9. Where the extractor lives, and how it decodes

`agents/shared/cert_x509.hpp` includes OpenSSL, which `docs/cpp-conventions.md` does not otherwise
allow in `agents/shared`; that file names it as the one exception. It sits there because the
certificates plugin and the later daily-sync collector both consume it, and `agents/shared` is the one
root both include. A pure DER walk (`cert_der.hpp`, no library) sits beside it and reads every value,
span and typed extension from one read of the bytes, so spans and values agree, the whole decode is
fuzzed, rows are the same on every OS, and the no-key gate can ban the key families of libcrypto
outright. libcrypto accepts or rejects the object, cross-checks four structures against the walk (version,
extension count, serial, validity times) and gives the digests and name hashes. A walk and libcrypto that
disagree give decode `failed` with note `walk_mismatch`, and the rows read are still written. The cost is
two hand-kept tables (algorithm names, named curves), each checked against libcrypto by a unit test. To
reverse the choice, re-base the typed fields on libcrypto's structures and keep the walk for spans.

A certificate is read as one however its walk ends once the walk has read its opening through the validity
period (version, serial, signature algorithm, issuer, validity), or stopped only for the record cap. A
malformed certificate (a bad extension, a nested length that overruns) is therefore delivered as a `cert` row
with decode `failed`, the notes `walk_incomplete` and `walk_stopped:<where>`, the fields read and its exact
bytes, and so is a BER certificate the definite-length walk cannot frame when libcrypto parses it as X.509
(`d2i_X509` accepts no key structure). A block that a PEM label or a store frames as a certificate but that
neither reader reads that way (a private key body, a request, a CRL, a foreign DER: every key encoding stops
before the validity period) is not delivered: no row and no byte of it leaves the device, its buffer is wiped,
and its source is `partial` with reason `unreadable_file`. The test is one predicate
(`CertWalk::certificate_shaped`) to reverse.

### D10. The `protocols` action

`protocols` reports what a device is configured to speak (a `proto` row: one setting of one source) and which
certificate each service is configured to present (a `binding` row), read from the fixed configuration of TLS,
SSH, IPsec and VPN software through the bounded content reader and, on Windows, the bounded registry read. It
carries the same stored-row tier as every certificates action (D2), is dispatched under `Security:Read` with no
approval and ships on; it decodes no private key (a certificate file that also holds one is read into a buffer
that is wiped, and no block labelled as a key is decoded), spawns nothing and follows no link.

- **Scope.** A `proto` row is evidence of its source and never a device-wide claim; a key a source does not set is
  one row with origin `default`, and only for a source read whole.
- **Names and paths (owner ruling, 2026-12-04).** Connection, site, instance and listener names stay in scope and
  certificate paths stay in `ref`, all at the Forensics read tier; a NetworkManager or OpenVPN profile is named by
  its directory and ordinal, never its file name. The plugin README states this wording.
- **Private-key paths (a default of this change; the 2026-12-04 ruling does not cover them).** Two routes put the
  path of a PRIVATE key in a row as written, at the same Forensics read tier: an sshd `HostKey` is a binding `ref`
  that is never read (resolve `unsupported_ref`), and a key path inside an `ssl_conf_command` or
  `SSLOpenSSLConfCmd` value stays in the value unless the value names a PIN. No key is opened, decoded or read;
  whether a key-file path belongs in a row at all is a privacy call, reversed by dropping `hostkey` from the ssh
  reference keys and withholding those values.
- **Links (owner ruling, 2026-12-04).** A link is named `link_not_followed` and never followed, which includes the
  stock Debian and Ubuntu virtual-host directories, the Red Hat crypto-policies back-ends, a packaged JDK's `conf`
  directory and certbot's `live` paths; the cost is stated in the README. Stock macOS is a further member the ruling
  did not name: `/etc/ssh/crypto.conf` is a link that both default ssh configurations include, so `mac.sshd` and
  `mac.ssh` end `inaccessible` with `link_not_followed` and no rows (measured on one macOS 27 host). A safe
  link-target read in the agent-core reader is an ADR-3008 clause 6 change and its own pull request (#9495 stays
  open for it).
- **Binding identity.** The resolver frames a referenced file with discover's own `parse_cert_file`, counts an
  object only when discover's own decoder reads it as a certificate (D9: a body a label frames that no reader reads
  as one is handed to the decoder and rejected, never counted, its digest discarded and nothing of it in a row, and
  a file with such a block is `not_a_certificate`), and takes the SHA-256 of the DER, so `cert_id` is the `id` of
  discover's `cert` row by shared code, not by a copied recipe. A thumbprint is one bounded system-store find
  (`read_cert_store_item_by_sha1`, ADR-3008 D6) that returns only the identity, in a store whose name passed
  `valid_cert_store_name`. A `presented` binding that names a file with several certificates takes the first, in
  block order, so a chain file names its leaf. A certificate file can hold a private key block: it is read into a
  buffer zeroed on every exit (its capacity, though not the heap blocks a growing read freed: #9493) and no block
  labelled as a key is decoded.
- **Coverage.** The trailer says `coverage=complete` only when every source ended without a gap. An unsupported
  source, a host with no system crypto-policies, and a binding unresolved by a host fact or a fixed rule are not
  gaps; a read that was tried and could not find out is (`binding_unresolved`). This differs from `discover`'s
  trailer on purpose: with permanent unsupported sources, and certbot-style bindings that are links on every such
  host, a rule that counted them would make `complete` unreachable. The exemption is for BINDINGS only: a link met
  while reading a SOURCE (a link entry in a listing, a link as a configuration file or on its path) ends that source
  with a gap (`inaccessible`, or `partial` for a link entry in a listing) on purpose, so a Debian or Ubuntu host with
  nginx or Apache installed (`sites-enabled`), a Red Hat host (the crypto-policies back-ends), a host with a packaged
  JDK and a stock Mac (`/etc/ssh/crypto.conf`; measured on one macOS 27 host) answer `coverage=partial` on every call
  until a safe link-target read exists (#9495). One line (`is_gap`) reverses the binding rule. Stock Ubuntu's own
  `openssl.cnf` is a further host that stays partial, for a reason that is not a link: it names two include
  directories a stock host lacks (`/var/lib/crypto-config/profiles/current/openssl.conf.d` and
  `/etc/ssl/openssl.conf.d`), and an include of an absent path ends `linux.openssl` `partial` with `named_file_absent`
  (measured on one Ubuntu 26.04 host). An OpenSSL include of a directory is read as a single file, so the drop-in
  files inside a directory that does exist are not read; both stand until #9591 is fixed, which reads an include
  directory as a listing and treats an absent target as not installed.
- **Paging.** One source at a time under a `cp1` cursor sealed under the key `discover` draws; a resumed source
  validates a digest of the rows already delivered, taken before certificates are resolved, and is never complete
  without it. A slice that cannot reach its cursor row in 30 seconds closes the source (`source_work_budget`).
- **Unsupported sources.** `win.winrm`, `win.ipsec`, `mac.profiles` and `mac.managed_prefs` ship unsupported with
  a closed reason because no capture proves their format; a source is added with the capture that proves it.
- **Invariants.** Only the allow-listed keys of a source reach a row: a value that names a PIN is withheld, a
  private key directive is never followed and no block labelled as a key is decoded. The report is read one source
  at a time. The cursor's mac and then the query it names are checked before any boundary call, so a forged or
  foreign cursor reads nothing. A certificate a binding names is read only through the bounded content reader (at
  most 4 MiB, into a buffer zeroed on every exit) or the bounded store find, never by another open or a process.

## Consequences

- A reader of stored certificates results who does not hold global `Forensics:Read` loses the
  read; `docs/user-manual/upgrading.md` records it.
- A later reader of the daily sync can reuse the extractor without a second decoder.
- A source whose root a lab host lacks is proved by seeding it there, not by removing it.
