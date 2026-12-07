---
status: accepted
date: 2026-12-04
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision; scoping rulings of 2026-12-03,
  2026-12-04 and 2026-12-06). Ratified by PR approval from the engineering colleagues under the dev-branch
  protection rule (at least one non-author approval).
effective: >-
  Binding on merge for the `certificates` plugin: the `discover`, `scan`, `protocols` and `walk` actions (D10, D11
  and D12), the restricted stored-row tier of every certificates action, and the shared extractor under
  `agents/shared/cert_*.hpp`.
scope: >-
  agent, server: how certificates held in operating-system stores are discovered on demand, who
  may read the stored answer, how long it is kept, what personal data it carries, and the bounds
  every read keeps; and (D11) what a device is configured to speak and which certificate each of
  its services presents; and (D12) the certificates found on the local disks by a walk that reads after the likely places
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

Every row of the plugin (`list`, `details`, `delete`, `discover`, `protocols`, `scan`, `walk`) carries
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
- A policy check on a certificates read action (`list`, `details`, `discover` or `protocols`) is dispatched, but its answer
  is withheld from the evaluator, so the target reads `unknown`; a check on `certificates.scan` or `certificates.walk` is gated
  (D10, D12) and shows `blocked`, because it is refused before anything is sent.
- A certificates result cannot seed a result set.
- The demo pack's certificates chart is empty for a reader without `Forensics:Read`.

### D3. Retention

Stored rows follow the normal response retention. No separate retention is introduced.

### D4. Personal data

A per-user row carries the user (a name on Linux and macOS, a SID and profile name on Windows) in
the `user` column of its `occ` row, and the container name for a per-user store. Subject and issuer
names of a certificate can hold a person's name or e-mail address; they are the certificate's own
content and are stored as read. Properties are bounded and never include key material (D6). The `protocols`
action (D11) adds connection, site, instance and listener names and certificate paths, stored as the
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
  and the walker's directory listings (the trust roots, and `/Library/Keychains` on macOS); `protocols` also lists
  directories of configuration files on the action thread, under its own 30 second slice clock; `scan` puts more of its work there: its directory listings, the synchronous parse of each file (PEM, DER, PKCS#7, PKCS#12 with its key derivation, the keystores) and the in-memory SQLite image of a cert9, bounded by the deadline the driver checks between two reads and by the bounds of D10 (one key derivation cannot be interrupted). A shared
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
restarts from its first certificate when the recorded one is gone. A `discover` or `scan` file source lists a directory whole, at most 50,000 names (`WalkLimits::max_dir_entries`, the cap the
file search uses): a directory over it is skipped whole, none of its entries is read, and its source is `partial` with
`walk_budget`. Only the disk root of `walk` (D12) sets `paged_dirs`; no other certificates source does. There a directory over
the cap is read in pages. The page listing is interruptible: it asks the slice's stop hook as it reads names and answers an
interrupted page, and a read already in flight is not interrupted. It builds no entry for a name the page cannot take; the
Windows leg converts each name before that test (#9607). A file source resumes by name between two slices, so an entry created below the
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

### D10. `scan` searches the places a certificate is likely to have been left

`scan` is `discover`'s driver (slices, sealed cursor, coverage rows, filters, `as_of`) over a different plan, in
the same plugin and under the same tier: every `scan` row is `StoredRowTier::ForensicsRead` (D2). The plan is a
list of fixed roots, each one walk of one tree to a fixed depth, source kind `file` (a second `source_kinds`
vocabulary: `discover` refuses `file` and `scan` refuses discover's six, both with `bad_source_kinds`, so neither
silently reads nothing). A cursor of one action is refused by the other because the plan it names differs; on
Linux a changed list of local users is a changed plan (`bad_cursor`).

**Gate.** `scan` is `ReadOnly` at `Security:Read` with risk `Medium` and `ExecuteGate::AdminOrApproval`,
`StoredRowTier::ForensicsRead`, no continuation parameter (an approval covers one dispatch, a resumed slice is
another; `walk` alone declares one, D12). `discover` opens the fixed stores of the OS; `scan` opens files nobody named, which is the difference
the gate answers. It is on by default; the plugin-config kill switch turns it off (`?action=scan`).

**Locations (D10a).** Linux: `/etc` 4 levels, `/etc/pki/ca-trust/extracted/java` 1, `/opt` 4, `/srv` 4,
`/usr/local/etc` 3, `/usr/lib/jvm` 4, `/usr/java` 4, and for each local user (uid 0 and from 1000, at most 64,
read from `/etc/passwd` by a size-capped no-follow read that has no deadline of its own, ADR-3008 D7) the NSS, Firefox, snap Firefox and Thunderbird profile
directories. macOS: `/private/etc` 4, `/opt` 4, `/usr/local/etc` 3, the Java virtual machines 6, `/Library/Application
Support` 3. Windows, from the known-folder API: `ProgramData` 4, the Java vendors, Apache, OpenVPN and PostgreSQL
directories under both Program Files folders, and the nginx, Apache and XAMPP configuration directories of the
system drive. **The per-user profile directories of Windows and macOS are not read.** Nothing
measured them under antivirus, cloud placeholders or consent prompts, so each is one coverage row,
`not_attempted` with `user_dir_unmeasured`; Linux local-user NSS profiles are read (no placeholder or prompt
exists there, and a network or autofs home is refused by the mount check). The tables are a starting point: the
file counts and times per root go in the pull request and any change is recorded in the pull request.

**Candidates (D10b).** A name decides whether a file is opened (tier 1 read in full; tier 2, a file with no
extension or a configuration or text extension, read in full only when its first 64 KiB hold a certificate or PKCS#7 PEM
block at the start of a line, a DER sequence or a keystore magic; the sniff bytes are wiped and never reach a parser; a file with the extension `.key` and every unlisted name is
never opened). The reading is in process (ADR-3002 rung 1), by magic: PEM, DER, PKCS#7, PKCS#12, JKS, JCEKS, NSS
cert9; BKS has no magic and is read only under a keystore name (`.bks`, `.keystore`, `.truststore`, `.ks`, `cacerts`,
`jssecacerts`). **NSS cert8 (Berkeley DB), BCFKS, IBM KDB and BouncyCastle UBER are recognised by name and
reported `unsupported` with `format_unsupported`, never parsed.** The Windows serialized store (`.sst`) is
reported the same way until a Windows-written file exists to read against.

**Passwords and keys (D10c).** No password parameter exists and no secret is fetched. A PKCS#12 is tried with no
password, the empty password and Java's default, a JKS, JCEKS or BKS with the empty password and Java's default (a null password
skips a Java store's integrity check, so nothing is verified by it and the store reads `not_verified`), each against the integrity value or MAC only (a PKCS#12 with no MAC has none: its first encrypted safe is tried instead); the row says which
opened it (`ks.opened_with`) and never says the password. Operator-supplied passwords are a later change on the
secret plane. **No private key is parsed or returned:** key bags and key entries are skipped
by their length without being parsed, and `tests/test_certificates_no_key_material.py` names, per file, what each
reader may call. The buffer a read returns (the sniff, the read and the second read), each decrypted safe and
each derived key are wiped on every exit after the read returns, a throw included. **Freed and not wiped:** the
chunk copies the shared file reader (`agents/shared/fs_read.hpp`) makes while it reads, whatever it had assembled
when a read failed or a chunk call threw, and OpenSSL's own copy of a decoded PKCS#12 (its structure does not
expose it). The shared reader has other callers, so wiping it is a change of its own and not part of this one. A
tier 2 file is read whole only on a certificate or PKCS#7 block at the start of a line, a DER sequence or a
keystore magic. A tier 1 `.pem` or a PKCS#12 does put key-bearing bytes in memory: the claim is that none is
parsed or returned, not that none is read and not that every copy is wiped.

**Key-derivation work is bounded in total (D10d).** The driver checks its deadline between two reads and then
runs the parser synchronously, so a planted file holding many encrypted safes, each within a per-call limit,
could hold a command worker far past the action's deadline. One seam, `KdfBudget`, stands in front of every
derivation (a PKCS#12 MAC check, each safe decrypt, the BKS integrity key): one derivation at most 1,000,000
iterations, a file's derivations together 3,000,000 iteration units, 16 encrypted safes a file, and the action's
stop predicate asked before every derivation, with the iteration count read from the structure first. A scheme
whose cost cannot be read that way (scrypt, an unknown PBES2 key function) is never run. A refusal ends the
file's derivations with `kdf_over_bound` or `deadline_exceeded`; what was already read is reported. One derivation
cannot be interrupted: the action's deadline can be overshot by one, and the per-call limit was not measured on a
slow host. The lexical gate allows the derivation entry points only inside the wrappers that ask the budget first.

**The PKCS#12 cipher set (D10e).** The reader decrypts in a private OpenSSL context, never the global one, with the
default provider only and loads no provider. A safe that needs the legacy provider (RC2, RC4, RC5, DES, as a PBES1 scheme or as the encryption scheme of a PBES2 safe, whatever its key function) is
`partial|legacy_cipher_unavailable` on every OS: the module is not shipped with the vcpkg static OpenSSL and the only other
route is an internal symbol, so legacy cannot be proved on all three OSes, and the same bytes must give the same
answer on all three. Widening it is one decision once it is measured on all three.

**Integrity of a read (D10f, #9364).** Every chunk call opens the file again by path, so only bytes that came from
one chunk call rest on a single stamped handle. Bytes assembled from more than one chunk call are read a second
time and the two reads compared byte for byte; a mismatch is `partial` with `store_changed_during_read` and
nothing from that file is reported. A read, a second read, a sniff or a key derivation that the action's stop
predicate cut is read again by the next slice from the same position, and the third cut at one position is
`partial` with `deadline_exceeded`; a read cut by the file's own 30 second deadline is `deadline_exceeded` at once.
A second read that fails or is cut is that, never a change; the one exception is a second read that finds the file
gone, or a link or another non-regular file in its place, which is `store_changed_during_read`. The rule is keyed on how the bytes were
assembled, never on file size, and a tier 2 file that hits the sniff is read from offset 0 again through the same
path. It cannot see a rewrite that lands identically twice. A listing the walker could not finish before it entered
a directory, completed an entry or restarted is tried again, and the third such cut at one position skips the
innermost directory of the position, or ends the root, with `partial` and `no_progress`; a walk that ends with an
exception outside a listing is counted the same way. A listing that ends with an exception is that directory's gap,
`partial` with `unreadable_directory`, and the walk goes on. `paged_dirs` is off for
`discover` and `scan`: a directory over the entry cap is `partial` with `walk_budget`.

**What a reader may rely on.** Every refusal and reason is a closed token of the coverage table; a failed or cut
read is a gap, never `absent` (a file that is gone, or has become a link or a non-regular file, between its listing and its
first read is not reported, as a link at listing is not); a certificate that does not decode is a `cert` row with decode `failed`; a text that
names a keystore alias or friendly name is escaped by the row layer; the buffer a read returns and each decrypted
safe are zero when the parse ends, a throw included (what the shared reader held before it returned is freed,
not wiped: D10c). To reverse D10a, change the tables; D10e, widen the cipher set; D10c,
build the secret-plane parameter.

### D11. The `protocols` action

`protocols` reports what a device is configured to speak (a `proto` row: one setting of one source) and which
certificate each service is configured to present (a `binding` row), read from the fixed configuration of TLS,
SSH, IPsec and VPN software through the bounded content reader and, on Windows, the bounded registry read. It
carries the same stored-row tier as every certificates action (D2), is dispatched under `Security:Read` with no
approval and ships on. It is not gated as `scan` is (D10): `scan` searches places nobody named, while `protocols`
reads only the fixed configuration paths of the supported software, the configuration files those include (to a
depth of four), the directories it lists and the certificate files they name, and no content of such a file reaches a
row, only the identity of the certificate it holds; it decodes no private key (a certificate file that also holds one is read into a buffer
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
  link-target read in the agent-core reader is an ADR-3008 D6 change and its own pull request (#9495 stays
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
  `win.ldaps` ends unsupported with `implicit_certificate_selection` (the service picks its certificate itself, so
  no configuration names one) and `win.nginx` and `win.apache` with `no_fixed_location` (Windows gives them no
  fixed configuration path).
- **Invariants.** Only the allow-listed keys of a source reach a row: a value that names a PIN is withheld, a
  private key directive is never followed and no block labelled as a key is decoded. The report is read one source
  at a time. The cursor's mac and then the query it names are checked before any boundary call, so a forged or
  foreign cursor reads nothing. A certificate a binding names is read only through the bounded content reader (at
  most 4 MiB, into a buffer zeroed on every exit) or the bounded store find, never by another open or a process.

### D12. `walk` reads the local disks after the likely places

`walk` is `discover`'s driver over one more list of sources, in the same plugin and under the same tier (every `walk` row is
`StoredRowTier::ForensicsRead`, D2). One slice reads, in order, **four stages under one cursor**: `discover`'s plan, `scan`'s
plan, the notes (a mount the walk refuses, the user directories it leaves, a disk list it could not read) and one `disk`
unit per local mount, or per fixed drive on Windows. A stage's plan is built only when a slice reaches it. The cursor names the
stage and carries the plan hash of that stage only: a changed list in a stage already finished, or in the notes (which are
read again from their first source, never refused), does not refuse the cursor, and a changed list in the current bound stage
answers `bad_cursor`. A slice that ends between two stages, or whose next stage's plan throws, leaves a cursor at that stage
marked *plan not set*: it carries no hash, index or position, and the next slice builds that plan and starts the stage from its
first source. A plan that throws again answers `internal_error` with `plan_failed`, and the cursor that was sent stays the one to
send. The cursor is sealed under its own label (`yuzu.certificates.walk.cursor`), so a `discover` or `scan` cursor never opens as
a walk cursor and the reverse; its bound is 65,408 bytes, the 64 KiB instruction-parameter limit less the request allowance,
and the walk's depth, 45 levels, is the deepest position of 765-byte names that seals within it (`static_assert`s in
`certificates_walk.hpp`). A directory deeper is `partial` with `walk_budget`, never an unsealable cursor. `source_kinds` accepts
`discover`'s six kinds, `file` and `disk`; `discover` and `scan` refuse `disk`.

**Gate.** `walk` is `ReadOnly` at `Security:Read`, risk `High`, `ExecuteGate::AdminOrApproval`, and declares
`continuation_param = "cursor"`, the second row to do so after `file_search.search`: over raw MCP one approval covers the slices
of one walk on one device for 24 hours from its first use (`approval_continuation.hpp`). The server never retains `cursor`, so no
approval record holds a token. A cursor is one device's: a call that continues a walk carries that device's cursor and names the
same targets (every other target answers `bad_cursor`), and a call narrowed to one device of a larger target set is another approval
subject (#8502). A non-administrator can run a walk over raw MCP only. REST, the UI and definition runs give a non-administrator no
way to redeem an approval and refuse the call; an administrator needs none. The first call that uses an approval spends it even when it
reads nothing (`busy`, or `bad_cursor` for a cursor the agent did not issue, #9561); a call that carries a cursor rides an already-spent approval and consumes none. It is
on by default; the plugin-config kill switch turns it off (`?action=walk`). Declaring the continuation parameter on a row is a
security decision recorded here, in the catalogue's `static_assert`s and in the capability tests.

**Disks.** On Linux and macOS the units and notes are `build_plan`'s answer over `/` (`agents/shared/file_search_volume_plan.hpp`):
a mount of a local filesystem on its allow-list is a unit, and a network or pseudo mount, a private namespace, a second mount of
one filesystem, a mount beneath a network mount and the macOS data volume each are a note, `not_attempted` (`partial` for the data
volume) with the reason `network_mount`, `fstype_not_allowed`, `private_namespace`, `duplicate_mount`, `behind_network_mount` or
`firmlinks_only`; a walk from `/` therefore reads `partial` wherever a mount is refused. On Windows a fixed drive is a unit
`X:/`, a drive that is not fixed a note, and a reparse point the walk skips is `partial` with `reparse_point_not_read`. A volume
reached by two drive letters is walked twice. A disk unit opens the files `scan`'s candidate rule admits (D10b) and no others: a
name the rule skips (`.key` among them) is never opened, and a name it recognises without a reader (`cert8.db`) is
`unsupported` with `format_unsupported` and is not read.

**D10a holds for the walk, with one Windows exception: a profile on a volume that has two drive letters is read under the letter its path does not name (Residuals, #9681).** Windows and macOS user profile directories are not read and are named in one note, `not_attempted` with
`user_dir_unmeasured` (#9317, #9311); Linux homes are read. On macOS the rule is a path rule: `/Users/<name>` (not
`/Users/Shared`), `/private/var/root`, and the same paths below a volume mounted at `/Volumes/<name>`; a macOS home kept anywhere
else is read. The rule is applied to every entry of a
listing (a pruned entry is retyped, never erased, so a page that ends in them still reaches the entries after it), to every
unit root and to every refused mount: a volume mounted at or beneath a user directory is neither a unit nor a note. On Windows the
profile list is read whole before any record is dropped; a list that could not be read in full, is cut, or names a profile
directory that is, or is reached through, a link or a mount point (its label does not name where it is, so another drive would
walk it) walks no drive and says so in the note `walk:profiles`.

**Busy before any plan.** One walk runs at a time per device (a try-lock held by a guard). A second call, or a device the load check
reads busy, answers `busy` with the cursor it was given, builds no plan and reads nothing. The file search's slice governor paces
every listing and read at a half duty cycle and ends the slice when the device stays busy; a slice ends after 60 seconds.

**Deadline sizing (#9610).** A POSIX page is one full pass of its directory. The walker's list deadline (20 seconds) plus a file's
read deadline (30) fit the 60 second action budget (`static_assert`): a floor, not a proof, because a sniffed file read in more than
one chunk makes three reads, each under its own deadline. What bounds a file is the three-tries rule of D10f. The list deadline is
more than six times the slowest healthy enumeration measured: the largest real directory on a local Windows host (below), 2.97 s at most. A
seeded directory of 1,000,000 entries listed with a warm cache took 0.85 s at most (a local Mac host; 0.32 s on a local Linux lane, 0.41 s on
a local Windows host; the README's Privileges table has each figure and its scope). The largest real directory found by a read-only scan of one volume of each host (the Windows system volume, the macOS data volume and the Linux lane's root filesystem), listed warm: 37,379 entries under the Windows directory on a local Windows host took 2.83 to 2.87 s in three runs (14.3 percent of the deadline; 2.81 to 2.97 s on a confirming pass), 21,604 entries under a user home on a local Mac host 0.012 to 0.018 s, and 3,372 entries on a local Linux lane 0.002 s or less (the README's Privileges table and deadline-sizing bullet give each figure's scope). A cold cache is not yet measured. The Windows 11 proofs ran on an ARM64 virtual machine with the x64 agent under emulation: the junction at `ProfileList`, the synthetic sync root (skipped whole, no fetch callback) and the antivirus cost (0.159 of one core on the first walk, 0.012 on the repeat) are in the README.

**Residuals.** Directory listings run on the agent's command thread under a cooperative deadline (ADR-3008 D7, #9401), and so does
the read of the mount table, which has no deadline of its own: `/proc/self/mountinfo` through a size-capped no-follow read (up to
16 MiB) on Linux, the kernel's cached table (`getmntinfo_r_np`, `MNT_NOWAIT`) on macOS. A mount table over 16,384 entries is no plan: it
reads `inaccessible` with `read_failed` and no disk is walked, the bound the file search and the macOS shell hold. On Windows the
plan makes the same kind of call on the command thread, with no deadline and no pacing: `GetLogicalDrives`, `GetDriveTypeW` once
per letter (and again inside each root-state open), the ProfileList registry enumeration (up to 512 subkeys) and one root-state open per profile record. The Windows plan prunes a profile directory only under the drive letter its path names and does not de-duplicate volumes, so a profile at `D:\Profiles\x` is excluded under D and read under E when E names the same volume; this is the profile half of the volume walked twice (D10), and #9681 tracks the root fix, which prunes and de-duplicates by directory or volume identity. A read
the bounded content reader does not answer (it is busy with another call) is `partial` with `unreadable_file`, never a clean miss, and the next file is read; a file reached by two stages is
reported by each; a slice is not a snapshot (D8). Antivirus cost, with Defender real-time protection on, was measured on two Windows hosts: a local Windows host, 0.07 of one core over a walk
of 452 seconds (the host excludes the Yuzu and build paths from Defender, so the figure covers only paths outside them); and a Windows 11 ARM64
virtual machine with the x64 agent under emulation and no exclusions, 0.159 of one core over the first walk after boot (the whole small `C:`
drive with a 2,000 file seeded tree, 118 seconds) and 0.012 over the repeat. Neither reaches half of one core; a larger disk with no
exclusions is not measured. The measured full walks of the README's
Privileges table each used a device-side `subject=` filter, an in-process slice driver (no server, no approval, no round trip) and a raised capture cap
(10 MiB on Linux and Windows, 16 MiB on macOS; the stock 2 MiB cap truncates a slice); their peak memory is the driver process's peak, and their
"rows" are slice rows, not a server's stored rows. One walk ran through a server: a throwaway single-host stack (server, gateway and one real
agent) in a privileged Linux arm64 container on a local Mac host, a debug build with RBAC enforcement switched on. A user who is not an
administrator, holding built-in roles and a supervised MCP token, called `walk` over raw MCP and was answered `approval_required`; after one
administrator approval six slices ran under it, the 3,150,383 byte object reassembled from the server's stored response rows matched its
seed's SHA-256, the 5,000 seeded certificates each appeared once, and after the real agent was killed and started again the next slice of a
second walk answered `bad_cursor` and spent no approval. The RHEL family ran in a Rocky Linux 9.9 container on a local Linux lane (its WSL2
kernel, SELinux not enforced, a debug build, seeds on an ext4 bind mount): six slices found each seeded certificate once, the EL trust paths
read `complete`, and a finished walk's cursor given to a new slice-driver process answered `bad_cursor`. Not measured: disk load, a cold
cache, macOS as the root daemon and the folders macOS protects, an x64 Windows 11 host with no Defender exclusions, a host with more than one fixed drive, a real cloud
sync provider, `walk` as an unprivileged Linux account, an RHEL host kernel with SELinux enforcing, and the server-stack walk with a Windows
or macOS agent.

## Consequences

- A reader of stored certificates results who does not hold global `Forensics:Read` loses the
  read; `docs/user-manual/upgrading.md` records it.
- A later reader of the daily sync can reuse the extractor without a second decoder.
- `walk` opens files on every local disk, is gated like `scan` at a higher risk and is covered by one approval over raw MCP; its limits (the mounts it refuses, the user directories of Windows and macOS, one walk at a time, the formats `scan` does not read) are stated in the README, and the mounts it refuses and the user directories it leaves are named by coverage rows.
- `scan` opens files on the device that an operator did not name: it is gated (D10), restricted like every other
  certificates row (D2), and its limits (the per-user profiles of Windows and macOS, the unsupported formats, the
  legacy PKCS#12 ciphers, the tier 2 sniff window) are stated in the README rather than implied by an empty answer.
- A source whose root a lab host lacks is proved by seeding it there, not by removing it.
