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
  and D12), the restricted stored-row tier of every certificates action, and the shared extractors under
  `agents/shared/cert_*.hpp` (the X.509 extractor and the SSH, OpenPGP and GnuPG keybox decoders, D4 and D9).
scope: >-
  agent, server: how certificates held in operating-system stores are discovered on demand, who
  may read the stored answer, how long it is kept, what personal data it carries, and the bounds
  every read keeps; and (D11) what a device is configured to speak and which certificate each of
  its services presents; and (D12) the certificates found on the local disks by a walk that reads after the likely places
builds-on: >-
  ADR-3008 (bounded OS calls in agent core), ADR-0033 (restricted tier for stored rows)
related: ["3008-bounded-os-calls-in-agent-core", "3011-agent-secret-delivery", "0070-cryptographic-asset-inventory-placement"]
context-refs: ["agents/plugins/certificates/README.md", "agents/shared/cert_object.hpp", "agents/shared/cert_rows.hpp", "agents/core/include/yuzu/agent/win_cert_store_read.hpp", "agents/core/include/yuzu/agent/keychain_read.hpp", "agents/plugins/certificates/src/protocols_action.hpp", "agents/plugins/certificates/src/protocols_model.hpp", "agents/shared/cert_ssh_blob.hpp", "agents/shared/cert_ssh.hpp", "agents/shared/cert_openpgp.hpp", "agents/shared/cert_keybox.hpp", "agents/shared/cert_revocation.hpp", "agents/shared/cert_request.hpp", "agents/shared/cert_signed_relatives.hpp", "agents/shared/cert_cvc.hpp", "agents/shared/cert_cms.hpp", "agents/shared/cert_efi_siglist.hpp", "agents/core/include/yuzu/agent/efi_variable_read.hpp", "agents/plugins/certificates/src/certificates_firmware.hpp", "agents/shared/cert_jwk.hpp", "agents/plugins/certificates/src/certificates_container_layers.hpp", "agents/plugins/certificates/src/certificates_profiles.hpp", "agents/plugins/certificates/src/certificates_ssh_openpgp.hpp", "server/core/src/capability_decls/plugin_action_catalogue_certificates.hpp", "docs/crypto-slice2-certificate-design.md"]
---

# ADR-3010: On-demand certificate discovery

## Context

Nothing reports certificates fleet-wide today. `certificates.list` answers for one store and
drops most of a certificate; the daily-sync inventory of ADR-0070 (#9309) stores a fixed subset on
a schedule. An operator who asks "which devices hold a certificate signed with SHA-1, or issued by
this CA, or expiring in 30 days" has no answer that does not wait for a sync.

Every statement in this ADR that a directory, a file or a file's content is not read is about the `certificates` plugin. The Imprint plugin (ADR-3019) is a separate decision: it reads and hashes files in user-profile directories as the service account, as the ADR-3003 Update of 2026-12-13 records.

## Decision

### D1. `discover` is an on-demand action beside the ADR-0070 daily sync

`certificates.discover` reads the operating-system stores of the device that runs it, on request,
and answers with every data point the extractor decodes (`agents/shared/cert_*.hpp`). It does not
replace the daily sync and does not write to its store. Both will share the extractor: the daily
sync's collector is rebased on `cert_x509.hpp` in a later change. This is the decision #9309 asked
for.

The action is `ReadOnly`, `Security:Read`, risk `Low`, with no approval gate, and ships on with no
kill-switch seed (an operator can still turn it off through the plugin-config kill switch, as for
`files`; the plugin README says how). It declares no `continuation_param`: the answer is paged by a
sealed `cursor` that the agent issues and checks. The server never retains the `cursor` request
parameter (it erases it from the execution record and from approval arguments). The `cursor` row an
answer carries is the sealed token, stored like every other row of the plugin, in the restricted tier.

### D2. Access: every certificates result is restricted

Every row of the plugin (`delete`, `discover`, `protocols`, `scan`, `walk`) carries
`StoredRowTier::ForensicsRead`. The tier is per plugin because the response store records the
plugin, not the action, and `derive_forensics_plugin_set` refuses a plugin whose rows disagree. No
permission or audit verb is added. An operator reads a stored certificates result through the paths
every restricted plugin uses, which need the global `Forensics:Read` permission and write
`response.forensics.read`; the one server-internal read beside them is the policy evaluator's verdict
read (`ResponseTierFilter::policy_verdict_read`, one call site). The tier of a stored row is decided when the row is read, by the
plugin that wrote it. With RBAC off, which is how it ships, the reader is an Administrator. RBAC controls
are out of scope here.

What the tier means for a certificates action, stated once:

- Nothing is published to the live output stream for any caller, and the text of a failure is reduced
  before it reaches a sink.
- A policy check on a certificates read action (`discover` or `protocols`) is dispatched and the
  policy evaluator reads its stored answer for one purpose, the verdict. `policy_status` stores `compliant`,
  `non_compliant` or `error` and the fixed token `{"reason":"restricted_answer"}`; no row, value or excerpt of the
  answer is copied to a policy result, a log line, an audit row or a metric label, so a reader without
  `Forensics:Read` sees the verdict and nothing else. Storing a fragment that checks one of these actions, or a
  policy that uses such a fragment, needs the global `Forensics:Read` permission. A check on `certificates.scan`,
  `certificates.walk` or `certificates.delete` is gated (D10, D12) and shows `blocked`, because it is refused
  before anything is sent. (Owner ruling 2026-12-14.)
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

**SSH and OpenPGP objects.** An object of kind `ssh_cert`, `ssh_key` or `openpgp` is its own content, stored as
read at the Forensics read tier (owner ruling 2026-12-06, roadmap Q4): an SSH certificate's key id and principals
(users and hosts it is valid for) and an OpenPGP key's user ids (a name and an e-mail address as the key's owner wrote them and, in a keyring, those of the other people whose keys the owner holds) are rows, searchable by filter (`ssh.principal`, `openpgp.user_id`). An SSH certificate's critical option
and extension names are typed fields; their values (a `force-command`, a `source-address`) exist only inside the
certificate's own bytes, which the `bytes` rows return whole. **Never stored:** a key comment, an `authorized_keys`
option value, and a known_hosts host name, salt or hash (a known_hosts line gives a hashed-or-plain flag and a host
count only, and an `authorized_keys` line gives option names only); GnuPG's ownertrust, validity, user id flags and
keyring-use timestamps (a keybox is read for its keyblocks only, so its privacy is that of an OpenPGP keyring: the
user ids come from the keyblock's user id packets). Per-user SSH and OpenPGP files are read only by `scan` and by `walk` (D12): the dedicated
roots of a Linux user's home read them, and every root of every OS reads a `.ssh` or `.gnupg` directory it meets under the
owner rule below (D10a); `discover` reads the machine's SSH directory and the system keyrings (D5).

**Owner ruling, 2026-12-07, on per-user `known_hosts` and `~/.gnupg` keyrings.** Both stay in this slice, and the
owner accepts both effects. (1) A known_hosts line yields the host key blob and so `ssh.fingerprint`, and `discover`
reports the same fingerprint for the machine's own host `.pub` files: a holder of `Forensics:Read` can match the two
and learn which servers each user connects to, which defeats `HashKnownHosts` for that reader and is behavioural
personal data (ADR-0070 D8). The rows are visible at the Forensics read tier only, and `scan` stays gated
`AdminOrApproval`. (2) A public keyring carries the names and e-mail addresses of other people (the key owner's
correspondents), not only the key owner's.

**Owner ruling 2026-12-10, on the Secure Boot variables.** `discover` reads the certificates in the Secure Boot variables PK, KEK, db and dbx as source kind `firmware`. The subjects are platform, operating-system and firmware vendor names, plus any key the machine's owner enrolled. Join effect: joined to the device record, a row shows which keys a device trusts to boot and which it has revoked, and an owner-enrolled key's subject can name a person or a team. Rows are Forensics tier (D2); the signature owner GUID and the variable name are the only other values kept.

**Owner ruling 2026-12-10, on the Machine Owner Key lists.** `discover` reads the certificates in the Machine Owner Key lists (MokListRT, MokListXRT). A key is enrolled by whoever administers the machine, so its subject is often a person, a team or an organisation. Join effect: joined to the device record, a row links that name to the device, and the same key on several devices links them to one enrolling party. Rows are Forensics tier; no other variable content is kept.

**Owner ruling 2026-12-10, on JWK and JWKS files.** `scan` and `walk` read JWK and JWKS files that hold public keys only. A `kid` is free text chosen by the service's operator and can name a service, a tenant or a person. Join effect: joined to the device record and the file path, a row links that identifier to the device, and one thumbprint on several devices shows they publish or trust the same key. A file with any private member yields no row.

**Owner ruling 2026-12-10, on configuration and provisioning profiles and MDM payloads.** `scan` and `walk` read profile files and emit only the certificates they carry. A profile also names an organisation, a team identifier, device identifiers and account settings; none of that is kept, and a payload password is never read. Join effect: the certificate subjects alone (a developer's name in a signing certificate, an organisation's root) are joined to the device record and the file path, which shows who provisioned or manages the device.

**Owner ruling 2026-12-10, on container image layers and container roots.** `scan` and `walk` read image layers and container roots as files on disk, never through a runtime socket. Image names and tags, image, layer and container identifiers are kept as provenance. Join effect: joined to the device record, the rows show which software images and registries a host uses and which certificates each image trusts; an image name can carry a registry host, a project or a person's name. Files under a home directory in a layer follow the key-directory owner rule (D4, D12). The delivered keystore secret is never tried on a layer.

**Owner ruling 2026-12-10, on signer certificates of binaries and catalogues.** `scan` and `walk` read the signing and timestamp-signing certificates carried by PE and Mach-O binaries and by catalogue files; a signature is read and never verified. Join effect: publisher names joined to the device record and the file path show which vendors' and which in-house signers' software is present; an in-house or individual developer certificate names a person or a team.

**What the carried rows hold.** Like every certificates row they are visible at the Forensics read tier only. A `jwk.kid` is
free text that the operator of a service chose and can name a service, a tenant or a person. An `image.name` can carry a
registry host, a project or a person's name; `image.path` is a path below a layer's root and `image.container` is a
container id. The subject of a signer certificate of a binary or a catalogue, of a profile certificate and of a developer
certificate can name a person, a team or an organisation. Joined to the device record, these rows show which keys a device
publishes or trusts, which images and containers it holds and which publishers and provisioners are present. A private JWK
member, the other fields of a profile and a payload password reach no row (D9, D10a, D10b).

**ADR-0070 D8, item by item.** The items that decision owes are each stated here as met, recorded or not collected, except the declared departures (fleet-wide versus single-target, the DPIA, and the owner rule below that also accepts a root-owned file), each with its ruling date.
- *Key comments and option values* (per-user material is not machine-scope): never emitted, as above.
- *Which files are read:* only the `.pub` halves, `authorized_keys`, `authorized_keys2` and `known_hosts`, and public keyrings. A private key file is not opened by name in a directory named `.ssh` or `.gnupg`: such a directory is read by file name only wherever a root meets it, by its dedicated root or by any other root (D10a), and the names are public material, so a certificate file or an extensionless file in one is not opened either. The guarantee is by name: a private key saved under an admitted name (`x.pub`, `authorized_keys`) is read whole and run through the line grammar, which emits nothing from it. The general `scan` rule sniffs the first 64 KiB of an extensionless file outside those directories
  and parses nothing (D10b).
- *Link-safe opens, and the regular-file test:* the bounded reader's: no link is followed and an entry that is not a
  regular file is not read (ADR-3008).
- *Owner and single link:* a file in a directory named `.ssh` or `.gnupg` is parsed only when the stamp of the read that
  delivered its bytes says root or the expected owner, and one hard link; a file that fails is `partial` with
  `owner_or_link_refused`. The expected owner is the account the home belongs to in a dedicated per-user root, and the
  owner of the file's containing directory in a key directory that any other root meets (D10a); a directory whose owner
  is not known (a failed listing; the Windows leg reports none) refuses its files before any read. **Departure from
  ADR-0070 D8 (owner ruling, 2026-12-07):** D8 names the home directory's account only; this decision also accepts a file
  owned by root. The check gates parsing, not the read: the bytes of that read are held in a buffer that is wiped and
  never parsed, and nothing of the file reaches a row. An expected-owner argument on the agent-core reader would stop
  that read as well; it is a separate change.
- *Fleet-wide versus single-target:* **declared departure (owner ruling, 2026-12-07).** The catalogue row of `scan`
  (`plugin_action_catalogue_certificates.hpp`) is `ReadOnly` at `Security:Read`, gated `AdminOrApproval`,
  `StoredRowTier::ForensicsRead`, fleet-wide, and the action ships enabled. `scan` therefore reads, through a fleet-wide action that ships enabled, the per-user SSH key data (Linux accounts uid 0 and 1000 and above only) that `remote_access_audit` gates as Forensics, single-target and off by default. The row is as found; this decision
  does not alter it.
- *Login evidence:* not collected by this plugin.
- *DPIA and works-council consultation:* **declared departure (owner ruling, 2026-12-07).** D8 asks the slice decision
  to choose; here it is the operator's precondition, which the product does not enforce: the `scan` action ships
  enabled, and the controls the operator holds are the `AdminOrApproval` gate and the `scan` kill switch (D10).
- *Retention:* D3 applies to these rows as to every certificates row.
- *ADR-0067:* proposed in an unmerged pull request; no ADR-0067 file exists on `dev`. This decision depends on none of it.
- *Processor obligations:* no engine consumes these rows.

### D5. Sources, and what is not attempted

| OS | Read | Not attempted, and its coverage reason |
|---|---|---|
| Windows | Every system store of every location the system enumerates (`CertEnumSystemStore`), opened read-only and existing-only | A profile whose hive is not loaded is one row, `win:profile:<sid>`: `not_attempted: profile_hive_not_loaded`, for its hive-backed stores and its file-backed `My` store alike. No hive is ever mounted and no file of a profile is read. A profile HKEY_USERS calls loaded that the Users location did not carry (a logon between the two reads) is one row, `partial: user_stores_absent`, and nothing of it is read. A profile list that cannot be read says why (a cut list, an unreadable list): never a silent skip. |
| Linux | The trust roots of `docs/crypto-slice2-certificate-design.md` and the p11-kit source directories, depth 2, links never followed, network mounts refused | A root that is a link: `not_attempted: root_is_link`. An absent root: complete, reason `absent`. |
| macOS | The keychains on the system and common domain search lists, and every `*.keychain`, `*.keychain-db` under `/Library/Keychains`; the console user's login keychain through the existing helper hop; trust settings of the system and admin domains | Other users' login keychains and the user trust domain: `not_attempted: needs_user_session`. |

A source is never removed from the plan because a device lacks it; it answers its own coverage
row.

**SSH and OpenPGP sources.** `discover` also reads machine-scope SSH and OpenPGP material, each a file source read by
file name: the machine's SSH directory (`/etc/ssh` on Linux, `/private/etc/ssh` on macOS, where `/etc` is a link and a
link root is refused, and `<ProgramData>/ssh` on Windows, one directory level below it), in which only
`ssh_known_hosts` and the host `*.pub` files are opened, and on Linux the system OpenPGP keyring directories
(`/etc/apt`, `/usr/share/keyrings` and `/etc/pki/rpm-gpg`, one level below each, so `/etc/apt/keyrings` is reached
through `/etc/apt`). macOS and Windows have no system OpenPGP keyring location, so no source reads one. The per-user
directories are not `discover`'s: they are `scan`'s, on Linux (D10a), and the per-user directories of macOS and Windows
stay the one `scan:user_profiles` row. Source ids are `linux:ssh:/etc/ssh`, `mac:ssh:/private/etc/ssh` and
`win:ssh:<path>` with kind `machine`, and `linux:openpgp:<root>` with kind `trust`. A mount table that cannot be read
in full, or on Linux has a row the parser cannot take, refuses the Linux and macOS sources as it refuses the trust roots (`inaccessible`, `read_failed`); a ProgramData lookup
that fails is one failing source, `win:ssh`, with the same state and reason.

**Firmware sources.** `discover` and `walk` (through the `discover` stage of its plan) also read the certificates held in
the UEFI Secure Boot variables, as three sources of kind `firmware`: `firmware:secure_boot` (the variables `PK`, `KEK`,
`db` and `dbx`, read in that order), `firmware:mok` (the shim's `MokListRT` and `MokListXRT`) and `firmware:tpm_ek` (the
TPM endorsement certificate). `scan` refuses the kind with `bad_source_kinds`, as it refuses every other kind of `discover`.

| OS | Firmware sources and their coverage |
|---|---|
| Linux | `firmware:secure_boot` and `firmware:mok` are read: each variable by one call of agent core's bounded read of a firmware variable, a closed set of six variables mapped to fixed files of `/sys/firmware/efi/efivars` (ADR-3008 D6), with no caller-supplied path or name and no privilege enabled. `firmware:tpm_ek` is `unsupported` with `not_supported_here`. |
| macOS | `firmware:secure_boot`, `firmware:mok` and `firmware:tpm_ek` are each `unsupported` with `not_supported_here`: this build has no read of a firmware variable on macOS and makes no call. |
| Windows | `firmware:secure_boot`, `firmware:mok` and `firmware:tpm_ek` are each `unsupported` with `not_supported_here`: reading a firmware variable on Windows needs a privilege the agent does not enable, so this build makes no call. |

TPM endorsement certificates are unsupported on every OS: no read of one exists in agent core. A source is never removed
from the plan for this reason; it answers its own coverage row.

What a call answered, and the coverage row it gives the variable, token for token:

| The call or the variable | Coverage state | Reason |
|---|---|---|
| a call that did not complete: timed out, or rejected | `inaccessible` | `deadline_exceeded` |
| a call that did not complete: busy | `inaccessible` | `call_in_progress` |
| a call that did not complete: abandoned | `inaccessible` | `abandoned_call_pending` |
| absent (no `efi` directory under a sysfs `/sys/firmware`, or no such variable on a mounted `efivarfs`) | no row, no gap | none |
| permission denied | `inaccessible` | `permission_denied` |
| a variable filesystem this process cannot read as one (`efivars` is not an `efivarfs`, or `/sys/firmware` is not sysfs or cannot be examined) | `inaccessible` | `not_readable` |
| any other failure (an open, a read, a descriptor that is not a regular file, a variable shorter than its attribute prefix) | `inaccessible` | `read_failed` |
| more than 1 MiB of data in the variable | `partial` | `walk_budget` (no row of that variable) |
| more than 4,096 certificates in the variable | `partial` | `resource_exhausted` (the first 4,096 are kept) |
| a signature list that does not frame to its end, or a list of a type this build does not read | `partial` | `format_unsupported` (the certificates framed are kept) |
| a read this OS does not have | `unsupported` | `not_supported_here` |

A variable that was not read is never reported as absent: `absent` is only what the firmware interface says. A source is
`complete` when every one of its variables was read or is absent, and `complete` with the reason `absent` when all are
absent; a source in which no variable was read or is absent gives no answer, and its coverage row carries the state and
reason of its first variable; otherwise each variable not read is a gap that makes the source `partial`, and the
certificates of the variables that were read are still delivered. A hash in a signature list is counted and gives no
row, so a `dbx` of hashes alone is `complete` with no rows. A source this OS does not have is `unsupported` and is not
a gap (the row contract below), so an answer that reads the `firmware` kind says `coverage=complete` on every OS when no
other source of the call ended with a gap.

A firmware certificate is an `x509` object whose place is the variable. Its `store_id` and `store_or_path` are
`efi:<variable>` (`efi:PK`, `efi:KEK`, `efi:db`, `efi:dbx`, `efi:MokListRT` or `efi:MokListXRT`) and its discriminator is
`<owner GUID>#<n>`, where n counts the earlier entries of that variable with the same owner GUID and the same bytes (0
for the first). The variable is part of where a certificate sits, so one certificate in `db` and in `dbx` is two
occurrences, as is one certificate under two owners or twice under one owner. The properties `efi.variable` and
`efi.owner` carry the same two values for filters. The row says which variable a certificate was read from and nothing
more: no field says that a certificate is trusted or enrolled. Like every certificates row, a firmware row is read at the
Forensics tier (D2).

**Residual.** `absent` takes the kernel's word: a sysfs `/sys/firmware` with no `efi` directory. A `/sys/firmware` that is
not sysfs (a container runtime that masks it with its own filesystem) or that cannot be examined reads `inaccessible` with
`not_readable`.

The first build of this decision also read the `My` store of an unloaded profile from its directory on
disk. The owner ruled on 2026-12-04 that this change does not read an unloaded profile's `My` store from
disk: the content reader's behaviour on user directories is not yet measured (#9317). The leg is deferred to #9440 and
returns only after that is measured.

**The row contract (all four actions).** `discover`, `scan`, `walk` and `protocols` write one kind of coverage row, one
kind of gap row and one trailer, from one model (`agents/shared/cert_coverage.hpp`) through one driver
(`run_slice`).

- **State.** A source ends in one of six states: `complete`, `partial`, `inaccessible`, `unsupported` (a source this OS
  does not have), `not_attempted` (a source the action chose not to read) and `continuing` (the slice ended inside the
  source and nothing in it is unread). `partial`, `inaccessible` and `not_attempted` are gaps; `complete`,
  `unsupported` and `continuing` are not. One function (`is_gap`) decides this from the state alone, with no exception
  by reason, and every action uses it.
- **Reasons.** The reason of a source is a token of one closed table; a token that is not in the table is never written.
  The coverage row `coverage|<source id>|<source kind>|<state>|<reasons>|<unit>=<n>` carries `-` or the distinct reasons
  the source met in the slice, in the order met, comma-joined, each followed by `*<count>` when it met that reason more
  than once, at most eight, every reason past them standing for itself as the reserved token `more_reasons`. The unit is
  `objects` for `discover`, `scan` and `walk` and `rows` for `protocols`. The state of the row is that of the first gap
  the source met, else of the first other state that is not `complete`, else `complete`. A source id a slice meets twice
  is one row with the reasons of both.
- **Gap row.** `gap|<source id>|<reason>|<at>` names one place a source could not read: the path of the unread file,
  directory or link, at most 1,024 bytes long (a link is named, never its target). A status that names no place has no
  gap row; a source writes at most 32 in a slice; a row the slice has no room for is left out, and the coverage row's
  reasons and counts are the authority for what went unnamed. A gap row is never logged.
- **Trailer.** `<discover or protocols>|<status>|<reason>|seq=<n>|q=<8 hex>|as_of=<RFC 3339 or ->|coverage=<complete or
  partial>|gaps=<n>|not_attempted=<n>`. `gaps` counts the sources of the whole call that ended `partial` or
  `inaccessible`, `not_attempted` those left unattempted, each source once however many slices it spans.
  `coverage=complete` is written only by the slice that finishes the plan with both counts zero, so a slice that leaves
  a cursor says `partial`, and a paged and an unpaged run of one plan end with the same counts.
- **Slice status.** A slice is counted `ok` by the governor when no coverage row it wrote is a gap and every read
  answered, and `gapped` otherwise; a read that did not answer ends the slice at its source (`continuing`, no gap) and is
  logged as `unanswered|<cause>`.
- **An object this build recognises and cannot decode.** A `cert` row whose decode column is `unsupported` is
  delivered with its exact bytes and no decoded field, and is no gap: nothing in its source is unread. The contract is
  stated for the kinds this build recognises (the `kind` column of D9); a certificate of a kind it does not recognise
  (WTLS and V2X certificates are two) is no object, has no row and no bytes, and the source that read it reports the gap
  (`partial` with `unreadable_file` or `format_unsupported`). Three reads give no object and no gap: a name the scan does
  not take as a candidate (never opened), a PEM block whose label is not a certificate label (counted, never decoded),
  and a file of a trust directory with no PEM marker whose bytes do not frame as one DER object that opens as a
  certificate.

### D6. Windows certificate properties

A property is copied raw and written as one `prop` row up to 64 KiB; one over that is a long property (D7), kept whole
while the long properties of the certificate total at most 4 MiB. A property that yields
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
| every other | | sized first; copied when at most 64 KiB, or when over it and the long properties already copied plus this one are at most 4 MiB (`cert_prop_copied`), else returned with its real length and no value; an id the extractor has no name for is emitted as `win.prop.<id>` with its raw value |

Key association is the presence of id 2 in the enumerated ids. No key API is called on any
operating system.

### D7. Bounds

- An object of at most 4 MiB (`kMaxObjectBytes`) is decoded and delivered with its exact bytes, except a certificate
  request (kind `csr`), which is delivered without `bytes` rows (D9). A certificate (`x509`) or a revocation list
  (`crl`) over 4 MiB and at most 16 MiB (`kMaxPiecedObjectBytes`) is delivered in ordered pieces of 4,080 KiB
  (`kPieceBytes`, 85 chunks of 48 KiB). Each piece is one item and ends its read, so a slice, a chunk and a carried
  tail hold at most one piece of an object. The first piece writes the `occ`, `prop` and `cert` rows (decode `skipped`,
  note `delivered_in_pieces`) and its `bytes` rows; a later piece writes `bytes` rows only, at their absolute offsets
  of the whole length. The object is not decoded and no filter hides it. A piece is delivered only when the
  object's opening reads as the kind the source offered (`oversize_ruling`: a certificate through its validity period,
  a revocation list through its `thisUpdate`) and a later piece only when the cursor holds the place its first piece was
  written for. The ruling reads the opening only: it stops a private key or a foreign file being delivered by accident,
  not a file built to open like a certificate or a list, which is delivered as one, as a crafted object within 4 MiB
  is. An object over 4 MiB of any other kind, an object over 16 MiB, and an object whose opening does not read as its
  kind where the kind is pieced, are not delivered in pieces: the first two are reported with decode `skipped`, note
  `over_object_bound`, no `bytes` rows, and make their source `partial`; the last is `partial` with `unreadable_file`.
  The bytes are as the content reader read them: discover adds no control against a torn read beyond the reader's own
  stamp check (#9364), so a file over one 1 MiB chunk can be spliced by a rewrite the stamp cannot see, and the `id` and
  the `bytes` rows then describe the spliced read.
- The bounds limit what is reported, not the transient memory of a read. A reader holds the object it is
  hashing before the bound is judged: a Linux file is read in 1 MiB chunks into a window of at most 16 MiB
  and a PEM body within the object bound is stripped and decoded from that window, while a body whose text can
  decode to more is sized from its base64 text without allocating and read through one fixed window, each window
  decoded, hashed and dropped, so it is never held; a macOS keychain query asks Security.framework for the
  20,000-item page bound plus one result, so no array of a whole keychain is built and a longer list is seen to be
  cut, and each certificate is hashed in place in the buffer Security.framework made. An over-bound object is
  hashed, identified and dropped, never walked as X.509 or delivered. The key-attribute query asks for the page
  bound plus one result as the certificate queries do, and the string read (`cfstring_text`) asks CoreFoundation for a
  string's UTF-8 length with no buffer and judges it against the field bound ahead of building one: a label over the bound
  is reported with its length, no value and `prop_over_bound` when it is over 4 MiB, and a policy string or OID over
  it marks its trust constraint cut. A piece of an object is one window of `kPieceBytes`, read again for each piece (a
  store object is enumerated and hashed again, a PEM body is decoded a window at a time from its text), so an object
  of 16 MiB is read five times. Where a count or byte cap can be enforced before a copy it is (the Windows page
  copies no more contexts than its first pass counted, the trust-settings page has a byte budget, and a
  p11-kit value is measured before it is copied); where it cannot, the peak is a small multiple
  of the read window. The long properties of a place are held whole while its page is read: at most 4 MiB for each place,
  and the page's byte budget counts them.
- One walk keeps at most 65,536 records (`kMaxWalkRecords`: fields, name attributes, alternative
  names and extension records counted together), because a record costs several times the bytes it
  came from. Past it the walk stops with note `walk_stopped:record_cap`, decode is `failed`, and the
  object is still delivered with what was read and its exact bytes. The limit is one constant.
- A property over 64 KiB (`kMaxPropBytes`) is kept whole while the long properties of its occurrence total at most
  4 MiB (`kMaxPiecedPropBytes`, decided by `prop_fit` in every reader): its `prop` row has value `-` and its real
  length, and `propbytes` rows carry its raw value in chunks of 48 KiB. A property past that ceiling is a `prop` row
  with value `-`, its real length and note `prop_over_bound`, and makes coverage `partial`. No value filter matches a
  long property.
- A firmware variable is read whole, at most 1 MiB of data after its four attribute octets (`kMaxEfiVariableBytes`): a
  larger one is `too_large`, gives no row and makes its source `partial` with `walk_budget`, and is never a truncated
  read. The signature lists of one variable give at most 4,096 certificates (`kMaxCertsPerSource`, the one cap of a
  container); past it the walk stops, the first 4,096 are kept and the source is `partial` with
  `resource_exhausted`. The variable's budget also carries the action's stop: a stop ends the walk with the lists already
  read kept and the source `partial` with `deadline_exceeded`.
- One read budget per container (`agents/shared/cert_budget.hpp`). A container handed to a parser (a file with every
  PEM block, nested structure and key derivation in it, an image with all its signature regions, a firmware variable,
  the login keychain export, a protocols file, the decode of one delivered row) spends one `Budget`, built only by
  `production_budget()` at those named sites: the lexical gate refuses any other construction in the shared
  certificate headers and the plugin source and any other call of the factory, and a nested reader (the SignedData
  reader and its signer walk, the trust-list and timestamp-token decoders, and the signature-list, PEM, PKCS#7,
  PKCS#12, JKS and JCEKS, BKS, cert9, keybox, OpenPGP stream, SSH text, JWK, p11-kit and profile readers) takes the
  caller's `Budget&` and never builds one, so a limit holds across the whole container and not per reader. The row
  decode's budget carries the action's stop: a stop that cuts the SignedData read of a trust list or a timestamp
  token leaves that object with no row and the next slice decodes it; the decode of every other kind is one bounded
  object of at most 4 MiB, charges no nested read and runs to its end, its rows are written, and the driver asks the
  stop before the next object. Any other refusal is the source's `partial` with the budget's reason, never a
  malformed object. The budget carries at most 4,096 delivered objects (`kMaxCertsPerSource`, the one per-source
  cap), 16,777,216 nested reads (`kMaxDecodeSteps`, one per octet of the largest 16 MiB window), 16 MiB of delivered
  octets (`kMaxDecodedBytes`), the key-derivation limits of D10, and the action's stop and deadline, asked at every
  nested read, so a long decode ends between two reads (a decoder of one bounded object charges none). Its first
  refusal is final and its cause is one table: the stop or the deadline is `deadline_exceeded`, one derivation over
  its limit is `kdf_over_bound`, the key-derivation work of a whole scan, over all its slices, running out is
  `walk_budget` (D10d), and every other limit (a count, the octets, the nested reads, the derivation total
  or the safe count, an allocation failure) is `resource_exhausted`. What the container delivered before the refusal
  is reported, and a read that ends at a budget never says the container held nothing more: a secret check the budget
  cut gives no object (D10a). A parser the action's stop cut is read again by the next slice while tries remain
  (D10f); a cap refusal is delivered at once with `resource_exhausted`. A PKCS#12 file (every safe of it, a bag being
  one nested read and a certificate one delivered object) and the regions of one signed image together spend the same
  budget and report the same cap as `resource_exhausted` (D10b); no reader keeps a count of its own. The certificates
  of a PKCS#7 file are counted before OpenSSL decodes any of them: a DER SignedData is framed, and over the cap the first
  4,096 elements are taken by their framed bytes and OpenSSL is never given the file; one the framing cannot read is
  handed to OpenSSL only up to 1 MiB, and a larger one ends as an allocation refusal does, `resource_exhausted`.
- A slice is 8 MiB less a 1 MiB tail reserve (`kSliceBytes`, `kTailReserve`); the largest row is
  192 KiB, and a `static_assert` proves a fresh slice always writes at least one row, so no
  cursor can repeat forever.
- Every blocking read of a store or a keychain, the read of a file's content, the read of a firmware variable and the
  read of the Windows profile list is an exported agent-core function on `detail::bounded_single_flight` with its own
  slot and deadline (ADR-3008 D1, D2); the D6 table of that ADR lists them. The ProfileList and the `HKEY_USERS` names are
  one read, `read_profile_list`: its listing is checked, and a listing that could not be finished or compared is a failed
  read with no names, never a short list. Three kinds of read are not on the driver and run on the action thread under
  the action's cooperative 60 second deadline: the mount table (`read_mount_table`), the four known-folder lookups
  of the Windows scan (ProgramData, Program Files, Program Files (x86) and the Windows directory) and the walker's
  directory listings (the trust roots, and `/Library/Keychains` on macOS). A network mount is refused before a listing
  opens it, no path an operator named reaches the other two, and a call that blocks is not interrupted: the action's
  deadline is overshot by that call. ADR-3008 D7 records each one. `protocols` also lists directories of configuration
  files on the action thread, under its own 30 second slice clock; `scan` puts more of its work there: its directory
  listings, the synchronous parse of each file (PEM, DER, PKCS#7, PKCS#12 with its key derivation, the keystores) and the
  in-memory SQLite image of a cert9, bounded by the deadline the driver checks between two reads and by the bounds of D10
  (one key derivation cannot be interrupted).
- A property past its ceiling on any occurrence, whichever shell produced it, makes its source `partial`
  with reason `prop_over_bound`; an object neither reader reads as a certificate through its validity
  period is not delivered (D9).

Delivery is by pieces and `propbytes` rows. A carried tail holds at most one piece. A store page holds at most its byte
budget, which counts each place's window of the object and the values of its long properties, and the one place that
opens the page when that place alone is over the budget: one piece and up to 4 MiB of long properties. A file source
holds the read window of a file (at most 16 MiB, above) and the piece cut from it, and a batch of files counts the
property values of its files.

### D8. Paging is replayable, not a snapshot

A cursor is valid only in the agent process that issued it. It is bound to its request (for `discover`, `scan` and `walk`
the source kinds, the filters and `as_of`; for `protocols` the family and the implementation) and to the source it stands
in, never to the list of sources: a token the agent did not issue,
one from before an agent restart and one carried to a changed request answer `bad_cursor` before any read, and a
changed list of sources is reported and the run goes on. The stage's sources are read in the order of their keys. A
source the list does not hold when the cursor comes back ends with its own coverage row, `partial` with `plan_changed`,
and the stage goes on at the first source above its key; sources before the cursor's that are not the ones it was issued
over (a digest of their keys differs) are one coverage row of their own, `plan`, `partial` with `plan_changed`, counted
once; a source added before the cursor's is read by the next call of the action, not this one. A source that three slices
in a row leave where they found it, or in which one object starts over from its first row because its value differs from the last read
(`kMaxSliceStalls` restarts, counted in the cursor; progress inside the object does not clear the count, the object finishing
does), is closed `partial` with `no_progress` by the next call before any
read, and the call goes on at the next source; a slice the device's load cut before it moved anything is answered `busy`
with the cursor it was given and counts none of the three. A keyed source (a store, a keychain)
resumes strictly above the floor identity it last delivered, so a certificate added below the floor
between two slices is missed and one added above it is seen by the slice that reads that place (a tail held from an
earlier read is as old as that read, below). Inside a run of identical certificates
the position carries the run's identity and length with the count already delivered; the count is
used only while the run is still that run at that length, and otherwise the whole run is delivered
again (a duplicate, never a skip). The console user's login keychain, like a firmware source (D5), is positioned by
`<index>@<occurrence id>` and restarts from its first certificate when that occurrence is gone. A firmware source (D5) reads its variables whole on
every slice and positions by `<index>@<occurrence id>`, the index and the occurrence id of the entry about to be
delivered: a resume starts at the recorded index when that occurrence is still there, at the place that occurrence is
when the list shifted, and at the first entry when it is gone (a duplicate, never a skip). An entry that is added, or
that moves, ahead of the resume point between two slices is not delivered, and nothing reports a gap. A `discover` or `scan` file source lists a directory whole, at most 50,000 names (`WalkLimits::max_dir_entries`, the cap the
file search uses): a directory over it is skipped whole, none of its entries is read, and its source is `partial` with
`walk_budget`. Only the disk root of `walk` (D12) sets `paged_dirs`; no other certificates source does. There a directory over
the cap is read in pages. A page is served from the names of one pass over the directory: the leg keeps the smallest names of
that pass (a byte-bounded set, 8 MiB by default) and gives the pages after the first from it for as long as the directory
reports the identity the pass read, and a directory whose names do not fit the set takes a further pass for each refill.
One pass is the unit the slice budget must fit: a pass the slice's stop cuts after it had read names (its stop hook
was asked at least twice) is progress, the leg keeps the pass and the next slice continues it, the cut spends no try and counts
no stall, and the position counts the pass (`passes`); the sixteenth such slice in a row gives the directory up as `partial`
with `walk_budget`. A pass cut at its first ask is a try, and the walker's stall governor counts it. The pass is interruptible: it asks the slice's stop hook
as it reads names (the POSIX leg on the first name and every 1,024; the Windows leg before each 64 KiB batch of records)
and answers an interrupted page, and a call already in flight is not interrupted. It builds no entry for a name the page
cannot take, and the Windows leg compares a UTF-16 name with the page's floor without converting it (#9607). The names and
types of a page are those of the pass that read them: an entry created after the pass is not in the pages it serves. A file source resumes by name between two slices, so an entry created below the
resume point between two slices is not visited, and nothing reports a gap. A replayed cursor repeats
its slice and never skips.

A pieced object (D7) is read one piece at a time and its position names the next piece: a keyed or indexed position
carries `+<offset>@<object id>` after its identity, and a file source's position carries the piece's index beside its
file stamp and count. A replayed cursor resumes at the same offset and never skips a piece. A position whose stamp,
count or object does not match the file or store reads the object again from its first piece: a file source counts
a restart and reports `changed`, and a keyed store that does not hold the object at that offset answers from the first
piece and adds `store_changed_during_read`. A later piece is written only when the cursor holds the place its first
piece was written for, so a piece never travels without its first. The cursor is version 6; the one format carries
every position.

A resumed slice does not read again what the cursor already paid for. A `discover`, `scan` or `walk` file source delivers
a batch from one walk: the walk ends at the first whole file after which 256 objects or 8 MiB are held, or at the 999th
file that passes the name rules (`kBatchCandidates`; a file the name alone refuses and a file whose read gives nothing
count, and the first writes its gap as the walk goes). A position inside a batch is the walker's position, the count of
candidates already passed and a guard, 14 hex digits of the SHA-256 of the path of the last candidate passed; a resume passes that many
candidates unread, and a last candidate that does not carry the guard or fewer candidates than the count restart the batch from its first candidate
(a duplicate, never a skip, and a restart of D10f). A slice lists a directory page once however many batches read it (the
reader keeps the listings on its current path, at most `kMaxOrderedRetainedBytes`) and the next slice lists it once more
from the cursor's floor, so a directory replaced between two slices is seen. What a slice read and could not write is written
by the next slice from agent memory: for `discover`, `scan` and `walk` the leading run of the undelivered tail of the chunk
that fits 4,352 objects and 16 MiB per action, each object charged for its own size and the capacity of every string it
owns and each gap the read met charged for its entry (a gap the tail holds keeps its state and reason and no place: the slice
that serves it counts it in its source's coverage again, and its gap row was written by the slice that made the read), and for the protocols report the unresolved rows of one source (D11). The tail is kept under the SHA-256 of the
cursor the slice answered with and served only to a call that presents exactly that cursor (a `busy` answer gives back the
cursor the call presented and keeps the tail under it); it is dropped when its action
has been idle five minutes (checked at the next call), when an answer carries no cursor, an answer is invalid or failed,
another cursor comes, and at shutdown, and its object bytes are in the wiping buffer type. Worst case 64 MiB of held
state in the process, by this accounting. The cursor stays the one authority for where a scan stands: its resume position
is in the token, and held state is never part of it. A kept directory pass is state of the process only (ADR-3013 D4); the tail
of a read and the collected rows of a protocols source are held by this decision, which ADR-3013 D4 does not speak of, under
the same rule, and a call with the held state dropped reads the source from the position. Two runs of one scan over a source that did not change, paged and unpaged, with the
tail held and with it dropped, write the same object and occurrence rows in the same order (identity rows once per
identity in a slice), the same coverage for every source and the same set of gap places; they may differ in the slice a row
lands in, and a read made again writes its gap rows and identity rows again. For a source that changed between two slices
the rows of a held tail are as old as the read that made them. The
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

**The SSH, OpenPGP and JWK kinds.** The `kind` column carries twelve values: `x509`, `ssh_cert`, `ssh_key`, `openpgp` and
`jwk`, which this paragraph and the JWK paragraph describe, and the seven relatives of the certificate described after it.
Each of the five has one pure decoder in `agents/shared`, reached through the one decode seam of the slice driver (the decoder
function takes the object's kind): `cert_ssh.hpp` over `cert_ssh_blob.hpp`, the SSH blob decoder that
`remote_access_audit` reads through as well, so there is one SSH decoder; `cert_openpgp.hpp` for OpenPGP keyrings; and
`cert_keybox.hpp` for the GnuPG keybox container, whose OpenPGP blobs go to the OpenPGP decoder and whose X.509 blobs are
counted as `format_unsupported` and never decoded; and `cert_jwk.hpp` for JSON Web Keys (below). None includes a
cryptographic library (`cert_jwk.hpp` includes only the JSON parser): the SHA-1 of a version 4 OpenPGP fingerprint
is injected, so `agents/shared` gains no second OpenSSL exception.

An object's bytes are the base64-decoded SSH blob exactly as the line holds it (a certificate's blob whole), or one
certificate's OpenPGP packets with tag 6, 13, 2 and 14 exactly as encoded; ring trust packets, marker packets, and a
user attribute with every signature that follows it up to the next user id, subkey or primary key packet are left out. A marker or ring trust packet before the first key is left out of an armored block and of a binary keyring that begins with a key; a binary file that opens with up
to four of them is recognised as a keyring by its content (they are stepped over before the public key header), one that
opens with more is not and reads `format_unsupported` by name, and a stream of nothing else is `format_unsupported`.
The text of an SSH line (a comment, an option value, a host field, a salt, a hash) never reaches a `bytes`, `field` or
`prop` row.

No signature is verified, so an OpenPGP object that carries the revocation and expiry claims below also carries
`openpgp.claims_verified` with the value `no`.

A decoder is total. It refuses a trailing byte, an SSH key type or signature algorithm it does not know, an OpenPGP MPI
whose bit count is not the count its leading octet gives, a partial or indeterminate packet length, and any length that
runs past its container. A line or packet it refuses is never an object: it is counted, and its source is `partial`
with `unreadable_file` (malformed) or `format_unsupported` (an SSH key type this build does not read, a lead of an
OpenPGP stream that is not a public key, a packet of another kind, an X.509 blob of a keybox). An OpenPGP certificate of
a key or signature version other than 4, or of a public-key or signature hash algorithm the decoder does not know, is
not refused: its stream framed whole with no secret packet, so it is a public certificate this build recognises, and
it is delivered as a `cert` row with decode `unsupported`, its exact bytes and no decoded field, with no gap (D5, the
row contract). A `webauthn-sk` certificate signature is refused (#6263).

OpenPGP expiry, usage and revocation are what the signatures claim, chosen by fixed rules so that packet order never
decides by accident: a signature's creation time, key expiration and key flags are read from its hashed area only; its
issuer is the fingerprint subpacket, hashed area then unhashed, and only when none exists the key id subpacket; when one
area holds a subpacket type more than once, the last is the value; a self-signature is a signature whose issuer is the
primary key; the primary key's expiry, usage and hash come from ONE self-signature (type 0x10 to 0x13 or 0x1F, before the
first subkey, with a hashed creation time; the greatest one, the later packet on a tie, no fallback to an older one),
and a key expiration of zero is no expiry; `expires` is the creation time plus the key expiration, summed in 64 bits; a
type 0x20 self-signature before the first subkey is a revocation; a type 0x18 or 0x28 signature belongs to the nearest
preceding subkey. Signatures are read and never verified: no row says a key is valid or trusted.

**The relatives of the certificate.** Seven more values of `kind` name the objects that sit beside a certificate: `crl`
(a revocation list, RFC 5280), `ocsp_response` (RFC 6960), `csr` (a PKCS#10 certification request, RFC 2986), `attr_cert`
(an RFC 5755 version 2 attribute certificate), `ctl` (a Microsoft certificate trust list), `timestamp_token` (an RFC 3161
token) and `cvc` (a card verifiable certificate, BSI TR-03110). `scan` and `walk` read them from files (D10b);
`discover`'s stores and file sources read certificates only. Each has one pure in-tree decoder in `agents/shared`, reached
through the same decode seam: `cert_revocation.hpp` (`crl`, `ocsp_response`), `cert_request.hpp` (`csr`, `attr_cert`),
`cert_signed_relatives.hpp` over the SignedData walk of `cert_cms.hpp` (`ctl`, `timestamp_token`) and `cert_cvc.hpp`
(`cvc`), all on the DER reader of `cert_der.hpp` and none including a library, so `agents/shared` has no second OpenSSL
exception. The signature lists of a firmware variable are framed by the pure `cert_efi_siglist.hpp` (D5).

Acceptance is structural and total: the bytes are exactly one definite-length object with no byte after it, every TLV
reads to the nesting cap of the DER reader, and each part a decoder names is present in its place with its tag; anything
else is refused and is never an object. One exception to the definite length: the CMS framing of a trust list and of a
timestamp token (`cms::read_signed_data`) takes either length form, definite or indefinite, on a constructed value. Such a
token still has no byte after it, a certificate it carries is a definite-length SEQUENCE, its encapsulated content is
definite-length throughout and structure-checked, and a segmented (constructed) `eContent` OCTET STRING is refused. A
file with a relatives extension, or a PEM block with a relatives label (D10b), that
is refused makes its source `partial` with `unreadable_file`. A revocation list or an OCSP response whose issuer, key
identifier or responder is over the bound of one value (64 KiB; a key identifier or responder key of more than 32,768
octets, which is 64 KiB as hex) is refused the same way, and no value is emitted cut. A trust list is accepted
only under its own content type and a timestamp token only under its own: a token of the other type is refused however
well formed its content is. Signatures are read for their framing and never verified, so no row says that a list, a
response or a token is valid or authentic. **Entries are counted and never listed:** the revoked entries of a list
(`crl.entries`), the trusted subjects of a trust list (`ctl.entries`) and the single responses of an OCSP response
(`ocsp.responses`, `ocsp.good`, `ocsp.revoked`, `ocsp.unknown`) are found by walking the TLVs, which cannot run past the
object, and counted, so the size of a record does not depend on how many there are; the serial numbers of the revoked
entries are not emitted, and an object's record never lists the certificates it carries. The certificates an OCSP response
carries are not emitted; those a trust list or a timestamp token carries are emitted as `x509` objects after it (D10b).
**No URL an object names is ever fetched**
(a distribution point, an authority information access address, a responder, a time-stamp authority): the plugin
and the shared decoders name no network client, and `tests/test_certificates_no_key_material.py` fails on a spelling of one.

**A certificate request.** Only the `extensionRequest` attribute of a request is entered (its subject alternative names
become `san` rows); the other attributes are counted (`csr.attributes`) and passed over by tag and length, their values
read by no code. A request is delivered without `bytes` rows, because its attributes can hold a challenge password in
clear text and its signature covers the attributes, so no part of its bytes is written and none is blanked: a value of a
request over 4,096 bytes is `-` and the `cert` row carries the note `value_unlocated`. Every other row of a request is
written as for any kind, and every other kind keeps its `bytes` rows. The `id` of a request is the SHA-256 of the whole
request, attributes included.

**JWK keys.** A JSON Web Key (RFC 7517) is an object of kind `jwk`, read by `cert_jwk.hpp` from a JWK or JWKS file (D10b).
**Public keys only:** a member named `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `k` at any depth refuses the whole file. The
refusal is decided on the member name by one scan that runs before any value is built, so the value of a private member is
never lexed, copied or measured, and a file with one private key and two public ones yields none of the three; its source is
`partial` with `format_unsupported`. A member name that one object repeats refuses the file as well (`unsupported` with
`format_unsupported`, no object). An entry of kty `oct` that holds `k` refuses the file (the name is private, above); an `oct`
entry without it and an entry of an unknown kty yield no key and leave the rest of the file read. An entry that yields
no key (those two, an entry that is not an object or names no kty, an RSA, EC or OKP entry with a missing or malformed
member) is left out and the file is `partial` with `format_unsupported`; the certificates of its `x5c` are public and are
read all the same, as is an `x5c` that is not an array or holds an entry that is malformed or over its bound (that entry
is left out the same way). The keys and certificates that did read are objects. The `id` of a key is the SHA-256 of its RFC 7638 thumbprint input (the required
members in lexicographic order, no whitespace), so two entries with one thumbprint are two occurrences of one object. The
`kid`, `use` and `alg` of an entry are properties of the occurrence, copied when printable ASCII text of at most 4 MiB
(`kMaxPiecedPropBytes`) and kept whole over 64 KiB under the rule of D7 (the three share the occurrence's 4 MiB); a value
past that ceiling is a `-` property row with its real length, the note `prop_over_bound` and the
source `partial`, with none of its bytes, and any other value is left out. `x5u` is never read and nothing is fetched; each `x5c` entry is an `x509` object of
its own. A file is parsed only up to 8 MiB (`kMaxFileBytes`), 16 levels of nesting, 65,536 values (`kMaxValues`: every
scalar, array and object) and 1,024 entries of a `keys` member; a file past a bound yields nothing (`unsupported` with
`format_unsupported`). The scan that decides the bounds runs before any document is built, so the memory of a parse is
bounded by the 8 MiB and the 65,536 values.

**Signer certificates.** The signature of a PE image (the certificate table), of a Mach-O image (the code signature) and a
`.cat` catalogue are each a CMS SignedData. The role of each certificate a SignedData carries is read by one pure walk
(`cms::signer_roles`, `cert_cms.hpp`, no library) that reads both length forms of the framing, definite and indefinite:
`signer` for a certificate that a SignerInfo names by issuer and serial or by subject key identifier, and `chain` for the
rest. The same walk enters each SignedData that a signer carries in its unsigned attributes, an RFC 3161 timestamp token
under either attribute and a nested signature, so the certificates of a nested timestamp token (`timestamp_signer`,
`timestamp_chain`) and of a nested signature are objects as well. A certificate that earns two roles keeps the first of
`signer`, `timestamp_signer`, `timestamp_chain` and `chain`. The signer of a countersignature is `timestamp_signer`; the rest
of the certificates of the set that carries it stay `chain`, because roles come from the signer match and no chain is built.
The walk descends at most 3 nested levels, reads at most 64 signer infos, countersignatures or nested values of one level
and reports at most 4,096 certificates in all, every nested level together, each nested read being one step of the read budget. A
walk cut by depth or by the signer count is `partial` with `walk_budget`, a walk the budget ended (the certificate cap, the
steps, the action's stop or an allocation failure) is `partial` with the budget's reason, a malformed part is `partial` with
`format_unsupported`, and in every case the certificates found are still objects. **A signature is read and
never verified:** no row says that a binary or a catalogue is validly signed, that a signer is trusted or that a timestamp is
genuine.

### D10. `scan` searches the places a certificate is likely to have been left

`scan` is `discover`'s driver (slices, sealed cursor, coverage rows, filters, `as_of`) over a different plan, in
the same plugin and under the same tier: every `scan` row is `StoredRowTier::ForensicsRead` (D2). The plan is a
list of fixed roots, each one walk of one tree to a fixed depth, source kind `file` (a second `source_kinds`
vocabulary: `discover` refuses `file` and `scan` refuses discover's seven, both with `bad_source_kinds`, so neither
silently reads nothing). A cursor of one action is refused by the other because the request it names differs; on
Linux a changed list of local users is reported as `plan_changed` and the scan goes on (D8), except when a read that did not answer left a list that is not the one the cursor was issued over, which answers `busy` (D10c).

**Gate.** `scan` is `ReadOnly` at `Security:Read` with risk `Medium` and `ExecuteGate::AdminOrApproval`,
`StoredRowTier::ForensicsRead`, no continuation parameter (an approval covers one dispatch, a resumed slice is
another; `walk` alone declares one, D12). `discover` opens the fixed stores of the OS; `scan` opens files nobody named, which is the difference
the gate answers. It is on by default; the plugin-config kill switch turns it off (`?action=scan`).

**Locations (D10a).** Linux: `/etc` 4 levels, `/etc/pki/ca-trust/extracted/java` 1, `/opt` 4, `/srv` 4,
`/usr/local/etc` 3, `/usr/lib/jvm` 4, `/usr/java` 4, and for each local user (uid 0 and from 1000, at most 64,
read from `/etc/passwd` through the bounded content read: size-capped, whole or not at all, under one deadline and the action's stop (a cut read is one that did not answer, `deadline_exceeded`); a read that did not answer is `inaccessible` with the cause it gave, any other failure `read_failed`) the NSS, Firefox, snap Firefox and Thunderbird profile
directories and the user's `~/.ssh` and `~/.gnupg` (one level each, read by file name only: `authorized_keys`,
`authorized_keys2`, `known_hosts` and `*.pub` in `~/.ssh`, `pubring.gpg`, `trustedkeys.gpg`, `pubring.kbx` and
`trustedkeys.kbx` in `~/.gnupg`; every other name, a private key file included, is skipped and not opened by name; names compare in ASCII lower case). A file of
those two directories is parsed only when root or the account the home belongs to owns it and it has one hard link
(ADR-0070 D8, amended in D4): any other is `partial` with `owner_or_link_refused`, the parser is never called and nothing
of it reaches a row. Two accounts that share a home keep the first `/etc/passwd` line's account as the owner, so a file
the second account owns in that home is refused. **Every other root reads a key directory the same way:** every root
that reads files by the general candidate rule (the fixed roots of every OS below, the browser and NSS directories of a
user) reads a directory named `.ssh` or `.gnupg`, compared in ASCII lower case, at any depth below the root and every
directory below one, by the file names above only, never by the candidate rule and never by the content sniff, so a
private key file, a certificate file (`*.crt`, `*.pem`) and an extensionless file in it are not opened. Such a file is
parsed only when root or the owner of its CONTAINING directory owns it and it has one hard link, otherwise it is
`partial` with `owner_or_link_refused`; the directory's owner is the owner field of one listing of that directory, and a
directory whose owner is unknown (a failed listing; the Windows leg reports none) refuses its files before any read. A
key directory that a dedicated root of the same plan reads (a passwd home's `~/.ssh` or `~/.gnupg`) is left to that root
by every other root, on a component boundary and in both nestings (a key directory below a root, and a root that starts at or
below a key directory), so each file is read by one source. macOS: `/private/etc` 4, `/opt` 4, `/usr/local/etc` 3, the Java virtual machines 6, `/Library/Application
Support` 3. Windows, from the known-folder API: `ProgramData` 4, the Java vendors, Apache, OpenVPN and PostgreSQL
directories under both Program Files folders, and the nginx, Apache and XAMPP configuration directories of the
system drive. **The per-user profile directories of Windows and macOS are not read by the `certificates` plugin.** Nothing
measured them under antivirus, cloud placeholders or consent prompts, so each is one coverage row,
`not_attempted` with `user_dir_unmeasured`; Linux local-user NSS profiles are read (no placeholder or prompt
exists there, and a network or autofs home is refused by the mount check). The tables are a starting point: the
file counts and times per root go in the pull request and any change is recorded in the pull request.

**Container stores (D10a).** On Linux the plan ends with two sources of its own, `scan:container_layers:docker_overlay2`
(the Docker overlay2 store under `/var/lib/docker`) and `scan:container_layers:containers_storage` (the containers/storage
overlay store under `/var/lib/containers/storage`), source kind `file`. **Files on disk only:** a store is read from its own
metadata files, no runtime socket is opened or named (`tests/test_certificates_no_key_material.py` fails on a spelling of
one) and no layer is mounted. There is one source per store and its id never depends on what the store holds, because the
cursor names its source by id: a container that starts or stops between two slices must not make the source the cursor stands in read as gone. A store is
resolved once per slice, and the layers it names are read in key order, each as a walk of the layer's root to depth 6 under
the rules of a machine root (the candidate rule, the sniff and the key-directory rule above) and never with the delivered
secret (D10c). **Store metadata is used only when root owns every path it comes from:** the store root, each metadata
directory the resolve lists, each metadata file it reads and the directory that holds the layer directories are owned by
uid 0 (an unknown owner counts as a refusal), and a metadata file also has exactly one link; the owner and the link count
are those of the read or listing that delivered the data, never of a separate lookup. A refusal is reported
`owner_or_link_refused`: `inaccessible` for the store root or the directory that holds the layers, `partial` for metadata,
and nothing refused is used. Files inside a layer are image content and keep whatever owner they have. The bounds are 1,024
layers per store (the lowest keys are kept), 8,192 metadata calls and 64 MiB of metadata per store (each byte read is
charged, a second read of a file included), 1,048,576 steps of the join of images to layers (each layer an image visits and
each tag it inserts counts one), 10 seconds per resolve on one slice's clock and 6 directory levels below a layer's root; a
bound reached is `partial` with `walk_budget`, the roots joined so far are kept, and a resolve that the time cuts in every
slice ends `partial` with `no_progress`. The stop is asked before every call and once per image and per step of a parent
chain in the join. A layer that appears below the position a run
has reached is not read by that run, and a layer that is gone is skipped. **A link in a layer is not read:** it ends the
store `partial` with `reparse_point_not_read`. Each object found in a layer carries `image.store`, `image.id`, `image.name`
(the first tag that reaches the layer), `image.refs`, `image.layer`, `image.container` and `image.path`. An absent store is
`complete` with `absent`; a store that the account may not read is `inaccessible` with `permission_denied`, which is what a
packaged agent on its unprivileged account reports, since the store root belongs to root; a mount table that cannot be read
in full, or on Linux has a row the parser cannot take, gives each store `inaccessible` with `read_failed`. No other container store is read and no row names one. macOS and Windows
give one row, `scan:container_layers`, `unsupported` with `not_supported_here`.

**PEM text encodings (D10b).** A UTF-8 byte order mark before a BEGIN line that is the first line is stepped over, by the
sniff and by the one PEM reader alike. A file that opens with a UTF-16 byte order mark is judged, by the sniff on its
first 64 KiB of file bytes and by `scan` and `walk` on the whole read, as one byte per 16-bit unit held in a wiping
buffer: a certificate or PKCS#7 block of ASCII lines is read, a unit outside ASCII becomes a byte that is no line break
and that a block does not accept, offsets are the file's own, and a block over the object bound is not delivered in
pieces (`partial`, `resource_exhausted`).

**Candidates (D10b).** A name decides whether a file is opened (tier 1 read in full; tier 2, a file with no
extension, a `.pub`, `.gpg`, `.pgp`, `.asc` or `.kbx` extension, or a configuration or text extension, read in full only
when its first 64 KiB hold a certificate, PKCS#7 or OpenPGP public key PEM block at the start of a line, an SSH public key
line at the start of a line (a key type this decoder knows, spaces or tabs, then `AAAA`; or a type name it does not know,
then a token whose text starts as the blob of that name does, compared as text with nothing decoded, which is then
`format_unsupported`), a binary OpenPGP public keyring header (a public key packet of version
4, after at most four marker or ring trust packets), a GnuPG keybox header, a DER sequence or a keystore magic; the sniff bytes are wiped and never reach a parser; the names
`authorized_keys`, `authorized_keys2`, `administrators_authorized_keys`, `known_hosts` and `ssh_known_hosts` are tier 1 and
read by the line grammar of that name; the file `secring.gpg` is skipped by name; a file with the extension `.key` and
every unlisted name is never opened). The reading is in process (ADR-3002 rung 1), by magic: PEM, DER, PKCS#7, PKCS#12, JKS, JCEKS, NSS
cert9, SSH public key lines and certificates, OpenPGP public keyrings (binary or armored; the one armor label read is the
public key block) and GnuPG keyboxes (`.kbx`, read by their magic); BKS has no magic and is read only under a keystore name (`.bks`, `.keystore`, `.truststore`, `.ks`, `cacerts`,
`jssecacerts`). **NSS cert8 (Berkeley DB), BCFKS, IBM KDB and BouncyCastle UBER are recognised by name and
reported `unsupported` with `format_unsupported`, never parsed.** The Windows serialized store (`.sst`) is
reported the same way until a Windows-written file exists to read against.

**Carried certificates (D10b, D9).** The names `.cat` (a catalogue), `.jwk`, `.jwks`, `jwks.json` (JWK files),
`.mobileconfig`, `.mobileprovision` and `.provisionprofile` (profiles) are tier 1: read in full and parsed by the reader of
their kind, by name and whatever the first bytes are. The extensions `.exe`, `.dll`, `.sys`, `.ocx`, `.cpl`, `.efi`, `.mui`
and `.dylib` are tier 2. **A binary is read by range, never whole.** A file the sniff admits whose first 64 KiB
`binary_format_of` classifies as a PE image (`MZ`, and an `e_lfanew` that points at `PE\0\0` inside those bytes) or a Mach-O
image (thin, or universal with 1 to 44 architectures, which tells it from a Java class file) is read through its headers and
the signature regions the PE certificate table or the Mach-O code signature names, and no other byte of it is read. A region
over 4 MiB is `partial` with `over_object_bound` and is not read; every other region is read twice and compared before it is
parsed (D10f), and goes to the SignedData reader (D9). An unsigned image and an ad hoc signed one yield no object and no gap.
**What a locator leaves out is reported.** A PE certificate-table entry of another type than PKCS#7 SignedData is stepped over
and the file is `partial` with `format_unsupported`; the first 16 PKCS#7 entries are read and a table with more is `partial`
with `walk_budget`; a universal Mach-O image with more than 16 architectures, or a code signature that indexes more than 64
blobs, is `partial` with `walk_budget`. The certificates of one image over all its regions are bounded at 4,096 by the one
read budget of the image (D7): past that the file is `partial` with `resource_exhausted` and no further region is read, whether
the 4,097th certificate stands in the first signature or in a later one. A PE entry holds 1 to 7 zero bytes after its ContentInfo
when the table pads it to its alignment, and is read as the ContentInfo alone; any other trailing byte, and every trailing
byte of a Mach-O blob, is `partial` with `format_unsupported`.
A tier 1 certificate or keystore name whose bytes are an image is `unsupported` with `format_unsupported`. A JWK file is read whole and a profile is
read whole; a profile yields **only the certificates its payloads carry**: from a configuration profile the data element of a
payload of type `com.apple.security.root`, `.pkcs1`, `.pem` or `.pkcs12`, and from a provisioning profile each data element of
`DeveloperCertificates`; every other key and value is skipped by element and never copied. A signed profile is unwrapped
first as a SignedData; a SignedData that does not read (a segmented content included) is `partial` with `format_unsupported`,
and a binary property list is `unsupported` with `format_unsupported`. A document that declares an entity is refused, and no
external resource is requested. A payload that is no certificate is a gap, never a silent miss. **A profile reads complete
only when everything it says was read:** a second top-level array of payloads, a payload dictionary that names its
`PayloadType` or `PayloadContent` twice, a certificate payload whose `PayloadContent` is missing or is neither data nor an
array, and a `DeveloperCertificates` entry that is not data each make the file `partial` with `format_unsupported`, and the
certificates read before it are kept. A property list is read up to 1 MiB (after a signed profile is unwrapped), 4,096
payloads and 8 levels of nested payload dictionaries, and a data element decodes to at most 4 MiB; a bound reached is
`partial` with `format_unsupported`, except the 4,096 payloads and the action's stop, which are the file's read budget
and give `resource_exhausted` and `deadline_exceeded`. The byte bound is what bounds the parse's memory, because the size of libxml2's tree
follows the count of nodes, attributes and text runs and no count taken before the parse bounds it (the plugin's own parse of
a 1 MiB document of five shapes peaked at 40 to 61 MB resident on a local Mac host, one run each). Each certificate of a
profile carries `profile.kind` and `profile.payload`.

**The relatives of the certificate (D10b, D9).** The ten extensions `.crl`, `.csr`, `.req`, `.p10`, `.stl`, `.tsr`,
`.tst`, `.ocsp`, `.cvcert` and `.cvc` are tier 1 names, read in full by their decoders, so no tier 2 file is opened for
one. A PEM file holds them in blocks labelled `X509 CRL`, `CERTIFICATE REQUEST`, `NEW CERTIFICATE REQUEST` or
`ATTRIBUTE CERTIFICATE`, one object per block beside the certificate blocks; every other label is counted and never
decoded. A DER file that is no certificate, PKCS#7 or PKCS#12 is the first of the decoders for `crl`, `csr`, `attr_cert`,
`ocsp_response`, `ctl` and `timestamp_token`, in that order, that accepts its bytes; a SignedData that carries a trust list or a
timestamp token is that object, with the certificates it carries after it. A `.cat` file is read as a signed catalogue,
not as a trust list: it gives its signer certificates and no `ctl` object. A tier 2 file that starts with the two bytes
`0x7F 0x21` of a card verifiable certificate is a hit and is read as a `cvc`. A file with a relatives extension that no
decoder accepts is `partial` with `unreadable_file` (`over_object_bound` when it is over the object bound), never a clean
answer. A directory named `.ssh` or `.gnupg` opens only the file names listed above, whatever extension a file has, so a file
there named for a relative is not opened.

**Passwords and keys (D10c).** A scan takes at most one keystore password, and takes it by reference. The owner
ruled on 2026-12-06 that the parameter `keystore_secret_ref` names a secret (a key in the `certificates` plugin's
namespace, ADR-3011), never a value: no password is a parameter value, a stored parameter, an audit row or part of
the cursor. The agent reads the secret the reference names once, on the execute thread, as a pointer valid until the
call returns, hands that pointer to the keystore readers and keeps no copy of it. A call that names a reference and is
given no secret reads nothing: it answers `invalid` with `secret_not_delivered`. In a machine directory (below) the candidates, in
order, are the delivered secret, then none, the empty password and Java's default: a PKCS#12 is tried with all four, a
JKS, JCEKS or BKS with the delivered secret, the empty password and Java's default (a null password skips a Java
store's integrity check, so nothing is verified by it and the store reads `not_verified`), each against the integrity
value or MAC only (a PKCS#12 with no MAC has none: its first encrypted safe is tried instead, the delivered secret
first there too, and each such try is a decrypt the budget is asked for first). **The delivered secret is used in machine directories only, never on a container layer or a profile payload, and a profile's
own password is never read.** *Amendment (2026-12-12).* ONE classifier, `classify_dir` (`certificates_scan.hpp`), decides for every directory a
root reads whether it is a **user**, **key** or **machine** directory, and its verdict is the only input of the
candidate rule, the parser, whether the delivered secret is tried, the owner and one-link rule of the read, and the
walk's user-directory test: a directory is classified by who can write it, never by which table or root reached it.
A directory is a **user directory** when it is, or lies below, a home:
on Linux the home of any account `/etc/passwd` names (a service account's too, whatever its uid; an account whose home is
`/`, `/nonexistent` or empty has no home), on macOS a path under `/Users/<name>` or `/private/var/root` (the same
below a `/Volumes/<name>` volume), on Windows a path under `<volume>:\Users\<name>` or a profile directory the
ProfileList names, wherever it is kept and whether or not it exists when the list is read, except the profile
directories of the three system accounts (LocalSystem, LocalService and NetworkService: S-1-5-18, S-1-5-19 and
S-1-5-20), which are not user directories. A directory is a **key
directory** when it is, or lies below, a directory named `.ssh` or `.gnupg` (the outermost such component decides, in
ASCII lower case): it is read by file name only, under the owner and one-link rule (D4), and never with the delivered
secret. The two tests run in an order that depends on the OS. On Windows and macOS the user test comes first: a user
directory there is never entered, so nothing below one is a key directory. On Linux the key test comes first: a home is
read, and a key directory in it is read by file name under its owner rule. Every directory that is neither is a
**machine directory**, and only a machine directory is tried with the delivered secret. A user directory is read on Linux (D10a) with the candidates a scan that
names no reference tries and never with the delivered secret: a PKCS#12 there is tried with none, the empty password
and Java's default, a JKS, JCEKS or BKS with the empty password and Java's default, and no row from it says
`operator_password`; so a home below `/srv`, `/opt` or `/usr/local/etc` is read by the root above it with no secret,
while a directory of that root that is nobody's home is read with it. On Windows and macOS a user directory is not
entered, from any root: a scan root that is, or lies below, one answers `not_attempted` with `user_dir_unmeasured` and is
not opened. A dedicated `.ssh` or `.gnupg` root of an account reads its own directory and nothing else, and
every other root leaves that directory to it, in both nestings (a key directory below a root, and a root that starts at
or below a key directory), so each file is read by one source. **The accounts input is read once per slice and
is part of no cursor.** Linux: `/etc/passwd`, every account in it, not only the at most 64 whose homes a scan reads
(uid 0 and from 1000); a passwd that could not be read (one over the read bound included) or that has a line the plan
cannot read (fewer than seven fields, a uid that is no number, a home that is not a usable path) is not a whole list: no
directory is then a machine directory, the delivered secret reaches none, and the directories are read as user directories
(a key directory is still read by file name); the `scan:users` row reports it as `partial` with `walk_budget`. Windows: the ProfileList, read through the one shell function the walk
uses and judged whole by the one function the walk uses (`judge_profile_list`) before any root is walked: a list that
could not be read in full, a path with no drive-absolute label, a profile directory whose state is unknown, a truncated
or capped list, or a profile directory that is, or is reached through, a link or a mount point, walks no root, and each
root is one coverage row with the walk's state and reason (`inaccessible` with `read_failed`, `not_attempted` with
`root_is_link`, `partial` with `walk_budget`); a walk's scan stage takes the snapshot the walk already read. macOS: no
list, a path rule. A container layer (D10a) is scanned the same way, with no secret. A PKCS#12 payload of a profile is tried with none, the
empty password and Java's default, and with neither the delivered secret nor the password the profile gives that payload,
which is a sibling key the profile reader never looks at. The row says which opened it (`ks.opened_with`: `operator_password`, `no_password`,
`empty_password`, `default_password` or `not_verified`) and never says the password. Because the delivered secret is
tried first on a machine root, a keystore it opens there does not say whether another candidate would also have opened
it. A password is tried on offline keystore files only, never on a keychain, token, smart card or HSM, and every key
derivation an attempt needs is charged to the file's budget (D10d), whose limits are the ones D10d states; a JKS or
JCEKS check derives no key. The text of the password reaches no row, cursor, log line, audit row or stored parameter;
the UTF-16 form a JKS or JCEKS digest needs, each digest and each derived key are wiped on every exit, a throw
included. **Residuals.** A keystore in a user directory is never tried with the delivered secret, wherever the root that reaches
it sits, so a local account that places keystore files in its own home (a service account's home below `/srv` or `/opt`
included) learns nothing about the secret from that walk, by rows or by timing. The claim is bounded by the account
list: an account the operating system resolves by a name service and `/etc/passwd` does not name (the read of the file
has no enumeration call that avoids a lookup, ADR-3008 D7) has no home in the list, and a home of such an account below a
machine root is a machine directory; a macOS home kept outside `/Users`, a volume's `/Users` and `/private/var/root`
is a machine directory (the rule is a path rule); a Windows profile the ProfileList does not name and that is not under a
`Users` directory is a machine directory; and so is the profile directory of LocalSystem, LocalService or NetworkService,
which the ProfileList names and the one judgement shared with the walk's drive plan leaves out of the user directories
(all three default under the Windows directory, which no scan root reaches, so it is a machine directory only where an
administrator kept one below a scan root). In a machine directory the guess oracle remains. Whoever
can place a keystore file in a machine directory of a root of the machine table learns, for each planted file, whether its password equals
the configured secret, and needs no row to do it. On Linux (`/etc`, `/opt`, `/srv`, `/usr/local/etc`, `/usr/lib/jvm`
and `/usr/java`) an ordinary account cannot write there on a default install, and an operator or a service may have
made it so; on Windows an ordinary account can, on a default install, create files under `ProgramData` and folders at
the system drive's root, which is where the `nginx\conf`, `Apache24\conf` and `xampp\apache\conf` roots sit (read from
the ACLs of one Windows host, not a fleet claim). A PKCS#12 stops at the first candidate that verifies, and a wrong
guess runs the others too: for a file that none of none, the empty password and Java's default opens, two or three
more derivations at an iteration count the file's author chooses (three up to 750,000 iterations; above that the
per-file budget of D10d ends the third; about 0.06 to 0.07 s per derivation at 1,000,000 on the vendored OpenSSL,
measured in review), so a hit and a miss differ in time by an amount that depends on the file's structure (a hit also
decrypts each encrypted safe, a derivation each, D10d), visible to whoever times the scan's answer; a reader of the
rows sees `ks.opened_with` directly. One planted file is one equality guess, so the guess rate is the number of
planted files a scan reaches (at most 50,000 names in a directory, and 400,000 entries in the walk of one root,
`WalkLimits::max_entries`) times the number of scans run with the reference. The per-derivation figure is the cost of
the derivation alone; no end-to-end timing run has been made. If the secret changes between two slices of one scan, a
keystore whose certificates were part-delivered is read again from its start (a tail the earlier slice held is served as it
read it, with the secret it was read with) when the number of certificates it gives
differs from the number its delivered block came from (the sealed position carries that number), so its certificates
can be reported twice and its later rows can carry another `ks.opened_with` or a `keystore_locked` gap; no readable
certificate is left out.
ADR-3011's residuals apply, among them that a gateway-routed agent is sent no secret. **No private key is parsed or
returned:** key bags and key entries are skipped by their length without being parsed, and
`tests/test_certificates_no_key_material.py` names, per file, what each reader may call. These buffers hold a file's bytes in a wiping
type (`SecretBuffer`, `agents/shared/secret_bytes.hpp`) from the read to the owner's destruction: each chunk the shared file
reader (`agents/shared/fs_read.hpp`) assembles, the buffer a read returns (the sniff, the read and the second read), each
decrypted safe, each derived key, the decoded body of each PEM relative block and its stripped base64 text, the
de-armored bytes of an OpenPGP block, the DER of each found item, the narrowed text of a UTF-16 file, an accepted
OpenPGP certificate's bytes with the splitter's working and fingerprint buffers, an accepted keybox certificate's bytes,
the public key blob an SSH object is delivered from and the canonical bytes of an accepted JWK. The type's destructor is the only wipe site of the
buffers it owns: it zeroes the whole capacity, and a block a growing read gave up is zeroed when it is replaced, a throw
included. **Not held in a wiping type**, each with its reason: OpenSSL's own working copies of a decoded PKCS#12 (its
structure does not expose them); the JSON tree built for a JWK, the document tree of each container-store metadata file
read through `with_json` (`repositories.json`, `layers.json`, `images.json` and `containers.json`: tags, ids and
container metadata) and the parser's transient copy of each token of an image configuration (library-owned
allocations); libxml2's own transient parse buffers, such as encoding conversion and attribute normalisation (the parsed tree of a
profile or of a protocols XML configuration holds every value of the document, a payload password included, and its
text and attribute values are overwritten before the document guard frees it); the protocols parsers' string copies of
configuration words and values; the plain copy of public file structure (`detail::public_text`, the one such copy the
key-material gate allows besides the key decoder's plain copy of an accepted SSH key's public blob: the header bytes of
a signed PE or Mach-O image read through `RangeReader::read`, and the `/etc/passwd` account list); the vectors an OS
certificate-store call returns and the vector a firmware-variable read returns (the OS call hands back a plain vector);
the plain copies of an accepted SSH key's public blob that the key decoder keeps (`KeyFacts::plain_blob` and
`ca_plain_blob`); the working state of the hash while a found object's bytes are digested (its block buffer holds the
last bytes of the input) and a digest that travels through a return slot the compiler does not elide;
the decoded body of a sealed cursor token (a signed state value handed to the caller in clear) and the DER of an NSS
certificate row (a plain row copy). A tier 2 file is read whole only on a certificate or PKCS#7
block at the start of a line, a DER sequence or a keystore magic. A tier 1 `.pem` or a PKCS#12 does put key-bearing
bytes in memory: the claim is that none is parsed or returned, not that none is read and not that every copy is wiped.

**A plan read that did not answer is not a changed plan.** The reads that build a list of sources (the account list,
the ProfileList, the certificate store names, the keychain search list) are bounded; one that did not answer
(`deadline_exceeded`, `call_in_progress` or `abandoned_call_pending`) can change the list. A cursor holds a digest of the
whole list it was issued over (`plan_digest`) beside the digest of the keys before its own source (`done_digest`). A
resumed stage whose list differs from the one the cursor was issued over, while such a read did not answer, is answered
`busy` with that cause and the cursor it was given, reading nothing, never `bad_cursor`: the read may have dropped any
source, one after the cursor's included, and a list whose digest is the cursor's is read on. A cursor made while such a
read was unanswered is read against the list the answered read gives, and the difference is reported as `plan_changed`
(D8). A caller whose `busy` persists starts the run again with no cursor.

**OpenPGP and keybox files.** A packet stream (a binary file, or each decoded public key block) is framed from its first
byte to its last before any certificate is emitted, and an OpenPGP object is delivered only from a file the read covered
to its end: a file over the read window, or a read cut by the deadline, gives `walk_budget` or `deadline_exceeded` and no
OpenPGP object. A tag 5 or 7 packet in any framed stream of a file means no OpenPGP object from that file
(`partial` with `format_unsupported`), so a stop at a cap cannot hide one: a read budget that ends before every stream is
framed (the action's stop, or the step or object limit of the file's one budget, D7) cut that check, so the file gives no
OpenPGP object and is `partial` with the budget's reason, never `unreadable_file`. The same holds for a keybox whose
framing the budget cut. An armor block with any other label is never
decoded, and what it holds is not examined. A keybox is framed blob by blob from its first octet to its last before any
object is emitted, by eight bounds that each refuse the whole file (a length below 6; a length past the buffer; the
header first, whole, versioned and alone; an OpenPGP or X.509 blob under 16 octets; a keyblock outside its blob; a blob
cap that keeps the walk going to the end; GnuPG's own 5 MiB blob limit, tested before the length check; a keyblock that
frames as an OpenPGP stream and ends exactly at its stated length); a blob flagged secret, or a keyblock holding a tag
5 or 7 packet, means no object from that keybox. Of a keybox only the keyblocks are read, never GnuPG's index, ownertrust,
validity, timestamps or checksum. The de-armored bytes of a public key block and the per-line base64 decode temporary are wiping types, zeroed when their owner is destroyed (a block labelled public can still hold a secret packet, which makes the whole file yield no object, and a line is not capped, so the decode temporary of one line is bounded only by the 16 MiB file window).

**Key-derivation work is bounded in total (D10d).** The driver checks its deadline between two reads and then
runs the parser synchronously, so a planted file holding many encrypted safes, each within a per-call limit,
could hold a command worker far past the action's deadline. One seam, the read budget (`yuzu::shared::cert::Budget`, `cert_budget.hpp`), stands in front of every
derivation (a PKCS#12 MAC check, each safe decrypt, the BKS integrity key): one derivation at most 1,000,000
iterations, a file's derivations together 3,000,000 iteration units, 16 encrypted safes a file, and the action's
stop predicate asked before every derivation, with the iteration count read from the structure first. A scheme
whose cost cannot be read that way (scrypt, an unknown PBES2 key function) is never run. A refusal ends the
file's derivations with `kdf_over_bound` (one derivation over the per-call limit), `resource_exhausted` (the total or the safe count passed) or `deadline_exceeded`; what was already read is reported.
A scan has one more limit, over all its slices: its derivations together are at most 64 files' worth of the per-file total,
192,000,000 iteration units, and the cursor carries the work spent as a u32 of exact iteration units (a value over the budget
is refused before any read). The refusal order is one derivation over its limit (`kdf_over_bound`), the file's total
(`resource_exhausted`), then the scan's remainder: a file that needs a derivation the scan has no work left for is `partial`
with `walk_budget`, an existing token, so the three causes read apart. A file parsed again spends its derivations again
from the scan's work.
The delivered secret is a fourth candidate on a machine root and its derivations come out of the same per-file budget as
the other three: with a reference named and a secret that does not match, a default-password PKCS#12 with one
encrypted safe and 600,001 to 750,000 iterations ends `resource_exhausted`, where a scan that names no reference opens it
up to 750,000. The total budget is the same. One derivation cannot be interrupted: the action's deadline can be
overshot by one. The time one derivation at the per-derivation limit takes was not measured per OS on Linux, macOS or
Windows. The lexical gate allows the derivation entry points only inside the wrappers that ask the budget first.

**The PKCS#12 cipher set (D10e).** The reader decrypts in a private OpenSSL context, never the global one, with the
default provider only and loads no provider. A safe that needs the legacy provider (RC2, RC4, RC5, DES, as a PBES1 scheme or as the encryption scheme of a PBES2 safe, whatever its key function) is
`partial|legacy_cipher_unavailable` on every OS: the module is not shipped with the vcpkg static OpenSSL and the only other
route is an internal symbol, so legacy cannot be proved on all three OSes, and the same bytes must give the same
answer on all three. Widening it is one decision once it is measured on all three. A PBES2 safe is read with
aes-128-cbc, aes-192-cbc, aes-256-cbc or des-ede3-cbc; any other encryption scheme that is not a legacy one is
`partial|format_unsupported`, and nothing is derived for it.

**Integrity of a read (D10f, #9364).** Every chunk call opens the file again by path, so only bytes that came from
one chunk call rest on a single stamped handle. Bytes assembled from more than one chunk call are read a second
time and the two reads compared byte for byte; a mismatch is `partial` with `store_changed_during_read` and
nothing from that file is reported. A read, a second read, a sniff or a key derivation that the action's stop
predicate cut is read again by the next slice from the same position. A cut that was the slice's first read spends one of
the file's three tries and the third such cut is `partial` with `deadline_exceeded`; a cut that follows an earlier read of
the slice, whether a read of a file or a carried tail (the slice ends where that read was asked), a cut after a batch that
holds a file (the files it holds are delivered), a cut the device's load made (the governor's yield) and an
exception outside a listing spend none, and the repeats these allow are bounded by the three-slice rule of D8. A read
cut by the file's own 30 second deadline is `deadline_exceeded` at once.
A second read that fails or is cut is that, never a change; the one exception is a second read that finds the file
gone, or a link or another non-regular file in its place, which is `store_changed_during_read`. The rule is keyed on how the bytes were
assembled, never on file size, and a tier 2 file that hits the sniff is read from offset 0 again through the same
path. It cannot see a rewrite that lands identically twice. A listing the walker could not finish before it entered
a directory, completed an entry or restarted is tried again: each such stall at one position spends one try, and the
third skips the innermost directory of the position, or ends the root, with `partial` and `no_progress`. A stall the
device's load made, one the action's stop made after an earlier read of the slice and a walk that ends with an exception
outside a listing spend none, with the same three-slice bound. A listing that ends with an exception is that directory's gap,
`partial` with `unreadable_directory`, and the walk goes on. A read that restarts (a directory on its resume path changed
identity, a file's stamp moved, a batch's guard differed) counts one in the cursor, as the shared walker's rule does
(`file_search_governor.hpp`, `max_restarts` 3): a slice that restarts nothing clears the count, and the third restart in a
row gives up the outermost changed directory of the resume path as `partial` with `walk_budget` and a gap naming it, the
walk going on in the directory above it (a changed root ends the source, a file whose stamp moved while it was delivered is
skipped). A guard that differs, or fewer candidates than the count says, with no directory found replaced and no stamp moved,
gives up the directory the batch was read in, the innermost directory of the position, and in the root the source ends. `paged_dirs` is off for `discover` and `scan`: a directory over the entry cap is `partial` with `walk_budget`.

**A ranged read of a signature region (D10b) follows the same rule.** Each region is read twice and compared byte for byte
before it is parsed, every chunk call of the file carries the stamp the sniff read (a file that moved is
`store_changed_during_read`), and all the reads of one image, its headers included, share one running budget of 16 MiB and
4,096 calls, past which the file is `partial` with `walk_budget`. The sentence above on a read that the action's stop cut
applies to a ranged read, a second ranged read and a header read made to locate a region word for word: it is read again
from the same position, spends a try under the same conditions, and the third such cut is `deadline_exceeded`. **The metadata files of a container store
follow the rule too:** a file the store boundary assembles from more than one chunk call is read a second time and compared
byte for byte, the first read classified before the second and the second before the compare; a difference is `partial` with
`store_changed_during_read` and nothing of the file is used.

**What a reader may rely on.** Every refusal and reason is a closed token of the coverage table; a failed or cut
read is a gap, never `absent` (a file that is gone, or has become a link or a non-regular file, between its listing and its
first read is not reported, as a link at listing is not, with one exception: a link in a layer of a container store is not
read and ends its store `partial` with `reparse_point_not_read`, D10a); a certificate that does not decode is a `cert` row with decode `failed`; a text that
names a keystore alias or friendly name is escaped by the row layer; the buffer a read returns and each decrypted
safe are zero when their owner is destroyed, a throw included (D10c). To reverse D10a, change the tables; D10e, widen the cipher set; D10c,
drop the `secret_param` declaration from the scan row and the `keystore_secret_ref` parameter.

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
  `valid_cert_store_name` (valid UTF-8 of 1 to 255 UTF-16 units with no backslash, control byte, DEL or NUL, and not only dots: any
  name a system store's registry key can hold). A `presented` binding that names a file with several certificates takes the first, in
  block order, so a chain file names its leaf. A certificate file can hold a private key block: it is read into a
  buffer zeroed on every exit (its whole capacity, and each block a growing read gave up) and no block
  labelled as a key is decoded.
- **Coverage.** The trailer says `coverage=complete` only when every source ended without a gap, by the one rule of
  D5 (`is_gap`). An unsupported source, a host with no system crypto-policies, and a binding unresolved by a host fact
  or a fixed rule are not gaps; a read that was tried and could not find out is (`binding_unresolved`). Certbot-style
  bindings are links on every such host, so a rule that counted them would make `complete` unreachable. The exemption is
  for BINDINGS only: a link met
  while reading a SOURCE (a link entry in a listing, a link as a configuration file or on its path) ends that source
  with a gap (`inaccessible`, or `partial` for a link entry in a listing) on purpose, so a Debian or Ubuntu host with
  nginx or Apache installed (`sites-enabled`), a Red Hat host (the crypto-policies back-ends), a host with a packaged
  JDK and a stock Mac (`/etc/ssh/crypto.conf`; measured on one macOS 27 host) answer `coverage=partial` on every call
  until a safe link-target read exists (#9495). An OpenSSL include of a
directory reads its `*.cnf` and `*.conf` files in name order, sub-directories ignored, under the same depth and file
bounds. An OpenSSL include, or an Apache `IncludeOptional`, of a target that is not there counts as not installed and is
no gap; an Apache `Include` of a missing file, and an OpenSSL file that a directory listing returned and a read does
not find, are `named_file_absent`.
- **Paging.** One source at a time under the driver's cursor, sealed under the key `discover` draws. A source is
  collected once into its unresolved rows (at most 20,000 rows, `kMaxSourceRows`, and 16 MiB, `kMaxCollectionBytes`, each
  row charged for the size of its entry, the row and the 16-byte digest after it, and for the capacity of every string the row owns) with a running 16-byte digest of the rows before each row,
  and every read serves rows from the collection and resolves certificate references as it delivers them. The cursor
  carries the row and the digest of the rows already delivered (taken before certificates are
  resolved); the collection is held in agent memory between two dispatches while the report has a cursor, and a read at
  the cursor's row serves from it only when its digest at that row equals the cursor's sealed digest, a read at row 0
  always collecting anew. Otherwise the source is collected again and the prefix is checked against the cursor's digest
  (`source_changed` when it differs), and a source is never complete without it. A source over the bounds is collected in
  windows, one replay of its prefix for each window, and a slice that cannot reach its cursor row in 30 seconds closes the
  source (`source_work_budget`): a collector that resumes from a parser state is not part of this design. For a source
  that changed between two slices the held rows are as old as their collection.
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
stage and the source it stands in: a changed list in a stage already finished, or in the notes (which are
read again from their first source), does not refuse the cursor, and a changed list in the current bound stage (the
`discover` and `scan` stages and the disk units are read in key order) is reported as `plan_changed` and the stage goes on at
the first source above the cursor's key (D8), except a list that is not the one the cursor was issued over while a plan read did not answer, which is
answered `busy` with that read's cause and the cursor it was given and reads nothing (D10c); a ProfileList read that did not answer leaves no unit, and
the disk stage says so in a `walk:disks` row that carries the cause. A slice that ends between two stages, or whose next stage's plan throws, leaves a cursor at that stage
marked *plan not set*: it carries no digest, index or position, and the next slice builds that plan and starts the stage from its
first source. A plan that throws again answers `internal_error` with `plan_failed`, and the cursor that was sent stays the one to
send. The cursor is sealed under its own label (`yuzu.certificates.walk.cursor`), so a `discover` or `scan` cursor never opens as
a walk cursor and the reverse; its bound is 65,408 bytes, the 64 KiB instruction-parameter limit less the request allowance,
and the walk's depth, 45 levels, is the deepest position of 765-byte names that seals within it with every field of a file
position at its bound (skip, count, candidates passed, guard, passes; `static_assert`s in
`certificates_walk.hpp`). A directory deeper is `partial` with `walk_budget`, never an unsealable cursor. `source_kinds` accepts
`discover`'s seven kinds, `file` and `disk`; `discover` and `scan` refuse `disk`.

**Gate.** `walk` is `ReadOnly` at `Security:Read`, risk `High`, `ExecuteGate::AdminOrApproval`, and declares
`continuation_param = "cursor"`, the second row to do so after `files.search`: over raw MCP one approval covers the slices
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
reached by two drive letters is one unit: it is walked from its first letter, each later letter is a note with
`duplicate_mount`, and a fixed letter that no listed volume names is a note with `volume_unidentified` and is not walked
(a substituted letter is one such: the system's volume listing does not report it). A disk unit opens the files `scan`'s candidate rule admits (D10b) and no others, except in a directory named `.ssh` or
`.gnupg`, compared without regard to case, or a directory inside one, the unit's root included when it is or lies in such a
directory, where it opens only the names D4 admits there, by file name and never by the candidate rule
or the sniff, and parses a file only when the stamp of the read that delivered its bytes says root or the owner of the file's
own directory and one hard link; a directory whose owner is not known refuses its files before any read, and a refused file is
`partial` with `owner_or_link_refused`. This is the rule a `scan` root applies (D4), through the one helper both actions use
(`scan_dir_rule`) (owner amendment, 2026-12-08). Outside those directories a
name the rule skips (`.key` among them) is never opened, and a name it recognises without a reader (`cert8.db`) is
`unsupported` with `format_unsupported` and is not read.

**The certificates a file carries (D9, D10a, D10b, D10c).** `walk` inherits every rule of them through its scan stage, which
is `scan`'s plan: the signer certificates of PE and Mach-O images and catalogues, JWK and JWKS files, profiles and the two
container stores are read as `scan` reads them, and a disk unit's candidate rule admits the same names, so a signed image on a
disk is read by range and a JWK or profile file is read whole there too. `walk` takes no `keystore_secret_ref`, so the
delivered secret reaches no layer and no payload. A layer's files lie on the disks the last stage walks as well, so a disk
unit that holds a store and can read it reaches them again as it reaches any file `scan` read (a file two stages reach is
reported by each);
only the store source's rows carry the `image.*` properties and only its read reports a link in a layer.

**D10a holds for the walk.** Windows and macOS user profile directories are not read by `certificates` and are named in one note, `not_attempted` with
`user_dir_unmeasured` (#9317, #9311); Linux homes are read. On macOS the rule is a path rule: `/Users/<name>` (not
`/Users/Shared`), `/private/var/root`, and the same paths below a volume mounted at `/Volumes/<name>`; a macOS home kept anywhere
else is read. The rule is applied to every entry of a
listing (a pruned entry is retyped, never erased, so a page that ends in them still reaches the entries after it), to every
unit root and to every refused mount: a volume mounted at or beneath a user directory is neither a unit nor a note. On Windows the
profile list is read whole before any record is dropped; a list that could not be read in full, is cut, or names a profile
directory that is, or is reached through, a link or a mount point (its label does not name where it is, so another drive would
walk it) walks no drive and says so in the note `walk:profiles`. A profile directory is excluded under the first letter
of its volume whichever letter its path names, and a profile on a fixed letter no listed volume names, or a volume
listing that did not answer, reads the profile list as failed: no drive is walked and `walk:profiles` carries the reason.

**Busy before any plan, for every action.** `discover`, `scan`, `walk` and `protocols` are admitted by one rule
(`certificates_governor::admit`), ahead of any plan, boundary or read. The action's own slot comes first: agent-core's
`action_slot.hpp` keeps one slot per action for the process, held for the whole call by a guard whose destructor
releases it, and the four slots are independent, so a held `scan` does not refuse a `discover`. A call that finds its
slot held is answered `busy` with the reason `action_in_progress`, is never queued, and reads no load. The device-load
check comes second, only for a call the slot admitted: a device it reads busy answers `busy` with the reason
`device_busy`, as it does for a device whose load reading did not finish (an unknown load is not a clear one). The check is baselined, because a processor or disk rate needs two readings: a call that gets past the
slot waits about one second (the precheck window) before it reads anything. Either answer carries the cursor the call
was given, builds no plan and reads nothing. The file search's slice governor paces every listing and read of a walk
at a half duty cycle and ends the slice when the device stays busy; a slice ends after 60 seconds, and `discover`,
`scan` and `protocols` run to their own slice deadline without repeating the load check.

**One log line and eight counters per governed call.** A call writes a `start` line and one answer line,
`certificates: <action> <status>[|<reason>]`, through the governor's one log function: the action is one of the four
names and the token is the trailer's status and reason, both closed vocabularies, so no path, cursor, row, certificate
name or exception text can reach a line, and a token that is not plain lower-case words is written as `unlisted`. A plain
`ok` and a `start` are debug lines, `busy` and `invalid` are information, `internal_error` and a keystore secret the
server did not deliver are warnings. A call the device load refused, ended early or slowed writes one more line with
the signals and the values of the last reading judged busy. The plugin keeps eight totals since it was loaded and
publishes each when it changes as `heartbeat.<key>` in its own storage, which the agent reports as the status tag
`yuzu.plugin.certificates.<key>` (docs/observability-conventions.md): `ok`, `gapped` (an `ok` answer for a slice whose own rows named a gap),
`busy_slot`, `busy_device`, `invalid`, `secret_refused`, `failed` and `load_yields` (a walk slice the load ended early).
A key is absent until its event happens, and a value is a number. A slot a call never gives up keeps its action refused
until the agent restarts: the log shows the action whose `start` line has no answer line, and the counters show that no
answer of that action is being counted.

**Deadline sizing (#9610).** A page is served from one full pass over its directory (kept for the pages after it, D8), and that pass is what the deadline sizes. The walker's list deadline (20 seconds) plus a file's
read deadline (30) fit the 60 second action budget (`static_assert`): a floor, not a proof, because a sniffed file read in more than
one chunk makes three reads, each under its own deadline. What bounds a file is the three-tries rule of D10f. The list deadline is
more than six times the slowest healthy enumeration measured: the largest real directory on a local Windows host (below), 2.97 s at most. A
seeded directory of 1,000,000 entries listed with a warm cache took 0.85 s at most (a local Mac host; 0.32 s on a local Linux lane, 0.41 s on
a local Windows host; the README's Privileges table has each figure and its scope). The largest real directory found by a read-only scan of one volume of each host (the Windows system volume, the macOS data volume and the Linux lane's root filesystem), listed warm: 37,379 entries under the Windows directory on a local Windows host took 2.83 to 2.87 s in three runs (14.3 percent of the deadline; 2.81 to 2.97 s on a confirming pass), 21,604 entries under a user home on a local Mac host 0.012 to 0.018 s, and 3,372 entries on a local Linux lane 0.002 s or less (the README's Privileges table and deadline-sizing bullet give each figure's scope). A cold cache is not yet measured. The Windows 11 proofs ran on an ARM64 virtual machine with the x64 agent under emulation: the junction at `ProfileList`, the synthetic sync root (skipped whole, no fetch callback) and the antivirus cost (0.159 of one core on the first walk, 0.012 on the repeat) are in the README.

**Residuals.** Directory listings run on the agent's command thread under a cooperative deadline (ADR-3008 D7, #9401), and so does
the read of the mount table, which has no deadline of its own and is one of the three reads ADR-3008 D7 records as not bounded by a worker: `/proc/self/mountinfo` through the shared reader (`read_mount_table`), streamed and never held
whole (up to 256 MiB, a line up to 1 MiB) on Linux, the kernel's cached table (`getmntinfo_r_np`, `MNT_NOWAIT`) on macOS. A mount table over
16,384 distinct mount points, a row that does not parse, or one the reader cannot take in full is no plan: it reads `inaccessible` with
`read_failed` and no disk is walked, the bound the file search and the component inventory hold. On Windows the
plan makes the same kind of call on the command thread, with no deadline and no pacing: `GetLogicalDrives`, `GetDriveTypeW` once
per letter (and again inside each root-state open) and one root-state open per profile record; the ProfileList is the bounded agent-core read of `read_profile_list`. The volume of each drive letter comes from one bounded agent-core listing of volume names (`read_volume_names`, ADR-3008), which opens no volume. A read
the bounded content reader does not answer ends the slice at its source (the rows read before it are written, the source's coverage row is `continuing` and names no gap), and the next slice asks the same read again; a second miss makes the source `inaccessible` with the cause it gave (`deadline_exceeded`, `call_in_progress` or `abandoned_call_pending`), never a clean miss, and the cursor moves one source on, while a read that answers leaves the source `complete`; the slice is counted `gapped` and logs `unanswered|<cause>`; a container-layer store's metadata read that does not answer is reported differently, the store is `partial` with `read_failed`; a file that cannot be read or parsed is `partial` with `unreadable_file`, except that a read the operating system answers as busy is `partial` with `file_busy`, and the next file is read; a file reached by two stages is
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

## Update (2026-12-29) -- `login_keychain`

A clause not named here is as the earlier text states it.

- **Scope and effective.** The ADR also binds the `login_keychain` action (macOS).
- **D2.** The rows of the plugin are `delete`, `discover`, `login_keychain`, `protocols`, `scan` and `walk`. A policy check on `login_keychain` follows the same rule as one on `discover` or `protocols`.
- **D5, macOS.** In place of "the console user's login keychain through the existing helper hop": `discover` and `walk` report `mac:login` as `not_attempted: needs_user_session`, and `login_keychain` reads it in the user's session.
- **D7.** The budget list names no login keychain export. A `login_keychain` slice is 896 KiB less a 64 KiB tail reserve, so one answer fits the helper's capture limit.
- **D8.** A `login_keychain` cursor is valid only in the helper process that issued it, is bound to the filters and `as_of`, and has its own carry. The login keychain is a keyed source positioned above the floor identity it last delivered, like any other keychain; in place of the sentence that positions it by `<index>@<occurrence id>`. A helper that has left answers `bad_cursor`, and the pass restarts.
