# certificates

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Certificate inventory and management for system stores |
| **Version** | 1.0.0 |
| **Kind** | Action · mutating · gathered (security.certificates.list, security.certificates.details, security.certificates.delete, security.certificates.discover, security.certificates.protocols, security.certificates.scan) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `delete` (definition `security.certificates.delete`) · `details` (definition `security.certificates.details`) · `discover` (definition `security.certificates.discover`) · `list` (definition `security.certificates.list`) · `protocols` (definition `security.certificates.protocols`) · `scan` (definition `security.certificates.scan`) |
| **Security** | `list`: securable `Security` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `details`: securable `Security` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `discover`: securable `Security` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `protocols`: securable `Security` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `scan`: securable `Security` · operation Read · risk Medium · dispatch ReadOnly · approval gate AdminOrApproval; `delete`: securable `Security` · operation Delete · risk High · dispatch Destructive · approval gate AdminOrApproval |
| **Roles** | execute: `list`: endpoint-admin, endpoint-operator, security-admin; `details`: endpoint-admin, endpoint-operator, security-admin; `delete`: endpoint-admin, security-admin; `discover`: endpoint-admin, endpoint-operator, security-admin; `protocols`: endpoint-admin, endpoint-operator, security-admin; `scan`: endpoint-admin, security-admin · author: content-author |
<!-- END GENERATED -->

## How it works

`list` and `details` read the certificates held in the operating system's own trust stores and emit one eight-field row per certificate; `list` returns every match (filtered by `store` and `expiring_within_days`) and `details` returns the row whose SHA-1 thumbprint matches, or `status|not_found`. `delete` removes one certificate by thumbprint from one store. It validates the thumbprint as 40 hex characters first, acts on exactly one named store, and reports `status|deleted`, `status|not_found`, `status|delete_failed` (Windows and Linux, when the removal itself fails) or an `error|...` line with a non-zero exit. The plugin does not build or validate a trust chain, check revocation, import or renew certificates, or read stores other than those named below.

Windows reads the CryptoAPI stores `MY`, `ROOT`, `CA` and `Trust` in process under the LocalMachine hive; a read falls back to CurrentUser if LocalMachine cannot be opened and says so, but `delete` never falls back. Linux reads the `.pem` and `.crt` files directly under `/etc/ssl/certs` and parses them in process with libcrypto; only the first certificate in each file is read. macOS reads `System.keychain` and `SystemRootCertificates.keychain` in process through the Security framework (15 seconds per keychain) and the console user's login keychain through a subprocess: `launchctl asuser` and `sudo -u` run `security find-certificate`, and each returned block is parsed by `/usr/bin/openssl`. Before that spawn the agent re-checks the owner of `/dev/console` and refuses to read if it changed. Every macOS action runs inside a shared 60-second budget, so a wedged directory service shows as a `not_available` row with `CONSTRAINED` status rather than a hang.

`delete` is destructive and cannot be undone by Yuzu; the certificate has to be re-imported by other means. On macOS it first proves the certificate is present (an absent one is `status|not_found`, not a command failure), runs `security delete-certificate` against `System.keychain`, then re-reads the keychain and reports `deleted` only if the certificate is gone. On Linux it removes the matching directory entry (a symlink is removed, never its target) after re-checking the entry's identity immediately before `unlinkat`. The plugin does not run `update-ca-certificates` or edit any combined bundle.

`discover` is the on-demand inventory. Within the bounds listed under "Discover coverage and limits" (an object over 4 MiB is delivered without its bytes, a Linux file is read in a 16 MiB window, and a file that is neither PEM with a certificate block nor exactly one DER certificate is skipped as not a certificate, without a gap, except that a file of the machine's SSH directory or of a system keyring directory, opened by its name, that holds no key is `unsupported` with `format_unsupported`, except a GnuPG keybox that frames whole with no key blob, the file `gpg` writes on its first use, which says nothing), it reads every store of the device it runs on (Windows system stores of every location, Linux trust directories and p11-kit source files, macOS keychains and trust settings) and writes one `cert` row per certificate with every decoded data point, one `occ` row per place the certificate was found (a certificate in several stores is one `cert` row and several `occ` rows), the store's own properties as `prop` rows and the exact encoded bytes as `bytes` rows. Beside X.509 certificates it reports SSH public keys and SSH certificates (kinds `ssh_key` and `ssh_cert`) and OpenPGP public keys (kind `openpgp`): the `kind` column of the `cert` row says which, each kind has fields of its own (`ssh.*` and `openpgp.*`, in the key table), and a filter by `ssh.principal` or `openpgp.user_id` returns only the matching objects. It reads and decodes only: it parses and returns no private key and changes nothing (the public key of an SSH or OpenPGP object is in its `bytes` rows); a key is reported only as the store's own metadata says (`key.association` is `present`, `none` or `unknown`). Filters (`source_kinds`, `where` and sixteen convenience parameters) narrow what is reported, never what is read. One call is one slice of at most 8 MiB, continued by the `cursor` row; every answer ends with one `discover` row and carries one `coverage` row per source read, so an empty answer is never confusable with an unread one. The sections below give the rows, the sources, the limits and the paging rule.

`protocols` is the on-demand report of protocol configuration: what the software on the device is configured to speak (TLS, SSH, IPsec and VPN settings, each a `proto` row scoped to the source it came from) and which certificate each service is configured to present (a `binding` row, resolved to the same identity `discover` reports). It reads configuration files and registry keys only, never decodes a private key, follows no link and spawns nothing; its rows, sources, coverage reasons, resolve tokens and limits are under "Protocols" below.

`scan` is the on-demand search for what the stores do not show: certificate files and keystores left on disk. It walks a fixed list of likely locations (see "Scan locations and formats"), opens files that are named like a certificate or keystore, and reads the first 64 KiB of a file with no extension or a configuration or text extension, reading such a file whole only when those bytes hold a certificate, PKCS#7 or OpenPGP public key PEM block or an SSH public key line at the start of a line, a binary OpenPGP public keyring or GnuPG keybox header, a DER sequence or a keystore magic; it reads PEM and DER certificates, PKCS#7, PKCS#12, JKS, JCEKS, BKS and NSS `cert9.db`, SSH public keys and certificates, OpenPGP public keyrings and GnuPG keyboxes in process. A file of SSH or OpenPGP public keys never gives a comment, an option value or a known_hosts host name (see "Scan locations and formats"). It never parses or returns a private key (a key block or key entry is counted and skipped unparsed). The buffer a read returns and each decrypted safe are wiped when the parse ends; the file reader's own copies of the bytes, what it held when a read failed and OpenSSL's copy of a decoded PKCS#12 and the decode temporary of one de-armored OpenPGP line are freed, not wiped. It is `discover`'s driver with a different plan: the same rows, filters, `cursor` and coverage rows, one new source kind (`file`), and a cursor of one action is refused by the other. Unlike `discover` it is gated on an administrator or an approval, because it opens files nobody named.

```mermaid
flowchart LR
  OP["Operator or workflow"] --> SRV["Server authz; list, details, discover, protocols: Security.Read; delete: Security.Delete, AdminOrApproval"]
  SRV -- "gRPC mTLS" --> HOST["Agent plugin host"] --> EX["certificates.execute"]
  EX --> WIN["Windows leg; CryptoAPI in process"]
  EX --> MAC["macOS leg; SecItem for System and root; subprocess for login keychain and delete"]
  EX --> LIN["Linux leg; libcrypto PEM parse in process"]
  WIN --> ROWS["Rows and typed result status"]
  MAC --> ROWS
  LIN --> ROWS
  ROWS --> RS[("ResponseStore")] --> API["REST api/responses"]
```

The diagram shows where each OS leg gets its data. Reads need Security read; `delete` needs Security delete, is classed Destructive and is gated on an administrator or an approval; `scan` is a read at Security read with risk Medium and is gated on an administrator or an approval too.

### What you can decide with it

| Question | Action | Windows | macOS | Linux |
|---|---|---|---|---|
| Which certificates does this device trust? | `list` | Machine stores `ROOT`, `CA`, `Trust` and `MY`. Per-user stores are read only as a disclosed fallback. | System and system-root keychains, plus the login keychain when a user is at the console. | Files named `*.pem` or `*.crt` in `/etc/ssl/certs`, first certificate of each file. |
| What expires soon? | `list` with `expiring_within_days` | Same filter on `not_after`. | Same. | Same. |
| Is this specific certificate present, and where? | `details` with a thumbprint | Searches all four stores. | `store` narrows to `login`, `System`, `root` or `all`. | Searches the directory. |
| Which certificates are not from the usual public authorities? | `list`, compare `issuer` and `subject` against a known list | Yes. | Yes. | Yes. |
| Where is the certificate with this fingerprint, and what do the stores say about it? | `discover` with `fingerprint` | Every system store of every location, with its friendly name, archived flag and key provider information. | Every keychain read, with its label and trust settings. | Every trust directory and p11-kit file, with its trust and distrust records. |
| Which certificates are weak or about to expire? | `discover` with `key_bits_below`, `sig_alg`, `expires_within_days` and `as_of` | Same filters, every store. | Same. | Same. |
| Which certificates have a private key associated? | `discover` with `key_present=true` | `present` when the certificate has key provider information. | `present` when a private key in the same keychain has the certificate's public key hash; the login keychain reads `unknown`. | Always `unknown`: a file says nothing about a key. |
| Which TLS protocol versions, ciphers or SSH algorithms is this device configured to allow? | `protocols` with `family` | The SCHANNEL keys, and the IIS, HTTP.sys, RDP, SQL Server, WLAN, sshd, OpenVPN and Java configuration. | OpenSSL, nginx, Apache, Java, sshd, strongSwan and OpenVPN configuration. | OpenSSL, GnuTLS, crypto-policies, nginx, Apache, Java, sshd, strongSwan, OpenVPN, NetworkManager and wpa_supplicant configuration. |
| Which certificate does a service on this device present, and does `discover` know it? | `protocols`, then `discover` with the `cert_id` as `fingerprint` | A thumbprint in a system store, or a file a configuration names. | A file a configuration names; `discover` finds it only in a keychain it reads. | A file a configuration names; `discover` finds it only in a trust directory it reads. |
| Remove a rogue or expired certificate | `delete` | Named store, LocalMachine only. | `System.keychain` only. | The matching file or link in `/etc/ssl/certs`. |

`expiring_within_days=N` keeps certificates whose `not_after` is within N days, including ones that have already expired, and any whose date could not be parsed. `0` returns everything.

Safe workflow for `delete`: run `details` with the thumbprint to confirm the exact store and subject, dispatch `delete` to that one device with the same thumbprint and store, then run `details` again; it should report `status|not_found`. There is no preview and no undo. On macOS the root keychain is sealed by System Integrity Protection, so `delete` with `store=root`, `login` or `all` is rejected rather than redirected. On Linux, a file holding several certificates is removed whole when its first certificate matches.

What a result does and does not prove:

- Presence in a store is not the same as being trusted for every purpose. `list` and `details` read store contents only. `discover` also reads macOS trust settings, the OpenSSL trust record of a `TRUSTED CERTIFICATE` block and the p11-kit trust and distrust attributes, and it reads the Windows `Disallowed` store like any other system store, but it reports what a store holds and never decides whether a certificate is trusted; application-specific bundles are not read.
- A `CONSTRAINED` status or a `not_available` row means part of the inventory is missing. Treat the list as incomplete, never as "nothing there".
- An empty Linux list with no status means `/etc/ssl/certs` does not exist. Distributions that keep trust anchors elsewhere are not covered.
- Thumbprints identify certificates, not devices or people, but `subject` for code-signing certificates is effectively a software-publisher list (see Sensitivity).

### Discover rows

Every row is one line, pipe-delimited, the row kind first. A value is escaped so a pipe, carriage return or line feed cannot add a column or a row, and every other control octet is shown as a space (the exact bytes are in the `bytes` rows). `id` is the SHA-256 of the object's exact bytes (64 lowercase hex digits).

```
cert|id|kind|decode|subject|issuer|not_before|not_after|key_alg|key_bits|sig_alg|notes
ext|id|order|oid|critical|decode|len|value-or-dash|offset
name|id|subject-or-issuer|rdn|attr|oid|string_type|value|off|len
san|id|subject-or-issuer|index|type|value|off|len
field|id|key|type|value|off|len
occ|id|occ_id|source_kind|source_id|store_id|store_or_path|user|container|alias|ordinal|offset
prop|id|occ_id|key|type|value|len
bytes|id|offset|total|base64
coverage|source_id|source_kind|state|reason|objects=n
cursor|token
discover|status|reason|seq=n|q=8hex|as_of=..|coverage=complete-or-partial
```

- **One certificate, many places.** The identity rows (`cert`, `field`, `name`, `san`, `ext`, `bytes`) are written once per certificate id in a slice, and the `occ` and `prop` rows once per place. A consumer joins on `id`, and joins a `prop` row to its place on `(id, occ_id)`; `(id, occ_id)` is also the dedupe key of an `occ` row. The `occ_id` is the first 16 bytes of the SHA-256 over the id and the fields that name the place (source id, store id, store or path, user, container); the alias, the ordinal and every property are not inputs, so the `occ_id` is the same on every page, replay and retry while the certificate stays where it is. A later slice that meets the same certificate writes its identity rows again.
- **Values read from the object and values about it.** A `field`, `ext`, `name` or `san` value read from the object's own bytes carries the `off` and `len` of its encoding in the object (`-` for a computed value); one over 4096 bytes is written `-` and its span is then the value, read from the `bytes` rows. A `prop` is metadata that is not in the object (store properties, labels, trust settings, file times); it is always inline, text as text and bytes as lowercase hex, `len` its raw length. A property over 64 KiB is a `prop` row with value `-` and its real length, followed by a `note` property `prop_over_bound:<key>`.
- **The decode column.** `ok`: the structure walked and the extensions decoded. `failed`, `unsupported` or `raw`: the walk or a decoder stopped, and the rows that were read are still written. `skipped`: the object is over 4 MiB, is not read and has no `bytes` rows. A walk keeps at most 65,536 records (fields, name attributes, alternative names and extension records together); past that it stops with the note `walk_stopped:record_cap`, the decode is `failed`, and the rows read and the exact bytes are still written. Notes on the `cert` row name what is unusual: `v1`, `negative_serial`, `empty_serial`, `ber`, `trailing_bytes`, `duplicate_extension`, `value_unlocated`, `over_object_bound`, `walk_incomplete`, `walk_stopped:<where>`, `walk_mismatch`, `libcrypto_rejected`. A certificate that breaks after its validity period (a bad extension, a nested length that overruns, a BER form the walk cannot frame but libcrypto reads) is still a certificate: a `cert` row with decode `failed`, the notes `walk_incomplete` and `walk_stopped:<where>`, the fields read, and its exact bytes. A block that a label or a store frames as a certificate but that neither reader reads as one through its validity period (a private key body, a request or a CRL under a `CERTIFICATE` label, a foreign DER) is not delivered at all: no row and none of its bytes, and its source is `partial` with `unreadable_file`.
- **Filters.** `where` is `key op value` items separated by `;`, all of which must hold for a certificate and one of its places. Operators are `exists`, `absent`, `eq`, `contains`, `lt`, `gt` and `in`; `lt` and `gt` compare integers and times only; a key the plugin cannot produce is refused with `unknown_key` (the table's keys and the `ext.<oid>`, `ext.<oid>.critical`, `name.<subject|issuer>.<oid>`, `x509.ext.aia.<oid>`, `x509.ext.sia.<oid>` and `win.prop.<id>` families are the only ones; the OID or id inside a family is checked for form, not for existence, so a well-formed one that names nothing matches nothing), so a mistyped key never reads as an empty clean answer; a key that repeats on a certificate matches when any value does. `contains` on a text or OID value ignores ASCII case (so `sig_alg=sha1` finds `sha1WithRSAEncryption`, `ecdsa-with-SHA1` and `dsa-with-SHA1`) and on a bytes value is a byte-aligned hex substring; `eq` is exact. A predicate on a decoded key (a field, `ext.` or `name.` key) is treated as met for a certificate whose decode is not `ok`, which is delivered with its decode status, so a filter never hides a certificate it could not read; a predicate on the place (an `occ.` column or a property) always applies. A key with an unlisted size (a curve the table does not name) has no `x509.key.bits`, and `x509.key.bits absent` finds it. The sixteen convenience parameters are rewritten into the same predicates by one table, at most 16 predicates in all. Age and expiry predicates need `as_of`. A refused request answers a `discover` row with status `invalid` and a closed reason (`bad_source_kinds`, `bad_as_of`, `as_of_required`, `bad_cursor` or one of the filter tokens in the parameter description) and exit code 1; it searched nothing.

### Discover sources

| OS | What is read | Not attempted, and its coverage reason | What a place carries |
|---|---|---|---|
| Windows | Every system store of the eight locations `CertEnumSystemStore` lists (LocalMachine, LocalMachineGroupPolicy, LocalMachineEnterprise, Services, Users, CurrentUser, CurrentUserGroupPolicy, CurrentService), each opened read-only and existing-only, source id `win:<Location>\<store>`. No file of any profile is read | A profile whose hive is not loaded is one row, `win:profile:<sid>`, `not_attempted` with `profile_hive_not_loaded`: its stores live in its hive, no hive is ever mounted, and its file-backed `My` store is not read from disk either (deferred, #9440), so none of its stores is read. A profile HKEY_USERS calls loaded that the Users location did not carry (a logon between the two reads) is one row, `partial` with `store_changed_during_read`, and nothing of it is read. A failed profile listing: `inaccessible` with `read_failed` or `hku_list_incomplete`; a listing cut at its cap is `partial` with `walk_budget`. A store the system says is not there (error 2, or its HRESULT spelling) is `complete` with `absent`, and so is a location that lists no stores; a store the system refuses (error 5 or its HRESULT spelling, as a per-user `SmartCardRoot` store does) is `inaccessible` with `permission_denied`. | The user (Users location) or container (Services) from the store name; every safe store property (`win.friendly_name`, `win.description`, `win.archived`, `win.eku_prop`, `win.key_identifier`, `win.auto_enroll`, `win.prop.<id>` for any other id) and, from the key provider information, `win.key_prov.provider`, `.container`, `.type` and `.key_spec`; `key.association` is `present` when that information exists, else `none`. |
| Linux | Thirteen trust roots (`/etc/ssl/certs`, `/usr/share/ca-certificates`, `/usr/local/share/ca-certificates`, `/etc/pki/tls/certs`, the Red Hat, SUSE and Arch `ca-trust` anchor and extracted directories) and, for `.p11-kit` files only, the four p11-kit source directories; source kind `trust`, depth 2, links never followed, a directory the mount table names as a network mount, or one under it, is not opened (a mount made after the table was read, a stacked filesystem and a network type the list does not name are not covered: ADR-3008 D7); every PEM `CERTIFICATE`, `TRUSTED CERTIFICATE` and `X509 CERTIFICATE` block of a file, and a file that frames as one DER certificate | An absent root is complete with reason `absent`; a root that is a link is `not_attempted` with `root_is_link`; a network mount below a root is `partial` with `network_mount`, and a root that is itself on or under one is `inaccessible` with `read_failed`. A block with any other label (a private key, a request, a CRL) is counted and never decoded; a `BEGIN` line with no closing dashes is counted the same way, so a file made only of such blocks reads as a source with no certificate from it, not as a gap. The buffer of every file read is wiped after it is parsed, on every path, a parser that throws included (copies made while a file was read in chunks, and the PEM scan's base64 and decoded copies of a block, are freed, not wiped). | `file.modified`, `file.changed` and, where the OS reports one, `file.birth` (statx on Linux, absent when the filesystem keeps none); `openssl.aux.trust`, `.reject` and `.alias` from a `TRUSTED CERTIFICATE` block; `p11kit.label`, `.trusted`, `.distrusted` and the two distrust-after times. `key.association` is always `unknown`. |
| macOS | The System and system-root keychains, every keychain on the system and common domain search lists and every `*.keychain` and `*.keychain-db` file in `/Library/Keychains` (each paged in process), the console user's login keychain through the same `launchctl asuser` and `sudo -n -u` argv hop as `list`, and the trust settings of the system and admin domains | Other users' login keychains and the user trust domain need a user session: `not_attempted` with `needs_user_session`; no console user reads the same way. A failed login read is `inaccessible` with `read_failed`. | `mac.label` (also the alias); `occ.added` and `occ.modified` when the keychain item carries a creation or modification date (the system root in the macOS sample carries neither); `mac.trust.system` and `mac.trust.admin` (one property per trust constraint); `key.association` is `present` when a private key in the same keychain has the certificate's public key hash (attributes only: no key reference or data is requested), `none` when none does, and `unknown` for the login keychain. |

The Linux trust roots follow the Debian, Red Hat, SUSE and Arch layouts of `docs/crypto-slice2-certificate-design.md`; the layouts of the non-Debian families have not been checked on a host of that family by this change. The `key.exportable` property is always `unknown` and every key answer carries `key.note` `key_may_since_have_been_deleted`: the answer is the store's metadata at the time of the read. No key API is called on any OS (`tests/test_certificates_no_key_material.py`), and the Windows properties that yield or transfer a key handle or carry smart-card data are refused by id (twelve ids, listed with their SDK symbols in ADR-3010 D6).

**SSH and OpenPGP sources.** Each is a file source read by file name, source kind `machine` for the SSH directory and `trust` for a keyring directory. Linux: `/etc/ssh` one level deep (source id `linux:ssh:/etc/ssh`), where only `ssh_known_hosts` and the host `*.pub` files are opened (`ssh_host_*_key`, `authorized_keys` and `sshd_config` are never opened), and `/etc/apt`, `/usr/share/keyrings` and `/etc/pki/rpm-gpg` one level deep (`linux:openpgp:<root>`; `/etc/apt/keyrings` is reached through `/etc/apt`), where the `.gpg`, `.pgp`, `.asc` and `.kbx` files and the `RPM-GPG-KEY*` files are read and `secring.gpg` is not. macOS: `/private/etc/ssh` (`mac:ssh:/private/etc/ssh`; `/etc` is a link and a link root is refused). Windows: `<ProgramData>/ssh` (`win:ssh:<path>`). macOS and Windows have no system OpenPGP keyring location and read none. A host public key says `key.association` `present` when a file of the name without `.pub` sits beside it, from the directory listing alone: that file is never opened. A mount table that cannot be read, or a ProgramData lookup that fails, is one failing source with `inaccessible` and `read_failed`.

### Discover coverage and limits

- **Coverage rows.** One per source read, after the object rows: `coverage|<source id>|<source kind>|<state>|<reason>|objects=<n>`. The state is `complete`, `partial`, `inaccessible`, `unsupported` or `not_attempted`. The reasons are a closed set: `absent`, `permission_denied`, `root_is_link`, `network_mount`, `profile_hive_not_loaded`, `hku_list_incomplete`, `needs_user_session`, `store_changed_during_read`, `duplicate_run_over_page`, `over_object_bound`, `prop_over_bound`, `deadline_exceeded`, `call_in_progress`, `abandoned_call_pending`, `open_failed`, `not_readable`, `read_failed`, `unreadable_directory`, `unreadable_file`, `walk_budget`, `name_too_long`, `not_supported_here`, `no_progress`, `slice_continues` and `refused_mount`, and, for `scan` only, `keystore_locked`, `kdf_over_bound`, `user_dir_unmeasured`, `legacy_cipher_unavailable` and `owner_or_link_refused`; `format_unsupported` occurs in both actions (a key type, key version or algorithm of an SSH or OpenPGP file that this build does not read, an X.509 blob of a keybox, a secret key packet), and `unreadable_file` too (a line or packet the decoders refuse); `-` means none. `objects` counts the certificates written from the source in this slice, not those examined. The trailer's `coverage=complete` says no source so far was read partly or not at all; it does not say whether more slices follow, the `cursor` row does. A `busy` answer read no certificate and says `coverage=partial`; it did read the store names that plan the sources (up to eight store-name calls and a registry read on Windows, the search list and a `/Library/Keychains` listing on macOS, `/proc/self/mountinfo` on Linux) and one device-load reading. An answer can end `internal_error` with `plan_failed`, `slice_failed`, `cursor_unavailable` or `key_unavailable` (the agent could not draw its cursor key): `slice_failed` carries the cursor it was given, as `busy` does; `plan_failed`, `cursor_unavailable` and `key_unavailable` carry none (nothing was read, and no cursor is sealed). When an exception escapes the whole action the answer is `internal_error` with `action_failed`, exit code 1, a typed result status and no cursor (the failure may have come from the cursor itself); retry from the cursor of the previous slice. An object that cannot be decoded or written is one gap on its source (`read_failed`), and the slice goes on.
- **Bounds.** The bounds below limit what is reported, not the agent's transient memory: a reader holds the object it is hashing before the bound is judged (a Linux file up to its 16 MiB window; a macOS query result that Security.framework has already built when the 20,000-item cap truncates it), and an over-bound object is hashed, identified and dropped; its length is not reported (the `cert` row has no size column and an over-bound object has no `bytes` rows). A slice is 8 MiB less a 1 MiB tail reserve; no row exceeds 192 KiB, so a fresh slice always writes at least one row and a cursor always advances. An object over 4 MiB is reported `skipped` with the note `over_object_bound`; a property over 64 KiB is cut as above; a Windows store enumeration lists at most 1024 store names and 64 properties of a certificate; a Linux file is read in 1 MiB chunks up to a 16 MiB window. A directory is listed whole, at most 50,000 names (the cap the file search uses): one over it is skipped whole, none of its entries is read, and its source is `partial` with `walk_budget`; listing a directory in pages waits for #9314. Discover adds no control against a torn read beyond the content reader's own stamp check (#9364): a file over one 1 MiB chunk is read in several chunk calls, and a rewrite the stamp cannot see (the same size inside one timestamp tick, or a volume that keeps no change time) can splice them, and the `id` and the `bytes` rows then describe the spliced read. Every blocking OS read has its own single-flight slot and deadline (5 s for a name or search-list read, 15 s for a page; ADR-3008 D6), and a deadline or an overlapping call is a `coverage` reason, never an empty success. A device the load check reads as busy answers `busy` with the reason `device_busy` and the cursor it was given. Which reads are bounded how: the store, keychain, trust-settings and file-content reads are agent-core functions on the single-flight driver; the Windows registry reads that list the profiles and the walker's directory listings (the trust roots, and `/Library/Keychains` on macOS) run on the action thread under the action's cooperative 60 second deadline, as they do in other plugins (ADR-3010 D7).
- **Paging is replayable, not a snapshot.** The cursor is `cd1.<sealed body>.<mac>`, sealed under a key the agent draws once per process and never persists, so a token the agent did not issue, one from before an agent restart and one carried to a changed request or a changed plan are refused with `bad_cursor` before any certificate is read; the server never retains the `cursor` request parameter (the `cursor` row an answer carries is the sealed token, stored like every other row of the plugin). A store or keychain resumes strictly above the identity it last delivered, so a certificate added below that point between two slices is missed and nothing reports it; a file source resumes by name, so an entry created below the resume point between two slices is not visited. Inside a run of identical certificates the position carries the run's identity and length; if the run is deleted or changes between two slices it is delivered again whole (a duplicate, never a skip), and the console user's login keychain resumes by object identity and starts again from its first certificate when the recorded one is gone. A replayed cursor repeats its slice and never skips one. No answer claims that no entry was skipped.
- **What is stored.** Every certificates action's rows, `discover` included, are readable only with a global `Forensics:Read` (ADR-3010 D2); a caller without it sees the stored result as absent, so an empty read does not mean no certificates exist. The same rule withholds the rows from the live output stream and reduces failure text for every caller, a policy check on a certificates read action (`list`, `details`, `discover` or `protocols`) reads `unknown` and one on `scan` is gated and shows `blocked`, and a certificates result cannot seed a result set.
- **On by default, and how to turn it off.** The server seeds no kill switch for `discover`, so it dispatches on every OS unless an operator runs `PUT /api/v1/plugin-config/certificates/kill-switch?action=discover {"enabled":false}` (`PluginConfig:Write`, audited as `plugin_config.kill_switch.set`), or `?action=discover&os=windows` for one OS. Use the action-level row: an action-level ON row overrides a plugin-level OFF. The server never writes these rows. It is dispatched under `Security:Read` with no approval, so with RBAC off any authenticated caller can run it fleet-wide; the answer is withheld from anyone without `Forensics:Read`.

### Discover keys

The field, property and column keys a `field`, `prop` or `occ` row carries and a `where` predicate can name, generated from `kKeyTable` in `agents/shared/cert_rows.hpp` (`tests/test_certificates_definition.py` pins this table to it). Beyond the table: `ext.<oid>` (the extension is present; its value is its raw bytes as hex), `ext.<oid>.critical`, `name.<subject|issuer>.<oid>` (a name attribute's text), and the dynamic keys `x509.ext.aia.<other>`, `x509.ext.sia.<other>` and `win.prop.<id>`.

| Key | Type | Read from | Meaning |
|---|---|---|---|
| `x509.version` | int | `field` row | certificate version, 1 to 3 |
| `x509.serial` | text | `field` row | serial, uppercase hex with no leading zeros |
| `x509.serial.raw` | bytes | `field` row | serial, the INTEGER's content octets |
| `x509.tbs_sig_alg` | oid | `field` row | signature algorithm inside tbsCertificate |
| `x509.tbs_sig_alg.params` | bytes | `field` row | its parameters, whole encoding |
| `x509.tbs_sig_alg.pss.hash` | oid | `field` row | RSASSA-PSS hash algorithm (inner) |
| `x509.tbs_sig_alg.pss.mgf` | oid | `field` row | RSASSA-PSS mask generation function (inner) |
| `x509.tbs_sig_alg.pss.mgf_hash` | oid | `field` row | RSASSA-PSS mask function hash (inner) |
| `x509.tbs_sig_alg.pss.salt_length` | int | `field` row | RSASSA-PSS salt length (inner) |
| `x509.tbs_sig_alg.pss.trailer` | int | `field` row | RSASSA-PSS trailer field (inner) |
| `x509.sig_alg` | oid | `field` row | signature algorithm of the certificate |
| `x509.sig_alg.name` | text | `field` row | its name, or the dotted OID when unnamed |
| `x509.sig_alg.params` | bytes | `field` row | its parameters, whole encoding |
| `x509.sig_alg.pss.hash` | oid | `field` row | RSASSA-PSS hash algorithm |
| `x509.sig_alg.pss.mgf` | oid | `field` row | RSASSA-PSS mask generation function |
| `x509.sig_alg.pss.mgf_hash` | oid | `field` row | RSASSA-PSS mask function hash |
| `x509.sig_alg.pss.salt_length` | int | `field` row | RSASSA-PSS salt length |
| `x509.sig_alg.pss.trailer` | int | `field` row | RSASSA-PSS trailer field |
| `x509.signature` | bytes | `field` row | signature value |
| `x509.not_before` | time | `field` row | start of validity (RFC 3339, or text `unknown`) |
| `x509.not_before.encoding` | text | `field` row | utctime or generalizedtime |
| `x509.not_before.raw` | text | `field` row | the time as encoded |
| `x509.not_after` | time | `field` row | end of validity (RFC 3339, or text `unknown`) |
| `x509.not_after.encoding` | text | `field` row | utctime or generalizedtime |
| `x509.not_after.raw` | text | `field` row | the time as encoded |
| `x509.issuer_uid` | bytes | `field` row | issuer unique ID |
| `x509.subject_uid` | bytes | `field` row | subject unique ID |
| `x509.issuer_name` | text | `field` row | issuer DN, RFC 4514 |
| `x509.subject_name` | text | `field` row | subject DN, RFC 4514 |
| `x509.issuer_hash` | text | `field` row | OpenSSL issuer name hash, 8 hex digits |
| `x509.subject_hash` | text | `field` row | OpenSSL subject name hash, 8 hex digits |
| `x509.key.alg` | text | `field` row | public key algorithm name, or the dotted OID |
| `x509.key.alg_oid` | oid | `field` row | public key algorithm OID |
| `x509.key.params` | bytes | `field` row | algorithm parameters, whole encoding |
| `x509.key.public` | bytes | `field` row | the subjectPublicKey bits |
| `x509.key.bits` | int | `field` row | key size: RSA modulus bits, EC group order bits, by algorithm for the rest |
| `x509.key.rsa.modulus` | bytes | `field` row | RSA modulus |
| `x509.key.rsa.exponent` | int | `field` row | RSA public exponent (bytes when it does not fit 63 bits) |
| `x509.key.ec.curve_oid` | oid | `field` row | EC named curve OID |
| `x509.key.ec.curve` | text | `field` row | EC named curve name |
| `x509.key.ec.explicit` | bool | `field` row | EC parameters written explicitly, not as a named curve |
| `x509.key.ec.point` | bytes | `field` row | EC public point |
| `x509.key.pss.hash` | oid | `field` row | RSA-PSS key restriction: hash |
| `x509.key.pss.mgf` | oid | `field` row | RSA-PSS key restriction: mask function |
| `x509.key.pss.mgf_hash` | oid | `field` row | RSA-PSS key restriction: mask function hash |
| `x509.key.pss.salt_length` | int | `field` row | RSA-PSS key restriction: salt length |
| `x509.key.pss.trailer` | int | `field` row | RSA-PSS key restriction: trailer field |
| `x509.sha256` | text | `field` row | SHA-256 of the object, the id |
| `x509.sha1` | text | `field` row | SHA-1 of the object |
| `x509.md5` | text | `field` row | MD5 of the object (absent under a FIPS provider) |
| `x509.tbs_sha256` | text | `field` row | SHA-256 over tbsCertificate |
| `x509.spki_sha256` | text | `field` row | SHA-256 over the SubjectPublicKeyInfo |
| `x509.validity_days` | int | `field` row | whole days from not_before to not_after (text `unknown`) |
| `x509.self_signed` | bool | `field` row | issuer and subject are the same name |
| `x509.age_days` | int | `field` row | whole days since not_before, as_of given |
| `x509.expires_in_days` | int | `field` row | whole days until not_after, as_of given (negative once expired) |
| `x509.san` | text | `field` row | subject alternative name, any type |
| `x509.ian` | text | `field` row | issuer alternative name, any type |
| `x509.ext.basic_constraints.ca` | bool | `field` row | basic constraints cA |
| `x509.ext.basic_constraints.path_len` | int | `field` row | basic constraints path length |
| `x509.ext.key_usage` | text | `field` row | a key usage bit that is set |
| `x509.ext.eku` | oid | `field` row | an extended key usage |
| `x509.ext.ski` | bytes | `field` row | subject key identifier |
| `x509.ext.aki.key_id` | bytes | `field` row | authority key identifier: key id |
| `x509.ext.aki.issuer` | text | `field` row | authority key identifier: issuer name |
| `x509.ext.aki.serial` | text | `field` row | authority key identifier: serial |
| `x509.ext.cdp.name` | text | `field` row | CRL distribution point name |
| `x509.ext.cdp.relative_name` | text | `field` row | CRL distribution point relative name |
| `x509.ext.cdp.reasons` | bytes | `field` row | CRL distribution point reasons |
| `x509.ext.cdp.crl_issuer` | text | `field` row | CRL issuer |
| `x509.ext.freshest_crl.name` | text | `field` row | freshest CRL distribution point name |
| `x509.ext.freshest_crl.relative_name` | text | `field` row | freshest CRL relative name |
| `x509.ext.freshest_crl.reasons` | bytes | `field` row | freshest CRL reasons |
| `x509.ext.freshest_crl.crl_issuer` | text | `field` row | freshest CRL issuer |
| `x509.ext.aia.ocsp` | text | `field` row | authority information access: OCSP |
| `x509.ext.aia.ca_issuers` | text | `field` row | authority information access: CA issuers |
| `x509.ext.sia.ca_repository` | text | `field` row | subject information access: CA repository |
| `x509.ext.sia.time_stamping` | text | `field` row | subject information access: time stamping |
| `x509.ext.policy` | oid | `field` row | a certificate policy |
| `x509.ext.policy.cps` | text | `field` row | policy qualifier: CPS URI |
| `x509.ext.policy.notice_org` | text | `field` row | policy qualifier: notice organization |
| `x509.ext.policy.notice_text` | text | `field` row | policy qualifier: notice text |
| `x509.ext.policy.qualifier` | oid | `field` row | a policy qualifier this reader has no decoder for |
| `x509.ext.policy_mapping.issuer_domain` | oid | `field` row | policy mapping: issuer domain |
| `x509.ext.policy_mapping.subject_domain` | oid | `field` row | policy mapping: subject domain |
| `x509.ext.policy_constraints.require_explicit` | int | `field` row | policy constraints: require explicit policy |
| `x509.ext.policy_constraints.inhibit_mapping` | int | `field` row | policy constraints: inhibit mapping |
| `x509.ext.inhibit_any_policy` | int | `field` row | inhibit anyPolicy |
| `x509.ext.name_constraints.permitted` | text | `field` row | name constraints: a permitted subtree |
| `x509.ext.name_constraints.excluded` | text | `field` row | name constraints: an excluded subtree |
| `x509.ext.pkup.not_before` | time | `field` row | private key usage period: start |
| `x509.ext.pkup.not_after` | time | `field` row | private key usage period: end |
| `x509.ext.tls_feature` | int | `field` row | a TLS feature |
| `x509.ext.subject_dir_attr` | text | `field` row | a subject directory attribute: oid=value |
| `x509.ext.qc.statement` | oid | `field` row | a QC statement |
| `x509.ext.qc.type` | oid | `field` row | a QC type |
| `x509.ext.qc.pds_url` | text | `field` row | a QC PDS location URL |
| `x509.ext.qc.pds_language` | text | `field` row | a QC PDS location language |
| `x509.ext.qc.retention_years` | int | `field` row | QC retention period |
| `x509.ext.ms_template.name` | text | `field` row | Microsoft certificate template name (v1) |
| `x509.ext.ms_template.oid` | oid | `field` row | Microsoft certificate template OID (v2) |
| `x509.ext.ms_template.major_version` | int | `field` row | template major version |
| `x509.ext.ms_template.minor_version` | int | `field` row | template minor version |
| `x509.ext.ms_app_policy` | oid | `field` row | Microsoft application policy |
| `x509.ext.ms_ca_version.cert_index` | int | `field` row | CA version: certificate index |
| `x509.ext.ms_ca_version.key_index` | int | `field` row | CA version: key index |
| `x509.ext.ms_sid` | text | `field` row | Microsoft SID extension |
| `x509.ext.netscape.cert_type` | text | `field` row | a Netscape certificate type bit that is set |
| `x509.ext.netscape.comment` | text | `field` row | Netscape comment |
| `x509.ext.ct_poison` | bool | `field` row | precertificate poison |
| `x509.ext.sct.version` | int | `field` row | an SCT's version |
| `x509.ext.sct.log_id` | bytes | `field` row | an SCT's log id |
| `x509.ext.sct.timestamp` | time | `field` row | an SCT's timestamp |
| `x509.ext.sct.signature_algorithm` | text | `field` row | an SCT's hash and signature algorithm |
| `ssh.key.type` | text | `field` row | the blob's leading name, a certificate's own type name included |
| `ssh.key.bits` | int | `field` row | key size in bits (the carried key's, for a certificate) |
| `ssh.fingerprint` | text | `field` row | SHA256:<base64>, as ssh-keygen -l prints it (the carried key's, for a certificate) |
| `ssh.cert.type` | text | `field` row | certificate type: user or host |
| `ssh.cert.serial` | text | `field` row | certificate serial, decimal |
| `ssh.cert.key_id` | text | `field` row | certificate key id |
| `ssh.principal` | text | `field` row | a certificate principal (a user or host name the certificate is valid for) |
| `ssh.cert.valid_after` | time | `field` row | start of validity |
| `ssh.cert.valid_before` | time | `field` row | end of validity (absent when forever) |
| `ssh.cert.critical_option` | text | `field` row | a critical option NAME (the value is only in the object's bytes) |
| `ssh.cert.extension` | text | `field` row | an extension NAME (the value is only in the object's bytes) |
| `ssh.cert.ca_key_type` | text | `field` row | the signing key's type name |
| `ssh.cert.ca_fingerprint` | text | `field` row | the signing key's fingerprint |
| `ssh.cert.sig_alg` | text | `field` row | the certificate signature algorithm |
| `ssh.line.option` | text | `prop` row | an authorized_keys option NAME, or the known_hosts marker cert-authority or revoked (never a value) |
| `ssh.known_hosts.hashed` | bool | `prop` row | the known_hosts host field is hashed (the salt and hash are never returned) |
| `ssh.known_hosts.host_count` | int | `prop` row | how many host patterns the known_hosts line names (the names are never returned) |
| `openpgp.version` | int | `field` row | OpenPGP key version (4) |
| `openpgp.fingerprint` | text | `field` row | key fingerprint, 40 lowercase hex digits |
| `openpgp.key_id` | text | `field` row | long key id, the last 16 hex digits of the fingerprint |
| `openpgp.created` | time | `field` row | key creation time |
| `openpgp.expires` | time | `field` row | key expiry as the self-signature claims it (absent when it never expires) |
| `openpgp.key.alg` | text | `field` row | public key algorithm name |
| `openpgp.key.bits` | int | `field` row | key size in bits |
| `openpgp.key.curve` | text | `field` row | elliptic curve name, or the OID in hex when unnamed |
| `openpgp.user_id` | text | `field` row | a user id (a name and an e-mail address as the key's owner wrote them; a keyring also holds other people's) |
| `openpgp.usage` | text | `field` row | a usage the primary key's self-signature claims: certify, sign, encrypt or authenticate |
| `openpgp.revoked` | bool | `field` row | a revocation self-signature of the primary key is present |
| `openpgp.self_sig.hash_alg` | text | `field` row | hash algorithm of the self-signature the expiry and usage come from |
| `openpgp.subkey.fingerprint` | text | `field` row | a subkey's fingerprint (each subkey's fields follow it) |
| `openpgp.subkey.alg` | text | `field` row | a subkey's algorithm name |
| `openpgp.subkey.bits` | int | `field` row | a subkey's size in bits |
| `openpgp.subkey.created` | time | `field` row | a subkey's creation time |
| `openpgp.subkey.usage` | text | `field` row | a usage a subkey's binding signature claims |
| `openpgp.subkey.expires` | time | `field` row | a subkey's expiry as its binding signature claims it |
| `openpgp.subkey.revoked` | bool | `field` row | a revocation self-signature of the subkey is present |
| `occ.added` | time | `prop` row | when the store recorded the certificate (store-added time) |
| `occ.modified` | time | `prop` row | when the store last changed the entry |
| `file.birth` | time | `prop` row | file birth time |
| `file.modified` | time | `prop` row | file modification time |
| `file.changed` | time | `prop` row | file change time |
| `container.format` | text | `prop` row | format of the file a scanned certificate came from: pem, der, pkcs7, pkcs12, jks, jceks, bks, cert9, ssh_authorized_keys, ssh_known_hosts, ssh_public_key, openpgp or gnupg_keybox |
| `ks.opened_with` | text | `prop` row | how a keystore was opened or verified: no_password, empty_password, default_password or not_verified (never the password) |
| `java.entry_type` | text | `prop` row | Java keystore entry: trusted_certificate or key_entry_chain (the key itself is never parsed) |
| `p12.friendly_name` | text | `prop` row | PKCS#12 friendly name of the certificate's bag |
| `p12.local_key_id` | bytes | `prop` row | PKCS#12 local key id of the certificate's bag |
| `nss.trust` | text | `prop` row | NSS trust flags of a cert9 certificate: ssl, email and object signing (for example CT,C,C) |
| `key.association` | text | `prop` row | present, none or unknown: the key associated with the certificate, never parsed or returned |
| `key.provider` | text | `prop` row | the key provider's raw name |
| `key.exportable` | text | `prop` row | always unknown |
| `key.note` | text | `prop` row | key_may_since_have_been_deleted, on every key answer |
| `win.friendly_name` | text | `prop` row | Windows friendly name |
| `win.description` | text | `prop` row | Windows description |
| `win.archived` | bool | `prop` row | Windows archived flag |
| `win.eku_prop` | bytes | `prop` row | Windows enhanced key usage property |
| `win.key_identifier` | bytes | `prop` row | Windows key identifier property |
| `win.auto_enroll` | bytes | `prop` row | Windows auto-enrollment property |
| `win.key_prov.provider` | text | `prop` row | Windows key provider name |
| `win.key_prov.container` | text | `prop` row | Windows key container name |
| `win.key_prov.type` | int | `prop` row | Windows key provider type |
| `win.key_prov.key_spec` | int | `prop` row | Windows key spec |
| `mac.label` | text | `prop` row | macOS keychain label |
| `mac.trust.system` | text | `prop` row | macOS system-domain trust settings |
| `mac.trust.admin` | text | `prop` row | macOS admin-domain trust settings |
| `openssl.aux.trust` | oid | `prop` row | OpenSSL trust auxiliary: a trusted purpose |
| `openssl.aux.reject` | oid | `prop` row | OpenSSL trust auxiliary: a rejected purpose |
| `openssl.aux.alias` | text | `prop` row | OpenSSL trust auxiliary alias |
| `p11kit.trusted` | bool | `prop` row | p11-kit: trusted |
| `p11kit.distrusted` | bool | `prop` row | p11-kit: distrusted |
| `p11kit.distrust_after.server` | time | `prop` row | p11-kit: server distrust-after |
| `p11kit.distrust_after.email` | time | `prop` row | p11-kit: e-mail distrust-after |
| `p11kit.label` | text | `prop` row | p11-kit label |
| `occ.source_kind` | text | `occ` column | machine, user, service, policy, enterprise, trust or file |
| `occ.source_id` | text | `occ` column | the source's id |
| `occ.store_id` | text | `occ` column | canonical store id |
| `occ.store_or_path` | text | `occ` column | store name or file path |
| `occ.user` | text | `occ` column | user of a per-user place |
| `occ.container` | text | `occ` column | container (service) of a place |
| `occ.alias` | text | `occ` column | alias in the store |
| `kind` | text | the object | x509, ssh_cert, ssh_key or openpgp |

```mermaid
sequenceDiagram
  participant C as Caller
  participant S as Server
  participant A as Agent certificates plugin
  C->>S: discover, filters, no cursor
  S->>A: dispatch under Security.Read
  A->>A: build the plan, one bounded read of store names
  loop each source in plan order, until the slice is full
    A->>A: bounded page read, decode, filter, write rows
  end
  A-->>S: rows, a coverage row per source, a cursor row if more, the discover row
  S-->>C: stored rows, readable with Forensics.Read
  C->>S: discover again with the cursor row's token and the same request
```

### Protocols

`protocols` reports what the device is configured to speak and which certificate each of its services is configured to present, read from the fixed configuration of its TLS, SSH, IPsec and VPN software. It reads files and registry keys and writes nothing; it decodes no private key, runs no process and follows no link (a certificate file that also holds a key is read into a buffer that is wiped, and no block labelled as a key is decoded). One call is one slice: it stops starting new work after 30 seconds (a read, a find or a listing already in flight runs to its own end), is continued by the `cursor` row and ends with one `protocols` row. A slice carries one `coverage` row for every source it read or continued, so a source that spans slices has one row per slice, the last of them its verdict, and `rows=n` counts that slice only; across the slices of one report every selected source has a coverage row.

- **Scope rule.** A `proto` row is a setting of ONE source, and its `source_id` and `locator` say which. It is evidence of that source and never a claim about the whole device: a key a source does not set is one row with origin `default` and the value `os_default` or `implementation_default`, never a guessed protocol list, and a file source says so only when it was read whole (a source with any file unread, refused or over a bound emits no default row). A `binding` row is a certificate a service NAMES, by a SHA-1 thumbprint or by a path, and its `use` says which way: `presented` (the service shows it to its peers) or `trust_anchor` (the service trusts it to verify the certificates others show). A trust anchor is never the certificate a server presents.
- **Allow-lists.** Only the keys of each source's constant allow-list are copied into a row. A pre-shared key, a password, a PIN, a private key or a `secrets` block is never read into a row; a setting value that names a PIN is a dash; a certificate reference in a URI form is cut to its scheme; a private key directive is never followed; and the private key paths `ssl_certificate_key` and `SSLCertificateKeyFile` are dropped. Two routes still put a private key's PATH in a row, as written, and never its content: an sshd `HostKey` appears as a binding `ref` that is never read (`resolve=unsupported_ref`), and a key path inside an `ssl_conf_command` or `SSLOpenSSLConfCmd` value stays in the value unless the value names a PIN.
- **Join to discover.** A binding's `cert_id` is the SHA-256 of the encoded certificate it names, computed with discover's own framing code and decoder: `parse_cert_file` (the same block labels, the same cut of the trust record from a `TRUSTED CERTIFICATE` block), and an object counts only when discover's decoder reads it as a certificate, so a block a label frames that no reader reads as one (a key body under a `CERTIFICATE` label) is handed to the certificate decoder and rejected: it is never counted, its digest is discarded and nothing of it reaches a row. `cert_id` then equals the `id` of discover's `cert` row for that certificate and the two actions join on it: always for a thumbprint in a Windows system store, and on Linux and macOS only for a certificate in a store or trust directory `discover` reads, so a certificate a service names from an application directory has a `cert_id` and no `discover` row. The bytes come through the content reader, which catches a file rewritten between its chunks only by its timestamp and file-id stamp (#9364), so a same-size rewrite inside one timestamp tick can give an id no file ever had. A `presented` binding that names a file with several certificates resolves to the FIRST one, in block order (a chain file names its leaf); a file with any block that does not decode, or that no reader reads as a certificate, is `not_a_certificate` for either use, and a trust-anchor reference to a file with several certificates is `multiple_certificates`.
- **Tier and names.** Every row `protocols` stores is in the Forensics read tier, like every certificates row. Connection, site, instance and listener names stay in the rows as written, and certificate paths stay in `ref`; both can name people and machines, so the answer is personal data to the extent they do. A NetworkManager or OpenVPN profile is named by its directory and its position among the directory's byte-ordered matches (`<directory>/#<n>`), never by its file name (usually a Wi-Fi name, a VPN name or a person).
- **Private-key paths.** The two routes under "Allow-lists" put a private key's path in a row as written; it is stored at the same Forensics read tier and can name people and machines (a home directory, a host name), and the key file itself is never opened. ADR-3010 D11 states this as a default of the change.

### Protocols rows

```
proto|family|implementation|role|origin|source_id|locator|scope|key|value
binding|family|implementation|role|source_id|locator|scope|endpoint|ref_kind|ref|cert_id|resolve|use
coverage|source_id|source_kind|state|reason|rows=n
cursor|token
protocols|status|reason|seq=n|q=8hex|coverage=complete-or-partial
```

`family` is `tls`, `ssh` or `ipsec`; `role` is `client`, `server`, `both` or `unknown`; `origin` is `explicit`, `default` or `unknown`; `ref_kind` is `sha1`, `path` or `none`; `use` is `presented` or `trust_anchor`. `rows=n` counts the rows written from the source in this slice. A value or reference over 16 KiB is `-` and its length is written into the row's `scope` as `;value_bytes=<n>` (`ref_bytes` for a reference); a locator, scope, key or endpoint over 4 KiB is `-` the same way (`;<field>_bytes=<n>` in `scope`). The `protocols` status is `ok`, `invalid` (`bad_family`, `unknown_implementation` or `bad_cursor`, exit code 1, nothing read), `busy` (`device_busy`) or `internal_error` (`key_unavailable`, `boundaries_failed`, `cursor_unavailable` or `action_failed`). `bad_cursor` means a token the agent did not issue, one from before an agent restart, one from `discover` or one for a changed request: start the report again with no `cursor`. `busy` means the device was too loaded for a read: nothing was read, the answer repeats the cursor it was given, and the call can be made again with it later.

### Protocols sources

Each source has one family and one implementation, so the `family` and `implementation` parameters select sources exactly. A source that cannot be read on an OS is a coverage row with the state `unsupported` and a closed reason; it does not make the answer partial.

| OS | Source id (implementation) | What is read |
|---|---|---|
| Windows | `win.schannel.protocols`, `.ciphers`, `.hashes`, `.kex`, `.suite_order` (`schannel`) | the SCHANNEL registry keys, through the bounded registry read |
| Windows | `win.httpsys` (`schannel:httpsys`), `win.iis` (`schannel:iis`), `win.rdp` (`schannel:rdp`), `win.sqlserver` (`schannel:sqlserver`) | the HTTP.sys bindings, `applicationHost.config`, the RDP-Tcp key and each SQL Server instance's network key, read in both the 64-bit and the 32-bit registry view (a name present in both is read once); a thumbprint is resolved by one bounded find in the named LocalMachine system store, and a store name that is not 1 to 64 letters, digits, spaces, `_`, `-` or `.` is refused before any open (the binding reads `unreadable`) |
| Windows | `win.wlan` (`wlansvc`), `win.dot3` (`dot3svc`), `win.sshd` (`sshd`), `win.ssh` (`ssh`), `win.openvpn` (`openvpn`), `win.java` (`java`) | WLAN and wired profile XML, `sshd_config` and `ssh_config` under ProgramData, OpenVPN profiles and `java.security` |
| Windows | `win.winrm` (`schannel:winrm`), `win.ipsec` (`ipsec`), `win.ldaps` (`ldaps`), `win.nginx` (`nginx`), `win.apache` (`apache`) | unsupported: `winrm_listener_format`, `ipsec_policy_format`, `implicit_certificate_selection`, `no_fixed_location` (nginx and Apache) |
| Linux | `linux.openssl` (`openssl`), `linux.gnutls` (`gnutls`), `linux.java` (`java`) | `openssl.cnf` (and the files it includes; an include of a directory is read as one file, so a drop-in inside it is not read, #9591), `/etc/gnutls/config`, each JDK's `java.security` |
| Linux | `linux.crypto_policies` (`crypto-policies`), `linux.crypto_policies_ssh` (`openssh`), `linux.crypto_policies_ipsec` (`libreswan`) | the system policy name and the OpenSSL, GnuTLS, NSS and Java back-ends (TLS); the OpenSSH client and server back-ends (SSH); the libreswan back-end (IPsec). Three sources, so each has one family; where crypto-policies is not installed each is `not_attempted` with `no_system_policy_file`, which is not a gap |
| Linux | `linux.nginx` (`nginx`), `linux.apache` (`apache`), `linux.sshd` (`sshd`), `linux.ssh` (`ssh`), `linux.strongswan` (`strongswan`), `linux.ipsec_conf` (`ipsec.conf`), `linux.openvpn` (`openvpn`), `linux.networkmanager` (`networkmanager`), `linux.wpa_supplicant` (`wpa_supplicant`) | the fixed configuration paths of each, with includes followed to a depth of four |
| macOS | `mac.openssl`, `mac.nginx`, `mac.apache`, `mac.java`, `mac.sshd`, `mac.ssh`, `mac.strongswan`, `mac.openvpn` | the same software at its macOS and Homebrew paths; a path under `/etc`, `/var` or `/tmp` is read at its `/private` form because no link is followed; on stock macOS `/etc/ssh/crypto.conf` is a link that both default ssh configurations include, so `mac.sshd` and `mac.ssh` end `inaccessible` with `link_not_followed` and no rows (measured on one macOS 27 host, #9495) |
| macOS | `mac.profiles` (`profiles`), `mac.managed_prefs` (`managed_prefs`) | unsupported: `profiles_not_readable` (a `profiles show` process is not run) and `binary_plist_unsupported` (nothing reads a binary property list) |

### Protocols coverage and limits

- **What `coverage=complete` means.** The last slice says `complete` only when the whole plan was read and no source ended with a gap. A source that is `unsupported`, and one that is `not_attempted` with `no_system_policy_file` (no system policy file to read), is not a gap; a binding unresolved by a fixed rule of the report (the token `link_not_followed`, `refused_path`, `over_object_bound`) or by a fact about the host (`not_found`, `not_a_certificate`, `multiple_certificates`) is not a gap either, because on a host whose certificates sit behind links every binding would otherwise keep the answer partial for ever. Only a read that was tried and could not find out (`unreadable`) ends its source `partial` with `binding_unresolved`. This differs from `discover`, whose trailer counts every source that is not complete. The exemption is for bindings: a link met while reading a SOURCE (a link entry in a listing, a link as a configuration file or on its path) ends that source with a gap (`inaccessible`, or `partial` for a link entry in a listing) on purpose, so on a Debian or Ubuntu host with nginx or Apache installed (`sites-enabled`), a Red Hat host (the crypto-policies back-ends), a host with a packaged JDK and a stock Mac (both default ssh configurations include the link `/etc/ssh/crypto.conf`; measured on one macOS 27 host) the trailer reads `coverage=partial` on every call, and following the cursor to the end never reaches `complete`, until a safe link-target read exists (#9495). That is expected, not a fault. Stock Ubuntu's own `openssl.cnf` is a further case that is not a link: it names two include directories a stock host lacks, `/var/lib/crypto-config/profiles/current/openssl.conf.d` and `/etc/ssl/openssl.conf.d`, and an include of an absent path ends `linux.openssl` `partial` with `named_file_absent` (measured on one Ubuntu 26.04 host). An OpenSSL include of a directory is read as a single file, so the drop-in files inside a directory that does exist are not read; both stand until #9591 is fixed, and the answer of such a host is `coverage=partial` for that reason too. Every source still has its coverage row, so what was not read is always visible.
- **Links.** A link is named and never followed (ADR-3008): a link entry in a listing, a link as a file or a link on a path is `link_not_followed`, and a binding behind a link says `resolve=link_not_followed`. A Debian or Ubuntu host with nginx or Apache installed keeps its virtual hosts in `sites-enabled` as links, Red Hat keeps the crypto-policies back-ends as links, a packaged JDK keeps its `conf` directory behind one, certbot keeps its certificates at `live` paths that are links, and on stock macOS `/etc/ssh/crypto.conf` is a link that the `100-macos.conf` drop-in of both default ssh configurations includes, so `mac.sshd` and `mac.ssh` end `inaccessible` with `link_not_followed` and no rows (measured on one macOS 27 host); on those hosts the matching sources give few or no rows, the answer stays `partial`, and the report says why. On Windows a file or directory the reader refuses for any cause other than a missing file, a non-fixed volume or a leaf reparse point (an access denial, a junction on the path, a name Win32 cannot spell) reads `unreadable`, never `permission_denied` or `link_not_followed`. The remedy is a safe link-target read in the agent-core reader, a change of its own tracked in #9495.
- **Includes at a drive root on Windows.** An `Include` in `sshd_config` or `ssh_config` (`win.sshd` and `win.ssh`, the only sources that take Windows include paths) whose directory is a drive root, shown as `Include C:\*.conf`, is followed on a fixed local drive. The root is listed through its own handle, checked to be a directory and not a reparse point; a listing is cut at 256 names (the source is then `partial` with `include_entries`). The matching files are read in byte order of their names, each under the bounds of any included file, up to the source's bound of 64 files: the configuration file, each include listing and each included file count toward that bound, and a file past it is not read and the source is `partial` with `include_files`. An include at the root of a drive that is not a fixed local disk, or whose type cannot be told, ends the source `inaccessible` with `unreadable`.
- **Reason table.** Every reason a coverage row can carry:

| Reason | State it ends a source in | Meaning |
|---|---|---|
| `absent` | complete | none of the files of a file source is on the host; the source is complete and says so |
| `unreadable` | inaccessible | the file, directory or registry key could not be read (an I/O error) |
| `refused_mount` | inaccessible or partial | the path is on a network, FUSE or pseudo mount the reader never opens |
| `mount_table_unreadable` | inaccessible | the host's mount table could not be read in full, so nothing was read or listed |
| `link_not_followed` | inaccessible or partial | an entry, directory or file is a link, and no link is ever followed |
| `not_regular` | partial | a matching entry is a device, socket or other special file and is not entered |
| `config_over_parse_bound` | partial | a file is over 8 MiB, a parse bound was reached, or four over-size files were already read |
| `value_over_bound` | partial | a setting value or reference over 16 KiB (or another field over 4 KiB) is written as a dash with its length |
| `include_depth` | partial | includes nest deeper than four levels |
| `include_files` | partial | a source reached its bound of 64 files |
| `include_entries` | partial | a directory listing was cut at 256 names |
| `include_unsupported` | partial | an include or wildcard form the report does not follow |
| `include_path_refused` | partial | a path a configuration names is never opened: a `..` component, a secret-store spelling or a data stream |
| `unsupported_layout` | partial | a layout the parser does not read (for example an openssl section named before the line that names it) |
| `named_file_absent` | partial | a file a configuration names, or a listing returned, is not there |
| `unsupported_encoding` | partial | a file is UTF-16 or holds a NUL byte, so no line parser reads it |
| `registry_child_cap` | partial | a registry key has more than 256 children and the listing was cut |
| `malformed_config` | partial | a line or block of the configuration could not be parsed and was dropped |
| `malformed_xml` | partial | an XML file did not parse |
| `block_ref_cap` | partial | a block named more references than the report keeps |
| `path_unresolved` | not_attempted | an environment path (`%windir%`, `%ProgramData%`, `%ProgramFiles%`) could not be resolved |
| `binary_plist_unsupported` | unsupported | property lists written by an MDM are binary, and nothing here reads one |
| `no_fixed_location` | unsupported | the software has no fixed configuration location on this OS |
| `implicit_certificate_selection` | unsupported | the service picks its certificate itself, so no configuration names one |
| `no_system_policy_file` | not_attempted | the host has no system crypto-policies to read; not a gap |
| `ipsec_policy_format` | unsupported | Windows connection-security rules are not read |
| `profiles_not_readable` | unsupported | macOS configuration profiles are not read |
| `winrm_listener_format` | unsupported | WinRM listeners are not read |
| `permission_denied` | inaccessible | the operating system refused the read to the agent |
| `changed` | inaccessible | the file changed while it was read, so none of it was used |
| `source_row_cap` | partial | a source offered 20000 rows and no more were taken |
| `binding_unresolved` | partial | the agent tried to read a certificate a binding names and could not find out |
| `source_changed` | partial | a source read again for a later slice differs from the rows already delivered (or ended before them) |
| `source_work_budget` | partial | a source could not reach its cursor row within one slice's 30 seconds and was closed |
| `slice_continues` | partial | the source has more rows, in the next slice (not a gap) |
| `source_failed` | partial | reading the source raised an error; the other sources are unaffected |
| `no_source_here` | (trailer) | the request named an implementation this OS has no source for: an `ok` answer with no coverage row, whose trailer reads `coverage=complete` because no source of it exists here, not because one was read |
| `deadline_exceeded` | inaccessible | a bounded agent-core call did not answer in time |
| `call_in_progress` | inaccessible | a bounded agent-core call was already running |
| `abandoned_call_pending` | inaccessible | an earlier bounded call that was given up on has not returned yet |

- **Resolve tokens.** What the resolver found for a binding, and whether it ends its source partial:

| Token | Makes its source partial | Meaning |
|---|---|---|
| `unsupported_ref` | no | a reference of a kind the report never reads: a URI form (pkcs11 and the like, cut to its scheme), an sshd key or certificate path (`HostKey`, `HostCertificate`, `TrustedUserCAKeys`), a libreswan NSS nickname, a hash that is not a SHA-1, or a reference over 16 KiB (shown as `-` with its length in `scope`) |
| `not_attempted` | no | nothing resolved it: a binding with no reference, or an OS with no way to look one up |
| `resolved` | no | the certificate was read and `cert_id` is its identity |
| `not_found` | no | the file or certificate is not there (a thumbprint the store does not hold, or no such store) |
| `unreadable` | yes | the agent tried and could not find out: permission denied, a changed file, an I/O error, an unreadable mount table, or a store error or timeout |
| `not_a_certificate` | no | the file holds no certificate block, or any block that does not decode or that no reader reads as a certificate (`cert_id` is `-`, whichever the other blocks are) |
| `multiple_certificates` | no | a trust-anchor reference names a file that holds several certificates, which is not one identity (`cert_id` is `-`) |
| `link_not_followed` | no | the path is a link; no link is followed |
| `refused_path` | no | the path is never opened: a `..` component, a secret-store spelling, a data stream, a refused mount or a spelling the reader refuses |
| `over_object_bound` | no | the certificate file, or the certificate in the store, is over 4 MiB |

- **Bounds.** A slice stops starting new work after 30 seconds (a source that cannot reach its cursor row inside one slice is closed with `source_work_budget`, never repeated; a read, find or listing already in flight is never interrupted) and writes at most 8 MiB of rows; a source offers at most 20000 rows; a setting value over 16 KiB is a dash with its length; a certificate file over 4 MiB is `over_object_bound`; a source reads at most four configuration files over 8 MiB and at most 64 files; a slice keeps the facts of at most 256 certificate references, and a reference named again reads once. A certificate file can hold a private key block: it is read into a buffer that is zeroed on every exit (its whole capacity), and only a certificate's identity reaches a row; the reader's own chunk copies and the copies a growing read leaves behind are freed, not wiped (#9493).
- **Reader residuals.** Content is read in chunks by the same bounded reader as `discover`, with its residuals. A call in flight is never interrupted, so a read can run one chunk call past the slice deadline, a registry read or store find runs to its own deadline, and a directory listing has no deadline of its own (a dead mount nothing names can hold it; ADR-3008 D7). A file rewritten between chunks is caught only by the reader's timestamp and file-id stamp, so a same-size rewrite inside one timestamp tick, or on a volume with no change time, can show a mix of the old and the new settings in one source (#9364). A cloud placeholder swapped in during a read and an unmeasured recall are tracked in #9317, and the refused-mount list is a test of spelling.
- **Paging reads again.** The report is read one source at a time, and a slice resumes inside a source by reading it again from its start to the row the cursor names, comparing a digest of the rows already delivered (taken before certificates are resolved, so a certificate that appeared or vanished does not read as a changed source). A source whose rows differ from those already delivered, or that ends before its cursor row, is closed `partial` with `source_changed` rather than read as complete; a source whose cursor row was not reached before the clock ran out is closed `partial` with `source_work_budget`. The cursor is `cp1.<sealed body>.<mac>`, sealed under the key `discover` draws once per process; a token the agent did not issue, one from before an agent restart, one from `discover` and one carried to a changed request are `bad_cursor` before anything is read, and the server never retains the `cursor` parameter. A slice is not a snapshot.
- **On by default.** Dispatched under `Security:Read` with no approval; the kill switch is the `certificates` / `protocols` enablement row (`PUT /api/v1/plugin-config/certificates/kill-switch?action=protocols {"enabled":false}`, `PluginConfig:Write`), and the server seeds none.
- **Proof status.** Every source's parser was written from its tool's documentation and is tested against constructed fixtures, not captures. The Windows `win.winrm` and `win.ipsec` and macOS `mac.profiles` and `mac.managed_prefs` sources ship unsupported because no capture proves their format, and the PR that adds a source carries its capture. The per-source real-host proof of the rest is in the pull request.

### Scan locations and formats

| OS | Roots walked (path, levels below it) | Not read, and its coverage reason |
|---|---|---|
| Linux | `/etc` 4, `/etc/pki/ca-trust/extracted/java` 1, `/opt` 4, `/srv` 4, `/usr/local/etc` 3, `/usr/lib/jvm` 4, `/usr/java` 4; and for each local user (uid 0 and every uid from 1000, at most 64 users, the home read from `/etc/passwd` by a size-capped no-follow read that has no deadline of its own: ADR-3008 D7) `~/.pki/nssdb` 1, `~/.mozilla/firefox` 2, `~/snap/firefox/common/.mozilla/firefox` 2, `~/.thunderbird` 2, `~/.ssh` 1 and `~/.gnupg` 1 (each read by file name only: `authorized_keys`, `authorized_keys2`, `known_hosts` and `*.pub` in `~/.ssh`; `pubring.gpg`, `trustedkeys.gpg`, `pubring.kbx` and `trustedkeys.kbx` in `~/.gnupg`; a file there is parsed only when root or the account the home belongs to owns it and it has one hard link, else its root is `partial` with `owner_or_link_refused`) | More than 64 local users: the rest are `partial` with `walk_budget` on the source `scan:users`; an unreadable `/etc/passwd` is `inaccessible` with `read_failed`. A root that is not there is `complete` with `absent` |
| macOS | `/private/etc` 4, `/opt` 4, `/usr/local/etc` 3, `/Library/Java/JavaVirtualMachines` 6, `/Library/Application Support` 3 | The per-user profile directories: one row, `scan:user_profiles`, `not_attempted` with `user_dir_unmeasured` (nothing measured them: ADR-3010 D10a) |
| Windows | `ProgramData` 4; under `Program Files` and `Program Files (x86)`: `Java`, `Eclipse Adoptium`, `Amazon Corretto`, `Zulu`, `OpenJDK`, `Apache Software Foundation` and `PostgreSQL` (3), each 4 except `PostgreSQL`, and `OpenVPN\config` 2; on the system drive `nginx\conf` 2, `Apache24\conf` 3 and `xampp\apache\conf` 3. Each folder comes from the known-folder API, never an environment variable | The per-user profile directories, as on macOS: `scan:user_profiles`, `not_attempted` with `user_dir_unmeasured`. A known folder that did not resolve is one `scan:known_folders` row, `inaccessible` with `read_failed`. Only fixed local volumes are walked |

Every root is an absolute path with no `.` or `..` component (a root spelled that way opens nothing), links are never followed, a directory the OS reports as a network mount is not opened, and a source id is `scan:<root>`, source kind `file`. A directory with more than 50,000 names is skipped whole and its root is `partial` with `walk_budget`: paged listing stays off (#9314). `/etc` at depth 4 reaches `/etc/pki/ca-trust/extracted/java` too, so a certificate in both is reported at both paths.

**Which files are opened.** A file is a candidate by its name alone. Tier 1 is read in full: the extensions `.pem`, `.crt`, `.cer`, `.der`, `.p7b`, `.p7c`, `.spc`, `.p12`, `.pfx`, `.jks`, `.jceks`, `.keystore`, `.truststore`, `.bks` and `.ks`, and the names `cacerts`, `jssecacerts`, `cert9.db`, `authorized_keys`, `authorized_keys2`, `administrators_authorized_keys`, `known_hosts` and `ssh_known_hosts` (the last five are read by the line grammar of that name). Tier 2 is a file with no extension or one of `.conf`, `.cnf`, `.cfg`, `.config`, `.ini`, `.yaml`, `.yml`, `.json`, `.xml`, `.properties`, `.ovpn`, `.txt`, `.pub`, `.gpg`, `.pgp`, `.asc` and `.kbx`: its first 64 KiB are read to look for a hit, and only on a hit is the file read in full from offset 0 (the sniff bytes are wiped and never reach a parser). A hit is a certificate, PKCS#7 or OpenPGP public key PEM block at the start of a line, an SSH public key line at the start of a line (a key type, spaces or tabs, then `AAAA`; for a type name this build does not know, the token must also start as the blob of that name does, which is compared as text with nothing decoded), a binary OpenPGP public keyring header, a GnuPG keybox header, a DER sequence or a keystore magic (the DER length byte is 0x80, or 0x81 to 0x84, and the SQLite and JKS or JCEKS headers are the magics). A private key block, a certificate request and a marker inside a line of configuration are no hit, so a file whose only PEM is a key is read for those 64 KiB and no further. `cert8.db`, `.bcfks`, `.uber` and `.kdb` are reported without a read. A file with the extension `.key` (a dotfile named `.key` has no extension and is sniffed like any other tier 2 name) `secring.gpg` and every unlisted name is never opened, and an entry the listing does not type as a regular file is never handed to the reader (the content reader refuses a non-regular file after a non-blocking open, so the README does not say such an entry is never opened). In a directory named `.ssh` or `.gnupg` (compared in ASCII lower case, at any depth below the root) or below one, a root that reads files by this rule applies no part of it: such a directory is read by the key file names below, whichever root meets it, and every other file there, a certificate file (`*.crt`, `*.pem`) and an extensionless file included, is not opened.

**Formats.** PEM certificate blocks and PEM `PKCS7` blocks (the `container.format` is `pem` or `pkcs7`), DER certificates (`der`), PKCS#7 (`pkcs7`), PKCS#12 (`pkcs12`), JKS (`jks`), JCEKS (`jceks`), BKS version 1 and 2 (`bks`) NSS `cert9.db` (`cert9`), SSH public keys and certificates (`ssh_authorized_keys`, `ssh_known_hosts`, `ssh_public_key`), OpenPGP public keyrings, binary or armored (`openpgp`), and GnuPG keyboxes, whose OpenPGP blobs are read (`gnupg_keybox`). A key comment, an option value and a known_hosts host name are never reported, and a secret key packet in a public key block or a binary keyring means no object from that file. The five SSH names (`authorized_keys`, `authorized_keys2`, `administrators_authorized_keys`, `known_hosts` and `ssh_known_hosts`) and every file of a key directory are read by the grammar or format of their name; every other file is read by its magic, except BKS, which has no magic and is read only under a keystore name. **Reported `unsupported` with `format_unsupported` and never parsed:** NSS `cert8.db` (Berkeley DB), BCFKS, IBM KDB, BouncyCastle UBER and the Windows serialized store (`.sst`: no reader exists until a Windows-written file can be captured). An unknown magic is `format_unsupported`, never a clean answer. In a PKCS#12 a safe whose cipher needs the legacy provider (RC2, RC4, RC5, DES) is `partial` with `legacy_cipher_unavailable` on every OS: the reader works in a private OpenSSL context with the default provider only and loads no provider, so the same bytes give the same answer on all three.

**SSH and OpenPGP public keys.** `authorized_keys`, `authorized_keys2`, `administrators_authorized_keys`, `known_hosts` and `ssh_known_hosts` are read by the line grammar of their name; a `*.pub` file, an extensionless or `.txt` file whose first 64 KiB hold an SSH public key line at the start of a line, and a `.gpg`, `.pgp`, `.asc` or `.kbx` file whose first 64 KiB hold an OpenPGP public key block, a binary public keyring header or a GnuPG keybox header are read as bare key lines or as a keyring. The sniff reads those 64 KiB and parses nothing. An object's bytes are the decoded key blob of an SSH line, or one certificate's public packets of an OpenPGP key; the line itself never reaches a row: a key comment, an option value (`command=`, `from=`, `environment=`) and a known_hosts host name are never reported, `authorized_keys` options are reported as names only (`ssh.line.option`), and a known_hosts line gives whether its host field is hashed and how many host patterns it names (`ssh.known_hosts.hashed`, `ssh.known_hosts.host_count`), never a name, salt or hash. A certificate's critical option and extension values are inside its own bytes; the typed fields carry the names. A line or packet that this decoder refuses is never an object and makes its file `partial`: `unreadable_file` when it is malformed, `format_unsupported` when it is a key type, key version (only version 4 is read) or algorithm this build does not read. A tag 5 or 7 packet in any stream of an OpenPGP file, and a GnuPG keybox blob flagged secret, means no object from that file (`partial` with `format_unsupported`); an OpenPGP or keybox object is delivered only from a read that covered the file to its end, so a file over the 16 MiB window gives `walk_budget` and no such object. An armor block with another label is never decoded and what it holds is not examined. A GnuPG keybox is read for its keyblocks only: its OpenPGP blobs are decoded as a keyring is, its X.509 blobs are `format_unsupported` and never decoded, and GnuPG's own index, ownertrust, validity, timestamps and checksum are never read. `secring.gpg` is never opened.

**The key directories.** A directory named `.ssh` or `.gnupg` is read by file name only, wherever a root meets it: by the dedicated roots of a Linux user's `~/.ssh` and `~/.gnupg`, as listed in the roots table above, and by every other root of every OS that has such a directory at any depth below it. In `.ssh` only `authorized_keys`, `authorized_keys2`, `known_hosts` and `*.pub` are opened, and in `.gnupg` only `pubring.gpg`, `trustedkeys.gpg`, `pubring.kbx` and `trustedkeys.kbx` (names are compared in lower case), so a private key file (`id_*` with no `.pub`, `private-keys-v1.d`, `secring.gpg`) is not opened there by name (a private key saved under an admitted name such as `x.pub` or `authorized_keys` is read whole and run through the line grammar, which emits nothing from it), and any other file, a certificate file (`*.crt`, `*.pem`) and an extensionless file included, is not opened and not reported. A file there is parsed only when the stamp of the read that delivered its bytes says root or the expected owner, and one hard link: the expected owner is the account the home belongs to in a user's own root, and the owner of the file's containing directory in a directory that another root meets. A file that fails the check is `partial` with `owner_or_link_refused`. A directory whose owner is not known (its listing failed, or the leg reports none, as on Windows) refuses its files with the same gap before any read. Where the check applies it gates parsing, not the read: the bytes of that read are held in a buffer that is wiped and never parsed, and nothing of the file reaches a row. **No machine root has an owner rule, on any OS:** on Windows the leg reports no directory owner for `<ProgramData>/ssh`, so a standard user who can create that directory where OpenSSH Server is not installed can plant `*.pub` and `ssh_known_hosts` files that `discover` parses as SYSTEM and reports as `machine`; the same holds for the general candidate rule of `scan` (`administrators_authorized_keys`, `*.pub` and `ssh_known_hosts` outside a `.ssh` directory). The impact is inventory poisoning only, and an owner-SID rule is a separate Windows change not made here. Two accounts that share a home keep the first `/etc/passwd` line's account as the owner, so a file the second account owns in that home is refused. A home that sits under `/etc`, `/opt` or `/srv` is read once, by its own dedicated roots (the roots above it leave them the directories they read, on a component boundary), and a file there that neither root nor the account owns gives `owner_or_link_refused` and no row from any source. A public key with a file of the same name without `.pub` beside it (`id_ed25519.pub` and `id_ed25519`, `id_x-cert.pub` and `id_x`) answers `key.association` `present` from the directory listing alone; the private key file is not opened, statted or read, and an answer that could not be had stays `unknown`.

**Keystores: passwords, keys and rows.** No password parameter exists and no secret is fetched. A keystore is tried with no password, the empty password and `changeit`, each against the integrity value or MAC only (and, in a PKCS#12 without a MAC, against the first encrypted safe), and the one that verifies decrypts the safes. Each certificate says how its keystore was opened in `ks.opened_with` (`no_password`, `empty_password`, `default_password` or `not_verified`) and never carries the password's text: no row, cursor or log line holds it. A keystore no candidate opens is `partial` with `keystore_locked`, and its plain safes are still read. An operator-supplied password is a later change on the secret plane. **No private key is parsed or returned:** a PKCS#12 key bag and a JKS, JCEKS or BKS key entry is skipped by its length without being parsed, and a certificate answers `key.association` (`present` for the leaf of a key entry or a certificate whose `localKeyID` matches a key bag, `none` when every safe was read and none holds one, `unknown` for cert9, whose keys live in a database that is not read). Other properties: `java.entry_type`, `p12.friendly_name`, `p12.local_key_id`, `nss.trust` and the container's own name for the certificate in the `alias` column (a JKS, JCEKS or BKS alias and a cert9 nickname; a PKCS#12 sets none, its name is `p12.friendly_name`).

### Scan coverage, integrity and limits

- **New coverage reasons.** `keystore_locked`, `format_unsupported`, `kdf_over_bound`, `user_dir_unmeasured`, `legacy_cipher_unavailable` and `owner_or_link_refused` (a file of a directory named `.ssh` or `.gnupg` that neither root nor the expected owner owns, or that has more than one hard link, or whose directory's owner is not known: the check gates the parse and not the read, so the bytes of a read are held in a buffer that is wiped unparsed, and a file of a directory whose owner is unknown is not read), with `deadline_exceeded` for a stop during key derivation, `walk_budget` for more than 4096 certificates in one file and `store_changed_during_read` for a file whose content differed between two reads. A read that fails is a gap, never `absent`, and a file's gap is on its root's coverage row: the file is not named. A root's coverage row keeps only its first gap (first gap wins); every gap is still counted. A walk that stops on the depth cut reads `partial|walk_budget`, so on a shipped binary the `/opt` row (Linux and macOS) and the `ProgramData` row (Windows) always read `partial|walk_budget` and hide `keystore_locked`, `kdf_over_bound` and `unreadable_file` for the files below them.
- **What each reason means for a scan.** `keystore_locked`: a PKCS#12 safe that no candidate password opened (its plain safes are still read); it is PKCS#12 only, because a JKS, JCEKS or BKS that no candidate verifies answers `ks.opened_with` `not_verified` with no gap (its certificates need no password). `legacy_cipher_unavailable`: a PKCS#12 safe that needs the legacy provider. `format_unsupported`: a name or magic with no reader (cert8, BCFKS, IBM KDB, BouncyCastle UBER, SST, an unknown magic), an SSH key of a type this decoder does not know (`ssh-dss` among them), an OpenPGP key or signature of a version other than 4 or an algorithm this build does not read, an X.509 blob of a keybox, a secret key packet or secret keybox blob, a cert9 whose header says WAL mode, a certificate of a type other than X.509, a nested safe or a safe of another type in a PKCS#12, and a PBES2 or PBMAC1 key function whose cost cannot be read. `kdf_over_bound`: a derivation the budget refused. `walk_budget`: more than 4096 certificates or entries in one file, a file over the 16 MiB window, a cert9 whose copies would pass the database's own size, a directory over its cap, and more than 64 local users or a local user whose home path cannot be used. `unreadable_file`: a structure that does not parse, a truncated keystore, a line or packet of an SSH or OpenPGP file that is malformed, and a file whose read or parse threw (that file's gap: the walk goes on). `owner_or_link_refused`: a file of a directory named `.ssh` or `.gnupg` that neither root nor the expected owner owns, that has more than one hard link, or whose directory's owner is not known; it was not parsed. `read_failed`: a mount table, `/etc/passwd` or known folder that could not be read at all. `deadline_exceeded`: the action's deadline cut a sniff, a read or a key derivation. `store_changed_during_read`: a file whose second read differed from its first. `unreadable_directory`, `permission_denied` and `network_mount`: as for `discover`. A link is never followed and is not reported; a root that is itself a link is `not_attempted` with `root_is_link`.
- **The trailer on macOS and Windows.** `coverage=complete` is unreachable there: the `scan:user_profiles` row is `not_attempted`, so the trailer of every macOS and Windows `scan` is `coverage=partial`. Read the coverage rows, not the trailer, for what was left out. On Linux the trailer is `complete` only when every root, file and local user was read.
- **Bounds.** A file is read in a window of at most 16 MiB; at most 4096 certificates are taken from one container file; an object over 4 MiB is reported skipped as for `discover`. Key derivation is bounded for each file, not only for each call: one derivation at most 1,000,000 iterations, all of a file's derivations 3,000,000 iteration units, and 16 encrypted safes, with the iteration count read from the structure before anything is derived and the action's stop predicate asked before every derivation. A file that would exceed a bound is `partial` with `kdf_over_bound` (or `deadline_exceeded`) and the certificates already read from it are reported; a scheme whose cost cannot be read (scrypt, an unknown PBES2 key function) or that cannot be judged (a PBES2 encryption scheme outside the known list) is `partial` with `format_unsupported` and is never run, unless its cipher is a legacy one, which is named `legacy_cipher_unavailable` whatever the key function is. One derivation cannot be interrupted, so the action's deadline can be overshot by one derivation; the per-call limit was not measured on a slow host in this change.
- **What is wiped, and what is not.** The buffer a read returns (the sniff, the read and the second read), each decrypted safe and each derived key are wiped on every exit after the read returns, a throw included. Freed and not wiped: the chunk copies the shared file reader makes while it reads, whatever it had assembled when a read failed or a chunk call threw, OpenSSL's own copy of a decoded PKCS#12 and the base64 decode temporary of one de-armored OpenPGP line. Freed memory of the agent process can therefore still hold bytes of a file the scan read, a key-bearing one included, until the allocator reuses it; wiping the shared reader is a change of its own.
- **Integrity (#9364).** Every chunk call opens the file again by path, so only bytes that came from one chunk call rest on one handle. Bytes assembled from more than one chunk call (a file over 1 MiB) are read a second time and compared byte for byte; a mismatch is `partial` with `store_changed_during_read` and nothing from that file is reported (a first read cut by the deadline, and a second read that fails or is cut by it, is reported as that, never as a change, and nothing from that file is parsed). The control is keyed on how the bytes were assembled, never on size, and it cannot see a rewrite that lands identically twice.
- **Paging.** The cursor is `cd1.<sealed body>.<mac>`, the same as `discover`'s, and is valid only for the plan it was issued for: a cursor of `discover` is refused by `scan` and the reverse, and a changed list of local users (Linux) is a changed plan and answers `bad_cursor` (#9406). The server never retains the `cursor` parameter, and an approval for `scan` stores none.
- **What is stored and who can run it.** Every `scan` row is readable only with a global `Forensics:Read`, like every certificates row. `scan` is classed `ReadOnly` at `Security:Read` with risk `Medium` and is gated `AdminOrApproval`, so a non-administrator needs an approval for each dispatch (an approval is not carried to a resumed slice), and a policy check on it reads `blocked` with reason `gated`. It declares no continuation parameter.
- **On by default, and how to turn it off.** The server seeds no kill switch for `scan`; an operator turns it off with `PUT /api/v1/plugin-config/certificates/kill-switch?action=scan {"enabled":false}` (`PluginConfig:Write`), or `?action=scan&os=windows` for one OS. Use the action-level row: an action-level ON row overrides a plugin-level OFF.
- **What it does not prove.** An empty `scan` answer proves nothing about files outside the roots above, files whose names are not candidates, tier 2 files whose marker lies beyond the first 64 KiB or does not start a line (PEM indented or quoted inside a configuration file is not extracted), tier 2 text in UTF-16 (the Windows PowerShell default: the sniff looks for ASCII bytes), a first-line PEM block behind a UTF-8 byte-order mark (a marker is matched only at the start of the file or after a line break, in the sniff and in the parser alike), per-user profiles on Windows and macOS, or keystores of an unsupported format. Per-root file counts and times measured on the lab hosts are in the pull request, not here.

### Diagrams

Linux `delete` binds to one directory handle for the whole operation, so a swapped directory cannot redirect it:

```mermaid
sequenceDiagram
  participant S as Server
  participant A as Agent certificates plugin
  participant D as Directory etc ssl certs
  S->>A: delete thumbprint
  A->>A: validate 40 hex characters
  A->>D: open directory without following links, hold the handle
  A->>D: list entries named pem or crt through the held handle
  A->>D: read and parse each entry, first certificate only
  A->>A: thumbprint matches?
  A->>D: re-read entry identity: inode, link text, target inode
  A->>D: unlinkat on the held handle
  A-->>S: status deleted, or error and nothing removed
```

If the entry's identity changed since the match, or cannot be re-derived, nothing is removed and the result is `CONSTRAINED` with `posix:delete-recheck`. If any entry could not be read, the scan cannot prove the certificate is absent, so it reports an error rather than `not_found`. Identity is inode and link text, not content, so an in-place rewrite of the same file between match and unlink is not detected.

macOS `delete` proves its own result:

```mermaid
sequenceDiagram
  participant S as Server
  participant A as Agent certificates plugin
  participant K as System keychain
  S->>A: delete thumbprint, store
  A->>A: validate thumbprint, refuse root, login, all
  A->>K: read keychain, is the certificate present?
  alt "provably absent"
    K-->>A: absent
    A-->>S: status not_found
  else "present, or the read was not definitive"
    A->>K: security delete-certificate
    A->>K: read keychain again
    K-->>A: still present or unreadable
    A-->>S: error, or status deleted when gone
  end
```

The first absent answer short-circuits to `not_found` only when the read was definitive. Exit code zero from `security` is never trusted on its own: if the keychain cannot be re-read, or still holds the certificate, the result is an `error` and the exit code is non-zero.

Windows store fallback differs between reads and `delete`:

```mermaid
stateDiagram-v2
  [*] --> OpenLocalMachine
  OpenLocalMachine --> Enumerate: opened
  OpenLocalMachine --> OpenCurrentUser: read action and open failed
  OpenLocalMachine --> DeleteRefused: delete and open failed
  OpenCurrentUser --> Enumerate: opened, disclosed as store-fallback
  OpenCurrentUser --> NotAvailable: open failed
  Enumerate --> Done: end of store
  Enumerate --> NotAvailable: ended abnormally
  DeleteRefused --> [*]
  NotAvailable --> [*]
  Done --> [*]
```

A CurrentUser fallback row is announced by a `not_available` line before that store's rows and marks the result `CONSTRAINED` with `cryptoapi:store-fallback`. `delete` has no CurrentUser path: an unopenable store is `error|<store> store could not be opened; nothing removed`.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `delete` | ✅ supported · rung 1 · CryptoAPI (CertDeleteCertificateFromStore) | 🟡 constrained · rung 2 · security delete-certificate via subprocess runner | ✅ supported · rung 1 · libcrypto X509 match + held-dirfd openat/fstatat/unlinkat with pre-unlink identity recheck |
| `details` | ✅ supported · rung 1 · CryptoAPI (CertEnumCertificatesInStore) | ✅ supported · rung 2 · SecItem (System/root, in-process) + security find-certificate argv via subprocess runner (login) | ✅ supported · rung 1 · libcrypto X509 (in-process PEM parse) |
| `discover` | 🟡 constrained · rung 1 · CryptoAPI (CertEnumSystemStore, CertEnumCertificatesInStore, bounded) + bounded content read of the machine's SSH directory under ProgramData with the in-tree SSH decoder | 🟡 constrained · rung 2 · SecItem keychain pages + trust settings (in-process, bounded) + security find-certificate argv via subprocess runner (login) + bounded content read of the machine's SSH directory with the in-tree SSH decoder | ✅ supported · rung 1 · bounded content read + ordered walker over the fixed trust roots, the machine's SSH directory and the system OpenPGP keyrings, libcrypto + the in-tree DER walk and the in-tree SSH and OpenPGP decoders |
| `list` | ✅ supported · rung 1 · CryptoAPI (CertEnumCertificatesInStore) | ✅ supported · rung 2 · SecItem (System/root, in-process) + security find-certificate argv via subprocess runner (login) | ✅ supported · rung 1 · libcrypto X509 (in-process PEM parse) |
| `protocols` | 🟡 constrained · rung 1 · bounded registry reads (SCHANNEL, HTTP.sys, RDP, SQL Server in both registry views), the bounded content read over IIS, WLAN and dot3 profiles, sshd and ssh, OpenVPN and Java and over the certificate files a binding names, and one bounded find by thumbprint in the LocalMachine system store per binding; no subprocess | 🟡 constrained · rung 1 · bounded content read + no-link walker over the fixed configuration paths of OpenSSL, nginx, Apache, Java, sshd and ssh, strongSwan and OpenVPN; certificates a binding names are read through the same bounded reader; no subprocess | 🟡 constrained · rung 1 · bounded content read + no-link walker over the fixed configuration paths of OpenSSL, crypto-policies, GnuTLS, nginx, Apache, Java, sshd and ssh, strongSwan, ipsec.conf, OpenVPN, NetworkManager and wpa_supplicant; certificates a binding names are read through the same bounded reader; no subprocess |
| `scan` | 🟡 constrained · rung 1 · bounded content read + ordered walker over fixed locations resolved through known folders, libcrypto, the in-tree DER walk, the in-tree SSH and OpenPGP decoders and an in-memory SQLite image | 🟡 constrained · rung 1 · bounded content read + ordered walker over fixed locations, libcrypto, the in-tree DER walk, the in-tree SSH and OpenPGP decoders and an in-memory SQLite image | ✅ supported · rung 1 · bounded content read + ordered walker over fixed locations and the local users' profiles, libcrypto, the in-tree DER walk, the in-tree SSH and OpenPGP decoders and an in-memory SQLite image |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`delete` / macOS** — SystemRootCertificates.keychain is sealed under SIP and rejected outright; only System/MY store deletes are supported
- **`details` / macOS** — System.keychain and SystemRootCertificates.keychain are read natively via SecItemCopyMatching (rung 1); the login keychain still requires the launchctl/sudo session hop, run as a pre-split argv through the bounded subprocess runner
- **`discover` / Windows** — the stores of a profile whose hive is not loaded are not read and are reported not_attempted; no system OpenPGP keyring location is read
- **`discover` / macOS** — other users' login keychains and the user trust domain need a user session and are reported not_attempted; no system OpenPGP keyring location is read
- **`list` / macOS** — System.keychain and SystemRootCertificates.keychain are read natively via SecItemCopyMatching (rung 1); the login keychain still requires the launchctl/sudo session hop, run as a pre-split argv through the bounded subprocess runner
- **`protocols` / Windows** — win.winrm, win.ipsec, win.ldaps, win.nginx and win.apache are unsupported (closed reasons in their coverage rows); a leaf link is named link_not_followed and never read, and a file or directory the reader refuses for another cause (an access denial, a junction on the path) reads unreadable
- **`protocols` / macOS** — mac.profiles and mac.managed_prefs are unsupported (closed reasons in their coverage rows); a link is named link_not_followed and never read
- **`protocols` / Linux** — a distribution default that is a link (nginx and Apache sites-enabled, the crypto-policies back-ends, a JDK conf directory, a certbot certificate path) is named link_not_followed and never read
- **`scan` / Windows** — per-user profile directories are not read (not_attempted, user_dir_unmeasured); files, keystore passwords and unsupported formats as on Linux, and a file in a directory named .ssh or .gnupg under a root is refused with owner_or_link_refused, as no directory owner is known there
- **`scan` / macOS** — per-user profile directories are not read (not_attempted, user_dir_unmeasured); files, keystore passwords and unsupported formats as on Linux, and a directory named .ssh or .gnupg under a root is read by file name under the owner rule of its own directory
- **`scan` / Linux** — reads files named like a certificate, keystore or SSH key file (authorized_keys, known_hosts; 16 MiB each; a name with no such extension, or a .pub, .gpg, .pgp, .asc or .kbx name, is read only when its first 64 KiB hold a certificate, PKCS#7 or OpenPGP public key PEM block or an SSH public key line at the start of a line, a binary OpenPGP public keyring or GnuPG keybox header, a DER sequence or a keystore magic); each user's .ssh and .gnupg are read by file name when root or the user's own account owns the file with one link, and every other root reads a directory with either name by the same file names, under the same rule with the owner of the file's own directory, so a certificate file there is not opened; keystore passwords tried: none, empty and the Java default; NSS cert8, BCFKS, IBM KDB, BouncyCastle UBER and Windows SST are reported unsupported, never parsed
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today) | `list` and `details`: none, since reading the machine stores needs no elevation. `delete`: the plugin requests and enables no privilege of its own; the write to a LocalMachine store succeeds as `SYSTEM`. `docs/agent-privilege-model.md` lists `SeBackupPrivilege` and `SeRestorePrivilege` for this action, but nothing in the plugin code uses or requires either, and a narrower account has not been measured. `discover`: none requested; it enables no privilege and opens no key, and what it reads of each store is what the service account's token is allowed to read. `scan`: none requested; it reads files as the service account, so under each root it reads what that account's token is allowed to read | `SYSTEM` on bare-metal Windows 10.0.26200, 2026-09-07, `list` and `details`; the captured `delete` exercises only its parameter check. `discover`: Windows 11 10.0.26300 under an elevated S4U token, not the LocalSystem service, 2026-12-04 (see Sample output); the store date-stamp property (`occ.added`) is covered by unit tests and has no real-host capture, because no certificate on that host carried it; Windows `discover` has no file source, so no Windows `discover` row carries `file.birth` (a `scan` row does, where the OS reports one) | A store that cannot be opened (even after the CurrentUser fallback) is a `not_available` row with `CONSTRAINED` and `cryptoapi:store-open`; one that ends abnormally is `cryptoapi:store-enum`. `details` never reports `not_found` for a store it could not fully read; it reports one combined scan-incomplete row. `delete` opens LocalMachine only and reports `error` with a non-zero exit, never `not_found`. `discover`: a store that cannot be listed or read is its own `coverage` row (`inaccessible` with `permission_denied` or `open_failed`), and a failed profile listing is `inaccessible` with `read_failed` or `hku_list_incomplete`. `scan`: a root it cannot read is a `coverage` row (`partial` with `permission_denied` or `unreadable_directory`), and a file it cannot read is a gap on its root's row, never named |
| macOS | agent daemon, root (the LaunchDaemon has no `UserName` key; the sample was captured unprivileged, see Measured) | System and root keychains: none, read in process. Login keychain: root, through `launchctl asuser` and `sudo -n -u`; this works only because the daemon runs as root today, and a non-root agent would need the sudoers grant described in `docs/agent-privilege-model.md`. `delete` (System keychain only) runs `/usr/bin/security delete-certificate` as the daemon. `discover` reads the system, system and common domain search-list and `/Library/Keychains` keychains in process and the login keychain through the same hop as `list`; other users' login keychains and the user trust domain are never attempted. `scan`: none; it reads files as the daemon (root today) and never reads another user's profile directory (`scan:user_profiles`, `not_attempted`) | bare-metal macOS 27.2.1, euid 501, 2026-12-04, through the test harness rather than the root LaunchDaemon, so the sample shows the login-keychain read degrading (`discover` reports it as `inaccessible` with `read_failed`) | A keychain that is unreadable, times out, hits the bounded-call ceiling or is capped emits a `not_available` row naming it, with `CONSTRAINED` and provenance `secitem:<keychain>`; an empty answer counts as "zero certificates" only if the keychain's read-permission bit is set. A login-keychain failure (no console user, user changed, spawn failed) is `not_available` with `login-keychain`. `discover` reports each unreadable keychain as its own `coverage` row (`inaccessible` with `not_readable`, `open_failed`, `deadline_exceeded` or another closed reason). `scan`: a root or file it cannot read is a gap on the root's `coverage` row (`partial` with `permission_denied` or `unreadable_directory`) |
| Linux | agent daemon, dedicated unprivileged account, never root by design (`docs/agent-privilege-model.md`) | `list` and `details`: none, a filesystem read and in-process parse. `delete`: write permission on the `/etc/ssl/certs` directory itself, which is normally root-owned; without it the `unlinkat` fails and the result is `status\|delete_failed` with a non-zero exit. `discover`: none, a filesystem read of the trust directories (a root or file the account cannot read is a `coverage` row). `scan`: no grant of its own, a filesystem read as the agent account: the packaged unit's ambient `CAP_DAC_READ_SEARCH` is what lets it read root-only keystores and every local user's profile directories, and without it (a build run from a tree, an account with no such capability) those roots read `partial` with `permission_denied` or `unreadable_directory` | Debian GNU/Linux 13 container, euid 0, 2026-09-06; delete as the unprivileged account is not measured. `discover`: Ubuntu 26.04.1 on WSL2, as root and as uid 65534, 2026-12-04 (see Sample output) | An unreadable or unparseable file is a row marked `(unreadable)` with `CONSTRAINED` and `libcrypto:unreadable-file`. A directory that cannot be opened (including a symlink or non-directory at that path) is `not_available` with `posix:cert-dir`; a listing that fails part-way is `posix:cert-enum`. An identity change between match and unlink is `error` with `posix:delete-recheck`, and nothing is removed. `discover`: a root or file that cannot be read is a `coverage` row (`partial` with `permission_denied`, `unreadable_directory` or `unreadable_file`). `scan`: the same, on the row of the root it is under, and never naming the file |

Binaries and network: Windows runs none, in-process CryptoAPI only, and links OpenSSL for the decoder. Linux runs none, in-process libcrypto only. macOS runs `/usr/bin/openssl` (parses each login-keychain PEM block), `/usr/bin/security` (`find-certificate` for the login keychain, `delete-certificate`), `/bin/launchctl` and `/usr/bin/sudo` (the login-keychain session hop) and `/usr/bin/stat` (console-user lookup), all through the bounded subprocess runner with a pre-split argv and no shell; `discover` adds no binary (its login-keychain read is the same `security find-certificate` hop). No network access on any OS.

`protocols` runs as the agent account and reads only what that account may read: a file or key the system refuses is `permission_denied` in that source's coverage row, never an empty success (on Windows that token is for a registry key or child key; a refused registry value, and a file or directory the reader refuses, read `unreadable`). It needs no privilege of its own. On Windows a binding that names a thumbprint is resolved by one bounded read-only open of the named LocalMachine system store (a name that is not a plain local store name is refused before the open), which returns only the certificate's SHA-256 identity.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `security.certificates.delete` | `thumbprint` | string | yes | - | - | SHA-1 thumbprint (hex string, no colons) of the certificate to delete. Case-insensitive. |
| `security.certificates.delete` | `store` | string | no | MY | - | The certificate store to delete from. On Windows: MY, ROOT, CA, or Trust. Defaults to "MY". On macOS: "MY" (the default) or "System" deletes from /Library/Keychains/System.keychain, matching prior behaviour. "root" is REJECTED (non-zero exit, unsupported) -- SystemRootCertificates.keychain is sealed by System Integrity Protection on modern macOS and cannot actually be modified, so attempting it would report a change that never took effect. "login" and "all" are also not supported for delete and are rejected with an error rather than silently deleting from an unintended store, as is any other unrecognized value. Ignored on Linux. On Windows the named store is opened under the LocalMachine hive only; if it cannot be opened there the action reports error\|<store> store could not be opened; nothing removed (non-zero exit) and never falls back to the CurrentUser hive. |
| `security.certificates.details` | `thumbprint` | string | yes | - | - | SHA-1 thumbprint (hex string, no colons) of the certificate to retrieve. Case-insensitive. |
| `security.certificates.details` | `store` | string | no | all | - | On macOS, restrict the search to one store: "login" (the current console user's login keychain -- returns not_available\|no console session when nobody is logged in at the console, or not_available\|<reason> when the console user could not be determined; in the latter case the search result is PARTIAL and never a definitive status\|not_found, because the login keychain was not opened), "System" (/Library/Keychains/System.keychain), "root" (SystemRootCertificates.keychain), or "all" (System and root, plus login when a console user is present). Ignored on Windows and Linux, which always search every store. Defaults to "all". |
| `security.certificates.discover` | `source_kinds` | string | no | - | maxLength 128 | Optional comma-separated list of the source kinds to read, from machine, user, service, policy, enterprise and trust (a kind the OS has no source for reads nothing and is not an error). Empty reads every source the OS has. A name outside the list is refused with bad_source_kinds. |
| `security.certificates.discover` | `where` | string | no | - | maxLength 4096 | Optional device-side filter: key op value items separated by a semicolon, all of which must hold for a certificate and one of its places. Operators are exists, absent, eq, contains, lt, gt and in; the value is the rest of the item after the operator and one space, %XX escapes a byte, and in takes a comma-separated list. Keys are the field and property keys the rows carry (README key table), ext.<oid>, ext.<oid>.critical, name.subject.<oid> or name.issuer.<oid>, x509.ext.aia.<oid>, x509.ext.sia.<oid> and win.prop.<id>; any other key is refused, so a mistyped key never reads as an empty answer (the OID or id inside a family is checked for form, not for existence). A key that repeats on a certificate matches when any value matches (ssh.principal eq alice returns the SSH certificates valid for alice; openpgp.user_id contains @example.org returns the OpenPGP keys with a matching user id). At most 16 predicates in all, counting the convenience parameters. A refused filter answers invalid with its own token (too_many_predicates, unknown_operator, unknown_key, bad_predicate, bad_escape, bad_value, operator_not_for_type, where_too_long). |
| `security.certificates.discover` | `as_of` | string | no | - | maxLength 20 | The instant the age and expiry parameters are measured from, as seconds since the epoch or as RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ). Required with expires_within_days, age_over_days or a where predicate on x509.age_days or x509.expires_in_days (as_of_required otherwise), because the device is never asked what time it is for a fleet-wide comparison. |
| `security.certificates.discover` | `cursor` | string | no | - | maxLength 12288 | The token of the cursor row of the previous slice of this same discovery; leave empty for the first slice. A cursor is valid only in the agent process that issued it, for this request (source kinds, filters and as_of): a token the agent did not issue, one from before an agent restart and one carried to a changed request are refused with bad_cursor before any certificate is read. |
| `security.certificates.discover` | `issuer` | string | no | - | maxLength 1024 | Keep certificates whose issuer name contains this text (x509.issuer_name contains). |
| `security.certificates.discover` | `subject` | string | no | - | maxLength 1024 | Keep certificates whose subject name contains this text (x509.subject_name contains). |
| `security.certificates.discover` | `san` | string | no | - | maxLength 1024 | Keep certificates with a subject alternative name that contains this text (x509.san contains). |
| `security.certificates.discover` | `sig_alg` | string | no | - | maxLength 1024 | Keep certificates whose signature algorithm name contains this text, for example sha1 (x509.sig_alg.name contains). |
| `security.certificates.discover` | `key_alg` | string | no | - | maxLength 1024 | Keep certificates whose public key algorithm name contains this text, for example rsa or ec (x509.key.alg contains). |
| `security.certificates.discover` | `key_bits_below` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates whose public key is smaller than this many bits (x509.key.bits lt). |
| `security.certificates.discover` | `expires_within_days` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates that expire within this many days of as_of, including those already expired (x509.expires_in_days lt the value plus one). Needs as_of. |
| `security.certificates.discover` | `age_over_days` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates issued more than this many days before as_of (x509.age_days gt). Needs as_of. |
| `security.certificates.discover` | `validity_over_days` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates whose validity period is longer than this many days (x509.validity_days gt). |
| `security.certificates.discover` | `ca` | string | no | - | enum: true, false | Keep certificates whose basic constraints say they are (true) or are not (false) a certificate authority. |
| `security.certificates.discover` | `self_signed` | string | no | - | enum: true, false | Keep certificates whose issuer and subject are the same name (true), or the others (false); no signature is verified. |
| `security.certificates.discover` | `eku` | string | no | - | maxLength 1024 | Keep certificates that list this extended key usage: a name (serverauth, clientauth, codesigning, emailprotection, timestamping, ocspsigning, anyextendedkeyusage) or a dotted OID. |
| `security.certificates.discover` | `fingerprint` | string | no | - | maxLength 1024 | Keep the certificate with this fingerprint of its encoded bytes: SHA-256 (64 hex digits), SHA-1 (40) or MD5 (32), upper or lower case, with or without colons. The length picks the hash. |
| `security.certificates.discover` | `serial` | string | no | - | maxLength 1024 | Keep certificates with this serial number, in hex, with or without colons and leading zeros. |
| `security.certificates.discover` | `kind` | string | no | - | enum: x509, ssh_cert, ssh_key, openpgp | Keep objects of this kind (x509, ssh_cert, ssh_key or openpgp). |
| `security.certificates.discover` | `key_present` | string | no | - | enum: true, false, present, none, unknown | Keep certificates a store says a private key is associated with (true or present), says none is (false or none), or cannot say (unknown). The answer is the store's metadata; no key is opened to give it, and the key may since have been deleted. |
| `security.certificates.list` | `store` | string | no | all | - | Filter by store name. On Windows: MY, ROOT, CA, Trust, or "all" for all stores. On macOS: "login" (the current console user's login keychain -- returns not_available\|no console session when nobody is logged in at the console, or not_available\|<reason> when the console user could not be determined, e.g. the directory lookup timed out; the two are deliberately distinct, a degraded lookup is never reported as an empty console), "System" (/Library/Keychains/System.keychain), "root" (SystemRootCertificates.keychain), or "all" (System and root, plus login when a console user is present). Ignored on Linux, which always enumerates every available certificate. Defaults to "all". |
| `security.certificates.list` | `expiring_within_days` | int32 | no | 0 | minimum 0 | Only return certificates expiring within this many days. Set to 0 to return all certificates regardless of expiry. Useful for compliance audits of soon-to-expire certificates. |
| `security.certificates.protocols` | `family` | string | no | - | enum: all, tls, ssh, ipsec | Optional: report one family of sources, tls, ssh or ipsec, or all; omit the parameter to report every family. A family outside the list is refused with bad_family before anything is read. |
| `security.certificates.protocols` | `implementation` | string | no | - | maxLength 64 | Optional: report the sources of one implementation (openssl, nginx, sshd, schannel and the like; the README lists them). An implementation no OS has is refused with unknown_implementation; one only another OS has answers ok with the reason no_source_here and no coverage row. |
| `security.certificates.protocols` | `cursor` | string | no | - | maxLength 1024 | The token of the cursor row of the previous slice of this same report; leave empty for the first slice. A cursor is valid only in the agent process that issued it, for this request (family and implementation): a token the agent did not issue, one from before an agent restart and one carried to a changed request are refused with bad_cursor before anything is read: start the report again with no cursor. |
| `security.certificates.scan` | `source_kinds` | string | no | - | maxLength 128 | Optional comma-separated list of the source kinds to read. The one kind scan has is file, so the only values are empty (every source) and file; the kinds of the discover action (machine, user, service, policy, enterprise and trust) are refused here, as file is refused there. A name outside the list is refused with bad_source_kinds. |
| `security.certificates.scan` | `where` | string | no | - | maxLength 4096 | Optional device-side filter: key op value items separated by a semicolon, all of which must hold for a certificate and one of its places. Operators are exists, absent, eq, contains, lt, gt and in; the value is the rest of the item after the operator and one space, %XX escapes a byte, and in takes a comma-separated list. Keys are the field and property keys the rows carry (README key table), ext.<oid>, ext.<oid>.critical, name.subject.<oid> or name.issuer.<oid>, x509.ext.aia.<oid>, x509.ext.sia.<oid> and win.prop.<id>; any other key is refused, so a mistyped key never reads as an empty answer (the OID or id inside a family is checked for form, not for existence). A key that repeats on a certificate matches when any value matches (ssh.principal eq alice returns the SSH certificates valid for alice; openpgp.user_id contains @example.org returns the OpenPGP keys with a matching user id). At most 16 predicates in all, counting the convenience parameters. A refused filter answers invalid with its own token (too_many_predicates, unknown_operator, unknown_key, bad_predicate, bad_escape, bad_value, operator_not_for_type, where_too_long). |
| `security.certificates.scan` | `as_of` | string | no | - | maxLength 20 | The instant the age and expiry parameters are measured from, as seconds since the epoch or as RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ). Required with expires_within_days, age_over_days or a where predicate on x509.age_days or x509.expires_in_days (as_of_required otherwise), because the device is never asked what time it is for a fleet-wide comparison. |
| `security.certificates.scan` | `cursor` | string | no | - | maxLength 12288 | The token of the cursor row of the previous slice of this same scan; leave empty for the first slice. A cursor is valid only in the agent process that issued it, for this request (source kinds, filters and as_of): a token the agent did not issue, one from before an agent restart, one from the discover action and one carried to a changed request or to a changed list of local users are refused with bad_cursor before any certificate is read. |
| `security.certificates.scan` | `issuer` | string | no | - | maxLength 1024 | Keep certificates whose issuer name contains this text (x509.issuer_name contains). |
| `security.certificates.scan` | `subject` | string | no | - | maxLength 1024 | Keep certificates whose subject name contains this text (x509.subject_name contains). |
| `security.certificates.scan` | `san` | string | no | - | maxLength 1024 | Keep certificates with a subject alternative name that contains this text (x509.san contains). |
| `security.certificates.scan` | `sig_alg` | string | no | - | maxLength 1024 | Keep certificates whose signature algorithm name contains this text, for example sha1 (x509.sig_alg.name contains). |
| `security.certificates.scan` | `key_alg` | string | no | - | maxLength 1024 | Keep certificates whose public key algorithm name contains this text, for example rsa or ec (x509.key.alg contains). |
| `security.certificates.scan` | `key_bits_below` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates whose public key is smaller than this many bits (x509.key.bits lt). |
| `security.certificates.scan` | `expires_within_days` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates that expire within this many days of as_of, including those already expired (x509.expires_in_days lt the value plus one). Needs as_of. |
| `security.certificates.scan` | `age_over_days` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates issued more than this many days before as_of (x509.age_days gt). Needs as_of. |
| `security.certificates.scan` | `validity_over_days` | int32 | no | - | minimum 0 · maximum 999999999 | Keep certificates whose validity period is longer than this many days (x509.validity_days gt). |
| `security.certificates.scan` | `ca` | string | no | - | enum: true, false | Keep certificates whose basic constraints say they are (true) or are not (false) a certificate authority. |
| `security.certificates.scan` | `self_signed` | string | no | - | enum: true, false | Keep certificates whose issuer and subject are the same name (true), or the others (false); no signature is verified. |
| `security.certificates.scan` | `eku` | string | no | - | maxLength 1024 | Keep certificates that list this extended key usage: a name (serverauth, clientauth, codesigning, emailprotection, timestamping, ocspsigning, anyextendedkeyusage) or a dotted OID. |
| `security.certificates.scan` | `fingerprint` | string | no | - | maxLength 1024 | Keep the certificate with this fingerprint of its encoded bytes: SHA-256 (64 hex digits), SHA-1 (40) or MD5 (32), upper or lower case, with or without colons. The length picks the hash. |
| `security.certificates.scan` | `serial` | string | no | - | maxLength 1024 | Keep certificates with this serial number, in hex, with or without colons and leading zeros. |
| `security.certificates.scan` | `kind` | string | no | - | enum: x509, ssh_cert, ssh_key, openpgp | Keep objects of this kind (x509, ssh_cert, ssh_key or openpgp). |
| `security.certificates.scan` | `key_present` | string | no | - | enum: true, false, present, none, unknown | Keep certificates a store says a private key is associated with (true or present), says none is (false or none), or cannot say (unknown). The answer is the store's metadata; no key is opened to give it, and the key may since have been deleted. |
<!-- END GENERATED -->

### Outputs

`list` and `details` write a header row followed by zero or more pipe-delimited certificate rows, or a `status|not_found` / `not_available|<reason>` line in place of a row when nothing matched or a store couldn't be read; on Windows, a `not_available|<store> store (LocalMachine) could not be opened; rows read from CurrentUser` line precedes that store's own rows rather than replacing them, disclosing the CurrentUser fallback. `delete` writes one line only: `status|<value>`, `error|<message>`, or (macOS only) `not_available|<reason>`. `discover` writes the eleven row kinds of Discover rows above in `row_kind` plus `field_1` to `field_11` columns, `row_kind` naming the shape, and ends every slice with one `discover` row; unused trailing columns are absent. `protocols` writes the five row kinds of Protocols rows below (`proto`, `binding`, `coverage`, `cursor` and `protocols`) in `row_kind` plus `field_1` to `field_12` columns and ends every slice with one `protocols` row. `(unknown)` is the honest per-field sentinel for a value that failed to parse — it never means zero or empty; `subject`/`issuer`/`serial`/`key_usage` are escaped so a hostile value can never inject an extra pipe-delimited column or newline-delimited row.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`security.certificates.delete` — `status`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `status` | string | - | Windows, Linux, macOS | `error\|thumbprint parameter required` | A successful macOS delete emits status\|deleted; a delete targeting a certificate already provably absent from the keychain emits status\|not_found (rc 0), matching the Windows/Linux contract for an absent cert. store=root is rejected with error\|MESSAGE (SystemRootCertificates.keychain is sealed by System Integrity Protection). Every other macOS rejection or failure -- an unsupported store, a failed delete command, or a post-delete verification that still finds the certificate or could not re-read the keychain -- also emits error\|MESSAGE. Windows and Linux emit status\|deleted, status\|delete_failed, or status\|not_found on a store that opened successfully; either OS instead emits error\|<store> store could not be opened; nothing removed if every open attempt for the target store fails. Values: status\|deleted, status\|not_found, status\|delete_failed (Windows/Linux only), error\|<message> (any OS: bad thumbprint, unsupported/rejected store, an unopenable Windows/Linux store, or a macOS delete that could not be verified), not_available\|<reason> (macOS only, pre-validation). |

**`security.certificates.details` — `subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `subject` | string | - | Windows, Linux, macOS | `CN=com.apple.systemdefault, O=System Identity` | The certificate's Subject distinguished name, rendered by the OS's own name printer (CryptoAPI simple display name on Windows, OpenSSL/libcrypto's default name rendering on Linux and macOS System/root reads, the `security find-certificate` subprocess's `subject=` line on the macOS login keychain). Values: free text (distinguished name). |
| `issuer` | string | - | Windows, Linux, macOS | `CN=com.apple.systemdefault, O=System Identity` | The certificate's Issuer distinguished name, rendered the same way as subject. Values: free text (distinguished name). |
| `thumbprint` | string | - | Windows, Linux, macOS | `0C24DA5DE02640D8924F5C7BCB7D5F734815228D` | SHA-1 fingerprint of the certificate's DER encoding, uppercase hex with no separators -- always equal to the request's `thumbprint` parameter (canonicalized to uppercase) on a matching row. Values: 40 uppercase hex characters. |
| `not_before` | string | - | Windows, Linux, macOS | `2026-07-18` | Validity-period start date, YYYY-MM-DD (no time-of-day). Values: date (YYYY-MM-DD), or "(unknown)" when the source date could not be parsed. |
| `not_after` | string | - | Windows, Linux, macOS | `2046-07-13` | Validity-period end date, YYYY-MM-DD. Values: date (YYYY-MM-DD), or "(unknown)" when the source date could not be parsed. |
| `serial` | string | - | Windows, Linux, macOS | `076C11D1` | Certificate serial number as hex text, via the OS's own serial renderer (Windows: little-endian byte reversal; Linux/macOS: `i2a_ASN1_INTEGER` or the openssl `-serial` line). Values: free text (hex). |
| `store` | string | - | Windows, Linux, macOS | `System.keychain` | Which store/keychain/directory the matching row was found in. Values: Windows: MY, ROOT, CA, Trust. macOS: System.keychain, SystemRootCertificates.keychain, login.keychain-db. Linux: the literal path "/etc/ssl/certs".. |
| `key_usage` | string | - | Windows, Linux, macOS | `Digital Signature, Key Encipherment, Data Encipherment` | Comma-separated X.509 Key Usage extension names, or "(none)" when the extension is absent, empty, or could not be read. Values: comma-separated usage names, or "(none)". |

**`security.certificates.discover` — `row_kind|field_1|field_2|field_3|field_4|field_5|field_6|field_7|field_8|field_9|field_10|field_11`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `cert` `ext` `name` `san` `field` `occ` `prop` `bytes` `coverage` `cursor` `discover` | Windows, Linux, macOS | `cert` | Row shape discriminator (field 0). Values: cert (one per certificate), ext, name, san and field (the decoded data points of a certificate), occ (one place a certificate was found), prop (a store property of a place), bytes (the exact encoded bytes, in chunks), coverage (one per source read), cursor (the token to continue) and discover (the last row of every slice). |
| `field_1` | string | - | Windows, Linux, macOS | `0f7c2a51e9d3b6a84c1d0e5f7a9b2c3d4e6f8091a2b3c4d5e6f708192a3b4c5d` | cert, ext, name, san, field, prop and bytes: the object id, the SHA-256 of the exact bytes (lowercase hex). occ: the object id as well. coverage: the source id. cursor: the token to pass back as the cursor parameter. discover: the status, ok, invalid, busy or internal_error. |
| `field_2` | string | - | Windows, Linux, macOS | `x509` | cert: the object kind (x509, ssh_cert, ssh_key or openpgp). ext: the order of the extension in the certificate. name: subject or issuer. san: subject or issuer. field: the key. occ: the occurrence id (occ_id), 32 hex digits naming one place the object sits; (id, occ_id) is the key of an occ row and the join key of its prop rows. prop: the occurrence id. bytes: the offset of this chunk. coverage: the source kind (machine, user, service, policy, enterprise, trust or file). discover: the reason, or "-". |
| `field_3` | string | - | Windows, Linux, macOS | `ok` | cert: how far the object decoded (ok, failed, skipped, unsupported or raw). ext: the extension OID. name: the RDN index. san: the index of the name. field: the value type (text, int, time, oid, bytes or bool). occ: the source kind of the place. prop: the property key. bytes: the total length of the object. coverage: the state (complete, partial, inaccessible, unsupported or not_attempted). discover: seq=<n>, the slice number. |
| `field_4` | string | - | Windows, Linux, macOS | `CN=Example Root CA,O=Example` | cert: the subject name (for an SSH certificate its key id, for an OpenPGP key its first user id, "-" for a plain SSH key), or "-" when it is over 4096 bytes (then the field row x509.subject_name locates it). ext: critical, true or false. name: the attribute index. san: the name type. field: the value, or "-" when it is over 4096 bytes and located by its span. occ: the source id. prop: the property type. bytes: the chunk as base64. coverage: the closed reason, or "-". discover: q=<8 hex>, a short name for this request that reveals neither its filters nor its cursor. |
| `field_5` | string | - | Windows, Linux, macOS | `CN=Example Root CA,O=Example` | cert: the issuer name (for an SSH certificate the fingerprint of its signing key, "-" for a plain SSH key and for an OpenPGP key), or "-". ext: how the extension decoded. name: the attribute OID. san: the name value. field: the offset of the value in the object, or "-" for a computed value. occ: the store id. prop: the value, text as text and bytes as lowercase hex, never a key. coverage: objects=<n>, the objects read from the source in this slice. discover: as_of=<RFC 3339 or "-">. |
| `field_6` | string | - | Windows, Linux, macOS | `2024-01-09T00:00:00Z` | cert: not_before as RFC 3339 UTC (for an SSH certificate the start of its validity, for an OpenPGP key its creation time), or "-". ext: the length of the extension value. name: the string type of the attribute. san: the offset of the value in the object, or "-". field: the length of the value in the object, or "-". occ: the store or path. prop: the raw length of the property. discover: coverage=complete or partial; partial when any source so far was not read in full (it does not say whether more slices follow: the cursor row does). |
| `field_7` | string | - | Windows, Linux, macOS | `2034-01-09T00:00:00Z` | cert: not_after as RFC 3339 UTC (for an SSH certificate the end of its validity, "-" for one past year 9999; for an OpenPGP key its expiry, "-" for one that never expires), or "-". ext: the extension value as lowercase hex, or "-" when it is over 2048 bytes (the bytes rows carry it). name: the attribute value. san: the length of the value in the object, or "-". occ: the user the place belongs to, or "-". |
| `field_8` | string | - | Windows, Linux, macOS | `rsaEncryption` | cert: the public key algorithm, or "-". ext: the offset of the extension value in the object. name: the offset of the value in the object, or "-". occ: the container (a keychain or a file within a bundle), or "-". |
| `field_9` | string | - | Windows, Linux, macOS | `2048` | cert: the public key size in bits, or "-". name: the length of the value in the object, or "-". occ: the label or alias the store gives the place, or "-". |
| `field_10` | string | - | Windows, Linux, macOS | `sha256WithRSAEncryption` | cert: the signature algorithm, or "-". occ: the ordinal of the place within its source. |
| `field_11` | string | - | Windows, Linux, macOS | `-` | cert: notes about the object, comma-joined, or "-" (v1, negative_serial, empty_serial, ber, trailing_bytes, duplicate_extension, value_unlocated). occ: the offset of the object within the file it was found in, or "-". |

**`security.certificates.list` — `subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `subject` | string | - | Windows, Linux, macOS | `Logitech Inc` | The certificate's Subject distinguished name, rendered by the OS's own name printer (CryptoAPI simple display name on Windows, OpenSSL/libcrypto's default name rendering on Linux and macOS System/root reads, the `security find-certificate` subprocess's `subject=` line on the macOS login keychain). Values: free text (distinguished name). |
| `issuer` | string | - | Windows, Linux, macOS | `DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1` | The certificate's Issuer distinguished name, rendered the same way as subject. Values: free text (distinguished name). |
| `thumbprint` | string | - | Windows, Linux, macOS | `FBD3B2C0991549EC5FB12FA1A994D2E0C32D8057` | SHA-1 fingerprint of the certificate's DER encoding, uppercase hex with no separators -- the identifier `details`/`delete` match against (the request parameter is case-insensitive, this column is always uppercase). "(unknown)" when the row's identity could not be established (a failed/timed-out per-block parse) and "(skipped)" for a Linux file that could not be read at all. Values: 40 uppercase hex characters, or "(unknown)"/"(skipped)". |
| `not_before` | string | - | Windows, Linux, macOS | `2025-01-09` | Validity-period start date, YYYY-MM-DD (no time-of-day). Values: date (YYYY-MM-DD), or "(unknown)" when the source date could not be parsed. |
| `not_after` | string | - | Windows, Linux, macOS | `2026-01-09` | Validity-period end date, YYYY-MM-DD. Also the field `expiring_within_days` filters on. Values: date (YYYY-MM-DD), or "(unknown)" when the source date could not be parsed. |
| `serial` | string | - | Windows, Linux, macOS | `09CFB6DE3AB5124757FFEFDF3759BBF2` | Certificate serial number as hex text, via the OS's own serial renderer (Windows: little-endian byte reversal; Linux/macOS: `i2a_ASN1_INTEGER` or the openssl `-serial` line). Values: free text (hex). |
| `store` | string | - | Windows, Linux, macOS | `ROOT` | Which store/keychain/directory the row was read from. Values: Windows: MY, ROOT, CA, Trust. macOS: System.keychain, SystemRootCertificates.keychain, login.keychain-db. Linux: the literal path "/etc/ssl/certs" for every row.. |
| `key_usage` | string | - | Windows, Linux, macOS | `Digital Signature` | Comma-separated X.509 Key Usage extension names, or "(none)" when the extension is absent, empty, or could not be read. Values: comma-separated usage names, or "(none)". |

**`security.certificates.protocols` — `row_kind|field_1|field_2|field_3|field_4|field_5|field_6|field_7|field_8|field_9|field_10|field_11|field_12`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `proto` `binding` `coverage` `cursor` `protocols` | Windows, Linux, macOS | `proto` | Row shape discriminator (field 0). Values: proto (one setting of one source), binding (one certificate a service names), coverage (one per source read or continued in this slice), cursor (the token to continue) and protocols (the last row of every slice). |
| `field_1` | string | - | Windows, Linux, macOS | `tls` | proto and binding: the family (tls, ssh or ipsec). coverage: the source id. cursor: the token to pass back as the cursor parameter. protocols: the status, ok, invalid, busy or internal_error. |
| `field_2` | string | - | Windows, Linux, macOS | `nginx` | proto and binding: the implementation (the software the source is the configuration of). coverage: the source kind (file, registry or unsupported). protocols: the reason, or "-" (bad_family, unknown_implementation, bad_cursor, device_busy, key_unavailable, boundaries_failed, cursor_unavailable, action_failed, or no_source_here, whose trailer reads coverage=complete because no source of that implementation exists on this OS). |
| `field_3` | string | - | Windows, Linux, macOS | `server` | proto and binding: the role of the setting or service (client, server, both or unknown). coverage: the state (complete, partial, inaccessible, unsupported or not_attempted). protocols: seq=<n>, the slice number. |
| `field_4` | string | - | Windows, Linux, macOS | `explicit` | proto: the origin (explicit when the source sets it, default when it does not, or unknown). binding: the source id. coverage: the closed reason, or "-": absent, unreadable, refused_mount, mount_table_unreadable, link_not_followed, not_regular, config_over_parse_bound, value_over_bound, include_depth, include_files, include_entries, include_unsupported, include_path_refused, unsupported_layout, named_file_absent, unsupported_encoding, registry_child_cap, malformed_config, malformed_xml, block_ref_cap, path_unresolved, binary_plist_unsupported, no_fixed_location, implicit_certificate_selection, no_system_policy_file, ipsec_policy_format, profiles_not_readable, winrm_listener_format, permission_denied, changed, source_row_cap, binding_unresolved, source_changed, source_work_budget, slice_continues, source_failed, no_source_here, deadline_exceeded, call_in_progress or abandoned_call_pending. protocols: q=<8 hex>, a short name for this request that reveals neither its filters nor its cursor. |
| `field_5` | string | - | Windows, Linux, macOS | `linux.nginx` | proto: the source id. binding: the locator, the file and line or the registry key of the reference (a per-profile source gives its directory and the profile position instead of a file name). coverage: rows=<n>, the rows written from the source in this slice. protocols: coverage=complete or partial; complete only when the whole report has been read and no source ended with a gap (a source that is unsupported, or has no system policy file to read, is not a gap). |
| `field_6` | string | - | Windows, Linux, macOS | `/etc/nginx/nginx.conf:12` | proto: the locator, the file and line or the registry key and value the setting was read from. binding: the scope, the block or listener the binding sits in. |
| `field_7` | string | - | Windows, Linux, macOS | `http` | proto: the scope, the block the setting sits in (global, a server block, a Match or Host section); a field of the row over its bound is a dash and its length is appended here as ;<field>_bytes=<n> (a locator, scope or key over 4 KiB is bounded the same way). binding: the endpoint the certificate is for. |
| `field_8` | string | - | Windows, Linux, macOS | `ssl_protocols` | proto: the key, as the source spells it, lower case. binding: the reference kind (sha1, path or none). |
| `field_9` | string | - | Windows, Linux, macOS | `TLSv1.2 TLSv1.3` | proto: the value, or "-" when it is over 16 KiB or names a PIN. binding: the reference as the source wrote it (a path or a 40 hex thumbprint), cut to its scheme when it is a URI form such as pkcs11. |
| `field_10` | string | - | Windows, Linux, macOS | `-` | binding: the cert_id, the SHA-256 of the encoded certificate the reference names (lowercase hex; the id of discover's cert row when discover reports that certificate), or "-" when it was not resolved. A presented binding to a file with several certificates takes the first, in block order; a file with any block that does not decode is not_a_certificate. |
| `field_11` | string | - | Windows, Linux, macOS | `resolved` | binding: the resolve token: unsupported_ref, not_attempted, resolved, not_found, unreadable, not_a_certificate, multiple_certificates, link_not_followed, refused_path or over_object_bound. unreadable (the agent tried and could not find out) makes the source partial with the reason binding_unresolved; every other token is a fact about the host or a fixed rule of the report and does not. unsupported_ref is a reference of a kind the report never reads (a URI form, an sshd key or certificate path, a libreswan nickname, a hash that is not a SHA-1, or a reference over 16 KiB that is shown as a dash). |
| `field_12` | string | - | Windows, Linux, macOS | `presented` | binding: the use, presented (the service shows the certificate to its peers) or trust_anchor (the service trusts it to verify the certificates others show). A trust anchor is never the certificate a server presents. |

**`security.certificates.scan` — `row_kind|field_1|field_2|field_3|field_4|field_5|field_6|field_7|field_8|field_9|field_10|field_11`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `cert` `ext` `name` `san` `field` `occ` `prop` `bytes` `coverage` `cursor` `discover` | Windows, Linux, macOS | `cert` | Row shape discriminator (field 0). Values: cert (one per certificate), ext, name, san and field (the decoded data points of a certificate), occ (one place a certificate was found), prop (a store property of a place), bytes (the exact encoded bytes, in chunks), coverage (one per source read), cursor (the token to continue) and discover (the last row of every slice). |
| `field_1` | string | - | Windows, Linux, macOS | `0f7c2a51e9d3b6a84c1d0e5f7a9b2c3d4e6f8091a2b3c4d5e6f708192a3b4c5d` | cert, ext, name, san, field, prop and bytes: the object id, the SHA-256 of the exact bytes (lowercase hex). occ: the object id as well. coverage: the source id. cursor: the token to pass back as the cursor parameter. discover: the status, ok, invalid, busy or internal_error. |
| `field_2` | string | - | Windows, Linux, macOS | `x509` | cert: the object kind (x509, ssh_cert, ssh_key or openpgp). ext: the order of the extension in the certificate. name: subject or issuer. san: subject or issuer. field: the key. occ: the occurrence id (occ_id), 32 hex digits naming one place the object sits; (id, occ_id) is the key of an occ row and the join key of its prop rows. prop: the occurrence id. bytes: the offset of this chunk. coverage: the source kind (machine, user, service, policy, enterprise, trust or file). discover: the reason, or "-". |
| `field_3` | string | - | Windows, Linux, macOS | `ok` | cert: how far the object decoded (ok, failed, skipped, unsupported or raw). ext: the extension OID. name: the RDN index. san: the index of the name. field: the value type (text, int, time, oid, bytes or bool). occ: the source kind of the place. prop: the property key. bytes: the total length of the object. coverage: the state (complete, partial, inaccessible, unsupported or not_attempted). discover: seq=<n>, the slice number. |
| `field_4` | string | - | Windows, Linux, macOS | `CN=Example Root CA,O=Example` | cert: the subject name (for an SSH certificate its key id, for an OpenPGP key its first user id, "-" for a plain SSH key), or "-" when it is over 4096 bytes (then the field row x509.subject_name locates it). ext: critical, true or false. name: the attribute index. san: the name type. field: the value, or "-" when it is over 4096 bytes and located by its span. occ: the source id. prop: the property type. bytes: the chunk as base64. coverage: the closed reason, or "-". discover: q=<8 hex>, a short name for this request that reveals neither its filters nor its cursor. |
| `field_5` | string | - | Windows, Linux, macOS | `CN=Example Root CA,O=Example` | cert: the issuer name (for an SSH certificate the fingerprint of its signing key, "-" for a plain SSH key and for an OpenPGP key), or "-". ext: how the extension decoded. name: the attribute OID. san: the name value. field: the offset of the value in the object, or "-" for a computed value. occ: the store id. prop: the value, text as text and bytes as lowercase hex, never a key. coverage: objects=<n>, the objects read from the source in this slice. discover: as_of=<RFC 3339 or "-">. |
| `field_6` | string | - | Windows, Linux, macOS | `2024-01-09T00:00:00Z` | cert: not_before as RFC 3339 UTC (for an SSH certificate the start of its validity, for an OpenPGP key its creation time), or "-". ext: the length of the extension value. name: the string type of the attribute. san: the offset of the value in the object, or "-". field: the length of the value in the object, or "-". occ: the store or path. prop: the raw length of the property. discover: coverage=complete or partial; partial when any source so far was not read in full (it does not say whether more slices follow: the cursor row does). |
| `field_7` | string | - | Windows, Linux, macOS | `2034-01-09T00:00:00Z` | cert: not_after as RFC 3339 UTC (for an SSH certificate the end of its validity, "-" for one past year 9999; for an OpenPGP key its expiry, "-" for one that never expires), or "-". ext: the extension value as lowercase hex, or "-" when it is over 2048 bytes (the bytes rows carry it). name: the attribute value. san: the length of the value in the object, or "-". occ: the user the place belongs to, or "-". |
| `field_8` | string | - | Windows, Linux, macOS | `rsaEncryption` | cert: the public key algorithm, or "-". ext: the offset of the extension value in the object. name: the offset of the value in the object, or "-". occ: the container (a keychain or a file within a bundle), or "-". |
| `field_9` | string | - | Windows, Linux, macOS | `2048` | cert: the public key size in bits, or "-". name: the length of the value in the object, or "-". occ: the label or alias the store gives the place, or "-". |
| `field_10` | string | - | Windows, Linux, macOS | `sha256WithRSAEncryption` | cert: the signature algorithm, or "-". occ: the ordinal of the place within its source. |
| `field_11` | string | - | Windows, Linux, macOS | `-` | cert: notes about the object, comma-joined, or "-" (v1, negative_serial, empty_serial, ber, trailing_bytes, duplicate_extension, value_unlocated). occ: the offset of the object within the file it was found in, or "-". |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `CONSTRAINED` | `PARTIAL` | `libcrypto:unreadable-file` | Linux: a PEM file under `/etc/ssl/certs` could not be read or parsed |
| `CONSTRAINED` | `PARTIAL` | `cryptoapi:store-open` | Windows: a CryptoAPI store could not be opened for `list`/`details`/`delete` |
| `CONSTRAINED` | `PARTIAL` | `cryptoapi:store-enum` | Windows: `CertEnumCertificatesInStore` ended abnormally part-way through a store for `list`/`details`/`delete` |
| `CONSTRAINED` | `PARTIAL` | `cryptoapi:store-fallback` | Windows: the LocalMachine store could not be opened and `list`/`details` read the CurrentUser store instead; `list_certs_win` discloses it with a `not_available` row before that store's rows; `details_cert_win` discloses every such store the same way — either as its own row immediately before a match served from it, or, if an earlier fallback store didn't match, as a combined row emitted alongside whichever later store's match ends the scan — and folds every fallback store into the combined scan-incomplete verdict only when no store ever matches |
| `CONSTRAINED` | `PARTIAL` | `posix:cert-dir` | Linux: `/etc/ssl/certs` could not be opened (including a non-directory or symlink at that path) |
| `CONSTRAINED` | `PARTIAL` | `posix:cert-enum` | Linux: a readdir(3)/fdopendir enumeration of `/etc/ssl/certs` failed part-way through |
| `CONSTRAINED` | `PARTIAL` | `posix:delete-recheck` | Linux: `delete`'s pre-unlink identity recheck found the entry changed or could not be re-derived since the earlier match |
| `CONSTRAINED` | `PARTIAL` | `login-keychain` | macOS: console-user resolution failed, the console user changed or its owner recheck failed immediately before the login-keychain spawn, or the login-keychain read/scan failed, degraded, or was capped |
| `CONSTRAINED` | `PARTIAL` | `secitem:System.keychain` | macOS: System.keychain was not readable (no read permission), timed out, was refused at the bounded-call ceiling, failed to open, or its scan was capped |
| `CONSTRAINED` | `PARTIAL` | `secitem:SystemRootCertificates.keychain` | macOS: SystemRootCertificates.keychain was not readable (no read permission), timed out, was refused at the bounded-call ceiling, failed to open, or its scan was capped |
| `UNAVAILABLE` | `UNKNOWN` | `certificates:discover:internal_error` | `discover`: an exception escaped the whole action (an allocation failure or a throwing output callback). The answer is the `discover` trailer with `internal_error` and reason `action_failed`, or no row at all if even that could not be written; exit code 1 |
| `UNAVAILABLE` | `UNKNOWN` | `certificates:protocols:internal_error` | `protocols`: an exception escaped the whole action (an allocation failure or a throwing output callback). The answer is the `protocols` trailer with `internal_error` and reason `action_failed`, or no row at all if even that could not be written; exit code 1 |
| `UNAVAILABLE` | `UNKNOWN` | `certificates:scan:internal_error` | `scan`: the same as `discover`'s row above, for an exception that escaped the whole `scan` action (the trailer is still the `discover` row, with `internal_error` and reason `action_failed`); exit code 1 |

`discover`, `protocols` and `scan` set no result status for a read: the row of the action (the `discover` row for `discover` and `scan`, the `protocols` row for `protocols`) says whether the slice ran (`ok`, `invalid`, `busy` or `internal_error`) and each `coverage` row says whether a source was read in full; each exits 1 for `invalid` and for an `internal_error` with reason `action_failed` (the rows above), and 0 for every other answer, including the other `internal_error` reasons (for `discover` and `scan`: `key_unavailable`, `plan_failed`, `slice_failed` and `cursor_unavailable`) and `busy`. A clean run on any OS leaves the default `UNDECLARED` / `UNKNOWN` status. The plugin sets a status only to report a degraded read, so the table rows above are the only statuses it emits; the Sample output shows this. A failed `delete` is reported by its `error|...` line and a non-zero exit, and sets a status only on the paths named above.

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore (90-day default retention), queryable at `/api/responses/{id}`; `list` also aggregates by `store` and `issuer` through its definition's `aggregation` block. Every row of every certificates action, stored results included, is served only to a caller holding a global `Forensics:Read` (an Administrator while RBAC is off), is audited as `response.forensics.read`, and never seeds a result set; ADR-3010 records the decision.
- **Not consumed by** daily-sync inventory, the Echo warehouse, DEX, or metrics. The certificate inventory daily-sync source of ADR-0070 is a separate collector and shares only the decoder, in a later change; `discover` does not write to its store.
- **Sensitivity.** `list`/`details` rows carry every certificate's `subject` and `issuer` — for code-signing certs (the Windows sample) this is effectively an installed-software-publisher inventory (e.g. `Logitech Inc`, `Microsoft Corporation`) by another route, and on macOS a successful login-keychain read can surface the signed-in user's own personal certificates; `thumbprint`/`serial` uniquely identify a specific certificate but not a device or person directly. `discover` adds, per place, the user a per-user store belongs to (a name on Linux and macOS, a SID on Windows), the path or store a certificate sits in, keychain labels and Windows friendly names, and the whole certificate, whose subject, issuer and alternative names can hold a person's name or e-mail address; it parses and returns no private key, and a key is reported only as present, none or unknown (the public key of an SSH or OpenPGP object is in its `bytes` rows); an SSH certificate's key id and principals and an OpenPGP key's user ids (a name and an e-mail address as the key's owner wrote them; a public keyring also holds the names and e-mail addresses of other people) are rows, searchable by filter, and name people. Two effects are owner-accepted (ADR-3010 D4, ruling 2026-12-07): a per-user `known_hosts` file gives each line's host key and so its `ssh.fingerprint`, and `discover` reports the same fingerprint for the machine's own host keys, so a holder of `Forensics:Read` can match them and learn which servers each user connects to, which defeats `HashKnownHosts` for that reader; and a keyring's rows name other people. The rows are readable at the Forensics tier only, and `scan` stays gated `AdminOrApproval`. `scan` rows add the path of each file (a home path names the account, and on Linux a per-user profile's rows name the account in the `user` column), keystore aliases and PKCS#12 friendly names: file paths, aliases, certificate subjects, SSH key ids and principals and OpenPGP user ids can name people and machines, so the answer is personal data to the extent they do, and it is kept for the 90-day default retention above.
- **Sensitivity of `protocols`.** Rows carry connection, site, instance and listener names as the configuration writes them, certificate paths in `ref`, and certificate identities; these can name people and machines, so the answer is personal data to the extent they do. NetworkManager and OpenVPN profiles are named by directory and position, never by file name. Every row is in the Forensics read tier, with the wording of ADR-3010; no pre-shared key, password, PIN or key material is read into a row.
- **Siblings:** none in this plugin group; the `diagnostics.certificates` action (a different plugin, TLS cert/key diagnostics) is unrelated despite the similar name.
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("security.certificates.list")`, `get_definition("security.certificates.discover")` or `get_definition("security.certificates.protocols")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-07 · LocalSystem (elevated) · leg-hash f2816d2b98a9

```
== action=list
subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage
Microsoft Root Certificate Authority|Microsoft Root Certificate Authority|CDD4EEAE6000AC7F40C3802C171E30148030C072|2001-05-09|2021-05-09|79AD16A14AA0A5AD4C7358F407132E65|ROOT|Digital Signature, Certificate Signing, CRL Signing, Non-Repudiation
Thawte Timestamping CA|Thawte Timestamping CA|BE36A4562FB2EE05DBB3D32323ADF445084ED656|1997-01-01|2020-12-31|00|ROOT|(none)
Microsoft Root Authority|Microsoft Root Authority|A43489159A520F0D93D032CCAF37E7FE20A8B419|1997-01-10|2020-12-31|00C1008B3C3C8811D13EF663ECDF40|ROOT|(none)
Symantec Enterprise Mobile Root for Microsoft|Symantec Enterprise Mobile Root for Microsoft|92B46C76E13054E104F230517E6E504D43AB10B5|2012-03-15|2032-03-14|0F6B552F9EBF907B0F6629A9BDF4D8CE|ROOT|Certificate Signing, CRL Signing
Microsoft Root Certificate Authority 2011|Microsoft Root Certificate Authority 2011|8F43288AD272F3103B6FB1428485EA3014C0BCFE|2011-03-22|2036-03-22|3F8BC8B5FC9FB29643B569D66C42E144|ROOT|Digital Signature, Certificate Signing, CRL Signing
Microsoft Authenticode(tm) Root Authority|Microsoft Authenticode(tm) Root Authority|7F88CD7223F3C813818C994614A89C99FA3B5247|1995-01-01|1999-12-31|01|ROOT|(none)
Microsoft Root Certificate Authority 2010|Microsoft Root Certificate Authority 2010|3B1EFD3A66EA28B16697394703A72CA340A05BD5|2010-06-23|2035-06-23|28CC3A25BFBA44AC449A9B586B4339AA|ROOT|Digital Signature, Certificate Signing, CRL Signing
Microsoft ECC TS Root Certificate Authority 2018|Microsoft ECC TS Root Certificate Authority 2018|31F9FC8BA3805986B721EA7295C65B3A44534274|2018-02-27|2043-02-27|153875E1647ED1B047B4EFAF41128245|ROOT|Digital Signature, Certificate Signing, CRL Signing
Copyright (c) 1997 Microsoft Corp.|Copyright (c) 1997 Microsoft Corp.|245C97DF7514E7CF2DF8BE72AE957B9E04741E85|1997-05-13|1999-12-30|01|ROOT|(none)
NO LIABILITY ACCEPTED, (c)97 VeriSign, Inc.|NO LIABILITY ACCEPTED, (c)97 VeriSign, Inc.|18F7C1FCC3090203FD5BAA2F861A754976C8DD25|1997-05-12|2004-01-07|4A19D2388C82591CA55D735F155DDCA3|ROOT|(none)
Microsoft ECC Product Root Certificate Authority 2018|Microsoft ECC Product Root Certificate Authority 2018|06F1AA330B927B753A40E68CDF22E34BCBEF3352|2018-02-27|2043-02-27|14982666DC7CCD8F4053677BB999EC85|ROOT|Digital Signature, Certificate Signing, CRL Signing
… 12 of 40 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=details thumbprint=8F43288AD272F3103B6FB1428485EA3014C0BCFE
subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage
Microsoft Root Certificate Authority 2011|Microsoft Root Certificate Authority 2011|8F43288AD272F3103B6FB1428485EA3014C0BCFE|2011-03-22|2036-03-22|3F8BC8B5FC9FB29643B569D66C42E144|ROOT|Digital Signature, Certificate Signing, CRL Signing
[result_status] UNDECLARED / UNKNOWN

== action=discover where="occ.store_or_path contains yuzu_test_snrcertssh;kind in ssh_cert,ssh_key,openpgp"
coverage|win:LocalMachine\My|machine|complete|-|objects=0
coverage|win:LocalMachine\Root|machine|complete|-|objects=0
coverage|win:LocalMachine\Trust|machine|complete|-|objects=0
coverage|win:LocalMachine\CA|machine|complete|-|objects=0
coverage|win:LocalMachine\TrustedPublisher|machine|complete|-|objects=0
coverage|win:LocalMachine\Disallowed|machine|complete|-|objects=0
coverage|win:LocalMachine\AuthRoot|machine|complete|-|objects=0
coverage|win:LocalMachine\TrustedPeople|machine|complete|-|objects=0
coverage|win:LocalMachine\ClientAuthIssuer|machine|complete|-|objects=0
coverage|win:LocalMachine\FlightRoot|machine|complete|-|objects=0
coverage|win:LocalMachine\TestSignRoot|machine|complete|-|objects=0
coverage|win:LocalMachine\AAD Token Issuer|machine|complete|-|objects=0
… 12 of 163 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=scan where="occ.store_or_path contains yuzu_test_snrcertssh;kind in ssh_cert,ssh_key,openpgp"
occ|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|file|scan:C:/ProgramData|C:/ProgramData|C:/ProgramData/yuzu_test_snrcertssh/authorized_keys||||0|0
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|container.format|text|ssh_authorized_keys|19
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|ssh.line.option|text|command|7
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|ssh.line.option|text|from|4
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|file.modified|time|2026-12-07T11:30:54Z|20
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|file.changed|time|2026-12-07T12:28:56Z|20
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|file.birth|time|2026-12-07T12:28:56Z|20
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|key.association|text|unknown|7
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|key.exportable|text|unknown|7
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|9e60a2aa765f9ede54112ab2452078b0|key.note|text|key_may_since_have_been_deleted|31
cert|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|ssh_key|ok|-|-|-|-|ssh-rsa|3072|-|-
field|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|ssh.key.type|text|ssh-rsa|4|7
… 12 of 208 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=delete
error|thumbprint parameter required
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=protocols
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0|protocol=SSL 2.0|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0|protocol=SSL 3.0|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0|protocol=TLS 1.0|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1|protocol=TLS 1.1|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2|protocol=TLS 1.2|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3|protocol=TLS 1.3|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\DTLS 1.0|protocol=DTLS 1.0|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\DTLS 1.2|protocol=DTLS 1.2|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\PCT 1.0|protocol=PCT 1.0|enabled|os_default
proto|tls|schannel|both|default|win.schannel.protocols|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\Multi-Protocol Unified Hello|protocol=Multi-Protocol Unified Hello|enabled|os_default
proto|tls|schannel|both|default|win.schannel.ciphers|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers|cipher|enabled|os_default
proto|tls|schannel|both|default|win.schannel.hashes|SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Hashes|hash|enabled|os_default
… 12 of 42 rows shown
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 27.2.1 arm64 · bare-metal · 2026-12-07 · euid 501 · leg-hash f2816d2b98a9

```
== action=list
subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage
CN=com.apple.systemdefault, O=System Identity|CN=com.apple.systemdefault, O=System Identity|0C24DA5DE02640D8924F5C7BCB7D5F734815228D|2026-07-18|2046-07-13|076C11D1|System.keychain|Digital Signature, Key Encipherment, Data Encipherment
CN=com.apple.kerberos.kdc, O=System Identity|CN=com.apple.kerberos.kdc, O=System Identity|3CB6CE678431CB8DD8FDCF6601AA6A4F8CAD329A|2026-07-18|2046-07-13|38F8E0C5|System.keychain|Digital Signature, Key Encipherment
C=US, O=DigiCert, Inc., CN=DigiCert TLS ECC P384 Root G5|C=US, O=DigiCert, Inc., CN=DigiCert TLS ECC P384 Root G5|17F3DE5E9F0F19E98EF61F32266E20C407AE30EE|2021-01-15|2046-01-14|09E09365ACF7D9C8B93E1C0B042A2EF3|SystemRootCertificates.keychain|Digital Signature, Certificate Sign, CRL Sign
C=US, OU=www.xrampsecurity.com, O=XRamp Security Services Inc, CN=XRamp Global Certification Authority|C=US, OU=www.xrampsecurity.com, O=XRamp Security Services Inc, CN=XRamp Global Certification Authority|B80186D1EB9C86A54104CF3054F34C52B7E558C6|2004-11-01|2035-01-01|50946CEC18EAD59C4DD597EF758FA0AD|SystemRootCertificates.keychain|Digital Signature, Certificate Sign, CRL Sign
C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA|C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA|0FF9407618D3D76A4B98F0A8359E0CFD27ACCCED|2014-12-01|2039-12-01|76B1205274F0858746B3F8231AF6C2C0|SystemRootCertificates.keychain|Digital Signature, Certificate Sign, CRL Sign
C=US, O=Amazon, CN=Amazon Root CA 2|C=US, O=Amazon, CN=Amazon Root CA 2|5A8CEF45D7A69859767A8C8B4496B578CF474B1A|2015-05-26|2040-05-26|066C9FD29635869F0A0FE58678F85B26BB8A37|SystemRootCertificates.keychain|Digital Signature, Certificate Sign, CRL Sign
C=IT, L=Milan, O=Actalis S.p.A./03358520967, CN=Actalis Authentication Root CA|C=IT, L=Milan, O=Actalis S.p.A./03358520967, CN=Actalis Authentication Root CA|F373B387065A28848AF2F34ACE192BDDC78E9CAC|2011-09-22|2030-09-22|570A119742C4E3CC|SystemRootCertificates.keychain|Certificate Sign, CRL Sign
C=US, O=Internet Security Research Group, CN=ISRG Root X1|C=US, O=Internet Security Research Group, CN=ISRG Root X1|CABD2A79A1076A31F21D253635CB039D4329A5E8|2015-06-04|2035-06-04|8210CFB0D240E3594463E0BB63828B00|SystemRootCertificates.keychain|Certificate Sign, CRL Sign
C=US, O=Apple Inc., CN=Apple Platform Code Signing ECC Root CA - G1|C=US, O=Apple Inc., CN=Apple Platform Code Signing ECC Root CA - G1|E8DA8B1EFCFE2EB2FCEB9D41981E1869A71A9C13|2024-12-13|2049-12-08|521223A7BFF487D04BD387D29127D824|SystemRootCertificates.keychain|Certificate Sign, CRL Sign
CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES|CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES|93057A8815C64FCE882FFA9116522878BC536417|2011-05-05|2030-12-31|5EC3B7A6437FA4E0|SystemRootCertificates.keychain|Certificate Sign, CRL Sign
C=US, O=Certainly, CN=Certainly Root R1|C=US, O=Certainly, CN=Certainly Root R1|A050EE0F2871F427B2126D6F509625BACC8642AF|2021-04-01|2046-04-01|8E0FF94B907168653354F4D44439B7E0|SystemRootCertificates.keychain|Certificate Sign, CRL Sign
… 12 of 155 rows shown
[result_status] CONSTRAINED / PARTIAL / login-keychain

== action=details thumbprint=17F3DE5E9F0F19E98EF61F32266E20C407AE30EE
subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage
C=US, O=DigiCert, Inc., CN=DigiCert TLS ECC P384 Root G5|C=US, O=DigiCert, Inc., CN=DigiCert TLS ECC P384 Root G5|17F3DE5E9F0F19E98EF61F32266E20C407AE30EE|2021-01-15|2046-01-14|09E09365ACF7D9C8B93E1C0B042A2EF3|SystemRootCertificates.keychain|Digital Signature, Certificate Sign, CRL Sign
[result_status] UNDECLARED / UNKNOWN

== action=discover where="kind in ssh_cert,ssh_key,openpgp;occ.store_or_path contains yuzu_test_snrcertssh"
coverage|mac:/Library/Keychains/System.keychain|machine|complete|-|objects=0
coverage|mac:/System/Library/Keychains/SystemRootCertificates.keychain|trust|complete|-|objects=0
coverage|mac:/Library/Keychains/apsd.keychain|machine|complete|-|objects=0
coverage|mac:login|user|inaccessible|read_failed|objects=0
coverage|mac:other-users-login-keychains|user|not_attempted|needs_user_session|objects=0
coverage|mac:trust:system|trust|complete|-|objects=0
coverage|mac:trust:admin|trust|complete|-|objects=0
coverage|mac:trust:user|trust|not_attempted|needs_user_session|objects=0
coverage|mac:ssh:/private/etc/ssh|machine|complete|-|objects=0
discover|ok|-|seq=1|q=21fd5403|as_of=-|coverage=partial
[result_status] UNDECLARED / UNKNOWN

== action=scan where="kind in ssh_cert,ssh_key,openpgp;occ.store_or_path contains yuzu_test_snrcertssh"
occ|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|file|scan:/opt|/opt|/opt/homebrew/yuzu_test_snrcertssh/.ssh/authorized_keys||||0|0
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|container.format|text|ssh_authorized_keys|19
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|ssh.line.option|text|command|7
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|ssh.line.option|text|from|4
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|file.modified|time|2026-12-07T11:16:48Z|20
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|file.changed|time|2026-12-07T11:47:44Z|20
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|file.birth|time|2026-12-07T11:16:48Z|20
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|key.association|text|unknown|7
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|key.exportable|text|unknown|7
prop|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|d5809e3c74f718a48996773291352745|key.note|text|key_may_since_have_been_deleted|31
cert|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|ssh_key|ok|-|-|-|-|ssh-rsa|3072|-|-
field|70309a710beaadc0b78ff914532d6e3ccc83d99c445efe7b9c7616fb79830e5f|ssh.key.type|text|ssh-rsa|4|7
… 12 of 278 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=delete
error|thumbprint parameter required
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=protocols
proto|tls|openssl|both|default|mac.openssl|/private/etc/ssl/openssl.cnf|ssl_conf|minprotocol|implementation_default
proto|tls|openssl|both|default|mac.openssl|/opt/homebrew/etc/openssl@3/openssl.cnf|ssl_conf|minprotocol|implementation_default
coverage|mac.openssl|file|complete|-|rows=2
coverage|mac.nginx|file|complete|absent|rows=0
coverage|mac.apache|file|complete|-|rows=0
coverage|mac.java|file|complete|absent|rows=0
coverage|mac.sshd|file|inaccessible|link_not_followed|rows=0
coverage|mac.ssh|file|inaccessible|link_not_followed|rows=0
coverage|mac.strongswan|file|complete|absent|rows=0
coverage|mac.openvpn|file|complete|absent|rows=0
coverage|mac.profiles|unsupported|unsupported|profiles_not_readable|rows=0
coverage|mac.managed_prefs|unsupported|unsupported|binary_plist_unsupported|rows=0
… 12 of 13 rows shown
[result_status] UNDECLARED / UNKNOWN
```

**Linux** — captured: linux Debian GNU/Linux 13 (trixie) x86_64 · container · 2026-12-07 · euid 0 · leg-hash f2816d2b98a9

```
== action=list
subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage
C=CN, O=TrustAsia Technologies, Inc., CN=TrustAsia Global Root CA G3|C=CN, O=TrustAsia Technologies, Inc., CN=TrustAsia Global Root CA G3|63CFB6C1272B56E4888E1C239AB62E814724C3C7|2021-05-20|2046-05-19|64F60E6577616AAB3BB4EA8584BBB189B871930F|/etc/ssl/certs|Certificate Sign, CRL Sign
C=BM, O=QuoVadis Limited, CN=QuoVadis Root CA 1 G3|C=BM, O=QuoVadis Limited, CN=QuoVadis Root CA 1 G3|1B8EEA5796291AC939EAB80A811A7373C0937967|2012-01-12|2042-01-12|78585F2EAD2C194BE3370735341328B596D46593|/etc/ssl/certs|Certificate Sign, CRL Sign
C=US, O=Amazon, CN=Amazon Root CA 2|C=US, O=Amazon, CN=Amazon Root CA 2|5A8CEF45D7A69859767A8C8B4496B578CF474B1A|2015-05-26|2040-05-26|066C9FD29635869F0A0FE58678F85B26BB8A37|/etc/ssl/certs|Digital Signature, Certificate Sign, CRL Sign
C=US, O=Entrust, Inc., OU=See www.entrust.net/legal-terms, OU=(c) 2012 Entrust, Inc. - for authorized use only, CN=Entrust Root Certification Authority - EC1|C=US, O=Entrust, Inc., OU=See www.entrust.net/legal-terms, OU=(c) 2012 Entrust, Inc. - for authorized use only, CN=Entrust Root Certification Authority - EC1|20D80640DF9B25F512253A11EAF7598AEB14B547|2012-12-18|2037-12-18|A68B79290000000050D091F9|/etc/ssl/certs|Certificate Sign, CRL Sign
C=US, ST=Illinois, L=Chicago, O=Trustwave Holdings, Inc., CN=Trustwave Global ECC P256 Certification Authority|C=US, ST=Illinois, L=Chicago, O=Trustwave Holdings, Inc., CN=Trustwave Global ECC P256 Certification Authority|B49082DD450CBE8B5BB166D3E2A40826CDED42CF|2017-08-23|2042-08-23|0D6A5F083F285C3E5195DF5D|/etc/ssl/certs|Certificate Sign, CRL Sign
C=US, ST=Texas, L=Houston, O=SSL Corporation, CN=SSL.com EV Root Certification Authority RSA R2|C=US, ST=Texas, L=Houston, O=SSL Corporation, CN=SSL.com EV Root Certification Authority RSA R2|743AF0529BD032A0F44A83CDD4BAA97B7C2EC49A|2017-05-31|2042-05-30|56B629CD34BC78F6|/etc/ssl/certs|Digital Signature, Certificate Sign, CRL Sign
C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA|C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA|0FF9407618D3D76A4B98F0A8359E0CFD27ACCCED|2014-12-01|2039-12-01|76B1205274F0858746B3F8231AF6C2C0|/etc/ssl/certs|Digital Signature, Certificate Sign, CRL Sign
C=DE, O=D-Trust GmbH, CN=D-TRUST EV Root CA 2 2023|C=DE, O=D-Trust GmbH, CN=D-TRUST EV Root CA 2 2023|A55BD8476C8F19F74CF46D6BB6C2798222DF548B|2023-05-09|2038-05-09|6926097E804B4CA0A78C7862535F5A6F|/etc/ssl/certs|Certificate Sign, CRL Sign
C=US, O=AffirmTrust, CN=AffirmTrust Premium|C=US, O=AffirmTrust, CN=AffirmTrust Premium|D8A6332CE0036FB185F6634F7D6A066526322827|2010-01-29|2040-12-31|6D8C1446B1A60AEE|/etc/ssl/certs|Certificate Sign, CRL Sign
C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA CYBER Root CA|C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA CYBER Root CA|F6B11C1A8338E97BDBB3A8C83324E02D9C7F2666|2022-11-22|2047-11-22|4001348CC200000000000000013CF2C6|/etc/ssl/certs|Certificate Sign, CRL Sign
C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA 2|C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA 2|D3DD483E2BBF4C05E8AF10F5FA7626CFD3DC3092|2011-10-06|2046-10-06|21D6D04A4F250FC93237FCAA5E128DE9|/etc/ssl/certs|Certificate Sign, CRL Sign
… 12 of 150 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=details thumbprint=77D30367B5E00C15F60C3861DF7CE13B92464D47
subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage
C=US, O=Google Trust Services LLC, CN=GTS Root R4|C=US, O=Google Trust Services LLC, CN=GTS Root R4|77D30367B5E00C15F60C3861DF7CE13B92464D47|2016-06-22|2036-06-22|0203E5C068EF631A9C72905052|/etc/ssl/certs|Digital Signature, Certificate Sign, CRL Sign
[result_status] UNDECLARED / UNKNOWN

== action=discover where="kind in ssh_cert,ssh_key,openpgp"
occ|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|machine|linux:ssh:/etc/ssh|/etc/ssh|/etc/ssh/ssh_host_yuzu_test_ed25519_key.pub||||0|0
prop|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|container.format|text|ssh_public_key|14
prop|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|file.modified|time|2026-12-07T13:23:56Z|20
prop|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|file.changed|time|2026-12-07T13:23:56Z|20
prop|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|file.birth|time|2026-12-07T13:23:56Z|20
prop|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|key.association|text|unknown|7
prop|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|key.exportable|text|unknown|7
prop|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|4eb7b885057e0ad4d71c206627e62982|key.note|text|key_may_since_have_been_deleted|31
cert|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|ssh_key|ok|-|-|-|-|ssh-ed25519|256|-|-
field|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|ssh.key.type|text|ssh-ed25519|4|11
field|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|ssh.key.bits|int|256|-|-
field|085e1aedfa6ec691d6f37829dc7547b15eac27ee01d3def16c0a10260109577d|ssh.fingerprint|text|SHA256:CF4a7fpuxpHW83gp3HVHsV6sJ+4B097xbAoQJgEJV30|-|-
… 12 of 928 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=scan where="kind in ssh_cert,ssh_key,openpgp"
occ|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|file|scan:/etc|/etc|/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc||||0|-
prop|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|container.format|text|openpgp|7
prop|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|file.modified|time|2025-04-09T22:05:46Z|20
prop|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|file.changed|time|2026-11-27T12:38:31Z|20
prop|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|file.birth|time|2026-11-27T12:38:31Z|20
prop|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|key.association|text|unknown|7
prop|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|key.exportable|text|unknown|7
prop|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|5170c427761c8bbedb2d97d6e79baeb9|key.note|text|key_may_since_have_been_deleted|31
cert|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|openpgp|ok|Debian Archive Automatic Signing Key (12/bookworm) <ftpmaster@debian.org>|-|2023-01-21T11:44:21Z|-|rsa|4096|rsa-sha512|-
field|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|openpgp.version|int|4|-|-
field|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|openpgp.fingerprint|text|b8b80b5b623eab6ad8775c45b7c5d7d6350947f8|-|-
field|59dbde1397f8edc4e4aa24829ba36f9583ea5b4480091c34b89dad9e56360a19|openpgp.key_id|text|b7c5d7d6350947f8|-|-
… 12 of 289 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=delete
error|thumbprint parameter required
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=protocols
proto|tls|openssl|both|default|linux.openssl|/etc/ssl/openssl.cnf|ssl_conf|minprotocol|implementation_default
coverage|linux.openssl|file|complete|-|rows=1
coverage|linux.crypto_policies|file|not_attempted|no_system_policy_file|rows=0
coverage|linux.crypto_policies_ssh|file|not_attempted|no_system_policy_file|rows=0
coverage|linux.crypto_policies_ipsec|file|not_attempted|no_system_policy_file|rows=0
coverage|linux.gnutls|file|complete|absent|rows=0
coverage|linux.nginx|file|complete|absent|rows=0
coverage|linux.apache|file|complete|absent|rows=0
coverage|linux.java|file|complete|absent|rows=0
coverage|linux.sshd|file|complete|absent|rows=0
coverage|linux.ssh|file|complete|absent|rows=0
coverage|linux.strongswan|file|complete|absent|rows=0
… 12 of 17 rows shown
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Coverage is a fixed set of sources, and `discover` and `protocols` are not exhaustive.** `list` and `details` read the fixed stores described above. `discover` reads far more, but not other users' login keychains or the user trust domain on macOS, every store of a Windows profile whose hive is not loaded (its file-backed `My` store included), trust roots a Linux distribution keeps outside the directories it walks, application-private bundles, or a certificate held in hardware, a cloud service or a remote store; a source it cannot read is a `coverage` row, never dropped, and presence in a listed store does not prove a certificate is trusted for every purpose. `protocols` is evidence of the sources it reads, not of the device: a `proto` row speaks for the file or key it came from, and software whose configuration the report does not read says nothing. Every protocols parser is built from documentation and constructed fixtures (no capture), `win.winrm`, `win.ipsec`, `mac.profiles` and `mac.managed_prefs` are unsupported for want of one, and the links of a Debian or Ubuntu host with nginx or Apache installed (`sites-enabled`), the Red Hat crypto-policies back-ends, JDK `conf` directories, certbot paths and, on a stock Mac, `/etc/ssh/crypto.conf` (a link both default ssh configurations include, so `mac.sshd` and `mac.ssh` end `inaccessible` with `link_not_followed` and no rows; measured on one macOS 27 host) read `link_not_followed` and end the answer `partial` until #9495 is settled. An OpenSSL `.include` of a directory is read as one file: stock Ubuntu's `openssl.cnf` names two include directories that a stock host lacks, so `linux.openssl` ends `partial` with `named_file_absent`, and the drop-in files inside a directory that exists are not read (#9591). Parser edge cases that fail safe are tracked in #9491, the secret-hygiene residuals of the stage A buffers and the shared XML guard in #9493, the macOS `Data` volume alias in #9494, and `swanctl` and `ipsec.conf` list handling in #9496. SSH and OpenPGP objects are what the lines and packets these decoders accept say: no signature is verified: an OpenPGP key's expiry, usage and revocation are what its self-signatures claim, chosen by the rules in ADR-3010 D9, and "self-signature" means the issuer subpacket names the primary key; a key of another version than 4 and a key a decoder refuses are reported as such (`format_unsupported` or `unreadable_file`) and never as a key; an RFC 4716 or PuTTY public key file opened by name in a key directory is `format_unsupported`, and one reached by the general rule's `.pub` name is sniffed, holds no line that starts with a key type, and is not read and not reported; and no text here says a line is one `sshd` or `gpg` would accept. The `webauthn-sk` certificate signatures of SSH are refused (#6263). A GnuPG keybox's X.509 blobs are `format_unsupported`, and its trust data is not read. SSH key lines in a file that also holds a PEM marker are not read. An armor block with a label other than the public key block is not examined. `key.association` on an SSH public key is `present` only by a file name in the listing. A keybox larger than the read window gives no object and `walk_budget`.
2. **Linux `delete` is coarse and keeps a narrow race.** It removes the first matching directory entry as a whole, so a file holding several certificates goes with its first one, and a symlink is removed without touching its target. POSIX has no unlink by descriptor, so a small window remains between the identity re-check and `unlinkat`, and because identity is inode and link text rather than content, an in-place rewrite of the same file in that window is not detected.
3. **macOS `delete` covers the System keychain only, and the login keychain read is a subprocess.** `SystemRootCertificates.keychain` is sealed by System Integrity Protection and is rejected, and `login` and `all` are rejected for `delete` rather than redirected. The login-keychain read, which `discover` shares, runs through `launchctl asuser` and `sudo -u`, works only because the daemon runs as root today, and the console-owner re-check narrows but does not close the fast-user-switch race.
4. **Degraded reads are disclosed, with two limits.** `list` and `details` report an unopenable or incomplete store, an unreadable file, a timed-out keychain or an unavailable login keychain as a `not_available` row with a `CONSTRAINED` / `PARTIAL` status, except that a Linux host with no `/etc/ssl/certs` returns the header row alone, which looks like an empty store. A `discover` answer is replayable, not a snapshot: a certificate added below a store's cursor floor between two slices is missed, an entry created below a file source's resume point is not visited, a directory over 50,000 names is skipped whole, a cursor does not survive an agent restart, and no answer says that no entry was skipped.
5. **Key answers are metadata, and the samples are filtered captures.** `key.association` is what the store says (Windows key provider information, a macOS private key with the same public key hash), not proof that a usable key exists; `key.exportable` is always `unknown`, and the macOS login keychain and every Linux trust-directory file read `unknown` under `discover` (a `scan` of a keystore answers `present` or `none` from the container's own bags and entries, and `unknown` for a cert9 or when the walk was not whole). File birth time is reported only where the OS reports one. The `discover` samples are filtered captures (see the sample section); the `discover` sections of the Linux and Windows samples are from a later capture than the stamp above them (their `list`, `details` and `delete` sections were not recaptured); the `protocols` section of every sample is from a later capture still (2026-12-05), on the same kind of host as the stamp on macOS (macOS 27.2.1 arm64, euid 501) and on a different host from the stamp on Windows (a native Windows 10.0.26300 host, elevated interactive user) and on Linux (an Ubuntu 26.04.1 x86_64 virtual machine, euid 0); the macOS sample was captured unprivileged, so the login-keychain read degrades in it, and the `YUZU_CERTIFICATES_SYSTEM_KEYCHAIN_PATH_OVERRIDE`, `YUZU_CERTIFICATES_ROOT_KEYCHAIN_PATH_OVERRIDE`, `YUZU_CERTIFICATES_CONSOLE_USER_OVERRIDE`, `YUZU_CERTIFICATES_CONSOLE_OWNER_UID_OVERRIDE` and `YUZU_CERTIFICATES_LOGIN_KEYCHAIN_READ_FAIL_OVERRIDE` environment variables redirect or simulate those reads for unit tests and must never be set in production; `delete` ignores the keychain path overrides.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/certificates/src/certificates_contained.hpp` · `agents/plugins/certificates/src/certificates_discover.hpp` · `agents/plugins/certificates/src/certificates_discover_linux.cpp` · `agents/plugins/certificates/src/certificates_discover_macos.cpp` · `agents/plugins/certificates/src/certificates_discover_win.cpp` · `agents/plugins/certificates/src/certificates_file_leg.hpp` · `agents/plugins/certificates/src/certificates_keystore_bks.hpp` · `agents/plugins/certificates/src/certificates_keystore_java.hpp` · `agents/plugins/certificates/src/certificates_keystore_nss.hpp` · `agents/plugins/certificates/src/certificates_keystore_pkcs.hpp` · `agents/plugins/certificates/src/certificates_linux_store.hpp` · `agents/plugins/certificates/src/certificates_macos_parsers.hpp` · `agents/plugins/certificates/src/certificates_p11kit.hpp` · `agents/plugins/certificates/src/certificates_plugin.cpp` · `agents/plugins/certificates/src/certificates_scan.hpp` · `agents/plugins/certificates/src/certificates_scan_linux.cpp` · `agents/plugins/certificates/src/certificates_scan_macos.cpp` · `agents/plugins/certificates/src/certificates_scan_win.cpp` · `agents/plugins/certificates/src/certificates_ssh_openpgp.hpp` · `agents/plugins/certificates/src/certificates_win_blob.hpp` · `agents/plugins/certificates/src/protocols_action.hpp` · `agents/plugins/certificates/src/protocols_legs.hpp` · `agents/plugins/certificates/src/protocols_linux.cpp` · `agents/plugins/certificates/src/protocols_macos.cpp` · `agents/plugins/certificates/src/protocols_model.hpp` · `agents/plugins/certificates/src/protocols_parsers_ipsec.hpp` · `agents/plugins/certificates/src/protocols_parsers_servers.hpp` · `agents/plugins/certificates/src/protocols_parsers_ssh.hpp` · `agents/plugins/certificates/src/protocols_parsers_tls.hpp` · `agents/plugins/certificates/src/protocols_reader.cpp` · `agents/plugins/certificates/src/protocols_win.cpp`
- Definitions: `content/definitions/certificates.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_certificates.hpp`
- Tests: `tests/test_certificates_definition.py` · `tests/test_certificates_no_key_material.py` · `tests/unit/test_certificates_discover.cpp` · `tests/unit/test_certificates_discover_legs.cpp` · `tests/unit/test_certificates_discover_local_dispatcher.cpp` · `tests/unit/test_certificates_keystore_java.cpp` · `tests/unit/test_certificates_keystore_misc.cpp` · `tests/unit/test_certificates_keystore_pkcs.cpp` · `tests/unit/test_certificates_linux_store.cpp` · `tests/unit/test_certificates_macos.cpp` · `tests/unit/test_certificates_macos_actions.cpp` · `tests/unit/test_certificates_protocols_action.cpp` · `tests/unit/test_certificates_protocols_legs.cpp` · `tests/unit/test_certificates_protocols_local_dispatcher.cpp` · `tests/unit/test_certificates_protocols_parsers_ipsec.cpp` · `tests/unit/test_certificates_protocols_parsers_servers.cpp` · `tests/unit/test_certificates_protocols_parsers_ssh.cpp` · `tests/unit/test_certificates_protocols_parsers_tls.cpp` · `tests/unit/test_certificates_scan.cpp` · `tests/unit/test_certificates_store_honesty.cpp` · `tests/unit/test_certificates_x509.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/9309-certificates-discover-stores.added.md` · `changelog.d/9309-certificates-protocols.added.md` · `changelog.d/9309-certificates-restricted-tier.changed.md` · `changelog.d/9309-certificates-scan.added.md` · `changelog.d/9309-certificates-ssh-openpgp.added.md`
<!-- END GENERATED -->
