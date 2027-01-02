# ClusterFuzzLite — continuous fuzzing of Yuzu's untrusted-input parsers

`cflite-pr.yml` builds this directory's `Dockerfile` + `build.sh` on any PR
touching the fuzzed compile closure — the parser families under `server/core/src/`
and `agents/shared/` (the ordered walker, `fs_walk*.hpp`, among them), the components ZIP reader and native-library (ELF and Mach-O) adapter under
`agents/plugins/components/src/`, and the file_search sources under
`agents/plugins/files/src/`, plus `tests/fuzz/`, `.clusterfuzzlite/` and the corpus fetch script (see the
workflow's `paths:`) — and fuzzes **what the PR changed** for a short budget
(code-change mode, ASan). Findings surface as the workflow's SARIF / crash
artifacts — file them as issues; don't fix them inside unrelated PRs.

`cflite-batch.yml` (push-to-dev on the same paths; manual dispatch once the
file reaches `main` — GitHub only offers `workflow_dispatch` for workflows on
the default branch, so the dispatch-only prune is unavailable until then)
grows a persistent corpus in batch mode, publishes the coverage report the
PR job prunes against, and (dispatch-only) prunes the corpus. State lives in GHA
artifacts (`cifuzz-corpus-<target>`, `cifuzz-coverage-latest`, 90-day
retention); a red run auto-files a `cflite-batch-broken` issue. Two accepted
limits, both candidly load-bearing: the coverage artifact is trusted by NAME
repository-wide, so any workflow run in this repo (including an approved
fork-PR run) could upload a shadow `cifuzz-coverage-latest`; the
routine-case ceiling is misdirected pruning and crash noise on a
non-required check. Revisit if the check ever becomes required (tracked on
#3773/#3775). Corpora do not share that limit: the workflows fetch them with
`scripts/ci/cflite_fetch_corpora.py` (#10137), which takes only artifacts from
this repo's own `dev` runs and refuses archive members that leave the target
directory. And PR runs FAIL OPEN (missing/expired corpus → seeds, missing
coverage → keep-all), so a degraded run is distinguishable from a corpus-fed
one only by the notices and warnings on the run. Batch, coverage and prune runs
do the opposite when a stored corpus cannot be fetched: they stop, so that a
corpus grown from seeds never replaces a good one.
The PR job runs the fuzzers with the no-op ClusterFuzz deployment, so the
run step makes no artifact request of its own; because that deployment skips
the crash upload, a failed run uploads `out/artifacts` as the
`cflite-pr-crashes` workflow artifact.

## Current targets (tests/fuzz/)

| Target | Parses | Why it's fuzzed |
|---|---|---|
| `fuzz_preflight_parse` | pipe-delimited plugin output → pre-flight verdicts | agent/plugin-controlled bytes decide go/no-go |
| `fuzz_file_search_cursor` | the file search resume cursor (`fs1:` token) | caller-supplied bytes choose where a walk resumes; a malformed cursor must be refused before any filesystem call; forgery is refused by the `fsv1` token that wraps it |
| `fuzz_file_search_names` | the reversible name encoding of result rows | file names are attacker-chosen bytes and must round-trip exactly |
| `fuzz_file_search_glob` | the leaf-name pattern compiler and matcher | operator patterns meet attacker-chosen file names; matching must stay bounded |
| `fuzz_file_search_regex` | the bounded name regex (compiler and simulation) | a caller pattern meets attacker-chosen file names; the program and step bounds must hold |
| `fuzz_file_search_volume_cursor` | the search's volume cursor (`fsv1` token, wrapping the `fs1:` cursor) | caller-supplied bytes choose which mount a search resumes on; a forged token must be refused before any filesystem call |
| `fuzz_cert_der` | the DER reader, the certificate walk with its extension records, typed extension decoders and value spans, the opening check of an object over 4 MiB, and certificate-only PEM framing with the windows of an oversize body | a planted file's bytes decide what the agent reads from a certificate; every offset, length and nesting depth is attacker-chosen, and a block with any other label must never be decoded |
| `fuzz_cert_keystore` | the JKS, JCEKS and BKS layout readers of the certificate scan (entry walk, certificate views, the ranges an integrity value covers) | the bytes of a keystore found on disk decide every length, count and string length the reader follows; each must be judged against the bytes that remain, nothing may be allocated from a stated count, and no view may leave the input |
| `fuzz_cert_carried` | the CMS SignedData reader with its signer roles, and the JWK and JWKS reader with the decoder of a key's canonical form | a signed binary's signature, a catalogue file or a key-set file found on disk decides every length, count and nesting depth these readers follow; each must be judged against the bytes that remain, no span may leave the input, and a file with a private key member must yield no key and no certificate |
| `fuzz_cert_relatives` | the pure decoders of revocation lists, OCSP responses, certificate requests, attribute certificates, card verifiable certificates, trust lists and timestamp tokens (with the SignedData content walk under them) and EFI signature lists | a planted file or a firmware variable supplies every tag, length and count these decoders follow; each must be judged against the bytes that remain, nothing may be allocated from a stated count, and the content and certificate spans handed back must stay inside the input |
| `fuzz_cert_cursor` | the sealed cursor of the certificates actions: the seal around the body, the body codec and its bounds, the file position (the position field of a cursor, `decode_file_pos`) with its piece, and the piece suffix of a keyed or indexed position (`split_piece_suffix`) | the token is wholly caller controlled, so the decoder must be total and everything it accepts must be the canonical spelling of what it decodes to; a count or length must be judged against the bytes that remain |
| `fuzz_component_cursor` | the sealed cursor of the components actions (the seal, the body codec and the position it carries) and the operator root parsers of its `root` parameter | both strings are wholly caller controlled, so each decoder must be total, an accepted cursor must be the canonical spelling of what it decodes to, and an accepted root must be absolute |
| `fuzz_mount_entries` | the host's mountinfo table (`mount_entries`), the strict rule (`StrictNetworkMounts`), the strict stream reader (`read_strict_network_mounts_stream`) and the listed stream reader (`read_mount_entries_stream`, with its keep-and-bound rule `keep_mounts`), including a table read in two batches cut at a line end and a stream read cut at any byte | the table is a host file, so each reading must be total on any bytes, count every line as an entry or as malformed, answer a batched read as it answers the whole, keep what an independent working-out of the kept table keeps, and refuse a table with a row the parser cannot take or with no entry |
| `fuzz_ntfs_usn` | the NTFS enumeration output (`FSCTL_ENUM_USN_DATA` records), the hard-link information buffer and the volume-name grammar | lengths, offsets and file names come from the volume and from whoever created a file; each decoder must be total, all-or-nothing and inside its limits |
| `fuzz_deployment_parse` | deployment config fields + content_dist output | operator strings + agent bytes gate the mutating deploy step |
| `fuzz_yaml_scan` | the in-tree YAML-subset scanner | only runtime consumer of `yaml_source`; authorization-load-bearing since #1215 |
| `fuzz_guardian_rule_spec` | Guardian rule bodies + `dangerous_enforce_*` chokepoints | network-supplied specs gate enforce-mode promotion |
| `fuzz_outbound_response` | the outbound REST engine's pack parser and its response evaluator (rules, conditions, extraction, the check request's list, and a job's start answer and poll answer) | a vendor's response body arrives from the network and decides whether a request is recorded as done, refused or uncertain; no body may throw, and an answer the rules could not decide must never read as `delivered` or `rejected` |
| `fuzz_component_zip` | a Java archive's end-of-central-directory record and central directory | a planted jar's bytes decide what the agent reads and lists |
| `fuzz_binary_header_pe` | a Windows executable's headers, section table, resource directory and version resource | any file under a searched root can be handed to the reader, so every offset and count is attacker-chosen |
| `fuzz_binary_header_elf` | an ELF file's header, program headers, notes and dynamic section | same: a planted file decides what the agent reads |
| `fuzz_binary_header_macho` | a Mach-O thin or universal file's headers and load commands | same: a planted file decides what the agent reads |
| `fuzz_binary_version` | the version and product a PE, ELF or Mach-O file declares (the file search `version` and `product` filters), including a file that stops answering or changes mid-read | the agent reads the header of any name-matched file, so a planted file decides what the adapter reports |
| `fuzz_component_native` | an ELF shared object's SONAME and a Mach-O (thin or fat) library's install name | a planted library's bytes decide what the agent reads and lists |
| `fuzz_cert_openpgp` | the whole OpenPGP keyring read of a key file: de-armor, the secret check of every stream, the split into certificates and the decode of each | a planted keyring decides every packet length and count; no range a decode reports may leave the object, and a refusing budget must be said |
| `fuzz_cert_ssh` | the whole SSH key file read (authorized_keys, known_hosts and bare public key grammars) and the decode of each blob | any account can write these files; a line, a base64 token and every length inside a blob are attacker-chosen |
| `fuzz_cert_keybox` | the whole GnuPG keybox read: blob framing, secret check, keyblock split and the decode of each certificate | every blob offset and length comes from the file, and a secret blob must give no object at all |
| `fuzz_cert_p11kit` | the whole p11-kit file read: stanzas, their trust attributes, certificate blocks and the decode of each | a planted trust file decides what the agent reports as trusted or distrusted |
| `fuzz_cert_profiles` | the certificate payloads of configuration and provisioning profiles, through libxml2 | a planted profile reaches libxml2 and the walk over its tree; only certificate payloads may come out, inside every bound |
| `fuzz_cert_pkcs12` | PKCS#12 (a fixed password and a small derivation budget) and DER and PEM PKCS#7, over OpenSSL, and the decode of each certificate | a planted keystore reaches OpenSSL and the safe walk; derivations stay inside the budget |
| `fuzz_cert_nss` | the NSS `cert9.db` read over an in-memory SQLite image | a planted database supplies the schema, the pages and every value; only certificates and their trust may come out, inside the caps |
| `fuzz_cert_protocols` | the nginx, Apache, java.security, swanctl, ipsec.conf, OpenVPN, NetworkManager, wpa_supplicant, ssh config, IIS, EAP profile, openssl.cnf, GnuTLS and crypto-policies parsers | the files can be written by a local account; every field must stay inside its bound and every partial answer must say why |

The container needs no meson/vcpkg. A target compiles from in-tree sources, the STL and header-only nlohmann and
spdlog; a full-parser target also links OpenSSL, SQLite or libxml2. `build.sh` compiles those three from the pinned
source archives the Dockerfile fetches (SHA-256 checked), with the toolchain flags, so the libraries are instrumented
like the targets. The same harness sources build two ways:

- `build.sh` (here) — direct `$CXX` compile against `$LIB_FUZZING_ENGINE`.
- `tests/fuzz/meson.build` — `-Dbuild_fuzzers=true` (clang only) for local
  work, plus a deterministic seed-replay smoke in the `fuzz` meson suite. It links the vcpkg builds of the libraries,
  which carry no instrumentation: a smoke run of the seeds, not a fuzzing run of the libraries.

**Adding a harness = edit both files** (each has a keep-in-sync banner),
drop 2-3 seeds in `tests/fuzz/corpus/<target>/`, and add the new sources'
family glob to BOTH workflows' `paths:` lists (`cflite-pr.yml` +
`cflite-batch.yml`) — the filters decide whether fuzzing runs at all on a
source change.

## Local loop (macOS: `brew install llvm`, Apple clang has no libFuzzer)

```bash
CC=/opt/homebrew/opt/llvm/bin/clang CXX=/opt/homebrew/opt/llvm/bin/clang++ \
  meson setup build-fuzz -Dbuild_fuzzers=true -Dcmake_prefix_path=$PWD/vcpkg_installed/<triplet>
meson compile -C build-fuzz fuzz_yaml_scan
build-fuzz/tests/fuzz/fuzz_yaml_scan -max_total_time=300 tests/fuzz/corpus/fuzz_yaml_scan
```

Don't commit libFuzzer-generated corpus entries — only hand-named seeds live
in `tests/fuzz/corpus/`.

## Deferred (tracked follow-up)

- `scope_engine.cpp` `yuzu::scope::parse()` and `cel_eval.cpp` — the two
  highest-value remaining parsers; both link RE2 (+abseil), which needs an
  instrumented from-source build in this container. Add via pinned clones in
  the Dockerfile once the harness set has soaked.
- The certificates registry-fed parsers (`parse_schannel_protocol`,
  `parse_schannel_algorithms`, `parse_schannel_suite_order`, `parse_httpsys`,
  `parse_rdp`, `parse_sql_server`): their input is typed registry values, not
  file bytes.
- Dependabot watch on this Dockerfile's `base-builder` digest.

(The batch-fuzzing + corpus-pruning leg shipped as `cflite-batch.yml` —
see above.)

The gateway kTLS handshake NIF (`gateway/apps/yuzu_gw/c_src/`) is fuzzed separately, by `.github/workflows/gateway-ktls-fuzz.yml` and `scripts/ci/gateway-ktls-fuzz.sh`, not by ClusterFuzzLite.
