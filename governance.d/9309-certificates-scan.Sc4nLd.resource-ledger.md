# Resource Ledger: certificates scan

Range: `38cb736724..HEAD` (branch `feat/cert-scan`, issue #9309, ADR-3010 D10).

Recorded by: Doomgoose

## Summary

The diff adds a `scan` action to the certificates plugin: the discover driver over a plan of fixed file roots, with readers for PKCS#7, PKCS#12, JKS, JCEKS, BKS and NSS cert9. It adds libcrypto objects (a private `OSSL_LIB_CTX`, `PKCS12`, `PKCS7`, `EVP_MD_CTX`, a decrypted-safe buffer), an in-memory SQLite connection over a caller-owned image, a POSIX leg shared with `discover`, a Windows leg built from the existing no-reparse walker and the known-folder API, and local buffers that hold key-bearing bytes. It adds no thread, no subprocess, no socket, no `FILE*`, no temp file, no allocated C string, no provider load and no private-key API (`tests/test_certificates_no_key_material.py` names, per file, what each reader may call). A blocking read is the existing agent-core content read.

## Table 1: owned resources

| resource | owner type | acquired | released | transfer | failure cleanup |
|---|---|---|---|---|---|
| private OpenSSL library context (`OSSL_LIB_CTX`) | `std::unique_ptr<OSSL_LIB_CTX, LibCtxDeleter>` in `parse_pkcs12` | `OSSL_LIB_CTX_new` once per PKCS#12 file that decodes | scope exit (`OSSL_LIB_CTX_free`) | borrowed raw into the PKCS#12 decode and the safe decrypt for the call only | a null context returns nullopt; every later early return is RAII. No provider is loaded into it and the global context is never touched |
| `PKCS12*` of the file | `std::unique_ptr<PKCS12, Pkcs12Deleter>` | `ASN1_item_d2i_ex` with the private context | scope exit (`PKCS12_free`) | borrowed by the MAC check and the safe unpack | a failed decode is nullopt with the error queue cleared |
| authenticated-safe stack `STACK_OF(PKCS7)` | `std::unique_ptr<..., SafesDeleter>` | `PKCS12_unpack_authsafes` | scope exit (`sk_PKCS7_pop_free`) | each `PKCS7*` borrowed in the loop | a failed unpack is a `partial\|unreadable_file` gap |
| octets OpenSSL keeps of a plaintext safe | owned by the `PKCS7` above | inside the unpack | `cleanse_octets` after the walk, then freed with the stack | none | cleansed on the success path; a throw frees them uncleansed (disclosed: the file buffer holds the same bytes and is wiped) |
| decrypted safe, OpenSSL copy | `std::unique_ptr<unsigned char, PlainDeleter>` in `budgeted_decrypt` | `PKCS12_pbe_crypt_ex` (private context) | scope exit: `OPENSSL_cleanse` then `OPENSSL_free`, on every path including a throwing copy | copied into the caller's `scratch` | RAII |
| decrypted safe, caller copy `scratch` (key-bearing) | `std::string` owned by the caller of `parse_pkcs12` | `scratch.assign` in `budgeted_decrypt` | `OPENSSL_cleanse` after each safe's walk; `WipeOnExit` at the top of `parse_pkcs12` zeroes it on every exit, a throw included | none | `WipeOnExit` |
| file buffer `read.bytes` (key-bearing) | `std::string` in the file source | `rd::read_bounded` | `cd::parse_and_wipe` (unchanged from `discover`): cleansed after the parse on every path | handed to the parser by reference | scope guard |
| sniff buffer (first 64 KiB of a tier 2 file) | `rd::ReadResult` in the visit lambda | the sniff read | `OPENSSL_cleanse` straight after the magic is judged; never passed to a parser | none | cleansed on the failed-sniff path too |
| second-read buffer (the #9364 control) | `rd::ReadResult` `again` | the second `read_whole` | `OPENSSL_cleanse` after the digest compare; the first buffer is cleansed too on a mismatch | none | straight-line cleanse on both outcomes |
| `EVP_MD_CTX` of the JKS and JCEKS digest | `std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>` in `verify_java_integrity` | `EVP_MD_CTX_new` per candidate | scope exit | none | RAII; `ERR_clear_error` after the digest |
| BKS integrity key (<= 20 bytes) and MAC | stack arrays in `budgeted_bks_mac` | per derivation | `OPENSSL_cleanse` of the key before return | none | the derivation returns before the arrays are used when the budget refuses |
| password candidate text | none owned: `nullptr`, `""` and the one constant `kDefaultPassword` (static storage, a `string_view`) | n/a | n/a | passed to OpenSSL as a C string for one call | no copy of a candidate is made, logged or put in a row |
| `KdfBudget` | value on the stack of `scan_parser`'s closure call (one per file), stop predicate by copy | per parsed file | scope exit | passed by reference to the readers | a refusal is sticky; nothing owned |
| SQLite connection (cert9) | `std::unique_ptr<sqlite3, DbCloser>` (`sqlite3_close_v2`) | `sqlite3_open_v2(":memory:")` per cert9 file | scope exit, before the caller's bytes | the image is the caller's `string_view`, deserialized read-only and not copied | a failed open or deserialize is nullopt; the statement is finalized first (declared later) |
| SQLite statement | `std::unique_ptr<sqlite3_stmt, StmtFinalizer>` | `sqlite3_prepare_v2` | scope exit | none | finalized on every path, including a failed prepare |
| progress-handler context `Budget` | stack value declared BEFORE the connection | before `sqlite3_open_v2` | scope exit, after the connection closes | raw pointer given to `sqlite3_progress_handler` | outlives every callback; the callback never throws (a throwing predicate is a stop) |
| NSS rows copied out (`std::string` blobs) | `NssCert` values | per row | scope exit | moved into `FileObject` | bounded by the 4096-certificate cap |
| JKS, JCEKS and BKS layout views | `std::span` into the caller's bytes (no copy), entries in `std::vector` | per file | scope exit | views are copied into `FileObject` before the buffer is wiped | every length is checked against the bytes that remain before a view is made |
| scan source closures | `cd::Source` holding a `FileRoot` and `FileLeg` by value | `build_scan_plan`, once per slice | with the plan | `FileLeg` copied from the shell's one leg | an invalid root or an unreadable mount table gives a status-only source and opens nothing |
| `/proc/self/mountinfo` (Linux), `/etc/passwd` (Linux) | `std::string` from `read_file_no_follow` (descriptor closed inside, 16 MiB and 4 MiB caps) | once per plan | scope exit | parsed to the mount list and the home list | an unreadable file is a failed source or a status source, never "no mounts" or "no users" |
| macOS network-mount snapshot | `std::optional<std::vector<std::string>>` from `read_macos_network_mounts` (the `statfs` table is freed inside) | once per plan | scope exit | moved into the leg | nullopt refuses every root |
| Windows known-folder strings | `std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)>` in `known_folder` | `SHGetKnownFolderPath` | scope exit, whether or not the call succeeded | converted to a walk path | a failed lookup is nullopt and one `scan:known_folders` row |
| Windows root handle | `yuzu::win::NoReparseHandle` from `open_dir_no_reparse` in `root_state_of` | per root check | scope exit | none | only `absent` is `not_found` |
| descriptors and handles of the walk and the reads | owned inside `PosixFs`, the Windows leg and the agent-core worker (ADR-3008); none by the plugin | per walk and per chunk | the walker or the worker | bytes returned as `std::string` copies | a failure maps to a `read_gap` coverage status |
| plugin-owned thread, SOCKET, `FILE*`, temp path, provider, subprocess | none introduced | n/a | n/a | n/a | n/a |
