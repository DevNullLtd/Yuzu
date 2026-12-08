# Resource ledger: certificates.scan keystore password by reference (range 96a82208d1..ae7bf53fed)

Policy-floor-scan: 0 hand-written cleanup lines (2 inside PlainDeleter, skipped). Paths under agents/plugins/certificates/src.

| Resource | Owner | Acquire | Release | Transfer | Failure cleanup |
|---|---|---|---|---|---|
| Password pointer (`const char*`, agent-owned) | borrowed; the agent's `CommandSecrets` bag, wiped by `WipeCommandSecretsOnExit` (agents/core/src/agent.cpp) when `execute` returns | certificates_plugin.cpp `run_slice_action`, the one `yuzu_ctx_get_secret` call | agent wipe at scope exit | by value into the `make_plan` closure and the `scan_parser` closure; no copy, no static, no thread_local, no member | none held |
| UTF-16BE form of the password (JKS, JCEKS digest) | `std::unique_ptr<unsigned char, detail::PlainDeleter>` (length mandatory) | certificates_keystore_pkcs.hpp `verify_java_integrity`, `OPENSSL_utf82uni`, owner built on the next statement | PlainDeleter: `OPENSSL_cleanse(p, length)` then `OPENSSL_free` | none | every `continue`/return/throw path (owner already built) |
| Java digest `md` | `std::string` + `cd::WipeOnExit wipe_md` | same function | scope exit | none | wiped on throw |
| BKS derived key and HMAC value | `std::string` + `cd::WipeOnExit` each (`wipe_key`, `wipe_mac`) | `budgeted_bks_mac` | scope exit | none | wiped on throw |
| `EVP_MD_CTX` | `unique_ptr<MdCtxDeleter>` | `verify_java_integrity` | `EVP_MD_CTX_free` | none | deleter |
| Decrypted PKCS#12 safe | `scratch` + `WipeOnExit` (and per attempt); OpenSSL copy by `unique_ptr<PlainDeleter>` | `budgeted_decrypt` | scope exit / deleter | copied to `scratch` | wiped on throw (unchanged) |
| `ctx_` (`YuzuPluginContext*`) | borrowed; the agent holds it for the process lifetime | `init` | not owned | read on the execute thread only | none |
Gap recorded: finding qe-01 (no test or gate pin for the md/mac/key wipes or the PlainDeleter body).

Re-derived at the fix head 1474cce55c (tree e51abe49bc): the fix diff adds no resource and no production C++ line beyond two comments (certificates_keystore_pkcs.hpp:319-320, certificates_scan.hpp:352-353). policy-floor-scan over ae7bf53fed..1474cce55c: 0 lines. Gap qe-01 closed by 03720f7740: wipe_guard_findings pins `wipe_md` (:326), `wipe_key` (:353), `wipe_mac` (:355) and the cleanse-then-free of PlainDeleter (:295-296).
