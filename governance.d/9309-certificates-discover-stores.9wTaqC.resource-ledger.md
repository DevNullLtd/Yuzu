# Resource Ledger: certificates discover, stores

Range: `5c87996cc2..d12f720f46` (branch `feat/cert-discover-stores`, issue #9309, ADR-3010), as built at `d12f720f46`.

Recorded by: Doomgoose

## Summary

The diff adds a `discover` action to the certificates plugin. Windows system stores are read through two new agent-core exported reads (`read_cert_store_names`, `read_cert_store_page`) and macOS keychain pages, the keychain search list and trust settings through three more, each on the ADR-3008 single-flight driver with its own never-destroyed slot. Linux trust roots and p11-kit directories are read through the existing bounded content reader and the shared ordered walker. Shared headers decode certificates (an in-tree DER walker plus a libcrypto cross-check) and provide a sealed HMAC cursor.

It adds no plugin-owned thread, no `RegLoadKey` or hive load, no `CryptAcquire*`, `NCrypt*` or `BCrypt` call, no SQLite, socket, `FILE*`, temp file or allocated C string (all text is `std::string`), and no private-key API. The only subprocess is the existing macOS login-keychain argv hop, called from a new place and deadline-bounded by the agent-core runner. Every row below is owned by an RAII type except the intentionally leaked single-flight slots; `win_cert_store_read.cpp` `collect_store_name` can throw inside a Win32 callback and the key-bearing buffer wipe covers only the PEM branch (both recorded in the ledger fragment).

## Table 1: owned resources

| resource | owner type | acquired | released | transfer | failure cleanup |
|---|---|---|---|---|---|
| HCERTSTORE (Windows) | `OpenStore` (copy-deleted RAII, worker stack) | `CertOpenStore(SYSTEM_W, READONLY\|OPEN_EXISTING)` in `read_page_raw` | `~OpenStore` calls `CertCloseStore(h,0)` on the worker thread | none; the caller gets copied `CertStorePage` only | a null handle sets `open_error` and the destructor skips it |
| PCCERT_CONTEXT `current` | `OpenStore` member | `CertEnumCertificatesInStore` (frees the previous context) | `next()` at end of pass, `rewind()`, `~OpenStore` (`CertFreeCertificateContext`) | the span into `pbCertEncoded` is borrowed until the next call and hashed or copied before it | an enumeration fault goes to `enum_error`, never a short page |
| `CertEnumSystemStore` callback context (`NameSink`) | stack object of `read_names_raw` on the worker | per call | scope exit | `void*` handed to crypt32 for the call only | the callback allocates with no try/catch |
| property buffers and the `CRYPT_KEY_PROV_INFO` view | `std::vector<uint8_t>` | `CertGetCertificateContextProperty` (sized, then copied) | vector destructor | strings copied before the buffer dies | size failure returns; an over-bound property is length-only |
| temporary wide store name | full-expression temporary | per `CertOpenStore` call | end of call | `CertOpenStore` copies it | n/a |
| `SingleFlightSlot` x2 (names, page); x3 (keychain page, list, trust) | `new SingleFlightSlot`, never destroyed (intentional) | static init | never | an abandoned worker releases through `Releaser` | a `Rejected` admission is released by the driver |
| detached worker threads (five read kinds) | `bounded_call_ex` in agent-core text | per call, one per slot | the worker returns, or stays abandoned | the request is owned by value | `TimedOut` marks the slot abandoned and the next call reads `Abandoned` |
| request-copy lambdas | closure owned by the worker | at call | with the worker | by value | n/a |
| `CertStoreOps` `std::function` closures | worker stack, same frame as `store` | in `read_page_raw` | frame exit | none | n/a |
| `SecKeychainRef` | `ScopedCFRef<SecKeychainRef>` | `SecKeychainOpen` (+1) in `keychain_page_raw` | scope exit | borrowed raw into `values[]` and `private_key_hashes` | an open or status failure returns before use |
| search-list `CFArrayRef`, query `CFMutableDictionaryRef` | `ScopedCFRef` | `CFArrayCreate`, `CFDictionaryCreateMutable` (+1) | scope exit | none | null check then early return |
| `SecItemCopyMatching` result (+1) | `ScopedCFRef<CFTypeRef>` | keychain_read.cpp:364 | scope exit | elements and dictionary values are Get-rule borrowed | error paths return before wrapping |
| `SecCertificateCopyData` `CFDataRef` (+1) | `ScopedCFRef<CFDataRef>` in `certificate_der` | per certificate | scope exit | bytes copied into a vector | empty returns `{}` |
| `private_key_hashes` array, query, result (+1) | `ScopedCFRef` | keychain_read.cpp:297 onward | scope exit | hashes copied into `std::set<string>` | `nullopt` gives `unknown` |
| keychain search-list `CFArrayRef` (+1) | `ScopedCFRef<CFArrayRef>` | `SecKeychainCopyDomainSearchList` | per loop iteration | paths copied | error domains skipped |
| trust-settings arrays (+1) and `SecPolicyCopyProperties` dictionary (+1) | `ScopedCFRef` each | `SecTrustSettingsCopyCertificates`, `...CopyTrustSettings`, `SecPolicyCopyProperties` | scope exit | texts copied to `std::string` | `settings_unreadable` or empty props handled |
| path buffer `char[PATH_MAX]` | stack | `SecKeychainGetPath` | scope exit | copied to `std::string` | length checked against `sizeof` |
| OpenSSL `X509*` (`d2i_X509`, `d2i_X509_AUX`, `PEM_read_bio_X509`) | `X509Ptr` (unique_ptr and deleter) | `cert_x509.hpp` decode paths | scope exit | internal pointers borrowed within the function | every early return is RAII; `ERR_clear_error` on failure |
| OpenSSL `BIO*` | `BioPtr` | per extractor | scope exit | `BIO_get_mem_data` view copied into `std::string` | RAII |
| EVP digest buffers | stack `unsigned char[EVP_MAX_MD_SIZE]` | `EVP_Digest`, `X509_digest` | scope exit | hex-copied | `ERR_clear_error` when MD5 is absent (FIPS) |
| cursor key (32 bytes) | `static DiscoverKey` in the plugin image; copied into `SliceEnv.key` | `RAND_bytes` in `init()` | never wiped | by-value copy | an all-zero or failed draw fails `init` |
| HMAC and keystream temporaries | stack and `std::string` in `sealed_token.hpp` | per seal or open | scope exit | none | `open` returns nullopt before any byte |
| `SliceEnv`, `PlatformCtx`, `Source` closures | by-value captures; `env.request=&req` (stack, valid during `run_slice`) | `run_discover` | return | none | exceptions are caught in `run_slice` (`internal_error`) |
| `FileLeg` (fs ops, `now`, `stop`, `read_chunk`) | copied into the `file_reader` closure | `build_platform_plan` | closure lifetime | `mounts` copied; `PosixFs` held by `shared_ptr<const>` | `table_ok` false makes every root a `read_failed` row |
| `/proc/self/mountinfo` (Linux) | `std::string` from `read_file_no_follow` (fd closed inside, 16 MiB cap) | once per plan | scope exit | parsed to `mounts` | failure refuses all roots |
| Linux trust-root fds | inside `PosixFs` and `read_file_content_chunk` (agent-core ADR-3008 worker owns them) | per walk and read | the worker | bytes returned as `std::string` copies | failure maps to a `read_gap` coverage status |
| file bytes `read.bytes` (key-bearing buffer) | `std::string` in the visit lambda | `rd::read_bounded` | destructor, or `OPENSSL_cleanse` in the PEM branch only | parsed into owning `FileObject`s | the p11-kit, DER and chunk buffers are not wiped |
| `PemScan`, `PemBlock::der`, p11-kit `Object::der` | owning `std::string` and `std::optional<std::string>` | `scan_pem`, `parse` | scope exit | copies | a malformed block gives an empty `der` |
| macOS `/Library/Keychains` listing | local `fs_walk::PosixFs` (copies) | once | scope exit | entries copied | an error becomes a coverage row |
| macOS login-keychain subprocess (`security find-certificate -a -p`) | agent-core runner (`run_bounded_checked`, deadline); output moved into `lk.pem` | per `login()` call | the runner kills at the deadline; pipe fds are runner-owned | `std::string` PEM copy | `!result.ok` gives a degraded `read_failed` |
| Windows profile `My\Certificates` files | read via `read_file_content_chunk` (no link follow, ADR-3008 worker owns the fd) | per file | the worker | `parse_blob` reads a span of the `std::string` and copies into `FileObject` | a truncated element ends the parse and flags a gap |
| Windows HKU listing and profile records | `enumerate_hku_subkeys_checked` and `enumerate_profile_records` (existing, unmodified; they own any HKEY internally) | once per plan | the helper | `names` vector copied | failure gives a `win:profiles` coverage row; no hive is loaded |
| mapped library or link | `crypt32` added to agent-core (build only); libcrypto linked into the plugin | build | n/a | n/a | n/a |
| fd, SOCKET, `FILE*`, sqlite3, BCrypt/CNG, temp path | none introduced (no private-key API; `CryptAcquire*`, `NCrypt*` and `RegLoadKey` absent by grep) | | | | |
