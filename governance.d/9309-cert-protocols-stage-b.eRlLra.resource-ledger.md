# Resource Ledger: certificate protocols, stage B (the wired action)

Range: `3f4c6996c7..4daca3ce4c` (branch `feat/cert-protocols-action`, roadmap PR 3 stage B), as read at `4daca3ce4c`.

Recorded by: Doomgoose

## Summary

The range adds no fd, HANDLE, SOCKET, `FILE*`, `sqlite3_stmt*`, `sqlite3*`, OpenSSL object, BCrypt handle, mapped library, temp path, subprocess or plugin thread. The one new OS resource path is the Windows find by SHA-1 in agent-core; its handles belong to the agent-core worker and the plugin receives copied data only. cpp-safety proved every row below from the code and found no omitted raw resource (finding `cpps-1-const-cast-undocumented` is a cast, not a resource).

## Table 1: owned resources

| resource | owner type | acquired | released | transfer | failure cleanup |
|---|---|---|---|---|---|
| system store handle and the found certificate context (Windows) | `OpenStore` guard in `agents/core/src/win_cert_store_read.cpp`, sole owner, worker thread only | `CertOpenStore` (read-only, existing-only), `CertFindCertificateInStore` in `find_by_sha1_raw` | guard destructor on every return | none: the caller gets a copied `CertStoreFind` (status, win_error, found, id, over_object_bound) | RAII on every return, a null store returns with the error |
| find worker thread and slot `g_cert_find_slot` | the single-flight driver (`detail::new_slot`, process-wide, never freed) | `read_cert_store_item_by_sha1` through `run_bounded_read` | the driver; Abandoned until a blocked worker returns, 5 s deadline | the 20-byte SHA-1 and the store name are copied into the worker lambda | the driver's deadline path; no default argument and no `std::function` in the exported production function |
| certificate file bytes, which may hold a private key block | `std::string scratch` of `run_protocols_slice`, `detail::WipeOnExit` per read | `make_cert_file_reader` moves the reader's text into the caller buffer | zero-filled on every exit of the read (return, throw, out_of_time) | none | RAII wipe; residual (stated): the reader's chunk copies, a failed read's cleared partial and a BOM-erased tail are not wiped (findings `cpps-2-failed-read-wipe-claim-false`, `sg-6-parse-ini-psk-line-copy-not-wiped`) |
| `ResolveMemo` (map, capped at 256), running `Sha256` per source, covered vector, `RowByteBudget` | value types local to the slice | slice start | end of the slice | none | scope exit |
| `Boundaries` closures (capture the refused-mount list and the deadline by value) | the `std::function` members | `make_os_boundaries` once per slice | end of the slice | none | scope exit |
| `run_contained` recovery steps | no owned resource; each step no-throw on its own | n/a | n/a | n/a | exit code 1 and no row when even the trailer cannot be written |
