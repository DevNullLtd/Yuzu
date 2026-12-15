# Resource Ledger: 10225-token-rotate-race.KUrcJB

Range `origin/dev..fix/10225-api-token-rotate-flake`. Production C++ change in `server/core/src/api_token_store.cpp`
(`rotate_token_impl`, the human arm of API-token rotation); comment-only changes in `api_token_store.hpp` and
`mcp_server.cpp` (one tool-description literal). No descriptor, handle, socket, `FILE*`, SQLite or OpenSSL object,
thread, mapped library, temp path or subprocess is added.

| ID | Construct | Owner | Lifetime | Failure behaviour |
|---|---|---|---|---|
| R1 | Grace-cache entry (successor raw secret + initiating operator) for `candidate_token_id`, written by `store_rotation_raw` inside the `with_txn_for` callback | `rotation_grace_cache_`, guarded by `rotation_cache_mtx_` (a leaf mutex: no PG call under it) | from the write (under the principal advisory lock, after the successor INSERT and predecessor stamp, before COMMIT) until confirm, sweep, revoke eviction or the elapsed-grace scrub, as before; or until `evict_uncommitted_grace` if the commit is not known to have succeeded | `evict_rotation_raw` `secure_zero`es `raw` before erasing. Every reader reaches the key only through a committed row, under the same principal lock, so an uncommitted entry is never served |
| R2 | `ScopeExit evict_uncommitted_grace` (new) | `rotate_token_impl` stack frame | function scope; runs on every exit, including an exception | calls `evict_rotation_raw(pending_grace_group)` iff the group is set and `mint_committed` is false. `pending_grace_group` is assigned before `store_rotation_raw`, so a throw inside it is still evicted. It takes `rotation_cache_mtx_` in an implicitly-noexcept destructor: adjudicated acceptable by cpp-safety (libstdc++ lock cannot throw here; no self-deadlock; a double evict is harmless) |
| R3 | Local secrets `candidate_raw`, `raw_out`, `cached_raw` | function locals | function scope | scrubbed by the existing `scrub_secrets` guard; the former `grace_raw_out` copy is removed (the cache entry replaces it) |

Pre-existing, unchanged: `store_rotation_raw` builds a temporary `RotationGraceEntry` before `operator[]` allocates,
so a `bad_alloc` there frees an unscrubbed copy (cpp-safety CS-N1; tracked in #10479).

Reviewed by security-guardian (Gates 2 and 8) and cpp-safety (Gate 3): complete.
