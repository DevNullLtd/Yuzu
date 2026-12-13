# Resource Ledger - outbound close guard and send classifier (#9380)

Range: the branch's diff against `dev` (first half of the outbound transport work). Files: `server/core/src/outbound_close_guard.hpp`, `server/core/src/outbound_send_classify.hpp`, `server/core/src/outbound_send_outcome.hpp` (headers, all new), `tests/unit/server/test_outbound_close_guard.cpp`, `tests/unit/server/test_outbound_send_outcome.cpp`, two mutation scripts under `tests/unit/server/mutants/`, and two lines in `tests/meson.build`. No proto, wire, store, route, flag, metric or plugin-ABI change.

## Summary

Nothing in production includes the new headers, so no resource boundary is live yet. The close guard header defines the owner the transport will use for one fd boundary: a reserved `/dev/null` descriptor that `dup3` re-targets onto the library's socket, one transient AF_UNIX socket in the refusal path, and a bounded wait loop. `outbound_send_outcome.hpp` and `outbound_send_classify.hpp` are pure (value types and a `constexpr` rule) and own nothing. The header adds no `fork`, `exec`, thread or signal handler (docs/darwin-compat.md: the server has zero fork/exec call sites). The tests use raw fds with destructors, three `fork()` children and a process-wide SIGPIPE ignore; each is listed below. The server is Linux-only (ADR-0035), so the header uses `<linux/sockios.h>`, `SIOCOUTQ`, `dup3` and `TCP_INFO` without `#ifdef`.

The descriptor is a raw int and not `ScopedFd` on purpose (docs/cpp-conventions.md, Resource ownership): `dup3` re-targets one number onto each library socket, and its close must follow the library's fd (the J.5 order, `release(close_library)`), which a generic owner cannot express. The guard is itself the RAII owner: copy and move are deleted, the destructor releases, and the release runs once.

## Table 1 - production header (`outbound_close_guard.hpp`)

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| G1 | Reserved descriptor `fd_` (`/dev/null`, `O_CLOEXEC`) | `CloseGuard` (non-copyable, non-movable) | constructor | `release_impl()`, through `release(close_library)` or the destructor | none; `fd()` lends the number to the watchdog only | `reserved() == false` means no client is built and the call is not sent; the destructor is `noexcept` and idempotent |
| G2 | Dup of the library socket (`dup3(library, fd_, O_CLOEXEC)` onto `fd_`) | same | `adopt()` (httplib's `set_socket_options` callback) | closed once in `release_impl()`, after the library's fd (J.5); abortive (`SO_LINGER {1, 0}`) unless the decision is CLEAN | a replacement adopt sets linger on the old dup first, then `dup3` closes it atomically | a failed adopt is sticky (`adopt_failed_`), the library socket is refused, and every later decision is ABORT |
| G3 | Refusal socket `u` (AF_UNIX, `SOCK_CLOEXEC`) in `refuse_connect` | local variable | `socket()` | `::close(u)` on the next line after `dup3(u, library_socket)` | its number is copied onto the library's fd | if no `u` can be made: `shutdown(library_socket, SHUT_RDWR)` fallback, recorded as `refused_by_shutdown` |
| G4 | Library fd (not owned) | the library (httplib client) | n/a | destroyed by `close_library()` inside `release()` | n/a | a destructor-only path cannot call the library; the guard is declared before the client so the client dies first, recorded as `library_close_called` |
| G5 | Watchdog thread | the caller (not in this change) | n/a | must be joined before `mark_clean` | n/a | stated in the THREADS comment; the transport PR owns it |
| G6 | Drain buffer (stack, 4096 B) and receive-queue drain | `drain()` | stack | scope | none | bounded by `kRecvDrainCap` and the single deadline |

## Table 2 - tests

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| T1 | `Conn` (listener, client and server fds) in `test_outbound_close_guard.cpp` | `Conn` destructor | constructor | destructor | non-copyable | a failing `REQUIRE` unwinds through the destructor |
| T2 | Forked children (three cases) | the parent's `run_child` | `fork()` | `waitpid`, `SIGKILL` after a 10 s timeout | the child ends with `_exit(code)`; success is the sentinel 42, never 0 | `RLIMIT_NOFILE` is lowered only in the child; a child that dies silently is not read as success |
| T3 | Process-wide `SIGPIPE` ignore | the process | first use, once | never (process lifetime) | n/a | precedent in `test_healthcheck_probe.cpp`, `test_oidc_provider.cpp`, `test_pg_reachability_probe.cpp` and `healthcheck_probe.cpp` |
| T4 | Loopback sockets in the httplib cases (ephemeral port 0, plain HTTP) | per-case local objects and the fake server's own scope | case entry | case exit | none | no fixed port, no temp file |
| T5 | `test_outbound_send_outcome.cpp` | none (pure: no socket, no file, no thread) | n/a | n/a | n/a | n/a |

## Not covered by this ledger

Sanitizer evidence (ASan and UBSan for the ownership paths, TSan for the guard's thread-adjacent parts) is not part of this fragment and had not been run when it was written. The mutation record is in the `.mutants.md` file with the same stem.
