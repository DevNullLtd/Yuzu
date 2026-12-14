# Resource ledger: #7815 (SSE stream revalidation)

Base: Gate 1 table at 485b02f0e7, updated for the fix commits up to 3c994c5f73.
cpp-safety judged the ledger complete at 485b02f0e7 and reported no new raw resources in its later passes (a472aae6c3, 2c31dbfe01, and at 954dd971bb: no new raw resource boundary; at 551e580772: ledger unchanged, session copies and credential ids owned by value).

| Resource | Owner | Acquire | Release |
|---|---|---|---|
| `shared_ptr<const StreamAuthorityApi>` | ServerImpl wiring and each provider closure | `make_stream_authority_api` in `server.cpp` | refcount; callables hold `AuthRoutes&` and `MetricsRegistry*` borrows that must outlive the HTTP workers |
| `shared_ptr<const httplib::Request>` attach request copy (holds credential headers) | watch recheck closure and provider state | after gate and lease, before bus subscribe | with the provider closure |
| `StreamCloseInfo::request` (809d7fe0b8: shared ownership, was a raw borrow) | the close info and the watch closure share the copy above | per stream | refcount |
| `StreamAuthorityWatch` state | provider closure (`shared_ptr`) | attach | with the provider |
| StreamBudget lease, bus subscription | existing RAII and `noexcept` releaser | unchanged | releaser; before it is installed, `UnwindGuard` on all three routes (f1e8ac29bd, separate try blocks 5b4bbe56e2) |
| `SseSinkState` queue batch | provider pass (swap under mutex); remainder requeued when a check falls due | per pass | scope exit; queues capped at 500 (legacy) and 1000 (dashboard) frames, not bytes |
| `AuditProbeScope` injected session | thread_local scope object | `fleet_read_for_stream_recheck` | scope destructor restores the outer value |
| thread_local closing predicate | RAII scope in `stream_authority_api.cpp` | per recheck | restored on return and throw |
| `set_recheck_gate_hooks_for_test` hooks (`std::function`, test only) | the seam object | tests, before streams run | with the object; unsynchronised |
| Browser retry timers and `EventSource` objects (`instruction_ui.cpp`, `static/yuzu-operate.js`) | page script | on a close or renew | teardown in the page script (`clearTimeout` seen in `yuzu-operate.js`; drawer teardown not re-checked for this ledger), or page unload |
| Session confirmation age (0b573a6d41): optional `std::chrono::milliseconds*` out-parameter of `validate_session`, plus value fields and time points in the watch | caller's stack, watch state | per recheck | scope exit; borrowed pointer not retained (cpp-safety: no new state beyond plain values) |
| Dropped-frame counter pointer and `on_dropped` watch hook (9a7db40386, 809d7fe0b8) | metrics registry owns the counter; the watch holds the hook | attach | with the registry and the provider |
| `request_pin::Pin` (one credential per request): a `Session` copy and its credential id, `thread_local` | the httplib worker thread | first successful resolution inside a request scope | `end_request` from `finish_step_up_pass` (post-routing), the next `begin_request` (pre-routing), or `RequestScope` in `TestRouteSink`; `first_actor()` lends a pointer that callers copy at once |
| Request credential pin (373c181c30): thread_local scope holding an owned `Session` copy | request credential pin | pre-routing, or `bind` | post-routing, or the next pre-routing (a non-server `bind` caller leaves it: saf-9, open) |

No new thread, file descriptor, handle, SQLite or OpenSSL object, or subprocess.

Sanitizers: at 3c994c5f73 the coordinating session reports TSan and ASan/UBSan clean on the stream, session, pin and step-up tags, and server plus docs suites 259/259 with 0 PG skips. Not re-run for this ledger.
