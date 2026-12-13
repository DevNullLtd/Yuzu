# UCB-5a Resource Ledger (governance Gate 1)

Range `3c162cd5ee..05b8a649ee`. Production C++ changed: `agents/core/src/session_bridge_mac_rules.hpp`, `session_bridge_route.hpp`, and two comment lines in `session_bridge.cpp`; `agents/plugins/interaction/src/interaction_plugin.cpp` changes comments and one description string.

## Resource Ledger (C++)

No new fd, HANDLE, SOCKET, `FILE*`, sqlite object, OpenSSL object, allocated C string, mapped library, temp path, subprocess, callback context or thread is acquired by this range.

- **`SessionListing::background` (`session_bridge_route.hpp`).** A `std::vector<SessionTarget>` of value types, owned by the `SessionListing` returned by value from `resolve_mac_sessions`; released with the listing. Transfer: moved into `out.background` (`session_bridge_mac_rules.hpp:100`). Failure cleanup: a throwing allocation unwinds the local vectors; nothing is held across the throw.
- **`select_targets` copy of background targets.** Copies into the local result vector `out`, owned by the caller of the call path (`SessionBridge::Impl::call`), which already owns the per-target threads and joins them (unchanged code).
- **Threads, pipes, helper processes.** Unchanged: a background target goes through the existing `run_target`, `acquire` and `start_helper` path, with the same owner and release points as a console target.
