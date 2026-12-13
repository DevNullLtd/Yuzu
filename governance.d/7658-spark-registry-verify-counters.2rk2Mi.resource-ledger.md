# Resource Ledger: 7658-spark-registry-verify-counters

Every owning boundary the diff adds or changes in C++ (range `8b44515215..c982aa3adf`, cut A of #7658 PR 3: the Registry verification count set). Windows-only code is the `#ifdef _WIN32` body of `agents/core/src/spark_registry.cpp`; it has not been compiled by MSVC.

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `registry_engaged_` (`std::atomic<bool>`, engagement latch) in the Registry mechanism | member of the Registry mechanism, same lifetime as the engine | stored `true` (relaxed) under `mu_` in `commit_locked`, which `watch()` and the sweeper's retry, re-arm and ancestor re-commit all reach with `mu_` held | never reset; destroyed with the mechanism | none | none needed: a plain flag, no resource |
| R2 | `SparkRegistryVerifyStats` (eight `std::uint64_t`) inside `std::optional` in `SparkMechanismStats` | value type returned by `stats()` | filled lock-free in `stats()` from relaxed atomic loads | by-value copy to the caller | copied to the heartbeat emitter | none; `stats()` takes no lock and does not call `debug_counters()` (the engine holds its `mu_` across `stats()`, so a lock would be an ABBA) |
| R3 | Agent emitter writes of eight status tags (`emit_spark_registry_verify_tags` in `spark_heartbeat.hpp`) | caller-owned tag map; the emitter holds no state | per heartbeat, presence witness written LAST | with the map | none | each call runs inside its own `spark_emit_set_contained`, so an exception cannot escape; a partial set is read by the server as rejected |
| R4 | Server `SparkMaxRow` and `accumulate_spark_count_max_set` / `publish_spark_count_max_set` (`spark_count_set_fleet_tags.hpp`) | `std::vector` / `std::array` locals inside the existing `AgentRegistry::recompute_metrics` flow under its existing `mu_` | per sweep | scope exit | none | families are cleared then published at the end of the sweep; a throw earlier leaves the last published MAX frozen (documented limit, RV17) |
| R5 | New server gauge families (ten) in `server.cpp` / `agent_registry.cpp` | the existing metrics registry | describe at boot | process exit | none | none |

No new fd, HANDLE, SOCKET, `FILE*`, SQLite or OpenSSL handle, C-string, mapped library, temp path, subprocess, callback context or thread. The commit-8 test CHECKs in `tests/unit/agent/test_spark_mechanism.cpp` are Windows-only and have never run.
