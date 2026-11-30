# Resource Ledger: components-daily-sync (components in the daily software sync)

Every owning boundary the range adds or changes in production C++ (agents/core/src/installed_software_v3.{hpp,cpp}, agents/core/src/sync_source_installed_software.{hpp,cpp}, agents/core/src/collection_settings_agent.hpp, server/core/src/plugin_config_store.{hpp,cpp}, server/core/src/software_inventory_store.{hpp,cpp}, server/core/src/server.cpp and the other server files the range touches).

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | Postgres connection lease in `PluginConfigStore::drop_seeded_action_default_off` | pool lease, RAII (`pool_.try_acquire_for(kWriteTimeout)`) | in the method, after the closed-store and scope checks | scope exit | none | early `return false` before the acquire on a closed store or a bad scope; the lease is released on every return |
| R2 | `pg::PgResult` of that DELETE | RAII wrapper | `pg::exec_params` | scope exit | none | status checked, error logged, `return false` |
| R3 | `pg::PgResult` rows of the component read (new `facet_token` column) | existing RAII result | existing query | existing | value copied to `std::string` | `PQgetisnull` checked |
| R4 | collector worker closure in `CollectorState::call_plugin` | `std::function` moved into the existing `bounded_call_ex` detached-worker driver | per dispatch | when the worker ends (it may outlive the caller on a timeout, by design) | owns its `params` vector; the `YuzuParam` C-string pairs borrow from that vector inside the closure, built and used on the worker thread | `catch(...)` gives rc -1; the per-plugin `CollectorWorkers::Ticket` is moved in and released when the worker ends (single-flight per plugin) |
| R5 | agent KV keys (component section token, unknown-total counter) | existing agent KV store | `kv_get` / `kv_set` | none (persistent state) | strings copied | a read failure makes the token unknown, which is never `unchanged` (one full section) |

No new thread type, fd, HANDLE, socket, `FILE*`, SQLite handle, OpenSSL or BCrypt object, subprocess, mapped library or temp path in production code (search of the added lines). Test-only state is `std::atomic<int>` call counters and fake plugin context writes owned by the fixtures.
