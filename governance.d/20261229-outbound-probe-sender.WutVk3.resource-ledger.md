# Resource Ledger: the sender's check of an unclear class C send (`d518dd1491..HEAD`)

Production code adds no fd, handle, socket, crypto object, thread, subprocess, mapped library or temp path. Its new
statements hold their results in `pg::PgResult`. The rows below are the test resources of findings CPPS-1 and CPPS-3.
Paths are under `tests/unit/server/`; lines are those of the commit that adds this file.

| Resource | Owner | Acquired | Released | Notes |
|---|---|---|---|---|
| 8 `std::thread` | a local vector under `ThreadJoinGuard` (`test_outbound_request_store_probe.cpp:132`) | `test_outbound_request_store_probe.cpp:535`, one claim race case | joined by the guard on every exit, a throw included | borrow the case's stores, mutex and vector, all declared before the guard |
| 4 `PGconn` | `PgConn` (RAII), one per helper call | `PQconnectdb` at `test_outbound_request_store_probe.cpp:69`, `:77`, `:84`, `:101` | scope exit | not transferred |
| `[&]` callbacks held in a `std::function` of the fake transport or the fake store | the test rig, a local of the case | `test_outbound_request_store_claim.cpp:2117`, `:2166` (`on_request`), `:2173` (`during_send`), `:2217`, `:2271` (`on_outcome_audit`); `test_outbound_request_store_probe.cpp:1998`, `:2048` (`before_mark`); `test_outbound_request_store_resolution.cpp:2208` (`before_mark`); `test_outbound_audit_reconciler.cpp:282` (`before_mark`) | with the rig | borrow locals of the case; called on the test thread, inside the call under test |
| `[&]` audit sinks passed to a service | the service or the reconciler, a local of the case | `test_outbound_request_store_claim.cpp:2235`; `test_outbound_request_store_probe.cpp:1757`, `:2007`, `:2056` | with its owner | borrow locals of the case; called on the test thread |
