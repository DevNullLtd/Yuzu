# Resource ledger - #8778 (test + comment only)

No new resource of any kind: no fd, HANDLE, socket, FILE*, sqlite3 object, OpenSSL object, thread,
subprocess, temp path, mapped library or allocated C string.

The new test adds value-type locals (`int asked`, `std::vector<std::string> sent_ids`,
`std::set<std::string>`, a local `yuzu::MetricsRegistry`) and lambdas capturing `asked`, `sent_ids`
and `probe` by reference. All are declared before `loop`, so they are destroyed after it; nothing
runs a callback after `tick()` returns (the loop owns no thread). `probe.on_call` captures `probe`
itself, safe because the lambda lives inside it and `DispatchProbe` is never copied. The Postgres
database, pool and leader elector are existing RAII members of the `DeliveryPg` fixture.

Failure path: Catch2 `CHECK`/`REQUIRE` unwinds in reverse declaration order; the fixture drops the
test database. Production token stream is byte-identical (comment lines only in
`schedule_arming_check.hpp`).
