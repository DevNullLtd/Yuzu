# PR 8595 scope count resources

The [packet resource ledger](8595-instructions-member-pages.1ampT7.resource-ledger.md) and [refresh ledger](8595-refresh.DIFuFh.resource-ledger.md) describe the shared transaction, page, verification and catalog lifetimes.

- `member_set_owned` borrows the existing pool lease for one query. Its existing `PgResult` now carries the count and clears the result on all exits. The count is parsed while the result lives. The local set owns copies of distinct IDs, discarded on error or moved to the caller on success.
- The regression acquires a private test database through `YUZU_REQUIRE_PG_DB_TPL`. The pool and independent `PgConn` close before clone teardown. The two DELETE statements borrow parameters only for synchronous `PQexecParams`. Each loop-local `PgResult` clears on normal completion or assertion unwind. No resource escapes and no new thread, callback, file or manual cleanup is involved.
