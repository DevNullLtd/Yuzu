# Resource Ledger, #10874 Part B

- Production: no new fd, HANDLE, socket, FILE*, sqlite handle, thread, lock, subprocess or C string.
- std::map<std::string, RetryState> retries in the ledger Application: owned by the Application, freed
  with it or per entry; bounded by failed_ids.
- std::vector<std::string> due: local, per tick.
- GuardianRollback restore: scope guard restoring repush_is_retry_ (captures this; dies in the frame).
- KvStore::get_entry returns an owned copy; its statement is RAII inside KvStore.
- Arm attempts use the existing runtime/io-executor ownership; no new callback context.
- Tests: std::thread ticker joined by ScopeExit; fixtures RAII; DDL via existing ScopedTestSqlite3.

- Added by the governance fix rounds: one std::atomic<bool> and two bools under mtx_; one joined test thread. No new owned resource.
