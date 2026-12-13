# Resource ledger - #8731 (per-walk reserved-set cache, filesystem plugin)

No raw OS resource is acquired: no fd, HANDLE, socket, FILE*, sqlite3 object, OpenSSL object,
thread, subprocess, temp path, mapped library or allocated C string.

- `::stat` / `::lstat` fill a stack `struct stat`; nothing is opened. Directory listing uses
  `std::filesystem::recursive_directory_iterator`, an RAII value type, destroyed on every exit path
  of `list_reserved_dir`.
- `WalkCache` is a single-owner stack object, one per walk, declared immediately before the walk's
  `WalkEnv` at both sites and captured BY REFERENCE in `env.is_refused`; the walk takes
  `const WalkEnv&`, runs synchronously on one thread (the plugin starts none) and never copies the
  `std::function`. It holds only value types (`std::optional`, `std::vector`, `std::string`).
- Pointers returned by `lookup` (to `entry_->value` or `refused_`) and `link_index` (to `index_`)
  are valid until the next call on the same cache; `decide_cached` uses each before returning and
  makes one `lookup` per decision.
- A throw anywhere is caught by `path_is_reserved` (`catch (...)` refuses); the cache is left
  consistent because entries are built locally and moved in last.

Failure path: Catch2 unwinds in reverse declaration order; `TempDir` removes fixtures; the lexical
gate pins the wiring sites and the fail-closed statements.
