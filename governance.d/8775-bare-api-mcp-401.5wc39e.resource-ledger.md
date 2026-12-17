# Resource Ledger: #8775 (bare `/api` and `/mcp` answered as machine paths)

This change adds no native resource, thread, callback, cast or borrowed view.

| Item | Detail |
|---|---|
| Code changed | Two `path ==` comparisons in `unauthenticated_answer` (`server/core/src/web_utils.hpp`), a `noexcept` function over a `std::string_view` that is read only inside the call and never stored. The return type is an enum, so nothing borrowed escapes. |
| New fd / HANDLE / SOCKET / `FILE*` / SQLite / OpenSSL / BCrypt object | None. |
| Threads, callbacks, subprocesses, temp paths, mapped libraries | None. |
| Manual cleanup | None. |
| Failure path | `respond_unauthenticated` is unchanged. httplib catches an exception in `routing()` and answers 500, and Yuzu installs no server-wide handler, so a failure there refuses and never admits. |
| `server.cpp` | Three comment lines changed in the pre-routing no-session branch. The preprocessed, comment-stripped token stream is byte-identical before and after (equal md5), so no resource or ordering change is possible there. |
