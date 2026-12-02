# 8777 unauthenticated-answer pin Resource Ledger (governance Gate 1)

Production-code ledger for `fix/8777-unauth-answer-pin`. Files: `server/core/src/unauthenticated_response.hpp` (new, header-only), `server/core/src/server.cpp` (the pre-routing `if (!session)` block), `tests/unit/server/test_unauthenticated_response.cpp` + `tests/meson.build` (harness).

## Resource Ledger (C++)

- **No** fd, HANDLE, SOCKET, `FILE*`, sqlite object, OpenSSL object, PGconn lease, advisory lock, allocated C string, mapped library, temp-file path, subprocess, shell string, thread, timer or process-static state is acquired or modified by this change.
- **Borrowed lifetimes (the only ownership boundary).** `respond_unauthenticated` takes `const httplib::Request&` and `httplib::Response&` by reference. Both are owned by the httplib handler invocation that calls it and outlive the call; neither is stored, captured or returned. `UnauthenticatedAnswer` is passed by value. `res.set_content` and `res.set_redirect` copy their arguments into the response; the JSON body is a string literal and `home_ui::sign_in_location` returns a `std::string` by value.
- **Callbacks.** None added. The call sits inside the existing pre-routing handler lambda, which already holds the same references.
- **Cleanup.** No manual cleanup; nothing needs RAII wrapping.
- **Tests (harness only).** `test_unauthenticated_response.cpp` builds `httplib::Request`/`Response` objects on the stack per case; nothing is shared between cases and no thread, port or file is used.
