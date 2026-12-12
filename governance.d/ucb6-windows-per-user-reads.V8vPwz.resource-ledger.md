# UCB-6 Windows per-user reads Resource Ledger (governance Gate 1)

Production C++ in `3c162cd5ee..49d9c864be`: `agents/plugins/network_config/src/network_config_plugin.cpp`, `network_config_parsers.hpp`; `agents/plugins/printing/src/printing_plugin.cpp`, `printing_parsers.hpp`; `agents/plugins/vuln_scan/src/vuln_scan_plugin.cpp`, `windows_software.hpp`, `macos_software.hpp`; `agents/plugins/echo/src/echo_schema_registry.cpp`; `server/core/src` catalogue and enablement rows (constant tables only).

## Resource Ledger (C++)

- **WinHTTP IE proxy strings (`network_config` `do_proxy`).** `WinHttpGetIEProxyConfigForCurrentUser` fills three `GlobalAlloc` strings (`lpszAutoConfigUrl`, `lpszProxy`, `lpszProxyBypass`). Each is owned by a `GlobalFreeStr` (`std::unique_ptr<wchar_t, GlobalFreeDeleter>`) built straight after the call and before anything can throw; release is the deleter (`GlobalFree`, null-safe); no transfer; a failed call leaves the three null.
- **WNet enumeration handle (`do_mapped_drives`).** `WNetOpenEnumW` -> `WNetEnumHandle` (`std::unique_ptr<void, WNetEnumCloser>`, `WNetCloseEnum` in the deleter), built straight after a successful open; every early return (`fail(...)`, row cap) releases through it. The 16 KiB enumeration buffer is a `std::vector<std::byte>`.
- **`EnumPrintersW` (`printing`).** No new handle: the buffer is the existing `std::vector`; `flags` is passed by value into the `bounded_call_tracked` worker, which owns every buffer it fills.
- **Registry keys (`vuln_scan`).** `UninstallOps::Key` is the existing move-only closing wrapper (`out.put()`); `walk_uninstall_key` holds `root` and each `app` key by value in scope; user hives are opened and closed by `yuzu::win::with_user_hive` (empty profile path: no offline mount, no hive lock). No manual `RegCloseKey` is added.
- **Threads, subprocesses, sockets, FILE*, sqlite, OpenSSL, temp paths, mapped libraries.** None added. The two session actions run inside the existing session helper; the helper's own firewall (`HelperLoop::run_call`) catches every exception a plugin throws and answers `bridge:plugin_exception`, so a plugin throw cannot end the helper.
- **Callbacks.** `walk_uninstall_key` takes an `on_app` lambda that captures `apps` by reference and is invoked synchronously.
