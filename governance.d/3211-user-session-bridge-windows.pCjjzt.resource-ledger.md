# Resource Ledger: 3211-user-session-bridge-windows.pCjjzt

Range afc0db962e24eb34c1af4df930ccb362bb6829e4.. (the user-session bridge, Windows leg), with the gate fixes of the first round. Every resource introduced or modified in the range.

| Resource | Owner type | Acquired | Released | Transfer | Failure/early-return cleanup |
|---|---|---|---|---|---|
| process token HANDLE (own_user_sid) | `PipeHandle` (ScopedWinHandle) | win.cpp:105 | scope exit | none | RAII, every return |
| TOKEN_USER buffer | `vector<BYTE>` | win.cpp:112 | scope exit | SID borrowed inside one expression | RAII |
| SID text (ConvertSidToStringSidW) | `LocalMemory` | win.cpp:96 | scope exit | copied to string | RAII |
| SDDL descriptor (ConvertStringSecurityDescriptor...) | `LocalMemory` | win.cpp:315 | function end | borrowed by SECURITY_ATTRIBUTES (copied by CreateNamedPipeW) | RAII |
| SECURITY_ATTRIBUTES | stack | win.cpp:321 | n/a | none | n/a (inherit FALSE) |
| server pipe HANDLE | `PipeHandle` -> `PipeChannel::pipe_` | win.cpp:322 | `~PipeChannel` | moved into PipeChannel, then `unique_ptr<HelperChannel>` in `Channel::io` | RAII from creation; ConnectOp cancels before it closes |
| ConnectNamedPipe OVERLAPPED + event | `ConnectOp` (`EventHandle`) | win.cpp:331 | `~ConnectOp` (cancel + wait) | none | RAII, every return |
| send/recv events, I/O OVERLAPPED | `EventHandle` members; stack OVERLAPPED | win.cpp:131-132, :197 | dtor; GetOverlappedResult(TRUE) before frame exit | none | RAII; null event -> `closed` |
| pipe mutexes, `closed_` | members | -- | -- | -- | `close()` takes none |
| helper client pipe HANDLE | `PipeHandle` -> local `PipeChannel` | win.cpp:398 | end of `run_windows_session_helper` | moved into channel | RAII; ExitProcess path ends the process |
| owner security descriptor (GetSecurityInfo) | `LocalMemory`; `owner` PSID borrowed | win.cpp:408 | function end | none | RAII; null before wrap only on failure return |
| random pipe suffix bytes | stack `uint8_t[16]` | win.cpp:303 | -- | hex copy | n/a |
| Task Scheduler COM (service, folder, task, definition, principal, settings, actions, action, exec, registered, running) | `ComInit` + `ComPtr<T>` | win_session_task.cpp (worker only) | scope exit, reverse order | none | RAII, every return |
| BSTRs (name, argument, path, users, no_limit) | `BStr` | same | scope exit | copied by callee | RAII |
| SAFEARRAY (task argument) | owned by `VariantOwner` once `vt/parray` set | :124-128 | `VariantClear` | none | RAII; null returns before ownership |
| descriptor BSTR in VARIANT | `VariantOwner` | :215 | `VariantClear` | none | RAII |
| single-flight slots | process-lifetime singletons (`new_slot()`) | static init | never (by ADR-3008 design) | none | n/a |
| detached worker captures | by-value copies | win_session_task.cpp / win_account_sid.cpp | worker end | n/a | n/a |
| account lookup buffers, SID string | `vector<BYTE>`, `wstring`, `unique_ptr<wchar_t, LocalFreeString>` | win_account_sid.cpp:81-93 | scope exit | copied | RAII |
| argv (CommandLineToArgvW) | `unique_ptr<LPWSTR, LocalFreeDeleter>` | helper_win_main.cpp:41 | scope exit | none | RAII |
| `Impl` | `unique_ptr<Impl>` in `SessionBridge` | ctor | `~SessionBridge` after `stop()` | none | stop() joins first |
| timer thread | `Impl::timer` | ctor (session_bridge.cpp:1677) | `stop()` join :1737 | none | joined on every exit path via `~SessionBridge` |
| reader thread per channel | `Channel::reader` | acquire :581 (under `mu`, before publication) | `Channel::shut()` / `~Channel` | none | channel dtor joins; no Channel is destroyed under `smu` (`step_streams` clears `cancels` before it takes `smu` again) |
| per-call target threads | local `vector<thread>` | call() :452 | joined :461-462 | none | `run_target` noexcept; failed spawn runs inline |
| `Channel` | `shared_ptr` (map, call threads, `cancels`/`overdue`/`gone`); `weak_ptr` in `MemberRun` | acquire :541 | last owner | shared | reader holds no shared ownership (raw `Channel&`) |
| `by_run` raw `Channel*` keys | map in `smu` | start_member :1324 | reader exit erases all of a channel's keys :1146-1159 | none | exception inside that loop would leave stale keys (negligible: needs bad_alloc) |
| process router `g_session_router` | `atomic<SessionBridge*>` | set_session_router | `stop()` CAS to null | none | bridge outlives route() callers (Agent member order) |
| `descriptors` / `BridgePlugin.descriptor` | borrowed plugin pointers | ctor | never dereferenced after stop | none | plugins unload after the pool join |
| `IJournalStore&`, `MetricsRegistry&`, `ClaimRecorder` -> raw `CommandDedupStore*` | borrowed | start_session_bridge | timer joined before they die | none | relies on ScopeExit `stop_session_bridge()` (verified) |
| mutexes/cvs (`mu`, `smu`, `Channel::mu`, `send_mu` timed, `join_mu`) | members | -- | -- | -- | ordering verified, no lock across plugin code |
| KV records (`__bridge__` namespace) | `IJournalStore` | write_record_locked | purge | none | one `set()` per record |
| helper loop | `shared_ptr<HelperLoop>` | session_helper.cpp:537 | last worker | held by each worker lambda | outlives workers |
| helper reader thread | `HelperLoop::reader_` | :244 | `reader_.join()` :275 | none | early returns (:225-237) precede its creation |
| helper workers | `list<Worker>` (thread + done flag) | spawn :359 | joined :280 or moved to `HelperExit::workers` | caller joins, or ExitProcess | every path handled |
| `YuzuStreamContext` | `shared_ptr` in `runs_` and the job lambda | on_stream :468 | after the worker returns | raw pointer to plugin during the run only | CPS-6 (cancel callback armed after return) |
| in-memory KvStore | `unique_ptr<KvStore>` | load_plugins :174 | `~HelperLoop` (after plugins) | borrowed by contexts | member order verified |
| loaded plugins (mapped library) | `PluginHandle` in `LoadedPlugin` | load_listed | `~HelperLoop` | moved from the load result | skipped/failed ones unload with `result` |
| plugin file handle (hash + load) | `ScopedHandle` / `ScopedFd` + Linux keepalive in `LoadState` | load_file | scope end / `~LoadState` | fd moved to keepalive | every `return` path covered |
| WIN window (form + panel + controls) | `WindowGuard` (RAII) | interaction_form_win.cpp:624 | guard dtor `DestroyWindow` | none | every return in `run` |
| cancel callback registration | `WindowGuard::hooked` | :649 | guard dtor clears it first | none | blocks until a running callback returns |
| HFONT | `FormState` dtor; swap in `on_dpi_changed` | :634, :316 | dtor / :324 | none | RAII owner (hand-written dtor) |
| HDC (relayout) | `FontSelection` (RAII: GetDC and SelectObject, then SelectObject back and ReleaseDC) | interaction_form_win.cpp (`relayout`) | scope exit | none | RAII on every path, a throw from the layout included |
| window class | process-lifetime; `release_form_resources()` on plugin shutdown | :144 | :680 | none | unregister fails harmlessly if a window exists |
| GWLP_USERDATA `FormState*` | window slot | NCCREATE | NCDESTROY zeroes | none | `st` outlives window (WindowGuard first) |
| notify window + tray icon | `NotifyWindow` and `NotifyIcon` (RAII, declared window first so the icon goes first) | interaction_plugin.cpp (`platform_notify`) | scope exit: `NIM_DELETE`, then `DestroyWindow` | none | RAII on every path; a failed delete is best effort |
| shared icon (LoadIconW 32516) | system-owned | :262 | none needed | none | n/a |
| `call_epoch` | `atomic<uint64_t>` in `Impl` | ctor | `~Impl` | none | moved by `release_calls()`, read by `exchange()`; no ownership |
| `Channel::loaded` (the helper's HelloAck names) | `vector<string>` in `Channel` | acquire, before the channel is published | `~Channel` | none | set once, never changed after |
