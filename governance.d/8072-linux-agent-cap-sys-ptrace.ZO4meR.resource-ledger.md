# Resource Ledger: 8072-linux-agent-cap-sys-ptrace.ZO4meR

Range fec254a57a..53bac85172 plus the fixes for this run's findings: `CAP_SYS_PTRACE` on the packaged Linux agent, the `/proc/<pid>` spelling and magic-link checks of the `filesystem` and `ioc` plugins. One new descriptor; no thread, subprocess, `FILE*`, SQLite or OpenSSL object, shell string or temp path.

| ID | Construct | Owner | Lifetime | Failure behaviour |
|---|---|---|---|---|
| R1 | The `openat2(O_PATH, RESOLVE_NO_MAGICLINKS)` descriptor in `crosses_procfs_magic_link` (`agents/shared/local_path_policy.hpp`) | `yuzu::shared::ScopedFile`, constructed from the syscall result | one call, destroyed at function exit | a failed open returns -1, so the owner holds nothing and closes nothing; `errno` is read before the owner is destroyed |
