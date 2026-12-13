- **Agent core can hash a file a caller already holds open, bounded and cancellable.** A new agent-core
  function (`hash_file_handle_bounded`, ADR-3008) computes the SHA-256 of the content behind a Windows
  file handle without moving the caller's file position: it re-opens the file once with the data right
  and reads it in 64 KiB chunks under a deadline the caller sizes with `handle_hash_deadline` (2 s plus the
  size at 4 MiB/s, clamped to 30 minutes) and a caller-held cancel flag. One hash runs at a time: a second
  call answers `Busy` at once. A directory, a device, a link and a cloud placeholder are refused before any
  data-right open, and a file that changed during the read answers `changed` with no digest; every other
  failure keeps its own typed cause (a sharing violation, an access refusal, a read error) with the OS
  code. The call enables no privilege, logs nothing per file, adds no action or setting, and no plugin
  calls it yet; on other platforms it answers `unsupported`. A lexical gate refuses a plugin that names it.
  The deadline constants keep at least a 4x margin over one measurement on an idle Windows host (slowest
  healthy rate 51 MiB/s, slowest healthy 1 MiB call 21 ms, debug build, warm files); cold files, a loaded
  disk and paths outside the antivirus exclusion are not measured, and ADR-3008 records what is covered.
