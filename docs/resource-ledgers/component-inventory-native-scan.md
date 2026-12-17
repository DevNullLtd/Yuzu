# Resource Ledger: components plugin (`native` action: shared libraries, Linux and macOS legs)

What the `native` action adds to `agents/plugins/components/` and to the server. It reuses
every owner of the Java scan (`component-inventory-java-scan.md`): the directory descriptor and
`DIR*` (`ScopedDir`), the per-candidate file descriptor (`ScopedFile` inside the `FileView`), the mount
table snapshot and the `try/catch(...)` at the plugin ABI seam. It adds no new owner of its own; every path (normal return, early return, `bad_alloc` unwind) releases exactly
what is listed.

## Bounds (one `native` run)

- **Walk:** at most 2,000,000 directory entries and 43 seconds of walking in a 45 second slice (one
  deadline for the walk and the file reads, checked between directories and between files; a blocked
  read is not interrupted), 32
  directory levels, 50,000 entries per listing, 3,000 rows per application folder, **5,000 rows in
  all**. The walk does not enter an excluded directory (macOS `/usr/local/Cellar`,
  `/opt/homebrew/Cellar`); each is counted, not silently skipped.
- **Per library:** one open, then only header reads through that descriptor, never the whole file,
  made by the shared binary header readers (`agents/shared/binary_header_*.hpp`, added by PR #8284). Their ceilings apply: at most 128 ELF
  program headers of exactly the format's own entry size, 4,096 dynamic entries (64 KiB), and for
  Mach-O at most 16 fat slices, 1,024 load commands in at most 512 KiB, plus a per-reader budget of
  4 MiB and 4,096 reads. The plugin keeps a 255-byte name cap on top. A count or size past a bound is
  `unreadable` for a library, or a file whose type was never stated, and no row for a file whose header
  states a non-library type; never a partial answer.
- **Memory:** the buffers are `std::string` values owned by the readers' frames, freed at return. Worst
  case for one file is the 4 MiB read budget; the rows are bounded by count (5,000) and hold paths of at
  most 32 levels. No allocation persists between runs.
- **No subprocess, no thread, no socket, no temp file, no mapped file, no `FILE*`.** The plugin
  context pointer is the one stored in `init` and cleared in `shutdown`, as for `scan`; `native`
  writes no heartbeat key.

## Server side

- **No kill-switch row is written at boot.** `native` is on by default, so no
  `components.native` row exists in `plugin_config_store.kill_switches` unless an operator sets
  one through the existing kill-switch route; that write is the plugin-config store's own and adds no
  owner here.
- **No new table, index, migration, metric, thread or background job.**
