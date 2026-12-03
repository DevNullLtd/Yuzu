- **`scripts/ensure-erlang.sh` can be sourced from zsh.** Sourcing it from zsh
  (the macOS login shell) used to exit the calling shell, because the
  run-as-a-subprocess guard read zsh's `$0` as the script path; callers had to
  wrap it in `bash -c`. It now re-sources itself under `emulate -R sh` and
  restores the caller's zsh options afterwards. Behaviour under bash is
  unchanged. Two stray Erlang `cover` export files are also removed from
  `gateway/`, and `*.coverdata` is ignored so they cannot be committed again.
