- **Breaking: the files on the local disks are one plugin, `files`, and what it stores is read with
  `Response:Read` alone.** It carries eighteen actions: `search` and `package_files`, and the path
  actions `exists`, `list_dir`, `file_hash`, `create_temp`, `create_temp_dir`, `read`, `get_acl`,
  `get_signature`, `find_by_hash`, `search_dir`, `get_version_info`, `search_content` (search inside
  one file), `replace`, `write_content`, `append` and `delete_lines`. Definition ids are
  `crossplatform.files.<action>`, the plugin's kill switch, heartbeat tags and result status tokens
  are `files`, and definitions, workflows, schedules and kill-switch rows name plugin `files` and
  these actions.
  **Stored `files` results are ordinary rows**, the file contents that `read` and `search_content`
  return included: with RBAC off (the default) every signed-in user reads them, and with RBAC on a
  holder of `Response:Read` over the device does (the Viewer, Operator and ITServiceOwner roles hold
  it). `Forensics:Read` is not asked to launch a search or a fleet search job, and a job's results
  stay with its creator or an administrator. `search`, `search_dir`, `find_by_hash`, `package_files`
  and the actions that write or sweep a tree need an administrator or an approval. `certificates`,
  `interaction` and the Forensics plugins keep their restricted tier.
  `search_dir` is `search` with `kinds` defaulting to `directories`: the same roots, limits, cursor
  and rows. Both take `regex` (the pattern as a bounded regular
  expression), `max_depth` (1 to 61) and `base_dir`; a `search_dir` slice that did not search
  everything answers `CONSTRAINED`. `find_by_hash` takes `root`, `sha256`, an optional `pattern` and
  a `cursor`: it walks, slices, paces and is approved as `search` is, reports only files with that
  SHA-256 (4 GiB and 120 seconds a file), and names each file it could not judge as a gap.
  `file_hash`, `read`, `search_content`, `replace`, `delete_lines`, `write_content` and `append`
  take an absolute `path` and `base_dir` with no `.`, `..` or doubled separator, and compare the
  two as written (`bad_path`, `bad_base_dir`, `base_dir_outside`). The read or write opens no
  link: a link at any component of the path is `error|link` (`/bin`, `/sbin` and `/lib` are links
  on most Linux distributions, so name `/usr/bin/...`), while the check for the agent's own files
  before it resolves the path, links included. They refuse a file on a network mount, on a FUSE
  mount (`sshfs` and `fuseblk` included) or on a kernel pseudo filesystem such as `/proc` or
  `/sys`; a file that changes while it is read in more than one 1 MiB piece answers `changed`.
  `file_hash` reads the file in the agent with bounded chunk reads on every OS (SHA-256 only,
  10 GiB, 300 seconds); on a packaged Linux agent it therefore hashes root-only files. `read` and
  `search_content` read through the same chunk reads, take at most 100 MB and 120 seconds, and
  write their rows only once the read ended well.
  One bounded agent write makes every change of `replace`, `delete_lines`, `write_content` and
  `append`, holding the target's parent directory: a replacement is renamed over the target, a file
  changed since it was read is left alone (`target_changed`), and a write not answered in time
  reads `deadline_exceeded`. Each takes at most 100 MB. `create_temp` and `create_temp_dir` create
  their entry the same way, and refuse a link anywhere in a `directory` the caller names.
  A kill-switch write that names a plugin or an action no capability row declares is refused and
  nothing is stored. Parameters, refusals and who reads the rows: `docs/user-manual/upgrading.md`,
  "Breaking: the files on the local disks are one plugin".
