- **`files` search coverage states what was and was not searched (#10565, #11038).** The answer that ends a
  search with `mount_table_changed` names a mount refused since the earlier slice, and the cursor carries the
  count of volumes and refused mounts past the 64 of a plan. When case is ignored, a root that a refused mount
  holds is refused, and a firmlink pair under a searchable local mount is looked up. Each mount point has one
  refused row per reason. A local mount that a search enters, on its own device below a root typed in another
  case than the mount table, leaves no gap, and a data-volume spelling of a share is a gap where it is listed,
  with no row of its own. `certificates` and `imprint` name that spelling as a network mount they do not enter.
- **`files` gap rows name their cause (#10565, #9925).** Names of a file that the slice deadline or a stop cuts
  on the NTFS file records read `slice_cut`. The first gap of each cause is never left out for the number of
  gaps.
- **Volume planning stops when asked (#11170).** The `files` search, the `certificates` walk and the `imprint`
  pass stop while the volume plan is built, overlay option reads are charged to the plan's step budget, and a
  `certificates` walk whose mount plan is cut reports `walk:mounts` as partial with `walk_budget`. A walk with
  no mount plan writes a `walk:disks` row that says why no disk is walked, and a resumed disk slice whose plan
  the deadline ended answers `busy` with its cursor.
