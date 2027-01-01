- **`files` search coverage states what was and was not searched (#10565, #11038).** A search of more than one
  slice keeps the rows for refused mounts when the mount table changes, and its cursor carries the count of
  volumes and refused mounts past the 64 of a plan. When case is ignored, a root that a refused mount holds is
  refused, and a firmlink pair under a searchable local mount is looked up. Each mount point has one refused row
  per reason. A local mount on its own device below a root typed in another case than the mount table leaves no gap, and a
  data-volume spelling of a share is a gap where it is listed, with no row of its own.
- **`files` gap rows name their cause (#10565).** Names of a file that the slice deadline or a stop cuts on the
  NTFS file records read `slice_cut`. A gap list that is full still holds the first gap of each cause, and the
  per-folder match limit counts only the names that have rows.
- **Volume planning stops when asked (#11170).** The `files` search, the `certificates` walk and the `imprint`
  pass stop while the volume plan is built, overlay option reads are charged to the plan's step budget, and a
  `certificates` walk whose mount plan is cut reports `walk:mounts` as partial with `walk_budget`.
