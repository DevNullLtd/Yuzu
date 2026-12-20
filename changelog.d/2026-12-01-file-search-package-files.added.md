- **`files` can report where an installed package's files are (Linux).** The new
  `package_files` action takes one package name and reads the dpkg and rpm databases in one bounded
  agent-core read: the answer lists the package's instances, then the size, modification time and
  extents of each listed regular file. Files are opened and never read, and no file content is read
  or hashed. Database paths are checked before use, a path on a filesystem a file search would not
  walk is never opened, and links are counted and never followed (a top-level `bin` or `lib` link
  reading exactly `usr/<same>` or `/usr/<same>` is read as text and the path is looked up under
  `/usr`). A large
  package is read in pages (`offset` plus the `list` digest); each page's coverage verdict is its
  own. The action is on by default with its own kill switch, is gated like `files.search`
  (`FileRetrieval`, administrator or approval, one approval per call), and its stored rows are ordinary rows, read with
  `Response:Read`. macOS and Windows answer unsupported.
