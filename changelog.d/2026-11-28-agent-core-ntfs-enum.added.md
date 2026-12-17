- **Agent core can enumerate NTFS file records for plugins.** Three new bounded agent-core reads
  (ADR-3008) return the facts of an NTFS volume, one page of its file records and every name of a
  batch of files by id, each under its own deadline (60 s for a page of file records, whose time
  grows with the unused records it passes, and 5 s for the other two), with decoders for the kernel
  buffers that refuse a malformed one whole and a lexical gate that pins the control codes and rights
  the volume code may use. They return file-record metadata only (ids, attributes, names), never
  volume sectors and never file contents. The reads themselves add no action, setting or privilege;
  `file_search` is the first plugin to call them.
