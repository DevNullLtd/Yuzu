#!/usr/bin/env python3
"""Tripwire: the files plugin's search sources spell no call that reads a matched file's bytes, writes,
syncs or creates a file, except two bounded agent-core reads, each called once in each OS shell: the header
read behind the version and product filters, and the chunk read behind the digest of a `find_by_hash` search,
whose bytes go to the hash and nowhere else; confined_fs's one data-right open keeps its
single caller; the one-approval cover of a multi-slice read keeps its two production callers; and the
approval binding keeps its four wiring points.

PART 1, the plugin sources. "A matched file is read only when a `version` or `product` filter is present,
and then only through `read_binary_version(`; a search never writes a file" is the plugin's first
catastrophic clause (the plugin does write its output rows, through `write_output(`, which is not a file
write). The read is ONE exported agent-core function (ADR-3008: the worker owns every descriptor and handle,
re-opens the file itself and returns copied values), so the plugin sources still spell no open-for-read, no
read and no hash. A unit test sees the pure request value (`fiemap_request()`), not the statement that
copies it into the ioctl, and an open flag set is checked for set bits only (`O_RDONLY` is 0, so a bit test
cannot see a write flag added beside it). Pinned lexically over `agents/plugins/files/src/**/file_search_*`,
`agents/shared/file_search_*` and `agents/shared/win_placeholder_view.hpp` (the thread-scoped cloud-files view
the search worker and the reader share: it holds the placeholder-mode call, so it is scanned too) (comments
stripped), as EXACT spellings, never a `write*` or `read_file*`
prefix, so the plugin's own `write_output(` and `read_file_extents(` do not count:

  - forbidden: `FIEMAP_FLAG_SYNC` (it writes dirty pages back); the open flags `O_RDWR`, `O_WRONLY`,
    `O_CREAT`, `O_TRUNC`, `O_APPEND`; the calls `write`, `pwrite`, `pwrite64`, `writev`, `pwritev`,
    `pwritev2`, `fwrite`, `creat`, `ftruncate`, `fallocate`, `posix_fallocate`; `fsync`, `fdatasync`,
    `syncfs`, `msync`, `sync_file_range`, `sync`; `pread*` and `mmap*`; `fopen`, `fdopen`, `fread`,
    `fgets` and `[io]?fstream`; `readv`, `recv`, `recvfrom`, `recvmsg`; and the shared bounded readers
    of posix_secure_read.hpp (`read_open_fd`, `read_file`, `read_file_at`, `read_file_no_follow`,
    `read_file_no_follow_at`);
  - on Windows the same clause in the same exact-spelling form: the read, write, delete, move, flush, map
    and set-information calls (`ReadFile`, `WriteFile`, `NtReadFile`, `SetFileInformationByHandle`,
    `DeleteFile`, `MoveFile*`, `MapViewOfFile*`, ...), every path-resolving open (`CreateFile*(`, `NtCreateFile`,
    `NtOpenFile`, `FindFirstFile*`: the plugin opens only through confined_fs), the destructive and bounded-read
    members of confined_fs (`unlink_at`, `delete_matching`, `read_file_bounded`, `open_no_reparse`) and its one
    data-right open (`open_file_read_at`, agent core's alone), every data
    access right (`GENERIC_*`, `FILE_READ_DATA`, `FILE_LIST_DIRECTORY`, the write rights, `MAXIMUM_ALLOWED`, the bare
    `DELETE`, ...), the backup and restore privileges and `FILE_FLAG_BACKUP_SEMANTICS`, the process-wide
    `SetErrorMode(` and the process-wide placeholder compatibility switch `RtlSetProcessPlaceholderCompatibilityMode`
    (the thread-scoped `SetThreadErrorMode(` and `RtlSetThreadPlaceholderCompatibilityMode(` are the allowed forms);
  - every `FSCTL_*` and `IOCTL_*` name except `FSCTL_GET_RETRIEVAL_POINTERS` and `FSCTL_GET_EXTERNAL_BACKING`,
    and a count rule over the one allowed pair: `DeviceIoControl(` occurs nowhere, or exactly twice and only in
    file_search_win.cpp, and then each of the two allowed names occurs exactly once in that file (the plugin's
    capability descriptor may still NAME them in its text: a name is not a call);
  - the NTFS reads of agent core a search may make, `read_ntfs_volume(`, `read_usn_enum_page(` and
    `read_file_names_by_id(`: each is named exactly once in scope, in file_search_win.cpp, and there as a
    call, so a second call, a call in another file and a pointer to one are all named. Agent core opens the
    volume and sends the control codes for them (tests/test_win_ntfs_enum_lexical.py pins what that file may
    ask of a volume);
  - the attribute-only file open of confined_fs (agents/core/src/confined_fs_win.cpp, loaded for this one
    check and never for the forbidden list: the primitive itself opens by path and lists directories)
    requests exactly `FILE_READ_ATTRIBUTES | SYNCHRONIZE`, so a handle the leg holds on a matched file has no
    data right and can neither read nor hydrate it, and `FILE_READ_DATA` occurs exactly once in that file,
    in `open_file_read_at`, the one data-right open (its one caller is the agent-core reader below);
  - no `read(` call at all: the mount table is read by read_mount_table (agents/shared/mount_table_read.hpp), which
    the plugin only calls, and a matched file is read by nothing but the two agent-core reads below;
  - exactly one `read_file_content_chunk(` call in file_search_posix.cpp, one in file_search_win.cpp and none in
    any other file in scope, exactly one `digest_content(` call (the shared rule of file_search_os.hpp) and no
    `stream_content`, `read_bounded` or `stamped_chunk`: a search hashes a matched file and never takes its bytes;
  - exactly one `read_binary_version(` call in file_search_posix.cpp, one in file_search_win.cpp and none in
    any other file in scope (not the driver, not a shared file_search_ header): the one bounded header read
    is made where a leg reaches a matched file, once per OS shell;
  - the OS side of the firmlink read (agents/core/src/macos_firmlinks_read.cpp, loaded for this check only) gives
    the pair filter `pair_mounts`, never the list of every mount;
  - the reader's thread environment (agents/core/src/binary_version_read.cpp, loaded for this check and never
    for the forbidden list: it opens and reads by design) still holds the capability raise, the populated-cloud
    directory policy, the exposed cloud-files view and the dataless guard: the worker is a new thread with
    none of the search worker's per-thread state, and a reader that lost one would read a placeholder or
    miss a protected file. Its two fail-closed refusals are pinned with their `unreadable` returns (Linux: the
    capability is verifiably dropped before a byte is read; macOS: the dataless policy took). The raise is
    pinned to open_posix: `ScopedCapRaise` occurs exactly once in the file, as the first statement of
    open_posix, so the capability is dropped before a byte is read or parsed. The
    torn-read check is pinned too: the file names `extract_if_unchanged(` exactly twice (the POSIX and the
    Windows body) and `extract_binary_version(` never, so a body that parses without the second read and the
    stamp question cannot be added;
  - exactly one `read_volume_names(` call, in file_search_win.cpp and in no other file in scope: the one
    bounded listing of the host's volumes is made once, by the all-volumes root's mount reader;
  - exactly one `read_macos_firmlinks(` call, in file_search_posix.cpp and in no other file in scope: the one
    bounded read of the verified macOS firmlinks is made once, by the mount reader of a search of `/` or of
    every volume;
  - the extents request is built as `m->fm_flags = want.flags;` and that is the ONLY assignment to
    `fm_flags` in scope (the value is the pure builder's, which is flags 0);
  - the package probe (package_files) has ONE `fstatat` call, with `AT_SYMLINK_NOFOLLOW`, and the plugin
    reads ONE link's text, one `readlinkat` call on the root descriptor for the merged-usr alias: each by
    exact spelling, once, in file_search_posix.cpp; no other `fstatat*`, `readlink` or `readlinkat` call is
    spelled anywhere in scope. No read rule above is relaxed for either.

PART 2, the cover. `ApprovalManager::covers_continuation` lets one spent ticket cover every later slice of
a read. Its production callers are the MCP `execute_instruction` arm and the file search job runner's one
adapter, `file_search_job_approval_covers` in file_search_job_runner.cpp (owner ruling 2026-12-07); the flag the
MCP arm sets (`approval_covers_continuation`) is read in two places in the same file. Pinned lexically over
`server/core/src` and `server/core/include` (comments stripped): `covers_continuation(` occurs once each in
approval_manager.hpp (the declaration), approval_manager.cpp (the definition), mcp_server.cpp (the MCP call)
and file_search_job_runner.cpp (the job adapter's call);
the bare name occurs 1, 2 (the definition, and a log line that names it), 1 and 1 times in those four files, so
a member pointer or a macro naming it is counted too; the name appears in no other file;
`approval_covers_continuation` is named only in mcp_server.cpp, declared `false` once and assigned `true`
once. A second caller is a security decision: see the #1398 row of .claude/routed-concerns-access-control.md.

PART 3, the data-right open. `confined_fs::open_file_read_at` is the ONE data-right open of the primitive: a
caller judges the file through the attribute-only open first and re-checks the data handle before its first
read, and its one caller is agent core's reader (binary_version_read.cpp). Pinned lexically over every source
under `agents/` (comments stripped): the name occurs only in confined_fs.hpp (the declaration),
confined_fs_win.cpp (the definition) and binary_version_read.cpp. A second caller is an architectural decision
recorded in the confined_fs row of .claude/routed-concerns.md.

PART 4, the approval binding. A first step the server dispatches under an approval carries the reserved
parameter `approval_binding`, which the device uses to answer a one-use start token for a busy or failed
first step (file_search_start.hpp). No unit test reaches these four wiring points, so each is pinned by an
exact count over comment-stripped text (rule id `binding-wiring`): `caller.continuation_binding =` is assigned
exactly once in mcp_server.cpp (the stamp beside the Ticket provenance); `caller.continuation_binding` is named
exactly once in server.cpp (the argument build_classified_command hands the chokepoint); `params.get("approval_binding")`
occurs exactly once in file_search_plugin.cpp (the only read of the parameter); `run_search_call(` occurs
exactly once in file_search_shell.cpp (the wrapper around the live slice). A missing or a second one is named.

PART 5, the frames of one slice. The agent sends a slice's rows in frames of `kOutputFlushThreshold` bytes, and the
server stores one row per frame up to a per-agent cap, so `kSliceRowBytes // kOutputFlushThreshold + 1` must fit
both the store's default and the server setting (rule id `frame-count`). The four numbers are read from their
source lines as products of integer literals; one that cannot be read that way is named.

PART 6, the planner's stop. `build_plan` keeps a defaulted stop for tests, so every call of it under `agents/` must
pass a fourth argument (a stop, or the step budget that holds one) (rule id `plan-stop`), and the calls above it that
hand the stop down are pinned statement by statement (rule id `plan-stop-wiring`).

GREP LIMIT: lexical, and the forbidden list is exact spellings, not the whole class: a write, sync or read
call spelled any other way is not seen. The match open is `PosixFs::match_facts` in agents/shared/fs_walk_posix.hpp,
which opens the leaf through `shared::open_file_no_follow_at` (`kFileFlags` in posix_secure_read.hpp); that
header also holds the scan leg's `PosixFs::open_file` and `pread_range`, so it is outside the scope above, and the facts
tests of that file and `tests/unit/test_posix_secure_read.cpp` (the open flags are read-only, checked with
`O_ACCMODE`) cover it. The gate cannot see a call built at run time, a function pointer to `read`, a
syscall reached by number (the plugin's own `syscall(SYS_ioprio_set)` is one), an aliased store to
`fm_flags` (a pointer to the field, then a store through it) or a byte-wise overwrite of the extent request
(`memset`, `std::fill`, a struct assignment): the request buffer is value-initialised in
file_search_extents_linux.cpp, written by the one counted statement, and the builder's value is pinned by
the unit test of `fiemap_request()`. `--selftest` appends each forbidden spelling, deletes each required
statement and adds a `::read(`, a second `fm_flags` write, a second `covers_continuation(` call, a
member pointer to it and a second `= true` in memory, and requires the gate to name each.

Usage: python3 -I tests/test_file_search_source_tripwire.py [--selftest]
"""
from __future__ import annotations

import importlib.util
import math
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
PLUGIN_SRC = os.path.join("agents", "plugins", "files", "src")
SHARED = os.path.join("agents", "shared")
SERVER_SRC = os.path.join("server", "core", "src")
SERVER_INCLUDE = os.path.join("server", "core", "include")
EXTENTS_LINUX = os.path.join(PLUGIN_SRC, "file_search_extents_linux.cpp")
POSIX_CPP = os.path.join(PLUGIN_SRC, "file_search_posix.cpp")
CONFINED_WIN = os.path.join("agents", "core", "src", "confined_fs_win.cpp")
READER_CPP = os.path.join("agents", "core", "src", "binary_version_read.cpp")
FIRMLINKS_CPP = os.path.join("agents", "core", "src", "macos_firmlinks_read.cpp")
PLACEHOLDER_VIEW = os.path.join(SHARED, "win_placeholder_view.hpp")
# Loaded for the required-statement checks only, never scanned for the forbidden spellings.
PIN_ONLY = frozenset({CONFINED_WIN, READER_CPP, FIRMLINKS_CPP})
APPROVAL_HPP = os.path.join(SERVER_SRC, "approval_manager.hpp")
APPROVAL_CPP = os.path.join(SERVER_SRC, "approval_manager.cpp")
MCP_CPP = os.path.join(SERVER_SRC, "mcp_server.cpp")
RUNNER_CPP = os.path.join(SERVER_SRC, "file_search_job_runner.cpp")
SERVER_CPP = os.path.join(SERVER_SRC, "server.cpp")
PLUGIN_CPP = os.path.join(PLUGIN_SRC, "file_search_plugin.cpp")
SHELL_CPP = os.path.join(PLUGIN_SRC, "file_search_shell.cpp")
SRC_HINT = (" (this gate pins that the files search sources spell no call that reads a matched file's bytes, "
            "writes, syncs or creates a file, the forbidden spellings listed in its docstring, and that its one "
            "bounded header read (read_binary_version(, behind the version and product filters) is called once in "
            "each OS shell and nowhere else, beside the one digest read of find_by_hash; if a rule was legitimately "
            "changed, any further read is a NEW action with its own catalogue row: update "
            "agents/plugins/files/README.md and the routed-concerns file_search row first, then "
            "tests/test_file_search_source_tripwire.py)")
COVER_HINT = (" (this gate pins the two production callers of ApprovalManager::covers_continuation, the MCP "
              "execute_instruction arm and the file search job runner's adapter; a third caller is a security "
              "decision recorded in the #1398 row of "
              ".claude/routed-concerns-access-control.md (Dispatch-caller approval provenance): update that "
              "row and docs/security-reviews/1398-dispatch-approval-gate-design.md first, then "
              "tests/test_file_search_source_tripwire.py)")

# The comment-free, whitespace-collapsed text the sibling gates already use: one scanner, so a comment
# that mentions a token can neither satisfy nor break a check here either.
_spec = importlib.util.spec_from_file_location(
    "forensics_tier_wiring_lexical", os.path.join(HERE, "test_forensics_tier_wiring_lexical.py"))
_sib = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _sib
_spec.loader.exec_module(_sib)
canonical = _sib.canonical

_SRC_EXTS = (".cpp", ".hpp", ".h", ".cc", ".c", ".mm", ".inl")
_ID = r"(?<![A-Za-z0-9_])"

# ---- part 1 ----

# (id, pattern over canonical(), why). A pattern here may not occur in any file in scope.
SRC_FORBIDDEN: list[tuple[str, str, str]] = [
    ("fiemap-sync", _ID + r"FIEMAP_FLAG_SYNC\b",
     "the sync flag writes dirty pages back: a search must never cause a write"),
    ("open-write-flag", _ID + r"(?:O_RDWR|O_WRONLY|O_CREAT|O_TRUNC|O_APPEND)\b",
     "a file or directory is opened read-only, never for writing, creating, truncating or appending"),
    ("write-call", _ID + r"(?:write|pwrite|pwrite64|writev|pwritev|pwritev2|fwrite|creat|ftruncate|fallocate|posix_fallocate)\(",
     "a search writes no file or descriptor (its rows go out through write_output(), which does not count)"),
    ("sync-call", _ID + r"(?:fsync|fdatasync|syncfs|msync|sync_file_range|sync)\(",
     "a search never forces data to disk"),
    ("positional-read", _ID + r"pread\w*",
     "the plugin spells no read of a matched file (read_binary_version( is its one bounded read)"),
    ("mapped-read", _ID + r"mmap\w*",
     "a matched file is never mapped"),
    ("stream-read", _ID + r"(?:fopen|fdopen|fread|fgets)\(|" + _ID + r"[io]?fstream\b",
     "a matched file is never read through stdio or a stream"),
    ("vector-read", _ID + r"(?:readv|recv|recvfrom|recvmsg)\(",
     "the plugin spells no read of a matched file (read_binary_version( is its one bounded read)"),
    ("bounded-reader", _ID + r"(?:read_open_fd|read_file|read_file_at|read_file_no_follow|read_file_no_follow_at|"
     r"read_file_bounded|open_no_reparse)\b",
     "the shared bounded readers read a file's bytes: the plugin spells no read of a matched file (read_binary_version( is its one bounded read)"),
    ("win-io-call", _ID + r"(?:ReadFile|ReadFileEx|ReadFileScatter|WriteFile|WriteFileEx|WriteFileGather|NtReadFile|"
     r"NtWriteFile|SetFileInformationByHandle|NtSetInformationFile|SetEndOfFile|FlushFileBuffers|DeleteFile[AW]?|"
     r"RemoveDirectory[AW]?|MoveFile\w*|MapViewOfFile\w*|CreateFileMapping\w*)\b",
     "a search reads no file, writes nothing, deletes nothing, moves nothing and maps nothing"),
    ("win-path-open", _ID + r"(?:CreateFile[AW2]?\(|NtCreateFile\b|NtOpenFile\b|FindFirstFile\w*)",
     "the plugin opens nothing by path: every open goes through confined_fs, parent-handle-relative"),
    ("content-read-api", _ID + r"(?:set_file_content_for_test|open_checked|open_for_content)\b",
     "the content opens and the reader's test seam are not a search surface"),
    ("content-bytes", _ID + r"(?:stream_content|read_bounded|stamped_chunk)\b",
     "a search hashes a matched file (digest_content) and never takes its bytes"),
    ("confined-destructive", _ID + r"(?:unlink_at|delete_matching)\b",
     "the destructive members of confined_fs are never reachable from a search"),
    ("confined-data-open", _ID + r"open_file_read_at\b",
     "confined_fs's one data-right open is agent core's alone: the plugin opens a matched file only through the "
     "attribute-only open and reads it only through read_binary_version("),
    ("data-access-right", _ID + r"(?:GENERIC_READ|GENERIC_WRITE|GENERIC_ALL|GENERIC_EXECUTE|FILE_GENERIC_READ|"
     r"FILE_GENERIC_WRITE|FILE_READ_DATA|FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_LIST_DIRECTORY|FILE_ADD_FILE|"
     r"FILE_WRITE_ATTRIBUTES|FILE_WRITE_EA|FILE_ALL_ACCESS|MAXIMUM_ALLOWED|WRITE_DAC|WRITE_OWNER|DELETE)"
     r"(?![A-Za-z0-9_])",
     "no handle the plugin asks for carries a data right: attribute-only handles cannot read or hydrate a file"),
    ("win-privilege", _ID + r"(?:SeBackupPrivilege|SeRestorePrivilege|SE_BACKUP_NAME|SE_RESTORE_NAME|"
     r"AdjustTokenPrivileges|FILE_FLAG_BACKUP_SEMANTICS)\b",
     "a search runs with the agent's own token: no backup or restore privilege, no privilege adjustment"),
    ("win-process-state", _ID + r"(?:SetErrorMode\(|RtlSetProcessPlaceholderCompatibilityMode\b)",
     "process-wide state is never changed by a search (SetThreadErrorMode( and "
     "RtlSetThreadPlaceholderCompatibilityMode( are the thread-scoped forms)"),
    ("win-ioctl", _ID + r"(?:FSCTL_(?!(?:GET_RETRIEVAL_POINTERS|GET_EXTERNAL_BACKING)\b)\w+|IOCTL_\w+)",
     "only the extent query and the external-backing query are control codes a search may spell"),
]
READ_CALL = re.compile(_ID + r"read\(")
NTFS_READS = ("read_ntfs_volume", "read_usn_enum_page", "read_file_names_by_id")
WIN_CPP = os.path.join(PLUGIN_SRC, "file_search_win.cpp")
IOCTL_CALL = re.compile(_ID + r"DeviceIoControl\(")
IOCTL_NAMES = ("FSCTL_GET_EXTERNAL_BACKING", "FSCTL_GET_RETRIEVAL_POINTERS")
FM_FLAGS_WRITE = re.compile(_ID + r"fm_flags(?:<<|>>|[|&^+\-])?=(?!=)")
VERSION_READ_CALL = re.compile(_ID + r"read_binary_version\(")
VERSION_READ_SITES = {POSIX_CPP: 1, WIN_CPP: 1}
CONTENT_READ_CALL = re.compile(_ID + r"read_file_content_chunk\(")
CONTENT_READ_SITES = {POSIX_CPP: 1, WIN_CPP: 1}
OS_HPP = os.path.join(PLUGIN_SRC, "file_search_os.hpp")
DIGEST_CALL = re.compile(_ID + r"digest_content\(")
DIGEST_SITES = {OS_HPP: 1}
VOLUME_NAMES_CALL = re.compile(_ID + r"read_volume_names\(")
VOLUME_NAMES_SITES = {WIN_CPP: 1}
FIRMLINKS_CALL = re.compile(_ID + r"read_macos_firmlinks\(")
FIRMLINKS_SITES = {POSIX_CPP: 1}
DATA_RIGHT = re.compile(_ID + r"FILE_READ_DATA\b")
CAP_RAISE = re.compile(_ID + r"ScopedCapRaise\b")
TORN_CHECKED = re.compile(_ID + r"extract_if_unchanged\(")
PARSE_UNCHECKED = re.compile(_ID + r"extract_binary_version\(")

# (id, file, a C++ snippet, why). The snippet is canonicalised like the text it is looked for in.
SRC_REQUIRED: list[tuple[str, str, str, str]] = [
    ("fiemap-flags", EXTENTS_LINUX, "m->fm_flags = want.flags;",
     "the FIEMAP request carries the flags of the pure request builder (flags 0, no sync)"),
    ("attr-only-open", CONFINED_WIN, "nt_open_relative(parent, wide, FILE_READ_ATTRIBUTES | SYNCHRONIZE,",
     "the attribute-only file open asks for FILE_READ_ATTRIBUTES | SYNCHRONIZE and no data right"),
    ("shell-header-limit", os.path.join(PLUGIN_SRC, "file_search_shell.cpp"),
     "b.header_read_limit = yuzu::agent::kBinaryVersionDeadline;",
     "a filtered slice's bound must add the limit both shells give the header read, or a slow healthy filtered "
     "slice answers timed_out and counts toward stalled"),
    ("shell-digest-limit", os.path.join(PLUGIN_SRC, "file_search_shell.cpp"),
     "b.digest_limit = kSearchDigestLimit + yuzu::agent::kFileContentDeadline;",
     "a digest slice's bound must add one file's digest limit and the chunk in flight at it, or a slow healthy "
     "digest answers timed_out and counts toward stalled"),
    # The Windows leg lists through the ONE shared directory leg, under the populated-cloud policy.
    ("win-shared-leg", WIN_CPP, "fsw::WinDirLeg leg_;",
     "the Windows search lists through the shared directory leg, which opens every directory parent-handle-relative: "
     "this TU holds no directory open or enumeration of its own"),
    ("win-cloud-policy", WIN_CPP, "options.reparse = cfs::ReparseDirs::allow_populated_cloud;",
     "the leg is built under the populated-cloud policy, the only reparse family confined_fs admits, as the "
     "reader opens each directory"),
    # The reader's thread environment: each name is the one use that sets it up.
    ("walk-dataless-guard", POSIX_CPP, "yuzu::shared::DatalessMaterializationOff dataless_off_;",
     "the walk's worker environment holds dataless materialisation off for the whole walk, or listing a folder "
     "could download a file"),
    ("reader-cap-raise", READER_CPP,
     "Opened open_posix(const std::vector<std::string>& parts) {\n#if defined(__linux__)\n"
     "const yuzu::shared::thread_caps::ScopedCapRaise raise;",
     "the reader raises the directory-search capability as the FIRST statement of open_posix, around its opens "
     "only (the search worker drops it, the reader's thread inherits the dropped set, and a raise held over the "
     "reads or the parse would read attacker-chosen bytes with it)"),
    ("reader-cloud-policy", READER_CPP, "ReparseDirs::allow_populated_cloud",
     "the reader opens each directory under the populated-cloud policy, as the search leg does"),
    ("reader-placeholder-view", READER_CPP, "win::ScopedExposedPlaceholderView",
     "the reader's thread shows cloud files as they are, or its handles hide the recall and offline bits it refuses on"),
    ("reader-dataless-guard", READER_CPP, "shared::DatalessMaterializationOff",
     "the reader's thread keeps dataless materialisation off, or a read could download a file"),
    # Each fail-closed check is pinned with its refusal and the statement after it: the name alone still passes
    # when the check is moved behind the reads or its return is deleted.
    ("reader-cap-check", READER_CPP,
     "#if defined(__linux__)\nif (!yuzu::shared::thread_caps::effective_lacks(yuzu::shared::thread_caps::kCapDacReadSearch))\n"
     "return outcome_only(bv::Outcome::unreadable);\n#endif\nconst int fd = opened.file.fd();",
     "on Linux the reader checks that the capability is really gone, and refuses with `unreadable`, before the "
     "first byte is read (the drop after the opens is unchecked)"),
    ("reader-dataless-ok", READER_CPP,
     "const ReaderEnvironment environment;\nif (!environment.ok())\nreturn outcome_only(bv::Outcome::unreadable);\n"
     "return read_os(req, until);",
     "on macOS a worker whose dataless policy did not take refuses with `unreadable` before it reads, or a read "
     "could download a file"),
    # A stop request reaches the mount read of each shell.
    ("posix-mount-read-stop", POSIX_CPP,
     "auto table = fsw::read_mount_table(keep_for(root), fsw::kMaxKeptMounts, stop);",
     "the Linux mount read is given the stop flag, which it asks before every read of the table"),
    ("win-named-root-stop", WIN_CPP,
     "return wr::named_root_mount_table(root, [depth_limited](const wr::Label& label) {\n"
     "return ask_volume(label.volume, kVolumeQueryDeadline, label.components.empty(), depth_limited);\n}, stop);",
     "the Windows named-root mount read is the rule that asks the stop flag before and after the volume query"),
    ("log-slice-source", PLUGIN_CPP,
     "if (const std::string failed = fs_plugin::failed_slice_log_text(action, r); !failed.empty())\n"
     "spdlog::warn(\"{}\", failed);",
     "the failed-slice WARN is the text that names the unit source"),
    ("log-slice-given-up", PLUGIN_CPP,
     "if (const std::string given_up = fs_plugin::given_up_log_text(action, r); !given_up.empty())\n"
     "spdlog::info(\"{}\", given_up);",
     "a slice that gave up on a busy or abandoned read says so"),
    ("firmlink-probe-question", POSIX_CPP,
     "const auto probe = yuzu::shared::file_search::firmlink_probe_for(root, table);\nif (!probe)\n"
     "return std::nullopt;\nauto answer =\nyuzu::agent::read_macos_firmlinks(probe->mounts, probe->pairs,",
     "the macOS firmlink read takes its mount paths from the probe question, and there is no read when the question "
     "answers none"),
    ("firmlink-pair-filter", FIRMLINKS_CPP, "yuzu::shared::probeable_firmlinks(*pairs, pair_mounts,",
     "the OS side of the firmlink read drops a pair by the pair list, never by the list of every mount, which "
     "would drop a pair under a searchable local mount (no test reaches this call: the seam replaces the OS side)"),
    ("walk-environment-check", POSIX_CPP,
     "const WorkerEnvironment environment;\nif (!environment.ok()) {\n"
     "spdlog::warn(\"files: the worker read environment did not take\");\n"
     "throw std::runtime_error(\"files: the worker read environment did not take\");\n}\nbody();",
     "the walk does not run on a worker whose capability drop or dataless policy did not take"),
    # What ok() answers from: the pin above holds the refusal, these two hold what it reads.
    ("walk-cap-read-back", POSIX_CPP,
     "cap_dropped_ = yuzu::shared::thread_caps::effective_lacks(yuzu::shared::thread_caps::kCapDacReadSearch);",
     "on Linux the worker reads its capability set back after the drop and keeps that answer"),
    ("walk-environment-ok", POSIX_CPP,
     "#if defined(__APPLE__)\nreturn dataless_off_.ok();\n#else\nreturn cap_dropped_;\n#endif",
     "the worker environment answers from what took: the dataless policy on macOS, the read-back capability on Linux"),
]

# (id, a part of the real source, what replaces it): the form a required statement exists to rule out.
SRC_SWAPS: list[tuple[str, str, str]] = [
    ("posix-mount-read-stop", "fsw::kMaxKeptMounts, stop);", "fsw::kMaxKeptMounts);"),
    ("win-named-root-stop", "depth_limited);\n}, stop);", "depth_limited);\n}, [] { return false; });"),
    ("log-slice-source", "spdlog::warn(\"{}\", failed);",
     "spdlog::warn(\"files: {} {} slice failed: {}\", action, r.query, r.reason);"),
    ("firmlink-probe-question", "read_macos_firmlinks(probe->mounts, probe->pairs,",
     "read_macos_firmlinks(yuzu::shared::file_search::firmlink_probe_mounts(table).mounts, probe->pairs,"),
    ("firmlink-pair-filter", "probeable_firmlinks(*pairs, pair_mounts,", "probeable_firmlinks(*pairs, mount_points,"),
    ("walk-environment-check", "if (!environment.ok()) {", "body();\nif (!environment.ok()) {"),
    ("walk-cap-read-back",
     "cap_dropped_ = yuzu::shared::thread_caps::effective_lacks(yuzu::shared::thread_caps::kCapDacReadSearch);",
     "cap_dropped_ = true;"),
    ("walk-environment-ok", "return dataless_off_.ok();", "return true;"),
    ("walk-environment-ok", "return cap_dropped_;", "return true;"),
]


# (id, call pattern, file, exact spelling, why). The pattern's one occurrence in the whole scope is that
# spelling in that file.
SRC_ONCE: list[tuple[str, str, str, str, str]] = [
    ("lstat-once", _ID + r"fstatat\w*\(", POSIX_CPP,
     "::fstatat(parent, name.c_str(), &st, AT_SYMLINK_NOFOLLOW)",
     "the package probe looks at a name in one place, and never through a link"),
    ("link-text-once", _ID + r"readlink(?:at)?\(", POSIX_CPP,
     "::readlinkat(root_.dir.fd(), name.c_str(), text, sizeof text)",
     "the one link text the plugin reads is the merged-usr alias's, on the root descriptor"),
]


# The plugin directory also holds the file actions, which read and write files by design; this gate is
# about the search, whose sources all carry this prefix.
_SEARCH_PREFIX = "file_search_"


def _scope_files(root: str) -> list[str]:
    out: list[str] = []
    for dirpath, _dirs, files in sorted(os.walk(os.path.join(root, PLUGIN_SRC))):
        for name in sorted(files):
            if name.startswith(_SEARCH_PREFIX) and name.endswith(_SRC_EXTS):
                out.append(os.path.relpath(os.path.join(dirpath, name), root))
    shared = os.path.join(root, SHARED)
    for name in sorted(os.listdir(shared)):
        rel = os.path.join(SHARED, name)
        if (name.startswith("file_search_") or rel == PLACEHOLDER_VIEW) and name.endswith(_SRC_EXTS):
            out.append(rel)
    return out


def load_sources(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text} for every file in the plugin-source scope."""
    out: dict[str, str] = {}
    for rel in _scope_files(root):
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            out[rel] = canonical(fh.read())
    for rel in sorted(PIN_ONLY):
        pinned = os.path.join(root, rel)
        if os.path.exists(pinned):
            with open(pinned, encoding="utf-8", errors="replace") as fh:
                out[rel] = canonical(fh.read())
    return out


def source_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """Every violated part-1 rule as (id, message); empty when the gate holds."""
    found: list[tuple[str, str]] = []
    pins = texts
    texts = {path: text for path, text in texts.items() if path not in PIN_ONLY}
    for rid, pattern, why in SRC_FORBIDDEN:
        for path, text in sorted(texts.items()):
            if re.search(pattern, text):
                found.append((rid, f"{path} spells a forbidden form: {why}{SRC_HINT}"))
    sites = [(path, text[max(0, m.start() - 2):m.start()])
             for path, text in sorted(texts.items()) for m in READ_CALL.finditer(text)]
    if sites:
        found.append(("read-call", f"expected no read( call, found {sites}: the plugin spells no read of a "
                      f"matched file (read_binary_version( is its one bounded read) and reads the mount table "
                      f"through read_mount_table (agents/shared/mount_table_read.hpp){SRC_HINT}"))
    calls = {path: n for path, text in sorted(texts.items()) if (n := len(IOCTL_CALL.findall(text)))}
    if calls and calls != {WIN_CPP: 2}:
        found.append(("ioctl-count", f"expected DeviceIoControl( nowhere, or exactly twice and only in {WIN_CPP}; "
                      f"found {calls}: the two ioctls are the extent query and the external-backing query{SRC_HINT}"))
    if calls:
        for name in IOCTL_NAMES:
            have = len(re.findall(_ID + name + r"\b", texts.get(WIN_CPP, "")))
            if have != 1:
                found.append(("ioctl-name", f"{name} must occur exactly once in {WIN_CPP} while its two DeviceIoControl( "
                              f"calls exist; found {have}{SRC_HINT}"))
    for name in NTFS_READS:
        named = {path: n for path, text in sorted(texts.items()) if (n := len(re.findall(_ID + name + r"\b", text)))}
        if named != {WIN_CPP: 1} or not re.search(_ID + name + r"\(", texts.get(WIN_CPP, "")):
            found.append(("ntfs-read", f"{name} must be named once, as a call, in {WIN_CPP} and nowhere else in "
                          f"scope; found {named or 'none'}: it is one of the three agent-core NTFS reads a search "
                          f"may make, each from one place{SRC_HINT}"))
    writes = [(path, len(FM_FLAGS_WRITE.findall(text)))
              for path, text in sorted(texts.items()) if FM_FLAGS_WRITE.search(text)]
    if writes != [(EXTENTS_LINUX, 1)]:
        found.append(("fm-flags-write", f"expected exactly one assignment to fm_flags, in {EXTENTS_LINUX}; "
                      f"found {writes or 'none'}: the extent request carries no flags{SRC_HINT}"))
    for rid, pattern, path, snippet, why in SRC_ONCE:
        have = {p: n for p, text in sorted(texts.items()) if (n := len(re.findall(pattern, text)))}
        if have != {path: 1} or canonical(snippet).strip() not in texts[path]:
            found.append((rid, f"expected exactly one such call, `{snippet}` in {path}; found "
                          f"{have or 'none'}: {why}{SRC_HINT}"))
    sites = {path: n for path, text in sorted(texts.items()) if (n := len(VERSION_READ_CALL.findall(text)))}
    if sites != VERSION_READ_SITES:
        found.append(("version-read-count", f"expected read_binary_version( exactly once in {POSIX_CPP} and once in "
                      f"{WIN_CPP} and nowhere else in scope; found {sites or 'none'}: the one bounded header read "
                      f"is made once per OS shell{SRC_HINT}"))
    for rid, pattern, want, what in (
            ("content-read-count", CONTENT_READ_CALL, CONTENT_READ_SITES, "read_file_content_chunk("),
            ("digest-count", DIGEST_CALL, DIGEST_SITES, "digest_content(")):
        have = {path: n for path, text in sorted(texts.items()) if (n := len(pattern.findall(text)))}
        if have != want:
            found.append((rid, f"expected {what} exactly once in each of {sorted(want)} and nowhere else in scope; "
                          f"found {have or 'none'}: the one digest a search takes is read in the two OS shells and "
                          f"hashed by one shared rule{SRC_HINT}"))
    listings = {path: n for path, text in sorted(texts.items()) if (n := len(VOLUME_NAMES_CALL.findall(text)))}
    if listings != VOLUME_NAMES_SITES:
        found.append(("volume-names-read-count", f"expected read_volume_names( exactly once, in {WIN_CPP}, and nowhere "
                      f"else in scope; found {listings or 'none'}: the one bounded listing of the host's volumes is "
                      f"made by the all-volumes root's mount reader{SRC_HINT}"))
    firmlink_reads = {path: n for path, text in sorted(texts.items()) if (n := len(FIRMLINKS_CALL.findall(text)))}
    if firmlink_reads != FIRMLINKS_SITES:
        found.append(("firmlinks-read-count", f"expected read_macos_firmlinks( exactly once, in {POSIX_CPP}, and nowhere "
                      f"else in scope; found {firmlink_reads or 'none'}: the one bounded read of the verified macOS "
                      f"firmlinks is made by the POSIX mount reader{SRC_HINT}"))
    data_rights = len(DATA_RIGHT.findall(pins.get(CONFINED_WIN, "")))
    if data_rights != 1:
        found.append(("data-right-count", f"{CONFINED_WIN} names FILE_READ_DATA {data_rights} time(s); it must name it "
                      f"exactly once, in open_file_read_at, the one data-right open{SRC_HINT}"))
    raises = len(CAP_RAISE.findall(pins.get(READER_CPP, "")))
    if raises != 1:
        found.append(("reader-cap-raise-count", f"{READER_CPP} names ScopedCapRaise {raises} time(s); it must name it "
                      f"exactly once, at the head of open_posix{SRC_HINT}"))
    reader = pins.get(READER_CPP, "")
    checked, unchecked = len(TORN_CHECKED.findall(reader)), len(PARSE_UNCHECKED.findall(reader))
    if checked != 2 or unchecked:
        found.append(("reader-torn-check", f"{READER_CPP} names extract_if_unchanged( {checked} time(s) and "
                      f"extract_binary_version( {unchecked}; it must name the first exactly twice (the POSIX and "
                      f"the Windows body) and the second never: a body that parses without the second read and "
                      f"the stamp question accepts a torn read{SRC_HINT}"))
    for rid, path, snippet, why in SRC_REQUIRED:
        text = pins.get(path)
        if text is None:
            found.append((rid, f"{path} is missing: {why}{SRC_HINT}"))
        elif canonical(snippet).strip() not in text:
            found.append((rid, f"{path} no longer holds `{snippet}`: {why}{SRC_HINT}"))
    return found


# ---- part 2 ----

CALL = re.compile(_ID + r"covers_continuation\(")
NAME = re.compile(_ID + r"covers_continuation\b")
FLAG = re.compile(_ID + r"approval_covers_continuation\b")
FLAG_ASSIGN = re.compile(_ID + r"approval_covers_continuation=(?!=)(\w+)")
CALL_SITES = {APPROVAL_HPP: 1, APPROVAL_CPP: 1, MCP_CPP: 1, RUNNER_CPP: 1}
# The bare name, string literals included (canonical() strips comments only): the cpp also names it in a log line.
NAME_SITES = {APPROVAL_HPP: 1, APPROVAL_CPP: 2, MCP_CPP: 1, RUNNER_CPP: 1}


# ---- part 3 ----

OPENER = re.compile(_ID + r"open_file_read_at\b")
CONFINED_HPP = os.path.join("agents", "core", "include", "yuzu", "agent", "confined_fs.hpp")
OPENER_SITES = frozenset({CONFINED_HPP, CONFINED_WIN, READER_CPP})
AGENTS = "agents"
OPENER_HINT = (" (this gate pins that confined_fs's one data-right open, open_file_read_at, is named only in "
               "confined_fs.hpp, confined_fs_win.cpp and agents/core/src/binary_version_read.cpp, its one caller: a "
               "caller judges the file through open_file_attributes_at first and re-checks the data handle before its "
               "first read; a second caller is an architectural decision recorded in the confined_fs row of "
               ".claude/routed-concerns.md: update that row first, then tests/test_file_search_source_tripwire.py)")


def load_server(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text} for every server source (src and include) that mentions either name."""
    out: dict[str, str] = {}
    for tree in (SERVER_SRC, SERVER_INCLUDE):
        for dirpath, _dirs, files in os.walk(os.path.join(root, tree)):
            for name in files:
                if not name.endswith(_SRC_EXTS):
                    continue
                full = os.path.join(dirpath, name)
                with open(full, encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
                if "covers_continuation" in raw:
                    out[os.path.relpath(full, root)] = canonical(raw)
    return out


def cover_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """Every violated part-2 rule as (id, message); empty when the gate holds."""
    found: list[tuple[str, str]] = []
    for path, text in sorted(texts.items()):
        if path not in CALL_SITES and NAME.search(text):
            found.append(("cover-caller-outside", f"{path} names covers_continuation; only "
                          f"approval_manager.hpp, approval_manager.cpp, mcp_server.cpp and "
                          f"file_search_job_runner.cpp may{COVER_HINT}"))
        if path != MCP_CPP and FLAG.search(text):
            found.append(("cover-flag-outside", f"{path} names approval_covers_continuation; only "
                          f"mcp_server.cpp may{COVER_HINT}"))
    for path, want in CALL_SITES.items():
        text = texts.get(path)
        have = 0 if text is None else len(CALL.findall(text))
        if have != want:
            found.append(("cover-call-count", f"{path} holds {have} covers_continuation( occurrence(s); "
                          f"it must hold exactly {want} (the declaration, the definition, the one MCP "
                          f"call, the one job adapter call){COVER_HINT}"))
    for path, want in NAME_SITES.items():
        text = texts.get(path)
        have = 0 if text is None else len(NAME.findall(text))
        if have != want:
            found.append(("cover-name-count", f"{path} names covers_continuation {have} time(s); it must name "
                          f"it exactly {want} (a member pointer or a macro naming it is a second "
                          f"caller){COVER_HINT}"))
    assigned = FLAG_ASSIGN.findall(texts.get(MCP_CPP, ""))
    if assigned != ["false", "true"]:
        found.append(("cover-flag-assign", f"{MCP_CPP} must declare approval_covers_continuation = false "
                      f"once and assign it true once; its assignments read {assigned or 'none'}{COVER_HINT}"))
    return found


def load_agents(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text} for every source under agents/ that mentions open_file_read_at."""
    out: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(os.path.join(root, AGENTS)):
        for name in files:
            if not name.endswith(_SRC_EXTS):
                continue
            full = os.path.join(dirpath, name)
            with open(full, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            if "open_file_read_at" in raw:
                out[os.path.relpath(full, root)] = canonical(raw)
    return out


def opener_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """Every violated part-3 rule as (id, message); empty when the gate holds."""
    return [("opener-outside", f"{path} names open_file_read_at; only confined_fs.hpp, confined_fs_win.cpp and "
             f"binary_version_read.cpp may{OPENER_HINT}")
            for path, text in sorted(texts.items()) if path not in OPENER_SITES and OPENER.search(text)]


# ---- part 4 ----

# (file, pattern over canonical(), the statement it counts). Each must occur exactly once in its file.
BINDING_WIRING = (
    (MCP_CPP, re.compile(_ID + r"caller\.continuation_binding=(?!=)"),
     "the one assignment of caller.continuation_binding, beside the Ticket provenance stamp"),
    (SERVER_CPP, re.compile(_ID + r"caller\.continuation_binding\b"),
     "the one use of caller.continuation_binding, the argument build_classified_command hands the chokepoint"),
    (PLUGIN_CPP, re.compile(r'params\.get\("approval_binding"\)'),
     'the one read of params.get("approval_binding")'),
    (SHELL_CPP, re.compile(_ID + r"run_search_call\("),
     "the one run_search_call( around the live slice"),
)
BINDING_HINT = (" (this gate pins the four wiring points of the approval binding: the server's stamp, the argument to "
                "the dispatch chokepoint, the plugin's one read of the parameter and the one wrapper around the live "
                "slice; a second stamp is a security decision: update docs/security-reviews/"
                "1398-dispatch-approval-gate-design.md first, then tests/test_file_search_source_tripwire.py)")


def load_binding(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text} for the four files part 4 counts in."""
    out: dict[str, str] = {}
    for path in dict.fromkeys(p for p, _pat, _what in BINDING_WIRING):
        with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
            out[path] = canonical(fh.read())
    return out


def binding_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """Every violated part-4 rule as (id, message); empty when the gate holds."""
    found: list[tuple[str, str]] = []
    for path, pattern, what in BINDING_WIRING:
        have = len(pattern.findall(texts.get(path, "")))
        if have != 1:
            found.append(("binding-wiring", f"{path} holds {have} of {what}; it must hold exactly one{BINDING_HINT}"))
    return found


# ---- part 5 ----

# name -> (file, a pattern whose group is the value, a product of integer literals)
FRAME_SIZES = {
    "kSliceRowBytes": (os.path.join(PLUGIN_SRC, "file_search_rows.hpp"), r"\bkSliceRowBytes\s*=\s*([^;]+);"),
    "kOutputFlushThreshold": (os.path.join("agents", "core", "src", "agent.cpp"),
                              r"\bkOutputFlushThreshold\s*=\s*([^;]+);"),
    "kDefaultResponseMaxRowsPerAgent": (os.path.join(SERVER_SRC, "response_store.hpp"),
                                        r"\bkDefaultResponseMaxRowsPerAgent\s*=\s*([^;]+);"),
    "response_max_rows_per_agent": (os.path.join(SERVER_INCLUDE, "yuzu", "server", "server.hpp"),
                                    r"\bint\s+response_max_rows_per_agent\s*\{([^}]+)\}"),
}
FRAME_HINT = (" (this gate pins that one files search slice, sent in frames of kOutputFlushThreshold bytes, fits the "
              "server's stored rows per agent: change the byte budget, the frame size or both row caps together)")


def load_frames(root: str = REPO_ROOT) -> dict[str, str]:
    out: dict[str, str] = {}
    for path, _pattern in FRAME_SIZES.values():
        with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
            out[path] = canonical(fh.read())
    return out


def frame_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    value: dict[str, int] = {}
    for name, (path, pattern) in FRAME_SIZES.items():
        found = re.search(pattern, texts.get(path, ""))
        literals = [re.fullmatch(r"\s*(\d+)(?:ull|ul|u|l)?\s*", factor, re.IGNORECASE)
                    for factor in (found.group(1).split("*") if found else [""])]
        if not all(literals):
            return [("frame-count", f"{name}: {path} gives no product of integer literals{FRAME_HINT}")]
        value[name] = math.prod(int(m.group(1)) for m in literals)
    frames = value["kSliceRowBytes"] // value["kOutputFlushThreshold"] + 1
    return [("frame-count", f"one slice is {frames} frames, over {cap} = {value[cap]}{FRAME_HINT}")
            for cap in ("kDefaultResponseMaxRowsPerAgent", "response_max_rows_per_agent") if frames > value[cap]]


# ---- part 6 ----

PLANNER_HPP = os.path.join(SHARED, "file_search_volume_plan.hpp")
PLAN_CALL = re.compile(_ID + r"build_plan\(")
_CERT_SRC = os.path.join("agents", "plugins", "certificates", "src")
_IMPRINT_SRC = os.path.join("agents", "plugins", "imprint", "src")
# (file, the statement, canonicalised like the text it is looked for in): the calls that hand a stop to the planner.
STOP_WIRING = (
    (os.path.join(_CERT_SRC, "certificates_plugin.cpp"), "return cw::read_walk_volumes(stop);"),
    (os.path.join(_CERT_SRC, "certificates_walk_linux.cpp"), "}, stop);"),
    (os.path.join(_CERT_SRC, "certificates_walk_macos.cpp"), "fsr::Os::macos, {}, stop);"),
    (os.path.join(_IMPRINT_SRC, "imprint_fs_posix.cpp"), "kHostOs, stop);"),
)
STOP_HINT = (" (this gate pins that every production caller of the volume planner can be stopped: pass the caller's "
             "stop; see tests/test_file_search_source_tripwire.py part 6)")


def load_planner(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text} for every source under agents/ that calls the planner or is wired."""
    wired = {path for path, _ in STOP_WIRING}
    out: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(os.path.join(root, AGENTS)):
        for name in files:
            if not name.endswith(_SRC_EXTS):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            with open(full, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            if rel != PLANNER_HPP and ("build_plan" in raw or rel in wired):
                out[rel] = canonical(raw)
    return out


def _arguments(text: str, start: int) -> int:
    """The number of top-level arguments of the call whose `(` ends at `start`."""
    depth, commas = 0, 0
    for i in range(start, len(text)):
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return commas + 1 if text[start:i].strip() else 0
            depth -= 1
        elif c == "," and depth == 0:
            commas += 1
    return 0


def planner_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """Every violated part-6 rule as (id, message); empty when the gate holds."""
    found = [("plan-stop", f"{path} calls build_plan with no stop{STOP_HINT}")
             for path, text in sorted(texts.items())
             for m in PLAN_CALL.finditer(text) if _arguments(text, m.end()) < 4]
    for path, snippet in STOP_WIRING:
        if texts.get(path, "").count(canonical(snippet).strip()) != 1:
            found.append(("plan-stop-wiring", f"{path} must hold `{snippet}` exactly once{STOP_HINT}"))
    return found


def problems(src: dict[str, str], srv: dict[str, str], agents: dict[str, str],
             binding: dict[str, str]) -> list[tuple[str, str]]:
    return source_problems(src) + cover_problems(srv) + opener_problems(agents) + binding_problems(binding)


def selftest() -> int:
    """Mutate the real sources in memory (nothing on disk is touched) and require each mutation named."""
    failures: list[str] = []

    def expect(cond: bool, what: str) -> None:
        if not cond:
            failures.append(what)
            print(f"FAIL: {what}", file=sys.stderr)

    src, srv, agents, binding = load_sources(), load_server(), load_agents(), load_binding()
    base = problems(src, srv, agents, binding)
    expect(base == [], "the real tree must pass the gate: " + "; ".join(m for _, m in base))
    expect(len(SRC_FORBIDDEN) >= 16 and len(SRC_REQUIRED) >= 21, "the rule lists must not shrink silently")

    def src_ids(extra_path: str, spelling: str, replace: dict[str, str] | None = None) -> set[str]:
        texts = dict(src, **(replace or {}))
        texts[extra_path] = texts.get(extra_path, "") + canonical(spelling)
        return {rid for rid, _ in source_problems(texts)}

    driver = os.path.join(PLUGIN_SRC, "file_search_driver.hpp")
    shared = os.path.join(SHARED, "file_search_governor.hpp")
    expect(driver in src and shared in src, "scope: the driver and the shared governor header must be scanned")
    expect(PLACEHOLDER_VIEW in src and PLACEHOLDER_VIEW not in PIN_ONLY,
           "scope: the shared placeholder view must be scanned, not just pinned")
    expect("win-process-state" in src_ids(PLACEHOLDER_VIEW, "RtlSetProcessPlaceholderCompatibilityMode(2);"),
           "win-process-state: the process-wide placeholder call planted in the shared placeholder view was NOT detected")
    with tempfile.TemporaryDirectory(prefix="yuzu_test_fs_tripwire_") as tmp:  # the scan walks subdirectories and reads every source extension
        for rel in (os.path.join(PLUGIN_SRC, "sub", "file_search_deep.mm"),
                    os.path.join(PLUGIN_SRC, "file_search_x.inl"), os.path.join(PLUGIN_SRC, "files_actions.cpp"),
                    os.path.join(SHARED, "file_search_y.c"), os.path.join(SHARED, "other.hpp"), PLACEHOLDER_VIEW):
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            open(os.path.join(tmp, rel), "w").close()
        scanned = set(_scope_files(tmp))
        expect(scanned == {os.path.join(PLUGIN_SRC, "sub", "file_search_deep.mm"),
                           os.path.join(PLUGIN_SRC, "file_search_x.inl"),
                           os.path.join(SHARED, "file_search_y.c"), PLACEHOLDER_VIEW},
               f"scope: a subdirectory, .mm, .inl and .c source and the placeholder view must be scanned, others not; "
               f"scanned {sorted(scanned)}")
    for rid, spelling in (("fiemap-sync", "auto f = FIEMAP_FLAG_SYNC;"),
                          ("open-write-flag", "int a = O_RDWR;"),
                          ("open-write-flag", "int a = O_WRONLY | O_CLOEXEC;"),
                          ("open-write-flag", "int a = O_RDONLY | O_CREAT;"),
                          ("open-write-flag", "int a = O_RDONLY | O_TRUNC;"),
                          ("open-write-flag", "int a = O_RDONLY | O_APPEND;"),
                          ("write-call", "auto n = write(fd, b, 4);"),
                          ("write-call", "auto n = ::pwrite(fd, b, 4, 0);"),
                          ("write-call", "auto n = pwrite64(fd, b, 4, 0);"),
                          ("write-call", "auto n = writev(fd, v, 2);"),
                          ("write-call", "auto n = pwritev(fd, v, 2, 0);"),
                          ("write-call", "auto n = pwritev2(fd, v, 2, 0, 0);"),
                          ("write-call", "auto n = fwrite(b, 1, 4, f);"),
                          ("write-call", "int r = ftruncate(fd, 0);"),
                          ("write-call", "int r = fallocate(fd, 0, 0, 4);"),
                          ("write-call", "int r = posix_fallocate(fd, 0, 4);"),
                          ("write-call", "int f = creat(p, 0600);"),
                          ("write-call", "out.write(b, 4);"),
                          ("sync-call", "fsync(fd);"),
                          ("sync-call", "::fdatasync(fd);"),
                          ("sync-call", "syncfs(fd);"),
                          ("sync-call", "msync(p, 4, 0);"),
                          ("sync-call", "sync();"),
                          ("sync-call", "sync_file_range(fd, 0, 4, 0);"),
                          ("stream-read", "FILE* f = fopen(p, \"r\");"),
                          ("stream-read", "FILE* f = fdopen(fd, \"r\");"),
                          ("stream-read", "auto n = fread(b, 1, 4, f);"),
                          ("stream-read", "char* l = fgets(b, 4, f);"),
                          ("stream-read", "std::ifstream in(p);"),
                          ("stream-read", "std::ofstream out(p);"),
                          ("stream-read", "std::fstream io(p);"),
                          ("vector-read", "auto n = readv(fd, v, 2);"),
                          ("vector-read", "auto n = recv(fd, b, 4, 0);"),
                          ("vector-read", "auto n = recvfrom(fd, b, 4, 0, 0, 0);"),
                          ("vector-read", "auto n = recvmsg(fd, &m, 0);"),
                          ("bounded-reader", "auto r = sh::read_open_fd(fd, 4);"),
                          ("bounded-reader", "auto r = sh::read_file(p, 4);"),
                          ("bounded-reader", "auto r = sh::read_file_at(d, n, 4);"),
                          ("bounded-reader", "auto r = sh::read_file_no_follow(p, 4);"),
                          ("bounded-reader", "auto r = sh::read_file_no_follow_at(d, n, 4);"),
                          ("bounded-reader", "auto r = sh::read_file_bounded(d, n, 4);"),
                          ("bounded-reader", "auto r = sh::open_no_reparse(p);"),
                          ("content-read-count", "auto r = yuzu::agent::read_file_content_chunk(p, {}, 0, 4, d);"),
                          ("content-read-api", "yuzu::agent::detail::set_file_content_for_test(f, true);"),
                          ("content-read-api", "auto o = fs.open_checked(p);"),
                          ("content-read-api", "auto o = sh::open_for_content(p, c);"),
                          ("content-bytes", "auto c = yuzu::shared::fs_read::stamped_chunk(s, r, 4);"),
                          ("win-io-call", "ReadFile(h, b, 4, &n, nullptr);"),
                          ("win-io-call", "::ReadFileEx(h, b, 4, &o, cb);"),
                          ("win-io-call", "ReadFileScatter(h, s, 4, nullptr, &o);"),
                          ("win-io-call", "WriteFile(h, b, 4, &n, nullptr);"),
                          ("win-io-call", "WriteFileEx(h, b, 4, &o, cb);"),
                          ("win-io-call", "WriteFileGather(h, s, 4, nullptr, &o);"),
                          ("win-io-call", "NtReadFile(h, 0, 0, 0, &io, b, 4, 0, 0);"),
                          ("win-io-call", "NtWriteFile(h, 0, 0, 0, &io, b, 4, 0, 0);"),
                          ("win-io-call", "SetFileInformationByHandle(h, c, &i, 4);"),
                          ("win-io-call", "NtSetInformationFile(h, &io, &i, 4, c);"),
                          ("win-io-call", "SetEndOfFile(h);"),
                          ("win-io-call", "FlushFileBuffers(h);"),
                          ("win-io-call", "DeleteFileW(p);"),
                          ("win-io-call", "DeleteFile(p);"),
                          ("win-io-call", "RemoveDirectoryW(p);"),
                          ("win-io-call", "MoveFileExW(a, b, 0);"),
                          ("win-io-call", "MoveFile(a, b);"),
                          ("win-io-call", "void* v = MapViewOfFile(m, 4, 0, 0, 0);"),
                          ("win-io-call", "void* v = MapViewOfFileEx(m, 4, 0, 0, 0, 0);"),
                          ("win-io-call", "HANDLE m = CreateFileMappingW(h, 0, 2, 0, 0, 0);"),
                          ("win-path-open", "HANDLE h = CreateFileW(p, 0, 0, 0, 3, 0, 0);"),
                          ("win-path-open", "HANDLE h = CreateFileA(p, 0, 0, 0, 3, 0, 0);"),
                          ("win-path-open", "HANDLE h = CreateFile2(p, 0, 0, 3, 0);"),
                          ("win-path-open", "HANDLE h = CreateFile (p, 0, 0, 0, 3, 0, 0);"),
                          ("win-path-open", "NtCreateFile(&h, a, &oa, &io, 0, 0, 7, 1, o, 0, 0);"),
                          ("win-path-open", "NtOpenFile(&h, a, &oa, &io, 7, o);"),
                          ("win-path-open", "HANDLE h = FindFirstFileW(p, &d);"),
                          ("win-path-open", "HANDLE h = FindFirstFileExW(p, 1, &d, 0, 0, 0);"),
                          ("confined-destructive", "auto r = confined_fs::unlink_at(h, n);"),
                          ("confined-destructive", "auto r = confined_fs::delete_matching(h, rules);"),
                          ("confined-data-open", "auto r = cfs::open_file_read_at(h, n, id);"),
                          ("confined-data-open", "auto r = yuzu::agent::confined_fs::open_file_read_at(parent, name, root);"),
                          ("data-access-right", "DWORD a = GENERIC_READ;"),
                          ("data-access-right", "DWORD a = GENERIC_WRITE;"),
                          ("data-access-right", "DWORD a = GENERIC_ALL;"),
                          ("data-access-right", "DWORD a = GENERIC_EXECUTE;"),
                          ("data-access-right", "DWORD a = FILE_GENERIC_READ;"),
                          ("data-access-right", "DWORD a = FILE_GENERIC_WRITE;"),
                          ("data-access-right", "DWORD a = FILE_READ_ATTRIBUTES | FILE_READ_DATA;"),
                          ("data-access-right", "DWORD a = FILE_WRITE_DATA;"),
                          ("data-access-right", "DWORD a = FILE_APPEND_DATA;"),
                          ("data-access-right", "DWORD a = FILE_LIST_DIRECTORY | SYNCHRONIZE;"),
                          ("data-access-right", "DWORD a = FILE_ADD_FILE;"),
                          ("data-access-right", "DWORD a = FILE_WRITE_ATTRIBUTES;"),
                          ("data-access-right", "DWORD a = FILE_WRITE_EA;"),
                          ("data-access-right", "DWORD a = FILE_ALL_ACCESS;"),
                          ("data-access-right", "DWORD a = MAXIMUM_ALLOWED;"),
                          ("data-access-right", "DWORD a = WRITE_DAC;"),
                          ("data-access-right", "DWORD a = WRITE_OWNER;"),
                          ("data-access-right", "DWORD a = DELETE | SYNCHRONIZE;"),
                          ("data-access-right", "DWORD a = (DELETE);"),
                          ("win-privilege", "const wchar_t* n = SE_BACKUP_NAME;"),
                          ("win-privilege", "const wchar_t* n = SE_RESTORE_NAME;"),
                          ("win-privilege", "auto p = L\"SeBackupPrivilege\";"),
                          ("win-privilege", "auto p = SeRestorePrivilege;"),
                          ("win-privilege", "AdjustTokenPrivileges(t, 0, &p, 0, 0, 0);"),
                          ("win-privilege", "DWORD f = FILE_FLAG_BACKUP_SEMANTICS;"),
                          ("win-process-state", "SetErrorMode(SEM_FAILCRITICALERRORS);"),
                          ("win-process-state", "::SetErrorMode(1);"),
                          ("win-process-state", "RtlSetProcessPlaceholderCompatibilityMode(2);"),
                          ("win-ioctl", "DWORD c = FSCTL_SET_EXTERNAL_BACKING;"),
                          ("win-ioctl", "DWORD c = FSCTL_GET_REPARSE_POINT;"),
                          ("win-ioctl", "DWORD c = FSCTL_SET_SPARSE;"),
                          ("win-ioctl", "DWORD c = FSCTL_DELETE_REPARSE_POINT;"),
                          ("win-ioctl", "DWORD c = FSCTL_GET_RETRIEVAL_POINTERS_AND_REFCOUNT;"),
                          ("win-ioctl", "DWORD c = IOCTL_DISK_GET_DRIVE_GEOMETRY;"),
                          ("win-ioctl", "DWORD c = IOCTL_STORAGE_QUERY_PROPERTY;"),
                          ("positional-read", "auto n = pread(fd, b, 4, 0);"),
                          ("positional-read", "auto n = pread64(fd, b, 4, 0);"),
                          ("mapped-read", "void* p = mmap(0, 4, 1, 1, fd, 0);"),
                          ("read-call", "auto n = ::read(fd, b, 4);"),
                          ("read-call", "auto n = read(fd, b, 4);"),
                          ("read-call", "in.read(b, 4);"),
                          ("fm-flags-write", "m->fm_flags = 1;"),
                          ("fm-flags-write", "m->fm_flags |= 1;"),
                          ("fm-flags-write", "const Fiemap f{.fm_flags = 1};")):
        for where in (driver, shared):  # a plugin source and a shared search header: both in scope
            expect(rid in src_ids(where, spelling), f"{rid}: `{spelling}` appended to {where} was NOT detected")
        expect(rid not in {r for r, _ in source_problems(dict(src, **{driver: src[driver] + canonical("// " + spelling)}))},
               f"{rid}: a comment spelling `{spelling}` must not count")

    # The two once-only calls of the package probe: a second one, one in another file, a re-spelled one and a
    # deleted one are each named; a comment is not a call.
    expect(len(SRC_ONCE) == 2, "the once-only list must not shrink silently")
    for rid, _pattern, path, snippet, _why in SRC_ONCE:
        needle = canonical(snippet).strip()
        text = src.get(path, "")
        expect(needle in text, f"{rid}: the call no longer matches the real source (stale snippet)")
        for where in (path, driver, shared):
            expect(rid in src_ids(where, snippet + ";"), f"{rid}: a second call in {where} was NOT detected")
        expect(rid in {r for r, _ in source_problems(dict(src, **{path: text.replace(needle, "", 1),
                                                                   driver: src[driver] + canonical(snippet + ";")}))},
               f"{rid}: the call moved to another file was NOT detected")
        expect(rid in {r for r, _ in source_problems(dict(src, **{path: text.replace(needle, "", 1)}))},
               f"{rid}: deleting the call was NOT detected")
        expect(rid not in src_ids(driver, "// " + snippet), f"{rid}: a comment must not count")
    lstat = canonical(SRC_ONCE[0][3]).strip()
    expect("lstat-once" in {r for r, _ in source_problems(dict(src, **{POSIX_CPP: src[POSIX_CPP].replace(
        lstat, lstat.replace("AT_SYMLINK_NOFOLLOW", "0"), 1)}))},
           "lstat-once: dropping AT_SYMLINK_NOFOLLOW was NOT detected")
    for rid, spelling in (("lstat-once", "fstatat64(d, n, &st, 0);"), ("link-text-once", "auto n = readlink(p, b, 4);"),
                          ("link-text-once", "auto n = ::readlinkat(d, p, b, 4);")):
        expect(rid in src_ids(driver, spelling), f"{rid}: `{spelling}` was NOT detected")

    # No read( call is allowed: one added to the POSIX shell, or to the driver, is named.
    posix_text = src.get(POSIX_CPP, "")
    expect("::read(" not in posix_text, "read-call: the POSIX shell spells `::read(` (the mount table is read by read_mount_table)")
    expect("read-call" in {r for r, _ in source_problems(dict(src, **{POSIX_CPP: posix_text + canonical("auto n = ::read(fd, b, 4);")}))},
           "read-call: a ::read( in the POSIX shell was NOT detected")

    # Names that merely contain `read(` are not calls.
    benign = canonical("std::thread t; t = std::thread(f); read_mounts(x); auto r = pthread_create(&t, 0, f, 0); "
                       "x.fm_flags == 3; if (y.fm_flags != 3 || y.fm_flags <= 3) {} spread(1); lpread = 2;")
    expect("read-call" not in src_ids(driver, "", {driver: src[driver] + benign}) and
           "fm-flags-write" not in src_ids(driver, "", {driver: src[driver] + benign}),
           "read-call: `thread(`, `read_mounts(` and a comparison of fm_flags must not count")
    expect("positional-read" not in src_ids(driver, "", {driver: src[driver] + canonical("spread(1); lpread = 2;")}),
           "positional-read: an identifier that merely contains `pread` must not count")
    # The plugin's own names that begin with a pinned one are not the pinned call: exact spellings only.
    own = canonical("write_output(a); write_row = 1; read_file_extents(p); sync_state(1); recv_buf = 2; "
                    "fwrite_x(1); ifstream_like = 3; O_CREATED = 1; async(f); prewrite(1); "
                    "auto o = open_checked_x(p); auto m = my_fs_read; auto r = fs_reader(p); "
                    "auto c = read_file_content_chunks(p); auto u = unset_file_content_for_test(1); "
                    "auto v = reopen_for_content_x(p);")
    own_ids = {r for r, _ in source_problems(dict(src, **{driver: src[driver] + own}))}
    expect(own_ids == set(), f"scope: write_output(, read_file_extents( and the like must not count: {sorted(own_ids)}")

    # The Windows spellings that merely contain a pinned one, or that the leg legitimately uses, are not named.
    win_own = canonical("SetThreadErrorMode(SEM_FAILCRITICALERRORS, &old); read_file_extents(p, 4); "
                        "CHAR m = RtlSetThreadPlaceholderCompatibilityMode(2); "
                        "DWORD s = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE; "
                        "DWORD a = FILE_READ_ATTRIBUTES | SYNCHRONIZE; DWORD f = FILE_ATTRIBUTE_REPARSE_POINT; "
                        "auto c = FILE_DELETE_ON_CLOSE_X; auto d = DELETED; auto e = my_DELETE; "
                        "auto g = ReadFileLike; auto h = WriteFiles;")
    win_ids = {r for r, _ in source_problems(dict(src, **{driver: src[driver] + win_own}))}
    expect(win_ids == set(), f"win: SetThreadErrorMode(, RtlSetThreadPlaceholderCompatibilityMode(, read_file_extents( "
                             f"and look-alikes must not count: {sorted(win_ids)}")

    # The two ioctls: nowhere, or exactly twice and only in file_search_win.cpp, each allowed name once.
    two = canonical("DeviceIoControl(h, FSCTL_GET_EXTERNAL_BACKING, nullptr, 0, b, 4, &n, nullptr); "
                    "DeviceIoControl(h, FSCTL_GET_RETRIEVAL_POINTERS, &i, 4, o, 4, &n, nullptr);")

    def ioctl_ids(replace: dict[str, str]) -> set[str]:
        return {r for r, _ in source_problems(dict(src, **replace)) if r.startswith("ioctl-") or r == "win-ioctl"}

    expect(ioctl_ids({WIN_CPP: two}) == set(), "ioctl: two calls in file_search_win.cpp, each allowed name once, must pass")
    expect(ioctl_ids({WIN_CPP: two + canonical("// DeviceIoControl(h, FSCTL_SET_SPARSE, 0, 0, 0, 0, &n, 0);")}) == set(),
           "ioctl: a comment spelling a third call must not count")
    expect("ioctl-count" in ioctl_ids({WIN_CPP: canonical("DeviceIoControl(h, FSCTL_GET_RETRIEVAL_POINTERS, &i, 4, o, 4, &n, 0);")}),
           "ioctl: a lone DeviceIoControl( was NOT detected")
    expect("ioctl-count" in ioctl_ids({WIN_CPP: two + canonical("DeviceIoControl(h, FSCTL_GET_RETRIEVAL_POINTERS, &i, 4, o, 4, &n, 0);")}),
           "ioctl: a third DeviceIoControl( was NOT detected")
    expect("ioctl-count" in ioctl_ids({WIN_CPP: two, driver: src[driver] + canonical("DeviceIoControl(h, 1, 0, 0, 0, 0, &n, 0);")}),
           "ioctl: a call in another file was NOT detected")
    expect("ioctl-count" in ioctl_ids({driver: src[driver] + two}),
           "ioctl: both calls in a file other than file_search_win.cpp were NOT detected")
    expect("ioctl-name" in ioctl_ids({WIN_CPP: two.replace("FSCTL_GET_EXTERNAL_BACKING", "FSCTL_GET_RETRIEVAL_POINTERS")}),
           "ioctl: a repeated FSCTL name (and a missing one) was NOT detected")
    # a name is not a call: the capability descriptor (and any other file) may still name an allowed code
    expect(ioctl_ids({WIN_CPP: two, driver: src[driver] + canonical("auto c = FSCTL_GET_EXTERNAL_BACKING;")}) == set(),
           "ioctl: an allowed FSCTL name in another file must not count while the two calls stand")
    expect(ioctl_ids({driver: src[driver] + canonical("auto c = FSCTL_GET_RETRIEVAL_POINTERS;")}) == set(),
           "ioctl: an allowed FSCTL name with no DeviceIoControl( call is only a name")
    expect("win-ioctl" in ioctl_ids({WIN_CPP: two + canonical("auto c = FSCTL_SET_EXTERNAL_BACKING;")}),
           "ioctl: FSCTL_SET_EXTERNAL_BACKING beside the two allowed calls was NOT detected")
    expect("win-ioctl" in ioctl_ids({WIN_CPP: two + canonical("auto c = FSCTL_GET_REPARSE_POINT;")}),
           "ioctl: FSCTL_GET_REPARSE_POINT beside the two allowed calls was NOT detected")

    # The three NTFS reads: each once, as a call, in file_search_win.cpp.
    def ntfs_found(replace: dict[str, str]) -> bool:
        return "ntfs-read" in {r for r, _ in source_problems(dict(src, **replace))}

    win_text = src.get(WIN_CPP, "")
    for name in NTFS_READS:
        call = canonical(f"auto r = yuzu::agent::win::{name}(volume, deadline);")
        real = re.search(_ID + name + r"\(", win_text)
        expect(real is not None, f"ntfs-read: file_search_win.cpp no longer calls {name} (stale gate)")
        expect(ntfs_found({WIN_CPP: win_text + call}), f"ntfs-read: a second {name}( call was NOT detected")
        expect(ntfs_found({driver: src[driver] + call}), f"ntfs-read: a {name}( call in another file was NOT detected")
        expect(ntfs_found({driver: src[driver] + canonical(f"auto f = &yuzu::agent::win::{name};")}),
               f"ntfs-read: a pointer to {name} in another file was NOT detected")
        without = re.sub(_ID + name + r"\(", name + "_gone(", win_text)
        expect(ntfs_found({WIN_CPP: without}), f"ntfs-read: removing the {name} call was NOT detected")
        expect(ntfs_found({WIN_CPP: without, driver: src[driver] + call}),
               f"ntfs-read: moving the {name} call to another file was NOT detected")
        expect(ntfs_found({WIN_CPP: without + canonical(f"auto f = &yuzu::agent::win::{name};")}),
               f"ntfs-read: {name} named in file_search_win.cpp without a call was NOT detected")
        expect(not ntfs_found({driver: src[driver] + canonical(f"// {name}(volume, deadline);")}),
               f"ntfs-read: a comment spelling {name}( must not count")

    # The one bounded header read: exactly once in each OS shell and nowhere else in scope.
    def version_ids(replace: dict[str, str]) -> set[str]:
        return {r for r, _ in source_problems(dict(src, **replace)) if r == "version-read-count"}

    call = canonical("auto v = yuzu::agent::read_binary_version(request, deadline);")
    expect(version_ids({}) == set(), "version-read-count: the real tree must hold one call in each OS shell")
    for shell in (POSIX_CPP, WIN_CPP):
        expect("version-read-count" in version_ids({shell: src[shell] + call}),
               f"version-read-count: a second read_binary_version( in {shell} was NOT detected")
        expect("version-read-count" in version_ids({shell: src[shell].replace("read_binary_version(", "read_binary_versions(", 1)}),
               f"version-read-count: deleting the call in {shell} was NOT detected")
    expect("version-read-count" in version_ids({driver: src[driver] + call}),
           "version-read-count: a call in the driver was NOT detected")
    expect("version-read-count" in version_ids({os.path.join(SHARED, "file_search_query.hpp"): src[os.path.join(SHARED, "file_search_query.hpp")] + call}),
           "version-read-count: a call in a shared file_search_ header was NOT detected")
    expect("version-read-count" not in version_ids({driver: src[driver] + canonical("// " + "auto v = read_binary_version(r, d);")}),
           "version-read-count: a comment spelling the call must not count")
    expect("version-read-count" not in version_ids({driver: src[driver] + canonical("auto v = read_binary_version_for_test(r, d, f); auto w = my_read_binary_version(r);")}),
           "version-read-count: the _for_test seam and a longer name must not count as the one read")

    # The digest read: one chunk call in each OS shell, one shared hashing rule, and no way to take the bytes.
    def ids_of(replace: dict[str, str]) -> set[str]:
        return {r for r, _ in source_problems(dict(src, **replace))}

    chunk = canonical("auto c = yuzu::agent::read_file_content_chunk(path, mounts, 0, 1, deadline);")
    for shell in (POSIX_CPP, WIN_CPP):
        expect("content-read-count" in ids_of({shell: src[shell] + chunk}),
               f"content-read-count: a second read_file_content_chunk( in {shell} was NOT detected")
    expect("content-read-count" in ids_of({driver: src[driver] + chunk}),
           "content-read-count: a call in the driver was NOT detected")
    digest = canonical("auto d = yuzu::shared::fs_read::digest_content(chunk, limits, now);")
    expect("digest-count" in ids_of({driver: src[driver] + digest}),
           "digest-count: a second hashing rule was NOT detected")
    for taken in ("auto s = yuzu::shared::fs_read::stream_content(chunk, limits, now, stop, consume);",
                  "auto r = yuzu::shared::fs_read::read_bounded(chunk, 0, limits, now);"):
        expect("content-bytes" in ids_of({driver: src[driver] + canonical(taken)}),
               f"content-bytes: `{taken}` was NOT detected")

    # The one volume listing: exactly once, in the Windows shell, and nowhere else in scope.
    def listing_ids(replace: dict[str, str]) -> set[str]:
        return {r for r, _ in source_problems(dict(src, **replace)) if r == "volume-names-read-count"}

    listing = canonical("auto l = yuzu::agent::win::read_volume_names(deadline);")
    expect(listing_ids({}) == set(), "volume-names-read-count: the real tree must hold one call, in the Windows shell")
    expect("volume-names-read-count" in listing_ids({WIN_CPP: src[WIN_CPP] + listing}),
           "volume-names-read-count: a second read_volume_names( in the Windows shell was NOT detected")
    expect("volume-names-read-count" in listing_ids({WIN_CPP: src[WIN_CPP].replace("read_volume_names(", "read_volume_nameses(", 1)}),
           "volume-names-read-count: deleting the call was NOT detected")
    expect("volume-names-read-count" in listing_ids({driver: src[driver] + listing}),
           "volume-names-read-count: a call in the driver was NOT detected")
    expect("volume-names-read-count" in listing_ids({POSIX_CPP: src[POSIX_CPP] + listing}),
           "volume-names-read-count: a call in the POSIX shell was NOT detected")
    expect("volume-names-read-count" not in listing_ids({driver: src[driver] + canonical("// auto l = read_volume_names(d);")}),
           "volume-names-read-count: a comment spelling the call must not count")
    expect("volume-names-read-count" not in listing_ids({driver: src[driver] + canonical("auto l = read_volume_names_for_test(d, f, g); auto m = my_read_volume_names(d);")}),
           "volume-names-read-count: the _for_test seam and a longer name must not count as the one read")

    # The one firmlinks read: exactly once, in the POSIX shell, and nowhere else in scope.
    def firmlink_ids(replace: dict[str, str]) -> set[str]:
        return {r for r, _ in source_problems(dict(src, **replace)) if r == "firmlinks-read-count"}

    firmlinks = canonical("auto f = yuzu::agent::read_macos_firmlinks(m, d);")
    expect(firmlink_ids({}) == set(), "firmlinks-read-count: the real tree must hold one call, in the POSIX shell")
    expect("firmlinks-read-count" in firmlink_ids({POSIX_CPP: src[POSIX_CPP] + firmlinks}),
           "firmlinks-read-count: a second read_macos_firmlinks( in the POSIX shell was NOT detected")
    expect("firmlinks-read-count" in firmlink_ids({POSIX_CPP: src[POSIX_CPP].replace("read_macos_firmlinks(", "read_macos_firmlinkses(", 1)}),
           "firmlinks-read-count: deleting the call was NOT detected")
    expect("firmlinks-read-count" in firmlink_ids({driver: src[driver] + firmlinks}),
           "firmlinks-read-count: a call in the driver was NOT detected")
    expect("firmlinks-read-count" in firmlink_ids({WIN_CPP: src[WIN_CPP] + firmlinks}),
           "firmlinks-read-count: a call in the Windows shell was NOT detected")
    expect("firmlinks-read-count" not in firmlink_ids({driver: src[driver] + canonical("// auto f = read_macos_firmlinks(m, d);")}),
           "firmlinks-read-count: a comment spelling the call must not count")
    expect("firmlinks-read-count" not in firmlink_ids({driver: src[driver] + canonical("auto f = read_macos_firmlinks_for_test(m, d, g); auto h = my_read_macos_firmlinks(m);")}),
           "firmlinks-read-count: the _for_test seam and a longer name must not count as the one read")

    # The one data-right open of confined_fs: FILE_READ_DATA occurs exactly once in confined_fs_win.cpp.
    confined_text = src.get(CONFINED_WIN, "")
    expect(len(DATA_RIGHT.findall(confined_text)) == 1, "data-right-count: the real file must name FILE_READ_DATA once (stale gate)")
    expect("data-right-count" in {r for r, _ in source_problems(dict(src, **{CONFINED_WIN: confined_text + canonical("DWORD a = FILE_READ_DATA;")}))},
           "data-right-count: a second data right in confined_fs_win.cpp was NOT detected")
    expect("data-right-count" in {r for r, _ in source_problems(dict(src, **{CONFINED_WIN: confined_text.replace("FILE_READ_DATA", "FILE_READ_ATTRIBUTES", 1)}))},
           "data-right-count: deleting the one data-right open was NOT detected")
    expect("data-right-count" not in {r for r, _ in source_problems(dict(src, **{CONFINED_WIN: confined_text + canonical("// FILE_READ_DATA")}))},
           "data-right-count: a comment must not count")
    # a widened attribute-only open is still named while the data-right open exists beside it
    widened = confined_text.replace(canonical("nt_open_relative(parent, wide, FILE_READ_ATTRIBUTES | SYNCHRONIZE,"),
                                    canonical("nt_open_relative(parent, wide, FILE_READ_ATTRIBUTES | FILE_READ_DATA | SYNCHRONIZE,"), 1)
    widened_ids = {r for r, _ in source_problems(dict(src, **{CONFINED_WIN: widened}))}
    expect({"attr-only-open", "data-right-count"} <= widened_ids,
           f"attr-only-open: widening the attribute-only open beside open_file_read_at was NOT named by both rules: {sorted(widened_ids)}")

    # The reader's thread environment (loaded for the pins only).
    expect(READER_CPP in src and READER_CPP not in _scope_files(REPO_ROOT),
           "scope: binary_version_read.cpp must be loaded for its pins and stay outside the scanned scope")
    expect(source_problems(dict(src, **{READER_CPP: src.get(READER_CPP, "") + canonical(
        "ssize_t n = ::pread(fd, b, 4, 0); HANDLE h = h2; ReadFile(h, b, 4, &g, &o); DWORD r = FILE_READ_DATA;")})) == [],
           "scope: reads in binary_version_read.cpp must not count (it is pinned, not scanned)")

    # The required statement: deleted, or only mentioned in a comment, is named.
    for rid, path, snippet, _why in SRC_REQUIRED:
        text = src.get(path, "")
        needle = canonical(snippet).strip()
        if needle not in text:
            expect(False, f"{rid}: the statement no longer matches the real source (stale snippet)")
            continue
        ids = {r for r, _ in source_problems(dict(src, **{path: text.replace(needle, "", 1)}))}
        expect(rid in ids, f"{rid}: deleting its statement was NOT detected")
        if rid == "fiemap-flags":
            expect("fm-flags-write" in ids, "fm-flags-write: deleting the only fm_flags write was NOT detected")
        ids = {r for r, _ in source_problems(dict(src, **{path: canonical("// " + snippet + "\n")}))}
        expect(rid in ids, f"{rid}: a comment mentioning its statement satisfied it")
    for rid, old, new in SRC_SWAPS:
        path = next(p for r, p, _snippet, _why in SRC_REQUIRED if r == rid)
        text, old = src.get(path, ""), canonical(old).strip()
        expect(old in text, f"{rid}: the swap does not match the real source (stale snippet)")
        expect(rid in {r for r, _ in source_problems(dict(src, **{path: text.replace(old, canonical(new).strip(), 1)}))},
               f"{rid}: `{new}` in place of `{old}` was NOT detected")

    # The capability raise stays at the head of open_posix, once: moved over the reads, or doubled, is named.
    reader_text = src.get(READER_CPP, "")
    raise_stmt = canonical("const yuzu::shared::thread_caps::ScopedCapRaise raise;").strip()
    read_os_head = canonical("bv::BinaryVersionFacts read_os(const BinaryVersionRequest& req, Clock::time_point until) {").strip()
    expect(len(CAP_RAISE.findall(reader_text)) == 1 and raise_stmt in reader_text and read_os_head in reader_text,
           "reader-cap-raise: the real reader no longer matches the mutation anchors (stale gate)")
    moved = reader_text.replace(raise_stmt, "", 1).replace(read_os_head, read_os_head + raise_stmt, 1)
    moved_ids = {r for r, _ in source_problems(dict(src, **{READER_CPP: moved}))}
    expect("reader-cap-raise" in moved_ids,
           "reader-cap-raise: moving the raise from open_posix into read_os was NOT detected")
    doubled_ids = {r for r, _ in source_problems(dict(src, **{READER_CPP: reader_text.replace(read_os_head, read_os_head + raise_stmt, 1)}))}
    expect("reader-cap-raise-count" in doubled_ids and "reader-cap-raise" not in doubled_ids,
           f"reader-cap-raise-count: a second raise beside the one in open_posix was NOT named by the count rule: {sorted(doubled_ids)}")
    expect("reader-cap-raise-count" not in {r for r, _ in source_problems(dict(src, **{READER_CPP: reader_text + canonical("// ScopedCapRaise")}))},
           "reader-cap-raise-count: a comment must not count")

    # The torn-read check stays at both bodies: one swapped for the unchecked parse, or one more checked call, is named.
    checked_call, plain_call = canonical("bv::extract_if_unchanged(src,").strip(), canonical("bv::extract_binary_version(src,").strip()
    expect(len(TORN_CHECKED.findall(reader_text)) == 2 and not PARSE_UNCHECKED.search(reader_text) and checked_call in reader_text,
           "reader-torn-check: the real reader no longer matches the mutation anchors (stale gate)")
    expect("reader-torn-check" in {r for r, _ in source_problems(dict(src, **{READER_CPP: reader_text.replace(checked_call, plain_call, 1)}))},
           "reader-torn-check: a body that parses with extract_binary_version( instead of extract_if_unchanged( was NOT detected")
    expect("reader-torn-check" in {r for r, _ in source_problems(dict(src, **{READER_CPP: reader_text + canonical("auto f = extract_if_unchanged(s, p);")}))},
           "reader-torn-check: a third checked call was NOT counted")
    expect("reader-torn-check" not in {r for r, _ in source_problems(dict(src, **{READER_CPP: reader_text + canonical("// extract_binary_version(src, b)")}))},
           "reader-torn-check: a comment must not count")

    # The attribute-only open of confined_fs: widening its access mask (or dropping SYNCHRONIZE) is named,
    # and the file stays outside the forbidden-list scope (the primitive opens by path and lists directories).
    pin_text = src.get(CONFINED_WIN, "")
    expect(canonical("FILE_READ_ATTRIBUTES | SYNCHRONIZE,") in pin_text,
           "attr-only-open: confined_fs_win.cpp no longer holds the attribute-only open (stale gate)")
    for widened in ("FILE_READ_ATTRIBUTES | FILE_READ_DATA | SYNCHRONIZE", "FILE_READ_ATTRIBUTES | GENERIC_READ | SYNCHRONIZE",
                    "FILE_READ_ATTRIBUTES", "FILE_READ_ATTRIBUTES | SYNCHRONIZE | DELETE"):
        mutated = pin_text.replace(canonical("nt_open_relative(parent, wide, FILE_READ_ATTRIBUTES | SYNCHRONIZE,"),
                                   canonical(f"nt_open_relative(parent, wide, {widened},"), 1)
        expect("attr-only-open" in {r for r, _ in source_problems(dict(src, **{CONFINED_WIN: mutated}))},
               f"attr-only-open: changing the access mask to `{widened}` was NOT detected")
    expect(CONFINED_WIN not in _scope_files(REPO_ROOT), "scope: confined_fs_win.cpp must stay outside the scanned scope")
    expect(source_problems(dict(src, **{CONFINED_WIN: pin_text + canonical(
        "HANDLE h = CreateFileW(p, FILE_LIST_DIRECTORY, 0, 0, 3, 0, 0); DeleteFileW(p); DWORD d = DELETE;")})) == [],
           "scope: forbidden spellings in confined_fs_win.cpp must not count (it is pinned, not scanned)")

    # A file out of scope is not scanned: the match open and pread_range live in fs_walk_posix.hpp.
    expect(os.path.join("agents", "shared", "fs_walk_posix.hpp") not in src,
           "scope: fs_walk_posix.hpp must stay outside the lexical scope (it holds pread_range)")

    # Part 2.
    def srv_ids(texts: dict[str, str]) -> set[str]:
        return {rid for rid, _ in cover_problems(texts)}

    other = os.path.join(SERVER_SRC, "agent_registry.cpp")
    mcp = srv.get(MCP_CPP, "")
    expect(CALL.search(mcp) is not None and FLAG.search(mcp) is not None,
           "cover: mcp_server.cpp no longer holds the call and the flag (stale gate)")
    expect("cover-caller-outside" in srv_ids(dict(srv, **{other: canonical("auto c = mgr.covers_continuation(id, p);")})),
           "cover-caller-outside: a second caller in another file was NOT detected")
    expect("cover-caller-outside" in srv_ids(dict(srv, **{other: canonical("auto f = &ApprovalManager::covers_continuation;")})),
           "cover-caller-outside: a pointer to the function in another file was NOT detected")
    expect("cover-caller-outside" not in srv_ids(dict(srv, **{other: canonical("// mgr.covers_continuation(id, p)")})),
           "cover-caller-outside: a comment mention must not count")
    expect("cover-call-count" in srv_ids(dict(srv, **{MCP_CPP: mcp + canonical("auto c = approval_manager->covers_continuation(id, p);")})),
           "cover-call-count: a second call in mcp_server.cpp was NOT detected")
    for what, spelling in (("a member pointer", "auto f = &ApprovalManager::covers_continuation;"),
                           ("a macro", "#define COVER covers_continuation")):
        for path in (MCP_CPP, APPROVAL_HPP, APPROVAL_CPP, RUNNER_CPP):
            expect("cover-name-count" in srv_ids(dict(srv, **{path: srv.get(path, "") + canonical(spelling)})),
                   f"cover-name-count: {what} naming covers_continuation in {path} was NOT detected")
    expect(srv_ids(dict(srv, **{MCP_CPP: mcp + canonical("auto f = &ApprovalManager::covers_continuation;")})) == {"cover-name-count"},
           "cover-name-count: a member pointer must be named by the name-count rule alone (the call count cannot see it)")
    expect("cover-call-count" in srv_ids(dict(srv, **{MCP_CPP: CALL.sub("covers_continuation_x(", mcp, count=1)})),
           "cover-call-count: deleting the one MCP call was NOT detected")
    runner = srv.get(RUNNER_CPP, "")
    expect("cover-call-count" in srv_ids(dict(srv, **{RUNNER_CPP: CALL.sub("covers_continuation_x(", runner, count=1)})),
           "cover-call-count: deleting the one job adapter call was NOT detected")
    expect("cover-call-count" in srv_ids(dict(srv, **{RUNNER_CPP: runner + canonical("auto c = approvals->covers_continuation(id, p);")})),
           "cover-call-count: a second call in file_search_job_runner.cpp was NOT detected")
    server_cpp = os.path.join(SERVER_SRC, "server.cpp")
    expect("cover-caller-outside" in srv_ids(dict(srv, **{server_cpp: canonical("auto c = approval_manager_->covers_continuation(id, p, o, d, s);")})),
           "cover-caller-outside: a call in server.cpp (bypassing the job adapter) was NOT detected")
    for path in (APPROVAL_HPP, APPROVAL_CPP, RUNNER_CPP):
        text = srv.get(path, "")
        expect(CALL.search(text) is not None, f"cover-call-count: {path} no longer holds its occurrence (stale gate)")
        expect("cover-call-count" in srv_ids(dict(srv, **{path: text + canonical("bool covers_continuation(int);")})),
               f"cover-call-count: a second occurrence in {path} was NOT detected")
    expect("cover-flag-outside" in srv_ids(dict(srv, **{other: canonical("bool approval_covers_continuation = true;")})),
           "cover-flag-outside: the flag named in another file was NOT detected")
    expect("cover-flag-assign" in srv_ids(dict(srv, **{MCP_CPP: mcp + canonical("approval_covers_continuation = true;")})),
           "cover-flag-assign: a second `= true` was NOT detected")
    expect("cover-flag-assign" in srv_ids(dict(srv, **{MCP_CPP: mcp + canonical("approval_covers_continuation = cover.value();")})),
           "cover-flag-assign: an assignment from an expression was NOT detected")
    expect("cover-flag-assign" in srv_ids(dict(srv, **{MCP_CPP: mcp.replace("approval_covers_continuation=true", "approval_covers_continuation=false", 1)})),
           "cover-flag-assign: removing the one `= true` was NOT detected")
    expect("cover-flag-assign" not in srv_ids(dict(srv, **{MCP_CPP: mcp + canonical("if (approval_covers_continuation == true) {}")})),
           "cover-flag-assign: a comparison must not count as an assignment")
    expect("#1398" in COVER_HINT and "routed-concerns-access-control.md" in COVER_HINT,
           "the cover hint must point at the #1398 routed row")

    # Part 3: the one data-right open is named only where it is declared, defined and called.
    expect(all(OPENER.search(agents.get(path, "")) for path in OPENER_SITES),
           "opener: confined_fs.hpp, confined_fs_win.cpp and binary_version_read.cpp must each still name open_file_read_at (stale gate)")
    second = os.path.join(AGENTS, "plugins", "other", "src", "other.cpp")
    expect("opener-outside" in {r for r, _ in opener_problems(dict(agents, **{second: canonical("auto r = cfs::open_file_read_at(parent, n, id);")}))},
           "opener-outside: a second caller of open_file_read_at under agents/ was NOT detected")
    expect("opener-outside" not in {r for r, _ in opener_problems(dict(agents, **{second: canonical("// open_file_read_at(parent, n, id)")}))},
           "opener-outside: a comment mention must not count")

    # Part 4: each wiring point, removed and duplicated, is named.
    def binding_ids(texts: dict[str, str]) -> set[str]:
        return {rid for rid, _ in binding_problems(texts)}

    expect(binding_ids(binding) == set(), "binding-wiring: the real tree must hold each wiring point exactly once")
    duplicates = {MCP_CPP: "caller.continuation_binding = std::string{};",
                  SERVER_CPP: "auto b = caller.continuation_binding;",
                  PLUGIN_CPP: 'auto b = params.get("approval_binding");',
                  SHELL_CPP: "auto r = run_search_call(req, key, ledger, run);"}
    for path, pattern, what in BINDING_WIRING:
        text = binding.get(path, "")
        expect(pattern.search(text) is not None, f"binding-wiring: {path} has no {what} to pin (stale gate)")
        expect("binding-wiring" in binding_ids(dict(binding, **{path: pattern.sub("x", text, count=1)})),
               f"binding-wiring: removing {what} was NOT detected")
        expect("binding-wiring" in binding_ids(dict(binding, **{path: text + canonical(duplicates[path])})),
               f"binding-wiring: a second copy of {what} was NOT detected")
        expect("binding-wiring" not in binding_ids(dict(binding, **{path: text + canonical("// " + duplicates[path])})),
               f"binding-wiring: a comment spelling {what} must not count")
    expect("binding-wiring" not in binding_ids(dict(binding, **{MCP_CPP: binding[MCP_CPP] + canonical(
        "if (caller.continuation_binding == b) {}")})),
           "binding-wiring: a comparison must not count as an assignment")

    # Part 6: a production call with no stop, and a wiring statement removed, are each named.
    planner = load_planner()
    expect(planner_problems(planner) == [], "plan-stop: the real tree must pass")
    expect(sum(len(PLAN_CALL.findall(t)) for t in planner.values()) >= 4, "plan-stop: the callers are gone (stale gate)")
    for call in ('auto p = build_plan(t, "/", os);', "auto p = fsr::build_plan(*table, root(a, b), os);"):
        expect("plan-stop" in {r for r, _ in planner_problems(dict(planner, **{second: canonical(call)}))},
               f"plan-stop: `{call}` was NOT detected")
    for call in ('auto p = build_plan(t, "/", os, stop);', "auto v = iptables_build_plan(a, b);"):
        expect(planner_problems(dict(planner, **{second: canonical(call)})) == [],
               f"plan-stop: `{call}` must pass")
    for path, snippet in STOP_WIRING:
        gone = planner.get(path, "").replace(canonical(snippet).strip(), "x")
        expect("plan-stop-wiring" in {r for r, _ in planner_problems(dict(planner, **{path: gone}))},
               f"plan-stop-wiring: removing `{snippet}` from {path} was NOT detected")

    frames = load_frames()
    expect(frame_problems(frames) == [], "frame-count: the real tree must pass")
    for name, (path, pattern) in FRAME_SIZES.items():
        line = re.search(pattern, frames[path])
        if not line:
            expect(False, f"frame-count: {name} has no line to mutate (stale gate)")
            continue
        for bad, what in ((line.group(1) + "*2*2" if name == "kSliceRowBytes" else "kElsewhere", "a mutated value"),
                          ("", "a missing value")):
            text = frames[path].replace(line.group(0), line.group(0).replace(line.group(1), bad), 1)
            expect([r for r, _ in frame_problems(dict(frames, **{path: text}))] != [],
                   f"frame-count: {what} of {name} was NOT detected")

    print(f"selftest: {len(failures)} failure(s)")
    return 1 if failures else 0


def main() -> int:
    if "--selftest" in sys.argv[1:]:
        return selftest()
    found = (problems(load_sources(), load_server(), load_agents(), load_binding()) + frame_problems(load_frames())
             + planner_problems(load_planner()))
    for rid, msg in found:
        print(f"FAIL [{rid}]: {msg}", file=sys.stderr)
    if found:
        return 1
    print("test_file_search_source_tripwire: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
