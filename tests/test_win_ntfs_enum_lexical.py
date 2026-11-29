#!/usr/bin/env python3
"""Lexical pin: what agents/core/src/win_ntfs_enum.cpp may ask of an NTFS volume.

The NTFS volume reads are new agent-core code. They sit outside the file_search plugin's source
tripwire (tests/test_file_search_source_tripwire.py), and no plugin calls them yet. The privileged
calls live in this one TU, so this gate keeps its contract reviewable. Over the TU with comments
stripped (the comment scanner the sibling gates use):

  - the set of FSCTL_ and IOCTL_ names is exactly FSCTL_GET_NTFS_VOLUME_DATA,
    FSCTL_QUERY_USN_JOURNAL, IOCTL_STORAGE_QUERY_PROPERTY and FSCTL_ENUM_USN_DATA;
  - CreateFileW( occurs exactly twice, once with exactly GENERIC_READ (the volume device: a handle
    that is only ever given control codes) and once with exactly FILE_READ_ATTRIBUTES (the volume
    root directory), and GENERIC_READ is named exactly once;
  - none of ReadFile, WriteFile, SetFilePointer, AdjustTokenPrivileges, SE_BACKUP_NAME,
    SE_RESTORE_NAME, GENERIC_WRITE, GENERIC_ALL, FILE_WRITE_DATA, or DELETE as a right (a name
    that merely contains it, FILE_SHARE_DELETE, is not the right);
  - none of the other ways to a data handle: FILE_READ_DATA and FILE_LIST_DIRECTORY (the same
    bit), FILE_GENERIC_*, FILE_ALL_ACCESS, MAXIMUM_ALLOWED, NtReadFile, BackupRead, MapViewOfFile,
    CreateFileMapping, and the other opens (ReOpenFile, CreateFile2, CreateFileA, NtCreateFile,
    NtOpenFile), each with its A/W/Ex spellings;
  - OpenFileById( occurs, and every occurrence asks for exactly FILE_READ_ATTRIBUTES as its access
    and carries FILE_FLAG_OPEN_REPARSE_POINT (a link is opened as itself, never followed). With
    the mask pinned at all three open sites the rights are an allow-list and the banned names are
    the backstop. FILE_FLAG_BACKUP_SEMANTICS is not pinned: without it a directory open fails,
    which the hard-link case turns red on Windows.

What this gate does NOT say: the file enables no privilege, but the by-id opens carry backup
semantics on the process token, so a file's ACL does not refuse them while SeBackupPrivilege is
enabled there. Names are not access-controlled by this call.

GREP LIMIT: lexical. A call built at run time, a control code reached by number, a right spelled
as a numeric mask or an access mask held in a variable is not seen, and a right named in a string
literal counts. The unit tests of the TU's result types and the real-NTFS cases pin the behaviour.
`--selftest` plants each violation in memory and requires the gate to name it.

Usage: python3 -I tests/test_win_ntfs_enum_lexical.py [--selftest]
"""
from __future__ import annotations

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
TARGET = os.path.join("agents", "core", "src", "win_ntfs_enum.cpp")
HINT = (" (this gate pins what win_ntfs_enum.cpp may ask of an NTFS volume, the contract in its docstring; "
        "if the contract legitimately changes, update ADR-3008, the .claude/routed-concerns-software-estate.md "
        "bounded-OS-call row and the header banner of win_ntfs_enum.hpp first, then tests/test_win_ntfs_enum_lexical.py)")

# The comment-free, whitespace-collapsed text the sibling gates already use: one scanner.
_spec = importlib.util.spec_from_file_location(
    "forensics_tier_wiring_lexical", os.path.join(HERE, "test_forensics_tier_wiring_lexical.py"))
_sib = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _sib
_spec.loader.exec_module(_sib)
canonical = _sib.canonical

_ID = r"(?<![A-Za-z0-9_])"
_END = r"(?![A-Za-z0-9_])"

ALLOWED_CODES = frozenset({"FSCTL_GET_NTFS_VOLUME_DATA", "FSCTL_QUERY_USN_JOURNAL",
                           "IOCTL_STORAGE_QUERY_PROPERTY", "FSCTL_ENUM_USN_DATA"})
CODE = re.compile(_ID + r"(?:FSCTL|IOCTL)_[A-Za-z0-9_]+")
CREATE_FILE = re.compile(_ID + r"CreateFileW\(")
GENERIC_READ = re.compile(_ID + r"GENERIC_READ" + _END)
OPEN_BY_ID = re.compile(_ID + r"OpenFileById\(")
# CreateFileW(<path>, <mask>,: the path argument holds a call, so it is matched as anything up to the comma.
CREATE_FILE_DEVICE = re.compile(_ID + r"CreateFileW\([^,]+,GENERIC_READ,")
CREATE_FILE_ROOT = re.compile(_ID + r"CreateFileW\([^,]+,FILE_READ_ATTRIBUTES,")
# OpenFileById(hint, &descriptor, <access>,: two argument expressions without a comma or a call, then exactly the right.
OPEN_BY_ID_OK = re.compile(_ID + r"OpenFileById\([^,()]+,[^,()]+,FILE_READ_ATTRIBUTES,")
# ... and the same call carries the reparse flag in its flags argument (the call holds no nested parens).
OPEN_BY_ID_REPARSE = re.compile(_ID + r"OpenFileById\([^;()]*" + _ID + r"FILE_FLAG_OPEN_REPARSE_POINT" + _END)

# (id, pattern, why). A match anywhere in the canonical text is a violation.
FORBIDDEN: list[tuple[str, str, str]] = [
    ("data-read", _ID + r"ReadFile\w*",
     "the volume device is given control codes and never read from"),
    ("data-write", _ID + r"(?:WriteFile\w*|SetFilePointer\w*)",
     "nothing here writes or seeks"),
    ("privilege", _ID + r"(?:AdjustTokenPrivileges|SE_BACKUP_NAME|SE_RESTORE_NAME|SeBackupPrivilege|SeRestorePrivilege)" + _END,
     "this file enables and adjusts no privilege (the by-id opens still carry backup semantics on the "
     "process token, so a file's ACL does not refuse them while SeBackupPrivilege is enabled there)"),
    ("write-right", _ID + r"(?:GENERIC_WRITE|GENERIC_ALL|FILE_WRITE_DATA|DELETE)" + _END,
     "no write, delete or all-access right is ever asked for"),
    ("data-right", _ID + r"(?:FILE_READ_DATA|FILE_LIST_DIRECTORY|FILE_GENERIC_(?:READ|WRITE|EXECUTE)|"
                         r"FILE_ALL_ACCESS|MAXIMUM_ALLOWED)" + _END,
     "no data-read or all-access right is ever asked for: the handles carry attribute rights only"),
    ("data-path", _ID + r"(?:NtReadFile|BackupRead|MapViewOfFile|CreateFileMapping)\w*",
     "no other way to read a file's data is spelled"),
    ("other-open", _ID + r"(?:ReOpenFile|CreateFile2|CreateFileA|NtCreateFile|NtOpenFile)" + _END,
     "the three path or id opens are CreateFileW( twice and OpenFileById(: no other open is spelled"),
]


def problems(raw: str | None) -> list[tuple[str, str]]:
    """Every violated rule as (id, message) over raw source text; empty when the gate holds."""
    if raw is None:
        return [("missing", f"{TARGET} is missing{HINT}")]
    text = canonical(raw)
    found: list[tuple[str, str]] = []
    codes = frozenset(CODE.findall(text))
    if codes != ALLOWED_CODES:
        found.append(("control-code", f"{TARGET} spells control codes {sorted(codes)}; exactly "
                      f"{sorted(ALLOWED_CODES)} are allowed{HINT}"))
    creates = len(CREATE_FILE.findall(text))
    if creates != 2:
        found.append(("create-file-count", f"{TARGET} holds {creates} CreateFileW( occurrence(s); it must hold "
                      f"exactly 2, the volume device and the volume root directory{HINT}"))
    reads = len(GENERIC_READ.findall(text))
    if reads != 1:
        found.append(("generic-read-count", f"{TARGET} names GENERIC_READ {reads} time(s); it must name it exactly "
                      f"once, on the volume device{HINT}"))
    if len(CREATE_FILE_DEVICE.findall(text)) != 1:
        found.append(("create-file-device-mask", f"{TARGET} must hold exactly one CreateFileW( whose access is "
                      f"exactly GENERIC_READ, the volume device{HINT}"))
    if len(CREATE_FILE_ROOT.findall(text)) != 1:
        found.append(("create-file-root-mask", f"{TARGET} must hold exactly one CreateFileW( whose access is "
                      f"exactly FILE_READ_ATTRIBUTES, the volume root directory{HINT}"))
    for rid, pattern, why in FORBIDDEN:
        if re.search(pattern, text):
            found.append((rid, f"{TARGET} spells a forbidden form: {why}{HINT}"))
    opens = len(OPEN_BY_ID.findall(text))
    if opens == 0:
        found.append(("open-by-id-missing", f"{TARGET} holds no OpenFileById( call; the names read opens by id{HINT}"))
    elif len(OPEN_BY_ID_OK.findall(text)) != opens:
        found.append(("open-by-id-right", f"{TARGET} holds an OpenFileById( call whose access is not "
                      f"exactly FILE_READ_ATTRIBUTES: a by-id open asks for the attribute-read right only{HINT}"))
    if opens and len(OPEN_BY_ID_REPARSE.findall(text)) != opens:
        found.append(("open-by-id-reparse", f"{TARGET} holds an OpenFileById( call without "
                      f"FILE_FLAG_OPEN_REPARSE_POINT: a by-id open must open a link as itself, never follow it{HINT}"))
    return found


def load(root: str = REPO_ROOT) -> str | None:
    path = os.path.join(root, TARGET)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def selftest() -> int:
    """Mutate the real source in memory (nothing on disk is touched) and require each mutation named."""
    failures: list[str] = []

    def expect(cond: bool, what: str) -> None:
        if not cond:
            failures.append(what)
            print(f"FAIL: {what}", file=sys.stderr)

    raw = load()
    expect(raw is not None, f"{TARGET} must exist")
    if raw is None:
        return 1
    base = problems(raw)
    expect(base == [], "the real tree must pass the gate: " + "; ".join(m for _, m in base))

    def ids(mutated: str) -> set[str]:
        return {rid for rid, _ in problems(mutated)}

    def planted(snippet: str) -> str:
        return raw + "\nvoid planted() { " + snippet + " }\n"

    expect(ids(planted("DeviceIoControl(h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &n, nullptr);")) == {"control-code"},
           "a fifth control code is named")
    expect("control-code" in ids(planted("(void)IOCTL_DISK_GET_DRIVE_GEOMETRY;")), "a fifth ioctl is named")
    expect("control-code" in ids(raw.replace("FSCTL_QUERY_USN_JOURNAL", "FSCTL_ENUM_USN_DATA")),
           "a missing control code is named")
    expect("create-file-count" in ids(planted("CreateFileW(p, FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, 0, nullptr);")),
           "a third CreateFileW is named")
    expect("create-file-count" in ids(planted("CreateFileW(p, FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, 0, nullptr);"))
           and "create-file-root-mask" in ids(planted("CreateFileW(p, FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, 0, nullptr);")),
           "a third CreateFileW with the root mask is named by count and by mask")
    root_open = "CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,"
    expect(root_open in raw, "the real root-directory open must keep the spelling the selftest widens")
    expect("create-file-root-mask" in ids(raw.replace(root_open, "CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | FILE_READ_EA,")),
           "a widened root-directory mask is named")
    device_open = "CreateFileW(path.c_str(), GENERIC_READ,"
    expect(device_open in raw, "the real device open must keep the spelling the selftest widens")
    expect("create-file-device-mask" in ids(raw.replace(device_open, "CreateFileW(path.c_str(), GENERIC_READ | FILE_READ_EA,")),
           "a widened device mask is named")
    expect("generic-read-count" in ids(planted("(void)GENERIC_READ;")), "a second GENERIC_READ is named")
    expect("data-read" in ids(planted("ReadFile(h, b, 1, &n, nullptr);")), "ReadFile is named")
    expect("data-read" in ids(planted("ReadFileEx(h, b, 1, &o, nullptr);")), "ReadFileEx is named")
    expect("data-write" in ids(planted("WriteFile(h, b, 1, &n, nullptr);")), "WriteFile is named")
    expect("data-write" in ids(planted("SetFilePointerEx(h, z, nullptr, 0);")), "SetFilePointer is named")
    expect("privilege" in ids(planted("AdjustTokenPrivileges(t, FALSE, &p, 0, nullptr, nullptr);")),
           "AdjustTokenPrivileges is named")
    expect("privilege" in ids(planted("(void)SE_BACKUP_NAME;")), "SE_BACKUP_NAME is named")
    expect("privilege" in ids(planted("(void)SE_RESTORE_NAME;")), "SE_RESTORE_NAME is named")
    for right in ("GENERIC_WRITE", "GENERIC_ALL", "FILE_WRITE_DATA", "DELETE"):
        expect("write-right" in ids(planted(f"(void){right};")), f"{right} as a right is named")
    expect("write-right" not in ids(planted("(void)FILE_SHARE_DELETE;")), "FILE_SHARE_DELETE is not the DELETE right")
    expect("open-by-id-right" in ids(planted("::OpenFileById(hint, &d, GENERIC_READ, 0, nullptr, 0);")),
           "a data right on OpenFileById is named")
    expect("open-by-id-right" in ids(planted("::OpenFileById(hint, &d, FILE_READ_DATA, 0, nullptr, 0);")),
           "a different right on OpenFileById is named")
    expect("open-by-id-right" in ids(planted("::OpenFileById(hint, &d, FILE_READ_ATTRIBUTES | FILE_READ_EA, 0, nullptr, "
                                             "FILE_FLAG_OPEN_REPARSE_POINT);")),
           "an extra right beside FILE_READ_ATTRIBUTES on OpenFileById is named")
    for name in ("FILE_READ_DATA", "FILE_LIST_DIRECTORY", "FILE_GENERIC_READ", "FILE_GENERIC_WRITE",
                 "FILE_ALL_ACCESS", "MAXIMUM_ALLOWED"):
        expect("data-right" in ids(planted(f"(void){name};")), f"{name} is named")
    expect("data-right" not in ids(planted("(void)FILE_READ_ATTRIBUTES;")), "FILE_READ_ATTRIBUTES is not a data right")
    for call in ("NtReadFile(h, 0, 0, 0, &io, b, 1, 0, 0);", "BackupRead(h, b, 1, &n, FALSE, FALSE, &c);",
                 "BackupReadFoo(h);", "MapViewOfFile(m, 4, 0, 0, 0);", "MapViewOfFileEx(m, 4, 0, 0, 0, 0);",
                 "CreateFileMappingW(h, 0, 2, 0, 0, 0);", "CreateFileMappingA(h, 0, 2, 0, 0, 0);",
                 "CreateFileMappingNumaW(h, 0, 2, 0, 0, 0, 0);"):
        expect("data-path" in ids(planted(call)), f"{call.split('(')[0]} is named")
    for call in ("ReOpenFile(h, 1, 0, 0);", "CreateFile2(p, 1, 0, 3, 0);", "CreateFileA(p, 1, 0, 0, 3, 0, 0);",
                 "NtCreateFile(&h, 1, &oa, &io, 0, 0, 0, 1, 0, 0, 0);", "NtOpenFile(&h, 1, &oa, &io, 0, 0);"):
        expect("other-open" in ids(planted(call)), f"{call.split('(')[0]} is named")
    expect("open-by-id-reparse" in ids(planted("::OpenFileById(hint, &d, FILE_READ_ATTRIBUTES, 0, nullptr, "
                                               "FILE_FLAG_BACKUP_SEMANTICS);")),
           "a by-id open without the reparse flag is named")
    expect("open-by-id-reparse" in ids(raw.replace("FILE_FLAG_OPEN_REPARSE_POINT", "FILE_FLAG_NO_BUFFERING")),
           "the reparse flag dropped from the real by-id open is named")
    expect("open-by-id-missing" in ids(raw.replace("OpenFileById(", "OpenFileByName(")),
           "a TU with no OpenFileById is named")
    expect(ids(raw + "\n// ReadFile( WriteFile( GENERIC_WRITE FSCTL_SET_SPARSE CreateFileW( DELETE\n"
              "/* AdjustTokenPrivileges OpenFileById(h, &d, GENERIC_ALL */\n") == set(),
           "a comment that names a forbidden form is not a violation")
    expect("missing" in {rid for rid, _ in problems(None)}, "a missing TU is named")
    if failures:
        print(f"{len(failures)} selftest failure(s)", file=sys.stderr)
        return 1
    print("selftest ok")
    return 0


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()
    found = problems(load())
    for _rid, message in found:
        print(f"FAIL: {message}", file=sys.stderr)
    if found:
        return 1
    print(f"ok: {TARGET} keeps its NTFS read contract")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
