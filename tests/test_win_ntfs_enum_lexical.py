#!/usr/bin/env python3
"""Lexical pin: what agents/core/src/win_ntfs_enum.cpp may ask of an NTFS volume.

The NTFS volume reads are agent-core code, and the files plugin calls them on Windows. Their
bodies sit outside that plugin's source tripwire (tests/test_file_search_source_tripwire.py), which
pins only the plugin's calls to them. The privileged
calls live in this one TU, so this gate keeps its contract reviewable. Over the TU with backslash-
newline splices undone and comments stripped (the comment scanner the sibling gates use), so a
splice hides neither a token nor a directive:

  - no form that scanner cannot place: no raw string literal (with any prefix), no `'` outside a
    string or comment that is not part of a plain character literal after whitespace, `(`, `,` or
    `=` (so no digit separator), no __has_include or __has_embed (a header name is not a comment's
    start), and no backslash followed by spaces or tabs before the line end (compilers differ on
    whether that is a splice). The scanner misreads each, and text it takes for a comment is
    hidden from every pin below;
  - the set of FSCTL_ and IOCTL_ names is exactly FSCTL_GET_NTFS_VOLUME_DATA,
    FSCTL_QUERY_USN_JOURNAL, IOCTL_STORAGE_QUERY_PROPERTY, FSCTL_ENUM_USN_DATA and
    FSCTL_READ_USN_JOURNAL;
  - the only way a control code leaves the file is DeviceIoControl, at exactly five call sites whose
    first argument is spelled `h` or `dev.get()` and whose second is those five names, each once:
    a sixth call, a duplicate, a code held in a variable or spelled as a number (the site's second
    argument is then not a name), anything else in the handle slot (a comma expression or a call
    there would shift which argument is read) and a DeviceIoControl named without a call all fail
    the site pin;
  - none of NtFsControlFile, NtDeviceIoControlFile, ZwFsControlFile or ZwDeviceIoControlFile, which
    reach the same codes without DeviceIoControl (a name in a string literal counts, so a lookup
    by name is refused too);
  - every GetProcAddress is spelled `GetProcAddress(ntdll, "<name>")`, and the names are exactly
    NtQueryInformationFile and RtlNtStatusToDosError: no other ntdll lookup is made, and no
    loader-family name (an identifier of Ldr and an uppercase letter, LdrGetProcedureAddress and
    its kin) is spelled, by call or in a string;
  - the words define and undef (matched as whole words, so `# define` and the `%:` digraph count,
    and so does either word in a string literal) occur exactly twice, and each of the two include
    guards, WIN32_LEAN_AND_MEAN and NOMINMAX, appears once in its exact canonical spelling
    (`#ifndef X #define X #endif`): no macro is
    defined, redefined or undefined beyond them, so none can rebind a name the pins below read
    (a control code, a right) and none can assemble one by token pasting;
  - read_file_names_by_id reads the clock as the statement right before the driver call and hands
    the value to read_names_raw, so the names budget counts the slot wait (ADR-3008 D2);
  - CreateFileW( occurs exactly twice, each spelled `CreateFileW(path.c_str(), <right>,`: once with
    exactly GENERIC_READ (the volume device: a handle that is only ever given control codes) and
    once with exactly FILE_READ_ATTRIBUTES (the volume root directory), and GENERIC_READ is named
    exactly once;
  - none of ReadFile, WriteFile, SetFilePointer, AdjustTokenPrivileges, SE_BACKUP_NAME,
    SE_RESTORE_NAME, GENERIC_WRITE, GENERIC_ALL, FILE_WRITE_DATA, or DELETE as a right (a name
    that merely contains it, FILE_SHARE_DELETE, is not the right);
  - none of these other ways to a data handle, by name: FILE_READ_DATA and FILE_LIST_DIRECTORY
    (the same bit), FILE_GENERIC_*, FILE_ALL_ACCESS, MAXIMUM_ALLOWED, NtReadFile, BackupRead,
    MapViewOfFile, CreateFileMapping, and these other opens (ReOpenFile, CreateFile2, CreateFileA,
    NtCreateFile, NtOpenFile), each with its A/W/Ex spellings;
  - OpenFileById( occurs, and every occurrence is spelled
    `OpenFileById(hint, &d, FILE_READ_ATTRIBUTES,` (exactly that right as its access) and carries
    FILE_FLAG_OPEN_REPARSE_POINT (a link is opened as itself, never followed). With the mask
    pinned at all three open sites the rights are an allow-list and the banned names are the
    backstop. FILE_FLAG_BACKUP_SEMANTICS is not pinned: without it a directory open fails,
    which the hard-link case turns red on Windows.

What this gate does NOT say: the file enables no privilege, but the by-id opens carry backup
semantics on the process token, so a file's ACL does not refuse them while SeBackupPrivilege is
enabled there. Names are not access-controlled by this call.

GREP LIMIT: lexical, over this one file's text, and the preprocessor is not run. A name that a
macro from an included header rebinds or assembles is not seen (measured:
`_CRT_CONCATENATE(Device, IoControl)(...)` passes), and anything an included file or another TU
does is not seen. An ntdll function reached by a direct import is seen only when it is a name banned
above. A call built at run time, a right spelled as a numeric mask, an access mask held in a
variable, a function reached by an ordinal or by a module other than the two pinned GetProcAddress
literals, or a system call made without a named API is not seen, and a name in a string literal
counts. A control code spelled as a number is seen only at a DeviceIoControl( site, where the site
pin refuses it. The budget pin sees the statement order of one function, not what the worker does
with the value. The comment scanner is not a C++ lexer: beyond the forms refused above, any
construct on which it and the compiler disagree about where a literal or a comment ends hides text
from every pin, and it was not compared with MSVC, which builds the Windows body. The banned calls
and rights are lists of names, not every way to open, write or delete: one that is not named is not
seen (measured: `CreateFileTransactedW(p, FILE_APPEND_DATA, ...)`, `DeleteFileW(p)` and
`std::ofstream out(p)` pass), so only the three pinned opens have their rights checked. The unit
tests of the TU's result types and the real-NTFS cases pin the behaviour.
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
                           "IOCTL_STORAGE_QUERY_PROPERTY", "FSCTL_ENUM_USN_DATA",
                           "FSCTL_READ_USN_JOURNAL"})
CODE = re.compile(_ID + r"(?:FSCTL|IOCTL)_[A-Za-z0-9_]+")
CREATE_FILE = re.compile(_ID + r"CreateFileW\(")
GENERIC_READ = re.compile(_ID + r"GENERIC_READ" + _END)
OPEN_BY_ID = re.compile(_ID + r"OpenFileById\(")
# Every spelling of DeviceIoControl (a call, an address-of, a string), against the call sites that
# name a code: DeviceIoControl(<handle>,<second argument>,. The handle is spelled exactly, so a comma in
# the first argument cannot shift which argument is read.
DEVICE_IO = re.compile(_ID + r"DeviceIoControl\w*")
DEVICE_IO_SITE = re.compile(_ID + r"DeviceIoControl\((?:h|dev\.get\(\)),([^,;]*),")
# The ntdll names GetProcAddress may be asked for, each a string literal.
ALLOWED_PROCS = frozenset({"NtQueryInformationFile", "RtlNtStatusToDosError"})
GET_PROC = re.compile(_ID + r"GetProcAddress\w*")
GET_PROC_SITE = re.compile(_ID + r'GetProcAddress\(ntdll,"([A-Za-z0-9_]+)"\)')
# The names budget: the clock is read as the statement before the driver call, captured by the worker
# lambda and handed to read_names_raw (the canonical text holds no whitespace around punctuation).
NAMES_CLOCK = re.compile(
    _ID + r"started=std::chrono::steady_clock::now\(\);return bounded_run::run_bounded_read<FileNames>\(g_names_slot,"
    r"[^;{}]*\[[^\]]*" + _ID + r"started" + _END + r"[^\]]*\]\{return read_names_raw\([^;]*"
    + _ID + r"started" + _END + r"[^;]*\);\}\);")
# Every macro definition or removal, as whole words: `#define`, `# define`, `%:define`, `#undef`. The two
# include guards the TU opens with, in their canonical spelling; a name-only allow-list would pass
# `#define NOMINMAX(a, b) a##b`, so the whole block is matched.
MACRO_WORD = re.compile(_ID + r"(?:define|undef)" + _END)
INCLUDE_GUARDS = ("#ifndef WIN32_LEAN_AND_MEAN #define WIN32_LEAN_AND_MEAN #endif",
                  "#ifndef NOMINMAX #define NOMINMAX #endif")
# CreateFileW(path.c_str(), <mask>, and OpenFileById(hint, &d, <access>,: the arguments before the right are
# spelled exactly, for the same reason.
CREATE_FILE_DEVICE = re.compile(_ID + r"CreateFileW\(path\.c_str\(\),GENERIC_READ,")
CREATE_FILE_ROOT = re.compile(_ID + r"CreateFileW\(path\.c_str\(\),FILE_READ_ATTRIBUTES,")
OPEN_BY_ID_OK = re.compile(_ID + r"OpenFileById\(hint,&d,FILE_READ_ATTRIBUTES,")
# ... and the same call carries the reparse flag in its flags argument (the call holds no nested parens).
OPEN_BY_ID_REPARSE = re.compile(_ID + r"OpenFileById\([^;()]*" + _ID + r"FILE_FLAG_OPEN_REPARSE_POINT" + _END)
# Forms the comment scanner cannot place, refused instead of modelled. Over the whole text (comments too: the
# scan that would exclude them is the one in doubt): a raw string, a backslash then spaces then the line end,
# and a header-name test. And, in the comment-free text, a string literal or a plain character literal after
# whitespace, `(`, `,` or `=`: a `'` left once those are removed is not one (a digit separator, which the
# scanner reads as a quote).
UNPLACED = re.compile(r'R"[^()\\\s"]{0,16}\(|\\[ \t\f\v]+\r?\n|__has_(?:include|embed)')
PLAIN_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"|(?<![^\s(,=])(?:u8|[LuU])?\'(?:[^\'\\\n]|\\.)\'')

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
    ("native-control", _ID + r"(?:NtFsControlFile|NtDeviceIoControlFile|ZwFsControlFile|ZwDeviceIoControlFile)\w*",
     "control codes are sent by DeviceIoControl( only: no native control-file form is spelled, by call or by name"),
    ("native-lookup", _ID + r"Ldr[A-Z]\w*",
     "ntdll functions are looked up through the two pinned GetProcAddress literals only: no loader-family "
     "(Ldr*) function is spelled, by call or by name"),
]


def unsplice(raw: str) -> str:
    """Undo backslash-newline line splices, which the compiler does before it lexes a token."""
    return raw.replace("\\\r\n", "").replace("\\\n", "")


def problems(raw: str | None) -> list[tuple[str, str]]:
    """Every violated rule as (id, message) over raw source text; empty when the gate holds."""
    if raw is None:
        return [("missing", f"{TARGET} is missing{HINT}")]
    unspliced = unsplice(raw)
    text = canonical(unspliced)
    found: list[tuple[str, str]] = []
    if UNPLACED.search(unspliced) or "'" in PLAIN_LITERAL.sub(" ", _sib.strip_comments(unspliced)):
        found.append(("unscannable", f"{TARGET} holds a form the comment scanner cannot place: a raw string literal, "
                      f"a ' that is not a plain character literal after whitespace, `(`, `,` or `=` (a digit "
                      f"separator), __has_include or __has_embed, or a backslash followed by spaces before the "
                      f"line end; text it takes for a comment is hidden from every pin here{HINT}"))
    codes = frozenset(CODE.findall(text))
    if codes != ALLOWED_CODES:
        found.append(("control-code", f"{TARGET} spells control codes {sorted(codes)}; exactly "
                      f"{sorted(ALLOWED_CODES)} are allowed{HINT}"))
    sites = DEVICE_IO_SITE.findall(text)
    if len(DEVICE_IO.findall(text)) != len(sites) or sorted(sites) != sorted(ALLOWED_CODES):
        found.append(("device-io-control", f"{TARGET} must spell DeviceIoControl at exactly five call sites whose "
                      f"second argument is, once each, {sorted(ALLOWED_CODES)}; found second arguments "
                      f"{sorted(sites)} among {len(DEVICE_IO.findall(text))} occurrence(s){HINT}"))
    procs = GET_PROC_SITE.findall(text)
    if len(GET_PROC.findall(text)) != len(procs) or sorted(procs) != sorted(ALLOWED_PROCS):
        found.append(("get-proc-address", f"{TARGET} may call GetProcAddress only with a string literal, for exactly "
                      f"{sorted(ALLOWED_PROCS)}; found {sorted(procs)} among {len(GET_PROC.findall(text))} "
                      f"occurrence(s){HINT}"))
    macros = len(MACRO_WORD.findall(text))
    if macros != len(INCLUDE_GUARDS) or any(text.count(guard) != 1 for guard in INCLUDE_GUARDS):
        found.append(("macro-definition", f"{TARGET} must define no macro and undefine none beyond its two include "
                      f"guards, each once as `#ifndef X #define X #endif` for WIN32_LEAN_AND_MEAN and NOMINMAX; "
                      f"found {macros} define/undef word(s): a macro can rebind a control code or a right the "
                      f"pins here read, or assemble a banned name by token pasting{HINT}"))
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
    if not NAMES_CLOCK.search(text):
        found.append(("names-budget-clock", f"{TARGET}: read_file_names_by_id must read std::chrono::steady_clock::now() "
                      f"as the statement right before bounded_run::run_bounded_read<FileNames>(g_names_slot, ..., capture "
                      f"`started` in the worker lambda and pass it to read_names_raw; a clock read inside the worker "
                      f"starts the names budget after the slot wait and the call can then run past its deadline{HINT}"))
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

    fifth = "DeviceIoControl(h, {}, nullptr, 0, nullptr, 0, &n, nullptr);"
    expect(ids(planted(fifth.format("FSCTL_SET_SPARSE"))) == {"control-code", "device-io-control"},
           "a sixth control code is named by the code set and by the site pin")
    expect("control-code" in ids(planted("(void)IOCTL_DISK_GET_DRIVE_GEOMETRY;")), "a sixth ioctl is named")
    expect(ids(planted(fifth.format("FSCTL_CREATE_USN_JOURNAL"))) == {"control-code", "device-io-control"},
           "a journal create is named")
    expect(ids(planted(fifth.format("FSCTL_READ_USN_JOURNAL"))) == {"device-io-control"},
           "a second journal read site is named")
    expect("control-code" in ids(raw.replace("FSCTL_QUERY_USN_JOURNAL", "FSCTL_ENUM_USN_DATA")),
           "a missing control code is named")
    # Routes to a sixth control code that the code-name set cannot see: a number, a variable, a
    # duplicate of an allowed name, the native control-file calls, and a lookup in ntdll.
    expect(ids(planted(fifth.format("0x00090018"))) == {"device-io-control"}, "a numeric control code is named")
    expect(ids(planted("const DWORD code = 0x00090018; " + fifth.format("code"))) == {"device-io-control"},
           "a control code held in a variable is named")
    expect(ids(planted(fifth.format("FSCTL_QUERY_USN_JOURNAL"))) == {"device-io-control"},
           "a sixth call that names an allowed code is named")
    expect(ids(planted("(void)&DeviceIoControl;")) == {"device-io-control"}, "DeviceIoControl named without a call is named")
    expect(ids(planted('(void)"DeviceIoControl";')) == {"device-io-control"}, "DeviceIoControl in a string is named")
    for name in ("NtFsControlFile", "NtDeviceIoControlFile", "ZwFsControlFile", "ZwDeviceIoControlFile"):
        expect(ids(planted(f"{name}(h, 0, 0, 0, &io, 0x00090018, 0, 0, 0, 0);")) == {"native-control"},
               f"{name} is named")
        expect(ids(planted(f'(void)"{name}";')) == {"native-control"}, f"{name} in a string is named")
    site = "::DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, nullptr,"
    expect(site in raw, "the real journal site must keep the spelling the selftest swaps a number into")
    swapped = raw.replace(site, "::DeviceIoControl(h, 0x000900f4, nullptr,") + "\nvoid kept() { (void)FSCTL_QUERY_USN_JOURNAL; }\n"
    expect(ids(swapped) == {"device-io-control"}, "a number swapped into a real site is named though the code's name is still spelled")
    proc = 'GetProcAddress(ntdll, {});'
    expect(ids(planted(proc.format('"NtFsControlFile"'))) == {"get-proc-address", "native-control"},
           "a lookup of NtFsControlFile is named")
    expect(ids(planted(proc.format('"NtSetInformationFile"'))) == {"get-proc-address"}, "a third ntdll name is named")
    expect(ids(planted(proc.format("name.c_str()"))) == {"get-proc-address"}, "a non-literal GetProcAddress name is named")
    expect(ids(planted(proc.format("MAKEINTRESOURCEA(7)"))) == {"get-proc-address"}, "an ordinal lookup is named")
    expect(ids(planted(proc.format('"NtQuery" "InformationFile"'))) == {"get-proc-address"}, "a spliced literal is named")
    expect(ids(planted("(void)&GetProcAddress;")) == {"get-proc-address"}, "GetProcAddress named without a call is named")
    expect(ids(raw.replace('"RtlNtStatusToDosError"', '"RtlNtStatusToDosErrorW"')) == {"get-proc-address"},
           "one of the two pinned ntdll names changed is named")
    # Routes the name pins cannot see on their own: a macro that rebinds or assembles a name, a
    # line splice inside a token, and a loader-family lookup.
    guard = "#define NOMINMAX\n"
    expect(guard in raw, "the real NOMINMAX guard must keep the spelling the selftest plants macros after")
    rebind = ("#undef {0}\n#define {0} {1}\n")
    expect(ids(raw.replace(guard, guard + rebind.format("FSCTL_ENUM_USN_DATA", "0x000980c8"), 1)) == {"macro-definition"},
           "a rebinding of an allowed control code is named")
    expect(ids(raw.replace(guard, guard + rebind.format("FILE_READ_ATTRIBUTES", "0x10000000"), 1)) == {"macro-definition"},
           "a rebinding of the attribute-read right is named")
    expect(ids(planted("\n#define DIO Device##IoControl\nDIO(h, 0x000980c8, nullptr, 0, nullptr, 0, &n, nullptr);"))
           == {"macro-definition"}, "a token-pasting macro is named")
    expect(ids(raw.replace(guard, "#define NOMINMAX(a, b) a##b\n", 1)) == {"macro-definition"},
           "a parameter list on an allowed macro name is named")
    expect(ids(planted("\n%:define DIO Device%:%:IoControl\nDIO(h, 0x000980c8, nullptr, 0, nullptr, 0, &n, nullptr);"))
           == {"macro-definition"}, "a %:define digraph is named")
    expect(ids(planted("\n# define DIO Device##IoControl\nDIO(h, 0x000980c8, nullptr, 0, nullptr, 0, &n, nullptr);"))
           == {"macro-definition"}, "a `# define` with a space is named")
    expect(ids(planted('(void)"could not define";')) == {"macro-definition"},
           "the word define in a string literal is named")
    # Forms the comment scanner misreads, each hiding a rebinding behind what it takes for a comment:
    # a digit separator, a prefixed raw string, and a backslash-space line end (a splice or not, by compiler).
    hidden = "#define FSCTL_ENUM_USN_DATA 0x000980c8\n// */\n"
    separator = "constexpr int kCap = 1'024; constexpr char kTag[] = \"'/*\";\n"
    expect(ids(raw.replace(guard, guard + "#endif\n" + separator + hidden + "#if 1\n", 1))
           == {"unscannable"}, "a digit separator that hides a rebinding is named")
    expect(ids(raw.replace(guard, guard + "#endif\nconstexpr wchar_t kTag[] = LR\"(\"/*)\";\n" + hidden + "#if 1\n", 1))
           == {"unscannable"}, "a prefixed raw string that hides a rebinding is named")
    expect(ids(raw.replace(guard, guard + "#endif\n#if __has_include(<x/*>)\n#endif\n" + hidden + "#if 1\n", 1))
           == {"unscannable"}, "a header-name test that hides a rebinding is named")
    for literal in ('R"(x)"', 'u8R"d(x)d"', "1'024", "0x1p+'0"):
        expect(ids(planted(f"(void){literal};")) == {"unscannable"}, f"{literal} is named")
    expect(ids(planted("wchar_t a = L'\\\\'; char b{ '\\'' }; f('\"', u8'y'); // it's a comment")) == set(),
           "a plain character literal and an apostrophe in a comment are not violations")
    expect(ids(planted("DeviceIo\\ \nControl(h, 0x000980c8, nullptr, 0, nullptr, 0, &n, nullptr);")) == {"unscannable"},
           "a call split by a backslash-space line end is named")
    expect(ids(raw.replace(guard, guard + "#endif\n// note \\\t\n#define FSCTL_ENUM_USN_DATA 0x000980c8\n#if 1\n", 1))
           == {"macro-definition", "unscannable"}, "a rebinding after a comment that ends in a backslash-tab is named")
    # A comma in the arguments before the pinned one, which would shift which argument is read.
    comma_handle = ("::DeviceIoControl((void(FSCTL_QUERY_USN_JOURNAL), FSCTL_QUERY_USN_JOURNAL, h), "
                    "0x000900f4, nullptr,")
    expect(ids(raw.replace(site, comma_handle)) == {"device-io-control"},
           "a comma expression in the handle slot of a real site is named")
    real_proc = '::GetProcAddress(ntdll, "RtlNtStatusToDosError")'
    expect(real_proc in raw, "the real ntdll lookup must keep the spelling the selftest swaps a comma expression into")
    comma_module = '::GetProcAddress((HMODULE)(ntdll, "RtlNtStatusToDosError"), "NtSetInformationFile")'
    expect(ids(raw.replace(real_proc, comma_module)) == {"get-proc-address"},
           "a comma expression in the module slot of a real lookup is named")
    expect(ids(planted("DeviceIo\\\nControl(h, 0x000980c8, nullptr, 0, nullptr, 0, &n, nullptr);")) == {"device-io-control"},
           "a spliced DeviceIoControl call is named")
    expect(ids(planted('(void)"NtFsCont\\\nrolFile";')) == {"native-control"}, "a spliced NtFsControlFile literal is named")
    expect(ids(planted("LdrGetProcedureAddress(m, &name, 0, &fn);")) == {"native-lookup"},
           "an LdrGetProcedureAddress call is named")
    expect(ids(planted(proc.format('"LdrGetProcedureAddress"'))) == {"get-proc-address", "native-lookup"},
           "a lookup of LdrGetProcedureAddress is named")
    expect("create-file-count" in ids(planted("CreateFileW(p, FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, 0, nullptr);")),
           "a third CreateFileW is named")
    expect(ids(planted("CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, 0, nullptr);"))
           == {"create-file-count", "create-file-root-mask"},
           "a third CreateFileW with the root mask is named by count and by mask")
    root_open = "CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,"
    expect(root_open in raw, "the real root-directory open must keep the spelling the selftest widens")
    expect("create-file-root-mask" in ids(raw.replace(root_open, "CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | FILE_READ_EA,")),
           "a widened root-directory mask is named")
    device_open = "CreateFileW(path.c_str(), GENERIC_READ,"
    expect(device_open in raw, "the real device open must keep the spelling the selftest widens")
    expect("create-file-device-mask" in ids(raw.replace(device_open, "CreateFileW(path.c_str(), GENERIC_READ | FILE_READ_EA,")),
           "a widened device mask is named")
    device_call = "CreateFileW(first_of(path.c_str(), GENERIC_READ, 0), 0xC0000000,"
    expect(ids(raw.replace(device_open, device_call)) == {"create-file-device-mask"},
           "a call in the path slot of the device open is named")
    root_call = "CreateFileW(first_of(path.c_str(), FILE_READ_ATTRIBUTES, 0), 0xC0000000,"
    expect(ids(raw.replace(root_open, root_call)) == {"create-file-root-mask"},
           "a call in the path slot of the root-directory open is named")
    by_id_open = "::OpenFileById(hint, &d, FILE_READ_ATTRIBUTES,"
    expect(by_id_open in raw, "the real by-id open must keep the spelling the selftest swaps a braced hint into")
    braced_hint = "::OpenFileById(Hint{hint, &d, FILE_READ_ATTRIBUTES, 0}, &d, 0x80000000,"
    expect(ids(raw.replace(by_id_open, braced_hint)) == {"open-by-id-right"},
           "a braced list in the hint slot of the by-id open is named")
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
    # The budget wiring: the clock read moved into the worker, or captured but a fresh read handed on.
    clock = "    const auto started = std::chrono::steady_clock::now();\n"
    capture = ("[vol = std::string(volume), copy = ids, started, deadline] {\n"
               "            return read_names_raw(vol, copy, started, deadline);")
    expect(clock in raw and capture in raw, "the real names call must keep the spelling the selftest moves the clock out of")
    in_worker = raw.replace(clock, "", 1).replace(
        capture, "[vol = std::string(volume), copy = ids, deadline] {\n"
                 "            const auto started = std::chrono::steady_clock::now();\n"
                 "            return read_names_raw(vol, copy, started, deadline);", 1)
    expect(ids(in_worker) == {"names-budget-clock"}, "the names clock read moved into the worker is named")
    expect(ids(raw.replace("read_names_raw(vol, copy, started, deadline)",
                           "read_names_raw(vol, copy, std::chrono::steady_clock::now(), deadline)", 1)) == {"names-budget-clock"},
           "a fresh clock read handed to the worker instead of `started` is named")
    driver = "    return bounded_run::run_bounded_read<FileNames>(\n        g_names_slot, deadline, \"ntfs_file_names\","
    expect(driver in raw, "the real names call must keep the spelling the selftest separates from the clock read")
    expect(ids(raw.replace(driver, "    (void)deadline;\n" + driver, 1)) == {"names-budget-clock"},
           "a statement between the clock read and the driver call is named")
    expect(ids(raw + "\n// ReadFile( WriteFile( GENERIC_WRITE FSCTL_SET_SPARSE CreateFileW( DELETE NtFsControlFile\n"
              "/* AdjustTokenPrivileges OpenFileById(h, &d, GENERIC_ALL DeviceIoControl(h, 0x1, GetProcAddress(m, n) */\n") == set(),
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
