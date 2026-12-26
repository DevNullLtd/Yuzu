#!/usr/bin/env python3
"""Lexical gate for the bounded account-name lookup (agent core).

Pinned in source text:
  * in agent core an account is looked up by id in account_name_read.cpp, plus the frozen uses of
    process_enum.cpp and linux_login_sessions.cpp;
  * the processes plugin names no account lookup and neither reader's test seam;
  * the exported read_account_names takes the ids and a deadline: no default argument, no
    std::function and no overload (ADR-3008 D5);
  * the lookup TU makes one bounded read, on its own slot, with the caller's deadline and a time
    budget counted from the call with that deadline; each OS call
    is given its own buffer and that buffer's size; a passwd lookup is made once per id, with a
    buffer at its ceiling; no SID is parsed by the OS.

Best-effort: a name built by a macro or through a function pointer is not seen. Every check has a
planted mutant in self_check(), so a check that stops matching fails the gate.
"""
import functools
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

# Each mutant changes one file, so the other files are lexed once.
lex = functools.lru_cache(maxsize=None)(lexh.lex)

CORE = "agents/core/"
PLUGIN = "agents/plugins/processes/"
TU = "agents/core/src/account_name_read.cpp"
PUBLIC = "agents/core/include/yuzu/agent/account_name_read.hpp"
# The one export, whole: a default argument or a std::function parameter breaks the match.
SIGNATURE = re.compile(
    r"\bYUZU_EXPORT\s+AccountNameRead\s+read_account_names\s*\(\s*const\s+std::vector<std::string>&"
    r"\s*ids\s*,\s*std::chrono::milliseconds\s+deadline\s*\)\s*;")
BY_ID = re.compile(r"\b(LookupAccountSid\w*|getpwuid\w*)\b")
# The code uses allowed per file; comments and string literals are not counted.
FROZEN = {
    TU: {"LookupAccountSidW": 1, "getpwuid_r": 1},
    "agents/core/src/process_enum.cpp": {"LookupAccountSidW": 1, "getpwuid_r": 1},
    "agents/core/src/linux_login_sessions.cpp": {"getpwuid_r": 1},
}
PLUGIN_BANS = re.compile(
    r"\b(LookupAccountSid\w*|LookupAccountName\w*|getpwuid\w*|getpwnam\w*|"
    r"read_account_names_for_test|read_process_details_for_test)\b")
SEAM_INCLUDE = re.compile(r'"(?:account_name|process_detail)_read_seam\.hpp"')
# What the TU must say, each exactly once.
PINS = {
    "one bounded read, its own slot, the caller's deadline":
        r"\brun_bounded_read\s*<\s*AccountNameRead\s*>\s*\(\s*g_account_name_slot\s*,\s*deadline\s*,",
    "one slot": r"\bSingleFlightSlot\s*&\s*g_account_name_slot\s*=",
    "the time budget is asked with the caller's deadline":
        r"\btime_budget_spent\s*\(\s*started\s*,\s*deadline\s*,",
    "the OS lookup runs with the caller's deadline, the budget counted from the call":
        r"const\s+auto\s+started\s*=\s*std::chrono::steady_clock::now\s*\(\s*\)\s*;[\s\S]{0,200}?"
        r"return\s+run\s*\(\s*std::move\(\*owned\)\s*,\s*deadline\s*,\s*look_up\s*,\s*"
        r"\[\s*started\s*,\s*deadline\s*\]",
    "getpwuid_r and its buffer":
        r"::getpwuid_r\s*\(\s*uid\s*,\s*&entry\s*,\s*buffer\.data\(\)\s*,\s*buffer\.size\(\)\s*,"
        r"\s*&found\s*\)",
    "the passwd buffer's ceiling": r"\bkMaxPasswdBufferBytes\s*=\s*64\s*\*\s*1024\s*;",
    "one passwd lookup, in no loop, with a buffer at the ceiling":
        r"\blook_up\s*\(\s*const\s+std::string&\s+id\s*\)\s*\{\s*const\s+auto\s+uid\s*=\s*"
        r"static_cast<uid_t>\(sh::parse_uid_text\(id\)\.value_or\(0\)\)\s*;\s*"
        r"std::vector<char>\s+buffer\s*\(\s*kMaxPasswdBufferBytes\s*\)\s*;\s*"
        r"passwd\s+entry\s*\{\s*\}\s*;\s*passwd\s*\*\s*found\s*=\s*nullptr\s*;\s*"
        r"const\s+int\s+rc\s*=\s*::getpwuid_r\s*\(",
    "the passwd answer is classified, and not retried":
        r"&found\s*\)\s*;\s*const\s+auto\s+cause\s*=\s*"
        r"sh::account_name_cause_of_getpwuid\s*\(\s*rc\s*,\s*found\s*!=\s*nullptr\s*\)\s*;\s*"
        r"if\s*\(\s*!cause\s*\)\s*return\s*\{\s*std::string\(found->pw_name\)\s*,\s*0\s*\}\s*;\s*"
        r"return\s+without_name\s*\(\s*\*cause\s*,\s*\*cause\s*==\s*sh::AccountNameCause::lookup_failed"
        r"\s*\?\s*rc\s*:\s*0\s*\)\s*;",
    "the SID lookup's error is classified, and the value used is that cause and the OS error":
        r"\bconst\s+auto\s+cause\s*=\s*sh::account_name_cause_of_win32\s*\(\s*error\s*\)\s*;\s*"
        r"return\s+without_name\s*\(\s*cause\s*,\s*cause\s*==\s*sh::AccountNameCause::lookup_failed"
        r"\s*\?\s*static_cast<int>\(\s*error\s*\)\s*:\s*0\s*\)\s*;",
    "LookupAccountSidW and its buffers":
        r"::LookupAccountSidW\s*\(\s*nullptr\s*,\s*sid->data\(\)\s*,\s*name\s*,\s*&name_length\s*,"
        r"\s*domain\s*,\s*&domain_length\s*,\s*&use\s*\)",
    "the name buffer": r"\bwchar_t\s+name\s*\[\s*sh::kMaxAccountNameBytes\s*\+\s*1\s*\]",
    "the domain buffer": r"\bwchar_t\s+domain\s*\[\s*sh::kMaxAccountNameBytes\s*\+\s*1\s*\]",
    "the name size": r"\bDWORD\s+name_length\s*=\s*static_cast<DWORD>\(std::size\(name\)\)\s*;",
    "the domain size": r"\bDWORD\s+domain_length\s*=\s*static_cast<DWORD>\(std::size\(domain\)\)\s*;",
    "the lengths are checked before the outputs are read":
        r"\bname_length\s*>=\s*std::size\(name\)\s*\|\|\s*domain_length\s*>=\s*std::size\(domain\)",
}
BOUNDED_READ = re.compile(r"\brun_bounded_read\s*<")
TU_BANS = re.compile(r"\b(ConvertStringSidToSid\w*)\b")


def findings(files: dict[str, str]) -> list[str]:
    """One message per violation. `files` maps a repository path to its source text."""
    if not any(p.startswith(CORE) for p in files) or not any(p.startswith(PLUGIN) for p in files):
        return ["read no files under agents/core or agents/plugins/processes"]
    out = []
    for path, src in files.items():
        ident = lex(src, keep_strings=False)
        if path.startswith(CORE):
            seen: dict[str, int] = {}
            for m in BY_ID.finditer(ident):
                seen[m.group(1)] = seen.get(m.group(1), 0) + 1
            if seen != FROZEN.get(path, {}):
                out.append(f"{path}: account lookups by id {seen}, allowed {FROZEN.get(path, {})}")
        elif path.startswith(PLUGIN):
            for m in PLUGIN_BANS.finditer(ident):
                out.append(f"{path}: names {m.group(1)}")
            for m in SEAM_INCLUDE.finditer(lex(src)):
                out.append(f"{path}: includes {m.group(0)}")
    public = lex(files.get(PUBLIC, ""))
    if (len(SIGNATURE.findall(public)) != 1
            or len(re.findall(r"\bread_account_names\s*\(", public)) != 1):
        out.append(f"{PUBLIC}: the exported read_account_names is not (ids, deadline) alone")
    tu = lex(files.get(TU, ""))
    for what, pattern in PINS.items():
        count = len(re.findall(pattern, tu))
        if count != 1:
            out.append(f"{TU}: {what}: {count} matches, expected 1")
    if len(BOUNDED_READ.findall(tu)) != 1:
        out.append(f"{TU}: a second bounded read")
    for m in TU_BANS.finditer(tu):
        out.append(f"{TU}: names {m.group(1)}")
    return out


def self_check(files: dict[str, str]) -> list[str]:
    """Every planted mutant must be flagged by the check it is planted for."""
    plugin = PLUGIN + "src/processes_plugin.cpp"
    other = CORE + "src/process_detail_read.cpp"

    def swapped(path, old, new):
        assert old in files[path], f"mutant anchor not found in {path}: {old}"
        return {**files, path: files[path].replace(old, new, 1)}

    def added(path, text):
        return {**files, path: files.get(path, "") + "\n" + text + "\n"}

    mutants = [
        ("no files", {}, "read no files"),
        ("no plugin files", {TU: files[TU]}, "read no files"),
        ("a lookup in another core file", added(other, "void f() { ::getpwuid_r(0,0,0,0,0); }"),
         "account lookups by id"),
        ("a SID lookup in a new core file", added(CORE + "src/new.cpp", "auto p = &LookupAccountSidW;"),
         "account lookups by id"),
        ("a second lookup in a frozen file",
         added("agents/core/src/process_enum.cpp", "void f() { getpwuid_r(0,0,0,0,0); }"),
         "account lookups by id"),
        ("a lookup in the plugin", added(plugin, "void f() { getpwuid(0); }"), "names getpwuid"),
        ("a lookup without a buffer in another core file", added(other, "void f() { ::getpwuid(0); }"),
         "account lookups by id"),
        ("a name lookup in a plugin header", added(PLUGIN + "src/x.hpp", "auto p = LookupAccountNameW;"),
         "names LookupAccountNameW"),
        ("the account seam in the plugin", added(plugin, "auto p = read_account_names_for_test;"),
         "names read_account_names_for_test"),
        ("the detail seam in the plugin", added(plugin, "auto p = read_process_details_for_test;"),
         "names read_process_details_for_test"),
        ("a seam include in the plugin", added(plugin, '#include "account_name_read_seam.hpp"'),
         "includes"),
        ("another slot", swapped(TU, "g_account_name_slot, deadline", "other_slot, deadline"),
         "its own slot"),
        ("a second slot definition", added(TU, "SingleFlightSlot& g_account_name_slot = other();"),
         "one slot"),
        ("a second bounded read", added(TU, "auto x = run_bounded_read<int>(s, d, w, f);"),
         "a second bounded read"),
        ("a halved time budget",
         swapped(TU, "time_budget_spent(started, deadline,", "time_budget_spent(started, deadline / 2,"),
         "asked with the caller's deadline"),
        ("the budget arguments swapped",
         swapped(TU, "time_budget_spent(started, deadline,", "time_budget_spent(deadline, started,"),
         "asked with the caller's deadline"),
        ("a second budget check", added(TU, "bool x = time_budget_spent(started, deadline, now);"),
         "asked with the caller's deadline"),
        ("the budget not counted from the call",
         swapped(TU, "const auto started = std::chrono::steady_clock::now();", "const auto started = epoch();"),
         "the budget counted from the call"),
        ("a halved deadline for the driver",
         swapped(TU, "std::move(*owned), deadline, look_up", "std::move(*owned), deadline / 2, look_up"),
         "the budget counted from the call"),
        ("another lookup for the production read",
         swapped(TU, "deadline, look_up, [started", "deadline, other_lookup, [started"),
         "the OS lookup runs"),
        ("another size for the passwd buffer", swapped(TU, "buffer.size(), &found", "4096, &found"),
         "getpwuid_r and its buffer"),
        ("a higher passwd ceiling", swapped(TU, "64 * 1024;", "64 * 1024 * 1024;"),
         "passwd buffer's ceiling"),
        ("a retry loop round the passwd lookup",
         swapped(TU, "    std::vector<char> buffer(kMaxPasswdBufferBytes);",
                 "    for (;;) {\n    std::vector<char> buffer(kMaxPasswdBufferBytes);"),
         "one passwd lookup, in no loop"),
        ("a smaller first passwd buffer", swapped(TU, "buffer(kMaxPasswdBufferBytes)", "buffer(1024)"),
         "one passwd lookup, in no loop"),
        ("a second lookup after a failure",
         swapped(TU, "    if (!cause)\n        return {std::string(found->pw_name), 0};",
                 "    if (rc == ERANGE)\n        return look_up(id);\n"
                 "    if (!cause)\n        return {std::string(found->pw_name), 0};"),
         "classified, and not retried"),
        ("an unclassified passwd answer",
         swapped(TU, "sh::account_name_cause_of_getpwuid(rc, found != nullptr)",
                 "std::optional(sh::AccountNameCause::not_found)"),
         "classified, and not retried"),
        ("an unclassified SID error",
         swapped(TU, "sh::account_name_cause_of_win32(error)", "sh::AccountNameCause::not_found"),
         "error is classified"),
        ("a passwd failure that reports no OS code",
         swapped(TU, "lookup_failed ? rc : 0);", "lookup_failed ? 0 : rc);"),
         "classified, and not retried"),
        ("a passwd cause that is not the classified one",
         swapped(TU, "return without_name(*cause,", "return without_name(AccountNameCause::not_found,"),
         "classified, and not retried"),
        ("a SID failure that reports no OS error",
         swapped(TU, "? static_cast<int>(error)\n                                       : 0);",
                 "? 0\n                                       : static_cast<int>(error));"),
         "the value used is that cause"),
        ("a SID cause that is not the classified one",
         swapped(TU, "return without_name(cause, cause ==", "return without_name(other_cause, cause =="),
         "the value used is that cause"),
        ("another SID", swapped(TU, "sid->data(), name", "other, name"),
         "LookupAccountSidW and its buffers"),
        ("a shorter name buffer", swapped(TU, "wchar_t name[sh::kMaxAccountNameBytes + 1]",
                                          "wchar_t name[16]"), "the name buffer"),
        ("a shorter domain buffer", swapped(TU, "wchar_t domain[sh::kMaxAccountNameBytes + 1]",
                                            "wchar_t domain[16]"), "the domain buffer"),
        ("a literal name size", swapped(TU, "static_cast<DWORD>(std::size(name));", "4096;"),
         "the name size"),
        ("a literal domain size", swapped(TU, "static_cast<DWORD>(std::size(domain));", "4096;"),
         "the domain size"),
        ("no length check", swapped(TU, "name_length >= std::size(name) ||", "false ||"),
         "checked before the outputs are read"),
        ("the OS parses the SID", added(TU, "auto p = &ConvertStringSidToSidW;"),
         "names ConvertStringSidToSidW"),
        ("a default argument on the export",
         swapped(PUBLIC, "std::chrono::milliseconds deadline);",
                 "std::chrono::milliseconds deadline = kAccountNameDeadline);"),
         "is not (ids, deadline) alone"),
        ("a std::function parameter on the export",
         swapped(PUBLIC, "std::chrono::milliseconds deadline);",
                 "std::chrono::milliseconds deadline,\nconst std::function<bool()>& out_of_time);"),
         "is not (ids, deadline) alone"),
    ]
    out = []
    for what, mutated, expected in mutants:
        if not any(expected in f for f in findings(mutated)):
            out.append(f"self-check: {what} was not flagged ({expected})")
    return out


def main() -> int:
    files = {}
    for root in (CORE, PLUGIN):
        for path in (ROOT / root).rglob("*"):
            if path.suffix in {".cpp", ".hpp", ".h", ".mm", ".m"} and path.is_file():
                files[path.relative_to(ROOT).as_posix()] = path.read_text(encoding="utf-8")
    problems = findings(files)
    if not problems:
        problems = self_check(files)
    for problem in problems:
        print(f"FAIL: {problem}")
    if not problems:
        print(f"ok: account name lookup gate, {len(files)} files")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
