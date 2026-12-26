#!/usr/bin/env python3
"""Lexical gate: the app_usage foreground collector reads no window text and has one row writer.

The foreground collector (ADR-3020) says which application was in front, by executable name, and
nothing about what the window showed: a title or a class name is user content. It also builds
every row in one place, so a name can never add a field or a line to the pipe grammar the daemon
validates.

Best-effort text pins over agents/plugins/app_usage/src/*.{cpp,hpp}, read through cpp_lex_helper
after the compiler's line splice (a name split by backslash-newline is one token): a name built at
run time or reached through a function pointer is not caught. Checks, over every file:
  1. no window-text or class-name read, and no message sent to another window: GetWindowText*,
     InternalGetWindowText, WM_GETTEXT*, SendMessage*, PostMessage*, SendNotifyMessage*,
     GetClassName* (comments and string contents do not count);
  2. no idle time and no input hook (ADR-3020 D1, idle time is not separated): GetLastInputInfo,
     SetWindowsHookEx*;
  3. no thread of the plugin's own (ADR-3020 D2): std::thread, std::jthread, std::async, CreateThread,
     _beginthread, _beginthreadex, `.detach(` (a detached thread in a library the host can unload is
     a use after unload; the collector runs on the helper's worker thread).
Over app_usage_foreground.hpp:
  4. exactly one safe_output_field call, and exactly one `{}|{}` row format, both inside slice_row.
Over app_usage_foreground_win.cpp:
  5. no string literal that formats a pipe row (`{}|`, `|{}`), and every `.emit(` call is given
     slice_row(...), so no second writer exists. (The plugin's other actions write their own rows.)
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SRC = ROOT / "agents/plugins/app_usage/src"
HEADER = "app_usage_foreground.hpp"
SHELL = "app_usage_foreground_win.cpp"

BANNED = re.compile(
    r"\b(?:GetWindowText\w*|InternalGetWindowText\w*|WM_GETTEXT\w*|SendMessage\w*|PostMessage\w*"
    r"|SendNotifyMessage\w*|GetClassName\w*|GetLastInputInfo|SetWindowsHookEx\w*"
    r"|std\s*::\s*thread|std\s*::\s*jthread|std\s*::\s*async|CreateThread|_beginthread(?:ex)?)\b"
    r"|\.\s*detach\s*\("
)
ROW_FORMAT = re.compile(r"\{\}\s*\|\s*\{\}")
PIPE_FORMAT = re.compile(r"\{\}\s*\||\|\s*\{\}")
SAFE_FIELD = re.compile(r"\bsafe_output_field\s*\(")
EMIT = re.compile(r"\.\s*emit\s*\(")
EMIT_OF_ROW = re.compile(r"\.\s*emit\s*\(\s*(?:\w+\s*::\s*)*slice_row\s*\(")


def splice(src: str) -> str:
    """The compiler's line splice: a backslash-newline joins two lines."""
    return src.replace("\\\r\n", "").replace("\\\n", "")


def function_body(code: str, name: str) -> str:
    """The text between the braces of the function `name` (first definition), or ''."""
    m = re.search(r"\b" + re.escape(name) + r"\s*\([^)]*\)[^;{]*\{", code)
    if not m:
        return ""
    depth, i = 1, m.end()
    while i < len(code) and depth:
        depth += {"{": 1, "}": -1}.get(code[i], 0)
        i += 1
    return code[m.end():i - 1]


def findings(name: str, src: str) -> list[str]:
    """One message per violation in one source file's text."""
    spliced = splice(src)
    code = lexh.code_only(spliced)  # comments removed, string contents blanked
    strings = lexh.lex(spliced)  # comments removed, string contents kept
    out = []
    for m in BANNED.finditer(code):
        out.append(f"{name}: spells {m.group(0).strip()!r} (no window text, no message to a "
                   "window, no idle time or input hook, no thread of the plugin's own)")
    if name == HEADER:
        body = function_body(strings, "slice_row")
        if not body:
            out.append(f"{name}: slice_row is missing, so the row grammar has no one writer")
        if len(SAFE_FIELD.findall(strings)) != 1 or len(SAFE_FIELD.findall(body)) != 1:
            out.append(f"{name}: needs exactly one safe_output_field call, inside slice_row")
        if len(ROW_FORMAT.findall(strings)) != 1 or len(ROW_FORMAT.findall(body)) != 1:
            out.append(f"{name}: needs exactly one `{{}}|{{}}` row format, inside slice_row")
    elif name == SHELL:
        if PIPE_FORMAT.search(strings):
            out.append(f"{name}: formats a pipe row of its own (rows are written by slice_row)")
        if len(EMIT.findall(code)) != len(EMIT_OF_ROW.findall(code)):
            out.append(f"{name}: emits something that is not a slice_row(...)")
    return out


def self_check() -> list[str]:
    """The matcher must flag the bad shapes and pass the good ones, or the gate is a no-op."""
    errs = []
    other = "app_usage_other.cpp"
    for bad in ("GetWindowTextW(h, b, n);", "GetWindowTextLengthW(h);", "InternalGetWindowText(h);",
                "SendMessageW(h, WM_GETTEXT, 0, 0);", "SendMessageTimeoutW(h, 0, 0, 0, 0, 0, 0);",
                "GetClassNameW(h, b, n);", "std::thread t{f};", "std ::thread t{f};",
                "t.detach();", "t . detach ();",
                "GetLastInputInfo(&lii);",  # D1: idle time is not separated
                "SetWindowsHookExW(WH_KEYBOARD_LL, f, m, 0);",
                "CreateThread(nullptr, 0, f, p, 0, nullptr);",  # D2: no thread of its own
                "_beginthread(f, 0, p);", "_beginthreadex(nullptr, 0, f, p, 0, nullptr);",
                "std::jthread t{f};", "auto r = std::async(std::launch::async, f);",
                "PostMessageW(h, WM_CLOSE, 0, 0);",  # D2: no message to another window
                "SendNotifyMessageW(h, WM_CLOSE, 0, 0);",
                "GetWindow\\\nTextW(h, b, n);",  # a split token: the splice joins it
                "Get\\\r\nClassNameA(h, b, n);"):
        if not findings(other, bad):
            errs.append(f"self-check: did not flag {bad!r}")
    for good in ("// GetWindowTextW is never called\nint x;", '/* SendMessageW */ int x;',
                 'auto s = "GetClassNameW";', "auto w = GetForegroundWindow();",
                 "auto t = std::this_thread::get_id();",
                 "auto h = SetWinEventHook(a, b, nullptr, f, 0, 0, 0);",  # the one hook the collector uses
                 "// GetLastInputInfo is never called\nint x;"):
        if findings(other, good):
            errs.append(f"self-check: flagged {good!r}")
    good_header = (
        'inline std::string slice_row(const Subject& s, std::uint64_t ms) {\n'
        '    return std::format("{}|{}|{}", key, yuzu::util::safe_output_field(s.name), ms);\n'
        '}\n'
    )
    if findings(HEADER, good_header):
        errs.append("self-check: flagged the one writer")
    second_writer = good_header + 'inline std::string other(int a, int b) { return std::format("{}|{}", a, b); }\n'
    second_escape = good_header + 'inline std::string x(std::string_view n) { return yuzu::util::safe_output_field(n); }\n'
    unescaped = ('inline std::string slice_row(const Subject& s, std::uint64_t ms) {\n'
                 '    return std::format("{}|{}|{}", key, s.name, ms);\n}\n')
    no_writer = "inline int unrelated() { return 1; }\n"
    for label, bad in (("a second writer", second_writer), ("a second escape", second_escape),
                       ("an unescaped name", unescaped), ("no writer", no_writer)):
        if not findings(HEADER, bad):
            errs.append(f"self-check: did not flag {label}")
    if not findings(SHELL, 'auto r = std::format("{}|{}", a, b);\nout.emit(slice_row(s, 1));'):
        errs.append("self-check: did not flag a pipe format in the shell")
    if not findings(SHELL, 'out.emit(std::string("foreground|x|1"));'):
        errs.append("self-check: did not flag an emit of something that is not a row")
    if findings(SHELL, "if (!out.emit(fg::slice_row(total.subject, total.ms))) return 1;"):
        errs.append("self-check: flagged an emit of slice_row")
    return errs


def main() -> int:
    errs = self_check()
    if errs:
        for e in errs:
            print("FAIL:", e)
        return 1
    files = sorted(list(SRC.glob("*.cpp")) + list(SRC.glob("*.hpp")))
    names = {f.name for f in files}
    for required in (HEADER, SHELL):
        if required not in names:
            print(f"FAIL: {required} not found under {SRC}: the gate would pass vacuously")
            return 1
    for f in files:
        errs += findings(f.name, f.read_text(encoding="utf-8"))
    for e in errs:
        print("FAIL:", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
