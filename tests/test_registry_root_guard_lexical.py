#!/usr/bin/env python3
"""Static lexical gate over the two hive pseudo-handle guards of the Registry mechanism
(#7877 Registry R2, D17; measured cause in docs/spark-flip-gate.md and the R2 rig record).

On Windows a predefined root (HKEY_CURRENT_USER and its siblings) is ONE shared pseudo-handle for
the whole process. Opening it with a null subkey signals every notification pending on it, and
closing it signals ALL of them, so a watch sheltered at the hive root re-arms in a loop (and two
such watches ping-pong each other). The two guards that end the loop are Windows-only text that the
unit suites on Linux and macOS cannot execute, so they are pinned here on source text. Over
agents/core/src/spark_registry.cpp:

  1. Guard 2: `probe_once` makes exactly TWO `RegOpenKeyExW(` calls (the target open and the
     ancestor walk's open), and neither passes a null or empty subkey. The walk must reach the
     hive root by assigning the root handle itself, never by opening it with a null subkey.
  2. Guard 1: the file has exactly ONE `RegCloseKey(` call, and `RegKeyHandle::reset` tests
     `is_predefined_hkey(` BEFORE it, so a predefined value is never closed. The `if` condition
     that guards the close must contain the NEGATED call `!is_predefined_hkey(` (an inverted
     polarity would close only the predefined value) and must not contain `||` (a disjunction
     such as `|| true` makes the guard vacuous) and must contain it with the handle being closed
     as its argument, `!is_predefined_hkey(h_)` (whitespace ignored), so a guard that tests some
     other handle, such as `!is_predefined_hkey(h)` or `(nullptr)`, is reported.
  3. Lane order (#7877 R3 commit A0-2, pin 7): the file declares `SparkDetachedLane verify_lane_;`
     exactly once and `SparkDetachedLane drain_lane_;` exactly once, the verification lane FIRST.
     The constructor initialises the verification lane from the F3 counter before the counter is
     moved into the drain lane, and member initialisers run in DECLARATION order: a verification
     lane declared after the drain lane would copy a moved-from pointer, so its workers would never
     be counted by the agent's F3 hard-exit decision, and nothing else would notice. W27 proves the
     count at run time on Windows; this pin is the cross-platform second net.

Robustness: `//` and `/* */` comments are blanked (the text of a string or character literal is
blanked too, so a log or stage string that names an API cannot count as a call) and whitespace is
collapsed, so a commented-out guard cannot satisfy a pin. Lexical only. Stated limits: an aliased
root (`HKEY r = root; RegOpenKeyExW(r, ...)`) still passes the subkey test because the test is on
the subkey argument, and a null subkey written through a named constant or a helper call evades
it; a guard that is present but not reached (dead branch) is not seen. Known survivors, also
not seen: a double negation `!!is_predefined_hkey(h_)` (it still contains the negated call), a
vacuous ternary such as `!is_predefined_hkey(h_) ? true : true` in the condition, `#if 0` around
only the operand (the `//` and `/* */` blanking does not model the preprocessor), and a replaced
body of `is_predefined_hkey` itself: no unit test covers the predicate on any OS (rig cases N15 and
N15c do). The self-test plants each
violation in a small in-memory source that is first shown to pass, and requires it flagged; a
mutation whose pattern no longer matches fails loudly rather than passing vacuously.

Against a mechanism without the guards (the walk's open is
`RegOpenKeyExW(root, p.empty() ? nullptr : wp.c_str(), ...)` and `reset` closes any handle) this
gate fails, and that failure means the root-sheltered notify loop is back.

Usage: python3 tests/test_registry_root_guard_lexical.py
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = "agents/core/src/spark_registry.cpp"
PROBE_HEADER = "void probe_once(ProbeResult& r)"
RESET_HEADER = "void reset(HKEY h = nullptr)"
OPEN = "RegOpenKeyExW("
CLOSE = "RegCloseKey("
PREDEFINED = "is_predefined_hkey("
NEGATED = "!is_predefined_hkey("
NEGATED_ARG = "!is_predefined_hkey(h_)"  # the member the reset() guard tests, argument included
# Pin 7 (A0-2): the two lane declarations whose ORDER carries the F3 counter hand-off.
VERIFY_LANE = "SparkDetachedLane verify_lane_;"
DRAIN_LANE = "SparkDetachedLane drain_lane_;"
HINT = (" (this gate pins the hive pseudo-handle guards of the Registry mechanism; if the code"
        " was legitimately restructured, update tests/test_registry_root_guard_lexical.py)")

_BLANK = re.compile(r'"(?:\\.|[^"\\])*"|' + r"'(?:\\.|[^'\\])'" + r"|//[^\n]*|/\*.*?\*/", re.S)


def _blank_one(m):
    s = m.group(0)
    if s[0] in "\"'":
        return s[0] + ("x" if len(s) > 2 else "") + s[0]  # literal: keep emptiness, drop the text
    return " "  # comment


def normalise(src):
    """Blank comments and literal text, then collapse whitespace."""
    return re.sub(r"\s+", " ", _BLANK.sub(_blank_one, src))


def matching(text, open_idx, opener, closer):
    """Index just past the closer that matches text[open_idx] == opener (-1 if unbalanced)."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def body_of(text, header):
    """The text of the `{ ... }` body that follows `header`, or None when not found."""
    at = text.find(header)
    if at < 0:
        return None
    brace = text.find("{", at + len(header))
    if brace < 0:
        return None
    end = matching(text, brace, "{", "}")
    return None if end < 0 else text[brace:end]


def call_args(text, call_start):
    """The top-level comma-separated arguments of the call whose '(' ends `call_start`'s token."""
    paren = text.index("(", call_start)
    end = matching(text, paren, "(", ")")
    inner = text[paren + 1:end - 1]
    args, depth, cur = [], 0, []
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    args.append("".join(cur).strip())
    return args


_NULLISH = re.compile(r'\bnullptr\b|\bNULL\b|(?<![A-Za-z0-9_])L?""|^0$')


def close_condition(body, close_idx):
    """The condition of the `if (...)` directly governing the close at body[close_idx], or None."""
    at = body.rfind("if (", 0, close_idx)
    if at < 0:
        return None
    paren = at + len("if ")
    end = matching(body, paren, "(", ")")
    if end < 0 or end > close_idx:
        return None
    if not re.fullmatch(r"\{?\s*(?:::)?\s*", body[end:close_idx]):
        return None  # something sits between the condition and the close: it does not govern it
    return body[paren + 1:end - 1]


def problems(src):
    t = normalise(src)
    out = []

    probe = body_of(t, PROBE_HEADER)
    if probe is None:
        out.append(f"{SOURCE}: cannot find the body of `{PROBE_HEADER}`")
    else:
        starts = [m.start() for m in re.finditer(re.escape(OPEN), probe)]
        if len(starts) != 2:
            out.append(f"{SOURCE}: probe_once must make exactly 2 {OPEN} calls (the target open"
                       f" and the ancestor walk's open), found {len(starts)}")
        for i, s in enumerate(starts, 1):
            args = call_args(probe, s)
            if len(args) < 2 or _NULLISH.search(args[1]):
                out.append(f"{SOURCE}: probe_once {OPEN} call {i} passes a null or empty subkey"
                           f" ({args[1] if len(args) > 1 else '<no subkey argument>'!r}); the walk"
                           f" must reach the hive root by assigning the root handle, never by"
                           f" opening it with a null subkey (guard 2)")

    closes = len(re.findall(re.escape(CLOSE), t))
    if closes != 1:
        out.append(f"{SOURCE}: expected exactly 1 {CLOSE} call (RegKeyHandle::reset), found"
                   f" {closes}")

    reset = body_of(t, RESET_HEADER)
    if reset is None:
        out.append(f"{SOURCE}: cannot find the body of `{RESET_HEADER}`")
    else:
        guard, close = reset.find(PREDEFINED), reset.find(CLOSE)
        if guard < 0:
            out.append(f"{SOURCE}: RegKeyHandle::reset must test {PREDEFINED} so a predefined"
                       f" hive handle is never closed (guard 1)")
        elif 0 <= close < guard:
            out.append(f"{SOURCE}: RegKeyHandle::reset must test {PREDEFINED} BEFORE it calls"
                       f" {CLOSE} (guard 1)")
        elif close >= 0:
            cond = close_condition(reset, close)
            if cond is None:
                out.append(f"{SOURCE}: the {CLOSE} call in RegKeyHandle::reset must sit under an"
                           f" `if (...)` condition (guard 1)")
            else:
                if NEGATED not in cond:
                    out.append(f"{SOURCE}: the condition guarding {CLOSE} in RegKeyHandle::reset"
                               f" must contain the negated call {NEGATED} (guard 1 polarity),"
                               f" found `{cond}`")
                elif NEGATED_ARG not in re.sub(r"\s+", "", cond):
                    out.append(f"{SOURCE}: the condition guarding {CLOSE} in RegKeyHandle::reset"
                               f" must test the handle it is about to close, {NEGATED_ARG}"
                               f" (a different argument guards another handle), found `{cond}`")
                if "||" in cond:
                    out.append(f"{SOURCE}: the condition guarding {CLOSE} in RegKeyHandle::reset"
                               f" must not contain `||` (a disjunction such as `|| true` makes"
                               f" the guard vacuous), found `{cond}`")

    # Pin 7: the verification lane is declared exactly once, exactly one drain lane is declared,
    # and the verification lane comes first (initialisation follows declaration order).
    verify_at = [m.start() for m in re.finditer(_decl_pattern(VERIFY_LANE), t)]
    drain_at = [m.start() for m in re.finditer(_decl_pattern(DRAIN_LANE), t)]
    if len(verify_at) != 1:
        out.append(f"{SOURCE}: expected exactly 1 `{VERIFY_LANE}` declaration, found"
                   f" {len(verify_at)} (pin 7)")
    if len(drain_at) != 1:
        out.append(f"{SOURCE}: expected exactly 1 `{DRAIN_LANE}` declaration, found"
                   f" {len(drain_at)} (pin 7)")
    if len(verify_at) == 1 and len(drain_at) == 1 and verify_at[0] > drain_at[0]:
        out.append(f"{SOURCE}: `{VERIFY_LANE}` must be declared BEFORE `{DRAIN_LANE}`: the"
                   f" constructor copies the F3 counter into the verification lane before moving"
                   f" it into the drain lane, and initialisers run in declaration order (pin 7)")
    return out


def _decl_pattern(decl):
    """A declaration token on normalised text, not preceded by an identifier character."""
    return r"(?<![A-Za-z0-9_])" + re.escape(decl)


def swap(src, a, b):
    """Exchange the first `a` and the first `b` (each must be present: a stale pattern fails)."""
    assert a in src and b in src, f"stale swap pattern: {a!r} / {b!r}"
    tmp = "\0swap\0"
    return src.replace(a, tmp, 1).replace(b, a, 1).replace(tmp, b, 1)


def mutate(src, old, new, which="first"):
    """Replace the first, last or every `old`; a pattern that no longer matches fails loudly."""
    assert old in src, f"stale mutation pattern: {old!r}"
    if which == "all":
        return src.replace(old, new)
    i = src.index(old) if which == "first" else src.rindex(old)
    return src[:i] + new + src[i + len(old):]


# A small stand-in with the shape the guards give the real file; the self-test shows it clean,
# then plants each violation in it.
GOOD = r'''
class RegKeyHandle {
public:
    void reset(HKEY h = nullptr) {
        if (h_ && h_ != h && !is_predefined_hkey(h_))
            ::RegCloseKey(h_);
        h_ = h;
    }
};
struct ProbeJob {
    void probe_once(ProbeResult& r) {
        r.stage = "RegOpenKeyExW(target, KEY_NOTIFY)"; // not a call: a literal
        const LONG trc = ::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h);
        for (;;) {
            HKEY a = nullptr;
            LONG rc = ERROR_SUCCESS;
            if (p.empty())
                a = root; // never open the pseudo-handle
            else
                rc = ::RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY, &a);
        }
    }
    bool confirm(HKEY k) { return ::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &k) == 0; }
};
class Mechanism {
    // The three lanes, in the order the real file declares them (pin 7).
    SparkDetachedLane probe_lane_;
    /// Periodic path verifications only. DECLARED BEFORE drain_lane_.
    SparkDetachedLane verify_lane_;
    SparkDetachedLane drain_lane_;
};
'''


class RegistryRootGuardPin(unittest.TestCase):
    def test_source_is_pinned(self):
        src = (ROOT / SOURCE).read_text(encoding="utf-8")
        self.assertEqual(problems(src), [], HINT)

    def test_stand_in_is_clean(self):
        self.assertEqual(problems(GOOD), [])

    def test_mutations_are_caught(self):
        walk = "rc = ::RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY, &a);"
        target = "const LONG trc = ::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h);"
        guard = "!is_predefined_hkey(h_)"
        cases = {
            "walk opens the root with nullptr":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", "RegOpenKeyExW(root, nullptr"),
            "walk opens the root through the ternary":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()",
                       "RegOpenKeyExW(root, p.empty() ? nullptr : wp.c_str()"),
            "walk opens the root with NULL":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", "RegOpenKeyExW(root, NULL"),
            "walk opens the root with an empty literal":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", 'RegOpenKeyExW(root, L""'),
            "target opens with nullptr":
                mutate(GOOD, "RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h);",
                       "RegOpenKeyExW(root, nullptr, 0, KEY_NOTIFY, &h);"),
            "a third open in probe_once":
                mutate(GOOD, walk, walk + "\n ::RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY, &a);"),
            "the walk's open removed":
                mutate(GOOD, walk, "rc = ERROR_SUCCESS;"),
            "the target open removed":
                mutate(GOOD, target, "const LONG trc = ERROR_SUCCESS;"),
            "the open moved out of probe_once":
                mutate(mutate(GOOD, walk, "rc = ERROR_SUCCESS;"), "bool confirm(HKEY k) {",
                       "bool confirm(HKEY k) { ::RegOpenKeyExW(root, wp.c_str(), 0, 0, &k);"),
            "a second RegCloseKey in the file":
                GOOD + "\nvoid other(HKEY k) { ::RegCloseKey(k); }\n",
            "the guard removed from reset":
                mutate(GOOD, " && " + guard, ""),
            "the guard only in a comment":
                mutate(GOOD, " && " + guard, " /* && !is_predefined_hkey(h_) */"),
            "the guard after the close":
                mutate(GOOD, "if (h_ && h_ != h && " + guard + ")\n            ::RegCloseKey(h_);",
                       "::RegCloseKey(h_);\n        if (" + guard + ") {}"),
            "the guard polarity inverted":
                mutate(GOOD, guard, "is_predefined_hkey(h_)"),
            "the guard tests another handle":
                mutate(GOOD, guard, "!is_predefined_hkey(h)"),
            "the guard tests a null handle":
                mutate(GOOD, guard, "!is_predefined_hkey(nullptr)"),
            "the guard made vacuous with || true":
                mutate(GOOD, guard, guard + " || true"),
            "the guard made vacuous with || 1":
                mutate(GOOD, guard, guard + " || 1"),
            "the close left unconditional":
                mutate(GOOD, "if (h_ && h_ != h && " + guard + ")\n            ::RegCloseKey(h_);",
                       "if (" + guard + ") {}\n        ::RegCloseKey(h_);"),
            "reset renamed away":
                mutate(GOOD, "void reset(HKEY h = nullptr)", "void release(HKEY h = nullptr)"),
            "probe_once renamed away":
                mutate(GOOD, "void probe_once(ProbeResult& r)", "void probe_it(ProbeResult& r)"),
            # Pin 7 (A0-2), M34: the lane declaration order that carries the F3 counter hand-off.
            "verify lane declared after the drain lane (M34)":
                swap(GOOD, VERIFY_LANE, DRAIN_LANE),
            "verify lane declaration removed":
                mutate(GOOD, VERIFY_LANE, ""),
            "verify lane declared twice":
                mutate(GOOD, VERIFY_LANE, VERIFY_LANE + "\n    " + VERIFY_LANE),
            "verify lane renamed away":
                mutate(GOOD, VERIFY_LANE, "SparkDetachedLane verify_lane2_;"),
            "drain lane declaration removed":
                mutate(GOOD, DRAIN_LANE, ""),
            "drain lane declared twice":
                mutate(GOOD, DRAIN_LANE, DRAIN_LANE + "\n    " + DRAIN_LANE),
            "the verify lane declaration only in a comment":
                mutate(GOOD, VERIFY_LANE, "// " + VERIFY_LANE),
        }
        for name, mutated in cases.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(problems(mutated), [], f"mutation not caught: {name}")

    def test_real_source_guard_mutations_are_caught(self):
        # The same polarity and vacuity mutations, planted in memory in the real file (the file
        # on disk is never touched). The unmutated file is shown clean first.
        src = (ROOT / SOURCE).read_text(encoding="utf-8")
        self.assertEqual(problems(src), [], HINT)
        guard = "h_ != h && !is_predefined_hkey(h_)"
        cases = {
            "inverted polarity": mutate(src, guard, "h_ != h && is_predefined_hkey(h_)"),
            "|| true appended": mutate(src, guard, guard + " || true"),
            "guard removed": mutate(src, " && " + "!is_predefined_hkey(h_)", ""),
            "guard tests another handle": mutate(src, guard, "h_ != h && !is_predefined_hkey(h)"),
            # Pin 7 (A0-2), M34, planted in the real declarations.
            "verify lane declared after the drain lane (M34)":
                swap(src, VERIFY_LANE, DRAIN_LANE),
            "verify lane declaration removed": mutate(src, VERIFY_LANE, ""),
            "verify lane declared twice": mutate(src, VERIFY_LANE, VERIFY_LANE + " " + VERIFY_LANE),
        }
        for name, mutated in cases.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(problems(mutated), [], f"mutation not caught: {name}")

    def test_literals_and_comments_do_not_count(self):
        noisy = GOOD + '\nconst char* s = "RegCloseKey( RegOpenKeyExW(root, nullptr";\n// RegCloseKey(\n'
        self.assertEqual(problems(noisy), [])

    def test_digit_separators_do_not_blank_code(self):
        # A C++14 digit separator is a lone apostrophe; it must not start a "literal" that swallows
        # the code up to the next apostrophe (here the walk's open and the guard would vanish).
        sep = "constexpr int kBase = 30'000;\n"
        src = sep + mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", "RegOpenKeyExW(root, nullptr")
        src += "\nconstexpr char kC = 'x'; constexpr int kCap = 300'000;\n"
        self.assertNotEqual(problems(src), [], "a digit separator hid a null-subkey open")
        self.assertEqual(problems(sep + GOOD + "constexpr int kCap = 300'000;\n"), [])


if __name__ == "__main__":
    unittest.main()
