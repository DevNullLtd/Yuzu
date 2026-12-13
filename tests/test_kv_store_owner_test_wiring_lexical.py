#!/usr/bin/env python3
"""Windows-only statements, pinned lexically so that every host checks them: the two callers of the
positive owner test, `EchoDbOwnerProbe::owner_accepted()` (agents/core/src/kv_store.cpp and
agents/shared/win_owner_only_db_dacl.hpp), the refusals around the move aside and the sidecar guard
in those two files, and the volume check of the probe itself,
agents/shared/win_echo_db_owner_probe.hpp.

The probe has a Windows unit case of its own (tests/unit/test_kv_store.cpp), but no unit seam makes
the owner read fail at either caller, and `!foreign_owner(...)` is also true when the owner could not
be read: KvStore would then move a store aside, and the shared pass would count the main file as the
agent's own, without having read an owner. This gate pins:

  1. kv_store.cpp: `return file.get() != INVALID_HANDLE_VALUE &&
     dacl.owner_probe().owner_accepted(file.get());` exactly once, and it is the only `return` in
     new_file_reads_as_ours().
  2. win_owner_only_db_dacl.hpp: `if (is_main && why.empty() && probe.owner_accepted(h.get()))
     main_ours = true;` exactly once, and `main_ours = true;` exactly twice (the other one is for a
     main file the pass has just created).
  3. Neither of the two caller files negates a `foreign_owner(` call.
  4. kv_store.cpp: `if (!new_file_reads_as_ours(db, dacl)) { return {std::format(` exactly once,
     ahead of the call of move_refused_store_aside(): the first statement of the guard is its
     return, whose first value is a `std::format(` text: the refusal. The test itself,
     `new_file_reads_as_ours(db, dacl)`, stands exactly once in the file.
  5. kv_store.cpp: unexamined_main_refusal() is called exactly three times.
  6. kv_store.cpp: the statement right after the second pass tests `again.main_access_denied` and
     sets that refusal, and the next one returns it: `return {std::move(again.refusal), true};`.
     No unit case makes this test, or the one of pin 7, true: both refusals are pinned here only.
  7. kv_store.cpp: in KvStore::open(), after sqlite3_open_v2(), the end-of-open pass tests
     `secured.main_access_denied` and fails the open with that refusal.
  8. win_owner_only_db_dacl.hpp: in secure_db_files(), `if (!main_ours)` exactly once, ahead of
     `delete_planted_file(file)`; its block opens by setting `result.refusal` and closes with
     `return result;`. No unit case makes this test true.
  9. win_echo_db_owner_probe.hpp: in foreign_owner(), the volume check (the handle's flags
     answered and lack FILE_PERSISTENT_ACLS: ERROR_NOT_SUPPORTED, no owner test) exactly once,
     ahead of `GetSecurityInfo(`. No unit case can mount such a volume.

`//` comments are stripped and whitespace is collapsed before matching, so line wrapping and comment
text cannot satisfy or break a check. Lexical only: code disabled by `#if 0` or wrapped in `/* */`
still matches, a `foreign_owner(` result that is stored first and negated later is not seen, and,
in general, neither is a change of control flow that leaves the pinned statements as they are
(review-enforced; an added return in new_file_reads_as_ours() is the exception): for example an
early `return result;` in secure_db_files(), or the first `main_ours = true;` moved out of its
`if (!existed)` block. The self-test applies in-memory mutations and requires each to go
red; one whose pattern no longer matches fails as stale.

Usage: python3 tests/test_kv_store_owner_test_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {
    "kv_store.cpp": ROOT / "agents" / "core" / "src" / "kv_store.cpp",
    "win_owner_only_db_dacl.hpp": ROOT / "agents" / "shared" / "win_owner_only_db_dacl.hpp",
    "win_echo_db_owner_probe.hpp": ROOT / "agents" / "shared" / "win_echo_db_owner_probe.hpp",
}
TAG = "test_kv_store_owner_test_wiring_lexical"

# Whole statements, on normalised text.
MOVE_RETURN = ("return file.get() != INVALID_HANDLE_VALUE && "
               "dacl.owner_probe().owner_accepted(file.get());")
MAIN_OWNED = "if (is_main && why.empty() && probe.owner_accepted(h.get())) main_ours = true;"
NEGATED = r"![ (]*(?:[A-Za-z_]\w*(?:\(\))?(?:\.|->|::))*foreign_owner\("
MOVE_GUARD = "if (!new_file_reads_as_ours(db, dacl)) { return {std::format("
MOVE_TEST = "new_file_reads_as_ours(db, dacl)"
REFUSAL_CALL = r"(?<!std::string )\bunexamined_main_refusal\("
SECOND_PASS = ("auto again = secure_kv_db_files(db, dacl); if (!again.refusal && "
               "again.main_access_denied) again.refusal = unexamined_main_refusal(db); "
               "return {std::move(again.refusal), true};")
END_PASS = ("const auto secured = secure_kv_db_files(db_path, dacl); if (secured.refusal) "
            "return std::unexpected(KvStoreError{*secured.refusal}); "
            "if (secured.main_access_denied) "
            "return std::unexpected(KvStoreError{unexamined_main_refusal(db_path)});")
SIDECAR_GUARD = "if (!main_ours)"
SIDECAR_GUARD_OPENS = SIDECAR_GUARD + " { result.refusal = "
SIDECAR_GUARD_CLOSES = "; return result; }"
VOLUME_CHECK = ("if (::GetVolumeInformationByHandleW(file, nullptr, 0, nullptr, nullptr, "
                "&volume_flags, nullptr, 0) && (volume_flags & FILE_PERSISTENT_ACLS) == 0) { "
                "if (read_error != nullptr) *read_error = ERROR_NOT_SUPPORTED; "
                "return std::nullopt; }")

MOVE_PROBLEM = "new_file_reads_as_ours() must have exactly one `return`"
MAIN_PROBLEM = "must set `main_ours` from probe.owner_accepted()"
NEGATED_PROBLEM = "negates a foreign_owner( call"
MOVE_GUARD_PROBLEM = "must guard the move with new_file_reads_as_ours()"
CALLS_PROBLEM = "must call unexamined_main_refusal() exactly three times"
SECOND_PROBLEM = "must test main_access_denied right after the second pass"
END_PROBLEM = "must test main_access_denied in the end-of-open pass"
SIDECAR_PROBLEM = "must test main_ours ahead of delete_planted_file()"
VOLUME_PROBLEM = "must test FILE_PERSISTENT_ACLS ahead of GetSecurityInfo() in foreign_owner()"


def normalise(src):
    """Strip // comments, join lines, collapse whitespace, also the space inside parentheses."""
    t = re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))
    return t.replace("( ", "(").replace(" )", ")")


def function_of(text, signature):
    """From `signature` to the brace that closes its body, or "" when there is none."""
    start = text.find(signature)
    if start < 0:
        return ""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return ""


def problems(sources):
    """One message per violated invariant; [] when clean. `sources` maps a SOURCES key to text."""
    out = []
    kv = normalise(sources["kv_store.cpp"])
    header = normalise(sources["win_owner_only_db_dacl.hpp"])

    body = function_of(kv, "bool new_file_reads_as_ours(")
    if kv.count(MOVE_RETURN) != 1 or MOVE_RETURN not in body or \
            len(re.findall(r"\breturn\b", body)) != 1:
        out.append(f"kv_store.cpp: {MOVE_PROBLEM}, `{MOVE_RETURN}`")
    if header.count(MAIN_OWNED) != 1 or header.count("main_ours = true;") != 2:
        out.append(f"win_owner_only_db_dacl.hpp {MAIN_PROBLEM}: `{MAIN_OWNED}` exactly once, and "
                   "`main_ours = true;` exactly twice")
    for name, text in (("kv_store.cpp", kv), ("win_owner_only_db_dacl.hpp", header)):
        if re.search(NEGATED, text):
            out.append(f"{name} {NEGATED_PROBLEM}, which is also true when the owner could not be "
                       "read; use owner_accepted()")
    if kv.count(MOVE_GUARD) != 1 or kv.count(MOVE_TEST) != 1 or \
            not 0 <= kv.find(MOVE_GUARD) < kv.find("move_refused_store_aside("):
        out.append(f"kv_store.cpp {MOVE_GUARD_PROBLEM}: `{MOVE_GUARD}` exactly once, ahead of "
                   f"move_refused_store_aside(), and `{MOVE_TEST}` nowhere else")
    if len(re.findall(REFUSAL_CALL, kv)) != 3:
        out.append(f"kv_store.cpp {CALLS_PROBLEM}")
    if kv.count(SECOND_PASS) != 1:
        out.append(f"kv_store.cpp {SECOND_PROBLEM}: `{SECOND_PASS}`")
    opened = function_of(kv, "std::expected<KvStore, KvStoreError> KvStore::open(")
    if kv.count(END_PASS) != 1 or \
            not 0 <= opened.find("sqlite3_open_v2(") < opened.find(END_PASS):
        out.append(f"kv_store.cpp {END_PROBLEM}: `{END_PASS}`")
    shared = function_of(header, "SecuredDbFiles secure_db_files(")
    guard = function_of(shared, SIDECAR_GUARD)
    if shared.count(SIDECAR_GUARD) != 1 or \
            not guard.startswith(SIDECAR_GUARD_OPENS) or \
            not guard.endswith(SIDECAR_GUARD_CLOSES) or \
            not 0 <= shared.find(SIDECAR_GUARD) < shared.find("delete_planted_file(file)"):
        out.append(f"win_owner_only_db_dacl.hpp {SIDECAR_PROBLEM}: `{SIDECAR_GUARD}` exactly once "
                   "in secure_db_files(), its block setting result.refusal and ending in "
                   "`return result;`")
    foreign = function_of(normalise(sources["win_echo_db_owner_probe.hpp"]),
                          "std::optional<std::string> foreign_owner(")
    if foreign.count(VOLUME_CHECK) != 1 or \
            not 0 <= foreign.find(VOLUME_CHECK) < foreign.find("GetSecurityInfo("):
        out.append(f"win_echo_db_owner_probe.hpp {VOLUME_PROBLEM}: `{VOLUME_CHECK}`")
    return out


# (file, pattern, replacement, what the gate must report). Each must substitute exactly once.
MUTATIONS = [
    # The move's test back in its negated form.
    ("kv_store.cpp", r"dacl\.owner_probe\(\)\.owner_accepted\(file\.get\(\)\)",
     "!dacl.owner_probe().foreign_owner(file.get())", [MOVE_PROBLEM, NEGATED_PROBLEM]),
    # The pass's test with its owner clause dropped.
    ("win_owner_only_db_dacl.hpp", r" && probe\.owner_accepted\(h\.get\(\)\)", "", [MAIN_PROBLEM]),
    # The pass's test in the negated form.
    ("win_owner_only_db_dacl.hpp", r"probe\.owner_accepted\(h\.get\(\)\)",
     "!probe.foreign_owner(h.get())", [MAIN_PROBLEM, NEGATED_PROBLEM]),
    # An early exit ahead of the move's test.
    ("kv_store.cpp", r"(bool new_file_reads_as_ours\([^{]*\{)", r"\1 return true;",
     [MOVE_PROBLEM]),
    # The move no longer guarded by the probe, in two forms.
    ("kv_store.cpp", r"if \(!new_file_reads_as_ours\(db, dacl\)\) \{", "if (false) {",
     [MOVE_GUARD_PROBLEM]),
    ("kv_store.cpp", r"if \(!new_file_reads_as_ours\(db, dacl\)\) \{",
     "if (false && !new_file_reads_as_ours(db, dacl)) {", [MOVE_GUARD_PROBLEM]),
    # One of the three calls dropped: the first pass returns no refusal.
    ("kv_store.cpp", r"return \{unexamined_main_refusal\(db\), false\};", "return {};",
     [CALLS_PROBLEM]),
    # The second pass's test dropped.
    ("kv_store.cpp", r"!again\.refusal && again\.main_access_denied", "false", [SECOND_PROBLEM]),
    # The second pass's refusal set and then dropped.
    ("kv_store.cpp", r"return \{std::move\(again\.refusal\), true\};",
     "return {std::nullopt, true};", [SECOND_PROBLEM]),
    # The move's guard no longer returns: the move below it is reached.
    ("kv_store.cpp",
     r"(if \(!new_file_reads_as_ours\(db, dacl\)\) \{(?:\s*//[^\n]*\n)*\s*)return \{",
     r"\1(void)KvSecured{", [MOVE_GUARD_PROBLEM]),
    # The move's guard returns no refusal ahead of its real return: the open goes on.
    ("kv_store.cpp",
     r"(if \(!new_file_reads_as_ours\(db, dacl\)\) \{(?:\s*//[^\n]*\n)*\s*)return \{std::format\(",
     r"\1return {}; return {std::format(", [MOVE_GUARD_PROBLEM]),
    # A second guard on the same test ahead of the real one, returning no refusal: the open goes on.
    ("kv_store.cpp", r"(if \(!new_file_reads_as_ours\(db, dacl\)\) \{)", r"\1 return {}; } \1",
     [MOVE_GUARD_PROBLEM]),
    # The end-of-open pass's test dropped.
    ("kv_store.cpp", r"if \(secured\.main_access_denied\)", "if (false)", [END_PROBLEM]),
    # The pass's guard ahead of its delete removed.
    ("win_owner_only_db_dacl.hpp", r"(?s)if \(!main_ours\) \{.*?return result;\s*\}", "",
     [SIDECAR_PROBLEM]),
    # The pass's guard no longer returns: the delete below it is reached.
    ("win_owner_only_db_dacl.hpp", r"(?s)(if \(!main_ours\) \{.*?)return result;(\s*\})",
     r"\1\2", [SIDECAR_PROBLEM]),
    # The pass's guard returns without setting a refusal: the open goes on.
    ("win_owner_only_db_dacl.hpp", r"(if \(!main_ours\) \{\s*)result\.refusal = ",
     r"\1const auto unused = ", [SIDECAR_PROBLEM]),
    # The probe's volume check never taken: such a volume's owner is read and judged again.
    ("win_echo_db_owner_probe.hpp", r"\(volume_flags & FILE_PERSISTENT_ACLS\) == 0", "false",
     [VOLUME_PROBLEM]),
]


class KvStoreOwnerTestWiringLexical(unittest.TestCase):
    def setUp(self):
        self.sources = {name: path.read_text(encoding="utf-8") for name, path in SOURCES.items()}

    def test_source_is_clean(self):
        p = problems(self.sources)
        for m in p:
            print(f"\n::error::{TAG}: {m} (if the code was legitimately restructured, update this "
                  "gate)", file=sys.stderr)
        self.assertEqual(p, [])

    def test_mutations_are_caught(self):
        for i, (name, pattern, replacement, expected) in enumerate(MUTATIONS, 1):
            with self.subTest(mutation=i, file=name):
                mutated, n = re.subn(pattern, replacement, self.sources[name])
                self.assertEqual(n, 1, "mutation changed nothing (stale pattern)")
                p = problems({**self.sources, name: mutated})
                for want in expected:
                    self.assertTrue(any(want in m for m in p), f"expected {want!r} in {p}")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
