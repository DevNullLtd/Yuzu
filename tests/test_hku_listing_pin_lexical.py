#!/usr/bin/env python3
"""Static lexical gate over the Windows callers of the checked HKEY_USERS listing.

`yuzu::win::enumerate_hku_subkeys_checked()` answers a failed or unstable listing with an `error`
and no names (agents/shared/win_profiles.hpp; the decision is unit-tested in
test_value_enumeration.cpp). Refusing on that error is each caller's job, and the callers are
Windows-only shells the unit suites cannot run, so the refusal is pinned here on source text. The
Echo start-up sweep is pinned by test_echo_mapdrive_pin_lexical.py. For each caller file below:

  1. The number of `enumerate_hku_subkeys_checked()` calls is the expected one, so a NEW call must
     be listed here (a new file that calls it is found by a scan of agents/).
  2. After each call, `hku.error.empty()` appears before the first `hku.names`: the names are never
     read before the listing is known to be complete.
  3. The failure token `hku_list_incomplete` appears after each call, before the next call.
  4. Polarity: a refusal-first caller (`!hku.error.empty()`) reports the token before it reads
     the names; a success-first caller (`hku.error.empty()`) reads the names before the token,
     which then belongs to its else arm. A flipped condition breaks one of the two orders.
  5. Terminal outcome: a refusal-first caller in RETURNS leaves the function (`return`) between
     the check and the first read of the names.

The certificates `discover` shell (certificates_discover_win.cpp) does not call the listing itself: it makes the one
bounded call `read_profile_list` (agent-core, ADR-3008), which hands the checked listing on as `hku_error` and
`hku_names`. Its pin (`profile_read_problems`) holds the same refusal at that call: the file names no unbounded
listing or ProfileList helper; the call is made once; a status that is not Completed (`bounded_gap(listing.status)`)
is tested and returns before any other field is read; and `!listing.hku_error.empty()` is tested, reports
`hku_list_incomplete` and returns before `listing.hku_names` is read.

That listing sits in `store_plan()` and returns early on a failed listing, so a source appended after that return would be
dropped with it. The machine's SSH source is therefore appended by `build_platform_plan`, outside `store_plan`: the text
from the definition of `build_platform_plan` to the end of the file holds no listing call, exactly one `return`, the
call of `store_plan()` and the push of `ssh_source(ctx)`; the id `win:ssh` is in the file.

The same shells hold a second pin, on the machine's SSH and keyring sources (ADR-3010 D5: a mount table that cannot be
read, or a failed ProgramData lookup, is one failing source with `inaccessible` and `read_failed`, never an absent
directory). That decision is ONE pure function, `key_source` (certificates_ssh_openpgp.hpp), tested in both arms by the
"no leg" case of test_certificates_scan.cpp; what the shells must do is hand it a leg or `std::nullopt`. Each discover
file that builds the key sources (the Linux plan header certificates_discover_linux_plan.hpp, which the Linux shell
calls and test_certificates_discover.cpp drives; the macOS and Windows shells) calls `ko::key_source(` exactly once (the
Linux one inside the lambda that every SSH and keyring source goes through), calls `key_dir_source(` nowhere, and passes
`std::nullopt` and the condition that picks it (`table_ok`, `mounts`, `program_data`:
`<condition> ? std::optional<FileLeg>(...) : std::nullopt`) inside that call.

Robustness: `//` and `/* */` comments are blanked (string and character literals are kept) and
whitespace is collapsed, so a commented-out check cannot satisfy a pin. Lexical only: it cannot
see a relocation that keeps the tokens but changes control flow (review-enforced). The self-test
applies in-memory mutations and requires problems() to be non-empty on each; a mutation whose
pattern no longer matches the source fails loudly (stale pattern) rather than passing vacuously.

Usage: python3 tests/test_hku_listing_pin_lexical.py
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CALL = "enumerate_hku_subkeys_checked()"
TOKEN = "hku_list_incomplete"
CHECK = "hku.error.empty()"
EXPECTED = {  # file -> number of calls
    "agents/plugins/registry/src/registry_win.cpp": 2,
    "agents/plugins/installed_apps/src/installed_apps_plugin.cpp": 1,
    "agents/plugins/license_scan/src/licensing_win.cpp": 1,
    "agents/plugins/autoruns/src/autoruns_win.cpp": 1,
    "agents/plugins/privacy_permissions/src/privacy_permissions_win.cpp": 1,
    "agents/plugins/echo/src/echo_mapdrive_collector.cpp": 1,
    "agents/plugins/vuln_scan/src/vuln_scan_plugin.cpp": 1,
}
RETURNS = {  # callers whose refusal arm ends the function before the names are read
    "agents/plugins/registry/src/registry_win.cpp",
    "agents/plugins/installed_apps/src/installed_apps_plugin.cpp",
    "agents/plugins/license_scan/src/licensing_win.cpp",
    "agents/plugins/echo/src/echo_mapdrive_collector.cpp",
}
ELSEWHERE = {  # the definition, the bounded read that hands the listing's error on, and the sweep (test_echo_mapdrive_pin_lexical.py)
    "agents/shared/win_profiles.hpp",
    "agents/core/src/win_profile_list_read.cpp",
    "agents/plugins/echo/src/echo_registry_source.cpp",
}
HINT = (" (this gate pins the HKEY_USERS listing callers; if a caller was legitimately"
        " restructured, update tests/test_hku_listing_pin_lexical.py)")

_BLANK = re.compile(r'"(?:\\.|[^"\\])*"|' + r"'(?:\\.|[^'\\])'" + r"|//[^\n]*|/\*.*?\*/", re.S)


def normalise(src):
    """Blank // and /* */ comments (literals kept), then collapse whitespace."""
    kept = _BLANK.sub(lambda m: m.group(0) if m.group(0)[0] in "\"'" else " ", src)
    return re.sub(r"\s+", " ", kept)


def problems(rel, src):
    t = normalise(src)
    starts = [m.start() for m in re.finditer(re.escape(CALL), t)]
    out = []
    if len(starts) != EXPECTED[rel]:
        out.append(f"{rel}: expected {EXPECTED[rel]} {CALL} call(s), found {len(starts)}")
    for i, s in enumerate(starts, 1):
        window = t[s + len(CALL):(starts[i] if i < len(starts) else len(t))]
        err, names = window.find(CHECK), window.find("hku.names")
        if err < 0 or 0 <= names < err:
            out.append(f"{rel}: call {i} must test {CHECK} before it reads hku.names")
        if TOKEN not in window:
            out.append(f"{rel}: call {i} must report {TOKEN} on a failed listing")
            continue
        tok = window.find(TOKEN)
        if err < 0 or names < 0:
            continue
        negated = err > 0 and window[err - 1] == "!"
        if negated and tok > names:
            out.append(f"{rel}: call {i} must report {TOKEN} before it reads hku.names")
        if not negated and tok < names:
            out.append(f"{rel}: call {i} tests {CHECK} first, so it must read hku.names before"
                       f" the {TOKEN} arm")
        if negated and rel in RETURNS and "return" not in window[err:names]:
            out.append(f"{rel}: call {i} must return before it reads hku.names on a failed listing")
    return out


DISCOVER_WIN = "agents/plugins/certificates/src/certificates_discover_win.cpp"
BUILD_PLAN = "std::vector<Source> build_platform_plan("
READ = "read_profile_list("
UNBOUNDED_LISTINGS = (CALL, "enumerate_profile_list(", "enumerate_profile_records(")
GAP = "bounded_gap(listing.status)"
LIST_CHECK = "!listing.hku_error.empty()"
LIST_NAMES = "listing.hku_names"


def profile_read_problems(src):
    """The bounded ProfileList and HKEY_USERS read of the certificates `discover` shell."""
    t = normalise(src)
    out = []
    for name in UNBOUNDED_LISTINGS:
        if name in t:
            out.append(f"{DISCOVER_WIN}: calls {name}: the ProfileList and the HKEY_USERS names are read by the one"
                       f" bounded call {READ}")
    if t.count(READ) != 1:
        return out + [f"{DISCOVER_WIN}: expected exactly one {READ} call, found {t.count(READ)}"]
    window = t[t.index(READ) + len(READ):]
    first = re.search(r"listing\.(?!status\b)", window)
    gap = window.find(GAP)
    if gap < 0 or first is None or first.start() < gap:
        out.append(f"{DISCOVER_WIN}: a status that is not Completed ({GAP}) must be tested before any other field of"
                   " the read is used")
    elif "return" not in window[gap:first.start()]:
        out.append(f"{DISCOVER_WIN}: a read that did not answer must return before any other field is used")
    check, names = window.find(LIST_CHECK), window.find(LIST_NAMES)
    if check < 0 or 0 <= names < check:
        out.append(f"{DISCOVER_WIN}: must test {LIST_CHECK} before it reads {LIST_NAMES}")
        return out
    if names >= 0:
        tok = window.find(TOKEN, check)
        if tok < 0 or tok > names:
            out.append(f"{DISCOVER_WIN}: must report {TOKEN} before it reads {LIST_NAMES}")
        if "return" not in window[check:names]:
            out.append(f"{DISCOVER_WIN}: must return before it reads {LIST_NAMES} on a failed listing")
    else:
        out.append(f"{DISCOVER_WIN}: {LIST_NAMES} is never read")
    return out


def ssh_source_problems(src):
    t = normalise(src)
    i = t.find(BUILD_PLAN)
    if i < 0:
        return [f"{DISCOVER_WIN}: build_platform_plan is gone (update this gate)"]
    tail = t[i:]
    out = []
    for listing_call in (CALL, READ):
        if listing_call in tail:
            out.append(f"{DISCOVER_WIN}: build_platform_plan calls {listing_call}: the listing belongs in store_plan(),"
                       " whose early return would drop a source appended after it")
    if tail.count("return ") != 1:
        out.append(f"{DISCOVER_WIN}: build_platform_plan must have exactly one return (found {tail.count('return ')})")
    if "= store_plan();" not in tail:
        out.append(f"{DISCOVER_WIN}: build_platform_plan must start from store_plan()")
    if "plan.push_back(ssh_source(ctx));" not in tail:
        out.append(f"{DISCOVER_WIN}: build_platform_plan must append the SSH source outside store_plan()")
    if '"win:ssh"' not in t:
        out.append(f"{DISCOVER_WIN}: the source id win:ssh is gone")
    return out


SHELL_DIR = "agents/plugins/certificates/src/"
KEY_SHELLS = {  # file -> the condition that decides between a leg and nothing
    SHELL_DIR + "certificates_discover_linux_plan.hpp": "table_ok",
    SHELL_DIR + "certificates_discover_macos.cpp": "mounts",
    SHELL_DIR + "certificates_discover_win.cpp": "program_data",
}
KEY_SOURCE = "ko::key_source("


def key_source_problems(rel, src):
    t = normalise(src)
    out = []
    if "key_dir_source(" in t:
        out.append(f"{rel}: calls key_dir_source: every SSH and keyring source goes through ko::key_source, the one"
                   " place that turns a missing leg into a failing source")
    if t.count(KEY_SOURCE) != 1:
        out.append(f"{rel}: expected exactly one {KEY_SOURCE} call, found {t.count(KEY_SOURCE)}")
        return out
    start = t.index(KEY_SOURCE)
    call = t[start:t.index(";", start)]
    if "std::nullopt" not in call:
        out.append(f"{rel}: the {KEY_SOURCE} call passes no std::nullopt arm (a missing leg)")
    if f"{KEY_SHELLS[rel]} ? std::optional<FileLeg>(" not in call:
        out.append(f"{rel}: the {KEY_SOURCE} call does not pick its leg by {KEY_SHELLS[rel]} ? std::optional<FileLeg>(...)")
    return out


def unlisted_callers():
    found = []
    for p in (ROOT / "agents").rglob("*"):
        rel = p.relative_to(ROOT).as_posix()
        if p.suffix in (".cpp", ".hpp", ".h") and rel not in EXPECTED and rel not in ELSEWHERE:
            if CALL in normalise(p.read_text(encoding="utf-8", errors="replace")):
                found.append(rel)
    return found


def mutate(src, old, new, which="all"):
    """Replace the first, last or every `old`; a pattern that no longer matches fails loudly."""
    assert old in src, f"stale mutation pattern: {old!r}"
    if which == "all":
        return src.replace(old, new)
    i = src.index(old) if which == "first" else src.rindex(old)
    return src[:i] + new + src[i + len(old):]


class HkuListingPin(unittest.TestCase):
    def test_sources_are_pinned(self):
        for rel in EXPECTED:
            with self.subTest(file=rel):
                self.assertEqual(problems(rel, (ROOT / rel).read_text(encoding="utf-8")), [], HINT)

    def test_the_bounded_profile_read_is_pinned(self):
        src = (ROOT / DISCOVER_WIN).read_text(encoding="utf-8")
        self.assertEqual(profile_read_problems(src), [], HINT)

    def test_profile_read_mutations_are_caught(self):
        src = (ROOT / DISCOVER_WIN).read_text(encoding="utf-8")
        cases = {
            "unbounded listing called": mutate(src, READ, f"{CALL}; (void)yuzu::agent::win::{READ}", "first"),
            "unbounded profile list called": src + "\nvoid extra() { (void)yuzu::win::enumerate_profile_list(); }\n",
            "second bounded read": src + f"\nvoid extra() {{ (void)yuzu::agent::win::{READ}d); }}\n",
            "status check removed": mutate(src, GAP, "true"),
            "status check moved after a field": mutate(src, "if (const auto gap = bounded_gap(listing.status)) {",
                                                       "(void)listing.root_rc; if (const auto gap = bounded_gap(listing.status)) {"),
            "no return after a failed status": mutate(src, "plan.push_back(status_source(\"win:profiles\", \"user\", *gap));\n        return plan;",
                                                      "plan.push_back(status_source(\"win:profiles\", \"user\", *gap));"),
            "listing check removed": mutate(src, LIST_CHECK, "true"),
            "listing token dropped": mutate(src, TOKEN, "hku_list_ok"),
            "names read before the check": mutate(src, LIST_CHECK, f"(void){LIST_NAMES}, {LIST_CHECK}", "first"),
            "polarity flipped": mutate(src, LIST_CHECK, "listing.hku_error.empty()"),
            "refusal does not return": mutate(src, "status_source(\"win:profiles\", \"user\", {CoverageState::inaccessible, \"hku_list_incomplete\"}));\n        return plan;",
                                              "status_source(\"win:profiles\", \"user\", {CoverageState::inaccessible, \"hku_list_incomplete\"}));"),
        }
        for name, mutated in cases.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(profile_read_problems(mutated), [], f"mutation not caught: {name}")

    def test_the_ssh_source_is_appended_outside_the_early_return(self):
        src = (ROOT / DISCOVER_WIN).read_text(encoding="utf-8")
        self.assertEqual(ssh_source_problems(src), [], HINT)

    def test_ssh_source_mutations_are_caught(self):
        src = (ROOT / DISCOVER_WIN).read_text(encoding="utf-8")
        cases = {
            "listing moved into build_platform_plan": mutate(
                src, "std::vector<Source> plan = store_plan();",
                f"std::vector<Source> plan; (void)yuzu::win::{CALL};"),
            "bounded read moved into build_platform_plan": mutate(
                src, "std::vector<Source> plan = store_plan();",
                f"std::vector<Source> plan; (void)yuzu::agent::win::{READ}d);"),
            "ssh push deleted": mutate(src, "plan.push_back(ssh_source(ctx));", ""),
            "second return": mutate(src, "plan.push_back(ssh_source(ctx));",
                                    "if (plan.empty()) return plan; plan.push_back(ssh_source(ctx));"),
            "store_plan not called": mutate(src, "= store_plan();", "= {};"),
            "ssh id removed": mutate(src, '"win:ssh"', '"win:other"'),
        }
        for name, mutated in cases.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(ssh_source_problems(mutated), [], f"mutation not caught: {name}")

    def test_the_key_sources_go_through_the_one_status_source_function(self):
        for rel in KEY_SHELLS:
            with self.subTest(file=rel):
                self.assertEqual(key_source_problems(rel, (ROOT / rel).read_text(encoding="utf-8")), [], HINT)

    def test_key_source_mutations_are_caught(self):
        for rel, cond in KEY_SHELLS.items():
            src = (ROOT / rel).read_text(encoding="utf-8")
            cases = {
                "direct call of key_dir_source": mutate(src, KEY_SOURCE, "ko::key_dir_source("),
                "call deleted": mutate(src, KEY_SOURCE, "(void)("),
                "second call": src + f"\nvoid extra() {{ (void)ko::key_source(a, b, c, 1, d, true, std::nullopt); }}\n",
                "no nullopt arm": mutate(src, "std::nullopt", "std::optional<FileLeg>(leg)"),
                "condition dropped": mutate(src, cond + " ? std::optional<FileLeg>(", "true ? std::optional<FileLeg>("),
                "key_dir_source added": src + "\nvoid more() { ko::key_dir_source(a, b, c, 1, d, true, leg); }\n",
            }
            for name, mutated in cases.items():
                with self.subTest(file=rel, mutation=name):
                    self.assertNotEqual(key_source_problems(rel, mutated), [], f"mutation not caught: {name}")

    def test_every_caller_is_listed(self):
        self.assertEqual(unlisted_callers(), [], "a file calls " + CALL + " and is not pinned" + HINT)

    def test_mutations_are_caught(self):
        for rel, calls in EXPECTED.items():
            src = (ROOT / rel).read_text(encoding="utf-8")
            cases = {
                "check removed": mutate(src, CHECK, "true"),
                "token dropped": mutate(src, TOKEN, "hku_list_ok"),
                "extra call": src + f"\nvoid extra() {{ (void)yuzu::win::{CALL}; }}\n",
                "names read before the check": mutate(src, CALL + ";", CALL + "; (void)hku.names;",
                                                      "first"),
            }
            neg = "!" + CHECK
            cases["polarity flipped"] = (mutate(src, neg, CHECK) if neg in src
                                         else mutate(src, CHECK, neg))
            if rel in RETURNS:
                i = src.index(CALL)
                cases["refusal does not return"] = (src[:i]
                                                    + mutate(src[i:], "return", "(void)0", "first"))
            if calls > 1:  # one call alone loses its check (or its token)
                cases["first call's check removed"] = mutate(src, CHECK, "true", "first")
                cases["last call's check removed"] = mutate(src, CHECK, "true", "last")
                cases["last call's token dropped"] = mutate(src, TOKEN, "hku_list_ok", "last")
            for name, mutated in cases.items():
                with self.subTest(file=rel, mutation=name):
                    self.assertNotEqual(problems(rel, mutated), [], f"mutation not caught: {name}")


if __name__ == "__main__":
    unittest.main()
