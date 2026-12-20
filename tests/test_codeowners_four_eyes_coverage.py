#!/usr/bin/env python3
"""Four-eyes P1 (#6498, ADR-1009): the files that decide two-person integrity are code-owned by
both named owners.

For each guarded path the LAST matching `.github/CODEOWNERS` rule (GitHub's rule) must name exactly
the two owners below, and the path must exist, so a rename or a later broader rule that drops an
owner fails here. Changing the owner pair is a decision for the owners, made in this file and in
CODEOWNERS together.

SUPPORTED RULE FORMS. This is an approximation of GitHub's matcher, not a copy of it, so it models
only the forms the file uses and FAILS LOUDLY on any other rule instead of guessing:
  * an anchored path, `/dir/file.ext` (a leading `/`, no wildcard);
  * a directory prefix, `/dir/sub/` (a leading `/` and a trailing `/`);
  * a `*` glob inside an anchored path, `/dir/file_prefix*` (matched with fnmatch).
A rule that is unanchored (no leading `/`), uses `**`, `?`, `[`, `]`, `!` or a backslash, or names an
existing directory without a trailing `/`, is reported as unsupported: the matcher cannot say what it
covers, so a person must either rewrite the rule in a supported form or extend this file.
"""

import fnmatch
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OWNERS = {"@fjarvis", "@FortitudeEtc"}
GUARDED = [
    "server/core/src/approval_manager.hpp",
    "server/core/src/approval_manager.cpp",
    "server/core/src/approval_request_limits.hpp",
    "server/core/src/agent_registry.hpp",
    "server/core/src/dispatch_caller.hpp",
    "tests/unit/server/test_approval_dormant_code_tripwire.cpp",
    "tests/test_dispatch_caller_stamping_sites_lexical.py",
    "docs/adr/1009-four-eyes-mvp-bound-approval.md",
    "tests/test_codeowners_four_eyes_coverage.py",
    "server/core/src/four_eyes_gate.hpp",
    "server/core/src/four_eyes_state.hpp",
    "server/core/src/four_eyes_state.cpp",
    "server/core/src/four_eyes_critical_audit.hpp",
    "server/core/src/four_eyes_critical_audit.cpp",
    "server/core/src/server_four_eyes_options.hpp",
    "tests/test_four_eyes_chokepoint_wiring_lexical.py",
    "tests/unit/server/test_four_eyes_gate.cpp",
    "tests/unit/server/test_four_eyes_state.cpp",
]


def parse(text):
    rules = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        rules.append((parts[0], set(parts[1:])))
    return rules


def matches(pattern, path):
    pat = pattern.lstrip("/")
    if pat.endswith("/"):
        return path.startswith(pat)
    return fnmatch.fnmatchcase(path, pat)


def owners_of(rules, path):
    found = None
    for pattern, owners in rules:
        if matches(pattern, path):
            found = owners
    return found


def unsupported(rules, is_dir):
    """Rule forms this matcher cannot model, one message each."""
    out = []
    for pattern, _owners in rules:
        if not pattern.startswith("/"):
            out.append(f"{pattern}: unanchored rule (no leading /) is not modelled here")
        elif "**" in pattern:
            out.append(f"{pattern}: a ** rule is not modelled here")
        elif any(c in pattern for c in "?[]!\\"):
            out.append(f"{pattern}: a ?, [, ], ! or backslash rule is not modelled here")
        elif not pattern.endswith("/") and "*" not in pattern and is_dir(pattern.lstrip("/")):
            out.append(f"{pattern}: a directory rule needs a trailing / to be modelled here")
    return out


def problems(codeowners_text, exists, is_dir=lambda p: False):
    out = []
    rules = parse(codeowners_text)
    out.extend(unsupported(rules, is_dir))
    for path in GUARDED:
        if not exists(path):
            out.append(f"{path}: does not exist (renamed? update CODEOWNERS and this test)")
        owners = owners_of(rules, path)
        if owners != OWNERS:
            out.append(f"{path}: last matching CODEOWNERS rule names {sorted(owners or [])}, "
                       f"want {sorted(OWNERS)}")
    return out


def self_test(text):
    """The gate must fail when an owner is dropped, a later rule overrides, a path is gone, a rule
    form it cannot model appears, or a newly guarded four-eyes path loses its rule."""
    failures = []
    always = lambda p: True
    if problems(text, always):
        failures.append("self-test: the real file should pass with every path present")
    dropped = text.replace("/server/core/src/dispatch_caller.hpp                   @fjarvis @FortitudeEtc",
                           "/server/core/src/dispatch_caller.hpp                   @fjarvis")
    if not problems(dropped, always):
        failures.append("self-test: dropping an owner was not caught")
    overridden = text + "\n/server/core/src/* @someone\n"
    if not problems(overridden, always):
        failures.append("self-test: a later broader rule was not caught")
    if not problems(text, lambda p: p != GUARDED[0]):
        failures.append("self-test: a missing path was not caught")
    for path in GUARDED:
        kept = "\n".join(l for l in text.splitlines() if l.split("#", 1)[0].split()[:1] != ["/" + path])
        if not problems(kept, always):
            failures.append(f"self-test: removing the rule for {path} was not caught")
    for label, extra in (("an unanchored rule", "\n*.md @fjarvis @FortitudeEtc\n"),
                         ("a ** rule", "\n/docs/**/x.md @fjarvis @FortitudeEtc\n"),
                         ("a character-class rule", "\n/docs/[a].md @fjarvis @FortitudeEtc\n")):
        if not problems(text + extra, always):
            failures.append(f"self-test: {label} was not reported as unsupported")
    if not problems(text + "\n/server/core @fjarvis @FortitudeEtc\n", always,
                    lambda p: p == "server/core"):
        failures.append("self-test: a directory rule without a trailing / was not reported")
    return failures


def main():
    text = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    out = self_test(text) + problems(text, lambda p: (ROOT / p).is_file(),
                                      lambda p: (ROOT / p).is_dir())
    for line in out:
        print(f"FAIL: {line}", file=sys.stderr)
    if out:
        return 1
    print(f"OK: {len(GUARDED)} four-eyes paths owned by {' '.join(sorted(OWNERS))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
