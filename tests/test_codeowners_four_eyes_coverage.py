#!/usr/bin/env python3
"""Four-eyes P1 (#6498, ADR-1009): the files that decide two-person integrity are code-owned by
both named owners.

For each guarded path the LAST matching `.github/CODEOWNERS` rule (GitHub's rule) must name exactly
the two owners below, and the path must exist, so a rename or a later broader rule that drops an
owner fails here. Matching covers the forms this file uses: an anchored path, a directory prefix
ending in `/` and a trailing `*` glob. Changing the owner pair is a decision for the owners, made
in this file and in CODEOWNERS together.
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


def problems(codeowners_text, exists):
    out = []
    rules = parse(codeowners_text)
    for path in GUARDED:
        if not exists(path):
            out.append(f"{path}: does not exist (renamed? update CODEOWNERS and this test)")
        owners = owners_of(rules, path)
        if owners != OWNERS:
            out.append(f"{path}: last matching CODEOWNERS rule names {sorted(owners or [])}, "
                       f"want {sorted(OWNERS)}")
    return out


def self_test(text):
    """The gate must fail when an owner is dropped, a later rule overrides, or a path is gone."""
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
    return failures


def main():
    text = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    out = self_test(text) + problems(text, lambda p: (ROOT / p).is_file())
    for line in out:
        print(f"FAIL: {line}", file=sys.stderr)
    if out:
        return 1
    print(f"OK: {len(GUARDED)} four-eyes paths owned by {' '.join(sorted(OWNERS))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
