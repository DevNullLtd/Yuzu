#!/usr/bin/env python3
"""No production header may include yuzu/server/auth.hpp.

auth.hpp holds AuthManager; its value types live in auth_types.hpp. A header
that includes auth.hpp makes every file including that header recompile when
AuthManager changes. Include auth_types.hpp, or forward-declare AuthManager
and include auth.hpp from the .cpp file.

Lexical: it reads #include lines under the roots below, so a macro-built,
line-spliced or comment-split include is not seen. Test headers (under tests/) are not checked.
"""

import pathlib
import re
import sys
import tempfile

ROOTS = ("agents", "common", "sdk", "server")
SUFFIXES = {".h", ".hh", ".hpp", ".hxx", ".inc"}
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"](?:[^<>"]*/)?auth\.hpp[>"]', re.MULTILINE)


def violations(repo):
    found, scanned = [], dict.fromkeys(ROOTS, 0)
    for root in ROOTS:
        for path in sorted((repo / root).rglob("*")):
            if path.suffix not in SUFFIXES or not path.is_file():
                continue
            scanned[root] += 1
            if INCLUDE.search(path.read_text(encoding="utf-8-sig", errors="replace")):
                found.append(path.relative_to(repo).as_posix())
    return found, scanned


def self_test():
    with tempfile.TemporaryDirectory(prefix="yuzu_test_auth_includes_") as tmp:
        repo = pathlib.Path(tmp)
        planted = []
        # One plant per root, and every suffix at least once.
        for i, suffix in enumerate(sorted(SUFFIXES)):
            root = ROOTS[i % len(ROOTS)]
            (repo / root).mkdir(exist_ok=True)
            (repo / root / ("angle" + suffix)).write_text("#include <yuzu/server/auth.hpp>\n")
            planted.append(root + "/angle" + suffix)
        src = repo / "server"
        # Written with a byte order mark.
        (src / "quoted.h").write_text('  #  include "auth.hpp"\n', encoding="utf-8-sig")
        planted.append("server/quoted.h")
        (src / "allowed.hpp").write_text(
            "#include <yuzu/server/auth_types.hpp>\n"
            '#include "oauth.hpp"\n'
            "// #include <yuzu/server/auth.hpp>\n")
        (src / "user.cpp").write_text("#include <yuzu/server/auth.hpp>\n")
        found, _ = violations(repo)
        return sorted(found) == sorted(planted)


def main():
    if not self_test():
        print("self-test failed: the check no longer sees a planted include")
        return 1
    found, scanned = violations(pathlib.Path(__file__).resolve().parent.parent)
    empty = [root for root, count in scanned.items() if not count]
    if empty:
        print("no headers found under " + ", ".join(empty) + "; update ROOTS")
        return 1
    for path in found:
        print(path + ": includes auth.hpp; use auth_types.hpp or forward-declare AuthManager")
    if not found:
        print("ok: %d headers, none includes auth.hpp" % sum(scanned.values()))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
