#!/usr/bin/env python3
"""No production header may include yuzu/server/auth.hpp.

auth.hpp holds AuthManager; its value types live in auth_types.hpp. A header
that includes auth.hpp makes every file including that header recompile when
AuthManager changes. Include auth_types.hpp, or forward-declare AuthManager
and include auth.hpp from the .cpp file.

Lexical: it reads #include lines under the roots below, so a macro-built
include is not seen. Test headers (under tests/) are not checked.
"""

import pathlib
import re
import sys
import tempfile

ROOTS = ("agents", "common", "sdk", "server")
SUFFIXES = {".h", ".hh", ".hpp", ".hxx", ".inc"}
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"](?:[^<>"]*/)?auth\.hpp[>"]', re.MULTILINE)


def violations(repo):
    found, scanned = [], 0
    for root in ROOTS:
        for path in sorted((repo / root).rglob("*")):
            if path.suffix not in SUFFIXES or not path.is_file():
                continue
            scanned += 1
            if INCLUDE.search(path.read_text(encoding="utf-8", errors="replace")):
                found.append(path.relative_to(repo).as_posix())
    return found, scanned


def self_test():
    with tempfile.TemporaryDirectory(prefix="yuzu_test_auth_includes_") as tmp:
        repo = pathlib.Path(tmp)
        src = repo / "server"
        src.mkdir()
        (src / "angle.hpp").write_text("#include <yuzu/server/auth.hpp>\n")
        (src / "quoted.h").write_text('  #  include "auth.hpp"\n')
        (src / "allowed.hpp").write_text(
            "#include <yuzu/server/auth_types.hpp>\n"
            '#include "oauth.hpp"\n'
            "// #include <yuzu/server/auth.hpp>\n")
        (src / "user.cpp").write_text("#include <yuzu/server/auth.hpp>\n")
        found, _ = violations(repo)
        return found == ["server/angle.hpp", "server/quoted.h"]


def main():
    if not self_test():
        print("self-test failed: the check no longer sees a planted include")
        return 1
    found, scanned = violations(pathlib.Path(__file__).resolve().parent.parent)
    if not scanned:
        print("no headers found under " + ", ".join(ROOTS))
        return 1
    for path in found:
        print(path + ": includes auth.hpp; use auth_types.hpp or forward-declare AuthManager")
    if not found:
        print("ok: %d headers, none includes auth.hpp" % scanned)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
