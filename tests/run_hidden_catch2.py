#!/usr/bin/env python3
"""Run hidden Catch2 cases that need something of the host, as a Meson test.

    run_hidden_catch2.py ENV_VAR|- EXE [ARG...]

Meson knows one skip code, 77. Catch2 exits 4 when every selected case skipped, which
Meson would call a failure, and some cases must not start at all unless asked for (they
change the host's firewall). So: ENV_VAR unset, empty or 0 is a skip that names it (`-`:
nothing is needed), Catch2's 4 is a skip, and every other exit code is passed on unchanged.
"""
import os
import subprocess
import sys

MESON_SKIP = 77
CATCH2_ALL_SKIPPED = 4


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    need, *cmd = argv
    if need != "-" and os.environ.get(need, "0") in ("", "0"):
        print(f"SKIP: {need} is not set, or is 0")
        return MESON_SKIP
    rc = subprocess.run(cmd).returncode
    if rc == CATCH2_ALL_SKIPPED:
        print("SKIP: every selected case skipped (see above)")
        return MESON_SKIP
    # A negative code is a signal: keep it a failure, as a shell would report it.
    return 128 - rc if rc < 0 else rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
