#!/usr/bin/env python3
"""Darwin-only: every Mach-O named on the command line carries the project's macOS deployment target.

An Objective-C++ target is linked by the Objective-C++ linker, which the native file's link flags do
not reach: without `apple_objcpp_link_args` its LC_BUILD_VERSION minos becomes the SDK's version and the
binary stops loading on the project's macOS floor (docs/native-objcpp-conventions.md). The user-session
bridge adds three such binaries (the agent-core library, the session helper and the interaction
plugin); the loose-lane package builder does not check them, so this does.

It reuses the bundle builder's own check (deploy/packaging/macos/build-app.py,
require_macos_deployment_target) rather than parsing otool output a second time.

Usage: python3 tests/test_macos_deployment_target.py <Mach-O> [<Mach-O> ...]
No argument is an error, never a pass.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy/packaging/macos/build-app.py"


def load_bundle():
    spec = importlib.util.spec_from_file_location("macos_bundle", HELPER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv: list[str]) -> int:
    if not argv:
        print("error: no binary named: name every Mach-O to check", file=sys.stderr)
        return 2
    bundle = load_bundle()
    failed = False
    for name in argv:
        path = Path(name)
        if not path.is_file():
            print(f"FAIL: {name} is not a file", file=sys.stderr)
            failed = True
            continue
        try:
            bundle.require_macos_deployment_target([path])
        except bundle.BundleError as error:
            print(f"FAIL: {error}", file=sys.stderr)
            failed = True
            continue
        print(f"ok: {path.name} targets macOS {', '.join(bundle.macho_deployment_targets(path))}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
