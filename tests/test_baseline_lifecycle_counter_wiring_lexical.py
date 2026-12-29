#!/usr/bin/env python3
"""Lexical gate: every surface that runs a Baseline deploy or delete counts it.

`yuzu_server_guardian_baseline_lifecycle_total{action,surface,result}` is counted by the hook
`guardian::baseline_lifecycle_counter_hook(metrics, surface)`, which the shared operation calls
once per attempt (`BaselineOpsDeps::lifecycle_result_fn`). The hook is only as good as its wiring:
a surface that builds its operation dependencies without it counts nothing, and the counter then
reads zero for that surface with no failure anywhere.

The gate requires, in non-test source under `server/core/src`, after comments and string contents
are dropped:
  1. `server.cpp` registers the counter (`register_baseline_lifecycle_metric(`) so every series
     exists from boot, and assigns `lifecycle_result_fn` from `baseline_lifecycle_counter_hook(`
     with `BaselineOpSurface::Mcp` (the MCP tools' dependencies);
  2. `rest_api_v1.cpp` assigns `lifecycle_result_fn` from the hook with `BaselineOpSurface::Rest`;
  3. `guardian_routes.cpp` assigns `lifecycle_result_fn` from the hook with
     `BaselineOpSurface::Dashboard`.
A hook that is built but not assigned into the operation's dependencies counts nothing, so the
surface token must sit inside the assignment, not merely in a call to the hook.

LIMITS. Lexical: it proves the wiring text is present, not that the metrics registry passed in is
the server's own or that the dependencies built there reach the operation. The behaviour is pinned
by the unit tests that count real attempts per surface.
"""
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "server" / "core" / "src"

_LEX = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"', re.DOTALL)
_ASSIGN = re.compile(
    r"lifecycle_result_fn\s*=\s*(?:guardian::)?baseline_lifecycle_counter_hook\s*\(([^;]*?)\)\s*;",
    re.DOTALL,
)
_REGISTER = re.compile(r"(?:guardian::)?register_baseline_lifecycle_metric\s*\(")

REQUIRED = (
    ("server.cpp", "Mcp"),
    ("rest_api_v1.cpp", "Rest"),
    ("guardian_routes.cpp", "Dashboard"),
)


def code_only(text: str) -> str:
    """Drop // and /* */ comments and string literal contents in one left-to-right pass."""
    return _LEX.sub(lambda m: '""' if m.group(0).startswith('"') else " ", text)


def surfaces_counted(code: str):
    """The `BaselineOpSurface::<X>` names the hook is ASSIGNED into `lifecycle_result_fn` with, in
    already-stripped `code`."""
    out = []
    for m in _ASSIGN.finditer(code):
        found = re.search(r"BaselineOpSurface::(\w+)", m.group(1))
        if found:
            out.append(found.group(1))
    return out


def problems_for(filename: str, raw: str, surface: str):
    code = code_only(raw)
    out = []
    if surface not in surfaces_counted(code):
        out.append(f"{filename}: lifecycle_result_fn is not assigned from "
                   f"baseline_lifecycle_counter_hook(..., BaselineOpSurface::{surface})")
    if filename == "server.cpp":
        if not _REGISTER.search(code):
            out.append(f"{filename}: register_baseline_lifecycle_metric( is not called")
    return out


def selftest() -> None:
    hook = "ops.lifecycle_result_fn = guardian::baseline_lifecycle_counter_hook(&m, guardian::BaselineOpSurface::Mcp);"
    reg = "guardian::register_baseline_lifecycle_metric(metrics_);"
    assert not problems_for("server.cpp", hook + reg, "Mcp")
    assert problems_for("server.cpp", reg, "Mcp")  # no hook
    # A hook that is built but never assigned into the dependencies counts nothing.
    assert problems_for("server.cpp", "auto h = guardian::baseline_lifecycle_counter_hook(&m, "
                        "guardian::BaselineOpSurface::Mcp);" + reg, "Mcp")
    assert problems_for("server.cpp", hook, "Mcp")  # not registered
    assert problems_for("server.cpp", hook.replace("Mcp", "Rest") + reg, "Mcp")  # wrong surface
    assert problems_for("server.cpp", "// " + hook + "\n" + reg, "Mcp")  # a comment is not wiring
    assert problems_for("server.cpp", 'auto s = "' + hook + '";' + reg, "Mcp")  # nor a string
    rest = ("deps.lifecycle_result_fn =\n    guardian::baseline_lifecycle_counter_hook(metrics, "
            "guardian::BaselineOpSurface::Rest);")
    assert not problems_for("rest_api_v1.cpp", rest, "Rest")
    assert problems_for("rest_api_v1.cpp", "", "Rest")
    assert problems_for("rest_api_v1.cpp", rest.replace("Rest", "Dashboard"), "Rest")  # wrong surface
    assert problems_for("rest_api_v1.cpp", "auto h = guardian::baseline_lifecycle_counter_hook("
                        "metrics, guardian::BaselineOpSurface::Rest);", "Rest")  # built, not assigned


def main() -> int:
    selftest()
    failures = []
    for filename, surface in REQUIRED:
        path = SRC / filename
        if not path.is_file():
            failures.append(f"{filename}: not found")
            continue
        failures.extend(problems_for(filename, path.read_text(encoding="utf-8", errors="replace"), surface))
    for f in failures:
        print("FAIL:", f)
    if failures:
        return 1
    print("OK: every Baseline deploy and delete surface counts its attempts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
