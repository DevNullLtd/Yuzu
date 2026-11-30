#!/usr/bin/env python3
"""Static lexical gate pinning the wiring of the service-token ceiling on the per-device live read.

A service-scoped token is held to the ITServiceOwner ceiling on every pair a live kind dispatches
(server/core/src/live_service_ceiling.hpp). The unit tests drive each handler with its own
injected ceiling function, so a deleted `set_service_ceiling_fn(...)` call in server.cpp, or a
deleted `decide_live_service_ceiling(...)` call in a handler, leaves them green while production
reads `users` (or runs a dashboard card) through a token whose ceiling lacks it. BEST-EFFORT
TRIPWIRE, not proof. Pinned, on comment-stripped text with string contents blanked:

  1. server.cpp defines ONE `service_ceiling_fn` lambda and its body calls
     `auth_routes_->service_ceiling_pair(` exactly once;
  2. server.cpp passes that lambda to `set_service_ceiling_fn(service_ceiling_fn)` exactly once on
     each of the three surfaces: `rest_api_v1_->` (before `rest_api_v1_->register_routes(`),
     `mcp_server_->` and `device_routes_->` (before `device_routes_->register_routes(`);
  3. each handler decides the ceiling BEFORE it dispatches: rest_api_v1.cpp and mcp_server.cpp call
     `live::decide_live_service_ceiling(` exactly twice inside the live read (the first decision and
     the re-decision after the `requested` row), the first before the `requested` audit row, and the
     dashboard run route in device_routes.cpp calls it exactly once, before `dispatch_fn_(`.

A pattern that stops matching fails loudly, so a rename or reformat cannot pass vacuously.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SERVER = ROOT / "server/core/src/server.cpp"
REST = ROOT / "server/core/src/rest_api_v1.cpp"
MCP = ROOT / "server/core/src/mcp_server.cpp"
DEVICE = ROOT / "server/core/src/device_routes.cpp"

SET_CALL = r"{recv}->set_service_ceiling_fn\(\s*service_ceiling_fn\s*\)\s*;"


def _brace_body(t: str, open_idx: int) -> str:
    d = 0
    for k in range(open_idx, len(t)):
        if t[k] == "{":
            d += 1
        elif t[k] == "}":
            d -= 1
            if d == 0:
                return t[open_idx + 1:k]
    return ""


def server_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    defs = list(re.finditer(r"\bauto\s+service_ceiling_fn\s*=\s*\[this\]\s*\(", t))
    if len(defs) != 1:
        return [f"expected exactly one `auto service_ceiling_fn = [this](` in server.cpp, found {len(defs)}"]
    brace = t.find("{", defs[0].end())
    body = _brace_body(t, brace) if brace >= 0 else ""
    if body.count("auth_routes_->service_ceiling_pair(") != 1:
        out.append("the service_ceiling_fn lambda must call auth_routes_->service_ceiling_pair( exactly once")
    for recv, before in (("rest_api_v1_", "rest_api_v1_->register_routes("),
                         ("mcp_server_", None),
                         ("device_routes_", "device_routes_->register_routes(")):
        calls = list(re.finditer(SET_CALL.format(recv=recv), t))
        if len(calls) != 1:
            out.append(f"expected exactly one {recv}->set_service_ceiling_fn(service_ceiling_fn); "
                       f"in server.cpp, found {len(calls)}")
            continue
        if before is not None:
            reg = t.find(before, calls[0].end())
            if reg < 0:
                out.append(f"{recv}->set_service_ceiling_fn must precede {before}")
    return out


def _calls(t: str) -> list[int]:
    return [m.start() for m in re.finditer(r"live::decide_live_service_ceiling\(", t)]


def rest_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    calls = _calls(t)
    if len(calls) != 2:
        return [f"rest_api_v1.cpp must call live::decide_live_service_ceiling( exactly twice, found {len(calls)}"]
    requested = t.find("detail::emit_behavioral_audit(live_audit, req, res, audit_action,", calls[0])
    dispatch = t.find("command_dispatch_fn(plugin, action", calls[0])
    if requested < 0 or dispatch < 0:
        return ["the live route's `requested` audit row or its dispatch no longer matches in rest_api_v1.cpp"]
    if not (calls[0] < requested < calls[1] < dispatch):
        out.append("REST: the ceiling must be decided before the `requested` row, again after it, "
                   "and both before the dispatch")
    return out


def mcp_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    calls = _calls(t)
    if len(calls) != 2:
        return [f"mcp_server.cpp must call live::decide_live_service_ceiling( exactly twice, found {len(calls)}"]
    requested = t.find("if (!domain_row(", calls[0])
    dispatch = t.find("dispatch_fn(", calls[1])
    if requested < 0 or dispatch < 0:
        return ["the get_device_live `requested` row or its dispatch no longer matches in mcp_server.cpp"]
    if not (calls[0] < requested < calls[1] < dispatch):
        out.append("MCP: the ceiling must be decided before the `requested` row, again after it, "
                   "and both before the dispatch")
    return out


def device_problems(src: str) -> list[str]:
    t = lexh.live_text(src)  # string contents kept: the route path is a string literal
    calls = _calls(t)
    if len(calls) != 1:
        return [f"device_routes.cpp must call live::decide_live_service_ceiling( exactly once, found {len(calls)}"]
    route = t.find('"/fragments/device/live/run"')
    dispatch = re.search(r"dispatch_fn_\(\s*lk->plugin", t[route:] if route >= 0 else "")
    dispatch = route + dispatch.start() if dispatch else -1
    if route < 0 or dispatch < 0:
        return ["the dashboard run route or its dispatch no longer matches in device_routes.cpp"]
    if not (route < calls[0] < dispatch):
        return ["dashboard: the ceiling must be decided inside the run route, before it dispatches"]
    return []


def self_test(server: str, rest: str, mcp: str, device: str) -> list[str]:
    errs: list[str] = []

    def expect_fail(name: str, fn, text: str) -> None:
        if not fn(text):
            errs.append(f"self-test: {name} was not reported")

    if server_problems(server) or rest_problems(rest) or mcp_problems(mcp) or device_problems(device):
        errs.append("self-test: the real sources were already reported")
    for recv in ("rest_api_v1_", "mcp_server_", "device_routes_"):
        needle = f"{recv}->set_service_ceiling_fn(service_ceiling_fn)"
        if needle not in server:
            errs.append(f"self-test: {needle} is not in server.cpp")
            continue
        expect_fail(f"a removed {recv} wiring", server_problems, server.replace(needle, "(void)0", 1))
        expect_fail(f"a commented {recv} wiring", server_problems, server.replace(needle + ";", "// " + needle + ";", 1))
    expect_fail("a removed ceiling reader", server_problems,
                server.replace("auth_routes_->service_ceiling_pair(", "auth_routes_->other_pair(", 1))
    for name, fn, text in (("REST", rest_problems, rest), ("MCP", mcp_problems, mcp),
                           ("dashboard", device_problems, device)):
        needle = "live::decide_live_service_ceiling("
        if needle not in text:
            errs.append(f"self-test: no {needle} in the {name} source")
            continue
        expect_fail(f"a removed {name} decision", fn, text.replace(needle, "live::decide_other(", 1))
        expect_fail(f"a commented {name} decision", fn, text.replace(needle, "// " + needle + "\n(void)(", 1))
    return errs


def main() -> int:
    server = SERVER.read_text(encoding="utf-8")
    rest = REST.read_text(encoding="utf-8")
    mcp = MCP.read_text(encoding="utf-8")
    device = DEVICE.read_text(encoding="utf-8")
    errs = (self_test(server, rest, mcp, device) + server_problems(server) + rest_problems(rest) +
            mcp_problems(mcp) + device_problems(device))
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errs:
        print("live service ceiling wiring lexical gate: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
