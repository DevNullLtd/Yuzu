#!/usr/bin/env python3
"""Static lexical gate pinning the service-token ceiling on bundle dispatch (#9162).

`POST /api/v1/bundles` and MCP `execute_bundle` dispatch caller-chosen pairs. The dispatch chokepoint
decides each pair on the MINTER's grant and cannot see the token's scope, so a service-scoped token
is held to the ITServiceOwner ceiling through `DispatchCaller::service_scoped`: stamped by
`derive_dispatch_caller` (and the MCP handler), threaded by `BundleOrchestrator::dispatch`, and read
by the two injected permission binders in server.cpp. The unit tests drive each piece with its own
stand-in, so a binder that reverted to `dispatch_has_permission(..., false)` or a handler that
stopped passing the flag leaves them green while production lets the token through. BEST-EFFORT
TRIPWIRE, not proof. Pinned, on comment-stripped text with string contents blanked:

  1. server.cpp: `dispatch_has_permission(` has exactly one definition and two uses, and both uses
     pass `caller.service_scoped`; the definition delegates to
     `visibility::dispatch_permission_for_caller(`; `derive_dispatch_caller` stamps
     `.service_scoped = !sess.token_scope_service.empty()`;
  2. bundle_orchestrator.cpp threads `.service_scoped = service_scoped` into the per-step caller;
  3. rest_api_v1.cpp has exactly one `bundle_orch->dispatch(`, passing `service_scoped` (derived once from
     `session->token_scope_service`), and runs the all-or-nothing `authorize_dispatch_fn(pre_caller` pre-check;
  4. mcp_server.cpp has exactly one `bundle_orch->dispatch(`, passing `caller.service_scoped`, the
     handler stamps `caller.service_scoped = ...token_scope_service.empty()`, and the
     Execution:Execute ceiling call (`service_ceiling_fn_(`) sits before the per-step pre-check
     (`authorize_dispatch_fn_(caller`) inside the `execute_bundle` handler.

The self-test mutates the real sources and expects each mutation to be reported.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SERVER = ROOT / "server/core/src/server.cpp"
ORCH = ROOT / "server/core/src/bundle_orchestrator.cpp"
REST = ROOT / "server/core/src/rest_api_v1.cpp"
MCP = ROOT / "server/core/src/mcp_server.cpp"


def _paren_args(t: str, open_idx: int, op: str = "(", cl: str = ")") -> str:
    d = 0
    for k in range(open_idx, len(t)):
        if t[k] == op:
            d += 1
        elif t[k] == cl:
            d -= 1
            if d == 0:
                return t[open_idx + 1:k]
    return ""


def server_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    uses = re.findall(r"\bdispatch_has_permission\(\s*principal,\s*securable,\s*op,\s*caller\.service_scoped\s*\)", t)
    if len(uses) != 2:
        out.append(f"server.cpp: expected 2 uses of dispatch_has_permission(..., caller.service_scoped), found {len(uses)}")
    total = len(re.findall(r"\bdispatch_has_permission\(", t))
    if total != 3:
        out.append(f"server.cpp: dispatch_has_permission( appears {total} times, expected 3 (one definition, two uses)")
    if len(re.findall(r"visibility::dispatch_permission_for_caller\(", t)) != 1:
        out.append("server.cpp: the binder must delegate to visibility::dispatch_permission_for_caller( exactly once")
    if not re.search(r"visibility::dispatch_permission_for_caller\(\s*rbac_store_\.get\(\),\s*principal,\s*securable,\s*op,\s*"
                     r"service_scoped\s*,", t):
        out.append("server.cpp: the binder must forward its own service_scoped parameter to "
                   "visibility::dispatch_permission_for_caller( (a hard-coded false defeats the ceiling)")
    if len(re.findall(r"(?<![A-Za-z0-9_])\.service_scoped\s*=\s*!sess\.token_scope_service\.empty\(\)", t)) != 1:
        out.append("server.cpp: derive_dispatch_caller must stamp .service_scoped = !sess.token_scope_service.empty()")
    return out


def orch_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    if len(re.findall(r"\.service_scoped\s*=\s*service_scoped\b", t)) != 1:
        return ["bundle_orchestrator.cpp: the per-step DispatchCaller must carry .service_scoped = service_scoped"]
    return []


def _dispatch_calls(t: str) -> list[str]:
    return [_paren_args(t, m.end() - 1) for m in re.finditer(r"\bbundle_orch->dispatch\(", t)]


def rest_problems(src: str) -> list[str]:
    calls = _dispatch_calls(lexh.code_only(src))
    if len(calls) != 1:
        return [f"rest_api_v1.cpp: expected exactly 1 bundle_orch->dispatch(, found {len(calls)}"]
    t = lexh.code_only(src)
    if not re.search(r"\bservice_scoped\b", calls[0]):
        return ["rest_api_v1.cpp: bundle_orch->dispatch( must pass the service_scoped flag"]
    if len(re.findall(r"const\s+bool\s+service_scoped\s*=\s*session\s*&&\s*!session->token_scope_service\.empty\(\)", t)) != 1:
        return ["rest_api_v1.cpp: service_scoped must be derived once from session->token_scope_service"]
    if "authorize_dispatch_fn(pre_caller" not in t:
        return ["rest_api_v1.cpp: the bundle route must run the all-or-nothing authorizer pre-check"]
    pre = re.search(r"DispatchCaller\s+pre_caller\s*\{", t)
    if not pre or not re.search(r"\.service_scoped\s*=\s*service_scoped\s*$", _paren_args(t, pre.end() - 1, "{", "}")):
        return ["rest_api_v1.cpp: the pre-check's pre_caller must carry .service_scoped = service_scoped"]
    return []


def mcp_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    calls = _dispatch_calls(t)
    if len(calls) != 1:
        return [f"mcp_server.cpp: expected exactly 1 bundle_orch->dispatch(, found {len(calls)}"]
    if "caller.service_scoped" not in calls[0]:
        out.append("mcp_server.cpp: bundle_orch->dispatch( must pass caller.service_scoped")
    at = t.find("bundle_orch->dispatch(")
    start = t.rfind("auto bundle_audit", 0, at)
    if start < 0:
        return out + ["mcp_server.cpp: cannot find the execute_bundle handler"]
    body = t[start:at]
    stamp = re.search(r"caller\.service_scoped\s*=\s*!session->token_scope_service\.empty\(\)", body)
    ceiling = body.find("service_ceiling_fn_(")
    precheck = body.find("authorize_dispatch_fn_(caller")
    if not stamp:
        out.append("mcp_server.cpp: the execute_bundle handler must stamp caller.service_scoped")
    if ceiling < 0:
        out.append("mcp_server.cpp: the execute_bundle handler must check the Execution:Execute ceiling (service_ceiling_fn_)")
    if precheck < 0:
        out.append("mcp_server.cpp: cannot find the per-step authorize_dispatch_fn_(caller pre-check")
    if ceiling >= 0 and precheck >= 0 and ceiling > precheck:
        out.append("mcp_server.cpp: the ceiling check must come before the per-step pre-check")
    if stamp and precheck >= 0 and stamp.start() > precheck:
        out.append("mcp_server.cpp: caller.service_scoped must be stamped before the per-step pre-check")
    return out


def self_test(server: str, orch: str, rest: str, mcp: str) -> list[str]:
    errs: list[str] = []

    def expect_fail(name: str, fn, text: str) -> None:
        if not fn(text):
            errs.append(f"self-test: {name} was not reported")

    if server_problems(server) or orch_problems(orch) or rest_problems(rest) or mcp_problems(mcp):
        errs.append("self-test: the real sources were already reported")
    use = "dispatch_has_permission(principal, securable, op, caller.service_scoped)"
    if use not in server:
        errs.append("self-test: the binder use is not in server.cpp")
    else:
        expect_fail("a binder that drops the flag", server_problems,
                    server.replace(use, "dispatch_has_permission(principal, securable, op, false)", 1))
    expect_fail("a derive_dispatch_caller without the stamp", server_problems,
                server.replace("\n            .service_scoped = !sess.token_scope_service.empty()", "\n            .service_scoped = false", 1))
    expect_fail("a binder that no longer delegates", server_problems,
                server.replace("visibility::dispatch_permission_for_caller(", "visibility::dispatch_permission(", 1))
    expect_fail("an orchestrator that drops the flag", orch_problems,
                orch.replace(".service_scoped = service_scoped", ".service_scoped = false", 1))
    expect_fail("a REST dispatch without the flag", rest_problems,
                rest.replace("yuzu::server::ApprovalProvenance::None,\n                                                service_scoped);",
                             "yuzu::server::ApprovalProvenance::None,\n                                                false);", 1))
    expect_fail("an inner binder that forwards false", server_problems,
                server.replace("op, service_scoped, &degraded)", "op, false, &degraded)", 1))
    expect_fail("a REST pre-check caller that stamps false", rest_problems,
                rest.replace(".service_scoped = service_scoped};", ".service_scoped = false};", 1))
    expect_fail("a REST bundle route without the pre-check", rest_problems,
                rest.replace("authorize_dispatch_fn(pre_caller", "other_fn(pre_caller", 1))
    expect_fail("an MCP dispatch without the flag", mcp_problems,
                mcp.replace("                        caller.service_scoped);", "                        false);", 1))
    expect_fail("a missing MCP ceiling check", mcp_problems, mcp.replace("service_ceiling_fn_(req, res, *session", "other_fn_(req, res, *session", 1))
    expect_fail("a missing MCP stamp", mcp_problems,
                mcp.replace("caller.service_scoped = !session->token_scope_service.empty();", "(void)0;", 1))
    return errs


def main() -> int:
    server = SERVER.read_text(encoding="utf-8")
    orch = ORCH.read_text(encoding="utf-8")
    rest = REST.read_text(encoding="utf-8")
    mcp = MCP.read_text(encoding="utf-8")
    errs = (self_test(server, orch, rest, mcp) + server_problems(server) + orch_problems(orch) +
            rest_problems(rest) + mcp_problems(mcp))
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errs:
        print("bundle service ceiling wiring lexical gate: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
