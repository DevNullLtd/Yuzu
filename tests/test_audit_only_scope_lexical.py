#!/usr/bin/env python3
"""Static lexical gate over server/core/src for the audit-only Guardian admission
(guardian_audit_only.hpp): who may build the admission scope, who may read it, and where the one
admission decision is called.

BEST-EFFORT TRIPWIRE, not proof. The scope is a request-scoped, thread-local fact that lets a
supervised token's call past the ticket gate; it is only as strong as the set of places that can
construct it. The unit tests drive the scope directly, so a new handler that builds one, a second
mirror site that asks a different question, or a fan-out that stopped reading it would leave them
green. This pins, on comment-stripped text:

  1. `AuditOnlyAdmissionScope` is CONSTRUCTED (a declaration or an `.emplace(`) only in
     rest_api_v1.cpp (the rule create and the push) and guardian_routes.cpp (Baseline create,
     edit and deploy), one site per route enumerator, never on the heap, never anywhere else under server/core/src
     except guardian_audit_only.{hpp,cpp}, which define it;
  2. each construction site is guarded by `mcp_tier == "supervised"` within the 600 characters
     before it (a non-supervised caller never gets a scope, and no pre-authorization parse);
  3. `rest_audit_only_admits(` is called exactly twice, both in auth_routes.cpp (the two mirror
     sites: require_tier_policy and require_scoped_permission_outcome), each directly after a
     `requires_approval(` call in the same condition;
  4. `AuditOnlyAdmissionScope::current()` is read only in guardian_routes.cpp (the deploy's two
     judgements: before it persists and on the stored set); the push fan-out in server.cpp asks
     `push_set_refused_by_admission(` instead;
  5. the fan-out returns `kPushAuditOnlyRefused` exactly once, in server.cpp, from the
     `push_set_refused_by_admission(` check that follows the `filter_deployed_members(` call that
     resolves the set it sends.

Exit 0 when clean, 1 on any problem (listed).
"""
import re
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "server" / "core" / "src"

_TOKEN = re.compile(
    r'R"(?P<d>[A-Za-z0-9_]*)\((?:.|\n)*?\)(?P=d)"'  # raw string
    r'|"(?:\\.|[^"\\\n])*"'                          # string
    r"|'(?:\\.|[^'\\\n])*'"                          # char
    r"|//[^\n]*"                                     # line comment
    r"|/\*(?:.|\n)*?\*/",                            # block comment
)


def strip_comments(src: str) -> str:
    def rep(m):
        s = m.group(0)
        if s.startswith("//"):
            return ""
        if s.startswith("/*"):
            return " "
        return s
    return _TOKEN.sub(rep, src)


def collapse(t: str) -> str:
    return re.sub(r"\s+", " ", t)


def read(name: str) -> str:
    return collapse(strip_comments((SRC / name).read_text(encoding="utf-8", errors="replace")))


CONSTRUCT = re.compile(r"AuditOnlyAdmissionScope\s*(?:\w+\s*[({]|>?\s*\w+\s*;)|\.emplace\(\s*guardian::AuditOnlyRoute::(\w+)")
ROUTE_ARG = re.compile(r"guardian::AuditOnlyRoute::(k\w+)")
ALLOWED_SITES = {
    "rest_api_v1.cpp": {"kRuleCreate", "kPush"},
    "guardian_routes.cpp": {"kBaselineCreate", "kBaselineEdit", "kBaselineDeploy"},
}
DEFINERS = {"guardian_audit_only.hpp", "guardian_audit_only.cpp"}


def problems() -> list[str]:
    out: list[str] = []
    files = sorted(p.name for p in SRC.iterdir() if p.suffix in (".cpp", ".hpp"))
    seen_routes: dict[str, int] = {}
    for name in files:
        if name in DEFINERS:
            continue
        t = read(name)
        # (1) construction sites: an emplace naming a route enumerator.
        for m in re.finditer(r"\.emplace\(\s*guardian::AuditOnlyRoute::(k\w+)", t):
            route = m.group(1)
            if route not in ALLOWED_SITES.get(name, set()):
                out.append(f"{name}: constructs the audit-only admission scope for {route}; only "
                           f"{sorted(ALLOWED_SITES.get(name, set())) or 'no handler'} may here")
                continue
            seen_routes[route] = seen_routes.get(route, 0) + 1
            before = t[max(0, m.start() - 600):m.start()]
            if 'mcp_tier == "supervised"' not in before:
                out.append(f'{name}: the {route} scope is not guarded by mcp_tier == "supervised"')
        # a direct declaration (not an emplace into an optional) is also a construction
        for m in re.finditer(r"(?<![\w:])(?:guardian::)?AuditOnlyAdmissionScope\s+\w+\s*[({]", t):
            out.append(f"{name}: declares an AuditOnlyAdmissionScope directly; the five handlers "
                       "build it through a guarded std::optional emplace")
        # The scope is a stack-linked chain (each one restores its predecessor on destruction), so a
        # heap-held or moved scope could be destroyed out of order and leave a dangling pointer in
        # the thread-local. No construction by make_unique / make_shared / make_optional / new.
        if re.search(r"make_(?:unique|shared|optional)\s*<\s*(?:guardian::)?AuditOnlyAdmissionScope\b|"
                     r"\bnew\s+(?:guardian::)?AuditOnlyAdmissionScope\b", t):
            out.append(f"{name}: builds an AuditOnlyAdmissionScope on the heap; it is a stack-linked "
                       "RAII chain and must live in a std::optional on the handler frame")
        # (3) the admission call
        calls = len(re.findall(r"rest_audit_only_admits\(", t))
        if calls and name != "auth_routes.cpp":
            out.append(f"{name}: calls rest_audit_only_admits( ({calls}x); only auth_routes.cpp may")
        # (4) reads of the scope
        reads = len(re.findall(r"AuditOnlyAdmissionScope::current\(\)", t))
        if reads and name != "guardian_routes.cpp":
            out.append(f"{name}: reads AuditOnlyAdmissionScope::current() ({reads}x); only the "
                       "deploy (guardian_routes.cpp) may")
    for route in ("kRuleCreate", "kPush", "kBaselineCreate", "kBaselineEdit", "kBaselineDeploy"):
        if seen_routes.get(route, 0) != 1:
            out.append(f"the {route} scope has {seen_routes.get(route, 0)} construction sites, want exactly 1")

    auth = read("auth_routes.cpp")
    pairs = re.findall(r"requires_approval\([^;{]*?\) && !guardian::rest_audit_only_admits\(", auth)
    if len(pairs) != 2 or len(re.findall(r"rest_audit_only_admits\(", auth)) != 2:
        out.append("auth_routes.cpp: want exactly two rest_audit_only_admits( calls, each directly "
                   "after a requires_approval( call in the same condition")

    srv = read("server.cpp")
    if len(re.findall(r"AuditOnlyAdmissionScope::current\(\)", srv)) != 0:
        out.append("server.cpp: the push fan-out must ask guardian::push_set_refused_by_admission() "
                   "and must not read the scope itself")
    calls = [m.start() for m in re.finditer(r"guardian::push_set_refused_by_admission\(", srv)]
    refusals = [m.start() for m in re.finditer(r"return guardian::kPushAuditOnlyRefused;", srv)]
    if len(calls) != 1 or len(refusals) != 1:
        out.append("server.cpp: want exactly one push_set_refused_by_admission( call and exactly one "
                   "`return guardian::kPushAuditOnlyRefused;`")
    else:
        filter_at = srv.rfind("filter_deployed_members(", 0, calls[0])
        if filter_at < 0 or not calls[0] < refusals[0]:
            out.append("server.cpp: the audit-only refusal must follow the filter_deployed_members( "
                       "call that resolves the send set, and come from the push_set_refused_by_admission( check")
    # The fan-out check reads the admission from the calling thread, so the push function must not
    # hand the send to another thread before it.
    if calls:
        start = srv.rfind("guardian_push_fn_ = [this]", 0, calls[0])
        if start < 0 or re.search(r"std::(?:thread|jthread|async|packaged_task)\b|\.detach\(|\b(?:submit|enqueue|post|dispatch_async)\(", srv[start:calls[0]]):
            out.append("server.cpp: the push function must reach push_set_refused_by_admission( on "
                       "the calling thread (no thread, async or pool hop before it)")
    gr = read("guardian_routes.cpp")
    if len(re.findall(r"AuditOnlyAdmissionScope::current\(\)", gr)) != 2:
        out.append("guardian_routes.cpp: deploy_baseline must read the scope exactly twice: before it "
                   "persists, and again on the stored set before the generation moves")
    return out


def main() -> int:
    probs = problems()
    if probs:
        print("audit-only admission scope lexical gate FAILED:")
        for p in probs:
            print("  -", p)
        return 1
    print("audit-only admission scope lexical gate OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
