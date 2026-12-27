#!/usr/bin/env python3
"""Static lexical gate: the server's ForwardGuardianMessage handler never answers INVALID_ARGUMENT, and
the ingest it calls carries no gRPC status back.

docs/yuzu-guardian-design-v1.1.md section 7.4: the gateway ends a report as lost{rejected} on
INVALID_ARGUMENT and has no defence against a mass of them, so the server does not send that status
on ForwardGuardianMessage. The mass-rejection gate that section once required is SKIPPED by owner
ruling 119 (2026-12-27 store-error fix, "Part of #10803"): the store-error fix answers
`acknowledged=false` for a store fault no device can cause, and `acknowledged=true` for everything
else, so INVALID_ARGUMENT is never sent at all and no status the gate protects changes.

Owner-recorded decision (cited in the commit): the earlier pin that `ingest_guardian_response`
returns `void` is RELAXED, because the ingest now returns a typed `GuardianIngestOutcome` the
handler maps to the one `acknowledged` field. It is replaced by a STRICTER pin: the ingest files
name no gRPC status type at all, so the wire answer stays the handler's alone.

Pinned over server/core/src/gateway_service_impl.cpp and guardian_ingest.{hpp,cpp} (comments and
string contents removed by tests/cpp_lex_helper.code_only, so a word in a comment or a log line
neither trips nor satisfies it):

  1. The ForwardGuardianMessage definition is found (a rename fails loudly, never passes vacuously).
  2. Its body names no INVALID_ARGUMENT in any spelling (`INVALID_ARGUMENT`, `InvalidArgument`,
     `invalid_argument`, or the numeric status code 3 cast to a grpc::StatusCode).
  3. Every `return` in the body is `return s;` (the on-behalf enforcement result, which is a
     CANCELLED or OK status) or `return grpc::Status::OK;`, and there is exactly ONE
     `return grpc::Status::OK;`: the handler answers in one place.
  4. `acknowledged=false` is the gateway's counted retry. The body assigns `acknowledged = false`
     exactly twice (a store fault, no store wired), and `set_acknowledged(false)` appears at most
     once (the handler names none today: it calls `set_acknowledged(acknowledged)` in its one
     answer).
  5. guardian_ingest.hpp and guardian_ingest.cpp name no `grpc::Status`, no `StatusCode`, and no
     INVALID_ARGUMENT spelling, and `ingest_guardian_response` returns `GuardianIngestOutcome`.

Lexical only: a status built by a helper in another file that the handler returns is caught by
point 3, a status smuggled through a member is not (review-enforced). Carries an in-memory mutation
self-test; a mutation whose pattern no longer matches fails loudly (stale pattern) rather than
passing vacuously.

Usage: python3 -I tests/test_guardian_forward_no_invalid_argument_lexical.py
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"
GATEWAY_IMPL = SRC / "gateway_service_impl.cpp"
INGEST_HPP = SRC / "guardian_ingest.hpp"
INGEST_CPP = SRC / "guardian_ingest.cpp"

HINT = (" (docs/yuzu-guardian-design-v1.1.md section 7.4: the server answers `acknowledged` only,"
        " never INVALID_ARGUMENT or any error status, on ForwardGuardianMessage; the ingest returns a"
        " typed outcome and names no gRPC status. A change to that contract is an owner decision:"
        " update this gate in the same change and cite it)")

# Every spelling of the status that this gate refuses.
INVALID = re.compile(
    r"INVALID_ARGUMENT|InvalidArgument|invalid_argument|kInvalidArg"
    r"|StatusCode\s*\(\s*3\s*\)|<\s*(?:grpc::)?StatusCode\s*>\s*\(\s*3\s*\)")

ALLOWED_RETURNS = {"s", "grpc::Status::OK"}


def handler_body(code):
    """The text between the braces of ForwardGuardianMessage's definition, or None."""
    m = re.search(r"GatewayUpstreamServiceImpl::ForwardGuardianMessage\(", code)
    if not m:
        return None
    start = code.find("{", m.end())
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[start + 1:i]
    return None


def problems(impl_src, ingest_hpp_src, ingest_cpp_src):
    out = []
    body = handler_body(lexh.code_only(impl_src))
    if body is None:
        return ["the ForwardGuardianMessage definition was not found in gateway_service_impl.cpp" + HINT]
    if INVALID.search(body):
        out.append("ForwardGuardianMessage can answer INVALID_ARGUMENT" + HINT)
    returns = [expr.strip() for expr in re.findall(r"\breturn\b([^;]*);", body)]
    for expr in returns:
        if expr not in ALLOWED_RETURNS:
            out.append("ForwardGuardianMessage returns `%s`: only `s` (the on-behalf result) and "
                       "grpc::Status::OK are allowed" % expr + HINT)
    if returns.count("grpc::Status::OK") != 1:
        out.append("ForwardGuardianMessage has %d `return grpc::Status::OK;` (exactly one: it answers "
                   "in one place)" % returns.count("grpc::Status::OK") + HINT)
    falses = len(re.findall(r"set_acknowledged\(\s*false\s*\)", body))
    if falses > 1:
        out.append("ForwardGuardianMessage names set_acknowledged(false) %d times (the one reviewed "
                   "site is the `acknowledged` variable assigned for a store fault or no store)" % falses
                   + HINT)
    # `acknowledged = false` is the reviewed way to ask for a retry: it is assigned in exactly the
    # two cases ruled (store fault, no store) and nowhere else.
    asks = len(re.findall(r"\backnowledged\s*=\s*false\s*;", body))
    if asks != 2:
        out.append("ForwardGuardianMessage assigns `acknowledged = false` %d times (exactly two: a "
                   "store fault and no store wired)" % asks + HINT)
    hpp = lexh.code_only(ingest_hpp_src)
    cpp = lexh.code_only(ingest_cpp_src)
    if not re.search(r"\bGuardianIngestOutcome\s+ingest_guardian_response\(", hpp):
        out.append("ingest_guardian_response (guardian_ingest.hpp) no longer returns GuardianIngestOutcome" + HINT)
    if not re.search(r"\bGuardianIngestOutcome\s+ingest_guardian_response\(", cpp):
        out.append("ingest_guardian_response (guardian_ingest.cpp) no longer returns GuardianIngestOutcome" + HINT)
    for name, src in (("guardian_ingest.hpp", hpp), ("guardian_ingest.cpp", cpp)):
        if INVALID.search(src):
            out.append("%s names INVALID_ARGUMENT" % name + HINT)
        if re.search(r"\bgrpc\s*::\s*Status\b|\bStatusCode\b|\bgrpc\s*::\s*StatusCode\b", src):
            out.append("%s names a gRPC status type: the wire answer is the handler's alone" % name + HINT)
    return out


# (name, file key, old text, new text). Each old text must occur exactly once.
MUTATIONS = [
    ("INVALID_ARGUMENT returned for a mislabelled frame", "impl",
     'answer = "acknowledged_refused";\n    } else if (guaranteed_state_store_) {',
     'return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, "bad frame");\n    } else if (guaranteed_state_store_) {'),
    ("INVALID_ARGUMENT held in a variable", "impl",
     'const auto& resp = request->response();',
     'const auto& resp = request->response(); const auto code = grpc::StatusCode::INVALID_ARGUMENT; (void)code;'),
    ("numeric status 3 cast to StatusCode", "impl",
     'const auto& resp = request->response();',
     'const auto& resp = request->response(); const auto code = static_cast<grpc::StatusCode>(3); (void)code;'),
    ("a status built by a helper", "impl",
     'if (!registry_.get_session(agent_id)) {',
     'if (agent_id.empty()) return make_status(agent_id);\n    if (!registry_.get_session(agent_id)) {'),
    ("a second grpc::Status::OK return", "impl",
     'answer = "unacknowledged_no_store";\n    }\n',
     'answer = "unacknowledged_no_store";\n    }\n    if (agent_id.empty()) return grpc::Status::OK;\n'),
    ("a third site asks for a retry", "impl",
     'case GuardianIngestOutcome::Conflict:\n        case GuardianIngestOutcome::Refused:',
     'case GuardianIngestOutcome::Conflict:\n            acknowledged = false;\n        case GuardianIngestOutcome::Refused:'),
    ("a direct set_acknowledged(false) beside the variable", "impl",
     'const auto& resp = request->response();',
     'const auto& resp = request->response(); response->set_acknowledged(false); response->set_acknowledged(false);'),
    ("the store-fault retry removed", "impl",
     'acknowledged = false;\n            answer = "unacknowledged_store_fault";',
     'answer = "unacknowledged_store_fault";'),
    ("ingest goes back to void", "hpp",
     'GuardianIngestOutcome ingest_guardian_response(GuaranteedStateStore& store',
     'void ingest_guardian_response(GuaranteedStateStore& store'),
    ("ingest returns a grpc status", "hpp",
     'GuardianIngestOutcome ingest_guardian_response(GuaranteedStateStore& store',
     'grpc::Status ingest_guardian_response(GuaranteedStateStore& store'),
    ("ingest header names a StatusCode", "hpp",
     'enum class GuardianIngestOutcome {',
     'using Code = StatusCode;\nenum class GuardianIngestOutcome {'),
    ("ingest source names INVALID_ARGUMENT", "cpp",
     'GuardianIngestOutcome ingest_guardian_response(GuaranteedStateStore& store',
     'constexpr auto kBad = grpc::StatusCode::INVALID_ARGUMENT;\nGuardianIngestOutcome ingest_guardian_response(GuaranteedStateStore& store'),
    ("ingest source names grpc::Status", "cpp",
     'GuardianIngestOutcome ingest_guardian_response(GuaranteedStateStore& store',
     'grpc::Status g_unused;\nGuardianIngestOutcome ingest_guardian_response(GuaranteedStateStore& store'),
]

# A word in a comment or a string must NOT trip the gate.
BENIGN = [
    ("INVALID_ARGUMENT in a comment", "impl",
     'const auto& resp = request->response();',
     'const auto& resp = request->response(); // never INVALID_ARGUMENT here'),
    ("INVALID_ARGUMENT in a log string", "impl",
     'const auto& resp = request->response();',
     'const auto& resp = request->response(); spdlog::debug("INVALID_ARGUMENT is not sent");'),
]


class ForwardGuardianNoInvalidArgument(unittest.TestCase):
    sources = {
        "impl": GATEWAY_IMPL.read_text(encoding="utf-8"),
        "hpp": INGEST_HPP.read_text(encoding="utf-8"),
        "cpp": INGEST_CPP.read_text(encoding="utf-8"),
    }

    def run_with(self, key, old, new):
        s = dict(self.sources)
        self.assertEqual(s[key].count(old), 1, "stale mutation pattern: " + old[:60])
        s[key] = s[key].replace(old, new)
        return problems(s["impl"], s["hpp"], s["cpp"])

    def test_clean(self):
        self.assertEqual(problems(self.sources["impl"], self.sources["hpp"], self.sources["cpp"]), [])

    def test_mutations_are_caught(self):
        for name, key, old, new in MUTATIONS:
            with self.subTest(name):
                self.assertTrue(self.run_with(key, old, new), "mutation not caught: " + name)

    def test_comments_and_strings_do_not_trip(self):
        for name, key, old, new in BENIGN:
            with self.subTest(name):
                self.assertEqual(self.run_with(key, old, new), [])


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=1))
