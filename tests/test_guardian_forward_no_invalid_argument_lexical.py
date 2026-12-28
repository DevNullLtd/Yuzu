#!/usr/bin/env python3
"""Static lexical gate: the server's ForwardGuardianMessage handler never answers INVALID_ARGUMENT.

docs/yuzu-guardian-design-v1.1.md section 7.4 ("The PR 3 gate", owner ruling 2026-12-20): the
gateway ends a report as lost{rejected} on INVALID_ARGUMENT and has no defence against a mass of
them, so the server may not send that status on ForwardGuardianMessage until a mass-rejection rule
has shipped and been proven on the rig. Until then this gate fails if the handler can return it.

Pinned over server/core/src/gateway_service_impl.cpp (comments and string contents removed by
tests/cpp_lex_helper.code_only, so a word in a comment or a log line neither trips nor satisfies it):

  1. The ForwardGuardianMessage definition is found (a rename fails loudly, never passes vacuously).
  2. Its body names no INVALID_ARGUMENT in any spelling (`INVALID_ARGUMENT`, `InvalidArgument`,
     `invalid_argument`, or the numeric status code 3 cast to a grpc::StatusCode).
  3. Every `return` in the body is `return s;` (the on-behalf enforcement result, which is a
     CANCELLED or OK status) or `return grpc::Status::OK;`. A new non-OK return is a change to the
     contract of 7.4 and must be reviewed against it and this gate updated in the same change.
  4. The ingest it calls, ingest_guardian_response (guardian_ingest.hpp / .cpp), returns void and
     names no INVALID_ARGUMENT, so it cannot carry a status back to the handler.

When the PR 3 gate is met (a mass-rejection rule shipped and proven), THIS FILE is what the change
edits, with the evidence cited in the commit. Lexical only: a status built by a helper in another
file that the handler returns is caught by point 3, a status smuggled through a member is not
(review-enforced). Carries an in-memory mutation self-test; a mutation whose pattern no longer
matches fails loudly (stale pattern) rather than passing vacuously.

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

HINT = (" (docs/yuzu-guardian-design-v1.1.md section 7.4, the PR 3 gate: the server may not answer"
        " INVALID_ARGUMENT on ForwardGuardianMessage until a mass-rejection rule has shipped and a rig"
        " run has proven it; if that has happened, update this gate in the same change and cite the"
        " evidence)")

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
    for expr in re.findall(r"\breturn\b([^;]*);", body):
        if expr.strip() not in ALLOWED_RETURNS:
            out.append("ForwardGuardianMessage returns `%s`: only `s` (the on-behalf result) and "
                       "grpc::Status::OK are allowed" % expr.strip() + HINT)
    hpp = lexh.code_only(ingest_hpp_src)
    if not re.search(r"\bvoid ingest_guardian_response\(", hpp):
        out.append("ingest_guardian_response (guardian_ingest.hpp) no longer returns void" + HINT)
    cpp = lexh.code_only(ingest_cpp_src)
    if not re.search(r"\bvoid ingest_guardian_response\(", cpp):
        out.append("ingest_guardian_response (guardian_ingest.cpp) no longer returns void" + HINT)
    if INVALID.search(cpp) or INVALID.search(hpp):
        out.append("guardian_ingest names INVALID_ARGUMENT" + HINT)
    return out


# (name, file key, old text, new text). Each old text must occur exactly once.
MUTATIONS = [
    ("INVALID_ARGUMENT returned for a mislabelled frame", "impl",
     'response->set_acknowledged(true);\n        return grpc::Status::OK;\n    }\n\n    if (guaranteed_state_store_)',
     'return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, "bad frame");\n    }\n\n    if (guaranteed_state_store_)'),
    ("INVALID_ARGUMENT held in a variable", "impl",
     'const auto& resp = request->response();',
     'const auto& resp = request->response(); const auto code = grpc::StatusCode::INVALID_ARGUMENT; (void)code;'),
    ("numeric status 3 cast to StatusCode", "impl",
     'const auto& resp = request->response();',
     'const auto& resp = request->response(); const auto code = static_cast<grpc::StatusCode>(3); (void)code;'),
    ("a status built by a helper", "impl",
     'if (!registry_.get_session(agent_id)) {',
     'if (agent_id.empty()) return make_status(agent_id);\n    if (!registry_.get_session(agent_id)) {'),
    ("ingest returns a status", "hpp",
     'void ingest_guardian_response(GuaranteedStateStore& store',
     'grpc::Status ingest_guardian_response(GuaranteedStateStore& store'),
    ("ingest names INVALID_ARGUMENT", "cpp",
     'void ingest_guardian_response(GuaranteedStateStore& store',
     'constexpr auto kBad = grpc::StatusCode::INVALID_ARGUMENT;\nvoid ingest_guardian_response(GuaranteedStateStore& store'),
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
