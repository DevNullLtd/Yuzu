/// @file test_approval_read_admission.cpp
/// The owner-admission order (#4654 R8/R8a, `approval_read_admission.hpp`), driven over fake
/// closures: which closure runs, in which order, for which kind of session. The route behaviour
/// (rows, audit, status codes) is pinned in the route tests; the real-RBAC cases are in
/// test_authz_topology_floor.cpp.

#include "approval_read_admission.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

using namespace yuzu::server;

namespace {

struct Fakes {
    ApprovalReadProbe probe_answer{ApprovalReadProbe::kDenied};
    bool gate_allows{false};
    int probe_calls{0};
    int gate_calls{0};
    int unavailable_calls{0};
    std::string last_type, last_op;

    ApprovalReadPermFn gate() {
        return [this](const httplib::Request&, httplib::Response& res, const std::string& type,
                      const std::string& op) {
            ++gate_calls;
            last_type = type;
            last_op = op;
            if (!gate_allows)
                res.status = 403;
            return gate_allows;
        };
    }
    ApprovalReadProbeFn probe() {
        return [this](const httplib::Request&) {
            ++probe_calls;
            return probe_answer;
        };
    }
    ApprovalReadResponder unavailable() {
        return [this](httplib::Response& res) {
            ++unavailable_calls;
            res.status = 503;
        };
    }
    ApprovalReadAdmission run(const auth::Session* s, httplib::Response& res,
                              bool wire_probe = true) {
        httplib::Request req;
        return admit_approval_read(req, res, s, gate(), wire_probe ? probe() : ApprovalReadProbeFn{},
                                   unavailable());
    }
};

auth::Session session_of(std::string name) {
    auth::Session s;
    s.username = std::move(name);
    s.role = auth::Role::user;
    return s;
}

} // namespace

TEST_CASE("admit_approval_read: a definitively refused caller with a username is the owner and "
          "nothing runs but the probe",
          "[approval][owner_admission]") {
    Fakes f;
    httplib::Response res;
    const auto s = session_of("carol");
    CHECK(f.run(&s, res) == ApprovalReadAdmission::kOwner);
    CHECK(f.probe_calls == 1);
    CHECK(f.gate_calls == 0); // no denial row, no response written
    CHECK(res.status == -1);
}

TEST_CASE("admit_approval_read: an allowed probe still runs the route's own gate and its verdict "
          "is the answer",
          "[approval][owner_admission]") {
    const auto s = session_of("carol");
    SECTION("the gate grants") {
        Fakes f;
        f.probe_answer = ApprovalReadProbe::kAllowed;
        f.gate_allows = true;
        httplib::Response res;
        CHECK(f.run(&s, res) == ApprovalReadAdmission::kGranted);
        CHECK(f.gate_calls == 1);
        CHECK(f.last_type == "Approval");
        CHECK(f.last_op == "Read");
    }
    SECTION("the gate refuses despite the probe: never an owner") {
        Fakes f;
        f.probe_answer = ApprovalReadProbe::kAllowed;
        f.gate_allows = false;
        httplib::Response res;
        CHECK(f.run(&s, res) == ApprovalReadAdmission::kRefused);
        CHECK(res.status == 403);
    }
}

TEST_CASE("admit_approval_read: an RBAC read that could not be completed is a 503, never an owner "
          "admission",
          "[approval][owner_admission]") {
    Fakes f;
    f.probe_answer = ApprovalReadProbe::kUnavailable;
    httplib::Response res;
    const auto s = session_of("carol");
    CHECK(f.run(&s, res) == ApprovalReadAdmission::kRefused);
    CHECK(res.status == 503);
    CHECK(f.unavailable_calls == 1);
    CHECK(f.gate_calls == 0);
}

TEST_CASE("admit_approval_read: a service-scoped or engine session never reaches the owner rule "
          "and the probe is not asked",
          "[approval][owner_admission]") {
    auto scoped = session_of("carol");
    scoped.token_scope_service = "billing";
    auto engine_kind = session_of("engine:rt");
    engine_kind.principal_kind = "engine";
    auto engine_src = session_of("engine:rt");
    engine_src.auth_source = "engine_token";
    for (const auto* s : {&scoped, &engine_kind, &engine_src}) {
        INFO(s->username << " scope=" << s->token_scope_service << " kind=" << s->principal_kind
                         << " source=" << s->auth_source);
        Fakes f; // the probe would say denied: this is the exact case the rule must not admit
        httplib::Response res;
        CHECK(f.run(s, res) == ApprovalReadAdmission::kRefused);
        CHECK(f.probe_calls == 0);
        CHECK(f.gate_calls == 1);
        CHECK(res.status == 403);

        // And when the gate itself grants, the verdict is Granted, still not Owner.
        Fakes g;
        g.gate_allows = true;
        httplib::Response res2;
        CHECK(g.run(s, res2) == ApprovalReadAdmission::kGranted);
        CHECK(g.probe_calls == 0);
    }
}

TEST_CASE("admit_approval_read: an empty username, no session or an unwired probe falls to the "
          "standard gate",
          "[approval][owner_admission]") {
    SECTION("empty username") {
        Fakes f;
        httplib::Response res;
        const auto s = session_of("");
        CHECK(f.run(&s, res) == ApprovalReadAdmission::kRefused);
        CHECK(f.gate_calls == 1);
        CHECK(res.status == 403);
    }
    SECTION("no session") {
        Fakes f;
        httplib::Response res;
        CHECK(f.run(nullptr, res) == ApprovalReadAdmission::kRefused);
        CHECK(f.probe_calls == 0);
        CHECK(f.gate_calls == 1);
    }
    SECTION("unwired probe: owner admission is off") {
        Fakes f;
        httplib::Response res;
        const auto s = session_of("carol");
        CHECK(f.run(&s, res, /*wire_probe=*/false) == ApprovalReadAdmission::kRefused);
        CHECK(f.gate_calls == 1);
        CHECK(res.status == 403);
    }
    SECTION("unwired probe with a granting gate is Granted, not Owner") {
        Fakes f;
        f.gate_allows = true;
        httplib::Response res;
        const auto s = session_of("carol");
        CHECK(f.run(&s, res, /*wire_probe=*/false) == ApprovalReadAdmission::kGranted);
    }
}

TEST_CASE("refuse_owner_request: the gate's own denial answers; if the gate disagrees and admits, "
          "a 403 is written anyway",
          "[approval][owner_admission]") {
    httplib::Request req;
    SECTION("the gate refuses") {
        Fakes f;
        httplib::Response res;
        int forbidden_calls = 0;
        refuse_owner_request(req, res, f.gate(), [&](httplib::Response&) { ++forbidden_calls; });
        CHECK(res.status == 403);
        CHECK(forbidden_calls == 0);
    }
    SECTION("the gate admits: the request is still refused") {
        Fakes f;
        f.gate_allows = true;
        httplib::Response res;
        refuse_owner_request(req, res, f.gate(), [](httplib::Response& r) { r.status = 403; });
        CHECK(res.status == 403);
    }
    SECTION("the gate admits and no writer is supplied: still 403") {
        Fakes f;
        f.gate_allows = true;
        httplib::Response res;
        refuse_owner_request(req, res, f.gate(), ApprovalReadResponder{});
        CHECK(res.status == 403);
    }
}
