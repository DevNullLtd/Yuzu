/**
 * test_outbound_enqueue_service.cpp -- PR 1.5 (outbound REST engine): the enqueue service
 * (outbound_enqueue_service.hpp) over a fake backend and a fake audit sink. No Postgres. The order
 * of the checks, what each refusal stores and writes, and what an audit row may hold.
 */
#include "outbound_enqueue_service.hpp"

#include "outbound_request_support.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <functional>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using Err = RequestError;
using yuzu::test::error_of;

namespace {

class FakeBackend final : public SubmitBackend {
public:
    bool is_open = true;
    std::expected<Connection, ConnectionError> conn = yuzu::test::request_connection();
    std::expected<EnqueueOutcome, RequestError> result =
        EnqueueOutcome{"11111111-2222-3333-4444-555555555555", RequestState::Pending, false};
    std::vector<NewRequest> stored;
    mutable int connection_reads = 0;

    bool open() const override { return is_open; }
    std::expected<Connection, ConnectionError> connection(std::int64_t id) const override {
        ++connection_reads;
        (void)id;
        return conn;
    }
    std::expected<EnqueueOutcome, RequestError> enqueue(const NewRequest& request) override {
        stored.push_back(request);
        return result;
    }
};

struct Rig {
    FakeBackend backend;
    DefinitionCatalogue catalogue = yuzu::test::request_catalogue();
    std::vector<SubmitAuditRow> rows;
    bool audit_ok = true;
    bool fail_outcome_only = false;
    OutboundEnqueueService service{backend, catalogue, [this](const SubmitAuditRow& row) {
                                       rows.push_back(row);
                                       if (fail_outcome_only && row.result != "attempted")
                                           return false;
                                       return audit_ok;
                                   }};

    SubmitRequest request() const {
        SubmitRequest r;
        r.submitter = "alice";
        r.audit_principal = "alice";
        r.correlation_id = "corr-1";
        r.connection_id = 7;
        r.pack = "example_api";
        r.definition_id = "create_record";
        r.variables = {{"title", "secret-title-value"}};
        r.caller_key = "order-42";
        return r;
    }
};

} // namespace

TEST_CASE("submit: a good request is stored once, bound to its pack and payload",
          "[outbound_enqueue]") {
    Rig rig;
    const auto out = rig.service.submit(rig.request());
    REQUIRE(out.has_value());
    CHECK(out->request_id == "11111111-2222-3333-4444-555555555555");
    CHECK(out->state == RequestState::Pending);
    CHECK_FALSE(out->existing);
    CHECK(out->audit_persisted);
    REQUIRE(rig.backend.stored.size() == 1);
    const auto& row = rig.backend.stored[0];
    CHECK(row.connection_id == 7);
    CHECK(row.pack == "example_api");
    CHECK(row.pack_version == 1);
    CHECK(row.pack_digest == rig.catalogue.find_pack("example_api")->digest());
    CHECK(row.definition_id == "create_record");
    CHECK(row.submitter == "alice");
    CHECK(row.caller_key == "order-42");
    CHECK(row.namespace_key == *namespace_key("alice", 7, "create_record"));
    CHECK(row.ttl == kDefaultTtl);
    CHECK(static_cast<std::size_t>(row.body_bytes) ==
          std::string{R"({"title":"secret-title-value"})"}.size());
    // The stored variables are the exact bytes the digest covers.
    CHECK(row.payload_digest == *payload_digest("example_api", 1, row.pack_digest, "create_record",
                                                7, kOutboundRegistryVersion, row.variables));
    CHECK(row.variables.find("secret-title-value") != std::string::npos);
}

TEST_CASE("submit: the audit rows are an attempt and an outcome and hold no request value",
          "[outbound_enqueue]") {
    Rig rig;
    REQUIRE(rig.service.submit(rig.request()).has_value());
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].action == "outbound.request.submit");
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].result == "success");
    CHECK(rig.rows[1].target_id == "11111111-2222-3333-4444-555555555555");
    for (const auto& row : rig.rows) {
        const std::string all = row.principal + row.correlation_id + row.action + row.result +
                                row.target_id + row.detail;
        CHECK(all.find("secret-title-value") == std::string::npos);
        CHECK(all.find("order-42") == std::string::npos);
    }
    CHECK(rig.rows[1].detail.find("existing=false") != std::string::npos);
    CHECK(rig.rows[1].detail.find("state=pending") != std::string::npos);
    CHECK(rig.rows[1].detail.find("pack=example_api") != std::string::npos);
}

TEST_CASE("submit: the principal and correlation id are made safe for an audit row",
          "[outbound_enqueue]") {
    Rig rig;
    auto r = rig.request();
    r.audit_principal = "al ice=x,y\nz";
    r.correlation_id = "c=1 2";
    REQUIRE(rig.service.submit(r).has_value());
    for (const auto& row : rig.rows) {
        for (const char c : row.principal + row.correlation_id) {
            CHECK(c != ' ');
            CHECK(c != '=');
            CHECK(c != ',');
            CHECK(c != '\n');
        }
    }
}

TEST_CASE("submit: every refusal stores nothing and writes no audit row, in order",
          "[outbound_enqueue]") {
    struct Case {
        const char* name;
        std::function<void(Rig&, SubmitRequest&)> arrange;
        Err expect;
    };
    const std::vector<Case> cases = {
        {"service not open", [](Rig& g, SubmitRequest&) { g.backend.is_open = false; },
         Err::Unavailable},
        {"empty submitter", [](Rig&, SubmitRequest& r) { r.submitter.clear(); }, Err::BadSubmitter},
        {"long submitter", [](Rig&, SubmitRequest& r) { r.submitter.assign(257, 'a'); },
         Err::BadSubmitter},
        {"bad caller key", [](Rig&, SubmitRequest& r) { r.caller_key = "no spaces"; },
         Err::BadCallerKey},
        {"zero ttl", [](Rig&, SubmitRequest& r) { r.ttl = std::chrono::seconds{0}; }, Err::BadTtl},
        {"ttl over the maximum",
         [](Rig&, SubmitRequest& r) { r.ttl = kMaxTtl + std::chrono::seconds{1}; }, Err::BadTtl},
        {"unknown pack", [](Rig&, SubmitRequest& r) { r.pack = "nope"; }, Err::UnknownDefinition},
        {"unknown definition", [](Rig&, SubmitRequest& r) { r.definition_id = "nope"; },
         Err::UnknownDefinition},
        {"unknown connection",
         [](Rig& g, SubmitRequest&) {
             g.backend.conn = std::unexpected(ConnectionError::NotFound);
         },
         Err::UnknownConnection},
        {"connection store error is not 'not found'",
         [](Rig& g, SubmitRequest&) { g.backend.conn = std::unexpected(ConnectionError::DbError); },
         Err::Unavailable},
        {"connection store unavailable",
         [](Rig& g, SubmitRequest&) {
             g.backend.conn = std::unexpected(ConnectionError::StoreUnavailable);
         },
         Err::Unavailable},
        {"paused connection", [](Rig& g, SubmitRequest&) { g.backend.conn->paused = true; },
         Err::ConnectionPaused},
        {"definition not allowed",
         [](Rig& g, SubmitRequest&) {
             g.backend.conn->spec.allowed = {{"example_api", "ping"}};
         },
         Err::DefinitionNotAllowed},
        {"same id in another pack is not allowed",
         [](Rig& g, SubmitRequest&) {
             g.backend.conn->spec.allowed = {{"other_api", "create_record"}};
         },
         Err::DefinitionNotAllowed},
        {"missing variable", [](Rig&, SubmitRequest& r) { r.variables.clear(); },
         Err::BadVariables},
        {"undeclared variable", [](Rig&, SubmitRequest& r) { r.variables["extra"] = "x"; },
         Err::BadVariables},
        {"value over its bound",
         [](Rig&, SubmitRequest& r) { r.variables["title"] = std::string(201, 'x'); },
         Err::BadVariables},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        Rig rig;
        auto r = rig.request();
        c.arrange(rig, r);
        const auto out = rig.service.submit(r);
        REQUIRE_FALSE(out.has_value());
        CHECK(error_of(out) == c.expect);
        CHECK(rig.backend.stored.empty());
        CHECK(rig.rows.empty());
    }
}

TEST_CASE("submit: the checks run in a fixed order", "[outbound_enqueue]") {
    // Syntax before the definition, the definition before the connection read.
    Rig rig;
    auto r = rig.request();
    r.submitter.clear();
    r.pack = "nope";
    CHECK(error_of(rig.service.submit(r)) == Err::BadSubmitter);
    r = rig.request();
    r.pack = "nope";
    CHECK(error_of(rig.service.submit(r)) == Err::UnknownDefinition);
    CHECK(rig.backend.connection_reads == 0);
    // The connection before the variables.
    r = rig.request();
    rig.backend.conn->paused = true;
    r.variables.clear();
    CHECK(error_of(rig.service.submit(r)) == Err::ConnectionPaused);
}

TEST_CASE("submit: a request the renderer would refuse is refused now", "[outbound_enqueue]") {
    // 32 string variables of 4096 control bytes each: the values are within their bounds, but
    // each byte is written as a six byte JSON escape, so the rendered body is over its bound.
    std::string vars;
    std::string body;
    for (int i = 0; i < 32; ++i) {
        const std::string name = "v" + std::to_string(i);
        vars += std::string{i ? "," : ""} + R"({"name":")" + name +
                R"(","type":"string","data_class":"operational","max_len":4096})";
        body += std::string{i ? "," : ""} + "\"" + name + R"(":{"$var":")" + name + "\"}";
    }
    const std::string json =
        R"({"pack_format":1,"registry_version":4,"name":"example_api","version":1,"definitions":[)"
        R"({"id":"big","effect":"mutation","method":"post","repeat_safe":true,"path_segments":["api"],)"
        R"("variables":[)" +
        vars + R"(],"body_template":{)" + body + "}}]}";
    Rig rig;
    rig.catalogue = yuzu::test::request_catalogue(json);
    rig.backend.conn->spec.allowed = {{"example_api", "big"}};
    auto r = rig.request();
    r.definition_id = "big";
    r.caller_key.reset();
    r.variables.clear();
    for (int i = 0; i < 32; ++i)
        r.variables["v" + std::to_string(i)] = std::string(4096, '\x01');
    const auto out = rig.service.submit(r);
    REQUIRE_FALSE(out.has_value());
    CHECK(error_of(out) == Err::BodyTooLarge);
    CHECK(rig.backend.stored.empty());
    CHECK(rig.rows.empty());
    // The same definition with small values is accepted.
    for (auto& [name, value] : r.variables)
        value = "x";
    CHECK(rig.service.submit(r).has_value());
}

TEST_CASE("submit: an attempted-audit failure queues nothing", "[outbound_enqueue]") {
    Rig rig;
    rig.audit_ok = false;
    const auto out = rig.service.submit(rig.request());
    REQUIRE_FALSE(out.has_value());
    CHECK(error_of(out) == Err::AuditUnavailable);
    CHECK(rig.backend.stored.empty());
}

TEST_CASE("submit: a service with no audit sink queues nothing", "[outbound_enqueue]") {
    FakeBackend backend;
    const auto catalogue = yuzu::test::request_catalogue();
    OutboundEnqueueService service{backend, catalogue, SubmitAuditSink{}};
    Rig probe;
    const auto out = service.submit(probe.request());
    REQUIRE_FALSE(out.has_value());
    CHECK(error_of(out) == Err::AuditUnavailable);
    CHECK(backend.stored.empty());
}

TEST_CASE("submit: a lost outcome row keeps the success and says so", "[outbound_enqueue]") {
    Rig rig;
    rig.fail_outcome_only = true;
    const auto out = rig.service.submit(rig.request());
    REQUIRE(out.has_value());
    CHECK_FALSE(out->audit_persisted);
    CHECK(rig.backend.stored.size() == 1);
}

TEST_CASE("submit: an existing key is returned as existing", "[outbound_enqueue]") {
    Rig rig;
    rig.backend.result =
        EnqueueOutcome{"99999999-2222-3333-4444-555555555555", RequestState::Delivered, true};
    const auto out = rig.service.submit(rig.request());
    REQUIRE(out.has_value());
    CHECK(out->existing);
    CHECK(out->state == RequestState::Delivered);
    CHECK(out->request_id == "99999999-2222-3333-4444-555555555555");
}

TEST_CASE("submit: a store refusal is passed on and its outcome row says failure",
          "[outbound_enqueue]") {
    for (const auto e : {Err::KeyConflict, Err::QueueFull, Err::Busy, Err::DbError}) {
        INFO(request_error_name(e));
        Rig rig;
        rig.backend.result = std::unexpected(e);
        const auto out = rig.service.submit(rig.request());
        REQUIRE_FALSE(out.has_value());
        CHECK(error_of(out) == e);
        REQUIRE(rig.rows.size() == 2);
        CHECK(rig.rows[0].result == "attempted");
        CHECK(rig.rows[1].result == "failure");
        CHECK(rig.rows[1].detail.find(std::string{request_error_name(e)}) != std::string::npos);
    }
}

TEST_CASE("submit: a request with no caller key is bound to no key", "[outbound_enqueue]") {
    Rig rig;
    auto r = rig.request();
    r.caller_key.reset();
    REQUIRE(rig.service.submit(r).has_value());
    CHECK_FALSE(rig.backend.stored.at(0).caller_key.has_value());
    CHECK(rig.rows.at(1).detail.find("keyed=false") != std::string::npos);
}

TEST_CASE("submit: the same payload under two submitters has two namespaces",
          "[outbound_enqueue]") {
    Rig rig;
    auto a = rig.request();
    auto b = rig.request();
    b.submitter = "bob";
    REQUIRE(rig.service.submit(a).has_value());
    REQUIRE(rig.service.submit(b).has_value());
    CHECK(rig.backend.stored.at(0).namespace_key != rig.backend.stored.at(1).namespace_key);
    CHECK(rig.backend.stored.at(0).payload_digest == rig.backend.stored.at(1).payload_digest);
}

TEST_CASE("submit: a different variable value changes the payload digest", "[outbound_enqueue]") {
    Rig rig;
    auto a = rig.request();
    auto b = rig.request();
    b.variables["title"] = "other";
    REQUIRE(rig.service.submit(a).has_value());
    REQUIRE(rig.service.submit(b).has_value());
    CHECK(rig.backend.stored.at(0).payload_digest != rig.backend.stored.at(1).payload_digest);
}

TEST_CASE("submit: refusals are counted by reason and the set is closed", "[outbound_enqueue]") {
    yuzu::MetricsRegistry metrics;
    Rig rig;
    rig.service.set_metrics(&metrics);
    auto r = rig.request();
    r.pack = "nope";
    REQUIRE_FALSE(rig.service.submit(r).has_value());
    REQUIRE_FALSE(rig.service.submit(r).has_value());
    const std::string text = metrics.serialize();
    CHECK(text.find("yuzu_server_outbound_submit_refused_total{reason=\"unknown_definition\"} 2") !=
          std::string::npos);
    CHECK(text.find("yuzu_server_outbound_submit_refused_total{reason=\"queue_full\"} 0") !=
          std::string::npos);
    CHECK(text.find("pack=") == std::string::npos);
    CHECK(text.find("connection=") == std::string::npos);
    CHECK(text.find("definition=") == std::string::npos);
}
