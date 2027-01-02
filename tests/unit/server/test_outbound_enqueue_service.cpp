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
#include <optional>
#include <stdexcept>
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
    std::expected<std::optional<KeyHit>, RequestError> key_hit = std::optional<KeyHit>{};
    std::expected<bool, RequestError> room = true;
    std::expected<bool, RequestError> cleared_answer = true;
    std::vector<std::string> cleared_ids;
    mutable int key_lookups = 0;
    mutable int room_checks = 0;
    mutable std::string room_submitter;
    mutable std::int64_t room_body_bytes = -1;
    mutable std::int64_t room_requests = -1;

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
    std::expected<std::optional<KeyHit>, RequestError>
    find_by_key(const Sha256Digest&, std::string_view) const override {
        ++key_lookups;
        return key_hit;
    }
    std::expected<bool, RequestError> has_room(std::string_view submitter, std::int64_t body_bytes,
                                               std::int64_t requests) const override {
        ++room_checks;
        room_submitter = std::string{submitter};
        room_body_bytes = body_bytes;
        room_requests = requests;
        return room;
    }
    std::expected<bool, RequestError> mark_submit_audit_written(std::string_view id) override {
        cleared_ids.emplace_back(id);
        return cleared_answer;
    }
};

struct Rig {
    FakeBackend backend;
    DefinitionCatalogue catalogue = yuzu::test::request_catalogue();
    std::vector<SubmitAuditRow> rows;
    bool audit_ok = true;
    bool fail_outcome_only = false;
    bool throw_outcome_only = false;
    bool throw_attempted = false;
    OutboundEnqueueService service{backend, catalogue, [this](const SubmitAuditRow& row) {
                                       rows.push_back(row);
                                       if (throw_attempted && row.result == "attempted")
                                           throw std::runtime_error("sink down");
                                       if (throw_outcome_only && row.result != "attempted")
                                           throw std::runtime_error("sink down");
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
    // The stored variables are the exact bytes the digest covers. The pack states registry version
    // 6, and the digest binds that number, not the highest one the server reads.
    REQUIRE(rig.catalogue.find_pack("example_api")->registry_version() == 6);
    CHECK(row.payload_digest ==
          *payload_digest("example_api", 1, row.pack_digest, "create_record", 7, 6, row.variables));
    CHECK(row.variables.find("secret-title-value") != std::string::npos);
}

TEST_CASE("submit: the payload digest binds the registry version the pack states",
          "[outbound_enqueue]") {
    // The same pack twice, stating 6 and then 7: the digest binds the number each states.
    for (const std::uint32_t version : {6u, 7u}) {
        INFO(version);
        std::string json = yuzu::test::request_pack_json();
        const std::string six = R"("registry_version": 6)";
        const auto at = json.find(six);
        REQUIRE(at != std::string::npos);
        json.replace(at, six.size(), R"("registry_version": )" + std::to_string(version));
        Rig rig;
        rig.catalogue = yuzu::test::request_catalogue(json);
        REQUIRE(rig.catalogue.find_pack("example_api")->registry_version() == version);
        REQUIRE(rig.service.submit(rig.request()).has_value());
        const auto& row = rig.backend.stored.at(0);
        CHECK(row.payload_digest == *payload_digest("example_api", 1, row.pack_digest,
                                                    "create_record", 7, version, row.variables));
        CHECK(row.payload_digest != *payload_digest("example_api", 1, row.pack_digest,
                                                    "create_record", 7, 13 - version,
                                                    row.variables));
    }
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

TEST_CASE("submit: every audit row of a submit carries the request attribution",
          "[outbound_enqueue]") {
    Rig rig;
    auto request = rig.request();
    request.attribution = {"agent", "203.0.113.9", "curl/8", "sess-digest", "admin"};
    REQUIRE(rig.service.submit(request).has_value());
    REQUIRE(rig.rows.size() == 2);
    for (const auto& row : rig.rows) {
        CHECK(row.attribution.principal_class == "agent");
        CHECK(row.attribution.source_ip == "203.0.113.9");
        CHECK(row.attribution.user_agent == "curl/8");
        CHECK(row.attribution.session_id == "sess-digest");
        CHECK(row.attribution.principal_role == "admin");
    }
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
        {"bad ordering key", [](Rig&, SubmitRequest& r) { r.ordering_key = "no spaces"; },
         Err::BadOrderingKey},
        {"empty ordering key", [](Rig&, SubmitRequest& r) { r.ordering_key = ""; },
         Err::BadOrderingKey},
        {"long ordering key",
         [](Rig&, SubmitRequest& r) { r.ordering_key = std::string(129, 'k'); },
         Err::BadOrderingKey},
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

namespace {

/// A class ProbeReconcile mutation and the read that finds its record. The read is a check
/// request: it is never queued by a submitter.
const char* const kProbePack =
    R"({"pack_format":1,"registry_version":6,"name":"example_api","version":1,"definitions":[)"
    R"({"id":"create_ticket","effect":"mutation","method":"post","path_segments":["records"],)"
    R"("variables":[{"name":"title","type":"string","data_class":"operational","max_len":64}],)"
    R"("body_template":{"ref":{"$wire_key":true},"title":{"$var":"title"}},)"
    R"("guarantee":{"class":"probe_reconcile","body_pointer":"/ref","probe":"find_record",)"
    R"("settle_delay_seconds":30,"on_absent":"hold"}},)"
    R"({"id":"find_record","effect":"read","method":"get","path_segments":["records"],)"
    R"("query":[{"name":"filter","value":{"$key_filter":"ref"}},{"name":"limit","value":"2"}],)"
    R"("matches":{"result_pointer":"/result","key_pointer":"/ref","reference_pointer":"/id"}}]})";

/// A rig over the probe pack whose connection allows both definitions.
void use_probe_pack(Rig& rig) {
    rig.catalogue = yuzu::test::request_catalogue(kProbePack);
    rig.backend.conn->spec.allowed = {{"example_api", "create_ticket"},
                                      {"example_api", "find_record"}};
}

SubmitRequest check_request(const Rig& rig) {
    auto r = rig.request();
    r.definition_id = "find_record";
    r.caller_key.reset();
    r.variables.clear();
    return r;
}

} // namespace

TEST_CASE("submit: a check request is refused right after the definition is found, before the "
          "connection is read",
          "[outbound_enqueue][outbound_probe]") {
    yuzu::MetricsRegistry metrics;
    Rig rig;
    use_probe_pack(rig);
    rig.service.set_metrics(&metrics);
    const auto out = rig.service.submit(check_request(rig));
    REQUIRE_FALSE(out.has_value());
    CHECK(error_of(out) == Err::DefinitionNotAllowed);
    CHECK(rig.backend.connection_reads == 0);
    CHECK(rig.backend.stored.empty());
    CHECK(rig.rows.empty());
    CHECK(metrics.serialize().find("yuzu_server_outbound_submit_refused_total{reason=\"definition_"
                                   "not_allowed\"} 1") != std::string::npos);

    // Whatever the connection would have said, the answer is the same: it is never read.
    for (const auto& arrange : std::vector<std::function<void(FakeBackend&)>>{
             [](FakeBackend& b) { b.conn = std::unexpected(ConnectionError::NotFound); },
             [](FakeBackend& b) { b.conn = std::unexpected(ConnectionError::StoreUnavailable); },
             [](FakeBackend& b) {
                 b.conn->paused = true;
             }}) {
        Rig other;
        use_probe_pack(other);
        arrange(other.backend);
        CHECK(error_of(other.service.submit(check_request(other))) == Err::DefinitionNotAllowed);
        CHECK(other.backend.connection_reads == 0);
    }

    // A caller key, an ordering key and a ttl do not change it.
    auto keyed = check_request(rig);
    keyed.caller_key = "order-42";
    keyed.ordering_key = "lane-1";
    keyed.ttl = std::chrono::seconds{60};
    CHECK(error_of(rig.service.submit(keyed)) == Err::DefinitionNotAllowed);
    CHECK(rig.backend.connection_reads == 0);

    // The syntax checks and the unknown-definition check still come first.
    auto bad = check_request(rig);
    bad.submitter.clear();
    CHECK(error_of(rig.service.submit(bad)) == Err::BadSubmitter);
    bad = check_request(rig);
    bad.ttl = std::chrono::seconds{0};
    CHECK(error_of(rig.service.submit(bad)) == Err::BadTtl);
    bad = check_request(rig);
    bad.definition_id = "nope";
    CHECK(error_of(rig.service.submit(bad)) == Err::UnknownDefinition);
    CHECK(rig.backend.connection_reads == 0);
}

TEST_CASE("dry run: a check request is refused before the connection is read",
          "[outbound_enqueue][outbound_probe]") {
    yuzu::MetricsRegistry metrics;
    Rig rig;
    use_probe_pack(rig);
    rig.service.set_metrics(&metrics);
    CHECK(error_of(rig.service.dry_run(check_request(rig))) == Err::DefinitionNotAllowed);
    CHECK(rig.backend.connection_reads == 0);
    CHECK(rig.backend.key_lookups == 0);
    CHECK(rig.backend.room_checks == 0);
    CHECK(rig.rows.empty());
    // A dry run that is refused is not a refused submit.
    CHECK(metrics.serialize().find("{reason=\"definition_not_allowed\"} 0") != std::string::npos);

    Rig gone;
    use_probe_pack(gone);
    gone.backend.conn = std::unexpected(ConnectionError::NotFound);
    CHECK(error_of(gone.service.dry_run(check_request(gone))) == Err::DefinitionNotAllowed);
    CHECK(gone.backend.connection_reads == 0);
}

namespace {

/// A mutation that only starts a job and the read that asks about it. The read is a job poll: it
/// is never queued by a submitter.
const char* const kJobPack =
    R"({"pack_format":1,"registry_version":8,"name":"example_api","version":1,"definitions":[)"
    R"({"id":"start_job","effect":"mutation","method":"post","path_segments":["jobs"],)"
    R"("variables":[{"name":"title","type":"string","data_class":"operational","max_len":64}],)"
    R"("body_template":{"title":{"$var":"title"}},)"
    R"("rules":[{"status_lo":202,"status_hi":202,"outcome":"job_started"}],)"
    R"("guarantee":{"class":"none"},)"
    R"("job":{"reference":"/id","poll":"read_job","interval_seconds":30,"max_wait_seconds":3600,)"
    R"("succeeded":[{"pointer":"/state","op":"eq","value":"done"}],)"
    R"("failed":[{"pointer":"/state","op":"eq","value":"failed"}],)"
    R"("running":[{"pointer":"/state","op":"eq","value":"running"}]}},)"
    R"({"id":"read_job","effect":"read","method":"get",)"
    R"("path_segments":["jobs",{"$job_ref":true},"state"]},)"
    R"({"id":"read_job_by_query","effect":"read","method":"get","path_segments":["jobs"],)"
    R"("query":[{"name":"id","value":{"$job_ref":true}}]}]})";

/// A rig over the job pack whose connection allows every definition of it.
void use_job_pack(Rig& rig) {
    rig.catalogue = yuzu::test::request_catalogue(kJobPack);
    rig.backend.conn->spec.allowed = {{"example_api", "start_job"},
                                      {"example_api", "read_job"},
                                      {"example_api", "read_job_by_query"}};
}

SubmitRequest poll_request(const Rig& rig, const char* id) {
    auto r = rig.request();
    r.definition_id = id;
    r.caller_key.reset();
    r.variables.clear();
    return r;
}

} // namespace

TEST_CASE("submit: a job poll is refused right after the definition is found, before the "
          "connection is read",
          "[outbound_enqueue][outbound_job]") {
    for (const char* id : {"read_job", "read_job_by_query"}) {
        INFO(id);
        yuzu::MetricsRegistry metrics;
        Rig rig;
        use_job_pack(rig);
        rig.service.set_metrics(&metrics);
        const auto out = rig.service.submit(poll_request(rig, id));
        REQUIRE_FALSE(out.has_value());
        CHECK(error_of(out) == Err::DefinitionNotAllowed);
        CHECK(rig.backend.connection_reads == 0);
        CHECK(rig.backend.stored.empty());
        CHECK(rig.rows.empty());
        CHECK(metrics.serialize().find(
                  "yuzu_server_outbound_submit_refused_total{reason=\"definition_"
                  "not_allowed\"} 1") != std::string::npos);

        // Whatever the connection would have said, the answer is the same: it is never read.
        for (const auto& arrange : std::vector<std::function<void(FakeBackend&)>>{
                 [](FakeBackend& b) { b.conn = std::unexpected(ConnectionError::NotFound); },
                 [](FakeBackend& b) {
                     b.conn = std::unexpected(ConnectionError::StoreUnavailable);
                 },
                 [](FakeBackend& b) {
                     b.conn->paused = true;
                 }}) {
            Rig other;
            use_job_pack(other);
            arrange(other.backend);
            CHECK(error_of(other.service.submit(poll_request(other, id))) ==
                  Err::DefinitionNotAllowed);
            CHECK(other.backend.connection_reads == 0);
        }

        // A caller key, an ordering key and a ttl do not change it.
        auto keyed = poll_request(rig, id);
        keyed.caller_key = "order-42";
        keyed.ordering_key = "lane-1";
        keyed.ttl = std::chrono::seconds{60};
        CHECK(error_of(rig.service.submit(keyed)) == Err::DefinitionNotAllowed);
        CHECK(rig.backend.connection_reads == 0);

        // The syntax checks and the unknown-definition check still come first.
        auto bad = poll_request(rig, id);
        bad.ttl = std::chrono::seconds{0};
        CHECK(error_of(rig.service.submit(bad)) == Err::BadTtl);
        bad = poll_request(rig, id);
        bad.definition_id = "nope";
        CHECK(error_of(rig.service.submit(bad)) == Err::UnknownDefinition);
    }
}

TEST_CASE("dry run: a job poll is refused before the connection is read",
          "[outbound_enqueue][outbound_job]") {
    Rig rig;
    use_job_pack(rig);
    CHECK(error_of(rig.service.dry_run(poll_request(rig, "read_job"))) ==
          Err::DefinitionNotAllowed);
    CHECK(error_of(rig.service.dry_run(poll_request(rig, "read_job_by_query"))) ==
          Err::DefinitionNotAllowed);
    CHECK(rig.backend.connection_reads == 0);
    CHECK(rig.backend.key_lookups == 0);
    CHECK(rig.backend.room_checks == 0);
    CHECK(rig.rows.empty());
}

TEST_CASE("submit: the mutation that starts a job is queued, and its dry render needs no reference",
          "[outbound_enqueue][outbound_job]") {
    Rig rig;
    use_job_pack(rig);
    auto r = poll_request(rig, "start_job");
    r.variables = {{"title", "hello"}};
    const auto dry = rig.service.dry_run(r);
    REQUIRE(dry.has_value());
    CHECK(static_cast<std::size_t>(dry->body_bytes) == std::string{R"({"title":"hello"})"}.size());
    const auto out = rig.service.submit(r);
    REQUIRE(out.has_value());
    REQUIRE(rig.backend.stored.size() == 1);
    CHECK(rig.backend.stored[0].definition_id == "start_job");
    CHECK(rig.catalogue.find_pack("example_api")->registry_version() == 8);
    CHECK(rig.backend.connection_reads >= 1);
}

TEST_CASE("submit: a class ProbeReconcile mutation is queued, and its dry render holds a wire key",
          "[outbound_enqueue][outbound_probe]") {
    Rig rig;
    use_probe_pack(rig);
    auto r = rig.request();
    r.definition_id = "create_ticket";
    r.caller_key.reset();
    r.variables = {{"title", "hello"}};
    // The real key is chosen after the submit; the dry render uses a stand-in of the same length,
    // so the size is the one the sent body will have.
    const std::string body =
        std::string{R"({"ref":")"} + std::string(32, '0') + R"(","title":"hello"})";
    const auto dry = rig.service.dry_run(r);
    REQUIRE(dry.has_value());
    CHECK(static_cast<std::size_t>(dry->body_bytes) == body.size());
    const auto out = rig.service.submit(r);
    REQUIRE(out.has_value());
    REQUIRE(rig.backend.stored.size() == 1);
    CHECK(static_cast<std::size_t>(rig.backend.stored[0].body_bytes) == body.size());
    CHECK(rig.backend.stored[0].definition_id == "create_ticket");
    CHECK(rig.backend.connection_reads >= 1);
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
        R"({"pack_format":1,"registry_version":6,"name":"example_api","version":1,"definitions":[)"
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

namespace {

/// A pack whose one definition writes the request id into its body.
const char* const kTracedPack =
    R"({"pack_format":1,"registry_version":6,"name":"example_api","version":1,"definitions":[)"
    R"({"id":"traced","effect":"mutation","method":"post","repeat_safe":true,)"
    R"("path_segments":["api"],)"
    R"("variables":[{"name":"title","type":"string","data_class":"operational","max_len":64}],)"
    R"("body_template":{"title":{"$var":"title"},"trace":{"$request_id":true}}}]})";

} // namespace

TEST_CASE("submit: a definition that writes the request id is accepted, and the queue counts its "
          "exact size",
          "[outbound_enqueue]") {
    Rig rig;
    rig.catalogue = yuzu::test::request_catalogue(kTracedPack);
    rig.backend.conn->spec.allowed = {{"example_api", "traced"}};
    auto r = rig.request();
    r.definition_id = "traced";
    r.caller_key.reset();
    r.variables = {{"title", "hello"}};
    const auto out = rig.service.submit(r);
    // The request id does not exist before the store chooses it: the dry render uses a stand-in
    // of the same length, so the size is the one the sent body will have.
    REQUIRE(out.has_value());
    REQUIRE(rig.backend.stored.size() == 1);
    const auto& row = rig.backend.stored[0];
    CHECK(
        static_cast<std::size_t>(row.body_bytes) ==
        std::string{R"({"title":"hello","trace":"11111111-2222-3333-4444-555555555555"})"}.size());
    // The stand-in is not in the stored variables and not in an audit row.
    const std::string stand_in = "00000000-0000-0000-0000-000000000000";
    CHECK(row.variables.find(stand_in) == std::string::npos);
    for (const auto& audit : rig.rows) {
        const std::string all = audit.principal + audit.correlation_id + audit.action +
                                audit.result + audit.target_id + audit.detail;
        CHECK(all.find(stand_in) == std::string::npos);
    }
    // A dry run counts the same size and stores nothing.
    const auto dry = rig.service.dry_run(r);
    REQUIRE(dry.has_value());
    CHECK(dry->body_bytes == row.body_bytes);
    CHECK(rig.backend.stored.size() == 1);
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

TEST_CASE("submit and dry run: an answer from a dedup record of a deleted request is the same as "
          "one from a live row",
          "[outbound_enqueue][outbound_retention]") {
    // After retention deletes a keyed request, the store answers its key from the dedup record: the
    // original id and final state, existing true. The service passes it on unchanged, whatever the
    // ended state, and a record under another payload is the same key conflict as a live row.
    const std::string old_id = "99999999-2222-3333-4444-555555555555";
    for (const auto state : {RequestState::Delivered, RequestState::Dead, RequestState::Cancelled,
                             RequestState::Expired, RequestState::Abandoned}) {
        INFO(state_name(state));
        Rig rig;
        rig.backend.result = EnqueueOutcome{old_id, state, true};
        const auto out = rig.service.submit(rig.request());
        REQUIRE(out.has_value());
        CHECK(out->existing);
        CHECK(out->state == state);
        CHECK(out->request_id == old_id);
        REQUIRE(rig.rows.size() == 2);
        CHECK(rig.rows[1].result == "success");
        CHECK(rig.rows[1].target_id == old_id);
        // An existing answer set no repair flag, so none is cleared.
        CHECK(rig.backend.cleared_ids.empty());

        Rig dry;
        const auto first = dry.service.dry_run(dry.request());
        REQUIRE(first.has_value());
        dry.backend.key_hit =
            std::optional<KeyHit>{KeyHit{old_id, state, to_hex(first->payload_digest)}};
        dry.backend.room = std::unexpected(Err::QueueFull);
        const auto again = dry.service.dry_run(dry.request());
        REQUIRE(again.has_value());
        REQUIRE(again->existing.has_value());
        CHECK(again->existing->request_id == old_id);
        CHECK(again->existing->state == state);
    }
    Rig conflict;
    conflict.backend.result = std::unexpected(Err::KeyConflict);
    CHECK(error_of(conflict.service.submit(conflict.request())) == Err::KeyConflict);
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

TEST_CASE("submit: an ordering key is stored, bound into the payload digest and never shown",
          "[outbound_enqueue][outbound_ordering]") {
    Rig rig;
    auto keyed = rig.request();
    keyed.ordering_key = "record:42";
    REQUIRE(rig.service.submit(keyed).has_value());
    REQUIRE(rig.service.submit(rig.request()).has_value());
    const auto& with_key = rig.backend.stored.at(0);
    const auto& without = rig.backend.stored.at(1);
    CHECK(with_key.ordering_key == "record:42");
    CHECK_FALSE(without.ordering_key.has_value());
    CHECK(with_key.payload_digest == *payload_digest("example_api", 1, with_key.pack_digest,
                                                     "create_record", 7, 6, with_key.variables,
                                                     "record:42"));
    // The unkeyed row's digest is the one computed with no ordering key at all.
    CHECK(without.payload_digest == *payload_digest("example_api", 1, without.pack_digest,
                                                    "create_record", 7, 6, without.variables));
    CHECK(with_key.payload_digest != without.payload_digest);
    // The audit rows say only whether there was a key, never its value.
    CHECK(rig.rows.at(1).detail.find("ordered=true") != std::string::npos);
    CHECK(rig.rows.at(3).detail.find("ordered=false") != std::string::npos);
    for (const auto& row : rig.rows) {
        const std::string all = row.principal + row.correlation_id + row.action + row.result +
                                row.target_id + row.detail;
        CHECK(all.find("record:42") == std::string::npos);
    }
    // Another ordering key is another payload.
    auto other = rig.request();
    other.ordering_key = "record:43";
    REQUIRE(rig.service.submit(other).has_value());
    CHECK(rig.backend.stored.at(2).payload_digest != with_key.payload_digest);
}

TEST_CASE("submit: an ordering key is judged before the definition and the connection",
          "[outbound_enqueue][outbound_ordering]") {
    Rig rig;
    auto r = rig.request();
    r.ordering_key = "bad key";
    r.pack = "nope";
    CHECK(error_of(rig.service.submit(r)) == Err::BadOrderingKey);
    CHECK(rig.backend.connection_reads == 0);
    CHECK(rig.rows.empty());
}

TEST_CASE("dry run: the same caller key with another ordering key is a conflict",
          "[outbound_enqueue][outbound_ordering]") {
    Rig rig;
    auto first = rig.request();
    first.ordering_key = "record:42";
    const auto done = rig.service.dry_run(first);
    REQUIRE(done.has_value());
    rig.backend.key_hit =
        std::optional<KeyHit>{KeyHit{"99999999-2222-3333-4444-555555555555", RequestState::Pending,
                                     to_hex(done->payload_digest)}};
    // The same key and the same ordering key is the stored request.
    const auto same = rig.service.dry_run(first);
    REQUIRE(same.has_value());
    CHECK(same->existing.has_value());
    // Another ordering key, or none, is another payload under the same caller key.
    auto changed = rig.request();
    changed.ordering_key = "record:43";
    CHECK(error_of(rig.service.dry_run(changed)) == Err::KeyConflict);
    CHECK(error_of(rig.service.dry_run(rig.request())) == Err::KeyConflict);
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
    CHECK(text.find("yuzu_server_outbound_submit_refused_total{reason=\"bad_ordering_key\"} 0") !=
          std::string::npos);
    CHECK(text.find("pack=") == std::string::npos);
    CHECK(text.find("connection=") == std::string::npos);
    CHECK(text.find("definition=") == std::string::npos);
    // A stored row that cannot be shown is no submit refusal and adds no series.
    CHECK(text.find("unreadable_row") == std::string::npos);
}

// --- PR 1.8: submit surface changes -----------------------------------------------------------

TEST_CASE("submit: a bad submitter is a caller fault even when the stores are down",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    rig.backend.is_open = false;
    auto r = rig.request();
    r.submitter.clear();
    CHECK(error_of(rig.service.submit(r)) == Err::BadSubmitter);
    r.submitter = "ali\nce";
    CHECK(error_of(rig.service.submit(r)) == Err::BadSubmitter);
    r.submitter = std::string("al\0ice", 6);
    CHECK(error_of(rig.service.submit(r)) == Err::BadSubmitter);
    r.submitter = "alice";
    CHECK(error_of(rig.service.submit(r)) == Err::Unavailable);
    CHECK(rig.rows.empty());
}

TEST_CASE("submit: a token id that cannot be stored is refused before anything is written",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    auto r = rig.request();
    r.token_id = std::string(kMaxTokenIdBytes + 1, 't');
    CHECK(error_of(rig.service.submit(r)) == Err::BadSubmitter);
    r.token_id = std::string{};
    CHECK(error_of(rig.service.submit(r)) == Err::BadSubmitter);
    CHECK(rig.backend.stored.empty());
    CHECK(rig.rows.empty());
}

TEST_CASE("submit: the token id is stored and the surface, token and approval reach the rows",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    auto r = rig.request();
    r.surface = SubmitSurface::Mcp;
    r.token_id = "tok 1=x";
    r.approval_id = "appr-9";
    REQUIRE(rig.service.submit(r).has_value());
    REQUIRE(rig.backend.stored.size() == 1);
    CHECK(rig.backend.stored[0].token_id == "tok 1=x");
    REQUIRE(rig.rows.size() == 2);
    for (const auto& row : rig.rows) {
        CHECK(row.detail.find(" surface=mcp") != std::string::npos);
        CHECK(row.detail.find(" token=tok_1_x") != std::string::npos);
        CHECK(row.detail.find(" approval=appr-9") != std::string::npos);
    }
    // A REST submit with no token says its surface and no token or approval.
    Rig plain;
    REQUIRE(plain.service.submit(plain.request()).has_value());
    CHECK(plain.rows.at(0).detail.find(" surface=rest") != std::string::npos);
    CHECK(plain.rows.at(0).detail.find("token=") == std::string::npos);
    CHECK(plain.rows.at(0).detail.find("approval=") == std::string::npos);
    CHECK_FALSE(plain.backend.stored.at(0).token_id.has_value());
}

TEST_CASE("submit: the principal on an audit row is cut to its cap",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    auto r = rig.request();
    r.audit_principal = std::string(kMaxAuditPrincipalBytes + 50, 'p');
    REQUIRE(rig.service.submit(r).has_value());
    for (const auto& row : rig.rows)
        CHECK(row.principal.size() == kMaxAuditPrincipalBytes);
    // A cut never lands inside a multi-byte character.
    Rig utf;
    auto u = utf.request();
    u.audit_principal = std::string(kMaxAuditPrincipalBytes - 1, 'p') + "\xC3\xA9\xC3\xA9";
    REQUIRE(utf.service.submit(u).has_value());
    CHECK(utf.rows.at(0).principal == std::string(kMaxAuditPrincipalBytes - 1, 'p'));
}

TEST_CASE("submit: a sink that throws before the request is stored queues nothing",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    rig.throw_attempted = true;
    const auto out = rig.service.submit(rig.request());
    REQUIRE_FALSE(out.has_value());
    CHECK(error_of(out) == Err::AuditUnavailable);
    CHECK(rig.backend.stored.empty());
}

TEST_CASE("submit: a sink that throws after the commit still answers the queued request",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    rig.throw_outcome_only = true;
    const auto out = rig.service.submit(rig.request());
    REQUIRE(out.has_value());
    CHECK(out->request_id == "11111111-2222-3333-4444-555555555555");
    CHECK_FALSE(out->audit_persisted);
    CHECK(rig.backend.stored.size() == 1);
}

TEST_CASE("submit: a failure row that throws does not hide the store's refusal",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    rig.throw_outcome_only = true;
    rig.backend.result = std::unexpected(Err::OutcomeUnknown);
    CHECK(error_of(rig.service.submit(rig.request())) == Err::OutcomeUnknown);
}

TEST_CASE("submit: the repair flag is cleared only when the success row is stored, and only for a "
          "new request",
          "[outbound_enqueue][outbound_submit]") {
    // A lost success row leaves the flag the insert set: nothing is cleared.
    Rig rig;
    rig.fail_outcome_only = true;
    REQUIRE(rig.service.submit(rig.request()).has_value());
    CHECK(rig.backend.cleared_ids.empty());
    // A stored success row clears the flag of the new request.
    Rig fine;
    REQUIRE(fine.service.submit(fine.request()).has_value());
    REQUIRE(fine.backend.cleared_ids.size() == 1);
    CHECK(fine.backend.cleared_ids[0] == "11111111-2222-3333-4444-555555555555");
    // An existing request had no flag set by this call: a re-post clears nothing.
    Rig again;
    again.backend.result =
        EnqueueOutcome{"99999999-2222-3333-4444-555555555555", RequestState::Pending, true};
    REQUIRE(again.service.submit(again.request()).has_value());
    CHECK(again.backend.cleared_ids.empty());
    // A flag that cannot be cleared does not turn the submit into a refusal or hide the row.
    Rig broken;
    broken.backend.cleared_answer = std::unexpected(Err::DbError);
    const auto out = broken.service.submit(broken.request());
    REQUIRE(out.has_value());
    CHECK(out->audit_persisted);
}

TEST_CASE("submit: a lost commit is outcome_unknown, written as a failure row and counted",
          "[outbound_enqueue][outbound_submit]") {
    yuzu::MetricsRegistry metrics;
    Rig rig;
    rig.service.set_metrics(&metrics);
    rig.backend.result = std::unexpected(Err::OutcomeUnknown);
    const auto out = rig.service.submit(rig.request());
    REQUIRE_FALSE(out.has_value());
    CHECK(error_of(out) == Err::OutcomeUnknown);
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[1].result == "failure");
    CHECK(rig.rows[1].detail.find("reason=outcome_unknown") != std::string::npos);
    const std::string text = metrics.serialize();
    CHECK(text.find("yuzu_server_outbound_submit_refused_total{reason=\"outcome_unknown\"} 1") !=
          std::string::npos);
}

TEST_CASE("retry hints: queue full 30 s, store and audit faults 5 s, the rest none",
          "[outbound_enqueue][outbound_submit]") {
    CHECK(retry_after_seconds(Err::QueueFull) == 30);
    CHECK(retry_after_seconds(Err::QueueFull) == kQueueFullRetrySeconds);
    for (const auto e :
         {Err::Busy, Err::AuditUnavailable, Err::Unavailable, Err::DbError, Err::UnreadableRow})
        CHECK(retry_after_seconds(e) == 5);
    // No hint where waiting does not help, and none for a lost commit: the caller must first
    // find out whether the request exists.
    for (const auto e : {Err::BadSubmitter, Err::BadCallerKey, Err::BadOrderingKey, Err::BadTtl,
                         Err::BadId, Err::UnknownDefinition, Err::UnknownConnection,
                         Err::ConnectionPaused, Err::DefinitionNotAllowed, Err::BadVariables,
                         Err::BodyTooLarge, Err::KeyConflict, Err::NotFound, Err::OutcomeUnknown})
        CHECK(retry_after_seconds(e) == 0);
}

TEST_CASE("dry run: makes every pre-write check, writes nothing and counts nothing",
          "[outbound_enqueue][outbound_submit]") {
    yuzu::MetricsRegistry metrics;
    Rig rig;
    rig.service.set_metrics(&metrics);
    const auto out = rig.service.dry_run(rig.request());
    REQUIRE(out.has_value());
    CHECK_FALSE(out->existing.has_value());
    CHECK(static_cast<std::size_t>(out->body_bytes) ==
          std::string{R"({"title":"secret-title-value"})"}.size());
    CHECK(rig.rows.empty());
    CHECK(rig.backend.stored.empty());
    CHECK(rig.backend.cleared_ids.empty());
    CHECK(rig.backend.key_lookups == 1);
    CHECK(rig.backend.room_checks == 1);
    // The digest is the one a real submit stores.
    REQUIRE(rig.service.submit(rig.request()).has_value());
    CHECK(out->payload_digest == rig.backend.stored.at(0).payload_digest);
    // A dry run that is refused is not a refused submit.
    auto bad = rig.request();
    bad.pack = "nope";
    CHECK(error_of(rig.service.dry_run(bad)) == Err::UnknownDefinition);
    CHECK(metrics.serialize().find("{reason=\"unknown_definition\"} 0") != std::string::npos);
}

TEST_CASE("dry run: a key used for the same payload is existing, for another payload a conflict",
          "[outbound_enqueue][outbound_submit]") {
    Rig rig;
    const auto first = rig.service.dry_run(rig.request());
    REQUIRE(first.has_value());
    rig.backend.key_hit =
        std::optional<KeyHit>{KeyHit{"99999999-2222-3333-4444-555555555555",
                                     RequestState::Delivered, to_hex(first->payload_digest)}};
    // An existing key is answered before the cap, so a full queue does not matter.
    rig.backend.room = std::unexpected(Err::QueueFull);
    const auto same = rig.service.dry_run(rig.request());
    REQUIRE(same.has_value());
    REQUIRE(same->existing.has_value());
    CHECK(same->existing->request_id == "99999999-2222-3333-4444-555555555555");
    CHECK(same->existing->state == RequestState::Delivered);
    rig.backend.key_hit = std::optional<KeyHit>{KeyHit{
        "99999999-2222-3333-4444-555555555555", RequestState::Pending, std::string(64, 'a')}};
    CHECK(error_of(rig.service.dry_run(rig.request())) == Err::KeyConflict);
}

TEST_CASE("dry run: a full queue, an audit store that cannot take a row and a lookup fault refuse",
          "[outbound_enqueue][outbound_submit]") {
    Rig full;
    full.backend.room = std::unexpected(Err::QueueFull);
    CHECK(error_of(full.service.dry_run(full.request())) == Err::QueueFull);

    Rig no_key_check;
    no_key_check.backend.room = std::unexpected(Err::QueueFull);
    auto r = no_key_check.request();
    r.caller_key.reset();
    CHECK(error_of(no_key_check.service.dry_run(r)) == Err::QueueFull);
    CHECK(no_key_check.backend.key_lookups == 0);

    Rig probe;
    probe.service.set_audit_ready_probe([] { return false; });
    CHECK(error_of(probe.service.dry_run(probe.request())) == Err::AuditUnavailable);
    probe.service.set_audit_ready_probe([] { return true; });
    CHECK(probe.service.dry_run(probe.request()).has_value());

    FakeBackend backend;
    const auto catalogue = yuzu::test::request_catalogue();
    OutboundEnqueueService no_sink{backend, catalogue, SubmitAuditSink{}};
    Rig sample;
    CHECK(error_of(no_sink.dry_run(sample.request())) == Err::AuditUnavailable);

    Rig lookup;
    lookup.backend.key_hit = std::unexpected(Err::DbError);
    CHECK(error_of(lookup.service.dry_run(lookup.request())) == Err::DbError);
}

TEST_CASE("dry run: a backend that cannot look a key up refuses (the base defaults fail closed)",
          "[outbound_enqueue][outbound_submit]") {
    class Bare final : public SubmitBackend {
    public:
        bool open() const override { return true; }
        std::expected<Connection, ConnectionError> connection(std::int64_t) const override {
            return yuzu::test::request_connection();
        }
        std::expected<EnqueueOutcome, RequestError> enqueue(const NewRequest&) override {
            return std::unexpected(Err::DbError);
        }
    };
    Bare backend;
    const auto catalogue = yuzu::test::request_catalogue();
    OutboundEnqueueService service{backend, catalogue, [](const SubmitAuditRow&) {
                                       return true;
                                   }};
    Rig sample;
    CHECK(error_of(service.dry_run(sample.request())) == Err::Unavailable);
}

// --- the batch: a place in the rows, room for several, and the call's own rows ------------------

TEST_CASE("submit: a request of a batch shows its place in every row, and a single one shows none",
          "[outbound_enqueue][outbound_batch]") {
    Rig rig;
    auto r = rig.request();
    r.batch_item = "3/40";
    REQUIRE(rig.service.submit(r).has_value());
    REQUIRE(rig.rows.size() == 2);
    for (const auto& row : rig.rows)
        CHECK(row.detail.find(" item=3/40") != std::string::npos);
    Rig single;
    REQUIRE(single.service.submit(single.request()).has_value());
    for (const auto& row : single.rows)
        CHECK(row.detail.find("item=") == std::string::npos);
    // The failure row of a refused store write says it too.
    Rig failed;
    failed.backend.result = std::unexpected(Err::DbError);
    auto f = failed.request();
    f.batch_item = "2/5";
    CHECK(error_of(failed.service.submit(f)) == Err::DbError);
    REQUIRE(failed.rows.size() == 2);
    CHECK(failed.rows[1].result == "failure");
    CHECK(failed.rows[1].detail.find(" item=2/5") != std::string::npos);
}

TEST_CASE("submit: the place of a batch request cannot forge a field of the row",
          "[outbound_enqueue][outbound_batch]") {
    Rig rig;
    auto r = rig.request();
    r.batch_item = "1/2 token=forged";
    REQUIRE(rig.service.submit(r).has_value());
    for (const auto& row : rig.rows) {
        CHECK(row.detail.find("token=forged") == std::string::npos);
        CHECK(row.detail.find(" item=1/2_token_forged") != std::string::npos);
    }
}

TEST_CASE("dry run: asks the backend for room for one request of its own size",
          "[outbound_enqueue][outbound_batch]") {
    Rig rig;
    REQUIRE(rig.service.dry_run(rig.request()).has_value());
    CHECK(rig.backend.room_checks == 1);
    CHECK(rig.backend.room_submitter == "alice");
    CHECK(rig.backend.room_requests == 1);
    CHECK(rig.backend.room_body_bytes ==
          static_cast<std::int64_t>(std::string{R"({"title":"secret-title-value"})"}.size()));
}

TEST_CASE("room_for: passes the submitter, the bytes and the count to the backend, and its answer "
          "back",
          "[outbound_enqueue][outbound_batch]") {
    Rig rig;
    const auto ok = rig.service.room_for("alice", 900, 5);
    REQUIRE(ok.has_value());
    CHECK(*ok);
    CHECK(rig.backend.room_submitter == "alice");
    CHECK(rig.backend.room_body_bytes == 900);
    CHECK(rig.backend.room_requests == 5);
    rig.backend.room = std::unexpected(Err::QueueFull);
    CHECK(error_of(rig.service.room_for("alice", 1, 1)) == Err::QueueFull);
    rig.backend.room = std::unexpected(Err::DbError);
    CHECK(error_of(rig.service.room_for("alice", 1, 1)) == Err::DbError);
    // Nothing is written or counted by a room check.
    CHECK(rig.rows.empty());
    CHECK(rig.backend.stored.empty());
    // A submitter the store could not hold is refused before the backend is asked.
    Rig bad;
    CHECK(error_of(bad.service.room_for("", 1, 1)) == Err::BadSubmitter);
    CHECK(bad.backend.room_checks == 0);
}

TEST_CASE("room_for: a backend that cannot count refuses (the base default fails closed)",
          "[outbound_enqueue][outbound_batch]") {
    class Bare final : public SubmitBackend {
    public:
        bool open() const override { return true; }
        std::expected<Connection, ConnectionError> connection(std::int64_t) const override {
            return yuzu::test::request_connection();
        }
        std::expected<EnqueueOutcome, RequestError> enqueue(const NewRequest&) override {
            return std::unexpected(Err::DbError);
        }
    };
    Bare backend;
    const auto catalogue = yuzu::test::request_catalogue();
    OutboundEnqueueService service{backend, catalogue, [](const SubmitAuditRow&) {
                                       return true;
                                   }};
    CHECK(error_of(service.room_for("alice", 1, 1)) == Err::Unavailable);
}

TEST_CASE("write_batch_row: stores one row through the sink and says whether it was stored",
          "[outbound_enqueue][outbound_batch]") {
    Rig rig;
    SubmitAuditRow row{"alice",
                       "corr-1",
                       "outbound.request.submit_batch",
                       "attempted",
                       "batch",
                       "items=3",
                       {"agent", "203.0.113.9", "curl/8", "sess", "admin"}};
    CHECK(rig.service.write_batch_row(row));
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].action == "outbound.request.submit_batch");
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[0].target_id == "batch");
    CHECK(rig.rows[0].detail == "items=3");
    CHECK(rig.rows[0].attribution.source_ip == "203.0.113.9");
    rig.audit_ok = false;
    CHECK_FALSE(rig.service.write_batch_row(row));
    rig.audit_ok = true;
    rig.throw_attempted = true;
    CHECK_FALSE(rig.service.write_batch_row(row));
    // No sink: not stored.
    FakeBackend backend;
    const auto catalogue = yuzu::test::request_catalogue();
    OutboundEnqueueService no_sink{backend, catalogue, SubmitAuditSink{}};
    CHECK_FALSE(no_sink.write_batch_row(row));
}

TEST_CASE("write_batch_row: the principal and correlation id are made safe and cut as a submit's "
          "are",
          "[outbound_enqueue][outbound_batch]") {
    Rig rig;
    SubmitAuditRow row;
    row.principal = "al ice=x,y\nz" + std::string(kMaxAuditPrincipalBytes + 50, 'p');
    row.correlation_id = "c=1 2";
    row.action = "outbound.request.submit_batch";
    row.result = "attempted";
    row.target_id = "batch";
    REQUIRE(rig.service.write_batch_row(row));
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].principal.size() == kMaxAuditPrincipalBytes);
    for (const char c : rig.rows[0].principal + rig.rows[0].correlation_id) {
        CHECK(c != ' ');
        CHECK(c != '=');
        CHECK(c != ',');
        CHECK(c != '\n');
    }
    // The cut never lands inside a multi-byte character, as in a submit.
    Rig utf;
    SubmitAuditRow u = row;
    u.principal = std::string(kMaxAuditPrincipalBytes - 1, 'p') + "\xC3\xA9\xC3\xA9";
    REQUIRE(utf.service.write_batch_row(u));
    CHECK(utf.rows.at(0).principal == std::string(kMaxAuditPrincipalBytes - 1, 'p'));
}
