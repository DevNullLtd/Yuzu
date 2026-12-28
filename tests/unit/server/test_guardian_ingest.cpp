/**
 * test_guardian_ingest.cpp — the shared Guardian side-channel ingest chokepoint
 * (ingest_guardian_response, used by both the direct-agent and gateway paths).
 *
 * Pins the item-7 PR-Sv safety contract: the DEX blast-radius + alert observers fire
 * ONLY on a genuine first insert (`Inserted`) — never on an idempotent redelivery (the
 * durable agent lifecycle journal re-sends on every reconnect) and never on a
 * mismatched-payload collision. A regression that ran the observers on redelivery
 * would manufacture false fleet-wide blast-radius sightings and duplicate routed
 * alerts on every agent reconnect.
 */

#include "guardian_ingest.hpp"
#include "guardian_pair_mode.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include "dex_alert_router.hpp"
#include "dex_blast_radius.hpp"
#include "guaranteed_state_store.hpp"
#include "pg/pg_pool.hpp"
#include "guaranteed_state.pb.h"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <limits>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <iterator>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/sinks/sink.h>
#include <spdlog/spdlog.h>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;
using yuzu::server::detail::create_t_server_logger;
using yuzu::server::detail::guardian_event_store_buckets;
using yuzu::server::detail::GuardianIngestOutcome;
using yuzu::server::detail::ingest_guardian_response;
using yuzu::server::detail::kGuardianEventStoreDurationMetric;
using yuzu::server::detail::set_t_server_construction_fault_for_test;
using yuzu::server::detail::set_t_server_logger;
using yuzu::server::detail::t_server_log_skipped_total_for_test;
using yuzu::server::detail::warm_create_guardian_event_store_metric;

namespace {

// #4666 PR-4: RAII helper capturing the Guardian T_server diagnostic line by injecting a
// SYNCHRONOUS test logger through guardian_ingest.hpp's set_t_server_logger() seam — never an
// async one here, since an async test logger would race this test's own text() read against its
// worker thread. Mirrors yuzu::test::LogCapture's stop()-before-text() contract, but swaps the
// SEAM logger, not spdlog's process-wide default: restoring nullptr on destruction is a MUST,
// not a nice-to-have (#4666 PR-4 spec) — without it the seam is left pointing at a capture whose
// backing ostream is destroyed at scope end, and the NEXT TEST_CASE's T_server line would log
// into freed memory.
struct TServerLoggerCapture {
    TServerLoggerCapture() {
        auto sink = std::make_shared<spdlog::sinks::ostream_sink_mt>(oss_);
        auto logger = std::make_shared<spdlog::logger>("test_t_server_capture", sink);
        logger->set_level(spdlog::level::trace);
        set_t_server_logger(std::move(logger));
    }

    /// Restore the seam to nullptr. Idempotent.
    void stop() {
        if (stopped_)
            return;
        set_t_server_logger(nullptr);
        stopped_ = true;
    }

    /// Captured text so far. Only safe to call after stop() (see class doc) — same convention as
    /// yuzu::test::LogCapture, even though this logger is synchronous and has no drain race of
    /// its own: kept for parity so a reader does not need to hold two different rules in mind.
    [[nodiscard]] std::string text() const { return oss_.str(); }

    ~TServerLoggerCapture() { stop(); }

    TServerLoggerCapture(const TServerLoggerCapture&) = delete;
    TServerLoggerCapture& operator=(const TServerLoggerCapture&) = delete;
    TServerLoggerCapture(TServerLoggerCapture&&) = delete;
    TServerLoggerCapture& operator=(TServerLoggerCapture&&) = delete;

private:
    std::ostringstream oss_;
    bool stopped_{false};
};

// #4666 PR-4 MUST #10: a spdlog sink whose log() call blocks until deliberately released, so a
// TEST_CASE can prove T_server's async hand-off is REAL (the caller returns promptly while this
// sink is still parked) rather than merely that the plumbing compiles. Installed via the actual
// production construction path (create_t_server_logger()), not TServerLoggerCapture's
// synchronous test double.
class ParkingSink final : public spdlog::sinks::sink {
public:
    void log(const spdlog::details::log_msg& msg) override {
        {
            std::unique_lock<std::mutex> lock(gate_mu_);
            gate_cv_.wait(lock, [this] { return released_.load(); });
        }
        std::lock_guard<std::mutex> out_lock(out_mu_);
        out_ << std::string(msg.payload.data(), msg.payload.size());
    }
    void flush() override {}
    void set_pattern(const std::string&) override {}
    void set_formatter(std::unique_ptr<spdlog::formatter>) override {}

    /// Unblocks the log() call currently waiting (and every future one — a one-shot latch, not
    /// a re-armable gate; this test only ever parks once).
    void release() {
        {
            std::lock_guard<std::mutex> lock(gate_mu_);
            released_ = true;
        }
        gate_cv_.notify_all();
    }

    [[nodiscard]] std::string text() const {
        std::lock_guard<std::mutex> lock(out_mu_);
        return out_.str();
    }

private:
    std::mutex gate_mu_;
    std::condition_variable gate_cv_;
    std::atomic<bool> released_{false};
    mutable std::mutex out_mu_;
    std::ostringstream out_;
};

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every test
// below constructs its own GuaranteedStateStore against a clone of this schema
// (ADR-0038 migration).
yuzu::test::PgTestTemplate guardian_pg_tpl{"guardianstate", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};
namespace apb = ::yuzu::agent::v1;
namespace gpb = ::yuzu::guardian::v1;

// A ruleless DEX observation (rule_id == kObservationRuleId) — the only event class
// that feeds the blast-radius / alert observers.
apb::CommandResponse make_observation(const std::string& event_id, const std::string& process) {
    gpb::GuaranteedStateEvent ev;
    ev.set_event_id(event_id);
    ev.set_rule_id(kObservationRuleId);
    ev.set_event_type("process.crashed");
    ev.set_detail_json(std::string(R"({"process":")") + process + R"("})");
    ev.mutable_timestamp()->set_seconds(1718000000);

    apb::CommandResponse resp;
    resp.set_action("event");
    resp.set_payload(ev.SerializeAsString());
    return resp;
}

// An event that the store rejects with EventInsertOutcome::Error - an embedded NUL in a text
// field (the store never store-truncates one; recipe from test_guaranteed_state_store.cpp). Not
// a ruleless observation, so it never touches the DEX observers.
apb::CommandResponse make_error_event(const std::string& event_id) {
    gpb::GuaranteedStateEvent ev;
    ev.set_event_id(event_id);
    ev.set_rule_id("rule-err");
    ev.set_event_type("service.stopped");
    ev.set_detected_value(std::string("a\0b", 3)); // embedded NUL -> Error (round-trips via proto)
    ev.mutable_timestamp()->set_seconds(1718000000);

    apb::CommandResponse resp;
    resp.set_action("event");
    resp.set_payload(ev.SerializeAsString());
    return resp;
}

// An ordinary (non-observation) rule violation, with a caller-supplied wire
// timestamp — used to exercise the #4606 criterion-10 T_server diagnostic
// block, which is gated on rule_id != kObservationRuleId.
apb::CommandResponse make_rule_event(const std::string& event_id, const std::string& rule_id,
                                     std::int64_t ts_seconds = 1718000000,
                                     std::int32_t ts_nanos = 0, bool with_timestamp = true,
                                     std::uint64_t boot_epoch = 0, std::uint64_t emit_seq = 0,
                                     const char* event_type = "service.stopped") {
    gpb::GuaranteedStateEvent ev;
    ev.set_event_id(event_id);
    ev.set_rule_id(rule_id);
    ev.set_boot_epoch(boot_epoch);
    ev.set_emit_seq(emit_seq);
    ev.set_event_type(event_type);
    ev.set_severity("high");
    ev.set_detected_value("stopped");
    ev.set_expected_value("running");
    if (with_timestamp) {
        ev.mutable_timestamp()->set_seconds(ts_seconds);
        ev.mutable_timestamp()->set_nanos(ts_nanos);
    }

    apb::CommandResponse resp;
    resp.set_action("event");
    resp.set_payload(ev.SerializeAsString());
    return resp;
}
} // namespace

TEST_CASE("guardian ingest: DEX observers fire once on insert, never on redelivery/collision",
          "[pg][guardian][ingest][redelivery]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    BlastRadiusConfig cfg;
    cfg.min_devices = 1; // fire on the first sighting so a single event is observable
    BlastRadiusDetector blast(cfg);
    int incidents = 0;
    blast.set_on_incident([&](const BlastRadiusIncident&) { ++incidents; });

    // BOTH observers are wired (the two are gated together; a null router would leave the
    // alert-router half of the gating unproven — qa-S1). The router fires per routed
    // sighting, so on_alert firing is itself the "observe() was called" probe.
    DexAlertRouter router;
    router.set_routes(std::unordered_set<std::string>{"process.crashed"});
    int alerts = 0;
    router.set_on_alert([&](const RoutedSignalAlert&) { ++alerts; });

    const auto resp = make_observation("__observation__-1", "svc.exe");

    // 1) First delivery -> Inserted -> BOTH observers fire exactly once.
    ingest_guardian_response(store, "agent-A", resp, &blast, &router);
    CHECK(store.event_count() == 1);
    CHECK(incidents == 1);
    CHECK(alerts == 1);

    // 2) Exact redelivery (same agent, same payload) -> Redelivered -> NEITHER observer
    //    fires again — no false fleet-wide sighting / duplicate routed alert on reconnect.
    ingest_guardian_response(store, "agent-A", resp, &blast, &router);
    CHECK(store.event_count() == 1);
    CHECK(store.events_redelivered_total() == 1);
    CHECK(incidents == 1);
    CHECK(alerts == 1);

    // 3) Same event_id from a DIFFERENT (connection-bound) agent -> mismatched-field
    //    Conflict -> not written, loud drop metric, and NEITHER observer fires.
    ingest_guardian_response(store, "agent-B", resp, &blast, &router);
    CHECK(store.event_count() == 1);
    CHECK(store.events_dropped_total() == 1);
    CHECK(incidents == 1);
    CHECK(alerts == 1);
}

TEST_CASE("guardian ingest: event-store histogram splits by outcome status, skips non-store paths",
          "[pg][guardian][ingest][metrics]") {
    // Pins yuzu_server_guardian_event_store_duration_seconds (A+): the timer wraps exactly the
    // insert_event_classified call and observes ONE sample per event under its outcome `status`
    // label. Only redelivered/conflict run the redelivery byte-compare, so the split is
    // load-bearing (a label-less aggregate would shift with the insert/redelivery mix). A frame
    // that never reaches the store (non-"event" action, unparseable payload) is NOT timed, and a
    // null registry is inert.
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    yuzu::MetricsRegistry metrics;
    warm_create_guardian_event_store_metric(metrics); // pin the ladder + boot the series at 0
    const std::string kName = kGuardianEventStoreDurationMetric;
    auto count = [&](const char* status) {
        return metrics.histogram(kName, {{"status", status}}).snapshot().count;
    };

    // Warm-create seeds all four status series at 0, with the CUSTOM ladder (created-with-buckets,
    // not the default) so #2298's sub-ms resolution survives a first-observe-before-warm-create.
    CHECK(count("inserted") == 0);
    CHECK(count("redelivered") == 0);
    CHECK(count("conflict") == 0);
    CHECK(count("error") == 0);
    CHECK(metrics.histogram(kName, {{"status", "inserted"}}).snapshot().boundaries ==
          guardian_event_store_buckets());

    const auto resp = make_observation("__observation__-1", "svc.exe");
    ingest_guardian_response(store, "agent-A", resp, nullptr, nullptr, &metrics); // Inserted
    ingest_guardian_response(store, "agent-A", resp, nullptr, nullptr, &metrics); // Redelivered
    ingest_guardian_response(store, "agent-B", resp, nullptr, nullptr, &metrics); // Conflict
    ingest_guardian_response(store, "agent-C", make_error_event("evt-err"), nullptr, nullptr,
                             &metrics); // Error (embedded NUL)

    // Each store outcome timed exactly once, under its own status series.
    CHECK(count("inserted") == 1);
    CHECK(count("redelivered") == 1);
    CHECK(count("conflict") == 1);
    CHECK(count("error") == 1);
    // A real store op takes non-zero wall time (guards a zero-length/default-constructed span).
    CHECK(metrics.histogram(kName, {{"status", "inserted"}}).snapshot().sum > 0.0);

    // A non-"event" action, and a malformed "event" payload, both return before the store call
    // -> NO observation on any status series.
    apb::CommandResponse status_action;
    status_action.set_action("status");
    ingest_guardian_response(store, "agent-A", status_action, nullptr, nullptr, &metrics);
    apb::CommandResponse malformed;
    malformed.set_action("event");
    malformed.set_payload(std::string("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff", 11)); // bad varint
    ingest_guardian_response(store, "agent-A", malformed, nullptr, nullptr, &metrics);
    CHECK(count("inserted") == 1);
    CHECK(count("redelivered") == 1);
    CHECK(count("conflict") == 1);
    CHECK(count("error") == 1);

    // Null registry (the gateway path with no metrics wired) -> inert, no crash, still ingests.
    ingest_guardian_response(store, "agent-D", make_observation("__observation__-2", "svc.exe"),
                             nullptr, nullptr, nullptr);
    CHECK(store.event_count() == 2); // obs-1 (agent-A) + obs-2 (agent-D); conflict/error not stored
    CHECK(count("inserted") == 1);   // unchanged by the null-registry ingest
}

TEST_CASE("guardian ingest: #4606 criterion-10 T_server diagnostic block runs on a non-observation "
          "Inserted event without disrupting ingest, and is skipped for observations",
          "[pg][guardian][ingest][diagnostics]") {
    // #4666 PR-4: T_server now resolves through the dedicated seam logger
    // (guardian_ingest.hpp's set_t_server_logger()), not spdlog's process default, so this
    // test uses TServerLoggerCapture (this file's own RAII helper, above) rather than
    // yuzu::test::LogCapture for every T_server assertion below.
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    // Ordinary rule violation, well-formed wire timestamp: rule_id != kObservationRuleId,
    // so the T_server block's try-block actually runs on this Inserted outcome (computes
    // recv_ns/committed_ns/store_ms and a valid agent_ns from ev.timestamp()).
    TServerLoggerCapture cap1;
    ingest_guardian_response(store, "agent-A", make_rule_event("evt-r1", "rule-1"), nullptr, nullptr);
    cap1.stop();
    CHECK(store.event_count() == 1);
    CHECK(store.events_written_total() == 1);
    CHECK(cap1.text().find("Guardian T_server event_id=evt-r1 agent=agent-A rule=rule-1 ") !=
          std::string::npos);
    CHECK(cap1.text().find("agent_ns=1718000000000000000") != std::string::npos);
    // The two server instants must be real and ordered: a swapped or mis-wired recv/committed
    // pair would still print the prefix above. store_ms is only checked non-negative (a sub-ms
    // insert legitimately reads 0, so a stricter bound would flake).
    auto field = [](const std::string& text, const std::string& key) -> std::int64_t {
        const auto p = text.find(key);
        REQUIRE(p != std::string::npos);
        return std::stoll(text.substr(p + key.size()));
    };
    const std::int64_t recv_ns = field(cap1.text(), "recv_ns=");
    const std::int64_t committed_ns = field(cap1.text(), "committed_ns=");
    CHECK(recv_ns > 0);
    CHECK(committed_ns >= recv_ns); // COMMIT happens strictly after the receive stamp
    CHECK(field(cap1.text(), "store_ms=") >= 0);

    // Same, but with an out-of-range wire nanos field (untrusted agent input) — exercises
    // the bounds check that falls back to the agent_ns=-1 sentinel instead of computing a
    // value; must not crash/throw either.
    TServerLoggerCapture cap2;
    ingest_guardian_response(store, "agent-A", make_rule_event("evt-r2", "rule-1", 1718000000, -1),
                             nullptr, nullptr);
    cap2.stop();
    CHECK(store.event_count() == 2);
    CHECK(cap2.text().find("Guardian T_server event_id=evt-r2") != std::string::npos);
    CHECK(cap2.text().find("agent_ns=-1") != std::string::npos);

    // A ruleless observation takes the OTHER arm of the gate (rule_id == kObservationRuleId
    // -> block skipped entirely) — no T_server line at all, proving the gate actually
    // discriminates rather than always/never firing.
    TServerLoggerCapture cap3;
    ingest_guardian_response(store, "agent-A", make_observation("__observation__-t-server", "svc.exe"),
                             nullptr, nullptr);
    cap3.stop();
    CHECK(store.event_count() == 3);
    CHECK(cap3.text().find("Guardian T_server") == std::string::npos);

    // T_server is Inserted-only: an exact redelivery and a same-id/other-agent Conflict both reach
    // the store and neither may emit the line (a replay or a rejected event is not a fresh commit).
    TServerLoggerCapture cap4;
    ingest_guardian_response(store, "agent-A", make_rule_event("evt-r1", "rule-1"), nullptr, nullptr);
    ingest_guardian_response(store, "agent-B", make_rule_event("evt-r1", "rule-1"), nullptr, nullptr);
    cap4.stop();
    CHECK(store.event_count() == 3); // neither was stored
    // ...and each really reached its own store outcome (rather than both failing earlier).
    CHECK(store.events_redelivered_total() == 1);
    CHECK(store.events_dropped_total() == 1);
    CHECK(cap4.text().find("Guardian T_server") == std::string::npos);

    // An ABSENT wire timestamp reads as seconds()==0; it must report the -1 sentinel, not a
    // fabricated epoch-0 instant (agent_ns=0).
    TServerLoggerCapture cap5;
    ingest_guardian_response(store, "agent-A",
                             make_rule_event("evt-r5", "rule-1", 0, 0, /*with_timestamp=*/false),
                             nullptr, nullptr);
    cap5.stop();
    CHECK(store.event_count() == 4);
    CHECK(cap5.text().find("Guardian T_server event_id=evt-r5") != std::string::npos);
    CHECK(cap5.text().find("agent_ns=-1") != std::string::npos);
    CHECK(cap5.text().find("agent_ns=0") == std::string::npos);
}

TEST_CASE("guardian ingest: #4606 T_server neutralises agent- and operator-supplied ids so a hostile "
          "value cannot forge a token or a line",
          "[pg][guardian][ingest][diagnostics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto count = [](const std::string& hay, const std::string& needle) {
        std::size_t n = 0;
        for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1))
            ++n;
        return n;
    };

    // event_id, rule_id and agent_id are all free text on the wire (a rule id is operator-authored
    // and an event id embeds it): spaces and '=' would forge tokens, the newline would forge a
    // whole second line, and agent_id is only length-checked at registration.
    TServerLoggerCapture cap;
    ingest_guardian_response(
        store, "agent A=1",
        make_rule_event("evt x=1 agent=victim\nGuardian T_server event_id=z", "rule 2 recv_ns=9"),
        nullptr, nullptr);
    cap.stop();
    REQUIRE(store.event_count() == 1);

    const std::string text = cap.text();
    const auto at = text.find("Guardian T_server ");
    REQUIRE(at != std::string::npos);
    const auto eol = text.find('\n', at);
    const std::string line = text.substr(at, eol == std::string::npos ? std::string::npos : eol - at);
    CHECK(line.find("event_id=evt_x_1_agent_victim_Guardian_T_server_event_id_z agent=agent_A_1 "
                    "rule=rule_2_recv_ns_9 recv_ns=") != std::string::npos);
    // Exactly one of each key, and the record is one physical line (nothing followed the id).
    CHECK(count(line, "event_id=") == 1);
    CHECK(count(line, " agent=") == 1);
    CHECK(count(line, " rule=") == 1);
    CHECK(count(line, " recv_ns=") == 1);
    CHECK(count(text, "Guardian T_server ") == 1);

    // The Conflict warning is the line the alert text sends operators to for the event_id, so it
    // must read the SAME token (this event id again, from a different agent, is a mismatched
    // collision) and be just as un-forgeable.
    yuzu::test::LogCapture cap_conflict;
    ingest_guardian_response(
        store, "agent B=2",
        make_rule_event("evt x=1 agent=victim\nGuardian T_server event_id=z", "rule 2 recv_ns=9"),
        nullptr, nullptr);
    cap_conflict.stop();
    CHECK(store.event_count() == 1);
    const std::string ctext = cap_conflict.text();
    const auto cat = ctext.find("event_id collision with MISMATCHED fields");
    REQUIRE(cat != std::string::npos);
    const auto ceol = ctext.find('\n', cat);
    const std::string cline = ctext.substr(cat, ceol == std::string::npos ? std::string::npos : ceol - cat);
    CHECK(cline.find("event_id=evt_x_1_agent_victim_Guardian_T_server_event_id_z agent=agent_B_2 "
                     "rule=rule_2_recv_ns_9") != std::string::npos);
    CHECK(count(cline, " agent=") == 1);
    CHECK(count(ctext, "event_id collision") == 1);

    // An over-long id is shortened by the SAME function the agent's T_wire/T_detect lines use:
    // head, '~', and its LAST 24 bytes. The tail is the `<wall_ms>-<seq>` part, so two events of
    // one very long rule id stay distinct (a plain prefix cut would collapse them onto one token).
    constexpr std::size_t kHead = yuzu::kGuardianLogIdMaxBytes - yuzu::kGuardianLogIdTailBytes - 1;
    const std::string base(300, 'q');
    auto shortened_of = [&](const std::string& id) {
        return std::string(kHead, 'q') + "~" + id.substr(id.size() - yuzu::kGuardianLogIdTailBytes);
    };
    const std::string id1 = base + "-1789930557755-101";
    const std::string id2 = base + "-1789930557755-102";
    TServerLoggerCapture cap_long;
    ingest_guardian_response(store, "agent-A", make_rule_event(id1, "rule-1"), nullptr, nullptr);
    ingest_guardian_response(store, "agent-A", make_rule_event(id2, "rule-1"), nullptr, nullptr);
    cap_long.stop();
    CHECK(shortened_of(id1) != shortened_of(id2));
    CHECK(cap_long.text().find("Guardian T_server event_id=" + shortened_of(id1) + " agent=") !=
          std::string::npos);
    CHECK(cap_long.text().find("Guardian T_server event_id=" + shortened_of(id2) + " agent=") !=
          std::string::npos);
    CHECK(cap_long.text().find(std::string(yuzu::kGuardianLogIdMaxBytes + 1, 'q')) ==
          std::string::npos);

    // Non-ASCII bytes never reach the line (a cut could otherwise leave invalid UTF-8, and U+2028
    // could split the record for a Unicode-aware consumer): each of the five bytes becomes '_'.
    TServerLoggerCapture cap_na;
    ingest_guardian_response(store, "agent-A", make_rule_event("e\xC3\xA9\xE2\x80\xA8x", "rule-1"),
                             nullptr, nullptr);
    cap_na.stop();
    CHECK(cap_na.text().find("Guardian T_server event_id=e_____x agent=agent-A") != std::string::npos);
}

TEST_CASE("guardian ingest: #4606 the server's other id-printing log lines neutralise ids too",
          "[pg][guardian][ingest][diagnostics]") {
    // Every Guardian ingest line that prints an agent- or operator-supplied id goes through the
    // same neutraliser as T_server, so an id reads identically on every line an operator joins
    // across and none can forge a token. Each case uses a hostile agent id (a space, '=' and,
    // in one, a newline), which the registration gate only length-checks.
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    {   // parse failure: the agent id is printed before any event is known
        apb::CommandResponse malformed;
        malformed.set_action("event");
        malformed.set_payload(std::string("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff", 11));
        yuzu::test::LogCapture cap;
        ingest_guardian_response(store, "agent x=1\nfake", malformed, nullptr, nullptr);
        cap.stop();
        CHECK(cap.text().find("failed to parse GuaranteedStateEvent from agent agent_x_1_fake") !=
              std::string::npos);
        CHECK(cap.text().find("agent x=1") == std::string::npos);
    }
    {   // oversized detail_json: the agent id and the event id are printed
        gpb::GuaranteedStateEvent ev;
        ev.set_event_id("evt o=1");
        ev.set_rule_id("rule-1");
        ev.set_event_type("service.stopped");
        ev.set_severity("high");
        ev.set_detail_json(std::string(17 * 1024, 'x'));
        ev.mutable_timestamp()->set_seconds(1718000000);
        apb::CommandResponse resp;
        resp.set_action("event");
        resp.set_payload(ev.SerializeAsString());
        yuzu::test::LogCapture cap;
        ingest_guardian_response(store, "agent x=1", resp, nullptr, nullptr);
        cap.stop();
        CHECK(cap.text().find("from agent agent_x_1 event evt_o_1 (cap 16384)") != std::string::npos);
    }
    {   // store Error (an embedded NUL): the agent id and the rule id are printed
        yuzu::test::LogCapture cap;
        ingest_guardian_response(store, "agent x=1", make_error_event("evt e=1"), nullptr, nullptr);
        cap.stop();
        CHECK(cap.text().find("event ingest error (agent=agent_x_1, rule=rule-err)") !=
              std::string::npos);
        // The store error text is printed after the id fields, with its spaces kept so the
        // message stays readable. This only observes that readable text: the store's own message
        // here holds no control byte, so the case does not drive a hostile store message and does
        // not show the control-byte fold of the wrap (log_key_token).
        CHECK(cap.text().find("): event field contains an embedded NUL byte") != std::string::npos);
    }
    { // an action other than "event" is ignored (debug): the action name and the agent id are
        // printed
        apb::CommandResponse other;
        other.set_action("sta tus=1");
        yuzu::test::LogCapture cap;
        ingest_guardian_response(store, "agent x=1", other, nullptr, nullptr);
        cap.stop();
        CHECK(cap.text().find("ignoring __guard__ action 'sta_tus_1' from agent agent_x_1") !=
              std::string::npos);
        CHECK(cap.text().find("agent x=1") == std::string::npos);
    }
    // Not covered here, by decision: the "observer threw" warns in the observation path. The
    // real BlastRadiusDetector and DexAlertRouter catch exceptions from their own callbacks
    // internally, so ingest's catch-all is not reachable through them, and a throwing stub
    // would not exercise the production observers. The wraps on those two lines are held by
    // review and the lexical log-injection tripwire instead.
    {   // Redelivered (debug): event id, agent id and rule id are printed
        const auto resp = make_rule_event("evt r=1", "rule r=1");
        ingest_guardian_response(store, "agent x=1", resp, nullptr, nullptr);
        yuzu::test::LogCapture cap;
        ingest_guardian_response(store, "agent x=1", resp, nullptr, nullptr);
        cap.stop();
        CHECK(cap.text().find("idempotent event redelivery (no re-observe) event_id=evt_r_1 "
                              "agent=agent_x_1 rule=rule_r_1") != std::string::npos);
    }
}

TEST_CASE("guardian ingest: #4666 PR-4 T_server's dedicated async logger never blocks the caller "
          "on a stalled sink",
          "[pg][guardian][ingest][diagnostics]") {
    // This is the proof the async hand-off actually works, not just that the plumbing compiles
    // (#4666 PR-4 spec MUST #10): a deliberately parked sink is installed through the REAL
    // production construction path (create_t_server_logger() -- the actual async_logger +
    // thread_pool + overrun_oldest, not TServerLoggerCapture's synchronous test double), then
    // ingest_guardian_response's T_server call site is timed while that sink is still parked.
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    // Null-safe branch first (MUST #8's "increments a plain counter" half, otherwise
    // untested by anything in this file): with nothing installed on the seam, the T_server
    // line is silently skipped and counted rather than falling back to any other logger.
    set_t_server_logger(nullptr);
    const auto skipped_before = t_server_log_skipped_total_for_test();
    ingest_guardian_response(store, "agent-A", make_rule_event("evt-noseam", "rule-1"), nullptr,
                             nullptr);
    CHECK(store.event_count() == 1);
    CHECK(t_server_log_skipped_total_for_test() == skipped_before + 1);

    auto parking_sink = std::make_shared<ParkingSink>();
    auto t_server_logger =
        create_t_server_logger(std::vector<spdlog::sink_ptr>{parking_sink}, spdlog::level::info);
    REQUIRE(t_server_logger != nullptr);
    set_t_server_logger(t_server_logger);
    yuzu::test::ScopeExit restore_seam{[] { set_t_server_logger(nullptr); }};

    const auto t0 = std::chrono::steady_clock::now();
    ingest_guardian_response(store, "agent-A", make_rule_event("evt-park", "rule-1"), nullptr,
                             nullptr);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    CHECK(store.event_count() == 2); // evt-noseam (above) + evt-park
    // Generous: the async hand-off only has to ENQUEUE (a bounded, lock-protected push), never
    // wait on the sink itself. A genuinely blocking call here would hang for as long as the sink
    // stays parked (this whole TEST_CASE would time out), not merely run slow — 2 s is far above
    // any real enqueue cost and far below "the sink is still parked".
    CHECK(elapsed < std::chrono::seconds(2));
    CHECK(parking_sink->text().empty()); // nothing delivered yet — still parked

    parking_sink->release();
    REQUIRE(yuzu::test::spin_until([&] {
        return parking_sink->text().find("Guardian T_server event_id=evt-park") !=
               std::string::npos;
    }));
}

TEST_CASE("guardian ingest: #4666 PR-4 T_server's overrun_oldest genuinely evicts and never "
          "blocks producers, past the real 1024-slot queue capacity",
          "[guardian][ingest][diagnostics]") {
    // Closes a gap flagged across governance Gates 3-5 (adversarial-review follow-up, 2026-09-28):
    // the non-blocking test above only ever queues TWO messages total, so it cannot distinguish
    // overrun_oldest (evict-oldest-and-continue) from a regression to a blocking enqueue policy --
    // a future spdlog version bump that silently remapped overrun_oldest onto a blocking policy
    // would leave that test green. This test genuinely fills the 1024-slot queue (well past
    // capacity) against a parked sink and asserts BOTH that production never blocks AND that
    // eviction is real (old messages are dropped, not silently buffered forever).
    //
    // Single producer thread, deliberately: the pool's single worker thread races the producer
    // loop for which message it dequeues first (parked in ParkingSink::log() for the duration),
    // so WHICH early message ends up "in flight" -- and therefore immune to eviction -- is not
    // deterministic: worked out algebraically (cpp-safety Gate 8 finding, 2026-09-28), the
    // in-flight seq can land anywhere in [0, kMessageCount - kTServerLogQueueCapacity] depending
    // on exactly when the OS schedules that one dequeue, so asserting any ONE specific mid-range
    // seq is absent is a genuine (if narrow) flake risk, not merely "overwhelmingly unlikely" --
    // an earlier version of this test asserted exactly that and was corrected here. What IS
    // provably true regardless of the race, and is asserted below instead: the newest message
    // (produced dead last) is NEVER evicted, since eviction only ever targets the current queue
    // head, which can never coincide with the just-pushed tail; and the delivered count stays
    // bounded near capacity rather than growing to the full kMessageCount -- together ruling out
    // "nothing delivered" (a blocking-policy regression), "everything delivered" (a
    // silently-unbounded queue), and "newest silently dropped" (a discard-newest-style policy
    // instead of overrun_oldest).
    auto parking_sink = std::make_shared<ParkingSink>();
    auto t_server_logger =
        create_t_server_logger(std::vector<spdlog::sink_ptr>{parking_sink}, spdlog::level::info);
    REQUIRE(t_server_logger != nullptr);

    constexpr int kMessageCount = 2000; // well past the 1024-slot queue capacity
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < kMessageCount; ++i)
        t_server_logger->info("probe seq={} END", i);
    const auto elapsed = std::chrono::steady_clock::now() - t0;

    // A blocking-policy regression would hang this loop for as long as the sink stays parked
    // (the TEST_CASE would time out under the harness's own deadline), not merely run slowly.
    // Scaled by kSpinScale (test_helpers.hpp) like every other timing bound in this file: this
    // exact unscaled-deadline mistake has recurred twice already in this test suite family under
    // TSan/ASan, which this test's 2000-message producer loop is a materially heavier workload
    // for than the sibling non-blocking test's 2 messages.
    CHECK(elapsed < std::chrono::seconds(5) * yuzu::test::kSpinScale);
    CHECK(parking_sink->text().empty()); // still parked, nothing delivered yet

    parking_sink->release();
    REQUIRE(yuzu::test::spin_until(
        [&] { return parking_sink->text().find("seq=1999 END") != std::string::npos; }));

    const std::string delivered = parking_sink->text();
    CHECK(delivered.find("seq=1999 END") != std::string::npos); // newest: never evicted, no race

    // Bounded near capacity (1024 queued + at most 1 in-flight), not the full 2000 -- proves
    // eviction genuinely happened rather than the queue silently growing unbounded. Loose slack
    // on both sides to stay clear of the single-message scheduling race described above.
    std::size_t delivered_count = 0;
    for (std::size_t pos = delivered.find("END"); pos != std::string::npos;
         pos = delivered.find("END", pos + 1))
        ++delivered_count;
    CHECK(delivered_count >= 1000);
    CHECK(delivered_count <= 1030);
}

TEST_CASE("guardian ingest: #4666 PR-4 T_server's logger level is set explicitly at "
          "construction, not left at spdlog's default",
          "[guardian][ingest][diagnostics]") {
    // Pins MUST #4 of the #4666 PR-4 spec: spdlog::registry::register_logger() does NOT
    // retroactively apply the process's current level to a newly-registered logger (only
    // registry::initialize_logger() does, which create_t_server_logger() never calls) -- so the
    // explicit logger->set_level(level) call inside create_t_server_logger() is load-bearing, not
    // redundant. Without it, --log-level warn would silently fail to suppress T_server, since
    // spdlog::logger defaults to level::info on construction regardless of the process's
    // configured level.
    auto sink = std::make_shared<ParkingSink>();
    auto t_server_logger =
        create_t_server_logger(std::vector<spdlog::sink_ptr>{sink}, spdlog::level::warn);
    REQUIRE(t_server_logger != nullptr);
    CHECK_FALSE(t_server_logger->should_log(spdlog::level::info));
    CHECK(t_server_logger->should_log(spdlog::level::warn));
}

TEST_CASE("guardian ingest: #4666 PR-4 T_server's construction-failure path returns null, "
          "never throws, and never leaks the fault flag into the next call",
          "[guardian][ingest][diagnostics]") {
    // Closes a gap cpp-safety flagged at governance Gate 3: every throw site inside
    // create_t_server_logger() was traced by hand and reasoned to unwind cleanly via ordinary
    // local shared_ptr RAII, but none was actually exercised by a test. Mirrors
    // agents/core/src/log_handoff.hpp's LogHandoff::set_construction_fault_for_test() pattern
    // exactly, including its exchange-and-consume contract.
    auto sink = std::make_shared<ParkingSink>();

    set_t_server_construction_fault_for_test(true);
    auto failed_logger =
        create_t_server_logger(std::vector<spdlog::sink_ptr>{sink}, spdlog::level::info);
    CHECK(failed_logger == nullptr); // MUST #7: best-effort, never throws, never EXIT_FAILURE

    // The flag is consumed by that one call -- an immediately-following call must succeed
    // normally, proving the fault doesn't leak into unrelated, later construction attempts.
    auto healthy_logger =
        create_t_server_logger(std::vector<spdlog::sink_ptr>{sink}, spdlog::level::info);
    CHECK(healthy_logger != nullptr);
}

TEST_CASE("guardian ingest: agent_stamp_ns validates the wire stamp once (#5690 ordering input)",
          "[guardian][ingest][ordering]") {
    using yuzu::server::detail::agent_stamp_ns;
    // A normal stamp is seconds * 1e9 + nanos.
    CHECK(agent_stamp_ns(true, 1718000000, 5).value() == 1718000000'000'000'005LL);
    CHECK(agent_stamp_ns(true, 0, 0).value() == 0); // present epoch 0 is a value, not "absent"
    // An absent stamp is unusable (seconds() reads 0 and must not pass for epoch 0).
    CHECK_FALSE(agent_stamp_ns(false, 1718000000, 0).has_value());
    // nanos must be in [0, 1e9).
    CHECK_FALSE(agent_stamp_ns(true, 1718000000, -1).has_value());
    CHECK_FALSE(agent_stamp_ns(true, 1718000000, 1'000'000'000).has_value());
    CHECK(agent_stamp_ns(true, 1718000000, 999'999'999).has_value());
    // seconds must be in [0, INT64_MAX / 1e9 - 1] = [0, 9'223'372'035].
    CHECK_FALSE(agent_stamp_ns(true, -1, 0).has_value());
    CHECK_FALSE(agent_stamp_ns(true, 9'223'372'036LL, 0).has_value());
    const auto top = agent_stamp_ns(true, 9'223'372'035LL, 999'999'999);
    REQUIRE(top.has_value());
    CHECK(*top == 9'223'372'035'999'999'999LL); // still below INT64_MAX
    CHECK(*top < std::numeric_limits<std::int64_t>::max());
}

TEST_CASE("guardian ingest: an event with an empty rule_id is refused and not stored (#5690)",
          "[pg][guardian][ingest][ordering]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    yuzu::MetricsRegistry metrics;
    yuzu::test::LogCapture cap(spdlog::level::warn);
    ingest_guardian_response(store, "agent-A", make_rule_event("evt-empty-rule", ""), nullptr,
                             nullptr, &metrics);
    cap.stop();
    CHECK(store.event_count() == 0);
    CHECK(store.events_written_total() == 0);
    CHECK(cap.text().find("empty rule_id") != std::string::npos);
    CHECK(metrics
              .counter(yuzu::server::detail::kGuardianEventsRejectedMetric,
                       {{"reason", "empty_rule_id"}})
              .value() == 1);

    // A well-formed rule id still goes in, so the refusal is the empty id, not the path.
    ingest_guardian_response(store, "agent-A", make_rule_event("evt-ok", "rule-1"), nullptr,
                             nullptr);
    CHECK(store.event_count() == 1);
}

TEST_CASE("guardian ingest: the agent stamp and the receipt reach the stored ordering key (#5690)",
          "[pg][guardian][ingest][ordering]") {
    // A dropped assignment of agent_ns/received_ns would leave every production event at key 0 and
    // flagged fleet-wide while every other test stays green, so the wiring is pinned end to end.
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    const auto key_of = [&](const std::string& event_id) {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        const std::string sql =
            "SELECT proj_key || '|' || proj_key_capped FROM guaranteed_state_store."
            "guaranteed_state_events WHERE event_id = '" +
            event_id + "'";
        pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
        return PQntuples(r.get()) == 1 ? std::string(PQgetvalue(r.get(), 0, 0)) : std::string{};
    };
    // A stamp in the past of the server's receipt is the key as sent.
    ingest_guardian_response(store, "agent-A", make_rule_event("k-past", "rule-1", 1718000000, 5),
                             nullptr, nullptr);
    CHECK(key_of("k-past") == "1718000000000000005|false");
    // No stamp at all is the unusable key 0.
    ingest_guardian_response(store, "agent-A",
                             make_rule_event("k-none", "rule-1", 0, 0, /*with_timestamp=*/false),
                             nullptr, nullptr);
    CHECK(key_of("k-none") == "0|false");
    // A stamp far past receipt plus 300 s is capped to it (receipt is the ingest wall clock, so
    // the capped value is checked by its flag and by being well below the sent stamp).
    ingest_guardian_response(store, "agent-A",
                             make_rule_event("k-future", "rule-1", 9'000'000'000LL, 0), nullptr,
                             nullptr);
    const std::string future = key_of("k-future");
    CHECK(future.ends_with("|true"));
    CHECK(std::stoll(future) < 9'000'000'000LL * 1'000'000'000LL);
}

namespace {
constexpr std::uint64_t k2p62 = std::uint64_t{1} << 62;

std::int64_t pair_rejected_count(yuzu::MetricsRegistry& m, const char* reason) {
    return m.counter(yuzu::server::detail::kGuardianPairRejectedMetric, {{"reason", reason}})
        .value();
}
} // namespace

TEST_CASE("guardian ingest: the Repair-shed counter is pre-seeded at 0, unlabelled",
          "[guardian][ingest][pair]") {
    yuzu::MetricsRegistry metrics;
    CHECK(metrics.serialize().find(yuzu::server::detail::kGuardianRepairsShedMetric) ==
          std::string::npos);
    yuzu::server::detail::preseed_guardian_repairs_shed_metric(metrics);
    CHECK(metrics.serialize().find(std::string(yuzu::server::detail::kGuardianRepairsShedMetric) +
                                   " 0\n") != std::string::npos);
    CHECK(std::string(yuzu::server::detail::kGuardianRepairsShedMetric) ==
          "yuzu_server_guardian_repairs_shed_total");
}

TEST_CASE("guardian ingest: pair_from_wire validates the emit-order pair (UP-14 D5)",
          "[guardian][ingest][pair]") {
    using yuzu::server::detail::pair_from_wire_structural;
    using yuzu::server::detail::PairReject;
    // Both set and in [1, 2^62): a pair, in the order (boot_epoch, emit_seq).
    const auto ok = pair_from_wire_structural(7, 11);
    CHECK(ok.paired);
    CHECK(ok.boot_epoch == 7);
    CHECK(ok.emit_seq == 11);
    CHECK(ok.reject == PairReject::None);
    // 2^62 - 1 is the largest accepted value on either side; both extremes at once.
    const auto top = pair_from_wire_structural(k2p62 - 1, k2p62 - 1);
    CHECK(top.paired);
    CHECK(top.boot_epoch == static_cast<std::int64_t>(k2p62 - 1));
    CHECK(top.emit_seq == static_cast<std::int64_t>(k2p62 - 1));
    CHECK(top.reject == PairReject::None);
    CHECK(pair_from_wire_structural(1, 1).paired); // the 1-based floor
    // 0/0 is an unpaired sender, not a rejection.
    const auto none = pair_from_wire_structural(0, 0);
    CHECK_FALSE(none.paired);
    CHECK(none.reject == PairReject::None);
    // Exactly one set, in either direction, is half_set.
    CHECK_FALSE(pair_from_wire_structural(5, 0).paired);
    CHECK(pair_from_wire_structural(5, 0).reject == PairReject::HalfSet);
    CHECK_FALSE(pair_from_wire_structural(0, 5).paired);
    CHECK(pair_from_wire_structural(0, 5).reject == PairReject::HalfSet);
    // half_set is decided before the range check: a lone out-of-range value beside a zero is
    // still half_set.
    CHECK(pair_from_wire_structural(k2p62, 0).reject == PairReject::HalfSet);
    CHECK(pair_from_wire_structural(0, k2p62).reject == PairReject::HalfSet);
    // Either value at or above 2^62 beside a set partner is out_of_range, including values with
    // the sign bit set (a wire uint64 cannot be negative; it would read as one as an int64).
    for (const std::uint64_t big : {k2p62, k2p62 + 1, std::uint64_t{1} << 63,
                                    std::numeric_limits<std::uint64_t>::max()}) {
        CHECK_FALSE(pair_from_wire_structural(big, 3).paired);
        CHECK(pair_from_wire_structural(big, 3).reject == PairReject::OutOfRange);
        CHECK_FALSE(pair_from_wire_structural(3, big).paired);
        CHECK(pair_from_wire_structural(3, big).reject == PairReject::OutOfRange);
    }
}

TEST_CASE("guardian ingest: apply_wire_pair fills the row and returns why a pair was withheld "
          "(UP-14 D5)",
          "[guardian][ingest][pair]") {
    using yuzu::server::GuaranteedStateEventRow;
    using yuzu::server::detail::apply_wire_pair_structural;
    using yuzu::server::detail::PairReject;
    GuaranteedStateEventRow row;
    row.event_id = "evt-pair";
    row.agent_id = "agent-A";
    // The pre-seed contract (server.cpp warms one series per entry): the closed reason set is
    // exactly the three labels this code counts on, and every reject maps to its own entry.
    CHECK(std::vector<std::string>(std::begin(yuzu::server::detail::kGuardianPairRejectReasons),
                                   std::end(yuzu::server::detail::kGuardianPairRejectReasons)) ==
          std::vector<std::string>{"half_set", "out_of_range", "implausible"});
    CHECK(std::string(yuzu::server::detail::pair_reject_reason(PairReject::HalfSet)) ==
          "half_set");
    CHECK(std::string(yuzu::server::detail::pair_reject_reason(PairReject::OutOfRange)) ==
          "out_of_range");

    // Both set: the pair lands on the row, not swapped, and nothing is withheld.
    CHECK_FALSE(apply_wire_pair_structural(row, 7, 11).has_value());
    REQUIRE(row.boot_epoch.has_value());
    REQUIRE(row.emit_seq.has_value());
    CHECK(*row.boot_epoch == 7);
    CHECK(*row.emit_seq == 11);
    // The largest accepted values.
    CHECK_FALSE(apply_wire_pair_structural(row, k2p62 - 1, k2p62 - 1).has_value());
    CHECK(row.boot_epoch == static_cast<std::int64_t>(k2p62 - 1));
    CHECK(row.emit_seq == static_cast<std::int64_t>(k2p62 - 1));
    // Both zero: unset, and not a rejection.
    CHECK_FALSE(apply_wire_pair_structural(row, 0, 0).has_value());
    CHECK_FALSE(row.boot_epoch.has_value());
    CHECK_FALSE(row.emit_seq.has_value());

    // Half set, each direction: unset, and the reason is returned.
    CHECK(apply_wire_pair_structural(row, 5, 0) == std::optional<PairReject>{PairReject::HalfSet});
    CHECK_FALSE(row.boot_epoch.has_value());
    CHECK_FALSE(row.emit_seq.has_value());
    CHECK(apply_wire_pair_structural(row, 0, 5) == std::optional<PairReject>{PairReject::HalfSet});
    CHECK_FALSE(row.boot_epoch.has_value());
    // 2^62 on either side: unset, out_of_range.
    CHECK(apply_wire_pair_structural(row, k2p62, 5) ==
          std::optional<PairReject>{PairReject::OutOfRange});
    CHECK_FALSE(row.boot_epoch.has_value());
    CHECK_FALSE(row.emit_seq.has_value());
    CHECK(apply_wire_pair_structural(row, 5, std::numeric_limits<std::uint64_t>::max()) ==
          std::optional<PairReject>{PairReject::OutOfRange});
    CHECK_FALSE(row.emit_seq.has_value());
    // A pair is cleared by a later rejection on the same row, never left half-applied.
    CHECK_FALSE(apply_wire_pair_structural(row, 3, 4).has_value());
    CHECK(apply_wire_pair_structural(row, 3, 0).has_value());
    CHECK_FALSE(row.boot_epoch.has_value());
    CHECK_FALSE(row.emit_seq.has_value());
}

TEST_CASE("guardian ingest: report_pair_reject warns and counts one reason per call (UP-14 D5)",
          "[guardian][ingest][pair]") {
    using yuzu::server::GuaranteedStateEventRow;
    using yuzu::server::detail::PairReject;
    using yuzu::server::detail::report_pair_reject;
    GuaranteedStateEventRow row;
    row.event_id = "evt-pair";
    row.agent_id = "agent-A";
    yuzu::MetricsRegistry metrics;
    yuzu::test::LogCapture cap(spdlog::level::warn);
    report_pair_reject(PairReject::HalfSet, row, &metrics);
    report_pair_reject(PairReject::HalfSet, row, &metrics);
    report_pair_reject(PairReject::OutOfRange, row, &metrics);
    cap.stop();
    CHECK(pair_rejected_count(metrics, "half_set") == 2);
    CHECK(pair_rejected_count(metrics, "out_of_range") == 1);
    CHECK(cap.text().find("withholding the emit-order pair (half_set)") != std::string::npos);
    CHECK(cap.text().find("withholding the emit-order pair (out_of_range)") != std::string::npos);
    // Without a registry it still warns and never throws.
    CHECK_NOTHROW(report_pair_reject(PairReject::HalfSet, row, nullptr));
}

TEST_CASE("guardian ingest: a rejected pair does not refuse the event (UP-14 D5)",
          "[pg][guardian][ingest][pair]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    yuzu::MetricsRegistry metrics;
    // The refusal counter summed over the pair reasons too, so a pair rejection counted on the
    // wrong family cannot hide behind the one real refusal label.
    const auto rejected = [&] {
        std::int64_t total = 0;
        for (const char* reason : {"empty_rule_id", "half_set", "out_of_range"})
            total += metrics
                         .counter(yuzu::server::detail::kGuardianEventsRejectedMetric,
                                  {{"reason", reason}})
                         .value();
        return total;
    };
    const auto ingest = [&](const std::string& id, std::uint64_t boot, std::uint64_t seq) {
        ingest_guardian_response(
            store, "agent-A",
            make_rule_event(id, "rule-1", 1718000000, 0, true, boot, seq, "drift.detected"),
            nullptr, nullptr, &metrics);
    };
    // The stored pair of an event ("-" is NULL), read back from the event row and the census row.
    const auto scalar = [&](const std::string& sql) {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
        return PQntuples(r.get()) == 1 ? std::string(PQgetvalue(r.get(), 0, 0)) : std::string{};
    };
    const auto event_pair = [&](const std::string& id) {
        return scalar("SELECT coalesce(boot_epoch::text, '-') || '/' || coalesce(emit_seq::text, "
                      "'-') FROM guaranteed_state_store.guaranteed_state_events WHERE event_id = '" +
                      id + "'");
    };
    const auto census_pair = [&](const std::string& agent) {
        return scalar("SELECT coalesce(boot_epoch::text, '-') || '/' || coalesce(emit_seq::text, "
                      "'-') FROM guaranteed_state_store.guardian_agent_rule_status WHERE agent_id "
                      "= '" +
                      agent + "' AND rule_id = 'rule-1'");
    };
    // The census write needs the rule to exist (an undefined rule is refused by its foreign key).
    yuzu::server::GuaranteedStateRuleRow rule;
    rule.rule_id = "rule-1";
    rule.name = "Rule one";
    rule.yaml_source = "apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n";
    rule.version = 1;
    rule.enabled = true;
    rule.enforcement_mode = "enforce";
    rule.severity = "high";
    rule.os_target = "windows";
    rule.created_at = "2026-04-19T12:00:00Z";
    rule.updated_at = "2026-04-19T12:00:00Z";
    rule.created_by = "alice";
    rule.updated_by = "alice";
    REQUIRE(store.create_rule(rule).has_value());

    // A pair the agent sent reaches the event row and the census row as (boot_epoch, emit_seq),
    // in that order and not swapped, and the order row's pair clock follows it.
    ingest("p-ok", 3, 4);
    CHECK(event_pair("p-ok") == "3/4");
    CHECK(census_pair("agent-A") == "3/4");
    const auto order = store.agent_order_for_agent("agent-A");
    REQUIRE(order.has_value());
    REQUIRE(order->has_value());
    CHECK((*order)->epoch == std::optional<std::int64_t>{3});
    CHECK((*order)->emit_seq_hwm == std::optional<std::int64_t>{4});

    ingest("p-none", 0, 0);
    CHECK(pair_rejected_count(metrics, "half_set") == 0);
    CHECK(pair_rejected_count(metrics, "out_of_range") == 0);
    CHECK(event_pair("p-none") == "-/-");
    ingest("p-half", 3, 0);
    ingest("p-big", k2p62, 4);
    CHECK(pair_rejected_count(metrics, "half_set") == 1);
    CHECK(pair_rejected_count(metrics, "out_of_range") == 1);
    // A withheld pair leaves the event row unpaired (NULL/NULL), never a half pair.
    CHECK(event_pair("p-half") == "-/-");
    CHECK(event_pair("p-big") == "-/-");
    // Every event, rejected pair or not, is stored; the refusal counter never moved.
    CHECK(store.event_count() == 4);
    CHECK(rejected() == 0);

    // Counted once per withheld pair, not once per delivery: a redelivery of the same event (a
    // durable agent journal replays on reconnect) neither counts nor warns again.
    yuzu::test::LogCapture cap(spdlog::level::warn);
    ingest("p-half", 3, 0);
    ingest("p-half", 3, 0);
    ingest("p-big", k2p62, 4);
    cap.stop();
    CHECK(store.event_count() == 4);
    CHECK(pair_rejected_count(metrics, "half_set") == 1);
    CHECK(pair_rejected_count(metrics, "out_of_range") == 1);
    CHECK(cap.text().find("withholding the emit-order pair") == std::string::npos);
    // A different event with the same half pair is a new withheld pair and counts.
    ingest("p-half-2", 3, 0);
    CHECK(pair_rejected_count(metrics, "half_set") == 2);

    // UP-9: an implausible pair (emit_seq at the 2^40 ceiling) is dropped at this boundary like the
    // two above. The event is stored unpaired, counted once under `implausible`, judged as an
    // unpaired event (no pending evidence, no hold) and a redelivery does not count again.
    CHECK(pair_rejected_count(metrics, "implausible") == 0);
    const auto pending = [&] {
        return scalar("SELECT count(*) FROM guaranteed_state_store.guaranteed_state_events WHERE "
                      "projection_pending");
    };
    ingest("p-implausible", 7, yuzu::server::detail::kEmitSeqCeiling);
    CHECK(pair_rejected_count(metrics, "implausible") == 1);
    CHECK(event_pair("p-implausible") == "-/-");
    CHECK(pending() == "0");
    ingest("p-implausible", 7, yuzu::server::detail::kEmitSeqCeiling);
    CHECK(pair_rejected_count(metrics, "implausible") == 1);
    CHECK(pending() == "0");

    // The epoch half of the bound, through the ingest boundary, in the receipt's own UNITS: the
    // boundary hands `pair_from_wire` its receipt in whole Unix seconds (not the nanoseconds it
    // captures), so an epoch past receipt + ten years is dropped and one just inside it is kept.
    // An hour of margin each side covers the seconds between this clock read and the ingest's own.
    const auto now_s =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    const auto skew = static_cast<std::uint64_t>(yuzu::server::detail::kEpochSkewSeconds);
    ingest("p-epoch-future", now_s + skew + 3600, 5);
    CHECK(pair_rejected_count(metrics, "implausible") == 2);
    CHECK(event_pair("p-epoch-future") == "-/-");
    CHECK(pending() == "0");
    ingest("p-epoch-future", now_s + skew + 3600, 5); // a redelivery does not count again
    CHECK(pair_rejected_count(metrics, "implausible") == 2);
    // Just inside the bound: an accepted pair, stored as sent.
    ingest("p-epoch-edge", now_s + skew - 3600, 5);
    CHECK(pair_rejected_count(metrics, "implausible") == 2);
    CHECK(event_pair("p-epoch-edge") == std::to_string(now_s + skew - 3600) + "/5");
    CHECK(pending() == "0");
}

// ── UP-14 PR B B2: the absolute plausibility bound (UP-9) and the closed pair mode ────────────

TEST_CASE("guardian ingest: pair_from_wire with a receipt applies the absolute plausibility bound "
          "(UP-9)",
          "[guardian][ingest][pair]") {
    using yuzu::server::detail::kEmitSeqCeiling;
    using yuzu::server::detail::kEpochSkewSeconds;
    using yuzu::server::detail::pair_from_wire;
    using yuzu::server::detail::pair_from_wire_structural;
    using yuzu::server::detail::PairReject;
    constexpr std::int64_t receipt = 1'800'000'000; // Unix seconds
    const auto epoch_at = [&](std::int64_t delta) {
        return static_cast<std::uint64_t>(receipt + kEpochSkewSeconds + delta);
    };

    // emit_seq: 2^40 - 1 is the largest plausible value, 2^40 is not.
    CHECK(pair_from_wire(7, kEmitSeqCeiling - 1, receipt).paired);
    CHECK_FALSE(pair_from_wire(7, kEmitSeqCeiling, receipt).paired);
    CHECK(pair_from_wire(7, kEmitSeqCeiling, receipt).reject == PairReject::Implausible);
    // epoch: receipt + ten years is the largest plausible value, one second more is not.
    CHECK(pair_from_wire(epoch_at(0), 1, receipt).paired);
    CHECK(pair_from_wire(epoch_at(1), 1, receipt).reject == PairReject::Implausible);
    CHECK_FALSE(pair_from_wire(epoch_at(1), 1, receipt).paired);
    // The receipt is what moves the epoch bound.
    CHECK(pair_from_wire(epoch_at(1), 1, receipt + 1).paired);
    // The structural checks keep their precedence: half_set, then out_of_range, then implausible.
    CHECK(pair_from_wire(5, 0, receipt).reject == PairReject::HalfSet);
    CHECK(pair_from_wire(0, kEmitSeqCeiling, receipt).reject == PairReject::HalfSet);
    CHECK(pair_from_wire(std::uint64_t{1} << 62, kEmitSeqCeiling, receipt).reject ==
          PairReject::OutOfRange);
    // 0/0 stays an unpaired sender, not a rejection.
    CHECK(pair_from_wire(0, 0, receipt).reject == PairReject::None);
    // A receipt before 1970 never lowers the bound below the skew itself.
    CHECK(pair_from_wire(static_cast<std::uint64_t>(kEpochSkewSeconds), 1, -5).paired);
    // The structural form is structural only: it does not apply the bound.
    CHECK(pair_from_wire_structural(7, kEmitSeqCeiling).paired);

    // A receipt at the top of the signed range must not overflow the epoch ceiling (a signed
    // overflow is undefined behaviour): the ceiling is far above any epoch, so a pair inside
    // the range is plausible, and only the sequence bound can refuse it.
    constexpr auto kMax = std::numeric_limits<std::int64_t>::max();
    CHECK(pair_from_wire(7, 11, kMax).paired);
    CHECK(pair_from_wire((std::uint64_t{1} << 62) - 1, 11, kMax).paired);
    CHECK(pair_from_wire(7, kEmitSeqCeiling, kMax).reject == PairReject::Implausible);
    CHECK(pair_from_wire(7, 11, kMax - kEpochSkewSeconds).paired);
    CHECK(pair_from_wire(7, 11, std::numeric_limits<std::int64_t>::min()).paired);
}

TEST_CASE("guardian ingest: apply_wire_pair with a receipt withholds an implausible pair and "
          "returns its reason, exactly as for half_set and out_of_range (UP-9)",
          "[guardian][ingest][pair]") {
    using yuzu::server::GuaranteedStateEventRow;
    using yuzu::server::detail::apply_wire_pair;
    using yuzu::server::detail::apply_wire_pair_structural;
    using yuzu::server::detail::kEmitSeqCeiling;
    using yuzu::server::detail::PairReject;
    constexpr std::int64_t receipt = 1'800'000'000;
    GuaranteedStateEventRow row;

    CHECK(apply_wire_pair(row, 7, kEmitSeqCeiling, receipt) ==
          std::optional<PairReject>{PairReject::Implausible});
    CHECK_FALSE(row.boot_epoch.has_value());
    CHECK_FALSE(row.emit_seq.has_value());
    // A later call on the same row sets the pair.
    CHECK_FALSE(apply_wire_pair(row, 7, 11, receipt).has_value());
    CHECK(row.boot_epoch == 7);
    CHECK(row.emit_seq == 11);
    // The other two reasons leave the pair unset the same way (one decision site, no other state).
    CHECK(apply_wire_pair(row, 5, 0, receipt) == std::optional<PairReject>{PairReject::HalfSet});
    CHECK_FALSE(row.boot_epoch.has_value());
    CHECK(apply_wire_pair(row, k2p62, 5, receipt) ==
          std::optional<PairReject>{PairReject::OutOfRange});
    CHECK_FALSE(row.boot_epoch.has_value());
    // The three-argument form is structural only: the implausible pair is taken.
    CHECK_FALSE(apply_wire_pair_structural(row, 7, kEmitSeqCeiling).has_value());
    CHECK(row.emit_seq == static_cast<std::int64_t>(kEmitSeqCeiling));
}

TEST_CASE("guardian ingest: the implausible reason has its own label and is counted by "
          "report_pair_reject (UP-9)",
          "[guardian][ingest][pair]") {
    using yuzu::server::GuaranteedStateEventRow;
    using yuzu::server::detail::PairReject;
    using yuzu::server::detail::report_pair_reject;
    CHECK(std::string(yuzu::server::detail::pair_reject_reason(PairReject::Implausible)) ==
          "implausible");
    GuaranteedStateEventRow row;
    row.event_id = "evt-implausible";
    row.agent_id = "agent-A";
    yuzu::MetricsRegistry metrics;
    yuzu::test::LogCapture cap(spdlog::level::warn);
    report_pair_reject(PairReject::Implausible, row, &metrics);
    cap.stop();
    CHECK(pair_rejected_count(metrics, "implausible") == 1);
    CHECK(cap.text().find("withholding the emit-order pair (implausible)") != std::string::npos);
}

TEST_CASE("guardian pair mode: the SQL's mode set is closed, an unknown or empty label never "
          "parses",
          "[guardian][ingest][pair]") {
    using yuzu::server::PairMode;
    using yuzu::server::parse_pair_mode;
    for (const char* label : {"unpaired", "unpaired_held", "refused_retired", "current",
                              "current_straggler", "current_rebase", "refused_regression"}) {
        INFO(label);
        const auto m = parse_pair_mode(label);
        REQUIRE(m.has_value());
        CHECK(std::string(yuzu::server::pair_mode_label(*m)) == label);
    }
    for (const char* bad : {"", "Current", "CURRENT", "current ", " current", "current_",
                            "refused_duplicate", "implausible_held", "unknown", "0"}) {
        INFO("[" << bad << "]");
        CHECK_FALSE(parse_pair_mode(bad).has_value());
    }
    CHECK(yuzu::server::default_pair_decision(false).mode == PairMode::Unpaired);
    CHECK(yuzu::server::default_pair_decision(true).mode == PairMode::Current);
    CHECK_FALSE(yuzu::server::default_pair_decision(true).retired_epoch.has_value());
}

TEST_CASE("guardian census decision: the label set is the closed ten, NULL is legitimate only "
          "for an unpaired mode, and the metric is pre-seeded at 0",
          "[guardian][ingest][pair]") {
    using yuzu::server::CensusDecision;
    using yuzu::server::PairMode;
    const std::vector<std::string> expected = {
        "applied_pair",       "applied_key",     "transition_to_pair",
        "transition_to_key",  "rebase",          "held_unpaired",
        "refused_regression", "refused_retired", "refused_duplicate",
        "refused_straggler"};
    REQUIRE(yuzu::server::kCensusDecisions.size() == expected.size());
    for (std::size_t i = 0; i < expected.size(); ++i) {
        INFO(expected[i]);
        const CensusDecision d = yuzu::server::kCensusDecisions[i];
        CHECK(std::string(yuzu::server::census_decision_label(d)) == expected[i]);
        const auto parsed = yuzu::server::parse_census_decision(expected[i]);
        REQUIRE(parsed.has_value());
        CHECK(*parsed == d);
    }
    for (const char* bad : {"", "Applied_Pair", "applied_pair ", " applied_pair", "applied",
                            "implausible_held", "current", "refused_", "0"}) {
        INFO("[" << bad << "]");
        CHECK_FALSE(yuzu::server::parse_census_decision(bad).has_value());
    }

    // NULL: only an unpaired mode may lack a label; every other mode fails the write rather than
    // read as no decision.
    std::optional<CensusDecision> out;
    std::string why;
    for (const PairMode m : {PairMode::Unpaired, PairMode::UnpairedHeld}) {
        CHECK(yuzu::server::interpret_census_decision(std::nullopt, m, out, why));
        CHECK_FALSE(out.has_value());
    }
    for (const PairMode m :
         {PairMode::RefusedRetired, PairMode::Current, PairMode::CurrentStraggler,
          PairMode::CurrentRebase, PairMode::RefusedRegression}) {
        why.clear();
        CHECK_FALSE(yuzu::server::interpret_census_decision(std::nullopt, m, out, why));
        CHECK_FALSE(out.has_value());
        CHECK(why.find("NULL") != std::string::npos);
    }
    // A label outside the set fails for every mode, an unpaired one included.
    for (const PairMode m : {PairMode::Unpaired, PairMode::Current}) {
        why.clear();
        CHECK_FALSE(yuzu::server::interpret_census_decision("applied_pairs", m, out, why));
        CHECK_FALSE(out.has_value());
        CHECK(why.find("unknown census decision") != std::string::npos);
    }
    CHECK(yuzu::server::interpret_census_decision("rebase", PairMode::CurrentRebase, out, why));
    CHECK(out == CensusDecision::Rebase);

    // Pre-seeded: every series exists at 0 before any decision, so a rate over it never starts
    // from an absent series.
    yuzu::MetricsRegistry metrics;
    yuzu::server::detail::preseed_census_pair_decision_metric(metrics);
    const std::string text = metrics.serialize();
    for (const std::string& label : expected) {
        INFO(label);
        CHECK(text.find(std::string(yuzu::server::detail::kGuardianCensusPairDecisionsMetric) +
                        "{decision=\"" + label + "\"} 0\n") != std::string::npos);
    }
}


TEST_CASE("guardian ingest: the returned outcome, one case per class of frame",
          "[pg][guardian][ingest][outcome]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    yuzu::MetricsRegistry metrics;
    yuzu::server::detail::preseed_guardian_events_rejected_metric(metrics);
    const auto rejected = [&](const char* reason) {
        return metrics.counter(yuzu::server::detail::kGuardianEventsRejectedMetric,
                               {{"reason", reason}})
            .value();
    };
    const auto ingest = [&](const std::string& agent, const apb::CommandResponse& r) {
        return ingest_guardian_response(store, agent, r, nullptr, nullptr, &metrics);
    };

    // Stored, then the same frame again (Redelivered), then another agent with the same event id
    // and different fields (Conflict).
    const auto obs = make_observation("__observation__-1", "svc.exe");
    CHECK(ingest("agent-A", obs) == GuardianIngestOutcome::Stored);
    CHECK(ingest("agent-A", obs) == GuardianIngestOutcome::Redelivered);
    CHECK(ingest("agent-B", obs) == GuardianIngestOutcome::Conflict);
    CHECK(store.events_dropped_total() == 1); // the collision counts once per call

    // Refused: a permanent store failure (embedded NUL), counted on its own series and NOT on
    // the ingest-error counter; an unparseable payload; an empty rule id.
    CHECK(ingest("agent-A", make_error_event("evt-nul")) == GuardianIngestOutcome::Refused);
    CHECK(rejected("permanent_store_error") == 1.0);
    CHECK(store.events_ingest_errors_total() == 0);
    apb::CommandResponse malformed;
    malformed.set_action("event");
    malformed.set_payload(std::string("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff", 11));
    CHECK(ingest("agent-A", malformed) == GuardianIngestOutcome::Refused);
    CHECK(rejected("unparseable") == 1.0);
    CHECK(ingest("agent-A", make_rule_event("e-empty", "")) == GuardianIngestOutcome::Refused);
    CHECK(rejected("empty_rule_id") == 1.0);

    // Ignored: an action other than "event".
    apb::CommandResponse status_action;
    status_action.set_action("status");
    CHECK(ingest("agent-A", status_action) == GuardianIngestOutcome::Ignored);
    CHECK(rejected("not_event_action") == 1.0);
    CHECK(rejected("permanent_store_error") == 1.0); // unchanged by the others
}

TEST_CASE("guardian ingest: a store fault is StoreFault, counted per attempt, and the retry stores once",
          "[pg][guardian][ingest][outcome][retry]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    yuzu::MetricsRegistry metrics;
    yuzu::server::detail::warm_create_guardian_event_store_metric(metrics);
    const auto resp = make_rule_event("e-fault", "rule-fault");

    std::atomic<int> reached{0};
    store.set_pre_commit_hook_for_test([&](void* conn) {
        reached.fetch_add(1);
        const yuzu::server::pg::PgResult aborted{PQexec(static_cast<PGconn*>(conn), "SELECT 1/0")};
    });
    CHECK(ingest_guardian_response(store, "agent-A", resp, nullptr, nullptr, &metrics) ==
          GuardianIngestOutcome::StoreFault);
    CHECK(ingest_guardian_response(store, "agent-A", resp, nullptr, nullptr, &metrics) ==
          GuardianIngestOutcome::StoreFault);
    REQUIRE(reached.load() == 2); // both attempts took the abort path
    // Per ATTEMPT: two sends of one report, two errors, two samples on the error series.
    CHECK(store.events_ingest_errors_total() == 2);
    CHECK(metrics.histogram(kGuardianEventStoreDurationMetric, {{"status", "error"}})
              .snapshot()
              .count == 2);
    CHECK(store.event_count() == 0);

    // The cause is gone: the same frame stores once, and a further send is a redelivery.
    store.set_pre_commit_hook_for_test(nullptr);
    CHECK(ingest_guardian_response(store, "agent-A", resp, nullptr, nullptr, &metrics) ==
          GuardianIngestOutcome::Stored);
    CHECK(ingest_guardian_response(store, "agent-A", resp, nullptr, nullptr, &metrics) ==
          GuardianIngestOutcome::Redelivered);
    CHECK(store.event_count() == 1);
    CHECK(store.events_written_total() == 1); // written exactly once across all four sends
    CHECK(store.events_redelivered_total() == 1);
}

TEST_CASE("guardian ingest: a pool wait that times out is StoreFault",
          "[pg][guardian][ingest][outcome][pool]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardian_pg_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    // The only connection is held, so the rule-store read waits its own lease (2000 ms, fail-soft)
    // BEFORE the insert's 500 ms wait: about 2.5 s in all.
    auto held = pool.acquire();
    REQUIRE(held);
    REQUIRE(pool.in_use() == 1); // the lease is held: the wait below is the pool's
    const auto t0 = std::chrono::steady_clock::now();
    const auto out = ingest_guardian_response(store, "agent-A",
                                              make_rule_event("e-pool", "rule-pool"));
    const auto waited = std::chrono::steady_clock::now() - t0;
    CHECK(out == GuardianIngestOutcome::StoreFault);
    CHECK(waited >= std::chrono::milliseconds(400));
    CHECK(waited < std::chrono::seconds(10));
    CHECK(store.events_ingest_errors_total() == 1);
}
