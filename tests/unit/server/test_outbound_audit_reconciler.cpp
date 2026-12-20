/**
 * test_outbound_audit_reconciler.cpp -- PR 1.7 (outbound REST engine): the audit_owed reconciler
 * (outbound_audit_reconciler.hpp) over a fake store and a fake audit sink. No Postgres. What it
 * writes and from what, when it clears the flag, what it does on a failure, and what it never does.
 */
#include "outbound_audit_reconciler.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using S = RequestState;

namespace {

constexpr const char* kRefValue = "REF-VALUE-MUST-NOT-APPEAR";
constexpr const char* kVariable = "VARIABLE-MUST-NOT-APPEAR";
constexpr const char* kVendorText = "VENDOR-TEXT-MUST-NOT-APPEAR";

RequestRecord owed(const std::string& id, S state, const std::string& why, std::int32_t attempt = 1,
                   std::optional<std::string> ref = std::nullopt) {
    RequestRecord r;
    r.id = id;
    r.connection_id = 7;
    r.pack = "example_api";
    r.definition_id = "create_record";
    r.state = state;
    r.attempt_no = attempt;
    r.outcome_reason = why;
    r.external_ref = std::move(ref);
    r.audit_owed = true;
    r.caller_key = "CALLER-KEY-MUST-NOT-APPEAR";
    r.submitter = "alice";
    return r;
}

class FakeStore final : public ReconcilerBackend {
public:
    bool is_open = true;
    AuditOwedPage page;
    std::optional<RequestError> list_error;
    std::optional<RequestError> mark_error; ///< the flag clear fails (a stop between the writes)
    std::size_t asked_limit = 0;
    std::chrono::seconds asked_age{0};
    int lists = 0;
    std::vector<std::pair<std::string, std::int32_t>> marked;
    std::vector<std::string>* log = nullptr;

    bool open() const override { return is_open; }
    RequestResult<AuditOwedPage> list_audit_owed(std::size_t limit,
                                                 std::chrono::seconds min_age) override {
        ++lists;
        asked_limit = limit;
        asked_age = min_age;
        if (list_error)
            return std::unexpected(*list_error);
        return page;
    }
    RequestResult<bool> mark_audit_written(std::string_view id, std::int32_t attempt) override {
        if (log)
            log->push_back("mark");
        if (mark_error)
            return std::unexpected(*mark_error);
        marked.emplace_back(std::string{id}, attempt);
        // The flag is cleared: a later list no longer holds the request.
        std::erase_if(page.rows, [&](const RequestRecord& r) { return r.id == id; });
        return true;
    }
};

struct Rig {
    FakeStore store;
    std::vector<SubmitAuditRow> rows;
    std::vector<std::string> log;
    int fail_after = -1; ///< audit writes after this many succeed are refused; -1 never
    bool leader = true;
    bool stop = false;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundAuditReconciler> rec;

    Rig() {
        store.log = &log;
        rec = std::make_unique<OutboundAuditReconciler>(
            ReconcilerDeps{store,
                           [this](const SubmitAuditRow& row) {
                               log.push_back("audit");
                               if (fail_after >= 0 && static_cast<int>(rows.size()) >= fail_after)
                                   return false;
                               rows.push_back(row);
                               return true;
                           },
                           [this] { return stop; }, [this] { return leader; }, &metrics});
        rec->seed_metrics();
    }
    double counter(const char* result) {
        return metrics.counter("yuzu_server_outbound_audit_reconciled_total", {{"result", result}})
            .value();
    }
};

} // namespace

TEST_CASE("reconciler: one outcome row per owed request, from stored columns only, then the flag "
          "is cleared",
          "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Delivered, "delivered", 1, kRefValue),
                           owed("b", S::NeedsResolution, "ambiguous_send", 2),
                           owed("c", S::Dead, "rejected_by_vendor", 3)};
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 3);
    CHECK(counts.skipped == 0);
    CHECK(counts.failed == 0);
    REQUIRE(rig.rows.size() == 3);
    CHECK(rig.rows[0].action == "outbound.request.outcome");
    CHECK(rig.rows[0].target_id == "a");
    CHECK(rig.rows[0].result == "success");
    CHECK(rig.rows[0].detail ==
          "connection=7 pack=example_api definition=create_record attempt=1 state=delivered "
          "reason=delivered has_ref=true reconciled=true");
    CHECK(rig.rows[1].result == "recorded");
    CHECK(rig.rows[1].detail ==
          "connection=7 pack=example_api definition=create_record attempt=2 state=needs_resolution "
          "reason=ambiguous_send has_ref=false reconciled=true");
    CHECK(rig.rows[2].result == "recorded");
    CHECK(rig.store.marked ==
          std::vector<std::pair<std::string, std::int32_t>>{{"a", 1}, {"b", 2}, {"c", 3}});
    CHECK(rig.counter("written") == 3);
}

TEST_CASE("reconciler: the row is written before the flag is cleared", "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Delivered, "delivered")};
    rig.rec->pass();
    CHECK(rig.log == std::vector<std::string>{"audit", "mark"});
}

TEST_CASE("reconciler: a delivery whose reference was unknown is recorded, not a success",
          "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Delivered, "delivered_reference_unknown")};
    rig.rec->pass();
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].result == "recorded");
}

TEST_CASE("reconciler: no reference, variable, caller key or vendor text reaches a row",
          "[outbound_reconciler][security]") {
    Rig rig;
    auto r = owed("a", S::Delivered, "delivered", 1, kRefValue);
    r.variables = kVariable;
    r.outcome = kVendorText;
    rig.store.page.rows = {r};
    rig.rec->pass();
    REQUIRE(rig.rows.size() == 1);
    const auto& row = rig.rows[0];
    for (const auto& field :
         {row.principal, row.correlation_id, row.action, row.result, row.target_id, row.detail}) {
        CHECK(field.find(kRefValue) == std::string::npos);
        CHECK(field.find(kVariable) == std::string::npos);
        CHECK(field.find(kVendorText) == std::string::npos);
        CHECK(field.find("CALLER-KEY") == std::string::npos);
        CHECK(field.find("alice") == std::string::npos);
    }
    CHECK(row.detail.find("has_ref=true") != std::string::npos);
}

TEST_CASE("reconciler: an audit write that fails keeps the flag and stops the pass",
          "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Delivered, "delivered"),
                           owed("b", S::Dead, "rejected_by_vendor"),
                           owed("c", S::Dead, "rejected_by_vendor")};
    rig.fail_after = 1; // the first row is stored, the second is refused
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 1);
    CHECK(counts.failed == 1);
    REQUIRE(rig.store.marked.size() == 1);
    CHECK(rig.store.marked[0].first == "a");
    CHECK(std::ranges::count(rig.log, "audit") == 2); // c was never tried
    CHECK(rig.store.page.rows.size() == 2);           // b and c still owe
    CHECK(rig.counter("failed") == 1);
    // The next pass, with the audit store back, finishes the rest.
    rig.fail_after = -1;
    const auto again = rig.rec->pass();
    CHECK(again.written == 2);
    CHECK(rig.store.page.rows.empty());
}

TEST_CASE("reconciler: a stop between the row and the flag writes the row again, marked",
          "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Dead, "rejected_by_vendor", 4)};
    rig.store.mark_error = RequestError::DbError; // the flag clear did not happen
    const auto first = rig.rec->pass();
    CHECK(first.written == 0);
    CHECK(first.failed == 1);
    CHECK(rig.rows.size() == 1);
    rig.store.mark_error.reset();
    const auto second = rig.rec->pass();
    CHECK(second.written == 1);
    REQUIRE(rig.rows.size() == 2);
    // Both rows carry the same attempt number and the reconciled mark.
    for (const auto& row : rig.rows) {
        CHECK(row.detail.find("attempt=4") != std::string::npos);
        CHECK(row.detail.find("reconciled=true") != std::string::npos);
    }
    CHECK(rig.rows[0].detail == rig.rows[1].detail);
}

TEST_CASE("reconciler: a flag that was cleared meanwhile is not an error",
          "[outbound_reconciler]") {
    // mark_audit_written answers false when the flag is already clear or another attempt's.
    struct Cleared final : ReconcilerBackend {
        AuditOwedPage page;
        bool open() const override { return true; }
        RequestResult<AuditOwedPage> list_audit_owed(std::size_t, std::chrono::seconds) override {
            return page;
        }
        RequestResult<bool> mark_audit_written(std::string_view, std::int32_t) override {
            return false;
        }
    } store;
    store.page.rows = {owed("a", S::Dead, "rejected_by_vendor")};
    std::vector<SubmitAuditRow> rows;
    OutboundAuditReconciler rec{ReconcilerDeps{store,
                                               [&](const SubmitAuditRow& r) {
                                                   rows.push_back(r);
                                                   return true;
                                               },
                                               [] { return false; }, [] { return true; }, nullptr}};
    const auto counts = rec.pass();
    CHECK(counts.written == 1);
    CHECK(counts.failed == 0);
    CHECK(rows.size() == 1);
}

TEST_CASE("reconciler: a request that cannot be built into a row is counted, skipped and kept",
          "[outbound_reconciler]") {
    Rig rig;
    auto no_reason = owed("a", S::Delivered, "delivered");
    no_reason.outcome_reason.reset();
    auto empty_reason = owed("b", S::Dead, "");
    auto pending = owed("c", S::Pending, "x", 1); // pending after an attempt: nothing to record
    auto sending = owed("d", S::Sending, "x");
    rig.store.page.rows = {no_reason, empty_reason, pending, sending,
                           owed("e", S::Dead, "rejected_by_vendor")};
    rig.store.page.unreadable = 2; // two more the checked parser refused
    const auto counts = rig.rec->pass();
    CHECK(counts.skipped == 6);
    CHECK(counts.written == 1);
    // A skipped request is never marked, so its flag stays; and the good one after it is written.
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].target_id == "e");
    CHECK(rig.store.marked.size() == 1);
    CHECK(rig.counter("skipped") == 6);
    CHECK(rig.store.page.rows.size() == 4);
}

TEST_CASE("reconciler: a new pending request is owed its submit success row, then the flag clears",
          "[outbound_reconciler]") {
    Rig rig;
    auto fresh = owed("p", S::Pending, "x", 0);
    fresh.outcome_reason.reset();
    fresh.payload_digest_hex = "0123456789abcdef0123456789abcdef";
    fresh.token_id = "tok-1";
    fresh.caller_key = "CALLER-KEY-MUST-NOT-APPEAR";
    rig.store.page.rows = {fresh};
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 1);
    CHECK(counts.skipped == 0);
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].action == "outbound.request.submit");
    CHECK(rig.rows[0].result == "success");
    CHECK(rig.rows[0].target_id == "p");
    CHECK(rig.rows[0].detail ==
          "connection=7 pack=example_api definition=create_record digest=0123456789abcdef "
          "token=tok-1 state=pending existing=false keyed=true reconciled=true");
    CHECK(rig.rows[0].detail.find("CALLER-KEY-MUST-NOT-APPEAR") == std::string::npos);
    CHECK(rig.store.marked == std::vector<std::pair<std::string, std::int32_t>>{{"p", 0}});
    CHECK(rig.store.page.rows.empty());
}

TEST_CASE("reconciler: a pending request with no token or key writes a row without them, and a "
          "second pass writes nothing more",
          "[outbound_reconciler]") {
    Rig rig;
    auto fresh = owed("p", S::Pending, "x", 0);
    fresh.caller_key.reset();
    rig.store.page.rows = {fresh};
    rig.rec->pass();
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].detail.find("token=") == std::string::npos);
    CHECK(rig.rows[0].detail.find("keyed=false") != std::string::npos);
    const auto again = rig.rec->pass();
    CHECK(again.written == 0);
    CHECK(rig.rows.size() == 1);
}

TEST_CASE("reconciler: a pass asks for at most the batch, of settled requests only",
          "[outbound_reconciler]") {
    Rig rig;
    rig.rec->pass();
    CHECK(rig.store.asked_limit == kReconcileBatch);
    CHECK(rig.store.asked_age == kReconcileMinAge);
}

TEST_CASE("reconciler: a store that cannot answer, is closed, or a process that is not leader "
          "writes nothing",
          "[outbound_reconciler]") {
    {
        Rig rig;
        rig.store.list_error = RequestError::Unavailable;
        const auto counts = rig.rec->pass();
        CHECK(counts.store_error);
        CHECK(counts.written == 0);
        CHECK(rig.rows.empty());
    }
    {
        Rig rig;
        rig.store.is_open = false;
        rig.store.page.rows = {owed("a", S::Dead, "x")};
        rig.rec->pass();
        CHECK(rig.store.lists == 0);
        CHECK(rig.rows.empty());
    }
    {
        Rig rig;
        rig.leader = false;
        rig.store.page.rows = {owed("a", S::Dead, "x")};
        rig.rec->pass();
        CHECK(rig.store.lists == 0);
        CHECK(rig.rows.empty());
    }
}

TEST_CASE("reconciler: a stop request ends a pass between rows", "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Dead, "x"), owed("b", S::Dead, "x")};
    rig.stop = true;
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 0);
    CHECK(rig.rows.empty());
}

TEST_CASE("reconciler: it can only list and clear a flag; it holds no way to send or to change a "
          "request",
          "[outbound_reconciler]") {
    // The seam is two functions. This case pins that the interface has nothing else: a backend
    // that counts every call sees only these two, whatever the page holds.
    struct Counting final : ReconcilerBackend {
        int lists = 0;
        int marks = 0;
        bool open() const override { return true; }
        RequestResult<AuditOwedPage> list_audit_owed(std::size_t, std::chrono::seconds) override {
            ++lists;
            AuditOwedPage p;
            p.rows = {owed("a", S::NeedsResolution, "claim_lost_after_intent"),
                      owed("b", S::RetryWait, "claim_lost_before_intent")};
            return p;
        }
        RequestResult<bool> mark_audit_written(std::string_view, std::int32_t) override {
            ++marks;
            return true;
        }
    } store;
    OutboundAuditReconciler rec{ReconcilerDeps{store, [](const SubmitAuditRow&) { return true; },
                                               [] { return false; }, [] { return true; }, nullptr}};
    const auto counts = rec.pass();
    CHECK(counts.written == 2);
    CHECK(store.lists == 1);
    CHECK(store.marks == 2);
}

TEST_CASE("reconciler: an empty leader callback denies the pass", "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Dead, "x")};
    OutboundAuditReconciler rec{ReconcilerDeps{rig.store,
                                               [&](const SubmitAuditRow& row) {
                                                   rig.rows.push_back(row);
                                                   return true;
                                               },
                                               [] { return false; },
                                               {},
                                               nullptr}};
    const auto counts = rec.pass();
    CHECK(counts.written == 0);
    CHECK(counts.failed == 0);
    CHECK(rig.rows.empty());         // no row written
    CHECK(rig.store.marked.empty()); // no flag cleared
    CHECK(rig.store.lists == 0);     // the list was never read
}

TEST_CASE("reconciler: run() passes until the stop flag is set", "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::Dead, "x")};
    // The first pass writes the row; the sink then sets the stop flag, so run() returns.
    OutboundAuditReconciler rec{ReconcilerDeps{rig.store,
                                               [&](const SubmitAuditRow& row) {
                                                   rig.rows.push_back(row);
                                                   rig.stop = true;
                                                   return true;
                                               },
                                               [&] { return rig.stop; }, [] { return true; },
                                               nullptr}};
    rec.run();
    CHECK(rig.rows.size() == 1);
}

TEST_CASE("reconciler: the counter is described and seeded at zero", "[outbound_reconciler]") {
    Rig rig;
    for (const char* result : {"written", "skipped", "failed"})
        CHECK(rig.counter(result) == 0);
    CHECK(rig.metrics.serialize().find("yuzu_server_outbound_audit_reconciled_total") !=
          std::string::npos);
}
