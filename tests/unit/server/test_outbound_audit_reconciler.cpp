/**
 * test_outbound_audit_reconciler.cpp -- PR 1.7 (outbound REST engine): the audit_owed reconciler
 * (outbound_audit_reconciler.hpp) over a fake store and a fake audit sink. No Postgres. What it
 * writes and from what, when it clears the flag, what it does on a failure, and what it never does.
 */
#include "outbound_audit_reconciler.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <functional>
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

/// A request whose only debt is its submit success row: the sender's flag is clear, whatever
/// state the request has reached.
RequestRecord submit_owed(const std::string& id, S state, std::int32_t attempt = 0,
                          std::optional<std::string> reason = std::nullopt) {
    auto r = owed(id, state, "unused", attempt);
    r.audit_owed = false;
    r.submit_audit_owed = true;
    r.outcome_reason = std::move(reason);
    r.payload_digest_hex = "0123456789abcdef0123456789abcdef";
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
    std::vector<std::string> marked_reasons; ///< the reason each mark named, cleared or not
    /// Runs once, at the start of the first mark: lets a case change the request the way the
    /// sweep of an overdue check does, between the owed row and its mark.
    std::function<void()> before_mark;
    std::vector<std::string> marked_submit;
    std::optional<RequestError> mark_submit_error;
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
    RequestResult<bool> mark_audit_written(std::string_view id, std::int32_t attempt,
                                           std::string_view outcome_reason) override {
        if (log)
            log->push_back("mark");
        if (before_mark) {
            const auto hook = std::move(before_mark);
            before_mark = nullptr;
            hook();
        }
        marked_reasons.emplace_back(outcome_reason);
        if (mark_error)
            return std::unexpected(*mark_error);
        // As the store: the flag clears only while the request holds the reason named.
        for (const auto& r : page.rows)
            if (r.id == id && r.outcome_reason.value_or("") != outcome_reason)
                return false;
        marked.emplace_back(std::string{id}, attempt);
        // The flag is cleared: a later list no longer holds the request.
        for (auto& r : page.rows)
            if (r.id == id)
                r.audit_owed = false;
        std::erase_if(page.rows, [&](const RequestRecord& r) {
            return !r.audit_owed && !r.submit_audit_owed;
        });
        return true;
    }
    RequestResult<bool> mark_submit_audit_written(std::string_view id) override {
        if (log)
            log->push_back("mark_submit");
        if (mark_submit_error)
            return std::unexpected(*mark_submit_error);
        marked_submit.emplace_back(id);
        for (auto& r : page.rows)
            if (r.id == id)
                r.submit_audit_owed = false;
        std::erase_if(page.rows, [&](const RequestRecord& r) {
            return !r.audit_owed && !r.submit_audit_owed;
        });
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

TEST_CASE("reconciler: the row of a check carries probe=true and, when the reason records one, "
          "the finding",
          "[outbound_reconciler][outbound_probe]") {
    Rig rig;
    rig.store.page.rows = {
        owed("a", S::Delivered, "probe_found", 4, kRefValue),
        owed("b", S::Delivered, "probe_found_reference_unknown", 5),
        owed("c", S::NeedsResolution, "probe_found_none", 6),
        owed("d", S::NeedsResolution, "probe_found_many", 7),
        owed("e", S::NeedsResolution, "probe_retry", 8),
        owed("f", S::NeedsResolution, "probe_timed_out", 9),
        owed("g", S::NeedsResolution, "probe_lost", 10),
        owed("h", S::NeedsResolution, "probe_submitter_not_permitted", 11),
        owed("i", S::NeedsResolution, "ambiguous_send", 12),
    };
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 9);
    REQUIRE(rig.rows.size() == 9);
    const auto prefix = [](int attempt, const char* state, const char* why, const char* ref) {
        return "connection=7 pack=example_api definition=create_record attempt=" +
               std::to_string(attempt) + " state=" + state + " reason=" + why + " has_ref=" + ref;
    };
    CHECK(rig.rows[0].result == "success");
    CHECK(rig.rows[0].detail == prefix(4, "delivered", "probe_found", "true") +
                                    " probe=true finding=one reconciled=true");
    // A delivery whose reference was not read is recorded, not a success.
    CHECK(rig.rows[1].result == "recorded");
    CHECK(rig.rows[1].detail == prefix(5, "delivered", "probe_found_reference_unknown", "false") +
                                    " probe=true finding=one reconciled=true");
    CHECK(rig.rows[2].result == "recorded");
    CHECK(rig.rows[2].detail == prefix(6, "needs_resolution", "probe_found_none", "false") +
                                    " probe=true finding=none reconciled=true");
    CHECK(rig.rows[3].detail == prefix(7, "needs_resolution", "probe_found_many", "false") +
                                    " probe=true finding=many reconciled=true");
    // A check that decided nothing, ended at its limit, was lost or was refused is a check but has
    // no finding.
    CHECK(rig.rows[4].detail ==
          prefix(8, "needs_resolution", "probe_retry", "false") + " probe=true reconciled=true");
    CHECK(rig.rows[5].detail == prefix(9, "needs_resolution", "probe_timed_out", "false") +
                                    " probe=true reconciled=true");
    CHECK(rig.rows[6].detail ==
          prefix(10, "needs_resolution", "probe_lost", "false") + " probe=true reconciled=true");
    CHECK(rig.rows[7].detail ==
          prefix(11, "needs_resolution", "probe_submitter_not_permitted", "false") +
              " probe=true reconciled=true");
    // A send's row carries neither.
    CHECK(rig.rows[8].detail ==
          prefix(12, "needs_resolution", "ambiguous_send", "false") + " reconciled=true");
    // The reference value never reaches a row.
    for (const auto& row : rig.rows)
        CHECK(row.detail.find(kRefValue) == std::string::npos);
}

TEST_CASE("probe audit helpers: the finding and the suffix come from the reason alone",
          "[outbound_reconciler][outbound_probe]") {
    CHECK(probe_reason_finding(reason::kProbeFound) == "one");
    CHECK(probe_reason_finding(reason::kProbeFoundReferenceUnknown) == "one");
    CHECK(probe_reason_finding(reason::kProbeFoundNone) == "none");
    CHECK(probe_reason_finding(reason::kProbeFoundMany) == "many");
    for (const auto why : {reason::kProbeRetry, reason::kProbeTimedOut, reason::kProbeLost,
                           reason::kAmbiguousSend, reason::kDelivered})
        CHECK(probe_reason_finding(why).empty());
    CHECK(probe_audit_suffix("probe_found_many") == " probe=true finding=many");
    CHECK(probe_audit_suffix("probe_anything_else") == " probe=true");
    CHECK(probe_audit_suffix("ambiguous_send").empty());
    CHECK(probe_audit_suffix("").empty());
    CHECK(is_clean_success(S::Delivered, "delivered"));
    CHECK(is_clean_success(S::Delivered, "probe_found"));
    CHECK_FALSE(is_clean_success(S::Delivered, "delivered_reference_unknown"));
    CHECK_FALSE(is_clean_success(S::Delivered, "probe_found_reference_unknown"));
    CHECK_FALSE(is_clean_success(S::NeedsResolution, "probe_found"));
    CHECK_FALSE(is_clean_success(S::Dead, "delivered"));
}

TEST_CASE("reconciler: a request whose reason changed between its row and the flag clear keeps "
          "its flag, and the next pass writes the row for the reason it holds",
          "[outbound_reconciler][outbound_probe]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::NeedsResolution, "probe_retry", 3)};
    // The sweep of an overdue check ends the check after the list and before the clear.
    rig.store.before_mark = [&] {
        rig.store.page.rows[0].outcome_reason = std::string{"probe_timed_out"};
    };
    const auto first = rig.rec->pass();
    CHECK(first.written == 1);
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].detail.find("reason=probe_retry") != std::string::npos);
    CHECK(rig.store.marked_reasons == std::vector<std::string>{"probe_retry"});
    CHECK(rig.store.marked.empty());
    REQUIRE(rig.store.page.rows.size() == 1); // the request still owes its row
    CHECK(rig.store.page.rows[0].audit_owed);

    const auto second = rig.rec->pass();
    CHECK(second.written == 1);
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[1].detail.find("reason=probe_timed_out") != std::string::npos);
    CHECK(rig.store.marked_reasons == std::vector<std::string>{"probe_retry", "probe_timed_out"});
    CHECK(rig.store.page.rows.empty());
    // Exactly one row for the timeout, and nothing more once the flag is clear.
    CHECK(rig.rec->pass().written == 0);
    CHECK(rig.rows.size() == 2);
}

TEST_CASE("reconciler: a check's owed row changes no state and sends nothing",
          "[outbound_reconciler][outbound_probe]") {
    Rig rig;
    rig.store.page.rows = {owed("a", S::NeedsResolution, "probe_found_many", 3)};
    rig.rec->pass();
    // The only things it does to the store are the flag clear and the list.
    CHECK(rig.store.marked == std::vector<std::pair<std::string, std::int32_t>>{{"a", 3}});
    CHECK(rig.store.marked_submit.empty());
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
        RequestResult<bool> mark_audit_written(std::string_view, std::int32_t,
                                               std::string_view) override {
            return false;
        }
        RequestResult<bool> mark_submit_audit_written(std::string_view) override { return false; }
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

TEST_CASE("reconciler: a request owed its submit row gets one submit row, and only its own flag "
          "is cleared",
          "[outbound_reconciler]") {
    Rig rig;
    auto fresh = submit_owed("p", S::Pending);
    fresh.token_id = "tok-1";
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
          "token=tok-1 submitter=alice state=pending existing=false keyed=true reconciled=true");
    CHECK(rig.rows[0].detail.find("CALLER-KEY-MUST-NOT-APPEAR") == std::string::npos);
    CHECK(rig.store.marked_submit == std::vector<std::string>{"p"});
    CHECK(rig.store.marked.empty()); // the sender's flag and attempt guard are never used
    CHECK(rig.store.page.rows.empty());
}

TEST_CASE("reconciler: a submit row is written for a request the sender has already claimed and "
          "settled, with no extra outcome row",
          "[outbound_reconciler]") {
    Rig rig;
    // Claimed and delivered since the submit: attempt 1, a reason stored, the sender's flag clear.
    rig.store.page.rows = {submit_owed("d", S::Delivered, 1, "delivered")};
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 1);
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].action == "outbound.request.submit");
    CHECK(rig.rows[0].detail.find("state=delivered") != std::string::npos);
    CHECK(rig.rows[0].detail.find("reason=") == std::string::npos);
    CHECK(rig.store.marked_submit == std::vector<std::string>{"d"});
    CHECK(rig.store.marked.empty());
    // A second pass writes nothing more.
    CHECK(rig.rec->pass().written == 0);
    CHECK(rig.rows.size() == 1);
}

TEST_CASE("reconciler: a held request (retry_wait with a hold reason) still gets only a submit row",
          "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {submit_owed("h", S::RetryWait, 1, "paced")};
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 1);
    CHECK(counts.skipped == 0);
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].action == "outbound.request.submit");
    CHECK(rig.rows[0].detail.find("state=retry_wait") != std::string::npos);
    CHECK(rig.store.marked_submit == std::vector<std::string>{"h"});
    CHECK(rig.store.marked.empty());
}

TEST_CASE("reconciler: a request owed both rows gets both, each flag cleared by its own call",
          "[outbound_reconciler]") {
    Rig rig;
    auto both = owed("b", S::Dead, "rejected_by_vendor", 1);
    both.submit_audit_owed = true;
    rig.store.page.rows = {both};
    const auto counts = rig.rec->pass();
    CHECK(counts.written == 2);
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].action == "outbound.request.submit");
    CHECK(rig.rows[1].action == "outbound.request.outcome");
    CHECK(rig.store.marked_submit == std::vector<std::string>{"b"});
    CHECK(rig.store.marked == std::vector<std::pair<std::string, std::int32_t>>{{"b", 1}});
}

TEST_CASE("reconciler: a stop between the submit row and its flag writes the submit row again",
          "[outbound_reconciler]") {
    Rig rig;
    rig.store.page.rows = {submit_owed("p", S::Pending)};
    rig.store.mark_submit_error = RequestError::DbError;
    const auto first = rig.rec->pass();
    CHECK(first.written == 0);
    CHECK(first.failed == 1);
    rig.store.mark_submit_error.reset();
    CHECK(rig.rec->pass().written == 1);
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].detail == rig.rows[1].detail);
    CHECK(rig.rows[1].detail.find("reconciled=true") != std::string::npos);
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
    // The seam is the list and the two flag clears. This case pins that the interface has nothing
    // else: a backend that counts every call sees only these, whatever the page holds.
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
        RequestResult<bool> mark_audit_written(std::string_view, std::int32_t,
                                               std::string_view) override {
            ++marks;
            return true;
        }
        RequestResult<bool> mark_submit_audit_written(std::string_view) override {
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
