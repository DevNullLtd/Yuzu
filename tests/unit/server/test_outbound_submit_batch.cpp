/**
 * test_outbound_submit_batch.cpp -- the batch submit: the shape both transports accept
 * (parse_batch), the runner that hands the items to the enqueue service one at a time
 * (run_batch), the answer both give (batch_view) and the rows of the call
 * (outbound_submit_batch.hpp). The shape, the runner and the audit rows run over fakes. The cases
 * tagged [pg] run the service over the real request store; they skip when YUZU_TEST_POSTGRES_DSN is
 * unset and fail when it is set but broken (docs/postgres-store-playbook.md section 7).
 */
#include "outbound_submit_batch.hpp"

#include "outbound_connection_pg_support.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_request_store.hpp"
#include "outbound_request_support.hpp"
#include "outbound_submit_common.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using json = nlohmann::json;
using Err = RequestError;
using yuzu::test::error_of;
using namespace std::chrono_literals;

namespace {

constexpr const char* kValueMarker = "VALUE-MARKER-";
constexpr const char* kKeyMarker = "KEY-MARKER-";
constexpr const char* kOrderMarker = "ORDER-MARKER-";

json item_json(int n, std::int64_t connection = 7) {
    return {{"connection_id", connection},
            {"pack", "example_api"},
            {"definition_id", "create_record"},
            {"variables", {{"title", kValueMarker + std::to_string(n)}}},
            {"caller_key", kKeyMarker + std::to_string(n)}};
}

json call_of(std::size_t count) {
    json items = json::array();
    for (std::size_t i = 0; i < count; ++i)
        items.push_back(item_json(static_cast<int>(i + 1)));
    return {{"items", items}};
}

/// A call of items that hold `total` bytes of variable names and values together: one-byte names,
/// values of at most 4096 bytes, at most 32 variables an item.
json call_of_variable_bytes(std::size_t total) {
    static constexpr std::string_view kNames = "abcdefghijklmnopqrstuvwxyz012345";
    json items = json::array();
    std::size_t left = total;
    int n = 0;
    while (left > 0) {
        json item = item_json(++n);
        item["variables"] = json::object();
        for (std::size_t k = 0; k < kNames.size() && left >= 2; ++k) {
            std::size_t value = std::min<std::size_t>(4096, left - 1);
            if (left - 1 - value == 1)
                --value;
            item["variables"][std::string(1, kNames[k])] = std::string(value, 'x');
            left -= 1 + value;
        }
        items.push_back(item);
    }
    return {{"items", items}};
}

bool is_fault(const std::expected<BatchArguments, BatchFault>& r, std::string_view reason,
              std::size_t item) {
    return !r && r.error().reason == reason && r.error().item == item;
}

SubmitArguments args_of(int n, std::int64_t connection = 7,
                        std::optional<std::string> ordering = std::nullopt) {
    SubmitArguments a;
    a.connection_id = connection;
    a.pack = "example_api";
    a.definition_id = "create_record";
    a.variables = {{"title", kValueMarker + std::to_string(n)}};
    a.caller_key = kKeyMarker + std::to_string(n);
    a.ordering_key = std::move(ordering);
    return a;
}

BatchArguments batch_of(std::size_t count) {
    BatchArguments b;
    for (std::size_t i = 0; i < count; ++i)
        b.items.push_back(args_of(static_cast<int>(i + 1)));
    return b;
}

BatchCaller caller_of() {
    BatchCaller c;
    c.principal = "alice";
    c.correlation_id = "corr-1";
    return c;
}

/// The runner over fakes. `answer` is called with the index of the submit (0-based) and answers
/// what the test sets; every submit and every row is logged in one order.
struct Rig {
    std::vector<SubmitRequest> seen;
    std::vector<SubmitAuditRow> rows;
    std::vector<std::string> order; ///< "submit" and "row:<result>", in the order they happened
    std::function<std::expected<Accepted, RequestError>(std::size_t)> answer;
    std::function<bool(const SubmitAuditRow&)> audit_answer;
    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    std::chrono::milliseconds elapsed{0};
    std::chrono::milliseconds cost{0}; ///< what each submit adds to the clock
    std::function<std::chrono::steady_clock::time_point(int call)> clock; ///< replaces the clock
    int clock_calls = 0;
    std::function<bool()> stop_answer; ///< what the stop signal answers; unset: not stopping
    int stop_calls = 0;                ///< how often the stop signal was asked
    bool wire_stopping = true;

    BatchPorts ports() {
        BatchPorts p;
        p.submit = [this](const SubmitRequest& r) -> std::expected<Accepted, RequestError> {
            const std::size_t index = seen.size();
            seen.push_back(r);
            order.emplace_back("submit");
            elapsed += cost;
            if (answer)
                return answer(index);
            Accepted a;
            a.request_id = "req-" + std::to_string(index + 1);
            return a;
        };
        p.audit = [this](const SubmitAuditRow& row) {
            rows.push_back(row);
            order.push_back("row:" + row.result);
            return audit_answer ? audit_answer(row) : true;
        };
        p.now = [this]() {
            ++clock_calls;
            return clock ? clock(clock_calls) : t0 + elapsed;
        };
        if (wire_stopping)
            p.stopping = [this]() {
                ++stop_calls;
                return stop_answer ? stop_answer() : false;
            };
        return p;
    }

    BatchOutcome run(const BatchArguments& batch, std::chrono::seconds ttl = 1h,
                     const BatchCaller& caller = caller_of()) {
        return run_batch(batch, ttl, caller, ports());
    }
};

std::vector<BatchResult> results_of(const BatchOutcome& o) {
    std::vector<BatchResult> out;
    for (const auto& e : o.entries)
        out.push_back(e.result);
    return out;
}

const std::vector<Err> kCallerFaults = {
    Err::BadSubmitter, Err::BadCallerKey,      Err::BadOrderingKey,       Err::BadTtl,
    Err::BadId,        Err::UnknownDefinition, Err::UnknownConnection,    Err::BadVariables,
    Err::BodyTooLarge, Err::ConnectionPaused,  Err::DefinitionNotAllowed, Err::KeyConflict,
    Err::NotFound};
const std::vector<Err> kServerFaults = {Err::QueueFull,   Err::Busy,    Err::AuditUnavailable,
                                        Err::Unavailable, Err::DbError, Err::UnreadableRow};

} // namespace

// --- Shape ---------------------------------------------------------------------------------------

TEST_CASE("parse_batch: the item count is 1 to the limit of the transport", "[outbound_batch]") {
    CHECK(is_fault(parse_batch(call_of(0), kRestBatchLimits), "bad_arguments", 0));
    CHECK(parse_batch(call_of(1), kRestBatchLimits).has_value());
    const auto hundred = parse_batch(call_of(100), kRestBatchLimits);
    REQUIRE(hundred.has_value());
    CHECK(hundred->items.size() == 100);
    CHECK(is_fault(parse_batch(call_of(101), kRestBatchLimits), kBatchTooManyItemsReason, 0));
    CHECK(parse_batch(call_of(25), kMcpBatchLimits).has_value());
    CHECK(is_fault(parse_batch(call_of(26), kMcpBatchLimits), kBatchTooManyItemsReason, 0));
    CHECK(is_fault(parse_batch(call_of(100), kMcpBatchLimits), kBatchTooManyItemsReason, 0));
}

TEST_CASE("parse_batch: the call is an object holding an array of items", "[outbound_batch]") {
    CHECK(is_fault(parse_batch(json::array(), kRestBatchLimits), "bad_arguments", 0));
    CHECK(is_fault(parse_batch(json::object(), kRestBatchLimits), "bad_arguments", 0));
    CHECK(is_fault(parse_batch(json{{"items", "x"}}, kRestBatchLimits), "bad_arguments", 0));
    CHECK(is_fault(parse_batch(json{{"items", json::object()}}, kRestBatchLimits), "bad_arguments",
                   0));
    auto call = call_of(2);
    call["items"][1] = "not an object";
    CHECK(is_fault(parse_batch(call, kRestBatchLimits), "bad_arguments", 2));
}

TEST_CASE("parse_batch: only the fields of the call are accepted", "[outbound_batch]") {
    auto call = call_of(1);
    call["surprise"] = 1;
    CHECK(is_fault(parse_batch(call, kRestBatchLimits), "bad_arguments", 0));
    CHECK(is_fault(parse_batch(call, kMcpBatchLimits), "bad_arguments", 0));
    // approval_id is a field of the MCP call only.
    auto approved = call_of(1);
    approved["approval_id"] = "appr-1";
    CHECK(is_fault(parse_batch(approved, kRestBatchLimits), "bad_arguments", 0));
    const auto mcp = parse_batch(approved, kMcpBatchLimits);
    REQUIRE(mcp.has_value());
    CHECK(mcp->approval_id == "appr-1");
    approved["approval_id"] = 5;
    CHECK(is_fault(parse_batch(approved, kMcpBatchLimits), "bad_arguments", 0));
    approved["approval_id"] = std::string(129, 'a');
    CHECK(is_fault(parse_batch(approved, kMcpBatchLimits), "bad_arguments", 0));
    approved["approval_id"] = std::string(128, 'a');
    CHECK(parse_batch(approved, kMcpBatchLimits).has_value());
    CHECK_FALSE(parse_batch(call_of(1), kMcpBatchLimits)->approval_id.has_value());
}

TEST_CASE("parse_batch: the refusals of the call say what the call takes and the limits of both "
          "transports",
          "[outbound_batch]") {
    auto extra = call_of(1);
    extra["surprise"] = 1;
    const auto unknown = parse_batch(extra, kRestBatchLimits);
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error().message ==
          "the call takes only items, ttl_seconds and, over MCP, approval_id");
    const auto many = parse_batch(call_of(101), kRestBatchLimits);
    REQUIRE_FALSE(many.has_value());
    CHECK(many.error().message ==
          "the call holds more items than it may (100 over REST, 25 over MCP)");
    // The same text is the answer on either transport.
    const auto many_mcp = parse_batch(call_of(26), kMcpBatchLimits);
    REQUIRE_FALSE(many_mcp.has_value());
    CHECK(many_mcp.error().message == many.error().message);
    auto long_ttl = call_of(1);
    long_ttl["ttl_seconds"] = 7 * 24 * 3600 + 1;
    const auto ttl = parse_batch(long_ttl, kRestBatchLimits);
    REQUIRE_FALSE(ttl.has_value());
    CHECK(ttl.error().message == "ttl_seconds is above the longest lifetime of this call "
                                 "(7 days over REST, 24 hours over MCP)");
    // The limits the texts state are the code's.
    CHECK(kRestBatchLimits.max_items == 100);
    CHECK(kMcpBatchLimits.max_items == 25);
    CHECK(kRestBatchLimits.max_ttl == std::chrono::hours{7 * 24});
    CHECK(kMcpBatchLimits.max_ttl == std::chrono::hours{24});
}

TEST_CASE("parse_batch: one lifetime for the call, from 1 second to the cap of the transport",
          "[outbound_batch]") {
    auto call = call_of(1);
    CHECK_FALSE(parse_batch(call, kRestBatchLimits)->ttl.has_value());
    call["ttl_seconds"] = 7 * 24 * 3600;
    REQUIRE(parse_batch(call, kRestBatchLimits).has_value());
    CHECK(parse_batch(call, kRestBatchLimits)->ttl == std::chrono::seconds{7 * 24 * 3600});
    CHECK(is_fault(parse_batch(call, kMcpBatchLimits), "bad_ttl", 0));
    call["ttl_seconds"] = 7 * 24 * 3600 + 1;
    CHECK(is_fault(parse_batch(call, kRestBatchLimits), "bad_ttl", 0));
    call["ttl_seconds"] = 24 * 3600;
    CHECK(parse_batch(call, kMcpBatchLimits).has_value());
    call["ttl_seconds"] = 24 * 3600 + 1;
    CHECK(is_fault(parse_batch(call, kMcpBatchLimits), "bad_ttl", 0));
    call["ttl_seconds"] = 1;
    CHECK(parse_batch(call, kRestBatchLimits).has_value());
    for (const json& bad : {json(0), json(-5), json(1.5), json("60"), json(nullptr)}) {
        call["ttl_seconds"] = bad;
        CHECK(is_fault(parse_batch(call, kRestBatchLimits), "bad_ttl", 0));
    }
    call["ttl_seconds"] = std::numeric_limits<std::uint64_t>::max();
    CHECK(is_fault(parse_batch(call, kRestBatchLimits), "bad_ttl", 0));
}

TEST_CASE("parse_batch: an item holds neither a lifetime nor an approval id", "[outbound_batch]") {
    auto call = call_of(3);
    call["items"][1]["ttl_seconds"] = 60;
    CHECK(is_fault(parse_batch(call, kRestBatchLimits), "bad_arguments", 2));
    CHECK(is_fault(parse_batch(call, kMcpBatchLimits), "bad_arguments", 2));
    auto approval = call_of(3);
    approval["items"][2]["approval_id"] = "appr-1";
    CHECK(is_fault(parse_batch(approval, kRestBatchLimits), "bad_arguments", 3));
    CHECK(is_fault(parse_batch(approval, kMcpBatchLimits), "bad_arguments", 3));
}

TEST_CASE("parse_batch: each item is read as a single submit's arguments are, and a fault names "
          "the item",
          "[outbound_batch]") {
    auto missing_key = call_of(5);
    missing_key["items"][2].erase("caller_key");
    CHECK(is_fault(parse_batch(missing_key, kRestBatchLimits), "bad_caller_key", 3));
    auto bad_key = call_of(5);
    bad_key["items"][4]["caller_key"] = "no spaces";
    CHECK(is_fault(parse_batch(bad_key, kMcpBatchLimits), "bad_caller_key", 5));
    auto bad_variables = call_of(2);
    bad_variables["items"][0]["variables"]["title"] = 5;
    CHECK(is_fault(parse_batch(bad_variables, kRestBatchLimits), "bad_variables", 1));
    auto unknown_field = call_of(2);
    unknown_field["items"][1]["extra"] = 1;
    CHECK(is_fault(parse_batch(unknown_field, kRestBatchLimits), "bad_arguments", 2));
    auto bad_connection = call_of(2);
    bad_connection["items"][0]["connection_id"] = 0;
    CHECK(is_fault(parse_batch(bad_connection, kRestBatchLimits), "bad_arguments", 1));
    // The first fault in item order is the one named.
    auto two = call_of(4);
    two["items"][3].erase("caller_key");
    two["items"][1].erase("caller_key");
    CHECK(is_fault(parse_batch(two, kRestBatchLimits), "bad_caller_key", 2));
    // A good item keeps what the single parser read.
    auto ordered = call_of(2);
    ordered["items"][1]["ordering_key"] = std::string{kOrderMarker} + "1";
    const auto ok = parse_batch(ordered, kRestBatchLimits);
    REQUIRE(ok.has_value());
    CHECK_FALSE(ok->items[0].ordering_key.has_value());
    CHECK(ok->items[1].ordering_key == std::string{kOrderMarker} + "1");
    CHECK(ok->items[1].caller_key == std::string{kKeyMarker} + "2");
    CHECK(ok->items[1].variables.at("title") == std::string{kValueMarker} + "2");
}

TEST_CASE("parse_batch: a caller key used twice for one connection and definition refuses the "
          "call",
          "[outbound_batch]") {
    // Equal payloads.
    auto equal = call_of(3);
    equal["items"][2] = equal["items"][0];
    CHECK(is_fault(parse_batch(equal, kRestBatchLimits), kBatchDuplicateKeyReason, 3));
    // Different payloads under the one key.
    auto different = call_of(3);
    different["items"][1]["caller_key"] = different["items"][0]["caller_key"];
    CHECK(is_fault(parse_batch(different, kMcpBatchLimits), kBatchDuplicateKeyReason, 2));
    // The definition is compared by id alone: another pack does not make a new key.
    auto other_pack = call_of(2);
    other_pack["items"][1]["caller_key"] = other_pack["items"][0]["caller_key"];
    other_pack["items"][1]["pack"] = "another_pack";
    CHECK(is_fault(parse_batch(other_pack, kRestBatchLimits), kBatchDuplicateKeyReason, 2));
    // The same key on another connection or another definition is a different key.
    auto other_connection = call_of(2);
    other_connection["items"][1]["caller_key"] = other_connection["items"][0]["caller_key"];
    other_connection["items"][1]["connection_id"] = 8;
    CHECK(parse_batch(other_connection, kRestBatchLimits).has_value());
    auto other_definition = call_of(2);
    other_definition["items"][1]["caller_key"] = other_definition["items"][0]["caller_key"];
    other_definition["items"][1]["definition_id"] = "ping";
    CHECK(parse_batch(other_definition, kRestBatchLimits).has_value());
    // Equal payloads under different keys are two requests.
    auto twice = call_of(2);
    twice["items"][1] = twice["items"][0];
    twice["items"][1]["caller_key"] = "another-key";
    CHECK(parse_batch(twice, kRestBatchLimits).has_value());
    // A key that differs only in case is another key.
    auto cased = call_of(2);
    cased["items"][1]["caller_key"] = "key-marker-1";
    cased["items"][0]["caller_key"] = "KEY-MARKER-1";
    CHECK(parse_batch(cased, kRestBatchLimits).has_value());
}

TEST_CASE("parse_batch: the names and values of all items together are at most 1 MiB",
          "[outbound_batch]") {
    REQUIRE(kBatchMaxVariableBytes == 1024u * 1024);
    const auto at_cap =
        parse_batch(call_of_variable_bytes(kBatchMaxVariableBytes), kRestBatchLimits);
    REQUIRE(at_cap.has_value());
    std::size_t counted = 0;
    for (const auto& item : at_cap->items)
        for (const auto& [name, value] : item.variables)
            counted += name.size() + value.size();
    CHECK(counted == kBatchMaxVariableBytes);
    const auto over =
        parse_batch(call_of_variable_bytes(kBatchMaxVariableBytes + 1), kRestBatchLimits);
    REQUIRE_FALSE(over.has_value());
    CHECK(over.error().reason == "batch_too_large");
    CHECK(over.error().item != 0);
    // The same cap holds over MCP.
    CHECK_FALSE(parse_batch(call_of_variable_bytes(kBatchMaxVariableBytes + 1), kMcpBatchLimits)
                    .has_value());
    CHECK(parse_batch(call_of_variable_bytes(kBatchMaxVariableBytes), kMcpBatchLimits).has_value());
}

TEST_CASE("parse_batch: a fault holds no value, key or ordering key of the call",
          "[outbound_batch]") {
    std::vector<json> calls;
    auto duplicate = call_of(2);
    duplicate["items"][1] = duplicate["items"][0];
    duplicate["items"][1]["ordering_key"] = std::string{kOrderMarker} + "9";
    calls.push_back(duplicate);
    auto bad_item = call_of(2);
    bad_item["items"][1]["variables"]["title"] = 5;
    calls.push_back(bad_item);
    auto bad_key = call_of(2);
    bad_key["items"][1]["caller_key"] = std::string{kKeyMarker} + " with space";
    calls.push_back(bad_key);
    auto bad_ttl = call_of(2);
    bad_ttl["ttl_seconds"] = std::string{kValueMarker};
    calls.push_back(bad_ttl);
    auto extra = call_of(2);
    extra["items"][0][std::string{kKeyMarker} + "field"] = 1;
    calls.push_back(extra);
    calls.push_back(call_of_variable_bytes(kBatchMaxVariableBytes + 1));
    for (const auto& call : calls) {
        const auto r = parse_batch(call, kRestBatchLimits);
        REQUIRE_FALSE(r.has_value());
        const std::string text = batch_fault_text(r.error()) + std::string{r.error().reason};
        CHECK(text.find("MARKER") == std::string::npos);
    }
}

TEST_CASE("batch_fault_text: leads with the item when the fault names one", "[outbound_batch]") {
    CHECK(batch_fault_text(BatchFault{"x", "the call is wrong", 0}) == "the call is wrong");
    CHECK(batch_fault_text(BatchFault{"x", "the item is wrong", 3}) == "item 3: the item is wrong");
    CHECK(batch_fault_text(BatchFault{"x", "the item is wrong", 100}) ==
          "item 100: the item is wrong");
}

TEST_CASE("batch_result_name: the five result words", "[outbound_batch]") {
    CHECK(batch_result_name(BatchResult::Queued) == "queued");
    CHECK(batch_result_name(BatchResult::Existing) == "existing");
    CHECK(batch_result_name(BatchResult::Refused) == "refused");
    CHECK(batch_result_name(BatchResult::NotAttempted) == "not_attempted");
    CHECK(batch_result_name(BatchResult::Unknown) == "unknown");
}

// --- the runner: what each item is handed -----------------------------------------------------

TEST_CASE("run_batch: every item is submitted in list order with the caller's identity and the "
          "one lifetime",
          "[outbound_batch]") {
    Rig rig;
    auto caller = caller_of();
    caller.surface = SubmitSurface::Mcp;
    caller.token_id = "tok-9";
    caller.attribution = {"agent", "203.0.113.9", "curl/8", "sess", "admin"};
    auto batch = batch_of(3);
    batch.approval_id = "appr-1";
    batch.items[1].ordering_key = std::string{kOrderMarker} + "2";
    const auto out = rig.run(batch, 90s, caller);
    REQUIRE(rig.seen.size() == 3);
    CHECK_FALSE(out.call_error.has_value());
    CHECK(results_of(out) == std::vector<BatchResult>(3, BatchResult::Queued));
    for (std::size_t i = 0; i < 3; ++i) {
        const auto& r = rig.seen[i];
        CHECK(r.submitter == "alice");
        CHECK(r.audit_principal == "alice");
        CHECK(r.correlation_id == "corr-1");
        CHECK(r.connection_id == 7);
        CHECK(r.pack == "example_api");
        CHECK(r.definition_id == "create_record");
        CHECK(r.caller_key == batch.items[i].caller_key);
        CHECK(r.variables == batch.items[i].variables);
        CHECK(r.ttl == 90s);
        CHECK(r.surface == SubmitSurface::Mcp);
        CHECK(r.token_id == "tok-9");
        CHECK(r.approval_id == "appr-1");
        CHECK(r.attribution.source_ip == "203.0.113.9");
        CHECK(r.attribution.principal_role == "admin");
    }
    CHECK_FALSE(rig.seen[0].ordering_key.has_value());
    CHECK(rig.seen[1].ordering_key == std::string{kOrderMarker} + "2");
    CHECK(rig.seen[0].batch_item == "1/3");
    CHECK(rig.seen[1].batch_item == "2/3");
    CHECK(rig.seen[2].batch_item == "3/3");
    // No token, no approval: none is passed.
    Rig plain;
    plain.run(batch_of(1));
    REQUIRE(plain.seen.size() == 1);
    CHECK_FALSE(plain.seen[0].token_id.has_value());
    CHECK_FALSE(plain.seen[0].approval_id.has_value());
    CHECK(plain.seen[0].surface == SubmitSurface::Rest);
}

TEST_CASE("run_batch: a queued item and an existing item each answer with their request",
          "[outbound_batch]") {
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        Accepted a;
        a.request_id = "req-" + std::to_string(i + 1);
        a.existing = i == 1;
        a.state = i == 1 ? RequestState::Delivered : RequestState::Pending;
        return a;
    };
    const auto out = rig.run(batch_of(2));
    REQUIRE(out.entries.size() == 2);
    CHECK(out.entries[0].result == BatchResult::Queued);
    CHECK(out.entries[0].request_id == "req-1");
    CHECK(out.entries[0].state == RequestState::Pending);
    CHECK(out.entries[1].result == BatchResult::Existing);
    CHECK(out.entries[1].request_id == "req-2");
    CHECK(out.entries[1].state == RequestState::Delivered);
    CHECK(out.count(BatchResult::Queued) == 1);
    CHECK(out.count(BatchResult::Existing) == 1);
    CHECK(out.count(BatchResult::Refused) == 0);
    CHECK(out.audit_persisted);
}

// --- Partial -------------------------------------------------------------------------------------

TEST_CASE("run_batch: an item's own fault refuses that item and the next is tried",
          "[outbound_batch]") {
    for (const Err e : kCallerFaults) {
        INFO(request_error_name(e));
        for (const std::size_t bad : {std::size_t{0}, std::size_t{2}, std::size_t{4}}) {
            Rig rig;
            rig.answer = [&](std::size_t i) -> std::expected<Accepted, RequestError> {
                if (i == bad)
                    return std::unexpected(e);
                Accepted a;
                a.request_id = "req-" + std::to_string(i + 1);
                return a;
            };
            const auto out = rig.run(batch_of(5));
            CHECK(rig.seen.size() == 5);
            CHECK_FALSE(out.call_error.has_value());
            REQUIRE(out.entries.size() == 5);
            for (std::size_t i = 0; i < 5; ++i) {
                if (i == bad) {
                    CHECK(out.entries[i].result == BatchResult::Refused);
                    CHECK(out.entries[i].reason == request_error_name(e));
                    CHECK(out.entries[i].message == request_error_message(e));
                    CHECK(out.entries[i].remediation == submit_refusal_of(e).remediation);
                } else {
                    CHECK(out.entries[i].result == BatchResult::Queued);
                }
            }
            CHECK(out.count(BatchResult::Refused) == 1);
        }
    }
}

TEST_CASE("run_batch: a batch whose every item is refused for its own fault is not a call error",
          "[outbound_batch]") {
    Rig rig;
    rig.answer = [](std::size_t) -> std::expected<Accepted, RequestError> {
        return std::unexpected(Err::UnknownConnection);
    };
    const auto out = rig.run(batch_of(3));
    CHECK(rig.seen.size() == 3);
    CHECK_FALSE(out.call_error.has_value());
    CHECK(out.count(BatchResult::Refused) == 3);
}

TEST_CASE("run_batch: a server fault stops the batch, names the rest and carries the hint",
          "[outbound_batch]") {
    for (const Err e : kServerFaults) {
        INFO(request_error_name(e));
        const auto hint = submit_refusal_of(e).retry_after_seconds * 1000;
        for (const std::size_t stop : {std::size_t{1}, std::size_t{2}, std::size_t{4}}) {
            Rig rig;
            rig.answer = [&](std::size_t i) -> std::expected<Accepted, RequestError> {
                if (i == stop)
                    return std::unexpected(e);
                Accepted a;
                a.request_id = "req-" + std::to_string(i + 1);
                return a;
            };
            const auto out = rig.run(batch_of(5));
            CHECK(rig.seen.size() == stop + 1);
            CHECK_FALSE(out.call_error.has_value());
            REQUIRE(out.entries.size() == 5);
            for (std::size_t i = 0; i < 5; ++i) {
                if (i < stop) {
                    CHECK(out.entries[i].result == BatchResult::Queued);
                } else {
                    CHECK(out.entries[i].result == BatchResult::NotAttempted);
                    CHECK(out.entries[i].reason == request_error_name(e));
                    CHECK(out.entries[i].retry_after_ms == static_cast<std::int64_t>(hint));
                }
            }
        }
    }
    // The hints are the fixed waits.
    Rig full;
    full.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            return std::unexpected(Err::QueueFull);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    CHECK(full.run(batch_of(3)).entries[2].retry_after_ms == 30000);
    Rig busy;
    busy.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            return std::unexpected(Err::Busy);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    CHECK(busy.run(batch_of(3)).entries[2].retry_after_ms == 5000);
}

TEST_CASE("run_batch: a server fault on the first item is the answer of the call",
          "[outbound_batch]") {
    for (const Err e : kServerFaults) {
        INFO(request_error_name(e));
        Rig rig;
        rig.answer = [e](std::size_t) -> std::expected<Accepted, RequestError> {
            return std::unexpected(e);
        };
        const auto out = rig.run(batch_of(4));
        CHECK(rig.seen.size() == 1);
        REQUIRE(out.call_error.has_value());
        CHECK(*out.call_error == e);
        CHECK(out.entries.size() == 4);
        CHECK(out.count(BatchResult::Queued) == 0);
    }
}

TEST_CASE("run_batch: a server fault after an earlier refusal is not a call error",
          "[outbound_batch]") {
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 0)
            return std::unexpected(Err::ConnectionPaused);
        return std::unexpected(Err::QueueFull);
    };
    const auto out = rig.run(batch_of(3));
    CHECK(rig.seen.size() == 2);
    CHECK_FALSE(out.call_error.has_value());
    CHECK(results_of(out) == std::vector<BatchResult>{BatchResult::Refused,
                                                      BatchResult::NotAttempted,
                                                      BatchResult::NotAttempted});
}

TEST_CASE("run_batch: a lost commit is unknown, with the refusal's own text, and stops the batch",
          "[outbound_batch]") {
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 2)
            return std::unexpected(Err::OutcomeUnknown);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    const auto out = rig.run(batch_of(5));
    CHECK(rig.seen.size() == 3);
    CHECK_FALSE(out.call_error.has_value());
    REQUIRE(out.entries.size() == 5);
    const auto refusal = submit_refusal_of(Err::OutcomeUnknown);
    CHECK(out.entries[2].result == BatchResult::Unknown);
    CHECK(out.entries[2].reason == "outcome_unknown");
    CHECK(out.entries[2].message == refusal.message);
    CHECK(out.entries[2].remediation == refusal.remediation);
    CHECK_FALSE(out.entries[2].remediation.empty());
    for (const std::size_t i : {std::size_t{3}, std::size_t{4}}) {
        CHECK(out.entries[i].result == BatchResult::NotAttempted);
        CHECK(out.entries[i].reason == "outcome_unknown");
        CHECK(out.entries[i].retry_after_ms < 0);
    }
    CHECK(out.count(BatchResult::Unknown) == 1);
    // On the first item it is the answer of the call.
    Rig first;
    first.answer = [](std::size_t) -> std::expected<Accepted, RequestError> {
        return std::unexpected(Err::OutcomeUnknown);
    };
    const auto lost = first.run(batch_of(2));
    REQUIRE(lost.call_error.has_value());
    CHECK(*lost.call_error == Err::OutcomeUnknown);
    CHECK(first.seen.size() == 1);
}

TEST_CASE("run_batch: a submit that throws is a lost commit", "[outbound_batch]") {
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            throw std::runtime_error("store went away");
        return Accepted{"r", RequestState::Pending, false, true};
    };
    const auto out = rig.run(batch_of(3));
    CHECK(rig.seen.size() == 2);
    CHECK_FALSE(out.call_error.has_value());
    CHECK(results_of(out) == std::vector<BatchResult>{BatchResult::Queued, BatchResult::Unknown,
                                                      BatchResult::NotAttempted});
    // The text of the exception is shown nowhere.
    CHECK(std::string{out.entries[1].message}.find("went away") == std::string::npos);
    Rig first;
    first.answer = [](std::size_t) -> std::expected<Accepted, RequestError> {
        throw std::runtime_error("store went away");
    };
    const auto lost = first.run(batch_of(2));
    REQUIRE(lost.call_error.has_value());
    CHECK(*lost.call_error == Err::OutcomeUnknown);
}

TEST_CASE("run_batch: no item is started once the batch has run 15 seconds, and the first never "
          "waits on the clock",
          "[outbound_batch]") {
    REQUIRE(kBatchTimeLimit == 15s);
    // Each submit takes 5 seconds: three run, the fourth would start at 15 seconds.
    Rig rig;
    rig.cost = 5s;
    const auto out = rig.run(batch_of(6));
    CHECK(rig.seen.size() == 3);
    REQUIRE(out.entries.size() == 6);
    for (std::size_t i = 3; i < 6; ++i) {
        CHECK(out.entries[i].result == BatchResult::NotAttempted);
        CHECK(out.entries[i].reason == kBatchTimeLimitReason);
        CHECK(out.entries[i].retry_after_ms < 0);
    }
    CHECK_FALSE(out.call_error.has_value());
    // Just under the limit, the next item still starts.
    Rig under;
    under.cost = 14999ms;
    CHECK(under.run(batch_of(2)).count(BatchResult::Queued) == 2);
    // Exactly at it, it does not.
    Rig at;
    at.cost = 15s;
    const auto stopped = at.run(batch_of(2));
    CHECK(at.seen.size() == 1);
    CHECK(stopped.entries[1].reason == kBatchTimeLimitReason);
    // A clock that is already past the limit when the batch starts still runs the first item.
    Rig late;
    late.clock = [&](int call) {
        return call == 1 ? late.t0 : late.t0 + 60s;
    };
    const auto jumped = late.run(batch_of(3));
    CHECK(late.seen.size() == 1);
    CHECK(jumped.entries[0].result == BatchResult::Queued);
    CHECK(jumped.entries[1].reason == kBatchTimeLimitReason);
    CHECK_FALSE(jumped.call_error.has_value());
}

TEST_CASE("run_batch: a clock that throws fails the batch before it starts, or stops it",
          "[outbound_batch]") {
    Rig first;
    first.clock = [](int) -> std::chrono::steady_clock::time_point {
        throw std::runtime_error("x");
    };
    const auto out = first.run(batch_of(2));
    CHECK(first.seen.empty());
    REQUIRE(out.call_error.has_value());
    CHECK(*out.call_error == Err::Unavailable);
    Rig later;
    later.clock = [&](int call) -> std::chrono::steady_clock::time_point {
        if (call > 1)
            throw std::runtime_error("x");
        return later.t0;
    };
    const auto stopped = later.run(batch_of(3));
    CHECK(later.seen.size() == 1);
    CHECK(stopped.entries[0].result == BatchResult::Queued);
    CHECK(stopped.entries[1].result == BatchResult::NotAttempted);
    CHECK_FALSE(stopped.call_error.has_value());
}

TEST_CASE("run_batch: a port that is not set answers an Unavailable call and does nothing",
          "[outbound_batch]") {
    for (int unset = 0; unset < 4; ++unset) {
        Rig rig;
        auto ports = rig.ports();
        if (unset == 0)
            ports.submit = nullptr;
        if (unset == 1)
            ports.audit = nullptr;
        if (unset == 2)
            ports.now = nullptr;
        if (unset == 3)
            ports.stopping = nullptr;
        const auto out = run_batch(batch_of(2), 1h, caller_of(), ports);
        REQUIRE(out.call_error.has_value());
        CHECK(*out.call_error == Err::Unavailable);
        CHECK(rig.seen.empty());
        CHECK(rig.rows.empty());
    }
}

// --- Ordering ------------------------------------------------------------------------------------

TEST_CASE("run_batch: items are submitted in list order, one after the other", "[outbound_batch]") {
    Rig rig;
    const auto batch = batch_of(12);
    rig.run(batch);
    REQUIRE(rig.seen.size() == 12);
    for (std::size_t i = 0; i < 12; ++i)
        CHECK(rig.seen[i].caller_key == batch.items[i].caller_key);
}

TEST_CASE("run_batch: a keyed item that was not queued holds back later items of its connection "
          "and key, and no others",
          "[outbound_batch]") {
    // 1 and 6 other key, 2 and 4 the held key, 3 held key on another connection, 5 no key, 7 the
    // held key again.
    BatchArguments batch;
    batch.items.push_back(args_of(1, 7, "other"));
    batch.items.push_back(args_of(2, 7, "held"));
    batch.items.push_back(args_of(3, 8, "held"));
    batch.items.push_back(args_of(4, 7, "held"));
    batch.items.push_back(args_of(5, 7, std::nullopt));
    batch.items.push_back(args_of(6, 7, "other"));
    batch.items.push_back(args_of(7, 7, "held"));
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            return std::unexpected(Err::ConnectionPaused);
        return Accepted{"r" + std::to_string(i), RequestState::Pending, false, true};
    };
    const auto out = rig.run(batch);
    REQUIRE(out.entries.size() == 7);
    CHECK(out.entries[0].result == BatchResult::Queued);
    CHECK(out.entries[1].result == BatchResult::Refused);
    CHECK(out.entries[2].result == BatchResult::Queued);
    CHECK(out.entries[3].result == BatchResult::NotAttempted);
    CHECK(out.entries[3].reason == kBatchEarlierItemReason);
    CHECK(out.entries[3].retry_after_ms < 0);
    CHECK(out.entries[4].result == BatchResult::Queued);
    CHECK(out.entries[5].result == BatchResult::Queued);
    CHECK(out.entries[6].result == BatchResult::NotAttempted);
    CHECK(out.entries[6].reason == kBatchEarlierItemReason);
    // The held items were never handed to the service.
    CHECK(rig.seen.size() == 5);
    CHECK_FALSE(out.call_error.has_value());
}

TEST_CASE("run_batch: an existing keyed item counts as queued and holds nothing back",
          "[outbound_batch]") {
    BatchArguments batch;
    batch.items.push_back(args_of(1, 7, "k"));
    batch.items.push_back(args_of(2, 7, "k"));
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        return Accepted{"r" + std::to_string(i), RequestState::Pending, i == 0, true};
    };
    const auto out = rig.run(batch);
    CHECK(results_of(out) == std::vector<BatchResult>{BatchResult::Existing, BatchResult::Queued});
}

TEST_CASE("run_batch: an item held back for its key does not lift the hold for a later item of the "
          "same key",
          "[outbound_batch]") {
    BatchArguments batch;
    for (int i = 1; i <= 4; ++i)
        batch.items.push_back(args_of(i, 7, "k"));
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 0)
            return std::unexpected(Err::UnknownDefinition);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    const auto out = rig.run(batch);
    CHECK(rig.seen.size() == 1);
    CHECK(results_of(out) ==
          std::vector<BatchResult>{BatchResult::Refused, BatchResult::NotAttempted,
                                   BatchResult::NotAttempted, BatchResult::NotAttempted});
}

TEST_CASE("run_batch: a batch stopped by a server fault stays stopped for keyed and unkeyed items",
          "[outbound_batch]") {
    BatchArguments batch;
    batch.items.push_back(args_of(1, 7, "k"));
    batch.items.push_back(args_of(2, 7, "k"));
    batch.items.push_back(args_of(3, 7, std::nullopt));
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            return std::unexpected(Err::QueueFull);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    const auto out = rig.run(batch);
    CHECK(rig.seen.size() == 2);
    CHECK(out.entries[2].reason == request_error_name(Err::QueueFull));
}

// --- Audit ---------------------------------------------------------------------------------------

namespace {

std::vector<SubmitAuditRow> call_rows(const Rig& rig) {
    std::vector<SubmitAuditRow> out;
    for (const auto& r : rig.rows)
        if (r.action == kBatchAuditAction)
            out.push_back(r);
    return out;
}

} // namespace

TEST_CASE("run_batch: the call writes an attempted row before the first item and a success row "
          "after the last",
          "[outbound_batch]") {
    Rig rig;
    auto caller = caller_of();
    caller.token_id = "tok 9";
    caller.attribution = {"agent", "203.0.113.9", "curl/8", "sess", "admin"};
    auto batch = batch_of(3);
    batch.approval_id = "appr-1";
    batch.items[0].ordering_key = std::string{kOrderMarker} + "1";
    rig.run(batch, 1h, caller);
    CHECK(rig.order ==
          std::vector<std::string>{"row:attempted", "submit", "submit", "submit", "row:success"});
    const auto rows = call_rows(rig);
    REQUIRE(rows.size() == 2);
    for (const auto& row : rows) {
        CHECK(row.action == "outbound.request.submit_batch");
        CHECK(row.target_id == "batch");
        CHECK(row.principal == "alice");
        CHECK(row.correlation_id == "corr-1");
        CHECK(row.attribution.source_ip == "203.0.113.9");
        CHECK(row.attribution.principal_class == "agent");
    }
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].detail.find("items=3") != std::string::npos);
    CHECK(rows[0].detail.find("surface=rest") != std::string::npos);
    CHECK(rows[0].detail.find("token=tok_9") != std::string::npos);
    CHECK(rows[0].detail.find("approval=appr-1") != std::string::npos);
    CHECK(rows[1].result == "success");
    CHECK(rows[1].detail == "items=3 queued=3 existing=0 refused=0 not_attempted=0 unknown=0");
}

TEST_CASE("run_batch: an existing item still makes a success row", "[outbound_batch]") {
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        return Accepted{"r", RequestState::Pending, i != 0, true};
    };
    rig.run(batch_of(3));
    const auto rows = call_rows(rig);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "success");
    CHECK(rows[1].detail == "items=3 queued=1 existing=2 refused=0 not_attempted=0 unknown=0");
}

TEST_CASE("run_batch: anything but every item queued or existing is a failure row with the counts",
          "[outbound_batch]") {
    // A refused item.
    Rig refused;
    refused.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            return std::unexpected(Err::KeyConflict);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    refused.run(batch_of(3));
    CHECK(call_rows(refused).at(1).result == "failure");
    CHECK(call_rows(refused).at(1).detail ==
          "items=3 queued=2 existing=0 refused=1 not_attempted=0 unknown=0");
    // A stop by a server fault.
    Rig stopped;
    stopped.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 2)
            return std::unexpected(Err::QueueFull);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    stopped.run(batch_of(5));
    CHECK(call_rows(stopped).at(1).result == "failure");
    CHECK(call_rows(stopped).at(1).detail ==
          "items=5 queued=2 existing=0 refused=0 not_attempted=3 unknown=0 stopped=queue_full "
          "at=3/5");
    // A lost commit.
    Rig lost;
    lost.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            return std::unexpected(Err::OutcomeUnknown);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    lost.run(batch_of(3));
    CHECK(call_rows(lost).at(1).result == "failure");
    CHECK(call_rows(lost).at(1).detail ==
          "items=3 queued=1 existing=0 refused=0 not_attempted=1 unknown=1 "
          "stopped=outcome_unknown at=2/3");
    // The time limit.
    Rig timed;
    timed.cost = 20s;
    timed.run(batch_of(3));
    CHECK(call_rows(timed).at(1).result == "failure");
    CHECK(call_rows(timed).at(1).detail ==
          "items=3 queued=1 existing=0 refused=0 not_attempted=2 unknown=0 "
          "stopped=batch_time_limit at=2/3");
    // A batch stopped on its first item still writes its closing row.
    Rig first;
    first.answer = [](std::size_t) -> std::expected<Accepted, RequestError> {
        return std::unexpected(Err::Busy);
    };
    const auto out = first.run(batch_of(2));
    REQUIRE(out.call_error.has_value());
    REQUIRE(call_rows(first).size() == 2);
    CHECK(call_rows(first)[1].result == "failure");
    CHECK(call_rows(first)[1].detail ==
          "items=2 queued=0 existing=0 refused=0 not_attempted=2 unknown=0 stopped=busy at=1/2");
    CHECK(first.order.back() == "row:failure");
}

TEST_CASE("run_batch: the first row not stored means no item is submitted", "[outbound_batch]") {
    for (const bool throws : {false, true}) {
        Rig rig;
        rig.audit_answer = [throws](const SubmitAuditRow&) -> bool {
            if (throws)
                throw std::runtime_error("sink down");
            return false;
        };
        const auto out = rig.run(batch_of(3));
        CHECK(rig.seen.empty());
        REQUIRE(out.call_error.has_value());
        CHECK(*out.call_error == Err::AuditUnavailable);
        CHECK_FALSE(out.audit_persisted);
        CHECK(out.entries.size() == 3);
        CHECK(out.count(BatchResult::NotAttempted) == 3);
        // No closing row: the call has no first row to close.
        CHECK(rig.rows.size() == 1);
        CHECK(rig.rows[0].result == "attempted");
    }
}

TEST_CASE("run_batch: a closing row that is not stored is said, and the answer of the items stays",
          "[outbound_batch]") {
    for (const bool throws : {false, true}) {
        Rig rig;
        rig.audit_answer = [throws](const SubmitAuditRow& row) -> bool {
            if (row.result == "attempted")
                return true;
            if (throws)
                throw std::runtime_error("sink down");
            return false;
        };
        const auto out = rig.run(batch_of(3));
        CHECK(rig.seen.size() == 3);
        CHECK_FALSE(out.call_error.has_value());
        CHECK(out.count(BatchResult::Queued) == 3);
        CHECK_FALSE(out.audit_persisted);
        CHECK_FALSE(batch_view(out).value("audit_persisted", true));
    }
}

TEST_CASE(
    "run_batch: an item whose own rows were not stored makes the call's audit_persisted false",
    "[outbound_batch]") {
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        return Accepted{"r", RequestState::Pending, false, i != 1};
    };
    const auto out = rig.run(batch_of(3));
    CHECK(out.count(BatchResult::Queued) == 3);
    CHECK_FALSE(out.audit_persisted);
    CHECK_FALSE(out.entries[1].audit_persisted);
    CHECK(out.entries[0].audit_persisted);
    // Both of the call's rows were stored.
    CHECK(call_rows(rig).size() == 2);
    CHECK(batch_view(out).contains("audit_persisted"));
}

TEST_CASE("run_batch: no value, caller key or ordering key reaches a row of the call",
          "[outbound_batch]") {
    Rig rig;
    auto batch = batch_of(3);
    for (auto& item : batch.items)
        item.ordering_key = std::string{kOrderMarker} + "x";
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 1)
            return std::unexpected(Err::KeyConflict);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    const auto out = rig.run(batch);
    for (const auto& row : rig.rows) {
        const std::string all = row.principal + row.correlation_id + row.action + row.result +
                                row.target_id + row.detail;
        CHECK(all.find("MARKER") == std::string::npos);
    }
    const std::string shown = batch_view(out).dump();
    CHECK(shown.find("MARKER") == std::string::npos);
}

// --- Stopping server and the stop text of the closing row ---------------------------------------

TEST_CASE("run_batch: a server that starts stopping after item 2 of 5 queues 2 and stops the rest",
          "[outbound_batch][outbound_stopping]") {
    Rig rig;
    rig.stop_answer = [&] { return rig.seen.size() >= 2; };
    const auto out = rig.run(batch_of(5));
    CHECK(rig.seen.size() == 2);
    CHECK_FALSE(out.call_error.has_value());
    REQUIRE(out.entries.size() == 5);
    CHECK(results_of(out) ==
          std::vector<BatchResult>{BatchResult::Queued, BatchResult::Queued,
                                   BatchResult::NotAttempted, BatchResult::NotAttempted,
                                   BatchResult::NotAttempted});
    for (std::size_t i = 2; i < 5; ++i) {
        CHECK(out.entries[i].reason == "server_stopping");
        CHECK(out.entries[i].reason == kBatchServerStoppingReason);
        CHECK(out.entries[i].retry_after_ms < 0);
    }
    // Asked before items 2 and 3 only: the batch stops at the first yes.
    CHECK(rig.stop_calls == 2);
    const auto rows = call_rows(rig);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "items=5 queued=2 existing=0 refused=0 not_attempted=3 unknown=0 "
                            "stopped=server_stopping at=3/5");
    CHECK(rig.order == std::vector<std::string>{"row:attempted", "submit", "submit",
                                                "row:failure"});
    // No hint appears in the answer of a stopped item.
    const auto view = batch_view(out);
    for (const auto& item : view.at("items"))
        if (item.at("result") == "not_attempted")
            CHECK_FALSE(item.contains("retry_after_ms"));
}

TEST_CASE("run_batch: a server already stopping still submits the first item and stops at the "
          "second",
          "[outbound_batch][outbound_stopping]") {
    Rig rig;
    rig.stop_answer = [] { return true; };
    const auto out = rig.run(batch_of(3));
    CHECK(rig.seen.size() == 1);
    CHECK_FALSE(out.call_error.has_value());
    CHECK(results_of(out) == std::vector<BatchResult>{BatchResult::Queued,
                                                      BatchResult::NotAttempted,
                                                      BatchResult::NotAttempted});
    CHECK(out.entries[1].reason == "server_stopping");
    // The first item is never asked about.
    CHECK(rig.stop_calls == 1);
    CHECK(call_rows(rig).at(1).detail ==
          "items=3 queued=1 existing=0 refused=0 not_attempted=2 unknown=0 "
          "stopped=server_stopping at=2/3");
    // A batch of one item never asks.
    Rig one;
    one.stop_answer = [] { return true; };
    const auto single = one.run(batch_of(1));
    CHECK(one.seen.size() == 1);
    CHECK(one.stop_calls == 0);
    CHECK(single.entries[0].result == BatchResult::Queued);
    CHECK(call_rows(one).at(1).result == "success");
}

TEST_CASE("run_batch: a stop signal that throws reads as stopping",
          "[outbound_batch][outbound_stopping]") {
    Rig rig;
    rig.stop_answer = []() -> bool { throw std::runtime_error("signal went away"); };
    const auto out = rig.run(batch_of(4));
    CHECK(rig.seen.size() == 1);
    CHECK_FALSE(out.call_error.has_value());
    CHECK(results_of(out) == std::vector<BatchResult>{BatchResult::Queued,
                                                      BatchResult::NotAttempted,
                                                      BatchResult::NotAttempted,
                                                      BatchResult::NotAttempted});
    for (std::size_t i = 1; i < 4; ++i)
        CHECK(out.entries[i].reason == "server_stopping");
    CHECK(call_rows(rig).at(1).detail ==
          "items=4 queued=1 existing=0 refused=0 not_attempted=3 unknown=0 "
          "stopped=server_stopping at=2/4");
    // The text of the exception is shown nowhere.
    CHECK(batch_view(out).dump().find("went away") == std::string::npos);
    for (const auto& row : rig.rows)
        CHECK(row.detail.find("went away") == std::string::npos);
}

TEST_CASE("run_batch: a stopping server wins over an elapsed time limit",
          "[outbound_batch][outbound_stopping]") {
    Rig rig;
    rig.cost = 20s; // past the 15 seconds after the first item
    rig.stop_answer = [] { return true; };
    const auto out = rig.run(batch_of(3));
    CHECK(rig.seen.size() == 1);
    CHECK(out.entries[1].reason == "server_stopping");
    CHECK(out.entries[2].reason == "server_stopping");
    CHECK(call_rows(rig).at(1).detail.ends_with(" stopped=server_stopping at=2/3"));
    // Without the signal, the same clock gives the time limit.
    Rig timed;
    timed.cost = 20s;
    const auto late = timed.run(batch_of(3));
    CHECK(late.entries[1].reason == kBatchTimeLimitReason);
}

TEST_CASE("run_batch: an unset stop signal answers an Unavailable call with no submit and no row",
          "[outbound_batch][outbound_stopping]") {
    Rig rig;
    rig.wire_stopping = false;
    const auto out = rig.run(batch_of(3));
    REQUIRE(out.call_error.has_value());
    CHECK(*out.call_error == Err::Unavailable);
    CHECK(rig.seen.empty());
    CHECK(rig.rows.empty());
    CHECK(rig.order.empty());
    CHECK(out.entries.size() == 3);
    CHECK(out.count(BatchResult::NotAttempted) == 3);
}

TEST_CASE("run_batch: the closing row says why and where a batch stopped, and only then",
          "[outbound_batch][outbound_stopping]") {
    // The time limit: item 1 takes 20 seconds, so the batch stops before item 2.
    Rig timed;
    timed.cost = 20s;
    timed.run(batch_of(4));
    CHECK(call_rows(timed).at(1).detail ==
          "items=4 queued=1 existing=0 refused=0 not_attempted=3 unknown=0 "
          "stopped=batch_time_limit at=2/4");
    // A server fault at item 3 names item 3.
    Rig fault;
    fault.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 2)
            return std::unexpected(Err::Busy);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    fault.run(batch_of(5));
    CHECK(call_rows(fault).at(1).detail ==
          "items=5 queued=2 existing=0 refused=0 not_attempted=3 unknown=0 stopped=busy at=3/5");
    // A server fault at item 1 names item 1.
    Rig first;
    first.answer = [](std::size_t) -> std::expected<Accepted, RequestError> {
        return std::unexpected(Err::QueueFull);
    };
    first.run(batch_of(3));
    CHECK(call_rows(first).at(1).detail ==
          "items=3 queued=0 existing=0 refused=0 not_attempted=3 unknown=0 "
          "stopped=queue_full at=1/3");
    // A lost commit names the item whose commit was lost, which is counted unknown.
    Rig lost;
    lost.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 2)
            return std::unexpected(Err::OutcomeUnknown);
        return Accepted{"r", RequestState::Pending, false, true};
    };
    lost.run(batch_of(4));
    CHECK(call_rows(lost).at(1).detail ==
          "items=4 queued=2 existing=0 refused=0 not_attempted=1 unknown=1 "
          "stopped=outcome_unknown at=3/4");
    // A batch that ran to its end says nothing of a stop.
    Rig done;
    done.run(batch_of(3));
    CHECK(call_rows(done).at(1).result == "success");
    CHECK(call_rows(done).at(1).detail.find("stopped=") == std::string::npos);
    // Neither does one with only refused and held items: they are answered item by item.
    BatchArguments held;
    held.items.push_back(args_of(1, 7, "k"));
    held.items.push_back(args_of(2, 7, "k"));
    held.items.push_back(args_of(3, 7, std::nullopt));
    Rig refused;
    refused.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 0)
            return std::unexpected(Err::ConnectionPaused);
        return std::unexpected(Err::UnknownConnection);
    };
    refused.run(held);
    CHECK(call_rows(refused).at(1).result == "failure");
    CHECK(call_rows(refused).at(1).detail ==
          "items=3 queued=0 existing=0 refused=2 not_attempted=1 unknown=0");
    CHECK(call_rows(refused).at(1).detail.find("stopped=") == std::string::npos);
}

TEST_CASE("run_batch: an item held for its ordering key is not a stop, a later server fault is",
          "[outbound_batch][outbound_stopping]") {
    BatchArguments batch;
    batch.items.push_back(args_of(1, 7, "k"));
    batch.items.push_back(args_of(2, 7, "k"));
    batch.items.push_back(args_of(3, 7, std::nullopt));
    batch.items.push_back(args_of(4, 7, std::nullopt));
    Rig rig;
    rig.answer = [](std::size_t i) -> std::expected<Accepted, RequestError> {
        if (i == 0)
            return std::unexpected(Err::ConnectionPaused);
        if (i == 1)
            return std::unexpected(Err::DbError); // item 3: the held item 2 was never submitted
        return Accepted{"r", RequestState::Pending, false, true};
    };
    const auto out = rig.run(batch);
    CHECK(rig.seen.size() == 2);
    CHECK(out.entries[1].reason == kBatchEarlierItemReason);
    // The held item (2) did not set the stop; the fault at item 3 did.
    CHECK(call_rows(rig).at(1).detail.ends_with(
        " stopped=" + std::string{request_error_name(Err::DbError)} + " at=3/4"));
    CHECK(call_rows(rig).at(1).detail.find("earlier_item_not_queued") == std::string::npos);
}

TEST_CASE("run_batch: a first item that meets a server fault is a call error, and says whether "
          "the closing row was stored",
          "[outbound_batch][outbound_stopping]") {
    for (const Err e : {Err::Busy, Err::QueueFull, Err::OutcomeUnknown}) {
        INFO(request_error_name(e));
        Rig rig;
        rig.answer = [e](std::size_t) -> std::expected<Accepted, RequestError> {
            return std::unexpected(e);
        };
        rig.audit_answer = [](const SubmitAuditRow& row) { return row.result == "attempted"; };
        const auto out = rig.run(batch_of(3));
        REQUIRE(out.call_error.has_value());
        CHECK(*out.call_error == e);
        CHECK_FALSE(out.audit_persisted);
        CHECK(rig.seen.size() == 1);
        // The closing row was tried, and it names the stop.
        REQUIRE(rig.rows.size() == 2);
        CHECK(rig.rows[1].result == "failure");
        CHECK(rig.rows[1].detail.ends_with(
            " stopped=" + std::string{request_error_name(e)} + " at=1/3"));
        // With the closing row stored, the same call error says the trail is whole.
        Rig stored;
        stored.answer = rig.answer;
        const auto whole = stored.run(batch_of(3));
        REQUIRE(whole.call_error.has_value());
        CHECK(*whole.call_error == e);
        CHECK(whole.audit_persisted);
    }
}

// --- the answer ----------------------------------------------------------------------------------

TEST_CASE("batch_view: counts, one entry per item in order, and the fields of each result",
          "[outbound_batch]") {
    BatchOutcome out;
    out.entries.resize(5);
    out.entries[0].result = BatchResult::Queued;
    out.entries[0].request_id = "req-1";
    out.entries[0].state = RequestState::Pending;
    out.entries[1].result = BatchResult::Existing;
    out.entries[1].request_id = "req-2";
    out.entries[1].state = RequestState::Delivered;
    out.entries[2].result = BatchResult::Refused;
    out.entries[2].reason = "connection_paused";
    out.entries[2].message = "the connection is paused";
    out.entries[2].remediation = "resume the connection";
    out.entries[3].result = BatchResult::NotAttempted;
    out.entries[3].reason = "queue_full";
    out.entries[3].retry_after_ms = 30000;
    out.entries[4].result = BatchResult::Unknown;
    out.entries[4].reason = "outcome_unknown";
    out.entries[4].message = "the commit may not have happened";
    out.entries[4].remediation = "send again with the same caller key";
    const json v = batch_view(out);
    CHECK(v.at("queued") == 1);
    CHECK(v.at("existing") == 1);
    CHECK(v.at("refused") == 1);
    CHECK(v.at("not_attempted") == 1);
    CHECK(v.at("unknown") == 1);
    CHECK_FALSE(v.contains("audit_persisted"));
    const auto& items = v.at("items");
    REQUIRE(items.size() == 5);
    CHECK(items[0] == json{{"result", "queued"}, {"request_id", "req-1"}, {"state", "pending"}});
    CHECK(items[1] ==
          json{{"result", "existing"}, {"request_id", "req-2"}, {"state", "delivered"}});
    CHECK(items[2] == json{{"result", "refused"},
                           {"reason", "connection_paused"},
                           {"message", "the connection is paused"},
                           {"remediation", "resume the connection"}});
    CHECK(items[3] ==
          json{{"result", "not_attempted"}, {"reason", "queue_full"}, {"retry_after_ms", 30000}});
    CHECK(items[4] == json{{"result", "unknown"},
                           {"reason", "outcome_unknown"},
                           {"message", "the commit may not have happened"},
                           {"remediation", "send again with the same caller key"}});
}

TEST_CASE("batch_view: a hint appears only when waiting helps, a remediation only when there is "
          "one, and audit_persisted only when false",
          "[outbound_batch]") {
    BatchOutcome out;
    out.entries.resize(2);
    out.entries[0].result = BatchResult::NotAttempted;
    out.entries[0].reason = "batch_time_limit";
    out.entries[1].result = BatchResult::Refused;
    out.entries[1].reason = "bad_variables";
    out.entries[1].message = "a variable is wrong";
    const json v = batch_view(out);
    CHECK_FALSE(v.at("items")[0].contains("retry_after_ms"));
    CHECK_FALSE(v.at("items")[1].contains("remediation"));
    out.audit_persisted = false;
    CHECK(batch_view(out).at("audit_persisted") == false);
}

// --- Postgres: the service over the real request store -----------------------------------------

namespace {

using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

void setup_template(const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OutboundRequestStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("outboundbatch template: store failed to migrate");
}

yuzu::test::PgTestTemplate batch_tpl{"outboundbatch", &setup_template};

std::string query(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE(res.ok());
    std::string out;
    for (int i = 0; i < PQntuples(res.get()); ++i)
        out += std::string{i ? "\n" : ""} + PQgetvalue(res.get(), i, 0);
    return out;
}

/// `n` pending requests of `submitter`, inserted by SQL.
std::string bulk_insert(std::int64_t n, const std::string& submitter) {
    return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
           "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
           "body_bytes, state, expires_at) SELECT 1, 'p', 1, decode(repeat('00', 32), 'hex'), 'd', "
           "'" +
           submitter +
           "', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), '\\x00', 1, "
           "'pending', now() + interval '1 day' FROM generate_series(1, " +
           std::to_string(n) + ")";
}

/// The backend of the service over the real request store; the connection is a fixed one.
class RealBackend final : public SubmitBackend {
public:
    explicit RealBackend(OutboundRequestStore& store) : store_(store) {}
    bool open() const override { return store_.is_open(); }
    std::expected<Connection, ConnectionError> connection(std::int64_t id) const override {
        return yuzu::test::request_connection(id);
    }
    std::expected<EnqueueOutcome, RequestError> enqueue(const NewRequest& r) override {
        return store_.enqueue(r);
    }
    std::expected<std::optional<KeyHit>, RequestError>
    find_by_key(const Sha256Digest& ns, std::string_view key) const override {
        return store_.find_by_key(ns, key);
    }
    std::expected<bool, RequestError> has_room(std::string_view submitter, std::int64_t bytes,
                                               std::int64_t requests) const override {
        return store_.has_room(submitter, bytes, requests);
    }
    std::expected<bool, RequestError> mark_submit_audit_written(std::string_view id) override {
        return store_.mark_submit_audit_written(id);
    }

private:
    OutboundRequestStore& store_;
};

/// A real database, store and service, with the audit rows kept.
struct PgRig {
    yuzu::test::PostgresTestDb& db;
    std::optional<PgPool> pool;
    std::unique_ptr<OutboundRequestStore> store;
    DefinitionCatalogue catalogue = yuzu::test::request_catalogue();
    std::unique_ptr<RealBackend> backend;
    std::vector<SubmitAuditRow> rows;
    std::unique_ptr<OutboundEnqueueService> service;
    /// Replaces the clock of the runner; unset, the steady clock.
    std::function<std::chrono::steady_clock::time_point()> clock;
    std::function<bool()> stop_answer; ///< what the stop signal answers; unset: not stopping

    explicit PgRig(yuzu::test::PostgresTestDb& database) : db(database) {
        pool.emplace(PgPool::Options{.conninfo = db.dsn(), .size = 4});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundRequestStore>(*pool);
        REQUIRE(store->is_open());
        backend = std::make_unique<RealBackend>(*store);
        service = std::make_unique<OutboundEnqueueService>(*backend, catalogue,
                                                           [this](const SubmitAuditRow& row) {
                                                               rows.push_back(row);
                                                               return true;
                                                           });
    }
    std::string value(const std::string& sql) const { return query(db.dsn(), sql); }
    [[nodiscard]] BatchPorts ports() {
        BatchPorts p;
        p.submit = [this](const SubmitRequest& r) {
            return service->submit(r);
        };
        p.audit = [this](const SubmitAuditRow& r) {
            return service->write_batch_row(r);
        };
        p.now = [this] {
            return clock ? clock() : std::chrono::steady_clock::now();
        };
        p.stopping = [this] {
            return stop_answer ? stop_answer() : false;
        };
        return p;
    }
    BatchOutcome run(const BatchArguments& batch) {
        return run_batch(batch, 1h, caller_of(), ports());
    }
};

} // namespace

TEST_CASE("batch[pg]: sending the same batch again after a stop queues each item exactly once",
          "[pg][outbound_batch]") {
    YUZU_REQUIRE_PG_DB_TPL(database, batch_tpl);
    PgRig rig{database};
    // The submitter has room for two more requests, so the third item meets a full queue.
    rig.value(bulk_insert(kMaxQueuedPerSubmitter - 2, "alice"));
    const auto batch = batch_of(5);
    const auto first = rig.run(batch);
    CHECK_FALSE(first.call_error.has_value());
    CHECK(results_of(first) == std::vector<BatchResult>{BatchResult::Queued, BatchResult::Queued,
                                                        BatchResult::NotAttempted,
                                                        BatchResult::NotAttempted,
                                                        BatchResult::NotAttempted});
    CHECK(first.entries[2].reason == request_error_name(Err::QueueFull));
    CHECK(first.entries[2].retry_after_ms == 30000);
    CHECK(rig.value("SELECT count(*) FROM outbound_request_store.request WHERE caller_key IS NOT "
                    "NULL") == "2");
    // Room again: the stored items answer existing and the rest are queued.
    rig.value("DELETE FROM outbound_request_store.request WHERE caller_key IS NULL");
    const auto second = rig.run(batch);
    CHECK_FALSE(second.call_error.has_value());
    CHECK(results_of(second) == std::vector<BatchResult>{BatchResult::Existing,
                                                         BatchResult::Existing, BatchResult::Queued,
                                                         BatchResult::Queued, BatchResult::Queued});
    CHECK(second.entries[0].request_id == first.entries[0].request_id);
    CHECK(second.entries[1].request_id == first.entries[1].request_id);
    CHECK(rig.value("SELECT count(*) FROM outbound_request_store.request") == "5");
    // A third send changes nothing.
    const auto third = rig.run(batch);
    CHECK(third.count(BatchResult::Existing) == 5);
    CHECK(rig.value("SELECT count(*) FROM outbound_request_store.request") == "5");
}

TEST_CASE("batch[pg]: a stored batch sent again with a clock that runs out answers the stored "
          "items and queues nothing twice",
          "[pg][outbound_batch][outbound_stopping]") {
    YUZU_REQUIRE_PG_DB_TPL(database, batch_tpl);
    PgRig rig{database};
    const auto batch = batch_of(5);
    const auto first = rig.run(batch);
    REQUIRE(first.count(BatchResult::Queued) == 5);
    CHECK(rig.value("SELECT count(*) FROM outbound_request_store.request") == "5");

    // The clock reads the start, then the checks before items 2 and 3, and is then past the limit.
    const auto t0 = std::chrono::steady_clock::now();
    int reads = 0;
    rig.clock = [&] {
        return ++reads <= 3 ? t0 : t0 + kBatchTimeLimit + 1s;
    };
    const auto second = rig.run(batch);
    CHECK_FALSE(second.call_error.has_value());
    CHECK(results_of(second) ==
          std::vector<BatchResult>{BatchResult::Existing, BatchResult::Existing,
                                   BatchResult::Existing, BatchResult::NotAttempted,
                                   BatchResult::NotAttempted});
    for (std::size_t i = 0; i < 3; ++i)
        CHECK(second.entries[i].request_id == first.entries[i].request_id);
    for (std::size_t i = 3; i < 5; ++i) {
        CHECK(second.entries[i].reason == kBatchTimeLimitReason);
        CHECK(second.entries[i].retry_after_ms < 0);
    }
    // One request for each item.
    CHECK(rig.value("SELECT count(*) FROM outbound_request_store.request") == "5");
    CHECK(rig.value("SELECT count(DISTINCT caller_key) FROM outbound_request_store.request") ==
          "5");
    // The closing row of the second call names the stop.
    SubmitAuditRow closing;
    for (const auto& r : rig.rows)
        if (r.action == kBatchAuditAction && r.result == "failure")
            closing = r;
    CHECK(closing.detail == "items=5 queued=0 existing=3 refused=0 not_attempted=2 unknown=0 "
                            "stopped=batch_time_limit at=4/5");

    // A stopping server does the same through the real service.
    rig.clock = nullptr;
    int asks = 0;
    rig.stop_answer = [&] { return ++asks >= 2; };
    const auto third = rig.run(batch);
    CHECK(results_of(third) ==
          std::vector<BatchResult>{BatchResult::Existing, BatchResult::Existing,
                                   BatchResult::NotAttempted, BatchResult::NotAttempted,
                                   BatchResult::NotAttempted});
    CHECK(third.entries[2].reason == kBatchServerStoppingReason);
    CHECK(rig.value("SELECT count(*) FROM outbound_request_store.request") == "5");
}

TEST_CASE("batch[pg]: the queue holds the items in list order", "[pg][outbound_batch]") {
    YUZU_REQUIRE_PG_DB_TPL(database, batch_tpl);
    PgRig rig{database};
    BatchArguments batch;
    for (int i = 1; i <= 8; ++i)
        batch.items.push_back(args_of(i, 7, std::string{"k"} + std::to_string(i % 2)));
    const auto out = rig.run(batch);
    REQUIRE(out.count(BatchResult::Queued) == 8);
    std::string expected;
    for (const auto& e : out.entries)
        expected += std::string{expected.empty() ? "" : "\n"} + e.request_id;
    CHECK(rig.value("SELECT id::text FROM outbound_request_store.request ORDER BY ordering_seq") ==
          expected);
    CHECK(rig.value("SELECT id::text FROM outbound_request_store.request ORDER BY created_at, "
                    "ordering_seq") == expected);
}

TEST_CASE("batch[pg]: a submitter with room for 3 of 5 gets 3 queued and the rest named",
          "[pg][outbound_batch]") {
    YUZU_REQUIRE_PG_DB_TPL(database, batch_tpl);
    PgRig rig{database};
    rig.value(bulk_insert(kMaxQueuedPerSubmitter - 3, "alice"));
    CHECK(rig.service->room_for("alice", 5, 3).value());
    CHECK(error_of(rig.service->room_for("alice", 5, 5)) == Err::QueueFull);
    const auto out = rig.run(batch_of(5));
    CHECK(out.count(BatchResult::Queued) == 3);
    CHECK(out.count(BatchResult::NotAttempted) == 2);
    CHECK(out.entries[3].reason == request_error_name(Err::QueueFull));
    CHECK(out.entries[4].reason == request_error_name(Err::QueueFull));
    CHECK(rig.value("SELECT count(*) FROM outbound_request_store.request WHERE submitter = "
                    "'alice' AND caller_key IS NOT NULL") == "3");
    // The call's own rows and each item's rows are all stored: two rows for each of the three
    // queued items and two for the fourth, which the store refused.
    CHECK(out.audit_persisted);
    std::size_t item_rows = 0;
    for (const auto& r : rig.rows)
        if (r.detail.find(" item=") != std::string::npos)
            ++item_rows;
    CHECK(item_rows == 8);
}

TEST_CASE("batch[pg]: the production backend asks the store for room for the whole count",
          "[pg][outbound_batch]") {
    yuzu::test::AdminStoreFixture f;
    OutboundRequestStore requests{*f.pool};
    REQUIRE(requests.is_open());
    query(f.db->dsn(), bulk_insert(kMaxQueuedPerSubmitter - 3, "alice"));
    StoreSubmitBackend backend{requests, *f.store};
    CHECK(backend.has_room("alice", 3, 3).value());
    CHECK(error_of(backend.has_room("alice", 4, 4)) == Err::QueueFull);
    CHECK(backend.has_room("bob", 5, 5).value());
}
