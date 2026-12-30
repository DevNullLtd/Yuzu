/**
 * test_outbound_submit_batch_ticket.cpp -- the approval ticket of `submit_outbound_request_batch`:
 * the subject an approver reads, what its binding covers, and the checks the approval gate makes
 * before it mints or consumes a ticket (outbound_submit_batch_ticket.hpp). Pure: the enqueue
 * service is a fake port, no database.
 */
#include "outbound_submit_batch_ticket.hpp"
#include "outbound_submit_common.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include "test_json_schema_subset.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace ob = yuzu::server::outbound;
using json = nlohmann::json;
using namespace std::chrono_literals;

namespace {

constexpr const char* kValueMarker = "VALUE-MARKER";
constexpr const char* kKeyMarker = "KEY-MARKER";
constexpr const char* kOrderMarker = "ORDER-MARKER";

ob::Sha256Digest digest_of(std::uint8_t first) {
    ob::Sha256Digest d{};
    d[0] = first;
    d[31] = 0x5a;
    return d;
}

json item_json(int n) {
    return {{"connection_id", 7},
            {"pack", "fixture"},
            {"definition_id", "create_ticket"},
            {"variables",
             {{"summary", std::string{kValueMarker} + "-" + std::to_string(n)}, {"priority", "2"}}},
            {"caller_key", std::string{kKeyMarker} + "-" + std::to_string(n)}};
}

json batch_json(int count) {
    json items = json::array();
    for (int i = 1; i <= count; ++i)
        items.push_back(item_json(i));
    return {{"items", items}};
}

ob::BatchArguments parsed(const json& call) {
    const auto batch = ob::parse_batch(call, ob::kMcpBatchLimits);
    REQUIRE(batch.has_value());
    return *batch;
}

std::vector<ob::Sha256Digest> digests_for(std::size_t count) {
    std::vector<ob::Sha256Digest> out;
    for (std::size_t i = 0; i < count; ++i)
        out.push_back(digest_of(static_cast<std::uint8_t>(i + 1)));
    return out;
}

std::string subject_of(const ob::BatchArguments& batch) {
    const auto subject = ob::build_batch_ticket_subject(batch, digests_for(batch.items.size()));
    REQUIRE(subject.has_value());
    return *subject;
}

/// The last line of a subject, the binding.
std::string binding_of(const std::string& subject) {
    const auto at = subject.rfind("\nbinding: ");
    REQUIRE(at != std::string::npos);
    return subject.substr(at + 1);
}

/// A fake of the two ports of the gate: counts and records its calls, answers what the test sets.
struct FakePorts {
    int dry_calls = 0;
    int room_calls = 0;
    std::vector<ob::SubmitRequest> seen;
    std::map<int, ob::RequestError> dry_error; // by call number, from 1
    std::map<int, ob::KeyMatch> existing;      // by call number, from 1
    std::map<int, std::int32_t> body_bytes;    // by call number, default 100
    std::optional<ob::RequestError> room_error;
    std::int64_t room_bytes = -1;
    std::int64_t room_requests = -1;
    std::string room_submitter;
    bool throws = false;
    bool wire_room = true;
    bool wire_dry = true;
    bool wire_stopping = true;
    int stop_calls = 0;       ///< how often the stop signal was asked
    int stop_from_ask = 0;    ///< the stop signal says yes from this ask on (from 1); 0: never
    bool stop_throws = false; ///< the stop signal throws

    ob::OutboundRequestPorts ports() {
        ob::OutboundRequestPorts p;
        if (wire_dry)
            p.dry_run = [this](const ob::SubmitRequest& r)
                -> std::expected<ob::DryRunResult, ob::RequestError> {
                ++dry_calls;
                seen.push_back(r);
                if (throws)
                    throw std::runtime_error("port threw");
                if (const auto it = dry_error.find(dry_calls); it != dry_error.end())
                    return std::unexpected(it->second);
                ob::DryRunResult out;
                out.payload_digest = digest_of(static_cast<std::uint8_t>(dry_calls));
                out.body_bytes = body_bytes.contains(dry_calls) ? body_bytes[dry_calls] : 100;
                if (const auto it = existing.find(dry_calls); it != existing.end())
                    out.existing = it->second;
                return out;
            };
        if (wire_room)
            p.batch_room = [this](std::string_view submitter, std::int64_t bytes,
                                  std::int64_t requests) -> std::expected<bool, ob::RequestError> {
                ++room_calls;
                room_submitter = std::string{submitter};
                room_bytes = bytes;
                room_requests = requests;
                if (room_error)
                    return std::unexpected(*room_error);
                return true;
            };
        if (wire_stopping)
            p.stopping = [this]() -> bool {
                ++stop_calls;
                if (stop_throws)
                    throw std::runtime_error("stop signal threw");
                return stop_from_ask > 0 && stop_calls >= stop_from_ask;
            };
        return p;
    }
};

const ob::GateRefusal& refusal_of(const ob::BatchGateResult& r) {
    REQUIRE(std::holds_alternative<ob::GateRefusal>(r));
    return std::get<ob::GateRefusal>(r);
}

} // namespace

// ---- the subject -----------------------------------------------------------------------------

TEST_CASE("batch ticket: the subject has its own header, so neither ticket is taken for the other",
          "[outbound_submit_batch_ticket]") {
    const auto subject = subject_of(parsed(batch_json(2)));
    CHECK(subject.starts_with(ob::kBatchSubjectHeader));
    CHECK(ob::is_batch_subject(subject));
    CHECK_FALSE(ob::is_submit_subject(subject));
    // A stored ticket of the single tool is not a batch ticket.
    CHECK_FALSE(ob::is_batch_subject(std::string{ob::kSubjectHeader} + "\nconnection_id: 3"));
    CHECK(ob::is_submit_subject(std::string{ob::kSubjectHeader} + "\nconnection_id: 3"));
}

TEST_CASE(
    "batch ticket: the subject shows the count, the lifetime and each item's names and lengths",
    "[outbound_submit_batch_ticket]") {
    auto call = batch_json(2);
    call["ttl_seconds"] = 3600;
    call["items"][1]["ordering_key"] = std::string{kOrderMarker};
    const auto subject = subject_of(parsed(call));
    CHECK(subject.find("items: 2") != std::string::npos);
    CHECK(subject.find("ttl_seconds: 3600") != std::string::npos);
    CHECK(subject.find("connection_id: 7") != std::string::npos);
    CHECK(subject.find("pack: fixture") != std::string::npos);
    CHECK(subject.find("definition_id: create_ticket") != std::string::npos);
    // "VALUE-MARKER-1" is 14 bytes, "2" is 1.
    CHECK(subject.find("summary: 14 bytes") != std::string::npos);
    CHECK(subject.find("priority: 1 bytes") != std::string::npos);
    CHECK(subject.find("payload_digest: " + ob::to_hex(digest_of(1))) != std::string::npos);
    CHECK(subject.find("payload_digest: " + ob::to_hex(digest_of(2))) != std::string::npos);
    // Exactly one item has an ordering key, and the subject says only that it has one.
    std::size_t ordered = 0;
    for (auto at = subject.find("ordering_key: present"); at != std::string::npos;
         at = subject.find("ordering_key: present", at + 1))
        ++ordered;
    CHECK(ordered == 1);
}

TEST_CASE("batch ticket: no variable value, caller key or ordering key reaches the subject",
          "[outbound_submit_batch_ticket][security]") {
    auto call = batch_json(3);
    call["items"][0]["ordering_key"] = std::string{kOrderMarker};
    const auto subject = subject_of(parsed(call));
    for (const char* needle : {kValueMarker, kKeyMarker, kOrderMarker}) {
        INFO(needle);
        CHECK(subject.find(needle) == std::string::npos);
    }
}

TEST_CASE("batch ticket: the subject is the same text for the same call, and ends in the binding",
          "[outbound_submit_batch_ticket]") {
    const auto a = subject_of(parsed(batch_json(3)));
    const auto b = subject_of(parsed(batch_json(3)));
    CHECK(a == b);
    CHECK(binding_of(a).size() == std::string{"binding: "}.size() + 64);
}

TEST_CASE("batch ticket: a variable name is folded to one line of ASCII and cut when long",
          "[outbound_submit_batch_ticket]") {
    auto batch = parsed(batch_json(1));
    batch.items[0].variables.clear();
    batch.items[0].variables.emplace(std::string{"tab\there\nnew\xc3\xa9"}, "x");
    batch.items[0].variables.emplace(std::string(100, 'n'), "y");
    const auto subject = subject_of(batch);
    CHECK(subject.find("tab_here_new__: 1 bytes") != std::string::npos);
    CHECK(subject.find(std::string(ob::kSubjectNameClip, 'n') + "...: 1 bytes") !=
          std::string::npos);
    CHECK(subject.find(std::string(ob::kSubjectNameClip + 1, 'n')) == std::string::npos);
    for (const char c : subject)
        CHECK((c == '\n' ||
               (static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) < 0x7f)));
}

TEST_CASE("batch ticket: no subject when the digests do not match the items",
          "[outbound_submit_batch_ticket]") {
    const auto batch = parsed(batch_json(3));
    CHECK_FALSE(ob::build_batch_ticket_subject(batch, digests_for(2)).has_value());
    CHECK_FALSE(ob::build_batch_ticket_subject(batch, digests_for(4)).has_value());
    CHECK_FALSE(ob::build_batch_ticket_subject(batch, {}).has_value());
    CHECK(ob::build_batch_ticket_subject(batch, digests_for(3)).has_value());
}

// ---- the binding -----------------------------------------------------------------------------

TEST_CASE("batch ticket: a change to any item, key, order, count or lifetime changes the binding",
          "[outbound_submit_batch_ticket][security]") {
    const auto base_batch = parsed(batch_json(3));
    const auto base = binding_of(subject_of(base_batch));

    SECTION("a payload digest of one item") {
        auto digests = digests_for(3);
        digests[1][5] ^= 1;
        const auto s = ob::build_batch_ticket_subject(base_batch, digests);
        REQUIRE(s.has_value());
        CHECK(binding_of(*s) != base);
    }
    SECTION("the caller key of one item, the digest being the same") {
        auto batch = base_batch;
        batch.items[2].caller_key = "ANOTHER-KEY";
        CHECK(binding_of(subject_of(batch)) != base);
    }
    SECTION("an ordering key added, changed or removed") {
        auto added = base_batch;
        added.items[0].ordering_key = "record-a";
        const auto with_key = binding_of(subject_of(added));
        CHECK(with_key != base);
        auto changed = added;
        changed.items[0].ordering_key = "record-b";
        CHECK(binding_of(subject_of(changed)) != with_key);
        auto moved = base_batch;
        moved.items[1].ordering_key = "record-a";
        CHECK(binding_of(subject_of(moved)) != with_key);
        CHECK(binding_of(subject_of(base_batch)) == base);
    }
    SECTION("the order of the items") {
        auto swapped = base_batch;
        std::swap(swapped.items[0].caller_key, swapped.items[1].caller_key);
        CHECK(binding_of(subject_of(swapped)) != base);
    }
    SECTION("the number of items") {
        const auto fewer = parsed(batch_json(2));
        CHECK(binding_of(subject_of(fewer)) != base);
    }
    SECTION("the lifetime") {
        auto call = batch_json(3);
        call["ttl_seconds"] = 60;
        CHECK(binding_of(subject_of(parsed(call))) != base);
        auto explicit_default = batch_json(3);
        explicit_default["ttl_seconds"] = ob::kMcpMaxTtl.count();
        CHECK(binding_of(subject_of(parsed(explicit_default))) == base);
    }
    SECTION("where a field ends: the fields are length-prefixed") {
        auto a = base_batch;
        auto b = base_batch;
        a.items[0].caller_key = "ab";
        a.items[1].caller_key = "c";
        b.items[0].caller_key = "a";
        b.items[1].caller_key = "bc";
        CHECK(binding_of(subject_of(a)) != binding_of(subject_of(b)));
    }
    SECTION("the approval_id of the call is not part of the binding") {
        auto call = batch_json(3);
        call["approval_id"] = "abc123";
        CHECK(binding_of(subject_of(parsed(call))) == base);
    }
}

// ---- the gate --------------------------------------------------------------------------------

TEST_CASE("batch gate: a port that is not wired refuses, and nothing is called",
          "[outbound_submit_batch_ticket]") {
    for (const char* unwired : {"dry_run", "batch_room", "stopping"}) {
        INFO(unwired);
        FakePorts f;
        f.wire_dry = std::string{unwired} != "dry_run";
        f.wire_room = std::string{unwired} != "batch_room";
        f.wire_stopping = std::string{unwired} != "stopping";
        const auto r = ob::evaluate_batch_gate(batch_json(2), "alice", f.ports());
        const auto& refusal = refusal_of(r);
        CHECK(refusal.code == ob::GateCode::Internal);
        CHECK(refusal.reason == "not_wired");
        CHECK_FALSE(refusal.caller_fault);
        CHECK(f.dry_calls == 0);
        CHECK(f.room_calls == 0);
        CHECK(f.stop_calls == 0);
    }
}

TEST_CASE("batch gate: a federated principal is refused before the arguments are read",
          "[outbound_submit_batch_ticket]") {
    for (const char* who : {"oidc:https://idp.example/u1", "saml:alice", "engine:worker"}) {
        INFO(who);
        FakePorts f;
        // The arguments are not a batch: the principal is refused first, not the arguments.
        const auto r = ob::evaluate_batch_gate(json{{"items", "not a list"}}, who, f.ports());
        const auto& refusal = refusal_of(r);
        CHECK(refusal.code == ob::GateCode::PermissionDenied);
        CHECK(refusal.reason == std::string{ob::kFederatedReason});
        CHECK(refusal.caller_fault);
        CHECK(f.dry_calls == 0);
    }
}

TEST_CASE(
    "batch gate: arguments that are not a batch are refused with a fixed reason and read nothing",
    "[outbound_submit_batch_ticket]") {
    struct Row {
        json call;
        std::string reason;
        std::string message_starts;
    };
    auto too_many = batch_json(26);
    auto duplicate = batch_json(3);
    duplicate["items"][2]["caller_key"] = duplicate["items"][0]["caller_key"];
    auto bad_item = batch_json(3);
    bad_item["items"][1].erase("caller_key");
    auto item_ttl = batch_json(2);
    item_ttl["items"][0]["ttl_seconds"] = 60;
    auto too_long_ttl = batch_json(2);
    too_long_ttl["ttl_seconds"] = 86401;
    // "*": the token is the shape parser's, and only that it is fixed text is pinned here.
    const std::vector<Row> rows = {
        {json::object(), "*", ""},
        {json{{"items", json::array()}}, "*", ""},
        {too_many, std::string{ob::kBatchTooManyItemsReason}, ""},
        {duplicate, std::string{ob::kBatchDuplicateKeyReason}, "item 3: "},
        {bad_item, "*", "item 2: "},
        {item_ttl, "*", "item 1: "},
        {too_long_ttl, "*", ""},
    };
    for (const auto& row : rows) {
        INFO(row.reason);
        FakePorts f;
        const auto r = ob::evaluate_batch_gate(row.call, "alice", f.ports());
        const auto& refusal = refusal_of(r);
        CHECK(refusal.code == ob::GateCode::InvalidParams);
        CHECK(refusal.caller_fault);
        CHECK_FALSE(refusal.reason.empty());
        if (row.reason != "*")
            CHECK(refusal.reason == row.reason);
        CHECK(refusal.message.starts_with(row.message_starts));
        CHECK(refusal.remediation.find("no approval was created or consumed") != std::string::npos);
        for (const char* needle : {kValueMarker, kKeyMarker})
            CHECK(refusal.message.find(needle) == std::string::npos);
        CHECK(f.dry_calls == 0);
        CHECK(f.room_calls == 0);
    }
}

TEST_CASE("batch gate: 25 items proceed and 26 are refused", "[outbound_submit_batch_ticket]") {
    FakePorts f;
    CHECK(std::holds_alternative<ob::GateProceed>(
        ob::evaluate_batch_gate(batch_json(25), "alice", f.ports())));
    FakePorts g;
    const auto r = ob::evaluate_batch_gate(batch_json(26), "alice", g.ports());
    CHECK(refusal_of(r).reason == std::string{ob::kBatchTooManyItemsReason});
}

TEST_CASE("batch gate: every item is dry-run for the principal, with the batch's lifetime",
          "[outbound_submit_batch_ticket]") {
    FakePorts f;
    const auto r = ob::evaluate_batch_gate(batch_json(4), "alice", f.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    REQUIRE(f.dry_calls == 4);
    for (std::size_t i = 0; i < f.seen.size(); ++i) {
        CHECK(f.seen[i].submitter == "alice");
        CHECK(f.seen[i].caller_key == std::string{kKeyMarker} + "-" + std::to_string(i + 1));
        CHECK(f.seen[i].ttl == ob::kMcpMaxTtl);
        CHECK(f.seen[i].surface == ob::SubmitSurface::Mcp);
    }
    // The subject is the one the builder gives for the digests the dry runs returned.
    const auto expected = ob::build_batch_ticket_subject(parsed(batch_json(4)), digests_for(4));
    REQUIRE(expected.has_value());
    CHECK(std::get<ob::GateProceed>(r).subject == *expected);

    FakePorts g;
    auto call = batch_json(2);
    call["ttl_seconds"] = 90;
    REQUIRE(
        std::holds_alternative<ob::GateProceed>(ob::evaluate_batch_gate(call, "alice", g.ports())));
    for (const auto& seen : g.seen)
        CHECK(seen.ttl == 90s);
}

TEST_CASE(
    "batch gate: the first refused item refuses the call, is named, and the rest are not read",
    "[outbound_submit_batch_ticket]") {
    using E = ob::RequestError;
    struct Row {
        E error;
        ob::GateCode code;
        bool caller_fault;
        std::int64_t retry_ms; // -1: none
    };
    const Row rows[] = {
        {E::UnknownDefinition, ob::GateCode::InvalidParams, true, -1},
        {E::BadVariables, ob::GateCode::InvalidParams, true, -1},
        {E::ConnectionPaused, ob::GateCode::InvalidParams, true, -1},
        {E::DefinitionNotAllowed, ob::GateCode::InvalidParams, true, -1},
        {E::KeyConflict, ob::GateCode::InvalidParams, true, -1},
        {E::QueueFull, ob::GateCode::Internal, false, 30000},
        {E::AuditUnavailable, ob::GateCode::Internal, false, 5000},
        {E::Unavailable, ob::GateCode::Internal, false, 5000},
    };
    for (const auto& row : rows) {
        INFO(ob::request_error_name(row.error));
        for (const int bad : {1, 3, 5}) {
            INFO("item " << bad);
            FakePorts f;
            f.dry_error[bad] = row.error;
            const auto r = ob::evaluate_batch_gate(batch_json(5), "alice", f.ports());
            const auto& refusal = refusal_of(r);
            CHECK(refusal.code == row.code);
            CHECK(refusal.caller_fault == row.caller_fault);
            CHECK(refusal.reason == std::string{ob::request_error_name(row.error)});
            CHECK(refusal.retry_after_ms == row.retry_ms);
            CHECK(refusal.message.starts_with("item " + std::to_string(bad) + ": "));
            CHECK(refusal.message.find(ob::request_error_message(row.error)) != std::string::npos);
            // The first refusal wins: later items are not read, and no room is asked.
            CHECK(f.dry_calls == bad);
            CHECK(f.room_calls == 0);
        }
    }
}

TEST_CASE("batch gate: a later item that would be refused still refuses the whole call",
          "[outbound_submit_batch_ticket]") {
    FakePorts f;
    f.dry_error[5] = ob::RequestError::BadVariables;
    const auto r = ob::evaluate_batch_gate(batch_json(5), "alice", f.ports());
    CHECK(refusal_of(r).message.starts_with("item 5: "));
}

TEST_CASE(
    "batch gate: when every item is stored the call is answered with them and needs no ticket",
    "[outbound_submit_batch_ticket]") {
    FakePorts f;
    f.existing[1] = ob::KeyMatch{"req-1", ob::RequestState::Pending};
    f.existing[2] = ob::KeyMatch{"req-2", ob::RequestState::Delivered};
    f.existing[3] = ob::KeyMatch{"req-3", ob::RequestState::Dead};
    const auto r = ob::evaluate_batch_gate(batch_json(3), "alice", f.ports());
    REQUIRE(std::holds_alternative<ob::BatchGateExisting>(r));
    const auto& outcome = std::get<ob::BatchGateExisting>(r).outcome;
    REQUIRE(outcome.entries.size() == 3);
    CHECK_FALSE(outcome.call_error.has_value());
    CHECK(outcome.audit_persisted);
    CHECK(outcome.count(ob::BatchResult::Existing) == 3);
    CHECK(outcome.entries[0].request_id == "req-1");
    CHECK(outcome.entries[1].request_id == "req-2");
    CHECK(outcome.entries[2].request_id == "req-3");
    CHECK(outcome.entries[0].state == ob::RequestState::Pending);
    CHECK(outcome.entries[1].state == ob::RequestState::Delivered);
    CHECK(outcome.entries[2].state == ob::RequestState::Dead);
    // Nothing is queued, so the queue is not asked for room.
    CHECK(f.room_calls == 0);
}

TEST_CASE(
    "batch gate: a batch with one new item among stored ones needs a ticket for the whole batch",
    "[outbound_submit_batch_ticket]") {
    FakePorts f;
    f.existing[1] = ob::KeyMatch{"req-1", ob::RequestState::Pending};
    f.existing[3] = ob::KeyMatch{"req-3", ob::RequestState::Pending};
    const auto r = ob::evaluate_batch_gate(batch_json(3), "alice", f.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    // The subject does not say which items are stored: it is the text of the whole batch.
    const auto whole = ob::build_batch_ticket_subject(parsed(batch_json(3)), digests_for(3));
    REQUIRE(whole.has_value());
    CHECK(std::get<ob::GateProceed>(r).subject == *whole);
    CHECK(std::get<ob::GateProceed>(r).subject.find("req-") == std::string::npos);
}

TEST_CASE("batch gate: room is asked once, for the new items only, with their bytes added up",
          "[outbound_submit_batch_ticket]") {
    FakePorts f;
    f.existing[2] = ob::KeyMatch{"req-2", ob::RequestState::Pending};
    f.body_bytes[1] = 1000;
    f.body_bytes[2] = 50000; // stored: not counted
    f.body_bytes[3] = 20;
    f.body_bytes[4] = 3;
    const auto r = ob::evaluate_batch_gate(batch_json(4), "alice", f.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    CHECK(f.room_calls == 1);
    CHECK(f.room_submitter == "alice");
    CHECK(f.room_requests == 3);
    CHECK(f.room_bytes == 1023);
}

TEST_CASE("batch gate: the bytes of many large items do not overflow the sum",
          "[outbound_submit_batch_ticket]") {
    FakePorts f;
    for (int i = 1; i <= 25; ++i)
        f.body_bytes[i] = std::numeric_limits<std::int32_t>::max();
    const auto r = ob::evaluate_batch_gate(batch_json(25), "alice", f.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    CHECK(f.room_bytes == 25 * static_cast<std::int64_t>(std::numeric_limits<std::int32_t>::max()));
    CHECK(f.room_requests == 25);
}

TEST_CASE("batch gate: a queue with no room for all the new items refuses the call, naming no item",
          "[outbound_submit_batch_ticket]") {
    FakePorts f;
    f.room_error = ob::RequestError::QueueFull;
    const auto r = ob::evaluate_batch_gate(batch_json(3), "alice", f.ports());
    const auto& refusal = refusal_of(r);
    CHECK(refusal.code == ob::GateCode::Internal);
    CHECK(refusal.reason == "queue_full");
    CHECK_FALSE(refusal.caller_fault);
    CHECK(refusal.retry_after_ms == 30000);
    CHECK_FALSE(refusal.message.starts_with("item "));
    // The dry runs came first: every item was read.
    CHECK(f.dry_calls == 3);

    FakePorts g;
    g.room_error = ob::RequestError::Unavailable;
    const auto u = ob::evaluate_batch_gate(batch_json(3), "alice", g.ports());
    CHECK(refusal_of(u).reason == "unavailable");
    CHECK(refusal_of(u).retry_after_ms == 5000);
}

TEST_CASE("batch gate: a subject over 16 KiB is refused before a ticket, at the exact limit",
          "[outbound_submit_batch_ticket]") {
    // `count` items of 32 variables each. `extra` bytes are added to the variable names, at most 30
    // to a name, so the shown names stay under the clip and every byte is shown.
    const auto items_with_variables = [](int count, std::size_t extra = 0) {
        json call = batch_json(count);
        for (auto& item : call["items"]) {
            json vars = json::object();
            for (int v = 0; v < 32; ++v) {
                const std::size_t pad = extra < 30 ? extra : 30;
                extra -= pad;
                vars["variable_" + std::to_string(v) + std::string(pad, 'p')] = "x";
            }
            item["variables"] = vars;
        }
        return call;
    };
    const auto size_of = [](const json& call) {
        const auto batch = parsed(call);
        const auto subject = ob::build_batch_ticket_subject(batch, digests_for(batch.items.size()));
        REQUIRE(subject.has_value());
        return subject->size();
    };
    int fits = 0;
    for (int n = 1; n <= 25; ++n) {
        if (size_of(items_with_variables(n)) > ob::kBatchSubjectMaxBytes)
            break;
        fits = n;
    }
    // Some batches fit and the largest legal one does not: both sides of the limit are exercised.
    REQUIRE(fits >= 1);
    REQUIRE(fits < 25);

    // The text of `fits` items is made exactly kBatchSubjectMaxBytes long, then one byte longer.
    const std::size_t room = ob::kBatchSubjectMaxBytes - size_of(items_with_variables(fits));
    REQUIRE(room <= static_cast<std::size_t>(fits) * 32 * 30);
    const json exact = items_with_variables(fits, room);
    REQUIRE(size_of(exact) == ob::kBatchSubjectMaxBytes);
    const json one_over = items_with_variables(fits, room + 1);
    REQUIRE(size_of(one_over) == ob::kBatchSubjectMaxBytes + 1);

    FakePorts ok;
    const auto proceed = ob::evaluate_batch_gate(exact, "alice", ok.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(proceed));
    CHECK(std::get<ob::GateProceed>(proceed).subject.size() == ob::kBatchSubjectMaxBytes);

    FakePorts over;
    const auto r = ob::evaluate_batch_gate(one_over, "alice", over.ports());
    const auto& refusal = refusal_of(r);
    CHECK(refusal.code == ob::GateCode::InvalidParams);
    CHECK(refusal.caller_fault);
    CHECK(refusal.reason == std::string{ob::kBatchSubjectTooLongReason});
    CHECK(refusal.remediation.find("no approval was created or consumed") != std::string::npos);
    CHECK_FALSE(refusal.message.starts_with("item "));
    // The text is never cut short and no ticket is made: the dry runs ran, the answer is a refusal.
    CHECK(over.dry_calls == fits);

    // More items than fit, with no padding, are refused as well.
    FakePorts more;
    const auto m = ob::evaluate_batch_gate(items_with_variables(fits + 1), "alice", more.ports());
    CHECK(refusal_of(m).reason == std::string{ob::kBatchSubjectTooLongReason});
    CHECK(more.dry_calls == fits + 1);
}

TEST_CASE("batch gate: a port that throws is an internal refusal that spends nothing",
          "[outbound_submit_batch_ticket]") {
    FakePorts f;
    f.throws = true;
    const auto r = ob::evaluate_batch_gate(batch_json(2), "alice", f.ports());
    const auto& refusal = refusal_of(r);
    CHECK(refusal.code == ob::GateCode::Internal);
    CHECK(refusal.reason == "internal");
    CHECK_FALSE(refusal.caller_fault);
    CHECK(refusal.retry_after_ms == 5000);
    CHECK(refusal.remediation.find("no approval was created or consumed") != std::string::npos);
}

TEST_CASE("batch gate: a stopping server refuses the call as an internal error and spends "
          "nothing",
          "[outbound_submit_batch_ticket][outbound_stopping]") {
    // Asked before each item, and once more before the subject is built: 4 items are 5 asks.
    struct Row {
        int from_ask;
        int dry_calls;
        int room_calls;
    };
    const Row rows[] = {
        {1, 0, 0}, // before the first item: no dry run
        {3, 2, 0}, // after item 2 of 4: two dry runs, the queue is not asked
        {5, 4, 1}, // only at the last check: every item read, room asked, still refused
    };
    for (const auto& row : rows) {
        INFO("stopping from ask " << row.from_ask);
        FakePorts f;
        f.stop_from_ask = row.from_ask;
        const auto r = ob::evaluate_batch_gate(batch_json(4), "alice", f.ports());
        const auto& refusal = refusal_of(r);
        CHECK(refusal.code == ob::GateCode::Internal);
        CHECK(refusal.reason == "server_stopping");
        CHECK(refusal.reason == std::string{ob::kBatchServerStoppingReason});
        CHECK(refusal.message == "the server is stopping");
        CHECK(refusal.retry_after_ms == 5000);
        CHECK_FALSE(refusal.caller_fault);
        CHECK(refusal.remediation.find("no approval was created or consumed") !=
              std::string::npos);
        CHECK(f.dry_calls == row.dry_calls);
        CHECK(f.room_calls == row.room_calls);
        CHECK(f.stop_calls == row.from_ask);
    }
}

TEST_CASE("batch gate: not stopping, every item is read and the answer is as before",
          "[outbound_submit_batch_ticket][outbound_stopping]") {
    FakePorts f; // the signal answers no
    const auto r = ob::evaluate_batch_gate(batch_json(4), "alice", f.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    CHECK(f.dry_calls == 4);
    CHECK(f.room_calls == 1);
    // Asked before each of the 4 items and once before the subject.
    CHECK(f.stop_calls == 5);
    const auto expected = ob::build_batch_ticket_subject(parsed(batch_json(4)), digests_for(4));
    REQUIRE(expected.has_value());
    CHECK(std::get<ob::GateProceed>(r).subject == *expected);
}

TEST_CASE("batch gate: a stopping server also refuses a call whose items are all stored",
          "[outbound_submit_batch_ticket][outbound_stopping]") {
    FakePorts f;
    f.stop_from_ask = 2;
    for (int i = 1; i <= 3; ++i)
        f.existing[i] = ob::KeyMatch{"req-" + std::to_string(i), ob::RequestState::Pending};
    const auto r = ob::evaluate_batch_gate(batch_json(3), "alice", f.ports());
    CHECK(refusal_of(r).reason == "server_stopping");
    CHECK(f.dry_calls == 1);
    CHECK(f.room_calls == 0);
}

TEST_CASE("batch gate: a stop signal that throws is the internal refusal that spends nothing",
          "[outbound_submit_batch_ticket][outbound_stopping]") {
    FakePorts f;
    f.stop_throws = true;
    const auto r = ob::evaluate_batch_gate(batch_json(2), "alice", f.ports());
    const auto& refusal = refusal_of(r);
    CHECK(refusal.code == ob::GateCode::Internal);
    CHECK(refusal.reason == "internal");
    CHECK_FALSE(refusal.caller_fault);
    CHECK(refusal.retry_after_ms == 5000);
    CHECK(refusal.remediation.find("no approval was created or consumed") != std::string::npos);
    CHECK(f.dry_calls == 0);
    CHECK(f.room_calls == 0);
}

TEST_CASE("batch gate: the approval_id of the call is accepted and does not change the subject",
          "[outbound_submit_batch_ticket]") {
    FakePorts a;
    FakePorts b;
    auto with_ticket = batch_json(2);
    with_ticket["approval_id"] = "abc123";
    const auto first = ob::evaluate_batch_gate(batch_json(2), "alice", a.ports());
    const auto second = ob::evaluate_batch_gate(with_ticket, "alice", b.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(first));
    REQUIRE(std::holds_alternative<ob::GateProceed>(second));
    CHECK(std::get<ob::GateProceed>(first).subject == std::get<ob::GateProceed>(second).subject);
}

// ---- the typed output ------------------------------------------------------------------------

TEST_CASE("batch ticket: the output schema parses and an answer of every result word conforms",
          "[outbound_submit_batch_ticket]") {
    const auto schema = json::parse(ob::kMcpBatchOutputSchema);
    CHECK(schema["type"] == "object");
    CHECK(schema["additionalProperties"] == false);
    for (const char* key : {"queued", "existing", "refused", "not_attempted", "unknown", "items"})
        CHECK(schema["properties"].contains(key));
    const auto& result_words =
        schema["properties"]["items"]["items"]["properties"]["result"]["enum"];
    CHECK(result_words ==
          json::array({"queued", "existing", "refused", "not_attempted", "unknown"}));

    ob::BatchOutcome outcome;
    ob::BatchEntry queued;
    queued.result = ob::BatchResult::Queued;
    queued.request_id = "req-1";
    ob::BatchEntry existing;
    existing.result = ob::BatchResult::Existing;
    existing.request_id = "req-2";
    existing.state = ob::RequestState::Delivered;
    ob::BatchEntry refused;
    refused.result = ob::BatchResult::Refused;
    refused.reason = "bad_variables";
    refused.message = "the variables are not accepted";
    refused.remediation = "correct them";
    ob::BatchEntry stopped;
    stopped.result = ob::BatchResult::NotAttempted;
    stopped.reason = "queue_full";
    stopped.retry_after_ms = 30000;
    ob::BatchEntry unknown;
    unknown.result = ob::BatchResult::Unknown;
    unknown.reason = "outcome_unknown";
    unknown.message = "the commit was lost";
    unknown.remediation = "send the same call again";
    outcome.entries = {queued, existing, refused, stopped, unknown};
    outcome.audit_persisted = false;
    const auto view = ob::batch_view(outcome);
    INFO(view.dump());
    CHECK(yuzu::test::schema_violation(schema, view) == "");
    CHECK(view["queued"] == 1);
    CHECK(view["unknown"] == 1);
}
