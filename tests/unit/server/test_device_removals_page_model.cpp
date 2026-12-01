/// @file test_device_removals_page_model.cpp
/// The pure model behind the device removals feed (`GET /api/v1/inventory/removals` and the MCP
/// twin `list_device_removals`, device_removals_page_model.hpp): the REST and MCP parsers, the
/// cursor codec, the page walk over a fake keyset store, the refusal table, the watermark stamp,
/// the byte budget and the JSON and audit text. No httplib, no MCP, no database.

#include "bulk_read_slots.hpp"
#include "list_keyset.hpp"
#include "model_param_helpers.hpp"
#include "device_removals_page_model.hpp"
#include "test_fake_removals_store.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
namespace drp = yuzu::server::device_removals_page;
using json = nlohmann::json;
using yuzu::server::test::FakeRemovalsStore;

namespace {

constexpr std::int64_t kNow = 1'700'000'000;

// The epoch the fake store answers by default (FakeRemovalsStore::epoch).
constexpr const char* kEpoch = "e1:0123456789abcdef";
constexpr const char* kOtherEpoch = "e1:fedcba9876543210";

drp::Params params(std::initializer_list<std::pair<const std::string, std::string>> kv) {
    return drp::Params(kv.begin(), kv.end());
}

drp::Request request(std::int64_t since, std::string cursor = {}, int limit = 100) {
    drp::Request r;
    r.removed_since = since;
    r.cursor = std::move(cursor);
    r.limit = limit;
    return r;
}

// A store with `n` tombstones for devices d1..dn, removed_at = base + i.
FakeRemovalsStore store_of(int n, std::int64_t base = 1000) {
    FakeRemovalsStore s;
    for (int i = 1; i <= n; ++i)
        s.add("d" + std::to_string(i), base + i);
    return s;
}

constexpr std::size_t kBigBudget = 4u * 1024 * 1024;

std::expected<drp::Page, drp::ReadFault> page_of(FakeRemovalsStore& s, const drp::Request& rq,
                                                 const authz::VisibleSet& scope = std::nullopt,
                                                 BulkReadSlots* slots = nullptr,
                                                 std::size_t budget = kBigBudget) {
    return drp::read_page(s.reader(), s.complete_since_fn(), s.watermark_fn(), s.epoch_fn(), rq, scope,
                          slots, budget);
}

} // namespace

// ───────────────────────── REST parameters ───────────────────────────────────

TEST_CASE("removals page model: REST parameters, removed_since is required and strict",
          "[removals][page_model][params]") {
    SECTION("a plain request") {
        const auto r = drp::parse_params(params({{"removed_since", "1699999999"}}), kNow);
        REQUIRE(r);
        CHECK(r->removed_since == 1699999999);
        CHECK(r->cursor.empty());
        CHECK(r->limit == 100); // the REST default
    }
    SECTION("missing, empty and malformed values are refused, never read as the whole feed") {
        const auto missing = drp::parse_params(params({}), kNow);
        REQUIRE_FALSE(missing);
        CHECK(missing.error() == drp::kRemovedSinceMissingMessage);
        const auto empty = drp::parse_params(params({{"removed_since", ""}}), kNow);
        REQUIRE_FALSE(empty);
        CHECK(empty.error() == drp::kRemovedSinceMissingMessage);
        for (const char* bad : {"-1", "12a", "1e3", " 5", "5 ", "+5", "0x10", "1.5", "99999999999999999999"}) {
            INFO(bad);
            const auto r = drp::parse_params(params({{"removed_since", bad}}), kNow);
            REQUIRE_FALSE(r);
            CHECK(r.error() == drp::kRemovedSinceInvalidMessage);
        }
    }
    SECTION("the future bound is 60 s past the injected clock, to the second") {
        CHECK(drp::parse_params(params({{"removed_since", std::to_string(kNow + 60)}}), kNow));
        const auto r = drp::parse_params(params({{"removed_since", std::to_string(kNow + 61)}}), kNow);
        REQUIRE_FALSE(r);
        CHECK(r.error() == drp::kRemovedSinceFutureMessage);
        // A clock at the top of the range saturates instead of overflowing.
        CHECK(drp::parse_params(params({{"removed_since", "9223372036854775807"}}), INT64_MAX));
    }
    SECTION("zero is accepted by the parser (the too-old check is the page's)") {
        const auto r = drp::parse_params(params({{"removed_since", "0"}}), kNow);
        REQUIRE(r);
        CHECK(r->removed_since == 0);
    }
    SECTION("limit: accepted inside 1..1000, refused outside it and for a non-integer") {
        const auto base = std::pair<const std::string, std::string>{"removed_since", "5"};
        const auto lim = [&](const char* v) {
            return drp::parse_params(params({base, {"limit", v}}), kNow);
        };
        CHECK(lim("7")->limit == 7);
        CHECK(lim("1")->limit == 1);
        CHECK(lim("1000")->limit == 1000);
        // Rejected, never clamped: the MCP twin's rule and its text.
        for (const char* bad : {"0", "-5", "1001", "5000", "99999999999999999999",
                                "-99999999999999999999", "-0"}) {
            INFO(bad);
            const auto r = lim(bad);
            REQUIRE_FALSE(r);
            CHECK(r.error() == "limit must be between 1 and 1000");
        }
        // An empty limit= is "not given": the REST default.
        CHECK(lim("")->limit == 100);
        for (const char* bad : {"abc", "1.5", "1e2", "--1", "+3", "- 1"}) {
            INFO(bad);
            const auto r = lim(bad);
            REQUIRE_FALSE(r);
            CHECK(r.error() == "invalid limit (expected integer)");
        }
    }
    SECTION("a repeated key keeps its first value and an unknown key is ignored") {
        const auto r = drp::parse_params(
            drp::Params{{"removed_since", "10"}, {"removed_since", "20"}, {"nope", "x"}}, kNow);
        REQUIRE(r);
        CHECK(r->removed_since == 10);
    }
    SECTION("an over-long or non-text cursor gets the one cursor message") {
        const auto base = std::pair<const std::string, std::string>{"removed_since", "5"};
        const auto long_cur = drp::parse_params(params({base, {"cursor", std::string(2049, 'a')}}), kNow);
        REQUIRE_FALSE(long_cur);
        CHECK(long_cur.error() == "invalid cursor; restart from the first page");
        const auto nul = drp::parse_params(params({base, {"cursor", std::string("a\0b", 3)}}), kNow);
        REQUIRE_FALSE(nul);
        CHECK(nul.error() == "invalid cursor; restart from the first page");
        const auto bad_utf8 = drp::parse_params(params({base, {"cursor", "\xff\xfe"}}), kNow);
        REQUIRE_FALSE(bad_utf8);
        CHECK(bad_utf8.error() == "invalid cursor; restart from the first page");
        // An empty cursor is "not given".
        const auto none = drp::parse_params(params({base, {"cursor", ""}}), kNow);
        REQUIRE(none);
        CHECK(none->cursor.empty());
    }
}

// ───────────────────────── MCP arguments ─────────────────────────────────────

TEST_CASE("removals page model: MCP arguments are strict, never clamped",
          "[removals][page_model][params]") {
    SECTION("a plain request, default limit 20") {
        const auto r = drp::request_from_args(json{{"removed_since", 1699999999}}, kNow);
        REQUIRE(r);
        CHECK(r->removed_since == 1699999999);
        CHECK(r->limit == 20);
    }
    SECTION("no arguments at all: removed_since is missing") {
        const auto r = drp::request_from_args(json(nullptr), kNow);
        REQUIRE_FALSE(r);
        CHECK(r.error().message == drp::kRemovedSinceMissingMessage);
        const auto empty = drp::request_from_args(json::object(), kNow);
        REQUIRE_FALSE(empty);
        CHECK(empty.error().message == drp::kRemovedSinceMissingMessage);
    }
    SECTION("arguments that are not an object") {
        for (const json& bad : {json::array(), json(5), json("x"), json(true)}) {
            const auto r = drp::request_from_args(bad, kNow);
            REQUIRE_FALSE(r);
            CHECK(r.error().message == "arguments must be a JSON object");
        }
    }
    SECTION("removed_since must be a JSON integer in range") {
        for (const json& bad : {json("5"), json(5.5), json(true), json(nullptr), json::array()}) {
            INFO(bad.dump());
            const auto r = drp::request_from_args(json{{"removed_since", bad}}, kNow);
            REQUIRE_FALSE(r);
            CHECK(r.error().message == drp::kRemovedSinceInvalidMessage);
        }
        const auto neg = drp::request_from_args(json{{"removed_since", -1}}, kNow);
        REQUIRE_FALSE(neg);
        CHECK(neg.error().message == drp::kRemovedSinceInvalidMessage);
        const auto huge = drp::request_from_args(
            json::parse(R"({"removed_since": 18446744073709551615})"), kNow);
        REQUIRE_FALSE(huge);
        CHECK(huge.error().message == drp::kRemovedSinceInvalidMessage);
        const auto fut = drp::request_from_args(json{{"removed_since", kNow + 61}}, kNow);
        REQUIRE_FALSE(fut);
        CHECK(fut.error().message == drp::kRemovedSinceFutureMessage);
        CHECK(drp::request_from_args(json{{"removed_since", kNow + 60}}, kNow));
    }
    SECTION("limit is refused outside 1..1000 and for a non-integer") {
        const auto lim = [&](const json& v) {
            return drp::request_from_args(json{{"removed_since", 5}, {"limit", v}}, kNow);
        };
        CHECK(lim(1)->limit == 1);
        CHECK(lim(1000)->limit == 1000);
        for (const json& bad : {json(0), json(1001), json(-1), json("5"), json(5.5), json(nullptr)}) {
            INFO(bad.dump());
            CHECK_FALSE(lim(bad));
        }
        CHECK(lim(0).error().message == "limit must be between 1 and 1000");
    }
    SECTION("a cursor: a string only, and an over-long or non-text one is the cursor fault") {
        const auto non_string = drp::request_from_args(json{{"removed_since", 5}, {"cursor", 5}}, kNow);
        REQUIRE_FALSE(non_string);
        CHECK(non_string.error().fault == drp::ArgFault::kOther);
        const auto too_long = drp::request_from_args(
            json{{"removed_since", 5}, {"cursor", std::string(2049, 'a')}}, kNow);
        REQUIRE_FALSE(too_long);
        CHECK(too_long.error().fault == drp::ArgFault::kCursorRefused);
        CHECK(too_long.error().message == "invalid cursor; restart from the first page");
        const auto bad_utf8 = drp::request_from_args(
            json{{"removed_since", 5}, {"cursor", "\xff\xfe"}}, kNow);
        REQUIRE_FALSE(bad_utf8);
        CHECK(bad_utf8.error().fault == drp::ArgFault::kCursorRefused);
    }
}

// ───────────────────────── cursors ───────────────────────────────────────────

TEST_CASE("removals page model: the cursor round trips and is bound to removed_since",
          "[removals][page_model][cursor]") {
    const auto fp = drp::filter_fingerprint(request(1000));
    CHECK(fp.size() == 16);
    CHECK(fp != drp::filter_fingerprint(request(1001)));

    const std::string token = drp::encode_cursor({42, kEpoch}, fp);
    CHECK(token.starts_with("r1:")); // its own prefix, never the hardware-ci `h1`
    const auto back = drp::decode_cursor(token, fp);
    REQUIRE(back);
    CHECK(back->after_seq == 42);
    CHECK(back->epoch == kEpoch);

    // A cursor issued for another removed_since is refused as a mismatch, with the one message.
    const auto other = drp::decode_cursor(token, drp::filter_fingerprint(request(2000)));
    REQUIRE_FALSE(other);
    CHECK(other.error() == drp::CursorError::kFilterMismatch);
    CHECK(drp::cursor_error_message(drp::CursorError::kMalformed) ==
          drp::cursor_error_message(drp::CursorError::kFilterMismatch));
}

TEST_CASE("removals page model: a tampered or foreign cursor is refused as malformed",
          "[removals][page_model][cursor]") {
    const auto fp = drp::filter_fingerprint(request(1000));
    const std::string good = drp::encode_cursor({7, kEpoch}, fp);
    REQUIRE(drp::decode_cursor(good, fp));
    const std::string payload = good.substr(good.rfind(':') + 1);
    const auto malformed = [&](const std::string& t) {
        const auto r = drp::decode_cursor(t, fp);
        return !r && r.error() == drp::CursorError::kMalformed;
    };
    // A token built by hand from a payload the encoder would not produce.
    const auto forged = [&](const std::vector<std::string>& fields) {
        std::string raw;
        for (const auto& f : fields)
            raw += model_detail::length_prefixed({&f});
        return "r1:" + fp + ":" + keyset::b64url_encode(raw);
    };
    CHECK_FALSE(malformed(good));
    CHECK(malformed(""));
    CHECK(malformed("garbage"));
    CHECK(malformed("h1" + good.substr(2))); // the hardware-ci prefix is not this feed's
    CHECK(malformed("r2" + good.substr(2)));
    CHECK(malformed(good.substr(0, good.size() - 1))); // truncated payload
    CHECK(malformed(good + "A"));                       // trailing byte
    CHECK(malformed("r1:" + std::string(15, 'a') + ":" + payload)); // fingerprint too short
    CHECK(malformed("r1:" + std::string(16, 'G') + ":" + payload)); // not lowercase hex
    CHECK(malformed(std::string(2049, 'x')));
    // Position zero is a second spelling of the first page: never minted, never accepted.
    CHECK(malformed(drp::encode_cursor({0, kEpoch}, fp)));
    CHECK(malformed(drp::encode_cursor({-3, kEpoch}, fp)));
    // One spelling per position: leading zeros, a sign, a non-digit and a second field are refused.
    CHECK_FALSE(malformed(forged({"7", kEpoch})));
    CHECK(malformed(forged({"007", kEpoch})));
    CHECK(malformed(forged({"+7", kEpoch})));
    CHECK(malformed(forged({"7x", kEpoch})));
    CHECK(malformed(forged({"", kEpoch})));
    CHECK(malformed(forged({"7", kEpoch, "8"})));                  // a third field
    CHECK(malformed(forged({"99999999999999999999", kEpoch}))); // past 64 bits
    // The payload is exactly {seq, epoch}: a position with no epoch, or a bad epoch, is malformed.
    CHECK(malformed(forged({"7"})));
    CHECK(malformed(forged({"7", ""})));
    CHECK(malformed(forged({"7", "e1:0123456789ABCDEF"}))); // upper-case hex
    CHECK(malformed(forged({"7", "e2:0123456789abcdef"}))); // another version
    CHECK(malformed(forged({"7", "e1:0123456789abcde"})));  // 15 digits
    CHECK(malformed(forged({"7", "e1:0123456789abcdef0"}))); // 17 digits
    CHECK(malformed(forged({"7", "0123456789abcdef"})));    // no prefix
}

// ───────────────────────── one page ──────────────────────────────────────────

TEST_CASE("removals page model: a first page, a full walk and the last-page rule",
          "[removals][page_model][page]") {
    auto s = store_of(5); // d1..d5, removed_at 1001..1005
    s.complete_since = 500;

    const auto first = page_of(s, request(1000, {}, 2));
    REQUIRE(first);
    REQUIRE(first->rows.size() == 2);
    CHECK(first->rows[0].agent_id == "d1");
    CHECK(first->rows[1].agent_id == "d2");
    CHECK_FALSE(first->next_cursor.empty());
    CHECK(first->complete_since == 500);
    CHECK_FALSE(first->byte_capped);
    // The store was asked for limit + 1 to learn whether more remain, from seq 0.
    REQUIRE(s.queries.size() == 1);
    CHECK(s.queries[0].limit == 3);
    CHECK(s.queries[0].after_seq == 0);
    CHECK(s.queries[0].removed_since == 1000);

    // Walk the rest with the cursors, collecting every id exactly once and in seq order.
    std::vector<std::string> seen;
    for (const auto& r : first->rows)
        seen.push_back(r.agent_id);
    std::string cursor = first->next_cursor;
    int pages = 1;
    while (!cursor.empty()) {
        const auto next = page_of(s, request(1000, cursor, 2));
        REQUIRE(next);
        for (const auto& r : next->rows)
            seen.push_back(r.agent_id);
        cursor = next->next_cursor;
        REQUIRE(++pages <= 5);
    }
    CHECK(seen == std::vector<std::string>{"d1", "d2", "d3", "d4", "d5"});
    CHECK(pages == 3); // 2 + 2 + 1: the final page (one row) carries no cursor
}

TEST_CASE("removals page model: an exactly full last page carries no cursor",
          "[removals][page_model][page]") {
    auto s = store_of(4);
    const auto p = page_of(s, request(1000, {}, 4));
    REQUIRE(p);
    CHECK(p->rows.size() == 4);
    CHECK(p->next_cursor.empty()); // limit + 1 rows were asked for and only 4 came back
    const auto empty = page_of(s, request(5000, {}, 4));
    REQUIRE(empty);
    CHECK(empty->rows.empty());
    CHECK(empty->next_cursor.empty());
}

TEST_CASE("removals page model: removed_since filters inclusively and a cursor resumes by seq",
          "[removals][page_model][page]") {
    FakeRemovalsStore s;
    s.add("old", 900);
    s.add("edge", 1000);
    s.add("new", 1100);
    s.complete_since = 0;
    const auto p = page_of(s, request(1000, {}, 10));
    REQUIRE(p);
    REQUIRE(p->rows.size() == 2);
    CHECK(p->rows[0].agent_id == "edge"); // `>=`: a tombstone AT removed_since is delivered
    CHECK(p->rows[1].agent_id == "new");
    // A repeated decommission appends another row for the same device: both are served.
    s.add("edge", 1200);
    const auto again = page_of(s, request(1000, {}, 10));
    REQUIRE(again);
    CHECK(again->rows.size() == 3);
}

TEST_CASE("removals page model: a confined caller is refused first, before the cursor and any read",
          "[removals][page_model][scope][security]") {
    auto s = store_of(3);
    const authz::VisibleSet confined = std::unordered_set<std::string>{"d1"};
    const authz::VisibleSet confined_empty = std::unordered_set<std::string>{};
    for (const auto& scope : {confined, confined_empty}) {
        s.queries.clear();
        s.complete_since_calls = 0;
        // Even with a garbage cursor and a too-old value the answer is the scope refusal.
        const auto p = page_of(s, request(0, "not-a-cursor", 10), scope);
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kNeedsGlobalRead);
        CHECK(s.queries.empty());
        CHECK(s.complete_since_calls == 0);
        CHECK(s.watermark_calls == 0);
    }
    // A caller with global read (nullopt) is served the whole feed.
    const auto global = page_of(s, request(1000), std::nullopt);
    REQUIRE(global);
    CHECK(global->rows.size() == 3);
}

TEST_CASE("removals page model: a refused cursor never reaches the store",
          "[removals][page_model][cursor]") {
    auto s = store_of(3);
    const auto bad = page_of(s, request(1000, "r1:0000000000000000:AAAA"));
    REQUIRE_FALSE(bad);
    CHECK((bad.error() == drp::ReadError::kCursorMalformed ||
           bad.error() == drp::ReadError::kCursorFilterMismatch));
    CHECK(s.queries.empty());
    // A valid cursor issued for ANOTHER removed_since is a mismatch.
    const auto fp_other = drp::filter_fingerprint(request(2000));
    const auto mismatch = page_of(s, request(1000, drp::encode_cursor({1, kEpoch}, fp_other)));
    REQUIRE_FALSE(mismatch);
    CHECK(mismatch.error() == drp::ReadError::kCursorFilterMismatch);
    CHECK(s.queries.empty());
    // The same cursor with its own removed_since resumes after seq 1.
    const auto fp = drp::filter_fingerprint(request(1000));
    const auto ok = page_of(s, request(1000, drp::encode_cursor({1, kEpoch}, fp)));
    REQUIRE(ok);
    REQUIRE(ok->rows.size() == 2);
    CHECK(ok->rows[0].agent_id == "d2");
}

TEST_CASE("removals page model: a removed_since older than complete_since is refused, equal is served",
          "[removals][page_model][complete_since]") {
    auto s = store_of(2);
    s.complete_since = 1000;
    const auto old = page_of(s, request(999));
    REQUIRE_FALSE(old);
    CHECK(old.error() == drp::ReadError::kTooOld);
    CHECK(old.error().complete_since == 1000); // the refusal names the claim it was older than
    CHECK(s.queries.size() == 1); // the rows were read FIRST, then discarded: never served
    const auto eq = page_of(s, request(1000));
    REQUIRE(eq);
    CHECK(eq->complete_since == 1000);
    // The check runs on a CURSOR page too: a prune that advanced past a running walk's
    // removed_since turns the walk into the terminal refusal rather than a feed that lacks rows.
    const auto fp = drp::filter_fingerprint(request(1000));
    s.complete_since = 2000;
    const auto mid = page_of(s, request(1000, drp::encode_cursor({1, kEpoch}, fp)));
    REQUIRE_FALSE(mid);
    CHECK(mid.error() == drp::ReadError::kTooOld);
}

TEST_CASE("removals page model: complete_since is read AFTER the rows, so a prune that overtakes the read "
          "discards them and refuses",
          "[removals][page_model][complete_since][read_order]") {
    SECTION("a prune that raises complete_since DURING the page read: no rows are served") {
        auto s = store_of(3);
        s.complete_since = 500; // the request is fresh at the moment the read starts
        s.during_read = [](FakeRemovalsStore& st) { st.complete_since = 5000; }; // the prune commits
        BulkReadSlots slots(1, std::chrono::milliseconds{20});
        const auto p = page_of(s, request(1000), std::nullopt, &slots);
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kTooOld);
        CHECK(p.error().complete_since == 5000);
        CHECK(s.queries.size() == 1);    // the rows WERE read, then dropped
        CHECK(slots.in_use() == 0);      // and the slot is free again
    }
    SECTION("the same on a cursor page") {
        auto s = store_of(3);
        s.complete_since = 500;
        s.during_read = [](FakeRemovalsStore& st) { st.complete_since = 5000; };
        const auto fp = drp::filter_fingerprint(request(1000));
        const auto p = page_of(s, request(1000, drp::encode_cursor({1, kEpoch}, fp)));
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kTooOld);
    }
    SECTION("a prune that does not pass removed_since leaves the page served") {
        auto s = store_of(3);
        s.complete_since = 500;
        s.during_read = [](FakeRemovalsStore& st) { st.complete_since = 1000; }; // equal is served
        const auto p = page_of(s, request(1000));
        REQUIRE(p);
        CHECK(p->rows.size() == 3);
        CHECK(p->complete_since == 1000); // the value read AFTER the rows is the one served
    }
    SECTION("the order of the three store reads on a first page: rows, watermark, complete_since") {
        auto s = store_of(2);
        std::vector<std::string> order;
        const drp::Reader reader = [&](const DeviceRemovalQuery& q) {
            order.push_back("rows");
            return s.read(q);
        };
        const drp::Watermark watermark = [&] {
            order.push_back("watermark");
            return s.watermark;
        };
        const drp::CompleteSince since = [&] {
            order.push_back("complete_since");
            return s.complete_since;
        };
        const auto p = drp::read_page(reader, since, watermark, s.epoch_fn(), request(1000), std::nullopt,
                                      nullptr, kBigBudget);
        REQUIRE(p);
        CHECK(order == std::vector<std::string>{"rows", "watermark", "complete_since"});
        // A cursor page makes no watermark call.
        order.clear();
        const auto fp = drp::filter_fingerprint(request(1000));
        const auto c = drp::read_page(reader, since, watermark, s.epoch_fn(),
                                      request(1000, drp::encode_cursor({1, kEpoch}, fp)), std::nullopt,
                                      nullptr, kBigBudget);
        REQUIRE(c);
        CHECK(order == std::vector<std::string>{"rows", "complete_since"});
    }
}

TEST_CASE("removals page model: a failed or unwired read is kDegraded, never an empty page",
          "[removals][page_model][degraded]") {
    SECTION("the page read fails") {
        auto s = store_of(2);
        s.degraded = true;
        const auto p = page_of(s, request(1000));
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kDegraded);
    }
    SECTION("complete_since cannot be read") {
        auto s = store_of(2);
        s.complete_since = std::nullopt;
        const auto p = page_of(s, request(1000));
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kDegraded);
    }
    SECTION("an unwired complete_since provider and an unwired reader") {
        auto s = store_of(2);
        const auto no_since = drp::read_page(s.reader(), drp::CompleteSince{}, s.watermark_fn(),
                                             s.epoch_fn(), request(1000), std::nullopt, nullptr,
                                             kBigBudget);
        REQUIRE_FALSE(no_since);
        CHECK(no_since.error() == drp::ReadError::kDegraded);
        const auto no_reader = drp::read_page(drp::Reader{}, s.complete_since_fn(), s.watermark_fn(),
                                              s.epoch_fn(), request(1000), std::nullopt, nullptr,
                                              kBigBudget);
        REQUIRE_FALSE(no_reader);
        CHECK(no_reader.error() == drp::ReadError::kDegraded);
    }
}

// Defence in depth only: both parsers refuse a limit outside 1..1000, so a hand-built Request is the
// only way to reach read_page with one. The store still never sees zero or more than 1001.
TEST_CASE("removals page model: a hand-built limit outside 1..1000 is clamped before the store sees it",
          "[removals][page_model][page]") {
    auto s = store_of(3);
    for (const int bad : {0, -4, 100000, 1'000'000}) {
        s.queries.clear();
        const auto p = page_of(s, request(1000, {}, bad));
        REQUIRE(p);
        REQUIRE(s.queries.size() == 1);
        // limit + 1, with limit clamped into [1, 1000]: never zero, never above 1001.
        CHECK(s.queries[0].limit >= 2);
        CHECK(s.queries[0].limit <= 1001);
    }
}

TEST_CASE("removals page model: the byte budget cuts a page, keeps the first row and mints a cursor",
          "[removals][page_model][budget]") {
    FakeRemovalsStore s;
    for (int i = 1; i <= 6; ++i)
        s.add("device-with-a-long-name-" + std::to_string(i), 2000 + i);
    s.complete_since = 0;
    const std::size_t one = drp::row_wire_bytes(s.rows[0]);
    REQUIRE(one > 30);

    // A budget that fits 3 rows plus commas: the rows are cut by bytes, not by the count.
    const auto cut = page_of(s, request(1000, {}, 100), std::nullopt, nullptr, one * 3 + 2);
    REQUIRE(cut);
    CHECK(cut->rows.size() == 3);
    CHECK(cut->byte_capped);
    CHECK_FALSE(cut->next_cursor.empty());
    // The cursor resumes after the LAST SERVED row, not after the extra row the store returned.
    const auto resumed = page_of(s, request(1000, cut->next_cursor, 100));
    REQUIRE(resumed);
    REQUIRE_FALSE(resumed->rows.empty());
    CHECK(resumed->rows[0].agent_id == s.rows[3].agent_id);

    // A budget smaller than one row still serves the first row (a walk cannot wedge).
    const auto tiny = page_of(s, request(1000, {}, 100), std::nullopt, nullptr, 1);
    REQUIRE(tiny);
    CHECK(tiny->rows.size() == 1);
    CHECK(tiny->byte_capped);
    CHECK_FALSE(tiny->next_cursor.empty());
}

TEST_CASE("removals page model: the bulk-read slot is held by the served page and freed on release",
          "[removals][page_model][bulk_read_slots]") {
    auto s = store_of(2);
    BulkReadSlots slots(1, std::chrono::milliseconds{20});
    auto p = page_of(s, request(1000), std::nullopt, &slots);
    REQUIRE(p);
    CHECK(slots.in_use() == 1); // still held through the caller's audit write
    // Every slot taken: the next read is refused as busy and reads nothing.
    s.queries.clear();
    const auto busy = page_of(s, request(1000), std::nullopt, &slots);
    REQUIRE_FALSE(busy);
    CHECK(busy.error() == drp::ReadError::kBusy);
    CHECK(s.queries.empty());
    p->release_slot();
    CHECK(slots.in_use() == 0);
    CHECK(page_of(s, request(1000), std::nullopt, &slots));
}

TEST_CASE("removals page model: a failed read and every refusal free the slot",
          "[removals][page_model][bulk_read_slots]") {
    auto s = store_of(2);
    BulkReadSlots slots(1, std::chrono::milliseconds{20});
    s.degraded = true;
    CHECK_FALSE(page_of(s, request(1000), std::nullopt, &slots));
    CHECK(slots.in_use() == 0);
    s.degraded = false;
    s.complete_since = 5000;
    CHECK_FALSE(page_of(s, request(1000), std::nullopt, &slots)); // too old
    CHECK(slots.in_use() == 0);
    CHECK_FALSE(page_of(s, request(6000, "bad"), std::nullopt, &slots)); // bad cursor takes none
    CHECK(slots.in_use() == 0);
    CHECK_FALSE(page_of(s, request(6000), authz::VisibleSet{std::unordered_set<std::string>{"x"}},
                        &slots)); // confined takes none
    CHECK(slots.in_use() == 0);
}

// ───────────────────────── the watermark ─────────────────────────────────────

TEST_CASE("removals page model: next_removed_since is stamped on a first page only",
          "[removals][page_model][watermark]") {
    auto s = store_of(5);
    s.watermark = 1'699'999'700;

    const auto rq = request(1000, {}, 2);
    auto first = page_of(s, rq);
    REQUIRE(first);
    REQUIRE(first->next_removed_since);
    CHECK(*first->next_removed_since == 1'699'999'700);
    CHECK(s.watermark_calls == 1);
    CHECK(drp::page_json(*first).contains("next_removed_since"));

    // A cursor page is passed through, the provider is NOT called and the key is ABSENT (not null).
    const auto cq = request(1000, first->next_cursor, 2);
    auto later = page_of(s, cq);
    REQUIRE(later);
    CHECK_FALSE(later->next_removed_since);
    CHECK(s.watermark_calls == 1);
    CHECK_FALSE(drp::page_json(*later).contains("next_removed_since"));

    // An empty page (nothing removed) still gets the watermark: the first page's shape does not
    // depend on the data.
    const auto eq = request(9000, {}, 2);
    auto empty = page_of(s, eq);
    REQUIRE(empty);
    CHECK(empty->rows.empty());
    CHECK(empty->next_removed_since.has_value());
}

TEST_CASE("removals page model: a first page whose watermark is below complete_since is kClaimWarming",
          "[removals][page_model][watermark][complete_since][claim-warming]") {
    auto s = store_of(2);
    // The claim is the clock itself for the 300 s after a repair, so the watermark (clock minus 300 s)
    // is below it: the page is NOT served with a shortened margin, it is a retryable refusal whose
    // hint is the wait until the claim is 300 s old (plus one second so the retry is accepted).
    s.watermark = 5000;
    s.complete_since = 5120;
    const auto p = page_of(s, request(5120));
    REQUIRE_FALSE(p);
    CHECK(p.error() == drp::ReadError::kClaimWarming);
    CHECK(p.error().complete_since == 5120);
    CHECK(p.error().wait_s == 121);
    const auto f = drp::describe_read_error(p.error(), drp::Surface::kRest);
    CHECK(f.unavailable);
    CHECK(f.retry_after_ms == 121'000);
    CHECK(f.retry_after_header);
    CHECK_FALSE(f.domain_audit_row);
    CHECK(f.remediation == drp::kClaimWarmingRemediation);
    CHECK(f.audit_outcome == "failure"); // read by MCP only (its generic call row); REST writes no row
    CHECK(f.audit_detail == "device removals (REST) state=completeness record repaired within 300 s");
    // One voice for both surfaces.
    const auto m = drp::describe_read_error(p.error(), drp::Surface::kMcp);
    CHECK(m.message == f.message);
    CHECK(m.retry_after_ms == f.retry_after_ms);
    CHECK(s.queries.size() == 1); // the page was read (rows, then the claim last) and discarded
    // At the boundary (watermark equal to the claim) the page is served: the check is strict.
    s.watermark = 5120;
    const auto eq = page_of(s, request(5120));
    REQUIRE(eq);
    REQUIRE(eq->next_removed_since);
    CHECK(*eq->next_removed_since == 5120);
    CHECK(*eq->next_removed_since >= eq->complete_since);
    // The ordinary case is untouched: the watermark far above the claim is handed out as it is.
    s.watermark = 1'699'999'700;
    s.complete_since = 1000;
    const auto q = page_of(s, request(1000));
    REQUIRE(q);
    CHECK(*q->next_removed_since == 1'699'999'700);
    // A claim far ahead of the watermark (a hand edit) caps the hint at 600 s; a claim only just above
    // it still waits at least one second.
    s.watermark = 5000;
    s.complete_since = 9000;
    CHECK(drp::describe_read_error(page_of(s, request(9000)).error(), drp::Surface::kMcp).retry_after_ms == 600'000);
    s.complete_since = 5001; // watermark = claim - 1: still refused, the wait is the 1 s gap plus 1
    CHECK(drp::describe_read_error(page_of(s, request(5001)).error(), drp::Surface::kMcp).retry_after_ms == 2000);
}

TEST_CASE("removals page model: a cursor page is never refused as warming",
          "[removals][page_model][watermark][claim-warming]") {
    auto s = store_of(3);
    s.complete_since = 1000;
    const auto first = page_of(s, request(1000, {}, 1));
    REQUIRE(first);
    REQUIRE_FALSE(first->next_cursor.empty());
    // The claim is now above the watermark (a repair a moment ago): a first page is refused, but a
    // walk already in flight (removed_since at or above the claim, a cursor) is served: the cursor
    // page never reads the watermark.
    s.watermark = 500;
    const auto next = page_of(s, request(1000, first->next_cursor, 1));
    REQUIRE(next);
    CHECK_FALSE(next->next_removed_since.has_value());
    // Control: the same state refuses a FIRST page.
    const auto fresh = page_of(s, request(1000));
    REQUIRE_FALSE(fresh);
    CHECK(fresh.error() == drp::ReadError::kClaimWarming);
}

TEST_CASE("removals page model: a refused warming page frees its slot",
          "[removals][page_model][watermark][bulk_read_slots][claim-warming]") {
    auto s = store_of(3);
    BulkReadSlots slots(1, std::chrono::milliseconds{20});
    // Positive control: a served page holds the one slot until it is released, so `in_use()` can
    // tell a held slot from a freed one.
    {
        auto ok = page_of(s, request(1000), std::nullopt, &slots);
        REQUIRE(ok);
        CHECK(slots.in_use() == 1);
        ok->release_slot();
        CHECK(slots.in_use() == 0);
    }
    s.watermark = 5000;
    s.complete_since = 5100;
    const auto p = page_of(s, request(5100), std::nullopt, &slots);
    REQUIRE_FALSE(p);
    CHECK(p.error() == drp::ReadError::kClaimWarming);
    CHECK(slots.in_use() == 0);
}

TEST_CASE("removals page model: a first page with no watermark is kDegraded and frees its slot",
          "[removals][page_model][watermark][bulk_read_slots]") {
    auto s = store_of(2);
    BulkReadSlots slots(1, std::chrono::milliseconds{20});
    const auto rq = request(1000);
    SECTION("the read failed") {
        s.watermark = std::nullopt;
        const auto p = page_of(s, rq, std::nullopt, &slots);
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kDegraded);
        CHECK(slots.in_use() == 0);
    }
    SECTION("the provider is unwired") {
        const auto p = drp::read_page(s.reader(), s.complete_since_fn(), drp::Watermark{}, s.epoch_fn(),
                                      rq, std::nullopt, &slots, kBigBudget);
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kDegraded);
        CHECK(slots.in_use() == 0);
    }
    SECTION("a failed page read is kDegraded and the provider is not called") {
        s.degraded = true;
        const auto p = page_of(s, rq);
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kDegraded);
        CHECK(s.watermark_calls == 0);
    }
    SECTION("a cursor page needs no provider at all") {
        const auto fp = drp::filter_fingerprint(request(1000));
        const auto cq = request(1000, drp::encode_cursor({1, kEpoch}, fp));
        const auto p = drp::read_page(s.reader(), s.complete_since_fn(), drp::Watermark{}, s.epoch_fn(),
                                      cq, std::nullopt, nullptr, kBigBudget);
        REQUIRE(p);
    }
}

// ───────────────────────── the refusal table ─────────────────────────────────

TEST_CASE("removals page model: describe_read_error answers every enumerator, one voice for both surfaces",
          "[removals][page_model][refusals]") {
    using E = drp::ReadError;
    for (int i = 0; i < static_cast<int>(E::kCount); ++i) {
        const auto e = static_cast<E>(i);
        INFO("enumerator " << i);
        const auto rest = drp::describe_read_error(e, drp::Surface::kRest);
        const auto mcp = drp::describe_read_error(e, drp::Surface::kMcp);
        CHECK_FALSE(rest.message.empty());
        CHECK(rest.message == mcp.message);
        CHECK(rest.unavailable == mcp.unavailable);
        CHECK(rest.retry_after_ms == mcp.retry_after_ms);
        // A refusal (a 400 / -32602) never carries a retry hint; a 503 always does.
        CHECK((rest.unavailable == (rest.retry_after_ms >= 0)));
    }
    // The out-of-range sentinel is answered like an invalid request, with no domain row.
    const auto sentinel = drp::describe_read_error(E::kCount, drp::Surface::kRest);
    CHECK_FALSE(sentinel.unavailable);
    CHECK_FALSE(sentinel.domain_audit_row);

    // The one failure that writes a domain row is a failed store read, as a best-effort failure row.
    for (const auto surface : {drp::Surface::kRest, drp::Surface::kMcp}) {
        const std::string name = surface == drp::Surface::kRest ? "REST" : "MCP";
        const auto degraded = drp::describe_read_error(E::kDegraded, surface);
        CHECK(degraded.unavailable);
        CHECK(degraded.retry_after_ms == 5000);
        CHECK_FALSE(degraded.retry_after_header);
        CHECK(degraded.domain_audit_row);
        CHECK(degraded.audit_outcome == "failure");
        CHECK(degraded.audit_detail == "device removals (" + name + ") state=store unreadable");

        const auto busy = drp::describe_read_error(E::kBusy, surface);
        CHECK(busy.unavailable);
        CHECK(busy.retry_after_ms == 2000);
        CHECK(busy.retry_after_header);
        CHECK_FALSE(busy.domain_audit_row); // a busy refusal writes NO audit row
        CHECK(busy.audit_outcome.empty());
        CHECK(busy.audit_detail.empty());

        for (const auto e : {E::kNeedsGlobalRead, E::kTooOld, E::kEpochMismatch, E::kCursorMalformed,
                             E::kCursorFilterMismatch}) {
            const auto f = drp::describe_read_error(e, surface);
            INFO("refusal " << static_cast<int>(e));
            CHECK_FALSE(f.unavailable);
            CHECK(f.retry_after_ms == -1);
            CHECK(f.audit_outcome == "denied");
            // Only the scope refusal is audited under the domain verb (like the hardware CI delta's);
            // a refused argument writes no domain row on either transport.
            CHECK(f.domain_audit_row == (e == E::kNeedsGlobalRead));
        }
        const auto scope = drp::describe_read_error(E::kNeedsGlobalRead, surface);
        CHECK(scope.audit_detail == "device removals (" + name + ") state=needs global read");
    }
    // The too-old message is the S4 text, naming the claim, with the watermark taken BEFORE the walks.
    const std::string too_old_text =
        "removed_since is older than this server's removal history (complete_since=1234): keep "
        "next_removed_since from a first page requested with removed_since set to the current time, "
        "then run a full walk of GET /api/v1/hardware-ci and of the installed-software inventory, "
        "reconcile, and continue from the kept value";
    CHECK(drp::describe_read_error(drp::ReadFault{E::kTooOld, 1234}, drp::Surface::kRest).message ==
          too_old_text);
    CHECK(drp::describe_read_error(drp::ReadFault{E::kTooOld, 1234}, drp::Surface::kMcp).message ==
          too_old_text);
    CHECK(drp::removed_since_too_old_message(1234) == too_old_text);
    {
        const std::string rem(drp::describe_read_error(E::kTooOld, drp::Surface::kRest).remediation);
        const auto pos_first = rem.find("first page");
        const auto pos_walk = rem.find("full walks");
        const auto pos_continue = rem.find("continue pulling");
        REQUIRE(pos_first != std::string::npos);
        REQUIRE(pos_walk != std::string::npos);
        REQUIRE(pos_continue != std::string::npos);
        CHECK(pos_first < pos_walk); // the watermark is taken BEFORE the walks
        CHECK(pos_walk < pos_continue);
    }
    // The scope refusal names the credential it needs and no device or count.
    const auto confined = drp::describe_read_error(E::kNeedsGlobalRead, drp::Surface::kRest);
    CHECK(std::string(confined.remediation).find("fleet-wide Inventory:Read grant") != std::string::npos);
    // A cursor refusal: REST sends no remediation, MCP says to omit the cursor.
    CHECK(drp::describe_read_error(E::kCursorMalformed, drp::Surface::kRest).remediation.empty());
    CHECK(drp::describe_read_error(E::kCursorMalformed, drp::Surface::kMcp).remediation ==
          "omit cursor to restart from the first page");
    // An argument refusal decided before any store read: no audit detail on either surface.
    CHECK(drp::describe_read_error(E::kCursorFilterMismatch, drp::Surface::kMcp).audit_detail.empty());
    CHECK(drp::describe_read_error(E::kCursorMalformed, drp::Surface::kRest).audit_detail.empty());
}

// ───────────────────────── JSON and audit text ───────────────────────────────

TEST_CASE("removals page model: the page JSON is exactly the documented shape",
          "[removals][page_model][json]") {
    auto s = store_of(3);
    s.complete_since = 700;
    const auto rq = request(1000, {}, 2);
    auto p = page_of(s, rq);
    REQUIRE(p);
    const json j = drp::page_json(*p);
    CHECK(j["removals"].size() == 2);
    // A tombstone is two fields and nothing else.
    for (const auto& row : j["removals"]) {
        CHECK(row.size() == 2);
        CHECK(row.contains("agent_id"));
        CHECK(row["removed_at"].is_number_integer());
    }
    CHECK(j["next_cursor"].is_string());
    CHECK(j["complete_since"] == 700);
    CHECK(j["next_removed_since"] == 1'699'999'700);
    CHECK(j["epoch"] == kEpoch); // on every page
    CHECK_FALSE(j.contains("page_bytes_capped"));

    // The last page: next_cursor is null (not an empty string), no watermark key on a cursor page.
    const auto cq = request(1000, p->next_cursor, 2);
    const auto last = page_of(s, cq);
    REQUIRE(last);
    const json lj = drp::page_json(*last);
    CHECK(lj["next_cursor"].is_null());
    CHECK_FALSE(lj.contains("next_removed_since"));
    CHECK(lj["complete_since"] == 700);
    CHECK(lj["epoch"] == kEpoch); // a cursor page carries it too

    // The byte-capped marker only when the budget ended the page.
    const auto capped = page_of(s, request(1000), std::nullopt, nullptr, 1);
    REQUIRE(capped);
    CHECK(drp::page_json(*capped)["page_bytes_capped"] == true);
}

TEST_CASE("removals page model: row_wire_bytes is the byte length of the served row",
          "[removals][page_model][json]") {
    const DeviceRemovalRow row{3, "device-\xc3\xa9", 1234567890};
    CHECK(drp::row_wire_bytes(row) ==
          drp::row_json(row).dump(-1, ' ', false, json::error_handler_t::replace).size());
    // A row whose id is not valid UTF-8 still measures and serialises (replacement, no throw).
    const DeviceRemovalRow bad{4, "bad-\xff", 5};
    CHECK(drp::row_wire_bytes(bad) > 0);
}

TEST_CASE("removals page model: the audit detail carries a count and never a device id",
          "[removals][page_model][audit]") {
    auto s = store_of(2);
    const auto first = page_of(s, request(1000));
    REQUIRE(first);
    CHECK(drp::audit_detail(*first, request(1000), "REST") == "device removals (REST): rows=2");
    CHECK(drp::audit_detail(*first, request(1000), "MCP") == "device removals (MCP): rows=2");
    const auto fp = drp::filter_fingerprint(request(1000));
    const auto rq = request(1000, drp::encode_cursor({1, kEpoch}, fp));
    const auto cont = page_of(s, rq);
    REQUIRE(cont);
    const std::string d = drp::audit_detail(*cont, rq, "REST");
    CHECK(d == "device removals (REST): rows=1 page=continuation");
    CHECK(d.find("d2") == std::string::npos);
    CHECK(drp::audit_detail_store_unreadable("MCP") == "device removals (MCP) state=store unreadable");
    CHECK(drp::kAuditTargetType == "Inventory");
    CHECK(drp::kAuditTargetId == "fleet");
}

// ───────────────────────── the database epoch ────────────────────────────────

TEST_CASE("removals page model: the epoch token shape, the exact messages and the parsers",
          "[removals][page_model][epoch][params]") {
    SECTION("is_epoch_token accepts exactly e1: and 16 lowercase hex digits") {
        CHECK(drp::is_epoch_token("e1:0123456789abcdef"));
        CHECK(drp::is_epoch_token("e1:0000000000000000"));
        for (const char* bad : {"", "e1:", "e1:0123456789abcde", "e1:0123456789abcdef0",
                                "e1:0123456789ABCDEF", "e2:0123456789abcdef", "E1:0123456789abcdef",
                                "0123456789abcdef", "e1:0123456789abcdeg", " e1:0123456789abcdef",
                                "e1:0123456789abcdef "}) {
            INFO(bad);
            CHECK_FALSE(drp::is_epoch_token(bad));
        }
    }
    SECTION("the shared message constants are the exact texts") {
        CHECK(drp::kEpochMismatchMessage ==
              "database epoch changed (restore or failover): request a first page with removed_since set "
              "to the current time and no epoch parameter, keep its next_removed_since and epoch, then "
              "run the full walks of GET /api/v1/hardware-ci and of the installed-software inventory, "
              "reconcile, and continue from the kept values");
        CHECK(drp::kEpochMismatchRemediation ==
              "request a first page with removed_since set to the current time and no epoch parameter, "
              "keep its next_removed_since and epoch, then run full walks of the hardware CI and the "
              "installed software, reconcile your copy, and continue pulling removals from the kept "
              "values");
    }
    SECTION("REST: an absent epoch is none, a well-formed one is kept") {
        const auto none = drp::parse_params(params({{"removed_since", "5"}}), kNow);
        REQUIRE(none);
        CHECK_FALSE(none->epoch.has_value());
        const auto some = drp::parse_params(params({{"removed_since", "5"}, {"epoch", kEpoch}}), kNow);
        REQUIRE(some);
        REQUIRE(some->epoch.has_value());
        CHECK(*some->epoch == kEpoch);
    }
    SECTION("REST: a present but empty or malformed epoch is refused, never read as absent") {
        for (const char* bad : {"", "e1:", "garbage", "e1:0123456789ABCDEF", "e1:0123456789abcdef0",
                                "e2:0123456789abcdef"}) {
            INFO(bad);
            const auto r = drp::parse_params(params({{"removed_since", "5"}, {"epoch", bad}}), kNow);
            REQUIRE_FALSE(r);
            CHECK(r.error() == drp::kEpochInvalidMessage);
        }
    }
    SECTION("REST: a repeated epoch keeps its first value") {
        const auto r = drp::parse_params(
            drp::Params{{"removed_since", "5"}, {"epoch", kEpoch}, {"epoch", "garbage"}}, kNow);
        REQUIRE(r);
        CHECK(*r->epoch == kEpoch);
    }
    SECTION("MCP: a string token is kept, any other type or spelling is refused") {
        const auto ok = drp::request_from_args(json{{"removed_since", 5}, {"epoch", kEpoch}}, kNow);
        REQUIRE(ok);
        CHECK(*ok->epoch == kEpoch);
        const auto none = drp::request_from_args(json{{"removed_since", 5}}, kNow);
        REQUIRE(none);
        CHECK_FALSE(none->epoch.has_value());
        for (const json& bad : {json(nullptr), json(5), json(true), json::array(), json::object(),
                                json(""), json("e1:xyz"), json("e1:0123456789ABCDEF"),
                                json("e1:0123456789abcdef0")}) {
            INFO(bad.dump());
            const auto r = drp::request_from_args(json{{"removed_since", 5}, {"epoch", bad}}, kNow);
            REQUIRE_FALSE(r);
            CHECK(r.error().message == drp::kEpochInvalidMessage);
        }
    }
}

TEST_CASE("removals page model: the cursor carries the epoch and a foreign epoch is not a malformed cursor",
          "[removals][page_model][epoch][cursor]") {
    const auto fp = drp::filter_fingerprint(request(1000));
    const std::string a = drp::encode_cursor({9, kEpoch}, fp);
    const std::string b = drp::encode_cursor({9, kOtherEpoch}, fp);
    CHECK(a != b); // the epoch is in the payload
    const auto back_a = drp::decode_cursor(a, fp);
    const auto back_b = drp::decode_cursor(b, fp);
    REQUIRE(back_a);
    REQUIRE(back_b);
    CHECK(back_a->after_seq == 9);
    CHECK(back_a->epoch == kEpoch);
    CHECK(back_b->epoch == kOtherEpoch);
    // Round trip, canonical re-encode: decode then encode gives back the same token.
    CHECK(drp::encode_cursor(*back_a, fp) == a);
    // The size cap still holds: a normal token is far below it.
    CHECK(a.size() < drp::kCursorMaxBytes);
    // Tampering with the epoch bytes of the payload re-encodes to another token: refused as malformed.
    std::string tampered = a;
    tampered.back() = tampered.back() == 'A' ? 'B' : 'A';
    const auto r = drp::decode_cursor(tampered, fp);
    CHECK_FALSE((r && r->epoch == kEpoch && r->after_seq == 9));
}

// A payload whose length is not a multiple of 3 ends in a base64url character that carries unused tail
// bits: two spellings of the same bytes. The canonical re-encode check must refuse the second spelling.
// Kills: a decoder that accepts a flipped tail bit (a second spelling of one position, which would defeat
// the one-spelling-per-position rule and the cursor's bound to its first page).
TEST_CASE("removals page model: a cursor whose payload is not a multiple of 3 bytes refuses a flipped tail bit",
          "[removals][page_model][epoch][cursor]") {
    const auto fp = drp::filter_fingerprint(request(1000));
    const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    // A 2-digit seq gives a 28-byte payload (28 % 3 == 1: four spare bits), a 3-digit seq a 29-byte one
    // (29 % 3 == 2: two spare bits). The payload is "<len>:<seq>\x1f<len>:<epoch>\x1f".
    for (const long long seq : {12LL, 123LL}) {
        INFO("seq " << seq);
        const std::string good = drp::encode_cursor({seq, kEpoch}, fp);
        const std::string payload_b64 = good.substr(good.rfind(':') + 1);
        const auto raw = keyset::b64url_decode(payload_b64);
        REQUIRE(raw);
        REQUIRE(raw->size() % 3 != 0); // so tail bits exist
        REQUIRE(drp::decode_cursor(good, fp));
        // Flip the lowest bit of the last character: a spare (padding) bit, so the same bytes result
        // if a decoder ignores it.
        const auto pos = alphabet.find(good.back());
        REQUIRE(pos != std::string::npos);
        std::string tampered = good;
        tampered.back() = alphabet[pos ^ 1u];
        REQUIRE(tampered != good);
        const auto r = drp::decode_cursor(tampered, fp);
        REQUIRE_FALSE(r);
        CHECK(r.error() == drp::CursorError::kMalformed);
    }
}

TEST_CASE("removals page model: read_page checks the epoch before any row, on every page",
          "[removals][page_model][epoch][page]") {
    const auto fp = drp::filter_fingerprint(request(1000));
    SECTION("a matching epoch parameter serves the page and names the epoch") {
        auto s = store_of(3);
        auto rq = request(1000);
        rq.epoch = kEpoch;
        const auto p = page_of(s, rq);
        REQUIRE(p);
        CHECK(p->epoch == kEpoch);
        CHECK(p->rows.size() == 3);
        CHECK(drp::page_json(*p)["epoch"] == kEpoch);
    }
    SECTION("no epoch parameter is served (documented as unprotected) and still names the epoch") {
        auto s = store_of(3);
        const auto p = page_of(s, request(1000));
        REQUIRE(p);
        CHECK(p->epoch == kEpoch);
    }
    SECTION("a mismatching epoch parameter is refused before any read, with no slot or call left over") {
        auto s = store_of(3);
        BulkReadSlots slots(1, std::chrono::milliseconds{20});
        auto rq = request(1000);
        rq.epoch = kOtherEpoch;
        const auto p = page_of(s, rq, std::nullopt, &slots);
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kEpochMismatch);
        CHECK(s.reads == 0);             // nothing was read, so nothing was discarded
        CHECK(s.watermark_calls == 0);
        CHECK(s.complete_since_calls == 0);
        CHECK(s.epoch_calls == 1);
        CHECK(slots.in_use() == 0);      // the slot is released
        CHECK(slots.try_acquire()); // and can be taken again
    }
    SECTION("a cursor minted under another epoch is the SAME refusal, with no epoch parameter") {
        auto s = store_of(5);
        const auto foreign = drp::encode_cursor({1, kOtherEpoch}, fp);
        const auto p = page_of(s, request(1000, foreign));
        REQUIRE_FALSE(p);
        CHECK(p.error() == drp::ReadError::kEpochMismatch); // not kCursorMalformed
        CHECK(s.reads == 0);
        // The matching cursor on the same store is served.
        const auto ok = page_of(s, request(1000, drp::encode_cursor({1, kEpoch}, fp)));
        REQUIRE(ok);
        CHECK(ok->rows.front().seq == 2);
    }
    SECTION("the parameter is checked on a cursor page too") {
        auto s = store_of(5);
        auto rq = request(1000, drp::encode_cursor({1, kEpoch}, fp));
        rq.epoch = kOtherEpoch;
        const auto bad = page_of(s, rq);
        REQUIRE_FALSE(bad);
        CHECK(bad.error() == drp::ReadError::kEpochMismatch);
        rq.epoch = kEpoch;
        CHECK(page_of(s, rq));
    }
    SECTION("a restore between two pages of one walk refuses the second") {
        auto s = store_of(5);
        const auto first = page_of(s, request(1000, {}, 2));
        REQUIRE(first);
        REQUIRE_FALSE(first->next_cursor.empty());
        s.epoch = kOtherEpoch; // the database was restored between the pages
        const auto next = page_of(s, request(1000, first->next_cursor, 2));
        REQUIRE_FALSE(next);
        CHECK(next.error() == drp::ReadError::kEpochMismatch);
    }
    SECTION("every minted cursor carries the epoch the page was read under") {
        auto s = store_of(5);
        const auto first = page_of(s, request(1000, {}, 2));
        REQUIRE(first);
        const auto pos = drp::decode_cursor(first->next_cursor, fp);
        REQUIRE(pos);
        CHECK(pos->epoch == kEpoch);
        CHECK(pos->after_seq == first->rows.back().seq);
    }
    SECTION("a failed or unwired epoch provider is kDegraded, never a page without an epoch") {
        auto s = store_of(3);
        BulkReadSlots slots(1, std::chrono::milliseconds{20});
        s.epoch = std::nullopt;
        const auto failed = page_of(s, request(1000), std::nullopt, &slots);
        REQUIRE_FALSE(failed);
        CHECK(failed.error() == drp::ReadError::kDegraded);
        CHECK(s.reads == 0);
        CHECK(slots.in_use() == 0);
        const auto unwired = drp::read_page(s.reader(), s.complete_since_fn(), s.watermark_fn(),
                                            drp::EpochProvider{}, request(1000), std::nullopt, &slots,
                                            kBigBudget);
        REQUIRE_FALSE(unwired);
        CHECK(unwired.error() == drp::ReadError::kDegraded);
        CHECK(s.reads == 0);
        CHECK(slots.in_use() == 0);
    }
    SECTION("the order of the store reads: epoch, rows, watermark, complete_since") {
        auto s = store_of(2);
        std::vector<std::string> order;
        const drp::Reader reader = [&](const DeviceRemovalQuery& q) {
            order.push_back("rows");
            return s.read(q);
        };
        const drp::EpochProvider epoch = [&] {
            order.push_back("epoch");
            return s.epoch;
        };
        const drp::Watermark watermark = [&] {
            order.push_back("watermark");
            return s.watermark;
        };
        const drp::CompleteSince since = [&] {
            order.push_back("complete_since");
            return s.complete_since;
        };
        const auto p =
            drp::read_page(reader, since, watermark, epoch, request(1000), std::nullopt, nullptr, kBigBudget);
        REQUIRE(p);
        CHECK(order == std::vector<std::string>{"epoch", "rows", "watermark", "complete_since"});
    }
    SECTION("the existing refusals keep their order around it") {
        auto s = store_of(3);
        // A confined caller is refused FIRST: the epoch is never read.
        auto bad_epoch = request(1000);
        bad_epoch.epoch = kOtherEpoch;
        const auto confined = page_of(s, bad_epoch, authz::VisibleSet{std::unordered_set<std::string>{"d1"}});
        REQUIRE_FALSE(confined);
        CHECK(confined.error() == drp::ReadError::kNeedsGlobalRead);
        CHECK(s.epoch_calls == 0);
        // A refused cursor comes before the epoch read.
        const auto malformed = page_of(s, request(1000, "garbage"));
        REQUIRE_FALSE(malformed);
        CHECK(malformed.error() == drp::ReadError::kCursorMalformed);
        CHECK(s.epoch_calls == 0);
        // A busy refusal comes before the epoch read (no slot, no epoch lease).
        BulkReadSlots slots(1, std::chrono::milliseconds{20});
        auto held = slots.try_acquire();
        REQUIRE(held);
        const auto busy = page_of(s, request(1000), std::nullopt, &slots);
        REQUIRE_FALSE(busy);
        CHECK(busy.error() == drp::ReadError::kBusy);
        CHECK(s.epoch_calls == 0);
        // The epoch refusal comes before the too-old check: both would apply, the epoch wins.
        s.complete_since = 5000;
        const auto both = page_of(s, bad_epoch);
        REQUIRE_FALSE(both);
        CHECK(both.error() == drp::ReadError::kEpochMismatch);
        CHECK(s.reads == 0);
    }
}

TEST_CASE("removals page model: an epoch mismatch is a terminal argument refusal on both surfaces",
          "[removals][page_model][epoch][refusals]") {
    using E = drp::ReadError;
    for (const auto surface : {drp::Surface::kRest, drp::Surface::kMcp}) {
        const auto f = drp::describe_read_error(E::kEpochMismatch, surface);
        CHECK(f.message == drp::kEpochMismatchMessage);
        CHECK(f.remediation == drp::kEpochMismatchRemediation);
        CHECK_FALSE(f.unavailable);
        CHECK(f.retry_after_ms == -1); // terminal: no retry hint
        CHECK_FALSE(f.retry_after_header);
        CHECK_FALSE(f.domain_audit_row); // no domain row on either transport
        CHECK(f.audit_outcome == "denied");
        CHECK(f.audit_detail == "invalid arguments: epoch mismatch");
        CHECK(f.audit_detail.find("e1:") == std::string::npos); // no epoch value in an audit row
    }
}
