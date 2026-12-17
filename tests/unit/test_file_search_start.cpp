/**
 * test_file_search_start.cpp -- the approval start token of the on-demand file search plugin
 * (agents/plugins/file_search/src/file_search_start.hpp): its codec, its single-use ledger and the wrapper
 * that answers it for a refused or failed first step. Proven over a fake slice function; one case runs the
 * real driver to show a start token the wrapper does not redeem is refused before the slot.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - codec: a token that opens for another query, binding or key, a number that is not canonical, a count
 *    of three or more or a serial of zero fails the codec cases.
 *  - ledger: a token that redeems twice, for another binding or a stale serial, or an eviction that drops
 *    a newer entry, fails the ledger cases.
 *  - wrapper: a token for a busy or failed first step that is missing, that survives its third failure or
 *    is issued for a call that carried a real cursor or no binding fails the wrapper cases.
 */
#include <catch2/catch_test_macros.hpp>

#include <file_search_query.hpp>

#include "file_search_driver.hpp"
#include "file_search_start.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::file_search;
namespace fsr = yuzu::shared::file_search;

namespace {

CursorKey key_of(unsigned char fill = 0x42) {
    CursorKey k{};
    k.fill(fill);
    return k;
}

fsr::QueryHash hash_of(std::uint8_t fill) {
    fsr::QueryHash h{};
    h.fill(fill);
    return h;
}

const std::string kBindingA(64, 'a');
const std::string kBindingB(64, 'b');

} // namespace

TEST_CASE("start token: a token round-trips for the same query, binding and key and re-encodes to itself",
          "[file_search][file_search_start]") {
    const auto key = key_of();
    for (const StartToken t : {StartToken{0, 1}, StartToken{1, 7}, StartToken{2, UINT64_MAX}}) {
        const std::string text = encode_start_token(t, hash_of(1), kBindingA, key);
        REQUIRE_FALSE(text.empty());
        CHECK(text.starts_with("fss1."));
        CHECK(decode_start_token(text, hash_of(1), kBindingA, key) == t);
        // the server's carries_token rule: printable, no space, shorter than a request cursor may be
        CHECK(std::ranges::all_of(text, [](char c) { return c >= 0x21 && c <= 0x7e; }));
        CHECK(text.size() < kMaxRequestCursorBytes);
        CHECK(text.size() < kMaxStartTokenBytes);
    }
}

TEST_CASE("start token: another binding, query, key, a flipped or cut token and an fsv1 cursor are refused",
          "[file_search][file_search_start]") {
    const auto key = key_of();
    const std::string text = encode_start_token({1, 5}, hash_of(1), kBindingA, key);
    REQUIRE(decode_start_token(text, hash_of(1), kBindingA, key).has_value());
    CHECK_FALSE(decode_start_token(text, hash_of(1), kBindingB, key));
    CHECK_FALSE(decode_start_token(text, hash_of(1), "", key));
    CHECK_FALSE(decode_start_token(text, hash_of(2), kBindingA, key));
    CHECK_FALSE(decode_start_token(text, hash_of(1), kBindingA, key_of(0x43)));
    CHECK_FALSE(decode_start_token(text, hash_of(1), kBindingA, CursorKey{}));
    CHECK_FALSE(decode_start_token(text.substr(0, text.size() - 1), hash_of(1), kBindingA, key));
    CHECK_FALSE(decode_start_token(text + "0", hash_of(1), kBindingA, key));
    CHECK_FALSE(decode_start_token("", hash_of(1), kBindingA, key));
    CHECK_FALSE(decode_start_token("fsv1.0." + std::string(16, 'a') + "." + std::string(16, 'b') + ".fs1:AAAA." +
                                       std::string(32, 'c'),
                                   hash_of(1), kBindingA, key));
    for (std::size_t i = 0; i < text.size(); ++i) {
        std::string flipped = text;
        flipped[i] = flipped[i] == 'x' ? 'y' : 'x';
        INFO("byte " << i);
        CHECK_FALSE(decode_start_token(flipped, hash_of(1), kBindingA, key));
    }
}

TEST_CASE("start token: a count of three, a serial of zero, an unset key or a malformed binding never "
          "encode",
          "[file_search][file_search_start]") {
    const auto key = key_of();
    CHECK(encode_start_token({3, 1}, hash_of(1), kBindingA, key).empty());
    CHECK(encode_start_token({0, 0}, hash_of(1), kBindingA, key).empty());
    CHECK(encode_start_token({0, 1}, hash_of(1), kBindingA, CursorKey{}).empty());
    CHECK(encode_start_token({0, 1}, hash_of(1), "", key).empty());
    CHECK(encode_start_token({0, 1}, hash_of(1), std::string(64, 'A'), key).empty());
    CHECK(encode_start_token({0, 1}, hash_of(1), std::string(63, 'a'), key).empty());
    CHECK_FALSE(valid_approval_binding(std::string(65, 'a')));
    CHECK(valid_approval_binding(kBindingA));
}

TEST_CASE("start token: a sealed body with a non-canonical number, a count of three or a zero serial "
          "never decodes",
          "[file_search][file_search_start]") {
    namespace st = yuzu::shared::sealed_token;
    const auto key = key_of();
    const std::string qh = start_detail::hash_hex(hash_of(1));
    // Sealed under the right key and label: only the body's shape can refuse these.
    for (const char* numbers : {"01.5", "0.05", "+1.5", "1.+5", "3.5", "0.0", "0.18446744073709551616", "-0.5",
                                "0.5 "}) {
        const std::string text =
            st::seal(kStartTokenPrefix, kStartSealLabel, std::string(numbers) + "." + qh + "." + kBindingA, key);
        INFO(numbers);
        REQUIRE_FALSE(text.empty());
        CHECK_FALSE(decode_start_token(text, hash_of(1), kBindingA, key));
    }
    const std::string good = st::seal(kStartTokenPrefix, kStartSealLabel, "1.5." + qh + "." + kBindingA, key);
    CHECK(decode_start_token(good, hash_of(1), kBindingA, key) == StartToken{1, 5});
    // too few fields and an extra field
    CHECK_FALSE(decode_start_token(st::seal(kStartTokenPrefix, kStartSealLabel, "1.5." + qh, key), hash_of(1),
                                   kBindingA, key));
    CHECK_FALSE(decode_start_token(
        st::seal(kStartTokenPrefix, kStartSealLabel, "1.5." + qh + "." + kBindingA + ".x", key), hash_of(1),
        kBindingA, key));
}

namespace {

std::string binding_n(unsigned n) {
    std::string b(64, '0');
    const std::string digits = std::to_string(n);
    b.replace(b.size() - digits.size(), digits.size(), digits);
    return b;
}

} // namespace

TEST_CASE("start ledger: begin is true once per binding", "[file_search][file_search_start]") {
    StartLedger ledger;
    CHECK(ledger.begin(kBindingA));
    CHECK_FALSE(ledger.begin(kBindingA));
    CHECK(ledger.begin(kBindingB));
    CHECK_FALSE(ledger.begin(kBindingB));
}

TEST_CASE("start ledger: a token redeems once, for its own binding and serial only",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    CHECK(ledger.issue(kBindingA) == 0); // no entry yet
    REQUIRE(ledger.begin(kBindingA));
    REQUIRE(ledger.begin(kBindingB));

    const auto first = ledger.issue(kBindingA);
    REQUIRE(first != 0);
    CHECK_FALSE(ledger.take(kBindingB, first)); // another binding
    CHECK_FALSE(ledger.take(kBindingA, 0));
    CHECK_FALSE(ledger.take(kBindingA, first + 1));
    CHECK(ledger.take(kBindingA, first));
    CHECK_FALSE(ledger.take(kBindingA, first)); // a second use

    // a newer token replaces the outstanding one: the stale serial is refused
    const auto second = ledger.issue(kBindingA);
    const auto third = ledger.issue(kBindingA);
    REQUIRE(second != 0);
    REQUIRE(third != second);
    CHECK_FALSE(ledger.take(kBindingA, second));
    CHECK(ledger.take(kBindingA, third));
}

TEST_CASE("start ledger: the 257th binding evicts the oldest entry and only that one",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    for (unsigned i = 0; i < kMaxStartBindings; ++i)
        REQUIRE(ledger.begin(binding_n(i)));
    const auto oldest = ledger.issue(binding_n(0));
    const auto newest = ledger.issue(binding_n(255));
    REQUIRE(oldest != 0);
    REQUIRE(newest != 0);

    REQUIRE(ledger.begin(binding_n(256)));
    CHECK_FALSE(ledger.take(binding_n(0), oldest)); // evicted: its token is refused
    CHECK(ledger.issue(binding_n(0)) == 0);
    CHECK(ledger.take(binding_n(255), newest)); // every other entry survives
    CHECK_FALSE(ledger.begin(binding_n(1)));
    CHECK(ledger.begin(binding_n(0))); // an evicted binding can begin again
}

// ---- the wrapper ----

namespace {

/// A request for `pattern` under `binding` ("" is none) with `cursor`.
Request request_of(const std::string& binding, const std::string& cursor = "", const std::string& pattern = "abc*") {
    auto r = parse_request("/r", pattern, "files", cursor, fsr::byte_exact());
    REQUIRE(r.has_value());
    r->approval_binding = binding;
    return std::move(*r);
}

fsr::QueryHash hash_for(const Request& r) {
    return fsr::query_hash(r.query);
}

/// A scripted slice: answers `next` and records every request it was handed.
struct FakeSlice {
    Status status{Status::busy};
    std::string reason{"device_busy"};
    std::string cursor; // the slice's own cursor, if it issues one
    std::vector<Request> seen;

    SliceResult operator()(const Request& r) {
        seen.push_back(r);
        SliceResult out;
        out.status = status;
        out.reason = reason;
        out.cursor = cursor;
        if (!cursor.empty())
            out.rows.push_back(format_cursor_row(cursor));
        out.rows.push_back(format_search_row({.status = status, .reason = reason}));
        return out;
    }
    [[nodiscard]] std::function<SliceResult(const Request&)> fn() {
        return [this](const Request& r) { return (*this)(r); };
    }
    void answer(Status s, std::string why) {
        status = s;
        reason = std::move(why);
    }
};

bool has_cursor_row_before_trailer(const SliceResult& r) {
    return r.rows.size() >= 2 && r.rows[r.rows.size() - 2] == format_cursor_row(r.cursor) && !r.cursor.empty();
}

} // namespace

TEST_CASE("start wrapper: with no binding a busy and a failed first step are returned unchanged",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    for (const std::string& binding : {std::string{}, std::string("not-a-binding")}) {
        slice.answer(Status::busy, "device_busy");
        const auto busy = run_search_call(request_of(binding), key_of(), ledger, slice.fn());
        slice.answer(Status::failed, "timed_out");
        const auto failed = run_search_call(request_of(binding), key_of(), ledger, slice.fn());
        CHECK(busy.cursor.empty());
        CHECK(busy.rows.size() == 1);
        CHECK(failed.cursor.empty());
        CHECK(failed.rows.size() == 1);
    }
    CHECK(ledger.begin(kBindingA)); // the ledger was never touched
}

TEST_CASE("start wrapper: a busy first step answers a start token that reruns the search as a first step "
          "once",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    const auto first = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    REQUIRE(has_cursor_row_before_trailer(first));
    CHECK(first.status == Status::busy);
    CHECK(first.rows.back().starts_with("search|busy|"));
    CHECK(decode_start_token(first.cursor, hash_for(request_of(kBindingA)), kBindingA, key_of()) ==
          StartToken{0, 1});

    // the token reaches the slice as a FIRST step: its cursor is cleared
    slice.answer(Status::ok, "none");
    const auto retried = run_search_call(request_of(kBindingA, first.cursor), key_of(), ledger, slice.fn());
    REQUIRE(slice.seen.size() == 2);
    CHECK(slice.seen[1].cursor.empty());
    CHECK(retried.cursor.empty());
    CHECK(retried.rows.size() == 1);

    // a second use is passed through as a cursor
    run_search_call(request_of(kBindingA, first.cursor), key_of(), ledger, slice.fn());
    REQUIRE(slice.seen.size() == 3);
    CHECK(slice.seen[2].cursor == first.cursor);
}

TEST_CASE("start wrapper: a start token already used is refused by the real driver before the slot",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    const auto first = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    REQUIRE_FALSE(first.cursor.empty());
    run_search_call(request_of(kBindingA, first.cursor), key_of(), ledger, slice.fn()); // spends it

    SearchState state;
    std::atomic<bool> slot{false};
    Boundaries b{.state = state, .slot = slot};
    b.cursor_key = key_of();
    int real_runs = 0;
    const auto real = [&](const Request& r) {
        ++real_runs;
        return run_slice(r, b);
    };
    const auto again = run_search_call(request_of(kBindingA, first.cursor), key_of(), ledger, real);
    CHECK(real_runs == 1);
    CHECK(again.status == Status::invalid);
    CHECK(again.reason == "bad_cursor");
    CHECK(again.rows.size() == 1);
    CHECK(again.cursor.empty());
    CHECK_FALSE(slot.load());
}

TEST_CASE("start wrapper: a token issued under one binding is refused for another person or none",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    const auto first = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    REQUIRE_FALSE(first.cursor.empty());
    ledger.begin(kBindingB);

    SearchState state;
    std::atomic<bool> slot{false};
    Boundaries b{.state = state, .slot = slot};
    b.cursor_key = key_of();
    const auto real = [&](const Request& r) { return run_slice(r, b); };
    for (const std::string& other : {kBindingB, std::string{}}) {
        const auto refused = run_search_call(request_of(other, first.cursor), key_of(), ledger, real);
        INFO("binding of " << other.size() << " bytes");
        CHECK(refused.status == Status::invalid);
        CHECK(refused.reason == "bad_cursor");
        CHECK(refused.cursor.empty());
    }
    // the refused attempts spent nothing: the approved person's token still redeems
    slice.answer(Status::ok, "none");
    run_search_call(request_of(kBindingA, first.cursor), key_of(), ledger, slice.fn());
    REQUIRE(slice.seen.size() == 2);
    CHECK(slice.seen[1].cursor.empty());
}

TEST_CASE("start wrapper: three failed first steps in all, the third answers no token",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    slice.answer(Status::failed, "timed_out");
    const auto qh = hash_for(request_of(kBindingA));

    auto r = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    REQUIRE(has_cursor_row_before_trailer(r));
    CHECK(decode_start_token(r.cursor, qh, kBindingA, key_of())->failed == 1);

    r = run_search_call(request_of(kBindingA, r.cursor), key_of(), ledger, slice.fn());
    REQUIRE(has_cursor_row_before_trailer(r));
    CHECK(decode_start_token(r.cursor, qh, kBindingA, key_of())->failed == 2);

    r = run_search_call(request_of(kBindingA, r.cursor), key_of(), ledger, slice.fn());
    CHECK(r.cursor.empty());
    CHECK(r.rows.size() == 1);
    CHECK(r.status == Status::failed);
    CHECK(slice.seen.size() == 3);
    // the first command handed again after the third failure is refused before the slice runs
    const auto replay = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    CHECK(replay.status == Status::invalid);
    CHECK(replay.reason == "bad_cursor");
    CHECK(slice.seen.size() == 3);
}

TEST_CASE("start wrapper: a busy answer keeps the count however often it repeats",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    const auto qh = hash_for(request_of(kBindingA));
    const auto failed_count = [&](const SliceResult& r) {
        const auto t = decode_start_token(r.cursor, qh, kBindingA, key_of());
        REQUIRE(t.has_value());
        return t->failed;
    };

    slice.answer(Status::failed, "timed_out");
    auto r = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    CHECK(failed_count(r) == 1);
    slice.answer(Status::busy, "busy");
    for (int i = 0; i < 6; ++i) {
        r = run_search_call(request_of(kBindingA, r.cursor), key_of(), ledger, slice.fn());
        REQUIRE(has_cursor_row_before_trailer(r));
        CHECK(failed_count(r) == 1);
    }
    slice.answer(Status::failed, "timed_out");
    r = run_search_call(request_of(kBindingA, r.cursor), key_of(), ledger, slice.fn());
    CHECK(failed_count(r) == 2);
}

TEST_CASE("start wrapper: ok and invalid first steps get no token and a real cursor is never rewritten",
          "[file_search][file_search_start]") {
    FakeSlice slice;
    for (const auto& [status, why] : {std::pair{Status::ok, "none"}, std::pair{Status::invalid, "bad_kinds"}}) {
        StartLedger ledger;
        slice.answer(status, why);
        const auto r = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
        CHECK(r.cursor.empty());
        CHECK(r.rows.size() == 1);
    }
    // a slice that issues its own cursor keeps it
    StartLedger ledger;
    slice.answer(Status::ok, "none");
    slice.cursor = "fsv1.own";
    const auto own = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    CHECK(own.cursor == "fsv1.own");
    CHECK(own.rows.size() == 2);

    // a call carrying a real cursor is passed through whatever it answers, and starts no chain
    StartLedger fresh;
    slice.cursor.clear();
    slice.answer(Status::failed, "timed_out");
    const auto before = slice.seen.size();
    const auto real = run_search_call(request_of(kBindingA, "fsv1.real"), key_of(), fresh, slice.fn());
    REQUIRE(slice.seen.size() == before + 1);
    CHECK(slice.seen.back().cursor == "fsv1.real");
    CHECK(real.cursor.empty());
    CHECK(real.rows.size() == 1);
    CHECK(fresh.begin(kBindingA)); // the ledger never saw the binding
}

TEST_CASE("start wrapper: a start token for another search is refused", "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    const auto first = run_search_call(request_of(kBindingA, "", "abc*"), key_of(), ledger, slice.fn());
    REQUIRE_FALSE(first.cursor.empty());
    run_search_call(request_of(kBindingA, first.cursor, "xyz*"), key_of(), ledger, slice.fn());
    REQUIRE(slice.seen.size() == 2);
    CHECK(slice.seen[1].cursor == first.cursor); // passed through, not rewritten into a first step
}

TEST_CASE("start wrapper: a first command handed over again is refused without running and issues no token",
          "[file_search][file_search_start]") {
    for (const auto& [status, why] : {std::pair{Status::busy, "device_busy"}, std::pair{Status::failed, "timed_out"}}) {
        StartLedger ledger;
        FakeSlice slice;
        slice.answer(status, why);
        const auto first = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
        REQUIRE_FALSE(first.cursor.empty());

        const auto again = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
        CHECK(slice.seen.size() == 1); // not run: a failed slice here would escape the count
        CHECK(again.status == Status::invalid);
        CHECK(again.reason == "bad_cursor");
        CHECK(again.cursor.empty());
        REQUIRE(again.rows.size() == 1);
        CHECK(again.rows.back() == format_search_row({.status = Status::invalid, .reason = "bad_cursor"}));

        // the first run's token still redeems, once
        slice.answer(Status::ok, "none");
        run_search_call(request_of(kBindingA, first.cursor), key_of(), ledger, slice.fn());
        REQUIRE(slice.seen.size() == 2);
        CHECK(slice.seen[1].cursor.empty());
        run_search_call(request_of(kBindingA, first.cursor), key_of(), ledger, slice.fn());
        CHECK(slice.seen[2].cursor == first.cursor);
    }
}

TEST_CASE("start wrapper: a first step that answered ok leaves its binding begun",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    FakeSlice slice;
    slice.answer(Status::ok, "none");
    CHECK(run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn()).cursor.empty());
    slice.answer(Status::busy, "device_busy");
    const auto second = run_search_call(request_of(kBindingA), key_of(), ledger, slice.fn());
    CHECK(slice.seen.size() == 1);
    CHECK(second.status == Status::invalid);
    CHECK(second.cursor.empty());
    CHECK(second.rows.size() == 1);
}

TEST_CASE("start wrapper: a slice that throws inside a chain is a failed first step with its token",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    const auto qh = hash_for(request_of(kBindingA));
    int calls = 0;
    const auto throwing = [&](const Request&) -> SliceResult {
        ++calls;
        throw std::runtime_error("boom");
    };

    auto r = run_search_call(request_of(kBindingA), key_of(), ledger, throwing); // the first no-cursor call
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "internal_error");
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows.back() == format_search_row({.status = Status::failed, .reason = "internal_error"}));
    REQUIRE(has_cursor_row_before_trailer(r));
    CHECK(decode_start_token(r.cursor, qh, kBindingA, key_of())->failed == 1);

    r = run_search_call(request_of(kBindingA, r.cursor), key_of(), ledger, throwing); // a redeemed token
    REQUIRE(has_cursor_row_before_trailer(r));
    CHECK(decode_start_token(r.cursor, qh, kBindingA, key_of())->failed == 2);

    r = run_search_call(request_of(kBindingA, r.cursor), key_of(), ledger, throwing); // the third failure
    CHECK(r.status == Status::failed);
    CHECK(r.cursor.empty());
    CHECK(r.rows.size() == 1);
    CHECK(calls == 3);
}

TEST_CASE("start wrapper: a slice that throws outside a chain propagates and leaves the ledger alone",
          "[file_search][file_search_start]") {
    StartLedger ledger;
    const auto throwing = [](const Request&) -> SliceResult { throw std::runtime_error("boom"); };

    CHECK_THROWS_AS(run_search_call(request_of(""), key_of(), ledger, throwing), std::runtime_error);
    CHECK_THROWS_AS(run_search_call(request_of(kBindingA, "fsv1.real"), key_of(), ledger, throwing),
                    std::runtime_error);
    CHECK(ledger.begin(kBindingA)); // neither call began a chain

    // a second no-cursor call under a begun binding is refused before the slice runs, so nothing throws
    const auto again = run_search_call(request_of(kBindingA), key_of(), ledger, throwing);
    CHECK(again.status == Status::invalid);
    CHECK(again.reason == "bad_cursor");
    CHECK(ledger.issue(kBindingA) != 0); // the entry is intact and holds no outstanding token to disturb
}
