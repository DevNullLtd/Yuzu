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
