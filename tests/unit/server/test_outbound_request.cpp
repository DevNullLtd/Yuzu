/**
 * test_outbound_request.cpp -- PR 1.5 (outbound REST engine): the request state table, the
 * refusal codes and the two digests (outbound_request.hpp), and the pack digest (Pack::digest).
 * Pure: no Postgres, no network. Expected values are written out, never derived from the code
 * under test; the digest vectors were computed with an independent SHA-256.
 */
#include "outbound_request.hpp"

#include "outbound_request_support.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>

using namespace yuzu::server::outbound;
using S = RequestState;

namespace {

Sha256Digest sequence_digest() {
    Sha256Digest d{};
    for (std::size_t i = 0; i < d.size(); ++i)
        d[i] = static_cast<std::uint8_t>(i);
    return d;
}

} // namespace

TEST_CASE("request state: names round trip and kCount is not a state", "[outbound_request]") {
    std::set<std::string_view> seen;
    for (std::size_t i = 0; i < kRequestStateCount; ++i) {
        const auto state = static_cast<S>(i);
        CHECK(seen.insert(state_name(state)).second);
        CHECK(state_from_name(state_name(state)) == state);
    }
    CHECK(kRequestStateCount == 9);
    CHECK(state_name(S::kCount) == "unknown");
    CHECK_FALSE(state_from_name("unknown").has_value());
    CHECK_FALSE(state_from_name("").has_value());
    CHECK_FALSE(state_from_name("Pending").has_value());
}

TEST_CASE("request state: terminal and queued sets", "[outbound_request]") {
    for (const auto s : {S::Delivered, S::Dead, S::Cancelled, S::Expired, S::Abandoned})
        CHECK(is_terminal(s));
    for (const auto s : {S::Pending, S::Sending, S::RetryWait, S::NeedsResolution})
        CHECK_FALSE(is_terminal(s));
    for (const auto s : {S::Pending, S::Sending, S::RetryWait, S::NeedsResolution})
        CHECK(counts_toward_queue(s));
    for (const auto s : {S::Delivered, S::Dead, S::Cancelled, S::Expired, S::Abandoned})
        CHECK_FALSE(counts_toward_queue(s));
}

TEST_CASE("request state: transition_allowed over every pair", "[outbound_request]") {
    // The whole table, written out: 1.5 owns pending/retry_wait -> expired; the rest are listed
    // for the PRs that make them.
    const std::set<std::pair<S, S>> allowed = {
        {S::Pending, S::Sending},
        {S::Pending, S::Expired},
        {S::Pending, S::Dead},
        {S::Pending, S::Cancelled},
        {S::RetryWait, S::Sending},
        {S::RetryWait, S::Expired},
        {S::RetryWait, S::Dead},
        {S::RetryWait, S::Cancelled},
        {S::Sending, S::Delivered},
        {S::Sending, S::RetryWait},
        {S::Sending, S::NeedsResolution},
        {S::Sending, S::Dead},
        {S::NeedsResolution, S::Delivered},
        {S::NeedsResolution, S::Pending},
        {S::NeedsResolution, S::Abandoned},
        {S::NeedsResolution, S::Sending},
        {S::Dead, S::Pending},
        {S::Dead, S::Cancelled},
    };
    std::size_t counted = 0;
    for (std::size_t f = 0; f < kRequestStateCount; ++f) {
        for (std::size_t t = 0; t < kRequestStateCount; ++t) {
            const auto from = static_cast<S>(f);
            const auto to = static_cast<S>(t);
            INFO(state_name(from) << " -> " << state_name(to));
            CHECK(transition_allowed(from, to) == (allowed.count({from, to}) == 1));
            if (transition_allowed(from, to))
                ++counted;
        }
    }
    CHECK(counted == allowed.size());
    // A dead request is released only by a cancel (a keyed head) or replayed to pending.
    CHECK_FALSE(transition_allowed(S::Dead, S::Delivered));
    CHECK_FALSE(transition_allowed(S::Dead, S::Abandoned));
    // A claimed request finishes its attempt first.
    CHECK_FALSE(transition_allowed(S::Sending, S::Expired));
    // An ambiguous request is resolved by an operator or by the check of its unclear send: the one
    // move out of needs_resolution into sending is the claim of that check. No move leads from
    // needs_resolution to retry_wait or dead.
    CHECK(transition_allowed(S::NeedsResolution, S::Sending));
    CHECK_FALSE(transition_allowed(S::NeedsResolution, S::RetryWait));
    CHECK_FALSE(transition_allowed(S::NeedsResolution, S::Dead));
    // Out-of-range values allow nothing.
    CHECK_FALSE(transition_allowed(S::kCount, S::Pending));
    CHECK_FALSE(transition_allowed(S::Pending, S::kCount));
}

TEST_CASE("request errors: every code has a distinct name and a fixed message",
          "[outbound_request]") {
    std::set<std::string_view> names;
    std::set<std::string_view> messages;
    for (std::size_t i = 0; i < static_cast<std::size_t>(RequestError::kCount); ++i) {
        const auto e = static_cast<RequestError>(i);
        if (e == RequestError::UnreadableRow)
            continue; // the one alias: its wire form is DbError's, checked below
        CHECK(names.insert(request_error_name(e)).second);
        CHECK(messages.insert(request_error_message(e)).second);
        CHECK(request_error_name(e) != "unknown");
        CHECK(request_error_message(e) != "unknown");
    }
    CHECK(request_error_name(RequestError::UnreadableRow) ==
          request_error_name(RequestError::DbError));
    CHECK(request_error_message(RequestError::UnreadableRow) ==
          request_error_message(RequestError::DbError));
    CHECK(request_error_name(RequestError::kCount) == "unknown");
    CHECK(request_error_name(RequestError::KeyConflict) == "key_conflict");
    CHECK(retry_after_seconds(RequestError::QueueFull) == 30);
    CHECK(retry_after_seconds(RequestError::Busy) == 5);
    CHECK(retry_after_seconds(RequestError::KeyConflict) == 0);
    CHECK(retry_after_seconds(RequestError::BadCallerKey) == 0);
    CHECK(request_error_name(RequestError::BadOrderingKey) == "bad_ordering_key");
    CHECK(request_error_message(RequestError::BadOrderingKey) ==
          "the ordering key is not 1 to 128 characters of letters, digits and . _ : -");
    CHECK(retry_after_seconds(RequestError::BadOrderingKey) == 0);
}

TEST_CASE("caller key syntax", "[outbound_request]") {
    CHECK(valid_caller_key("a"));
    CHECK(valid_caller_key("Order-42:retry_1.x"));
    CHECK(valid_caller_key(std::string(128, 'k')));
    CHECK_FALSE(valid_caller_key(""));
    CHECK_FALSE(valid_caller_key(std::string(129, 'k')));
    CHECK_FALSE(valid_caller_key("has space"));
    CHECK_FALSE(valid_caller_key("slash/"));
    CHECK_FALSE(valid_caller_key("new\nline"));
    CHECK_FALSE(valid_caller_key(std::string{"nul\0byte", 8}));
    CHECK_FALSE(valid_caller_key("caf\xC3\xA9"));
}

TEST_CASE("ordering key syntax: the same rule as a caller key", "[outbound_request]") {
    CHECK(kMaxOrderingKeyBytes == 128);
    CHECK(valid_ordering_key("a"));
    CHECK(valid_ordering_key("record:42.v1_x-y"));
    CHECK(valid_ordering_key(std::string(128, 'k')));
    CHECK_FALSE(valid_ordering_key(""));
    CHECK_FALSE(valid_ordering_key(std::string(129, 'k')));
    CHECK_FALSE(valid_ordering_key("has space"));
    CHECK_FALSE(valid_ordering_key("slash/"));
    CHECK_FALSE(valid_ordering_key("new\nline"));
    CHECK_FALSE(valid_ordering_key(std::string{"nul\0byte", 8}));
    CHECK_FALSE(valid_ordering_key("caf\xC3\xA9"));
}

TEST_CASE("digest_fields: golden vector and length prefixes", "[outbound_request]") {
    CHECK(to_hex(*digest_fields({"a", "bc"})) ==
          "b534ce16ac9c8b36823f39a395ce8e0e3c7ad9605b82b5444f18cadacd217a5d");
    // Two fields shifted into each other do not collide.
    CHECK(to_hex(*digest_fields({"ab", "c"})) ==
          "f2939f903016e5bb29b1e4a61cdbd376220ca03a24180b39995f2d50f2e0a647");
    CHECK(*digest_fields({"a", "bc"}) != *digest_fields({"ab", "c"}));
    CHECK(*digest_fields({"", "a"}) != *digest_fields({"a", ""}));
}

TEST_CASE("namespace key: golden vector, and one per submitter, connection and definition",
          "[outbound_request]") {
    const auto base = namespace_key("alice", 7, "create_record");
    REQUIRE(base.has_value());
    CHECK(to_hex(*base) == "d743d92d7c6cc2cf840445c5ab70867cce6cf8b90c5b6f74781898a2616eb2ef");
    CHECK(*base == *namespace_key("alice", 7, "create_record"));
    CHECK(*base != *namespace_key("bob", 7, "create_record"));
    CHECK(*base != *namespace_key("alice", 8, "create_record"));
    CHECK(*base != *namespace_key("alice", 7, "ping"));
    // "al" + "ice7" does not read as "alice" + "7".
    CHECK(*namespace_key("al", 17, "x") != *namespace_key("alice", 7, "x"));
}

TEST_CASE("payload digest: golden vector, and every bound field changes it", "[outbound_request]") {
    const auto d = sequence_digest();
    const std::string vars{"\0\0\0\5title", 9};
    const auto base = payload_digest("example_api", 1, d, "create_record", 7, 4, vars);
    REQUIRE(base.has_value());
    CHECK(to_hex(*base) == "2196f9bc75839301d093e7879a11023d56ef8119b40cb826572fd79f6524966a");
    auto other_digest = d;
    other_digest[31] ^= 1;
    CHECK(*base != *payload_digest("other_api", 1, d, "create_record", 7, 4, vars));
    CHECK(*base != *payload_digest("example_api", 2, d, "create_record", 7, 4, vars));
    CHECK(*base != *payload_digest("example_api", 1, other_digest, "create_record", 7, 4, vars));
    CHECK(*base != *payload_digest("example_api", 1, d, "ping", 7, 4, vars));
    CHECK(*base != *payload_digest("example_api", 1, d, "create_record", 8, 4, vars));
    CHECK(*base != *payload_digest("example_api", 1, d, "create_record", 7, 5, vars));
    CHECK(*base != *payload_digest("example_api", 1, d, "create_record", 7, 4, vars + "x"));
}

TEST_CASE("payload digest: an ordering key is bound, an absent one changes nothing",
          "[outbound_request]") {
    const auto d = sequence_digest();
    const std::string vars{"\0\0\0\5title", 9};
    // The unkeyed value is the vector of the test above, computed before ordering keys existed
    // and again with an independent SHA-256: appending an absent key must not move it.
    const auto unkeyed = payload_digest("example_api", 1, d, "create_record", 7, 4, vars);
    const auto explicit_none =
        payload_digest("example_api", 1, d, "create_record", 7, 4, vars, std::nullopt);
    REQUIRE(unkeyed.has_value());
    CHECK(to_hex(*unkeyed) == "2196f9bc75839301d093e7879a11023d56ef8119b40cb826572fd79f6524966a");
    CHECK(unkeyed == explicit_none);

    const auto keyed = payload_digest("example_api", 1, d, "create_record", 7, 4, vars, "rec-1");
    const auto other = payload_digest("example_api", 1, d, "create_record", 7, 4, vars, "rec-2");
    REQUIRE(keyed.has_value());
    REQUIRE(other.has_value());
    CHECK(to_hex(*keyed) == "5372334576e4b30725687b7dc62934fce94f3f26f8f2bb850a49254804105d8b");
    CHECK(to_hex(*other) == "ceb17a639e6e47713c8ff4e42aaaa72b7a65c02929f83639e395ec0e62ced010");
    CHECK(*keyed != *unkeyed);
    CHECK(*keyed != *other);
}

TEST_CASE("pack digest: the SHA-256 of the pack bytes", "[outbound_request]") {
    const std::string json = yuzu::test::request_pack_json();
    auto pack = parse_pack(json);
    REQUIRE(pack.has_value());
    CHECK(pack->digest() == *sha256_bytes(json));
    // The same version with one byte of text changed is another pack digest.
    std::string edited = json;
    edited.replace(edited.find("24 hours"), 8, "12 hours");
    auto other = parse_pack(edited);
    REQUIRE(other.has_value());
    CHECK(other->version() == pack->version());
    CHECK(other->digest() != pack->digest());
    // SHA-256 of the empty string, so sha256_bytes is the real function and not a stub.
    CHECK(to_hex(*sha256_bytes("")) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST_CASE("catalogue: find_pack answers by name", "[outbound_request]") {
    const auto catalogue = yuzu::test::request_catalogue();
    REQUIRE(catalogue.find_pack("example_api") != nullptr);
    CHECK(catalogue.find_pack("example_api")->name() == "example_api");
    CHECK(catalogue.find_pack("nope") == nullptr);
    CHECK(catalogue.find("example_api", "ping") != nullptr);
    CHECK(catalogue.find("example_api", "nope") == nullptr);
    CHECK(catalogue.find("nope", "ping") == nullptr);
}

TEST_CASE("queue counts add only the queued states", "[outbound_request]") {
    QueueCounts counts;
    counts.by_state[static_cast<std::size_t>(S::Pending)] = 3;
    counts.by_state[static_cast<std::size_t>(S::Sending)] = 1;
    counts.by_state[static_cast<std::size_t>(S::RetryWait)] = 2;
    counts.by_state[static_cast<std::size_t>(S::NeedsResolution)] = 4;
    counts.by_state[static_cast<std::size_t>(S::Delivered)] = 100;
    counts.by_state[static_cast<std::size_t>(S::Expired)] = 7;
    CHECK(counts.queued_requests() == 10);
}

TEST_CASE("derive_wire_key: 32 lower-case hex characters, stable, bound to the id and generation",
          "[outbound_request]") {
    const std::string id = "11111111-2222-3333-4444-555555555555";
    const auto key = derive_wire_key(id, 1);
    REQUIRE(key.has_value());
    CHECK(key->size() == 32);
    CHECK(key->find_first_not_of("0123456789abcdef") == std::string::npos);
    CHECK(*derive_wire_key(id, 1) == *key);
    CHECK(*derive_wire_key(id, 2) != *key);
    CHECK(*derive_wire_key("11111111-2222-3333-4444-555555555556", 1) != *key);
    CHECK(*key != to_hex(*sha256_bytes(id)).substr(0, 32));
}

TEST_CASE("sender constants: the claim outlasts a send, its drain and the margin",
          "[outbound_request]") {
    CHECK(kClaimTtl > kSendDeadline + kTransportDrainAllowance + kClaimMargin);
    CHECK(kClaimTtl == std::chrono::seconds{120});
    CHECK(kSendDeadline == std::chrono::seconds{30});
    CHECK(kHeldCheckDelay == std::chrono::seconds{60});
}

TEST_CASE("duplicate look: the result names are closed and the constants fit together",
          "[outbound_request][outbound_duplicate]") {
    CHECK(duplicate_result_name(DuplicateResult::Clear) == "clear");
    CHECK(duplicate_result_name(DuplicateResult::Duplicate) == "duplicate");
    CHECK(duplicate_result_name(DuplicateResult::NotChecked) == "not_checked");
    // A look is due after its delay, ends at its limit, and a deferred look waits at least its
    // retry; the delay and the retry both fit inside the limit, or the look could never be read.
    CHECK(kDuplicateLookDelay == std::chrono::seconds{3600});
    CHECK(kDuplicateLookLimit == std::chrono::seconds{7 * 24 * 60 * 60});
    CHECK(kDuplicateLookRetry == std::chrono::seconds{15 * 60});
    CHECK(kDuplicateLookInterval == std::chrono::seconds{10});
    CHECK(kMaxLooksPerPass == 20);
    CHECK(kDuplicateLookDelay < kDuplicateLookLimit);
    CHECK(kDuplicateLookRetry < kDuplicateLookLimit);
    // A fresh step carries nothing but a Defer with no wait and no result.
    const DuplicateStep step;
    CHECK(step.kind == DuplicateStep::Kind::Defer);
    CHECK(step.generation == 1);
    CHECK(step.rows == 0);
    CHECK(step.delay.count() == 0);
    CHECK_FALSE(step.result.has_value());
}
