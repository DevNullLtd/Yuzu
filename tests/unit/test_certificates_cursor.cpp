/**
 * test_certificates_cursor.cpp -- the sealed cursor of the certificates actions
 * (agents/plugins/certificates/src/certificates_cursor.hpp): the version 4 body codec apart from the seal, the size
 * function, and the seal around it. Pure: a state in, a body or a token out, no source and no plan.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - body: a field the encoder writes and the decoder reads in another place or width, or a body that carries
 *    a trailing byte and still decodes, fails the round-trip case.
 *  - refusals: another version, a flag bit the codec does not know, a key, kind or position over its bound, a
 *    stage with no plan built that carries a source, either digest or a stall count, each fails the refusal case; a
 *    length read after the bytes it names are copied fails the length case (a body that declares more than it holds).
 *  - size: a size function that is not the encoder's fails the size case, and with it the static_asserts of the
 *    walk and protocols cursor bounds that are built on it.
 *  - seal: a token that opens under a body the codec does not read, or an encode that skips the shape's bounds,
 *    fails the seal case.
 *  - labels: two actions that seal under one label, or a label or body layout that changes, fails the golden case:
 *    the exact token of a fixed state under a fixed key, per action, and the refusal of each token by the others.
 */

#include <catch2/catch_test_macros.hpp>

#include <certificates_cursor.hpp>
#include <certificates_scan.hpp>
#include <certificates_walk.hpp>
#include <protocols_action.hpp>

#include <array>
#include <string>
#include <string_view>
#include <utility>

namespace cd = yuzu::certificates_discover;
namespace st = yuzu::shared::sealed_token;

namespace {

st::Key fixed_key(unsigned char fill = 0x42) {
    st::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(fill + i);
    return k;
}

cd::CursorState populated() {
    cd::CursorState c;
    c.query = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    c.stage = 2;
    c.sequence = 0x0102030405060708ULL;
    c.generation = 3;
    c.kdf_spent = 7'654'321;
    c.prior_gaps = 5;
    c.prior_not_attempted = 2;
    c.source_counted = true;
    c.missed = true;
    c.key = "win:CurrentUser";
    c.kind = "user";
    c.done_digest = {9, 8, 7, 6, 5, 4, 3, 2};
    c.plan_digest = {1, 3, 5, 7, 9, 11, 13, 15};
    c.stalls = 2;
    c.position = "a position";
    c.pending_occ = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    c.pending_row = 123456;
    return c;
}

cd::CursorState parked() {
    cd::CursorState c;
    c.query = populated().query;
    c.stage = 3;
    c.plan_set = false;
    c.sequence = 4;
    return c;
}

void check_same(const cd::CursorState& a, const cd::CursorState& b) {
    CHECK(a.query == b.query);
    CHECK(a.stage == b.stage);
    CHECK(a.plan_set == b.plan_set);
    CHECK(a.sequence == b.sequence);
    CHECK(a.generation == b.generation);
    CHECK(a.kdf_spent == b.kdf_spent);
    CHECK(a.prior_gaps == b.prior_gaps);
    CHECK(a.prior_not_attempted == b.prior_not_attempted);
    CHECK(a.source_counted == b.source_counted);
    CHECK(a.missed == b.missed);
    CHECK(a.key == b.key);
    CHECK(a.kind == b.kind);
    CHECK(a.done_digest == b.done_digest);
    CHECK(a.plan_digest == b.plan_digest);
    CHECK(a.stalls == b.stalls);
    CHECK(a.position == b.position);
    CHECK(a.pending_occ == b.pending_occ);
    CHECK(a.pending_row == b.pending_row);
}

constexpr std::size_t kVersionAt = 0;
constexpr std::size_t kFlagsAt = 2;
constexpr std::size_t kKeyLenAt = 60; // the byte after the version, stage, flags, query, sequence, generation, derivation work, counts, both digests and stalls

} // namespace

TEST_CASE("cursor codec: a source cursor and a parked cursor round-trip through the body, and a trailing byte is refused",
          "[certificates_discover]") {
    for (const cd::CursorState& c : {populated(), parked()}) {
        const std::string body = cd::encode_cursor_body(c);
        REQUIRE_FALSE(body.empty());
        CHECK(static_cast<unsigned char>(body[kVersionAt]) == 5);
        const auto back = cd::decode_cursor_body(body);
        REQUIRE(back.has_value());
        check_same(*back, c);
        CHECK_FALSE(cd::decode_cursor_body(body + '\0').has_value());
        CHECK_FALSE(cd::decode_cursor_body(body.substr(0, body.size() - 1)).has_value());
    }
    CHECK_FALSE(cd::decode_cursor_body({}).has_value());
}

TEST_CASE("cursor codec: another version, an unknown flag bit and a string over its bound are refused",
          "[certificates_discover]") {
    const std::string body = cd::encode_cursor_body(populated());
    for (const unsigned char version : {0, 4, 6, 255}) {
        std::string bad = body;
        bad[kVersionAt] = static_cast<char>(version);
        CHECK_FALSE(cd::decode_cursor_body(bad).has_value());
    }
    for (const unsigned char bit : {8, 16, 128}) { // bits 0 to 2 are the plan, counted and missed flags
        std::string bad = body;
        bad[kFlagsAt] = static_cast<char>(bad[kFlagsAt] | bit);
        CHECK_FALSE(cd::decode_cursor_body(bad).has_value());
    }
    cd::CursorState c = populated();
    c.key = std::string(cd::kMaxSourceKeyBytes, 'k');
    c.kind = std::string(cd::kMaxSourceKindBytes, 'd');
    CHECK(cd::decode_cursor_body(cd::encode_cursor_body(c)).has_value()); // the bounds themselves are held
    c.key.push_back('k');
    CHECK(cd::encode_cursor_body(c).empty());
    c.key.pop_back();
    c.kind.push_back('d');
    CHECK(cd::encode_cursor_body(c).empty());
    c.kind.pop_back();
    c.position = std::string(cd::kMaxPositionBytes + 1, 'p');
    CHECK(cd::encode_cursor_body(c).empty());
    const cd::CursorShape wider{.max_position = cd::kMaxPositionBytes + 1};
    REQUIRE_FALSE(cd::encode_cursor_body(c, wider).empty());
    CHECK_FALSE(cd::decode_cursor_body(cd::encode_cursor_body(c, wider)).has_value()); // over the reader's shape
    CHECK(cd::decode_cursor_body(cd::encode_cursor_body(c, wider), wider).has_value());
}

TEST_CASE("cursor codec: the scan's derivation work is held to the budget of a scan", "[certificates_discover]") {
    cd::CursorState c = populated();
    for (const std::uint32_t spent : {std::uint32_t{0}, std::uint32_t{1}, static_cast<std::uint32_t>(yuzu::shared::cert::kScanKdfBudget)}) {
        c.kdf_spent = spent;
        const auto back = cd::decode_cursor_body(cd::encode_cursor_body(c));
        REQUIRE(back.has_value());
        CHECK(back->kdf_spent == spent);
    }
    c.kdf_spent = static_cast<std::uint32_t>(yuzu::shared::cert::kScanKdfBudget) + 1;
    CHECK_FALSE(cd::decode_cursor_body(cd::encode_cursor_body(c)).has_value());
    c.kdf_spent = 0xFFFFFFFFu;
    CHECK_FALSE(cd::decode_cursor_body(cd::encode_cursor_body(c)).has_value());
}

TEST_CASE("cursor codec: a length is checked against what the body holds before the bytes it names are taken",
          "[certificates_discover]") {
    cd::CursorState c = populated();
    c.key = "abc";
    c.kind.clear();
    c.position.clear();
    const std::string body = cd::encode_cursor_body(c);
    REQUIRE(cd::decode_cursor_body(body).has_value());
    for (const std::pair<unsigned char, unsigned char> declared : {std::pair<unsigned char, unsigned char>{0xFF, 0xFF}, {0x01, 0x00}, {0x00, 0xFF}}) {
        std::string bad = body; // a key of 65,535, 256 or 255 bytes declared over a body that holds 3
        bad[kKeyLenAt] = static_cast<char>(declared.first);
        bad[kKeyLenAt + 1] = static_cast<char>(declared.second);
        CHECK_FALSE(cd::decode_cursor_body(bad).has_value());
    }
    for (const std::size_t cut : {std::size_t{39}, std::size_t{47}, std::size_t{50}, std::size_t{55}}) // inside the two digests and the stall count
        CHECK_FALSE(cd::decode_cursor_body(body.substr(0, cut)).has_value());
}

TEST_CASE("cursor codec: a key over 256 bytes and a kind over 64 are refused by the decoder when every byte they name is present",
          "[certificates_discover]") {
    // the encoder refuses to write one, so the body is spliced from one it wrote: key and kind of one byte each
    cd::CursorState c = populated();
    c.key = "k";
    c.kind = "d";
    const std::string body = cd::encode_cursor_body(c);
    const auto with = [&](std::size_t key_len, std::size_t kind_len) {
        return body.substr(0, kKeyLenAt) + std::string{static_cast<char>(key_len >> 8), static_cast<char>(key_len & 0xFF)} +
               std::string(key_len, 'k') + std::string{static_cast<char>(kind_len)} + std::string(kind_len, 'd') +
               body.substr(kKeyLenAt + 2 + 1 + 1 + 1);
    };
    REQUIRE(cd::decode_cursor_body(with(1, 1)).has_value()); // the splice itself is a body
    CHECK(cd::decode_cursor_body(with(cd::kMaxSourceKeyBytes, cd::kMaxSourceKindBytes)).has_value());
    CHECK_FALSE(cd::decode_cursor_body(with(cd::kMaxSourceKeyBytes + 1, 1)).has_value());
    CHECK_FALSE(cd::decode_cursor_body(with(1, cd::kMaxSourceKindBytes + 1)).has_value());
}

TEST_CASE("cursor codec: a stage with no plan built carries no source, digest, stall count, position or pending row",
          "[certificates_discover]") {
    const auto refused = [](auto edit) {
        cd::CursorState bad = parked();
        edit(bad);
        CHECK_FALSE(cd::decode_cursor_body(cd::encode_cursor_body(bad)).has_value());
    };
    refused([](cd::CursorState& c) { c.key = "win:A"; });
    refused([](cd::CursorState& c) { c.kind = "machine"; });
    refused([](cd::CursorState& c) { c.done_digest[7] = 1; });
    refused([](cd::CursorState& c) { c.plan_digest[0] = 1; });
    refused([](cd::CursorState& c) { c.stalls = 1; });
    refused([](cd::CursorState& c) { c.source_counted = true; });
    refused([](cd::CursorState& c) { c.missed = true; });
    refused([](cd::CursorState& c) { c.position = "p"; });
    refused([](cd::CursorState& c) { c.pending_occ[3] = 9; });
    refused([](cd::CursorState& c) { c.pending_row = 1; });
}

TEST_CASE("cursor codec: the size function is the encoder's, for the body and for the sealed token",
          "[certificates_discover]") {
    for (const std::size_t key : {std::size_t{0}, std::size_t{1}, std::size_t{245}, cd::kMaxSourceKeyBytes})
        for (const std::size_t kind : {std::size_t{0}, std::size_t{4}, cd::kMaxSourceKindBytes})
            for (const std::size_t position : {std::size_t{0}, std::size_t{1}, std::size_t{20}, std::size_t{4000}}) {
                cd::CursorState c = populated();
                c.key = std::string(key, 'k');
                c.kind = std::string(kind, 'd');
                c.position = std::string(position, 'p');
                const std::string body = cd::encode_cursor_body(c);
                CHECK(body.size() == cd::cursor_body_bytes(key, kind, position));
                CHECK(cd::encode_cursor(c, fixed_key()).size() == cd::sealed_cursor_bytes(body.size()));
            }
}

TEST_CASE("cursor codec: the seal wraps exactly the body and a token opens under no other body", "[certificates_discover]") {
    const cd::CursorState c = populated();
    const std::string token = cd::encode_cursor(c, fixed_key());
    REQUIRE_FALSE(token.empty());
    CHECK(token.starts_with("cd1."));
    CHECK(token.find("a position") == std::string::npos); // the position is sealed
    const auto opened = st::open(cd::kCursorPrefix, cd::kCursorLabel, token, fixed_key(), cd::kMaxCursorBytes);
    REQUIRE(opened.has_value());
    CHECK(*opened == cd::encode_cursor_body(c));
    const auto back = cd::decode_cursor(token, fixed_key());
    REQUIRE(back.has_value());
    check_same(*back, c);
    CHECK_FALSE(cd::decode_cursor(token, fixed_key(0x77)).has_value());
    cd::CursorState too_long = c;
    too_long.position = std::string(cd::kMaxPositionBytes + 1, 'x');
    CHECK(cd::encode_cursor_body(too_long).empty());
    CHECK(cd::encode_cursor(too_long, fixed_key()).empty());
    CHECK(cd::encode_cursor(c, st::Key{}).empty()); // an unset key seals nothing
}

TEST_CASE("cursor codec: each action seals under its own label, and the token of a fixed state is pinned", "[certificates_discover]") {
    struct Action {
        const char* name;
        cd::CursorShape shape;
        std::string_view golden;
    };
    // the same state and key under four labels: the mac names no label, the sealed body differs by it
    const std::array<Action, 4> actions = {{
        {"discover", cd::CursorShape{},
        "cd1.it2+Rpor5TihFm5YailJvzJSGIeUbqS8NVl8EKP4YINUtShC2Pgh606iW/S4Sx7WHFIoLym04FO2hQxs/uIKRe"
        "DdN1gvsfN8pxgg3KYoh6CshGPcJkdxd3/3EBT2tld1QZ/xCBwz4VlZ8hKNtsq+E5OQ.0a7e9a3ba495a961aa9a1b2"
        "c6bcfc5be"},
        {"scan", yuzu::certificates_scan::kScanCursor,
        "cd1.byv6nC2zFRqyPJV8nLRQwZLtu6TSKro+6ne/gv+wDW5X9/PdUKvXrQ/jOvL1oEUoOJKDGAdYmu3kG6gGwtsdWW"
        "wHQhBuMXxKezJIKHTPq8iG3ntzFDMnzMa0vhDdqcQKIDKjc6NeWukZp2ojYA6UWUFZ.0a7e9a3ba495a961aa9a1b2"
        "c6bcfc5be"},
        {"walk", yuzu::certificates_walk::kWalkCursor,
        "cd1.wQs6HPT02DoYbU3n8TlJMfvj5V5c704Ae36pyp6e0Sx/8r+yOpHXcluv9n5gLgw95nnM15BlP4mdvzcSqQxo7J"
        "uK+po1DTBh9EKy1v4WQmInBZ9j4vb1QRH1pEfR+PdffX2yg7EVjex6o1D/Fo7OfG4z.0a7e9a3ba495a961aa9a1b2"
        "c6bcfc5be"},
        {"protocols", cd::CursorShape{.label = yuzu::certificates_protocols::kProtocolsCursorLabel},
        "cd1.vuSiJFuQtDh9/CiECWXI3D96ADxqJvkBzkb2GldvbiPf1zuXEAqjKnuFKW3lwuqw0B7VRSMBpYlhhZ51QtCxCD"
        "VwRQ35gPMr1CZVkw5BmmhxVYeWf0gT3SnnP9EnET+FX5H8EqHnz2Gryqc/iU4nhbuB.0a7e9a3ba495a961aa9a1b2"
        "c6bcfc5be"},
    }};
    for (std::size_t i = 0; i < actions.size(); ++i) {
        INFO(actions[i].name);
        const std::string token = cd::encode_cursor(populated(), fixed_key(), actions[i].shape);
        CHECK(token == actions[i].golden);
        REQUIRE(cd::decode_cursor(token, fixed_key(), actions[i].shape).has_value());
        for (std::size_t j = 0; j < actions.size(); ++j)
            if (j != i)
                CHECK_FALSE(cd::decode_cursor(token, fixed_key(), actions[j].shape).has_value());
    }
}

TEST_CASE("cursor codec: the fuzz corpus seeds are the tokens the harness key seals for the two states they were made from",
          "[certificates_discover]") {
    // tests/fuzz/corpus/fuzz_cert_cursor/seed-first-source.txt and seed-parked-stage.txt are these tokens, and the .bin of each is
    // the body it seals (encode_cursor_body of the state); the key is the one of tests/fuzz/fuzz_cert_cursor.cpp. A seed that is
    // not a token of this build's body only ever reaches the harness's mac check.
    cd::CursorState first;
    for (std::size_t i = 0; i < first.query.size(); ++i)
        first.query[i] = static_cast<unsigned char>(i + 1);
    first.stage = 1;
    first.sequence = 7;
    first.generation = 1;
    first.kdf_spent = 1'234'567;
    first.prior_gaps = 2;
    first.prior_not_attempted = 1;
    first.key = "file:/home/user/.ssh";
    first.kind = "scan";
    first.done_digest = {1, 2, 3, 4, 5, 6, 7, 8};
    first.plan_digest = {8, 7, 6, 5, 4, 3, 2, 1};
    first.stalls = 1;
    first.position = "cd1/object-3";
    for (std::size_t i = 0; i < first.pending_occ.size(); ++i)
        first.pending_occ[i] = static_cast<unsigned char>(0xa0 + i);
    first.pending_row = 2;
    cd::CursorState parked_stage;
    parked_stage.query = first.query;
    parked_stage.stage = 2;
    parked_stage.plan_set = false;
    parked_stage.sequence = 9;
    const std::array<std::pair<cd::CursorState, std::string_view>, 2> seeds = {{
        {first,
            "cd1.9uF4tpog9tzGno3z9vcs66hsmXLXnqI2Gu49MwxYRp1Tmgxrt0xL39m4DepGoiaOCTKKyaUl37oFn2MTz2Q5av"
            "0XeXgTOTAkm/wDBQQ6qt843WO5mNzuqDh4m4bRL+QXOD2Pqv9YzQgBBC8jBqU/Ox1CRVq4GKsTbw==.f4a55893ceb"
            "c0780fc3d35db5fb20eb9"},
        {parked_stage,
            "cd1.B5CLew1oxaRdhKR+0CgihH7G1SQyKJNTW97gZMlwPSM/WV2lkKFgb1YbsjDgr8aL/zHF5EpfQ3IMSXB9vvraes"
            "AnVTPtzxQ8d1ejUX1MoYed1qYHSw==.c50b6a3bf64079d2c34ee319e3e75c5a"},
    }};
    for (const auto& [state, token] : seeds) {
        CHECK(cd::encode_cursor(state, fixed_key(0x5a)) == token);
        const auto opened = st::open(cd::kCursorPrefix, cd::kCursorLabel, token, fixed_key(0x5a), cd::kMaxCursorBytes);
        REQUIRE(opened.has_value());
        CHECK(*opened == cd::encode_cursor_body(state));
        const auto back = cd::decode_cursor(token, fixed_key(0x5a));
        REQUIRE(back.has_value());
        check_same(*back, state);
    }
}
