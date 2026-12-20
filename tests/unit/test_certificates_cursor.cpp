/**
 * test_certificates_cursor.cpp -- the sealed cursor of the certificates actions
 * (agents/plugins/certificates/src/certificates_cursor.hpp): the body codec apart from the seal, and the seal
 * around it. Pure: a state in, a body or a token out, no source and no plan.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - body: a field the encoder writes and the decoder reads in another place or width, or a body that carries
 *    a trailing byte and still decodes, fails the round-trip case.
 *  - seal: a token that opens under a body the codec does not read, or an encode that skips the shape's bounds,
 *    fails the seal case.
 */

#include <catch2/catch_test_macros.hpp>

#include <certificates_cursor.hpp>

#include <string>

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
    c.plan = {9, 8, 7, 6, 5, 4, 3, 2};
    c.sequence = 0x0102030405060708ULL;
    c.generation = 3;
    c.prior_gaps = 5;
    c.prior_not_attempted = 2;
    c.source_counted = true;
    c.missed = true;
    c.source_index = 9;
    c.position = "a position";
    c.pending_occ = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    c.pending_row = 123456;
    return c;
}

void check_same(const cd::CursorState& a, const cd::CursorState& b) {
    CHECK(a.query == b.query);
    CHECK(a.stage == b.stage);
    CHECK(a.plan_set == b.plan_set);
    CHECK(a.plan == b.plan);
    CHECK(a.sequence == b.sequence);
    CHECK(a.generation == b.generation);
    CHECK(a.prior_gaps == b.prior_gaps);
    CHECK(a.prior_not_attempted == b.prior_not_attempted);
    CHECK(a.source_counted == b.source_counted);
    CHECK(a.missed == b.missed);
    CHECK(a.source_index == b.source_index);
    CHECK(a.position == b.position);
    CHECK(a.pending_occ == b.pending_occ);
    CHECK(a.pending_row == b.pending_row);
}

} // namespace

TEST_CASE("cursor codec: a body round-trips without the seal and refuses a trailing byte",
          "[certificates_discover]") {
    const cd::CursorState c = populated();
    const std::string body = cd::encode_cursor_body(c);
    REQUIRE_FALSE(body.empty());
    const auto back = cd::decode_cursor_body(body);
    REQUIRE(back.has_value());
    check_same(*back, c);
    CHECK_FALSE(cd::decode_cursor_body(body + '\0').has_value());
    CHECK_FALSE(cd::decode_cursor_body(body.substr(0, body.size() - 1)).has_value());
    CHECK_FALSE(cd::decode_cursor_body({}).has_value());
}

TEST_CASE("cursor codec: the seal wraps exactly the body and a token opens under no other body",
          "[certificates_discover]") {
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
