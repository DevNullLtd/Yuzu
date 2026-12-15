/**
 * test_components_cursor.cpp -- the plan hash of the components walk cursor (component_cursor.hpp). Pure:
 * no file, no clock, no key drawn from the OS; every case runs on every OS.
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - leaving any one input out of the hash (the OS, the action, the operator root, a kind's name, roots
 *    or bounds, either mount list, either shared bound) fails the one-input-at-a-time case: a cursor
 *    from another walk would be taken for this one.
 *  - hashing the kinds in the order given, or either mount list in the order given, fails the order case:
 *    the same request spelled in another order would refuse its own cursor.
 *  - hashing the per-slice bounds (wall clock, entry budget) is not possible here: WalkPlan has no field
 *    for them, which the order case relies on.
 *  - sealing under the wrong label or prefix, skipping the mac check, accepting an unset key, dropping
 *    the plan binding, the version check, the canonical bitmap check or the trailing-byte check fails the
 *    matching refusal case: a forged, replayed or foreign token would resume a walk.
 *  - truncating a token that does not fit, instead of refusing to issue it, fails the size case.
 */
#include <catch2/catch_test_macros.hpp>

#include "component_cursor.hpp"

#include <base64.hpp>

#include <string>
#include <utility>
#include <vector>

using namespace yuzu::components;

namespace {

WalkPlan base_plan() {
    WalkPlan p;
    p.os = "linux";
    p.action = "sweep";
    p.kinds = {{"java", {"/opt", "/usr/share/java"}, 32, 3000, 20000},
               {"node", {"/usr/lib/node_modules", "/opt"}, 32, 3000, 20000}};
    p.network_mounts = {"/mnt/nfs", "/mnt/smb"};
    p.local_mounts = {"/mnt/disk"};
    p.max_dir_entries = 50000;
    p.max_row_bytes = 8u * 1024 * 1024;
    return p;
}

} // namespace

TEST_CASE("components cursor: the plan hash changes with each input alone",
          "[runtime][components][components_cursor]") {
    const PlanHash base = plan_hash(base_plan());
    CHECK(plan_hash(base_plan()) == base); // a pure function of the plan

    using Edit = std::pair<const char*, void (*)(WalkPlan&)>;
    const Edit edits[] = {
        {"os", [](WalkPlan& p) { p.os = "macos"; }},
        {"action", [](WalkPlan& p) { p.action = "java"; }},
        {"operator root", [](WalkPlan& p) { p.operator_root = "/srv/app"; }},
        {"a kind's name", [](WalkPlan& p) { p.kinds[0].kind = "native"; }},
        {"a kind dropped", [](WalkPlan& p) { p.kinds.pop_back(); }},
        {"a root added", [](WalkPlan& p) { p.kinds[0].roots.push_back("/usr/local"); }},
        {"a root renamed", [](WalkPlan& p) { p.kinds[1].roots[0] = "/usr/local/lib/node_modules"; }},
        {"a kind's roots in another order", [](WalkPlan& p) { std::swap(p.kinds[0].roots[0], p.kinds[0].roots[1]); }},
        {"a kind's depth", [](WalkPlan& p) { p.kinds[0].max_depth = 31; }},
        {"a kind's rows per anchor", [](WalkPlan& p) { p.kinds[0].max_rows_per_anchor = 2999; }},
        {"a kind's rows", [](WalkPlan& p) { p.kinds[1].max_rows = 5000; }},
        {"a network mount", [](WalkPlan& p) { p.network_mounts.push_back("/mnt/other"); }},
        {"a local mount", [](WalkPlan& p) { p.local_mounts.push_back("/mnt/disk2"); }},
        {"a mount moved between the two lists",
         [](WalkPlan& p) {
             p.local_mounts.push_back(p.network_mounts.back());
             p.network_mounts.pop_back();
         }},
        {"directory size", [](WalkPlan& p) { p.max_dir_entries = 49999; }},
        {"row bytes", [](WalkPlan& p) { p.max_row_bytes = 1; }},
    };
    for (const auto& [what, edit] : edits) {
        INFO(what);
        WalkPlan p = base_plan();
        edit(p);
        CHECK(plan_hash(p) != base);
    }
}

TEST_CASE("components cursor: the order the kinds and the mounts are given in does not change the hash",
          "[runtime][components][components_cursor]") {
    WalkPlan p = base_plan();
    std::swap(p.kinds[0], p.kinds[1]);
    std::swap(p.network_mounts[0], p.network_mounts[1]);
    CHECK(plan_hash(p) == plan_hash(base_plan()));
}

TEST_CASE("components cursor: no two fields can trade bytes to make the same hash",
          "[runtime][components][components_cursor]") {
    // Length-prefixed fields: moving a byte from one string to the next is a different plan.
    WalkPlan a = base_plan();
    WalkPlan b = base_plan();
    a.os = "linu";
    a.action = "xsweep";
    CHECK(plan_hash(a) != plan_hash(b));
    WalkPlan c = base_plan();
    WalkPlan d = base_plan();
    c.kinds[0].roots = {"/a", "/b"};
    d.kinds[0].roots = {"/a/b"};
    CHECK(plan_hash(c) != plan_hash(d));
}

// ---- the cc1 token ----

namespace {

namespace fsr = yuzu::shared::file_search;
namespace st = yuzu::shared::sealed_token;

CursorKey key_of(unsigned char fill) {
    CursorKey k{};
    k.fill(fill);
    return k;
}

/// A realistic cursor: three directories deep, two kinds mid-pass, a nested root already begun.
WalkCursor sample_cursor(const PlanHash& plan) {
    WalkCursor c;
    c.carry.order_pos = 2;
    c.carry.started = {true, true, false, true, false, false, false, false, false, true}; // 10 roots: a partial last byte
    c.carry.kind_count = 2;
    c.carry.kinds[0] = {Stop::dir_unreadable, true, 1234, 17};
    c.carry.kinds[1] = {Stop::section_rows, false, 20000, 0};
    c.cursor.query_hash = plan;
    c.cursor.sequence = 3;
    c.cursor.generation = 1;
    c.cursor.prior_gaps = 5;
    c.cursor.position.root_dev = 7;
    c.cursor.position.root_file_id = 11;
    c.cursor.position.dirs = {{"opt", 1, 2, 3}, {"app", 4, 5, 0}, {"lib", 6, 7, 8}};
    c.cursor.position.after = "widget-1.2.jar";
    return c;
}

/// A cursor whose position is `depth` directories deep, each named with `name_bytes` bytes.
WalkCursor deep_cursor(const PlanHash& plan, std::size_t depth, std::size_t name_bytes) {
    WalkCursor c = sample_cursor(plan);
    c.cursor.position.dirs.clear();
    for (std::size_t i = 0; i < depth; ++i)
        c.cursor.position.dirs.push_back({std::string(name_bytes, static_cast<char>('a' + i % 26)), i + 1, i + 2, 0});
    c.cursor.position.after = std::string(name_bytes, 'z');
    return c;
}

const PlanHash kPlan = plan_hash(base_plan());

} // namespace

TEST_CASE("components cursor: a token round-trips the carried state and the walker's cursor",
          "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x5a);
    const WalkCursor c = sample_cursor(kPlan);
    const std::string token = seal_cursor(c, key);
    REQUIRE_FALSE(token.empty());
    CHECK(token.starts_with("cc1."));
    CHECK(token.size() <= fsr::kMaxCursorTokenBytes);
    // Sealed, not plain: no name of the position is readable in the token.
    CHECK(token.find("widget") == std::string::npos);
    const auto opened = open_cursor(token, key, kPlan);
    REQUIRE(opened.has_value());
    CHECK(*opened == c);
    // Sealing is deterministic under one key (the mac of the plaintext is the nonce).
    CHECK(seal_cursor(c, key) == token);
}

TEST_CASE("components cursor: a token that is not exactly the one issued is refused",
          "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x5a);
    const WalkCursor c = sample_cursor(kPlan);
    const std::string token = seal_cursor(c, key);
    REQUIRE_FALSE(token.empty());

    SECTION("a flipped byte, anywhere") {
        for (std::size_t i = 0; i < token.size(); ++i) {
            std::string bad = token;
            bad[i] = bad[i] == 'A' ? 'B' : 'A';
            if (bad == token)
                continue;
            INFO("byte " << i);
            CHECK_FALSE(open_cursor(bad, key, kPlan).has_value());
        }
    }
    SECTION("another key") {
        CHECK_FALSE(open_cursor(token, key_of(0x5b), kPlan).has_value());
    }
    SECTION("an all-zero key issues nothing and opens nothing") {
        CHECK(seal_cursor(c, key_of(0)).empty());
        CHECK_FALSE(open_cursor(token, key_of(0), kPlan).has_value());
    }
    SECTION("another plan's hash") {
        WalkPlan other = base_plan();
        other.operator_root = "/srv/app";
        CHECK_FALSE(open_cursor(token, key, plan_hash(other)).has_value());
    }
    SECTION("another prefix or label") {
        CHECK_FALSE(open_cursor("fs1" + token.substr(3), key, kPlan).has_value());
        const std::string body = cursor_detail::encode_body(c);
        CHECK_FALSE(open_cursor(st::seal(kCursorTokenPrefix, "yuzu.file_search.cursor", body, key), key, kPlan)
                        .has_value());
        CHECK(open_cursor(st::seal(kCursorTokenPrefix, kCursorTokenLabel, body, key), key, kPlan).has_value());
    }
    SECTION("a token over the bound") {
        CHECK_FALSE(open_cursor(std::string(fsr::kMaxCursorTokenBytes + 1, 'A'), key, kPlan).has_value());
        CHECK_FALSE(open_cursor("", key, kPlan).has_value());
        CHECK_FALSE(open_cursor("cc1", key, kPlan).has_value());
    }
}

TEST_CASE("components cursor: a body that is not in its one spelling is refused even when sealed",
          "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x5a);
    const WalkCursor c = sample_cursor(kPlan);
    const std::string body = cursor_detail::encode_body(c);
    const auto reseal = [&](const std::string& b) {
        return open_cursor(st::seal(kCursorTokenPrefix, kCursorTokenLabel, b, key), key, kPlan);
    };
    REQUIRE(reseal(body).has_value());

    SECTION("an unknown version") {
        std::string b = body;
        b[0] = static_cast<char>(kCursorVersion + 1);
        CHECK_FALSE(reseal(b).has_value());
    }
    SECTION("a byte left over") {
        CHECK_FALSE(reseal(body + 'x').has_value());
    }
    SECTION("a short body") {
        CHECK_FALSE(reseal(body.substr(0, body.size() - 1)).has_value());
        CHECK_FALSE(reseal(body.substr(0, 3)).has_value());
    }
    SECTION("a bit set past the last root") {
        // 10 roots: the second bitmap byte holds roots 8 and 9; bit 2 onward must be clear. The header is the
        // version (1), order_pos (4), root count (2), then the bitmap.
        std::string b = body;
        b[1 + 4 + 2 + 1] = static_cast<char>(static_cast<unsigned char>(b[1 + 4 + 2 + 1]) | 0x04);
        CHECK_FALSE(reseal(b).has_value());
    }
    SECTION("a stop that is no stop, an open flag that is no flag, too many kinds") {
        const std::size_t kinds_at = 1 + 4 + 2 + 2 + 1; // after the version, order_pos, count and 2 bitmap bytes
        std::string b = body;
        b[kinds_at - 1] = static_cast<char>(5); // five kinds: more than the walk takes
        CHECK_FALSE(reseal(b).has_value());
        b = body;
        b[kinds_at] = static_cast<char>(99); // the first kind's stop
        CHECK_FALSE(reseal(b).has_value());
        b = body;
        b[kinds_at + 1] = static_cast<char>(2); // its open flag
        CHECK_FALSE(reseal(b).has_value());
    }
}

TEST_CASE("components cursor: a position at the depth limit fits the token bound, and one that cannot is not issued",
          "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x5a);
    // POSIX names are at most 255 bytes: the deepest position seals and opens.
    const WalkCursor deep = deep_cursor(kPlan, fsr::kMaxPositionDepth, 255);
    const std::string token = seal_cursor(deep, key);
    REQUIRE_FALSE(token.empty());
    CHECK(token.size() <= fsr::kMaxCursorTokenBytes);
    const auto opened = open_cursor(token, key, kPlan);
    REQUIRE(opened.has_value());
    CHECK(*opened == deep);

    // The longest names a position can name (765 bytes, a Windows name in UTF-8) at that depth do not leave
    // room for this token's own header: the cursor is not issued, never truncated.
    CHECK(seal_cursor(deep_cursor(kPlan, fsr::kMaxPositionDepth, fsr::kMaxNameBytes), key).empty());
    // One level short of it, the same names do fit.
    CHECK_FALSE(seal_cursor(deep_cursor(kPlan, fsr::kMaxPositionDepth - 2, fsr::kMaxNameBytes), key).empty());

    // A position the walker could never have produced is not written to the wire.
    WalkCursor bad = sample_cursor(kPlan);
    bad.cursor.position.after = std::string(fsr::kMaxNameBytes + 1, 'x');
    CHECK(seal_cursor(bad, key).empty());
    // And a carry a token cannot hold.
    WalkCursor many = sample_cursor(kPlan);
    many.carry.started.assign(kMaxCursorRoots + 1, true);
    CHECK(seal_cursor(many, key).empty());
}
