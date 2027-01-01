/**
 * test_components_cursor.cpp -- the plan hash, the cc1 token and the end of a slice of the components walk
 * cursor (component_cursor.hpp). No file, no real clock, no key drawn from the OS (a pass is driven over an
 * in-memory tree); every case runs on every OS.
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
 *  - answering a slice that ends with work left as its kind's own cause (or complete) instead of
 *    slice_end, or a pass given up as complete, fails the pass cases: a half-walked pass would read as
 *    done. Dropping the carried first cause fails the gap-in-slice-one case. Letting a slice that moved
 *    nothing issue a cursor fails the stall cases (an endless pass); letting a replaced directory restart
 *    the pass without bound fails the restart case.
 */
#include <catch2/catch_test_macros.hpp>

#include "component_cursor.hpp"
#include "component_fixture_tree.hpp"

#include <base64.hpp>

#include <array>
#include <functional>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::components;
using namespace yuzu::components::fixture;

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

/// What a request names before its targets are planned: any 16 bytes to a codec that only carries and compares them.
const PlanHash kRequest = [] {
    PlanHash h{};
    h.fill(0x42);
    return h;
}();

/// A realistic cursor: three directories deep, two kinds mid-pass, a nested root already begun.
WalkCursor sample_cursor(const PlanHash& plan) {
    WalkCursor c;
    c.request = kRequest;
    c.carry.order_pos = 2;
    c.carry.started = {true, true, false, true, false, false, false, false, false, true}; // 10 roots: a partial last byte
    c.carry.kind_count = 2;
    c.carry.kinds[0] = {Stop::dir_unreadable, true, 1234, 17};
    c.carry.kinds[1] = {Stop::section_rows, false, 20000, 0};
    c.carry.pass_entries = 0x0102030405060708ULL;
    c.carry.pass_ms = 86000;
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
    const auto opened = open_cursor(token, key, kRequest);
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
            CHECK_FALSE(open_cursor(bad, key, kRequest).has_value());
        }
    }
    SECTION("another key") {
        CHECK_FALSE(open_cursor(token, key_of(0x5b), kRequest).has_value());
    }
    SECTION("an all-zero key issues nothing and opens nothing") {
        CHECK(seal_cursor(c, key_of(0)).empty());
        CHECK_FALSE(open_cursor(token, key_of(0), kRequest).has_value());
    }
    SECTION("another request") {
        PlanHash other = kRequest;
        other[15] ^= 1;
        CHECK_FALSE(open_cursor(token, key, other).has_value());
    }
    SECTION("a plan is not compared here: the caller compares it once the targets are planned") {
        const auto opened = open_cursor(token, key, kRequest);
        REQUIRE(opened.has_value());
        WalkPlan other = base_plan();
        other.operator_root = "/srv/app";
        CHECK(opened->cursor.query_hash == kPlan);
        CHECK(opened->cursor.query_hash != plan_hash(other));
    }
    SECTION("another prefix or label") {
        CHECK_FALSE(open_cursor("fs1" + token.substr(3), key, kRequest).has_value());
        const std::string body = cursor_detail::encode_body(c);
        CHECK_FALSE(open_cursor(st::seal(kCursorTokenPrefix, "yuzu.file_search.cursor", body, key), key, kRequest)
                        .has_value());
        CHECK(open_cursor(st::seal(kCursorTokenPrefix, kCursorTokenLabel, body, key), key, kRequest).has_value());
    }
    SECTION("a token over the bound") {
        CHECK_FALSE(open_cursor(std::string(fsr::kMaxCursorTokenBytes + 1, 'A'), key, kRequest).has_value());
        CHECK_FALSE(open_cursor("", key, kRequest).has_value());
        CHECK_FALSE(open_cursor("cc1", key, kRequest).has_value());
    }
}

TEST_CASE("components cursor: a body that is not in its one spelling is refused even when sealed",
          "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x5a);
    const WalkCursor c = sample_cursor(kPlan);
    const std::string body = cursor_detail::encode_body(c);
    const auto reseal = [&](const std::string& b) {
        return open_cursor(st::seal(kCursorTokenPrefix, kCursorTokenLabel, b, key), key, kRequest);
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
    SECTION("a body cut inside either pass total") {
        // after the 26-byte header come two kinds of 14 bytes, then the two 8-byte totals
        constexpr std::size_t totals_at = 1 + 16 + 4 + 2 + 2 + 1 + 2 * 14;
        for (std::size_t cut = totals_at; cut < totals_at + 16; ++cut) {
            INFO("cut at " << cut);
            CHECK_FALSE(reseal(body.substr(0, cut)).has_value());
        }
    }
    SECTION("a bit set past the last root") {
        // 10 roots: the second bitmap byte holds roots 8 and 9; bit 2 onward must be clear. The header is the
        // version (1), the request (16), order_pos (4), root count (2), then the bitmap.
        constexpr std::size_t bitmap_at = 1 + 16 + 4 + 2;
        std::string b = body;
        b[bitmap_at + 1] = static_cast<char>(static_cast<unsigned char>(b[bitmap_at + 1]) | 0x04);
        CHECK_FALSE(reseal(b).has_value());
    }
    SECTION("a stop that is no stop, an open flag that is no flag, too many kinds") {
        const std::size_t kinds_at = 1 + 16 + 4 + 2 + 2 + 1; // after the version, request, order_pos, count and 2 bitmap bytes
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
    const auto opened = open_cursor(token, key, kRequest);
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

// ---- the end of a slice ----

namespace {

struct PassRun {
    std::vector<std::string> found;
    std::vector<PassEnd> ends;
    std::vector<Stop> causes; // what each slice's answer says for the one kind
};

/// A pass over `roots`, a slice at a time, each handed on through a sealed token; slice n is given
/// `entries(n)` entries.
PassRun drive(MemTree& fs, const std::vector<std::string>& roots, const std::function<std::size_t(std::size_t)>& entries) {
    const CursorKey key = key_of(0x33);
    const KindWalk one{roots};
    const auto ops = fs.ops();
    PassRun run;
    std::string token;
    for (std::size_t n = 0; n < 50; ++n) {
        std::optional<WalkCursor> previous;
        SliceState state;
        if (!token.empty()) {
            previous = open_cursor(token, key, kRequest);
            REQUIRE(previous.has_value());
            state.resume = resume_of(*previous);
        }
        const SharedWalkResult r =
            walk_kinds({&one, 1}, {}, entries(n), 50000, ops, fs.clock + std::chrono::hours(1),
                       [&run](std::size_t, Candidate&& c) {
                           run.found.push_back(c.path);
                           return SinkVerdict::more;
                       },
                       kMaxOrderedRetainedBytes, &state);
        REQUIRE_FALSE(state.bad_resume);
        const PassStep step = step_pass(previous, kPlan, kRequest, key, state, r.gaps.size() + r.gaps_dropped);
        run.ends.push_back(step.what);
        run.causes.push_back(pass_cause(r.kinds[0].stop, state.work_left[0], step.what, state.yielded));
        if (step.what != PassEnd::more)
            break;
        token = step.token;
    }
    return run;
}

/// A slice that ended with work left, as the walk reports it.
SliceState cut_at(const WalkCursor& to) {
    SliceState s;
    s.more = true;
    s.next = resume_of(to);
    return s;
}

} // namespace

TEST_CASE("components cursor: the verdict of a pass cut into three slices keeps a gap found in the first",
          "[runtime][components][components_cursor]") {
    MemTree fs;
    fs.dangling_dir("/r/a"); // listed in /r, but cannot be listed: a gap in the first slice
    fs.add_file("/r/b/1.jar", "");
    fs.add_file("/r/b/2.jar", "");
    fs.add_file("/r/c/3.jar", "");

    const auto run = drive(fs, {"/r"}, [](std::size_t) { return std::size_t{2}; });

    CHECK(run.ends == std::vector<PassEnd>{PassEnd::more, PassEnd::more, PassEnd::finished});
    // A slice that goes on says so, whatever the pass has found; the last one reports the pass.
    CHECK(run.causes == std::vector<Stop>{Stop::slice_end, Stop::slice_end, Stop::dir_unreadable});
    CHECK(run.found == std::vector<std::string>{"/r/b/1.jar", "/r/b/2.jar", "/r/c/3.jar"});
}

TEST_CASE("components cursor: a pass with nothing wrong is complete only in its last slice",
          "[runtime][components][components_cursor]") {
    MemTree fs;
    fs.add_file("/r/b/1.jar", "");
    fs.add_file("/r/b/2.jar", "");
    fs.add_file("/r/c/3.jar", "");

    const auto run = drive(fs, {"/r"}, [](std::size_t) { return std::size_t{2}; });

    REQUIRE(run.causes.size() >= 2);
    for (std::size_t i = 0; i + 1 < run.causes.size(); ++i)
        CHECK(run.causes[i] == Stop::slice_end);
    CHECK(run.causes.back() == Stop::complete);
    CHECK(run.ends.back() == PassEnd::finished);
}

TEST_CASE("components cursor: a slice that moves nothing ends the pass and the kind never reads as complete",
          "[runtime][components][components_cursor]") {
    MemTree fs;
    fs.add_file("/r/b/1.jar", "");
    fs.add_file("/r/b/2.jar", "");

    SECTION("the first slice") {
        const auto run = drive(fs, {"/r"}, [](std::size_t) { return std::size_t{0}; });
        CHECK(run.ends == std::vector<PassEnd>{PassEnd::stalled});
        CHECK(run.causes == std::vector<Stop>{Stop::budget_time});
        CHECK(run.found.empty());
    }
    SECTION("a later slice") {
        const auto run = drive(fs, {"/r"}, [](std::size_t n) { return n == 0 ? std::size_t{2} : std::size_t{0}; });
        CHECK(run.ends == std::vector<PassEnd>{PassEnd::more, PassEnd::stalled});
        CHECK(run.causes == std::vector<Stop>{Stop::slice_end, Stop::budget_time});
    }
}

TEST_CASE("components cursor: a cursor that does not go forward is not issued", "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x33);
    const WalkCursor at = sample_cursor(kPlan);

    SECTION("the same place again") {
        const PassStep step = step_pass(at, kPlan, kRequest, key, cut_at(at), 0);
        CHECK(step.what == PassEnd::stalled);
        CHECK(step.token.empty());
    }
    SECTION("a place before it") {
        WalkCursor back = at;
        back.cursor.position.after = "aaa";
        back.cursor.position.dirs.pop_back();
        CHECK(step_pass(at, kPlan, kRequest, key, cut_at(back), 0).what == PassEnd::stalled);
    }
    SECTION("a later place") {
        WalkCursor later = at;
        later.cursor.position.after = "zzz";
        const PassStep step = step_pass(at, kPlan, kRequest, key, cut_at(later), 2);
        REQUIRE(step.what == PassEnd::more);
        const auto opened = open_cursor(step.token, key, kRequest);
        REQUIRE(opened.has_value());
        CHECK(opened->cursor.sequence == at.cursor.sequence + 1);
        CHECK(opened->cursor.prior_gaps == at.cursor.prior_gaps + 2);
        CHECK(opened->cursor.position.after == "zzz");
    }
    SECTION("the next top-level root, whose position is not comparable") {
        WalkCursor next_root = at;
        next_root.carry.order_pos = at.carry.order_pos + 1;
        next_root.cursor.position = {};
        CHECK(step_pass(at, kPlan, kRequest, key, cut_at(next_root), 0).what == PassEnd::more);
    }
}

TEST_CASE("components cursor: a replaced directory restarts the pass, and the governor's restart bound ends it",
          "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x33);
    WalkCursor at = sample_cursor(kPlan);
    at.cursor.generation = 0;
    WalkCursor back = at;
    back.cursor.position = {};

    SliceState restarted = cut_at(back);
    restarted.restarted = true;

    const PassStep first = step_pass(at, kPlan, kRequest, key, restarted, 0);
    REQUIRE(first.what == PassEnd::more); // an earlier place, but a restart is not a stall
    CHECK(open_cursor(first.token, key, kRequest)->cursor.generation == 1);

    at.cursor.generation = 2; // the third restart
    CHECK(step_pass(at, kPlan, kRequest, key, restarted, 0).what == PassEnd::unstable);
}

TEST_CASE("components cursor: a position too deep to write to a token ends the pass, never a truncated cursor",
          "[runtime][components][components_cursor]") {
    const CursorKey key = key_of(0x33);
    const WalkCursor deep = deep_cursor(kPlan, fsr::kMaxPositionDepth, fsr::kMaxNameBytes);
    const PassStep step = step_pass(std::nullopt, kPlan, kRequest, key, cut_at(deep), 0);
    CHECK(step.what == PassEnd::unissuable);
    CHECK(step.token.empty());
    CHECK(pass_cause(Stop::complete, true, step.what, false) == Stop::budget_time);
}

TEST_CASE("components cursor: a pass that is not finished never reads as complete", "[runtime][components][components_cursor]") {
    for (const PassEnd end : {PassEnd::more, PassEnd::stalled, PassEnd::unstable, PassEnd::unissuable}) {
        for (const Stop first : {Stop::complete, Stop::dir_unreadable, Stop::anchor_rows}) {
            INFO(to_token(first));
            // work left: slice_end while it goes on, else its own cause, else budget_time
            const Stop got = pass_cause(first, true, end, false);
            CHECK(got != Stop::complete);
            CHECK(got == (end == PassEnd::more ? Stop::slice_end
                          : first != Stop::complete ? first
                                                    : Stop::budget_time));
            // no work left: what the pass found
            CHECK(pass_cause(first, false, end, false) == first);
            CHECK(pass_cause(first, false, end, true) == first);
        }
    }
    CHECK(pass_cause(Stop::complete, false, PassEnd::finished, false) == Stop::complete);
}

TEST_CASE("components cursor: a slice the device ended says device_busy, and a yield never reports budget_time",
          "[runtime][components][components_cursor]") {
    // work left, the device ended the slice: the slice that goes on, and the pass given up with no cause of its
    // own, both say device_busy; a kind with a cause of its own keeps it when the pass is given up
    CHECK(pass_cause(Stop::complete, true, PassEnd::more, true) == Stop::device_busy);
    CHECK(pass_cause(Stop::dir_unreadable, true, PassEnd::more, true) == Stop::device_busy);
    for (const PassEnd end : {PassEnd::stalled, PassEnd::unstable, PassEnd::unissuable}) {
        CHECK(pass_cause(Stop::complete, true, end, true) == Stop::device_busy);
        CHECK(pass_cause(Stop::dir_unreadable, true, end, true) == Stop::dir_unreadable);
    }
    // it is an answer's cause, never carried: a token that names it as a kind's stop is refused
    const CursorKey key = key_of(0x5a);
    const WalkCursor c = sample_cursor(kPlan);
    std::string b = cursor_detail::encode_body(c);
    const std::size_t kinds_at = 1 + 16 + 4 + 2 + 2 + 1;
    b[kinds_at] = static_cast<char>(Stop::device_busy);
    CHECK_FALSE(open_cursor(st::seal(kCursorTokenPrefix, kCursorTokenLabel, b, key), key, kRequest).has_value());
    b[kinds_at] = static_cast<char>(Stop::slice_end);
    CHECK_FALSE(open_cursor(st::seal(kCursorTokenPrefix, kCursorTokenLabel, b, key), key, kRequest).has_value());
}
