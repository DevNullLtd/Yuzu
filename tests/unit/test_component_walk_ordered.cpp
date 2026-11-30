/**
 * test_component_walk_ordered.cpp -- tests for walk_ordered(), the sorted depth-first resumable walk
 * of the on-demand file search (agents/plugins/component_inventory/src/component_walk.hpp). The walk is
 * driven over MemTree and its fake clock; identities (dev, file id) are stamped by a decorating
 * FsOps::list kept in this file. No test touches a disk, a process or the wall clock, and open_file is
 * never called (MemTree::total_opens stays 0).
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - sort: trusting the listing order fails the order case (MemTree lists in insertion order) and the
 *    byte-order names ('B' < '_' < 'a' < a high byte).
 *  - directory before its subtree: visiting a directory after its entries fails the order case.
 *  - resume equivalence: skipping entries <= after, entering a named frame without the by-name match,
 *    visiting the entered directory a second time, or charging resume-path listings to max_entries each
 *    fail the property loop (a duplicate, an omission or a stall).
 *  - directory-row position: leaving the dir unpushed when the row cap or the deadline falls between its
 *    visit and its listing fails the boundary cases (the resumed slice would skip its entries or
 *    revisit it); stamping a listed identity onto an unlisted frame fails the 0/0 assertions.
 *  - per-entry deadline: checking the clock only before listings fails the flat 1,000-entry case.
 *  - gaps: dropping any one of the six gap records fails its case (the walk would read complete with
 *    entries silently unsearched); visiting the entries of a truncated, other-device or over-cap
 *    listing fails the `visits` assertions.
 *  - memory: not returning a listing's charge when the walk leaves the directory fails the sibling
 *    case; not checking the cap fails the chain case (peak over the cap).
 *  - replaced directory: ignoring the identity change fails the restarted assertions; a restart that
 *    keeps skipping below `after` fails the re-visit assertion. Comparing only file ids (dropping the
 *    device half of identity_changed) fails the device-only directory and root cases.
 *  - zero budget: letting a zero max_entries or max_rows walk the resume path fails the `tail` position
 *    of the zero-budget case (a completed directory would read as progress).
 *  - forged resume: joining a frame name that is not a directory entry of the real listing fails the
 *    `listed` assertions.
 *  - unknown identities: treating 0 as an identity fails the zero-identity cases (false restart, false
 *    other_device).
 *  - gap cap: not capping gaps fails the 1,000 / 5 split; opening a file fails total_opens == 0.
 *  - issued identity: not learning a listed frame identity on resume fails the position assertions of
 *    the unknown-identity case.
 *  - known to unknown: re-adding the known() masking of the raw reading (a recorded half kept when the
 *    listing reads 0) fails the two flipped unknown-identity sections and the replaced-and-lost case.
 *  - unplaceable names: moving the valid_component check after the budget checks fails the bounded-
 *    continuation case, and checking only the length fails the slash and NUL case; placing the name in
 *    the position instead of reporting it fails the name_too_long case.
 *  - listing cause: reading every failed listing as dir_unreadable fails the permission_denied and dataless
 *    gaps; a cause that is not none on a SUCCESSFUL listing must never matter (the first case).
 *  - rows_full: not asking the predicate at both row-cap points, or ending the slice at another stop or
 *    position than the row cap does, fails the rows_full cases; a predicate that is unset changing
 *    anything fails the unset half.
 *  - resume-path faults: restarting on a listing fault, charging the fault to the cursor twice, or
 *    visiting the entries of a faulted listing fails the resume-path fault case; a root fault on a resumed
 *    slice not completing the walk with one gap fails the root case.
 *  - resumed other_device, repeated name, depth cap, row count, unmarked oversized listing: skipping
 *    the device check on the resume path, keeping both entries of a repeated name, not capping
 *    max_depth at kMaxPositionDepth, counting a row for a visit that returned false, or trusting
 *    `truncated` alone each fail the case of that name.
 *  - resumed depth: entering a resume frame deeper than max_depth instead of recording the depth gap
 *    fails the resumed half of the max_depth case.
 */
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "component_fixture_tree.hpp"
#include "component_walk.hpp"
#include "file_search_cursor.hpp"

#include <algorithm>
#include <chrono>
#include <compare>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::component_inventory;
using namespace yuzu::component_inventory::fixture;
using namespace std::chrono_literals;
namespace fsr = yuzu::shared::file_search;
using T = DirEntry::Type;
using Cause = OrderedGap::Cause;

// One default-cap listing of the longest names a Position holds fits the default retained-bytes cap (the
// default cap itself is pinned at 50,000 in test_component_walk.cpp and in the file_search driver's limits
// mapping).
static_assert(WalkLimits{}.max_dir_entries * (fsr::kMaxNameBytes + sizeof(DirEntry)) <=
              kMaxOrderedRetainedBytes);

namespace {

struct Ident {
    std::uint64_t dev{0};
    std::uint64_t id{0};
};

/// MemTree plus identities and a recording visitor. Not movable: ops() captures `this`.
struct Rig {
    MemTree fs;
    std::map<std::string, Ident> ids;          // directory or entry path -> identity stamped on listings
    std::map<std::string, ListError> causes;   // directory path -> the cause stamped on its failed listing
    std::vector<std::string> visits;           // dir_path/name of every visit, in order
    std::map<std::string, std::uint64_t> dev_at;   // visit path -> the dir_dev the visitor was given
    std::map<std::string, std::uint64_t> id_at;    // visit path -> the entry's file_id
    std::function<void(const std::string& path)> hook; // runs inside the visitor

    void dir(const std::string& path, std::vector<DirEntry> entries) { fs.dirs[path] = std::move(entries); }

    [[nodiscard]] FsOps ops() {
        FsOps o = fs.ops();
        const auto inner = o.list;
        o.list = [this, inner](const std::string& d, std::size_t cap) {
            ListResult r = inner(d, cap);
            if (r.error)
                if (const auto c = causes.find(d); c != causes.end())
                    r.cause = c->second;
            if (const auto it = ids.find(d); it != ids.end()) {
                r.dev = it->second.dev;
                r.file_id = it->second.id;
            }
            for (auto& e : r.entries)
                if (const auto it = ids.find(walk_detail::join(d, e.name)); it != ids.end())
                    e.file_id = it->second.id;
            return r;
        };
        return o;
    }

    [[nodiscard]] OrderedVisit visitor() {
        return [this](const std::string& d, const DirEntry& e, std::uint64_t dev) {
            const std::string p = walk_detail::join(d, e.name);
            visits.push_back(p);
            dev_at[p] = dev;
            id_at[p] = e.file_id;
            if (hook)
                hook(p);
            return true;
        };
    }
};

DirEntry D(std::string n) { return {std::move(n), T::dir}; }
DirEntry F(std::string n) { return {std::move(n), T::file}; }
DirEntry L(std::string n) { return {std::move(n), T::link}; }
DirEntry M(std::string n) { return {std::move(n), T::network_mount}; }
/// An entry the leg cannot search: reported with `c`, whatever its type.
DirEntry G(std::string n, T t, Cause c) {
    DirEntry e{std::move(n), t};
    e.gap = c;
    return e;
}

using Strs = std::vector<std::string>;

OrderedResult slice(Rig& r, const fsr::Position& resume, const WalkLimits& lim,
                    std::chrono::milliseconds budget = 1h, std::size_t max_retained = kMaxOrderedRetainedBytes) {
    auto ops = r.ops();
    return walk_ordered("/r", resume, lim, ops, r.fs.clock + budget, r.visitor(), max_retained);
}

std::size_t charge_of(const std::vector<DirEntry>& es) {
    std::size_t c = es.size() * sizeof(DirEntry);
    for (const auto& e : es)
        c += e.name.size();
    return c;
}

std::vector<std::string> tokens(const OrderedResult& r) {
    std::vector<std::string> v;
    for (const auto& g : r.gaps)
        v.push_back(std::string(to_token(g.cause)) + " " + g.path);
    return v;
}

bool later(const fsr::Position& a, const fsr::Position& b) { return std::is_gt(fsr::walk_order(a, b)); }
bool earlier(const fsr::Position& a, const fsr::Position& b) { return std::is_lt(fsr::walk_order(a, b)); }

// ---- deterministic pseudo-random trees ----

struct Lcg {
    std::uint64_t s;
    std::size_t below(std::size_t n) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<std::size_t>((s >> 33) % n);
    }
};

void gen(Rig& r, Lcg& g, const std::string& path, std::size_t depth) {
    static const std::string pool = "aAbB09_-.z\xc3";
    std::set<std::string> seen;
    std::vector<DirEntry> es;
    std::vector<std::string> subdirs;
    const std::size_t n = g.below(8);
    for (std::size_t i = 0; i < n; ++i) {
        std::string name;
        for (std::size_t c = 0, len = 1 + g.below(3); c < len; ++c)
            name += pool[g.below(pool.size())];
        if (name == "." || name == ".." || !seen.insert(name).second)
            continue;
        const std::size_t k = g.below(100);
        if (k < 50) {
            es.push_back(F(name));
        } else if (k < 82 && depth < 4) {
            es.push_back(D(name));
            subdirs.push_back(name);
        } else if (k < 90) {
            es.push_back(L(name));
        } else if (k < 95) {
            es.push_back(M(name));
        } else {
            es.push_back({name, T::other});
        }
    }
    r.dir(path, std::move(es));
    r.ids[path] = {1, std::hash<std::string>{}(path) | 1};
    for (const auto& s : subdirs)
        if (g.below(20) != 0) // one in twenty is left unlistable: a dir_unreadable gap
            gen(r, g, walk_detail::join(path, s), depth + 1);
}

struct Concat {
    Strs visits;
    Strs gaps;
    std::size_t entries{0};
    std::size_t slices{0};
    bool ok{true};
};

/// Runs slices to completion, cutting by max_entries (kind 0), max_rows (1) or a fake-clock deadline of
/// `k` NEW listings per slice (2). Every non-complete slice must advance, forward, without a restart.
Concat run_sliced(Rig& r, int kind, std::size_t k) {
    Concat c;
    fsr::Position pos;
    r.fs.list_step = kind == 2 ? 1ms : 0ms;
    for (;;) {
        WalkLimits lim;
        std::chrono::milliseconds budget = 1h;
        if (kind == 0)
            lim.max_entries = k;
        else if (kind == 1)
            lim.max_rows = k;
        else
            budget = std::chrono::milliseconds(pos.dirs.size() + 1 + k); // the resume path re-reads this many
        r.visits.clear();
        const OrderedResult res = slice(r, pos, lim, budget);
        ++c.slices;
        c.entries += res.stats.entries;
        c.visits.insert(c.visits.end(), r.visits.begin(), r.visits.end());
        for (const auto& g : tokens(res))
            c.gaps.push_back(g);
        if (res.stop == Stop::complete)
            break;
        if (!res.advanced || res.restarted || !later(res.position, pos) || c.slices > 100000) {
            c.ok = false;
            break;
        }
        pos = res.position;
    }
    r.fs.list_step = 0ms;
    return c;
}

} // namespace

TEST_CASE("walk_ordered: visits arrive sorted by name bytes, depth first, a directory before its entries",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    // Listed out of order; "\xc3\xa9" sorts after every ASCII name, 'B' < '_' < 'a'.
    r.dir("/r", {F("a"), D("sub"), F("\xc3\xa9"), F("_"), L("lnk"), F("B"), {"dev", T::other}, F("."), F(""), F("..")});
    r.dir("/r/sub", {F("z"), D("in"), F("m")});
    r.dir("/r/sub/in", {F("q")});

    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(res.advanced);
    CHECK(!res.restarted);
    CHECK(r.visits == Strs{"/r/B", "/r/_", "/r/a", "/r/sub", "/r/sub/in", "/r/sub/in/q", "/r/sub/m",
                           "/r/sub/z", "/r/\xc3\xa9"});
    CHECK(res.rows == 9);
    // ".", ".." and "" are ignored and uncounted; the link and the other entry count.
    CHECK(res.stats.entries == 7 + 3 + 1);
    CHECK(res.stats.links_skipped == 1);
    CHECK(res.gaps.empty());
    CHECK(r.fs.total_opens == 0);
    CHECK(r.fs.listed == Strs{"/r", "/r/sub", "/r/sub/in"});
}

TEST_CASE("walk_ordered: the visitor sees the listed directory's device and each entry's file id",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {F("f"), D("d")});
    r.dir("/r/d", {F("g")});
    r.ids["/r"] = {3, 100};
    r.ids["/r/d"] = {3, 101};
    r.ids["/r/f"] = {0, 55};

    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(r.dev_at["/r/f"] == 3);
    CHECK(r.dev_at["/r/d"] == 3);
    CHECK(r.dev_at["/r/d/g"] == 3);
    CHECK(r.id_at["/r/f"] == 55);
    CHECK(r.id_at["/r/d"] == 101);
    CHECK(res.position.root_dev == 3);
    CHECK(res.position.root_file_id == 100);
}

TEST_CASE("walk_ordered: resume equivalence over pseudo-random trees, cut by entries, rows and listings",
          "[walk_ordered][file_search][component_walk]") {
    std::size_t total_visits = 0;
    for (std::uint64_t seed = 1; seed <= 40; ++seed) {
        Rig r;
        Lcg g{seed * 7919};
        gen(r, g, "/r", 0);

        const Concat whole = run_sliced(r, 0, 100000); // one uncut run
        REQUIRE(whole.ok);
        REQUIRE(whole.slices == 1);
        const std::size_t n = std::max<std::size_t>(whole.entries, whole.visits.size());
        total_visits += whole.visits.size();

        for (int kind = 0; kind < 3; ++kind) {
            for (std::size_t k = 1; k <= n; ++k) {
                INFO("seed " << seed << " kind " << kind << " k " << k);
                const Concat cut = run_sliced(r, kind, k);
                REQUIRE(cut.ok);
                CHECK(cut.visits == whole.visits);
                CHECK(cut.gaps == whole.gaps);
                CHECK(cut.entries == whole.entries);
            }
        }
    }
    CHECK(total_visits >= 500); // the trees are big enough to exercise nesting and gaps
}

TEST_CASE("walk_ordered: a zero budget returns advanced false and the same position",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), F("z")});
    r.dir("/r/a", {D("b")});
    r.dir("/r/a/b", {F("f1"), F("f2")});
    const fsr::Position mid{0, 0, {{"a", 0, 0}, {"b", 0, 0}}, "f1"};
    // After the last entry of a/b with sibling "z" still pending: re-reading the resume path would
    // complete b and a without admitting an entry, which must not read as progress on a zero budget.
    const fsr::Position tail{0, 0, {{"a", 0, 0}, {"b", 0, 0}}, "f2"};

    for (const auto& resume : {fsr::Position{}, mid, tail}) {
        WalkLimits no_entries;
        no_entries.max_entries = 0;
        auto res = slice(r, resume, no_entries);
        CHECK(res.stop == Stop::budget_entries);
        CHECK(!res.advanced);
        CHECK(res.position == resume);

        WalkLimits no_rows;
        no_rows.max_rows = 0;
        res = slice(r, resume, no_rows);
        CHECK(res.stop == Stop::section_rows);
        CHECK(!res.advanced);
        CHECK(res.position == resume);

        res = slice(r, resume, {}, 0ms); // the deadline is already now
        CHECK(res.stop == Stop::budget_time);
        CHECK(!res.advanced);
        CHECK(res.position == resume);
    }
    CHECK(r.visits.empty());
}

TEST_CASE("walk_ordered: a row cap on a directory's own row leaves the position inside it, unlisted",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {F("b"), D("a")});
    r.dir("/r/a", {F("x"), F("y")});
    r.ids["/r/a"] = {1, 10};

    WalkLimits lim;
    lim.max_rows = 1;
    const auto first = slice(r, {}, lim);

    CHECK(first.stop == Stop::section_rows);
    CHECK(r.visits == Strs{"/r/a"});
    CHECK(first.position.dirs == std::vector<fsr::Frame>{{"a", 0, 0}}); // not listed: identity unknown
    CHECK(first.position.after.empty());
    CHECK(first.advanced);
    CHECK(r.fs.listed == Strs{"/r"}); // the row cap fell before the directory was listed

    r.visits.clear();
    const auto rest = slice(r, first.position, {});
    CHECK(rest.stop == Stop::complete);
    CHECK(!rest.restarted); // identity 0/0 never reads as a replaced directory
    CHECK(r.visits == Strs{"/r/a/x", "/r/a/y", "/r/b"});
}

TEST_CASE("walk_ordered: a deadline between a directory's visit and its listing leaves it unlisted",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), F("b")});
    r.dir("/r/a", {F("x")});
    r.ids["/r/a"] = {1, 10};
    r.hook = [&r](const std::string& p) {
        if (p == "/r/a")
            r.fs.clock += 1h;
    };

    const auto first = slice(r, {}, {}, 5s);

    CHECK(first.stop == Stop::budget_time);
    CHECK(r.visits == Strs{"/r/a"});
    CHECK(first.position.dirs == std::vector<fsr::Frame>{{"a", 0, 0}});
    CHECK(first.position.after.empty());
    CHECK(first.advanced);

    r.hook = nullptr;
    r.visits.clear();
    const auto rest = slice(r, first.position, {});
    CHECK(rest.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/a/x", "/r/b"});
}

TEST_CASE("walk_ordered: an entry budget before a directory's first entry carries its listed identity",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), F("b")});
    r.dir("/r/a", {F("x")});
    r.ids["/r/a"] = {1, 10};

    WalkLimits lim;
    lim.max_entries = 1;
    const auto first = slice(r, {}, lim);

    CHECK(first.stop == Stop::budget_entries);
    CHECK(first.position.dirs == std::vector<fsr::Frame>{{"a", 1, 10}});
    CHECK(first.position.after.empty());
    CHECK(first.advanced);

    r.visits.clear();
    const auto rest = slice(r, first.position, {});
    CHECK(rest.stop == Stop::complete);
    CHECK(!rest.restarted);
    CHECK(r.visits == Strs{"/r/a/x", "/r/b"});
}

TEST_CASE("walk_ordered: the deadline is read before every entry of a flat listing",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    std::vector<DirEntry> es;
    Strs expected;
    for (int i = 1999; i >= 1000; --i) // listed descending; four digits, so byte order is numeric order
        es.push_back(F("e" + std::to_string(i)));
    for (int i = 1000; i < 2000; ++i)
        expected.push_back("/r/e" + std::to_string(i));
    r.dir("/r", std::move(es));
    r.hook = [&r](const std::string&) { r.fs.clock += 1ms; }; // a slow visitor

    fsr::Position pos;
    Strs all;
    std::size_t slices = 0;
    for (;; ++slices) {
        REQUIRE(slices < 20);
        r.visits.clear();
        const auto res = slice(r, pos, {}, 100ms);
        all.insert(all.end(), r.visits.begin(), r.visits.end());
        if (res.stop == Stop::complete)
            break;
        CHECK(res.stop == Stop::budget_time);
        CHECK(r.visits.size() == 100); // stopped at the 101st entry, not at the end of the listing
        CHECK(res.advanced);
        pos = res.position;
    }
    CHECK(slices == 9); // nine cut slices, the tenth completes
    CHECK(all == expected);
}

TEST_CASE("walk_ordered: a truncated listing is one gap and none of its entries is visited",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), D("b"), F("c")});
    r.dir("/r/a", {F("1"), F("2"), F("3"), F("4"), F("5")});
    r.dir("/r/b", {F("k")});
    WalkLimits lim;
    lim.max_dir_entries = 3;

    const auto res = slice(r, {}, lim);

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_truncated /r/a"});
    CHECK(r.visits == Strs{"/r/a", "/r/b", "/r/b/k", "/r/c"});

    // A provider that ignores the cap and returns the whole listing unmarked is refused the same way.
    auto ops = r.ops();
    ops.list = [inner = ops.list](const std::string& d, std::size_t) { return inner(d, 1000); };
    r.visits.clear();
    const auto unmarked = walk_ordered("/r", {}, lim, ops, r.fs.clock + 1h, r.visitor());
    CHECK(tokens(unmarked) == Strs{"dir_truncated /r/a"});
    CHECK(r.visits == Strs{"/r/a", "/r/b", "/r/b/k", "/r/c"});
}

TEST_CASE("walk_ordered: an unreadable directory is one gap and the walk goes on",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), D("b")});
    r.dir("/r/b", {F("k")}); // /r/a has no listing: MemTree reports an error
    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_unreadable /r/a"});
    CHECK(r.visits == Strs{"/r/a", "/r/b", "/r/b/k"});
}

TEST_CASE("walk_ordered: a directory past max_depth is one depth gap",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), F("z")});
    r.dir("/r/a", {D("deep"), F("f")});
    r.dir("/r/a/deep", {F("hidden")});
    WalkLimits lim;
    lim.max_depth = 1;

    const auto res = slice(r, {}, lim);

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"depth /r/a/deep"});
    CHECK(r.visits == Strs{"/r/a", "/r/a/deep", "/r/a/f", "/r/z"}); // the entry is a row, its contents are not
    CHECK(r.fs.listed == Strs{"/r", "/r/a"});

    // The same on the resume path: a frame deeper than max_depth is the gap, never an entered directory.
    r.visits.clear();
    r.fs.listed.clear();
    const auto resumed = slice(r, fsr::Position{0, 0, {{"a", 0, 0}, {"deep", 0, 0}}, ""}, lim);
    CHECK(tokens(resumed) == Strs{"depth /r/a/deep"});
    CHECK(r.visits == Strs{"/r/a/f", "/r/z"});
    CHECK(r.fs.listed == Strs{"/r", "/r/a"});
}

TEST_CASE("walk_ordered: a network mount is one gap, counted, never visited or listed",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {M("m"), F("f")});
    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"network_mount /r/m"});
    CHECK(res.stats.mounts_skipped == 1);
    CHECK(r.visits == Strs{"/r/f"});
    CHECK(r.fs.listed == Strs{"/r"});
}

TEST_CASE("walk_ordered: a directory on another device is one gap and none of its entries is visited",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), D("b")});
    r.dir("/r/a", {F("x")});
    r.dir("/r/b", {F("y")});
    r.ids["/r"] = {1, 1};
    r.ids["/r/a"] = {2, 2};
    r.ids["/r/b"] = {1, 3};

    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"other_device /r/a"});
    CHECK(r.visits == Strs{"/r/a", "/r/b", "/r/b/y"});

    // The same on the resume path: a frame that names the directory does not exempt it.
    r.visits.clear();
    const auto resumed = slice(r, fsr::Position{1, 1, {{"a", 2, 2}}, ""}, {});
    CHECK(tokens(resumed) == Strs{"other_device /r/a"});
    CHECK(r.visits == Strs{"/r/b", "/r/b/y"});
}

TEST_CASE("walk_ordered: unknown identities never trigger other_device; a known half that reads unknown restarts",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a")});
    r.dir("/r/a", {F("x"), F("y"), F("z")});
    WalkLimits one; // the resumed slices stop inside /r/a, so the issued position still carries its frame
    one.max_entries = 1;

    SECTION("root device unknown, child device known") {
        r.ids["/r/a"] = {5, 5};
        const auto res = slice(r, {}, {});
        CHECK(res.gaps.empty());
        CHECK(r.visits == Strs{"/r/a", "/r/a/x", "/r/a/y", "/r/a/z"});
    }
    SECTION("child device unknown, root device known") {
        r.ids["/r"] = {1, 1};
        const auto res = slice(r, {}, {});
        CHECK(res.gaps.empty());
        CHECK(r.visits.size() == 4);
    }
    SECTION("recorded frame unknown, listing known") {
        r.ids["/r/a"] = {1, 9};
        const auto res = slice(r, fsr::Position{0, 0, {{"a", 0, 0}}, "x"}, one);
        CHECK(!res.restarted);
        CHECK(r.visits == Strs{"/r/a/y"});
        CHECK(res.position.dirs == std::vector<fsr::Frame>{{"a", 1, 9}}); // the reading is learned
    }
    SECTION("recorded frame known, listing unknown: a change, the directory starts again") {
        const auto res = slice(r, fsr::Position{0, 0, {{"a", 1, 9}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a/x"}); // from its first entry: the resume point "x" is not skipped
    }
    SECTION("per half: a recorded file id that reads unknown is a change even when the device matches") {
        r.ids["/r/a"] = {1, 0}; // device reported and equal, file id now unreported
        const auto res = slice(r, fsr::Position{0, 0, {{"a", 1, 9}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a/x"});
    }
    SECTION("per half: a recorded file id alone (device never known) that reads unknown is a change") {
        const auto res = slice(r, fsr::Position{0, 0, {{"a", 0, 9}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a/x"});
    }
    SECTION("per half: a recorded device that reads unknown is a change even when the file id matches") {
        r.ids["/r/a"] = {0, 9}; // file id reported and equal, device now unreported
        const auto res = slice(r, fsr::Position{0, 0, {{"a", 1, 9}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a/x"});
    }
    SECTION("per half: a recorded root device alone that reads unknown is a change") {
        const auto res = slice(r, fsr::Position{4, 0, {{"a", 0, 0}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a"});
    }
    SECTION("per half: a recorded root file id alone that reads unknown is a change") {
        const auto res = slice(r, fsr::Position{0, 4, {{"a", 0, 0}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a"});
    }
    SECTION("per half: a half the record left unknown and the listing now reports is refinement") {
        r.ids["/r/a"] = {1, 9};
        const auto res = slice(r, fsr::Position{0, 0, {{"a", 1, 0}}, "x"}, one);
        CHECK(!res.restarted);
        CHECK(r.visits == Strs{"/r/a/y"});
        CHECK(res.position.dirs == std::vector<fsr::Frame>{{"a", 1, 9}}); // the reading is learned
    }
    SECTION("recorded root known, listing unknown: a change, the whole root starts again") {
        const auto res = slice(r, fsr::Position{4, 4, {{"a", 0, 0}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a"}); // the resume position was dropped: the root's first entry
    }
}

TEST_CASE("walk_ordered: a directory replaced by one whose identity cannot be read is walked from its "
          "start, and the cursor chain stays valid",
          "[walk_ordered][file_search][component_walk]") {
    // Slice 1 stopped in /r/d (identity 1/123) after "m". Before slice 2 the directory is replaced by
    // one holding a, m and z whose listing reports no identity. Resuming as if unchanged would visit
    // only "z" and report the walk complete with "a" never visited.
    Rig r;
    r.dir("/r", {D("d")});
    r.dir("/r/d", {F("a"), F("m"), F("z")});
    const fsr::Position stopped{0, 0, {{"d", 1, 123}}, "m"};
    const auto res = slice(r, stopped, {});
    CHECK(res.restarted);
    CHECK(res.stop == Stop::complete);
    CHECK(res.gaps.empty());
    CHECK(r.visits == Strs{"/r/d/a", "/r/d/m", "/r/d/z"}); // every entry, "a" included

    // The restart is a generation step, so the cursor validator accepts the new position.
    fsr::Cursor before;
    before.sequence = 1;
    before.position = stopped;
    const auto after = fsr::next_cursor(before, res.position, res.restarted, res.gaps.size());
    CHECK(after.generation == before.generation + 1);
    CHECK(fsr::strictly_advances(before, after));
}

TEST_CASE("walk_ordered: an entry whose name a Position cannot hold is a name_too_long gap, never placed",
          "[walk_ordered][file_search][component_walk]") {
    // A legal name on an HFS-family or Windows volume can be longer than kMaxNameBytes. Placing it
    // in the position would make the cursor empty and stall every retry at this directory.
    Rig r;
    const std::string wide = "b" + std::string(fsr::kMaxNameBytes, 'w'); // sorts between "a" and "c"
    r.dir("/r", {F("a"), F(wide), F("c")});
    WalkLimits one;
    one.max_entries = 1; // stops on "c" after "a"; the wide entry between them costs no budget
    const auto res = slice(r, {}, one);
    CHECK(r.visits == Strs{"/r/a"}); // the wide name is not searched
    REQUIRE(res.gaps.size() == 1);
    CHECK(res.gaps[0].cause == Cause::name_too_long);
    CHECK(res.gaps[0].path == "/r/" + wide);
    CHECK(fsr::valid_position(res.position)); // so the cursor can be issued: no stall
    CHECK(res.position.after == "a");
    // Resumed from there the walk finishes; the wide entry is met again, so it is reported again.
    const auto rest = slice(r, res.position, {});
    CHECK(r.visits == Strs{"/r/a", "/r/c"});
    CHECK(rest.stop == Stop::complete);
    REQUIRE(!rest.gaps.empty());
    CHECK(rest.gaps[0].cause == Cause::name_too_long);
}

TEST_CASE("walk_ordered: a directory whose name a Position cannot hold is a gap and is not descended",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    const std::string wide = "b" + std::string(fsr::kMaxNameBytes, 'w');
    r.dir("/r", {D("a"), D(wide), D("c")});
    r.dir("/r/a", {F("x")});
    r.dir("/r/c", {F("y")});
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/a", "/r/a/x", "/r/c", "/r/c/y"}); // the wide directory is not visited
    REQUIRE(res.gaps.size() == 1);
    CHECK(res.gaps[0].cause == Cause::name_too_long);
    CHECK(res.gaps[0].path == "/r/" + wide);
}

TEST_CASE("walk_ordered: an unplaceable name never pins bounded continuations, whatever the budget",
          "[walk_ordered][file_search][component_walk]") {
    // The unplaceable entry costs no entry budget, so a slice that stops on the NEXT entry still
    // moves the position past it: repeating the same bounded slice reaches every placeable entry.
    const std::string wide = "b" + std::string(fsr::kMaxNameBytes, 'w');
    for (const std::size_t budget : {1u, 2u, 3u}) {
        Rig r;
        r.dir("/r", {F("a"), F(wide), F("c"), F("d")});
        WalkLimits lim;
        lim.max_entries = budget;
        fsr::Position p;
        bool done = false;
        for (int i = 0; i < 8 && !done; ++i) {
            const auto out = slice(r, p, lim);
            CAPTURE(budget, i, out.position.after, out.advanced);
            CHECK(fsr::valid_position(out.position));
            if (out.stop != Stop::complete)
                CHECK(out.advanced); // never a slice that moves nothing
            done = out.stop == Stop::complete;
            p = out.position;
        }
        CHECK(done);
        CHECK(r.visits == Strs{"/r/a", "/r/c", "/r/d"});
    }
}

TEST_CASE("walk_ordered: an entry carrying a gap is one gap, never visited, entered or counted",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {G("f", T::file, Cause::reparse_unknown), G("d", T::dir, Cause::dataless),
                 G("l", T::link, Cause::reparse_unknown), F("z")});
    r.dir("/r/d", {F("must-not-be-listed")});
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/z"});
    CHECK(r.fs.listed == Strs{"/r"}); // the directory carrying a gap is never listed
    CHECK(tokens(res) == Strs{"dataless /r/d", "reparse_unknown /r/f", "reparse_unknown /r/l"});
    CHECK(res.stats.entries == 1); // only "z" is charged
    CHECK(res.stats.links_skipped == 0); // a link carrying a gap is a gap, not a skipped link
}

TEST_CASE("walk_ordered: an entry carrying a gap never pins bounded continuations, whatever the budget",
          "[walk_ordered][file_search][component_walk]") {
    for (const std::size_t budget : {1u, 2u, 3u}) {
        Rig r;
        r.dir("/r", {F("a"), G("b", T::file, Cause::reparse_unknown), F("c"), F("d")});
        WalkLimits lim;
        lim.max_entries = budget;
        fsr::Position p;
        bool done = false;
        for (int i = 0; i < 8 && !done; ++i) {
            const auto out = slice(r, p, lim);
            CAPTURE(budget, i, out.position.after, out.advanced);
            CHECK(fsr::valid_position(out.position));
            if (out.stop != Stop::complete)
                CHECK(out.advanced);
            done = out.stop == Stop::complete;
            p = out.position;
        }
        CHECK(done);
        CHECK(r.visits == Strs{"/r/a", "/r/c", "/r/d"});
    }
}

TEST_CASE("walk_ordered: a gap and a searchable entry of one name are both kept, in either listing order",
          "[walk_ordered][file_search][component_walk]") {
    const bool gap_first = GENERATE(true, false);
    INFO("gap listed first: " << gap_first);
    Rig r;
    const DirEntry gap = G("d", T::file, Cause::reparse_unknown);
    r.dir("/r", gap_first ? std::vector<DirEntry>{gap, D("d"), F("x"), G("x", T::dir, Cause::dataless)}
                          : std::vector<DirEntry>{D("d"), gap, G("x", T::dir, Cause::dataless), F("x")});
    r.dir("/r/d", {F("f")});
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/d", "/r/d/f", "/r/x"}); // the searchable twin is visited, and entered when a directory
    CHECK(tokens(res) == Strs{"reparse_unknown /r/d", "dataless /r/x"}); // and the gap is reported
}

TEST_CASE("walk_ordered: two entries carrying a gap under one name are two gaps",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {G("a", T::file, Cause::reparse_unknown), G("a", T::dir, Cause::dataless), F("b")});
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/b"});
    CHECK(res.gaps.size() == 2);
}

TEST_CASE("walk_ordered: a resume-path directory that now carries a gap is not entered, and no restart is reported",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {G("a", T::dir, Cause::reparse_unknown), F("b"), F("c")});
    r.dir("/r/a", {F("x"), F("y")});
    r.ids["/r"] = {1, 5};
    const fsr::Position in{1, 5, {{"a", 1, 10}}, "x"}; // the previous slice stopped inside /r/a after "x"
    const auto res = slice(r, in, {});
    CHECK(res.stop == Stop::complete);
    CHECK_FALSE(res.restarted);
    CHECK(r.fs.listed == Strs{"/r"});         // never entered
    CHECK(r.visits == Strs{"/r/b", "/r/c"}); // the remaining frames are dropped, the next entries are new
    CHECK(tokens(res) == Strs{"reparse_unknown /r/a"});
}

TEST_CASE("walk_ordered: a gap carrying the resume frame's name leaves the real directory resumed, not restarted",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), G("a", T::file, Cause::reparse_unknown), F("b")});
    r.dir("/r/a", {F("w"), F("x"), F("y")});
    r.ids["/r"] = {1, 5};
    r.ids["/r/a"] = {1, 10};
    const fsr::Position in{1, 5, {{"a", 1, 10}}, "x"};
    const auto res = slice(r, in, {});
    CHECK(res.stop == Stop::complete);
    CHECK_FALSE(res.restarted);
    CHECK(r.visits == Strs{"/r/a/y", "/r/b"}); // resumed after "x": no row is repeated, "a" is not visited again
    CHECK(tokens(res) == Strs{"reparse_unknown /r/a"});
}

TEST_CASE("walk_ordered: once the searchable twin of a gap has completed, a resumed slice skips both",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {G("b", T::file, Cause::reparse_unknown), F("b"), F("c")});
    WalkLimits one;
    one.max_entries = 1; // "b" is visited, then the slice stops on "c"
    const auto first = slice(r, {}, one);
    CHECK(first.stop == Stop::budget_entries);
    CHECK(r.visits == Strs{"/r/b"});
    CHECK(tokens(first) == Strs{"reparse_unknown /r/b"}); // reported in the pass that completed the twin
    CHECK(first.position.after == "b");
    const auto rest = slice(r, first.position, {});
    CHECK(rest.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/b", "/r/c"});
    CHECK(rest.gaps.empty()); // the gap already counted is neither lost nor counted twice
}

TEST_CASE("walk_ordered: a name with a slash or a NUL is not placed either",
          "[walk_ordered][file_search][component_walk]") {
    // valid_component refuses these as well as a long name; a listing never carries them from a real
    // filesystem, but a hostile or broken leg could.
    Rig r;
    r.dir("/r", {F("a"), F("b/x"), F(std::string("b\0x", 3)), F("c")});
    const auto res = slice(r, {}, {});
    CHECK(r.visits == Strs{"/r/a", "/r/c"});
    CHECK(res.gaps.size() == 2);
    for (const auto& g : res.gaps)
        CHECK(g.cause == Cause::name_too_long);
    CHECK(fsr::valid_position(res.position));
}

TEST_CASE("walk_ordered: a listing that does not fit max_retained_bytes is a memory_cap gap, siblings continue",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    std::vector<DirEntry> big;
    for (int i = 0; i < 50; ++i)
        big.push_back(F("file" + std::to_string(i)));
    r.dir("/r", {D("a"), D("b"), F("c"), D("d")});
    r.dir("/r/a", big);
    r.dir("/r/b", {F("k")});
    r.dir("/r/d", {F("n")});
    // Root and one small child fit together, the root and /r/a do not; /r/d fits only because /r/b's
    // charge was returned when the walk left it.
    const std::size_t cap = charge_of(r.fs.dirs["/r"]) + charge_of(r.fs.dirs["/r/b"]);
    REQUIRE(charge_of(big) + charge_of(r.fs.dirs["/r"]) > cap);

    const auto res = slice(r, {}, {}, 1h, cap);

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"memory_cap /r/a"});
    CHECK(r.visits == Strs{"/r/a", "/r/b", "/r/b/k", "/r/c", "/r/d", "/r/d/n"});
    CHECK(res.retained_bytes_peak == cap); // /a's charge was never held

    // The root alone over the cap: nothing is entered at all.
    r.visits.clear();
    const auto none = slice(r, {}, {}, 1h, charge_of(r.fs.dirs["/r"]) - 1);
    CHECK(tokens(none) == Strs{"memory_cap /r"});
    CHECK(r.visits.empty());
    CHECK(none.retained_bytes_peak == 0);
}

TEST_CASE("walk_ordered: a chain of nested large directories never takes the peak over the cap",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    std::vector<std::string> paths{"/r"};
    for (int i = 0; i < 6; ++i)
        paths.push_back(paths.back() + "/d" + std::to_string(i));
    std::vector<std::size_t> charge;
    for (std::size_t i = 0; i < 6; ++i) {
        std::vector<DirEntry> es;
        for (int f = 0; f < 20; ++f)
            es.push_back(F("f" + std::to_string(100 + f)));
        es.push_back(D("d" + std::to_string(i)));
        charge.push_back(charge_of(es));
        r.dir(paths[i], std::move(es));
    }
    r.dir(paths[6], {F("tail")});
    // Levels 0..2 fit, level 3 is one byte over.
    const std::size_t cap = charge[0] + charge[1] + charge[2] + charge[3] - 1;

    const auto res = slice(r, {}, {}, 1h, cap);

    CHECK(res.stop == Stop::complete);
    CHECK(res.retained_bytes_peak <= cap);
    CHECK(res.retained_bytes_peak == charge[0] + charge[1] + charge[2]);
    CHECK(tokens(res) == Strs{"memory_cap " + paths[3]});
    const std::size_t visited_files = static_cast<std::size_t>(std::count_if(
        r.visits.begin(), r.visits.end(), [](const std::string& v) { return v.find("/f1") != std::string::npos; }));
    CHECK(visited_files == 3 * 20); // levels 0..2 only; level 3 and below never listed
    CHECK(r.fs.listed.size() == 4);
}

TEST_CASE("walk_ordered: a replaced directory restarts that subtree, and the position may go back",
          "[walk_ordered][file_search][component_walk]") {
    // The directory is replaced by a new file id, or (device_only) by another device with the same id.
    const bool device_only = GENERATE(false, true);
    CAPTURE(device_only);
    Rig r;
    r.dir("/r", {D("a"), F("b")});
    r.dir("/r/a", {F("x"), F("y"), F("z")});
    r.ids["/r/a"] = {1, 10}; // the root's device stays unknown, so a new device is no other_device gap

    WalkLimits cut;
    cut.max_entries = 3; // a, x, y
    const auto first = slice(r, {}, cut);
    REQUIRE(first.position.dirs == std::vector<fsr::Frame>{{"a", 1, 10}});
    REQUIRE(first.position.after == "y");

    const auto replaced = device_only ? Ident{2, 10} : Ident{1, 11}; // between slices
    r.ids["/r/a"] = replaced;
    r.visits.clear();
    WalkLimits one;
    one.max_entries = 1;
    const auto second = slice(r, first.position, one);

    CHECK(second.restarted);
    CHECK(r.visits == Strs{"/r/a/x"}); // from its first entry again, never on from "y"
    CHECK(second.position.dirs == std::vector<fsr::Frame>{{"a", replaced.dev, replaced.id}});
    CHECK(second.position.after == "x");
    CHECK(earlier(second.position, first.position));
    CHECK(!second.advanced);

    r.visits.clear();
    const auto third = slice(r, second.position, {});
    CHECK(third.stop == Stop::complete);
    CHECK(!third.restarted);
    CHECK(r.visits == Strs{"/r/a/y", "/r/a/z", "/r/b"});
}

TEST_CASE("walk_ordered: a directory deleted between slices continues at the next greater sibling",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("b"), F("c"), F("0")});
    r.dir("/r/b", {F("x")});
    const fsr::Position inside_a{0, 0, {{"a", 0, 0}}, "m"}; // "a" no longer exists

    const auto res = slice(r, inside_a, {});

    CHECK(res.stop == Stop::complete);
    CHECK(!res.restarted);
    CHECK(res.advanced);
    CHECK(r.visits == Strs{"/r/b", "/r/b/x", "/r/c"}); // "0" < "a" was done; "b" and "c" are not skipped
    CHECK(r.fs.listed == Strs{"/r", "/r/b"});
}

TEST_CASE("walk_ordered: a directory replaced by a file is treated as new and visited",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {F("a"), F("b")});
    const auto res = slice(r, fsr::Position{0, 0, {{"a", 0, 0}}, "q"}, {});

    CHECK(r.visits == Strs{"/r/a", "/r/b"});
    CHECK(res.stop == Stop::complete);
    CHECK(r.fs.listed == Strs{"/r"});
}

TEST_CASE("walk_ordered: a changed root identity restarts the whole root",
          "[walk_ordered][file_search][component_walk]") {
    // The root is restamped with a new file id, or (device_only) with another device and the same id.
    const bool device_only = GENERATE(false, true);
    CAPTURE(device_only);
    Rig r;
    r.dir("/r", {D("a"), F("b")});
    r.dir("/r/a", {F("x")});

    const fsr::Position resume{1, 5, {{"a", 0, 0}}, "x"};
    const auto restamped = device_only ? Ident{2, 5} : Ident{1, 6};
    r.ids["/r"] = restamped;
    const auto res = slice(r, resume, {});

    CHECK(res.restarted);
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/a", "/r/a/x", "/r/b"});

    // The same resume against the unchanged root continues past it.
    r.ids["/r"] = {1, 5};
    r.visits.clear();
    const auto same = slice(r, resume, {});
    CHECK(!same.restarted);
    CHECK(r.visits == Strs{"/r/b"});

    // A restart that is then cut returns the root's NEW identity in the position.
    r.ids["/r"] = restamped;
    r.visits.clear();
    WalkLimits one;
    one.max_entries = 1;
    const auto cutres = slice(r, resume, one);
    CHECK(cutres.restarted);
    CHECK(r.visits == Strs{"/r/a"});
    CHECK(cutres.position.root_dev == restamped.dev);
    CHECK(cutres.position.root_file_id == restamped.id);
    CHECK(earlier(cutres.position, resume));
}

TEST_CASE("walk_ordered: a forged resume never lists a path that was not a directory entry of a real listing",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {F("f"), L("l"), D("a"), F("m")});
    r.dir("/r/a", {F("x")});

    const std::vector<fsr::Position> forged{
        {0, 0, {{"ghost", 0, 0}}, ""},
        {0, 0, {{"f", 0, 0}}, ""},
        {0, 0, {{"l", 0, 0}}, ""},
        {0, 0, {{"zzz", 0, 0}}, ""},
        {0, 0, {{"..", 0, 0}}, ""},
        {0, 0, {{"a/x", 0, 0}}, ""},
        {0, 0, {{"a", 0, 0}, {"ghost", 0, 0}}, ""},
        {0, 0, {{"a", 0, 0}, {"x", 0, 0}, {"deeper", 0, 0}}, "q"},
    };
    for (const auto& p : forged) {
        r.fs.listed.clear();
        r.visits.clear();
        const auto res = slice(r, p, {});
        CHECK(res.stop == Stop::complete);
        // "a" is listed only when the walk reaches it: named by a frame, or not yet passed (a frame name
        // below it). A ghost, file, link or later name never adds a listing of its own.
        const bool reaches_a = !p.dirs.empty() && p.dirs[0].name <= "a";
        CHECK(r.fs.listed == (reaches_a ? Strs{"/r", "/r/a"} : Strs{"/r"}));
    }

    // A file frame is dropped and its entry is walked as new; "a" sorts below it and is skipped.
    r.fs.listed.clear();
    r.visits.clear();
    const auto res = slice(r, {0, 0, {{"f", 0, 0}}, ""}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/f", "/r/m"});
    CHECK(r.fs.listed == Strs{"/r"});
}

TEST_CASE("walk_ordered: listings re-read on the resume path are not charged to max_entries",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    Strs paths{"/r"};
    for (int i = 1; i <= 5; ++i)
        paths.push_back(paths.back() + "/d" + std::to_string(i));
    for (int i = 0; i < 5; ++i)
        r.dir(paths[i], {D("d" + std::to_string(i + 1)), F("z")});
    r.dir(paths[5], {F("one"), F("two"), F("three")});
    const fsr::Position deep{0, 0, {{"d1", 0, 0}, {"d2", 0, 0}, {"d3", 0, 0}, {"d4", 0, 0}, {"d5", 0, 0}}, ""};

    WalkLimits one;
    one.max_entries = 1;
    const auto res = slice(r, deep, one);

    CHECK(res.stop == Stop::budget_entries);
    CHECK(r.visits == Strs{"/r/d1/d2/d3/d4/d5/one"});
    CHECK(res.stats.entries == 1);
    CHECK(res.advanced);
    CHECK(res.position.dirs.size() == 5);
    CHECK(res.position.after == "one");
}

TEST_CASE("walk_ordered: a name repeated in one listing keeps its first entry",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {F("a"), D("a"), D("b"), F("b"), F("c")}); // "a": the file is first; "b": the directory is
    r.dir("/r/a", {F("x")});
    r.dir("/r/b", {F("y")});

    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/a", "/r/b", "/r/b/y", "/r/c"});
    CHECK(r.fs.listed == Strs{"/r", "/r/b"});
}

TEST_CASE("walk_ordered: max_depth is capped at the deepest directory a Position can name",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    std::string path = "/r";
    for (std::size_t i = 0; i <= fsr::kMaxPositionDepth; ++i, path += "/d")
        r.dir(path, {D("d")});
    r.dir(path, {F("leaf")}); // one level deeper than a Position can name
    WalkLimits lim;
    lim.max_depth = 100;

    const auto res = slice(r, {}, lim);

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"depth " + path});
    CHECK(r.fs.listed.size() == fsr::kMaxPositionDepth + 1); // the root and kMaxPositionDepth levels below it
}

TEST_CASE("walk_ordered: only a visit that returns true counts a row",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {F("a"), D("b"), F("z")});
    r.dir("/r/b", {F("c"), F("d")});
    auto ops = r.ops();
    Strs seen;
    const OrderedVisit only_c = [&seen](const std::string& d, const DirEntry& e, std::uint64_t) {
        seen.push_back(walk_detail::join(d, e.name));
        return e.name == "c";
    };
    WalkLimits lim;
    lim.max_rows = 1;

    const auto res = walk_ordered("/r", {}, lim, ops, r.fs.clock + 1h, only_c);

    CHECK(res.stop == Stop::section_rows);
    CHECK(res.rows == 1);
    CHECK(seen == Strs{"/r/a", "/r/b", "/r/b/c"}); // "a" and "b" made no row and did not end the slice
}

TEST_CASE("walk_ordered: gaps past kMaxOrderedGaps are counted and no file is ever opened",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    std::vector<DirEntry> es;
    for (std::size_t i = 0; i < kMaxOrderedGaps + 5; ++i)
        es.push_back(M("m" + std::to_string(i)));
    r.dir("/r", std::move(es));

    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(res.gaps.size() == kMaxOrderedGaps);
    CHECK(res.gaps_dropped == 5);
    CHECK(res.stats.mounts_skipped == kMaxOrderedGaps + 5);
    CHECK(r.fs.total_opens == 0);
}

// ---- listing cause, the second row cap, and faults on the resume path ----

TEST_CASE("walk_ordered: a refused listing reports its cause, any other failure stays dir_unreadable",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    r.dir("/r", {D("a"), D("b"), D("c"), D("d")}); // none of a..d has a listing: each one fails
    r.causes["/r/a"] = ListError::permission_denied;
    r.causes["/r/b"] = ListError::dataless;
    r.causes["/r/c"] = ListError::unreadable;
    // /r/d keeps ListError::none
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"permission_denied /r/a", "dataless /r/b", "dir_unreadable /r/c", "dir_unreadable /r/d"});
    CHECK(res.position.dirs.empty());

    // the cause of a listing that succeeded is never read
    Rig ok;
    ok.dir("/r", {F("x")});
    ok.causes["/r"] = ListError::permission_denied;
    CHECK(slice(ok, {}, {}).gaps.empty());
}

TEST_CASE("walk_ordered: rows_full ends the slice with the same stop at the same position the row cap gives",
          "[walk_ordered][file_search][component_walk]") {
    const auto build = [](Rig& r) {
        r.dir("/r", {D("a"), F("b"), F("c")});
        r.dir("/r/a", {F("x"), F("y")});
        r.ids["/r/a"] = {1, 10};
    };
    const auto walk = [](Rig& r, const fsr::Position& resume, const WalkLimits& lim, const std::function<bool()>& full) {
        auto ops = r.ops();
        return walk_ordered("/r", resume, lim, ops, r.fs.clock + 1h, r.visitor(), kMaxOrderedRetainedBytes, full);
    };

    for (const std::size_t after : {std::size_t{1}, std::size_t{2}, std::size_t{3}}) {
        INFO("rows_full true after visit " << after);
        Rig capped;
        build(capped);
        WalkLimits by_cap;
        by_cap.max_rows = after;
        const auto want = walk(capped, {}, by_cap, {});

        Rig full;
        build(full);
        const auto got = walk(full, {}, {}, [&full, after] { return full.visits.size() >= after; });
        CHECK(want.stop == Stop::section_rows);
        CHECK(got.stop == want.stop);
        CHECK(got.position == want.position);
        CHECK(got.rows == want.rows);
        CHECK(got.advanced == want.advanced);
        CHECK(full.visits == capped.visits);
        // and the resume from there finds everything the capped walk left
        full.visits.clear();
        const auto rest = walk(full, got.position, {}, {});
        CHECK(rest.stop == Stop::complete);
    }

    // unset, or false throughout, changes nothing
    Rig plain;
    build(plain);
    const auto unset = walk(plain, {}, {}, {});
    Rig never;
    build(never);
    const auto no = walk(never, {}, {}, [] { return false; });
    CHECK(unset.stop == Stop::complete);
    CHECK(no.stop == Stop::complete);
    CHECK(plain.visits == never.visits);
    CHECK(plain.visits == Strs{"/r/a", "/r/a/x", "/r/a/y", "/r/b", "/r/c"});

    // true before the first entry ends the slice at the resume position itself: nothing was visited
    Rig early;
    build(early);
    const auto none = walk(early, {}, {}, [] { return true; });
    CHECK(none.stop == Stop::section_rows);
    CHECK(early.visits.empty());
    CHECK_FALSE(none.advanced);
}

TEST_CASE("walk_ordered: a stop hook that turns true while the resume path is re-read ends the slice there",
          "[walk_ordered][file_search][component_walk]") {
    const auto build = [](Rig& r) {
        r.dir("/r", {D("a"), F("z")});
        r.dir("/r/a", {D("b")});
        r.dir("/r/a/b", {D("c")});
        r.dir("/r/a/b/c", {F("f1"), F("f2")});
    };
    const auto walk = [](Rig& r, const fsr::Position& resume, const WalkLimits& lim, const std::function<bool()>& full) {
        auto ops = r.ops();
        return walk_ordered("/r", resume, lim, ops, r.fs.clock + 1h, r.visitor(), kMaxOrderedRetainedBytes, full);
    };
    Rig first;
    build(first);
    WalkLimits four;
    four.max_rows = 4; // a, b, c, f1
    const auto cut = walk(first, {}, four, {});
    REQUIRE(cut.position.dirs.size() == 3);

    Rig reference;
    build(reference);
    const auto uninterrupted = walk(reference, cut.position, {}, {});
    REQUIRE(uninterrupted.stop == Stop::complete);
    REQUIRE(reference.visits == Strs{"/r/a/b/c/f2", "/r/z"});

    Rig hooked;
    build(hooked);
    const auto held = walk(hooked, cut.position, {}, [&hooked] { return hooked.fs.listed.size() >= 2; });
    CHECK(held.stop == Stop::section_rows);
    CHECK(held.position == cut.position);
    CHECK_FALSE(held.advanced);
    CHECK_FALSE(held.restarted);
    CHECK(hooked.visits.empty());
    CHECK(hooked.fs.listed == Strs{"/r", "/r/a"}); // no listing once the hook turned true

    // and a resume from there finds exactly what an uninterrupted one finds
    const auto rest = walk(hooked, held.position, {}, {});
    CHECK(rest.stop == Stop::complete);
    CHECK(hooked.visits == reference.visits);
}

TEST_CASE("walk_ordered: a name with a slash or a NUL is a gap and is never joined into a listed path",
          "[walk_ordered][file_search][component_walk]") {
    Rig r;
    // directories, so a path joined from the name would be listed: it must not be
    r.dir("/r", {D("a"), D("b/x"), D(std::string("b\0x", 3)), D(std::string(fsr::kMaxNameBytes + 1, 'n'))});
    r.dir("/r/a", {F("f")});
    r.dir("/r/b/x", {F("must-not-be-listed")});
    r.dir("/r/b", {F("nor-this")});
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(r.fs.listed == Strs{"/r", "/r/a"});
    CHECK(res.gaps.size() == 3);
    for (const auto& g : res.gaps)
        CHECK(g.cause == Cause::name_too_long);
    CHECK(fsr::valid_position(res.position));
}

TEST_CASE("walk_ordered: a fault on a resume-path directory is one gap, no restart, and a replay is the same",
          "[walk_ordered][file_search][component_walk]") {
    enum class Fault { unreadable, truncated, over_cap, other_device };
    const auto fault = GENERATE(Fault::unreadable, Fault::truncated, Fault::over_cap, Fault::other_device);
    INFO("fault " << static_cast<int>(fault));

    Rig r;
    r.dir("/r", {D("a"), F("b"), F("c")});
    r.ids["/r"] = {1, 5};
    r.ids["/r/a"] = {1, 10};
    WalkLimits lim;
    switch (fault) {
    case Fault::unreadable:
        break; // /r/a has no listing
    case Fault::truncated:
    case Fault::over_cap: // the root holds 3 entries and fits the cap, /r/a holds 4 and does not
        r.dir("/r/a", {F("w"), F("x"), F("y"), F("z")});
        lim.max_dir_entries = 3;
        break;
    case Fault::other_device:
        r.dir("/r/a", {F("x"), F("y")});
        r.ids["/r/a"] = {2, 10};
        break;
    }
    // The previous slice stopped inside /r/a after "x"; this one resumes there.
    fsr::Cursor in;
    in.sequence = 4;
    in.prior_gaps = 2;
    in.position = fsr::Position{1, 5, {{"a", 1, 10}}, "x"};

    const auto run = [&] {
        auto ops = r.ops();
        if (fault == Fault::over_cap) // a leg that ignores the cap and returns the whole listing unmarked
            ops.list = [inner = ops.list](const std::string& d, std::size_t) { return inner(d, 1000); };
        r.visits.clear();
        return walk_ordered("/r", in.position, lim, ops, r.fs.clock + 1h, r.visitor());
    };
    const auto first = run();
    CHECK(first.stop == Stop::complete);
    CHECK_FALSE(first.restarted);
    REQUIRE(first.gaps.size() == 1);
    CHECK(first.gaps[0].path == "/r/a");
    const char* want = fault == Fault::unreadable ? "dir_unreadable"
                       : fault == Fault::other_device ? "other_device"
                                                      : "dir_truncated";
    CHECK(std::string(to_token(first.gaps[0].cause)) == want);
    CHECK(r.visits == Strs{"/r/b", "/r/c"}); // nothing of the faulted listing was visited

    // A replay of the same slice from the same cursor is the same answer: nothing is double counted.
    const auto next_of = [&](const OrderedResult& res) {
        return fsr::next_cursor(in, res.position, res.restarted, res.gaps.size() + res.gaps_dropped);
    };
    const auto second = run();
    CHECK(second.position == first.position);
    CHECK(second.gaps.size() == first.gaps.size());
    CHECK(next_of(second) == next_of(first));
    CHECK(next_of(first).prior_gaps == 3); // the inbound 2 plus this slice's one, however often it is replayed
    CHECK(next_of(first).generation == in.generation);
}

TEST_CASE("walk_ordered: a root that fails on a resumed slice completes with one gap",
          "[walk_ordered][file_search][component_walk]") {
    Rig r; // /r has no listing at all: it was replaced by something unreadable between slices
    fsr::Cursor in;
    in.sequence = 7;
    in.position = fsr::Position{1, 5, {{"a", 1, 10}}, "x"};
    const auto res = slice(r, in.position, {});
    CHECK(res.stop == Stop::complete);
    CHECK_FALSE(res.restarted);
    CHECK(res.advanced);
    REQUIRE(res.gaps.size() == 1);
    CHECK(res.gaps[0].path == "/r");
    CHECK(res.gaps[0].cause == Cause::dir_unreadable);
    CHECK(r.visits.empty());
}
