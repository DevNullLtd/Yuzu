/**
 * test_fs_walk_ordered.cpp -- tests for walk_ordered(), the sorted depth-first resumable walk
 * of the on-demand file search (agents/shared/fs_walk.hpp). The walk is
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
 *  - stop_requested: not asking the predicate at both row-cap points, or ending the slice at another stop or
 *    position than the row cap does, fails the stop_requested cases; a predicate that is unset changing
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

#include "file_search_cursor.hpp"
#include "fs_walk_fixture_tree.hpp"

#include <fs_walk.hpp>

#include <algorithm>
#include <chrono>
#include <compare>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::shared::fs_walk;
using namespace yuzu::shared::fs_walk::fixture;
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
    std::map<std::string, std::uint64_t> births; // directory path -> the creation time (microseconds) stamped on listings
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
            if (const auto it = births.find(d); it != births.end())
                r.birth = it->second;
            for (auto& e : r.entries)
                if (const auto it = ids.find(walk_detail::join(d, e.name)); it != ids.end())
                    e.file_id = it->second.id;
            return r;
        };
        // The paged listing is decorated the same way: the directory's own identity, the entries' ids, a cause.
        const auto inner_page = o.list_page;
        o.list_page = [this, inner_page](const std::string& d, const ListFloor& floor, std::size_t cap,
                                         const std::function<bool()>& stop) {
            ListResult r = inner_page(d, floor, cap, stop);
            if (r.error)
                if (const auto c = causes.find(d); c != causes.end())
                    r.cause = c->second;
            if (const auto it = ids.find(d); it != ids.end()) {
                r.dev = it->second.dev;
                r.file_id = it->second.id;
            }
            if (const auto it = births.find(d); it != births.end())
                r.birth = it->second;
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
DirEntry O(std::string n) { return {std::move(n), T::other}; }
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
Concat run_sliced(Rig& r, int kind, std::size_t k, const WalkLimits& base = WalkLimits{}) {
    Concat c;
    fsr::Position pos;
    r.fs.list_step = kind == 2 ? 1ms : 0ms;
    for (;;) {
        WalkLimits lim = base;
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
    Rig r;
    r.dir("/r", {D("a"), D("b")});
    r.dir("/r/b", {F("k")}); // /r/a has no listing: MemTree reports an error
    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_unreadable /r/a"});
    CHECK(r.visits == Strs{"/r/a", "/r/b", "/r/b/k"});
}

TEST_CASE("walk_ordered: a directory past max_depth is one depth gap",
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
    Rig r;
    r.dir("/r", {M("m"), F("f")});
    const auto res = slice(r, {}, {});

    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"network_mount /r/m"});
    CHECK(res.stats.mounts_skipped == 1);
    CHECK(r.visits == Strs{"/r/f"});
    CHECK(r.fs.listed == Strs{"/r"});
}

TEST_CASE("walk_ordered: a skipped link is returned with its text only when the consumer asks, bounded in count",
          "[fs_walk][walk_ordered]") {
    Rig r;
    r.dir("/r", {F("a"), D("d"), L("l1"), L("l2")});
    r.dir("/r/d", {L("l3")});
    auto ops = r.ops();
    Strs asked;
    ops.read_link = [&asked](const std::string& dir, const std::string& name) -> std::optional<std::string> {
        asked.push_back(walk_detail::join(dir, name));
        return name == "l2" ? std::nullopt : std::optional<std::string>("to-" + name); // l2's text cannot be read
    };

    // off by default: the links are counted and no text is read
    const auto off = walk_ordered("/r", {}, {}, ops, r.fs.clock + 1h, r.visitor());
    CHECK(off.stats.links_skipped == 3);
    CHECK(off.links.empty());
    CHECK(asked.empty());

    WalkLimits ask;
    ask.report_links = true;
    const auto on = walk_ordered("/r", {}, ask, ops, r.fs.clock + 1h, r.visitor());
    CHECK(on.stats.links_skipped == 3);
    REQUIRE(on.links.size() == 3);
    CHECK(asked == Strs{"/r/d/l3", "/r/l1", "/r/l2"}); // in walk order, one read each
    CHECK(on.links[0].path == "/r/d/l3");
    CHECK(on.links[0].text == std::optional<std::string>{"to-l3"});
    CHECK(on.links[1].text == std::optional<std::string>{"to-l1"});
    CHECK(on.links[2].path == "/r/l2");
    CHECK_FALSE(on.links[2].text.has_value()); // unread text is nullopt, the link is still returned
    CHECK(on.links_dropped == 0);

    // a leg with no link text still returns the link, with no text
    ops.read_link = {};
    const auto bare = walk_ordered("/r", {}, ask, ops, r.fs.clock + 1h, r.visitor());
    REQUIRE(bare.links.size() == 3);
    CHECK_FALSE(bare.links[0].text.has_value());
}

TEST_CASE("walk_ordered: skipped links past the bound are counted, not kept", "[fs_walk][walk_ordered]") {
    Rig r;
    std::vector<DirEntry> many;
    for (std::size_t i = 0; i < kMaxOrderedLinks + 44; ++i)
        many.push_back(L("l" + std::to_string(1000 + i)));
    r.dir("/r", many);
    auto ops = r.ops();
    ops.read_link = [](const std::string&, const std::string&) { return std::optional<std::string>{"t"}; };
    WalkLimits ask;
    ask.report_links = true;
    ask.max_entries = 1000;
    const auto res = walk_ordered("/r", {}, ask, ops, r.fs.clock + 1h, r.visitor());
    CHECK(res.stats.links_skipped == kMaxOrderedLinks + 44);
    CHECK(res.links.size() == kMaxOrderedLinks);
    CHECK(res.links_dropped == 44);
}

TEST_CASE("walk_ordered: a skipped special entry is returned by name only when the consumer asks, under the link bound",
          "[fs_walk][walk_ordered]") {
    Rig r;
    r.dir("/r", {F("a"), O("fifo"), L("l1"), D("d")});
    r.dir("/r/d", {O("sock")});
    auto ops = r.ops();
    Strs asked;
    ops.read_link = [&asked](const std::string& dir, const std::string& name) {
        asked.push_back(walk_detail::join(dir, name));
        return std::optional<std::string>("to-" + name);
    };

    // off by default, and asking for links alone never returns a special entry
    CHECK(walk_ordered("/r", {}, {}, ops, r.fs.clock + 1h, r.visitor()).links.empty());
    WalkLimits links_only;
    links_only.report_links = true;
    const auto linked = walk_ordered("/r", {}, links_only, ops, r.fs.clock + 1h, r.visitor());
    REQUIRE(linked.links.size() == 1);
    CHECK(linked.links[0].path == "/r/l1");
    CHECK_FALSE(linked.links[0].special);

    asked.clear();
    WalkLimits ask;
    ask.report_specials = true;
    const auto on = walk_ordered("/r", {}, ask, ops, r.fs.clock + 1h, r.visitor());
    CHECK(on.stats.links_skipped == 1); // the stat counts links only
    REQUIRE(on.links.size() == 2);      // the special entries, in walk order, with no text asked of the leg
    CHECK(on.links[0].path == "/r/d/sock");
    CHECK(on.links[0].special);
    CHECK_FALSE(on.links[0].text.has_value());
    CHECK(on.links[1].path == "/r/fifo");
    CHECK(on.links[1].special);
    CHECK(asked.empty());

    // both asked: one list, one bound
    ask.report_links = true;
    const auto both = walk_ordered("/r", {}, ask, ops, r.fs.clock + 1h, r.visitor());
    CHECK(both.links.size() == 3);
    CHECK(both.links_dropped == 0);
}

TEST_CASE("walk_ordered: a directory on another device is one gap and none of its entries is visited",
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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

TEST_CASE("walk_ordered: the creation time of the root and of an entered directory is part of its identity",
          "[fs_walk][walk_ordered][file_search][birth]") {
    constexpr std::uint64_t kOld = 1'700'000'000'000'000;
    constexpr std::uint64_t kNew = kOld + 1; // one microsecond later: the same second
    Rig r;
    r.dir("/r", {D("a")});
    r.dir("/r/a", {F("x"), F("y"), F("z")});
    r.ids["/r"] = {1, 5};
    r.ids["/r/a"] = {1, 9};
    WalkLimits one; // the resumed slices stop inside /r/a, so the issued position still carries its frame
    one.max_entries = 1;

    SECTION("a root made again under the same device and file id restarts the whole root") {
        r.births["/r"] = kNew;
        fsr::Position resume{1, 5, {{"a", 1, 9, 0}}, "x"};
        resume.root_birth = kOld;
        const auto res = slice(r, resume, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a"}); // the root's first entry: the resume point is dropped
        CHECK(res.position.root_birth == kNew);
    }
    SECTION("a directory made again under the same device and file id restarts from its first entry") {
        r.births["/r/a"] = kNew;
        const auto res = slice(r, fsr::Position{1, 5, {{"a", 1, 9, kOld}}, "x"}, one);
        CHECK(res.restarted);
        CHECK(r.visits == Strs{"/r/a/x"}); // "x" is not skipped
        REQUIRE(res.position.dirs.size() == 1);
        CHECK(res.position.dirs[0].birth == kNew);
    }
    SECTION("the same creation time resumes in place") {
        r.births["/r/a"] = kOld;
        const auto res = slice(r, fsr::Position{1, 5, {{"a", 1, 9, kOld}}, "x"}, one);
        CHECK_FALSE(res.restarted);
        CHECK(r.visits == Strs{"/r/a/y"});
    }
    SECTION("a creation time the listing cannot read leaves the record in place: the ids decide") {
        const auto res = slice(r, fsr::Position{1, 5, {{"a", 1, 9, kOld}}, "x"}, one);
        CHECK_FALSE(res.restarted);
        CHECK(r.visits == Strs{"/r/a/y"});
        REQUIRE(res.position.dirs.size() == 1);
        CHECK(res.position.dirs[0].birth == kOld); // kept, not blanked by the empty reading
    }
    SECTION("a creation time the record never had is learned from the listing") {
        r.births["/r/a"] = kNew;
        const auto res = slice(r, fsr::Position{1, 5, {{"a", 1, 9, 0}}, "x"}, one);
        CHECK_FALSE(res.restarted);
        CHECK(r.visits == Strs{"/r/a/y"});
        REQUIRE(res.position.dirs.size() == 1);
        CHECK(res.position.dirs[0].birth == kNew);
    }
    SECTION("a replaced directory under a recycled id is still caught by the ids when no time is known") {
        r.ids["/r/a"] = {1, 10};
        const auto res = slice(r, fsr::Position{1, 5, {{"a", 1, 9, 0}}, "x"}, one);
        CHECK(res.restarted);
    }
}

TEST_CASE("walk_ordered: a directory replaced by one whose identity cannot be read is walked from its "
          "start, and the cursor chain stays valid",
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
    Rig r;
    r.dir("/r", {G("a", T::file, Cause::reparse_unknown), G("a", T::dir, Cause::dataless), F("b")});
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits == Strs{"/r/b"});
    CHECK(res.gaps.size() == 2);
}

TEST_CASE("walk_ordered: a resume-path directory that now carries a gap is not entered, and no restart is reported",
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
    Rig r;
    r.dir("/r", {F("a"), F("b")});
    const auto res = slice(r, fsr::Position{0, 0, {{"a", 0, 0}}, "q"}, {});

    CHECK(r.visits == Strs{"/r/a", "/r/b"});
    CHECK(res.stop == Stop::complete);
    CHECK(r.fs.listed == Strs{"/r"});
}

TEST_CASE("walk_ordered: a changed root identity restarts the whole root",
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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

TEST_CASE("walk_ordered: past kMaxOrderedGaps the first gap of each cause is still kept",
          "[fs_walk][walk_ordered][file_search]") {
    Rig r;
    std::vector<DirEntry> es;
    for (std::size_t i = 0; i < kMaxOrderedGaps + 5; ++i)
        es.push_back(M("m" + std::to_string(i)));
    es.push_back(D("zz"));
    r.dir("/r", std::move(es));

    const auto res = slice(r, {}, {});

    REQUIRE(res.gaps.size() == kMaxOrderedGaps + 1);
    CHECK(res.gaps.back().path == "/r/zz");
    CHECK(res.gaps.back().cause == Cause::dir_unreadable);
    CHECK(res.gaps_dropped == 5);
}

// ---- listing cause, the second row cap, and faults on the resume path ----

TEST_CASE("walk_ordered: a refused listing reports its cause, any other failure stays dir_unreadable",
          "[fs_walk][walk_ordered][file_search]") {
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

TEST_CASE("walk_ordered: a listing refused for its device is one other_device gap and nothing under it is visited",
          "[fs_walk][walk_ordered][file_search]") {
    Rig r;
    r.dir("/r", {D("a"), F("f")}); // /r/a has no listing: it fails, and the Rig stamps the cause on that failure
    r.causes["/r/a"] = ListError::other_device;
    const auto res = slice(r, {}, {});
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"other_device /r/a"});
    CHECK(r.visits == Strs{"/r/a", "/r/f"}); // the entries of /r only: nothing under /r/a
}

TEST_CASE("KeptPassSlot: only the same path, opened directory and floor continue a cut pass",
          "[fs_walk][kept][file_search]") {
    ListResult opened; // the directory a later call just opened
    opened.dev = 1;
    opened.file_id = 2;
    opened.birth = 3;
    const ListFloor floor{"m", false};
    const auto token = std::make_shared<int>(7); // the pass's state: use_count() tells whether the pass still lives
    KeptPassSlot<std::shared_ptr<int>> slot;
    const auto cut = [&](const std::string& dir, ListResult at, ListFloor f) {
        slot.keep(KeptPass<std::shared_ptr<int>>{dir, at.dev, at.file_id, at.birth, std::move(f), PageSet(floor), token});
    };

    cut("/d", opened, floor);
    REQUIRE(slot.holds());
    {
        const auto same = slot.take("/d", opened, floor);
        REQUIRE(same);
        CHECK(same->state == token);
        CHECK_FALSE(slot.holds()); // a pass is taken out by the call that continues it
    }

    // Each call below differs from the cut pass in one part of its key: the pass is gone and its state destroyed.
    ListResult other_dev = opened, other_id = opened, other_birth = opened;
    other_dev.dev = 9;
    other_id.file_id = 9;
    other_birth.birth = 9;
    const std::pair<std::string, ListResult> calls[] = {
        {"/e", opened}, {"/d", other_dev}, {"/d", other_id}, {"/d", other_birth}};
    for (const auto& [dir, at] : calls) {
        cut("/d", opened, floor);
        CHECK_FALSE(slot.take(dir, at, floor));
        CHECK(token.use_count() == 1);
    }
    for (const ListFloor& f : {ListFloor{"n", false}, ListFloor{"m", true}, ListFloor{}}) {
        cut("/d", opened, floor);
        CHECK_FALSE(slot.take("/d", opened, f));
        CHECK(token.use_count() == 1);
        CHECK_FALSE(slot.holds());
    }
    cut("/d", opened, floor);
    slot.drop();
    CHECK_FALSE(slot.holds());
    CHECK(token.use_count() == 1);
}

TEST_CASE("KeptPassSlot: a call for a directory above the cut pass leaves it, any other directory destroys it",
          "[fs_walk][kept][file_search]") {
    ListResult opened;
    opened.dev = 1;
    opened.file_id = 2;
    const ListFloor floor{"m", false};
    const auto token = std::make_shared<int>(7);
    KeptPassSlot<std::shared_ptr<int>> slot;
    const auto cut = [&](const std::string& dir) {
        slot.keep(KeptPass<std::shared_ptr<int>>{dir, opened.dev, opened.file_id, opened.birth, floor, PageSet(floor), token});
    };

    // Every directory above /r/a/b, on a component boundary, answers no pass and leaves the cut one in the slot.
    for (const char* above : {"/", "/r", "/r/", "/r/a", "/r/a/"}) {
        cut("/r/a/b");
        CHECK_FALSE(slot.take(above, opened, floor));
        CHECK(slot.holds());
        CHECK(token.use_count() == 2);
    }
    // The pass is still the one cut: the call that names it continues it.
    {
        const auto same = slot.take("/r/a/b", opened, floor);
        REQUIRE(same);
        CHECK(same->state == token);
    }
    // A sibling, a directory below, a path that only shares a name prefix, the pass's own path with another floor, and
    // a relative or empty path are not above it: each destroys the pass.
    for (const char* other : {"/r/a/c", "/r/a/b/c", "/r/a/bb", "/rr", "/x", "r", ""}) {
        cut("/r/a/b");
        CHECK_FALSE(slot.take(other, opened, floor));
        CHECK_FALSE(slot.holds());
        CHECK(token.use_count() == 1);
    }
    // A pass the call above cuts replaces the one below it: only one pass is ever kept.
    cut("/r/a/b");
    CHECK_FALSE(slot.take("/r", opened, floor));
    cut("/r");
    CHECK(token.use_count() == 2);
    CHECK(slot.take("/r", opened, floor));
}

TEST_CASE("walk_detail::is_proper_ancestor: a directory above another on a component boundary, never itself",
          "[fs_walk][kept]") {
    using walk_detail::is_proper_ancestor;
    CHECK(is_proper_ancestor("/", "/a"));
    CHECK(is_proper_ancestor("/a", "/a/b"));
    CHECK(is_proper_ancestor("/a/", "/a/b"));
    CHECK(is_proper_ancestor("C:/", "C:/a"));
    CHECK(is_proper_ancestor("C:/a", "C:/a/b/c"));
    CHECK_FALSE(is_proper_ancestor("/a", "/a"));
    CHECK_FALSE(is_proper_ancestor("/a/", "/a/"));
    CHECK_FALSE(is_proper_ancestor("/a", "/ab"));
    CHECK_FALSE(is_proper_ancestor("/a/b", "/a"));
    CHECK_FALSE(is_proper_ancestor("", "/a"));
    CHECK_FALSE(is_proper_ancestor("/a", ""));
}

namespace {

/// A leg whose one directory (`dir`) is a pass of many names that costs `per_name` of fake time each, and asks the stop
/// hook after every name (a real leg asks every 1,024). With `keep`, a cut pass waits in the leg for the next call, as
/// the shared legs keep it; without it the pass is thrown away and the next call starts at the first name. Every
/// other directory is listed from the tree at no cost, and, as in the shared legs, every call of the leg goes through
/// the slot's take(), the directories above `dir` that a resumed walk lists on its way down included.
struct SlowPassLeg {
    MemTree& tree;
    std::string dir;
    std::vector<DirEntry> names;
    std::chrono::milliseconds per_name;
    KeptPassSlot<std::size_t> kept; // the state is the number of names read: the stream position

    [[nodiscard]] FsOps ops(bool keep) {
        FsOps o = tree.ops();
        const auto inner = o.list_page;
        o.list_page = [this, keep, inner](const std::string& d, const ListFloor& floor, std::size_t cap,
                                          const std::function<bool()>& stop) {
            ListResult opened;
            opened.dev = 1;
            opened.file_id = 2;
            auto pass = kept.take(d, opened, floor);
            if (d != dir)
                return inner(d, floor, cap, stop);
            if (!pass)
                pass.emplace(KeptPass<std::size_t>{d, 1, 2, 0, floor, PageSet(floor), 0});
            for (; pass->state < names.size(); ++pass->state) {
                tree.clock += per_name;
                pass->set.add(names[pass->state]);
                if (stop && stop()) {
                    ++pass->state;
                    if (keep)
                        kept.keep(std::move(*pass));
                    return interrupted_page();
                }
            }
            pass->set.seal();
            ListResult page = pass->set.page(floor, cap);
            page.dev = 1;
            page.file_id = 2;
            return page;
        };
        return o;
    }
};

} // namespace

TEST_CASE("walk_ordered: a directory whose one pass outlasts a slice is finished over several slices by a held leg, "
          "and a leg rebuilt per slice makes no progress",
          "[fs_walk][walk_ordered][kept][file_search]") {
    Rig r;
    r.dir("/r", {});
    const auto build = [](std::size_t n) {
        std::vector<DirEntry> names;
        for (std::size_t i = 0; i < n; ++i) {
            char name[8];
            std::snprintf(name, sizeof name, "f%03zu", i);
            names.push_back(F(name));
        }
        return names;
    };
    constexpr auto kSlice = 100ms; // ten names of 10 ms each
    WalkLimits lim;
    lim.paged_dirs = true;

    // One slice of the walk: its deadline is `kSlice` of fake time from now; the leg's stop hook is the walker's.
    const auto run_slices = [&](bool keep, std::size_t names_in_dir) {
        SlowPassLeg leg{r.fs, "/r", build(names_in_dir), 10ms, {}};
        std::vector<OrderedResult> slices;
        fsr::Position pos;
        const std::size_t visits_before = r.visits.size();
        for (std::size_t i = 0; i < 6; ++i) {
            SlowPassLeg rebuilt{r.fs, "/r", build(names_in_dir), 10ms, {}}; // a leg built for this slice alone
            FsOps ops = (keep ? leg : rebuilt).ops(keep);
            slices.push_back(walk_ordered("/r", pos, lim, ops, r.fs.clock + kSlice, r.visitor()));
            pos = slices.back().position;
            if (slices.back().stop == Stop::complete)
                break;
        }
        return std::pair{slices, r.visits.size() - visits_before};
    };

    // Held: 25 names are cut after 10 and 20 and finished in the third slice, every name visited once.
    const auto [held, held_visits] = run_slices(true, 25);
    REQUIRE(held.size() == 3);
    CHECK(held[0].stop == Stop::budget_time);
    CHECK(held[1].stop == Stop::budget_time);
    CHECK_FALSE(held[0].advanced);
    CHECK(held[2].stop == Stop::complete);
    CHECK(held[2].gaps.empty());
    CHECK(held_visits == 25);

    // Rebuilt every slice: each slice reads its ten names and starts over, so no slice advances and none completes.
    r.visits.clear();
    const auto [rebuilt, rebuilt_visits] = run_slices(false, 25);
    REQUIRE(rebuilt.size() == 6);
    for (const auto& slice : rebuilt) {
        CHECK(slice.stop == Stop::budget_time);
        CHECK_FALSE(slice.advanced);
    }
    CHECK(rebuilt_visits == 0);
}

TEST_CASE("walk_ordered: a pass cut in a directory below the walk root is continued by the slice that resumes there, "
          "though the resumed walk lists every directory above it first",
          "[fs_walk][walk_ordered][kept][file_search]") {
    const int depth = GENERATE(1, 2); // the slow directory is /r/a, or /r/a/b
    Rig r;
    r.dir("/r", {D("a")});
    std::string slow = "/r/a";
    if (depth == 2) {
        r.dir("/r/a", {D("b")});
        slow = "/r/a/b";
    }
    std::vector<DirEntry> names;
    for (std::size_t i = 0; i < 25; ++i) {
        char name[8];
        std::snprintf(name, sizeof name, "f%03zu", i);
        names.push_back(F(name));
    }
    constexpr auto kSlice = 100ms; // ten names of 10 ms each
    WalkLimits lim;
    lim.paged_dirs = true;

    SlowPassLeg leg{r.fs, slow, names, 10ms, {}};
    FsOps ops = leg.ops(true);
    const auto start = r.fs.clock;
    std::vector<OrderedResult> slices;
    fsr::Position pos;
    for (std::size_t i = 0; i < 6; ++i) {
        slices.push_back(walk_ordered("/r", pos, lim, ops, r.fs.clock + kSlice, r.visitor()));
        pos = slices.back().position;
        if (slices.back().stop == Stop::complete)
            break;
    }
    // 25 names are cut after 10 and 20 and finished in the third slice: the resumed slice lists /r (and /r/a) and the
    // pass it continues is still there; a pass destroyed by those listings would start over every slice and never end.
    REQUIRE(slices.size() == 3);
    CHECK(slices[0].stop == Stop::budget_time);
    CHECK(slices[1].stop == Stop::budget_time);
    CHECK(slices[2].stop == Stop::complete);
    CHECK(slices[2].gaps.empty());
    CHECK(r.visits.size() == static_cast<std::size_t>(depth) + names.size()); // each directory and name, once
    CHECK(r.fs.clock - start == names.size() * 10ms); // each name read once
}

TEST_CASE("gap_cause_of: every ListError enumerator maps to a gap cause", "[fs_walk][walk_ordered][file_search]") {
    using Cause = OrderedGap::Cause;
    const std::pair<ListError, Cause> want[] = {
        {ListError::none, Cause::dir_unreadable},
        {ListError::unreadable, Cause::dir_unreadable},
        {ListError::permission_denied, Cause::permission_denied},
        {ListError::dataless, Cause::dataless},
        {ListError::interrupted, Cause::dir_unreadable},
        {ListError::other_device, Cause::other_device},
    };
    for (const auto& [e, c] : want)
        CHECK(walk_ordered_detail::gap_cause_of(e) == c);
}

TEST_CASE("walk_ordered: stop_requested ends the slice with the same stop at the same position the row cap gives",
          "[fs_walk][walk_ordered][file_search]") {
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
        INFO("stop_requested true after visit " << after);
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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
          "[fs_walk][walk_ordered][file_search]") {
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

// ---- the opt-in paged directory mode (WalkLimits::paged_dirs, FsOps::list_page) ----

namespace {

/// `n` file entries named f000000, f000001, ...: byte order is numeric order, and the names are all the same length.
std::vector<DirEntry> numbered_files(std::size_t n, std::size_t first = 0) {
    std::vector<DirEntry> es;
    es.reserve(n);
    for (std::size_t i = first; i < first + n; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "f%06zu", i);
        es.push_back(F(name));
    }
    return es;
}

Strs paths_of(const std::string& dir, const std::vector<DirEntry>& es) {
    Strs out;
    for (const auto& e : es)
        out.push_back(walk_detail::join(dir, e.name));
    return out;
}

WalkLimits paged(std::size_t cap) {
    WalkLimits lim;
    lim.paged_dirs = true;
    lim.max_dir_entries = cap;
    return lim;
}

/// A directory of `n` files under /r with the identity a paging leg must report.
void paged_root(Rig& r, std::size_t n) {
    r.dir("/r", numbered_files(n));
    r.ids["/r"] = {1, 5};
}

bool has_duplicates(const Strs& v) {
    return std::set<std::string>(v.begin(), v.end()).size() != v.size();
}

} // namespace

TEST_CASE("walk_ordered paged: with the flag off a directory over the cap is one dir_truncated gap and list_page "
          "is never called",
          "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 25);
    WalkLimits lim;
    lim.max_dir_entries = 10; // paged_dirs stays false
    const auto res = slice(r, {}, lim);
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_truncated /r"});
    CHECK(r.visits.empty());
    CHECK(r.fs.page_calls.empty());
}

TEST_CASE("walk_ordered paged: with the flag on and a leg without list_page the same gap", "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 25);
    auto ops = r.ops();
    ops.list_page = nullptr;
    const auto res = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor());
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_truncated /r"});
    CHECK(r.visits.empty());
    CHECK(r.fs.page_calls.empty());
}

TEST_CASE("walk_ordered paged: a 50,001-entry directory is visited completely in one slice, in name order, "
          "in two pages",
          "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 50001); // filled directly: add_file is quadratic
    WalkLimits lim;
    lim.paged_dirs = true; // the default cap of 50,000
    lim.max_rows = 100000; // the default of 20,000 rows would end the slice
    const auto res = slice(r, {}, lim);
    CHECK(res.stop == Stop::complete);
    CHECK_FALSE(res.restarted);
    CHECK(res.gaps.empty());
    CHECK(res.stats.entries == 50001);
    CHECK(r.visits == paths_of("/r", r.fs.dirs["/r"]));
    REQUIRE(r.fs.page_calls.size() == 2);
    CHECK(r.fs.page_calls[0].floor.name.empty());
    CHECK(r.fs.page_calls[1].floor.name == "f049999"); // above the last name of the first page
    CHECK_FALSE(r.fs.page_calls[1].floor.inclusive);
}

TEST_CASE("walk_ordered paged: across slices every name is visited once, every slice advances and every position "
          "round-trips the cursor codec",
          "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 50001);
    WalkLimits base;
    base.paged_dirs = true;
    base.max_rows = 100000; // the entry budget, not the default 20,000 rows, ends each slice
    base.max_entries = 20000;
    fsr::Cursor in;
    in.query_hash.fill(7);
    Strs all;
    std::size_t slices = 0;
    for (;; ++slices) {
        REQUIRE(slices < 10);
        r.visits.clear();
        const auto res = slice(r, in.position, base);
        all.insert(all.end(), r.visits.begin(), r.visits.end());
        if (res.stop == Stop::complete)
            break;
        CHECK(res.stop == Stop::budget_entries);
        CHECK(res.advanced);
        CHECK_FALSE(res.restarted);
        in = fsr::next_cursor(in, res.position, res.restarted, res.gaps.size() + res.gaps_dropped);
        const std::string token = fsr::encode_cursor(in);
        REQUIRE_FALSE(token.empty());
        const auto back = fsr::decode_cursor(token, in.query_hash);
        REQUIRE(back.has_value());
        CHECK(*back == in);
    }
    CHECK(slices == 2); // 20,000 + 20,000 + the rest
    CHECK_FALSE(has_duplicates(all));
    CHECK(all == paths_of("/r", r.fs.dirs["/r"]));
}

TEST_CASE("walk_ordered paged: any slice budget gives the visit sequence of one unbudgeted walk (cap 7, nested)",
          "[fs_walk][paged]") {
    Rig r;
    Lcg g{20261203};
    // Three levels, every directory over the cap of 7, names inserted in a scrambled order.
    const std::function<void(const std::string&, std::size_t)> fill = [&](const std::string& path, std::size_t depth) {
        std::vector<DirEntry> es;
        std::vector<std::string> subdirs;
        const std::size_t n = depth == 0 ? 100 : 9 + g.below(20);
        for (std::size_t i = 0; i < n; ++i) {
            char name[16];
            std::snprintf(name, sizeof name, "n%03zu", (i * 37 + 11) % 997);
            if (depth < 2 && g.below(5) == 0) {
                es.push_back(D(name));
                subdirs.push_back(name);
            } else {
                es.push_back(F(name));
            }
        }
        r.dir(path, std::move(es));
        r.ids[path] = {1, std::hash<std::string>{}(path) | 1};
        for (const auto& sub : subdirs)
            fill(walk_detail::join(path, sub), depth + 1);
    };
    fill("/r", 0);
    // The scrambled insertion repeats a name now and then: the walker keeps the first of a repeated name, and
    // so does a page, because the run is left whole.
    const auto whole = slice(r, {}, paged(7));
    REQUIRE(whole.stop == Stop::complete);
    const Strs expected = r.visits;
    REQUIRE(expected.size() > 100);

    for (const int kind : {0, 1, 2}) {
        for (const std::size_t k : {std::size_t{2}, std::size_t{3}, std::size_t{7}, std::size_t{8}, std::size_t{13}, std::size_t{50}}) {
            INFO("kind " << kind << " k " << k);
            const Concat c = run_sliced(r, kind, k, paged(7));
            REQUIRE(c.ok);
            CHECK(c.visits == expected);
        }
    }
}

TEST_CASE("walk_ordered paged: resuming inside a child of a paged directory starts the first page at the frame name",
          "[fs_walk][paged]") {
    Rig r;
    std::vector<DirEntry> root = numbered_files(20, 100);
    root.push_back(D("m"));
    r.dir("/r", root);
    r.dir("/r/m", numbered_files(20));
    r.ids["/r"] = {1, 5};
    r.ids["/r/m"] = {1, 10};
    // The previous slice stopped inside /r/m after f000009.
    const fsr::Position in{1, 5, {{"m", 1, 10}}, "f000009"};
    const auto res = slice(r, in, paged(7));
    CHECK(res.stop == Stop::complete);
    CHECK_FALSE(res.restarted);
    REQUIRE_FALSE(r.fs.page_calls.empty());
    CHECK(r.fs.page_calls[0].dir == "/r");
    CHECK(r.fs.page_calls[0].floor.name == "m"); // the frame name, inclusive: the entry is entered, not skipped
    CHECK(r.fs.page_calls[0].floor.inclusive);
    REQUIRE(r.fs.page_calls.size() >= 2);
    CHECK(r.fs.page_calls[1].dir == "/r/m");
    CHECK(r.fs.page_calls[1].floor.name == "f000009"); // above the last completed name of the innermost level
    CHECK_FALSE(r.fs.page_calls[1].floor.inclusive);
    // /r/m itself is not visited a second time, and the entries of /r/m after the cursor are. The names of /r that
    // sort below the frame name ("f..." < "m") were done by an earlier slice and are not listed again.
    const auto has = [&](const std::string& p) { return std::ranges::find(r.visits, p) != r.visits.end(); };
    CHECK_FALSE(has("/r/m"));
    CHECK_FALSE(has("/r/m/f000009"));
    CHECK(has("/r/m/f000010"));
    CHECK(has("/r/m/f000019"));
    CHECK_FALSE(has("/r/f000100"));
    for (const auto& call : r.fs.page_calls)
        CHECK_FALSE((call.dir == "/r" && call.floor.name.empty())); // /r was never listed from its start
}

TEST_CASE("walk_ordered paged: a slice that ends between two pages resumes above the last completed name",
          "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 20);
    r.fs.list_step = 0ms;
    // The deadline passes while the 7th (last) entry of the first page is visited: the slice ends at the page
    // boundary, with the position at that entry, and the second page is never fetched.
    r.hook = [&](const std::string& path) {
        if (path == "/r/f000006")
            r.fs.clock += 2h;
    };
    const auto first = slice(r, {}, paged(7), 1h);
    CHECK(first.stop == Stop::budget_time);
    CHECK(first.advanced);
    CHECK(first.position == (fsr::Position{1, 5, {}, "f000006"}));
    CHECK(r.visits.size() == 7);
    CHECK(r.fs.page_calls.size() == 1);

    r.hook = nullptr;
    r.fs.page_calls.clear();
    r.fs.clock = Rig{}.fs.clock;
    const Strs head = r.visits;
    r.visits.clear();
    const auto second = slice(r, first.position, paged(7));
    CHECK(second.stop == Stop::complete);
    REQUIRE_FALSE(r.fs.page_calls.empty());
    CHECK(r.fs.page_calls[0].floor.name == "f000006");
    CHECK_FALSE(r.fs.page_calls[0].floor.inclusive);
    Strs all = head;
    all.insert(all.end(), r.visits.begin(), r.visits.end());
    CHECK(all == paths_of("/r", r.fs.dirs["/r"]));
}

TEST_CASE("walk_ordered paged: an identity that changes between two pages restarts the directory (duplicates, no omission)",
          "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 20);
    r.hook = [&](const std::string& path) {
        if (path == "/r/f000006")
            r.ids["/r"] = {1, 99}; // replaced after its first page was listed
    };
    const auto res = slice(r, {}, paged(7));
    CHECK(res.stop == Stop::complete);
    CHECK(res.restarted);
    const auto all = paths_of("/r", r.fs.dirs["/r"]);
    // The first seven are visited again from the start of the replaced directory; every name is visited.
    CHECK(std::set<std::string>(r.visits.begin(), r.visits.end()) == std::set<std::string>(all.begin(), all.end()));
    CHECK(r.visits.size() == all.size() + 7);
    REQUIRE(r.fs.page_calls.size() >= 3);
    CHECK(r.fs.page_calls[1].floor.name == "f000006"); // the page that showed the new identity
    CHECK(r.fs.page_calls[2].floor.name.empty());      // and the directory started again from its first entry
}

TEST_CASE("walk_ordered paged: the same device and file id with another creation time is a restart, never an omission",
          "[fs_walk][paged][birth]") {
    Rig r;
    paged_root(r, 20);
    r.births["/r"] = 1'700'000'000'000'000;
    r.hook = [&](const std::string& path) {
        if (path == "/r/f000006")
            r.births["/r"] = 1'700'000'000'000'001; // made again under the recycled inode, one microsecond later
    };
    const auto res = slice(r, {}, paged(7));
    CHECK(res.stop == Stop::complete);
    CHECK(res.restarted);
    const auto all = paths_of("/r", r.fs.dirs["/r"]);
    CHECK(std::set<std::string>(r.visits.begin(), r.visits.end()) == std::set<std::string>(all.begin(), all.end()));
    CHECK(r.visits.size() == all.size() + 7);
    REQUIRE(r.fs.page_calls.size() >= 3);
    CHECK(r.fs.page_calls[2].floor.name.empty()); // started again from the first entry
}

TEST_CASE("walk_ordered paged: a creation time known on one page only never restarts the directory",
          "[fs_walk][paged][birth]") {
    for (const bool known_first : {true, false}) {
        CAPTURE(known_first);
        Rig r;
        paged_root(r, 20);
        if (known_first)
            r.births["/r"] = 1'700'000'000'000'000;
        r.hook = [&](const std::string& path) {
            if (path == "/r/f000006") { // the reading changes between pages: known to unknown, or unknown to known
                if (known_first)
                    r.births.erase("/r");
                else
                    r.births["/r"] = 1'700'000'000'000'000;
            }
        };
        const auto res = slice(r, {}, paged(7));
        CHECK(res.stop == Stop::complete);
        CHECK_FALSE(res.restarted);
        CHECK(r.visits == paths_of("/r", r.fs.dirs["/r"])); // each name once
    }
}

TEST_CASE("identity_changed: the creation time is compared only when both readings know it",
          "[fs_walk][paged][birth]") {
    using fsr::identity_changed;
    constexpr std::uint64_t t = 1'700'000'000'000'000;
    CHECK_FALSE(identity_changed(1, 5, 1, 5, t, t));
    CHECK(identity_changed(1, 5, 1, 5, t, t + 1));  // a difference below one second is a difference
    CHECK_FALSE(identity_changed(1, 5, 1, 5, 0, t)); // unknown to known: refinement
    CHECK_FALSE(identity_changed(1, 5, 1, 5, t, 0)); // known to unknown: the reading, not the directory, changed
    CHECK_FALSE(identity_changed(1, 5, 1, 5, 0, 0)); // unknown on both readings: the two halves decide
    CHECK(identity_changed(1, 5, 1, 6, t, t));       // the halves still decide on their own
    CHECK(identity_changed(1, 5, 2, 5, 0, 0));
    CHECK(identity_changed(1, 5, 1, 0, t, t));       // a file id that went back to unknown is still a change
}

TEST_CASE("walk_ordered paged: an identity that changed against the resume frame discards the floored page and lists "
          "the directory from its start",
          "[fs_walk][paged]") {
    Rig r;
    r.dir("/r", {D("a"), F("b")});
    r.dir("/r/a", numbered_files(10));
    r.ids["/r"] = {1, 5};
    r.ids["/r/a"] = {1, 99}; // the cursor recorded id 10: this directory was replaced
    const fsr::Position in{1, 5, {{"a", 1, 10}}, "f000003"};
    const auto res = slice(r, in, paged(4));
    CHECK(res.stop == Stop::complete);
    CHECK(res.restarted);
    // Every name of the new directory is visited, including the ones the stale cursor said were done.
    const auto all = paths_of("/r/a", r.fs.dirs["/r/a"]);
    CHECK(std::ranges::includes(std::set<std::string>(r.visits.begin(), r.visits.end()),
                                std::set<std::string>(all.begin(), all.end())));
    std::vector<ListFloor> floors;
    for (const auto& call : r.fs.page_calls)
        if (call.dir == "/r/a")
            floors.push_back(call.floor);
    REQUIRE(floors.size() >= 2);
    CHECK(floors[0].name == "f000003"); // cut from the stale position, then discarded
    CHECK(floors[1].name.empty());      // listed from its start
}

TEST_CASE("walk_ordered paged: a paging leg that reports no directory file id is never paged (P2)", "[fs_walk][paged]") {
    Rig r;
    r.dir("/r", {D("big"), D("small")});
    r.dir("/r/big", numbered_files(25));
    r.dir("/r/small", numbered_files(3));
    r.ids["/r"] = {1, 5};
    r.ids["/r/big"] = {1, 0}; // a leg that keeps no file id
    r.ids["/r/small"] = {1, 0};
    const auto res = slice(r, {}, paged(7));
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_truncated /r/big"});
    std::size_t big_calls = 0;
    for (const auto& call : r.fs.page_calls)
        big_calls += call.dir == "/r/big" ? 1 : 0;
    CHECK(big_calls == 1); // one page asked for, none further
    // None of /r/big is visited; the directory under the cap is walked completely whatever its identity.
    CHECK(r.visits == Strs{"/r/big", "/r/small", "/r/small/f000000", "/r/small/f000001", "/r/small/f000002"});
}

TEST_CASE("walk_ordered paged: a fault on a later page is one gap with the leg's cause and the directory counts as "
          "completed",
          "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 20);
    r.causes["/r"] = ListError::permission_denied;
    r.hook = [&](const std::string& path) {
        if (path == "/r/f000006")
            r.fs.dirs.erase("/r"); // the second page fails
    };
    const auto res = slice(r, {}, paged(7));
    CHECK(res.stop == Stop::complete);
    CHECK_FALSE(res.restarted);
    CHECK(tokens(res) == Strs{"permission_denied /r"});
    CHECK(r.visits.size() == 7);
}

TEST_CASE("walk_ordered paged: a page that does not fit the retained bytes is a memory_cap gap, and one that fits "
          "is returned before the next",
          "[fs_walk][paged]") {
    Rig r;
    paged_root(r, 20);
    const std::size_t page = charge_of(numbered_files(7));
    {
        const auto res = slice(r, {}, paged(7), 1h, page - 1);
        CHECK(tokens(res) == Strs{"memory_cap /r"});
        CHECK(r.visits.empty());
    }
    r.visits.clear();
    const auto res = slice(r, {}, paged(7), 1h, page + 1); // one page at a time fits; twenty entries would not
    CHECK(res.stop == Stop::complete);
    CHECK(res.gaps.empty());
    CHECK(r.visits == paths_of("/r", r.fs.dirs["/r"]));
}

TEST_CASE("walk_ordered paged: a run of equal names longer than the cap is a dir_truncated gap, never a silent cut",
          "[fs_walk][paged]") {
    Rig r;
    r.dir("/r", {F("a"), F("dup"), F("dup"), F("dup"), F("dup"), F("z")});
    r.ids["/r"] = {1, 5};
    const auto res = slice(r, {}, paged(3));
    // The first page is [a] (the run of four is left whole); the second would be the run, which is longer than
    // a page: a gap, and nothing past it is silently dropped without being said.
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_truncated /r"});
    CHECK(r.visits == Strs{"/r/a"});
}

TEST_CASE("walk_ordered paged: retained_bytes_peak never exceeds one page per entered level", "[fs_walk][paged]") {
    Rig r;
    r.dir("/r", numbered_files(20));
    r.fs.dirs["/r"].push_back(D("sub"));
    r.dir("/r/sub", numbered_files(20));
    r.fs.dirs["/r/sub"].push_back(D("sub"));
    r.dir("/r/sub/sub", numbered_files(20));
    for (const char* d : {"/r", "/r/sub", "/r/sub/sub"})
        r.ids[d] = {1, std::hash<std::string>{}(d) | 1};
    const std::size_t page = charge_of(numbered_files(7)) + 7 * 8; // 7 entries; "sub" is no longer than a numbered name
    const auto res = slice(r, {}, paged(7));
    CHECK(res.stop == Stop::complete);
    CHECK(res.retained_bytes_peak <= 3 * page);
    CHECK(res.retained_bytes_peak >= 3 * charge_of(numbered_files(7)) - 3 * 7 * 8); // three levels were held at once
}

TEST_CASE("PageSelector: the floor, the cut, the run rule and the gap twin", "[fs_walk][paged]") {
    const auto names = [](const ListResult& r) {
        Strs out;
        for (const auto& e : r.entries)
            out.push_back(e.name);
        return out;
    };
    const auto select = [&](ListFloor floor, std::size_t cap, std::vector<DirEntry> es) {
        PageSelector page(std::move(floor), cap);
        for (auto& e : es)
            page.add(std::move(e));
        return page.finish();
    };
    const std::vector<DirEntry> five = {F("c"), F("a"), F("e"), F("b"), F("d")};

    SECTION("the cap cut: the entries that sort first, sorted; truncated only when an entry remained") {
        const auto page = select({}, 3, five);
        CHECK(names(page) == Strs{"a", "b", "c"});
        CHECK(page.truncated);
        const auto all = select({}, 5, five);
        CHECK(names(all) == Strs{"a", "b", "c", "d", "e"});
        CHECK_FALSE(all.truncated); // exactly full is not a cut
        CHECK_FALSE(select({}, 9, five).truncated);
    }
    SECTION("the floor, exclusive and inclusive") {
        CHECK(names(select({"b", false}, 9, five)) == Strs{"c", "d", "e"});
        CHECK(names(select({"b", true}, 9, five)) == Strs{"b", "c", "d", "e"});
        CHECK(names(select({"b", true}, 2, five)) == Strs{"b", "c"});
        CHECK(names(select({"z", false}, 9, five)).empty());
    }
    SECTION("dot entries and empty names are ignored") {
        const auto page = select({}, 9, {F("."), F(".."), F(""), F("a")});
        CHECK(names(page) == Strs{"a"});
        CHECK_FALSE(page.truncated);
    }
    SECTION("a gap twin is kept with, and before, its searchable twin") {
        const auto page = select({}, 9, {F("x"), G("x", T::file, Cause::permission_denied), F("a")});
        CHECK(names(page) == Strs{"a", "x", "x"});
        CHECK(page.entries[1].gap.has_value());
        CHECK_FALSE(page.entries[2].gap.has_value());
    }
    SECTION("a run split by the cut is left whole for the next page") {
        const auto page = select({}, 2, {F("a"), F("b"), F("b"), F("c")});
        CHECK(names(page) == Strs{"a"});
        CHECK(page.truncated);
        const auto next = select({"a", false}, 2, {F("a"), F("b"), F("b"), F("c")});
        CHECK(names(next) == Strs{"b", "b"}); // the whole run fits a page of two
        CHECK(next.truncated);
    }
    SECTION("a run longer than the cap is an empty truncated page") {
        const auto page = select({}, 2, {F("b"), F("b"), F("b"), F("c")});
        CHECK(page.entries.empty());
        CHECK(page.truncated);
    }
    SECTION("a cap of SIZE_MAX keeps every entry and is never a silent empty page") {
        for (const std::size_t cap : {std::numeric_limits<std::size_t>::max(), std::numeric_limits<std::size_t>::max() - 1}) {
            const auto page = select({}, cap, five);
            CHECK(names(page) == Strs{"a", "b", "c", "d", "e"});
            CHECK_FALSE(page.truncated);
        }
    }
    SECTION("wants says which names can still enter a full page") {
        PageSelector page({}, 2);
        for (const char* n : {"d", "e", "f", "g"})
            page.add(F(n));
        CHECK(page.wants("a"));
        CHECK(page.wants("f"));  // equal to the largest kept: a gap twin could still displace it
        CHECK_FALSE(page.wants("g"));
        CHECK_FALSE(page.wants("."));
        CHECK_FALSE(page.wants(""));
    }
}

TEST_CASE("PageSet: fill and serve, the floor, an exhausted set, the byte budget and a short page that says more",
          "[fs_walk][paged][pageset]") {
    const auto names = [](const ListResult& r) {
        Strs out;
        for (const auto& e : r.entries)
            out.push_back(e.name);
        return out;
    };
    const std::size_t one = 1 + sizeof(DirEntry); // the cost of a one-byte name
    const auto fill = [](ListFloor floor, std::size_t budget, std::vector<DirEntry> es) {
        PageSet set(std::move(floor), budget);
        for (auto& e : es)
            if (set.offer(e.name))
                set.add(std::move(e));
        set.seal();
        return set;
    };
    const auto five = [] { return std::vector<DirEntry>{F("c"), F("a"), F("e"), F("b"), F("d")}; };

    SECTION("a set that holds the directory serves every page and is never exhausted") {
        const PageSet set = fill({}, kPageSetBytes, five());
        CHECK_FALSE(set.cut());
        CHECK(set.size() == 5);
        CHECK(set.can_answer({}, 3));
        const auto first = set.page({}, 3);
        CHECK(names(first) == Strs{"a", "b", "c"});
        CHECK(first.truncated);
        CHECK(set.can_answer({"c", false}, 3));
        const auto second = set.page({"c", false}, 3);
        CHECK(names(second) == Strs{"d", "e"});
        CHECK_FALSE(second.truncated); // the set saw the whole directory
        CHECK(set.can_answer({"e", false}, 3)); // past the end: an empty, final page
        CHECK(set.page({"e", false}, 3).entries.empty());
        CHECK_FALSE(set.page({"e", false}, 3).truncated);
    }
    SECTION("the floor of a later page is inside the set; one below the pass's floor is not served") {
        const PageSet set = fill({"b", false}, kPageSetBytes, five());
        CHECK(names(set.page({"b", false}, 9)) == Strs{"c", "d", "e"});
        CHECK(names(set.page({"c", true}, 9)) == Strs{"c", "d", "e"});
        CHECK(names(set.page({"d", false}, 9)) == Strs{"e"});
        CHECK(set.can_answer({"b", false}, 9));
        CHECK(set.can_answer({"c", false}, 9));
        CHECK_FALSE(set.can_answer({"a", false}, 9)); // the pass never saw `b` or below
        CHECK_FALSE(set.can_answer({"b", true}, 9));  // `b` itself was above the pass's exclusive floor: not held
        CHECK_FALSE(set.can_answer({}, 9));
        const PageSet inclusive = fill({"b", true}, kPageSetBytes, five());
        CHECK(inclusive.can_answer({"b", true}, 9));
        CHECK(inclusive.can_answer({"b", false}, 9));
        CHECK(names(inclusive.page({"b", true}, 2)) == Strs{"b", "c"});
    }
    SECTION("the byte budget: exactly full is not a cut, one byte under is") {
        const PageSet exact = fill({}, 5 * one, five());
        CHECK_FALSE(exact.cut());
        CHECK(exact.size() == 5);
        CHECK(exact.bytes() == 5 * one);
        const PageSet under = fill({}, 5 * one - 1, five());
        CHECK(under.cut());
        CHECK(under.size() == 4); // the largest name went
        CHECK(names(under.page({}, 9)) == Strs{"a", "b", "c", "d"});
        CHECK(under.page({}, 9).truncated); // entries the set could not hold remain
    }
    SECTION("an exhausted set asks for a pass, and a fresh cut set serves a short page that still says more") {
        const PageSet set = fill({}, 3 * one, five()); // holds a, b, c of five
        CHECK(set.cut());
        CHECK(names(set.page({}, 2)) == Strs{"a", "b"});
        CHECK(set.can_answer({}, 2));                // three held above the floor, more than the page
        CHECK_FALSE(set.can_answer({"b", false}, 2)); // one held: the page cannot tell whether more follows
        const auto short_page = set.page({"b", false}, 2);
        CHECK(names(short_page) == Strs{"c"});
        CHECK(short_page.truncated); // fewer than the cap, and it still reports that the directory has more
        // the next pass starts at that page's last name and holds the rest
        const PageSet next = fill({"c", false}, 3 * one, five());
        CHECK_FALSE(next.cut());
        CHECK(names(next.page({"c", false}, 9)) == Strs{"d", "e"});
        CHECK_FALSE(next.page({"c", false}, 9).truncated);
    }
    SECTION("a run of equal names the budget split is dropped whole, and the page never ends inside a run") {
        const PageSet split = fill({}, 3 * one, {F("a"), F("b"), F("b"), F("b")});
        CHECK(split.cut());
        CHECK(names(split.page({}, 9)) == Strs{"a"}); // the run of b may continue past the set
        CHECK(split.page({}, 9).truncated);
        const PageSet whole = fill({}, kPageSetBytes, {F("a"), F("b"), F("b"), F("c")});
        const auto page = whole.page({}, 2);
        CHECK(names(page) == Strs{"a"}); // a page of two would end inside the run of b
        CHECK(page.truncated);
        CHECK(names(whole.page({"a", false}, 2)) == Strs{"b", "b"});
        const PageSet longer = fill({}, kPageSetBytes, {F("b"), F("b"), F("b"), F("c")});
        CHECK(longer.page({}, 2).entries.empty()); // a run longer than the page is an empty truncated page
        CHECK(longer.page({}, 2).truncated);
    }
    SECTION("a gap twin is held with, and before, its searchable twin") {
        const PageSet set = fill({}, kPageSetBytes, {F("x"), G("x", T::file, Cause::permission_denied), F("a")});
        const auto page = set.page({}, 9);
        CHECK(names(page) == Strs{"a", "x", "x"});
        CHECK(page.entries[1].gap.has_value());
        CHECK_FALSE(page.entries[2].gap.has_value());
    }
    SECTION("dot entries and empty names are ignored, and offer says which names can still be held") {
        PageSet set({}, 2 * one);
        for (const char* n : {".", "..", ""})
            CHECK_FALSE(set.offer(n));
        CHECK_FALSE(set.cut()); // an ignored name is not a name left out
        set.add(F("c"));
        set.add(F("d"));
        CHECK(set.offer("a")); // smaller than the largest held: it would displace it
        CHECK(set.offer("d")); // equal to the largest held: a gap twin could still displace it
        CHECK_FALSE(set.cut());
        CHECK_FALSE(set.offer("e")); // it would displace nothing: it is left out, and the set is cut
        CHECK(set.cut());
        CHECK_FALSE(set.offer("d2")); // nothing above a name left out is held, whatever room is left
        set.seal();
        CHECK(set.size() == 2);
    }
    SECTION("a budget below one entry still holds the smallest entry, so a pass makes progress") {
        PageSet set({}, 1);
        for (const char* n : {"c", "a", "b"})
            if (set.offer(n))
                set.add(F(n));
        set.seal();
        CHECK(set.cut());
        CHECK(names(set.page({}, 9)) == Strs{"a"});
        CHECK(set.page({}, 9).truncated);
        CHECK_FALSE(set.can_answer({"a", false}, 9)); // nothing left above "a": the leg makes a new pass for "b"
    }
    SECTION("a name that fits in the room a drop left is still refused when it sorts above a name left out") {
        // "b" is left out for want of room; a shorter "c" would fit the room, but accepting it would leave a hole
        // between the held names and "c": what is held is always a prefix of the directory above the floor.
        PageSet set({}, 2 * one + 5);
        set.add(F("a"));
        set.add(F("d"));
        CHECK_FALSE(set.offer("zzzzzzzz")); // too long to fit and above the largest held: left out
        CHECK_FALSE(set.offer("e"));
        set.seal();
        CHECK(names(set.page({}, 9)) == Strs{"a", "d"});
        CHECK(set.page({}, 9).truncated);
    }
    SECTION("the default budget holds a page of the longest names") {
        static_assert(kPageSetBytes == 8u * 1024 * 1024);
        PageSet set({});
        DirEntry longest = F(std::string(yuzu::shared::file_search::kMaxNameBytes, 'n').c_str());
        set.add(std::move(longest));
        set.seal();
        CHECK(set.size() == 1);
        CHECK_FALSE(set.cut());
    }
}

TEST_CASE("HeldPages: a hit needs the path, device, file id and creation stamp each exactly equal, and a floor the set "
          "answers",
          "[fs_walk][paged][pageset][birth]") {
    const auto held = [] {
        PageSet set({});
        set.add(F("a"));
        set.add(F("b"));
        set.seal();
        return HeldPages{"/d", 7, 42, 1'700'000'000'000'000ULL, std::move(set)};
    };
    const auto opened = [](std::uint64_t dev, std::uint64_t id, std::uint64_t birth) {
        ListResult r;
        r.dev = dev;
        r.file_id = id;
        r.birth = birth;
        return r;
    };
    const HeldPages h = held();
    const std::uint64_t birth = 1'700'000'000'000'000ULL;

    CHECK(h.serves("/d", opened(7, 42, birth), {}, 9)); // every half equal: a hit
    CHECK_FALSE(h.serves("/e", opened(7, 42, birth), {}, 9));      // another path
    CHECK_FALSE(h.serves("/d", opened(8, 42, birth), {}, 9));      // another device
    CHECK_FALSE(h.serves("/d", opened(7, 43, birth), {}, 9));      // another file id
    CHECK_FALSE(h.serves("/d", opened(7, 42, birth + 1), {}, 9));  // the same ids, another creation stamp
    CHECK_FALSE(h.serves("/d", opened(7, 42, 0), {}, 9));          // the stamp is unknown now: still a miss
    CHECK_FALSE(h.serves("/d", opened(0, 42, birth), {}, 9));      // an unknown half is a miss, never a refinement
    CHECK_FALSE(h.serves("/d", opened(7, 0, birth), {}, 9));
    // The ids all equal but the pass began above the floor asked for: the set cannot answer it, a miss.
    PageSet above({"b", false});
    above.add(F("c"));
    above.seal();
    const HeldPages later{"/d", 7, 42, birth, std::move(above)};
    CHECK(later.serves("/d", opened(7, 42, birth), {"c", false}, 9));
    CHECK_FALSE(later.serves("/d", opened(7, 42, birth), {}, 9));
    // A set recorded with an unknown stamp hits only a reading with an unknown stamp.
    PageSet bare({});
    bare.seal();
    const HeldPages unknown{"/d", 7, 42, 0, std::move(bare)};
    CHECK(unknown.serves("/d", opened(7, 42, 0), {}, 9));
    CHECK_FALSE(unknown.serves("/d", opened(7, 42, birth), {}, 9));
}

// ---- a paged listing ends part-way when the walk's deadline or row cap fires (#9314) ----

namespace {

/// Wraps the rig's list_page so that every call costs `cost` on the fake clock and then asks the stop hook once,
/// as a leg does part-way through the enumeration: a true answer is an interrupted page, with no entries.
struct StopAsking {
    std::chrono::milliseconds cost{0};
    int calls{0};
    int interrupted{0};

    void wrap(Rig& r, FsOps& ops) {
        const auto inner = ops.list_page;
        ops.list_page = [this, &r, inner](const std::string& d, const ListFloor& floor, std::size_t cap,
                                          const std::function<bool()>& stop) {
            ++calls;
            r.fs.clock += cost;
            if (stop && stop()) {
                ++interrupted;
                return interrupted_page();
            }
            return inner(d, floor, cap, stop);
        };
    }
};

} // namespace

TEST_CASE("walk_ordered paged: a page cut by the deadline ends the slice at the last completed entry and the "
          "resumed slices visit every entry once",
          "[fs_walk][paged][interrupted]") {
    Rig r;
    paged_root(r, 25); // three pages of 10, 10, 5
    StopAsking asks{10ms};
    Strs all;
    fsr::Position pos;
    std::size_t slices = 0;
    for (;; ++slices) {
        REQUIRE(slices < 6);
        auto ops = r.ops();
        asks.wrap(r, ops);
        r.visits.clear();
        const auto res = walk_ordered("/r", pos, paged(10), ops, r.fs.clock + 15ms, r.visitor());
        all.insert(all.end(), r.visits.begin(), r.visits.end());
        if (res.stop == Stop::complete)
            break;
        CHECK(res.stop == Stop::budget_time);
        CHECK(res.advanced);
        CHECK(res.gaps.empty());
        CHECK_FALSE(res.restarted);
        pos = res.position;
    }
    CHECK(slices == 2);          // 10 + 10 entries cut by the deadline twice, then the last 5
    CHECK(asks.interrupted == 2); // the cut is the page, not the top-of-pass check
    CHECK(all == paths_of("/r", r.fs.dirs["/r"]));
    CHECK_FALSE(has_duplicates(all));
}

TEST_CASE("walk_ordered paged: a page cut by the row cap is a section_rows stop; with no stop the same directory "
          "completes in one call",
          "[fs_walk][paged][interrupted]") {
    Rig r;
    paged_root(r, 25);
    bool full = false;
    StopAsking asks{0ms};
    auto ops = r.ops();
    asks.wrap(r, ops);
    const auto inner = ops.list_page;
    ops.list_page = [&](const std::string& d, const ListFloor& floor, std::size_t cap,
                        const std::function<bool()>& stop) {
        if (asks.calls == 1)
            full = true; // the caller's own hook (a byte budget, a yield) fires while the second page is read
        return inner(d, floor, cap, stop);
    };
    const auto cut = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor(), kMaxOrderedRetainedBytes,
                                  [&full] { return full; });
    CHECK(cut.stop == Stop::section_rows);
    CHECK(asks.interrupted == 1);
    CHECK(r.visits.size() == 10);
    CHECK(cut.advanced);

    // Positive control: the same directory, a stop hook that never fires, is whole in one call and three pages.
    Rig whole;
    paged_root(whole, 25);
    const auto res = slice(whole, {}, paged(10));
    CHECK(res.stop == Stop::complete);
    CHECK(whole.fs.page_calls.size() == 3);
    CHECK(whole.visits == paths_of("/r", whole.fs.dirs["/r"]));
}

TEST_CASE("walk_ordered paged: a page cut in a walk with no hook, before its deadline or row cap, is rejected as an "
          "unreadable directory, never read as a stop or as an empty directory",
          "[fs_walk][paged][interrupted]") {
    Rig r;
    paged_root(r, 25);
    auto ops = r.ops();
    int calls = 0;
    ops.list_page = [&calls](const std::string&, const ListFloor&, std::size_t, const std::function<bool()>&) {
        ++calls;
        return interrupted_page(); // the stop hook is never asked: neither the clock nor the row hook is up
    };
    const auto res = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor());
    CHECK(res.stop == Stop::complete); // the directory is skipped as a gap and the walk finishes
    CHECK(calls == 1);
    CHECK(tokens(res) == Strs{"dir_unreadable /r"});
    CHECK(r.visits.empty());
}

TEST_CASE("walk_ordered paged: a page cut under a stop that was asked for still ends the slice, and a cut page "
          "is an error to a caller that reads no cause",
          "[fs_walk][paged][interrupted]") {
    const ListResult cut = interrupted_page();
    CHECK(cut.error);
    CHECK(cut.cause == ListError::interrupted);
    CHECK(cut.entries.empty());
    CHECK_FALSE(cut.truncated);
    Rig r;
    paged_root(r, 25);
    auto ops = r.ops();
    bool full = false;
    int calls = 0;
    ops.list_page = [&](const std::string&, const ListFloor&, std::size_t, const std::function<bool()>&) {
        ++calls;
        full = true; // the caller's row hook turns true while the page is read
        return interrupted_page();
    };
    const auto res = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor(), kMaxOrderedRetainedBytes,
                                  [&full] { return full; });
    CHECK(calls == 1);
    CHECK(res.stop == Stop::section_rows);
    CHECK(res.gaps.empty());

    // A caller's hook (a yield) can turn true while the page is read and be false again when the walk looks: the cut
    // still ends the slice, since only a walk with no hook can tell a cut nobody asked for.
    Rig flipped;
    paged_root(flipped, 25);
    auto flipped_ops = flipped.ops();
    flipped_ops.list_page = ops.list_page;
    const auto yielded = walk_ordered("/r", {}, paged(10), flipped_ops, flipped.fs.clock + 1h, flipped.visitor(),
                                      kMaxOrderedRetainedBytes, [] { return false; });
    CHECK(yielded.stop == Stop::section_rows);
    CHECK(yielded.gaps.empty());
}

// ---- the entry budget is checked before every page, the deadline and the row cap before every page after the
// first (walk_dir checks those two for the first), a restart included (#9314) ----

TEST_CASE("walk_ordered paged: the clock and row-hook reads of a whole multi-page walk are one per entry and one "
          "per page boundary",
          "[fs_walk][paged][budgets]") {
    Rig r;
    paged_root(r, 25); // pages of 10, 10, 5: two page boundaries
    auto ops = r.ops();
    int clock_reads = 0;
    int row_hook_reads = 0;
    const auto inner_now = ops.now;
    ops.now = [&] {
        ++clock_reads;
        return inner_now();
    };
    const auto res = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor(), kMaxOrderedRetainedBytes,
                                  [&row_hook_reads] {
                                      ++row_hook_reads;
                                      return false;
                                  });
    CHECK(res.stop == Stop::complete);
    CHECK(r.visits.size() == 25);
    // The walk's first check, then one clock read per entry, then one per page boundary; the row hook is asked at
    // the same points and once more after every visit.
    CHECK(clock_reads == 1 + 25 + 2);
    CHECK(row_hook_reads == 1 + 25 * 2 + 2);
}

TEST_CASE("walk_ordered paged: a directory replaced on every page stops at the deadline before it is listed again",
          "[fs_walk][paged][budgets]") {
    Rig r;
    paged_root(r, 25);
    int calls = 0;
    bool fixed_identity = false;
    auto ops = r.ops();
    const auto inner = ops.list_page;
    ops.list_page = [&](const std::string& d, const ListFloor& floor, std::size_t cap,
                        const std::function<bool()>& stop) {
        ++calls;
        r.fs.clock += 10ms;
        ListResult page = inner(d, floor, cap, stop);
        if (calls > 30) { // a walk that does not stop ends here, as a fault, instead of looping the test
            page.error = true;
            return page;
        }
        if (!fixed_identity)
            page.file_id = 100 + static_cast<std::uint64_t>(calls); // another directory on every page
        return page;
    };
    // Page 1 ends at 10 ms, page 2 (a different identity: a restart) at 20 ms, past the 15 ms deadline.
    const auto res = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 15ms, r.visitor());
    CHECK(res.stop == Stop::budget_time);
    CHECK(res.restarted);
    CHECK(calls == 2); // the restart did not list the directory a third time
    CHECK(r.visits.size() == 10);

    // Positive control: the identity stays put and the same deadline-free walk completes in three pages.
    calls = 0;
    fixed_identity = true;
    r.visits.clear();
    const auto whole = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor());
    CHECK(whole.stop == Stop::complete);
    CHECK_FALSE(whole.restarted);
    CHECK(calls == 3);
    CHECK(r.visits.size() == 25);
}

TEST_CASE("walk_ordered paged: a spent entry budget starts no further page and the next slice resumes above the "
          "last entry",
          "[fs_walk][paged][budgets]") {
    Rig r;
    paged_root(r, 25);
    WalkLimits lim = paged(10);
    lim.max_entries = 10; // exactly the first page
    const auto cut = slice(r, {}, lim);
    CHECK(cut.stop == Stop::budget_entries);
    CHECK(cut.advanced);
    CHECK(r.fs.page_calls.size() == 1); // the second page was never asked for
    CHECK(r.visits.size() == 10);

    // Positive control: one entry more budget reaches the second page.
    Rig more;
    paged_root(more, 25);
    lim.max_entries = 11;
    const auto next = slice(more, {}, lim);
    CHECK(next.stop == Stop::budget_entries);
    CHECK(more.fs.page_calls.size() == 2);
    CHECK(more.visits.size() == 11);

    // The cut slice resumes where it ended and every entry is visited once across the two slices.
    Strs all = r.visits;
    r.visits.clear();
    lim.max_entries = 1000;
    const auto rest = slice(r, cut.position, lim);
    CHECK(rest.stop == Stop::complete);
    all.insert(all.end(), r.visits.begin(), r.visits.end());
    CHECK(all == paths_of("/r", r.fs.dirs["/r"]));
}

TEST_CASE("walk_ordered paged: a directory entered with the entry budget spent reads no page, and the next slice "
          "walks it",
          "[fs_walk][paged][budgets]") {
    const auto build = [](Rig& r) {
        r.dir("/r", {D("a"), F("b")});
        r.dir("/r/a", numbered_files(5));
        r.ids["/r"] = {1, 5};
        r.ids["/r/a"] = {1, 6};
    };
    const auto pages_of = [](const Rig& r, const std::string& dir) {
        return std::ranges::count(r.fs.page_calls, dir, &MemTree::PageCall::dir);
    };
    WalkLimits lim = paged(10);

    // The entry of /r/a took the whole budget: the slice ends inside /r/a at its start, with no page of it read.
    Rig r;
    build(r);
    lim.max_entries = 1;
    const auto cut = slice(r, {}, lim);
    CHECK(cut.stop == Stop::budget_entries);
    CHECK(cut.advanced);
    CHECK_FALSE(cut.restarted);
    CHECK(cut.position == (fsr::Position{1, 5, {{"a", 0, 0}}, ""}));
    CHECK(r.visits == Strs{"/r/a"});
    CHECK(pages_of(r, "/r") == 1);
    CHECK(pages_of(r, "/r/a") == 0);

    // Positive control: one more entry of budget lists /r/a, and its first file is visited.
    Rig more;
    build(more);
    lim.max_entries = 2;
    const auto next = slice(more, {}, lim);
    CHECK(next.stop == Stop::budget_entries);
    CHECK(more.visits == Strs{"/r/a", "/r/a/f000000"});
    CHECK(pages_of(more, "/r/a") == 1);

    // The cut slice resumes at the start of /r/a: every entry is visited once across the two slices.
    Strs all = r.visits;
    r.visits.clear();
    lim.max_entries = 1000;
    const auto rest = slice(r, cut.position, lim);
    CHECK(rest.stop == Stop::complete);
    CHECK_FALSE(rest.restarted);
    all.insert(all.end(), r.visits.begin(), r.visits.end());
    Strs want{"/r/a"};
    const Strs inner = paths_of("/r/a", r.fs.dirs["/r/a"]);
    want.insert(want.end(), inner.begin(), inner.end());
    want.push_back("/r/b");
    CHECK(all == want);
}

TEST_CASE("walk_ordered paged: a directory holding nothing walkable, entered with the entry budget spent, reads "
          "no page and the next slice finishes it",
          "[fs_walk][paged][budgets]") {
    const auto build = [](Rig& r) {
        r.dir("/r", {D("a"), F("b")});
        r.dir("/r/a", {});
        r.ids["/r"] = {1, 5};
        r.ids["/r/a"] = {1, 6};
    };
    const auto pages_of = [](const Rig& r, const std::string& dir) {
        return std::ranges::count(r.fs.page_calls, dir, &MemTree::PageCall::dir);
    };
    WalkLimits lim = paged(10);

    // The entry of /r/a took the whole budget: the slice ends inside /r/a at its start, with no page of it read.
    Rig r;
    build(r);
    lim.max_entries = 1;
    const auto cut = slice(r, {}, lim);
    CHECK(cut.stop == Stop::budget_entries);
    CHECK(cut.advanced);
    CHECK_FALSE(cut.restarted);
    CHECK(cut.position == (fsr::Position{1, 5, {{"a", 0, 0}}, ""}));
    CHECK(r.visits == Strs{"/r/a"});
    CHECK(pages_of(r, "/r/a") == 0);

    // Positive control: one more entry of budget reads the one page of /r/a, which holds nothing.
    Rig more;
    build(more);
    lim.max_entries = 2;
    const auto next = slice(more, {}, lim);
    CHECK(pages_of(more, "/r/a") == 1);
    CHECK(more.visits == Strs{"/r/a", "/r/b"});
    CHECK(next.stop == Stop::complete);

    // The cut slice resumes at the start of /r/a and visits /r/b: every entry is visited once across the two slices.
    Strs all = r.visits;
    r.visits.clear();
    lim.max_entries = 1000;
    const auto rest = slice(r, cut.position, lim);
    CHECK(rest.stop == Stop::complete);
    CHECK_FALSE(rest.restarted);
    CHECK(pages_of(r, "/r/a") == 1);
    all.insert(all.end(), r.visits.begin(), r.visits.end());
    CHECK(all == Strs{"/r/a", "/r/b"});
}

// ---- a page cut by the stop hook, from every position a slice can be in (#9314) ----

TEST_CASE("walk_ordered paged: a page cut before any entry of the slice completed returns the resume position "
          "itself, on a fresh slice and on a resumed one, and the next slice reads that page again",
          "[fs_walk][paged][interrupted]") {
    Rig r;
    paged_root(r, 25); // pages of 10, 10, 5
    StopAsking asks{20ms};

    // Fresh slice: the walk starts (the deadline is 15 ms, the clock reads 0 ms) and the first page reads past it.
    auto ops = r.ops();
    asks.wrap(r, ops);
    const auto fresh = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 15ms, r.visitor());
    CHECK(fresh.stop == Stop::budget_time);
    CHECK(fresh.position == (fsr::Position{}));
    CHECK_FALSE(fresh.advanced);
    CHECK_FALSE(fresh.restarted);
    CHECK(fresh.gaps.empty());
    CHECK(r.visits.empty());
    CHECK(asks.interrupted == 1);

    // Resumed slice: a slice that ended after the first page gives the position; the same cut over it is a no-op.
    asks.calls = 0;
    asks.interrupted = 0;
    WalkLimits lim = paged(10);
    lim.max_entries = 10;
    const auto head = slice(r, {}, lim);
    REQUIRE(head.stop == Stop::budget_entries);
    REQUIRE(head.advanced);
    const Strs first_page = r.visits;
    r.visits.clear();
    auto cut_ops = r.ops();
    asks.wrap(r, cut_ops);
    const auto again = walk_ordered("/r", head.position, paged(10), cut_ops, r.fs.clock + 15ms, r.visitor());
    CHECK(again.stop == Stop::budget_time);
    CHECK(again.position == head.position);
    CHECK_FALSE(again.advanced);
    CHECK_FALSE(again.restarted);
    CHECK(r.visits.empty());
    CHECK(asks.interrupted == 1);

    // Positive control: with no cut the same position resumes, and every entry is visited once across the slices.
    const auto rest = slice(r, head.position, paged(10));
    CHECK(rest.stop == Stop::complete);
    Strs all = first_page;
    all.insert(all.end(), r.visits.begin(), r.visits.end());
    CHECK(all == paths_of("/r", r.fs.dirs["/r"]));
}

TEST_CASE("walk_ordered paged: a page cut right after a restart is a stop with restarted set, and the resume "
          "visits every entry",
          "[fs_walk][paged][interrupted]") {
    Rig r;
    paged_root(r, 25);
    bool full = false;
    int calls = 0;
    auto ops = r.ops();
    const auto inner = ops.list_page;
    ops.list_page = [&](const std::string& d, const ListFloor& floor, std::size_t cap,
                        const std::function<bool()>& stop) {
        ++calls;
        if (calls == 2)
            r.ids["/r"] = {1, 99}; // the directory is replaced: the second page reports another identity
        if (calls == 3)
            full = true; // the caller's hook fires while the restart's first page is read
        if (stop && stop()) {
            return interrupted_page();
        }
        return inner(d, floor, cap, stop);
    };
    const auto cut = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor(), kMaxOrderedRetainedBytes,
                                  [&full] { return full; });
    CHECK(cut.stop == Stop::section_rows);
    CHECK(cut.restarted);
    CHECK(cut.gaps.empty());
    CHECK(calls == 3);
    CHECK(r.visits.size() == 10); // the first page; the replaced directory's pages are not visited

    // The resume lists the replaced directory from its start: every entry is visited.
    full = false;
    r.visits.clear();
    const auto rest = slice(r, cut.position, paged(10));
    CHECK(rest.stop == Stop::complete);
    CHECK_FALSE(rest.restarted);
    CHECK(r.visits == paths_of("/r", r.fs.dirs["/r"]));
}

TEST_CASE("walk_ordered paged: pages of a nested directory are cut and resumed, and every path is visited once",
          "[fs_walk][paged][interrupted]") {
    Rig r;
    r.dir("/r", {D("a"), D("b")});
    r.dir("/r/a", numbered_files(25)); // pages of 10, 10, 5
    r.dir("/r/b", numbered_files(3));
    r.ids["/r"] = {1, 5};
    r.ids["/r/a"] = {1, 6};
    r.ids["/r/b"] = {1, 7};
    StopAsking asks{10ms};
    Strs all;
    fsr::Position pos;
    std::size_t slices = 0;
    for (;; ++slices) {
        REQUIRE(slices < 8);
        auto ops = r.ops();
        asks.wrap(r, ops);
        r.visits.clear();
        // Two page reads fit in the 25 ms: the third one is cut.
        const auto res = walk_ordered("/r", pos, paged(10), ops, r.fs.clock + 25ms, r.visitor());
        all.insert(all.end(), r.visits.begin(), r.visits.end());
        if (res.stop == Stop::complete)
            break;
        CHECK(res.stop == Stop::budget_time);
        CHECK(res.advanced);
        CHECK_FALSE(res.restarted);
        CHECK(res.gaps.empty());
        pos = res.position;
    }
    CHECK(asks.interrupted >= 2);
    Strs want{"/r/a"};
    const Strs in_a = paths_of("/r/a", r.fs.dirs["/r/a"]);
    want.insert(want.end(), in_a.begin(), in_a.end());
    want.push_back("/r/b");
    const Strs in_b = paths_of("/r/b", r.fs.dirs["/r/b"]);
    want.insert(want.end(), in_b.begin(), in_b.end());
    CHECK(all == want);
}

TEST_CASE("walk_ordered paged: the row cap that turns true between two pages ends the slice before the next page "
          "is asked for, and one read later it is the next page that is cut",
          "[fs_walk][paged][budgets]") {
    // The clock is read once at the start of the walk, once per entry and once at every page boundary (see the
    // read-count test above): for pages of 10 the 12th read is the boundary's, and it comes right before the row
    // hook is asked there. The hook turns true at the read the case names.
    const auto run = [](int turn_true_at, std::size_t& page_calls, std::size_t& visited) {
        Rig r;
        paged_root(r, 25);
        auto ops = r.ops();
        bool full = false;
        int reads = 0;
        const auto inner_now = ops.now;
        ops.now = [&] {
            if (++reads == turn_true_at)
                full = true;
            return inner_now();
        };
        const auto res = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor(),
                                      kMaxOrderedRetainedBytes, [&full] { return full; });
        page_calls = r.fs.page_calls.size();
        visited = r.visits.size();
        return res.stop;
    };
    std::size_t pages = 0;
    std::size_t visited = 0;
    CHECK(run(12, pages, visited) == Stop::section_rows);
    CHECK(pages == 1); // the second page was never asked for
    CHECK(visited == 10);

    // Positive control: one read later the hook is first asked for the first entry of the second page, which was
    // read by then.
    CHECK(run(13, pages, visited) == Stop::section_rows);
    CHECK(pages == 2);
    CHECK(visited == 10);

    // A hook that never turns true: the walk is whole.
    CHECK(run(1'000'000, pages, visited) == Stop::complete);
    CHECK(pages == 3);
    CHECK(visited == 25);
}

// ---- the page hooks (OrderedPageHooks) ----

namespace {

/// What the page hooks saw: `before` as "dir/begins_again", `after` as "dir|floor|names|whole|through|last".
struct HookLog {
    Strs events;
    OrderedPageHooks hooks() {
        OrderedPageHooks h;
        h.before = [this](const std::string& dir, bool again) {
            events.push_back("before " + dir + (again ? " again" : ""));
        };
        h.after = [this](const OrderedPage& p) {
            std::string names;
            for (const auto& e : p.entries)
                names += (names.empty() ? "" : ",") + e.name;
            events.push_back("after " + p.dir + "|" + p.floor.name + (p.floor.inclusive ? "=" : "") + "|" + names +
                             "|" + (p.whole ? "whole" : "cut") + "|" + p.through + "|" + (p.last ? "last" : "more"));
        };
        return h;
    }
};

OrderedResult slice_hooked(Rig& r, const fsr::Position& resume, const WalkLimits& lim, const OrderedPageHooks& h,
                           std::chrono::milliseconds budget = 1h,
                           std::size_t max_retained = kMaxOrderedRetainedBytes) {
    auto ops = r.ops();
    return walk_ordered("/r", resume, lim, ops, r.fs.clock + budget, r.visitor(), max_retained, {}, &h);
}

} // namespace

TEST_CASE("walk_ordered page hooks: each page of a paged directory is reported whole, in order, with its floor",
          "[fs_walk][paged][hooks]") {
    Rig r;
    r.dir("/r", {F("a"), F("b"), F("c"), F("d"), F("e")});
    r.ids["/r"] = {1, 5};
    HookLog log;
    const auto h = log.hooks();
    const auto res = slice_hooked(r, {}, paged(2), h);
    CHECK(res.stop == Stop::complete);
    CHECK(log.events == Strs{"before /r", "after /r||a,b|whole|b|more", "before /r",
                             "after /r|b|c,d|whole|d|more", "before /r", "after /r|d|e|whole|e|last"});
}

TEST_CASE("walk_ordered page hooks: a slice that ends inside a page reports how far it got",
          "[fs_walk][paged][hooks]") {
    Rig r;
    r.dir("/r", {F("a"), F("b"), F("c"), F("d")});
    r.ids["/r"] = {1, 5};
    HookLog log;
    const auto h = log.hooks();
    auto lim = paged(4);
    lim.max_rows = 2;
    const auto res = slice_hooked(r, {}, lim, h);
    CHECK(res.stop == Stop::section_rows);
    CHECK(log.events == Strs{"before /r", "after /r||a,b,c,d|cut|b|last"});
}

TEST_CASE("walk_ordered page hooks: a page one of whose subdirectories the slice ended inside is reported through it",
          "[fs_walk][paged][hooks]") {
    Rig r;
    r.dir("/r", {F("a"), D("d"), F("z")});
    r.dir("/r/d", {F("x"), F("y")});
    r.ids["/r"] = {1, 5};
    r.ids["/r/d"] = {1, 6};
    HookLog log;
    const auto h = log.hooks();
    auto lim = paged(10);
    lim.max_rows = 3; // a, d and x: the slice ends after x, inside d
    const auto res = slice_hooked(r, {}, lim, h);
    CHECK(res.stop == Stop::section_rows);
    // The root page is reported through d: a and d were seen, so a name stored between them is absent.
    CHECK(log.events == Strs{"before /r", "before /r/d", "after /r/d||x,y|cut|x|last", "after /r||a,d,z|cut|d|last"});
    // The next slice resumes inside d: d's rest is reported, then the root page from d (inclusive: the frame).
    log.events.clear();
    const auto next = slice_hooked(r, res.position, paged(10), h);
    CHECK(next.stop == Stop::complete);
    CHECK(log.events == Strs{"before /r", "before /r/d", "after /r/d|x|y|whole|y|last", "after /r|d=|d,z|whole|z|last"});
}

TEST_CASE("walk_ordered page hooks: a slice that ends inside nested subdirectories reports each level through its child",
          "[fs_walk][paged][hooks]") {
    Rig r;
    r.dir("/r", {F("a"), D("d"), F("z")});
    r.dir("/r/d", {D("e"), F("x")});
    r.dir("/r/d/e", {F("p"), F("q")});
    r.ids["/r"] = {1, 5};
    r.ids["/r/d"] = {1, 6};
    r.ids["/r/d/e"] = {1, 7};
    HookLog log;
    const auto h = log.hooks();
    auto lim = paged(10);
    lim.max_rows = 4; // a, d, e and p: the slice ends after p, inside e inside d
    const auto res = slice_hooked(r, {}, lim, h);
    CHECK(res.stop == Stop::section_rows);
    CHECK(log.events == Strs{"before /r", "before /r/d", "before /r/d/e", "after /r/d/e||p,q|cut|p|last",
                             "after /r/d||e,x|cut|e|last", "after /r||a,d,z|cut|d|last"});
}

TEST_CASE("walk_ordered page hooks: a page the walker refuses is reported to neither hook",
          "[fs_walk][paged][hooks]") {
    Rig r;
    r.dir("/r", {D("bad"), F("a")}); // /r/bad has no listing: MemTree reports an error
    r.ids["/r"] = {1, 5};
    HookLog log;
    const auto h = log.hooks();
    const auto res = slice_hooked(r, {}, paged(10), h);
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{"dir_unreadable /r/bad"});
    CHECK(log.events == Strs{"before /r", "after /r||a,bad|whole|bad|last"});
}

TEST_CASE("walk_ordered page hooks: a refused, interrupted, truncated-without-id, other-device or over-memory page "
          "is reported to neither hook",
          "[fs_walk][paged][hooks]") {
    enum class Fault { unreadable, interrupted, truncated_without_id, other_device, over_memory };
    const auto fault = GENERATE(Fault::unreadable, Fault::interrupted, Fault::truncated_without_id,
                                Fault::other_device, Fault::over_memory);
    INFO("fault " << static_cast<int>(fault));

    // /r is whole and fits every limit; /r/bad is the one page the walker refuses.
    Rig r;
    r.dir("/r", {D("bad"), F("a")});
    r.ids["/r"] = {1, 5};
    auto lim = paged(10);
    std::size_t max_retained = kMaxOrderedRetainedBytes;
    const char* cause = "dir_unreadable";
    switch (fault) {
    case Fault::unreadable:
        break; // no listing at all
    case Fault::interrupted:
        r.causes["/r/bad"] = ListError::interrupted; // a leg that was cut with no stop asked for
        break;
    case Fault::truncated_without_id:
        r.dir("/r/bad", {F("x"), F("y"), F("z")}); // more follows, and the leg reports no file id
        lim = paged(2);
        cause = "dir_truncated";
        break;
    case Fault::other_device:
        r.dir("/r/bad", {F("x")});
        r.ids["/r/bad"] = {2, 10};
        cause = "other_device";
        break;
    case Fault::over_memory:
        r.dir("/r/bad", {F("x"), F("y"), F("z")});
        max_retained = charge_of(r.fs.dirs["/r"]) + charge_of(r.fs.dirs["/r/bad"]) - 1;
        cause = "memory_cap";
        break;
    }
    HookLog log;
    const auto h = log.hooks();
    const auto res = slice_hooked(r, {}, lim, h, 1h, max_retained);
    CHECK(res.stop == Stop::complete);
    CHECK(tokens(res) == Strs{std::string(cause) + " /r/bad"});
    CHECK(log.events == Strs{"before /r", "after /r||a,bad|whole|bad|last"});
}

TEST_CASE("walk_ordered page hooks: a directory replaced between two pages begins again",
          "[fs_walk][paged][hooks]") {
    Rig r;
    paged_root(r, 25);
    int calls = 0;
    auto ops = r.ops();
    const auto inner = ops.list_page;
    ops.list_page = [&](const std::string& d, const ListFloor& floor, std::size_t cap,
                        const std::function<bool()>& stop) {
        ListResult page = inner(d, floor, cap, stop);
        if (++calls == 2)
            page.file_id = 99; // another directory on the second page: a restart
        return page;
    };
    HookLog log;
    const auto h = log.hooks();
    const auto res = walk_ordered("/r", {}, paged(10), ops, r.fs.clock + 1h, r.visitor(), kMaxOrderedRetainedBytes, {}, &h);
    CHECK(res.restarted);
    REQUIRE(log.events.size() >= 4);
    CHECK(log.events[0] == "before /r");
    CHECK(log.events[2] == "before /r again"); // the page after the replacement starts the directory again
}

namespace {
template <class T> concept HasRowsPerAnchor = requires(T t) { t.max_rows_per_anchor; };
template <class T> concept HasDirsExcluded = requires(T t) { t.dirs_excluded; };
} // namespace

TEST_CASE("walk types: the shared Stop, WalkLimits and WalkStats carry no component-only member",
          "[fs_walk][types]") {
    STATIC_REQUIRE(!HasRowsPerAnchor<WalkLimits>);
    STATIC_REQUIRE(!HasDirsExcluded<WalkStats>);
    // Every Stop the shared walk names has a token; the component-only causes are not among them.
    for (const Stop s : {Stop::complete, Stop::budget_entries, Stop::budget_time, Stop::section_rows, Stop::depth,
                         Stop::dir_unreadable, Stop::dir_truncated})
        CHECK(to_token(s) != std::string_view{});
}
