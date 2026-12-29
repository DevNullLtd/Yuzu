/**
 * test_component_walk.cpp -- tests for the components bounded walk
 * (agents/plugins/components/src/component_walk.hpp). The walk is driven over an in-memory
 * tree and a fake clock; no test touches a disk, a process or the wall clock, and the seam's
 * open_file is never called by the walk (asserted).
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - entry cap: checking the budget once per directory instead of per entry fails the
 *    `stats.entries == cap` assertions (the fixture's directory is bigger than the cap).
 *  - completeness: dropping record(Stop::depth) fails the "deeper than max_depth" case, which would
 *    otherwise read `complete` with a jar silently missing; the same for dir_unreadable,
 *    dir_truncated and anchor_rows.
 *  - budget ends the walk: continuing after budget_time fails the `listed` assertions.
 *  - first cause wins: letting a later cause overwrite `stop` fails the two-cause cases.
 *  - no exclusion by name: skipping a directory by its name (System, Windows, System32) fails the
 *    ordinary-names case, which would otherwise read complete with its jars silently missing.
 *  - trailing separator: joining without the trailing-'/' check fails the join case (a doubled '/').
 *  - root index: leaving Candidate::root at 0 fails the multiple-roots case.
 *  - slices: handing the resume Position to the walker without rebuilding the frame stack fails every
 *    sliced case; not carrying an application folder's row count fails the anchor case; not carrying
 *    the started roots fails the nested-root case (a root walked twice); not carrying the first cause
 *    fails the name_too_long case (a pass that read as complete).
 */
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_predicate.hpp>
#include <catch2/matchers/catch_matchers_vector.hpp>

#include "component_fixture_tree.hpp"
#include "component_walk.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::components;
using namespace yuzu::components::fixture;
using namespace std::chrono_literals;
using T = DirEntry::Type;

namespace {

/// A directory with the given listing. A directory named in a listing but never given one here is
/// one MemTree cannot list: dir_unreadable.
void dir(MemTree& t, const std::string& path, std::vector<DirEntry> entries) {
    t.dirs[path] = std::move(entries);
}

DirEntry D(std::string n) { return {std::move(n), T::dir}; }
DirEntry F(std::string n) { return {std::move(n), T::file}; }

std::vector<std::string> paths(const WalkResult& r) {
    std::vector<std::string> v;
    for (const auto& c : r.candidates)
        v.push_back(c.path);
    return v;
}

/// What a walk finds, without an order the walk does not promise.
/// The matcher owns its list: Catch2's UnorderedEquals keeps a reference to the vector it is given,
/// which a by-value parameter would leave dangling once this function returns.
auto same_paths(std::vector<std::string> want) {
    std::string description = "same paths as " + Catch::Detail::stringify(want);
    return Catch::Matchers::Predicate<std::vector<std::string>>(
        [want = std::move(want)](const std::vector<std::string>& got) {
            return got.size() == want.size() && std::ranges::is_permutation(got, want);
        },
        description);
}

const Candidate& at_path(const WalkResult& r, const std::string& path) {
    const auto it = std::ranges::find(r.candidates, path, &Candidate::path);
    REQUIRE(it != r.candidates.end());
    return *it;
}

WalkResult run(MemTree& fs, const WalkLimits& lim, const std::vector<std::string>& roots,
               std::chrono::milliseconds budget = 1h) {
    auto ops = fs.ops();
    return walk(roots, lim, ops, fs.clock + budget);
}

} // namespace

TEST_CASE("component walk: finds jar, war and ear case-insensitively, with anchors",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/opt", {D("tomcat"), D("kafka"), F("top.JAR"), F("notes.txt"), F("jar")});
    dir(fs, "/opt/tomcat", {D("webapps"), F("boot.Jar")});
    dir(fs, "/opt/tomcat/webapps", {F("a.war"), F("b.EAR"), F("c.warx")});
    dir(fs, "/opt/kafka", {F("k.jar")});

    const auto r = run(fs, {}, {"/opt"});

    CHECK(r.stop == Stop::complete);
    CHECK_THAT(paths(r), same_paths({"/opt/top.JAR", "/opt/tomcat/boot.Jar", "/opt/kafka/k.jar",
                                     "/opt/tomcat/webapps/a.war", "/opt/tomcat/webapps/b.EAR"}));
    // The first path component below the root; a root-level file is its own anchor.
    CHECK(at_path(r, "/opt/top.JAR").anchor_app == "top.JAR");
    CHECK(at_path(r, "/opt/tomcat/boot.Jar").anchor_app == "tomcat");
    CHECK(at_path(r, "/opt/kafka/k.jar").anchor_app == "kafka");
    CHECK(at_path(r, "/opt/tomcat/webapps/a.war").anchor_app == "tomcat");
    CHECK(r.stats.entries == 5 + 2 + 3 + 1);
    CHECK_THAT(fs.listed, same_paths({"/opt", "/opt/tomcat", "/opt/kafka", "/opt/tomcat/webapps"}));
    CHECK(fs.total_opens == 0);
}

TEST_CASE("component walk: joins with '/' and never doubles a trailing one", "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/apps/", {D("x")});
    dir(fs, "/apps/x", {F("a.jar")});

    const auto r = run(fs, {}, {"/apps/"});

    CHECK(r.stop == Stop::complete);
    CHECK(paths(r) == std::vector<std::string>{"/apps/x/a.jar"});
}

TEST_CASE("component walk: multiple roots, empty roots and dot entries", "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/a", {F("1.jar"), F("."), F(".."), D(".."), F("")});
    dir(fs, "/b", {F("2.jar")});

    CHECK(run(fs, {}, {}).stop == Stop::complete);
    const auto r = run(fs, {}, {"/a", "/b"});
    CHECK(r.stop == Stop::complete);
    CHECK(paths(r) == std::vector<std::string>{"/a/1.jar", "/b/2.jar"});
    CHECK(r.stats.entries == 2); // dot entries are not entries
    // Each candidate carries the index of its root: the scan keys an anchor's quota on it.
    REQUIRE(r.candidates.size() == 2);
    CHECK(r.candidates[0].root == 0);
    CHECK(r.candidates[1].root == 1);
}

TEST_CASE("component walk: the entry budget is never exceeded and stops the walk",
          "[runtime][component_walk][components]") {
    MemTree fs;
    std::vector<DirEntry> big;
    for (int i = 0; i < 100; ++i)
        big.push_back(F("f" + std::to_string(i) + ".jar"));
    big.push_back(D("later"));
    dir(fs, "/r", big);
    dir(fs, "/r/later", {F("z.jar")});

    WalkLimits lim;
    lim.max_entries = 40; // smaller than ONE directory
    const auto r = run(fs, lim, {"/r"});

    CHECK(r.stop == Stop::budget_entries);
    CHECK(r.stats.entries == 40);
    CHECK(r.candidates.size() == 40);
    CHECK(fs.listed == std::vector<std::string>{"/r"});

    // A tree of exactly the cap is complete: the cap is a ceiling, not a trigger.
    WalkLimits exact;
    exact.max_entries = 102; // 101 entries in /r + 1 in /r/later
    const auto e = run(fs, exact, {"/r"});
    CHECK(e.stop == Stop::complete);
    CHECK(e.stats.entries == 102);
    exact.max_entries = 101;
    CHECK(run(fs, exact, {"/r"}).stop == Stop::budget_entries);
}

TEST_CASE("component walk: the entry budget spans directories", "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {D("a"), D("b")});
    dir(fs, "/r/a", {F("1.jar"), F("2.jar")});
    dir(fs, "/r/b", {F("3.jar"), F("4.jar")});

    WalkLimits lim;
    lim.max_entries = 5; // /r (2) + /r/a (2) + one of /r/b
    const auto r = run(fs, lim, {"/r"});

    CHECK(r.stop == Stop::budget_entries);
    CHECK(r.stats.entries == 5);
    CHECK(paths(r) == std::vector<std::string>{"/r/a/1.jar", "/r/a/2.jar", "/r/b/3.jar"});
}

TEST_CASE("component walk: the fake clock passing the deadline between directories stops with budget_time",
          "[runtime][component_walk][components]") {
    MemTree fs;
    fs.list_step = 10ms;
    dir(fs, "/r", {D("a"), D("b"), D("c")});
    dir(fs, "/r/a", {F("1.jar")});
    dir(fs, "/r/b", {F("2.jar")});
    dir(fs, "/r/c", {F("3.jar")});

    // /r lists at t=10, /r/a at t=20; before /r/b the clock reads 20 >= 15.
    const auto r = run(fs, {}, {"/r"}, 15ms);

    CHECK(r.stop == Stop::budget_time);
    CHECK(fs.listed == std::vector<std::string>{"/r", "/r/a"});
    CHECK(paths(r).empty()); // /r/a was listed after the deadline: none of its entries is read
}

TEST_CASE("component walk: a deadline that passes as a directory is listed ends the walk before its entries",
          "[runtime][component_walk][components]") {
    MemTree fs;
    fs.list_step = 10ms;
    dir(fs, "/r", {F("1.jar")});

    const auto r = run(fs, {}, {"/r"}, 5ms); // clock is past the deadline once /r is listed

    CHECK(r.stop == Stop::budget_time); // the deadline is checked at every entry: 1.jar was not examined
    CHECK(paths(r).empty());
    CHECK(r.stats.entries == 0);
}

TEST_CASE("component walk: a deadline already passed lists nothing", "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {F("1.jar")});

    const auto r = run(fs, {}, {"/r"}, 0ms);

    CHECK(r.stop == Stop::budget_time);
    CHECK(fs.listed.empty());
}

TEST_CASE("component walk: candidates beyond max_rows end the walk with section_rows and never exceed it",
          "[runtime][component_walk][components]") {
    MemTree fs;
    std::vector<DirEntry> e;
    for (int i = 0; i < 8; ++i)
        e.push_back(F("j" + std::to_string(i) + ".jar"));
    e.push_back(D("later"));
    dir(fs, "/r", e);
    dir(fs, "/r/later", {F("z.jar")});

    WalkLimits lim;
    lim.max_rows = 5;
    const auto r = run(fs, lim, {"/r"});

    CHECK(r.stop == Stop::section_rows);
    CHECK(r.candidates.size() == 5);
    CHECK(fs.listed == std::vector<std::string>{"/r"}); // ended at once

    lim.max_rows = 9; // 8 + the jar in /r/later: exactly the cap is complete
    const auto ok = run(fs, lim, {"/r"});
    CHECK(ok.stop == Stop::complete);
    CHECK(ok.candidates.size() == 9);
}

TEST_CASE("component walk: an anchor past max_rows_per_anchor records anchor_rows and the walk goes on",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {D("big"), D("small")});
    dir(fs, "/r/big", {F("1.jar"), F("2.jar"), F("3.jar"), F("4.jar"), F("5.jar")});
    dir(fs, "/r/small", {F("a.jar"), F("b.jar")});

    WalkLimits lim;
    lim.max_rows_per_anchor = 3;
    const auto r = run(fs, lim, {"/r"});

    CHECK(r.stop == Stop::anchor_rows);
    CHECK(paths(r) == std::vector<std::string>{"/r/big/1.jar", "/r/big/2.jar", "/r/big/3.jar", "/r/small/a.jar",
                                               "/r/small/b.jar"});

    // Exactly the cap is complete.
    lim.max_rows_per_anchor = 5;
    CHECK(run(fs, lim, {"/r"}).stop == Stop::complete);
}

TEST_CASE("component walk: a jar deeper than max_depth is not returned and the result is depth",
          "[runtime][component_walk][components]") {
    MemTree fs;
    // /r (depth 0) / d1 / d2 / d3 / d4
    dir(fs, "/r", {D("d1"), F("shallow.jar")});
    dir(fs, "/r/d1", {D("d2")});
    dir(fs, "/r/d1/d2", {D("d3"), F("ok.jar")});
    dir(fs, "/r/d1/d2/d3", {D("d4"), F("edge.jar")});
    dir(fs, "/r/d1/d2/d3/d4", {F("deep.jar")});

    WalkLimits lim;
    lim.max_depth = 3;
    const auto r = run(fs, lim, {"/r"});

    CHECK(r.stop == Stop::depth);
    CHECK_THAT(paths(r), same_paths({"/r/shallow.jar", "/r/d1/d2/ok.jar", "/r/d1/d2/d3/edge.jar"}));
    CHECK(fs.listed.size() == 4); // d4 (depth 4) was never listed

    lim.max_depth = 4; // the same tree, one level of headroom
    const auto ok = run(fs, lim, {"/r"});
    CHECK(ok.stop == Stop::complete);
    CHECK(ok.candidates.size() == 4);
}

TEST_CASE("component walk: the default depth backstop of 32 reports depth, never complete",
          "[runtime][component_walk][components]") {
    MemTree fs;
    std::string p = "/r";
    for (int i = 1; i <= 33; ++i) {
        dir(fs, p, {D("n")});
        p += "/n";
    }
    dir(fs, p, {F("deep.jar")});

    const auto r = run(fs, {}, {"/r"});

    CHECK(WalkLimits{}.max_depth == 32);
    CHECK(r.stop == Stop::depth);
    CHECK(r.candidates.empty());
}

TEST_CASE("component walk: a directory at max_depth is listed by its whole path and keeps its anchor",
          "[runtime][component_walk][components]") {
    // The queue holds parent indices, not paths; the path of the deepest directory is rebuilt from
    // the whole chain when it is popped.
    MemTree fs;
    std::string p = "/r";
    for (int i = 1; i <= 32; ++i) {
        const std::string name = "n" + std::to_string(i);
        dir(fs, p, {D(name)});
        p += "/" + name;
    }
    dir(fs, p, {F("deep.jar")});

    const auto r = run(fs, {}, {"/r"});

    CHECK(r.stop == Stop::complete);
    CHECK(paths(r) == std::vector<std::string>{p + "/deep.jar"});
    CHECK(r.candidates[0].anchor_app == "n1");
    CHECK(fs.listed.size() == 33); // the root and the 32 levels below it
    CHECK(fs.listed.back() == p);
}

TEST_CASE("component walk: an unlistable directory is dir_unreadable and its siblings are kept",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {D("locked"), D("open"), F("top.jar")}); // /r/locked has no listing
    dir(fs, "/r/open", {F("a.jar")});

    const auto r = run(fs, {}, {"/r"});

    CHECK(r.stop == Stop::dir_unreadable);
    CHECK_THAT(paths(r), same_paths({"/r/top.jar", "/r/open/a.jar"}));
}

TEST_CASE("component walk: an unreadable root is dir_unreadable", "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/ok", {F("a.jar")}); // /gone has no listing

    const auto r = run(fs, {}, {"/gone", "/ok"});

    CHECK(r.stop == Stop::dir_unreadable);
    CHECK(paths(r) == std::vector<std::string>{"/ok/a.jar"});
}

TEST_CASE("component walk: an entry whose name the leg cannot spell is dir_unreadable, never entered or a candidate",
          "[runtime][component_walk][components]") {
    MemTree fs;
    DirEntry bad_jar{"bad.jar", T::file};
    bad_jar.gap = yuzu::shared::file_search::GapCause::name_too_long;
    DirEntry bad_dir{"bad", T::dir};
    bad_dir.gap = yuzu::shared::file_search::GapCause::name_too_long;
    dir(fs, "/r", {bad_jar, bad_dir, D("open"), F("top.jar")});
    dir(fs, "/r/bad", {F("hidden.jar")});
    dir(fs, "/r/open", {F("a.jar")});

    const auto r = run(fs, {}, {"/r"});

    CHECK(r.stop == Stop::dir_unreadable);
    CHECK_THAT(paths(r), same_paths({"/r/top.jar", "/r/open/a.jar"}));
    CHECK_THAT(fs.listed, same_paths({"/r", "/r/open"}));
    CHECK(r.stats.entries == 2 + 1); // an entry the leg cannot spell costs none of the budget
}

TEST_CASE("component walk: a listing over max_dir_entries is dir_truncated and the other roots are intact",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {F("1.jar"), F("2.jar"), F("3.jar"), F("4.jar"), D("sub")});
    dir(fs, "/r/sub", {F("s.jar")});
    dir(fs, "/s", {F("a.jar"), F("b.jar")});

    WalkLimits lim;
    lim.max_dir_entries = 3;
    const auto r = run(fs, lim, {"/r", "/s"});

    CHECK(r.stop == Stop::dir_truncated);
    // A listing over the cap is not walked at all: a part of a directory cannot be told from the whole.
    CHECK(paths(r) == std::vector<std::string>{"/s/a.jar", "/s/b.jar"});
    CHECK(r.stats.entries == 2);

    lim.max_dir_entries = 5; // exactly the directory size is not a cut
    CHECK(run(fs, lim, {"/r"}).stop == Stop::complete);
}

TEST_CASE("component walk: a leg that over-delivers entries is still cut at max_dir_entries",
          "[runtime][component_walk][components]") {
    MemTree fs;
    auto ops = fs.ops();
    ops.list_page = nullptr; // a leg that does not page
    ops.list = [](const std::string&, std::size_t) { // ignores the cap and does not say truncated
        ListResult r;
        r.entries = {F("1.jar"), F("2.jar"), F("3.jar")};
        return r;
    };
    WalkLimits lim;
    lim.max_dir_entries = 2;
    const std::vector<std::string> roots{"/r"};

    const auto r = walk(roots, lim, ops, fs.clock + 1h);

    CHECK(r.stop == Stop::dir_truncated);
    CHECK(r.candidates.empty()); // none of the over-delivered listing is read
}

TEST_CASE("component walk: links, network mounts and other entries are counted and never listed",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {{"l1", T::link}, {"l2.jar", T::link}, {"nfs", T::network_mount}, {"smb", T::network_mount},
                  {"smb2", T::network_mount}, {"dev", T::other}, {"ok", T::dir}});
    dir(fs, "/r/ok", {F("a.jar")});
    dir(fs, "/r/l1", {F("hidden.jar")});
    dir(fs, "/r/nfs", {F("hidden.jar")});
    dir(fs, "/r/dev", {F("hidden.jar")});

    const auto r = run(fs, {}, {"/r"});

    CHECK(r.stop == Stop::complete); // counted skips are deliberate, not a gap
    CHECK(r.stats.links_skipped == 2);
    CHECK(r.stats.mounts_skipped == 3);
    CHECK(paths(r) == std::vector<std::string>{"/r/ok/a.jar"});
    CHECK(fs.listed == std::vector<std::string>{"/r", "/r/ok"});
    CHECK(r.stats.entries == 7 + 1);
}

TEST_CASE("component walk: no directory is excluded by name, whatever it is called",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/opt", {D("System"), D("Windows"), D("System32"), D("app")});
    dir(fs, "/opt/System", {F("bundle.jar")});
    dir(fs, "/opt/Windows", {F("w.jar")});
    dir(fs, "/opt/System32", {F("s.jar")});
    dir(fs, "/opt/app", {F("a.jar")});

    const auto r = run(fs, {}, {"/opt"});

    CHECK(r.stop == Stop::complete);
    CHECK_THAT(paths(r), same_paths({"/opt/System/bundle.jar", "/opt/Windows/w.jar", "/opt/System32/s.jar",
                                     "/opt/app/a.jar"}));
    CHECK_THAT(fs.listed, same_paths({"/opt", "/opt/System", "/opt/Windows", "/opt/System32", "/opt/app"}));
}

TEST_CASE("component walk: the first cause recorded is the one reported", "[runtime][component_walk][components]") {
    SECTION("depth, then an unreadable directory, then an anchor cap") {
        MemTree fs;
        dir(fs, "/r", {D("a"), D("bad"), D("c")});
        dir(fs, "/r/a", {D("b")}); // listing /r/a (the 2nd list call) records depth first
        dir(fs, "/r/c", {F("1.jar"), F("2.jar")}); // /r/bad has no listing: recorded second
        WalkLimits lim;
        lim.max_depth = 1;
        lim.max_rows_per_anchor = 1;

        const auto r = run(fs, lim, {"/r"});

        CHECK(r.stop == Stop::depth);
        CHECK(paths(r) == std::vector<std::string>{"/r/c/1.jar"}); // later causes did not stop the walk
    }
    SECTION("an earlier cause is kept when a budget then ends the walk at once") {
        MemTree fs;
        dir(fs, "/r", {D("bad"), D("x"), D("y")});
        dir(fs, "/r/x", {F("1.jar"), F("2.jar"), F("3.jar")});
        dir(fs, "/r/y", {F("never.jar")}); // /r/bad has no listing
        WalkLimits lim;
        lim.max_entries = 5; // spent before /r/y, whichever order the walk takes the directories in

        const auto r = run(fs, lim, {"/r"});

        CHECK(r.stop == Stop::dir_unreadable);
        CHECK(r.stats.entries == 5);
        CHECK(std::ranges::find(fs.listed, "/r/y") == fs.listed.end()); // never listed
        CHECK(!paths(r).empty());
        for (const auto& path : paths(r))
            CHECK(path.starts_with("/r/x/")); // only /r/x holds a candidate that can be reached
    }
    SECTION("a budget as the first cause is reported and ends the walk") {
        MemTree fs;
        dir(fs, "/r", {D("a"), D("b"), D("c")});
        dir(fs, "/r/a", {F("1.jar")});
        dir(fs, "/r/b", {F("2.jar"), F("3.jar")});
        dir(fs, "/r/c", {F("4.jar")});
        WalkLimits lim;
        lim.max_entries = 5; // /r (3) + /r/a (1) + 2.jar; 3.jar is over

        const auto r = run(fs, lim, {"/r"});

        CHECK(r.stop == Stop::budget_entries);
        CHECK(r.stats.entries == 5);
        CHECK(fs.listed == std::vector<std::string>{"/r", "/r/a", "/r/b"}); // /r/c never listed
    }
}

TEST_CASE("component walk: to_token covers every Stop value", "[runtime][component_walk][components]") {
    const std::vector<std::pair<Stop, std::string_view>> all{
        {Stop::complete, "complete"},
        {Stop::budget_entries, "budget_entries"},
        {Stop::budget_time, "budget_time"},
        {Stop::anchor_rows, "anchor_rows"},
        {Stop::section_rows, "section_rows"},
        {Stop::depth, "depth"},
        {Stop::dir_unreadable, "dir_unreadable"},
        {Stop::dir_truncated, "dir_truncated"},
        {Stop::other_device, "other_device"},
        {Stop::memory_cap, "memory_cap"},
        {Stop::budget_row_bytes, "budget_row_bytes"},
        {Stop::archive_unenumerated, "archive_unenumerated"},
        {Stop::archive_changed, "archive_changed"},
        {Stop::dir_changed, "dir_changed"},
        {Stop::slice_end, "slice_end"},
        {Stop::device_busy, "device_busy"},
    };
    std::set<std::string_view> seen;
    for (const auto& [s, tok] : all) {
        CHECK(to_token(s) == tok);
        seen.insert(to_token(s));
    }
    CHECK(seen.size() == all.size());
    // device_busy is the last enumerator: a value appended after it is not in the list above.
    CHECK(static_cast<std::size_t>(Stop::device_busy) + 1 == all.size());
}

TEST_CASE("component walk: default limits are the roadmap values", "[runtime][component_walk][components]") {
    const WalkLimits l;
    CHECK(l.max_entries == 2000000);
    CHECK(l.max_wall == 45s);
    CHECK(l.max_rows_per_anchor == 3000);
    CHECK(l.max_rows == 20000);
    CHECK(l.max_depth == 32);
    CHECK(l.max_dir_entries == 50000);
    CHECK(l.max_row_bytes == 8u * 1024 * 1024);
}

TEST_CASE("component walk: the default policy is the Java scan's; a policy changes what is a candidate and what is entered",
          "[runtime][component_walk][components]") {
    const auto build = [](MemTree& fs) {
        dir(fs, "/opt", {D("app"), D("Cellar"), F("libtop.so.1"), F("a.jar")});
        dir(fs, "/opt/app", {F("libx.so"), F("b.war"), F("libx.dylib")});
        dir(fs, "/opt/Cellar", {F("libhidden.so.1"), F("c.jar")});
    };

    SECTION("an explicit default policy gives the same result as none") {
        MemTree a, b;
        build(a);
        build(b);
        auto oa = a.ops();
        auto ob = b.ops();
        const auto implicit = walk(std::vector<std::string>{"/opt"}, {}, oa, a.clock + 1h);
        const auto explicit_default = walk(std::vector<std::string>{"/opt"}, {}, ob, b.clock + 1h, WalkPolicy{});
        CHECK(paths(implicit) == paths(explicit_default));
        CHECK_THAT(paths(implicit), same_paths({"/opt/a.jar", "/opt/app/b.war", "/opt/Cellar/c.jar"}));
        CHECK(implicit.stop == Stop::complete);
        CHECK(implicit.stats.dirs_excluded == 0);
        CHECK(explicit_default.stats.entries == implicit.stats.entries);
    }
    SECTION("a candidate predicate replaces the Java names") {
        MemTree fs;
        build(fs);
        WalkPolicy p;
        p.is_candidate = [](std::string_view leaf) { return leaf.ends_with(".so") || leaf.find(".so.") != std::string_view::npos; };
        auto ops = fs.ops();
        const auto r = walk(std::vector<std::string>{"/opt"}, {}, ops, fs.clock + 1h, p);
        CHECK_THAT(paths(r), same_paths({"/opt/libtop.so.1", "/opt/app/libx.so", "/opt/Cellar/libhidden.so.1"}));
        CHECK(r.stop == Stop::complete);
    }
    SECTION("skip_dir keeps the walk out of a directory by full path and counts it") {
        MemTree fs;
        build(fs);
        WalkPolicy p;
        p.skip_dir = [](const std::string& d) { return d == "/opt/Cellar"; };
        auto ops = fs.ops();
        const auto r = walk(std::vector<std::string>{"/opt"}, {}, ops, fs.clock + 1h, p);
        CHECK(paths(r) == std::vector<std::string>{"/opt/a.jar", "/opt/app/b.war"});
        CHECK(r.stats.dirs_excluded == 1);
        CHECK(r.stop == Stop::complete); // the exclusion is reported by the scan's token, not a stop cause
        CHECK(std::ranges::find(fs.listed, "/opt/Cellar") == fs.listed.end());
        CHECK(r.stats.entries == 4 + 3); // the excluded directory is one entry; nothing inside it was seen
    }
    SECTION("skip_dir matches the whole path: a same-named directory elsewhere is walked") {
        MemTree fs;
        dir(fs, "/opt", {D("Cellar"), D("app")});
        dir(fs, "/opt/Cellar", {F("x.jar")});
        dir(fs, "/opt/app", {D("Cellar")});
        dir(fs, "/opt/app/Cellar", {F("y.jar")});
        WalkPolicy p;
        p.skip_dir = [](const std::string& d) { return d == "/opt/Cellar"; };
        auto ops = fs.ops();
        const auto r = walk(std::vector<std::string>{"/opt"}, {}, ops, fs.clock + 1h, p);
        CHECK(paths(r) == std::vector<std::string>{"/opt/app/Cellar/y.jar"});
        CHECK(r.stats.dirs_excluded == 1);
    }
}

TEST_CASE("component walk: every Stop reports its one fixed token",
          "[runtime][component_walk][components]") {
    const std::pair<Stop, std::string_view> table[] = {
        {Stop::complete, "complete"},
        {Stop::budget_entries, "budget_entries"},
        {Stop::budget_time, "budget_time"},
        {Stop::anchor_rows, "anchor_rows"},
        {Stop::section_rows, "section_rows"},
        {Stop::depth, "depth"},
        {Stop::dir_unreadable, "dir_unreadable"},
        {Stop::dir_truncated, "dir_truncated"},
        {Stop::other_device, "other_device"},
        {Stop::memory_cap, "memory_cap"},
        {Stop::budget_row_bytes, "budget_row_bytes"},
        {Stop::archive_unenumerated, "archive_unenumerated"},
        {Stop::archive_changed, "archive_changed"},
        {Stop::dir_changed, "dir_changed"},
        {Stop::slice_end, "slice_end"},
        {Stop::device_busy, "device_busy"},
    };
    for (const auto& [stop, token] : table)
        CHECK(to_token(stop) == token);
}

TEST_CASE("component walk: every gap cause the ordered walk reports has one rule",
          "[runtime][component_walk][components]") {
    using Cause = yuzu::shared::file_search::GapCause;
    using Where = GapRule::Where;
    const std::array<Cause, 18> all{Cause::depth,         Cause::dir_unreadable,   Cause::dir_truncated,
                                    Cause::other_device,  Cause::network_mount,    Cause::memory_cap,
                                    Cause::permission_denied, Cause::dataless,     Cause::private_namespace,
                                    Cause::name_too_long, Cause::match_cap,        Cause::reparse_unknown,
                                    Cause::version_unreadable, Cause::hash_unreadable, Cause::hash_too_large,
                                    Cause::hash_timed_out,     Cause::hash_busy,       Cause::reserved};
    for (const Cause c : all) {
        const GapRule r = gap_rule(c);
        INFO("cause " << static_cast<int>(c));
        // A gap hides rows: only a count-only rule (the mount, counted on its own) may record nothing.
        CHECK((r.where == Where::count_only) == (r.stop == Stop::complete));
        CHECK((c == Cause::network_mount) == (r.where == Where::count_only));
    }
    CHECK(gap_rule(Cause::depth).stop == Stop::depth);
    CHECK(gap_rule(Cause::permission_denied).stop == Stop::dir_unreadable);
    CHECK(gap_rule(Cause::dir_truncated).stop == Stop::dir_truncated);
    CHECK(gap_rule(Cause::other_device).stop == Stop::other_device);
    CHECK(gap_rule(Cause::memory_cap).stop == Stop::memory_cap);
    // A name the walk could not place is a fault of the directory above it.
    CHECK(gap_rule(Cause::name_too_long).where == Where::parent);
    CHECK(gap_rule(Cause::dir_unreadable).where == Where::directory);
}

TEST_CASE("component walk: walk_order_before is the order walk_ordered visits entries in",
          "[runtime][component_walk][components]") {
    MemTree fs;
    // "a" is a directory, "a-b" a file whose name sorts between "a" and the slash of "a/x" as text.
    dir(fs, "/r", {D("b"), F("a-b"), D("a"), F("A"), F("a.jar"), D("a0")});
    dir(fs, "/r/a", {F("x"), D("m"), F("Z")});
    dir(fs, "/r/a/m", {F("1")});
    dir(fs, "/r/a0", {F("y")});
    dir(fs, "/r/b", {F("c"), F("b")});

    std::vector<std::string> visited;
    auto ops = fs.ops();
    const auto walked =
        walk_ordered("/r", {}, yuzu::shared::fs_walk::WalkLimits{}, ops, fs.clock + 1h,
                     [&visited](const std::string& dir_path, const DirEntry& e, std::uint64_t) {
                         visited.push_back(walk_detail::join(dir_path, e.name));
                         return true;
                     });
    REQUIRE(walked.stop == yuzu::shared::fs_walk::Stop::complete);
    REQUIRE(visited.size() == 13);
    // A byte comparison of the whole strings would put "/r/a-b" before "/r/a/Z".
    CHECK_FALSE(walk_order_before("/r/a-b", "/r/a/Z"));
    CHECK(walk_order_before("/r/a/Z", "/r/a-b"));
    for (std::size_t i = 0; i < visited.size(); ++i)
        for (std::size_t j = 0; j < visited.size(); ++j)
            CHECK(walk_order_before(visited[i], visited[j]) == (i < j));
    // A directory comes before its content, and a path is not before itself.
    CHECK(walk_order_before("/r/a", "/r/a/x"));
    CHECK_FALSE(walk_order_before("/r/a", "/r/a"));
    CHECK_FALSE(walk_order_before("/r/a/x", "/r/a"));
}

TEST_CASE("component walk: kinds_at names the kinds searching a path, from the roots alone",
          "[runtime][component_walk][components]") {
    using walk_kinds_detail::kNone;
    using walk_kinds_detail::Rules;
    const std::vector<std::string> outer{"/r"};
    const std::vector<std::string> nested{"/r/a"};
    WalkPolicy pruned;
    pruned.skip_dir = [](const std::string& d) { return d == "/r/skip"; };
    std::array<KindWalk, 3> kinds{KindWalk{outer, pruned}, KindWalk{nested}, KindWalk{outer}};
    kinds[2].max_depth = 1;
    Rules rules(kinds, {});
    const auto top = rules.root_ids.at("/r");

    SECTION("the root itself: each kind with a root there, at depth 0") {
        const auto chain = rules.kinds_at(top, "/r");
        REQUIRE(chain.size() == 1);
        CHECK(chain[0][0].root == 0);
        CHECK(chain[0][1].root == kNone);
        CHECK(chain[0][2].root == 0);
    }
    SECTION("a nested root activates its kind there, at depth 0 and with no anchor") {
        const auto chain = rules.kinds_at(top, "/r/a/deep/er");
        REQUIRE(chain.size() == 4);
        CHECK(chain[1][0].depth == 1);
        CHECK(chain[1][0].anchor == 1); // the depth-1 directory under /r
        CHECK(chain[1][1].root == 0);   // python's root /r/a starts here
        CHECK(chain[1][1].depth == 0);
        CHECK(chain[1][1].anchor == kNone);
        CHECK(chain[3][1].depth == 2);
        CHECK(chain[3][1].anchor == 2); // anchored below its own root, not below /r
        CHECK(chain[3][0].anchor == 1);
    }
    SECTION("a skip_dir and a depth limit end a kind's part, and only that kind's") {
        const auto skipped = rules.kinds_at(top, "/r/skip/x");
        CHECK(skipped[1][0].root == kNone);
        CHECK(skipped[2][0].root == kNone);
        CHECK(skipped[2][2].root == kNone); // depth 1 is the third kind's last listed level
        CHECK(skipped[1][2].root == 0);
        const auto deep = rules.kinds_at(top, "/r/q/w");
        CHECK(deep[1][2].root == 0);
        CHECK(deep[2][2].root == kNone);
        CHECK(deep[2][0].root == 0);
    }
}

// ---- the shared walk over the ordered walker: what a gap means for each kind ----

namespace {

SharedWalkResult run_kinds(MemTree& fs, std::span<const KindWalk> kinds,
                           std::vector<std::string>* found = nullptr,
                           std::size_t max_retained = kMaxOrderedRetainedBytes) {
    auto ops = fs.ops();
    return walk_kinds(
        kinds, {}, 400000, 50000, ops, fs.clock + 1h,
        [found](std::size_t, Candidate&& c) {
            if (found != nullptr)
                found->push_back(c.path);
            return SinkVerdict::more;
        },
        max_retained);
}

} // namespace

TEST_CASE("component walk: a gap below a nested root is a cause for the nested kind and the kind above it",
          "[runtime][component_walk][components]") {
    const std::vector<std::string> outer{"/r"};
    const std::vector<std::string> nested{"/r/a"};
    const std::array<KindWalk, 2> kinds{KindWalk{outer}, KindWalk{nested}};
    MemTree fs;
    dir(fs, "/r", {D("a"), D("locked"), F("x.jar")}); // /r/locked has no listing
    dir(fs, "/r/a", {D("deep"), F("p.jar")});         // nor has /r/a/deep

    SECTION("inside the nested root: both kinds") {
        const auto r = run_kinds(fs, kinds);
        CHECK(r.kinds[0].stop == Stop::dir_unreadable);
        CHECK(r.kinds[1].stop == Stop::dir_unreadable);
    }
    SECTION("outside it: only the kind above") {
        dir(fs, "/r/a/deep", {F("q.jar")});
        std::vector<std::string> found;
        const auto r = run_kinds(fs, kinds, &found);
        CHECK(r.kinds[0].stop == Stop::dir_unreadable);
        CHECK(r.kinds[1].stop == Stop::complete);
        CHECK_THAT(found, same_paths({"/r/x.jar", "/r/a/p.jar", "/r/a/p.jar", "/r/a/deep/q.jar", "/r/a/deep/q.jar"}));
    }
}

TEST_CASE("component walk: a listing past the memory bound is memory_cap for the kinds there, and the walk goes on",
          "[runtime][component_walk][components]") {
    const std::vector<std::string> roots{"/r"};
    const std::array<KindWalk, 1> kinds{KindWalk{roots}};
    MemTree fs;
    std::vector<DirEntry> many;
    for (int i = 0; i < 20; ++i)
        many.push_back(F("f" + std::to_string(i) + ".jar"));
    dir(fs, "/r", {D("big"), D("small")});
    dir(fs, "/r/big", many);
    dir(fs, "/r/small", {F("s.jar")});
    // The root, two names, and room for a few entries more: /r/small fits, /r/big does not.
    const std::size_t bound = 6 * sizeof(DirEntry) + 100;

    std::vector<std::string> found;
    const auto r = run_kinds(fs, kinds, &found, bound);

    CHECK(r.kinds[0].stop == Stop::memory_cap);
    CHECK(r.shared_stop == Stop::complete);
    CHECK(found == std::vector<std::string>{"/r/small/s.jar"});
}

TEST_CASE("component walk: gaps past the walker's list leave no kind complete",
          "[runtime][component_walk][components]") {
    const std::vector<std::string> unreadable{"/r"};
    const std::vector<std::string> clean{"/p"};
    const std::array<KindWalk, 2> kinds{KindWalk{unreadable}, KindWalk{clean}};
    MemTree fs;
    std::vector<DirEntry> locked; // none has a listing
    for (std::size_t i = 0; i <= kMaxOrderedGaps; ++i)
        locked.push_back(D("d" + std::to_string(i)));
    dir(fs, "/r", locked);
    dir(fs, "/p", {F("p.jar")});

    const auto r = run_kinds(fs, kinds);

    CHECK(r.kinds[0].stop == Stop::dir_unreadable);
    // The places of the gaps past the list are not kept, so the second kind cannot be told clear of them.
    CHECK(r.kinds[1].stop == Stop::dir_unreadable);
}

TEST_CASE("component walk: one slice reports at most kMaxOrderedGaps places over all its roots and counts the rest",
          "[runtime][component_walk][components]") {
    // Two roots, each with fewer unreadable directories than the walker's own list takes, together with more.
    const std::size_t per_root = kMaxOrderedGaps / 2 + 100;
    const std::vector<std::string> first{"/r"};
    const std::vector<std::string> second{"/s"};
    const std::vector<std::string> clean{"/p"};
    const std::array<KindWalk, 3> kinds{KindWalk{first}, KindWalk{second}, KindWalk{clean}};
    MemTree fs;
    for (const char* root : {"/r", "/s"}) {
        std::vector<DirEntry> locked; // none has a listing
        for (std::size_t i = 0; i < per_root; ++i)
            locked.push_back(D("d" + std::to_string(i)));
        dir(fs, root, locked);
    }
    dir(fs, "/p", {F("p.jar")});

    const auto r = run_kinds(fs, kinds);

    CHECK(r.gaps.size() == kMaxOrderedGaps);
    CHECK(r.gaps_dropped == 2 * per_root - kMaxOrderedGaps);
    // The kinds were told of every place, so the one that read neither root is the only one that reads complete.
    CHECK(r.kinds[0].stop == Stop::dir_unreadable);
    CHECK(r.kinds[1].stop == Stop::dir_unreadable);
    CHECK(r.kinds[2].stop == Stop::complete);
}

// ---- large directories are walked in pages, and the deadline holds inside a listing ----

namespace {

/// The leg's page with the identity a paging leg reports: one directory id, and the device of the
/// directory (`dev_of` answers for each).
void with_identity(FsOps& ops, std::function<std::uint64_t(const std::string&)> dev_of = {}) {
    ops.list_page = [inner = ops.list_page, dev_of](const std::string& d, const yuzu::shared::fs_walk::ListFloor& f,
                                                    std::size_t cap, const std::function<bool()>& stop) {
        ListResult r = inner(d, f, cap, stop);
        if (!r.error) {
            r.file_id = 5;
            r.dev = dev_of ? dev_of(d) : 1;
        }
        return r;
    };
}

std::vector<DirEntry> jars(int n) {
    std::vector<DirEntry> v;
    for (int i = 0; i < n; ++i)
        v.push_back(F("j" + std::to_string(i) + ".jar"));
    return v;
}

} // namespace

TEST_CASE("component walk: a directory over max_dir_entries is walked in pages to its end",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", jars(7));
    auto ops = fs.ops();
    with_identity(ops);
    WalkLimits lim;
    lim.max_dir_entries = 3;
    const std::vector<std::string> roots{"/r"};

    const auto r = walk(roots, lim, ops, fs.clock + 1h);

    CHECK(r.stop == Stop::complete);
    CHECK(r.candidates.size() == 7);
    CHECK(r.stats.entries == 7);
    CHECK(fs.page_calls.size() == 3); // 3 + 3 + 1
}

TEST_CASE("component walk: a directory a leg cannot page past the cap is dir_truncated and none of it is read",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", jars(7)); // MemTree's pages carry no identity
    dir(fs, "/s", jars(2));
    auto ops = fs.ops();
    WalkLimits lim;
    lim.max_dir_entries = 3;
    const std::vector<std::string> roots{"/r", "/s"};

    const auto r = walk(roots, lim, ops, fs.clock + 1h);

    CHECK(r.stop == Stop::dir_truncated);
    CHECK(r.candidates.size() == 2); // /s only
}

TEST_CASE("component walk: a deadline inside a listing ends the walk with the pages read so far kept",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", jars(7));
    auto ops = fs.ops();
    with_identity(ops);
    // Each page costs 10 ms and asks the stop hook once, as a leg does while it reads.
    ops.list_page = [&fs, inner = ops.list_page](const std::string& d, const yuzu::shared::fs_walk::ListFloor& f,
                                                 std::size_t cap, const std::function<bool()>& stop) {
        fs.clock += 10ms;
        if (stop && stop())
            return yuzu::shared::fs_walk::interrupted_page();
        return inner(d, f, cap, stop);
    };
    WalkLimits lim;
    lim.max_dir_entries = 3;
    const std::vector<std::string> roots{"/r"};

    const auto r = walk(roots, lim, ops, fs.clock + 15ms);

    CHECK(r.stop == Stop::budget_time);
    CHECK(r.candidates.size() == 3); // the first page; the second was cut at 20 ms
}

TEST_CASE("component walk: a paged directory on another device under a fixed root is walked to its end",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {D("mnt")});
    dir(fs, "/r/mnt", jars(5)); // a mount inside the root: the roots are fixed and it is walked
    auto ops = fs.ops();
    with_identity(ops, [](const std::string& d) { return d == "/r" ? 1U : 2U; });
    WalkLimits lim;
    lim.max_dir_entries = 2;
    const std::vector<std::string> roots{"/r"};

    const auto r = walk(roots, lim, ops, fs.clock + 1h);

    CHECK(r.stop == Stop::complete);
    CHECK(r.candidates.size() == 5);
}

TEST_CASE("component walk: what the walk holds is bounded by the path and the listing bound, not by the tree",
          "[runtime][component_walk][components]") {
    MemTree fs;
    // A chain far deeper than the walker enters, and a wide directory at the foot of its first levels.
    std::string path = "/r";
    for (int i = 0; i < 80; ++i) {
        dir(fs, path, {D("d")});
        path += "/d";
    }
    dir(fs, path, {F("deep.jar")});
    std::vector<DirEntry> wide;
    for (int i = 0; i < 600; ++i)
        wide.push_back(F("w" + std::to_string(i) + ".jar"));
    dir(fs, "/w", wide);
    const std::vector<std::string> roots{"/r", "/w"};
    const std::array<KindWalk, 1> kinds{KindWalk{roots}};

    std::vector<std::string> found;
    const auto r = run_kinds(fs, kinds, &found);

    // The walker enters at most kMaxPositionDepth directories below a root; the kind itself stops at 32.
    CHECK(r.frames_peak <= yuzu::shared::file_search::kMaxPositionDepth + 1);
    CHECK(r.kinds[0].stop == Stop::depth);
    CHECK(found.size() == 600);
    // The listings held are the wide directory's alone: bounded by what one directory costs, not by the entries seen.
    CHECK(r.retained_bytes_peak > 0);
    CHECK(r.retained_bytes_peak <= 600 * (sizeof(DirEntry) + 8) + 4096);
    CHECK(r.entries == 33 + 600); // 33 directory entries down the chain (the last is cut at depth 32), and the wide one
}

// ---- one pass cut into slices (SliceState) ----

namespace {

/// What a pass cut into slices of `per_slice` entries found, in order, and its verdict.
struct SlicedRun {
    std::vector<Candidate> found;
    Stop stop{Stop::complete};
    std::size_t slices{0};
    bool every_slice_advanced{true};
};

SlicedRun run_sliced(MemTree& fs, const WalkLimits& lim, const std::vector<std::string>& roots, std::size_t per_slice,
                     const FsOps* ops_in = nullptr, const std::function<void(std::size_t)>& between = {},
                     const std::function<SinkVerdict(const Candidate&)>& judge = {}) {
    const FsOps ops = ops_in != nullptr ? *ops_in : fs.ops();
    const KindWalk one{roots, WalkPolicy{}, lim.max_depth, lim.max_rows_per_anchor, lim.max_rows, {}};
    SlicedRun run;
    SliceState state;
    do {
        state.more = false;
        const SharedWalkResult r =
            walk_kinds({&one, 1}, {}, per_slice, lim.max_dir_entries, ops, fs.clock + 1h,
                       [&run, &judge](std::size_t, Candidate&& c) {
                           if (judge)
                               if (const SinkVerdict v = judge(c); v != SinkVerdict::more)
                                   return v;
                           run.found.push_back(std::move(c));
                           return SinkVerdict::more;
                       },
                       kMaxOrderedRetainedBytes, &state);
        REQUIRE_FALSE(state.bad_resume);
        run.stop = r.kinds[0].stop;
        ++run.slices;
        if (state.more) {
            run.every_slice_advanced = run.every_slice_advanced && state.advanced;
            state.resume = std::move(state.next);
            if (between)
                between(run.slices);
        }
        REQUIRE(run.slices < 500); // a pass that does not end is a failure, not a hang
    } while (state.more);
    return run;
}

bool same_candidates(const std::vector<Candidate>& a, const std::vector<Candidate>& b) {
    return std::ranges::equal(a, b, [](const Candidate& x, const Candidate& y) {
        return x.path == y.path && x.anchor_app == y.anchor_app && x.root == y.root;
    });
}

MemTree sliced_tree() {
    MemTree fs;
    dir(fs, "/opt", {D("app1"), D("app2"), F("top.jar"), F("notes.txt")});
    dir(fs, "/opt/app1", {F("1.jar"), D("lib"), F("2.jar")});
    dir(fs, "/opt/app1/lib", {F("3.jar"), D("deep")});
    dir(fs, "/opt/app1/lib/deep", {F("4.jar")});
    dir(fs, "/opt/app2", {F("5.jar"), F("readme.txt"), D("empty")});
    dir(fs, "/opt/app2/empty", {});
    fs.add_link("/opt/app2/ln");
    return fs;
}

} // namespace

TEST_CASE("component walk: a pass cut into slices finds what one walk finds, in the same order",
          "[runtime][component_walk][components]") {
    MemTree fs = sliced_tree();
    const auto whole = run_sliced(fs, {}, {"/opt"}, 1000000);
    REQUIRE(whole.slices == 1);
    REQUIRE(whole.found.size() == 6);
    CHECK(whole.stop == Stop::complete);

    for (const std::size_t per_slice : {1u, 2u, 3u, 4u, 7u, 11u}) {
        INFO("entries per slice " << per_slice);
        const auto cut = run_sliced(fs, {}, {"/opt"}, per_slice);
        CHECK(cut.slices > 1);
        CHECK(cut.every_slice_advanced);
        CHECK(cut.stop == whole.stop);
        CHECK(same_candidates(cut.found, whole.found));
    }
}

TEST_CASE("component walk: a slice ends with no cause recorded for any kind, and the pass is not complete until it ends",
          "[runtime][component_walk][components]") {
    MemTree fs = sliced_tree();
    const std::vector<std::string> roots{"/opt"};
    const KindWalk one{roots};
    SliceState state;
    const auto ops = fs.ops();
    const auto r = walk_kinds({&one, 1}, {}, 3, 50000, ops, fs.clock + 1h,
                              [](std::size_t, Candidate&&) { return SinkVerdict::more; },
                              kMaxOrderedRetainedBytes, &state);
    CHECK(state.more);
    CHECK(r.shared_stop == Stop::budget_entries);
    CHECK(r.kinds[0].stop == Stop::complete);
    CHECK(state.work_left[0]);
    CHECK(state.next.carry.kind_count == 1);
    CHECK(state.next.carry.kinds[0].open);
}

TEST_CASE("component walk: the row count of an application folder continues across a cut",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {D("app")});
    dir(fs, "/r/app", {F("1.jar"), F("2.jar"), D("sub"), F("6.jar")});
    dir(fs, "/r/app/sub", {F("3.jar"), F("4.jar"), F("5.jar")});
    WalkLimits lim;
    lim.max_rows_per_anchor = 3;

    const auto whole = run_sliced(fs, lim, {"/r"}, 1000000);
    CHECK(whole.found.size() == 3);
    CHECK(whole.stop == Stop::anchor_rows);

    for (const std::size_t per_slice : {1u, 2u, 3u, 5u}) {
        INFO("entries per slice " << per_slice);
        const auto cut = run_sliced(fs, lim, {"/r"}, per_slice);
        CHECK(same_candidates(cut.found, whole.found));
        CHECK(cut.stop == Stop::anchor_rows);
    }
}

TEST_CASE("component walk: a root a slice has begun is not walked again by the next",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {D("app"), F("a.jar")});
    dir(fs, "/r/app", {F("b.jar"), D("sub")});
    dir(fs, "/r/app/sub", {F("c.jar")});
    const std::vector<std::string> roots{"/r", "/r/app"};

    const auto whole = run_sliced(fs, {}, roots, 1000000);
    REQUIRE(whole.found.size() == 3);
    for (const std::size_t per_slice : {1u, 2u, 3u}) {
        INFO("entries per slice " << per_slice);
        const auto cut = run_sliced(fs, {}, roots, per_slice);
        CHECK(same_candidates(cut.found, whole.found));
        CHECK(cut.stop == whole.stop);
    }
}

TEST_CASE("component walk: a directory that reports no identity does not restart the walk at every slice",
          "[runtime][component_walk][components]") {
    MemTree fs = sliced_tree();
    const auto whole = run_sliced(fs, {}, {"/opt"}, 1000000);

    // A leg that reports an identity and keeps it, and one that reports none, cut at every entry.
    auto ops = fs.ops();
    const auto with_ids = [&ops](const std::string& d) {
        return static_cast<std::uint64_t>(std::hash<std::string>{}(d) | 1);
    };
    FsOps stable = ops;
    stable.list = [&](const std::string& d, std::size_t cap) {
        auto r = ops.list(d, cap);
        r.file_id = with_ids(d);
        return r;
    };
    stable.list_page = [&](const std::string& d, const yuzu::shared::fs_walk::ListFloor& f, std::size_t cap,
                           const std::function<bool()>& stop) {
        auto r = ops.list_page(d, f, cap, stop);
        r.file_id = with_ids(d);
        return r;
    };
    for (const FsOps* leg : {&ops, &stable}) {
        const auto cut = run_sliced(fs, {}, {"/opt"}, 1, leg);
        CHECK(same_candidates(cut.found, whole.found));
        CHECK(cut.stop == Stop::complete);
        CHECK(cut.every_slice_advanced);
    }
}

TEST_CASE("component walk: a name the walk cannot hold is a gap, the kind reads as not complete to the end, and the position advances",
          "[runtime][component_walk][components]") {
    MemTree fs;
    // The overlong name sorts first: it is met in the first slice only, and the cause must reach the last.
    dir(fs, "/r", {F(std::string(800, '0')), F("A.jar"), F("B.jar"), F("C.jar")});

    const auto whole = run_sliced(fs, {}, {"/r"}, 1000000);
    CHECK(whole.stop == Stop::dir_unreadable);
    CHECK(whole.found.size() == 3);

    const auto cut = run_sliced(fs, {}, {"/r"}, 1);
    CHECK(cut.slices > 1);
    CHECK(cut.every_slice_advanced);
    CHECK(cut.stop == Stop::dir_unreadable);
    CHECK(same_candidates(cut.found, whole.found));
}

TEST_CASE("component walk: a resume that does not fit the plan walks nothing", "[runtime][component_walk][components]") {
    MemTree fs = sliced_tree();
    const std::vector<std::string> roots{"/opt"};
    const KindWalk one{roots};
    const auto ops = fs.ops();
    const CandidateSink none = [](std::size_t, Candidate&&) { return SinkVerdict::more; };
    SliceState first;
    (void)walk_kinds({&one, 1}, {}, 3, 50000, ops, fs.clock + 1h, none, kMaxOrderedRetainedBytes, &first);
    REQUIRE(first.more);

    const auto refused = [&](auto&& alter) {
        SliceState s;
        s.resume = first.next;
        alter(s.resume->carry);
        fs.listed.clear();
        (void)walk_kinds({&one, 1}, {}, 3, 50000, ops, fs.clock + 1h, none, kMaxOrderedRetainedBytes, &s);
        CHECK(s.bad_resume);
        CHECK_FALSE(s.more);
        CHECK(fs.listed.empty());
    };
    refused([](WalkCarry& c) { c.kind_count = 2; });
    refused([](WalkCarry& c) { c.started.push_back(true); });
    refused([](WalkCarry& c) { c.order_pos = 5; });
    refused([](WalkCarry& c) { c.started.assign(c.started.size(), false); });
}

TEST_CASE("component walk: a file the sink did not read is read again by the next slice, not lost",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {F("A.jar"), F("B.jar"), F("C.jar")});

    // The deadline passes while B.jar is read, once: its row is not kept, and the walker has counted it done.
    bool refused = false;
    const auto judge = [&refused](const Candidate& c) {
        if (c.path == "/r/B.jar" && !refused) {
            refused = true;
            return SinkVerdict::stop_time;
        }
        return SinkVerdict::more;
    };
    const auto run = run_sliced(fs, {}, {"/r"}, 1000000, nullptr, {}, judge);
    CHECK(run.slices == 2);
    CHECK(run.every_slice_advanced);
    CHECK(run.stop == Stop::complete);
    CHECK(paths(WalkResult{run.found, {}, {}}) == std::vector<std::string>{"/r/A.jar", "/r/B.jar", "/r/C.jar"});
}

TEST_CASE("component walk: a slice that read nothing before the deadline made no progress, and is not a lost file",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {F("A.jar"), F("B.jar")});
    const std::vector<std::string> roots{"/r"};
    const KindWalk one{roots};
    const auto ops = fs.ops();
    SliceState state;
    const auto r = walk_kinds({&one, 1}, {}, 100, 50000, ops, fs.clock + 1h,
                              [](std::size_t, Candidate&&) { return SinkVerdict::stop_time; },
                              kMaxOrderedRetainedBytes, &state);
    CHECK(state.more);
    CHECK_FALSE(state.advanced);
    CHECK(state.next.position.after.empty());
    CHECK(r.kinds[0].stop == Stop::complete);
}

TEST_CASE("component walk: a candidate the deadline took does not count against the row cap of its kind",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {F("A.jar"), F("B.jar"), F("C.jar")});
    WalkLimits lim;
    lim.max_rows = 2;
    bool refused = false;
    const auto judge = [&refused](const Candidate& c) {
        if (c.path == "/r/B.jar" && !refused) {
            refused = true;
            return SinkVerdict::stop_time;
        }
        return SinkVerdict::more;
    };
    const auto run = run_sliced(fs, lim, {"/r"}, 1000000, nullptr, {}, judge);
    CHECK(paths(WalkResult{run.found, {}, {}}) == std::vector<std::string>{"/r/A.jar", "/r/B.jar"});
    CHECK(run.stop == Stop::section_rows);
}

TEST_CASE("component walk: a directory replaced between two slices is read again, and no kind reads as complete",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {D("app"), F("z.jar")});
    dir(fs, "/r/app", {F("1.jar"), F("2.jar"), F("3.jar")});
    std::map<std::string, std::uint64_t> ids{{"/r", 1}, {"/r/app", 5}};
    FsOps ops = fs.ops();
    const FsOps base = ops;
    ops.list = [&](const std::string& d, std::size_t cap) {
        auto r = base.list(d, cap);
        r.file_id = ids[d];
        return r;
    };
    ops.list_page = [&](const std::string& d, const yuzu::shared::fs_walk::ListFloor& f, std::size_t cap,
                        const std::function<bool()>& stop) {
        auto r = base.list_page(d, f, cap, stop);
        r.file_id = ids[d];
        return r;
    };
    // Cut after the first entry in /r/app: the position is inside it.
    const auto run = run_sliced(fs, {}, {"/r"}, 2, &ops, [&ids](std::size_t slice) {
        if (slice == 1)
            ids["/r/app"] = 6; // the directory is made again between the slices
    });
    CHECK(run.stop == Stop::dir_changed);
    // Every file is found; the ones before the cut can be found twice, never fewer.
    for (const char* leaf : {"/r/app/1.jar", "/r/app/2.jar", "/r/app/3.jar", "/r/z.jar"})
        CHECK(std::ranges::count(paths(WalkResult{run.found, {}, {}}), std::string(leaf)) >= 1);
}

TEST_CASE("component walk: a directory replaced between two pages of its listing ends not complete",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {F("1.jar"), F("2.jar"), F("3.jar"), F("4.jar")});
    FsOps ops = fs.ops();
    const FsOps base = ops;
    int pages = 0;
    ops.list_page = [&](const std::string& d, const yuzu::shared::fs_walk::ListFloor& f, std::size_t cap,
                        const std::function<bool()>& stop) {
        auto r = base.list_page(d, f, cap, stop);
        r.file_id = pages++ == 0 ? 7 : 8; // the second page is another directory's: the walk starts it again
        return r;
    };
    WalkLimits lim;
    lim.max_dir_entries = 2; // two pages
    const std::vector<std::string> roots{"/r"};
    const auto r = walk(roots, lim, ops, fs.clock + 1h);
    CHECK(r.stop == Stop::dir_changed);
    CHECK(r.candidates.size() >= 4);
}

TEST_CASE("component walk: the gaps it reports are the places that cost a kind its completeness",
          "[runtime][component_walk][components]") {
    MemTree fs;
    dir(fs, "/r", {F("a.jar"), DirEntry{"nfs", T::network_mount}, DirEntry{"disk", T::network_mount}, D("bad")});
    const std::vector<std::string> roots{"/r"};
    const std::vector<std::string> local{"/r/disk"};
    KindWalk one{roots};
    one.local_mounts = local;

    const auto r = run_kinds(fs, {&one, 1});

    // A network mount is only counted; a local mount the leg refused is a place not searched; /r/bad has no listing.
    REQUIRE(r.gaps.size() == 2);
    CHECK(r.gaps_dropped == 0);
    CHECK(std::ranges::any_of(r.gaps, [](const OrderedGap& g) {
        return g.path == "/r/disk" && g.cause == yuzu::shared::file_search::GapCause::other_device;
    }));
    CHECK(std::ranges::any_of(r.gaps, [](const OrderedGap& g) {
        return g.path == "/r/bad" && g.cause == yuzu::shared::file_search::GapCause::dir_unreadable;
    }));
    CHECK(r.kinds[0].stats.mounts_skipped == 2);
}

TEST_CASE("component walk: a slice a yield ends hands on its position and says the device ended it, wherever it falls",
          "[runtime][component_walk][components][slice]") {
    MemTree fs = sliced_tree();
    const auto whole = run_sliced(fs, {}, {"/opt"}, 1000000);
    const std::vector<std::string> roots{"/opt"};
    const WalkLimits lim;
    const KindWalk one{roots, WalkPolicy{}, lim.max_depth, lim.max_rows_per_anchor, lim.max_rows, {}};
    std::size_t yields = 0;
    for (std::size_t asked_for = 1; asked_for <= 60; ++asked_for) {
        INFO("the yield is asked for at question " << asked_for);
        std::vector<Candidate> found;
        SliceState state;
        std::size_t asked = 0;
        state.yield = [&] { return ++asked == asked_for; };
        for (int n = 0;; ++n) {
            REQUIRE(n < 10); // the yield fires once
            state.more = false;
            const SharedWalkResult r = walk_kinds(
                {&one, 1}, {}, 1000000, lim.max_dir_entries, fs.ops(), fs.clock + 1h,
                [&found](std::size_t, Candidate&& c) {
                    found.push_back(std::move(c));
                    return SinkVerdict::more;
                },
                kMaxOrderedRetainedBytes, &state);
            REQUIRE_FALSE(state.bad_resume);
            CHECK(r.kinds[0].stop == Stop::complete); // a yield is no cause of a kind's own
            CHECK(state.yielded == state.more);       // the slice a yield ended says so, and only that one
            if (state.more) {
                CHECK(r.shared_stop == Stop::device_busy); // never budget_time
                CHECK(r.shared_stop != Stop::budget_time);
            }
            if (!state.more)
                break;
            ++yields;
            state.resume = std::move(state.next);
        }
        CHECK(same_candidates(found, whole.found));
    }
    CHECK(yields > 5);
}
