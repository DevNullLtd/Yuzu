/**
 * test_component_sweep.cpp -- tests for the components shared walk (walk_kinds in
 * component_walk.hpp) and the `sweep` action built on it (component_sweep.hpp). Everything is
 * driven over an in-memory tree and a fake clock (component_fixture_tree.hpp); nothing here touches
 * the host.
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - one listing per directory: walking each kind on its own, or starting a root the walk already
 *    entered, fails the listing counts.
 *  - one budget: counting an entry once per kind, or a counter per kind, fails the entry-budget
 *    case.
 *  - call-level stop: taking the sweep row's cause from a kind's stop fails the call-level case.
 *  - listing cap: asking a listing for fewer than max_dir_entries names because the entry budget is
 *    nearly spent fails the recorded caps.
 *  - pending work: recording a shared cause on every kind fails the finished-root assertion; not
 *    counting an unstarted root fails the never-started case; not releasing a nested root as the
 *    walk enters it fails the nested-root case.
 *  - closed kind: listing a directory only closed kinds want, or testing the deadline on one, fails
 *    the closed-kind case. Dropping such a directory when it is popped is the one rule for a queued
 *    directory and for a closed kind's own root, at the top or nested.
 *  - deadline in a reader: opening a file after the deadline fails the one-deadline open count;
 *    reading through the unbounded filesystem fails the recorded-reads case; keeping the rows of a
 *    candidate whose reader returned late fails the dropped-row cases.
 *  - readers' causes: not recording what the python, node or native reader reports fails the
 *    changed-file case.
 *  - budgets of rows: dropping the cycle cap or the byte budget fails those cases; keeping no part
 *    for each walked kind fails the cases where the others go on; keeping a part for a kind that is
 *    not walked fails the one-kind case.
 *  - answer: walking on an unreadable table fails the factory assertion; building the filesystem
 *    over anything but the union fails the argument assertion; taking a kind's skipped roots from
 *    the union fails the skipped-roots case; not clearing the pruned count of python and node puts
 *    package_tree_skipped on their status rows.
 */
#include <catch2/catch_test_macros.hpp>

#include "component_fixture_tree.hpp"
#include "component_legs.hpp" // SweepTargets (portable part)
#include "component_slice.hpp"
#include "component_sweep.hpp"
#include "installed_software_v3.hpp" // kV3MaxComponents

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::components;
using namespace yuzu::components::fixture;
using namespace std::chrono_literals;

namespace {

constexpr std::size_t kJava = 0, kPython = 1, kNode = 2, kNative = 3;

using Roots = std::array<std::vector<std::string>, kKinds>; // java, python, node, native

constexpr const char* kPyMeta = "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n\nbody";
constexpr const char* kPkgJson = R"({"name":"express","version":"4.19.2"})";

std::string jar() {
    return build_zip({stored("a.class", "x")}).bytes;
}

/// A jar holding `n` nested libraries: one outer row and n nested ones.
std::string fat_jar(int n) {
    std::vector<Entry> entries;
    for (int i = 0; i < n; ++i)
        entries.push_back(nested_lib("BOOT-INF/lib/n" + std::to_string(i) + "-1.0.jar", 10));
    return build_zip(entries).bytes;
}

SweepReaders readers() {
    SweepReaders r;
    r.native.is_candidate = &is_linux_native_candidate;
    // Reads one byte, as a real parser reads the header, and names the library from its file name.
    r.parse = [](std::string_view leaf, const ReadAt& rd,
                 std::uint64_t) -> std::optional<NativeDescription> {
        (void)rd(0, 1);
        return describe_linux(leaf, std::nullopt);
    };
    return r;
}

SweepResult run(MemTree& tree, const Roots& roots, const SweepLimits& limits = {},
                const std::vector<std::string>& order = {}) {
    const FsOps fs = tree.ops();
    const std::array<std::span<const std::string>, kKinds> spans{roots[0], roots[1], roots[2],
                                                                 roots[3]};
    return sweep(spans, order, readers(), fs, limits);
}

Roots all_kinds(const std::string& root) {
    return {{{root}, {root}, {root}, {root}}};
}

SweepTargets targets_of(const Roots& roots) {
    SweepTargets t;
    for (std::size_t k = 0; k < kKinds; ++k) {
        t.kinds[k].emplace();
        t.kinds[k]->roots = roots[k];
    }
    return t;
}

SweepTargets unreadable_table() {
    SweepTargets t = targets_of({});
    t.all.mount_table_unreadable = true;
    return t;
}

struct Answered {
    SweepAnswer answer;
    int factory_calls{0};
    Targets factory_arg; // what the factory was last handed
};

Answered answer(MemTree& tree, const SweepTargets& t,
                const KindSet& requested = {true, true, true, true},
                const SweepLimits& limits = {}) {
    Answered out;
    const std::vector<std::string> order;
    out.answer = answer_sweep(
        "linux", requested, t, order,
        [&](const Targets& x) {
            ++out.factory_calls;
            out.factory_arg = x;
            return tree.ops();
        },
        readers(), [](std::string_view, std::size_t) {}, limits);
    return out;
}

std::vector<std::string> sorted_lines(const std::vector<Row>& rows) {
    std::vector<std::string> out;
    for (const auto& r : rows)
        out.push_back(format_component_row(r));
    std::ranges::sort(out);
    return out;
}

std::vector<std::string> sorted(std::vector<std::string> v) {
    std::ranges::sort(v);
    return v;
}

/// The first fixture: one root, all four kinds, nothing any policy prunes. 7 directories, 10
/// entries.
void shared_root(MemTree& tree) {
    tree.add_file("/r/app/lib/a-1.0.jar", jar());
    tree.add_file("/r/app/lib/libz.so.1.2", "x");
    tree.add_file("/r/app/venv/requests-2.31.0.dist-info/METADATA", kPyMeta);
    tree.add_file("/r/app/node_modules/express/package.json", kPkgJson);
}

} // namespace

// ---- the engine ----

TEST_CASE("sweep: each directory is listed once and each entry counted once",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    shared_root(tree);
    const auto r = run(tree, all_kinds("/r"));

    CHECK(r.shared_stop == Stop::complete);
    CHECK(r.entries == 10);
    CHECK(tree.listed.size() == 7);
    CHECK(std::set<std::string>(tree.listed.begin(), tree.listed.end()).size() == 7);
    for (std::size_t k = 0; k < kKinds; ++k) {
        CHECK(r.kinds[k].res.stop == Stop::complete);
        CHECK(r.kinds[k].lines.size() == 1);
        CHECK(r.kinds[k].res.stats.entries == 10);
    }

    // The four on-demand scans of the same root list every directory four times.
    tree.listed.clear();
    const FsOps fs = tree.ops();
    const std::vector<std::string> roots{"/r"};
    (void)scan(roots, WalkLimits{}, fs);
    (void)scan_python(roots, python_limits(), fs);
    (void)scan_node(roots, WalkLimits{}, fs);
    (void)scan_native(roots, native_limits(), fs, readers().native, readers().parse);
    CHECK(tree.listed.size() == 4 * 7);
}

TEST_CASE("walk: the one-kind wrapper gives the candidates, stats and stop of the shared fixture",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    shared_root(tree);
    const FsOps fs = tree.ops();
    const std::vector<std::string> roots{"/r"};
    const auto r = walk(roots, WalkLimits{}, fs, tree.clock + 1h);

    CHECK(r.stop == Stop::complete);
    CHECK(r.stats.entries == 10);
    REQUIRE(r.candidates.size() == 1);
    CHECK(r.candidates[0].path == "/r/app/lib/a-1.0.jar");
    CHECK(r.candidates[0].anchor_app == "app");
    CHECK(r.candidates[0].root == 0);
}

TEST_CASE("sweep: inside every bound each kind's rows are the rows its own action gives",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/usr/share/java/guava-31.1.jar", fat_jar(2));
    tree.add_file("/usr/local/lib/libfoo.so.2", "x");
    tree.add_file("/usr/local/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA", kPyMeta);
    tree.add_file("/usr/local/lib/python3.12/site-packages/six/inner-1.jar", jar());
    tree.add_file("/usr/local/lib/node_modules/express/package.json", kPkgJson);
    tree.add_file("/usr/local/lib/node_modules/express/lib/x-2.jar", jar());
    tree.add_file("/opt/acme/app.war", fat_jar(1));
    tree.add_file("/opt/acme/lib/libssl.so.3", "x");
    tree.add_file("/opt/acme/node_modules/@scope/pkg/package.json", kPkgJson);
    tree.add_file("/opt/venv/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA",
                  kPyMeta);
    tree.add_link("/opt/acme/current");

    const Roots roots{{{"/usr/share/java", "/usr/local/lib", "/opt"},
                       {"/usr/local/lib/python3.12", "/opt"},
                       {"/usr/local/lib/node_modules", "/opt"},
                       {"/opt", "/usr/local/lib"}}};
    const auto r = run(tree, roots, {}, {"/usr/share/java", "/usr/local/lib", "/opt"});
    CHECK(std::set<std::string>(tree.listed.begin(), tree.listed.end()).size() ==
          tree.listed.size());

    const FsOps fs = tree.ops();
    const std::array<ScanResult, kKinds> alone{
        scan(roots[kJava], WalkLimits{}, fs), scan_python(roots[kPython], python_limits(), fs),
        scan_node(roots[kNode], WalkLimits{}, fs),
        scan_native(roots[kNative], native_limits(), fs, readers().native, readers().parse)};
    CHECK(r.shared_stop == Stop::complete);
    for (std::size_t k = 0; k < kKinds; ++k) {
        INFO("kind " << k);
        CHECK_FALSE(alone[k].rows.empty());
        CHECK(sorted(r.kinds[k].lines) == sorted_lines(alone[k].rows));
        CHECK(r.kinds[k].res.stop == Stop::complete);
        CHECK(alone[k].stop == Stop::complete);
        CHECK(r.kinds[k].res.stats.entries == alone[k].stats.entries);
        CHECK(r.kinds[k].res.stats.links_skipped == alone[k].stats.links_skipped);
        CHECK(r.kinds[k].res.stats.dirs_excluded == alone[k].stats.dirs_excluded);
        CHECK(r.kinds[k].res.version_unreadable == alone[k].version_unreadable);
    }
}

TEST_CASE("sweep: one entry budget for all kinds, never passed; a finished kind stays complete",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/a/p-1.0.dist-info/METADATA", kPyMeta); // /a: 1 entry, its child 1
    for (int i = 0; i < 50; ++i)
        tree.add_file("/z/f" + std::to_string(i), "x");
    SweepLimits limits;
    limits.max_entries = 10;
    const auto r = run(tree, {{{"/z"}, {"/a"}, {"/z"}, {"/z"}}}, limits, {"/a", "/z"});

    CHECK(r.entries == 10);
    CHECK(r.shared_stop == Stop::budget_entries);
    CHECK(r.kinds[kPython].res.stop == Stop::complete);
    CHECK(r.kinds[kPython].lines.size() == 1);
    for (const auto k : {kJava, kNode, kNative})
        CHECK(r.kinds[k].res.stop == Stop::budget_entries);
}

TEST_CASE("sweep: a budget that ends the walk marks a kind whose only root was never started",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    for (int i = 0; i < 5; ++i)
        tree.add_file("/a/f" + std::to_string(i), "x");
    tree.add_file("/z/p-1.0.dist-info/METADATA", kPyMeta);
    SweepLimits limits;
    limits.max_entries = 2; // spent under /a
    const auto r = run(tree, {{{"/a"}, {"/z"}, {}, {}}}, limits, {"/a", "/z"});

    CHECK(tree.listed == std::vector<std::string>{"/a"});
    CHECK(r.kinds[kJava].res.stop == Stop::budget_entries);
    CHECK(r.kinds[kPython].res.stop == Stop::budget_entries);
    CHECK(r.kinds[kPython].lines.empty());
}

TEST_CASE("sweep: a kind whose nested root was walked before a budget ran out stays complete",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/r/a/p-1.0.dist-info/METADATA", kPyMeta); // python's root is /r/a
    for (int i = 0; i < 50; ++i)
        tree.add_file("/r/z/deep/f" + std::to_string(i), "x"); // listed after all of /r/a
    SweepLimits limits;
    limits.max_entries = 10;
    const auto r = run(tree, {{{"/r"}, {"/r/a"}, {}, {}}}, limits);

    CHECK(r.shared_stop == Stop::budget_entries);
    CHECK(r.kinds[kJava].res.stop == Stop::budget_entries);
    CHECK(r.kinds[kPython].res.stop == Stop::complete);
    CHECK(r.kinds[kPython].lines.size() == 1);
}

TEST_CASE("walk_kinds: nothing is listed or timed for a kind that has closed",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_dir("/a/zsub"); // sorts after the file that closes the first kind
    tree.add_file("/a/x.jar", "x");
    tree.add_dir("/b/nested"); // the first kind's root under the second's, which prunes it
    tree.add_dir("/c");        // the first kind's root, not started when it closes
    const std::vector<std::string> first{"/a", "/b/nested", "/c"};
    std::vector<std::string> second;
    std::vector<std::string> want{"/a"};
    std::chrono::seconds read_step{0};
    SECTION("no directory only it wanted is listed") {
        second = {"/b"};
        want = {"/a", "/b"};
    }
    SECTION("a passed deadline on such a directory does not end the walk") {
        read_step = 100s;
    }
    WalkPolicy pruned;
    pruned.skip_dir = [](const std::string& dir) {
        return dir == "/b/nested";
    };
    const std::array<KindWalk, 2> kinds{KindWalk{first}, KindWalk{second, pruned}};
    // The closing kind's /a goes first; /b/nested counts under /b when that is a root.
    const std::vector<std::string> order{"/a", "/b", "/b/nested", "/c"};
    const FsOps fs = tree.ops();
    const auto r =
        walk_kinds(kinds, order, 100, 100, fs, tree.clock + 45s, [&](std::size_t, Candidate&&) {
            tree.clock += read_step;
            return SinkVerdict::kind_full;
        });

    CHECK(tree.listed == want);
    CHECK(r.shared_stop == Stop::complete);
    CHECK(r.kinds[0].stop == Stop::section_rows);
    CHECK(r.kinds[1].stop == Stop::complete);
}

TEST_CASE("sweep: one deadline; the rows read before it are kept",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.list_step = 20s; // /r at 20 s, /r/a at 40 s, /r/b at 60 s: past the 45 s deadline
    tree.add_file("/r/a/a-1.0.jar", jar());
    tree.add_file("/r/b/b-1.0.jar", jar());
    tree.add_file("/r/c/c-1.0.jar", jar());
    const auto r = run(tree, {{{"/r"}, {"/r"}, {}, {"/r"}}});

    CHECK(r.shared_stop == Stop::budget_time);
    CHECK(tree.listed == std::vector<std::string>{"/r", "/r/a", "/r/b"});
    CHECK(tree.total_opens == 1); // /r/b/b-1.0.jar was found late: no file open starts then
    REQUIRE(r.kinds[kJava].lines.size() == 1);
    CHECK(r.kinds[kJava].lines[0].find("/r/a/a-1.0.jar") != std::string::npos);
    for (const auto k : {kJava, kPython, kNative})
        CHECK(r.kinds[k].res.stop == Stop::budget_time);
    CHECK(r.kinds[kNode].res.stop == Stop::complete); // no root: it never had work
    CHECK(r.elapsed_ms == 60000);
}

TEST_CASE("sweep: the budget counts from clock_start, so the time spent planning the roots is inside it",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/r/a/a-1.0.jar", jar());
    tree.list_step = 2s;
    SweepLimits limits;
    limits.max_wall = 10s;
    limits.clock_start = tree.clock - 9s;
    const auto r = run(tree, {{{"/r"}, {}, {}, {}}}, limits);
    CHECK(r.shared_stop == Stop::budget_time);
    CHECK(r.elapsed_ms >= 11000);
}

TEST_CASE("sweep: a deadline already passed lists nothing and every kind answers budget_time",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    shared_root(tree);
    SweepLimits limits;
    limits.max_wall = 0s;
    const auto a =
        answer(tree, targets_of(all_kinds("/r")), {true, true, true, true}, limits).answer;

    CHECK(tree.listed.empty());
    CHECK(a.lines == std::vector<std::string>{
                         "status|sweep|constrained|linux:components:budget_time",
                         "status|java|constrained|linux:components:budget_time",
                         "status|python|constrained|linux:components:budget_time",
                         "status|node|constrained|linux:components:budget_time",
                         "status|native|constrained|linux:components:budget_time"});
    CHECK(a.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.provenance == "linux:components:budget_time"); // each token once
}

TEST_CASE("sweep: a deadline inside one archive stops its reads and drops its row",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/r/a-1.0.jar", jar());
    tree.add_file("/r/b.jar", fat_jar(1)); // no version in the name: the archive is asked
    tree.fail_read = [&tree](const std::string& path, std::uint64_t, std::size_t) {
        if (path == "/r/b.jar")
            tree.clock += 100s; // the tail read returns, and the deadline has passed
        return false;
    };
    const auto a =
        answer(tree, targets_of({{{"/r"}, {}, {}, {}}}), {true, false, false, false}).answer;

    CHECK(std::ranges::count_if(tree.reads,
                                [](const MemTree::Read& x) { return x.path == "/r/b.jar"; }) == 1);
    REQUIRE(a.lines.size() == 3);
    CHECK(a.lines[0] == "status|sweep|constrained|linux:components:budget_time");
    CHECK(a.lines[1] == "status|java|constrained|linux:components:budget_time");
    CHECK(a.lines[2].starts_with("comp|java|a|1.0|"));
}

TEST_CASE("sweep: a candidate whose read the deadline refused gives no row; the on-demand scans "
          "refuse the read too and list what the path gives",
          "[runtime][component_sweep][components]") {
    struct One {
        std::size_t kind;
        std::string path;
        std::string content;
        std::string demand_source; // version_source of the on-demand action's row
    };
    const std::vector<One> cases{
        {kJava, "/r/a-1.0.jar", jar(), "filename"},
        {kPython, "/r/p-1.0.dist-info/METADATA", kPyMeta, "filename"},
        {kNode, "/r/node_modules/express/package.json", kPkgJson, "unreadable"},
        {kNative, "/r/libz.so.1", "x", "filename"},
    };
    for (const auto& c : cases) {
        INFO(c.path);
        MemTree tree;
        tree.open_step =
            100s; // the open starts in time and returns late: every read after it is refused
        tree.add_file(c.path, c.content);
        Roots roots;
        roots[c.kind] = {"/r"};
        const auto r = run(tree, roots);
        CHECK(r.kinds[c.kind].lines.empty());
        CHECK(r.kinds[c.kind].res.version_unreadable == 0);
        CHECK(r.kinds[c.kind].res.stop == Stop::budget_time);
        CHECK(r.shared_stop == Stop::budget_time);
        CHECK(tree.total_opens == 1);
        CHECK(tree.reads.empty());

        const FsOps fs = tree.ops();
        const std::vector<std::string> under{"/r"};
        const ScanResult alone = c.kind == kJava     ? scan(under, WalkLimits{}, fs)
                                 : c.kind == kPython ? scan_python(under, python_limits(), fs)
                                 : c.kind == kNode   ? scan_node(under, WalkLimits{}, fs)
                                                     : scan_native(under, native_limits(), fs,
                                                                   readers().native, readers().parse);
        CHECK(alone.stop == Stop::budget_time);
        REQUIRE(alone.rows.size() == 1);
        CHECK(alone.rows[0].version_source == c.demand_source);
        CHECK(tree.reads.empty());
    }
}

TEST_CASE("sweep: the call's stop is reported whatever a kind recorded first",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.dangling_dir("/r/bad");
    for (const char* f : {"/r/big/1", "/r/big/2", "/r/big/3"})
        tree.add_file(f, "x");
    SweepLimits limits;
    std::string cause;
    SECTION("the entry budget") {
        limits.max_entries = 3;
        cause = "budget_entries";
    }
    SECTION("the deadline") {
        tree.list_step = 25s;
        cause = "budget_time";
    }
    const auto a =
        answer(tree, targets_of({{{"/r"}, {}, {}, {}}}), {true, false, false, false}, limits)
            .answer;
    REQUIRE(a.lines.size() == 2);
    CHECK(a.lines[0] == "status|sweep|constrained|linux:components:" + cause);
    CHECK(a.lines[1] == "status|java|constrained|linux:components:dir_unreadable");
    CHECK(a.provenance ==
          "linux:components:" + cause + ",linux:components:dir_unreadable");
}

TEST_CASE("sweep: every listing is asked at the per-directory cap, whatever the entry budget holds",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_dir("/r/big");
    tree.add_dir("/r/next");
    for (int i = 0; i < 100; ++i)
        tree.add_file("/r/big/f" + std::to_string(i), "x");
    tree.add_file("/r/next/f", "x");
    FsOps fs = tree.ops();
    std::vector<std::pair<std::string, std::size_t>> caps;
    fs.list = [&caps, inner = fs.list](const std::string& dir, std::size_t cap) {
        caps.emplace_back(dir, cap);
        return inner(dir, cap);
    };
    fs.list_page = [&caps, inner = fs.list_page](const std::string& dir, const yuzu::shared::fs_walk::ListFloor& floor, std::size_t cap,
                                                 const std::function<bool()>& stop) {
        caps.emplace_back(dir, cap);
        return inner(dir, floor, cap, stop);
    };
    const std::vector<std::string> roots{"/r"};
    WalkLimits limits;

    const std::size_t full = limits.max_dir_entries;
    using Caps = std::vector<std::pair<std::string, std::size_t>>;

    limits.max_entries = 2 + 40;
    const auto cut = walk(roots, limits, fs, tree.clock + 1h);
    CHECK(cut.stop == Stop::budget_entries);
    CHECK(cut.stats.entries == 42);
    CHECK(caps == Caps{{"/r", full}, {"/r/big", full}});

    caps.clear();
    limits.max_entries = 2 + 100; // used up exactly by /r/big and the entry for /r/next
    const auto spent = walk(roots, limits, fs, tree.clock + 1h);
    CHECK(spent.stop == Stop::budget_entries);
    CHECK(spent.stats.entries == 102);
    CHECK(caps == Caps{{"/r", full}, {"/r/big", full}}); // /r/next is entered with the budget spent: not listed
}

TEST_CASE("sweep: a cut at the per-directory cap is dir_truncated",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    for (int i = 0; i < 5; ++i)
        tree.add_file("/r/f" + std::to_string(i), "x");
    SweepLimits limits;
    limits.max_dir_entries = 3;
    const auto r = run(tree, {{{"/r"}, {}, {}, {}}}, limits);
    CHECK(r.kinds[kJava].res.stop == Stop::dir_truncated);
    CHECK(r.shared_stop == Stop::complete);
}

TEST_CASE("sweep: depth is per kind from its own root, and so is the anchor",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    const std::string a7 = "/r/venv/a1/a2/a3/a4/a5/a6/a7";
    tree.add_file(a7 + "/p-1.0.dist-info/METADATA", kPyMeta); // the dist-info is at python depth 8
    tree.add_file(a7 + "/a8/a9/deep-1.0.jar", jar()); // a9 is at python depth 9, java depth 10
    const auto r = run(tree, {{{"/r"}, {"/r/venv"}, {}, {}}});

    CHECK(r.kinds[kPython].res.stop == Stop::depth);
    CHECK(r.kinds[kJava].res.stop == Stop::complete);
    REQUIRE(r.kinds[kPython].lines.size() == 1);
    CHECK(r.kinds[kPython].lines[0].ends_with("|a1"));
    REQUIRE(r.kinds[kJava].lines.size() == 1);
    CHECK(r.kinds[kJava].lines[0].ends_with("|venv"));
}

TEST_CASE("sweep: a nested root the walk above did not enter is started on its own, once",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    const std::string venv =
        "/r/node_modules/pkg/vendor/py"; // inside a package: node prunes vendor
    tree.add_file(venv + "/p-1.0.dist-info/METADATA", kPyMeta);
    const auto r = run(tree, {{{}, {venv}, {"/r"}, {}}});

    CHECK(tree.listed == std::vector<std::string>{"/r", "/r/node_modules", "/r/node_modules/pkg",
                                                  venv, venv + "/p-1.0.dist-info"});
    CHECK(r.kinds[kPython].lines.size() == 1);
    CHECK(r.kinds[kPython].res.stop == Stop::complete);
    CHECK(r.kinds[kNode].res.stats.dirs_excluded == 1);
}

TEST_CASE("sweep: a tree pruned for node is still walked for java, and listed once",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/r/node_modules/pkg/lib/x-1.0.jar", jar());
    const auto r = run(tree, {{{"/r"}, {}, {"/r"}, {}}});

    CHECK(std::ranges::count(tree.listed, "/r/node_modules/pkg/lib") == 1);
    CHECK(r.kinds[kJava].lines.size() == 1);
    CHECK(r.kinds[kNode].res.stats.dirs_excluded == 1);
    CHECK(r.kinds[kJava].res.stats.dirs_excluded == 0);
}

TEST_CASE("sweep: native closes at its 5,000 rows while the other kinds go on",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    for (int i = 0; i < 5001; ++i)
        tree.add_file(
            "/r/" + std::string(i < 2500 ? "a" : "b") + "/lib" + std::to_string(i) + ".so.1", "x");
    tree.add_file("/r/c/d/x-1.0.jar", jar());
    tree.add_file("/r/c/d/p-1.0.dist-info/METADATA", kPyMeta);
    tree.add_file("/r/c/d/node_modules/express/package.json", kPkgJson);
    const auto r = run(tree, all_kinds("/r"));

    CHECK(r.kinds[kNative].res.stop == Stop::section_rows);
    CHECK(r.kinds[kNative].lines.size() == 5000);
    for (const auto k : {kJava, kPython, kNode}) {
        CHECK(r.kinds[k].res.stop == Stop::complete);
        CHECK(r.kinds[k].lines.size() == 1);
    }
    CHECK(r.shared_stop == Stop::complete);
}

TEST_CASE("sweep: the folder quota is per kind, root and anchor",
          "[runtime][component_sweep][components]") {
    SECTION("3,001 candidates of one kind in one folder") {
        MemTree tree;
        for (int i = 0; i < 3001; ++i)
            tree.add_file("/r/one/lib" + std::to_string(i) + ".so.1", "x");
        tree.add_file("/r/one/a-1.0.jar", jar());
        tree.add_file("/s/one/libx.so.1", "x"); // the same folder name under another root
        const auto r = run(tree, {{{"/r"}, {}, {}, {"/r", "/s"}}});
        CHECK(r.kinds[kNative].res.stop == Stop::anchor_rows);
        CHECK(r.kinds[kNative].lines.size() == 3001);
        CHECK(r.kinds[kJava].res.stop == Stop::complete);
        CHECK(r.kinds[kJava].lines.size() == 1);
    }
    SECTION("nested libraries count, and a full folder's archives are not opened") {
        MemTree tree;
        tree.add_file("/r/one/a-1.0.jar", fat_jar(3000));
        tree.add_file("/r/one/b-1.0.jar", jar());
        tree.add_file("/r/two/c-1.0.jar", jar());
        const auto r = run(tree, {{{"/r"}, {}, {}, {}}});
        CHECK(r.kinds[kJava].res.stop == Stop::anchor_rows);
        CHECK(r.kinds[kJava].lines.size() == 3001);
        CHECK(tree.opens["/r/one/b-1.0.jar"] == 0);
    }
}

TEST_CASE("sweep: a part of the cycle's rows is kept for every walked kind while the others go on",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/j/a/fat-1.0.jar", fat_jar(99)); // 100 rows
    for (int i = 0; i < 10; ++i)
        tree.add_file("/n/a" + std::to_string(i) + "/node_modules/p/package.json", kPkgJson);
    tree.add_file("/p/p-1.0.dist-info/METADATA", kPyMeta);
    SweepLimits limits;
    limits.max_rows = 64; // three walked kinds: 4 rows kept for each, 52 taken as they are found
    const auto r = run(tree, {{{"/j"}, {"/p"}, {"/n"}, {}}}, limits, {"/j", "/n", "/p"});

    CHECK(r.kinds[kJava].lines.size() == 56); // its 4 and the 52
    CHECK(r.kinds[kNode].lines.size() == 4);
    CHECK(r.kinds[kPython].lines.size() == 1);
    CHECK(r.kinds[kJava].res.stop == Stop::section_rows);
    CHECK(r.kinds[kNode].res.stop == Stop::section_rows); // offered one past its part
    CHECK(r.kinds[kPython].res.stop == Stop::complete);
    CHECK(r.shared_stop == Stop::complete);
}

TEST_CASE("sweep: row text never passes the byte budget, a part of which is kept for every walked "
          "kind",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    for (int i = 10; i < 50; ++i) // 40 rows of one length
        tree.add_file("/j/a" + std::to_string(i) + "-1.0.jar", jar());
    for (const char* f : {"/p/p1-1.0.dist-info/METADATA", "/p/p2-1.0.dist-info/METADATA"})
        tree.add_file(f, kPyMeta);
    const Roots roots{{{"/j"}, {"/p"}, {}, {}}};
    const auto all = run(tree, roots, {}, {"/j", "/p"});
    REQUIRE(all.kinds[kJava].lines.size() == 40);
    REQUIRE(all.kinds[kPython].lines.size() == 2);
    const std::size_t java_row = all.kinds[kJava].lines[0].size() + 1;
    const std::size_t python_row = all.kinds[kPython].lines[0].size() + 1;
    REQUIRE(java_row < python_row); // so java ends within one of its rows of its limit

    SweepLimits limits;
    limits.max_output_bytes = 16 * python_row; // the kept part is exactly one python row
    const auto r = run(tree, roots, limits, {"/j", "/p"});
    std::size_t bytes = 0;
    for (const auto& k : r.kinds)
        for (const auto& l : k.lines)
            bytes += l.size() + 1;
    CHECK(bytes <= limits.max_output_bytes);
    CHECK(r.kinds[kJava].lines.size() == 15 * python_row / java_row);
    CHECK(r.kinds[kPython].lines.size() == 1);
    CHECK(r.kinds[kJava].res.stop == Stop::budget_row_bytes);
    CHECK(r.kinds[kPython].res.stop == Stop::budget_row_bytes);
    CHECK(r.shared_stop == Stop::complete);
}

TEST_CASE("sweep: one walked kind gets the whole of both row budgets",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/j/a/fat-1.0.jar", fat_jar(39)); // 40 rows
    const Roots roots{{{"/j"}, {}, {}, {}}};
    const auto all = run(tree, roots);
    REQUIRE(all.kinds[kJava].lines.size() == 40);
    std::size_t first_32 = 0;
    for (std::size_t i = 0; i < 32; ++i)
        first_32 += all.kinds[kJava].lines[i].size() + 1;

    SweepLimits limits;
    Stop cause = Stop::section_rows;
    SECTION("rows") {
        limits.max_rows = 32;
    }
    SECTION("bytes of row text") {
        limits.max_output_bytes = first_32;
        cause = Stop::budget_row_bytes;
    }
    const auto r = run(tree, roots, limits);
    CHECK(r.kinds[kJava].lines.size() == 32);
    CHECK(r.kinds[kJava].res.stop == cause);
}

TEST_CASE("sweep: a walk cause outranks a reader cause recorded earlier",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/r/a-1.0.jar", jar());
    tree.changed.insert("/r/a-1.0.jar");
    tree.dangling_dir("/r/bad"); // listed after /r's file was read
    const auto r = run(tree, {{{"/r"}, {}, {}, {}}});
    CHECK(r.kinds[kJava].res.stop == Stop::dir_unreadable);

    tree.dirs["/r/bad"] = {}; // with no walk cause the reader's stands
    CHECK(run(tree, {{{"/r"}, {}, {}, {}}}).kinds[kJava].res.stop == Stop::archive_changed);
}

TEST_CASE("sweep: a file that changes while python, node or native reads it is archive_changed",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    shared_root(tree);
    tree.changed = {"/r/app/lib/libz.so.1.2", "/r/app/venv/requests-2.31.0.dist-info/METADATA",
                    "/r/app/node_modules/express/package.json"};
    const auto r = run(tree, all_kinds("/r"));

    CHECK(r.kinds[kJava].res.stop == Stop::complete);
    for (const auto k : {kPython, kNode, kNative}) {
        INFO("kind " << k);
        CHECK(r.kinds[k].res.stop == Stop::archive_changed);
        CHECK(r.kinds[k].lines.size() == 1); // the row is kept
    }
}

TEST_CASE("sweep: listing errors and cuts are recorded for the kinds active there and no other",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_dir("/n");
    SweepLimits limits;
    Stop want = Stop::complete;
    SECTION("an unreadable directory") {
        tree.dangling_dir("/s/bad");
        want = Stop::dir_unreadable;
    }
    SECTION("a cut listing") {
        for (int i = 0; i < 5; ++i)
            tree.add_file("/s/big/f" + std::to_string(i), "x");
        limits.max_dir_entries = 3;
        want = Stop::dir_truncated;
    }
    const auto r = run(tree, {{{"/s"}, {}, {"/n"}, {"/s"}}}, limits);
    CHECK(r.kinds[kJava].res.stop == want);
    CHECK(r.kinds[kNative].res.stop == want);
    CHECK(r.kinds[kNode].res.stop == Stop::complete);
    CHECK(r.kinds[kPython].res.stop == Stop::complete);
}

TEST_CASE("sweep: root order, and a kind's own nested root is not started again",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_dir("/a");
    tree.add_file("/b/sub/x/y-1.0.jar", jar());
    tree.add_dir("/c");
    const auto r = run(tree, {{{"/a", "/b/sub", "/b"}, {}, {"/c"}, {}}}, {}, {"/b", "/a"});

    // /c is not named by the order and goes first.
    CHECK(tree.listed == std::vector<std::string>{"/c", "/b", "/b/sub", "/b/sub/x", "/a"});
    REQUIRE(r.kinds[kJava].lines.size() == 1);
    CHECK(r.kinds[kJava].lines[0].ends_with("|sub")); // anchored below /b, the walk it came from
}

// ---- the answer ----

TEST_CASE("sweep answer: only the requested kinds are walked and answered",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.add_file("/p/p-1.0.dist-info/METADATA", kPyMeta);
    tree.add_dir("/other");
    SweepTargets t = targets_of({{{"/other"}, {"/p"}, {"/other"}, {"/other"}}});
    t.all.roots = {"/other", "/p"};
    t.all.network_mounts = {"/p/nfs"};
    const auto out = answer(tree, t, {false, true, false, false});
    const auto& a = out.answer;
    // The one filesystem is built over the union, which names the network mounts to keep out of.
    CHECK(out.factory_arg.roots == t.all.roots);
    CHECK(out.factory_arg.network_mounts == t.all.network_mounts);
    CHECK(tree.listed == std::vector<std::string>{"/p", "/p/p-1.0.dist-info"});
    REQUIRE(a.lines.size() == 3);
    CHECK(a.lines[0] == "status|sweep|supported|-");
    CHECK(a.lines[1] == "status|python|supported|-");
    CHECK(a.lines[2].starts_with("comp|python|requests|2.31.0|metadata|"));
    CHECK(a.entries == 2);
}

TEST_CASE("sweep answer: the status rows, then the comp rows kind by kind",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    shared_root(tree); // the walk finds the native file before the python and node files
    const auto a = answer(tree, targets_of(all_kinds("/r"))).answer;

    REQUIRE(a.lines.size() == 9);
    CHECK(std::vector<std::string>(a.lines.begin(), a.lines.begin() + 5) ==
          std::vector<std::string>{"status|sweep|supported|-", "status|java|supported|-",
                                   "status|python|supported|-", "status|node|supported|-",
                                   "status|native|supported|-"});
    CHECK(a.lines[5].starts_with("comp|java|"));
    CHECK(a.lines[6].starts_with("comp|python|"));
    CHECK(a.lines[7].starts_with("comp|node|"));
    CHECK(a.lines[8].starts_with("comp|native|"));
}

TEST_CASE("sweep answer: a kind's status row names its own skipped roots and no other kind's",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    SweepTargets t = targets_of({});
    t.kinds[kNode]->roots_link_skipped = 1;
    const auto a = answer(tree, t).answer;
    CHECK(a.lines == std::vector<std::string>{
                         "status|sweep|supported|-", "status|java|supported|-",
                         "status|python|supported|-",
                         "status|node|supported|linux:components:root_link_skipped",
                         "status|native|supported|-"});
}

TEST_CASE("sweep answer: a kind with no leg is planned and not walked",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    shared_root(tree);
    SweepTargets t = targets_of(all_kinds("/r"));
    t.kinds[kPython].reset();

    const auto some = answer(tree, t).answer;
    REQUIRE(some.lines.size() == 8); // five status rows, three comp rows
    CHECK(some.lines[2] == yuzu::shared::format_planned_status_row("python"));
    CHECK(some.status == YUZU_RESULT_STATUS_OK);
    CHECK(some.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    CHECK(some.provenance.empty());

    tree.listed.clear();
    const auto none = answer(tree, t, {false, true, false, false}).answer;
    CHECK(tree.listed.empty());
    CHECK(none.lines ==
          std::vector<std::string>{"status|sweep|supported|-",
                                   yuzu::shared::format_planned_status_row("python")});
    CHECK(none.status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(none.completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
    CHECK(none.provenance == yuzu::shared::kPlannedToken);
}

TEST_CASE("sweep answer: an unreadable mount table walks nothing and never builds a filesystem",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    const auto a = answer(tree, unreadable_table(), {true, true, false, true});
    CHECK(a.factory_calls == 0);
    CHECK(a.answer.lines ==
          std::vector<std::string>{
              "status|sweep|constrained|linux:components:mount_table_unreadable",
              "status|java|constrained|linux:components:mount_table_unreadable",
              "status|python|constrained|linux:components:mount_table_unreadable",
              "status|native|constrained|linux:components:mount_table_unreadable"});
    CHECK(a.answer.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.answer.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
}

TEST_CASE("sweep answer: the sweep row is the shared budgets'; pruned package trees never reach "
          "python or node",
          "[runtime][component_sweep][components]") {
    MemTree tree;
    tree.dangling_dir("/r/bad");
    tree.add_file("/r/node_modules/pkg/lib/x", "x");
    tree.add_file("/r/site-packages/six/six.py", "x");
    const auto a =
        answer(tree, targets_of({{{}, {"/r"}, {"/r"}, {}}}), {false, true, true, false}).answer;
    CHECK(a.lines == std::vector<std::string>{
                         "status|sweep|supported|-",
                         "status|python|constrained|linux:components:dir_unreadable",
                         "status|node|constrained|linux:components:dir_unreadable"});
    CHECK(a.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.provenance == "linux:components:dir_unreadable");

    tree.dirs["/r/bad"] = {};
    const auto ok =
        answer(tree, targets_of({{{}, {"/r"}, {"/r"}, {}}}), {false, true, true, false}).answer;
    CHECK(ok.lines == std::vector<std::string>{"status|sweep|supported|-",
                                               "status|python|supported|-",
                                               "status|node|supported|-"});

    SweepLimits limits;
    limits.max_entries = 1;
    const auto cut =
        answer(tree, targets_of({{{}, {"/r"}, {"/r"}, {}}}), {false, true, true, false}, limits)
            .answer;
    CHECK(cut.lines.front() == "status|sweep|constrained|linux:components:budget_entries");
}

TEST_CASE("sweep answer: rows, then the typed result, then the two cycle keys",
          "[runtime][component_sweep][components]") {
    std::vector<std::string> events; // every write of both fakes, in order
    struct Ctx {
        std::vector<std::string>& events;
        void write_output(std::string_view l) { events.emplace_back(l); }
        void set_result_status(YuzuResultStatus s, YuzuResultCompleteness c,
                               std::string_view provenance = {}) {
            events.push_back("result " + std::to_string(s) + " " + std::to_string(c) + " " +
                             std::string{provenance});
        }
    } ctx{events};
    struct Kv {
        std::vector<std::string>& events;
        void storage_set(std::string_view k, std::string_view v) {
            events.push_back(std::string{k} + "=" + std::string{v});
        }
    } kv{events};
    SweepAnswer a;
    a.lines = {"status|sweep|constrained|linux:components:budget_time",
               "status|java|constrained|linux:components:budget_time"};
    a.status = YUZU_RESULT_STATUS_CONSTRAINED;
    a.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
    a.provenance = "linux:components:budget_time";
    a.entries = 7;
    a.elapsed_ms = 12;
    std::vector<std::string> want = a.lines;
    want.push_back("result " + std::to_string(YUZU_RESULT_STATUS_CONSTRAINED) + " " +
                   std::to_string(YUZU_RESULT_COMPLETENESS_PARTIAL) + " " + a.provenance);

    bool wrote = false;
    emit_sweep(ctx, static_cast<Kv*>(nullptr), a, wrote); // no plugin context: no keys
    CHECK(wrote);
    CHECK(events == want);

    events.clear();
    emit_sweep(ctx, &kv, a, wrote);
    want.insert(want.end(), {"heartbeat.cycle_entries=7", "heartbeat.cycle_ms=12"});
    CHECK(events == want);

    // a refused slice walked nothing: no key is written, so the figures above stand
    events.clear();
    emit_sweep(ctx, &kv, refusal_sweep("linux", kBadCursor), wrote);
    CHECK(events.size() == 2); // the sweep row and the typed result
    CHECK(std::ranges::none_of(events, [](const std::string& e) { return e.starts_with("heartbeat."); }));
}

// ---- the request and the limits ----

TEST_CASE("sweep: parse_kinds takes a list of kind names and nothing else",
          "[runtime][component_sweep][components]") {
    CHECK(parse_kinds(std::nullopt) == KindSet{true, true, true, true});
    CHECK(parse_kinds("java,native") == KindSet{true, false, false, true});
    CHECK(parse_kinds("node,python") == KindSet{false, true, true, false});
    for (const char* bad : {"", ",", "java,", "jav", "Java", "java, node", "scan", "java,java"}) {
        INFO("kinds=" << bad);
        CHECK_FALSE(parse_kinds(bad).has_value());
    }
    CHECK(kind_action(Kind::java) == "java");
    CHECK(kind_action(Kind::native) == "native");
}

TEST_CASE(
    "sweep: the default limits are the walk's, and the row cap is the daily report's component cap",
    "[runtime][component_sweep][components]") {
    const SweepLimits l;
    CHECK(l.max_wall == WalkLimits{}.max_wall);
    CHECK(l.max_entries == WalkLimits{}.max_entries);
    CHECK(l.max_dir_entries == WalkLimits{}.max_dir_entries);
    CHECK(l.max_rows == yuzu::agent::kV3MaxComponents);
    CHECK(l.max_output_bytes == 3 * 1024 * 1024);
}

TEST_CASE("sweep: a request is read from kinds and cursor, and no other parameter, root included",
          "[runtime][component_sweep][components]") {
    struct Recording {
        std::map<std::string_view, std::string_view> values{
            {"kinds", "java"}, {"cursor", "cc1.token"}, {"root", "/elsewhere"}};
        mutable std::set<std::string_view> asked;
        bool has(std::string_view key) const {
            asked.insert(key);
            return values.contains(key);
        }
        std::string_view get(std::string_view key) const {
            asked.insert(key);
            const auto it = values.find(key);
            return it == values.end() ? std::string_view{} : it->second;
        }
    } const params;
    const SweepRequest req = read_sweep_request(params);
    REQUIRE(req.kinds.has_value());
    CHECK(*req.kinds == "java");
    CHECK(req.cursor == "cc1.token");
    CHECK(params.asked == std::set<std::string_view>{"kinds", "cursor"});
}

// ---- the sweep as slices of a pass ----

namespace {

/// One slice of at most `per_slice` entries over `tree`, resumed from `token` (empty = the pass's first);
/// `token` is left holding the next one, empty when the pass is over.
SweepAnswer one_slice(MemTree& tree, std::size_t per_slice, std::string& token,
                      const std::function<bool()>& yield = {}) {
    CursorKey key{};
    key.fill(0x44);
    const PlanHash plan{};
    PassContext pass;
    pass.plan = plan;
    pass.key = key;
    if (!token.empty()) {
        pass.previous = open_cursor(token, key, plan);
        REQUIRE(pass.previous.has_value());
        pass.state.resume = resume_of(*pass.previous);
    }
    pass.state.yield = yield;
    SweepLimits lim;
    lim.max_entries = per_slice;
    lim.pass = &pass;
    SweepAnswer a = answer(tree, targets_of(all_kinds("/r")), {true, true, true, true}, lim).answer;
    token.clear();
    for (const auto& l : a.lines)
        if (l.starts_with("cursor|"))
            token = l.substr(7);
    return a;
}

/// A sweep of `tree` cut into slices of `per_slice` entries, each cursor handed on as its token. `yield_first`,
/// when set, is the first slice's yield hook.
std::vector<SweepAnswer> sweep_slices(MemTree& tree, std::size_t per_slice, const std::function<bool()>& yield_first = {}) {
    std::vector<SweepAnswer> out;
    std::string token;
    for (int n = 0; n < 50; ++n) {
        out.push_back(one_slice(tree, per_slice, token, n == 0 ? yield_first : std::function<bool()>{}));
        if (token.empty())
            break;
    }
    return out;
}

std::vector<std::string> comp_lines(const SweepAnswer& a) {
    std::vector<std::string> v;
    for (const auto& l : a.lines)
        if (l.starts_with("comp|"))
            v.push_back(l);
    return v;
}

} // namespace

TEST_CASE("sweep pass: slices of one sweep give the rows of one sweep, each slice says how far it got",
          "[runtime][component_sweep][components][pass_rows]") {
    MemTree tree;
    shared_root(tree);
    const auto whole = sweep_slices(tree, 1000000);
    REQUIRE(whole.size() == 1);
    CHECK(whole[0].status == YUZU_RESULT_STATUS_OK);
    const auto coverage_of = [](const SweepAnswer& a) {
        for (const auto& l : a.lines)
            if (l.starts_with("coverage|"))
                return l;
        return std::string{};
    };
    CHECK(coverage_of(whole[0]) == "coverage|complete|slices=1|prior_gaps=0|consistency=single_pass");

    for (const std::size_t per_slice : {1u, 3u, 5u}) {
        INFO("entries per slice " << per_slice);
        const auto cut = sweep_slices(tree, per_slice);
        REQUIRE(cut.size() > 1);
        std::vector<std::string> comps;
        for (std::size_t i = 0; i < cut.size(); ++i) {
            const bool last = i + 1 == cut.size();
            const auto lines = comp_lines(cut[i]);
            comps.insert(comps.end(), lines.begin(), lines.end());
            CHECK(coverage_of(cut[i]).starts_with("coverage|" + std::string(last ? "complete" : "partial")));
            CHECK((cut[i].status == YUZU_RESULT_STATUS_OK) == last);
            CHECK((cut[i].lines.front().find("slice_end") != std::string::npos) == !last);
            const bool cursor = std::ranges::any_of(cut[i].lines, [](const auto& l) { return l.starts_with("cursor|"); });
            CHECK(cursor == !last);
        }
        CHECK(sorted(comps) == sorted(comp_lines(whole[0])));
    }
}

TEST_CASE("sweep pass: a Java folder's row quota continues across the cut a slice ends in it",
          "[runtime][component_sweep][components][pass_rows]") {
    // Three archives in one folder: the first two hold 1,500 nested libraries each, the third is small. The folder's
    // quota (3,000 rows, outer and nested) is spent inside the second archive, so the third is never opened.
    MemTree tree;
    tree.add_file("/r/one/a-1.0.jar", fat_jar(1500));
    tree.add_file("/r/one/b-1.0.jar", fat_jar(1500));
    tree.add_file("/r/one/c-1.0.jar", jar());
    const auto whole = sweep_slices(tree, 1000000);
    REQUIRE(whole.size() == 1);
    const auto whole_rows = comp_lines(whole[0]);
    CHECK(whole_rows.size() == 3000);

    for (const std::size_t per_slice : {1u, 2u, 3u}) {
        INFO("entries per slice " << per_slice);
        const auto cut = sweep_slices(tree, per_slice);
        REQUIRE(cut.size() > 1);
        std::vector<std::string> comps;
        for (const auto& slice : cut) {
            const auto lines = comp_lines(slice);
            comps.insert(comps.end(), lines.begin(), lines.end());
        }
        CHECK(comps.size() == whole_rows.size());
        CHECK((sorted(comps) == sorted(whole_rows))); // parenthesised: a failure does not print 3,000 rows
    }
}

// The slice's deadline passes while the second file is being opened, so its reads are refused. That slice keeps nothing
// of it, and the next one reads it again. The two Java archives share a folder whose on-demand quota is two.
TEST_CASE("pass: a file whose read ran past the slice's deadline is read again by the next slice",
          "[runtime][component_sweep][components][pass_rows]") {
    struct Late {
        std::size_t kind; // the on-demand action of that kind; kKinds = `sweep` over the Java archives
        std::string first, first_bytes, late, late_bytes; // paths in walk order
        std::string late_row;                             // how the late file's row begins, read in full
    };
    const std::vector<Late> cases{
        {kJava, "/r/app/a-1.0.jar", jar(), "/r/app/b.jar",
         build_zip({stored("META-INF/MANIFEST.MF", "Implementation-Version: 2.5\n")}).bytes,
         "comp|java|b|2.5|manifest|"},
        {kPython, "/r/a-1.0.dist-info/METADATA", kPyMeta, "/r/b-2.0.dist-info/METADATA",
         "Metadata-Version: 2.1\nName: late\nVersion: 2.5\n\n", "comp|python|late|2.5|metadata|"},
        {kNode, "/r/node_modules/express/package.json", kPkgJson, "/r/node_modules/zed/package.json",
         R"({"name":"zed","version":"2.5"})", "comp|node|zed|2.5|package_json|"},
        {kNative, "/r/liba.so.1", "x", "/r/libz.so.1", "x", "comp|native|"},
        {kKinds, "/r/app/a-1.0.jar", jar(), "/r/app/b.jar",
         build_zip({stored("META-INF/MANIFEST.MF", "Implementation-Version: 2.5\n")}).bytes,
         "comp|java|b|2.5|manifest|"},
    };
    for (const auto& c : cases) {
        INFO(c.late);
        MemTree tree;
        tree.add_file(c.first, c.first_bytes);
        tree.add_file(c.late, c.late_bytes);
        Targets t;
        t.roots = {"/r"};
        CursorKey key{};
        key.fill(0x44);
        const PlanHash plan{};
        std::vector<std::vector<std::string>> slices; // each slice's lines
        std::string token;
        do {
            PassContext pass;
            pass.plan = plan;
            pass.key = key;
            if (!token.empty()) {
                pass.previous = open_cursor(token, key, plan);
                REQUIRE(pass.previous.has_value());
                pass.state.resume = resume_of(*pass.previous);
            }
            const auto make_fs = [&tree, &c, first = slices.empty()](const Targets&) {
                FsOps fs = tree.ops();
                if (first)
                    fs.open_file = [&tree, &c, open = fs.open_file](const std::string& path) {
                        if (path == c.late)
                            tree.clock += 100s;
                        return open(path);
                    };
                return fs;
            };
            const auto pruned = [](std::string_view, std::size_t) {};
            WalkLimits lim = c.kind == kPython ? python_limits() : c.kind == kNative ? native_limits() : WalkLimits{};
            if (c.kind == kJava)
                lim.max_rows_per_anchor = 2;
            lim.pass = &pass;
            if (c.kind == kKinds) {
                SweepLimits sweep_lim;
                sweep_lim.pass = &pass;
                const std::vector<std::string> order;
                slices.push_back(answer_sweep("linux", {true, false, false, false}, targets_of({{{"/r"}, {}, {}, {}}}),
                                              order, make_fs, readers(), pruned, sweep_lim)
                                     .lines);
            } else {
                slices.push_back(
                    (c.kind == kJava     ? answer_scan("linux", t, make_fs, lim)
                     : c.kind == kPython ? answer_python("linux", t, make_fs, pruned, lim)
                     : c.kind == kNode   ? answer_node("linux", t, make_fs, pruned, lim)
                                         : answer_native("linux", t, make_fs, lim, readers().native, readers().parse))
                        .lines);
            }
            token.clear();
            for (const auto& l : slices.back())
                if (l.starts_with("cursor|"))
                    token = l.substr(7);
        } while (!token.empty() && slices.size() < 3);

        const auto lines_with = [&slices](std::size_t n, std::string_view prefix) {
            std::vector<std::string> v;
            for (const auto& l : slices[n])
                if (l.starts_with(prefix))
                    v.push_back(l);
            return v;
        };
        REQUIRE(slices.size() == 2);
        REQUIRE(lines_with(0, "comp|").size() == 1);
        CHECK(lines_with(0, "comp|")[0].find("|" + c.first + "|") != std::string::npos);
        REQUIRE(lines_with(1, "comp|").size() == 1);
        CHECK(lines_with(1, "comp|")[0].starts_with(c.late_row));
        CHECK(lines_with(1, "comp|")[0].find("|" + c.late + "|") != std::string::npos);
        CHECK(lines_with(1, "coverage|") ==
              std::vector<std::string>{"coverage|complete|slices=2|prior_gaps=0|consistency=not_a_snapshot"});
    }
}

// The cursor carries the count of the folder it lies inside, so a cut archive must leave nothing in that count. The
// first archive holds 2,999 of the folder's 3,000 rows and the deadline passes while the second is being read.
TEST_CASE("sweep pass: an archive cut by the deadline leaves no charge in its folder's row quota",
          "[runtime][component_sweep][components][pass_rows]") {
    MemTree tree;
    tree.add_file("/r/one/a-1.0.jar", fat_jar(2998));
    tree.add_file("/r/one/b-1.0.jar", jar());
    const auto whole = sweep_slices(tree, 1000000);
    REQUIRE(whole.size() == 1);
    const auto whole_rows = comp_lines(whole[0]);
    REQUIRE(whole_rows.size() == 3000);

    tree.fail_read = [&tree](const std::string& path, std::uint64_t, std::size_t) {
        if (path == "/r/one/b-1.0.jar")
            tree.clock += 100s; // this read returns, and the deadline has passed
        return false;
    };
    std::string token;
    const auto first = one_slice(tree, 1000000, token);
    REQUIRE_FALSE(token.empty());
    tree.fail_read = {};
    const auto second = one_slice(tree, 1000000, token);
    CHECK(token.empty());

    auto comps = comp_lines(first);
    CHECK(comps.size() == 2999);
    const auto late = comp_lines(second);
    REQUIRE(late.size() == 1);
    CHECK(late[0].find("|/r/one/b-1.0.jar|") != std::string::npos);
    CHECK(second.status == YUZU_RESULT_STATUS_OK); // no anchor_rows cause
    comps.insert(comps.end(), late.begin(), late.end());
    CHECK((sorted(comps) == sorted(whole_rows))); // parenthesised: a failure does not print 3,000 rows
}

TEST_CASE("sweep pass: a place one slice could not read keeps the pass from reading complete",
          "[runtime][component_sweep][components][pass_rows]") {
    MemTree tree;
    shared_root(tree);
    tree.dangling_dir("/r/app/aaa"); // the first place the walk meets: a gap in slice one

    const auto cut = sweep_slices(tree, 3);
    REQUIRE(cut.size() > 1);
    CHECK(std::ranges::any_of(cut.front().lines, [](const auto& l) { return l.starts_with("gap|"); }));
    CHECK(cut.back().status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(cut.back().provenance.find("dir_unreadable") != std::string::npos);
    for (const auto& a : cut)
        for (const auto& l : a.lines)
            if (l.starts_with("coverage|"))
                CHECK(l.starts_with("coverage|partial"));
}

TEST_CASE("sweep pass: the cycle figures of a resumed pass are the pass totals at any slice size",
          "[runtime][component_sweep][components][pass_rows]") {
    MemTree tree;
    shared_root(tree);
    tree.open_step = 100ms; // every candidate is opened once whatever the cut, so the time is the same too
    const auto whole = sweep_slices(tree, 1000000);
    REQUIRE(whole.size() == 1);
    CHECK(whole[0].entries == 10);
    CHECK(whole[0].elapsed_ms == 400);
    for (const std::size_t per_slice : {1u, 3u, 5u}) {
        INFO("entries per slice " << per_slice);
        const auto cut = sweep_slices(tree, per_slice);
        REQUIRE(cut.size() > 1);
        CHECK(cut.front().entries <= per_slice); // a slice with no cursor starts from zero
        CHECK(cut.back().entries == whole[0].entries);
        CHECK(cut.back().elapsed_ms == whole[0].elapsed_ms);
        CHECK(std::ranges::is_sorted(cut, {}, &SweepAnswer::entries));
        CHECK(std::ranges::is_sorted(cut, {}, &SweepAnswer::elapsed_ms));
    }
}

TEST_CASE("sweep pass: a cursor answered twice gives the same totals, and interleaved passes keep their own",
          "[runtime][component_sweep][components][pass_rows]") {
    MemTree a;
    shared_root(a);
    MemTree b;
    shared_root(b);
    for (int i = 0; i < 6; ++i)
        b.add_file("/r/more/m" + std::to_string(i) + "-1.0.jar", jar());

    std::string first;
    (void)one_slice(a, 3, first);
    REQUIRE_FALSE(first.empty());
    std::string once = first;
    std::string twice = first;
    const auto one = one_slice(a, 3, once);
    const auto again = one_slice(a, 3, twice);
    CHECK(again.entries == one.entries);
    CHECK(again.elapsed_ms == one.elapsed_ms);
    CHECK(one.entries == 6);

    // A's first slice, then B's first, then A's second: A's two slices, nothing of B's
    std::string ta;
    std::string tb;
    (void)one_slice(a, 3, ta);
    CHECK(one_slice(b, 5, tb).entries == 5);
    CHECK(one_slice(a, 3, ta).entries == 6);
    CHECK(one_slice(b, 5, tb).entries == 10);

    // a cursor that is not opened resumes nothing: the refused answer carries no figures
    const SweepAnswer refused = refusal_sweep("linux", kBadCursor);
    CHECK(refused.entries == 0);
    CHECK(refused.elapsed_ms == 0);
}

// ---- the slice: one at a time, the device checked first, paced, and ended by a busy device ----

TEST_CASE("slice: a held slot answers walk_in_progress and a busy device device_busy, neither touching the filesystem",
          "[runtime][component_sweep][components][slice]") {
    MemTree tree;
    shared_root(tree);
    const SweepTargets targets = targets_of(all_kinds("/r"));
    int readings = 0;
    int walks = 0;
    const auto device = [&](bool busy) {
        return std::function<bool()>{[&readings, busy] {
            ++readings;
            return busy;
        }};
    };
    const auto walk = [&] {
        ++walks;
        return answer(tree, targets).answer;
    };
    const auto refuse = [](std::string_view cause) { return refusal_sweep("linux", cause); };
    const auto no_boundary_call = [&] {
        CHECK(walks == 0);
        CHECK(tree.listed.empty());
        CHECK(tree.page_calls.empty());
        CHECK(tree.total_opens == 0);
    };

    std::mutex slot;
    std::promise<void> held, release;
    std::thread holder([&] {
        std::lock_guard<std::mutex> hold(slot);
        held.set_value();
        release.get_future().wait();
    });
    held.get_future().wait();
    const SweepAnswer in_progress = admit_slice(slot, device(true), walk, refuse);
    release.set_value();
    holder.join();
    CHECK(readings == 0); // a walk in progress takes no load reading
    no_boundary_call();
    REQUIRE(in_progress.lines.size() == 1);
    CHECK(in_progress.lines[0] == "status|sweep|constrained|linux:components:walk_in_progress");
    CHECK(in_progress.provenance == "linux:components:walk_in_progress");
    CHECK(in_progress.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(in_progress.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);

    const SweepAnswer busy = admit_slice(slot, device(true), walk, refuse);
    CHECK(readings == 1);
    no_boundary_call();
    REQUIRE(busy.lines.size() == 1);
    CHECK(busy.lines[0] == "status|sweep|constrained|linux:components:device_busy");

    // the control: neither, and the slice runs; and the slot was released by the refused ones
    const SweepAnswer ran = admit_slice(slot, device(false), walk, refuse);
    CHECK(walks == 1);
    CHECK(ran.status == YUZU_RESULT_STATUS_OK);
    CHECK(slot.try_lock()); // not held after a slice
    slot.unlock();
    CHECK_THROWS_AS(admit_slice(slot, {}, []() -> int { throw std::runtime_error("slice"); },
                                [](std::string_view) { return 0; }),
                    std::runtime_error);
    CHECK(slot.try_lock()); // nor after a slice that threw
    slot.unlock();
}

TEST_CASE("slice: a refused action answers its status row alone, with the cause as its token",
          "[runtime][component_sweep][components][slice]") {
    for (const std::string_view cause : {kWalkInProgress, kDeviceBusy}) {
        const Answer a = refusal_answer("native", "windows", cause);
        REQUIRE(a.lines.size() == 1);
        CHECK(a.lines[0] == "status|native|constrained|windows:components:" + std::string(cause));
        CHECK_FALSE(a.verdict.complete);
        CHECK(a.res.rows.empty());
    }
}

TEST_CASE("slice: the walk's wall leaves the answer's reserve, and the governor's slice is the walk's",
          "[runtime][component_sweep][components][slice]") {
    CHECK(kSliceWall == 45s);
    CHECK(kSliceWall - kWalkWall == kAnswerReserve);
    const auto l = slice_limits();
    CHECK(l.slice == kWalkWall);
    CHECK(l.max_stalls == 1);
    CHECK(yuzu::shared::file_search::valid(l));
}

TEST_CASE("slice: the pace comes before every listing and open, and a listing is timed for the back-off",
          "[runtime][component_sweep][components][slice]") {
    MemTree tree;
    shared_root(tree);
    tree.list_step = 100ms;
    tree.open_step = 100ms;
    int naps = 0;
    namespace fsr = yuzu::shared::file_search;
    fsr::GovernorLimits limits = slice_limits();
    limits.work_quantum = 50ms;
    fsr::SliceGovernor gov(limits, {[&] { return tree.clock; },
                                     [&](std::chrono::milliseconds d) {
                                         ++naps;
                                         tree.clock += d;
                                     }});
    const FsOps plain = tree.ops();
    const FsOps fs = paced(plain, gov);

    const auto first = fs.list("/r", 100);
    const auto expected = plain.list("/r", 100);
    CHECK(first.entries.size() == expected.entries.size());
    CHECK(naps == 0); // no work has passed before the first listing
    (void)fs.list("/r/app", 100);
    CHECK(naps == 1); // the first listing's 100 ms of work earned a nap before the second
    (void)fs.list_page("/r/app", {}, 100, {});
    CHECK(naps == 2);
    const std::size_t opens_before = static_cast<std::size_t>(tree.total_opens);
    CHECK(fs.open_file("/r/app/lib/a-1.0.jar").has_value());
    CHECK(static_cast<std::size_t>(tree.total_opens) == opens_before + 1);
    CHECK(naps == 3);
    CHECK_FALSE(fs.open_file("/r/missing").has_value()); // what the leg answers is what the walk gets
}

TEST_CASE("sweep pass: a slice a yield ends, wherever it falls, hands on its cursor and the pass finds what one sweep finds",
          "[runtime][component_sweep][components][pass_rows][slice]") {
    MemTree tree;
    shared_root(tree);
    const auto whole = sweep_slices(tree, 1000000);
    REQUIRE(whole.size() == 1);
    std::size_t yields = 0;
    for (std::size_t asked_for = 1; asked_for <= 60; ++asked_for) {
        INFO("the yield is asked for at question " << asked_for);
        std::size_t asked = 0;
        const auto cut = sweep_slices(tree, 1000000, [&] { return ++asked == asked_for; });
        const auto has = [](const SweepAnswer& a, std::string_view prefix) {
            return std::ranges::any_of(a.lines, [&](const auto& l) { return l.starts_with(prefix); });
        };
        // A yield before the walk had moved anything ends the pass, constrained, with no cursor to retry.
        if (cut.size() == 1 && cut[0].status != YUZU_RESULT_STATUS_OK) {
            CHECK_FALSE(has(cut[0], "cursor|"));
            CHECK(has(cut[0], "coverage|partial"));
            CHECK(asked_for <= 2);
            continue;
        }
        std::vector<std::string> comps;
        for (std::size_t i = 0; i < cut.size(); ++i) {
            const bool last = i + 1 == cut.size();
            const auto lines = comp_lines(cut[i]);
            comps.insert(comps.end(), lines.begin(), lines.end());
            CHECK(has(cut[i], "cursor|") == !last);
            CHECK(has(cut[i], "coverage|partial") == !last); // a slice that ends early says so, at the last moment too
            // the slice a yield ended says the device was busy on its sweep row and on the kinds with work left,
            // beside its rows and its cursor, and none says slice_end or budget_time
            CHECK((cut[i].lines[0] == "status|sweep|constrained|linux:components:device_busy") == !last);
            CHECK(has(cut[i], "status|java|constrained|linux:components:device_busy") == !last);
            CHECK_FALSE(has(cut[i], "status|sweep|constrained|linux:components:slice_end"));
            CHECK_FALSE(has(cut[i], "status|sweep|constrained|linux:components:budget_time"));
        }
        CHECK(sorted(comps) == sorted(comp_lines(whole[0])));
        yields += cut.size() > 1 ? 1 : 0;
    }
    CHECK(yields > 5); // the yield fell inside the walk for many questions
}

// ---- the cursor and the plan a slice is run under ----

TEST_CASE("slice: a plan is the roots, the kind's bounds and the mount lists, and nothing else",
          "[runtime][component_sweep][components][slice]") {
    Targets t;
    t.roots = {"/r"};
    const PlanHash base = plan_hash(plan_of_action("linux", Kind::java, "", t));
    CHECK(plan_hash(plan_of_action("linux", Kind::java, "", t)) == base);
    CHECK(plan_hash(plan_of_action("macos", Kind::java, "", t)) != base);
    CHECK(plan_hash(plan_of_action("linux", Kind::native, "", t)) != base);
    CHECK(plan_hash(plan_of_action("linux", Kind::java, "/r", t)) != base); // the operator root is named
    Targets other = t;
    other.roots = {"/r", "/s"};
    CHECK(plan_hash(plan_of_action("linux", Kind::java, "", other)) != base);
    other = t;
    other.network_mounts = {"/r/nfs"};
    CHECK(plan_hash(plan_of_action("linux", Kind::java, "", other)) != base);
    other = t;
    other.local_mounts_below = {"/r/disk"};
    CHECK(plan_hash(plan_of_action("linux", Kind::java, "", other)) != base);
    other = t;
    other.roots_link_skipped = 3; // a count the answer reports, no part of what is walked
    CHECK(plan_hash(plan_of_action("linux", Kind::java, "", other)) == base);

    // the sweep's: the kinds asked for, each with its roots; the order they are asked in is no part of it
    const SweepTargets st = targets_of(all_kinds("/r"));
    const PlanHash all = plan_hash(plan_of_sweep("linux", {true, true, true, true}, st, SweepLimits{}));
    CHECK(plan_hash(plan_of_sweep("linux", {true, true, true, false}, st, SweepLimits{})) != all);
    SweepLimits other_rows;
    other_rows.max_output_bytes = 1;
    CHECK(plan_hash(plan_of_sweep("linux", {true, true, true, true}, st, other_rows)) != all);
    SweepLimits other_slice;
    other_slice.max_entries = 7; // a per-slice bound: the same walk
    other_slice.max_wall = 1s;
    CHECK(plan_hash(plan_of_sweep("linux", {true, true, true, true}, st, other_slice)) == all);
}

TEST_CASE("slice: a refusal by the cursor, the slot or the device comes before the targets are planned, and the plan's after",
          "[runtime][component_sweep][components][slice]") {
    MemTree tree;
    shared_root(tree);
    const SweepTargets targets = targets_of(all_kinds("/r"));
    const KindSet kinds{true, true, true, true};
    CursorKey key{};
    key.fill(0x66);
    const SweepLimits base;
    const PlanHash request = request_of_sweep("linux", kinds, base);
    const WalkPlan plan = plan_of_sweep("linux", kinds, targets, base);
    int readings = 0;
    bool busy = false;
    const std::function<bool()> device = [&] {
        ++readings;
        return busy;
    };
    std::mutex slot;
    int planned = 0; // each planning is the mount table read, the root opens and the python parents' listings
    int walks = 0;
    const auto slice = [&](std::string_view cursor, const PlanHash& req, const WalkPlan& planned_as, std::size_t entries,
                           const CursorKey& under = {}) {
        SweepLimits lim;
        lim.max_entries = entries;
        return run_slice(
            slot, cursor, under == CursorKey{} ? key : under, req, device, {},
            [&] {
                ++planned;
                return planned_as;
            },
            [&](PassContext& pass) {
                ++walks;
                lim.pass = &pass;
                return answer(tree, targets, kinds, lim).answer;
            },
            [](std::string_view cause) { return refusal_sweep("linux", cause); });
    };
    const auto cursor_of = [](const SweepAnswer& a) {
        for (const auto& l : a.lines)
            if (l.starts_with("cursor|"))
                return l.substr(7);
        return std::string{};
    };
    const auto nothing_done = [&] {
        CHECK(planned == 0);
        CHECK(walks == 0);
        CHECK(tree.listed.empty());
        CHECK(tree.page_calls.empty());
        CHECK(tree.total_opens == 0);
    };
    const auto refused_with = [](const SweepAnswer& a, std::string_view cause) {
        REQUIRE(a.lines.size() == 1);
        CHECK(a.lines[0] == "status|sweep|constrained|linux:components:" + std::string(cause));
    };

    // two slices of one pass, the second resumed from the token the first handed back: the plan is made twice
    const SweepAnswer first = slice("", request, plan, 4);
    REQUIRE(first.lines.size() > 1);
    const std::string token = cursor_of(first);
    REQUIRE_FALSE(token.empty());
    const SweepAnswer second = slice(token, request, plan, 1000000);
    CHECK(cursor_of(second).empty());
    CHECK(walks == 2);
    CHECK(planned == 2);
    CHECK(readings == 2);

    // a token this request cannot have been issued for is refused whatever else is wrong, and nothing is done:
    // not planned, not walked, no device reading, no listing or open
    const KindSet fewer{true, true, true, false};
    const PlanHash other_request = request_of_sweep("linux", fewer, base);
    const std::string other_token = cursor_of(slice("", other_request, plan, 4));
    REQUIRE_FALSE(other_token.empty());
    CursorKey other_key{};
    other_key.fill(0x67);
    const std::string foreign_key_token = cursor_of(slice("", request, plan, 4, other_key));
    REQUIRE_FALSE(foreign_key_token.empty());
    std::promise<void> held, release;
    std::thread holder([&] {
        std::lock_guard<std::mutex> hold(slot);
        held.set_value();
        release.get_future().wait();
    });
    held.get_future().wait();
    walks = readings = planned = 0;
    tree.listed.clear();
    tree.page_calls.clear();
    tree.total_opens = 0;
    for (const std::string& cursor : {std::string("cc1.garbage.00"), other_token, foreign_key_token,
                                      std::string(70000, 'a')}) {
        refused_with(slice(cursor, request, plan, 4), "bad_cursor");
        nothing_done();
        CHECK(readings == 0);
    }
    // the same token under its own request: the held slot answers, and the device is not asked
    refused_with(slice(token, request, plan, 4), "walk_in_progress");
    release.set_value();
    holder.join();
    nothing_done();
    CHECK(readings == 0);

    // a busy device is answered next, still before any planning
    busy = true;
    refused_with(slice(token, request, plan, 4), "device_busy");
    refused_with(slice("", request, plan, 4), "device_busy");
    nothing_done();
    CHECK(readings == 2);
    busy = false;

    // the plan the targets made comes last: a token whose plan is not it is refused, after the planning and
    // before the walk
    WalkPlan other_plan = plan;
    other_plan.operator_root = "/elsewhere";
    refused_with(slice(token, request, other_plan, 4), "bad_cursor");
    CHECK(planned == 1);
    CHECK(walks == 0);
    CHECK(slot.try_lock()); // none of it left the slot held
    slot.unlock();

    // a token sealed under another key is not opened
    CHECK_FALSE(open_cursor(token, other_key, request).has_value());
}
