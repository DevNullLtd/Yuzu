/**
 * test_component_fs_win.cpp -- tests for the Windows binding of the components plugin
 * (agents/plugins/components/src/component_fs_win.cpp, component_legs_win.hpp): the Program Files
 * roots, the WindowsApps exclusion, the planning of the targets and the scan that uses them. The shared
 * Windows leg itself (names, paths, the volume rule, records, ranged reads, the no-reparse listing and
 * open) is tested in test_fs_walk_win.cpp.
 *
 * TWO LAYERS.
 *   - Every OS: the pure decisions of component_legs_win.hpp over plain values and an in-memory tree. No
 *     Windows header, no filesystem, no clock: the Program Files roots and the WindowsApps exclusion, the
 *     planning of the targets against the fixed-volume rule and the known-folder lookups.
 *   - Windows only: the walk over the real leg (a junction, a whole walk) and the live known-folder roots,
 *     over a real salted temporary tree.
 *
 * PROVENANCE. SYNTHETIC: the fixtures in this file are built here, and no test loads a capture. The
 * plugin's real capture is agents/plugins/components/docs/samples/windows.txt.
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - accepting a drive root, a UNC path or a repeated root in windows_candidate_roots fails the roots
 *    case: one walk could spend its entry budget on a whole drive.
 *  - dropping a UNC root without counting it, or a relative / empty / drive-root path without setting
 *    mount_table_unreadable, fails the candidate-count cases and the no-silent-supported case: a Program
 *    Files tree that was never walked would read as a clean supported answer.
 *  - counting a volume whose type cannot be told (UNKNOWN, NO_ROOT_DIR) as a skipped network drive, or
 *    folding the three DriveClass answers into a bool, fails the planning cases: an all-dropped host
 *    would answer supported with zero rows and one informational token.
 *  - comparing the WindowsApps path case-sensitively fails the exclusion case.
 *  - a windows_walk_policy that excludes nothing fails both WindowsApps cases, which build their policy
 *    from it: it is the function the plugin hands the walk for `scan` and for `native`, so the plugin
 *    cannot drop the exclusion without this builder changing.
 *  - treating a failed known-folder lookup as an empty host (supported, no rows) fails the lookup case.
 *  - dropping `policy` from scan()'s call to walk() (or from answer_scan's call to scan()) fails the scan
 *    case: WindowsApps would be listed, nothing counted, and the status row would carry no token.
 *  - opening a file by its joined path (a path-resolving open) fails the junction case on Windows: the
 *    junction would be followed and the secret under its target opened.
 */
#include <catch2/catch_test_macros.hpp>

#include "component_fixture_tree.hpp" // build_zip and the in-memory FsOps the scan case runs over
#include "component_legs_win.hpp"
#include "component_native_parsers.hpp" // is_windows_native_candidate: the walk policy the WindowsApps case uses
#include "component_scan.hpp"           // answer_scan: the scan path the same exclusion must reach
#include "component_walk.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "test_helpers.hpp"              // yuzu::test::TempDir
#include "win_junction_test_support.hpp"  // yuzu::test::create_junction / JunctionCleanup

#include <filesystem>
#include <fstream>
#endif

using namespace yuzu::components;
using Type = DirEntry::Type;

TEST_CASE("component_legs_win: the roots are both Program Files trees in walk order and never a drive root",
          "[components][fs_win]") {
    CHECK(windows_candidate_roots("C:\\Program Files", "C:\\Program Files (x86)").roots ==
          std::vector<std::string>{"C:/Program Files", "C:/Program Files (x86)"});
    // A trailing separator is dropped; a second drive is a second root.
    CHECK(windows_candidate_roots("D:\\Program Files\\", "C:\\Program Files (x86)\\").roots ==
          std::vector<std::string>{"D:/Program Files", "C:/Program Files (x86)"});

    // A drive root is no root at all, and the other root is still offered.
    CHECK(windows_candidate_roots("C:\\", "C:\\Program Files (x86)").roots == std::vector<std::string>{"C:/Program Files (x86)"});
    CHECK(windows_candidate_roots("C:\\Program Files", "D:/").roots == std::vector<std::string>{"C:/Program Files"});
    CHECK(windows_candidate_roots("C:\\", "D:\\").roots.empty());

    // The same tree twice (a 32-bit view, a spelling that differs only in case) is one root, and a
    // repeat is the one thing left out without a count: nothing is lost by it.
    const Targets twice = windows_candidate_roots("C:\\Program Files", "c:\\program files");
    CHECK(twice.roots == std::vector<std::string>{"C:/Program Files"});
    CHECK(twice.roots_network_skipped == 0);
    CHECK_FALSE(twice.mount_table_unreadable);
}

TEST_CASE("component_legs_win: every candidate that is not walked is counted or constrains the answer",
          "[components][fs_win]") {
    using Kind = KnownFolderPath;
    // The classification: a UNC path is network; a drive path is a root; everything else cannot be walked.
    CHECK(classify_known_folder_path("C:\\Program Files") == Kind::root);
    CHECK(classify_known_folder_path("c:/Program Files/") == Kind::root);
    CHECK(classify_known_folder_path("\\\\server\\share\\pf") == Kind::network);
    CHECK(classify_known_folder_path("//server/share") == Kind::network);
    for (const char* odd : {"", "Program Files", "\\Program Files", "C:", "C:\\", "D:/", "\\\\", "\\\\\\x",
                            "\\\\?\\C:\\Program Files", "\\\\.\\C:\\Program Files", "C;\\Program Files"}) {
        INFO("path: " << odd);
        CHECK(classify_known_folder_path(odd) == Kind::unnameable); // never network, never a root
    }

    // A UNC path is a counted network root, not a silent drop.
    const Targets unc = windows_candidate_roots("\\\\srv\\share\\pf", "C:\\Program Files (x86)");
    CHECK(unc.roots == std::vector<std::string>{"C:/Program Files (x86)"});
    CHECK(unc.roots_network_skipped == 1);
    CHECK_FALSE(unc.mount_table_unreadable);
    const Targets both_unc = windows_candidate_roots("\\\\srv\\a", "\\\\srv\\b");
    CHECK(both_unc.roots.empty());
    CHECK(both_unc.roots_network_skipped == 2);

    // A path that names no walkable directory (empty, relative, a bare drive root) constrains.
    const std::vector<std::pair<const char*, const char*>> unnameable = {{"", "C:\\Program Files (x86)"},
                                                                        {"C:\\Program Files", "Program Files"},
                                                                        {"C:\\", "C:\\Program Files (x86)"},
                                                                        {"C:\\Program Files", "D:/"}};
    for (const auto& [a, b] : unnameable) {
        INFO(a << " | " << b);
        const Targets t = windows_candidate_roots(a, b);
        CHECK(t.mount_table_unreadable);
        CHECK(t.roots_network_skipped == 0);
    }
    // A candidate that is usable, with no UNC and no oddity, sets nothing.
    CHECK_FALSE(windows_candidate_roots("C:\\Program Files", "C:\\Program Files (x86)").mount_table_unreadable);
}

TEST_CASE("component_legs_win: WindowsApps is excluded by exact path, case-insensitively, and counted",
          "[components][fs_win]") {
    const std::vector<std::string> roots = {"C:/Program Files", "C:/Program Files (x86)"};
    const auto excluded = windows_excluded_dirs(roots);
    REQUIRE(excluded.size() == 2);
    CHECK(excluded[0] == "C:/Program Files/WindowsApps");
    CHECK(excluded[1] == "C:/Program Files (x86)/WindowsApps");

    CHECK(is_windows_excluded_dir(excluded, "C:/Program Files/WindowsApps"));
    CHECK(is_windows_excluded_dir(excluded, "C:/Program Files/windowsapps"));
    CHECK(is_windows_excluded_dir(excluded, "c:/PROGRAM FILES (X86)/WINDOWSAPPS"));
    // Exact path only: a sibling with the prefix, a child and the same name elsewhere are not it.
    CHECK_FALSE(is_windows_excluded_dir(excluded, "C:/Program Files/WindowsApps2"));
    CHECK_FALSE(is_windows_excluded_dir(excluded, "C:/Program Files/WindowsApps/Pkg"));
    CHECK_FALSE(is_windows_excluded_dir(excluded, "C:/Program Files/Vendor/WindowsApps"));
    CHECK_FALSE(is_windows_excluded_dir(excluded, "D:/Program Files/WindowsApps"));

    // Through the real walk: the directory is never listed, is counted once, and its sibling is read.
    std::map<std::string, std::vector<DirEntry>> tree;
    tree["C:/Program Files"] = {{"App", Type::dir}, {"windowsapps", Type::dir}, {"WindowsApps2", Type::dir}};
    tree["C:/Program Files/App"] = {{"lib.dll", Type::file}};
    tree["C:/Program Files/windowsapps"] = {{"Pkg", Type::dir}};
    tree["C:/Program Files/windowsapps/Pkg"] = {{"hidden.dll", Type::file}};
    tree["C:/Program Files/WindowsApps2"] = {{"other.dll", Type::file}};
    std::vector<std::string> listed;
    FsOps fs;
    fs.list = [&](const std::string& dir, std::size_t) {
        listed.push_back(dir);
        ListResult r;
        const auto it = tree.find(dir);
        if (it == tree.end())
            r.error = true;
        else
            r.entries = it->second;
        return r;
    };
    fs.now = [] { return std::chrono::steady_clock::time_point{}; };
    // The policy the plugin hands the walk (windows_walk_policy), with `native`'s candidate test.
    Targets one;
    one.roots = {"C:/Program Files"};
    WalkPolicy policy = windows_walk_policy(one);
    policy.is_candidate = &is_windows_native_candidate;

    const std::vector<std::string>& one_root = one.roots;
    const WalkResult w = walk(one_root, WalkLimits{}, fs, std::chrono::steady_clock::time_point::max(), policy);
    CHECK(w.stop == Stop::complete);
    CHECK(w.stats.dirs_excluded == 1);
    CHECK(std::ranges::find(listed, "C:/Program Files/windowsapps") == listed.end());
    CHECK(std::ranges::find(listed, "C:/Program Files/windowsapps/Pkg") == listed.end());
    std::vector<std::string> paths;
    for (const auto& c : w.candidates)
        paths.push_back(c.path);
    CHECK(paths == std::vector<std::string>{"C:/Program Files/App/lib.dll", "C:/Program Files/WindowsApps2/other.dll"});
}

TEST_CASE("component_legs_win: the scan keeps out of WindowsApps too and says so on a supported row",
          "[components][fs_win]") {
    namespace fx = yuzu::components::fixture;
    // Three Java archives: one in an application, one under WindowsApps (any case), one under a
    // sibling that only shares the prefix.
    const auto build = [] {
        fx::MemTree tree;
        const std::string jar = fx::build_zip({fx::stored("a.class", "x")}).bytes;
        tree.add_file("C:/Program Files/App/lib-1.0.jar", jar);
        tree.add_file("C:/Program Files/windowsapps/Pkg/hidden-2.0.jar", jar);
        tree.add_file("C:/Program Files/WindowsApps2/other-3.0.jar", jar);
        return tree;
    };
    const auto row_paths = [](const Answer& a) {
        std::vector<std::string> paths;
        for (const auto& r : a.res.rows)
            paths.push_back(r.path);
        return paths;
    };
    Targets t;
    t.roots = {"C:/Program Files"};
    const WalkPolicy policy = windows_walk_policy(t); // the scan's: Java archives, WindowsApps skipped

    fx::MemTree tree = build();
    const Answer a = answer_scan("windows", t, [&](const Targets&) { return tree.ops(); }, WalkLimits{}, policy);

    // Never listed, never opened, counted once; the finished walk is a supported row naming the skip.
    CHECK(a.res.stats.dirs_excluded == 1);
    CHECK(std::ranges::find(tree.listed, "C:/Program Files/windowsapps") == tree.listed.end());
    CHECK(std::ranges::find(tree.listed, "C:/Program Files/windowsapps/Pkg") == tree.listed.end());
    CHECK(tree.opens.count("C:/Program Files/windowsapps/Pkg/hidden-2.0.jar") == 0);
    CHECK(a.verdict.complete);
    CHECK(a.verdict.level == yuzu::shared::StatusLevel::supported);
    REQUIRE_FALSE(a.lines.empty());
    CHECK(a.lines[0] == "status|java|supported|windows:components:package_tree_skipped");
    CHECK(row_paths(a) == std::vector<std::string>{"C:/Program Files/App/lib-1.0.jar",
                                                   "C:/Program Files/WindowsApps2/other-3.0.jar"});

    // The default policy excludes nothing, which is every POSIX leg's scan: same tree, nothing counted.
    fx::MemTree open_tree = build();
    const Answer b = answer_scan("windows", t, [&](const Targets&) { return open_tree.ops(); }, WalkLimits{});
    CHECK(b.res.stats.dirs_excluded == 0);
    CHECK(b.lines[0] == "status|java|supported|-");
    CHECK(row_paths(b).size() == 3);
}

TEST_CASE("component_legs_win: a failed known-folder lookup walks nothing and says so, never an empty host",
          "[components][fs_win]") {
    int asked = 0;
    const DriveClassTest fixed = [&asked](char) {
        ++asked;
        return DriveClass::fixed;
    };
    using Folder = std::optional<std::string>;

    // Both lookups answered: both roots, in order, the flag clear.
    const Targets ok = windows_targets_from_known_folders(Folder{"C:\\Program Files"},
                                                          Folder{"C:\\Program Files (x86)"}, fixed);
    CHECK(ok.roots == std::vector<std::string>{"C:/Program Files", "C:/Program Files (x86)"});
    CHECK_FALSE(ok.mount_table_unreadable);
    CHECK(asked == 2);

    // Either lookup failing: no roots, the flag set, the drive test never asked.
    asked = 0;
    for (const auto& [pf, pf86] : {std::pair{Folder{}, Folder{"C:\\Program Files (x86)"}},
                                   std::pair{Folder{"C:\\Program Files"}, Folder{}},
                                   std::pair{Folder{}, Folder{}}}) {
        const Targets t = windows_targets_from_known_folders(pf, pf86, fixed);
        CHECK(t.roots.empty());
        CHECK(t.mount_table_unreadable);
    }
    // Both answered but neither can be walked (an empty string, a relative path): the same answer, and
    // the drive test is not asked about a path that names no drive.
    const Targets unusable = windows_targets_from_known_folders(Folder{"Program Files"}, Folder{""}, fixed);
    CHECK(unusable.roots.empty());
    CHECK(unusable.mount_table_unreadable);
    CHECK(asked == 0);

    // Two UNC paths are two counted network roots: nothing walked, and not a failed lookup either.
    const Targets unc = windows_targets_from_known_folders(Folder{"\\\\srv\\share\\pf"}, Folder{"\\\\srv\\share\\pf86"}, fixed);
    CHECK(unc.roots.empty());
    CHECK(unc.roots_network_skipped == 2);
    CHECK_FALSE(unc.mount_table_unreadable);
    CHECK(asked == 0);

    // A usable root on a drive that is not fixed is a skipped root, not a failed lookup.
    const Targets removable = windows_targets_from_known_folders(Folder{"D:\\Program Files"},
                                                                 Folder{"D:\\Program Files (x86)"},
                                                                 [](char) { return DriveClass::not_fixed; });
    CHECK(removable.roots.empty());
    CHECK(removable.roots_network_skipped == 2);
    CHECK_FALSE(removable.mount_table_unreadable);
}

TEST_CASE("component_legs_win: the sweep asks one root lookup for java and native; python and node have no leg",
          "[components][fs_win]") {
    int asked = 0;
    const std::function<Targets()> lookup = [&asked] {
        ++asked;
        Targets t;
        t.roots = {"C:/Program Files", "C:/Program Files (x86)"};
        return t;
    };

    const SweepTargets all = plan_windows_sweep_targets({true, true, true, true}, lookup);
    CHECK(asked == 1);
    CHECK(all.all.roots == lookup().roots);
    REQUIRE(all.kinds[0].has_value()); // java
    REQUIRE(all.kinds[3].has_value()); // native
    CHECK(all.kinds[0]->roots == all.all.roots);
    CHECK(all.kinds[3]->roots == all.all.roots);
    CHECK_FALSE(all.kinds[1].has_value()); // python
    CHECK_FALSE(all.kinds[2].has_value()); // node

    const SweepTargets native = plan_windows_sweep_targets({false, false, false, true}, lookup);
    CHECK_FALSE(native.kinds[0].has_value());
    CHECK(native.kinds[3].has_value());

    // Only kinds without a leg: nothing is looked up and nothing reads as a failed lookup.
    asked = 0;
    const SweepTargets none = plan_windows_sweep_targets({false, true, true, false}, lookup);
    CHECK(asked == 0);
    CHECK(none.all.roots.empty());
    CHECK_FALSE(none.all.mount_table_unreadable);
    for (const auto& k : none.kinds)
        CHECK_FALSE(k.has_value());

    // A failed lookup reaches the union and each kind it serves.
    const SweepTargets failed = plan_windows_sweep_targets({true, false, false, true}, [] {
        Targets t;
        t.mount_table_unreadable = true;
        return t;
    });
    CHECK(failed.all.mount_table_unreadable);
    CHECK(failed.kinds[0]->mount_table_unreadable);
    CHECK(failed.kinds[3]->mount_table_unreadable);
}

TEST_CASE("component_legs_win: plan_windows_targets keeps fixed-drive roots in order and counts the others",
          "[components][fs_win]") {
    std::vector<char> asked;
    const DriveClassTest by_drive = [&asked](char drive) {
        asked.push_back(drive);
        if (drive == 'C' || drive == 'E')
            return DriveClass::fixed;
        return drive == 'Q' ? DriveClass::unknown : DriveClass::not_fixed;
    };
    const auto candidates = [](std::vector<std::string> roots) {
        Targets c;
        c.roots = std::move(roots);
        return c;
    };

    const Targets t = plan_windows_targets(candidates({"C:/Program Files", "Z:/Program Files", "e:/Apps", "D:/Program Files"}),
                                           by_drive);
    CHECK(t.roots == std::vector<std::string>{"C:/Program Files", "e:/Apps"}); // walk order kept
    CHECK(t.roots_network_skipped == 2);                                      // Z: (mapped) and D: (optical)
    CHECK(asked == std::vector<char>{'C', 'Z', 'E', 'D'});                    // asked about the upper-case letter
    CHECK(t.network_mounts.empty());
    CHECK(t.roots_link_skipped == 0);
    CHECK_FALSE(t.mount_table_unreadable);

    // A drive whose type cannot be told is NOT a skipped network drive: it constrains the answer, and an
    // unestablished root list walks nothing.
    const Targets unknown = plan_windows_targets(candidates({"C:/Program Files", "Q:/Program Files"}), by_drive);
    CHECK(unknown.mount_table_unreadable);
    CHECK(unknown.roots_network_skipped == 0);
    CHECK(unknown.roots.empty());

    // The counts and the flag the candidates already carry (a UNC root, an unnameable path) survive the vetting.
    Targets carried = candidates({"C:/Program Files"});
    carried.roots_network_skipped = 1;
    CHECK(plan_windows_targets(carried, by_drive).roots_network_skipped == 1);
    Targets flagged = candidates({"C:/Program Files"});
    flagged.mount_table_unreadable = true;
    const Targets still = plan_windows_targets(flagged, by_drive);
    CHECK(still.mount_table_unreadable);
    CHECK(still.roots.empty());

    // A candidate that does not name a drive cannot be asked about and is not walked: it constrains.
    asked.clear();
    const Targets odd = plan_windows_targets(candidates({"/opt/app", "app", "", "C:/Program Files"}), by_drive);
    CHECK(odd.mount_table_unreadable);
    CHECK(odd.roots.empty());
    CHECK(asked == std::vector<char>{'C'});

    // A bare drive root is no root even when its drive is fixed: it is not asked about and it constrains, so
    // a whole drive is never walked (windows_candidate_roots drops it first; this is the second guard).
    asked.clear();
    const Targets bare = plan_windows_targets(candidates({"C:/Program Files", "C:/"}), by_drive);
    CHECK(bare.mount_table_unreadable);
    CHECK(bare.roots.empty());
    CHECK(asked == std::vector<char>{'C'}); // the Program Files root only
    asked.clear();
    const Targets bare_alone = plan_windows_targets(candidates({"e:/"}), by_drive);
    CHECK(bare_alone.mount_table_unreadable);
    CHECK(bare_alone.roots.empty());
    CHECK(asked.empty());

    // Nothing fixed: nothing walked, every root counted.
    const Targets none = plan_windows_targets(candidates({"C:/Program Files", "C:/Program Files (x86)"}),
                                              [](char) { return DriveClass::not_fixed; });
    CHECK(none.roots.empty());
    CHECK(none.roots_network_skipped == 2);
    CHECK_FALSE(none.mount_table_unreadable);
}

TEST_CASE("component_legs_win: a host whose every candidate was dropped never answers supported with nothing said",
          "[components][fs_win]") {
    namespace fx = yuzu::components::fixture;
    using Folder = std::optional<std::string>;
    const auto answer_for = [](const Folder& pf, const Folder& pf86, DriveClass drive, bool& walked) {
        const Targets t = windows_targets_from_known_folders(pf, pf86, [drive](char) { return drive; });
        fx::MemTree tree;
        return answer_scan("windows", t, [&](const Targets&) {
            walked = true;
            return tree.ops();
        }, WalkLimits{});
    };
    constexpr const char* kUnreadable = "status|java|constrained|windows:components:mount_table_unreadable";
    constexpr const char* kNetwork = "status|java|supported|windows:components:network_fs_skipped";

    struct Case {
        const char* what;
        Folder pf, pf86;
        DriveClass drive;
        const char* status;
        std::size_t roots_skipped;
    };
    const std::vector<Case> cases = {
        {"drive type cannot be told", Folder{"C:\\Program Files"}, Folder{"C:\\Program Files (x86)"}, DriveClass::unknown,
         kUnreadable, 0},
        {"both paths unnameable", Folder{"Program Files"}, Folder{""}, DriveClass::fixed, kUnreadable, 0},
        {"one UNC, one unnameable", Folder{"\\\\srv\\share"}, Folder{"C:\\"}, DriveClass::fixed, kUnreadable, 1},
        {"a lookup failed", Folder{}, Folder{"C:\\Program Files (x86)"}, DriveClass::fixed, kUnreadable, 0},
        // Informational by ruling, but never silent: the row names the skip and the count is reported.
        {"both UNC", Folder{"\\\\srv\\a"}, Folder{"\\\\srv\\b"}, DriveClass::fixed, kNetwork, 2},
        {"both on a network or optical drive", Folder{"D:\\Program Files"}, Folder{"D:\\Program Files (x86)"},
         DriveClass::not_fixed, kNetwork, 2},
    };
    for (const Case& c : cases) {
        INFO(c.what);
        bool walked = false;
        const Answer a = answer_for(c.pf, c.pf86, c.drive, walked);
        REQUIRE_FALSE(a.lines.empty());
        CHECK(a.lines[0] == c.status);
        CHECK(a.res.rows.empty());
        CHECK(a.roots_skipped == c.roots_skipped);
        // The invariant itself: no answer is supported with the bare `-` token and zero rows because the
        // plan dropped everything it was given.
        CHECK_FALSE((a.verdict.level == yuzu::shared::StatusLevel::supported && a.verdict.tokens.empty()));
        CHECK(walked == (std::string_view{c.status} == kNetwork)); // a constrained answer never reaches the filesystem
    }
}

TEST_CASE("component_legs_win: an operator root is kept on a fixed drive and refused on any other",
          "[components][fs_win][operator_root]") {
    std::vector<char> asked;
    const auto drive_is = [&asked](DriveClass c) {
        return DriveClassTest{[&asked, c](char drive) {
            asked.push_back(drive);
            return c;
        }};
    };

    // A fixed drive: the one root, in the walk's form, and the volume was asked once about its own letter.
    const Targets fixed = plan_windows_operator_targets("D:\\data\\app", drive_is(DriveClass::fixed));
    CHECK(fixed.roots == std::vector<std::string>{"D:/data/app"});
    CHECK_FALSE(fixed.root_cause);
    CHECK_FALSE(fixed.mount_table_unreadable);
    CHECK(fixed.roots_network_skipped == 0); // the one root asked for is never a skipped root
    CHECK(fixed.local_mounts_below.empty());
    CHECK(fixed.only_device == 0);
    CHECK(asked == std::vector<char>{'D'});

    // A network, removable, optical or RAM drive is refused, and a drive whose type cannot be told is
    // unreadable: neither is walked, and neither is a skipped count.
    const Targets other = plan_windows_operator_targets("D:\\data", drive_is(DriveClass::not_fixed));
    CHECK(other.roots.empty());
    CHECK(other.root_cause == RootCause::refused);
    CHECK(other.roots_network_skipped == 0);
    const Targets unknown = plan_windows_operator_targets("D:\\data", drive_is(DriveClass::unknown));
    CHECK(unknown.roots.empty());
    CHECK(unknown.root_cause == RootCause::unreadable);

    // Not a drive path at all: nothing to walk, and the drive is never asked.
    asked.clear();
    for (const char* odd : {"", "data", "\\\\srv\\share\\x", "C:", "C:\\"}) {
        INFO(odd);
        const Targets t = plan_windows_operator_targets(odd, drive_is(DriveClass::fixed));
        CHECK(t.roots.empty());
        CHECK(t.root_cause == RootCause::invalid);
    }
    CHECK(asked.empty());
}

TEST_CASE("component_legs_win: the disk's verdict on an operator root names why it is not walked",
          "[components][fs_win][operator_root]") {
    using S = yuzu::shared::fs_walk::RootState;
    const auto planned = [] { return plan_windows_operator_targets("C:\\x\\y", [](char) { return DriveClass::fixed; }); };

    Targets ok = planned();
    judge_windows_operator_root(ok, S::ok);
    CHECK(ok.roots == std::vector<std::string>{"C:/x/y"});
    CHECK_FALSE(ok.root_cause);

    const std::pair<S, RootCause> causes[] = {{S::is_link, RootCause::link},
                                              {S::not_found, RootCause::not_found},
                                              {S::not_a_directory, RootCause::not_directory},
                                              {S::other, RootCause::unreadable}};
    for (const auto& [state, cause] : causes) {
        Targets t = planned();
        judge_windows_operator_root(t, state);
        CHECK(t.roots.empty()); // a root that failed its check is never walked
        CHECK(t.root_cause == cause);
    }
}

// ---- Windows only: the real leg over a real tree ----

#if defined(_WIN32)

namespace fs = std::filesystem;

namespace {

[[nodiscard]] std::map<std::string, Type> by_name(const ListResult& r) {
    std::map<std::string, Type> m;
    for (const auto& e : r.entries)
        m[e.name] = e.type;
    return m;
}

void write_file(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}

/// A salted scratch tree. `root` is canonical, so no component of it is a reparse point: the system
/// temp directory can itself be reached through one, and a leg that follows none would otherwise refuse
/// the test's own root.
struct WinTree {
    yuzu::test::TempDir tmp{"yuzu_test_cfw_"};
    fs::path root;

    WinTree() {
        REQUIRE(fs::create_directory(tmp.path));
        root = fs::canonical(tmp.path);
    }
};

[[nodiscard]] std::string walk_of(const fs::path& p) {
    return walk_path_from_native(wtf8_from_utf16(p.generic_u16string()));
}

/// The real leg over the real tree, with the volume test fixed to `fixed` so these cases do not depend
/// on the type of the drive the runner's temp directory happens to sit on; the live GetDriveTypeW wiring
/// has its own case below.
[[nodiscard]] FsOps real_ops() {
    return make_fs_ops(Targets{}, [](char) { return DriveClass::fixed; });
}

} // namespace

TEST_CASE("component_fs_win: a junction inside the tree is reported as a link and never listed through",
          "[runtime][components][fs_win]") {
    WinTree t;
    const fs::path target = t.root / "target";
    REQUIRE(fs::create_directory(target));
    write_file(target / "secret.jar", "secret");
    write_file(t.root / "plain.jar", "plain");
    const fs::path link = t.root / "link";
    REQUIRE(yuzu::test::create_junction(link, target));
    yuzu::test::JunctionCleanup cleanup{link}; // declared after the tree: removes the junction first

    const FsOps ops = real_ops();
    const ListResult top = ops.list(walk_of(t.root), 100);
    REQUIRE_FALSE(top.error);
    const auto types = by_name(top);
    CHECK(types.at("link") == Type::link);
    CHECK(types.at("target") == Type::dir);
    CHECK(types.at("plain.jar") == Type::file);

    // Listing the junction itself is refused: nothing under its target is returned.
    const ListResult through = ops.list(walk_of(link), 100);
    CHECK(through.error);
    CHECK(through.entries.empty());

    // The whole walk: the junction is counted, the file behind it is reached once, by its real path.
    const std::vector<std::string> roots = {walk_of(t.root)};
    const WalkResult w = walk(roots, WalkLimits{}, ops, ops.now() + std::chrono::seconds(60));
    CHECK(w.stop == Stop::complete);
    CHECK(w.stats.links_skipped == 1);
    std::vector<std::string> found;
    for (const auto& c : w.candidates)
        found.push_back(c.path);
    std::ranges::sort(found);
    CHECK(found == std::vector<std::string>{walk_of(t.root / "plain.jar"), walk_of(target / "secret.jar")});
}

TEST_CASE("component_fs_win: the walk over the real leg reaches the files and counts what it passes over",
          "[runtime][components][fs_win]") {
    WinTree t;
    REQUIRE(fs::create_directories(t.root / "app" / "lib"));
    write_file(t.root / "app" / "lib" / "one.dll", "one");
    write_file(t.root / "app" / "lib" / "ignored.txt", "text");
    write_file(t.root / "app" / "two.DLL", "two");
    const fs::path target = t.root / "elsewhere";
    REQUIRE(fs::create_directory(target));
    write_file(target / "hidden.dll", "hidden");
    const fs::path link = t.root / "app" / "linked";
    REQUIRE(yuzu::test::create_junction(link, target));
    yuzu::test::JunctionCleanup cleanup{link};

    const FsOps ops = real_ops();
    WalkPolicy policy;
    policy.is_candidate = &is_windows_native_candidate; // `.DLL` and `.dll` are both candidates
    const std::vector<std::string> roots = {walk_of(t.root / "app")};
    const WalkResult w = walk(roots, WalkLimits{}, ops, ops.now() + std::chrono::seconds(60), policy);
    CHECK(w.stop == Stop::complete);
    CHECK(w.stats.links_skipped == 1);
    std::vector<std::string> found;
    for (const auto& c : w.candidates)
        found.push_back(c.path);
    std::ranges::sort(found);
    CHECK(found == std::vector<std::string>{walk_of(t.root / "app" / "lib" / "one.dll"), walk_of(t.root / "app" / "two.DLL")});
}

TEST_CASE("component_fs_win: the live roots are the Program Files trees on fixed drives",
          "[runtime][components][fs_win]") {
    // The shell's known-folder lookup, not the environment: a read of the host's own configuration.
    for (const Targets& t : {scan_targets(), scan_native_targets()}) {
        CHECK_FALSE(t.mount_table_unreadable);
        CHECK(t.roots_link_skipped == 0);
        CHECK(t.network_mounts.empty());
        REQUIRE_FALSE(t.roots.empty());
        for (const auto& r : t.roots) {
            INFO(r);
            CHECK(r.size() > 3);
            CHECK(r[1] == ':');
            CHECK(r[2] == '/');
            CHECK(r.find('\\') == std::string::npos); // the walk's form
        }
    }
}

TEST_CASE("component_fs_win: an operator root is judged over the real leg, a link at the root is refused",
          "[runtime][components][fs_win][operator_root]") {
    WinTree t;
    const fs::path app = t.root / "app";
    REQUIRE(fs::create_directory(app));
    write_file(app / "one.jar", "one");
    const fs::path target = t.root / "target";
    REQUIRE(fs::create_directory(target));
    const fs::path link = t.root / "link";
    REQUIRE(yuzu::test::create_junction(link, target));
    yuzu::test::JunctionCleanup cleanup{link};
    write_file(t.root / "file.txt", "text");
    const auto native = [](const fs::path& p) { return wtf8_from_utf16(p.u16string()); };

    // The temporary directory's drive is asked live (GetDriveTypeW): a runner whose temp sits on a drive
    // that is not a fixed disk is refused here too, so the case states what it saw.
    const Targets usable = operator_targets(native(app));
    if (usable.root_cause == RootCause::refused)
        SKIP("the temporary directory is not on a fixed drive");
    CHECK_FALSE(usable.root_cause);
    CHECK(usable.roots == std::vector<std::string>{walk_of(app)});

    const auto cause_of = [&](const fs::path& p) { return operator_targets(native(p)).root_cause; };
    CHECK(cause_of(link) == RootCause::link);                    // a junction AT the root: never entered
    CHECK(cause_of(link / "inside") == RootCause::link);         // a junction at a component above it
    CHECK(cause_of(t.root / "missing") == RootCause::not_found);
    CHECK(cause_of(t.root / "file.txt") == RootCause::not_directory);
    CHECK(operator_targets(native(link)).roots.empty());
}

#endif // _WIN32
