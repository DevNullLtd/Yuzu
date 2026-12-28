/**
 * test_file_search_local_dispatcher.cpp -- loads the ACTUAL built files plugin (files.dylib /
 * .so / .dll) via PluginHandle::load and drives it through yuzu::agent::LocalDispatcher.
 *
 * RUNS ON ALL THREE PLATFORMS, deliberately: no platform guard on the TU (a guarded dispatcher TU is how a
 * sibling plugin once shipped a compiled-out Windows leg and stayed green). Only the expectations differ per
 * host: the POSIX cases drive one real search over a fixture directory, the Windows cases the same over a
 * fixture under the build root, in the canonical label form (`/C:/...`).
 *
 * THE FIXTURE lives under the canonical build root (MESON_BUILD_ROOT) in a yuzu_test_ directory with the
 * test helpers' salt, never under $TMPDIR: /var is a link on macOS and /tmp is often tmpfs or overlay on
 * Linux, neither of which the search would plan as local disk. Whether the fixture's filesystem is one the
 * plan searches decides which of two assertions runs, and the case prints which. It never skips: a volume
 * the plan refuses is asserted to be reported, with its reason, and to yield no match row. The refused
 * branch is only taken on a filesystem the OS itself (statfs, independent of the rows under test) says the
 * plan would refuse: a fixture on ext4, xfs, btrfs or an allow-listed macOS type that was not searched fails
 * with the volume rows shown, so a green run on such a host has always made the positive control.
 *
 * Run it with MESON_BUILD_ROOT set (`meson test` always does); without it the plugin is not found and the
 * cases warn and return, which is a false green outside `meson test`.
 *
 * DEVICE LOAD: every case that dispatches a parseable search holds a QuietDeviceLoad, so no result depends on
 * the host's load; the busy case installs its own reading through the same core test seam.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - descriptors: adding a second action, changing a declared leg (the Windows leg is constrained, rung 1),
 *    or loading the wrong plugin fails the descriptor case.
 *  - package_files: an execute branch that does not route the action, a parameter name that is not read (package,
 *    offset, list), a request error that is not a typed `invalid` trailer with the status 1, an OS with no leg
 *    that opens anything or does not answer a partial coverage row and `unsupported`, or a Linux answer that does
 *    not end in exactly one `search` row after its coverage row, fails the package_files case.
 *  - invalid rows: a parameter error that reaches the filesystem, or that is not a typed `invalid` trailer
 *    with the status 1, fails the refusal case; a forged cursor that is not refused before the mount table
 *    is read fails it too (its fixture root does not exist).
 *  - real slice: a match without its extents row, an extents row whose key is not the match's identity, a
 *    link or FIFO reported as a match, a verdict that is not complete, a trailer without the semantics id,
 *    or a typed status other than OK/FULL fails the slice case.
 *  - name rule: comparing bytes on macOS, or folding on Linux, fails the name case; on Linux the byte-exact
 *    spelling of the pattern is planted beside the decomposed name and must be the only match.
 *  - root: a root that is a link walked instead of refused fails the root case.
 *  - heartbeat: an init that leaves the KV keys in place, or that does not zero the in-memory totals, fails
 *    the heartbeat case (a seeded key survives init, or the count after one slice is not 1).
 *  - pin: an init that does not pin the module fails the pin case on a loader that unloads at the last
 *    dlclose (glibc) when the case runs before any other init in the process. macOS's dyld keeps this
 *    plugin's image resident whether or not it is pinned (checked with a bare dlopen/dlclose pair), so on
 *    that host the case cannot fail; the Linux run is the one that discriminates.
 *  - shutdown: a shutdown that does not set the stop flag, an init that does not clear it, or a shell that
 *    does not hand the flag to the driver fails the shutdown case (the next search is not cancelled, or the
 *    one after a re-init still is).
 *  - load: a shell that does not hand the driver the core load reading fails the busy case (the search runs)
 *    and the quiet coverage checks (every signal reads unchecked); a reader factory whose rate baseline does not
 *    outlive one reading fails the baseline case.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "binary_header_test_util.hpp"
#include "file_search_execute.hpp"
#include "file_search_heartbeat.hpp"
#include "file_search_rows.hpp"
#include "file_search_test_support.hpp"
#include "file_search_win_rules.hpp"
#include "local_dispatcher.hpp"
#include "test_helpers.hpp"
#include "win_junction_test_support.hpp"
#include "test_getenv.hpp"

#include <file_search_names.hpp>
#include <network_fstype.hpp>
#include <sha256.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <latch>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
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
#else
#include <dlfcn.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace fsr = yuzu::shared::file_search;
using namespace yuzu::file_search_test;

namespace {

std::vector<std::string> captured_rows(const std::string& captured) {
    std::vector<std::string> out;
    std::istringstream ss(captured);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (!line.empty())
            out.push_back(line);
    }
    return out;
}

/// Under `meson test` (MESON_BUILD_ROOT is always set) a missing plugin means the build is genuinely broken
/// and must NOT report "All tests passed".
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
void require_plugin_or_skip() {
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr) {
        FAIL("file_search plugin library not found under meson test -- the plugin did not build, or "
             "link_depends is not forcing it to build before this test runs");
    }
    WARN("file_search plugin library not found -- skipping the LocalDispatcher round-trip");
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

fs::path find_plugin() {
    const std::string lib_name = std::string{"files"} + kPluginExt;
    std::vector<fs::path> candidates;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    if (build_root)
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "files" / lib_name);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "files" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "files" / lib_name);
    for (const char* b : {"build-macos", "build-linux", "build-windows"})
        candidates.emplace_back(fs::path{b} / "agents" / "plugins" / "files" / lib_name);
    for (const auto& c : candidates)
        if (std::error_code ec; fs::exists(c, ec))
            return c;
    return {};
}

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor{nullptr};
    explicit operator bool() const { return descriptor != nullptr; }
};

std::optional<LoadedPlugin> load_plugin() {
    auto path = find_plugin();
    if (path.empty())
        return std::nullopt;
    auto loaded = yuzu::agent::PluginHandle::load(path);
    if (!loaded)
        return std::nullopt;
    const auto* d = loaded->descriptor();
    if (!d)
        return std::nullopt;
    return LoadedPlugin{std::move(*loaded), d};
}

/// One search call's parameters, owned so the YuzuParam pointers stay valid for the call.
struct Call {
    std::string root, pattern, kinds, cursor;
    std::string version{}, product{};
    std::string action{"search"}, sha256{};
    std::string regex{}, max_depth{}, base_dir{};
    [[nodiscard]] yuzu::agent::LocalDispatcher::Result run(const YuzuPluginDescriptor* d) const {
        std::vector<YuzuParam> params;
        params.push_back({"root", root.c_str()});
        params.push_back({"pattern", pattern.c_str()});
        if (!kinds.empty())
            params.push_back({"kinds", kinds.c_str()});
        if (!cursor.empty())
            params.push_back({"cursor", cursor.c_str()});
        if (!version.empty())
            params.push_back({"version", version.c_str()});
        if (!product.empty())
            params.push_back({"product", product.c_str()});
        if (!sha256.empty())
            params.push_back({"sha256", sha256.c_str()});
        if (!regex.empty())
            params.push_back({"regex", regex.c_str()});
        if (!max_depth.empty())
            params.push_back({"max_depth", max_depth.c_str()});
        if (!base_dir.empty())
            params.push_back({"base_dir", base_dir.c_str()});
        yuzu::agent::LocalDispatcher dispatcher;
        return dispatcher.run(d, action, params);
    }
};

/// One package_files call's parameters, owned so the YuzuParam pointers stay valid for the call.
struct PackageCall {
    std::string package, offset, list;
    [[nodiscard]] yuzu::agent::LocalDispatcher::Result run(const YuzuPluginDescriptor* d) const {
        std::vector<YuzuParam> params;
        if (!package.empty())
            params.push_back({"package", package.c_str()});
        if (!offset.empty())
            params.push_back({"offset", offset.c_str()});
        if (!list.empty())
            params.push_back({"list", list.c_str()});
        yuzu::agent::LocalDispatcher dispatcher;
        return dispatcher.run(d, "package_files", params);
    }
};

void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << content;
}

/// Every slice of one search, following the cursor until a slice names none (or `max_slices` ran).
struct Search {
    std::vector<yuzu::agent::LocalDispatcher::Result> slices;
    std::vector<std::string> rows; // every row of every slice, in order
    [[nodiscard]] const yuzu::agent::LocalDispatcher::Result& last() const { return slices.back(); }
};

Search search_all(const YuzuPluginDescriptor* d, Call call, std::size_t max_slices = 8) {
    Search s;
    while (s.slices.size() < max_slices) {
        auto r = call.run(d);
        std::string cursor;
        for (auto& row : captured_rows(r.captured)) {
            if (starts(row, "cursor|"))
                cursor = row.substr(7);
            s.rows.push_back(std::move(row));
        }
        s.slices.push_back(std::move(r));
        if (cursor.empty())
            break;
        call.cursor = cursor;
    }
    return s;
}

/// Every coverage row of a search whose worker ran under the quiet reading says nothing was busy or unchecked.
void check_quiet_coverage(const std::vector<std::string>& rows) {
    std::size_t seen = 0;
    for (const auto& row : rows)
        if (starts(row, "coverage|")) {
            ++seen;
            CHECK(row.ends_with("|load_busy=none|load_unchecked=none"));
        }
    CHECK(seen > 0);
}

/// A unit of the plan was searched: some volume row reads complete or partial (a refused mount reads
/// not_searched and a nested firmlink row reads partial only from "/", which no fixture root is).
bool fixture_was_searched(const Search& s) {
    for (const auto& row : s.rows)
        if (starts(row, "volume|")) {
            const auto f = split(row);
            if (f.size() > 3 && (f[3] == "complete" || f[3] == "partial"))
                return true;
        }
    return false;
}

std::vector<std::string> found_paths(const Search& s) {
    std::vector<std::string> out;
    for (const auto& row : s.rows)
        if (starts(row, "match|")) {
            const auto path = fsr::decode_name(split(row)[1]);
            REQUIRE(path.has_value());
            out.push_back(*path);
        }
    std::ranges::sort(out);
    return out;
}

#if !defined(_WIN32)

using yuzu::file_search_test::filesystem_is_searchable;

/// The positive control made mandatory where the host can state it: a fixture on a searchable filesystem
/// that the plan still did not search (refused for a path reason, say) is a host to look at, so it FAILS
/// with the volume rows shown. Otherwise the refused branch of the caller stays.
void require_searched_when_searchable(const fs::path& root, const Search& s, bool searched) {
    if (searched || !filesystem_is_searchable(root))
        return;
    std::string volumes;
    for (const auto& row : s.rows)
        if (starts(row, "volume|"))
            volumes += "\n  " + row;
    FAIL("the fixture's filesystem is one the plan searches, yet no volume was searched; volume rows:" << volumes);
}

#if defined(__APPLE__)
constexpr const char* kSemantics = "macos_nfc_casefold_v1";
constexpr yuzu::file_search::Os kOs = yuzu::file_search::Os::macos;
#else
constexpr const char* kSemantics = "bytes";
constexpr yuzu::file_search::Os kOs = yuzu::file_search::Os::linux_os;
#endif

#else // _WIN32

constexpr const char* kSemantics = "windows_upcase_v1";
constexpr yuzu::file_search::Os kOs = yuzu::file_search::Os::windows;

/// What the OS itself says about the fixture's volume, independent of the rows under test: a fixed drive whose
/// filesystem the plan's allow-list admits must have been searched (the positive control, made mandatory where
/// the host can state it). Anything else keeps the refused branch.
bool volume_is_searchable(const fs::path& root) {
    wchar_t mount[MAX_PATH + 1] = {};
    if (!GetVolumePathNameW(root.c_str(), mount, MAX_PATH) || GetDriveTypeW(mount) != DRIVE_FIXED)
        return false;
    wchar_t name[MAX_PATH + 1] = {};
    if (!GetVolumeInformationW(mount, nullptr, 0, nullptr, nullptr, nullptr, name, MAX_PATH))
        return false;
    for (const wchar_t* ok : {L"NTFS", L"ReFS", L"FAT", L"FAT32", L"exFAT"})
        if (std::wstring_view(name) == ok)
            return true;
    return false;
}

void require_searched_when_searchable(const fs::path& root, const Search& s, bool searched) {
    if (searched || !volume_is_searchable(root))
        return;
    std::string volumes;
    for (const auto& row : s.rows)
        if (starts(row, "volume|"))
            volumes += "\n  " + row;
    FAIL("the fixture's volume is one the plan searches, yet no volume was searched; volume rows:" << volumes);
}

/// The canonical label of a Windows path, as the rows spell it.
std::string label_of(const fs::path& p) {
    const auto label = yuzu::file_search::win_rules::normalise_windows_root(p.string());
    REQUIRE(label.has_value());
    return *label;
}

#endif // _WIN32

} // namespace

TEST_CASE("files plugin: one plugin carries the walker actions and the actions on a path",
          "[file_search][file_search_dispatcher][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    CHECK(std::string_view{plugin->descriptor->name} == "files");
    CHECK(std::string_view{plugin->descriptor->version} == "1.0.0");

    std::vector<std::string> actions;
    for (const char* const* a = plugin->descriptor->actions; a && *a; ++a)
        actions.emplace_back(*a);
    const std::vector<std::string> expected{"search",           "package_files",  "find_by_hash",
                                            "search_dir",       "exists",         "list_dir",
                                            "file_hash",        "create_temp",    "create_temp_dir",
                                            "read",             "get_acl",        "get_signature",
                                            "get_version_info", "search_content", "replace",
                                            "write_content",    "append",         "delete_lines"};
    CHECK(actions == expected);

    REQUIRE(plugin->descriptor->action_descriptors != nullptr);
    REQUIRE(plugin->descriptor->action_descriptor_count == expected.size());
    for (std::size_t i = 0; i < expected.size(); ++i)
        CHECK(plugin->descriptor->action_descriptors[i].action == std::string_view{expected[i]});
    const auto& d = plugin->descriptor->action_descriptors[0];
    CHECK(std::string_view{d.action} == "search");
    CHECK(d.linux_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(d.linux_leg.rung == 1);
    CHECK(d.macos_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(d.macos_leg.rung == 1);
    CHECK(d.windows_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(d.windows_leg.rung == 1);

    const auto& p = plugin->descriptor->action_descriptors[1];
    CHECK(std::string_view{p.action} == "package_files");
    CHECK(p.linux_leg.support == YUZU_SUPPORT_CONSTRAINED);
    CHECK(p.linux_leg.rung == 1);
    CHECK(p.macos_leg.support == YUZU_SUPPORT_PLANNED);
    CHECK(p.macos_leg.rung == 1);
    CHECK(p.windows_leg.support == YUZU_SUPPORT_PLANNED);
    CHECK(p.windows_leg.rung == 1);
}

TEST_CASE("file_search plugin: an unknown action is refused with one non-status line",
          "[file_search][file_search_dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(plugin->descriptor, "no_such_action");
    CHECK(result.rc != 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "unknown action: no_such_action");

    // The request-supplied name goes through safe_output_field: a pipe cannot open a second field.
    const auto hostile = dispatcher.run(plugin->descriptor, "no|such\\");
    CHECK(hostile.rc != 0);
    const auto hrows = captured_rows(hostile.captured);
    REQUIRE(hrows.size() == 1);
    CHECK(hrows[0] == "unknown action: no\\|such/");
}

TEST_CASE("file_search plugin: package_files answers a refused request, an OS with no leg and a Linux read as declared",
          "[file_search][file_search_dispatcher][file_search_package]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    // Every OS, nothing touched: a refused request is one typed invalid row and the status 1. This proves the
    // execute branch and the three parameter names (package, offset, list).
    const auto refused = [&](const PackageCall& call, const std::string& token) {
        const auto r = call.run(plugin->descriptor);
        INFO(token);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == "search|invalid|" + token + "|-|seq=0|q=-|links_skipped=0");
        CHECK(r.rc == 1);
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(r.result_provenance == "files:" + token);
    };
    refused({"", "", ""}, "missing_package");
    refused({"pkg", "1", ""}, "missing_list");
    refused({"pkg", "", "not-a-digest"}, "bad_list");

    // A name no database holds.
    const std::string name = yuzu::test::unique_temp_path("yuzu_test_fs_pkg_").filename().string();
#if !defined(__linux__)
    // This OS has no leg: a valid request touches nothing and answers a partial coverage row, then unsupported.
    const auto r = PackageCall{name, "", ""}.run(plugin->descriptor);
    const auto rows = captured_rows(r.captured);
    REQUIRE(rows.size() == 2);
    CHECK(starts(rows[0], "coverage|partial|"));
    CHECK(rows[1] == "search|failed|unsupported|-|seq=0|q=-|links_skipped=0");
    CHECK(r.rc == 0);
    CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(r.result_provenance == "files:unsupported");
#else
    // Linux: the host's own package database is not a fixture, so only the shape is asserted. The read is one
    // bounded call and a name no database holds lists nothing: a coverage row, then exactly one search row, last,
    // reading ok or a failed database read.
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    const auto r = PackageCall{name, "", ""}.run(plugin->descriptor);
    const auto rows = captured_rows(r.captured);
    REQUIRE(rows.size() >= 2);
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return starts(row, "search|"); }) == 1);
    CHECK(starts(rows[rows.size() - 2], "coverage|"));
    CHECK(std::ranges::none_of(
        rows, [](const std::string& row) { return starts(row, "package|") || starts(row, "match|"); }));
    const auto t = split(rows.back());
    REQUIRE(t.size() == 7);
    CHECK(t[0] == "search");
    CHECK((t[1] == "ok" || t[1] == "failed"));
    CHECK(t[2] != "unsupported");
    CHECK(t[2] != "internal_error");
    CHECK(r.rc == 0);
#endif
}

#if defined(_WIN32)

TEST_CASE("file_search plugin (Windows): a missing or malformed root answers one typed invalid row and the status 1",
          "[file_search][file_search_dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    const auto check = [&](const Call& call, const std::string& token, const std::string& semantics_and_query) {
        const auto r = call.run(plugin->descriptor);
        INFO(token);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        CHECK(starts(rows[0], "search|invalid|" + token + "|" + semantics_and_query));
        CHECK(rows[0].find("|links_skipped=0") != std::string::npos);
        CHECK(r.rc == 1);
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(r.result_provenance == "files:" + token);
    };
    // Refused before any pattern is compiled: no semantics and no query to name.
    check({"", "yuzu-fs-control-*.bin", "", ""}, "missing_root", "-|seq=0|q=-|");
    check({"relative\\dir", "yuzu-fs-control-*.bin", "", ""}, "root_not_absolute", "-|seq=0|q=-|");
    check({"C:", "yuzu-fs-control-*.bin", "", ""}, "root_not_absolute", "-|seq=0|q=-|");
    check({"C:\\does\\..\\x", "yuzu-fs-control-*.bin", "", ""}, "root_bad_component", "-|seq=0|q=-|");
    check({"\\\\.\\C:\\", "yuzu-fs-control-*.bin", "", ""}, "root_device_path", "-|seq=0|q=-|");
    check({"C:\\", "", "", ""}, "missing_pattern", "-|seq=0|q=-|");
    check({"C:\\", "ab", "", ""}, "pattern_too_few_literals", "-|seq=0|q=-|");
    check({"C:\\", "yuzu-fs-control-*.bin", "everything", ""}, "bad_kinds", "-|seq=0|q=-|");
    // A filter outside its grammar, or with kinds other than files, is refused the same way, before any slice.
    // Windows answers a product filter, so there is no product_unsupported here.
    check({"C:\\", "yuzu-fs-control-*.bin", "", "", "1.x", ""}, "bad_version", "-|seq=0|q=-|");
    check({"C:\\", "yuzu-fs-control-*.bin", "", "", "", std::string("a\tb")}, "bad_product", "-|seq=0|q=-|");
    check({"C:\\", "yuzu-fs-control-*.bin", "directories", "", ">=1", ""}, "filter_kinds", "-|seq=0|q=-|");
    check({"C:\\", "yuzu-fs-control-*.bin", "both", "", "", "Windows"}, "filter_kinds", "-|seq=0|q=-|");
    // A forged cursor is refused by the driver, before the mount table is read: the root need not exist.
    check({"C:\\does\\not\\exist", "yuzu-fs-control-*.bin", "", "fsv1.0.0000000000000000.0000000000000000.forged"},
          "bad_cursor", std::string{kSemantics} + "|seq=0|q=");
}

TEST_CASE("file_search plugin (Windows): a UNC root answers root_unc and nothing is opened",
          "[file_search][file_search_dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    for (const char* root : {"\\\\server\\share", "//server/share", "\\\\?\\UNC\\server\\share"}) {
        const auto r = Call{root, "yuzu-fs-control-*.bin", "", ""}.run(plugin->descriptor);
        const auto rows = captured_rows(r.captured);
        INFO(root);
        REQUIRE(rows.size() == 1); // the trailer alone: no volume, no coverage, no match
        CHECK(starts(rows[0], "search|invalid|root_unc|"));
        CHECK(r.rc == 1);
    }
}

TEST_CASE("file_search plugin (Windows): one real search over a fixture finds the controls once, with their extents",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    const std::string c1 = "yuzu-fs-control-" + salt + "-1.bin";
    const std::string c2 = "yuzu-fs-control-" + salt + "-2.bin";
    fs::path deep = fx.root;
    for (int i = 1; i <= 11; ++i)
        deep /= "d" + std::to_string(i);
    write_file(fx.root / c1, "control");                         // depth 1, seven bytes
    write_file(deep / c2, "");                                   // depth 12, empty
    write_file(fx.root / "d1" / "noise.txt", "not a match");
    fs::create_directories(fx.root / ("yuzu-fs-control-" + salt + "-dir.bin")); // a directory: not a file match
    fs::create_directories(fx.root / "junction-target");
    REQUIRE(yuzu::test::create_junction(fx.root / ("yuzu-fs-control-" + salt + "-junc.bin"), fx.root / "junction-target"));
    yuzu::test::JunctionCleanup junction_cleanup{fx.root / ("yuzu-fs-control-" + salt + "-junc.bin")}; // removes the link, never the target

    const Search s = search_all(plugin->descriptor, {fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "", ""});
    REQUIRE_FALSE(s.slices.empty());
    const auto& last = s.last();
    CHECK(last.rc == 0);

    const bool searched = fixture_was_searched(s);
    require_searched_when_searchable(fx.root, s, searched);
    WARN(std::string{"file_search real slice: branch="} + (searched ? "allowed (the plan searched the fixture's volume)"
                                                                    : "refused (the plan reported the fixture's volume and did not search it)"));
    const auto trailer = captured_rows(last.captured).back();
    REQUIRE(starts(trailer, "search|"));
    const auto t = split(trailer);
    REQUIRE(t.size() == 7);
    CHECK(t[1] == "ok");
    CHECK(t[3] == kSemantics);

    if (searched) {
        const std::string label = label_of(fx.root);
        std::string deep_label = label;
        for (int i = 1; i <= 11; ++i)
            deep_label += "/d" + std::to_string(i);
        std::vector<std::string> expected{label + "/" + c1, deep_label + "/" + c2};
        std::ranges::sort(expected);
        CHECK(found_paths(s) == expected);
        for (const auto& row : s.rows) {
            if (!starts(row, "match|"))
                continue;
            const auto f = split(row);
            REQUIRE(f.size() == 7);
            CHECK(f[2] == "file");
            const std::string path = *fsr::decode_name(f[1]);
            if (yuzu::file_search::is_user_profile_path(path, kOs))
                CHECK(f[6] == "user"); // a fixture inside a profile; another account's relocated profile may also tag user
            else
                CHECK((f[6] == "system" || f[6] == "user"));
            if (path == label + "/" + c1) {
                CHECK(f[4] == "7"); // size, from the opened handle
            } else {
                CHECK(f[4] == "0");
            }
            CHECK(f[5] != "-"); // a modification time
            // A file's extents row follows its match row. Counting by the identity key would see
            // both controls' rows under each where the id is unknown (`device:0`: ReFS, FAT).
            const auto next = static_cast<std::size_t>(&row - s.rows.data()) + 1;
            REQUIRE(next < s.rows.size());
            REQUIRE(starts(s.rows[next], "extents|" + f[3] + "|"));
            const auto e = split(s.rows[next]);
            REQUIRE(e.size() == 5);
            const std::string state = e[2].substr(0, e[2].find(':'));
            CHECK((state == "ok" || state == "unsupported" || state == "compressed" ||
                   state == "failed"));
        }
        const auto count_kind = [&](const std::string& kind) {
            return std::ranges::count_if(s.rows,
                                         [&](const std::string& r) { return starts(r, kind); });
        };
        CHECK(count_kind("extents|") == count_kind("match|"));
        check_quiet_coverage(s.rows);
        CHECK(std::ranges::none_of(s.rows, [](const std::string& r) { return starts(r, "gap|"); }));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));
        CHECK(t[2] == "none");
        CHECK(t[6] == "links_skipped=1"); // the planted junction: counted, never followed
        CHECK(last.result_status == YUZU_RESULT_STATUS_OK);
        CHECK(last.result_completeness == YUZU_RESULT_COMPLETENESS_FULL);

        // The same fixture with kinds=both: the directory joins the two controls as a third match, with no size, no
        // time and no extents row (a directory is never opened); the junction is still counted and never matched.
        const Search both = search_all(plugin->descriptor, {fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "both", ""});
        REQUIRE_FALSE(both.slices.empty());
        const std::string dir_path = label + "/yuzu-fs-control-" + salt + "-dir.bin";
        std::vector<std::string> expected_both = expected;
        expected_both.push_back(dir_path);
        std::ranges::sort(expected_both);
        CHECK(found_paths(both) == expected_both);
        std::size_t dir_rows = 0;
        for (const auto& row : both.rows) {
            if (!starts(row, "match|"))
                continue;
            const auto f = split(row);
            REQUIRE(f.size() == 7);
            if (*fsr::decode_name(f[1]) != dir_path)
                continue;
            ++dir_rows;
            CHECK(f[2] == "directory");
            CHECK(f[4] == "-");
            CHECK(f[5] == "-");
        }
        CHECK(dir_rows == 1);
        CHECK(std::ranges::count_if(both.rows, [](const std::string& r) { return starts(r, "extents|"); }) == 2); // the controls only
        CHECK(std::ranges::none_of(both.rows, [](const std::string& r) { return starts(r, "gap|"); }));
        CHECK(std::ranges::any_of(both.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));
        check_quiet_coverage(both.rows);
        const auto both_trailer = split(captured_rows(both.last().captured).back());
        REQUIRE(both_trailer.size() == 7);
        CHECK(both_trailer[1] == "ok");
        CHECK(both_trailer[2] == "none");
        CHECK(both_trailer[6] == "links_skipped=1");
        CHECK(both.last().result_status == YUZU_RESULT_STATUS_OK);
        CHECK(both.last().result_completeness == YUZU_RESULT_COMPLETENESS_FULL);
    } else {
        CHECK(std::ranges::none_of(s.rows, [](const std::string& r) { return starts(r, "match|"); }));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return starts(r, "volume|") && r.find("|not_searched|") != std::string::npos; }));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return starts(r, "coverage|partial|"); }));
    }
}

TEST_CASE("file_search plugin (Windows): a version filter over a fixture reports the header that declares it, and only that",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    const std::string stem = "yuzu-fs-ver-" + salt + "-";
    // The committed PE capture, copied: 1.2.3.4. A text file beside it declares nothing.
    write_file(fx.root / (stem + "pe.bin"), bhtest::load_fixture("pe_version.bin"));
    write_file(fx.root / (stem + "text.bin"), "not a binary");

    const Search hit = search_all(plugin->descriptor, {fx.root.string(), stem + "*.bin", "", "", "=1.2", ""});
    REQUIRE_FALSE(hit.slices.empty());
    const bool searched = fixture_was_searched(hit);
    require_searched_when_searchable(fx.root, hit, searched);
    CHECK(hit.last().rc == 0);
    if (!searched) {
        CHECK(std::ranges::none_of(hit.rows, [](const std::string& r) { return starts(r, "match|"); }));
        return;
    }
    CHECK(found_paths(hit) == std::vector<std::string>{label_of(fx.root) + "/" + stem + "pe.bin"}); // the text declares nothing
    const auto match = std::ranges::find_if(hit.rows, [](const std::string& r) { return starts(r, "match|"); });
    REQUIRE(match != hit.rows.end());
    const auto m = split(*match);
    const auto ver = std::ranges::find_if(hit.rows, [&](const std::string& r) { return starts(r, "version|" + m[3] + "|"); });
    REQUIRE(ver != hit.rows.end());
    const auto v = split(*ver);
    REQUIRE(v.size() == 7);
    CHECK(v[2] == "pe_fixed");
    CHECK(v[3] == "1.2.3.4");
    CHECK(v[5] == "Yuzu Fixture");
    CHECK(v[6] == "signature=not_checked");
    CHECK(std::ranges::count_if(hit.rows, [](const std::string& r) { return starts(r, "version|"); }) == 1);
    CHECK(std::ranges::none_of(hit.rows, [](const std::string& r) { return starts(r, "gap|"); }));
    CHECK(std::ranges::any_of(hit.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));

    // a filter nothing declares: no match, no gap, and coverage still complete
    const Search miss = search_all(plugin->descriptor, {fx.root.string(), stem + "*.bin", "", "", ">=9.9", ""});
    CHECK(found_paths(miss).empty());
    CHECK(std::ranges::none_of(miss.rows, [](const std::string& r) { return starts(r, "version|") || starts(r, "gap|"); }));
    CHECK(std::ranges::any_of(miss.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));
    check_quiet_coverage(hit.rows);
    check_quiet_coverage(miss.rows);
}

TEST_CASE("file_search plugin (Windows): init pins the module, so it stays mapped after the handle that loaded it is released",
          "[file_search][file_search_dispatcher][file_search_pin]") {
    const fs::path path = find_plugin();
    if (path.empty()) {
        require_plugin_or_skip();
        return;
    }
    {
        auto plugin = load_plugin();
        REQUIRE(plugin.has_value());
        yuzu::agent::StandalonePluginContext pctx("files", {});
        REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
        plugin->descriptor->shutdown(pctx.get());
    } // the PluginHandle is destroyed here: FreeLibrary, which unmaps an unpinned module
    // GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: the probe itself adds no reference.
    HMODULE still_mapped = nullptr;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, path.filename().c_str(), &still_mapped) != 0);
    CHECK(still_mapped != nullptr);
}

// After the pin case on purpose: that case discriminates only when it runs before any other init.
TEST_CASE("file_search plugin (Windows): the heartbeat totals count from this process's start, not from the KV file's",
          "[file_search][file_search_dispatcher][file_search_heartbeat]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::test::TempDir dir_guard{"yuzu_test_fs_hb_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    REQUIRE(kv->set("files", "heartbeat.stalled", "4"));
    REQUIRE(kv->set("files", "heartbeat.slices", "9"));

    yuzu::agent::StandalonePluginContext pctx("files", {}, &*kv);
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};
    CHECK_FALSE(kv->get("files", "heartbeat.stalled").has_value());
    CHECK_FALSE(kv->get("files", "heartbeat.slices").has_value());

    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    write_file(fx.root / ("yuzu-fs-control-" + salt + "-1.bin"), "control");
    const auto r = Call{fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "", ""}.run(plugin->descriptor);
    REQUIRE(r.rc == 0);
    if (const Search one{{}, captured_rows(r.captured)}; fixture_was_searched(one))
        check_quiet_coverage(one.rows);
    const auto slices = kv->get("files", "heartbeat.slices");
    REQUIRE(slices.has_value());
    CHECK(*slices == "1");
    CHECK_FALSE(kv->get("files", "heartbeat.stalled").has_value());
}

#else

TEST_CASE("file_search plugin: a missing or malformed parameter answers one typed invalid row and the status 1",
          "[file_search][file_search_dispatcher]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    const auto check = [&](const Call& call, const std::string& token, const std::string& semantics_and_query) {
        const auto r = call.run(plugin->descriptor);
        INFO(token);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        CHECK(starts(rows[0], "search|invalid|" + token + "|" + semantics_and_query));
        CHECK(rows[0].find("|links_skipped=0") != std::string::npos);
        CHECK(r.rc == 1);
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(r.result_provenance == "files:" + token);
    };
    // Refused before any pattern is compiled: no semantics and no query to name.
    check({"", "yuzu-fs-control-*.bin", "", ""}, "missing_root", "-|seq=0|q=-|");
    check({"relative/dir", "yuzu-fs-control-*.bin", "", ""}, "root_not_absolute", "-|seq=0|q=-|");
    check({"/does/not/matter/..", "yuzu-fs-control-*.bin", "", ""}, "root_bad_component", "-|seq=0|q=-|");
    check({"/", "", "", ""}, "missing_pattern", "-|seq=0|q=-|");
    check({"/", "ab", "", ""}, "pattern_too_few_literals", "-|seq=0|q=-|");
    check({"/", "yuzu-fs-control-*.bin", "everything", ""}, "bad_kinds", "-|seq=0|q=-|");
    // A filter outside its grammar, or with kinds other than files, is refused the same way, before any slice.
    check({"/", "yuzu-fs-control-*.bin", "", "", "1.x", ""}, "bad_version", "-|seq=0|q=-|");
    check({"/", "yuzu-fs-control-*.bin", "", "", "", std::string("a\tb")}, "bad_product", "-|seq=0|q=-|");
    check({"/", "yuzu-fs-control-*.bin", "directories", "", ">=1", ""}, "filter_kinds", "-|seq=0|q=-|");
    // Linux and macOS cannot answer a product filter: a clear refusal, never a silent no-match (it is judged
    // before the kinds, so a product filter with kinds=both answers product_unsupported here, not filter_kinds).
    check({"/", "yuzu-fs-control-*.bin", "", "", "", "Windows"}, "product_unsupported", "-|seq=0|q=-|");
    // find_by_hash needs no pattern but does need its digest: without one nothing is walked.
    check({"/", "", "", "", "", "", "find_by_hash"}, "bad_sha256", "-|seq=0|q=-|");
    check({"/", "", "", "", "", "", "find_by_hash", std::string(63, 'a')}, "bad_sha256", "-|seq=0|q=-|");
    // A forged cursor is refused by the driver, before the mount table is read: the root need not exist.
    check({"/does/not/exist", "yuzu-fs-control-*.bin", "", "fsv1.0.0000000000000000.0000000000000000.forged"},
          "bad_cursor", std::string{kSemantics} + "|seq=0|q=");
}

TEST_CASE("file_search plugin: one real search over a fixture finds the controls once, with their extents",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    const std::string c1 = "yuzu-fs-control-" + salt + "-1.bin";
    const std::string c2 = "yuzu-fs-control-" + salt + "-2.bin";
    write_file(fx.root / c1, "control");                         // depth 1, seven bytes
    write_file(fx.root / "sub" / "deep" / c2, "");               // depth 3, empty
    write_file(fx.root / "sub" / "noise.txt", "not a match");
    fs::create_directories(fx.root / ("yuzu-fs-control-" + salt + "-dir.bin")); // a directory: not a file match
    fs::create_symlink(fx.root / c1, fx.root / ("yuzu-fs-control-" + salt + "-link.bin")); // never followed
    REQUIRE(::mkfifo((fx.root / ("yuzu-fs-control-" + salt + "-fifo.bin")).c_str(), 0600) == 0); // never opened

    const Search s = search_all(plugin->descriptor, {fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "", ""});
    REQUIRE_FALSE(s.slices.empty());
    const auto& last = s.last();
    CHECK(last.rc == 0);

    const bool searched = fixture_was_searched(s);
    require_searched_when_searchable(fx.root, s, searched);
    WARN(std::string{"file_search real slice: branch="} + (searched ? "allowed (the plan searched the fixture's filesystem)"
                                                                    : "refused (the plan reported the fixture's filesystem and did not search it)"));
    const auto trailer = captured_rows(last.captured).back();
    REQUIRE(starts(trailer, "search|"));
    const auto t = split(trailer);
    REQUIRE(t.size() == 7);
    CHECK(t[1] == "ok");
    CHECK(t[3] == kSemantics);

    if (searched) {
        // the allowed branch: the two controls once each, each with its extents row, and a complete verdict
        const fs::path p1 = fx.root / c1;
        const fs::path p2 = fx.root / "sub" / "deep" / c2;
        std::vector<std::string> expected{p1.string(), p2.string()};
        std::ranges::sort(expected);
        CHECK(found_paths(s) == expected);
        for (const auto& row : s.rows) {
            if (!starts(row, "match|"))
                continue;
            const auto f = split(row);
            REQUIRE(f.size() == 7);
            CHECK(f[2] == "file");
            const std::string path = *fsr::decode_name(f[1]);
            CHECK(f[6] == yuzu::file_search::to_token(yuzu::file_search::is_user_profile_path(path, kOs)
                                                          ? yuzu::file_search::Scope::user
                                                          : yuzu::file_search::Scope::system));
            if (path == p1.string()) {
                CHECK(f[4] == "7"); // size, from the opened descriptor
            } else {
                CHECK(f[4] == "0");
            }
            CHECK(f[5] != "-"); // a modification time
            // exactly one extents row carries this match's identity key, and it states a closed state
            std::size_t extents_rows = 0;
            for (const auto& other : s.rows)
                if (starts(other, "extents|" + f[3] + "|")) {
                    ++extents_rows;
                    const auto e = split(other);
                    REQUIRE(e.size() == 5);
                    CHECK((e[2] == "ok" || e[2] == "unsupported" || e[2] == "compressed" || e[2] == "failed"));
                    if (path == p2.string() && e[2] == "ok")
                        CHECK(e[3] == "0"); // an empty file has no extents
                }
            CHECK(extents_rows == 1);
        }
        CHECK(std::ranges::none_of(s.rows, [](const std::string& r) { return starts(r, "gap|"); }));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));
        CHECK(t[2] == "none");
        CHECK(t[6] == "links_skipped=1"); // the planted link: counted, never followed
        check_quiet_coverage(s.rows);
        CHECK(last.result_status == YUZU_RESULT_STATUS_OK);
        CHECK(last.result_completeness == YUZU_RESULT_COMPLETENESS_FULL);
    } else {
        // the refused branch: the filesystem is reported with its reason and nothing is matched
        CHECK(std::ranges::none_of(s.rows, [](const std::string& r) { return starts(r, "match|"); }));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return starts(r, "volume|") && r.find("|not_searched|") != std::string::npos; }));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return starts(r, "coverage|partial|"); }));
    }
}

/// Every slice carries exactly one `search` row, and it is the slice's last row.
void check_each_slice_ends_with_one_search_row(const Search& s) {
    for (const auto& slice : s.slices) {
        const auto rows = captured_rows(slice.captured);
        REQUIRE_FALSE(rows.empty());
        CHECK(std::ranges::count_if(rows, [](const std::string& r) { return starts(r, "search|"); }) == 1);
        CHECK(starts(rows.back(), "search|"));
    }
}

TEST_CASE("file_search plugin: find_by_hash reports the files with the digest and no other",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    Fixture fx{"yuzu_test_fs_hash_"};
    write_file(fx.root / "one.bin", "control");
    write_file(fx.root / "sub" / "two.dat", "control");
    write_file(fx.root / "sub" / "other.bin", "contrOl"); // same size, another digest

    // No pattern, and an upper-case digest: every name is judged, by content alone.
    std::string digest = yuzu::shared::sha256_hex("control");
    std::ranges::transform(digest, digest.begin(), [](char c) { return static_cast<char>(std::toupper(c)); });
    const Search s = search_all(plugin->descriptor, {fx.root.string(), "", "", "", "", "", "find_by_hash", digest});
    REQUIRE_FALSE(s.slices.empty());
    CHECK(s.last().rc == 0);
    check_each_slice_ends_with_one_search_row(s);
    const bool searched = fixture_was_searched(s);
    require_searched_when_searchable(fx.root, s, searched);
    if (searched) {
        std::vector<std::string> expected{(fx.root / "one.bin").string(), (fx.root / "sub" / "two.dat").string()};
        std::ranges::sort(expected);
        CHECK(found_paths(s) == expected);
        CHECK(std::ranges::none_of(s.rows, [](const std::string& r) { return starts(r, "gap|"); }));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));
    } else {
        CHECK(std::ranges::none_of(s.rows, [](const std::string& r) { return starts(r, "match|"); }));
    }
}

TEST_CASE("file_search plugin: search_dir finds folders by default, takes regex, max_depth and base_dir, "
          "and answers constrained when part was not searched",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    Fixture fx{"yuzu_test_fs_dir_"};
    const std::string stem = "yuzu-fs-dir-" + fx.root.filename().string() + "-";
    fs::create_directories(fx.root / (stem + "a"));
    fs::create_directories(fx.root / "sub" / "deeper" / (stem + "b"));
    write_file(fx.root / (stem + "c"), "a file, not a folder");

    const auto call = [&](const std::string& pattern, const std::string& regex, const std::string& depth,
                          const std::string& base) {
        Call c{fx.root.string(), pattern, "", ""};
        c.action = "search_dir";
        c.regex = regex;
        c.max_depth = depth;
        c.base_dir = base;
        return search_all(plugin->descriptor, c);
    };
    const std::string a = (fx.root / (stem + "a")).string();
    const std::string b = (fx.root / "sub" / "deeper" / (stem + "b")).string();

    const Search all = call(stem + "*", "", "", fx.root.string());
    REQUIRE_FALSE(all.slices.empty());
    CHECK(all.last().rc == 0);
    check_each_slice_ends_with_one_search_row(all);
    const bool searched = fixture_was_searched(all);
    require_searched_when_searchable(fx.root, all, searched);
    if (!searched)
        return;
    CHECK(found_paths(all) == std::vector<std::string>{b, a}); // sorted: sub/ is before the stem
    CHECK(all.last().result_status == YUZU_RESULT_STATUS_OK);
    CHECK(all.last().result_completeness == YUZU_RESULT_COMPLETENESS_FULL);

    CHECK(found_paths(call(stem + "[ac]", "true", "", "")) == std::vector<std::string>{a});

    const Search shallow = call(stem + "*", "", "1", "");
    CHECK(found_paths(shallow) == std::vector<std::string>{a});
    CHECK(shallow.last().result_status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(shallow.last().result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);

    const Search outside = call(stem + "*", "", "", (fx.root / "sub").string());
    CHECK(outside.last().rc == 1);
    REQUIRE(outside.rows.size() == 1);
    CHECK(starts(outside.rows[0], "search|invalid|base_dir_outside|"));
}

TEST_CASE("file_search plugin: a version filter over a fixture reports the headers that declare it, and only those",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    const std::string stem = "yuzu-fs-ver-" + salt + "-";
    // The committed header captures, copied: 1.2.3.4 (PE), 1.2.3 (Mach-O dylib), 1 (ELF SONAME), and a text file.
    write_file(fx.root / (stem + "pe.bin"), bhtest::load_fixture("pe_version.bin"));
    write_file(fx.root / "sub" / (stem + "macho.bin"), bhtest::load_fixture("macho_thin.bin"));
    write_file(fx.root / (stem + "elf.bin"), bhtest::load_fixture("elf_shared.bin"));
    write_file(fx.root / (stem + "text.bin"), "not a binary");

    const Search hit = search_all(plugin->descriptor, {fx.root.string(), stem + "*.bin", "", "", "=1.2", ""});
    REQUIRE_FALSE(hit.slices.empty());
    const bool searched = fixture_was_searched(hit);
    require_searched_when_searchable(fx.root, hit, searched);
    CHECK(hit.last().rc == 0);
    if (!searched) {
        CHECK(std::ranges::none_of(hit.rows, [](const std::string& r) { return starts(r, "match|"); }));
        return;
    }
    const fs::path pe = fx.root / (stem + "pe.bin");
    const fs::path macho = fx.root / "sub" / (stem + "macho.bin");
    std::vector<std::string> expected{pe.string(), macho.string()};
    std::ranges::sort(expected);
    CHECK(found_paths(hit) == expected); // the ELF declares 1, the text declares nothing
    std::size_t versions = 0;
    for (const auto& row : hit.rows) {
        if (!starts(row, "match|"))
            continue;
        const auto m = split(row);
        const std::string path = *fsr::decode_name(m[1]);
        const auto it = std::ranges::find_if(hit.rows, [&](const std::string& r) { return starts(r, "version|" + m[3] + "|"); });
        REQUIRE(it != hit.rows.end());
        ++versions;
        const auto v = split(*it);
        REQUIRE(v.size() == 7);
        CHECK(v[2] == (path == pe.string() ? "pe_fixed" : "macho_dylib"));
        CHECK(v[3] == (path == pe.string() ? "1.2.3.4" : "1.2.3"));
        CHECK(v[5] == (path == pe.string() ? "Yuzu Fixture" : "-"));
        CHECK(v[6] == "signature=not_checked");
    }
    CHECK(versions == 2);
    CHECK(std::ranges::count_if(hit.rows, [](const std::string& r) { return starts(r, "version|"); }) == 2);
    CHECK(std::ranges::none_of(hit.rows, [](const std::string& r) { return starts(r, "gap|"); }));
    CHECK(std::ranges::any_of(hit.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));

    // a filter nothing declares: no match, no gap, and coverage still complete
    const Search miss = search_all(plugin->descriptor, {fx.root.string(), stem + "*.bin", "", "", ">=9.9", ""});
    CHECK(found_paths(miss).empty());
    CHECK(std::ranges::none_of(miss.rows, [](const std::string& r) { return starts(r, "version|") || starts(r, "gap|"); }));
    CHECK(std::ranges::any_of(miss.rows, [](const std::string& r) { return starts(r, "coverage|complete|"); }));
    check_quiet_coverage(hit.rows);
    check_quiet_coverage(miss.rows);
}

TEST_CASE("file_search plugin: the name rule of the OS decides whether a different spelling matches",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);

    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};
    Fixture fx{"yuzu_test_fs_disp_"};
    // The name on disk: lower case, decomposed (e then a combining acute). The pattern: upper case, composed.
    const std::string on_disk = "cafe\xCC\x81-yuzu-fs-name.bin";
    write_file(fx.root / on_disk, "x");
#if !defined(__APPLE__)
    // The positive control, planted beside the decomposed name: the byte-exact spelling of the pattern. Not on
    // macOS, where a case- and normalisation-insensitive volume holds both spellings as one file.
    const std::string exact = "CAF\xC3\x89-yuzu-fs-name.bin";
    write_file(fx.root / exact, "y");
#endif
    const Search s = search_all(plugin->descriptor, {fx.root.string(), "CAF\xC3\x89-yuzu-fs-name.*", "", ""});
    REQUIRE_FALSE(s.slices.empty());
    const bool searched = fixture_was_searched(s);
    require_searched_when_searchable(fx.root, s, searched);
    if (!searched) {
        WARN("file_search name rule: the fixture's filesystem is not searched here; the spelling check is not made");
    } else {
        check_quiet_coverage(s.rows);
#if defined(__APPLE__)
        CHECK(found_paths(s) == std::vector<std::string>{(fx.root / on_disk).string()}); // NFC plus case folding
#else
        // byte for byte: another case and another normal form is another name, so the byte-exact spelling is
        // the only match, and an empty answer would mean the search found nothing at all
        CHECK(found_paths(s) == std::vector<std::string>{(fx.root / exact).string()});
#endif
    }
}

TEST_CASE("file_search plugin: a root that is a link is refused with its own token and nothing is walked",
          "[file_search][file_search_dispatcher][file_search_real]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);

    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};
    Fixture fx{"yuzu_test_fs_disp_"};
    write_file(fx.root / "real" / "yuzu-fs-control-link-1.bin", "x");
    fs::create_directory_symlink(fx.root / "real", fx.root / "lnk");

    const Search plain = search_all(plugin->descriptor, {(fx.root / "real").string(), "yuzu-fs-control-link-*.bin", "", ""});
    const bool plain_searched = fixture_was_searched(plain);
    require_searched_when_searchable(fx.root, plain, plain_searched);
    if (!plain_searched) {
        WARN("file_search root check: the fixture's filesystem is not searched here; the link check is not reached");
    } else {
        check_quiet_coverage(plain.rows);
        const auto r = Call{(fx.root / "lnk").string(), "yuzu-fs-control-link-*.bin", "", ""}.run(plugin->descriptor);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        CHECK(starts(rows[0], "search|invalid|root_is_link|"));
        CHECK(r.rc == 1);
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);

        const auto missing = Call{(fx.root / "nothere").string(), "yuzu-fs-control-link-*.bin", "", ""}.run(plugin->descriptor);
        const auto mrows = captured_rows(missing.captured);
        REQUIRE(mrows.size() == 1);
        CHECK(starts(mrows[0], "search|invalid|root_not_found|"));
    }
}

TEST_CASE("file_search plugin: init pins the module, so it stays mapped after the handle that loaded it is released",
          "[file_search][file_search_dispatcher][file_search_pin]") {
    const fs::path path = find_plugin();
    if (path.empty()) {
        require_plugin_or_skip();
        return;
    }
    {
        auto plugin = load_plugin();
        REQUIRE(plugin.has_value());
        yuzu::agent::StandalonePluginContext pctx("files", {});
        REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
        plugin->descriptor->shutdown(pctx.get());
    } // the PluginHandle is destroyed here: dlclose, which unmaps an unpinned module on a loader that unloads
    void* still_mapped = ::dlopen(path.c_str(), RTLD_NOW | RTLD_NOLOAD);
    CHECK(still_mapped != nullptr);
    if (still_mapped != nullptr)
        ::dlclose(still_mapped);
}

// After the pin case on purpose: that case discriminates only when it runs before any other init.
TEST_CASE("file_search plugin: the heartbeat totals count from this process's start, not from the KV file's",
          "[file_search][file_search_dispatcher][file_search_heartbeat]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    yuzu::test::TempDir dir_guard{"yuzu_test_fs_hb_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    // what the last agent process left in the file: a counter this process never counts, and one it will
    REQUIRE(kv->set("files", "heartbeat.stalled", "4"));
    REQUIRE(kv->set("files", "heartbeat.slices", "9"));

    yuzu::agent::StandalonePluginContext pctx("files", {}, &*kv);
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};
    // a tag is absent until this process counts something: neither survives init
    CHECK_FALSE(kv->get("files", "heartbeat.stalled").has_value());
    CHECK_FALSE(kv->get("files", "heartbeat.slices").has_value());

    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    write_file(fx.root / ("yuzu-fs-control-" + salt + "-1.bin"), "control");
    const auto r = Call{fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "", ""}.run(plugin->descriptor);
    REQUIRE(r.rc == 0);
    if (const Search one{{}, captured_rows(r.captured)}; fixture_was_searched(one))
        check_quiet_coverage(one.rows);
    // one real slice: its own count, digits, from zero (the 9 above is gone)
    const auto slices = kv->get("files", "heartbeat.slices");
    REQUIRE(slices.has_value());
    CHECK(std::ranges::all_of(*slices, [](unsigned char c) { return c >= '0' && c <= '9'; }));
    CHECK(*slices == "1");
    CHECK_FALSE(kv->get("files", "heartbeat.stalled").has_value()); // a counter that never fired stays absent

    // after shutdown() a call is a slice like any other, and it writes no heartbeat key
    plugin->descriptor->shutdown(pctx.get());
    const auto after = Call{fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "", ""}.run(plugin->descriptor);
    REQUIRE_FALSE(captured_rows(after.captured).empty());
    CHECK(kv->get("files", "heartbeat.slices") == std::optional<std::string>{"1"});
    CHECK_FALSE(kv->get("files", "heartbeat.failed").has_value());
}

#endif // !_WIN32

// ---- the heartbeat publisher, over an injected store: no plugin, no KV file and no timed wait ----

namespace {

using Stored = std::vector<std::pair<std::string, std::string>>;
using Delta = std::array<std::uint64_t, 8>;

yuzu::file_search::HeartbeatPublisher::Store storing_into(Stored& out) {
    return [&out](std::string_view key, const std::string& value) { out.emplace_back(std::string{key}, value); };
}

/// A give-up time that has passed when it is read: a quiesce takes the lock only if it is free.
std::chrono::steady_clock::time_point passed() { return std::chrono::steady_clock::now(); }

constexpr Delta kTwoKeys{1, 1, 0, 0, 0, 0, 0, 0};

} // namespace

TEST_CASE("file_search heartbeat: a store blocked in its call does not hold a quiesce, and nothing follows that call",
          "[file_search][file_search_dispatcher][file_search_heartbeat]") {
    yuzu::file_search::HeartbeatPublisher publisher;
    std::latch entered{1};
    std::latch release{1};
    std::atomic<int> calls{0};
    publisher.start([&](std::string_view, const std::string&) {
        if (calls.fetch_add(1) == 0) {
            entered.count_down();
            release.wait();
        }
    });
    std::thread publishing([&] { publisher.publish(kTwoKeys); });
    entered.wait();
    CHECK_FALSE(publisher.quiesce(passed())); // CHECK, so that the thread is always released and joined
    release.count_down();
    publishing.join();
    CHECK(calls.load() == 1); // two keys were due
    publisher.publish(kTwoKeys);
    CHECK(calls.load() == 1);
}

TEST_CASE("file_search heartbeat: a store call admitted before the quiesce is made once, through a store still in place",
          "[file_search][file_search_dispatcher][file_search_heartbeat]") {
    yuzu::file_search::HeartbeatPublisher publisher;
    Stored stored;
    std::latch held{1};
    std::latch release{1};
    std::atomic<int> admitted{0};
    publisher.start(storing_into(stored), [&] {
        if (admitted.fetch_add(1) == 0) {
            held.count_down();
            release.wait();
        }
    });
    std::exception_ptr error;
    std::thread publishing([&] {
        try {
            publisher.publish(kTwoKeys);
        } catch (...) {
            error = std::current_exception();
        }
    });
    held.wait();
    CHECK(stored.empty()); // admitted, not yet made
    CHECK_FALSE(publisher.quiesce(passed()));
    release.count_down();
    publishing.join();
    CHECK_FALSE(error);
    CHECK(stored == Stored{{"heartbeat.slices", "1"}});
    publisher.publish(kTwoKeys);
    CHECK(stored.size() == 1);
    CHECK(publisher.quiesce(passed()));
}

TEST_CASE("file_search heartbeat: totals add up, only a count that moved is stored, and a start counts from zero",
          "[file_search][file_search_dispatcher][file_search_heartbeat]") {
    yuzu::file_search::HeartbeatPublisher publisher;
    Stored stored;
    publisher.publish(kTwoKeys); // before the first start: nothing to store through
    publisher.start(storing_into(stored));
    publisher.publish({2, 0, 0, 0, 0, 0, 0, 3});
    publisher.publish({1, 0, 0, 0, 0, 0, 0, 0});
    CHECK(stored == Stored{{"heartbeat.slices", "2"}, {"heartbeat.gaps", "3"}, {"heartbeat.slices", "3"}});

    CHECK(publisher.quiesce(passed()));
    publisher.publish(kTwoKeys);
    CHECK(stored.size() == 3);

    stored.clear();
    publisher.start(storing_into(stored));
    publisher.publish(kTwoKeys);
    CHECK(stored == Stored{{"heartbeat.slices", "1"}, {"heartbeat.budget_stops", "1"}});
}

// The shell's own reader factory, as this test binary compiles it; no plugin is loaded and nothing is dispatched.
TEST_CASE("file_search shell: the load reader keeps one rate baseline for all its readings",
          "[file_search][file_search_dispatcher]") {
    const QuietDeviceLoad quiet_load; // restores the real reading at the end of the case
    yuzu::agent::detail::set_device_load_for_test(
        [](yuzu::agent::DeviceLoadBaseline& baseline) -> yuzu::shared::DeviceLoadReading {
#if defined(_WIN32)
            bool& mark = baseline.counters.valid;
#else
            bool& mark = baseline.cpu.valid;
#endif
            // a processor figure of 1 says the baseline still carries the mark of an earlier reading
            return {std::exchange(mark, true) ? 1.0 : 0.0, {}, {}, {}};
        },
        true);
    const auto reader = yuzu::file_search::make_live_load_reader();
    CHECK(reader().cpu_pct == 0.0);
    CHECK(reader().cpu_pct == 1.0);
}

// After the pin cases, like every case that inits the plugin.
TEST_CASE("file_search plugin: a busy device answers the device_busy trailer alone and counts no slice",
          "[file_search][file_search_dispatcher][file_search_heartbeat]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load; // restores the real reading at the end of the case
    yuzu::agent::detail::set_device_load_for_test(
        [](yuzu::agent::DeviceLoadBaseline&) {
            return yuzu::shared::DeviceLoadReading{100.0, 0.0, 0.0, {yuzu::shared::PowerSource::no_battery, -1}};
        },
        true);
    yuzu::test::TempDir dir_guard{"yuzu_test_fs_busy_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    yuzu::agent::StandalonePluginContext pctx("files", {}, &*kv);
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};

    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    write_file(fx.root / ("yuzu-fs-control-" + salt + "-1.bin"), "control");
#if defined(_WIN32)
    const bool searchable = volume_is_searchable(fx.root);
#else
    const bool searchable = filesystem_is_searchable(fx.root);
#endif
    if (!searchable) { // no volume to search means no worker, so no load check to refuse it
        WARN("file_search busy device: the fixture's filesystem is not searched here; the refusal is not reached");
        return;
    }
    const auto r = Call{fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "", ""}.run(plugin->descriptor);
    const auto rows = captured_rows(r.captured);
    REQUIRE(rows.size() == 1);
    CHECK(starts(rows[0], "search|busy|device_busy|"));
    CHECK(r.rc == 0);
    CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(r.result_provenance == "files:device_busy");
    CHECK_FALSE(kv->get("files", "heartbeat.slices").has_value());
}

// Runs after the pin and heartbeat cases on purpose: it inits the plugin twice. Wiring only: the driver's
// handling of the flag is pinned in test_file_search_driver.cpp ("a stop request ends the slice cancelled").
TEST_CASE("file_search plugin: shutdown ends the next search cancelled and the next init clears it",
          "[file_search][file_search_dispatcher][file_search_shutdown]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const QuietDeviceLoad quiet_load;
    Fixture fx{"yuzu_test_fs_disp_"};
    const std::string salt = fx.root.filename().string();
    write_file(fx.root / ("yuzu-fs-control-" + salt + "-1.bin"), "control");
    const Call call{fx.root.string(), "yuzu-fs-control-" + salt + "-*.bin", "", ""};

    yuzu::agent::StandalonePluginContext pctx("files", {});
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0);
    plugin->descriptor->shutdown(pctx.get()); // sets the stop flag
    const auto stopped = call.run(plugin->descriptor);
    REQUIRE(plugin->descriptor->init(pctx.get()) == 0); // clears it
    yuzu::test::ScopeExit shutdown_on_exit{[&] { plugin->descriptor->shutdown(pctx.get()); }};
    const Search running = search_all(plugin->descriptor, call);

    // A fixture the plan refuses cannot show the cancelled end on every platform.
    const bool searched = fixture_was_searched(running);
    require_searched_when_searchable(fx.root, running, searched);
    if (!searched) {
        WARN("file_search shutdown: the fixture's filesystem is not searched here; the cancelled end is not checked");
        return;
    }
    const auto stopped_rows = captured_rows(stopped.captured);
    REQUIRE_FALSE(stopped_rows.empty());
    CHECK(starts(stopped_rows.back(), "search|failed|cancelled|"));
#if defined(_WIN32)
    // a named root's volume query takes no stop flag, so the walk's worker reads the load
    check_quiet_coverage(stopped_rows);
#else
    // the mount read ends on the stop flag before any worker runs: no load check is made
    CHECK(std::ranges::any_of(stopped_rows, [](const std::string& r) {
        return starts(r, "coverage|") && r.ends_with("|load_busy=none|load_unchecked=all");
    }));
#endif
    check_quiet_coverage(running.rows);
    CHECK(std::ranges::none_of(stopped_rows, [](const std::string& r) { return starts(r, "cursor|"); }));

    REQUIRE_FALSE(running.slices.empty());
    const auto trailer = split(captured_rows(running.last().captured).back());
    REQUIRE(trailer.size() == 7);
    CHECK(trailer[1] == "ok");
    CHECK(std::ranges::any_of(running.rows, [](const std::string& r) { return starts(r, "match|"); }));
}
