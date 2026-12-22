/**
 * test_imprint_local_dispatcher.cpp -- loads the ACTUAL built Imprint plugin via
 * PluginHandle::load and drives `configure` through yuzu::agent::LocalDispatcher, with the
 * store in a scratch data directory. Also pins the containment template with an injected leg
 * that throws, and that unloading joins the maintenance worker.
 *
 * Unguarded TU on all three platforms; only the plugin's file extension is #if'd. No test sleeps:
 * the store is observed through a second connection after each call returns, and the two cases
 * that wait on the worker poll through `yuzu::test::spin_until` (liveness only, a bound and no
 * timing property).
 */
#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>
#include <sqlite3.h>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/agent/walk_read.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp>

#include "imprint_db.hpp"
#include "imprint_exclusions.hpp"
#include "imprint_fs.hpp"
#include "imprint_maintenance.hpp"
#include "local_dispatcher.hpp"
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "utf8_path.hpp"
#include "test_getenv.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <atomic>
#include <filesystem>
#include <future>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace yuzu::imprint;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

struct ScratchDir : yuzu::test::TempDir {
    explicit ScratchDir(std::string_view prefix) : yuzu::test::TempDir(prefix) {
        std::error_code ec;
        fs::create_directories(path, ec);
    }
};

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

fs::path find_plugin() {
    const std::string name = std::string{"imprint"} + kPluginExt;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    const char* build_root = yuzu::test::get_env("MESON_BUILD_ROOT");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    std::vector<fs::path> candidates;
    if (build_root != nullptr)
        candidates.push_back(fs::path{build_root} / "agents" / "plugins" / "imprint" / name);
    candidates.push_back(fs::path{"agents"} / "plugins" / "imprint" / name);
    candidates.push_back(fs::path{".."} / "agents" / "plugins" / "imprint" / name);
    for (const auto& c : candidates) {
        if (fs::exists(c))
            return c;
    }
    return {};
}

std::optional<yuzu::agent::PluginHandle> load_plugin() {
    const auto path = find_plugin();
    if (path.empty())
        return std::nullopt;
    auto loaded = yuzu::agent::PluginHandle::load(path);
    if (!loaded)
        return std::nullopt;
    return std::move(*loaded);
}

using Result = yuzu::agent::LocalDispatcher::Result;

/// Every directory a baseline could start from on this host: the root of a POSIX tree, or each drive letter.
std::vector<std::string> host_roots() {
#if defined(_WIN32)
    std::vector<std::string> roots;
    for (char letter = 'A'; letter <= 'Z'; ++letter)
        roots.push_back(std::string{letter} + ":/");
    return roots;
#else
    return {"/"};
#endif
}

/// The list the store holds once it names only the host's roots, in the stored spelling.
std::vector<std::string> seeded_roots() {
    const auto parsed = parse_excluded_dirs(nlohmann::json(host_roots()).dump());
    REQUIRE(parsed.has_value());
    return *parsed;
}

/// `dirs` and the host's roots as the JSON text `configure` takes: a list that keeps the baseline off the host.
std::string json_with_roots(std::vector<std::string> dirs) {
    for (auto& root : host_roots())
        dirs.push_back(std::move(root));
    return nlohmann::json(dirs).dump();
}

/// Names every root of the host as excluded, in the store, before the plugin loads: the baseline is on by
/// default, and no case here may list the machine running the tests.
void exclude_host_roots(const fs::path& store) {
    auto db = ImprintDb::open(store);
    REQUIRE(db.has_value());
    SettingsChange change;
    change.excluded_dirs = host_roots();
    REQUIRE((*db)->update_settings(change).has_value());
}

/// One loaded plugin, initialised against a scratch data directory and shut down on scope exit.
struct Running {
    ScratchDir dir{"yuzu_test_imprint_plugin_"};
    std::optional<yuzu::agent::PluginHandle> plugin = load_plugin();
    yuzu::agent::StandalonePluginContext ctx{"imprint", {{"agent.data_dir", dir.path.string()}}};
    bool initialised = false;
    bool seed_roots = true; // false for the case that damages the store path itself

    Running() = default;
    void start() {
        REQUIRE(plugin.has_value());
        if (seed_roots)
            exclude_host_roots(store());
        REQUIRE(plugin->descriptor()->init(ctx.get()) == 0);
        initialised = true;
    }
    void stop() {
        if (initialised)
            plugin->descriptor()->shutdown(ctx.get());
        initialised = false;
    }
    ~Running() { stop(); }

    Result run(std::vector<YuzuParam> params = {}) {
        yuzu::agent::LocalDispatcher dispatcher;
        return dispatcher.run(plugin->descriptor(), "configure", params);
    }
    /// `find` for the digests named: the text outlives the call.
    Result find(const std::string& digests, const char* after = nullptr, const char* sizes = nullptr,
                const char* rehash = nullptr) {
        std::vector<YuzuParam> params{{"digests", digests.c_str()}};
        if (after != nullptr)
            params.push_back({"after", after});
        if (sizes != nullptr)
            params.push_back({"sizes", sizes});
        if (rehash != nullptr)
            params.push_back({"rehash", rehash});
        yuzu::agent::LocalDispatcher dispatcher;
        return dispatcher.run(plugin->descriptor(), "find", params);
    }
    Result status() {
        yuzu::agent::LocalDispatcher dispatcher;
        return dispatcher.run(plugin->descriptor(), "status", {});
    }
    /// The same call with values built at run time: the strings outlive the call.
    Result run_text(const std::vector<std::pair<std::string, std::string>>& named) {
        std::vector<YuzuParam> params;
        for (const auto& [name, value] : named)
            params.push_back({name.c_str(), value.c_str()});
        return run(std::move(params));
    }
    fs::path store() const { return dir.path / "imprint.db"; }
};

/// One statement run through a second connection, for the store files these tests damage.
void exec_raw(const fs::path& store, const char* sql) {
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(store.string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    char* err = nullptr;
    const int rc = sqlite3_exec(raw, sql, nullptr, nullptr, &err);
    INFO(sql << " -> " << (err ? err : ""));
    sqlite3_free(err);
    sqlite3_close(raw);
    REQUIRE(rc == SQLITE_OK);
}

/// The stored settings as a second connection reads them.
Settings stored_settings(const fs::path& store) {
    auto db = ImprintDb::open(store);
    REQUIRE(db.has_value());
    auto s = (*db)->settings();
    REQUIRE(s.has_value());
    return *s;
}

/// One value of the store as a second connection reads it.
std::string scalar(const fs::path& store, const char* sql) {
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(store.string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(raw, sql, -1, &stmt, nullptr) == SQLITE_OK);
    std::string out;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const auto* text = sqlite3_column_text(stmt, 0);
        out = text ? reinterpret_cast<const char*>(text) : "";
    }
    sqlite3_finalize(stmt);
    sqlite3_close(raw);
    return out;
}

/// Four names in two directories below a volume root, and `budget_bytes` 0 with the switch off:
/// written before the plugin loads, so the worker's first tick finds a store it must leave alone.
void seed_switched_off_store(const fs::path& store) {
    auto db = ImprintDb::open(store);
    REQUIRE(db.has_value());
    const auto volume = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
    const auto root = *(*db)->ensure_dir(volume, std::nullopt, "", 0, 0);
    FileInfo f;
    f.volume_id = volume;
    f.incarnation_known = true;
    const auto file = *(*db)->put_file(f);
    for (const auto* name : {"docs", "src"}) {
        const auto dir = *(*db)->ensure_dir(volume, root, name, 1, 5);
        for (const auto* leaf : {"a", "b"})
            REQUIRE((*db)->add_path(file, dir, leaf).has_value());
    }
    SettingsChange off;
    off.enabled = false;
    off.budget_bytes = 0; // a ceiling of no pages: when the switch is on, every name is over it
    REQUIRE((*db)->update_settings(off).has_value());
}

/// The digest of 32 bytes of `b`, as a request spells it.
std::string repeated_digest(const char* b) {
    std::string out;
    for (int i = 0; i < 32; ++i)
        out += b;
    return out;
}

/// One hashed file named `name` in `mount`, with the digest of `digest_byte`, written before the plugin loads. The
/// host's roots stay excluded so the baseline walks nothing; a mount that is not an absolute path is the one no
/// excluded root covers, so its names are not excluded.
void seed_hashed_file(const fs::path& store, const char* mount, const char* name, const char* digest_byte) {
    auto db = ImprintDb::open(store);
    REQUIRE(db.has_value());
    const auto volume = *(*db)->upsert_volume("vol-find", mount, "ext4", false, 1);
    const auto root = *(*db)->ensure_dir(volume, std::nullopt, "", 0, 0);
    FileInfo f;
    f.volume_id = volume;
    f.incarnation_known = true;
    f.size = 48213;
    const auto file = *(*db)->put_file(f);
    REQUIRE((*db)->add_path(file, root, name).has_value());
    exec_raw(store, std::format("UPDATE files SET hash_state = 'hashed', sha256 = x'{}', hashed_at = 1763251200 "
                                "WHERE file_row = {}",
                                repeated_digest(digest_byte), file)
                        .c_str());
}

int throwing_leg() { throw std::runtime_error("injected"); }

int seam_execute(YuzuCommandContext* raw, const char* /*action*/, const YuzuParam* /*params*/,
                 std::size_t /*param_count*/) {
    yuzu::CommandContext ctx{raw};
    return execute_contained(ctx, "linux:leg:exception", &throwing_leg);
}
const char* const kSeamActions[] = {"configure", nullptr};
const YuzuPluginDescriptor kSeam = {YUZU_PLUGIN_ABI_VERSION, "imprint_seam", "1.0.0",
                                    "test fake",             kSeamActions,   nullptr,
                                    nullptr,                 seam_execute,   nullptr};

} // namespace

TEST_CASE("imprint plugin: configure with no parameter answers the defaults and changes nothing",
          "[imprint][actions]") {
    Running r;
    r.start();
    // The first call, before anything is stored: the four settings are the ruled defaults, the
    // 1 GiB free-disk floor among them. (The state row depends on the disk the test runs on, so it
    // is asserted below, after the floor is zeroed.)
    const auto first = r.run();
    REQUIRE(first.rc == 0);
    const auto first_rows = captured_rows(first.captured);
    REQUIRE(first_rows.size() == 9);
    CHECK(first_rows[0] == "setting|enabled|true");
    CHECK(first_rows[1] == "setting|tags_enabled|true");
    CHECK(first_rows[2] == "setting|budget_bytes|4294967296");
    CHECK(first_rows[3] == "setting|free_disk_floor_bytes|1073741824");
    CHECK(first_rows[4] == "setting|excluded_dirs|" + wire_text(seeded_roots()));

    // The free-disk floor is the one setting that depends on the machine running the test: zero
    // it so the state row is the same on a full disk.
    REQUIRE(r.run({{"free_disk_floor_bytes", "0"}}).rc == 0);
    const auto before = stored_settings(r.store());

    const auto result = r.run();
    CHECK(result.rc == 0);
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 9);
    CHECK(rows[0] == "setting|enabled|true");
    CHECK(rows[1] == "setting|tags_enabled|true");
    CHECK(rows[2] == "setting|budget_bytes|4294967296");
    CHECK(rows[3] == "setting|free_disk_floor_bytes|0");
    CHECK(rows[4] == "setting|excluded_dirs|" + wire_text(seeded_roots()));
    CHECK(rows[5] == "indexing|state|active");
    CHECK(rows[6].rfind("store|data_bytes|", 0) == 0);
    CHECK(rows[7].rfind("store|physical_bytes|", 0) == 0);
    CHECK(rows[8] == "store|entries|0"); // an empty store holds no entry
    CHECK(stored_settings(r.store()) == before);
}

TEST_CASE("imprint plugin: configure reports the entry count, and unknown when it cannot be read",
          "[imprint][actions]") {
    // ADR-3019 D8 item 2: the budget is reported with the entry count. Entries are names, the unit
    // coverage rows count, so a hard-linked file with two names is two entries.
    Running r;
    r.start();
    {
        auto db = ImprintDb::open(r.store());
        REQUIRE(db.has_value());
        const auto volume = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
        const auto root = *(*db)->ensure_dir(volume, std::nullopt, "", 0, 0);
        const auto dir = *(*db)->ensure_dir(volume, root, "docs", 1, 5);
        FileInfo f;
        f.volume_id = volume;
        f.incarnation_known = true;
        const auto file = *(*db)->put_file(f);
        REQUIRE((*db)->add_path(file, dir, "a").has_value());
        REQUIRE((*db)->add_path(file, dir, "b").has_value());
        REQUIRE((*db)->add_path(file, root, "c").has_value());
    }
    const auto counted = r.run();
    REQUIRE(counted.rc == 0);
    CHECK(captured_rows(counted.captured)[8] == "store|entries|3");

    // A count that cannot be read is `unknown` and the answer still carries the rest: never 0.
    exec_raw(r.store(), "DROP TABLE paths");
    const auto unreadable = r.run();
    CHECK(unreadable.rc == 0);
    const auto rows = captured_rows(unreadable.captured);
    REQUIRE(rows.size() == 9);
    CHECK(rows[8] == "store|entries|unknown");
}

TEST_CASE("imprint plugin: a switch set through configure is the stored switch", "[imprint][actions]") {
    Running r;
    r.start();
    auto off = r.run({{"enabled", "false"}});
    CHECK(off.rc == 0);
    CHECK(captured_rows(off.captured)[0] == "setting|enabled|false");
    CHECK(captured_rows(off.captured)[5] == "indexing|state|off");
    CHECK_FALSE(stored_settings(r.store()).enabled);

    // A request that does not name the switch leaves it where it is, and says so.
    const auto budget = r.run({{"budget_bytes", "268435456"}});
    CHECK(budget.rc == 0);
    CHECK(captured_rows(budget.captured)[0] == "setting|enabled|false");
    CHECK(captured_rows(budget.captured)[2] == "setting|budget_bytes|268435456");
    CHECK_FALSE(stored_settings(r.store()).enabled);

    CHECK(r.run({{"enabled", "true"}, {"tags_enabled", "false"}}).rc == 0);
    const auto s = stored_settings(r.store());
    CHECK(s.enabled);
    CHECK_FALSE(s.tags_enabled);
}

TEST_CASE("imprint plugin: a budget below the minimum is accepted and reported as too small",
          "[imprint][actions]") {
    Running r;
    r.start();
    const auto result = r.run({{"budget_bytes", "1048576"}, {"free_disk_floor_bytes", "0"}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 9);
    CHECK(rows[2] == "setting|budget_bytes|1048576");
    CHECK(rows[5] == "indexing|state|disabled_budget_too_small");
}

TEST_CASE("imprint plugin: the largest budget is stored and answered, and one past it is refused",
          "[imprint][actions]") {
    // ADR-3019 D8 item 2: a budget "of any size". 2^63 - 1 is the top of what a whole number of
    // bytes can be; one more is not a whole number of bytes and stores nothing.
    Running r;
    r.start();
    const auto top = r.run({{"budget_bytes", "9223372036854775807"}, {"free_disk_floor_bytes", "0"}});
    CHECK(top.rc == 0);
    const auto rows = captured_rows(top.captured);
    REQUIRE(rows.size() == 9);
    CHECK(rows[2] == "setting|budget_bytes|9223372036854775807");
    CHECK(rows[5] == "indexing|state|active");
    CHECK(stored_settings(r.store()).budget_bytes == 9223372036854775807LL);

    const auto over = r.run({{"budget_bytes", "9223372036854775808"}});
    CHECK(over.rc == 1);
    CHECK(stored_settings(r.store()).budget_bytes == 9223372036854775807LL);
}

TEST_CASE("imprint plugin: a malformed parameter refuses the whole request", "[imprint][actions]") {
    Running r;
    r.start();
    const auto before = stored_settings(r.store());
    const std::vector<std::vector<YuzuParam>> bad = {
        {{"enabled", "yes"}},
        {{"enabled", "false"}, {"budget_bytes", "12abc"}},
        {{"enabled", "false"}, {"budget_bytes", "-5"}},
        {{"enabled", "false"}, {"free_disk_floor_bytes", ""}},
        {{"enabled", "false"}, {"budget_bytes", "99999999999999999999"}},
        {{"tags_enabled", "TRUE"}},
    };
    for (const auto& params : bad) {
        const auto result = r.run(params);
        CHECK(result.rc == 1);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].rfind("error|", 0) == 0);
        // The valid half of a refused request is not stored either.
        CHECK(stored_settings(r.store()) == before);
    }
}

namespace {
/// A directory spelling the host's own rule accepts: a drive letter on Windows, rooted at / elsewhere.
std::string host_dir(const std::string& posix) {
#ifdef _WIN32
    return "C:" + posix;
#else
    return posix;
#endif
}

/// The value column of the one `setting|excluded_dirs|...` row, the row split on `|`.
std::string excluded_row_value(const std::vector<std::string>& rows) {
    for (const auto& row : rows) {
        if (row.rfind("setting|excluded_dirs|", 0) != 0)
            continue;
        std::vector<std::string> cols;
        std::size_t from = 0;
        for (std::size_t at; (at = row.find('|', from)) != std::string::npos; from = at + 1)
            cols.push_back(row.substr(from, at - from));
        cols.push_back(row.substr(from));
        REQUIRE(cols.size() == 3);
        return cols[2];
    }
    FAIL("no excluded_dirs row");
    return {};
}
} // namespace

TEST_CASE("imprint plugin: the excluded directories are stored, answered and cleared",
          "[imprint][actions]") {
    Running r;
    r.start();
    const auto a = host_dir("/srv/backups");
    const auto b = host_dir("/opt/scratch");
    // Out of order, with a repeated separator, a trailing one and a duplicate: the stored list is
    // sorted, de-duplicated and spelled without them.
    const auto set = r.run_text({{"free_disk_floor_bytes", "0"},
                                 {"excluded_dirs", json_with_roots({b + "//x/", a, a + "/"})}});
    REQUIRE(set.rc == 0);
    // The host's roots stay in the list, so the baseline stays off the machine running the test.
    const auto stored = stored_settings(r.store()).excluded_dirs;
    CHECK(stored == [&] {
        auto v = seeded_roots();
        v.push_back(b + "/x");
        v.push_back(a);
        std::ranges::sort(v);
        v.erase(std::ranges::unique(v).begin(), v.end());
        return v;
    }());
    CHECK(excluded_row_value(captured_rows(set.captured)) == wire_text(stored));

    // A call that names no excluded_dirs leaves the list alone and still answers it.
    const auto other = r.run_text({{"tags_enabled", "false"}});
    REQUIRE(other.rc == 0);
    CHECK(stored_settings(r.store()).excluded_dirs == stored);
    CHECK(excluded_row_value(captured_rows(other.captured)) == wire_text(stored));

    // Naming the roots alone drops the two directories: the list is what the last call named.
    const auto cleared = r.run_text({{"excluded_dirs", json_with_roots({})}});
    REQUIRE(cleared.rc == 0);
    CHECK(stored_settings(r.store()).excluded_dirs == seeded_roots());
    CHECK(excluded_row_value(captured_rows(cleared.captured)) == wire_text(seeded_roots()));
}

TEST_CASE("imprint plugin: a malformed excluded directory list refuses the whole request",
          "[imprint][actions]") {
    Running r;
    r.start();
    REQUIRE(r.run_text({{"excluded_dirs", json_with_roots({host_dir("/srv/keep")})}}).rc == 0);
    const auto before = stored_settings(r.store());
    std::string many = "[";
    for (int i = 0; i < 257; ++i)
        many += (i ? ",\"" : "\"") + host_dir("/d/" + std::to_string(i)) + "\"";
    many += "]";
    const std::vector<std::string> bad = {
        "[\"docs/relative\"]",                           // not absolute
        "[\"" + host_dir("/a/../b") + "\"]",             // a .. component
        "[\"" + host_dir("/a/./b") + "\"]",              // a . component
        "[\"\\\\\\\\server\\\\share\\\\x\"]",            // a UNC path
        many,                                            // 257 entries
        "{\"dirs\":[]}",                                 // not an array
        "[1]",                                           // not a string
        "[\"" + host_dir("/ok") + "\",",                 // not JSON
        "",                                              // nothing
    };
    for (const auto& list : bad) {
        INFO(list.substr(0, 60));
        // The valid half of a refused request is not stored either.
        const auto result = r.run_text({{"enabled", "false"}, {"excluded_dirs", list}});
        CHECK(result.rc == 1);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].rfind("error|", 0) == 0);
        CHECK(rows[0].find("excluded_dirs") != std::string::npos); // each refusal names the setting it is about
        CHECK(stored_settings(r.store()) == before);
    }
}

TEST_CASE("imprint plugin: a directory named with a pipe keeps the row to three columns",
          "[imprint][actions]") {
    Running r;
    r.start();
    const auto piped = host_dir("/a|b");
    const auto set = r.run_text({{"excluded_dirs", json_with_roots({piped})}});
    REQUIRE(set.rc == 0);
    const auto rows = captured_rows(set.captured);
    const auto value = excluded_row_value(rows); // REQUIREs exactly three columns
    // The third column reads back to the stored list, the pipe intact.
    const auto parsed = parse_excluded_dirs(value);
    REQUIRE(parsed.has_value());
    CHECK(*parsed == stored_settings(r.store()).excluded_dirs);
    CHECK(std::ranges::find(*parsed, piped) != parsed->end());
}

TEST_CASE("imprint plugin: a store that cannot be opened leaves the plugin loaded and answers a failed row",
          "[imprint][actions]") {
    Running r;
    r.seed_roots = false; // there is no store to name them in
    // A directory where the store should be: the open fails closed and moves nothing.
    REQUIRE(fs::create_directory(r.store()));
    r.start();
    const auto result = r.run({{"enabled", "false"}});
    CHECK(result.rc == 1);
    CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(result.result_provenance == "imprint:store_unavailable");
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].rfind("error|store_unavailable: ", 0) == 0);
    CHECK(fs::is_directory(r.store()));
}

TEST_CASE("imprint plugin: init opens its store in a data directory named outside ASCII", "[imprint][actions]") {
    ScratchDir parent{"yuzu_test_imprint_utf8_dir_"};
    const fs::path data = parent.path / fs::path{u8"d\u00e9-\u4e2d"};
    fs::create_directories(data);
    auto plugin = load_plugin();
    REQUIRE(plugin.has_value());
    // the agent hands the directory over as UTF-8 text on every OS
    yuzu::agent::StandalonePluginContext ctx{"imprint", {{"agent.data_dir", yuzu::shared::path_to_utf8(data)}}};
    REQUIRE(plugin->descriptor()->init(ctx.get()) == 0);
    yuzu::agent::LocalDispatcher dispatcher;
    CHECK(dispatcher.run(plugin->descriptor(), "configure", {}).rc == 0);
    plugin->descriptor()->shutdown(ctx.get());
    CHECK(fs::exists(data / "imprint.db")); // under the directory's own name, not a mangled one
}

// The free-space probe `configure` makes for its indexing row is a bounded agent-core call, and it takes the flag
// shutdown sets: a stalled data volume holds the configure for the give-up grace, not for the probe's whole deadline.
TEST_CASE("imprint plugin: a configure stalled in its free-space probe ends when the plugin shuts down",
          "[imprint][lifecycle]") {
    static std::promise<void> inside;
    static std::promise<void> release;
    static std::atomic<int> entered;
    inside = std::promise<void>{};
    release = std::promise<void>{};
    entered = 0;
    static std::shared_future<void> gate;
    gate = release.get_future().share();
    auto inside_read = inside.get_future();

    Running r;
    r.seed_roots = false;
    {
        // The switch is off before the plugin loads, so the worker reads nothing and the probe below is the only
        // bounded read the hook can meet.
        auto db = ImprintDb::open(r.store());
        REQUIRE(db.has_value());
        SettingsChange change;
        change.enabled = false;
        change.excluded_dirs = host_roots();
        REQUIRE((*db)->update_settings(change).has_value());
    }
    r.start();
    bool released = false;
    const auto open_gate = [&] {
        if (!released) {
            released = true;
            release.set_value();
        }
    };
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] {
        if (entered.fetch_add(1) == 0) {
            inside.set_value();
            gate.wait();
        }
    });
    auto configure = std::async(std::launch::async, [&] { return r.run(); });
    // Declared after `configure`: a failing REQUIRE ends the stalled read before the future waits for it.
    const yuzu::test::ScopeExit cleanup{[&] {
        yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
        open_gate();
    }};
    REQUIRE(inside_read.wait_for(std::chrono::seconds{60}) == std::future_status::ready); // the probe is stalled

    r.stop(); // sets the flag the probe holds; the gate stays closed
    CHECK(configure.wait_for(yuzu::agent::kWalkSpaceDeadline - std::chrono::seconds{1}) == std::future_status::ready);
    open_gate();
    CHECK(configure.get().rc == 0);
}

TEST_CASE("imprint plugin: an unknown action is refused with its name escaped", "[imprint][actions]") {
    Running r;
    r.start();
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(r.plugin->descriptor(), "no|such\naction");
    CHECK(result.rc == 1);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "unknown action: " + yuzu::util::safe_output_field("no|such\naction"));
}

TEST_CASE("imprint plugin: the descriptors declare configure, find and status supported on every OS", "[imprint][actions]") {
    auto plugin = load_plugin();
    REQUIRE(plugin.has_value());
    const YuzuPluginDescriptor* d = plugin->descriptor();
    REQUIRE(d->action_descriptor_count == 3);
    std::size_t at = 0;
    for (const char* action : {"configure", "find", "status"}) {
        const auto& a = d->action_descriptors[at++];
        CHECK(std::string{a.action} == action);
        CHECK(a.linux_leg.support == YUZU_SUPPORT_SUPPORTED);
        CHECK(a.macos_leg.support == YUZU_SUPPORT_SUPPORTED);
        CHECK(a.windows_leg.support == YUZU_SUPPORT_SUPPORTED);
    }
}

TEST_CASE("imprint plugin: switching on through configure wakes the worker, which evicts to the budget",
          "[imprint][lifecycle]") {
    // The store is over its budget from the start and the switch is off, so the first tick has
    // nothing it may do. Turning the switch on is the only thing that starts the work, and the
    // tick interval is a minute: the names go within the bound only if `configure` wakes the
    // worker. The "off writes nothing" half is pinned at the tick (test_imprint_db.cpp, "with the
    // switch off it performs no write"); the first tick here may not have run yet when the switch
    // goes on, which can only let this case pass early, never fail it.
    Running r;
    seed_switched_off_store(r.store());
    r.start();
    REQUIRE(scalar(r.store(), "SELECT count(*) FROM paths") == "4");

    REQUIRE(r.run({{"enabled", "true"}}).rc == 0);
    CHECK(yuzu::test::spin_until(
        [&] { return scalar(r.store(), "SELECT count(*) FROM paths") == "0"; },
        std::chrono::seconds{10}));
    // Every evicted directory is reported: nothing left the index unrecorded.
    CHECK(scalar(r.store(), "SELECT sum(entries) FROM coverage WHERE kind = 'evicted'") == "4");
}

TEST_CASE("imprint plugin: shutting down in the middle of the work returns and leaves a consistent store",
          "[imprint][lifecycle]") {
    // A store of 40000 names over a budget of no pages, the switch on: the worker has eighty
    // batches to run the moment the plugin loads. Shutdown asks it to stop between batches and
    // joins it. Whether it was mid-batch when asked is the scheduler's; the batch-level proof is
    // the worker test ("a stop request returns within the batch in flight"). What is pinned here
    // is the whole plugin: the call returns within the bound, and whatever stopped it left every
    // name either present or counted in a coverage row (a batch commits its deletes and its row
    // together), the file intact, and the next open unmoved.
    constexpr int kDirs = 200;
    constexpr int kNames = 40000;
    Running r;
    {
        auto db = ImprintDb::open(r.store());
        REQUIRE(db.has_value());
        const auto volume = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
        REQUIRE((*db)->ensure_dir(volume, std::nullopt, "", 0, 0).has_value());
        SettingsChange none;
        none.budget_bytes = 0;
        REQUIRE((*db)->update_settings(none).has_value());
    }
    exec_raw(r.store(),
             ("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;"
              "INSERT INTO dirs(volume_id, parent_dir_row, name, depth, newest_change_at) "
              "SELECT v.volume_id, d.dir_row, 'd' || n.i, 1, n.i FROM volumes v, dirs d, "
              "(WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < " +
              std::to_string(kDirs) + ") SELECT i FROM s) n WHERE d.parent_dir_row IS NULL;"
              "INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, "
              "hash_state, changed_at) SELECT (SELECT volume_id FROM volumes), "
              "CAST(printf('%016d', i) AS BLOB), 1, 1, 1, 1, 'pending', 1 FROM "
              "(WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < " +
              std::to_string(kNames) + ") SELECT i FROM s);"
              "INSERT INTO paths(file_row, dir_row, name) SELECT file_row, "
              "(SELECT dir_row FROM dirs WHERE name = 'd' || (1 + file_row % " + std::to_string(kDirs) +
              ")), 'n' || file_row FROM files; COMMIT;")
                 .c_str());
    REQUIRE(scalar(r.store(), "SELECT count(*) FROM paths") == std::to_string(kNames));

    r.start(); // the first tick starts evicting at once
    yuzu::test::must_return_within(std::chrono::seconds{10}, "imprint plugin shutdown mid-work",
                                   [&] { r.plugin->descriptor()->shutdown(r.ctx.get()); });
    r.initialised = false;

    CHECK(scalar(r.store(), "PRAGMA integrity_check") == "ok");
    CHECK(scalar(r.store(), "PRAGMA foreign_key_check").empty());
    // Present or recorded, never lost: the two add back to what was seeded.
    CHECK(scalar(r.store(), "SELECT (SELECT count(*) FROM paths) + "
                            "(SELECT coalesce(sum(entries), 0) FROM coverage WHERE kind = 'evicted')") ==
          std::to_string(kNames));
    auto reopened = ImprintDb::open(r.store());
    CHECK(reopened.has_value()); // nothing was set aside
}

TEST_CASE("imprint plugin: shutting down in the middle of a baseline step returns and leaves a consistent store",
          "[imprint][lifecycle]") {
    // The switch is on and every root is excluded, so a step reads the device's volume list, lists the root of
    // each unit once for its identity and writes the exclusions. Shutdown sets the cancel flag and the stop
    // request and joins the thread; whether it was mid-step is the scheduler's. The wait inside a step ends on
    // the stop request (the worker case "a tick that naps for an hour returns as soon as a stop is requested"
    // and the baseline cases with an injected wait are the proofs); this one pins the whole plugin: the call
    // returns within the bound and the store is whole.
    Running r;
    r.start();
    REQUIRE(r.run({{"tags_enabled", "false"}}).rc == 0); // wakes the worker for another step
    yuzu::test::must_return_within(std::chrono::seconds{10}, "imprint plugin shutdown mid-step",
                                   [&] { r.plugin->descriptor()->shutdown(r.ctx.get()); });
    r.initialised = false;

    CHECK(scalar(r.store(), "PRAGMA integrity_check") == "ok");
    CHECK(scalar(r.store(), "PRAGMA foreign_key_check").empty());
    CHECK(scalar(r.store(), "SELECT count(*) FROM paths") == "0");
    auto reopened = ImprintDb::open(r.store());
    CHECK(reopened.has_value()); // nothing was set aside
}

TEST_CASE("imprint plugin: with every root excluded the store holds an excluded row for each unit and no entry",
          "[imprint][lifecycle]") {
    const ImprintPlan planned = plan_of_host();
    REQUIRE(planned.ok);
    REQUIRE_FALSE(planned.units.empty());
    Running r;
    r.start();
    // A step begins only when the device is not busy, so the wait can come back empty on a loaded machine.
    // It is then a visible skip, never a pass that checked nothing.
    const char* excluded_rows =
        "SELECT count(*) FROM coverage WHERE kind = 'excluded' AND reason = 'operator_excluded'";
    const bool synced = yuzu::test::spin_until(
        [&] { return scalar(r.store(), excluded_rows) == std::to_string(planned.units.size()); },
        std::chrono::seconds{30});
    r.stop();
    if (!synced)
        SKIP("the device stayed busy for the whole wait, so no baseline step ran and no unit was synced");
    // A synced unit has its own progress row: the check below is about rows that exist.
    REQUIRE(scalar(r.store(), "SELECT count(*) FROM baseline_progress") != "0");

    // No name, no file and no digest: nothing below an excluded root was listed or read.
    CHECK(scalar(r.store(), "SELECT count(*) FROM paths") == "0");
    CHECK(scalar(r.store(), "SELECT count(*) FROM files") == "0");
    // Every unit that was synced carries its own excluded row.
    CHECK(scalar(r.store(),
                 "SELECT count(*) FROM baseline_progress p WHERE NOT EXISTS (SELECT 1 FROM coverage c "
                 "WHERE c.volume_id = p.volume_id AND c.kind = 'excluded' AND c.reason = 'operator_excluded')") == "0");
}

TEST_CASE("imprint plugin: unloading joins the worker and a second shutdown is harmless",
          "[imprint][lifecycle]") {
    Running r;
    r.start();
    REQUIRE(r.run({{"enabled", "false"}}).rc == 0); // wakes the worker
    yuzu::test::must_return_within(std::chrono::seconds{10}, "imprint plugin shutdown", [&] {
        r.plugin->descriptor()->shutdown(r.ctx.get());
        r.plugin->descriptor()->shutdown(r.ctx.get());
    });
    r.initialised = false;
    CHECK_FALSE(stored_settings(r.store()).enabled);
}

TEST_CASE("imprint execute_contained: a throwing leg writes one typed error row", "[imprint][seam]") {
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(&kSeam, "configure");
    CHECK(result.rc == 1);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "error|linux:leg:exception");
    CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(result.result_provenance == "linux:leg:exception");
}

TEST_CASE("imprint contained: a leg that throws runs the handler once and answers 1, whatever the handler does",
          "[imprint][seam]") {
    // `contained` is the one containment init and execute share: nothing a leg or a handler throws
    // may unwind across the plugin boundary.
    int handled = 0;
    CHECK(contained([] { return 0; }, [&] { ++handled; }) == 0);
    CHECK(handled == 0);

    CHECK(contained([]() -> int { throw std::runtime_error("injected"); }, [&] { ++handled; }) == 1);
    CHECK(handled == 1);

    CHECK(contained([]() -> int { throw 7; }, [&] { ++handled; }) == 1); // not a std::exception
    CHECK(handled == 2);

    // A handler that throws too (an allocation failure while reporting) still answers 1.
    CHECK(contained([]() -> int { throw std::runtime_error("injected"); },
                    [&] {
                        ++handled;
                        throw std::runtime_error("handler");
                    }) == 1);
    CHECK(handled == 3);
}

namespace {
CancelFlag fresh_flag() { return std::make_shared<std::atomic<bool>>(false); }
} // namespace

TEST_CASE("imprint steps: each step holds a flag of its own and no flag is ever cleared", "[imprint][steps]") {
    StepFlags steps{fresh_flag()};
    steps.interrupt(); // a change before any step has nothing to end
    const CancelFlag first = steps.begin(fresh_flag());
    CHECK_FALSE(first->load());
    steps.interrupt(); // a committed change ends the step in flight
    CHECK(first->load());
    const CancelFlag second = steps.begin(fresh_flag());
    CHECK(second != first);
    CHECK_FALSE(second->load()); // a later step reads the new settings and runs
    CHECK(first->load());        // the first still reads set after the second began
    steps.interrupt();
    CHECK(second->load());
    CHECK(first->load());
    CHECK_FALSE(steps.shutdown_flag()->load()); // a settings change is not a shutdown
}

TEST_CASE("imprint steps: after shutdown every step is born set", "[imprint][steps]") {
    StepFlags steps{fresh_flag()};
    const CancelFlag running = steps.begin(fresh_flag());
    const CancelFlag outside = steps.shutdown_flag();
    CHECK_FALSE(outside->load());
    steps.latch();
    CHECK(running->load());
    CHECK(outside->load()); // a call that belongs to no step ends too
    CHECK(steps.shutdown_flag() == outside);
    const CancelFlag later = steps.begin(fresh_flag());
    CHECK(later->load());
    CHECK(running->load());
}

TEST_CASE("imprint worker: a wake ends a nap", "[imprint][worker]") {
    std::promise<void> napping;
    std::promise<bool> ended;
    auto ended_at = ended.get_future();
    MaintenanceWorker worker(
        [&](const TickEnv& env) {
            napping.set_value();
            ended.set_value(env.nap(std::chrono::hours{1})); // true: a stop or a wake ended it
            return TickOutcome::idle;
        },
        std::chrono::hours{1});
    napping.get_future().wait();
    worker.wake();
    REQUIRE(ended_at.wait_for(std::chrono::seconds{30}) == std::future_status::ready);
    CHECK(ended_at.get());
}

TEST_CASE("imprint plugin: find answers a stored match with the trailer last and counted", "[imprint][actions][find]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    const auto result = r.find(repeated_digest("07"));
    CHECK(result.rc == 0);
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() >= 2);
    const std::string head = "match|" + repeated_digest("07") + "|vol/find/report.pdf|48213|1763251200|vol=";
    CHECK(rows.front().rfind(head, 0) == 0);
    CHECK(rows.front().ends_with("|indexed|more=0"));
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=1|unverified=0|cut=0|unnamed=0|", 0) == 0);
    CHECK(rows.back().ends_with("|rows=" + std::to_string(rows.size() - 1)));
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("find|", 0) == 0; }) == 1);
}

TEST_CASE("imprint plugin: find reports no match for a digest the index does not hold, with its coverage",
          "[imprint][actions][find]") {
    Running r;
    r.start();
    const auto result = r.find(repeated_digest("0a"));
    CHECK(result.rc == 0);
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() >= 2);
    CHECK(std::ranges::none_of(rows, [](const std::string& row) { return row.rfind("match|", 0) == 0; }));
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("coverage|", 0) == 0; }) == 1);
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=0|", 0) == 0);
}

TEST_CASE("imprint plugin: find refuses a request it cannot read with the trailer alone", "[imprint][actions][find]") {
    Running r;
    r.start();
    for (const auto& [digests, token] : std::vector<std::pair<std::string, const char*>>{
             {"", "no_digests"},
             {std::string(63, 'a'), "bad_digests"},
             {std::string(63, 'a') + "g", "bad_digests"},
             {std::string(65 * 64, 'a'), "too_many_digests"}}) {
        INFO(token);
        const auto result = r.find(digests);
        CHECK(result.rc == 1);
        CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(result.result_provenance == std::string{"imprint:"} + token);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == std::string{"find|invalid|"} + token +
                             "|digests=0|matches=0|unverified=0|cut=0|unnamed=0|volumes=0|gaps=0|rows=0");
    }
}

TEST_CASE("imprint plugin: find resumes after a position and refuses one it cannot read", "[imprint][actions][find]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    // after the only name: no further match, and the answer still ends with its trailer
    const auto past = r.find(repeated_digest("07"), "1.1");
    CHECK(past.rc == 0);
    const auto rows = captured_rows(past.captured);
    CHECK(std::ranges::none_of(rows, [](const std::string& row) { return row.rfind("match|", 0) == 0; }));
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=0|", 0) == 0);
    // a malformed position, and a position with two digests
    for (const auto& [digests, after] : std::vector<std::pair<std::string, const char*>>{
             {repeated_digest("07"), "1"}, {repeated_digest("07") + repeated_digest("08"), "1.1"}}) {
        const auto refused = r.find(digests, after);
        CHECK(refused.rc == 1);
        CHECK(refused.result_provenance == "imprint:bad_after");
        const auto refused_rows = captured_rows(refused.captured);
        REQUIRE(refused_rows.size() == 1);
        CHECK(refused_rows[0].rfind("find|invalid|bad_after|digests=0|", 0) == 0);
    }
}

TEST_CASE("imprint plugin: find while the switch is off reports no match and reads partial", "[imprint][actions][find]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    REQUIRE(r.run({{"enabled", "false"}}).rc == 0);
    const auto result = r.find(repeated_digest("07"));
    CHECK(result.rc == 0);
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    const auto rows = captured_rows(result.captured);
    CHECK(std::ranges::none_of(rows, [](const std::string& row) { return row.rfind("match|", 0) == 0; }));
    CHECK(std::ranges::any_of(rows, [](const std::string& row) { return row.rfind("coverage|partial|", 0) == 0 && row.find("off=1") != std::string::npos; }));
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=0|", 0) == 0);
}

TEST_CASE("imprint plugin: find does not report a match under an excluded directory", "[imprint][actions][find]") {
    Running r; // the host's roots are excluded, and the seeded mount is below one
    r.seed_roots = false;
    seed_hashed_file(r.store(), host_roots().front().c_str(), "hidden.bin", "07");
    exclude_host_roots(r.store());
    r.start();
    const auto result = r.find(repeated_digest("07"));
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    CHECK(std::ranges::none_of(rows, [](const std::string& row) { return row.rfind("match|", 0) == 0; }));
    CHECK(std::ranges::any_of(rows, [](const std::string& row) { return row.rfind("coverage|partial|", 0) == 0 && row.find("excluded=1") != std::string::npos; }));
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=0|", 0) == 0);
}

TEST_CASE("imprint plugin: find with no store answers a failed trailer", "[imprint][actions][find]") {
    Running r;
    r.seed_roots = false;
    REQUIRE(fs::create_directory(r.store()));
    r.start();
    const auto result = r.find(repeated_digest("07"));
    CHECK(result.rc == 1);
    CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(result.result_provenance == "imprint:store_unavailable");
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].rfind("find|failed|store_unavailable|", 0) == 0);
}

TEST_CASE("imprint plugin: status answers the state, the store and the volumes with its trailer last",
          "[imprint][actions][status]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/status", "report.pdf", "07");
    r.start();
    const auto result = r.status();
    CHECK(result.rc == 0);
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() >= 6);
    CHECK(rows.front().rfind("indexing|state|", 0) == 0);
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("store|", 0) == 0; }) == 3);
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("baseline|", 0) == 0; }) == 1);
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("tags|key|", 0) == 0; }) == 1);
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("coverage|", 0) == 0; }) == 1);
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("volume|", 0) == 0; }) >= 1);
    CHECK(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("status|", 0) == 0; }) == 1);
    CHECK(rows.back().rfind("status|ok|-|volumes=", 0) == 0);
    CHECK(rows.back().ends_with("|rows=" + std::to_string(rows.size() - 1)));
}

TEST_CASE("imprint plugin: status names each excluded directory no walk has reached", "[imprint][actions][status]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    r.start();
    const auto rows = captured_rows(r.status().captured);
    const auto roots = host_roots();
    const auto named = std::ranges::count_if(rows, [](const std::string& row) {
        return row.rfind("exclusion|", 0) == 0 && row.ends_with("|not_seen");
    });
    CHECK(static_cast<std::size_t>(named) == roots.size());
    CHECK(rows.back().find("|exclusions=" + std::to_string(roots.size()) + "|") != std::string::npos);
}

TEST_CASE("imprint plugin: status while the switch is off reads partial and says why", "[imprint][actions][status]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    r.start();
    REQUIRE(r.run({{"enabled", "false"}}).rc == 0);
    const auto result = r.status();
    CHECK(result.rc == 0);
    CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    const auto rows = captured_rows(result.captured);
    CHECK(rows.front() == "indexing|state|off");
    CHECK(std::ranges::any_of(rows, [](const std::string& row) { return row == "baseline|off"; }));
    CHECK(std::ranges::any_of(rows, [](const std::string& row) { return row.rfind("tags|key|", 0) == 0; }));
    CHECK(std::ranges::any_of(rows, [](const std::string& row) { return row.rfind("coverage|partial|", 0) == 0 && row.find("off=1") != std::string::npos; }));
}

TEST_CASE("imprint plugin: status with no store answers a failed trailer", "[imprint][actions][status]") {
    Running r;
    r.seed_roots = false;
    REQUIRE(fs::create_directory(r.store()));
    r.start();
    const auto result = r.status();
    CHECK(result.rc == 1);
    CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(result.result_provenance == "imprint:store_unavailable");
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].rfind("status|failed|store_unavailable|", 0) == 0);
}

TEST_CASE("imprint plugin: find refuses sizes it cannot read with the trailer alone", "[imprint][actions][find]") {
    Running r;
    r.start();
    std::string many;
    for (int i = 0; i < 65; ++i)
        many += (many.empty() ? "" : ",") + std::to_string(i);
    for (const auto& [sizes, token] : std::vector<std::pair<std::string, const char*>>{
             {"12,,13", "bad_sizes"}, {"-1", "bad_sizes"}, {"abc", "bad_sizes"}, {many, "too_many_sizes"}}) {
        INFO(token);
        const auto result = r.find(repeated_digest("07"), nullptr, sizes.c_str());
        CHECK(result.rc == 1);
        CHECK(result.result_provenance == std::string{"imprint:"} + token);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].rfind(std::string{"find|invalid|"} + token + "|digests=0|", 0) == 0);
    }
}

TEST_CASE("imprint plugin: find reports a stored match whatever size it names", "[imprint][actions][find]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    const auto result = r.find(repeated_digest("07"), nullptr, "1");
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    CHECK(rows.front().rfind("match|" + repeated_digest("07") + "|vol/find/report.pdf|", 0) == 0);
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=1|", 0) == 0);
}

TEST_CASE("imprint plugin: a lookup made while the index is paused is released by the worker's tick, not by its wait",
          "[imprint][actions][find]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    // a floor no disk meets: the switch is on, the index is paused, and the tick ends without going on, which
    // releases the ticket. A lookup that waited its time out would read `budget`, not `not_running`.
    REQUIRE(r.run({{"free_disk_floor_bytes", "4611686018427387904"}}).rc == 0);
    const auto result = r.find(repeated_digest("07"), nullptr, "48213", "true");
    CHECK(result.rc == 0);
    CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    const auto rows = captured_rows(result.captured);
    REQUIRE(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("unverified|", 0) == 0; }) == 1);
    const auto& unverified = *std::ranges::find_if(rows, [](const std::string& row) { return row.rfind("unverified|", 0) == 0; });
    CHECK(unverified.find("|not_running|more=") != std::string::npos);
}

// A lookup waiting on its ticket while the worker is held in its tick is ended by shutdown: the plugin drops its queue
// owner, which closes the queue. The lookup's last store read races the store's own stop request (run_lookup reads
// again after the wait, and the store refuses a call once stop is set), so the answer is one of two, and either names
// the end: the row `interrupted`, or the failed answer. A ticket released by the tick or timed out would read
// `not_running` or `budget` instead. Which end reaches a waiter when the owner is dropped is fixed without a race at
// queue level (test_imprint_find.cpp, "dropping its owner wakes a waiter with closed").
TEST_CASE("imprint plugin: shutdown ends a lookup that is waiting on its ticket", "[imprint][lifecycle][find]") {
    static std::promise<void> inside;
    static std::promise<void> release;
    static std::atomic<int> entered;
    inside = std::promise<void>{};
    release = std::promise<void>{};
    entered = 0;
    static std::shared_future<void> gate;
    gate = release.get_future().share();
    auto inside_read = inside.get_future();

    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    // a floor no disk meets: the index is paused, so a lookup is released by the worker's tick
    REQUIRE(r.run({{"free_disk_floor_bytes", "4611686018427387904"}}).rc == 0);
    const auto first = r.find(repeated_digest("07"), nullptr, "48213", "true");
    CHECK(captured_rows(first.captured).front().find("|not_running|") != std::string::npos); // the worker's tick ended
    const auto first_answered = std::chrono::steady_clock::now();

    bool released = false;
    const auto open_gate = [&] {
        if (!released) {
            released = true;
            release.set_value();
        }
    };
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] {
        if (entered.fetch_add(1) == 0) {
            inside.set_value();
            gate.wait();
        }
    });
    auto second = std::async(std::launch::async, [&] { return r.find(repeated_digest("07"), nullptr, "48213", "true"); });
    // Declared after `second`: a failing REQUIRE ends the held read before the future waits for it.
    const yuzu::test::ScopeExit cleanup{[&] {
        yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
        open_gate();
    }};
    REQUIRE(inside_read.wait_for(std::chrono::seconds{60}) == std::future_status::ready); // the worker is in its tick
    if (std::chrono::steady_clock::now() - first_answered >= kTickInterval)
        SKIP("the timer's tick may have entered the walk read, not the lookup's wake");

    r.stop(); // closes the queue the lookup waits on and sets the flag the held read takes; the gate stays closed
    REQUIRE(second.wait_for(std::chrono::seconds{60}) == std::future_status::ready);
    open_gate();
    const auto rows = captured_rows(second.get().captured);
    const bool interrupted_row = std::ranges::any_of(rows, [](const std::string& row) {
        return row.rfind("unverified|", 0) == 0 && row.find("|interrupted|more=") != std::string::npos;
    });
    const bool failed_answer = rows.size() == 1 && rows[0].rfind("find|failed|store_unavailable|", 0) == 0;
    INFO(rows.front());
    CHECK((interrupted_row || failed_answer));
    CHECK(std::ranges::none_of(rows, [](const std::string& row) {
        return row.rfind("unverified|", 0) == 0 && (row.find("|not_running|") != std::string::npos ||
                                                    row.find("|budget|") != std::string::npos);
    }));
}

TEST_CASE("imprint plugin: a lookup after a second load takes that load's queue and is answered", "[imprint][lifecycle][find]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    r.stop();
    r.start(); // the new load takes a queue of its own: a lookup made to it is not answered store_unavailable
    const auto result = r.find(repeated_digest("07"), nullptr, "1");
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.front().rfind("match|" + repeated_digest("07") + "|vol/find/report.pdf|", 0) == 0);
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=1|", 0) == 0);
}

TEST_CASE("imprint plugin: find refuses a rehash value it cannot read with the trailer alone", "[imprint][actions][find]") {
    Running r;
    r.start();
    const auto result = r.find(repeated_digest("07"), nullptr, nullptr, "yes");
    CHECK(result.rc == 1);
    CHECK(result.result_provenance == "imprint:bad_rehash");
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].rfind("find|invalid|bad_rehash|digests=0|", 0) == 0);
}

TEST_CASE("imprint plugin: a rehash of a file the device cannot read again reports it unverified and reads partial",
          "[imprint][actions][find]") {
    Running r;
    r.seed_roots = false;
    exclude_host_roots(r.store());
    seed_hashed_file(r.store(), "vol/find", "report.pdf", "07");
    r.start();
    // the seeded file is on no volume of this device: the worker cannot read it, and says why
    const auto result = r.find(repeated_digest("07"), nullptr, nullptr, "true");
    CHECK(result.rc == 0);
    CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    const auto rows = captured_rows(result.captured);
    CHECK(std::ranges::none_of(rows, [](const std::string& row) { return row.rfind("match|", 0) == 0; }));
    REQUIRE(std::ranges::count_if(rows, [](const std::string& row) { return row.rfind("unverified|", 0) == 0; }) == 1);
    const auto& unverified = *std::ranges::find_if(rows, [](const std::string& row) { return row.rfind("unverified|", 0) == 0; });
    CHECK(unverified.rfind("unverified|" + repeated_digest("07") + "|vol/find/report.pdf|-|-|vol=", 0) == 0);
    CHECK(rows.back().rfind("find|ok|-|digests=1|matches=0|unverified=1|", 0) == 0);
    CHECK(std::ranges::any_of(rows, [](const std::string& row) { return row.rfind("coverage|partial|", 0) == 0 && row.find("unverified=1") != std::string::npos; }));
}
