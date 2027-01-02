/**
 * test_processes_local_dispatcher.cpp -- loads the ACTUAL built processes plugin via
 * PluginHandle::load and drives its filtered actions through yuzu::agent::LocalDispatcher, so the
 * real per-OS shell runs on the build host. Modelled on
 * test_process_introspect_local_dispatcher.cpp.
 *
 * UNGUARDED TU on all three platforms; only per-OS assertions inside a test body are #if'd. The
 * cases filter to the test's OWN pid, except the one unfiltered `detail` case, which lists the
 * host. Nothing is spawned, and the cases assert shape, never host values.
 *
 * Tagged [processes].
 */
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h> // before windows.h
#include <ws2tcpip.h>

#include "guard_win_handle.hpp" // agents/core/src: the owner of a pipe or device handle
#endif

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/agent/process_detail_read.hpp> // read_process_details: this process's descriptor count
#include "plugin_pin.hpp"
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include <open_descriptors_hash.hpp> // stamp_trusted_windows_volume, posix_fs_trusted
#include <processes_detail_rows.hpp> // kDetailColumns
#include <processes_open_files_rows.hpp> // kOpenFilesColumns

#include "local_dispatcher.hpp"
#include "pkg_inventory_test_support.hpp"
#include "test_getenv.hpp"
#include "test_helpers.hpp"

#include <sha256.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#include <io.h>      // _get_osfhandle
#include <process.h> // _getpid
#include <windows.h>
#else
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <yuzu/agent/scoped_fd.hpp>
#if defined(__APPLE__)
#include <mach-o/dyld.h> // _NSGetExecutablePath
#endif

#include "trusted_scratch_dir.hpp"
#if defined(__linux__)
#include <sys/mman.h> // memfd_create
#include <sys/vfs.h>
#include <sys/prctl.h> // PR_SET_NAME
#endif
#endif

namespace fs = std::filesystem;
using yuzu::test::pkg_inventory_support::captured_rows;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

fs::path find_plugin() {
    const std::string lib_name = std::string{"processes"} + kPluginExt;
    std::vector<fs::path> roots;
    if (const auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        roots.emplace_back(build_root);
    for (const char* root : {"", "..", "build-macos", "build-linux", "build-windows"})
        roots.emplace_back(root);
    for (const auto& root : roots) {
        const auto candidate = root / "agents" / "plugins" / "processes" / lib_name;
        if (std::error_code ec; fs::exists(candidate, ec))
            return candidate;
    }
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
    yuzu::test::pin_loaded_plugin(*loaded); // #7872: bounded helpers can outlive dlclose
    const auto* d = loaded->descriptor();
    if (!d)
        return std::nullopt;
    return LoadedPlugin{std::move(*loaded), d};
}

/// Under `meson test` (MESON_BUILD_ROOT is set) a missing plugin means the build is broken and must
/// not report "All tests passed".
void require_plugin_or_skip() {
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
        FAIL("processes plugin library not found under meson test -- the plugin did not build");
    WARN("processes plugin library not found -- skipping the LocalDispatcher round-trip");
}

using Params = std::map<std::string, std::string>;

yuzu::agent::LocalDispatcher::Result run(const LoadedPlugin& plugin, const std::string& action,
                                         const Params& params) {
    std::vector<YuzuParam> raw;
    for (const auto& [key, value] : params)
        raw.push_back({key.c_str(), value.c_str()});
    yuzu::agent::LocalDispatcher dispatcher;
    return dispatcher.run(plugin.descriptor, action, raw);
}

/// One row's fields, split on every '|' that is not escaped.
std::vector<std::string> fields_of(std::string_view row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|')
            out.back() += row[++i];
        else if (row[i] == '|')
            out.emplace_back();
        else
            out.back() += row[i];
    }
    return out;
}

std::string own_pid() {
#if defined(_WIN32)
    return std::to_string(_getpid());
#else
    return std::to_string(static_cast<long>(::getpid()));
#endif
}

} // namespace

TEST_CASE("processes plugin: list with a pid filter answers that one process", "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "list", {{"pid", own_pid()}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].starts_with("proc|" + own_pid() + "|"));

    const auto none = run(*plugin, "list", {{"pid", own_pid()}, {"name", "|no process has this|"}});
    CHECK(none.rc == 0);
    CHECK(captured_rows(none.captured).empty());
}

TEST_CASE("processes plugin: a name filter reads the whole name of a process whose name is cut",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    // This test program's name has 16 bytes: Linux keeps 15 and macOS may hold 16 of them. The
    // text after the cut is read from the image, so a value that lies there is a match, and one
    // that is not in the name is a definite no, not a process the filter could not be judged on.
    const auto found = run(*plugin, "list", {{"pid", own_pid()}, {"name", "agent_tests"}});
    CHECK(found.rc == 0);
    CHECK(captured_rows(found.captured).size() == 1);
    CHECK(found.result_status != YUZU_RESULT_STATUS_CONSTRAINED);

    const auto none = run(*plugin, "list", {{"pid", own_pid()}, {"name", "no-such-name"}});
    CHECK(none.rc == 0);
    CHECK(captured_rows(none.captured).empty());
    CHECK(none.result_status != YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(none.result_provenance.empty());
}

TEST_CASE("processes plugin: a list that could not judge a process says so in its status",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    // Whether some process on this host cannot be judged against a name is the host's to decide
    // (a cut name whose image the agent may not read), so the case holds the pair together: a list
    // that left one out is constrained and names it, and one that did not is not constrained.
    // `query` answers an unjudged name as its error row and return code: the next case holds it.
    const auto result = run(*plugin, "list", {{"name", "no-process-has-this-long-a-name-at-all"}});
    const bool constrained = result.result_status == YUZU_RESULT_STATUS_CONSTRAINED;
    if (constrained) {
        CHECK(result.result_provenance.find("filter_unevaluated") != std::string::npos);
    } else {
        CHECK(captured_rows(result.captured).empty());
        CHECK(result.result_provenance.empty());
    }
}

#if defined(__linux__)
namespace {

/// Gives the calling thread a name for its lifetime and restores the one it had. The test runs on
/// the main thread, so this is the name /proc/<pid>/status holds for the process.
class ThreadNameGuard {
public:
    explicit ThreadNameGuard(const char* name) {
        ::prctl(PR_GET_NAME, saved_);
        ::prctl(PR_SET_NAME, name);
    }
    ~ThreadNameGuard() { ::prctl(PR_SET_NAME, saved_); }
    ThreadNameGuard(const ThreadNameGuard&) = delete;
    ThreadNameGuard& operator=(const ThreadNameGuard&) = delete;

private:
    char saved_[16]{};
};

} // namespace

TEST_CASE("processes plugin: a process whose cut name the image does not hold is not judged",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    // Fifteen bytes is where the kernel cuts a name, and no test image's file name starts with it,
    // so the whole name cannot be read back from the image: the filter has no definite answer.
    constexpr const char* kKept = "yuzu_cutname_15";
    const ThreadNameGuard named(kKept);
    std::string comm;
    std::ifstream("/proc/self/comm") >> comm;
    REQUIRE(comm == kKept);

    const auto result = run(*plugin, "list", {{"pid", own_pid()}, {"name", "no-such-name"}});
    CHECK(result.rc == 0);
    CHECK(captured_rows(result.captured).empty());
    CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(result.result_provenance.find("filter_unevaluated") != std::string::npos);
}
#endif

TEST_CASE("processes plugin: query over a real listing is never answered as not listed",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "query", {{"name", "|no process has this|"}});
    const auto rows = captured_rows(result.captured);
    REQUIRE_FALSE(rows.empty());
    // A cut 15-byte name on a shared Linux runner can leave the name filter unjudged, so both
    // answers are allowed; neither is a listing the OS did not give.
    const bool judged = result.rc == 0 && rows[0] == "found|false";
    const bool unjudged = result.rc == 1 && rows[0] == "error|filter_unevaluated|name";
    CHECK((judged || unjudged));
    for (const auto& row : rows)
        CHECK_FALSE(row.starts_with("error|not_listed|"));
}

TEST_CASE("processes plugin: a filter an action does not take, or cannot parse, is refused",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    struct Case {
        std::string action;
        Params params;
        std::string row;
    };
    const Case cases[] = {
        {"list", {{"user", "root"}}, "error|filter_not_supported|user"},
        {"list", {{"min_age", "60"}}, "error|filter_not_supported|min_age"},
        {"list", {{"pid", "first"}}, "error|filter_invalid|pid"},
        {"query", {{"name", "x"}, {"pid", own_pid()}}, "error|filter_not_supported|pid"},
        {"query", {{"name", "x"}, {"path", "/"}}, "error|filter_not_supported|path"},
    };
    for (const auto& c : cases) {
        INFO(c.action << " -> " << c.row);
        const auto result = run(*plugin, c.action, c.params);
        CHECK(result.rc == 1);
        CHECK(captured_rows(result.captured) == std::vector<std::string>{c.row});
    }
}

// Shape only: this test binary's own image can be over the hash cap or be replaced by a rebuild.
TEST_CASE("processes plugin: list_hashed and list_tree with a pid filter answer that one process",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto hashed = run(*plugin, "list_hashed", {{"pid", own_pid()}});
    CHECK(hashed.rc == 0);
    const auto hashed_rows = captured_rows(hashed.captured);
    REQUIRE(hashed_rows.size() == 1);
    CHECK(hashed_rows[0].starts_with("proc|" + own_pid() + "|"));

    const auto tree = run(*plugin, "list_tree", {{"pid", own_pid()}});
    CHECK(tree.rc == 0);
    const auto tree_rows = captured_rows(tree.captured);
    REQUIRE(tree_rows.size() == 1);
    CHECK(tree_rows[0].starts_with("proc|" + own_pid() + "|"));

    for (const char* action : {"list_hashed", "list_tree"}) {
        const auto refused = run(*plugin, action, {{"user", "root"}});
        CHECK(refused.rc == 1);
        CHECK(captured_rows(refused.captured) ==
              std::vector<std::string>{"error|filter_not_supported|user"});
    }
}

TEST_CASE("processes plugin: detail with a pid filter answers that process and a summary",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {{"pid", own_pid()}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    INFO(result.captured);
    REQUIRE(rows.size() == 2);
    const auto process = fields_of(rows[0]);
    const auto summary = fields_of(rows[1]);
    REQUIRE(process.size() == yuzu::processes::kDetailColumns.size());
    REQUIRE(summary.size() == yuzu::processes::kDetailColumns.size());
    CHECK(process[0] == "process");
    CHECK(process[1] == own_pid());
    const std::string owner = process[4];
#if defined(_WIN32)
    CHECK(owner.starts_with("S-1-"));
#else
    CHECK(owner == std::to_string(::geteuid()));
#endif
    CHECK(summary[0] == "summary");
    CHECK(summary[24] == "complete"); // only this pid was read, and it was read whole
    CHECK(summary[28] == "1");        // rows_written

    // The id the row carries selects the row again through the user filter.
    const auto owned = run(*plugin, "detail", {{"pid", own_pid()}, {"user", owner}});
    const auto owned_rows = captured_rows(owned.captured);
    REQUIRE(owned_rows.size() == 2);
    CHECK(fields_of(owned_rows[0])[1] == own_pid());
}

TEST_CASE("processes plugin: detail with a user filter given as this account's name matches by id",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto first = run(*plugin, "detail", {{"pid", own_pid()}});
    const auto first_rows = captured_rows(first.captured);
    REQUIRE(first_rows.size() == 2);
    const auto process = fields_of(first_rows[0]);
    const std::string& owner = process[5]; // owner_name, with its status in [6]
    if (process[6] != "ok" || owner.empty())
        SKIP("this host gave no account name for this process, so the name path cannot be shown");
    const auto named = run(*plugin, "detail", {{"pid", own_pid()}, {"user", owner}});
    const auto rows = captured_rows(named.captured);
    REQUIRE(rows.size() == 2);
    CHECK(fields_of(rows[0])[1] == own_pid());
}

TEST_CASE("processes plugin: a user filter over 512 bytes is refused before anything is read",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {{"user", std::string(513, 'u')}});
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "error|filter_invalid|user");
    CHECK(rows[0].find("summary") == std::string::npos);
    CHECK(run(*plugin, "detail", {{"pid", own_pid()}, {"user", std::string(512, 'u')}}).rc == 0);
}

TEST_CASE("processes plugin: detail for a pid no process has writes no process row",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {{"pid", "2147483000"}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    INFO(result.captured);
    REQUIRE_FALSE(rows.empty());
    CHECK(fields_of(rows.back())[0] == "summary");
#if defined(__linux__)
    // /proc may hide other accounts' processes: that is one unreadable row, never an exited one.
    CHECK(rows.size() <= 2);
#else
    CHECK(rows.size() == 1);
#endif
}

TEST_CASE("processes plugin: detail with no filter ends in one summary that agrees with its status",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {});
    CHECK(result.rc == 0);
    REQUIRE_FALSE(result.truncated);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() >= 2);
    for (const auto& row : rows) {
        const auto fields = fields_of(row);
        INFO(row);
        REQUIRE(fields.size() == yuzu::processes::kDetailColumns.size());
        CHECK(fields[0] == (&row == &rows.back() ? "summary" : "process"));
    }
    const auto summary = fields_of(rows.back());
    CHECK(summary[28] == std::to_string(rows.size() - 1));
    if (summary[24] == "complete") {
        CHECK(result.result_provenance.empty());
        CHECK(result.result_status != YUZU_RESULT_STATUS_CONSTRAINED);
    } else {
        CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(result.result_provenance == "processes:detail:" + summary[25]);
    }
}

TEST_CASE("processes plugin: detail refuses a filter it does not take before it reads anything",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    for (const char* key : {"sha256", "path"}) {
        const auto result = run(*plugin, "detail", {{key, "x"}});
        CHECK(result.rc == 1);
        CHECK(captured_rows(result.captured) ==
              std::vector<std::string>{std::string{"error|filter_not_supported|"} + key});
    }
    const auto invalid = run(*plugin, "detail", {{"min_age", "soon"}});
    CHECK(invalid.rc == 1);
    CHECK(captured_rows(invalid.captured) == std::vector<std::string>{"error|filter_invalid|min_age"});
}

TEST_CASE("processes plugin: connections refuses a pid or window out of range before it reads anything",
          "[processes][connections]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const std::pair<Params, std::string> cases[] = {
        {{{"pid", "0"}}, "error|filter_invalid|pid"},
        {{{"pid", "2147483648"}}, "error|filter_invalid|pid"},
        {{{"window_ms", "5001"}}, "error|filter_invalid|window_ms"},
        {{{"window_ms", "-1"}}, "error|filter_invalid|window_ms"},
        {{{"window_ms", "10x"}}, "error|filter_invalid|window_ms"},
    };
    for (const auto& [params, row] : cases) {
        const auto result = run(*plugin, "connections", params);
        INFO(row);
        CHECK(result.rc == 1);
        CHECK(captured_rows(result.captured) == std::vector<std::string>{row});
    }
}

TEST_CASE("processes plugin: connections names a pid that no process has",
          "[processes][connections]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "connections", {{"pid", "2147483647"}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].starts_with("coverage|partial|"));
    CHECK(rows[0].find("+pid_not_found") != std::string::npos);
    CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
}

// A short window runs the event source of this OS: ETW, nstat or netlink and perf.
TEST_CASE("processes plugin: connections on this process reports its rows as partial",
          "[processes][connections]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
#if !defined(_WIN32)
    yuzu::agent::ScopedFd listener{::socket(AF_INET, SOCK_STREAM, 0)};
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    REQUIRE(::bind(listener.get(), reinterpret_cast<sockaddr*>(&address), length) == 0);
    REQUIRE(::listen(listener.get(), 1) == 0);
    REQUIRE(::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address), &length) == 0);
    bool listed = false;
#endif
    const auto result = run(*plugin, "connections", {{"pid", own_pid()}, {"window_ms", "200"}});
    INFO(result.captured);
    CHECK(result.rc == 0);
    CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(result.result_provenance.starts_with("processes:connections:"));
    const auto rows = captured_rows(result.captured);
    REQUIRE_FALSE(rows.empty());
    for (const auto& row : rows) {
        if (row.starts_with("coverage|"))
            continue;
        const auto fields = fields_of(row);
        REQUIRE(fields.size() == 18);
        CHECK(fields[9] == own_pid());
        CHECK(fields[17].find("+partial") != std::string::npos);
#if !defined(_WIN32)
        if (fields[0] != "observed" || fields[5] != std::to_string(ntohs(address.sin_port)))
            continue;
        listed = true;
        CHECK(fields[10] == "stable");
        CHECK_FALSE(fields[11].empty());
        CHECK_FALSE(fields[15].empty());
        if (fields[17].find("+hash_budget") == std::string::npos)
            CHECK(fields[16].size() == 64);
        if (!fields[16].empty()) { // the digest is the file's, computed here on its own
            std::ifstream file(fields[15], std::ios::binary);
            REQUIRE(file);
            yuzu::shared::Sha256 hash;
            std::vector<char> chunk(1 << 20);
            while (file.read(chunk.data(), static_cast<std::streamsize>(chunk.size())) ||
                   file.gcount() > 0)
                hash.update(chunk.data(), static_cast<std::size_t>(file.gcount()));
            CHECK(fields[16] == hash.hex_digest());
        }
#endif
    }
#if !defined(_WIN32)
    CHECK(listed);
#endif
}

TEST_CASE("processes plugin: open_files on this process ends in one summary that agrees with its status",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "open_files", {{"pid", own_pid()}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    INFO(result.captured);
    REQUIRE(rows.size() >= 1);
    std::size_t summaries = 0;
    for (const auto& row : rows) {
        const auto fields = fields_of(row);
        REQUIRE(fields.size() == yuzu::processes::kOpenFilesColumns.size());
        if (fields[0] == "summary")
            ++summaries;
        else
            CHECK(fields[1] == own_pid());
    }
    CHECK(summaries == 1);
    const auto summary = fields_of(rows.back());
    REQUIRE(summary[0] == "summary");
    if (summary[yuzu::processes::kOpenFilesDescriptorColumns] == "complete") {
        CHECK(result.result_provenance.empty());
        CHECK(result.result_status != YUZU_RESULT_STATUS_CONSTRAINED);
    } else {
        CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(result.result_provenance ==
              "processes:open_files:" + summary[yuzu::processes::kOpenFilesDescriptorColumns + 1]);
    }
}

namespace {

// Where a descriptor row keeps what the cases read.
constexpr std::size_t kColDescriptor = 2;
constexpr std::size_t kColKind = 3;
constexpr std::size_t kColPath = 4;
constexpr std::size_t kColSha256 = 6;
constexpr std::size_t kColSummaryHashUnavailable = 20;
constexpr std::size_t kColSummaryFilterUnevaluated = 21;

std::vector<std::vector<std::string>> descriptor_rows(const std::vector<std::string>& rows) {
    std::vector<std::vector<std::string>> out;
    for (const auto& row : rows)
        if (auto fields = fields_of(row); fields[0] == "descriptor")
            out.push_back(std::move(fields));
    return out;
}

const std::vector<std::string>* row_for(const std::vector<std::vector<std::string>>& rows,
                                        const std::string& number) {
    for (const auto& row : rows)
        if (row[kColDescriptor] == number)
            return &row;
    return nullptr;
}

const std::string kRefusedFilesystem = "hash_unavailable:unverifiable_filesystem";

/// Descriptors this process holds for the length of a case: a file of known bytes, a pipe, a
/// loopback listener, the null device and, on Linux, a memfd. Every one is released by its owner,
/// so a throwing case leaves no descriptor and no scratch file.
struct OwnDescriptors {
    std::string bytes = [] {
        std::string out(5000, '\0');
        for (std::size_t i = 0; i < out.size(); ++i)
            out[i] = static_cast<char>(i * 7 + 3);
        return out;
    }();
    std::string digest = [this] {
        yuzu::shared::Sha256 h;
        h.update(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
        return h.hex_digest();
    }();
#if defined(_WIN32)
    using Handle = yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_>;
    /// Winsock for the life of the fixture; declared first, so it ends after the listener.
    struct Winsock {
        WSADATA data{};
        const bool ok{::WSAStartup(MAKEWORD(2, 2), &data) == 0};
        ~Winsock() {
            if (ok)
                ::WSACleanup();
        }
    } winsock;
    struct Listener {
        SOCKET socket{INVALID_SOCKET};
        ~Listener() {
            if (socket != INVALID_SOCKET)
                ::closesocket(socket);
        }
    };
    yuzu::test::TempDbFile file{"yuzu_test_open_files_"};
    struct Closer {
        void operator()(std::FILE* f) const { std::fclose(f); }
    };
    std::unique_ptr<std::FILE, Closer> held;
    Handle pipe_read, pipe_write, null_device;
    Listener listener;
    bool volume_trusted{false};
    OwnDescriptors() {
        {
            std::ofstream out(file.path, std::ios::binary);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        }
        held.reset(std::fopen(file.path.string().c_str(), "rb"));
        REQUIRE(held);
        // The volume's own name, once: the production rule judges it the way the hash does.
        wchar_t volume[MAX_PATH + 1] = {};
        REQUIRE(::GetVolumeInformationByHandleW(
            reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(held.get()))), nullptr, 0, nullptr,
            nullptr, nullptr, volume, static_cast<DWORD>(std::size(volume))));
        std::string name;
        for (const wchar_t* c = volume; *c != L'\0'; ++c)
            name.push_back(*c < 0x80 ? static_cast<char>(*c) : '?');
        volume_trusted = yuzu::shared::stamp_trusted_windows_volume(name);
        HANDLE read_end = nullptr;
        HANDLE write_end = nullptr;
        REQUIRE(::CreatePipe(&read_end, &write_end, nullptr, 0));
        pipe_read.reset(read_end);
        pipe_write.reset(write_end);
        null_device.reset(::CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        nullptr, OPEN_EXISTING, 0, nullptr));
        REQUIRE(null_device);
        REQUIRE(winsock.ok);
        listener.socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        REQUIRE(listener.socket != INVALID_SOCKET);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(listener.socket, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0);
        REQUIRE(::listen(listener.socket, 1) == 0);
    }
    [[nodiscard]] static std::string number_of(std::uintptr_t value) { return std::to_string(value); }
    [[nodiscard]] std::string file_number() const {
        return number_of(static_cast<std::uintptr_t>(_get_osfhandle(_fileno(held.get()))));
    }
    [[nodiscard]] std::string pipe_read_number() const {
        return number_of(reinterpret_cast<std::uintptr_t>(pipe_read.get()));
    }
    [[nodiscard]] std::string pipe_write_number() const {
        return number_of(reinterpret_cast<std::uintptr_t>(pipe_write.get()));
    }
    [[nodiscard]] std::string null_device_number() const {
        return number_of(reinterpret_cast<std::uintptr_t>(null_device.get()));
    }
    [[nodiscard]] std::string listener_number() const {
        return number_of(static_cast<std::uintptr_t>(listener.socket));
    }
    [[nodiscard]] bool digest_taken() const { return volume_trusted; }
    [[nodiscard]] bool digest_expected(const std::string& field) const {
        return field == (digest_taken() ? digest : kRefusedFilesystem);
    }
#else
    yuzu::test::TrustedScratchDir scratch; // declared first: destroyed after the file
    yuzu::test::TempDbFile file{scratch.dir() /
                                yuzu::test::unique_temp_path("yuzu_test_open_files_").filename()};
    yuzu::agent::ScopedFd file_fd, pipe_read, pipe_write, listener, null_device;
#if defined(__linux__)
    yuzu::agent::ScopedFd memory;
#endif
    OwnDescriptors() : scratch(yuzu::test::Volume::trusted_if_possible) {
        {
            std::ofstream out(file.path, std::ios::binary);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        }
        file_fd.reset(::open(file.path.c_str(), O_RDONLY | O_CLOEXEC));
        REQUIRE(file_fd.valid());
        int ends[2];
        REQUIRE(::pipe(ends) == 0);
        pipe_read.reset(ends[0]);
        pipe_write.reset(ends[1]);
        listener.reset(::socket(AF_INET, SOCK_STREAM, 0));
        REQUIRE(listener.valid());
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
        REQUIRE(::listen(listener.get(), 1) == 0);
        null_device.reset(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        REQUIRE(null_device.valid());
#if defined(__linux__)
        memory.reset(::memfd_create("yuzu_test_open_files", MFD_CLOEXEC));
        REQUIRE(memory.valid());
#endif
    }
    [[nodiscard]] std::string file_number() const { return std::to_string(file_fd.get()); }
    [[nodiscard]] std::string pipe_read_number() const { return std::to_string(pipe_read.get()); }
    [[nodiscard]] std::string pipe_write_number() const { return std::to_string(pipe_write.get()); }
    [[nodiscard]] std::string null_device_number() const {
        return std::to_string(null_device.get());
    }
    [[nodiscard]] std::string listener_number() const { return std::to_string(listener.get()); }
    [[nodiscard]] bool digest_taken() const { return yuzu::shared::posix_fs_trusted(file_fd.get()); }
    [[nodiscard]] bool digest_expected(const std::string& field) const {
        return field == (digest_taken() ? digest : kRefusedFilesystem);
    }
#endif
    [[nodiscard]] std::string file_name() const { return file.path.filename().string(); }
};

} // namespace

TEST_CASE("processes plugin: open_files lists this process's own descriptors by number and kind",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const OwnDescriptors held;
    const auto result = run(*plugin, "open_files", {{"pid", own_pid()}});
    CHECK(result.rc == 0);
    INFO(result.captured);
    const auto rows = descriptor_rows(captured_rows(result.captured));
    const auto expect_kind = [&](const std::string& number, const char* kind) {
        const auto* row = row_for(rows, number);
        INFO("descriptor " << number << " should be a " << kind);
        REQUIRE(row != nullptr);
        CHECK((*row)[kColKind] == kind);
    };
    expect_kind(held.file_number(), "file");
    expect_kind(held.pipe_read_number(), "pipe");
    expect_kind(held.pipe_write_number(), "pipe");
    expect_kind(held.listener_number(), "socket");
    expect_kind(held.null_device_number(), "device");
}

TEST_CASE("processes plugin: open_files gives a file's digest on a trusted filesystem and the refusal elsewhere",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const OwnDescriptors held;
    const auto result = run(*plugin, "open_files", {{"pid", own_pid()}});
    INFO(result.captured);
    const auto rows = descriptor_rows(captured_rows(result.captured));
    const auto* file = row_for(rows, held.file_number());
    REQUIRE(file != nullptr);
    CHECK(held.digest_expected((*file)[kColSha256]));
#if defined(__linux__)
    const auto* memory = row_for(rows, std::to_string(held.memory.get()));
    REQUIRE(memory != nullptr);
    CHECK((*memory)[kColSha256] == "hash_unavailable:memfd");
#endif
}

TEST_CASE("processes plugin: open_files path and sha256 filters select the held file",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const OwnDescriptors held;
    const auto by_path = run(*plugin, "open_files", {{"pid", own_pid()}, {"path", held.file_name()}});
    INFO(by_path.captured);
    const auto path_rows = descriptor_rows(captured_rows(by_path.captured));
    REQUIRE(path_rows.size() == 1);
    CHECK(path_rows[0][kColDescriptor] == held.file_number());
    CHECK(path_rows[0][kColPath].ends_with(held.file_name()));

    const auto by_digest = run(*plugin, "open_files", {{"pid", own_pid()}, {"sha256", held.digest}});
    INFO(by_digest.captured);
    const auto digest_rows = descriptor_rows(captured_rows(by_digest.captured));
    if (held.digest_taken()) {
        REQUIRE(digest_rows.size() == 1);
        CHECK(digest_rows[0][kColDescriptor] == held.file_number());
        CHECK(digest_rows[0][kColSha256] == held.digest);
    } else {
        // The digest could not be taken, so the row is neither a match nor a mismatch: it is counted.
        CHECK(digest_rows.empty());
        const auto summary = fields_of(captured_rows(by_digest.captured).back());
        CHECK(std::stoul(summary[kColSummaryFilterUnevaluated]) >= 1);
        CHECK(by_digest.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
    }
}

TEST_CASE("processes plugin: open_files with kind=socket returns only sockets and hashes no file",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const OwnDescriptors held;
    const auto result = run(*plugin, "open_files", {{"pid", own_pid()}, {"kind", "socket"}});
    INFO(result.captured);
    const auto rows = descriptor_rows(captured_rows(result.captured));
    for (const auto& row : rows)
        CHECK(row[kColKind] == "socket");
    const auto summary = fields_of(captured_rows(result.captured).back());
    CHECK(summary[kColSummaryHashUnavailable] == "0");
    CHECK(row_for(rows, held.listener_number()) != nullptr);
}

namespace {

/// The file name of this test binary.
std::string own_executable_name() {
#if defined(_WIN32)
    wchar_t module[MAX_PATH] = {};
    REQUIRE(::GetModuleFileNameW(nullptr, module, MAX_PATH) != 0);
    return std::filesystem::path{module}.filename().string();
#elif defined(__APPLE__)
    char raw[4096] = {};
    std::uint32_t size = sizeof raw;
    REQUIRE(::_NSGetExecutablePath(raw, &size) == 0);
    return std::filesystem::canonical(raw).filename().string();
#else
    return std::filesystem::read_symlink("/proc/self/exe").filename().string();
#endif
}

/// A mapped file as its row should show it: its file name, an independent SHA-256 and whether a
/// digest can be vouched for on the filesystem it is on.
struct MappedSubject {
    std::string name;
    std::string digest;
    bool hashable{false};
};

MappedSubject mapped_subject(const std::filesystem::path& path) {
    MappedSubject out;
#if defined(_WIN32)
    wchar_t volume[MAX_PATH + 1] = {};
    REQUIRE(::GetVolumeInformationW(path.root_path().c_str(), nullptr, 0, nullptr, nullptr, nullptr,
                                    volume, static_cast<DWORD>(std::size(volume))));
    out.hashable = std::wstring_view{volume} == L"NTFS";
#else
    const yuzu::agent::ScopedFd fd{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    REQUIRE(fd.valid());
    out.hashable = yuzu::shared::posix_fs_trusted(fd.get());
#if defined(__linux__)
    // A btrfs maps line carries another device than stat gives: the row then has no digest.
    struct statfs fs{};
    REQUIRE(::fstatfs(fd.get(), &fs) == 0);
    out.hashable =
        out.hashable && (static_cast<std::uint64_t>(fs.f_type) & 0xFFFFFFFFu) != 0x9123683Eu;
#endif
#endif
    out.name = path.filename().string();
    std::ifstream in(path, std::ios::binary);
    out.digest = yuzu::shared::sha256_hex(std::string{std::istreambuf_iterator<char>(in), {}});
    return out;
}

} // namespace

// The digest is asserted on the plugin library: a debug build of this test binary can be over the
// hash byte limit, so its row need only be listed.
TEST_CASE("processes plugin: open_files with kind=mapped names this test binary and digests the "
          "loaded plugin",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const std::string exe_name = own_executable_name();
    const MappedSubject lib = mapped_subject(std::filesystem::canonical(find_plugin()));
    const auto result = run(*plugin, "open_files", {{"pid", own_pid()}, {"kind", "mapped"}});
    CHECK(result.rc == 0);
    INFO(result.captured);
    const auto rows = descriptor_rows(captured_rows(result.captured));
    const std::vector<std::string>* exe = nullptr;
    const std::vector<std::string>* mapped_lib = nullptr;
    for (const auto& row : rows) {
        CHECK(row[kColKind] == "mapped");
        CHECK(row[kColDescriptor].empty());
        if (row[kColPath].ends_with(exe_name))
            exe = &row;
        if (row[kColPath].ends_with(lib.name))
            mapped_lib = &row;
    }
    REQUIRE(exe != nullptr);
    REQUIRE(mapped_lib != nullptr);
    if (lib.hashable)
        CHECK((*mapped_lib)[kColSha256] == lib.digest);
    else
        CHECK((*mapped_lib)[kColSha256].starts_with("hash_unavailable:"));

    // Without the kind, no mapped row appears.
    const auto plain = run(*plugin, "open_files", {{"pid", own_pid()}});
    for (const auto& row : descriptor_rows(captured_rows(plain.captured)))
        CHECK(row[kColKind] != "mapped");

    // The reverse lookup over every process. The path filter runs before any hash, so only files
    // of this name are read.
    if (lib.hashable) {
        const auto found = run(*plugin, "open_files",
                               {{"kind", "mapped"}, {"path", lib.name}, {"sha256", lib.digest}});
        INFO(found.captured);
        const auto matches = descriptor_rows(captured_rows(found.captured));
        CHECK(std::any_of(matches.begin(), matches.end(),
                          [](const auto& row) { return row[1] == own_pid(); }));
    }
}

TEST_CASE("processes plugin: open_files with kind=mapped on a pid that cannot exist is not complete",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "open_files", {{"pid", "4294967295"}, {"kind", "mapped"}});
    CHECK(result.rc == 0);
    INFO(result.captured);
    CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(result.result_provenance.find("process_exited") != std::string::npos);
    CHECK(captured_rows(result.captured).size() == 1); // the summary alone
}

TEST_CASE("processes plugin: open_files refuses a filter it does not take before it reads anything",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    for (const char* key : {"name", "user", "min_age"}) {
        const auto result = run(*plugin, "open_files", {{key, "x"}});
        CHECK(result.rc == 1);
        CHECK(captured_rows(result.captured) ==
              std::vector<std::string>{std::string{"error|filter_not_supported|"} + key});
    }
    const auto invalid = run(*plugin, "open_files", {{"kind", "bogus"}});
    CHECK(invalid.rc == 1);
    CHECK(captured_rows(invalid.captured) == std::vector<std::string>{"error|filter_invalid|kind"});
}

#if !defined(_WIN32)
// Hidden from every shard by its [.] tag and run alone through its own meson entry: no other test
// thread of the process opens or closes a descriptor between the two counts, so they are exact. A
// descriptor opened to hash the file, or a pin the hash left behind, would move the second.
TEST_CASE("processes plugin: open_files leaves this process's descriptor count as it found it",
          "[.][open_files_fd]") {
    auto plugin = load_plugin();
    REQUIRE(plugin);
    const OwnDescriptors held;
    const auto count = [] {
        const auto read = yuzu::agent::read_process_details(
            static_cast<std::uint32_t>(::getpid()), yuzu::agent::kProcessDetailDeadline);
        REQUIRE(read.status == yuzu::agent::BoundedStatus::Completed);
        REQUIRE(read.list.rows.size() == 1);
        REQUIRE(read.list.rows[0].handles.has_value());
        return *read.list.rows[0].handles;
    };
    const auto warm = run(*plugin, "open_files", {{"pid", own_pid()}});
    REQUIRE(warm.rc == 0);
    const std::uint64_t before = count();
    const auto second = run(*plugin, "open_files", {{"pid", own_pid()}});
    REQUIRE(second.rc == 0);
    // The second call hashed the file (or was refused it) and, on Linux, was refused the memfd.
    const auto rows = descriptor_rows(captured_rows(second.captured));
    const auto* file = row_for(rows, held.file_number());
    REQUIRE(file != nullptr);
    CHECK(held.digest_expected((*file)[kColSha256]));
#if defined(__linux__)
    const auto* memory = row_for(rows, std::to_string(held.memory.get()));
    REQUIRE(memory != nullptr);
    CHECK((*memory)[kColSha256] == "hash_unavailable:memfd");
#endif
    CHECK(count() == before);
}
#endif

#ifdef _WIN32
// The Windows twin of the descriptor-count case: hidden by its [.] tag and run alone, since another
// thread of this process opening or closing a handle between the two counts would move them.
TEST_CASE("processes plugin: open_files leaves this process's handle count as it found it",
          "[.][open_files_handles]") {
    auto plugin = load_plugin();
    REQUIRE(plugin);
    const OwnDescriptors held;
    const auto call = [&] {
        const auto result = run(*plugin, "open_files", {{"pid", own_pid()}, {"kind", "file"}});
        REQUIRE(result.rc == 0);
        const auto rows = descriptor_rows(captured_rows(result.captured));
        const auto* file = row_for(rows, held.file_number());
        REQUIRE(file != nullptr);
        CHECK(held.digest_expected((*file)[kColSha256]));
    };
    const auto handles = [] {
        DWORD count = 0;
        REQUIRE(::GetProcessHandleCount(::GetCurrentProcess(), &count));
        return count;
    };
    call(); // warm-up: what a first call opens once and keeps
    const DWORD before = handles();
    call();
    CHECK(handles() == before);
}
#endif
