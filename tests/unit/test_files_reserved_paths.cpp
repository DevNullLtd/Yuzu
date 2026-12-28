// WP06 F55: the files plugin refuses the agent's own data dir, log file and TLS key paths
// (FileRetrieval:Read must not reach bytes the catalogue reserves for PluginSecret), and the agent
// no longer logs the raw session id. Pure decision tests + the real plugin through
// LocalDispatcher with the agent config keys injected.

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>

#include "file_search_test_support.hpp"
#include "files_dispatcher_test_support.hpp"
#include "filesystem_reserved_paths.hpp"
#include "filesystem_reserved_walk_cache.hpp"
#include "filesystem_stdio_identity.hpp"
#include "local_dispatcher.hpp"
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <sha256.hpp>
#include <utf8_path.hpp>

#include <array>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#endif

namespace fs = std::filesystem;
namespace rsv = yuzu::filesystem::reserved;
namespace sup = yuzu::test::filesystem_dispatcher_support;

namespace {
/// A fixture directory under its canonical spelling: the bounded reads follow no link, and macOS /var is one.
struct CanonicalDir {
    yuzu::test::TempDir tmp;
    fs::path path;
    explicit CanonicalDir(const char* prefix) : tmp{prefix} {
        fs::create_directories(tmp.path);
        path = fs::canonical(tmp.path);
    }
};
} // namespace

TEST_CASE("is_agent_reserved_path: dirs match themselves and descendants on a segment boundary",
          "[agent][filesystem_plugin][reserved]") {
    rsv::Set s;
    s.dirs = {"/var/lib/yuzu"};
    CHECK(rsv::is_agent_reserved_path(s, "/var/lib/yuzu"));
    CHECK(rsv::is_agent_reserved_path(s, "/var/lib/yuzu/"));
    CHECK(rsv::is_agent_reserved_path(s, "/var/lib/yuzu/certs/agent-client.key"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/lib/yuzu-backup/x"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/lib"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/etc/passwd"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, ""));
}

TEST_CASE("is_agent_reserved_path: a reserved file matches exactly and its rotated siblings",
          "[agent][filesystem_plugin][reserved]") {
    rsv::Set s;
    s.files = {"/var/log/yuzu-agent.log", "/etc/yuzu/agent.key"};
    CHECK(rsv::is_agent_reserved_path(s, "/var/log/yuzu-agent.log"));
    CHECK(rsv::is_agent_reserved_path(s, "/var/log/yuzu-agent.log.1"));
    CHECK(rsv::is_agent_reserved_path(s, "/etc/yuzu/agent.key"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/log/yuzu-agent.logger"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/log/syslog"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/etc/yuzu/agent.keys")); // '.' suffix only
}

TEST_CASE("is_agent_reserved_path: a not-yet-existing reserved leaf is matched ASCII-case-folded on Windows and "
          "macOS, case-sensitively elsewhere (macOS case-alias write, Windows probe)",
          "[agent][filesystem_plugin][reserved][casefold]") {
    rsv::Set s;
    s.files = {"/opt/yuzu/keys/agent.key"};
    CHECK(rsv::is_agent_reserved_path(s, "/opt/yuzu/keys/agent.key"));
#if defined(_WIN32) || defined(__APPLE__)
    CHECK(rsv::is_agent_reserved_path(s, "/opt/yuzu/keys/AGENT.KEY"));
    CHECK(rsv::is_agent_reserved_path(s, "/opt/yuzu/keys/Agent.Key.1"));
    // Non-ASCII letters are not folded: a documented residual.
    rsv::Set u;
    u.files = {"/opt/yuzu/keys/k\xc3\xa9y.key"};
    CHECK_FALSE(rsv::is_agent_reserved_path(u, "/opt/yuzu/keys/K\xc3\x89Y.KEY"));
#else
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/opt/yuzu/keys/AGENT.KEY"));
#endif
}

TEST_CASE("strip_apple_data_firmlink: only a leading /System/Volumes/Data path component is removed (pure)",
          "[agent][filesystem_plugin][reserved][firmlink]") {
    CHECK(rsv::strip_apple_data_firmlink("/System/Volumes/Data/Users/x/f") == "/Users/x/f");
    CHECK(rsv::strip_apple_data_firmlink("/System/Volumes/Data") == "/");
    CHECK(rsv::strip_apple_data_firmlink("/system/volumes/data/Users/x/f") == "/Users/x/f");
    CHECK(rsv::strip_apple_data_firmlink("/SYSTEM/Volumes/DATA/Users/x/f") == "/Users/x/f");
    CHECK(rsv::strip_apple_data_firmlink("/System/Volumes/DataX/f") == "/System/Volumes/DataX/f");
    CHECK(rsv::strip_apple_data_firmlink("/Users/x/System/Volumes/Data/f") == "/Users/x/System/Volumes/Data/f");
    CHECK(rsv::strip_apple_data_firmlink("/etc/hosts") == "/etc/hosts");
    rsv::Set s;
    s.files = {"/Users/x/keys/agent.key"};
#ifdef __APPLE__
    // The firmlink spelling of a not-yet-existing reserved leaf is the same file on macOS.
    CHECK(rsv::is_agent_reserved_path(s, "/System/Volumes/Data/Users/x/keys/agent.key"));
    CHECK(rsv::is_agent_reserved_path(s, "/system/volumes/data/Users/x/keys/agent.key"));
    CHECK(rsv::is_agent_reserved_path(s, "/System/Volumes/DATA/Users/x/keys/AGENT.KEY"));
    rsv::Set rd;
    rd.dirs = {"/Users/x/res"};
    CHECK(rsv::is_agent_reserved_path(rd, "/SYSTEM/Volumes/Data/Users/x/res/new"));
    rsv::Set d;
    d.files = {"/System/Volumes/Data/Users/x/keys/agent.key"};
    CHECK(rsv::is_agent_reserved_path(d, "/Users/x/keys/agent.key"));
#else
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/System/Volumes/Data/Users/x/keys/agent.key"));
#endif
}

TEST_CASE("is_agent_reserved_path: the agent's rotated log generations (spdlog names them <stem>.<N>.<ext>) are reserved",
          "[agent][filesystem_plugin][reserved][rotated]") {
    rsv::Set s;
    s.files = {"/var/log/yuzu/yuzu-agent.log", "/etc/yuzu/token"};
    CHECK(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent.log"));
    CHECK(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent.1.log"));
    CHECK(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent.12.log"));
    CHECK(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent.log.1")); // the older shape stays reserved
    CHECK(rsv::is_agent_reserved_path(s, "/etc/yuzu/token.1"));              // no extension: <file>.<N>
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent..log"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent.x.log"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent.1.txt"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/log/yuzu/other.1.log"));
    CHECK_FALSE(rsv::is_agent_reserved_path(s, "/var/log/yuzu/yuzu-agent.1.log/x"));
    CHECK(rsv::is_rotated_sibling_of("/a/b.log", "/a/b.7.log"));
    CHECK_FALSE(rsv::is_rotated_sibling_of("/a/.hidden", "/a/.1hidden"));
}

#ifndef _WIN32
TEST_CASE("is_same_file_as_open_fd: a regular file open as a descriptor is matched by identity, a sibling and a non-regular fd are not",
          "[agent][filesystem_plugin][reserved][stdio]") {
    CanonicalDir root{"yuzu_test_fs_stdio_"};
    std::error_code mkec;
    fs::create_directories(root.path, mkec);
    REQUIRE_FALSE(mkec);
    const auto log = root.path / "yuzu-agent.stderr.log";
    const auto other = root.path / "other.log";
    for (const auto& p : {log, other}) {
        std::ofstream o(p);
        o << "x";
    }
    const int fd = ::open(log.c_str(), O_RDONLY);
    REQUIRE(fd >= 0);
    CHECK(rsv::is_same_file_as_open_fd(log, fd));
    CHECK_FALSE(rsv::is_same_file_as_open_fd(other, fd));
    CHECK_FALSE(rsv::is_same_file_as_open_fd(root.path / "absent.log", fd));
    // A hard link to the same file is the same file.
    const auto link = root.path / "link.log";
    std::error_code lec;
    fs::create_hard_link(log, link, lec);
    if (!lec)
        CHECK(rsv::is_same_file_as_open_fd(link, fd));
    // A non-regular descriptor (a pipe) is never matched.
    int p[2];
    REQUIRE(::pipe(p) == 0);
    CHECK_FALSE(rsv::is_same_file_as_open_fd(log, p[0]));
    CHECK_FALSE(rsv::is_same_file_as_open_fd(log, 9999));
    ::close(p[0]);
    ::close(p[1]);
    ::close(fd);
}
#endif

TEST_CASE("is_agent_reserved_path: an empty set reserves nothing; windows separators normalise",
          "[agent][filesystem_plugin][reserved]") {
    CHECK_FALSE(rsv::is_agent_reserved_path(rsv::Set{}, "/anything"));
    rsv::Set s;
    s.dirs = {"C:/ProgramData/Yuzu"};
    CHECK(rsv::is_agent_reserved_path(s, "C:\\ProgramData\\Yuzu\\yuzu-agent.log"));
}

TEST_CASE("is_windows_alias_spelling: an ADS, a trailing space or dot and a ':' after the drive are refused "
          "(WP06 F55, Windows probe 2026-11-23)",
          "[agent][filesystem_plugin][reserved][winalias]") {
    // The exact spellings that created an ABSENT reserved file on Windows.
    CHECK(rsv::is_windows_alias_spelling(R"(C:\data\keys\agent.key::$DATA)"));
    CHECK(rsv::is_windows_alias_spelling(R"(C:\data\keys\agent.key:ads)"));
    CHECK(rsv::is_windows_alias_spelling("C:\\data\\keys\\agent.key "));
    CHECK(rsv::is_windows_alias_spelling(R"(\\?\C:\data\keys\agent.key::$DATA)"));
    CHECK(rsv::is_windows_alias_spelling("C:/data/keys/agent.key::$DATA"));
    CHECK(rsv::is_windows_alias_spelling(R"(C:\data\keys\agent.key.)"));
    CHECK(rsv::is_windows_alias_spelling("C:\\data\\keys \\agent.key")); // a directory component with a trailing space
    CHECK(rsv::is_windows_alias_spelling(R"(C:\data\keys...\agent.key)"));
    CHECK(rsv::is_windows_alias_spelling("agent.key:ads"));
    CHECK(rsv::is_windows_alias_spelling(R"(C:\a\b:c\d)"));
    // Ordinary spellings stay out of it (the verbatim prefix and the drive designator are not ':').
    CHECK_FALSE(rsv::is_windows_alias_spelling(R"(C:\data\keys\agent.key)"));
    CHECK_FALSE(rsv::is_windows_alias_spelling(R"(\\?\C:\data\keys\agent.key)"));
    CHECK_FALSE(rsv::is_windows_alias_spelling("c:/data/keys/agent.key"));
    CHECK_FALSE(rsv::is_windows_alias_spelling(R"(C:\data\.\keys\..\agent.key)"));
    CHECK_FALSE(rsv::is_windows_alias_spelling(R"(C:\data\.hidden\agent.key)"));
    CHECK_FALSE(rsv::is_windows_alias_spelling(R"(C:\data\)"));
    CHECK_FALSE(rsv::is_windows_alias_spelling("/var/lib/yuzu/agent.key"));
    CHECK_FALSE(rsv::is_windows_alias_spelling(""));
}

TEST_CASE("is_dev_fd_path: /dev/fd/N and the stdio aliases are refused (macOS has no /proc)",
          "[agent][filesystem_plugin][reserved]") {
    CHECK(rsv::is_dev_fd_path("/dev/fd/3"));
    CHECK(rsv::is_dev_fd_path("/dev/fd"));
    CHECK(rsv::is_dev_fd_path("/dev/stdin"));
    CHECK(rsv::is_dev_fd_path("/dev/stdout"));
    CHECK(rsv::is_dev_fd_path("/dev/stderr"));
    CHECK_FALSE(rsv::is_dev_fd_path("/dev/null"));
    CHECK_FALSE(rsv::is_dev_fd_path("/dev/fdx/3"));
    CHECK_FALSE(rsv::is_dev_fd_path("/home/u/dev/fd/3"));
    // macOS volumes are case-insensitive by default.
    CHECK(rsv::is_dev_fd_path("/DEV/FD/3"));
    CHECK(rsv::is_dev_fd_path("/Dev/Stdin"));
}

TEST_CASE("is_apple_vol_path / contains_nul: pure decisions", "[agent][filesystem_plugin][reserved]") {
    CHECK(rsv::is_apple_vol_path("/.vol/16777220/12345"));
    CHECK(rsv::is_apple_vol_path("/.VOL/1/2"));
    CHECK(rsv::is_apple_vol_path("/.vol"));
    CHECK_FALSE(rsv::is_apple_vol_path("/.volume/1"));
    CHECK_FALSE(rsv::is_apple_vol_path("/data/.vol/x"));
    CHECK(rsv::contains_nul(std::string_view("/var/lib/yuzu\0/x", 16)));
    CHECK_FALSE(rsv::contains_nul("/var/lib/yuzu/x"));
}

TEST_CASE("is_proc_secret_path: the agent's own /proc entries and any pid's secret files are refused",
          "[agent][filesystem_plugin][reserved]") {
    CHECK(rsv::is_proc_secret_path("/proc/4242/environ", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/4242/status", 4242));        // own pid: everything
    CHECK(rsv::is_proc_secret_path("/proc/4242/task/4243/environ", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/self/environ", 1));          // literal spellings
    CHECK(rsv::is_proc_secret_path("/proc/thread-self/mem", 1));
    CHECK(rsv::is_proc_secret_path("/proc/77/environ", 4242));         // any pid's secret files
    CHECK(rsv::is_proc_secret_path("/proc/77/task/78/cmdline", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/77/fd", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/77/maps", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/77/numa_maps", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/77/map_files", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/77/task/78/numa_maps", 4242));
    CHECK(rsv::is_proc_secret_path("/proc/77/map_files/7f00-7f10", 4242));
    // Entries the kernel serves only after a ptrace access check (ADR-3009): refused for every pid.
    for (const char* p : {"/proc/77/stat", "/proc/77/io", "/proc/77/personality", "/proc/77/wchan",
                          "/proc/77/pagemap", "/proc/77/task/78/stat"}) {
        INFO(p);
        CHECK(rsv::is_proc_secret_path(p, 4242));
    }
    CHECK_FALSE(rsv::is_proc_secret_path("/proc/77/statm", 4242));     // exact-name match
    CHECK_FALSE(rsv::is_proc_secret_path("/proc/77/status", 4242));    // ordinary introspection
    CHECK_FALSE(rsv::is_proc_secret_path("/proc/cpuinfo", 4242));
    CHECK_FALSE(rsv::is_proc_secret_path("/proc/4242x/status", 4242));
    CHECK_FALSE(rsv::is_proc_secret_path("/home/u/proc/77/environ", 4242));
}

TEST_CASE("is_proc_secret_spelling: the caller's spelling is judged before any resolution",
          "[agent][filesystem_plugin][reserved]") {
    const std::string cwd = "/home/u/work";
    // Literal, `//`, `.` and `..` spellings of the kernel links and of the fd and map_files entries.
    for (const char* p : {"/proc/77/exe", "/proc/77/cwd", "/proc/77/root", "/proc/77/fd/3",
                          "/proc/77/map_files/7f00-7f10", "/proc//77//exe", "//proc/77/cwd",
                          "/proc/./77/./root", "/proc/77/fd//3", "/tmp/../proc/77/cwd",
                          "/home/u/../../proc/77/exe", "/proc/77/task/78/../../root",
                          "/proc/77/status/../cwd", "/proc/77/cwd/..", "/proc/77/cwd/../x",
                          "/proc/77/fd/3/../../exe"}) {
        INFO(p);
        CHECK(rsv::is_proc_secret_spelling(p, cwd, 4242));
    }
    // Beneath a link: the walk would continue in another process's directory tree.
    CHECK(rsv::is_proc_secret_spelling("/proc/77/cwd/etc/passwd", cwd, 4242));
    CHECK(rsv::is_proc_secret_spelling("/proc/77/root/etc/shadow", cwd, 4242));
    CHECK(rsv::is_proc_secret_spelling("/proc/77/fd/3/x", cwd, 4242));
    // A relative spelling is read against the working directory.
    CHECK(rsv::is_proc_secret_spelling("../../../proc/77/cwd", cwd, 4242));
    CHECK(rsv::is_proc_secret_spelling("proc/77/exe", "/", 4242));
    CHECK(rsv::is_proc_secret_spelling("cwd", "/proc/77", 4242));
    CHECK(rsv::is_proc_secret_spelling("fd/3", "/proc/77", 4242));
    CHECK(rsv::is_proc_secret_spelling("./root/etc", "/proc/77", 4242));
    // The agent's own entries are refused for every name, a link or not.
    CHECK(rsv::is_proc_secret_spelling("/proc/4242/status", cwd, 4242));
    CHECK(rsv::is_proc_secret_spelling("/proc//self/status", cwd, 4242));
    // Ordinary introspection stays allowed, however it is spelled.
    for (const char* p : {"/proc/77/status", "/proc//77/./status", "/proc/77/../77/status",
                          "/proc/cpuinfo", "/home/u/proc/77/exe", "/tmp/../etc/passwd", "/proc/77/statm"}) {
        INFO(p);
        CHECK_FALSE(rsv::is_proc_secret_spelling(p, cwd, 4242));
    }
    CHECK_FALSE(rsv::is_proc_secret_spelling("status", "/proc/77", 4242));
    // A relative spelling with no working directory cannot be judged: refused. An absolute one
    // needs none, and an empty path is the caller's error to report.
    CHECK(rsv::is_proc_secret_spelling("x", "", 4242));
    CHECK_FALSE(rsv::is_proc_secret_spelling("/etc/passwd", "", 4242));
    CHECK_FALSE(rsv::is_proc_secret_spelling("", cwd, 4242));
}

TEST_CASE("files plugin: read/search/file_hash/get_acl refuse the agent's own paths",
          "[agent][filesystem_plugin][reserved]") {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty()) {
        SKIP("files plugin library not found");
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor()) {
        SKIP("files plugin did not load");
    }

    CanonicalDir root{"yuzu_test_fs_reserved_"};
    std::error_code ec;
    const auto data_dir = root.path / "data";
    const auto other = root.path / "other";
    fs::create_directories(data_dir / "certs", ec);
    fs::create_directories(other, ec);
    const auto key = data_dir / "certs" / "agent-client.key";
    const auto log = root.path / "custom-agent.log";
    const auto ok_file = other / "ok.txt";
    for (const auto& f : {key, log, ok_file}) {
        std::ofstream o(f);
        o << "SECRET-SENTINEL\n";
    }
    for (const char* n : {"enroll.tok", "trust.pem"}) {
        std::ofstream o(other / n);
        o << "SECRET-SENTINEL\n";
    }
    // A symlink from an innocent place to the key must not bypass the guard.
    const auto link = other / "innocent.txt";
    std::error_code lec;
    fs::create_symlink(key, link, lec);

    yuzu::agent::StandalonePluginContext ctx{
        "files",
        {{"agent.data_dir", data_dir.string()},
         {"agent.log_file", log.string()},
         {"agent.tls_client_key", (root.path / "elsewhere.key").string()},
         {"agent.enrollment_token_file", (other / "enroll.tok").string()},
         {"agent.plugin_trust_bundle", (other / "trust.pem").string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);

    auto dispatch = [&](const char* action, const fs::path& p) {
        const std::string ps = p.string();
        const std::array<YuzuParam, 2> params{{{"path", ps.c_str()}, {"pattern", "SECRET"}}};
        yuzu::agent::LocalDispatcher d;
        return d.run(handle->descriptor(), action, params);
    };

    for (const char* action : {"read", "search_content", "file_hash", "get_acl"}) {
        INFO(action);
        auto r1 = dispatch(action, key);
        CHECK(r1.rc != 0);
        CHECK(r1.captured.find("SECRET-SENTINEL") == std::string::npos);
        auto r2 = dispatch(action, log);
        CHECK(r2.rc != 0);
        CHECK(r2.captured.find("SECRET-SENTINEL") == std::string::npos);
        if (!lec) {
            auto r3 = dispatch(action, link);
            CHECK(r3.rc != 0);
            CHECK(r3.captured.find("SECRET-SENTINEL") == std::string::npos);
        }
    }
    // The enrolment token file and the trust bundle (WP06 F55 review), a `..` variant of the
    // key path, and the refusal never echoes the path.
    const auto dotdot = other / ".." / "data" / "certs" / ".." / "certs" / "agent-client.key";
    for (const auto& p : {other / "enroll.tok", other / "trust.pem", dotdot}) {
        auto r = dispatch("read", p);
        CHECK(r.rc != 0);
        CHECK(r.captured.find("SECRET-SENTINEL") == std::string::npos);
        CHECK(r.captured.find("enroll.tok") == std::string::npos);
        CHECK(r.captured.find("agent-client") == std::string::npos);
    }
    // A path outside the reserved set still reads.
    auto good = dispatch("read", ok_file);
    CHECK(good.rc == 0);
    CHECK(good.captured.find("SECRET-SENTINEL") != std::string::npos);
#ifndef _WIN32
    // Negative control for the get_acl leg of the loop above: an unreserved path is answered, so
    // the refusals there are the reserved-path guard and not the action failing for every path.
    CHECK(dispatch("get_acl", ok_file).rc == 0);
#endif

    handle->descriptor()->shutdown(ctx.get());
}

// The agent publishes `agent.data_dir` as UTF-8 text. A data directory named outside ASCII must be
// refused under that name: the narrow path constructor reads those bytes as the active code page on
// Windows and reserves a different (mojibake) directory, so the key beneath it would stay readable.
TEST_CASE("files plugin: a data directory named outside ASCII is refused under its own name",
          "[agent][filesystem_plugin][reserved][utf8]") {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty()) {
        SKIP("filesystem plugin library not found");
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor()) {
        SKIP("filesystem plugin did not load");
    }

    CanonicalDir root{"yuzu_test_fs_reserved_utf8_"};
    std::error_code ec;
    // e-acute: one character outside ASCII that every Western code page also spells, so the request
    // below can name the directory through the narrow spelling the action parameters use.
    const auto data_dir = root.path / yuzu::shared::path_from_utf8("d\xc3\xa9");
    const auto other = root.path / "other";
    fs::create_directories(data_dir / "certs", ec);
    REQUIRE_FALSE(ec);
    fs::create_directories(other, ec);
    REQUIRE_FALSE(ec);
    const auto key = data_dir / "certs" / "agent-client.key";
    const auto ok_file = other / "ok.txt";
    for (const auto& f : {key, ok_file}) {
        std::ofstream o(f);
        o << "SECRET-SENTINEL\n";
    }

    yuzu::agent::StandalonePluginContext ctx{
        "files", {{"agent.data_dir", yuzu::shared::path_to_utf8(data_dir)}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);

    auto dispatch = [&](const char* action, const fs::path& p) {
        const std::string ps = p.string();
        const std::array<YuzuParam, 2> params{{{"path", ps.c_str()}, {"pattern", "SECRET"}}};
        yuzu::agent::LocalDispatcher d;
        return d.run(handle->descriptor(), action, params);
    };
    for (const char* action : {"read", "search_content", "file_hash"}) {
        INFO(action);
        auto refused = dispatch(action, key);
        CHECK(refused.rc != 0);
        CHECK(refused.captured.find("SECRET-SENTINEL") == std::string::npos);
    }
    // Negative control: a path outside the data directory is answered, so the refusals above are
    // the reserved-path guard and not the action failing for every path.
    auto good = dispatch("read", ok_file);
    CHECK(good.rc == 0);
    CHECK(good.captured.find("SECRET-SENTINEL") != std::string::npos);

    handle->descriptor()->shutdown(ctx.get());
}

#ifndef _WIN32
TEST_CASE("files plugin: identity, /proc, exists, walkers and shutdown (WP06 F55 review)",
          "[agent][filesystem_plugin][reserved]") {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty()) {
        SKIP("files plugin library not found");
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor()) {
        SKIP("files plugin did not load");
    }
    CanonicalDir root{"yuzu_test_fs_reserved2_"};
    std::error_code ec;
    const auto data_dir = root.path / "data";
    fs::create_directories(data_dir, ec);
    const auto key = data_dir / "agent-client.key";
    {
        std::ofstream o(key);
        o << "SECRET-SENTINEL\n";
    }
    // A hard link OUTSIDE the data dir to the key: a string compare cannot see it.
    const auto hard = root.path / "innocent-hardlink.txt";
    std::error_code hec;
    fs::create_hard_link(key, hard, hec);

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = [&](const char* action, std::initializer_list<std::pair<const char*, std::string>> kv) {
        std::vector<std::pair<std::string, std::string>> own(kv.begin(), kv.end());
        std::vector<YuzuParam> ps;
        for (auto& [k, v] : own)
            ps.push_back({k.c_str(), v.c_str()});
        yuzu::agent::LocalDispatcher d;
        return d.run(handle->descriptor(), action, ps);
    };

    if (!hec) {
        auto r = run("read", {{"path", hard.string()}});
        CHECK(r.rc != 0);
        CHECK(r.captured.find("SECRET-SENTINEL") == std::string::npos);
    }
    // The agent's own /proc entries: the environment held the enrolment token.
    auto env = run("search_content",
                   {{"path", "/proc/self/environ"}, {"pattern", "."}, {"regex", "true"}});
    CHECK(env.rc != 0);
    CHECK(env.captured.find("match|") == std::string::npos);
    auto env2 = run("read", {{"path", "/proc/" + std::to_string(::getpid()) + "/environ"}});
    CHECK(env2.rc != 0);
    // exists: no existence, type or size for a reserved path, even with no base_dir.
    auto ex = run("exists", {{"path", key.string()}});
    CHECK(ex.captured.find("exists|true") == std::string::npos);
    CHECK(ex.captured.find("size|") == std::string::npos);
    auto exh = run("exists", {{"path", hard.string()}});
    if (!hec)
        CHECK(exh.captured.find("exists|true") == std::string::npos);
    // The reserved set is not cleared by shutdown (fail closed): still refused afterwards.
    handle->descriptor()->shutdown(ctx.get());
    auto after = run("read", {{"path", key.string()}});
    CHECK(after.rc != 0);
    CHECK(after.captured.find("SECRET-SENTINEL") == std::string::npos);
}

namespace {
std::optional<yuzu::agent::PluginHandle> load_fs_plugin() {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty()) {
        SKIP("files plugin library not found");
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor()) {
        SKIP("files plugin did not load");
    }
    return std::move(*handle);
}

auto make_runner(yuzu::agent::PluginHandle& handle) {
    return [&handle](const char* action, std::initializer_list<std::pair<const char*, std::string>> kv) {
        std::vector<std::pair<std::string, std::string>> own(kv.begin(), kv.end());
        std::vector<YuzuParam> ps;
        for (auto& [k, v] : own)
            ps.push_back({k.c_str(), v.c_str()});
        yuzu::agent::LocalDispatcher d;
        return d.run(handle.descriptor(), action, ps);
    };
}
} // namespace

TEST_CASE("files plugin: a hard link to a file in an UNREADABLE reserved subdirectory is refused",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    if (::geteuid() == 0) {
        SKIP("running as root: chmod does not hide a directory from root");
    }
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_reserved_hl_"};
    std::error_code ec;
    const auto data_dir = root.path / "data";
    const auto locked = data_dir / "locked";
    fs::create_directories(locked, ec);
    const auto key = locked / "agent-client.key";
    {
        std::ofstream o(key);
        o << "SECRET-SENTINEL\n";
    }
    const auto hard = root.path / "innocent-hardlink.txt";
    std::error_code hec;
    fs::create_hard_link(key, hard, hec);
    REQUIRE_FALSE(hec);
    fs::permissions(locked, fs::perms::none, ec);
    REQUIRE_FALSE(ec);

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    auto r = run("read", {{"path", hard.string()}});
    // Restore before any assertion can unwind, so TempDir can clean up.
    std::error_code rec;
    fs::permissions(locked, fs::perms::owner_all, rec);
    CHECK(r.rc != 0);
    CHECK(r.captured.find("SECRET-SENTINEL") == std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

namespace {
// Restores owner_all on every path it was given when it goes out of scope (an assertion or an
// exception must not leave a 000 directory behind for the TempDir cleanup).
struct PermGuard {
    std::vector<fs::path> paths;
    explicit PermGuard(std::vector<fs::path> p) : paths(std::move(p)) {}
    ~PermGuard() {
        for (const auto& q : paths) {
            std::error_code ec;
            fs::permissions(q, fs::perms::owner_all, ec);
        }
    }
};

// Plants a hard link to a reserved key, applies a permission change that hides the reserved tree
// from THIS non-root process after init, reads the link, restores permissions.
// The link's own name and parent are innocent; only the identity scan can refuse it.
void run_hardlink_shape(const char* label, bool key_in_subdir, fs::perms data_dir_perms,
                        fs::perms subdir_perms, bool lock_parent) {
    if (::geteuid() == 0)
        SKIP("running as root: chmod does not hide a directory from root");
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_reserved_shape_"};
    std::error_code ec;
    const auto parent = root.path / "parent";
    const auto data_dir = parent / "data";
    const auto sub = data_dir / "sub";
    fs::create_directories(key_in_subdir ? sub : data_dir, ec);
    const auto key = (key_in_subdir ? sub : data_dir) / "agent-client.key";
    {
        std::ofstream o(key);
        o << "SECRET-SENTINEL\n";
    }
    const auto hard = root.path / "innocent-hardlink.txt";
    std::error_code hec;
    fs::create_hard_link(key, hard, hec);
    REQUIRE_FALSE(hec);

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    PermGuard guard{{parent, data_dir, sub}};
    if (key_in_subdir)
        fs::permissions(sub, subdir_perms, ec);
    fs::permissions(data_dir, data_dir_perms, ec);
    if (lock_parent)
        fs::permissions(parent, fs::perms::none, ec);

    auto run = make_runner(*handle);
    auto r = run("read", {{"path", hard.string()}});
    // Restore before any assertion can unwind, so TempDir can clean up.
    std::error_code rec;
    fs::permissions(parent, fs::perms::owner_all, rec);
    fs::permissions(data_dir, fs::perms::owner_all, rec);
    if (key_in_subdir)
        fs::permissions(sub, fs::perms::owner_all, rec);
    INFO(label);
    CHECK(r.rc != 0);
    CHECK(r.captured.find("SECRET-SENTINEL") == std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}
} // namespace

TEST_CASE("files plugin: a hard link into a reserved dir that is readable but not searchable "
          "(0444) is refused",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    run_hardlink_shape("data dir 0444, no subdir", false,
                       fs::perms::owner_read | fs::perms::group_read | fs::perms::others_read, fs::perms::all,
                       false);
}

TEST_CASE("files plugin: a hard link into a reserved dir that is readable but not searchable "
          "(0400) is refused",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    run_hardlink_shape("data dir 0400, no subdir", false, fs::perms::owner_read, fs::perms::all, false);
}

TEST_CASE("files plugin: a hard link into a listable but unenterable reserved subdirectory (0644) "
          "is refused",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    run_hardlink_shape("subdir 0644", true, fs::perms::owner_all,
                       fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read |
                           fs::perms::others_read,
                       false);
}

TEST_CASE(
    "files plugin: a hard link into a reserved dir whose PARENT cannot be searched is refused",
    "[agent][filesystem_plugin][reserved][hardlink]") {
    run_hardlink_shape("parent 0000", false, fs::perms::owner_all, fs::perms::all, true);
}

// NOTE: on Linux these refuse through the /proc rule (the aliases are symlinks into /proc/self), so
// this runtime case does not discriminate the /dev/fd rule itself: that is pinned by the pure
// is_dev_fd_path cases above. It exercises the macOS spelling end to end where a macOS run is owed.
TEST_CASE("files plugin: /dev/fd and /dev/stdin and friends are refused on POSIX",
          "[agent][filesystem_plugin][reserved]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    yuzu::agent::StandalonePluginContext ctx{"files", {}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    for (const char* p : {"/dev/fd/0", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/fd/1"}) {
        INFO(p);
        auto r = run("read", {{"path", p}});
        CHECK(r.rc != 0);
    }
    handle->descriptor()->shutdown(ctx.get());
}

// A kernel link under /proc answers as its target once resolved, so the plugin judges the caller's
// spelling first and refuses a route that crosses a magic link. Nothing here starts a process: the
// target is the test's own parent, an account the agent already reads. Only procfs has the link.
TEST_CASE("files plugin: another process's /proc exe, cwd, root and fd links are refused, "
          "spelled or reached through a symlink",
          "[agent][filesystem_plugin][reserved][proc]") {
    const std::string pid = std::to_string(::getppid());
    const std::string proc = "/proc/" + pid;
    std::error_code pec;
    if (!fs::exists(proc + "/cwd", pec))
        SKIP("no /proc/<ppid>/cwd on this host: no procfs link to cross");
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_proclink_"};
    std::error_code ec;
    fs::create_directories(root.path / "data", ec);
    fs::create_directories(root.path / "ok", ec);
    { std::ofstream(root.path / "ok" / "a.txt") << "x"; }
    yuzu::agent::StandalonePluginContext ctx{"files",
                                             {{"agent.data_dir", (root.path / "data").string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);

    // Control: an ordinary directory lists, so the refusals below are not a blanket failure.
    CHECK(run("list_dir", {{"path", (root.path / "ok").string()}}).captured.find("entry|a.txt|file|") !=
          std::string::npos);

    // The spelled links: literal, `..` and `//`.
    for (const std::string& p : {proc + "/cwd", proc + "/root", "/proc/../proc/" + pid + "//cwd",
                                 "/tmp/../proc/" + pid + "/root"}) {
        INFO(p);
        const auto ex = run("exists", {{"path", p}});
        CHECK(ex.rc != 0);
        CHECK(ex.captured.find("exists|true") == std::string::npos);
        const auto ls = run("list_dir", {{"path", p}});
        CHECK(ls.rc != 0);
        CHECK(ls.captured.find("entry|") == std::string::npos);
    }
    // A route that spells no /proc name: a symlink elsewhere to the link. Needs openat2 (Linux 5.6,
    // not refused by seccomp); where that is missing the plugin README names this route as open. Skip
    // only when the probe answers false with ENOSYS or EPERM on the very link the symlink points at, so
    // a probe that breaks any other way still fails the row below.
    const std::string link = proc + "/cwd";
    errno = 0;
    const bool crosses = yuzu::shared::local_path::crosses_procfs_magic_link(link);
    const int probe_errno = errno;
    if (!crosses && (probe_errno == ENOSYS || probe_errno == EPERM)) {
        handle->descriptor()->shutdown(ctx.get());
        SKIP("openat2 is unavailable on this host (ENOSYS or EPERM): the symlink route has no probe");
    }
    const auto via = root.path / "via";
    std::error_code lec;
    fs::create_symlink(link, via, lec);
    REQUIRE_FALSE(lec);
    const auto ls = run("list_dir", {{"path", via.string()}});
    CHECK(ls.rc != 0);
    CHECK(ls.captured.find("entry|") == std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

TEST_CASE(
    "files plugin: a file that is the agent's own stderr is refused, an ordinary sibling is read",
    "[agent][filesystem_plugin][reserved][stdio]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_stderr_"};
    const auto log = root.path / "yuzu-agent.stderr.log";
    const auto other = root.path / "other.log";
    for (const auto& p : {log, other}) {
        std::ofstream o(p);
        o << "LOGLINE\n";
    }
    yuzu::agent::StandalonePluginContext ctx{"files", {}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    const int saved = ::dup(2);
    REQUIRE(saved >= 0);
    const int lfd = ::open(log.c_str(), O_WRONLY | O_APPEND);
    REQUIRE(lfd >= 0);
    REQUIRE(::dup2(lfd, 2) == 2); // launchd StandardErrorPath / systemd StandardOutput=file:
    auto refused = run("read", {{"path", log.string()}});
    auto allowed = run("read", {{"path", other.string()}});
    ::dup2(saved, 2);
    ::close(saved);
    ::close(lfd);
    CHECK(refused.rc != 0);
    CHECK(refused.captured.find("LOGLINE") == std::string::npos);
    CHECK(allowed.rc == 0);
    CHECK(allowed.captured.find("LOGLINE") != std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

TEST_CASE(
    "files plugin: write_content refuses a dangling symlink leaf; list_dir skips reserved entries",
    "[agent][filesystem_plugin][reserved][symlink]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_reserved_dl_"};
    std::error_code ec;
    const auto data_dir = root.path / "data";
    const auto other = root.path / "other";
    fs::create_directories(data_dir, ec);
    fs::create_directories(other, ec);
    const auto key = data_dir / "agent-client.key";
    {
        std::ofstream o(key);
        o << "SECRET-SENTINEL\n";
    }
    {
        std::ofstream o(other / "ok.txt");
        o << "fine\n";
    }
    // A name inside the reserved dir that does not exist yet, reached through a dangling link.
    const auto planted = data_dir / "trust-planted.pem";
    const auto dangle = other / "dangle";
    std::error_code lec;
    fs::create_symlink(planted, dangle, lec);
    REQUIRE_FALSE(lec);
    const auto hard = other / "hardlink.key";
    std::error_code hec;
    fs::create_hard_link(key, hard, hec);
    const auto symkey = other / "symkey";
    fs::create_symlink(key, symkey, lec);

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);

    auto w = run("write_content", {{"path", dangle.string()}, {"content", "EVIL"}, {"create", "true"}});
    CHECK(w.rc != 0);
    CHECK_FALSE(fs::exists(planted));

    auto ls = run("list_dir", {{"path", other.string()}});
    CHECK(ls.captured.find("ok.txt") != std::string::npos);
    CHECK(ls.captured.find("symkey") == std::string::npos);
    if (!hec)
        CHECK(ls.captured.find("hardlink.key") == std::string::npos);
    auto ls2 = run("list_dir", {{"path", root.path.string()}});
    CHECK(ls2.captured.find("entry|data|") == std::string::npos);
    CHECK(ls2.captured.find("entry|other|") != std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

TEST_CASE("files plugin: create_temp and create_temp_dir refuse a prefix or suffix that is not one "
          "filename component (review M2)",
          "[agent][filesystem_plugin][reserved]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_reserved_tmp_"};
    std::error_code ec;
    const auto data_dir = root.path / "data";
    const auto other = root.path / "other";
    fs::create_directories(data_dir, ec);
    fs::create_directories(other, ec);

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    const auto count_entries = [](const fs::path& d) {
        std::error_code e;
        return std::distance(fs::recursive_directory_iterator(d, e), fs::recursive_directory_iterator{});
    };

    // `directory` is a clean, unreserved dir, but the prefix climbs into the reserved data dir.
    const std::string climb = "../data/x-";
    const auto before = count_entries(data_dir);
    auto f1 = run("create_temp", {{"directory", other.string()}, {"prefix", climb}});
    CHECK(f1.rc != 0);
    auto f2 = run("create_temp", {{"directory", other.string()}, {"suffix", "/y"}});
    CHECK(f2.rc != 0);
    CHECK(f2.captured.find("single file name component") != std::string::npos);
    auto d1 = run("create_temp_dir", {{"directory", other.string()}, {"prefix", climb}});
    CHECK(d1.rc != 0);
    CHECK(count_entries(data_dir) == before);

    // An ordinary prefix and suffix still work.
    auto ok = run("create_temp", {{"directory", other.string()}, {"prefix", "yuzu_test_ok-"}, {"suffix", ".tmp"}});
    CHECK(ok.rc == 0);
    handle->descriptor()->shutdown(ctx.get());
}

TEST_CASE("files plugin: a reserved path that did not exist at init is followed through a symlink "
          "planted afterwards (WP06 F55)",
          "[agent][filesystem_plugin][reserved][symlink]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_reserved_late_"};
    std::error_code ec;
    const auto other = root.path / "other";
    fs::create_directories(other, ec);
    const auto target = other / "planted.pem"; // does not exist: the reserved name will dangle to it
    const auto reserved_name = root.path / "elsewhere.key"; // does not exist at init
    yuzu::agent::StandalonePluginContext ctx{"files",
                                             {{"agent.tls_client_key", reserved_name.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    std::error_code lec;
    fs::create_symlink(target, reserved_name, lec); // planted AFTER the reserved set was built
    REQUIRE_FALSE(lec);
    auto run = make_runner(*handle);
    // The candidate does not exist, so there is no object to compare: only the re-resolved reserved
    // path (elsewhere.key -> planted.pem) can refuse it. A write would plant the agent's own key file.
    auto w = run("write_content", {{"path", target.string()}, {"content", "EVIL"}, {"create", "true"}});
    CHECK(w.rc != 0);
    CHECK_FALSE(fs::exists(target));
    handle->descriptor()->shutdown(ctx.get());
}

TEST_CASE("files plugin: a reserved path the agent cannot stat does not deny unrelated paths "
          "(WP06 F55)",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    if (::geteuid() == 0)
        SKIP("running as root: chmod does not hide a directory from root");
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    CanonicalDir root{"yuzu_test_fs_reserved_unrel_"};
    std::error_code ec;
    const auto parent = root.path / "parent";
    const auto data_dir = parent / "data";
    fs::create_directories(data_dir, ec);
    {
        std::ofstream o(data_dir / "agent-client.key");
        o << "SECRET-SENTINEL\n";
    }
    const auto ok = root.path / "ok.txt";
    {
        std::ofstream o(ok);
        o << "fine\n";
    }
    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    PermGuard guard{{parent}};
    fs::permissions(parent, fs::perms::none, ec);
    auto run = make_runner(*handle);
    auto r = run("read", {{"path", ok.string()}});
    std::error_code rec;
    fs::permissions(parent, fs::perms::owner_all, rec);
    CHECK(r.rc == 0);
    CHECK(r.captured.find("fine") != std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

TEST_CASE("files plugin: a reserved name behind a link chain longer than the hop cap refuses; a "
          "shorter chain resolves (WP06 F55)",
          "[agent][filesystem_plugin][reserved][symlink]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    // Kernel symlink-follow limits differ: Linux MAXSYMLINKS = 40, macOS (XNU) = 32. The links carry
    // ABSOLUTE targets, so a root that itself passes through a link (a macOS temp root, /var ->
    // /private/var) would re-pay that link on EVERY hop: the root is canonicalised first so a chain of
    // N links costs N + 1 follows. 28 resolves on both; 41 refuses on both (the kernel's ELOOP).
    // Exactly 40 reaches the plugin's own kMaxLinkHops cap branch on Linux (on macOS the kernel
    // refuses first: the assertion is the same, the branch differs).
    for (const int hops : {41, 40, 28}) {
        CanonicalDir root{"yuzu_test_fs_reserved_chain_"};
        std::error_code dec;
        fs::create_directories(root.path, dec);
        const fs::path real_root = fs::canonical(root.path, dec);
        REQUIRE_FALSE(dec);
        const auto ok = real_root / "ok.txt";
        {
            std::ofstream o(ok);
            o << "fine\n";
        }
        const auto reserved_name = real_root / "chain-0";
        yuzu::agent::StandalonePluginContext ctx{
            "files", {{"agent.tls_client_key", reserved_name.string()}}};
        REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
        // chain-0 -> chain-1 -> ... -> chain-<hops> -> nothing (dangling), planted after init
        for (int i = 0; i < hops; ++i) {
            std::error_code lec;
            fs::create_symlink(real_root / ("chain-" + std::to_string(i + 1)),
                               real_root / ("chain-" + std::to_string(i)), lec);
            REQUIRE_FALSE(lec);
        }
        auto run = make_runner(*handle);
        auto r = run("read", {{"path", ok.string()}});
        INFO("hops=" << hops);
        if (hops >= 40) {
            CHECK(r.rc != 0); // an unresolved chain refuses rather than being skipped
        } else {
            CHECK(r.rc == 0);
        }
        handle->descriptor()->shutdown(ctx.get());
    }
}

#endif // !_WIN32

#ifdef _WIN32
// WP06 F55 (Windows only; run on a Windows host): MSVC reports a dangling NTFS junction as
// file_type::junction, so the dangling-symlink guard alone would let ofstream follow it.
TEST_CASE("files plugin: write_content refuses a dangling NTFS junction leaf",
          "[agent][filesystem_plugin][reserved][junction]") {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty())
        SKIP("files plugin library not found");
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor())
        SKIP("files plugin did not load");
    CanonicalDir root{"yuzu_test_fs_reserved_jn_"};
    std::error_code ec;
    const auto data_dir = root.path / "data";
    const auto other = root.path / "other";
    const auto target = data_dir / "trust-planted-dir";
    fs::create_directories(other, ec);
    fs::create_directories(target, ec);
    const auto junction = other / "jn";
    const std::string cmd = "cmd /c mklink /J \"" + junction.string() + "\" \"" + target.string() + "\" >nul";
    REQUIRE(std::system(cmd.c_str()) == 0);
    fs::remove(target, ec); // the junction now dangles
    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    const std::string jp = junction.string();
    const std::array<YuzuParam, 3> params{{{"path", jp.c_str()}, {"content", "EVIL"}, {"create", "true"}}};
    yuzu::agent::LocalDispatcher d;
    auto w = d.run(handle->descriptor(), "write_content", params);
    CHECK(w.rc != 0);
    CHECK_FALSE(fs::exists(target));
    handle->descriptor()->shutdown(ctx.get());
}

// WP06 F55 (Windows only; run on a Windows host): a write_content create=true to an ABSENT reserved file
// through an alias spelling must be refused and must not create it.
TEST_CASE("files plugin: write_content refuses every alias spelling of an absent reserved file",
          "[agent][filesystem_plugin][reserved][winalias]") {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty())
        SKIP("files plugin library not found");
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor())
        SKIP("files plugin did not load");
    CanonicalDir root{"yuzu_test_fs_reserved_alias_"};
    std::error_code ec;
    const auto keys = root.path / "keys";
    fs::create_directories(keys, ec);
    const auto reserved = keys / "agent.key"; // absent
    yuzu::agent::StandalonePluginContext ctx{"files",
                                             {{"agent.tls_client_key", reserved.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    const std::string base = reserved.string();
    for (const std::string& spelling :
         {base + "::$DATA", base + ":ads", base + " ", "\\\\?\\" + base + "::$DATA"}) {
        const std::array<YuzuParam, 3> params{{{"path", spelling.c_str()}, {"content", "EVIL"}, {"create", "true"}}};
        yuzu::agent::LocalDispatcher d;
        auto w = d.run(handle->descriptor(), "write_content", params);
        INFO("spelling=" << spelling);
        CHECK(w.rc != 0);
        CHECK_FALSE(fs::exists(reserved));
    }
    handle->descriptor()->shutdown(ctx.get());
}

// WP06 F55 (Windows only): a directory entry whose name the active code page cannot hold is listed (it is
// not refused as reserved and path::string() is not called on it).
TEST_CASE("files plugin: list_dir lists a file whose name the code page cannot hold",
          "[agent][filesystem_plugin][reserved][winnonacp]") {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty())
        SKIP("files plugin library not found");
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor())
        SKIP("files plugin did not load");
    CanonicalDir root{"yuzu_test_fs_nonacp_"};
    std::error_code mkec;
    fs::create_directories(root.path, mkec); // TempDir names the directory, it does not create it
    REQUIRE_FALSE(mkec);
    {
        std::ofstream o(root.path / L"\u96ea.txt");
        o << "snow";
    }
    yuzu::agent::StandalonePluginContext ctx{"files", {}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    const std::string rp = root.path.string();
    const std::array<YuzuParam, 1> params{{{"path", rp.c_str()}}};
    yuzu::agent::LocalDispatcher d;
    auto r = d.run(handle->descriptor(), "list_dir", params);
    CHECK(r.rc == 0);
    CHECK(r.captured.find("\xe9\x9b\xaa.txt") != std::string::npos); // UTF-8 for U+96EA
    handle->descriptor()->shutdown(ctx.get());
}

// WP06 F55 (Windows only): a link chain past the reparse limit (weakly_canonical answers
// ERROR_CANT_RESOLVE_FILENAME, no errc mapping) planted at a reserved name refuses; it must neither
// leak the target nor skip the reserved entry.
TEST_CASE("files plugin: a 70-link chain at a reserved name refuses every read",
          "[agent][filesystem_plugin][reserved][winchain]") {
    const auto plugin_path = sup::find_plugin();
    if (plugin_path.empty())
        SKIP("files plugin library not found");
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value() || !handle->descriptor())
        SKIP("files plugin did not load");
    CanonicalDir root{"yuzu_test_fs_reserved_chain70_"};
    std::error_code ec;
    fs::create_directories(root.path, ec);
    const auto ok = root.path / "ok.txt";
    {
        std::ofstream o(ok);
        o << "fine\n";
    }
    const auto reserved = root.path / "chain-0";
    yuzu::agent::StandalonePluginContext ctx{"files",
                                             {{"agent.tls_client_key", reserved.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    for (int i = 0; i < 70; ++i) {
        std::error_code lec;
        fs::create_symlink(root.path / ("chain-" + std::to_string(i + 1)), root.path / ("chain-" + std::to_string(i)), lec);
        if (lec)
            SKIP("symlink creation needs Developer Mode or the symlink privilege");
    }
    yuzu::agent::LocalDispatcher d;
    const std::string rp = reserved.string();
    const std::string mid = (root.path / "chain-35").string();
    for (const std::string& p : {rp, mid, ok.string()}) {
        const std::array<YuzuParam, 1> params{{{"path", p.c_str()}}};
        auto r = d.run(handle->descriptor(), "read", params);
        INFO("path=" << p);
        CHECK(r.rc != 0); // an unresolvable chain refuses (fail closed), even an unrelated read
    }
    handle->descriptor()->shutdown(ctx.get());
}
#endif

#ifndef _WIN32 // load_fs_plugin / make_runner and the hard-link fixtures are POSIX-only here

namespace {
// The plugin always reserves this host's default agent directories (`baseline_reserved` in
// files_actions.cpp), whatever `agent.data_dir` a case injects. On a host with an agent installed and
// the tests run as another user, one of them cannot be listed: no file with a second name can then be
// told from a hard link to an agent secret, and the plugin refuses every such file. Returns the first
// such directory, or "" when all can be scanned. It asks the OS itself, not the plugin.
std::string unscannable_default_dir() {
    std::vector<fs::path> dirs;
    const auto from_env = [&](const char* var, const char* below) {
        if (const char* v = yuzu::test::get_env(var); v && *v)
            dirs.push_back(fs::path{v} / below);
    };
    from_env("XDG_DATA_HOME", "yuzu");
#ifdef __APPLE__
    from_env("HOME", "Library/Application Support/yuzu");
    dirs.emplace_back("/Library/Application Support/Yuzu");
#else
    from_env("HOME", ".local/share/yuzu");
    dirs.emplace_back("/var/lib/yuzu");
#endif
    std::size_t seen = 0; // the plugin's cap is over all its reserved directories together
    for (const auto& d : dirs) {
        std::error_code ec;
        if (!fs::exists(d, ec) && !ec)
            continue;
        if (ec)
            return d.string();
        fs::recursive_directory_iterator it{d, fs::directory_options::none, ec};
        for (; !ec && it != fs::recursive_directory_iterator{}; it.increment(ec))
            if (++seen > rsv::kMaxLinkScanEntries)
                return d.string();
        if (ec)
            return d.string();
    }
    return {};
}
} // namespace

// #8731: a walk reuses its reserved-set resolution and hard-link scan across entries. The cache must
// not change WHAT is refused: many ordinary multi-link files are still hashed and reported, and the one
// hard link to a reserved file is a `reserved` gap, whatever order the walk meets them in. Where the
// host's own agent directory cannot be scanned, every multi-link file must be a `reserved` gap instead,
// and a file with one name is still reported.
TEST_CASE("files plugin: find_by_hash with many multi-link files still refuses the reserved hard "
          "link (#8731)",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    const yuzu::file_search_test::Fixture root{"yuzu_test_fs_reserved_walk_", yuzu::file_search_test::searched_fixture_base()};
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    std::error_code ec;
    const auto data_dir = root.root / "data";
    const auto open_dir = root.root / "open";
    fs::create_directories(data_dir / "inner", ec);
    fs::create_directories(open_dir, ec);
    const auto key = data_dir / "inner" / "agent-client.key";
    { std::ofstream(key) << "SECRET-SENTINEL"; }
    // Reserved-tree filler, so the scan the old shape repeated per candidate is not trivial.
    for (int i = 0; i < 60; ++i)
        std::ofstream(data_dir / ("filler" + std::to_string(i))) << "x";
    std::error_code hec;
    fs::create_hard_link(key, open_dir / "zz-alias-of-key.txt", hec);
    if (hec)
        SKIP("hard links unavailable here");
    constexpr int kLinked = 80;
    for (int i = 0; i < kLinked; ++i) {
        const auto base = open_dir / ("multi" + std::to_string(i) + ".txt");
        std::ofstream(base) << "y";
        std::error_code lec;
        fs::create_hard_link(base, open_dir / ("multi" + std::to_string(i) + ".link"), lec);
        REQUIRE_FALSE(lec);
    }

    { std::ofstream(open_dir / "single.txt") << "y"; }

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    auto r = run("find_by_hash", {{"root", root.root.string()}, {"sha256", yuzu::shared::sha256_hex("y")}});
    INFO(r.captured);
    const std::string base = open_dir.string() + "/";
    CHECK(r.captured.find("match|" + base + "zz-alias-of-key.txt|") == std::string::npos);
    CHECK(r.captured.find("gap|" + base + "zz-alias-of-key.txt|reserved") != std::string::npos);
    CHECK(r.captured.find("match|" + base + "single.txt|") != std::string::npos);
    const std::string blocked = unscannable_default_dir();
    INFO("default agent directory that cannot be scanned: '" << blocked << "'");
    for (int i = 0; i < kLinked; ++i) {
        for (const char* ext : {".txt", ".link"}) {
            const std::string path = base + "multi" + std::to_string(i) + ext;
            const bool matched = r.captured.find("match|" + path + "|") != std::string::npos;
            const bool refused = r.captured.find("gap|" + path + "|reserved") != std::string::npos;
            CAPTURE(path);
            CHECK(matched == blocked.empty());
            CHECK(refused == !blocked.empty());
        }
    }
    handle->descriptor()->shutdown(ctx.get());
}

// #8731, differential: the cached decision a walk uses and the full decision `read` uses must agree on
// every candidate class, before and after the reserved tree changes. A candidate find_by_hash REPORTS must
// be one `read` serves; a candidate `read` refuses must never be hashed or reported by the walk. Every
// file holds the key's content, so only the reserved verdict tells them apart.
TEST_CASE(
    "files plugin: a walk's reserved verdict equals read's, before and after a change (#8731)",
    "[agent][filesystem_plugin][reserved][hardlink]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    const yuzu::file_search_test::Fixture root{"yuzu_test_fs_reserved_diff_", yuzu::file_search_test::searched_fixture_base()};
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    std::error_code ec;
    const auto data_dir = root.root / "data";
    const auto open_dir = root.root / "open";
    fs::create_directories(data_dir / "inner", ec);
    fs::create_directories(open_dir, ec);
    const auto key = data_dir / "inner" / "agent-client.key";
    { std::ofstream(key) << "SECRET-SENTINEL"; }
    { std::ofstream(open_dir / "plain.txt") << "SECRET-SENTINEL"; }
    std::error_code hec;
    fs::create_hard_link(key, open_dir / "alias-1.txt", hec);
    if (hec)
        SKIP("hard links unavailable here");
    { std::ofstream(open_dir / "multi.txt") << "SECRET-SENTINEL"; }
    fs::create_hard_link(open_dir / "multi.txt", open_dir / "multi.lnk", hec);
    REQUIRE_FALSE(hec);

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);

    auto agree = [&](const std::vector<std::string>& names) {
        auto sd = run("find_by_hash", {{"root", open_dir.string()},
                                       {"sha256", yuzu::shared::sha256_hex("SECRET-SENTINEL")}});
        for (const auto& n : names) {
            const bool reported =
                sd.captured.find("match|" + (open_dir / n).string() + "|") != std::string::npos;
            const auto rd = run("read", {{"path", (open_dir / n).string()}});
            const bool served = rd.rc == 0;
            CAPTURE(n, reported, served, rd.rc);
            CHECK(reported == served);
            if (n.find("alias") != std::string::npos) {
                CHECK_FALSE(reported); // a hard link to the reserved key: never reported by the walk
                CHECK(rd.captured.find("SECRET-SENTINEL") == std::string::npos);
            }
        }
    };
    agree({"plain.txt", "multi.txt", "multi.lnk", "alias-1.txt"});

    // The reserved tree changes: a second hard link to the key appears. A NEW walk (new cache) and
    // `read` must both refuse it.
    fs::create_hard_link(key, open_dir / "alias-2.txt", hec);
    REQUIRE_FALSE(hec);
    agree({"plain.txt", "multi.txt", "alias-1.txt", "alias-2.txt"});
    handle->descriptor()->shutdown(ctx.get());
}


namespace {
// The plugin's own diagnostic counters (#8731): resolves, scans, cached decisions, full decisions
// made inside a walk. Looked up in the already-loaded plugin; 0 for an unknown index.
unsigned long long fs_totals(int which) {
    void* lib = ::dlopen(sup::find_plugin().c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!lib)
        return 0;
    using Fn = unsigned long long (*)(int);
    auto fn = reinterpret_cast<Fn>(::dlsym(lib, "yuzu_filesystem_reserved_totals"));
    const auto v = fn ? fn(which) : 0ULL;
    ::dlclose(lib);
    return v;
}
// Points HOME / XDG_DATA_HOME at a scratch tree for one case. The plugin bakes its default reserved
// directories once per process, so this may NOT take effect after the first load: tests must not
// depend on it for isolation.
struct HomeGuard {
    std::string old_home, old_xdg;
    bool had_home = false, had_xdg = false;
    explicit HomeGuard(const fs::path& home) {
        if (const char* v = yuzu::test::get_env("HOME")) { had_home = true; old_home = v; }
        if (const char* v = yuzu::test::get_env("XDG_DATA_HOME")) { had_xdg = true; old_xdg = v; }
        ::setenv("HOME", home.c_str(), 1);
        ::setenv("XDG_DATA_HOME", (home / "xdg").c_str(), 1);
    }
    ~HomeGuard() {
        had_home ? ::setenv("HOME", old_home.c_str(), 1) : ::unsetenv("HOME");
        had_xdg ? ::setenv("XDG_DATA_HOME", old_xdg.c_str(), 1) : ::unsetenv("XDG_DATA_HOME");
    }
};
struct Totals {
    unsigned long long resolves, scans, cached, full;
    static Totals now() { return {fs_totals(0), fs_totals(1), fs_totals(2), fs_totals(3)}; }
};
} // namespace

// #8731 AC3, at the walk seam: a walk over many multi-link files must answer from its cache. If the
// cache is bypassed (every decision runs in full) `full` rises with the entry count and `scans`
// rises with it. It does NOT bound `scans` or `resolves`: the plugin's default reserved directories
// (including the host's real ~/.local/share/yuzu) are baked once per process and HomeGuard cannot
// isolate them, so those counts are host-dependent; the unit cases in
// test_files_reserved_walk_cache.cpp bound them (once per walk, rescan on change).
TEST_CASE(
    "files plugin: a walk resolves and scans the reserved set a bounded number of times (#8731)",
    "[agent][filesystem_plugin][reserved][hardlink][walk_cache]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    const yuzu::file_search_test::Fixture root{"yuzu_test_fs_reserved_cost_", yuzu::file_search_test::searched_fixture_base()};
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    std::error_code ec;
    const auto data_dir = root.root / "data";
    const auto open_dir = root.root / "open";
    fs::create_directories(data_dir / "inner", ec);
    fs::create_directories(open_dir, ec);
    const auto key = data_dir / "inner" / "agent-client.key";
    { std::ofstream(key) << "SECRET-SENTINEL"; }
    for (int i = 0; i < 40; ++i)
        std::ofstream(data_dir / ("filler" + std::to_string(i))) << "x";
    { std::ofstream(open_dir / "single.txt") << "y"; }
    constexpr int kLinked = 120;
    for (int i = 0; i < kLinked; ++i) {
        const auto base = open_dir / ("m" + std::to_string(i) + ".txt");
        std::ofstream(base) << "y";
        std::error_code lec;
        fs::create_hard_link(base, open_dir / ("m" + std::to_string(i) + ".lnk"), lec);
        if (lec)
            SKIP("hard links unavailable here");
    }
    HomeGuard home{root.root / "home"};
    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    const auto before = Totals::now();
    auto sd = run("find_by_hash", {{"root", open_dir.string()}, {"sha256", yuzu::shared::sha256_hex("y")}});
    const auto after = Totals::now();
    // The reserved set's real default directories are baked in once per process, so a scan or a
    // resolution count would depend on the host; what must hold anywhere is that every decision in
    // the walk was answered from the cache and none ran the per-entry full shape.
    REQUIRE(after.cached - before.cached >= kLinked);
    CHECK(after.full - before.full == 0);
    CHECK(sd.captured.find("single.txt") != std::string::npos); // the walk itself worked
    CHECK(sd.captured.find("agent-client.key") == std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

// Review of #10083: the cached scan's fail-closed branches, through a WALK, not just `read`. A hard
// link to a key in an unreadable reserved subdirectory must not be reported by find_by_hash.
TEST_CASE("files plugin: find_by_hash refuses a hard link to a key in an UNREADABLE reserved "
          "subdirectory (#8731)",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    if (::geteuid() == 0)
        SKIP("running as root: chmod does not hide a directory from root");
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    const yuzu::file_search_test::Fixture root{"yuzu_test_fs_reserved_sdlock_", yuzu::file_search_test::searched_fixture_base()};
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    std::error_code ec;
    const auto data_dir = root.root / "data";
    const auto locked = data_dir / "locked";
    const auto open_dir = root.root / "open";
    fs::create_directories(locked, ec);
    fs::create_directories(open_dir, ec);
    const auto key = locked / "agent-client.key";
    { std::ofstream(key) << "SECRET-SENTINEL"; }
    std::error_code hec;
    fs::create_hard_link(key, open_dir / "alias.txt", hec);
    if (hec)
        SKIP("hard links unavailable here");
    { std::ofstream(open_dir / "multi.txt") << "p"; }
    fs::create_hard_link(open_dir / "multi.txt", open_dir / "multi.lnk", hec);
    REQUIRE_FALSE(hec);

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    PermGuard guard{{locked}};
    fs::permissions(locked, fs::perms::none, ec);
    REQUIRE_FALSE(ec);
    { std::ofstream(open_dir / "plain-single.txt") << "p"; }
    auto sd = run("find_by_hash", {{"root", open_dir.string()}, {"sha256", yuzu::shared::sha256_hex("p")}});
    const std::string base = "match|" + open_dir.string() + "/";
    CHECK(sd.captured.find(base + "plain-single.txt|") != std::string::npos); // the walk itself worked
    CHECK(sd.captured.find(base + "multi.txt|") == std::string::npos);        // unscannable: multi-link refused
    CHECK(sd.captured.find(base + "alias.txt|") == std::string::npos);
    CHECK(sd.captured.find("SECRET-SENTINEL") == std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

// find_by_hash asks the reserved check before it reads: a hard link to a reserved key never yields a
// digest hit and reads as a `reserved` gap, and an ordinary file with the same digest still matches.
TEST_CASE("files plugin: find_by_hash does not report a hard link to a reserved key (#8731)",
          "[agent][filesystem_plugin][reserved][hardlink]") {
    auto handle = load_fs_plugin();
    REQUIRE(handle);
    // A canonical tree the plan searches: the walk refuses a root reached through a link (macOS $TMPDIR is one).
    const yuzu::file_search_test::Fixture root{"yuzu_test_fs_reserved_fbh_", yuzu::file_search_test::searched_fixture_base()};
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    std::error_code ec;
    const auto data_dir = root.root / "data";
    const auto open_dir = root.root / "open";
    fs::create_directories(data_dir, ec);
    fs::create_directories(open_dir, ec);
    const std::string secret = "SECRET-SENTINEL";
    const auto key = data_dir / "agent-client.key";
    { std::ofstream(key) << secret; }
    std::error_code hec;
    fs::create_hard_link(key, open_dir / "alias.txt", hec);
    if (hec)
        SKIP("hard links unavailable here");
    { std::ofstream(open_dir / "twin.txt") << secret; } // same digest, a different object

    yuzu::agent::StandalonePluginContext ctx{"files", {{"agent.data_dir", data_dir.string()}}};
    REQUIRE(handle->descriptor()->init(ctx.get()) == 0);
    auto run = make_runner(*handle);
    auto r = run("find_by_hash", {{"root", open_dir.string()}, {"sha256", yuzu::shared::sha256_hex(secret)}});
    INFO(r.captured);
    const std::string base = open_dir.string() + "/";
    CHECK(r.captured.find("match|" + base + "alias.txt|") == std::string::npos);
    CHECK(r.captured.find("gap|" + base + "alias.txt|reserved") != std::string::npos);
    CHECK(r.captured.find("match|" + base + "twin.txt|") != std::string::npos);
    handle->descriptor()->shutdown(ctx.get());
}

#endif // !_WIN32 (#8731 cases)

// The skip test of the #8731 walk cases. A tree on tmpfs is not searched (the plugin answers `not_searched`), a tree on
// ext4 is, and a tmpfs mount over part of an ext4 root decides only the trees under it, whatever mounts sit below.
TEST_CASE("file_search_test::judge_base: a tree is searched on ext4 and not on tmpfs",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    namespace fst = yuzu::file_search_test;
    using V = fst::BaseVerdict;
    const auto verdict = [](const yuzu::shared::MountTable& t, const char* root) { return fst::judge_base(t, root).verdict; };
    const auto table = fst::Mounts{}.add("/", "ext4", "8:1").add("/tmp", "tmpfs", "0:40", "/", "tmpfs").table();
    CHECK(verdict(table, "/home/ci/build/yuzu_test_x") == V::searched);
    CHECK(verdict(table, "/tmp/yuzu_test_x") == V::refused);
    CHECK(verdict(fst::Mounts{}.add("/", "tmpfs", "0:41", "/", "tmpfs").table(), "/work/yuzu_test_x") == V::refused);
    // a searched mount BELOW the root has a unit of its own, and the root's own mount is still refused
    const auto below = fst::Mounts{}.add("/", "ext4", "8:1").add("/tmp", "tmpfs", "0:40", "/", "tmpfs")
                           .add("/tmp/persist", "ext4", "8:2").table();
    CHECK(verdict(below, "/tmp/yuzu_test_x") == V::refused);
    CHECK(verdict(below, "/tmp/persist/yuzu_test_x") == V::searched);
    CHECK(fst::judge_base(below, "/tmp/yuzu_test_x").detail.find("volume|/tmp|tmpfs|not_searched|fstype_not_allowed") == 0);
}

// The driver's unreadable outcomes are never read as "refused": no table, a row that does not parse, and a table that
// holds no mount for the root.
TEST_CASE("file_search_test::judge_base: no table, a malformed table or no containing mount is unreadable",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    namespace fst = yuzu::file_search_test;
    using V = fst::BaseVerdict;
    CHECK(fst::judge_base(std::nullopt, "/work").verdict == V::unreadable);
    auto bad = fst::Mounts{}.add("/", "ext4").table();
    bad.malformed = 1;
    CHECK(fst::judge_base(bad, "/work").verdict == V::unreadable);
    CHECK(fst::judge_base(fst::Mounts{}.add("/data", "ext4").table(), "/work").verdict == V::unreadable);
}

// The plugin's keep rule, applied to a whole table: the mounts that contain the root, lie under it or are network
// types stay; the rest never reach the plan. Judged over the kept table, the verdict is the one over the whole table.
TEST_CASE("file_search_test::keep_for_root: the mounts a search reads decide the same verdict as the whole table",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    namespace fst = yuzu::file_search_test;
    const auto whole = fst::Mounts{}.add("/", "ext4", "8:1").add("/tmp", "tmpfs", "0:40", "/", "tmpfs")
                           .add("/mnt/other", "ext4", "8:2").add("/net", "nfs4", "0:50", "/", "srv:/x").table();
    const auto kept_points = [&](const std::string& root) {
        auto kept = whole;
        std::erase_if(kept.entries, [keep = fst::keep_for_root(root)](const auto& e) { return !keep(e); });
        std::vector<std::string> points;
        for (const auto& e : kept.entries)
            points.push_back(e.mount_point);
        return std::pair{points, fst::judge_base(kept, root).verdict == fst::judge_base(whole, root).verdict};
    };
    const auto [tmp_points, tmp_same] = kept_points("/tmp/yuzu_test_x");
    CHECK(tmp_points == std::vector<std::string>{"/", "/tmp", "/net"});
    CHECK(tmp_same);
    const auto [home_points, home_same] = kept_points("/home/ci/yuzu_test_x");
    CHECK(home_points == std::vector<std::string>{"/", "/net"});
    CHECK(home_same);
}

// The base chooser, over an injected judgement and OS answer: candidate order, the fallback past a refused base, the
// skip text, and the failure when the OS says a refused base is on a searched filesystem.
TEST_CASE("file_search_test::choose_base: first searched candidate wins; skip names the cause; the OS oracle fails a refusal",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    namespace fst = yuzu::file_search_test;
    namespace fs = std::filesystem;
    using V = fst::BaseVerdict;
    using K = fst::BaseChoice::Kind;
    const std::vector<fs::path> cands{"/a", "/b", "/c"};
    const auto judge_of = [](std::map<std::string, V> verdicts) {
        return [verdicts = std::move(verdicts)](const fs::path& p) {
            return fst::Judgement{verdicts.at(p.string()), p == "/a" ? "rows-a" : "rows-x"};
        };
    };
    const auto never = [](const fs::path&) { return false; };

    const auto fallback = fst::choose_base(cands, judge_of({{"/a", V::refused}, {"/b", V::searched}, {"/c", V::searched}}), never);
    CHECK(fallback.kind == K::found);
    CHECK(fallback.base == "/b"); // order, not the last searched one

    const auto none = fst::choose_base(cands, judge_of({{"/a", V::refused}, {"/b", V::refused}, {"/c", V::unreadable}}), never);
    CHECK(none.kind == K::skip);
    CHECK(none.why.find("/a: its filesystem is refused") != std::string::npos);
    CHECK(none.why.find("/c: rows-x") != std::string::npos); // the unreadable cause is named, not a tmpfs guess

    const auto oracle_a = [](const fs::path& p) { return p == "/a"; };
    const auto failed = fst::choose_base(cands, judge_of({{"/a", V::refused}, {"/b", V::searched}, {"/c", V::searched}}), oracle_a);
    CHECK(failed.kind == K::fail); // a refused base the OS calls searchable is reached before a later searched one
    CHECK(failed.why.find("rows-a") != std::string::npos);

    const auto unread = fst::choose_base(cands, judge_of({{"/a", V::unreadable}, {"/b", V::refused}, {"/c", V::refused}}), oracle_a);
    CHECK(unread.kind == K::fail); // an unreadable table is no reason to skip a base the OS says is searched
}
