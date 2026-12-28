/**
 * test_files_local_dispatcher.cpp -- loads the ACTUAL built filesystem
 * plugin (files.dylib/.so/.dll) via PluginHandle::load and drives
 * `replace` through yuzu::agent::LocalDispatcher (pattern:
 * test_filesystem_posture_local_dispatcher.cpp). `replace` reads through agent
 * core's bounded chunk read and writes through its bounded write function
 * (the test_files_actions.cpp helper suite exercises replicas, not the plugin).
 *
 * The replacement case: the replacement lands, no temp sibling survives, and on
 * POSIX the file keeps its mode. The other cases drive the content and write
 * actions over the read and write seams.
 *
 * TEST-EFFICIENCY JUSTIFICATION: the never-answered write case waits out one real
 * write deadline (5 s): the plugin chooses it, and what the action answers after
 * it, and after it again while the worker is still blocked, is the property.
 * Two checks pin the wiring itself: a planted bystander at a fixed temp-like
 * name (`target.txt.yuzu_tmp`) must survive untouched, and on POSIX the
 * replacement must land by rename
 * onto a new inode (an in-place truncating write would keep the inode).
 */
#include <algorithm>
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/file_content_read.hpp>
#include <yuzu/agent/file_content_write.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "local_dispatcher.hpp"
#include "test_getenv.hpp"
#include "test_helpers.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

// Under `meson test` (MESON_BUILD_ROOT always set) a missing plugin means the
// build is genuinely broken and must NOT report "All tests passed".
void require_plugin_or_skip() {
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr) {
        FAIL("files plugin library not found under meson test -- the plugin did not build, "
             "or link_depends is not forcing it to build before this test runs");
    }
    WARN("files plugin library not found -- skipping LocalDispatcher round-trip test (run "
         "from the build root, or via `meson test`, to exercise it)");
}

fs::path find_filesystem_plugin() {
    const std::string lib_name = std::string{"files"} + kPluginExt;

    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "files" /
                                lib_name);
    }
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "files" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "files" / lib_name);
    candidates.emplace_back(fs::path{"build-macos"} / "agents" / "plugins" / "files" /
                            lib_name);
    candidates.emplace_back(fs::path{"build-windows"} / "agents" / "plugins" / "files" /
                            lib_name);
    candidates.emplace_back(fs::path{"build-linux"} / "agents" / "plugins" / "files" /
                            lib_name);

    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// The chunk seam's function has no captures: it counts into this.
std::atomic<int> g_chunk_calls{0};

yuzu::shared::fs_read::Chunk busy_chunk(const std::string&, std::uint64_t, std::size_t) {
    ++g_chunk_calls;
    yuzu::shared::fs_read::Chunk c;
    c.status = yuzu::shared::fs_read::ReadStatus::busy;
    return c;
}

// A chunk call that blocks until its gate opens.
std::shared_future<void> g_read_gate;

yuzu::shared::fs_read::Chunk stuck_chunk(const std::string&, std::uint64_t, std::size_t) {
    ++g_chunk_calls;
    g_read_gate.wait();
    yuzu::shared::fs_read::Chunk c;
    c.status = yuzu::shared::fs_read::ReadStatus::ok;
    c.eof = true;
    return c;
}

// A file of g_fed_size bytes of 'a' with a '\n' ending every MiB, served by the chunk seam.
std::atomic<std::uint64_t> g_fed_size{0};

yuzu::shared::fs_read::Chunk fed_chunk(const std::string&, std::uint64_t offset, std::size_t max_bytes) {
    ++g_chunk_calls;
    constexpr std::uint64_t kMiB = 1 << 20;
    const std::uint64_t size = g_fed_size;
    const auto n = static_cast<std::size_t>((std::min<std::uint64_t>)(max_bytes, offset < size ? size - offset : 0));
    yuzu::shared::fs_read::Chunk c;
    c.status = yuzu::shared::fs_read::ReadStatus::ok;
    c.stamp.dev = c.stamp.id = 1;
    c.stamp.size = size;
    c.bytes.resize(n);
    std::fill_n(c.bytes.data(), n, 'a');
    for (std::size_t i = static_cast<std::size_t>(kMiB - 1 - offset % kMiB); i < n; i += kMiB)
        c.bytes.data()[i] = '\n';
    c.eof = n < max_bytes; // end of file is a short read
    return c;
}

std::atomic<int> g_write_calls{0};
std::shared_future<void> g_write_gate;

yuzu::agent::FileWrite counted_write(const yuzu::agent::FileWriteRequest&, std::chrono::steady_clock::time_point) {
    ++g_write_calls;
    yuzu::agent::FileWrite out;
    out.outcome = yuzu::shared::WriteOutcome::written;
    return out;
}

yuzu::agent::FileWrite stuck_write(const yuzu::agent::FileWriteRequest& request,
                                   std::chrono::steady_clock::time_point stop_at) {
    g_write_gate.wait();
    return counted_write(request, stop_at);
}

// The operation the write seam was handed last, and the answer it gives.
yuzu::agent::FileWriteOp g_write_op{};
yuzu::shared::WriteOutcome g_write_outcome{};

yuzu::agent::FileWrite answering_write(const yuzu::agent::FileWriteRequest& request,
                                       std::chrono::steady_clock::time_point) {
    ++g_write_calls;
    g_write_op = request.op;
    yuzu::agent::FileWrite out;
    out.outcome = g_write_outcome;
    out.bytes_written = 7;
    return out;
}

// The text the chunk seam serves, and the bytes the write seam was handed.
std::string g_text;
std::string g_written;

yuzu::shared::fs_read::Chunk text_chunk(const std::string&, std::uint64_t offset, std::size_t max_bytes) {
    const auto part = std::string_view{g_text}.substr((std::min)(static_cast<std::size_t>(offset), g_text.size()),
                                                      max_bytes);
    yuzu::shared::fs_read::Chunk c;
    c.status = yuzu::shared::fs_read::ReadStatus::ok;
    c.stamp.dev = c.stamp.id = 1;
    c.stamp.size = g_text.size();
    c.bytes = yuzu::shared::SecretBytes(part);
    c.eof = part.size() < max_bytes;
    return c;
}

yuzu::agent::FileWrite capturing_write(const yuzu::agent::FileWriteRequest& request,
                                       std::chrono::steady_clock::time_point stop_at) {
    g_written = request.bytes;
    return counted_write(request, stop_at);
}

// One dispatch of `action` on `path`, with the parameters each of the seven content and write actions needs.
auto run_on(const YuzuPluginDescriptor* descriptor, const char* action, const std::string& path,
            const std::string& base_dir) {
    std::vector<YuzuParam> params{{"path", path.c_str()},   {"pattern", "a"},   {"search", "a"},
                                  {"replacement", "b"},     {"start_line", "1"}, {"end_line", "1"},
                                  {"content", "c"},         {"overwrite", "true"}};
    if (!base_dir.empty())
        params.push_back({"base_dir", base_dir.c_str()});
    yuzu::agent::LocalDispatcher d;
    return d.run(descriptor, action, params);
}

constexpr const char* kContentAndWriteActions[] = {"file_hash", "read",          "search_content", "replace",
                                                   "delete_lines", "write_content", "append"};

} // namespace

TEST_CASE("files plugin: the descriptor lists its eighteen actions", "[agent][filesystem_plugin]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    std::vector<std::string> listed;
    for (const char* const* action = handle->descriptor()->actions; *action != nullptr; ++action)
        listed.emplace_back(*action);
    std::ranges::sort(listed);
    CHECK(listed == std::vector<std::string>{"append",        "create_temp",      "create_temp_dir", "delete_lines",
                                             "exists",        "file_hash",        "find_by_hash",    "get_acl",
                                             "get_signature", "get_version_info", "list_dir",        "package_files",
                                             "read",          "replace",          "search",          "search_content",
                                             "search_dir",    "write_content"});
}

TEST_CASE("files plugin: the content and write actions refuse a path outside base_dir before any read or write",
          "[agent][filesystem_plugin][base_dir]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_base_"};
    fs::create_directories(dir.path);
    const auto root = fs::canonical(dir.path).generic_string(); // no file is opened: the seams answer
    const std::string base = root + "/log";
    const std::string inside = base + "/f";

    yuzu::test::ScopeExit restore{[] {
        yuzu::agent::detail::set_file_content_for_test(nullptr, false);
        yuzu::agent::detail::set_file_write_for_test(nullptr, false);
    }};
    g_fed_size = 10;
    yuzu::agent::detail::set_file_content_for_test(&fed_chunk, true);
    yuzu::agent::detail::set_file_write_for_test(&counted_write, true);

    g_chunk_calls = 0;
    g_write_calls = 0;
    for (const char* action : kContentAndWriteActions) {
        for (const std::string& outside : {root + "/other/f", root + "/logbackup/f", base + "/../f"}) {
            INFO(action << " " << outside);
            const auto r = run_on(handle->descriptor(), action, outside, base);
            CHECK(r.rc == 1);
            CHECK(r.captured.find("error|") != std::string::npos);
        }
    }
    CHECK(g_chunk_calls == 0);
    CHECK(g_write_calls == 0);

    for (const char* action : kContentAndWriteActions) {
        for (const std::string& allowed : {inside, base}) { // under base_dir, and equal to it
            INFO(action << " " << allowed);
            const auto r = run_on(handle->descriptor(), action, inside, allowed);
            CHECK(r.rc == 0);
        }
    }
    CHECK(g_write_calls == 8); // replace, delete_lines, write_content and append, twice each
}

TEST_CASE("files plugin: a write that is never answered reports deadline_exceeded, then abandoned_call_pending",
          "[agent][filesystem_plugin][write]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_stuck_"};
    fs::create_directories(dir.path);
    const auto file = fs::canonical(dir.path) / "f";
    { std::ofstream(file, std::ios::binary) << "a\n"; }
    const std::string path = file.generic_string();

    std::promise<void> gate;
    g_write_gate = gate.get_future().share();
    bool released = false;
    const auto release = [&] {
        if (!std::exchange(released, true))
            gate.set_value();
    };
    yuzu::test::ScopeExit restore{[&] { // the slot is process-wide: it must recover before the next case
        release();
        static_cast<void>(yuzu::test::spin_until([] {
            return yuzu::agent::write_file_content({}, std::chrono::seconds{30}).status ==
                   yuzu::agent::BoundedStatus::Completed;
        }));
        yuzu::agent::detail::set_file_write_for_test(nullptr, false);
    }};
    yuzu::agent::detail::set_file_write_for_test(&stuck_write, true);

    const auto first = run_on(handle->descriptor(), "write_content", path, {});
    CHECK(first.rc == 1);
    CHECK(first.captured.find("error|deadline_exceeded") != std::string::npos);
    CHECK(first.captured.find("warning|outcome_unknown") != std::string::npos);
    const auto second = run_on(handle->descriptor(), "append", path, {});
    CHECK(second.rc == 1);
    CHECK(second.captured.find("error|abandoned_call_pending") != std::string::npos);
    const auto read = run_on(handle->descriptor(), "read", path, {});
    CHECK(read.rc == 0);
    CHECK(read.captured.find("line|1|a") != std::string::npos);
}

TEST_CASE("files plugin: read takes a file of exactly 100 MB and refuses one byte more",
          "[agent][filesystem_plugin][read]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_cap_"};
    fs::create_directories(dir.path);
    const std::string path = (fs::canonical(dir.path) / "fed.txt").generic_string(); // never opened: the seam answers

    yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_file_content_for_test(nullptr, false); }};
    yuzu::agent::detail::set_file_content_for_test(&fed_chunk, true);
    const auto read = [&](std::uint64_t size) {
        g_fed_size = size;
        const std::array<YuzuParam, 2> params{{{"path", path.c_str()}, {"limit", "1"}}};
        yuzu::agent::LocalDispatcher d;
        return d.run(handle->descriptor(), "read", params);
    };

    constexpr std::uint64_t kCap = std::uint64_t{100} << 20;
    const auto at_cap = read(kCap);
    CHECK(at_cap.rc == 0);
    CHECK(at_cap.captured.find("total_lines|100\n") != std::string::npos);
    CHECK(at_cap.captured.find("file_size|104857600") != std::string::npos);

    const auto over = read(kCap + 1);
    CHECK(over.rc == 1);
    CHECK(over.captured.find("error|file too large") != std::string::npos);
}

TEST_CASE("files plugin: a read behind an abandoned chunk call names that cause and is constrained",
          "[agent][filesystem_plugin][read]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_abandoned_"};
    fs::create_directories(dir.path);
    const std::string path = (fs::canonical(dir.path) / "f").generic_string(); // never opened: the seam answers
    const auto chunk = [&path](std::chrono::milliseconds deadline) {
        return yuzu::agent::read_file_content_chunk(path, {}, 0, 16, deadline).status;
    };

    std::promise<void> gate;
    g_read_gate = gate.get_future().share();
    g_chunk_calls = 0;
    bool open = false;
    const auto release = [&] {
        if (!std::exchange(open, true))
            gate.set_value();
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit restore{[&] {
        release();
        static_cast<void>(yuzu::test::spin_until(
            [&] { return chunk(std::chrono::seconds{30}) == yuzu::agent::BoundedStatus::Completed; }));
        yuzu::agent::detail::set_file_content_for_test(nullptr, false);
    }};
    yuzu::agent::detail::set_file_content_for_test(&stuck_chunk, true);

    using namespace std::chrono_literals;
    // The 1 ms deadline passes with the worker blocked, so the call is left behind and the slot reads abandoned.
    REQUIRE(yuzu::test::spin_until([&] {
        return chunk(1ms) == yuzu::agent::BoundedStatus::Abandoned && g_chunk_calls.load() > 0;
    }));

    for (const char* action : {"file_hash", "read", "search_content", "replace", "delete_lines"}) {
        INFO(action);
        const auto r = run_on(handle->descriptor(), action, path, {});
        CHECK(r.rc == 1);
        CHECK(r.captured.find("error|abandoned_call_pending") != std::string::npos);
        CHECK(r.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(r.result_provenance == std::string{"files:"} + action + ":abandoned_call_pending");
    }
    CHECK(g_chunk_calls.load() == 1);
}

TEST_CASE("files plugin: replace refuses a result over 100 MB without building it, a dry run included",
          "[agent][filesystem_plugin][write]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_grow_"};
    fs::create_directories(dir.path);
    const std::string path = (fs::canonical(dir.path) / "f").generic_string(); // never opened: the seams answer

    yuzu::test::ScopeExit restore{[] {
        yuzu::agent::detail::set_file_content_for_test(nullptr, false);
        yuzu::agent::detail::set_file_write_for_test(nullptr, false);
    }};
    yuzu::agent::detail::set_file_content_for_test(&text_chunk, true);
    yuzu::agent::detail::set_file_write_for_test(&counted_write, true);
    g_text.assign(64 << 10, 'a'); // 65536 matches, each replaced by 4 KiB: 256 MiB
    const std::string replacement(4 << 10, 'b');
    g_write_calls = 0;

    struct Case {
        const char* regex;
        const char* max;
        const char* dry_run;
    };
    for (const Case c : {Case{"false", "0", "false"}, Case{"false", "0", "true"}, Case{"true", "0", "false"},
                         Case{"true", "0", "true"}, Case{"true", "60000", "false"}}) {
        INFO("regex=" << c.regex << " max_replacements=" << c.max << " dry_run=" << c.dry_run);
        const std::array<YuzuParam, 6> params{{{"path", path.c_str()},
                                               {"search", "a"},
                                               {"replacement", replacement.c_str()},
                                               {"regex", c.regex},
                                               {"max_replacements", c.max},
                                               {"dry_run", c.dry_run}}};
        yuzu::agent::LocalDispatcher d;
        const auto r = d.run(handle->descriptor(), "replace", params);
        CHECK(r.rc == 1);
        CHECK(r.captured.find("error|file too large") != std::string::npos);
        CHECK(r.captured.find("replacements_made|") == std::string::npos);
    }
    CHECK(g_write_calls == 0);

    // A format string that expands one match past the limit is refused inside the expansion. The match is
    // short: libstdc++ recurses per matched character and overflows its stack on a long one (#3866).
    g_text.assign(256, 'a');
    std::string expanding;
    for (int i = 0; i < 409'601; ++i) // 256 x 409,601 bytes: the first count past 100 MB
        expanding += "$&";
    const std::array<YuzuParam, 4> params{
        {{"path", path.c_str()}, {"search", "a+"}, {"replacement", expanding.c_str()}, {"regex", "true"}}};
    yuzu::agent::LocalDispatcher d;
    const auto r = d.run(handle->descriptor(), "replace", params);
    CHECK(r.rc == 1);
    CHECK(r.captured.find("error|file too large") != std::string::npos);
    CHECK(g_write_calls == 0);
}

TEST_CASE("files plugin: replace and delete_lines hand the write the bytes they state",
          "[agent][filesystem_plugin][write]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_lines_"};
    fs::create_directories(dir.path);
    const std::string path = (fs::canonical(dir.path) / "f").generic_string(); // never opened: the seams answer

    yuzu::test::ScopeExit restore{[] {
        yuzu::agent::detail::set_file_content_for_test(nullptr, false);
        yuzu::agent::detail::set_file_write_for_test(nullptr, false);
    }};
    yuzu::agent::detail::set_file_content_for_test(&text_chunk, true);
    yuzu::agent::detail::set_file_write_for_test(&capturing_write, true);

    struct Delete {
        const char* text;
        const char* first;
        const char* last;
        const char* left;
        const char* counts;
    };
    for (const Delete c : {Delete{"a\r\nb\nc", "2", "2", "a\r\nc\n", "lines_deleted|1\ntotal_lines_before|3\ntotal_lines_after|2"},
                           Delete{"a\nb\nc\n", "1", "3", "", "lines_deleted|3\ntotal_lines_before|3\ntotal_lines_after|0"},
                           Delete{"a\n\n", "1", "1", "\n", "lines_deleted|1\ntotal_lines_before|2\ntotal_lines_after|1"},
                           Delete{"x\ny", "2", "9", "x\n", "lines_deleted|1\ntotal_lines_before|2\ntotal_lines_after|1"}}) {
        INFO(c.first << ".." << c.last);
        g_text = c.text;
        g_written = "not written";
        const std::array<YuzuParam, 3> params{{{"path", path.c_str()}, {"start_line", c.first}, {"end_line", c.last}}};
        yuzu::agent::LocalDispatcher d;
        const auto r = d.run(handle->descriptor(), "delete_lines", params);
        CHECK(r.rc == 0);
        CHECK(r.captured.find(c.counts) != std::string::npos);
        CHECK(g_written == c.left);
    }

    struct Replace {
        const char* search;
        const char* replacement;
        const char* regex;
        const char* max;
        const char* left;
    };
    for (const Replace c : {Replace{"(b+)", "<$1>", "true", "0", "a<bb>a<b>"},
                            Replace{"(b+)", "<$1>", "true", "1", "a<$1>ab"},
                            Replace{"bb", "c", "false", "0", "acab"},
                            Replace{"b", "", "false", "2", "aab"}}) {
        INFO(c.search << " -> " << c.replacement << " max " << c.max);
        g_text = "abbab";
        g_written = "not written";
        const std::array<YuzuParam, 5> params{{{"path", path.c_str()},
                                               {"search", c.search},
                                               {"replacement", c.replacement},
                                               {"regex", c.regex},
                                               {"max_replacements", c.max}}};
        yuzu::agent::LocalDispatcher d;
        const auto r = d.run(handle->descriptor(), "replace", params);
        CHECK(r.rc == 0);
        CHECK(g_written == c.left);
    }
}

TEST_CASE("files plugin: append refuses content over 100 MB before any write", "[agent][filesystem_plugin][write]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_append_cap_"};
    fs::create_directories(dir.path);
    const std::string path = (fs::canonical(dir.path) / "f").generic_string(); // never opened: the seam answers

    yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_file_write_for_test(nullptr, false); }};
    yuzu::agent::detail::set_file_write_for_test(&counted_write, true);
    g_write_calls = 0;

    const std::string over((100U << 20) + 1, 'a');
    const std::array<YuzuParam, 2> params{{{"path", path.c_str()}, {"content", over.c_str()}}};
    yuzu::agent::LocalDispatcher d;
    const auto r = d.run(handle->descriptor(), "append", params);
    CHECK(r.rc == 1);
    CHECK(r.captured.find("error|content too large (104857601 bytes, max 104857600)") != std::string::npos);
    CHECK(g_write_calls == 0);
}

TEST_CASE("files plugin: write_content replaces only with overwrite=true, and a partial append states its bytes",
          "[agent][filesystem_plugin][write]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_write_ops_"};
    fs::create_directories(dir.path);
    const std::string path = (fs::canonical(dir.path) / "f").generic_string(); // never opened: the seam answers

    yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_file_write_for_test(nullptr, false); }};
    yuzu::agent::detail::set_file_write_for_test(&answering_write, true);
    const auto run = [&](const char* action, std::vector<YuzuParam> extra = {}) {
        extra.push_back({"path", path.c_str()});
        extra.push_back({"content", "c"});
        yuzu::agent::LocalDispatcher d;
        return d.run(handle->descriptor(), action, extra);
    };
    using yuzu::agent::FileWriteOp;
    using yuzu::shared::WriteOutcome;

    g_write_outcome = WriteOutcome::written;
    CHECK(run("write_content").rc == 0);
    CHECK(g_write_op == FileWriteOp::create_exclusive);
    CHECK(run("write_content", {{"overwrite", "false"}}).rc == 0);
    CHECK(g_write_op == FileWriteOp::create_exclusive);
    CHECK(run("write_content", {{"overwrite", "true"}}).rc == 0);
    CHECK(g_write_op == FileWriteOp::replace);

    g_write_outcome = WriteOutcome::exists;
    const auto refused = run("write_content");
    CHECK(refused.rc == 1);
    CHECK(refused.captured.find("error|") != std::string::npos);
    CHECK(refused.captured.find("status|ok") == std::string::npos);

    g_write_outcome = WriteOutcome::partial;
    const auto partial = run("append");
    CHECK(partial.rc == 1);
    CHECK(g_write_op == FileWriteOp::append);
    CHECK(partial.captured.find("error|partial") != std::string::npos);
    CHECK(partial.captured.find("bytes_appended|7") != std::string::npos);
    CHECK(partial.captured.find("status|ok") == std::string::npos);
}

TEST_CASE("files plugin: file_hash reads through the bounded chunk reads",
          "[agent][filesystem_plugin][file_hash]") {
    const auto plugin_path = find_filesystem_plugin();
    if (plugin_path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_hash_"};
    fs::create_directories(dir.path);
    const auto root = fs::canonical(dir.path); // the reads follow no link
    const auto file = root / "abc.txt";
    { std::ofstream(file, std::ios::binary) << "abc"; }
    const std::string path = file.generic_string();
    const std::string elsewhere = (root / "elsewhere").generic_string();

    const auto hash = [&](std::vector<YuzuParam> extra = {}) {
        extra.push_back({"path", path.c_str()});
        yuzu::agent::LocalDispatcher d;
        return d.run(handle->descriptor(), "file_hash", extra);
    };

    const auto real = hash();
    CHECK(real.rc == 0);
    CHECK(real.captured.find("hash|ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") !=
          std::string::npos);
    CHECK(real.captured.find("algorithm|sha256") != std::string::npos);
    CHECK(real.captured.find("size|3") != std::string::npos);

    g_chunk_calls = 0;
    yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_file_content_for_test(nullptr, false); }};
    yuzu::agent::detail::set_file_content_for_test(&busy_chunk, true);
    const auto busy = hash(); // answered: the file cannot be read now, and no call is pending
    CHECK(busy.rc == 1);
    CHECK(busy.captured.find("error|busy") != std::string::npos);
    CHECK(busy.result_status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(g_chunk_calls == 1);

    // Refused before any read: a second algorithm, and a path outside base_dir.
    const auto sha1 = hash({{"algorithm", "sha1"}});
    CHECK(sha1.rc == 1);
    CHECK(sha1.captured.find("error|unsupported algorithm: sha1") != std::string::npos);
    const auto outside = hash({{"base_dir", elsewhere.c_str()}});
    CHECK(outside.rc == 1);
    CHECK(outside.captured.find("error|base_dir_outside") != std::string::npos);
    for (const char* action : {"read", "search_content"}) {
        INFO(action);
        const std::array<YuzuParam, 3> params{
            {{"path", path.c_str()}, {"pattern", "abc"}, {"base_dir", elsewhere.c_str()}}};
        yuzu::agent::LocalDispatcher d;
        const auto r = d.run(handle->descriptor(), action, params);
        CHECK(r.rc == 1);
        CHECK(r.captured.find("error|base_dir_outside") != std::string::npos);
    }
    CHECK(g_chunk_calls == 1);
}

TEST_CASE("files plugin: replace lands by rename through the bounded write",
          "[agent][filesystem_plugin]") {
    auto handle = [&]() -> std::optional<yuzu::agent::PluginHandle> {
        auto path = find_filesystem_plugin();
        if (path.empty())
            return std::nullopt;
        auto h = yuzu::agent::PluginHandle::load(path);
        if (!h.has_value())
            return std::nullopt;
        return std::move(*h);
    }();
    if (!handle || !handle->descriptor()) {
        require_plugin_or_skip();
        return;
    }

    yuzu::test::TempDir dir{"yuzu_test_fs_replace_"};
    std::error_code ec;
    fs::create_directories(dir.path, ec); // TempDir only reserves the name
    REQUIRE_FALSE(ec);
    const auto root = fs::canonical(dir.path); // no link is followed to the file
    const auto file = root / "target.txt";
    {
        std::ofstream f(file, std::ios::binary);
        f << "hello world";
    }
    const auto legacy = root / "target.txt.yuzu_tmp";
    const std::string sentinel = "SENTINEL-DO-NOT-TOUCH";
    {
        std::ofstream f(legacy, std::ios::binary);
        f << sentinel;
    }
#ifndef _WIN32
    // Hold the OLD file open across the dispatch: a rename leaves the old inode
    // intact for its readers; an in-place truncate keeps the inode.
    struct stat before{};
    REQUIRE(::stat(file.c_str(), &before) == 0);
    const int old_fd = ::open(file.c_str(), O_RDONLY);
    REQUIRE(old_fd >= 0);
    yuzu::test::ScopeExit close_old{[&] { ::close(old_fd); }};
#endif

    const std::string path_str = file.string();
    const std::array<YuzuParam, 3> params{
        {{"path", path_str.c_str()}, {"search", "world"}, {"replacement", "yuzu"}}};
    yuzu::agent::LocalDispatcher dispatcher;
    auto r = dispatcher.run(handle->descriptor(), "replace", params);

    CHECK(r.rc == 0);
    CHECK(r.captured.find("replacements_made|1") != std::string::npos);
    CHECK(read_all(file) == "hello yuzu");

    // The fixed temp-like name is never opened or consumed.
    CHECK(read_all(legacy) == sentinel);

    // target + the untouched legacy-named bystander: no `.tmp.*` sibling survives.
    std::size_t entries = 0;
    for (const auto& e : fs::directory_iterator(root, ec)) {
        (void)e;
        ++entries;
    }
    CHECK(entries == 2);

#ifndef _WIN32
    struct stat after{};
    REQUIRE(::stat(file.c_str(), &after) == 0);
    CHECK(after.st_ino != before.st_ino);
    struct stat old_now{};
    REQUIRE(::fstat(old_fd, &old_now) == 0);
    CHECK(old_now.st_nlink == 0); // the old inode was unlinked by the rename, not rewritten
    std::string old_view;
    char buf[64];
    for (ssize_t n = ::read(old_fd, buf, sizeof buf); n > 0; n = ::read(old_fd, buf, sizeof buf))
        old_view.append(buf, static_cast<std::size_t>(n));
    CHECK(old_view == "hello world"); // wholly old -- never the replacement, never empty

    const mode_t u = ::umask(0);
    ::umask(u);
    struct stat st{};
    REQUIRE(::stat(file.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == (0666 & ~u));
#endif
}

// F9 (CWE-674): operator-pattern regex runs only on bounded subjects. An over-cap line is a typed
// `skipped|` row and a regex replace over an over-cap file is refused, never handed to the
// recursive libstdc++ executor (a long subject overflows the worker stack, uncatchable).
TEST_CASE("files plugin: regex content search and replace refuse an over-cap subject",
          "[agent][filesystem_plugin][regex_bound]") {
    auto path = find_filesystem_plugin();
    if (path.empty()) {
        require_plugin_or_skip();
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(path);
    REQUIRE(handle.has_value());

    yuzu::test::TempDir dir{"yuzu_test_fs_rx_"};
    fs::create_directories(dir.path);
    const auto file = fs::canonical(dir.path) / "big.txt"; // the reads follow no link
    {
        std::ofstream f(file, std::ios::binary);
        f << "xay aax\n" << std::string(200 * 1024, 'a') << "\nlast aaa\n";
    }
    const std::string path_str = file.string();
    yuzu::agent::LocalDispatcher dispatcher;

    {
        const std::array<YuzuParam, 3> params{
            {{"path", path_str.c_str()}, {"pattern", "a.*a"}, {"regex", "true"}}};
        auto r = dispatcher.run(handle->descriptor(), "search_content", params);
        CHECK(r.rc == 0);
        CHECK(r.captured.find("skipped|2|") != std::string::npos);
        CHECK(r.captured.find("match|1|xay aax") != std::string::npos);
        CHECK(r.captured.find("match|3|last aaa") != std::string::npos);
    }
    {
        const std::array<YuzuParam, 4> params{{{"path", path_str.c_str()},
                                               {"search", "a+"},
                                               {"replacement", "b"},
                                               {"regex", "true"}}};
        auto r = dispatcher.run(handle->descriptor(), "replace", params);
        CHECK(r.rc == 1);
        CHECK(r.captured.find("regex replace refused") != std::string::npos);
        CHECK(read_all(file).size() > 200 * 1024); // file untouched
    }
}
