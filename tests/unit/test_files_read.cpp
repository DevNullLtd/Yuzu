/**
 * test_files_read.cpp — Unit tests for files plugin read action
 *
 * The line splitting and the read action through the built plugin, plus a copy of
 * the path validation the other path actions apply.
 */

#include "files_dispatcher_test_support.hpp"
#include "local_dispatcher.hpp"
#include "test_helpers.hpp"

#include <file_content_stream.hpp>

#include <catch2/catch_test_macros.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
namespace fsd = yuzu::test::filesystem_dispatcher_support;

namespace {

// Replicate the validate_path logic from the plugin for testing
std::string validate_path(std::string_view raw_path, std::string_view base_dir) {
    if (raw_path.empty())
        return {};

    std::error_code ec;
    std::string path_str{raw_path};

    if (!fs::exists(path_str, ec))
        return {};

    auto canonical = fs::canonical(path_str, ec);
    if (ec)
        return {};

    if (!base_dir.empty()) {
        auto canonical_base = fs::canonical(std::string{base_dir}, ec);
        if (ec)
            return {};

        auto canon_str = canonical.string();
        auto base_str = canonical_base.string();

        if (canon_str.size() < base_str.size() ||
            canon_str.compare(0, base_str.size(), base_str) != 0) {
            return {};
        }
        if (canon_str.size() > base_str.size() && canon_str[base_str.size()] != '/' &&
            canon_str[base_str.size()] != '\\') {
            return {};
        }
    }

    return canonical.string();
}

// Every fixture below lives under ONE process-salted base dir — same
// rationale as test_files_actions.cpp: the fixed literal names stay,
// but concurrent CI jobs on a shared-identity box no longer collide (#1883).
// NOTE for "validate_path outside base_dir": TempFile and TempDir become
// SIBLINGS under this base, which the canonical-prefix check still correctly
// rejects — do not nest the file inside the dir (or make the base the dir).
const fs::path& read_base() {
    static yuzu::test::TempDir base{"yuzu_test_read-"};
    static const bool created = [] {
        std::error_code ec;
        fs::create_directories(base.path, ec);
        return fs::exists(base.path);
    }();
    // Fail loudly if the base could not be created (gov safe-2).
    REQUIRE(created);
    return base.path;
}

struct TempFile {
    fs::path path;

    explicit TempFile(const std::string& content = "",
                      const std::string& name = "yuzu_test_read.txt") {
        path = read_base() / name;
        std::ofstream f(path);
        f << content;
    }

    ~TempFile() {
        std::error_code ec;
        fs::remove(path, ec);
    }
};

struct TempDir {
    fs::path path;

    explicit TempDir(const std::string& name = "yuzu_test_read_dir") {
        path = read_base() / name;
        std::error_code ec;
        fs::create_directories(path, ec);
    }

    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

} // namespace

// ── Path validation ────────────────────────────────────────────────────────

TEST_CASE("FilesystemRead: validate_path empty", "[filesystem][read]") {
    CHECK(validate_path("", "").empty());
}

TEST_CASE("FilesystemRead: validate_path nonexistent", "[filesystem][read]") {
    CHECK(validate_path("/nonexistent/path/foo.txt", "").empty());
}

TEST_CASE("FilesystemRead: validate_path existing file", "[filesystem][read]") {
    TempFile tf("hello");
    auto result = validate_path(tf.path.string(), "");
    CHECK(!result.empty());
}

TEST_CASE("FilesystemRead: validate_path within base_dir", "[filesystem][read]") {
    TempDir td;
    fs::path file = td.path / "test.txt";
    {
        std::ofstream f(file);
        f << "test";
    }

    auto result = validate_path(file.string(), td.path.string());
    CHECK(!result.empty());

    std::error_code ec;
    fs::remove(file, ec);
}

TEST_CASE("FilesystemRead: validate_path outside base_dir", "[filesystem][read]") {
    TempDir td("yuzu_test_base");
    TempFile tf("content", "yuzu_test_outside.txt");

    auto result = validate_path(tf.path.string(), td.path.string());
    CHECK(result.empty());
}

// ── Read parameter validation ──────────────────────────────────────────────

// ── The read action ────────────────────────────────────────────────────────

TEST_CASE("feed_lines gives the lines std::getline gives, wherever the pieces are cut", "[filesystem][read]") {
    for (const std::string_view text : {"", "\n", "a", "a\nb", "a\nb\n", "a\r\n\r\nbcd"}) {
        std::vector<std::string> want;
        std::istringstream in{std::string{text}};
        for (std::string line; std::getline(in, line);)
            want.push_back(line);
        for (std::size_t step = 1; step <= 4; ++step) {
            std::vector<std::string> got;
            std::string carry;
            for (std::size_t at = 0; at < text.size(); at += step)
                yuzu::shared::fs_read::feed_lines(carry, text.substr(at, step),
                                                  [&](std::string_view line) { got.emplace_back(line); });
            if (!carry.empty())
                got.push_back(carry);
            CHECK(got == want);
        }
    }
}

TEST_CASE("files plugin: read pages through a file by line and refuses a binary one",
          "[filesystem][read][filesystem_plugin]") {
    auto plugin = fsd::load_or_fail();
    if (!plugin)
        return;
    const fsd::Tree t; // canonical: the reads follow no link
    const std::string text = t.write("lines.txt", "one\r\ntwo\nthree").string();
    const std::string empty = t.write("empty.txt", "").string();
    const std::string binary = t.write("binary.bin", std::string_view{"a\0b\n", 4}).string();

    const auto read = [&](const std::string& path, std::vector<YuzuParam> params = {}) {
        params.push_back({"path", path.c_str()});
        yuzu::agent::LocalDispatcher d;
        return d.run(plugin->descriptor, "read", params);
    };
    using Rows = std::vector<std::string>;

    const auto whole = read(text);
    CHECK(whole.rc == 0);
    CHECK(fsd::captured_rows(whole.captured) ==
          Rows{"line|1|one", "line|2|two", "line|3|three", "total_lines|3", "file_size|14"});
    CHECK(fsd::captured_rows(read(text, {{"offset", "2"}, {"limit", "1"}}).captured) ==
          Rows{"line|2|two", "total_lines|3", "file_size|14"});
    CHECK(fsd::captured_rows(read(empty).captured) == Rows{"total_lines|0", "file_size|0"});

    const auto refused = read(binary);
    CHECK(refused.rc == 1);
    CHECK(fsd::captured_rows(refused.captured) == Rows{"error|file appears to be binary"});
}

TEST_CASE("files plugin: search_content reports the matching lines and stops at max_matches",
          "[filesystem][read][filesystem_plugin]") {
    auto plugin = fsd::load_or_fail();
    if (!plugin)
        return;
    const fsd::Tree t;
    const std::string path = t.write("hay.txt", "needle\r\nA Needle\nhay\nneedle").string();

    const auto search = [&](std::vector<YuzuParam> params) {
        params.push_back({"path", path.c_str()});
        yuzu::agent::LocalDispatcher d;
        const auto r = d.run(plugin->descriptor, "search_content", params);
        CHECK(r.rc == 0);
        return fsd::captured_rows(r.captured);
    };
    using Rows = std::vector<std::string>;

    CHECK(search({{"pattern", "needle"}}) == Rows{"match|1|needle", "match|4|needle", "total_matches|2"});
    CHECK(search({{"pattern", "NEEDLE"}, {"case_sensitive", "false"}, {"max_matches", "2"}}) ==
          Rows{"match|1|needle", "match|2|A Needle", "total_matches|2"});
    CHECK(search({{"pattern", "^A N"}, {"regex", "true"}}) == Rows{"match|2|A Needle", "total_matches|1"});
}
