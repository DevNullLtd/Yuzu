/**
 * test_files_content_swap.cpp -- the two hash actions and the six write actions of the files plugin
 * against a path swapped under them, over a salted temp tree and the real bounded chunk reader and write
 * function: find_by_hash's digest (search_digest, held to the identity the listing gave), file_hash and
 * the writes through the built plugin. The file outside the tree is never hashed or written through a
 * swapped path. The write swaps run in the write function's setup hook, after every check of the action
 * and before the worker opens anything.
 */
#include <catch2/catch_test_macros.hpp>

#include "files_dispatcher_test_support.hpp"
#include "file_search_os.hpp" // search_digest
#include "local_dispatcher.hpp"

#include <yuzu/agent/file_content_read.hpp>
#include <yuzu/agent/file_content_write.hpp>

#ifdef _WIN32
#include <fs_walk_win.hpp>
#else
#include <sys/stat.h>
#endif

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <system_error>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace fr = yuzu::shared::fs_read;
namespace sup = yuzu::test::filesystem_dispatcher_support;
using yuzu::file_search::DigestFacts;

/// A path as the chunk reader takes it: the walker's form (`/` separated; `X:/...` as WTF-8 on Windows).
std::string walk_of(const fs::path& p) {
#ifdef _WIN32
    return yuzu::shared::fs_walk::walk_path_from_native(yuzu::shared::fs_walk::wtf8_from_utf16(p.generic_u16string()));
#else
    return p.string();
#endif
}

fr::Chunk first_chunk(const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
    return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes,
                                                                      yuzu::agent::kFileContentDeadline));
}

/// The identity a listing of `p` gives: what the reader stamps on the file now at that path.
yuzu::shared::file_search::FileIdentity listed_identity(const fs::path& p) {
    const auto c = first_chunk(walk_of(p), 0, 1);
    REQUIRE(c.status == fr::ReadStatus::ok);
    return {c.stamp.dev, c.stamp.id};
}

/// The digest a search takes of the file at `p`, held to `listed`.
DigestFacts digest(const fs::path& p, yuzu::shared::file_search::FileIdentity listed) {
    const std::string path = walk_of(p);
    return yuzu::file_search::search_digest(
        path, listed, [](const std::string&) { return false; }, [] { return false; },
        [&](std::uint64_t offset, std::size_t max_bytes) {
            return yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes,
                                                        yuzu::agent::kFileContentDeadline);
        });
}

/// file_hash of `p` through the built plugin: a refusal (rc 1 and no hash row) is what every swap below must give.
void check_file_hash_refuses(const fs::path& p) {
    auto plugin = sup::load_or_fail();
    if (!plugin)
        return;
    const std::string path = p.generic_string();
    const std::array<YuzuParam, 1> params{{{"path", path.c_str()}}};
    yuzu::agent::LocalDispatcher d;
    const auto r = d.run(plugin->descriptor, "file_hash", params);
    CHECK(r.rc == 1);
    CHECK(r.captured.find("hash|") == std::string::npos);
}

/// A tree with `a/f` inside and `outside/f`, the file no swap may get hashed.
struct Swap {
    sup::Tree tree;
    fs::path dir;
    fs::path file;
    fs::path outside;
    Swap() {
        file = tree.write("a/f", "the listed content");
        dir = file.parent_path();
        outside = tree.write("outside/f", "the outside content").parent_path();
    }
    /// Puts a link (a junction on Windows) to `outside` where the directory `a` was.
    void link_dir_to_outside() const {
        fs::rename(dir, tree.root / "a.orig");
#ifdef _WIN32
        REQUIRE(sup::create_junction(dir, outside));
#else
        fs::create_directory_symlink(outside, dir);
#endif
    }
};

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// The setup hook has no captures: the tree it swaps in just before the worker opens the parent.
const Swap* g_swap = nullptr;

} // namespace

TEST_CASE("files content swap: an ancestor replaced by a directory holding a same-named file is changed",
          "[agent][filesystem_plugin][files_swap]") {
    const Swap s;
    const auto listed = listed_identity(s.file);
    REQUIRE(digest(s.file, listed).digest.read.end == fr::StreamEnd::ok);

    fs::rename(s.dir, s.tree.root / "a.orig");
    s.tree.write("a/f", "a different file");
    CHECK(digest(s.file, listed).digest.read.end == fr::StreamEnd::changed);
    // A zero listed identity is unknown: it compares nothing.
    CHECK(digest(s.file, {}).digest.read.end == fr::StreamEnd::ok);
}

TEST_CASE("files content swap: an ancestor replaced by a link is refused",
          "[agent][filesystem_plugin][files_swap]") {
    const Swap s;
    const auto listed = listed_identity(s.file);
    s.link_dir_to_outside();
    for (const auto& identity : {listed, yuzu::shared::file_search::FileIdentity{}}) {
        const auto d = digest(s.file, identity);
        CHECK(d.digest.read.end != fr::StreamEnd::ok);
        CHECK(d.digest.read.bytes == 0);
    }
    check_file_hash_refuses(s.file);
}

#ifndef _WIN32
TEST_CASE("files content swap: a leaf replaced by a link or a FIFO is refused without a read",
          "[agent][filesystem_plugin][files_swap]") {
    const Swap s;
    const auto listed = listed_identity(s.file);

    fs::remove(s.file);
    fs::create_symlink(s.outside / "f", s.file);
    const auto link = digest(s.file, listed).digest.read;
    CHECK(link.end == fr::StreamEnd::unreadable);
    CHECK(link.cause == fr::ReadStatus::link);
    CHECK(link.bytes == 0);
    check_file_hash_refuses(s.file);

    // A FIFO has no writer: an open that waited for one would never come back.
    fs::remove(s.file);
    REQUIRE(::mkfifo(s.file.c_str(), 0600) == 0);
    const auto fifo = digest(s.file, listed).digest.read;
    CHECK(fifo.end == fr::StreamEnd::unreadable);
    CHECK(fifo.cause == fr::ReadStatus::not_regular);
    check_file_hash_refuses(s.file);
}
#endif

TEST_CASE("files content swap: a write whose parent becomes a link before the worker opens it leaves the outside "
          "file alone",
          "[agent][filesystem_plugin][files_swap]") {
    auto plugin = sup::load_or_fail();
    if (!plugin)
        return;
    yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_file_write_setup_for_test(nullptr); }};
    for (const char* action :
         {"replace", "delete_lines", "write_content", "append", "create_temp", "create_temp_dir"}) {
        INFO(action);
        const Swap s;
        const std::string dir = s.dir.generic_string();
        const std::string file = s.file.generic_string();
        const bool temp = std::string_view{action}.starts_with("create_temp");
        std::vector<YuzuParam> params{{temp ? "directory" : "path", temp ? dir.c_str() : file.c_str()}};
        if (std::string_view{action} == "replace")
            params.insert(params.end(), {{"search", "listed"}, {"replacement", "x"}});
        else if (std::string_view{action} == "delete_lines")
            params.insert(params.end(), {{"start_line", "1"}, {"end_line", "1"}});
        else if (!temp)
            params.insert(params.end(), {{"content", "EVIL"}, {"overwrite", "true"}});

        g_swap = &s;
        yuzu::agent::detail::set_file_write_setup_for_test(
            [](std::chrono::steady_clock::time_point&) { g_swap->link_dir_to_outside(); });
        yuzu::agent::LocalDispatcher d;
        const auto r = d.run(plugin->descriptor, action, params);
        CHECK(r.rc == 1);
        CHECK(r.captured.find("error|link") != std::string::npos);
        CHECK(fs::exists(s.tree.root / "a.orig")); // the swap happened
        CHECK(read_all(s.outside / "f") == "the outside content");
        CHECK(std::distance(fs::directory_iterator(s.outside), fs::directory_iterator{}) == 1);
        CHECK(read_all(s.tree.root / "a.orig" / "f") == "the listed content");
    }
}

TEST_CASE("files content swap: a target replaced after the read answers target_changed",
          "[agent][filesystem_plugin][files_swap]") {
    auto plugin = sup::load_or_fail();
    if (!plugin)
        return;
    yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_file_write_setup_for_test(nullptr); }};
    const Swap s;
    const std::string file = s.file.generic_string();
    g_swap = &s;
    yuzu::agent::detail::set_file_write_setup_for_test([](std::chrono::steady_clock::time_point&) {
        const fs::path other = g_swap->tree.write("other", "someone else's listed content");
        fs::rename(other, g_swap->file);
    });
    const std::array<YuzuParam, 3> params{
        {{"path", file.c_str()}, {"search", "listed"}, {"replacement", "x"}}};
    yuzu::agent::LocalDispatcher d;
    const auto r = d.run(plugin->descriptor, "replace", params);
    CHECK(r.rc == 1);
    CHECK(r.captured.find("error|target_changed") != std::string::npos);
    CHECK(read_all(s.file) == "someone else's listed content");
    CHECK(std::distance(fs::directory_iterator(s.dir), fs::directory_iterator{}) == 1); // no temp
}
