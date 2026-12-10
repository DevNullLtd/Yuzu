// #8731: the per-walk cache the filesystem plugin's reserved-path decision uses. These cases pin the
// COST (how often the reserved set is resolved and the reserved trees scanned across many decisions)
// and the FRESHNESS (a reserved entry created, or a symlink planted, after the walk began is seen).
// POSIX only: on Windows the cache answers "not usable" and the plugin runs the full decision.

#include <catch2/catch_test_macros.hpp>

#include "filesystem_reserved_walk_cache.hpp"
#include "test_helpers.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <unistd.h>

namespace fs = std::filesystem;
namespace rsv = yuzu::filesystem::reserved;

namespace {

void touch(const fs::path& p, const std::string& body = "x") {
    std::ofstream(p) << body;
}

void settle() { // longer than the kernel's coarse timestamp tick
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
}

// The same shape the plugin's resolver has: leaves the list as it is (nothing here is a link).
bool identity_resolver(std::vector<std::string>&) { return true; }

} // namespace

TEST_CASE("walk cache: the reserved set is resolved once across many decisions (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path dir = fs::weakly_canonical(tmp.path) / "data";
    fs::create_directories(dir);
    touch(dir / "key.pem");
    rsv::Set set;
    set.dirs = {(fs::weakly_canonical(tmp.path) / "data").string()};
    set.files = {(dir / "key.pem").string(), (fs::weakly_canonical(tmp.path) / "absent.log").string()};

    rsv::WalkCache wc;
    int resolver_calls = 0;
    auto resolver = [&](std::vector<std::string>& v) {
        ++resolver_calls;
        return identity_resolver(v);
    };
    constexpr int kDecisions = 500;
    for (int i = 0; i < kDecisions; ++i) {
        const auto* r = wc.lookup(set, resolver);
        REQUIRE(r != nullptr);
        REQUIRE_FALSE(r->refused);
    }
    // One resolution per list (files, dirs), not one per decision.
    CHECK(wc.resolves() == 1);
    CHECK(resolver_calls == 2);
}

TEST_CASE("walk cache: a reserved file that appears after the first decision is seen (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path root = fs::weakly_canonical(tmp.path);
    rsv::Set set;
    set.dirs = {(root / "data").string()};
    set.files = {(root / "later.key").string()}; // does not exist yet: compared by string only

    rsv::WalkCache wc;
    const auto* before = wc.lookup(set, identity_resolver);
    REQUIRE(before != nullptr);
    REQUIRE(before->file_ids.size() == 1);
    CHECK_FALSE(before->file_ids[0].has_value());
    CHECK(wc.resolves() == 1);

    touch(root / "later.key"); // created mid-walk
    const auto* after = wc.lookup(set, identity_resolver);
    REQUIRE(after != nullptr);
    CHECK(wc.resolves() == 2); // re-resolved, not served stale
    REQUIRE(after->file_ids.size() == 1);
    CHECK(after->file_ids[0].has_value()); // and its identity is now known
}

TEST_CASE("walk cache: a symlink planted at an absent reserved name is seen (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path root = fs::weakly_canonical(tmp.path);
    touch(root / "target.txt");
    rsv::Set set;
    set.files = {(root / "planted.key").string()};
    set.dirs = {(root / "data").string()};

    rsv::WalkCache wc;
    REQUIRE(wc.lookup(set, identity_resolver) != nullptr);
    const auto before = wc.resolves();
    fs::create_symlink(root / "target.txt", root / "planted.key");
    REQUIRE(wc.lookup(set, identity_resolver) != nullptr);
    CHECK(wc.resolves() == before + 1);
}

TEST_CASE("walk cache: an ancestor redirected to a symlink re-resolves the reserved set (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path root = fs::weakly_canonical(tmp.path);
    fs::create_directories(root / "real" / "sub");
    fs::create_directories(root / "other" / "sub");
    rsv::Set set;
    set.dirs = {(root / "link" / "sub").string()}; // `link` does not exist yet
    rsv::WalkCache wc;
    REQUIRE(wc.lookup(set, identity_resolver) != nullptr);
    const auto before = wc.resolves();
    fs::create_directory_symlink(root / "other", root / "link");
    REQUIRE(wc.lookup(set, identity_resolver) != nullptr);
    CHECK(wc.resolves() == before + 1);
}

TEST_CASE("walk cache: a resolver failure is remembered as a refusal, not retried per entry (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    rsv::Set set;
    set.dirs = {(fs::weakly_canonical(tmp.path) / "data").string()};
    rsv::WalkCache wc;
    int calls = 0;
    auto failing = [&](std::vector<std::string>&) { ++calls; return false; };
    for (int i = 0; i < 20; ++i) {
        const auto* r = wc.lookup(set, failing);
        REQUIRE(r != nullptr);
        CHECK(r->refused);
    }
    CHECK(calls == 1); // the first list failed and the second was not tried
}

TEST_CASE("walk cache: the hard-link scan runs once per walk, and again when the reserved tree changes (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path root = fs::weakly_canonical(tmp.path);
    const fs::path data = root / "data";
    fs::create_directories(data / "inner");
    for (int i = 0; i < 40; ++i)
        touch(data / ("f" + std::to_string(i)));
    touch(data / "inner" / "deep");
    rsv::Set set;
    set.dirs = {data.string()};
    settle(); // the fixture is older than the (zero) racy window below

    rsv::WalkCache wc(std::chrono::nanoseconds{0});
    const auto* r = wc.lookup(set, identity_resolver);
    REQUIRE(r != nullptr);
    auto lister = [](const fs::path& d, std::vector<rsv::ObjId>& ids, std::vector<rsv::DirStamp>& stamps,
                     std::size_t& entries) {
        if (auto s = rsv::dir_stamp(d))
            stamps.push_back(*s);
        for (auto it = fs::recursive_directory_iterator(d); it != fs::recursive_directory_iterator(); ++it) {
            ++entries;
            if (it->is_directory()) {
                if (auto s = rsv::dir_stamp(it->path()))
                    stamps.push_back(*s);
            } else if (it->is_regular_file()) {
                ids.push_back(rsv::stat_id(it->path()).id);
            }
        }
        return true;
    };
    constexpr int kCandidates = 300;
    for (int i = 0; i < kCandidates; ++i) {
        const auto* idx = wc.link_index(*r, lister);
        REQUIRE(idx != nullptr);
        REQUIRE_FALSE(idx->refuse);
    }
    CHECK(wc.scans() == 1); // not 300 scans of 42 entries

    // A hard link created inside the reserved tree after the scan is seen.
    touch(root / "outside.txt");
    settle();
    fs::create_hard_link(root / "outside.txt", data / "inner" / "alias");
    const auto* again = wc.link_index(*r, lister);
    REQUIRE(again != nullptr);
    CHECK(wc.scans() == 2);
    CHECK(again->contains(rsv::stat_id(root / "outside.txt").id));
}

TEST_CASE("walk cache: a scan over the entry cap refuses and is never reused (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path data = fs::weakly_canonical(tmp.path) / "data";
    fs::create_directories(data);
    rsv::Set set;
    set.dirs = {data.string()};
    rsv::WalkCache wc(std::chrono::nanoseconds{0});
    const auto* r = wc.lookup(set, identity_resolver);
    REQUIRE(r != nullptr);
    auto over = [](const fs::path&, std::vector<rsv::ObjId>&, std::vector<rsv::DirStamp>&, std::size_t& entries) {
        entries = rsv::kMaxLinkScanEntries + 1;
        return true;
    };
    for (int i = 0; i < 3; ++i) {
        const auto* idx = wc.link_index(*r, over);
        REQUIRE(idx != nullptr);
        CHECK(idx->refuse);
    }
    CHECK(wc.scans() == 3); // a refusal is recomputed every time, never cached
}

#endif // !_WIN32
