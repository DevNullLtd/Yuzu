// #8731: the per-walk cache the filesystem plugin's reserved-path decision uses. These cases pin
// the COST (how often the reserved set is resolved and the reserved trees scanned across many
// decisions) and the FRESHNESS (a reserved entry created, or a symlink planted, after the walk
// began is seen). POSIX only: on Windows the cache answers "not usable" and the plugin runs the
// full decision.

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
bool identity_resolver(std::vector<std::string>&) {
    return true;
}

// The plugin's own shape: every entry becomes its canonical spelling. A case with a link on the
// path must use this one: the cache checks the resolver's answer against the spelling its print
// observed.
bool canon_resolver(std::vector<std::string>& v) {
    for (auto& s : v) {
        std::error_code ec;
        const auto c = fs::weakly_canonical(fs::path{s}, ec);
        if (ec)
            return false;
        s = c.string();
    }
    return true;
}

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
    set.files = {(dir / "key.pem").string(),
                 (fs::weakly_canonical(tmp.path) / "absent.log").string()};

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
    REQUIRE(wc.lookup(set, canon_resolver) != nullptr);
    const auto before = wc.resolves();
    fs::create_symlink(root / "target.txt", root / "planted.key");
    REQUIRE(wc.lookup(set, canon_resolver) != nullptr);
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
    REQUIRE(wc.lookup(set, canon_resolver) != nullptr);
    const auto before = wc.resolves();
    fs::create_directory_symlink(root / "other", root / "link");
    REQUIRE(wc.lookup(set, canon_resolver) != nullptr);
    CHECK(wc.resolves() == before + 1);
}

TEST_CASE("walk cache: a resolver failure refuses but is never cached (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    rsv::Set set;
    set.dirs = {(fs::weakly_canonical(tmp.path) / "data").string()};
    rsv::WalkCache wc;
    int calls = 0;
    auto failing = [&](std::vector<std::string>&) {
        ++calls;
        return false;
    };
    for (int i = 0; i < 5; ++i) {
        const auto* r = wc.lookup(set, failing);
        REQUIRE(r != nullptr);
        CHECK(r->refused);
    }
    CHECK(calls ==
          5); // each decision resolves again: a transient error must not refuse the whole walk
    // and a later success is served, then cached.
    const auto* ok = wc.lookup(set, identity_resolver);
    REQUIRE(ok != nullptr);
    CHECK_FALSE(ok->refused);
}

TEST_CASE("walk cache: a dangling symlink at a reserved name is never cached (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path root = fs::weakly_canonical(tmp.path);
    fs::create_symlink(root / "gone", root / "dangling.key"); // target absent
    rsv::Set set;
    set.files = {(root / "dangling.key").string()};
    set.dirs = {(root / "data").string()};
    rsv::WalkCache wc;
    int calls = 0;
    auto counting = [&](std::vector<std::string>& v) {
        ++calls;
        return identity_resolver(v);
    };
    // No fingerprint can stand for a dangling chain, so the cache steps aside (nullptr: the plugin
    // runs the full decision) on every call rather than serving a stale resolution.
    for (int i = 0; i < 3; ++i)
        CHECK(wc.lookup(set, counting) == nullptr);
    CHECK(calls == 0);
}

TEST_CASE("walk cache: an unreadable ancestor of a reserved path falls back, never caches (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    if (::geteuid() == 0)
        SKIP("running as root: chmod does not hide a directory from root");
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path / "locked" / "inner");
    const fs::path root = fs::weakly_canonical(tmp.path);
    rsv::Set set;
    set.dirs = {(root / "locked" / "inner").string()};
    fs::permissions(root / "locked", fs::perms::none);
    rsv::WalkCache wc;
    const auto* r = wc.lookup(set, identity_resolver);
    fs::permissions(root / "locked", fs::perms::owner_all); // so TempDir can clean up
    CHECK(r == nullptr);
}

TEST_CASE(
    "walk cache: a freshly touched reserved tree is never trusted inside the racy window (#8731)",
    "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path data = fs::weakly_canonical(tmp.path) / "data";
    fs::create_directories(data);
    touch(data / "f");
    rsv::Set set;
    set.dirs = {data.string()};
    rsv::WalkCache wc(
        std::chrono::hours(1)); // a window no runner stall can outlast: the fixture is "just now"
    const auto* r = wc.lookup(set, identity_resolver);
    REQUIRE(r != nullptr);
    auto lister = [](const fs::path& d, std::vector<rsv::ObjId>& ids,
                     std::vector<rsv::DirStamp>& stamps, std::size_t& entries, bool&) {
        if (auto st = rsv::dir_stamp(d))
            stamps.push_back(*st);
        for (const auto& e : fs::directory_iterator(d)) {
            ++entries;
            ids.push_back(rsv::stat_id(e.path()).id);
        }
        return true;
    };
    for (int i = 0; i < 3; ++i)
        REQUIRE(wc.link_index(*r, lister) != nullptr);
    CHECK(wc.scans() == 3); // racy: rescanned every time, never served from the index
}

TEST_CASE("walk cache: an index that lists a symlink, or has aged out, is rebuilt (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_"};
    fs::create_directories(tmp.path);
    const fs::path data = fs::weakly_canonical(tmp.path) / "data";
    fs::create_directories(data);
    touch(data / "f");
    rsv::Set set;
    set.dirs = {data.string()};
    settle();
    auto make_lister = [](bool report_symlink) {
        return [report_symlink](const fs::path& d, std::vector<rsv::ObjId>& ids,
                                std::vector<rsv::DirStamp>& stamps, std::size_t& entries,
                                bool& cacheable) {
            if (auto st = rsv::dir_stamp(d))
                stamps.push_back(*st);
            for (const auto& e : fs::directory_iterator(d)) {
                ++entries;
                ids.push_back(rsv::stat_id(e.path()).id);
            }
            if (report_symlink)
                cacheable = false;
            return true;
        };
    };
    {
        rsv::WalkCache wc(std::chrono::nanoseconds{0}, std::chrono::hours(1));
        const auto* r = wc.lookup(set, identity_resolver);
        REQUIRE(r != nullptr);
        auto l = make_lister(true);
        for (int i = 0; i < 3; ++i)
            REQUIRE(wc.link_index(*r, l) != nullptr);
        CHECK(wc.scans() == 3); // a listed symlink: target can move with no stamp changing
    }
    {
        rsv::WalkCache wc(std::chrono::nanoseconds{0}, std::chrono::nanoseconds{0}); // zero max age
        const auto* r = wc.lookup(set, identity_resolver);
        REQUIRE(r != nullptr);
        auto l = make_lister(false);
        for (int i = 0; i < 3; ++i)
            REQUIRE(wc.link_index(*r, l) != nullptr);
        CHECK(wc.scans() == 3); // aged out on the monotonic clock
    }
}

TEST_CASE("walk cache: the hard-link scan runs once per walk, and again when the reserved tree "
          "changes (#8731)",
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

    rsv::WalkCache wc(std::chrono::nanoseconds{0}, std::chrono::hours(1));
    const auto* r = wc.lookup(set, identity_resolver);
    REQUIRE(r != nullptr);
    auto lister = [](const fs::path& d, std::vector<rsv::ObjId>& ids,
                     std::vector<rsv::DirStamp>& stamps, std::size_t& entries, bool&) {
        if (auto s = rsv::dir_stamp(d))
            stamps.push_back(*s);
        for (auto it = fs::recursive_directory_iterator(d);
             it != fs::recursive_directory_iterator(); ++it) {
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
    rsv::WalkCache wc(std::chrono::nanoseconds{0}, std::chrono::hours(1));
    const auto* r = wc.lookup(set, identity_resolver);
    REQUIRE(r != nullptr);
    auto over = [](const fs::path&, std::vector<rsv::ObjId>&, std::vector<rsv::DirStamp>&,
                   std::size_t& entries, bool&) {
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

// Review of #10083 (blocking): an ancestor renamed away and replaced by a symlink leaves the
// reserved FILE's own (dev, ino) unchanged, but the file now lives under a new real path, so a
// rotated sibling of it is reserved under that path. The cache must re-resolve, not keep the old
// spelling.
TEST_CASE(
    "walk cache: an ancestor swapped for a symlink re-resolves a present reserved file (#8731)",
    "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_anc_"};
    const fs::path base = fs::weakly_canonical(tmp.path.parent_path()) / tmp.path.filename();
    fs::create_directories(base / "outside" / "a");
    fs::create_directories(base / "walk");
    touch(base / "outside" / "a" / "agent.log");
    rsv::Set set;
    set.files = {(base / "outside" / "a" / "agent.log").string()};

    rsv::WalkCache wc;
    const auto* r1 = wc.lookup(set, canon_resolver);
    REQUIRE(r1 != nullptr);
    REQUIRE(r1->resolved.files.size() == 1);
    CHECK(r1->resolved.files[0] == (base / "outside" / "a" / "agent.log").string());
    CHECK(wc.resolves() == 1);

    settle();
    fs::rename(base / "outside" / "a", base / "walk" / "b");
    fs::create_directory_symlink(base / "walk" / "b", base / "outside" / "a");

    const auto* r2 = wc.lookup(set, canon_resolver);
    REQUIRE(r2 != nullptr);
    REQUIRE(r2->resolved.files.size() == 1);
    CHECK(wc.resolves() == 2);
    CHECK(r2->resolved.files[0] == (base / "walk" / "b" / "agent.log").string());
}

TEST_CASE("walk cache: an absent reserved path re-resolves when a far ancestor is swapped (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_anc2_"};
    const fs::path base = fs::weakly_canonical(tmp.path.parent_path()) / tmp.path.filename();
    fs::create_directories(base / "outside" / "a" / "sub");
    fs::create_directories(base / "walk");
    rsv::Set set;
    set.files = {(base / "outside" / "a" / "sub" / "agent.log").string()}; // does not exist yet

    rsv::WalkCache wc;
    REQUIRE(wc.lookup(set, canon_resolver) != nullptr);
    CHECK(wc.resolves() == 1);
    fs::rename(base / "outside" / "a", base / "walk" / "b");
    fs::create_directory_symlink(base / "walk" / "b", base / "outside" / "a");
    const auto* r = wc.lookup(set, canon_resolver);
    REQUIRE(r != nullptr);
    CHECK(wc.resolves() == 2);
    CHECK(r->resolved.files[0] == (base / "walk" / "b" / "sub" / "agent.log").string());
}

TEST_CASE("walk cache: a retargeted symlink and a replaced reserved file are seen (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_re_"};
    const fs::path base = fs::weakly_canonical(tmp.path.parent_path()) / tmp.path.filename();
    fs::create_directories(base);
    touch(base / "one.log");
    touch(base / "two.log");
    fs::create_symlink(base / "one.log", base / "link.log");
    rsv::Set set;
    set.files = {(base / "link.log").string()};

    rsv::WalkCache wc;
    const auto* r1 = wc.lookup(set, canon_resolver);
    REQUIRE(r1 != nullptr);
    CHECK(r1->resolved.files[0] == (base / "one.log").string());
    fs::remove(base / "link.log");
    fs::create_symlink(base / "two.log", base / "link.log");
    const auto* r2 = wc.lookup(set, canon_resolver);
    REQUIRE(r2 != nullptr);
    CHECK(wc.resolves() == 2);
    CHECK(r2->resolved.files[0] == (base / "two.log").string());

    // A reserved regular file replaced by another object at the same name: new identity, new
    // answer.
    rsv::Set set2;
    set2.files = {(base / "one.log").string()};
    rsv::WalkCache wc2;
    const auto* a = wc2.lookup(set2, canon_resolver);
    REQUIRE(a != nullptr);
    const auto id_before = a->file_ids[0];
    touch(base / "new.log", "different object"); // both exist at once: the inode cannot be reused
    fs::rename(base / "new.log", base / "one.log");
    const auto* b = wc2.lookup(set2, canon_resolver);
    REQUIRE(b != nullptr);
    CHECK(wc2.resolves() == 2);
    REQUIRE(b->file_ids[0].has_value());
    REQUIRE(id_before.has_value());
    CHECK_FALSE(*b->file_ids[0] == *id_before);
}

// Gate 8 (#8731): the same swap, one link away. The reserved path is a symlink; the directory its
// TARGET lives under is swapped for a link. The link text and the followed identity do not change.
TEST_CASE("walk cache: swapping an ancestor of a reserved symlink's target re-resolves (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_anc3_"};
    const fs::path base = fs::weakly_canonical(tmp.path.parent_path()) / tmp.path.filename();
    fs::create_directories(base / "real" / "a");
    fs::create_directories(base / "etc");
    touch(base / "real" / "a" / "agent.log");
    fs::create_symlink(base / "real" / "a" / "agent.log", base / "etc" / "agent.log");
    rsv::Set set;
    set.files = {(base / "etc" / "agent.log").string()};

    rsv::WalkCache wc;
    const auto* r1 = wc.lookup(set, canon_resolver);
    REQUIRE(r1 != nullptr);
    CHECK(r1->resolved.files[0] == (base / "real" / "a" / "agent.log").string());
    fs::rename(base / "real" / "a", base / "other");
    fs::create_directory_symlink(base / "other", base / "real" / "a");
    const auto* r2 = wc.lookup(set, canon_resolver);
    REQUIRE(r2 != nullptr);
    CHECK(wc.resolves() == 2);
    CHECK(r2->resolved.files[0] == (base / "other" / "agent.log").string());
}

// The print is taken BEFORE the resolver runs. A link retargeted and
// restored around the resolve leaves the next print equal to the stored one while `resolved` holds
// the other target. The resolver's answer must agree with what the print saw, or it is not cached.
TEST_CASE("walk cache: a link retargeted and restored around the resolve is never cached (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_race_"};
    const fs::path base = fs::weakly_canonical(tmp.path.parent_path()) / tmp.path.filename();
    fs::create_directories(base / "A");
    fs::create_directories(base / "B");
    fs::create_directories(base / "S");
    touch(base / "A" / "agent.log");
    touch(base / "B" / "agent.log");
    fs::create_symlink(base / "A" / "agent.log", base / "S" / "agent.log");
    rsv::Set set;
    set.files = {(base / "S" / "agent.log").string()};

    bool raced = false;
    const auto racing_resolver = [&](std::vector<std::string>& v) {
        if (!raced && !v.empty()) { // the writer wins the race once, inside the first resolve
            raced = true;
            fs::remove(base / "S" / "agent.log");
            fs::create_symlink(base / "B" / "agent.log", base / "S" / "agent.log");
            const bool ok = canon_resolver(v);
            fs::remove(base / "S" / "agent.log");
            fs::create_symlink(base / "A" / "agent.log", base / "S" / "agent.log");
            return ok;
        }
        return canon_resolver(v);
    };

    rsv::WalkCache wc;
    CHECK(wc.lookup(set, racing_resolver) ==
          nullptr); // not trusted, not cached: the caller runs the full decision
    REQUIRE(raced);
    // The next decision resolves afresh and sees the restored link.
    const auto* r = wc.lookup(set, canon_resolver);
    REQUIRE(r != nullptr);
    CHECK(r->resolved.files.back() == (base / "A" / "agent.log").string());
    CHECK(wc.resolves() == 2);
}

// Every other cache case drives a hand-written lister, so dropping a
// stamp or always clearing `cacheable` in the PRODUCTION lister stayed green. This one builds the
// index with `rsv::list_reserved_dir` itself, on a fixture aged past the racy window.
TEST_CASE("walk cache: the production lister's stamps keep an unchanged index and expire a changed "
          "one (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_prod_"};
    const fs::path root = fs::weakly_canonical(tmp.path.parent_path()) / tmp.path.filename();
    const fs::path data = root / "data";
    fs::create_directories(data / "sub" / "deeper");
    touch(data / "sub" / "key");
    touch(root / "outside.txt");
    touch(root / "late.txt");
    rsv::Set set;
    set.dirs = {data.string()};

    constexpr auto kRacy = std::chrono::milliseconds(80);
    std::this_thread::sleep_for(kRacy * 2); // the fixture is now older than the racy window
    rsv::WalkCache wc(kRacy, std::chrono::hours(1));
    const auto* r = wc.lookup(set, canon_resolver);
    REQUIRE(r != nullptr);

    const auto* first = wc.link_index(*r, rsv::list_reserved_dir);
    REQUIRE(first != nullptr);
    REQUIRE_FALSE(first->refuse);
    CHECK(first->contains(rsv::stat_id(data / "sub" / "key").id));
    CHECK(wc.scans() == 1);

    // Unchanged, aged: trusted, so the same index comes back with no rescan. (A lister that always
    // clears `cacheable` rescans here.)
    for (int i = 0; i < 20; ++i)
        REQUIRE(wc.link_index(*r, rsv::list_reserved_dir) != nullptr);
    CHECK(wc.scans() == 1);

    // A file brought into a SUBdirectory is seen: that directory's stamp moved. (A lister that
    // drops its stamps keeps serving the old index and misses it.)
    std::this_thread::sleep_for(kRacy * 2);
    fs::rename(root / "outside.txt", data / "sub" / "deeper" / "moved-in");
    const auto* second = wc.link_index(*r, rsv::list_reserved_dir);
    REQUIRE(second != nullptr);
    CHECK(wc.scans() == 2);
    CHECK(second->contains(rsv::stat_id(data / "sub" / "deeper" / "moved-in").id));

    // And one into the top directory.
    std::this_thread::sleep_for(kRacy * 2);
    fs::rename(root / "late.txt", data / "late-in");
    const auto* third = wc.link_index(*r, rsv::list_reserved_dir);
    REQUIRE(third != nullptr);
    CHECK(wc.scans() == 3);
    CHECK(third->contains(rsv::stat_id(data / "late-in").id));
}

// The identities are stat'ed after the print as well. A reserved file replaced by another object
// between the print and that stat must not be cached with the new identity under the old print.
TEST_CASE("walk cache: a reserved file replaced between the print and its identity stat is never "
          "cached (#8731)",
          "[agent][filesystem_plugin][reserved][walk_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_walkcache_idrace_"};
    const fs::path base = fs::weakly_canonical(tmp.path.parent_path()) / tmp.path.filename();
    fs::create_directories(base);
    touch(base / "agent.log", "original");
    rsv::Set set;
    set.files = {(base / "agent.log").string()};

    bool swapped = false;
    const auto swapping_resolver = [&](std::vector<std::string>& v) {
        if (!swapped && !v.empty()) {
            swapped = true;
            touch(base / "other.log",
                  "a different object"); // both exist: the inode cannot be reused
            fs::rename(base / "other.log", base / "agent.log");
        }
        return canon_resolver(v);
    };
    rsv::WalkCache wc;
    CHECK(wc.lookup(set, swapping_resolver) == nullptr);
    REQUIRE(swapped);
    const auto* r = wc.lookup(set, canon_resolver); // afresh, against the new object
    REQUIRE(r != nullptr);
    CHECK(wc.resolves() == 2);
}

#endif // !_WIN32
