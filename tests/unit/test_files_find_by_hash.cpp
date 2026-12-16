/**
 * test_files_find_by_hash.cpp -- the bounded walk core behind search_dir, its closing rows and the
 * network mount list the path actions read (filesystem_find_by_hash.hpp).
 *
 * The walk is driven with injected fakes (directory probe, refusal predicate, mount list) over a
 * TempDir; no sleep, no process, no network. The bounds are driven through search_dir
 * (test_files_search_dir.cpp).
 *
 * UNGUARDED TU on every OS; only the symlink / permission cases are #ifndef _WIN32.
 */
#include <catch2/catch_test_macros.hpp>

#include "files_dispatcher_test_support.hpp"
#include "filesystem_find_by_hash.hpp"
#include "test_helpers.hpp"

#include <network_fstype.hpp>
#if !defined(_WIN32)
#include <mount_table_read.hpp>
#endif

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fbh = yuzu::filesystem::find_by_hash;
namespace fs = std::filesystem;

using yuzu::test::filesystem_dispatcher_support::Tree;
namespace fbh = yuzu::filesystem::find_by_hash;
namespace fs = std::filesystem;

using yuzu::test::filesystem_dispatcher_support::Tree;
#ifndef _WIN32
using yuzu::test::filesystem_dispatcher_support::running_as_root;
#endif

namespace {

/// One walk whose visitor records every regular file it is handed, and what the hooks were asked.
struct Walked {
    fbh::WalkOutcome out;
    std::vector<fs::path> visited;
};

Walked walk(const std::string& root, const fbh::WalkEnv& env) {
    Walked w;
    w.out = fbh::walk_bounded(root, 5, {}, env,
                              [&w](const fs::directory_entry& e, fbh::EntryKind kind, fbh::HashBudget&,
                                   fbh::WalkCounters&) {
                                  if (kind == fbh::EntryKind::regular)
                                      w.visited.push_back(e.path());
                                  return fbh::Visit::none;
                              });
    return w;
}

/// An env whose directory probe answers yes and records every path asked.
fbh::WalkEnv probing_env(std::vector<fs::path>& entered) {
    fbh::WalkEnv env;
    env.can_enter = [&entered](const fs::path& p) {
        entered.push_back(p);
        return true;
    };
    return env;
}

bool named(const std::vector<fs::path>& paths, const char* leaf) {
    return std::any_of(paths.begin(), paths.end(), [leaf](const fs::path& p) { return p.filename() == leaf; });
}

} // namespace

// -- Walk ---------------------------------------------------------------------------------------

TEST_CASE("find_by_hash bounds: the walk's default limits", "[find_by_hash]") {
    const fbh::WalkLimits lim;
    CHECK(lim.deadline == std::chrono::seconds{20});
    CHECK(lim.max_files_visited == 50'000);
    CHECK(lim.max_results == 100);
}

TEST_CASE("find_by_hash unreadable root: an unreadable root is counted, never a clean empty walk",
          "[find_by_hash]") {
    Tree t;
    t.write("f.txt");
    fbh::WalkEnv env;
    env.can_enter = [](const fs::path&) {
        return false;
    };
    const auto w = walk(t.str(), env);
    CHECK(w.out.c.skipped_unreadable == 1);
    CHECK(w.out.c.visited == 0);
    CHECK(w.visited.empty());
    CHECK(w.out.constrained());
    CHECK(fbh::format_trailer(w.out) ==
          "truncated|none|visited=0|hashed=0|skipped_unreadable=1|skipped_symlink=0|"
          "skipped_not_regular=0|skipped_oversize=0|skipped_network_mount=0");
}

TEST_CASE("find_by_hash walk: a directory that vanishes before it is entered is counted and ends "
          "the walk cleanly",
          "[find_by_hash]") {
    // can_enter says yes, then the directory is gone: the descend fails with ENOENT, which the
    // loop-bottom increment error must count.
    Tree t;
    t.write("only/f.txt");
    t.write("z.txt");
    fbh::WalkEnv env;
    env.can_enter = [](const fs::path& p) {
        if (p.filename() == "only") {
            std::error_code ec;
            fs::remove_all(p, ec);
        }
        return true;
    };
    const auto w = walk(t.str(), env);
    CHECK(w.out.c.skipped_unreadable == 1);
    CHECK(w.out.constrained());
}

// WP06 F55: a refused entry never reaches the visitor and a refused directory is never descended into.
TEST_CASE("find_by_hash walk: an entry the refusal predicate names is never visited",
          "[agent][filesystem_plugin][find_by_hash][reserved]") {
    Tree t;
    t.write("ok.txt");
    t.write("reserved_dir/inner.txt");
    t.write("reserved_file.txt");
    fbh::WalkEnv env;
    env.is_refused = [](const fs::path& p) {
        return p.filename() == "reserved_dir" || p.filename() == "reserved_file.txt";
    };
    const auto w = walk(t.str(), env);
    CHECK_FALSE(named(w.visited, "inner.txt"));
    CHECK_FALSE(named(w.visited, "reserved_file.txt"));
    CHECK(named(w.visited, "ok.txt"));
}

TEST_CASE("find_by_hash mounts: a mount point under the walk is skipped before any hook sees it",
          "[find_by_hash]") {
    Tree t;
    t.write("nfs/secret.txt");
    t.write("nfs/deeper/secret2.txt");
    t.write("local/ok.txt");
    t.write("other.txt");
    std::vector<fs::path> entered;
    auto env = probing_env(entered);
    env.network_mounts = {(t.root / "nfs").string()};
    const auto w = walk(t.str(), env);

    CHECK(w.out.c.skipped_network_mount == 1);
    CHECK(w.out.constrained());
    CHECK(w.visited.size() == 2);
    CHECK(w.out.c.visited == 4); // nfs, local, local/ok.txt, other.txt
    const auto under_nfs = [&](const fs::path& p) {
        return yuzu::shared::under_network_mount(p.string(), env.network_mounts);
    };
    CHECK(std::none_of(w.visited.begin(), w.visited.end(), under_nfs));
    CHECK(std::none_of(entered.begin(), entered.end(), under_nfs));
}

TEST_CASE("find_by_hash mounts: a root on a mount is refused before any hook runs",
          "[find_by_hash]") {
    Tree t;
    t.write("f.txt");
    for (const auto& mount : {t.str(), t.root.parent_path().string()}) {
        std::vector<fs::path> entered;
        auto env = probing_env(entered);
        env.network_mounts = {mount};
        const auto w = walk(t.str(), env);
        CHECK(w.out.c.skipped_network_mount == 1);
        CHECK(w.out.c.visited == 0);
        CHECK(entered.empty()); // not even the root readability probe
        CHECK(w.visited.empty());
        CHECK(w.out.constrained());
    }
}

TEST_CASE("find_by_hash mount table: an incomplete read constrains the result on every walk path",
          "[find_by_hash]") {
    Tree t;
    t.write("f.txt");
    fbh::WalkEnv env;
    env.mount_table_complete = false;

    // A normal walk: nothing was skipped, but the guard was off, so the result is partial.
    auto w = walk(t.str(), env);
    CHECK(w.out.mount_table_incomplete);
    CHECK(w.out.constrained());
    CHECK_FALSE(w.out.trailer_needed()); // the guard-off row, not the trailer, says it
    CHECK(fbh::constrained_reason(w.out) == "files:mount_table_unreadable");

    // The unreadable-root early return carries it too.
    env.can_enter = [](const fs::path&) {
        return false;
    };
    w = walk(t.str(), env);
    CHECK(w.out.mount_table_incomplete);
    CHECK(w.out.c.skipped_unreadable == 1);
    CHECK(w.out.constrained());

    // The refused-root early return carries it too (a partial list can still name the root).
    env.network_mounts = {t.str()};
    w = walk(t.str(), env);
    CHECK(w.out.mount_table_incomplete);
    CHECK(w.out.c.skipped_network_mount == 1);

    // A complete table (the default) never sets it.
    CHECK_FALSE(walk(t.str(), fbh::WalkEnv{}).out.mount_table_incomplete);
}

#ifndef _WIN32
// WP06 F55: the reserved decision canonicalises, so it follows a link. The walk must therefore ask it
// only for an entry that is neither under a mount nor a link.
TEST_CASE("find_by_hash walk: the refusal predicate is never asked about a symlink or an entry under a mount",
          "[agent][filesystem_plugin][find_by_hash][reserved][symlink]") {
    Tree t;
    t.write("ok.txt");
    t.write("mnt/m.txt");
    t.write("dir/d.txt");
    fs::create_symlink(t.root / "ok.txt", t.root / "file_link");
    fs::create_directory_symlink(t.root / "dir", t.root / "dir_link");
    fbh::WalkEnv env;
    env.network_mounts = {(t.root / "mnt").string()};
    std::vector<fs::path> asked;
    env.is_refused = [&asked](const fs::path& p) {
        asked.push_back(p);
        return false;
    };
    (void)walk(t.str(), env);
    CHECK_FALSE(named(asked, "file_link"));
    CHECK_FALSE(named(asked, "dir_link"));
    CHECK_FALSE(named(asked, "mnt"));
    CHECK_FALSE(named(asked, "m.txt"));
    CHECK(named(asked, "ok.txt")); // the ordinary entries are still judged
    CHECK(named(asked, "dir"));
}

TEST_CASE("find_by_hash can_enter_posix: a listable directory, and nothing else",
          "[find_by_hash]") {
    Tree t;
    t.write("dir/inside.txt");
    const auto file = t.write("plain.txt");
    REQUIRE(::chmod(file.c_str(), 0700) == 0); // executable, but a file: not listable
    fs::create_directory_symlink(t.root / "dir", t.root / "dirlink");
    CHECK(fbh::can_enter_posix(t.root));
    CHECK(fbh::can_enter_posix(t.root / "dir"));
    CHECK_FALSE(fbh::can_enter_posix(file));               // not a directory (ENOTDIR)
    CHECK_FALSE(fbh::can_enter_posix(t.root / "absent"));  // ENOENT
    CHECK_FALSE(fbh::can_enter_posix(t.root / "dirlink")); // a symlink is never entered
    if (!running_as_root()) {
        REQUIRE(::chmod((t.root / "dir").c_str(), 0) == 0);
        yuzu::test::ScopeExit restore{[&] { ::chmod((t.root / "dir").c_str(), 0700); }};
        CHECK_FALSE(fbh::can_enter_posix(t.root / "dir"));
        REQUIRE(::chmod((t.root / "dir").c_str(), 0400) == 0); // listable names, no search bit
        CHECK_FALSE(fbh::can_enter_posix(t.root / "dir"));
    }
}

TEST_CASE("find_by_hash is_pseudo_fs_magic: the Linux control filesystems, never a data filesystem",
          "[find_by_hash]") {
    for (const std::uint64_t magic :
         {0x9fa0ULL, 0x62656572ULL, 0x64626720ULL, 0x74726163ULL, 0x73636673ULL, 0x62656570ULL,
          0xcafe4a11ULL, 0x27e0ebULL, 0x63677270ULL, 0x1cd1ULL, 0xde5e81e4ULL, 0x6165676cULL,
          0x6e736673ULL, 0x42494e4dULL, 0x19800202ULL}) {
        INFO("f_type " << std::hex << magic);
        CHECK(fbh::is_pseudo_fs_magic(magic));
    }
    // ext4, tmpfs, xfs, btrfs, overlayfs, nfs, fuse, and "unknown": all ordinary file storage.
    for (const std::uint64_t magic : {0xef53ULL, 0x01021994ULL, 0x58465342ULL, 0x9123683eULL,
                                      0x794c7630ULL, 0x6969ULL, 0x65735546ULL, 0ULL}) {
        INFO("f_type " << std::hex << magic);
        CHECK_FALSE(fbh::is_pseudo_fs_magic(magic));
    }
}
#else
TEST_CASE("find_by_hash win_root_drive_refused: only a fixed disk or a nonexistent drive proceeds",
          "[find_by_hash]") {
    const struct {
        UINT type;
        bool refused;
    } cases[] = {
        {DRIVE_UNKNOWN, true}, {DRIVE_NO_ROOT_DIR, false}, {DRIVE_REMOVABLE, true},
        {DRIVE_FIXED, false},  {DRIVE_REMOTE, true},       {DRIVE_CDROM, true},
        {DRIVE_RAMDISK, true},
    };
    for (const auto& c : cases) {
        INFO("GetDriveTypeW answer " << c.type);
        CHECK(fbh::win_root_drive_refused(c.type) == c.refused);
    }
}
#endif

// -- Network mount list -------------------------------------------------------------------------

TEST_CASE("find_by_hash mountinfo fixture: only the network-backed mount points are listed",
          "[find_by_hash]") {
    const std::string text =
        "36 25 0:32 / /mnt/nfs rw,relatime shared:1 - nfs4 server:/export rw,vers=4.2\n"
        "37 25 8:1 / /mnt/local rw,relatime shared:2 - ext4 /dev/sda1 rw\n"
        "38 25 0:40 / /mnt/with\\040space rw - cifs //srv/share rw\n";
    CHECK(yuzu::shared::network_mount_points(text) ==
          std::vector<std::string>{"/mnt/nfs", "/mnt/with space"});
}

TEST_CASE("find_by_hash mount list: a failed table read is an empty, incomplete list",
          "[find_by_hash]") {
    const auto failed = fbh::mount_list_from(false, {"/mnt/nfs"});
    CHECK(failed.mounts.empty()); // whatever was parsed is discarded: the table is not trusted
    CHECK_FALSE(failed.complete);
    const auto ok = fbh::mount_list_from(true, {"/mnt/nfs"});
    CHECK(ok.mounts == std::vector<std::string>{"/mnt/nfs"});
    CHECK(ok.complete);
    const auto none = fbh::mount_list_from(true, {}); // a host with no network mount is complete
    CHECK(none.mounts.empty());
    CHECK(none.complete);
}

#if !defined(_WIN32)
TEST_CASE("find_by_hash mount list: a table with a row that does not parse is an empty, incomplete list, the rest of it the same mounts",
          "[find_by_hash][mount_table]") {
    // The production composition of files_actions.cpp's find_by_hash_network_mounts over a table
    // text served in one read: the shared reader kept to the listed network types, reduced to its
    // network mounts, then mount_list_from.
    const auto list_of = [](std::string table) {
        namespace fsw = yuzu::shared::fs_walk;
        auto read = fsw::network_mounts_of(fsw::read_mount_entries_stream(
            [table = std::move(table), pos = std::size_t{0}](char* buf, std::size_t len) mutable -> ssize_t {
                const std::size_t n = std::min(len, table.size() - pos);
                std::memcpy(buf, table.data() + pos, n);
                pos += n;
                return static_cast<ssize_t>(n);
            },
            fsw::keeps_network_mount));
        return fbh::mount_list_from(read.complete, std::move(read.mounts));
    };
    const std::string table =
        "36 25 0:32 / /mnt/nfs rw,relatime shared:1 - nfs4 server:/export rw,vers=4.2\n"
        "37 25 8:1 / /mnt/local rw,relatime shared:2 - ext4 /dev/sda1 rw\n"
        "38 25 0:40 / /mnt/with\\040space rw - cifs //srv/share rw\n";
    const auto clean = list_of(table);
    CHECK(clean.mounts == std::vector<std::string>{"/mnt/nfs", "/mnt/with space"});
    CHECK(clean.complete);
    for (const std::string& broken : {table + "no separator here\n", "no separator here\n" + table}) {
        const auto refused = list_of(broken);
        CHECK(refused.mounts.empty()); // the mounts of the rows that did parse are discarded: the table is not trusted
        CHECK_FALSE(refused.complete);
    }
}
#endif

TEST_CASE("find_by_hash WalkEnv::set_mounts adopts both the list and the completeness",
          "[find_by_hash]") {
    fbh::WalkEnv env;
    env.set_mounts(fbh::mount_list_from(false, {}));
    CHECK_FALSE(env.mount_table_complete);
    env.set_mounts(fbh::mount_list_from(true, {"/mnt/nfs"}));
    CHECK(env.mount_table_complete);
    CHECK(env.network_mounts == std::vector<std::string>{"/mnt/nfs"});
}

#ifndef _WIN32
TEST_CASE("find_by_hash root_lexically_under_mount: a relative root is judged by its absolute "
          "spelling",
          "[find_by_hash]") {
    const std::vector<std::string> rel{(fs::current_path() / "yuzu_test_rel_mount").string()};
    CHECK(fbh::root_lexically_under_mount("yuzu_test_rel_mount", rel));
    CHECK(fbh::root_lexically_under_mount("./yuzu_test_rel_mount/sub", rel));
    CHECK_FALSE(fbh::root_lexically_under_mount("yuzu_test_rel_mounted", rel));
}

TEST_CASE("find_by_hash root_lexically_under_mount: aliases of a mount point are refused",
          "[find_by_hash]") {
    const std::vector<std::string> nfs{"/mnt/nfs"};
    for (const char* alias :
         {"/mnt/nfs", "/mnt/nfs/", "/mnt//nfs", "/mnt/./nfs", "/mnt/x/../nfs", "/mnt/nfs/sub/.."})
        CHECK(fbh::root_lexically_under_mount(alias, nfs));
    CHECK_FALSE(fbh::root_lexically_under_mount("/mnt/nfsx", nfs));
    CHECK_FALSE(fbh::root_lexically_under_mount("/mnt/nfs/../local", nfs));
}
#endif

// -- Closing rows -------------------------------------------------------------------------------

TEST_CASE("find_by_hash format_outcome_rows: the guard-off row precedes the trailer and the count",
          "[find_by_hash]") {
    fbh::WalkOutcome o;
    o.matches = 2;
    CHECK(fbh::format_outcome_rows(o, "total_matches") == std::vector<std::string>{"total_matches|2"});

    o.mount_table_incomplete = true;
    CHECK(fbh::format_outcome_rows(o, "total_matches") ==
          std::vector<std::string>{"network_mount_guard|unavailable", "total_matches|2"});

    o.c.skipped_symlink = 1;
    const auto rows = fbh::format_outcome_rows(o, "total_matches");
    REQUIRE(rows.size() == 3);
    CHECK(rows[0] == "network_mount_guard|unavailable");
    CHECK(rows[1] == fbh::format_trailer(o));
    CHECK(rows[2] == "total_matches|2");
}

TEST_CASE("find_by_hash format_trailer: every stop token and the none case", "[find_by_hash]") {
    const struct {
        fbh::StopReason reason;
        const char* token;
    } cases[] = {
        {fbh::StopReason::none, "none"},           {fbh::StopReason::deadline, "deadline"},
        {fbh::StopReason::file_cap, "file_cap"},
        {fbh::StopReason::cancelled, "cancelled"}, {fbh::StopReason::max_results, "max_results"}};
    for (const auto& c : cases) {
        fbh::WalkOutcome o;
        o.stop = c.reason;
        o.c.visited = 7;
        o.c.hashed_bytes = 4096;
        o.c.skipped_unreadable = 1;
        o.c.skipped_symlink = 2;
        o.c.skipped_not_regular = 3;
        o.c.skipped_oversize = 4;
        o.c.skipped_network_mount = 5;
        CHECK(fbh::format_trailer(o) ==
              std::string{"truncated|"} + c.token +
                  "|visited=7|hashed=4096|skipped_unreadable=1|skipped_symlink=2|"
                  "skipped_not_regular=3|skipped_oversize=4|skipped_network_mount=5");
    }
}

TEST_CASE("find_by_hash trailer_needed / constrained: the two predicates differ on by-design skips",
          "[find_by_hash]") {
    fbh::WalkOutcome o;
    CHECK_FALSE(o.trailer_needed());
    CHECK_FALSE(o.constrained());
    o.c.skipped_symlink = 1;
    CHECK(o.trailer_needed());
    CHECK_FALSE(o.constrained());
    o = {};
    o.c.skipped_not_regular = 1;
    CHECK(o.trailer_needed());
    CHECK_FALSE(o.constrained());
    o = {};
    o.c.skipped_oversize = 1;
    CHECK(o.trailer_needed());
    CHECK_FALSE(o.constrained());
    o = {};
    o.c.skipped_unreadable = 1;
    CHECK(o.trailer_needed());
    CHECK(o.constrained());
    o = {};
    o.c.skipped_network_mount = 1;
    CHECK(o.trailer_needed());
    CHECK(o.constrained());
    o = {};
    o.stop = fbh::StopReason::max_results;
    CHECK(o.trailer_needed());
    CHECK(o.constrained());
    o = {};
    o.mount_table_incomplete = true; // the guard was off: partial, but no trailer of its own
    CHECK_FALSE(o.trailer_needed());
    CHECK(o.constrained());
}

TEST_CASE("find_by_hash constrained_reason: the provenance names the first applicable cause",
          "[find_by_hash]") {
    fbh::WalkOutcome o;
    o.c.skipped_network_mount = 1;
    CHECK(fbh::constrained_reason(o) == "files:skipped_network_mount");
    o.c.skipped_unreadable = 1; // unreadable outranks a mount skip
    CHECK(fbh::constrained_reason(o) == "files:skipped_unreadable");
    o.mount_table_incomplete = true; // an unguarded walk outranks a skip counter
    CHECK(fbh::constrained_reason(o) == "files:mount_table_unreadable");
    o.stop = fbh::StopReason::deadline; // a tripped bound outranks all of them
    CHECK(fbh::constrained_reason(o) == "files:deadline");
    o.stop = fbh::StopReason::max_results;
    CHECK(fbh::constrained_reason(o) == "files:max_results");
    o.stop = fbh::StopReason::file_cap;
    CHECK(fbh::constrained_reason(o) == "files:file_cap");
}
