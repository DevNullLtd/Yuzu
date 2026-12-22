/**
 * test_component_fs_posix.cpp -- tests for what the POSIX leg of the components plugin walks
 * (agents/plugins/components/src/component_fs_posix.cpp, component_legs.hpp): the candidate roots,
 * the mount-table planning, the link refusal on a root and the scan and sweep targets. The filesystem
 * itself (PosixFs, the mount-table streams, classify_dirent, the search leg) is tested in
 * test_fs_walk_posix.cpp. Real syscalls against a real temporary tree only: no process spawn, no sleeps,
 * no live mount table.
 *
 * The temporary tree is resolved with realpath-equivalent canonicalisation first: the system temp
 * directory is itself reached through a link on macOS (/var -> /private/var), and a leg that follows
 * no link would otherwise refuse the test's own root.
 *
 * The mount table is driven through the plugin's own composition (network_mounts_in: the shared reader kept to
 * the network types, reduced and answered whole or not at all) and scan_targets(candidates, reader) with
 * scripted reads, so a read that fails part-way (EIO after a chunk of local mounts) is exercised through the same code
 * the live /proc reader runs, not just as a boolean handed to plan_targets. A table with a line the
 * parser refuses is pinned in test_mount_table_read.cpp. The
 * candidate roots are injected too: the cases open directories of their own temporary tree and never
 * the host's real machine roots (only candidate_roots() itself is read, for its list).
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - returning what the reader has accumulated when a read fails (instead of nullopt) fails the
 *    part-way-failure cases: the scan would plan against a table missing the network mounts.
 *  - dropping the S_ISLNK probe from the failing hop makes a linked root read as merely missing and
 *    fails the roots_link_skipped counts.
 *  - adding, dropping or renaming a machine root in candidate_roots() fails the exact-set case.
 */
#if !defined(_WIN32)

#include <catch2/catch_test_macros.hpp>

#include "mount_table_fixtures.hpp"
#include "test_helpers.hpp"

#include "component_fixture_tree.hpp"
#include "component_legs.hpp"
#include "component_walk.hpp"

#include <file_search_position.hpp>
#include <network_fstype.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace yuzu::components;
using namespace std::chrono_literals;
using Type = DirEntry::Type;

namespace {

void write_file(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}

struct Tree {
    yuzu::test::TempDir tmp{"yuzu_test_cfp_"};
    fs::path root; // canonical: no component of it is a link

    Tree() {
        REQUIRE(fs::create_directory(tmp.path));
        root = fs::canonical(tmp.path);
    }
};
const std::string kLocalMount = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n";

// A mount table served in reads of at most `slice` bytes, then end of table (err == 0) or a failed
// read with errno = err.
[[nodiscard]] ReadChunk serve(std::string table, std::size_t slice, int err = 0) {
    return [table = std::move(table), pos = std::size_t{0}, slice, err](char* buf, std::size_t len) mutable -> ssize_t {
        if (pos >= table.size()) {
            if (err == 0)
                return 0;
            errno = err;
            return -1;
        }
        const std::size_t n = std::min({slice, len, table.size() - pos});
        std::memcpy(buf, table.data() + pos, n);
        pos += n;
        return static_cast<ssize_t>(n);
    };
}

// The production composition of component_fs_posix.cpp's read_network_mounts over a scripted table: the shared reader
// kept to the network types, reduced to its network mounts, and answered only when whole.
[[nodiscard]] std::optional<std::vector<std::string>> network_mounts_in(const ReadChunk& rc) {
    namespace fsw = yuzu::shared::fs_walk;
    return fsw::whole_mounts(fsw::network_mounts_of(fsw::read_mount_entries_stream(rc, fsw::keeps_network_mount)));
}

[[nodiscard]] MountTableReader table_of(ReadChunk rc) {
    return [rc = std::move(rc)] { return network_mounts_in(rc); };
}

} // namespace

TEST_CASE("component_legs: candidate_roots are absolute, unslashed machine roots",
          "[runtime][components][legs]") {
    // The machine allowlist of installed_software_v3.cpp keeps /opt, /usr, /Applications, /Library.
    const auto roots = candidate_roots();
    CHECK_FALSE(roots.empty());
    for (const auto& r : roots) {
        INFO("root=" << r);
        REQUIRE(r.size() > 1);
        CHECK(r.front() == '/');
        CHECK(r.back() != '/');
        const bool allowed = r.starts_with("/opt") || r.starts_with("/usr/") || r.starts_with("/Applications") ||
                             r.starts_with("/Library");
        CHECK(allowed);
    }
}

TEST_CASE("component_legs: candidate_roots is exactly the documented machine-root set for this OS",
          "[runtime][components][legs]") {
    // The machine-scope boundary of ADR-0028 Decision 1, copied by hand into the README, the user
    // manual, the privilege model, the definition and the descriptor: a root added or dropped here
    // must change this list and those documents together.
#if defined(__APPLE__)
    // In walk order, which is part of the contract: cheap roots first, because the walk has one entry
    // budget and /Applications (macOS) or /opt (Linux) can spend all of it.
    const std::vector<std::string> want{"/Library/Java", "/usr/local", "/opt/homebrew", "/Applications"};
#else
    const std::vector<std::string> want{"/usr/lib/jvm",     "/usr/share/java",  "/usr/share/maven",
                                        "/usr/local/lib", "/usr/local/share", "/opt"};
#endif
    CHECK(candidate_roots() == want);
}

TEST_CASE("component_legs: plan_targets drops a root on or under a network mount",
          "[runtime][components][legs]") {
    SECTION("a root ON a network mount is dropped and counted") {
        const auto t = plan_targets({"/opt", "/usr/lib/jvm"}, {"/opt"}, true);
        CHECK(t.roots == std::vector<std::string>{"/usr/lib/jvm"});
        CHECK(t.roots_network_skipped == 1);
        CHECK(t.network_mounts.empty());
        CHECK_FALSE(t.mount_table_unreadable);
    }
    SECTION("a root UNDER a network mount is dropped and counted") {
        const auto t = plan_targets({"/mnt/nfs/java"}, {"/mnt/nfs"}, true);
        CHECK(t.roots.empty());
        CHECK(t.roots_network_skipped == 1);
        CHECK(t.network_mounts.empty());
    }
    SECTION("a root ABOVE a network mount is kept and the mount is guarded") {
        const auto t = plan_targets({"/opt"}, {"/opt/share", "/srv/elsewhere"}, true);
        CHECK(t.roots == std::vector<std::string>{"/opt"});
        CHECK(t.roots_network_skipped == 0);
        CHECK(t.network_mounts == std::vector<std::string>{"/opt/share"});
    }
    SECTION("the match is on whole segments") {
        const auto t = plan_targets({"/opt/java2", "/optical"}, {"/opt/java", "/opt"}, true);
        // /optical is not under /opt and /opt/java2 is not under /opt/java; but /opt/java2 IS under /opt.
        CHECK(t.roots == std::vector<std::string>{"/optical"});
        CHECK(t.roots_network_skipped == 1);
        const auto u = plan_targets({"/opt/java2"}, {"/opt/java"}, true);
        CHECK(u.roots == std::vector<std::string>{"/opt/java2"});
        CHECK(u.network_mounts.empty());
    }
    SECTION("a mount point with a trailing slash or empty is normalised, a duplicate is kept once") {
        const auto t = plan_targets({"/opt"}, {"/opt/share/", "", "/opt/share"}, true);
        CHECK(t.roots == std::vector<std::string>{"/opt"});
        CHECK(t.network_mounts == std::vector<std::string>{"/opt/share"});
    }
    SECTION("normalise_mounts strips trailing slashes, keeps / and order, drops the empty (#8484)") {
        CHECK(normalise_mounts({"/mnt/nfs/", "", "/", "//", "/opt/share", "/mnt/nfs"}) ==
              std::vector<std::string>{"/mnt/nfs", "/", "/", "/opt/share", "/mnt/nfs"});
        CHECK(normalise_mounts({}).empty());
        // The planned list is what the listing leg is built from, so a slashed mount guards its subtree there too.
        const auto t = plan_targets({"/mnt"}, normalise_mounts({"/mnt/nfs/"}), true);
        CHECK(t.network_mounts == std::vector<std::string>{"/mnt/nfs"});
        CHECK(plan_targets({"/mnt/nfs/java"}, {"/mnt/nfs/"}, true).roots_network_skipped == 1);
    }
    SECTION("a network-mounted / drops every root") {
        const auto t = plan_targets({"/opt", "/usr/lib/jvm"}, {"/"}, true);
        CHECK(t.roots.empty());
        CHECK(t.roots_network_skipped == 2);
    }
    SECTION("no mounts keeps every root") {
        const auto t = plan_targets({"/opt", "/usr/lib/jvm"}, {}, true);
        CHECK(t.roots.size() == 2);
        CHECK(t.roots_network_skipped == 0);
        CHECK_FALSE(t.mount_table_unreadable);
    }
}

TEST_CASE("component_legs: an unreadable mount table yields no roots and says so",
          "[runtime][components][legs]") {
    // MUTATION: treating table_ok == false as "no mounts" would walk with no guard at all.
    const auto t = plan_targets({"/opt", "/usr/lib/jvm"}, {"/opt"}, false);
    CHECK(t.mount_table_unreadable);
    CHECK(t.roots.empty());
    CHECK(t.network_mounts.empty());
    CHECK(t.roots_network_skipped == 0);
    CHECK(t.roots_link_skipped == 0);
}

TEST_CASE("component_legs: scan_targets over a table that fails part-way yields no roots and touches nothing",
          "[runtime][components][legs]") {
    Tree tree;
    REQUIRE(fs::create_directories(tree.root / "app"));
    const std::vector<std::string> cands{(tree.root / "app").string()};
    std::vector<std::string> log;
    const auto on_access = [&log](const std::string& p) { log.push_back(p); };

    // The production acquisition path: partial read, then EIO, then planning.
    const auto t = scan_targets(cands, table_of(serve(kLocalMount, 4096, EIO)), on_access);
    CHECK(t.mount_table_unreadable);
    CHECK(t.roots.empty());
    CHECK(t.network_mounts.empty());
    CHECK(t.roots_network_skipped == 0);
    CHECK(t.roots_link_skipped == 0);
    CHECK(log.empty()); // no candidate root was opened

    // The reader that reports nullopt itself (the macOS shape) is the same.
    const auto u = scan_targets(
        cands, []() -> std::optional<std::vector<std::string>> { return std::nullopt; }, on_access);
    CHECK(u.mount_table_unreadable);
    CHECK(u.roots.empty());
    CHECK(log.empty());

    // Control: the same stream read in full plans the candidate, and opens it.
    const auto ok = scan_targets(cands, table_of(serve(kLocalMount, 4096)), on_access);
    CHECK_FALSE(ok.mount_table_unreadable);
    CHECK(ok.roots == cands);
    CHECK_FALSE(log.empty());
}

TEST_CASE("component_legs: scan_targets over 16,385 network mounts yields no roots and touches nothing, 16,384 plans",
          "[runtime][components][legs]") {
    Tree tree;
    REQUIRE(fs::create_directories(tree.root / "app"));
    const std::vector<std::string> cands{(tree.root / "app").string()};
    std::vector<std::string> log;
    const auto on_access = [&log](const std::string& p) { log.push_back(p); };
    constexpr auto kCap = yuzu::shared::fs_walk::kMaxKeptMounts;

    const auto over = scan_targets(cands, table_of(serve(yuzu::test::network_mount_lines(kCap + 1), 64 * 1024)), on_access);
    CHECK(over.mount_table_unreadable);
    CHECK(over.roots.empty());
    CHECK(over.network_mounts.empty());
    CHECK(log.empty()); // no candidate root was opened

    const auto at = scan_targets(cands, table_of(serve(yuzu::test::network_mount_lines(kCap), 64 * 1024)), on_access);
    CHECK_FALSE(at.mount_table_unreadable);
    CHECK(at.roots == cands);
}

TEST_CASE("component_legs: scan_targets drops a candidate root on a mount named by the stream, unopened",
          "[runtime][components][legs]") {
    Tree tree;
    REQUIRE(fs::create_directories(tree.root / "local"));
    REQUIRE(fs::create_directories(tree.root / "shared" / "sub"));
    const std::string local = (tree.root / "local").string();
    const std::string shared = (tree.root / "shared").string();
    std::vector<std::string> log;
    const auto t = scan_targets(
        {local, shared},
        table_of(serve(kLocalMount + "41 22 0:41 / " + shared + " rw - nfs4 srv:/y rw\n", 100)),
        [&log](const std::string& p) { log.push_back(p); });
    CHECK_FALSE(t.mount_table_unreadable);
    CHECK(t.roots_network_skipped == 1);
    CHECK(t.roots == std::vector<std::string>{local});
    CHECK_FALSE(log.empty()); // the local candidate was opened
    CHECK(std::ranges::none_of(log, [&](const std::string& p) { return p == shared || p.starts_with(shared + "/"); }));
}

TEST_CASE("component_legs: a root reached through a link at any component is dropped and counted",
          "[runtime][components][legs]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "real" / "lib"));
    fs::create_directory_symlink(t.root / "real", t.root / "linked");           // intermediate component
    fs::create_directory_symlink(t.root / "real" / "lib", t.root / "leaf_link"); // the root itself
    write_file(t.root / "file", "x");

    const auto ok = (t.root / "real" / "lib").string();
    auto targets = plan_targets({(t.root / "leaf_link").string(), (t.root / "linked" / "lib").string(),
                                 (t.root / "missing").string(), (t.root / "file").string(), ok},
                                {}, true);
    REQUIRE(targets.roots.size() == 5);
    drop_unreachable_roots(targets);

    CHECK(targets.roots == std::vector<std::string>{ok});
    // The leaf link and the intermediate link are counted; the missing root and the plain file are not.
    CHECK(targets.roots_link_skipped == 2);
    CHECK(targets.roots_network_skipped == 0);
}

TEST_CASE("component_legs: a root that cannot be opened for another reason stays, so the walk reports it",
          "[runtime][components][legs]") {
    if (::geteuid() == 0)
        SKIP("root bypasses mode bits");
    Tree t;
    REQUIRE(fs::create_directories(t.root / "locked" / "inner"));
    REQUIRE(::chmod((t.root / "locked").c_str(), 0) == 0);
    const auto root = (t.root / "locked" / "inner").string();

    auto targets = plan_targets({root}, {}, true);
    drop_unreachable_roots(targets);
    const bool kept = targets.roots == std::vector<std::string>{root};
    const auto listing = make_fs_ops(targets).list(root, 100);
    ::chmod((t.root / "locked").c_str(), 0700); // so the TempDir can remove it

    CHECK(kept);
    CHECK(targets.roots_link_skipped == 0);
    CHECK(listing.error);
}

TEST_CASE("component_legs: an operator root on or under a network mount is refused, one above it keeps the mount",
          "[runtime][components][legs][operator_root]") {
    const std::vector<std::string> network{"/mnt/nfs/", "/srv/data/share"};
    for (const char* root : {"/mnt/nfs", "/mnt/nfs/x/y"}) {
        const auto t = plan_operator_targets(root, network, {}, true);
        CHECK(t.roots.empty());
        CHECK(t.root_cause == RootCause::refused);
        CHECK(t.roots_network_skipped == 0); // the one root asked for is a cause, not a skipped root
    }
    const auto above = plan_operator_targets("/srv/data", network, {}, true);
    REQUIRE(above.roots.size() == 1);
    CHECK_FALSE(above.root_cause);
    CHECK(above.network_mounts == std::vector<std::string>{"/srv/data/share"});
    // a prefix of a path component is no mount of it
    CHECK(plan_operator_targets("/mnt/nfs2", network, {}, true).roots.size() == 1);
}

TEST_CASE("component_legs: the local mounts strictly below an operator root are named, none at or beside it",
          "[runtime][components][legs][operator_root]") {
    const auto t = plan_operator_targets("/data/app", {}, {"/data/app/", "/data/app/vol/", "/data/app/vol", "/data/other", "/data"},
                                         true);
    REQUIRE(t.roots == std::vector<std::string>{"/data/app"});
    CHECK(t.local_mounts_below == std::vector<std::string>{"/data/app/vol"});
    CHECK(t.network_mounts.empty());
}

TEST_CASE("component_legs: an unreadable mount table plans no operator root and says so",
          "[runtime][components][legs][operator_root]") {
    const auto t = plan_operator_targets("/data/app", {"/data/app/x"}, {}, false);
    CHECK(t.roots.empty());
    CHECK(t.mount_table_unreadable);
    CHECK_FALSE(t.root_cause);
}

TEST_CASE("component_legs: an operator root is judged on the disk before anything under it is opened",
          "[runtime][components][legs][operator_root]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "real" / "app"));
    fs::create_directory_symlink(t.root / "real", t.root / "linked");
    fs::create_directory_symlink(t.root / "real" / "app", t.root / "leaf_link");
    write_file(t.root / "file", "x");

    const auto judged = [&](const fs::path& p) {
        auto targets = plan_operator_targets(p.string(), {}, {}, true);
        std::vector<std::string> opened;
        check_operator_root(targets, [&opened](const std::string& path) { opened.push_back(path); });
        return std::pair{std::move(targets), std::move(opened)};
    };

    const auto [plain, plain_log] = judged(t.root / "real" / "app");
    CHECK_FALSE(plain.root_cause);
    CHECK(plain.roots.size() == 1);
    struct stat st {};
    REQUIRE(::stat((t.root / "real" / "app").c_str(), &st) == 0);
    CHECK(plain.only_device == static_cast<std::uint64_t>(static_cast<std::make_unsigned_t<decltype(st.st_dev)>>(st.st_dev)));
    CHECK(plain.only_device != 0);

    const std::pair<fs::path, RootCause> refused[] = {{t.root / "missing", RootCause::not_found},
                                                      {t.root / "file", RootCause::not_directory},
                                                      {t.root / "leaf_link", RootCause::link},
                                                      {t.root / "linked" / "app", RootCause::link}};
    for (const auto& [path, cause] : refused) {
        INFO(path.string());
        const auto [targets, log] = judged(path);
        CHECK(targets.root_cause == cause);
        CHECK(targets.roots.empty());
        CHECK(targets.only_device == 0);
    }
}

TEST_CASE("component_legs: an operator root whose device cannot be read is refused, never walked with no device pin",
          "[runtime][components][legs][operator_root]") {
    auto unread = plan_operator_targets("/data/app", {}, {}, true);
    REQUIRE(unread.roots.size() == 1);
    pin_operator_root(unread, 0);
    CHECK(unread.roots.empty());
    REQUIRE(unread.root_cause.has_value());
    CHECK(*unread.root_cause == RootCause::unreadable);
    CHECK(unread.only_device == 0);

    auto read = plan_operator_targets("/data/app", {}, {}, true);
    pin_operator_root(read, 42);
    CHECK(read.roots == std::vector<std::string>{"/data/app"});
    CHECK_FALSE(read.root_cause.has_value());
    CHECK(read.only_device == 42);
}

TEST_CASE("component_legs: an operator root under a pseudo filesystem path is refused",
          "[runtime][components][legs][operator_root]") {
    auto targets = plan_operator_targets("/dev", {}, {}, true);
    check_operator_root(targets);
    CHECK(targets.root_cause == RootCause::refused);
    CHECK(targets.roots.empty());
}

TEST_CASE("component_legs: the operator leg refuses a mount below the root before any open, and a foreign device before any name",
          "[runtime][components][legs][operator_root]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "app" / "vol"));
    REQUIRE(fs::create_directories(t.root / "app" / "lib"));
    write_file(t.root / "app" / "vol" / "hidden.jar", "H");
    write_file(t.root / "app" / "lib" / "x.jar", "X");
    const std::string root = (t.root / "app").string();

    auto targets = plan_operator_targets(root, {}, {root + "/vol"}, true);
    check_operator_root(targets);
    REQUIRE_FALSE(targets.root_cause);
    std::vector<std::string> opened;
    const auto ops = make_fs_ops(targets, [&opened](const std::string& p) { opened.push_back(p); });

    const auto top = ops.list(root, 100);
    REQUIRE_FALSE(top.error);
    const auto vol = std::ranges::find(top.entries, "vol", &DirEntry::name);
    REQUIRE(vol != top.entries.end());
    CHECK(vol->type == Type::network_mount); // refused by path: never statted or opened
    CHECK(std::ranges::none_of(opened, [&](const std::string& p) { return p == root + "/vol"; }));

    // The pin: the same directory under another device number answers other_device and lists no name.
    Targets pinned;
    pinned.roots = {root};
    pinned.only_device = targets.only_device + 1;
    const auto foreign = make_fs_ops(pinned).list(root + "/lib", 100);
    CHECK(foreign.error);
    CHECK(foreign.cause == ListError::other_device);
    CHECK(foreign.entries.empty());
    pinned.only_device = targets.only_device;
    const auto same = make_fs_ops(pinned).list(root + "/lib", 100);
    CHECK_FALSE(same.error);
    CHECK(same.entries.size() == 1);
}

TEST_CASE("component_fs_posix: the walk over the real leg skips links and mounts and reaches the jars",
          "[runtime][components][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "app" / "lib"));
    REQUIRE(fs::create_directories(t.root / "app" / "mnt"));
    REQUIRE(fs::create_directories(t.root / "outside"));
    write_file(t.root / "app" / "lib" / "x.jar", "X");
    write_file(t.root / "app" / "mnt" / "z.jar", "Z");
    write_file(t.root / "outside" / "y.jar", "Y");
    fs::create_directory_symlink(t.root / "outside", t.root / "app" / "planted");

    Targets targets;
    targets.roots = {(t.root / "app").string()};
    targets.network_mounts = {(t.root / "app" / "mnt").string()};
    const auto ops = make_fs_ops(targets);

    const auto r = walk(std::span<const std::string>{targets.roots}, WalkLimits{}, ops, ops.now() + 1h);
    CHECK(r.stop == Stop::complete);
    REQUIRE(r.candidates.size() == 1);
    CHECK(r.candidates[0].path == (t.root / "app" / "lib" / "x.jar").string());
    CHECK(r.stats.links_skipped == 1);
    CHECK(r.stats.mounts_skipped == 1);
}

TEST_CASE("component_legs: sweep_targets reads the mount table once and plans each kind as scan_targets would alone",
          "[runtime][components][legs]") {
    Tree tree;
    for (const char* d : {"shared/nfs_a", "own/nfs_b", "py"})
        REQUIRE(fs::create_directories(tree.root / d));
    const std::string shared = (tree.root / "shared").string();
    const std::string own = (tree.root / "own").string();
    const std::string py = (tree.root / "py").string();
    const std::string table = kLocalMount + "41 22 0:41 / " + shared + "/nfs_a rw - nfs4 srv:/a rw\n" +
                              "42 22 0:42 / " + own + "/nfs_b rw - nfs4 srv:/b rw\n";
    const std::array<std::optional<std::vector<std::string>>, 4> candidates{
        std::vector<std::string>{shared, own}, std::vector<std::string>{py, (tree.root / "absent").string()},
        std::vector<std::string>{shared}, std::nullopt};

    int reads = 0;
    const auto t = sweep_targets(candidates, [&] {
        ++reads;
        return network_mounts_in(serve(table, 4096));
    });

    CHECK(reads == 1);
    CHECK_FALSE(t.all.mount_table_unreadable);
    for (std::size_t k = 0; k < 3; ++k) {
        INFO("kind " << k);
        REQUIRE(t.kinds[k].has_value());
        const auto alone = scan_targets(*candidates[k], table_of(serve(table, 4096)));
        CHECK(t.kinds[k]->roots == alone.roots);
        CHECK(t.kinds[k]->network_mounts == alone.network_mounts);
        CHECK(t.kinds[k]->roots_link_skipped == alone.roots_link_skipped);
        CHECK(t.kinds[k]->roots_network_skipped == alone.roots_network_skipped);
    }
    CHECK_FALSE(t.kinds[3].has_value()); // not requested
    CHECK(t.all.roots == std::vector<std::string>{shared, own, py});
    CHECK(t.all.network_mounts == std::vector<std::string>{shared + "/nfs_a", own + "/nfs_b"});
}

TEST_CASE("component_legs: a sweep root on a network mount or behind a link is counted for its own kinds only",
          "[runtime][components][legs]") {
    Tree tree;
    REQUIRE(fs::create_directories(tree.root / "real"));
    REQUIRE(fs::create_directories(tree.root / "remote"));
    fs::create_directory_symlink(tree.root / "real", tree.root / "linked");
    const std::string real = (tree.root / "real").string();
    const std::string remote = (tree.root / "remote").string();
    const std::string linked = (tree.root / "linked").string();
    const std::string table = kLocalMount + "41 22 0:41 / " + remote + " rw - nfs4 srv:/y rw\n";

    const auto t = sweep_targets({std::vector<std::string>{real, linked}, std::vector<std::string>{real, remote},
                                  std::vector<std::string>{real}, std::vector<std::string>{linked, remote}},
                                 table_of(serve(table, 4096)));
    const auto counts = [&](std::size_t k) {
        return std::pair{t.kinds[k]->roots_link_skipped, t.kinds[k]->roots_network_skipped};
    };
    CHECK(counts(0) == std::pair<std::size_t, std::size_t>{1, 0});
    CHECK(counts(1) == std::pair<std::size_t, std::size_t>{0, 1});
    CHECK(counts(2) == std::pair<std::size_t, std::size_t>{0, 0});
    CHECK(counts(3) == std::pair<std::size_t, std::size_t>{1, 1});
    CHECK(t.all.roots == std::vector<std::string>{real});
}

TEST_CASE("component_legs: an unreadable mount table gives the sweep no roots for any kind and says so",
          "[runtime][components][legs]") {
    Tree tree;
    const std::vector<std::string> roots{tree.root.string()};
    std::vector<std::string> log;
    const auto t = sweep_targets({roots, roots, roots, roots}, table_of(serve(kLocalMount, 4096, EIO)),
                                 [&log](const std::string& p) { log.push_back(p); });
    CHECK(t.all.mount_table_unreadable);
    CHECK(t.all.roots.empty());
    for (const auto& k : t.kinds) {
        REQUIRE(k.has_value());
        CHECK(k->mount_table_unreadable);
        CHECK(k->roots.empty());
    }
    CHECK(log.empty()); // no candidate root was opened
}

TEST_CASE("component_legs: no kind's root list nests, and the sweep order names every top-level root",
          "[runtime][components][legs]") {
    // A lister that answers every parent with two interpreter directories.
    const ChildLister pythons = [](const std::string&) -> std::optional<std::vector<std::string>> {
        return std::vector<std::string>{"python3", "python3.12"};
    };
    const std::vector<std::vector<std::string>> kinds{candidate_roots(), python_candidate_roots(pythons),
                                                      node_candidate_roots(), native_candidate_roots()};
    const auto under = [](const std::string& a, const std::string& b) { return a == b || a.starts_with(b + "/"); };
    std::vector<std::string> every;
    for (const auto& roots : kinds) {
        for (std::size_t i = 0; i < roots.size(); ++i)
            for (std::size_t j = 0; j < roots.size(); ++j) {
                INFO(roots[i] << " under " << roots[j]);
                CHECK((i == j || !under(roots[i], roots[j])));
            }
        every.insert(every.end(), roots.begin(), roots.end());
    }

    const auto order = sweep_root_order();
#if defined(__APPLE__)
    CHECK(order == std::vector<std::string>{"/Library/Java", "/Library/Frameworks/Python.framework/Versions",
                                            "/usr/local", "/opt/homebrew", "/Applications"});
#else
    CHECK(order == std::vector<std::string>{"/usr/lib/jvm", "/usr/share/java", "/usr/share/maven",
                                            "/usr/lib/node_modules", "/usr/local/lib", "/usr/local/share",
                                            "/opt"});
#endif
    for (const auto& root : every) {
        const bool top = std::ranges::none_of(every, [&](const std::string& o) { return o != root && under(root, o); });
        INFO(root);
        CHECK((!top || std::ranges::find(order, root) != order.end()));
    }
}

#endif // !_WIN32
