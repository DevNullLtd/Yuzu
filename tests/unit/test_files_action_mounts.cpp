/**
 * test_files_action_mounts.cpp -- the path helpers of the actions on one path
 * (files_action_mounts.hpp): the network mount list, the lexical spelling the guard judges and the
 * Windows drive rule. Table text is served from a string: no mount, process or network is touched.
 *
 * UNGUARDED TU on every OS; the OS-specific cases are guarded.
 */
#include <catch2/catch_test_macros.hpp>

#include "files_action_mounts.hpp"
#include "mount_table_fixtures.hpp"

#include <network_fstype.hpp>
#if !defined(_WIN32)
#include <mount_table_read.hpp>
#endif

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace mounts = yuzu::filesystem::action_mounts;
namespace fs = std::filesystem;

// -- Network mount list -------------------------------------------------------------------------

TEST_CASE("files mounts mountinfo fixture: only the network-backed mount points are listed",
          "[files_mounts]") {
    const std::string text =
        "36 25 0:32 / /mnt/nfs rw,relatime shared:1 - nfs4 server:/export rw,vers=4.2\n"
        "37 25 8:1 / /mnt/local rw,relatime shared:2 - ext4 /dev/sda1 rw\n"
        "38 25 0:40 / /mnt/with\\040space rw - cifs //srv/share rw\n";
    const auto listed = yuzu::test::listed_network_mounts(text);
    CHECK(listed.malformed == 0);
    CHECK(listed.points == std::vector<std::string>{"/mnt/nfs", "/mnt/with space"});
}

TEST_CASE("files mounts list: a failed table read is an empty, incomplete list",
          "[files_mounts]") {
    const auto failed = mounts::mount_list_from(false, {"/mnt/nfs"});
    CHECK(failed.mounts.empty()); // whatever was parsed is discarded: the table is not trusted
    CHECK_FALSE(failed.complete);
    const auto ok = mounts::mount_list_from(true, {"/mnt/nfs"});
    CHECK(ok.mounts == std::vector<std::string>{"/mnt/nfs"});
    CHECK(ok.complete);
    const auto none = mounts::mount_list_from(true, {}); // a host with no network mount is complete
    CHECK(none.mounts.empty());
    CHECK(none.complete);
}

TEST_CASE("files mounts: a target under a refused mount is refused before the filesystem is asked about it",
          "[files_mounts]") {
    int asked = 0;
    const auto reserved = [&asked] {
        ++asked;
        return true;
    };
    const auto under = [](const std::vector<std::string>& list) { return !list.empty(); };
    CHECK(mounts::target_refusal(mounts::mount_list_from(false, {}), under, reserved) == "mount_table_unreadable");
    CHECK(mounts::target_refusal(mounts::mount_list_from(true, {"/mnt/nfs"}), under, reserved) == "mount_refused");
    CHECK(asked == 0);
    CHECK(mounts::target_refusal(mounts::mount_list_from(true, {}), under, reserved) == "path is not accessible");
    CHECK(asked == 1);
    CHECK(mounts::target_refusal(mounts::mount_list_from(true, {}), under, [] { return false; }).empty());
}

#if !defined(_WIN32)
TEST_CASE("files mounts list: a table with a row that does not parse is an empty, incomplete list, the rest of it the same mounts",
          "[files_mounts][mount_table]") {
    // The production composition of files_actions.cpp's action_refused_mounts over a table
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
        return mounts::mount_list_from(read.complete, std::move(read.mounts));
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

TEST_CASE("files mounts list: 16,385 network mounts are an empty, incomplete list and 16,384 a complete one",
          "[files_mounts][mount_table]") {
    // MUTATION: mount_list_from(true, ...) over the reader's answer keeps the mounts of a read that passed the bound.
    const auto list_of = [](const std::string& table) {
        const auto read = yuzu::test::listed_read_of(table);
        return mounts::mount_list_from(read.complete, read.mounts);
    };
    constexpr auto kCap = yuzu::shared::fs_walk::kMaxKeptMounts;
    const auto over = list_of(yuzu::test::network_mount_lines(kCap + 1));
    CHECK(over.mounts.empty());
    CHECK_FALSE(over.complete);
    const auto at = list_of(yuzu::test::network_mount_lines(kCap));
    CHECK(at.mounts.size() == kCap);
    CHECK(at.complete);
}
#endif

#ifndef _WIN32
TEST_CASE("files mounts: the lexical spelling of a relative path or an alias of a mount point is under it",
          "[files_mounts]") {
    const auto under = [](const std::string& raw, const std::vector<std::string>& list) {
        std::error_code ec;
        return yuzu::shared::under_network_mount(mounts::lexical_root(raw, ec).string(), list);
    };
    const std::vector<std::string> rel{(fs::current_path() / "yuzu_test_rel_mount").string()};
    CHECK(under("yuzu_test_rel_mount", rel));
    CHECK(under("./yuzu_test_rel_mount/sub", rel));
    CHECK_FALSE(under("yuzu_test_rel_mounted", rel));
    const std::vector<std::string> nfs{"/mnt/nfs"};
    for (const char* alias :
         {"/mnt/nfs", "/mnt/nfs/", "/mnt//nfs", "/mnt/./nfs", "/mnt/x/../nfs", "/mnt/nfs/sub/.."})
        CHECK(under(alias, nfs));
    CHECK_FALSE(under("/mnt/nfsx", nfs));
    CHECK_FALSE(under("/mnt/nfs/../local", nfs));
}
#else
TEST_CASE("files mounts win_root_drive_refused: only a fixed disk or a nonexistent drive proceeds",
          "[files_mounts]") {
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
        CHECK(mounts::win_root_drive_refused(c.type) == c.refused);
    }
}
#endif
