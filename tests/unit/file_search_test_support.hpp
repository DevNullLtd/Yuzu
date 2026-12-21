/**
 * file_search_test_support.hpp -- helpers shared by the file_search unit TUs (driver, volumes, local
 * dispatcher, POSIX shell): a mountinfo table built a line at a time, the row splitter and prefix test, a
 * yuzu_test_ directory under a canonical base, the choice of a base the files plugin searches on this host, and a guard that pins agent core's device load reading.
 * Header-only and inline.
 */
#pragma once

#include <catch2/catch_test_macros.hpp>

#include "device_load_read.hpp"
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <file_search_volume_plan.hpp>
#include <network_fstype.hpp>
#if defined(__linux__)
#include <mount_table_read.hpp>
#endif
#if !defined(_WIN32)
#if defined(__APPLE__)
#include <sys/mount.h>
#include <sys/param.h>
#else
#include <linux/magic.h>
#include <sys/vfs.h>
#endif
#endif

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace yuzu::file_search_test {

/// A /proc/self/mountinfo table built a line at a time.
struct Mounts {
    std::string text;
    int id{1};
    Mounts& add(const std::string& mp, const std::string& fstype, const std::string& label = "8:1",
                const std::string& root = "/", const std::string& source = "/dev/x") {
        text += std::to_string(id++) + " 1 " + label + " " + root + " " + mp + " rw - " + fstype + " " + source + " rw\n";
        return *this;
    }
    [[nodiscard]] yuzu::shared::MountTable table() const { return yuzu::shared::mount_entries(text); }
};

/// The '|'-separated columns of one row.
inline std::vector<std::string> split(const std::string& row) {
    std::vector<std::string> out;
    std::size_t at = 0;
    for (;;) {
        const auto bar = row.find('|', at);
        out.push_back(row.substr(at, bar == std::string::npos ? std::string::npos : bar - at));
        if (bar == std::string::npos)
            return out;
        at = bar + 1;
    }
}

inline bool starts(const std::string& s, const std::string& p) {
    return s.rfind(p, 0) == 0;
}

#if !defined(_WIN32)
/// What the OS itself says about `root`'s filesystem, independent of the rows under test: true when it is a type the
/// plan's allow-list admits. That allow-list is `is_searchable_local_fstype` in agents/shared/network_fstype.hpp. macOS
/// calls it over the statfs type name. Linux statfs returns no type name, so the Linux branch spells ext4, xfs and
/// btrfs by magic number: a hand-kept subset of that allow-list, which must stay inside it (0xEF53 covers ext2, ext3
/// and ext4). No runner-specific flag is needed or trusted: a host whose workspace is on another filesystem keeps the
/// refused branch of its caller, and a host whose workspace is on one of these must have searched it.
inline bool filesystem_is_searchable(const std::filesystem::path& root) {
    struct statfs sf {};
    if (::statfs(root.c_str(), &sf) != 0)
        return false;
#if defined(__APPLE__)
    return yuzu::shared::is_searchable_local_fstype(sf.f_fstypename);
#else
    const auto magic = static_cast<unsigned long>(sf.f_type);
    return magic == static_cast<unsigned long>(EXT4_SUPER_MAGIC) || magic == static_cast<unsigned long>(XFS_SUPER_MAGIC) ||
           magic == static_cast<unsigned long>(BTRFS_SUPER_MAGIC);
#endif
}
#endif

/// The plan's verdict on one directory, in the driver's own terms (file_search_driver.hpp): `unreadable` is the
/// driver's mount_table_unreadable (no table, a malformed one, or a plan that does not describe the root);
/// `searched` is a unit for the mount that CONTAINS the root; `refused` is any other plan, a mount below the root
/// with a unit of its own notwithstanding.
enum class BaseVerdict { searched, refused, unreadable };

struct Judgement {
    BaseVerdict verdict{BaseVerdict::unreadable};
    std::string detail; ///< why, in volume-row words: the refused rows or the unreadable cause
};

/// The files plugin's volume plan for a root on `table` (as the plugin reads it, as Linux plans it), judged the way
/// the driver judges it. A root on a filesystem off the allow-list (tmpfs, say) has no unit and the plugin answers
/// `not_searched` for it.
inline Judgement judge_base(const std::optional<yuzu::shared::MountTable>& table, const std::string& root) {
    namespace fsr = yuzu::shared::file_search;
    if (!table)
        return {BaseVerdict::unreadable, "the mount table could not be read in full"};
    if (table->malformed > 0)
        return {BaseVerdict::unreadable, "the mount table has a row that does not parse"};
    const auto plan = fsr::build_plan(*table, root, fsr::Os::linux_os);
    if (!plan.valid)
        return {BaseVerdict::unreadable, "no mount in the table contains " + root};
    if (fsr::volume_for(plan, root))
        return {BaseVerdict::searched, {}};
    std::string rows;
    for (const auto& r : plan.refused)
        rows += "volume|" + r.mount_point + '|' + r.fstype + "|not_searched|" + fsr::to_token(r.reason) + '\n';
    return {BaseVerdict::refused, rows};
}

/// The mounts the plugin reads for a search of `root` (its keep rule, file_search_posix.cpp keep_for).
inline std::function<bool(const yuzu::shared::MountEntry&)> keep_for_root(std::string root) {
    namespace fsr = yuzu::shared::file_search;
    return [root = std::move(root)](const yuzu::shared::MountEntry& e) {
        return fsr::kept_for_plan(e, root, fsr::Os::linux_os);
    };
}

/// judge_base over this host's real mount table, read with the plugin's own keep rule. A case that runs the loaded
/// plugin over a Fixture needs the walk's rows, so it needs a tree the plan searches: which filesystem holds the
/// build root or the temp directory is a fact of the host, not of the code under test. Only Linux is read: on macOS
/// the build root and the temp directory are on the system volume, which the plan searches, and a root elsewhere is
/// not judged here (statfs, filesystem_is_searchable, is the check that stays independent of the plan).
inline Judgement host_judgement(const std::filesystem::path& root) {
#if defined(__linux__)
    const std::string r = root.string();
    return judge_base(yuzu::shared::fs_walk::read_mount_table(keep_for_root(r)), r);
#else
    (void)root;
    return {BaseVerdict::searched, {}};
#endif
}

/// Pins agent core's device load reading to a quiet device while it lives, so a case that runs a real slice does
/// not depend on the host's load; the real reader is restored on destruction. A case that wants another reading
/// installs its own function after this guard.
struct QuietDeviceLoad {
    QuietDeviceLoad() { yuzu::agent::detail::set_device_load_for_test(&quiet, true); }
    ~QuietDeviceLoad() { yuzu::agent::detail::set_device_load_for_test(nullptr, false); }
    QuietDeviceLoad(const QuietDeviceLoad&) = delete;
    QuietDeviceLoad& operator=(const QuietDeviceLoad&) = delete;
    static yuzu::shared::DeviceLoadReading quiet(yuzu::agent::DeviceLoadBaseline&) {
        return {0.0, 0.0, 0.0, {yuzu::shared::PowerSource::no_battery, -1}};
    }
};

/// The canonical build root (MESON_BUILD_ROOT) or, with none, the canonical temp directory.
inline std::filesystem::path default_fixture_base() {
    namespace fs = std::filesystem;
    if (const char* b = yuzu::test::get_env("MESON_BUILD_ROOT"); b != nullptr && *b != '\0')
        return fs::canonical(fs::path{b});
    return fs::canonical(fs::temp_directory_path());
}

/// A directory under `base` (default: default_fixture_base()), named `prefix` plus the helpers' process salt, removed
/// afterwards. `prefix` starts with "yuzu_test_".
struct Fixture {
    std::filesystem::path root;
    explicit Fixture(const char* prefix, const std::filesystem::path& base = default_fixture_base()) {
        namespace fs = std::filesystem;
        root = base / yuzu::test::unique_temp_path(prefix).filename();
        fs::create_directories(root);
        root = fs::canonical(root);
    }
    ~Fixture() {
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
    }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;
};

/// What choose_base decided: a base to use, a skip (no candidate is searched, and the OS does not say one should
/// be), or a failure (the OS says a candidate is on a searched filesystem and the plan did not search it).
struct BaseChoice {
    enum class Kind { found, skip, fail } kind{Kind::skip};
    std::filesystem::path base;
    std::string why; ///< the SKIP or FAIL text
};

/// The first of `candidates`, in order, that `judge` says the plan searches. A candidate that `os_searchable` (an
/// answer independent of the plan) says is on a searched filesystem, yet the plan did not search, is a failure with
/// the plan's rows: the skip must never hide a plan that stopped searching what it should. Otherwise nothing is
/// searched, and the skip text names each candidate and why it was not.
inline BaseChoice choose_base(const std::vector<std::filesystem::path>& candidates,
                              const std::function<Judgement(const std::filesystem::path&)>& judge,
                              const std::function<bool(const std::filesystem::path&)>& os_searchable) {
    std::string tried;
    for (const auto& c : candidates) {
        const Judgement j = judge(c);
        if (j.verdict == BaseVerdict::searched)
            return {BaseChoice::Kind::found, c, {}};
        if (os_searchable(c))
            return {BaseChoice::Kind::fail, {},
                    "the OS says " + c.string() + " is on a filesystem the plan searches, yet the plan did not search it:\n" +
                        j.detail};
        tried += "\n  " + c.string() + ": " + (j.verdict == BaseVerdict::refused ? "its filesystem is refused:\n" : "") + j.detail;
    }
    return {BaseChoice::Kind::skip, {},
            "no directory on this host is on a filesystem the files plugin searches; tried:" + tried};
}

#if !defined(_WIN32)
/// The directory a case that runs the loaded plugin over a Fixture builds its tree under: the build root, else the
/// temp directory, else /var/tmp, the first the plan searches (a runner may keep its workspace and /tmp on tmpfs,
/// which the plan refuses). Skips, or fails, as choose_base says.
inline std::filesystem::path searched_fixture_base() {
    namespace fs = std::filesystem;
    std::vector<fs::path> candidates{default_fixture_base()};
    std::error_code ec;
    for (const fs::path& next : {fs::temp_directory_path(), fs::path{"/var/tmp"}}) {
        const auto c = fs::canonical(next, ec);
        if (!ec && std::ranges::find(candidates, c) == candidates.end())
            candidates.push_back(c);
    }
    const BaseChoice choice = choose_base(candidates, host_judgement, filesystem_is_searchable);
    if (choice.kind == BaseChoice::Kind::skip)
        SKIP(choice.why);
    if (choice.kind == BaseChoice::Kind::fail)
        FAIL(choice.why);
    return choice.base;
}
#endif

} // namespace yuzu::file_search_test
