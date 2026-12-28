#pragma once

/**
 * trusted_scratch_dir.hpp -- a scratch directory on a filesystem the descriptor hash trusts (POSIX).
 *
 * The hash refuses a file whose filesystem is not on the trusted list (agents/shared/open_descriptors_hash.hpp,
 * posix_fs_trusted), and a runner's temp directory can be on one that is not (overlayfs, tmpfs, NFS). A fixture
 * file that must be hashed goes in the first directory below that is on a trusted filesystem; when none is, it stays
 * in the temp directory and the case skips, or fails where CI requires it (YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE).
 * The trust test is posix_fs_trusted itself, never a copy of its list.
 *
 * choose_trusted_dir is pure: the candidates and the trust test are parameters, so a case feeds both.
 * TrustedScratchDir is the thin OS shell.
 */

#if defined(__linux__) || defined(__APPLE__)

#include <open_descriptors_hash.hpp>
#include <yuzu/agent/scoped_fd.hpp>

#include "test_helpers.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/mount.h>
#else
#include <sys/vfs.h>
#endif

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::test {

/// Where a fixture file goes: a trusted directory when one exists, or the temp directory whatever its filesystem.
enum class Volume { trusted_if_possible, temp };

/// The first of `candidates`, in order, that `trusted` accepts; none when none is.
[[nodiscard]] inline std::optional<std::filesystem::path>
choose_trusted_dir(const std::vector<std::filesystem::path>& candidates,
                   const std::function<bool(const std::filesystem::path&)>& trusted) {
    for (const auto& dir : candidates)
        if (trusted(dir))
            return dir;
    return std::nullopt;
}

/// The directories a fixture may use, in order: temp, /var/tmp, $HOME, the current directory.
[[nodiscard]] inline std::vector<std::filesystem::path> scratch_candidates() {
    std::vector<std::filesystem::path> out{std::filesystem::temp_directory_path(), "/var/tmp"};
    if (const char* home = yuzu::test::get_env("HOME"); home != nullptr && home[0] != '\0')
        out.emplace_back(home);
    std::error_code ec;
    if (auto cwd = std::filesystem::current_path(ec); !ec)
        out.push_back(std::move(cwd));
    return out;
}

/// Whether `dir` is writable and on a filesystem posix_fs_trusted accepts.
[[nodiscard]] inline bool dir_usable_and_trusted(const std::filesystem::path& dir) {
    if (::access(dir.c_str(), W_OK | X_OK) != 0)
        return false;
    const yuzu::agent::ScopedFd fd{::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    return fd.valid() && yuzu::shared::posix_fs_trusted(fd.get());
}

/// The filesystem of `dir` for a message: Linux f_type in hex, macOS the type name.
[[nodiscard]] inline std::string fs_description(const std::filesystem::path& dir) {
    struct statfs sf{};
    if (::statfs(dir.c_str(), &sf) != 0)
        return "unreadable";
#if defined(__APPLE__)
    return sf.f_fstypename;
#else
    char hex[32];
    std::snprintf(hex, sizeof hex, "0x%llx", static_cast<unsigned long long>(static_cast<unsigned long>(sf.f_type)));
    return hex;
#endif
}

/// A directory of its own for one fixture, made only when the temp directory is not on a trusted filesystem and
/// another candidate is; `path` is empty otherwise. Removed with its contents, so a failing REQUIRE leaves nothing.
struct TrustedScratchDir {
    std::filesystem::path path;
    std::filesystem::path temp = std::filesystem::temp_directory_path();
    bool found = false; // a trusted directory exists for this fixture

    explicit TrustedScratchDir(Volume volume = Volume::trusted_if_possible) {
        if (volume == Volume::temp)
            return;
        const auto chosen = choose_trusted_dir(scratch_candidates(), dir_usable_and_trusted);
        found = chosen.has_value();
        if (!found || *chosen == temp)
            return;
        const auto dir = *chosen / unique_temp_path("yuzu_test_scratch_").filename();
        std::error_code ec;
        if (std::filesystem::create_directory(dir, ec))
            path = dir;
        else
            found = false;
    }
    ~TrustedScratchDir() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
    TrustedScratchDir(const TrustedScratchDir&) = delete;
    TrustedScratchDir& operator=(const TrustedScratchDir&) = delete;

    /// The directory fixture files go in.
    [[nodiscard]] const std::filesystem::path& dir() const { return path.empty() ? temp : path; }

    /// The reason for a SKIP-or-FAIL when the fixture's file is on an untrusted filesystem.
    [[nodiscard]] std::string untrusted_reason() const {
        return "no scratch directory is on a trusted filesystem; the temp directory's filesystem is " +
               fs_description(temp);
    }
};

} // namespace yuzu::test

#endif
