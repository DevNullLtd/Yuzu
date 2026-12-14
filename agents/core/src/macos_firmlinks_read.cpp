// macos_firmlinks_read.cpp -- bounded read of the verified macOS firmlinks. See
// yuzu/agent/macos_firmlinks_read.hpp for why this lives in agent-core and what the worker owns.

#include <yuzu/agent/macos_firmlinks_read.hpp>

#include <yuzu/agent/bounded_single_flight.hpp>

#if defined(__APPLE__)
#include <posix_secure_read.hpp>

#include <sys/stat.h>
#endif

#include <exception>
#include <span>
#include <utility>

namespace yuzu::agent {

namespace {

// Process-wide: one read in flight, and one for the test seam (it never stands in for the real slot). Never
// destroyed, so an abandoned worker's releaser never touches a destroyed mutex.
SingleFlightSlot& g_firmlinks_slot = *new SingleFlightSlot;
SingleFlightSlot& g_firmlinks_test_slot = *new SingleFlightSlot;

using Verified = std::optional<std::vector<yuzu::shared::Firmlink>>;

#if defined(__APPLE__)

constexpr const char* kFirmlinksList = "/usr/share/firmlinks";
// 256 lines of at most 1 KiB (the parser's bounds), the most a list the parser accepts can hold.
constexpr std::size_t kMaxListBytes = yuzu::shared::kMaxFirmlinkLines * (yuzu::shared::kMaxFirmlinkLineBytes + 1);

/// The two paths are one directory: both are directories under a no-follow stat and share a device and an inode.
bool same_directory(const std::string& a, const std::string& b) {
    struct stat sa {};
    struct stat sb {};
    return ::lstat(a.c_str(), &sa) == 0 && ::lstat(b.c_str(), &sb) == 0 && S_ISDIR(sa.st_mode) && S_ISDIR(sb.st_mode) &&
           sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

/// The whole OS side, on the worker: nothing unless the list lies on the root mount, then read, parse, filter, verify.
Verified read_verified_firmlinks(const std::vector<std::string>& mount_points) {
    std::string_view list_mount;
    for (const std::string& m : mount_points)
        if (yuzu::shared::detail::path_on_or_under(kFirmlinksList, m) && m.size() > list_mount.size())
            list_mount = m;
    if (list_mount != "/")
        return std::nullopt;
    const yuzu::shared::FileRead file = yuzu::shared::read_file_no_follow(kFirmlinksList, kMaxListBytes);
    if (!file.ok())
        return std::nullopt;
    const auto pairs = yuzu::shared::parse_firmlinks(file.data);
    if (!pairs)
        return std::nullopt;
    return yuzu::shared::verified_firmlinks(yuzu::shared::probeable_firmlinks(*pairs, mount_points), &same_directory);
}

#else

Verified read_verified_firmlinks(const std::vector<std::string>&) {
    return std::nullopt; // the system volume and its Data volume exist on macOS only
}

#endif

/// One bounded call through `slot`: the call waits behind a healthy read inside its own deadline (ADR-3008 D2), the
/// worker owns copies of what it reads from, a reader that throws yields no list, and any status but Completed keeps
/// nothing.
FirmlinksRead run(SingleFlightSlot& slot, const std::vector<std::string>& mount_points, std::chrono::milliseconds deadline,
                  std::function<Verified(const std::vector<std::string>&)> reader) {
    auto flight = detail::bounded_single_flight(
        slot, deadline, SlotWait::within_deadline,
        [mounts = mount_points, reader = std::move(reader)]() -> Verified {
            try {
                return reader(mounts);
            } catch (...) {
                return std::nullopt;
            }
        });
    FirmlinksRead out;
    out.status = flight.status;
    if (flight.status == BoundedStatus::Completed && flight.value)
        out.verified = std::move(*flight.value);
    return out;
}

} // namespace

FirmlinksRead read_macos_firmlinks(const std::vector<std::string>& mount_points, std::chrono::milliseconds deadline) {
    return run(g_firmlinks_slot, mount_points, deadline, &read_verified_firmlinks);
}

FirmlinksRead read_macos_firmlinks_for_test(
    const std::vector<std::string>& mount_points, std::chrono::milliseconds deadline,
    const std::function<std::optional<std::vector<yuzu::shared::Firmlink>>(const std::vector<std::string>&)>& reader) {
    return run(g_firmlinks_test_slot, mount_points, deadline, reader);
}

} // namespace yuzu::agent
