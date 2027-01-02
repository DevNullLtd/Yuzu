// macos_firmlinks_read.cpp -- bounded read of the verified macOS firmlinks. See
// yuzu/agent/macos_firmlinks_read.hpp for why this lives in agent-core and what the worker owns.

#include <yuzu/agent/macos_firmlinks_read.hpp>

#include <yuzu/agent/bounded_single_flight.hpp>

#if defined(__APPLE__)
#include <macos_name_fold.hpp>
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

/// The two paths are one directory: both open as directories without a link at any hop and share a device and an inode.
bool same_directory(const std::string& a, const std::string& b) {
    const auto ia = yuzu::shared::directory_identity_no_follow(a);
    const auto ib = yuzu::shared::directory_identity_no_follow(b);
    return ia && ib && *ia == *ib;
}

/// The whole OS side, on the worker: nothing unless the list lies on the root mount, then read, parse, filter, verify.
Verified read_verified_firmlinks(const std::vector<std::string>& mount_points,
                                 const std::vector<std::string>& pair_mounts) {
    if (!yuzu::shared::firmlink_list_on_root(mount_points, &yuzu::shared::macos_mount_fold))
        return std::nullopt;
    const yuzu::shared::FileRead file = yuzu::shared::read_file_no_follow(kFirmlinksList, kMaxListBytes);
    if (!file.ok())
        return std::nullopt;
    const auto pairs = yuzu::shared::parse_firmlinks(file.data);
    if (!pairs)
        return std::nullopt;
    return yuzu::shared::verified_firmlinks(yuzu::shared::probeable_firmlinks(*pairs, pair_mounts,
                                                                          &yuzu::shared::macos_mount_fold),
                                            &same_directory);
}

#else

Verified read_verified_firmlinks(const std::vector<std::string>&, const std::vector<std::string>&) {
    return std::nullopt; // the system volume and its Data volume exist on macOS only
}

#endif

/// One bounded call through `slot`: the call waits behind a healthy read inside its own deadline (ADR-3008 D2), the
/// worker owns copies of what it reads from, a reader that throws yields no list, and any status but Completed keeps
/// nothing.
using Reader = std::function<Verified(const std::vector<std::string>&, const std::vector<std::string>&)>;

FirmlinksRead run(SingleFlightSlot& slot, const std::vector<std::string>& mount_points,
                  const std::vector<std::string>& pair_mounts, std::chrono::milliseconds deadline, Reader reader) {
    auto flight = detail::bounded_single_flight(
        slot, deadline, SlotWait::within_deadline,
        [mounts = mount_points, pairs = pair_mounts, reader = std::move(reader)]() -> Verified {
            try {
                return reader(mounts, pairs);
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

FirmlinksRead read_macos_firmlinks(const std::vector<std::string>& mount_points,
                                   const std::vector<std::string>& pair_mounts, std::chrono::milliseconds deadline) {
    return run(g_firmlinks_slot, mount_points, pair_mounts, deadline, &read_verified_firmlinks);
}

FirmlinksRead read_macos_firmlinks_for_test(const std::vector<std::string>& mount_points,
                                            const std::vector<std::string>& pair_mounts,
                                            std::chrono::milliseconds deadline, const Reader& reader) {
    return run(g_firmlinks_test_slot, mount_points, pair_mounts, deadline, reader);
}

} // namespace yuzu::agent
