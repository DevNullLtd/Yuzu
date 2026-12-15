// macos_firmlinks_read.cpp -- bounded read of the verified macOS firmlinks. See
// yuzu/agent/macos_firmlinks_read.hpp for why this lives in agent-core and what the worker owns.

#include <yuzu/agent/macos_firmlinks_read.hpp>

#include <yuzu/agent/bounded_single_flight.hpp>

#if defined(__APPLE__)
#include <posix_secure_read.hpp>

#include <sys/stat.h>
#endif

#include <exception>
#include <optional>
#include <string>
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

/// The device and inode of the directory at the plain absolute path `path`, reached one component at a time from `/`
/// with no link followed at any hop, so a link planted inside the path is refused, never crossed.
std::optional<std::pair<dev_t, ino_t>> directory_identity(const std::string& path) {
    yuzu::shared::DirOpen current = yuzu::shared::open_dir_no_follow("/");
    if (!current.opened())
        return std::nullopt;
    std::size_t at = 1;
    while (at < path.size()) {
        const std::size_t end = path.find('/', at);
        const std::string name = path.substr(at, end == std::string::npos ? std::string::npos : end - at);
        yuzu::shared::DirOpen next = yuzu::shared::open_dir_no_follow_at(current.dir.fd(), name.c_str());
        if (!next.opened())
            return std::nullopt;
        current = std::move(next);
        at = end == std::string::npos ? path.size() : end + 1;
    }
    struct stat st {};
    if (::fstat(current.dir.fd(), &st) != 0 || !S_ISDIR(st.st_mode))
        return std::nullopt;
    return std::pair{st.st_dev, st.st_ino};
}

/// The two paths are one directory: both open as directories without a link at any hop and share a device and an inode.
bool same_directory(const std::string& a, const std::string& b) {
    const auto ia = directory_identity(a);
    const auto ib = directory_identity(b);
    return ia && ib && *ia == *ib;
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
