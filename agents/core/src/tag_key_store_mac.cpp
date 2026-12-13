// tag_key_store_mac.cpp -- the macOS operations behind the device tag key (tag_key_store.hpp has the
// contract). Compiles to nothing elsewhere.
//
//  - read_file   opens `tag.key` without following a link (the flags of posix_secure_read.hpp), then
//                judges the OPEN descriptor with fstat: a regular file, exactly one link, owned by the
//                effective user, mode exactly 0600. It never looks at the name again. Reads at most
//                kMaxFileBytes. Writes, moves and deletes nothing.
//  - write_temp  creates a randomly named file beside the key with O_CREAT | O_EXCL | O_NOFOLLOW at 0600,
//                asserts 0600 on the descriptor, writes and flushes.
//  - publish     renameatx_np with RENAME_EXCL, which refuses to replace an existing file; a filesystem
//                that cannot do that answers `failed`, never a link-and-unlink stand-in (it leaves a window
//                with two links, which the load refuses). A replacing publish is rename.
//
// The whole protection is owner and mode: the file is as readable as the effective user's account (root
// for the LaunchDaemon), and nothing wraps it.

#ifdef __APPLE__

#include <yuzu/agent/tag_key_store.hpp>

#include <atomic_file_write.hpp>
#include <posix_secure_read.hpp>
#include <tag_key_format.hpp>

#include <cerrno>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/stdio.h> // renameatx_np, RENAME_EXCL
#include <unistd.h>

namespace yuzu::agent {

namespace {

namespace tk = yuzu::shared::tag_key;

constexpr mode_t kKeyMode = 0600;

TagKeyFileRead read_file(const std::filesystem::path& file) {
    TagKeyFileRead out;
    const yuzu::shared::ScopedFile fd{::open(file.c_str(), yuzu::shared::detail::kFileFlags)};
    if (!fd.valid()) {
        if (errno == ENOENT)
            out.absent = true;
        else
            out.reason = errno == ELOOP ? TagKeyReason::not_regular : TagKeyReason::io_error;
        return out;
    }
    struct stat st {};
    if (::fstat(fd.fd(), &st) != 0) {
        out.reason = TagKeyReason::io_error;
        return out;
    }
    if (!S_ISREG(st.st_mode))
        out.reason = TagKeyReason::not_regular;
    else if (st.st_nlink != 1)
        out.reason = TagKeyReason::extra_links;
    else if (st.st_uid != ::geteuid() || (st.st_mode & 07777) != kKeyMode)
        out.reason = TagKeyReason::insecure_mode;
    if (out.reason != TagKeyReason::none)
        return out;
    // One byte past the cap: a longer file is oversize without being read to its end.
    out.bytes.assign(tk::kMaxFileBytes + 1, '\0');
    std::size_t total = 0;
    while (total < out.bytes.size()) {
        const ssize_t got = ::read(fd.fd(), out.bytes.data() + total, out.bytes.size() - total);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
        if (got == 0)
            break;
        total += static_cast<std::size_t>(got);
    }
    if (total > tk::kMaxFileBytes) {
        out.reason = TagKeyReason::oversize;
        return out;
    }
    out.bytes.resize(total);
    return out;
}

TagKeyTempWrite write_temp(const std::filesystem::path& data_dir, std::string_view bytes) {
    TagKeyTempWrite out;
    const std::filesystem::path temp =
        data_dir / (std::string(kTagKeyFileName) + ".tmp." + yuzu::shared::detail::temp_suffix());
    // The guard is declared first so it runs last, after the descriptor is closed.
    std::optional<yuzu::shared::detail::TempFileGuard> remove_on_failure;
    {
        const yuzu::shared::ScopedFile fd{
            ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, kKeyMode)};
        if (!fd.valid()) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
        remove_on_failure.emplace(temp);
        // Exactly 0600 whatever the umask, asserted on the descriptor and not on the name.
        if (::fchmod(fd.fd(), kKeyMode) != 0) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
        std::size_t written = 0;
        while (written < bytes.size()) {
            const ssize_t put = ::write(fd.fd(), bytes.data() + written, bytes.size() - written);
            if (put < 0 && errno == EINTR)
                continue;
            if (put <= 0) {
                out.reason = TagKeyReason::io_error;
                return out;
            }
            written += static_cast<std::size_t>(put);
        }
        if (yuzu::shared::durable_fsync(fd.fd()) != 0) {
            out.reason = TagKeyReason::io_error;
            return out;
        }
    }
    remove_on_failure->dismiss();
    out.temp = temp;
    return out;
}

TagKeyPublish publish(const std::filesystem::path& temp, const std::filesystem::path& file, bool replace) {
    if (replace)
        return ::rename(temp.c_str(), file.c_str()) == 0 ? TagKeyPublish::published : TagKeyPublish::failed;
    if (::renameatx_np(AT_FDCWD, temp.c_str(), AT_FDCWD, file.c_str(), RENAME_EXCL) == 0)
        return TagKeyPublish::published;
    return errno == EEXIST ? TagKeyPublish::exists : TagKeyPublish::failed;
}

} // namespace

namespace detail {

TagKeyOps os_ops() {
    TagKeyOps ops;
    ops.read_file = &read_file;
    ops.write_temp = &write_temp;
    ops.publish = &publish;
    return ops;
}

} // namespace detail

} // namespace yuzu::agent

#endif // __APPLE__
