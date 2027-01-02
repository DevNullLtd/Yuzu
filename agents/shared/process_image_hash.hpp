#pragma once
// Synchronous primitives. The caller owns the deadline and worker lifetime.
#include <bounded_file_hash.hpp>
#include <helper_budget.hpp>
#include <open_descriptors_hash.hpp>
#include <image_hash_cache.hpp>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#ifdef __linux__
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include <local_path_policy.hpp>
#ifdef _WIN32
#include <fs_walk_win.hpp>
#include <win_no_reparse_open.hpp>
#include <win_str.hpp>
#else
#include <fs_walk_posix.hpp>
#endif
#endif
namespace yuzu::shared::process_image {
inline constexpr std::size_t kMaxImageHashBytes = 512ull * 1024 * 1024;
#if defined(__linux__)
struct ImageHash {
    std::string key;
    std::string hash;
};

inline ImageHash hash_linux_image(unsigned long pid, std::chrono::steady_clock::time_point deadline,
                                  const std::shared_ptr<yuzu::shared::ImageHashCache>& cache) {
    ImageHash out;
    yuzu::shared::ScopedFile fd{::open(("/proc/" + std::to_string(pid) + "/exe").c_str(),
                                       O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)};
    if (!fd.valid())
        return out;
    struct stat st{};
    if (::fstat(fd.fd(), &st) != 0 || !S_ISREG(st.st_mode))
        return out;
    // Identity of the OPENED image (dev, inode, size, mtime): looked up after the open and before
    // the read, so the expensive hash runs once per distinct image and a replaced image never gets
    // a stale hash.
    out.key = yuzu::shared::image_identity_key(st);
    if (auto hit = cache->get(out.key)) {
        out.hash = std::move(*hit);
        return out;
    }
    // The hash of the opened image: refused before its first read when the filesystem's stamp does
    // not move with every write or the image is over the cap (never truncated), and given only when
    // the stamp after the read is the stamp before it. Each refusal has its marker
    // (stable_hash_field), never an empty hash (which means unreadable or not a regular file); only
    // a digest is cached.
    const auto r = yuzu::shared::hash_fd_stable(fd.fd(), kMaxImageHashBytes, deadline);
    out.hash = yuzu::shared::stable_hash_field(r);
    if (r.outcome == yuzu::shared::DescriptorHashOutcome::ok)
        cache->put(out.key, out.hash);
    return out;
}

#else
using ImageGuard = yuzu::shared::local_path::LocalPathGuard;
// The hash of an image whose path text is to be judged: "" when the guard refuses the path, the
// file will not open, is not a disk file or fails to read. The caller runs it on a bounded helper,
// which owns the handle.
inline std::string hash_judged_image(const std::string& path, const ImageGuard& guard,
                                     std::chrono::steady_clock::time_point deadline) {
    if (yuzu::shared::local_path::refused(guard.refusal(path)))
        return {};
#ifdef _WIN32
    const auto opened = yuzu::win::open_file_no_reparse(yuzu::win::to_wide(path));
    if (opened.status != yuzu::win::NoReparseOpen::ok)
        return {};
    const HANDLE file = opened.file.get(); // owned by `opened`; closed on every exit path
    if (::GetFileType(file) != FILE_TYPE_DISK)
        return {};
    const auto before = yuzu::shared::fs_walk::content_stamp(file);
    if (!before)
        return {};
    if (before->size > kMaxImageHashBytes)
        return yuzu::shared::kHashUnavailableTooLarge;
    std::uint64_t bytes = 0;
    const auto hashed = yuzu::shared::hash_stream_bounded(
        [&](unsigned char* buf, std::size_t len) -> long long {
            DWORD got = 0;
            if (!::ReadFile(file, buf, static_cast<DWORD>(len), &got, nullptr))
                return -1;
            bytes += got;
            return static_cast<long long>(got);
        },
        kMaxImageHashBytes, deadline);
    switch (hashed.status) {
    case yuzu::shared::HashStatus::ok:
        break;
    case yuzu::shared::HashStatus::oversize:
        return yuzu::shared::kHashUnavailableTooLarge; // grew past the cap
    case yuzu::shared::HashStatus::timeout:
        return yuzu::shared::kHashUnavailableTimeout;
    default:
        return {};
    }
    const auto after = yuzu::shared::fs_walk::content_stamp(file);
    if (!after || !yuzu::shared::read_was_stable(*after == *before, bytes, before->size))
        return yuzu::shared::kHashUnavailableChanged;
    return hashed.hex;
#else
    const auto opened = yuzu::shared::fs_walk::PosixFs{}.open_checked(path);
    if (!opened)
        return {};
    return yuzu::shared::stable_hash_field(
        yuzu::shared::hash_fd_stable(opened->file.fd(), kMaxImageHashBytes, deadline));
#endif
}

#endif
} // namespace yuzu::shared::process_image
