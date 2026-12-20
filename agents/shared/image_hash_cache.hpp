// image_hash_cache.hpp -- a hash cache keyed on the IDENTITY of the opened image, never on path text.
//
// A process image is named by `readlink(/proc/<pid>/exe)` (or proc_pidpath): text a process can alias
// (a binary replaced after the first hash, a "(deleted)" path, a bind-mounted or namespace-different
// path with the same spelling, two pids with identical text and different images). Keying a cache on
// that text hands a later process the FIRST process's hash. The key here is taken from the fstat of
// the descriptor that was actually opened and is then hashed: device, inode, size and modification
// time and CHANGE time in nanoseconds. mtime and size are forgeable by the file's owner (a replaced
// binary padded to its old size, with utimensat() restoring the old mtime); ctime is not: only the
// kernel sets it, on every write, chmod, link and utimensat. The lookup happens AFTER the open
// (cheap) and BEFORE the read (the expensive part). Lifetime: a cache is created per ACTION and
// dropped with it (never a process-wide static), so an image replaced between two dispatches is
// always re-hashed and the key's residual (a same-nanosecond ctime) cannot outlive one action. The one
// exception is agent-core's descriptor hash: it owns one cache for the whole process, scoped to ONE action token
// (a request of another action empties it; no token means no cache), so the same bound holds. A digest taken
// inside that one-tick window stays served from the cache for the life of the action token.
#pragma once

#ifndef _WIN32
#include <sys/stat.h>
#endif

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace yuzu::shared {

/// The one text form of an identity key: device, file id, size, then the modification and change
/// times as seconds.nanoseconds. The seconds and nanoseconds are written separately: `sec * 1e9 +
/// nsec` overflows a signed 64-bit value for a far-future timestamp (undefined behaviour), and a
/// wrapped value could make two different timestamps collide.
[[nodiscard]] inline std::string identity_key_text(std::uint64_t dev, std::uint64_t id,
                                                   std::uint64_t size, long long m_sec,
                                                   long long m_nsec, long long c_sec,
                                                   long long c_nsec) {
    return std::to_string(dev) + ":" + std::to_string(id) + ":" +
           std::to_string(static_cast<long long>(size)) + ":" + std::to_string(m_sec) + "." +
           std::to_string(m_nsec) + ":" + std::to_string(c_sec) + "." + std::to_string(c_nsec);
}

#ifndef _WIN32
[[nodiscard]] inline std::string image_identity_key(const struct stat& st) {
#if defined(__APPLE__)
    const auto m_sec = static_cast<long long>(st.st_mtimespec.tv_sec);
    const auto m_nsec = static_cast<long long>(st.st_mtimespec.tv_nsec);
    const auto c_sec = static_cast<long long>(st.st_ctimespec.tv_sec);
    const auto c_nsec = static_cast<long long>(st.st_ctimespec.tv_nsec);
#else
    const auto m_sec = static_cast<long long>(st.st_mtim.tv_sec);
    const auto m_nsec = static_cast<long long>(st.st_mtim.tv_nsec);
    const auto c_sec = static_cast<long long>(st.st_ctim.tv_sec);
    const auto c_nsec = static_cast<long long>(st.st_ctim.tv_nsec);
#endif
    return identity_key_text(static_cast<std::uint64_t>(st.st_dev),
                             static_cast<std::uint64_t>(st.st_ino),
                             static_cast<std::uint64_t>(st.st_size), m_sec, m_nsec, c_sec, c_nsec);
}
#endif // !_WIN32

/// Thread-safe (the hash runs on a bounded helper thread) and bounded (cleared when it reaches
/// `kMaxEntries`, so a host with thousands of distinct images cannot grow it without limit). Own one
/// per action (see the banner); never a static.
class ImageHashCache {
public:
    [[nodiscard]] std::optional<std::string> get(const std::string& key) const {
        std::lock_guard lock(mu_);
        const auto it = map_.find(key);
        return it == map_.end() ? std::nullopt : std::optional<std::string>(it->second);
    }
    void put(const std::string& key, const std::string& hash) {
        std::lock_guard lock(mu_);
        if (map_.size() >= kMaxEntries)
            map_.clear();
        map_[key] = hash;
    }
    /// Forgets every entry: the cache of one action is emptied when another begins.
    void clear() {
        std::lock_guard lock(mu_);
        map_.clear();
    }

private:
    static constexpr std::size_t kMaxEntries = 8192;
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::string> map_;
};

} // namespace yuzu::shared
