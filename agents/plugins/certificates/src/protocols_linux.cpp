/**
 * protocols_linux.cpp -- the file and directory boundaries every OS shares (defined once, here, because
 * this is the one translation unit that names the bounded content reader) and the Linux boundaries of
 * the protocol report. Every decision is in protocols_legs.hpp; this file only binds the real reads.
 *
 * FILES. One regular file, read whole through the agent-core bounded content reader
 * (yuzu::agent::read_file_content_chunk, ADR-3008) joined by fs_read::read_bounded: no link followed, no
 * refused or network mount, no cloud placeholder, at most kMaxConfigBytes. The slice deadline is the
 * budget's deadline.
 *
 * DIRECTORIES. One level through the shared no-link walker leg (make_fs_ops). That leg reports no
 * not-found cause, so a failed open that is not a refusal reads as `absent`; a permission refusal and a
 * dataless directory read as unreadable, and a path at or under a mount the table calls a network mount
 * is refused before any call.
 */
#include "protocols_legs.hpp"

#include <fs_read.hpp>
#include <yuzu/agent/file_content_read.hpp>

#if defined(__linux__)
#include <fs_walk_posix.hpp>
#include <network_fstype.hpp>
#include <posix_secure_read.hpp>
#endif

namespace yuzu::certificates_protocols {

namespace {

namespace fr = yuzu::shared::fs_read;

[[nodiscard]] bool under_mount(std::string_view path, const std::vector<std::string>& mounts) {
    for (const auto& m : mounts)
        if (path == m || (path.starts_with(m) && path.size() > m.size() && (path[m.size()] == '/' || m == "/")))
            return true;
    return false;
}

} // namespace

FileRead read_config_file(const std::string& path, const std::vector<std::string>& refused_mounts,
                          std::chrono::steady_clock::time_point deadline) {
    FileRead out;
    const fr::ReadChunkFn chunk = [&](std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, refused_mounts, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
    fr::ReadBudget budget;
    budget.max_bytes = kMaxConfigBytes + 1; // one byte more than allowed: its arrival is the proof of over-size
    budget.deadline = deadline;
    auto r = fr::read_bounded(chunk, 0, budget, [] { return std::chrono::steady_clock::now(); });
    switch (r.stop) {
    case fr::ReadStop::complete:
        if (r.bytes.size() > kMaxConfigBytes) {
            out.status = ReadStatus::over_bound;
        } else {
            out.status = ReadStatus::ok;
            out.text = std::move(r.bytes);
        }
        break;
    case fr::ReadStop::budget_bytes:
        out.status = ReadStatus::over_bound;
        break;
    case fr::ReadStop::failed:
        out.status = r.status == fr::ReadStatus::not_found       ? ReadStatus::absent
                     : r.status == fr::ReadStatus::mount_refused ? ReadStatus::refused_mount
                                                                 : ReadStatus::unreadable;
        break;
    case fr::ReadStop::budget_time:
    case fr::ReadStop::stopped:
        out.status = ReadStatus::unreadable; // the slice clock ran out: the leg's next call sees it
        break;
    }
    detail::wipe(r.bytes); // a partial read never leaves its bytes behind
    return out;
}

ListResult list_config_dir(const yuzu::shared::fs_walk::FsOps& ops, const std::string& dir, std::size_t max_entries,
                           const std::vector<std::string>& refused_mounts) {
    using yuzu::shared::fs_walk::DirEntry;
    using yuzu::shared::fs_walk::ListError;
    ListResult out;
    if (under_mount(dir, refused_mounts)) {
        out.status = ListStatus::refused_mount;
        return out;
    }
    auto r = ops.list(dir, max_entries);
    if (r.error) {
        out.status = r.cause == ListError::permission_denied || r.cause == ListError::dataless ? ListStatus::unreadable
                                                                                                 : ListStatus::absent;
        return out;
    }
    out.status = ListStatus::ok;
    out.truncated = r.truncated;
    for (auto& e : r.entries) {
        if (e.type == DirEntry::Type::file)
            out.names.push_back(std::move(e.name));
        else if (e.type == DirEntry::Type::dir)
            out.dirs.push_back(std::move(e.name));
    }
    return out;
}

#if defined(__linux__)

Boundaries make_os_boundaries(std::chrono::steady_clock::time_point deadline) {
    // The network mounts of this process's mount table; an unreadable table leaves the list empty (the
    // content reader still judges the filesystem of the file it opens).
    std::vector<std::string> mounts;
    if (const auto table = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", 16 * 1024 * 1024); table.ok())
        mounts = yuzu::shared::network_mount_points(table.data);
    const auto ops = std::make_shared<const yuzu::shared::fs_walk::FsOps>(yuzu::shared::fs_walk::make_fs_ops(mounts));
    Boundaries b;
    b.read_file = [mounts, deadline](const std::string& path) { return read_config_file(path, mounts, deadline); };
    b.list_dir = [ops, mounts](const std::string& dir, std::size_t max) { return list_config_dir(*ops, dir, max, mounts); };
    b.out_of_time = [deadline] { return std::chrono::steady_clock::now() >= deadline; };
    return b;
}

#endif // defined(__linux__)

} // namespace yuzu::certificates_protocols
