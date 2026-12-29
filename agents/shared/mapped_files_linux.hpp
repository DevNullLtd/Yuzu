#pragma once

/**
 * mapped_files_linux.hpp -- the files one Linux process has mapped as code, from /proc/<pid>/maps.
 * Portable and pure: the source is fed by fixtures on every host.
 *
 * A row is a line that is executable, has an inode and names a path. Its identity is the line's own
 * device and inode, which is the superblock's device: on btrfs subvolumes it differs from the
 * st_dev of the file, and the digest of such a file reads `path_unavailable`, never a wrong one.
 */

#include <mapped_files.hpp>
#include <open_descriptors_linux.hpp>
#include <proc_net_sockets.hpp> // whole_number, on every OS

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::shared {

/// st_dev from the kernel's major and minor numbers, as glibc's makedev encodes them.
[[nodiscard]] constexpr std::uint64_t linux_st_dev(std::uint32_t major, std::uint32_t minor) noexcept {
    return (std::uint64_t{major & 0x00000fffu} << 8) | (std::uint64_t{major & 0xfffff000u} << 32) |
           std::uint64_t{minor & 0x000000ffu} | (std::uint64_t{minor & 0xffffff00u} << 12);
}

/// A line that is not one of /proc/<pid>/maps.
struct MapsLineError {};

/// One line without its newline: `address perms offset major:minor inode [path]`. No row for a line
/// that is not executable, has inode 0 or names no path (`[heap]`, `[vdso]`, anonymous memory). The
/// kernel writes a newline in a path as `\012`; a ` (deleted)` it adds stays in the text and marks
/// the file unlinked.
[[nodiscard]] inline std::expected<std::optional<MappedFile>, MapsLineError>
parse_maps_line(std::string_view line) {
    const std::string_view address = detail::next_token(line);
    const std::string_view perms = detail::next_token(line);
    const std::string_view offset = detail::next_token(line);
    const std::string_view device = detail::next_token(line);
    const std::string_view inode_text = detail::next_token(line);

    const auto dash = address.find('-');
    const auto colon = device.find(':');
    if (dash == std::string_view::npos || colon == std::string_view::npos || perms.size() != 4 ||
        !proc_net::detail::whole_number(address.substr(0, dash), 16) ||
        !proc_net::detail::whole_number(address.substr(dash + 1), 16) ||
        !proc_net::detail::whole_number(offset, 16))
        return std::unexpected(MapsLineError{});
    const auto major = proc_net::detail::whole_number(device.substr(0, colon), 16);
    const auto minor = proc_net::detail::whole_number(device.substr(colon + 1), 16);
    const auto inode = proc_net::detail::whole_number(inode_text, 10);
    constexpr std::uint64_t kMaxDevice = 0xFFFFFFFFu;
    if (!major || !minor || !inode || *major > kMaxDevice || *minor > kMaxDevice)
        return std::unexpected(MapsLineError{});

    const auto start = line.find_first_not_of(" \t"); // the path is the rest, spaces and all
    if (perms[2] != 'x' || *inode == 0 || start == std::string_view::npos || line[start] != '/')
        return std::nullopt;
    line.remove_prefix(start);
    std::string path;
    path.reserve(line.size());
    for (std::size_t i = 0; i < line.size(); ++i) {
        if (line.substr(i).starts_with("\\012")) {
            path.push_back('\n');
            i += 3;
        } else {
            path.push_back(line[i]);
        }
    }
    const LinkState link = path.ends_with(" (deleted)") ? LinkState::unlinked : LinkState::linked;
    return MappedFile{.path = std::move(path), .dev = linux_st_dev(static_cast<std::uint32_t>(*major),
                                          static_cast<std::uint32_t>(*minor)),
                      .ino = *inode,
                      .link = link};
}

/// Fields 26 to 28 of a stat line (start code, end code, start stack), counted after the last `)`:
/// where the image the process runs was loaded. An exec changes them and not the start ticks. Nothing
/// for a shorter line.
[[nodiscard]] inline std::optional<std::string> parse_stat_image_mark(std::string_view stat) {
    const auto close = stat.rfind(')');
    if (close == std::string_view::npos)
        return std::nullopt;
    stat.remove_prefix(close + 1);
    for (int field = 3; field <= 25; ++field)
        detail::next_token(stat);
    std::string mark;
    for (int field = 26; field <= 28; ++field) {
        const std::string_view token = detail::next_token(stat);
        if (token.empty())
            return std::nullopt;
        mark.append(token).push_back(' ');
    }
    return mark;
}

/// The reads of one /proc/<pid>.
struct LinuxMapsSource {
    std::function<RawRead(const char* name, std::size_t cap)> read;
};

/// One process's mapped files, read between two stat reads: rows are returned only when the closing
/// read shows the same live process running the same image.
inline ProcessDescriptors assemble_linux_mapped(std::uint32_t pid, const LinuxMapsSource& source,
                                                DescriptorBudget& budget) {
    using enum ProcessOutcome;
    ProcessDescriptors out;
    out.pid = pid;
    detail::ErrorLog errors;
    MappedAccount account{budget};
    const auto finish = [&](ProcessOutcome outcome) {
        out.outcome = outcome;
        out.error = errors.first;
        out.refused = errors.tally.refused;
        if (!outcome_has_rows(outcome)) {
            account.give_back();
            out.rows.clear();
        }
        return std::move(out); // `out` is a by-reference capture: a plain return would copy the rows
    };

    const RawRead first = source.read("stat", kStatCap);
    if (first.error != RawRead::Err::none) {
        errors.note(detail::errno_of(first));
        const FieldCause cause = cause_of(first);
        return finish(cause == FieldCause::exited              ? exited
                      : cause == FieldCause::permission_denied ? refused
                                                               : unreadable);
    }
    const auto opening = proc_perf::parse_linux_pid_stat_fields(first.data);
    const auto started = parse_stat_start_ticks(first.data);
    if (!opening || !started) {
        errors.note(EIO);
        return finish(unreadable);
    }
    out.start_token = *started;
    if (detail::leaving(*opening))
        return finish(opening->num_threads.value_or(0) > 1 ? leader_exited : exited);

    ProcessOutcome cut = complete; // the first of a cap, the budget or an error
    const auto note_cut = [&cut, &budget](ProcessOutcome outcome) {
        if (cut == complete)
            cut = outcome;
        detail::note_list_stop(budget, outcome);
    };
    // ponytail: the whole file under a cap. A line reader if a prefix of a longer file must be kept.
    const RawRead maps = source.read("maps", kMapsReadCap);
    if (maps.error == RawRead::Err::oversized) {
        note_cut(partial_descriptor_cap);
    } else if (maps.error != RawRead::Err::none) {
        errors.note(detail::errno_of(maps));
        return finish(detail::outcome_after_open(cause_of(maps)));
    } else {
        std::string_view text = maps.data;
        for (std::size_t i = 0; !text.empty(); ++i) {
            if (i != 0 && i % 64 == 0 && time_spent(budget)) {
                note_cut(partial_time_budget);
                break;
            }
            const auto newline = text.find('\n');
            const auto parsed = parse_maps_line(text.substr(0, newline));
            // A last line with no newline may be cut: it is never read as a whole one.
            if (!parsed || newline == std::string_view::npos) {
                errors.note(EIO);
                note_cut(partial_enumeration_error);
                ++out.unlisted;
                if (newline == std::string_view::npos)
                    break;
                text.remove_prefix(newline + 1);
                continue;
            }
            text.remove_prefix(newline + 1);
            if (!*parsed)
                continue;
            MappedFile file = **parsed;
            if (file.path && file.path->size() >= kDescriptorNameCap)
                file.path = std::unexpected(FieldCause::oversized);
            if (const auto full = account.add(std::move(file), out.rows); full != complete) {
                note_cut(full);
                break;
            }
        }
    }

    const RawRead last = source.read("stat", kStatCap);
    if (last.error != RawRead::Err::none) {
        errors.note(detail::errno_of(last));
        return finish(detail::outcome_after_open(cause_of(last)));
    }
    const auto closing = proc_perf::parse_linux_pid_stat_fields(last.data);
    const auto ended = parse_stat_start_ticks(last.data);
    if (!closing || !ended) {
        errors.note(EIO);
        return finish(unreadable);
    }
    if (!same_process(started, ended))
        return finish(changed_during_read);
    if (detail::leaving(*closing))
        return finish(closing->num_threads.value_or(0) > 1 ? leader_exited : changed_during_read);
    // After the leaving test: a leader that left has no image fields to compare.
    if (parse_stat_image_mark(first.data) != parse_stat_image_mark(last.data))
        return finish(changed_during_read);
    return finish(cut != complete ? cut : account.name_cap() ? partial_name_cap : complete);
}

} // namespace yuzu::shared
