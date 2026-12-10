#pragma once

/**
 * process_detail.hpp -- one process row of the full process listing, and every decision that builds
 * it. The agent-core reader (agent core's process_detail_read.hpp) binds the system calls; the code
 * here is fed by an injected source, so it is tested with fixtures on every host.
 *
 * A field is a value or one closed cause (FieldCause); a default-constructed field is `unreadable`,
 * so 0 is never confused with "not read".
 *
 * Linux sources: /proc/<pid>/stat (name, ppid, start time, CPU time, resident bytes, threads, state,
 * session id, controlling terminal), status (real and effective uid; private bytes = RssAnon), io
 * (read_bytes and write_bytes: block I/O), and the number of names in fd/ (handles). Elevation is the
 * uid pair. arch, integrity_rid and elevated are `unsupported`.
 *
 * Identity: stat is read first and again last. A closing read that fails is never reported as torn:
 * gone drops the row, anything else keeps it with that cause in every field. Only two readable start
 * times are compared, and a different one drops the row.
 *
 * `listed` is true only when the OS enumeration ran to its end or stopped at the row cap; otherwise
 * `list_error` says why and there are NO rows. `truncated` is set only by the row cap.
 *
 * A /proc mounted with hidepid and no CAP_SYS_PTRACE gives a shorter list with nothing refused
 * (proc_access.hpp): that cannot be flagged.
 */

#include <proc_access.hpp>
#include <proc_perf.hpp>
#include <proc_stat.hpp>

#if !defined(_WIN32)
#include <posix_dir_walk.hpp>
#include <posix_secure_read.hpp>
#endif

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared {

/// Why a field has no value.
enum class FieldCause : std::uint8_t {
    unsupported,       ///< this OS (or this build) has no source for it
    permission_denied, ///< the OS refused this caller
    exited,            ///< the process was gone when this read ran
    oversized,         ///< the answer was larger than the cap
    unreadable,        ///< any other failure, off-shape text included
};

/// A value or its cause. Default-constructed = unreadable (std::expected alone would default to a
/// value of 0).
template <typename T> struct Field : std::expected<T, FieldCause> {
    using Base = std::expected<T, FieldCause>;
    using Base::Base;
    constexpr Field() noexcept : Base(std::unexpect, FieldCause::unreadable) {}
};

enum class ProcState {
    running,
    sleeping,
    uninterruptible,
    idle,
    stopped,
    traced,
    zombie,
    dead,
    unknown
};

enum class ProcArch { x86, x64, arm, arm64, unknown };

struct ProcessDetail {
    std::uint32_t pid{0};
    std::string name; ///< comm or image name through sanitize_comm; never a path or a command line
    Field<std::uint32_t> ppid;
    Field<std::uint64_t> start_token; ///< identity only: platform-relative units
    Field<std::int64_t> start_unix_ms;
    Field<std::uint64_t> cpu_time_100ns, resident_bytes, private_bytes;
    Field<std::uint32_t> threads;
    Field<std::uint64_t> handles, io_read_bytes, io_write_bytes;
    Field<ProcState> state;
    Field<std::uint32_t> session_id;
    Field<std::uint64_t> controlling_tty; ///< 0 = no controlling terminal
    Field<std::uint32_t> real_uid, effective_uid, integrity_rid;
    Field<bool> elevated;
    Field<ProcArch> arch;
};

/// Rows are meaningful only when `listed`.
struct ProcessDetailList {
    bool listed{false};
    int list_error{0};
    bool truncated{false};
    std::size_t exited{0};  ///< listed pids that were gone: no row
    std::size_t torn{0};    ///< pids that changed identity during the read: no row
    std::size_t refused{0}; ///< reads the OS refused
    std::vector<ProcessDetail> rows;
};

enum class RowOutcome { row, exited, torn };

inline constexpr std::size_t kMaxProcessDetailRows = 16384;

/// What the OS enumeration of pids answered.
struct PidEnumeration {
    std::vector<std::uint32_t> pids;
    int error{0};      ///< non-zero: the enumeration failed, at its start or part-way
    bool more{false};  ///< the OS held more pids than the row cap
};

// ── settling a row ──────────────────────────────────────────────────────────

/// One counted refusal per read the OS refused.
inline void note_cause(ProcAccessTally& tally, FieldCause cause) {
    if (cause == FieldCause::permission_denied)
        tally.note(EACCES);
}

/// Calls `fn` on every Field member of a row.
template <typename Fn> void for_each_field(ProcessDetail& d, Fn&& fn) {
    fn(d.ppid);
    fn(d.start_token);
    fn(d.start_unix_ms);
    fn(d.cpu_time_100ns);
    fn(d.resident_bytes);
    fn(d.private_bytes);
    fn(d.threads);
    fn(d.handles);
    fn(d.io_read_bytes);
    fn(d.io_write_bytes);
    fn(d.state);
    fn(d.session_id);
    fn(d.controlling_tty);
    fn(d.real_uid);
    fn(d.effective_uid);
    fn(d.integrity_rid);
    fn(d.elevated);
    fn(d.arch);
}

/// The pid was listed but its identity could not be read. Gone means no row; any other cause means a
/// row holding the pid, an empty name and that cause in every field.
inline RowOutcome settle_unidentified(std::uint32_t pid, FieldCause cause, ProcessDetail& row,
                                      ProcAccessTally& tally) {
    if (cause == FieldCause::exited)
        return RowOutcome::exited;
    row = ProcessDetail{};
    row.pid = pid;
    for_each_field(row, [cause](auto& field) { field = std::unexpected(cause); });
    note_cause(tally, cause);
    return RowOutcome::row;
}

/// The list over an enumeration: `row_of` fills one row per pid. A failed enumeration answers not
/// listed with NO rows, whatever pids it returned first.
inline ProcessDetailList assemble_posix_list(
    const PidEnumeration& pids,
    const std::function<RowOutcome(std::uint32_t, ProcessDetail&, ProcAccessTally&)>& row_of) {
    ProcessDetailList out;
    if (pids.error != 0) {
        out.list_error = pids.error;
        return out;
    }
    out.listed = true;
    out.truncated = pids.more;
    ProcAccessTally tally;
    out.rows.reserve(pids.pids.size());
    for (const std::uint32_t pid : pids.pids) {
        ProcessDetail row;
        switch (row_of(pid, row, tally)) {
        case RowOutcome::row:
            out.rows.push_back(std::move(row));
            break;
        case RowOutcome::exited:
            ++out.exited;
            break;
        case RowOutcome::torn:
            ++out.torn;
            break;
        }
    }
    out.refused = tally.refused;
    return out;
}

namespace detail {

template <typename T> void set_if(Field<T>& field, const std::optional<T>& value) {
    if (value)
        field = *value;
}

/// The next space- or tab-separated token of `line`, removed from it; empty when none is left.
inline std::string_view next_token(std::string_view& line) {
    const auto start = line.find_first_not_of(" \t");
    if (start == std::string_view::npos) {
        line = {};
        return {};
    }
    line.remove_prefix(start);
    const auto end = line.find_first_of(" \t");
    const std::string_view token = line.substr(0, end);
    line.remove_prefix(token.size());
    return token;
}

/// Calls `fn` for every line that ends in a newline; a cut last line is never accepted.
template <typename Fn> void for_each_complete_line(std::string_view text, Fn&& fn) {
    for (auto nl = text.find('\n'); nl != std::string_view::npos; nl = text.find('\n')) {
        fn(text.substr(0, nl));
        text.remove_prefix(nl + 1);
    }
}

} // namespace detail

// ── Linux ───────────────────────────────────────────────────────────────────

inline constexpr std::size_t kStatCap = 4096;
/// Covers NGROUPS_MAX gids on the Groups line, which precedes RssAnon.
inline constexpr std::size_t kStatusCap = std::size_t{1} << 20;
inline constexpr std::size_t kIoCap = 4096;
inline constexpr std::size_t kFdCountCap = 65536;

struct LinuxStatusFields {
    std::optional<std::uint32_t> real_uid, effective_uid; ///< both or neither
    std::optional<std::uint64_t> rss_anon_bytes;
};

inline LinuxStatusFields parse_linux_status_fields(std::string_view text) {
    LinuxStatusFields out;
    bool seen_uid = false, seen_anon = false;
    detail::for_each_complete_line(text, [&](std::string_view line) {
        if (!seen_uid && line.starts_with("Uid:")) {
            seen_uid = true;
            line.remove_prefix(4);
            const auto real =
                proc_perf::detail::parse_number<std::uint32_t>(detail::next_token(line));
            const auto effective =
                proc_perf::detail::parse_number<std::uint32_t>(detail::next_token(line));
            if (real && effective) {
                out.real_uid = real;
                out.effective_uid = effective;
            }
        } else if (!seen_anon && line.starts_with("RssAnon:")) {
            seen_anon = true;
            line.remove_prefix(8);
            const auto kb =
                proc_perf::detail::parse_number<std::uint64_t>(detail::next_token(line));
            if (kb && detail::next_token(line) == "kB")
                out.rss_anon_bytes = proc_perf::detail::sat_mul(*kb, 1024);
        }
    });
    return out;
}

struct LinuxIoFields {
    std::optional<std::uint64_t> read_bytes, write_bytes;
};

inline LinuxIoFields parse_linux_io_fields(std::string_view text) {
    LinuxIoFields out;
    detail::for_each_complete_line(text, [&](std::string_view line) {
        const std::string_view key = detail::next_token(line);
        auto* const field = key == "read_bytes:"    ? &out.read_bytes
                            : key == "write_bytes:" ? &out.write_bytes
                                                    : nullptr;
        if (field != nullptr && !*field)
            *field = proc_perf::detail::parse_number<std::uint64_t>(detail::next_token(line));
    });
    return out;
}

/// One bounded file read, as the shell saw it.
struct RawRead {
    enum class Err { none, symlink_refused, not_regular, oversized, io };
    Err error{Err::none};
    int err{0};
    std::string data;
};

/// The names under /proc/<pid>/fd, counted and never opened.
struct FdCount {
    int err{0};
    bool capped{false};
    bool enumeration_error{false};
    std::uint64_t count{0};
};

struct LinuxProcSource {
    std::function<RawRead(const char* name, std::size_t cap)> read;
    std::function<FdCount()> count_fds;
};

struct LinuxHostFacts {
    long clk_tck{0};
    long page_size{0};
    std::optional<std::int64_t> boot_unix_ms;
};

inline FieldCause linux_errno_cause(int err) {
    if (err == ENOENT || err == ESRCH)
        return FieldCause::exited;
    if (proc_access_refused(err))
        return FieldCause::permission_denied;
    return FieldCause::unreadable;
}

/// The ONE classifier of a failed read, the first and the closing stat included.
inline FieldCause cause_of(const RawRead& read) {
    if (read.error == RawRead::Err::oversized)
        return FieldCause::oversized;
    if (read.error == RawRead::Err::io)
        return linux_errno_cause(read.err);
    return FieldCause::unreadable;
}

inline ProcState linux_proc_state(char c) {
    switch (c) {
    case 'R':
        return ProcState::running;
    case 'S':
        return ProcState::sleeping;
    case 'D':
        return ProcState::uninterruptible;
    case 'I':
        return ProcState::idle;
    case 'T':
        return ProcState::stopped;
    case 't':
        return ProcState::traced;
    case 'Z':
        return ProcState::zombie;
    case 'X':
    case 'x':
        return ProcState::dead;
    default:
        return ProcState::unknown;
    }
}

/// One /proc/<pid> row. Each failed read sets only its own fields to the cause of THAT call.
inline RowOutcome assemble_linux_row(std::uint32_t pid, const LinuxProcSource& source,
                                     const LinuxHostFacts& host, ProcessDetail& row,
                                     ProcAccessTally& tally) {
    const RawRead first = source.read("stat", kStatCap);
    if (first.error != RawRead::Err::none)
        return settle_unidentified(pid, cause_of(first), row, tally);
    const auto parsed = proc_perf::parse_linux_pid_stat_fields(first.data);
    const auto before = parse_stat_start_ticks(first.data);
    if (!parsed || !before)
        return settle_unidentified(pid, FieldCause::unreadable, row, tally);

    row = ProcessDetail{};
    row.pid = pid;
    row.name = parsed->name;
    detail::set_if(row.ppid, parsed->ppid);
    detail::set_if(row.threads, parsed->num_threads);
    detail::set_if(row.session_id, parsed->session);
    if (parsed->tty_nr)
        row.controlling_tty = *parsed->tty_nr;
    if (parsed->state)
        row.state = linux_proc_state(*parsed->state);

    row.start_token = *before;
    if (host.clk_tck > 0) {
        const auto clk = static_cast<std::uint64_t>(host.clk_tck);
        const std::uint64_t since_boot_ms = proc_perf::detail::sat_mul(*before, 1000) / clk;
        if (host.boot_unix_ms &&
            since_boot_ms <=
                static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max() / 2))
            row.start_unix_ms = *host.boot_unix_ms + static_cast<std::int64_t>(since_boot_ms);
        if (parsed->utime && parsed->stime)
            row.cpu_time_100ns =
                proc_perf::detail::sat_mul(proc_perf::detail::sat_add(*parsed->utime, *parsed->stime),
                                           10'000'000u) /
                clk;
    }
    if (parsed->rss_pages && host.page_size > 0)
        row.resident_bytes =
            *parsed->rss_pages > 0
                ? proc_perf::detail::sat_mul(static_cast<std::uint64_t>(*parsed->rss_pages),
                                             static_cast<std::uint64_t>(host.page_size))
                : std::uint64_t{0};
    row.arch = std::unexpected(FieldCause::unsupported);
    row.integrity_rid = std::unexpected(FieldCause::unsupported);
    row.elevated = std::unexpected(FieldCause::unsupported);

    if (const RawRead status = source.read("status", kStatusCap);
        status.error != RawRead::Err::none) {
        const FieldCause cause = cause_of(status);
        row.real_uid = std::unexpected(cause);
        row.effective_uid = std::unexpected(cause);
        row.private_bytes = std::unexpected(cause);
        note_cause(tally, cause);
    } else {
        const LinuxStatusFields fields = parse_linux_status_fields(status.data);
        detail::set_if(row.real_uid, fields.real_uid);
        detail::set_if(row.effective_uid, fields.effective_uid);
        // A kernel thread has no RssAnon line and no resident page; a resident process without the
        // line comes from a kernel that does not print it, so there is no source.
        if (fields.rss_anon_bytes)
            row.private_bytes = *fields.rss_anon_bytes;
        else if (parsed->rss_pages == 0)
            row.private_bytes = std::uint64_t{0};
        else if (parsed->rss_pages > 0)
            row.private_bytes = std::unexpected(FieldCause::unsupported);
    }

    if (const RawRead io = source.read("io", kIoCap); io.error != RawRead::Err::none) {
        const FieldCause cause = cause_of(io);
        row.io_read_bytes = std::unexpected(cause);
        row.io_write_bytes = std::unexpected(cause);
        note_cause(tally, cause);
    } else {
        const LinuxIoFields fields = parse_linux_io_fields(io.data);
        detail::set_if(row.io_read_bytes, fields.read_bytes);
        detail::set_if(row.io_write_bytes, fields.write_bytes);
    }

    if (const FdCount fds = source.count_fds(); fds.err != 0) {
        const FieldCause cause = linux_errno_cause(fds.err);
        row.handles = std::unexpected(cause);
        note_cause(tally, cause);
    } else if (fds.capped) {
        row.handles = std::unexpected(FieldCause::oversized);
    } else if (!fds.enumeration_error) { // a short count is never a value
        row.handles = fds.count;
    }

    const RawRead last = source.read("stat", kStatCap);
    if (last.error != RawRead::Err::none)
        return settle_unidentified(pid, cause_of(last), row, tally);
    const auto after = parse_stat_start_ticks(last.data);
    if (!after)
        return settle_unidentified(pid, FieldCause::unreadable, row, tally);
    return same_process(before, after) ? RowOutcome::row : RowOutcome::torn;
}

#if !defined(_WIN32)

/// The source over an open /proc/<pid> directory: every read is relative to that descriptor and
/// follows no link, so a recycled pid or a planted link cannot redirect it.
inline LinuxProcSource bind_proc_dir(int pid_dirfd) {
    LinuxProcSource source;
    source.read = [pid_dirfd](const char* name, std::size_t cap) {
        FileRead file = read_file_no_follow_at(pid_dirfd, name, cap);
        RawRead out;
        out.err = file.err;
        out.data = std::move(file.data);
        switch (file.error) {
        case ReadError::none:
            out.error = RawRead::Err::none;
            break;
        case ReadError::symlink_refused:
            out.error = RawRead::Err::symlink_refused;
            break;
        case ReadError::not_regular:
            out.error = RawRead::Err::not_regular;
            break;
        case ReadError::oversized:
            out.error = RawRead::Err::oversized;
            break;
        case ReadError::io:
            out.error = RawRead::Err::io;
            break;
        }
        return out;
    };
    source.count_fds = [pid_dirfd] {
        FdCount out;
        const DirOpen fds = open_dir_no_follow_at(pid_dirfd, "fd");
        if (!fds.opened()) {
            out.err = fds.err;
            return out;
        }
        // Linux 6.2 and later report the number of open descriptors as the directory's size.
        struct stat st {};
        if (::fstat(fds.dir.fd(), &st) == 0 && st.st_size > 0) {
            out.count = static_cast<std::uint64_t>(st.st_size);
            return out;
        }
        const auto walk = walk_dir_capped(fds.dir.get(), kFdCountCap, [&out](const dirent*) {
            ++out.count;
            return true;
        });
        out.capped = walk.truncated;
        out.enumeration_error = walk.enumeration_error;
        return out;
    };
    return source;
}

/// The numeric names of an open /proc stream, at most `max_rows` of them.
template <typename ReadDirFn = detail::DefaultReadDirFn>
PidEnumeration enumerate_proc_pids(DIR* proc, std::size_t max_rows,
                                   ReadDirFn&& readdir_fn = &detail::default_readdir) {
    PidEnumeration out;
    // The entry cap leaves room for the names under /proc that are not pids.
    const auto walk = walk_dir_capped(
        proc, max_rows + 4096,
        [&](const dirent* entry) {
            const auto pid = proc_perf::detail::parse_number<std::uint32_t>(entry->d_name);
            if (!pid)
                return true;
            if (out.pids.size() >= max_rows) {
                out.more = true;
                return false;
            }
            out.pids.push_back(*pid);
            return true;
        },
        readdir_fn);
    const int err = errno; // walk_dir_capped leaves the failing readdir()'s errno
    if (walk.truncated)
        out.more = true;
    if (walk.enumeration_error)
        out.error = err != 0 ? err : EIO;
    return out;
}

#endif // !defined(_WIN32)

} // namespace yuzu::shared
