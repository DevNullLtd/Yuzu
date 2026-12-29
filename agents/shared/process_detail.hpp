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
 * uid pair. arch, integrity_rid, elevated and owner_sid are `unsupported`. When either stat read
 * shows the first thread exiting or exited (state Z or the exiting flag) while others run, resident
 * and private bytes and handles are `unsupported` (a first thread that was a zombie already at the
 * first read is answered through a thread that still runs); an exit of a single-threaded process gives
 * `exited` for those three unless it was a zombie already at the first read, whose zeroes are
 * values. A zero handle count is `unsupported` unless the first stat read shows no resident
 * memory. So are the io fields of a live process that has no io file (a kernel without task I/O
 * accounting).
 *
 * macOS sources: proc_pid_rusage (start stamp, private bytes = physical footprint, io = disk I/O)
 * and the task and BSD info (ppid, start time, CPU time, resident bytes, threads, state,
 * controlling terminal, real and effective uid, name). handles is the number of open descriptors,
 * counted from the descriptor list and never taken from the table's allocated size. arch comes from
 * the CPU type and session_id from getsid (pid 0 has none: getsid(0) is the caller's own session).
 * integrity_rid, elevated and owner_sid are `unsupported`. When the first
 * rusage read or the task read answers "no such process" or is refused, the BSD info record is
 * asked: it gives name, parent, uids, state, terminal and start time, so a zombie is listed (its
 * task fields `exited`) and another account's process is named where the OS answers. A row neither
 * read answers carries the refusal in every field. An exit stamp on the first rusage read takes the
 * zombie route; one that appears only on the closing read drops the row as exited. CPU time is
 * `unsupported` when the agent itself runs translated: the kernel's ticks are then not in the
 * timebase the agent is told.
 *
 * Windows sources are in process_detail_win.hpp: one system snapshot (io = every transfer) and
 * limited handle reads for integrity, elevation, owner_sid (the SID of the process token's user; no
 * account name is looked up) and arch. state comes from the snapshot's thread records.
 * controlling_tty and the uids are `unsupported`.
 *
 * Identity: Linux reads stat first and again last and compares the start times and the names; macOS
 * puts its reads between two rusage calls and compares the monotonic start stamps, or, where rusage
 * does not answer, between two BSD info reads and compares their start times. A closing read that
 * fails is never reported as torn: gone drops the row, anything else keeps it with that cause in
 * every field. Only two readable start times are compared, and a different one drops the row as
 * torn. A Linux name that changed under one start time (an execve keeps pid and start time) leaves
 * the row unidentified, except for a kernel thread, which takes new names and never execs. A row
 * whose identity could not be read carries that read's cause in every field, those otherwise
 * `unsupported` included.
 *
 * `listed` is true only when the OS enumeration ran to its end or stopped at the row cap, and it held
 * at least one process (a real listing holds the caller); otherwise there are NO rows, `fault` says
 * why and `list_error` is the OS error code where a call failed (the errno on Linux and macOS, the
 * Win32 code on Windows; a malformed Windows snapshot carries 13). `truncated` is set only by the
 * row cap, and `cut_time_budget` only by the time budget: a listing that was cut is listed, with the
 * rows read before the cut.
 *
 * A /proc mounted with hidepid=2 or above, read without CAP_SYS_PTRACE, gives a shorter list with
 * nothing refused: that cannot be flagged.
 */

#include <proc_access.hpp>
#include <proc_perf.hpp>
#include <proc_stat.hpp>

#if !defined(_WIN32)
#include <posix_dir_walk.hpp>
#include <posix_secure_read.hpp>
#endif

#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared {

/// Why a field has no value.
enum class FieldCause : std::uint8_t {
    unsupported,       ///< this OS (or this build) has no source for it
    permission_denied, ///< the OS refused this caller
    resource_exhausted, ///< the agent or the host had no descriptor or memory left for the read
    exited,            ///< the process was gone when this read ran
    oversized,         ///< the answer was larger than the cap
    budget_exhausted,  ///< the listing's time budget ended before this read did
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
    Field<std::string> owner_sid; ///< Windows: the SID of the process token's user, S-1-... text
};

/// Why an answer is not a listing.
enum class ListFault : std::uint8_t {
    none,         ///< listed, or no read ran
    os_error,     ///< an OS call failed: `list_error` is its code
    empty,        ///< the enumeration ran and held no process
    malformed,    ///< the OS answer did not parse
    over_ceiling, ///< the OS answer was larger than the byte ceiling
    exception,    ///< the read threw
};

/// Rows are meaningful only when `listed`.
struct ProcessDetailList {
    bool listed{false};
    ListFault fault{ListFault::none};
    int list_error{0};
    bool truncated{false};
    bool cut_time_budget{false}; ///< out_of_time ended the read: processes were not taken
    std::size_t exited{0};  ///< listed pids that were gone: no row
    std::size_t torn{0};    ///< pids that changed identity during the read: no row
    std::size_t refused{0}; ///< reads the OS refused
    std::size_t unidentified{0}; ///< rows whose identity could not be read: a pid and one cause
    std::vector<ProcessDetail> rows;
};

/// `unidentified` is a row too: a listed pid whose identity read failed.
enum class RowOutcome { row, unidentified, exited, torn };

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
    fn(d.owner_sid);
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
    return RowOutcome::unidentified;
}

/// The enumeration of one named pid: the OS is not asked for the rest.
inline PidEnumeration single_pid_enumeration(std::uint32_t pid) {
    PidEnumeration out;
    out.pids.push_back(pid);
    return out;
}

/// A named pid whose /proc entry could not be opened. A pid that is gone is no row, but where /proc
/// may hide other accounts' processes (`proc_may_hide`) the open that says "gone" says nothing
/// about a live one, so the row is an unidentified `unreadable`, never `exited` and never complete.
inline RowOutcome settle_named_pid_open(std::uint32_t pid, FieldCause cause, bool proc_may_hide,
                                        ProcessDetail& row, ProcAccessTally& tally) {
    return settle_unidentified(
        pid, cause == FieldCause::exited && proc_may_hide ? FieldCause::unreadable : cause, row, tally);
}

/// The list over an enumeration: `row_of` fills one row per pid, and `out_of_time` is asked before
/// each. A failed enumeration, or one that holds no pid, answers not listed with NO rows, whatever
/// pids it returned first.
inline ProcessDetailList assemble_posix_list(
    const PidEnumeration& pids, const std::function<bool()>& out_of_time,
    const std::function<RowOutcome(std::uint32_t, ProcessDetail&, ProcAccessTally&)>& row_of) {
    ProcessDetailList out;
    // A real listing always holds the caller: an enumeration with no pid is not a listing.
    if (pids.error != 0 || pids.pids.empty()) {
        out.fault = pids.error != 0 ? ListFault::os_error : ListFault::empty;
        out.list_error = pids.error;
        return out;
    }
    out.listed = true;
    out.truncated = pids.more;
    ProcAccessTally tally;
    out.rows.reserve(pids.pids.size());
    for (const std::uint32_t pid : pids.pids) {
        if (out_of_time()) {
            out.cut_time_budget = true;
            break;
        }
        ProcessDetail row;
        switch (row_of(pid, row, tally)) {
        case RowOutcome::row:
            // The last process can be cut inside its own read, with no further out_of_time check.
            if (!row.handles && row.handles.error() == FieldCause::budget_exhausted)
                out.cut_time_budget = true;
            out.rows.push_back(std::move(row));
            break;
        case RowOutcome::unidentified:
            ++out.unidentified;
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
    enum class Err { none, oversized, io, other };
    Err error{Err::none};
    int err{0};
    std::string data;
};

/// The names under /proc/<pid>/fd, counted and never opened.
struct FdCount {
    int err{0}; ///< errno of the failed open or readdir: `count` is then short
    bool capped{false};
    bool cut{false}; ///< the time budget ended the walk: `count` is short
    std::uint64_t count{0};
};

/// The reads of one /proc directory: a process's, or one thread's under its task/.
struct LinuxThreadSource {
    std::function<RawRead(const char* name, std::size_t cap)> read;
    std::function<FdCount()> count_fds;
};

struct LinuxProcSource : LinuxThreadSource {
    /// Optional: a thread of this process that is neither Z nor X, or nothing when none was found.
    std::function<std::optional<LinuxThreadSource>()> live_thread;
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
    if (err == EMFILE || err == ENFILE || err == ENOMEM)
        return FieldCause::resource_exhausted;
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

/// PF_EXITING (<linux/sched.h>) in the stat flags word: the thread has started to exit.
inline constexpr std::uint64_t kPfExitingFlag = 0x00000004;

/// The thread this stat describes is exiting or has exited.
inline bool linux_exiting(const proc_perf::LinuxPidStat& stat) {
    return stat.state == 'Z' || (stat.flags && (*stat.flags & kPfExitingFlag) != 0);
}

/// The stat describes a kernel thread.
inline bool linux_kernel_thread(const proc_perf::LinuxPidStat& stat) {
    return stat.flags && (*stat.flags & proc_perf::detail::kPfKthreadFlag) != 0;
}

/// What a process whose first thread has exited still holds: memory and descriptors belong to the
/// threads that run.
struct LinuxThreadFields {
    Field<std::uint64_t> resident_bytes = std::unexpected(FieldCause::unsupported);
    Field<std::uint64_t> private_bytes = std::unexpected(FieldCause::unsupported);
    Field<std::uint64_t> handles = std::unexpected(FieldCause::unsupported);
};

/// Those three through `thread`. A read that fails, or that shows this thread going too, leaves its
/// field `unsupported`.
inline LinuxThreadFields read_live_thread(const LinuxThreadSource& thread, long page_size) {
    LinuxThreadFields out;
    const RawRead read = thread.read("stat", kStatCap);
    if (read.error != RawRead::Err::none)
        return out;
    const auto stat = proc_perf::parse_linux_pid_stat_fields(read.data);
    if (!stat || linux_exiting(*stat) || !(stat->rss_pages > 0))
        return out;
    if (page_size > 0)
        out.resident_bytes = proc_perf::detail::sat_mul(static_cast<std::uint64_t>(*stat->rss_pages),
                                                        static_cast<std::uint64_t>(page_size));
    if (const RawRead status = thread.read("status", kStatusCap); status.error == RawRead::Err::none)
        detail::set_if(out.private_bytes, parse_linux_status_fields(status.data).rss_anon_bytes);
    const FdCount fds = thread.count_fds();
    if (fds.cut)
        out.handles = std::unexpected(FieldCause::budget_exhausted);
    else if (fds.capped)
        out.handles = std::unexpected(FieldCause::oversized);
    else if (fds.err == 0 && fds.count != 0) // a 0 beside resident memory is a thread that went
        out.handles = fds.count;
    return out;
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
    row.owner_sid = std::unexpected(FieldCause::unsupported);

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
    } else if (fds.cut) {
        row.handles = std::unexpected(FieldCause::budget_exhausted);
    } else {
        row.handles = fds.count;
    }

    // Inside the identity bracket, like every other read of the row.
    std::optional<LinuxThreadFields> thread;
    if (parsed->state == 'Z' && parsed->num_threads > 1u && source.live_thread)
        if (const auto live = source.live_thread())
            thread = read_live_thread(*live, host.page_size);

    const RawRead last = source.read("stat", kStatCap);
    if (last.error != RawRead::Err::none)
        return settle_unidentified(pid, cause_of(last), row, tally);
    const auto closing = proc_perf::parse_linux_pid_stat_fields(last.data);
    const auto after = parse_stat_start_ticks(last.data);
    if (!closing || !after)
        return settle_unidentified(pid, FieldCause::unreadable, row, tally);
    if (!same_process(before, after))
        return RowOutcome::torn;
    // An execve keeps the pid and the start time, so reads on either side of one describe two
    // programs. The process is there, so it is listed, without its fields. A kernel thread takes
    // new names and never execs. An execve that keeps the name is not detected.
    if (parsed->name != closing->name &&
        !(linux_kernel_thread(*parsed) && linux_kernel_thread(*closing)))
        return settle_unidentified(pid, FieldCause::unreadable, row, tally);
    // Memory and descriptors are released by an exit: the exiting flag is set before that, state Z
    // only after. With other threads running, the leader's own files say nothing about the process,
    // so the three fields have no source. With one thread the reads raced the release, unless it
    // was a zombie before they began: then its zeroes are values.
    std::optional<FieldCause> withheld;
    if ((linux_exiting(*parsed) && parsed->num_threads > 1u) ||
        (linux_exiting(*closing) && closing->num_threads > 1u))
        withheld = FieldCause::unsupported;
    else if ((linux_exiting(*parsed) || linux_exiting(*closing)) &&
             !(parsed->state == 'Z' && parsed->num_threads == 1u))
        withheld = FieldCause::exited;
    if (thread && closing->num_threads > 1u) {
        row.resident_bytes = thread->resident_bytes;
        row.private_bytes = thread->private_bytes;
        row.handles = thread->handles;
    } else if (withheld) {
        row.resident_bytes = std::unexpected(*withheld);
        row.private_bytes = std::unexpected(*withheld);
        row.handles = std::unexpected(*withheld);
    }
    // A thread other than the leader can execve during the count. It takes over the pid and the
    // start time, the count answers 0 and neither stat read shows an exit, so a 0 is a value only
    // when the first read shows no resident memory (a zombie, a kernel thread).
    if (row.handles && *row.handles == 0 && parsed->rss_pages != 0)
        row.handles = std::unexpected(FieldCause::unsupported);
    // The process was there before and after the io read, so a missing io file is not an exit: this
    // kernel has no task I/O accounting.
    for (auto* field : {&row.io_read_bytes, &row.io_write_bytes})
        if (!*field && field->error() == FieldCause::exited)
            *field = std::unexpected(FieldCause::unsupported);
    return RowOutcome::row;
}

#if !defined(_WIN32)

/// The names of an open fd/ stream, counted up to `cap` and never opened: the route when the
/// directory reports no size. One process can hold very many descriptors, so `out_of_time` is asked
/// again before every 64 further names.
template <typename ReadDirFn = detail::DefaultReadDirFn>
FdCount count_fd_names(DIR* fds, std::size_t cap, const std::function<bool()>& out_of_time,
                       ReadDirFn&& readdir_fn = &detail::default_readdir) {
    FdCount out;
    const auto walk = walk_dir_capped(
        fds, cap,
        [&](const dirent*) {
            if (out.count != 0 && out.count % 64 == 0 && out_of_time()) {
                out.cut = true;
                return false;
            }
            ++out.count;
            return true;
        },
        readdir_fn);
    if (walk.enumeration_error)
        out.err = errno != 0 ? errno : EIO; // walk_dir_capped leaves the failing readdir()'s errno
    out.capped = walk.truncated;
    return out;
}

/// The reads of an open /proc directory, a process's or one thread's: every read is relative to
/// that descriptor and follows no link, so a recycled pid or a planted link cannot redirect it.
/// `owner` keeps the descriptor open as long as the source lives; it is null when the caller does.
inline LinuxThreadSource bind_proc_reads(int dirfd, std::shared_ptr<const DirOpen> owner,
                                         std::function<bool()> out_of_time) {
    LinuxThreadSource source;
    source.read = [dirfd, owner](const char* name, std::size_t cap) {
        FileRead file = read_file_no_follow_at(dirfd, name, cap);
        // Anything else (a link, a non-regular file) is `other`, which has no value.
        const auto error = file.error == ReadError::none        ? RawRead::Err::none
                           : file.error == ReadError::oversized ? RawRead::Err::oversized
                           : file.error == ReadError::io        ? RawRead::Err::io
                                                                : RawRead::Err::other;
        return RawRead{error, file.err, std::move(file.data)};
    };
    source.count_fds = [dirfd, owner, out_of_time = std::move(out_of_time)] {
        const DirOpen fds = open_dir_no_follow_at(dirfd, "fd");
        if (!fds.opened())
            return FdCount{.err = fds.err};
        // Linux 6.2 and later report the number of open descriptors as the directory's size.
        struct stat st {};
        if (::fstat(fds.dir.fd(), &st) == 0 && st.st_size > 0)
            return FdCount{.count = static_cast<std::uint64_t>(st.st_size)};
        return count_fd_names(fds.dir.get(), kFdCountCap, out_of_time);
    };
    return source;
}

/// The source over an open /proc/<pid> directory.
inline LinuxProcSource bind_proc_dir(
    int pid_dirfd, std::function<bool()> out_of_time = [] { return false; }) {
    LinuxProcSource source;
    static_cast<LinuxThreadSource&>(source) = bind_proc_reads(pid_dirfd, nullptr, out_of_time);
    source.live_thread = [pid_dirfd, out_of_time = std::move(out_of_time)] {
        std::optional<LinuxThreadSource> found;
        const DirOpen task = open_dir_no_follow_at(pid_dirfd, "task");
        if (!task.opened())
            return found;
        // At most 64 threads are looked at: a process with more dead ones keeps `unsupported`.
        (void)walk_dir_capped(task.dir.get(), 64, [&](const dirent* entry) {
            if (!proc_perf::detail::parse_number<std::uint32_t>(entry->d_name))
                return true;
            auto dir = std::make_shared<const DirOpen>(
                open_dir_no_follow_at(task.dir.fd(), entry->d_name));
            if (!dir->opened())
                return true;
            const int fd = dir->dir.fd();
            LinuxThreadSource thread = bind_proc_reads(fd, std::move(dir), out_of_time);
            const RawRead read = thread.read("stat", kStatCap);
            const auto stat = read.error == RawRead::Err::none
                                  ? proc_perf::parse_linux_pid_stat_fields(read.data)
                                  : std::nullopt;
            if (!stat || linux_exiting(*stat) || stat->state == 'X' || stat->state == 'x')
                return true;
            found = std::move(thread);
            return false;
        });
        return found;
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

// ── macOS ───────────────────────────────────────────────────────────────────
// Plain mirrors of the libproc records, so the mapping is tested on every host. `err` is the
// errno of that one call, 0 when it answered.

struct MacRusage {
    int err{0};
    std::uint64_t start_abstime{0}, phys_footprint{0}, diskio_read{0}, diskio_written{0};
    std::uint64_t exit_abstime{0}; ///< non-zero once the process has exited
};

/// The BSD info record. No member holds the descriptor table's size: it is the allocated size of
/// the table, not the number of open descriptors.
struct MacBsd {
    int err{0};
    std::uint32_t ppid{0}, uid{0}, ruid{0}, status{0}, tdev{0};
    std::uint64_t start_sec{0}, start_usec{0};
    std::string name;
};

/// The task and BSD info, in one read.
struct MacTaskAll : MacBsd {
    std::uint64_t resident{0}, total_user{0}, total_system{0};
    std::int32_t threadnum{0};
};

/// The descriptor list, counted and never read. `count` == `capacity` means the list filled its
/// buffer.
struct MacFdList {
    int err{0};
    std::uint32_t count{0}, capacity{0};
};

/// A size probe of the descriptor list that answered nothing. libproc answers 0 both for a failed
/// call and for a process that holds no descriptor; errno, cleared before the call, tells them
/// apart.
inline MacFdList settle_mac_fd_probe(int size, int err) {
    if (size == 0 && err == 0)
        return {.capacity = 1}; // none of one: a list that did not fill
    return {.err = err != 0 ? err : EIO};
}

struct MacArch {
    int err{0};
    std::int32_t cputype{0};
};

struct MacSessionId {
    int err{0};
    std::uint32_t id{0};
};

struct MacProcSource {
    std::function<MacRusage(std::uint32_t pid)> rusage;
    std::function<MacTaskAll(std::uint32_t pid)> taskall;
    std::function<MacFdList(std::uint32_t pid)> fds;
    std::function<MacArch(std::uint32_t pid)> arch;
    std::function<MacBsd(std::uint32_t pid)> bsd = [](std::uint32_t) {
        return MacBsd{.err = ENOTSUP};
    };
    std::function<MacSessionId(std::uint32_t pid)> session; ///< empty: no source
};

/// mach_timebase_info: CPU times are in mach absolute time units.
struct MacHostFacts {
    std::uint32_t timebase_numer{0};
    std::uint32_t timebase_denom{0};
    /// The agent runs under translation: it is told a 1/1 timebase while the kernel counts in its own.
    bool translated{false};
};

inline constexpr std::int32_t kMacCpuX86 = 7, kMacCpuArm = 12, kMacCpuX86_64 = 0x01000007,
                              kMacCpuArm64 = 0x0100000c;
inline constexpr std::uint32_t kMacNoDevice = 0xFFFFFFFF; // NODEV

/// ESRCH is the only "not found" (ENOENT is a failed read, not a gone process).
constexpr FieldCause classify_macos_errno(int err) {
    if (err == ESRCH)
        return FieldCause::exited;
    if (err == EPERM || err == EACCES)
        return FieldCause::permission_denied;
    return FieldCause::unreadable;
}

inline ProcState macos_proc_state(std::uint32_t status) {
    switch (status) {
    case 1:
        return ProcState::idle;
    case 2:
        return ProcState::running;
    case 3:
        return ProcState::sleeping;
    case 4:
        return ProcState::stopped;
    case 5:
        return ProcState::zombie;
    default:
        return ProcState::unknown;
    }
}

inline ProcArch macos_proc_arch(std::int32_t cputype) {
    switch (cputype) {
    case kMacCpuX86_64:
        return ProcArch::x64;
    case kMacCpuArm64:
        return ProcArch::arm64;
    case kMacCpuX86:
        return ProcArch::x86;
    case kMacCpuArm:
        return ProcArch::arm;
    default:
        return ProcArch::unknown;
    }
}

namespace detail {

/// The row fields a BSD info record gives.
inline void set_bsd_fields(const MacBsd& info, ProcessDetail& row) {
    row.name = proc_perf::sanitize_comm(info.name);
    row.ppid = info.ppid;
    const std::uint64_t start_ms = proc_perf::detail::sat_add(
        proc_perf::detail::sat_mul(info.start_sec, 1000), info.start_usec / 1000);
    if (start_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
        row.start_unix_ms = static_cast<std::int64_t>(start_ms);
    row.state = macos_proc_state(info.status);
    row.controlling_tty = info.tdev == kMacNoDevice ? std::uint64_t{0} : std::uint64_t{info.tdev};
    row.real_uid = info.ruid;
    row.effective_uid = info.uid;
}

} // namespace detail

/// One macOS row. Every read lies between two rusage calls or, where the first rusage call does not
/// answer, between two BSD info reads.
inline RowOutcome assemble_macos_row(std::uint32_t pid, const MacProcSource& source,
                                     const MacHostFacts& host, ProcessDetail& row,
                                     ProcAccessTally& tally) {
    const MacRusage first = source.rusage(pid);
    std::optional<MacBsd> bsd;
    MacTaskAll task;
    if (first.err == 0) {
        // With an exit stamp the task has been torn down: the process is read as a zombie.
        if (first.exit_abstime != 0)
            task.err = ESRCH;
        else
            task = source.taskall(pid);
        if (task.err == ESRCH || task.err == EPERM) // a zombie, or another account's process
            if (MacBsd answer = source.bsd(pid); answer.err == 0)
                bsd = std::move(answer);
        if (task.err == ESRCH && !bsd)
            return RowOutcome::exited;
    } else {
        if (first.err == ESRCH || first.err == EPERM) {
            MacBsd answer = source.bsd(pid);
            if (answer.err == ESRCH)
                return RowOutcome::exited;
            if (answer.err == 0)
                bsd = std::move(answer);
        }
        if (!bsd)
            return settle_unidentified(pid, classify_macos_errno(first.err), row, tally);
        task.err = first.err; // no task read without a stamp: its fields share that answer
    }
    // Each refusal is counted straight after its read: the closing read can end the row.
    tally.note(task.err);
    const MacFdList fds = source.fds(pid);
    tally.note(fds.err);
    const MacArch arch = source.arch(pid);
    tally.note(arch.err);
    std::optional<MacSessionId> session;
    if (source.session && pid != 0) {
        session = source.session(pid);
        tally.note(session->err);
    }
    if (first.err == 0) {
        const MacRusage last = source.rusage(pid);
        if (last.err != 0)
            return settle_unidentified(pid, classify_macos_errno(last.err), row, tally);
        if (last.start_abstime != first.start_abstime)
            return RowOutcome::torn;
        if (last.exit_abstime != 0 && first.exit_abstime == 0)
            return RowOutcome::exited; // it exited while the row was read
    } else {
        const MacBsd last = source.bsd(pid);
        if (last.err != 0)
            return settle_unidentified(pid, classify_macos_errno(last.err), row, tally);
        if (last.start_sec != bsd->start_sec || last.start_usec != bsd->start_usec)
            return RowOutcome::torn;
    }

    row = ProcessDetail{};
    row.pid = pid;
    if (first.err == 0) {
        row.start_token = first.start_abstime;
        row.private_bytes = first.phys_footprint;
        row.io_read_bytes = first.diskio_read;
        row.io_write_bytes = first.diskio_written;
    } else {
        const std::unexpected cause{classify_macos_errno(first.err)};
        row.start_token = cause;
        row.private_bytes = cause;
        row.io_read_bytes = cause;
        row.io_write_bytes = cause;
    }
    if (!session)
        row.session_id = std::unexpected(FieldCause::unsupported);
    else if (session->err != 0)
        row.session_id = std::unexpected(classify_macos_errno(session->err));
    else
        row.session_id = session->id;
    row.integrity_rid = std::unexpected(FieldCause::unsupported);
    row.elevated = std::unexpected(FieldCause::unsupported);
    row.owner_sid = std::unexpected(FieldCause::unsupported);

    if (task.err != 0) {
        const std::unexpected cause{classify_macos_errno(task.err)};
        row.cpu_time_100ns = cause;
        row.resident_bytes = cause;
        row.threads = cause;
        if (bsd) {
            detail::set_bsd_fields(*bsd, row);
        } else {
            row.ppid = cause;
            row.start_unix_ms = cause;
            row.state = cause;
            row.controlling_tty = cause;
            row.real_uid = cause;
            row.effective_uid = cause;
        }
    } else {
        detail::set_bsd_fields(task, row);
        if (host.translated)
            row.cpu_time_100ns = std::unexpected(FieldCause::unsupported);
        else if (host.timebase_denom != 0)
            row.cpu_time_100ns =
                proc_perf::detail::sat_mul(
                    proc_perf::detail::sat_add(task.total_user, task.total_system),
                    host.timebase_numer) /
                host.timebase_denom / 100;
        row.resident_bytes = task.resident;
        if (task.threadnum >= 0)
            row.threads = static_cast<std::uint32_t>(task.threadnum);
    }

    if (fds.err != 0) {
        row.handles = std::unexpected(classify_macos_errno(fds.err));
    } else if (fds.count >= fds.capacity) {
        // The list filled its buffer, so the number of descriptors is not known.
        row.handles = std::unexpected(fds.capacity == kFdCountCap ? FieldCause::oversized
                                                                  : FieldCause::unreadable);
    } else {
        row.handles = std::uint64_t{fds.count};
    }

    if (arch.err != 0)
        row.arch = std::unexpected(classify_macos_errno(arch.err));
    else
        row.arch = macos_proc_arch(arch.cputype);
    return RowOutcome::row;
}

/// What one proc_listallpids call into a buffer of `max_rows` + 1 entries answered: a full buffer is
/// the row cap.
inline PidEnumeration settle_mac_pid_list(int returned, int err, std::span<const int> buf,
                                          std::size_t max_rows) {
    PidEnumeration out;
    if (returned <= 0) {
        out.error = err != 0 ? err : EIO;
        return out;
    }
    const auto count = static_cast<std::size_t>(returned);
    out.more = count > max_rows;
    for (std::size_t i = 0; i < buf.size() && i < count && i < max_rows; ++i)
        if (buf[i] >= 0)
            out.pids.push_back(static_cast<std::uint32_t>(buf[i]));
    return out;
}

} // namespace yuzu::shared
