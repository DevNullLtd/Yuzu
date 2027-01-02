/**
 * processes_plugin.cpp — Process listing plugin for Yuzu
 *
 * Actions:
 *   "list"        — List running processes: PID, name. Filters: pid, name.
 *   "list_hashed" — List running processes with the SHA-256 of the on-disk
 *                   executable image + its path: proc|pid|name|sha256|path.
 *                   Filters: pid, name, path, sha256.
 *   "list_tree"   — List running processes with parent PID + image hash for
 *                   tree reconstruction: proc|pid|ppid|name|sha256|path.
 *                   Filters: pid, name, path, sha256.
 *   "query"       — Filter process list by case-insensitive name match.
 *   "detail"      — One row per process with its owner, times, memory, I/O and state, then
 *                   one summary row. Filters: pid, name, user, min_age.
 *   "inspect"     — One facet of ONE numeric pid (resource_limits, sigmasks, caps, seccomp, oom,
 *                   sched): numbers, masks and fixed tokens only, never file or memory contents,
 *                   environment values or command-line arguments (processes_inspect_legs.hpp).
 *   "open_files"  — One row per open descriptor of a process (or of every process) with its kind,
 *                   path and, for a file, its SHA-256, then one summary row. Filters: pid, path,
 *                   sha256, kind. kind=mapped lists instead the files each process has mapped as
 *                   code, one row per file.
 *
 * Output is pipe-delimited via write_output():
 *   proc|pid|name                  (list / query)
 *   proc|pid|name|sha256|path      (list_hashed; sha256/path empty if unresolved)
 *   proc|pid|ppid|name|sha256|path (list_tree; ppid 0 = root; sha256/path empty if unresolved)
 *   process|... and summary|...    (detail; the columns are kDetailColumns)
 *   status|inspect|... and one row per value (inspect; processes_inspect_parsers.hpp)
 *   descriptor|... and summary|... (open_files; the columns are kOpenFilesColumns)
 *   error|not_listed|<cause>       (list / list_hashed / list_tree / query, when the OS gave no
 *                                   listing: <cause> is os_error_<code> or empty; the command fails)
 */

#include <yuzu/agent/account_name_read.hpp>   // yuzu::agent::read_account_names
#include <yuzu/agent/passwd_lookup.hpp>       // yuzu::agent::resolve_passwd_bounded
#include <yuzu/agent/mapped_file_read.hpp>    // read_mapped_files, hash_mapped_file
#include <yuzu/agent/open_descriptor_hash.hpp> // hash_open_descriptor, new_descriptor_hash_action_token
#include <yuzu/agent/open_descriptor_read.hpp> // yuzu::agent::read_open_descriptors
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/agent/process_detail_read.hpp> // read_process_details, read_process_image_path
#include <yuzu/plugin.hpp>
#include <proc_access.hpp> // WP13 UP14: /proc refusal tally

#include "processes_detail_answer.hpp"
#include "processes_filters.hpp"
#include "processes_inspect_legs.hpp"
#include "processes_open_files_answer.hpp"
#include "processes_rows.hpp"

#include <bounded_file_hash.hpp> // yuzu::shared::ScopedFile (the image descriptor)
#include <helper_budget.hpp>      // HelperBudget + the hash_unavailable markers + stable_hash_field
#include <open_descriptors_hash.hpp> // yuzu::shared::hash_fd_stable (image hash: refuses what it cannot vouch for)
#include <proc_stat.hpp>           // parse_stat_start_ticks / same_process: detect a recycled pid
#include <proc_status_parsers.hpp> // status_name: the comm of a Name: line, byte for byte
#ifdef __linux__
#include <process_detail.hpp> // linux_kernel_thread; proc_perf::parse_linux_pid_stat_fields
#endif
#include <bounded_wait.hpp>      // bounded_call_ex: a stalled filesystem cannot hold the command worker
#ifndef _WIN32
#include <image_hash_cache.hpp>   // identity-keyed (dev, inode, size, mtime) hash cache
#endif
#include <local_path_policy.hpp> // yuzu::shared::local_path (Windows/macOS image path guard)

#include <algorithm>
#include <cstdint>
#include <optional>
#include <span>
#include <array>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <format>
#include <iterator>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#include "processes_name_equal_win.hpp"
#include <yuzu/agent/win_account_sid.hpp> // read_account_sids: the SID a `user` name stands for
#include <yuzu/agent/win_volumes.hpp>      // read_volume_names: the NT device name behind each drive letter
#include <fs_walk_win.hpp>          // content_stamp(HANDLE): the stamp of the open image, before and after the read
#include <win_no_reparse_open.hpp> // handle-relative OBJ_DONT_REPARSE open of the judged image path
#include <win_str.hpp> // shared yuzu::win wide<->UTF-8 helpers (#1681)
#endif

#ifdef __linux__
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>    // open (O_NONBLOCK on the exe link)
#include <fstream>
#include <sys/stat.h> // fstat (identity key)
#include <unistd.h>   // readlink, close
#endif

#ifdef __APPLE__
#include <fs_walk_posix.hpp> // PosixFs::open_checked: the one POSIX open of a judged path
#include <libproc.h> // proc_pidpath
#include <yuzu/agent/process_enum.hpp> // yuzu::agent::enumerate_processes_checked (sysctl KERN_PROC_ALL)
#endif

namespace {

struct ProcessInfo {
    unsigned long pid;
    unsigned long ppid = 0; // parent PID (0 when unknown / a root) — for list_tree
    std::string name;
    std::optional<std::uint64_t> start_ticks; // Linux: /proc/<pid>/stat starttime at enumeration
    bool no_image = false;                    // Linux: a kernel thread (PF_KTHREAD in the stat flags)
};

// One enumeration. A non-zero `error` is the code of the call that starts it (errno, or
// GetLastError on Windows) and `procs` is then empty.
struct Listing {
    std::vector<ProcessInfo> procs;
    int error = 0;
};

#ifdef _WIN32
Listing enumerate_processes() {
    Listing out;
    std::vector<ProcessInfo>& procs = out.procs;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        out.error = static_cast<int>(GetLastError());
        return out;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcessInfo pi;
            pi.pid = pe.th32ProcessID;
            pi.ppid = pe.th32ParentProcessID;
            // Wide to narrow (#1681) — -1 convert, trailing NUL dropped.
            pi.name = yuzu::win::from_wide(pe.szExeFile);
            procs.push_back(std::move(pi));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}
#elif defined(__linux__)
// What one read of /proc/<pid>/stat says: the start time, and whether the process is a kernel thread.
struct StatFacts {
    std::optional<std::uint64_t> start_ticks;
    bool kernel_thread = false;
};

StatFacts read_stat_facts(unsigned long pid) {
    std::ifstream ifs("/proc/" + std::to_string(pid) + "/stat");
    StatFacts out;
    // The whole stream, as read_stat_start_ticks reads it: a name may hold a newline.
    const auto text = yuzu::shared::read_whole_stream(ifs);
    if (!text)
        return out;
    out.start_ticks = yuzu::shared::parse_stat_start_ticks(*text);
    if (const auto stat = yuzu::shared::proc_perf::parse_linux_pid_stat_fields(*text))
        out.kernel_thread = yuzu::shared::linux_kernel_thread(*stat);
    return out;
}

std::optional<std::uint64_t> read_start_ticks(unsigned long pid) {
    return read_stat_facts(pid).start_ticks;
}

Listing enumerate_processes() {
    Listing out;
    std::vector<ProcessInfo>& procs = out.procs;
    DIR* proc_dir = opendir("/proc");
    if (!proc_dir) {
        out.error = errno;
        return out;
    }

    struct dirent* entry = nullptr;
    while ((entry = readdir(proc_dir)) != nullptr) {
        // Only numeric directories
        if (entry->d_type != DT_DIR)
            continue;
        bool is_pid = true;
        for (const char* p = entry->d_name; *p; ++p) {
            if (!std::isdigit(static_cast<unsigned char>(*p))) {
                is_pid = false;
                break;
            }
        }
        if (!is_pid)
            continue;

        ProcessInfo pi;
        pi.pid = std::stoul(entry->d_name);
        // The start time is read BEFORE the status file (the name) is read and once more AFTER it:
        // a pid recycled in between would otherwise pair one process's name with another's start time.
        const auto stat_before = read_stat_facts(pi.pid);
        const auto ticks_before = stat_before.start_ticks;
        std::string status_path = std::string("/proc/") + entry->d_name + "/status";
        std::ifstream ifs(status_path);
        if (!ifs.is_open())
            continue;
        std::string line;
        bool have_name = false, have_ppid = false;
        while (std::getline(ifs, line)) {
            if (const auto name = yuzu::shared::status_name(line); !have_name && name) {
                pi.name = *name;
                have_name = true;
            } else if (!have_ppid && line.starts_with("PPid:")) {
                auto pos = line.find_first_not_of(" \t", 5);
                if (pos != std::string::npos) {
                    try { pi.ppid = std::stoul(line.substr(pos)); } catch (...) {}
                }
                have_ppid = true;
            }
            if (have_name && have_ppid)
                break; // PPid follows Name in /proc/<pid>/status — both captured
        }
        const auto ticks_after = read_start_ticks(pi.pid);
        // No name (the process left as it was read), or a recycled pid: no row.
        if (!yuzu::processes::keep_listed_row(have_name, ticks_before, ticks_after))
            continue;
        pi.start_ticks = ticks_before;
        pi.no_image = stat_before.kernel_thread;
        procs.push_back(std::move(pi));
    }
    closedir(proc_dir);
    return out;
}
#elif defined(__APPLE__)
// Wraps the agent-core sysctl(KERN_PROC_ALL) enumerator (already linked via
// yuzu_agent_core_dep) rather than shelling out to `ps`. Three mapping
// differences from a direct pass-through, all load-bearing:
//   - agent-core's ProcessInfo.name is 16-char-truncated p_comm, not a full
//     path -- prefer .cmdline (the real proc_pidpath) when it starts with
//     '/', else fall back to the truncated name (matches `ps`'s COMM column
//     honestly rather than silently truncating a resolvable name).
//   - pid 0 (kernel_task) is skipped -- `ps -ax` never listed it, but
//     KERN_PROC_ALL does, so a naive pass-through would introduce a new row.
//   - output is sorted ascending by pid -- `ps`'s natural order, whereas
//     KERN_PROC_ALL is unordered; list_hashed/list_tree feed the server's
//     device-page "Get live info" surface, which relies on this ordering.
Listing enumerate_processes() {
    Listing out;
    std::vector<ProcessInfo>& procs = out.procs;
    auto listed = yuzu::agent::enumerate_processes_checked();
    out.error = listed.error;
    for (auto& p : listed.processes) {
        if (p.pid == 0)
            continue;
        ProcessInfo pi;
        pi.pid = p.pid;
        pi.ppid = p.ppid;
        pi.name = (!p.cmdline.empty() && p.cmdline.front() == '/') ? std::move(p.cmdline)
                                                                    : std::move(p.name);
        procs.push_back(std::move(pi));
    }
    std::sort(procs.begin(), procs.end(),
             [](const ProcessInfo& a, const ProcessInfo& b) { return a.pid < b.pid; });
    return out;
}
#else
Listing enumerate_processes() {
    return {};
}
#endif

// Resolve a process's true on-disk executable path (NOT argv[0], which is
// spoofable) so its image can be hashed. Empty on failure — kernel threads,
// PID 0/4, access-denied, or an unsupported platform all read as "no path".
#ifdef _WIN32
// Single-owner RAII for a process HANDLE: CloseHandle runs on every scope exit,
// including an exception from a std::wstring/std::string allocation between
// acquire and release (a leak the prior manual CloseHandle could skip).
struct HandleGuard {
    HANDLE h;
    explicit HandleGuard(HANDLE handle) noexcept : h(handle) {}
    ~HandleGuard() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
    explicit operator bool() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
};

std::string resolve_exe_path(unsigned long pid, [[maybe_unused]] yuzu::shared::ProcAccessTally& tally) {
    HandleGuard hg(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!hg)
        return "";
    std::wstring wbuf(4096, L'\0');
    DWORD sz = static_cast<DWORD>(wbuf.size());
    std::string path;
    if (QueryFullProcessImageNameW(hg.h, 0, wbuf.data(), &sz) && sz > 0) {
        // (#1681) QueryFullProcessImageNameW writes `sz` chars excluding the NUL,
        // so from_wide's counted form is exact (no trailing-NUL pop fires).
        path = yuzu::win::from_wide(wbuf.data(), static_cast<int>(sz));
    }
    return path; // ~HandleGuard closes the handle on every path
}
#elif defined(__linux__)
std::string resolve_exe_path(unsigned long pid, [[maybe_unused]] yuzu::shared::ProcAccessTally& tally) {
    // WP13 UP14: the refusal (EACCES without CAP_SYS_PTRACE) is counted from the SAME readlink
    // that failed; ENOENT/ESRCH (exited processes) are not counted.
    const std::string link = "/proc/" + std::to_string(pid) + "/exe";
    std::string path = yuzu::shared::readlink_noting(tally, link.c_str());
    if (path.empty())
        return "";
    // A replaced/removed binary reads as "<path> (deleted)" — strip the marker for DISPLAY only.
    // This text is never opened (Linux): the hash goes through hash_process_image's open of
    // /proc/<pid>/exe itself, which is the kernel's own reference to the running image.
    if (path.ends_with(" (deleted)"))
        path.erase(path.size() - 10);
    return path;
}
#elif defined(__APPLE__)
std::string resolve_exe_path(unsigned long pid, [[maybe_unused]] yuzu::shared::ProcAccessTally& tally) {
    std::array<char, PROC_PIDPATHINFO_MAXSIZE> buf{};
    int n = proc_pidpath(static_cast<int>(pid), buf.data(), buf.size());
    if (n <= 0)
        return "";
    return std::string(buf.data(), static_cast<size_t>(n));
}
#else
std::string resolve_exe_path(unsigned long, yuzu::shared::ProcAccessTally&) {
    return "";
}
#endif

// SHA-256 of a process's on-disk image, "" when it cannot be hashed honestly (unreadable, not a
// regular file, or refused by the path guard). An image over the cap reads `hash_unavailable:too_large`
// on Linux, Windows and macOS, and Linux and macOS also give `changed` and `unverifiable_filesystem`
// for an image they opened and would not vouch for; Windows gives `changed` for one whose stamp moved
// during the read. `cache` maps an image identity to its hash (many PIDs
// share one executable).
//
// The path came from QueryFullProcessImageNameW / readlink / proc_pidpath for a process ANY user
// can start, so it is attacker-influenced:
//   Linux   - open /proc/<pid>/exe (a magic link: the open yields the very inode the process runs,
//             a "(deleted)" image included, and re-resolves no path text), O_NONBLOCK, then
//             fstat the descriptor and hash only a regular file with a byte cap and a deadline.
//             The cache is keyed by (dev, ino), not by path text.
//   Windows/macOS - refuse a network / device / non-fixed-drive path (agents/shared/
//             local_path_policy.hpp) before anything opens it: a UNC image path would make the
//             LocalSystem agent authenticate to the share's host. On Windows the judged path is then
//             opened handle-relative with no reparse point followed (win_no_reparse_open.hpp), its
//             stamp taken from that handle, hashed with a byte cap and a deadline, and its stamp taken
//             again: a moved stamp or a short count is `changed`. No trusted-volume rule applies on
//             this leg. On macOS the judged path is then opened with PosixFs::open_checked (no link
//             followed at any hop, the opened file's filesystem judged) and hashed by hash_fd_stable,
//             the Linux leg's rule.
constexpr std::size_t kMaxImageHashBytes = 512ull * 1024 * 1024; // 512 MiB cap
using HashCache = std::unordered_map<std::string, std::string>;

constexpr auto kPerImageBudget = std::chrono::seconds(30);
// All images together. The budget is the agent's own: the server's response window is at least
// 660 s and a gateway's command call ends at 300 s by default, so neither ends before it.
constexpr auto kActionBudget = std::chrono::seconds(120);
// Helpers left behind per action, at most. The image hashes of list_hashed and list_tree wait at most
// kPerImageBudget each, so 2 x 30 s fits inside the 120 s budget; open_files gives each hash the
// time left in the action budget, so its bound is that time.
constexpr int kMaxStuckHelpers = 2;

#if defined(__linux__)
// RESIDUAL (bounded helper inside a plugin DSO; the discovery and power_health plugins record the
// same one): `bounded_call_ex` runs `fn` on a detached thread whose code lives in THIS plugin's
// DSO. After a timeout the thread can still be running (blocked in the kernel on a stalled
// filesystem or resolver) when `shutdown()` returns; the host dlclose()s plugins only at final
// process exit (agent.cpp), and the shipped DSOs happen to stay mapped (each exports
// STB_GNU_UNIQUE symbols) -- an accident, not a guarantee, and a plain DSO would fault. The
// ceiling is per DSO, not process-wide: `g_outstanding_bounded_calls` is an `inline` variable, so
// each plugin has its own 64 slots, a slot is released only by the worker, and a refused call
// reads as a timeout. Moving the primitive into agent-core would not remove the residual (the
// lambda bodies stay here), so it is accepted as the precedent trade (plugin.hpp: "accept a
// bounded resource residue instead"). The drain barrier that would close it is tracked as #8204.
// Adjudication belongs to governance, not to this file.
// One image on a bounded helper (bounded_wait.hpp): an open or read of a file on a stalled
// filesystem cannot hold the command worker past the budget (the helper owns its descriptor; at most
// 64 helpers per plugin DSO; a refused or timed-out call reads `hash_unavailable:timeout`).
// The identity key (dev:ino) comes back with the hash so a replaced binary is not conflated.
struct ImageHash {
    std::string key;
    std::string hash;
};

ImageHash hash_linux_image(unsigned long pid, std::chrono::steady_clock::time_point deadline,
                           const std::shared_ptr<yuzu::shared::ImageHashCache>& cache) {
    ImageHash out;
    yuzu::shared::ScopedFile fd{::open(("/proc/" + std::to_string(pid) + "/exe").c_str(),
                                       O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)};
    if (!fd.valid())
        return out;
    struct stat st{};
    if (::fstat(fd.fd(), &st) != 0 || !S_ISREG(st.st_mode))
        return out;
    // Identity of the OPENED image (dev, inode, size, mtime): looked up after the open and before the
    // read, so the expensive hash runs once per distinct image and a replaced image never gets a
    // stale hash.
    out.key = yuzu::shared::image_identity_key(st);
    if (auto hit = cache->get(out.key)) {
        out.hash = std::move(*hit);
        return out;
    }
    // The hash of the opened image: refused before its first read when the filesystem's stamp does not move
    // with every write or the image is over the cap (never truncated), and given only when the stamp after
    // the read is the stamp before it. Each refusal has its marker (stable_hash_field), never an empty hash
    // (which means unreadable or not a regular file); only a digest is cached.
    const auto r = yuzu::shared::hash_fd_stable(fd.fd(), kMaxImageHashBytes, deadline);
    out.hash = yuzu::shared::stable_hash_field(r);
    if (r.outcome == yuzu::shared::DescriptorHashOutcome::ok)
        cache->put(out.key, out.hash);
    return out;
}

// There is NO network-mount judgement on this path: the image is opened through /proc/<pid>/exe, a
// kernel reference to the running image, never through path text. The bound is the helper.
struct ImageGuard {}; // Linux needs no mount-table snapshot (see below)

// A hash cache lives for ONE action (created per dispatch, shared with that action's bounded
// helpers, gone when the action returns): an image replaced between two dispatches is always
// re-hashed. Within an action it is keyed by the OPENED image's identity (dev, inode, size, mtime,
// ctime), never by path text.
using ActionCache = std::shared_ptr<yuzu::shared::ImageHashCache>;
ActionCache make_action_cache() { return std::make_shared<yuzu::shared::ImageHashCache>(); }

std::string hash_process_image(unsigned long pid, const std::string& path, const ActionCache& cache,
                               const ImageGuard&, std::chrono::steady_clock::time_point action_deadline,
                               yuzu::shared::HelperBudget& budget) {
    if (path.empty())
        return {};
    const auto now = std::chrono::steady_clock::now();
    // Once the per-action cap of helpers left behind (or the action budget) is reached no further
    // helper is started: the row says so (`hash_unavailable:skipped`) instead of reading as an empty
    // hash, and a dispatch cannot burn through the plugin's helper ceiling.
    if (now >= action_deadline || !budget.may_start())
        return yuzu::shared::kHashUnavailableSkipped;
    const auto remaining = std::min<std::chrono::steady_clock::duration>(kPerImageBudget, action_deadline - now);
    const auto deadline = now + remaining;
    auto result = yuzu::shared::bounded_call_ex(
        std::chrono::duration_cast<std::chrono::milliseconds>(remaining),
        [pid, deadline, cache]() { return hash_linux_image(pid, deadline, cache); });
    budget.note(result.status);
    if (result.status != yuzu::shared::BoundedCallStatus::Completed || !result.value)
        return yuzu::shared::kHashUnavailableTimeout;
    const auto& img = *result.value;
    return img.key.empty() ? std::string{} : img.hash;
}
#else
using ImageGuard = yuzu::shared::local_path::LocalPathGuard;
using ActionCache = HashCache; // Windows/macOS: path text within one action (judged local paths)
ActionCache make_action_cache() { return {}; }

// The hash of an image whose path text is to be judged: "" when the guard refuses the path, the file
// will not open, is not a disk file or fails to read. The caller runs it on a bounded helper, which
// owns the handle.
std::string hash_judged_image(const std::string& path, const ImageGuard& guard,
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
    case yuzu::shared::HashStatus::ok: break;
    case yuzu::shared::HashStatus::oversize: return yuzu::shared::kHashUnavailableTooLarge; // grew past the cap
    case yuzu::shared::HashStatus::timeout: return yuzu::shared::kHashUnavailableTimeout;
    default: return {};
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

// Windows and macOS: the image path text is judged (UNC/device/non-fixed drive, or on/symlinked into
// a listed network mount) before anything opens it, and judge + hash run on a bounded helper.
std::string hash_process_image(unsigned long, const std::string& path, ActionCache& cache,
                               const ImageGuard& guard,
                               std::chrono::steady_clock::time_point action_deadline,
                               yuzu::shared::HelperBudget& budget) {
    if (path.empty())
        return {};
    if (const auto it = cache.find(path); it != cache.end())
        return it->second;
    const auto now = std::chrono::steady_clock::now();
    std::string hash;
    if (now >= action_deadline || !budget.may_start()) {
        hash = yuzu::shared::kHashUnavailableSkipped;
    } else {
        const auto allowed =
            std::min<std::chrono::steady_clock::duration>(kPerImageBudget, action_deadline - now);
        const auto deadline = now + allowed;
        auto result = yuzu::shared::bounded_call_ex(
            std::chrono::duration_cast<std::chrono::milliseconds>(allowed),
            [path, guard, deadline]() -> std::string { return hash_judged_image(path, guard, deadline); });
        budget.note(result.status);
        hash = yuzu::shared::hash_field_for(result.status, result.value ? std::move(*result.value) : std::string{});
    }
    cache.emplace(path, hash);
    return hash;
}
#endif

void report_exe_gaps(yuzu::CommandContext& ctx, const yuzu::shared::ProcAccessTally& tally) {
    if (tally.constrained())
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "processes:exe_unreadable");
}

// Called after report_exe_gaps: the one status carries both causes when both apply.
void report_unevaluated(yuzu::CommandContext& ctx, const yuzu::shared::ProcAccessTally& tally,
                        std::size_t unevaluated) {
    if (unevaluated == 0)
        return;
    ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                          yuzu::processes::listing_provenance(tally.constrained(), unevaluated));
}

// The filters in the parameters, or nothing after the one row that refuses them was written.
std::optional<yuzu::processes::Filters> filters_or_refuse(yuzu::CommandContext& ctx,
                                                          const yuzu::Params& params,
                                                          std::span<const std::string_view> taken) {
    auto filters = yuzu::processes::parse_filters(
        [&params](std::string_view key) { return params.get(key); }, taken);
    if (!filters) {
        ctx.write_output(filters.error());
        return std::nullopt;
    }
    return *std::move(filters);
}

// The processes of one listing, or nothing after the one row (and the typed status) that says the
// OS gave no listing to judge was written.
std::optional<std::vector<ProcessInfo>> listing_or_refuse(yuzu::CommandContext& ctx) {
    auto listing = enumerate_processes();
    if (const auto none = yuzu::processes::not_listed(listing.error, listing.procs.size())) {
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              none->provenance);
        ctx.write_output(none->row);
        return std::nullopt;
    }
    return std::move(listing.procs);
}

// What the filters see of a process as enumerate_processes() listed it.
yuzu::processes::Subject listed_subject(const ProcessInfo& p) {
    yuzu::processes::Subject subject;
    subject.pid = static_cast<std::uint32_t>(p.pid);
    subject.name = p.name;
    subject.name_may_be_cut =
        yuzu::processes::may_be_cut(p.name, yuzu::processes::kHostListingNames);
    subject.no_image = p.no_image;
    return subject;
}

// The same, with the whole name of a process whose kept name may be cut (name_from_image). On Linux
// the name stands only while the process is still the one that was listed.
template <typename Image>
yuzu::processes::Subject listed_subject(const ProcessInfo& p,
                                        const yuzu::processes::Filters& filters, Image&& image,
                                        std::string& uncut) {
    auto subject = listed_subject(p);
    yuzu::processes::name_from_image(
        subject, p.name, filters, yuzu::processes::kHostListingNames, image,
        [&p] {
#if defined(__linux__)
            return p.start_ticks && read_start_ticks(p.pid) == p.start_ticks;
#else
            static_cast<void>(p);
            return true;
#endif
        },
        uncut);
    return subject;
}

#if defined(_WIN32)
constexpr yuzu::processes::NameEqual kHostNameEqual = &yuzu::processes::win_name_equal;
#else
constexpr yuzu::processes::NameEqual kHostNameEqual = &yuzu::processes::ascii_name_equal;
#endif

// How long a `user` filter's account may take to resolve.
constexpr std::chrono::milliseconds kUserResolveDeadline{5000};

// A `user` filter that is a name is resolved once, through the bounded lookups, to the id of the
// account it names; the owners are then compared by that id. Only a definite answer sets it: a
// lookup that failed, timed out or found nothing leaves the name comparison in force.
void resolve_user_filter(yuzu::processes::Filters& filters) {
    if (!filters.user || yuzu::processes::user_is_id(*filters.user))
        return;
#if defined(_WIN32)
    const auto read = yuzu::agent::win::read_account_sids({*filters.user}, kUserResolveDeadline);
    if (read.status == yuzu::agent::BoundedStatus::Completed && read.entries.size() == 1 &&
        read.entries.front().win_error == 0 && !read.entries.front().sid.empty())
        filters.user_id = read.entries.front().sid;
#else
    const auto found = yuzu::agent::resolve_passwd_bounded(*filters.user, kUserResolveDeadline);
    if (found.ok())
        filters.user_id = found.record.uid;
#endif
}

// The image behind one row of the detail listing, asked for only to name a process whose name is
// cut. `start_token` is the start time the row was read with: on Linux it is the stat start time,
// and an image read for another start time is no answer. On macOS the start stamp is read again after the
// image, through agent core's bounded detail read, and a pid whose stamp differs from the row's token is no answer.
// The macOS image path is agent core's bounded read too: proc_pidpath has no timeout of its own.
// `deadline` is shared by every row of one detail listing, so the reads together stay inside one
// kProcessDetailDeadline; a row asked for after it has passed is no answer.
yuzu::processes::ImageFact detail_row_image(std::uint32_t pid,
                                            [[maybe_unused]] std::optional<std::uint64_t> start_token,
                                            [[maybe_unused]] std::chrono::steady_clock::time_point deadline) {
#if defined(__linux__)
    yuzu::shared::ProcAccessTally tally; // the refusal is the row's filter being unevaluated
    const auto before = read_stat_facts(pid);
    if (!start_token || before.start_ticks != start_token)
        return {};
    if (before.kernel_thread)
        return {{}, true};
    std::string path = resolve_exe_path(pid, tally);
    if (read_start_ticks(pid) != start_token)
        return {};
    return {std::move(path), false};
#elif defined(__APPLE__)
    namespace agent = yuzu::agent;
    return yuzu::processes::macos_row_image(
        pid, start_token, deadline, [] { return std::chrono::steady_clock::now(); },
        [pid](std::chrono::milliseconds left) -> std::optional<std::string> {
            auto read = agent::read_process_image_path(pid, std::min(left, agent::kProcessImagePathDeadline));
            if (read.status != agent::BoundedStatus::Completed)
                return std::nullopt;
            return std::move(read.path);
        },
        [pid](std::chrono::milliseconds left) -> std::optional<yuzu::shared::ProcessDetailList> {
            auto read = agent::read_process_details(pid, left);
            if (read.status != agent::BoundedStatus::Completed)
                return std::nullopt;
            return std::move(read.list);
        });
#else
    yuzu::shared::ProcAccessTally tally; // the refusal is the row's filter being unevaluated
    return {resolve_exe_path(pid, tally), false};
#endif
}

// ABI4 capability declarations (#2204). `list`, `list_hashed`, `list_tree` and
// `query` call the same enumerate_processes() (and, for the hashed/tree variants,
// resolve_exe_path + hash_process_image): Linux (/proc), Windows (CreateToolhelp32Snapshot
// + QueryFullProcessImageNameW) and macOS (yuzu::agent::enumerate_processes_checked, sysctl
// KERN_PROC_ALL). `detail` reads through agent core's bounded
// read_process_details, read_account_names and, for a cut name on macOS,
// read_process_image_path. All are native in-process reads.
// Rung 1 everywhere.
const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "list",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc enumeration",
         "CONSTRAINED/PARTIAL when a name filter cannot be checked against a process: "
         "processes:filter_unevaluated, which reads processes:exe_unreadable,filter_unevaluated "
         "when the cause is another user's /proc/<pid>/exe of a cut name (no CAP_SYS_PTRACE); "
         "when the OS gave no listing: processes:not_listed:<cause>"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctl(KERN_PROC_ALL)",
         "CONSTRAINED/PARTIAL when a name filter cannot be checked against a process: "
         "processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "CreateToolhelp32Snapshot",
         "CONSTRAINED/PARTIAL when the OS gave no listing: processes:not_listed:<cause>"},
    },
    {
        /* .action      = */ "list_hashed",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc enumeration + readlink(/proc/<pid>/exe) + SHA-256",
         "CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no "
         "CAP_SYS_PTRACE): processes:exe_unreadable; when a filter cannot be checked against a "
         "process: processes:filter_unevaluated; when the OS gave no listing: "
         "processes:not_listed:<cause>"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256",
         "CONSTRAINED/PARTIAL when a filter cannot be checked against a process: "
         "processes:filter_unevaluated; when the OS gave no listing: "
         "processes:not_listed:<cause>"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256",
         "CONSTRAINED/PARTIAL when a filter cannot be checked against a process: "
         "processes:filter_unevaluated; when the OS gave no listing: "
         "processes:not_listed:<cause>"},
    },
    {
        /* .action      = */ "list_tree",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc enumeration + readlink(/proc/<pid>/exe) + SHA-256",
         "CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no "
         "CAP_SYS_PTRACE): processes:exe_unreadable; when a filter cannot be checked against a "
         "process: processes:filter_unevaluated; when the OS gave no listing: "
         "processes:not_listed:<cause>"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256",
         "CONSTRAINED/PARTIAL when a filter cannot be checked against a process: "
         "processes:filter_unevaluated; when the OS gave no listing: "
         "processes:not_listed:<cause>"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256",
         "CONSTRAINED/PARTIAL when a filter cannot be checked against a process: "
         "processes:filter_unevaluated; when the OS gave no listing: "
         "processes:not_listed:<cause>"},
    },
    {
        /* .action      = */ "query",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc enumeration",
         "when the name filter cannot be checked against a process: CONSTRAINED/PARTIAL beside a "
         "match, error|filter_unevaluated|name with none: processes:filter_unevaluated, which "
         "reads processes:exe_unreadable,filter_unevaluated beside a match when the cause is "
         "another user's /proc/<pid>/exe of a cut name (no CAP_SYS_PTRACE); when the "
         "OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: "
         "processes:not_listed:<cause>"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctl(KERN_PROC_ALL)",
         "when the name filter cannot be checked against a process: CONSTRAINED/PARTIAL beside a "
         "match, error|filter_unevaluated|name with none: processes:filter_unevaluated; when the "
         "OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: "
         "processes:not_listed:<cause>"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "CreateToolhelp32Snapshot",
         "when the OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: "
         "processes:not_listed:<cause>"},
    },
    {
        /* .action      = */ "detail",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc/<pid>/stat, status, io and fd + getpwuid_r",
         "arch, integrity_rid and elevated are unsupported; io and handles of another user's "
         "process need CAP_SYS_PTRACE; CONSTRAINED/PARTIAL when a field is refused: "
         "processes:detail:permission_denied"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "libproc + getsid + getpwuid_r",
         "integrity_rid and elevated are unsupported; a non-root agent is refused fields of other "
         "users' processes: processes:detail:permission_denied; cpu_time_100ns is unsupported in a "
         "translated agent"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "NtQuerySystemInformation + limited process and token queries + LookupAccountSidW",
         "owner_id is the token user's SID; real_uid and controlling_tty are unsupported; "
         "CONSTRAINED/PARTIAL when a process refuses a query: processes:detail:permission_denied"},
    },
    {
        /* .action      = */ "inspect",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "bounded reads of /proc/<pid>/{stat,status,limits,oom_score,oom_score_adj} through one "
         "directory descriptor opened once per dispatch",
         "constrained: six facets (resource_limits, sigmasks, caps, seccomp, oom, sched), one "
         "facet per dispatch; numbers, masks and fixed tokens only; a supplied start_time that "
         "does not match is refused as pid_reused and a process that changed during the read "
         "as torn_read; on a /proc mounted with hidepid 2 or above a pid that is not found "
         "answers no_such_process_or_hidden (the mount table is read only then), and another "
         "account's process is hidden there only from an agent without CAP_SYS_PTRACE, which "
         "the packaged unit holds; a thread id reads that thread; an exec during the read is "
         "not detected"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "libproc proc_pidinfo(PROC_PIDTBSDINFO) and proc_pid_rusage(RUSAGE_INFO_V0), and the "
         "kern.bootsessionuuid sysctl; no task port",
         "constrained: of the six facets only sched is read, and of it only the nice value "
         "(policy, realtime priority and CPU list read as a dash); resource_limits, sigmasks and "
         "oom are not exposed by libproc and caps and seccomp have no macOS equivalent, so each "
         "answers one unsupported status row and reads nothing; these answers and the constrained "
         "sched status are permanent, not a degraded read: do not retry or alert on them; a "
         "process of another account answers permission_denied unless the agent runs as root "
         "(root not measured); for sched, a supplied start_time that does not match is refused "
         "as pid_reused (the other five facets are answered before any read and never check it); "
         "both libproc calls share one 5 second deadline: an unanswered call reads "
         "deadline_exceeded, while that call is still blocked in the kernel the next dispatch reads "
         "abandoned_call_pending instead of starting another, and a dispatch that overlaps "
         "another's healthy read reads "
         "call_in_progress (each is one constrained status row and no other row); "
         "the token folds the wall-clock start with the monotonic start stamp (one more libproc "
         "call, proc_pid_rusage(RUSAGE_INFO_V0)), so a pid recycled after a wall-clock step still "
         "reads pid_reused; "
         "the start time survives an exec, so the token does not tell a program from the one it "
         "exec'd into"},
        /* .windows_leg = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION and SYNCHRONIZE only, then "
         "GetProcessId, WaitForSingleObject, GetProcessTimes, GetPriorityClass and "
         "GetProcessAffinityMask on that one handle, in agent-core's bounded worker",
         "constrained: of the six facets only sched is read: the priority class and the CPU list "
         "of the process's primary processor group (nice and realtime priority read as a dash); "
         "resource_limits is not exposed for another process and sigmasks, caps, seccomp and oom "
         "have no Windows equivalent here, so each answers one unsupported status row and reads "
         "nothing; these answers and the constrained sched status are permanent, not a degraded "
         "read: do not retry or alert on them; permission_denied only when the kernel refuses the "
         "open; for sched, a supplied start_time that does not match is refused as pid_reused "
         "(the other five facets are answered before any read and never check it) and a process "
         "that exits during the read as torn_read; the read has a 5 second deadline: an "
         "unanswered call reads deadline_exceeded, while that call is still blocked the next "
         "dispatch reads abandoned_call_pending instead of starting another, and a dispatch that "
         "overlaps another's healthy read reads call_in_progress (each is one constrained status "
         "row and no other row); the token's boot part is 00000000 and the rest is the process "
         "creation time, so two processes with one pid and one 100 ns creation time are not told "
         "apart"},
    },
    {
        /* .action      = */ "open_files",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "/proc/<pid>/fd and /proc/net tables through agent core's bounded descriptor read + the "
         "bounded descriptor hash; kind=mapped reads /proc/<pid>/maps and hashes each file by its "
         "path while it is still that file",
         "CONSTRAINED/PARTIAL when a listing, process, descriptor, hash or filter could not be read "
         "or judged, or the answer is cut: processes:open_files:<list_causes>; when the OS gave "
         "no listing: processes:open_files:not_listed:<cause>"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "libproc through agent core's bounded descriptor read + the bounded descriptor hash; "
         "kind=mapped walks each process's regions with proc_pidinfo(PROC_PIDREGIONPATHINFO)",
         "CONSTRAINED/PARTIAL when a listing, process, descriptor, hash or filter could not be read "
         "or judged, or the answer is cut: processes:open_files:<list_causes>; when the OS gave "
         "no listing: processes:open_files:not_listed:<cause>"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "the handle snapshot (File-object handles only) and the volume names through agent core's "
         "bounded reads + the bounded descriptor hash; kind=mapped opens each process with "
         "PROCESS_QUERY_LIMITED_INFORMATION, names its image mappings (VirtualQueryEx, "
         "GetMappedFileNameW) and opens each file by that name for its attributes",
         "CONSTRAINED/PARTIAL when a listing, process, handle, hash or filter could not be read or "
         "judged, or the answer is cut: processes:open_files:<list_causes>; when the OS gave no "
         "listing: processes:open_files:not_listed:<cause>"},
    },
};

// This build's inspect leg and its exception token, defined together.
#if defined(__linux__)
constexpr yuzu::processes::inspect::LegFn kInspectLeg = &yuzu::processes::inspect::run_linux;
constexpr const char* kInspectLegExceptionToken = "linux:leg:exception";
#elif defined(__APPLE__)
constexpr yuzu::processes::inspect::LegFn kInspectLeg = &yuzu::processes::inspect::run_macos;
constexpr const char* kInspectLegExceptionToken = "macos:leg:exception";
#elif defined(_WIN32)
constexpr yuzu::processes::inspect::LegFn kInspectLeg = &yuzu::processes::inspect::run_windows;
constexpr const char* kInspectLegExceptionToken = "windows:leg:exception";
#else
#error "processes inspect: unsupported platform"
#endif

} // namespace

class ProcessesPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "processes"; }
    std::string_view version() const noexcept override { return "0.1.0"; }
    std::string_view description() const noexcept override {
        return "Process listing — enumerate and query running processes; inspect one process";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"list",    "list_hashed", "list_tree", "query", "detail",
                                     "inspect", "open_files",  nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }

    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& /*ctx*/) override { return {}; }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params) override {
        if (action == "list") {
            return do_list(ctx, params);
        }
        if (action == "list_hashed") {
            return do_list_hashed(ctx, params);
        }
        if (action == "list_tree") {
            return do_list_tree(ctx, params);
        }
        if (action == "query") {
            return do_query(ctx, params);
        }
        if (action == "detail") {
            return do_detail(ctx, params);
        }
        if (action == "inspect") {
            return yuzu::processes::inspect::execute_inspect(
                ctx, params.get("pid"), params.get("facet"), params.get("start_time"), kInspectLeg,
                kInspectLegExceptionToken);
        }
        if (action == "open_files") {
            return do_open_files(ctx, params);
        }

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }

private:
    int do_list(yuzu::CommandContext& ctx, yuzu::Params params) {
        const auto filters = filters_or_refuse(ctx, params, yuzu::processes::kListFilters);
        if (!filters)
            return 1;
        const auto procs = listing_or_refuse(ctx);
        if (!procs)
            return 1;
        yuzu::shared::ProcAccessTally tally;
        std::size_t unevaluated = 0;
        for (const auto& p : *procs) {
            std::string uncut;
            const auto subject = listed_subject(
                p, *filters, [&] { return resolve_exe_path(p.pid, tally); }, uncut);
            const auto verdict = yuzu::processes::matches(*filters, subject);
            if (verdict == yuzu::processes::FilterVerdict::unevaluated)
                ++unevaluated;
            else if (verdict == yuzu::processes::FilterVerdict::yes)
                ctx.write_output(yuzu::processes::format_query_row(p.pid, p.name));
        }
        report_exe_gaps(ctx, tally); // an image path is read only to name a cut process
        report_unevaluated(ctx, tally, unevaluated);
        return 0;
    }

    // proc|pid|ppid|name|sha256|path — the parent-PID edges the server reconstructs
    // into a live process tree (device-page "Get live info"), with the SHA-256 of the
    // on-disk image + its resolved path on each node (so the tree is the single
    // process view — no separate flat hashed list). ppid is 0 for a root / unresolved
    // parent; sha256/path are empty when the path can't be resolved or the image is
    // gone (too large reads `hash_unavailable:too_large` on Linux, Windows and macOS).
    // Hashing mirrors do_list_hashed (per-action cache, bounded read).
    // The name, the path and the hash of one row are three separate reads of a pid that can be
    // recycled in between. A row is kept only when the process start time read before the name and
    // the one read after the hash agree. On a mismatch the path is dropped and a real digest reads
    // `hash_unavailable:pid_reused` (the pid belongs to another process),
    // `hash_unavailable:pid_unverified` (the first start-time read failed, so reuse cannot be told
    // from the same process) or `hash_unavailable:pid_exited` (its stat is unreadable). The same
    // applies to `hash_unavailable:too_large`, a claim about an image that may be another process's;
    // only an empty hash or a `timeout`/`skipped` helper marker is left as it was. Linux only:
    // Windows and macOS have no such guard.
    static void settle_row([[maybe_unused]] const ProcessInfo& p, [[maybe_unused]] std::string& path,
                           [[maybe_unused]] std::string& hash) {
#if defined(__linux__)
        if (path.empty())
            return;
        const auto settle = yuzu::shared::settle_row_for(
            yuzu::shared::classify_pid(p.start_ticks, read_start_ticks(p.pid)), hash);
        if (settle.drop_path)
            path.clear();
        if (!settle.hash_cause.empty())
            hash = yuzu::shared::hash_unavailable(settle.hash_cause);
#endif
    }

    // The one loop of list_tree and list_hashed: each process judged, its image hashed, and the
    // row `format` makes of a match written. `resolve` reads one process's image path; the caller
    // takes the listing and reports the gaps.
    template <typename Resolve, typename Format>
    void write_image_rows(yuzu::CommandContext& ctx, const yuzu::processes::Filters& filters,
                          const std::vector<ProcessInfo>& procs, const Resolve& resolve,
                          std::size_t& unevaluated, const Format& format) {
        auto hash_cache = make_action_cache(); // one action only
        const ImageGuard guard;
        const auto action_deadline = std::chrono::steady_clock::now() + kActionBudget;
        yuzu::shared::HelperBudget budget{kMaxStuckHelpers};
        for (const auto& p : procs) {
            std::string uncut;
            std::optional<std::string> image; // read once: the name and the row use it
            const auto image_of = [&]() -> const std::string& {
                if (!image)
                    image = resolve(p);
                return *image;
            };
            const auto row = yuzu::processes::judge_hashed_row(
                filters, listed_subject(p, filters, image_of, uncut), [&] { return image_of(); },
                [&](const std::string& path) {
                    return hash_process_image(p.pid, path, hash_cache, guard, action_deadline,
                                              budget);
                },
                [&p](std::string& path, std::string& hash) { settle_row(p, path, hash); });
            if (row.verdict == yuzu::processes::FilterVerdict::unevaluated)
                ++unevaluated;
            else if (row.verdict == yuzu::processes::FilterVerdict::yes)
                ctx.write_output(format(p, row));
        }
    }

    int do_list_tree(yuzu::CommandContext& ctx, yuzu::Params params) {
        yuzu::shared::ProcAccessTally tally; // WP13 UP14
        std::size_t unevaluated = 0;
        const auto row_of = [](const ProcessInfo& p, const auto& row) {
            return yuzu::processes::format_tree_row(p.pid, p.ppid, p.name, row.hash, row.path);
        };
        const auto filters = filters_or_refuse(ctx, params, yuzu::processes::kHashedFilters);
        if (!filters)
            return 1;
        const auto procs = listing_or_refuse(ctx);
        if (!procs)
            return 1;
        const auto image_of = [&tally](const ProcessInfo& p) {
            return resolve_exe_path(p.pid, tally);
        };
        write_image_rows(ctx, *filters, *procs, image_of, unevaluated, row_of);
        report_exe_gaps(ctx, tally);
        report_unevaluated(ctx, tally, unevaluated);
        return 0;
    }

    // proc|pid|name|sha256|path. The on-disk image is hashed (lowercase hex);
    // unique paths are hashed once (many PIDs share one executable). The hash is
    // bounded (kMaxImageHashBytes) so an oversized image can't turn a live query into a
    // multi-GB read. sha256/path are empty when the path can't be resolved (kernel
    // threads, access-denied) or the file is gone; an image over the cap reads
    // `hash_unavailable:too_large` on Linux, Windows and macOS.
    int do_list_hashed(yuzu::CommandContext& ctx, yuzu::Params params) {
        yuzu::shared::ProcAccessTally tally; // WP13 UP14
        std::size_t unevaluated = 0;
        const auto row_of = [](const ProcessInfo& p, const auto& row) {
            return yuzu::processes::format_hashed_row(p.pid, p.name, row.hash, row.path);
        };
        const auto filters = filters_or_refuse(ctx, params, yuzu::processes::kHashedFilters);
        if (!filters)
            return 1;
        const auto procs = listing_or_refuse(ctx);
        if (!procs)
            return 1;
        const auto image_of = [&tally](const ProcessInfo& p) {
            return resolve_exe_path(p.pid, tally);
        };
        write_image_rows(ctx, *filters, *procs, image_of, unevaluated, row_of);
        report_exe_gaps(ctx, tally);
        report_unevaluated(ctx, tally, unevaluated);
        return 0;
    }

    // Two bounded agent-core reads, the listing and then the names behind its owner ids. What is
    // written and what the answer says about itself is processes_detail_answer.hpp.
    int do_detail(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto filters = filters_or_refuse(ctx, params, yuzu::processes::kDetailFilters);
        if (!filters)
            return 1;
        resolve_user_filter(*filters);
        const auto read = yuzu::agent::read_process_details(filters->pid, yuzu::agent::kProcessDetailDeadline);
        const std::int64_t now_unix_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count();
        const auto image_deadline = std::chrono::steady_clock::now() + yuzu::agent::kProcessDetailDeadline;
        const auto name_facts = yuzu::processes::resolve_name_facts(
            read.list, *filters, yuzu::processes::kHostDetailNames,
            [image_deadline](std::uint32_t pid, std::optional<std::uint64_t> token) {
                return detail_row_image(pid, token, image_deadline);
            });
        const auto ids = yuzu::processes::owner_ids_to_look_up(
            read.list, *filters, name_facts, now_unix_ms, yuzu::processes::kHostNameRule,
            yuzu::processes::kHostDetailNames, kHostNameEqual);
        yuzu::agent::AccountNameRead names;
        if (!ids.empty())
            names = yuzu::agent::read_account_names(ids, yuzu::agent::kAccountNameDeadline);
        const auto answer = yuzu::processes::build_detail_answer(
            read.status, read.list, ids, names.status, names.list, *filters, name_facts,
            now_unix_ms, yuzu::processes::kDetailMaxBytes, yuzu::processes::kHostNameRule,
            yuzu::processes::kHostDetailNames, kHostNameEqual);
        for (const std::string& row : answer.rows)
            ctx.write_output(row);
        if (!answer.provenance.empty())
            ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  answer.provenance);
        return 0;
    }

    // Two bounded agent-core reads and a hash per file row, all inside one action budget: the
    // listing, on Windows the volume names, and each hash. What is written and what the answer says
    // about itself is processes_open_files_answer.hpp.
    int do_open_files(yuzu::CommandContext& ctx, yuzu::Params params) {
        const auto filters = filters_or_refuse(ctx, params, yuzu::processes::kOpenFilesFilters);
        if (!filters)
            return 1;
        const auto action_deadline = std::chrono::steady_clock::now() + kActionBudget;
        const auto time_left = [&] {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                action_deadline - std::chrono::steady_clock::now());
        };
        // kind=mapped is another read with the same rows: the files mapped as code.
        const auto read =
            filters->kind == "mapped"
                ? yuzu::agent::read_mapped_files(
                      filters->pid, std::min(yuzu::agent::kMappedFilesDeadline, time_left()))
                : yuzu::agent::read_open_descriptors(
                      filters->pid, std::min(yuzu::agent::kOpenDescriptorsDeadline, time_left()));
#if defined(_WIN32)
        const auto volumes = yuzu::agent::win::read_volume_names(
            std::min(yuzu::agent::win::kVolumeNamesDeadline, time_left()));
        const bool map_complete = yuzu::processes::volume_map_complete(volumes);
        const auto display = [&volumes](const std::string& name) {
            return yuzu::processes::dos_path(name, volumes);
        };
#else
        constexpr bool map_complete = true;
        const auto display = [](const std::string& name) {
            return yuzu::processes::DosPath{name, false};
        };
#endif
        yuzu::shared::HelperBudget budget{kMaxStuckHelpers};
        // One token for this action's digest cache, taken here and nowhere else (the core cache
        // outlives an action and is emptied only by a different token).
        const std::uint64_t action_token = yuzu::agent::new_descriptor_hash_action_token();
        const auto hash = [&](const yuzu::shared::ProcessDescriptors& process,
                              const yuzu::shared::OpenDescriptor& descriptor) {
            const bool mapped = descriptor.kind == yuzu::shared::DescriptorKind::mapped;
            if (mapped && !descriptor.name) // no path to open
                return yuzu::processes::DescriptorHash{"hash_unavailable:path_unavailable", false};
            return yuzu::processes::hash_descriptor_within(
                budget, time_left(),
                [&](std::uint64_t max_bytes, std::chrono::milliseconds deadline) {
                    if (mapped) {
                        yuzu::agent::MappedFileHashRequest file;
                        file.path = *descriptor.name;
                        file.expected_object_id = descriptor.object_id;
                        file.expected_object_dev = descriptor.object_dev;
                        file.max_bytes = max_bytes;
                        file.action_token = action_token;
                        return yuzu::agent::hash_mapped_file(file, deadline);
                    }
                    yuzu::agent::DescriptorHashRequest request;
                    request.pid = process.pid;
                    request.start_token = process.start_token;
                    request.descriptor = descriptor.number;
                    request.expected_object_id = descriptor.object_id;
                    request.expected_object_dev = descriptor.object_dev;
                    request.max_bytes = max_bytes;
                    request.action_token = action_token;
                    return yuzu::agent::hash_open_descriptor(request, deadline);
                });
        };
        const auto answer = yuzu::processes::build_open_files_answer(
            read.status, read.list, *filters, map_complete, display, hash,
            yuzu::processes::kOpenFilesMaxBytes);
        for (const std::string& row : answer.rows)
            ctx.write_output(row);
        if (!answer.provenance.empty())
            ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  answer.provenance);
        return 0;
    }

    int do_query(yuzu::CommandContext& ctx, yuzu::Params params) {
        const auto filters = filters_or_refuse(ctx, params, yuzu::processes::kQueryFilters);
        if (!filters)
            return 1;
        if (!filters->name) {
            ctx.write_output("error|missing required parameter: name");
            return 1;
        }

        const auto procs = listing_or_refuse(ctx);
        if (!procs)
            return 1;
        std::vector<const ProcessInfo*> matched;
        yuzu::shared::ProcAccessTally tally;
        std::size_t unevaluated = 0;
        for (const auto& p : *procs) {
            std::string uncut;
            const auto subject = listed_subject(
                p, *filters, [&] { return resolve_exe_path(p.pid, tally); }, uncut);
            const auto verdict = yuzu::processes::matches(*filters, subject);
            if (verdict == yuzu::processes::FilterVerdict::unevaluated)
                ++unevaluated;
            else if (verdict == yuzu::processes::FilterVerdict::yes)
                matched.push_back(&p);
        }

        const auto answer = yuzu::processes::query_answer(matched.size(), unevaluated);
        ctx.write_output(answer.row);
        if (answer.rc != 0)
            return answer.rc;
        for (const auto* p : matched)
            ctx.write_output(yuzu::processes::format_query_row(p->pid, p->name));
        report_exe_gaps(ctx, tally); // an image path is read only to name a cut process
        report_unevaluated(ctx, tally, unevaluated);
        return 0;
    }
};

YUZU_PLUGIN_EXPORT(ProcessesPlugin)
