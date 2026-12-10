#include "echo_proc_perf.hpp"

#include "echo_collectors.hpp" // should_redact

#include <yuzu/version_string.hpp> // shared format_file_version / normalize_ffi_version

#include <process_detail_win.hpp> // SysProcRow, the snapshot fetch and walker

#include <charconv>
#include <cstddef>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace yuzu::echo {

std::vector<ProcPerfSample> derive_proc_samples(const ProcSnapshot& prev,
                                                const ProcSnapshot& cur,
                                                const std::vector<std::string>& redaction) {
    return yuzu::shared::proc_perf::derive_proc_samples(prev, cur, redaction, should_redact);
}

ProcCounter counter_from_sysproc(const yuzu::shared::SysProcRow& row, std::string utf8_name) {
    ProcCounter p;
    p.pid = row.pid;
    p.create_time_100ns = row.create_time_100ns;
    p.cpu_100ns = row.cpu_100ns;
    p.ws_bytes = row.working_set;
    // sanitize_comm is a no-op on well-formed NTFS image names, but applying it keeps every
    // platform's names in the SAME space as the sanitized redaction patterns
    // derive_proc_samples matches against.
    p.name = yuzu::shared::proc_perf::sanitize_comm(utf8_name);
    if (p.name.empty() && row.pid == 4)
        p.name = "System"; // the kernel: real working set, no image name
    // Windows' kernel-process analog — see echo_proc_perf.hpp's "Kernel-thread marker" note.
    p.is_kthread = row.pid == 4;
    return p;
}

} // namespace yuzu::echo

// ── Impure shell: platform process-counter snapshot ──────────────────────────

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <win_str.hpp> // shared yuzu::win wide<->UTF-8 helpers (#1681)
#include <winver.h>   // GetFileVersionInfoW / VerQueryValueW / VS_FIXEDFILEINFO

#include <cstddef>
#include <ctime>
#include <vector>

#include "echo_local_image_path.hpp" // refuse network-path images in resolve_one_version

namespace yuzu::echo {

namespace {

// RAII for a process HANDLE — CloseHandle on every exit path (the OpenProcess
// in resolve_one_version has several early returns; a manual close would leak).
struct HandleGuard {
    HANDLE h{nullptr};
    explicit HandleGuard(HANDLE handle) : h{handle} {}
    ~HandleGuard() {
        if (h && h != INVALID_HANDLE_VALUE)
            ::CloseHandle(h);
    }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
    explicit operator bool() const { return h && h != INVALID_HANDLE_VALUE; }
};

// Resolve ONE process's on-disk file version, or "" on any failure. The path is
// read only to feed GetFileVersionInfo and is discarded immediately (it can
// carry a user-profile dir — privacy). `create_time_100ns` is the snapshot's
// CreateTime; it MUST match the live process before any path/version read, or a
// reused PID would get another process's version attributed.
std::string resolve_one_version(std::uint32_t pid, std::int64_t create_time_100ns) {
    HandleGuard proc{::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
    if (!proc)
        return {}; // protected/system process or gone — version stays ""

    // PID-reuse guard FIRST: FILETIME-to-FILETIME (100 ns since 1601), never
    // against the Unix-seconds ts_epoch.
    FILETIME ft_create{}, ft_exit{}, ft_kernel{}, ft_user{};
    if (!::GetProcessTimes(proc.h, &ft_create, &ft_exit, &ft_kernel, &ft_user))
        return {};
    ULARGE_INTEGER created{};
    created.LowPart = ft_create.dwLowDateTime;
    created.HighPart = ft_create.dwHighDateTime;
    if (static_cast<std::int64_t>(created.QuadPart) != create_time_100ns)
        return {}; // PID was reused since the snapshot — refuse before reading

    WCHAR path[MAX_PATH * 2];
    DWORD path_len = static_cast<DWORD>(std::size(path));
    if (!::QueryFullProcessImageNameW(proc.h, 0, path, &path_len))
        return {};

    // Never open a network image: GetFileVersionInfo* below would read it as LocalSystem
    // (machine-account auth to the share's host, an SMB stall on this thread). A UNC or
    // non-fixed-drive path takes the unknown-version bucket ("") like any other failure.
    // The only Windows API added is GetDriveTypeW on the 3-char drive root.
    const std::string path_utf8 = yuzu::win::from_wide(path, static_cast<int>(path_len));
    const std::string root = drive_root_of(path_utf8);
    const unsigned drive_type =
        root.empty() ? 0U : ::GetDriveTypeW(yuzu::win::to_wide(root).c_str());
    if (!is_local_image_path(path_utf8, drive_type))
        return {};

    DWORD ignored = 0;
    const DWORD info_size = ::GetFileVersionInfoSizeW(path, &ignored);
    if (info_size == 0)
        return {}; // no version resource (common for many non-vendor exes)
    std::vector<unsigned char> info(info_size); // RAII buffer
    if (!::GetFileVersionInfoW(path, 0, info_size, info.data()))
        return {};
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT ffi_len = 0;
    if (!::VerQueryValueW(info.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &ffi_len) ||
        !ffi || ffi_len < sizeof(VS_FIXEDFILEINFO))
        return {};
    // Shared normalization: an all-zero fixed version maps to "" so it shares the
    // single unknown-version bucket with the crash side's canon_version, keeping
    // the (name, version) join consistent across perf and stability.
    return yuzu::util::normalize_ffi_version(ffi->dwFileVersionMS, ffi->dwFileVersionLS);
}

} // namespace

ProcSnapshot read_proc_counters() {
    ProcSnapshot snap;
    snap.ts_epoch = static_cast<std::int64_t>(std::time(nullptr));

    SYSTEM_INFO si{};
    ::GetSystemInfo(&si);
    snap.ncores = static_cast<int>(si.dwNumberOfProcessors);

    const std::vector<unsigned char> buf = yuzu::shared::fetch_system_process_snapshot();
    const yuzu::shared::SysProcWalk walk = yuzu::shared::parse_system_process_buffer(
        buf, reinterpret_cast<std::uintptr_t>(buf.data()), std::numeric_limits<std::size_t>::max());
    if (walk.end != yuzu::shared::WalkEnd::end_of_list)
        return snap; // valid stays false: no snapshot, or one that does not parse
    snap.procs.reserve(walk.rows.size());
    for (const auto& row : walk.rows) {
        if (row.pid == 0)
            continue; // Idle — its "CPU" is the absence of work
        snap.procs.push_back(counter_from_sysproc(
            row, yuzu::win::from_wide(reinterpret_cast<const wchar_t*>(row.name.data()),
                                      static_cast<int>(row.name.size()))));
    }
    snap.valid = true;
    return snap;
}

void resolve_proc_versions(std::vector<ProcPerfSample>& samples,
                           std::unordered_map<std::uint64_t, std::string>& cache) {
    // Rewrite the cache to this tick's live top-N: a process keeps its version
    // (resolved once at first sighting) while it stays in the set, and the cache
    // can never grow past <= 2N entries. A failed resolve is cached as "" too,
    // so a protected process is not re-OpenProcess'd every tick it survives.
    std::unordered_map<std::uint64_t, std::string> next;
    next.reserve(samples.size());
    for (auto& s : samples) {
        if (s.rep_pid == 0)
            continue; // no representative instance — leave version ""
        const auto key = proc_identity(s.rep_pid, s.rep_create_time_100ns);
        if (auto it = cache.find(key); it != cache.end())
            s.version = it->second;
        else
            s.version = resolve_one_version(s.rep_pid, s.rep_create_time_100ns);
        next.emplace(key, s.version);
    }
    cache.swap(next);
}

} // namespace yuzu::echo

#elif defined(__linux__)

#include <dirent.h>
#include <unistd.h>

#include <cstring>
#include <ctime>
#include <fstream>
#include <memory>
#include <string>

namespace yuzu::echo {

ProcSnapshot read_proc_counters() {
    ProcSnapshot snap;
    snap.ts_epoch = static_cast<std::int64_t>(std::time(nullptr));
    // Process-lifetime constants — thread-safe magic statics, fetched once.
    static const long clk = ::sysconf(_SC_CLK_TCK);
    static const long page = ::sysconf(_SC_PAGESIZE);
    // RAII owner (the HandleGuard rationale): allocations inside the walk can
    // throw bad_alloc, and a manual closedir after the loop would leak the fd
    // on every such unwind — a repeatable per-tick leak, since the trigger
    // engine catches and re-ticks.
    const std::unique_ptr<DIR, int (*)(DIR*)> dir{::opendir("/proc"), &::closedir};
    if (!dir || clk <= 0 || page <= 0)
        return snap; // valid stays false
    // One /proc/<pid>/stat read per numeric entry. Kernel threads are
    // deliberately INCLUDED (parity with Windows recording pid 4 `System`):
    // rss 0 keeps them out of the working-set top-N, and a genuinely hot
    // kworker surfacing in the CPU top-N is signal, not noise. A hidepid
    // mount just yields fewer rows — never an invalid snapshot. The path and
    // content buffers are hoisted and refilled via chunked read() so the
    // ~hundreds-of-PIDs walk reuses their capacity instead of churning the
    // heap every 30 s tick.
    snap.procs.reserve(256);
    std::string path;
    std::string content;
    content.reserve(1024); // a pid stat payload is well under 1 KB
    while (const dirent* de = ::readdir(dir.get())) {
        std::uint32_t pid = 0;
        const char* name = de->d_name;
        const char* end = name + std::strlen(name);
        const auto [p, ec] = std::from_chars(name, end, pid);
        if (ec != std::errc{} || p != end || pid == 0)
            continue; // not a numeric pid entry
        path.assign("/proc/").append(name).append("/stat");
        std::ifstream f(path);
        if (!f)
            continue; // pid exited between readdir and open — expected churn
        char buf[1024];
        content.clear();
        while (f.read(buf, sizeof buf))
            content.append(buf, static_cast<std::size_t>(f.gcount()));
        content.append(buf, static_cast<std::size_t>(f.gcount()));
        if (f.bad())
            continue; // mid-read I/O error — fail closed rather than tokenize a
                      // truncated tail (parity with read_proc in echo_perf.cpp)
        if (auto pc = parse_linux_pid_stat(pid, content, clk, page))
            snap.procs.push_back(std::move(*pc));
    }
    snap.ncores = static_cast<int>(::sysconf(_SC_NPROCESSORS_ONLN));
    snap.valid = snap.ncores > 0 && !snap.procs.empty();
    return snap;
}

// Linux emits version="" — there is no handle-free on-disk version source
// wired yet (ELF .note.package is the documented follow-up; see the
// os-capability-matrix per-app file-version row). Leave the cache untouched.
void resolve_proc_versions(std::vector<ProcPerfSample>& /*samples*/,
                           std::unordered_map<std::uint64_t, std::string>& /*cache*/) {}

} // namespace yuzu::echo

#else // !_WIN32 && !__linux__ — macOS (proc_pid_rusage) is kPlanned

#include <ctime>

namespace yuzu::echo {

ProcSnapshot read_proc_counters() {
    ProcSnapshot snap;
    snap.ts_epoch = static_cast<std::int64_t>(std::time(nullptr));
    return snap; // valid=false — collect_perf records nothing on this platform yet
}

// No per-process version source yet (the macOS per-app collector is
// kPlanned). Leave every version "" without touching the cache.
void resolve_proc_versions(std::vector<ProcPerfSample>& /*samples*/,
                           std::unordered_map<std::uint64_t, std::string>& /*cache*/) {}

} // namespace yuzu::echo

#endif
