#include "echo_proc_perf.hpp"

#include "echo_collectors.hpp" // should_redact

#include <yuzu/version_string.hpp> // shared format_file_version / normalize_ffi_version

#include <charconv>
#include <cstddef>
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
#include <winternl.h> // SYSTEM_PROCESS_INFORMATION (public/partial), NTSTATUS
#include <winver.h>   // GetFileVersionInfoW / VerQueryValueW / VS_FIXEDFILEINFO

#include <cstddef>
#include <ctime>
#include <vector>

#include "echo_local_image_path.hpp" // refuse network-path images in resolve_one_version

namespace yuzu::echo {

namespace {

// The REAL SystemProcessInformation entry layout. winternl.h's public struct
// hides CreateTime/UserTime/KernelTime inside Reserved1[48]; this is the
// stable documented-in-practice layout (phnt / ntdoc — unchanged since
// Vista). The static_asserts below pin our offsets to the fields winternl.h
// DOES expose, so any SDK divergence fails the build, not the fleet.
struct SysProcEntry {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    // trailing fields exist; NextEntryOffset walks past them safely
};
// These asserts pin only the fields winternl.h PUBLICLY exposes — all of which
// sit AFTER the `Reserved1[48]` block. CreateTime/UserTime/KernelTime (the CPU
// fields we read) live INSIDE that reserved region, so they CANNOT be
// offsetof-checked; their offsets rely on the documented, Vista-stable layout
// of the reserved bytes (gov cross-platform S1). Pinning ImageName's absolute
// offset (56 on x64) transitively anchors the tail, and walking by
// NextEntryOffset insulates against trailing-field growth across Win10/11/Server
// SKUs — so any layout drift that would matter trips one of these.
static_assert(offsetof(SysProcEntry, ImageName) ==
              offsetof(SYSTEM_PROCESS_INFORMATION, ImageName));
static_assert(offsetof(SysProcEntry, UniqueProcessId) ==
              offsetof(SYSTEM_PROCESS_INFORMATION, UniqueProcessId));
static_assert(offsetof(SysProcEntry, WorkingSetSize) ==
              offsetof(SYSTEM_PROCESS_INFORMATION, WorkingSetSize));

using NtQsiFn = NTSTATUS(WINAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
constexpr NTSTATUS kStatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);

// UTF-16 → UTF-8 for a counted (possibly unterminated) UNICODE_STRING.
// Delegates to the shared helper (#1681). UNICODE_STRING is COUNTED and not
// NUL-terminated, so yuzu::win::from_wide's trailing-NUL pop never fires here (a
// real image name carries no trailing NUL); null buffer / zero length -> {}.
std::string ucs_to_utf8(const UNICODE_STRING& u) {
    return yuzu::win::from_wide(u.Buffer, static_cast<int>(u.Length / sizeof(WCHAR)));
}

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

    static const NtQsiFn nt_qsi = []() -> NtQsiFn {
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<NtQsiFn>(
                           ::GetProcAddress(ntdll, "NtQuerySystemInformation"))
                     : nullptr;
    }();
    if (!nt_qsi)
        return snap; // valid stays false

    SYSTEM_INFO si{};
    ::GetSystemInfo(&si);
    snap.ncores = static_cast<int>(si.dwNumberOfProcessors);

    // Buffer-growth loop: the process list changes between the size probe and
    // the fill, so re-ask with headroom until it fits (bounded attempts).
    // `ok` is load-bearing: only a successful (st==0) fill is walkable. If all
    // attempts return STATUS_INFO_LENGTH_MISMATCH, the buffer holds partial
    // kernel writes AND each resize() moved storage, so every kernel-written
    // ImageName.Buffer (an absolute pointer INTO the pre-resize allocation) now
    // dangles — walking it would be a use-after-free heap read (gov cpp-safety
    // BLOCKING). Bail with valid=false instead.
    std::vector<unsigned char> buf(1 << 18); // 256 KiB start
    bool ok = false;
    for (int attempt = 0; attempt < 6; ++attempt) {
        ULONG needed = 0;
        const NTSTATUS st =
            nt_qsi(SystemProcessInformation, buf.data(), static_cast<ULONG>(buf.size()), &needed);
        if (st == kStatusInfoLengthMismatch) {
            buf.resize(static_cast<std::size_t>(needed) + (1 << 16));
            continue;
        }
        if (st != 0)
            return snap; // any other failure: valid stays false
        ok = true;
        break;
    }
    if (!ok)
        return snap; // never successfully filled — buffer contents are undefined

    const unsigned char* base = buf.data();
    const unsigned char* end = base + buf.size();
    std::size_t off = 0;
    while (off + sizeof(SysProcEntry) <= buf.size()) {
        const auto* e = reinterpret_cast<const SysProcEntry*>(base + off);
        const auto pid =
            static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(e->UniqueProcessId));
        if (pid != 0) { // skip Idle — its "CPU" is the absence of work
            ProcCounter p;
            p.pid = pid;
            p.create_time_100ns = e->CreateTime.QuadPart;
            p.cpu_100ns = static_cast<std::uint64_t>(e->KernelTime.QuadPart) +
                          static_cast<std::uint64_t>(e->UserTime.QuadPart);
            p.ws_bytes = static_cast<std::uint64_t>(e->WorkingSetSize);
            // Defence-in-depth: only read ImageName if its (Buffer, Length)
            // span lies wholly within the buffer. The kernel writes Buffer as
            // an absolute pointer into `buf`; a corrupt/forged length must never
            // make ucs_to_utf8 read out of bounds.
            const auto* nb = reinterpret_cast<const unsigned char*>(e->ImageName.Buffer);
            if (nb && e->ImageName.Length > 0 && nb >= base && nb + e->ImageName.Length <= end)
                // sanitize_comm is a no-op on well-formed NTFS image names, but
                // applying it keeps every platform's names in the SAME space as
                // the sanitized redaction patterns derive_proc_samples matches
                // against (and scrubs any ill-formed UTF-8 from the UTF-16
                // conversion). See sanitize_comm in proc_perf.hpp.
                p.name = yuzu::shared::proc_perf::sanitize_comm(ucs_to_utf8(e->ImageName));
            if (p.name.empty() && pid == 4)
                p.name = "System"; // the kernel: real working set, no image name
            if (pid == 4)
                // Windows' kernel-process analog — see echo_proc_perf.hpp's
                // "Kernel-thread marker" note. Set independent of the name
                // branch above (pid is the authoritative identity either way).
                p.is_kthread = true;
            snap.procs.push_back(std::move(p));
        }
        if (e->NextEntryOffset == 0)
            break;
        off += e->NextEntryOffset;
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
