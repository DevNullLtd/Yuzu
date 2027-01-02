#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#endif
// Short, on-demand collection only. No persistent service or permission changes.
#include <yuzu/agent/connection_evidence.hpp>
#include "connection_decode.hpp"
#include "bounded_run.hpp"
#include "../../plugins/echo/src/echo_collectors.hpp"
#include <algorithm>
#include <atomic>
#include <array>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#if defined(__APPLE__)
#include <sys/stat.h>
#include "../../plugins/echo/src/echo_netqual_nstat.hpp"
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <format>
#elif defined(__linux__)
#include <arpa/inet.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/perf_event.h>
#include <linux/sock_diag.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <yuzu/agent/scoped_fd.hpp>
#include <cerrno>
#include <ctime>
#include <fstream>
#include <poll.h>
#include <spdlog/spdlog.h>
#endif

#include <process_image_hash.hpp>
#include <proc_access.hpp>
#if defined(__APPLE__)
#include <libproc.h>
#endif
namespace yuzu::connections {
namespace {
#if defined(__APPLE__)
void events(Capture& out, std::chrono::milliseconds window, std::uint32_t pid) {
    echo::NstatClient client(kMaxRows);
    if (!client.start(pid)) {
        out.coverage = "nstat_unavailable";
        return;
    }
    std::this_thread::sleep_for(window);
    auto rows = client.drain();
    out.coverage = client.system_wide() ? "nstat" : "nstat_limited";
    out.truncated = !client.running() || client.stalled() || client.layout_mismatch() ||
                    client.dropped() || client.kernel_dropped() || client.flow_reaped();
    for (auto& e : rows) {
        Observation row{"nstat",
                        e.is_open ? "observed" : "close",
                        std::move(e.proto),
                        std::move(e.local_addr),
                        e.local_port,
                        std::move(e.remote_addr),
                        e.remote_port,
                        std::move(e.state),
                        e.pid,
                        e.ts_unix * 1000};
        if (decode::settle_nstat(row))
            out.add(std::move(row));
    }
}
#elif defined(_WIN32)
// Microsoft-Windows-Kernel-Network v0. The payload PID identifies the TCP
// process. The header PID may belong to the kernel worker delivering the event.
class Session {
    static constexpr GUID provider{
        0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};
    struct Properties {
        EVENT_TRACE_PROPERTIES p{};
        wchar_t logger[128]{};
    } props;
    EVENT_TRACE_LOGFILEW log{};
    TRACEHANDLE session{}, consumer{INVALID_PROCESSTRACE_HANDLE};
    std::thread reader;
    ULONG result{ERROR_CANCELLED};
    Capture& out;
    // The core single-flight slot serializes all sessions. Keep the unique
    // name across requests so a failed stop cannot accumulate sessions.
    inline static wchar_t pending[128]{};
    wchar_t name[128]{};
    static bool stop(const wchar_t* target) noexcept {
        Properties buffer{};
        buffer.p.Wnode.BufferSize = sizeof(buffer);
        buffer.p.LoggerNameOffset = offsetof(Properties, logger);
        const auto rc = ControlTraceW(0, target, &buffer.p, EVENT_TRACE_CONTROL_STOP);
        return rc == ERROR_SUCCESS || rc == ERROR_WMI_INSTANCE_NOT_FOUND || rc == ERROR_MORE_DATA;
    }
    static void WINAPI receive(PEVENT_RECORD r) noexcept {
        auto& dst = *static_cast<Capture*>(r->UserContext);
        try {
            const auto& h = r->EventHeader;
            if (!IsEqualGUID(h.ProviderId, provider))
                return;
            Observation row;
            const auto decoded = decode::etw_tcp(
                h.EventDescriptor.Id, h.EventDescriptor.Version,
                static_cast<const unsigned char*>(r->UserData), r->UserDataLength, row);
            if (decoded == decode::Result::ignored)
                return;
            if (decoded == decode::Result::malformed) {
                dst.truncated = true;
                return;
            }
            dst.add(std::move(row));
        } catch (...) {
            dst.truncated = true;
        }
    }

public:
    explicit Session(Capture& c) : out(c) {}
    ~Session() {
        if (!session)
            return;
        auto stop = ControlTraceW(session, nullptr, &props.p, EVENT_TRACE_CONTROL_STOP);
        if (stop && stop != ERROR_WMI_INSTANCE_NOT_FOUND && stop != ERROR_MORE_DATA &&
            !Session::stop(name))
            wcscpy_s(pending, name);
        if (consumer != INVALID_PROCESSTRACE_HANDLE)
            CloseTrace(consumer);
        if (reader.joinable())
            reader.join();
        if (stop || result || props.p.EventsLost || props.p.RealTimeBuffersLost)
            out.truncated = true;
    }
    bool start() {
        if (pending[0] && !stop(pending))
            return false;
        pending[0] = 0;
        static std::atomic<unsigned> nonce{};
        const auto label = std::format(L"YuzuConnections_{}_{}_{}", GetCurrentProcessId(),
                                       GetTickCount64(), nonce.fetch_add(1));
        wcscpy_s(props.logger, label.c_str());
        wcscpy_s(name, props.logger);
        auto& p = props.p;
        p.Wnode.BufferSize = sizeof(props);
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.Wnode.ClientContext = 1;
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p.LoggerNameOffset = offsetof(Properties, logger);
        p.FlushTimer = 1;
        TRACEHANDLE handle{};
        if (StartTraceW(&handle, props.logger, &p))
            return false;
        session = handle;
        log.LoggerName = props.logger;
        log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.EventRecordCallback = receive;
        log.Context = &out;
        consumer = OpenTraceW(&log);
        if (consumer == INVALID_PROCESSTRACE_HANDLE)
            return false;
        reader = std::thread([this] { result = ProcessTrace(&consumer, 1, nullptr, nullptr); });
        return EnableTraceEx2(session, &provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                              TRACE_LEVEL_VERBOSE, 0, 0, 2000, nullptr) == ERROR_SUCCESS;
    }
};
void events(Capture& out, std::chrono::milliseconds window, std::uint32_t) {
    Session session(out);
    if (!session.start()) {
        out.coverage = "etw_unavailable";
        return;
    }
    out.coverage = "etw";
    std::this_thread::sleep_for(window);
}
#elif defined(__linux__)
using agent::ScopedFd;
static_assert(sizeof(nlmsghdr) == decode::kNetlinkHeader && offsetof(nlmsghdr, nlmsg_type) == 4);
static_assert(sizeof(inet_diag_msg) == decode::kDiagMessage);
static_assert(offsetof(inet_diag_msg, id.idiag_sport) == decode::kDiagSourcePort &&
              offsetof(inet_diag_msg, id.idiag_dport) == decode::kDiagDestPort &&
              offsetof(inet_diag_msg, id.idiag_src) == decode::kDiagSource &&
              offsetof(inet_diag_msg, id.idiag_dst) == decode::kDiagDest);
static_assert(SOCK_DIAG_BY_FAMILY == decode::kSockDiagByFamily && AF_INET == decode::kLinuxInet &&
              AF_INET6 == decode::kLinuxInet6);
static_assert(decode::kSampleTid == PERF_SAMPLE_TID && decode::kSampleTime == PERF_SAMPLE_TIME &&
              decode::kSampleRaw == PERF_SAMPLE_RAW);
static_assert(sizeof(perf_event_header) == decode::kPerfHeader &&
              offsetof(perf_event_header, misc) == 4 && offsetof(perf_event_header, size) == 6);
static_assert(PERF_RECORD_SAMPLE == decode::kRecordSample &&
              PERF_RECORD_COMM == decode::kRecordComm && PERF_RECORD_FORK == decode::kRecordFork &&
              PERF_RECORD_EXIT == decode::kRecordExit &&
              PERF_RECORD_MISC_COMM_EXEC == decode::kCommExec);
struct Unmap {
    std::size_t bytes{};
    void operator()(void* p) const noexcept { munmap(p, bytes); }
};
struct PerfRing {
    ScopedFd fd;
    std::unique_ptr<void, Unmap> memory; // unmapped before fd closes
};
// One tracepoint, sock:inet_sock_set_state, on every CPU for the length of the window. A
// single-task event misses worker threads and any connection a remote peer completes, because the
// kernel reports that from the receive path in another task (see SockStateTracker). With a PID,
// other processes' records are read and dropped here. The same events carry the kernel's notice of
// each program start, which names short-lived callers and shows that a process changed its program.
// The tracepoint is not limited to the agent's
// network namespace (ADR-0083, "Multi-tenant and container hosts"). Never grant capabilities, alter
// tracefs or export skaddr.
class Perf {
    static constexpr std::size_t kRingBytes = 32768; // rounded up to one page when pages are larger
    std::size_t page{}, size{};
    decode::SockStateLayout layout;
    decode::SockStateTracker tracker;
    std::vector<PerfRing> rings;
    std::string online;

    static std::uint64_t now_ns() {
        timespec t{};
        clock_gettime(CLOCK_MONOTONIC, &t);
        return static_cast<std::uint64_t>(t.tv_sec) * 1000000000U +
               static_cast<std::uint64_t>(t.tv_nsec);
    }
    bool read_layout(const std::string& path) {
        // The kernel version sets the protocol width. The running kernel's own
        // layout must agree, so a vendor backport is refused, never misread.
        utsname kernel{};
        if (uname(&kernel) != 0)
            return false;
        std::ifstream input(path);
        const auto found =
            decode::sock_state_layout(input, tracepoint_protocol_width(kernel.release));
        if (found)
            layout = *found;
        return found.has_value();
    }
    void read(Capture& out, const PerfRing& ring) {
        auto* meta = static_cast<perf_event_mmap_page*>(ring.memory.get());
        const auto* data = static_cast<const unsigned char*>(ring.memory.get()) + page;
        const auto head = __atomic_load_n(&meta->data_head, __ATOMIC_ACQUIRE);
        const auto tail = meta->data_tail; // only this thread writes it
        bool whole = true;
        whole &= decode::perf_records(
            data, size, head, tail,
            [&](std::uint32_t type, std::uint16_t misc, const unsigned char* body, std::size_t n) {
                decode::SockState state;
                const auto decoded = decode::trace_record(layout, type, misc, body, n, state);
                if (decoded == decode::Result::row)
                    tracker.hold(out, std::move(state));
                whole &= decoded != decode::Result::malformed;
            });
        __atomic_store_n(&meta->data_tail, head, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST); // the new tail is visible before the next load
        whole &=
            decode::perf_had_room(size, __atomic_load_n(&meta->data_head, __ATOMIC_ACQUIRE), tail);
        if (!whole)
            tracker.lost(out, now_ns());
    }
    static std::string online_cpus() {
        std::ifstream file("/sys/devices/system/cpu/online");
        std::string text;
        std::getline(file, text);
        return text;
    }
    // A CPU brought online after start() is not traced, so from then on no outcome is trusted.
    // Bringing a CPU up or down normally takes longer than the time between two calls.
    void check_cpus(Capture& out) {
        // An unreadable list (empty) shows nothing, so it counts as a change too.
        if (const auto now = online_cpus(); now.empty() || now != online)
            tracker.lost(out, UINT64_MAX);
    }
    static bool failed(const char* step, int error) {
        spdlog::info("processes.connections: TCP trace not started: {} (errno {})", step, error);
        return false;
    }
    bool open() {
        perf_event_attr a{};
        for (const std::string root : decode::kTracefsRoots) {
            const auto event = root + "/events/sock/inet_sock_set_state/";
            std::ifstream id(event + "id");
            if (!(id >> a.config))
                continue;
            if (!read_layout(event + "format"))
                return failed("unknown tracefs layout", 0);
            break;
        }
        if (!a.config)
            return failed("no readable tracefs event", 0);
        a.type = PERF_TYPE_TRACEPOINT;
        a.size = sizeof(a);
        a.sample_period = 1;
        a.sample_type = decode::kSampleType;
        a.sample_id_all = 1; // gives the program-start notices a time
        a.comm = 1;
        a.comm_exec = 1;
        a.disabled = 1;
        a.use_clockid = 1;
        a.clockid = CLOCK_MONOTONIC;
        page = static_cast<std::size_t>(getpagesize());
        size = std::max(page, kRingBytes);
        online = online_cpus();
        for (const int cpu : decode::cpu_list(online)) {
            PerfRing ring;
            ring.fd.reset(static_cast<int>(
                syscall(SYS_perf_event_open, &a, -1, cpu, -1, PERF_FLAG_FD_CLOEXEC)));
            if (ring.fd.get() < 0 && errno == ENODEV) {
                online.clear(); // went offline since the list was read: check_cpus() now reports it
                continue;       // even if the CPU is back by then
            }
            if (ring.fd.get() < 0)
                return failed("perf_event_open", errno);
            if (ioctl(ring.fd.get(), PERF_EVENT_IOC_SET_FILTER, decode::kSockStateFilter) != 0)
                return failed("event filter", errno);
            void* p =
                mmap(nullptr, page + size, PROT_READ | PROT_WRITE, MAP_SHARED, ring.fd.get(), 0);
            if (p == MAP_FAILED)
                return failed("event buffer", errno);
            ring.memory = {p, Unmap{page + size}};
            rings.push_back(std::move(ring));
        }
        for (const auto& ring : rings)
            if (ioctl(ring.fd.get(), PERF_EVENT_IOC_ENABLE, 0) != 0)
                return failed("event start", errno);
        return !rings.empty() || failed("no readable CPU list", 0);
    }

public:
    explicit Perf(std::uint32_t pid) : tracker(pid) {}
    bool start() {
        if (open())
            return true;
        rings.clear();
        return false;
    }
    void drain(Capture& out) {
        constexpr std::uint64_t kSettle = 1000000; // 1 ms: far longer than one record takes to land
        const auto before = now_ns() - kSettle;
        for (const auto& ring : rings)
            read(out, ring);
        check_cpus(out);
        tracker.release(out, before);
    }
    void finish(Capture& out) {
        for (const auto& ring : rings)
            if (ioctl(ring.fd.get(), PERF_EVENT_IOC_DISABLE, 0) != 0)
                out.truncated = true;
        for (const auto& ring : rings)
            read(out, ring);
        check_cpus(out);
        tracker.release(out, UINT64_MAX);
    }
};
void events(Capture& out, std::chrono::milliseconds window, std::uint32_t pid) {
    ScopedFd sock{socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_SOCK_DIAG)};
    sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups =
        (1u << (SKNLGRP_INET_TCP_DESTROY - 1)) | (1u << (SKNLGRP_INET6_TCP_DESTROY - 1));
    bool net =
        sock.get() >= 0 && bind(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    Perf perf(pid);
    const bool traced = pid <= 2147483647U && perf.start();
    out.coverage = net ? "netlink" : "netlink_unavailable";
    out.coverage += traced ? "+perf_all_cpus" : "+perf_unavailable";
    // Destroy messages have no reliable PID. A PID filter must never leak unrelated rows.
    if (pid && !traced) {
        out.coverage = "perf_unavailable";
        return;
    }
    // Held back so that closes, which name no process, never take the place of rows that do.
    std::vector<Observation> destroys;
    const std::size_t destroy_limit = traced ? kMaxRows / 4 : kMaxEventRows;
    bool overflow = false;
    const auto until = Clock::now() + window;
    pollfd pfd{net ? sock.get() : -1, POLLIN, 0};
    // A loss marks the capture incomplete but does not end the window. A full table or a failed
    // wait does.
    while ((net || traced) && Clock::now() < until && out.rows.size() < kMaxEventRows) {
        if (traced)
            perf.drain(out);
        const int ready = poll(&pfd, 1, 5);
        if (ready < 0 && errno != EINTR) {
            out.truncated = true;
            break;
        }
        if (ready <= 0)
            continue;
        for (int i = 0; net && i < 64; ++i) {
            alignas(nlmsghdr) std::array<unsigned char, 16384> buf{};
            sockaddr_nl from{};
            socklen_t len = sizeof(from);
            const auto n = recvfrom(sock.get(), buf.data(), buf.size(), MSG_TRUNC,
                                    reinterpret_cast<sockaddr*>(&from), &len);
            if (n < 0 && (errno == EAGAIN || errno == EINTR))
                break;
            std::vector<Observation> batch;
            if (n < 0 || static_cast<std::size_t>(n) > buf.size() || len != sizeof(from) ||
                from.nl_pid ||
                !decode::netlink_destroys(buf.data(), static_cast<std::size_t>(n), batch)) {
                out.truncated = true;
                net = false; // The stream can no longer be trusted. Perf continues.
                pfd.fd = -1;
            }
            const auto seen = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
            for (auto& destroy : batch) {
                destroy.observed_ms = seen;
                if (destroys.size() < destroy_limit)
                    destroys.push_back(std::move(destroy));
                else
                    overflow = true;
            }
        }
    }
    if (traced)
        perf.finish(out);
    // A full table ends the window early, so the answer does not cover all of it.
    out.truncated |= overflow || out.rows.size() >= kMaxEventRows;
    if (!pid) {
        for (auto& row : destroys)
            out.add(std::move(row));
    } else if (!out.truncated) {
        for (auto& row : destroys)
            out.rows.push_back(std::move(row));
    }
    if (!out.truncated)
        mark_peer_matches(out.rows);
}
#else
void events(Capture& out, std::chrono::milliseconds, std::uint32_t) {
    out.coverage = "unavailable";
}
#endif
} // namespace
namespace {
agent::SingleFlightSlot& slot = agent::bounded_run::new_slot();
std::string path_of(std::uint32_t pid, shared::ProcAccessTally& tally) {
#ifdef __linux__
    const auto link = "/proc/" + std::to_string(pid) + "/exe";
    return shared::readlink_noting(tally, link.c_str());
#elif defined(__APPLE__)
    (void)tally;
    std::array<char, PROC_PIDPATHINFO_MAXSIZE> path{};
    int n =
        proc_pidpath(static_cast<int>(pid), path.data(), static_cast<std::uint32_t>(path.size()));
    return n > 0 ? std::string(path.data(), static_cast<std::size_t>(n)) : std::string{};
#elif defined(_WIN32)
    (void)tally;
    std::unique_ptr<void, decltype(&::CloseHandle)> process{
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid), &::CloseHandle};
    std::wstring path(32768, L'\0');
    DWORD n = static_cast<DWORD>(path.size());
    if (!process || !QueryFullProcessImageNameW(process.get(), 0, path.data(), &n))
        return {};
    return win::from_wide(path.data(), static_cast<int>(n));
#else
    (void)pid;
    (void)tally;
    return {};
#endif
}
// The program a process runs: its path and, where the kernel tells, the running file itself. A
// program can put another file at its own path, with or without starting it, so the path alone does
// not say what runs. On macOS the file is that of the first mapping, if it has one: normally the
// program, but a process can map another file there. A path that the guard refuses is not asked
// about. Windows gives no file, but a process there never changes its program.
struct Program {
    std::string path;
    std::uint64_t device{}, file{};
    bool operator==(const Program&) const = default;
};
#ifdef __linux__
Program program_of(std::uint32_t pid, shared::ProcAccessTally& tally) {
    Program out{path_of(pid, tally)};
    struct statx st{};
    // DONT_SYNC: what the kernel already holds, so a dead network mount should not block this.
    if (!out.path.empty() && ::statx(AT_FDCWD, ("/proc/" + std::to_string(pid) + "/exe").c_str(),
                                     AT_STATX_DONT_SYNC, STATX_INO, &st) == 0) {
        out.device = (static_cast<std::uint64_t>(st.stx_dev_major) << 32) | st.stx_dev_minor;
        out.file = st.stx_ino;
    }
    return out;
}
#else
Program program_of(std::uint32_t pid, shared::ProcAccessTally& tally,
                   [[maybe_unused]] const shared::process_image::ImageGuard& guard) {
    Program out{path_of(pid, tally)};
#ifdef __APPLE__
    proc_regionwithpathinfo region{};
    if (!out.path.empty() && !shared::local_path::refused(guard.refusal(out.path)) &&
        proc_pidinfo(static_cast<int>(pid), PROC_PIDREGIONPATHINFO, 0, &region, sizeof(region)) ==
            static_cast<int>(sizeof(region))) {
        out.device = region.prp_vip.vip_vi.vi_stat.vst_dev;
        out.file = region.prp_vip.vip_vi.vi_stat.vst_ino;
    }
#endif
    return out;
}
#endif
#ifdef __APPLE__
// The hash of the file at the program's path, only when it is the file that program_of found.
std::string hash_running(const Program& program, const shared::process_image::ImageGuard& guard,
                         Clock::time_point deadline) {
    if (!program.file || shared::local_path::refused(guard.refusal(program.path)))
        return {};
    const auto opened = shared::fs_walk::PosixFs{}.open_checked(program.path);
    struct stat st{};
    if (!opened || ::fstat(opened->file.fd(), &st) != 0 ||
        static_cast<std::uint32_t>(st.st_dev) != program.device || st.st_ino != program.file)
        return {};
    return shared::stable_hash_field(shared::hash_fd_stable(
        opened->file.fd(), shared::process_image::kMaxImageHashBytes, deadline));
}
#endif
Capture read_window(std::chrono::milliseconds window, std::uint32_t pid,
                    const std::vector<std::uint32_t>& listed, Clock::time_point deadline) {
    Capture out;
    out.filter = pid;
#ifndef _WIN32 // a Windows process never changes its program
    std::map<std::uint32_t, Program> programs;
    {
        shared::ProcAccessTally before_window; // the later read reports what could not be read
#ifdef __linux__
        const auto running = [&](std::uint32_t p) {
            return program_of(p, before_window);
        };
#else
        const shared::process_image::ImageGuard before_guard;
        const auto running = [&](std::uint32_t p) {
            return program_of(p, before_window, before_guard);
        };
#endif
        for (const auto listed_pid : listed)
            programs.emplace(listed_pid, running(listed_pid));
    }
#else
    (void)listed;
#endif
    if (window_traces(window))
        events(out, window, pid);
    if (pid)
        std::erase_if(out.rows, [pid](const auto& e) { return e.pid != pid; });
    bool incomplete = false;
    for (auto& s : echo::enumerate_connections(echo::SocketView::attribution, pid, &incomplete)) {
        if (pid && pid != s.pid)
            continue;
        if (s.state == "LISTEN") {
            s.remote_addr = s.proto == "tcp6" ? "::" : "0.0.0.0";
            s.remote_port = 0;
        }
        out.add({"snapshot", "observed", std::move(s.proto), std::move(s.local_addr), s.local_port,
                 std::move(s.remote_addr), s.remote_port, std::move(s.state), s.pid, 0,
                 s.shared});
        if (out.rows.size() >= kMaxRows) {
            out.truncated = true;
            break;
        }
    }
    out.truncated |= incomplete;
    // A host-wide scan can contain hundreds of distinct, large images. A PID query may hash for
    // longer, but the caller stops waiting at `deadline` and then gets no socket rows at all, so
    // hashing and path lookups end with time to spare.
    constexpr auto kScanHashBudget = std::chrono::milliseconds{1500};
    constexpr auto kReturnMargin = std::chrono::milliseconds{1000};
    const auto path_deadline = deadline - kReturnMargin;
    const auto hash_deadline =
        pid ? path_deadline : std::min(path_deadline, Clock::now() + kScanHashBudget);
    shared::ProcAccessTally tally;
#ifdef __linux__
    auto cache = std::make_shared<shared::ImageHashCache>();
    const auto running = [&](std::uint32_t p) {
        return program_of(p, tally);
    };
#else
    const shared::process_image::ImageGuard guard;
    const auto running = [&](std::uint32_t p) {
        return program_of(p, tally, guard);
    };
    // Many processes of one program cost one read.
    std::map<std::pair<std::string, std::uint64_t>, std::string> hashed;
#endif
    for (const auto& row : out.rows) {
        if (!row.pid || out.images.contains(row.pid))
            continue;
        if (Clock::now() >= path_deadline) {
            out.truncated = true;
            break;
        }
        auto& image = out.images[row.pid];
        auto now = running(row.pid);
        if (now.path.empty())
            continue;
#ifndef _WIN32
        // An unlisted process, or one whose program was unreadable before the window, gets none.
        const auto program = programs.find(row.pid);
        if (program == programs.end() || program->second.path.empty())
            continue;
        if (program->second != now)
            out.execed.emplace(row.pid, std::string{});
        if (out.execed.contains(row.pid))
            continue;
#endif
        // Past the hash deadline only a cached hash is used. The path is still reported.
        std::string digest;
#ifdef __linux__
        if (now.file) // else the running file is not known, so neither is a change of it
            digest = shared::process_image::hash_linux_image(row.pid, hash_deadline, cache).hash;
#else
        const std::pair key{now.path, now.file};
        if (const auto hit = hashed.find(key); hit != hashed.end())
            digest = hit->second;
        else if (Clock::now() < hash_deadline) {
#ifdef __APPLE__
            digest = hash_running(now, guard, hash_deadline);
#else
            digest = shared::process_image::hash_judged_image(now.path, guard, hash_deadline);
#endif
            if (digest.size() == 64)
                hashed.emplace(key, digest);
        }
#endif
        if (now != running(row.pid)) {
            out.execed.emplace(row.pid, std::string{});
            continue;
        }
        image.path = std::move(now.path);
        if (digest.size() == 64)
            image.hash = std::move(digest);
    }
    if (tally.constrained())
        out.coverage += "+exe_unreadable";
    if (Clock::now() >= deadline)
        out.coverage += "+deadline";
    else if (Clock::now() >= hash_deadline)
        out.coverage += "+hash_budget";
    else if (std::any_of(out.images.begin(), out.images.end(),
                         [](const auto& pair) { return pair.second.hash.empty(); }))
        out.coverage += "+image_unavailable";
    return out;
}
} // namespace
Capture collect(std::chrono::milliseconds window, std::uint32_t pid,
                std::vector<std::uint32_t> listed, std::chrono::milliseconds budget) {
    using namespace std::chrono;
    budget = std::min(budget, kConnectionDeadline);
    if (!window_allowed(window, budget))
        return {};
    const auto deadline = Clock::now() + budget;
    return agent::bounded_run::run_bounded_read<Capture>(slot, budget, "process_connections", [=] {
        if (Clock::now() + window >= deadline) {
            Capture out;
            out.truncated = true;
            out.coverage = "deadline_exceeded";
            return out;
        }
        return read_window(window, pid, listed, deadline);
    });
}
} // namespace yuzu::connections
