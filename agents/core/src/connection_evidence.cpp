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
#include <thread>
#include <utility>
#if defined(__APPLE__)
#include "../../plugins/echo/src/echo_netqual_nstat.hpp"
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <atomic>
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
#include <unistd.h>
#include <yuzu/agent/scoped_fd.hpp>
#include <cerrno>
#include <ctime>
#include <fstream>
#include <map>
#include <memory>
#include <poll.h>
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
    client.stop();
    for (auto& e : rows)
        out.add({"nstat", e.is_open ? "observed" : "close", std::move(e.proto),
                 std::move(e.local_addr), e.local_port, std::move(e.remote_addr), e.remote_port,
                 std::move(e.state), e.pid, e.ts_unix * 1000});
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
            if (decoded == decode::Result::malformed || dst.rows.size() >= kMaxRows) {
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
// other processes' records are read and dropped here. The tracepoint is not limited to the agent's
// network namespace (ADR-0083, "Multi-tenant and container hosts"). Never grant capabilities, alter
// tracefs or export skaddr.
class Perf {
    static constexpr std::size_t kRingBytes = 32768; // rounded up to one page when pages are larger
    std::size_t page{}, size{};
    decode::SockStateLayout layout;
    decode::SockStateTracker tracker;
    std::vector<PerfRing> rings;

    static std::uint64_t now_ns() {
        timespec t{};
        clock_gettime(CLOCK_MONOTONIC, &t);
        return static_cast<std::uint64_t>(t.tv_sec) * 1000000000U +
               static_cast<std::uint64_t>(t.tv_nsec);
    }
    bool read_layout() {
        // The kernel version sets the protocol width. The running kernel's own
        // layout must agree, so a vendor backport is refused, never misread.
        utsname kernel{};
        if (uname(&kernel) != 0)
            return false;
        std::ifstream input("/sys/kernel/tracing/events/sock/inet_sock_set_state/format");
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
        auto tail = meta->data_tail;
        const auto copy = [&](void* dst, std::size_t n) {
            const std::size_t pos = tail % size, first = std::min(n, size - pos);
            std::memcpy(dst, data + pos, first);
            std::memcpy(static_cast<unsigned char*>(dst) + first, data, n - first);
            tail += n;
        };
        if (head - tail > size) {
            tracker.lost(out);
            tail = head;
        }
        while (tail < head) {
            perf_event_header h{};
            std::array<unsigned char, 1024> buf{};
            if (head - tail < sizeof(h)) {
                tracker.lost(out);
                break;
            }
            copy(&h, sizeof(h));
            const std::size_t body = h.size - sizeof(h);
            if (h.size < sizeof(h) || body > buf.size() || body > head - tail) {
                tracker.lost(out);
                break;
            }
            copy(buf.data(), body);
            decode::SockState state;
            const auto decoded = h.type == PERF_RECORD_SAMPLE
                                     ? decode::sock_state(layout, buf.data(), body, state)
                                     : decode::Result::malformed;
            if (decoded == decode::Result::row)
                tracker.hold(out, std::move(state));
            else if (decoded == decode::Result::malformed)
                tracker.lost(out); // includes PERF_RECORD_LOST and throttling
        }
        __atomic_store_n(&meta->data_tail, head, __ATOMIC_RELEASE);
    }

public:
    explicit Perf(std::uint32_t pid) : tracker(pid) {}
    bool start() {
        perf_event_attr a{};
        std::ifstream id("/sys/kernel/tracing/events/sock/inet_sock_set_state/id");
        if (!(id >> a.config) || !read_layout())
            return false;
        a.type = PERF_TYPE_TRACEPOINT;
        a.size = sizeof(a);
        a.sample_period = 1;
        a.sample_type = PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_RAW;
        a.disabled = 1;
        a.use_clockid = 1;
        a.clockid = CLOCK_MONOTONIC;
        page = static_cast<std::size_t>(getpagesize());
        size = std::max(page, kRingBytes);
        // The kernel drops what the tracker does not use before it reaches a buffer.
        const char* wanted = "protocol == 6 && (newstate == 1 || newstate == 2 || newstate == 7)";
        const long cpus = sysconf(_SC_NPROCESSORS_CONF);
        for (int cpu = 0; cpu < cpus; ++cpu) {
            PerfRing ring;
            ring.fd.reset(static_cast<int>(
                syscall(SYS_perf_event_open, &a, -1, cpu, -1, PERF_FLAG_FD_CLOEXEC)));
            if (ring.fd.get() < 0 && errno == ENODEV)
                continue; // offline CPU
            if (ring.fd.get() < 0 || ioctl(ring.fd.get(), PERF_EVENT_IOC_SET_FILTER, wanted) != 0)
                return false;
            void* p =
                mmap(nullptr, page + size, PROT_READ | PROT_WRITE, MAP_SHARED, ring.fd.get(), 0);
            if (p == MAP_FAILED)
                return false;
            ring.memory = {p, Unmap{page + size}};
            rings.push_back(std::move(ring));
        }
        for (const auto& ring : rings)
            if (ioctl(ring.fd.get(), PERF_EVENT_IOC_ENABLE, 0) != 0)
                return false;
        return !rings.empty();
    }
    void drain(Capture& out) {
        constexpr std::uint64_t kSettle = 1000000; // 1 ms: far longer than one record takes to land
        const auto before = now_ns() - kSettle;
        for (const auto& ring : rings)
            read(out, ring);
        tracker.release(out, before);
    }
    void finish(Capture& out) {
        for (const auto& ring : rings)
            if (ioctl(ring.fd.get(), PERF_EVENT_IOC_DISABLE, 0) != 0)
                out.truncated = true;
        for (const auto& ring : rings)
            read(out, ring);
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
    const std::size_t destroy_limit = traced ? kMaxRows / 4 : kMaxRows * 3 / 4;
    bool overflow = false;
    const auto until = Clock::now() + window;
    pollfd pfd{net ? sock.get() : -1, POLLIN, 0};
    // A loss marks the capture incomplete but does not end the window. Only a full table does.
    while ((net || traced) && Clock::now() < until && out.rows.size() < kMaxRows * 3 / 4) {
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
    out.truncated |= overflow || out.rows.size() >= kMaxRows * 3 / 4;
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
Capture read_window(std::chrono::milliseconds window, std::uint32_t pid,
                    Clock::time_point deadline) {
    Capture out;
    out.filter = pid;
    if (window.count())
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
#else
    const shared::process_image::ImageGuard guard;
    // By path, as `list_hashed` does, so many processes of one program cost one read.
    std::map<std::string, std::string> hashed;
#endif
    for (const auto& row : out.rows) {
        if (!row.pid || out.images.contains(row.pid))
            continue;
        if (Clock::now() >= path_deadline) {
            out.truncated = true;
            break;
        }
        auto& image = out.images[row.pid];
        auto path = path_of(row.pid, tally);
        if (path.empty())
            continue;
        // Past the hash deadline only a cached hash is used. The path is still reported.
        std::string digest;
#ifdef __linux__
        digest = shared::process_image::hash_linux_image(row.pid, hash_deadline, cache).hash;
#else
        if (const auto hit = hashed.find(path); hit != hashed.end())
            digest = hit->second;
        else if (Clock::now() < hash_deadline) {
            digest = shared::process_image::hash_judged_image(path, guard, hash_deadline);
            if (digest.size() == 64)
                hashed.emplace(path, digest);
        }
#endif
        if (path != path_of(row.pid, tally))
            continue;
        image.path = std::move(path);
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
                std::chrono::milliseconds budget) {
    using namespace std::chrono;
    budget = std::min(budget, kConnectionDeadline);
    if (window.count() < 0 || window > milliseconds(5000) || budget <= window)
        return {};
    const auto deadline = Clock::now() + budget;
    return agent::bounded_run::run_bounded_read<Capture>(slot, budget, "process_connections", [=] {
        if (Clock::now() + window >= deadline) {
            Capture out;
            out.truncated = true;
            out.coverage = "deadline_exceeded";
            return out;
        }
        return read_window(window, pid, deadline);
    });
}
} // namespace yuzu::connections
