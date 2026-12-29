#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#endif
// On-demand queries and an opt-in daemon monitor share the native event decoders.
#include <yuzu/agent/connection_evidence.hpp>
#include "bounded_run.hpp"
#include "connection_batches.hpp"

#include <stop_token>
#include <mutex>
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
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <yuzu/agent/scoped_fd.hpp>
#include <cerrno>
#include <fstream>
#include <map>
#include <optional>
#include <poll.h>
#include <sstream>
#endif

#include <process_image_hash.hpp>
#include <proc_access.hpp>
#if defined(__APPLE__)
#include <libproc.h>
#endif
namespace yuzu::connections {
void Capture::add(Observation row) {
    if (filter && row.source != "netlink" && row.pid != filter)
        return;
    // Reserve space for live evidence even during a burst of closes.
    const auto limit = row.source == "snapshot" ? kMaxRows : kMaxRows * 3 / 4;
    if (rows.size() >= limit) {
        truncated = true;
        return;
    }
    if (!row.observed_ms)
        row.observed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::system_clock::now().time_since_epoch())
                              .count();
    rows.push_back(std::move(row));
}
namespace {
using namespace std::chrono_literals;
bool pause_for(std::stop_token stop, std::chrono::milliseconds duration) noexcept {
    // No allocation on the retry path, including after a low-memory failure.
    const auto until = Clock::now() + duration;
    while (!stop.stop_requested() && Clock::now() < until)
        std::this_thread::sleep_until(std::min(until, Clock::now() + 100ms));
    return stop.stop_requested();
}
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
void stream(Batches& batches, std::stop_token stop) {
    echo::NstatClient client(Batches::capacity);
    if (!client.start())
        return;
    batches.source(true, false, !client.system_wide());
    while (!stop.stop_requested() && client.running() && !client.layout_mismatch()) {
        pause_for(stop, 250ms);
        for (auto& e : client.drain())
            batches.add({"nstat", e.is_open ? "observed" : "close", std::move(e.proto),
                         std::move(e.local_addr), e.local_port, std::move(e.remote_addr),
                         e.remote_port, std::move(e.state), e.pid, e.ts_unix * 1000});
        if (client.stalled()) {
            batches.source(false, true);
            break;
        }
        batches.source(true, client.dropped() || client.kernel_dropped() || client.flow_reaped());
    }
    client.stop();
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
    Batches* live;
    std::atomic_bool finished{false}, callback_loss{false};
    void dropped() noexcept {
        if (live)
            callback_loss.store(true);
        else
            out.truncated = true;
    }
    // Separate retry ownership for the singleton stream and the single-flight query.
    inline static wchar_t retry[2][128]{};
    wchar_t (&pending)[128];
    wchar_t name[128]{};
    static bool stop(const wchar_t* target) noexcept {
        Properties buffer{};
        buffer.p.Wnode.BufferSize = sizeof(buffer);
        buffer.p.LoggerNameOffset = offsetof(Properties, logger);
        const auto rc = ControlTraceW(0, target, &buffer.p, EVENT_TRACE_CONTROL_STOP);
        return rc == ERROR_SUCCESS || rc == ERROR_WMI_INSTANCE_NOT_FOUND || rc == ERROR_MORE_DATA;
    }
    static void WINAPI receive(PEVENT_RECORD r) noexcept {
        auto& self = *static_cast<Session*>(r->UserContext);
        auto& dst = self.out;
        try {
            const auto& h = r->EventHeader;
            if (!IsEqualGUID(h.ProviderId, provider))
                return;
            int id = h.EventDescriptor.Id;
            const bool v6 = id >= 28;
            if (v6)
                id -= 16;
            if (id != 12 && id != 13 && id != 15)
                return;
            const auto* d = static_cast<const unsigned char*>(r->UserData);
            const int n = v6 ? 16 : 4, off = 8 + 2 * n;
            if (h.EventDescriptor.Version || !d || r->UserDataLength < off + 4) {
                self.dropped();
                return;
            }
            if (!self.live && dst.rows.size() >= kMaxRows) {
                self.dropped();
                return;
            }
            std::uint32_t pid{};
            std::memcpy(&pid, d, sizeof(pid));
            char local[INET6_ADDRSTRLEN]{}, remote[INET6_ADDRSTRLEN]{};
            const int af = v6 ? AF_INET6 : AF_INET;
            if (!inet_ntop(af, d + 8 + n, local, sizeof(local)) ||
                !inet_ntop(af, d + 8, remote, sizeof(remote))) {
                self.dropped();
                return;
            }
            Observation event{"etw",
                              id == 12   ? "connect"
                              : id == 15 ? "accept"
                                         : "close",
                              v6 ? "tcp6" : "tcp",
                              local,
                              d[off + 2] * 256 + d[off + 3],
                              remote,
                              d[off] * 256 + d[off + 1],
                              "",
                              pid};
            if (self.live)
                self.live->add(std::move(event));
            else
                dst.add(std::move(event));
        } catch (...) {
            self.dropped();
        }
    }

public:
    explicit Session(Capture& c, Batches* sink = nullptr)
        : out(c), live(sink), pending(retry[sink ? 1 : 0]) {}
    bool running() const { return !finished.load(); }
    bool loss() {
        Properties stats{};
        stats.p.Wnode.BufferSize = sizeof(stats);
        stats.p.LoggerNameOffset = offsetof(Properties, logger);
        return callback_loss.load() ||
               ControlTraceW(session, nullptr, &stats.p, EVENT_TRACE_CONTROL_QUERY) !=
                   ERROR_SUCCESS ||
               stats.p.EventsLost || stats.p.RealTimeBuffersLost;
    }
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
        log.Context = this;
        consumer = OpenTraceW(&log);
        if (consumer == INVALID_PROCESSTRACE_HANDLE)
            return false;
        reader = std::thread([this] {
            result = ProcessTrace(&consumer, 1, nullptr, nullptr);
            finished.store(true);
        });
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
void stream(Batches& batches, std::stop_token stop) {
    Capture out;
    Session session(out, &batches);
    if (!session.start())
        return;
    batches.source(true);
    while (session.running() && !pause_for(stop, 1s))
        batches.source(true, session.loss());
}
#elif defined(__linux__)
using agent::ScopedFd;
std::string address(int family, const void* bytes) {
    char text[INET6_ADDRSTRLEN]{};
    return inet_ntop(family, bytes, text, sizeof(text)) ? text : "";
}
// Per-task only. Read the running kernel's tracefs layout. Never grant
// capabilities, alter tracefs or export skaddr (a transient kernel address).
class Perf {
    ScopedFd fd;
    void* memory{MAP_FAILED};
    std::size_t page{}, size{};
    struct Field {
        unsigned offset{}, width{};
    };
    std::map<std::string, Field> fields;
    std::map<std::uint64_t, Observation> pending;
    bool valid_layout() {
        std::ifstream input("/sys/kernel/tracing/events/sock/inet_sock_set_state/format");
        for (std::string line; std::getline(input, line);) {
            auto end = line.find(';'), off = line.find("offset:"), len = line.find("size:");
            if (end == line.npos || off == line.npos || len == line.npos)
                continue;
            auto name = line.substr(line.rfind(' ', end) + 1);
            name.resize(name.find_first_of("[;"));
            Field f;
            if (std::istringstream(line.substr(off + 7)) >> f.offset &&
                std::istringstream(line.substr(len + 5)) >> f.width && f.offset < 512 &&
                f.width <= 16)
                fields[name] = f;
        }
        for (auto key : {"sport", "dport", "family", "protocol"})
            if (fields[key].width != 2)
                return false;
        return fields["newstate"].width == 4 && fields["skaddr"].width == 8 &&
               fields["saddr"].width == 4 && fields["daddr"].width == 4 &&
               fields["saddr_v6"].width == 16 && fields["daddr_v6"].width == 16;
    }
    void sample(Capture& out, const unsigned char* data, std::size_t len) {
        if (len < 12) {
            out.truncated = true;
            return;
        }
        std::uint32_t pid{}, n{};
        std::memcpy(&pid, data, 4);
        std::memcpy(&n, data + 8, 4);
        if (n > len - 12) {
            out.truncated = true;
            return;
        }
        const auto* raw = data + 12;
        for (const auto& [key, f] : fields)
            if (f.offset + f.width > n) {
                out.truncated = true;
                return;
            }
        auto read = [&]<typename T>(const char* key, T v) {
            std::memcpy(&v, raw + fields.at(key).offset, sizeof(v));
            return v;
        };
        int family = read("family", std::uint16_t{});
        if ((family != AF_INET && family != AF_INET6) ||
            read("protocol", std::uint16_t{}) != IPPROTO_TCP)
            return;
        auto token = read("skaddr", std::uint64_t{});
        auto state = read("newstate", std::uint32_t{});
        auto sport = read("sport", std::uint16_t{});
        auto dport = read("dport", std::uint16_t{});
        bool v6 = family == AF_INET6;
        auto remote = address(family, raw + fields.at(v6 ? "daddr_v6" : "daddr").offset);
        if (state == 2) {
            Observation e{"perf",
                          "attempt",
                          v6 ? "tcp6" : "tcp",
                          address(family, raw + fields.at(v6 ? "saddr_v6" : "saddr").offset),
                          sport,
                          remote,
                          dport,
                          "SYN_SENT",
                          pid};
            out.add(e);
            if (token && pending.size() < kMaxRows && !pending.contains(token))
                pending[token] = std::move(e);
            else
                out.truncated = true;
        } else if (state == 1 || state == 7) {
            auto it = pending.find(token);
            if (it == pending.end())
                return;
            auto e = std::move(it->second);
            pending.erase(it);
            if (e.local_addr !=
                    address(family, raw + fields.at(v6 ? "saddr_v6" : "saddr").offset) ||
                e.pid != pid || !sport || e.remote_addr != remote || e.remote_port != dport ||
                (e.local_port && e.local_port != sport)) {
                out.truncated = true;
                return;
            }
            e.local_port = sport;
            e.event = state == 1 ? "established" : "close";
            e.state = state == 1 ? "ESTABLISHED" : "CLOSE";
            out.add(std::move(e));
        }
    }

public:
    Perf() = default;
    Perf(const Perf&) = delete;
    Perf& operator=(const Perf&) = delete;
    ~Perf() {
        if (memory != MAP_FAILED)
            munmap(memory, page + size);
    }
    bool start(std::uint32_t pid) {
        if (!pid || pid > 2147483647U)
            return false;
        perf_event_attr a{};
        std::ifstream id("/sys/kernel/tracing/events/sock/inet_sock_set_state/id");
        if (!(id >> a.config) || !valid_layout())
            return false;
        a.type = PERF_TYPE_TRACEPOINT;
        a.size = sizeof(a);
        a.sample_period = 1;
        a.sample_type = PERF_SAMPLE_TID | PERF_SAMPLE_RAW;
        a.wakeup_events = 1;
        fd.reset(static_cast<int>(
            syscall(SYS_perf_event_open, &a, static_cast<int>(pid), -1, -1, PERF_FLAG_FD_CLOEXEC)));
        if (fd.get() < 0)
            return false;
        page = static_cast<std::size_t>(getpagesize());
        size = 8 * page;
        memory = mmap(nullptr, page + size, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0);
        return memory != MAP_FAILED;
    }
    void drain(Capture& out) {
        if (memory == MAP_FAILED)
            return;
        auto* meta = static_cast<perf_event_mmap_page*>(memory);
        const auto* data = static_cast<unsigned char*>(memory) + page;
        auto head = __atomic_load_n(&meta->data_head, __ATOMIC_ACQUIRE);
        auto tail = meta->data_tail;
        auto copy = [&](void* dst, std::size_t n) {
            std::size_t pos = tail % size, first = std::min(n, size - pos);
            std::memcpy(dst, data + pos, first);
            std::memcpy(static_cast<unsigned char*>(dst) + first, data, n - first);
            tail += n;
        };
        if (head - tail > size) {
            out.truncated = true;
            tail = head;
        }
        while (tail < head && !out.truncated) {
            perf_event_header h{};
            std::array<unsigned char, 1024> buf{};
            if (head - tail < sizeof(h)) {
                out.truncated = true;
                break;
            }
            copy(&h, sizeof(h));
            if (h.size < sizeof(h) || h.size - sizeof(h) > buf.size() ||
                h.size - sizeof(h) > head - tail) {
                out.truncated = true;
                break;
            }
            copy(buf.data(), h.size - sizeof(h));
            if (h.type == PERF_RECORD_SAMPLE)
                sample(out, buf.data(), h.size - sizeof(h));
            else {
                out.truncated = true;
                pending.clear();
            }
        }
        __atomic_store_n(&meta->data_tail, head, __ATOMIC_RELEASE);
    }
};
void events(Capture& out, std::chrono::milliseconds window, std::uint32_t pid,
            Batches* live = nullptr, std::stop_token stop = {}) {
    ScopedFd sock{socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_SOCK_DIAG)};
    sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups =
        (1u << (SKNLGRP_INET_TCP_DESTROY - 1)) | (1u << (SKNLGRP_INET6_TCP_DESTROY - 1));
    bool net =
        sock.get() >= 0 && bind(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    if (live) {
        if (!net)
            return;
        live->source(true);
    }
    Perf perf;
    bool traced = perf.start(pid);
    out.coverage = net ? "netlink" : "netlink_unavailable";
    if (pid)
        out.coverage += traced ? "+perf_task" : "+perf_unavailable";
    // Destroy messages have no reliable PID. A PID filter must never leak unrelated rows.
    if (pid && !traced) {
        out.coverage = "perf_unavailable";
        return;
    }
    std::vector<Observation> destroys;
    bool overflow = false;
    auto until = Clock::now() + window;
    pollfd pfd{net ? sock.get() : -1, POLLIN, 0};
    while ((net || traced) && (live ? !stop.stop_requested() : Clock::now() < until) &&
           !out.truncated) {
        perf.drain(out);
        const int ready = poll(&pfd, 1, live ? 100 : 5);
        if (ready < 0 && errno != EINTR) {
            out.truncated = true;
            break;
        }
        if (ready <= 0)
            continue;
        for (int i = 0; i < 64; ++i) {
            alignas(nlmsghdr) std::array<unsigned char, 16384> buf{};
            sockaddr_nl from{};
            socklen_t len = sizeof(from);
            auto n = recvfrom(sock.get(), buf.data(), buf.size(), MSG_TRUNC,
                              reinterpret_cast<sockaddr*>(&from), &len);
            if (n < 0 && (errno == EAGAIN || errno == EINTR))
                break;
            if (n < static_cast<ssize_t>(sizeof(nlmsghdr)) ||
                static_cast<std::size_t>(n) > buf.size() || len != sizeof(from) || from.nl_pid) {
                out.truncated = true;
                break;
            }
            std::size_t pos = 0;
            while (pos < static_cast<std::size_t>(n)) {
                nlmsghdr h{};
                auto left = static_cast<std::size_t>(n) - pos;
                if (left < sizeof(h)) {
                    out.truncated = true;
                    break;
                }
                std::memcpy(&h, buf.data() + pos, sizeof(h));
                inet_diag_msg m{};
                if (h.nlmsg_len > left || h.nlmsg_len < NLMSG_LENGTH(sizeof(m)) ||
                    h.nlmsg_type != SOCK_DIAG_BY_FAMILY) {
                    out.truncated = true;
                    break;
                }
                std::memcpy(&m, buf.data() + pos + NLMSG_HDRLEN, sizeof(m));
                pos += NLMSG_ALIGN(h.nlmsg_len);
                int af = m.idiag_family;
                if (af != AF_INET && af != AF_INET6)
                    continue;
                Observation destroy{"netlink",
                                    "destroy",
                                    af == AF_INET ? "tcp" : "tcp6",
                                    address(af, m.id.idiag_src),
                                    ntohs(m.id.idiag_sport),
                                    address(af, m.id.idiag_dst),
                                    ntohs(m.id.idiag_dport),
                                    "",
                                    0};
                if (live)
                    live->add(std::move(destroy));
                else if (!pid)
                    out.add(std::move(destroy));
                else if (destroys.size() < kMaxRows / 4)
                    destroys.push_back(std::move(destroy));
                else
                    overflow = true;
            }
        }
    }
    if (!out.truncated)
        perf.drain(out);
    out.truncated |= overflow;
    if (pid && !out.truncated) {
        for (auto& row : destroys)
            out.rows.push_back(std::move(row));
        mark_peer_matches(out.rows);
    }
}
void stream(Batches& batches, std::stop_token stop) {
    Capture out;
    events(out, 0ms, 0, &batches, stop);
}
#else
void stream(Batches&, std::stop_token) {}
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
    for (auto& s : echo::enumerate_connections(echo::SocketView::attribution, pid)) {
        if (pid && pid != s.pid)
            continue;
        if (s.state == "LISTEN") {
            s.remote_addr = s.proto == "tcp6" ? "::" : "0.0.0.0";
            s.remote_port = 0;
        }
        out.add({"snapshot", "observed", std::move(s.proto), std::move(s.local_addr), s.local_port,
                 std::move(s.remote_addr), s.remote_port, std::move(s.state), s.pid});
        if (out.rows.size() >= kMaxRows) {
            out.truncated = true;
            break;
        }
    }
    // A host-wide scan can contain hundreds of distinct, large images.
    // Preserve socket rows and leave time for the final process identity check.
    constexpr auto kScanHashBudget = std::chrono::milliseconds{1500};
    const auto hash_deadline = pid ? deadline : std::min(deadline, Clock::now() + kScanHashBudget);
    shared::ProcAccessTally tally;
#ifdef __linux__
    auto cache = std::make_shared<shared::ImageHashCache>();
#else
    const shared::process_image::ImageGuard guard;
#endif
    for (const auto& row : out.rows) {
        if (!row.pid || out.images.contains(row.pid))
            continue;
        if (Clock::now() >= hash_deadline) {
            out.truncated = true;
            break;
        }
        auto& image = out.images[row.pid];
        auto path = path_of(row.pid, tally);
        if (path.empty())
            continue;
#ifdef __linux__
        auto digest = shared::process_image::hash_linux_image(row.pid, hash_deadline, cache).hash;
#else
        // Distinct processes can name different images at the same path.
        auto digest = shared::process_image::hash_judged_image(path, guard, hash_deadline);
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
namespace {
struct ActiveSample {
    agent::BoundedStatus status{agent::BoundedStatus::Rejected};
    std::optional<std::size_t> active;
};
agent::SingleFlightSlot& sample_slot = agent::bounded_run::new_slot();
constexpr auto kSampleDeadline = 8s;
ActiveSample sample_active() {
    return agent::bounded_run::run_bounded_read<ActiveSample>(
        sample_slot, kSampleDeadline, "connections_active", [] {
            ActiveSample sample;
            const auto rows = echo::enumerate_connections(echo::SocketView::tcp_counts);
            // The walker cannot distinguish a refused read from an empty table.
            if (!rows.empty() && rows.size() < kMaxRows)
                sample.active = static_cast<std::size_t>(
                    std::count_if(rows.begin(), rows.end(),
                                  [](const auto& row) { return row.state == "ESTABLISHED"; }));
            return sample;
        });
}
struct Monitor {
    Batches batches;
    std::jthread events_thread, sample_thread;
    Monitor() {
        events_thread = std::jthread([this](std::stop_token stop) {
            while (!stop.stop_requested()) {
                try {
                    stream(batches, stop);
                } catch (...) {}
                batches.source(false, true);
                if (pause_for(stop, 10s))
                    break;
            }
        });
        sample_thread = std::jthread([this](std::stop_token stop) {
            while (!stop.stop_requested()) {
                auto next = Clock::now() + 10s;
                try {
                    batches.sample(sample_active().active);
                } catch (...) {
                    batches.sample(std::nullopt);
                }
                if (pause_for(stop, std::chrono::duration_cast<std::chrono::milliseconds>(
                                        next - Clock::now())))
                    break;
            }
        });
    }
    ~Monitor() {
        events_thread.request_stop();
        sample_thread.request_stop();
        // jthread joins both readers before batches is destroyed.
    }
};
std::mutex lifecycle;
std::unique_ptr<Monitor> monitor;
} // namespace
bool start_monitor() noexcept {
    try {
        std::lock_guard lock(lifecycle);
        if (monitor)
            return false;
        monitor = std::make_unique<Monitor>();
        return true;
    } catch (...) {
        return false;
    }
}
void stop_monitor() noexcept {
    std::lock_guard lock(lifecycle);
    monitor.reset();
}
std::string monitor_heartbeat() {
    std::lock_guard lock(lifecycle);
    return monitor ? monitor->batches.heartbeat() : std::string{};
}
Capture recent(std::chrono::seconds span, std::uint32_t pid) {
    std::lock_guard lock(lifecycle);
    if (monitor && span > 0s && span <= 300s)
        return monitor->batches.history(span, pid);
    Capture out;
    out.coverage = "history+disabled+partial";
    return out;
}
} // namespace yuzu::connections
