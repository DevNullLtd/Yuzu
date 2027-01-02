#pragma once
// Pure decoders for connection_evidence.cpp: bytes in, observations out, no OS read. Every layout is
// spelled as an offset so the byte fixtures in test_connection_evidence.cpp run on every platform;
// connection_evidence.cpp pins the Linux offsets to the kernel headers with static_assert.
#include <yuzu/agent/connection_evidence.hpp>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include <algorithm>
#include <array>
#include <cstring>
#include <iterator>
#include <optional>
#include <sstream>

namespace yuzu::connections::decode {
enum class Result { row, ignored, malformed };

template <typename T> T load(const unsigned char* from) {
    T value{};
    std::memcpy(&value, from, sizeof(value));
    return value;
}
inline int big_endian_port(const unsigned char* from) {
    return from[0] * 256 + from[1];
}
inline std::string address(bool v6, const unsigned char* bytes) {
    char text[INET6_ADDRSTRLEN]{};
    return inet_ntop(v6 ? AF_INET6 : AF_INET, bytes, text, sizeof(text)) ? text : "";
}

// Microsoft-Windows-Kernel-Network TCP events, version 0: PID, size, daddr, saddr, dport, sport.
// The IPv6 ids are the IPv4 ids plus 16.
inline Result etw_tcp(int id, int version, const unsigned char* data, std::size_t size,
                      Observation& row) {
    const bool v6 = id >= 28;
    if (v6)
        id -= 16;
    if (id != 12 && id != 13 && id != 15)
        return Result::ignored;
    const std::size_t width = v6 ? 16 : 4, ports = 8 + 2 * width;
    if (version || !data || size < ports + 4)
        return Result::malformed;
    row = {"etw",
           id == 12   ? "connect"
           : id == 15 ? "accept"
                      : "close",
           v6 ? "tcp6" : "tcp",
           address(v6, data + 8 + width),
           big_endian_port(data + ports + 2),
           address(v6, data + 8),
           big_endian_port(data + ports),
           "",
           load<std::uint32_t>(data)};
    return row.local_addr.empty() || row.remote_addr.empty() ? Result::malformed : Result::row;
}

// SOCK_DIAG destroy messages: a 16-byte nlmsghdr, then a 72-byte inet_diag_msg.
inline constexpr std::size_t kNetlinkHeader = 16, kDiagMessage = 72;
inline constexpr std::size_t kDiagSourcePort = 4, kDiagDestPort = 6, kDiagSource = 8, kDiagDest = 24;
inline constexpr std::uint16_t kSockDiagByFamily = 20;
inline constexpr int kLinuxInet = 2, kLinuxInet6 = 10;
// False when a message is cut or is not a socket diagnostic; rows before it are kept.
inline bool netlink_destroys(const unsigned char* data, std::size_t size,
                             std::vector<Observation>& rows) {
    for (std::size_t pos = 0; pos < size;) {
        if (size - pos < kNetlinkHeader)
            return false;
        const std::size_t length = load<std::uint32_t>(data + pos);
        if (length > size - pos || length < kNetlinkHeader + kDiagMessage ||
            load<std::uint16_t>(data + pos + 4) != kSockDiagByFamily)
            return false;
        const auto* body = data + pos + kNetlinkHeader;
        pos += (length + 3) & ~std::size_t{3};
        if (body[0] != kLinuxInet && body[0] != kLinuxInet6)
            continue;
        const bool v6 = body[0] == kLinuxInet6;
        rows.push_back({"netlink", "destroy", v6 ? "tcp6" : "tcp", address(v6, body + kDiagSource),
                        big_endian_port(body + kDiagSourcePort), address(v6, body + kDiagDest),
                        big_endian_port(body + kDiagDestPort), "", 0});
    }
    return true;
}

// The running kernel's own layout of sock:inet_sock_set_state, read from its tracefs format text.
struct SockStateLayout {
    unsigned newstate{}, token{}, sport{}, dport{}, family{}, protocol{}, protocol_width{};
    unsigned local4{}, remote4{}, local6{}, remote6{};
    std::size_t end{}; // bytes a record must hold
};
inline std::optional<SockStateLayout> sock_state_layout(std::istream& format,
                                                        unsigned protocol_width) {
    struct Field {
        unsigned offset{}, width{};
    };
    std::map<std::string, Field> fields;
    for (std::string line; std::getline(format, line);) {
        const auto end = line.find(';'), off = line.find("offset:"), len = line.find("size:");
        if (end == line.npos || off == line.npos || len == line.npos)
            continue;
        auto name = line.substr(line.rfind(' ', end) + 1);
        name.resize(name.find_first_of("[;"));
        Field f;
        if (std::istringstream(line.substr(off + 7)) >> f.offset &&
            std::istringstream(line.substr(len + 5)) >> f.width && f.offset < 512 && f.width <= 16)
            fields[name] = f;
    }
    SockStateLayout out;
    out.protocol_width = protocol_width;
    const auto take = [&](const char* name, unsigned width, unsigned& offset) {
        const auto it = fields.find(name);
        if (!width || it == fields.end() || it->second.width != width)
            return false;
        offset = it->second.offset;
        out.end = std::max<std::size_t>(out.end, offset + width);
        return true;
    };
    if (take("newstate", 4, out.newstate) && take("skaddr", 8, out.token) &&
        take("sport", 2, out.sport) && take("dport", 2, out.dport) &&
        take("family", 2, out.family) && take("protocol", protocol_width, out.protocol) &&
        take("saddr", 4, out.local4) && take("daddr", 4, out.remote4) &&
        take("saddr_v6", 16, out.local6) && take("daddr_v6", 16, out.remote6))
        return out;
    return std::nullopt;
}

inline constexpr std::uint32_t kEstablished = 1, kSynSent = 2, kClosed = 7;
struct SockState {
    std::uint64_t time_ns{}, token{};
    std::uint32_t pid{}, state{};
    bool v6{};
    std::string local, remote;
    int local_port{}, remote_port{};
};
// One PERF_RECORD_SAMPLE body for PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_RAW:
// u32 pid, u32 tid, u64 time, u32 raw size, raw tracepoint record.
inline Result sock_state(const SockStateLayout& at, const unsigned char* data, std::size_t size,
                         SockState& out) {
    constexpr std::size_t kPrefix = 20;
    if (size < kPrefix)
        return Result::malformed;
    const std::size_t raw_size = load<std::uint32_t>(data + 16);
    if (raw_size > size - kPrefix || at.end > raw_size)
        return Result::malformed;
    const auto* raw = data + kPrefix;
    const int family = load<std::uint16_t>(raw + at.family);
    const int protocol = at.protocol_width == 1 ? int{raw[at.protocol]}
                                                : int{load<std::uint16_t>(raw + at.protocol)};
    if ((family != kLinuxInet && family != kLinuxInet6) || protocol != 6)
        return Result::ignored;
    out.pid = load<std::uint32_t>(data);
    out.time_ns = load<std::uint64_t>(data + 8);
    out.token = load<std::uint64_t>(raw + at.token);
    out.state = load<std::uint32_t>(raw + at.newstate);
    out.v6 = family == kLinuxInet6;
    out.local = address(out.v6, raw + (out.v6 ? at.local6 : at.local4));
    out.remote = address(out.v6, raw + (out.v6 ? at.remote6 : at.remote4));
    out.local_port = load<std::uint16_t>(raw + at.sport);
    out.remote_port = load<std::uint16_t>(raw + at.dport);
    return Result::row;
}

// Follows a socket from connect() to its outcome. The kernel reports SYN_SENT in the task that
// called connect(), but usually reports the outcome from the receive path on any CPU, in whatever
// task was running there. So only SYN_SENT supplies a PID, and the outcome is matched to it by
// socket. The socket address is compared here and never leaves this class. A filter of 0 follows
// every process.
class SockStateTracker {
    static constexpr std::size_t kMaxHeld = 65536;
    std::uint32_t filter;
    std::vector<SockState> held;
    std::map<std::uint64_t, Observation> pending;

    void apply(Capture& out, const SockState& s) {
        if (s.state == kSynSent) {
            // A new attempt always replaces what the address meant before: it may be a reused socket.
            pending.erase(s.token);
            // The kernel gives PID 0 (or -1) for a process outside the agent's PID namespace. Its
            // connection belongs to another container or the host, so it is never reported.
            if (!s.pid || s.pid == UINT32_MAX) {
                out.truncated |= !filter;
                return;
            }
            if (filter && s.pid != filter)
                return;
            Observation e{"perf",         "attempt", s.v6 ? "tcp6" : "tcp",
                          s.local,        s.local_port, s.remote,
                          s.remote_port,  "SYN_SENT", s.pid};
            out.add(e);
            if (s.token && pending.size() < kMaxRows)
                pending[s.token] = std::move(e);
            else
                out.truncated = true;
            return;
        }
        if (s.state != kEstablished && s.state != kClosed)
            return;
        const auto it = pending.find(s.token);
        if (it == pending.end())
            return; // Another process's socket, an accepted one, or an attempt before the window.
        auto e = std::move(it->second);
        pending.erase(it);
        if (e.local_addr != s.local || e.remote_addr != s.remote || e.remote_port != s.remote_port ||
            !s.local_port || (e.local_port && e.local_port != s.local_port)) {
            out.truncated = true;
            return;
        }
        e.local_port = s.local_port;
        e.event = s.state == kEstablished ? "established" : "close";
        e.state = s.state == kEstablished ? "ESTABLISHED" : "CLOSE";
        out.add(std::move(e));
    }

public:
    explicit SockStateTracker(std::uint32_t pid) : filter(pid) {}
    void hold(Capture& out, SockState s) {
        if (held.size() >= kMaxHeld)
            lost(out);
        else
            held.push_back(std::move(s));
    }
    // Each CPU has its own buffer, so records are ordered by time before use. `before_ns` holds back
    // records so new that an earlier one may still be unread in another CPU's buffer.
    void release(Capture& out, std::uint64_t before_ns) {
        std::ranges::stable_sort(held, {}, &SockState::time_ns);
        const auto end = std::ranges::lower_bound(held, before_ns, {}, &SockState::time_ns);
        for (auto it = held.begin(); it != end; ++it)
            apply(out, *it);
        held.erase(held.begin(), end);
    }
    // After a loss an address may have been reused unseen, so earlier attempts cannot be completed.
    void lost(Capture& out) {
        out.truncated = true;
        pending.clear();
    }
};
} // namespace yuzu::connections::decode
