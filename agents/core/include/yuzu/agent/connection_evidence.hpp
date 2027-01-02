#pragma once
#include <process_detail.hpp>
#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <tuple>
#include <utility>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace yuzu::connections {
inline const shared::ProcessDetail* find_process(const shared::ProcessDetailList& list,
                                                 std::uint32_t pid) {
    if (!pid || !list.listed)
        return nullptr;
    for (const auto& row : list.rows)
        if (row.pid == pid && row.start_token && *row.start_token)
            return &row;
    return nullptr;
}
inline bool same_instance(const shared::ProcessDetail* a, const shared::ProcessDetail* b) {
    return a && b && a->pid && a->pid == b->pid && a->start_token && *a->start_token &&
           b->start_token && *a->start_token == *b->start_token && a->name == b->name;
}
using Clock = std::chrono::steady_clock;
struct Observation {
    std::string source, event, proto, local_addr;
    int local_port{};
    std::string remote_addr;
    int remote_port{};
    std::string state;
    std::uint32_t pid{};
    std::int64_t observed_ms{};
    bool shared{}; // more than one process holds this socket
    std::string process_name{}; // the program the trace saw this PID start, when it saw one
};
// The collector's limits (ADR-0083). A trace runs only for a positive window.
inline constexpr std::chrono::milliseconds kMaxWindow{5000};
inline constexpr bool window_allowed(std::chrono::milliseconds window,
                                     std::chrono::milliseconds budget) {
    return window.count() >= 0 && window <= kMaxWindow && budget > window;
}
inline constexpr bool window_traces(std::chrono::milliseconds window) {
    return window.count() > 0;
}
// Bytes in the protocol field of sock:inet_sock_set_state for a uname release.
// Linux 5.6 widened it from __u8 to __u16 (EL8's 4.18 has one byte, EL9's 5.14
// has two). Returns 0 when the release does not start with major.minor.
inline unsigned tracepoint_protocol_width(std::string_view release) {
    unsigned major{}, minor{};
    const auto* end = release.data() + release.size();
    const auto first = std::from_chars(release.data(), end, major);
    if (first.ec != std::errc{} || first.ptr == end || *first.ptr != '.')
        return 0;
    if (std::from_chars(first.ptr + 1, end, minor).ec != std::errc{})
        return 0;
    return major > 5 || (major == 5 && minor >= 6) ? 2 : 1;
}
// Corroboration only. A tuple can be reused. Never transfer a PID to
// a destroy event, or treat that event as proof of establishment.
inline void mark_peer_matches(std::vector<Observation>& rows) {
    using Key = std::tuple<std::string, std::string, int, std::string, int>;
    struct Counts {
        unsigned initiated{}, destroyed{};
    };
    std::map<Key, Counts> seen;
    auto key = [](const Observation& e) {
        return Key{e.proto, e.local_addr, e.local_port, e.remote_addr, e.remote_port};
    };
    for (const auto& e : rows) {
        if (!e.local_port || !e.remote_port)
            continue;
        if (e.source == "netlink" && e.event == "destroy")
            ++seen[key(e)].destroyed;
        if (e.source == "perf" && (e.event == "established" || e.event == "close"))
            ++seen[key(e)].initiated;
    }
    for (auto& e : rows) {
        if (e.source != "perf" || e.event != "established")
            continue;
        auto found = seen.find(key(e));
        if (found != seen.end() && found->second.initiated == 1 && found->second.destroyed == 1)
            e.source = "perf+netlink";
    }
}
inline constexpr std::size_t kMaxRows = 4096;
inline constexpr std::size_t kMaxEventRows = kMaxRows * 3 / 4;
struct Image {
    std::string path, hash;
};
struct Capture {
    agent::BoundedStatus status{agent::BoundedStatus::Rejected};
    std::map<std::uint32_t, Image> images;
    // Processes that started another program while the answer was collected, with its name when the
    // trace gave one. The start token does not change then, so it cannot show that the program
    // that made the connection is the program listed at the end.
    std::map<std::uint32_t, std::string> execed;
    std::uint32_t filter{};
    std::vector<Observation> rows;
    std::string coverage{"snapshot"};
    bool truncated{};
    void add(Observation row) {
        if (filter && row.source != "netlink" && row.pid != filter)
            return;
        // Reserve space for live evidence even during a burst of closes.
        const auto limit = row.source == "snapshot" ? kMaxRows : kMaxEventRows;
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
};
inline constexpr std::chrono::milliseconds kConnectionDeadline{30000};
// `listed` holds the PIDs of the caller's first process listing. Only those processes get an image,
// and only when they run the same program before and after the window.
YUZU_EXPORT Capture collect(std::chrono::milliseconds window, std::uint32_t pid,
                            std::vector<std::uint32_t> listed, std::chrono::milliseconds budget);
} // namespace yuzu::connections
