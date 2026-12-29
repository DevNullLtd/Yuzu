#pragma once
#include <process_detail.hpp>
#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h>
#include <chrono>
#include <map>
#include <tuple>
#include <utility>
#include <cstdint>
#include <string>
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
};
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
struct Image {
    std::string path, hash;
};
struct Capture {
    agent::BoundedStatus status{agent::BoundedStatus::Rejected};
    std::map<std::uint32_t, Image> images;
    std::uint32_t filter{};
    std::vector<Observation> rows;
    std::string coverage{"snapshot"};
    bool truncated{};
    void add(Observation row);
};
inline constexpr std::chrono::milliseconds kConnectionDeadline{30000};
inline constexpr std::size_t kMaxRows = 4096;
YUZU_EXPORT Capture collect(std::chrono::milliseconds window, std::uint32_t pid,
                            std::chrono::milliseconds budget);
// Owned by Agent::run, independent of the processes plugin lifetime.
YUZU_EXPORT bool start_monitor() noexcept;
YUZU_EXPORT void stop_monitor() noexcept;
YUZU_EXPORT std::string monitor_heartbeat();
YUZU_EXPORT Capture recent(std::chrono::seconds span, std::uint32_t pid);
} // namespace yuzu::connections
