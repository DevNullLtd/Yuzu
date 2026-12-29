#pragma once
#include <yuzu/metrics.hpp>
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <string_view>

namespace yuzu::server::detail {
// A single versioned tag is an atomic snapshot, unlike independent Spark
// witnesses. Reject the entire tuple before it can affect any fleet gauge.
struct ConnectionFleet {
    struct Metric {
        const char* name;
        const char* help;
    };
    inline static constexpr Metric metrics[] = {
        {"yuzu_fleet_connections_reporting",
         "Agents reporting a valid connection monitor snapshot"},
        {"yuzu_fleet_connections_rejected",
         "Agents reporting malformed connection monitor snapshots"},
        {"yuzu_fleet_connections_offline", "Reporting agents without a live event source"},
        {"yuzu_fleet_connections_observed",
         "TCP lifecycle observations since monitor starts, summed across reporting agents"},
        {"yuzu_fleet_connections_established",
         "TCP connect and accept events since monitor starts on reporting ETW agents"},
        {"yuzu_fleet_connections_closed",
         "TCP close or destroy events since monitor starts across reporting agents"},
        {"yuzu_fleet_connections_unattributed",
         "TCP events without PID since monitor starts across reporting agents"},
        {"yuzu_fleet_connections_dropped_agents",
         "Agents with buffer evictions or suspected source loss since monitor start"},
        {"yuzu_fleet_connections_buffer_utilisation_ratio_max",
         "Largest fraction of retained event buffer in use"},
        {"yuzu_fleet_connections_active_reporting",
         "Agents reporting a current established socket sample"},
        {"yuzu_fleet_connections_active",
         "Established TCP sockets across agents with current samples"},
        {"yuzu_fleet_connections_sample_age_seconds_max",
         "Oldest reported live socket sample age at heartbeat in seconds"},
        {"yuzu_fleet_connections_evicted",
         "TCP events evicted before expiry since monitor starts across reporting agents"},
        {"yuzu_fleet_connections_limited_agents", "Agents reporting limited nstat visibility"}};
    std::array<double, std::size(metrics)> values{};
    bool etw{};
    void add(std::string_view raw) noexcept {
        if (!parse(raw))
            ++values[1];
    }
    void publish(yuzu::MetricsRegistry& registry) const {
        for (std::size_t i = 0; i < values.size(); ++i) {
            const auto name = metrics[i].name;
            if ((i >= 2 && !values[0]) || ((i == 10 || i == 11) && !values[9]) || (i == 4 && !etw))
                registry.clear_gauge_family(name);
            else
                registry.gauge(name).set(values[i]);
        }
    }

private:
    bool parse(std::string_view raw) noexcept {
        if (raw.size() > 160 || !raw.starts_with("1,"))
            return false;
        raw.remove_prefix(2);
        std::array<std::uint64_t, 11> fields{};
        for (std::size_t i = 0; i < fields.size(); ++i) {
            auto comma = raw.find(',');
            if ((comma == raw.npos) != (i + 1 == fields.size()))
                return false;
            auto part = raw.substr(0, comma);
            if (part.empty() || part.size() > 13)
                return false;
            auto end = part.data() + part.size();
            auto [p, ec] = std::from_chars(part.data(), end, fields[i]);
            if (ec != std::errc{} || p != end || fields[i] > 1'000'000'000'000ULL)
                return false;
            if (comma != raw.npos)
                raw.remove_prefix(comma + 1);
        }
        auto [online, n, opened, closed, unknown, evicted, loss, used, active, age, source] =
            fields;
        if (online > 1 || loss > 1 || source > 2 || (source != 1 && opened) ||
            opened + closed > n || unknown > n || used > 10000 || evicted + used > n ||
            active > 4096 || age > 1'000'000'000)
            return false;
        ++values[0];
        values[2] += !online;
        values[3] += static_cast<double>(n);
        values[4] += static_cast<double>(opened);
        etw |= source == 1;
        values[13] += source == 2;
        values[5] += static_cast<double>(closed);
        values[6] += static_cast<double>(unknown);
        values[7] += loss || evicted;
        values[8] = std::max(values[8], static_cast<double>(used) / 10000);
        if (active && age <= 30) {
            ++values[9];
            values[10] += static_cast<double>(active - 1);
            values[11] = std::max(values[11], static_cast<double>(age));
        }
        values[12] += static_cast<double>(evicted);
        return true;
    }
};
} // namespace yuzu::server::detail
