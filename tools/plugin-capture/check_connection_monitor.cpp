// Explicit native fixture. Only counts go to stdout, never host connections.
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#endif
#include <yuzu/agent/connection_evidence.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include "local_dispatcher.hpp"
#include "../../server/core/src/connection_fleet_tags.hpp"
#include <array>
#include <chrono>
#include <iostream>
#include <thread>
#include <sstream>
#include <algorithm>

namespace {
template <class F> struct Cleanup {
    F fn;
    ~Cleanup() { fn(); }
};

bool has_event(const std::string& captured, std::string_view port) {
#ifdef _WIN32
    constexpr auto source = "etw";
#elif defined(__APPLE__)
    constexpr auto source = "nstat";
#else
    constexpr auto source = "netlink";
#endif
    std::istringstream lines(captured);
    for (std::string line; std::getline(lines, line);) {
        if (std::count(line.begin(), line.end(), '|') != 17)
            continue;
        std::istringstream row(line);
        std::array<std::string, 18> fields;
        for (auto& cell : fields)
            std::getline(row, cell, '|');
        if (fields[1] == source && fields[17].starts_with("history+") &&
            (fields[5] == port || fields[7] == port) &&
            (fields[10] == "unverified" || fields[10] == "unknown") &&
            std::all_of(fields.begin() + 11, fields.begin() + 17,
                        [](const auto& cell) { return cell.empty(); }))
            return true;
    }
    return false;
}
} // namespace

int main(int argc, char** argv) {
    using namespace std::chrono_literals;
    using namespace yuzu::connections;
    if (argc != 3)
        return 2;
    auto handle = yuzu::agent::PluginHandle::load(argv[1]);
    if (!handle || !handle->descriptor())
        return 3;
    auto desc = handle->descriptor();
    yuzu::agent::StandalonePluginContext ctx(desc->name, {});
    if (desc->init && desc->init(ctx.get()))
        return 4;
    Cleanup shutdown{[&] {
        if (desc->shutdown)
            desc->shutdown(ctx.get());
    }};
    bool seen = true, stable = false;
    {
        auto start = Clock::now();
        if (!start_monitor())
            return 5;
        Cleanup stop{[] { stop_monitor(); }};
        if (start_monitor())
            return 7;
        using yuzu::server::detail::ConnectionFleet;
        while (true) {
            ConnectionFleet sample;
            sample.add(monitor_heartbeat());
            if (sample.values[9] == 1)
                break;
            if (Clock::now() - start > 2s)
                return 8;
            std::this_thread::sleep_for(10ms);
        }
        std::cout
            << "first active sample ms "
            << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count()
            << '\n';
        std::this_thread::sleep_until(start + 3500ms);
        const auto heartbeat = monitor_heartbeat();
        yuzu::server::detail::ConnectionFleet fleet;
        fleet.add(heartbeat);
        yuzu::MetricsRegistry metrics;
        for (auto& m : ConnectionFleet::metrics)
            metrics.describe(m.name, m.help, "gauge");
        fleet.publish(metrics);
        const auto first = metrics.serialize();
        fleet.publish(metrics);
        stable = fleet.values[3] > 0 && first == metrics.serialize() &&
                 first.find("yuzu_fleet_connections_reporting 1\n") != std::string::npos;
        std::cout << first;
        yuzu::agent::LocalDispatcher dispatcher;
        std::array<YuzuParam, 1> args{{{"history_seconds", "60"}}};

        for (int i = 0; i < 2; ++i) {
            const auto result = dispatcher.run(desc, "connections", args);
            seen &= result.rc == 0 &&
                    result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL &&
                    has_event(result.captured, argv[2]);
        }

        std::cout << "monitor heartbeat " << heartbeat << " repeated reads " << seen
                  << " stable metrics " << stable << '\n';
    }
    return stable && seen && monitor_heartbeat().empty() ? 0 : 6;
}
