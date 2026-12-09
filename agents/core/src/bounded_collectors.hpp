#pragma once

/// @file bounded_collectors.hpp
/// The per-PLUGIN single-flight for plugin captures that the sync thread starts on a detached
/// worker under a time limit: one agent-lifetime CollectorWorkers (AgentImpl::collector_workers_)
/// shared by the installed_software and device_ci sources, and the teardown barrier that waits for
/// its workers.
///
/// This is NOT include/yuzu/agent/bounded_single_flight.hpp, the ADR-3008 slot-per-OS-call driver
/// for agent-core OS reads.

#include "local_dispatcher.hpp"

#include <bounded_wait.hpp> // BoundedCallResult: the bounded-call seam
#include <yuzu/plugin.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent {

/// The in-flight state of the collector's detached workers: ONE object owned by the agent for
/// its whole life (AgentImpl), never by the SyncSource. The source is rebuilt on every
/// reconnect while a worker abandoned at its time limit may still be inside a plugin, so the
/// single-flight flags and the outstanding count must outlive any one source. There is ONE flag
/// per PLUGIN (every action of `pkg_inventory` or `runtimes` shares one): a plugin is one object
/// with shared state, so a worker of any of its actions that is still inside it keeps every
/// other bounded collector call into that plugin from starting a second thread there. The required
/// device_ci actions, called on the sync thread, and an operator-triggered dispatch do not take the
/// flag. A flag is held from the moment a plugin's bounded call is admitted until the worker
/// physically returns (not until its caller stops waiting); outstanding() is the number of plugins
/// with a worker in flight.
class YUZU_EXPORT CollectorWorkers {
public:
    /// One plugin's admission, RAII. The flag is held from `admit` until the LAST copy of the
    /// ticket is destroyed, so no path between admission and the worker can leave it set: the
    /// collector moves the one copy into the worker lambda and, at the worker's entry, into a
    /// local of the call, so the flag ends when the worker returns or throws; a lambda never
    /// invoked (the bounded call was Rejected, or building it threw) ends it when the closure
    /// is destroyed. Copyable only because std::function demands it; nothing copies it.
    class Ticket {
    public:
        Ticket() = default;
        /// Engaged iff the plugin was admitted.
        [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(hold_); }

    private:
        friend class CollectorWorkers;
        explicit Ticket(std::shared_ptr<void> hold) noexcept : hold_(std::move(hold)) {}
        std::shared_ptr<void> hold_;
    };
    /// Admit a worker of `plugin`: an engaged ticket iff no worker of it is in flight. `self`
    /// must own this object; the ticket keeps it alive until the flag ends. Nothing is
    /// allocated between the flag being set and the ticket owning it.
    [[nodiscard]] static Ticket admit(std::shared_ptr<CollectorWorkers> self,
                                      std::string_view plugin);
    /// True and the plugin marked busy iff no worker of it is in flight (the primitive under
    /// `admit`; the barrier tests drive it directly).
    [[nodiscard]] bool try_begin(std::string_view plugin);
    /// Release a plugin (what a ticket's last copy does).
    void end(std::string_view plugin) noexcept;
    /// Plugins with a worker in flight now (callable from any thread).
    [[nodiscard]] std::size_t outstanding() const;

private:
    mutable std::mutex mu_;
    std::set<std::string, std::less<>> busy_;
};

/// The teardown barrier: wait up to `grace` for `workers` to reach zero. True when drained. When
/// not, `on_stuck(outstanding)` runs (the agent logs and hard-exits there: a plugin must never
/// be shut down or unloaded under a worker still inside it) and false is returned if it
/// returns. Polling, so there is no lock held while waiting.
YUZU_EXPORT bool drain_collector_workers(const CollectorWorkers& workers,
                                         std::chrono::milliseconds grace,
                                         const std::function<void(std::size_t)>& on_stuck);

/// One action's bounded call, as agents/shared/bounded_wait.hpp bounded_call_ex returns it.
/// The collector's only use of a detached worker goes through this seam so a test can drive the
/// Completed / TimedOut / Rejected outcomes without a real thread or a real wait.
using CollectorCallResult = yuzu::shared::BoundedCallResult<std::function<LocalDispatcher::Result()>>;
using CollectorRunner = std::function<CollectorCallResult(
    std::chrono::milliseconds, std::function<LocalDispatcher::Result()>)>;

/// One bounded single-flight call as it ended; what that means for a section is the caller's.
struct CollectorCall {
    enum class Outcome { not_loaded, busy, rejected, timed_out, completed };
    Outcome outcome{Outcome::not_loaded};
    LocalDispatcher::Result result; ///< completed only
    std::int64_t duration_ms{0};    ///< real-clock telemetry
};

/// The ONE bounded call the installed_software and device_ci sources make into a plugin: admit
/// `plugin` on `workers` (single-flight per plugin: a worker of any action of it that outlived its
/// limit is still inside it), run `action` on a detached worker under `limit`, and report how the
/// call ended. `desc == nullptr` is `not_loaded`. `params` are copied into the worker's closure,
/// which owns the key and value storage the dispatcher's C-string pairs point into. `runner`, when
/// set, replaces the real bounded call (a test seam).
[[nodiscard]] CollectorCall
bounded_collector_call(std::shared_ptr<CollectorWorkers> workers, std::string_view plugin,
                       const YuzuPluginDescriptor* desc, std::string_view action,
                       std::vector<std::pair<std::string, std::string>> params,
                       std::chrono::milliseconds limit, std::size_t capture_cap,
                       const CollectorRunner& runner);

} // namespace yuzu::agent
