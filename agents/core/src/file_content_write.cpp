/**
 * file_content_write.cpp -- write_file_content() (yuzu/agent/file_content_write.hpp): the bounded shell, with its
 * own single-flight slot, around one write. The worker runs entirely on the agent-core thread: it owns the
 * request and every descriptor or handle it opens, and returns copied data only.
 */

#include <yuzu/agent/file_content_write.hpp>

#include "win_bounded_run.hpp"

#include <spdlog/spdlog.h>

#include <atomic>
#include <utility>

namespace yuzu::agent {

namespace {

// Process-wide: one write in flight.
SingleFlightSlot& g_write_slot = win::detail::new_slot();

std::atomic<detail::FileWriteFn> g_test_write{nullptr};
std::atomic<void (*)()> g_test_setup{nullptr};

[[nodiscard]] FileWrite write_os(const FileWriteRequest&, std::chrono::steady_clock::time_point) {
    FileWrite out;
    out.outcome = yuzu::shared::WriteOutcome::unsupported;
    return out;
}

} // namespace

namespace detail {

void set_file_write_for_test(FileWriteFn fn, bool enable) noexcept {
    g_test_write.store(enable ? fn : nullptr);
}

void set_file_write_setup_for_test(void (*setup)()) noexcept {
    g_test_setup.store(setup);
}

} // namespace detail

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

FileWrite write_file_content(FileWriteRequest request, std::chrono::milliseconds deadline) {
    // On the calling thread, contained (ADR-3008 D2): a setup that throws is Rejected and starts no worker.
    auto worker = win::detail::contained_setup([&request, deadline] {
        if (const auto hook = g_test_setup.load())
            hook();
        const auto stop_at = std::chrono::steady_clock::now() + deadline * 3 / 4;
        // By value only: after the caller returns, the worker touches nothing but its own copies and the slot.
        return [q = std::move(request), stop_at, fn = g_test_write.load()] {
            return fn ? fn(q, stop_at) : write_os(q, stop_at);
        };
    });
    if (!worker)
        return {};
    auto flight = detail::bounded_single_flight(g_write_slot, deadline, SlotWait::none, std::move(*worker));
    FileWrite out = flight.value ? std::move(*flight.value) : FileWrite{};
    out.status = flight.status;
    if (flight.status == BoundedStatus::TimedOut) // never the path or the bytes
        spdlog::warn("file_write: no answer (deadline {} ms)", deadline.count());
    return out;
}

} // namespace yuzu::agent
