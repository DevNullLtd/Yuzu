#pragma once

/**
 * bounded_run.hpp -- the shell every agent-core bounded read (the Windows win_*.cpp reads, the macOS and
 * Linux session and keychain reads) puts around detail::bounded_single_flight, and the one page loop the
 * Windows Net* enumerations share. Internal to agent-core. Portable, with no Windows type, so both are
 * tested on every OS.
 */

#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <spdlog/spdlog.h>

#include <yuzu/agent/bounded_single_flight.hpp>

namespace yuzu::agent::bounded_run {

/// A slot that is never destroyed, so an abandoned worker's release never touches a destroyed
/// mutex. For a namespace-scope reference, one per read.
inline SingleFlightSlot& new_slot() {
    return *new SingleFlightSlot;
}

/// errno of a call that failed or answered short; EIO when it set none.
inline int failed_errno() noexcept {
    return errno != 0 ? errno : EIO;
}

/// The line a read writes when it returns after its caller gave up on it, so an operator can tell
/// a read that stayed blocked from one that has recovered. It runs on the worker, which outlives
/// the caller's frame: the name is owned by value, and the line carries only the name and the
/// elapsed time, never a path, a handle or an id.
struct LateReturnLog {
    std::string what;
    std::chrono::steady_clock::time_point began;
    void operator()() const noexcept {
        try {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - began);
            spdlog::info("{}: the abandoned read returned after {} ms", what, elapsed.count());
        } catch (...) { // a failed log line is not worth the worker's end
        }
    }
};

/// The setup of a bounded call, run on the calling thread before any worker starts (ADR-3008 D2: a call
/// whose setup cannot be made is Rejected). Returns what `make()` returned, or nullopt when it threw
/// (std::bad_alloc included), so the caller answers Rejected instead of letting the exception out.
template <typename Make>
[[nodiscard]] auto contained_setup(Make&& make) noexcept -> std::optional<std::invoke_result_t<Make&>> {
    try {
        return std::optional<std::invoke_result_t<Make&>>(make());
    } catch (...) {
        return std::nullopt;
    }
}

/// One bounded read through `slot`; `wait` says what a call does while a healthy read is in
/// flight. Returns what `fn` returned, or a default Result if it did not complete; Result::status
/// says which. `what` names the read in the log. The late-return log's own copy of `what` is part of
/// the setup: if it cannot be made the call is Rejected, no slot is taken and `fn` never runs.
template <typename Result, typename Fn>
Result run_bounded_read(SingleFlightSlot& slot, std::chrono::milliseconds deadline, SlotWait wait,
                        std::string_view what, Fn fn) {
    auto log = contained_setup([what] {
        return LateReturnLog{std::string(what), std::chrono::steady_clock::now()};
    });
    BoundedFlight<std::invoke_result_t<Fn&>> flight;
    if (log)
        flight = ::yuzu::agent::detail::bounded_single_flight(slot, deadline, wait, std::move(fn),
                                                              /*give_up=*/nullptr, std::move(*log));
    else
        flight.status = BoundedStatus::Rejected;
    Result out = flight.value ? std::move(*flight.value) : Result{};
    out.status = flight.status;
    switch (flight.status) {
    case BoundedStatus::Completed:
        break;
    case BoundedStatus::TimedOut:
        if (flight.threw)
            spdlog::warn("{}: the read threw", what);
        else
            spdlog::warn("{}: no answer (deadline {} ms)", what, deadline.count());
        break;
    case BoundedStatus::Busy:
    case BoundedStatus::Abandoned:
        spdlog::debug("{}: no answer ({})", what, bounded_cause(flight.status));
        break;
    case BoundedStatus::Rejected:
        spdlog::warn(
            "{}: read not started (refused by the outstanding-call ceiling or thread setup)", what);
        break;
    }
    return out;
}

/// run_bounded_read that waits, inside `deadline`, for a healthy read already in flight.
template <typename Result, typename Fn>
Result run_bounded_read(SingleFlightSlot& slot, std::chrono::milliseconds deadline,
                        std::string_view what, Fn fn) {
    return run_bounded_read<Result>(slot, deadline, SlotWait::within_deadline, what, std::move(fn));
}

/// What one call of a paged Net* enumeration (NetSessionEnum, NetUserEnum,
/// NetLocalGroupGetMembers) answered.
template <typename T> struct NetPage {
    std::uint32_t status = 0;    ///< the call's NET_API_STATUS
    std::uint32_t raw_count = 0; ///< entries the call read, including any not copied to `entries`
    std::vector<T> entries;
};

/// Every page of one enumeration.
template <typename T> struct Drained {
    std::uint32_t nerr = 0;   ///< status of a failed call, else 0; never 234 (ERROR_MORE_DATA)
    bool truncated = false;   ///< cut: the entry past the cap, or a more-data page that fills it
    bool no_progress = false; ///< the pages stopped advancing, or reached kMaxNetPages
    std::vector<T> items;
};

/// Far more pages than a real result set needs.
inline constexpr unsigned kMaxNetPages = 4096;

/// Calls `next_page()`, which returns a NetPage<T>, until a page answers status 0. The drain ends
/// early, keeping the entries already taken, at a failed page (nerr), at the entry past the cap,
/// or a more-data page that fills it (truncated; the cap is `max_entries`), and at an
/// ERROR_MORE_DATA page that read nothing or is the kMaxNetPages-th (no_progress), so a provider
/// that always has more cannot spin an abandoned worker for ever.
template <typename T, typename PageFn>
Drained<T> drain_net_pages(std::size_t max_entries, PageFn next_page) {
    constexpr std::uint32_t kMoreData = 234; // ERROR_MORE_DATA
    Drained<T> out;
    for (unsigned pages = 1;; ++pages) {
        NetPage<T> page = next_page();
        if (page.status != 0 && page.status != kMoreData) {
            out.nerr = page.status;
            return out;
        }
        for (T& entry : page.entries) {
            if (out.items.size() >= max_entries) {
                out.truncated = true;
                return out;
            }
            out.items.push_back(std::move(entry));
        }
        if (page.status == 0)
            return out;
        if (out.items.size() >= max_entries) { // full, and more to come: no further call
            out.truncated = true;
            return out;
        }
        if (page.raw_count == 0 || pages >= kMaxNetPages) {
            out.no_progress = true;
            return out;
        }
    }
}

} // namespace yuzu::agent::bounded_run
