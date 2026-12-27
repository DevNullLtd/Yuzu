#pragma once

/**
 * cert_page_budget.hpp -- the one rule for how much a page of a certificate store or keychain holds (ADR-3010 D8).
 *
 * The Windows reader (win_cert_store_read.hpp) and the macOS reader (keychain_read.hpp) page a store by identity: the page
 * is the certificates whose ids are the smallest above the floor, whole runs of one id only (identical certificates are
 * never split across pages). Both ask THIS function whether the page goes on to hold the next run, so the two answer one
 * way.
 *
 * WHAT A PAGE IS CHARGED. Every byte the page holds: the window of each certificate it carries (the whole object up to 4
 * MiB, one piece of an object over it) and every property value it copied (a Windows property, a keychain label, a
 * trust-settings constraint text). A property value is never cut to fit: the budget decides whether a RUN is held, and a
 * run held is held with all its values.
 *
 * WHAT IT HOLDS. A run is held when it fits the budget with the runs the page already holds. A page that holds nothing yet
 * holds a run of one item whatever it weighs, so a page carries at least one item when one exists above the floor; a page
 * that holds nothing yet does NOT hold a run of several that does not fit, nor does any later page: the caller answers an
 * empty page with `more` set, which the plugin reports as duplicate_run_over_page. The copies a reader holds while it builds
 * a page are therefore at most the budget, or the page's first item when that alone is more, and one place beyond it (the
 * item whose copy found a run over).
 */

#include <cstddef>
#include <cstdint>

namespace yuzu::agent {

/// What a page holds so far: its items and the bytes they carry (windows and property values).
struct PageHold {
    std::size_t items = 0;
    std::uint64_t bytes = 0;
};

/// Whether a page holding `held` goes on to hold a run of `run_items` items that carry `run_bytes` together, under
/// `budget` bytes. Pure.
[[nodiscard]] constexpr bool page_run_held(const PageHold& held, std::size_t run_items, std::uint64_t run_bytes,
                                           std::uint64_t budget) noexcept {
    if (held.items == 0 && run_items == 1) // a page always carries the first item, however much it weighs
        return true;
    return run_bytes <= budget && held.bytes <= budget - run_bytes;
}

} // namespace yuzu::agent
