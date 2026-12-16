#pragma once

/// @file outbound_sweep_support.hpp
/// Test support for the outbound REST engine's contract-row sweeps (PR 1.1c-1). Test code only.
///
/// A sweep calls one dispatch (a function that switches on an enum) once for every enumerator of
/// that enum, from 0 up to kCount - 1, and reports which enumerators the dispatch did not handle.
/// Every `T-SWEEP` case of the renderer and the Retry-After reader uses `sweep_failures`;
/// test_outbound_render.cpp holds the case that shows it reports an enumerator a dispatch leaves
/// out.

#include <cstddef>
#include <vector>

namespace yuzu::server::outbound::test {

/// The enumerators of E, as numbers, for which `works(enumerator)` returned false. Empty when the
/// dispatch handled every enumerator from 0 up to but not including kCount.
template <class E, class Fn> [[nodiscard]] std::vector<std::size_t> sweep_failures(Fn&& works) {
    std::vector<std::size_t> failed;
    for (std::size_t i = 0; i < static_cast<std::size_t>(E::kCount); ++i) {
        if (!works(static_cast<E>(i)))
            failed.push_back(i);
    }
    return failed;
}

} // namespace yuzu::server::outbound::test
