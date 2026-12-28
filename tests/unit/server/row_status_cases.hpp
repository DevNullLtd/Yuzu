#pragma once

/// @file row_status_cases.hpp
/// One case table for the software row-status rule, run through the SQL (kRowStatusCaseSql) and
/// through its C++ twin (derive_status / derive_component_status), so the two cannot disagree.

#include <cstdint>
#include <optional>
#include <string_view>

namespace yuzu::test {

struct RowStatusCase {
    std::string_view facet;  ///< "components", or any installed-software facet
    std::string_view status; ///< software_facet_state.status
    bool enabled;
    std::string_view token;
    /// Seconds since the device's inventory_state.last_seen; nullopt = no state row.
    std::optional<std::int64_t> silent_s;
    std::string_view expected;
};

// 259140 = 71 h 59 min, 259260 = 72 h 1 min: a minute each side of the 72 h window.
inline constexpr RowStatusCase kRowStatusCases[] = {
    {"src.x", "full", true, "", 60, "current"},
    {"src.x", "delta", true, "", 60, "current"},
    {"src.x", "full", true, "x=part", 60, "current"},
    {"src.x", "full", true, "", 259140, "current"},
    {"src.x", "full", true, "", 259260, "unconfirmed"},
    {"src.x", "delta", true, "", 259260, "unconfirmed"},
    {"src.x", "full", true, "", std::nullopt, "unconfirmed"},
    {"src.x", "constrained", true, "", 60, "unconfirmed"},
    {"src.x", "disabled", true, "", 259260, "disabled"},
    {"src.x", "full", false, "", 60, "disabled"},
    {"src.x", "full", false, "", std::nullopt, "disabled"},
    {"components", "full", true, "", 60, "current"},
    {"components", "full", true, "native=part", 60, "unconfirmed"},
    {"components", "full", true, "", 259260, "unconfirmed"},
    {"components", "full", true, "", std::nullopt, "unconfirmed"},
    {"components", "full", false, "", 259260, "disabled"},
};

} // namespace yuzu::test
