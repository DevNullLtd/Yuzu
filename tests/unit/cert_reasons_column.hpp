/**
 * cert_reasons_column.hpp -- checks the reasons column of a certificates `coverage` row, as
 * CoverageTally::reasons() writes it: `-`, or up to kMaxTallyReasons known reasons joined by commas, each followed
 * by `*<count>` when the source met it more than once, then `more_reasons` when the list was cut.
 */
#pragma once

#include <cert_coverage.hpp>

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace yuzu::test {

[[nodiscard]] inline bool is_reasons_column(std::string_view column) {
    namespace sc = yuzu::shared::cert;
    if (column == "-")
        return true;
    for (std::size_t named = 1;; ++named) {
        const auto comma = column.find(',');
        const bool last = comma == std::string_view::npos;
        std::string_view token = column.substr(0, comma);
        if (token == sc::kMoreReasons)
            return last && named == sc::CoverageTally::kMaxTallyReasons + 1; // only when the list is full
        if (const auto star = token.find('*'); star != std::string_view::npos) {
            const auto count = token.substr(star + 1);
            // a count is written only from 2 up
            if (count.empty() || count[0] == '0' || count == "1" ||
                !std::ranges::all_of(count, [](char c) { return c >= '0' && c <= '9'; }))
                return false;
            token = token.substr(0, star);
        }
        if (!sc::is_reason(token) || named > sc::CoverageTally::kMaxTallyReasons)
            return false;
        if (last)
            return true;
        column.remove_prefix(comma + 1);
    }
}

} // namespace yuzu::test
