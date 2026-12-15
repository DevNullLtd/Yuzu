// cert_budget_shims.hpp -- test-only forms of the certificate parsers that build their own read budget.
//
// The production parsers take the `Budget&` the slice driver built for the file (cert_budget.hpp). A test that parses
// one buffer, with no driver in the way, gets the same budget here: the production limits, no clock and an optional stop.
// Production text never includes this header.
#pragma once

#include "certificates_scan.hpp"

#include <cert_budget.hpp>

#include <functional>
#include <string>
#include <string_view>

namespace yuzu::certificates_scan {

/// One file with a fresh production budget that asks `stop` before every derivation.
[[nodiscard]] inline certificates_discover::ParsedFile parse_scan_file(const std::string& name, std::string_view bytes,
                                                                       const std::function<bool()>& stop = {},
                                                                       const char* operator_password = nullptr) {
    auto budget = ::yuzu::shared::cert::production_budget({}, stop);
    yuzu::shared::SecretBytes scratch;
    return parse_scan_file(name, bytes, budget, scratch, operator_password);
}

} // namespace yuzu::certificates_scan
