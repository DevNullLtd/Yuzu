/**
 * hardware_estate_legs.hpp -- the `Kind` enum and string conversions for the five
 * hardware-estate actions (`chassis`, `baseboard`, `swap`, `machine_id`, `model_name`), shared by
 * hardware_plugin.cpp's dispatch.
 *
 * Windows reads these actions in hardware_estate_win.cpp and Linux in hardware_estate_linux.cpp.
 * macOS reads `swap` and `model_name` and answers the other three `unsupported`, naming the absent
 * source
 * (hardware_macos_estate.hpp). The plugin builds for those three OSes only: the dispatch in
 * hardware_plugin.cpp refuses to compile on any other. The per-OS mechanism lives in the descriptor
 * table. A leg adds its own TU and reuses the row formatters in hardware_estate_parsers.hpp.
 *
 * ROW SCHEMAS the legs emit (fixed-width, "-" for an absent value; every untrusted field
 * goes through yuzu::util::safe_output_field); the columns are declared in
 * content/definitions/hardware.yaml:
 *
 *   chassis|<type>|<serial>|<asset_tag>|<source>
 *   baseboard|<vendor>|<product>|<serial>|<source>
 *   swap|<device>|<total_mb>|<used_mb>|<source>
 *   machine_id|<hash_hex>|<algorithm>|<source>
 *   model_name|<name>|<source>
 *
 * `machine_id` carries a KEYED HASH only -- the raw id never leaves the host.
 */
#pragma once

#include <optional>
#include <string_view>

namespace yuzu::hardware::estate {

enum class Kind { chassis, baseboard, swap, machine_id, model_name };

[[nodiscard]] constexpr std::string_view kind_name(Kind k) noexcept {
    switch (k) {
    case Kind::chassis:    return "chassis";
    case Kind::baseboard:  return "baseboard";
    case Kind::swap:       return "swap";
    case Kind::machine_id: return "machine_id";
    case Kind::model_name: return "model_name";
    }
    return "chassis";
}

/// nullopt for any other action, so the caller can tell "not an estate action" from a kind.
[[nodiscard]] constexpr std::optional<Kind> parse_kind(std::string_view action) noexcept {
    if (action == "chassis") return Kind::chassis;
    if (action == "baseboard") return Kind::baseboard;
    if (action == "swap") return Kind::swap;
    if (action == "machine_id") return Kind::machine_id;
    if (action == "model_name") return Kind::model_name;
    return std::nullopt;
}

} // namespace yuzu::hardware::estate
