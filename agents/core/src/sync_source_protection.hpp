#pragma once

/// @file sync_source_protection.hpp
/// The `protection` daily-sync source (ADR-0016): endpoint protection and disk encryption state,
/// read from the `antivirus` (`products`, `status`) and `bitlocker` (`state`) plugins and stored
/// by the server in `ProtectionStore`. The rows a plugin may answer with are the row schema v1 in
/// agents/shared/protection_row_schema.hpp; this file turns one plugin answer into one section of
/// the report and the three sections into the report blob.
///
/// A section is `{level, reason, rows}`. Rows travel only at level `ok`, so a section that could
/// not be read in full is status-only and the server keeps the rows it already holds.

#include <protection_row_schema.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// One section of the report. `rows` holds validated field vectors (av_product: name, state;
/// av_status: realtime, definitions date or `-`; encryption: volume, state, method) and is empty
/// at every level but `ok`. `reason` is empty when there is none.
struct ProtectionSection {
    std::string level{"unavailable"};
    std::string reason;
    std::vector<std::vector<std::string>> rows;
};

/// Parse one plugin answer (`text`, the captured output of `action`) into the schema rows of
/// `section`. The answer must carry exactly one `status|<action>|...` row: none or two give
/// `unavailable|agent:no_status_row`, an unknown level `unavailable|agent:bad_status`; a
/// `constrained` or `unsupported` row gives a status-only section carrying the row's tokens; only
/// `supported` reads the rows. A row out of vocabulary or shape, a key seen twice and a second
/// av_status row are dropped and the section becomes `unavailable|agent:rows_dropped=<n>`; more
/// rows than the section's cap gives `unavailable|agent:row_cap`. Rows of any other kind are not
/// part of the schema and are skipped. Pure.
YUZU_EXPORT ProtectionSection parse_protection_rows(std::string_view section,
                                                     std::string_view action,
                                                     std::string_view text);

} // namespace yuzu::agent
