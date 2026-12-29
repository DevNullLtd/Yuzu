#pragma once

/// @file outbound_strict_json.hpp
///
/// The ONE strict JSON parser of the outbound REST engine (PR 1.1, gold plan section 6.3). Every
/// caller must parse every vendor response body and every pack-supplied JSON document here, never
/// with a bare `nlohmann::json::parse` and never with `json_extract.hpp` (which swallows errors).
/// The response evaluator (outbound_outcome_rules.hpp) parses every response body it reads here,
/// and the pack loader (outbound_pack.hpp) every pack. The seam lexical gate
/// (tests/test_outbound_seam_lexical.py, check 11) refuses `json::parse(` and `sax_parse(` in any
/// other server/core/src/outbound_* file; it does not look for `json_extract.hpp` or at files
/// outside that prefix.
///
/// Why a parser of its own: `nlohmann::json::parse` keeps the LAST value of a duplicate key, so
/// `{"status":"failed","status":"ok"}` reads as success, and two readers that disagree on which
/// duplicate wins see two different documents. Strict parsing refuses the document instead. It
/// also refuses what the outbound engine must never act on silently: text over the byte cap, a
/// tree too wide or too deep to build safely, bytes that are not UTF-8, an integer too large to
/// hold exactly, and anything after the one top-level value.
///
/// Checks run in this order, the cheap raw-text ones first so a hostile body never becomes a tree:
///   1. byte cap (`TooLarge`)
///   2. structural value count, `json_exceeds_value_count` (`TooManyValues`)
///   3. nesting depth, `mcp::json_exceeds_depth` (`TooDeep`)
///   4. UTF-8 well-formedness of every byte, and pairing of every `\u` surrogate escape inside a
///      string (`NotUtf8`); a raw NUL byte (0x00) anywhere in the text, and an escaped NUL
///      (\u0000) in a string, are refused (`Malformed`, unless step 4 also finds a bad sequence,
///      which is `NotUtf8`).
///      On text that is not valid JSON the scan can lose track of where a string starts, and an
///      unpaired surrogate escape is then refused by step 5 as `Malformed`.
///   A leading byte-order mark is refused (`Malformed`) after step 4 and before step 5.
///   5. one SAX pass (`nlohmann::json::sax_parse`, strict) that refuses a duplicate key at any
///      depth (`DuplicateKey`), re-checks the depth (`TooDeep`), and builds the tree; everything
///      else it refuses is `Malformed`, including empty input, comments, a trailing comma,
///      trailing garbage, a non-finite number and an integer outside 64 bits.
///
/// Number policy: an integer is held exactly as int64 or uint64. An integer literal outside both
/// ranges is refused (`Malformed`) rather than rounded to a double, because a vendor reference or
/// count read back with a changed value is worse than a refused response. A number with a
/// fraction or exponent is held as a double; one that overflows a double is refused (`Malformed`).

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string_view>

namespace yuzu::server::outbound {

/// Deepest nesting accepted, counted the way `mcp::json_exceeds_depth` counts: the outermost
/// array or object is depth 1, so 32 nested containers parse and 33 are refused. The same value
/// as `mcp::kMcpMaxJsonDepth` (pinned by a static_assert in the .cpp), so this parser and
/// `mcp::json_exceeds_depth` refuse the same depth. A vendor response is shallow (a typical
/// single-record API response is three levels), so 32 is headroom, not a fit.
inline constexpr int kMaxJsonDepth = 32;

/// Most structural values a document may hold, as counted by `json_exceeds_value_count` (one per
/// `[`, `{` and `,` outside string literals, an upper bound on the values after the first).
///
/// Why 100,000: a size cap does not bound the tree (measured: nlohmann builds 30 to 100 bytes a
/// value, so `[],[],...` grows 16 to 27 times its size). At the 1 MiB response cap a hostile body
/// reaches about 350,000 values and a tree of about 35 MiB; 100,000 caps a tree at about 10 MiB.
/// A legitimate response sits far below it: a list of 1,000 records of 40 fields is about 41,000.
/// The value equals `kJsonValuesDefault` (body_cap_policy.hpp), the server's budget for inbound
/// JSON with no tighter contract, so inbound and outbound refuse at the same width.
inline constexpr std::size_t kMaxJsonValues = 100'000;

/// Why a document was refused. `kCount` is the number of faults, not a fault.
enum class JsonFault : std::uint8_t {
    TooLarge,      ///< more bytes than the caller's cap
    TooManyValues, ///< more than kMaxJsonValues structural values
    TooDeep,       ///< nested deeper than kMaxJsonDepth
    DuplicateKey,  ///< one object holds the same key twice (compared after escapes are decoded)
    NotUtf8,       ///< a byte sequence that is not UTF-8, or an unpaired \u surrogate escape
    Malformed,     ///< anything else that is not exactly one well-formed JSON value
    kCount,
};

/// Stable snake_case name of a fault, for logs and metrics labels. "unknown" for kCount.
[[nodiscard]] std::string_view json_fault_name(JsonFault fault) noexcept;

/// Parse `body` as exactly one JSON value under every rule in the file comment. `max_bytes` is
/// the caller's cap (for example the response body cap); a body of exactly `max_bytes` bytes is
/// accepted. Never throws a JSON error: every refusal is a `JsonFault`. Only an allocation
/// failure (`std::bad_alloc`) can escape.
[[nodiscard]] std::expected<nlohmann::json, JsonFault> parse_strict(std::string_view body,
                                                                    std::size_t max_bytes);

/// Zeroes the bytes of every string value of `tree`, at any depth, with `yuzu::secure_zero`, and
/// leaves each of them empty. Object keys are not zeroed. The tree keeps its shape. For a document
/// that may hold a secret; parse_strict calls it on the partial tree of a document it refuses.
void zero_strings(nlohmann::json& tree) noexcept;

/// The value at `ptr` in `doc`, or nullptr when there is none: a missing key, an array index
/// that is out of range or not a canonical RFC 6901 index ("0" or no leading zero), the "-"
/// token, or a path that steps into a scalar. The root pointer returns `&doc`. Only an allocation
/// failure throws (`std::bad_alloc`); it is never reported as "none". A
/// malformed pointer string is refused earlier, by `json::json_pointer`'s own constructor, which
/// is the caller's to handle. The returned pointer lives as long as `doc` is unmodified.
[[nodiscard]] const nlohmann::json* pointer_get(const nlohmann::json& doc,
                                                const nlohmann::json::json_pointer& ptr);

} // namespace yuzu::server::outbound
