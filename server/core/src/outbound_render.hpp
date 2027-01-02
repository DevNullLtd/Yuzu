#pragma once

/// @file outbound_render.hpp
/// The request renderer of the outbound REST engine (PR 1.1c-1): a request definition plus the
/// values of its variables become the bytes of one request, the path and query, the headers and
/// the JSON body. It is the first caller of the position encoders (outbound_encoders.hpp): every
/// variable goes through the encoder for the place it lands in, except an Integer or Boolean body
/// value, which is written as its canonical text (checked before rendering), and no variable
/// value or wire key can reach the method, a header name, a query name, a JSON key or the body's
/// structure.
///
/// Pure: no I/O, no clock, no store, no transport and no secret type. `render` holds no
/// credential: it checks the name of the auth header and copies it into the result, and the
/// credential injector (outbound_credential_injection.hpp) applies the credential. `render` does
/// not validate the definition (that is a load-time cost, validate_definition). On a definition
/// that was never validated it does not throw, and it refuses with `BadDefinition` what it cannot
/// render safely: a variable, header name or guarantee the template misuses, a bound on the
/// template itself, a wire key where validation would refuse one. It does not check what only
/// validation checks, such as the outcome rules, the extraction specs and whether the body holds
/// the wire key at its declared pointer.
///
/// What render() and canonical_variable_bytes() check about the values first (both do):
///   - every declared variable has a value (MissingVariable) and nothing else has one
///     (UnknownVariable);
///   - String: well-formed UTF-8, no NUL, at most min(max_len, kMaxStringVariableBytes) bytes;
///     Integer: canonical decimal only ("0" or "-?[1-9][0-9]*"), within int64 and min..max;
///     Boolean: exactly "true" or "false" (BadValue otherwise). Every value is text; the type is
///     the definition's.
///   - another control byte in a String value is refused where its position refuses it (a path
///     segment, a query value, a header value) and allowed in a JSON leaf, where it is escaped.
///
/// What render() builds:
///   - path: each segment is a pack constant used as is, a variable encoded as one path segment,
///     the wire key (a body-carried class A key or a class C key only), or the job reference
///     (`RenderInput::job_ref`) encoded as one path segment; then joined under `path_prefix`
///     (join_and_canonicalise). A constant that is "." or holds ".." is refused (Path): the join
///     alone would accept "..." and "a..b".
///   - query: `name=value` joined by "&" after a "?", in definition order, values percent-encoded;
///     no query, no "?". A key filter value (KeyFilter) is built as `field=<wire key>`
///     (build_equality_filter) and percent-encoded as one value, so the check request of a class C
///     mutation holds `name=field%3Dkey`. A key filter renders only in a query value of a read
///     with `matches`, and anywhere else it is BadDefinition. A job reference in a query value is
///     percent-encoded as one value. The path and query together are at most
///     kMaxPathAndQueryBytes.
///   - a job reference is a path segment or a query value only. A definition that has one needs
///     `RenderInput::job_ref` to pass is_job_reference, else BadServerValue, found where the part
///     is met. In a header value or a body it is BadDefinition. A definition without one ignores
///     `job_ref`.
///   - headers: in definition order, each value the concatenation of its parts. A variable part is
///     checked for control and non-ASCII bytes, then the WHOLE value is checked (control bytes,
///     non-ASCII bytes, a leading or trailing space) and held to kMaxHeaderValueBytes. An empty
///     value is allowed. A class A header carrier adds the wire key as one more header after them,
///     once; a class C mutation and a read with `matches` add no header.
///   - body: present exactly when the definition has a body template. A placeholder
///     {"$var":"<name>"} becomes a JSON string, number or boolean by the variable's type, and
///     {"$wire_key":true} becomes the wire key as a string, and {"$request_id":true} becomes
///     `RenderInput::request_id` as a string (BadServerValue when it is not a valid id); every
///     other part of the template is copied, except that a number is written in the canonical form
///     of the JSON library (1.10 becomes 1.1, 1e2 becomes 100.0). Keys are sorted and the text is
///     compact, so equal input gives equal bytes. The bound kMaxRequestBodyBytes is on the RENDERED
///     bytes: the writer counts as it goes and stops as soon as the count passes it. `content_type`
///     is set exactly when there is a body, and the headers never hold a Content-Type.
///   - the wire key is used only by a keyed definition: a class A or class C mutation, or a read
///     with `matches` (a GET read). It needs a valid key (is_wire_key), else BadWireKey. A class
///     C mutation carries the key in the body and may also carry it as one path segment, as a
///     body-carried class A key does; neither adds a header. A read with `matches` carries it in
///     its key filter only. Any other definition ignores `wire_key` and never writes it.
///   - the auth check never applies a credential: see AuthInjection.
///
/// Which fault wins when several apply: render runs these phases in order and returns the first
/// failure; inside a phase, the first failing part in template order wins. (1) Variables: declared
/// ones in declaration order, then undeclared names in name order. (2) The wire key. (3) The auth
/// check. (4) The path. (5) The query, then the size of path and query. (6) The headers, then the
/// carrier header. (7) The body, in the order the walk meets a problem. canonical_variable_bytes
/// runs phase 1 only.
///
/// Fault codes carry no text and no input byte. Neither function throws a JSON error; only an
/// allocation failure (`std::bad_alloc`) can escape.
///
/// The enum dispatches of this file, encode_for and content_type_of, are exhaustive switches with
/// no default: a new enumerator is a compiler warning (-Wswitch) and a failed static_assert on
/// its kRows table.

#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "outbound_registry.hpp"
#include "outbound_request_definition.hpp"

namespace yuzu::server::outbound {

/// Header names and values in the order they are sent: the shape the transport takes.
using HeaderList = std::vector<std::pair<std::string, std::string>>;

/// What a request needs to attach the connection's credential, and no more. `header_name` is
/// meaningful for ApiKeyHeader only (the header that carries the key) and is empty for None,
/// Basic and BearerStatic, which use the reserved Authorization header. It holds no secret: the
/// credential itself is never part of a definition, a render input or a result.
struct AuthInjection {
    AuthScheme scheme = AuthScheme::None;
    std::string header_name;
};

/// One rendered request. Holds no secret and no secret type.
struct RenderedRequest {
    HttpMethod method = HttpMethod::Get;
    std::string path_and_query; ///< starts with "/", no scheme or host
    HeaderList headers;         ///< no Content-Type, no auth header
    std::string body;           ///< empty when the definition has no body template
    std::string content_type;   ///< "application/json" with a body, otherwise empty
    AuthInjection auth;         ///< the input's `auth`, copied: nothing here applies it
};

/// The value of every variable, by name. Every value is text, whatever the variable's type.
using VariableValues = std::map<std::string, std::string, std::less<>>;

/// What render() needs besides the definition. Call-time only: it borrows the value map and the
/// two string views and must not outlive them or be stored.
struct RenderInput {
    std::string_view path_prefix; ///< the connection's path prefix ("" or "/" is the root)
    AuthInjection auth;
    const VariableValues& variables;
    std::string_view wire_key; ///< used only by a keyed definition (see the file comment)
    /// The id of the request being sent: the value of a {"$request_id":true} body leaf. Empty by
    /// default. A definition without that placeholder ignores it; one with it needs a valid
    /// wire-key-shaped value (is_wire_key) or render refuses with BadServerValue.
    std::string_view request_id{};
    /// The job reference the vendor returned, for a definition whose path or query holds a job
    /// reference part. Empty by default. A definition without that part ignores it; one with it
    /// needs a value that passes is_job_reference or render refuses with BadServerValue.
    std::string_view job_ref{};
};

/// Why a request was not rendered. `kCount` is the number of codes, not a code.
enum class RenderFault : std::uint8_t {
    UnknownVariable,     ///< a value for a name the definition does not declare
    MissingVariable,     ///< a declared variable has no value
    BadValue,            ///< a value is not valid for its variable's type and bounds
    Encode,              ///< a value is refused by the path, query or JSON encoder
    Path,                ///< the path is not a canonical path under the prefix
    PathAndQueryTooLong, ///< more than kMaxPathAndQueryBytes
    BadWireKey,          ///< a keyed definition (class A, class C, a probe read) has no valid key
    BodyTooLarge,        ///< the rendered body is over kMaxRequestBodyBytes
    HeaderValue,         ///< a header value is refused, or is over kMaxHeaderValueBytes
    AuthHeaderClash,     ///< the auth header is also a header of the request
    BadAuthHeader,  ///< auth header name: scheme takes none, or connection_header_allowed fails
    BadServerValue, ///< the request id or the job reference is empty or not valid
    BadDefinition,  ///< the definition cannot be rendered as written (not validated)
    Unimplemented,  ///< an enumerator with no case (the sweep tests catch this)
    kCount,
};

/// Stable snake_case name of a fault, for logs and metrics labels. "unknown" for kCount and for
/// any value outside the enum.
[[nodiscard]] constexpr std::string_view render_fault_name(RenderFault f) noexcept {
    switch (f) {
    case RenderFault::UnknownVariable:
        return "unknown_variable";
    case RenderFault::MissingVariable:
        return "missing_variable";
    case RenderFault::BadValue:
        return "bad_value";
    case RenderFault::Encode:
        return "encode";
    case RenderFault::Path:
        return "path";
    case RenderFault::PathAndQueryTooLong:
        return "path_and_query_too_long";
    case RenderFault::BadWireKey:
        return "bad_wire_key";
    case RenderFault::BodyTooLarge:
        return "body_too_large";
    case RenderFault::HeaderValue:
        return "header_value";
    case RenderFault::AuthHeaderClash:
        return "auth_header_clash";
    case RenderFault::BadAuthHeader:
        return "bad_auth_header";
    case RenderFault::BadServerValue:
        return "bad_server_value";
    case RenderFault::BadDefinition:
        return "bad_definition";
    case RenderFault::Unimplemented:
        return "unimplemented";
    case RenderFault::kCount:
        break;
    }
    return "unknown";
}

/// The content type of a body encoding: "application/json". Empty for kCount and for any value
/// outside the enum.
[[nodiscard]] constexpr std::string_view content_type_of(BodyEncoding encoding) noexcept {
    switch (encoding) {
    case BodyEncoding::Json:
        return "application/json";
    case BodyEncoding::kCount:
        break;
    }
    return "";
}

/// Renders `def` with the values in `in`. See the file comment for the rules and the order the
/// faults are found in.
[[nodiscard]] std::expected<RenderedRequest, RenderFault> render(const RequestDefinition& def,
                                                                 const RenderInput& in);

/// The bytes a later step hashes to bind a request to its variables: the value checks of render
/// (phase 1), then for each variable in name order `u32be(len) name`, `u32be(len) type-name`
/// (`name(VariableType)`, such as "string") and `u32be(len) value`. The wire key, the auth, the
/// definition id and the registry version are not in it.
[[nodiscard]] std::expected<std::string, RenderFault>
canonical_variable_bytes(const RequestDefinition& def, const VariableValues& values);

/// The values `canonical_variable_bytes` wrote into `bytes`, or nullopt when `bytes` is not exactly
/// a whole number of (name, type name, value) triples, each field a u32 big-endian length and that
/// many bytes, with names in strictly increasing order (so no name twice). The type names are read
/// and dropped: `render` checks every value against the definition again. Pure.
[[nodiscard]] std::optional<VariableValues> decode_canonical_variables(std::string_view bytes);

/// The encoder dispatch render() goes through, public so a test can sweep every position.
/// PathSegment: one percent-encoded path segment (encode_path_segment). QueryValue: a
/// percent-encoded query value (encode_query_value). HeaderValue: the text as is, when it holds
/// no control byte and no byte of 0x80 or above (the edge-space rule belongs to the whole value,
/// not to a part). JsonValue: the text as a JSON string literal with its quotes and escapes; text
/// that is not UTF-8, or holds NUL, is refused. A refusal is `Encode`; a position outside the
/// enum is `Unimplemented`.
[[nodiscard]] std::expected<std::string, RenderFault> encode_for(EncoderPosition position,
                                                                 std::string_view text);

// --- contract rows ---------------------------------------------------------------------------
// One table per enum that render() dispatches on. rows_complete proves each enumerator has a row
// at compile time; the two tests named in each row exercise every enumerator through the real
// dispatch; the seam lexical gate checks each title is a real test case.

inline constexpr ContractRow kRowsEncoderPosition[] = {
    {static_cast<std::uint8_t>(EncoderPosition::PathSegment),
     "T-SWEEP encoder position: every position encodes",
     "T-POS encoder position: refusals per position"},
    {static_cast<std::uint8_t>(EncoderPosition::QueryValue),
     "T-SWEEP encoder position: every position encodes",
     "T-POS encoder position: refusals per position"},
    {static_cast<std::uint8_t>(EncoderPosition::HeaderValue),
     "T-SWEEP encoder position: every position encodes",
     "T-POS encoder position: refusals per position"},
    {static_cast<std::uint8_t>(EncoderPosition::JsonValue),
     "T-SWEEP encoder position: every position encodes",
     "T-POS encoder position: refusals per position"},
};
static_assert(rows_complete<EncoderPosition>(kRowsEncoderPosition));

inline constexpr ContractRow kRowsBodyEncoding[] = {
    {static_cast<std::uint8_t>(BodyEncoding::Json),
     "T-SWEEP body encoding: every encoding sets its content type",
     "T-ENC body encoding: no body, no content type"},
};
static_assert(rows_complete<BodyEncoding>(kRowsBodyEncoding));

} // namespace yuzu::server::outbound
