#pragma once

/// @file outbound_replay_preview.hpp
/// The preview of the next send of a request (PR 2.4): what the sender would put on the wire for a
/// `dead` or `needs_resolution` request if an operator replayed or sent it again, shown before the
/// operator decides. Pure: no store, no clock, no transport call and no credential. The one call,
/// `build_preview`, runs these checks on the stored row, in this order: the payload is still held,
/// the connection exists, the connection allows the definition, the definition and its pack are
/// shipped, the pack digest is unchanged, the connection is valid with only this definition, the
/// stored variables decode, the wire key of the NEXT generation derives, and the request renders
/// and prepares with `https` and the connection's host and port. The connection's pause flag is
/// reported, not refused. For these steps the order is the sender's, with three differences. The
/// payload check is the preview's own and comes first: the sender has no such step (a request with
/// no variables ends there as a render fault). The sender refuses a wire key that does not derive
/// before it refuses variables that do not decode, the preview the other way round, so a request
/// that fails both is refused with a different name. And the preview refuses a generation that
/// cannot be raised, which the sender has no step for.
///
/// The sender runs more before a send, and the preview does not: the submitter's
/// re-authorisation (a federated or no-longer-permitted submitter, an authority that cannot be
/// asked), the connection's spacing, the circuit breaker, quota admission, opening the
/// credential, the fence and the transport. A preview that passes can therefore still be refused
/// or held when the sender runs.
///
/// Nothing here opens a credential. The header that would carry one is listed by name with the
/// value `[credential]`, never a real value.
///
/// MASKING. A variable whose data class is personal is never shown. The request is rendered twice:
/// once with the stored values, only to prove that the sender's render and prepare steps would
/// accept it (refusal parity); that render's bytes are dropped inside the proof and never leave
/// it. The request that is shown is rendered a second time with every personal variable replaced
/// by a stand-in of its type: `[personal]` for a string, `0` for an integer, `false` for a
/// boolean. A stand-in that the variable's own bounds refuse (a string bound under 10 bytes, an
/// integer range that excludes 0) makes that second render fail; the preview then sets
/// `body_shown` false, leaves the body empty and shows the method and the host only. It does not
/// rely on the definition rules that keep a personal variable out of the path and query. The
/// credential header is listed in that case too: it comes from the connection alone.
///
/// THE TOKEN. `preview_token` binds a confirmation to everything the render depends on without
/// hashing a rendered value: the request id, the attempt number, the next generation, the payload
/// digest (which covers the variables), the pack digest stored with the request and the
/// connection's id and revision.
/// The caller recomputes it from the row and the connection as they are when it checks.
///
/// `PreviewInput` borrows its record, connection and catalogue: it is built, passed to
/// `build_preview` and dropped by the caller in one call, never stored.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_connection.hpp"
#include "outbound_registry.hpp"
#include "outbound_request.hpp"

namespace yuzu::server::outbound {

/// The first field of every preview token: the token's version and domain.
inline constexpr std::string_view kPreviewTokenDomain = "yuzu-outbound-preview-v1";

/// The length of a preview token, in hex digits. The one place the length is spelled: the token
/// builder, the service and the routes all use it.
inline constexpr std::size_t kPreviewTokenBytes = 32;

/// True for text with the shape of a preview token: exactly kPreviewTokenBytes lower-case hex
/// digits. A token of another shape is refused before it is compared with the one the service
/// computes.
[[nodiscard]] constexpr bool valid_preview_token(std::string_view token) noexcept {
    if (token.size() != kPreviewTokenBytes)
        return false;
    for (const char c : token) {
        const bool digit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!digit)
            return false;
    }
    return true;
}

/// Why a request cannot be previewed, which is also why its next send would be refused. The
/// names (preview_refusal_name) are the sender's refusal names, except `payload_expired`, which the
/// sender has no name for (see the file comment). `ConnectionPaused` is never returned by
/// build_preview, and no other code returns it: a paused connection is reported in
/// `ReplayPreview::paused` and the request waits like any queued one. The enumerator keeps the
/// list in step with the sender's refusal names. `kCount` is the number of codes, not a code.
enum class PreviewRefusal : std::uint8_t {
    PayloadExpired,       ///< the variables are gone (the payload was dropped)
    ConnectionRemoved,    ///< the connection no longer exists
    ConnectionPaused,     ///< see above
    DefinitionNotAllowed, ///< the connection no longer allows this definition
    DefinitionNotShipped, ///< the pack or the definition is no longer shipped
    PackChanged,          ///< the pack's bytes differ from the ones the request was made against
    ConnectionInvalid,    ///< the connection fails validation for this definition
    RenderFault,          ///< the stored variables or the template do not render
    PrepareFailed,        ///< the rendered request cannot be made into a prepared one
    kCount,
};

/// Stable snake_case name of a refusal. "unknown" for kCount and for any value outside the enum.
[[nodiscard]] constexpr std::string_view preview_refusal_name(PreviewRefusal r) noexcept {
    return NameTable<PreviewRefusal, 9>{
        {"payload_expired", "connection_removed", "connection_paused", "definition_not_allowed",
         "definition_not_shipped", "pack_changed", "connection_invalid", "render_fault",
         "prepare_failed"}}(r);
}

/// What the preview is built from. All members are borrowed; see the file comment.
struct PreviewInput {
    const RequestRecord& record;  ///< read WITH its variables
    const Connection* connection; ///< nullptr: the connection was removed
    const DefinitionCatalogue& catalogue;
    /// True when the store says the payload was dropped. A record whose variables are absent is
    /// treated the same way, whatever this says.
    bool payload_dropped = false;
};

/// One header of the previewed request. The credential header carries the value `[credential]`
/// and `credential` true; no other header is ever marked.
struct PreviewHeader {
    std::string name;
    std::string value;
    bool credential = false;
};

/// What the next send would be, with personal values masked.
struct ReplayPreview {
    std::string request_id;
    RequestState state = RequestState::Dead;
    std::int32_t next_generation = 0; ///< the generation the next send would carry
    /// The definition's guarantee class. A read, or a mutation declared repeat-safe, has none and
    /// reports `None`.
    GuaranteeClass guarantee = GuaranteeClass::None;
    std::string method;                 ///< upper case; "GET", "POST" and so on
    std::string url;                    ///< "https://" + host and port + path and query
    std::vector<PreviewHeader> headers; ///< in send order; the credential header, if any, last
    std::string content_type;           ///< empty without a body
    std::string body;                   ///< empty when `body_shown` is false
    bool body_shown = true;
    std::vector<std::string> masked; ///< names of the personal variables shown as stand-ins
    bool paused = false;             ///< the connection is paused; the request would wait
    std::string preview_token;       ///< see preview_token
};

/// The preview of the next send of `in.record`, or the first refusal of its checks. For the checks
/// that both have, the sender gives the same refusal. See the file comment for the order, for where
/// it differs from the sender's, and for the masking.
[[nodiscard]] std::expected<ReplayPreview, PreviewRefusal> build_preview(const PreviewInput& in);

/// The token that binds a confirmation to this row and this connection for `next_generation`:
/// kPreviewTokenBytes lower-case hex characters of SHA-256 over the length-prefixed fields
/// kPreviewTokenDomain, the request id, the attempt number, the next generation, the payload
/// digest, the pack digest, the connection id and the connection revision. The pack digest is the
/// one stored with the request, so a change to the loaded pack does not change the token: the
/// preview refuses it first, as `pack_changed`. Empty when the digest provider fails: a caller
/// never accepts an empty token.
[[nodiscard]] std::string preview_token(const RequestRecord& record, const Connection& connection,
                                        std::int32_t next_generation);

} // namespace yuzu::server::outbound
