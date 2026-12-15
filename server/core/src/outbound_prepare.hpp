#pragma once

/// @file outbound_prepare.hpp
/// The adapter between the engine and the outbound transport (PR 1.1c-2). Header only.
///
/// `to_prepared_request` turns one rendered request (outbound_render.hpp) into the transport's
/// `PreparedRequest` (outbound_transport.hpp), and `classify_send_result` turns the transport's
/// `SendResult` into the engine's verdict (outbound_outcome_rules.hpp). With the credential
/// injector (outbound_credential_injection.hpp) these are the only 1.1 code that includes the
/// transport header; the seam lexical gate checks that.
///
/// to_prepared_request: `url` is `scheme` + "://" + `host_port` + the rendered `path_and_query`,
/// unchanged (the transport sends the target as given, byte for byte); `method` is the upper-case
/// name; the headers, body and content type are moved in; `policy` is the caller's. The auth
/// record travels beside the request in `PreparedSend` (the request holds no credential yet; the
/// caller attaches it with inject_credential just before the send). It refuses a method outside
/// the enum (BadMethod), a scheme other than exactly `http` or `https` (BadScheme), and a
/// `host_port` that is empty or holds a byte of 0x20 or below, DEL, a byte of 0x80 or above, or
/// one of `/ ? # @ \` (BadHostPort). The checks run in that order and the input is moved from only
/// when all pass. This is a first line of defence: the transport's `send` validates the request
/// again and answers NotSent with `InvalidRequest`.
///
/// classify_send_result maps on `core.outcome`, after checking that it is the outcome of
/// `core.reason` (outcome_of); a result that disagrees with itself fails closed. For a mutation:
/// Definite is evaluate_response on the response the transport read; NotSent is `NoEffect`;
/// Ambiguous is `Ambiguous`; EffectAssumed is `EffectAssumed`. For a read, Definite is
/// evaluate_response and every other outcome is `ReadFailed`. A result that is not Definite
/// carries no Retry-After fact and no extracted value. A definition whose effect is outside the
/// enum, or an outcome outside the enum, is `Ambiguous` and undecidable. `transport_reason` is the
/// transport's reason, for logs; it takes no part in the verdict.

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_outcome_rules.hpp"
#include "outbound_registry.hpp"
#include "outbound_render.hpp"
#include "outbound_request_definition.hpp"
#include "outbound_retry_after.hpp"
#include "outbound_send_outcome.hpp"
#include "outbound_transport.hpp"

namespace yuzu::server::outbound {

/// Why a rendered request was not made into a prepared one. `kCount` is the number of codes.
enum class PrepareFault : std::uint8_t {
    BadMethod,   ///< the method is outside the enum
    BadScheme,   ///< the scheme is not exactly `http` or `https`
    BadHostPort, ///< empty, or a byte not allowed in an authority
    kCount,
};

/// A request ready to send, and the auth record the caller needs to attach the credential.
struct PreparedSend {
    PreparedRequest request;
    AuthInjection auth;
};

/// Makes the transport's request from a rendered one. See the file comment.
[[nodiscard]] std::expected<PreparedSend, PrepareFault>
to_prepared_request(RenderedRequest&& rendered, std::string_view scheme, std::string_view host_port,
                    DestinationPolicy policy);

/// The engine's verdict on one send. The reason is the transport's, for logs.
struct SendVerdict {
    ResponseVerdict verdict;
    OutcomeReason transport_reason = OutcomeReason::InvalidRequest;
};

/// The verdict on `result` for a send of `def`. See the file comment.
[[nodiscard]] SendVerdict classify_send_result(const RequestDefinition& def,
                                               const SendResult& result, const EvalContext& ctx);

} // namespace yuzu::server::outbound
