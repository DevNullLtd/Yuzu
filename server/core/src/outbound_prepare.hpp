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
/// caller attaches it with inject_credential before the send). It refuses a method outside
/// the enum (BadMethod), a scheme other than exactly `http` or `https` (BadScheme), and a
/// `host_port` that is empty or holds a byte of 0x20 or below, DEL, a byte of 0x80 or above, or
/// one of `/ ? # @ \` (BadHostPort). The checks run in that order and the input is moved from only
/// when all pass. The transport's `send` checks the request again (see PreparedRequest in
/// outbound_transport.hpp); this check is not the only one.
///
/// classify_probe_result is the same for the check of a class C mutation: the read that declares
/// `matches`, sent to find the record that carries the request's wire key. Only a consistent,
/// Definite transport result reaches evaluate_probe; every other outcome (not sent, ambiguous,
/// effect assumed, or a result that disagrees with itself) is `ReadFailed` with no finding, as for
/// any read.
///
/// classify_send_result maps on `core.outcome`, after checking that it is the outcome of
/// `core.reason` (outcome_of); a result that disagrees with itself fails closed. For a mutation:
/// Definite is evaluate_response on the response the transport read (which validates the
/// definition: one the validator refuses is `Ambiguous` and undecidable); NotSent is `NoEffect`;
/// Ambiguous is `Ambiguous`; EffectAssumed is `EffectAssumed`, except that a definition with a
/// `job` block never assumes an effect, so for it EffectAssumed is `Ambiguous`; those three read
/// nothing of the definition but its effect and whether it declares a job. For a read, Definite is
/// evaluate_response and every other outcome is `ReadFailed`. A result that is not Definite
/// carries no Retry-After fact and no extracted value. A definition whose effect is outside the
/// enum is `Ambiguous` and undecidable. `transport_reason` is the transport's reason, for logs; it
/// takes no part in the verdict. An exception that leaves classify_send_result after the request
/// was sent (it catches none; an allocation failure can escape) says nothing about what the vendor
/// did: a caller that catches it records the mutation as `Ambiguous` and never retries it.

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

namespace detail {

/// The upper-case method name the transport takes, or empty for a value outside the enum.
[[nodiscard]] constexpr std::string_view method_name(HttpMethod m) noexcept {
    switch (m) {
    case HttpMethod::Get:
        return "GET";
    case HttpMethod::Post:
        return "POST";
    case HttpMethod::Put:
        return "PUT";
    case HttpMethod::Patch:
        return "PATCH";
    case HttpMethod::Delete:
        return "DELETE";
    case HttpMethod::Head:
        return "HEAD";
    case HttpMethod::kCount:
        break;
    }
    return "";
}

/// Is `host_port` something the adapter may put after "://"? Non-empty, and no byte of 0x20 or
/// below, DEL, 0x80 or above, or one of `/ ? # @ \`.
[[nodiscard]] constexpr bool host_port_ok(std::string_view host_port) noexcept {
    if (host_port.empty())
        return false;
    for (const char c : host_port) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F || u >= 0x80)
            return false;
        if (c == '/' || c == '?' || c == '#' || c == '@' || c == '\\')
            return false;
    }
    return true;
}

} // namespace detail

/// Makes the transport's request from a rendered one. See the file comment.
[[nodiscard]] inline std::expected<PreparedSend, PrepareFault>
to_prepared_request(RenderedRequest&& rendered, std::string_view scheme, std::string_view host_port,
                    DestinationPolicy policy) {
    const std::string_view method = detail::method_name(rendered.method);
    if (method.empty())
        return std::unexpected(PrepareFault::BadMethod);
    if (scheme != "http" && scheme != "https")
        return std::unexpected(PrepareFault::BadScheme);
    if (!detail::host_port_ok(host_port))
        return std::unexpected(PrepareFault::BadHostPort);

    std::string url;
    url.reserve(scheme.size() + 3 + host_port.size() + rendered.path_and_query.size());
    url.append(scheme).append("://").append(host_port).append(rendered.path_and_query);
    return PreparedSend{PreparedRequest{std::move(url), std::string{method},
                                        std::move(rendered.headers), std::move(rendered.body),
                                        std::move(rendered.content_type), policy, std::nullopt},
                        std::move(rendered.auth)};
}

/// The engine's verdict on one send. The reason is the transport's, for logs.
struct SendVerdict {
    ResponseVerdict verdict;
    OutcomeReason transport_reason = OutcomeReason::InvalidRequest;
};

namespace detail {

/// Is the transport's outcome the one its own reason implies? A result that disagrees with itself
/// decides nothing: the callers fail closed.
[[nodiscard]] constexpr bool transport_consistent(const SendCore& core) noexcept {
    return core.outcome == outcome_of(core.reason);
}

} // namespace detail

/// The verdict on `result` for a send of `def`. See the file comment. An exception from here after
/// the request was sent means `Ambiguous`, never a retry.
[[nodiscard]] inline SendVerdict classify_send_result(const RequestDefinition& def,
                                                      const SendResult& result,
                                                      const EvalContext& ctx) {
    const SendCore& core = result.core;
    SendVerdict out;
    out.transport_reason = core.reason;
    Evaluation& e = out.verdict.evaluation;

    const bool mutation = def.effect == Effect::Mutation;
    if (!mutation && def.effect != Effect::Read) {
        e.outcome = ContractOutcome::Ambiguous;
        e.undecidable = true;
        return out;
    }
    const auto closed = [&] {
        e.outcome = mutation ? ContractOutcome::Ambiguous : ContractOutcome::ReadFailed;
        e.undecidable = true;
    };
    if (!detail::transport_consistent(core)) {
        closed();
        return out;
    }
    switch (core.outcome) {
    case SendOutcome::Definite:
        out.verdict =
            evaluate_response(def,
                              CompleteResponse{core.status, HeaderView{core.response_headers},
                                               core.response_body, core.body_not_identity},
                              ctx);
        return out;
    case SendOutcome::NotSent:
        e.outcome = mutation ? ContractOutcome::NoEffect : ContractOutcome::ReadFailed;
        return out;
    case SendOutcome::Ambiguous:
        e.outcome = mutation ? ContractOutcome::Ambiguous : ContractOutcome::ReadFailed;
        return out;
    case SendOutcome::EffectAssumed:
        // A job never assumes its effect: a started job is an unclear send.
        e.outcome = !mutation             ? ContractOutcome::ReadFailed
                    : def.job.has_value() ? ContractOutcome::Ambiguous
                                          : ContractOutcome::EffectAssumed;
        return out;
    }
    closed();
    return out;
}

/// The verdict on `result` for the check `def` (a read that declares `matches`) of the request
/// that carried `wire_key`. See the file comment. An exception from here after the request was
/// sent leaves the mutation's effect unknown and never leads to a send of it.
[[nodiscard]] inline ProbeVerdict classify_probe_result(const RequestDefinition& def,
                                                        std::string_view wire_key,
                                                        const SendResult& result,
                                                        const EvalContext& ctx) {
    const SendCore& core = result.core;
    ProbeVerdict out;
    Evaluation& e = out.evaluation;
    e.outcome = ContractOutcome::ReadFailed;
    if (def.effect != Effect::Read || !detail::transport_consistent(core)) {
        e.undecidable = true;
        return out;
    }
    if (core.outcome != SendOutcome::Definite)
        return out;
    return evaluate_probe(def, wire_key,
                          CompleteResponse{core.status, HeaderView{core.response_headers},
                                           core.response_body, core.body_not_identity},
                          ctx);
}

} // namespace yuzu::server::outbound
