#pragma once

/// @file dispatch_secrets.hpp
/// The server seam of per-command secret delivery (ADR-3011), a pure helper the dispatch
/// chokepoint (`finalize_classified_command`) calls AFTER classify, authorize and the kill switch.
///
/// A catalogue row opts in with `CommandCapability::secret_param`: the request parameter that
/// names a secret KEY in the row's own plugin namespace. When the dispatch carries a non-empty
/// reference there, `attach_dispatch_secrets` opens `(cap.plugin, reference)` through an injected
/// opener and adds ONE `DeliveredSecret` to the wire message. The value never enters `parameters`,
/// the dispatch-tag hash, the dispatch record, a log line or an audit row; the reference (a key
/// name) may appear in all of them.
///
/// Plugin-agnostic by design: nothing here names a plugin or knows what a secret is for.
/// The opener is injected (the production one wraps `PluginConfigStore::open_secret_for_dispatch`),
/// so this header stays free of any store and is unit-tested with a lambda.
///
/// No log line in this file formats a value. Keep it that way
/// (`tests/test_secret_delivery_wiring_lexical.py` pins it).

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include <spdlog/spdlog.h>

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule
#include <yuzu/secure_zero.hpp>

#include "agent.pb.h"
#include "command_capability.hpp"
#include "dispatch_denial.hpp"
#include "plugin_config_parsers.hpp" // parse_plugin_key: the one key grammar
#include "secure_buffer.hpp"

namespace yuzu::server::detail {

/// Why an opener could not hand back a secret. The split is load-bearing (#2394 class): a read
/// that FAILED is never reported as a secret that is absent.
enum class SecretOpenError : std::uint8_t {
    NotConfigured, ///< a definitive "no secret under this (plugin, key)"
    Unavailable,   ///< the read failed or could not be trusted (closed store, lease timeout,
                   ///< statement or decrypt failure, an empty sealed value)
};

/// Opens `(plugin, key)`: `plugin` is the catalogue spelling, `key` a validated key. An EMPTY
/// function means no secret store is wired: a dispatch that names a secret is then refused
/// `SecretUnavailable`, never delivered without one.
using SecretOpenFn =
    std::function<std::expected<SecureBuffer, SecretOpenError>(std::string_view plugin,
                                                               std::string_view key)>;

namespace dispatch_secrets_detail {
[[nodiscard]] inline DispatchDenial denial(DispatchDenialReason reason) {
    return DispatchDenial{reason, "PluginSecret", authz::Operation::Read};
}
} // namespace dispatch_secrets_detail

/// The ONE rule that decides whether the value typed into a row's secret-reference field is a
/// well-formed reference. A surface calls it BEFORE its first write that can carry the parameter
/// (an execution row, an approval ticket, an outbox occurrence, an audit detail, a stored
/// schedule), so a value that is not a well-formed key is refused and never stored. A well-formed
/// key is recorded as a reference, and the dispatch refuses it when no secret is stored under it.
/// `attach_dispatch_secrets` calls the same function, so the pre-record check and the dispatch
/// cannot drift.
///
///   * no `secret_param` on the row            -> no refusal; the parameter is never read;
///   * parameter absent or empty                -> no refusal;
///   * value not a valid key in `cap.plugin`    -> SecretNotConfigured.
///
/// The denial names the parameter's class only; no caller echoes the value.
[[nodiscard]] inline std::optional<DispatchDenial>
secret_reference_refusal(const CommandCapability& cap,
                         const std::unordered_map<std::string, std::string>& parameters) {
    if (cap.secret_param.empty())
        return std::nullopt;
    const auto ref = parameters.find(std::string(cap.secret_param));
    if (ref == parameters.end() || ref->second.empty())
        return std::nullopt;
    if (!plugin_config::parse_plugin_key(cap.plugin, ref->second))
        return dispatch_secrets_detail::denial(DispatchDenialReason::SecretNotConfigured);
    return std::nullopt;
}

/// Attaches the secret `cap` and `parameters` name to `cmd`, or refuses.
///
///   * no `secret_param` on the row            -> nothing attached; the parameter is never read;
///   * parameter absent or empty                -> nothing attached, the action runs without one;
///   * row malformed, or no opener              -> SecretUnavailable (fail closed, never open);
///   * reference not a valid key (`secret_reference_refusal`), not configured, or a value holding
///     NUL                                      -> SecretNotConfigured;
///   * a value that is not valid UTF-8          -> SecretNotUtf8;
///   * opener failed or returned an empty value -> SecretUnavailable.
///
/// The opener is called with `cap.plugin` (the catalogue spelling), never the caller's raw
/// plugin string, and with the validated key.
[[nodiscard]] inline std::expected<void, DispatchDenial>
attach_dispatch_secrets(const CommandCapability& cap,
                        const std::unordered_map<std::string, std::string>& parameters,
                        const SecretOpenFn& open_secret, ::yuzu::agent::v1::CommandRequest& cmd) {
    using dispatch_secrets_detail::denial;
    if (cap.secret_param.empty())
        return {};
    const auto ref = parameters.find(std::string(cap.secret_param));
    if (ref == parameters.end() || ref->second.empty())
        return {};
    // `cap` is the dispatch-time copy: its securable is already the escalated `PluginSecret`
    // (classify_and_authorize_dispatch), so the base-securable clause of `secret_row_well_formed`
    // belongs to the compile-time sweep of the catalogue row, not to this check.
    if (!secret_cap_well_formed(cap) || !open_secret)
        return std::unexpected(denial(DispatchDenialReason::SecretUnavailable));

    if (const auto refused = secret_reference_refusal(cap, parameters))
        return std::unexpected(*refused);
    const auto pk = plugin_config::parse_plugin_key(cap.plugin, ref->second);

    auto opened = open_secret(pk->plugin, pk->key);
    if (!opened) {
        return std::unexpected(denial(opened.error() == SecretOpenError::NotConfigured
                                          ? DispatchDenialReason::SecretNotConfigured
                                          : DispatchDenialReason::SecretUnavailable));
    }
    const auto bytes = opened->span();
    if (bytes.empty())
        return std::unexpected(denial(DispatchDenialReason::SecretUnavailable));
    // One pass; the first offending byte decides. A secret is text (ADR-3011 D6): the plugin
    // receives it as text and the keystore code converts the password from UTF-8, so a value that is
    // not valid UTF-8 would be tried as a different password and read as a wrong one.
    const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    for (std::size_t i = 0; i < text.size();) {
        const auto b = static_cast<unsigned char>(text[i]);
        if (b == 0) {
            // A secret is a C string on the agent: one holding NUL is not deliverable (ADR-3011
            // D6). The log line names the key only.
            spdlog::warn("Dispatch of {}.{} refused: the secret under key '{}' holds a NUL byte "
                         "and cannot be delivered as a string",
                         cap.plugin, cap.action, pk->key);
            return std::unexpected(denial(DispatchDenialReason::SecretNotConfigured));
        }
        if (b < 0x80) {
            ++i;
            continue;
        }
        const std::size_t len = ::yuzu::utf8_sequence_length(text, i);
        if (len == 0) {
            spdlog::warn("Dispatch of {}.{} refused: the secret under key '{}' is not valid UTF-8 "
                         "and cannot be delivered as text",
                         cap.plugin, cap.action, pk->key);
            return std::unexpected(denial(DispatchDenialReason::SecretNotUtf8));
        }
        i += len;
    }
    auto* out = cmd.add_secrets();
    out->set_key(pk->key);
    out->set_value(text);
    return {};
}

/// True when the wire command carries a delivered secret: the send path writes such a command
/// only to an identity-bound direct stream.
[[nodiscard]] inline bool carries_secrets(const ::yuzu::agent::v1::CommandRequest& cmd) noexcept {
    return cmd.secrets_size() > 0;
}

/// Zeroes every delivered value in `cmd` and drops the field. Best effort: protobuf and gRPC
/// buffers elsewhere are outside this function's reach (ADR-3011 Residuals).
inline void wipe_secrets(::yuzu::agent::v1::CommandRequest& cmd) noexcept {
    for (int i = 0; i < cmd.secrets_size(); ++i)
        yuzu::secure_zero(*cmd.mutable_secrets(i)->mutable_value());
    cmd.clear_secrets();
}

} // namespace yuzu::server::detail
