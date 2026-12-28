#pragma once

/// @file outbound_request_read_scope.hpp
/// Whose outbound requests a read may return: every submitter's, or one submitter's.
///
/// The store applies the scope inside its read statements (`submitter = $n` before ordering and
/// limiting), so a request of another submitter is never fetched or parsed, and a read of its id
/// answers as an unknown id does. A scope is made by `all()` or `own()` and nowhere else: there is
/// no default scope, so a read cannot take one by omission.
///
/// `own("")` keeps the empty name. No stored request has an empty submitter, so it matches no row;
/// it never widens to `all()`. The comparison is exact (case is significant), the same as the
/// stored submitter text.
///
/// This header is pure: no I/O, no store type. The permission decision that picks a scope is
/// `resolve_request_read_scope` in outbound_request_visibility.hpp.

#include <optional>
#include <string>
#include <utility>

namespace yuzu::server::outbound {

class RequestReadScope {
public:
    /// Every submitter's requests.
    [[nodiscard]] static RequestReadScope all() { return RequestReadScope{std::nullopt}; }

    /// The requests whose stored submitter equals `username`.
    [[nodiscard]] static RequestReadScope own(std::string username) {
        return RequestReadScope{std::optional<std::string>{std::move(username)}};
    }

    /// The submitter a read is limited to; nullopt means every submitter.
    [[nodiscard]] const std::optional<std::string>& submitter() const noexcept {
        return submitter_;
    }

private:
    explicit RequestReadScope(std::optional<std::string> submitter)
        : submitter_(std::move(submitter)) {}

    std::optional<std::string> submitter_;
};

} // namespace yuzu::server::outbound
