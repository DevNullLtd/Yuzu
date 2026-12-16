#pragma once

/// @file outbound_connection_store.hpp
/// The Postgres store of outbound connections (PR 1.3): schema `outbound_connection_store`, tables
/// `connection` and `connection_definition`. It follows the server store contract (ADR-0012) and
/// the secrets rules of ADR-0010; its own decisions are in
/// docs/adr/0077-outbound-connection-store.md.
///
/// Posture: authoritative. The constructor fails closed (is_open() false) and every read reports a
/// database error as an error, never as "not found" or an empty list (ADR-0036).
///
/// Credential: column `connection.credential` holds a SecretCodec envelope, or NULL exactly when
/// auth_scheme is `none` (a CHECK). The sealed plaintext carries the destination it was stored for
/// (host, port, path prefix, scheme name, key header name), so a sender can refuse a row that no
/// longer matches it. This store opens no credential and checks nothing at send time; the pause
/// flag and the allowed list are stored data.
///
/// Logs name ids, slugs and fault names; never a host, a header, a user name or a secret.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <vector>

#include "outbound_connection.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
class SecretCodec;
} // namespace yuzu::server::pg

namespace yuzu::server::outbound {

class OutboundConnectionStore {
public:
    template <class T> using Result = std::expected<T, ConnectionError>;

    /// Migrates the schema and registers the credential column with `codec`. is_open() is false
    /// when the pool gives no connection, the migration fails or the registration fails. The caller
    /// runs `codec.init()` after this returns and before any credential is sealed or opened. All
    /// three references must outlive the store.
    OutboundConnectionStore(pg::PgPool& pool, pg::SecretCodec& codec,
                            const DefinitionCatalogue& catalogue);

    OutboundConnectionStore(const OutboundConnectionStore&) = delete;
    OutboundConnectionStore& operator=(const OutboundConnectionStore&) = delete;
    OutboundConnectionStore(OutboundConnectionStore&&) = delete;
    OutboundConnectionStore& operator=(OutboundConnectionStore&&) = delete;
    ~OutboundConnectionStore() = default;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire the read-degrade counter. Call before any read.
    void set_metrics(yuzu::MetricsRegistry* metrics);

    /// A new connection, unpaused. Returns its id.
    ///
    /// create and update seal again, after the commit, a credential that a KEK rotation passed by
    /// while it was being written. If that fails they return StoreUnavailable or DbError although
    /// the change is stored (a retried create then answers SlugTaken, a retried update Changed);
    /// a KEK re-wrap brings the row onto the active key.
    [[nodiscard]] Result<std::int64_t> create(const ConnectionSpec& spec,
                                              const std::optional<CredentialInput>& credential);
    [[nodiscard]] Result<Connection> get(std::int64_t id) const;
    /// Every connection, by id.
    [[nodiscard]] Result<std::vector<Connection>> list() const;
    /// Replace everything but the slug and the pause flag. `revision` is the one the caller read:
    /// `Changed` when another update has committed since. With a scheme other than none, an
    /// omitted credential keeps the stored one, which is allowed only when host, port, path prefix,
    /// scheme and key header are unchanged (CredentialRequired otherwise). Scheme none drops it.
    [[nodiscard]] Result<void> update(std::int64_t id, std::int64_t revision,
                                      const ConnectionSpec& spec,
                                      const std::optional<CredentialInput>& credential);
    [[nodiscard]] Result<void> set_paused(std::int64_t id, bool paused);
    [[nodiscard]] Result<void> remove(std::int64_t id);

private:
    pg::PgPool& pool_;
    pg::SecretCodec& codec_;
    const DefinitionCatalogue& catalogue_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    bool open_{false};
};

} // namespace yuzu::server::outbound
