#pragma once

/// @file outbound_connection_store.hpp
/// The Postgres store of outbound connections (PR 1.3): schema `outbound_connection_store`, tables
/// `connection`, `connection_definition`, `connection_oauth` and `connection_tls`. It follows the
/// server store contract (ADR-0012) and the secrets rules of ADR-0010; its own decisions are in
/// docs/adr/0077-outbound-connection-store.md.
///
/// Token endpoint: table `connection_oauth` has one row for a connection of scheme
/// oauth2_client_credentials and none for any other. The store writes it in the transaction that
/// writes the connection and reads it in the same statement as the connection, so a read is one
/// snapshot; a connection whose scheme and row disagree is a database error, never a connection
/// without an endpoint.
///
/// TLS trust settings: table `connection_tls` has one row for a connection that has settings
/// (ConnectionSpec::tls) and none for any other. The store writes it in the transaction that writes
/// the connection and reads it in the same statement as the connection. A row that is not in the
/// canonical form the store writes (outbound_tls.hpp) is a database error, never a connection
/// without settings. The settings are public data: nothing in the row is a secret. A client
/// certificate and the NAME of its key file are in the row; the key itself never is.
///
/// Posture: authoritative. The constructor fails closed (is_open() false) and every read reports a
/// database error as an error, never as "not found" or an empty list (ADR-0036).
///
/// Credential: column `connection.credential` holds a SecretCodec envelope, or NULL exactly when
/// auth_scheme is `none` (a CHECK). The sealed plaintext carries the destination it was stored for
/// (host, port, path prefix, scheme name, key header name; for oauth2_client_credentials also the
/// token host, token port and token path; and, when the connection's CA bundle or pins are set, the
/// digest of them), so a sender can refuse a row that no longer matches it. A row whose CA bundle
/// or pins were added, removed or altered since the credential was sealed does not match. The
/// version floor is not sealed.
/// open_credential (the sender's call, PR 1.6) opens it for one send and refuses on a mismatch; the
/// pause flag and the allowed list are stored data that the sender checks itself, on the one
/// snapshot it passes in.
///
/// Next credential: column `connection.next_credential` holds a second SecretCodec envelope, the
/// credential staged to replace the current one, or NULL when none is staged (a CHECK ties it to
/// `next_staged_at`, and another to a scheme other than none). Whether a credential is staged is
/// the flag `next_staged_at`, never the column: a flag that is set over an empty column (possible
/// only when a write bypasses the CHECK) is a staged credential that cannot be opened (promote
/// answers NextUnusable and the codec audits it), and discard and an update that drops it clear it.
/// The staged value has the same plaintext layout and destination binding as `credential` and is
/// registered with the codec as its own column, so a KEK re-wrap and the retire guard cover it. Its
/// envelope names its own column, so promote opens it and seals it again for `credential`. stage,
/// promote and discard compare the numbers the caller read (`revision`, `next_revision`) against
/// the row, never numbers read inside the call, and return the numbers they committed. A stage
/// first opens the current credential (the destination check, see stage). Staging does not move
/// `revision`, so no send is disturbed by it.
///
/// Logs name ids, slugs and fault names; never a host, a header, a user name or a secret.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "outbound_connection.hpp"
#include "secure_buffer.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
class SecretCodec;
} // namespace yuzu::server::pg

namespace yuzu::server::outbound {

/// A credential opened for one send. Move-only: the bytes live in one wiping buffer and the two
/// accessors view it. A span must not outlive the object.
class OpenedCredential {
public:
    OpenedCredential(SecureBuffer buffer, std::size_t user_at, std::size_t user_size,
                     std::size_t secret_at, std::size_t secret_size) noexcept
        : buffer_(std::move(buffer)), user_at_(user_at), user_size_(user_size),
          secret_at_(secret_at), secret_size_(secret_size) {}

    /// The Basic user name; empty for the other schemes.
    [[nodiscard]] std::span<const std::uint8_t> user() const noexcept {
        return view(user_at_, user_size_);
    }
    [[nodiscard]] std::span<const std::uint8_t> secret() const noexcept {
        return view(secret_at_, secret_size_);
    }

private:
    // A moved-from buffer is empty: the bounds check keeps its views empty.
    [[nodiscard]] std::span<const std::uint8_t> view(std::size_t at,
                                                     std::size_t size) const noexcept {
        if (at > buffer_.size() || size > buffer_.size() - at)
            return {};
        return buffer_.span().subspan(at, size);
    }

    SecureBuffer buffer_;
    std::size_t user_at_;
    std::size_t user_size_;
    std::size_t secret_at_;
    std::size_t secret_size_;
};

/// A staged credential opened for a test, with the connection it was checked against.
struct OpenedNext {
    Connection connection;
    OpenedCredential credential;
};

class OutboundConnectionStore {
public:
    template <class T> using Result = std::expected<T, ConnectionError>;

    /// Migrates the schema and registers the two credential columns with `codec`. is_open() is
    /// false when the pool gives no connection, the migration fails or a registration fails. The
    /// caller runs `codec.init()` after this returns and before any credential is sealed or
    /// opened. All three references must outlive the store.
    OutboundConnectionStore(pg::PgPool& pool, pg::SecretCodec& codec,
                            const DefinitionCatalogue& catalogue);

    OutboundConnectionStore(const OutboundConnectionStore&) = delete;
    OutboundConnectionStore& operator=(const OutboundConnectionStore&) = delete;
    OutboundConnectionStore(OutboundConnectionStore&&) = delete;
    OutboundConnectionStore& operator=(OutboundConnectionStore&&) = delete;
    ~OutboundConnectionStore() = default;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire the read-degrade counter and the two credential counters. Call before any read.
    void set_metrics(yuzu::MetricsRegistry* metrics);

    /// Called by open_credential, stage, promote and open_next, with the connection id and the
    /// column (`credential` or `next_credential`), when a credential decrypts but is not sealed
    /// for the connection's destination (server.cpp writes the audit row). An exception from it is
    /// caught and logged. Call before any of those.
    using BindingMismatchFn =
        std::function<void(std::int64_t connection_id, std::string_view column)>;
    void set_binding_mismatch_sink(BindingMismatchFn fn) { on_binding_mismatch_ = std::move(fn); }

    /// A new connection, unpaused. Returns its id.
    ///
    /// create and update seal a credential inside their transaction, holding the KEK operation
    /// lock shared (kek_op_lock.hpp): a rotation asked for meanwhile is answered busy, and a write
    /// that starts during one is refused at once (StoreUnavailable, nothing stored).
    [[nodiscard]] Result<std::int64_t> create(const ConnectionSpec& spec,
                                              const std::optional<CredentialInput>& credential);
    [[nodiscard]] Result<Connection> get(std::int64_t id) const;
    /// Every connection, by id.
    [[nodiscard]] Result<std::vector<Connection>> list() const;
    /// Replace everything but the slug and the pause flag. `revision` is the one the caller read:
    /// `Changed` when another update has committed since. With a scheme other than none, an
    /// omitted credential keeps the stored one, which is allowed only when host, port, path prefix,
    /// scheme, key header, the CA bundle and the pins (compared with the stored ones under the row
    /// lock; the version floor is not) and (for oauth2_client_credentials) token host, token port
    /// and token path are unchanged (CredentialRequired otherwise), and, for that scheme, when the
    /// client authentication does not move from `form` to `basic` (`form` takes any visible ASCII,
    /// and `basic` takes unreserved characters only). Scheme none drops it.
    ///
    /// A staged next credential is kept exactly when the stored credential is kept. Otherwise it is
    /// dropped, `next_revision` moves, and the result says so (`staged_dropped`).
    [[nodiscard]] Result<UpdateResult> update(std::int64_t id, std::int64_t revision,
                                              const ConnectionSpec& spec,
                                              const std::optional<CredentialInput>& credential);
    [[nodiscard]] Result<void> set_paused(std::int64_t id, bool paused);
    [[nodiscard]] Result<void> remove(std::int64_t id);

    /// Stage `credential` as the next credential of connection `id`, sealed for the destination
    /// the row names. `revision` and `next_revision` are the numbers the caller read: `Changed`
    /// when either differs from the row, even when the row is otherwise as the caller expects. A
    /// staged credential already there is replaced. The credential is checked for the row's scheme
    /// (the faults of validate_credential, `CredentialNotWanted` for scheme none).
    ///
    /// The current credential is opened first, by the same sequence open_credential uses, and
    /// dropped at once: no database connection is held while the codec works. `CurrentUnusable`
    /// when it is missing, does not open or was sealed for another destination than the row names
    /// (one answer for the three causes; nothing is staged). A binding mismatch calls the sink and
    /// is counted as in open_credential; the unavailable counter counts sends only, so a stage does
    /// not move it (the codec's own audit row and counter still fire). `Changed`, `NotFound`,
    /// `StoreUnavailable` and `DbError` of that read are returned as they are.
    ///
    /// Seals under the KEK operation lock, like create and update: `StoreUnavailable` while a KEK
    /// operation runs. Moves `next_revision`; `revision` and the current credential stay. Works on
    /// a paused connection. `NotFound` when the row is gone. On success the result holds the
    /// numbers this call committed.
    [[nodiscard]] Result<CredentialNumbers> stage(std::int64_t id, std::int64_t revision,
                                                  std::int64_t next_revision,
                                                  const CredentialInput& credential);

    /// Make the staged credential the current one: it is opened (no database connection is held
    /// while it is), checked against the row's destination and scheme, sealed again for the
    /// `credential` column and written in one transaction that moves both numbers and drops the
    /// staged value. `Changed` when `revision` or `next_revision` differs from the row (compared
    /// again inside the transaction); `NextMissing` when `next_staged_at` is unset; `NextUnusable`
    /// when the staged value is missing or does not decrypt, was sealed for another destination or
    /// is not valid for the row (one answer for every cause; the codec audits a decrypt failure and
    /// a binding mismatch calls the sink, as for open_credential). `StoreUnavailable` while a KEK
    /// operation runs. The old credential is overwritten. Works on a paused connection. On success
    /// the result holds the numbers this call committed.
    ///
    /// The current credential is not opened: a staged value is bound to the destination it was
    /// sealed for, so a row edited since the stage is refused by the check above, and a current
    /// credential damaged after the stage must not block the promote that replaces it.
    [[nodiscard]] Result<CredentialNumbers> promote(std::int64_t id, std::int64_t revision,
                                                    std::int64_t next_revision);

    /// Open the staged credential of connection `id` for a test, under the same checks and with the
    /// same errors as the first half of promote: `Changed` when `revision` or `next_revision`
    /// differs from the row, `NextMissing`, `NextUnusable`, `NotFound`, `StoreUnavailable` and
    /// `DbError`. Writes nothing and takes no KEK operation lock. No database connection is held
    /// while the codec works or after this returns. Works on a paused connection.
    [[nodiscard]] Result<OpenedNext> open_next(std::int64_t id, std::int64_t revision,
                                               std::int64_t next_revision) const;

    /// Drop the staged credential without opening it, so it also clears a damaged one. `Changed`
    /// when `next_revision` differs from the row, `NextMissing` when `next_staged_at` is unset.
    /// Moves `next_revision`. Seals nothing, so it does not wait for a KEK operation. On success
    /// the result holds the numbers this call committed.
    [[nodiscard]] Result<CredentialNumbers> discard(std::int64_t id, std::int64_t next_revision);

    /// Open the credential of the connection the caller holds, for one send. The row is read again
    /// and must equal `snapshot` (the specification, the pause flag and the revision), else
    /// `Changed`; `NotFound` when the row is gone. A paused connection, or one that does not allow
    /// the definition, is the caller's check, made on the same snapshot: this call opens whatever
    /// the snapshot names. The sealed blob is read by its own statement. Errors:
    /// `CredentialMissing` (no sealed value on a scheme other than none; the codec is still asked
    /// with an empty blob, so its audit and counter fire), `CredentialUnavailable` (it does not
    /// decrypt), `CredentialMismatch` (it decrypts but was sealed for another destination, which
    /// also calls the binding-mismatch sink). A scheme none connection has no credential: the
    /// caller does not call this for it (the call returns `CredentialMissing`). Nothing is cached.
    [[nodiscard]] Result<OpenedCredential> open_credential(const Connection& snapshot) const;

private:
    /// The counter, the log line and the sink call of a credential of `column` that decrypted but
    /// was sealed for another destination than the row of `snapshot` names.
    void report_binding_mismatch(const Connection& snapshot, std::string_view column) const;

    /// The sealed `credential` of the row `stored` names, opened: the blob is read by its own
    /// statement together with the revision (an update between the two reads is `Changed`, not a
    /// credential judged against another destination), the lease goes back before the codec works,
    /// the codec decrypts it and the destination binding is checked against `stored.spec`. The one
    /// sequence of open_credential and stage. Errors: `StoreUnavailable`, `DbError`, `NotFound`,
    /// `Changed`, `CredentialMissing`, `CredentialUnavailable` and `CredentialMismatch`.
    /// `count_unavailable` moves the unavailable counter for a missing or unopenable credential: a
    /// send counts, a stage does not.
    [[nodiscard]] Result<OpenedCredential> open_sealed_credential(const Connection& stored,
                                                                  bool count_unavailable) const;

    /// A staged credential that passed the checks promote and open_next share: the connection as
    /// it was read, the decrypted plaintext in its wiping buffer and where the user and the secret
    /// lie in it.
    struct StagedOpen {
        Connection connection;
        SecureBuffer plain;
        std::size_t user_at;
        std::size_t user_size;
        std::size_t secret_at;
        std::size_t secret_size;
    };

    /// The first half of promote: the row is read, the caller's numbers are compared with it, the
    /// staged blob is read with the numbers it was read at (the lease goes back before the codec
    /// works), decrypted, checked against the row's destination and judged by validate_credential.
    /// Writes nothing and takes no KEK operation lock. Errors: `StoreUnavailable`, `DbError`,
    /// `NotFound`, `Changed`, `NextMissing` and `NextUnusable` (one answer for a staged value that
    /// is missing, does not decrypt, was sealed for another destination or is not valid for the
    /// row).
    [[nodiscard]] Result<StagedOpen> open_staged(std::int64_t id, std::int64_t revision,
                                                 std::int64_t next_revision) const;

    pg::PgPool& pool_;
    pg::SecretCodec& codec_;
    const DefinitionCatalogue& catalogue_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    BindingMismatchFn on_binding_mismatch_;
    bool open_{false};
};

} // namespace yuzu::server::outbound
