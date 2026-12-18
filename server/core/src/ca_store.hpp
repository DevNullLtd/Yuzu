#pragma once

/// @file ca_store.hpp
/// Migrated Postgres store (ADR-0006/0009/0053, schema `ca_store`) for Yuzu's internal CA
/// inventory + lifecycle (`ca_root`, `ca_issued`, `ca_crl_versions`).
///
/// Holds METADATA ONLY: the root certificate, the issued-cert inventory, and the CRL version
/// history. The root PRIVATE KEY is NEVER stored here — it lives behind a `KeyProvider` (a 0600
/// file in Milestone 1) and only its opaque `key_ref` is persisted in `ca_root`. This keeps the
/// crown-jewel key out of the database blast radius and lets a future HSM swap leave this store
/// untouched. `key_ref` is the ONLY thing this migration resolves the Wave 3 "secret-gated"
/// listing over — there is no envelope-encrypted column here, so `SecretCodec` is not involved
/// (ADR-0053).
///
/// Posture (ADR-0012 §1): AUTHORITATIVE / fail-hard, both construction and runtime. The database
/// is the source of truth for the revoked-certificate set — a silently-empty/-false read on
/// `is_revoked`/`list_revoked` would silently accept a certificate that should have been
/// rejected, or publish a CRL that omits a real revocation. Every reader/mutator whose false/empty
/// result could feed that class of decision returns `std::expected<..., std::string>` (ADR-0036
/// type-distinguishability), prefixed `kCaDbErrorPrefix` on a genuine DB/lease failure — EXCEPT
/// `is_revoked()`, which stays a plain `bool` and is documented below to degrade to `true` (fail
/// CLOSED: treat "couldn't tell" as "revoked") rather than exposing a three-state channel on the
/// mTLS-accept hot path.
///
/// Substrate contract (ADR-0008): the store holds a `pg::PgPool&` (not a `sqlite3*`), runs its
/// schema migration at construction on a pinned lease, and schema-qualifies every runtime
/// statement (`ca_store.ca_root` / `ca_store.ca_issued` / `ca_store.ca_crl_versions`) — pooled
/// connections carry no per-store search_path. Mutate-and-return uses `RETURNING`, never
/// `sqlite3_changes()`.
///
/// **First-boot CA-root race (ADR-0053 "Root-singleton first-boot race").** Under per-instance
/// SQLite this race never existed — each server instance held its own local `ca.db`. A shared
/// Postgres substrate makes it possible for two instances to independently generate root material
/// and race to establish it. `try_insert_root()` is the dedicated, race-safe entry point for
/// FIRST-BOOT generation (`default_certs.cpp`): `ON CONFLICT (id) DO NOTHING` means at most one
/// caller's row is ever inserted, and every caller — winner or loser — reads back the SAME row
/// that is now canonical. `set_root()` keeps its pre-migration unconditional-REPLACE contract for
/// the two callers that legitimately intend a replace: PR6 subordinate-CA import (an explicit,
/// single-writer, operator-triggered re-root) and test seeding. Never call `set_root()` from
/// first-boot generation — see `try_insert_root()`'s doc comment for why.
///
/// `migrate_from_sqlite()` retired (#3623, ADR-0053 Update): no production fleet ever ran a
/// pre-Postgres build of this store, so the mandatory three-table fingerprinted backfill it
/// implemented never had real legacy data to protect. `server.cpp` now runs
/// `legacy_sqlite_probe::warn_if_legacy_rows` over `ca_root`/`ca_issued`/`ca_crl_versions`
/// instead — silent unless real rows are found, never blocks boot.

#include <array>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

/// Machine-checkable prefix on every `CaStore` `unexpected()` that represents a genuine DB/lease
/// failure rather than a business-rule answer (mirrors `LicenseStore`'s `kLicenseDbErrorPrefix` —
/// deliberately a separate constant per-store, not shared; see the playbook / ADR-0048).
inline constexpr const char* kCaDbErrorPrefix = "db_error: ";

/// Machine-checkable prefix on `record_issued`'s `unexpected()` when the failure is specifically
/// a `serial_hex` unique-violation (PG SQLSTATE 23505) rather than a genuine DB/lease failure —
/// see `record_issued`'s doc comment and the `.cpp` file header for #1276. Distinct from
/// `kCaDbErrorPrefix` because this ONE case is retryable-with-a-fresh-serial, not an outage —
/// infrastructure for a FUTURE caller to act on; `sign_agent_csr` (the sole production caller
/// today) does not yet inspect this prefix and retry, it logs and returns nullopt on any
/// `record_issued` failure regardless of classification (governance Gate 3 cpp-expert,
/// 2026-08-21 — this comment previously read as though the retry were already wired).
inline constexpr const char* kCaDuplicateSerialPrefix = "duplicate_serial: ";

/// Trust-source mode of the issuing CA. Builtin = self-signed install root (M1). Subordinate =
/// intermediate signed by an enterprise root (PR6).
enum class CaMode {
    Builtin,
    Subordinate,
};
std::string ca_mode_to_string(CaMode m);
CaMode ca_mode_from_string(const std::string& s);

struct CaRoot {
    std::string cert_pem; ///< The ISSUING cert: self-signed root (Builtin) or our
                          ///< enterprise-signed intermediate (Subordinate).
    std::string key_ref;  ///< Opaque KeyProvider reference — never the key itself.
    std::string algo;     ///< "EcP384" / "EcP256".
    int64_t not_before{0};
    int64_t not_after{0};
    std::string fingerprint_sha256;
    CaMode mode{CaMode::Builtin};
    int64_t created_at{0};
    /// Parent CA chain ABOVE the issuing cert — the enterprise root [+ any
    /// intermediates], PEM-concatenated. Empty in Builtin mode. Set on
    /// subordinate-CA import (PR6) so issued leaves can present a full path to the
    /// corporate trust anchor. The issuing key (`key_ref`) is unchanged across the
    /// builtin→subordinate transition — the enterprise signs our existing public
    /// key — so previously-issued leaves keep validating.
    std::string chain_pem;
};

enum class CertStatus {
    Active,
    Revoked,
};
std::string cert_status_to_string(CertStatus s);

/// Revocation reasons written only by system code via `CaStore::revoke_system`.
/// `superseded`: the cert was replaced by a same-key successor (bookkeeping, NOT a compromise).
/// `unpublished`: the cert was recorded but never published (its write failed).
inline constexpr std::string_view kRevokeReasonSuperseded = "superseded";
inline constexpr std::string_view kRevokeReasonUnpublished = "unpublished";
/// WP01: an agent's older live leaf, revoked by the server right AFTER it issued the agent a fresh
/// one because the agent re-enrolled with a single-use enrollment token (a lost or stolen key must
/// not stay valid beside its replacement). Written only by `revoke_system`. It is NOT an
/// "identity is revoked" signal: `agent_leaf_state()` and `sign_agent_csr`'s HIGH-2 guard skip it,
/// or the agent's own renewal would be refused until the superseded leaf expired. An
/// operator-typed "reenrolled" is stored qualified (see `revoke`), so only system code writes it.
inline constexpr std::string_view kRevokeReasonReenrolled = "reenrolled";

/// What `ca_issued` says about one agent identity (WP01). Both flags are decided by the database
/// clock in one statement, and only over `purpose = 'agent'` rows (a code-signing leaf whose CN
/// equals an agent id is a different namespace and never counts).
struct AgentLeafState {
    /// An ACTIVE, unexpired agent leaf exists: the identity has a credential in the field, so a
    /// certificate-less re-registration is a claim, not a proof.
    bool has_live{false};
    /// A REVOKED, unexpired agent leaf exists that is not a `kRevokeReasonReenrolled` supersession:
    /// an operator (or the revocation sweep) withdrew this identity and nothing has cleared it.
    bool has_revoked_unexpired{false};
};

struct IssuedCertRecord {
    std::string serial_hex;
    std::string subject;
    std::string san;     ///< Human-readable SAN summary (for the inventory UI).
    std::string purpose; ///< "https" | "server" | "gateway" | "agent" | "code-signing".
    int64_t not_after{0};
    CertStatus status{CertStatus::Active};
    std::string revocation_reason;
    int64_t revoked_at{0};
    int64_t issued_at{0};
    /// Provenance — populated by the PR4 issue/revoke REST layer; empty until
    /// then. Present from PR1 so the ca.db schema is stable before first deploy.
    std::string issued_by;             ///< Yuzu principal that triggered issuance.
    std::string enrollment_request_id; ///< Correlation handle to the enrollment.
    std::string cert_pem;              ///< Full issued leaf PEM (forensic/audit).
    /// SHA-256 fingerprint of the issuer CERTIFICATE **at issuance time**. Forensic
    /// metadata only — it records which issuer cert minted this leaf.
    ///
    /// CONTRACT (PR6 Hermes H1): this is NOT a stable CA identity and MUST NEVER be
    /// used as an admission / revocation / filter key. A subordinate-CA import
    /// (`CaMode::Subordinate`) keeps the issuing KEY but swaps the issuer cert, so
    /// the *current* root fingerprint changes while leaves minted before the switch
    /// retain their original (builtin-root) fingerprint — two distinct fingerprints
    /// over the SAME signing key. Those leaves stay fully valid: admission verifies
    /// by the key+DN (`is_yuzu_issued`→`verify_chain`), and revocation matches by
    /// serial — neither consults this column. A future "issued by THIS CA" query
    /// must therefore key on the stable identity (`issuer_key_id` below), never on
    /// a single fingerprint value. Empty until a caller populates it.
    std::string issuer_fingerprint;
    /// STABLE key-based CA identity (#1296): SHA-256 of the issuer's subjectPublicKey
    /// (`pki::issuer_key_id`). Unlike issuer_fingerprint this is invariant across a
    /// subordinate-CA re-key (same key, new issuer cert), so it — NOT the
    /// fingerprint — is the correct key for an "issued by THIS CA" inventory query
    /// (`CaStore::list_issued_by_key_id`). Empty on pre-v5 / unpopulated rows.
    std::string issuer_key_id;
};

/// The three columns a freshness reading needs from the latest CRL row. Deliberately has no DER:
/// the `/metrics` scrape reads this on every request, and a CRL can be megabytes.
struct CrlFreshness {
    int64_t version{0};
    int64_t next_update{0};
    int64_t published_at{0};
};

struct CrlVersionRecord {
    int64_t version{0};
    std::vector<uint8_t> der;
    int64_t this_update{0};
    int64_t next_update{0};
    int64_t published_at{0};
    /// SHA-256 fingerprint of the root that signed this CRL (see IssuedCertRecord).
    /// Empty until populated; prevents serving an old-root CRL after a re-key.
    std::string issuer_fingerprint;
    /// STABLE key-based identity of the signing CA (#1296, see IssuedCertRecord).
    /// Invariant across a subordinate re-key; empty on pre-v5 rows.
    std::string issuer_key_id;
    /// Number of revoked certs this CRL was built from (migration v3). `nullopt` on rows
    /// published before v3 and on test-seeded rows that don't set it.
    std::optional<int64_t> revoked_count;
};

/// Canonicalise a certificate serial to the engine's stored form — uppercase
/// hex with no colons or whitespace (BN_bn2hex form). The engine emits serials
/// in this form; an operator/REST-supplied serial (PR4) may arrive lowercase or
/// colon-decorated, which would otherwise silently miss revoke()/is_revoked()
/// (a revoked cert that keeps validating). Returns nullopt on an empty or
/// non-hex input so callers fail closed (mirrors x509_ca::build_crl's bad-serial
/// precedent). Pure string transform — this store deliberately links no crypto.
[[nodiscard]] std::optional<std::string> normalize_serial_hex(std::string_view serial);

/// Which revocations a dashboard revoked count holds (ADR-0070 D13). A Yuzu-CA revocation is
/// one of three, decided by `revocation_reason` exactly as stored:
///   kSuperseded   `kRevokeReasonSuperseded` or `kRevokeReasonReenrolled` (WP01) — replaced by a
///                 successor (bookkeeping, not a compromise);
///   kUnpublished  `kRevokeReasonUnpublished` — recorded but never delivered;
///   kOther        any other reason, including an operator reason that collided with a system
///                 marker and was stored qualified ("operator-supplied: ...") and an empty one.
/// The three are disjoint and together cover every revoked row (`revoked_at > 0`).
enum class CaRevokeBucket { kSuperseded, kUnpublished, kOther };

/// One revoked count split into the three buckets.
struct CaRevokedCounts {
    std::int64_t superseded{0};
    std::int64_t unpublished{0};
    std::int64_t other{0};
    [[nodiscard]] std::int64_t total() const noexcept { return superseded + unpublished + other; }
};

/// Why a dashboard read (`issuance_stats` / `list_issued_filtered`) failed. Every kind but
/// kInvalidRequest is a degraded read (answer 503 + retry, never an empty result) and its
/// `message` is prefixed `kCaDbErrorPrefix`:
///   kInvalidRequest     the request is out of bounds — a caller defect; no SQL ran;
///   kNotOpen            the store never opened (connection or migration failure at boot);
///   kPoolAcquireTimeout no pooled connection within the read lease bound;
///   kQueryError         a statement failed — the 5 s statement_timeout and a connection lost
///                       mid-read included.
/// The store logs every degraded kind at warn itself (the CA inventory holds no username).
struct CaReadError {
    enum class Kind { kInvalidRequest, kNotOpen, kPoolAcquireTimeout, kQueryError };
    Kind kind{Kind::kQueryError};
    std::string message;
};

/// The window a PINNED as_of must fall in, measured on the DATABASE clock (M2, ADR-0070 R4):
/// the read takes `now()` in its own transaction - the same transaction-stable clock its
/// statement reads - and refuses (kInvalidRequest, a message naming as_of) a pinned value more
/// than `max_age_seconds` before it or more than `future_skew_seconds` after it. Never the
/// serving replica's clock. nullopt on a request = no bound (tests that pin a fixed instant).
struct CaAsOfBounds {
    std::int64_t max_age_seconds{0};
    std::int64_t future_skew_seconds{0};
    /// TEST SEAM ONLY (qe M2): seconds the database ADDS to its own `now()` reading before the
    /// bound is judged, so a test can stand the database clock apart from the process clock it
    /// otherwise shares. Production never sets it (0): the bound still reads Postgres `now()`
    /// in the read's own transaction, and the offset is a bound parameter added in that same
    /// SQL, never a process-clock value. It moves the BOUND only, never a count's as_of.
    std::int64_t test_db_clock_offset_seconds{0};
};

/// What `CaStore::issuance_stats` counts, all against one `as_of` (epoch seconds). Each window
/// list is counted per entry, in order; at most `kMaxStatsWindows` entries each. The store
/// knows no window set of its own: the closed set lives in the caller's pure catalogue
/// (`crypto_widget_catalogue.hpp`, ADR-0070 D13).
///
/// Every window is bounded ABOVE by as_of as well as below, so a row dated after as_of (written
/// after the read began, or by a replica whose clock runs ahead) is in no count. A row in
/// several windows is counted in each (an active certificate expiring in 5 days is in the 7-
/// and 14-day expiring counts; the windows are not a partition of the inventory). Owner ruling
/// 2026-10-19 (ADR-0070 #6125 Gate 8): expiring and expired cover status active ONLY - a
/// revoked certificate (superseded and unpublished included) is counted in the revoked windows
/// alone, so one revoked 5 days ago that expired 3 days ago is in the 7-day revoked count and
/// NOT the 7-day expired count. Expiry follows RFC 5280 — a certificate is valid
/// THROUGH its not_after, inclusive (owner ruling 2026-10-19; the one definition is
/// `crypto_widgets::unexpired_at`/`expiring_within`/`expired_within`, mirrored in SQL here).
struct CaIssuanceStatsRequest {
    /// nullopt = Postgres `date_trunc('second', now())`, read by the SAME SQL statement as
    /// every comparison it governs and returned by it (ADR-0070 R4/R5) — the database's clock,
    /// never this replica's. A value pins the read to that instant (bound as a parameter of
    /// that same statement). Either way the answer echoes the as_of used. The per-week series
    /// is the `weeks` ISO weeks ending with the one containing as_of; the statement computes
    /// each Monday 00:00 UTC from as_of itself (`crypto_widgets::week_start_of` is the
    /// definition the tests recompute it against).
    std::optional<std::int64_t> as_of;
    /// Applied to a pinned `as_of` only (see CaAsOfBounds); ignored when as_of is nullopt.
    std::optional<CaAsOfBounds> as_of_bounds;
    std::vector<int> expiring_days; ///< active, issued_at <= as_of <= not_after <= as_of + N days
    std::vector<int> expired_days;  ///< active, as_of - N days <= not_after < as_of
    std::vector<int> revoked_days;  ///< as_of - N days < revoked_at <= as_of, per bucket
    /// as_of - N days < issued_at <= as_of, EXCLUDING kUnpublished revocations (never
    /// delivered, so never issued to anyone).
    int issued_days{7};
    int weeks{26}; ///< per-week series length (1..104)
};

/// `CaStore::issuance_stats`' answer: one statement's snapshot.
struct CaIssuanceStats {
    std::int64_t as_of{0};  ///< the instant every count was computed against
    std::int64_t active{0}; ///< status active AND issued_at <= as_of <= not_after
    std::vector<std::int64_t> expiring; ///< parallel to the request's lists
    std::vector<std::int64_t> expired;
    std::vector<CaRevokedCounts> revoked;
    std::int64_t issued{0}; ///< unpublished excluded
    /// Monday 00:00 UTC of each week, oldest first; the counts are zero-filled and parallel.
    /// The LAST week contains as_of and is partial: its counts stop at as_of.
    std::vector<std::int64_t> week_starts;
    /// week_start <= issued_at < week_start + 7d AND issued_at <= as_of; unpublished excluded
    std::vector<std::int64_t> issued_per_week;
    std::vector<CaRevokedCounts> revoked_per_week; ///< revoked_at > 0, same bounds, per bucket
};

/// `CaStore::list_issued_filtered`'s selection — general over the issued inventory (the crypto
/// dashboard drill and the filtered `GET /api/v1/ca/issued` both use it). `days` applies to
/// kExpiring/kExpired/kRevoked/kIssued (1..3650), `week_start` (a Monday 00:00 UTC) to the two
/// per-week kinds, `revoked_bucket` (nullopt = all three) to kRevoked/kRevokedWeek only — it is
/// refused on any other kind. The predicates are exactly `CaIssuanceStatsRequest`'s, so a count
/// and its list agree, bucket by bucket.
struct CaIssuedFilter {
    enum class Kind { kActive, kExpiring, kExpired, kRevoked, kIssued, kIssuedWeek, kRevokedWeek };
    Kind kind{Kind::kActive};
    int days{0};
    std::int64_t week_start{0};
    std::optional<CaRevokeBucket> revoked_bucket;
};

/// One page of `list_issued_filtered`: the rows carry no `cert_pem` (an unbounded blob the list
/// never shows) and `total` counts every matching row in the SAME statement as the page. Rows
/// carry `revocation_reason`, so each row's bucket is visible.
/// A keyset position in `list_issued_filtered`'s order: the sort key of the last row served
/// (not_after for kExpiring/kExpired, revoked_at for the revoked kinds, issued_at otherwise)
/// and its serial_hex. The next page is the rows STRICTLY after it in the list's order, at the
/// same as_of, so a row leaving the selection between pages (a revoke of a page-1 row) can
/// never shift a later row past the page boundary the way an OFFSET does.
struct CaIssuedAfter {
    std::int64_t sort_key{0};
    std::string serial_hex;
    bool operator==(const CaIssuedAfter&) const = default;
};

struct CaIssuedPage {
    std::vector<IssuedCertRecord> rows;
    std::int64_t total{0};
    std::int64_t as_of{0}; ///< the instant the predicate used; pass it back to page one snapshot
    /// The position of the last row served when more rows follow it; nullopt = end of the list.
    std::optional<CaIssuedAfter> next;
};

class CaStore {
public:
    /// Borrows the shared pool and runs the `ca_store` schema migration on a pinned lease.
    /// `is_open()` is false if the lease was empty or the migration failed.
    explicit CaStore(pg::PgPool& pool);
    ~CaStore();

    CaStore(const CaStore&) = delete;
    CaStore& operator=(const CaStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// The shared pool this store borrows. Exposed so a caller that already
    /// holds a `CaStore*` can take an INDEPENDENT lease for its own purpose —
    /// e.g. `default_certs.cpp`'s bootstrap advisory lock (ADR-0053 UP-2 Gate 8
    /// fix, 2026-08-21), which needs a connection to hold a session advisory
    /// lock across a multi-call critical section, separate from this store's
    /// own per-call leasing.
    [[nodiscard]] pg::PgPool& pool() const noexcept { return pool_; }

    // ── Root ──────────────────────────────────────────────────────────────────

    /// The current root (id=1), if any. `nullopt` = a successful read finding none (a genuine,
    /// successful answer — e.g. operator-supplied certs, or before first-boot generation has
    /// run). `unexpected(msg)` (prefixed `kCaDbErrorPrefix`) is a genuine read failure — ADR-0036:
    /// a caller deciding whether to (re)generate/re-root MUST treat that as fail-closed (refuse),
    /// never fold it into the "no root" case. See `has_root()` for the narrower convenience that
    /// is safe to use ONLY where a degraded answer collapsing to "no root" is an acceptable,
    /// non-security-relevant default (documented per call site in the `.cpp` of callers).
    [[nodiscard]] std::expected<std::optional<CaRoot>, std::string> get_root();

    /// Convenience wrapper over `get_root()` for callers where a degraded read collapsing to
    /// "false" is an acceptable, conservative default (a background CRL-freshness sweep skipping
    /// a tick; the `/readyz` `ca_root` signal, where "can't prove a root exists" SHOULD read as
    /// unhealthy anyway). **Never use this to gate a decision to (re)generate or replace the root**
    /// — `default_certs.cpp`'s B-2 re-root guard calls `get_root()` directly for exactly this
    /// reason: a DB blip collapsing to "no root" there would let a fresh CA generation proceed and
    /// silently re-root a fleet that already has one.
    [[nodiscard]] bool has_root();

    /// Unconditionally REPLACES the root row (id=1) — the pre-migration `INSERT OR REPLACE`
    /// contract, kept verbatim for the two callers that legitimately intend an unconditional
    /// replace: PR6 subordinate-CA import (`ServerImpl::import_subordinate_chain`, an explicit,
    /// single-writer, operator-triggered re-root of an ALREADY-established root) and test seeding.
    /// **Never call this from first-boot root generation** — two instances racing this call over a
    /// shared Postgres would have the later writer silently clobber the earlier one's root
    /// (orphaning every agent enrolled under it in the instant between). Use `try_insert_root()`
    /// there. `unexpected("empty cert/key_ref")` on an invalid root; `unexpected(msg)` (prefixed
    /// `kCaDbErrorPrefix`) is a genuine write failure.
    [[nodiscard]] std::expected<void, std::string> set_root(const CaRoot& root);

    /// Race-safe first-boot root establishment (ADR-0053). `ON CONFLICT (id) DO NOTHING` — at
    /// most one caller's row is ever inserted. Returns the root now on file: the caller's own
    /// `root` echoed back if it won the race, or the ALREADY-ESTABLISHED root (some other writer's)
    /// if it lost. **The caller MUST compare the returned fingerprint against what it generated to
    /// learn which happened — never locally infer "I won" from anything but this return value.**
    /// A losing caller's own already-generated key material is NOT retroactively usable (nobody
    /// else holds its private key) — the caller's job on a loss is to discard its attempt and
    /// refuse to proceed as authoritative, not to keep operating under material nobody else
    /// recognises. `unexpected(msg)` (prefixed `kCaDbErrorPrefix`) is a genuine DB failure — the
    /// caller must NOT treat that as "I won" or "lost", only as "undetermined, retry/abort".
    [[nodiscard]] std::expected<CaRoot, std::string> try_insert_root(const CaRoot& root);

    // ── Issued inventory ────────────────────────────────────────────────────────

    /// Records a newly issued certificate. `unexpected("duplicate_serial: ...")` on a serial
    /// collision (PG unique-violation SQLSTATE 23505 on `ca_issued.serial_hex`) — the caller
    /// (server.cpp) treats ANY failure here as fail-closed (does not hand out an unrecorded cert),
    /// but a duplicate-serial collision is specifically retryable (mint a fresh serial and retry
    /// issuance) rather than a genuine outage; see the `.cpp` file header for #1276. Any other
    /// `unexpected(msg)` (prefixed `kCaDbErrorPrefix`) is a genuine write failure.
    [[nodiscard]] std::expected<void, std::string> record_issued(const IssuedCertRecord& rec);

    /// WP01: the live/revoked state of one agent identity, from one indexed read
    /// (`idx_ca_issued_agent_subject`, schema v6). `unexpected(msg)` (prefixed `kCaDbErrorPrefix`)
    /// is a genuine read failure: a caller deciding admission must treat it as "cannot tell" and
    /// refuse, never as "no leaf".
    [[nodiscard]] std::expected<AgentLeafState, std::string>
    agent_leaf_state(const std::string& agent_id);

    /// WP01: serials of the ACTIVE, unexpired agent leaves of `agent_id` (DB clock), for the
    /// post-issuance supersession sweep. Same read-failure contract as `agent_leaf_state`.
    [[nodiscard]] std::expected<std::vector<std::string>, std::string>
    live_agent_serials(const std::string& agent_id);

    /// The certificates (PEM, newest first, at most 8) of the ACTIVE, unexpired agent leaves of
    /// `agent_id`. For an agent that repeats a Register whose answer it never received. Same
    /// read-failure contract as `agent_leaf_state`.
    [[nodiscard]] std::expected<std::vector<std::string>, std::string>
    live_agent_leaf_pems(const std::string& agent_id);

    /// The (certificate, issuing chain) of the live leaf of `agent_id` whose private key signed
    /// `csr_pem`; nullopt when there is none. The chain is the one the signer returns (root, then
    /// its own chain). The error is a failed read: the caller must treat it as no match.
    [[nodiscard]] std::expected<std::optional<std::pair<std::string, std::string>>, std::string>
    recorded_leaf_for_csr(const std::string& csr_pem, const std::string& agent_id);

    /// WP01 (D4 / UP-1): in ONE transaction under a per-agent advisory lock, revoke (reason
    /// `kRevokeReasonReenrolled`) every ACTIVE, unexpired agent leaf of `agent_id` that is OLDER
    /// than `keep_serial` by `(issued_at, serial_hex)` (a total order), and nothing else.
    /// `keep_serial` must itself be an ACTIVE, unexpired agent leaf of the agent, else NOTHING is
    /// revoked and the call returns `unexpected`. Two concurrent re-enrolments each revoke only
    /// leaves older than their own, so neither can revoke the other's (or its own) fresh leaf;
    /// `issued_at` is stamped by the INSERT from the database clock and `revoked_at` is the database
    /// clock too. Residual: on an `issued_at` tie the serial tiebreak is arbitrary, so two leaves
    /// can both stay live until the next re-enrolment (never zero).
    [[nodiscard]] std::expected<std::vector<std::string>, std::string>
    revoke_older_agent_leaves(const std::string& agent_id, const std::string& keep_serial);

    /// The database clock in epoch seconds. Leaf `issued_at` is stamped from it (never from a
    /// replica's `system_clock`), so the newest-leaf order `revoke_older_agent_leaves` uses is one
    /// clock's order. `unexpected(msg)` is a genuine read failure.
    [[nodiscard]] std::expected<std::int64_t, std::string> db_now();

    /// `nullopt` = a successful read finding no such serial (or a non-hex serial — there is no
    /// such cert). `unexpected(msg)` (prefixed `kCaDbErrorPrefix`) is a genuine read failure.
    [[nodiscard]] std::expected<std::optional<IssuedCertRecord>, std::string>
    get_issued(const std::string& serial_hex);

    /// Newest-issued-first, `limit` clamped to [1, 10000] (bounded materialisation, matches the
    /// ladder's UP-5 precedent). `unexpected(msg)` (prefixed `kCaDbErrorPrefix`) is a genuine read
    /// failure; an empty inventory still returns success with an empty vector.
    [[nodiscard]] std::expected<std::vector<IssuedCertRecord>, std::string>
    list_issued(int limit = 200, int offset = 0);

    /// "Certificates issued by THIS CA", keyed on the STABLE pki::issuer_key_id (#1296) — NOT
    /// issuer_fingerprint, which a subordinate re-key would split into two values over one key and
    /// silently orphan the older population. An empty `issuer_key_id` returns an empty vector (the
    /// unpopulated-row sentinel is not a CA identity — see IssuedCertRecord::issuer_key_id).
    [[nodiscard]] std::expected<std::vector<IssuedCertRecord>, std::string>
    list_issued_by_key_id(const std::string& issuer_key_id, int limit = 200, int offset = 0);

    /// Upper bound on each window list of `issuance_stats` (a caller defect, refused, past it).
    static constexpr std::size_t kMaxStatsWindows = 16;

    /// Server-side bound on each dashboard statement (`SET LOCAL statement_timeout` inside the
    /// read's own transaction): a slow aggregate is cancelled (kQueryError) rather than holding a
    /// pooled connection. Migration v5's indexes keep the normal case far below it.
    static constexpr std::chrono::milliseconds kDashboardStatementTimeout{5000};

    /// The dashboard counts over the issued inventory (ADR-0070 D13): the as_of, the week
    /// starts, every window and the per-week series in ONE read-only aggregate statement, so the
    /// numbers are one snapshot against one clock reading. Computed at read time against the
    /// request's as_of (or the statement's own `now()`); nothing is stored or cached. Errors:
    /// kInvalidRequest (too many windows, a window outside 1..3650, weeks outside 1..104, a pinned
    /// as_of outside `as_of_bounds` on the database clock), else a degraded kind (`CaReadError`). Never touches the revoked rows' append-only trigger.
    [[nodiscard]] std::expected<CaIssuanceStats, CaReadError>
    issuance_stats(const CaIssuanceStatsRequest& req);

    /// The rows behind one of `issuance_stats`' counts, against `as_of` (nullopt = `now()` read
    /// by the same statement as the predicate and the page, as for the stats; the page echoes
    /// the value used, so a caller pages one snapshot by passing it back). `limit` is clamped to
    /// [1, 10000]. KEYSET paging (H2): `after` (nullopt = the first page) selects the rows
    /// strictly after that position; the page's `next` is the position to pass for the page
    /// after it (nullopt at the end). Order: kExpiring by not_after ascending, kExpired by
    /// not_after descending, kRevoked/kRevokedWeek by revoked_at descending, the rest by
    /// issued_at descending; serial_hex breaks ties in the same direction. Migration v5's
    /// (sort key, serial_hex) indexes serve each order. `as_of_bounds` bounds a pinned as_of on
    /// the database clock (CaAsOfBounds). Errors: kInvalidRequest (`days` outside 1..3650 on a
    /// windowed kind, a `revoked_bucket` on a kind that is not revoked, or a pinned as_of
    /// outside its bounds), else a degraded kind. Read-only.
    [[nodiscard]] std::expected<CaIssuedPage, CaReadError>
    list_issued_filtered(const CaIssuedFilter& filter, std::optional<std::int64_t> as_of,
                         int limit, std::optional<CaIssuedAfter> after = std::nullopt,
                         std::optional<CaAsOfBounds> as_of_bounds = std::nullopt);

    /// Revoke a cert. `Ok(true)` = a row transitioned Active → Revoked. `Ok(false)` = a genuine,
    /// successful business answer — the serial is unknown or already revoked (idempotent
    /// reject-without-state-change; callers audit this as `result=denied`, per
    /// `docs/pki-architecture.md`). `unexpected(msg)` (prefixed `kCaDbErrorPrefix`) is a genuine
    /// write failure — callers MUST NOT fold this into the `Ok(false)` case: doing so would
    /// falsely audit a database outage as "serial not found" (a false compliance record).
    ///
    /// `reason` is operator-supplied free text (REST, dashboard, MCP). A reason that collides with
    /// a SYSTEM revocation marker (`kRevokeReasonSuperseded` / `kRevokeReasonUnpublished` /
    /// `kRevokeReasonReenrolled`, compared
    /// trimmed and case-insensitively) is stored qualified as `operator-supplied: <text>`, so an
    /// operator-typed "superseded" can never be mistaken for the bookkeeping revocation the
    /// default-cert upgrade writes (#6016: that upgrade re-certifies a key whose leaf was revoked
    /// ONLY as superseded). The revoke itself always proceeds — revoking is a safety action.
    [[nodiscard]] std::expected<bool, std::string> revoke(const std::string& serial_hex,
                                                           const std::string& reason);

    /// Revoke on behalf of SYSTEM code (never an operator request): records `reason` verbatim, so
    /// it may be a system marker. Same return contract as `revoke()`. Callers: the default-cert
    /// bootstrap only (`default_certs.cpp`).
    [[nodiscard]] std::expected<bool, std::string> revoke_system(const std::string& serial_hex,
                                                                 std::string_view reason);

    /// True iff the presented serial is one of ours and currently revoked. **Deliberately stays a
    /// plain `bool`, not `std::expected`** — this is the mTLS-accept security gate
    /// (`is_peer_cert_revoked`), and the fail-closed contract IS the type: every degradation mode
    /// (a non-hex serial, a lease timeout, a query error) returns `true` ("treat as revoked,
    /// refuse") rather than exposing a third state a caller could accidentally fold into "not
    /// revoked" (mirrors `ApiTokenStore::validate_token`'s hot-path-degrades-to-the-safe-answer
    /// precedent). **Operational note:** during a sustained Postgres outage this means EVERY
    /// heartbeat/Subscribe/Register-reauth is rejected fleet-wide, not just genuinely-revoked
    /// agents — an operator must be able to tell "mass rejection because the DB is down" from
    /// "mass rejection because of a real revocation sweep" from logs/metrics alone, since the
    /// return value itself cannot distinguish them; see the `.cpp` for the distinct log line this
    /// degradation emits.
    [[nodiscard]] bool is_revoked(const std::string& serial_hex);

    /// The full currently-revoked set — feeds CRL construction directly. `unexpected(msg)`
    /// (prefixed `kCaDbErrorPrefix`) is a genuine read failure; **callers MUST treat this as an
    /// abort-the-publish signal, never as "empty = nobody is revoked"** — publishing a CRL built
    /// from a silently-empty read would un-revoke every real revocation in every cache that trusts
    /// it (ADR-0036; ADR-0053 "CRL version continuity").
    [[nodiscard]] std::expected<std::vector<IssuedCertRecord>, std::string> list_revoked();

    /// Serials-only revoked set — same WHERE clause as `list_revoked()` but no `cert_pem`
    /// (unbounded blob, grows forever — nothing prunes `ca_issued`) and no `ORDER BY` (CRL
    /// construction needs a stable, complete row set; the revocation-SWEEP caller below only
    /// needs set membership). Gate 8 fix (unhappy-path, 2026-08-21): the ~15s revocation-sweep
    /// tick used to share `list_revoked()` with CRL publishing, and that heavier query failing
    /// under load/lock contention while the cheaper point-lookup `is_revoked()` kept succeeding
    /// was a real, nameable corridor where the sweep silently stopped tearing down live streams
    /// for already-revoked agents while new connections were still correctly gated — a security
    /// control quietly not holding, not merely an availability blip. Same abort-never-empty
    /// contract as `list_revoked()`: `unexpected(msg)` is a genuine read failure, never "nobody
    /// is revoked".
    [[nodiscard]] std::expected<std::vector<std::string>, std::string> list_revoked_serials();

    /// Delete the NON-revoked issued-cert rows with the given issued_by — used to purge stale
    /// default-cert inventory on regeneration. Revoked rows are always kept: deleting one would
    /// make `is_revoked()` accept that cert again and drop it from every later CRL, and the
    /// revoked set must stay append-only for `has_unpublished_revocations()`. Best-effort /
    /// non-fatal by design (the caller logs and continues on failure); stays a plain `bool`.
    [[nodiscard]] bool delete_issued_by(const std::string& issued_by);

    // ── CRL versions ────────────────────────────────────────────────────────────

    /// Next CRL sequence number = MAX(version)+1, as a plain READ (tests / diagnostics). NOT an
    /// allocator: another publisher on any replica can take the number first. Production
    /// publishing goes through `publish_next_crl`, which allocates under the table lock.
    /// `unexpected(msg)` (prefixed `kCaDbErrorPrefix`) is a genuine read failure — never
    /// substitute a default number (ADR-0053 "CRL version continuity").
    [[nodiscard]] std::expected<std::uint64_t, std::string> next_crl_number();

    /// TEST SEEDING ONLY: persist a CRL version with a caller-chosen number. Plain autocommit
    /// INSERT with none of publish_next_crl's transaction-scoped timeouts (it queues behind the
    /// CRL table lock bounded only by the pool's own lock_timeout). Never a production
    /// publish path — composing this with `next_crl_number()` reads the revoked set outside the
    /// lock and breaks the superset guarantee `publish_next_crl` gives (PKI routed concern).
    /// Refuses version < 1, empty DER, and a duplicate version (never a silent clobber).
    [[nodiscard]] bool record_crl_for_test(const CrlVersionRecord& rec);

    /// True when the latest CRL was not built from the current revoked set — no CRL yet, a
    /// pre-v3 row, or a revocation (e.g. one whose own publish failed) that no committed CRL
    /// covers. Compares counts in one statement, never timestamps from different replicas'
    /// clocks. `unexpected(msg)` is a genuine read failure.
    [[nodiscard]] std::expected<bool, std::string> has_unpublished_revocations();

    /// The most recently published CRL, if any. Both "genuinely none published yet" and "a
    /// genuine read failure" already degrade safely to the SAME caller behaviour (the public
    /// `GET /api/v1/ca/crl` route serves 503 either way rather than ever synthesizing/serving a
    /// wrong CRL) — verified against every call site before choosing to keep this a plain
    /// `std::optional` rather than `std::expected` (ADR-0053).
    [[nodiscard]] std::optional<CrlVersionRecord> latest_crl();

    /// The latest CRL's version, `nextUpdate` and publish time without its DER (#6527), for the
    /// scrape-time freshness gauges. Unlike `latest_crl()` this tells "nothing published yet"
    /// (`nullopt` inside the expected) from "the read failed" (`unexpected`), because the caller
    /// must keep the last good reading on a failure and publish nothing when none exists.
    [[nodiscard]] std::expected<std::optional<CrlFreshness>, std::string> latest_crl_freshness();

    /// What a `CrlBuilder` returns: the signed DER plus the validity window it signed.
    struct BuiltCrl {
        std::vector<uint8_t> der;
        int64_t this_update{0};
        int64_t next_update{0};
    };

    /// Builds and signs the CRL for an allocated `crl_number` over the supplied `revoked`
    /// inventory. Runs INSIDE `publish_next_crl`'s transaction while the CRL table lock is held,
    /// so it must be pure CPU work — load the CA key BEFORE calling `publish_next_crl`, never in
    /// here. Returning `nullopt` or empty DER aborts the publish (e.g. a bad serial — fail closed)
    /// and consumes no number. It must not call back into this store.
    using CrlBuilder = std::function<std::optional<BuiltCrl>(
        uint64_t crl_number, const std::vector<IssuedCertRecord>& revoked)>;

    /// Why a publish did not commit. `RootChanged` is the only retryable outcome: the caller's
    /// expected issuer fingerprint no longer matches `ca_root` (a subordinate import landed
    /// between the caller's root read and the lock), so it must re-read the root, reload the
    /// key and try again.
    enum class PublishError { Failed, Busy, RootChanged };

    /// #4830: finer-grained cause underneath a `PublishError` — a bounded, metrics/audit-facing
    /// label, not a substitute for `kind`'s retry/skip control flow. The first 7 values are set
    /// inside `publish_next_crl`, at the site the corresponding `std::unexpected(...)` is
    /// returned; the last 4 belong to `CrlPublisher` (`server/core/src/crl_publisher.hpp`) for
    /// failures that never reach this store at all. Closed set — extend `kPublishFailReasonLabels`
    /// below in the same change as any new value, and keep the two declarations in lock-step
    /// order (indexed by `static_cast<size_t>(reason)`).
    enum class PublishFailReason {
        NoConnection,          ///< no pool connection within local_wait, or the txn-scoped
                               ///< bounds (set_config) themselves could not be applied
        LockTimeout,           ///< `LOCK TABLE ... SHARE ROW EXCLUSIVE MODE` timed out
        RootReadFailed,        ///< the under-lock root re-read query failed, OR (kind ==
                               ///< RootChanged) it succeeded but disagreed with the caller's
                               ///< expected fingerprint
        NumberReadFailed,      ///< `MAX(version)+1` read failed
        DegradedRevokedRead,   ///< the revoked-set read (`query_revoked_on`) failed
        BuildFailed,           ///< the `CrlBuilder` returned nullopt or an empty DER
        InsertOrCommitFailed,  ///< the INSERT failed, or the txn body returned true but COMMIT
                               ///< did not durably confirm (a lost COMMIT acknowledgement)
        KeyLoad,               ///< CrlPublisher: the CA key failed to load
        RootChangedTwice,      ///< CrlPublisher: the root changed on both attempts — giving up
        Busy,                  ///< the process-local `publish_mu_` was held past `local_wait`
        Exception,             ///< CrlPublisher: the build/signing step threw
        kCount,                ///< sentinel only — NOT a real reason; must stay last. Ties
                               ///< `kPublishFailReasonLabels`'s size to this enum's cardinality
                               ///< at compile time (governance #4828-#4832 follow-up) so a future
                               ///< 12th value that forgets to extend the label array fails the
                               ///< build instead of an unchecked out-of-bounds `operator[]` read
                               ///< at first occurrence.
    };

    /// Compact labels for `PublishFailReason`, in enum-declaration order. Drives both a metrics
    /// pre-seed loop and every increment site (`server.cpp`/`crl_publisher.cpp`) so a label
    /// string can never drift between the two — index with `static_cast<size_t>(reason)`.
    static constexpr std::array<std::string_view, 11> kPublishFailReasonLabels{
        "no_connection",         "lock_timeout",       "root_read_failed",
        "number_read_failed",    "degraded_revoked_read", "build_failed",
        "insert_or_commit_failed", "key_load",         "root_changed_twice",
        "busy",                  "exception",
    };
    static_assert(kPublishFailReasonLabels.size() ==
                      static_cast<std::size_t>(PublishFailReason::kCount),
                  "kPublishFailReasonLabels must have exactly one entry per PublishFailReason "
                  "value (excluding the kCount sentinel) — extend both in the same change");

    /// `publish_next_crl`'s error type: `kind` drives retry/skip control flow (unchanged since HA
    /// WS-6 6.1 — callers must keep branching on it, not on `reason`); `reason` is the finer
    /// #4830 cause. A 2-arg constructor (rather than relying on aggregate init) makes an
    /// incomplete `PublishFailure{kind}` a genuine compile error — aggregate init would otherwise
    /// silently value-initialize `reason` to `PublishFailReason::NoConnection` (enum value 0) on
    /// any future call site that forgets to supply it, mislabeling a real failure's Prometheus
    /// cause and audit detail.
    struct PublishFailure {
        PublishError kind;
        PublishFailReason reason;

        constexpr PublishFailure(PublishError k, PublishFailReason r) : kind(k), reason(r) {}
    };

    /// Upper bound on waiting for the CRL table lock, applied per transaction with
    /// `set_config('lock_timeout', …, true)` so it holds even when the DSN's `options=` /
    /// PGOPTIONS names its own timeouts, which replace the pool's. `statement_timeout` is set the same way.
    static constexpr std::chrono::milliseconds kCrlLockTimeout{5000};
    static constexpr std::chrono::milliseconds kCrlLeaseTimeout{2500}; // == the store's write-lease bound
    static constexpr std::chrono::milliseconds kCrlStatementTimeout{30000};

    /// The ONE production CRL publish path (HA WS-6 slice 6.1, closes #4126). Extend it; never
    /// compose `next_crl_number()` + `record_crl_for_test()` into a second one.
    ///
    /// One transaction: take `LOCK TABLE ca_store.ca_crl_versions IN SHARE ROW EXCLUSIVE MODE`,
    /// check `ca_root`'s fingerprint still equals `issuer_fingerprint` (when non-empty), read
    /// MAX+1, read the revoked set, build, INSERT, COMMIT. The lock serialises every publisher on
    /// every replica sharing the database — including writers that don't opt in, which an
    /// advisory lock would not stop — so crlNumbers are strictly increasing with no duplicates
    /// or gaps, and each new CRL contains every revocation the previous one did. A process-local
    /// timed mutex is taken first, so one process parks at most one pool connection on the
    /// lock. Not epoch-fenced: operator revocation publishes through here synchronously
    /// (two-dispatch-planes rule).
    ///
    /// Errors: `Busy` (another publish in this process still held the local mutex after
    /// `local_wait` — a holder can legitimately take longer, so this is an honest failure the
    /// freshness pass heals, not a stuck publisher),
    /// `RootChanged` (see above), `Failed` (lock timeout, read failure, build abort, insert
    /// failure, lost COMMIT ack). Nothing is reported as published unless the txn committed.
    /// `local_wait` bounds the wait for another publish in this process; pass zero from a
    /// background pass, which should skip rather than queue behind an operator publish.
    [[nodiscard]] std::expected<CrlVersionRecord, PublishFailure>
    publish_next_crl(const CrlBuilder& build, const std::string& issuer_fingerprint = {},
                     const std::string& issuer_key_id = {},
                     std::chrono::milliseconds local_wait = kCrlLeaseTimeout + kCrlLockTimeout);

private:
    /// Shared body of `revoke` / `revoke_system`: `reason` is written exactly as given.
    [[nodiscard]] std::expected<bool, std::string> revoke_impl(const std::string& serial_hex,
                                                               std::string_view reason);

    pg::PgPool& pool_;
    bool open_{false};
    /// Taken (bounded) before `publish_next_crl` acquires a lease, so concurrent publishers in
    /// one process queue here instead of each parking a shared-pool connection on the table lock.
    std::timed_mutex publish_mu_;
};

} // namespace yuzu::server
