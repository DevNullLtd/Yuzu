#pragma once

/// @file access_review_model.hpp
/// Pure read-model for Periodic Access Reviews (SOC 2 CC6.2) — a
/// cross-principal enumeration of the DIRECT role grants currently on record
/// across all three RBAC principal types (user / group / engine). No
/// route/store-write dependency: this file only READS other stores and
/// projects the result into `AccessReviewRow`. The persistence of a review
/// CAMPAIGN (which freezes a population and records reviewer decisions) is a
/// separate concern — `access_review_store.hpp`.
///
/// UP-1 (governance hardening round, HIGH — completeness): the export's
/// SPINE is the grant tables, not any roster. `build_access_review` reads
/// EVERY role grant on record — fleet-wide (`rbac_store.principal_roles`) AND at
/// management-group scope (`management_group_store.management_group_roles`, #6969) — through
/// ONE query owner, `AccessReviewGrantOwner::read_all_checked()`, in ONE statement on one
/// snapshot, and groups it by (principal, scope). A principal holding a live grant ALWAYS
/// produces a row per scope it holds a grant at, even when its `principal_id` matches nothing
/// in the users/groups/engine-principal rosters (a since-deleted user, a stale IdP-
/// provisioned row, or an OIDC/SSO principal minted outside any roster,
/// e.g. `oidc:<iss>#<sub>`) — such a row is enriched as an "orphan"
/// (`display_name = principal_id`, `source = "orphan"`,
/// `lifecycle_state = "unknown"`) rather than silently omitted. The prior
/// design walked the three ROSTERS and asked RBAC per member — a grant
/// belonging to a principal outside every roster was a silent false
/// negative in exactly the evidence CC6.2 exists to produce; walking the
/// grant tables directly makes that omission structurally impossible. The
/// rosters (`AuthDB::list_users_including_inactive`, `RbacStore::list_groups_checked`,
/// `EnginePrincipalStore::list_all_checked`) are still read, but only to
/// ENRICH a grant-table row with display metadata — a principal with ZERO
/// grants produces no row (nothing to review), which is the intended scope
/// narrowing: this export answers "who currently has access", not "who
/// exists". An IdP or RBAC group that holds a grant appears as ONE row; its members are not
/// listed (out of scope).
///
/// One snapshot, and its limit (#6969): the two grant tables are read in one statement, so a
/// grant moved between fleet and group scope by a concurrent writer is listed exactly once.
/// That guarantee covers the GRANT SPINE only: the role-permission memo and the roster reads are
/// separate statements, so a roster read that is a moment older changes a row's display
/// metadata, never whether a grant appears.
///
/// R1 (error propagation, codex BLOCK): a compliance export that silently
/// drops rows on a transient read failure is worse than one that fails
/// loudly — a partial grant set that reads as "the complete list" is a false
/// negative in exactly the evidence this feature exists to produce.
/// `build_access_review` therefore returns `std::unexpected` on the FIRST
/// read failure it hits (across the grant read, a NULL grant owner, role-permission table,
/// users, groups, engine principals, and API tokens) and NEVER a partial
/// result. Every bulk read this function drives uses a
/// `std::expected`-returning accessor: `AccessReviewGrantOwner::read_all_checked`
/// and four store accessors (`list_all_role_permissions_checked`,
/// `get_role_permissions_checked`, `list_groups_checked`,
/// `EnginePrincipalStore::list_all_checked`), the four added/existing
/// specifically because the pre-existing bare-vector form swallows a query
/// error to an indistinguishable-from-empty result — see the doc comments on
/// those methods. Roster reads (users/groups/engines)
/// are enrichment-only in the row-population sense (UP-1 above) but are
/// STILL required reads here — a dropped roster read would silently blank
/// every row's display metadata rather than fail loudly, which R1 rules
/// out just as much as a dropped grant read would.
///
/// R2 (per-principal-type permission computation, codex BLOCK, perf-
/// hardened): `RbacStore::get_effective_permissions(username)` is
/// USER-keyed — it resolves direct user grants, group-membership-derived
/// grants, AND direct engine grants via one three-way UNION
/// (`RbacStore::collect_roles`). Calling it with a GROUP name would
/// silently look up `principal_type='user' AND principal_id=<group name>`
/// plus a (vacuous) group-membership check for a "user" named after the
/// group — never the group's own grants. This model therefore NEVER calls
/// `get_effective_permissions`. Instead, for ALL principal types uniformly,
/// it expands the DIRECT role names a grant-table group already produced
/// (this is also why the exported `roles` field is direct-only, not
/// group-inheritance-resolved, for a user row: mirrors the no-admin
/// auditor route's own direct-grant-only treatment of engine principals) to
/// a distinct `allow`-permission set via a `role_name -> permission set`
/// map built ONCE from `list_all_role_permissions_checked()` — not
/// re-queried per role per principal, which is the perf fix for the N×M
/// fan-out the prior per-roster-member walk incurred. For an ENGINE
/// principal this produces the SAME result `get_effective_permissions
/// (engine_id)` would (the engine UNION arm in `collect_roles` only
/// ever contributes an engine principal's own direct grants — engines are
/// never group members). For a USER this is narrower than
/// `get_effective_permissions` (it excludes group-inherited roles) — a
/// user's group-derived access is still fully visible in this same export,
/// on that GROUP's own row. A follow-up could add a "resolved effective
/// access" column that flattens group inheritance onto the user row;
/// deferred here to avoid inventing a reverse group-membership bulk
/// accessor RbacStore does not currently expose.
///
/// Not part of the R1 error-propagation contract: `ApiTokenStore` (used only
/// to enrich an engine row's `last_activity_ms` via its most recent
/// non-revoked credential's `last_used_at`) and `DirectorySync` (used only to
/// best-effort enrich a user row's `owner_or_email`) are OPTIONAL enrichment
/// — a null pointer, or (for DirectorySync, whose `get_synced_users` has no
/// `std::expected` surface at all) an empty/unavailable read, degrades that
/// one field rather than failing the whole export. A genuine
/// `ApiTokenStore::list_tokens` READ FAILURE (store present, query erred)
/// DOES propagate — the pointer being present makes it part of the read set
/// this call promised to read completely.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json_fwd.hpp>

#include "access_review_inflight.hpp" // the lease an AccessReviewPopulation holds
#include "access_review_store.hpp" // GrantRef, the element type freeze_population builds

namespace yuzu::server {

class AuthDB;
class RbacStore;
class EnginePrincipalStore;
class ApiTokenStore;
class DirectorySync;
class AccessReviewGrantOwner;

/// One row of the cross-principal access-review export. One row per
/// (principal, scope) pair HOLDING AT LEAST ONE GRANT (UP-1, file header) — a
/// principal with zero grants produces no row, and a principal holding grants at
/// fleet scope and on a management group has one row for each.
struct AccessReviewRow {
    std::string principal_type; ///< "user" | "group" | "engine" — as recorded on the grant row;
                                ///< see UP-1 for the unrecognised-type defensive fallback
    std::string principal_id;
    std::string display_name; ///< username / group name / engine display_name; == principal_id
                              ///< when the grant is orphaned (UP-1 — no matching roster row)
    std::string owner_or_email; ///< user: email if resolvable via DirectorySync, else ""; group: "";
                                 ///< engine: owner_username; orphan: ""
    std::vector<std::string> roles; ///< DIRECT role grants only — see file header R2 note
    int effective_permission_count{0}; ///< distinct (securable_type,operation) allow-permissions
                                        ///< the `roles` above grant, computed type-correctly; on a
                                        ///< group-scoped row a role the group store refuses is
                                        ///< listed but not counted (#7858)
    std::int64_t last_activity_ms{0};  ///< epoch ms; 0 when unknown/not applicable
    std::string last_activity_kind;    ///< "last_used" | "n/a"; only an engine principal with a
                                       ///< recorded use is "last_used"
    std::string classification;        ///< engine: "internal"|"external"; else ""
    std::string lifecycle_state;       ///< engine: "active"|"revoked"; user: "active"|"disabled"
                                        ///< (per AuthDB::list_users_including_inactive's is_active
                                        ///< flag — a disabled user still holding a grant is matched
                                        ///< evidence, NOT an orphan); group: ""; orphan: "unknown"
    std::string source; ///< "local" | "scim" | "idp" | "engine" | "orphan" — best-effort
                        ///< normalisation of the principal's provenance ("orphan" = grant with no
                        ///< matching roster row, UP-1); see the .cpp for the exact mapping
    /// The scope the row's grants are held at (#6969): `""` is fleet-wide, any other value is a
    /// management group's id. One row per (principal_type, principal_id, scope): a principal
    /// holding the same role at fleet scope and on a group has two rows, each with its own
    /// `roles` and `effective_permission_count`. Part of the identity a campaign freezes and an
    /// attestation names (`GrantRef::scope_group_id`).
    std::string scope_group_id;
    /// The group's name when the row was built (freeze-time evidence), `""` for a fleet-wide row
    /// or when the name is unavailable (a blank name, or the group row was not found). Written
    /// into the frozen snapshot as `scope_group_name`; a snapshot written before that key existed
    /// has none, and a reader treats it as `""`.
    std::string scope_group_name;
    /// False when this row's group role rows named a group with no group row (the foreign key
    /// forbids it, so this means the key was bypassed). The row is KEPT (clause 3). Not on the
    /// wire: the owner logs it, and the renderers show "name unavailable" for any empty name.
    bool scope_group_found{true};
};

/// One grant as `AccessReviewGrantOwner` reads it: a role held by a principal at fleet scope
/// (`scope_group_id` empty) or on one management group. Pure data; the owner includes this
/// header, not the reverse.
struct ScopedGrant {
    std::string principal_type;
    std::string principal_id;
    std::string role_name;
    std::string scope_group_id;      ///< "" = fleet-wide
    std::string scope_group_name;    ///< "" for fleet, or when the group row has a blank name
    bool scope_group_found{true};    ///< false: a group role row with no group row
};

/// The wire word for a scope id: `""` (fleet-wide) is `"fleet"`, any other id is
/// `"management_group"`. The ONE mapping, so no surface re-derives it.
[[nodiscard]] constexpr std::string_view scope_kind(std::string_view scope_group_id) noexcept {
    return scope_group_id.empty() ? std::string_view{"fleet"}
                                  : std::string_view{"management_group"};
}

/// The rows `build_access_review` returns, plus the in-flight lease that bounds how many of them
/// exist at once (`access_review_inflight.hpp`, #6969). It IS a `std::vector<AccessReviewRow>`,
/// so every reader (`to_csv`, `freeze_population`, iteration) takes it unchanged. Keep the object
/// alive for as long as the rows are in use: the slot is returned when the last holder of the
/// lease is destroyed, so a handler that copies the rows out and drops the object early defeats
/// the bound. A view that outlives it (the Access page) copies `lease()` along with the rows.
class AccessReviewPopulation : public std::vector<AccessReviewRow> {
public:
    AccessReviewPopulation() = default;
    explicit AccessReviewPopulation(AccessReviewInflightBudget::Lease lease) noexcept
        : lease_(std::move(lease)) {}
    /// Move-only on purpose: a copy would duplicate every row under ONE slot and double-count the
    /// memory the budget exists to bound. A caller that needs the slot to outlive this object
    /// (the Access page view) copies `lease()` explicitly.
    AccessReviewPopulation(AccessReviewPopulation&&) noexcept = default;
    AccessReviewPopulation& operator=(AccessReviewPopulation&&) noexcept = default;
    AccessReviewPopulation(const AccessReviewPopulation&) = delete;
    AccessReviewPopulation& operator=(const AccessReviewPopulation&) = delete;
    [[nodiscard]] const AccessReviewInflightBudget::Lease& lease() const noexcept { return lease_; }

private:
    AccessReviewInflightBudget::Lease lease_;
};

/// Build the full cross-principal access-review export. `users`, `rbac`, `engines` and `grants`
/// are REQUIRED — a null pointer, or a store that reports itself closed, fails the whole call
/// with `std::unexpected` (this export cannot honestly represent "some principal types
/// unavailable", or "fleet grants only", as a partial result). `tokens` and `dirsync` are
/// OPTIONAL enrichment (see file header); pass `nullptr` to skip that enrichment without failing
/// the export. `grants` has NO default: a caller that forgets the owner must fail loudly, never
/// quietly list fleet grants only (the #6969 defect).
///
/// One row per (principal_type, principal_id, scope), ordered by (type, id) then scope with the
/// fleet-wide row first. `rbac` is still needed for the role-permission memo, the groups
/// roster and the enforcement label; the grants no longer come from it.
///
/// In-flight budget (#6969): at most `AccessReviewGrantOwner`'s limit of populations exist at
/// once; a call past it returns `std::unexpected` (retryable, counted
/// `yuzu_access_review_grant_read_degrade_total{reason="concurrency_budget"}`) and builds nothing.
/// The returned object holds the slot until it is destroyed.
///
/// R1: returns `std::unexpected(msg)` on the FIRST read failure encountered
/// (the grant read, the bulk role-permission read, or the
/// user/group/engine-principal/token roster reads) — never a partial
/// `vector<AccessReviewRow>`.
[[nodiscard]] std::expected<AccessReviewPopulation, std::string>
build_access_review(AuthDB* users, RbacStore* rbac, EnginePrincipalStore* engines,
                    ApiTokenStore* tokens, DirectorySync* dirsync,
                    const AccessReviewGrantOwner* grants);

/// Expand export rows into the grants a campaign freezes at open: one `GrantRef` per (row, role)
/// pair, in row order then role order, each carrying the row's non-role fields as an opaque JSON
/// snapshot (freeze-time evidence; a later grant revoke does not change it). A row with no roles
/// yields nothing. Pure. The ONE builder for both open-campaign handlers (REST and MCP): the
/// snapshot key set and order are what the store's frozen-owner backstop and the stored evidence
/// depend on (the engine owner is written under `kSnapshotOwnerKey`), so never hand-build a
/// `GrantRef` in a handler.
[[nodiscard]] std::vector<GrantRef> freeze_population(const std::vector<AccessReviewRow>& rows);

/// The number of export rows held at management-group scope (a nonempty `scope_group_id`). The
/// unit of the `group_scoped_rows=` audit token on `access_review.exported`: ROWS, one per
/// principal per scope, so it is at most `rows.size()`. One helper for the three export sites.
[[nodiscard]] std::size_t count_group_scoped_rows(const std::vector<AccessReviewRow>& rows) noexcept;

/// The number of frozen grants at management-group scope. The unit of the `group_scoped_grants=`
/// audit token on `access_review.campaign_opened`: GRANTS, one per (row, role), so it is at most
/// `frozen.size()` (the `grants=` token's own unit). The two names differ because the units do.
[[nodiscard]] std::size_t count_group_scoped_grants(const std::vector<GrantRef>& frozen) noexcept;

/// Serialize rows to CSV (leading metadata line + header + one row per
/// principal). `roles` is semicolon-joined within a field. RFC 4180-style
/// escaping: any field containing a comma, double-quote, or newline is
/// wrapped in double quotes with interior double-quotes doubled. CWE-1236
/// (CSV/formula injection) hardening: any field whose first byte is one
/// Excel/Sheets treats as a formula trigger (`=`, `+`, `-`, `@`, tab, CR) is
/// prefixed with a literal `'` BEFORE the RFC-4180 quoting pass — several
/// fields here (principal_id/display_name/owner_or_email/role names) are
/// influenceable by an external identity provider (SCIM username, engine
/// display_name), so this is not a theoretical input. See the `.cpp`
/// `csv_field` for the exact character set.
///
/// A3 (RBAC delivery plan): the FIRST line is an unconditional metadata
/// comment, `# rbac_enforcement=<enabled|disabled|degraded>\r\n`, carrying
/// `rbac_enforcement` (caller-supplied — typically
/// `access_review_rbac_enforcement()`'s result, computed once alongside
/// the same row population; never re-derived here, so this function gains
/// no `RbacStore` dependency of its own). Present even when `rows` is
/// empty, so a zero-grant population is never ambiguous with "the stamp
/// was omitted". This line is emitted verbatim (not `csv_field`-escaped) —
/// the value is always one of the three fixed literals above, never
/// externally influenced, so RFC 4180/CWE-1236 handling does not apply to
/// it. A consumer parsing this file as strict single-header tabular data
/// skips this first line before the real header row (documented in
/// `docs/user-manual/rest-api.md`'s CSV section). This CSV is the
/// RETAINED, OFFLINE evidence artifact an auditor pulls
/// (`docs/security-reviews/access-reviews-2026-07-21.md`), so the stamp
/// must travel WITH the file, not only its JSON sibling response.
[[nodiscard]] std::string to_csv(const std::vector<AccessReviewRow>& rows,
                                 const std::string& rbac_enforcement);

/// A3 (RBAC delivery plan) — "enabled" | "disabled" | "degraded" enforcement
/// stamp for the SAME cross-principal export `build_access_review` produces.
/// Kept as a separate call rather than folded into `AccessReviewRow`/the
/// returned vector: the value is fleet-wide, not per-row, so every caller
/// stamps it ONCE alongside the row list — both for the live export (GET
/// .../export) and for the frozen campaign row `access_review_store.hpp`
/// persists at `open_campaign` time (SOC 2 CC6.2 evidence should say whether
/// the grant population it lists was actually enforced when frozen). Thin
/// wrapper over `rbac_enforcement_label()`/`to_string()` (`rbac_store.hpp`)
/// — see that pair for the exact three-way derivation and its relationship
/// to `rbac_enforcement_in_effect()`. `rbac` may be null (degrades to
/// `"degraded"`, matching `rbac_enforcement_label(nullptr)`).
[[nodiscard]] std::string access_review_rbac_enforcement(const RbacStore* rbac);

/// Longest campaign id any surface accepts (the store mints 16 hex digits; this is wider).
inline constexpr std::size_t kCampaignIdMaxLen = 64;

/// The refusal text every surface (REST 400, MCP invalid-params) returns for an id that fails
/// `valid_campaign_id`, so the two transports cannot drift.
inline constexpr std::string_view kCampaignIdInvalidMessage =
    "campaign id must be 1-64 characters of A-Z, a-z, 0-9, _ or -";

/// Longest `principal_type` / `principal_id` and `role_name` an attestation names, in bytes. The
/// cap bounds what a caller can make an audit row (and a log line) carry before any existence
/// proof, and must still admit every grant the stores can freeze: an OIDC principal is
/// `oidc:<iss>#<sub>` with `iss` and `sub` each capped at 255 bytes by `oidc_provider.cpp` (about
/// 516 bytes), a SAML principal caps each component the same way, and an IdP group is stored as
/// `<source>:<external_id>` with an external id up to 512 bytes (`kMaxExternalIdLength` in
/// `rbac_store.cpp`). A group role assignment is bounded to the same 1024 where it is written
/// (`ManagementGroupStore::assign_role`, `kMgmtGroupPrincipalIdMaxBytes` in `mgmt_group_limits.hpp`,
/// pinned equal in access_review_model.cpp). `RbacStore::create_role` and the engine principal id
/// carry no length cap of their own, so 1024 is a bound on what is attestable, not a proven upper
/// bound of every store. `open_campaign` refuses a grant whose `principal_id` or `role_name` is
/// longer (or any key field empty) and names the first one, so a campaign never holds a grant that
/// cannot be attested.
/// A row carries at most three such fields (`audit_token` neutralises bytes but does not shorten
/// them), so an audit row stays under about 3.3 KiB.
inline constexpr std::size_t kPrincipalIdMaxLen = 1024;
inline constexpr std::size_t kRoleNameMaxLen = 1024;

/// The refusal text REST (400) and MCP (invalid-params) return for an attestation grant field that
/// is over its cap or holds a NUL byte, so the two transports (and the store backstop, which
/// prefixes `bad_request: `) cannot drift. At an attest an EMPTY field keeps its own "required"
/// refusal; `open_campaign` answers an empty key field with this text too, followed by a bounded
/// pointer to the first offending grant, so it never starts a campaign it could not complete. The
/// number is spelled out in the text, so the `static_assert`s below pin it to the constants:
/// change the text and the asserts together with `kPrincipalIdMaxLen`/`kRoleNameMaxLen`.
inline constexpr std::string_view kGrantFieldInvalidMessage =
    "principal_type, principal_id and role_name must be 1-1024 bytes without NUL";
static_assert(kPrincipalIdMaxLen == 1024 && kRoleNameMaxLen == 1024,
              "kGrantFieldInvalidMessage spells out 1024: update the text with the constants");

/// Most decisions one grant keeps. `record_attestation` refuses the next one (`bad_request:` +
/// `kDecisionCapMessage`, nothing written) and `get_campaign(id, true)` returns at most this many
/// history entries per grant (the latest), so one grant cannot make a read or a response grow
/// without bound (for rows written through the application path; rows added by other means, such
/// as owner-level SQL with the guard triggers disabled, are outside that guarantee).
/// `decision_seq` stays the total count: a consumer detects a truncated history as
/// `decision_seq > history.size()`. Same type as `decision_seq`. The count alone does not bound a
/// campaign with many grants: superseded entries also return a justification preview only
/// (`kHistoryJustificationPreviewChars`, access_review_store.hpp).
inline constexpr std::int32_t kMaxDecisionsPerGrant = 100;

/// The refusal text REST (400) and MCP (invalid-params) return for a decision past the cap, so the
/// two transports (and the store, which prefixes `bad_request: `; the handlers strip that prefix
/// for this one refusal) cannot drift. It spells out 100, pinned below.
inline constexpr std::string_view kDecisionCapMessage =
    "this grant already has the maximum number of recorded decisions (100) in this campaign; no "
    "further decision can be recorded on it. To review it again, open a new campaign (closing "
    "this one is a separate choice: it leaves every undecided grant pending). If an earlier "
    "attempt may have been recorded, read the campaign first";
static_assert(kMaxDecisionsPerGrant == 100,
              "kDecisionCapMessage spells out 100: update the text with the constant");

/// The store's in-transaction refusal when the reviewer owns the engine principal named by the
/// grant's FROZEN snapshot (`owner_or_email`, written at campaign open). The route layer reads the
/// owner live before the write; this is the backstop for an ownership transfer since the campaign
/// opened, so a former owner stays refused. Carries the `forbidden: ` class prefix; the gate maps
/// it to the engine-owner outcome (same 403 body).
inline constexpr std::string_view kStoreForbiddenEngineOwner =
    "forbidden: reviewer owned the engine principal named by this grant when the campaign opened";

/// The key under which a frozen grant snapshot carries the engine principal's owner
/// (`owner_username` for an engine row). `freeze_population` (the one open-campaign builder) WRITES
/// it and the store's frozen-owner backstop READS it: one name, so a rename cannot silently
/// disable the backstop.
inline constexpr const char* kSnapshotOwnerKey = "owner_or_email";

/// The `bad_request: ` prefix the store puts on a refusal it classifies as the caller's.
inline constexpr std::string_view kBadRequestPrefix = "bad_request: ";

/// The wire text of the cap refusal: the store's `bad_request: <kDecisionCapMessage>` without the
/// classification prefix, or `nullopt` for any other store error. Exact match, so no other
/// `bad_request:` string changes behaviour.
[[nodiscard]] inline std::optional<std::string_view>
decision_cap_wire_message(std::string_view store_error) noexcept {
    if (store_error.size() == kBadRequestPrefix.size() + kDecisionCapMessage.size() &&
        store_error.starts_with(kBadRequestPrefix) &&
        store_error.substr(kBadRequestPrefix.size()) == kDecisionCapMessage)
        return kDecisionCapMessage;
    return std::nullopt;
}

/// Longest scope group id, in bytes (a real management-group id is 12). It matches the
/// management-group id contract, `kMgmtGroupIdMaxBytes` (256, `mgmt_group_limits.hpp`), so a group
/// id the group store accepts can always be frozen and attested; access_review_model.cpp pins the
/// two equal. Enforced by ONE helper, `scope_group_id_within_bounds`, at freeze (`open_campaign`
/// refuses a `GrantRef` over it, so a campaign can never hold a row its attest endpoint would
/// always refuse) and at attest.
inline constexpr std::size_t kScopeGroupIdMaxLen = 256;

/// The store's refusal text (prefixed `bad_request: `) for a scope id over the cap or holding a
/// NUL byte. It spells out 256, pinned below. The empty id is valid: it is fleet-wide.
inline constexpr std::string_view kScopeGroupIdInvalidMessage =
    "scope_group_id must be at most 256 bytes without NUL";
static_assert(kScopeGroupIdMaxLen == 256,
              "kScopeGroupIdInvalidMessage spells out 256: update the text with the constant");

/// True when a scope id is within `kScopeGroupIdMaxLen` and free of a NUL byte (`pg/pg_exec.hpp`
/// binds `c_str()`, so a NUL would truncate the bound value and name a different scope). The empty
/// id (fleet-wide) passes; whether a scope is REQUIRED is the caller's own rule.
[[nodiscard]] inline bool scope_group_id_within_bounds(std::string_view scope_group_id) noexcept {
    return scope_group_id.size() <= kScopeGroupIdMaxLen &&
           scope_group_id.find('\0') == std::string_view::npos;
}

/// True when `principal_type`, `principal_id`, `role_name` and `scope_group_id` are each within
/// their cap and free of a NUL byte (emptiness is the caller's own check; an empty scope is
/// fleet-wide). `pg/pg_exec.hpp` binds `c_str()`, so a NUL would truncate the bound value and name
/// a different grant than the one audited.
[[nodiscard]] inline bool attest_grant_fields_within_bounds(std::string_view principal_type,
                                                            std::string_view principal_id,
                                                            std::string_view role_name,
                                                            std::string_view scope_group_id) noexcept {
    const auto ok = [](std::string_view s, std::size_t cap) {
        return s.size() <= cap && s.find('\0') == std::string_view::npos;
    };
    return ok(principal_type, kPrincipalIdMaxLen) && ok(principal_id, kPrincipalIdMaxLen) &&
           ok(role_name, kRoleNameMaxLen) && scope_group_id_within_bounds(scope_group_id);
}

/// The refusal texts of `parse_attest_scope`, shared by REST (400) and MCP (invalid-params) so the
/// two transports cannot drift. Each ends with the same action: send `scope` (and `scope_group_id`)
/// exactly as listed on the grant's row in the campaign. None promises the caller can read the
/// campaign: Attest without Read is a separate, known gap (#7183). 256 is spelled out and pinned
/// to `kScopeGroupIdMaxLen`.
inline constexpr std::string_view kAttestScopeInvalidMessage =
    "scope is required and must be \"fleet\" or \"management_group\"; send scope as listed on the "
    "grant's row in the campaign";
inline constexpr std::string_view kAttestScopeFleetIdMessage =
    "scope_group_id must be absent or empty when scope is \"fleet\"; send scope and scope_group_id "
    "as listed on the grant's row in the campaign";
inline constexpr std::string_view kAttestScopeGroupIdMessage =
    "scope_group_id is required when scope is \"management_group\" and must be a nonempty string "
    "of at most 256 bytes without NUL; send scope and scope_group_id as listed on the grant's row "
    "in the campaign";
static_assert(kScopeGroupIdMaxLen == 256,
              "kAttestScopeGroupIdMessage spells out 256: update the text with the constant");

/// The ONE parser of the scope of an attestation request, used by REST and MCP (#6969). It reads
/// the PARSED body, because the string helpers of both transports turn a missing or non-string
/// value into "" and so cannot tell "fleet" from "forgot". Rules: `scope` is REQUIRED, a string,
/// `"fleet"` or `"management_group"` (missing, null, any other type or value is refused). `"fleet"`
/// takes a `scope_group_id` that is absent or `""` (anything else, including null and a non-string,
/// is a contradiction and refused). `"management_group"` requires a nonempty string
/// `scope_group_id` within `scope_group_id_within_bounds`. `scope_group_name` is output only and is
/// never read. On success the value is the scope group id (`""` for fleet), which is what
/// `AccessReviewStore::record_attestation` takes; on refusal it is the wire text. A parse refusal is
/// the caller's to correct and offers no retry hint.
[[nodiscard]] std::expected<std::string, std::string> parse_attest_scope(const nlohmann::json& body);

/// The group name a frozen `grant_snapshot` carries as `scope_group_name`, or `""` when the key is
/// absent (a snapshot written before it existed), not a string, or the snapshot is not JSON. It is
/// the NAME only: the scope itself always comes from the attestation row's column, never from the
/// snapshot.
[[nodiscard]] std::string snapshot_scope_group_name(std::string_view grant_snapshot_json);

/// What a Scope table cell shows, plain text (the caller HTML-escapes both fields): `Fleet-wide`
/// for a fleet-wide grant; `Group: <name>` with the id as the tooltip for a group; `Group: name
/// unavailable (<id>)` when the name is empty. Never empty, never "not found".
struct ScopeCell {
    std::string text;
    std::string title; ///< the group id for a named group, else ""
};
[[nodiscard]] ScopeCell scope_cell(std::string_view scope_group_id,
                                   std::string_view scope_group_name);

/// The single shared campaign id validator: 1..kCampaignIdMaxLen bytes, each in `[A-Za-z0-9_-]`.
/// REST, MCP, the Access page and the Settings campaign fragment all call this;
/// never fork a second copy. It tests every byte of the view, so an embedded NUL is rejected:
/// `pg/pg_exec.hpp` binds `c_str()`, so a NUL (httplib decodes `%00` in a route capture to a real
/// one) would truncate the bound id and read or write a different row than the one named. The
/// accepted alphabet excludes every URL-significant byte, so an id that passes can be placed in a
/// query value or a path segment unchanged.
[[nodiscard]] inline bool valid_campaign_id(std::string_view id) noexcept {
    if (id.empty() || id.size() > kCampaignIdMaxLen)
        return false;
    for (const unsigned char c : id) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

/// Longest campaign title any surface accepts, in bytes. A title is a short human label (the
/// examples are "Q3 2026 Access Review"), and it is the one caller-supplied free-text field of
/// `open_access_review` that is stored for good (campaigns are never pruned) and returned by every
/// list read, so it is bounded like the other fields. A longer title is refused with 400 before
/// anything is written; no audit row is written for it.
inline constexpr std::size_t kCampaignTitleMaxLen = 256;

/// The refusal text REST (400) and MCP (invalid-params) return for a title over the cap, and the
/// store backstop's text (which prefixes `bad_request: `). It spells out 256, pinned below.
inline constexpr std::string_view kCampaignTitleTooLongMessage = "title must be at most 256 bytes";
static_assert(kCampaignTitleMaxLen == 256,
              "kCampaignTitleTooLongMessage spells out 256: update the text with the constant");

/// The refusal text REST (400) and MCP (invalid-params) return for a title holding a NUL byte, so
/// the handlers refuse it before the grant population is read and the store's backstop (the same
/// text with `bad_request: ` in front) cannot drift from them. `pg/pg_exec.hpp` binds `c_str()`,
/// so a NUL would truncate the stored title.
inline constexpr std::string_view kCampaignTitleNulMessage = "title contains a NUL byte";

/// The refusal text REST (400) and MCP (invalid-params) return for a PRESENT `justification` that
/// is not a JSON string. Absent and JSON null both mean "no justification"; any other type used to
/// be read as the empty string, so the decision was recorded without the note the reviewer sent
/// and the call answered 200. The entry is append-only, so the lost note could only be superseded.
inline constexpr std::string_view kJustificationTypeMessage = "justification must be a string";

} // namespace yuzu::server
