#pragma once

/// @file agent_decommission.hpp
/// The agent-decommission cascade (ADR-3018 Decision 11 / roadmap D-3): a single
/// entry point that fans `delete_agent(agent_id)` across EVERY per-agent store,
/// so that an operator decommission CAN durably erase a machine's stored rows (see
/// "WHAT `Deleted` MEANS IS PER STORE" below for what that means per store).
/// This is the GDPR-erasure MECHANISM half; the per-store `delete_agent` methods
/// exist on each store but had ZERO production callers before this seam (they
/// were invoked only from unit tests). The PRODUCTION TRIGGER is now LIVE:
/// `DELETE /api/v1/sle/agents/{id}` — see `sle_routes.cpp`. It is gated on ONE
/// SCOPED securable, `Decommission:Delete` (ADR-3018 Decision 9, amended Wave 7
/// PR7.2), that authorizes for the cascade's WHOLE blast radius rather than the
/// per-store securables each store's READ routes gate on, plus audit-before-erase
/// fail-closed. It calls `ServerImpl::decommission_agent`, which builds this
/// cascade. §27 builds the fan-out AND wires its first production caller.
///
/// WHAT `Deleted` MEANS IS PER STORE. For most stores it means every row the store holds for the
/// device was erased. It does not for `guaranteed_state` (#5675): that store deletes the device's
/// per-agent order row and the compliance census rows and retires the pending census evidence,
/// and the Guardian event log and the DEX observations are retained until retention expiry (never,
/// when the retention setting is 0 or below). For `management_group_memberships` (#6352) it
/// means the agent's rows in every management group (static, dynamic and root) were removed in one
/// statement; the enrolment row is untouched, so the same id can still reconnect and its next
/// Register attempts to add the ROOT group back (best effort) and no other, and a later add can
/// re-insert the id (point-in-time, see `ManagementGroupStore::delete_agent`). The Art.17 reading of a result must therefore go
/// through each store's own contract, not through the word `Deleted` alone.
///
/// STANDING RULE — the gate is the single `Decommission:Delete` securable, so
/// adding a store no longer changes WHO can decommission — but it DOES widen WHAT
/// the securable destroys, so when you add a store to `AgentDecommissionStores`
/// you MUST: (a) append the store here, (b) register it in
/// `agent_decommission.cpp`'s registration list, (c) bump `kCascadeStoreCount` in
/// `test_agent_decommission.cpp` (the drift guard, the null-store case's two counts, the
/// unconfigured-store case's skipped count and the real-store fan-out's counts, including the
/// two failing-census counts and the two failing-membership counts: nine numeric sites in six
/// tests, plus `_MIN_FIELDS` in `tests/test_decommission_wiring_lexical.py`), (d) add
/// the store to the blast-radius lists in `sle_routes.hpp`/`.cpp`, `rest_api_v1.cpp`'s delete
/// block, ADR-3018 Decisions 9/11, and `rest-api.md`, (e) hand the live pointer over in
/// `ServerImpl::decommission_agent` (`server.cpp`). The drift guard in
/// `test_agent_decommission.cpp` fails until (c) is done, so the store list and the documented
/// radius cannot silently diverge; `tests/test_decommission_wiring_lexical.py` fails until (e) is
/// done, because nothing else notices a registered store that is never wired (it would be
/// `Skipped` for every operator decommission). Also update the operator-facing "N stores" text in
/// `device_estate_render.cpp` and `static/yuzu-estate.js`: no test pins it.
///
/// ACCOUNTABLE, aggregated. Each per-store `delete_agent` now RETURNS a bool
/// status: true iff the delete was confirmed committed, false when it was not
/// (a PG lease it cannot acquire in time, a rolled-back transaction, a SQL
/// error, or a COMMIT that was never acknowledged, whose outcome is unknown: the
/// rows may be gone). This cascade attempts EVERY registered store even when an earlier one
/// throws or reports failure, aggregates the outcomes, and returns a structured
/// result the caller can audit (which stores were deleted / skipped / failed).
/// A store that returns false (a delete that is not confirmed committed) is
/// recorded `Failed`, never `Deleted`, so a `DecommissionResult` can never claim
/// erasure that a silently-rolled-back DELETE did not achieve (the ADR-3018  // cutover-ok: a database transaction rollback, not a build
/// Decision 11 Art.17 evidence must be truthful). `Failed` is "not confirmed",
/// not "nothing happened": the cascade is idempotent, so re-issuing it is the
/// retry.
///
/// LEASE DISCIPLINE (ADR-0012). Each `delete_agent` acquires and releases its
/// OWN lease/lock inside the call and returns before the cascade moves on, so
/// the cascade never holds one store's lease across another store's call — the
/// "never holding a lease across another store call" rule.
///
/// NULL-TOLERANT, like the sibling ingest seams. A store that is not configured
/// on this deployment (a null pointer) is recorded as `Skipped`, never a crash.

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {

// Non-owning forward declarations — the .cpp includes the store headers so it
// can call each `delete_agent`.
class InventoryStore;
class SoftwareInventoryStore;
class AppPerfDailyStore;
class DeviceInventoryStore;
class SoftwareLicensingStore;
class AppUsageStore;
class CertificateInventoryStore;
class OfflineEndpointStore;
class GuaranteedStateStore;
class ProtectionStore;
class SoftwareLifecycleStore;
class ManagementGroupStore;

/// Per-store outcome of one decommission fan-out.
enum class DecommissionOutcome {
    Deleted, ///< delete_agent was invoked and reported success (returned true):
             ///< the delete committed. This is confirmed erasure of the rows that
             ///< store deletes (see "WHAT `Deleted` MEANS IS PER STORE" above), not
             ///< merely "invoked".
    Skipped, ///< the store was not configured on this deployment (null pointer).
    Failed,  ///< delete_agent reported failure (returned false — e.g. a transient
             ///< PG outage rolled the DELETE back, or a COMMIT that was never
             ///< acknowledged) OR threw before reporting. The delete is NOT
             ///< CONFIRMED committed: it was rolled back, except where the COMMIT
             ///< was not acknowledged and the rows may be gone. A store that
             ///< documents otherwise says so (the membership store reports a
             ///< confirmed delete as `Deleted` even if its evidence could not be
             ///< built); every OTHER store was still attempted.
};

/// `<n>:<id>,<id>,...` evidence text for the groups a decommission removed an agent from: the ids
/// sorted, at most `kMaxGroupEvidenceIds` listed and the rest counted (`+<k>`), so one audit row
/// stays bounded. An empty set is `0:`. Pure.
inline constexpr std::size_t kMaxGroupEvidenceIds = 100;
[[nodiscard]] std::string format_group_evidence(std::vector<std::string> group_ids);
/// Like `format_group_evidence`, for a store that knows how many groups it removed (`group_count`)
/// and defensively checks that it also has every id (`group_ids.size() != group_count`). The
/// membership store builds the ids inside its transaction, so a mismatch is not expected; the
/// check stays as a guard. Complete ids format as above; incomplete ones give
/// `<group_count>:unrecorded`, so the audit row never claims a group set it does not have. Pure.
[[nodiscard]] std::string format_group_evidence(std::vector<std::string> group_ids,
                                                std::size_t group_count);

/// Human-readable outcome tag for logs/audit ("deleted"|"skipped"|"failed").
[[nodiscard]] const char* to_string(DecommissionOutcome o) noexcept;

/// One store's line in the aggregated result.
struct DecommissionStoreResult {
    std::string store; ///< store name, for the audit trail / logs
    DecommissionOutcome outcome{DecommissionOutcome::Skipped};
    std::string error; ///< populated iff outcome == Failed
    /// True iff the Failed outcome is a store's WRITE PAUSE (device_ci under a collation
    /// mismatch): the removal was not attempted, and a retry after the repair is the remedy.
    /// Distinct from a PostgreSQL fault so the operator is not sent to look for one.
    bool write_paused{false};
    /// Optional evidence the store reports about what it removed (empty = none, or, after a
    /// committed delete, lost: the last-resort fallback when even `<n>:unrecorded` could not be built).
    /// `<n>:unrecorded` itself is defensive: reached only if the ids and the count disagree
    /// (not expected) or building the evidence text throws after the commit (out of memory).
    /// Recorded in the outcome audit row next to the outcome; today only `management_group_memberships` sets it, to
    /// `<n>:<group id>,<group id>,...` or `<n>:unrecorded` (see `format_group_evidence`).
    std::string detail{};
};

/// Aggregate result of a single `decommission(agent_id)` call — one entry per
/// registered store, plus rolled-up counts so a caller can audit at a glance.
struct DecommissionResult {
    std::string agent_id;
    std::vector<DecommissionStoreResult> stores;
    std::size_t deleted{0};
    std::size_t skipped{0};
    std::size_t failed{0};

    /// True iff no registered store's delete FAILED. Now that each `delete_agent`
    /// reports its commit status, a configured store whose delete is not confirmed
    /// committed (a transient PG failure that rolls the DELETE back, an
    /// unacknowledged COMMIT, or a throw) counts as
    /// `failed` and flips `ok()` to false — so for a decommission that did real
    /// work (`deleted > 0`), `ok()` means "erasure confirmed, store by store, of what
    /// each configured store deletes", not merely "no exception".
    ///
    /// CAVEAT — `ok()` is NOT by itself proof that anything was erased. An
    /// all-`Skipped` result is also `ok()`: an empty `agent_id` short-circuits
    /// to every-store-`Skipped` (see `decommission`), and a
    /// deployment that configured no stores skips them all. A caller using this
    /// as Art.17 erasure evidence must therefore confirm the `agent_id` was a
    /// real, non-empty id AND check `deleted` (or the per-store outcomes), not
    /// `ok()` alone.
    [[nodiscard]] bool ok() const noexcept { return failed == 0; }
};

/// The per-agent stores the cascade fans `delete_agent` across. NON-OWNING: the
/// caller (server.cpp) owns every store for the process lifetime and outlives
/// the cascade. Any pointer may be null — a null store is skipped, not a crash.
/// Extend this struct (and the constructor's registration list) when a new
/// per-agent store with a `delete_agent` joins the ladder.
struct AgentDecommissionStores {
    InventoryStore* inventory{nullptr};                  ///< PG generic per-source inventory
    SoftwareInventoryStore* software_inventory{nullptr}; ///< PG installed_software
    AppPerfDailyStore* app_perf_daily{nullptr};          ///< PG per-device app-perf
    DeviceInventoryStore* device_inventory{nullptr};     ///< PG device_ci
    SoftwareLicensingStore* software_licensing{nullptr}; ///< PG detected licences (SLE)
    AppUsageStore* app_usage{nullptr};                    ///< PG per-agent last-used app usage
    OfflineEndpointStore* offline_endpoint{nullptr}; ///< PG endpoint_state presence row (#5682)
    CertificateInventoryStore* certificate_inventory{nullptr}; ///< PG certificate_inventory_store (erase only)
    /// PG guardian_agent_order row + guardian_agent_rule_status census rows + pending-evidence retire (#5675)
    GuaranteedStateStore* guaranteed_state{nullptr};
    /// PG protection_store: the agent's endpoint protection and disk encryption record (all five
    /// tables, one transaction). Registered before `management_group_memberships`.
    ProtectionStore* protection{nullptr};
    /// PG software_lifecycle_store: the agent's rows in `lifecycle_declared` (the support-end date
    /// its OS declared). Registered before `management_group_memberships`.
    SoftwareLifecycleStore* software_lifecycle{nullptr};
    /// PG management_group_members rows for the agent: every group, static and dynamic, root included
    /// (#6352). Registered LAST. `Deleted` means the membership rows are gone, nothing more: the
    /// enrolment row, the groups, their role assignments and the agent's tags are not touched.
    ManagementGroupStore* management_group_memberships{nullptr};
};

/// A single decommission entry point that fans `delete_agent` across a fixed set
/// of per-agent stores. Construct it with the stores this deployment owns; call
/// `decommission(agent_id)` on an operator decommission.
class AgentDecommission {
public:
    /// Register the fixed set of per-agent stores. Null pointers are registered
    /// too so the structured result still reports them as `Skipped` (auditable:
    /// "this deployment has no such store" is distinct from "the store had
    /// nothing to delete"). The SoftwareLicensingStore is included — it carries
    /// the Decision 11 per-user `user_ref` rows, the whole reason this cascade
    /// exists.
    explicit AgentDecommission(const AgentDecommissionStores& stores);

    /// Empty cascade — register targets with `add_store`.
    AgentDecommission() = default;

    /// Register an additional decommission target by name. Used by tests (to
    /// inject a store that throws, or returns false, or a null/unconfigured
    /// target) and as the forward-compat seam for a per-agent store not yet
    /// modelled by AgentDecommissionStores. The `deleter` returns true iff the
    /// delete was confirmed committed; a false return is recorded `Failed`. A null `deleter`
    /// is registered as an always-Skipped target.
    void add_store(std::string name, std::function<bool(std::string_view)> deleter);

    /// As `add_store`, for a store that also reports evidence of what it removed: the deleter
    /// receives a string to fill, which is kept in `DecommissionStoreResult::detail` when the
    /// delete committed and dropped otherwise.
    void add_store_with_detail(std::string name,
                               std::function<bool(std::string_view, std::string&)> deleter);

    /// Fan `delete_agent(agent_id)` across every registered store. Best-effort:
    /// attempts every store even if one throws OR reports failure (a delete that
    /// is not confirmed committed). Returns the per-store outcomes.
    /// An empty `agent_id` is a no-op that logs and reports every target Skipped
    /// (mirrors each store's own empty-id guard; a `WHERE agent_id = ''` DELETE
    /// would be a footgun, never a fleet wipe).
    [[nodiscard]] DecommissionResult decommission(std::string_view agent_id);

    /// Number of registered targets (incl. skipped/null ones).
    [[nodiscard]] std::size_t target_count() const noexcept { return targets_.size(); }

private:
    struct Target {
        std::string name;
        std::function<bool(std::string_view)> deleter; ///< null ⇒ always Skipped;
                                                       ///< returns true iff committed
        /// Optional: consulted only after `deleter` returned false; true ⇒ the false was the
        /// store's write pause, not a failed DELETE. Null for every store without a pause.
        std::function<bool()> write_paused{};
        /// Used instead of `deleter` when set (a store that reports evidence).
        std::function<bool(std::string_view, std::string&)> detail_deleter{nullptr};
    };
    std::vector<Target> targets_;
};

} // namespace yuzu::server
