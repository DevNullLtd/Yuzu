#include "guardian_api_local.hpp"

#include "baseline_store.hpp"
#include "guardian_baseline_store_map.hpp"
#include "guardian_model.hpp"
#include "guaranteed_state_store.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace yuzu::server {

namespace {

// Sampled warning for a degraded BaselineStore-backed read: the first occurrence of each read
// name, then at most one per 60 s per read name. (The GuaranteedStateStore reads behind the detail
// already log and count their own degrades, so they are not warned about here.) The id is a
// baseline id the store itself returned (or one the route validated as 12 lowercase hex); no
// operator-authored text is logged.
constexpr std::int64_t kReadWarnIntervalSecs = 60;
constexpr std::int64_t kSnapshotWarnIntervalSecs = 600;
constexpr std::size_t kSnapshotWarnMapMax = 256;

std::int64_t steady_now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

bool read_warn_due(std::string_view read) {
    static std::mutex mu;
    static std::unordered_map<std::string, std::int64_t> last; // one entry per read name
    const std::int64_t now = steady_now_secs();
    std::lock_guard lk(mu);
    auto [it, inserted] = last.try_emplace(std::string(read), now);
    if (inserted)
        return true;
    if (now - it->second < kReadWarnIntervalSecs)
        return false;
    it->second = now;
    return true;
}

void warn_baseline_read_degraded(std::string_view read, std::string_view baseline_id,
                                 std::string_view error) {
    if (!read_warn_due(read))
        return;
    spdlog::warn("guardian baseline read degraded: read={} baseline_id={} error={}", read,
                 baseline_id, error);
}

// A deployed Baseline whose snapshot cannot be read is reported drifted with snapshot_state
// "unreadable" (see guardian_baseline_model.hpp). The enforcement side warns about an unreadable
// snapshot too, but not identically: enforcement warns for a non-array snapshot or a non-string
// element and does NOT warn for an EMPTY snapshot (baseline_store.cpp skips it silently), whereas
// the read side also treats an empty snapshot as unreadable and a non-string element makes the
// whole snapshot unreadable (enforcement keeps the string elements). Warned at most once per
// baseline id per 10 minutes (a list read would otherwise warn on every call). When the map
// grows past 256 entries, expired entries are evicted first and, if it is still over, the single
// oldest entry.
void warn_if_snapshot_unreadable(const BaselineSummary& s) {
    if (s.snapshot_state != kBaselineSnapshotUnreadable)
        return;
    static std::mutex mu;
    static std::unordered_map<std::string, std::int64_t> last;
    const std::int64_t now = steady_now_secs();
    {
        std::lock_guard lk(mu);
        if (last.size() > kSnapshotWarnMapMax) {
            for (auto it = last.begin(); it != last.end();) {
                if (now - it->second >= kSnapshotWarnIntervalSecs)
                    it = last.erase(it);
                else
                    ++it;
            }
            if (last.size() > kSnapshotWarnMapMax) {
                auto oldest = last.begin();
                for (auto it = last.begin(); it != last.end(); ++it)
                    if (it->second < oldest->second)
                        oldest = it;
                last.erase(oldest);
            }
        }
        auto [it, inserted] = last.try_emplace(s.baseline_id, now);
        if (!inserted) {
            if (now - it->second < kSnapshotWarnIntervalSecs)
                return;
            it->second = now;
        }
    }
    spdlog::warn("guardian baseline deployed_snapshot is unreadable: baseline_id={}", s.baseline_id);
}

} // namespace

/// Store-backed `GuardianApi` implementation — a thin wrap of
/// `GuaranteedStateStore::list_rules`/`get_rule`/`query_events` and the five
/// shared `guardian_model.hpp` functions (ADR-0031 WS-A4, ninth family).
/// Behaviour preserved exactly: every wrapped call already returned the
/// SAME `std::optional`/`std::expected`/plain-vector shape to its pre-seam
/// REST v1/MCP/dashboard callers, so this seam introduces no new
/// honest-empty-vs-failure distinction anywhere — it only removes the
/// direct presentation -> store reach. #7553 later added the online-agent
/// list to `status`/`agent_status`, which therefore also degrade when that
/// list cannot be read.
///
/// `store_`/`baseline_store_` are NULLABLE (see `guardian_api_local.hpp`'s
/// factory doc comment for why) — every method null-guards its OWN
/// dependency and degrades exactly like a genuine store-read failure would,
/// mirroring `LocalDexPerfApi`'s own per-method null tolerance. The
/// resulting wording is a DELIBERATE, disclosed simplification versus the
/// pre-seam REST/MCP handlers, which distinguished a null-store 503
/// ("service unavailable", non-retryable) from a genuine read-degrade 503
/// ("guaranteed-state store degraded", retry_after_ms=5000) via two separate
/// guard clauses — this seam folds both into the SAME "degraded" signal,
/// same trade-off `LocalDexPerfApi` already made ("a null store/reader
/// degrades the corresponding method to nullopt, matching the resource's
/// existing store-unavailable 503 today"). Neither REST nor MCP surfaces the
/// distinction to the caller today (both branches already render a generic
/// 503 without inspecting which guard fired), and in production the null
/// case is unreachable regardless. One exception to the 503 parity:
/// `list_events` returns a plain vector (the ADR-0038 deferred widening this
/// seam preserves), so a null store there answers an EMPTY 200 — the same
/// result `query_events` already gives on a genuine read failure — where the
/// pre-seam handler's own null-store guard answered 503. That path is
/// unreachable in production too — `guaranteed_state_store_`/
/// `baseline_store_` fail the WHOLE server closed at boot if either can't
/// open (ADR-0012 §1), so by the time any request reaches this class both
/// are always live.
class LocalGuardianApi final : public GuardianApi {
public:
    LocalGuardianApi(GuaranteedStateStore* store, BaselineStore* baseline_store,
                     GuardianOnlineAgentsFn online_agents_fn)
        : store_(store), baseline_store_(baseline_store),
          online_agents_fn_(std::move(online_agents_fn)) {}

    LocalGuardianApi(const LocalGuardianApi&) = delete;
    LocalGuardianApi& operator=(const LocalGuardianApi&) = delete;

    [[nodiscard]] std::expected<std::vector<GuaranteedStateRuleRow>, std::string>
    list_rules() const override {
        if (!store_)
            return std::unexpected("Guaranteed State store unavailable");
        return store_->list_rules();
    }

    [[nodiscard]] std::expected<std::optional<GuaranteedStateRuleRow>, GuaranteedStateReadError>
    get_rule(const std::string& rule_id) const override {
        if (!store_)
            return std::unexpected(GuaranteedStateReadError::kDegraded);
        return store_->get_rule(rule_id);
    }

    [[nodiscard]] std::optional<GuardianStatusRollup>
    status(const std::optional<std::vector<std::string>>& agent_scope) const override {
        if (!store_)
            return std::nullopt;
        const auto online = online_agents();
        if (!online)
            return std::nullopt;
        return guardian_status_rollup(*store_, agent_scope, *online);
    }

    [[nodiscard]] std::optional<GuardianAgentStatusRollup>
    agent_status(const std::string& agent_id) const override {
        if (!store_)
            return std::nullopt;
        const auto online = online_agents();
        if (!online)
            return std::nullopt;
        auto rollup = guardian_agent_status_rollup(*store_, agent_id);
        if (rollup)
            rollup->agent_online = std::ranges::find(*online, agent_id) != online->end();
        return rollup;
    }

    [[nodiscard]] std::optional<std::vector<GuardianRuleAgentStatusRow>>
    rule_status(const std::string& rule_id) const override {
        if (!store_)
            return std::nullopt;
        return guardian_rule_agent_status_rows(*store_, rule_id);
    }

    [[nodiscard]] std::optional<GuardianDeviceGuardsReport>
    device_guards(const std::string& agent_id, GuardianReadFault* fault) const override {
        if (!store_) {
            if (fault)
                *fault = GuardianReadFault::kTransient;
            return std::nullopt;
        }
        return guardian_device_all_guards(*store_, agent_id, fault);
    }

    [[nodiscard]] std::optional<GuardianDeviceComplianceRollup>
    device_compliance(const std::string& baseline_name, const std::string& agent_id,
                      bool* store_degraded, bool* pii_access_began,
                      GuardianReadFault* fault) const override {
        if (!store_ || !baseline_store_) {
            *store_degraded = true;
            *pii_access_began = false;
            if (fault)
                *fault = GuardianReadFault::kTransient;
            return std::nullopt;
        }
        return guardian_device_compliance_rollup(*baseline_store_, *store_, baseline_name, agent_id,
                                                  store_degraded, pii_access_began, fault);
    }

    [[nodiscard]] std::vector<GuaranteedStateEventRow>
    list_events(const GuaranteedStateEventQuery& q) const override {
        if (!store_)
            return {};
        return store_->query_events(q);
    }

    // A per-row, non-snapshot read: the list is assembled from one read of the Baselines and then
    // a read of each row's assignment and members, so a Baseline created or deleted while the
    // list is being built can appear or vanish (a ghost row is accepted; only a degrade fails
    // the whole call). The detail read below is the one that re-checks its Baseline.
    [[nodiscard]] std::expected<BaselineList, std::string> list_baselines() const override {
        if (!baseline_store_)
            return std::unexpected("Baseline store unavailable");
        auto all = baseline_store_->list_baselines_checked();
        if (!all) {
            warn_baseline_read_degraded("list_baselines", "", all.error());
            return std::unexpected(all.error());
        }
        BaselineList out;
        out.total = all->size();
        const auto cap = baseline_apply_list_cap(all->size(), kGuardianBaselineListCap);
        const std::size_t n = cap.kept;
        out.truncated = cap.truncated;
        out.items.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            const Baseline& b = (*all)[i];
            auto assignment = baseline_store_->get_assignment_checked(b.baseline_id);
            if (!assignment) {
                warn_baseline_read_degraded("get_assignment", b.baseline_id, assignment.error());
                return std::unexpected(assignment.error());
            }
            auto members = baseline_store_->get_members_checked(b.baseline_id);
            if (!members) {
                warn_baseline_read_degraded("get_members", b.baseline_id, members.error());
                return std::unexpected(members.error());
            }
            auto summary = build_baseline_summary(
                baseline_record_from_store(b), std::move(*members),
                baseline_split_assignment(baseline_group_refs_from_store(*assignment)));
            warn_if_snapshot_unreadable(summary);
            out.items.push_back(std::move(summary));
        }
        return out;
    }

    // Not a snapshot read either: the Baseline, its members, its assignment, the rule catalogue
    // and each member's census are separate reads. The Baseline is re-read once at the end: a
    // Baseline deleted meanwhile answers not-found rather than a ghost 200, and one whose
    // `updated_at` or `deployed_at` moved answers a retryable degrade (every write of the row or
    // its members moves `updated_at` strictly forward, so two edits inside one second are still
    // told apart). The re-read does NOT see
    // BaselineStore::remove_rule_everywhere / remove_group_everywhere cascade deletes, which
    // never touch `updated_at`.
    [[nodiscard]] std::expected<std::optional<BaselineDetail>, GuaranteedStateReadError>
    get_baseline_detail(const std::string& baseline_id) const override {
        if (!store_ || !baseline_store_)
            return std::unexpected(GuaranteedStateReadError::kDegraded);
        bool store_ok = true;
        auto b = baseline_store_->get_baseline(baseline_id, &store_ok);
        if (!b) {
            if (!store_ok) {
                warn_baseline_read_degraded("get_baseline", baseline_id, "store read failed");
                return std::unexpected(GuaranteedStateReadError::kDegraded);
            }
            return std::optional<BaselineDetail>{}; // a successful read finding none
        }
        auto members = baseline_store_->get_members_checked(baseline_id);
        if (!members) {
            warn_baseline_read_degraded("get_members", baseline_id, members.error());
            return std::unexpected(GuaranteedStateReadError::kDegraded);
        }
        auto assignment = baseline_store_->get_assignment_checked(baseline_id);
        if (!assignment) {
            warn_baseline_read_degraded("get_assignment", baseline_id, assignment.error());
            return std::unexpected(GuaranteedStateReadError::kDegraded);
        }
        // list_rules and agent_rule_statuses already log and count their own degrades
        // (GuaranteedStateStore::note_read_degrade), so no second warning is raised here.
        auto rules = store_->list_rules();
        if (!rules)
            return std::unexpected(GuaranteedStateReadError::kDegraded);

        std::unordered_map<std::string, BaselineRuleInfo> rule_info;
        rule_info.reserve(rules->size());
        for (const auto& r : *rules)
            rule_info.emplace(r.rule_id,
                              BaselineRuleInfo{r.name, r.severity, r.enforcement_mode});

        // One census read per live member (the same `agent_rule_statuses` the dashboard folds).
        // Each member's rows are tallied into that member's census as they are read and dropped
        // before the next read, so the peak held is ONE member's rows (up to every device that
        // reports that rule), never members x devices.
        std::unordered_map<std::string, BaselineStatusCensus> census_by_rule;
        census_by_rule.reserve(members->size());
        for (const auto& rid : *members) {
            // An empty rule id would make `agent_rule_statuses` read the WHOLE census.
            if (rid.empty())
                continue;
            auto rows = store_->agent_rule_statuses(rid);
            if (!rows)
                return std::unexpected(GuaranteedStateReadError::kDegraded);
            BaselineStatusCensus census;
            for (const auto& s : *rows)
                baseline_tally_sample(
                    census, BaselineStatusSample{s.state, s.order_uncertain, s.projection_pending});
            census_by_rule.emplace(rid, census);
        }

        // Torn-read guard: the Baseline must still exist after the member, assignment, rule and
        // census reads, and its `updated_at` and `deployed_at` must be unchanged
        // (`updated_at` moves strictly forward on every write of the row or its members). A
        // Baseline edited or re-deployed while the detail was being read could pair its new record
        // with members read under the old one, so that answers a retryable degrade. Not seen: the
        // BaselineStore::remove_rule_everywhere / remove_group_everywhere cascade deletes (they
        // never touch `updated_at`). The detail is built from this re-read row, the latest the
        // read saw.
        store_ok = true;
        auto b2 = baseline_store_->get_baseline(baseline_id, &store_ok);
        if (!b2) {
            if (!store_ok) {
                warn_baseline_read_degraded("get_baseline_recheck", baseline_id,
                                            "store read failed");
                return std::unexpected(GuaranteedStateReadError::kDegraded);
            }
            return std::optional<BaselineDetail>{}; // deleted while the detail was being read
        }
        if (b2->updated_at != b->updated_at || b2->deployed_at != b->deployed_at) {
            warn_baseline_read_degraded("get_baseline_torn", baseline_id,
                                        "baseline changed while being read");
            return std::unexpected(GuaranteedStateReadError::kDegraded);
        }

        auto detail = build_baseline_detail(baseline_record_from_store(*b2), std::move(*members),
                                            baseline_group_refs_from_store(*assignment), rule_info,
                                            census_by_rule);
        warn_if_snapshot_unreadable(detail.summary);
        return std::optional<BaselineDetail>{std::move(detail)};
    }

private:
    // An unset provider degrades like a failed read, never "everyone is offline".
    [[nodiscard]] std::optional<std::vector<std::string>> online_agents() const {
        auto online = online_agents_fn_ ? online_agents_fn_() : std::nullopt;
        if (!online)
            spdlog::warn("GuardianApi: online-agent list unavailable (agent presence read degraded or "
                         "unwired); see yuzu_server_agent_presence_store_failed_total"
                         "{op=\"query_live_ids\"}");
        return online;
    }

    GuaranteedStateStore* store_;
    BaselineStore* baseline_store_;
    GuardianOnlineAgentsFn online_agents_fn_;
};

std::shared_ptr<GuardianApi> make_local_guardian_api(GuaranteedStateStore* store,
                                                     BaselineStore* baseline_store,
                                                     GuardianOnlineAgentsFn online_agents_fn) {
    return std::make_shared<LocalGuardianApi>(store, baseline_store, std::move(online_agents_fn));
}

} // namespace yuzu::server
