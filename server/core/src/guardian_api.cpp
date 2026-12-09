#include "guardian_api_local.hpp"

#include "baseline_store.hpp"
#include "guardian_model.hpp"
#include "guaranteed_state_store.hpp"

#include <algorithm>
#include <unordered_map>

namespace yuzu::server {

/// Store-backed `GuardianApi` implementation — a thin wrap of
/// `GuaranteedStateStore::list_rules`/`get_rule`/`query_events` and the five
/// shared `guardian_model.hpp` functions (ADR-0031 WS-A4, ninth family).
/// Behaviour preserved exactly: every wrapped call already returned the
/// SAME `std::optional`/`std::expected`/plain-vector shape to its pre-seam
/// REST v1/MCP/dashboard callers, so this seam introduces no new
/// honest-empty-vs-failure distinction anywhere — it only removes the
/// direct presentation -> store reach.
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
    LocalGuardianApi(GuaranteedStateStore* store, BaselineStore* baseline_store)
        : store_(store), baseline_store_(baseline_store) {}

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
        return guardian_status_rollup(*store_, agent_scope);
    }

    [[nodiscard]] std::optional<GuardianAgentStatusRollup>
    agent_status(const std::string& agent_id) const override {
        if (!store_)
            return std::nullopt;
        return guardian_agent_status_rollup(*store_, agent_id);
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

    [[nodiscard]] std::expected<BaselineList, std::string> list_baselines() const override {
        if (!baseline_store_)
            return std::unexpected("Baseline store unavailable");
        auto all = baseline_store_->list_baselines_checked();
        if (!all)
            return std::unexpected(all.error());
        BaselineList out;
        out.total = all->size();
        const std::size_t n = std::min(all->size(), kGuardianBaselineListCap);
        out.truncated = all->size() > n;
        out.items.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            const Baseline& b = (*all)[i];
            auto assignment = baseline_store_->get_assignment_checked(b.baseline_id);
            if (!assignment)
                return std::unexpected(assignment.error());
            // Drift needs the live members; only a deployed Baseline with a snapshot can be
            // drifted, so every other row takes the cheaper count.
            std::size_t member_count = 0;
            bool drifted = false;
            if (b.lifecycle == kBaselineDeployed && !b.deployed_snapshot.empty()) {
                auto members = baseline_store_->get_members_checked(b.baseline_id);
                if (!members)
                    return std::unexpected(members.error());
                member_count = members->size();
                drifted = baseline_members_drifted(b.lifecycle, b.deployed_snapshot,
                                                    std::move(*members));
            } else {
                auto count = baseline_store_->member_count_checked(b.baseline_id);
                if (!count)
                    return std::unexpected(count.error());
                member_count = *count;
            }
            out.items.push_back(build_baseline_summary(to_record(b), member_count, drifted,
                                                       baseline_split_assignment(to_refs(*assignment))));
        }
        return out;
    }

    [[nodiscard]] std::expected<std::optional<BaselineDetail>, GuaranteedStateReadError>
    get_baseline_detail(const std::string& baseline_id) const override {
        if (!store_ || !baseline_store_)
            return std::unexpected(GuaranteedStateReadError::kDegraded);
        bool store_ok = true;
        auto b = baseline_store_->get_baseline(baseline_id, &store_ok);
        if (!b) {
            if (!store_ok)
                return std::unexpected(GuaranteedStateReadError::kDegraded);
            return std::optional<BaselineDetail>{}; // a successful read finding none
        }
        auto members = baseline_store_->get_members_checked(baseline_id);
        auto assignment = baseline_store_->get_assignment_checked(baseline_id);
        auto rules = store_->list_rules();
        if (!members || !assignment || !rules)
            return std::unexpected(GuaranteedStateReadError::kDegraded);

        std::unordered_map<std::string, BaselineRuleInfo> rule_info;
        rule_info.reserve(rules->size());
        for (const auto& r : *rules)
            rule_info.emplace(r.rule_id,
                              BaselineRuleInfo{r.name, r.severity, r.enforcement_mode});

        // One census read per live member (the same `agent_rule_statuses` the dashboard folds):
        // the rows read are bounded by this Baseline's members, not by the whole fleet census.
        std::vector<BaselineStatusSample> samples;
        for (const auto& rid : *members) {
            auto rows = store_->agent_rule_statuses(rid);
            if (!rows)
                return std::unexpected(GuaranteedStateReadError::kDegraded);
            for (const auto& s : *rows)
                samples.push_back(BaselineStatusSample{s.rule_id, s.state, s.order_uncertain,
                                                        s.projection_pending});
        }
        return std::optional<BaselineDetail>{build_baseline_detail(
            to_record(*b), std::move(*members), to_refs(*assignment), rule_info, samples)};
    }

private:
    static BaselineRecord to_record(const Baseline& b) {
        return BaselineRecord{b.baseline_id, b.name,       b.description, b.lifecycle,
                              b.deployed_snapshot, b.created_by, b.updated_by, b.deployed_by,
                              b.created_at, b.updated_at, b.deployed_at};
    }
    static std::vector<BaselineGroupRef>
    to_refs(const std::vector<BaselineGroupAssignment>& assignment) {
        std::vector<BaselineGroupRef> refs;
        refs.reserve(assignment.size());
        for (const auto& a : assignment)
            refs.push_back(BaselineGroupRef{a.group_id, a.disposition});
        return refs;
    }

    GuaranteedStateStore* store_;
    BaselineStore* baseline_store_;
};

std::shared_ptr<GuardianApi> make_local_guardian_api(GuaranteedStateStore* store,
                                                      BaselineStore* baseline_store) {
    return std::make_shared<LocalGuardianApi>(store, baseline_store);
}

} // namespace yuzu::server
