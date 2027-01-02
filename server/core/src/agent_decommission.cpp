#include "agent_decommission.hpp"

#include <algorithm>
#include <exception>
#include <utility>

#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp> // log_id_token: agent_id is caller-supplied (CWE-117)

#include "app_perf_daily_store.hpp"
#include "device_inventory_store.hpp"
#include "inventory_store.hpp"
#include "management_group_store.hpp"
#include "software_inventory_store.hpp"
#include "software_licensing_store.hpp"
#include "app_usage_store.hpp"
#include "certificate_inventory_store.hpp"
#include "protection_store.hpp"
#include "software_lifecycle_store.hpp"
#include "guaranteed_state_store.hpp"
#include "offline_endpoint_store.hpp"

namespace yuzu::server {

const char* to_string(DecommissionOutcome o) noexcept {
    switch (o) {
    case DecommissionOutcome::Deleted:
        return "deleted";
    case DecommissionOutcome::Skipped:
        return "skipped";
    case DecommissionOutcome::Failed:
        return "failed";
    }
    return "unknown";
}

namespace {
constexpr const char* kWritePausedReason =
    "removal not attempted because device-CI writes are paused by a PostgreSQL collation "
    "mismatch; retry the decommission after the repair";
} // namespace

AgentDecommission::AgentDecommission(const AgentDecommissionStores& stores) {
    // Fixed registration order: the generic inventory store first, then each
    // typed projection (all born-on-PG). Every store is registered even when
    // null so the result reports it as Skipped. The lambdas bind the raw store
    // pointer by value (non-owning) and RETURN delete_agent's commit status
    // (true iff the delete committed). InventoryStore takes `const
    // std::string&`; the PG stores take `std::string_view` — the
    // adapter unifies them under one `bool(std::string_view)` deleter
    // signature.
    using Fn = std::function<bool(std::string_view)>;

    targets_.push_back({"inventory", stores.inventory
                                         ? Fn([p = stores.inventory](std::string_view id) {
                                               return p->delete_agent(std::string(id));
                                           })
                                         : nullptr});
    targets_.push_back({"software_inventory",
                        stores.software_inventory
                            ? Fn([p = stores.software_inventory](std::string_view id) {
                                  return p->delete_agent(id);
                              })
                            : nullptr});
    targets_.push_back({"app_perf_daily",
                        stores.app_perf_daily ? Fn([p = stores.app_perf_daily](std::string_view id) {
                            return p->delete_agent(id);
                        })
                                              : nullptr});
    targets_.push_back({"device_inventory",
                        stores.device_inventory
                            ? Fn([p = stores.device_inventory](std::string_view id) {
                                  return p->delete_agent(id);
                              })
                            : nullptr,
                        // delete_agent returns false without trying while device_ci writes are
                        // paused (a collation mismatch): report that, not a generic commit failure.
                        stores.device_inventory
                            ? std::function<bool()>(
                                  [p = stores.device_inventory] { return p->writes_deferred(); })
                            : nullptr});
    // The Decision 11 store: its agent_licenses / agent_license_state rows carry
    // the per-user `user_ref` pseudonyms, so a decommission MUST reach it.
    targets_.push_back({"software_licensing",
                        stores.software_licensing
                            ? Fn([p = stores.software_licensing](std::string_view id) {
                                  return p->delete_agent(id);
                              })
                            : nullptr});
    // The sixth store (Wave 7 PR7.2): agent_last_used per-executable rows,
    // read-gated by the Forensics securable — the decommission cascade must
    // reach it for the same reason it reaches software_licensing.
    targets_.push_back({"app_usage",
                        stores.app_usage ? Fn([p = stores.app_usage](std::string_view id) {
                            return p->delete_agent(id);
                        })
                                         : nullptr});
    // The seventh store (#5682): the endpoint_state presence row (hostname, os,
    // agent_version, arch), which no session-guarded delete reaches for a
    // decommissioned agent that never sends DISCONNECTED.
    targets_.push_back({"offline_endpoint",
                        stores.offline_endpoint
                            ? Fn([p = stores.offline_endpoint](std::string_view id) {
                                  return p->delete_agent(id);
                              })
                            : nullptr});
    // The eighth store (slice-2 PR 2a-2a): fleet certificate inventory. delete_agent erases every
    // table's rows in one transaction (erase only: the decommission tombstone that stops a still-
    // running agent repopulating them is PR 2a-2c, so until then its next report re-creates them).
    targets_.push_back({"certificate_inventory",
                        stores.certificate_inventory
                            ? Fn([p = stores.certificate_inventory](std::string_view id) {
                                  return p->delete_agent(id);
                              })
                            : nullptr});
    // The ninth store (#5675): the Guardian compliance census. `deleted` here means the device's
    // guardian_agent_order row and guardian_agent_rule_status rows were erased and its pending
    // census evidence retired in one transaction. The Guardian event log and the DEX observations
    // are NOT erased (they expire by retention), so Deleted must not be read as "every Guardian
    // row for the device is gone".
    targets_.push_back(
        {"guaranteed_state", stores.guaranteed_state
                                 ? Fn([p = stores.guaranteed_state](std::string_view id) {
                                       return p->delete_agent(id);
                                   })
                                 : nullptr});
    // The tenth store (AM-12): the endpoint protection and disk encryption record. `deleted` means
    // the header and, by cascade, every section and row of the agent were erased in one
    // transaction. Like certificate_inventory, a still-running agent's next report stores it again.
    targets_.push_back({"protection", stores.protection
                                          ? Fn([p = stores.protection](std::string_view id) {
                                                return p->delete_agent(id);
                                            })
                                          : nullptr});
    // The eleventh store: the lifecycle facts the agent reported about itself. A still-running
    // agent's next report stores its fact again.
    targets_.push_back({"software_lifecycle",
                        stores.software_lifecycle
                            ? Fn([p = stores.software_lifecycle](std::string_view id) {
                                  return p->delete_agent(id);
                              })
                            : nullptr});
    // The twelfth store (#6352): the agent's management-group memberships. Registered LAST.
    // `deleted` means the COMMIT of the membership removal was acknowledged: every membership row
    // the agent had in the groups the transaction locked at its start was removed (a membership
    // added to another group after that point is not); the enrolment row is NOT touched, so
    // decommission still does not un-enrol the agent.
    // It reports WHICH groups the agent left (the audit evidence of a scope change).
    if (stores.management_group_memberships) {
        add_store_with_detail(
            "management_group_memberships",
            [p = stores.management_group_memberships](std::string_view id, std::string& detail) {
                std::vector<std::string> removed;
                std::size_t count = 0;
                if (!p->delete_agent(id, &removed, &count))
                    return false;
                // The COMMIT was acknowledged: building the evidence must never turn this into
                // a `Failed` (the contract says Failed means the delete is not confirmed
                // committed). An exception here (out of memory) degrades the evidence, never the
                // outcome.
                try {
                    detail = format_group_evidence(std::move(removed), count);
                    // Also in the server log, so the group set survives a lost outcome audit row.
                    // Its own guard: a failure while logging must not discard the evidence above.
                    try {
                        spdlog::info("AgentDecommission: agent={} left management groups {}",
                                     ::yuzu::log_id_token(id), detail);
                    } catch (...) {
                    }
                } catch (...) {
                    try {
                        detail = std::to_string(count) + ":unrecorded";
                    } catch (...) {
                        detail.clear();
                    }
                }
                return true;
            });
    } else {
        targets_.push_back({"management_group_memberships", nullptr, nullptr});
    }
}

void AgentDecommission::add_store(std::string name, std::function<bool(std::string_view)> deleter) {
    targets_.push_back({std::move(name), std::move(deleter), nullptr, nullptr});
}

void AgentDecommission::add_store_with_detail(
    std::string name, std::function<bool(std::string_view, std::string&)> deleter) {
    targets_.push_back({std::move(name), nullptr, nullptr, std::move(deleter)});
}

std::string format_group_evidence(std::vector<std::string> group_ids) {
    std::sort(group_ids.begin(), group_ids.end());
    std::string out = std::to_string(group_ids.size()) + ":";
    const std::size_t shown = std::min(group_ids.size(), kMaxGroupEvidenceIds);
    for (std::size_t i = 0; i < shown; ++i) {
        if (i)
            out += ',';
        out += group_ids[i];
    }
    if (group_ids.size() > shown)
        out += ",+" + std::to_string(group_ids.size() - shown);
    return out;
}

std::string format_group_evidence(std::vector<std::string> group_ids, std::size_t group_count) {
    if (group_ids.size() != group_count)
        return std::to_string(group_count) + ":unrecorded";
    return format_group_evidence(std::move(group_ids));
}

DecommissionResult AgentDecommission::decommission(std::string_view agent_id) {
    DecommissionResult result;
    result.agent_id = std::string(agent_id);
    result.stores.reserve(targets_.size());

    if (agent_id.empty()) {
        // Mirror each store's own empty-id guard: nothing to erase, and an empty
        // agent_id must never reach a `DELETE ... WHERE agent_id = ''`. Every
        // target is reported Skipped so the audit trail is complete.
        spdlog::warn("AgentDecommission: empty agent_id — nothing to decommission");
        for (const auto& t : targets_) {
            result.stores.push_back({t.name, DecommissionOutcome::Skipped, {}, {}});
            ++result.skipped;
        }
        return result;
    }

    for (const auto& t : targets_) {
        DecommissionStoreResult r;
        r.store = t.name;
        if (!t.deleter && !t.detail_deleter) {
            r.outcome = DecommissionOutcome::Skipped;
            ++result.skipped;
            result.stores.push_back(std::move(r));
            continue;
        }
        // Best-effort: neither a false return nor an exception from one store
        // aborts the fan-out — the remaining stores are still attempted.
        // delete_agent reports a transient PG failure as `false` (the DELETE did
        // not commit); that is recorded `Failed`, NOT `Deleted`, so the result
        // never claims an erasure that did not happen. A throw is the additional
        // exceptional case (an unexpected bug/bad_alloc), likewise Failed.
        try {
            const bool committed = t.detail_deleter ? t.detail_deleter(agent_id, r.detail)
                                                    : t.deleter(agent_id);
            if (!committed)
                r.detail.clear(); // evidence is kept only for a delete that committed
            if (committed) {
                r.outcome = DecommissionOutcome::Deleted;
                ++result.deleted;
            } else if (t.write_paused && t.write_paused()) {
                r.outcome = DecommissionOutcome::Failed;
                r.write_paused = true;
                r.error = kWritePausedReason;
                ++result.failed;
                spdlog::warn("AgentDecommission: store '{}' removal for agent={} was not attempted "
                             "because its writes are paused (collation mismatch), recorded Failed; "
                             "retry after the repair",
                             t.name, ::yuzu::log_id_token(agent_id));
            } else {
                r.outcome = DecommissionOutcome::Failed;
                r.error = "delete_agent reported failure (delete not confirmed committed)";
                ++result.failed;
                spdlog::error("AgentDecommission: store '{}' delete_agent reported failure for "
                              "agent={} (delete not confirmed committed - recorded Failed, not Deleted)",
                              t.name, ::yuzu::log_id_token(agent_id));
            }
        } catch (const std::exception& e) {
            r.detail.clear();
            r.outcome = DecommissionOutcome::Failed;
            r.error = e.what();
            ++result.failed;
            spdlog::error("AgentDecommission: store '{}' delete_agent threw for agent={}: {}",
                          t.name, ::yuzu::log_id_token(agent_id), ::yuzu::log_key_token(e.what()));
        } catch (...) {
            r.detail.clear();
            r.outcome = DecommissionOutcome::Failed;
            r.error = "unknown exception";
            ++result.failed;
            spdlog::error(
                "AgentDecommission: store '{}' delete_agent threw a non-std exception for "
                "agent={}",
                t.name, ::yuzu::log_id_token(agent_id));
        }
        result.stores.push_back(std::move(r));
    }

    // One audit-friendly summary line per decommission.
    if (result.failed == 0)
        spdlog::info("AgentDecommission: agent={} decommissioned (deleted={} skipped={})",
                     ::yuzu::log_id_token(agent_id), result.deleted, result.skipped);
    else
        spdlog::warn(
            "AgentDecommission: agent={} decommission PARTIAL (deleted={} skipped={} failed={})",
            ::yuzu::log_id_token(agent_id), result.deleted, result.skipped, result.failed);
    return result;
}

} // namespace yuzu::server
