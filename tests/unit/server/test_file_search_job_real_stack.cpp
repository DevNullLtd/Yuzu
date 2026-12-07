// A file search job over the REAL production parts, where the runner's own cases use fakes:
// the capability catalogue and the dispatch chokepoint (classify_and_authorize_dispatch,
// finalize_classified_command, wire_and_dispatch_confined) into a real AgentRegistry, the dispatch
// record in the real ExecutionTracker, the answer ingested through a real AgentServiceImpl into a
// real ResponseStore and read back by the runner through the Forensics tier, a real FileSearchJobStore,
// and a real ApprovalManager for the approval cover. The runner's administrator check and its caller
// derivation answer from ONE role variable through the same pure mapping the server uses, so the two
// can differ only when a test changes the role between them.
//
// Every case is PG-gated (tag [pg][file_search_job]); with no database they skip, so the Linux leg
// with a DSN is the first run of this file.

#include "agent.pb.h"
#include "agent_registry.hpp"
#include "agent_service_impl.hpp"
#include "approval_manager.hpp"
#include "audit_store.hpp"
#include "capability_fragments.hpp"
#include "command_capability.hpp"
#include "dispatch_caller.hpp"
#include "dispatch_denial.hpp"
#include "dispatch_scope_ladder.hpp"
#include "dispatch_target_shape.hpp"
#include "event_bus.hpp"
#include "execution_event_bus.hpp"
#include "execution_tracker.hpp"
#include "file_search_job_rules.hpp"
#include "file_search_job_runner.hpp"
#include "file_search_job_store.hpp"
#include "forensics_visibility.hpp"
#include "leader_elector.hpp"
#include "pg/pg_pool.hpp"
#include "response_store.hpp"
#include "schedule_arming_check.hpp"
#include "sha256_hex.hpp"

#include "../test_helpers.hpp"
#include "test_forensics_tier_fixture.hpp"
#include "test_tracker_scope.hpp"

#include <catch2/catch_test_macros.hpp>

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auto_approve.hpp>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace fsj = yuzu::server::file_search_job;
namespace apb = ::yuzu::agent::v1;
namespace authz = yuzu::server::authz;

using yuzu::server::ApprovalManager;
using yuzu::server::ApprovalOrigin;
using yuzu::server::ApprovalProvenance;
using yuzu::server::AuditEvent;
using yuzu::server::AuthDBError;
using yuzu::server::CommandCapabilityRegistry;
using yuzu::server::ConfinedDispatchOutcome;
using yuzu::server::DispatchCaller;
using yuzu::server::ExecutionEventBus;
using yuzu::server::FileSearchJobRunner;
using yuzu::server::FileSearchJobStore;
using yuzu::server::ForensicsVisibility;
using yuzu::server::LeaderElector;
using yuzu::server::ResponseStore;
using yuzu::server::StoredUserRead;
using yuzu::server::pg::PgPool;
using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::AgentServiceImpl;
using yuzu::server::detail::DispatchDenialReason;
using yuzu::server::detail::EventBus;

namespace {

yuzu::test::PgTestTemplate real_stack_tpl{
    "fsjobrealstack", [](const std::string& dsn) {
        PgPool pool{{.conninfo = dsn, .size = 1}};
        FileSearchJobStore jobs{pool};
        ResponseStore responses{pool};
        yuzu::server::ExecutionTracker tracker{pool};
        ApprovalManager approvals{pool};
        if (!jobs.is_open() || !responses.is_open() || !tracker.is_open() || !approvals.is_open())
            throw std::runtime_error("file_search_real_stack template: a store failed to migrate");
        LeaderElector le{LeaderElector::Config{.dsn = dsn, .holder_id = "template"}};
        if (!le.is_open())
            throw std::runtime_error("file_search_real_stack template: no leader_elector schema");
    }};

constexpr const char* kAgent = "agent-1";

FileSearchJobRunner::JobSpec spec() { return {"/srv", "*.log", "files"}; }

/// A complete `ok` answer the plugin would send for one slice: one match row, coverage, trailer.
std::string ok_answer() {
    return "match|/srv/a.log|file|-|1|2|user\ncoverage|complete|slices=1\n"
           "search|ok|none|-|seq=1|q=00000000|links_skipped=0";
}

bool is_lower_hex(std::string_view text) {
    return !text.empty() && std::ranges::all_of(text, [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

/// The stack. Declaration order is teardown order reversed: the tracker scope and the service go
/// before the stores, the stores before the pool, the pool before the database.
class Stack {
    std::optional<yuzu::test::PostgresTestDb> db_;
    std::optional<PgPool> pool_;

public:
    std::unique_ptr<FileSearchJobStore> jobs;
    std::unique_ptr<ResponseStore> responses;
    std::unique_ptr<ApprovalManager> approvals;

private:
    std::unique_ptr<LeaderElector> elector_;

public:
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};
    yuzu::server::auth::AuthManager auth_mgr;
    yuzu::server::auth::AutoApproveEngine auto_approve;
    AgentServiceImpl svc{registry, bus, /*require_client_identity=*/false, auth_mgr, auto_approve,
                         metrics, /*gateway_mode=*/false};
    ExecutionEventBus exec_bus;
    std::unique_ptr<yuzu::test::TrackerScope> scope;
    CommandCapabilityRegistry caps{YUZU_ALL_CAPABILITY_FRAGMENTS};

    // ---- the one role variable behind the administrator check and the caller derivation ----
    yuzu::server::auth::Role role{yuzu::server::auth::Role::admin};
    /// Run once, after the administrator check has answered: the demotion between a turn's check
    /// and its caller derivation.
    std::function<void()> after_admin_check;
    /// Securables the permission binder refuses (the chokepoint's permission refusal).
    std::set<std::string> refused_securables;
    std::vector<DispatchCaller> callers_seen; ///< every caller the chokepoint judged
    std::vector<DispatchDenialReason> denials; ///< the reason of every dispatch it refused
    std::int64_t now{1'000'000};
    std::int64_t epoch{0};

    Stack() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db_.emplace(real_stack_tpl);
        INFO("[Stack] fixture status (blank == OK): " << db_->error());
        REQUIRE(db_->available());
        pool_.emplace(PgPool::Options{.conninfo = db_->dsn(), .size = 6});
        REQUIRE(pool_->valid());
        jobs = std::make_unique<FileSearchJobStore>(*pool_);
        REQUIRE(jobs->is_open());
        responses = std::make_unique<ResponseStore>(*pool_);
        REQUIRE(responses->is_open());
        approvals = std::make_unique<ApprovalManager>(*pool_);
        REQUIRE(approvals->is_open());
        elector_ = std::make_unique<LeaderElector>(
            LeaderElector::Config{.dsn = db_->dsn(), .holder_id = "test-leader"});
        REQUIRE(elector_->is_open());
        REQUIRE(elector_->try_acquire());
        REQUIRE(elector_->epoch().has_value());
        epoch = *elector_->epoch();

        // The tracker is the dispatch-record source from here on (no prefix-labelling fake), and
        // its bus is the one an agent transition would be published on.
        scope = std::make_unique<yuzu::test::TrackerScope>(svc, *pool_, &exec_bus);
        svc.set_response_store(responses.get());
        svc.set_forensics_plugin_set(&yuzu::server::test::forensics_plugin_set());

        // One agent, reached through a gateway route: a command that clears the chokepoint is
        // queued for it, and nothing else reaches it.
        apb::AgentInfo info;
        info.set_agent_id(kAgent);
        info.set_hostname("agent-1.local");
        (void)registry.register_agent(info);
        REQUIRE(registry.set_gateway_route(
            kAgent, /*session_id=*/{}, "test-gateway",
            {std::string(yuzu::server::detail::kGatewayWireCapabilityDispatchTagV1)}));
    }
    ~Stack() {
        scope.reset();
        svc.set_response_store(nullptr);
    }
    Stack(const Stack&) = delete;
    Stack& operator=(const Stack&) = delete;

    yuzu::server::ExecutionTracker& tracker() { return *scope->tracker; }

    // ---- the stored creator, read through the production pure mapping ----
    StoredUserRead read_user() {
        return [this](const std::string& name)
                   -> std::expected<yuzu::server::auth::UserEntry, AuthDBError> {
            yuzu::server::auth::UserEntry user;
            user.username = name;
            user.role = role;
            return user;
        };
    }
    std::expected<bool, std::string> admin_for(const std::string& name) {
        auto answer = yuzu::server::stored_creator_is_admin(
            name, read_user(), std::unexpected(std::string("auth store not wired")));
        if (after_admin_check)
            std::exchange(after_admin_check, nullptr)();
        return answer;
    }
    DispatchCaller caller_for(const std::string& name) {
        const bool admin =
            yuzu::server::stored_creator_is_admin(name, read_user(), false).value_or(false);
        return yuzu::server::caller_for_stored_username(
            name, /*principal_resolves=*/true, yuzu::server::auth::role_to_string(role),
            authz::VisibleSet{std::nullopt}, admin);
    }

    /// The runner's dispatch dependency, built from the production parts: the chokepoint, the
    /// finalised command, the dispatch record, and the send into the registry. The wire command id
    /// has the shape production mints (`plugin + "-" + 32 hex`); the runner supplies none.
    ConfinedDispatchOutcome dispatch(const std::string& plugin, const std::string& action,
                                     const std::vector<std::string>& agent_ids,
                                     const std::unordered_map<std::string, std::string>& params,
                                     const std::string& execution_id, const DispatchCaller& caller) {
        callers_seen.push_back(caller);
        const std::string command_id =
            plugin + "-" +
            yuzu::server::auth::AuthManager::bytes_to_hex(
                yuzu::server::auth::AuthManager::random_bytes(16));
        auto decision = yuzu::server::detail::classify_and_authorize_dispatch(
            caps, caller, plugin, action,
            [this](std::string_view, std::string_view securable, authz::Operation) {
                return !refused_securables.contains(std::string(securable));
            });
        if (!decision) {
            denials.push_back(decision.error().reason);
            return ConfinedDispatchOutcome{.command_id = command_id, .denied = decision.error()};
        }
        const auto arm = yuzu::server::classify_dispatch_arm(!agent_ids.empty(), "");
        auto classified = yuzu::server::detail::finalize_classified_command(
            *decision, yuzu::server::detail::KillSwitchFn{}, plugin, action, command_id, params, {},
            0, 0, std::string(yuzu::server::dispatch_arm_label(arm)), execution_id);
        if (!classified) {
            denials.push_back(classified.error().reason);
            return ConfinedDispatchOutcome{.command_id = command_id, .denied = classified.error()};
        }
        // The record is written BEFORE any frame is sent, as the production chokepoint does.
        svc.record_command_dispatch(command_id, classified->wire().plugin(),
                                    classified->wire().action(), execution_id);
        const auto gate = yuzu::server::ContainmentGate::enforcing(/*fail_closed_in=*/false, {});
        auto noop = [](const std::string&, const std::string&, const std::string&,
                       const std::string&) {};
        return yuzu::server::wire_and_dispatch_confined(
            registry, nullptr, nullptr, nullptr, nullptr, nullptr, noop, noop, command_id,
            execution_id, caller.principal_role, agent_ids, /*scope_expr=*/"", caller.exec_visible,
            /*broadcast_on_none=*/false, gate, *classified, /*definition_id=*/"",
            /*concurrency_mode=*/"");
    }

    FileSearchJobRunner make_runner() {
        return FileSearchJobRunner{FileSearchJobRunner::Deps{
            .store = jobs.get(),
            .caller_for = [this](const std::string& name) { return caller_for(name); },
            .dispatch =
                [this](const std::string& plugin, const std::string& action,
                       const std::vector<std::string>& agent_ids,
                       const std::unordered_map<std::string, std::string>& params,
                       const std::string& execution_id, const DispatchCaller& caller) {
                    return dispatch(plugin, action, agent_ids, params, execution_id, caller);
                },
            .forensics_for = [](const std::string&) { return ForensicsVisibility{std::in_place, std::nullopt}; },
            .admin_for = [this](const std::string& name) { return admin_for(name); },
            .read_chunks =
                [this](const std::string& execution_id, const std::string& agent_id,
                       const authz::VisibleSet& visible) {
                    return yuzu::server::read_slice_chunks(
                        *responses, &yuzu::server::test::forensics_plugin_set(), execution_id,
                        agent_id, visible);
                },
            .now_ms = [this] { return now; },
            .fence =
                [this] {
                    return FileSearchJobStore::Fence{yuzu::server::kServerBackgroundLeaderLock,
                                                     epoch};
                },
            .audit = [](const AuditEvent&) { return true; },
            .approval_covers =
                [this](const std::string& approval_id, const std::string& creator,
                       const std::string& subject) {
                    return yuzu::server::file_search_job_approval_covers(approvals.get(),
                                                                         approval_id, creator, subject);
                },
        }};
    }

    FileSearchJobStore::JobRow job(const std::string& id, const std::string& creator = "alice") {
        const auto got = jobs->get_job_checked(id, creator);
        REQUIRE(got.has_value());
        REQUIRE(got->has_value());
        return **got;
    }
    int in_flight_total() {
        const auto n = jobs->count_in_flight();
        REQUIRE(n.has_value());
        return *n;
    }
    FileSearchJobStore::DeviceRow device(const std::string& id) {
        const auto all = jobs->list_devices(id, "", 10);
        REQUIRE(all.has_value());
        REQUIRE(all->size() == 1);
        return all->front();
    }

    /// The commands the registry queued for the gateway since the last call.
    std::vector<AgentRegistry::GatewayPendingCmd> sent() { return registry.drain_gateway_pending(); }

    /// The agent's terminal answer for `command_id`, through the gateway-proxied ingest path.
    void ingest(const std::string& command_id, const std::string& output) {
        apb::CommandResponse frame;
        frame.set_command_id(command_id);
        frame.set_status(apb::CommandResponse::SUCCESS);
        frame.set_output(output);
        svc.process_gateway_response(kAgent, frame);
    }
};

/// An approval ticket as the REST surface would leave it for `subject`: minted for the job surface,
/// approved by a second user and spent by the creator.
std::string spent_ticket(ApprovalManager& approvals, const std::string& creator,
                         const std::string& subject, ApprovalOrigin origin = ApprovalOrigin::kFileSearchJob,
                         bool consume = true) {
    const auto id = approvals.submit(std::string(fsj::kApprovalDefinitionId), creator, subject, "", origin);
    REQUIRE(id.has_value());
    REQUIRE(approvals.approve(*id, "second-reviewer", "").has_value());
    if (consume)
        REQUIRE(approvals.consume_ticket(*id, creator, origin, {}).has_value());
    return *id;
}

std::string subject_for(const std::vector<std::string>& ids, std::string_view root = "/srv") {
    const auto digest = yuzu::server::sha256_hex(fsj::targets_digest_input(ids));
    REQUIRE(digest.has_value());
    return fsj::approval_subject(root, "*.log", "files", ids.size(), *digest);
}

} // namespace

TEST_CASE("an administrator's job slice clears the production chokepoint and reaches the agent with "
          "the production command id",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());
    runner.tick();

    const auto queued = fx.sent();
    REQUIRE(queued.size() == 1);
    CHECK(queued.front().agent_id == kAgent);
    CHECK(queued.front().cmd.plugin() == "file_search");
    CHECK(queued.front().cmd.action() == "search");

    // The wire id is the production shape; the `fsjob-` id is the EXECUTION id only.
    const std::string command_id = queued.front().cmd.command_id();
    REQUIRE(command_id.starts_with("file_search-"));
    CHECK(command_id.size() == std::string("file_search-").size() + 32);
    CHECK(is_lower_hex(command_id.substr(std::string("file_search-").size())));
    CHECK_FALSE(command_id.starts_with("fsjob-"));

    // The dispatch record joins the two: the plugin label and the execution id of the claimed slice.
    const auto record = fx.tracker().lookup_command_record(command_id);
    REQUIRE(record.has_value());
    CHECK(record->plugin == "file_search");
    CHECK(record->action == "search");
    CHECK(record->execution_id == fsj::slice_execution_id(*made, kAgent, 1));
    CHECK(record->execution_id == fx.device(*made).execution_id);

    // The administrator's slice carried no approval: the chokepoint judged the role.
    REQUIRE(fx.callers_seen.size() == 1);
    CHECK(fx.callers_seen.front().principal_is_admin);
    CHECK(fx.callers_seen.front().approval_provenance == ApprovalProvenance::None);
}

TEST_CASE("the answer ingested under that command id is stored under the record's plugin and "
          "execution id, read back through the Forensics tier, and settles the device",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());
    runner.tick();
    const auto queued = fx.sent();
    REQUIRE(queued.size() == 1);
    const std::string command_id = queued.front().cmd.command_id();
    const std::string execution_id = fsj::slice_execution_id(*made, kAgent, 1);

    fx.ingest(command_id, ok_answer());

    // The stored row carries the dispatch record's plugin label and execution id, never anything
    // parsed from the id the agent echoed.
    const auto tier = yuzu::server::ResponseTierFilter::exclude(
        yuzu::server::test::forensics_plugin_set(), authz::VisibleSet{std::nullopt});
    const auto rows = fx.responses->query_by_execution(execution_id, tier, {});
    REQUIRE(rows.has_value());
    REQUIRE_FALSE(rows->empty());
    for (const auto& row : *rows) {
        CHECK(row.plugin == "file_search");
        CHECK(row.execution_id == execution_id);
        CHECK(row.agent_id == kAgent);
    }

    // The runner reads it back through the tier and settles the device with its match row.
    fx.now += 1000;
    runner.tick();
    const auto settled = fx.device(*made);
    CHECK(settled.state == "done");
    CHECK(settled.matches == 1);
    CHECK(fx.job(*made).status == "complete");

    // A reader without the Forensics grant sees none of it.
    const auto hidden = yuzu::server::read_slice_chunks(
        *fx.responses, &yuzu::server::test::forensics_plugin_set(), execution_id, kAgent,
        authz::deny_all());
    REQUIRE(hidden.has_value());
    CHECK(hidden->chunks.empty());
}

TEST_CASE("an fsjob- execution id creates no execution-tracker row and publishes no agent-transition "
          "event",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());
    const std::string execution_id = fsj::slice_execution_id(*made, kAgent, 1);
    std::vector<yuzu::server::ExecutionEvent> events;
    const auto sub = fx.exec_bus.subscribe(
        execution_id, [&events](const yuzu::server::ExecutionEvent& e) { events.push_back(e); });

    runner.tick();
    const auto queued = fx.sent();
    REQUIRE(queued.size() == 1);
    fx.ingest(queued.front().cmd.command_id(), ok_answer());
    fx.exec_bus.unsubscribe(execution_id, sub);

    CHECK(fx.tracker().get_agent_statuses(execution_id).empty());
    CHECK_FALSE(fx.tracker().get_execution(execution_id).has_value());
    CHECK(events.empty());
}

TEST_CASE("a creator demoted between the turn's administrator check and the caller derivation is "
          "refused by the chokepoint: nothing is sent, the claim is reverted, and the next tick ends "
          "the job",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());

    // The check answers true; the role then drops, so the caller derived next is not an
    // administrator and holds no approval.
    fx.after_admin_check = [&] { fx.role = yuzu::server::auth::Role::user; };
    runner.tick();

    REQUIRE(fx.callers_seen.size() == 1);
    CHECK_FALSE(fx.callers_seen.front().principal_is_admin);
    CHECK(fx.callers_seen.front().approval_provenance == ApprovalProvenance::None);
    REQUIRE(fx.denials.size() == 1);
    CHECK(fx.denials.front() == DispatchDenialReason::ApprovalRequired);
    CHECK(fx.sent().empty()); // nothing reached the agent
    const auto row = fx.device(*made);
    CHECK(row.state == "pending"); // the claim was reverted
    CHECK(row.slices == 1);        // and its execution id is never reused
    CHECK(fx.job(*made).status == "running"); // a refusal never ends the job

    // At the next tick the administrator check itself answers false.
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(*made).status == "failed");
    CHECK(fx.job(*made).reason == "creator_not_administrator");
    CHECK(fx.sent().empty());
}

TEST_CASE("a chokepoint permission refusal reverts the claim and ends nothing", "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());
    fx.refused_securables.insert("FileRetrieval");

    runner.tick();
    REQUIRE(fx.denials.size() == 1);
    CHECK(fx.denials.front() == DispatchDenialReason::Forbidden);
    CHECK(fx.sent().empty());
    CHECK(fx.device(*made).state == "pending");
    CHECK(fx.job(*made).status == "running");
    CHECK(fx.in_flight_total() == 0);

    // Permission returns: the same device is claimed again and sent.
    fx.refused_securables.clear();
    fx.now += 1000;
    runner.tick();
    CHECK(fx.sent().size() == 1);
    CHECK(fx.device(*made).state == "in_flight");
}

TEST_CASE("a real ticket covers a job: create succeeds for a non-administrator and the slice is sent "
          "under Ticket provenance",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user; // no creator in this stack is an administrator
    const std::vector<std::string> ids{kAgent};
    const std::string ticket = spent_ticket(*fx.approvals, "carol", subject_for(ids));

    // The administrator path is closed: without the ticket the create is refused.
    const auto without = runner.create(spec(), ids, false, "carol");
    REQUIRE_FALSE(without.has_value());
    CHECK(without.error() == "creator_not_administrator");

    const auto made = runner.create(spec(), ids, false, "carol", ticket);
    REQUIRE(made.has_value());
    CHECK(fx.job(*made, "carol").approval_id == ticket);

    runner.tick();
    const auto queued = fx.sent();
    REQUIRE(queued.size() == 1);
    CHECK(queued.front().cmd.plugin() == "file_search");
    REQUIRE_FALSE(fx.callers_seen.empty());
    CHECK_FALSE(fx.callers_seen.back().principal_is_admin);
    CHECK(fx.callers_seen.back().approval_provenance == ApprovalProvenance::Ticket);
    CHECK(fx.job(*made, "carol").status == "running");
}

TEST_CASE("the production approval adapter covers only a spent ticket of its own surface, creator and "
          "subject",
          "[pg][file_search_job]") {
    Stack fx;
    ApprovalManager& approvals = *fx.approvals;
    const std::vector<std::string> ids{kAgent};
    const std::string subject = subject_for(ids);
    const auto covers = [&](const std::string& ticket, const std::string& who,
                            const std::string& what) {
        return yuzu::server::file_search_job_approval_covers(&approvals, ticket, who, what);
    };

    const std::string good = spent_ticket(approvals, "carol", subject);
    const auto yes = covers(good, "carol", subject);
    REQUIRE(yes.has_value());
    CHECK(*yes);

    // An unconsumed ticket covers nothing.
    const std::string unspent = spent_ticket(approvals, "carol", subject, ApprovalOrigin::kFileSearchJob, false);
    const auto not_spent = covers(unspent, "carol", subject);
    REQUIRE(not_spent.has_value());
    CHECK_FALSE(*not_spent);

    // Another principal cannot ride carol's ticket.
    const auto other = covers(good, "mallory", subject);
    REQUIRE(other.has_value());
    CHECK_FALSE(*other);

    // A ticket of another surface (the same definition id and subject, minted for MCP) is not one.
    const std::string mcp = spent_ticket(approvals, "carol", subject, ApprovalOrigin::kMcp);
    const auto foreign = covers(mcp, "carol", subject);
    REQUIRE(foreign.has_value());
    CHECK_FALSE(*foreign);

    // A different subject (another root, or another device set) is not covered.
    const auto elsewhere = covers(good, "carol", subject_for(ids, "/etc"));
    REQUIRE(elsewhere.has_value());
    CHECK_FALSE(*elsewhere);
    const auto wider = covers(good, "carol", subject_for({"agent-1", "agent-2"}));
    REQUIRE(wider.has_value());
    CHECK_FALSE(*wider);

    // An unknown ticket id is false, and an unwired manager cannot answer.
    const auto unknown = covers("no-such-ticket", "carol", subject);
    REQUIRE(unknown.has_value());
    CHECK_FALSE(*unknown);
    const auto unwired = yuzu::server::file_search_job_approval_covers(nullptr, good, "carol", subject);
    REQUIRE_FALSE(unwired.has_value());
}
