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
#include "file_search_job_routes.hpp"
#include "file_search_job_rules.hpp"
#include "file_search_job_runner.hpp"
#include "file_search_job_store.hpp"
#include "key_provider.hpp"
#include "leader_elector.hpp"
#include "mcp_file_search_job.hpp"
#include "mcp_server.hpp"
#include "pg/pg_pool.hpp"
#include "pg/secret_codec.hpp"
#include "plugin_config_store.hpp"
#include "response_store.hpp"
#include "schedule_arming_check.hpp"
#include "sha256_hex.hpp"

#include "../test_helpers.hpp"
#include "test_forensics_tier_fixture.hpp"
#include "test_route_sink.hpp"
#include "test_tracker_scope.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auto_approve.hpp>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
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
using yuzu::server::FileKeyProvider;
using yuzu::server::CommandCapabilityRegistry;
using yuzu::server::ConfinedDispatchOutcome;
using yuzu::server::DispatchCaller;
using yuzu::server::ExecutionEventBus;
using yuzu::server::FileSearchJobRunner;
using yuzu::server::FileSearchJobStore;
using yuzu::server::LeaderElector;
using yuzu::server::PluginConfigStore;
using yuzu::server::ResponseStore;
using yuzu::server::StoredUserRead;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::SecretCodec;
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
        // The kill switch reads need the schema only: no key is initialised.
        yuzu::test::TempDir keys{"yuzu_test_keys_"};
        FileKeyProvider provider{keys.path};
        SecretCodec codec{provider};
        PluginConfigStore config{pool, codec};
        if (!jobs.is_open() || !responses.is_open() || !tracker.is_open() || !approvals.is_open() ||
            !config.is_open())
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
    /// The one kill switch store the chokepoint and the runner's confirming read share; null = none.
    const PluginConfigStore* kill_store{nullptr};
    PgPool& pool() { return *pool_; }
    std::vector<DispatchCaller> callers_seen; ///< every caller the chokepoint judged
    std::vector<DispatchDenialReason> denials; ///< the reason of every dispatch it refused
    std::int64_t now{1'000'000};
    std::int64_t epoch{0};
    /// What the creator may see at dispatch: an unfiltered set, or a restricted one.
    authz::VisibleSet visible{std::nullopt};
    // ---- what a selector is resolved with ----
    /// False: the caller's visibility cannot be read.
    bool visibility_readable{true};
    /// The global ManagementGroup:Write answer for the caller.
    bool fleet_admin{true};
    /// Management groups and their members; an id absent from it is a group with no members.
    std::map<std::string, std::vector<std::string>> groups;
    /// The runner's audit sink answers this, and keeps every row it was given.
    bool audit_ok{true};
    std::vector<AuditEvent> audit_rows;
    /// The runner's dispatch-permission check (the arming check): false is a creator the dispatch
    /// chokepoint would refuse for the search's own permission, FileRetrieval:Read.
    bool arming_permits{true};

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
            name, /*principal_resolves=*/true, yuzu::server::auth::role_to_string(role), visible,
            admin);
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
        yuzu::server::detail::KillSwitchFn kill_switch;
        if (kill_store != nullptr)
            kill_switch = [this](std::string_view p, std::string_view a) {
                return kill_store->kill_switch_decision(p, a);
            };
        auto classified = yuzu::server::detail::finalize_classified_command(
            *decision, kill_switch, plugin, action, command_id, params, {},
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
            .admin_for = [this](const std::string& name) { return admin_for(name); },
            .read_chunks =
                [this](const std::string& execution_id, const std::string& agent_id) {
                    return yuzu::server::read_slice_chunks(
                        *responses, &yuzu::server::test::forensics_plugin_set(), execution_id,
                        agent_id);
                },
            .now_ms = [this] { return now; },
            .fence =
                [this] {
                    return FileSearchJobStore::Fence{yuzu::server::kServerBackgroundLeaderLock,
                                                     epoch};
                },
            .audit =
                [this](const AuditEvent& ev) {
                    audit_rows.push_back(ev);
                    return audit_ok;
                },
            .approval_covers =
                [this](const std::string& approval_id, const std::string& creator,
                       const std::string& subject) {
                    return yuzu::server::file_search_job_approval_covers(approvals.get(),
                                                                         approval_id, creator, subject);
                },
            .arming_check = [this](const std::string&, const std::string&, const std::string&,
                                   const std::unordered_map<std::string, std::string>&)
                -> std::expected<bool, std::string> { return arming_permits; },
            .kill_switch_allows =
                [this](std::string_view plugin, std::string_view action) {
                    return yuzu::server::file_search_job_kill_switch_allows(kill_store, plugin,
                                                                            action);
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
    CHECK(queued.front().cmd.plugin() == "files");
    CHECK(queued.front().cmd.action() == "search");

    // The wire id is the production shape; the `fsjob-` id is the EXECUTION id only.
    const std::string command_id = queued.front().cmd.command_id();
    REQUIRE(command_id.starts_with("files-"));
    CHECK(command_id.size() == std::string("files-").size() + 32);
    CHECK(is_lower_hex(command_id.substr(std::string("files-").size())));
    CHECK_FALSE(command_id.starts_with("fsjob-"));

    // The dispatch record joins the two: the plugin label and the execution id of the claimed slice.
    const auto record = fx.tracker().lookup_command_record(command_id);
    REQUIRE(record.has_value());
    CHECK(record->plugin == "files");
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
        CHECK(row.plugin == "files");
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
    // An approval refusal asks no follow-up read: the job is held.
    CHECK(fx.job(*made).status == "running");

    // At the next tick the administrator check itself answers false.
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(*made).status == "failed");
    CHECK(fx.job(*made).reason == "creator_not_administrator");
    CHECK(fx.sent().empty());
}

TEST_CASE("a chokepoint permission refusal the arming check does not confirm reverts the claim and "
          "ends nothing",
          "[pg][file_search_job]") {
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

TEST_CASE("a chokepoint permission refusal the arming check confirms ends the job "
          "file_retrieval_read_denied, with its end row",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());
    fx.refused_securables.insert("FileRetrieval");
    fx.arming_permits = false;

    runner.tick();
    REQUIRE(fx.denials.size() == 1);
    CHECK(fx.denials.front() == DispatchDenialReason::Forbidden);
    CHECK(fx.sent().empty());
    CHECK(fx.job(*made).status == "failed");
    CHECK(fx.job(*made).reason == "file_retrieval_read_denied");
    CHECK(fx.in_flight_total() == 0);
    CHECK(std::ranges::count(fx.audit_rows, std::string("file_search_job.end"),
                             &AuditEvent::action) == 1);
}

TEST_CASE("the chokepoint and the confirming read share one kill switch store: switched off ends the "
          "job, an unopened store holds it",
          "[pg][file_search_job]") {
    Stack fx;
    yuzu::test::TempDir keys{"yuzu_test_keys_"};
    FileKeyProvider provider{keys.path};
    SecretCodec codec{provider};
    PgPool bad_pool{{.conninfo = "host=127.0.0.1 port=1 dbname=nonexistent connect_timeout=1",
                     .size = 1,
                     .connect_timeout_s = 1}};
    std::optional<PluginConfigStore> config;
    bool switched_off = false;
    SECTION("switched off for the pair") {
        config.emplace(fx.pool(), codec);
        REQUIRE(config->is_open());
        REQUIRE(config->set_kill_switch("files", "search", false, "stop", "ops").has_value());
        switched_off = true;
    }
    SECTION("unopened store") {
        config.emplace(bad_pool, codec);
        REQUIRE_FALSE(config->is_open());
    }
    fx.kill_store = &*config;
    auto runner = fx.make_runner();
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());

    runner.tick();
    REQUIRE(fx.denials.size() == 1);
    CHECK(fx.denials.front() == DispatchDenialReason::KillSwitched);
    CHECK(fx.sent().empty());
    CHECK(fx.job(*made).status == (switched_off ? "failed" : "running"));
    CHECK(fx.job(*made).reason == (switched_off ? "kill_switched" : ""));
    // No store wired is unanswerable, never a definite "off".
    CHECK_FALSE(
        yuzu::server::file_search_job_kill_switch_allows(nullptr, "files", "search")
            .has_value());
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
    CHECK(queued.front().cmd.plugin() == "files");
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

// ── the routes over the production ports and the real stack ─────────────────

namespace {

using nlohmann::json;
namespace routes = yuzu::server::file_search_job_routes;
using yuzu::server::test::TestRouteSink;

constexpr const char* kJobsPath = "/api/v1/file-search/jobs";

/// `make_ports(runner, jobs, approvals)` plus the three selector ports, here over this stack's
/// registry, groups and visible set. A copy of the server's binding: no test runs the server's own,
/// which tests/test_forensics_tier_wiring_lexical.py holds in place.
routes::Ports ports_for(Stack& fx, FileSearchJobRunner& runner) {
    namespace software_sync = yuzu::server::software_sync;
    routes::Ports ports = routes::make_ports(&runner, fx.jobs.get(), fx.approvals.get());
    ports.caller_unfiltered = [&fx](const yuzu::server::auth::Session&) -> std::optional<bool> {
        if (!fx.visibility_readable)
            return std::nullopt;
        return !fx.visible.has_value();
    };
    ports.fleet_admin = [&fx](const yuzu::server::auth::Session&) {
        return std::optional<bool>{fx.fleet_admin};
    };
    ports.resolve = [&fx](const yuzu::server::auth::Session& session,
                          const software_sync::Selector& selector) {
        software_sync::Expansion ex;
        ex.all_ids = [&fx] { return fx.registry.all_ids(); };
        ex.group_members =
            [&fx](const std::string& id) -> std::optional<std::vector<std::string>> {
            const auto group = fx.groups.find(id);
            return group == fx.groups.end() ? std::vector<std::string>{} : group->second;
        };
        // The dispatch's own scope ladder over this registry.
        ex.scope_matches = [&fx, &session](const std::string& expression) {
            auto ladder = yuzu::server::resolve_scope_targets(
                expression, session.username, nullptr,
                [&](const yuzu::scope::Expression& parsed) {
                    return fx.registry.evaluate_scope(parsed, nullptr, nullptr, nullptr,
                                                      session.username);
                },
                {});
            software_sync::ScopeExpansion out;
            out.parse_error = std::move(ladder.parse_error);
            out.matched = std::move(ladder.matched);
            return out;
        };
        return software_sync::resolve_targets(selector, fx.visible, ex, !fx.visibility_readable);
    };
    return ports;
}

/// The three routes registered on a TestRouteSink over `ports_for`: the production binding of the
/// job ports. The principal the routes see is `session`, which a case may change (an engine
/// session, another user).
struct Api {
    Stack& fx;
    yuzu::server::auth::Session session;
    /// The `Response:Read` gate's answer for every request: admitted, every device unless a case
    /// says so.
    bool read_admits = true;
    authz::VisibleSet read_scope{std::nullopt};
    std::vector<std::pair<std::string, std::string>> route_audit; ///< the route's own rows: action, result
    TestRouteSink sink;

    Api(Stack& stack, FileSearchJobRunner& runner, const std::string& user = "alice") : fx(stack) {
        session.username = user;
        session.role = yuzu::server::auth::Role::user;
        session.auth_source = "api_token"; // not a cookie session: the same-site gate admits it
        routes::Deps deps;
        deps.auth_fn = [this](const httplib::Request&, httplib::Response&)
            -> std::optional<yuzu::server::auth::Session> { return session; };
        deps.perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                          const std::string&) { return true; };
        deps.audit_as_session = [this](const httplib::Request&, const yuzu::server::auth::Session&,
                                       const std::string&, const std::string& action,
                                       const std::string& result, const std::string&,
                                       const std::string&, const std::string&) {
            route_audit.emplace_back(action, result);
            return true;
        };
        deps.event_for_session = [](const httplib::Request&, const yuzu::server::auth::Session&,
                                    const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&) {
            AuditEvent ev;
            ev.source_ip = "127.0.0.1";
            return ev;
        };
        // The write gate reads the auth source from its own resolver; with none it treats the
        // request as a browser write with no origin and refuses every POST.
        deps.write_gate.resolve_session =
            [this](const httplib::Request&) -> std::optional<yuzu::server::auth::Session> {
            return session;
        };
        deps.fleet_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                    const std::string&,
                                    const std::string&) -> authz::FleetReadGate {
            if (!read_admits) {
                res.status = 403;
                return {};
            }
            return {.admitted = true, .scope = read_scope, .session = session};
        };
        deps.metrics = &fx.metrics;
        deps.ports = ports_for(fx, runner);
        routes::register_file_search_job_routes(sink, std::move(deps));
    }

    static json body_for(const std::vector<std::string>& ids, std::string_view root = "/srv",
                         std::string_view pattern = "*.log", const std::string& approval_id = {},
                         bool confirm = false) {
        json body{{"root", std::string(root)},
                  {"pattern", std::string(pattern)},
                  {"kinds", "files"},
                  {"agent_ids", ids}};
        if (!approval_id.empty())
            body["approval_id"] = approval_id;
        if (confirm)
            body["confirm"] = true;
        return body;
    }
    std::unique_ptr<httplib::Response> create(const json& body) {
        return sink.Post(kJobsPath, body.dump());
    }
    std::unique_ptr<httplib::Response> status(const std::string& id) {
        return sink.Get(std::string(kJobsPath) + "/" + id);
    }
    std::unique_ptr<httplib::Response> results(const std::string& id, const std::string& query = {}) {
        return sink.Get(std::string(kJobsPath) + "/" + id + "/results" + query);
    }
    std::unique_ptr<httplib::Response> cancel(const std::string& id) {
        return sink.Post(std::string(kJobsPath) + "/" + id + "/cancel", "{}");
    }
};

json data_of(const httplib::Response& res) { return json::parse(res.body).at("data"); }
std::string reason_of(const httplib::Response& res) {
    return json::parse(res.body).at("error").value("reason", std::string());
}
std::string without_correlation_id(const httplib::Response& res) {
    auto body = json::parse(res.body);
    body.at("error").erase("correlation_id");
    return body.dump();
}

const std::vector<std::string> kOneAgent{kAgent};

/// The approval row, read back.
yuzu::server::Approval approval_row(ApprovalManager& approvals, const std::string& id) {
    const auto row = approvals.get(id);
    REQUIRE(row.has_value());
    return *row;
}

/// A non-administrator's first request: the approval id it is answered with, approved by a second
/// user, not yet spent.
std::string approved_ticket(Stack& fx, Api& api, const std::vector<std::string>& ids) {
    const auto asked = api.create(Api::body_for(ids));
    REQUIRE(asked->status == 202);
    REQUIRE(data_of(*asked).at("status") == "pending_approval");
    const std::string id = data_of(*asked).at("approval_id");
    REQUIRE(fx.approvals->approve(id, "second-reviewer", "").has_value());
    return id;
}

std::size_t active_jobs(Stack& fx) {
    const auto active = fx.jobs->list_active();
    REQUIRE(active.has_value());
    return active->size();
}

} // namespace

TEST_CASE("route 1: an administrator creates, reads and cancels a job over the routes",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);

    const auto created = api.create(Api::body_for(kOneAgent));
    REQUIRE(created->status == 202);
    CHECK(data_of(*created).at("status") == "started");
    const std::string job = data_of(*created).at("job_id");

    runner.tick();
    REQUIRE(fx.sent().size() == 1);
    REQUIRE(fx.callers_seen.size() == 1);
    CHECK(fx.callers_seen.front().principal_is_admin); // judged on the administrator role
    CHECK(fx.callers_seen.front().approval_provenance == ApprovalProvenance::None);

    const auto running = api.status(job);
    REQUIRE(running->status == 200);
    CHECK(data_of(*running).at("status") == "running");
    CHECK(data_of(*running).at("devices").at("in_flight") == 1);
    CHECK(data_of(*running).at("completed_at_ms").is_null());

    const auto first = api.cancel(job);
    REQUIRE(first->status == 200);
    CHECK(data_of(*first).at("changed") == true);
    CHECK(data_of(*first).at("status") == "cancelled");
    const auto second = api.cancel(job);
    REQUIRE(second->status == 200);
    CHECK(data_of(*second).at("changed") == false);

    const auto ended = api.status(job);
    CHECK(data_of(*ended).at("status") == "cancelled");
    CHECK(data_of(*ended).at("devices").at("unknown") == 1);
    CHECK(data_of(*ended).at("devices").at("in_flight") == 0);
    CHECK_FALSE(data_of(*ended).at("completed_at_ms").is_null());
}

TEST_CASE("route 2: a non-administrator asks for an approval, then spends it in the request that "
          "creates the job",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    Api api(fx, runner);

    // The first request mints: the stored approval is of this surface and names this request.
    const auto asked = api.create(Api::body_for(kOneAgent));
    REQUIRE(asked->status == 202);
    CHECK(data_of(*asked).at("status") == "pending_approval");
    const std::string ticket = data_of(*asked).at("approval_id");
    const auto minted = approval_row(*fx.approvals, ticket);
    CHECK(minted.origin == ApprovalOrigin::kFileSearchJob);
    CHECK(minted.definition_id == fsj::kApprovalDefinitionId);
    CHECK(minted.scope_expression == subject_for(kOneAgent)); // byte-equal to the runner's subject
    CHECK(minted.status == "pending");
    CHECK(minted.submitted_by == "alice");
    // The route wrote its attempt before the mint, then the outcome.
    using Rows = std::vector<std::pair<std::string, std::string>>;
    CHECK(api.route_audit == Rows{{"file_search_job.create", "attempted"},
                                  {"file_search_job.create", "pending"}});

    // Not approved yet: one uniform refusal, and nothing is spent.
    const auto early = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    CHECK(early->status == 403);
    CHECK(reason_of(*early) == "approval_refused");
    CHECK(approval_row(*fx.approvals, ticket).consumed_at == 0);

    // A second user approves; the same request now starts the job.
    REQUIRE(fx.approvals->approve(ticket, "second-reviewer", "").has_value());
    const auto started = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    REQUIRE(started->status == 202);
    CHECK(data_of(*started).at("status") == "started");
    const std::string job = data_of(*started).at("job_id");
    CHECK(fx.job(job).approval_id == ticket);
    const auto spent = approval_row(*fx.approvals, ticket);
    CHECK(spent.consumed_at != 0);
    CHECK(spent.consumed_by == "alice");
    CHECK(api.route_audit.back() == std::pair<std::string, std::string>{"file_search_job.create",
                                                                        "attempted"});
    const auto rows_before_repeat = api.route_audit.size();

    // The tick runs the job under the ticket: the caller is not an administrator, holds
    // ApprovalProvenance::Ticket, and the command is queued.
    runner.tick();
    REQUIRE(fx.sent().size() == 1);
    REQUIRE_FALSE(fx.callers_seen.empty());
    CHECK_FALSE(fx.callers_seen.back().principal_is_admin);
    CHECK(fx.callers_seen.back().approval_provenance == ApprovalProvenance::Ticket);

    // A repeat of the same request joins the job and creates nothing.
    const auto repeat = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    REQUIRE(repeat->status == 202);
    CHECK(data_of(*repeat).at("status") == "joined");
    CHECK(data_of(*repeat).at("job_id") == job);
    CHECK(api.route_audit.size() == rows_before_repeat); // a joined answer writes no row
    CHECK(active_jobs(fx) == 1);

    // The same ticket with another root is refused, and no second job is made.
    const auto elsewhere = api.create(Api::body_for(kOneAgent, "/etc", "*.log", ticket));
    CHECK(elsewhere->status == 403);
    CHECK(reason_of(*elsewhere) == "approval_refused");
    CHECK(active_jobs(fx) == 1);
}

TEST_CASE("approval_always: an administrator is asked for an approval and the approved id starts the "
          "job",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner(); // the creator is an administrator
    const auto ports = routes::make_ports(&runner, fx.jobs.get(), fx.approvals.get());
    const routes::CreateAudit audit = [](std::string_view, const std::string&) { return true; };
    yuzu::server::file_search_job_api::CreateRequest request{.spec = spec(), .agent_ids = kOneAgent};
    const auto run = [&](routes::ApprovalRule rule) {
        yuzu::server::auth::Session alice;
        alice.username = "alice";
        return routes::start(ports, &fx.metrics, rule, request, alice, {}, audit);
    };

    const auto asked = run(routes::ApprovalRule::approval_always);
    REQUIRE(asked.kind == routes::StartOutcome::Kind::pending_approval);
    CHECK(approval_row(*fx.approvals, asked.id).origin == ApprovalOrigin::kFileSearchJob);
    CHECK(active_jobs(fx) == 0);

    // An id that names no approval is refused: no rule falls back to the role once an id is named.
    request.approval_id = "00000000000000000000000000000000";
    const auto bogus = run(routes::ApprovalRule::approval_always);
    CHECK(bogus.kind == routes::StartOutcome::Kind::refused);
    CHECK(bogus.token == "approval_refused");
    CHECK(active_jobs(fx) == 0);

    REQUIRE(fx.approvals->approve(asked.id, "second-reviewer", "").has_value());
    request.approval_id = asked.id;
    const auto started = run(routes::ApprovalRule::approval_always);
    REQUIRE(started.kind == routes::StartOutcome::Kind::started);
    CHECK(fx.job(started.id).approval_id == asked.id);

    // The REST rule still starts an administrator's own job with no approval.
    request.approval_id.clear();
    CHECK(run(routes::ApprovalRule::role_or_approval).kind == routes::StartOutcome::Kind::started);
    CHECK(active_jobs(fx) == 2);
}

TEST_CASE("route 3: a ticket spent when the job could not be stored still covers the retry",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    Api api(fx, runner);
    const std::string ticket = approved_ticket(fx, api, kOneAgent);

    // The runner's audit sink cannot store the requested row: nothing is created, and the ticket,
    // which the route spent first, stays spent.
    fx.audit_ok = false;
    const auto failed = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    CHECK(failed->status == 503);
    CHECK(reason_of(*failed) == "audit_unavailable");
    CHECK(failed->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(approval_row(*fx.approvals, ticket).consumed_at != 0);
    CHECK(active_jobs(fx) == 0);

    // With the sink back, the same request starts the job: the spent ticket's cover carries it.
    fx.audit_ok = true;
    const auto retried = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    REQUIRE(retried->status == 202);
    CHECK(data_of(*retried).at("status") == "started");
    CHECK(active_jobs(fx) == 1);
}

TEST_CASE("route 4: an approved ticket presented with another request is refused and stays unspent",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    Api api(fx, runner);
    const std::string ticket = approved_ticket(fx, api, kOneAgent);

    const auto other_pattern = api.create(Api::body_for(kOneAgent, "/srv", "*.txt", ticket));
    CHECK(other_pattern->status == 403);
    CHECK(reason_of(*other_pattern) == "approval_refused");
    CHECK(approval_row(*fx.approvals, ticket).consumed_at == 0);
    CHECK(active_jobs(fx) == 0);
}

TEST_CASE("route 5: another principal and another surface cannot spend the ticket",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    Api alice(fx, runner, "alice");
    Api mallory(fx, runner, "mallory");
    const std::string ticket = approved_ticket(fx, alice, kOneAgent);

    const auto stolen = mallory.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    CHECK(stolen->status == 403);
    CHECK(reason_of(*stolen) == "approval_refused");
    CHECK(approval_row(*fx.approvals, ticket).consumed_at == 0);

    // The same definition id and subject minted for another surface is not a ticket of this one.
    const std::string instruction = spent_ticket(*fx.approvals, "alice", subject_for(kOneAgent),
                                                 ApprovalOrigin::kInstruction, /*consume=*/false);
    const auto foreign = alice.create(Api::body_for(kOneAgent, "/srv", "*.log", instruction));
    CHECK(foreign->status == 403);
    CHECK(reason_of(*foreign) == "approval_refused");
    CHECK(approval_row(*fx.approvals, instruction).consumed_at == 0);
    CHECK(active_jobs(fx) == 0);
}

TEST_CASE("route 6: two requests with one approved ticket make one job", "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    Api api(fx, runner);
    const std::string ticket = approved_ticket(fx, api, kOneAgent);

    const auto first = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    const auto second = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    REQUIRE(first->status == 202);
    REQUIRE(second->status == 202);
    CHECK(data_of(*first).at("status") == "started");
    CHECK(data_of(*second).at("status") == "joined"); // never a second job
    CHECK(data_of(*second).at("job_id") == data_of(*first).at("job_id"));
    CHECK(active_jobs(fx) == 1);
}

TEST_CASE("route 7: a restricted creator's job is sent only to the devices the creator may see",
          "[pg][file_search_job]") {
    Stack fx;
    // A second, reachable device the creator's visible set does not name.
    apb::AgentInfo info;
    info.set_agent_id("agent-2");
    info.set_hostname("agent-2.local");
    (void)fx.registry.register_agent(info);
    REQUIRE(fx.registry.set_gateway_route(
        "agent-2", /*session_id=*/{}, "test-gateway",
        {std::string(yuzu::server::detail::kGatewayWireCapabilityDispatchTagV1)}));
    fx.visible = authz::VisibleSet{std::unordered_set<std::string>{kAgent}};
    auto runner = fx.make_runner();
    Api api(fx, runner);

    const auto created = api.create(Api::body_for({kAgent, "agent-2"}));
    REQUIRE(created->status == 202);
    runner.tick();

    // The exact send set: the visible device, and nothing for the hidden one.
    std::set<std::string> reached;
    for (const auto& queued : fx.sent())
        reached.insert(queued.agent_id);
    CHECK(reached == std::set<std::string>{kAgent});
}

TEST_CASE("route 8: a stranger reads and cancels as an unknown id does, and another administrator may "
          "read and cancel",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api alice(fx, runner, "alice");
    const auto created = alice.create(Api::body_for(kOneAgent));
    REQUIRE(created->status == 202);
    const std::string job = data_of(*created).at("job_id");

    // From here the stored role of every account is user: mallory is a stranger.
    fx.role = yuzu::server::auth::Role::user;
    Api mallory(fx, runner, "mallory");
    const auto stranger_status = mallory.status(job);
    const auto unknown_status = mallory.status("no-such-job");
    CHECK(stranger_status->status == 404);
    CHECK(without_correlation_id(*stranger_status) == without_correlation_id(*unknown_status));
    fx.audit_rows.clear();
    const auto stranger_cancel = mallory.cancel(job);
    const auto unknown_cancel = mallory.cancel("no-such-job");
    CHECK(stranger_cancel->status == 404);
    CHECK(without_correlation_id(*stranger_cancel) == without_correlation_id(*unknown_cancel));
    CHECK(without_correlation_id(*stranger_cancel) == without_correlation_id(*stranger_status));
    // The refusal is evidenced, and the job is untouched.
    const auto denied = std::ranges::count_if(fx.audit_rows, [](const AuditEvent& row) {
        return row.action == "file_search_job.cancel" && row.result == "denied";
    });
    CHECK(denied >= 1);
    CHECK(fx.job(job).status == "running");

    // Another administrator reads and cancels the job.
    fx.role = yuzu::server::auth::Role::admin;
    Api bob(fx, runner, "bob");
    const auto read = bob.status(job);
    REQUIRE(read->status == 200);
    CHECK(data_of(*read).at("job_id") == job);
    const auto cancelled = bob.cancel(job);
    REQUIRE(cancelled->status == 200);
    CHECK(data_of(*cancelled).at("changed") == true);
}

TEST_CASE("route 9: an unconfirmed request for 101 devices is refused and mints nothing",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user; // the request would otherwise ask for an approval
    Api api(fx, runner);
    std::vector<std::string> ids;
    for (int i = 0; i < 101; ++i)
        ids.push_back("agent-" + std::to_string(1000 + i));

    const auto res = api.create(Api::body_for(ids));
    CHECK(res->status == 400);
    CHECK(reason_of(*res) == "confirmation_required");
    const auto pending = fx.approvals->pending_count_checked();
    REQUIRE(pending.has_value());
    CHECK(*pending == 0);
    CHECK(active_jobs(fx) == 0);
}

TEST_CASE("route 11: a non-administrator the dispatch would refuse is refused before any approval is "
          "minted",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    fx.arming_permits = false; // no FileRetrieval:Read: every slice would be refused at the chokepoint
    Api api(fx, runner);

    const auto refused = api.create(Api::body_for(kOneAgent));
    CHECK(refused->status == 403);
    CHECK(reason_of(*refused) == "file_retrieval_read_required");
    CHECK(json::parse(refused->body).at("error").value("permission", std::string()) ==
          "FileRetrieval:Read");
    const auto pending = fx.approvals->pending_count_checked();
    REQUIRE(pending.has_value());
    CHECK(*pending == 0); // the approval store gains no row: there is nothing to approve
    CHECK(active_jobs(fx) == 0);

    // The same creator with the permission is asked for the approval.
    fx.arming_permits = true;
    const auto asked = api.create(Api::body_for(kOneAgent));
    CHECK(asked->status == 202);
    CHECK(data_of(*asked).at("status") == "pending_approval");
}

TEST_CASE("route 10: an engine session is refused on all three routes and no approval row is made",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user; // an engine's create would reach the unbound mint
    Api api(fx, runner, "engine:probe");
    api.session.principal_kind = "engine";
    api.session.auth_source = "engine_token";

    const auto create = api.create(Api::body_for(kOneAgent));
    CHECK(create->status == 403);
    CHECK(api.status("any-job")->status == 403);
    CHECK(api.cancel("any-job")->status == 403);
    CHECK(api.results("any-job")->status == 403);
    const auto pending = fx.approvals->pending_count_checked();
    REQUIRE(pending.has_value());
    CHECK(*pending == 0); // the approval store holds no new row
    CHECK(active_jobs(fx) == 0);
}

// ── GET .../results over the production ports and the real stack ────────────

namespace {

/// A job of `ids`, created by alice (an administrator at the time) and settled: every device
/// answered `ok_answer()`, so each holds one stored match row.
std::string finished_job(Stack& fx, FileSearchJobRunner& runner,
                         const std::vector<std::string>& ids = kOneAgent) {
    const auto made = runner.create(spec(), ids, false, "alice");
    REQUIRE(made.has_value());
    runner.tick();
    for (const auto& queued : fx.sent())
        fx.ingest(queued.cmd.command_id(), ok_answer());
    fx.now += 1000;
    runner.tick();
    REQUIRE(fx.job(*made).status == "complete");
    return *made;
}

std::size_t read_rows(const Stack& fx) {
    return static_cast<std::size_t>(std::ranges::count_if(fx.audit_rows, [](const AuditEvent& e) {
        return e.action == "file_search_job.results" && e.result == "success";
    }));
}

} // namespace

TEST_CASE("results route 1: a reader of every device is served the stored row and the device's "
          "verdict, with one results row",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    const std::string job = finished_job(fx, runner);
    fx.audit_rows.clear();

    const auto res = api.results(job);
    REQUIRE(res->status == 200);
    const json data = data_of(*res);
    CHECK(data.at("job_id") == job);
    CHECK(data.at("next_cursor").is_null());
    REQUIRE(data.at("devices").size() == 1);
    const json& device = data.at("devices").at(0);
    CHECK(device.at("agent_id") == kAgent);
    CHECK(device.at("state") == "done");
    CHECK(device.at("matches") == 1);
    REQUIRE(device.at("rows").size() == 1);
    CHECK(device.at("rows").at(0).get<std::string>().find("/srv/a.log") != std::string::npos);

    REQUIRE(fx.audit_rows.size() == 1);
    CHECK(fx.audit_rows.front().action == "file_search_job.results");
    CHECK(fx.audit_rows.front().result == "success");
    CHECK(fx.audit_rows.front().target_id == job);
    CHECK(fx.audit_rows.front().detail == "rows=1 devices=1 surface=rest");
    CHECK(api.route_audit.empty()); // the route writes none of its own
    CHECK(fx.metrics.counter("yuzu_file_search_job_results_total", {{"result", "served"}}).value() == 1.0);
}

TEST_CASE("results route 2: the reader's device scope bounds the page, and a refused read gate is "
          "served nothing",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    const std::string job = finished_job(fx, runner);
    const auto served = api.results(job);
    REQUIRE(served->status == 200);

    fx.audit_rows.clear();
    api.read_scope = authz::deny_all();
    const auto none = api.results(job);
    REQUIRE(none->status == 200);
    CHECK(data_of(*none).at("devices").empty());
    CHECK(none->body.find("a.log") == std::string::npos);
    CHECK(none->body.find(kAgent) == std::string::npos);
    REQUIRE(fx.audit_rows.size() == 1);
    CHECK(fx.audit_rows.front().detail == "rows=0 devices=0 surface=rest");

    fx.audit_rows.clear();
    api.read_admits = false;
    CHECK(api.results(job)->status == 403);
    CHECK(fx.audit_rows.empty()); // refused before any lookup: the runner wrote nothing
}

/// The path an operator without administrator rights takes, start to served rows.
TEST_CASE(
    "results route: a job made under an approval by a non-administrator reaches an outcome for "
    "every device and serves its creator within the Response:Read scope",
    "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    Api api(fx, runner);
    const std::string ticket = approved_ticket(fx, api, kOneAgent);
    const auto made = api.create(Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    REQUIRE(made->status == 202);
    const std::string job = data_of(*made).at("job_id");

    runner.tick();
    for (const auto& queued : fx.sent())
        fx.ingest(queued.cmd.command_id(), ok_answer());
    fx.now += 1000;
    runner.tick();
    REQUIRE(fx.job(job).status == "complete");

    fx.audit_rows.clear();
    api.read_scope = authz::VisibleSet{{std::string(kAgent)}};
    const auto res = api.results(job);
    REQUIRE(res->status == 200);
    REQUIRE(data_of(*res).at("devices").size() == 1);
    CHECK(data_of(*res).at("devices").at(0).at("rows").size() == 1);
    CHECK(read_rows(fx) == 1);
}

TEST_CASE("results route 3: another creator's job and an unknown id are one 404 for a non-administrator, "
          "each evidenced; an administrator's unknown id is the same body with no row",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    const std::string job = finished_job(fx, runner); // alice's, made as an administrator
    fx.role = yuzu::server::auth::Role::user;
    Api mallory(fx, runner, "mallory");
    fx.audit_rows.clear();

    const auto foreign = mallory.results(job);
    CHECK(foreign->status == 404);
    REQUIRE(fx.audit_rows.size() == 1);
    CHECK(fx.audit_rows.front().action == "file_search_job.results");
    CHECK(fx.audit_rows.front().result == "denied");
    CHECK(fx.audit_rows.front().detail == "reason=not_administrator");

    fx.audit_rows.clear();
    const auto unknown = mallory.results("no-such-job");
    CHECK(unknown->status == 404);
    REQUIRE(fx.audit_rows.size() == 1);
    CHECK(fx.audit_rows.front().result == "denied");
    CHECK(fx.audit_rows.front().detail == "reason=not_administrator");
    CHECK(without_correlation_id(*foreign) == without_correlation_id(*unknown));
    CHECK(foreign->body.find("a.log") == std::string::npos);

    fx.role = yuzu::server::auth::Role::admin;
    Api admin(fx, runner, "bob");
    fx.audit_rows.clear();
    const auto absent = admin.results("no-such-job");
    CHECK(absent->status == 404);
    CHECK(without_correlation_id(*absent) == without_correlation_id(*foreign));
    CHECK(fx.audit_rows.empty());
    // An administrator reads another creator's job, and that read is evidenced as bob's.
    const auto theirs = admin.results(job);
    CHECK(theirs->status == 200);
    REQUIRE(read_rows(fx) == 1);
    CHECK(fx.audit_rows.front().principal == "bob");
}

TEST_CASE("results route 4: two pages of a real job hold every stored row once, in agent id order",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    // Three devices with 2, 0 and 1 stored rows, answered straight into the store.
    const std::vector<std::string> ids{"agent-0", "agent-1", "agent-2"};
    const auto made = runner.create(spec(), ids, false, "alice");
    REQUIRE(made.has_value());
    const FileSearchJobStore::Fence fence{yuzu::server::kServerBackgroundLeaderLock, fx.epoch};
    const std::vector<std::vector<std::string>> stored{
        {"match|/srv/a.log|file", "match|/srv/b.log|file"}, {}, {"match|/srv/c.log|file"}};
    for (std::size_t i = 0; i < ids.size(); ++i) {
        const auto claimed = fx.jobs->claim_for_dispatch(*made, ids[i], 0, "x-" + ids[i], 1500, fence);
        REQUIRE((claimed.has_value() && claimed->has_value()));
        REQUIRE(fx.jobs
                    ->record_answer(*made, ids[i], "x-" + ids[i], {"done", "", 0, 0, "complete", "", 0},
                                    stored[i], 1600)
                    .applied);
    }

    std::vector<std::string> served_rows;
    std::vector<std::string> served_devices;
    std::string query = "?limit=2";
    for (int page = 0; page < 5; ++page) {
        const auto res = api.results(*made, query);
        REQUIRE(res->status == 200);
        const json data = data_of(*res);
        for (const auto& device : data.at("devices")) {
            served_devices.push_back(device.at("agent_id"));
            for (const auto& row : device.at("rows"))
                served_rows.push_back(row);
        }
        if (data.at("next_cursor").is_null())
            break;
        query = "?limit=2&cursor=" + data.at("next_cursor").get<std::string>();
    }
    CHECK(served_rows == std::vector<std::string>{"match|/srv/a.log|file", "match|/srv/b.log|file",
                                                  "match|/srv/c.log|file"});
    CHECK(std::ranges::is_sorted(served_devices));
    CHECK(std::set<std::string>(served_devices.begin(), served_devices.end()) ==
          std::set<std::string>(ids.begin(), ids.end()));
}

// ── The MCP twins over the production ports and the real stack ──────────────

namespace {

/// The production MCP handler over the SAME ports the routes get.
struct Mcp {
    Stack& fx;
    yuzu::server::auth::Session session;
    authz::VisibleSet read_scope{std::nullopt}; ///< the Response:Read gate's device scope
    yuzu::server::mcp::McpServer server;
    yuzu::server::mcp::McpServer::HandlerFn handler;
    bool read_only{false};
    bool disabled{false};

    Mcp(Stack& stack, FileSearchJobRunner& runner, const std::string& tier,
        const std::string& user = "alice")
        : fx(stack) {
        session.username = user;
        session.role = yuzu::server::auth::Role::user;
        session.auth_source = "api_token";
        session.mcp_tier = tier;
        yuzu::server::mcp::file_search_job_tools::Deps deps;
        deps.ports = ports_for(fx, runner);
        deps.audit_as_session = [](const httplib::Request&, const yuzu::server::auth::Session&,
                                   const std::string&, const std::string&, const std::string&,
                                   const std::string&, const std::string&,
                                   const std::string&) { return true; };
        deps.event_for_session = [](const httplib::Request&, const yuzu::server::auth::Session&,
                                    const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&) {
            AuditEvent ev;
            ev.source_ip = "127.0.0.1";
            return ev;
        };
        deps.metrics = &fx.metrics;
        server.set_file_search_job_deps(std::move(deps));
        server.set_fleet_read_fn([this](const httplib::Request&, httplib::Response&,
                                        const std::string&,
                                        const std::string&) -> authz::FleetReadGate {
            return {.admitted = true, .scope = read_scope, .session = session};
        });
        handler = server.build_handler(
            [this](const httplib::Request&, httplib::Response&)
                -> std::optional<yuzu::server::auth::Session> { return session; },
            [](const httplib::Request&, httplib::Response&, const std::string&,
               const std::string&) { return true; },
            [](const httplib::Request&, const std::string&, const std::string&, const std::string&,
               const std::string&, const std::string&) { return true; },
            []() { return json::array(); }, /*rbac_store=*/nullptr, /*instruction_store=*/nullptr,
            /*execution_tracker=*/nullptr, /*response_store=*/nullptr, /*audit_store=*/nullptr,
            /*tag_store=*/nullptr, /*inventory_store=*/nullptr, /*policy_store=*/nullptr,
            /*mgmt_store=*/nullptr, fx.approvals.get(), /*schedule_engine=*/nullptr, read_only,
            disabled);
    }

    /// One tools/call: the whole response body.
    std::string raw(const std::string& tool, const json& arguments) {
        httplib::Request req;
        req.method = "POST";
        req.path = "/mcp/v1/";
        req.body = json{{"jsonrpc", "2.0"},
                        {"method", "tools/call"},
                        {"id", 7},
                        {"params", {{"name", tool}, {"arguments", arguments}}}}
                       .dump();
        req.set_header("Content-Type", "application/json");
        httplib::Response res;
        res.status = 200;
        handler(req, res);
        return res.body;
    }
    /// The served `structuredContent` of a call that succeeded.
    json ok(const std::string& tool, const json& arguments) {
        const auto body = json::parse(raw(tool, arguments));
        INFO(body.dump().substr(0, 600));
        REQUIRE(body.contains("result"));
        return body.at("result").at("structuredContent");
    }
    /// `error.data.reason` of a call that was refused.
    std::string refused(const std::string& tool, const json& arguments) {
        const auto body = json::parse(raw(tool, arguments));
        REQUIRE(body.contains("error"));
        return body.at("error").at("data").value("reason", std::string());
    }
};

std::int64_t pending_approvals(Stack& fx) {
    const auto pending = fx.approvals->pending_count_checked();
    REQUIRE(pending.has_value());
    return static_cast<std::int64_t>(*pending);
}

/// A running job of `ids` created by alice with `rows[i]` stored for `ids[i]`.
std::string job_with_rows(Stack& fx, FileSearchJobRunner& runner,
                          const std::vector<std::string>& ids,
                          const std::vector<std::vector<std::string>>& rows) {
    const auto made = runner.create(spec(), ids, false, "alice");
    REQUIRE(made.has_value());
    const FileSearchJobStore::Fence fence{yuzu::server::kServerBackgroundLeaderLock, fx.epoch};
    for (std::size_t i = 0; i < ids.size(); ++i) {
        const auto claimed = fx.jobs->claim_for_dispatch(*made, ids[i], 0, "x-" + ids[i], 1500, fence);
        REQUIRE((claimed.has_value() && claimed->has_value()));
        REQUIRE(fx.jobs
                    ->record_answer(*made, ids[i], "x-" + ids[i], {"done", "", 0, 0, "complete", "", 0},
                                    rows[i], 1600)
                    .applied);
    }
    return *made;
}

} // namespace

TEST_CASE("MCP: a supervised administrator's create takes the job's one approval and no other",
          "[pg][file_search_job][mcp]") {
    Stack fx;
    auto runner = fx.make_runner(); // the creator is an administrator
    Mcp mcp(fx, runner, "supervised");

    const auto asked = mcp.ok("create_file_search_job", Api::body_for(kOneAgent));
    REQUIRE(asked.at("status") == "pending_approval");
    const std::string ticket = asked.at("approval_id");
    CHECK(pending_approvals(fx) == 1); // no `mcp.create_file_search_job` ticket beside it
    const auto row = approval_row(*fx.approvals, ticket);
    CHECK(row.definition_id == fsj::kApprovalDefinitionId);
    CHECK(row.origin == ApprovalOrigin::kFileSearchJob);
    CHECK(active_jobs(fx) == 0);

    // The submitter, an administrator, cannot approve her own request: a different person must.
    CHECK_FALSE(fx.approvals->approve(ticket, "alice", "").has_value());
    REQUIRE(fx.approvals->approve(ticket, "second-reviewer", "").has_value());
    const auto started =
        mcp.ok("create_file_search_job", Api::body_for(kOneAgent, "/srv", "*.log", ticket));
    REQUIRE(started.at("status") == "started");
    CHECK(fx.job(started.at("job_id")).approval_id == ticket);
    CHECK(pending_approvals(fx) == 0);
}

TEST_CASE("MCP: an approved ticket presented with another request is refused and stays unspent",
          "[pg][file_search_job][mcp]") {
    Stack fx;
    auto runner = fx.make_runner();
    Mcp mcp(fx, runner, "supervised");
    const std::string ticket =
        mcp.ok("create_file_search_job", Api::body_for(kOneAgent)).at("approval_id");
    REQUIRE(fx.approvals->approve(ticket, "second-reviewer", "").has_value());

    // The ticket names the pattern it was minted for, and no other.
    CHECK(mcp.refused("create_file_search_job",
                      Api::body_for(kOneAgent, "/srv", "*.txt", ticket)) == "approval_refused");
    CHECK(approval_row(*fx.approvals, ticket).consumed_at == 0);
    CHECK(active_jobs(fx) == 0);

    // The request it was minted for still spends it.
    CHECK(mcp.ok("create_file_search_job", Api::body_for(kOneAgent, "/srv", "*.log", ticket))
              .at("status") == "started");
}

TEST_CASE("MCP: an unconfirmed request for 101 devices is refused at both tiers and makes nothing",
          "[pg][file_search_job][mcp]") {
    std::vector<std::string> ids;
    for (int i = 0; i < 101; ++i)
        ids.push_back("agent-" + std::to_string(1000 + i));
    for (const char* tier : {"operator", "supervised"}) {
        INFO(tier);
        Stack fx;
        auto runner = fx.make_runner();
        Mcp mcp(fx, runner, tier);

        const auto body = json::parse(mcp.raw("create_file_search_job", Api::body_for(ids)));
        REQUIRE(body.contains("error"));
        CHECK(body.at("error").at("code") == yuzu::server::mcp::kInvalidParams);
        CHECK(body.at("error").at("data").at("reason") == "confirmation_required");
        CHECK(pending_approvals(fx) == 0);
        CHECK(active_jobs(fx) == 0);

        // With confirm the same request is judged on its merits.
        const auto confirmed = mcp.ok("create_file_search_job",
                                      Api::body_for(ids, "/srv", "*.log", {}, /*confirm=*/true));
        CHECK(confirmed.at("status") ==
              (std::string_view(tier) == "supervised" ? "pending_approval" : "started"));
    }
}

TEST_CASE("MCP and REST spend each other's approval ids", "[pg][file_search_job][mcp]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    Api api(fx, runner);
    Mcp mcp(fx, runner, "operator");

    const std::string over_rest = approved_ticket(fx, api, kOneAgent);
    const auto first =
        mcp.ok("create_file_search_job", Api::body_for(kOneAgent, "/srv", "*.log", over_rest));
    CHECK(first.at("status") == "started");

    const auto asked = mcp.ok("create_file_search_job", Api::body_for(kOneAgent, "/srv", "*.txt"));
    REQUIRE(asked.at("status") == "pending_approval");
    const std::string over_mcp = asked.at("approval_id");
    REQUIRE(fx.approvals->approve(over_mcp, "second-reviewer", "").has_value());
    const auto second = api.create(Api::body_for(kOneAgent, "/srv", "*.txt", over_mcp));
    REQUIRE(second->status == 202);
    CHECK(data_of(*second).at("status") == "started");
    CHECK(active_jobs(fx) == 2);
}

TEST_CASE("MCP: an engine session is refused on all four tools and no approval row is made",
          "[pg][file_search_job][mcp]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user; // an engine's create would reach the unbound mint
    Mcp mcp(fx, runner, "operator", "engine:probe");
    mcp.session.principal_kind = "engine";
    mcp.session.auth_source = "engine_token";

    CHECK(mcp.refused("create_file_search_job", Api::body_for(kOneAgent)) ==
          "engine_session_denied");
    for (const char* tool :
         {"get_file_search_job", "cancel_file_search_job", "get_file_search_job_results"})
        CHECK(mcp.refused(tool, {{"job_id", "any-job"}}) == "engine_session_denied");
    CHECK(pending_approvals(fx) == 0);
    CHECK(active_jobs(fx) == 0);
}

TEST_CASE("MCP and REST serve one results page field for field, and their cursors interchange",
          "[pg][file_search_job][mcp]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    Mcp mcp(fx, runner, "operator");
    const std::string job = job_with_rows(fx, runner, {"agent-0", "agent-1", "agent-2"},
                                          {{"match|/srv/a.log|file", "match|/srv/b.log|file"},
                                           {},
                                           {"match|/srv/c.log|file"}});

    const auto rest = data_of(*api.results(job, "?limit=2"));
    const auto over = mcp.ok("get_file_search_job_results", {{"job_id", job}, {"limit", 2}});
    CHECK(over == rest);
    const std::string cursor = over.at("next_cursor");
    CHECK(mcp.ok("get_file_search_job_results", {{"job_id", job}, {"cursor", cursor}}) ==
          data_of(*api.results(job, "?cursor=" + cursor)));

    mcp.read_scope = authz::VisibleSet{{std::string("agent-2")}};
    fx.audit_rows.clear();
    const auto scoped = mcp.ok("get_file_search_job_results", {{"job_id", job}});
    REQUIRE(scoped.at("devices").size() == 1);
    CHECK(scoped.at("devices").at(0).at("agent_id") == "agent-2");
    REQUIRE(fx.audit_rows.size() == 1);
    CHECK(fx.audit_rows.front().action == "file_search_job.results");
    CHECK(fx.audit_rows.front().detail == "rows=1 devices=1 surface=mcp");
}

TEST_CASE("MCP results: no answer is larger than the documented maximum and the walk serves every "
          "row once",
          "[pg][file_search_job][mcp][bytes]") {
    Stack fx;
    auto runner = fx.make_runner();
    Mcp mcp(fx, runner, "operator");
    for (const char fill : {'\x01', '"'}) {
        INFO("fill " << static_cast<int>(fill));
        const std::string widest(fsj::kMaxMatchRowBytes, fill);
        // Control bytes: one row is over the budget on the wire. Quotes: several rows make one.
        std::vector<std::string> first(fill == '"' ? 4 : 1, widest);
        // The store keeps one copy of a repeated row, so the later rows differ in their first byte.
        for (std::size_t i = 1; i < first.size(); ++i)
            first[i][0] = static_cast<char>('a' + i);
        const std::string job = job_with_rows(fx, runner, {"agent-0", "agent-1", "agent-2"},
                                              {first, {widest}, {"match|/srv/c.log|file"}});
        std::size_t served = 0;
        std::vector<std::size_t> sizes;
        std::string cursor;
        for (int page = 0; page < 10; ++page) {
            json args{{"job_id", job}, {"limit", 1000}};
            if (!cursor.empty())
                args["cursor"] = cursor;
            const std::string body = mcp.raw("get_file_search_job_results", args);
            sizes.push_back(body.size());
            CHECK(body.size() <= fsj::kMcpResultsAnswerMaxBytes);
            const auto data = json::parse(body).at("result").at("structuredContent");
            std::size_t rows = 0;
            for (const auto& device : data.at("devices"))
                rows += device.at("rows").size();
            if (page == 0 && fill != '"') {
                CHECK(rows == 1);
                CHECK_FALSE(data.at("next_cursor").is_null());
            }
            served += rows;
            if (data.at("next_cursor").is_null())
                break;
            cursor = data.at("next_cursor");
        }
        CHECK(served == first.size() + 2);
        REQUIRE(sizes.size() > 1);
        CHECK(sizes.front() > fsj::kMcpResultsPageBytes); // the bound is not vacuous
    }
}

// ── a scope job under an approval: the approval covers the set it was asked for ─────────────────

namespace {

void add_agent(Stack& fx, const std::string& id) {
    apb::AgentInfo info;
    info.set_agent_id(id);
    info.set_hostname(id + ".local");
    (void)fx.registry.register_agent(info);
}

json all_devices_body(const std::string& approval_id = {}, const std::string& root = "/srv") {
    json body{{"root", root}, {"pattern", "*.log"}, {"kinds", "files"}, {"scope", "__all__"}};
    if (!approval_id.empty())
        body["approval_id"] = approval_id;
    return body;
}

/// Approves the ticket a `pending_approval` answer named.
std::string approve_pending(Stack& fx, const json& data) {
    REQUIRE(data.at("status") == "pending_approval");
    const std::string id = data.at("approval_id");
    REQUIRE(fx.approvals->approve(id, "second-reviewer", "").has_value());
    return id;
}

} // namespace

TEST_CASE("scope job: an approval starts the job for the set it was asked for, and a repeat joins it "
          "only while the set is unchanged",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    add_agent(fx, "agent-2");
    Api api(fx, runner);

    const std::string ticket =
        approve_pending(fx, data_of(*api.create(all_devices_body())));
    const auto started = api.create(all_devices_body(ticket));
    REQUIRE(started->status == 202);
    CHECK(data_of(*started).at("status") == "started");
    const std::string job = data_of(*started).at("job_id");
    CHECK(fx.job(job).total == 2);
    CHECK(fx.job(job).approval_id == ticket);

    const auto repeat = api.create(all_devices_body(ticket));
    CHECK(data_of(*repeat).at("status") == "joined");
    CHECK(data_of(*repeat).at("job_id") == job);

    // A device connects, so the same request names another set, which this approval does not cover.
    add_agent(fx, "agent-3");
    const auto changed = api.create(all_devices_body(ticket));
    CHECK(changed->status == 403);
    CHECK(reason_of(*changed) == "approval_refused");
    CHECK(active_jobs(fx) == 1);
    CHECK(fx.job(job).total == 2); // the stored set is never resolved again
}

TEST_CASE("scope job: a set that changed between the request and its approval's use is refused",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    add_agent(fx, "agent-2");
    Api api(fx, runner);
    const std::string ticket =
        approve_pending(fx, data_of(*api.create(all_devices_body())));

    std::function<void()> undo;
    SECTION("a device added") {
        add_agent(fx, "agent-3");
        undo = [&fx] { fx.registry.remove_agent("agent-3"); };
    }
    SECTION("a device removed") {
        fx.registry.remove_agent("agent-2");
        undo = [&fx] { add_agent(fx, "agent-2"); };
    }
    const auto refused = api.create(all_devices_body(ticket));
    CHECK(refused->status == 403);
    CHECK(reason_of(*refused) == "approval_refused");
    CHECK(active_jobs(fx) == 0);
    CHECK(approval_row(*fx.approvals, ticket).consumed_at == 0);

    // With the set it was asked for, the approval still works.
    undo();
    CHECK(data_of(*api.create(all_devices_body(ticket))).at("status") == "started");
}

TEST_CASE("scope job: an approval asked for on one surface is spent on the other",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    fx.role = yuzu::server::auth::Role::user;
    add_agent(fx, "agent-2");
    Api api(fx, runner);

    Mcp spender(fx, runner, "operator");
    const std::string from_rest =
        approve_pending(fx, data_of(*api.create(all_devices_body())));
    const json spent = spender.ok("create_file_search_job", all_devices_body(from_rest));
    CHECK(spent.at("status") == "started");
    CHECK(fx.job(spent.at("job_id")).total == 2);

    Mcp asker(fx, runner, "supervised");
    const std::string from_mcp =
        approve_pending(fx, asker.ok("create_file_search_job", all_devices_body({}, "/etc")));
    const auto started = api.create(all_devices_body(from_mcp, "/etc"));
    REQUIRE(started->status == 202);
    CHECK(data_of(*started).at("status") == "started");
}

// ── a selector through the real resolver: who may name what, and what an empty set answers ──────

TEST_CASE("scope job: all devices is a fleet administrator's, confirmed above 100, and holds the "
          "devices connected then",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    for (int i = 0; i < 100; ++i)
        add_agent(fx, "fleet-" + std::to_string(i));

    SECTION("101 devices need confirm, and the job holds every one") {
        const auto unconfirmed = api.create(all_devices_body());
        CHECK(unconfirmed->status == 400);
        CHECK(reason_of(*unconfirmed) == "confirmation_required");
        CHECK(active_jobs(fx) == 0);

        auto body = all_devices_body();
        body["confirm"] = true;
        const auto started = api.create(body);
        REQUIRE(started->status == 202);
        const std::string job = data_of(*started).at("job_id");
        CHECK(fx.job(job).total == 101);
        // A device that connects later is not in the job, and a tick sends it nothing.
        add_agent(fx, "late");
        runner.tick();
        CHECK(fx.job(job).total == 101);
        const auto devices = fx.jobs->list_devices(job, "", 1000);
        REQUIRE(devices.has_value());
        CHECK(devices->size() == 101);
        const auto queued = fx.sent();
        CHECK_FALSE(queued.empty());
        for (const auto& command : queued)
            CHECK(command.agent_id != "late");
    }
    SECTION("without the global grant it is refused, confirmed or not") {
        fx.fleet_admin = false;
        auto body = all_devices_body();
        body["confirm"] = true;
        const auto refused = api.create(body);
        CHECK(refused->status == 403);
        CHECK(reason_of(*refused) == "fleet_wide_required");
        CHECK(active_jobs(fx) == 0);
        CHECK(api.route_audit ==
              std::vector<std::pair<std::string, std::string>>{{"file_search_job.create", "denied"}});
    }
}

TEST_CASE("scope job: an unknown group, an empty group and a group the caller cannot see answer "
          "alike",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    add_agent(fx, "agent-2");
    fx.visible = std::unordered_set<std::string>{"agent-2"};
    fx.fleet_admin = false;
    fx.groups["empty"] = {};
    fx.groups["hidden"] = {"agent-1"};
    fx.groups["mine"] = {"agent-1", "agent-2"};

    const auto body_for_scope = [](const std::string& scope) {
        return json{{"root", "/srv"}, {"pattern", "*.log"}, {"scope", scope}};
    };
    std::vector<json> answers;
    // `ports_for` answers an unknown group and an empty one by one path; only the hidden group
    // takes another.
    for (const char* group : {"group:unknown", "group:empty", "group:hidden"}) {
        const auto res = api.create(body_for_scope(group));
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "empty_targets");
        answers.push_back(without_correlation_id(*res));
    }
    CHECK(answers[1] == answers[0]);
    CHECK(answers[2] == answers[0]);
    CHECK(active_jobs(fx) == 0);

    // A group the caller partly sees holds only what the caller sees.
    const auto started = api.create(body_for_scope("group:mine"));
    REQUIRE(started->status == 202);
    CHECK(fx.job(data_of(*started).at("job_id")).total == 1);
}

TEST_CASE("scope job: an expression is evaluated over the registry, and one that does not parse or "
          "cannot be confined is refused",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    add_agent(fx, "agent-2");
    const auto body_for_expression = [](const std::string& expression) {
        return json{{"root", "/srv"}, {"pattern", "*.log"}, {"scope_expression", expression}};
    };

    const auto started = api.create(body_for_expression(R"(hostname == "agent-2.local")"));
    REQUIRE(started->status == 202);
    CHECK(fx.job(data_of(*started).at("job_id")).total == 1);

    const auto bad = api.create(body_for_expression("hostname =="));
    CHECK(bad->status == 400);
    CHECK(reason_of(*bad) == "invalid_scope");

    fx.visibility_readable = false;
    const auto unreadable = api.create(body_for_expression(R"(hostname == "agent-2.local")"));
    CHECK(unreadable->status == 503);
    CHECK(reason_of(*unreadable) == "unavailable");
    CHECK(active_jobs(fx) == 1); // only the first
}

// ── a device with more matches than the page holds, and an answer cut before its trailer ───────

namespace {

/// Distinct match rows [from, to), each ending in a newline.
std::string match_lines(int from, int to) {
    std::string out;
    for (int i = from; i < to; ++i)
        out += "match|/srv/f" + std::to_string(i) + ".log|file|-|1|2|user\n";
    return out;
}

/// A complete answer that holds `rows` and says there is more to search from `cursor`.
std::string more_answer(const std::string& rows, const std::string& cursor) {
    return rows + "cursor|" + cursor +
           "\ncoverage|complete|slices=1\nsearch|ok|none|-|seq=1|q=00000000|links_skipped=0";
}

/// The same answer with its last row, the trailer, lost.
std::string cut_answer(const std::string& rows, const std::string& cursor) {
    return rows + "cursor|" + cursor + "\ncoverage|complete|slices=1";
}

/// The one device of one job, turn by turn.
struct Slices {
    Stack& fx;
    FileSearchJobRunner& runner;
    std::string command_id; ///< of the slice in flight
    std::string cursor;     ///< what that slice was sent

    /// One scheduler turn; false when it sent nothing.
    bool turn() {
        fx.now += 1000;
        runner.tick();
        const auto queued = fx.sent();
        if (queued.empty())
            return false;
        REQUIRE(queued.size() == 1);
        command_id = queued.front().cmd.command_id();
        const auto& parameters = queued.front().cmd.parameters();
        cursor = parameters.contains("cursor") ? parameters.at("cursor") : std::string();
        return true;
    }
    /// The device answers the slice in flight; then one turn.
    bool answer(const std::string& output) {
        fx.ingest(command_id, output);
        return turn();
    }
};

} // namespace

TEST_CASE("cut answer: a device that holds rows and a cursor keeps them, takes nothing from the cut "
          "answer, and ends unknown",
          "[pg][file_search_job]") {
    Stack fx;
    auto runner = fx.make_runner();
    Api api(fx, runner);
    const auto made = runner.create(spec(), {kAgent}, false, "alice");
    REQUIRE(made.has_value());
    Slices slices{fx, runner, {}, {}};
    REQUIRE(slices.turn());

    // The device's page: some rows, or more than it holds.
    int held = 0;
    bool capped = false;
    SECTION("with room left in its page") {
        REQUIRE(slices.answer(more_answer(match_lines(0, 5), "c1")));
        held = 5;
    }
    SECTION("with rows already dropped from a full page") {
        REQUIRE(slices.answer(more_answer(match_lines(0, 51), "c1")));
        held = FileSearchJobStore::kMaxMatchRows;
        capped = true;
    }
    CHECK(slices.cursor == "c1");

    for (int attempt = 1; attempt < fsj::kMaxDeviceStalls; ++attempt) {
        INFO("cut answer " << attempt);
        REQUIRE(slices.answer(cut_answer(match_lines(100, 104), "c2")));
        CHECK(slices.cursor == "c1"); // asked again from the stored position
        const auto device = fx.device(*made);
        CHECK(device.state == "in_flight");
        CHECK(device.stalls == attempt);
        CHECK(device.matches == held);
        CHECK(device.row_capped == capped);
        CHECK(fx.job(*made).status != "complete");
    }
    CHECK_FALSE(slices.answer(cut_answer(match_lines(100, 104), "c2")));

    const auto device = fx.device(*made);
    CHECK(device.state == "unknown");
    CHECK(device.reason == fsj::kReasonNoSearchRow);
    CHECK(device.matches == held);
    CHECK(device.row_capped == capped);
    const auto page = data_of(*api.results(*made));
    const auto& entry = page.at("devices").at(0);
    CHECK(entry.at("state") == "unknown");
    REQUIRE(entry.at("rows").size() == static_cast<std::size_t>(held));
    CHECK(entry.at("rows").dump().find("f100.log") == std::string::npos);
}
