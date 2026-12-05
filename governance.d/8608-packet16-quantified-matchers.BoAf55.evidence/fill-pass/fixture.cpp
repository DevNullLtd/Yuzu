#include "test_result_set_store_pg_helper.hpp"
#include "result_set_members.hpp"
#include "test_forensics_tier_fixture.hpp"
#include <catch2/generators/catch_generators.hpp>

TEST_CASE("packet 1.6 membership reducer with persisted Echo frames", "[p16_projection]") {
    yuzu::test::ResultSetStorePg rs_bundle;
    yuzu::server::ResponseStore responses(rs_bundle.pool());
    REQUIRE(responses.is_open());
    const std::string kind = GENERATE("none","all");
    yuzu::server::CreateRequest req;
    req.owner_principal = "operator";
    req.source_kind = std::string(yuzu::server::source_kind::kEchoQuery);
    req.source_payload = "{}";
    req.matcher = nlohmann::json{{"kind", kind},{"where",{{"column","name"},{"op","eq"},{"value","alpha"}}}}.dump();
    auto created = rs_bundle->create_pending(req,"exec-1");
    REQUIRE(created.has_value());
    auto id = created->id;
    auto pending = rs_bundle->list_pending();
    REQUIRE(pending.size()==1);
    auto answer = [&](const char* agent, const char* output, int plugin_status = yuzu::server::rs_matcher::kPluginResultOk) {
        yuzu::server::StoredResponse row;
        row.agent_id = agent;
        row.execution_id = pending.front().source_execution_id;
        row.instruction_id = "echo-quantified";
        row.plugin_result_status = plugin_status;
        row.plugin = yuzu::server::test::kOrdinaryPlugin;
        row.status = yuzu::server::rs_matcher::kStatusSuccess;
        row.output = output;
        row.timestamp = 100;
        REQUIRE(responses.store(row) == yuzu::server::StoreOutcome::Stored);
    };
    answer("device-legacy", "__schema__|name\n__total__|0", 0);
    answer("device-empty", "__schema__|name\n__total__|0");
    answer("device-missing", "__schema__|other\nbeta\n__total__|1");
    answer("device-alpha", "__schema__|name\nalpha\n__total__|1");
    const auto members = yuzu::server::result_set_members(
        responses, &yuzu::server::test::forensics_plugin_set(), pending.front());
    REQUIRE(members.has_value());
    CHECK(members->agents_failed == 2);
    REQUIRE(rs_bundle->materialize(id, *members, members->agents_failed).has_value());

    std::string cursor;
    auto ids=rs_bundle->members(id,"",10,cursor);
    REQUIRE(ids== (kind=="none" ? std::vector<std::string>{"device-empty"} : std::vector<std::string>{"device-alpha","device-empty"}));
}

using namespace yuzu::server;
void put_exec_row(ResponseStore& store, const std::string& execution_id, const std::string& agent,
                  int status, const std::string& output, int64_t ts, int plugin_status = 0) {
    StoredResponse r;
    r.instruction_id = "echo-1";
    r.execution_id = execution_id;
    r.agent_id = agent;
    r.plugin = yuzu::server::test::kOrdinaryPlugin;
    r.status = status;
    r.plugin_result_status = plugin_status;
    r.output = output;
    r.timestamp = ts;
    store.store(r);
}


TEST_CASE("ordered mixed declarations stay uncertain", "[p16_projection]") {
    yuzu::test::ResultSetStorePg bundle;
    ResponseStore responses(bundle.pool());
    const std::string exec="exec";

        for (const std::string id : {"old-first", "old-last"}) {
            const bool old_first = id == "old-first";
            put_exec_row(responses, exec, id, 1, "__schema__|name\nbeta", 100, old_first ? 0 : 1);
            put_exec_row(responses, exec, id, 1, "__total__|1", 101, old_first ? 1 : 0);
        }
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"none","where":{"column":"name","op":"eq","value":"alpha"}})";
        const auto members = result_set_members(
            responses, &yuzu::server::test::forensics_plugin_set(), pending, 1, 10);
        REQUIRE(members);
        CHECK(members->empty());
        CHECK(members->agents_failed == 2);
    }
TEST_CASE("a busy quantified fill lets maintenance continue and joins at shutdown",
          "[result_set][async][fill_pass]") {
    std::promise<void> started;
    std::promise<void> release;
    auto released = release.get_future().share();
    std::atomic<int> completed{0};
    int scans = 0;
    const auto fetch = [&] {
        ++scans;
        return std::vector<int>{42};
    };
    const auto fill = [&](const std::vector<int>& page) {
        started.set_value();
        if (released.wait_for(std::chrono::seconds(10)) == std::future_status::ready)
            completed.store(page.at(0));
    };
    {
        ResultSetFillPass pass;
        pass.poll(fetch, fill);
        REQUIRE(started.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        pass.poll(fetch, fill);
        CHECK(scans == 1);
        CHECK(completed == 0);
        release.set_value();
    }
    CHECK(completed == 42);
}
void exec_sql(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}
TEST_CASE("quantified failure path", "[p16_projection]") {
    yuzu::test::ResultSetStorePg db;
    ResponseStore responses(db.pool());
    const std::string exec = "test-exec";

        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"none","where":{"column":"name","op":"exists"}})";
        const auto* tier = &yuzu::server::test::forensics_plugin_set();
        std::atomic<bool> stopping{true};
        CHECK_FALSE(result_set_members(responses, tier, pending, 1, 10, &stopping));
        stopping = false;
        exec_sql(db.dsn(), "ALTER TABLE response_store.responses RENAME TO unavailable_responses");
        const auto failed = result_set_members(responses, tier, pending, 1, 10, &stopping);
        REQUIRE(failed);
        CHECK(failed->read_failed);
        CHECK(failed->empty());
    }
TEST_CASE("healthy 10000 distinct rows", "[p16_projection]") {
    yuzu::test::ResultSetStorePg db;
    ResponseStore responses(db.pool());
    const std::string exec = "test-exec";

        std::string first = "__schema__|name";
        std::string second;
        for (int i = 0; i < 10000; ++i) {
            auto& frame = i < 5000 ? first : second;
            if (!frame.empty())
                frame += '\n';
            frame += std::to_string(i);
        }
        second += "\n__total__|10000";
        put_exec_row(responses, exec, "agent", 1, first, 100, 1);
        put_exec_row(responses, exec, "agent", 1, second, 101, 1);
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"count_where","op":"eq","n":10000,"where":{"column":"name","op":"exists"}})";
        std::atomic<bool> stopping{false};
        const auto members = result_set_members(
            responses, &yuzu::server::test::forensics_plugin_set(), pending, 1, 10, &stopping);
        REQUIRE(members);
        REQUIRE(members->size() == 1);
        CHECK(members->front() == "agent");
        CHECK_FALSE(members->read_failed);
    }

TEST_CASE("time-sensitive work continues during a 100000-agent quantified pass", "[p16_maxfill]") {
    yuzu::test::ResultSetStorePg db;
    ResponseStore responses(db.pool());
    exec_sql(db.dsn(), "INSERT INTO response_store.responses "
             "(instruction_id, agent_id, timestamp, status, output, execution_id, plugin, plugin_result_status) "
             "SELECT 'sql', 'agent-' || i, 1, 1, E'__schema__|n\\n__total__|0', 'exec-max', 'echo', 1 "
             "FROM generate_series(1, 100000) AS i");
    PendingSet pending;
    pending.source_execution_id = "exec-max";
    pending.source_kind = "echo_query";
    pending.matcher = R"({"kind":"none","where":{"column":"n","op":"exists"}})";
    std::atomic<bool> stopping{false};
    std::promise<void> started, finished;
    auto completion = finished.get_future();
    std::optional<ResultSetMembers> members;
    std::size_t scans = 0, concurrent_sweeps = 0;
    const auto begin = std::chrono::steady_clock::now();
    {
        ResultSetFillPass pass;
        auto fetch = [&] {
            ++scans;
            return std::vector<PendingSet>{pending};
        };
        auto fill = [&](const std::vector<PendingSet>& page) {
            started.set_value();
            members = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(),
                page.front(), kResultSetMembersPageRows, ResultSetStore::kMaxMembersPerSet, &stopping);
            finished.set_value();
        };
        pass.poll(fetch, fill);
        REQUIRE(started.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        pass.poll(fetch, fill);
        while (completion.wait_for(std::chrono::milliseconds(25)) != std::future_status::ready) {
            CHECK(db->gc_sweep() == 0);
            ++concurrent_sweeps;
        }
    }
    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now()-begin).count();
    std::cout << "max-fill elapsed_s=" << elapsed << " simultaneous_gc_sweeps=" << concurrent_sweeps << "\n";
    REQUIRE(scans == 1);
    REQUIRE(concurrent_sweeps > 0);
    REQUIRE(members);
    CHECK(members->size() == 100000);
    CHECK(members->agents_failed == 0);
    CHECK_FALSE(members->read_failed);
    CHECK_FALSE(members->truncated);
}
TEST_CASE("real retry page", "[p16_projection]") {
    using namespace yuzu::server::pg;
    yuzu::test::ResultSetStorePg db;
    ResponseStore responses(db.pool());
    const std::string exec = "test-exec";
        const std::string output = "__schema__|name\n__total__|0";
        put_exec_row(responses, exec, "alpha", 1, output, 100, 1);
        put_exec_row(responses, exec, "beta", 1, output, 100, 1);
        // Sequences survive the deliberate statement error, unlike table writes.
        exec_sql(db.dsn(), R"sql(
            CREATE SEQUENCE reads_beta;
            CREATE FUNCTION read_fixture_output(device text, answer text) RETURNS text
            LANGUAGE plpgsql VOLATILE AS $$
            BEGIN
                IF device = 'beta' AND nextval('reads_beta') = 1 THEN
                    RAISE EXCEPTION 'fixture: second page briefly unavailable';
                END IF;
                RETURN answer;
            END $$;
            ALTER TABLE response_store.responses RENAME TO fixture_responses;
            CREATE VIEW response_store.responses AS
                SELECT id, instruction_id, agent_id, timestamp, status,
                       read_fixture_output(agent_id, output) AS output, error_detail,
                       ttl_expires_at, plugin, execution_id, received_at_ms, plugin_result_status
                FROM response_store.fixture_responses;
        )sql");
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"none","where":{"column":"name","op":"exists"}})";
        std::atomic<bool> stopping{false};
        const auto members = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(),
                                                pending, 1, 10, &stopping);
        REQUIRE(members);
        CHECK_FALSE(members->read_failed);
        CHECK(static_cast<const std::vector<std::string>&>(*members) ==
              std::vector<std::string>{"alpha", "beta"});
        PgConn connection{PQconnectdb(db.dsn().c_str())};
        PgResult retried{PQexec(connection.get(), "SELECT last_value > 1 FROM reads_beta")};
        REQUIRE(retried.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(retried.get()) == 1);
        CHECK(std::string_view{PQgetvalue(retried.get(), 0, 0)} == "t");
    }
