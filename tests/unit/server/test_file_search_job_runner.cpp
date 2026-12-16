// FileSearchJobRunner tests: creation order, claim-before-dispatch, the trial,
// the in-flight budget, the authority tri-state, the job window and the
// production read of stored answers.
//
// The tick cases run the real job store (PG-gated: they skip when
// YUZU_TEST_POSTGRES_DSN is unset) with a fake clock, dispatch, resolver and,
// unless a case turns `real_reads` on, a fake answer map. The read proofs use a
// real ResponseStore through read_slice_chunks and the catalogue-derived
// Forensics plugin set.

#include "file_search_job_runner.hpp"

#include "audit_store.hpp"
#include "forensics_read_audit.hpp"
#include "leader_elector.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "response_store.hpp"
#include "sha256_hex.hpp"

#include "../test_helpers.hpp"
#include "test_forensics_tier_fixture.hpp"

#include <yuzu/server/auth.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fsj = yuzu::server::file_search_job;

using yuzu::server::ApprovalProvenance;
using yuzu::server::AuditEvent;
using yuzu::server::ChunkRead;
using yuzu::server::ConfinedDispatchOutcome;
using yuzu::server::DispatchCaller;
using yuzu::server::FileSearchJobRunner;
using yuzu::server::FileSearchJobStore;
using yuzu::server::ForensicsSurface;
using yuzu::server::ForensicsUnknown;
using yuzu::server::ForensicsVisibility;
using yuzu::server::LeaderElector;
using yuzu::server::read_slice_chunks;
using yuzu::server::ResponseStore;
using yuzu::server::StoredResponse;
using yuzu::server::StoreOutcome;
using yuzu::server::pg::PgPool;
using yuzu::server::test::forensics_plugin_set;
namespace authz = yuzu::server::authz;

namespace {

yuzu::test::PgTestTemplate file_search_runner_tpl{
    "filesearchrunner", [](const std::string& dsn) {
        PgPool pool{{.conninfo = dsn, .size = 1}};
        FileSearchJobStore jobs{pool};
        ResponseStore responses{pool};
        if (!jobs.is_open() || !responses.is_open())
            throw std::runtime_error("file_search_runner template: a store failed to migrate");
        LeaderElector le{LeaderElector::Config{.dsn = dsn, .holder_id = "template"}};
        if (!le.is_open())
            throw std::runtime_error("file_search_runner template: no leader_elector schema");
    }};

/// Rows per (command, agent) pair the fixture's ResponseStore keeps. The default (256) would
/// cap the 450-chunk answers.
constexpr int kTestRowsPerAgent = 1000;

ForensicsVisibility granted() { return ForensicsVisibility{std::in_place, std::nullopt}; }
ForensicsVisibility denied() { return ForensicsVisibility{std::in_place, authz::deny_all()}; }
ForensicsVisibility unknown() { return std::unexpected(ForensicsUnknown::RbacUnavailable); }

using AdminAnswer = std::expected<bool, std::string>;
AdminAnswer not_admin() { return false; }
AdminAnswer admin_unavailable() { return std::unexpected(std::string("auth store unavailable")); }

/// An arming check (the dispatch-permission question) that permits every creator: for a runner whose
/// test is not about it.
AdminAnswer permits(const std::string&, const std::string&, const std::string&,
                    const std::unordered_map<std::string, std::string>&) {
    return true;
}

ConfinedDispatchOutcome delivered() {
    ConfinedDispatchOutcome outcome;
    outcome.sent = 1;
    return outcome;
}
ConfinedDispatchOutcome undelivered() { return ConfinedDispatchOutcome{}; }

FileSearchJobRunner::JobSpec spec() { return {"/srv", "*.log", "files"}; }

/// A stored creator identity with a distinctive value in every field the runner must not touch.
DispatchCaller as_resolved(const std::string& username) {
    DispatchCaller caller;
    caller.principal = username;
    caller.principal_role = "admin";
    caller.exec_visible = authz::VisibleSet{std::unordered_set<std::string>{"seen-by-" + username}};
    caller.principal_is_admin = true;
    return caller;
}

/// `n` ids whose sorted order is their index order.
std::vector<std::string> agents(int n, const std::string& prefix = "agent-") {
    std::vector<std::string> out;
    for (int i = 0; i < n; ++i)
        out.push_back(prefix + std::to_string(1000 + i));
    return out;
}

std::string trailer(std::string_view status, std::string_view reason = "none") {
    return "search|" + std::string(status) + "|" + std::string(reason) +
           "|-|seq=1|q=00000000|links_skipped=0";
}

/// Distinct match rows [from, to), each ending in a newline.
std::string match_rows(int from, int to) {
    std::string out;
    for (int i = from; i < to; ++i)
        out += "match|/srv/f" + std::to_string(i) + ".log|file\n";
    return out;
}

/// A complete `ok` answer: `rows` (newline-terminated), an optional cursor, coverage, trailer.
std::string ok_answer(const std::string& rows, const std::string& cursor = "") {
    return rows + (cursor.empty() ? std::string() : "cursor|" + cursor + "\n") +
           "coverage|complete|slices=1\n" + trailer("ok");
}

/// The audit sink the runner's rows go to. `ok` false is a sink that cannot persist a row.
struct AuditLog {
    std::vector<AuditEvent> rows;
    bool ok{true};
    std::function<void(const AuditEvent&)> on_row; ///< called with each row before it is kept

    std::function<bool(const AuditEvent&)> sink() {
        return [this](const AuditEvent& ev) {
            if (on_row)
                on_row(ev);
            rows.push_back(ev);
            return ok;
        };
    }
    std::vector<AuditEvent> of(std::string_view action) const {
        std::vector<AuditEvent> out;
        std::ranges::copy_if(rows, std::back_inserter(out),
                             [&](const AuditEvent& r) { return r.action == action; });
        return out;
    }
};

/// The value of `key=` in a row's space-delimited detail ("" when absent).
std::string detail_value(const std::string& detail, std::string_view key) {
    const std::string needle = std::string(key) + "=";
    std::size_t at = detail.starts_with(needle) ? 0 : detail.find(" " + needle);
    if (at == std::string::npos)
        return {};
    at += (at == 0 ? 0 : 1) + needle.size();
    return detail.substr(at, detail.find(' ', at) - at);
}

/// One question the runner put to `Deps::approval_covers`.
struct CoverAsk {
    std::string approval_id;
    std::string creator;
    std::string subject;
};

/// The digest a job of these (sorted) ids stores, and the subject its approval binds.
std::string digest_of(const std::vector<std::string>& sorted_ids) {
    return *yuzu::server::sha256_hex(fsj::targets_digest_input(sorted_ids));
}
std::string subject_of(const std::vector<std::string>& sorted_ids) {
    return fsj::approval_subject("/srv", "*.log", "files", sorted_ids.size(), digest_of(sorted_ids));
}

struct Sent {
    std::string plugin;
    std::string action;
    std::vector<std::string> agent_ids;
    std::unordered_map<std::string, std::string> parameters;
    std::string execution_id;
    DispatchCaller caller;
};

/// Every dispatch in `sent` from index `from` went to one of the first five ids.
bool only_trial(const std::vector<Sent>& sent, const std::vector<std::string>& ids,
                std::size_t from = 0) {
    const auto cohort = fsj::canary_cohort(ids);
    for (std::size_t i = from; i < sent.size(); ++i) {
        if (std::ranges::find(cohort, sent[i].agent_ids.front()) == cohort.end())
            return false;
    }
    return true;
}

// Ephemeral DB + pool + both stores + a LIVE elector holding leadership, and the fakes the
// runner's other dependencies read. Declaration order is teardown order reversed: the elector
// and stores go before the pool, the pool before the database.
class RunnerPg {
    std::optional<yuzu::test::PostgresTestDb> db_;
    std::optional<PgPool> pool_;

public:
    std::unique_ptr<FileSearchJobStore> store;
    std::unique_ptr<ResponseStore> responses;

private:
    std::unique_ptr<LeaderElector> elector_;

public:
    RunnerPg() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db_.emplace(file_search_runner_tpl);
        INFO("[RunnerPg] fixture status (blank == OK): " << db_->error());
        REQUIRE(db_->available());
        pool_.emplace(PgPool::Options{.conninfo = db_->dsn(), .size = 4});
        REQUIRE(pool_->valid());
        store = std::make_unique<FileSearchJobStore>(*pool_);
        REQUIRE(store->is_open());
        responses = std::make_unique<ResponseStore>(
            *pool_, yuzu::server::kDefaultResponseRetentionDays, nullptr, kTestRowsPerAgent);
        REQUIRE(responses->is_open());
        elector_ = std::make_unique<LeaderElector>(
            LeaderElector::Config{.dsn = db_->dsn(), .holder_id = "test-leader"});
        REQUIRE(elector_->is_open());
        REQUIRE(elector_->try_acquire());
        REQUIRE(elector_->epoch().has_value());
        epoch = *elector_->epoch();
    }

    RunnerPg(const RunnerPg&) = delete;
    RunnerPg& operator=(const RunnerPg&) = delete;

    /// One statement on a second connection (DDL the store API cannot reach).
    void exec(const std::string& sql) {
        yuzu::server::pg::PgConn conn{PQconnectdb(db_->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
    }

    // ---- the fakes ----
    std::int64_t now{1'000'000};
    std::int64_t epoch{0}; // change it to be fenced out
    bool stop{false};
    std::map<std::string, ForensicsVisibility> visibility; // by creator; absent = a global grant
    std::vector<std::string> resolver_asked;
    std::map<std::string, AdminAnswer> admin; // by creator; absent = an administrator
    std::vector<std::string> admin_asked;
    std::map<std::string, AdminAnswer> arming; // dispatch permission by creator; absent = permitted
    std::vector<std::unordered_map<std::string, std::string>> arming_asked; ///< parameters, in order
    std::function<void()> on_arming; ///< called by the fake arming check; may throw
    std::map<std::string, AdminAnswer> exists; // account by creator; absent = it exists
    std::vector<std::string> exists_asked;
    AdminAnswer kill_allows{true}; ///< the fake kill switch read
    int kill_asks{0};
    bool wire_refusal_reads{true}; ///< false: a runner with no account or kill switch read
    std::vector<std::pair<std::string, std::string>> unconfirmed; ///< job id, denial token
    std::vector<Sent> sent;
    std::function<ConfinedDispatchOutcome(const Sent&)> on_dispatch; // unset = delivered
    std::map<std::string, ChunkRead> answers; // by execution id; absent = no row stored
    bool reads_fail{false};
    bool real_reads{false};
    std::size_t max_chunks{fsj::kMaxAnswerChunks};
    int reads{0};
    int callers{0};
    int clock_reads{0};
    int fence_reads{0};
    std::vector<std::pair<std::string, std::string>> errors; ///< on_job_error: job id, text
    std::vector<FileSearchJobRunner::JobEnd> ends;           ///< on_job_end, in order
    std::vector<FileSearchJobRunner::TickReport> ticks;      ///< on_tick, in order
    AuditLog audit_log;                                       ///< every row the runner writes
    bool wire_audit{true};                                    ///< false: a runner with no sink
    std::vector<CoverAsk> cover_asked;                        ///< approval_covers, in order
    std::function<AdminAnswer(const CoverAsk&)> on_cover;     ///< unset = covered
    bool wire_cover{true};                                    ///< false: a runner with no cover dep
    std::function<void(const std::string&)> on_read; ///< called by the fake read; may throw
    std::int64_t mono{0};      ///< the monotonic clock: each reading advances it by `mono_step`
    std::int64_t mono_step{0}; ///< zero: the tick budget is never spent
    int mono_reads{0};
    int page_rows{0}; ///< active jobs per page; set before make_runner(); 0 = the store's default

    FileSearchJobRunner make_runner() {
        return FileSearchJobRunner{FileSearchJobRunner::Deps{
            .store = store.get(),
            .caller_for =
                [this](const std::string& username) {
                    ++callers;
                    return as_resolved(username);
                },
            .dispatch =
                [this](const std::string& plugin, const std::string& action,
                       const std::vector<std::string>& agent_ids,
                       const std::unordered_map<std::string, std::string>& parameters,
                       const std::string& execution_id, const DispatchCaller& caller) {
                    sent.push_back(
                        {plugin, action, agent_ids, parameters, execution_id, caller});
                    return on_dispatch ? on_dispatch(sent.back()) : delivered();
                },
            .forensics_for =
                [this](const std::string& username) {
                    resolver_asked.push_back(username);
                    const auto it = visibility.find(username);
                    return it == visibility.end() ? granted() : it->second;
                },
            .admin_for =
                [this](const std::string& username) {
                    admin_asked.push_back(username);
                    const auto it = admin.find(username);
                    return it == admin.end() ? AdminAnswer{true} : it->second;
                },
            .read_chunks = [this](const std::string& execution_id,
                                  const std::string& agent_id) -> std::optional<ChunkRead> {
                ++reads;
                if (on_read)
                    on_read(execution_id);
                if (real_reads)
                    return read_slice_chunks(*responses, &forensics_plugin_set(), execution_id,
                                             agent_id, max_chunks);
                if (reads_fail)
                    return std::nullopt;
                const auto it = answers.find(execution_id);
                return it == answers.end() ? ChunkRead{} : it->second;
            },
            .now_ms =
                [this] {
                    ++clock_reads;
                    return now;
                },
            .should_stop = [this] { return stop; },
            .fence =
                [this] {
                    ++fence_reads;
                    return FileSearchJobStore::Fence{yuzu::server::kServerBackgroundLeaderLock,
                                                     epoch};
                },
            .on_job_error = [this](const std::string& job_id,
                                   const std::string& what) { errors.emplace_back(job_id, what); },
            .mono_ms =
                [this] {
                    ++mono_reads;
                    const std::int64_t reading = mono;
                    mono += mono_step;
                    return reading;
                },
            .active_page_rows = page_rows,
            .on_job_end = [this](const FileSearchJobRunner::JobEnd& end) { ends.push_back(end); },
            .on_tick =
                [this](const FileSearchJobRunner::TickReport& tick) { ticks.push_back(tick); },
            .audit = wire_audit ? audit_log.sink() : std::function<bool(const AuditEvent&)>{},
            .approval_covers =
                wire_cover ? std::function<AdminAnswer(const std::string&, const std::string&,
                                                       const std::string&)>(
                                 [this](const std::string& approval_id, const std::string& creator,
                                        const std::string& subject) -> AdminAnswer {
                                     cover_asked.push_back({approval_id, creator, subject});
                                     return on_cover ? on_cover(cover_asked.back())
                                                     : AdminAnswer{true};
                                 })
                           : std::function<AdminAnswer(const std::string&, const std::string&,
                                                       const std::string&)>{},
            .arming_check =
                [this](
                    const std::string& principal, const std::string&, const std::string&,
                    const std::unordered_map<std::string, std::string>& parameters) -> AdminAnswer {
                arming_asked.push_back(parameters);
                if (on_arming)
                    on_arming();
                const auto it = arming.find(principal);
                return it == arming.end() ? AdminAnswer{true} : it->second;
            },
            .creator_exists = wire_refusal_reads
                                  ? std::function<AdminAnswer(const std::string&)>(
                                        [this](const std::string& username) -> AdminAnswer {
                                            exists_asked.push_back(username);
                                            const auto it = exists.find(username);
                                            return it == exists.end() ? AdminAnswer{true}
                                                                      : it->second;
                                        })
                                  : std::function<AdminAnswer(const std::string&)>{},
            .kill_switch_allows =
                wire_refusal_reads
                    ? std::function<AdminAnswer(std::string_view, std::string_view)>(
                          [this](std::string_view, std::string_view) -> AdminAnswer {
                              ++kill_asks;
                              return kill_allows;
                          })
                    : std::function<AdminAnswer(std::string_view, std::string_view)>{},
            .on_refusal_unconfirmed =
                [this](const std::string& job_id, std::string_view token, const std::string&) {
                    unconfirmed.emplace_back(job_id, std::string(token));
                },
        }};
    }

    std::string create(FileSearchJobRunner& runner, std::vector<std::string> ids,
                       const std::string& creator = "alice", bool confirm = false) {
        const auto made = runner.create(spec(), std::move(ids), confirm, creator);
        INFO("create refusal (blank == created): " << (made ? std::string() : made.error()));
        REQUIRE(made.has_value());
        return *made;
    }

    FileSearchJobStore::JobRow job(const std::string& id, const std::string& creator = "alice") {
        const auto got = store->get_job_checked(id, creator);
        REQUIRE(got.has_value());
        REQUIRE(got->has_value());
        return **got;
    }

    std::vector<FileSearchJobStore::DeviceRow> devices(const std::string& id) {
        auto all = store->list_devices(id, "", 1000);
        REQUIRE(all.has_value());
        return std::move(*all);
    }

    FileSearchJobStore::DeviceRow device(const std::string& id, const std::string& agent) {
        const auto all = devices(id);
        const auto it = std::ranges::find(all, agent, &FileSearchJobStore::DeviceRow::agent_id);
        REQUIRE(it != all.end());
        return *it;
    }

    int count_state(const std::string& id, std::string_view state) {
        const auto all = devices(id);
        return static_cast<int>(
            std::ranges::count_if(all, [state](const auto& d) { return d.state == state; }));
    }

    int in_flight() {
        const auto n = store->count_in_flight();
        REQUIRE(n.has_value());
        return *n;
    }

    /// Fake reads: one stored row for this slice.
    void answer(const std::string& execution_id, const std::string& output, int status = 1) {
        ChunkRead read;
        read.chunks.push_back({1, status, output});
        read.terminal = status >= 1;
        answers.insert_or_assign(execution_id, std::move(read));
    }

    /// Real reads: ingest one row the way a dispatched slice's response is stored.
    void store_row(const Sent& slice, const std::string& output, int status,
                   std::int64_t timestamp = 0) {
        StoredResponse row;
        row.instruction_id = "file_search-" + slice.execution_id;
        row.agent_id = slice.agent_ids.front();
        row.timestamp = timestamp;
        row.status = status;
        row.output = output;
        row.plugin = "file_search";
        row.execution_id = slice.execution_id;
        REQUIRE(responses->store(row) == StoreOutcome::Stored);
    }

    /// 450 stored rows in ONE second, so only the row id orders them: the matches are in the
    /// three oldest, the trailer and the terminal status in the newest.
    void store_long_answer(const Sent& slice) {
        constexpr std::int64_t kSameSecond = 1'700'000'000;
        for (int i = 0; i < 449; ++i)
            store_row(slice, i < 3 ? match_rows(i, i + 1) : std::string("note|filler"), 0,
                      kSameSecond);
        store_row(slice, ok_answer(""), 1, kSameSecond);
    }
};

} // namespace

// ── no database ─────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner create refuses in order: targets, entitlement, confirmation",
          "[file_search_job]") {
    int resolver_calls = 0;
    int dispatches = 0;
    ForensicsVisibility visibility = granted();
    AuditLog audit_log;
    // No store: a request that passes every check can only end `unavailable`.
    FileSearchJobRunner runner{FileSearchJobRunner::Deps{
        .dispatch =
            [&](const std::string&, const std::string&, const std::vector<std::string>&,
                const std::unordered_map<std::string, std::string>&, const std::string&,
                const DispatchCaller&) {
                ++dispatches;
                return delivered();
            },
        .forensics_for =
            [&](const std::string&) {
                ++resolver_calls;
                return visibility;
            },
        .audit = audit_log.sink(),
        .arming_check = permits,
    }};
    const auto refusal = [&](std::vector<std::string> ids, bool confirm) {
        const auto made = runner.create(spec(), std::move(ids), confirm, "alice");
        return made ? std::string("(created)") : made.error();
    };

    CHECK(refusal({}, true) == "empty_targets");
    CHECK(refusal({"", ""}, false) == "empty_targets");
    CHECK(resolver_calls == 0);

    // A creator who may not have the job is told so, never asked to confirm it.
    visibility = denied();
    CHECK(refusal(agents(101), false) == "forensics_read_required");
    visibility = unknown();
    CHECK(refusal(agents(101), false) == "unavailable");

    visibility = granted();
    CHECK(refusal(agents(101), false) == "confirmation_required");
    CHECK(refusal(agents(101), true) == "unavailable");
    CHECK(refusal(agents(100), false) == "unavailable");
    auto repeated = agents(100);
    repeated.push_back(repeated.front()); // 101 ids, 100 devices
    CHECK(refusal(repeated, false) == "unavailable");
    CHECK(dispatches == 0);
}

TEST_CASE("FileSearchJobRunner create judges the request's shape first and asks no authority",
          "[file_search_job]") {
    int resolver_calls = 0;
    AuditLog audit_log;
    FileSearchJobRunner runner{FileSearchJobRunner::Deps{
        .forensics_for =
            [&](const std::string&) {
                ++resolver_calls;
                return granted();
            },
        .audit = audit_log.sink(),
    }};
    const auto refusal = [&](FileSearchJobRunner::JobSpec shape, std::vector<std::string> ids) {
        const auto made = runner.create(shape, std::move(ids), true, "alice");
        return made ? std::string("(created)") : made.error();
    };

    CHECK(refusal({"", "*.log", "files"}, agents(1)) == "invalid_root");
    CHECK(refusal({"/srv", "", "files"}, agents(1)) == "invalid_pattern");
    CHECK(refusal({"/srv", "*.log", "nope"}, agents(1)) == "invalid_kinds");
    // The shape comes before the targets: a bad spec with no targets is the spec's refusal.
    CHECK(refusal({"", "*.log", "files"}, {}) == "invalid_root");

    // One id that cannot be written safely refuses the whole request, whatever the others are.
    CHECK(refusal(spec(), {"agent-1", std::string("agent-\x01")}) == "invalid_targets");
    CHECK(refusal(spec(), {"agent-1", "agent-2\n"}) == "invalid_targets");
    CHECK(refusal(spec(), {"agent-1", std::string(yuzu::server::auth::kMaxAgentIdLength + 1, 'a')}) ==
          "invalid_targets");
    // An empty id is dropped; what is left is judged.
    CHECK(refusal(spec(), {"", ""}) == "empty_targets");
    CHECK(resolver_calls == 0);
}

TEST_CASE("FileSearchJobRunner create asks the administrator after the entitlement and the "
          "confirmation, and only then the store",
          "[file_search_job]") {
    int admin_calls = 0;
    AdminAnswer answer = true;
    ForensicsVisibility visibility = granted();
    // A store that cannot open: a request that passes every check can only end `unavailable`.
    PgPool bad_pool{
        {.conninfo = "host=/nonexistent/yuzu_test_no_such_dir port=1 connect_timeout=1", .size = 1}};
    FileSearchJobStore closed{bad_pool};
    REQUIRE_FALSE(closed.is_open());
    AuditLog audit_log;
    FileSearchJobRunner::Deps deps{
        .store = &closed,
        .forensics_for = [&](const std::string&) { return visibility; },
        .admin_for =
            [&](const std::string&) {
                ++admin_calls;
                return answer;
            },
        .audit = audit_log.sink(),
        .arming_check = permits,
    };
    FileSearchJobRunner runner{deps};
    deps.admin_for = nullptr; // the same runner, with the administrator check unwired
    FileSearchJobRunner unwired{deps};
    const auto refusal = [&](FileSearchJobRunner& r, std::vector<std::string> ids, bool confirm) {
        const auto made = r.create(spec(), std::move(ids), confirm, "alice");
        return made ? std::string("(created)") : made.error();
    };

    // Every earlier refusal asks nothing after it.
    CHECK(refusal(runner, {}, true) == "empty_targets");
    visibility = denied();
    CHECK(refusal(runner, agents(3), true) == "forensics_read_required");
    visibility = unknown();
    CHECK(refusal(runner, agents(3), true) == "unavailable");
    visibility = granted();
    CHECK(refusal(runner, agents(101), false) == "confirmation_required");
    CHECK(admin_calls == 0);

    // The administrator answer is three-state; a definite no is the tick's own token.
    answer = false;
    CHECK(refusal(runner, agents(3), false) == "creator_not_administrator");
    CHECK(admin_calls == 1);
    answer = admin_unavailable();
    CHECK(refusal(runner, agents(3), false) == "unavailable");
    CHECK(refusal(unwired, agents(3), false) == "unavailable");
    CHECK(admin_calls == 2);

    // An administrator with a store that is not open is refused as unavailable, never created.
    answer = true;
    CHECK(refusal(runner, agents(3), false) == "unavailable");
    CHECK(admin_calls == 3);
}

TEST_CASE("FileSearchJobRunner create and precheck ask the dispatch permission after the "
          "entitlement and before the confirmation",
          "[file_search_job]") {
    struct Ask {
        std::string principal;
        std::string plugin;
        std::string action;
        std::map<std::string, std::string> parameters;
    };
    std::vector<Ask> asked;
    AdminAnswer arming = true;
    ForensicsVisibility visibility = granted();
    int admin_calls = 0;
    AuditLog audit_log;
    FileSearchJobRunner::Deps deps{
        .forensics_for = [&](const std::string&) { return visibility; },
        .admin_for =
            [&](const std::string&) {
                ++admin_calls;
                return AdminAnswer{true};
            },
        .audit = audit_log.sink(),
        .arming_check =
            [&](const std::string& principal, const std::string& plugin, const std::string& action,
                const std::unordered_map<std::string, std::string>& parameters) {
                asked.push_back({principal, plugin, action,
                                 std::map<std::string, std::string>(parameters.begin(),
                                                                    parameters.end())});
                return arming;
            },
    };
    FileSearchJobRunner runner{deps};
    const auto created = [&](std::vector<std::string> ids, bool confirm) {
        const auto made = runner.create(spec(), std::move(ids), confirm, "alice");
        return made ? std::string("(created)") : made.error();
    };
    const auto prechecked = [&](std::vector<std::string> ids, bool confirm) {
        const auto checked = runner.precheck(spec(), std::move(ids), confirm, "alice");
        return checked ? std::string("(subject)") : checked.error();
    };

    // The question is the slice's own pair with the job's own arguments, put for the creator.
    arming = false;
    CHECK(created(agents(3), false) == "file_retrieval_read_required");
    REQUIRE(asked.size() == 1);
    CHECK(asked.front().principal == "alice");
    CHECK(asked.front().plugin == "file_search");
    CHECK(asked.front().action == "search");
    CHECK(asked.front().parameters ==
          std::map<std::string, std::string>{{"root", "/srv"}, {"pattern", "*.log"}, {"kinds", "files"}});

    // A refusal is the caller's: create writes ONE denied row naming it, precheck writes none, and
    // neither goes on to ask the administrator.
    REQUIRE(audit_log.rows.size() == 1);
    CHECK(audit_log.rows.front().result == "denied");
    CHECK(audit_log.rows.front().detail.starts_with("reason=file_retrieval_read_required "));
    CHECK(prechecked(agents(3), false) == "file_retrieval_read_required");
    CHECK(audit_log.rows.size() == 1);
    CHECK(admin_calls == 0);

    // It comes after the entitlement (a creator without Forensics:Read is told that first, and the
    // permission is not asked) and before the confirmation (a creator who may not send is not asked
    // to confirm).
    asked.clear();
    visibility = denied();
    CHECK(created(agents(3), false) == "forensics_read_required");
    visibility = unknown();
    CHECK(created(agents(3), false) == "unavailable");
    CHECK(asked.empty());
    visibility = granted();
    CHECK(created(agents(101), false) == "file_retrieval_read_required");
    arming = true;
    CHECK(created(agents(101), false) == "confirmation_required");
    CHECK(prechecked(agents(101), false) == "confirmation_required");

    // An answer that could not be determined is a fault of the server: unavailable, and no row.
    const std::size_t rows = audit_log.rows.size();
    arming = admin_unavailable();
    CHECK(created(agents(3), false) == "unavailable");
    CHECK(prechecked(agents(3), false) == "unavailable");
    CHECK(audit_log.rows.size() == rows);

    // A runner with no arming check cannot answer it: unavailable, never a permit.
    deps.arming_check = nullptr;
    FileSearchJobRunner unwired{deps};
    CHECK(unwired.create(spec(), agents(3), false, "alice").error() == "unavailable");
    CHECK(unwired.precheck(spec(), agents(3), false, "alice").error() == "unavailable");
    CHECK(audit_log.rows.size() == rows);
    CHECK(admin_calls == 0);
}

TEST_CASE("FileSearchJobRunner precheck answers the token create answers for each refusal that "
          "precedes the administrator, and writes no row",
          "[file_search_job]") {
    int admin_calls = 0;
    int cover_calls = 0;
    int dispatches = 0;
    ForensicsVisibility visibility = granted();
    AuditLog audit_log;
    FileSearchJobRunner runner{FileSearchJobRunner::Deps{
        .dispatch =
            [&](const std::string&, const std::string&, const std::vector<std::string>&,
                const std::unordered_map<std::string, std::string>&, const std::string&,
                const DispatchCaller&) {
                ++dispatches;
                return delivered();
            },
        .forensics_for = [&](const std::string&) { return visibility; },
        .admin_for =
            [&](const std::string&) {
                ++admin_calls;
                return AdminAnswer{true};
            },
        .audit = audit_log.sink(),
        .approval_covers =
            [&](const std::string&, const std::string&, const std::string&) -> AdminAnswer {
            ++cover_calls;
            return true;
        },
        .arming_check = permits,
    }};

    struct Case {
        FileSearchJobRunner::JobSpec shape;
        std::vector<std::string> ids;
        bool confirm;
        ForensicsVisibility visible;
        std::string token;
    };
    const std::vector<Case> cases{
        {{"", "*.log", "files"}, agents(3), true, granted(), "invalid_root"},
        {{"/srv", "", "files"}, agents(3), true, granted(), "invalid_pattern"},
        {{"/srv", "*.log", "nope"}, agents(3), true, granted(), "invalid_kinds"},
        {spec(), {"agent-1", "agent-2\n"}, true, granted(), "invalid_targets"},
        {spec(), {"", ""}, true, granted(), "empty_targets"},
        {spec(), agents(3), true, denied(), "forensics_read_required"},
        {spec(), agents(3), true, unknown(), "unavailable"},
        {spec(), agents(101), false, granted(), "confirmation_required"},
    };

    // Every precheck first: none of them writes a row or asks the administrator, the approval
    // store or the dispatch seam.
    for (const auto& c : cases) {
        visibility = c.visible;
        const auto checked = runner.precheck(c.shape, c.ids, c.confirm, "alice");
        INFO(c.token);
        REQUIRE_FALSE(checked.has_value());
        CHECK(checked.error() == c.token);
    }
    CHECK(audit_log.rows.empty());
    CHECK(admin_calls == 0);
    CHECK(cover_calls == 0);
    CHECK(dispatches == 0);

    // Then create: the same token for each.
    for (const auto& c : cases) {
        visibility = c.visible;
        const auto made = runner.create(c.shape, c.ids, c.confirm, "alice");
        INFO(c.token);
        REQUIRE_FALSE(made.has_value());
        CHECK(made.error() == c.token);
    }

    // A request that passes every check answers the approval subject, over the sorted distinct ids.
    visibility = granted();
    auto shuffled = agents(3);
    std::ranges::reverse(shuffled);
    shuffled.push_back(shuffled.front()); // a repeat is one id
    const auto subject = runner.precheck(spec(), shuffled, false, "alice");
    REQUIRE(subject.has_value());
    CHECK(*subject == subject_of(agents(3)));

    // An unwired entitlement resolver is a fault of the server, not a grant.
    FileSearchJobRunner unwired{FileSearchJobRunner::Deps{.audit = audit_log.sink()}};
    const auto none = unwired.precheck(spec(), agents(3), false, "alice");
    REQUIRE_FALSE(none.has_value());
    CHECK(none.error() == "unavailable");
}

TEST_CASE("read_slice_chunks reports an unreadable response store as nullopt",
          "[file_search_job]") {
    // A socket directory that does not exist: the connect fails at once, with no network.
    PgPool bad_pool{
        {.conninfo = "host=/nonexistent/yuzu_test_no_such_dir port=1 connect_timeout=1",
         .size = 1}};
    const ResponseStore closed{bad_pool};
    REQUIRE_FALSE(closed.is_open());
    CHECK_FALSE(read_slice_chunks(closed, &forensics_plugin_set(), "fsjob-j-a-1", "a").has_value());
}

// ── creation ────────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner create stores nothing for a request whose shape is refused",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto refused = runner.create({"/srv", std::string(129, 'a'), "files"}, agents(3), false, "alice");
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == "invalid_pattern");
    const auto unsafe = runner.create(spec(), {"agent-1", "agent-\x01"}, false, "alice");
    REQUIRE_FALSE(unsafe.has_value());
    CHECK(unsafe.error() == "invalid_targets");
    CHECK(fx.store->list_active().value().empty());
    CHECK(fx.resolver_asked.empty());
    CHECK(fx.admin_asked.empty());
    CHECK(fx.sent.empty());
}

TEST_CASE("FileSearchJobRunner create stores a job only for an administrator", "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();

    fx.admin.insert_or_assign("alice", not_admin());
    const auto refused = runner.create(spec(), agents(3), false, "alice");
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == "creator_not_administrator");
    CHECK(fx.admin_asked == std::vector<std::string>{"alice"});
    CHECK(fx.store->list_active().value().empty());

    fx.admin.insert_or_assign("alice", admin_unavailable());
    const auto held = runner.create(spec(), agents(3), false, "alice");
    REQUIRE_FALSE(held.has_value());
    CHECK(held.error() == "unavailable");
    CHECK(fx.store->list_active().value().empty());

    // The administrator is asked after the Forensics grant and after the confirmation.
    fx.admin_asked.clear();
    fx.visibility.insert_or_assign("alice", denied());
    CHECK(runner.create(spec(), agents(3), false, "alice").error() == "forensics_read_required");
    fx.visibility.erase("alice");
    CHECK(runner.create(spec(), agents(101), false, "alice").error() == "confirmation_required");
    CHECK(fx.admin_asked.empty());

    fx.admin.erase("alice");
    const auto job = fx.create(runner, agents(3));
    CHECK(fx.job(job).created_by == "alice");
    CHECK(fx.admin_asked == std::vector<std::string>{"alice"});
    CHECK(fx.sent.empty());
}

TEST_CASE("FileSearchJobRunner create stores a job only with the confirmation it needs",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();

    const auto refused = runner.create(spec(), agents(101), false, "alice");
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == "confirmation_required");
    CHECK(fx.store->list_active().value().empty());
    CHECK(fx.sent.empty());

    const auto big = fx.create(runner, agents(101), "alice", true);
    const auto row = fx.job(big);
    CHECK(row.confirmed);
    CHECK(row.total == 101);
    CHECK(row.status == "canary");
    CHECK(row.root == "/srv");
    CHECK(row.pattern == "*.log");
    CHECK(row.kinds == "files");
    CHECK(row.created_at_ms == fx.now);
    CHECK_FALSE(row.canary_deadline_ms.has_value()); // the trial window opens at its first dispatch
    CHECK(row.deadline_at_ms == fx.now + fsj::kJobWindowMs);

    auto hundred = agents(100);
    hundred.push_back(hundred.front()); // 101 ids, 100 devices: no confirmation needed
    const auto at_threshold = fx.job(fx.create(runner, hundred));
    CHECK(at_threshold.total == 100);
    CHECK_FALSE(at_threshold.confirmed);

    CHECK(fx.job(fx.create(runner, agents(3))).status == "running"); // too small for a trial
    CHECK(fx.sent.empty()); // create never dispatches
}

TEST_CASE("FileSearchJobRunner precheck stores nothing and asks only the entitlement",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();

    const auto subject = runner.precheck(spec(), agents(5), false, "alice");
    REQUIRE(subject.has_value());
    CHECK(*subject == subject_of(agents(5)));
    // The subject is the one create's approval question names.
    fx.on_cover = [](const CoverAsk&) { return AdminAnswer{true}; };
    fx.audit_log.rows.clear();
    const auto made = runner.create(spec(), agents(5), false, "alice", "ticket-1");
    REQUIRE(made.has_value());
    REQUIRE(fx.cover_asked.size() == 1);
    CHECK(fx.cover_asked.front().subject == *subject);

    // A precheck of another request stores no job and writes no row.
    fx.audit_log.rows.clear();
    fx.admin_asked.clear();
    fx.cover_asked.clear();
    const auto before = fx.store->list_active().value().size();
    REQUIRE(runner.precheck(spec(), agents(7), false, "alice").has_value());
    CHECK(fx.store->list_active().value().size() == before);
    CHECK(fx.audit_log.rows.empty());
    CHECK(fx.admin_asked.empty());
    CHECK(fx.cover_asked.empty());
    CHECK(fx.sent.empty());

    // An entitlement that cannot be determined is unavailable, and nothing else is asked.
    fx.visibility.insert_or_assign("alice", unknown());
    const auto held = runner.precheck(spec(), agents(5), false, "alice");
    REQUIRE_FALSE(held.has_value());
    CHECK(held.error() == "unavailable");
    CHECK(fx.admin_asked.empty());
}

// ── dispatch ────────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner claims a device before dispatching it and reverts an unsent one",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(3);
    const auto job = fx.create(runner, ids);

    // A stale leader epoch claims nothing, so nothing is sent.
    const auto live_epoch = fx.epoch;
    fx.epoch = live_epoch + 1;
    runner.tick();
    CHECK(fx.sent.empty());
    CHECK(fx.count_state(job, "pending") == 3);
    fx.epoch = live_epoch;

    fx.on_dispatch = [&](const Sent& slice) {
        const auto row = fx.device(job, slice.agent_ids.front());
        CHECK(row.state == "in_flight"); // claimed before the send
        CHECK(row.execution_id == slice.execution_id);
        if (slice.agent_ids.front() == ids[1])
            return undelivered(); // zero reach
        if (slice.agent_ids.front() == ids[2]) {
            auto outcome = delivered();
            outcome.not_sent = slice.agent_ids;
            return outcome;
        }
        return delivered();
    };
    runner.tick();
    REQUIRE(fx.sent.size() == 3);
    CHECK(fx.device(job, ids[0]).state == "in_flight");
    CHECK(fx.device(job, ids[1]).state == "pending");
    CHECK(fx.device(job, ids[2]).state == "pending");
    CHECK(fx.in_flight() == 1);
    // The revert is stamped with the runner's clock, as the claim is (the fixture clock is 1970).
    CHECK(fx.device(job, ids[1]).updated_at_ms == fx.now);
    CHECK(fx.device(job, ids[2]).updated_at_ms == fx.now);

    const Sent& first = fx.sent.front();
    CHECK(first.plugin == "file_search");
    CHECK(first.action == "search");
    CHECK(first.agent_ids == std::vector<std::string>{ids[0]});
    CHECK(first.execution_id == fsj::slice_execution_id(job, ids[0], 1));
    const std::unordered_map<std::string, std::string> expected{
        {"root", "/srv"}, {"pattern", "*.log"}, {"kinds", "files"}, {"cursor", ""}};
    CHECK(first.parameters == expected);

    // The reverted devices are tried again, under a new execution id.
    fx.on_dispatch = nullptr;
    fx.sent.clear();
    fx.now += 1000;
    runner.tick();
    REQUIRE(fx.sent.size() == 2);
    for (const Sent& slice : fx.sent)
        CHECK(slice.execution_id ==
              fsj::slice_execution_id(job, slice.agent_ids.front(), 2));
    CHECK(fx.in_flight() == 3);
}

TEST_CASE("FileSearchJobRunner: a 150-device job tries five, then at most the in-flight budget",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(150);
    const auto job = fx.create(runner, ids, "alice", true);

    runner.tick();
    REQUIRE(fx.sent.size() == fsj::kCanaryDevices);
    CHECK(only_trial(fx.sent, ids));
    fx.now += 1000;
    runner.tick(); // no answer yet: still on trial, nothing more is sent
    CHECK(fx.sent.size() == fsj::kCanaryDevices);
    CHECK(fx.job(job).status == "canary");

    for (const Sent& slice : fx.sent)
        fx.answer(slice.execution_id, ok_answer("", "tok"));
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(job).status == "running");
    CHECK(fx.in_flight() == static_cast<int>(fsj::kMaxInFlightSlices));
    CHECK(fx.sent.size() == fsj::kCanaryDevices + fsj::kMaxInFlightSlices);

    fx.now += 1000;
    runner.tick(); // the budget is full
    CHECK(fx.in_flight() == static_cast<int>(fsj::kMaxInFlightSlices));
    CHECK(fx.sent.size() == fsj::kCanaryDevices + fsj::kMaxInFlightSlices);

    const DispatchCaller want = as_resolved("alice");
    for (const Sent& slice : fx.sent) {
        CHECK(slice.agent_ids.size() == 1);
        CHECK(slice.caller.principal == want.principal);
        CHECK(slice.caller.principal_role == want.principal_role);
        CHECK(slice.caller.exec_visible == want.exec_visible);
        CHECK(slice.caller.principal_is_admin);
        CHECK_FALSE(slice.caller.system);
        CHECK(slice.caller.approval_provenance == ApprovalProvenance::None);
    }
}

TEST_CASE("FileSearchJobRunner: a refusal the follow-up read does not confirm reverts the claim "
          "and ends nothing",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto first = fx.create(runner, agents(5, "a-"), "alice");
    fx.now += 1;
    const auto second = fx.create(runner, agents(3, "b-"), "bob");
    // The fake arming check still answers permitted, so the refusal is not confirmed and the job
    // is held.
    int first_sends = 0;
    fx.on_dispatch = [&](const Sent& slice) {
        if (slice.agent_ids.front().starts_with("a-") && ++first_sends == 3) {
            ConfinedDispatchOutcome outcome;
            outcome.denied = yuzu::server::detail::DispatchDenial{
                .reason = yuzu::server::detail::DispatchDenialReason::Forbidden,
                .securable = "FileRetrieval"};
            return outcome;
        }
        return delivered();
    };

    runner.tick();
    CHECK(first_sends == 3); // nothing more is sent for the job after the refusal
    CHECK(fx.job(first).status == "running");
    CHECK(fx.job(first).reason.empty());
    CHECK(fx.count_state(first, "in_flight") == 2);
    CHECK(fx.device(first, agents(5, "a-")[2]).state == "pending"); // the refused device
    CHECK(fx.count_state(first, "pending") == 3);
    CHECK(fx.count_state(second, "in_flight") == 3); // the next job is still admitted
    CHECK(fx.job(second, "bob").status == "running");

    fx.on_dispatch = nullptr;
    fx.now += 1000;
    runner.tick();
    CHECK(fx.count_state(first, "in_flight") == 5);
    CHECK(fx.job(first).status == "running");
}

namespace {

ConfinedDispatchOutcome refused(yuzu::server::detail::DispatchDenialReason reason) {
    ConfinedDispatchOutcome outcome;
    outcome.denied =
        yuzu::server::detail::DispatchDenial{.reason = reason, .securable = "FileRetrieval"};
    return outcome;
}

} // namespace

TEST_CASE("FileSearchJobRunner: a permission refusal the arming check confirms ends the job",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto first = fx.create(runner, agents(8, "a-"), "alice");
    fx.now += 1;
    const auto second = fx.create(runner, agents(3, "b-"), "bob");
    fx.arming.insert_or_assign("alice", AdminAnswer{false});
    fx.on_dispatch = [](const Sent& slice) {
        return slice.agent_ids.front().starts_with("a-")
                   ? refused(yuzu::server::detail::DispatchDenialReason::Forbidden)
                   : delivered();
    };

    runner.tick();
    CHECK(fx.job(first).status == "failed");
    CHECK(fx.job(first).reason == "file_retrieval_read_denied");
    CHECK(fx.count_state(first, "unknown") == 8);
    for (const auto& d : fx.devices(first))
        CHECK(d.reason == "job_failed");
    CHECK_FALSE(fx.job(first).canary_deadline_ms.has_value());
    REQUIRE(fx.ends.size() == 1);
    CHECK(fx.ends.front().applied);
    CHECK(fx.audit_log.of("file_search_job.end").size() == 1);
    CHECK(fx.unconfirmed.empty());
    CHECK(fx.count_state(second, "in_flight") == 3); // the next job still gets its turn
    // Asked with the very parameters that were refused.
    REQUIRE_FALSE(fx.sent.empty());
    REQUIRE_FALSE(fx.arming_asked.empty());
    CHECK(fx.arming_asked.back() == fx.sent.front().parameters);
}

TEST_CASE("FileSearchJobRunner: a refused slice ends the job only on a definite no from the read "
          "behind its reason",
          "[pg][file_search_job]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const AdminAnswer unreadable{std::unexpected(std::string("not read"))};
    RunnerPg fx;
    Reason reason = Reason::AnonymousOperator;
    std::string ends_as; // empty = held and reported unconfirmed
    std::optional<AdminAnswer> arming_after_create; // `create` asks the arming check too

    SECTION("anonymous operator, the account is gone") {
        fx.exists.insert_or_assign("alice", AdminAnswer{false});
        ends_as = "creator_account_not_found";
    }
    SECTION("anonymous operator, the account cannot be read") {
        fx.exists.insert_or_assign("alice", unreadable);
    }
    SECTION("anonymous operator, no account read is wired") { fx.wire_refusal_reads = false; }
    SECTION("anonymous operator, the account exists") {}
    SECTION("kill switch, off for every OS") {
        reason = Reason::KillSwitched;
        fx.kill_allows = false;
        ends_as = "kill_switched";
    }
    SECTION("kill switch, cannot be read") {
        reason = Reason::KillSwitched;
        fx.kill_allows = unreadable;
    }
    SECTION("kill switch, no read is wired") {
        reason = Reason::KillSwitched;
        fx.wire_refusal_reads = false;
    }
    SECTION("kill switch, reads on") { reason = Reason::KillSwitched; }
    SECTION("permission, the arming check answers permitted") { reason = Reason::Forbidden; }
    SECTION("permission, the arming check cannot answer") {
        reason = Reason::Forbidden;
        arming_after_create = unreadable;
    }

    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    if (arming_after_create)
        fx.arming.insert_or_assign("alice", *arming_after_create);
    fx.on_dispatch = [reason](const Sent&) { return refused(reason); };

    runner.tick();
    CHECK(fx.sent.size() == 1);
    CHECK(fx.job(job).reason == ends_as);
    if (ends_as.empty()) {
        CHECK(fx.job(job).status == "running");
        CHECK(fx.count_state(job, "pending") == 3); // the claim was reverted
        REQUIRE(fx.unconfirmed.size() == 1);
        CHECK(fx.unconfirmed.front().first == job);
        CHECK(fx.unconfirmed.front().second == yuzu::server::detail::to_string(reason));
        CHECK(fx.ends.empty());
    } else {
        CHECK(fx.job(job).status == "failed");
        CHECK(fx.unconfirmed.empty());
    }
}

TEST_CASE("FileSearchJobRunner: a refusal reason with no question reads nothing and holds the job",
          "[pg][file_search_job]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const Reason reason = GENERATE(Reason::ApprovalRequired, Reason::SecretUnavailable);
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    const std::size_t asked_at_create = fx.arming_asked.size();
    fx.on_dispatch = [reason](const Sent&) { return refused(reason); };

    runner.tick();
    CHECK(fx.arming_asked.size() == asked_at_create);
    CHECK(fx.exists_asked.empty());
    CHECK(fx.kill_asks == 0);
    CHECK(fx.unconfirmed.empty());
    CHECK(fx.job(job).status == "running");
    CHECK(fx.count_state(job, "pending") == 3);
}

TEST_CASE("FileSearchJobRunner: a held refused job asks again and ends once the answer is definite",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    fx.on_dispatch = [](const Sent&) {
        return refused(yuzu::server::detail::DispatchDenialReason::Forbidden);
    };
    // The confirming read throws: the claim is already reverted, and the job stays active.
    fx.on_arming = [] { throw std::runtime_error("arming boom"); };
    runner.tick();
    REQUIRE(fx.errors.size() == 1);
    CHECK(fx.errors.front().first == job);
    CHECK(fx.job(job).status == "running");
    CHECK(fx.count_state(job, "pending") == 3);

    fx.on_arming = nullptr;
    fx.arming.insert_or_assign("alice", AdminAnswer{std::unexpected(std::string("not read"))});
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(job).status == "running");
    CHECK(fx.unconfirmed.size() == 1);

    fx.arming.insert_or_assign("alice", AdminAnswer{false});
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "file_retrieval_read_denied");
}

TEST_CASE("FileSearchJobRunner: a refused slice whose revert the store cannot apply",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(1));
    // Fails only the write `revert_claim` makes.
    fx.exec("CREATE FUNCTION file_search_job_store.fault() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RAISE EXCEPTION 'injected fault'; END $$");
    fx.exec("CREATE TRIGGER fault BEFORE UPDATE ON file_search_job_store.job_device "
            "FOR EACH ROW WHEN (OLD.state = 'in_flight' AND NEW.state = 'pending') "
            "EXECUTE FUNCTION file_search_job_store.fault()");
    fx.on_dispatch = [](const Sent&) {
        return refused(yuzu::server::detail::DispatchDenialReason::Forbidden);
    };

    SECTION("a definite no ends the job, and the end settles the device") {
        fx.arming.insert_or_assign("alice", AdminAnswer{false});
        runner.tick();
        CHECK(fx.job(job).status == "failed");
        CHECK(fx.job(job).reason == "file_retrieval_read_denied");
        CHECK(fx.count_state(job, "in_flight") == 0);
        CHECK(fx.count_state(job, "unknown") == 1);
    }
    SECTION("an unanswerable read holds the job, and the answer timeout frees the device") {
        fx.arming.insert_or_assign("alice", AdminAnswer{std::unexpected(std::string("not read"))});
        runner.tick();
        CHECK(fx.job(job).status == "running");
        CHECK(fx.count_state(job, "in_flight") == 1);
        CHECK(fx.unconfirmed.size() == 1);

        fx.exec("DROP TRIGGER fault ON file_search_job_store.job_device");
        fx.on_dispatch = nullptr;
        fx.now += fsj::kSliceAnswerTimeoutMs + 1;
        runner.tick();
        const auto device = fx.device(job, agents(1).front());
        CHECK(device.stalls == 1);
        CHECK(device.reason == "answer_timeout");
        CHECK(device.state == "in_flight"); // and it is tried again
        CHECK(fx.sent.size() == 2);
    }
}

TEST_CASE("FileSearchJobRunner: a budget that never covers the list still reaches every job",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.page_rows = 2;
    // A turn that has one slice to send looks at the budget three times (before the turn, after
    // its collection, before its claim): 4,500 of the 5,000 ms. A second turn never starts.
    fx.mono_step = 1500;
    auto runner = fx.make_runner();
    std::vector<std::string> jobs;
    for (int i = 0; i < 5; ++i) {
        jobs.push_back(fx.create(runner, agents(1, "d" + std::to_string(i) + "-")));
        fx.now += 1;
    }

    runner.tick();
    CHECK(fx.sent.size() == 1); // fewer than five
    for (int tick = 2; tick <= 10 && fx.sent.size() < jobs.size(); ++tick) {
        fx.now += 1000;
        runner.tick();
    }
    CHECK(fx.sent.size() == jobs.size());
    for (const auto& job : jobs)
        CHECK(fx.count_state(job, "in_flight") == 1);
}

TEST_CASE("FileSearchJobRunner: a turn the budget cuts is first in the next pass and finishes",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto a = fx.create(runner, agents(1, "a-"), "alice");
    fx.now += 1;
    const auto b = fx.create(runner, agents(1, "b-"), "bob");
    fx.now += 1;
    const auto c = fx.create(runner, agents(1, "c-"), "carol");
    runner.tick(); // all three send, with no budget pressure
    REQUIRE(fx.sent.size() == 3);

    // B's answer is waiting, and its stored-answer read costs the whole budget once.
    fx.answer(fsj::slice_execution_id(b, "b-1000", 1), ok_answer(match_rows(0, 1)));
    bool spent_once = false;
    fx.on_read = [&](const std::string& execution_id) {
        if (!spent_once && execution_id.find(b) != std::string::npos) {
            spent_once = true;
            fx.mono += fsj::kTickBudgetMs;
        }
    };

    fx.resolver_asked.clear();
    fx.now += 1000;
    runner.tick();
    // B's answer was recorded, but its turn was cut before a verdict, and C was never reached.
    CHECK(fx.resolver_asked == std::vector<std::string>{"alice", "bob"});
    CHECK(fx.device(b, "b-1000").state == "done");
    CHECK(fx.job(b, "bob").status == "running");

    // The cut turn is first in the next pass, with the whole budget; C follows.
    fx.resolver_asked.clear();
    fx.now += 1000;
    runner.tick();
    CHECK(fx.resolver_asked == std::vector<std::string>{"bob", "carol"});
    CHECK(fx.job(b, "bob").status == "complete");
    CHECK(fx.job(c, "carol").status == "running");
    CHECK(fx.job(a).status == "running");
}

TEST_CASE("FileSearchJobRunner: an oldest job that always spends the budget starves no one",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto oldest = fx.create(runner, agents(1, "a-"), "alice");
    runner.tick();
    REQUIRE(fx.sent.size() == 1);
    fx.now += 1;
    const auto behind = fx.create(runner, agents(1, "b-"), "bob"); // nothing sent for it yet

    // Every read of the oldest job's answer costs the whole budget.
    fx.answer(fsj::slice_execution_id(oldest, "a-1000", 1), ok_answer(match_rows(0, 1)));
    fx.on_read = [&](const std::string& execution_id) {
        if (execution_id.find(oldest) != std::string::npos)
            fx.mono += fsj::kTickBudgetMs;
    };

    fx.now += 1000;
    // The oldest records its answer and is cut; it was already first, so it is passed.
    runner.tick();
    CHECK(fx.device(oldest, "a-1000").state == "done");
    CHECK(fx.sent.size() == 1);
    CHECK(fx.job(oldest).status == "running");

    fx.now += 1000;
    runner.tick(); // the job behind it is admitted
    CHECK(fx.sent.size() == 2);
    CHECK(fx.count_state(behind, "in_flight") == 1);

    // The oldest has nothing left to read, so it completes in its turn.
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(oldest).status == "complete");
}

TEST_CASE("FileSearchJobRunner: a creator who loses Forensics:Read between passes is asked afresh",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.page_rows = 2;
    auto runner = fx.make_runner();
    std::vector<std::string> jobs;
    for (int i = 0; i < 3; ++i) {
        jobs.push_back(fx.create(runner, agents(1, "d" + std::to_string(i) + "-")));
        fx.now += 1;
    }
    runner.tick(); // the first page: the first two jobs
    REQUIRE(fx.sent.size() == 2);

    fx.visibility.insert_or_assign("alice", denied());
    fx.resolver_asked.clear();
    fx.now += 1000;
    runner.tick(); // the second page: only the third job, asked afresh
    CHECK(fx.resolver_asked == std::vector<std::string>{"alice"});
    CHECK(fx.job(jobs[2]).status == "failed");
    CHECK(fx.job(jobs[2]).reason == "forensics_read_denied");
    CHECK(fx.sent.size() == 2); // nothing was sent for it
    // The first two did nothing in that tick: nothing was asked of them, read or recorded.
    CHECK(fx.job(jobs[0]).status == "running");
    CHECK(fx.job(jobs[1]).status == "running");
    CHECK(fx.count_state(jobs[0], "in_flight") == 1);
    CHECK(fx.count_state(jobs[1], "in_flight") == 1);

    fx.now += 1000;
    runner.tick(); // back at the oldest: the revocation is seen
    CHECK(fx.job(jobs[0]).status == "failed");
    CHECK(fx.job(jobs[1]).status == "failed");
    CHECK(fx.job(jobs[0]).reason == "forensics_read_denied");
}

TEST_CASE("FileSearchJobRunner: a creator's authority is asked once per tick, however many jobs",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto first = fx.create(runner, agents(2, "a-"), "alice");
    fx.now += 1;
    const auto second = fx.create(runner, agents(2, "b-"), "alice");
    fx.now += 1;
    const auto third = fx.create(runner, agents(2, "c-"), "bob");
    fx.resolver_asked.clear(); // create() asked the resolver; only the tick is under test
    fx.admin_asked.clear();
    const std::vector<std::string> once_each{"alice", "bob"};

    SECTION("a grant") {
        runner.tick();
        CHECK(fx.resolver_asked == once_each);
        CHECK(fx.admin_asked == once_each);
        CHECK(fx.sent.size() == 6); // every job still had its turn

        // The answer lives for one tick: the next asks again, so a revocation is seen.
        fx.resolver_asked.clear();
        fx.admin_asked.clear();
        fx.now += 1000;
        runner.tick();
        CHECK(fx.resolver_asked == once_each);
        CHECK(fx.admin_asked == once_each);
    }
    SECTION("a refusal ends every job of that creator from one answer") {
        fx.visibility.insert_or_assign("alice", denied());
        runner.tick();
        CHECK(fx.resolver_asked == once_each);
        CHECK(fx.admin_asked == std::vector<std::string>{"bob"}); // not asked of a refused one
        CHECK(fx.job(first).reason == "forensics_read_denied");
        CHECK(fx.job(second).reason == "forensics_read_denied");
        CHECK(fx.job(third, "bob").status == "running");
        CHECK(fx.sent.size() == 2);
    }
}

TEST_CASE("FileSearchJobRunner: a dispatch that throws frees its claim and is counted, not thrown",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(3);
    const auto job = fx.create(runner, ids);
    fx.now += 1;
    const auto next = fx.create(runner, agents(2, "b-"), "bob");

    fx.on_dispatch = [](const Sent& slice) -> ConfinedDispatchOutcome {
        if (slice.agent_ids.front().starts_with("agent-"))
            throw std::runtime_error("dispatch failed");
        return delivered();
    };
    CHECK_NOTHROW(runner.tick());
    REQUIRE(fx.errors.size() == 1); // reported once, with the job it came from
    CHECK(fx.errors.front().first == job);
    CHECK(fx.errors.front().second == "dispatch failed");
    // The error ended that job's turn at its first slice, and its claim is freed, not left in
    // flight. The job behind it still had its turn.
    CHECK(fx.count_state(job, "pending") == 3);
    CHECK(fx.count_state(next, "in_flight") == 2);
    CHECK(fx.in_flight() == 2);
    CHECK(fx.sent.size() == 3);

    // The devices are tried again, the first under a new execution id.
    fx.on_dispatch = nullptr;
    fx.sent.clear();
    fx.now += 1000;
    runner.tick();
    REQUIRE(fx.sent.size() == 3);
    CHECK(fx.errors.size() == 1);
    CHECK(fx.in_flight() == 5);
    const auto again = std::ranges::find_if(
        fx.sent, [&](const Sent& slice) { return slice.agent_ids.front() == ids[0]; });
    REQUIRE(again != fx.sent.end());
    CHECK(again->execution_id == fsj::slice_execution_id(job, ids[0], 2));
}

TEST_CASE("FileSearchJobRunner: a job whose stored-answer read throws is counted every tick, "
          "holds nobody, and still meets its window",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto first = fx.create(runner, agents(2, "a-"), "alice");
    fx.now += 1;
    const auto second = fx.create(runner, agents(2, "b-"), "bob");
    runner.tick();
    REQUIRE(fx.in_flight() == 4);

    fx.on_read = [&](const std::string& execution_id) {
        if (execution_id.find(first) != std::string::npos)
            throw std::runtime_error("read failed");
    };
    fx.answer(fsj::slice_execution_id(second, "b-1000", 1), ok_answer(match_rows(0, 1)));
    for (std::size_t tick = 1; tick <= 3; ++tick) {
        fx.now += 1000;
        runner.tick();
        CHECK(fx.errors.size() == tick); // once a tick, from the job whose read throws
        CHECK(fx.errors.back().first == first);
    }
    // The job behind it was collected in every one of those ticks.
    CHECK(fx.device(second, "b-1000").state == "done");
    CHECK(fx.count_state(first, "in_flight") == 2); // held, not ended

    // Its work throws on every tick, so only the window can end it, and that must still work and
    // give its slots back.
    fx.now = fx.job(first).deadline_at_ms;
    runner.tick();
    CHECK(fx.errors.size() == 4);
    CHECK(fx.job(first).status == "failed");
    CHECK(fx.job(first).reason == "job_window");
    CHECK(fx.count_state(first, "in_flight") == 0);
    CHECK(fx.count_state(first, "unknown") == 2);
}

TEST_CASE("FileSearchJobRunner: a claim the store cannot make sends nothing and ends the tick",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto first = fx.create(runner, agents(3, "a-"), "alice");
    fx.now += 1;
    const auto second = fx.create(runner, agents(3, "b-"), "bob");

    // Fails every write that changes a device's state, which is what a claim does.
    fx.exec("CREATE FUNCTION file_search_job_store.fault() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RAISE EXCEPTION 'injected fault'; END $$");
    fx.exec("CREATE TRIGGER fault BEFORE UPDATE ON file_search_job_store.job_device "
            "FOR EACH ROW WHEN (NEW.state IS DISTINCT FROM OLD.state) "
            "EXECUTE FUNCTION file_search_job_store.fault()");
    fx.fence_reads = 0;
    runner.tick();
    CHECK(fx.sent.empty());
    CHECK(fx.fence_reads == 1); // the first claim, and the tick ended there
    CHECK(fx.errors.empty());   // a store failure, not a thrown error
    CHECK(fx.count_state(first, "pending") == 3); // nothing reverted, nothing left in flight
    CHECK(fx.count_state(second, "pending") == 3);

    // The first job was first in the pass, so the pass moved on past it. The next tick reads the
    // second job only, and the tick after reads the first.
    fx.exec("DROP TRIGGER fault ON file_search_job_store.job_device");
    fx.now += 1000;
    runner.tick();
    CHECK(fx.sent.size() == 3);
    CHECK(fx.in_flight() == 3);
    CHECK(fx.count_state(second, "in_flight") == 3);
    fx.now += 1000;
    runner.tick();
    CHECK(fx.sent.size() == 6);
    CHECK(fx.in_flight() == 6);
}

TEST_CASE("FileSearchJobRunner: records the store cannot apply stop collection after three",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(5));
    runner.tick();
    REQUIRE(fx.sent.size() == 5);
    for (const Sent& slice : fx.sent)
        fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));

    fx.exec("CREATE FUNCTION file_search_job_store.fault() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RAISE EXCEPTION 'injected fault'; END $$");
    fx.exec("CREATE TRIGGER fault BEFORE UPDATE ON file_search_job_store.job_device "
            "FOR EACH ROW WHEN (NEW.state IS DISTINCT FROM OLD.state) "
            "EXECUTE FUNCTION file_search_job_store.fault()");
    fx.reads = 0;
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == fsj::kMaxStoreFailuresPerTick); // the fourth device was never read
    CHECK(fx.count_state(job, "in_flight") == 5);     // and nothing changed
    for (const auto& d : fx.devices(job))
        CHECK(d.matches == 0);

    fx.exec("DROP TRIGGER fault ON file_search_job_store.job_device");
    fx.now += 1000;
    runner.tick();
    CHECK(fx.count_state(job, "done") == 5);
    CHECK(fx.job(job).status == "complete");
}

TEST_CASE("FileSearchJobRunner: records that lose to another writer are not store failures",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(5));
    runner.tick();
    REQUIRE(fx.sent.size() == 5);
    for (const Sent& slice : fx.sent)
        fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));

    // Another writer settles each device between its read and its record, so every record is a
    // guarded miss. None of them counts toward the bound of three, and all five devices are read.
    fx.on_read = [&](const std::string& execution_id) {
        fx.exec("UPDATE file_search_job_store.job_device SET state = 'unknown', reason = 'raced' "
                "WHERE execution_id = '" +
                execution_id + "'");
    };
    fx.reads = 0;
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == 5);
    CHECK(fx.count_state(job, "unknown") == 5);
    CHECK(fx.job(job).status == "complete");
}

TEST_CASE("FileSearchJobRunner: response reads the store cannot answer stop collection after three",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(5));
    runner.tick();
    REQUIRE(fx.sent.size() == 5);

    fx.reads_fail = true;
    fx.reads = 0;
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == fsj::kMaxStoreFailuresPerTick);
    for (const auto& d : fx.devices(job)) {
        CHECK(d.state == "in_flight");
        CHECK(d.stalls == 0);
    }

    fx.reads_fail = false;
    for (const Sent& slice : fx.sent)
        fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
    fx.now += 1000;
    runner.tick();
    CHECK(fx.count_state(job, "done") == 5);
}

TEST_CASE("FileSearchJobRunner: a turn the failure bound cuts is ended by its job window",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(5));
    runner.tick();
    REQUIRE(fx.in_flight() == 5);

    // Every stored answer is unreadable: each tick is cut at the third read, and before the
    // window that leaves the job as it was.
    fx.reads_fail = true;
    fx.reads = 0;
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == fsj::kMaxStoreFailuresPerTick);
    CHECK(fx.job(job).status == "running");

    // At the window the same cut turn ends the job and gives its slots back.
    fx.reads = 0;
    fx.now = fx.job(job).deadline_at_ms;
    runner.tick();
    CHECK(fx.reads == fsj::kMaxStoreFailuresPerTick);
    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "job_window");
    CHECK(fx.count_state(job, "unknown") == 5);
    CHECK(fx.in_flight() == 0);
}

TEST_CASE("FileSearchJobRunner: a device read the store cannot answer holds the job",
          "[pg][file_search_job]") {
    RunnerPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store->set_metrics(&metrics);
    auto runner = fx.make_runner();
    const auto degraded = [&](const char* direction) {
        return metrics
            .counter(std::string("yuzu_server_file_search_job_store_") + direction +
                         "_degrade_total",
                     {{"reason", "query_error"}})
            .value();
    };
    const auto device_table = [&](bool present) {
        fx.exec(present ? "ALTER TABLE file_search_job_store.job_device_moved RENAME TO job_device"
                        : "ALTER TABLE file_search_job_store.job_device RENAME TO job_device_moved");
    };

    SECTION("the in-flight list: nothing is read, judged or sent, and no later read follows") {
        const auto job = fx.create(runner, agents(8));
        runner.tick();
        REQUIRE(fx.sent.size() == 5); // the trial
        fx.reads = 0;

        device_table(false);
        fx.now += 1000;
        runner.tick();
        device_table(true);
        CHECK(fx.reads == 0);
        CHECK(degraded("read") == 1.0); // the trial rows were not asked for after it
        CHECK(degraded("write") == 0.0); // and nothing was finished or claimed
        CHECK(fx.job(job).status == "canary");
        CHECK(fx.sent.size() == 5);

        // With the table back the next tick goes on.
        for (const Sent& slice : fx.sent)
            fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
        fx.now += 1000;
        runner.tick();
        CHECK(fx.job(job).status == "running");
    }

    // The next two lose the device table after the in-flight list has answered, which is the
    // first thing a turn reads: the stored-answer read of a device runs in between.
    bool lost = false;
    fx.on_read = [&](const std::string&) {
        if (!lost)
            device_table(false);
        lost = true;
    };

    SECTION("the trial rows: the job stays on trial, and nothing is judged or sent") {
        const auto job = fx.create(runner, agents(8));
        runner.tick();
        REQUIRE(fx.sent.size() == 5);

        fx.now += 1000;
        runner.tick();
        device_table(true);
        CHECK(fx.reads == 5);            // every in-flight device was read
        CHECK(degraded("read") == 1.0);  // the trial rows, and no admission read after them
        CHECK(degraded("write") == 0.0); // no finish was attempted on rows it could not read
        CHECK(fx.job(job).status == "canary");
        CHECK(fx.sent.size() == 5);

        for (const Sent& slice : fx.sent)
            fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
        fx.now += 1000;
        runner.tick();
        CHECK(fx.job(job).status == "running");
    }

    SECTION("the completion probe: the job stays running, and nothing is finished") {
        const auto job = fx.create(runner, agents(3));
        runner.tick();
        REQUIRE(fx.sent.size() == 3);

        fx.now += 1000;
        runner.tick();
        device_table(true);
        CHECK(fx.reads == 3);
        CHECK(degraded("read") == 1.0);  // the probe, and no admission read after it
        CHECK(degraded("write") == 0.0); // no finish was attempted on a probe it could not read
        CHECK(fx.job(job).status == "running");

        for (const Sent& slice : fx.sent)
            fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
        fx.now += 1000;
        runner.tick();
        CHECK(fx.count_state(job, "done") == 3);
        CHECK(fx.job(job).status == "complete");
    }
}

TEST_CASE("FileSearchJobRunner: should_stop starts no new dispatch", "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    fx.resolver_asked.clear(); // create() asked the resolver; only the tick is under test

    fx.stop = true;
    runner.tick();
    CHECK(fx.sent.empty());
    CHECK(fx.resolver_asked.empty());

    fx.stop = false;
    fx.on_dispatch = [&](const Sent&) {
        fx.stop = true; // shutdown begins during the first send
        return delivered();
    };
    runner.tick();
    CHECK(fx.sent.size() == 1);
    CHECK(fx.count_state(job, "pending") == 2);
}

TEST_CASE("FileSearchJobRunner: with no active job the tick calls nothing",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    REQUIRE(fx.store->finish_job(job, "running", "cancelled", "", fx.now));
    fx.resolver_asked.clear();
    fx.admin_asked.clear();
    fx.clock_reads = 0;

    runner.tick();
    CHECK(fx.resolver_asked.empty());
    CHECK(fx.admin_asked.empty());
    CHECK(fx.sent.empty());
    CHECK(fx.reads == 0);
    CHECK(fx.callers == 0);
    CHECK(fx.clock_reads == 0);
    CHECK(fx.mono_reads == 0); // an idle store reads neither clock
    CHECK(fx.fence_reads == 0);
}

TEST_CASE("FileSearchJobRunner: a store that cannot list its active jobs holds the tick",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    // The job's window is over, so a tick that could read the store would fail it as
    // job_window. This pins the hold: a tick that cannot read the store decides nothing.
    // The typed failure itself, as distinct from an idle store, is pinned in the store test.
    fx.now = fx.job(job).deadline_at_ms + 1;
    fx.resolver_asked.clear();
    fx.admin_asked.clear();
    fx.clock_reads = 0;

    fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
    REQUIRE_FALSE(fx.store->list_active().has_value());
    runner.tick();
    CHECK(fx.resolver_asked.empty());
    CHECK(fx.admin_asked.empty());
    CHECK(fx.sent.empty());
    CHECK(fx.reads == 0);
    CHECK(fx.clock_reads == 0);
    CHECK(fx.mono_reads == 0);
    CHECK(fx.fence_reads == 0);

    // Nothing was decided while the store could not answer.
    fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
    CHECK(fx.job(job).status == "running");
    CHECK(fx.count_state(job, "pending") == 3);
}

// ── authority ───────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner: a creator without Forensics:Read ends the job, no row read",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    runner.tick();
    REQUIRE(fx.in_flight() == 3);

    fx.visibility.insert_or_assign("alice", denied());
    fx.admin_asked.clear();
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == 0);
    CHECK(fx.admin_asked.empty()); // the administrator check follows a Forensics grant
    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "forensics_read_denied");
    CHECK(fx.count_state(job, "unknown") == 3);
    CHECK(fx.sent.size() == 3);

    const auto refused = runner.create(spec(), agents(1), false, "alice");
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == "forensics_read_required");
}

TEST_CASE("FileSearchJobRunner: a creator who is no longer an administrator ends the job",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    runner.tick();
    REQUIRE(fx.in_flight() == 3);
    REQUIRE(fx.sent.size() == 3);

    fx.admin.insert_or_assign("alice", not_admin());
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == 0);
    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "creator_not_administrator");
    CHECK(fx.count_state(job, "pending") == 0);
    CHECK(fx.count_state(job, "in_flight") == 0);
    CHECK(fx.count_state(job, "unknown") == 3);
    CHECK(fx.sent.size() == 3);
    CHECK(fx.in_flight() == 0);
}

TEST_CASE("FileSearchJobRunner: an unverifiable administrator holds every later job, asked once",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto held = fx.create(runner, agents(2), "alice");
    runner.tick();
    REQUIRE(fx.sent.size() == 2);
    fx.now += 1;
    const auto queued = fx.create(runner, agents(2), "bob"); // never dispatched yet

    // Past the answer timeout, with one answer waiting. Only alice's role is unreadable: bob is
    // held because nothing more is asked this tick.
    fx.admin.insert_or_assign("alice", admin_unavailable());
    fx.now += fsj::kSliceAnswerTimeoutMs + 1;
    fx.answer(fx.sent.front().execution_id, ok_answer(match_rows(0, 1)));
    fx.resolver_asked.clear();
    fx.admin_asked.clear();
    runner.tick();

    CHECK(fx.resolver_asked == std::vector<std::string>{"alice"});
    CHECK(fx.admin_asked == std::vector<std::string>{"alice"});
    CHECK(fx.reads == 0);
    CHECK(fx.sent.size() == 2);
    for (const auto& d : fx.devices(held)) {
        CHECK(d.state == "in_flight");
        CHECK(d.stalls == 0);
        CHECK(d.matches == 0);
    }
    CHECK(fx.count_state(queued, "pending") == 2);
    CHECK(fx.job(held).status == "running");
    CHECK(fx.job(queued, "bob").status == "running");

    // The answer returns: the job goes on and the waiting answer is recorded.
    fx.admin.erase("alice");
    runner.tick();
    const auto answered = fx.device(held, fx.sent.front().agent_ids.front());
    CHECK(answered.state == "done");
    CHECK(answered.matches == 1);
}

TEST_CASE("FileSearchJobRunner: an unresolved creator holds every later job, asked once",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto held = fx.create(runner, agents(2), "alice");
    runner.tick();
    REQUIRE(fx.sent.size() == 2);
    fx.now += 1;
    const auto queued = fx.create(runner, agents(2), "bob"); // never dispatched yet

    // Past the answer timeout, with one answer waiting. Only alice is unresolved: bob is held
    // because nothing more is asked this tick.
    fx.visibility.insert_or_assign("alice", unknown());
    fx.now += fsj::kSliceAnswerTimeoutMs + 1;
    fx.answer(fx.sent.front().execution_id, ok_answer(match_rows(0, 1)));
    fx.resolver_asked.clear();
    fx.admin_asked.clear();
    runner.tick();

    CHECK(fx.resolver_asked == std::vector<std::string>{"alice"});
    CHECK(fx.admin_asked.empty()); // the administrator check follows a Forensics grant
    CHECK(fx.reads == 0);
    CHECK(fx.sent.size() == 2);
    for (const auto& d : fx.devices(held)) {
        CHECK(d.state == "in_flight");
        CHECK(d.stalls == 0);
        CHECK(d.matches == 0);
    }
    CHECK(fx.count_state(queued, "pending") == 2);
    CHECK(fx.job(held).status == "running");
    CHECK(fx.job(queued, "bob").status == "running");
}

// ── the stored answer, through the production read ──────────────────────────

TEST_CASE("FileSearchJobRunner: a stored answer read through the Forensics tier completes a device",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.real_reads = true;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();
    REQUIRE(fx.sent.size() == 1);
    const Sent slice = fx.sent.front();
    fx.store_row(slice, match_rows(0, 2), 0);
    fx.store_row(slice, ok_answer(""), 1);

    // The filter is the fixed-plugin poll: a Forensics-tier plugin's row under the same execution
    // is not read, and an unwired plugin set reads nothing.
    StoredResponse restricted;
    restricted.instruction_id = "file_search-" + slice.execution_id;
    restricted.agent_id = "agent-1";
    restricted.output = "note|restricted";
    restricted.plugin = "browser_inventory";
    restricted.execution_id = slice.execution_id;
    REQUIRE(fx.responses->store(restricted) == StoreOutcome::Stored);
    const auto polled =
        read_slice_chunks(*fx.responses, &forensics_plugin_set(), slice.execution_id, "agent-1");
    REQUIRE(polled.has_value());
    CHECK(polled->chunks.size() == 2);
    const auto unwired = read_slice_chunks(*fx.responses, nullptr, slice.execution_id, "agent-1");
    REQUIRE(unwired.has_value());
    CHECK(unwired->chunks.empty());
    CHECK_FALSE(unwired->terminal);

    fx.now += 1000;
    runner.tick();
    const auto row = fx.device(job, "agent-1");
    CHECK(row.state == "done");
    CHECK(row.coverage == "complete");
    CHECK(row.matches == 2);
    CHECK(fx.job(job).status == "complete");
}

TEST_CASE("FileSearchJobRunner: a 450-row answer is paged and read whole",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.real_reads = true;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();
    REQUIRE(fx.sent.size() == 1);
    const Sent slice = fx.sent.front();
    fx.store_long_answer(slice);

    const auto whole =
        read_slice_chunks(*fx.responses, &forensics_plugin_set(), slice.execution_id, "agent-1");
    REQUIRE(whole.has_value());
    CHECK(whole->chunks.size() == 450);
    CHECK(whole->terminal);
    CHECK_FALSE(whole->saturated);

    fx.now += 1000;
    runner.tick();
    CHECK(fx.device(job, "agent-1").state == "done");
    CHECK(fx.device(job, "agent-1").matches == 3); // all of them in the oldest rows
}

TEST_CASE("FileSearchJobRunner: an answer over a read bound is unknown, never done from its tail",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.real_reads = true;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();

    // Two answers without a trailer first, so the long one is the stall that decides.
    for (int attempt = 0; attempt < 2; ++attempt) {
        REQUIRE_FALSE(fx.sent.empty());
        fx.store_row(fx.sent.back(), match_rows(0, 1), 1);
        fx.now += 1000;
        runner.tick();
    }
    REQUIRE(fx.sent.size() == 3);
    REQUIRE(fx.device(job, "agent-1").stalls == 2);

    const Sent slice = fx.sent.back();
    fx.store_long_answer(slice);
    fx.max_chunks = 100;
    const auto cut = read_slice_chunks(*fx.responses, &forensics_plugin_set(), slice.execution_id,
                                       "agent-1", fx.max_chunks);
    REQUIRE(cut.has_value());
    CHECK(cut->saturated);
    CHECK(cut->terminal); // the newest rows hold the trailer: only `saturated` protects
    CHECK(cut->chunks.size() == 100);
    const auto small = read_slice_chunks(*fx.responses, &forensics_plugin_set(), slice.execution_id,
                                         "agent-1", fsj::kMaxAnswerChunks, 200);
    REQUIRE(small.has_value());
    CHECK(small->saturated); // the byte bound

    fx.now += 1000;
    runner.tick();
    const auto row = fx.device(job, "agent-1");
    CHECK(row.state == "unknown");
    CHECK(row.reason == "answer_too_large");
    CHECK(row.matches == 0);
    CHECK(fx.sent.size() == 3);
}

TEST_CASE("FileSearchJobRunner: rows cut before the trailer are unknown after three attempts",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.real_reads = true;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();

    for (std::size_t attempt = 1; attempt <= 3; ++attempt) {
        REQUIRE(fx.sent.size() == attempt);
        // Up to the cursor row, with a terminal status and no trailer (#8470).
        fx.store_row(fx.sent.back(), match_rows(0, 2) + "cursor|tok.en", 1);
        fx.now += 1000;
        runner.tick();
        CHECK(fx.device(job, "agent-1").state != "done");
    }
    const auto row = fx.device(job, "agent-1");
    CHECK(row.state == "unknown");
    CHECK(row.reason == "no_search_row");
    CHECK(row.stalls == fsj::kMaxDeviceStalls);
    CHECK(row.cursor.empty());
    CHECK(row.matches == 0);
    CHECK(fx.sent.size() == 3);
    CHECK(fx.job(job).status == "complete");
}

TEST_CASE("FileSearchJobRunner: a streaming answer waits, then completes with no stall",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.real_reads = true;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();
    REQUIRE(fx.sent.size() == 1);
    const Sent slice = fx.sent.front();

    fx.store_row(slice, match_rows(0, 1), 0);
    fx.now += 1000;
    runner.tick();
    CHECK(fx.device(job, "agent-1").state == "in_flight");
    CHECK(fx.device(job, "agent-1").stalls == 0);
    CHECK(fx.sent.size() == 1);

    fx.store_row(slice, trailer("ok"), 1);
    fx.now += 1000;
    runner.tick();
    CHECK(fx.device(job, "agent-1").state == "done");
    CHECK(fx.device(job, "agent-1").matches == 1);
    CHECK(fx.device(job, "agent-1").stalls == 0);
}

TEST_CASE("FileSearchJobRunner: a failed response read changes nothing", "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    runner.tick();

    fx.reads_fail = true;
    fx.now += fsj::kSliceAnswerTimeoutMs * 2;
    runner.tick();
    CHECK(fx.reads == 2);
    CHECK(fx.sent.size() == 2);
    for (const auto& d : fx.devices(job)) {
        CHECK(d.state == "in_flight");
        CHECK(d.stalls == 0);
        CHECK(d.slices == 1);
    }
}

TEST_CASE("FileSearchJobRunner: a device that only answers busy ends at the busy bound",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();
    REQUIRE(fx.sent.size() == 1);

    // 119 busy answers are already recorded: one more ends it.
    fx.exec("UPDATE file_search_job_store.job_device SET busy = 119 WHERE job_id = '" + job + "'");
    fx.answer(fx.sent.back().execution_id, trailer("busy", "device_busy"));
    fx.now += 1000;
    runner.tick();
    const auto row = fx.device(job, "agent-1");
    CHECK(row.state == "unknown");
    CHECK(row.reason == "busy_limit");
    CHECK(row.busy == fsj::kMaxDeviceBusy);
    CHECK(fx.in_flight() == 0); // its slot is free again
    CHECK(fx.job(job).status == "complete");
    CHECK(fx.sent.size() == 1);
}

TEST_CASE("FileSearchJobRunner: an answer that returns the cursor it was sent ends the device",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();
    const auto reply = [&](const std::string& output) {
        REQUIRE_FALSE(fx.sent.empty());
        fx.answer(fx.sent.back().execution_id, output);
        fx.now += 1000;
        runner.tick();
    };

    reply(ok_answer("", "tok")); // the first page: a cursor, and progress
    CHECK(fx.device(job, "agent-1").cursor == "tok");
    CHECK(fx.device(job, "agent-1").stalls == 0);
    for (int stall = 1; stall < fsj::kMaxDeviceStalls; ++stall) {
        reply(ok_answer("", "tok")); // the same cursor again: a stall
        const auto row = fx.device(job, "agent-1");
        CHECK(row.state == "in_flight"); // sent again in the same tick
        CHECK(row.stalls == stall);
        CHECK(row.reason == "cursor_not_advancing");
    }
    reply(ok_answer("", "tok"));
    const auto row = fx.device(job, "agent-1");
    CHECK(row.state == "unknown");
    CHECK(row.reason == "cursor_not_advancing");
    CHECK(row.stalls == fsj::kMaxDeviceStalls);
    CHECK(row.cursor == "tok");
    CHECK(fx.job(job).status == "complete");
}

TEST_CASE("FileSearchJobRunner: the row cap counts distinct matches across a cursor restart",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-1"});
    runner.tick();
    const auto reply = [&](const std::string& output) {
        REQUIRE_FALSE(fx.sent.empty());
        fx.answer(fx.sent.back().execution_id, output);
        fx.now += 1000;
        runner.tick();
    };

    reply(ok_answer(match_rows(0, 40), "c1"));
    CHECK(fx.device(job, "agent-1").matches == 40);
    CHECK(fx.sent.back().parameters.at("cursor") == "c1");

    reply(trailer("invalid", "bad_cursor")); // the agent refuses c1: one restart
    CHECK(fx.device(job, "agent-1").restarts == 1);
    CHECK(fx.sent.back().parameters.at("cursor").empty());

    reply(ok_answer(match_rows(0, 40), "c2")); // the replay adds nothing
    CHECK(fx.device(job, "agent-1").matches == 40);
    CHECK_FALSE(fx.device(job, "agent-1").row_capped);
    CHECK(fx.device(job, "agent-1").state == "in_flight");

    reply(ok_answer(match_rows(40, 51))); // eleven new: the 51st does not fit
    const auto row = fx.device(job, "agent-1");
    CHECK(row.state == "capped");
    CHECK(row.row_capped);
    CHECK(row.matches == FileSearchJobStore::kMaxMatchRows);
    CHECK(fx.job(job).status == "complete");
}

// ── the budget, the trial and the window ────────────────────────────────────

TEST_CASE("FileSearchJobRunner: a job that fails in flight frees the budget for the next",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto first = fx.create(runner, agents(101, "a-"), "alice", true);
    fx.now += 1;
    const auto second = fx.create(runner, agents(101, "b-"), "bob", true);
    REQUIRE(fx.store->advance_job(first, fx.now));
    REQUIRE(fx.store->advance_job(second, fx.now));

    runner.tick();
    CHECK(fx.count_state(first, "in_flight") == static_cast<int>(fsj::kMaxInFlightSlices));
    CHECK(fx.count_state(second, "in_flight") == 0);

    fx.visibility.insert_or_assign("alice", denied());
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(first).status == "failed");
    CHECK(fx.count_state(first, "in_flight") == 0);
    CHECK(fx.count_state(second, "in_flight") == static_cast<int>(fsj::kMaxInFlightSlices));
    CHECK(fx.in_flight() == static_cast<int>(fsj::kMaxInFlightSlices));
}

TEST_CASE("FileSearchJobRunner: the job window ends a running job, keeping what was answered",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-a", "agent-b", "agent-c", "agent-d"});
    fx.on_dispatch = [](const Sent& slice) {
        return slice.agent_ids.front() == "agent-d" ? undelivered() : delivered();
    };
    runner.tick(); // a, b and c in flight; d still pending

    fx.answer(fsj::slice_execution_id(job, "agent-a", 1), ok_answer(match_rows(0, 1)));
    fx.now += 1000;
    runner.tick();
    REQUIRE(fx.device(job, "agent-a").state == "done");
    CHECK(fx.device(job, "agent-a").updated_at_ms == fx.now); // a record carries the tick's clock

    // At the deadline b's answer is waiting: it is collected first and stands.
    fx.answer(fsj::slice_execution_id(job, "agent-b", 1), ok_answer(match_rows(1, 2)));
    fx.now = fx.job(job).deadline_at_ms;
    const auto sent_before = fx.sent.size();
    runner.tick();

    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "job_window");
    CHECK(fx.device(job, "agent-a").state == "done");
    CHECK(fx.device(job, "agent-b").state == "done");
    CHECK(fx.device(job, "agent-c").state == "unknown");
    CHECK(fx.device(job, "agent-d").state == "unknown");
    CHECK(fx.sent.size() == sent_before);
}

TEST_CASE("FileSearchJobRunner: the job window ends a held job too", "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, {"agent-a", "agent-b"});
    fx.on_dispatch = [](const Sent& slice) {
        return slice.agent_ids.front() == "agent-b" ? undelivered() : delivered();
    };
    runner.tick();

    fx.visibility.insert_or_assign("alice", unknown());
    fx.now = fx.job(job).deadline_at_ms;
    const auto sent_before = fx.sent.size();
    runner.tick();

    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "job_window");
    CHECK(fx.count_state(job, "unknown") == 2);
    CHECK(fx.reads == 0);
    CHECK(fx.sent.size() == sent_before);
}

TEST_CASE("FileSearchJobRunner: a silent trial device holds the trial only until its deadline",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(8);
    const auto job = fx.create(runner, ids);
    fx.on_dispatch = [&](const Sent& slice) {
        return slice.agent_ids.front() == ids[0] ? delivered() : undelivered();
    };
    runner.tick();
    REQUIRE(fx.sent.size() == fsj::kCanaryDevices);
    fx.answer(fsj::slice_execution_id(job, ids[0], 1), ok_answer(""));

    fx.now += 1000;
    runner.tick();
    CHECK(fx.device(job, ids[0]).state == "done");
    CHECK(fx.job(job).status == "canary");
    REQUIRE(fx.job(job).canary_deadline_ms.has_value());
    const std::int64_t deadline = *fx.job(job).canary_deadline_ms;
    fx.now = deadline - 1;
    runner.tick();
    CHECK(fx.job(job).status == "canary");
    CHECK(only_trial(fx.sent, ids));

    fx.on_dispatch = nullptr;
    fx.now = deadline;
    const auto sent_before = fx.sent.size();
    runner.tick();
    CHECK(fx.job(job).status == "running");
    CHECK_FALSE(only_trial(fx.sent, ids, sent_before));
}

TEST_CASE("FileSearchJobRunner: a trial with no usable answer fails and never leaves the trial",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(8);
    const auto job = fx.create(runner, ids);
    SECTION("never sent") {
        fx.on_dispatch = [](const Sent&) { return undelivered(); };
    }
    SECTION("only busy") {
        fx.on_dispatch = [&](const Sent& slice) {
            fx.answer(slice.execution_id, trailer("busy", "busy"));
            return delivered();
        };
    }

    runner.tick();
    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(job).status == "canary");

    REQUIRE(fx.job(job).canary_deadline_ms.has_value());
    fx.now = *fx.job(job).canary_deadline_ms;
    runner.tick();
    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "canary_no_answer");
    CHECK(fx.count_state(job, "unknown") == 8);
    CHECK(only_trial(fx.sent, ids));
}

TEST_CASE("FileSearchJobRunner: the trial window opens at the first dispatch, not at creation",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(8);
    const auto job = fx.create(runner, ids);
    REQUIRE_FALSE(fx.job(job).canary_deadline_ms.has_value());

    SECTION("held by an authority that cannot answer") {
        fx.visibility.insert_or_assign("alice", unknown());
    }
    // The fake arming check answers permitted, so the refusal is not confirmed.
    SECTION("refused by the dispatch chokepoint, unconfirmed by the arming check") {
        fx.on_dispatch = [](const Sent&) {
            ConfinedDispatchOutcome outcome;
            outcome.denied = yuzu::server::detail::DispatchDenial{
                .reason = yuzu::server::detail::DispatchDenialReason::Forbidden,
                .securable = "FileRetrieval"};
            return outcome;
        };
    }

    // Longer than the trial window, and well inside the job's own.
    fx.now += fsj::kCanaryWindowMs + 1000;
    runner.tick();
    CHECK(fx.job(job).status == "canary"); // not failed canary_no_answer: the trial never ran
    CHECK_FALSE(fx.job(job).canary_deadline_ms.has_value());
    CHECK(fx.count_state(job, "pending") == 8);

    fx.visibility.erase("alice");
    fx.on_dispatch = nullptr;
    fx.now += 1000;
    const std::int64_t first_dispatch = fx.now;
    runner.tick();
    REQUIRE(fx.job(job).canary_deadline_ms.has_value());
    CHECK(*fx.job(job).canary_deadline_ms == first_dispatch + fsj::kCanaryWindowMs);
    CHECK(fx.job(job).status == "canary");
    CHECK(fx.count_state(job, "in_flight") == static_cast<int>(fsj::kCanaryDevices));

    // Silent trial devices fail it only once that window is over.
    fx.now = first_dispatch + fsj::kCanaryWindowMs - 1;
    runner.tick();
    CHECK(fx.job(job).status == "canary");
    fx.now = first_dispatch + fsj::kCanaryWindowMs;
    runner.tick();
    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "canary_no_answer");
}

TEST_CASE("FileSearchJobRunner: a trial window whose write was lost is opened late and never moved",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(8);
    const auto job = fx.create(runner, ids);

    // The write that opens the window fails (the store test's trigger technique); the dispatch
    // does not depend on it, so every trial slice is still sent.
    fx.exec("CREATE FUNCTION file_search_job_store.fault() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RAISE EXCEPTION 'injected fault'; END $$");
    fx.exec("CREATE TRIGGER fault BEFORE UPDATE OF canary_deadline_ms "
            "ON file_search_job_store.jobs "
            "FOR EACH ROW EXECUTE FUNCTION file_search_job_store.fault()");
    runner.tick();
    CHECK(fx.sent.size() == fsj::kCanaryDevices);
    CHECK(fx.in_flight() == static_cast<int>(fsj::kCanaryDevices));
    CHECK_FALSE(fx.job(job).canary_deadline_ms.has_value());
    fx.exec("DROP TRIGGER fault ON file_search_job_store.jobs");

    // The same runner, or a new one (the process stopped after the dispatch), opens it on its next
    // tick, from that tick's clock.
    std::optional<FileSearchJobRunner> restarted;
    SECTION("the write failed") {}
    SECTION("the process stopped") {
        restarted.emplace(fx.make_runner());
    }
    FileSearchJobRunner& next = restarted ? *restarted : runner;
    fx.now += 1000;
    const std::int64_t opened_at = fx.now;
    next.tick();
    REQUIRE(fx.job(job).canary_deadline_ms.has_value());
    CHECK(*fx.job(job).canary_deadline_ms == opened_at + fsj::kCanaryWindowMs);
    CHECK(fx.sent.size() == fsj::kCanaryDevices);

    // A later tick does not move it, and the trial can fail only after it.
    fx.now += 2000;
    next.tick();
    CHECK(*fx.job(job).canary_deadline_ms == opened_at + fsj::kCanaryWindowMs);
    CHECK(fx.job(job).status == "canary");
    fx.now = opened_at + fsj::kCanaryWindowMs;
    next.tick();
    CHECK(fx.job(job).status == "failed");
    CHECK(fx.job(job).reason == "canary_no_answer");
}

TEST_CASE("FileSearchJobRunner: a missing root fails its trial device, and the job only when "
          "every trial device lacks it",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(8);
    const auto job = fx.create(runner, ids);
    runner.tick();
    REQUIRE(fx.sent.size() == fsj::kCanaryDevices);
    const std::string no_root = trailer("invalid", "root_not_found");

    SECTION("one trial device of five") {
        fx.answer(fsj::slice_execution_id(job, ids[0], 1), no_root);
        for (std::size_t i = 1; i < fsj::kCanaryDevices; ++i)
            fx.answer(fsj::slice_execution_id(job, ids[i], 1), ok_answer(""));
        fx.now += 1000;
        runner.tick();
        CHECK(fx.job(job).status == "running");
        CHECK(fx.device(job, ids[0]).state == "failed");
        CHECK(fx.device(job, ids[0]).reason == "root_not_found");
        CHECK_FALSE(only_trial(fx.sent, ids, fsj::kCanaryDevices)); // the rest of the job went out
    }
    SECTION("all five") {
        for (std::size_t i = 0; i < fsj::kCanaryDevices; ++i)
            fx.answer(fsj::slice_execution_id(job, ids[i], 1), no_root);
        fx.now += 1000;
        runner.tick();
        CHECK(fx.job(job).status == "failed");
        CHECK(fx.job(job).reason == "root_not_found");
        CHECK(fx.count_state(job, "failed") == static_cast<int>(fsj::kCanaryDevices));
        CHECK(fx.count_state(job, "unknown") == 3);
        CHECK(fx.sent.size() == fsj::kCanaryDevices);
    }
    SECTION("another refusal still fails the job at once") {
        fx.answer(fsj::slice_execution_id(job, ids[0], 1), trailer("invalid", "root_is_link"));
        fx.now += 1000;
        runner.tick();
        CHECK(fx.job(job).status == "failed");
        CHECK(fx.job(job).reason == "root_is_link");
    }
}

TEST_CASE("FileSearchJobRunner: stored trial answers read back from the store start the job",
          "[pg][file_search_job]") {
    RunnerPg fx;
    fx.real_reads = true;
    auto runner = fx.make_runner();
    const auto ids = agents(8);
    const auto job = fx.create(runner, ids);
    runner.tick();
    REQUIRE(fx.sent.size() == fsj::kCanaryDevices);
    const std::vector<Sent> trial = fx.sent;
    // One device has more to search (a cursor); the other four are final.
    for (std::size_t i = 0; i < trial.size(); ++i)
        fx.store_row(trial[i], ok_answer("", i == 0 ? "tok.en" : ""), 1);

    fx.now += 1000;
    runner.tick();
    CHECK(fx.job(job).status == "running");
    CHECK(fx.device(job, trial[0].agent_ids.front()).cursor == "tok.en");
    for (std::size_t i = 1; i < trial.size(); ++i)
        CHECK(fx.device(job, trial[i].agent_ids.front()).state == "done");
    CHECK_FALSE(only_trial(fx.sent, ids, trial.size()));
}

// ── job ends ────────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner: every end the tick decides is reported once, applied",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto expect_end = [&](const std::string& job, const std::string& creator,
                                const std::string& status, const std::string& reason) {
        REQUIRE(fx.ends.size() == 1);
        CHECK(fx.ends.front().job_id == job);
        CHECK(fx.ends.front().created_by == creator);
        CHECK(fx.ends.front().status == status);
        CHECK(fx.ends.front().reason == reason);
        CHECK(fx.ends.front().applied);
        fx.ends.clear();
    };

    SECTION("complete") {
        const auto job = fx.create(runner, agents(2));
        runner.tick();
        for (const Sent& slice : fx.sent)
            fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
        fx.now += 1000;
        runner.tick();
        expect_end(job, "alice", "complete", "");
    }
    SECTION("a creator without Forensics:Read") {
        const auto job = fx.create(runner, agents(2));
        fx.visibility.insert_or_assign("alice", denied());
        runner.tick();
        expect_end(job, "alice", "failed", "forensics_read_denied");
    }
    SECTION("a creator who stopped being an administrator") {
        const auto job = fx.create(runner, agents(2));
        fx.admin.insert_or_assign("alice", not_admin());
        runner.tick();
        expect_end(job, "alice", "failed", "creator_not_administrator");
    }
    SECTION("the job window") {
        const auto job = fx.create(runner, agents(2));
        fx.now = fx.job(job).deadline_at_ms;
        runner.tick();
        expect_end(job, "alice", "failed", "job_window");
    }
    SECTION("a trial that fails") {
        const auto ids = agents(8);
        const auto job = fx.create(runner, ids);
        runner.tick();
        fx.answer(fsj::slice_execution_id(job, ids[0], 1), trailer("invalid", "root_is_link"));
        fx.now += 1000;
        runner.tick();
        expect_end(job, "alice", "failed", "root_is_link");
    }
    SECTION("a tick with nothing to end reports nothing") {
        fx.create(runner, agents(2));
        runner.tick();
        fx.now += 1000;
        runner.tick();
        CHECK(fx.ends.empty());
    }
}

TEST_CASE("FileSearchJobRunner: an end that lost to another writer is reported as not applied",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    runner.tick();
    REQUIRE(fx.sent.size() == 2);
    for (const Sent& slice : fx.sent)
        fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));

    // Another writer cancels the job while the tick reads the answers: the tick still judges the
    // job complete from the status it read, and its guarded transition misses.
    fx.on_read = [&](const std::string&) {
        fx.exec("UPDATE file_search_job_store.jobs SET status = 'cancelled' WHERE job_id = '" + job +
                "'");
        fx.exec("UPDATE file_search_job_store.job_device SET state = 'unknown' WHERE job_id = '" +
                job + "' AND state = 'in_flight'");
    };
    fx.now += 1000;
    runner.tick();
    REQUIRE(fx.ends.size() == 1);
    CHECK(fx.ends.front().job_id == job);
    CHECK(fx.ends.front().status == "complete");
    CHECK_FALSE(fx.ends.front().applied);
    CHECK(fx.job(job).status == "cancelled");
}

// ── tick reports ────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner: a tick with no active job reports zero and reads neither clock",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    REQUIRE(fx.store->finish_job(job, "running", "cancelled", "", fx.now));
    fx.clock_reads = 0;
    fx.mono_reads = 0;

    runner.tick();
    REQUIRE(fx.ticks.size() == 1);
    CHECK(fx.ticks.front().active_jobs == 0);
    CHECK_FALSE(fx.ticks.front().duration_ms.has_value());
    CHECK(fx.clock_reads == 0);
    CHECK(fx.mono_reads == 0);
}

TEST_CASE("FileSearchJobRunner: a working tick reports the active count and its duration",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    fx.create(runner, agents(2, "a-"));
    fx.now += 1;
    fx.create(runner, agents(2, "b-"), "bob");

    SECTION("the count and a duration") {
        runner.tick();
        REQUIRE(fx.ticks.size() == 1);
        CHECK(fx.ticks.front().active_jobs == 2);
        REQUIRE(fx.ticks.front().duration_ms.has_value());
        CHECK(*fx.ticks.front().duration_ms == 0); // the fake monotonic clock does not advance
    }
    SECTION("the duration is the monotonic time the pass took") {
        fx.mono_step = 7;
        runner.tick();
        REQUIRE(fx.ticks.size() == 1);
        REQUIRE(fx.ticks.front().duration_ms.has_value());
        CHECK(*fx.ticks.front().duration_ms > 0);
        CHECK(*fx.ticks.front().duration_ms % 7 == 0);
    }
    SECTION("a count the store could not answer is nullopt, and the duration is still reported") {
        // The jobs table goes away once the first slice is sent: the claim after it halts the pass,
        // and the count that follows cannot be read.
        fx.on_dispatch = [&](const Sent&) {
            fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
            return delivered();
        };
        runner.tick();
        REQUIRE(fx.ticks.size() == 1);
        CHECK_FALSE(fx.ticks.front().active_jobs.has_value());
        CHECK(fx.ticks.front().duration_ms.has_value());
        fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
    }
}

TEST_CASE("FileSearchJobRunner: a tick whose active jobs could not be read reports nothing",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    fx.create(runner, agents(2));
    fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
    runner.tick();
    CHECK(fx.ticks.empty());
    fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
}

// ── audit ───────────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner create writes one denied row for every refusal that is the caller's",
          "[file_search_job]") {
    ForensicsVisibility visibility = granted();
    AdminAnswer admin = true;
    AdminAnswer arming = true;
    AuditLog audit_log;
    // No store: every refusal below is decided before the store is reached.
    FileSearchJobRunner runner{FileSearchJobRunner::Deps{
        .forensics_for = [&](const std::string&) { return visibility; },
        .admin_for = [&](const std::string&) { return admin; },
        .audit = audit_log.sink(),
        .arming_check = [&](const std::string&, const std::string&, const std::string&,
                            const std::unordered_map<std::string, std::string>&) { return arming; },
    }};
    const FileSearchJobRunner::Origin origin{"Operator", "10.0.0.7", "curl/8", "sess-1", "human"};
    const auto attempt = [&](const FileSearchJobRunner::JobSpec& shape, std::vector<std::string> ids,
                             bool confirm) {
        const auto made = runner.create(shape, std::move(ids), confirm, "alice", {}, origin);
        return made ? std::string("(created)") : made.error();
    };
    const auto denied_by = [&](const std::string& token, std::size_t targets) {
        REQUIRE_FALSE(audit_log.rows.empty());
        const AuditEvent& row = audit_log.rows.back();
        INFO("refusal " << token);
        CHECK(row.action == "file_search_job.create");
        CHECK(row.result == "denied");
        CHECK(row.target_type == "FileSearchJob");
        CHECK(row.target_id.empty()); // no job was minted
        CHECK(row.principal == "alice");
        CHECK(row.principal_role == "Operator");
        CHECK(row.source_ip == "10.0.0.7");
        CHECK(row.user_agent == "curl/8");
        CHECK(row.session_id == "sess-1");
        CHECK(row.principal_class == "human");
        CHECK(row.detail.starts_with("reason=" + token + " "));
        CHECK(detail_value(row.detail, "targets") == std::to_string(targets));
        CHECK(detail_value(row.detail, "confirmed") == "false");
    };
    const auto rows_after = [&](const std::string& token, const FileSearchJobRunner::JobSpec& shape,
                                std::vector<std::string> ids, std::size_t targets) {
        const std::size_t before = audit_log.rows.size();
        CHECK(attempt(shape, std::move(ids), false) == token);
        REQUIRE(audit_log.rows.size() == before + 1); // exactly one row for the refusal
        denied_by(token, targets);
    };

    rows_after("invalid_root", {"", "*.log", "files"}, agents(3), 3);
    rows_after("invalid_pattern", {"/srv", "", "files"}, agents(3), 3);
    rows_after("invalid_kinds", {"/srv", "*.log", "nope"}, agents(3), 3);
    // The ids are counted, never echoed: the row holds the count of what the request named.
    rows_after("invalid_targets", spec(), {"agent-1", std::string("agent-\x01"), "agent-3"}, 3);
    CHECK(audit_log.rows.back().detail.find("agent-") == std::string::npos);
    rows_after("empty_targets", spec(), {}, 0);
    visibility = denied();
    rows_after("forensics_read_required", spec(), agents(3), 3);
    visibility = granted();
    arming = false;
    rows_after("file_retrieval_read_required", spec(), agents(3), 3);
    arming = true;
    rows_after("confirmation_required", spec(), agents(101), 101);
    admin = false;
    rows_after("creator_not_administrator", spec(), agents(3), 3);

    // A refusal that is the server's fault writes no row.
    const std::size_t rows = audit_log.rows.size();
    visibility = unknown();
    CHECK(attempt(spec(), agents(3), false) == "unavailable");
    visibility = granted();
    arming = admin_unavailable();
    CHECK(attempt(spec(), agents(3), false) == "unavailable");
    arming = true;
    admin = admin_unavailable();
    CHECK(attempt(spec(), agents(3), false) == "unavailable");
    admin = true; // an administrator, and no store to write the job to
    CHECK(attempt(spec(), agents(3), false) == "unavailable");
    CHECK(audit_log.rows.size() == rows);
}

TEST_CASE("FileSearchJobRunner create: a denied row is small whatever the request held, and one "
          "that does not persist changes nothing",
          "[file_search_job]") {
    AuditLog audit_log;
    FileSearchJobRunner runner{FileSearchJobRunner::Deps{
        .forensics_for = [](const std::string&) { return granted(); },
        .admin_for = [](const std::string&) { return AdminAnswer{true}; },
        .audit = audit_log.sink(),
    }};
    // A megabyte of root, thick with every byte the row's own format uses.
    std::string root;
    while (root.size() < (1u << 20))
        root += "a b=c,d\n\x01\x7f\xc3\xa9";
    const auto shape = FileSearchJobRunner::JobSpec{root, "*.log", "files"};

    const auto refused = runner.create(shape, agents(3), false, "alice");
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == "invalid_root");
    REQUIRE(audit_log.rows.size() == 1);
    const std::string& detail = audit_log.rows.front().detail;
    const std::string cut = detail_value(detail, "root");
    CHECK_FALSE(cut.empty());
    CHECK(cut.size() <= 256);
    for (const char c : cut) {
        const auto b = static_cast<unsigned char>(c);
        CHECK(b >= 0x20);
        CHECK(b != 0x7f);
        CHECK(c != ' ');
        CHECK(c != '=');
        CHECK(c != ',');
    }
    CHECK(detail.size() < 1024);

    // The sink cannot persist: the caller still gets the refusal, the sink was asked once.
    audit_log.ok = false;
    audit_log.rows.clear();
    const auto again = runner.create(shape, agents(3), false, "alice");
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error() == "invalid_root");
    CHECK(audit_log.rows.size() == 1);
}

TEST_CASE("FileSearchJobRunner with no audit sink refuses create first and ticks nothing",
          "[file_search_job]") {
    int asked = 0;
    FileSearchJobRunner runner{FileSearchJobRunner::Deps{
        .forensics_for =
            [&](const std::string&) {
                ++asked;
                return granted();
            },
        .admin_for =
            [&](const std::string&) {
                ++asked;
                return AdminAnswer{true};
            },
    }};
    // Not even a request whose shape is wrong is judged: nothing can be evidenced.
    const auto bad = runner.create({"", "", ""}, {}, false, "alice");
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error() == "unavailable");
    const auto good = runner.create(spec(), agents(3), false, "alice");
    REQUIRE_FALSE(good.has_value());
    CHECK(good.error() == "unavailable");
    CHECK(asked == 0);
}

TEST_CASE("FileSearchJobRunner create writes its requested row before the job, and stores nothing "
          "when that row does not persist",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    std::optional<bool> stored_when_written;
    std::string requested_id;
    fx.audit_log.on_row = [&](const AuditEvent& row) {
        if (row.result != "requested")
            return;
        requested_id = row.target_id;
        const auto got = fx.store->get_job_checked(row.target_id, "alice");
        REQUIRE(got.has_value());
        stored_when_written = got->has_value();
    };

    const auto job = fx.create(runner, agents(3));
    REQUIRE(stored_when_written.has_value());
    CHECK_FALSE(*stored_when_written); // the row came first
    CHECK(requested_id == job);
    REQUIRE(fx.audit_log.rows.size() == 1);
    const AuditEvent& row = fx.audit_log.rows.front();
    CHECK(row.action == "file_search_job.create");
    CHECK(row.result == "requested");
    CHECK(row.target_type == "FileSearchJob");
    CHECK(row.target_id == job);
    CHECK(row.principal == "alice");
    CHECK(row.detail == "targets=3 confirmed=false kinds=files root=/srv pattern=*.log");

    // No row, no write: the job does not exist.
    fx.audit_log.rows.clear();
    fx.audit_log.ok = false;
    const auto lost = runner.create(spec(), agents(2, "b-"), false, "alice");
    REQUIRE_FALSE(lost.has_value());
    CHECK(lost.error() == "audit_unavailable");
    REQUIRE(fx.audit_log.rows.size() == 1); // the one row that was tried
    CHECK(fx.store->list_active().value().size() == 1); // only the first job
    CHECK(fx.sent.empty());
}

TEST_CASE("FileSearchJobRunner create writes a failure row when the store fails after the requested row",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
    const auto made = runner.create(spec(), agents(3), false, "alice");
    fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
    REQUIRE_FALSE(made.has_value());
    CHECK(made.error() == "unavailable");
    REQUIRE(fx.audit_log.rows.size() == 2);
    CHECK(fx.audit_log.rows[0].result == "requested");
    CHECK(fx.audit_log.rows[1].result == "failure");
    CHECK(fx.audit_log.rows[1].action == "file_search_job.create");
    CHECK(fx.audit_log.rows[1].target_id == fx.audit_log.rows[0].target_id);
    CHECK(fx.audit_log.rows[1].detail.starts_with("reason=unavailable "));
    CHECK(fx.store->list_active().value().empty());
}

TEST_CASE("FileSearchJobRunner writes a file_search_job.end row for an end that applied, and none "
          "for one that did not",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();

    SECTION("an end that applied") {
        const auto job = fx.create(runner, agents(2));
        runner.tick();
        for (const Sent& slice : fx.sent)
            fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
        fx.now += 1000;
        runner.tick();
        const auto ends = fx.audit_log.of("file_search_job.end");
        REQUIRE(ends.size() == 1);
        CHECK(ends.front().principal == "system");
        CHECK(ends.front().result == "success");
        CHECK(ends.front().target_type == "FileSearchJob");
        CHECK(ends.front().target_id == job);
        CHECK(ends.front().detail == "status=complete reason=none created_by=alice");
    }
    SECTION("a failed end carries its reason") {
        const auto job = fx.create(runner, agents(2));
        fx.admin.insert_or_assign("alice", not_admin());
        runner.tick();
        const auto ends = fx.audit_log.of("file_search_job.end");
        REQUIRE(ends.size() == 1);
        CHECK(ends.front().target_id == job);
        CHECK(ends.front().detail == "status=failed reason=creator_not_administrator created_by=alice");
    }
    SECTION("an end that lost to another writer writes no row") {
        const auto job = fx.create(runner, agents(2));
        runner.tick();
        for (const Sent& slice : fx.sent)
            fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
        fx.on_read = [&](const std::string&) {
            fx.exec("UPDATE file_search_job_store.jobs SET status = 'cancelled' WHERE job_id = '" +
                    job + "'");
            fx.exec("UPDATE file_search_job_store.job_device SET state = 'unknown' WHERE job_id = '" +
                    job + "' AND state = 'in_flight'");
        };
        fx.now += 1000;
        runner.tick();
        REQUIRE(fx.ends.size() == 1);
        CHECK_FALSE(fx.ends.front().applied);
        CHECK(fx.audit_log.of("file_search_job.end").empty());
    }
}

TEST_CASE("FileSearchJobRunner writes response.forensics.read with surface job for the rows a turn "
          "read, and nothing for a turn that read none",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    runner.tick(); // dispatches; nothing is in flight yet when the turn collects
    CHECK(fx.audit_log.of("response.forensics.read").empty());
    fx.now += 1000;
    runner.tick(); // reads each in-flight device and finds no stored row: still nothing to say
    CHECK(fx.reads == 2);
    CHECK(fx.audit_log.of("response.forensics.read").empty());

    for (const Sent& slice : fx.sent)
        fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));
    fx.now += 1000;
    runner.tick();
    const auto reads = fx.audit_log.of("response.forensics.read");
    REQUIRE(reads.size() == 1);
    CHECK(reads.front().principal == "alice");
    CHECK(reads.front().result == "success");
    CHECK(reads.front().target_type == "FileSearchJob");
    CHECK(reads.front().target_id == job);
    CHECK(reads.front().detail == "forensics_rows=2 plugins=file_search surface=job");
}

TEST_CASE("FileSearchJobRunner: a background audit row that does not persist changes no job state",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    runner.tick();
    for (const Sent& slice : fx.sent)
        fx.answer(slice.execution_id, ok_answer(match_rows(0, 1)));

    fx.audit_log.rows.clear();
    fx.audit_log.ok = false; // the end row and the read row both fail to persist
    fx.now += 1000;
    runner.tick();
    CHECK(fx.audit_log.rows.size() == 2);
    CHECK(fx.job(job).status == "complete");
    CHECK(fx.count_state(job, "done") == 2);
    REQUIRE(fx.ends.size() == 1);
    CHECK(fx.ends.front().applied);
}

TEST_CASE("FileSearchJobRunner: a runner with no audit sink does nothing at the tick",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    fx.wire_audit = false;
    auto unwired = fx.make_runner();
    unwired.tick();
    CHECK(fx.sent.empty());
    CHECK(fx.resolver_asked.size() == 1); // only the create's own entitlement check
    CHECK(fx.job(job).status == "running");
    CHECK(fx.count_state(job, "pending") == 2);
}

// ── cancel ──────────────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner cancel ends the job cancelled and sweeps its devices",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    runner.tick(); // three slices in flight
    REQUIRE(fx.in_flight() == 3);
    fx.audit_log.rows.clear();
    fx.ends.clear();

    SECTION("by its creator") {
        const auto cancelled = runner.cancel(job, "alice");
        REQUIRE(cancelled.has_value());
        CHECK(cancelled->status == "cancelled");
        CHECK(cancelled->reason == "cancelled");
        CHECK(cancelled->changed);
    }
    SECTION("by another administrator") {
        const auto cancelled = runner.cancel(job, "bob");
        REQUIRE(cancelled.has_value());
        CHECK(cancelled->status == "cancelled");
        CHECK(cancelled->changed);
        CHECK(fx.admin_asked.back() == "bob");
    }
    const auto row = fx.job(job);
    CHECK(row.status == "cancelled");
    CHECK(row.reason == "cancelled");
    CHECK(fx.count_state(job, "in_flight") == 0);
    CHECK(fx.count_state(job, "pending") == 0);
    CHECK(fx.count_state(job, "unknown") == 3);
    for (const auto& d : fx.devices(job))
        CHECK(d.reason == "job_cancelled");
    CHECK(fx.in_flight() == 0);

    // One cancel row, written before the change, and the end the guarded transition reports.
    const auto cancels = fx.audit_log.of("file_search_job.cancel");
    REQUIRE(cancels.size() == 1);
    CHECK(cancels.front().result == "requested");
    CHECK(cancels.front().target_type == "FileSearchJob");
    CHECK(cancels.front().target_id == job);
    REQUIRE(fx.audit_log.of("file_search_job.end").size() == 1);
    CHECK(fx.audit_log.of("file_search_job.end").front().detail ==
          "status=cancelled reason=cancelled created_by=alice");
    REQUIRE(fx.ends.size() == 1);
    CHECK(fx.ends.front().status == "cancelled");
    CHECK(fx.ends.front().applied);
}

TEST_CASE("FileSearchJobRunner cancel of a job that has not been dispatched", "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    const auto cancelled = runner.cancel(job, "alice");
    REQUIRE(cancelled.has_value());
    CHECK(cancelled->changed);
    CHECK(fx.count_state(job, "unknown") == 3);
    runner.tick();
    CHECK(fx.sent.empty()); // a cancelled job is not active: nothing is claimed or sent
}

TEST_CASE("FileSearchJobRunner cancel answers not_found alike for an unknown id and for another "
          "creator's job seen by an actor who is not an administrator",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    fx.audit_log.rows.clear();

    // A non-administrator who is not the owner: refused, evidenced once, and the job is untouched.
    fx.admin.insert_or_assign("mallory", not_admin());
    const auto foreign = runner.cancel(job, "mallory");
    REQUIRE_FALSE(foreign.has_value());
    CHECK(foreign.error() == "not_found");
    const auto unknown_to_mallory = runner.cancel("no-such-job", "mallory");
    REQUIRE_FALSE(unknown_to_mallory.has_value());
    CHECK(unknown_to_mallory.error() == "not_found"); // the same answer
    const auto denied_rows = fx.audit_log.of("file_search_job.cancel");
    REQUIRE(denied_rows.size() == 2);
    for (const auto& r : denied_rows) {
        CHECK(r.result == "denied");
        CHECK(r.principal == "mallory");
        CHECK(r.detail == "reason=not_administrator");
    }
    CHECK(fx.job(job).status == "running");

    // An administrator who asks for an id that does not exist: nothing was refused, no row.
    fx.audit_log.rows.clear();
    const auto unknown_to_admin = runner.cancel("no-such-job", "bob");
    REQUIRE_FALSE(unknown_to_admin.has_value());
    CHECK(unknown_to_admin.error() == "not_found");
    CHECK(fx.audit_log.rows.empty());
}

TEST_CASE("FileSearchJobRunner view: the creator and an administrator read a job, anyone else reads "
          "not_found, and no row is written",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3), "alice");
    fx.admin.insert_or_assign("bob", not_admin());
    fx.audit_log.rows.clear();
    fx.admin_asked.clear();

    const auto own = runner.view(job, "alice");
    REQUIRE(own.has_value());
    CHECK(own->job.job_id == job);
    CHECK(own->job.created_by == "alice");
    CHECK(own->devices.pending == 3);
    CHECK(fx.admin_asked.empty()); // the creator is not asked for a role

    const auto admin = runner.view(job, "root"); // an administrator reads another creator's job
    REQUIRE(admin.has_value());
    CHECK(admin->job.created_by == "alice");
    CHECK(fx.admin_asked == std::vector<std::string>{"root"});

    // Another creator who is not an administrator, and an unknown id, read the same answer.
    const auto stranger = runner.view(job, "bob");
    REQUIRE_FALSE(stranger.has_value());
    CHECK(stranger.error() == "not_found");
    const auto unknown_to_bob = runner.view("no-such-job", "bob");
    REQUIRE_FALSE(unknown_to_bob.has_value());
    CHECK(unknown_to_bob.error() == "not_found");
    const auto unknown_to_root = runner.view("no-such-job", "root");
    REQUIRE_FALSE(unknown_to_root.has_value());
    CHECK(unknown_to_root.error() == "not_found");
    CHECK(fx.audit_log.rows.empty()); // a read writes no row, a refused one included
}

TEST_CASE("FileSearchJobRunner view: an administrator check or a view read that cannot answer is "
          "unavailable",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3), "alice");

    fx.admin.insert_or_assign("bob", admin_unavailable());
    const auto held = runner.view(job, "bob");
    REQUIRE_FALSE(held.has_value());
    CHECK(held.error() == "unavailable");

    // The lookup of the job row answers; the one statement that also counts the devices cannot.
    // The answer is a refusal, never zero counts.
    fx.exec("ALTER TABLE file_search_job_store.job_device RENAME TO job_device_moved");
    const auto unreadable = runner.view(job, "alice");
    REQUIRE_FALSE(unreadable.has_value());
    CHECK(unreadable.error() == "unavailable");

    // A runner with no store reads nothing.
    FileSearchJobRunner unwired{FileSearchJobRunner::Deps{}};
    const auto none = unwired.view(job, "alice");
    REQUIRE_FALSE(none.has_value());
    CHECK(none.error() == "unavailable");
}

TEST_CASE("FileSearchJobRunner view: a job whose devices have all settled reads running until a tick "
          "turn ends it",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3), "alice"); // too small for a trial: running
    runner.tick();
    REQUIRE(fx.sent.size() == 3);
    for (const auto& id : agents(3)) {
        const auto d = fx.device(job, id);
        REQUIRE(fx.store
                    ->record_answer(job, id, d.execution_id, {"done", "", 0, 0, "complete", "", 0},
                                    {}, fx.now)
                    .applied);
    }

    // Every device settled, no tick turn since: the documented reading, decided on status.
    const auto settled = runner.view(job, "alice");
    REQUIRE(settled.has_value());
    CHECK(settled->job.status == "running");
    CHECK(settled->devices.pending == 0);
    CHECK(settled->devices.in_flight == 0);
    CHECK(settled->devices.done == 3);

    runner.tick(); // the turn that ends it
    const auto ended = runner.view(job, "alice");
    REQUIRE(ended.has_value());
    CHECK(ended->job.status == "complete");
    CHECK(ended->devices.done == 3);
}

TEST_CASE("FileSearchJobRunner cancel of an ended job answers its status, changes nothing and writes "
          "no row",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    const auto first = runner.cancel(job, "alice");
    REQUIRE(first.has_value());
    CHECK(first->changed);
    fx.audit_log.rows.clear();
    fx.ends.clear();

    const auto second = runner.cancel(job, "alice");
    REQUIRE(second.has_value());
    CHECK(second->status == "cancelled");
    CHECK(second->reason == "cancelled");
    CHECK_FALSE(second->changed);
    const auto third = runner.cancel(job, "bob"); // an administrator reads the same
    REQUIRE(third.has_value());
    CHECK_FALSE(third->changed);
    CHECK(fx.audit_log.rows.empty()); // no second `requested` row, no second end
    CHECK(fx.ends.empty());

    // A job that failed answers `failed` and its reason.
    const auto other = fx.create(runner, agents(2, "b-"));
    REQUIRE(fx.store->finish_job(other, "running", "failed", "job_window", fx.now));
    const auto ended = runner.cancel(other, "alice");
    REQUIRE(ended.has_value());
    CHECK(ended->status == "failed");
    CHECK(ended->reason == "job_window");
    CHECK_FALSE(ended->changed);
}

TEST_CASE("FileSearchJobRunner cancel changes nothing while the store or the audit sink is down",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    fx.audit_log.rows.clear();

    SECTION("the audit sink cannot persist the requested row") {
        fx.audit_log.ok = false;
        const auto cancelled = runner.cancel(job, "alice");
        REQUIRE_FALSE(cancelled.has_value());
        CHECK(cancelled.error() == "audit_unavailable");
        CHECK(fx.audit_log.rows.size() == 1); // the row that was tried
        CHECK(fx.job(job).status == "running");
        CHECK(fx.count_state(job, "pending") == 3);
        CHECK(fx.ends.empty());
    }
    SECTION("the store cannot be read") {
        fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
        const auto cancelled = runner.cancel(job, "alice");
        fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
        REQUIRE_FALSE(cancelled.has_value());
        CHECK(cancelled.error() == "unavailable");
        CHECK(fx.audit_log.rows.empty());
        CHECK(fx.job(job).status == "running");
    }
    SECTION("the administrator check cannot answer for a non-owner") {
        fx.admin.insert_or_assign("bob", admin_unavailable());
        const auto cancelled = runner.cancel(job, "bob");
        REQUIRE_FALSE(cancelled.has_value());
        CHECK(cancelled.error() == "unavailable");
        CHECK(fx.audit_log.rows.empty());
        CHECK(fx.job(job).status == "running");
    }
}

TEST_CASE("FileSearchJobRunner cancel still ends a job that advanced from canary to running between "
          "its read and its write",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(8)); // eight devices: a trial first
    REQUIRE(fx.job(job).status == "canary");

    // The tick advances the job after cancel read it as `canary` and before it wrote.
    fx.audit_log.on_row = [&](const AuditEvent& row) {
        if (row.action == "file_search_job.cancel" && row.result == "requested")
            fx.exec("UPDATE file_search_job_store.jobs SET status = 'running' WHERE job_id = '" +
                    job + "'");
    };
    const auto cancelled = runner.cancel(job, "alice");
    REQUIRE(cancelled.has_value());
    CHECK(cancelled->status == "cancelled");
    CHECK(cancelled->changed);
    CHECK(fx.job(job).status == "cancelled");
    CHECK(fx.count_state(job, "unknown") == 8);
}

TEST_CASE("FileSearchJobRunner cancel is not fenced by the leader epoch", "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));

    // Every claim is fenced out from here on, so a tick claims nothing. A cancel is answered in
    // the operator's request and is not a leader pass: it ends the job and never reads the fence.
    fx.epoch += 1;
    runner.tick();
    REQUIRE(fx.sent.empty());
    REQUIRE(fx.fence_reads > 0);
    fx.fence_reads = 0;

    const auto cancelled = runner.cancel(job, "alice");
    REQUIRE(cancelled.has_value());
    CHECK(cancelled->status == "cancelled");
    CHECK(cancelled->changed);
    CHECK(fx.job(job).status == "cancelled");
    CHECK(fx.count_state(job, "unknown") == 3);
    CHECK(fx.fence_reads == 0);
}

TEST_CASE("FileSearchJobRunner: after a cancel the tick claims nothing and a late answer is never "
          "recorded",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));
    runner.tick();
    REQUIRE(fx.sent.size() == 3);
    const std::vector<Sent> before = fx.sent;

    REQUIRE(runner.cancel(job, "alice").has_value());
    // A device answers after the cancel, under the execution id it was sent.
    fx.answer(before.front().execution_id, ok_answer(match_rows(0, 2)));
    fx.now += 1000;
    runner.tick();
    CHECK(fx.sent.size() == 3);  // nothing more was claimed or sent
    CHECK(fx.reads == 0);        // a cancelled job is not active, so nothing is read for it
    CHECK(fx.in_flight() == 0);
    for (const auto& d : fx.devices(job)) {
        CHECK(d.state == "unknown");
        CHECK(d.reason == "job_cancelled");
        CHECK(d.matches == 0); // the answer was never recorded
    }
}

TEST_CASE("FileSearchJobRunner cancel between a claim and its send: that one slice is sent, nothing "
          "else is claimed, and its answer is never recorded",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(3));

    // The dispatch fake runs after the claim has committed: the operator's cancel lands here.
    std::optional<std::expected<FileSearchJobRunner::CancelResult, std::string>> cancelled;
    fx.on_dispatch = [&](const Sent&) {
        if (!cancelled)
            cancelled = runner.cancel(job, "alice");
        return delivered();
    };
    runner.tick();
    REQUIRE(cancelled.has_value());
    REQUIRE(cancelled->has_value());
    CHECK((*cancelled)->status == "cancelled");
    CHECK((*cancelled)->changed);

    // That one slice was sent: its claim had committed. No other device of the job was claimed.
    REQUIRE(fx.sent.size() == 1);
    CHECK(fx.job(job).status == "cancelled");
    CHECK(fx.count_state(job, "unknown") == 3);
    CHECK(fx.count_state(job, "in_flight") == 0);
    CHECK(fx.count_state(job, "pending") == 0);
    CHECK(fx.in_flight() == 0);

    // The next tick reads nothing for the job, and an answer stored under that execution id is
    // never recorded.
    fx.answer(fx.sent.front().execution_id, ok_answer(match_rows(0, 1)));
    fx.reads = 0;
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == 0);
    CHECK(fx.sent.size() == 1);
    for (const auto& d : fx.devices(job))
        CHECK(d.matches == 0);
}

// ── approval cover ──────────────────────────────────────────────────────────

TEST_CASE("FileSearchJobRunner create under an approval stores its id and digest and asks the cover, "
          "not the role",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    fx.admin.insert_or_assign("carol", not_admin()); // not an administrator: the ticket is the authority
    const auto ids = agents(3);
    const auto made = runner.create(spec(), ids, false, "carol", "ticket-1");
    REQUIRE(made.has_value());

    const auto row = fx.job(*made, "carol");
    CHECK(row.approval_id == "ticket-1");
    CHECK(row.targets_sha256 == digest_of(ids));
    CHECK(row.targets_sha256.size() == 64);
    REQUIRE(fx.cover_asked.size() == 1);
    CHECK(fx.cover_asked.front().approval_id == "ticket-1");
    CHECK(fx.cover_asked.front().creator == "carol");
    CHECK(fx.cover_asked.front().subject == subject_of(ids)); // recomputed from the request
    CHECK(fx.admin_asked.empty());                            // the role is not asked
    CHECK(fx.sent.empty());

    // The `requested` row names the head of the id and no more.
    REQUIRE(fx.audit_log.rows.size() == 1);
    CHECK(fx.audit_log.rows.front().detail ==
          "targets=3 confirmed=false kinds=files root=/srv pattern=*.log approval=ticket-1");

    // A job with no approval stores an empty id and still its digest.
    const auto plain = fx.create(runner, agents(2, "b-"), "alice");
    CHECK(fx.job(plain).approval_id.empty());
    CHECK(fx.job(plain).targets_sha256 == digest_of(agents(2, "b-")));
}

TEST_CASE("FileSearchJobRunner create refuses a malformed approval id before the cover is asked",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const std::string long_id(129, 'x');
    for (const std::string& bad : {std::string("with space"), long_id, std::string("tab\tid"),
                                   std::string("nul\0id", 6), std::string("caf\xc3\xa9")}) {
        INFO("approval id of " << bad.size() << " bytes");
        fx.audit_log.rows.clear();
        const auto refused = runner.create(spec(), agents(3), false, "carol", bad);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == "approval_refused");
        REQUIRE(fx.audit_log.rows.size() == 1);
        const AuditEvent& row = fx.audit_log.rows.front();
        CHECK(row.result == "denied");
        CHECK(row.detail.starts_with("reason=approval_refused "));
        // At most eight sanitised characters of the id, never a control byte or a separator.
        const std::string head = detail_value(row.detail, "approval");
        CHECK(head.size() <= 8);
        for (const char c : head) {
            CHECK(static_cast<unsigned char>(c) >= 0x20);
            CHECK(c != ' ');
        }
    }
    CHECK(fx.cover_asked.empty());
    CHECK(fx.admin_asked.empty());
    CHECK(fx.store->list_active().value().empty());
}

TEST_CASE("FileSearchJobRunner create: a ticket that does not cover is refused, one that cannot be "
          "checked is unavailable, and nothing is stored",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();

    SECTION("the approval store says no") {
        fx.on_cover = [](const CoverAsk&) { return AdminAnswer{false}; };
        const auto refused = runner.create(spec(), agents(3), false, "carol", "ticket-1");
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == "approval_refused");
        REQUIRE(fx.audit_log.rows.size() == 1);
        CHECK(fx.audit_log.rows.front().result == "denied");
        CHECK(fx.audit_log.rows.front().detail.starts_with("reason=approval_refused "));
        CHECK(detail_value(fx.audit_log.rows.front().detail, "approval") == "ticket-1");
    }
    SECTION("the approval store cannot answer") {
        fx.on_cover = [](const CoverAsk&) { return admin_unavailable(); };
        const auto held = runner.create(spec(), agents(3), false, "carol", "ticket-1");
        REQUIRE_FALSE(held.has_value());
        CHECK(held.error() == "unavailable");
        CHECK(fx.audit_log.rows.empty()); // a fault of the server writes no refusal row
    }
    SECTION("no cover dependency is wired") {
        fx.wire_cover = false;
        auto unwired = fx.make_runner();
        const auto held = unwired.create(spec(), agents(3), false, "carol", "ticket-1");
        REQUIRE_FALSE(held.has_value());
        CHECK(held.error() == "unavailable");
        CHECK(fx.audit_log.rows.empty());
    }
    CHECK(fx.store->list_active().value().empty());
    CHECK(fx.sent.empty());
}

TEST_CASE("FileSearchJobRunner create: one approval makes one job", "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto first = runner.create(spec(), agents(3), false, "carol", "ticket-1");
    REQUIRE(first.has_value());

    // The same ticket for a second job: the cover still answers true (the ticket is spent and
    // live), and the store's unique index refuses the job.
    fx.audit_log.rows.clear();
    const auto second = runner.create(spec(), agents(3, "b-"), false, "carol", "ticket-1");
    REQUIRE_FALSE(second.has_value());
    CHECK(second.error() == "approval_refused");
    CHECK(fx.store->list_active().value().size() == 1);
    // The refusal is evidenced: the requested row that preceded the write, and a denied row.
    REQUIRE(fx.audit_log.rows.size() == 2);
    CHECK(fx.audit_log.rows[0].result == "requested");
    CHECK(fx.audit_log.rows[1].result == "denied");
    CHECK(fx.audit_log.rows[1].detail.starts_with("reason=approval_refused "));
}

TEST_CASE("FileSearchJobRunner: a covered job dispatches under the ticket, an administrator's job "
          "does not",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    fx.admin.insert_or_assign("carol", not_admin());
    const auto covered = runner.create(spec(), agents(2, "a-"), false, "carol", "ticket-1");
    REQUIRE(covered.has_value());
    fx.now += 1;
    const auto own = fx.create(runner, agents(2, "b-"), "alice");
    fx.cover_asked.clear();
    fx.admin_asked.clear();
    fx.resolver_asked.clear();

    runner.tick();
    REQUIRE(fx.sent.size() == 4);
    int under_ticket = 0;
    int on_role = 0;
    for (const Sent& slice : fx.sent) {
        const bool is_carols = slice.agent_ids.front().starts_with("a-");
        if (is_carols) {
            CHECK(slice.caller.approval_provenance == ApprovalProvenance::Ticket);
            CHECK(slice.caller.principal == "carol");
            ++under_ticket;
        } else {
            CHECK(slice.caller.approval_provenance == ApprovalProvenance::None);
            ++on_role;
        }
        // Everything else the resolver derived is left as it was.
        CHECK(slice.caller.principal_role == "admin");
        CHECK(slice.caller.principal_is_admin);
        CHECK(slice.caller.exec_visible == as_resolved(slice.caller.principal).exec_visible);
    }
    CHECK(under_ticket == 2);
    CHECK(on_role == 2);
    // The covered job asked the cover for its stored subject; only the other job asked the role.
    REQUIRE(fx.cover_asked.size() == 1);
    CHECK(fx.cover_asked.front().creator == "carol");
    CHECK(fx.cover_asked.front().subject == subject_of(agents(2, "a-")));
    CHECK(fx.admin_asked == std::vector<std::string>{"alice"});
    CHECK(fx.job(own).status == "running");
}

TEST_CASE("FileSearchJobRunner: a job whose cover has ended fails approval_cover_ended and reads and "
          "sends nothing",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = *runner.create(spec(), agents(3), false, "carol", "ticket-1");
    runner.tick();
    REQUIRE(fx.sent.size() == 3);

    fx.on_cover = [](const CoverAsk&) { return AdminAnswer{false}; };
    fx.reads = 0;
    fx.now += 1000;
    runner.tick();
    CHECK(fx.reads == 0);
    CHECK(fx.sent.size() == 3);
    CHECK(fx.job(job, "carol").status == "failed");
    CHECK(fx.job(job, "carol").reason == "approval_cover_ended");
    CHECK(fx.count_state(job, "unknown") == 3);
    CHECK(fx.in_flight() == 0);
    REQUIRE(fx.ends.size() == 1);
    CHECK(fx.ends.front().reason == "approval_cover_ended");
    CHECK(fx.ends.front().applied);
    const auto ends = fx.audit_log.of("file_search_job.end");
    REQUIRE(ends.size() == 1);
    CHECK(ends.front().detail == "status=failed reason=approval_cover_ended created_by=carol");
}

TEST_CASE("FileSearchJobRunner: a cover that cannot be checked holds this job and every later one, "
          "asked once, and the job window still ends it",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto held = *runner.create(spec(), agents(2, "a-"), false, "carol", "ticket-1");
    fx.now += 1;
    const auto later = fx.create(runner, agents(2, "b-"), "alice");
    fx.cover_asked.clear();
    fx.admin_asked.clear();
    fx.resolver_asked.clear();

    fx.on_cover = [](const CoverAsk&) { return admin_unavailable(); };
    runner.tick();
    CHECK(fx.cover_asked.size() == 1);   // asked once
    CHECK(fx.admin_asked.empty());       // the later job is held without being asked
    CHECK(fx.sent.empty());              // nothing was dispatched for either
    CHECK(fx.reads == 0);
    CHECK(fx.job(held, "carol").status == "running");
    CHECK(fx.job(later).status == "running");
    CHECK(fx.count_state(held, "pending") == 2);

    // The window is applied outside the held authority.
    fx.now = fx.job(held, "carol").deadline_at_ms;
    runner.tick();
    CHECK(fx.job(held, "carol").status == "failed");
    CHECK(fx.job(held, "carol").reason == "job_window");
}

TEST_CASE("FileSearchJobRunner: a job row changed in the database asks a different subject and ends",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(3);
    const auto job = *runner.create(spec(), ids, false, "carol", "ticket-1");
    const std::string approved = subject_of(ids);
    // The approval store answers as its predicate would: covered for the approved subject only.
    fx.on_cover = [&](const CoverAsk& ask) { return AdminAnswer{ask.subject == approved}; };

    runner.tick();
    CHECK(fx.sent.size() == 3);
    CHECK(fx.job(job, "carol").status == "running");

    fx.exec("UPDATE file_search_job_store.jobs SET root = '/etc' WHERE job_id = '" + job + "'");
    fx.cover_asked.clear();
    fx.now += 1000;
    runner.tick();
    REQUIRE(fx.cover_asked.size() == 1);
    CHECK(fx.cover_asked.front().subject != approved);
    CHECK(fx.job(job, "carol").status == "failed");
    CHECK(fx.job(job, "carol").reason == "approval_cover_ended");
    CHECK(fx.sent.size() == 3); // nothing new was sent for the changed spec
}

TEST_CASE("FileSearchJobRunner: Forensics denied ends a covered job before the cover is asked",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = *runner.create(spec(), agents(2), false, "carol", "ticket-1");
    fx.cover_asked.clear(); // create() asked the cover; only the tick is under test
    fx.visibility.insert_or_assign("carol", denied());
    runner.tick();
    CHECK(fx.cover_asked.empty());
    CHECK(fx.job(job, "carol").status == "failed");
    CHECK(fx.job(job, "carol").reason == "forensics_read_denied");
    CHECK(fx.sent.empty());
}

TEST_CASE("FileSearchJobRunner: a job under an approval with no cover dependency is held",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = *runner.create(spec(), agents(2), false, "carol", "ticket-1");
    fx.wire_cover = false;
    auto unwired = fx.make_runner();
    unwired.tick();
    CHECK(fx.sent.empty());
    CHECK(fx.job(job, "carol").status == "running");
    CHECK(fx.count_state(job, "pending") == 2);
}

// ---- results: the one reader of job_match ----

namespace {

using ResultsEntry = FileSearchJobStore::ResultsEntry;

/// `n` distinct rows of `size` bytes: an index and then 0x01 bytes, each six bytes on the wire.
std::vector<std::string> control_rows(int n, std::size_t size) {
    std::vector<std::string> out;
    for (int i = 0; i < n; ++i) {
        std::string row = "m" + std::to_string(i) + "|";
        row.append(size - row.size(), '\x01');
        out.push_back(std::move(row));
    }
    return out;
}

/// The device answered `done` with `rows` as its stored matches.
void store_rows(RunnerPg& fx, const std::string& job, const std::string& agent,
                const std::vector<std::string>& rows) {
    const FileSearchJobStore::Fence fence{yuzu::server::kServerBackgroundLeaderLock, fx.epoch};
    const auto claimed = fx.store->claim_for_dispatch(job, agent, 0, "x-" + agent, 1500, fence);
    REQUIRE((claimed.has_value() && claimed->has_value()));
    REQUIRE(fx.store
                ->record_answer(job, agent, "x-" + agent, {"done", "", 0, 0, "complete", "", 0}, rows,
                                1600)
                .applied);
}

FileSearchJobRunner::Origin no_origin() { return {}; }

std::expected<FileSearchJobStore::ResultsPage, std::string>
read_results(FileSearchJobRunner& runner, const std::string& job, const std::string& actor,
             const ForensicsVisibility& reader, int limit = 200,
             std::optional<FileSearchJobStore::ResultsCursor> after = std::nullopt,
             std::size_t page_bytes = fsj::kResultsPageBytes) {
    return runner.results(job, actor, reader,
                          {.after = std::move(after), .limit = limit, .page_bytes = page_bytes},
                          ForensicsSurface::kRest, no_origin());
}

/// An entry of one device with one row, texts of the given kind.
ResultsEntry entry_of(std::string agent, std::string row, std::string reason, int seq = 0) {
    ResultsEntry e;
    e.agent_id = std::move(agent);
    e.state = "pending";
    e.reason = std::move(reason);
    e.seq = seq;
    e.row = std::move(row);
    return e;
}

} // namespace

TEST_CASE("FileSearchJobRunner results: no audit sink answers unavailable before anything is asked",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    fx.wire_audit = false;
    auto unwired = fx.make_runner();
    fx.admin_asked.clear();
    const auto page = read_results(unwired, job, "alice", granted());
    REQUIRE_FALSE(page.has_value());
    CHECK(page.error() == "unavailable");
    CHECK(fx.admin_asked.empty());
}

TEST_CASE("FileSearchJobRunner results: the Forensics answer is judged first, and asks nothing after a refusal",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    fx.audit_log.rows.clear();
    fx.admin_asked.clear();

    SECTION("an unknown answer is unavailable, with one failure row") {
        const auto page = read_results(runner, job, "alice", unknown());
        REQUIRE_FALSE(page.has_value());
        CHECK(page.error() == "unavailable");
        const auto rows = fx.audit_log.of("file_search_job.results");
        REQUIRE(fx.audit_log.rows.size() == 1);
        REQUIRE(rows.size() == 1);
        CHECK(rows.front().result == "failure");
        CHECK(rows.front().principal == "alice");
        CHECK(rows.front().target_type == "FileSearchJob");
        CHECK(rows.front().target_id == job);
    }
    SECTION("a denied answer is forensics_read_required, with one denied row, for any job id") {
        for (const std::string& id : {job, std::string("no-such-job")}) {
            fx.audit_log.rows.clear();
            const auto page = read_results(runner, id, "alice", denied());
            REQUIRE_FALSE(page.has_value());
            CHECK(page.error() == "forensics_read_required");
            REQUIRE(fx.audit_log.rows.size() == 1);
            CHECK(fx.audit_log.rows.front().action == "file_search_job.results");
            CHECK(fx.audit_log.rows.front().result == "denied");
            CHECK(fx.audit_log.rows.front().detail == "reason=forensics_read_required");
        }
    }
    CHECK(fx.admin_asked.empty()); // no lookup was made
}

TEST_CASE("FileSearchJobRunner results: not yours and not found answer alike, and only a refusal is evidenced",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2), "alice");
    fx.admin.insert_or_assign("mallory", not_admin());
    fx.audit_log.rows.clear();

    SECTION("a job of another creator, asked by a caller who is not an administrator") {
        const auto page = read_results(runner, job, "mallory", granted());
        REQUIRE_FALSE(page.has_value());
        CHECK(page.error() == "not_found");
    }
    SECTION("an unknown id, asked by a caller who is not an administrator") {
        const auto page = read_results(runner, "no-such-job", "mallory", granted());
        REQUIRE_FALSE(page.has_value());
        CHECK(page.error() == "not_found");
    }
    const auto rows = fx.audit_log.of("file_search_job.results");
    REQUIRE(fx.audit_log.rows.size() == 1);
    REQUIRE(rows.size() == 1);
    CHECK(rows.front().result == "denied");
    CHECK(rows.front().principal == "mallory");
    CHECK(rows.front().detail == "reason=not_administrator");
}

TEST_CASE("FileSearchJobRunner results: an administrator's unknown id is not_found with no row; a lookup "
          "that cannot answer is unavailable with a failure row",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2), "alice");
    fx.audit_log.rows.clear();

    const auto absent = read_results(runner, "no-such-job", "bob", granted());
    REQUIRE_FALSE(absent.has_value());
    CHECK(absent.error() == "not_found");
    CHECK(fx.audit_log.rows.empty());

    fx.admin.insert_or_assign("mallory", admin_unavailable());
    const auto unavailable = read_results(runner, job, "mallory", granted());
    REQUIRE_FALSE(unavailable.has_value());
    CHECK(unavailable.error() == "unavailable");
    REQUIRE(fx.audit_log.rows.size() == 1);
    CHECK(fx.audit_log.rows.front().result == "failure");
}

TEST_CASE("FileSearchJobRunner results: a store read that cannot answer is unavailable, never an empty page",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto job = fx.create(runner, agents(2));
    fx.exec("ALTER TABLE file_search_job_store.job_match RENAME TO job_match_moved");
    fx.audit_log.rows.clear();
    const auto page = read_results(runner, job, "alice", granted());
    REQUIRE_FALSE(page.has_value());
    CHECK(page.error() == "unavailable");
    REQUIRE(fx.audit_log.rows.size() == 1);
    CHECK(fx.audit_log.rows.front().action == "file_search_job.results");
    CHECK(fx.audit_log.rows.front().result == "failure");
    CHECK(fx.audit_log.of("response.forensics.read").empty());
}

TEST_CASE("FileSearchJobRunner results: a served page writes one read row, a page with no row included",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(3);
    const auto job = fx.create(runner, ids, "alice");
    store_rows(fx, job, ids[0], {"match|/srv/a.log|file", "match|/srv/b.log|file"});
    fx.audit_log.rows.clear();

    SECTION("a creator reads a page with rows") {
        const auto page = read_results(runner, job, "alice", granted());
        REQUIRE(page.has_value());
        CHECK(page->entries.size() == 4); // two rows, two devices with none
        CHECK_FALSE(page->more);
        REQUIRE(fx.audit_log.rows.size() == 1);
        const auto& row = fx.audit_log.rows.front();
        CHECK(row.action == "response.forensics.read");
        CHECK(row.result == "success");
        CHECK(row.principal == "alice");
        CHECK(row.target_type == "FileSearchJob");
        CHECK(row.target_id == job);
        CHECK(row.detail == "forensics_rows=2 plugins=file_search surface=rest devices=3");
    }
    SECTION("an administrator reads another creator's job") {
        const auto page = read_results(runner, job, "bob", granted());
        REQUIRE(page.has_value());
        CHECK(page->entries.size() == 4);
        CHECK(fx.audit_log.rows.front().principal == "bob");
    }
    SECTION("a page of devices with no row still writes its row") {
        const auto none = fx.create(runner, agents(2, "b-"), "alice");
        fx.audit_log.rows.clear();
        const auto page = read_results(runner, none, "alice", granted());
        REQUIRE(page.has_value());
        CHECK(page->entries.size() == 2);
        REQUIRE(fx.audit_log.rows.size() == 1);
        CHECK(fx.audit_log.rows.front().detail ==
              "forensics_rows=0 plugins=file_search surface=rest devices=2");
    }
}

TEST_CASE("FileSearchJobRunner results: a row that does not persist drops the page",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(1);
    const auto job = fx.create(runner, ids, "alice");
    store_rows(fx, job, ids[0], {"match|/srv/a.log|file"});
    fx.audit_log.ok = false;
    const auto page = read_results(runner, job, "alice", granted());
    REQUIRE_FALSE(page.has_value());
    CHECK(page.error() == "audit_unavailable");
}

TEST_CASE("FileSearchJobRunner results: a page is cut so the whole body stays inside 4 MiB, and the next "
          "request resumes after the last row served",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(2);
    const auto job = fx.create(runner, ids, "alice");
    const auto rows = control_rows(11, 190'000);
    store_rows(fx, job, ids[0], rows);
    store_rows(fx, job, ids[1], rows);
    fx.audit_log.rows.clear();

    const auto first = read_results(runner, job, "alice", granted(), 1000);
    REQUIRE(first.has_value());
    CHECK(first->entries.size() == 3); // the store's 22 rows are 1.1 MB each on the wire
    CHECK(first->more);
    REQUIRE(fx.audit_log.rows.size() == 1);
    CHECK(fx.audit_log.rows.front().detail ==
          "forensics_rows=3 plugins=file_search surface=rest devices=1");

    const auto& last = first->entries.back();
    const auto next =
        read_results(runner, job, "alice", granted(), 1000,
                     FileSearchJobStore::ResultsCursor{last.agent_id, last.seq});
    REQUIRE(next.has_value());
    REQUIRE_FALSE(next->entries.empty());
    CHECK(next->entries.front().agent_id == ids[0]);
    CHECK(next->entries.front().seq == 3);
}

TEST_CASE("FileSearchJobRunner results: the first entry is served whole, even at the largest row",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(1);
    const auto job = fx.create(runner, ids, "alice");
    store_rows(fx, job, ids[0], control_rows(1, fsj::kMaxMatchRowBytes));
    const auto page = read_results(runner, job, "alice", granted());
    REQUIRE(page.has_value());
    CHECK(page->entries.size() == 1);
    CHECK_FALSE(page->more);
}

TEST_CASE("FileSearchJobRunner results: a smaller page budget cuts the page and the default does not",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(1);
    const auto job = fx.create(runner, ids, "alice");
    store_rows(fx, job, ids[0], control_rows(6, 100'000)); // about 600,000 bytes each on the wire

    const auto whole = read_results(runner, job, "alice", granted());
    REQUIRE(whole.has_value());
    CHECK(whole->entries.size() == 6);
    CHECK_FALSE(whole->more);

    const auto cut = read_results(runner, job, "alice", granted(), 1000, std::nullopt,
                                  fsj::kMcpResultsPageBytes);
    REQUIRE(cut.has_value());
    CHECK(cut->entries.size() == 1);
    CHECK(cut->more);
}

TEST_CASE("FileSearchJobRunner results: the largest row is served alone under the MCP budget and the "
          "next read goes on",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    const auto ids = agents(1);
    const auto job = fx.create(runner, ids, "alice");
    auto rows = control_rows(1, fsj::kMaxMatchRowBytes); // about 1.13 MiB on the wire: over budget
    rows.push_back("second");
    store_rows(fx, job, ids[0], rows);

    const auto first = read_results(runner, job, "alice", granted(), 1000, std::nullopt,
                                    fsj::kMcpResultsPageBytes);
    REQUIRE(first.has_value());
    REQUIRE(first->entries.size() == 1);
    CHECK(first->entries.front().row == rows.front());
    CHECK(first->more);

    const auto next = read_results(
        runner, job, "alice", granted(), 1000,
        FileSearchJobStore::ResultsCursor{first->entries.front().agent_id, first->entries.front().seq},
        fsj::kMcpResultsPageBytes);
    REQUIRE(next.has_value());
    REQUIRE(next->entries.size() == 1);
    CHECK(next->entries.front().row == "second");
    CHECK_FALSE(next->more);
}

TEST_CASE("FileSearchJobRunner results: a job id of 300 bytes is cut to 256 and neutralised in a refusal row",
          "[pg][file_search_job]") {
    RunnerPg fx;
    auto runner = fx.make_runner();
    fx.admin.insert_or_assign("mallory", not_admin());
    const std::string long_id(300, 'x');
    const auto page = read_results(runner, long_id, "mallory", granted());
    REQUIRE_FALSE(page.has_value());
    const auto rows = fx.audit_log.of("file_search_job.results");
    REQUIRE(rows.size() == 1);
    CHECK(rows.front().target_id == std::string(256, 'x'));
}

TEST_CASE("results_fit keeps the first entry, counts a device's verdict once, and measures what the body holds",
          "[file_search_job]") {
    const std::string job_id = "j1";
    CHECK(yuzu::server::results_fit({}, job_id) == 0);

    SECTION("the first entry is kept whole, whatever it weighs") {
        const std::vector<ResultsEntry> one{
            entry_of("a", std::string(fsj::kMaxMatchRowBytes, '\x01'), "")};
        CHECK(yuzu::server::results_fit(one, job_id) == 1);
    }
    SECTION("a smaller budget keeps fewer entries, and always the first") {
        std::vector<ResultsEntry> many;
        for (int i = 0; i < 4; ++i)
            many.push_back(entry_of("a", std::string(190'000, '\x01'), "", i));
        CHECK(yuzu::server::results_fit(many, job_id, fsj::kMcpResultsPageBytes) == 1);
    }
    SECTION("one device's rows share one verdict: 22 rows of 190,000 control bytes keep 3") {
        std::vector<ResultsEntry> many;
        for (int i = 0; i < 22; ++i)
            many.push_back(entry_of("a", std::string(190'000, '\x01'), "", i));
        CHECK(yuzu::server::results_fit(many, job_id) == 3);
    }
    SECTION("verdict text is counted: four rows that fit alone stop at three with long verdicts") {
        const auto four = [&](const std::string& agent_pad, const std::string& reason) {
            std::vector<ResultsEntry> out;
            for (int i = 0; i < 4; ++i)
                out.push_back(entry_of(agent_pad + std::to_string(i),
                                       std::string(174'500, '\x01'), reason));
            return out;
        };
        CHECK(yuzu::server::results_fit(four("a", ""), job_id) == 4);
        CHECK(yuzu::server::results_fit(four(std::string(250, '\x01'), std::string(256, '\x01')),
                                        job_id) == 3);
    }
}
