#include "policy_store.hpp"
#include "dispatch_target_shape.hpp" // check_params_key_shape (sg10 / UP-1)

#include "cel_eval.hpp"
#include "compliance_eval.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_raii.hpp"
#include "policy_dispatch.hpp"
#include "scope_yaml.hpp"
#include "store_errors.hpp"
#include "utf8_sanitize.hpp"
#include "yaml_scan.hpp"

#include <yuzu/server/auth_types.hpp>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iterator>
#include <random>
#include <unordered_map>
#include <unordered_set>

namespace yuzu::server {

// ── Helpers ──────────────────────────────────────────────────────────────────

namespace {

constexpr const char* kStoreName = "policy_store";
constexpr auto kAcquireTimeout = std::chrono::milliseconds(3000);
// One wall-clock budget PER CALL of set_agents_error_status (every chunk and every retry of that
// call; a tick can make several calls, one per policy and phase). No new attempt starts once it is
// spent; an attempt already started runs on for at most the pool wait (kAcquireTimeout) plus the
// statement timeout. The writer runs on policy_eval_thread_ (joined at shutdown) AND on HTTP worker
// threads (an operator's /evaluate or /remediate), where one call can outlast the listener's 15 s
// stop grace. `should_stop` (shutdown) ends a call's RETRIES early; each chunk's first attempt still
// runs while the budget lasts, so shutdown alone does not leave a tail holding a stale verdict.
constexpr auto kErrorVerdictBudget = std::chrono::seconds(30);
constexpr auto kClaimTimeout = std::chrono::milliseconds(5000);
constexpr int64_t kStalenessTtl = 24 * 3600; // fleet-compliance freshness window
constexpr int kMaxFixAttempts = 3;

int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<int64_t>(std::strtoll(s, nullptr, 10));
}

bool to_bool(const char* s) { return s != nullptr && s[0] == 't'; }

std::string text_col(PGresult* res, int row, int col) {
    if (PQgetisnull(res, row, col))
        return {};
    return std::string(PQgetvalue(res, row, col));
}

// Mirrors DeploymentRunStore's identically-named helpers — bind a
// vector<string> as a text[] literal (pg::to_text_array wants string_views),
// and collect a RETURNING-column result back into a vector<string>.
std::vector<std::string_view> as_views(const std::vector<std::string>& v) {
    std::vector<std::string_view> out;
    out.reserve(v.size());
    for (const auto& s : v)
        out.emplace_back(s);
    return out;
}

std::vector<std::string> returned_ids(const pg::PgResult& res) {
    std::vector<std::string> out;
    if (res.status() != PGRES_TUPLES_OK)
        return out;
    out.reserve(static_cast<size_t>(PQntuples(res.get())));
    for (int i = 0; i < PQntuples(res.get()); ++i)
        out.push_back(text_col(res.get(), i, 0));
    return out;
}

bool is_fk_violation(const pg::PgResult& res) {
    const char* sqlstate = res.get() ? PQresultErrorField(res.get(), PG_DIAG_SQLSTATE) : nullptr;
    return sqlstate != nullptr && std::string_view(sqlstate) == "23503";
}

// PG bind text must not carry a raw NUL — an agent-influenced field
// (check_result is built from an agent's plugin output) could otherwise hit
// a truncation error mid-insert. Mirrors AuditStore's PG-local wrapper.
std::string sanitize_pg_text(std::string_view s) {
    std::string out = sanitize_utf8_strict(s);
    std::size_t pos = 0;
    while ((pos = out.find('\0', pos)) != std::string::npos) {
        out.replace(pos, 1, "\xEF\xBF\xBD");
        pos += 3;
    }
    return out;
}

using yaml_scan::extract_yaml_list;
using yaml_scan::extract_yaml_mapping;
using yaml_scan::extract_yaml_section;
using yaml_scan::extract_yaml_value;

// ── Column lists + row readers ───────────────────────────────────────────────

constexpr const char* kFragmentCols =
    "id, name, description, yaml_source, check_instruction, check_compliance, "
    "check_parameters, fix_instruction, fix_parameters, post_check_instruction, "
    "post_check_compliance, post_check_parameters, created_at, updated_at, instruction_pairs, "
    "approved_by, approved_at";

PolicyFragment read_fragment(PGresult* res, int row) {
    PolicyFragment f;
    int c = 0;
    f.id = text_col(res, row, c++);
    f.name = text_col(res, row, c++);
    f.description = text_col(res, row, c++);
    f.yaml_source = text_col(res, row, c++);
    f.check_instruction = text_col(res, row, c++);
    f.check_compliance = text_col(res, row, c++);
    f.check_parameters = text_col(res, row, c++);
    f.fix_instruction = text_col(res, row, c++);
    f.fix_parameters = text_col(res, row, c++);
    f.post_check_instruction = text_col(res, row, c++);
    f.post_check_compliance = text_col(res, row, c++);
    f.post_check_parameters = text_col(res, row, c++);
    f.created_at = to_i64(PQgetvalue(res, row, c++));
    f.updated_at = to_i64(PQgetvalue(res, row, c++));
    f.instruction_pairs = text_col(res, row, c++);
    f.approved_by = text_col(res, row, c++);
    f.approved_at = to_i64(PQgetvalue(res, row, c++));
    return f;
}

constexpr const char* kPolicyCols = "id, name, description, yaml_source, fragment_id, "
                                    "scope_expression, enabled, created_at, updated_at";

Policy read_policy_row(PGresult* res, int row) {
    Policy p;
    int c = 0;
    p.id = text_col(res, row, c++);
    p.name = text_col(res, row, c++);
    p.description = text_col(res, row, c++);
    p.yaml_source = text_col(res, row, c++);
    p.fragment_id = text_col(res, row, c++);
    p.scope_expression = text_col(res, row, c++);
    p.enabled = to_bool(PQgetvalue(res, row, c++));
    p.created_at = to_i64(PQgetvalue(res, row, c++));
    p.updated_at = to_i64(PQgetvalue(res, row, c++));
    return p;
}

constexpr const char* kAgentStatusCols =
    "policy_id, agent_id, status, last_check_at, last_fix_at, check_result";

PolicyAgentStatus read_agent_status(PGresult* res, int row) {
    PolicyAgentStatus s;
    int c = 0;
    s.policy_id = text_col(res, row, c++);
    s.agent_id = text_col(res, row, c++);
    s.status = text_col(res, row, c++);
    s.last_check_at = to_i64(PQgetvalue(res, row, c++));
    s.last_fix_at = to_i64(PQgetvalue(res, row, c++));
    s.check_result = text_col(res, row, c++);
    return s;
}

// Loads a policy's inputs/triggers/management-groups on the SAME connection
// (shared by the public get_policy()/query_policies() lease and
// claim_due_policies()'s in-transaction conn). Returns false if ANY detail
// query fails — these reads feed dispatch/remediation targeting decisions,
// so a partial load must never be indistinguishable from a genuinely
// detail-less policy (adversarial review, 2026-08-24: previously silently
// left the affected vector empty and returned success regardless).
bool load_policy_details(PGconn* conn, Policy& p) {
    pg::PgResult inputs = pg::exec_params(
        conn, "SELECT key, value FROM policy_store.policy_inputs WHERE policy_id = $1",
        std::vector<std::string>{p.id});
    if (inputs.status() != PGRES_TUPLES_OK)
        return false;
    for (int i = 0; i < PQntuples(inputs.get()); ++i) {
        PolicyInput inp;
        inp.policy_id = p.id;
        inp.key = text_col(inputs.get(), i, 0);
        inp.value = text_col(inputs.get(), i, 1);
        p.inputs.push_back(std::move(inp));
    }
    pg::PgResult triggers = pg::exec_params(
        conn,
        "SELECT id, trigger_type, config_json FROM policy_store.policy_triggers "
        "WHERE policy_id = $1",
        std::vector<std::string>{p.id});
    if (triggers.status() != PGRES_TUPLES_OK)
        return false;
    for (int i = 0; i < PQntuples(triggers.get()); ++i) {
        PolicyTrigger t;
        t.id = to_i64(PQgetvalue(triggers.get(), i, 0));
        t.policy_id = p.id;
        t.trigger_type = text_col(triggers.get(), i, 1);
        t.config_json = text_col(triggers.get(), i, 2);
        p.triggers.push_back(std::move(t));
    }
    pg::PgResult groups = pg::exec_params(
        conn, "SELECT group_id FROM policy_store.policy_groups WHERE policy_id = $1",
        std::vector<std::string>{p.id});
    if (groups.status() != PGRES_TUPLES_OK)
        return false;
    for (int i = 0; i < PQntuples(groups.get()); ++i)
        p.management_groups.push_back(text_col(groups.get(), i, 0));
    return true;
}

// Distinguishes "not found" (nullopt, success) from a DB error (unexpected)
// at BOTH the top-level policies query and the detail-table loads — a
// caller must never see a present-but-partial Policy on a detail-query
// failure (adversarial review, 2026-08-24: the top-level query already had
// this distinction; the detail loader silently swallowed its own failures
// and this function returned a plain optional that erased even the
// top-level distinction on the way out through get_policy()).
std::expected<std::optional<Policy>, PolicyReadError> read_policy_by_id(PGconn* conn,
                                                                        const std::string& id) {
    std::string sql = std::string("SELECT ") + kPolicyCols +
                      " FROM policy_store.policies WHERE id = $1";
    pg::PgResult res = pg::exec_params(conn, sql.c_str(), std::vector<std::string>{id});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(PolicyReadError::kDegraded);
    if (PQntuples(res.get()) == 0)
        return std::optional<Policy>{std::nullopt};
    Policy p = read_policy_row(res.get(), 0);
    if (!load_policy_details(conn, p))
        return std::unexpected(PolicyReadError::kDegraded);
    return std::optional<Policy>{std::move(p)};
}

/// Moved from policy_evaluator.cpp (ADR-0056): due-ness is now fully internal
/// to the store, so nothing outside claim_due_policies needs this anymore.
int64_t interval_from_config_json(const std::string& config_json, int64_t default_seconds) {
    if (config_json.empty())
        return default_seconds;
    auto cfg = nlohmann::json::parse(config_json, nullptr, false);
    if (cfg.is_discarded() || !cfg.is_object() || !cfg.contains("interval_seconds"))
        return default_seconds;
    const auto& v = cfg["interval_seconds"];
    if (v.is_number())
        return v.get<int64_t>();
    if (v.is_string()) {
        try {
            return std::stoll(v.get<std::string>());
        } catch (...) {
        }
    }
    return default_seconds;
}

// ── Migrations ───────────────────────────────────────────────────────────────

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for the
    // migration transaction. Runtime statements below schema-qualify
    // explicitly. PG v1 == SQLite v1 + the ALTER-wart (G4-UHP-POL-003) folded
    // straight in — fix_attempt_count was never a separate migration step.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         "CREATE TABLE policy_fragments ("
         "  id                     TEXT PRIMARY KEY,"
         "  name                   TEXT NOT NULL,"
         "  description            TEXT NOT NULL DEFAULT '',"
         "  yaml_source            TEXT NOT NULL,"
         "  check_instruction      TEXT,"
         "  check_compliance       TEXT,"
         "  check_parameters       TEXT NOT NULL DEFAULT '{}',"
         "  fix_instruction        TEXT,"
         "  fix_parameters         TEXT NOT NULL DEFAULT '{}',"
         "  post_check_instruction TEXT,"
         "  post_check_compliance  TEXT,"
         "  post_check_parameters  TEXT NOT NULL DEFAULT '{}',"
         "  created_at             BIGINT NOT NULL DEFAULT 0,"
         "  updated_at             BIGINT NOT NULL DEFAULT 0"
         ");"
         "CREATE TABLE policies ("
         "  id               TEXT PRIMARY KEY,"
         "  name             TEXT NOT NULL,"
         "  description      TEXT NOT NULL DEFAULT '',"
         "  yaml_source      TEXT NOT NULL,"
         "  fragment_id      TEXT NOT NULL REFERENCES policy_fragments(id),"
         "  scope_expression TEXT,"
         "  enabled          BOOLEAN NOT NULL DEFAULT TRUE,"
         "  created_at       BIGINT NOT NULL DEFAULT 0,"
         "  updated_at       BIGINT NOT NULL DEFAULT 0"
         ");"
         "CREATE INDEX idx_policies_fragment ON policies(fragment_id);"
         "CREATE INDEX idx_policies_enabled ON policies(enabled);"
         "CREATE TABLE policy_inputs ("
         "  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,"
         "  key       TEXT NOT NULL,"
         "  value     TEXT NOT NULL,"
         "  PRIMARY KEY (policy_id, key)"
         ");"
         "CREATE TABLE policy_triggers ("
         "  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  policy_id    TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,"
         "  trigger_type TEXT NOT NULL,"
         "  config_json  TEXT NOT NULL DEFAULT '{}'"
         ");"
         "CREATE INDEX idx_policy_triggers_policy ON policy_triggers(policy_id);"
         "CREATE TABLE policy_groups ("
         "  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,"
         "  group_id  TEXT NOT NULL,"
         "  PRIMARY KEY (policy_id, group_id)"
         ");"
         // policy_status gains a real FK (SQLite had none — delete_policy hand-
         // wrote a second DELETE whose failure was silently swallowed; the
         // cascade now makes that cleanup declarative and unconditional).
         "CREATE TABLE policy_status ("
         "  policy_id         TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,"
         "  agent_id          TEXT NOT NULL,"
         "  status            TEXT NOT NULL DEFAULT 'unknown',"
         "  last_check_at     BIGINT NOT NULL DEFAULT 0,"
         "  last_fix_at       BIGINT NOT NULL DEFAULT 0,"
         "  check_result      TEXT NOT NULL DEFAULT '',"
         "  fix_attempt_count INTEGER NOT NULL DEFAULT 0,"
         "  PRIMARY KEY (policy_id, agent_id)"
         ");"
         "CREATE INDEX idx_policy_status_status ON policy_status(status);"
         // New, operational only (ADR-0056) — never backfilled, never read
         // outside claim_due_policies.
         "CREATE TABLE policy_dispatch_state ("
         "  policy_id          TEXT PRIMARY KEY REFERENCES policies(id) ON DELETE CASCADE,"
         "  last_dispatched_at BIGINT NOT NULL DEFAULT 0"
         ");"},
        // HA WS-3 3.4: durable per-(policy,agent) remediation claim, closing
        // the gap left by the evaluator's old process-local `remediating_`
        // guard under active-active HA (two replicas each independently
        // dispatching the same fix and each incrementing fix_attempt_count —
        // a real double-fire, not an idempotent race). 0 = unclaimed; a
        // non-zero value is the claiming replica's epoch-seconds `now()` at
        // claim time, aged out by `claim_remediation`'s own WHERE guard
        // (never a separate reaper — see that method's doc comment).
        {2, "ALTER TABLE policy_status ADD COLUMN remediation_claim_at BIGINT NOT NULL DEFAULT 0;"},
        // HA WS-3 3.4 (review B3): the per-(policy,agent) claim's owner/occurrence
        // token. Minted per claim CALL from remediation_claim_seq; fences
        // release and remediation-owned status writes against ABA (a stale
        // holder releasing/overwriting a row a sibling has reclaimed). DEFAULT 0
        // is the "no claim / pre-v3 row" sentinel — a value nextval never mints,
        // so an old binary's rows are one-directionally distinguishable.
        {3, "ALTER TABLE policy_status ADD COLUMN remediation_claim_gen BIGINT NOT NULL DEFAULT 0;"},
        {4, "CREATE SEQUENCE IF NOT EXISTS remediation_claim_seq;"},
        // v5 (Echo rename, upgrade window): a guard fragment names its check / fix / post-check
        // instructions by id (policy_evaluator resolves them with get_definition and dispatches
        // nothing on an unknown id), so they follow the renamed definition ids. Idempotent.
        {5,
         "UPDATE policy_fragments SET "
         "  check_instruction = replace(check_instruction, 'crossplatform.tar.', 'crossplatform.echo.'),"
         "  fix_instruction = replace(fix_instruction, 'crossplatform.tar.', 'crossplatform.echo.'),"
         "  post_check_instruction = replace(post_check_instruction, "
         "    'crossplatform.tar.', 'crossplatform.echo.'),"
         "  yaml_source = replace(yaml_source, 'crossplatform.tar.', 'crossplatform.echo.') "
         "WHERE check_instruction LIKE 'crossplatform.tar.%' "
         "   OR fix_instruction LIKE 'crossplatform.tar.%' "
         "   OR post_check_instruction LIKE 'crossplatform.tar.%' "
         "   OR yaml_source LIKE '%crossplatform.tar.%';"},
        // v6 (WP06 F4): the authorised (plugin, action) of each fragment instruction, stored with
        // the fragment as a JSON object ('' for a fragment with no snapshot, or one that names no
        // instruction), and who approved that snapshot and when (comp-2: the principal whose
        // authorisation it records, '' and 0 with no snapshot). Idempotent (IF NOT EXISTS). Rows
        // without a snapshot keep '' and are never backfilled: a backfill would authorise
        // whatever each id resolves to today, in nobody's name.
        {6, "ALTER TABLE policy_fragments "
            "ADD COLUMN IF NOT EXISTS instruction_pairs TEXT NOT NULL DEFAULT '', "
            "ADD COLUMN IF NOT EXISTS approved_by TEXT NOT NULL DEFAULT '', "
            "ADD COLUMN IF NOT EXISTS approved_at BIGINT NOT NULL DEFAULT 0;"},
    };
    return kMigrations;
}

} // namespace

// ── Construction ─────────────────────────────────────────────────────────────

PolicyStore::PolicyStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire(); // unbounded — construction-only (ADR-0012 §2a)
    if (!lease) {
        spdlog::error("PolicyStore: no database connection at construction ({}) — "
                      "policy engine persistence disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("PolicyStore: schema migration failed — policy engine persistence disabled");
        return;
    }
    open_ = true;
    spdlog::info("PolicyStore: opened on Postgres (schema {})", kStoreName);
}

namespace {
/// Explicit ids (`metadata.id` in the YAML) end up in page links and `/api/policies/<id>`
/// paths. Bound them to the same charset instruction definition ids use
/// (`InstructionStore`: letters, digits, '.', '_', '-', max 128) and refuse a dot-only
/// id, which browsers collapse as a path segment. Store-generated ids are hex and
/// always pass. Applies to NEW records only: an id that predates this check is
/// rendered safely (percent-encoded, no actions when dot-only), never rejected.
std::optional<std::string> explicit_id_error(const std::string& id, const char* what) {
    if (id.empty())
        return std::nullopt;
    if (id.size() > 128)
        return std::string(what) + " id too long (max 128 characters)";
    bool all_dots = true;
    for (const char c : id) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok)
            return std::string(what) + " id may only contain letters, digits, '.', '_', and '-'";
        if (c != '.')
            all_dots = false;
    }
    if (all_dots)
        return std::string(what) + " id must not consist only of dots";
    return std::nullopt;
}
} // namespace

std::string PolicyStore::generate_id() {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    std::uniform_int_distribution<uint64_t> dist;
    auto hi = dist(rng);
    auto lo = dist(rng);
    char buf[33];
    std::snprintf(buf, sizeof(buf), "%016llx%016llx", static_cast<unsigned long long>(hi),
                 static_cast<unsigned long long>(lo));
    return std::string(buf, 32);
}

std::string PolicyStore::peek_fragment_name(const std::string& yaml_source) {
    auto display = extract_yaml_value(yaml_source, "displayName");
    if (!display.empty())
        return display;
    auto name = extract_yaml_value(yaml_source, "name");
    if (!name.empty())
        return name;
    return extract_yaml_value(yaml_source, "id");
}

std::string PolicyStore::peek_fragment_id(const std::string& yaml_source) {
    return extract_yaml_value(yaml_source, "id");
}

std::string PolicyStore::peek_policy_fragment(const std::string& yaml_source) {
    return extract_yaml_value(yaml_source, "fragment");
}

std::vector<PolicyStore::PeekedInstruction>
PolicyStore::peek_fragment_instructions(const std::string& yaml_source) {
    std::vector<PeekedInstruction> out;
    // The same section paths `create_fragment` reads, so the two cannot disagree on which
    // instructions a fragment names.
    struct Section {
        const char* role;
        const char* path;
    };
    for (const Section s : {Section{"check", "spec.check"}, Section{"fix", "spec.fix"},
                            Section{"postCheck", "spec.postCheck"}}) {
        auto id = extract_yaml_value(extract_yaml_section(yaml_source, s.path), "instruction");
        if (!id.empty())
            out.push_back({s.role, std::move(id)});
    }
    return out;
}

namespace {

/// WP06 F4 (D8): the rule a snapshot must satisfy for a fragment, shared by `create_fragment` and
/// `reapprove_fragment` so the two cannot disagree. It must cover EVERY instruction the YAML names,
/// as an object with a NON-EMPTY `plugin` and `action` string each (an empty one records no pair a
/// dispatch could compare, so it fails closed even if a caller skipped the route's own check). The
/// named ids are derived HERE from the YAML, never taken from the caller, so no storing path can
/// persist an instruction nobody was authorised for, and a joined "plugin.action" string
/// (ambiguous: both parts may contain '.') is refused. A fragment that names no instruction needs
/// no snapshot. `nullopt` = acceptable.
std::optional<std::string> snapshot_coverage_error(const std::string& yaml_source,
                                                   const std::string& instruction_pairs) {
    const auto named = PolicyStore::peek_fragment_instructions(yaml_source);
    if (named.empty())
        return std::nullopt;
    const auto pairs = nlohmann::json::parse(instruction_pairs, nullptr, false);
    if (!pairs.is_object())
        return "fragment instructions were not authorized (no authorization snapshot)";
    for (const auto& n : named) {
        const auto it = pairs.find(n.id);
        const bool two_fields = it != pairs.end() && it->is_object() && it->contains("plugin") &&
                                it->at("plugin").is_string() && it->contains("action") &&
                                it->at("action").is_string() &&
                                !it->at("plugin").get_ref<const std::string&>().empty() &&
                                !it->at("action").get_ref<const std::string&>().empty();
        if (!two_fields)
            return "fragment " + n.role + " instruction '" + n.id + "' was not authorized";
    }
    return std::nullopt;
}

} // namespace

// ── Fragment CRUD ────────────────────────────────────────────────────────────

std::expected<std::string, std::string>
PolicyStore::create_fragment(const std::string& yaml_source, const std::string& instruction_pairs,
                             const std::string& approved_by) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (yaml_source.empty())
        return std::unexpected("yaml_source is required");
    if (yaml_source.size() > 1048576)
        return std::unexpected("YAML too large (max 1MB)");

    auto kind = extract_yaml_value(yaml_source, "kind");
    if (kind != "PolicyFragment")
        return std::unexpected(kind_mismatch_error(
            "PolicyFragment", kind,
            "  apiVersion: yuzu.io/v1alpha1\n"
            "  kind: PolicyFragment\n"
            "  metadata:\n"
            "    name: my-fragment\n"
            "  spec:\n"
            "    check:\n"
            "      plugin: <plugin>\n"
            "      action: <action>\n"
            "      compliance: <CEL expression>\n",
            "docs/user-manual/policy-engine.md"));

    // WP06 F4 (D8): the snapshot must cover EVERY instruction the YAML names (see
    // snapshot_coverage_error). A fragment that names no instruction needs no snapshot.
    if (auto err = snapshot_coverage_error(yaml_source, instruction_pairs))
        return std::unexpected(*err);
    // comp-2: a snapshot is always stored in someone's name.
    if (!instruction_pairs.empty() && approved_by.empty())
        return std::unexpected("the approver of the instruction snapshot is required");
    const std::string approver = instruction_pairs.empty() ? std::string{} : sanitize_pg_text(approved_by);

    auto id_val = extract_yaml_value(yaml_source, "id");
    if (auto err = explicit_id_error(id_val, "fragment"))
        return std::unexpected(*err);
    auto id = id_val.empty() ? generate_id() : id_val;
    auto name = extract_yaml_value(yaml_source, "displayName");
    if (name.empty())
        name = extract_yaml_value(yaml_source, "name");
    if (name.empty())
        name = id;
    auto description = extract_yaml_value(yaml_source, "description");

    auto check_section = extract_yaml_section(yaml_source, "spec.check");
    auto check_instruction = extract_yaml_value(check_section, "instruction");
    auto check_compliance = extract_yaml_value(check_section, "compliance");
    auto check_params_map = extract_yaml_mapping(check_section, "parameters");
    nlohmann::json check_params_json = nlohmann::json::object();
    for (const auto& [k, v] : check_params_map)
        check_params_json[k] = v;

    auto fix_section = extract_yaml_section(yaml_source, "spec.fix");
    auto fix_instruction = extract_yaml_value(fix_section, "instruction");
    auto fix_params_map = extract_yaml_mapping(fix_section, "parameters");
    nlohmann::json fix_params_json = nlohmann::json::object();
    for (const auto& [k, v] : fix_params_map)
        fix_params_json[k] = v;

    auto post_section = extract_yaml_section(yaml_source, "spec.postCheck");
    auto post_instruction = extract_yaml_value(post_section, "instruction");
    auto post_compliance = extract_yaml_value(post_section, "compliance");
    auto post_params_map = extract_yaml_mapping(post_section, "parameters");
    nlohmann::json post_params_json = nlohmann::json::object();
    for (const auto& [k, v] : post_params_map)
        post_params_json[k] = v;
    // sg10 / UP-1: a parameter key the agent would truncate (control byte, NUL, invalid UTF-8) or a
    // NUL value is refused at creation, never stored (the same rule every ingress applies).
    for (const auto* m : {&check_params_json, &fix_params_json, &post_params_json}) {
        if (const auto bad = yuzu::server::check_params_key_shape(*m))
            return std::unexpected(std::string(bad->reason) + ": " + bad->message);
    }

    if (!check_compliance.empty()) {
        check_compliance = cel::migrate_expression(check_compliance);
        auto err = validate_compliance_expression(check_compliance);
        if (!err.empty())
            return std::unexpected("invalid check compliance expression: " + err);
    }
    if (!post_compliance.empty()) {
        post_compliance = cel::migrate_expression(post_compliance);
        auto err = validate_compliance_expression(post_compliance);
        if (!err.empty())
            return std::unexpected("invalid postCheck compliance expression: " + err);
    }

    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    // #396: duplicate-name pre-check. NOT unique-constraint-enforced (no
    // UNIQUE(name) — see the header note on write-once tables; adding one
    // now would need backfill to tolerate legacy duplicate names, out of
    // scope here). A concurrent create on two replicas racing the identical
    // name is a narrow, accepted residual — same class as the evaluator's
    // manual-remediate residual in ADR-0056.
    pg::PgResult exists = pg::exec_params(
        lease.get(), "SELECT EXISTS(SELECT 1 FROM policy_store.policy_fragments WHERE name = $1)",
        std::vector<std::string>{name});
    if (exists.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: duplicate-name check failed: {}", PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "internal: duplicate-name check failed");
    }
    if (to_bool(PQgetvalue(exists.get(), 0, 0)))
        return std::unexpected(std::string(kConflictPrefix) + " policy fragment named '" + name +
                               "' already exists");

    auto now = now_epoch();
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO policy_store.policy_fragments "
        "(id, name, description, yaml_source, check_instruction, check_compliance, "
        " check_parameters, fix_instruction, fix_parameters, post_check_instruction, "
        " post_check_compliance, post_check_parameters, created_at, updated_at, "
        " instruction_pairs, approved_by, approved_at) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id",
        std::vector<std::string>{id, name, description, yaml_source, check_instruction,
                                 check_compliance, check_params_json.dump(), fix_instruction,
                                 fix_params_json.dump(), post_instruction, post_compliance,
                                 post_params_json.dump(), std::to_string(now),
                                 std::to_string(now), instruction_pairs, approver,
                                 std::to_string(instruction_pairs.empty() ? 0 : now)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0) {
        spdlog::error("PolicyStore: insert failed in create_fragment: {}",
                      PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to create fragment");
    }

    spdlog::info("PolicyStore: created fragment '{}' ({})", name, id);
    return id;
}

std::expected<PolicyStore::ReapproveOutcome, std::string>
PolicyStore::reapprove_fragment(const std::string& fragment_id, const std::string& expected_pairs,
                                const std::string& new_pairs, const std::string& approved_by) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (fragment_id.empty())
        return std::unexpected("fragment id is required");

    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    // Read the fragment's YAML and its CURRENT snapshot. The YAML is write-once, so the ids it names
    // cannot change under us; the snapshot can, which is what the compare-and-set below is for.
    pg::PgResult cur = pg::exec_params(
        lease.get(),
        "SELECT yaml_source, instruction_pairs FROM policy_store.policy_fragments WHERE id = $1",
        std::vector<std::string>{fragment_id});
    if (cur.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: read failed in reapprove_fragment: {}", PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to read fragment");
    }
    if (PQntuples(cur.get()) == 0)
        return ReapproveOutcome::NotFound;
    const std::string yaml_source = PQgetvalue(cur.get(), 0, 0);
    const std::string stored = PQgetvalue(cur.get(), 0, 1);

    // A fragment that names no instruction has nothing to approve and never holds a snapshot.
    if (peek_fragment_instructions(yaml_source).empty())
        return ReapproveOutcome::Unchanged;
    // The same rule creation applies, so a snapshot can never be stored here that create would refuse.
    if (auto err = snapshot_coverage_error(yaml_source, new_pairs))
        return std::unexpected(*err);
    // comp-2: an approval is always stored in someone's name.
    if (approved_by.empty())
        return std::unexpected("the approver of the instruction snapshot is required");

    // Equal is a no-op, however the keys are ordered (compared as JSON, not as text).
    const auto stored_json = nlohmann::json::parse(stored, nullptr, false);
    const auto new_json = nlohmann::json::parse(new_pairs, nullptr, false);
    if (!stored_json.is_discarded() && stored_json == new_json)
        return ReapproveOutcome::Unchanged;
    // Someone re-approved after the caller read: do not overwrite what they approved.
    if (stored != expected_pairs)
        return ReapproveOutcome::Stale;

    if (reapprove_before_write_hook_for_test_)
        reapprove_before_write_hook_for_test_();
    // Compare-and-set. Only the snapshot, its approver and approval time, and `updated_at` change:
    // the YAML and every parsed column are left exactly as created.
    pg::PgResult upd = pg::exec_params(
        lease.get(),
        "UPDATE policy_store.policy_fragments SET instruction_pairs = $3, updated_at = $4, "
        "approved_by = $5, approved_at = $4 "
        "WHERE id = $1 AND instruction_pairs = $2 RETURNING id",
        std::vector<std::string>{fragment_id, expected_pairs, new_pairs, std::to_string(now_epoch()),
                                 sanitize_pg_text(approved_by)});
    if (upd.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: update failed in reapprove_fragment: {}",
                      PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to re-approve fragment");
    }
    if (PQntuples(upd.get()) == 0)
        return ReapproveOutcome::Stale; // changed (or deleted) between the read and the write
    spdlog::info("PolicyStore: re-approved fragment {}", fragment_id);
    return ReapproveOutcome::Updated;
}

std::expected<std::vector<PolicyFragment>, PolicyReadError>
PolicyStore::query_fragments(const FragmentQuery& q) const {
    if (!open_) {
        spdlog::warn("PolicyStore::query_fragments: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::query_fragments: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::string sql = std::string("SELECT ") + kFragmentCols +
                      " FROM policy_store.policy_fragments WHERE 1=1";
    std::vector<std::string> binds;
    if (!q.name_filter.empty()) {
        binds.push_back("%" + q.name_filter + "%");
        sql += " AND name LIKE $" + std::to_string(binds.size());
    }
    sql += " ORDER BY name ASC LIMIT $" + std::to_string(binds.size() + 1);
    binds.push_back(std::to_string(q.limit));

    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), binds);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::query_fragments: query failed: {}", PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::vector<PolicyFragment> results;
    results.reserve(static_cast<size_t>(PQntuples(res.get())));
    for (int i = 0; i < PQntuples(res.get()); ++i)
        results.push_back(read_fragment(res.get(), i));
    return results;
}

std::expected<std::optional<PolicyFragment>, PolicyReadError>
PolicyStore::get_fragment(const std::string& id) const {
    if (!open_) {
        spdlog::warn("PolicyStore::get_fragment: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::get_fragment: no connection in time ({})", pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::string sql =
        std::string("SELECT ") + kFragmentCols + " FROM policy_store.policy_fragments WHERE id = $1";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::get_fragment: query failed: {}", PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }
    if (PQntuples(res.get()) == 0)
        return std::optional<PolicyFragment>{std::nullopt};
    return std::optional<PolicyFragment>{read_fragment(res.get(), 0)};
}

std::expected<std::vector<std::string>, PolicyReadError>
PolicyStore::fragments_referencing_instruction(
    const std::string& instruction_id, int limit,
    const std::unordered_set<std::string>& exclude_ids) const {
    return fragments_referencing_instructions(std::vector<std::string>{instruction_id}, limit,
                                              exclude_ids);
}

std::expected<std::vector<std::string>, PolicyReadError>
PolicyStore::fragments_referencing_instructions(
    const std::vector<std::string>& instruction_ids, int limit,
    const std::unordered_set<std::string>& exclude_ids) const {
    if (!open_) {
        spdlog::warn("PolicyStore::fragments_referencing_instructions: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    if (instruction_ids.empty())
        return std::vector<std::string>{};
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::fragments_referencing_instructions: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }
    const std::vector<std::string_view> wanted(instruction_ids.begin(), instruction_ids.end());
    std::vector<std::string_view> excluded(exclude_ids.begin(), exclude_ids.end());
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT id FROM policy_store.policy_fragments WHERE (check_instruction = ANY($1::text[]) "
        "OR fix_instruction = ANY($1::text[]) OR post_check_instruction = ANY($1::text[])) "
        "AND NOT (id = ANY($3::text[])) ORDER BY id ASC LIMIT $2",
        std::vector<std::string>{pg::to_text_array(wanted), std::to_string(std::max(limit, 1)),
                                 pg::to_text_array(excluded)});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::fragments_referencing_instructions: query failed: {}",
                     PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }
    std::vector<std::string> ids;
    ids.reserve(static_cast<size_t>(PQntuples(res.get())));
    for (int i = 0; i < PQntuples(res.get()); ++i)
        ids.emplace_back(PQgetvalue(res.get(), i, 0));
    return ids;
}

std::expected<std::vector<FragmentUse>, PolicyReadError>
PolicyStore::policies_using_fragments(const std::vector<std::string>& fragment_ids,
                                      int per_fragment_limit) const {
    if (!open_) {
        spdlog::warn("PolicyStore::policies_using_fragments: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    if (fragment_ids.empty())
        return std::vector<FragmentUse>{};
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::policies_using_fragments: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }
    const std::vector<std::string_view> wanted(fragment_ids.begin(), fragment_ids.end());
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT fragment_id, id, name FROM (SELECT fragment_id, id, name, "
        "ROW_NUMBER() OVER (PARTITION BY fragment_id ORDER BY name ASC, id ASC) AS rn "
        "FROM policy_store.policies WHERE fragment_id = ANY($1::text[])) t "
        "WHERE rn <= $2 ORDER BY fragment_id ASC, rn ASC",
        std::vector<std::string>{pg::to_text_array(wanted),
                                 std::to_string(std::max(per_fragment_limit, 1))});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::policies_using_fragments: query failed: {}",
                     PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }
    std::vector<FragmentUse> uses;
    uses.reserve(static_cast<size_t>(PQntuples(res.get())));
    for (int i = 0; i < PQntuples(res.get()); ++i)
        uses.push_back({PQgetvalue(res.get(), i, 0), PQgetvalue(res.get(), i, 1),
                        PQgetvalue(res.get(), i, 2)});
    return uses;
}

bool PolicyStore::delete_fragment(const std::string& id) {
    if (!open_)
        return false;
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return false;

    pg::PgResult referenced = pg::exec_params(
        lease.get(), "SELECT EXISTS(SELECT 1 FROM policy_store.policies WHERE fragment_id = $1)",
        std::vector<std::string>{id});
    if (referenced.status() != PGRES_TUPLES_OK)
        return false;
    if (to_bool(PQgetvalue(referenced.get(), 0, 0))) {
        spdlog::warn("PolicyStore: cannot delete fragment {} — referenced by policies", id);
        return false;
    }

    pg::PgResult res = pg::exec_params(
        lease.get(), "DELETE FROM policy_store.policy_fragments WHERE id = $1 RETURNING id",
        std::vector<std::string>{id});
    return res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) > 0;
}

// ── Policy CRUD ──────────────────────────────────────────────────────────────

std::expected<std::string, std::string>
PolicyStore::create_policy(const std::string& yaml_source) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (yaml_source.empty())
        return std::unexpected("yaml_source is required");
    if (yaml_source.size() > 1048576)
        return std::unexpected("YAML too large (max 1MB)");

    auto kind = extract_yaml_value(yaml_source, "kind");
    if (kind != "Policy")
        return std::unexpected(kind_mismatch_error(
            "Policy", kind,
            "  apiVersion: yuzu.io/v1alpha1\n"
            "  kind: Policy\n"
            "  metadata:\n"
            "    name: my-policy\n"
            "  spec:\n"
            "    fragment: <fragment-name-or-id>\n"
            "    scope: <scope-expression>\n"
            "    triggers:\n"
            "      - type: interval\n"
            "        interval_seconds: 3600\n",
            "docs/user-manual/policy-engine.md"));

    auto id_val = extract_yaml_value(yaml_source, "id");
    if (auto err = explicit_id_error(id_val, "policy"))
        return std::unexpected(*err);
    auto id = id_val.empty() ? generate_id() : id_val;
    auto name = extract_yaml_value(yaml_source, "displayName");
    if (name.empty())
        name = extract_yaml_value(yaml_source, "name");
    if (name.empty())
        name = id;
    auto description = extract_yaml_value(yaml_source, "description");

    auto fragment_id = extract_yaml_value(yaml_source, "fragment");
    if (fragment_id.empty())
        return std::unexpected("spec.fragment is required");

    auto scope = extract_yaml_value(yaml_source, "scope");
    if (!scope.empty() && scope.front() == '{')
        return std::unexpected(
            "inline flow-mapping scope is not supported; use the block form "
            "(scope: <newline> indented selector:/fromResultSet:)");
    if (scope.find("from_result_set:") != std::string::npos)
        return std::unexpected(
            "spec.scope.fromResultSet is not yet supported for policies (follow-up "
            "PR-E2): a result set's 1h TTL does not match a continuously-evaluated "
            "policy. Use a selector or a scope expression.");
    if (scope.empty()) {
        auto sb = parse_scope_block(yaml_source);
        if (sb.has_from_result_set)
            return std::unexpected(
                "spec.scope.fromResultSet is not yet supported for policies (follow-up "
                "PR-E2): a result set's 1h TTL does not match a continuously-evaluated "
                "policy. Use a selector or a scope expression.");
        auto asn = extract_yaml_section(yaml_source, "spec.assignment");
        if (auto err = validate_scope_block(sb, extract_yaml_value(asn, "mode"),
                                            !extract_yaml_list(asn, "managementGroups").empty()))
            return std::unexpected(*err);
        scope = lower_scope_block(sb);
    }

    auto inputs_map = extract_yaml_mapping(yaml_source, "inputs");
    std::vector<PolicyInput> inputs;
    for (const auto& [k, v] : inputs_map) {
        PolicyInput inp;
        inp.policy_id = id;
        inp.key = k;
        inp.value = v;
        inputs.push_back(std::move(inp));
    }

    std::vector<PolicyTrigger> triggers;
    auto triggers_section = extract_yaml_section(yaml_source, "triggers");
    if (!triggers_section.empty()) {
        // Item boundaries: every `-` line at the column of the FIRST `-` line.
        // The first `-` is looked for on line starts only, never inside a
        // comment: a hyphen in `# re-check every 5-min` used to set the item
        // column, no item matched it, and the policy was stored with no
        // triggers (#2123 governance G4-TRIG-1). extract_yaml_section returns
        // the block LF-joined, so splitting on '\n' here is exact.
        std::vector<size_t> dash_positions;
        {
            size_t dash_indent = std::string::npos;
            size_t scan = 0;
            while (scan < triggers_section.size()) {
                auto nl = triggers_section.find('\n', scan);
                if (nl == std::string::npos)
                    nl = triggers_section.size();
                auto line = triggers_section.substr(scan, nl - scan);
                auto fc = line.find_first_not_of(" \t");
                if (fc != std::string::npos && line[fc] == '-') {
                    if (dash_indent == std::string::npos)
                        dash_indent = fc;
                    if (fc == dash_indent)
                        dash_positions.push_back(scan + fc);
                }
                scan = nl + 1;
            }
        }
        for (size_t di = 0; di < dash_positions.size(); ++di) {
            auto dash = dash_positions[di];
            size_t item_end =
                (di + 1 < dash_positions.size()) ? dash_positions[di + 1] : triggers_section.size();
            auto item_block = triggers_section.substr(dash + 2, item_end - dash - 2);

            PolicyTrigger t;
            t.policy_id = id;
            t.trigger_type = extract_yaml_value(item_block, "type");

            nlohmann::json config;
            auto interval = extract_yaml_value(item_block, "interval_seconds");
            if (!interval.empty()) {
                try {
                    config["interval_seconds"] = std::stoi(interval);
                } catch (...) {
                    config["interval_seconds"] = interval;
                }
            }
            auto path = extract_yaml_value(item_block, "path");
            if (!path.empty())
                config["path"] = path;
            auto event_source = extract_yaml_value(item_block, "event_source");
            if (!event_source.empty())
                config["event_source"] = event_source;
            auto event_id = extract_yaml_value(item_block, "event_id");
            if (!event_id.empty())
                config["event_id"] = event_id;
            auto expression = extract_yaml_value(item_block, "expression");
            if (!expression.empty())
                config["expression"] = expression;

            t.config_json = config.dump();
            if (!t.trigger_type.empty())
                triggers.push_back(std::move(t));
        }
    }

    auto groups = extract_yaml_list(yaml_source, "managementGroups");
    // A reference that cannot be a group id (a misspelling, or a list item
    // yaml_scan could not place) would match nobody, and a non-empty group list
    // replaces the scope at evaluation, so refuse it rather than store a policy
    // that silently targets zero devices (#2123 governance G4-UP-1 / G4-UP-2).
    if (auto err = validate_management_group_ids(groups))
        return std::unexpected(*err);
    auto now = now_epoch();

    // Whole write is one transaction (improvement over the SQLite original's
    // four independent autocommit statements — a mid-way failure here rolls
    // back cleanly instead of leaving a policy row with partial/missing
    // inputs/triggers/groups).
    std::string failure;
    const bool ok = pool_.with_txn_for(kAcquireTimeout, [&](PGconn* conn) -> bool {
        pg::PgResult exists = pg::exec_params(
            conn, "SELECT EXISTS(SELECT 1 FROM policy_store.policy_fragments WHERE id = $1)",
            std::vector<std::string>{fragment_id});
        if (exists.status() != PGRES_TUPLES_OK) {
            failure = std::string(kPolicyDbErrorPrefix) + "fragment-exists check failed";
            return false;
        }
        if (!to_bool(PQgetvalue(exists.get(), 0, 0))) {
            failure = "fragment '" + fragment_id + "' not found";
            return false;
        }

        pg::PgResult ins = pg::exec_params(
            conn,
            "INSERT INTO policy_store.policies "
            "(id, name, description, yaml_source, fragment_id, scope_expression, enabled, "
            " created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,TRUE,$7,$8) RETURNING id",
            std::vector<std::string>{id, name, description, yaml_source, fragment_id, scope,
                                     std::to_string(now), std::to_string(now)});
        if (ins.status() != PGRES_TUPLES_OK || PQntuples(ins.get()) == 0) {
            spdlog::error("PolicyStore: insert failed in create_policy: {}", PQerrorMessage(conn));
            failure = std::string(kPolicyDbErrorPrefix) + "failed to create policy";
            return false;
        }

        for (const auto& inp : inputs) {
            pg::PgResult r = pg::exec_params(
                conn, "INSERT INTO policy_store.policy_inputs (policy_id, key, value) VALUES ($1,$2,$3)",
                std::vector<std::string>{id, inp.key, inp.value});
            if (r.status() != PGRES_COMMAND_OK) {
                failure = std::string(kPolicyDbErrorPrefix) + "failed to store policy input";
                return false;
            }
        }
        for (const auto& t : triggers) {
            pg::PgResult r = pg::exec_params(
                conn,
                "INSERT INTO policy_store.policy_triggers (policy_id, trigger_type, config_json) "
                "VALUES ($1,$2,$3)",
                std::vector<std::string>{id, t.trigger_type, t.config_json});
            if (r.status() != PGRES_COMMAND_OK) {
                failure = std::string(kPolicyDbErrorPrefix) + "failed to store policy trigger";
                return false;
            }
        }
        for (const auto& gid : groups) {
            pg::PgResult r = pg::exec_params(
                conn, "INSERT INTO policy_store.policy_groups (policy_id, group_id) VALUES ($1,$2)",
                std::vector<std::string>{id, gid});
            if (r.status() != PGRES_COMMAND_OK) {
                failure = std::string(kPolicyDbErrorPrefix) + "failed to store policy group";
                return false;
            }
        }
        return true;
    });

    if (!ok)
        return std::unexpected(failure.empty() ? std::string(kPolicyDbErrorPrefix) +
                                                      "failed to create policy"
                                                : failure);

    spdlog::info("PolicyStore: created policy '{}' ({}) -> fragment '{}'", name, id, fragment_id);
    return id;
}

std::expected<std::vector<Policy>, PolicyReadError>
PolicyStore::query_policies(const PolicyQuery& q) const {
    if (!open_) {
        spdlog::warn("PolicyStore::query_policies: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::query_policies: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::string sql = std::string("SELECT ") + kPolicyCols + " FROM policy_store.policies WHERE 1=1";
    std::vector<std::string> binds;
    if (!q.name_filter.empty()) {
        binds.push_back("%" + q.name_filter + "%");
        sql += " AND name LIKE $" + std::to_string(binds.size());
    }
    if (!q.fragment_filter.empty()) {
        binds.push_back(q.fragment_filter);
        sql += " AND fragment_id = $" + std::to_string(binds.size());
    }
    if (q.enabled_only)
        sql += " AND enabled = TRUE";
    sql += " ORDER BY name ASC LIMIT $" + std::to_string(binds.size() + 1);
    binds.push_back(std::to_string(q.limit));

    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), binds);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::query_policies: query failed: {}", PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::vector<Policy> results;
    results.reserve(static_cast<size_t>(PQntuples(res.get())));
    for (int i = 0; i < PQntuples(res.get()); ++i) {
        Policy p = read_policy_row(res.get(), i);
        if (!load_policy_details(lease.get(), p)) {
            spdlog::warn("PolicyStore::query_policies: detail load failed for policy {}", p.id);
            return std::unexpected(PolicyReadError::kDegraded);
        }
        results.push_back(std::move(p));
    }
    return results;
}

std::expected<std::optional<Policy>, PolicyReadError>
PolicyStore::get_policy(const std::string& id) const {
    if (!open_) {
        spdlog::warn("PolicyStore::get_policy: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::get_policy: no connection in time ({})", pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }
    return read_policy_by_id(lease.get(), id);
}

std::expected<void, std::string> PolicyStore::enable_policy(const std::string& id) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE policy_store.policies SET enabled = TRUE, updated_at = $1 WHERE id = $2 "
        "RETURNING id",
        std::vector<std::string>{std::to_string(now_epoch()), id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: update failed in enable_policy: {}", PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to enable policy");
    }
    if (PQntuples(res.get()) == 0)
        return std::unexpected("policy not found");
    spdlog::info("PolicyStore: enabled policy {}", id);
    return {};
}

std::expected<void, std::string> PolicyStore::disable_policy(const std::string& id) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE policy_store.policies SET enabled = FALSE, updated_at = $1 WHERE id = $2 "
        "RETURNING id",
        std::vector<std::string>{std::to_string(now_epoch()), id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: update failed in disable_policy: {}",
                      PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to disable policy");
    }
    if (PQntuples(res.get()) == 0)
        return std::unexpected("policy not found");
    spdlog::info("PolicyStore: disabled policy {}", id);
    return {};
}

bool PolicyStore::delete_policy(const std::string& id) {
    if (!open_)
        return false;
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return false;

    // CASCADE now handles policy_inputs/policy_triggers/policy_groups/
    // policy_status/policy_dispatch_state — no manual second DELETE (the
    // SQLite original's hand-written policy_status cleanup, whose
    // prepare/step failure was silently swallowed, is gone).
    pg::PgResult res = pg::exec_params(
        lease.get(), "DELETE FROM policy_store.policies WHERE id = $1 RETURNING id",
        std::vector<std::string>{id});
    const bool deleted = res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) > 0;
    if (deleted)
        // The CASCADE above removes this policy's policy_status rows too —
        // the fleet-compliance aggregate must not keep counting them for up
        // to 60s (adversarial review, 2026-08-24: the other three
        // policy_status writers were fixed for this, this one was missed).
        invalidate_fleet_compliance_cache();
    return deleted;
}

// ── Compliance tracking ──────────────────────────────────────────────────────

std::expected<bool, std::string>
PolicyStore::update_agent_status(const std::string& policy_id, const std::string& agent_id,
                                 const std::string& status, const std::string& check_result,
                                 std::optional<int64_t> expected_gen) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (policy_id.empty() || agent_id.empty())
        return std::unexpected("policy_id and agent_id are required");
    if (status != "compliant" && status != "non_compliant" && status != "unknown" &&
        status != "fixing" && status != "error")
        return std::unexpected("invalid status: " + status);

    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    const std::string kMax = std::to_string(kMaxFixAttempts);
    // ADR-0056: the retry-cap check folds into the write itself (closing a
    // TOCTOU the SQLite original only avoided by accident, via a process-wide
    // mutex that no longer serializes calls arriving from different replicas).
    // `fix_attempt_count` on the RHS of each CASE is the row's value as of THIS
    // write's lock acquisition — concurrent writes on the same key serialize,
    // so the second sees the first's already-committed count.
    //
    // last_check_at / last_fix_at are authored from POSTGRES NOW() (review B2),
    // never a replica clock: the stranded-fixing sweep compares last_fix_at
    // against its own pg-NOW() cutoff, so a lagging replica can no longer
    // author a last_fix_at the sweep misreads as already-stale and un-fix a
    // live claim. NOW() is constant within one statement, so every EXTRACT
    // here is the same instant. last_fix_at on a 'fixing' write is that instant
    // (not 0), so a first-ever 'fixing' write for a never-checked pair is not
    // immediately swept as ancient before its FixWait grace runs.
    //
    // Two shapes, chosen by `expected_gen` (review B3):
    //  - FENCED (expected_gen set): a plain UPDATE guarded by
    //    remediation_claim_gen = $5. A stale claim-holder whose row a sibling
    //    reclaimed (bumping the gen) matches ZERO rows → benign no-op (returns
    //    false, counted by the caller), never a stomp. It must be an UPDATE,
    //    NOT the UPSERT — the UPSERT's INSERT branch is unconditional, so a
    //    fenced call against a vanished row would silently create a gen-0 row
    //    that the fence never checks.
    //  - UNFENCED (expected_gen unset): the ordinary detection write, which may
    //    be the FIRST-ever write for a pair, so it stays the UPSERT.
    std::string sql;
    if (expected_gen) {
        sql = "UPDATE policy_store.policy_status SET "
              "  status = CASE WHEN $3 = 'fixing' AND fix_attempt_count >= " + kMax +
              "                  THEN 'error' ELSE $3 END, "
              "  last_check_at = EXTRACT(EPOCH FROM NOW())::bigint, "
              "  check_result = $4, "
              "  last_fix_at = CASE WHEN $3 = 'fixing' AND fix_attempt_count < " + kMax +
              "                       THEN EXTRACT(EPOCH FROM NOW())::bigint ELSE last_fix_at END, "
              "  fix_attempt_count = CASE "
              "    WHEN $3 = 'fixing' AND fix_attempt_count < " + kMax +
              "      THEN fix_attempt_count + 1 "
              "    WHEN $3 = 'compliant' THEN 0 "
              "    ELSE fix_attempt_count END "
              "WHERE policy_id = $1 AND agent_id = $2 AND remediation_claim_gen = $5::bigint "
              "RETURNING policy_id";
    } else {
        sql = "INSERT INTO policy_store.policy_status "
              "(policy_id, agent_id, status, last_check_at, last_fix_at, check_result, "
              " fix_attempt_count) "
              "VALUES ($1,$2,$3,EXTRACT(EPOCH FROM NOW())::bigint,"
              "CASE WHEN $3 = 'fixing' THEN EXTRACT(EPOCH FROM NOW())::bigint ELSE 0::bigint END,"
              "$4,0) "
              "ON CONFLICT (policy_id, agent_id) DO UPDATE SET "
              "  status = CASE WHEN EXCLUDED.status = 'fixing' "
              "                  AND policy_status.fix_attempt_count >= " + kMax +
              " THEN 'error' ELSE EXCLUDED.status END, "
              "  last_check_at = EXCLUDED.last_check_at, "
              "  check_result = EXCLUDED.check_result, "
              "  last_fix_at = CASE WHEN EXCLUDED.status = 'fixing' "
              "                       AND policy_status.fix_attempt_count < " + kMax +
              " THEN EXCLUDED.last_check_at ELSE policy_status.last_fix_at END, "
              "  fix_attempt_count = CASE "
              "    WHEN EXCLUDED.status = 'fixing' AND policy_status.fix_attempt_count < " + kMax +
              "      THEN policy_status.fix_attempt_count + 1 "
              "    WHEN EXCLUDED.status = 'compliant' THEN 0 "
              "    ELSE policy_status.fix_attempt_count END "
              "RETURNING policy_id";
    }
    std::vector<std::string> params{policy_id, agent_id, status, sanitize_pg_text(check_result)};
    if (expected_gen)
        params.push_back(std::to_string(*expected_gen));

    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: write failed in update_agent_status: {}",
                      PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "failed to update compliance status");
    }
    const bool wrote = PQntuples(res.get()) > 0;
    if (expected_gen && !wrote) {
        // Benign fenced no-op: the caller's claim generation no longer owns
        // this row (a sibling reclaimed it, or it was released). Never an
        // error; the caller counts it so a MIS-THREADED gen (which would make
        // every remediation write silently vanish) is visible.
        spdlog::warn("PolicyStore: fenced status write for {}/{} (gen {}) matched no row — "
                     "the claim was reclaimed or released; skipped",
                     policy_id, agent_id, *expected_gen);
        return false;
    }
    if (!wrote) {
        // Unfenced UPSERT must always write a row.
        spdlog::error("PolicyStore: upsert wrote no row in update_agent_status: {}",
                      PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "failed to update compliance status");
    }
    invalidate_fleet_compliance_cache();
    return true;
}

std::expected<PolicyStore::ErrorVerdictResult, std::string>
PolicyStore::set_agents_error_status(const std::string& policy_id,
                                     const std::vector<std::string>& agent_ids,
                                     const std::string& check_result,
                                     std::optional<int64_t> expected_gen,
                                     const std::function<bool()>& should_stop) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (policy_id.empty())
        return std::unexpected("policy_id is required");
    // A fenced write needs a real claim generation: 0 would match every unclaimed row.
    if (expected_gen && *expected_gen == 0)
        return std::unexpected("expected_gen must be a real claim generation");

    ErrorVerdictResult out;
    // An id repeated across chunks would be counted once per chunk; write each id once.
    std::vector<std::string_view> unique_ids;
    unique_ids.reserve(agent_ids.size());
    {
        std::unordered_set<std::string_view> seen;
        for (const auto& id : agent_ids)
            if (!id.empty() && seen.insert(id).second)
                unique_ids.emplace_back(id);
    }
    out.requested = unique_ids.size();
    if (unique_ids.empty())
        return out;

    constexpr std::size_t kChunk = 1000;
    const std::string cr = sanitize_pg_text(check_result);
    // The pool validates a connection only when it is RETURNED, so after a Postgres restart every
    // warm connection can be dead: a CONNECTION-class failure is retried with a FRESH POOL LEASE, up
    // to one attempt per pooled connection plus one, so the dead ones are drained and a live one is
    // reached. A STATEMENT error (a timeout, a lock wait, a constraint) reuses the same healthy backend
    // and would fail the same way, so it is NOT retried. The whole call (all chunks, all retries) shares
    // one wall-clock budget, kErrorVerdictBudget: no new attempt starts after it, but an attempt already
    // started can run on (pool acquire plus statement_timeout), so a call can take about a minute.
    // A failed chunk does not stop the next one while the budget lasts (stopping at the first failure
    // would leave the tail holding its previous, possibly compliant, verdict for the whole interval);
    // chunks not reached once the budget is spent get no attempt and are counted as failed.
    const std::size_t max_attempts = pool_.size() + 1;
    const auto budget = budget_for_test_.value_or(
        std::chrono::duration_cast<std::chrono::milliseconds>(kErrorVerdictBudget));
    const auto deadline = std::chrono::steady_clock::now() + budget;

    // Fenced (a fix or verify error while the claim is held): a guarded UPDATE, never an INSERT, so a
    // sibling's reclaim is not overwritten and a vanished row is not created (the UPSERT's INSERT
    // branch is unconditional and would create a generation-0 row the fence never checks). The ids
    // are locked in one order (ORDER BY) so overlapping calls cannot deadlock (40P01).
    const std::string fenced_sql =
        "WITH matched AS ("
        "  SELECT agent_id FROM policy_store.policy_status "
        "  WHERE policy_id = $1 AND agent_id = ANY($2::text[]) "
        "    AND remediation_claim_gen = $4::bigint "
        "  ORDER BY agent_id FOR UPDATE) "
        "UPDATE policy_store.policy_status ps SET "
        "  status = 'error', last_check_at = EXTRACT(EPOCH FROM NOW())::bigint, "
        "  check_result = $3::text "
        "FROM matched m WHERE ps.policy_id = $1 AND ps.agent_id = m.agent_id "
        "RETURNING ps.agent_id";
    // Unfenced (a check error): the UPSERT, as update_agent_status(..., "error", ...) is, since the
    // first verdict for an agent may be its first row. `ORDER BY a` takes the row locks in one order.
    // The retry count and last_fix_at of an existing row are kept.
    //
    // UP-5: never over a FRESHER verdict. The decision this write records was taken when the call
    // started; a row whose last_check_at is later than that (a sibling replica wrote a verdict while
    // this call waited on retries) is left alone and counted `superseded`. The call's start is
    // expressed on the database clock as NOW() minus the whole seconds elapsed since it began
    // ($4, steady clock), so the server's wall clock never enters the comparison. Residual: the
    // bound is coarse. `$4` is floored whole seconds and the `::bigint` cast of NOW() rounds, so
    // the effective start can be up to about two seconds later than the real one, and a sibling
    // write in that margin can still be overwritten. A first attempt that ran after a wait for a
    // pool lease has `$4` > 0 too, so it is not exempt from the guard.
    const std::string unfenced_sql =
        "INSERT INTO policy_store.policy_status "
        "(policy_id, agent_id, status, last_check_at, last_fix_at, check_result, "
        " fix_attempt_count) "
        "SELECT DISTINCT $1::text, a, 'error', EXTRACT(EPOCH FROM NOW())::bigint, 0::bigint, "
        "                $3::text, 0 "
        "FROM unnest($2::text[]) AS a ORDER BY a "
        "ON CONFLICT (policy_id, agent_id) DO UPDATE SET "
        "  status = 'error', last_check_at = EXCLUDED.last_check_at, "
        "  check_result = EXCLUDED.check_result "
        "WHERE policy_store.policy_status.last_check_at <= "
        "      EXTRACT(EPOCH FROM NOW())::bigint - $4::bigint "
        "RETURNING agent_id";
    const auto call_start = std::chrono::steady_clock::now();

    bool logged_first_error = false;
    bool budget_exhausted = false;
    for (std::size_t i = 0, idx = 0; i < unique_ids.size(); i += kChunk, ++idx) {
        const auto e = std::min(unique_ids.size(), i + kChunk);
        const std::vector<std::string_view> chunk(unique_ids.begin() + static_cast<std::ptrdiff_t>(i),
                                                  unique_ids.begin() + static_cast<std::ptrdiff_t>(e));
        bool done = false;
        for (std::size_t attempt = 0; attempt < max_attempts && !done; ++attempt) {
            if (attempt > 0 && should_stop && should_stop())
                break;
            if (i > 0 || attempt > 0) { // the very first attempt of the call always runs
                if (std::chrono::steady_clock::now() >= deadline) {
                    budget_exhausted = true;
                    break;
                }
            }
            // UP-3: a pool that cannot lend a connection in time is BUSY, not broken: retrying on
            // a fresh lease cannot drain a dead connection out of it, and every further wait
            // competes with request handlers for the same pool. The chunk is failed (its ids are
            // reported unwritten), the wait is counted as a lease timeout, never as a retry, and
            // the next chunk still gets its attempt while the budget lasts.
            auto lease = pool_.try_acquire_for(kAcquireTimeout);
            if (!lease) {
                ++out.lease_timeouts;
                break;
            }
            if (attempt > 0)
                ++out.retries;
            if (chunk_fault_hook_for_test_ && chunk_fault_hook_for_test_(idx, attempt))
                continue; // simulated connection-class failure on this lease
            std::vector<std::string> params{policy_id, pg::to_text_array(chunk), cr};
            if (expected_gen)
                params.push_back(std::to_string(*expected_gen));
            else
                params.push_back(std::to_string(
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now() - call_start)
                        .count()));
            pg::PgResult res = pg::exec_params(
                lease.get(), expected_gen ? fenced_sql.c_str() : unfenced_sql.c_str(), params);
            if (res.status() != PGRES_TUPLES_OK) {
                const char* sqlstate = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
                const std::string state = sqlstate ? sqlstate : "";
                const bool connection_class =
                    PQstatus(lease.get()) != CONNECTION_OK || state.starts_with("08") ||
                    state == "57P01" || state == "57P02" || state == "57P03";
                const std::string msg = PQerrorMessage(lease.get());
                if (!logged_first_error) {
                    logged_first_error = true;
                    spdlog::error("PolicyStore: write failed in set_agents_error_status "
                                  "(chunk {}, attempt {}, sqlstate '{}'{}): {}",
                                  idx, attempt, state,
                                  connection_class ? ", connection-class"
                                                   : ", statement error, not retried",
                                  msg);
                } else {
                    spdlog::warn("PolicyStore: set_agents_error_status chunk {} attempt {} failed: {}",
                                 idx, attempt, msg);
                }
                if (!connection_class)
                    break; // a statement error repeats on the same healthy backend: do not retry
                continue;
            }
            const auto wrote = static_cast<std::size_t>(PQntuples(res.get()));
            out.written += wrote;
            if (expected_gen)
                out.fenced_out += chunk.size() - wrote; // the fence no longer owns them: not a failure
            else
                out.superseded += chunk.size() - wrote; // a fresher verdict stands: not a failure
            done = true;
        }
        if (!done) {
            out.failed += chunk.size();
            for (const auto id : chunk)
                out.failed_ids.emplace_back(id);
        }
    }
    if (out.failed > 0 || out.retries > 0)
        spdlog::warn("PolicyStore: set_agents_error_status for policy {}: {} row(s) written, {} id(s) "
                     "not written, {} retry attempt(s), {} pool lease timeout(s){}",
                     policy_id, out.written, out.failed, out.retries, out.lease_timeouts,
                     budget_exhausted ? ", call budget exhausted" : "");
    if (out.written > 0)
        invalidate_fleet_compliance_cache();
    return out;
}

std::expected<PolicyStore::MarkBlockedResult, std::string>
PolicyStore::mark_blocked(const std::string& policy_id, const std::vector<std::string>& agent_ids,
                          std::string_view phase, std::string_view plugin, std::string_view action,
                          std::string_view reason, std::optional<int64_t> expected_gen,
                          MarkBlockedProgress* progress,
                          std::optional<int64_t> unclaimed_stale_seconds) {
    if (progress)
        *progress = MarkBlockedProgress{};
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (policy_id.empty())
        return std::unexpected("policy_id is required");
    if (phase != "check" && phase != "fix" && phase != "verify")
        return std::unexpected("invalid phase");
    if (reason.empty())
        return std::unexpected("reason is required");
    // A fenced write needs a real claim generation: 0 would match every unclaimed row.
    if (expected_gen && *expected_gen == 0)
        return std::unexpected("expected_gen must be a real claim generation");
    if (expected_gen && unclaimed_stale_seconds)
        return std::unexpected("expected_gen and unclaimed_stale_seconds are exclusive");
    if (unclaimed_stale_seconds && *unclaimed_stale_seconds < 0)
        return std::unexpected("unclaimed_stale_seconds must not be negative");
    if (agent_ids.empty())
        return MarkBlockedResult{};

    // check_result carries the pair as two fields, and only when it is well formed. An
    // over-length or off-charset part is never stored (it would be author-chosen text that
    // authoring itself would have refused): the row records the seventh reason and null parts.
    nlohmann::json result = nlohmann::json::object();
    result["phase"] = std::string(phase);
    result["result"] = "blocked";
    if (dispatch_pair_well_formed(plugin, action)) {
        result["reason"] = std::string(reason);
        result["plugin"] = std::string(plugin);
        result["action"] = std::string(action);
    } else {
        result["reason"] = std::string(to_string(PolicyDispatchDenialReason::DispatchIdentifierInvalid));
        result["plugin"] = nullptr;
        result["action"] = nullptr;
    }
    const std::string check_result = sanitize_pg_text(result.dump());

    // Distinct ids: a duplicate would make the INSERT's ON CONFLICT raise a cardinality
    // violation, and would double-count a target.
    std::vector<std::string> ids = agent_ids;
    std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    if (progress)
        progress->distinct = static_cast<int64_t>(ids.size());

    // A large run is worth a line: it is one write per 500 targets on every refusal.
    constexpr std::size_t kLargeRun = 5000;
    if (ids.size() > kLargeRun)
        spdlog::info("PolicyStore: mark_blocked policy={} phase={} targets={} (chunks of 500, one "
                     "pool lease per chunk)",
                     policy_id, phase, ids.size());

    // Unfenced (a refused CHECK): the UPSERT, because the first refusal for an agent may be
    // its first row. Every target row is written, so last_check_at is refreshed on each
    // refusal: a refusal that still applies never ages out of the fleet figure, while a row
    // nothing marks again decays like any other status (B6). "Changed" is counted separately,
    // from the row as it was before the write: absent, not yet blocked, or a different
    // check_result. The "old" read takes no row lock: the upsert locks the rows itself, and a
    // FOR UPDATE here would skip rows the same statement then updates. IS DISTINCT FROM so a
    // NULL cannot hide a change. Fenced (a refused fix or
    // verify while the claim is held): an UPDATE guarded on the claim generation, never an
    // INSERT, so a sibling's reclaim is not overwritten; it refreshes only the rows that still
    // match the fence, and the first count reports how many targets matched it at all.
    const std::string unfenced_sql =
        "WITH old AS ("
        "  SELECT agent_id, status, check_result FROM policy_store.policy_status "
        "  WHERE policy_id = $1 AND agent_id = ANY($2::text[])), "
        "up AS ("
        "  INSERT INTO policy_store.policy_status "
        "  (policy_id, agent_id, status, last_check_at, last_fix_at, check_result, "
        "   fix_attempt_count) "
        "  SELECT DISTINCT $1::text, x, 'blocked', EXTRACT(EPOCH FROM NOW())::bigint, 0::bigint, "
        "                  $3::text, 0 "
        "  FROM unnest($2::text[]) AS x "
        "  ON CONFLICT (policy_id, agent_id) DO UPDATE SET "
        "    status = 'blocked', "
        "    last_check_at = EXCLUDED.last_check_at, "
        "    check_result = EXCLUDED.check_result "
        "  RETURNING agent_id) "
        "SELECT COUNT(*) FROM up LEFT JOIN old ON old.agent_id = up.agent_id "
        "WHERE old.agent_id IS NULL "
        "   OR old.status IS DISTINCT FROM 'blocked' "
        "   OR old.check_result IS DISTINCT FROM $3::text";
    // Unclaimed-only (a refusal recorded with no claim held, such as four-eyes refusing a fix):
    // only an EXISTING row whose status is `non_compliant` or `blocked` is written, and only
    // when no remediation owns it and it can still be retried. A device that is compliant, unknown,
    // in error or never checked keeps its status (F4): nothing was sent, so a refused request must
    // not move fleet compliance. The status test is in both the row selection and the ON CONFLICT
    // guard, which reads the locked row, so a verdict written after the "old" read is kept and a
    // claim another remediation takes after any earlier read is never overwritten; the shape
    // matches claim_remediation's WHERE (the stale window from Postgres NOW(), the same retry
    // cap). A row deleted between the "old" read and the write is no conflict, so it can come
    // back as `blocked`; the only deleter of these rows (deleting the policy) makes that insert
    // fail on the foreign key.
    // First count: rows written (inserted or updated); second: rows that really changed; third:
    // the ids the guard left alone, as a JSON array (the chunk's ids are already distinct).
    const std::string unclaimed_sql =
        "WITH old AS ("
        "  SELECT agent_id, status, check_result FROM policy_store.policy_status "
        "  WHERE policy_id = $1 AND agent_id = ANY($2::text[])), "
        "up AS ("
        "  INSERT INTO policy_store.policy_status "
        "  (policy_id, agent_id, status, last_check_at, last_fix_at, check_result, "
        "   fix_attempt_count) "
        "  SELECT DISTINCT $1::text, x, 'blocked', EXTRACT(EPOCH FROM NOW())::bigint, 0::bigint, "
        "                  $3::text, 0 "
        "  FROM unnest($2::text[]) AS x "
        "  WHERE EXISTS (SELECT 1 FROM old WHERE old.agent_id = x "
        "                AND old.status IN ('non_compliant', 'blocked')) "
        "  ON CONFLICT (policy_id, agent_id) DO UPDATE SET "
        "    status = 'blocked', "
        "    last_check_at = EXCLUDED.last_check_at, "
        "    check_result = EXCLUDED.check_result "
        "  WHERE policy_status.status IN ('non_compliant', 'blocked') "
        "    AND (policy_status.remediation_claim_at = 0 "
        "         OR policy_status.remediation_claim_at <= EXTRACT(EPOCH FROM NOW())::bigint "
        "                                                  - $4::bigint) "
        "    AND policy_status.fix_attempt_count < " +
        std::to_string(kMaxFixAttempts) +
        "  RETURNING agent_id) "
        "SELECT (SELECT COUNT(*) FROM up), "
        "       (SELECT COUNT(*) FROM up LEFT JOIN old ON old.agent_id = up.agent_id "
        "        WHERE old.agent_id IS NULL "
        "           OR old.status IS DISTINCT FROM 'blocked' "
        "           OR old.check_result IS DISTINCT FROM $3::text), "
        "       (SELECT COALESCE(json_agg(t.x), '[]'::json)::text "
        "        FROM unnest($2::text[]) AS t(x) "
        "        WHERE t.x NOT IN (SELECT agent_id FROM up))";
    const std::string fenced_sql =
        "WITH matched AS ("
        "  SELECT agent_id, status, check_result FROM policy_store.policy_status "
        "  WHERE policy_id = $1 AND agent_id = ANY($2::text[]) "
        "    AND remediation_claim_gen = $4::bigint "
        "  FOR UPDATE), "
        "upd AS ("
        "  UPDATE policy_store.policy_status ps SET "
        "    status = 'blocked', "
        "    last_check_at = EXTRACT(EPOCH FROM NOW())::bigint, "
        "    check_result = $3::text "
        "  FROM matched m "
        "  WHERE ps.policy_id = $1 AND ps.agent_id = m.agent_id "
        "  RETURNING (m.status IS DISTINCT FROM 'blocked' "
        "             OR m.check_result IS DISTINCT FROM $3::text) AS changed) "
        "SELECT (SELECT COUNT(*) FROM matched), "
        "       (SELECT COUNT(*) FROM upd WHERE changed)";

    constexpr std::size_t kChunk = 500;
    MarkBlockedResult total;
    for (std::size_t off = 0, chunk_idx = 0; off < ids.size(); off += kChunk, ++chunk_idx) {
        const std::size_t n = std::min(kChunk, ids.size() - off);
        const std::vector<std::string> chunk(ids.begin() + static_cast<std::ptrdiff_t>(off),
                                             ids.begin() + static_cast<std::ptrdiff_t>(off + n));
        std::vector<std::string> params{policy_id, pg::to_text_array(as_views(chunk)), check_result};
        if (expected_gen)
            params.push_back(std::to_string(*expected_gen));
        else if (unclaimed_stale_seconds)
            params.push_back(std::to_string(*unclaimed_stale_seconds));

        // One pool lease per chunk, released before the next: a refused /evaluate on a large
        // scope repeats every chunk on each call, and holding one connection across all of them
        // would let a handful of concurrent calls take the whole pool. Each chunk is its own
        // statement, so nothing depends on one connection spanning them.
        // The targets this call did not reach when it stops at `off`: this chunk and the rest.
        const auto record_unwritten = [&] {
            if (progress)
                progress->unwritten_ids.assign(ids.begin() + static_cast<std::ptrdiff_t>(off),
                                               ids.end());
        };
        auto lease = pool_.try_acquire_for(kAcquireTimeout);
        if (!lease || (chunk_fault_hook_for_test_ && chunk_fault_hook_for_test_(chunk_idx, 0))) {
            record_unwritten();
            // Earlier chunks stay written; a retry is idempotent.
            if (total.changed > 0)
                invalidate_fleet_compliance_cache();
            return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                                   "database unavailable, try again");
        }

        const std::string& sql =
            expected_gen ? fenced_sql : (unclaimed_stale_seconds ? unclaimed_sql : unfenced_sql);
        pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::error("PolicyStore: mark_blocked failed for policy {}: {}", policy_id,
                          PQerrorMessage(lease.get()));
            record_unwritten();
            // Earlier chunks stay written; a retry is idempotent. The refusal itself is not
            // reversed (nothing was sent), so the caller still audits.
            if (total.changed > 0)
                invalidate_fleet_compliance_cache();
            return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                                   "failed to record blocked status");
        }
        if (expected_gen) {
            const auto matched = to_i64(PQgetvalue(res.get(), 0, 0));
            total.changed += to_i64(PQgetvalue(res.get(), 0, 1));
            total.fenced_out += static_cast<int64_t>(n) - matched;
            if (progress)
                progress->written += matched;
        } else if (unclaimed_stale_seconds) {
            const auto written = to_i64(PQgetvalue(res.get(), 0, 0));
            total.changed += to_i64(PQgetvalue(res.get(), 0, 1));
            total.left_alone += static_cast<int64_t>(n) - written;
            std::vector<std::string> alone;
            const auto j = nlohmann::json::parse(PQgetvalue(res.get(), 0, 2), nullptr, false);
            if (j.is_array()) {
                for (const auto& v : j)
                    if (v.is_string())
                        alone.push_back(v.get<std::string>());
            }
            if (static_cast<int64_t>(alone.size()) != static_cast<int64_t>(n) - written) {
                // Cannot tell which ids were left alone: report the whole chunk, so a caller keeps
                // every lost-write note for it rather than clearing one whose row was not written.
                spdlog::error("PolicyStore: mark_blocked could not read the left-alone ids for "
                              "policy {} (chunk at {}: {} targets, {} written, {} ids read); the "
                              "lost-write notes for the whole chunk are kept",
                              policy_id, off, n, written, alone.size());
                alone = chunk;
            }
            if (progress)
                progress->left_alone_ids.insert(progress->left_alone_ids.end(), alone.begin(),
                                                alone.end());
            total.left_alone_ids.insert(total.left_alone_ids.end(),
                                        std::make_move_iterator(alone.begin()),
                                        std::make_move_iterator(alone.end()));
            if (progress)
                progress->written += written;
        } else {
            total.changed += to_i64(PQgetvalue(res.get(), 0, 0));
            if (progress)
                progress->written += static_cast<int64_t>(n);
        }
    }
    // Only a changed row moves the cached fleet figure at once. A refresh that changed nothing
    // matters only to a row that had already aged out, and the figure's own 60 s TTL covers it.
    if (total.changed > 0)
        invalidate_fleet_compliance_cache();
    return total;
}

std::expected<std::optional<PolicyAgentStatus>, PolicyReadError>
PolicyStore::get_agent_status(const std::string& policy_id, const std::string& agent_id) const {
    if (!open_) {
        spdlog::warn("PolicyStore::get_agent_status: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::get_agent_status: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::string sql = std::string("SELECT ") + kAgentStatusCols +
                      " FROM policy_store.policy_status WHERE policy_id = $1 AND agent_id = $2";
    pg::PgResult res =
        pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{policy_id, agent_id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::get_agent_status: query failed: {}", PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }
    if (PQntuples(res.get()) == 0)
        return std::optional<PolicyAgentStatus>{std::nullopt};
    return std::optional<PolicyAgentStatus>{read_agent_status(res.get(), 0)};
}

std::expected<std::vector<PolicyAgentStatus>, PolicyReadError>
PolicyStore::get_policy_agent_statuses(const std::string& policy_id) const {
    if (!open_) {
        spdlog::warn("PolicyStore::get_policy_agent_statuses: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::get_policy_agent_statuses: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::string sql = std::string("SELECT ") + kAgentStatusCols +
                      " FROM policy_store.policy_status WHERE policy_id = $1 ORDER BY agent_id";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{policy_id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::get_policy_agent_statuses: query failed: {}",
                     PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }

    std::vector<PolicyAgentStatus> results;
    results.reserve(static_cast<size_t>(PQntuples(res.get())));
    for (int i = 0; i < PQntuples(res.get()); ++i)
        results.push_back(read_agent_status(res.get(), i));
    return results;
}

std::expected<ComplianceSummary, PolicyReadError>
PolicyStore::get_compliance_summary(const std::string& policy_id) const {
    ComplianceSummary cs;
    cs.policy_id = policy_id;
    if (!open_) {
        spdlog::warn("PolicyStore::get_compliance_summary: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::get_compliance_summary: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }

    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT status, COUNT(*) FROM policy_store.policy_status WHERE policy_id = $1 "
        "GROUP BY status",
        std::vector<std::string>{policy_id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::get_compliance_summary: query failed: {}",
                     PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }

    for (int i = 0; i < PQntuples(res.get()); ++i) {
        auto status = text_col(res.get(), i, 0);
        auto count = to_i64(PQgetvalue(res.get(), i, 1));
        if (status == "compliant")
            cs.compliant = count;
        else if (status == "non_compliant")
            cs.non_compliant = count;
        else if (status == "unknown")
            cs.unknown = count;
        else if (status == "fixing")
            cs.fixing = count;
        else if (status == "error")
            cs.error = count;
        else if (status == "blocked")
            cs.blocked = count;
        cs.total += count;
    }
    return cs;
}

std::expected<FleetCompliance, PolicyReadError> PolicyStore::compute_fleet_compliance() const {
    FleetCompliance fc;
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::compute_fleet_compliance: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }

    auto cutoff = now_epoch() - kStalenessTtl;
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT CASE WHEN last_check_at >= $1 THEN status ELSE 'unknown' END AS effective_status, "
        "COUNT(*) FROM policy_store.policy_status GROUP BY effective_status",
        std::vector<std::string>{std::to_string(cutoff)});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::compute_fleet_compliance: query failed: {}",
                     PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }

    for (int i = 0; i < PQntuples(res.get()); ++i) {
        auto status = text_col(res.get(), i, 0);
        auto count = to_i64(PQgetvalue(res.get(), i, 1));
        if (status == "compliant")
            fc.compliant = count;
        else if (status == "non_compliant")
            fc.non_compliant = count;
        else if (status == "unknown")
            fc.unknown = count;
        else if (status == "fixing")
            fc.fixing = count;
        else if (status == "error")
            fc.error = count;
        else if (status == "blocked")
            fc.blocked = count;
        fc.total_checks += count;
    }
    if (fc.total_checks > 0)
        fc.compliance_pct =
            static_cast<double>(fc.compliant) / static_cast<double>(fc.total_checks) * 100.0;
    return fc;
}

std::expected<FleetCompliance, PolicyReadError> PolicyStore::get_fleet_compliance() const {
    if (!open_) {
        spdlog::warn("PolicyStore::get_fleet_compliance: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }

    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(cache_mtx_);
        if (fleet_compliance_last_computed_.time_since_epoch().count() > 0 &&
            (now - fleet_compliance_last_computed_) < kFleetComplianceCacheTtl)
            return cached_fleet_compliance_;
    }

    // Recompute OUTSIDE the cache lock — the pool provides real concurrency
    // now (unlike the single SQLite connection this cache pattern originally
    // serialized), so blocking every cache reader behind one mutex for the
    // duration of a query would waste that. A burst of concurrent callers
    // right after expiry may each fire one redundant query; harmless (all
    // converge on the same answer) and self-limiting (the first to finish
    // repopulates the cache for the rest).
    auto fc = compute_fleet_compliance();
    if (!fc)
        return std::unexpected(fc.error());

    {
        std::lock_guard<std::mutex> lock(cache_mtx_);
        cached_fleet_compliance_ = *fc;
        fleet_compliance_last_computed_ = std::chrono::steady_clock::now();
    }
    return *fc;
}

std::expected<std::vector<ComplianceSummary>, PolicyReadError>
PolicyStore::compliance_by_policy_checked() const {
    auto cache_now = [this] {
        return cache_clock_ ? cache_clock_() : std::chrono::steady_clock::now();
    };
    if (!open_) {
        spdlog::warn("PolicyStore::compliance_by_policy_checked: store not open");
        return std::unexpected(PolicyReadError::kDegraded);
    }
    {
        std::lock_guard<std::mutex> lock(cache_mtx_);
        if (by_policy_last_computed_.time_since_epoch().count() > 0 &&
            (cache_now() - by_policy_last_computed_) <
                kFleetComplianceCacheTtl)
            return cached_by_policy_;
    }
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease) {
        spdlog::warn("PolicyStore::compliance_by_policy_checked: no connection in time ({})",
                     pool_.last_error());
        return std::unexpected(PolicyReadError::kDegraded);
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT policy_id, status, COUNT(*) FROM policy_store.policy_status "
        "GROUP BY policy_id, status ORDER BY policy_id",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("PolicyStore::compliance_by_policy_checked: query failed: {}",
                     PQerrorMessage(lease.get()));
        return std::unexpected(PolicyReadError::kDegraded);
    }
    std::vector<ComplianceSummary> out;
    for (int i = 0; i < PQntuples(res.get()); ++i) {
        auto id = text_col(res.get(), i, 0);
        if (out.empty() || out.back().policy_id != id) {
            out.emplace_back();
            out.back().policy_id = id;
        }
        auto& cs = out.back();
        const auto status = text_col(res.get(), i, 1);
        const auto count = to_i64(PQgetvalue(res.get(), i, 2));
        if (status == "compliant")
            cs.compliant = count;
        else if (status == "non_compliant")
            cs.non_compliant = count;
        else if (status == "unknown")
            cs.unknown = count;
        else if (status == "fixing")
            cs.fixing = count;
        else if (status == "error")
            cs.error = count;
        else if (status == "blocked")
            cs.blocked = count;
        cs.total += count;
    }
    {
        std::lock_guard<std::mutex> lock(cache_mtx_);
        cached_by_policy_ = out;
        by_policy_last_computed_ = cache_now();
    }
    return out;
}

void PolicyStore::invalidate_fleet_compliance_cache() const {
    std::lock_guard<std::mutex> lock(cache_mtx_);
    fleet_compliance_last_computed_ = {};
    by_policy_last_computed_ = {};
}

// ── Cache invalidation ───────────────────────────────────────────────────────

std::expected<int64_t, std::string> PolicyStore::invalidate_policy(const std::string& policy_id) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (policy_id.empty())
        return std::unexpected("policy_id is required");

    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE policy_store.policy_status SET status = 'unknown', fix_attempt_count = 0 "
        "WHERE policy_id = $1 RETURNING policy_id",
        std::vector<std::string>{policy_id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: update failed in invalidate_policy: {}",
                      PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to invalidate policy");
    }
    auto changes = static_cast<int64_t>(PQntuples(res.get()));
    spdlog::info("PolicyStore: invalidated {} agent statuses for policy '{}'", changes, policy_id);
    invalidate_fleet_compliance_cache();
    return changes;
}

std::expected<int64_t, std::string> PolicyStore::invalidate_all_policies() {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");

    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE policy_store.policy_status SET status = 'unknown', fix_attempt_count = 0 "
        "RETURNING policy_id",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: update failed in invalidate_all_policies: {}",
                      PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to invalidate policies");
    }
    auto changes = static_cast<int64_t>(PQntuples(res.get()));
    spdlog::info("PolicyStore: invalidated ALL agent statuses ({} rows)", changes);
    invalidate_fleet_compliance_cache();
    return changes;
}

// ── Multi-replica dispatch claim (ADR-0056) ──────────────────────────────────

std::expected<std::vector<Policy>, std::string>
PolicyStore::claim_due_policies(int64_t now, int64_t default_interval_seconds,
                                int64_t fixing_stale_seconds) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");

    std::vector<Policy> claimed;
    std::string failure;
    bool degraded = false;

    const bool ok = pool_.with_txn_for(kClaimTimeout, [&](PGconn* conn) -> bool {
        // Single-sweeper: exactly one replica claims per tick fleet-wide.
        pg::PgResult lk = pg::exec_params(
            conn, "SELECT pg_try_advisory_xact_lock(hashtextextended('policy_store:dispatch', 0))",
            std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK) {
            failure = std::string("dispatch lock probe failed: ") + PQerrorMessage(conn);
            degraded = true;
            return false;
        }
        if (!to_bool(PQgetvalue(lk.get(), 0, 0)))
            return true; // another replica is claiming this tick — normal skip, not a failure

        // Stranded-`fixing` staleness sweep (supersedes the old evaluator-
        // constructor reset — runs every winning tick, gated by age rather
        // than "every process restart", so it never stomps another
        // replica's live remediation). NOT a #2360 clock-guarded-retention
        // pass: it UPDATEs (never deletes — no data loss on a false
        // positive), the affected state (`status`) is re-derived by the
        // very next real check, and a wrongly-swept row just costs one
        // extra dispatch cycle — none of the irrecoverable-on-clock-skew
        // stakes that rule exists for.
        // HA WS-3 3.4: also frees a stranded remediation claim in the SAME
        // UPDATE — this is the graceful-shutdown drop path's release (the
        // dispatching replica died before collect_ready() could mature the
        // FixWait and release it itself, policy_evaluator.cpp's grace-window
        // comment). AGE is the correct fence for the sweep (review B3 Q2): it
        // has no claim owner to compare against, so it must NOT gen-fence, and
        // it must NOT touch remediation_claim_gen (a later claim mints afresh).
        //
        // But the age signal MUST include remediation_claim_at, not last_fix_at
        // alone (adversarial review C3/K1, Codex+Kimi both independently): a
        // RECLAIM (claim_remediation's ON CONFLICT) refreshes remediation_claim_at
        // and _gen but deliberately does NOT touch last_fix_at or status, and
        // only the reclaimer's LATER mark-fixing write refreshes last_fix_at.
        // So between a sibling's reclaim and its mark-fixing, the row carries a
        // FRESH claim_at but the dead ex-holder's OLD last_fix_at + status
        // 'fixing' — and a last_fix_at-only sweep would zero that live claim,
        // freeing the row for a third claimant and producing a duplicate
        // dispatch by two un-paused holders, OUTSIDE the effectively-once
        // residual (which is bounded to a >stale-window-PAUSED holder). Gating
        // on remediation_claim_at freshness — the real ownership signal, and
        // the SAME `(=0 OR <= NOW()-stale)` shape claim_remediation's own
        // reclaim guard uses — excludes a fresh reclaim while still sweeping a
        // genuinely stranded row (claim_at stale) and a released-but-dangling
        // one (claim_at 0). Both cutoffs are authored from POSTGRES NOW()
        // (review B2), one clock. Still UPDATE-only (a wrongly-swept row costs
        // one extra dispatch cycle), never a #2360 clock-guarded delete.
        pg::PgResult sweep = pg::exec_params(
            conn,
            "UPDATE policy_store.policy_status SET status = 'unknown', remediation_claim_at = 0 "
            "WHERE status = 'fixing' "
            "  AND last_fix_at < EXTRACT(EPOCH FROM NOW())::bigint - $1::bigint "
            "  AND (remediation_claim_at = 0 "
            "       OR remediation_claim_at <= EXTRACT(EPOCH FROM NOW())::bigint - $1::bigint)",
            std::vector<std::string>{std::to_string(fixing_stale_seconds)});
        if (sweep.status() != PGRES_COMMAND_OK) {
            failure = std::string("stranded-fixing sweep failed: ") + PQerrorMessage(conn);
            degraded = true;
            return false;
        }

        // Every enabled policy's (at most one) interval trigger — a LEFT JOIN
        // filtered to trigger_type='interval' in the ON clause, so a policy
        // with no interval trigger still produces exactly one row (NULL
        // config, defaults to default_interval_seconds).
        pg::PgResult due = pg::exec_params(
            conn,
            "SELECT p.id, t.config_json FROM policy_store.policies p "
            "LEFT JOIN policy_store.policy_triggers t "
            "  ON t.policy_id = p.id AND t.trigger_type = 'interval' "
            "WHERE p.enabled = TRUE "
            "ORDER BY p.id, t.id", // deterministic first-by-insertion tie-break below
            std::vector<std::string>{});
        if (due.status() != PGRES_TUPLES_OK) {
            failure = std::string("due-policy read failed: ") + PQerrorMessage(conn);
            degraded = true;
            return false;
        }

        std::unordered_map<std::string, int64_t> interval_by_policy;
        for (int i = 0; i < PQntuples(due.get()); ++i) {
            const std::string pid = text_col(due.get(), i, 0);
            if (interval_by_policy.count(pid))
                continue; // a policy can carry >1 interval trigger — keep the first seen
            interval_by_policy[pid] =
                interval_from_config_json(text_col(due.get(), i, 1), default_interval_seconds);
        }

        std::vector<std::string> due_ids;
        for (const auto& [pid, interval] : interval_by_policy) {
            // Floor at 60s (gov sec-LOW, ported from the evaluator): an
            // operator-supplied interval of 0/negative must not re-dispatch
            // to the whole fleet every tick.
            const int64_t clamped = std::max<int64_t>(interval, 60);
            // DELIBERATELY on the replica `now` clock, NOT pg-NOW() (review B2):
            // this is the check-CADENCE throttle, not the remediation-claim
            // staleness guard. A skewed replica here only shifts WHEN a policy's
            // next check fires by up to one interval — non-destructive, self-
            // correcting on the next tick, never a double-DISPATCH of a
            // non-idempotent fix. The remediation claim + the stranded-fixing
            // sweep, which DO arbitrate a destructive double-dispatch, author
            // from pg-NOW() precisely because a skew there is a safety bug.
            pg::PgResult claim = pg::exec_params(
                conn,
                "INSERT INTO policy_store.policy_dispatch_state (policy_id, last_dispatched_at) "
                "VALUES ($1,$2) "
                "ON CONFLICT (policy_id) DO UPDATE SET last_dispatched_at = EXCLUDED.last_dispatched_at "
                "WHERE policy_store.policy_dispatch_state.last_dispatched_at <= $3 "
                "RETURNING policy_id",
                std::vector<std::string>{pid, std::to_string(now), std::to_string(now - clamped)});
            if (claim.status() != PGRES_TUPLES_OK) {
                failure = "dispatch claim failed for policy " + pid + ": " + PQerrorMessage(conn);
                degraded = true;
                return false;
            }
            if (PQntuples(claim.get()) > 0)
                due_ids.push_back(pid);
        }

        for (const auto& pid : due_ids) {
            auto p = read_policy_by_id(conn, pid);
            if (!p) {
                failure = "degraded read for claimed policy " + pid;
                degraded = true;
                return false;
            }
            if (!*p) {
                // Not reachable today (pid was just read in the due-policy
                // query above and the claim UPSERT above has an FK to it,
                // all in this same transaction) — classified separately
                // from a genuine DB error for accurate logging if that
                // invariant is ever weakened by a future refactor.
                failure = "claimed policy " + pid + " vanished mid-transaction";
                degraded = true;
                return false;
            }
            claimed.push_back(std::move(**p));
        }
        return true;
    });

    if (!ok) {
        if (degraded)
            return std::unexpected(std::string(kPolicyDbErrorPrefix) + failure);
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "claim transaction failed");
    }
    return claimed;
}

std::expected<void, std::string> PolicyStore::record_dispatch(const std::string& policy_id,
                                                               int64_t now) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO policy_store.policy_dispatch_state (policy_id, last_dispatched_at) "
        "VALUES ($1,$2) "
        "ON CONFLICT (policy_id) DO UPDATE SET last_dispatched_at = EXCLUDED.last_dispatched_at "
        "RETURNING policy_id",
        std::vector<std::string>{policy_id, std::to_string(now)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0) {
        spdlog::error("PolicyStore: record_dispatch failed for policy {}: {}", policy_id,
                     PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "failed to record dispatch");
    }
    return {};
}

// ── Durable per-(policy,agent) remediation claim (HA WS-3 3.4) ──────────────

std::expected<PolicyStore::RemediationClaim, std::string>
PolicyStore::claim_remediation(const std::string& policy_id,
                               const std::vector<std::string>& agent_ids, int64_t stale_seconds) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (policy_id.empty() || agent_ids.empty())
        return RemediationClaim{};

    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    // Mint ONE generation token for this whole claim call up front, on the
    // same lease, and bind it as a plain param — explicit and single-valued,
    // rather than a `nextval()` scalar-subquery inside the INSERT (which a
    // CTE-inlining planner could evaluate per output row, handing different
    // rows different gens). The sequence is schema-qualified because the
    // runner's migration-time search_path does not cover runtime statements.
    pg::PgResult genres = pg::exec_params(
        lease.get(), "SELECT nextval('policy_store.remediation_claim_seq')",
        std::vector<std::string>{});
    if (genres.status() != PGRES_TUPLES_OK || PQntuples(genres.get()) != 1 ||
        PQgetisnull(genres.get(), 0, 0)) {
        spdlog::error("PolicyStore: claim_remediation could not mint a generation for policy {}: {}",
                      policy_id, PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "failed to claim remediation targets");
    }
    // nextval() on a bigint sequence is always a valid non-null integer literal
    // in [1, 2^63-1]; the NULL guard above plus this makes the parse total
    // rather than able to throw std::invalid_argument out of the store.
    const int64_t generation = std::stoll(PQgetvalue(genres.get(), 0, 0));

    // UPSERT CAS, not a plain UPDATE: `unnest($2::text[])` seeds the
    // fresh-INSERT branch for an agent with no `policy_status` row yet (an
    // UPDATE-only claim would silently claim nothing for it — see the
    // header doc). ON CONFLICT wins iff the existing row is unclaimed
    // (remediation_claim_at = 0), claimed stale (older than
    // `NOW() - stale_seconds`, authored from POSTGRES NOW() so a replica
    // clock cannot steal a live claim, review B2 — the SAME window
    // claim_due_policies' own stranded-fixing sweep now uses, so the two
    // never disagree about a row), AND the retry cap has not already been
    // hit — mirrors update_agent_status's own kMaxFixAttempts guard so a
    // capped agent cannot be claimed at all, not just refused later at the
    // status write. Both the stored remediation_claim_at and the reclaim
    // cutoff read NOW() within the one statement, so they are the same
    // instant. remediation_claim_gen stamps the winner rows with this call's
    // token (review B3) for the release/status fences. DISTINCT: a caller may
    // pass a duplicate agent id; without it the ON CONFLICT DO UPDATE raises
    // cardinality_violation (21000) and fails the whole claim.
    const std::string sql =
        "INSERT INTO policy_store.policy_status "
        "(policy_id, agent_id, status, last_check_at, last_fix_at, check_result, "
        " fix_attempt_count, remediation_claim_at, remediation_claim_gen) "
        "SELECT DISTINCT $1, x, 'unknown', 0, 0, '', 0, EXTRACT(EPOCH FROM NOW())::bigint, "
        "                $4::bigint "
        "FROM unnest($2::text[]) AS x "
        "ON CONFLICT (policy_id, agent_id) DO UPDATE SET "
        "  remediation_claim_at = EXCLUDED.remediation_claim_at, "
        "  remediation_claim_gen = EXCLUDED.remediation_claim_gen "
        "  WHERE (policy_status.remediation_claim_at = 0 "
        "         OR policy_status.remediation_claim_at <= EXTRACT(EPOCH FROM NOW())::bigint "
        "                                                  - $3::bigint) "
        "    AND policy_status.fix_attempt_count < " +
        std::to_string(kMaxFixAttempts) +
        " "
        "RETURNING agent_id";
    pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::string>{policy_id, pg::to_text_array(as_views(agent_ids)),
                                 std::to_string(stale_seconds), std::to_string(generation)});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("PolicyStore: claim_remediation failed for policy {}: {}", policy_id,
                     PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "failed to claim remediation targets");
    }
    return RemediationClaim{.ids = returned_ids(res), .generation = generation};
}

std::expected<void, std::string>
PolicyStore::release_remediation_claim(const std::string& policy_id,
                                       const std::vector<std::string>& agent_ids,
                                       int64_t generation) {
    if (!open_)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) + "database not open");
    if (policy_id.empty() || agent_ids.empty())
        return {};

    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "database unavailable — try again");

    // No RETURNING check on row count: releasing a claim that was already
    // released (or never taken — e.g. this policy/agent pair had no
    // policy_status row at all) is a benign no-op, not an error. The
    // `remediation_claim_gen = $3` fence (review B3) makes a THIRD case a
    // benign no-op and that is the whole point: a stale holder whose row a
    // sibling reclaimed (bumping the gen) matches zero rows here and so cannot
    // erase the sibling's live claim.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE policy_store.policy_status SET remediation_claim_at = 0 "
        "WHERE policy_id = $1 AND agent_id = ANY($2::text[]) "
        "  AND remediation_claim_gen = $3::bigint",
        std::vector<std::string>{policy_id, pg::to_text_array(as_views(agent_ids)),
                                 std::to_string(generation)});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::error("PolicyStore: release_remediation_claim failed for policy {}: {}", policy_id,
                     PQerrorMessage(lease.get()));
        return std::unexpected(std::string(kPolicyDbErrorPrefix) +
                               "failed to release remediation claim");
    }
    return {};
}

} // namespace yuzu::server
