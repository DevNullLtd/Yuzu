#include "account_person_store.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <set>
#include <utility>

#include <spdlog/spdlog.h>

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include "oidc_principal.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "rbac_assignable_principal.hpp"
#include "refusal_log_throttle.hpp"
#include "saml_principal.hpp"

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "account_person_store";

/// Bounded acquires (ADR-0012 section 2): reads are on the approve path, writes are an
/// administrator surface.
constexpr std::chrono::milliseconds kReadTimeout{1500};
constexpr std::chrono::milliseconds kWriteTimeout{2500};

/// The longest principal name the resolver reads. Longer is unresolved (a session name is far
/// shorter; this only bounds a hostile input).
constexpr std::size_t kMaxPrincipalBytes = 2048;
/// The most '#' splits one SSO name may yield as link candidates. More is unresolved.
constexpr std::size_t kMaxLinkCandidates = 32;

constexpr const char* kTriggerNames[] = {"account_person_link_version",
                                         "account_person_link_truncate"};
constexpr const char* kLinkTables[] = {"identity_links", "saml_identity_links"};

/// The closed label sets of the two counters (account_person_store.hpp, `set_metrics`).
constexpr UnresolvedCause kUnresolvedReasons[] = {
    UnresolvedCause::kReadFailed, UnresolvedCause::kAmbiguousLink, UnresolvedCause::kTooManySplits,
    UnresolvedCause::kNameInvalid};
constexpr std::string_view kWriteOps[] = {"set", "clear"};
constexpr std::string_view kWriteResults[] = {
    "changed", "unchanged", "invalid_principal", "invalid_person", "store_unavailable",
    "audit_failed"};

/// A degraded mapping store is read on every approval decision, so a sustained fault would put
/// one warn line per request in the log. One warn per site per minute; the rest go to debug. The
/// counters (not throttled) carry the rate.
RefusalLogThrottle& warn_throttle() {
    static RefusalLogThrottle throttle;
    return throttle;
}
void log_degraded(const char* site, std::string_view error) {
    if (warn_throttle().should_warn(site))
        spdlog::warn("AccountPersonStore::{}: read failed ({}); answering unresolved (repeats of "
                     "this line are logged at most once a minute)",
                     site, error);
    else
        spdlog::debug("AccountPersonStore::{}: read failed ({})", site, error);
}

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to this schema for the migration. The
    // trigger functions qualify every name and pin their own search_path, because a trigger runs
    // with the search_path of the statement that fired it (a SCIM write).
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         "CREATE SEQUENCE mapping_version_seq AS bigint MINVALUE 1 START 1 NO CYCLE;"
         "CREATE TABLE principal_version ("
         "  principal          TEXT PRIMARY KEY,"
         "  person_id          TEXT CHECK (person_id IS NULL OR "
         "                                 length(person_id) BETWEEN 1 AND 128),"
         "  manual_version     BIGINT NOT NULL DEFAULT 0,"
         "  manual_changed_at  TIMESTAMPTZ,"
         "  manual_changed_by  TEXT NOT NULL DEFAULT '',"
         "  link_version       BIGINT NOT NULL DEFAULT 0,"
         "  link_changed_at    TIMESTAMPTZ);"
         "CREATE INDEX principal_version_person_idx ON principal_version (person_id) "
         "  WHERE person_id IS NOT NULL;"

         // The link change history: one row for every change a SCIM link makes to a principal's
         // link person, written by the row trigger below in the same statement as the link
         // change. APPEND-ONLY by design: the server has no UPDATE or DELETE path on it and no
         // prune (one row per link change, so it grows with link churn, not with logins). A
         // TRUNCATE row names no scim ids (the rows are gone when the statement trigger runs).
         "CREATE TABLE link_change_history ("
         "  id           BIGSERIAL PRIMARY KEY,"
         "  principal    TEXT NOT NULL,"
         "  op           TEXT NOT NULL CHECK (op IN ('insert', 'update', 'delete', 'truncate')),"
         "  old_scim_id  TEXT,"
         "  new_scim_id  TEXT,"
         "  version      BIGINT NOT NULL,"
         "  changed_at   TIMESTAMPTZ NOT NULL DEFAULT now());"
         "CREATE INDEX link_change_history_principal_idx ON link_change_history (principal, id);"

         // The row trigger: bump the link high-water of every identity the row names (the old
         // and the new one of an UPDATE), ascending, so two writers lock in one order, and write
         // one history row per bumped identity carrying the version that identity's row was given. An UPDATE that keeps the
         // identity and the resource (a re-login's upsert) is not a change and writes nothing.
         // The history row of an identity holds the scim id it had before (old) and has after
         // (new) the statement: an UPDATE that moves the row to another identity gives the old
         // identity (old = the scim id, new = NULL) and the new one (old = NULL, new = the scim
         // id); an UPDATE that keeps the identity and changes the scim id gives one row with both.
         "CREATE FUNCTION account_person_store.bump_link_version() RETURNS trigger "
         "LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$ "
         "DECLARE p_old text; p_new text; p text; s_old text; s_new text; o text; n text; v bigint; "
         "BEGIN "
         "  IF TG_TABLE_NAME = 'identity_links' THEN "
         "    IF TG_OP IN ('UPDATE', 'DELETE') THEN p_old := 'oidc:' || OLD.iss || '#' || OLD.sub; END IF; "
         "    IF TG_OP IN ('UPDATE', 'INSERT') THEN p_new := 'oidc:' || NEW.iss || '#' || NEW.sub; END IF; "
         "  ELSE "
         "    IF TG_OP IN ('UPDATE', 'DELETE') THEN "
         "      p_old := 'saml:' || OLD.entity_id || '#' || OLD.name_id; END IF; "
         "    IF TG_OP IN ('UPDATE', 'INSERT') THEN "
         "      p_new := 'saml:' || NEW.entity_id || '#' || NEW.name_id; END IF; "
         "  END IF; "
         "  IF TG_OP IN ('UPDATE', 'DELETE') THEN s_old := OLD.scim_id; END IF; "
         "  IF TG_OP IN ('UPDATE', 'INSERT') THEN s_new := NEW.scim_id; END IF; "
         "  IF TG_OP = 'UPDATE' AND p_old = p_new AND OLD.scim_id IS NOT DISTINCT FROM NEW.scim_id THEN "
         "    RETURN NULL; "
         "  END IF; "
         "  FOR p IN SELECT x FROM unnest(ARRAY[p_old, p_new]) AS x WHERE x IS NOT NULL "
         "           GROUP BY x ORDER BY x LOOP "
         "    o := CASE WHEN p = p_old THEN s_old END; "
         "    n := CASE WHEN p = p_new THEN s_new END; "
         // The version is drawn UNDER THE ROW LOCK, never before it: in ON CONFLICT DO UPDATE the
         // SET expressions are evaluated after the conflicting row is locked (a writer that has to
         // wait for the lock draws its number only once it holds it), so a stored version is
         // never lower than an earlier committed one, per principal. (The VALUES draw is used only when the row does not exist yet; a
         // writer that then loses the insert race to another one takes the DO UPDATE arm and
         // draws again, leaving a harmless gap.) The value written is read back with RETURNING
         // and is the one the history row carries.
         "    INSERT INTO account_person_store.principal_version "
         "        (principal, link_version, link_changed_at) "
         "      VALUES (p, nextval('account_person_store.mapping_version_seq'), now()) "
         "      ON CONFLICT (principal) DO UPDATE "
         "        SET link_version = nextval('account_person_store.mapping_version_seq'), "
         "            link_changed_at = now() "
         "      RETURNING link_version INTO v; "
         "    INSERT INTO account_person_store.link_change_history "
         "        (principal, op, old_scim_id, new_scim_id, version) "
         "      VALUES (p, lower(TG_OP), o, n, v); "
         "  END LOOP; "
         "  RETURN NULL; "
         "END $fn$;"

         // The statement trigger on TRUNCATE: every principal that ever had a link of that kind
         // gets a new link high-water (a TRUNCATE names no rows) and one 'truncate' history row
         // carrying the version that principal's row was given. Each row draws its own number in
         // the SET of this plain UPDATE, which is evaluated BEFORE the row lock wait; if a
         // concurrent update of that row committed during the wait, Postgres re-evaluates the SET
         // on the new row version and draws again. So the stored version is never lower than an
         // earlier committed one. RETURNING feeds the history row in the same statement.
         "CREATE FUNCTION account_person_store.bump_truncated_links() RETURNS trigger "
         "LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$ "
         "BEGIN "
         "  WITH bumped AS ("
         "    UPDATE account_person_store.principal_version "
         "       SET link_version = nextval('account_person_store.mapping_version_seq'), "
         "           link_changed_at = now() "
         "     WHERE link_version > 0 AND principal LIKE "
         "       (CASE WHEN TG_TABLE_NAME = 'identity_links' THEN 'oidc:%' ELSE 'saml:%' END) "
         "    RETURNING principal, link_version) "
         "  INSERT INTO account_person_store.link_change_history (principal, op, version) "
         "    SELECT principal, 'truncate', link_version FROM bumped ORDER BY principal; "
         "  RETURN NULL; "
         "END $fn$;"

         "CREATE TRIGGER account_person_link_version "
         "  AFTER INSERT OR UPDATE OR DELETE ON scim_store.identity_links "
         "  FOR EACH ROW EXECUTE FUNCTION account_person_store.bump_link_version();"
         "CREATE TRIGGER account_person_link_truncate "
         "  AFTER TRUNCATE ON scim_store.identity_links "
         "  FOR EACH STATEMENT EXECUTE FUNCTION account_person_store.bump_truncated_links();"
         "CREATE TRIGGER account_person_link_version "
         "  AFTER INSERT OR UPDATE OR DELETE ON scim_store.saml_identity_links "
         "  FOR EACH ROW EXECUTE FUNCTION account_person_store.bump_link_version();"
         "CREATE TRIGGER account_person_link_truncate "
         "  AFTER TRUNCATE ON scim_store.saml_identity_links "
         "  FOR EACH STATEMENT EXECUTE FUNCTION account_person_store.bump_truncated_links();"
         // ENABLE ALWAYS (tgenabled 'A'): the triggers also fire under session_replication_role =
         // replica (a pg_restore or a logical apply), where an ordinary trigger ('O') is skipped
         // and a link change would then miss its version and its history row. The boot check
         // refuses any other state.
         "ALTER TABLE scim_store.identity_links "
         "  ENABLE ALWAYS TRIGGER account_person_link_version;"
         "ALTER TABLE scim_store.identity_links "
         "  ENABLE ALWAYS TRIGGER account_person_link_truncate;"
         "ALTER TABLE scim_store.saml_identity_links "
         "  ENABLE ALWAYS TRIGGER account_person_link_version;"
         "ALTER TABLE scim_store.saml_identity_links "
         "  ENABLE ALWAYS TRIGGER account_person_link_truncate;"

         // Links that already exist get a high-water row, so the locking read has a row to lock
         // and a later change raises a version that is already above zero.
         "INSERT INTO principal_version (principal, link_version, link_changed_at) "
         "SELECT s.p, nextval('account_person_store.mapping_version_seq'), now() FROM ("
         "  SELECT 'oidc:' || iss || '#' || sub AS p FROM scim_store.identity_links "
         "  UNION SELECT 'saml:' || entity_id || '#' || name_id FROM scim_store.saml_identity_links"
         ") s ORDER BY s.p ON CONFLICT (principal) DO NOTHING;"
         // ...and a link that already exists is recorded as an 'insert' at that backfill version,
         // so its scim id is in the history from the start.
         "INSERT INTO link_change_history (principal, op, old_scim_id, new_scim_id, version) "
         "SELECT s.p, 'insert', NULL, s.scim_id, pv.link_version FROM ("
         "  SELECT 'oidc:' || iss || '#' || sub AS p, scim_id FROM scim_store.identity_links "
         "  UNION ALL SELECT 'saml:' || entity_id || '#' || name_id, scim_id "
         "    FROM scim_store.saml_identity_links"
         ") s JOIN principal_version pv ON pv.principal = s.p ORDER BY s.p, s.scim_id;"},
    };
    return kMigrations;
}

/// The objects the link triggers write to or call, by name in this schema. One row of booleans in
/// the order of `kMachineryObjects`.
constexpr const char* kMachineryObjects[] = {"principal_version", "link_change_history",
                                             "mapping_version_seq", "function bump_link_version",
                                             "function bump_truncated_links"};
constexpr const char* kMachineryCheckSql =
    "SELECT to_regclass('account_person_store.principal_version') IS NOT NULL, "
    "       to_regclass('account_person_store.link_change_history') IS NOT NULL, "
    "       to_regclass('account_person_store.mapping_version_seq') IS NOT NULL, "
    "       EXISTS (SELECT 1 FROM pg_catalog.pg_proc p "
    "               JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
    "               WHERE n.nspname = 'account_person_store' AND p.proname = 'bump_link_version'), "
    "       EXISTS (SELECT 1 FROM pg_catalog.pg_proc p "
    "               JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
    "               WHERE n.nspname = 'account_person_store' "
    "                 AND p.proname = 'bump_truncated_links')";

constexpr const char* kTriggerCheckSql =
    "SELECT c.relname, t.tgname, t.tgenabled "
    "FROM pg_catalog.pg_trigger t "
    "JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid "
    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
    "JOIN pg_catalog.pg_proc f ON f.oid = t.tgfoid "
    "JOIN pg_catalog.pg_namespace fn ON fn.oid = f.pronamespace "
    "WHERE n.nspname = 'scim_store' "
    "  AND c.relname IN ('identity_links', 'saml_identity_links') "
    "  AND NOT t.tgisinternal "
    "  AND fn.nspname = 'account_person_store' "
    "  AND ((t.tgname = 'account_person_link_version' AND f.proname = 'bump_link_version') OR "
    "       (t.tgname = 'account_person_link_truncate' AND f.proname = 'bump_truncated_links'))";

/// The columns of the principal_version read, in order.
constexpr const char* kVersionCols =
    "principal, person_id, manual_version, "
    "COALESCE((extract(epoch FROM manual_changed_at) * 1000)::bigint, 0), manual_changed_by, "
    "link_version, COALESCE((extract(epoch FROM link_changed_at) * 1000)::bigint, 0)";

std::string one_line(std::string_view raw) {
    std::string out = ::yuzu::log_key_token(raw);
    if (out.size() > 200)
        out.resize(200);
    return out;
}

std::string result_error(const pg::PgResult& r, std::string_view what) {
    const char* msg = PQresultErrorMessage(r.get());
    std::string out{what};
    out += ": ";
    out += one_line(msg != nullptr && msg[0] != '\0' ? std::string_view(msg)
                                                     : std::string_view(PQresStatus(r.status())));
    return out;
}

std::int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    try {
        return std::stoll(s);
    } catch (...) {
        return 0;
    }
}

struct VersionRow {
    bool hand_set{false};
    std::string person;
    std::int64_t manual_version{0};
    std::int64_t manual_changed_at_ms{0};
    std::string manual_changed_by;
    std::int64_t link_version{0};
    std::int64_t link_changed_at_ms{0};
};

/// One resolved principal plus the hand-set facts the list read shows.
struct ReadRoot {
    HumanRoot root;
    std::string hand_set_person;
    std::string hand_set_by;
};

HumanRoot unresolved_root(const std::string& p, UnresolvedCause cause) {
    HumanRoot r;
    r.principal = p;
    r.kind = HumanRootKind::kUnresolved;
    r.cause = cause;
    return r;
}

HumanRoot no_person_root(const std::string& p) {
    HumanRoot r;
    r.principal = p;
    r.kind = HumanRootKind::kNoPerson;
    return r;
}

/// Every '#' split of the part after the prefix, as (left, right) with both non-empty.
/// `too_many` is set (and nothing returned) past kMaxLinkCandidates.
std::vector<std::pair<std::string, std::string>> link_candidates(std::string_view rest,
                                                                 bool& too_many) {
    std::vector<std::pair<std::string, std::string>> out;
    too_many = false;
    for (std::size_t pos = rest.find('#'); pos != std::string_view::npos;
         pos = rest.find('#', pos + 1)) {
        if (pos == 0 || pos + 1 >= rest.size())
            continue;
        if (out.size() == kMaxLinkCandidates) {
            too_many = true;
            return {};
        }
        out.emplace_back(std::string(rest.substr(0, pos)), std::string(rest.substr(pos + 1)));
    }
    return out;
}

/// The version rows of `arr` (a text-array literal), locked FOR SHARE in ascending order when
/// `lock` (after making sure each has a row).
std::expected<std::map<std::string, VersionRow>, std::string>
read_version_rows(PGconn* conn, const std::string& arr, bool lock) {
    if (lock) {
        auto ins = pg::exec_params(conn,
                                   "INSERT INTO account_person_store.principal_version (principal) "
                                   "SELECT p FROM unnest($1::text[]) AS p ORDER BY p "
                                   "ON CONFLICT (principal) DO NOTHING",
                                   std::vector<std::string>{arr});
        if (!ins.ok())
            return std::unexpected(result_error(ins, "lock rows"));
    }
    std::string sql = std::string("SELECT ") + kVersionCols +
                      " FROM account_person_store.principal_version "
                      "WHERE principal = ANY($1::text[]) ORDER BY principal";
    if (lock)
        sql += " FOR SHARE";
    auto sel = pg::exec_params(conn, sql.c_str(), std::vector<std::string>{arr});
    if (!sel.ok())
        return std::unexpected(result_error(sel, "read versions"));
    std::map<std::string, VersionRow> rows;
    for (int i = 0; i < PQntuples(sel.get()); ++i) {
        VersionRow v;
        v.hand_set = PQgetisnull(sel.get(), i, 1) == 0;
        if (v.hand_set)
            v.person = PQgetvalue(sel.get(), i, 1);
        v.manual_version = to_i64(PQgetvalue(sel.get(), i, 2));
        v.manual_changed_at_ms = to_i64(PQgetvalue(sel.get(), i, 3));
        v.manual_changed_by = PQgetvalue(sel.get(), i, 4);
        v.link_version = to_i64(PQgetvalue(sel.get(), i, 5));
        v.link_changed_at_ms = to_i64(PQgetvalue(sel.get(), i, 6));
        rows.emplace(PQgetvalue(sel.get(), i, 0), std::move(v));
    }
    return rows;
}

/// The link rows naming any of `capable` of one kind: principal -> the scim ids it is linked to.
/// Names with too many splits go into `too_many_splits`.
std::expected<void, std::string>
read_links(PGconn* conn, const std::set<std::string>& capable, PrincipalClass kind,
           std::map<std::string, std::set<std::string>>& link_scim,
           std::set<std::string>& too_many_splits) {
    const bool oidc = kind == PrincipalClass::kOidc;
    const std::string_view prefix = oidc ? "oidc:" : "saml:";
    std::vector<std::string> lefts;
    std::vector<std::string> rights;
    for (const auto& p : capable) {
        if (classify_principal(p) != kind)
            continue;
        bool too_many = false;
        auto cands = link_candidates(std::string_view(p).substr(prefix.size()), too_many);
        if (too_many) {
            too_many_splits.insert(p);
            continue;
        }
        for (auto& [l, r] : cands) {
            lefts.push_back(std::move(l));
            rights.push_back(std::move(r));
        }
    }
    if (lefts.empty())
        return {};
    const std::vector<std::string_view> lv(lefts.begin(), lefts.end());
    const std::vector<std::string_view> rv(rights.begin(), rights.end());
    const char* sql =
        oidc ? "SELECT iss, sub, scim_id FROM scim_store.identity_links "
               "WHERE (iss, sub) IN (SELECT a, b FROM unnest($1::text[], $2::text[]) AS t(a, b))"
             : "SELECT entity_id, name_id, scim_id FROM scim_store.saml_identity_links "
               "WHERE (entity_id, name_id) IN "
               "(SELECT a, b FROM unnest($1::text[], $2::text[]) AS t(a, b))";
    auto links = pg::exec_params(
        conn, sql, std::vector<std::string>{pg::to_text_array(lv), pg::to_text_array(rv)});
    if (!links.ok())
        return std::unexpected(result_error(links, oidc ? "read oidc links" : "read saml links"));
    for (int i = 0; i < PQntuples(links.get()); ++i) {
        const std::string l = PQgetvalue(links.get(), i, 0);
        const std::string r = PQgetvalue(links.get(), i, 1);
        link_scim[oidc ? oidc::oidc_principal_id(l, r) : saml::saml_principal_id(l, r)].insert(
            PQgetvalue(links.get(), i, 2));
    }
    return {};
}

/// THE read both forms share (see the file comment of the header). Statements only; the caller
/// owns the transaction.
std::expected<std::vector<ReadRoot>, std::string> read_roots(PGconn* conn,
                                                             std::span<const std::string> names,
                                                             bool lock) {
    std::vector<ReadRoot> out(names.size());
    std::set<std::string> capable;
    std::set<std::string> bad;
    for (const auto& p : names) {
        // An empty name can never be mapped, so it is its own (unmapped) root and reads nothing.
        if (p.empty() || !class_can_have_person(classify_principal(p)))
            continue;
        if (p.size() > kMaxPrincipalBytes || p.find('\0') != std::string::npos)
            bad.insert(p);
        else
            capable.insert(p);
    }

    std::map<std::string, VersionRow> rows;
    std::map<std::string, std::set<std::string>> link_scim;
    std::set<std::string> too_many_splits;
    if (!capable.empty()) {
        const std::vector<std::string_view> elems(capable.begin(), capable.end());
        auto vr = read_version_rows(conn, pg::to_text_array(elems), lock);
        if (!vr)
            return std::unexpected(vr.error());
        rows = std::move(*vr);
        for (const auto kind : {PrincipalClass::kOidc, PrincipalClass::kSaml}) {
            if (auto lr = read_links(conn, capable, kind, link_scim, too_many_splits); !lr)
                return std::unexpected(lr.error());
        }
    }

    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto& p = names[i];
        const auto cls = classify_principal(p);
        if (!class_can_have_person(cls)) {
            out[i].root = no_person_root(p);
            continue;
        }
        if (bad.contains(p)) {
            out[i].root = unresolved_root(p, UnresolvedCause::kNameInvalid);
            continue;
        }
        if (too_many_splits.contains(p)) {
            out[i].root = unresolved_root(p, UnresolvedCause::kTooManySplits);
            continue;
        }
        PersonSources s;
        if (const auto it = link_scim.find(p); it != link_scim.end()) {
            if (it->second.size() > 1) {
                s.link_ambiguous = true;
            } else {
                s.link_present = true;
                s.link_scim_id = *it->second.begin();
            }
        }
        const auto row = rows.find(p);
        if (row != rows.end() && row->second.hand_set) {
            s.hand_set_present = true;
            s.hand_set_person = row->second.person;
        }
        out[i].root = pick_person(p, cls, s);
        if (row != rows.end()) {
            const auto& v = row->second;
            const bool link_newer = v.link_version > v.manual_version;
            out[i].root.version = link_newer ? v.link_version : v.manual_version;
            out[i].root.changed_at_ms = link_newer ? v.link_changed_at_ms : v.manual_changed_at_ms;
            out[i].hand_set_person = v.hand_set ? v.person : std::string{};
            out[i].hand_set_by = v.manual_changed_by;
        }
    }
    return out;
}

std::vector<HumanRoot> roots_of(std::vector<ReadRoot>&& in) {
    std::vector<HumanRoot> out;
    out.reserve(in.size());
    for (auto& r : in)
        out.push_back(std::move(r.root));
    return out;
}

/// Why a name that can have a person cannot be resolved when the read itself failed: a cause the
/// name alone proves (too long, a NUL byte, more '#' splits than are tried) is permanent, any
/// other name is only a failed read (transient). Reads nothing.
UnresolvedCause unresolved_cause_of_name(const std::string& p) {
    if (p.size() > kMaxPrincipalBytes || p.find('\0') != std::string::npos)
        return UnresolvedCause::kNameInvalid;
    const auto cls = classify_principal(p);
    if (cls == PrincipalClass::kOidc || cls == PrincipalClass::kSaml) {
        bool too_many = false;
        (void)link_candidates(std::string_view(p).substr(5), too_many);
        if (too_many)
            return UnresolvedCause::kTooManySplits;
    }
    return UnresolvedCause::kReadFailed;
}

/// The answer of a failed read: unresolved for every name that can have a person.
std::vector<HumanRoot> unresolved_all(std::span<const std::string> names) {
    std::vector<HumanRoot> out;
    out.reserve(names.size());
    for (const auto& p : names)
        out.push_back(class_can_have_person(classify_principal(p))
                          ? unresolved_root(p, unresolved_cause_of_name(p))
                          : no_person_root(p));
    return out;
}

bool exec_ok(PGconn* conn, const char* sql) {
    return pg::exec_params(conn, sql, std::vector<std::string>{}).ok();
}

} // namespace

bool is_valid_person_id(std::string_view person_id) noexcept {
    if (person_id.empty() || person_id.size() > kMaxPersonIdBytes)
        return false;
    for (const unsigned char c : person_id) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '@' || c == '+' ||
                        c == ':' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

bool is_mappable_principal(const std::string& principal) {
    return is_rbac_assignable_principal(principal);
}

AccountPersonStore::AccountPersonStore(pg::PgPool& pool, AuditStore* audit)
    : pool_(pool), audit_(audit) {
    // Construction-only unbounded acquire (ADR-0012 section 2); every runtime acquire below is
    // bounded.
    auto lease = pool_.acquire();
    if (!lease) {
        open_error_ = "no database connection at construction: " + one_line(pool_.last_error());
        spdlog::error("AccountPersonStore: {}", open_error_);
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        // The runner has already logged the statement and its error (PgMigrationRunner: ...). The
        // usual causes: a lock wait that timed out (the pool's lock_timeout, 10 s unless the
        // operator set one) because another transaction holds a lock on the two scim_store link
        // tables, which the migration attaches triggers to; or the scim_store schema is absent; or a
        // recorded migration hash differs from this build's (a database made by an earlier
        // unreleased build of this store: the runner refuses it and logs the drift line).
        // The migration is one transaction, so a failed attempt leaves nothing half applied.
        open_error_ =
            "schema migration failed: the PgMigrationRunner error line just above names the "
            "cause. If it is a lock timeout, another transaction holds a lock on "
            "scim_store.identity_links or scim_store.saml_identity_links: let it finish and start "
            "the server again (nothing was half applied). If it says a recorded migration differs "
            "from this build (a hash mismatch), a development or UAT database built by an earlier "
            "unreleased build of this store must be recreated, not migrated; on a production "
            "database, stop and change nothing: see docs/user-manual/upgrading.md, \"Behaviour "
            "change: a Postgres store refuses to open when its recorded migration differs from "
            "this build\". Otherwise the scim_store schema must exist first";
        spdlog::error("AccountPersonStore: {}", open_error_);
        return;
    }
    if (auto missing = missing_link_machinery(lease.get())) {
        open_error_ = *missing;
        spdlog::error("AccountPersonStore: {}", open_error_);
        return;
    }
    open_ = true;
    spdlog::info("AccountPersonStore initialized (schema {}), link triggers present and ENABLE ALWAYS",
                 kStoreName);
}

std::optional<std::string> AccountPersonStore::missing_link_machinery(PGconn* conn) {
    std::string missing;
    const auto note = [&missing](std::string_view what) {
        if (!missing.empty())
            missing += ", ";
        missing += what;
    };

    auto objects = pg::exec_params(conn, kMachineryCheckSql, std::vector<std::string>{});
    if (!objects.ok())
        return result_error(objects, "link machinery check failed");
    if (PQntuples(objects.get()) != 1)
        return std::string("link machinery check failed: no answer");
    for (std::size_t i = 0; i < std::size(kMachineryObjects); ++i) {
        if (std::string_view(PQgetvalue(objects.get(), 0, static_cast<int>(i))) != "t")
            note(std::string("account_person_store.") + kMachineryObjects[i]);
    }

    auto r = pg::exec_params(conn, kTriggerCheckSql, std::vector<std::string>{});
    if (!r.ok())
        return result_error(r, "link trigger check failed");
    std::set<std::pair<std::string, std::string>> enabled;
    for (int i = 0; i < PQntuples(r.get()); ++i) {
        const std::string state = PQgetvalue(r.get(), i, 2);
        // Only 'A' (ENABLE ALWAYS) is accepted. 'O' fires in an ordinary session but is skipped
        // under session_replication_role = replica (a pg_restore or a logical apply, where a link
        // change would then miss its version and its history row); 'D' (disabled) and 'R'
        // (replica only) do not fire for an ordinary SCIM write either.
        if (state == "A")
            enabled.emplace(PQgetvalue(r.get(), i, 0), PQgetvalue(r.get(), i, 1));
    }
    for (const auto* table : kLinkTables) {
        for (const auto* trig : kTriggerNames) {
            if (!enabled.contains({table, trig}))
                note(std::string("scim_store.") + table + " " + trig);
        }
    }
    if (missing.empty())
        return std::nullopt;
    return "the account-to-person link machinery is missing, or a link trigger is not ENABLE "
           "ALWAYS (" + missing + "); account-to-person versions and history would miss link "
           "changes; see docs/user-manual/server-admin.md, Account-to-person store: link triggers";
}

std::vector<HumanRoot> AccountPersonStore::resolve(std::span<const std::string> principals) const {
    if (principals.empty())
        return {};
    if (!open_) {
        auto closed = unresolved_all(principals);
        count_unresolved(closed);
        return closed;
    }
    std::vector<HumanRoot> result;
    std::string error;
    const bool ok = pool_.with_txn_for(kReadTimeout, [&](PGconn* c) {
        if (!exec_ok(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY") ||
            !exec_ok(c, "SET LOCAL statement_timeout = '3s'")) {
            error = "transaction setup failed";
            return false;
        }
        auto r = read_roots(c, principals, /*lock=*/false);
        if (!r) {
            error = r.error();
            return false;
        }
        result = roots_of(std::move(*r));
        return true;
    });
    if (!ok) {
        log_degraded("resolve", error.empty() ? std::string("no connection") : error);
        result = unresolved_all(principals);
    }
    count_unresolved(result);
    return result;
}

std::vector<HumanRoot> AccountPersonStore::resolve_on(pg_conn* held,
                                                   std::span<const std::string> principals) const {
    if (held == nullptr)
        return resolve(principals);
    auto r = read_versions_in_txn(held, principals);
    std::vector<HumanRoot> roots;
    if (!r) {
        log_degraded("resolve_on", r.error());
        roots = unresolved_all(principals);
    } else {
        roots = std::move(*r);
    }
    count_unresolved(roots);
    return roots;
}

void AccountPersonStore::set_metrics(yuzu::MetricsRegistry* metrics) {
    metrics_ = metrics;
    if (metrics_ == nullptr)
        return;
    metrics_->describe(kUnresolvedMetric,
                       "Person-mapping roots the resolver answered unresolved, by reason "
                       "(read_failed: the mapping store could not be read, transient; "
                       "ambiguous_link, too_many_splits, name_invalid: permanent). Every "
                       "four-eyes decision that meets one is refused or, for a reject through a "
                       "permanent cause, noted.",
                       "counter");
    for (const auto cause : kUnresolvedReasons)
        metrics_->counter(kUnresolvedMetric, {{"reason", std::string(unresolved_cause_name(cause))}});
    metrics_->describe(kWriteMetric,
                       "Account-to-person mapping writes (the set and clear calls of REST and "
                       "MCP) by op and result: changed, unchanged (a no-op), invalid_principal, "
                       "invalid_person, store_unavailable (nothing changed when the failure came "
                       "before the COMMIT; the outcome is unknown when the COMMIT was not "
                       "acknowledged), audit_failed (nothing changed).",
                       "counter");
    for (const auto op : kWriteOps)
        for (const auto result : kWriteResults)
            metrics_->counter(kWriteMetric,
                              {{"op", std::string(op)}, {"result", std::string(result)}});
}

void AccountPersonStore::count_unresolved(const std::vector<HumanRoot>& roots) const {
    if (metrics_ == nullptr)
        return;
    for (const auto& r : roots) {
        if (r.kind != HumanRootKind::kUnresolved)
            continue;
        // A default-constructed unresolved root (cause kNone) reads as transient (human_root.hpp).
        const auto cause = r.cause == UnresolvedCause::kNone ? UnresolvedCause::kReadFailed : r.cause;
        metrics_->counter(kUnresolvedMetric, {{"reason", std::string(unresolved_cause_name(cause))}})
            .increment();
    }
}

void AccountPersonStore::count_write(
    std::string_view op, const std::expected<MappingWriteOutcome, MappingWriteError>& result) const {
    if (metrics_ == nullptr)
        return;
    const std::string_view name = result ? (result->changed ? "changed" : "unchanged")
                                         : mapping_write_error_name(result.error());
    metrics_->counter(kWriteMetric, {{"op", std::string(op)}, {"result", std::string(name)}})
        .increment();
}

std::expected<std::vector<HumanRoot>, std::string>
AccountPersonStore::read_versions_in_txn(PGconn* conn,
                                         std::span<const std::string> principals) const {
    if (!open_)
        return std::unexpected(std::string("account person store is not open"));
    if (conn == nullptr)
        return std::unexpected(std::string("no connection"));
    auto r = read_roots(conn, principals, /*lock=*/true);
    if (!r)
        return std::unexpected(r.error());
    return roots_of(std::move(*r));
}

std::expected<MappingWriteOutcome, MappingWriteError>
AccountPersonStore::set_person(const std::string& principal, const std::string& person_id,
                               const AuditEvent& audit_template) {
    auto result = is_valid_person_id(person_id)
                      ? write_person(principal, person_id, audit_template)
                      : std::expected<MappingWriteOutcome, MappingWriteError>(
                            std::unexpected(MappingWriteError::kInvalidPerson));
    count_write("set", result);
    return result;
}

std::expected<MappingWriteOutcome, MappingWriteError>
AccountPersonStore::clear_person(const std::string& principal, const AuditEvent& audit_template) {
    auto result = write_person(principal, std::nullopt, audit_template);
    count_write("clear", result);
    return result;
}

std::expected<MappingWriteOutcome, MappingWriteError>
AccountPersonStore::write_person(const std::string& principal,
                                 const std::optional<std::string>& person_id,
                                 const AuditEvent& audit_template) {
    if (!is_mappable_principal(principal))
        return std::unexpected(MappingWriteError::kInvalidPrincipal);
    // No transaction was ever begun: certain, nothing was changed.
    if (!open_)
        return std::unexpected(MappingWriteError::kStoreUnavailableNoChange);
    if (audit_ == nullptr) {
        spdlog::error("AccountPersonStore: no audit store, so a mapping change cannot be "
                      "recorded and is refused");
        return std::unexpected(MappingWriteError::kAuditFailed);
    }
    MappingWriteOutcome out;
    bool audit_failed = false;
    // True only when the callback finished every statement and asked for the COMMIT. A failure
    // with this still false happened before any COMMIT was sent (no connection, BEGIN, a
    // statement), so the transaction was rolled back and the answer is certain.
    bool asked_to_commit = false;
    std::string error;
    const bool committed = pool_.with_txn_for(kWriteTimeout, [&](PGconn* c) {
        if (!exec_ok(c, "SET LOCAL lock_timeout = '2s'") ||
            !exec_ok(c, "SET LOCAL statement_timeout = '5s'")) {
            error = "transaction setup failed";
            return false;
        }
        // Make sure the row exists, then lock it FOR UPDATE: the lock every mapping writer takes
        // and the in-transaction reader's FOR SHARE waits on. The version below is drawn only
        // after this lock is held, so it never moves backwards (see the link trigger).
        auto ins = pg::exec_params(c,
                                   "INSERT INTO account_person_store.principal_version (principal) "
                                   "VALUES ($1) ON CONFLICT (principal) DO NOTHING",
                                   std::vector<std::string>{principal});
        if (!ins.ok()) {
            error = result_error(ins, "insert row");
            return false;
        }
        auto cur = pg::exec_params(c,
                                   "SELECT person_id, manual_version "
                                   "FROM account_person_store.principal_version "
                                   "WHERE principal = $1 FOR UPDATE",
                                   std::vector<std::string>{principal});
        if (!cur.ok() || PQntuples(cur.get()) != 1) {
            error = result_error(cur, "lock row");
            return false;
        }
        const bool had = PQgetisnull(cur.get(), 0, 0) == 0;
        out.previous_person = had ? std::string(PQgetvalue(cur.get(), 0, 0)) : std::string{};
        out.manual_version = to_i64(PQgetvalue(cur.get(), 0, 1));
        const bool same = person_id ? (had && out.previous_person == *person_id) : !had;
        if (!same) {
            const std::vector<std::optional<std::string>> params{principal, person_id,
                                                                 audit_template.principal};
            auto upd = pg::exec_params(
                c,
                "UPDATE account_person_store.principal_version "
                "SET person_id = $2, "
                "    manual_version = nextval('account_person_store.mapping_version_seq'), "
                "    manual_changed_at = now(), manual_changed_by = $3 "
                "WHERE principal = $1 RETURNING manual_version",
                params);
            if (!upd.ok() || PQntuples(upd.get()) != 1) {
                error = result_error(upd, "update row");
                return false;
            }
            out.manual_version = to_i64(PQgetvalue(upd.get(), 0, 0));
            out.changed = true;
        }
        out.person = person_id.value_or(std::string{});
        const std::string names[1] = {principal};
        auto root = read_roots(c, names, /*lock=*/false);
        if (!root) {
            error = root.error();
            return false;
        }
        out.root = std::move((*root)[0].root);
        if (!out.changed) {
            asked_to_commit = true;
            return true;
        }
        AuditEvent ev = audit_template;
        ev.action = person_id ? kSetAction : kClearAction;
        ev.result = "success";
        ev.target_type = kAuditTargetType;
        ev.target_id = rbac_audit_target(principal);
        ev.detail = "person=" + ::yuzu::log_token(out.person) +
                    " previous=" + ::yuzu::log_token(out.previous_person) +
                    " manual_version=" + std::to_string(out.manual_version) +
                    " effective_person=" + ::yuzu::log_token(out.root.person_id) +
                    " effective_source=" + std::string(person_source_name(out.root.source)) +
                    " effective_version=" + std::to_string(out.root.version);
        if (!audit_->log_in_txn(c, ev)) {
            audit_failed = true;
            return false;
        }
        asked_to_commit = true;
        return true;
    });
    if (!committed) {
        if (audit_failed)
            return std::unexpected(MappingWriteError::kAuditFailed);
        // Certain (nothing was changed) when no COMMIT was ever asked for; unknown otherwise.
        const bool outcome_unknown = asked_to_commit;
        const std::string reason =
            !error.empty()      ? error
            : outcome_unknown   ? std::string("the COMMIT was not acknowledged")
                                : std::string("no connection, or the transaction could not start");
        // One throttle key per outcome: a "nothing was changed" line must not silence a later
        // unknown-outcome one.
        if (warn_throttle().should_warn(outcome_unknown ? "write_unknown" : "write_no_change"))
            spdlog::warn("AccountPersonStore: mapping write failed ({}); {} (repeats of this line "
                         "are logged at most once a minute)",
                         reason, outcome_unknown ? "the outcome is unknown" : "nothing was changed");
        else
            spdlog::debug("AccountPersonStore: mapping write failed ({}); {}", reason,
                          outcome_unknown ? "the outcome is unknown" : "nothing was changed");
        return std::unexpected(outcome_unknown ? MappingWriteError::kStoreUnavailable
                                               : MappingWriteError::kStoreUnavailableNoChange);
    }
    if (out.changed)
        audit_->count_committed("success");
    return out;
}

std::optional<AccountPersonList> AccountPersonStore::list(std::size_t limit) const {
    if (!open_)
        return std::nullopt;
    limit = std::clamp<std::size_t>(limit, 1, kAccountPersonListMaxLimit);
    AccountPersonList result;
    std::string error;
    const bool ok = pool_.with_txn_for(kReadTimeout, [&](PGconn* c) {
        if (!exec_ok(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY") ||
            !exec_ok(c, "SET LOCAL statement_timeout = '5s'")) {
            error = "transaction setup failed";
            return false;
        }
        auto names_r = pg::exec_params(
            c,
            "SELECT p FROM ("
            "  SELECT principal AS p FROM account_person_store.principal_version "
            "   WHERE person_id IS NOT NULL "
            "  UNION SELECT 'oidc:' || iss || '#' || sub FROM scim_store.identity_links "
            "  UNION SELECT 'saml:' || entity_id || '#' || name_id "
            "   FROM scim_store.saml_identity_links"
            ") s ORDER BY p LIMIT $1::bigint",
            std::vector<std::string>{std::to_string(limit + 1)});
        if (!names_r.ok()) {
            error = result_error(names_r, "list names");
            return false;
        }
        std::vector<std::string> names;
        for (int i = 0; i < PQntuples(names_r.get()); ++i)
            names.emplace_back(PQgetvalue(names_r.get(), i, 0));
        if (names.size() > limit) {
            result.truncated = true;
            names.resize(limit);
        }
        auto roots = read_roots(c, names, /*lock=*/false);
        if (!roots) {
            error = roots.error();
            return false;
        }
        for (auto& r : *roots)
            result.entries.push_back(AccountPersonEntry{std::move(r.root),
                                                        std::move(r.hand_set_person),
                                                        std::move(r.hand_set_by)});
        return true;
    });
    if (!ok) {
        if (warn_throttle().should_warn("list"))
            spdlog::warn("AccountPersonStore::list: read failed ({}) (repeats of this line are "
                         "logged at most once a minute)",
                         error.empty() ? std::string("no connection") : error);
        else
            spdlog::debug("AccountPersonStore::list: read failed ({})",
                          error.empty() ? std::string("no connection") : error);
        return std::nullopt;
    }
    return result;
}

} // namespace yuzu::server
