#include "software_hosts_model.hpp"

#include "ascii_fold.hpp"
#include "inventory_blob_v3.hpp"
#include "list_keyset.hpp"
#include "model_param_helpers.hpp"
#include "offline_endpoint_types.hpp"
#include "software_catalog_rules.hpp"

#include <yuzu/log_token.hpp>

#include <unordered_set>
#include <utility>

namespace yuzu::server::software_hosts {

namespace sc = software_catalog;

namespace {

using model_detail::first_param_or_empty;
using model_detail::fnv1a_hex16;
using model_detail::is_lower_hex16;
using model_detail::length_prefixed;
using model_detail::parse_nonneg;
using model_detail::read_length_prefixed;
using model_detail::split;
using model_detail::valid_text;
using ::yuzu::server::keyset::b64url_decode;
using ::yuzu::server::keyset::b64url_encode;

} // namespace

// ── Parameters ───────────────────────────────────────────────────────────────

std::expected<HostsRequest, std::string> parse_hosts_params(const Params& p) {
    HostsRequest r;
    std::string search = first_param_or_empty(p, "q");
    r.cursor = first_param_or_empty(p, "cursor");
    const std::string before = first_param_or_empty(p, "last_synced_before");
    const std::string limit = first_param_or_empty(p, "limit");
    const std::string coverage = first_param_or_empty(p, "component_coverage");
    std::string kind = first_param_or_empty(p, "component_kind");
    if (auto bad = swc::text_error({&search, &r.cursor, &before, &coverage, &kind}, {}))
        return std::unexpected(*bad);
    r.q = sc::clamp_utf8(search, sc::kSearchMaxBytes);
    if (r.cursor.size() > swc::kCursorMaxBytes)
        return std::unexpected("invalid cursor");
    if (!before.empty()) {
        const auto v = parse_nonneg(before);
        if (!v)
            return std::unexpected("invalid last_synced_before (expected a non-negative epoch)");
        r.last_synced_before = *v;
    }
    if (!coverage.empty() && coverage != "incomplete")
        return std::unexpected("invalid component_coverage (expected incomplete)");
    if (!kind.empty() && kind != "java" && kind != "native" && kind != "python" && kind != "node")
        return std::unexpected("invalid component_kind (expected java, native, python or node)");
    if (!kind.empty() && coverage.empty())
        return std::unexpected("component_kind requires component_coverage=incomplete");
    r.component_incomplete = !coverage.empty();
    r.component_kind = std::move(kind);
    const auto lim = swc::read_limit(limit, swc::kCatalogueDefaultLimit, swc::kCataloguePageMax);
    if (!lim)
        return std::unexpected(lim.error());
    r.limit = *lim;
    return r;
}

// ── Search ───────────────────────────────────────────────────────────────────

std::expected<authz::VisibleSet, std::string>
resolve_host_search(std::string_view q, const Roster& roster, const authz::VisibleSet& scope) {
    if (q.empty())
        return scope;
    const std::string needle = ascii_lower(q);
    std::unordered_set<std::string> hits;
    for (const auto& [id, host] : roster) {
        if (!authz::in_scope(scope, id)) // cut to the caller's scope BEFORE matching or counting
            continue;
        if (ascii_lower(host).find(needle) == std::string::npos &&
            ascii_lower(id).find(needle) == std::string::npos)
            continue;
        hits.insert(id);
        if (hits.size() > swc::kScopePushdownMaxIds)
            return std::unexpected(std::string(kSearchTooBroad));
    }
    return authz::VisibleSet{std::move(hits)};
}

// ── Fingerprint, audit targets, cursor ───────────────────────────────────────

std::string hosts_fingerprint(const HostsRequest& rq) {
    const std::string before = std::to_string(rq.last_synced_before);
    std::string in = "hosts" + length_prefixed({&rq.q, &before});
    // Appended only when set, so an unfiltered cursor keeps the fingerprint it always had.
    if (rq.component_incomplete)
        in += "|incomplete" + length_prefixed({&rq.component_kind});
    return fnv1a_hex16(in);
}

std::string audit_target(const HostsRequest& rq) {
    std::string out = "hosts:fleet";
    if (!rq.q.empty())
        out += ";q=" + ::yuzu::log_token(rq.q);
    if (rq.last_synced_before > 0)
        out += ";last_synced_before=" + std::to_string(rq.last_synced_before);
    if (rq.component_incomplete)
        out += ";component_coverage=incomplete";
    if (!rq.component_kind.empty())
        out += ";component_kind=" + ::yuzu::log_token(rq.component_kind);
    return out;
}

std::string audit_target_host(std::string_view agent_id) {
    return "host=" + ::yuzu::log_token(std::string(agent_id));
}

std::string encode_hosts_cursor(const std::string& after_agent_id, std::int64_t skip,
                                std::string_view fp) {
    const std::string s = std::to_string(skip);
    std::string out = "h1:";
    out += fp;
    out += ':';
    out += b64url_encode(length_prefixed({&after_agent_id, &s}));
    return out;
}

std::expected<std::pair<std::string, std::int64_t>, swc::CursorError>
decode_hosts_cursor(std::string_view token, std::string_view fp) {
    const auto parts = split(token, ':');
    if (parts.size() != 3 || parts[0] != "h1" || !is_lower_hex16(parts[1]))
        return std::unexpected(swc::CursorError::kMalformed);
    const auto payload = b64url_decode(parts[2]);
    if (!payload)
        return std::unexpected(swc::CursorError::kMalformed);
    const auto fields = read_length_prefixed(*payload, 2);
    if (!fields)
        return std::unexpected(swc::CursorError::kMalformed);
    const auto skip = parse_nonneg((*fields)[1]);
    if (!skip || !valid_text((*fields)[0]))
        return std::unexpected(swc::CursorError::kMalformed);
    if (parts[1] != fp)
        return std::unexpected(swc::CursorError::kFilterMismatch);
    if (*skip > swc::kWideScopeMaxSkip)
        return std::unexpected(swc::CursorError::kScanLimit);
    return std::pair{std::string((*fields)[0]), *skip};
}

HostsQuery make_query(const HostsRequest& rq) {
    HostsQuery q;
    q.last_synced_before = rq.last_synced_before;
    q.component_incomplete = rq.component_incomplete;
    q.component_kind = rq.component_kind;
    q.limit = static_cast<int>(rq.limit);
    return q;
}

SoftwareHostQuery store_query(const HostsQuery& q) {
    SoftwareHostQuery s = q;
    s.after_agent_id = q.after;
    return s;
}

std::expected<HostsPage, std::optional<swc::CursorError>>
read_hosts_page(const HostsReader& read, const HostsRequest& rq, const authz::VisibleSet& scope) {
    return swc::read_scoped_page<HostsOps>(read, make_query(rq), rq.cursor, hosts_fingerprint(rq),
                                           scope);
}

// ── JSON ─────────────────────────────────────────────────────────────────────

nlohmann::json host_row_json(const SoftwareHostRow& r, const software_list::DeviceFacts& facts) {
    nlohmann::json facets = nlohmann::json::array();
    for (const auto& f : r.facets) {
        // The component facet's row status reads its token (a partial walk is never `current`).
        const auto row_status = f.facet == kComponentsFacet
                                    ? software_list::derive_component_status(f.status, f.enabled,
                                                                             f.token, false)
                                    : software_list::derive_status(f.status, f.enabled, false);
        facets.push_back({{"facet", f.facet},
                          {"status", f.status},
                          {"row_status", row_status},
                          {"token", f.token},
                          {"enabled", f.enabled},
                          {"last_confirmed_at",
                           f.last_confirmed_at == 0 ? nlohmann::json(nullptr)
                                                    : nlohmann::json(f.last_confirmed_at)},
                          {"duration_ms", f.duration_ms},
                          {"bytes_read", f.bytes_read}});
    }
    const auto host = facts.hostname.find(r.agent_id);
    return {{"agent_id", r.agent_id},
            {"hostname", host == facts.hostname.end() || host->second.empty()
                             ? nlohmann::json(nullptr)
                             : nlohmann::json(host->second)},
            {"last_seen", r.last_seen},
            {"facets", std::move(facets)}};
}

nlohmann::json hosts_response_json(const std::vector<SoftwareHostRow>& rows,
                                   const software_list::DeviceFacts& facts,
                                   std::string_view next_cursor, std::int64_t devices_omitted,
                                   bool roster_truncated) {
    nlohmann::json hosts = nlohmann::json::array();
    for (const auto& r : rows)
        hosts.push_back(host_row_json(r, facts));
    return {{"hosts", std::move(hosts)},
            {"count", rows.size()},
            {"next_cursor", next_cursor.empty() ? nlohmann::json(nullptr)
                                                : nlohmann::json(std::string(next_cursor))},
            {"devices_omitted", devices_omitted},
            {"roster_truncated", roster_truncated},
            {"roster_cap", kOfflineRosterRowCap}};
}

nlohmann::json host_detail_json(const nlohmann::json& host, const nlohmann::json& installs_page) {
    return {{"host", host},
            {"software", installs_page.value("software", nlohmann::json::array())},
            {"count", installs_page.value("count", 0)},
            {"next_cursor", installs_page.contains("next_cursor") ? installs_page["next_cursor"]
                                                                  : nlohmann::json(nullptr)}};
}

} // namespace yuzu::server::software_hosts
