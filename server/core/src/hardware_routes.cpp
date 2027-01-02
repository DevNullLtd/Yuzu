/// @file hardware_routes.cpp
/// /hardware route registration — the page shells + the read-only HTMX fragments +
/// the REST v1 twins (`GET /api/v1/hardware`, `GET /api/v1/hardware/{id}`,
/// `GET /api/v1/hardware/{id}/actions`, and the bulk `GET /api/v1/hardware-ci` keyset page of
/// stored CI rows), all
/// self-registered on the shared `HttpRouteSink` (the preflight_routes.cpp pattern)
/// so this module owns its own REST surface without growing rest_api_v1.cpp's
/// register_routes argument list. Renderers live in hardware_ui.cpp; query/sort/
/// filter/paginate/JSON logic in hardware_list_model.{hpp,cpp}.

#include "hardware_routes.hpp"
#include "rest_admin_session_denials.hpp" // deny_service_scoped_token / deny_engine_session / deny_mcp_token_session
#include "query_int_parse.hpp" // parse_query_int / strict_stoi / strict_stoll (#4644)

#include "app_shell.hpp"
#include "execution_scope_rules.hpp" // execution_owner_key (the sync status route)
#include "forensics_read_audit.hpp" // #4990: response.forensics.read
#include "authz_model.hpp"          // authz::in_scope
#include "device_removals_epoch_bump.hpp"
#include "device_removals_page_model.hpp"
#include "hardware_ci_page_model.hpp"
#include "http_route_sink.hpp"
#include "model_param_helpers.hpp" // model_detail::to_params
#include "rest_a4_envelope_http.hpp" // detail::a4_error, ensure_correlation_id
#include "rest_audit.hpp"            // detail::emit_behavioral_audit, try_persist_audit
#include "body_cap_policy.hpp"        // resolve_body_cap (the pre-routing twin of kBodyMaxBytes)

#include <yuzu/server/auth_types.hpp> // auth::kMaxAgentIdLength

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <expected>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_set>

// Shared full-page shell (defined at GLOBAL scope in guardian_page_ui.cpp).
extern const char* const kGuardianDetailPageHtml;

namespace yuzu::server {

namespace {

// The handler's own body bound and the pre-routing cap table must agree (the revocation-source
// precedent): this assert IS the enforcement of the pair, a change to either fails the build.
static_assert(resolve_body_cap("POST", "/api/v1/inventory/removals/epoch-bump").max_body_bytes ==
                  device_removals_epoch_bump::kBodyMaxBytes,
              "body_cap_policy.hpp's /api/v1/inventory/removals/epoch-bump row must mirror "
              "device_removals_epoch_bump::kBodyMaxBytes");

void send_html(httplib::Response& res, std::string body) {
    res.set_content(std::move(body), "text/html; charset=utf-8");
}

std::string page_shell(const std::string& title, const std::string& fragment_url) {
    std::string html(kGuardianDetailPageHtml);
    auto sub = [&](const std::string& tok, const std::string& val) {
        for (auto p = html.find(tok); p != std::string::npos; p = html.find(tok, p + val.size()))
            html.replace(p, tok.size(), val);
    };
    sub("{{TITLE}}", title);
    sub("{{FRAGMENT}}", fragment_url);
    // The shared dialog module, the estate controller (quarantine, stored-data removal) and the
    // tags/properties controls load after the template's own scripts, in that order. The shell is
    // shared with pages that load none of them, so only this route family adds them.
    // Same-origin static files: the dashboard CSP needs no change.
    if (const auto end = html.rfind("</body>"); end != std::string::npos)
        html.insert(end, "<script src=\"/static/yuzu-dialog.js\" defer></script>"
                         "<script src=\"/static/yuzu-estate.js\" defer></script>"
                         "<script src=\"/static/yuzu-device-data.js\" defer></script>\n");
    // test_nav_shells.cpp pins that the shared shell carries the marker apply_shell fills.
    return shell::apply_shell(std::move(html), {.active_key = "hardware"});
}

std::string url_encode_id(const std::string& s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
            c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

std::string hw_lens_or_overview(const std::string& raw, bool containment_ui) {
    static constexpr std::string_view kLenses[] = {"overview", "software", "tags",  "dex",
                                                   "guardian", "live",     "actions"};
    for (const auto l : kLenses)
        if (raw == l)
            return raw;
    if (containment_ui && raw == "containment")
        return raw;
    return "overview";
}

std::int64_t now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
              std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// nullopt when `offset`/`limit` is present but not ONE base-10 integer: the caller
// answers 400 rather than serving a page the operator did not ask for (#4644).
std::optional<HardwareListQuery> query_from_request(const httplib::Request& req) {
    HardwareListQuery q;
    if (req.has_param("q")) q.q = req.get_param_value("q");
    if (req.has_param("os")) q.os = req.get_param_value("os");
    if (req.has_param("status")) q.status = req.get_param_value("status");
    if (req.has_param("sort")) q.sort = req.get_param_value("sort");
    if (req.has_param("dir")) q.desc = req.get_param_value("dir") == "desc";
    if (req.has_param("tag")) q.tag = req.get_param_value("tag");
    bool malformed = false;
    auto parse_u = [&](const char* name, std::size_t dflt) -> std::size_t {
        if (!req.has_param(name)) return dflt;
        const auto v = yuzu::server::parse_query_int<long long>(req.get_param_value(name));
        if (!v) { malformed = true; return dflt; }
        // A negative offset/limit is malformed (the other converted sites reject it too),
        // not a request for page 0.
        if (*v < 0) { malformed = true; return dflt; }
        return static_cast<std::size_t>(*v);
    };
    q.offset = parse_u("offset", 0);
    q.limit = parse_u("limit", 50);
    if (malformed)
        return std::nullopt;
    return q;
}

} // namespace

HwCiAffordances HardwareRoutes::affordances_for(const httplib::Request& req, const std::string& id,
                                                const HardwareCiDetail& detail) const {
    HwCiAffordances aff;
    using S = HwSyncAffordance::State;
    const bool online = detail.identity && detail.identity->online;
    const bool can_exec = deps_.scoped_probe_fn && deps_.scoped_probe_fn(req, "Execution", "Execute", id);
    if (detail.agent_version)
        aff.sync.agent_version = *detail.agent_version;
    if (!online || !detail.agent_version)
        aff.sync.state = S::Offline;
    else if (!can_exec)
        aff.sync.state = S::NoExecute;
    else if (!agent_supports_sync_now(*detail.agent_version))
        aff.sync.state = S::Unsupported;
    else
        aff.sync.state = S::Ready;
    aff.can_write_tags = deps_.scoped_probe_fn && deps_.scoped_probe_fn(req, "Tag", "Write", id);
    aff.can_read_guaranteed_state =
        deps_.scoped_probe_fn && deps_.scoped_probe_fn(req, "GuaranteedState", "Read", id);
    aff.containment_ui = deps_.containment_ui;
    return aff;
}

bool HardwareRoutes::poll_binds_(const auth::Session& session, const std::string& command_id,
                                 const std::string& plugin) const {
    // The helper refuses an unwired lookup, an unwired owner closure (an EMPTY RequireOwner::fn
    // fails closed) and a malformed id, all with no lookup and no count.
    RecordOwnerAdmitsFn admits;
    if (deps_.record_owner_admits_fn)
        admits = [this, &session](const CommandRecord& rec) {
            return deps_.record_owner_admits_fn(session, rec);
        };
    // No fixed action: the operator chose it.
    const auto verdict = decide_poll_record_bind(
        deps_.command_record_fn, command_id, plugin, std::nullopt, RequireOwner{std::move(admits)});
    // Only a real lookup degrade is counted: a miss, a mismatch or an owner refusal would signal
    // which command ids exist.
    if (!verdict.degrade_reason.empty() && deps_.poll_record_degrade_fn)
        deps_.poll_record_degrade_fn("hardware_ci", verdict.degrade_reason);
    return verdict.bound;
}

HwAgentOsFn HardwareRoutes::agent_os_from_ci(CiDetailFn ci_detail_fn) {
    if (!ci_detail_fn)
        return {};
    return [ci_detail_fn = std::move(ci_detail_fn)](const std::string& id) {
        const auto ident = ci_detail_fn(id, CiRead::RecordOnly).identity; // identity only
        return ident ? ident->os : std::string{};
    };
}

HwActionSources HardwareRoutes::action_sources() const {
    HwActionSources src;
    src.actions_fn = deps_.actions_fn;
    src.agent_os_fn = agent_os_from_ci(deps_.ci_detail_fn);
    src.classify_fn = deps_.classify_fn;
    src.schema_fn = deps_.schema_fn;
    src.manifest_fn = deps_.manifest_fn;
    src.action_descriptions = deps_.action_descriptions;
    return src;
}

void HardwareRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void HardwareRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    deps_ = std::move(deps);

    // -- Page shells (auth-only chrome; fragments carry the real gates) --
    sink.Get("/hardware", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = deps_.auth_fn(req, res);
        if (!session) { res.set_redirect("/login"); return; }
        res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
        send_html(res, page_shell("Yuzu \xE2\x80\x94 Hardware", "/fragments/hardware/list"));
    });

    sink.Get("/hardware/ci", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = deps_.auth_fn(req, res);
        if (!session) { res.set_redirect("/login"); return; }
        const std::string id = req.has_param("id") ? req.get_param_value("id") : "";
        res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
        // `lens` is forwarded so a link can open a specific lens (the row's Quarantine
        // link). It is only a hint here: the fragment applies the allowlist, and the value
        // is URL-encoded so it can never break out of the fragment URL.
        std::string fragment = "/fragments/hardware/ci?id=" + url_encode_id(id);
        if (req.has_param("lens"))
            fragment += "&lens=" + url_encode_id(req.get_param_value("lens"));
        send_html(res, page_shell("Yuzu \xE2\x80\x94 Hardware", fragment));
    });

    // -- Fragment: CI list --
    sink.Get("/fragments/hardware/list", [this](const httplib::Request& req, httplib::Response& res) {
        auto gate = deps_.fleet_read_fn ? deps_.fleet_read_fn(req, res, "Inventory", "Read")
                                       : authz::FleetReadGate{};
        if (!deps_.fleet_read_fn) {
            res.status = 503;
            send_html(res, "<div class=\"gp-placeholder\">Hardware list unavailable on this server.</div>");
            return;
        }
        if (!gate.admitted) return; // response already written by fleet_read_fn

        if (!deps_.roster_fn) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.devices", "failure",
                                            "Inventory", "fleet", "hardware roster provider unwired");
            send_html(res, "<div class=\"gp-placeholder\"><b>Hardware roster unavailable.</b> No "
                          "provider is wired on this server.</div>");
            return;
        }
        const InventoryDevicesResult all = deps_.roster_fn();
        auto [scoped, omitted] = scoped_roster(all, gate.scope);

        const auto raw_opt = query_from_request(req);
        if (!raw_opt) {
            res.status = 400;
            send_html(res, "<div class=\"gp-placeholder\"><b>Bad request.</b> offset and limit "
                           "must be whole numbers.</div>");
            return;
        }
        auto raw = *raw_opt;
        auto normalised = normalise_hardware_query(raw);
        if (!normalised) {
            res.status = 400;
            send_html(res, "<div class=\"gp-placeholder\"><b>Bad request.</b> Unrecognised sort, "
                          "OS, or status filter, or invalid tag key.</div>");
            return;
        }
        const bool results_only = req.has_param("results_only") && req.get_param_value("results_only") == "1";
        if (all.roster_degraded) {
            // 200, not 5xx: htmx does not swap a failed response, so the banner
            // would never render. Mirrors the unwired arm above.
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, "inventory.devices", "failure",
                                                "Inventory", "fleet", "hardware roster read failed");
            HardwareListPage degraded;
            degraded.query = *normalised;
            degraded.containment_ui = deps_.containment_ui;
            send_html(res, render_hardware_list_fragment(
                               degraded, false, /*roster_unavailable=*/true, results_only,
                               /*tags_degraded=*/false, now_secs() * 1000));
            return;
        }
        HardwareListPage page = build_hardware_list_page(std::move(scoped), *normalised);
        page.roster_truncated = all.roster_truncated; // #5712: typed partial, served + flagged
        page.containment_ui = deps_.containment_ui;
        // DEX is scored ONLY on the page's rendered rows (device_routes.cpp's own
        // "score only rendered rows" rule) — a GROUP-BY per device is too costly to
        // run over the whole roster on every filter/sort/page click.
        if (deps_.dex_score_fn)
            for (auto& row : page.rows)
                row.dex_score = deps_.dex_score_fn(row.agent_id);

        // Quarantined pill. Phase 1 reads which of THIS PAGE's devices have an active record
        // (the read is restricted to the page's ids, so its cost is bounded by the page size
        // and nothing is shown yet). Only if there is a candidate does phase 2 make ONE
        // Security:Read list-gate decision (ADR-0017) and keep the candidates inside its
        // scope — so a caller without Security:Read, or a page with no quarantines, costs no
        // gate call and no denied audit row. The gate answers into a throwaway Response (the
        // list itself is the response): a 403 means "this caller may not see pills" and draws
        // none; an unavailable or unwired gate, or a degraded store, sets the banner flag and
        // no pill (absence is then not evidence).
        if (deps_.containment_ui && deps_.quarantine_list_fn && !page.rows.empty()) {
            std::vector<std::string> page_ids;
            page_ids.reserve(page.rows.size());
            for (const auto& row : page.rows)
                page_ids.push_back(row.agent_id);
            const auto candidates = deps_.quarantine_list_fn(&page_ids, 0);
            if (!candidates) {
                page.quarantine_degraded = true;
            } else if (!candidates->empty()) {
                httplib::Response gate_res;
                const authz::FleetReadGate qgate =
                    deps_.fleet_read_fn ? deps_.fleet_read_fn(req, gate_res, "Security", "Read")
                                        : authz::FleetReadGate{};
                if (qgate.admitted) {
                    for (const auto& r : *candidates)
                        if (authz::in_scope(qgate.scope, r.agent_id))
                            page.quarantined_ids.insert(r.agent_id);
                } else if (!deps_.fleet_read_fn || gate_res.status != 403) {
                    page.quarantine_degraded = true; // gate unwired/401/503: not a scope refusal
                }
            }
        }

        const bool persisted = detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, "inventory.devices", "success", "Inventory", "fleet",
            "hardware list: devices=" + std::to_string(page.total_matching) +
                " omitted=" + std::to_string(omitted) +
                (page.roster_truncated ? " roster_truncated=1" : ""));
        (void)persisted; // HTML fragment: set-and-proceed — the header is the signal

        send_html(res, render_hardware_list_fragment(page, all.ci_degraded, false, results_only,
                                                     all.tags_degraded, now_secs() * 1000));
    });

    // -- Fragment: CI record (overview / installed software / tags lenses) --
    sink.Get("/fragments/hardware/ci", [this](const httplib::Request& req, httplib::Response& res) {
        const std::string id = req.has_param("id") ? req.get_param_value("id") : "";
        if (id.empty()) {
            res.status = 400;
            send_html(res, "<div class=\"gp-placeholder\">Missing device id.</div>");
            return;
        }
        if (!auth::agent_id_is_audit_safe(id)) {
            res.status = 400;
            send_html(res, "<div class=\"gp-placeholder\">Invalid device id.</div>");
            return;
        }
        if (!deps_.scoped_perm_fn(req, res, "Inventory", "Read", id)) return;

        // Allowlisted: the value reaches the audit detail and echoed markup, so an unknown
        // or oversized `lens` falls back to the overview rather than being carried through.
        const std::string lens = hw_lens_or_overview(
            req.has_param("lens") ? req.get_param_value("lens") : std::string{}, deps_.containment_ui);
        const bool lens_only = req.has_param("lens_only") && req.get_param_value("lens_only") == "1";
        if (!deps_.ci_detail_fn) {
            res.status = 503;
            send_html(res, "<div class=\"gp-placeholder\">Hardware CI record unavailable on this "
                          "server.</div>");
            return;
        }
        // Sync-now poll parameters (round 2): await_since = the SERVER clock at request
        // time; n = attempt (1..30); command_id must be a __sync__- id so a guessed
        // id can't read another dispatch's result through this route.
        std::optional<std::int64_t> await_since;
        int attempt = 1;
        std::string command_id;
        if (req.has_param("await_since")) {
            // await_since is the freshness bound the poll waits past: a malformed value
            // must not read as "no bound" (the poll would then serve the STALE snapshot as
            // fresh), so it is a 400, not a silent default.
            await_since = yuzu::server::parse_query_int<long long>(req.get_param_value("await_since"));
            if (!await_since) {
                res.status = 400;
                res.set_content(detail::a4_error(res, "invalid numeric query parameter"),
                                "application/json");
                return;
            }
            if (req.has_param("n")) {
                try { attempt = std::clamp(std::stoi(req.get_param_value("n")), 1, 30); } catch (...) {}
            }
            if (req.has_param("command_id")) {
                command_id = req.get_param_value("command_id");
                if (command_id.size() > 64 || !command_id.starts_with("__sync__-")) {
                    res.status = 400;
                    send_html(res, "bad request");
                    return;
                }
            }
        }

        // Only the overview lens renders the stored sections, so only it reads them (one snapshot
        // with the record, the same read and verdict as the REST record). A sync-now poll tick reads
        // the record alone; when that record proves newer the page is rendered, so the sections are
        // read once, here, before the affordances and the audit row are taken from the detail that
        // is rendered. Every other lens stays record-only.
        const bool overview_lens = lens == "overview" || lens.empty();
        HardwareCiDetail detail =
            deps_.ci_detail_fn(id, overview_lens && !await_since ? CiRead::WithSections : CiRead::RecordOnly);
        bool newer = true;
        if (await_since) {
            if (overview_lens)
                newer = detail.ci.has_value() && detail.ci->has_value() &&
                        (**detail.ci).last_seen > *await_since;
            else if (lens == "software")
                newer = detail.software_last_seen && *detail.software_last_seen > *await_since;
            if (newer && overview_lens)
                detail = deps_.ci_detail_fn(id, CiRead::WithSections);
        }
        HwCiAffordances aff = affordances_for(req, id, detail);
        if (lens == "tags")
            aff.can_delete_tags = deps_.scoped_probe_fn && deps_.scoped_probe_fn(req, "Tag", "Delete", id);

        std::string verb = "inventory.device.ci";
        std::string state = !detail.ci.has_value() ? "store degraded"
                            : !detail.ci->has_value() ? "absent" : "found";
        const bool no_record = !detail.identity && (!detail.ci.has_value() || !detail.ci->has_value());
        if (detail.identity_degraded && no_record)
            state = "roster unreadable";
        else if (detail.identity_degraded)
            state += " identity=roster unreadable";
        // A failed read of the stored sections is a failed audit row, as on REST and MCP; the record
        // is still rendered, with the banner in place of the section tables.
        const bool sections_unreadable = detail.ci_sections && !*detail.ci_sections;
        if (sections_unreadable)
            state += " sections=unreadable";
        if (lens == "software") verb = "inventory.device.software";
        (void)detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, verb,
            detail.identity_degraded || sections_unreadable ? "failure" : "success", "Agent", id,
            "hardware CI lens=" + lens + " state=" + state +
                (await_since ? " await=" + std::to_string(attempt) : ""));

        if (await_since) {
            if (!newer) {
                // Early exit on an explicit refusal from the agent (e.g. a release 0.13.0
                // agent answering "plugin not found", or --inventory-disable).
                if (!command_id.empty() && deps_.responses_fn) {
                    // #4990: `command_id` is a client parameter, constrained above to a
                    // `__sync__-` id: the sync command is a fixed system one that is never
                    // Forensics-tier. The read excludes the Forensics plugins outright, so that
                    // does not rest on the id check alone.
                    const auto tier =
                        ResponseTierFilter::for_fixed_plugin_poll(deps_.forensics_plugins);
                    for (const auto& r : deps_.responses_fn(command_id, tier, id)) {
                        if (r.agent_id != id) continue;
                        if (r.status >= 2) {
                            send_html(res, render_hardware_sync_terminal(
                                               id, lens, r.output.empty() ? r.error_detail : r.output, false));
                            return;
                        }
                    }
                }
                if (attempt >= 30) {
                    send_html(res, render_hardware_sync_terminal(id, lens, "", true));
                    return;
                }
                send_html(res, render_hardware_sync_pending(id, lens, *await_since, attempt + 1, command_id));
                return;
            }
        }

        if (lens_only) {
            // Round-2 item 2: the tab bar renders once in the full record and is
            // absent from a lens-only body, so the "on" class never moved when an
            // operator clicked a different tab. Prepend it as an out-of-band swap —
            // it lives in the DOM as #hw-lens-bar and htmx patches it in place
            // alongside the innerHTML swap of #hw-ci-lens. The sync-now poll fires
            // this same lens_only path every 1-2s while waiting; it never needs the
            // bar re-swapped (the active tab hasn't changed), so it's skipped there.
            std::string body = render_hardware_lens_body(id, detail, lens, now_secs(), aff);
            if (!await_since)
                body = render_hardware_lens_bar(id, lens, /*oob=*/true, aff.containment_ui) + body;
            send_html(res, body);
        } else {
            send_html(res, render_hardware_ci_fragment(id, detail, lens, now_secs(), aff));
        }
    });

    // -- REST v1: POST /api/v1/hardware/{id}/sync — operator-requested sync-on-demand --
    // Gate = Execution:Execute scoped to the device (the same probe the Actions lens
    // uses: "make the agent run a collection now" is a device action, not an
    // inventory edit). Dispatch = SyncDispatchFn (system-reserved push, the Guardian
    // path). 202 means REQUESTED — the poll on /fragments/hardware/ci is the truth.
    sink.Post(R"(/api/v1/hardware/([^/]+)/sync)", [this](const httplib::Request& req,
                                                        httplib::Response& res) {
        detail::ensure_correlation_id(res);
        const std::string id = req.matches[1].str();
        if (!auth::agent_id_is_audit_safe(id)) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid device id"), "application/json");
            return;
        }
        if (!deps_.scoped_perm_fn(req, res, "Execution", "Execute", id)) return;
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, "hardware.device_sync")) return;

        std::string source = "all";
        if (!req.body.empty()) {
            auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (body.is_discarded() || !body.is_object()) {
                // Counted and audited like every other refusal in this family
                // (command_routes.cpp's equivalent malformed-body check) — this path
                // used to return 400 with no audit row at all (governance Gate 8).
                (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.sync.request", "denied",
                                                "Agent", id, "malformed JSON body");
                res.status = 400;
                res.set_content(detail::a4_error(res, "body must be a JSON object"), "application/json");
                return;
            }
            // A present-but-non-string "source" (e.g. {"source":123}) used to reach
            // body.value<string>(), which THROWS nlohmann::json::type_error on a type
            // mismatch — an uncaught throw here skips the audit call entirely and
            // degrades to a bare 500 with no A4 envelope (governance Gate 4
            // unhappy-path finding). Type-check first and audit it the same as any
            // other malformed body, never let the JSON library throw past this route.
            const auto it = body.find("source");
            if (it != body.end() && !it->is_string()) {
                (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.sync.request", "denied",
                                                "Agent", id, "source field is not a string");
                res.status = 400;
                res.set_content(detail::a4_error(res, "source must be a string"), "application/json");
                return;
            }
            source = (it != body.end()) ? it->get<std::string>() : "all";
        }
        static constexpr std::string_view kSources[] = {"installed_software", "app_perf", "device_ci",
                                                        "software_licensing", "protection",
                                                        "os_support",         "all"};
        if (std::find(std::begin(kSources), std::end(kSources), source) == std::end(kSources)) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.sync.request", "denied",
                                            "Agent", id, "bad source=" + source);
            res.status = 400;
            res.set_content(detail::a4_error(res, "source must be one of installed_software, app_perf, "
                                                  "device_ci, software_licensing, protection, os_support, all"),
                            "application/json");
            return;
        }
        if (!deps_.sync_dispatch_fn || !deps_.agent_version_fn) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.sync.request", "failure",
                                            "Agent", id, "sync dispatch unwired");
            res.status = 503;
            res.set_content(detail::a4_error(res, "sync-on-demand is unavailable on this server",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }
        const auto version = deps_.agent_version_fn(id);
        if (!version) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.sync.request", "no_agents",
                                            "Agent", id, "agent_offline");
            res.status = 503;
            res.set_content(detail::a4_error(res, "agent is not connected — sync needs a live session",
                                             {.retry_after_ms = 30000}),
                            "application/json");
            return;
        }
        if (!agent_supports_sync_now(*version)) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.sync.request", "denied",
                                            "Agent", id,
                                            "agent_version=" + *version + " predates sync-on-demand");
            res.status = 409;
            res.set_content(detail::a4_error(res, "agent " + *version +
                                                      " predates sync-on-demand (needs 0.13.1 or "
                                                      "later); restart or upgrade the agent"),
                            "application/json");
            return;
        }
        // Audit BEFORE dispatch and fail closed on a persist failure — a sync
        // request has a real side effect on the agent, so it follows the same
        // audit-then-act, 503-on-degrade contract as every other behavioural-data
        // route in this file (see GET /api/v1/hardware above), not the "dispatch
        // first" ordering this route used to have (governance Gate 2, HIGH).
        const bool persisted = detail::emit_behavioral_audit(deps_.audit_fn, req, res,
                                                              "inventory.sync.request", "requested",
                                                              "Agent", id, "source=" + source);
        if (!persisted) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "audit subsystem unavailable — request not served",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }
        // #7110: the `requested` row is stored, so decide the per-device gate AGAIN: a grant or a
        // JIT elevation withdrawn while the row was being written dispatches nothing. The dispatch
        // below authorizes as the system caller, so no layer past this one can see the operator's
        // grant. On a false return the gate has written its own refusal (403, or the 404 an
        // out-of-scope id collapses to); the row that exists gets its outcome, flagged with
        // `Sec-Audit-Failed` when it cannot be stored, since it is the only evidence the sync was
        // NOT requested of the agent. This recheck has no catch: a gate that throws (a store
        // fault) unwinds to the generic 500 and leaves the `requested` row with no outcome row.
        if (!deps_.scoped_perm_fn(req, res, "Execution", "Execute", id)) {
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, "inventory.sync.request",
                                                "failure", "Agent", id, "permission_revoked");
            return;
        }
        const auto r = deps_.sync_dispatch_fn(id, source);
        if (!r.sent) {
            // No second audit row here — matching the /api/v1/dex/devices/{id}/live
            // precedent this route otherwise follows: the pre-dispatch "requested"
            // row above is the durable evidence that the operator asked; whether an
            // agent was actually reached is reported by the response itself, never
            // a duplicate post-dispatch audit for the same request (governance
            // Gate 4 consistency finding — this route used to double-audit).
            res.status = 503;
            res.set_content(detail::a4_error(res, "agent is not reachable right now",
                                             {.retry_after_ms = 30000}),
                            "application/json");
            return;
        }
        nlohmann::json out = {
            {"data", {{"command_id", r.command_id},
                      {"source", source},
                      {"agents_reached", 1},
                      {"requested_at", now_secs()}}},
            {"meta", {{"api_version", "v1"}}},
        };
        res.status = 202;
        res.set_content(out.dump(), "application/json");
    });

    // -- REST v1: POST /api/v1/hardware/sync — "Sync now" for a scope (the Software page) --
    // One click, many devices. `scope` is __all__ / group:<id> / an agent id; `scope_expression`
    // is a scope DSL expression (software_sync_decision.hpp owns the request grammar and every
    // rule below). `confirm: true` is required for a whole group and the whole fleet;
    // `last_synced_before` (epoch seconds) asks only the devices whose last accepted report is older.
    // GATE: the type-level Execution:Execute check (sync_perm_fn = require_permission), which reads
    // GLOBAL grants only, so an operator whose Execute is limited to management groups gets 403
    // for every scope kind; then the same-site write gate (a cookie-session write must name this
    // site; token callers are exempt). The WHOLE FLEET also needs a fleet administrator: an
    // unfiltered Execution:Execute AND the global ManagementGroup:Write grant. WHO IS REACHED is
    // decided by `dispatch_confined_arms` (the system-reserved fan-out arm): the id list is
    // intersected with the caller's own Execution:Execute visible set at SEND time, so a hidden
    // device is never sent to. The resolver's narrowing (software_sync::resolve_targets) keeps the
    // counts and the audit row from describing devices the caller may not see.
    // The sequence (confirmation, run key and join, resolve, pacing admission, cooldown, audit,
    // dispatch) is software_sync::Runner, shared with the MCP tool sync_hardware_software.
    // There is no ceiling on the number of devices: the run is PACED. The agents are asked to fire
    // inside `delay_max_s` seconds under one per-process budget, so a large run is spread, not
    // refused; `delay_max_s` and `estimated_completion_at` are ESTIMATES (an agent whose own
    // scheduled sync is due sooner reports then, as a full send), and the budget bounds what the
    // server ASKS for, not the rate reports arrive at. A repeat of a request whose run is still
    // spreading JOINS it (202, `joined: true`, nothing sent); the cooldown (per group, per
    // operator's expression, or fleet) starts when the run does.
    // REACH: this server process only. Sessions and sends are per process, so an agent attached to
    // another replica has no session here and is not sent to. skipped_offline = candidates this
    // process did not reach that are not too old: no live session here (disconnected, or attached
    // to another server) or a send the live stream refused. A group or a named device lists its
    // disconnected members too; __all__ and a scope expression list only this process's sessions
    // plus the shared presence record, so a device offline everywhere is never counted. The counts
    // describe what THIS server could reach, not the fleet.
    // Audit BEFORE dispatch, fail closed (the whole-fleet row under its own verb). 202 means
    // REQUESTED: `agents_reached` is sessions that accepted the frame, not devices that have synced.
    static_assert(software_sync::kMaxIdLen == auth::kMaxAgentIdLength);
    sink.Post("/api/v1/hardware/sync", [this](const httplib::Request& req, httplib::Response& res) {
        namespace ss = software_sync;
        constexpr const char* kAction = "inventory.sync.request";
        constexpr const char* kFleetAction = "software_estate.sync.fleet_wide";
        detail::ensure_correlation_id(res);
        if (!deps_.sync_perm_fn || !deps_.auth_fn || !deps_.sync_runner) {
            // The derivation of "which devices may this caller sync" is this route's only
            // per-device authorization, so a missing dependency is a server misconfiguration
            // (500), not a transient outage, and it is audited. Nothing here may use the
            // dependencies that are missing; the audit sink is optional (audit-off is legal).
            (void)detail::try_persist_audit(deps_.audit_fn, req, kAction, "failure", "Scope", "",
                                            "sync fan-out unwired");
            res.status = 500;
            res.set_content(detail::a4_error(res, "sync fan-out is not configured on this server"),
                            "application/json");
            return;
        }
        if (!deps_.sync_perm_fn(req, res, "Execution", "Execute")) return;
        const auto session = deps_.auth_fn(req, res);
        if (!session) return;
        // This route's own same-site copy, after the permission gate, as defence in depth: the
        // pre-routing gate answers cookie writes first. Before anything is parsed, resolved,
        // slotted, audited or sent.
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, "hardware.sync")) return;

        const auto parsed = ss::parse_request(nlohmann::json::parse(req.body, nullptr, false));
        if (!parsed) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, kAction, "denied", "Scope", "",
                                            "bad request: " + parsed.error());
            res.status = 400;
            res.set_content(detail::a4_error(res, parsed.error()), "application/json");
            return;
        }

        // The audit sink for this request: refusals are best-effort rows, the pre-dispatch row
        // is fail closed (`emit_behavioral_audit` also marks the response Sec-Audit-Failed).
        ss::Audit audit;
        audit.note = [&](std::string_view result, std::string_view type, const std::string& id,
                         const std::string& detail_text) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, kAction, std::string(result),
                                            std::string(type), id, detail_text);
        };
        audit.persist = [&](std::string_view result, std::string_view type, const std::string& id,
                            const std::string& detail_text) {
            return detail::emit_behavioral_audit(deps_.audit_fn, req, res, kAction, std::string(result),
                                                 std::string(type), id, detail_text);
        };
        // A whole-fleet run is its own audit verb: it is the one request that touches every device.
        audit.persist_fleet_wide = [&](std::string_view result, std::string_view type, const std::string& id,
                                       const std::string& detail_text) {
            return detail::emit_behavioral_audit(deps_.audit_fn, req, res, kFleetAction,
                                                 std::string(result), std::string(type), id, detail_text);
        };
        const auto out = deps_.sync_runner->run(*session, *parsed, audit);
        if (out.status != ss::Status::Accepted) {
            // Both 429 refusals say how long to wait, rounded UP so a client never retries early.
            if (out.status == ss::Status::Cooldown || out.status == ss::Status::BudgetBusy)
                res.set_header("Retry-After", std::to_string((out.retry_after_ms.value_or(1000) + 999) / 1000));
            res.status = out.http;
            res.set_content(detail::a4_error(res, out.message, {.retry_after_ms = out.retry_after_ms}),
                            "application/json");
            return;
        }
        nlohmann::json body = {{"data", out.summary}, {"meta", {{"api_version", "v1"}}}};
        res.status = 202;
        res.set_content(body.dump(), "application/json");
    });

    // -- REST v1: GET /api/v1/hardware/sync/{execution_id} — how a sync run is going --
    // The execution record `POST /api/v1/hardware/sync` returns the id of. Same type-level
    // Execution:Execute gate as the POST. A caller reads only the runs it started, or any run when
    // its Execution:Execute is unfiltered; an unknown id, a run somebody else started and an
    // execution that is not a sync run are the SAME 404, so the route is not an oracle for ids.
    // A tracker read that fails is a retryable 503, never an empty 200.
    // `targeted` is the frames the registry accepted; `acknowledged` the agents that armed the
    // sync and `failed` the agents that answered with a failure. An agent answers when it ARMS the
    // sync, not when its report lands, so this counts requests taken up, not reports received
    // (a count of reports per run is not built here).
    sink.Get(R"(/api/v1/hardware/sync/([A-Za-z0-9_-]{1,128}))",
             [this](const httplib::Request& req, httplib::Response& res) {
        namespace ss = software_sync;
        detail::ensure_correlation_id(res);
        if (!deps_.sync_perm_fn || !deps_.auth_fn) {
            res.status = 500;
            res.set_content(detail::a4_error(res, "sync status is not configured on this server"),
                            "application/json");
            return;
        }
        if (!deps_.sync_perm_fn(req, res, "Execution", "Execute")) return;
        const auto session = deps_.auth_fn(req, res);
        if (!session) return;
        if (!deps_.sync_status_fn) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "sync status is unavailable on this server",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }
        const auto read = deps_.sync_status_fn(req.matches[1].str());
        const bool unfiltered =
            read && deps_.sync_unfiltered_fn && deps_.sync_unfiltered_fn(*session);
        // Visibility and the body are software_sync::sync_status's, the same function the MCP
        // tool get_software_sync_status calls.
        const bool owned = read && *read && execution_owner_key(*session).owns(**read);
        const auto status = ss::sync_status(read, owned, unfiltered);
        if (!status) {
            if (status.error() == ss::SyncStatusFault::kUnavailable) {
                res.status = 503;
                res.set_content(detail::a4_error(res, "sync status is unavailable right now",
                                                 {.retry_after_ms = 5000}),
                                "application/json");
                return;
            }
            res.status = 404;
            res.set_content(detail::a4_error(res, "sync run not found"), "application/json");
            return;
        }
        const nlohmann::json body = {{"data", *status}, {"meta", {{"api_version", "v1"}}}};
        res.status = 200;
        res.set_content(body.dump(), "application/json");
    });

    // -- REST v1: GET /api/v1/hardware --
    sink.Get("/api/v1/hardware", [this](const httplib::Request& req, httplib::Response& res) {
        detail::ensure_correlation_id(res);
        if (!deps_.fleet_read_fn) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware service unavailable"), "application/json");
            return;
        }
        auto gate = deps_.fleet_read_fn(req, res, "Inventory", "Read");
        if (!gate.admitted) return;

        if (!deps_.roster_fn) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.devices", "failure",
                                            "Inventory", "fleet", "hardware roster provider unwired");
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware roster unavailable"), "application/json");
            return;
        }
        const InventoryDevicesResult all = deps_.roster_fn();
        auto [scoped, omitted] = scoped_roster(all, gate.scope);

        const auto raw_opt = query_from_request(req);
        if (!raw_opt) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid numeric query parameter"),
                            "application/json");
            return;
        }
        auto raw = *raw_opt;
        auto normalised = normalise_hardware_query(raw);
        if (!normalised) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "unrecognised sort, os, or status token or invalid tag key"),
                            "application/json");
            return;
        }
        if (all.roster_degraded) {
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, "inventory.devices", "failure",
                                                "Inventory", "fleet", "hardware roster read failed");
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware roster unavailable",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }
        HardwareListPage page = build_hardware_list_page(std::move(scoped), *normalised);
        page.roster_truncated = all.roster_truncated; // #5712: typed partial, served + flagged
        if (deps_.dex_score_fn)
            for (auto& row : page.rows)
                row.dex_score = deps_.dex_score_fn(row.agent_id);

        const bool persisted = detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, "inventory.devices", "success", "Inventory", "fleet",
            "hardware list (REST): devices=" + std::to_string(page.total_matching) +
                " omitted=" + std::to_string(omitted) +
                (page.roster_truncated ? " roster_truncated=1" : ""));
        if (!persisted) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "audit subsystem unavailable — request not served",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }

        nlohmann::json body = hardware_list_json(page, all.ci_degraded, omitted, all.tags_degraded,
                                                 now_secs() * 1000);
        nlohmann::json out = {
            {"data", body},
            {"pagination", {{"total", page.total_matching}, {"start", page.query.offset},
                            {"page_size", page.query.limit}}},
            {"meta", {{"api_version", "v1"}}},
        };
        res.set_content(out.dump(), "application/json");
    });

    // -- REST v1: GET /api/v1/hardware-ci: the bulk CI read, one keyset page per call --
    // A sibling segment, not a child of `/api/v1/hardware`: `GET /api/v1/hardware/{id}` matches any
    // single segment, so the bulk read keeps its own prefix and a device whose agent_id is literally
    // `ci` stays reachable through the per-id route.
    //
    // Reads the stored `device_ci` rows directly (NOT the 30-day roster `GET /api/v1/hardware`
    // rebuilds on every request), ordered by agent_id, with the caller's scope pushed into SQL
    // (a scope over hardware_ci_page::kMaxPushdownScopeIds ids with no agent_id is a 400, never a
    // post-filtered read); the page logic is hardware_ci_page_model.hpp. SOLE gate: fleet_read_fn
    // (never stacked).
    // Serial / system UUID / MAC / chassis and board serials are behavioural PII, so each served
    // page is ONE `inventory.devices.ci` audit row written AFTER the read (it carries the row
    // count) and FAIL-CLOSED: a row that does not persist withholds the page.
    sink.Get("/api/v1/hardware-ci", [this](const httplib::Request& req, httplib::Response& res) {
        detail::ensure_correlation_id(res);
        if (!deps_.fleet_read_fn) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware service unavailable"), "application/json");
            return;
        }
        auto gate = deps_.fleet_read_fn(req, res, "Inventory", "Read");
        if (!gate.admitted) return;

        if (!deps_.ci_page_reader) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.devices.ci", "failure",
                                            "Inventory", "fleet", "hardware CI provider unwired");
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware CI records unavailable"), "application/json");
            return;
        }
        const auto parsed = hardware_ci_page::parse_params(model_detail::to_params(req.params));
        if (!parsed) {
            res.status = 400;
            res.set_content(detail::a4_error(res, parsed.error()), "application/json");
            return;
        }
        const hardware_ci_page::Request& rq = *parsed;
        // `deps_.ci_collation_gate` is the collation gate (device_ci_read_gate.hpp): not Trusted
        // refuses the page before the store is asked. Null means no gate was wired (tests only).
        // `deps_.ci_read_slots` is the bulk-read concurrency cap (bulk_read_slots.hpp), held across
        // the store call and this page's access-audit write (Page::hold); a point read (agent_id)
        // takes none. Null means no cap (tests only).
        // `with_watermark` stamps `next_changed_since` on a FIRST page only (no cursor, no agent_id)
        // while its slot is STILL held (the watermark read is inside the cap); an unwired or failed
        // provider turns a first page into the kDegraded answer below (a 503), never a first page
        // without the field. A cursor page and a point read are served as read, with no watermark
        // read and no `next_changed_since` key.
        auto read = hardware_ci_page::with_watermark(
            hardware_ci_page::read_page(deps_.ci_page_reader, rq, gate.scope,
                                        deps_.ci_collation_gate, deps_.ci_read_slots,
                                        hardware_ci_page::kRestRowBudgetBytes),
            rq, deps_.ci_watermark_fn);
        if (!read) {
            // ONE answer per failure, shared with MCP (hardware_ci_page::describe_read_error): a
            // scope too wide is TERMINAL (400, no retry hint, audited as a refusal with no count),
            // a refused cursor is a 400 with no row, and a failed store read is a 503 with a retry
            // hint and is never an empty page (ADR-0016 section 7). The domain row is best effort
            // (nothing is served, and a row that does not persist still marks the response
            // Sec-Audit-Failed).
            const auto f = hardware_ci_page::describe_read_error(read.error(),
                                                                 hardware_ci_page::Surface::kRest);
            if (f.domain_audit_row)
                (void)detail::emit_behavioral_audit(
                    deps_.audit_fn, req, res, "inventory.devices.ci", std::string(f.audit_outcome),
                    hardware_ci_page::audit_target_type(rq), hardware_ci_page::audit_target_id(rq),
                    f.audit_detail);
            res.status = f.unavailable ? 503 : 400;
            if (read.error() == hardware_ci_page::ReadError::kBusy && deps_.ci_read_busy_fn)
                deps_.ci_read_busy_fn(hardware_ci_page::Surface::kRest);
            // The refusals that clear on a known schedule (an unverified ordering, a busy cap)
            // send the header too, so it agrees with the body's retry_after_ms; the others send
            // the body hint only. The shared table decides (ReadFailure::retry_after_header).
            if (f.retry_after_header)
                res.set_header("Retry-After", std::to_string((f.retry_after_ms + 999) / 1000));
            detail::A4ErrorOpts opts;
            if (f.retry_after_ms >= 0)
                opts.retry_after_ms = f.retry_after_ms;
            opts.remediation = f.remediation;
            res.set_content(detail::a4_error(res, std::string(f.message), opts), "application/json");
            return;
        }
        hardware_ci_page::Page& page = *read;

        // A confined caller never receives an out-of-scope row, id or count: the scope is applied
        // in SQL, so no row is filtered after the read and neither the body, the cursor nor the
        // audit detail has anything to carry. Confinement is reported as a status instead
        // (hardware_ci_page::apply_scope_disclosure, shared with MCP). A named device outside the
        // scope gets the same empty page as a device with no record; only the audit outcome
        // differs: one `denied` row instead of a `success` row.
        const bool confined = gate.scope.has_value();
        const bool persisted = detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, "inventory.devices.ci", page.target_denied ? "denied" : "success",
            hardware_ci_page::audit_target_type(rq), hardware_ci_page::audit_target_id(rq),
            page.target_denied ? hardware_ci_page::audit_detail_target_denied("REST")
                               : hardware_ci_page::audit_detail(page, rq, "REST", confined));
        // The bulk-read slot was held through the audit write above (#7951); free it now, before
        // the response is built.
        page.release_slot();
        if (!persisted) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "audit subsystem unavailable — request not served",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }

        nlohmann::json data = hardware_ci_page::page_json(page);
        hardware_ci_page::apply_scope_disclosure(data, confined);
        // Element assignment, not a braced list: a braced list deep-copies the 1000-row page.
        nlohmann::json out = {{"meta", {{"api_version", "v1"}}}};
        out["data"] = std::move(data);
        // The body carries serials, UUIDs and MACs: no cache (shared or private) may keep it. Set
        // on the served page only; the refusals above carry no device data, and the per-id route
        // and the neighbouring REST reads set none.
        res.set_header("Cache-Control", "no-store");
        // The scalar fields are agent-supplied bytes: a byte that is not valid UTF-8 must not
        // throw out of dump() AFTER the access audit row persisted (the per-id route's rule).
        res.set_content(out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                        "application/json");
    });

    // -- REST v1: GET /api/v1/inventory/removals: the device removals feed --
    // One keyset page of the tombstones a decommission appends (`agent_id` and `removed_at` only), so a
    // CMDB can erase the hardware CI AND the installed software it holds for a removed device. The page
    // logic is device_removals_page_model.hpp (shared with the MCP twin list_device_removals).
    // SOLE gate: fleet_read_fn (never stacked). GLOBAL READ ONLY: a removed device has left every
    // management group, so a confined caller is refused (a terminal 400) before any read.
    // No collation gate on purpose: this read pages by the integer `seq` and never orders by,
    // compares or looks up `agent_id`, so a collation change cannot make it skip or duplicate a row
    // (the device-CI collation-gate routed-concern row, decision 5 of
    // docs/security-reviews/device-removals-feed-2026-11.md).
    // A tombstone ties a device identifier to a decommission, so each served page is ONE
    // `inventory.devices.removals` audit row written AFTER the read and FAIL-CLOSED: a row that does
    // not persist withholds the page. Argument errors and a busy refusal write no row.
    sink.Get("/api/v1/inventory/removals", [this](const httplib::Request& req, httplib::Response& res) {
        detail::ensure_correlation_id(res);
        // EVERY response of this route is uncacheable, refusals included: the feed ties device
        // identifiers to a decommission event, and the header is set before the gate runs so a gate
        // refusal carries it too.
        res.set_header("Cache-Control", "no-store");
        if (!deps_.fleet_read_fn) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware service unavailable"), "application/json");
            return;
        }
        auto gate = deps_.fleet_read_fn(req, res, "Inventory", "Read");
        if (!gate.admitted) return;

        if (!deps_.removals_reader) {
            (void)detail::try_persist_audit(deps_.audit_fn, req, "inventory.devices.removals", "failure",
                                            "Inventory", "fleet", "device removals provider unwired");
            res.status = 503;
            res.set_content(detail::a4_error(res, "device removals unavailable"), "application/json");
            return;
        }
        const auto parsed = device_removals_page::parse_params(model_detail::to_params(req.params));
        if (!parsed) {
            res.status = 400;
            res.set_content(detail::a4_error(res, parsed.error()), "application/json");
            return;
        }
        const device_removals_page::Request& rq = *parsed;
        // `deps_.ci_read_slots` is the SHARED bulk-read concurrency cap (bulk_read_slots.hpp), held
        // across the store reads and this page's access-audit write (Page::hold). Null means no cap
        // (tests only). `read_page` reads the rows, then (a FIRST page only, no cursor) the watermark
        // that becomes `next_removed_since`, then `complete_since` LAST: a request the prune has
        // overtaken is refused with its rows discarded, never served short. An unwired or failed
        // provider is the kDegraded answer below (a 503), never a first page without the field.
        auto read = device_removals_page::read_page(
            deps_.removals_reader, deps_.removals_complete_since_fn, deps_.removals_watermark_fn,
            deps_.removals_epoch_fn, rq, gate.scope, deps_.ci_read_slots,
            device_removals_page::kRestRowBudgetBytes);
        if (!read) {
            // ONE answer per failure, shared with MCP (device_removals_page::describe_read_error): a
            // confined caller, a too-old removed_since and an epoch mismatch are TERMINAL 400s (a
            // scope-confined caller gets a best-effort `denied` row, the other two none), a
            // refused cursor is a 400 with no row, a failed store read is a 503 with a retry hint
            // (never an empty page; its domain row is best effort, nothing is served and a row that
            // does not persist still marks the response Sec-Audit-Failed), and a busy cap is a 503
            // with a Retry-After and no row.
            const auto f = device_removals_page::describe_read_error(read.error(),
                                                                     device_removals_page::Surface::kRest);
            if (f.domain_audit_row)
                (void)detail::emit_behavioral_audit(
                    deps_.audit_fn, req, res, "inventory.devices.removals", std::string(f.audit_outcome),
                    std::string(device_removals_page::kAuditTargetType),
                    std::string(device_removals_page::kAuditTargetId), f.audit_detail);
            res.status = f.unavailable ? 503 : 400;
            if (read.error().kind == device_removals_page::ReadError::kBusy && deps_.ci_read_busy_fn)
                deps_.ci_read_busy_fn(device_removals_page::Surface::kRest);
            if (f.retry_after_header)
                res.set_header("Retry-After", std::to_string((f.retry_after_ms + 999) / 1000));
            detail::A4ErrorOpts opts;
            if (f.retry_after_ms >= 0)
                opts.retry_after_ms = f.retry_after_ms;
            opts.remediation = f.remediation;
            res.set_content(detail::a4_error(res, std::string(f.message), opts), "application/json");
            return;
        }
        device_removals_page::Page& page = *read;

        const bool persisted = detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, "inventory.devices.removals", "success",
            std::string(device_removals_page::kAuditTargetType),
            std::string(device_removals_page::kAuditTargetId),
            device_removals_page::audit_detail(page, rq, "REST"));
        // The bulk-read slot was held through the audit write above (#7951); free it now, before the
        // response is built.
        page.release_slot();
        if (!persisted) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "audit subsystem unavailable, request not served",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }

        nlohmann::json out = {{"meta", {{"api_version", "v1"}}}};
        out["data"] = device_removals_page::page_json(page);
        // `agent_id` is stored text: a byte that is not valid UTF-8 must not throw out of dump() AFTER
        // the access audit row persisted.
        res.set_content(out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                        "application/json");
    });

    // -- REST v1: POST /api/v1/inventory/removals/epoch-bump: the operator epoch bump --
    // Stores a fresh random nonce the database epoch digests, so every removals consumer holding the
    // old epoch (or a cursor issued under it) is refused and re-baselines. The supported recovery
    // after a restore the epoch's other inputs cannot see (device_inventory_store.hpp), and not
    // neutral: the body must acknowledge the consequence. The pure half (body, audit text, result) is
    // device_removals_epoch_bump.hpp, shared with the MCP twin bump_device_removals_epoch.
    //
    // Gated like the Guardian policy-generation raise, not like a read: a durable
    // is_rbac_administrator check INSTEAD OF a securable, then the MFA step-up. The service-scoped,
    // engine and MCP-tier refusals run first (`rest_admin_session_denials.hpp`), each with its own
    // audit reason; then `deps_.admin_fn` (kRest, plus the regime re-check). A group-held
    // Administrator grant and a JIT elevation do not pass.
    // Audit order is "no audit row, no mutation": the epoch it replaces is read FIRST (a failed read
    // is a 503 with no row), an `attempted` row follows and a failure to store it refuses the bump,
    // then the outcome row. A bump is NOT idempotent (each one yields a further new epoch), so an
    // outcome row that does not persist after the bump took effect answers 200 with
    // `audit_persisted: false`, never a 503 that invites a repeat.
    sink.Post("/api/v1/inventory/removals/epoch-bump", [this](const httplib::Request& req,
                                                                httplib::Response& res) {
        namespace eb = device_removals_epoch_bump;
        const std::string action(eb::kAuditAction);
        const std::string target_type(device_removals_page::kAuditTargetType);
        const std::string target_id(device_removals_page::kAuditTargetId);
        detail::ensure_correlation_id(res);
        res.set_header("Cache-Control", "no-store, private");
        res.set_header("Vary", "Authorization, Cookie, X-Yuzu-Token");
        const auto unavailable = [&](const std::string& message, std::int64_t retry_after_ms = 5000,
                                     const std::string& remediation = {}) {
            res.status = 503;
            detail::A4ErrorOpts opts;
            if (retry_after_ms >= 0)
                opts.retry_after_ms = retry_after_ms;
            opts.remediation = remediation;
            res.set_content(detail::a4_error(res, message, opts), "application/json");
        };
        if (!deps_.auth_fn || !deps_.admin_fn || !deps_.step_up_fn ||
            !deps_.removals_epoch_bump_fn || !deps_.removals_epoch_fn) {
            // An unwired dependency lasts until a restart: no retry hint.
            unavailable("service unavailable", -1);
            return;
        }
        auto session = deps_.auth_fn(req, res);
        if (!session)
            return;
        // 1: the credential classes that must never reach a REST admin action, each refused with its
        // own specific audit reason BEFORE the predicate (the Guardian policy-generation raise's
        // order; the ONE shared copy of each in rest_admin_session_denials.hpp): a service-scoped
        // token, an engine session, an MCP-tier bearer (whose MCP twin is the supervised-ticket tool).
        if (detail::deny_service_scoped_token(
                *session, req, res, deps_.audit_fn, deps_.service_scope_denied_fn, action,
                target_type, "service-scoped token blocked from the removals feed epoch bump",
                "service-scoped tokens cannot bump the fleet-wide removals feed epoch", target_id,
                ""))
            return;
        if (detail::deny_engine_session(*session, req, res, deps_.audit_fn, action.c_str(),
                                        target_type.c_str(), target_id.c_str()))
            return;
        if (detail::deny_mcp_token_session(*session, req, res, deps_.audit_fn, action.c_str(),
                                           target_type.c_str(), "bump_device_removals_epoch",
                                           target_id.c_str()))
            return;
        // 2 + 3: the durable administrator, then the regime that is durably true right now (both
        // inside the shared decision, `is_write` selects the re-check). Denied: 403 and a `denied`
        // row. A caller the store cannot confirm: 503, never a guess.
        const auto decision = deps_.admin_fn(*session, /*is_write=*/true);
        if (decision.outcome != revocation_source::AdminDecision::Outcome::kAdmin) {
            const bool gate_unavailable =
                decision.outcome == revocation_source::AdminDecision::Outcome::kUnavailable;
            if (gate_unavailable)
                spdlog::warn("{}: {} (user={})", action, decision.audit_reason, session->username);
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, action, "denied",
                                                target_type, target_id, decision.audit_reason);
            if (gate_unavailable) {
                unavailable(decision.message);
            } else {
                res.status = 403;
                res.set_content(detail::a4_error(res, decision.message), "application/json");
            }
            return;
        }
        // 4: MFA step-up (the pre-routing chokepoint evaluates the same table row first). The label
        // is the kStepUpPolicy row's, byte for byte (test_step_up_route_inventory.cpp).
        if (!deps_.step_up_fn(req, res, *session, "POST /api/v1/inventory/removals/epoch-bump"))
            return;
        // 5: a cookie session must name this site (the central pre-routing gate decides first; this
        // copy is defence in depth). After the administrator gate and step-up, before the body.
        if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, action))
            return;
        // 6: the body, size-bounded (the pre-routing cap is the first bound) and strict.
        if (req.body.size() > eb::kBodyMaxBytes) {
            res.status = 413;
            res.set_content(detail::a4_error(res, "request body too large"), "application/json");
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, /*allow_exceptions=*/false);
        if (body.is_discarded()) {
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, action, "denied",
                                                target_type, target_id,
                                                "invalid request: body is not valid JSON");
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid JSON"), "application/json");
            return;
        }
        if (const auto parsed = eb::parse_request(body); !parsed) {
            // The parser's messages are fixed text that never echoes a request value.
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, action, "denied",
                                                target_type, target_id,
                                                "invalid request: " + parsed.error());
            res.status = 400;
            res.set_content(detail::a4_error(res, parsed.error()), "application/json");
            return;
        }
        // 7: the epoch this replaces, read BEFORE the attempted row. A failed read is a 503 and NO
        // row: nothing was attempted, and a row naming no previous epoch would be a guess.
        const auto previous = deps_.removals_epoch_fn();
        if (!previous) {
            spdlog::warn("{}: the current removals epoch could not be read; nothing was attempted "
                         "(user={}, correlation_id={})",
                         action, session->username, res.get_header_value("X-Correlation-Id"));
            unavailable("the current removals epoch could not be read; the epoch was not changed", 5000,
                        "retry once the database is available");
            return;
        }
        // 8: "no audit row, no mutation".
        if (!detail::audit_attempted(deps_.audit_fn, req, res, action, target_type, target_id,
                                     eb::attempted_detail(*previous)))
            return;
        // 9: the bump.
        const auto bumped = deps_.removals_epoch_bump_fn();
        if (!bumped) {
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, action, "failure",
                                                target_type, target_id,
                                                eb::failure_detail(*previous, bumped.error()));
            // The delay (or none) is the shared classifier's, the one the MCP twin uses.
            unavailable(eb::failure_message(bumped.error()), eb::retry_after_ms(bumped.error()),
                        eb::failure_remediation(bumped.error()));
            return;
        }
        // 10: the outcome row. The bump took effect, so a row that does not persist is reported in the
        // 200 (and by Sec-Audit-Failed), never as a 503 that would invite a repeat.
        const bool persisted = detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, action, "success", target_type, target_id,
            eb::success_detail(bumped->previous_epoch, bumped->epoch));
        nlohmann::json data = eb::result_json(bumped->previous_epoch, bumped->epoch);
        if (!persisted) {
            // The epoch changed and the outcome row did not persist: the server log carries the
            // evidence (the tokens are validated epoch tokens, never secrets).
            spdlog::warn("{}: bump succeeded but the outcome audit row did not persist "
                         "(user={}, correlation_id={}, previous_epoch={}, epoch={})",
                         action, session->username, res.get_header_value("X-Correlation-Id"),
                         bumped->previous_epoch, bumped->epoch);
            data["audit_persisted"] = false;
        }
        nlohmann::json out = {{"meta", {{"api_version", "v1"}}}};
        out["data"] = std::move(data);
        res.set_content(out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                        "application/json");
    });

    // -- REST v1: GET /api/v1/hardware/{id} --
    sink.Get(R"(/api/v1/hardware/([^/]+))", [this](const httplib::Request& req, httplib::Response& res) {
        detail::ensure_correlation_id(res);
        if (!deps_.fleet_read_fn) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware service unavailable"), "application/json");
            return;
        }
        auto gate = deps_.fleet_read_fn(req, res, "Inventory", "Read");
        if (!gate.admitted) return;

        const std::string agent_id = req.matches[1].str();
        if (!auth::agent_id_is_audit_safe(agent_id)) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid device id"), "application/json");
            return;
        }
        if (!authz::in_scope(gate.scope, agent_id)) {
            // Out-of-scope collapses to the same "not found" as a genuinely
            // nonexistent id — the SAME 404 existence-oracle closure
            // `/api/v1/devices/{id}` uses (rest_api_v1.cpp). Audit posture
            // deliberately DIFFERS from that sibling, though: this route DOES
            // audit on success below (the CI blob carries ADR-0016
            // GDPR-classified serial/UUID/MAC), where /api/v1/devices/{id} does
            // not (device identity/tags alone are machine metadata) — the parity
            // claim here is scoped to the 404 shape only.
            res.status = 404;
            res.set_content(detail::a4_error(res, "not found"), "application/json");
            return;
        }
        if (!deps_.ci_detail_fn) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware CI record unavailable"), "application/json");
            return;
        }
        const HardwareCiDetail detail = deps_.ci_detail_fn(agent_id, CiRead::WithSections);
        const HardwareCiRead read = classify_hardware_ci_read(detail);
        if (read == HardwareCiRead::RosterUnreadable) {
            // A failed roster read is never a 404 (#5531).
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, "inventory.device.ci", "failure",
                                                "Agent", agent_id,
                                                "hardware CI record (REST) state=roster unreadable");
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware roster unavailable",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }
        if (read == HardwareCiRead::NotFound) {
            res.status = 404;
            res.set_content(detail::a4_error(res, "not found"), "application/json");
            return;
        }

        if (read == HardwareCiRead::SectionsUnreadable) {
            // The record's v2 sections (the REPEATABLE READ sections reader) could not be read:
            // a store error is never an empty 200 (H.7). Unlike `ci` / `software` / `tags`, which
            // degrade one part at a time, an unreadable sections read withholds the whole record -
            // a body with `sections` blank would read as "this device reports none".
            (void)detail::emit_behavioral_audit(deps_.audit_fn, req, res, "inventory.device.ci", "failure",
                                                "Agent", agent_id,
                                                "hardware CI record (REST) state=sections unreadable");
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware sections unavailable",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }

        std::string state = !detail.ci.has_value() ? "store degraded"
                            : !detail.ci->has_value() ? "absent" : "found";
        if (detail.identity_degraded)
            state += " identity=roster unreadable";
        const bool persisted = detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, "inventory.device.ci", detail.identity_degraded ? "failure" : "success",
            "Agent", agent_id,
            "hardware CI record (REST) state=" + state);
        if (!persisted) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "audit subsystem unavailable — request not served",
                                             {.retry_after_ms = 5000}),
                            "application/json");
            return;
        }

        nlohmann::json out = {
            {"data", hardware_ci_json(detail, now_secs())},
            {"meta", {{"api_version", "v1"}}},
        };
        // Section rows are agent-supplied bytes: a byte that is not valid UTF-8 must not throw
        // out of dump() AFTER the access audit row persisted (the MCP twin's dump_replace).
        res.set_content(out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                        "application/json");
    });

    // -- REST v1: GET /api/v1/hardware/{id}/actions: the Actions lens as data --
    // The lens's two gates, in its order, both scoped to the device: Inventory:Read, then
    // Execution:Execute. Where the lens probes the second and renders a note, this answers the
    // gate's own refusal; for a supervised-tier MCP token that is the approval refusal the scoped
    // gate gives the pair on any path but /mcp/v1/. Read only: nothing is dispatched. It lists the
    // containment actions even when the lens hides them (that is a choice about the page).
    sink.Get(R"(/api/v1/hardware/([^/]+)/actions)", [this](const httplib::Request& req,
                                                           httplib::Response& res) {
        detail::ensure_correlation_id(res);
        const std::string id = req.matches[1].str();
        if (!auth::agent_id_is_audit_safe(id)) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "invalid device id"), "application/json");
            return;
        }
        const auto unavailable = [&res] {
            res.status = 503;
            res.set_content(detail::a4_error(res, "hardware actions are unavailable on this server"),
                            "application/json");
        };
        if (!deps_.scoped_perm_fn || !deps_.auth_fn) {
            unavailable();
            return;
        }
        if (!deps_.scoped_perm_fn(req, res, "Inventory", "Read", id)) return;
        if (!deps_.scoped_perm_fn(req, res, "Execution", "Execute", id)) return;
        const auto session = deps_.auth_fn(req, res);
        if (!session) return;

        const HwActionQuery query{
            .plugin = req.has_param("plugin") ? req.get_param_value("plugin") : std::string{},
            .include_definition_parameters =
                deps_.definition_read_fn && deps_.definition_read_fn(*session)};
        const auto catalogue = read_hw_action_catalogue(id, action_sources(), query);
        if (!catalogue) {
            unavailable();
            return;
        }
        // Set-and-proceed (machine metadata, not behavioural data): a failed write flags
        // Sec-Audit-Failed and the list is served. An offline answer serves no list and, like the
        // lens, writes no row.
        if (catalogue->rows)
            (void)detail::emit_behavioral_audit(
                deps_.audit_fn, req, res, "hardware.actions.view", "success", "Agent", id,
                hw_action_audit_detail(catalogue->rows->size()) + " (REST)");
        const nlohmann::json out = {{"data", hw_action_catalogue_json(id, *catalogue)},
                                    {"meta", {{"api_version", "v1"}}}};
        // Plugin names and versions are agent-supplied bytes: a byte that is not valid UTF-8 must
        // not throw out of dump() after the access audit row persisted.
        res.set_content(out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                        "application/json");
    });

    // -- Fragment: Actions lens (the generic action runner catalogue) --
    // Dispatch itself is NOT a route here — the `hwRunAction` JS helper
    // (guardian_page_ui.cpp) posts straight to the EXISTING `POST /api/command`
    // route, so classify/authorize/destructive-gate/audit/executions-tracking all
    // apply with zero duplication, and that route IS the REST twin of "run an
    // action" by construction.
    sink.Get("/fragments/hardware/ci/actions", [this](const httplib::Request& req,
                                                      httplib::Response& res) {
        const std::string id = req.has_param("id") ? req.get_param_value("id") : "";
        if (id.empty()) { res.status = 400; send_html(res, "bad request"); return; }
        if (!auth::agent_id_is_audit_safe(id)) {
            res.status = 400;
            send_html(res, "<div class=\"gp-placeholder\">Invalid device id.</div>");
            return;
        }
        if (!deps_.scoped_perm_fn(req, res, "Inventory", "Read", id)) return;

        if (!deps_.scoped_probe_fn || !deps_.scoped_probe_fn(req, "Execution", "Execute", id)) {
            send_html(res, render_hardware_actions_lens(id, id, {}, HwActionsState::NoExecute));
            return;
        }
        if (!deps_.actions_fn) {
            send_html(res, render_hardware_actions_lens(id, id, {}, HwActionsState::Unavailable));
            return;
        }
        auto plugins = deps_.actions_fn(id);
        if (!plugins) {
            send_html(res, render_hardware_actions_lens(id, id, {}, HwActionsState::Offline));
            return;
        }

        std::string hostname = id;
        std::string agent_os;
        if (deps_.ci_detail_fn) {
            auto ident = deps_.ci_detail_fn(id, CiRead::RecordOnly).identity; // identity only
            if (ident) {
                if (!ident->hostname.empty()) hostname = ident->hostname;
                agent_os = ident->os;
            }
        }

        // The twins' definition-read rule. Refused or unwired: no definition is read and the
        // forms come from the manifest. The tab says why only for a refusal.
        std::optional<bool> definition_read; // nullopt = the rule is not wired
        if (deps_.definition_read_fn && deps_.auth_fn) {
            const auto session = deps_.auth_fn(req, res);
            if (!session) return;
            definition_read = deps_.definition_read_fn(*session);
        }
        HwActionSources sources = action_sources();
        if (!definition_read.value_or(false))
            sources.schema_fn = nullptr;
        const std::vector<HwActionRow> rows =
            build_hw_action_rows(*plugins, agent_os, sources, deps_.containment_ui);
        (void)detail::try_persist_audit(deps_.audit_fn, req, "hardware.actions.view", "success",
                                        "Agent", id, hw_action_audit_detail(rows.size()));
        send_html(res, render_hardware_actions_lens(
                           id, hostname, rows, HwActionsState::Ready,
                           /*definitions_refused=*/definition_read == false));
    });

    // -- Fragment: dispatch-result poll for the Actions lens --
    sink.Get("/fragments/hardware/ci/result", [this](const httplib::Request& req,
                                                     httplib::Response& res) {
        const std::string id = req.has_param("id") ? req.get_param_value("id") : "";
        const std::string command_id = req.has_param("command_id") ? req.get_param_value("command_id") : "";
        // The client `plugin` parameter is a caption only (#4990). The plugin the poll reads for
        // is DERIVED from the command id (server-minted ids are `<plugin>-<hex>`), never taken
        // from the client.
        const std::string caption_plugin = req.has_param("plugin") ? req.get_param_value("plugin") : "";
        if (id.empty()) { res.status = 400; send_html(res, "bad request"); return; }
        if (!auth::agent_id_is_audit_safe(id)) {
            res.status = 400;
            send_html(res, "<div class=\"gp-placeholder\">Invalid device id.</div>");
            return;
        }
        if (!deps_.scoped_perm_fn(req, res, "Inventory", "Read", id)) return;

        // This LAST-dash split names the plugin the poll asks about: server-minted ids are
        // `<plugin>-<hex>`, and the poll validates the name against the catalogue below. It never
        // decides what a stored row is: the ingest and the tracker label a response with the plugin
        // the server RECORDED at dispatch, never with the id. The split is exact for a Forensics
        // plugin only because Forensics plugin names are dash-free, and the boot soundness check
        // (`forensics_catalogue_defect`) refuses a catalogue that breaks that. A command id the
        // server never issued is stored as unverified and this poll never finds it (the
        // fixed-plugin tier excludes that label).
        const auto id_dash = command_id.rfind('-');
        const std::string plugin =
            (id_dash == std::string::npos || id_dash == 0) ? std::string{} : command_id.substr(0, id_dash);
        if (command_id.size() > 64 || bad_hw_ident(caption_plugin) || bad_hw_ident(plugin) ||
            plugin != caption_plugin || !deps_.known_plugin_fn || !deps_.known_plugin_fn(plugin)) {
            res.status = 400;
            send_html(res, "bad request");
            return;
        }
        int attempt = 1;
        if (req.has_param("n")) {
            try { attempt = std::clamp(std::stoi(req.get_param_value("n")), 1, 50); } catch (...) {}
        }
        if (!deps_.scoped_probe_fn || !deps_.scoped_probe_fn(req, "Execution", "Execute", id)) {
            send_html(res, "<div class=\"gp-placeholder\">Running actions needs the "
                          "<b>Execute</b> permission for this device.</div>");
            return;
        }
        if (!deps_.responses_fn) {
            send_html(res, "<div class=\"gp-mute\">Result polling unavailable on this server.</div>");
            return;
        }
        // Derived after the gates above (it never writes a response): the replies are read only
        // as far as the caller may read the plugin's tier.
        // The visibility resolver (one global Forensics:Read authorization probe) runs only for a
        // poll of a Forensics-tier plugin. The plugin here is derived from the server-minted
        // command id and validated against the catalogue above (never taken from the client), and
        // stored rows carry the plugin the server recorded for their command id, so a poll of any
        // other plugin can only ever meet its own plugin's rows: excluding the Forensics plugins
        // outright is exact, needs no per-caller answer, and spares up to 40 resolver runs per
        // action. An unwired plugin set keeps the fail-closed path through `tier_filter_for`.
        const bool resolve_for_caller =
            !deps_.forensics_plugins || deps_.forensics_plugins->contains(plugin);
        const auto tier_resolved =
            resolve_for_caller
                ? tier_filter_for(req, deps_.forensics_visibility_fn, deps_.forensics_plugins)
                : std::expected<ResponseTierFilter, ForensicsUnknown>{
                      ResponseTierFilter::exclude(*deps_.forensics_plugins, authz::deny_all())};
        if (!tier_resolved) {
            // Unknown: end the poll with a notice that points to the execution results. Polling
            // on would end in a false "timed out" for a device that did answer, and the rows can
            // never be shown from here.
            HwActionResultView notice;
            notice.attempt = attempt;
            notice.phase = HwActionResultView::Phase::PermissionUnconfirmed;
            send_html(res, render_hardware_action_result(plugin, "", notice));
            return;
        }
        const ResponseTierFilter& tier = *tier_resolved;
        // A Forensics-tier plugin's reply this caller may not read for this device: say so on the
        // first poll (and on any later one, so a grant revoked mid-poll ends the same way) instead
        // of polling to a false "timed out" for a device that did answer. The dispatch gate is
        // AdminOrApproval and the read gate is Forensics:Read, which can differ (RBAC enforced, a
        // legacy-admin role without the RBAC grant); no row ever reaches the page either way.
        if (deps_.forensics_plugins && deps_.forensics_plugins->contains(plugin) &&
            !tier.admits(plugin)) {
            HwActionResultView notice;
            notice.attempt = attempt;
            notice.phase = HwActionResultView::Phase::NeedsForensicsRead;
            send_html(res, render_hardware_action_result(plugin, "", notice));
            return;
        }
        // #9163: stored rows are read only when the server's dispatch record for this id names the
        // plugin it derives and the polling session owns it. An unbound id (a miss, another
        // operator's id, a legacy record without an owner, a plugin mismatch, a malformed id,
        // an unwired seam, a service-scoped session, which owns nothing) reads NO row and so
        // renders what a command with no rows yet renders: the pending card, then the timeout.
        // Hardware actions have no run arm in this class (the `hwRunAction` page helper POSTs
        // `/api/command`). That route already refuses a service-scoped token (default-deny:
        // `kServiceScopeGlobalSafe` is empty), so the page flow ends in a 403 toast with no
        // dispatch and no poll. Only a poll URL opened directly with such a token reaches this
        // arm: it never binds and polls to the timeout. The `__sync__-` poll above is a
        // fixed system command and is deliberately not bound (design ruling 5).
        bool bound = false;
        if (deps_.auth_fn) {
            // A throwaway response: the gates above already authenticated this request, so a
            // session that expired in between must not write a 401 onto the real response (the
            // poll would then render a pending card under a 401 status). It simply binds nothing.
            httplib::Response unused;
            if (const auto poll_session = deps_.auth_fn(req, unused))
                bound = poll_binds_(*poll_session, command_id, plugin);
        }
        const std::vector<DexAgentResponse> rows =
            bound ? deps_.responses_fn(command_id, tier, id) : std::vector<DexAgentResponse>{};
        const DexAgentResponse* with_output = nullptr;
        const DexAgentResponse* terminal = nullptr;
        for (const auto& r : rows) {
            if (r.agent_id != id) continue; // another agent's rows are never rendered here
            if (!r.output.empty()) with_output = &r;
            if (r.status >= 1) terminal = &r; // 1=SUCCESS, 2+=FAILURE/TIMEOUT/REJECTED
        }

        HwActionResultView view;
        view.attempt = attempt;
        if (with_output && with_output->status == 1) {
            view.phase = HwActionResultView::Phase::Rendered;
            view.output = with_output->output;
        } else if (terminal && terminal->status == 1) {
            view.phase = HwActionResultView::Phase::RenderedEmpty;
        } else if (terminal) {
            view.phase = HwActionResultView::Phase::Failed;
            view.error_detail = terminal->error_detail;
        } else if (attempt >= 40) {
            view.phase = HwActionResultView::Phase::TimedOut;
        } else {
            send_html(res, render_hardware_result_pending(id, command_id, plugin, attempt + 1));
            return;
        }

        (void)detail::emit_behavioral_audit(
            deps_.audit_fn, req, res, "hardware.action.result", "success", "Agent", id,
            plugin + " command_id=" + command_id + " phase=" +
                std::to_string(static_cast<int>(view.phase)));
        // #4990: the row this render serves, if any, is the one whose text reached `view`
        // (Rendered -> the output row, Failed -> the terminal row; the other phases print none).
        // A `response.forensics.read` row is written only when that row is a Forensics-tier
        // plugin's. Set-and-proceed, like the hardware.action.result row above: a failed persist
        // sets `Sec-Audit-Failed` and the page still renders.
        {
            const DexAgentResponse* served_row =
                view.phase == HwActionResultView::Phase::Rendered ? with_output
                : view.phase == HwActionResultView::Phase::Failed ? terminal
                                                                   : nullptr;
            ForensicsServed served;
            if (served_row)
                served.note(served_row->plugin, deps_.forensics_plugins);
            (void)emit_forensics_read_audit(deps_.audit_fn, req, res, served, command_id,
                                            ForensicsSurface::kHardware);
        }
        // action name isn't carried on the wire (only plugin + command_id are, to
        // keep the poll URL short) — the panel only needs it for the RenderedEmpty
        // caption, so an empty string there is a cosmetic-only gap.
        send_html(res, render_hardware_action_result(plugin, "", view));
    });
}

} // namespace yuzu::server
