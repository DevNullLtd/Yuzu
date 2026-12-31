/// @file outbound_pack_routes.cpp
/// `/api/v1/outbound/packs` route registration - see outbound_pack_routes.hpp for the gate order.

#include "outbound_pack_routes.hpp"

#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <nlohmann/json.hpp>

#include "rest_a4_envelope_http.hpp"

namespace yuzu::server {

namespace {

namespace ob = outbound;

constexpr std::int64_t kRetryAfterMs = 5000;
const std::string kTargetType{ob::kPackTargetType};

// Per-caller, never cached by a shared cache, keyed by any private one on every credential.
void prepare(httplib::Response& res) {
    res.set_header("Cache-Control", "no-store, private");
    res.set_header("Vary", "Authorization, Cookie, X-Yuzu-Token");
    (void)detail::ensure_correlation_id(res);
}

std::string ok_json(nlohmann::json data) {
    nlohmann::json out;
    out["data"] = std::move(data);
    out["meta"] = nlohmann::json{{"api_version", "v1"}};
    return out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

/// The A4 error of a read: its status, its message and its closed reason; a retryable one carries
/// the fixed retry time in the body.
void read_error(httplib::Response& res, ob::PackReadError error) {
    const auto refusal = ob::pack_read_refusal_of(error);
    res.status = refusal.status;
    detail::A4ErrorOpts opts;
    if (refusal.retryable)
        opts.retry_after_ms = kRetryAfterMs;
    opts.reason = ob::pack_read_error_name(error);
    res.set_content(detail::a4_error(res, refusal.message, opts), "application/json");
}

/// The id a path names, or nullopt for 0 and for digits that do not fit.
std::optional<std::int64_t> parse_id(std::string_view digits) {
    std::int64_t id = 0;
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), id);
    if (ec != std::errc{} || end != digits.data() + digits.size() || id < 1)
        return std::nullopt;
    return id;
}

} // namespace

void OutboundPackRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void OutboundPackRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    deps_ = std::move(deps);

    // The gates, in the order of the header. False = the call is answered.
    const auto gate = [this](const httplib::Request& req, httplib::Response& res) {
        prepare(res);
        if (!deps_.auth_fn || !deps_.perm_fn || !deps_.reads.list || !deps_.reads.get) {
            res.status = 503; // a wiring fault lasts until a restart
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return false;
        }
        return deps_.auth_fn(req, res).has_value() && deps_.perm_fn(req, res, kTargetType, "Read");
    };

    // One version: its view, or its exact bytes. The bytes are never served for a damaged version:
    // the read has checked the digest, and the view then checks the stored columns and the
    // definition rows against the pack.
    const auto one = [this, gate](const httplib::Request& req, httplib::Response& res,
                                  bool content) {
        if (!gate(req, res))
            return;
        const auto id = parse_id(req.matches[1].str());
        if (!id) {
            read_error(res, ob::PackReadError::NotFound);
            return;
        }
        const auto found = deps_.reads.get(*id);
        if (!found) {
            read_error(res, found.error());
            return;
        }
        const auto view = ob::pack_view(*found, ob::PackAudience::Rest);
        if (!view) {
            read_error(res, view.error());
            return;
        }
        if (!content) {
            res.set_content(ok_json(*view), "application/json");
            return;
        }
        res.set_header("Content-Disposition",
                       "attachment; filename=\"outbound-pack-" + std::to_string(*id) + ".json\"");
        res.set_header("X-Content-Type-Options", "nosniff");
        res.set_content(found->content, "application/octet-stream");
    };

    sink.Get("/api/v1/outbound/packs",
             [this, gate](const httplib::Request& req, httplib::Response& res) {
                 if (!gate(req, res))
                     return;
                 const auto list = deps_.reads.list();
                 if (!list) {
                     read_error(res, list.error());
                     return;
                 }
                 res.set_content(ok_json(ob::pack_list_view(*list, ob::PackAudience::Rest)),
                                 "application/json");
             });
    sink.Get(R"(/api/v1/outbound/packs/([0-9]+))",
             [one](const httplib::Request& req, httplib::Response& res) { one(req, res, false); });
    sink.Get(R"(/api/v1/outbound/packs/([0-9]+)/content)",
             [one](const httplib::Request& req, httplib::Response& res) { one(req, res, true); });
}

} // namespace yuzu::server
