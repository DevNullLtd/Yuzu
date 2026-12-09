#pragma once

/// @file file_search_job_api.hpp
/// The pure half of the file search job REST routes (file_search_job_routes.hpp): the request
/// parse and its bounds, the table that answers each refusal token, and the status body. No I/O
/// and no httplib, so a test feeds it values.
///
/// What is decided here and what is not. The body is parsed and bounded here, once: a closed set
/// of keys, the types, the id-list length and the shape of an approval id. The CONTENT of the
/// root, the pattern, the kinds and each device id stays the runner's (`FileSearchJobRunner`
/// judges it, with its own audit rows), so the route never spells a second copy of those rules.
///
/// A parse refusal carries one fixed message per cause. The only text of the request any message
/// holds is an unknown key, cut to `kMaxEchoedKeyBytes` bytes and then neutralised, so a refused
/// body cannot make the server echo an attacker's text back at length.

#include "file_search_job_rules.hpp"
#include "file_search_job_runner.hpp"
#include "file_search_job_store.hpp"
#include "mcp_input_bounds.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/server/auth.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::server::file_search_job_api {

namespace fsj = ::yuzu::server::file_search_job;

/// The most device ids one request names: the bound the other dispatch surfaces use for an
/// explicit id list. The `file_search_jobs` body-cap row (body_cap_policy.hpp) is sized for it.
inline constexpr std::size_t kMaxJobTargets = mcp::kExecInstrAgentIdsMaxItems;

/// A request of the most ids, each at its longest and quoted and comma-joined, with the longest
/// root, pattern and approval id and a margin for the keys, is under the 4 MiB body cap.
inline constexpr std::size_t kBodyCapBytes = 4u * 1024u * 1024u;
static_assert(kMaxJobTargets * (auth::kMaxAgentIdLength + 3) + fsj::kMaxRootBytes +
                      fsj::kMaxPatternBytes + fsj::kMaxApprovalIdBytes + 1024 <
                  kBodyCapBytes,
              "a request of the most ids must fit the body cap");

/// The most bytes of a refused request's unknown key a message echoes, cut BEFORE it is
/// neutralised: `log_token` has no length cap and maps a cut multi-byte sequence to `_`, so cut
/// then neutralise is always valid UTF-8.
inline constexpr std::size_t kMaxEchoedKeyBytes = 64;

/// The one retry hint of a retryable refusal, in milliseconds (the body's `retry_after_ms`, and
/// the `Retry-After` header in whole seconds, rounded up).
inline constexpr std::int64_t kRetryAfterMs = 5000;

/// The keys a create request may carry. Any other key (`scope`, `group`, ...) is refused by name,
/// so a targeting key this route does not honour is never silently ignored.
inline constexpr std::array<std::string_view, 6> kCreateKeys{"root",    "pattern", "kinds",
                                                             "agent_ids", "confirm", "approval_id"};

struct CreateRequest {
    FileSearchJobRunner::JobSpec spec;
    std::vector<std::string> agent_ids;
    bool confirm{false};
    std::string approval_id; ///< empty = none
};

/// The request body as a create request, or the refusal message (a 400, `invalid_request`).
[[nodiscard]] inline std::expected<CreateRequest, std::string>
parse_create_request(const nlohmann::json& body) {
    const auto refuse = [](std::string message) { return std::unexpected(std::move(message)); };
    if (!body.is_object())
        return refuse("request body must be a JSON object");
    for (const auto& item : body.items()) {
        const std::string_view key = item.key();
        if (std::ranges::find(kCreateKeys, key) == kCreateKeys.end())
            return refuse("unknown request field " +
                          ::yuzu::log_token(key.substr(0, kMaxEchoedKeyBytes)));
    }
    CreateRequest out;
    const auto read_string = [&](const char* key, std::string& into) {
        const auto it = body.find(key);
        if (it == body.end() || !it->is_string())
            return false;
        into = it->get<std::string>();
        return true;
    };
    if (!read_string("root", out.spec.root))
        return refuse("root is required and must be a string");
    if (!read_string("pattern", out.spec.pattern))
        return refuse("pattern is required and must be a string");
    if (body.contains("kinds") && !read_string("kinds", out.spec.kinds))
        return refuse("kinds must be a string");
    const auto ids = body.find("agent_ids");
    if (ids == body.end() || !ids->is_array())
        return refuse("agent_ids is required and must be an array of strings");
    if (ids->size() > kMaxJobTargets)
        return refuse("agent_ids has more than " + std::to_string(kMaxJobTargets) + " entries");
    out.agent_ids.reserve(ids->size());
    for (const auto& id : *ids) {
        if (!id.is_string())
            return refuse("agent_ids must contain only strings");
        out.agent_ids.push_back(id.get<std::string>());
    }
    if (const auto it = body.find("confirm"); it != body.end()) {
        if (!it->is_boolean())
            return refuse("confirm must be a JSON boolean");
        out.confirm = it->get<bool>();
    }
    if (const auto it = body.find("approval_id"); it != body.end()) {
        if (!it->is_string() || !fsj::is_valid_approval_id(it->get<std::string>()))
            return refuse("approval_id must be 1 to " + std::to_string(fsj::kMaxApprovalIdBytes) +
                          " printable characters");
        out.approval_id = it->get<std::string>();
    }
    return out;
}

/// How one refusal token is answered. `retryable` carries the `kRetryAfterMs` hint and the
/// `Retry-After` header; a refusal that no retry can change carries neither. `audit_failed` marks
/// the response `Sec-Audit-Failed`. `permission` names the missing grant in a 403.
struct Refusal {
    std::string_view token;
    int http;
    bool retryable;
    bool audit_failed;
    std::string_view permission;
    std::string_view message;
};

static_assert(fsj::kConfirmAbove == 100, "the confirmation_required message names 100 devices");

/// Every token a route answers: the runner's create and cancel tokens, and the four of the
/// approval mint. The closed list the docs and the OpenAPI text repeat.
inline constexpr std::array<Refusal, 17> kRefusals{{
    {"invalid_root", 400, false, false, "", "root must be 1 to 4096 bytes with no control character"},
    {"invalid_pattern", 400, false, false, "",
     "pattern must be 1 to 128 bytes with no control character"},
    {"invalid_kinds", 400, false, false, "", "kinds must be files, directories or both"},
    {"invalid_targets", 400, false, false, "", "an id in agent_ids cannot be recorded safely"},
    {"empty_targets", 400, false, false, "", "agent_ids names no device"},
    {"confirmation_required", 400, false, false, "",
     "a request for more than 100 devices needs confirm set to true"},
    {"forensics_read_required", 403, false, false, "Forensics:Read",
     "the Forensics:Read permission is required"},
    {"file_retrieval_read_required", 403, false, false, "FileRetrieval:Read",
     "the FileRetrieval:Read permission is required"},
    {"creator_not_administrator", 403, false, false, "",
     "an administrator or an approved request is required"},
    {"approval_refused", 403, false, false, "", "the approval cannot be used for this request"},
    {"unavailable", 503, true, false, "", "file search jobs are unavailable right now"},
    {"audit_unavailable", 503, true, true, "",
     "the audit log is unavailable; the request was not carried out"},
    {"not_found", 404, false, false, "", "file search job not found"},
    {"approval_cap_reached", 429, false, false, "",
     "too many pending approvals for this account; wait for them to be decided or to expire"},
    {"approval_unavailable", 503, true, false, "", "the approval system is unavailable right now"},
    {"approval_queue_full", 503, false, false, "",
     "the approval queue is full; a reviewer must decide pending approvals first"},
    {"approval_submit_failed", 500, false, false, "", "the approval request could not be created"},
}};

/// The answer for a token a route does not know: a server fault, with no hint.
inline constexpr Refusal kUnknownRefusal{"internal_error", 500, false, false, "",
                                         "the file search job request failed"};

[[nodiscard]] constexpr const Refusal& refusal_for(std::string_view token) noexcept {
    for (const Refusal& r : kRefusals)
        if (r.token == token)
            return r;
    return kUnknownRefusal;
}

/// A job's status body (the `data` object): its own request, its state and its device counts by
/// state. `completed_at_ms` is null while the job is active. It holds no match row and no match
/// count.
[[nodiscard]] inline nlohmann::json status_json(const FileSearchJobStore::JobView& view) {
    const auto& job = view.job;
    const bool active = job.status == fsj::to_token(fsj::JobStatus::canary) ||
                        job.status == fsj::to_token(fsj::JobStatus::running);
    return {
        {"job_id", job.job_id},
        {"status", job.status},
        {"reason", job.reason},
        {"root", job.root},
        {"pattern", job.pattern},
        {"kinds", job.kinds},
        {"total", job.total},
        {"created_at_ms", job.created_at_ms},
        {"deadline_at_ms", job.deadline_at_ms},
        {"completed_at_ms", active ? nlohmann::json(nullptr) : nlohmann::json(job.completed_at_ms)},
        {"devices",
         {{"pending", view.devices.pending},
          {"in_flight", view.devices.in_flight},
          {"done", view.devices.done},
          {"capped", view.devices.capped},
          {"unknown", view.devices.unknown},
          {"failed", view.devices.failed}}},
    };
}

} // namespace yuzu::server::file_search_job_api
