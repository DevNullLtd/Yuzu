#pragma once

/// @file mcp_file_search_job.hpp
/// The call sequences of the four MCP file search job tools (create, status, cancel, results), the
/// twins of the four REST routes (file_search_job_routes.hpp). mcp_server.cpp owns the tool
/// registration, the JSON-RPC envelope and the `mcp.<tool>` row; this file owns the gate order,
/// the argument parsing, the `file_search_job.*` rows the routes write, the refusal mapping and the
/// calls into the SAME ports the routes call (`file_search_job_routes::make_ports`). It reads no
/// store, and the approval of a create is minted and spent by `file_search_job_routes::start` only.
///
/// THE GATE, in order, for all four: every dependency is wired; an engine principal is refused; the
/// tier admits `Execution:Execute` (the readonly tier is refused, as it is on the REST routes,
/// though the two reads are declared `Execution:Read`); `Execution:Execute`; the same principal on a
/// second resolution; then the arguments, strictly; then the port. A service-scoped token never
/// gets here: the server's generic MCP gate refuses it.
///
/// THE APPROVAL. At the supervised tier a create with no `approval_id` asks for the job's own
/// approval whoever the caller is (`ApprovalRule::approval_always`), so a supervised create takes
/// exactly one approval. At the operator tier the runner decides, as on REST.

#include "file_search_job_routes.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server::mcp::file_search_job_tools {

/// What the server gives the four tools: the ports and the audit seams the REST routes get.
struct Deps {
    file_search_job_routes::Ports ports;
    file_search_job_routes::Deps::AuditAsSessionFn audit_as_session;
    file_search_job_routes::Deps::EventForSessionFn event_for_session;
    yuzu::MetricsRegistry* metrics = nullptr;
};

/// One call as mcp_server.cpp sees it. A callback that refuses has written the response itself.
struct Caller {
    const httplib::Request& request;
    const auth::Session& session; ///< the session the call was gated as
    std::string_view tier;        ///< that session's MCP tier
    std::function<bool(const std::string& securable, const std::string& operation)> perm;
    std::function<std::optional<auth::Session>()> resolve_again; ///< the second resolution
    std::function<authz::FleetReadGate()> response_scope;        ///< Response:Read; results only
};

/// What one call answered. `ok`: `data` is the twin route's `data` object. Otherwise `code` is the
/// JSON-RPC code, `reason` the refusal token and `retry_after_ms` the refusal table's hint (-1 =
/// none). `audit_ok` false: a row of this call did not persist.
struct Answer {
    bool ok{false};
    nlohmann::json data{};
    int code{0};
    std::string message{};
    std::string reason{};
    std::int64_t retry_after_ms{-1};
    bool audit_ok{true};
};

/// The JSON-RPC code for a refusal table row's HTTP status: 400 and 404 are invalid params, 401 and
/// 403 permission denied, 429 (a full approval bound) tier denied, as the other tools that mint an
/// approval answer it, anything else an internal error.
[[nodiscard]] int rpc_code_for(int http) noexcept;

// Each returns nullopt when a callback of `Caller` has already written the response.

[[nodiscard]] std::optional<Answer> create(const Deps& d, const Caller& c,
                                           const nlohmann::json& args);
[[nodiscard]] std::optional<Answer> status(const Deps& d, const Caller& c,
                                           const nlohmann::json& args);
[[nodiscard]] std::optional<Answer> results(const Deps& d, const Caller& c,
                                            const nlohmann::json& args);
[[nodiscard]] std::optional<Answer> cancel(const Deps& d, const Caller& c,
                                           const nlohmann::json& args);

} // namespace yuzu::server::mcp::file_search_job_tools
