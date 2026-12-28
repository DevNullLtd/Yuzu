#pragma once

// The approval gate's view of the two Guardian Baseline lifecycle tools, deploy_guardian_baseline
// and delete_guardian_baseline (mcp_tools_guardian_baseline.cpp implements it).
//
// What the C8 gate in mcp_server.cpp asks of it, once per call and AFTER the tool's tier and
// GuaranteedState permission checks have passed, BEFORE any approval ticket is minted, recalled or
// spent:
//
//   1. Refuse what the operation would refuse anyway: no such Baseline, a missing
//      `acknowledge_empty_rule_set`, a stale `if_match`, a degraded read. A refused call mints no
//      ticket and spends none, so a second administrator's approval is never wasted on a call that
//      cannot run. The answer and the audit rows are the ones the handler would give.
//   2. For a deploy, say whether the call needs a ticket. Every member Guard, enabled or not, in
//      `audit` mode (no member that cannot be resolved), and for a redeploy every dropped previous
//      member in `audit` mode too (and a readable previous snapshot), waives the ticket for THIS
//      call; anything else binds the ticket to the member state and content it read
//      (`canon_prefix`), so an approval covers exactly the Baseline, member set, member modes and
//      member definitions the approver saw. The digest is handed to the handler, which checks it
//      again against the members as it reads them at snapshot time. A delete is bound to the
//      Baseline's id, name, lifecycle, version token and snapshot digest.
//
// The check is advisory in the sense that a pass is no promise the write succeeds: the operation
// repeats every check against fresh reads, and that run is authoritative.

#include "mcp_tool_deps.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server::mcp {

struct BaselineGateVerdict {
    enum class Kind {
        NotApplicable, ///< not one of the two tools: the approval gate runs as it always does
        Passthrough,   ///< arguments the gate cannot read: the in-gate schema check refuses them
        Refuse,        ///< answer with `code`/`message`/`remediation` and write the generic row
        Bind,          ///< a ticket is needed; `canon_prefix` binds it to the Baseline (deploy: member state and content)
        Waive,         ///< a deploy that needs no ticket: it is observe-only
    };
    Kind kind{Kind::NotApplicable};

    // Refuse only.
    int code{0};
    std::string message;
    std::string remediation;
    long retry_after_ms{-1};
    /// The generic `mcp.<tool>` row to write (result, detail).
    std::string audit_result;
    std::string audit_detail;
    /// False when the domain row written alongside the refusal was dropped.
    bool domain_row_persisted{true};

    // Bind and Waive (deploy): the member-state digest the call is allowed to deploy, and the
    // line prefixed to the ticket's subject.
    std::string digest;
    std::string canon_prefix;
    /// Bind: the Baseline's version token (`updated_at`) as the gate read it. The handler holds a
    /// ticketed call to it, so a Baseline that changed after the gate read is refused as stale
    /// even when the caller sent no `if_match`.
    std::optional<std::int64_t> updated_at;
};

/// True for the two tools this gate treats specially.
[[nodiscard]] constexpr bool is_baseline_lifecycle_tool(std::string_view tool) noexcept {
    return tool == "deploy_guardian_baseline" || tool == "delete_guardian_baseline";
}

/// The gate's verdict for `tool` called with `args`. `req` carries the caller's credentials (the
/// session and the audit writer are resolved from it). Reads the Baseline once through
/// `deps.guardian_baseline_precheck_fn`; writes nothing but the domain `denied`/`failure` row of a
/// refusal.
[[nodiscard]] BaselineGateVerdict
evaluate_baseline_lifecycle_gate(std::string_view tool, const nlohmann::json& args,
                                 const httplib::Request& req, const ToolDeps& deps);

} // namespace yuzu::server::mcp
