#pragma once

/// @file approval_model.hpp
/// Shared, pure JSON row builder for the ApprovalManager read surface (the
/// legacy `GET /api/approvals` field set) — REST v1 (`rest_api_v1.cpp`) and
/// MCP (`mcp_server.cpp`) call this SAME function so their JSON shapes
/// cannot drift from each other by construction (`docs/api-twin-recipe.md`
/// Rule 1). Mirrors `workflow_model.hpp`'s shape for the #4030 read-twin
/// programme.
///
/// No `httplib.h`, no MCP-specific include — pure, I/O-free.
///
/// #2146 A2-R4: approval-review REST v1/MCP parity.

#include "approval_manager.hpp"
#include "approval_read_tier.hpp" // ApprovalReadTier (#4654)

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>

namespace yuzu::server {

/// What a REDUCED row (#4654) keeps of a BOUND ticket, as plain values: the ONE projection
/// behind `approval_row_json(a, kReduced)` and the two HTML views (the approvals page and the
/// Instructions-tab fragment), so the JSON and HTML reduced rows cannot disagree on it.
/// `bound` uses the same test as the full row (any of the request, digest, excluded-roots
/// columns stored, or an unreadable roots list). Nothing here carries the request, the scope,
/// the excluded roots or the review comment.
struct ReducedBoundFacts {
    bool bound{false};
    std::string request_digest;
    /// Size of the FROZEN request's `targets` array; nullopt (JSON null, never 0) when the
    /// request is absent, unreadable or has no `targets` array.
    std::optional<std::int64_t> target_count;
    bool request_unreadable{false};
    bool excluded_roots_unreadable{false};
};

[[nodiscard]] ReducedBoundFacts reduced_bound_facts(const Approval& a);

/// Full field set for `GET /api/approvals` (legacy) / `GET /api/v1/approvals`
/// / `GET /api/v1/approvals/{id}` / MCP `list_pending_approvals` - id,
/// definition_id, status, submitted_by, submitted_at, reviewed_by,
/// reviewed_at, review_comment, scope_expression. Deliberately does NOT
/// include consumed_at/consumed_by/schedule_id/origin/target_plugin/
/// target_action - none of the callers have ever seen those.
///
/// A BOUND ticket (#6062, ADR-1005: the dashboard's frozen-request display needs an
/// API twin) additionally carries, at the FULL read tier only (see READ TIER below; a
/// reduced row keeps just the digest and the target count). WHO may read a row is decided
/// by the callers, not by this builder: Approval:Read admits the list, and a caller without
/// it reads only the tickets they submitted (owner admission, `approval_read_admission.hpp`):
///   request                    the frozen request as a JSON object; null when there is no
///                              readable one (see request_unreadable); the stored document
///                              parsed, not the stored bytes
///   request_digest             lowercase hex SHA-256 of the exact stored bytes
///   excluded_roots             array of human roots barred from approving
///   request_unreadable         true only when a request is stored but cannot be read; a
///                              row holding a digest and NO request has `request: null`
///                              without it
///   excluded_roots_unreadable  true only when the stored roots list could not be read
/// An UNBOUND row (all three columns empty - every MCP, interactive-instruction and
/// scheduled-fire ticket) emits none of them and is byte-identical to the shape above.
///
/// READ TIER (#4654, approval_read_tier.hpp). The tier is a REQUIRED argument with no default,
/// so a caller that forgets to decide it fails to compile.
///   kFull     the row exactly as described above.
///   kReduced  the same row with its CONTENT withheld: `request`, `scope_expression`,
///             `excluded_roots` and `review_comment` are absent, and `redacted: true` marks it.
///             A BOUND ticket keeps `request_digest` and gains `target_count` (the size of the
///             frozen request's `targets` array, or null when the request has no readable
///             `targets` array: never live resolution, never a false 0). The two `*_unreadable`
///             flags stay: they say a stored value could not be read, not what it holds.
nlohmann::json approval_row_json(const Approval& a, ApprovalReadTier tier);

} // namespace yuzu::server
