#pragma once

// The operator Guardian push's INTENT record (#5718, the G8-CO-B residual of UP-12): what the
// `attempted` audit row of POST /api/v1/guaranteed-state/push and the MCP tool
// push_guardian_rules carries so that a server which stops partway through the send loop still
// leaves a correlatable trace.
//
// What it is, and what it is not:
//   - `push_id` is an opaque, URL-safe id minted once per operator push. The attempted row, the
//     success or denied outcome row and the 202 body / MCP payload all carry the same value.
//   - `targets` is the number of agents the push RESOLVED to, and `targets_sha256` is a digest of
//     that set, both computed ONCE from the list the send loop iterates (never from a second scope
//     resolution), before the first send. The digest lets an operator who holds a candidate id
//     list prove it is exactly the set the push resolved. It does not name agents and it is not a
//     delivery receipt.
//   - The attempted row therefore records INTENT. An attempted row with no outcome row for the
//     same push_id means the server stopped before the outcome row was written: every agent in the
//     intended set may have been reached, and the push can be sent again. An agent that already
//     holds the pushed rule set is left in the same state by a second send, but an
//     `emit_verdicts` push re-sends a verdict burst on every send, so the push as a whole is not
//     idempotent.
//
// The callback type and the sentinel live here, in a header with no protobuf include, because
// rest_api_v1.hpp and mcp_server.hpp both spell the GuardianPushFn type.

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::server::guardian {

/// Called by the fan-out ONCE, after the target set and every read the push depends on have
/// resolved and BEFORE the first send, with the resolved target list. The caller writes the
/// `attempted` audit row from it. Returning false means the row, the push id or the target digest
/// could not be produced or stored (the caller has already written its own 503 answer): the fan-out then sends nothing and returns
/// `kPushAuditRefused`. An empty function means "no intent row wanted" (a Baseline deploy or
/// delete, a test), and is skipped.
using PushIntentFn = std::function<bool(const std::vector<std::string>& targets)>;

/// The fan-out's return when the PushIntentFn refused: nothing was sent. Distinct from -1
/// (unparseable scope) and -2 (a degraded store the push reads), and never produced when the
/// fan-out is called without a PushIntentFn.
inline constexpr int kPushAuditRefused = -3;

/// A fresh push id: `push-` followed by 32 lowercase hex characters from the CSPRNG. nullopt
/// when the CSPRNG failed; the caller refuses the push (503) rather than send one with no id.
[[nodiscard]] std::optional<std::string> mint_push_id();

/// Lowercase hex SHA-256 over the ids sorted ascending (bytewise), each followed by a single
/// '\n'. An empty list digests the empty string. Takes the list by value so the caller's order
/// (which is the send order) is untouched; O(N log N), no lock held. nullopt when the digest
/// provider failed (never a digest of zeros); the caller refuses the push (503).
[[nodiscard]] std::optional<std::string> push_targets_digest(std::vector<std::string> ids);

/// TEST SEAM (#5718). While an instance is alive, `mint_push_id` and/or `push_targets_digest`
/// answer nullopt exactly as they do when the CSPRNG or the digest provider fails, so the two
/// refusal paths (503 on REST, an internal error on MCP, nothing sent) can be driven on both
/// transports. The flags are process-wide atomics, restored to their previous values on
/// destruction; a test that holds one must not run a concurrent push it expects to succeed.
/// Production code never constructs one.
class ScopedPushIntentFaultForTest {
public:
    ScopedPushIntentFaultForTest(bool fail_mint, bool fail_digest);
    ~ScopedPushIntentFaultForTest();
    ScopedPushIntentFaultForTest(const ScopedPushIntentFaultForTest&) = delete;
    ScopedPushIntentFaultForTest& operator=(const ScopedPushIntentFaultForTest&) = delete;

private:
    bool prev_mint_;
    bool prev_digest_;
};

} // namespace yuzu::server::guardian
