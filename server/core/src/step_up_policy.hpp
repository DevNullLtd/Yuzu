#pragma once

#include <cstddef>
#include <iterator>
#include <string_view>
#include <utility>
#include <vector>

/// @file step_up_policy.hpp
/// The ONE table classifying every mutating HTTP route by its MFA step-up
/// requirement. `step_up_gate.cpp`'s chokepoint looks a request up here by the
/// exact `(method, registered pattern)` pair httplib matched; the in-handler
/// `StepUpFn` calls that predate the table are kept in step with it.
///
/// EXTEND this table, never fork it. A second list of step-up routes is the
/// same drift `body_cap_policy.hpp` and `authz_topology_floor.hpp` exist to
/// prevent for their own chokepoints.
///
/// KEYS: `pattern` is the registered route string byte-for-byte, as passed to
/// `HttpRouteSink::Post/Put/Delete/Patch` (a raw-string pattern is written as
/// the same raw string here). It is compared for equality with httplib's
/// `Request::matched_route`, which is `matcher->pattern()` verbatim, so there is
/// no prefix matching, no wildcard and no segment-boundary rule to get wrong:
/// a prefix exemption would silently cover a future route registered under it.
/// GET and OPTIONS never appear.
///
/// CLASSES (`StepUpClass`):
///   kRequired       - the chokepoint evaluates `decide_step_up` before the
///                     handler runs; a stale or absent proof is refused.
///   kStrong         - reserved for a stricter assurance level; no row carries
///                     it yet and the chokepoint fails CLOSED on one rather than
///                     treating it as kRequired.
///   kOwnGate        - the handler owns a stricter, order-sensitive gate; the
///                     chokepoint skips it. Closed to the three elevation routes.
///   kExempt         - reviewed and deliberately not gated; `reason` names why.
///   kPendingRuling  - not yet classified; treated as kExempt by the chokepoint,
///                     but the row count is pinned by `kPendingRulingMax` below,
///                     which may only go DOWN, so "pending" is not a free pass.
///   kFactorCredential - the two rows that ISSUE or RETIRE a second-factor credential (recovery
///                     codes, disable MFA). Evaluated by `decide_step_up` like kRequired, with
///                     three differences: the window is the approver window (never the
///                     window-0 hatch), only a LOCAL interactive session may pass (an API token,
///                     SSO or engine principal is refused 403), and the factor generation it
///                     judged travels with the request (`StepUpAdmission`) so the mutation can
///                     compare it under the account's row lock. The class is closed to those two
///                     rows (pinned below and in test_step_up_policy.cpp).
///
/// `action_label` is the audit `target_id` of the `mfa.step_up.required` row and
/// is kept identical to the label the in-handler call has always used, so
/// evidence queries keyed on it keep working.
///
/// Self-checks (`consteval`, so a bad edit is a BUILD FAILURE): no duplicate
/// `(method, pattern)` key, a non-empty `reason` on every kExempt / kOwnGate row,
/// a non-empty `action_label` on every kRequired and kFactorCredential row, and the kPendingRuling
/// ceiling. They are split into several `static_assert`s on purpose; the
/// "COMPILE-TIME COST" comment near the bottom of this file explains the budget.

namespace yuzu::server {

enum class StepUpClass : unsigned char {
    kRequired,
    kStrong,
    kOwnGate,
    kExempt,
    kPendingRuling,
    kFactorCredential,
};

struct StepUpPolicyEntry {
    std::string_view method;  // "POST" | "PUT" | "DELETE" | "PATCH"
    std::string_view pattern; // EXACT registered pattern text
    StepUpClass cls;
    std::string_view reason;       // mandatory for kExempt / kOwnGate: the review record
    std::string_view action_label; // audit target_id; the label the in-handler call used
};

namespace step_up_detail {
inline constexpr std::string_view kElevationReason =
    "handler owns a stricter elevation gate with a minimum window";
inline constexpr std::string_view kNoReason = "";
inline constexpr std::string_view kNoLabel = "";

// The exempt classes. A new kExempt row names one of these, or adds a class here with its
// own reason: the class name is the review record.
inline constexpr std::string_view kPreSession =
    "unauthenticated by design: pre-session authentication flow";
inline constexpr std::string_view kStepUpProofEndpoint =
    "the step-up proof endpoint itself";
inline constexpr std::string_view kSelfSignOut = "self-service sign-out; reduces access";
inline constexpr std::string_view kSelfPrivilegeReduction =
    "self-service privilege reduction: revokes the caller's own elevation";
inline constexpr std::string_view kExecutionDispatch =
    "execution dispatch: governed by the execute gate and approval";
inline constexpr std::string_view kApprovalGatedElsewhere =
    "deployment pipeline: approval-gated elsewhere";
inline constexpr std::string_view kOperationalData =
    "operational data: not credentials, identity or authority";
inline constexpr std::string_view kReadShaped = "read-only request carried by POST";
inline constexpr std::string_view kSyncTrigger =
    "triggers a synchronisation read; changes no authority or configuration";
inline constexpr std::string_view kAgentUploadProtocol =
    "agent upload protocol: grant-bearing, no interactive session";
inline constexpr std::string_view kScimBearer = "SCIM bearer endpoint: no interactive session";
inline constexpr std::string_view kMcpTransport =
    "MCP transport endpoint: tool calls are governed by the MCP tier and approval ladder";
inline constexpr std::string_view kContentAuthoring =
    "content authoring: writing or deleting content does not itself run it, but running it is "
    "gated separately only by the Execution securable, the dispatch gate and the definition's "
    "own approval_mode, which for an ExecuteGate::None pair or an approval_mode=auto definition "
    "needs no human; authoring can therefore change what a later run does without a further "
    "approval";
inline constexpr std::string_view kReferenceDataReplace =
    "fleet-wide software reference data (pack replace, curated aliases): not credentials, "
    "identity or authority, but it steers cpe_product and CVE matching and fleet-wide title "
    "resolution; audited before the write; whether it needs MFA step-up awaits an owner ruling";
inline constexpr std::string_view kCollectionSettings =
    "per-group software collection settings (interval, window, zone, collector switches): not "
    "credentials, identity or authority, but a root document can switch collectors off "
    "fleet-wide; audited ahead of the write; exempt by the project owner's SAM-34 decision while "
    "the owner ruling on the plugin kill-switch route is pending";
inline constexpr std::string_view kLifecycleRules =
    "imported software lifecycle rules (replace and clear): not credentials, identity or "
    "authority, but they steer the lifecycle state shown fleet-wide; audited ahead of the write; "
    "whether it needs MFA step-up awaits an owner ruling";
/// Policy lifecycle routes. There is NO approval step on these routes or in policy evaluation:
/// what they rest on is the Policy securable, the audit row, and the dispatch gate that refuses
/// every approval-gated, destructive or reserved pair at each policy dispatch. Do not reword this
/// into a claim of approval.
inline constexpr std::string_view kPolicyLifecycle =
    "policy lifecycle: governed by the Policy securable and audited; policy evaluation has no "
    "approval step and dispatches only pairs the dispatch gate allows (no approval-gated, "
    "destructive or reserved pair)";
/// Two of the three routes that store a policy fragment's authorised-pair snapshot: fragment create
/// and re-approve (`POST /api/product-packs`, the third, is `kContentAuthoring`). Their own class,
/// so the decision to exempt them is recorded where it was made and moves only by a new ruling. Each needs Policy:Write AND the caller authorised, through the
/// dispatch dry run, for every instruction the fragment names; the dispatch gate still refuses
/// every approval-gated, destructive or reserved pair at each policy dispatch.
inline constexpr std::string_view kPolicySnapshotApproval =
    "stores a policy fragment's authorised-pair snapshot: needs Policy:Write and the caller "
    "authorised for every instruction the fragment names; exempt by owner ruling, jcass931, "
    "2026-12-02";
inline constexpr std::string_view kEvidenceCapture = "evidence capture under its own securable";
/// A cancel that only closes a record. It marks a pending tracker or pipeline record cancelled and
/// sends NOTHING to any device: it does not stop, recall or undo a command a device has already
/// received. The class is exempt because it starts no new work, NOT because it halts a running
/// effect; do not reword it into a claim that it does (#2146 CA-4).
inline constexpr std::string_view kCancelsRecord =
    "cancels a pending record; sends nothing to any device and starts no work";
/// The v1 / MCP rerun twins only create a `pending` record linked through `rerun_of`; they send
/// NOTHING to any device (the legacy `POST /api/executions/{id}/rerun` is a different route and
/// keeps kExecutionDispatch). Exempt for the same reason as kCancelsRecord: no new work starts.
inline constexpr std::string_view kCreatesRerunRecord =
    "creates a pending rerun record; sends nothing to any device and starts no work";
inline constexpr std::string_view kAlertingConfig = "alerting and notification configuration";
inline constexpr std::string_view kMfaEnrolment =
    "MFA enrolment flow: cannot replace or remove an enabled factor";
inline constexpr std::string_view kSchedulingGatedWork = "schedule of work that is gated separately";
inline constexpr std::string_view kSelfNotificationState = "the caller's own notification state";

/// The ONE reason a kPendingRuling row carries.
inline constexpr std::string_view kPendingReason = "classification pending";

[[nodiscard]] constexpr StepUpPolicyEntry exempt(std::string_view method, std::string_view pattern,
                                                 std::string_view reason) {
    return {method, pattern, StepUpClass::kExempt, reason, kNoLabel};
}

[[nodiscard]] constexpr StepUpPolicyEntry pending(std::string_view method,
                                                  std::string_view pattern) {
    return {method, pattern, StepUpClass::kPendingRuling, kPendingReason, kNoLabel};
}
} // namespace step_up_detail

// clang-format off
inline constexpr StepUpPolicyEntry kStepUpPolicy[] = {
    // -- kRequired: routes that already carry an in-handler step-up call ----------------------
    // REST (rest_api_v1.cpp)
    {"POST",   R"(/api/v1/users/me/password)",                                  StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/users/me/password"},
    {"POST",   R"(/api/v1/users/([^/]+)/password)",                             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/users/{name}/password"},
    {"POST",   R"(/api/v1/engine-principals/([a-z0-9._-]+)/roles)",             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/engine-principals/{id}/roles"},
    {"DELETE", R"(/api/v1/engine-principals/([a-z0-9._-]+)/roles/([^/]+))",     StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/engine-principals/{id}/roles/{role}"},
    {"POST",   R"(/api/v1/tokens)",                                             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/tokens"},
    {"DELETE", R"(/api/v1/tokens/(.+))",                                        StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/tokens/{id}"},
    {"POST",   R"(/api/v1/tokens/([^/]+)/rotate)",                              StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/tokens/{id}/rotate"},
    {"POST",   R"(/api/v1/tokens/([^/]+)/confirm)",                             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/tokens/{id}/confirm"},
    {"POST",   R"(/api/v1/engine-principals)",                                  StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/engine-principals"},
    {"DELETE", R"(/api/v1/engine-principals/([^/]+))",                          StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/engine-principals/{id}"},
    {"POST",   R"(/api/v1/engine-principals/([^/]+)/credentials)",              StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/engine-principals/{id}/credentials"},
    {"POST",   R"(/api/v1/engine-principals/([^/]+)/credentials/rotate)",       StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/engine-principals/{id}/credentials/rotate"},
    {"POST",   R"(/api/v1/engine-principals/([^/]+)/credentials/confirm)",      StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/engine-principals/{id}/credentials/confirm"},
    {"POST",   R"(/api/v1/engine-principals/([^/]+)/transfer-owner)",           StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/engine-principals/{id}/transfer-owner"},
    {"DELETE", R"(/api/v1/sessions)",                                           StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/sessions"},
    {"POST",   R"(/api/v1/users/([^/]+)/unlock)",                               StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/users/{name}/unlock"},
    {"POST",   R"(/api/v1/rbac/roles/([A-Za-z0-9._-]+)/assignments)",           StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/rbac/roles/{name}/assignments"},
    {"DELETE", R"(/api/v1/rbac/roles/([A-Za-z0-9._-]+)/assignments/([A-Za-z0-9._-]+))", StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/rbac/roles/{name}/assignments/{principal_id}"},
    {"DELETE", R"(/api/v1/rbac/roles/([A-Za-z0-9._-]+)/assignments)",           StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/rbac/roles/{name}/assignments"},
    {"PUT",    R"(/api/v1/rbac/enforcement)",                                   StepUpClass::kRequired, step_up_detail::kNoReason, "PUT /api/v1/rbac/enforcement"},
    {"PUT",    R"(/api/v1/config/([a-z_]+))",                                   StepUpClass::kRequired, step_up_detail::kNoReason, "PUT /api/v1/config/{key}"},
    {"POST",   R"(/api/v1/software-packages)",                                  StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/software-packages"},
    {"POST",   R"(/api/v1/software-deployments/([a-f0-9]+)/start)",             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/software-deployments/{id}/start"},
    {"POST",   R"(/api/v1/guaranteed-state/rules)",                             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/guaranteed-state/rules"},
    {"PUT",    R"(/api/v1/guaranteed-state/rules/([A-Za-z0-9._\-]+))",          StepUpClass::kRequired, step_up_detail::kNoReason, "PUT /api/v1/guaranteed-state/rules/{id}"},
    {"DELETE", R"(/api/v1/guaranteed-state/rules/([A-Za-z0-9._\-]+))",          StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/guaranteed-state/rules/{id}"},
    {"POST",   R"(/api/v1/guaranteed-state/baselines)",                         StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/guaranteed-state/baselines"},
    {"PUT",    R"(/api/v1/guaranteed-state/baselines/([^/]+))",                 StepUpClass::kRequired, step_up_detail::kNoReason, "PUT /api/v1/guaranteed-state/baselines/{baseline_id}"},
    {"POST",   R"(/api/v1/guaranteed-state/baselines/([^/]+)/deploy)",          StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/guaranteed-state/baselines/{baseline_id}/deploy"},
    {"DELETE", R"(/api/v1/guaranteed-state/baselines/([^/]+))",                 StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/guaranteed-state/baselines/{baseline_id}"},
    {"POST",   R"(/api/v1/guaranteed-state/push)",                              StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/guaranteed-state/push"},
    {"POST",   R"(/api/v1/guaranteed-state/policy-generation/raise)",           StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/guaranteed-state/policy-generation/raise"},
    // ADR-0070 R1 (slice 2b-1a): registered CRL sources. Registering adds an egress target the server
    // will fetch from, a replace/remove changes what is fetched, and a reset reopens the CRL replay
    // window - all admin-only and none of them reversible by the caller alone, so each is kRequired.
    {"POST",   R"(/api/v1/crypto/revocation-sources)",                          StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/crypto/revocation-sources"},
    {"PUT",    R"(/api/v1/crypto/revocation-sources/([0-9]+))",                 StepUpClass::kRequired, step_up_detail::kNoReason, "PUT /api/v1/crypto/revocation-sources/{id}"},
    {"DELETE", R"(/api/v1/crypto/revocation-sources/([0-9]+))",                 StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/crypto/revocation-sources/{id}"},
    {"POST",   R"(/api/v1/crypto/revocation-sources/([0-9]+)/reset-high-water)", StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/crypto/revocation-sources/{id}/reset-high-water"},
    // Outbound connections (outbound_connection_routes.cpp): each route changes where the server
    // may send, or a stored credential, or the stop switch.
    {"POST",   R"(/api/v1/outbound/connections)",                                StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/connections"},
    {"PUT",    R"(/api/v1/outbound/connections/([0-9]+))",                       StepUpClass::kRequired, step_up_detail::kNoReason, "PUT /api/v1/outbound/connections/{id}"},
    {"DELETE", R"(/api/v1/outbound/connections/([0-9]+))",                       StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/v1/outbound/connections/{id}"},
    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/pause)",                 StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/connections/{id}/pause"},
    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/resume)",                StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/connections/{id}/resume"},
    // The next credential (stage, promote, discard, test): a stage stores a secret, a promote changes
    // the credential every later send uses, and a test signs in at the vendor with the staged one.
    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/credential/stage)",      StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/connections/{id}/credential/stage"},
    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/credential/promote)",    StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/connections/{id}/credential/promote"},
    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/credential/discard)",    StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/connections/{id}/credential/discard"},
    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/credential/test)",       StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/connections/{id}/credential/test"},
    // Outbound requests (outbound_request_routes.cpp): a submit can cause an external write.
    // The reads have no row.
    {"POST",   R"(/api/v1/outbound/requests)",                                   StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests"},
    // The batch submit (outbound_request_routes.cpp) queues up to 100 such requests in one call.
    {"POST",   R"(/api/v1/outbound/requests/batch)",                             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests/batch"},
    // Cancel, resolve and replay (outbound_resolution_routes.cpp): each ends a customer-visible
    // request for good or queues another send of one, and a resolve may allow a second send. The
    // request id is a uuid.
    {"POST",   R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/cancel)",       StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests/{id}/cancel"},
    {"POST",   R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/resolve)",      StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests/{id}/resolve"},
    {"POST",   R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/replay)",       StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests/{id}/replay"},
    // Request pack import (outbound_pack_routes.cpp): stores a pack, and no route removes one.
    {"POST",   R"(/api/v1/outbound/packs)",                                      StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/packs"},
    // Device removals feed epoch bump (hardware_routes.cpp): every removals consumer holding the old epoch
    // is refused and re-baselines, and a bump cannot be undone by the caller alone - admin-only, kRequired.
    {"POST",   R"(/api/v1/inventory/removals/epoch-bump)",                      StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/inventory/removals/epoch-bump"},
    // Approvals (approval_routes.cpp; the label is the handler's verb-based one)
    {"POST",   R"(/api/approvals/([^/]+)/approve)",                             StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/approvals/{id}/approve"},
    {"POST",   R"(/api/approvals/([^/]+)/reject)",                              StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/approvals/{id}/reject"},
    // Dashboard (guardian_routes.cpp)
    {"POST",   R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/update)",        StepUpClass::kRequired, step_up_detail::kNoReason, "POST /fragments/guardian/guard/{id}/update"},
    {"POST",   R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/delete)",        StepUpClass::kRequired, step_up_detail::kNoReason, "POST /fragments/guardian/guard/{id}/delete"},
    // Dashboard (settings_routes.cpp)
    {"DELETE", R"(/api/settings/users/(.+))",                                   StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/settings/users/{username}"},
    {"POST",   R"(/api/settings/users/(.+)/role)",                              StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/settings/users/{username}/role"},
    {"POST",   R"(/api/settings/api-tokens)",                                   StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/settings/api-tokens"},
    {"DELETE", R"(/api/settings/api-tokens/(.+))",                              StepUpClass::kRequired, step_up_detail::kNoReason, "DELETE /api/settings/api-tokens/{id}"},
    {"POST",   R"(/api/settings/mfa/recovery-codes)",                           StepUpClass::kFactorCredential, step_up_detail::kNoReason, "POST /api/settings/mfa/recovery-codes"},
    {"POST",   R"(/api/settings/mfa/disable)",                                  StepUpClass::kFactorCredential, step_up_detail::kNoReason, "POST /api/settings/mfa/disable"},

    // -- kOwnGate: the handler's own elevation gate is stricter and order-sensitive -----------
    // (auth_routes.cpp `elevation_step_up`; the chokepoint skips these.)
    {"POST",   R"(/api/v1/users/([^/]+)/elevation-eligibility)",                StepUpClass::kOwnGate,  step_up_detail::kElevationReason, "POST /api/v1/users/{name}/elevation-eligibility"},
    {"POST",   R"(/api/v1/users/elevation-eligibility)",                        StepUpClass::kOwnGate,  step_up_detail::kElevationReason, "POST /api/v1/users/{name}/elevation-eligibility"},
    {"POST",   R"(/api/v1/elevate)",                                            StepUpClass::kOwnGate,  step_up_detail::kElevationReason, "POST /api/v1/elevate"},

    // -- APPEND-ONLY REGION ------------------------------------------------------------------
    // Every other mutating route: kExempt with a named class reason, or kPendingRuling with the
    // literal "classification pending". The assert is `count <= kPendingRulingMax`; keep
    // `kPendingRulingMax` equal to the count (test_step_up_policy.cpp pins equality, so it may
    // only be lowered, never left above). Rows are grouped by owning file, in registration-scan order.
    // auth_routes.cpp
    step_up_detail::exempt("POST",  R"(/login)",                                                                  step_up_detail::kPreSession),
    step_up_detail::exempt("POST",  R"(/login/mfa)",                                                              step_up_detail::kPreSession),
    step_up_detail::exempt("POST",  R"(/login/mfa/enroll)",                                                       step_up_detail::kPreSession),
    step_up_detail::exempt("POST",  R"(/login/mfa/stepup)",                                                       step_up_detail::kStepUpProofEndpoint),
    step_up_detail::exempt("POST",  R"(/logout)",                                                                 step_up_detail::kSelfSignOut),
    step_up_detail::exempt("POST",  R"(/saml/acs)",                                                               step_up_detail::kPreSession),
    step_up_detail::exempt("POST",  R"(/api/v1/elevate/revoke)",                                                  step_up_detail::kSelfPrivilegeReduction),
    // ca_routes.cpp
    step_up_detail::pending("POST",  R"(/api/v1/ca/revoke)"),
    step_up_detail::pending("POST",  R"(/api/v1/ca/issue-code-signing)"),
    step_up_detail::pending("POST",  R"(/api/v1/ca/import-chain)"),
    step_up_detail::pending("POST",  R"(/api/settings/ca/revoke)"),
    step_up_detail::pending("POST",  R"(/api/settings/ca/import-chain)"),
    // command_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/command)",                                                            step_up_detail::kExecutionDispatch),
    // config_routes.cpp
    step_up_detail::pending("PUT",   R"(/api/config/([a-z_]+))"),
    // custom_properties_routes.cpp
    step_up_detail::exempt("PUT",   R"(/api/agents/([^/]+)/properties/([a-zA-Z0-9_.:-]+))",                       step_up_detail::kOperationalData),
    step_up_detail::exempt("DELETE",R"(/api/agents/([^/]+)/properties/([a-zA-Z0-9_.:-]+))",                       step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/property-schemas)",                                                   step_up_detail::kOperationalData),
    // dashboard_api_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/export/json-to-csv)",                                                 step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/scope/validate)",                                                     step_up_detail::kReadShaped),
    // dashboard_routes.cpp
    step_up_detail::pending("POST",  R"(/api/dashboard/group-from-results)"),
    step_up_detail::exempt("POST",  R"(/api/dashboard/execute)",                                                  step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/dashboard/echo-execute)",                                              step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/fragments/echo/retention-paused/scan)",                                    step_up_detail::kReadShaped),
    step_up_detail::pending("POST",  R"(/fragments/echo/retention-paused/reenable)"),
    step_up_detail::pending("POST",  R"(/fragments/echo/retention-paused/purge)"),
    // data_inventory_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/inventory/query)",                                                    step_up_detail::kReadShaped),
    // deployment_routes.cpp
    step_up_detail::exempt("POST",  R"(/fragments/auto/deploy/run)",                                              step_up_detail::kApprovalGatedElsewhere),
    step_up_detail::exempt("POST",  R"(/fragments/auto/deploy/delete)",                                           step_up_detail::kOperationalData),
    // diagnostics_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/chargen/start)",                                                      step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/chargen/stop)",                                                       step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/procfetch/fetch)",                                                    step_up_detail::kExecutionDispatch),
    // discovery_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/directory/sync)",                                                     step_up_detail::kSyncTrigger),
    step_up_detail::pending("PUT",   R"(/api/directory/group-mappings)"),
    step_up_detail::exempt("POST",  R"(/api/patches/deploy)",                                                     step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/patches/deployments/([a-f0-9]+)/cancel)",                             step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/deployment-jobs)",                                                    step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("DELETE",R"(/api/deployment-jobs/([a-f0-9]+))",                                        step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/discovery/scan)",                                                     step_up_detail::kExecutionDispatch),
    // execution_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/executions/([^/]+)/rerun)",                                           step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/executions/([^/]+)/cancel)",                                          step_up_detail::kExecutionDispatch),
    // file_retrieval_routes.cpp
    step_up_detail::pending("POST",  R"(/api/v1/upload-grants)"),
    step_up_detail::pending("DELETE",R"(/api/v1/upload-grants/([a-f0-9]+))"),
    step_up_detail::exempt("POST",  R"(/api/v1/uploads)",                                                         step_up_detail::kAgentUploadProtocol),
    step_up_detail::exempt("PUT",   R"(/api/v1/uploads/([a-f0-9]+)/chunk)",                                       step_up_detail::kAgentUploadProtocol),
    step_up_detail::exempt("POST",  R"(/api/v1/uploads/([a-f0-9]+)/commit)",                                      step_up_detail::kAgentUploadProtocol),
    step_up_detail::exempt("DELETE",R"(/api/v1/uploads/([a-f0-9]+))",                                             step_up_detail::kAgentUploadProtocol),
    // guardian_routes.cpp
    step_up_detail::pending("POST",  R"(/fragments/guardian/guards)"),
    step_up_detail::pending("POST",  R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/enabled)"),
    step_up_detail::pending("POST",  R"(/fragments/guardian/baselines)"),
    step_up_detail::pending("POST",  R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+)/deploy)"),
    step_up_detail::pending("POST",  R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+)/delete)"),
    step_up_detail::pending("POST",  R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+))"),
    // hardware_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/v1/hardware/([^/]+)/sync)",                                           step_up_detail::kSyncTrigger),
    step_up_detail::exempt("POST",  R"(/api/v1/hardware/sync)",                                                   step_up_detail::kSyncTrigger),
    // software_curation_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/v1/inventory/software/normalization/aliases)",                        step_up_detail::kReferenceDataReplace),
    step_up_detail::exempt("POST",  R"(/api/v1/inventory/software/normalization/queue/([A-Za-z0-9_-]+)/reject)",  step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/inventory/software/normalization/pack)",                           step_up_detail::kReferenceDataReplace),
    step_up_detail::exempt("PUT",   R"(/api/v1/inventory/software/normalization/products/governance-status)",     step_up_detail::kReferenceDataReplace),
    // software_collection_settings_routes.cpp
    step_up_detail::exempt("PUT",   R"(/api/v1/inventory/software/collection-settings/([a-f0-9]+))",              step_up_detail::kCollectionSettings),
    // software_lifecycle_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/v1/inventory/software/lifecycle/rules)",                              step_up_detail::kLifecycleRules),
    step_up_detail::exempt("DELETE",R"(/api/v1/inventory/software/lifecycle/rules)",                              step_up_detail::kLifecycleRules),
    // instruction_fragment_routes.cpp
    step_up_detail::exempt("POST",  R"(/fragments/instructions/yaml-preview)",                                    step_up_detail::kReadShaped),
    // instruction_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/instructions)",                                                       step_up_detail::kContentAuthoring),
    step_up_detail::exempt("PUT",   R"(/api/instructions/([^/]+))",                                               step_up_detail::kContentAuthoring),
    step_up_detail::exempt("DELETE",R"(/api/instructions/([^/]+))",                                               step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/instructions/import)",                                                step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/instruction-sets)",                                                   step_up_detail::kContentAuthoring),
    step_up_detail::exempt("DELETE",R"(/api/instruction-sets/([^/]+))",                                           step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/instructions/yaml)",                                                  step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/instructions/validate-yaml)",                                         step_up_detail::kContentAuthoring),
    // kek_routes.cpp
    step_up_detail::pending("POST",  R"(/api/v1/secrets/kek/rotate)"),
    step_up_detail::pending("POST",  R"(/api/v1/secrets/kek/rewrap)"),
    // mcp_disabled_routes.cpp
    step_up_detail::exempt("POST",  R"(/mcp/v1/)",                                                                step_up_detail::kMcpTransport),
    step_up_detail::exempt("DELETE",R"(/mcp/v1/)",                                                                step_up_detail::kMcpTransport),
    // notification_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/notifications/(\d+)/read)",                                           step_up_detail::kSelfNotificationState),
    step_up_detail::exempt("POST",  R"(/api/notifications/(\d+)/dismiss)",                                        step_up_detail::kSelfNotificationState),
    // nvd_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/nvd/sync)",                                                           step_up_detail::kSyncTrigger),
    step_up_detail::exempt("POST",  R"(/api/nvd/match)",                                                          step_up_detail::kReadShaped),
    // offload_routes.cpp
    step_up_detail::pending("POST",  R"(/api/v1/offload-targets)"),
    step_up_detail::pending("DELETE",R"(/api/v1/offload-targets/(\d+))"),
    // plugin_config_routes.cpp
    step_up_detail::pending("PUT",   R"(/api/v1/plugin-config/([^/]+)/kill-switch)"),
    step_up_detail::pending("PUT",   R"(/api/v1/plugin-config/([^/]+)/([^/]+)/secret)"),
    step_up_detail::pending("DELETE",R"(/api/v1/plugin-config/([^/]+)/([^/]+)/secret)"),
    step_up_detail::pending("PUT",   R"(/api/v1/plugin-config/([^/]+)/([^/]+))"),
    step_up_detail::pending("DELETE",R"(/api/v1/plugin-config/([^/]+)/([^/]+))"),
    // policy_admin_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/policy-fragments)",                                                   step_up_detail::kPolicySnapshotApproval),
    step_up_detail::exempt("DELETE",R"(/api/policy-fragments/([^/]+))",                                           step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("POST",  R"(/api/policy-fragments/([^/]+)/reapprove)",                                 step_up_detail::kPolicySnapshotApproval),
    step_up_detail::exempt("POST",  R"(/api/policies)",                                                           step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("DELETE",R"(/api/policies/([^/]+))",                                                   step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("POST",  R"(/api/policies/([^/]+)/enable)",                                            step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("POST",  R"(/api/policies/([^/]+)/disable)",                                           step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("POST",  R"(/api/policies/([^/]+)/invalidate)",                                        step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("POST",  R"(/api/policies/invalidate-all)",                                            step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("POST",  R"(/api/policies/([^/]+)/evaluate)",                                          step_up_detail::kPolicyLifecycle),
    step_up_detail::exempt("POST",  R"(/api/policies/([^/]+)/remediate)",                                         step_up_detail::kPolicyLifecycle),
    // preflight_routes.cpp
    step_up_detail::exempt("POST",  R"(/fragments/auto/delete)",                                                  step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/fragments/auto/run)",                                                     step_up_detail::kExecutionDispatch),
    // rest_api_v1.cpp
    step_up_detail::exempt("POST",  R"(/api/v1/bundles)",                                                         step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/v1/executions/([A-Za-z0-9_-]{1,128})/cancel)",                        step_up_detail::kCancelsRecord),
    step_up_detail::exempt("POST",  R"(/api/v1/executions/([A-Za-z0-9_-]{1,128})/rerun)",                         step_up_detail::kCreatesRerunRecord),
    // command_v1_routes.cpp: the REST v1 twin of /api/command and MCP execute_instruction (kExecutionDispatch, like both)
    step_up_detail::exempt("POST",  R"(/api/v1/commands)",                                                        step_up_detail::kExecutionDispatch),
    // file_search_job_routes.cpp: create is execution dispatch (the runner's administrator-or-ticket rule
    // and the approval are its gate); cancel closes a job and starts no work (kCancelsRecord)
    step_up_detail::exempt("POST",  R"(/api/v1/file-search/jobs)",                                                step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/v1/file-search/jobs/([A-Za-z0-9_-]{1,128})/cancel)",                  step_up_detail::kCancelsRecord),
    step_up_detail::pending("POST",  R"(/api/v1/echo/retention-paused/purge)"),
    step_up_detail::pending("POST",  R"(/api/v1/management-groups)"),
    step_up_detail::pending("PUT",   R"(/api/v1/management-groups/([a-f0-9]+))"),
    step_up_detail::pending("DELETE",R"(/api/v1/management-groups/([a-f0-9]+))"),
    step_up_detail::pending("POST",  R"(/api/v1/management-groups/([a-f0-9]+)/members)"),
    step_up_detail::pending("DELETE",R"(/api/v1/management-groups/([a-f0-9]+)/members/(.+))"),
    step_up_detail::pending("POST",  R"(/api/v1/management-groups/([a-f0-9]+)/roles)"),
    step_up_detail::pending("DELETE",R"(/api/v1/management-groups/([a-f0-9]+)/roles)"),
    step_up_detail::exempt("DELETE",R"(/api/v1/sessions/me)",                                                     step_up_detail::kSelfSignOut),
    step_up_detail::pending("POST",  R"(/api/v1/quarantine)"),
    step_up_detail::pending("DELETE",R"(/api/v1/quarantine/(.+))"),
    step_up_detail::exempt("POST",  R"(/api/v1/rbac/check)",                                                      step_up_detail::kReadShaped),
    step_up_detail::exempt("PUT",   R"(/api/v1/tags)",                                                            step_up_detail::kOperationalData),
    step_up_detail::exempt("DELETE",R"(/api/v1/tags/([^/]+)/([^/]+))",                                            step_up_detail::kOperationalData),
    step_up_detail::exempt("PUT",   R"(/api/v1/crypto/dashboard/layout)",                                         step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/definitions/([A-Za-z0-9._-]+)/response-templates)",                step_up_detail::kContentAuthoring),
    step_up_detail::exempt("PUT",   R"(/api/v1/definitions/([A-Za-z0-9._-]+)/response-templates/([A-Za-z0-9_-]+))",step_up_detail::kContentAuthoring),
    step_up_detail::exempt("DELETE",R"(/api/v1/definitions/([A-Za-z0-9._-]+)/response-templates/([A-Za-z0-9_-]+))",step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/v1/access-reviews)",                                                  step_up_detail::kEvidenceCapture),
    step_up_detail::exempt("POST",  R"(/api/v1/access-reviews/([^/]+)/attestations)",                             step_up_detail::kEvidenceCapture),
    step_up_detail::exempt("POST",  R"(/api/v1/access-reviews/([^/]+)/close)",                                    step_up_detail::kEvidenceCapture),
    step_up_detail::exempt("POST",  R"(/api/v1/inventory/query)",                                                 step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/v1/inventory/evaluate)",                                              step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/v1/result-sets)",                                                     step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/result-sets/from-inventory-query)",                                step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/result-sets/from-echo-query)",                                      step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/result-sets/from-instruction-result)",                             step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/result-sets/(rs_[0-9a-f]+)/re-eval)",                              step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/result-sets/(rs_[0-9a-f]+)/pin)",                                  step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/result-sets/(rs_[0-9a-f]+)/unpin)",                                step_up_detail::kOperationalData),
    step_up_detail::exempt("DELETE",R"(/api/v1/result-sets/(rs_[0-9a-f]+))",                                      step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/v1/scope/validate)",                                                  step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/v1/scope/preview)",                                                   step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/v1/tags/query)",                                                      step_up_detail::kReadShaped),
    step_up_detail::pending("POST",  R"(/api/v1/device-tokens)"),
    step_up_detail::pending("DELETE",R"(/api/v1/device-tokens/([a-f0-9]+))"),
    step_up_detail::pending("POST",  R"(/api/v1/software-deployments)"),
    step_up_detail::pending("POST",  R"(/api/v1/software-deployments/([a-f0-9]+)/rollback)"),
    step_up_detail::exempt("POST",  R"(/api/v1/software-deployments/([a-f0-9]+)/cancel)",                         step_up_detail::kCancelsRecord),
    step_up_detail::pending("POST",  R"(/api/v1/license)"),
    step_up_detail::pending("DELETE",R"(/api/v1/license/([a-f0-9]+))"),
    step_up_detail::exempt("POST",  R"(/api/v1/dex/devices/([^/]+)/live)",                                        step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/v1/dex/devices/([^/]+)/perf-live)",                                   step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/v1/dex/devices/([^/]+)/procperf-live)",                               step_up_detail::kReadShaped),
    step_up_detail::exempt("PUT",   R"(/api/v1/dex/score-policy)",                                                step_up_detail::kOperationalData),
    step_up_detail::exempt("DELETE",R"(/api/v1/dex/score-policy)",                                                step_up_detail::kOperationalData),
    // result_set_routes.cpp
    step_up_detail::exempt("POST",  R"(/fragments/result-sets/(rs_[0-9a-f]+)/pin)",                               step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/fragments/result-sets/(rs_[0-9a-f]+)/unpin)",                             step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/fragments/result-sets/(rs_[0-9a-f]+)/delete)",                            step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/fragments/result-sets/create)",                                           step_up_detail::kOperationalData),
    // schedule_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/schedules)",                                                          step_up_detail::kSchedulingGatedWork),
    step_up_detail::exempt("DELETE",R"(/api/schedules/([^/]+))",                                                  step_up_detail::kSchedulingGatedWork),
    step_up_detail::exempt("POST",  R"(/api/schedules/([^/]+)/enable)",                                           step_up_detail::kSchedulingGatedWork),
    // scim_routes.cpp
    step_up_detail::exempt("POST",  R"(/scim/v2/Users)",                                                          step_up_detail::kScimBearer),
    step_up_detail::exempt("PUT",   R"(/scim/v2/Users/([0-9a-fA-F]+))",                                           step_up_detail::kScimBearer),
    step_up_detail::exempt("PATCH", R"(/scim/v2/Users/([0-9a-fA-F]+))",                                           step_up_detail::kScimBearer),
    step_up_detail::exempt("DELETE",R"(/scim/v2/Users/([0-9a-fA-F]+))",                                           step_up_detail::kScimBearer),
    step_up_detail::exempt("POST",  R"(/scim/v2/Groups)",                                                         step_up_detail::kScimBearer),
    step_up_detail::exempt("PUT",   R"(/scim/v2/Groups/([0-9a-fA-F]+))",                                          step_up_detail::kScimBearer),
    step_up_detail::exempt("PATCH", R"(/scim/v2/Groups/([0-9a-fA-F]+))",                                          step_up_detail::kScimBearer),
    step_up_detail::exempt("DELETE",R"(/scim/v2/Groups/([0-9a-fA-F]+))",                                          step_up_detail::kScimBearer),
    // settings_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/settings/dex-alerts/routing)",                                        step_up_detail::kAlertingConfig),
    step_up_detail::exempt("POST",  R"(/api/settings/dex-alerts/blast)",                                          step_up_detail::kAlertingConfig),
    step_up_detail::exempt("POST",  R"(/api/settings/dex-alerts/cohort-export)",                                  step_up_detail::kAlertingConfig),
    // The DEX Scoring tab: the dashboard form over the same apply function (and the same
    // exempt classification, kOperationalData) as PUT/DELETE /api/v1/dex/score-policy above;
    // preview is a dry run that stores nothing.
    step_up_detail::exempt("POST",  R"(/api/settings/dex-scoring/save)",                                          step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/settings/dex-scoring/preview)",                                       step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/settings/dex-scoring/reset)",                                         step_up_detail::kOperationalData),
    step_up_detail::pending("POST",  R"(/api/settings/plugin-signing/upload)"),
    step_up_detail::pending("POST",  R"(/api/settings/plugin-signing/clear)"),
    step_up_detail::pending("POST",  R"(/api/settings/plugin-signing/require)"),
    step_up_detail::pending("POST",  R"(/api/settings/tls)"),
    step_up_detail::pending("POST",  R"(/api/settings/cert-upload)"),
    step_up_detail::pending("POST",  R"(/api/settings/cert-paste)"),
    step_up_detail::pending("POST",  R"(/api/settings/oidc)"),
    step_up_detail::exempt("POST",  R"(/api/settings/oidc/test)",                                                 step_up_detail::kReadShaped),
    step_up_detail::pending("POST",  R"(/api/settings/users)"),
    step_up_detail::pending("POST",  R"(/api/settings/enrollment-tokens)"),
    step_up_detail::pending("DELETE",R"(/api/settings/enrollment-tokens/(.+))"),
    step_up_detail::pending("POST",  R"(/api/settings/enrollment-tokens/batch)"),
    step_up_detail::pending("POST",  R"(/api/settings/pending-agents/bulk-approve)"),
    step_up_detail::pending("POST",  R"(/api/settings/pending-agents/bulk-deny)"),
    step_up_detail::pending("POST",  R"(/api/settings/pending-agents/(.+)/approve)"),
    step_up_detail::pending("POST",  R"(/api/settings/pending-agents/(.+)/deny)"),
    step_up_detail::pending("DELETE",R"(/api/settings/pending-agents/(.+))"),
    step_up_detail::pending("POST",  R"(/api/settings/auto-approve)"),
    step_up_detail::pending("POST",  R"(/api/settings/auto-approve/mode)"),
    step_up_detail::pending("POST",  R"(/api/settings/auto-approve/(\d+)/toggle)"),
    step_up_detail::pending("DELETE",R"(/api/settings/auto-approve/(\d+))"),
    step_up_detail::pending("POST",  R"(/api/settings/management-groups)"),
    step_up_detail::pending("DELETE",R"(/api/settings/management-groups/([a-f0-9]+))"),
    step_up_detail::pending("POST",  R"(/api/settings/mcp)"),
    step_up_detail::pending("POST",  R"(/api/settings/updates/upload)"),
    step_up_detail::pending("DELETE",R"(/api/settings/updates/([^/]+)/([^/]+)/([^/]+))"),
    step_up_detail::pending("POST",  R"(/api/settings/updates/([^/]+)/([^/]+)/([^/]+)/rollout)"),
    step_up_detail::exempt("POST",  R"(/api/settings/mfa/init)",                                                  step_up_detail::kMfaEnrolment),
    step_up_detail::exempt("POST",  R"(/api/settings/mfa/verify)",                                                step_up_detail::kMfaEnrolment),
    // sle_routes.cpp
    step_up_detail::pending("DELETE",R"(/api/v1/sle/agents/([^/]+))"),
    // tag_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/tags/set)",                                                           step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/tags/delete)",                                                        step_up_detail::kOperationalData),
    step_up_detail::exempt("POST",  R"(/api/tags/query)",                                                         step_up_detail::kReadShaped),
    // echo_tree_routes.cpp
    step_up_detail::pending("POST",  R"(/fragments/echo/capture-sources/push)"),
    // webhook_routes.cpp
    step_up_detail::pending("POST",  R"(/api/webhooks)"),
    step_up_detail::pending("DELETE",R"(/api/webhooks/(\d+))"),
    // workflow_routes.cpp
    step_up_detail::exempt("POST",  R"(/api/scope/estimate)",                                                     step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/workflows)",                                                          step_up_detail::kContentAuthoring),
    step_up_detail::exempt("DELETE",R"(/api/workflows/([^/]+))",                                                  step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/workflows/([^/]+)/execute)",                                          step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/v1/workflows/([^/]+)/execute)",                                       step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/instructions/([^/]+)/execute)",                                       step_up_detail::kExecutionDispatch),
    // instruction_execute_routes.cpp (#2146): the v1 twin of the row above, same class.
    step_up_detail::exempt("POST",  R"(/api/v1/instructions/([^/]+)/execute)",                                    step_up_detail::kExecutionDispatch),
    step_up_detail::exempt("POST",  R"(/api/product-packs)",                                                      step_up_detail::kContentAuthoring),
    step_up_detail::exempt("DELETE",R"(/api/product-packs/([^/]+))",                                              step_up_detail::kContentAuthoring),
    // instruction_authoring_routes.cpp (#2146 batch C): the v1 twins of the instruction_routes.cpp
    // rows above, same classes (validate-yaml only validates, like the yaml-preview fragment).
    step_up_detail::exempt("POST",  R"(/api/v1/instructions)",                                                    step_up_detail::kContentAuthoring),
    step_up_detail::exempt("PUT",   R"(/api/v1/instructions/([^/]+))",                                            step_up_detail::kContentAuthoring),
    step_up_detail::exempt("DELETE",R"(/api/v1/instructions/([^/]+))",                                            step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/v1/instructions/import)",                                             step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/v1/instructions/yaml)",                                               step_up_detail::kContentAuthoring),
    step_up_detail::exempt("POST",  R"(/api/v1/instructions/validate-yaml)",                                      step_up_detail::kReadShaped),
    step_up_detail::exempt("POST",  R"(/api/v1/instruction-sets)",                                                step_up_detail::kContentAuthoring),
    step_up_detail::exempt("DELETE",R"(/api/v1/instruction-sets/([^/]+))",                                        step_up_detail::kContentAuthoring),
};
// clang-format on

/// Ceiling on the number of kPendingRuling rows. May only be LOWERED: a new
/// route cannot be parked as pending, it needs a real class.
inline constexpr std::size_t kPendingRulingMax = 73;

inline constexpr std::size_t kStepUpPolicyCount = std::size(kStepUpPolicy);

/// Exact-key lookup. Returns nullptr when `(method, pattern)` is unclassified.
[[nodiscard]] constexpr const StepUpPolicyEntry* step_up_policy_for(std::string_view method,
                                                                    std::string_view pattern) {
    for (const auto& e : kStepUpPolicy) {
        if (e.method == method && e.pattern == pattern)
            return &e;
    }
    return nullptr;
}

/// The first row carrying `action_label`, or nullptr. A linear scan of the whole table, for the
/// in-handler fallback (`require_mfa_step_up`), which has the label and no route key and must apply
/// the same class as the chokepoint would. Labels on kRequired and kFactorCredential rows are
/// unique; the two kOwnGate elevation-eligibility rows share one label and the same class.
[[nodiscard]] constexpr const StepUpPolicyEntry*
step_up_policy_for_label(std::string_view action_label) noexcept {
    if (action_label.empty())
        return nullptr;
    for (const auto& e : kStepUpPolicy) {
        if (e.action_label == action_label)
            return &e;
    }
    return nullptr;
}

/// True when `method` is one of the verbs the table classifies.
[[nodiscard]] constexpr bool is_step_up_table_method(std::string_view method) {
    return method == "POST" || method == "PUT" || method == "DELETE" || method == "PATCH";
}

/// Which of the registered mutating routes in `routes` (method, pattern) have no row in the
/// table. Pure. `step_up_unclassified_registrations` (`step_up_gate.hpp`) feeds it the routes
/// `HttplibRouteSink` recorded, and `server.cpp` refuses to start on a non-empty result.
[[nodiscard]] inline std::vector<std::pair<std::string_view, std::string_view>>
step_up_unclassified_routes(
    const std::vector<std::pair<std::string_view, std::string_view>>& routes) {
    std::vector<std::pair<std::string_view, std::string_view>> missing;
    for (const auto& [method, pattern] : routes) {
        if (!is_step_up_table_method(method))
            continue;
        if (step_up_policy_for(method, pattern) == nullptr)
            missing.emplace_back(method, pattern);
    }
    return missing;
}

namespace step_up_detail {

[[nodiscard]] consteval std::size_t count_class(StepUpClass c) {
    std::size_t n = 0;
    for (const auto& e : kStepUpPolicy)
        n += (e.cls == c) ? 1 : 0;
    return n;
}

/// What one row must satisfy on its own.
[[nodiscard]] constexpr bool row_is_well_formed(const StepUpPolicyEntry& a) {
    if (!is_step_up_table_method(a.method) || a.pattern.empty())
        return false;
    if ((a.cls == StepUpClass::kExempt || a.cls == StepUpClass::kOwnGate) && a.reason.empty())
        return false;
    return !((a.cls == StepUpClass::kRequired || a.cls == StepUpClass::kFactorCredential) &&
             a.action_label.empty());
}

// COMPILE-TIME COST. MSVC budgets each constant evaluation (`/constexpr:steps`, default 100000)
// and Clang does too (`-fconstexpr-steps`, default 1048576), so one loop over the whole table with
// a pairwise duplicate scan inside it is the wrong shape: it was measured at ~1.9M GCC constexpr
// ops (`-fconstexpr-ops-limit`; GCC's unit is finer than either compiler's step, so this is a
// proxy, not a proof). The key checks therefore work from a hash index built in ONE linear pass,
// and the checks are separate `static_assert`s, each its own evaluation. The dominant constant
// evaluation is now the `kStepUpPolicy` table initializer itself (about 277k GCC ops under
// libstdc++, where `char_traits::length` is a per-character loop; measured with Clang 18: it
// needs `-fconstexpr-steps` >= 34,890 with libstdc++ and 9,636 with libc++, against a default of
// 1,048,576); each individual check is far below the table initializer. The hash only decides
// which rows are compared in full: a weak or colliding hash lengthens a probe run, it can never
// hide a duplicate or a missing key.

/// O(1) in the length of `s`: its size and three sampled characters.
[[nodiscard]] constexpr unsigned sample_hash(std::string_view s) {
    if (s.empty())
        return 0;
    const char* const d = s.data();
    const std::size_t n = s.size();
    unsigned h = static_cast<unsigned>(n);
    h = h * 131u + static_cast<unsigned char>(d[n / 4]);
    h = h * 131u + static_cast<unsigned char>(d[n / 2]);
    h = h * 131u + static_cast<unsigned char>(d[n - 1]);
    h ^= h >> 15;
    h *= 2246822519u;
    h ^= h >> 13;
    return h;
}

[[nodiscard]] constexpr unsigned key_hash(std::string_view method, std::string_view pattern) {
    return sample_hash(pattern) * 31u + static_cast<unsigned>(method.size()) +
           (method.empty() ? 0u : static_cast<unsigned char>(method.data()[0]));
}

/// Slots of the open-addressing index a consteval check builds over a table, keyed by `(method,
/// pattern)` or by name. Each slot holds a row number plus one (0 is empty); linear probing; never
/// more than a third full, so a probe run is short and always ends at an empty slot. The array is
/// always a LOCAL of the check that uses it: handed to another function it measured at twice the
/// cost, so each check below spells out its own probe loop.
inline constexpr std::size_t kKeySlots = 1024;

[[nodiscard]] consteval bool keys_are_unique() {
    unsigned short slot[kKeySlots] = {};
    for (std::size_t i = 0; i < kStepUpPolicyCount; ++i) {
        const auto& e = kStepUpPolicy[i];
        std::size_t h = key_hash(e.method, e.pattern) & (kKeySlots - 1);
        while (slot[h] != 0) {
            const auto& other = kStepUpPolicy[slot[h] - 1];
            if (other.method == e.method && other.pattern == e.pattern)
                return false; // duplicate key
            h = (h + 1) & (kKeySlots - 1);
        }
        slot[h] = static_cast<unsigned short>(i + 1);
    }
    return true;
}

/// The per-row checks for rows [Begin, End), each slice its own evaluation.
template <std::size_t Begin, std::size_t End>
[[nodiscard]] consteval bool rows_are_well_formed() {
    for (std::size_t i = Begin; i < End && i < kStepUpPolicyCount; ++i) {
        if (!row_is_well_formed(kStepUpPolicy[i]))
            return false;
    }
    return true;
}

} // namespace step_up_detail

static_assert(kStepUpPolicyCount * 3 <= step_up_detail::kKeySlots,
              "step_up_policy.hpp: the table outgrew its key index (more than a third full); "
              "raise kKeySlots (a power of two) and re-measure the cost of "
              "keys_are_unique with -fconstexpr-ops-limit");
static_assert(
    step_up_detail::rows_are_well_formed<0, 150>(),
    "step_up_policy.hpp: a row (0-149) has an unlisted verb, an empty pattern, a "
    "kExempt/kOwnGate row without a reason, or a kRequired/kFactorCredential row without an "
    "action label");
static_assert(step_up_detail::rows_are_well_formed<150, kStepUpPolicyCount>(),
              "step_up_policy.hpp: a row (150-end) has an unlisted verb, an empty pattern, a "
              "kExempt/kOwnGate row without a reason, or a kRequired/kFactorCredential row without "
              "an action label");
static_assert(step_up_detail::keys_are_unique(),
              "step_up_policy.hpp: duplicate (method, pattern) key");
static_assert(step_up_detail::count_class(StepUpClass::kPendingRuling) <= kPendingRulingMax,
              "step_up_policy.hpp: more kPendingRuling rows than kPendingRulingMax");
static_assert(step_up_detail::count_class(StepUpClass::kStrong) == 0,
              "no consumer evaluates kStrong rows yet");
static_assert(step_up_detail::count_class(StepUpClass::kFactorCredential) == 2,
              "kFactorCredential is closed to the two rows that issue or retire a second factor");
static_assert(step_up_detail::count_class(StepUpClass::kOwnGate) == 3,
              "kOwnGate is closed to the three elevation routes");

} // namespace yuzu::server
