#pragma once

/// @file exec_visible_facts.hpp
/// The store reads behind a session's `Execution:Execute` visible set (#1788). The DECISION is
/// `authz::compose_exec_visible` (authz_model.hpp) and the availability decision is
/// `decide_exec_visible_reads_available` (instruction_authority.hpp); this file only gathers the
/// facts they read, so the gathering is testable without a `ServerImpl`.
///
/// `ServerImpl::derive_exec_visible` and `ServerImpl::exec_visible_reads_available` are one-line
/// forwarders to these two functions. EXTEND these; do not gather the facts a second time at a
/// route or in a test.

#include "authz_model.hpp"

namespace yuzu {
class MetricsRegistry;
}
namespace yuzu::server {
class ManagementGroupStore;
class RbacStore;
class ScimStore;
class TagStore;
namespace auth {
class AuthManager;
struct Session;
} // namespace auth
} // namespace yuzu::server

namespace yuzu::server::authz {

/// The stores the facts are read from. Every pointer is non-owning and may be null.
struct ExecVisibleSources {
    const auth::AuthManager& auth_mgr;
    /// Null when SCIM is not enabled, exactly as the token-issuance gate is wired.
    const ScimStore* scim{nullptr};
    const RbacStore* rbac{nullptr};
    const ManagementGroupStore* mgmt{nullptr};
    const TagStore* tags{nullptr};
    /// Counts a degraded service-tag read. Null skips the count.
    yuzu::MetricsRegistry* metrics{nullptr};
};

/// The session's `Execution:Execute` visible set: `nullopt` is unfiltered, present-empty is none.
/// A failed read narrows to none, never to unfiltered. A service-scoped session's facts are its
/// service's tagged agents plus, for the account that minted the token, whether it is active and
/// the same RBAC facts an operator's session gives: the composer bounds the token by both.
///
/// `read_failed`, when given, says whether this answer rests on a read that failed: the reads of
/// THIS call, judged by `decide_exec_visible_reads_available`. The set is the same with or without
/// it. A caller that must not take a failed read for "sees no device" asks for it with the set it
/// uses, instead of probing first and gathering again.
[[nodiscard]] VisibleSet gather_exec_visible(const auth::Session& sess,
                                             const ExecVisibleSources& src,
                                             bool* read_failed = nullptr);

/// WP06 F4: whether the reads `gather_exec_visible` depends on for `sess` can be answered now.
/// `gather_exec_visible` narrows a failed read to "nothing visible" (fail closed); a caller that
/// must tell an outage from a definite "none" asks this first. It makes the same reads, not the
/// decision: for a service-scoped session the tag read and the minting account's state, then (as
/// for any session) the enforcement state (`rbac_enforcement_in_effect`), the global
/// Execution:Execute grant and the scoped visible set.
/// Residual: a read that degrades between this probe and `gather_exec_visible` still yields an
/// empty set, so the route then answers "outside your visible device scope".
[[nodiscard]] bool exec_visible_reads_available(const auth::Session& sess,
                                                const ExecVisibleSources& src);

} // namespace yuzu::server::authz
