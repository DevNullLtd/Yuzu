#pragma once

#include <optional>
#include <string>
#include <vector>

#include "agent_registry.hpp"
#include "gateway_route_store.hpp"

/// @file guardian_directory_route.hpp
/// HA WS-5 (#5685) - the route-directory decision behind the Guardian heartbeat reconcile's send
/// on a replica whose own session for the agent cannot deliver.
///
/// The reconcile flow only reaches its send for an agent this replica holds a session for. That
/// session can lack a delivery path of its own (`AgentRegistry::needs_directory_consult`: empty
/// `gateway_node` and no stream), which is the shape a session adopted from a gateway replay has
/// until its re-announced CONNECTED reaches THIS replica. `AgentRegistry::send_to` returns false
/// for it, so before this seam the push was silently undelivered. For exactly that shape this
/// reads the agent's durable route once and names the cluster that owns it.
///
/// This file also gates SESSION IDENTITY for every arm, the `not_needed` one and the no-store case
/// included: the flow builds a push for the session it started with, and the push is sent by agent
/// id to whatever session exists at send time, so the caller hands in that starting session id
/// (`expected_session_id`) and the first thing decided here is whether the registry still holds it
/// (this replica's registry only: `session_id_of` reads the local agent map, so on the `not_needed`
/// arm (direct-stream or gateway-attached) a re-registration served by another replica is not seen,
/// because this replica's own entry is unchanged until its disconnect or reap; on the directory arm
/// the row's session id sees it, once that replica's route row has landed).
///
/// Every refusal fails CLOSED, and each is a distinct, tested outcome:
///  - `unreadable`: the directory read degraded. Nothing may be sent; the caller aborts the
///    reconcile as degraded (an unreadable store is never read as "no route").
///  - `no_route`: the expected session id is empty, or the registry no longer holds it (checked
///    before anything else and again after the directory read), or no routable row, or a row
///    that does not describe the expected session (another session id, no session, an expired
///    lease, no cluster). Sending would queue the push for a superseded registration's cluster
///    while reporting success. The caller counts it `undelivered` and the reconcile is retried
///    (after a same-replica re-registration; on the directory arm, after a re-registration served
///    by another replica, the refusal repeats each slot until this replica's entry is dropped or
///    reaped).
///  - `routed`: the registry still holds the expected session, and the row is `routable` (DB
///    clock), names a cluster, and its `session_id` equals the expected session id.
///  - `not_needed`: the registry still holds the expected session and it can deliver (or no store
///    is wired): the caller sends through the registry exactly as before. A direct-connected agent
///    never has a route row.
///
/// What this does not close: a re-registration that lands after the final compare here and before
/// the registry's own lookup at send time. That gap is not covered by one lock, and its duration
/// has not been measured.
/// For a gateway agent no server-side compare can bind delivery to a session, because the send
/// queues `{agent_id, wire, cluster_id}` by agent id and `forward_gateway_pending` forwards by
/// agent id. An `AgentRegistry::send_to` overload taking an expected session id is the known next
/// step, for direct streams only.
///
/// Pure of side effects: it sends and counts nothing. It takes no registry lock across the
/// Postgres read (each registry call is its own short lock).
namespace yuzu::server {

struct GuardianDirectoryRoute {
    enum class Kind { not_needed, unreadable, no_route, routed };
    Kind kind{Kind::not_needed};
    std::string cluster_id; ///< set only for `routed`
};

[[nodiscard]] inline GuardianDirectoryRoute
resolve_guardian_directory_route(const detail::AgentRegistry& registry, GatewayRouteStore* store,
                                 const std::string& agent_id,
                                 const std::string& expected_session_id) {
    // The rules were built for the session the flow started with (its OS and the attributes the
    // scope checks read), and an equal generation is not repaired by a later heartbeat once a
    // push has been delivered. The flow compares before it calls `send_push`, but the dispatch
    // record is written synchronously inside `build_classified_command` after that compare (the
    // comment there states its Postgres bounds), so a re-registration can land in between. Refuse
    // here, before every other decision, if the registry no longer holds the expected session or
    // there is none to expect.
    if (expected_session_id.empty() || registry.session_id_of(agent_id) != expected_session_id)
        return {GuardianDirectoryRoute::Kind::no_route, {}};
    if (store == nullptr || !store->is_open() || !registry.needs_directory_consult(agent_id))
        return {GuardianDirectoryRoute::Kind::not_needed, {}};
    const std::vector<std::string> ids{agent_id};
    auto routes = store->lookup_routes(ids);
    if (!routes)
        return {GuardianDirectoryRoute::Kind::unreadable, {}};
    // The directory read is the slow step: compare again, so a re-registration during it cannot
    // let a row for the expected session be used for a newer one.
    if (registry.session_id_of(agent_id) != expected_session_id)
        return {GuardianDirectoryRoute::Kind::no_route, {}};
    for (const auto& rr : *routes) {
        if (rr.route.agent_id != agent_id || !rr.routable || !rr.route.cluster_id ||
            !rr.route.session_id || *rr.route.session_id != expected_session_id)
            continue;
        return {GuardianDirectoryRoute::Kind::routed, *rr.route.cluster_id};
    }
    return {GuardianDirectoryRoute::Kind::no_route, {}};
}

} // namespace yuzu::server
