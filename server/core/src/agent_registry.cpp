#include "agent_registry.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <map>
#include <string_view>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "custom_properties_store.hpp"
#include "dedup_fleet_tags.hpp" // agent command-dedup store fleet telemetry (#3663)
#include "dex_perf_rules.hpp"
#include "guardian_backend_fleet_tags.hpp" // yuzu.guardian_backend fleet rollup + device accessors (#2240)
#include "guardian_health_fleet_tags.hpp" // Guardian M1 health-stream fleet telemetry table (#2298 gate 3, item 6d)
#include "guardian_fix_fleet_tags.hpp" // Spark fix path count set (#10159)
#include "spark_file_verify_fleet_tags.hpp" // File verification count set (#7658)
#include "spark_registry_verify_fleet_tags.hpp" // Registry verification set with a MAX row (#7658)
#include "guardian_arm_fleet_tags.hpp" // Guardian arm-ledger fleet telemetry table (rung 9c PR-3)
#include "guardian_baseline_fleet_tags.hpp" // Guardian baseline-persistence fleet telemetry table (#5605)
#include "guardian_io_ceiling_fleet_tags.hpp" // Guardian io-ceiling fleet telemetry table (rung 9c PR-3)
#include "guardian_journal_fleet_tags.hpp" // Guardian journal fleet telemetry table (#2298 gate 3)
#include "network_perf_rules.hpp"
#include "on_behalf_guard.hpp" // onbehalf::sanitize_for_log
#include "plugin_meta_rules.hpp" // WP06 F31: ingest bounds for agent-reported plugin text
#include "plugin_init_failed_labels.hpp" // catalogue-bounded plugin label for yuzu_fleet_plugin_init_failed
#include "offline_endpoint_store.hpp" // HA WS-5 presence merge (ADR-2002 §7a)
#include "echo_corruption_audit.hpp" // #1567 tag keys + parse helpers
#include "echo_storage_offline_tag.hpp" // the Echo storage-offline tag -> fleet gauge
#include "spark_fleet_tags.hpp" // SparkEngine fleet telemetry keys + count parse (rung 1)
#include "result_set_store.hpp"
#include "device_token_store.hpp"
#include "service_scope_policy.hpp" // authz::is_service_tag_key — #3295
#include "tag_store.hpp"
#include "web_utils.hpp"

#include <yuzu/server/auth.hpp> // auth::kMaxAgentIdLength
#include <yuzu/log_token.hpp>

namespace yuzu::server::detail {

// Bring html_escape into scope for the HTML rendering methods.
using yuzu::server::html_escape;

// -- AgentRegistry ------------------------------------------------------------

AgentRegistry::AgentRegistry(EventBus& bus, yuzu::MetricsRegistry& metrics,
                             std::chrono::milliseconds write_sweep_interval)
    : bus_(bus), metrics_(metrics), write_watchdog_(write_sweep_interval) {
    // Described and seeded here so absent()-based alerting is meaningful
    // (docs/observability-conventions.md).
    metrics_.describe("yuzu_server_agent_stream_write_deadline_exceeded_total",
                      "Direct agent Subscribe streams cancelled because a command write was still "
                      "in flight at its write deadline",
                      "counter");
    (void)metrics_.counter("yuzu_server_agent_stream_write_deadline_exceeded_total");
}

void AgentRegistry::set_device_token_store(DeviceTokenStore* store) {
    // Take mu_ so a concurrent register_agent cannot observe a half-written
    // pointer. In practice this setter is called once during startup wiring,
    // but the lock costs nothing under that pattern and removes a footgun.
    std::lock_guard lock(mu_);
    device_token_store_ = store;
}

void AgentRegistry::set_register_agent_interleave_hook_for_test(std::function<void()> hook) {
    register_agent_interleave_hook_for_test_ = std::move(hook);
}

std::expected<std::shared_ptr<AgentSession>, std::string>
AgentRegistry::register_agent(const pb::AgentInfo& info) {
    auto session = std::make_shared<AgentSession>();
    session->agent_id = info.agent_id();
    session->hostname = info.hostname();
    session->os = info.platform().os();
    session->arch = info.platform().arch();
    session->agent_version = info.agent_version();
    // Every spdlog call in THIS function prints the claimed id (via safe_agent_id) and any
    // agent-supplied free text (tag key, hostname) or store error text neutralised (CWE-117; the
    // hostname takes the closed-set id fold, the tag key and store error text the key-token fold);
    // the gateway path reaches here without the direct path's token checks. Both callers read
    // the enrollment status first (get_pending_status) and return on error; AuthDB refuses any
    // id with a control byte or ',' there (agent_id_ok). The agent registry's other log lines
    // that print a session-table id (removal, rollback, session-timeout, sweep and
    // dispatch-routing lines), and the enrollment store's own agent-id log lines in auth_db.cpp
    // (the admin-denied warnings and the consumed, added-to-pending, approved, denied and
    // removed-from-queue lines) and the server's command-forward, asset-tag push and quarantine
    // dispatch-denied lines in server.cpp, print it as stored: it carries no control byte, but
    // space and '=' are not neutralised there, so those lines are not wrapped.
    const std::string safe_agent_id = ::yuzu::log_id_token(info.agent_id());
    // Ingest filter (#3295): validated and non-service, mirroring TagStore's
    // own sync_agent_tags gate (tag_store.cpp) so a service claim or an
    // oversized/malformed key never reaches scope-DSL evaluation via the
    // in-memory fallback below, regardless of TagStore sync outcome.
    for (const auto& [k, v] : info.scopable_tags()) {
        if (authz::is_service_tag_key(k)) {
            spdlog::info("AgentRegistry::register_agent({}): dropping self-reported "
                         "'service' tag from session scopable_tags (#3295)",
                         safe_agent_id);
            // Gate 6 hardening: the store-side purge (tag_store.cpp,
            // sync_agent_tags) has yuzu_server_tag_store_agent_service_purge_total;
            // this session-level drop is the ONLY signal for a gateway-proxied
            // agent (ProxyRegister never calls sync_agent_tags, so the store-side
            // counter never fires for that population).
            metrics_.counter("yuzu_server_agent_registry_service_tag_dropped_total")
                .increment();
            continue;
        }
        if (!TagStore::validate_key(k) || !TagStore::validate_value(v)) {
            spdlog::info("AgentRegistry::register_agent({}): dropping invalid scopable_tag "
                         "'{}' at ingest",
                         safe_agent_id, ::yuzu::log_key_token(k));
            continue;
        }
        session->scopable_tags[k] = v;
    }
    for (const auto& p : info.plugins()) {
        // One entry per plugin name, bounded in count and length: a repeated entry would
        // otherwise be one catalogue vote per copy, and an unbounded name list would grow
        // the session (review M3). The first entry for a name is the one kept.
        if (plugin_meta_rules::plugin_name_ok(p.name()) &&
            session->plugin_names.size() < plugin_meta_rules::kMaxPluginsPerAgent &&
            std::ranges::find(session->plugin_names, p.name()) == session->plugin_names.end())
            session->plugin_names.push_back(p.name());
        // WP06 F31: the PluginMeta copy (served to LLM clients as the plugin catalogue) is
        // bounded at ingest; an out-of-bound field is DROPPED and counted, never truncated.
        auto drop = [&](const char* field) {
            metrics_.counter("yuzu_server_agent_registry_plugin_meta_dropped_total",
                             {{"field", field}})
                .increment();
        };
        if (!plugin_meta_rules::plugin_name_ok(p.name())) {
            drop("name");
            continue;
        }
        if (session->plugin_meta.size() >= plugin_meta_rules::kMaxPluginsPerAgent) {
            drop("plugins");
            continue;
        }
        if (std::ranges::any_of(session->plugin_meta, [&](const PluginMeta& m) { return m.name == p.name(); })) {
            drop("duplicate");
            continue;
        }
        PluginMeta pm;
        pm.name = p.name();
        if (plugin_meta_rules::version_ok(p.version()))
            pm.version = p.version();
        else
            drop("version");
        if (plugin_meta_rules::description_ok(p.description()))
            pm.description = p.description();
        else
            drop("description");
        if (static_cast<std::size_t>(p.capabilities_size()) > plugin_meta_rules::kMaxActions)
            drop("actions");
        for (const auto& cap : p.capabilities()) {
            if (pm.actions.size() >= plugin_meta_rules::kMaxActions)
                break;
            if (plugin_meta_rules::action_name_ok(cap))
                pm.actions.push_back(cap);
            else
                drop("action");
        }
        session->plugin_meta.push_back(std::move(pm));
    }
    // An agent that reports the retired name `tar` and no `echo` is not an Echo agent: Echo
    // commands are refused for it and its `yuzu.plugin.tar.*` heartbeat tags (the corruption
    // signal) are not read. The fleet is meant to be one build, so say so rather than let it pass.
    session->retired_tar_only =
        std::ranges::find(session->plugin_names, "tar") != session->plugin_names.end() &&
        std::ranges::find(session->plugin_names, "echo") == session->plugin_names.end();
    if (session->retired_tar_only) {
        spdlog::warn("AgentRegistry::register_agent({}): inventory reports the retired plugin name "
                     "'tar' and no 'echo' - not an Echo agent; upgrade it to the current build",
                     safe_agent_id);
    }

    // Phase 1 (under mu_): snapshot the CURRENT session for this agent_id (not just whether one
    // exists) and the device-token store pointer. Only this read is guarded by mu_ (matches
    // set_device_token_store's "guarded by mu_" contract) — the revoke call itself, a blocking
    // Postgres round-trip, runs OFF the lock below. Holding the shared_ptr (not a bool) keeps
    // phase 2's identity compare ABA-safe: as long as this call holds a strong ref, no other
    // session can be allocated at the same address.
    std::shared_ptr<AgentSession> prior_session;
    DeviceTokenStore* store = nullptr;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(info.agent_id());
        if (it != agents_.end())
            prior_session = it->second;
        store = device_token_store_;
    }
    const bool prior_exists = (prior_session != nullptr);

    // W1.5 / #823, corrected by #3401: re-registration revokes any device tokens bound to this
    // agent_id BEFORE the new session is installed, so an attacker who briefly held this
    // identity (mTLS-disabled flow, #779) cannot keep replaying a token issued to the legitimate
    // agent. First-time registrations (no prior entry above) skip the revoke, preserving the
    // operator workflow of pre-issuing a token for an agent_id that has not registered yet.
    // `revoke_by_device` (not `revoke_by_principal` — #3401: REST issuance never writes the
    // agent_id into `principal_id`) is the sweep bound to the column `validate_token` actually
    // enforces the presenter against.
    //
    // Runs OFF `mu_` — precedent `sweep_revoked` below. The invariant #823 needs is "the revoke
    // commits before the new session is installed", which holds here regardless of lock
    // discipline (phase 2 below only runs after this call returns); holding `mu_` across the
    // call bought nothing (nothing else in this class reads `device_auth_tokens`) while
    // serializing every unrelated `register_agent` / `send_to` / `evaluate_scope` / `get_session`
    // caller behind this store's pool-acquire latency (up to kWriteTimeout=4s) plus a possible
    // additional FOR-UPDATE lock-wait (lock_timeout_ms, 10s default) if a concurrent
    // `validate_token` holds the row lock — the same acquire-vs-lock-wait distinction ADR-0052's
    // "Capacity note" documents for kValidateTimeout.
    //
    // Fails CLOSED (ADR-0012 §1, #3401 Gap 2): a genuine revoke failure REFUSES the registration
    // — no session installed, no management-group membership, no topology invalidation — rather
    // than installing a session the sweep could not clear stale tokens for. Both gRPC callers
    // (agent_service_impl.cpp, gateway_service_impl.cpp) must surface this as a retryable
    // grpc::Status, never `accepted=false` (the latter is the agent's PERMANENT give-up signal).
    if (prior_exists && store) {
        auto revoked = store->revoke_by_device(info.agent_id());
        if (!revoked) {
            spdlog::error("AgentRegistry::register_agent: device token revoke-by-device failed "
                          "for '{}', refusing registration: {}",
                          safe_agent_id, ::yuzu::log_key_token(revoked.error()));
            metrics_
                .counter("yuzu_agents_registration_refused_total",
                         {{"reason", "device_token_revoke_failed"}})
                .increment();
            return std::unexpected("device token revoke failed: " + revoked.error());
        }
    }

    // Test-only interleave seam (Gate 5 CH-1a): fires once, synchronously, in this exact window
    // — after the revoke, before phase 2 re-locks. A test callback that itself calls
    // register_agent again for the same agent_id deterministically exercises the supersede path
    // just below, without real threads. No-op (nullptr) in production.
    if (register_agent_interleave_hook_for_test_) {
        auto hook = std::move(register_agent_interleave_hook_for_test_);
        register_agent_interleave_hook_for_test_ = nullptr;
        hook();
    }

    // Phase 2 (under mu_): install the new session. Re-fetches the CURRENT entry rather than
    // reusing phase 1's snapshot, then compares it BY POINTER against that snapshot before
    // touching anything.
    //
    // Because the revoke above runs off mu_, a second register_agent call for this SAME
    // agent_id can run its own phase 1 + revoke + phase 2 to completion entirely within this
    // call's revoke window (e.g. its revoke hits an empty pool queue while this one waits behind
    // a FOR-UPDATE lock). Under the OLD single-locked implementation this could not happen —
    // holding mu_ across the whole call serialized both calls end to end, so install order always
    // matched arrival order. Splitting the lock restores that ordering explicitly here instead of
    // getting it for free: if the entry we see now is not the SAME object phase 1 saw, a newer
    // registration already won and installed — this call yields rather than overwrite it (its
    // own revoke already committed, so the #823 guarantee for its identity is satisfied
    // regardless; only the session install is skipped). An entry that has instead been REMOVED
    // (`it == end()` — e.g. the prior session's stream tore down independently) is NOT
    // "superseded": there is nothing live to protect, so this call installs normally.
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(info.agent_id());
        if (it != agents_.end() && it->second != prior_session) {
            spdlog::warn("AgentRegistry::register_agent: superseded by a concurrent "
                         "registration for '{}', not installing (this call's revoke already "
                         "committed)",
                         safe_agent_id);
            metrics_
                .counter("yuzu_agents_registration_refused_total",
                         {{"reason", "superseded_by_concurrent_registration"}})
                .increment();
            return std::unexpected("superseded by a concurrent registration for this agent_id");
        }
        if (it != agents_.end() && !it->second->session_id.empty())
            session_to_agent_.erase(it->second->session_id);
        // retired_tar_only_n_ follows agents_ at every insert, replace and erase (O(1) read). The
        // assignment comes first: a first registration allocates and can throw, and the counter
        // must not have moved for a session that was never installed.
        const bool was_tar = it != agents_.end() && it->second->retired_tar_only;
        agents_[info.agent_id()] = session;
        ++catalogue_gen_;
        if (was_tar)
            --retired_tar_only_n_;
        if (session->retired_tar_only)
            ++retired_tar_only_n_;
    }
    metrics_.counter("yuzu_agents_registered_total").increment();
    metrics_.gauge("yuzu_agents_connected").set(static_cast<double>(agent_count()));
    bus_.publish("agent-online", info.agent_id());
    // The hostname is agent-supplied and sits between two genuine `key=value` tokens, so it takes
    // the closed-set id fold (space, '=', ',' and every non-ASCII byte become '_'): a hostname such
    // as `x' plugins=0 id=victim '` cannot close the quote and add a same-line token.
    if (info.plugins_size() > 0 && session->plugin_names.empty()) {
        spdlog::warn("AgentRegistry::register_agent({}): reported {} plugin entries and none had a "
                     "valid name; its plugin inventory is treated as unknown",
                     safe_agent_id, info.plugins_size());
    }
    spdlog::info("Agent registered: id={}, hostname='{}', plugins={} (kept {})", safe_agent_id,
                 ::yuzu::log_id_token(info.hostname()), info.plugins_size(),
                 session->plugin_names.size());
    return session;
}

namespace {

/// Clears the connection fields of a stream that is gone. Caller holds `s.stream_mu`.
void clear_connection_fields(AgentSession& s) {
    s.stream = nullptr;
    s.server_context = nullptr;
    s.peer_cert_pem.clear(); // PR3 H-1: stream gone → nothing to sweep
    s.stream_identity_bound = false; // ADR-3011: a gone stream proved nothing
    // PLAN item 5: a stream that's gone has nothing live to route a
    // dispatch-tagged command through, gateway or not — clear the
    // advertised-capability set alongside the other connection-lifetime
    // fields so a later reconnect starts from a clean slate rather than
    // inheriting a prior connection's advertisement.
    s.gateway_wire_capabilities.clear();
}

} // namespace

std::shared_ptr<AgentSession>
AgentRegistry::set_stream(const std::string& agent_id, AgentCommandStream* stream,
                          grpc::ServerContext* context, const std::string& peer_cert_pem,
                          const std::string& session_id, bool identity_bound) {
    std::lock_guard lock(mu_);
    // The stream and the session id are published together, under this one mu_ hold. What can
    // throw runs before the stream pointer is stored, so a throw never leaves the session pointing
    // at the caller's stream.
    if (!session_id.empty())
        map_session_locked(session_id, agent_id);
    std::shared_ptr<AgentSession> session;
    if (auto it = agents_.find(agent_id); it != agents_.end()) {
        session = it->second;
        std::lock_guard slock(session->stream_mu);
        session->peer_cert_pem = peer_cert_pem; // PR3 H-1: for the revocation sweep
        session->stream = stream;
        session->stream_identity_bound = identity_bound; // ADR-3011: with the stream, one hold
        session->server_context = context;
        session->last_activity_epoch_ms.store(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count(),
            std::memory_order_relaxed);
    }
    return session;
}

void AgentRegistry::detach_stream(const std::shared_ptr<AgentSession>& session,
                                  const AgentCommandStream* stream) noexcept {
    if (!session)
        return;
    // Unpublish the stream first, so no later send can take it. This call leaves its context and
    // certificate published until no write is using the stream. A null `stream` matches nothing.
    bool mine = false;
    grpc::ServerContext* own_context = nullptr;
    {
        std::lock_guard slock(session->stream_mu);
        if (stream != nullptr && session->stream == stream) {
            mine = true;
            own_context = session->server_context;
            session->stream = nullptr;
            session->stream_identity_bound = false; // ADR-3011: unpublished with the stream
            session->gateway_wire_capabilities.clear();
        }
    }
    // A sender holds write_mu from before it reads the fields above until its write has returned,
    // so taking it here, whether or not they were still this stream's, waits out a write that is
    // using the stream. A lock failure terminates (noexcept) rather than let the caller's frame
    // end under such a write.
    std::lock_guard wlock(session->write_mu);
    if (!mine)
        return;
    std::lock_guard slock(session->stream_mu);
    // By identity: a stream attached during the wait has published its own context and
    // certificate, and those are left alone.
    if (session->stream == nullptr && session->server_context == own_context) {
        session->server_context = nullptr;
        session->peer_cert_pem.clear();
    }
}

void AgentRegistry::clear_stream(const std::string& agent_id) {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return;
        session = it->second;
    }
    {
        std::lock_guard slock(session->stream_mu);
        session->stream = nullptr;
        session->stream_identity_bound = false; // ADR-3011
        session->server_context = nullptr;
        session->peer_cert_pem.clear(); // PR3 H-1: stream gone → nothing to sweep
    }
}

void AgentRegistry::touch_activity(const std::string& agent_id) {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return;
        session = it->second;
    }
    session->last_activity_epoch_ms.store(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::steady_clock::now().time_since_epoch())
                                              .count(),
                                          std::memory_order_relaxed);
}

void AgentRegistry::reap_stale_sessions(std::chrono::seconds timeout) {
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now().time_since_epoch())
                      .count();
    auto timeout_ms = std::chrono::duration_cast<std::chrono::milliseconds>(timeout).count();

    // Collect shared_ptrs (not raw pointers) to keep sessions alive during TryCancel.
    std::vector<std::pair<std::string, std::shared_ptr<AgentSession>>> stale;
    {
        std::lock_guard lock(mu_);
        for (auto& [id, session] : agents_) {
            auto last = session->last_activity_epoch_ms.load(std::memory_order_relaxed);
            if ((now_ms - last) > timeout_ms) {
                stale.emplace_back(id, session);
            }
        }
    }

    for (auto& [id, session] : stale) {
        // A command write in flight is bounded by its own deadline (deliver): leave the session
        // to it. try_lock, so this thread never waits on a stream write.
        std::unique_lock wlock(session->write_mu, std::try_to_lock);
        if (!wlock.owns_lock())
            continue;
        // Acquire stream_mu and re-check context is still valid before cancelling.
        std::lock_guard slock(session->stream_mu);
        if (session->server_context) {
            spdlog::warn("Session timeout: cancelling Subscribe stream for agent {} "
                         "(no activity for >{}s)",
                         id, timeout.count());
            session->server_context->TryCancel();
        }
    }
}

std::vector<std::string>
AgentRegistry::sweep_revoked(const std::function<bool(const std::string&)>& is_revoked) {
    std::vector<std::string> cancelled;
    if (!is_revoked)
        return cancelled;

    // Snapshot every session (shared_ptrs keep them alive across the off-lock
    // revocation check + TryCancel, mirroring reap_stale_sessions).
    std::vector<std::shared_ptr<AgentSession>> sessions;
    {
        std::lock_guard lock(mu_);
        sessions.reserve(agents_.size());
        for (auto& [id, s] : agents_)
            sessions.push_back(s);
    }

    for (auto& session : sessions) {
        // Capture the presented leaf under the stream lock; skip sessions with no
        // live stream or no client cert (nothing to revoke).
        std::string pem;
        {
            std::lock_guard slock(session->stream_mu);
            if (!session->server_context || session->peer_cert_pem.empty())
                continue;
            pem = session->peer_cert_pem;
        }
        // Evaluate revocation OFF stream_mu — is_revoked() reads ca_store under its
        // own mutex, and holding a per-session lock across a cross-store query is
        // the lock-discipline footgun gov #1117 forbids.
        if (!is_revoked(pem))
            continue;
        // Re-acquire and re-verify the cert is unchanged before teardown, so a
        // reconnection that swapped in a fresh (non-revoked) leaf between capture
        // and now is not cancelled by mistake.
        std::lock_guard slock(session->stream_mu);
        if (session->server_context && session->peer_cert_pem == pem) {
            spdlog::warn("Revocation sweep: cancelling Subscribe stream for agent {} "
                         "(client cert revoked)",
                         session->agent_id);
            session->server_context->TryCancel();
            // Clear the stashed leaf so a subsequent tick does not re-detect and
            // re-cancel the SAME stream (and re-increment the counter / re-log)
            // during the window between TryCancel and the Subscribe handler
            // detaching its stream (detach_stream). One cancel + one metric
            // per revocation event. The handler-exit cleanup (or the stale-session
            // reaper, if the cancel is somehow not observed) still tears the
            // session down fully.
            session->peer_cert_pem.clear();
            metrics_
                .counter("yuzu_grpc_revoked_cert_total",
                         {{"event", "security"}, {"rpc", "stream_sweep"}})
                .increment();
            cancelled.push_back(session->agent_id);
        }
    }
    return cancelled;
}

void AgentRegistry::remove_agent(const std::string& agent_id) {
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it != agents_.end()) {
            // Clean up session_to_agent_ to prevent leak
            if (!it->second->session_id.empty()) {
                session_to_agent_.erase(it->second->session_id);
            }
            if (it->second->retired_tar_only)
                --retired_tar_only_n_;
            agents_.erase(it);
            ++catalogue_gen_;
        }
    }
    metrics_.gauge("yuzu_agents_connected").set(static_cast<double>(agent_count()));
    bus_.publish("agent-offline", agent_id);
    spdlog::info("Agent removed: id={}", agent_id);
}

bool AgentRegistry::remove_agent_if_session(const std::string& agent_id,
                                            const std::string& session_id) {
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end() || it->second->session_id != session_id) {
            // Session doesn't match — a newer connection has taken over; do nothing
            spdlog::debug("Cleanup skipped: session mismatch for agent {} (old={}, current={})",
                          agent_id, session_id,
                          it != agents_.end() ? it->second->session_id : "<gone>");
            return false;
        }
        session_to_agent_.erase(session_id);
        if (it->second->retired_tar_only)
            --retired_tar_only_n_;
        agents_.erase(it);
        ++catalogue_gen_;
    }
    metrics_.gauge("yuzu_agents_connected").set(static_cast<double>(agent_count()));
    bus_.publish("agent-offline", agent_id);
    spdlog::info("Agent removed: id={} (session={})", agent_id, session_id);
    return true;
}

void AgentRegistry::remove_agent_if_same(const std::string& agent_id,
                                         const std::shared_ptr<AgentSession>& installed) {
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end() || it->second != installed) {
            // Superseded (a concurrent register_agent already installed a different session) or
            // gone (already torn down some other way) — nothing of OURS to clean up; do not touch
            // whatever is (or isn't) there now.
            spdlog::debug("Rollback cleanup skipped: superseded/gone for agent {}", agent_id);
            return;
        }
        if (!it->second->session_id.empty())
            session_to_agent_.erase(it->second->session_id);
        if (it->second->retired_tar_only)
            --retired_tar_only_n_;
        agents_.erase(it);
        ++catalogue_gen_;
    }
    metrics_.gauge("yuzu_agents_connected").set(static_cast<double>(agent_count()));
    bus_.publish("agent-offline", agent_id);
    spdlog::info("Agent registration rolled back: id={}", agent_id);
}

void AgentRegistry::clear_stream_if_session(const std::string& agent_id,
                                            const std::string& session_id) {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end() || it->second->session_id != session_id)
            return;
        session = it->second;
    }
    std::lock_guard slock(session->stream_mu);
    clear_connection_fields(*session);
}

bool AgentRegistry::set_gateway_route(const std::string& agent_id, const std::string& session_id,
                                      const std::string& node,
                                      std::vector<std::string> capabilities,
                                      std::string stream_home_id,
                                      std::string cluster_id) {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end() || it->second->session_id != session_id)
            return false;
        session = it->second;
    }
    // M1 (review finding): `gateway_node` and `gateway_wire_capabilities` used
    // to be TWO setters, TWO lock domains — this one wrote `node` under `mu_`
    // only, while `send_to`/`send_to_all` read it under `stream_mu` (a data
    // race), and CONNECTED published the two fields in two separate calls (an
    // observable intermediate state: node present, capabilities not yet
    // replaced, which the gateway-capability gate could read as a false
    // deny). Both fields are published together, under the SAME lock
    // `send_to`/`send_to_all` already read them under, so there is exactly
    // one lock domain and no publish step in between for a reader to land in.
    // HA WS-4 #4324: `stream_home_id` joins the same atomic publish for the
    // same reason — folding it into a second lock acquisition would
    // reintroduce exactly the M1 hazard this comment describes, one field
    // later.
    std::lock_guard slock(session->stream_mu);
    session->gateway_node = node;
    // PLAN item 5: a full REPLACE, never a merge — a reconnect behind an
    // upgraded (or downgraded) gateway build must not keep stacking
    // capabilities a prior connection advertised but this one does not.
    session->gateway_wire_capabilities =
        std::unordered_set<std::string>(capabilities.begin(), capabilities.end());
    session->gateway_stream_home_id = std::move(stream_home_id);
    // HA WS-4 4.3: same atomic publish, same reason — see AgentSession::
    // cluster_id's comment.
    session->cluster_id = std::move(cluster_id);
    return true;
}

bool AgentRegistry::unpublish_gateway_route(const std::string& agent_id,
                                            const std::string& session_id) {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end() || it->second->session_id != session_id)
            return false;
        session = it->second;
    }
    // Same lock domain as set_gateway_route, for the same M1 reason: a
    // reader (send_to/send_to_all) must never observe a torn intermediate
    // state between clearing these four fields.
    std::lock_guard slock(session->stream_mu);
    session->gateway_node.clear();
    session->gateway_wire_capabilities.clear();
    session->gateway_stream_home_id.clear();
    session->cluster_id.clear();
    return true;
}

std::optional<std::string>
AgentRegistry::gateway_stream_home_id(const std::string& agent_id,
                                      const std::string& session_id) const {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end() || it->second->session_id != session_id)
            return std::nullopt;
        session = it->second;
    }
    std::lock_guard slock(session->stream_mu);
    return session->gateway_stream_home_id;
}

void AgentRegistry::clear_gateway_wire_capabilities(const std::string& agent_id) {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return;
        session = it->second;
    }
    std::lock_guard slock(session->stream_mu);
    session->gateway_wire_capabilities.clear();
}

bool AgentRegistry::gateway_has_wire_capability(const std::string& agent_id,
                                                std::string_view capability) const {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return false;
        session = it->second;
    }
    std::lock_guard slock(session->stream_mu);
    return session->gateway_wire_capabilities.contains(std::string(capability));
}

void AgentRegistry::sweep_and_publish_trusted_gateway_locked() {
    // Caller MUST hold trusted_gateway_mu_.
    const auto now = std::chrono::steady_clock::now();

    // Pass 1: drop anything past the TTL window.
    for (auto it = trusted_gateway_peer_ips_.begin(); it != trusted_gateway_peer_ips_.end();) {
        if (now - it->second > kTrustedGatewayTtl) {
            it = trusted_gateway_peer_ips_.erase(it);
        } else {
            ++it;
        }
    }

    // Pass 2: if at cap, evict the single oldest entry to make room.
    // We're called from `note_trusted_gateway_peer` BEFORE the insert,
    // so being AT the cap means the imminent insert would push over —
    // drop one now. Linear scan is fine: the map is bounded at
    // kTrustedGatewayCap, and this only runs on the (rare) insert path.
    if (trusted_gateway_peer_ips_.size() >= kTrustedGatewayCap) {
        auto oldest = trusted_gateway_peer_ips_.begin();
        for (auto it = std::next(oldest); it != trusted_gateway_peer_ips_.end(); ++it) {
            if (it->second < oldest->second) {
                oldest = it;
            }
        }
        if (oldest != trusted_gateway_peer_ips_.end()) {
            trusted_gateway_peer_ips_.erase(oldest);
        }
    }

    metrics_.gauge("yuzu_trusted_gateway_peer_set_size")
        .set(static_cast<double>(trusted_gateway_peer_ips_.size()));
}

void AgentRegistry::note_trusted_gateway_peer(std::string_view peer_ip) {
    // #826: defence-in-depth — never record an empty string. An empty
    // peer IP would later satisfy `is_trusted_gateway_peer("")` and
    // re-create the bypass we're trying to close.
    if (peer_ip.empty())
        return;
    std::lock_guard lock(trusted_gateway_mu_);

    // W1.3 R2 / UP-2: opportunistic sweep + cap enforcement BEFORE the
    // insert so a fresh entry never causes the map to exceed
    // kTrustedGatewayCap. Sweep also refreshes the published gauge,
    // which is important so an operator sees the set shrinking as TTL
    // expirations land — without the sweep, a quiet system would show
    // a stale max-size gauge until the next insert hit cap.
    sweep_and_publish_trusted_gateway_locked();

    // Insert OR refresh — repeat ProxyRegisters from the same gateway
    // update last_seen so an active gateway stays trusted indefinitely.
    trusted_gateway_peer_ips_[std::string(peer_ip)] = std::chrono::steady_clock::now();

    metrics_.gauge("yuzu_trusted_gateway_peer_set_size")
        .set(static_cast<double>(trusted_gateway_peer_ips_.size()));
}

bool AgentRegistry::is_trusted_gateway_peer(std::string_view peer_ip) const {
    // #826: empty is NEVER trusted. Without this guard a caller that
    // failed to extract the peer IP from the gRPC context would pass
    // an empty string and the check would pass spuriously.
    if (peer_ip.empty())
        return false;
    std::lock_guard lock(trusted_gateway_mu_);
    auto it = trusted_gateway_peer_ips_.find(std::string(peer_ip));
    if (it == trusted_gateway_peer_ips_.end())
        return false;
    // W1.3 R2 / UP-3: stale entries do not satisfy the trusted check.
    // We do not erase here (const method, would require shared→unique
    // upgrade); the next `note_trusted_gateway_peer` sweep evicts it.
    const auto age = std::chrono::steady_clock::now() - it->second;
    return age <= kTrustedGatewayTtl;
}

std::size_t AgentRegistry::trusted_gateway_peer_count() const {
    std::lock_guard lock(trusted_gateway_mu_);
    return trusted_gateway_peer_ips_.size();
}

void AgentRegistry::expire_trusted_gateway_for_test(std::chrono::seconds offset) {
    std::lock_guard lock(trusted_gateway_mu_);
    for (auto& [ip, last_seen] : trusted_gateway_peer_ips_) {
        last_seen -= offset;
    }
    metrics_.gauge("yuzu_trusted_gateway_peer_set_size")
        .set(static_cast<double>(trusted_gateway_peer_ips_.size()));
}

void AgentRegistry::age_plugin_cache_for_test(std::chrono::seconds by) {
    std::lock_guard lock(missing_plugin_mu_);
    for (auto& [_, e] : missing_plugin_cache_)
        e.at -= by;
}

void AgentRegistry::expire_presence_cache_for_test() {
    std::lock_guard lock(presence_cache_mu_);
    presence_cache_at_ -= kPresenceCacheTtl;
    std::lock_guard mlock(missing_plugin_mu_);
    for (auto& [_, e] : missing_plugin_cache_)
        e.at -= kPresenceCacheTtl;
}

namespace {

/// PLAN item 3 (belt-and-braces): the TYPE invariant (private
/// `ClassifiedCommand` constructor, `ServerImpl`-only friend) is what
/// actually stops a hand-built `pb::CommandRequest` from reaching either send
/// path — this is a SEPARATE, defensive runtime check that the tag a
/// `ClassifiedCommand` carries still decodes, counted apart from the
/// gateway-capability denial below so the two failure modes are
/// distinguishable on a dashboard. Shared by `send_to`/`send_to_all` so the
/// two cannot drift on what "malformed" means.
bool tag_is_valid(const pb::CommandRequest& cmd, yuzu::MetricsRegistry& metrics,
                  const std::string& agent_id) {
    if (yuzu::server::decode_dispatch_tag(cmd.dispatch_tag()))
        return true;
    metrics.counter("yuzu_server_dispatch_tag_invalid_total").increment();
    spdlog::error("send_to: ClassifiedCommand for agent {} carries an unparseable dispatch_tag "
                 "'{}' — refusing to send (defensive check)",
                 agent_id, cmd.dispatch_tag());
    return false;
}

/// PLAN item 5 (CC-03): true iff `session` is routed through a gateway that
/// has NOT proven — via its most recent CONNECTED advertisement — that it
/// forwards `CommandRequest.dispatch_tag` untouched. Every dispatch reaching
/// this point already carries a non-empty tag (only `ClassifiedCommand`
/// reaches `send_to`/`send_to_all`, and `build_classified_command` always
/// stamps one), so this check applies unconditionally on the gateway-routed
/// arm — never silently downgraded to "send anyway, tag be damned".
///
/// DECISION (CC-03, adversarial review): the `session.gateway_node.empty()`
/// early-return is DEFENSIVE, not the decision point, and is deliberately
/// left as an allow. Both callers only enter the gateway arm when
/// `gateway_node` is non-empty, so an empty node never reaches this check in
/// production — flipping it to deny would change nothing and would misstate
/// where the real hazard lives.
///
/// The real hazard is upstream and is a DELIVERY problem, not a gate-posture
/// one. `gateway_node` (and `gateway_wire_capabilities` with it) is written
/// only by `NotifyStreamStatus`'s CONNECTED arm, which the gateway delivers
/// as an Erlang `gen_server:cast` (`yuzu_gw_upstream.erl`) that is dropped
/// with no retry when the circuit is open or ≥10 notifies are in flight. A
/// proxied agent whose arming notification was dropped therefore sits with
/// `gateway_node == ""`, `send_to` takes the DIRECT-STREAM branch, and the
/// command is written into the gateway's proxy Subscribe stream and never
/// reaches the agent — the #1004 black-hole the `gateway_node`-first
/// ordering exists to prevent. Hardening this check cannot see that state,
/// because the state it would need to observe was never delivered.
///
/// What ships here instead: the two deny counters are PRE-REGISTERED at boot
/// (server.cpp's metrics seed block), so "the check ran and passed" (zero)
/// is distinguishable from "the check never ran" (absent) — which is exactly
/// the blind state a dropped arming message produces. Making the arming
/// delivery itself reliable or reconcilable is a gateway-side change with
/// its own wire implications and is deliberately NOT folded in here.
bool gateway_capability_missing(const AgentSession& session, yuzu::MetricsRegistry& metrics,
                                const std::string& agent_id) {
    if (session.gateway_node.empty())
        return false; // direct agent — no gateway hop to prove anything about.
    if (session.gateway_wire_capabilities.contains(
            std::string(kGatewayWireCapabilityDispatchTagV1)))
        return false;
    metrics
        .counter("yuzu_server_gateway_capability_denied_total",
                 {{"capability", std::string(kGatewayWireCapabilityDispatchTagV1)}})
        .increment();
    spdlog::warn("send_to: refusing to route a dispatch-tagged command to agent {} via gateway "
                 "node '{}' — gateway has not advertised '{}'",
                 agent_id, onbehalf::sanitize_for_log(session.gateway_node, 64),
                 kGatewayWireCapabilityDispatchTagV1);
    return true;
}

/// ADR-3011 D4: a secret-bearing command is never queued for a gateway, never sent through the HA
/// directory route and never written to a stream that did not prove the agent. Counted
/// (`yuzu_server_secret_delivery_refused_total{reason}`) and logged naming the agent and the
/// command id only, like `gateway_capability_missing` above, and tallied on the command
/// (`ClassifiedCommand::secret_refusals`) so the dispatch site writes one aggregate audit row
/// (docs/observability-conventions.md: a denied operation emits an audit event). A command with no
/// secrets is never refused here. `reason` is `gateway_route` or `unbound_stream`.
bool refuse_secret_route(const ClassifiedCommand& cmd, yuzu::MetricsRegistry& metrics,
                         const std::string& agent_id, std::string_view reason) {
    if (!carries_secrets(cmd.wire()))
        return false;
    metrics.counter("yuzu_server_secret_delivery_refused_total", {{"reason", std::string(reason)}})
        .increment();
    cmd.note_secret_refusal(); // the dispatch site audits ONE aggregate row from this tally
    spdlog::warn("send: refusing to deliver secret-bearing command {} to agent {} ({})",
                 ::yuzu::log_id_token(cmd.wire().command_id()), ::yuzu::log_id_token(agent_id),
                 reason);
    return true;
}

} // namespace

namespace {
/// True when `s` has no way to take a command on this replica: an empty gateway_node and no
/// Subscribe stream. Read under `stream_mu`, the documented guard of both fields, but only
/// TRY-locked: a held lock means the connection fields are being read or published, and the
/// session is then reported as HAVING a path rather than making the dispatch gate that asks
/// wait. `set_gateway_route` is one such holder while it publishes a placement; judging that
/// session deliverable only routes it through `send_to` (the pre-hp-1 behaviour). That is the
/// safe direction for security (the capability check runs on the `send_to` path), not for
/// delivery: a directory-only session probed in that instant can be reported not-sent where the
/// directory path would have queued it, and the next dispatch succeeds.
/// `deliver` (behind `send_to` and `send_to_all`) keeps its own inline `gateway_node`/`stream`
/// tests (it takes `stream_mu` blocking and acts on the result): a change to what counts as a
/// delivery path must update it too.
bool no_delivery_path(AgentSession& s) {
    std::unique_lock lk(s.stream_mu, std::try_to_lock);
    if (!lk.owns_lock())
        return false;
    return s.gateway_node.empty() && s.stream == nullptr;
}
} // namespace

bool AgentRegistry::send_to(const std::string& agent_id, const ClassifiedCommand& cmd) {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return false;
        // #5294: a per-OS kill-switch OFF row is enforced here, at send time,
        // so every local-session caller (including send_system_reserved) is
        // covered and a session registered after the dispatch-time snapshot
        // is still withheld. The set holds only validated windows|linux|darwin
        // literals, so an empty/unknown session OS never matches.
        if (cmd.kill_switched_os().contains(it->second->os))
            return false;
        session = it->second;
    }
    if (!tag_is_valid(cmd.wire(), metrics_, agent_id))
        return false;
    std::lock_guard wlock(session->write_mu);
    return deliver(*session, agent_id, cmd, stream_write_deadline(cmd.wire().ByteSizeLong()));
}

bool AgentRegistry::deliver(AgentSession& s, const std::string& agent_id,
                            const ClassifiedCommand& cmd, std::chrono::seconds deadline) {
    AgentCommandStream* stream = nullptr;
    grpc::ServerContext* context = nullptr;
    bool identity_bound = false;
    {
        std::lock_guard slock(s.stream_mu);
        // #1004: prefer the gateway-pending path when `gateway_node` is set.
        // The canonical fanout path for gateway-routed agents is
        // forward_gateway_pending() → ManagementService.SendCommand, not the
        // Subscribe stream — `--gateway-mode` relaxes peer validation so a
        // gateway may also hold a Subscribe stream as proxy, but that stream
        // is not the wire the gateway uses to deliver commands to its
        // connected agents. Checking gateway_node first prevents the silent
        // black-hole where the command is Write()-en into the gateway's
        // Subscribe stream and never reaches the agent.
        if (!s.gateway_node.empty()) {
            // ADR-3011 D4: the gateway terminates TLS and proxies the stream, so the server
            // cannot see the agent's certificate; and the vendored proto would drop the field.
            if (refuse_secret_route(cmd, metrics_, agent_id, "gateway_route"))
                return false;
            // PLAN item 5: DENY, counted and logged, never silently downgraded —
            // checked under stream_mu, which already guards
            // gateway_wire_capabilities (set/cleared under the same lock).
            if (gateway_capability_missing(s, metrics_, agent_id))
                return false;
            // HA WS-4 4.3: stamp the session's own cluster_id (published by
            // set_gateway_route under this same stream_mu) so
            // forward_gateway_pending dials the owning cluster instead of always
            // the single legacy stub. Empty -> nullopt, matching how
            // GatewayRouteStore::RoutableRoute already treats an empty/absent
            // cluster as non-routable.
            std::optional<std::string> cluster_id =
                s.cluster_id.empty() ? std::nullopt : std::make_optional(s.cluster_id);
            std::lock_guard glock(gw_pending_mu_);
            gw_pending_.push_back({agent_id, cmd.wire(), std::move(cluster_id)});
            return true;
        }
        stream = s.stream;
        context = s.server_context;
        // ADR-3011: read with the stream, in the same hold, so the flag judged is the flag of the
        // connection written to.
        identity_bound = s.stream_identity_bound;
    }
    if (!stream)
        return false;
    if (!identity_bound && refuse_secret_route(cmd, metrics_, agent_id, "unbound_stream"))
        return false; // before any Write: nothing reaches a stream that did not prove the agent
    // Governance F2: remember a protective command BEFORE the write (the answer can arrive
    // before Write returns), so its terminal answer takes the ingest gate's protective route.
    // Only the containment actions (`is_firewall_control_plugin`): a `__guard__.push_rules`
    // answer never reaches the ingest gate on this path (the Subscribe loop drops every
    // `__guard__` reply first), so its id would never be consumed and would only fill this
    // session's record (Gate 3 F6).
    const bool protective = yuzu::protective::is_firewall_control_plugin(cmd.wire().plugin(),
                                                                         cmd.wire().action()) &&
                            !cmd.wire().command_id().empty();
    if (protective) {
        std::lock_guard plock(s.protective_mu);
        if (s.protective_awaiting.size() >= kMaxProtectiveAwaiting)
            s.protective_awaiting.pop_front();
        s.protective_awaiting.push_back(cmd.wire().command_id());
    }
    // The write is bounded by cancelling the stream at the deadline, which ends a pending Write.
    // `context` is borrowed from the stream's handler, which cannot return while this thread holds
    // write_mu (detach_stream), and `guard` is destroyed before the caller releases it. A null
    // context cancels nothing: Subscribe refuses a call without one, so only a test attaches none.
    std::atomic<bool> cancelled{false}; // declared before `guard`: the callback writes it
    auto guard = write_watchdog_.register_transfer(
        [context, &cancelled] {
            cancelled = true;
            if (context)
                context->TryCancel();
        },
        std::chrono::steady_clock::now() + deadline);
    const bool ok = stream->Write(cmd.wire(), grpc::WriteOptions());
    // The watchdog runs a callback and erases a registration under one mutex, so after this the
    // cancel has either happened and set `cancelled`, or never will.
    guard.reset();
    if (protective && !ok) {
        std::lock_guard plock(s.protective_mu);
        if (const auto it = std::ranges::find(s.protective_awaiting, cmd.wire().command_id());
            it != s.protective_awaiting.end())
            s.protective_awaiting.erase(it);
    }
    // PRECEDENCE: the return value is `ok`, the write's own result, whatever the watchdog did.
    // `cancelled` says the watchdog cancelled the stream at the deadline; it drives the counter
    // and the warning. A write that returned true is never reported as not sent, and a counted
    // cancel is never read as proof that the command was not delivered.
    if (cancelled) {
        metrics_.counter("yuzu_server_agent_stream_write_deadline_exceeded_total").increment();
        spdlog::warn("Cancelled the Subscribe stream of agent {}: the write of command {} was "
                     "still in flight at its {} s deadline (command written: {})",
                     ::yuzu::log_id_token(agent_id), ::yuzu::log_id_token(cmd.wire().command_id()),
                     deadline.count(), ok);
    }
    return ok;
}

int AgentRegistry::send_to_all(const ClassifiedCommand& cmd) {
    std::vector<std::shared_ptr<AgentSession>> snapshot;
    {
        std::lock_guard lock(mu_);
        snapshot.reserve(agents_.size());
        for (auto& s : agents_ | std::views::values) {
            snapshot.push_back(s);
        }
    }
    if (!tag_is_valid(cmd.wire(), metrics_, "<broadcast>"))
        return 0;
    const auto deadline = stream_write_deadline(cmd.wire().ByteSizeLong());
    int count = 0;
    for (auto& s : snapshot) {
        // #5294: mirror send_to()'s send-time per-OS enforcement.
        if (cmd.kill_switched_os().contains(s->os))
            continue;
        // PLAN item 5: a recipient deliver() turns down (a gateway that never advertised the
        // capability, no stream, a write that returned false) is excluded from the count alone;
        // it is not an error for the rest of the broadcast.
        std::lock_guard wlock(s->write_mu);
        if (deliver(*s, s->agent_id, cmd, deadline))
            ++count;
    }
    return count;
}

bool AgentRegistry::send_via_directory(const std::string& agent_id, const ClassifiedCommand& cmd,
                                       const std::string& cluster_id) {
    // Same defensive belt-and-braces check `send_to`/`send_to_all` apply —
    // a session-less id has no session to have already validated anything.
    if (!tag_is_valid(cmd.wire(), metrics_, agent_id))
        return false;
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        if (auto it = agents_.find(agent_id); it != agents_.end())
            session = it->second;
    }
    if (!session) {
        // ADR-3011 D4: no local session means the directory route to another replica or a gateway.
        if (refuse_secret_route(cmd, metrics_, agent_id, "gateway_route"))
            return false;
        std::lock_guard glock(gw_pending_mu_);
        gw_pending_.push_back({agent_id, cmd.wire(), cluster_id});
        return true;
    }
    // #5685 hp-1: this path also serves an agent this replica holds a session for that could
    // not deliver when `prepare()` decided (`needs_directory_consult`). `send_to`'s send-time
    // per-OS kill-switch enforcement (#5294) would have run for it, so run it here against
    // the session's OS (an immutable identity field).
    if (cmd.kill_switched_os().contains(session->os))
        return false;
    // The decision is stale by now if its CONNECTED landed in between (the ordinary
    // Register-to-CONNECTED gap): the session then has a gateway_node and advertised
    // capabilities, so the capability check and cluster stamping live in `send_to`, which
    // must be the one path for a session that can deliver. Skipping them here would send a
    // dispatch-tagged command through a gateway that never advertised the tag. The check and the
    // queue push happen under ONE `stream_mu` hold (the lock order `deliver` uses: `stream_mu`
    // then `gw_pending_mu_`), so the placement cannot be published between them. A held lock
    // means the connection fields are being read or published: hand it to `send_to`, which waits
    // for the lock and judges what it then reads.
    std::unique_lock slock(session->stream_mu, std::try_to_lock);
    if (!slock.owns_lock() || !session->gateway_node.empty() || session->stream != nullptr) {
        if (slock.owns_lock())
            slock.unlock(); // send_to takes write_mu, then stream_mu
        return send_to(agent_id, cmd);
    }
    // ADR-3011 D4: a local session with no stream and no gateway has no path that proves the
    // agent; the queue below would hand the command to a gateway.
    if (refuse_secret_route(cmd, metrics_, agent_id, "gateway_route"))
        return false;
    std::lock_guard glock(gw_pending_mu_);
    gw_pending_.push_back({agent_id, cmd.wire(), cluster_id});
    return true;
}

bool AgentRegistry::take_protective_answer(const std::string& agent_id,
                                          const std::string& command_id) {
    if (command_id.empty())
        return false;
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        const auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return false;
        session = it->second;
    }
    std::lock_guard plock(session->protective_mu);
    const auto it = std::ranges::find(session->protective_awaiting, command_id);
    if (it == session->protective_awaiting.end())
        return false;
    session->protective_awaiting.erase(it);
    return true;
}

std::vector<AgentRegistry::GatewayPendingCmd> AgentRegistry::drain_gateway_pending() {
    std::lock_guard lock(gw_pending_mu_);
    auto result = std::move(gw_pending_);
    gw_pending_.clear();
    return result;
}

bool AgentRegistry::has_any() const {
    std::lock_guard lock(mu_);
    return !agents_.empty();
}

bool AgentRegistry::has_any_reachable() const {
    if (has_any())
        return true;
    // Local fleet looks empty — check presence before declaring genuinely
    // nothing reachable. live_presence() is the same short-TTL cache
    // all_ids()/evaluate_scope() already share, so this costs nothing beyond
    // has_any()'s own lock in the common (non-empty) case above, and at most
    // one cached-or-fresh presence read otherwise.
    //
    // #4981 PR-1 (Finding B5): a DEGRADED presence read is treated as
    // "reachable" (true), not "unreachable". Returning false here is what
    // fires command_routes.cpp's/server.cpp's pre-dispatch "no agent
    // connected" 503 BEFORE evaluate_scope() ever runs — a confusingly wrong
    // diagnosis for a presence-store outage. Letting the request proceed
    // means the ladder reaches evaluate_scope(), which produces the SPECIFIC
    // `Kind::PresenceDegraded` abort reason instead. With zero local agents
    // this function's answer makes no difference to whether a Broadcast
    // actually reaches anyone (it reaches nobody either way) — this change
    // only affects which error surfaces, never widens actual reach.
    auto presence = live_presence();
    return !presence || !presence->empty();
}

std::string AgentRegistry::display_name(const std::string& agent_id) const {
    std::lock_guard lock(mu_);
    auto it = agents_.find(agent_id);
    if (it != agents_.end() && !it->second->hostname.empty())
        return it->second->hostname;
    if (agent_id.size() > 12)
        return agent_id.substr(0, 12);
    return agent_id;
}

nlohmann::json AgentRegistry::to_json_obj() const {
    std::lock_guard lock(mu_);

    nlohmann::json arr = nlohmann::json::array();
    for (const auto& s : agents_ | std::views::values) {
        arr.push_back({{"agent_id", s->agent_id},
                       {"hostname", s->hostname},
                       {"os", s->os},
                       {"arch", s->arch},
                       {"agent_version", s->agent_version}});
    }
    return arr;
}

std::string AgentRegistry::to_json() const {
    return to_json_obj().dump();
}

const std::unordered_map<std::string, std::string>& AgentRegistry::action_descriptions() {
    static const std::unordered_map<std::string, std::string> m = {
        // example
        {"example.ping", "Returns a 'pong' response"},
        {"example.echo", "Echoes back the supplied message parameter"},
        {"example.secret_check", "Reports whether the secret named by the secret_ref parameter was delivered to this call, and its length; never the value (reference consumer of per-command secret delivery)"},
        // update_source_trust
        {"update_source_trust.sources",
         "Package and update-source trust posture, facts only: Linux apt sources (one-line and "
         "deb822; signed-by, trusted, and allow-insecure for one-line entries) and apt keyrings; "
         "read-only, no subprocess; "
         "other package families are not read, so an empty result on them is not evidence of no "
         "sources"},
        {"mgmt_posture.posture",
         "Management-plane posture, facts only: which plane controls the device (none/ad/ipa on "
         "Linux from sssd/ipa configuration as written), MDM enrolment on macOS; a refused read is "
         "reported as permission_denied, never as not-joined; read-only, one bounded argv on macOS"},
        {"shares.list",
         "Shares this host serves over SMB/NFS: name, path, ro/rw, anonymous access and a few "
         "flags, never ACLs or NFS client host lists; not the mapping/session observations echo "
         "mapdrive records; Linux reads the configuration as written (/etc/exports, "
         "/etc/exports.d and /etc/samba/smb.conf), Windows reads the live Server-service shares "
         "through NetShareEnum (name, path, kind and flags only), macOS reads the share points "
         "recorded by sharing -l -f json plus /etc/exports as written (not live smbd/nfsd "
         "state); read-only"},
        {"virtualization.host",
         "Virtualization facts: whether this device is a VM (guest), a Windows host running "
         "Hyper-V/VBS/WSL2 (host_with_hypervisor, not a guest), or bare metal; which hypervisor; "
         "and whether the agent itself runs in a container. CPUID, DMI/SMBIOS, sysctl, cgroup and "
         "container-marker reads only; a host-decision source (SMBIOS, CPUID, OS hint) that cannot "
         "be read reads unknown with a reason, never bare_metal; read-only, no subprocess"},
        {"virtualization.wsl",
         "WSL distributions for each local user profile (Windows only): account, distribution "
         "name, WSL version, state, default and flavor; per-user data, so it needs an "
         "administrator or an approval. Reads the loaded user hive, else mounts the profile's "
         "NTUSER.DAT offline (changes that hive's sequence number and hash); wsl2 is not a VM "
         "count; install paths, SIDs and user ids are never reported; read-only, no subprocess"},
        {"remote_access_audit.list",
         "SSH inbound-access audit as configured: sshd_config values (Include followed, Match not "
         "evaluated), per-account authorized_keys key fingerprints with option names, and whether "
         "sshd is enabled; never a key comment, option value or key-file path; Linux and macOS, "
         "Windows is planned; read-only, default-off, Forensics:Read single-target"},
        {"process_introspect.inspect",
         "Per-process introspection of one pid, one facet per request (resource_limits, "
         "sigmasks, caps, seccomp, oom, sched): numbers, masks and fixed tokens only, never "
         "file or memory contents, environment values or command-line arguments; Linux, macOS "
         "and Windows; on macOS sched reads only the nice value and a completed read "
         "answers CONSTRAINED (sched:nice_only; sched:malformed for a nice value outside -20 to "
         "20) while the other facets answer unsupported; on Windows sched reads only the "
         "priority class and the primary processor group's CPU list and a completed read "
         "answers CONSTRAINED (sched:class_and_affinity) while the other facets answer "
         "unsupported; the nice_only, class_and_affinity and unsupported answers "
         "are permanent, not a degraded read: do not retry or alert on them; read-only, "
         "default-off, Forensics:Read single-target (a non-admin also needs approval); pid from "
         "crossplatform.process.list; a degraded read is CONSTRAINED, never an empty OK; "
         "no_such_process* and pid_reused terminal, torn_read (Linux, Windows) retryable; "
         "permission_denied on macOS means a process of another account (a retry does not help "
         "unless the agent runs as root) and on Windows that the kernel refused the open"},
        {"files.search",
         "On-demand, resumable search of the local disks of one device under an absolute root, by "
         "leaf-name pattern: names, types, sizes, times and the extents of every matched file; "
         "matched files are opened, and a bounded header read happens only when a version or product "
         "filter is present; no file content is returned or hashed. One call is one slice: "
         "repeat with the cursor row until a slice answers without one, and read the coverage row "
         "(an empty result is never confusable with a partial or failed one); a busy answer has "
         "neither and does not end the search. The root is an absolute path, or on Windows a volume label "
         "such as /C:, or * alone for every local volume of the device, at most 64 (on Linux and macOS it plans as /, and a "
         "container's overlay root is searched when every layer it names is a local directory; "
         "a mount that is not searched has its own row, and snapshot (an APFS snapshot mounted away "
         "from the root, a past state of a volume the search already covers: to search it, name its mount "
         "point as the root) and volume_unreadable (a Windows volume that could not be queried: retry "
         "once it answers; a volume still blocked from an earlier attempt is skipped until it returns) are "
         "such rows; on Windows the listing "
         "and query of the volumes share one 10 second budget, and an overrun ends the slice with "
         "mount_table_unreadable: search a volume by naming it as the root). The product filter is a name pattern "
         "(* at most four times, and ?, ASCII case ignored) matched against the product name the file "
         "declares; a declared name over 256 bytes is a version_unreadable gap. "
         "Linux, macOS and "
         "Windows (fixed volumes only; the product filter is Windows only; folders are walked, except that a whole-volume search by an elevated agent of an "
         "NTFS volume, on a device with no seek penalty on a reported bus other than USB, FireWire, SD or MMC, reads "
         "the volume's NTFS file records: matches then come in record order, not path order, names are listed "
         "whatever the folders' access lists say only while SeBackupPrivilege is enabled on the agent's token, "
         "what cannot be named is only counted, in gaps_dropped, and the pattern is matched against the one "
         "name a file record carries, so a file is not found through another of its hard-link names and a "
         "complete answer, empty or not, does not list a file whose only matching name is a hard link other "
         "than its record's own name); "
         "read-only, on by default, AdminOrApproval; busy, device_busy (the device is under load: retry "
         "after a pause with the same cursor, or with the new one when the answer carries one), "
         "timed_out, rejected, no_progress retryable "
         "on the same cursor; source_changed (Windows: the same mounts, but the search now uses the other of the "
         "walk and the file records) is retryable too: repeat the previous cursor after a pause; bad_cursor, "
         "max_slices, mount_table_changed, ntfs_read_failed, bad_version, bad_product, filter_kinds, product_unsupported terminal; each slice "
         "is its own dispatch, and a non-admin on the supervised MCP tier needs ONE approval "
         "for the whole search (the first slice spends it, later slices that carry the cursor "
         "ride it for 24 hours, or until the approval's 7-day lifetime ends, whichever comes "
         "first)"},
        {"files.package_files",
         "Where the files of one installed package are, from the dpkg and rpm databases of one "
         "device: the package's instances, then the size, time and extents of each listed regular "
         "file; files are opened and never read and no file content is read or hashed; links are "
         "counted, never followed (the merged-usr alias, accepted by its link text, aside). One "
         "package name per call; Linux only, macOS and Windows answer unsupported. A cut answer "
         "names next_offset: repeat with offset and the answer's list digest (list_changed: restart "
         "at offset 0). Read the coverage row; each answer's verdict is its own. Read-only, on by "
         "default, "
         "AdminOrApproval, one approval per call; busy, device_busy, timed_out, rejected, internal_error, pkgdb:busy and any "
         "<source>:timeout, <source>:locked or <source>:changed_during_read are retryable"},
        // status
        {"status.version", "Agent version, build number, and git commit hash"},
        {"status.info", "Platform OS, architecture, and hostname"},
        {"status.health", "Uptime, current timestamp, and memory RSS"},
        {"status.plugins", "Installed plugins with version and description"},
        {"status.modules", "Loaded modules with version and status"},
        {"status.connection", "Server address, TLS status, debug and verbose settings"},
        {"status.switch", "Switch address, session ID, connected since, reconnect count"},
        {"status.config", "Full agent configuration dump"},
        // processes
        {"processes.list", "Enumerate all running processes (PID and name)"},
        {"processes.query", "Filter processes by case-insensitive name match"},
        {"processes.detail", "Running processes with owner, times, memory, I/O and state, one row "
                             "each, filtered by pid, name, user or minimum age"},
        {"processes.inspect",
         "Per-process introspection of one pid, one facet per request (resource_limits, "
         "sigmasks, caps, seccomp, oom, sched): numbers, masks and fixed tokens only, never "
         "file or memory contents, environment values or command-line arguments; Linux, macOS "
         "and Windows; on macOS sched reads only the nice value and a completed read "
         "answers CONSTRAINED (sched:nice_only; sched:malformed for a nice value outside -20 to "
         "20) while the other facets answer unsupported; on Windows sched reads only the "
         "priority class and the primary processor group's CPU list and a completed read "
         "answers CONSTRAINED (sched:class_and_affinity) while the other facets answer "
         "unsupported; the nice_only, class_and_affinity and unsupported answers "
         "are permanent, not a degraded read: do not retry or alert on them; read-only; "
         "pid from "
         "crossplatform.process.list; a degraded read is CONSTRAINED, never an empty OK; "
         "no_such_process* and pid_reused terminal, torn_read (Linux, Windows) retryable; "
         "permission_denied on macOS means a process of another account (a retry does not help "
         "unless the agent runs as root) and on Windows that the kernel refused the open"},
        {"processes.open_files", "Open descriptors of a process or of every process (kind, path, "
                                 "socket endpoints, SHA-256 of each file), filtered by pid, path, "
                                 "sha256 or kind"},
        // hardware
        {"hardware.manufacturer", "System manufacturer string"},
        {"hardware.model", "System model / product name"},
        {"hardware.bios", "BIOS/UEFI vendor, version, and release date"},
        {"hardware.processors", "Installed CPUs with model, cores, threads, clock speed"},
        {"hardware.memory", "Installed memory modules (DIMMs) with size and type"},
        {"hardware.disks", "Physical disk drives with size and media type"},
        {"hardware.drivers", "Installed device drivers with version, date, provider, class"},
        {"hardware.chassis", "Chassis type, serial and asset tag (read on Windows and Linux; macOS has no public source and answers one unsupported status row)"},
        {"hardware.baseboard", "Baseboard vendor, product and serial (read on Windows and Linux; macOS has no public source and answers one unsupported status row)"},
        {"hardware.swap", "Swap devices and page files with total and used size (read on Windows, Linux and macOS; the macOS total is the swap allocated at the time of the read)"},
        {"hardware.machine_id", "Fixed-label HMAC-SHA256 of the OS machine identifier, a stable pseudonym that is not secret from a holder of the raw id (read on Windows and Linux; macOS has no OS machine identifier beyond the hardware UUID and answers one unsupported status row)"},
        {"hardware.model_name", "Sold model name of the machine: SMBIOS system information on Windows and Linux (the product name; on a Lenovo machine the version field when it contains a letter and a space), the hw.model identifier on macOS"},
        // disk_actions
        {"disk_actions.smart", "Per-physical-drive health: model, transport, media type and, where the OS exposes it, wear indicators"},
        {"disk_actions.volumes", "Mapping between physical drives and the logical volumes they back, with mount points (block-device mounts only on Linux)"},
        {"disk_actions.partitions", "Partitions of each physical disk with size, type and mount points (read on Windows via WMI: Win32_DiskPartition view, no Microsoft Reserved partition, drive letters only, unmeasured on dynamic disks/BitLocker/Storage Spaces; read on macOS via diskutil: internal physical disks only; read on Linux from /proc/self/mountinfo and /sys/class/block, with the filesystem type as the partition type)"},
        {"disk_actions.topology", "LVM, md, multipath and APFS container layers above the physical disks (read on macOS: APFS containers on internal physical disks; read on Linux from sysfs, constrained: LVM, md and multipath layouts are not captured on real hardware; planned on Windows: one unsupported status row)"},
        // os_info
        {"os_info.os_name", "Full OS product name"},
        {"os_info.os_version", "OS version string"},
        {"os_info.os_build", "OS build identifier"},
        {"os_info.os_arch", "CPU architecture"},
        {"os_info.uptime", "System uptime in seconds and human-readable form"},
        {"os_info.os_display_version", "Release name the vendor shows for the OS (VERSION_ID, ProductVersion, DisplayVersion)"},
        {"os_info.timezone", "Operating system time zone name (IANA name on Linux and macOS, Windows zone key name on Windows)"},
        {"os_info.last_boot", "Time of the last boot as unix seconds; it moves only on a restart or when the system clock is stepped"},
        {"os_info.install_date", "Operating system install date as unix seconds (Windows InstallDate; the birth time of the root filesystem on Linux; when Setup Assistant last completed on macOS)"},
        // services
        {"services.list", "Installed services with name, status, and startup type"},
        {"services.running", "Only currently running services"},
        {"services.set_start_mode", "Change a service's startup type (automatic/manual/disabled)"},
        // users
        {"users.logged_on", "Currently logged-on users"},
        {"users.sessions", "Active interactive sessions"},
        {"users.local_users", "Enumerate local user accounts"},
        {"users.local_admins", "Members of the local Administrators group"},
        {"users.group_members", "Members of a specified local group"},
        {"users.primary_user", "Primary user (most frequent login)"},
        {"users.session_history", "Historical login/logout session records"},
        // tags
        {"tags.set", "Set a tag key-value pair"},
        {"tags.get", "Get a tag value by key"},
        {"tags.get_all", "Get all tags"},
        {"tags.delete", "Delete a tag by key"},
        {"tags.check", "Check if a tag key exists"},
        {"tags.clear", "Clear all tags"},
        {"tags.count", "Count total tags"},
        // registry
        {"registry.get_value", "Read a Windows registry value"},
        {"registry.set_value", "Write a Windows registry value"},
        {"registry.delete_value", "Delete a Windows registry value"},
        {"registry.delete_key", "Delete a Windows registry key"},
        {"registry.key_exists", "Check if a registry key exists"},
        {"registry.enumerate_keys", "List subkeys under a registry key"},
        {"registry.enumerate_values", "List values in a registry key"},
        {"registry.get_user_value", "Get a registry value from a specific user's hive (by username or SID)"},
        {"registry.list_profiles", "List local user profiles (SID, name, path, hive-load state)"},
        // rdp_control
        {"rdp_control.set_state",
         "Enable or disable Remote Desktop (registry + firewall group + TermService)"},
        {"rdp_control.status",
         "Remote Desktop posture: registry, firewall group, service, derived rdp on/off"},
        // files (the actions on one path)
        {"files.exists", "Check if a path exists, report type and size"},
        {"files.list_dir", "List directory contents (max 1000 entries)"},
        {"files.file_hash", "Compute the SHA-256 hash of a file"},
        {"files.create_temp", "Create a secure temporary file (owner-only permissions)"},
        {"files.create_temp_dir", "Create a secure temporary directory (owner-only permissions)"},
        // content_dist
        {"content_dist.stage", "Download a file to staging directory with hash verification"},
        {"content_dist.execute_staged", "Execute a previously staged file"},
        {"content_dist.list_staged", "List files in the staging directory"},
        {"content_dist.cleanup", "Remove staged files older than N hours"},
        // script_exec
        {"script_exec.exec", "Execute a command with arguments (no shell interpretation)"},
        {"script_exec.powershell", "Run a PowerShell script (Windows only)"},
        {"script_exec.bash", "Run a bash script (Linux/macOS only)"},
        // windows_updates
        {"windows_updates.installed", "List recently installed updates or packages"},
        {"windows_updates.missing", "List available updates or packages not yet installed"},
        // agent_logging
        {"agent_logging.get_log", "Return the last N lines of the agent log file"},
        {"agent_logging.get_key_files",
         "List important agent files with sizes and modification times"},
        // installed_apps
        {"installed_apps.list", "List all installed applications"},
        {"installed_apps.query", "Search for an application by name (partial match)"},
        // network_config
        {"network_config.adapters", "Network adapters with MAC, speed, and status"},
        {"network_config.ip_addresses", "Assigned IP addresses with subnet and gateway"},
        {"network_config.dns_servers", "Configured DNS servers per adapter"},
        {"network_config.proxy", "System proxy configuration"},
        // network_actions
        {"network_actions.flush_dns", "Flush the DNS resolver cache"},
        {"network_actions.ping", "Ping a host (params: host, count)"},
        // netstat
        {"netstat.netstat_list",
         "Active TCP/UDP connections and listening sockets with owning PID"},
        {"netstat.attribution",
         "Active TCP/UDP connections and listening sockets with owning process name and path "
         "(folds the retired sockwho plugin in, #3403)"},
        // netprobe
        {"netprobe.icmp", "ICMP round-trip time, jitter, and loss to targets"},
        {"netprobe.tcp", "TCP connect-time RTT, jitter, and loss to targets (default port 443)"},
        {"netprobe.dns", "DNS resolution timing per name"},
        // device_identity
        {"device_identity.device_name", "Machine hostname"},
        {"device_identity.domain", "DNS/AD domain and join status"},
        {"device_identity.ou", "Active Directory organizational unit path"},
        {"device_identity.site", "Active Directory site (Windows)"},
        // discovery
        {"discovery.scan_subnet", "ARP scan + ping sweep of a subnet to find live hosts"},
        // firewall
        {"firewall.state", "Firewall state per profile/backend"},
        {"firewall.rules", "List firewall rules (summary)"},
        {"firewall.quarantine", "Isolate device from network, allowing the management server and listed exceptions"},
        {"firewall.release", "Remove the quarantine firewall rules and restore network access"},
        {"firewall.quarantine_status", "Check whether quarantine rules are currently in force"},
        {"firewall.quarantine_allow", "Add or remove exceptions on an active quarantine allow-list"},
        // certificates
        {"certificates.delete", "Delete the one certificate a discover row names by its occurrence id (the occ_id column), found again in the same call, from a system store, a keychain or a trust directory file that holds that certificate alone"},
        {"certificates.discover", "Discover every certificate in the OS stores of a device, with every decoded data point"},
        {"certificates.protocols", "Report the protocols a device is configured to speak and the certificate each service is configured to present"},
        {"certificates.scan", "Scan the likely locations of a device for certificate files and keystores (PEM, DER, PKCS#7, PKCS#12, JKS, JCEKS, BKS, NSS cert9) and report the certificates in them; tries keystore passwords in this order in a machine directory: the secret named by keystore_secret_ref when one is delivered, then none, empty and the Java default, and in a user directory (a home wherever it sits, a service account's included) only none, empty and the Java default; an /etc/passwd that is not read in full leaves no machine directory; per-user profiles of Windows and macOS are not read; NSS cert8, BCFKS, IBM KDB, BouncyCastle UBER and Windows SST are reported unsupported"},
        {"certificates.walk", "Walk the local disks of a device for certificate files and keystores after the likely locations (discover's stores, then scan's places, then every local mount or fixed drive), under approval; network and pseudo filesystems are not walked; Windows profile directories and macOS ones under /Users/<name>, /private/var/root or /Volumes/<volume> are not read, a macOS home kept elsewhere is; tries keystore passwords none, empty and changeit only; a cursor resumes it"},
        // event_logs
        {"event_logs.errors", "Recent error events from a specified log"},
        {"event_logs.query", "Search events by keyword"},
        // wmi
        {"wmi.query", "Run a WQL SELECT query"},
        {"wmi.get_instance", "Get all properties of a WMI class instance"},
        // bitlocker
        {"bitlocker.state", "BitLocker / LUKS / FileVault status per volume"},
        // antivirus
        {"antivirus.products", "List installed antivirus products"},
        {"antivirus.status", "Detailed antivirus status (Windows Defender / macOS XProtect)"},
        {"antivirus.av_exclusions",
         "Windows Defender exclusion lists (paths/processes/extensions)"},
        // http_client
        {"http_client.download", "Download a file from URL with optional hash verification"},
        {"http_client.get", "HTTP GET a URL, return status and body"},
        {"http_client.head", "HTTP HEAD a URL, return status and headers"},
        // chargen
        {"chargen.chargen_start", "Begin generating rotating ASCII character lines (RFC 864)"},
        {"chargen.chargen_stop", "Stop all running chargen sessions"},
        // ioc
        {"ioc.check", "Check indicators of compromise against local endpoint state"},
        // agent_actions
        {"agent_actions.set_log_level", "Change the spdlog log level at runtime"},
        {"agent_actions.info", "Return agent runtime info from config context"},
        // software_actions
        {"software_actions.list_upgradable", "List packages/apps that can be upgraded (read-only)"},
        {"software_actions.installed_count", "Quick count of installed packages or apps"},
        // network_diag
        {"network_diag.listening", "List listening TCP ports"},
        {"network_diag.connections", "List established TCP connections"},
        // browser_policy
        {"browser_policy.policies",
         "List enterprise-managed Chrome/Chromium/Edge browser policies (Linux JSON policy "
         "files; Windows and macOS legs planned)"},
        // msi_packages
        {"msi_packages.list", "List installed packages (Windows MSI / macOS pkgutil receipts)"},
        {"msi_packages.product_codes",
         "Compact list of installed package identifiers (Windows MSI GUIDs / macOS pkgutil "
         "reverse-domain IDs)"},
        {"msi_packages.list_inventory",
         "Machine-context Windows Installer products (product code, name, version, publisher) for "
         "the daily installed-software inventory; per-user MSI products are never listed; macOS "
         "and Linux report unsupported"},
        {"msi_packages.installer_records",
         "Per-product Windows Installer records: the registry's InstallProperties values and the "
         "cached package's own Property rows (product code, version, manufacturer, upgrade code); "
         "paths under a user profile are withheld; Windows only, read-only, nothing is executed; "
         "macOS and Linux report unsupported"},
        // windows_optional_features
        {"windows_optional_features.list", "List Windows optional OS features with enabled/disabled/pending state (DISM)"},
        {"windows_optional_features.info", "Describe one Windows optional feature: display name, state, restart requirement (DISM)"},
        // app_control
        {"app_control.wdac_policy", "Report the configured WDAC (Code Integrity) application-control policy posture (Windows, read-only)"},
        {"app_control.applocker_policy", "Report AppLocker rule-collection enforcement mode and rule count (Windows, read-only)"},
        // platform_security
        {"platform_security.secure_boot", "Report Secure Boot and setup-mode state (efivars on Linux, SecureBoot registry state on Windows; unsupported on macOS)"},
        {"platform_security.code_integrity", "Report code-signing enforcement posture (Linux LSM and lockdown, macOS Gatekeeper and SIP, Windows CI policy and Device Guard)"},
        // local_security_policy
        {"local_security_policy.password_policy", "Report local password policy posture: length, age, complexity, history (login.defs/pwquality/pam, pwpolicy, secedit; read-only)"},
        {"local_security_policy.lockout_policy", "Report local account lockout policy posture: threshold, window, duration (faillock/pam, pwpolicy, secedit; read-only)"},
        {"local_security_policy.audit_policy", "Report local audit policy posture: auditd rule counts, audit_control flags, secedit legacy audit categories (read-only)"},
        {"local_security_policy.sudoers", "Report sudoers content: per-entry user, run-as, NOPASSWD tag and command allowlist from /etc/sudoers and /etc/sudoers.d (Linux and macOS, read-only; unsupported on Windows)"},
        // privacy_permissions
        {"privacy_permissions.permissions", "Report per-app sensitive-permission grants: camera, microphone, location, full-disk-access equivalents (read-only)"},
        // system_hardening
        {"system_hardening.posture", "Report exploit-mitigation and kernel-hardening posture per allowlisted key (value, absent or unreadable)"},
        {"system_hardening.trace_sessions", "List Windows ETW trace sessions: allowlisted session names with logger mode and loss counters, plus counts of all other sessions (Windows only, read-only)"},
        // sccm
        // peripherals
        {"peripherals.usb", "List attached USB devices (vendor/product ids, class, names, serial, hub flag)"},
        {"peripherals.pci", "List PCI devices (vendor/device/class codes, driver)"},
        {"peripherals.thunderbolt", "List Thunderbolt/USB4 controllers and attached devices"},
        // san_inventory
        {"san_inventory.fc_hba", "Fibre Channel adapters with port and node WWN (planned on every OS; one unsupported status row)"},
        {"san_inventory.iscsi", "iSCSI sessions with initiator name, target and portal (planned on every OS; one unsupported status row)"},
        // imprint
        {"imprint.configure", "Read or set Imprint's local switch and byte budget (the retained file identity index on this device)"},
        {"imprint.status", "Report the state of this device's retained file identity index: indexing state, store size, why the baseline is not indexing, excluded directories no walk has reached, and per-volume coverage (answered from the store; starts no walk)"},
        {"imprint.find", "Find the files this device's retained index holds under each SHA-256 digest asked for, with the coverage the answer rests on (read from the stored index; starts no walk)"},
        // pkg_inventory
        {"pkg_inventory.managers",
         "List package managers present on the host with manager-level config facts "
         "(macOS Homebrew prefixes; Linux dpkg/apt/rpm/dnf/pacman/apk/snap/flatpak presence "
         "with apt/snap/flatpak counts; Windows Chocolatey lib presence and winget presence "
         "from the Appx roster; read-only, no subprocess)"},
        {"pkg_inventory.packages",
         "List macOS Homebrew formulae and casks and Windows Chocolatey packages by name, "
         "version and kind (Linux unsupported by design; installed_apps owns the roster)"},
        {"pkg_inventory.store_packages",
         "List installed snaps and flatpak apps/runtimes from the system store (Linux) and "
         "the Windows Appx/MSIX all-user roster (read-only, no subprocess; macOS unsupported "
         "by design)"},
        {"sccm.client_version", "Check if SCCM client is installed and report version"},
        {"sccm.site", "Get SCCM site assignment info"},
        // firmware_posture
        {"firmware_posture.firmware", "Report BIOS/firmware vendor, version, release date and update-pending posture"},
        // components
        {"components.java",
         "List Java archives (.jar/.war/.ear) and the libraries nested one level inside them "
         "under the machine-wide application roots, or under the one directory the optional root "
         "parameter names, with name, version, version source, path, size and anchor application "
         "(Linux, macOS and Windows; read-only, no subprocess)"},
        {"components.native",
         "List versioned shared libraries (ELF .so on Linux, Mach-O .dylib on macOS, PE .dll "
         "on Windows) shipped inside applications under the machine-wide application roots or the "
         "optional root parameter's directory, with name, version, version source, path, size and anchor application, at most "
         "5,000 rows (Linux, macOS and Windows; read-only, no subprocess; package-owned trees "
         "are not read; on by default; the kill switch with action=native switches it off)"},
        {"components.python",
         "List installed Python distributions (the METADATA, PKG-INFO or .egg-info file of each) "
         "under the machine-wide Python roots or the optional root parameter's directory, with name, version, version source, path, size "
         "and anchor application, at most 20,000 rows (Linux and macOS; Windows planned; "
         "read-only, no subprocess, nothing is run; per-user installs are read only through the "
         "root parameter; enabled by default)"},
        {"components.node",
         "List installed Node packages (the package.json of each package under a node_modules "
         "directory) under the machine-wide Node roots or the optional root parameter's directory, with name, version, version source, "
         "path, size and anchor application, at most 20,000 rows (Linux and macOS; Windows "
         "planned; read-only, no subprocess, nothing is run; per-user installs are read only "
         "through the root parameter; enabled by default)"},
        {"components.sweep",
         "One bounded walk for all component kinds (Java archives, Python distributions, Node "
         "packages, native libraries), for the agent's daily software sync; the server refuses "
         "an operator dispatch (read-only, no subprocess, machine roots only, no root parameter)"},
        // runtimes
        {"runtimes.dotnet",
         "List installed .NET (Core/5+) shared frameworks and SDKs by flavour, version and "
         "install path (Windows registry, macOS and Linux standard-root directory walks; "
         "no subprocess)"},
        {"runtimes.jvm",
         "List installed JVMs by image type, version, home and vendor from each home's "
         "release file (Windows registry, macOS JavaVirtualMachines and Linux standard "
         "roots; no subprocess)"},
        {"runtimes.python",
         "List installed Python interpreters by flavour, version, install path and vendor "
         "(Windows PEP 514 registry keys, macOS python.org framework, Linux python3.<minor> "
         "files with major.minor only; standard roots only, no subprocess)"},
        // middleware
        {"middleware.ibm_mq",
         "List installed IBM MQ installations by version and install path from installer metadata "
         "(Linux: mqinst.ini + swidtag names; Windows: registry Installation subkeys; no "
         "subprocess; macOS planned)"},
        // storage
        {"storage.set", "Store a key-value pair in persistent storage"},
        {"storage.get", "Retrieve a value by key from persistent storage"},
        {"storage.delete", "Delete a key from persistent storage"},
        {"storage.list", "List keys matching a prefix"},
        {"storage.clear", "Delete all keys for this plugin"},
        // interaction
        {"interaction.notify", "Show a desktop notification/toast message"},
        {"interaction.message_box", "Show a modal message dialog, return button clicked"},
        {"interaction.input", "Show a text input dialog, return entered text"},
        {"interaction.survey", "Show a multi-question survey form, collect responses"},
        {"interaction.set_dnd", "Enable or disable Do Not Disturb mode"},
        {"interaction.survey_result",
         "Read the answers collected for a survey sent with an answer window, by stream id or by the survey's command id"},
        {"interaction.survey_cancel",
         "Withdraw a pending survey: close its forms and stop asking, keeping the answers already collected"},
        // asset_tags
        {"asset_tags.sync", "Push current structured tags from server; detect changes"},
        {"asset_tags.status", "Report locally cached tags and sync metadata"},
        {"asset_tags.get", "Get a specific structured tag value by category key"},
        {"asset_tags.changes", "Report the change log (what changed and when)"},
        // procfetch
        {"procfetch.procfetch_fetch", "Enumerate processes with PID, name, path, and SHA-1 hash"},
        // wol
        {"wol.wake", "Send a Wake-on-LAN magic packet to a MAC address"},
        {"wol.check", "Ping a host to verify it responded to WoL wake"},
        // vuln_scan
        {"vuln_scan.scan", "Full vulnerability scan (CVE + configuration checks)"},
        {"vuln_scan.cve_scan", "CVE-only: match installed software against known CVEs"},
        {"vuln_scan.config_scan", "Configuration and compliance checks only"},
        {"vuln_scan.summary", "Quick severity counts from a full vulnerability scan"},
        // wifi
        {"wifi.list_networks", "Scan for visible WiFi networks (SSID, signal, security)"},
        {"wifi.connected", "Currently connected WiFi network info"},
        // diagnostics
        {"diagnostics.log_level", "Read current agent log level from config"},
        {"diagnostics.certificates", "List TLS certificate paths and whether they exist"},
        {"diagnostics.connection_info",
         "Server address, TLS, session, channel state, latency, uptime"},
        // echo
        {"echo.status", "Current Echo collection status, event counts, and DB size"},
        {"echo.query", "Query recorded timeline events by type and time range"},
        {"echo.snapshot", "Trigger an immediate full-state snapshot"},
        {"echo.export", "Export timeline events as structured data"},
        {"echo.configure", "Update Echo collection intervals and retention settings"},
        {"echo.collect_fast", "Run fast collectors (processes + network connections)"},
        {"echo.collect_slow", "Run slow collectors (services + users)"},
        {"echo.collect_perf", "Record one device performance sample (CPU/memory/disk/network)"},
        {"echo.collect_software",
         "Scan installed software and record install/uninstall/upgrade events"},
    };
    return m;
}

namespace {
/// Caps on what ONE report and the served catalogue may carry (a flood otherwise grows it).
constexpr std::size_t kMaxServedPlugins = 512;

/// WP06 F31: one catalogue entry per plugin NAME, built from what the fleet reports but only from
/// what the server's own capability catalogue recognises, so an endpoint can neither invent a
/// plugin or an action nor steer the entry:
///   - `known(plugin, action)` is the filter (the capability catalogue, `classify`). An action it
///     rejects is dropped; a plugin with no recognised action is omitted. Unset = nothing served
///     (fail closed).
///   - entries are chosen by agent COUNT per identical filtered action set; ties go to the larger
///     set (every member is catalogue-known, so extra reported names add nothing), then the
///     lexicographically smallest set - neither is steerable beyond reporting a subset of genuine
///     names;
///   - the served version is the version most agents with the chosen set report; on a tie it is
///     EMPTY rather than picked (one agent reporting `0` must not win a 1-vs-1 tie).
/// Agent-reported description text is never read here.
template <class Agents>
std::vector<PluginMeta>
select_catalog_entries(const Agents& agents, const AgentRegistry::CatalogueFilterFn& known) {
    std::vector<PluginMeta> out;
    if (!known)
        return out;
    struct Cand {
        std::vector<std::string> actions;
        std::size_t count{0};
        std::map<std::string, std::size_t> versions;
    };
    std::map<std::string, std::map<std::string, Cand>> by_name; // name -> action-set key -> cand
    // `known` is a linear scan of the capability catalogue and the registry's lock is held, so it
    // runs once per DISTINCT (plugin, action) - not once per agent x plugin x action. Lookups are
    // by string_view (no allocation per probe).
    struct SvHash {
        using is_transparent = void;
        std::size_t operator()(std::string_view v) const noexcept {
            return std::hash<std::string_view>{}(v);
        }
    };
    using ActionMemo = std::unordered_map<std::string, bool, SvHash, std::equal_to<>>;
    std::unordered_map<std::string, ActionMemo, SvHash, std::equal_to<>> known_memo;
    auto is_known = [&](const std::string& plugin, const std::string& action) {
        auto pit = known_memo.find(std::string_view(plugin));
        if (pit == known_memo.end())
            pit = known_memo.emplace(plugin, ActionMemo{}).first;
        auto ait = pit->second.find(std::string_view(action));
        if (ait == pit->second.end())
            ait = pit->second.emplace(action, known(plugin, action)).first;
        return ait->second;
    };
    for (const auto& s : agents | std::views::values) {
        for (const auto& pm : s->plugin_meta) {
            std::vector<std::string> acts;
            for (const auto& a : pm.actions)
                if (is_known(pm.name, a))
                    acts.push_back(a);
            if (acts.empty())
                continue;
            std::ranges::sort(acts);
            acts.erase(std::unique(acts.begin(), acts.end()), acts.end());
            std::string key;
            for (const auto& a : acts) {
                key += a;
                key += '\n';
            }
            auto& c = by_name[pm.name][key];
            if (c.count == 0)
                c.actions = acts;
            ++c.count;
            ++c.versions[pm.version];
        }
    }
    for (const auto& [name, sets] : by_name) {
        if (out.size() >= kMaxServedPlugins)
            break;
        const Cand* best = nullptr;
        for (const auto& [key, c] : sets) { // map order = smallest key first
            if (best == nullptr || c.count > best->count ||
                (c.count == best->count && c.actions.size() > best->actions.size()))
                best = &c;
        }
        if (best == nullptr)
            continue;
        PluginMeta pm;
        pm.name = name;
        pm.actions = best->actions;
        std::size_t top = 0;
        std::size_t tied = 0;
        for (const auto& [v, n] : best->versions) {
            if (n > top) {
                top = n;
                tied = 1;
                pm.version = v;
            } else if (n == top) {
                ++tied;
            }
        }
        if (tied != 1)
            pm.version.clear();
        out.push_back(std::move(pm));
    }
    return out; // std::map iteration is already sorted by plugin name
}
} // namespace

void AgentRegistry::set_catalogue_filter(CatalogueFilterFn fn) {
    std::lock_guard lock(mu_);
    catalogue_filter_ = std::move(fn);
    ++catalogue_gen_;
}

/// The served catalogue, recomputed only when a session was added/removed or the filter changed
/// (a generation counter), so a heartbeat-heavy fleet does not pay the selection per read.
/// Caller holds `mu_`.
const std::vector<PluginMeta>& AgentRegistry::catalogue_locked() const {
    if (catalogue_cache_gen_ != catalogue_gen_) {
        catalogue_cache_ = select_catalog_entries(agents_, catalogue_filter_);
        catalogue_cache_gen_ = catalogue_gen_;
    }
    return catalogue_cache_;
}

std::string AgentRegistry::help_json() const {
    std::lock_guard lock(mu_);

    std::vector<const PluginMeta*> sorted;
    for (const auto& e : catalogue_locked())
        sorted.push_back(&e);

    const auto& descs = action_descriptions();
    nlohmann::json plugins_arr = nlohmann::json::array();
    nlohmann::json commands_arr = nlohmann::json::array();

    for (const auto* pm : sorted) {
        nlohmann::json pj;
        pj["name"] = pm->name;
        pj["version"] = pm->version;
        // Agent-reported free text is NOT catalogue documentation (WP06 F31): never served.
        pj["description"] = "";

        // Build actions as objects with name + description
        nlohmann::json actions_arr = nlohmann::json::array();
        for (const auto& act : pm->actions) {
            nlohmann::json aj;
            aj["name"] = act;
            auto it = descs.find(pm->name + "." + act);
            aj["description"] = it != descs.end() ? it->second : "";
            actions_arr.push_back(std::move(aj));
        }
        pj["actions"] = std::move(actions_arr);

        plugins_arr.push_back(std::move(pj));

        // Build command strings: bare plugin name + plugin action
        commands_arr.push_back(pm->name);
        for (const auto& act : pm->actions) {
            commands_arr.push_back(pm->name + " " + act);
        }
    }

    return nlohmann::json({{"plugins", plugins_arr}, {"commands", commands_arr}}).dump();
}

std::string AgentRegistry::help_html(std::string_view filter) const {
    std::lock_guard lock(mu_);

    std::vector<const PluginMeta*> sorted;
    for (const auto& e : catalogue_locked())
        sorted.push_back(&e);

    if (!filter.empty()) {
        std::erase_if(sorted, [&](const PluginMeta* pm) { return pm->name != filter; });
    }

    const auto& descs = action_descriptions();
    auto esc = [](std::string_view s) {
        std::string out;
        out.reserve(s.size());
        for (char c : s) {
            switch (c) {
            case '&':
                out += "&amp;";
                break;
            case '<':
                out += "&lt;";
                break;
            case '>':
                out += "&gt;";
                break;
            case '"':
                out += "&quot;";
                break;
            default:
                out += c;
            }
        }
        return out;
    };

    std::string html;
    int row_count = 0;

    for (const auto* pm : sorted) {
        if (pm->actions.empty()) {
            html +=
                "<tr class=\"result-row\" onclick=\"toggleDetail(this)\">"
                "<td class=\"col-agent\" title=\"" +
                esc(pm->name) + "\">" + esc(pm->name) +
                "</td>"
                "<td title=\"\u2014\">\u2014</td>"
                "<td title=\"" +
                esc(std::string_view{}) + "\">" + esc(std::string_view{}) +
                "</td></tr>"
                "<tr class=\"result-detail\"><td colspan=\"3\"><div class=\"detail-content\">"
                "<div class=\"detail-label\">Plugin</div><div class=\"detail-value\">" +
                esc(pm->name) +
                "</div>"
                "<div class=\"detail-label\">Action</div><div class=\"detail-value\">\u2014</div>"
                "<div class=\"detail-label\">Description</div><div class=\"detail-value\">" +
                esc(std::string_view{}) +
                "</div>"
                "</div></td></tr>";
            ++row_count;
        } else {
            for (const auto& act : pm->actions) {
                auto key = pm->name + "." + act;
                auto it = descs.find(key);
                std::string desc = it != descs.end() ? it->second : "";
                html +=
                    "<tr class=\"result-row\" onclick=\"toggleDetail(this)\">"
                    "<td class=\"col-agent\" title=\"" +
                    esc(pm->name) + "\">" + esc(pm->name) +
                    "</td>"
                    "<td title=\"" +
                    esc(act) + "\">" + esc(act) +
                    "</td>"
                    "<td title=\"" +
                    esc(desc) + "\">" + esc(desc) +
                    "</td></tr>"
                    "<tr class=\"result-detail\"><td colspan=\"3\"><div class=\"detail-content\">"
                    "<div class=\"detail-label\">Plugin</div><div class=\"detail-value\">" +
                    esc(pm->name) +
                    "</div>"
                    "<div class=\"detail-label\">Action</div><div class=\"detail-value\">" +
                    esc(act) +
                    "</div>"
                    "<div class=\"detail-label\">Description</div><div class=\"detail-value\">" +
                    esc(desc) +
                    "</div>"
                    "</div></td></tr>";
                ++row_count;
            }
        }
    }

    // Return data rows FIRST, OOB elements AFTER.
    // The swap target is #results-tbody (innerHTML).  If <span> OOB
    // elements appear before <tr> rows, the browser's parser rejects the
    // <span> inside <tbody> and the subsequent <tr> rows are lost.
    std::string context =
        filter.empty() ? "help \u2014 all plugins" : "help " + std::string(filter);
    std::string result;
    // Primary swap content: <tr> rows (valid inside <tbody>)
    result += html;
    // OOB side-effects: context label + row count (extracted by HTMX
    // regardless of position, won't break the tbody parse context)
    result += "<span id=\"result-context\" hx-swap-oob=\"innerHTML\" "
              "class=\"result-context\">" +
              esc(context) + "</span>";
    result +=
        "<span id=\"row-count\" hx-swap-oob=\"innerHTML\">" + std::to_string(row_count) + "</span>";
    // OOB: set the thead to Plugin/Action/Description for help display
    result += "<thead id=\"results-thead\" hx-swap-oob=\"innerHTML\">"
              "<tr><th class=\"col-agent\">Plugin</th><th>Action</th><th>Description</th></tr>"
              "</thead>";
    return result;
}

std::string AgentRegistry::autocomplete_html(std::string_view query) const {
    std::lock_guard lock(mu_);

    std::string q{query};
    std::ranges::transform(q, q.begin(), ::tolower);

    std::vector<const PluginMeta*> best;
    for (const auto& e : catalogue_locked())
        best.push_back(&e);

    const auto& descs = action_descriptions();
    auto esc = [](std::string_view s) {
        std::string out;
        out.reserve(s.size());
        for (char c : s) {
            switch (c) {
            case '&':
                out += "&amp;";
                break;
            case '<':
                out += "&lt;";
                break;
            case '>':
                out += "&gt;";
                break;
            case '"':
                out += "&quot;";
                break;
            default:
                out += c;
            }
        }
        return out;
    };

    // Build sorted command list with descriptions
    struct CmdEntry {
        std::string cmd;
        std::string desc;
    };
    std::vector<CmdEntry> all_cmds;

    // "help" pseudo-command
    all_cmds.push_back({"help", "List all plugins and actions"});

    for (const auto* pm : best) {
        all_cmds.push_back({pm->name, std::string{}});
        for (const auto& act : pm->actions) {
            auto key = pm->name + "." + act;
            auto it = descs.find(key);
            all_cmds.push_back(
                {pm->name + " " + act, it != descs.end() ? it->second : std::string{}});
        }
    }

    // Filter by prefix
    std::vector<const CmdEntry*> matches;
    for (const auto& e : all_cmds) {
        if (e.cmd.starts_with(q) && e.cmd != q)
            matches.push_back(&e);
    }
    std::ranges::sort(matches,
                      [](const CmdEntry* a, const CmdEntry* b) { return a->cmd < b->cmd; });
    if (matches.size() > 15)
        matches.resize(15);

    std::string html;
    for (const auto* m : matches) {
        html += "<div class=\"ac-item\" data-cmd=\"" + esc(m->cmd) +
                "\">"
                "<span>" +
                esc(m->cmd) + "</span>";
        if (!m->desc.empty())
            html += "<span class=\"ac-desc\">" + esc(m->desc) + "</span>";
        html += "</div>";
    }
    return html;
}

std::string AgentRegistry::palette_html(std::string_view query) const {
    std::lock_guard lock(mu_);

    std::string q{query};
    std::ranges::transform(q, q.begin(), ::tolower);

    std::vector<const PluginMeta*> best;
    for (const auto& e : catalogue_locked())
        best.push_back(&e);

    const auto& descs = action_descriptions();
    auto esc = [](std::string_view s) {
        std::string out;
        out.reserve(s.size());
        for (char c : s) {
            switch (c) {
            case '&':
                out += "&amp;";
                break;
            case '<':
                out += "&lt;";
                break;
            case '>':
                out += "&gt;";
                break;
            case '"':
                out += "&quot;";
                break;
            default:
                out += c;
            }
        }
        return out;
    };

    struct Entry {
        std::string name;
        std::string desc;
        std::string plugin;
        std::string action;
    };
    std::vector<Entry> results;
    std::unordered_set<std::string> seen_plugins;

    for (const auto* pm : best) {
        for (const auto& act : pm->actions) {
            auto key = pm->name + "." + act;
            auto it = descs.find(key);
            std::string desc = it != descs.end() ? it->second : std::string{};
            std::string full = pm->name + " " + act;
            std::string full_lower = full;
            std::ranges::transform(full_lower, full_lower.begin(), ::tolower);
            std::string desc_lower = desc;
            std::ranges::transform(desc_lower, desc_lower.begin(), ::tolower);
            if (full_lower.find(q) != std::string::npos ||
                desc_lower.find(q) != std::string::npos) {
                results.push_back({full, desc, pm->name, act});
                seen_plugins.insert(pm->name);
            }
        }
        // Also match just plugin name
        std::string pname_lower = pm->name;
        std::ranges::transform(pname_lower, pname_lower.begin(), ::tolower);
        if (pname_lower.find(q) != std::string::npos && !pm->actions.empty() &&
            !seen_plugins.contains(pm->name)) {
            auto& first_act = pm->actions.front();
            auto key = pm->name + "." + first_act;
            auto it = descs.find(key);
            std::string desc = it != descs.end() ? it->second : std::string{};
            results.push_back({pm->name + " " + first_act, desc, pm->name, first_act});
        }
    }

    std::ranges::sort(results, [](const Entry& a, const Entry& b) { return a.name < b.name; });
    if (results.size() > 8)
        results.resize(8);

    std::string html;
    if (!results.empty()) {
        html += "<div class=\"cmd-section-header\">Instructions</div>";
    }
    for (size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        html += "<div class=\"cmd-result\" data-index=\"" + std::to_string(i) +
                "\""
                " data-type=\"instruction\" data-plugin=\"" +
                esc(r.plugin) +
                "\""
                " data-action=\"" +
                esc(r.action) +
                "\">"
                "<span class=\"cmd-result-name\">" +
                esc(r.name) +
                "</span>"
                "<span class=\"cmd-result-desc\">" +
                esc(r.desc) +
                "</span>"
                "<span class=\"cmd-result-type badge badge-info\">Instruction</span>"
                "</div>";
    }
    return html;
}

std::vector<std::string> AgentRegistry::all_ids(bool* degraded) const {
    // HA WS-5: live_presence() is cached (kPresenceCacheTtl) and runs OFF
    // mu_ — the same rule the evaluate_scope preloads follow, never holding
    // the registry lock across Postgres I/O. An empty presence_reader_
    // (unconfigured) makes this call cost one uncontended mutex acquisition plus
    // the pointer check; a configured one (the production default — see
    // live_presence()'s own doc comment for why this is NOT gated behind an
    // HA-only signal) costs at most one cached-or-fresh read, never a bare
    // per-call round trip.
    //
    // #4981 PR-1: this method's signature/contract predates the typed
    // PresenceReadError split and stays a plain vector — a degraded read
    // degrades to local-only visibility (byte-identical to the pre-#4981
    // "empty on error" behavior), never a hard failure. `evaluate_scope`
    // (below) is the ONE consumer that needs the typed distinction, because
    // only it makes a dispatch/enforce decision a silently-narrowed fleet
    // view can invert under a NOT combinator; this method's callers
    // (confined_broadcast's sink, an empty-scope Guardian push) are already
    // tracked separately for the same weakness (#5007) and are not widened
    // here.
    // #2673: `degraded` reports THIS read, the one the list is built from, so a caller can
    // never pair a narrowed list with a later successful read.
    auto read = live_presence();
    if (degraded)
        *degraded = !read.has_value();
    std::vector<PresenceIdentity> presence =
        std::move(read).value_or(std::vector<PresenceIdentity>{});

    std::lock_guard lock(mu_);
    std::vector<std::string> ids;
    ids.reserve(agents_.size() + presence.size());
    for (const auto& id : agents_ | std::views::keys) {
        ids.push_back(id);
    }
    // Local always wins: a presence row for an id this replica already knows
    // locally adds nothing (and must not duplicate it).
    for (const auto& p : presence) {
        if (!agents_.contains(p.agent_id))
            ids.push_back(p.agent_id);
    }
    return ids;
}

std::vector<std::string> AgentRegistry::local_ids() const {
    std::lock_guard lock(mu_);
    std::vector<std::string> ids;
    ids.reserve(agents_.size());
    for (const auto& id : agents_ | std::views::keys)
        ids.push_back(id);
    return ids;
}

std::expected<std::size_t, PresenceReadError> AgentRegistry::known_agent_count() const {
    auto presence = live_presence(); // cached, runs OFF mu_ (see all_ids)
    if (!presence)
        return std::unexpected(presence.error());
    std::lock_guard lock(mu_);
    std::size_t n = agents_.size();
    for (const auto& p : *presence)
        if (!agents_.contains(p.agent_id))
            ++n;
    return n;
}

std::size_t AgentRegistry::local_agent_count() const {
    std::lock_guard lock(mu_);
    return agents_.size();
}

bool AgentRegistry::has_remote_presence(const std::vector<std::string>& ids) const {
    std::vector<std::shared_ptr<AgentSession>> local;
    {
        std::lock_guard lock(mu_);
        local.reserve(ids.size());
        for (const auto& id : ids) {
            auto it = agents_.find(id);
            if (it == agents_.end())
                return true;
            local.push_back(it->second);
        }
    }
    // #5685 hp-1: a local session with no delivery path is not "reachable
    // locally" — `send_to_all` skips it, so the caller must take the per-id
    // walk, whose directory consult can still reach it.
    for (const auto& s : local)
        if (no_delivery_path(*s))
            return true;
    return false;
}

bool AgentRegistry::lacks_local_delivery_path(const std::string& agent_id) const {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return false;
        session = it->second;
    }
    return no_delivery_path(*session);
}

bool AgentRegistry::needs_directory_consult(const std::string& agent_id) const {
    std::shared_ptr<AgentSession> session;
    {
        std::lock_guard lock(mu_);
        auto it = agents_.find(agent_id);
        if (it == agents_.end())
            return true; // no local session at all: the original fallback case
        session = it->second;
    }
    return no_delivery_path(*session);
}

void AgentRegistry::configure_presence_plugin_reader(PluginMissingReadFn reader,
                                                     std::chrono::seconds ttl) {
    std::lock_guard lock(missing_plugin_mu_);
    presence_missing_plugin_reader_ = std::move(reader);
    missing_plugin_ttl_ = ttl;
    missing_plugin_cache_.clear();
}

void AgentRegistry::configure_route_session_reader(RouteSessionReadFn reader) {
    // Closed outcome set, described and seeded whether or not a reader is bound, so absent()-based
    // alerting is meaningful on every deployment (docs/observability-conventions.md).
    metrics_.describe("yuzu_server_plugin_absence_confirm_total",
                      "Cross-replica plugin-absence candidates by directory confirmation "
                      "outcome: withheld (the directory row still names the session that "
                      "published the list), not_confirmed (no routable row, a newer session, or "
                      "the agent became local during the read), degraded (the confirmation read "
                      "failed, nothing withheld), shed (too many confirmations in flight, "
                      "nothing withheld), unwired (no confirmation reader, nothing withheld)",
                      "counter");
    for (const char* o : {"withheld", "not_confirmed", "degraded", "shed", "unwired"})
        (void)metrics_.counter("yuzu_server_plugin_absence_confirm_total", {{"outcome", o}});
    std::lock_guard lock(missing_plugin_mu_);
    route_session_reader_ = std::move(reader);
}

void AgentRegistry::configure_presence(OfflineEndpointStore* store, std::chrono::seconds ttl) {
    // Borrowed, not owning: `store` is `ServerImpl::offline_endpoint_store_`, and `server.cpp`
    // unwires it with configure_presence(nullptr) at stop, before the store is destroyed. The
    // unwire is NOT a barrier for an in-flight read (the read runs with no registry lock held):
    // what keeps the store alive for it is that every dispatch and heartbeat thread is joined
    // before that unwire (server.cpp stop()), so none can be inside `ids_missing_plugin`.
    configure_presence_plugin_reader(
        store ? PluginMissingReadFn{[store](std::chrono::seconds t, std::string_view plugin) {
                    return store->query_live_ids_without_plugin(t, plugin);
                }}
              : PluginMissingReadFn{},
        ttl);
    configure_presence(store ? PresenceReadFn{[store](std::chrono::seconds t) {
                                   return store->query_live_ids(t);
                               }}
                             : PresenceReadFn{},
                       ttl);
}

void AgentRegistry::configure_presence(PresenceReadFn reader, std::chrono::seconds ttl) {
    // Wiring and teardown only; locked so a reconfigure can never race an
    // in-flight read. The cache age resets so the next read hits the new reader.
    std::lock_guard lock(presence_cache_mu_);
    presence_reader_ = std::move(reader);
    presence_ttl_ = ttl;
    presence_cache_at_ = {};
}

std::optional<std::size_t> AgentRegistry::presence_row_count() const {
    std::lock_guard lock(presence_cache_mu_);
    if (!presence_reader_)
        return std::size_t{0}; // presence not wired: single-replica, nothing beyond the local set
    refresh_presence_cache_locked();
    if (!presence_cache_)
        return std::nullopt; // degraded read: unknown
    return presence_cache_->size(); // counted under the lock, never copied out
}

void AgentRegistry::refresh_presence_cache_locked() const {
    const auto now = std::chrono::steady_clock::now();
    // `presence_cache_at_{}` (default-constructed epoch) is always stale on
    // the first call, so this always fetches at least once before serving a
    // cached copy. #4981 PR-1 B2: a degraded read is cached and served back
    // for the SAME window a success would be — negative-caching a failure,
    // not just a success — so a sustained outage pays exactly one real query
    // per kPresenceCacheTtl window, not one per caller.
    if (now - presence_cache_at_ >= kPresenceCacheTtl) {
        presence_cache_ = presence_reader_(presence_ttl_);
        presence_cache_at_ = now;
    }
}

std::expected<std::vector<PresenceIdentity>, PresenceReadError> AgentRegistry::live_presence() const {
    std::lock_guard lock(presence_cache_mu_);
    if (!presence_reader_)
        return std::vector<PresenceIdentity>{};
    refresh_presence_cache_locked();
    return presence_cache_; // copy out under the cache lock, never mu_
}

std::string AgentRegistry::find_agent_by_stream(
    grpc::ServerReaderWriter<pb::CommandRequest, pb::CommandResponse>* stream) const {
    std::lock_guard lock(mu_);
    for (const auto& [id, s] : agents_) {
        std::lock_guard slock(s->stream_mu);
        if (s->stream == stream)
            return id;
    }
    return {};
}

std::size_t AgentRegistry::agent_count() const {
    std::lock_guard lock(mu_);
    return agents_.size();
}

std::size_t AgentRegistry::retired_tar_only_count() const {
    std::lock_guard lock(mu_);
    return retired_tar_only_n_;
}

void AgentRegistry::map_session(const std::string& session_id, const std::string& agent_id) {
    std::lock_guard lock(mu_);
    map_session_locked(session_id, agent_id);
}

void AgentRegistry::map_session_locked(const std::string& session_id, const std::string& agent_id) {
    session_to_agent_[session_id] = agent_id;
    auto it = agents_.find(agent_id);
    if (it != agents_.end()) {
        it->second->session_id = session_id;
    }
}

std::shared_ptr<AgentSession> AgentRegistry::find_by_session(std::string_view session_id) const {
    std::lock_guard lock(mu_);
    auto sit = session_to_agent_.find(std::string(session_id));
    if (sit == session_to_agent_.end())
        return nullptr;
    auto ait = agents_.find(sit->second);
    return ait != agents_.end() ? ait->second : nullptr;
}

std::shared_ptr<AgentSession> AgentRegistry::get_session(const std::string& agent_id) const {
    std::lock_guard lock(mu_);
    auto it = agents_.find(agent_id);
    return it != agents_.end() ? it->second : nullptr;
}

bool AgentRegistry::session_is(const std::string& agent_id, const std::string& session_id) const {
    std::lock_guard lock(mu_);
    auto it = agents_.find(agent_id);
    return it != agents_.end() && it->second->session_id == session_id;
}

std::string AgentRegistry::session_id_of(const std::string& agent_id) const {
    std::lock_guard lock(mu_);
    auto it = agents_.find(agent_id);
    return it != agents_.end() ? it->second->session_id : std::string{};
}

std::unordered_set<std::string> AgentRegistry::ids_missing_plugin(std::string_view plugin,
                                                                  std::string_view action) const {
    std::unordered_set<std::string> missing;
    // Protective-action exemption: protective actions are never withheld on
    // inventory grounds (see the declaration); decided before taking mu_.
    if (yuzu::protective::is_protective_action(plugin, action))
        return missing;
    // The cross-replica read runs OFF mu_ (same discipline as ids_with_os / all_ids) and shares
    // its cached result, so nothing here copies the id list.
    const MissingPluginIds remote = missing_plugin_from_presence(plugin);
    std::vector<const PluginAbsence*> remote_only;
    if (remote)
        remote_only.reserve(remote->size()); // a large allocation: never inside `mu_`
    {
        std::lock_guard lock(mu_);
        for (const auto& [id, s] : agents_) {
            if (s->plugin_names.empty())
                continue; // no reported inventory -- unknown, not absent; fail open
            if (std::ranges::find(s->plugin_names, plugin) == s->plugin_names.end())
                missing.insert(id);
        }
        if (remote) {
            for (const auto& a : *remote)
                if (!agents_.contains(a.agent_id)) // local wins
                    remote_only.push_back(&a);
        }
    }
    if (remote_only.empty())
        return missing;
    // A cached absence is only a CANDIDATE: it was true of the session that published the list.
    // Withhold the agent only while its ROUTABLE directory row, read NOW (never cached), still
    // names that same session. `agent_routes.session_id` is written by the registration that
    // creates a new session, before the agent is handed it, so a restarted agent's old list stops
    // matching at that instant, with no dependence on a best-effort clear or on the new session's
    // first heartbeat. No row (a direct agent), a tombstone, an expired or unplaced row, a
    // different session, an unset reader or a degraded read all fail open. Off every lock.
    RouteSessionReadFn route_reader;
    {
        std::lock_guard lock(missing_plugin_mu_);
        route_reader = route_session_reader_;
    }
    const auto count = [this](const char* outcome, std::size_t n) {
        if (n > 0)
            metrics_.counter("yuzu_server_plugin_absence_confirm_total", {{"outcome", outcome}})
                .increment(static_cast<double>(n));
    };
    // Rate-limited: one line per minute however many dispatches degrade (a burst must not become
    // log spam, and the counter is the per-event record).
    const auto warn_limited = [this](const char* why, std::size_t candidates) {
        const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count();
        auto last = confirm_warn_at_ms_.load(std::memory_order_relaxed);
        if (now_ms - last >= 60'000 &&
            confirm_warn_at_ms_.compare_exchange_strong(last, now_ms, std::memory_order_relaxed))
            spdlog::warn("AgentRegistry: plugin-absence confirmation {} for {} candidate agent(s); "
                         "no cross-replica plugin_not_found is reported for them "
                         "(yuzu_server_plugin_absence_confirm_total)",
                         why, candidates);
    };
    if (!route_reader) {
        count("unwired", remote_only.size());
        return missing;
    }
    // Admission: at most `kMaxConcurrentConfirms` reads in flight, so a dispatch burst cannot
    // take the shared pool over. Past the cap the caller withholds nothing (fail open).
    struct InFlight {
        std::atomic<int>& n;
        bool admitted;
        ~InFlight() {
            if (admitted)
                n.fetch_sub(1, std::memory_order_relaxed);
        }
    } slot{confirms_in_flight_, false};
    // Compare-and-swap, not add-then-undo: a shed caller never touches the count, so it cannot
    // make another caller shed spuriously.
    for (int cur = confirms_in_flight_.load(std::memory_order_relaxed);
         cur < kMaxConcurrentConfirms;) {
        if (confirms_in_flight_.compare_exchange_weak(cur, cur + 1, std::memory_order_relaxed)) {
            slot.admitted = true;
            break;
        }
    }
    if (!slot.admitted) {
        count("shed", remote_only.size());
        warn_limited("shed (too many in flight)", remote_only.size());
        return missing;
    }
    // The claims: when nothing was dropped as local the cached candidate vector is passed
    // directly, otherwise a copy of the remote-only subset.
    std::vector<PluginAbsence> subset;
    std::span<const PluginAbsence> claims;
    if (remote && remote_only.size() == remote->size()) {
        claims = std::span<const PluginAbsence>(*remote);
    } else {
        subset.reserve(remote_only.size());
        for (const auto* a : remote_only)
            subset.push_back(*a);
        claims = subset;
    }
    std::optional<std::unordered_set<std::string>> confirmed;
    try {
        confirmed = route_reader(claims);
    } catch (...) {
        // A throwing confirmation read is a degraded one: fail open.
    }
    if (!confirmed) {
        count("degraded", remote_only.size());
        warn_limited("degraded", remote_only.size());
        return missing;
    }
    // Local wins, re-checked: an agent may have registered on THIS replica while the read was in
    // flight (a direct register writes no route row, so an older routable row would still
    // confirm). One short lock, no allocation under it.
    std::vector<const std::string*> to_withhold;
    to_withhold.reserve(confirmed->size());
    for (const auto* a : remote_only)
        if (confirmed->contains(a->agent_id))
            to_withhold.push_back(&a->agent_id);
    std::vector<const std::string*> still_remote;
    still_remote.reserve(to_withhold.size());
    {
        std::lock_guard lock(mu_);
        for (const auto* id : to_withhold)
            if (!agents_.contains(*id))
                still_remote.push_back(id);
    }
    for (const auto* id : still_remote)
        missing.insert(*id);
    count("withheld", still_remote.size());
    count("not_confirmed", remote_only.size() - still_remote.size());
    return missing;
}

AgentRegistry::MissingPluginIds
AgentRegistry::missing_plugin_from_presence(std::string_view plugin) const {
    // Nothing to learn unless the durable presence holds more rows than this replica has
    // sessions (a single replica's rows are its own sessions, which `ids_missing_plugin` judges
    // itself and which win anyway): skip the whole read there. A degraded presence read is
    // unknown, so fail open. Counted off both locks.
    {
        const auto rows = presence_row_count();
        if (!rows || *rows <= local_agent_count())
            return nullptr;
    }
    PluginMissingReadFn reader;
    std::chrono::seconds ttl{};
    const std::string key(plugin);
    {
        std::lock_guard lock(missing_plugin_mu_);
        if (!presence_missing_plugin_reader_)
            return nullptr;
        const auto now = std::chrono::steady_clock::now();
        const auto it = missing_plugin_cache_.find(key);
        if (it != missing_plugin_cache_.end() && now - it->second.at < kPresenceCacheTtl)
            return it->second.ids; // fresh (a cached failure is a null pointer: fail open)
        // One refresher per plugin: a concurrent caller serves a RECENT stale entry (never one
        // older than `kMaxStaleServe`: an hours-old list could name an agent that has since
        // re-registered with the plugin), or fails open, instead of queueing behind or duplicating
        // the database read.
        if (!missing_plugin_inflight_.insert(key).second)
            return (it != missing_plugin_cache_.end() && now - it->second.at < kMaxStaleServe)
                       ? it->second.ids
                       : nullptr;
        reader = presence_missing_plugin_reader_;
        ttl = missing_plugin_ttl_;
    }
    // The database read runs with NO registry lock held: it must never stall `live_presence()`
    // or any dispatch that is not asking for this plugin.
    MissingPluginIds ids;
    try {
        if (auto r = reader(ttl, plugin))
            ids = std::make_shared<const std::vector<PluginAbsence>>(std::move(*r));
    } catch (...) {
        // A throwing reader is a failed read: fail open, never wedge the in-flight marker.
    }
    // Replaced entries are destroyed AFTER the lock is released: a fleet-sized list is tens of
    // thousands of string frees that must not run under `missing_plugin_mu_`. Declared before the
    // guard so they are destroyed after it.
    MissingPluginIds replaced;
    std::unordered_map<std::string, MissingPluginCacheEntry> evicted;
    {
        std::lock_guard lock(missing_plugin_mu_);
        // Erase the marker FIRST: it must go even if the insert below throws (bad_alloc), or
        // this plugin would be fail-open until restart.
        missing_plugin_inflight_.erase(key);
        try {
            if (missing_plugin_cache_.size() >= kMissingPluginCacheMax &&
                !missing_plugin_cache_.contains(key))
                evicted.swap(missing_plugin_cache_); // bounded: names come from a closed catalogue
            auto& e = missing_plugin_cache_[key];
            replaced = std::move(e.ids);
            e = {std::chrono::steady_clock::now(), ids};
        } catch (...) {
            // An allocation failure leaves the entry absent: the next call re-reads.
        }
    }
    return ids;
}

std::expected<std::unordered_set<std::string>, PresenceReadError>
AgentRegistry::ids_with_os(const std::unordered_set<std::string>& os_values) const {
    std::unordered_set<std::string> out;
    if (os_values.empty())
        return out;
    // live_presence() runs OFF mu_ (same discipline as all_ids / evaluate_scope).
    auto presence = live_presence();
    if (!presence)
        return std::unexpected(presence.error());
    std::lock_guard lock(mu_);
    for (const auto& [id, s] : agents_) {
        if (!s->os.empty() && os_values.contains(s->os))
            out.insert(id);
    }
    for (const auto& p : *presence) {
        // Local wins: a session on this replica is judged by its own os.
        if (!agents_.contains(p.agent_id) && !p.os.empty() && os_values.contains(p.os))
            out.insert(p.agent_id);
    }
    return out;
}

// Collect every from_result_set:<id> reference in a scope expression so the
// resolver can preload owner-checked membership once per set. It goes through
// the shared yuzu::scope::collect_attribute_suffixes, which decodes the
// synthetic encodings first: `LEN(from_result_set:x)` and
// `STARTSWITH(from_result_set:x, p)` carry the attributes `__len:from_result_set:x`
// and `__startswith:from_result_set:x`, and eval_condition resolves the decoded
// `from_result_set:x`. A collector that matched the raw attribute would miss
// those forms, skip both the unresolvable abort and the owner check, and let the
// empty value be inverted by NOT into membership.
static void collect_result_set_ids(const yuzu::scope::Expression& expr,
                                   std::vector<std::string>& out) {
    yuzu::scope::collect_attribute_suffixes(expr, "from_result_set:", out);
}

// The from_result_set:<id> references whose result depends on the set being COMPLETE: every
// use other than a plain membership test (the bare atom, which the parser lowers to EXISTS)
// outside any NOT. An incomplete set (an agent failed, never answered, or was left out of an
// inventory read) may be missing members, so a plain positive reference can only under-match, but
// under a NOT (or LEN, STARTSWITH ...) a missing member evaluates as "matches". Such references
// must abort on an incomplete set.
static void collect_completeness_dependent_result_set_ids(const yuzu::scope::Expression& expr,
                                                          bool negated,
                                                          std::vector<std::string>& out) {
    constexpr std::string_view kPrefix = "from_result_set:";
    if (const auto* cond = std::get_if<yuzu::scope::Condition>(&expr)) {
        if (!cond->attribute.starts_with(kPrefix)) {
            // A synthetic form (LEN/STARTSWITH) wraps the real attribute: never a plain test.
            const auto real = yuzu::scope::classify_synthetic(cond->attribute).real;
            if (real.starts_with(kPrefix))
                out.push_back(std::string(real.substr(kPrefix.size())));
            return;
        }
        const bool plain = !negated && cond->op == yuzu::scope::CompOp::Exists;
        if (!plain)
            out.push_back(cond->attribute.substr(kPrefix.size()));
    } else if (const auto* comb = std::get_if<std::unique_ptr<yuzu::scope::Combinator>>(&expr)) {
        if (*comb) {
            const bool child_negated =
                (*comb)->op == yuzu::scope::CombOp::Not ? !negated : negated;
            for (const auto& child : (*comb)->children)
                collect_completeness_dependent_result_set_ids(child, child_negated, out);
        }
    }
}

// props.<key> and tag:<key> collection use the same shared
// yuzu::scope::collect_attribute_suffixes (scope_engine.hpp) — added with
// ADR-0050 for exactly this preload pattern. Folding props onto it (Gate 7,
// governance DSL-3/arch-F1) also FIXED a pre-existing defect: the local
// collector this replaced matched the raw attribute, so `LEN(props.x)` /
// `STARTSWITH(props.x, …)` (synthetic `__len:`/`__startswith:` encodings)
// never contributed `x` to the preload and those atoms resolved against
// nothing. from_result_set: has the same synthetic forms and goes through the
// same collector above.

namespace {

using ScopeAttrMap = std::unordered_map<std::string, std::string>;
using ScopeResultSetMembers = std::unordered_map<std::string, std::unordered_set<std::string>>;

// The identity and pre-resolved store rows ONE agent contributes to scope
// evaluation. The fleet loop (local sessions AND presence-only ids) and the
// single-agent evaluator (AgentRegistry::evaluate_scope_for_agent) all build
// one of these and call resolve_scope_attribute below, so attribute
// resolution has exactly one implementation.
//
// Every member is non-owning and must outlive the resolver call.
struct ScopeAttributeSource {
    const std::string& agent_id;
    const std::string& os;
    const std::string& hostname;
    const std::string& arch;
    const std::string& agent_version;
    // In-memory scopable_tags of a LOCAL session: the tag:<key> FALLBACK,
    // consulted only when `store_tags` has no row for the key. Null for a
    // presence-only (remote-replica) id, which has no AgentSession and so no
    // fallback source.
    const ScopeAttrMap* fallback_tags;
    // This agent's TagStore rows (key -> value). Null = the store holds no
    // rows for the agent, or no store is wired.
    const ScopeAttrMap* store_tags;
    // This agent's CustomPropertiesStore rows (key -> value). Null = none.
    const ScopeAttrMap* store_props;
    // Preloaded owner-checked from_result_set:<id> membership. Null = no set
    // was preloaded (every from_result_set: atom then resolves "").
    const ScopeResultSetMembers* rs_members;
};

// DRIFT CONTRACT: every branch below MUST have a matching entry in
// scope_kind_catalog() (declared just after the AgentRegistry class in
// agent_registry.hpp) -- that catalog backs GET /api/v1/discover/scope-kinds
// and its CROSS-CHECK test. Add the branch AND the catalog entry together.
// This is the ONE attribute resolver: the fleet loop, its presence-only id
// loop, and evaluate_scope_for_agent all call it, so there is no second copy
// to keep in step. Presence-only ids differ from local sessions only in the
// source they pass (`fallback_tags == nullptr`; identity from the presence
// row), never in the branches.
std::string resolve_scope_attribute(const ScopeAttributeSource& src, std::string_view key) {
    // from_result_set:<id> -- composable-scope membership (capability
    // §30). EXISTS-semantics: "true" iff this device is an owner-checked
    // member of the preloaded set.
    if (key.starts_with("from_result_set:")) {
        if (src.rs_members == nullptr)
            return {};
        auto it = src.rs_members->find(std::string(key.substr(16)));
        return (it != src.rs_members->end() && it->second.contains(src.agent_id)) ? "true"
                                                                                 : "";
    }
    if (key == "ostype")
        return src.os;
    if (key == "hostname")
        return src.hostname;
    if (key == "arch")
        return src.arch;
    if (key == "agent_version")
        return src.agent_version;
    // tag:X lookups -- STORE-FIRST (#3295): the preloaded TagStore row (never
    // a per-attribute store query here; the callers' preload blocks carry the
    // fail-closed contract) wins when it has a row for this agent, matching
    // the DEX cohort precedent (server.cpp -- "a rogue agent must not
    // self-assign" -- same rationale here for dispatch targeting). in-memory
    // scopable_tags is a FALLBACK only, for agents the store has no row for
    // at all (gateway-proxied agents never sync -- ProxyRegister has no
    // TagStore call; tracked as #3372). scopable_tags is validated and
    // 'service'-filtered at register_agent ingest, so no additional
    // validation is needed here.
    if (key.starts_with("tag:")) {
        const std::string tag_key(key.substr(4));
        if (src.store_tags != nullptr) {
            if (auto tag_it = src.store_tags->find(tag_key); tag_it != src.store_tags->end())
                return tag_it->second;
        }
        if (src.fallback_tags != nullptr) {
            if (auto it = src.fallback_tags->find(tag_key); it != src.fallback_tags->end())
                return it->second;
        }
        return {};
    }
    // props.X lookups (custom properties, Phase 7.6) -- served from the
    // preloaded rows, never a per-attribute store query (see the callers'
    // preload blocks for the fail-closed contract).
    if (key.starts_with("props.")) {
        if (src.store_props != nullptr) {
            if (auto prop_it = src.store_props->find(std::string(key.substr(6)));
                prop_it != src.store_props->end())
                return prop_it->second;
        }
        return {};
    }
    return {};
}

// Looks up an id's row set in a fleet-wide `agent_id -> (key -> value)` bulk
// preload; null when the agent has no rows.
const ScopeAttrMap*
find_agent_rows(const std::unordered_map<std::string, ScopeAttrMap>& by_agent,
                const std::string& id) {
    auto it = by_agent.find(id);
    return it != by_agent.end() ? &it->second : nullptr;
}

} // namespace

std::expected<std::vector<std::string>, ScopeEvalError>
AgentRegistry::evaluate_scope_impl(const yuzu::scope::Expression& expr, const TagStore* tag_store,
                                   const CustomPropertiesStore* props_store,
                                   ResultSetStore* rs_store, std::string_view principal,
                                   ScopePopulation population,
                                   bool touch_referenced_result_sets) const {
    // Preload owner-checked membership for every from_result_set:<id> the
    // expression references — once per set, before the agent loop, rather than a
    // store query per agent while holding mu_ (review finding F). The owner join
    // in member_set_owned is the authorization gate: a set `principal` does not
    // own now ABORTS the whole evaluation (#4981 PR-1 A1/A3), so an operator
    // cannot target another operator's set by id (review finding B1). Aliases
    // are not resolved here; callers that accept aliases pre-resolve them.
    std::unordered_map<std::string, std::unordered_set<std::string>> rs_members;
    {
        // B2 fail-closed (2026-07-26 hardening round; widened per governance
        // H1, 2026-07-29): a scope that references from_result_set: can only
        // be evaluated when BOTH a store and a principal are available to
        // owner-resolve against. Missing either one is the SAME fail-open
        // shape as a degraded preload: an unresolvable from_result_set: atom
        // would otherwise resolve "" (no match) for every agent, and under a
        // NOT combinator that INVERTS to "matches every agent" — a
        // fleet-wide match reachable without any DB error at all. The
        // original guard lived inside `if (rs_store)`, so the callers that
        // pass NO store (e.g. the Guardian push paths — now
        // evaluate_scope_local) skipped it entirely and silently evaluated
        // the atom false — exactly the inversion hazard, and for a Guardian
        // rule that arms an enforcing guard, a fleet-wide arm. Abort rather
        // than silently no-match. NARROW by construction: a scope with no
        // from_result_set: atom is completely unaffected.
        std::vector<std::string> refs;
        collect_result_set_ids(expr, refs);
        if (!refs.empty() && (rs_store == nullptr || principal.empty())) {
            spdlog::error("AgentRegistry::evaluate_scope: scope references from_result_set: but "
                          "{} — aborting scope evaluation",
                          rs_store == nullptr ? "no ResultSetStore is wired to resolve it"
                                              : "no principal was supplied to owner-resolve "
                                                "against");
            return std::unexpected(ScopeEvalError{
                rs_store == nullptr ? ScopeEvalError::Kind::Unresolvable
                                    : ScopeEvalError::Kind::PrincipalUnresolved,
                {}});
        }
        if (rs_store && !principal.empty()) {
            const std::string owner(principal);
            std::vector<std::string> needs_complete;
            collect_completeness_dependent_result_set_ids(expr, false, needs_complete);
            for (const auto& rsid : refs) {
                if (rs_members.contains(rsid))
                    continue;
                auto mem = rs_store->member_set_owned(rsid, owner);
                // An owned set that cannot be used as scope. The caller passed the owner check,
                // so the id and cause go in the detail (fixed tokens, the id neutralised). A
                // pending set may fill (transient); a failed set, or an incomplete one where a
                // missing member would match, will not change by retrying (permanent). An
                // expected state, so a warning, not an error.
                const auto unusable = [&rsid, &owner](ScopeEvalError::Kind kind,
                                                      std::string_view cause) {
                    spdlog::warn("AgentRegistry::evaluate_scope: result-set {} (owner={}) cannot "
                                 "be used as scope (cause={}) — aborting scope evaluation",
                                 ::yuzu::log_id_token(rsid), ::yuzu::log_id_token(owner), cause);
                    return std::unexpected(ScopeEvalError{
                        kind, "cause=" + std::string(cause) + " result_set=" + audit_token(rsid)});
                };
                if (!mem) {
                    // #4981 PR-1 A1/A3: member_set_owned's rewritten single-
                    // statement query now type-distinguishes a genuine DB
                    // error (StoreDegraded) from the set being absent/expired
                    // or not owned by `principal` (both collapse to
                    // OwnerCheckFailed — a caller must never be able to tell
                    // "doesn't exist" from "exists but isn't yours", the same
                    // oracle-safety contract rest_api_v1.cpp's load_owned
                    // already maintains). EITHER WAY this ABORTS the whole
                    // evaluation — never proceed with a partial membership
                    // map: under a NOT combinator, an atom missing from
                    // rs_members would resolve "" (no match) and INVERT to
                    // "matches every agent", the fleet-wide fail-open this
                    // guards against (this is Finding A's TOCTOU regression
                    // test: a set deleted between a caller's own pre-dispatch
                    // ownership gate and this preload used to surface here as
                    // a SUCCESSFUL empty membership, not an error).
                    // A set that is not ready (pending or failed) has no usable membership;
                    // it is owned (the owner check ran first), so naming it leaks nothing.
                    if (mem.error() == ResultSetError::NotReady)
                        return unusable(ScopeEvalError::Kind::ResultSetUnusable, "pending");
                    if (mem.error() == ResultSetError::Failed)
                        return unusable(ScopeEvalError::Kind::ResultSetUnusablePermanent,
                                        "failed");
                    const bool owner_check_failed = mem.error() == ResultSetError::NotFound ||
                                                    mem.error() == ResultSetError::NotOwner;
                    spdlog::error("AgentRegistry::evaluate_scope: member_set_owned {} for "
                                  "result-set '{}' (owner={}) — aborting scope evaluation",
                                  owner_check_failed ? "owner-check failed" : "degraded", rsid,
                                  owner);
                    return std::unexpected(
                        ScopeEvalError{owner_check_failed ? ScopeEvalError::Kind::OwnerCheckFailed
                                                          : ScopeEvalError::Kind::StoreDegraded,
                                      rsid});
                }
                // Incomplete and referenced where a missing member would match (under NOT, LEN,
                // STARTSWITH): only re-running the producer changes that.
                if (!mem->complete && std::ranges::find(needs_complete, rsid) != needs_complete.end())
                    return unusable(ScopeEvalError::Kind::ResultSetUnusablePermanent, "incomplete");
                // #4981 PR-1 A4: touch EVERY owned result (empty or not) — an
                // owned-but-empty set is now a real, distinguishable success
                // case (A1), not indistinguishable from not-owned, so it
                // deserves the same "keep it alive while actively used as
                // scope" treatment a non-empty owned set gets (review finding
                // I). Never extends another operator's set TTL (member_set_owned
                // already failed the whole evaluation for that case above). A
                // touch racing a concurrent GC sweep is a harmless no-op (an
                // UPDATE affecting 0 rows).
                // #4981 PR-3: gated on `touch_referenced_result_sets` — a
                // read-only preview evaluation (evaluate_scope's own
                // `touch_referenced_result_sets = false` caller) must resolve
                // `from_result_set:` membership identically to a real dispatch
                // WITHOUT extending the set's TTL merely for being referenced
                // in a dry-run check. Every real dispatch/enforcement caller
                // leaves this at its default `true` and is unaffected.
                if (touch_referenced_result_sets)
                    rs_store->touch(rsid);
                rs_members.emplace(rsid, std::move(*mem));
            }
        }
    }

    // Preload every props.<key> value the expression references, ONE bulk
    // query across all agents rather than a per-agent CustomPropertiesStore
    // round-trip inside the loop below (which would also mean N sequential
    // blocking Postgres calls held under mu_, the exact anti-pattern the
    // from_result_set: preload above was already rewritten to avoid).
    //
    // ADR-0036 fail-closed contract, same shape as the from_result_set:
    // preload: a store/pool/query error here ABORTS the whole evaluation
    // (nullopt) rather than resolving every props.<key> atom to "" (no
    // match) for every agent — under a NOT combinator or `!=`, that silent
    // empty INVERTS to "matches every agent", the identical fleet-wide
    // fail-open ADR-0036 closed for from_result_set:. A caller passing no
    // props_store (a scope with no props.<key> atom, or a call site that
    // doesn't wire one) is unaffected — the preload only runs when the
    // expression actually references props.<key>.
    std::unordered_map<std::string, std::unordered_map<std::string, std::string>> props_values;
    {
        std::vector<std::string> prop_keys;
        yuzu::scope::collect_attribute_suffixes(expr, "props.", prop_keys);
        if (!prop_keys.empty()) {
            if (props_store == nullptr) {
                spdlog::error("AgentRegistry::evaluate_scope: scope references props.<key> but no "
                              "CustomPropertiesStore is wired to resolve it — aborting scope "
                              "evaluation");
                return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::Unresolvable, {}});
            }
            auto preload = props_store->get_values_for_keys(prop_keys);
            if (!preload) {
                spdlog::error("AgentRegistry::evaluate_scope: get_values_for_keys degraded — "
                              "aborting scope evaluation");
                return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::StoreDegraded, {}});
            }
            props_values = std::move(*preload);
        }
    }

    // Preload every tag:<key> value the expression references, ONE bulk query
    // across all agents — mirrors the props.<key> preload directly above
    // (ADR-0050; the pre-migration resolver queried TagStore per agent inside
    // the loop below, and its degraded read collapsed to "" — the silent
    // under/over-target of the #2500 family this migration closes). Same
    // ADR-0036 fail-closed contract: a store/pool/query error ABORTS the
    // whole evaluation (nullopt), never resolves tag:<key> to "no match"
    // (which a NOT combinator inverts to "matches every agent").
    //
    // DELIBERATE ASYMMETRY vs the props preload: a NULL tag_store with a
    // tag: atom does NOT abort. Tags have an in-memory FALLBACK source —
    // session->scopable_tags, consulted only when the store has no row for
    // that (agent, key) (#3295 — the store, any source, wins when present;
    // see the resolver below) — that legitimately answers tag: atoms without
    // any store; props have no such source, so a props.<key> atom without a
    // store is unresolvable and must abort. In production the store cannot
    // be null post-migration (a failed TagStore open is a fatal startup
    // error); a null store here is a test/embedded configuration running on
    // in-memory tags alone.
    std::unordered_map<std::string, std::unordered_map<std::string, std::string>> tag_values;
    {
        std::vector<std::string> tag_keys;
        yuzu::scope::collect_attribute_suffixes(expr, "tag:", tag_keys);
        if (!tag_keys.empty() && tag_store != nullptr) {
            auto preload = tag_store->get_values_for_keys(tag_keys);
            if (!preload) {
                spdlog::error("AgentRegistry::evaluate_scope: tag preload degraded — aborting "
                              "scope evaluation");
                return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::StoreDegraded, {}});
            }
            tag_values = std::move(*preload);
        }
    }

    // HA WS-5 (ADR-2002 §7a): preload cross-replica presence OFF mu_, same
    // rule as the from_result_set:/props./tag: preloads above — merged
    // below (after the local loop) for ids this replica has no local
    // session for; local always wins. Cached (live_presence(),
    // kPresenceCacheTtl) so the policy-evaluator's N-policies-per-tick
    // sweep issues one Postgres read per cache window, not N.
    //
    // #4981 PR-1 (Finding B4): `ScopePopulation::LocalOnly`
    // (evaluate_scope_local) skips this call ENTIRELY — never even a
    // pointer-check cost — which is what guarantees that entry point can
    // never fail with Kind::PresenceDegraded. `Fleet` (evaluate_scope) is the
    // ONLY population that can abort here.
    std::vector<PresenceIdentity> presence_rows;
    if (population == ScopePopulation::Fleet) {
        auto presence_result = live_presence();
        if (!presence_result) {
            spdlog::error("AgentRegistry::evaluate_scope: live_presence degraded — aborting "
                          "scope evaluation");
            return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::PresenceDegraded, {}});
        }
        presence_rows = std::move(*presence_result);
    }

    std::vector<std::string> matched;
    std::lock_guard lock(mu_);
    for (const auto& [id, session] : agents_) {
        // Attribute resolution is the shared resolve_scope_attribute above
        // (see its DRIFT CONTRACT); this loop only supplies the source. #4981
        // PR-1: this LOCAL loop runs for BOTH populations unchanged -- only
        // the presence-merge loop below is gated to ScopePopulation::Fleet,
        // since `presence_rows` is always empty for LocalOnly.
        const ScopeAttributeSource src{id,
                                       session->os,
                                       session->hostname,
                                       session->arch,
                                       session->agent_version,
                                       &session->scopable_tags,
                                       find_agent_rows(tag_values, id),
                                       find_agent_rows(props_values, id),
                                       &rs_members};
        auto resolver = [&src](std::string_view attr) -> std::string {
            return resolve_scope_attribute(src, attr);
        };
        if (yuzu::scope::evaluate(expr, resolver)) {
            matched.push_back(id);
        }
    }

    // HA WS-5: extend the iteration domain with presence for ids NOT in the
    // local registry (an id in both wins via the loop above and is never
    // considered twice). tag:/props. already resolve correctly for these
    // ids -- tag_values/props_values are id-keyed bulk preloads from
    // Postgres, not scoped to local agents_ -- so only
    // ostype/hostname/arch/agent_version need a presence-sourced stand-in
    // (no AgentSession exists for a remote-only id). scopable_tags has no
    // presence-backed fallback (that field is agent-self-reported, kept only
    // in-memory on the replica the agent is actually connected to; the
    // store-first tag_values preload above is the one source presence-only
    // ids can resolve tag: through), hence `fallback_tags == nullptr`.
    for (const auto& p : presence_rows) {
        if (agents_.contains(p.agent_id))
            continue;
        const ScopeAttributeSource src{p.agent_id,
                                       p.os,
                                       p.hostname,
                                       p.arch,
                                       p.agent_version,
                                       /*fallback_tags=*/nullptr,
                                       find_agent_rows(tag_values, p.agent_id),
                                       find_agent_rows(props_values, p.agent_id),
                                       &rs_members};
        auto resolver = [&src](std::string_view attr) -> std::string {
            return resolve_scope_attribute(src, attr);
        };
        if (yuzu::scope::evaluate(expr, resolver)) {
            matched.push_back(p.agent_id);
        }
    }
    return matched;
}

std::expected<std::vector<std::string>, ScopeEvalError>
AgentRegistry::evaluate_scope(const yuzu::scope::Expression& expr, const TagStore* tag_store,
                              const CustomPropertiesStore* props_store, ResultSetStore* rs_store,
                              std::string_view principal,
                              bool touch_referenced_result_sets) const {
    return evaluate_scope_impl(expr, tag_store, props_store, rs_store, principal,
                               ScopePopulation::Fleet, touch_referenced_result_sets);
}

std::expected<std::vector<std::string>, ScopeEvalError>
AgentRegistry::evaluate_scope_local(const yuzu::scope::Expression& expr, const TagStore* tag_store,
                                    const CustomPropertiesStore* props_store) const {
    // #4981 PR-1 (Finding B4): no ResultSetStore, no principal, LocalOnly
    // population — this can never return Kind::PresenceDegraded (presence is
    // never consulted) and can never return Kind::OwnerCheckFailed (no
    // from_result_set: atom can resolve here regardless — an rs_store-null
    // call site collects the same Unresolvable abort evaluate_scope would
    // give a no-store caller). `touch_referenced_result_sets` is passed as
    // `true` (its default meaning) but is a no-op here regardless, since
    // rs_store is always null for LocalOnly — the touch call site can never
    // execute without a store to touch through.
    return evaluate_scope_impl(expr, tag_store, props_store, /*rs_store=*/nullptr,
                               /*principal=*/{}, ScopePopulation::LocalOnly,
                               /*touch_referenced_result_sets=*/true);
}

std::expected<bool, ScopeEvalError>
AgentRegistry::evaluate_scope_for_agent(const std::string& agent_id,
                                        const yuzu::scope::Expression& expr,
                                        const TagStore* tag_store,
                                        const CustomPropertiesStore* props_store) const {
    // Structural aborts first, with NO I/O and BEFORE the session lookup, so
    // they match evaluate_scope_local for any agent id (including one with no
    // session): a from_result_set: atom can never resolve here (no
    // ResultSetStore, no principal), and a props.<key> atom with no
    // CustomPropertiesStore cannot resolve at all. Under NOT either would
    // otherwise invert to "member".
    {
        std::vector<std::string> refs;
        collect_result_set_ids(expr, refs);
        if (!refs.empty()) {
            spdlog::error("AgentRegistry::evaluate_scope_for_agent: scope references "
                          "from_result_set: but no ResultSetStore is wired to resolve it -- "
                          "aborting scope evaluation");
            return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::Unresolvable, {}});
        }
    }
    std::vector<std::string> prop_keys;
    yuzu::scope::collect_attribute_suffixes(expr, "props.", prop_keys);
    if (!prop_keys.empty() && props_store == nullptr) {
        spdlog::error("AgentRegistry::evaluate_scope_for_agent: scope references props.<key> but "
                      "no CustomPropertiesStore is wired to resolve it -- aborting scope "
                      "evaluation");
        return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::Unresolvable, {}});
    }

    // A malformed id is never a member and must never reach a store: libpq text binds take the
    // id as a NUL-terminated string, so an id containing a NUL byte is rejected here, before
    // any store read (defence in depth). The predicate is: empty, > 256 bytes, or an embedded
    // NUL. The evaluator checks the id itself before any store read and does not rely on the
    // stores' own guards; this also keeps it from taking the session lookup for such an id.
    if (agent_id.empty() || agent_id.size() > auth::kMaxAgentIdLength ||
        agent_id.find('\0') != std::string::npos)
        return false;

    // Brief mu_ hold for the lookup only. The identity fields of a published
    // session are immutable (AgentSession IMMUTABILITY CONTRACT), so the
    // shared_ptr is read lock-free below and mu_ is never held across a store
    // read.
    const std::shared_ptr<AgentSession> session = get_session(agent_id);
    if (!session)
        return false; // LocalOnly population: only sessions on this replica are members.

    // Same preload conditions and fail-closed contract as evaluate_scope_impl,
    // but two PK point reads for THIS agent instead of two fleet-wide scans. A
    // degraded read aborts; it is never "no rows" (under NOT that would invert
    // to "member").
    std::unordered_map<std::string, std::string> props_rows;
    if (!prop_keys.empty()) {
        auto rows = props_store->get_property_map(agent_id);
        if (!rows) {
            spdlog::error("AgentRegistry::evaluate_scope_for_agent: get_property_map degraded -- "
                          "aborting scope evaluation");
            return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::StoreDegraded, {}});
        }
        props_rows = std::move(*rows);
    }
    std::unordered_map<std::string, std::string> tag_rows;
    {
        std::vector<std::string> tag_keys;
        yuzu::scope::collect_attribute_suffixes(expr, "tag:", tag_keys);
        // A null tag_store with a tag: atom does NOT abort (scopable_tags is
        // the in-memory fallback source); see evaluate_scope_impl.
        if (!tag_keys.empty() && tag_store != nullptr) {
            auto rows = tag_store->get_tag_map(agent_id);
            if (!rows) {
                spdlog::error("AgentRegistry::evaluate_scope_for_agent: get_tag_map degraded -- "
                              "aborting scope evaluation");
                return std::unexpected(ScopeEvalError{ScopeEvalError::Kind::StoreDegraded, {}});
            }
            tag_rows = std::move(*rows);
        }
    }

    const ScopeAttributeSource src{agent_id,
                                   session->os,
                                   session->hostname,
                                   session->arch,
                                   session->agent_version,
                                   &session->scopable_tags,
                                   tag_rows.empty() ? nullptr : &tag_rows,
                                   props_rows.empty() ? nullptr : &props_rows,
                                   /*rs_members=*/nullptr};
    auto resolver = [&src](std::string_view attr) -> std::string {
        return resolve_scope_attribute(src, attr);
    };
    return yuzu::scope::evaluate(expr, resolver);
}

const std::vector<ScopeKindInfo>& scope_kind_catalog() {
    static const std::vector<ScopeKindInfo> catalog = {
        {"from_result_set:<id>", "from_result_set:<id>",
         "from_result_set:rs_019a3c5e7b20123456789abcdef",
         "Owner-checked membership of a previously-saved result set (composable "
         "scope, docs/scope-walking-design.md). A set the caller does not own, "
         "or that no longer exists, aborts the whole dispatch (#4981 PR-1) — it "
         "no longer silently resolves to no match."},
        {"ostype", "ostype <op> <value>", R"(ostype == "windows")",
         "Agent-reported OS family (windows/linux/darwin)."},
        {"hostname", "hostname <op> <value>", R"(hostname LIKE "WIN-%")",
         "Agent-reported hostname."},
        {"arch", "arch <op> <value>", R"(arch == "x86_64")", "Agent-reported CPU architecture."},
        {"agent_version", "agent_version <op> <value>", R"(agent_version == "0.12.0")",
         "Agent daemon version string."},
        {"tag:<key>", "tag:<key> <op> <value>", R"(tag:department == "finance")",
         "Scopable tag value — the persistent TagStore first, falling back to "
         "a connected agent's self-report only when the store has no row "
         "('service' never falls back; see docs/asset-tagging-guide.md)."},
        {"props.<key>", "props.<key> <op> <value>", R"(props.owner == "jdoe")",
         "Custom property value from the CustomPropertiesStore."},
    };
    return catalog;
}

// -- AgentHealthStore ---------------------------------------------------------

void AgentHealthStore::upsert(const std::string& agent_id,
                              const google::protobuf::Map<std::string, std::string>& tags) {
    CorruptionSink sink;
    int64_t corruption_total = 0;
    std::string quarantine_last;
    {
        std::lock_guard lock(mu_);
        auto& snap = snapshots_[agent_id];
        snap.agent_id = agent_id;
        snap.status_tags.clear();
        for (const auto& [k, v] : tags) {
            snap.status_tags[k] = v;
        }
        snap.last_seen = std::chrono::steady_clock::now();

        // #1567 candidate: surfaced on EVERY heartbeat whose tag pair parses (not
        // deduped here); EchoCorruptionAuditGate dedups; a candidate skipped
        // because that agent's lookup was already in flight (or the in-flight
        // set is at its bound) retries on the next heartbeat, a failed write
        // after the 60 s degraded window.
        if (corruption_sink_) {
            const auto tot = snap.status_tags.find(kEchoTagCorruptionTotal);
            const auto ql = snap.status_tags.find(kEchoTagQuarantineLast);
            if (tot != snap.status_tags.end() && ql != snap.status_tags.end()) {
                const auto parsed = parse_echo_corruption_total(tot->second);
                if (parsed && valid_echo_quarantine_last(ql->second)) {
                    sink = corruption_sink_;
                    corruption_total = *parsed;
                    quarantine_last = ql->second;
                }
            }
        }
    }
    if (sink)
        sink(agent_id, corruption_total, quarantine_last); // outside mu_
}

void AgentHealthStore::set_corruption_sink(CorruptionSink sink) {
    std::lock_guard lock(mu_);
    corruption_sink_ = std::move(sink);
}

void AgentHealthStore::set_known_plugins(std::vector<std::string> names) {
    std::lock_guard lock(mu_);
    known_plugins_.clear();
    known_plugins_.insert(std::make_move_iterator(names.begin()),
                          std::make_move_iterator(names.end()));
}

void AgentHealthStore::remove(const std::string& agent_id) {
    std::lock_guard lock(mu_);
    snapshots_.erase(agent_id);
}

std::vector<AgentHealthSnapshot>
AgentHealthStore::perf_snapshot(std::chrono::seconds staleness) const {
    std::lock_guard lock(mu_);
    const auto now = std::chrono::steady_clock::now();
    std::vector<AgentHealthSnapshot> out;
    out.reserve(snapshots_.size());
    for (const auto& [id, snap] : snapshots_) {
        if ((now - snap.last_seen) > staleness)
            continue; // same staleness contract recompute_metrics prunes by
        // Copy ONLY the perf tags (G3 performance S1): the full status_tags
        // map is ~12 entries × 2 strings per agent, and this copy runs under
        // the SAME mutex every heartbeat upsert needs — at 10k agents a full
        // deep copy stalls the heartbeat path for tens of milliseconds.
        AgentHealthSnapshot s;
        s.agent_id = snap.agent_id;
        s.last_seen = snap.last_seen;
        for (const char* k : {kPerfTagCpuPct, kPerfTagCommitPct, kPerfTagDiskLatMs}) {
            if (auto it = snap.status_tags.find(k); it != snap.status_tags.end())
                s.status_tags.emplace(it->first, it->second);
        }
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<AgentHealthSnapshot>
AgentHealthStore::net_snapshot(std::chrono::seconds staleness) const {
    std::lock_guard lock(mu_);
    const auto now = std::chrono::steady_clock::now();
    std::vector<AgentHealthSnapshot> out;
    out.reserve(snapshots_.size());
    for (const auto& [id, snap] : snapshots_) {
        if ((now - snap.last_seen) > staleness)
            continue; // same staleness contract recompute_metrics prunes by
        AgentHealthSnapshot s;
        s.agent_id = snap.agent_id;
        s.last_seen = snap.last_seen;
        // Network facts + the perf tags the co-occurrence pressure check reads
        // (same minimal-copy-under-mutex discipline as perf_snapshot).
        for (const char* k : {kNetTagRttP50Ms, kNetTagRetransPct, kNetTagThroughputBps,
                              kNetTagDegraded, kPerfTagCpuPct, kPerfTagCommitPct,
                              kPerfTagDiskLatMs}) {
            if (auto it = snap.status_tags.find(k); it != snap.status_tags.end())
                s.status_tags.emplace(it->first, it->second);
        }
        out.push_back(std::move(s));
    }
    return out;
}

namespace {
/// The shared body of guardian_backend_for / guardian_backend_of: staleness filter, then the SAME
/// closed-set parse recompute_metrics uses. nullopt for absent, empty, rejected or stale; never a
/// default. Caller holds AgentHealthStore::mu_.
std::optional<std::string_view>
guardian_backend_from_snapshot(const AgentHealthSnapshot& snap,
                               std::chrono::steady_clock::time_point now,
                               std::chrono::seconds staleness) {
    if ((now - snap.last_seen) > staleness)
        return std::nullopt; // the sweep prunes only every 15 s, so the accessor filters itself
    static const std::string kKeyGuardianBackend{kGuardianBackendTag};
    const auto it = snap.status_tags.find(kKeyGuardianBackend);
    if (it == snap.status_tags.end() || it->second.empty())
        return std::nullopt; // NotReported
    const auto idx = parse_guardian_backend_token(it->second);
    if (!idx)
        return std::nullopt; // rejected: counted by the gauge, null on the device
    return guardian_backend_token_view(*idx);
}
} // namespace

namespace {
/// A busy-wait on steady_clock. Used only where sleep_for cannot honour a microsecond request
/// (see kGuardianBackendPause). Compiled on every platform so the POSIX build still checks it.
[[maybe_unused]] void spin_for(std::chrono::microseconds d) {
    const auto until = std::chrono::steady_clock::now() + d;
    while (std::chrono::steady_clock::now() < until) {
    }
}

/// The pause between slices of guardian_backend_for. Called with mu_ RELEASED.
void pause_between_slices() {
#ifdef _WIN32
    spin_for(kGuardianBackendPause); // MSVC sleep_for rounds up to a 1-15.6 ms tick
#else
    std::this_thread::sleep_for(kGuardianBackendPause);
#endif
}
} // namespace

template <typename Fn>
void AgentHealthStore::for_each_snapshot_sliced(std::span<const std::string> agent_ids,
                                                Fn&& fn) const {
    const auto now = std::chrono::steady_clock::now();
    for (std::size_t base = 0; base < agent_ids.size(); base += kGuardianBackendSlice) {
        if (base != 0)
            pause_between_slices(); // lock NOT held; see the constant
        const auto end = std::min(agent_ids.size(), base + kGuardianBackendSlice);
        std::lock_guard lock(mu_);
        for (std::size_t i = base; i < end; ++i) {
            const auto it = snapshots_.find(agent_ids[i]);
            fn(it == snapshots_.end() ? nullptr : &it->second, now);
        }
    }
}

std::vector<std::optional<std::string_view>>
AgentHealthStore::guardian_backend_for(std::span<const std::string> agent_ids,
                                       std::chrono::seconds staleness) const {
    std::vector<std::optional<std::string_view>> out;
    out.reserve(agent_ids.size());
    for_each_snapshot_sliced(agent_ids, [&](const AgentHealthSnapshot* snap, auto now) {
        out.push_back(snap ? guardian_backend_from_snapshot(*snap, now, staleness) : std::nullopt);
    });
    return out;
}

std::vector<DexObserverState>
AgentHealthStore::dex_observer_for(std::span<const std::string> agent_ids,
                                   std::chrono::seconds staleness) const {
    static const std::string kKey{kDexObserverArmedTag};
    std::vector<DexObserverState> out;
    out.reserve(agent_ids.size());
    for_each_snapshot_sliced(agent_ids, [&](const AgentHealthSnapshot* snap, auto now) {
        DexObserverState st = DexObserverState::NoneReported;
        if (snap && (now - snap->last_seen) <= staleness) {
            const auto it = snap->status_tags.find(kKey);
            if (it != snap->status_tags.end())
                st = it->second == "1"   ? DexObserverState::Armed
                     : it->second == "0" ? DexObserverState::Disarmed
                                         : DexObserverState::NoneReported;
        }
        out.push_back(st);
    });
    return out;
}

std::optional<std::string_view>
AgentHealthStore::guardian_backend_of(const std::string& agent_id,
                                      std::chrono::seconds staleness) const {
    std::lock_guard lock(mu_);
    const auto it = snapshots_.find(agent_id);
    if (it == snapshots_.end())
        return std::nullopt;
    return guardian_backend_from_snapshot(it->second, std::chrono::steady_clock::now(),
                                          staleness);
}

void AgentHealthStore::recompute_metrics(yuzu::MetricsRegistry& metrics,
                                         std::chrono::seconds staleness) {
    std::lock_guard lock(mu_);
    auto now = std::chrono::steady_clock::now();

    // Prune stale entries
    std::erase_if(snapshots_,
                  [&](const auto& pair) { return (now - pair.second.last_seen) > staleness; });

    // Clear labeled gauge families before rebuilding
    metrics.clear_gauge_family("yuzu_fleet_agents_by_os");
    metrics.clear_gauge_family("yuzu_fleet_plugin_init_failed"); // #1567
    metrics.clear_gauge_family("yuzu_fleet_agents_by_arch");
    metrics.clear_gauge_family("yuzu_fleet_agents_by_version");
    // A4 perf families cleared too: when no agent reports a metric this cycle
    // the series go ABSENT, never a fabricated/stale 0 (the no-mock-data rule).
    metrics.clear_gauge_family("yuzu_fleet_perf_cpu_pct");
    metrics.clear_gauge_family("yuzu_fleet_perf_commit_pct");
    metrics.clear_gauge_family("yuzu_fleet_perf_disk_lat_ms");
    // Network families (slice 3) — same absent-not-zero rule as perf.
    metrics.clear_gauge_family("yuzu_fleet_net_rtt_ms");
    metrics.clear_gauge_family("yuzu_fleet_net_retrans_pct");
    metrics.clear_gauge_family("yuzu_fleet_net_throughput_bps");
    // Cleared so it goes ABSENT when no agent reports the (retired) net_degraded
    // tag — a permanent flatline-0 reads as "0 degraded = healthy", the exact
    // absent-as-zero anti-pattern this rollup forbids (gov happy-path/sre/UP-8).
    metrics.clear_gauge_family("yuzu_fleet_net_degraded");
    // The net gauges are os-labelled (per-OS, never a cross-OS blend), so the
    // reporting denominators must clear too — otherwise an OS that stops reporting
    // leaves a stale {os=...} series.
    metrics.clear_gauge_family("yuzu_fleet_net_reporting");
    metrics.clear_gauge_family("yuzu_fleet_net_retrans_reporting");
    // SparkEngine fleet telemetry (ADR-0021 rung 1) — same absent-not-zero rule:
    // an OS/mechanism that stops reporting goes ABSENT, never a fabricated stale 0
    // (a flatline-0 on a should-stay-0 counter like quarantined reads as "healthy").
    metrics.clear_gauge_family("yuzu_fleet_spark_reporting");
    metrics.clear_gauge_family("yuzu_fleet_spark_disabled");
    metrics.clear_gauge_family("yuzu_fleet_spark_failed");
    metrics.clear_gauge_family("yuzu_fleet_spark_mechanisms");
    metrics.clear_gauge_family("yuzu_fleet_spark_armed_faulted");
    metrics.clear_gauge_family("yuzu_fleet_spark_watch_faults");
    metrics.clear_gauge_family("yuzu_fleet_spark_queued_dropped");
    metrics.clear_gauge_family("yuzu_fleet_spark_consumer_errors");
    metrics.clear_gauge_family("yuzu_fleet_spark_watch_rejected");
    metrics.clear_gauge_family("yuzu_fleet_spark_quarantined");
    metrics.clear_gauge_family("yuzu_fleet_spark_slow_op");
    metrics.clear_gauge_family("yuzu_fleet_spark_unsupported"); // F7, #2298 rung 2
    // #2240: categorical family, rebuilt each sweep (absent-not-zero). The two UNLABELLED backend
    // meta gauges (_reporting, _tag_rejected) are NOT cleared: they are re-set unconditionally
    // below, so a cleared-then-unpublished window can never read as "sweep did not run". The
    // LABELLED meta gauges (the net *_reporting families and the #7658 spark_fault pair) ARE
    // cleared and republished: they must be, so an os that stops reporting leaves no stale series
    // (the registry has no per-label removal). That all happens inside one mu_ hold, but a scrape
    // takes only the registry lock, so a scrape can land between a clear and the republish; the
    // net families clear at the top (a window of the whole sweep) and the spark_fault family
    // clears immediately before its publish (a window of a few registry lock acquisitions).
    metrics.clear_gauge_family(kGuardianBackendGauge);
    // Guardian durable lifecycle-journal telemetry (#2298 gate 3). Same rule, and it
    // bites hardest here: the writer is sparse (a 0 counter ships no tag), so on a
    // healthy or inert fleet NOBODY reports and every family must be ABSENT. A
    // fabricated 0 on e.g. _evicted_no_send_evidence would read as "checked, no audit
    // records lost" on a fleet whose journal is not even running.
    for (const auto& m : kGuardianJournalMetrics)
        metrics.clear_gauge_family(m.gauge);
    // The journal AGE family (item 6 + #2364) clears on the same rule. Doubly so, in
    // fact: its staleness gauges are emitted every heartbeat INCLUDING 0 by a LIVE
    // worker, so a stale retained series here would misreport a fleet whose workers
    // all went dark as "fresh forever".
    for (const auto& m : kGuardianJournalAgeMetrics)
        metrics.clear_gauge_family(m.gauge);
    // Guardian M1 health-stream telemetry (#2298 gate 3, item 6d; #2993 added a 4th
    // family, #4783 added the 5th/6th/7th - legacy-sink loss visibility; #5403, #4472 and
    // #5404 added the Spark rows; kGuardianHealthMetrics is authoritative for the set) - same
    // absent-not-zero rule and same reason it bites hardest here: the writer is
    // sparse, so a healthy fleet must see every family ABSENT, never a fabricated
    // 0. The 3 legacy_sink_* families do not depend on the Spark flip (prefer_spark),
    // so they are live on an inert fleet but still sparse: absent while they read 0
    // (see guardian_health_fleet_tags.hpp).
    for (const auto& m : kGuardianHealthMetrics)
        metrics.clear_gauge_family(m.gauge);
    // #5403, #4472: the Spark claim AGE family (MAX): the pending-Disarm age and the
    // outstanding-compensation age. Same rule: the writer emits each tag only while one
    // Disarm (or one compensating teardown) is pending, so a fleet with none pending must read
    // ABSENT, and a stale series from a sweep that did have one must not outlive it.
    for (const auto& m : kGuardianHealthAgeMetrics)
        metrics.clear_gauge_family(m.gauge);
    // rung 9c PR-3: the arm-ledger re-statable-gauge pair (Decision 1) and the
    // io-ceiling monitor-only counter (Decision 3, Option B). Same absent-not-
    // zero rule: on a fleet where no agent is running spark (prefer_spark_ off
    // fleet-wide, today's default), the writer never emits either family at all,
    // so both must go fully ABSENT here, never a fabricated 0 that would read as
    // "spark arming, healthy".
    for (const auto& m : kGuardianArmMetrics)
        metrics.clear_gauge_family(m.gauge);
    for (const auto& m : kGuardianIoCeilingMetrics)
        metrics.clear_gauge_family(m.gauge);
    // #5605, #8019, #5718: the five baseline-persistence rows. Same absent-not-zero rule: row 0
    // is dormant until prefer_spark, and rows 1 to 4 are sparse (0 omits the tag), so a sweep
    // nobody reported must leave all five ABSENT, never a fabricated 0 that reads as
    // "baselines are persisting".
    for (const auto& m : kGuardianBaselineMetrics)
        metrics.clear_gauge_family(m.gauge);
    // #3663: the dedup-store capacity MAX is the one dedup gauge that is ABSENT-not-zero (a
    // per-agent reading that nobody may report). The dedup agent COUNTS are server-owned counts
    // published every sweep, 0 included, so they need no clear (same as the OTA gauge).
    metrics.clear_gauge_family(kDedupRowsMaxGauge);
    // #7658: the Spark runtime catch-counter fault trio is NOT cleared here: every gauge of the
    // family carries the `os` label and is cleared and re-published as one block at the END of
    // this pass (see "the Spark runtime catch-counter fault trio" below), so a scrape cannot land
    // between a top-of-sweep clear and a bottom-of-sweep publish.

    // Aggregate
    std::unordered_map<std::string, int> os_counts;
    std::unordered_map<std::string, int> arch_counts;
    std::unordered_map<std::string, int> version_counts;
    double total_commands = 0.0;
    int healthy_count = 0;
    int dex_observer_disarmed = 0;
    double total_dex_observed = 0.0;
    // A4: per-agent device-utilization samples from the heartbeat perf tags.
    std::vector<double> perf_cpu, perf_commit, perf_disk_lat;
    // C-S2: the reporting population counts agents contributing ANY of the
    // three metrics — the same reports_any definition DexPerfFleetNow uses,
    // so the gauge and the Performance tab's Reporting card agree.
    int perf_reporting = 0;
    // C1: the SAME samples, additionally bucketed by normalize_os so
    // recompute_perf_os_gauges can export per-OS families — parallel maps,
    // not a restructure of the flat vectors above (the existing four
    // yuzu_fleet_perf_* families stay on their original, untouched path).
    std::unordered_map<std::string, std::vector<double>> perf_cpu_os, perf_commit_os,
        perf_disk_lat_os;
    std::unordered_map<std::string, int> perf_reporting_os;
    // Network heartbeat facts (slice 3) — same shared validators as the
    // /network read model (per-device parity); the dashboard is OS-blended while
    // these gauges are per-OS, so a mixed-fleet aggregate differs by design.
    // Per-OS so the fleet net gauges are never a cross-OS blend: a Windows
    // interval retransmit rate (system-wide, loopback-inclusive, biased low — see
    // network.md/#1465) and a Linux per-connection rate must not average into one
    // number an alert can't decompose (gov sre/consistency/UP-2). Keyed by the
    // agent's `yuzu.os` ("unknown" if unreported), matching yuzu_fleet_agents_by_os.
    std::unordered_map<std::string, std::vector<double>> net_rtt_os, net_retrans_os, net_tput_os;
    std::unordered_map<std::string, int> net_reporting_os, net_degraded_os, net_degraded_reporting_os;
    // The interval retransmit RATE is gauge-eligible only on OSes whose signal is
    // loss-validated. Linux is validated (netem). The Windows rate is system-wide
    // (loopback-inclusive), biased low, and UNVALIDATED (#1465) — so it is WITHHELD
    // from the alerting gauge (it still shows on the /network page + REST, caveated)
    // until validated. RTT is Linux-only anyway; throughput is a real counter on
    // every OS — both stay eligible. Flip this when #1465 validates Windows.
    // NOTE this is DATA HYGIENE (keep an honest Windows agent's biased signal out of
    // the alerting gauge), NOT an authz control: `os` is an enrolled agent's
    // self-reported tag, so a spoofed os="linux" is the same accepted risk as any
    // heartbeat-sourced gauge — the trust boundary is enrollment, not this tag.
    auto retrans_gauge_eligible = [](const std::string& os) { return os == "linux"; };
    // SparkEngine fleet telemetry (ADR-0021 rung 1) — per-OS, and per-{OS,mechanism}
    // for the type-scoped counters. `spark_reporting_os` counts agents running the
    // engine (denominator); `spark_mech_os[os][mechanism]` counts agents whose
    // capability includes that mechanism (from the spark_mechs CSV). The counter
    // maps accumulate the fleet SUM of each cumulative agent counter (a snapshot; an
    // absent {os}/{os,mechanism} series means no agent reported it — 0 by absence).
    std::unordered_map<std::string, int> spark_reporting_os;
    /// Agents that ARE rung-1+ but are not running spark, split by cause:
    /// `disabled` = deliberate (--spark-disable); `failed` = boot-time instantiation
    /// threw and the agent degraded to no-spark. A FAILED agent is the one that must
    /// never hide — see the rollup below (Gate-4 consistency + UP-10).
    std::unordered_map<std::string, int> spark_disabled_os, spark_failed_os;
    std::unordered_map<std::string, std::unordered_map<std::string, int>> spark_mech_os;
    std::unordered_map<std::string, double> spark_armed_faulted_os, spark_watch_faults_os,
        spark_queued_dropped_os, spark_consumer_errors_os;
    std::unordered_map<std::string, std::unordered_map<std::string, double>> spark_watch_rejected_om,
        spark_quarantined_om, spark_slow_op_om, spark_unsupported_om;
    // Per-{mechanism,metric} spark tag keys are loop-invariant across agents AND
    // cycles — build the 3×4 once, not per agent per 15s sweep (gov perf-S1). Indexed
    // [mechanism][metric] in kSparkMechTokens / kSparkMetricTokens order. Function-
    // static: recompute_metrics is single-threaded, and static-local init is
    // thread-safe regardless.
    //
    // Sizes are DERIVED from the token arrays, never hardcoded. spark_fleet_tags.hpp
    // instructs future authors to extend kSparkMechTokens "in lockstep" when a new
    // mechanism lands (e.g. a macOS FSEvents `file` mechanism) — but with a literal 3
    // here, doing exactly that compiled clean and the new token was NEVER READ,
    // silently reproducing the zero-reporting drift the instruction exists to prevent.
    // (governance Gate-3: found independently by cpp-expert and cross-platform.)
    static constexpr std::size_t kNMech = std::size(kSparkMechTokens);
    static constexpr std::size_t kNMetric = std::size(kSparkMetricTokens);
    static const std::array<std::array<std::string, kNMetric>, kNMech> spark_mech_metric_keys = [] {
        std::array<std::array<std::string, kNMetric>, kNMech> keys;
        for (std::size_t mi = 0; mi < kNMech; ++mi)
            for (std::size_t ki = 0; ki < kNMetric; ++ki)
                keys[mi][ki] = spark_type_metric_tag(kSparkMechTokens[mi], kSparkMetricTokens[ki]);
        return keys;
    }();
    // Guardian durable lifecycle-journal telemetry (#2298 gate 3). Table-driven off
    // kGuardianJournalMetrics so the clear (above), the accumulate (in the loop) and
    // the publish (below) can never drift out of step with each other or with the
    // describe() block in server.cpp - adding a signal is ONE table row.
    //
    // UNLABELLED fleet sums: these are integrity/loss signals, so the question is "did
    // ANY endpoint lose a record", which a flat sum answers. No `os` split (contrast
    // the net/spark families) means no agent-controlled label and so no cardinality
    // exposure at all.
    //
    // `reported` is tracked SEPARATELY from the sum rather than inferring "sum > 0 ->
    // somebody reported". They differ in exactly one case: a non-conforming agent that
    // emits an explicit "0" (the real writer is sparse and never does). That IS a
    // report of zero and publishing 0 is the honest reading; inferring from the sum
    // would suppress it and misreport a reporting fleet as absent.
    std::array<double, kNGuardianJournalMetrics> gj_sum{};
    std::array<bool, kNGuardianJournalMetrics> gj_reported{};
    // The AGE family accumulates as MAX, never SUM - the first non-SUM fleet rollup in
    // this function, so stated plainly: a fleet SUM of ages is meaningless (two agents
    // 30 s stale would read as one agent 60 s stale), and the fleet question these
    // answer is "how bad is the WORST endpoint". The op lives here in the consumer
    // because the row struct deliberately has no op field (see the table's comment in
    // guardian_journal_fleet_tags.hpp). `reported` gates publish exactly like the SUM
    // family: MAX over an empty set is absence, never a fabricated 0.
    std::array<double, kNGuardianJournalAgeMetrics> gja_max{};
    std::array<bool, kNGuardianJournalAgeMetrics> gja_reported{};
    // Meta-signals ABOUT the rollup (guardian_journal_fleet_tags.hpp). Published
    // unconditionally, including at 0, unlike the 33 - they are server-owned counts
    // that always have a true value, so 0 is a measurement, not a fabricated zero.
    // `gj_reporting` is the coverage denominator absence otherwise hides; without it a
    // dark telemetry pipeline is indistinguishable from a healthy quiet fleet.
    // `gj_tag_rejected` makes the forged-value parse's drop visible: a rejected value
    // used to vanish silently, and if the rejected agent were the only reporter its
    // family went absent, which reads as clean (governance Gate-4 UP-16 / Gate-5 CH-6).
    int gj_reporting = 0;
    int gj_tag_rejected = 0;
    // std::string twins of the table's C-string tag keys: get_view takes
    // const std::string&, so passing the char* directly would heap-construct a
    // temporary key per lookup - 33 per agent per sweep. Built once (same pattern,
    // and the same governance finding, as spark_mech_metric_keys above). It IS
    // registered for static destruction (non-trivial destructor), which is safe only
    // because health_recompute_thread_ - the sole production reader - is joined in
    // ServerImpl::stop() before exit; there is no std::exit/abort shutdown path.
    static const std::array<std::string, kNGuardianJournalMetrics> gj_keys = [] {
        std::array<std::string, kNGuardianJournalMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianJournalMetrics; ++i)
            keys[i] = kGuardianJournalMetrics[i].tag;
        return keys;
    }();
    // Same static-destruction-safety rationale as gj_keys directly above.
    static const std::array<std::string, kNGuardianJournalAgeMetrics> gja_keys = [] {
        std::array<std::string, kNGuardianJournalAgeMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianJournalAgeMetrics; ++i)
            keys[i] = kGuardianJournalAgeMetrics[i].tag;
        return keys;
    }();
    // Guardian M1 health-stream telemetry (#2298 gate 3, item 6d) - table-driven off
    // kGuardianHealthMetrics exactly like the journal family above: unlabelled fleet
    // SUM (no os split, no agent-controlled cardinality), `reported` tracked
    // separately from the sum for the same non-conforming-explicit-"0" reason.
    std::array<double, kNGuardianHealthMetrics> gh_sum{};
    std::array<bool, kNGuardianHealthMetrics> gh_reported{};
    // rung 9c PR-3: the arm-ledger pair (Decision 1). SUM accumulate - same
    // mechanical shape as the 33-row journal counter family (gj_sum above)
    // despite being RE-STATABLE gauges rather than monotonic counters on the
    // agent side: this reader only ever sees one CURRENT value per agent per
    // sweep either way, so "sum the current values" is correct regardless of
    // whether the agent-side field is cumulative or re-statable.
    std::array<double, kNGuardianArmMetrics> ga_sum{};
    std::array<bool, kNGuardianArmMetrics> ga_reported{};
    int ga_reporting = 0;
    int ga_tag_rejected = 0;
    static const std::array<std::string, kNGuardianArmMetrics> ga_keys = [] {
        std::array<std::string, kNGuardianArmMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianArmMetrics; ++i)
            keys[i] = kGuardianArmMetrics[i].tag;
        return keys;
    }();
    // rung 9c PR-3 (Decision 3, Option B): the io-ceiling monitor-only counter.
    // Genuinely cumulative on the agent side, same SUM shape as the journal
    // family mechanically AND semantically.
    std::array<double, kNGuardianIoCeilingMetrics> gioc_sum{};
    std::array<bool, kNGuardianIoCeilingMetrics> gioc_reported{};
    int gioc_reporting = 0;
    int gioc_tag_rejected = 0;
    static const std::array<std::string, kNGuardianIoCeilingMetrics> gioc_keys = [] {
        std::array<std::string, kNGuardianIoCeilingMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianIoCeilingMetrics; ++i)
            keys[i] = kGuardianIoCeilingMetrics[i].tag;
        return keys;
    }();
    // #5605, #8019, #5718: the five baseline-persistence rows (see guardian_baseline_fleet_tags.hpp for
    // the shapes). gbp_ (not gb_) because gb_reporting/gb_tag_rejected below already belong to the
    // yuzu.guardian_backend family. `gbp_reporting` counts an agent only when row 0 parsed.
    std::array<double, kNGuardianBaselineMetrics> gbp_sum{};
    std::array<bool, kNGuardianBaselineMetrics> gbp_reported{};
    int gbp_reporting = 0;
    int gbp_tag_rejected = 0;
    static const std::array<std::string, kNGuardianBaselineMetrics> gbp_keys = [] {
        std::array<std::string, kNGuardianBaselineMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianBaselineMetrics; ++i)
            keys[i] = kGuardianBaselineMetrics[i].tag;
        return keys;
    }();
    // #2240: yuzu.guardian_backend. A categorical partition count: each recognised agent is in
    // exactly one {os,backend} bucket. gb_reporting is the valid-tag denominator, gb_tag_rejected
    // the non-empty-but-unparseable count (never bucketed, never `legacy`).
    std::unordered_map<std::string, std::array<int, kNGuardianBackendTokens>> guardian_backend_os;
    int gb_reporting = 0;
    int gb_tag_rejected = 0;
    // Same static-destruction-safety rationale as gj_keys above: built once, get_view takes a
    // const std::string& so the C-string constant would otherwise heap-construct a key per agent.
    static const std::string kKeyGuardianBackend{kGuardianBackendTag};
    int gh_reporting = 0;
    int gh_tag_rejected = 0;
    // #7658: the Spark runtime catch-counter fault trio (kGuardianSparkFaultMetrics): a COUNT OF
    // AGENTS per normalized `os`, not a sum. One bucket per os the sweep saw (bounded: the closed
    // normalize_os set). `reporting` is the denominator: the presence tag parsed AND all three tags
    // present. `rejected` is the agents with a refused value OR a partial set (so an agent can be
    // in both, when its set is complete but a sibling value was refused). `counts[i]` is the
    // reporting agents whose row-i value is above 0.
    struct GuardianSparkFaultOsBucket {
        int reporting = 0;
        int rejected = 0;
        std::array<int, kNGuardianSparkFaultMetrics> counts{};
    };
    std::unordered_map<std::string, GuardianSparkFaultOsBucket> gsf_os;
    // Same static-destruction-safety rationale as gj_keys above.
    static const std::array<std::string, kNGuardianSparkFaultMetrics> gsf_keys = [] {
        std::array<std::string, kNGuardianSparkFaultMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianSparkFaultMetrics; ++i)
            keys[i] = kGuardianSparkFaultMetrics[i].tag;
        return keys;
    }();
    // #7658: the File mechanism's directory-identity verification set (kSparkFileVerifyRows): the
    // same COUNT OF AGENTS per normalized `os` shape as the fault trio above, read through the
    // shared closed-set helper. One bucket per os the sweep saw, built from THIS sweep only.
    std::unordered_map<std::string, SparkCountOsBucket<kNSparkFileVerifyRows>> sfv_os;
    // Same static-destruction-safety rationale as gj_keys above.
    static const std::array<std::string, kNSparkFileVerifyRows> sfv_keys = [] {
        std::array<std::string, kNSparkFileVerifyRows> keys;
        for (std::size_t i = 0; i < kNSparkFileVerifyRows; ++i)
            keys[i] = kSparkFileVerifyRows[i].tag;
        return keys;
    }();
    // #10159: the Spark fix path set (kGuardianSparkFixRows), a count of agents per os.
    std::unordered_map<std::string, SparkCountOsBucket<kNGuardianSparkFixRows>> gfix_os;
    static const std::array<std::string, kNGuardianSparkFixRows> gfix_keys = [] {
        std::array<std::string, kNGuardianSparkFixRows> keys;
        for (std::size_t i = 0; i < kNGuardianSparkFixRows; ++i)
            keys[i] = kGuardianSparkFixRows[i].tag;
        return keys;
    }();
    // #7658 PR 3: the Registry mechanism's path-verification set (kSparkRegistryVerifyRows plus its
    // one MAX row): a count of agents per normalized `os` for the seven count rows and the fleet
    // MAXIMUM of the lane gauge, one combined bucket per os built from THIS sweep only.
    std::unordered_map<std::string, SparkCountMaxOsBucket<kNSparkRegistryVerifyRows,
                                                          kNSparkRegistryVerifyMaxRows>>
        srv_os;
    // Same static-destruction-safety rationale as gj_keys above.
    static const std::array<std::string, kNSparkRegistryVerifyRows> srv_keys = [] {
        std::array<std::string, kNSparkRegistryVerifyRows> keys;
        for (std::size_t i = 0; i < kNSparkRegistryVerifyRows; ++i)
            keys[i] = kSparkRegistryVerifyRows[i].tag;
        return keys;
    }();
    static const std::array<std::string, kNSparkRegistryVerifyMaxRows> srv_max_keys = [] {
        std::array<std::string, kNSparkRegistryVerifyMaxRows> keys;
        for (std::size_t i = 0; i < kNSparkRegistryVerifyMaxRows; ++i)
            keys[i] = kSparkRegistryVerifyMaxRows[i].tag;
        return keys;
    }();
    // Same static-destruction-safety rationale as gj_keys above.
    static const std::array<std::string, kNGuardianHealthMetrics> gh_keys = [] {
        std::array<std::string, kNGuardianHealthMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianHealthMetrics; ++i)
            keys[i] = kGuardianHealthMetrics[i].tag;
        return keys;
    }();
    // #5403, #4472: the health family's AGE rows (kGuardianHealthAgeMetrics) accumulate as
    // MAX, never SUM, exactly like the journal age family (gja_max): a sum of ages is
    // meaningless and the question is "how long has the worst endpoint's Disarm (or
    // compensating teardown) been pending". `reported` gates publish, so
    // MAX over an empty set is absence, never a fabricated 0.
    std::array<double, kNGuardianHealthAgeMetrics> gha_max{};
    std::array<bool, kNGuardianHealthAgeMetrics> gha_reported{};
    // Same static-destruction-safety rationale as gj_keys above.
    static const std::array<std::string, kNGuardianHealthAgeMetrics> gha_keys = [] {
        std::array<std::string, kNGuardianHealthAgeMetrics> keys;
        for (std::size_t i = 0; i < kNGuardianHealthAgeMetrics; ++i)
            keys[i] = kGuardianHealthAgeMetrics[i].tag;
        return keys;
    }();
    // `yuzu.os` is an agent-CONTROLLED heartbeat tag; using it raw as a metric
    // label lets a malicious/buggy agent spray unbounded {os=...} series (a
    // Prometheus cardinality DoS). Allowlist it to the values a real agent emits
    // (kAgentOs: windows/linux/darwin) before it becomes a label — anything else
    // collapses to "other", empty to "unknown". Bounds cardinality to 5 values.
    // (by_arch/by_version carry the same raw-tag exposure — broader fix incl. a
    // registry per-family series cap tracked in #1472.)
    auto normalize_os = [](const std::string& os) -> std::string {
        if (os == "windows" || os == "linux" || os == "darwin")
            return os;
        return os.empty() ? "unknown" : "other";
    };

    int ota_signature_refusing = 0;
    int echo_db_corruption_agents = 0;               // #1567
    // Agents whose Echo database is offline, by reason (kEchoStorageOfflineReasons order).
    std::array<int, kEchoStorageOfflineReasons.size()> echo_storage_offline{};
    std::map<std::string, int64_t> plugin_init_failed; // #1567: plugin -> agents
    // Tokens summed under plugin="unknown" (a well-formed name outside the catalogue), and the
    // AGENTS that sent at least one token the label dropped, per reason (the rejected gauge).
    int64_t plugin_init_unknown = 0;
    int plugin_reject_unknown = 0;
    int plugin_reject_malformed = 0;
    int plugin_reject_over_cap = 0;
    // #5332: agents whose daily sync of a source is skipping, one series per source. Only
    // `protection` sets a skip reason in this build, so `installed_software` publishes 0. The tag
    // keys are std::string because get_view below takes const std::string&.
    struct SyncSkipSource {
        std::string source;
        std::string key;
    };
    static const std::array<SyncSkipSource, 2> kSyncSkip{
        {{"installed_software", "yuzu.sync.installed_software.skip_streak"},
         {"protection", "yuzu.sync.protection.skip_streak"}}};
    std::array<int, kSyncSkip.size()> sync_skipping{};

    // #3663: agent command-dedup store telemetry. Counts of AGENTS (not sums of per-process
    // counters), published every sweep including 0, so a flat 0 is a measurement;
    // `dedup_reporting` is the denominator that says whether anyone is being measured and
    // `dedup_tag_rejected` makes a dropped forged value visible (see dedup_fleet_tags.hpp).
    std::array<int, kNDedupAgentCountMetrics> dedup_agent_counts{};
    int dedup_reporting = 0;
    int dedup_tag_rejected = 0;
    unsigned long long dedup_rows_max = 0;
    bool dedup_rows_reported = false;
    // std::string twins of the table's C-string tag keys: unordered_map::find takes the key
    // type, so passing the char* would heap-construct a temporary key per lookup, per agent,
    // per sweep. Built once; same pattern, and the same static-destruction reasoning, as
    // gj_keys below (the sole production reader, health_recompute_thread_, is joined in
    // ServerImpl::stop() before exit).
    static const std::array<std::string, kNDedupAgentCountMetrics> dedup_keys = [] {
        std::array<std::string, kNDedupAgentCountMetrics> keys;
        for (std::size_t i = 0; i < kNDedupAgentCountMetrics; ++i)
            keys[i] = kDedupAgentCountMetrics[i].tag;
        return keys;
    }();
    static const std::string dedup_rows_key{kDedupRowsTag};
    // std::string twin of the C-string tag key (same reason as dedup_keys above).
    static const std::string echo_storage_offline_key{kEchoTagStorageOffline};

    for (const auto& [id, snap] : snapshots_) {
        ++healthy_count;

        auto get = [&](const std::string& key) -> std::string {
            auto it = snap.status_tags.find(key);
            return it != snap.status_tags.end() ? it->second : "";
        };

        // Read via find() rather than get(): the comment below explains that get()
        // memcpy's every value it touches, on every agent, on every sweep. We need
        // only "is this non-zero", so compare in place and copy nothing.
        if (auto it = snap.status_tags.find("yuzu.ota_signature_refused");
            it != snap.status_tags.end() && !it->second.empty() && it->second != "0")
            ++ota_signature_refusing;

        // #1567: agents whose plugin-published corruption total parses > 0, and the
        // per-plugin count of agents reporting a failed init. Both tags are
        // agent-controlled: bounded token count, in-place reads (no copies).
        if (auto it = snap.status_tags.find(kEchoTagCorruptionTotal);
            it != snap.status_tags.end() && parse_echo_corruption_total(it->second))
            ++echo_db_corruption_agents;
        // Echo loaded offline (a failed or space-starved v10 migration, retried in the background):
        // in-place read, no copy; the value is agent-controlled so it maps to a closed label set.
        if (auto it = snap.status_tags.find(echo_storage_offline_key); it != snap.status_tags.end())
            if (const auto idx = parse_echo_storage_offline(it->second))
                ++echo_storage_offline[*idx];
        if (auto it = snap.status_tags.find("yuzu.plugins_failed");
            it != snap.status_tags.end() && !it->second.empty()) {
            std::string_view rest{it->second};
            int tokens = 0;
            // #1567 round-2: dedupe within THIS agent's tag value before counting.
            // An honest agent never repeats a plugin name (plugins_failed_ is a
            // set, one entry per failed plugin), so this only matters for a
            // malformed or compromised agent sending e.g. "echo,echo" — without the
            // dedupe that one agent would inflate yuzu_fleet_plugin_init_failed by
            // its repeat count instead of by 1. `seen_this_agent` holds views into
            // `it->second`, which outlives this block.
            std::unordered_set<std::string_view> seen_this_agent;
            bool agent_unknown = false;
            bool agent_malformed = false;
            while (!rest.empty() && tokens < 32) {
                ++tokens; // every split counts toward the cap, valid or not
                const auto comma = rest.find(',');
                const auto tok = rest.substr(0, comma);
                rest = comma == std::string_view::npos ? std::string_view{}
                                                       : rest.substr(comma + 1);
                if (tok.empty())
                    continue;
                if (tok.size() > 64 ||
                    !std::all_of(tok.begin(), tok.end(), [](char ch) {
                        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                               (ch >= '0' && ch <= '9') || ch == '_';
                    })) {
                    agent_malformed = true;
                    continue;
                }
                if (!seen_this_agent.insert(tok).second)
                    continue; // already counted for this agent this sweep
                // The label is server-chosen: a name the catalogue does not know is summed
                // under "unknown" (not a catalogue name, so it can never collide with one),
                // never given a series of its own (an unwired store knows no names).
                if (!known_plugins_.contains(tok)) {
                    ++plugin_init_unknown;
                    agent_unknown = true;
                    continue;
                }
                ++plugin_init_failed[std::string{tok}];
            }
            // Tokens remain after the 32-split cap: not read, not scanned (an unbounded tag
            // value is never walked past the cap), reported once per agent.
            const bool agent_over_cap = !rest.empty();
            plugin_reject_unknown += agent_unknown;
            plugin_reject_malformed += agent_malformed;
            plugin_reject_over_cap += agent_over_cap;
        }

        // Non-copying accessor. Every tag VALUE is fully agent-controlled and bounded only
        // by the 4 MB gRPC frame, so `get()` above memcpy's it on every lookup, on every
        // agent, on every 15s sweep — under mu_, the lock heartbeat ingest and every
        // dashboard/REST fleet read also take. The spark CSV's 64-byte cap does NOT close
        // that: it removes the SCAN, not the COPY, because the copy happens before the cap
        // is ever tested (governance Gate-2 security).
        //
        // Used by the spark rollup below so spark contributes no copy. The pre-existing
        // consumers still use `get()` — converting them is a wider change, and the REAL fix
        // is an INGEST bound (AgentHealthStore::upsert still deep-copies the entire tag map
        // with no key-count or value-length cap), which benefits every tag family at once
        // and is tracked as the heartbeat-tag ingest-bound follow-up (issue drafted at
        // governance; number assigned at filing). Do not read this as "the ingest DoS
        // is closed".
        //
        // Safe: mu_ is held for the whole of recompute_metrics (lock at the top of the
        // function), so snap.status_tags is stable and the view outlives every use here.
        auto get_view = [&](const std::string& key) -> std::string_view {
            auto it = snap.status_tags.find(key);
            return it != snap.status_tags.end() ? std::string_view{it->second} : std::string_view{};
        };
        // std::string twins of the fixed kSparkTag* C-string keys: get_view takes
        // const std::string&, so passing the char* constants directly would heap-
        // construct a temporary key per lookup, per spark-reporting agent, per sweep
        // (7 lookups x agents x 4/min). Function-static: built once, same pattern as
        // spark_mech_metric_keys above. (governance Gate-3 cpp-expert N-2.)
        static const std::string kKeySparkRunning{kSparkTagRunning};
        static const std::string kKeySparkMechs{kSparkTagMechs};
        static const std::string kKeySparkArmedFaulted{kSparkTagArmedFaulted};
        static const std::string kKeySparkWatchFaults{kSparkTagWatchFaults};
        static const std::string kKeySparkQueuedDropped{kSparkTagQueuedDropped};
        static const std::string kKeySparkConsumerErrors{kSparkTagConsumerErrors};
        static const std::string kKeySparkDisabled{kSparkTagDisabled};

        // #5332: agents whose daily-sync source is skipping (skip_streak > 0). Same
        // digits-only/>0 rule as the echo total above; its 18-char cap vs the emitter's 6 is
        // harmless - the value is only counted, never summed or labelled.
        // The agent emitter (#5327) is generic over every registered sync source; kSyncSkip lists
        // the sources this sweep counts.
        for (std::size_t i = 0; i < kSyncSkip.size(); ++i)
            if (parse_echo_corruption_total(get_view(kSyncSkip[i].key)))
                ++sync_skipping[i];

        // #3663: agent command-dedup store. Absent tag = this agent does not report it (an
        // older agent): skipped, neither counted nor rejected. A PRESENT tag is classified once
        // and the verdict is mutually exclusive: rejected (forged / malformed), or a valid
        // reading that either counts the agent or does not. In-place reads, no copies.
        {
            bool dedup_agent_rejected = false;
            for (std::size_t i = 0; i < kNDedupAgentCountMetrics; ++i) {
                const auto it = snap.status_tags.find(dedup_keys[i]);
                if (it == snap.status_tags.end())
                    continue;
                switch (classify_dedup_value(kDedupAgentCountMetrics[i].kind, it->second)) {
                case DedupVerdict::kRejected:
                    dedup_agent_rejected = true;
                    break;
                case DedupVerdict::kCounted:
                    ++dedup_agent_counts[i];
                    if (i == kDedupPresenceIndex)
                        ++dedup_reporting;
                    break;
                case DedupVerdict::kNotCounted:
                    if (i == kDedupPresenceIndex)
                        ++dedup_reporting;
                    break;
                }
            }
            if (const auto it = snap.status_tags.find(dedup_rows_key);
                it != snap.status_tags.end()) {
                if (const auto rows = parse_dedup_value(it->second)) {
                    dedup_rows_max = std::max(dedup_rows_max, *rows);
                    dedup_rows_reported = true;
                } else {
                    dedup_agent_rejected = true;
                }
            }
            if (dedup_agent_rejected)
                ++dedup_tag_rejected;
        }

        auto os_val = get("yuzu.os");
        if (!os_val.empty())
            os_counts[normalize_os(os_val)]++;

        auto arch_val = get("yuzu.arch");
        if (!arch_val.empty())
            arch_counts[arch_val]++;

        auto ver_val = get("yuzu.agent_version");
        if (!ver_val.empty())
            version_counts[ver_val]++;

        // std::stod does NOT throw on "inf"/"nan" — it returns the non-finite value,
        // which a single (rogue/buggy) agent could use to poison a fleet-wide gauge for
        // every operator until it ages out. Accept only finite, non-negative counts.
        auto add_finite_count = [](double& acc, const std::string& s) {
            try {
                double v = std::stod(s);
                if (std::isfinite(v) && v >= 0.0)
                    acc += v;
            } catch (...) {}
        };

        auto cmd_val = get("yuzu.commands_executed");
        if (!cmd_val.empty())
            add_finite_count(total_commands, cmd_val);

        // DEX signal observer: an agent (DEX enabled; Windows, Linux or macOS) reporting "0"
        // failed to arm (or a channel went deaf at runtime). The tag is only emitted by such
        // agents (see agent heartbeat), so absent / other values are correctly not counted as a
        // fault.
        if (get(std::string(kDexObserverArmedTag)) == "0")
            ++dex_observer_disarmed;

        auto dex_val = get("yuzu.dex_observed");
        if (!dex_val.empty())
            add_finite_count(total_dex_observed, dex_val);

        // A4 perf tags — validation rules live in dex_perf_rules.hpp, SHARED
        // with the F2a /dex Performance read model so the Prometheus gauges
        // and the in-product view can never disagree on the same sample.
        // C1: each sample also feeds the *_os twin (same normalize_os the net
        // families use) for recompute_perf_os_gauges — one parse, two pushes.
        const std::string perf_os = normalize_os(os_val);
        bool perf_reported_any = false;
        if (auto v = parse_perf_cpu_pct(get(kPerfTagCpuPct))) {
            perf_cpu.push_back(*v);
            perf_cpu_os[perf_os].push_back(*v);
            perf_reported_any = true;
        }
        if (auto v = parse_perf_commit_pct(get(kPerfTagCommitPct))) {
            perf_commit.push_back(*v);
            perf_commit_os[perf_os].push_back(*v);
            perf_reported_any = true;
        }
        if (auto v = parse_perf_disk_lat_ms(get(kPerfTagDiskLatMs))) {
            perf_disk_lat.push_back(*v);
            perf_disk_lat_os[perf_os].push_back(*v);
            perf_reported_any = true;
        }
        if (perf_reported_any) {
            ++perf_reporting;
            ++perf_reporting_os[perf_os];
        }

        // Network facts — validators shared with network_perf_model.cpp; bucketed
        // by the agent's OS so the rollup stays per-OS (never a cross-OS blend).
        const std::string net_os = normalize_os(os_val);
        bool net_reported_any = false;
        if (auto v = parse_net_rtt_ms(get(kNetTagRttP50Ms))) {
            net_rtt_os[net_os].push_back(*v);
            net_reported_any = true;
        }
        if (auto v = parse_net_retrans_pct(get(kNetTagRetransPct))) {
            // Device DID report a retransmit fact (counts toward net_reporting and
            // shows on the page/REST), but only validated-OS rates feed the gauge.
            if (retrans_gauge_eligible(net_os))
                net_retrans_os[net_os].push_back(*v);
            net_reported_any = true;
        }
        if (auto v = parse_net_throughput_bps(get(kNetTagThroughputBps))) {
            net_tput_os[net_os].push_back(*v);
            net_reported_any = true;
        }
        if (net_reported_any) {
            ++net_reporting_os[net_os];
            // Count degraded only for devices that reported a metric (a forged
            // net_degraded=1 with no valid metric must not exceed the reporting
            // denominator — UP-9). `net_degraded_reporting_os` tracks whether ANY
            // agent of an OS emitted the tag at all, so the gauge can go absent
            // (not 0) when none do — the steady state (the tag is retired; only old
            // agents mid-rolling-upgrade still emit it).
            if (auto d = parse_net_degraded(get(kNetTagDegraded))) {
                ++net_degraded_reporting_os[net_os];
                if (*d)
                    ++net_degraded_os[net_os];
            }
        }

        // SparkEngine fleet telemetry (ADR-0021 rung 1). Bucketed by the same normalized
        // `net_os` (never a cross-OS blend). spark_running is the reporting denominator;
        // spark_mechs (CSV of registered AND FUNCTIONAL mechanism types) gives the
        // per-{os,mechanism} capability; the counters are sparse (absent == 0, never a
        // fabricated 0).
        //
        // NOTE --spark-disable does NOT omit all spark tags — an earlier comment here said
        // so, and that WAS the behaviour, which is exactly why a fleet-wide spark BOOT
        // FAILURE used to be invisible (it emitted nothing, identical to a deliberate
        // opt-out). A disabled agent now reports running=0 + disabled=1; see the else-if
        // below. (governance Gate-3 architect.)
        //
        // Reads go through get_view() — no copy of an agent-controlled value.
        // STRICT parse: only the exact tokens "1" and "0" mean anything. Anything else —
        // "true", " 1", "01", a value from a future rung an old server does not know — is
        // NotReported and contributes to NOTHING. Bucketing unknown values as not-running
        // would drop them into yuzu_fleet_spark_failed{os}, the one gauge documented
        // "alert on it" (Gate-4 UP-6 / consistency C-2).
        const SparkRunState spark_state = parse_spark_running(get_view(kKeySparkRunning));
        if (spark_state == SparkRunState::Running) {
            ++spark_reporting_os[net_os];
            // Capability: split the mechs CSV, bucket each recognised token so the
            // fleet sees how many agents of this OS list each mechanism. An absent
            // {os,mechanism} series means no reporting agent lists it (unsupported,
            // failed to register, or inert), not necessarily that the OS lacks it.
            for (const auto& tok : spark_mechs_from_csv(get_view(kKeySparkMechs)))
                ++spark_mech_os[net_os][tok];
            // Engine-level cumulative counters (absent == 0).
            if (auto v = parse_spark_count(get_view(kKeySparkArmedFaulted)))
                spark_armed_faulted_os[net_os] += *v;
            if (auto v = parse_spark_count(get_view(kKeySparkWatchFaults)))
                spark_watch_faults_os[net_os] += *v;
            if (auto v = parse_spark_count(get_view(kKeySparkQueuedDropped)))
                spark_queued_dropped_os[net_os] += *v;
            if (auto v = parse_spark_count(get_view(kKeySparkConsumerErrors)))
                spark_consumer_errors_os[net_os] += *v;
            // Per-mechanism-type health counters. Keys are the precomputed
            // loop-invariants (perf-S1), read by the NAMED indices in
            // spark_fleet_tags.hpp (kSparkMetricIdx*), each pinned to its
            // kSparkMetricTokens slot by a static_assert there - a future reorder
            // or insertion fails to compile here rather than silently misattributing
            // one health signal's fleet sum into another gauge family (governance
            // finding, F7/#2298: consistency-auditor C1 / architect). The first
            // three back the fleet alerts and are agent-side CUMULATIVE counters
            // (only grow until agent restart), so their fleet sum can only grow
            // too. unsupported (F7, #2298 rung 2) is a CURRENT gauge instead -
            // GuardianEngine reports a live snapshot each heartbeat, not a running
            // total, so its fleet sum can genuinely decrease. set_mech_gauge below
            // (.set(), never delta-accumulated across sweeps) is identical for all
            // four either way; the distinction is purely in what the agent-reported
            // VALUE means, not in how the server publishes it.
            for (std::size_t mi = 0; mi < kNMech; ++mi) {
                const char* mech = kSparkMechTokens[mi];
                if (auto v = parse_spark_count(
                        get_view(spark_mech_metric_keys[mi][kSparkMetricIdxWatchRejected])))
                    spark_watch_rejected_om[net_os][mech] += *v;
                if (auto v = parse_spark_count(
                        get_view(spark_mech_metric_keys[mi][kSparkMetricIdxQuarantined])))
                    spark_quarantined_om[net_os][mech] += *v;
                if (auto v = parse_spark_count(
                        get_view(spark_mech_metric_keys[mi][kSparkMetricIdxSlowOp])))
                    spark_slow_op_om[net_os][mech] += *v;
                if (auto v = parse_spark_count(
                        get_view(spark_mech_metric_keys[mi][kSparkMetricIdxUnsupported])))
                    spark_unsupported_om[net_os][mech] += *v;
            }
        } else if (spark_state == SparkRunState::NotRunning) {
            // running == "0" — the agent IS rung-1+ and is NOT running spark. Split the
            // deliberate opt-out from a boot FAILURE: without this, a fleet-wide spark
            // boot failure is invisible (it emits nothing distinguishable from an agent
            // that was never asked to run it), which defeats rung 1's stated purpose of
            // proving the engine runs at rest. The DEX sibling already reports
            // enabled-but-deaf as `dex_observer_armed=0` rather than going quiet.
            // (governance Gate-4 consistency + UP-10.)
            // Strict split: a non-conforming spark_disabled value (e.g. "01"/"true" from a
            // forked build) is Unknown → counted in NEITHER bucket, so it can never fabricate
            // a FAILED alert. Same forged-value posture as parse_spark_running (Gate-4 UP-3).
            switch (parse_spark_disabled(get_view(kKeySparkDisabled))) {
            case SparkDisabledState::Disabled:
                ++spark_disabled_os[net_os];
                break;
            case SparkDisabledState::NotDisabled:
                ++spark_failed_os[net_os];
                break;
            case SparkDisabledState::Unknown:
                break; // garbage discriminator — page on neither
            }
        }

        // #2240: Guardian detection backend (legacy/spark/spark_failed/unwired). A categorical
        // partition by net_os. EMPTY (absent key or present-empty value) is NotReported: skipped,
        // not rejected, and never read as `legacy` (guardian_backend_fleet_tags.hpp). A non-empty
        // value outside the closed table is REJECTED: counted once, in no bucket. CLOCK: this
        // read, like the staleness prune above, keys off last_seen because the tag rides every
        // beat today; a status-beat split (H4a) must move it (see the header's CLOCK paragraph).
        if (const std::string_view backend_raw = get_view(kKeyGuardianBackend);
            !backend_raw.empty()) {
            if (const auto idx = parse_guardian_backend_token(backend_raw)) {
                ++guardian_backend_os[net_os][*idx];
                ++gb_reporting;
            } else {
                ++gb_tag_rejected;
            }
        }

        // #7658: the Spark runtime catch-counter fault trio, a count of agents per os. The bucket
        // is touched for EVERY agent so `_reporting`/`_tag_rejected` publish (0 included) for each
        // os the sweep saw. An agent is MEASURED only if its presence tag (row
        // kGuardianSparkFaultPresenceIndex) parsed AND every sibling tag is present: the agent
        // writes the presence tag LAST, so a set without it, or a presence tag without a sibling,
        // is a half-written or forged set. That is counted once in `rejected`, is NOT in
        // `reporting`, and is in no count (never a clean 0 for a counter nobody sent). A fully
        // absent trio is skipped (a legacy-path or pre-export agent). A measured agent whose
        // sibling VALUE is refused is rejected once and still in `reporting`; its valid rows count
        // and the refused row does not, never clamped. A count therefore never exceeds
        // `reporting`. In-place reads under the existing mu_ pass: no copy, no new lock, no
        // allocation per agent after the first agent of an os.
        {
            auto& bucket = gsf_os[net_os];
            bool value_rejected = false;
            bool presence_valid = false;
            std::size_t present = 0;
            std::array<bool, kNGuardianSparkFaultMetrics> counted{};
            for (std::size_t i = 0; i < kNGuardianSparkFaultMetrics; ++i) {
                const auto it = snap.status_tags.find(gsf_keys[i]);
                if (it == snap.status_tags.end())
                    continue;
                ++present;
                switch (classify_guardian_spark_fault_value(it->second)) {
                case GuardianSparkFaultVerdict::kRejected:
                    value_rejected = true;
                    break;
                case GuardianSparkFaultVerdict::kCounted:
                    counted[i] = true;
                    if (i == kGuardianSparkFaultPresenceIndex)
                        presence_valid = true;
                    break;
                case GuardianSparkFaultVerdict::kNotCounted:
                    if (i == kGuardianSparkFaultPresenceIndex)
                        presence_valid = true;
                    break;
                }
            }
            const bool measured = presence_valid && present == kNGuardianSparkFaultMetrics;
            if (value_rejected || (present > 0 && !measured))
                ++bucket.rejected;
            if (measured) {
                ++bucket.reporting;
                for (std::size_t i = 0; i < kNGuardianSparkFaultMetrics; ++i)
                    if (counted[i])
                        ++bucket.counts[i];
            }
        }

        // #7658: the File verification set, a count of agents per os. The bucket is touched for
        // EVERY agent so `_reporting`/`_tag_rejected` publish (0 included) for each os the sweep
        // saw. Measured only if the presence row (a 0/1 witness the agent writes LAST) is valid AND
        // all six tags are present; a partial set or a refused value is counted once in `rejected`
        // and a partial set is in no count. A measured agent with a refused sibling value is in
        // `reporting` AND `rejected`; its valid rows count and a count never exceeds `reporting`.
        // A fully absent set is skipped (every released agent today). Six in-place lookups under
        // the existing mu_ pass: no copy, no new lock.
        {
            auto& bucket = sfv_os[net_os];
            SparkCountSetTally tally;
            std::array<bool, kNSparkFileVerifyRows> counted{};
            tally_spark_count_rows(snap.status_tags, sfv_keys, kSparkFileVerifyPresenceIndex, tally,
                                   counted);
            if (tally.rejected(kNSparkFileVerifyRows))
                ++bucket.rejected;
            if (tally.measured(kNSparkFileVerifyRows)) {
                ++bucket.reporting;
                for (std::size_t i = 0; i < kNSparkFileVerifyRows; ++i)
                    if (counted[i])
                        ++bucket.counts[i];
            }
        }

        // #10159: the fix path set, read the same way as the File verification set above.
        {
            auto& bucket = gfix_os[net_os];
            SparkCountSetTally tally;
            std::array<bool, kNGuardianSparkFixRows> counted{};
            tally_spark_count_rows(snap.status_tags, gfix_keys, kGuardianSparkFixPresenceIndex,
                                   tally, counted);
            if (tally.rejected(kNGuardianSparkFixRows))
                ++bucket.rejected;
            if (tally.measured(kNGuardianSparkFixRows)) {
                ++bucket.reporting;
                for (std::size_t i = 0; i < kNGuardianSparkFixRows; ++i)
                    if (counted[i])
                        ++bucket.counts[i];
            }
        }

        // #7658 PR 3: the Registry verification set, a count of agents per os plus a fleet MAX.
        // The bucket is touched for EVERY agent so `_reporting`/`_tag_rejected` publish (0
        // included) for each os the sweep saw. Measured only if the presence row (a 0/1 witness
        // the agent writes LAST) is valid AND all eight tags are present; a partial set or a
        // refused value (the lane value above 16 included) is counted once in `rejected`, and a
        // partial set is in no count and no MAX. A measured agent with a refused sibling is in
        // `reporting` AND `rejected`; its valid count rows count, its refused MAX value is unused.
        // A fully absent set is skipped (every released agent today). Eight in-place lookups
        // under the existing mu_ pass: no copy, no new lock.
        accumulate_spark_count_max_set(snap.status_tags, srv_keys, kSparkRegistryVerifyPresenceIndex,
                                       srv_max_keys, kSparkRegistryVerifyMaxRows, srv_os[net_os]);

        // Guardian durable lifecycle-journal telemetry (#2298 gate 3). Unconditional -
        // unlike spark there is no posture/denominator tag to gate on: the writer is
        // sparse, so simply having a key IS the report. Reads go through get_view() so
        // an agent-controlled value is never copied, and every value goes through the
        // forged-value-safe parse (non-finite is impossible for an integer parse;
        // negative, overlong, garbage and implausible all become "did not report",
        // never 0 - one rogue agent must not poison a fleet integrity gauge).
        bool journal_reported_any = false;
        for (std::size_t i = 0; i < kNGuardianJournalMetrics; ++i) {
            const auto raw = get_view(gj_keys[i]);
            // An ABSENT tag is the sparse writer's "nothing to report" and is not a
            // rejection; a PRESENT value that fails the parse is. The parse returns
            // nullopt for both, so the emptiness test is what separates them - do not
            // collapse these two branches.
            //
            // ONE GAP, ACCEPTED: get_view returns an empty view for a missing key AND
            // for a key present with an empty value, so an agent shipping
            // `"yuzu.guardian_journal_stage_dropped": ""` lands here and is counted as
            // neither reporting nor rejected. Closing it needs a find()-based presence
            // test. Not worth it: an empty value buys a hostile agent exactly what
            // omitting the tag buys (invisible either way), so it opens no evasion the
            // heartbeat trust boundary does not already concede.
            if (raw.empty())
                continue;
            if (auto v = parse_guardian_journal_count(raw)) {
                gj_sum[i] += *v;
                gj_reported[i] = true;
                journal_reported_any = true;
            } else {
                ++gj_tag_rejected;
            }
        }
        if (journal_reported_any)
            ++gj_reporting;
        // AGE family (item 6 + #2364): MAX accumulate. Same parse (an age in seconds
        // sits far below the 1e9 plausibility ceiling for ~31 years of staleness; a
        // forged value beyond it is rejected, not clamped - one rogue agent must not
        // own the fleet MAX forever). Rejections fold into gj_tag_rejected - it counts
        // "journal tags present but unparseable", which these are. DELIBERATELY not
        // fed into journal_reported_any/gj_reporting: that meta-gauge's documented
        // meaning is the COUNTER family's coverage, and quietly widening it would
        // change a reviewed HELP string's truth. Absence composes with MAX exactly as
        // with SUM: an absent tag is skipped and simply does not contend.
        for (std::size_t i = 0; i < kNGuardianJournalAgeMetrics; ++i) {
            const auto raw = get_view(gja_keys[i]);
            if (raw.empty())
                continue;
            if (auto v = parse_guardian_journal_count(raw)) {
                gja_max[i] = std::max(gja_max[i], *v);
                gja_reported[i] = true;
            } else {
                ++gj_tag_rejected;
            }
        }

        // Guardian M1 health-stream telemetry (#2298 gate 3, item 6d). Same
        // absent-vs-rejected split as the journal accumulate above: an empty view is
        // the sparse writer's "nothing to report", not a rejection; a present value
        // that fails the parse is.
        bool health_reported_any = false;
        for (std::size_t i = 0; i < kNGuardianHealthMetrics; ++i) {
            const auto raw = get_view(gh_keys[i]);
            if (raw.empty())
                continue;
            // #7658: the two cumulative VOLUME rows have their own bound (2^53 - 1, a saturating
            // sum) and, like the age rows below, DELIBERATELY do not feed health_reported_any: an
            // agent reporting only routine volume is not "an agent with a health counter". Every
            // other row keeps the 1e9 ceiling and the plain sum, unchanged.
            const bool volume = is_guardian_health_volume_row(i);
            if (auto v = volume ? parse_guardian_health_volume_count(raw)
                                : parse_guardian_health_count(raw)) {
                gh_sum[i] = volume ? add_guardian_health_volume(gh_sum[i], *v) : gh_sum[i] + *v;
                gh_reported[i] = true;
                if (!volume)
                    health_reported_any = true;
            } else {
                ++gh_tag_rejected;
            }
        }
        if (health_reported_any)
            ++gh_reporting;
        // #5403, #4472: the claim ages (pending Disarm, outstanding compensation), MAX
        // accumulate. Same parse and the same
        // reject-not-clamp posture as the journal age family: a forged value above the
        // plausibility ceiling is counted in gh_tag_rejected, never allowed to own the
        // fleet MAX. DELIBERATELY not fed into health_reported_any/gh_reporting: that
        // meta-gauge's documented meaning is the counter family's coverage. An absent tag
        // is skipped and does not contend.
        for (std::size_t i = 0; i < kNGuardianHealthAgeMetrics; ++i) {
            const auto raw = get_view(gha_keys[i]);
            if (raw.empty())
                continue;
            if (auto v = parse_guardian_health_count(raw)) {
                gha_max[i] = std::max(gha_max[i], *v);
                gha_reported[i] = true;
            } else {
                ++gh_tag_rejected;
            }
        }

        // rung 9c PR-3 (Decision 1): arm-ledger pair. Same absent-vs-rejected
        // split as every family above - an empty view means this agent did not
        // report (dormant/non-spark, per the writer's own Check A gate), never a
        // rejection.
        bool arm_reported_any = false;
        for (std::size_t i = 0; i < kNGuardianArmMetrics; ++i) {
            const auto raw = get_view(ga_keys[i]);
            if (raw.empty())
                continue;
            if (auto v = parse_guardian_arm_count(raw)) {
                ga_sum[i] += *v;
                ga_reported[i] = true;
                arm_reported_any = true;
            } else {
                ++ga_tag_rejected;
            }
        }
        if (arm_reported_any)
            ++ga_reporting;

        // rung 9c PR-3 (Decision 3, Option B): io-ceiling counter.
        bool io_ceiling_reported_any = false;
        for (std::size_t i = 0; i < kNGuardianIoCeilingMetrics; ++i) {
            const auto raw = get_view(gioc_keys[i]);
            if (raw.empty())
                continue;
            if (auto v = parse_guardian_io_ceiling_count(raw)) {
                gioc_sum[i] += *v;
                gioc_reported[i] = true;
                io_ceiling_reported_any = true;
            } else {
                ++gioc_tag_rejected;
            }
        }
        if (io_ceiling_reported_any)
            ++gioc_reporting;

        // #5605, #8019, #5718: the five baseline-persistence rows. An empty view is "this agent did not
        // report" (dormant, or a sparse tag at 0), never a rejection. Reporting keys on row 0
        // ONLY.
        for (std::size_t i = 0; i < kNGuardianBaselineMetrics; ++i) {
            const auto raw = get_view(gbp_keys[i]);
            if (raw.empty())
                continue;
            if (auto v = parse_guardian_baseline_count(raw)) {
                gbp_sum[i] += *v;
                gbp_reported[i] = true;
                if (i == kGuardianBaselineUnpersistedIndex)
                    ++gbp_reporting;
            } else {
                ++gbp_tag_rejected;
            }
        }
    }

    // OTA signature refusals (#416/#3807). Counts AGENTS currently reporting a
    // non-zero refusal total, not the refusals themselves — one wedged agent
    // retrying every six hours would otherwise dominate the number and hide how
    // many endpoints are affected, which is the question an operator actually
    // has. This is the only server-side surface for that state: the update path
    // has no status-report RPC and the agent has no /metrics endpoint, so
    // without this the refusal is invisible outside a per-endpoint log.
    metrics.gauge("yuzu_fleet_ota_signature_refusing_agents")
        .set(static_cast<double>(ota_signature_refusing));
    // #1567: agents reporting a quarantined echo.db (cumulative per agent since
    // install; a RISING value is the signal), and per-plugin init failures
    // (absent-not-zero). The plugin label is bounded by the server's catalogue; every
    // other well-formed name is summed under plugin="unknown" (see the block below).
    metrics.gauge("yuzu_fleet_echo_db_corruption_agents")
        .set(static_cast<double>(echo_db_corruption_agents));
    // Fixed label set, published every sweep including 0 (no clear needed).
    for (std::size_t i = 0; i < kEchoStorageOfflineReasons.size(); ++i)
        metrics.gauge("yuzu_fleet_echo_storage_offline",
                      {{"reason", std::string{kEchoStorageOfflineReasons[i]}}})
            .set(static_cast<double>(echo_storage_offline[i]));
    // #5332: published every sweep, 0 included (a server-owned count over the reporting
    // population, like yuzu_fleet_echo_db_corruption_agents above), so the fixed label set
    // needs no clear_gauge_family.
    for (std::size_t i = 0; i < kSyncSkip.size(); ++i)
        metrics.gauge("yuzu_fleet_inventory_sync_skipping", {{"source", kSyncSkip[i].source}})
            .set(static_cast<double>(sync_skipping[i]));
    // #3663: agent command-dedup store. The agent COUNTS and the two meta-gauges are
    // server-owned counts over the reporting population, published every sweep, 0 included
    // (no clear needed). Only the capacity MAX is absent-not-zero: cleared at the top, set
    // only when at least one agent reported a value that passed the parse.
    for (std::size_t i = 0; i < kNDedupAgentCountMetrics; ++i)
        metrics.gauge(kDedupAgentCountMetrics[i].gauge)
            .set(static_cast<double>(dedup_agent_counts[i]));
    metrics.gauge(kDedupReportingGauge).set(static_cast<double>(dedup_reporting));
    metrics.gauge(kDedupTagRejectedGauge).set(static_cast<double>(dedup_tag_rejected));
    if (dedup_rows_reported)
        metrics.gauge(kDedupRowsMaxGauge).set(static_cast<double>(dedup_rows_max));
    {
        // Every label is a name the SERVER knows (the catalogue, about 73 names), so the label
        // set is bounded without a cap an agent could fill to displace a real plugin. Names the
        // catalogue does not know are summed under "unknown", never "other", so a real plugin
        // named "other" is never overwritten.
        for (const auto& [plugin, count] : plugin_init_failed)
            metrics.gauge("yuzu_fleet_plugin_init_failed", {{"plugin", plugin}})
                .set(static_cast<double>(count));
        if (plugin_init_unknown > 0)
            metrics.gauge("yuzu_fleet_plugin_init_failed", {{"plugin", kUnknownPluginLabel}})
                .set(static_cast<double>(plugin_init_unknown));
        // Fixed label set, published every sweep including 0 (no clear needed).
        metrics.gauge(kPluginInitFailedRejectedGauge, {{"reason", kRejectUnknownPlugin}})
            .set(static_cast<double>(plugin_reject_unknown));
        metrics.gauge(kPluginInitFailedRejectedGauge, {{"reason", kRejectMalformed}})
            .set(static_cast<double>(plugin_reject_malformed));
        metrics.gauge(kPluginInitFailedRejectedGauge, {{"reason", kRejectOverCap}})
            .set(static_cast<double>(plugin_reject_over_cap));
    }
    metrics.gauge("yuzu_fleet_agents_healthy").set(static_cast<double>(healthy_count));
    metrics.gauge("yuzu_fleet_agents_dex_observer_disarmed")
        .set(static_cast<double>(dex_observer_disarmed));
    metrics.gauge("yuzu_fleet_dex_observed_total").set(total_dex_observed);

    for (const auto& [os, count] : os_counts) {
        metrics.gauge("yuzu_fleet_agents_by_os", {{"os", os}}).set(static_cast<double>(count));
    }
    for (const auto& [arch, count] : arch_counts) {
        metrics.gauge("yuzu_fleet_agents_by_arch", {{"arch", arch}})
            .set(static_cast<double>(count));
    }
    for (const auto& [ver, count] : version_counts) {
        metrics.gauge("yuzu_fleet_agents_by_version", {{"version", ver}})
            .set(static_cast<double>(count));
    }
    metrics.gauge("yuzu_fleet_commands_executed_total").set(total_commands);

    // A4 fleet perf rollup: avg + nearest-rank p50/p90 + max per metric, with a
    // {stat} label (the summary-quantile idiom). The families were cleared above,
    // so a metric nobody reported is ABSENT this cycle — Prometheus consumers see
    // a gap, not a fake zero. `yuzu_fleet_perf_reporting` carries the population
    // size so an "avg" over 3 devices is never misread as fleet-wide.
    auto set_stats = [&](const char* family, std::vector<double>& vals) {
        if (vals.empty())
            return;
        std::sort(vals.begin(), vals.end());
        const auto n = vals.size();
        double sum = 0.0;
        for (double v : vals)
            sum += v;
        metrics.gauge(family, {{"stat", "avg"}}).set(sum / static_cast<double>(n));
        metrics.gauge(family, {{"stat", "p50"}}).set(nearest_rank(vals, 0.50));
        metrics.gauge(family, {{"stat", "p90"}}).set(nearest_rank(vals, 0.90));
        metrics.gauge(family, {{"stat", "max"}}).set(vals.back());
    };
    metrics.gauge("yuzu_fleet_perf_reporting").set(static_cast<double>(perf_reporting));
    set_stats("yuzu_fleet_perf_cpu_pct", perf_cpu);
    set_stats("yuzu_fleet_perf_commit_pct", perf_commit);
    set_stats("yuzu_fleet_perf_disk_lat_ms", perf_disk_lat);
    recompute_perf_os_gauges(metrics, perf_reporting_os, perf_cpu_os, perf_commit_os,
                             perf_disk_lat_os);

    // Network rollup: per-OS {stat,os} distributions + per-OS reporting
    // denominators — never a cross-OS blend (gov sre/consistency/UP-2). Families
    // cleared above → an (os,metric) nobody reported is ABSENT, never a fake zero.
    // `net_retrans_reporting{os}` is the retransmit-rate population (a subset of
    // net_reporting{os} — a device can report RTT while its RetransWindow warms),
    // so an SRE can tell "healthy, low loss" from "collection broken/absent" per
    // OS. `net_degraded{os}` is emitted ONLY when some agent of that OS reported
    // the (retired) tag — otherwise absent, not 0.
    auto set_stats_os = [&](const char* family, const std::string& os,
                            std::vector<double>& vals) {
        if (vals.empty())
            return;
        std::sort(vals.begin(), vals.end());
        const auto n = vals.size();
        double sum = 0.0;
        for (double v : vals)
            sum += v;
        metrics.gauge(family, {{"stat", "avg"}, {"os", os}}).set(sum / static_cast<double>(n));
        metrics.gauge(family, {{"stat", "p50"}, {"os", os}}).set(nearest_rank(vals, 0.50));
        metrics.gauge(family, {{"stat", "p90"}, {"os", os}}).set(nearest_rank(vals, 0.90));
        metrics.gauge(family, {{"stat", "max"}, {"os", os}}).set(vals.back());
    };
    for (auto& [os, n] : net_reporting_os)
        metrics.gauge("yuzu_fleet_net_reporting", {{"os", os}}).set(static_cast<double>(n));
    for (auto& [os, vals] : net_retrans_os)
        metrics.gauge("yuzu_fleet_net_retrans_reporting", {{"os", os}})
            .set(static_cast<double>(vals.size()));
    for (auto& [os, n] : net_degraded_reporting_os)
        if (n > 0)
            metrics.gauge("yuzu_fleet_net_degraded", {{"os", os}})
                .set(static_cast<double>(net_degraded_os[os]));
    for (auto& [os, vals] : net_rtt_os)
        set_stats_os("yuzu_fleet_net_rtt_ms", os, vals);
    for (auto& [os, vals] : net_retrans_os)
        set_stats_os("yuzu_fleet_net_retrans_pct", os, vals);
    for (auto& [os, vals] : net_tput_os)
        set_stats_os("yuzu_fleet_net_throughput_bps", os, vals);

    // SparkEngine fleet telemetry (ADR-0021 rung 1). Only non-empty maps emit, so an
    // OS/mechanism that reported nothing this cycle stays ABSENT (never a stale 0).
    for (auto& [os, n] : spark_reporting_os)
        metrics.gauge("yuzu_fleet_spark_reporting", {{"os", os}}).set(static_cast<double>(n));
    // The two not-running postures, kept SEPARATE. `disabled` is an operator decision
    // and is expected to be non-zero; `failed` means the engine threw at boot and the
    // agent degraded to no-spark — it is the one that must never hide inside the
    // reporting denominator's absence. Alert on `failed`, not on `disabled`.
    for (auto& [os, n] : spark_disabled_os)
        metrics.gauge("yuzu_fleet_spark_disabled", {{"os", os}}).set(static_cast<double>(n));
    for (auto& [os, n] : spark_failed_os)
        metrics.gauge("yuzu_fleet_spark_failed", {{"os", os}}).set(static_cast<double>(n));
    for (auto& [os, mm] : spark_mech_os)
        for (auto& [mech, n] : mm)
            metrics.gauge("yuzu_fleet_spark_mechanisms", {{"os", os}, {"mechanism", mech}})
                .set(static_cast<double>(n));
    for (auto& [os, v] : spark_armed_faulted_os)
        metrics.gauge("yuzu_fleet_spark_armed_faulted", {{"os", os}}).set(v);
    for (auto& [os, v] : spark_watch_faults_os)
        metrics.gauge("yuzu_fleet_spark_watch_faults", {{"os", os}}).set(v);
    for (auto& [os, v] : spark_queued_dropped_os)
        metrics.gauge("yuzu_fleet_spark_queued_dropped", {{"os", os}}).set(v);
    for (auto& [os, v] : spark_consumer_errors_os)
        metrics.gauge("yuzu_fleet_spark_consumer_errors", {{"os", os}}).set(v);
    auto set_mech_gauge = [&](const char* family,
                              std::unordered_map<std::string,
                                                 std::unordered_map<std::string, double>>& m) {
        for (auto& [os, mm] : m)
            for (auto& [mech, v] : mm)
                metrics.gauge(family, {{"os", os}, {"mechanism", mech}}).set(v);
    };
    set_mech_gauge("yuzu_fleet_spark_watch_rejected", spark_watch_rejected_om);
    set_mech_gauge("yuzu_fleet_spark_quarantined", spark_quarantined_om);
    set_mech_gauge("yuzu_fleet_spark_slow_op", spark_slow_op_om);
    set_mech_gauge("yuzu_fleet_spark_unsupported", spark_unsupported_om); // F7, #2298 rung 2

    // Guardian journal rollup (#2298 gate 3). Families were cleared at the top, so a
    // signal NOBODY reported this cycle stays ABSENT - never a fabricated 0. On a
    // healthy, quiescent or inert fleet that is ALL 33, which is the correct reading:
    // the journal has nothing to report, and "nothing to report" must not be
    // presentable as "checked and clean".
    for (std::size_t i = 0; i < kNGuardianJournalMetrics; ++i)
        if (gj_reported[i])
            metrics.gauge(kGuardianJournalMetrics[i].gauge).set(gj_sum[i]);
    // AGE family: the fleet MAX (worst endpoint), same absent-when-unreported rule.
    // Post-flip a live fleet publishes the two staleness gauges every sweep (their
    // writer emits them including 0); pre-flip all three stay absent - dormancy is the
    // writer's nullopt, and nothing here may fabricate a value for it.
    for (std::size_t i = 0; i < kNGuardianJournalAgeMetrics; ++i)
        if (gja_reported[i])
            metrics.gauge(kGuardianJournalAgeMetrics[i].gauge).set(gja_max[i]);
    // The two meta-signals publish ALWAYS, including 0 - that is the point of them.
    // Not cleared above either: a family that is always written never goes stale.
    metrics.gauge(kGuardianJournalReportingGauge).set(static_cast<double>(gj_reporting));
    metrics.gauge(kGuardianJournalTagRejectedGauge)
        .set(static_cast<double>(gj_tag_rejected));

    // rung 9c PR-3: arm-ledger pair (Decision 1) + io-ceiling counter (Decision 3,
    // Option B). Same absent-when-unreported rule as every family above - on a
    // fleet where nothing is running spark this cycle, both stay ABSENT entirely,
    // and the two "reporting" meta-signals below read 0 honestly rather than
    // fabricating a healthy zero for the gauges themselves.
    for (std::size_t i = 0; i < kNGuardianArmMetrics; ++i)
        if (ga_reported[i])
            metrics.gauge(kGuardianArmMetrics[i].gauge).set(ga_sum[i]);
    metrics.gauge(kGuardianArmReportingGauge).set(static_cast<double>(ga_reporting));
    metrics.gauge(kGuardianArmTagRejectedGauge).set(static_cast<double>(ga_tag_rejected));
    for (std::size_t i = 0; i < kNGuardianIoCeilingMetrics; ++i)
        if (gioc_reported[i])
            metrics.gauge(kGuardianIoCeilingMetrics[i].gauge).set(gioc_sum[i]);
    metrics.gauge(kGuardianIoCeilingReportingGauge).set(static_cast<double>(gioc_reporting));
    metrics.gauge(kGuardianIoCeilingTagRejectedGauge)
        .set(static_cast<double>(gioc_tag_rejected));
    // #5605, #8019, #5718: the five baseline-persistence rows. The five SUM gauges
    // are absent-when-unreported; the two meta gauges publish every sweep including 0.
    for (std::size_t i = 0; i < kNGuardianBaselineMetrics; ++i)
        if (gbp_reported[i])
            metrics.gauge(kGuardianBaselineMetrics[i].gauge).set(gbp_sum[i]);
    metrics.gauge(kGuardianBaselineReportingGauge).set(static_cast<double>(gbp_reporting));
    metrics.gauge(kGuardianBaselineTagRejectedGauge)
        .set(static_cast<double>(gbp_tag_rejected));

    // Guardian M1 health-stream rollup (#2298 gate 3, item 6d). Same absent-not-zero
    // rule as the journal family: cleared at the top, so a signal nobody reported this
    // cycle stays ABSENT.
    for (std::size_t i = 0; i < kNGuardianHealthMetrics; ++i)
        if (gh_reported[i])
            metrics.gauge(kGuardianHealthMetrics[i].gauge).set(gh_sum[i]);
    // #5403, #4472: the AGE rows' fleet MAX, same absent-when-unreported rule.
    for (std::size_t i = 0; i < kNGuardianHealthAgeMetrics; ++i)
        if (gha_reported[i])
            metrics.gauge(kGuardianHealthAgeMetrics[i].gauge).set(gha_max[i]);
    metrics.gauge(kGuardianHealthReportingGauge).set(static_cast<double>(gh_reporting));
    metrics.gauge(kGuardianHealthTagRejectedGauge)
        .set(static_cast<double>(gh_tag_rejected));

    // #2240: one series per (os, backend) that has at least one agent; a pair nobody is in stays
    // ABSENT (the > 0 guard), never a pre-seeded 0. Label values come from the closed token
    // table and the normalize_os allowlist, never from agent bytes. The meta gauges publish
    // every sweep including 0.
    for (const auto& [os, counts] : guardian_backend_os)
        for (std::size_t i = 0; i < kNGuardianBackendTokens; ++i)
            if (counts[i] > 0)
                metrics
                    .gauge(kGuardianBackendGauge,
                           {{kGuardianBackendLabelOs, os},
                            {kGuardianBackendLabelBackend, kGuardianBackendTokens[i]}})
                    .set(static_cast<double>(counts[i]));
    metrics.gauge(kGuardianBackendReportingGauge).set(static_cast<double>(gb_reporting));
    metrics.gauge(kGuardianBackendTagRejectedGauge).set(static_cast<double>(gb_tag_rejected));

    // #7658: the Spark runtime catch-counter fault trio. The whole family (all five gauges carry
    // `os`) is cleared HERE, immediately before the republish, rather than at the top of the pass:
    // an os no agent reported this sweep leaves no stale series, and the window in which a
    // concurrent scrape sees the family absent shrinks from the whole sweep to the lock
    // acquisitions below. `_reporting{os}` and `_tag_rejected{os}` publish for every os the sweep
    // saw, INCLUDING 0; a count publishes (including 0) only for an os whose `_reporting` is above
    // 0, so an os with no measured agent has NO count series (not measured), never a fabricated
    // clean 0. Label values are the normalize_os allowlist, never agent bytes.
    for (const auto& m : kGuardianSparkFaultMetrics)
        metrics.clear_gauge_family(m.gauge);
    metrics.clear_gauge_family(kGuardianSparkFaultReportingGauge);
    metrics.clear_gauge_family(kGuardianSparkFaultTagRejectedGauge);
    for (const auto& [os, bucket] : gsf_os) {
        metrics.gauge(kGuardianSparkFaultReportingGauge, {{kGuardianSparkFaultLabelOs, os}})
            .set(static_cast<double>(bucket.reporting));
        metrics.gauge(kGuardianSparkFaultTagRejectedGauge, {{kGuardianSparkFaultLabelOs, os}})
            .set(static_cast<double>(bucket.rejected));
        if (bucket.reporting > 0)
            for (std::size_t i = 0; i < kNGuardianSparkFaultMetrics; ++i)
                metrics
                    .gauge(kGuardianSparkFaultMetrics[i].gauge, {{kGuardianSparkFaultLabelOs, os}})
                    .set(static_cast<double>(bucket.counts[i]));
    }

    // #7658: the File verification set, published from the SAME table the HELP is registered from.
    // The whole family (six counts and both meta gauges) is cleared and republished by one call,
    // from this sweep's buckets only (NOT scrape-atomic: see the publisher's note, which sets
    // `_reporting` last). An os with a fresh agent publishes both meta gauges (0 included), its
    // counts exist only while its `_reporting` is above 0, and when the last fresh agent of an os
    // ages out every series for that os disappears at the next sweep.
    publish_spark_count_set(metrics, kSparkFileVerifyRows, kSparkFileVerifyReportingGauge,
                            kSparkFileVerifyTagRejectedGauge, sfv_os);
    // #10159: the Spark fix path set, the same publisher.
    publish_spark_count_set(metrics, kGuardianSparkFixRows, kGuardianSparkFixReportingGauge,
                            kGuardianSparkFixTagRejectedGauge, gfix_os);

    // #7658 PR 3: the Registry verification set, published from the SAME tables the HELP is
    // registered from, by ONE ordered call (`_reporting` cleared first and set last, the seven
    // counts and the MAX family between). The MAX gauge exists only for an os whose `_reporting`
    // is above 0 and that saw a valid value: never a fabricated 0. Not scrape-atomic (see the
    // publisher's note).
    publish_spark_count_max_set(metrics, kSparkRegistryVerifyRows, kSparkRegistryVerifyMaxRows,
                                kSparkRegistryVerifyReportingGauge,
                                kSparkRegistryVerifyTagRejectedGauge, srv_os);

    // #7658: reached only when every step above completed (a throw leaves the previous value). A
    // sweep that throws part-way leaves the families above half-published, which is why this
    // timestamp, and not a gauge's own presence, is the signal that the rollup is current.
    metrics.gauge(kHealthSweepLastSuccessGauge)
        .set(static_cast<double>(std::chrono::duration_cast<std::chrono::seconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count()));
}

void AgentHealthStore::recompute_perf_os_gauges(
    yuzu::MetricsRegistry& metrics, std::unordered_map<std::string, int>& reporting_os,
    std::unordered_map<std::string, std::vector<double>>& cpu_os,
    std::unordered_map<std::string, std::vector<double>>& commit_os,
    std::unordered_map<std::string, std::vector<double>>& disk_lat_os) {
    // Absent-not-zero: clear every sweep so an OS that stops reporting leaves
    // no stale series, mirroring the yuzu_fleet_net_*{os} precedent.
    metrics.clear_gauge_family("yuzu_fleet_perf_os_reporting");
    metrics.clear_gauge_family("yuzu_fleet_perf_os_cpu_pct");
    metrics.clear_gauge_family("yuzu_fleet_perf_os_commit_pct");
    metrics.clear_gauge_family("yuzu_fleet_perf_os_disk_lat_ms");
    for (auto& [os, n] : reporting_os)
        metrics.gauge("yuzu_fleet_perf_os_reporting", {{"os", os}}).set(static_cast<double>(n));
    auto set_stats_os = [&](const char* family, const std::string& os,
                            std::vector<double>& vals) {
        if (vals.empty())
            return;
        std::sort(vals.begin(), vals.end());
        double sum = 0.0;
        for (double v : vals)
            sum += v;
        metrics.gauge(family, {{"stat", "avg"}, {"os", os}})
            .set(sum / static_cast<double>(vals.size()));
        metrics.gauge(family, {{"stat", "p50"}, {"os", os}}).set(nearest_rank(vals, 0.50));
        metrics.gauge(family, {{"stat", "p90"}, {"os", os}}).set(nearest_rank(vals, 0.90));
        metrics.gauge(family, {{"stat", "max"}, {"os", os}}).set(vals.back());
    };
    for (auto& [os, vals] : cpu_os)
        set_stats_os("yuzu_fleet_perf_os_cpu_pct", os, vals);
    for (auto& [os, vals] : commit_os)
        set_stats_os("yuzu_fleet_perf_os_commit_pct", os, vals);
    for (auto& [os, vals] : disk_lat_os)
        set_stats_os("yuzu_fleet_perf_os_disk_lat_ms", os, vals);
}

} // namespace yuzu::server::detail
