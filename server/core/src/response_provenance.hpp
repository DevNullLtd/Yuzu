#pragma once

/// #4990 (UP-7): server-authored provenance of a command response.
///
/// The plugin of a stored response decides its read tier (the Forensics tier is a per-plugin
/// property, enforced in the `ResponseStore` SQL filters) and the treatment of every derived sink
/// (live output stream, analytics event, notification, webhook, offload, execution tracker). That
/// plugin used to be parsed from the command id the AGENT echoes back, so an agent that mislabelled
/// the id chose the tier of what it returned.
///
/// The label now comes from a record the SERVER wrote when it dispatched the command
/// (`ExecutionTracker::record_command_dispatch`, written at the one dispatch chokepoint
/// `ServerImpl::build_classified_command`, before any frame is sent). This header is the pure
/// decision over that record, shared by both ingest paths (direct Subscribe and gateway proxy) so
/// they cannot disagree:
///   * a record with a plugin       -> verified, the label is the RECORDED plugin;
///   * no record, an unusable record (no plugin), or a degraded read after one retry
///                                   -> `kUnverifiedProvenanceLabel`.
/// The id's own text is never consulted.
///
/// `kUnverifiedProvenanceLabel` is added to the Forensics plugin set (`forensics_plugin_set.hpp`),
/// so a response with unresolved provenance is stored and treated as Forensics-tier by every SQL
/// filter and every sink with no per-consumer code: fail closed, by the existing mechanism.
///
/// What this does NOT prove (do not oversell it in docs or reviews): the record proves "the server
/// minted this command id for this plugin and action". An endpoint that was legitimately sent a
/// command (or was inside a broadcast of it) can still replay that id on a frame of its own and
/// so label that frame with that command's plugin. The record is not bound to the endpoint (a
/// per-target row would be needed) and the output's semantic content is not validated.
///
/// Header-only and dependency-free so it is unit-testable over a fake lookup.

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace yuzu::server::auth {
struct Session; // yuzu/server/auth_types.hpp; only named by reference here, never defined
}

namespace yuzu::server {

/// The stored `plugin` label of a response whose provenance could not be resolved. Contains a
/// character (`~`) no plugin name can contain, so it can never collide with a real plugin, and is
/// storable in `responses.plugin` (TEXT NOT NULL, no CHECK or FK). Must stay a member of the
/// Forensics plugin set (`derive_forensics_plugin_set`).
inline constexpr std::string_view kUnverifiedProvenanceLabel = "~unverified";

/// What the server recorded when it dispatched one command id.
struct CommandRecord {
    std::string plugin;       ///< the dispatched plugin (the capability row's plugin); never empty
    std::string execution_id; ///< the tracked-execution / correlation id, or empty when none
    /// The dispatched action as the server recorded it (first writer wins, like `plugin`); empty
    /// when unknown (a record written before the column existed, or dispatched with no action).
    /// Declared after `execution_id` so every existing `CommandRecord{plugin, execution_id}`
    /// aggregate keeps its meaning. `resolve_response_provenance` does not read it.
    std::string action{};
    /// The opaque owner key the server recorded for the dispatching operator session (first writer
    /// wins, like `plugin`); empty when no owner was recorded (a record written before migration
    /// 13, or a dispatch by a system / scheduler / hand-built caller). EMPTY OWNS NOTHING: a
    /// reader that binds a poll to an owner must refuse a record whose owner is empty.
    /// `resolve_response_provenance` does not read it.
    std::string owner_key{};
};

/// One lookup of a command record. Returns nullopt for "no record" AND for a degraded read; the
/// two are told apart by `*degrade_reason` being set (non-empty) for a degrade, left untouched
/// otherwise (the contract `ExecutionTracker::lookup_command_record` has).
using CommandRecordLookupFn =
    std::function<std::optional<CommandRecord>(const std::string& command_id,
                                               std::string* degrade_reason)>;

/// The owner-admits predicate of a poll bind: decides, over the FOUND record, whether the polling
/// session owns it. The caller binds the session into it (`ExecutionOwnerKey::owns`), so this
/// header names no session or owner type. A present function that returns false refuses.
using RecordOwnerAdmitsFn = std::function<bool(const CommandRecord&)>;

/// The owner policy of a poll bind: a REQUIRED argument of `decide_poll_record_bind`, with no
/// default, so every call site states whether it checks an owner and an omitted predicate can never
/// be read as "do not check". `NoOwnerCheck` binds the plugin (and the action) only: it is for a
/// surface that has not adopted owner binding yet, and a new surface must not pick it. `RequireOwner`
/// carries the predicate; an UNWIRED (empty) predicate fails CLOSED in the helper.
struct NoOwnerCheck {};
struct RequireOwner {
    RecordOwnerAdmitsFn fn;
};
// RequireOwner is the FIRST alternative on purpose: a default-constructed or `{}` policy is a
// `RequireOwner` with an empty predicate, which the helper refuses (fail closed), never a silent
// `NoOwnerCheck`. Do not reorder.
using OwnerPolicy = std::variant<RequireOwner, NoOwnerCheck>;

/// The owner-admits closure of a route that holds the polling SESSION: `(session, record)`. The
/// server builds ONE of these (`execution_owner_key(session).owns(record)`) and injects the same
/// object into every poll surface that binds an owner, so a route names no owner type and the
/// route's translation unit pulls in neither `execution_tracker.hpp` nor
/// `execution_scope_rules.hpp`. The route binds the session into a `RecordOwnerAdmitsFn` for
/// `decide_poll_record_bind` as a `RequireOwner`. An UNWIRED (empty) closure becomes an empty
/// `RequireOwner::fn`, which the helper refuses (fail closed), never "no owner check".
using SessionRecordOwnerAdmitsFn = std::function<bool(const auth::Session&, const CommandRecord&)>;

/// True when every byte of a command id is in [A-Za-z0-9_-], the shape the server mints. A NUL or
/// an invalid UTF-8 byte in an id would make the record read fail inside PostgreSQL and count as a
/// degraded store, so every surface that reads a record for a caller-supplied id refuses a
/// malformed id with this BEFORE the lookup. Empty is accepted here (callers test emptiness).
[[nodiscard]] inline bool command_id_chars_ok(const std::string& id) noexcept {
    // Explicit ASCII ranges, not std::isalnum: that one is locale-dependent.
    for (const unsigned char c : id)
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-'))
            return false;
    return true;
}

/// The verdict of `decide_poll_record_bind`.
struct PollBindVerdict {
    /// True only when the record was found, the read did not degrade, the plugin (and the action,
    /// when one is expected) match, and the owner predicate (when present) admitted it.
    bool bound{false};
    /// Non-empty ONLY for a real lookup degrade (the text the lookup reported). A miss, a mismatch
    /// and an owner refusal leave it empty: a count of those would signal which command ids exist.
    std::string degrade_reason{};
};

/// The ONE decision whether a result poll may read the stored rows of `command_id`: the server's
/// own dispatch record must name the plugin (and the action, when one is expected) the poll is for
/// and, under `RequireOwner`, be owned by the polling session. Pure: no I/O of its own beyond the
/// one `lookup`, no metrics, no logging, no surface name; the caller counts a returned
/// `degrade_reason` on its own surface. The OWNER POLICY IS REQUIRED (no default argument): every
/// call site states `NoOwnerCheck{}` or `RequireOwner{fn}`. FAILS CLOSED, with no lookup and no
/// stored row read, for: an empty id; a malformed id (`command_id_chars_ok`: it would make the read
/// fail inside PostgreSQL and count as a degraded store); an unwired lookup; a `RequireOwner` whose
/// predicate is empty. Then, after the one lookup: no expected plugin (or an empty one: a bind needs
/// something to bind to); an expected action that is empty; a lookup miss; a lookup that reported a
/// degrade (even when it also returned a record); a plugin mismatch; an action mismatch (a legacy
/// record with `action == ""` never equals a non-empty expectation); and a `RequireOwner` predicate
/// that returns false (an empty or different owner included, because the predicate refuses them).
/// The owner predicate is called only after every earlier check passed.
[[nodiscard]] inline PollBindVerdict
decide_poll_record_bind(const CommandRecordLookupFn& lookup, const std::string& command_id,
                        std::optional<std::string_view> expected_plugin,
                        std::optional<std::string_view> expected_action,
                        const OwnerPolicy& owner) {
    PollBindVerdict out;
    if (command_id.empty() || !command_id_chars_ok(command_id) || !lookup)
        return out;
    const RequireOwner* const require = std::get_if<RequireOwner>(&owner);
    if (require != nullptr && !require->fn)
        return out;
    if (!expected_plugin || expected_plugin->empty())
        return out;
    if (expected_action && expected_action->empty())
        return out;
    std::string degrade;
    const std::optional<CommandRecord> rec = lookup(command_id, &degrade);
    if (!degrade.empty()) {
        out.degrade_reason = std::move(degrade);
        return out;
    }
    if (!rec)
        return out;
    if (rec->plugin != *expected_plugin)
        return out;
    if (expected_action && rec->action != *expected_action)
        return out;
    if (require != nullptr && !require->fn(*rec))
        return out;
    out.bound = true;
    return out;
}

enum class ProvenanceOutcome {
    kVerified,       ///< a usable server record was found
    kUnrecorded,     ///< no record (forged id, failed record write, reaped, empty id, unwired)
    kLookupDegraded, ///< the read failed twice (pool exhausted / query error)
};

struct ResponseProvenance {
    std::string plugin{kUnverifiedProvenanceLabel}; ///< recorded plugin, or the sentinel
    std::string execution_id;                       ///< from the record; empty when unverified
    ProvenanceOutcome outcome{ProvenanceOutcome::kUnrecorded};
    /// One entry per failed read attempt (the first attempt, and the retry when it also failed).
    std::vector<std::string> degrade_reasons;

    [[nodiscard]] bool verified() const noexcept { return outcome == ProvenanceOutcome::kVerified; }
};

/// The ONE decision. Called once per response frame on each ingest path; the result is passed to
/// every consumer of the frame (stored row, live output, failure text, analytics, tracker, audit).
/// `lookup` null (an unwired service) is unrecorded. A degraded read is retried ONCE (the read is
/// bounded by the pool's read timeout, so the retry bounds the frame's added latency); a second
/// failure is `kLookupDegraded` and the response is labelled unverified, never ordinary.
[[nodiscard]] inline ResponseProvenance
resolve_response_provenance(const std::string& command_id, const CommandRecordLookupFn& lookup) {
    ResponseProvenance out;
    if (command_id.empty() || !lookup)
        return out;
    for (int attempt = 0; attempt < 2; ++attempt) {
        std::string degrade;
        std::optional<CommandRecord> rec = lookup(command_id, &degrade);
        if (rec) {
            // A record without a plugin is not a provenance record: no production writer authors
            // one (the dispatch chokepoint always has a plugin), so it is treated as absent.
            if (rec->plugin.empty())
                return out;
            out.plugin = std::move(rec->plugin);
            out.execution_id = std::move(rec->execution_id);
            out.outcome = ProvenanceOutcome::kVerified;
            return out;
        }
        if (degrade.empty())
            return out; // a genuine miss: retrying cannot find a row that does not exist
        out.degrade_reasons.push_back(std::move(degrade));
    }
    out.outcome = ProvenanceOutcome::kLookupDegraded;
    return out;
}

} // namespace yuzu::server
