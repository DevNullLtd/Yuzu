#pragma once

// session_stream_state.hpp -- the pure state of the user-session bridge's answer-later streams: one
// record per survey (JSON in the agent KV store), what a signed-in user is asked, what comes back,
// what is kept, for how long, and what the result action says. No OS call, no I/O, no clock, no
// threads: the bridge (session_bridge.cpp) owns those and feeds this header the facts.
//
// Expiry is DERIVED from expires_at and the clock, never stored (a clock that comes back restores a
// record; nothing is deleted or rewritten because of it). Deletion is the clock-guarded purge only.

#include "session_bridge_route.hpp"

#include <row_byte_budget.hpp>
#include <session_bridge_wire.hpp>
#include <yuzu/audit_retention_rules.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent::stream {

namespace wire = yuzu::shared::session_wire;
namespace retention = yuzu::server::audit_retention;

// ── Budgets ──────────────────────────────────────────────────────────────────

inline constexpr int kRecordVersion = 1;
inline constexpr std::size_t kMaxParamsBytes = 16 * 1024; ///< raw key and value bytes of a survey
inline constexpr std::size_t kMaxMembers = 32;
inline constexpr std::size_t kMaxGaps = 8; ///< the newest are kept; gap_count is the total
/// Delivery trail per member (G2). At the cap the SECOND entry is folded into trail_elided, so the
/// first entry (the first time a form was requested) is never lost and the loss is never silent.
inline constexpr std::size_t kTrailPerMember = 16;
inline constexpr std::size_t kTrailEntryBytes = 160; ///< worst serialised size of one entry
/// What one member can add to a record after it was first written: a run's rows (JSON can double
/// a row through quote and backslash; control bytes are gone after sanitising), the per-row JSON
/// framing, the gaps and counters, and the full delivery trail.
inline constexpr std::size_t kMemberGrowthMax = 2 * wire::kStreamRowBytesPerRun +
                                                4 * wire::kStreamRowsPerRun + 1536 +
                                                kTrailPerMember * kTrailEntryBytes;
inline constexpr std::size_t kFirstRecordMax = 64 * 1024; ///< a record's first serialisation
inline constexpr std::size_t kRecordMaxBytes = kFirstRecordMax + kMaxMembers * kMemberGrowthMax;
static_assert(kRecordMaxBytes < 4 * 1024 * 1024);

inline constexpr std::size_t kMaxOpenStreams = 16;
inline constexpr std::size_t kMaxRetainedStreams = 500;
inline constexpr std::size_t kMaxRetainedBytes = 32 * 1024 * 1024;

inline constexpr std::int64_t kRetentionSeconds = 30 * 86400;
/// The latest time a stored record may carry (9999-12-31T23:59:59Z): later is corrupt, and in
/// nanoseconds it would overflow the steady clock's count.
inline constexpr std::int64_t kMaxStoredTime = 253402300799;
/// This store's own horizon: the longest window (24 h) + the retention + one day.
inline constexpr std::int64_t kHorizonSeconds = kRetentionSeconds + 2 * 86400;
inline constexpr std::int64_t kAbsoluteStepSeconds = 86400;
inline constexpr std::size_t kPurgeBatch = 16;
inline constexpr std::int64_t kBackoffBaseSeconds = 5;
inline constexpr std::int64_t kBackoffMaxSeconds = 300;
inline constexpr std::int64_t kRelistSeconds = 300;

/// Seconds to wait after the nth failed attempt (n >= 1): 5, 15, 45, 135, then 300.
[[nodiscard]] constexpr std::int64_t backoff_seconds(std::uint32_t attempts) noexcept {
    std::int64_t s = kBackoffBaseSeconds;
    for (std::uint32_t i = 1; i < attempts && s < kBackoffMaxSeconds; ++i)
        s *= 3;
    return (std::min)(s, kBackoffMaxSeconds);
}

// ── The record ───────────────────────────────────────────────────────────────

enum class MemberState { pending, answered, suppressed, declined, cancelled };

inline constexpr std::array<std::string_view, 5> kMemberStateNames{
    "pending", "answered", "suppressed", "declined", "cancelled"};

[[nodiscard]] constexpr std::string_view name_of(MemberState s) noexcept {
    return kMemberStateNames[static_cast<std::size_t>(s)];
}

struct Gap {
    std::int64_t from{0};
    std::int64_t to{0};
    std::string reason; ///< a daemon token: retry, disconnect, start_failed, row_limit, row_dropped
};

/// One delivery event, authored by the daemon. event: requested | re_requested | closed. A request is
/// written before the form is sent to the helper, so it says the daemon asked, never that a form was drawn.
/// reason: for closed, the outcome (answered, suppressed, declined, cancelled, retry, disconnect,
/// window_end); empty for requested and re_requested. The account is the member's.
struct TrailEntry {
    std::string event;
    std::string reason;
    std::int64_t at{0};
};

struct Member {
    std::string account; ///< DOMAIN\name as the daemon resolved it (or as the operator named it)
    /// SID or `uid:<decimal>` (SessionTarget::user_key); empty until a session of this account with a known
    /// key is seen. Stored under the JSON key "user_sid".
    std::string user_key;
    MemberState state{MemberState::pending};
    std::uint32_t generation{0};
    std::uint32_t attempts{0};
    std::int64_t next_attempt_at{0};
    std::vector<std::string> rows;
    std::uint32_t gap_count{0};
    std::vector<Gap> gaps;
    std::vector<TrailEntry> trail;
    std::uint32_t trail_elided{0};
};

struct Record {
    std::string id; ///< 32 lower-hex characters
    std::string command_id;
    std::string plugin;
    std::string action;
    std::string collector;
    std::vector<wire::KeyValue> params;
    std::int64_t created_at{0};
    std::int64_t expires_at{0};
    std::int64_t cancelled_at{0}; ///< 0 = not cancelled
    std::vector<Member> members;
};

[[nodiscard]] inline bool is_stream_id(std::string_view s) noexcept {
    return wire::is_lower_hex(s, 32);
}

/// A command id the server may have sent: at most 256 printable ASCII bytes.
[[nodiscard]] inline bool is_command_id(std::string_view s) noexcept {
    return !s.empty() && s.size() <= 256 &&
           std::ranges::all_of(s, [](char c) { return c >= 0x20 && c <= 0x7E; });
}

// ── JSON ─────────────────────────────────────────────────────────────────────

[[nodiscard]] inline std::string record_to_json(const Record& r) {
    using nlohmann::json;
    json j;
    j["v"] = kRecordVersion;
    j["id"] = r.id;
    j["command_id"] = r.command_id;
    j["plugin"] = r.plugin;
    j["action"] = r.action;
    j["collector"] = r.collector;
    json params = json::array();
    for (const auto& p : r.params)
        params.push_back(json::array({p.key, p.value}));
    j["params"] = std::move(params);
    j["created_at"] = r.created_at;
    j["expires_at"] = r.expires_at;
    j["cancelled_at"] = r.cancelled_at;
    json members = json::array();
    for (const auto& m : r.members) {
        json mj;
        mj["account"] = m.account;
        mj["user_sid"] = m.user_key;
        mj["state"] = std::string{name_of(m.state)};
        mj["generation"] = m.generation;
        mj["attempts"] = m.attempts;
        mj["next_attempt_at"] = m.next_attempt_at;
        mj["rows"] = m.rows;
        mj["gap_count"] = m.gap_count;
        json gaps = json::array();
        for (const auto& g : m.gaps)
            gaps.push_back({{"from", g.from}, {"to", g.to}, {"reason", g.reason}});
        mj["gaps"] = std::move(gaps);
        json trail = json::array();
        for (const auto& t : m.trail)
            trail.push_back({{"e", t.event}, {"r", t.reason}, {"t", t.at}});
        mj["trail"] = std::move(trail);
        mj["trail_elided"] = m.trail_elided;
        members.push_back(std::move(mj));
    }
    j["members"] = std::move(members);
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

namespace detail {

[[nodiscard]] constexpr bool time_ok(std::int64_t t) noexcept {
    return t >= 0 && t <= kMaxStoredTime;
}

[[nodiscard]] inline bool token_ok(const std::string& s, std::size_t max) noexcept {
    return !s.empty() && s.size() <= max && std::ranges::all_of(s, [](char c) {
               return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '_';
           });
}

[[nodiscard]] inline bool printable_ok(const std::string& s, std::size_t max) noexcept {
    return s.size() <= max && std::ranges::none_of(s, [](char c) {
               const auto u = static_cast<unsigned char>(c);
               return u < 0x20 || u == 0x7F;
           });
}

} // namespace detail

/// Parse and check a stored record. The error is a fixed text: nothing of the data is echoed.
[[nodiscard]] inline std::expected<Record, std::string> record_from_json(std::string_view text) {
    using nlohmann::json;
    const auto bad = [](const char* why) { return std::unexpected(std::string{why}); };
    try {
        const json j = json::parse(text);
        if (!j.is_object() || j.value("v", 0) != kRecordVersion)
            return bad("unknown record version");
        Record r;
        r.id = j.at("id").get<std::string>();
        r.command_id = j.at("command_id").get<std::string>();
        r.plugin = j.at("plugin").get<std::string>();
        r.action = j.at("action").get<std::string>();
        r.collector = j.at("collector").get<std::string>();
        r.created_at = j.at("created_at").get<std::int64_t>();
        r.expires_at = j.at("expires_at").get<std::int64_t>();
        r.cancelled_at = j.at("cancelled_at").get<std::int64_t>();
        if (!is_stream_id(r.id) || (!r.command_id.empty() && !is_command_id(r.command_id)) ||
            !detail::time_ok(r.created_at) || !detail::time_ok(r.expires_at) ||
            !detail::time_ok(r.cancelled_at) ||
            !detail::token_ok(r.plugin, wire::kMaxNameBytes) ||
            !detail::token_ok(r.action, wire::kMaxNameBytes) ||
            !detail::token_ok(r.collector, wire::kMaxNameBytes))
            return bad("malformed record header");
        std::size_t param_bytes = 0;
        for (const auto& p : j.at("params")) {
            if (!p.is_array() || p.size() != 2)
                return bad("malformed record params");
            r.params.push_back({p[0].get<std::string>(), p[1].get<std::string>()});
            param_bytes += r.params.back().key.size() + r.params.back().value.size();
        }
        if (r.params.size() > wire::kMaxParams || param_bytes > kMaxParamsBytes)
            return bad("record params over their limit");
        const auto& members = j.at("members");
        if (!members.is_array() || members.empty() || members.size() > kMaxMembers)
            return bad("malformed record members");
        for (const auto& mj : members) {
            Member m;
            m.account = mj.at("account").get<std::string>();
            m.user_key = mj.at("user_sid").get<std::string>();
            const auto state = mj.at("state").get<std::string>();
            const auto it = std::ranges::find(kMemberStateNames, state);
            if (it == kMemberStateNames.end() || !detail::printable_ok(m.account, 256) ||
                !detail::printable_ok(m.user_key, 184))
                return bad("malformed member");
            m.state = static_cast<MemberState>(it - kMemberStateNames.begin());
            m.generation = mj.at("generation").get<std::uint32_t>();
            m.attempts = mj.at("attempts").get<std::uint32_t>();
            m.next_attempt_at = mj.at("next_attempt_at").get<std::int64_t>();
            if (!detail::time_ok(m.next_attempt_at))
                return bad("malformed member");
            m.rows = mj.at("rows").get<std::vector<std::string>>();
            m.gap_count = mj.at("gap_count").get<std::uint32_t>();
            m.trail_elided = mj.at("trail_elided").get<std::uint32_t>();
            const auto& gaps = mj.at("gaps");
            const auto& trail = mj.at("trail");
            if (m.rows.size() > wire::kStreamRowsPerRun || gaps.size() > kMaxGaps ||
                trail.size() > kTrailPerMember)
                return bad("member over its limit");
            for (const auto& g : gaps) {
                Gap gap{g.at("from").get<std::int64_t>(), g.at("to").get<std::int64_t>(),
                        g.at("reason").get<std::string>()};
                if (!detail::token_ok(gap.reason, 32) || !detail::time_ok(gap.from) ||
                    !detail::time_ok(gap.to))
                    return bad("malformed gap");
                m.gaps.push_back(std::move(gap));
            }
            for (const auto& t : trail) {
                TrailEntry e{t.at("e").get<std::string>(), t.at("r").get<std::string>(),
                             t.at("t").get<std::int64_t>()};
                if (!detail::token_ok(e.event, 32) || !detail::time_ok(e.at) ||
                    (!e.reason.empty() && !detail::token_ok(e.reason, 32)))
                    return bad("malformed trail");
                m.trail.push_back(std::move(e));
            }
            r.members.push_back(std::move(m));
        }
        return r;
    } catch (const std::exception&) {
        return bad("unreadable record");
    }
}

/// `expires_at` of a record that does not parse, or nullopt: the purge still needs a date for it.
[[nodiscard]] inline std::optional<std::int64_t> salvage_expires_at(std::string_view text) {
    try {
        const auto j = nlohmann::json::parse(text);
        if (j.is_object() && j.contains("expires_at") && j["expires_at"].is_number_integer()) {
            const auto t = j["expires_at"].get<std::int64_t>();
            if (detail::time_ok(t))
                return t;
        }
    } catch (const std::exception&) { // NOLINT(bugprone-empty-catch) -- nothing to salvage
    }
    return std::nullopt;
}

// ── The index ────────────────────────────────────────────────────────────────

/// What the bridge keeps in memory for every stored record; the body only while the record is open.
struct IndexEntry {
    std::string id;
    std::string command_id;
    std::int64_t created_at{0};
    std::int64_t expires_at{0};
    bool cancelled{false};
    bool unreadable{false};      ///< did not parse: kept, counted, never opened
    bool loaded_at_start{false}; ///< found in the store at start: a crash may have left its claim
    std::size_t pending_members{0};
    std::size_t stored_bytes{0}; ///< exact size of the last successful write
};

[[nodiscard]] inline IndexEntry index_entry(const Record& r, std::size_t stored_bytes) {
    IndexEntry e;
    e.id = r.id;
    e.command_id = r.command_id;
    e.created_at = r.created_at;
    e.expires_at = r.expires_at;
    e.cancelled = r.cancelled_at != 0;
    e.pending_members = static_cast<std::size_t>(std::ranges::count_if(
        r.members, [](const Member& m) { return m.state == MemberState::pending; }));
    e.stored_bytes = stored_bytes;
    return e;
}

using Index = std::map<std::string, IndexEntry>;

/// A candidate is a record that has a live collector or staged rows awaiting a write, or is not
/// cancelled, has a pending member and has not expired.
[[nodiscard]] inline bool is_candidate(const IndexEntry& e, bool live_or_staged,
                                       std::int64_t now) noexcept {
    if (e.unreadable)
        return false;
    return live_or_staged || (!e.cancelled && e.pending_members != 0 && now < e.expires_at);
}

enum class Limit { open_streams, store_bytes };

struct Deferred {
    std::string id;
    Limit limit{Limit::open_streams};
};

struct OpenSet {
    std::vector<std::string> open;
    std::vector<Deferred> deferred; ///< oldest first
};

/// The ONE open-set rule. `open_now` maps each record whose body is in memory to whether it has a
/// live collector or staged rows. Candidates already open come first and are never displaced (staged
/// rows held in memory are never dropped by it); the others follow by created_at then id, each taken
/// only while the open count stays within kMaxOpenStreams and the reserved bytes within
/// kMaxRetainedBytes. One that does not fit stays stored and pending, and is DEFERRED.
[[nodiscard]] inline OpenSet select_open(const Index& index,
                                         const std::map<std::string, bool>& open_now,
                                         std::int64_t now) {
    OpenSet out;
    std::size_t reserved = 0;
    for (const auto& [id, e] : index)
        reserved += e.stored_bytes;
    const auto by_age = [](const IndexEntry* a, const IndexEntry* b) {
        return std::pair{a->created_at, a->id} < std::pair{b->created_at, b->id};
    };
    std::vector<const IndexEntry*> held, others;
    for (const auto& [id, e] : index) {
        const auto it = open_now.find(id);
        if (!is_candidate(e, it != open_now.end() && it->second, now))
            continue;
        (it != open_now.end() ? held : others).push_back(&e);
    }
    std::ranges::sort(held, by_age);
    std::ranges::sort(others, by_age);
    for (const auto* e : held) {
        out.open.push_back(e->id);
        reserved += e->pending_members * kMemberGrowthMax;
    }
    for (const auto* e : others) {
        const std::size_t growth = e->pending_members * kMemberGrowthMax;
        if (out.open.size() >= kMaxOpenStreams)
            out.deferred.push_back({e->id, Limit::open_streams});
        else if (reserved + growth > kMaxRetainedBytes)
            out.deferred.push_back({e->id, Limit::store_bytes});
        else {
            out.open.push_back(e->id);
            reserved += growth;
        }
    }
    return out;
}

/// Bytes the store may have to hold: every record as last written, and each open record's pending
/// members at their worst growth.
[[nodiscard]] inline std::size_t reserved_bytes(const Index& index, const OpenSet& open) {
    std::size_t reserved = 0;
    for (const auto& [id, e] : index)
        reserved += e.stored_bytes;
    for (const auto& id : open.open)
        reserved += index.at(id).pending_members * kMemberGrowthMax;
    return reserved;
}

/// The refusal text of a survey that does not fit, or nullopt. `open` is select_open()'s answer for
/// this moment. While any record waits for room a new one is refused with the limit that held that
/// one back, so an older survey goes first.
[[nodiscard]] inline std::optional<std::string> admit(const Index& index, const OpenSet& open,
                                                      std::size_t first_size,
                                                      std::size_t members) {
    const auto open_text = "too many pending surveys (limit 16)";
    const auto bytes_text = "survey store full (limit 32 MiB)";
    if (!open.deferred.empty())
        return open.deferred.front().limit == Limit::open_streams ? open_text : bytes_text;
    if (open.open.size() >= kMaxOpenStreams)
        return open_text;
    if (index.size() >= kMaxRetainedStreams)
        return "survey store full (limit 500 surveys)";
    if (reserved_bytes(index, open) + first_size + members * kMemberGrowthMax > kMaxRetainedBytes)
        return bytes_text;
    return std::nullopt;
}

// ── Creating a survey ────────────────────────────────────────────────────────

/// Whole minutes, 1..1440, digits only.
[[nodiscard]] inline std::optional<std::int64_t> parse_window_minutes(std::string_view s) {
    if (s.empty() || s.size() > 4 ||
        !std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    std::int64_t v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v);
    return v >= 1 && v <= 1440 ? std::optional{v} : std::nullopt;
}

/// Who a survey is for, decided once when it is sent: one member per user (a user key, or an account
/// when no key is known), or the one `session_user` (kept even when signed out). Empty result: nobody.
/// The error is the refusal text.
[[nodiscard]] inline std::expected<std::vector<Member>, std::string>
plan_audience(std::span<const SessionTarget> active, std::string_view session_user) {
    std::vector<Member> members;
    const auto known = [&members](const SessionTarget& t) {
        return std::ranges::any_of(members, [&t](const Member& m) {
            return t.user_key.empty() ? same_account(m.account, t.account)
                                      : same_account(m.user_key, t.user_key);
        });
    };
    if (!session_user.empty()) {
        if (session_user.size() > 256 || wire::printable_text(session_user) != session_user)
            return std::unexpected("session_user is not an account name");
        Member m;
        m.account = std::string{session_user};
        const SessionTarget* seen = nullptr;
        for (const auto& t : active)
            if (same_account(t.account, session_user) && (seen == nullptr || seen->user_key.empty()))
                seen = &t;
        if (seen != nullptr) {
            m.account = wire::printable_text(seen->account);
            m.user_key = seen->user_key;
        }
        members.push_back(std::move(m));
        return members;
    }
    for (const auto& t : active) {
        if (known(t))
            continue;
        members.push_back({.account = wire::printable_text(t.account), .user_key = t.user_key});
    }
    if (members.size() > kMaxMembers)
        return std::unexpected("too many sessions (limit 32)");
    return members;
}

[[nodiscard]] inline Record make_record(std::string id, std::string_view command_id,
                                        std::string_view plugin, std::string_view action,
                                        std::string_view collector,
                                        std::vector<wire::KeyValue> params,
                                        std::vector<Member> members, std::int64_t now,
                                        std::int64_t window_minutes) {
    Record r;
    r.id = std::move(id);
    r.command_id = std::string{command_id};
    r.plugin = std::string{plugin};
    r.action = std::string{action};
    r.collector = std::string{collector};
    r.params = std::move(params);
    r.created_at = now;
    r.expires_at = now + window_minutes * 60;
    r.members = std::move(members);
    return r;
}

// ── Reading a record ─────────────────────────────────────────────────────────

enum class RecordState { pending, complete, expired, cancelled };

[[nodiscard]] constexpr std::string_view name_of(RecordState s) noexcept {
    constexpr std::array<std::string_view, 4> kNames{"pending", "complete", "expired", "cancelled"};
    return kNames[static_cast<std::size_t>(s)];
}

[[nodiscard]] inline RecordState state_of(const Record& r, std::int64_t now) noexcept {
    if (r.cancelled_at != 0)
        return RecordState::cancelled;
    if (std::ranges::any_of(r.members,
                            [](const Member& m) { return m.state == MemberState::pending; }))
        return now < r.expires_at ? RecordState::pending : RecordState::expired;
    return RecordState::complete;
}

/// A member's status as the result action reports it: a pending member past the window is expired.
[[nodiscard]] inline std::string_view status_of(const Member& m, const Record& r,
                                                std::int64_t now) noexcept {
    if (m.state == MemberState::pending && now >= r.expires_at)
        return "expired";
    return name_of(m.state);
}

/// The rows a defer answers with, and a redelivered command is sent again.
[[nodiscard]] inline std::vector<std::string> handle_rows(const Record& r) {
    std::vector<std::string> lines{"status|pending", "stream_id|" + r.id,
                                   "expires_at|" + std::to_string(r.expires_at)};
    for (const auto& m : r.members)
        lines.push_back("user|" + wire::printable_text(m.account));
    return lines;
}

/// "YYYY-MM-DDThh:mm:ssZ". t comes from a stored record with no range check, and
/// std::chrono::days::rep is a 32-bit int on two of the three toolchains, so it is clamped to
/// 1970-01-01 .. 9999-12-31T23:59:59Z before it is converted.
[[nodiscard]] inline std::string utc_text(std::int64_t t) {
    using namespace std::chrono;
    const sys_seconds at{seconds{std::clamp<std::int64_t>(t, 0, 253402300799)}};
    const sys_days day = floor<days>(at);
    const year_month_day ymd{day};
    const hh_mm_ss tod{at - day};
    return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", static_cast<int>(ymd.year()),
                       static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()),
                       tod.hours().count(), tod.minutes().count(), tod.seconds().count());
}

[[nodiscard]] inline bool has_row_gap(const Record& r) {
    return std::ranges::any_of(r.members, [](const Member& m) {
        return std::ranges::any_of(m.gaps, [](const Gap& g) {
            return g.reason == "row_limit" || g.reason == "row_dropped";
        });
    });
}

/// The answer of the result action. `deferred`: the record waits for room to be collected again.
[[nodiscard]] inline RouteReply render_result(const Record& r, bool deferred, std::int64_t now) {
    RouteReply out;
    out.rc = 0;
    const RecordState state = deferred ? RecordState::pending : state_of(r, now);
    out.lines = {"stream_id|" + r.id, "state|" + std::string{name_of(state)},
                 "expires_at|" + std::to_string(r.expires_at)};
    for (const auto& m : r.members) {
        out.lines.push_back("user|" + wire::printable_text(m.account));
        out.lines.push_back("status|" + std::string{status_of(m, r, now)});
        out.lines.insert(out.lines.end(), m.rows.begin(), m.rows.end());
        for (const auto& g : m.gaps)
            out.lines.push_back("gap|" + std::to_string(g.from) + "/" + std::to_string(g.to) + " " +
                                g.reason);
        if (m.trail_elided != 0)
            out.lines.push_back("trail|elided " + std::to_string(m.trail_elided));
        for (const auto& t : m.trail)
            out.lines.push_back("trail|" + t.event + (t.reason.empty() ? "" : " " + t.reason) +
                                " " + utc_text(t.at));
    }
    if (deferred) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = "bridge:capacity_deferred";
    } else if (has_row_gap(r)) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = "bridge:rows_limited";
    } else {
        out.status = YUZU_RESULT_STATUS_OK;
        out.completeness = state == RecordState::complete ? YUZU_RESULT_COMPLETENESS_FULL
                                                          : YUZU_RESULT_COMPLETENESS_PARTIAL;
    }
    return out;
}

// ── Selecting a record ───────────────────────────────────────────────────────

struct Selector {
    std::string stream_id; ///< exactly one of the two is set
    std::string command_id;
};

/// Exactly one of stream_id (32 lower-hex) and survey_command_id (printable ASCII, at most 256).
[[nodiscard]] inline std::optional<Selector> parse_selector(std::span<const YuzuParam> params) {
    std::optional<std::string> id, command;
    for (const auto& p : params) {
        if (p.key == nullptr)
            continue;
        const std::string_view key{p.key};
        const std::string value{p.value ? p.value : ""};
        if (key == "stream_id" && !id)
            id = value;
        else if (key == "survey_command_id" && !command)
            command = value;
    }
    if (id.has_value() == command.has_value())
        return std::nullopt;
    if (id && !is_stream_id(*id))
        return std::nullopt;
    if (command && !is_command_id(*command))
        return std::nullopt;
    return Selector{id.value_or(""), command.value_or("")};
}

// ── A run: one collector in one session for one member ───────────────────────

/// What a running collector has sent so far; held in memory only.
struct StagedRun {
    std::uint32_t generation{0};
    std::int64_t started_at{0};
    std::vector<std::string> rows;
    shared::RowByteBudget budget{wire::kStreamRowsPerRun, wire::kStreamRowBytesPerRun};
    bool row_limit{false};   ///< a row went past a budget
    bool row_dropped{false}; ///< the sanitiser dropped something a row carried
};

/// Take one row from a collector. Returns how many lines were dropped (for the counter); the run
/// goes on, and its commit says so in a gap. A frame that leaves no line and no drop (empty, or
/// control bytes only) still takes one row of the budget, as the helper side counts it, so a
/// helper cannot send such frames without limit.
[[nodiscard]] inline std::size_t accept_row(StagedRun& run, std::string_view row) {
    auto clean = wire::sanitize_row(row);
    std::size_t dropped = clean.dropped;
    if (clean.dropped != 0)
        run.row_dropped = true;
    if (clean.lines.empty() && clean.dropped == 0 && !run.budget.charge(0)) {
        run.row_limit = true;
        ++dropped;
    }
    for (auto& line : clean.lines) {
        if (run.budget.charge(line.size())) {
            run.rows.push_back(std::move(line));
        } else {
            run.row_limit = true;
            ++dropped;
        }
    }
    return dropped;
}

inline void add_gap(Member& m, Gap gap) {
    ++m.gap_count;
    m.gaps.push_back(std::move(gap));
    if (m.gaps.size() > kMaxGaps)
        m.gaps.erase(m.gaps.begin());
}

/// Append to the delivery trail. At the cap the second entry is folded into trail_elided: the first
/// entry is never lost, and the loss is counted, not silent.
inline void add_trail(Member& m, std::string event, std::string reason, std::int64_t at) {
    if (m.trail.size() >= kTrailPerMember) {
        m.trail.erase(m.trail.begin() + 1);
        ++m.trail_elided;
    }
    m.trail.push_back({std::move(event), std::move(reason), at});
}

/// The trail entry for a form about to be sent to the helper: re_requested once any earlier request was.
inline void add_requested(Member& m, std::int64_t now) {
    const bool before = std::ranges::any_of(
        m.trail, [](const TrailEntry& t) { return t.event == "requested" || t.event == "re_requested"; });
    add_trail(m, before ? "re_requested" : "requested", "", now);
}

/// How a run ended, from the helper's clamped return code.
enum class Outcome { done, suppressed, declined, retry };

[[nodiscard]] constexpr Outcome outcome_of(std::int32_t clamped_rc) noexcept {
    switch (clamped_rc) {
    case YUZU_COLLECT_DONE:
        return Outcome::done;
    case YUZU_COLLECT_SUPPRESSED:
        return Outcome::suppressed;
    case YUZU_COLLECT_DECLINED:
        return Outcome::declined;
    default:
        return Outcome::retry;
    }
}

[[nodiscard]] constexpr std::string_view outcome_name(Outcome o) noexcept {
    switch (o) {
    case Outcome::done:
        return "answered";
    case Outcome::suppressed:
        return "suppressed";
    case Outcome::declined:
        return "declined";
    case Outcome::retry:
        break;
    }
    return "retry";
}

/// Commit a final outcome: the staged rows and the new state, together. False when the member is
/// not pending (the end is ignored).
inline bool commit_final(Member& m, Outcome outcome, StagedRun&& run, std::int64_t now) {
    if (m.state != MemberState::pending || outcome == Outcome::retry)
        return false;
    m.rows = std::move(run.rows);
    m.state = outcome == Outcome::done         ? MemberState::answered
              : outcome == Outcome::suppressed ? MemberState::suppressed
                                               : MemberState::declined;
    if (run.row_limit)
        add_gap(m, {run.started_at, now, "row_limit"});
    if (run.row_dropped)
        add_gap(m, {run.started_at, now, "row_dropped"});
    add_trail(m, "closed", std::string{outcome_name(outcome)}, now);
    return true;
}

/// A run that did not end in an answer (retry, disconnect, no start): its rows are discarded, the
/// gap is recorded, and the next attempt waits its backoff.
inline void fail_run(Member& m, const StagedRun& run, std::string reason, std::int64_t now) {
    if (m.state != MemberState::pending)
        return;
    add_gap(m, {run.started_at, now, reason});
    add_trail(m, "closed", std::move(reason), now);
    ++m.generation;
    ++m.attempts;
    m.next_attempt_at = now + backoff_seconds(m.attempts);
}

/// The window ended while a collector was live: its form is closed, and nothing is written about
/// the member's outcome (a clock that comes back finds it still pending).
inline void close_at_window_end(Member& m, std::int64_t now) {
    add_trail(m, "closed", "window_end", now);
}

/// Withdraw a pending collection. Returns the members cancelled; a record with none pending (or past
/// its window, or already cancelled) is left exactly as it was.
[[nodiscard]] inline std::size_t cancel_record(Record& r, std::int64_t now) {
    if (r.cancelled_at != 0 || now >= r.expires_at)
        return 0;
    std::size_t n = 0;
    for (auto& m : r.members) {
        if (m.state != MemberState::pending)
            continue;
        m.state = MemberState::cancelled;
        add_trail(m, "closed", "cancelled", now);
        ++n;
    }
    if (n != 0)
        r.cancelled_at = now;
    return n;
}

// ── Reconcile: the next step for each member ─────────────────────────────────

/// What the bridge knows about a member that is not in the record.
struct MemberRuntime {
    bool live{false};        ///< a collector is running for it
    bool cancel_sent{false}; ///< and has been told to stop
    bool staged{false};      ///< a final outcome waits for a successful write
};

struct ActiveSession {
    std::uint32_t session_id{0};
    std::string account;
    std::string user_key;
};

struct Action {
    enum class Kind { start, cancel_run };
    Kind kind{Kind::start};
    std::size_t member{0};
    std::uint32_t session_id{0};
    std::string bind_key; ///< start: the user key to record for a member that had none
};

/// A backoff is over; a persisted deadline far past the longest backoff is a clock that moved back.
[[nodiscard]] constexpr bool attempt_due(std::int64_t next_attempt_at, std::int64_t now) noexcept {
    return next_attempt_at <= now || next_attempt_at - now > kBackoffMaxSeconds;
}

[[nodiscard]] constexpr bool is_open_for_start(const Record& r, std::int64_t now) noexcept {
    return r.cancelled_at == 0 && now < r.expires_at;
}

/// True when a pending member is waiting for a session: it could be started if one were there.
[[nodiscard]] inline bool wants_session(const Record& r, const std::vector<MemberRuntime>& rt,
                                        std::int64_t now) {
    if (!is_open_for_start(r, now))
        return false;
    for (std::size_t i = 0; i < r.members.size(); ++i) {
        const Member& m = r.members[i];
        if (m.state == MemberState::pending && !rt[i].live && !rt[i].staged &&
            attempt_due(m.next_attempt_at, now))
            return true;
    }
    return false;
}

/// True when a pending member's backoff ended after `listed_at` (wall seconds): the sessions listed
/// then did not know it was due, so they are listed again. A member that was due at that listing
/// and found no session is not asked for here: that is the five-minute look.
[[nodiscard]] inline bool backoff_ended_since(const Record& r, const std::vector<MemberRuntime>& rt,
                                              std::int64_t listed_at, std::int64_t now) {
    if (!is_open_for_start(r, now))
        return false;
    for (std::size_t i = 0; i < r.members.size(); ++i) {
        const Member& m = r.members[i];
        if (m.state == MemberState::pending && !rt[i].live && !rt[i].staged &&
            m.next_attempt_at > listed_at && attempt_due(m.next_attempt_at, now))
            return true;
    }
    return false;
}

/// The pure reducer: given one open record, what is running for it, and the active sessions (null
/// when the listing could not be had: nothing is started on a guess), the actions to take now. A
/// collector is started for a pending member of an uncancelled, unexpired record that has an active
/// session of its SID (the lowest id when several), no live collector, no outcome waiting for a
/// write, and a backoff that is over. A live collector of a record that ended is told to stop.
[[nodiscard]] inline std::vector<Action> reconcile(const Record& r,
                                                   const std::vector<MemberRuntime>& rt,
                                                   const std::vector<ActiveSession>* sessions,
                                                   std::int64_t now) {
    std::vector<Action> out;
    const bool ended = !is_open_for_start(r, now);
    for (std::size_t i = 0; i < r.members.size(); ++i) {
        const Member& m = r.members[i];
        if (rt[i].live) {
            if (!rt[i].cancel_sent && (ended || m.state != MemberState::pending))
                out.push_back({Action::Kind::cancel_run, i, 0, {}});
            continue;
        }
        if (ended || m.state != MemberState::pending || rt[i].staged || sessions == nullptr ||
            !attempt_due(m.next_attempt_at, now))
            continue;
        const ActiveSession* pick = nullptr;
        for (const auto& s : *sessions) {
            if (s.user_key.empty())
                continue; // no user key, no pipe access rule: such a session starts nothing
            const bool mine = m.user_key.empty() ? same_account(s.account, m.account)
                                                 : same_account(s.user_key, m.user_key);
            if (mine && (pick == nullptr || s.session_id < pick->session_id))
                pick = &s;
        }
        if (pick != nullptr)
            out.push_back({Action::Kind::start, i, pick->session_id,
                           m.user_key.empty() ? pick->user_key : std::string{}});
    }
    return out;
}

/// The next wall-clock second at which this record needs the bridge's attention, or nullopt.
[[nodiscard]] inline std::optional<std::int64_t> next_wake(const Record& r,
                                                           const std::vector<MemberRuntime>& rt,
                                                           std::int64_t now) {
    if (r.cancelled_at != 0)
        return std::nullopt;
    std::optional<std::int64_t> next;
    const auto soonest = [&next](std::int64_t t) { next = next ? (std::min)(*next, t) : t; };
    for (std::size_t i = 0; i < r.members.size(); ++i) {
        const Member& m = r.members[i];
        if (m.state != MemberState::pending)
            continue;
        if (now < r.expires_at)
            soonest(r.expires_at);
        if (!rt[i].live && !rt[i].staged && now < r.expires_at && m.next_attempt_at > now &&
            m.next_attempt_at - now <= kBackoffMaxSeconds)
            soonest((std::min)(m.next_attempt_at, r.expires_at));
    }
    return next;
}

// ── Purge ────────────────────────────────────────────────────────────────────

/// The persisted clock reading of the purge pass (key `retention`, outside the stream/ prefix).
struct RetentionMeta {
    bool present{false};
    std::int64_t anchor_s{0};
    std::optional<retention::Facts> declined;
};

[[nodiscard]] inline std::string meta_to_json(const RetentionMeta& m) {
    nlohmann::json j;
    j["anchor_s"] = m.anchor_s;
    if (m.declined)
        j["declined_facts"] = {{"has_expired", m.declined->has_expired},
                               {"would_wipe", m.declined->would_wipe},
                               {"big_step", m.declined->big_step},
                               {"prev_unusable", m.declined->prev_unusable},
                               {"no_anchor", m.declined->no_anchor}};
    else
        j["declined_facts"] = nullptr;
    return j.dump();
}

/// A reading that cannot be parsed is `present` with an anchor of -1: unusable, never absent.
[[nodiscard]] inline RetentionMeta meta_from_json(std::string_view text) {
    RetentionMeta m;
    m.present = true;
    m.anchor_s = -1;
    try {
        const auto j = nlohmann::json::parse(text);
        m.anchor_s = j.at("anchor_s").get<std::int64_t>();
        if (const auto& d = j.at("declined_facts"); d.is_object())
            m.declined = retention::Facts{.has_expired = d.at("has_expired").get<bool>(),
                                          .would_wipe = d.at("would_wipe").get<bool>(),
                                          .big_step = d.at("big_step").get<bool>(),
                                          .prev_unusable = d.at("prev_unusable").get<bool>(),
                                          .no_anchor = d.at("no_anchor").get<bool>()};
    } catch (const std::exception&) {
        m = {true, -1, std::nullopt};
    }
    return m;
}

struct PurgePlan {
    enum class Kind { purge, decline };
    Kind kind{Kind::purge};
    retention::Facts facts;
    RetentionMeta meta;            ///< the meta to write FIRST
    std::vector<std::string> ids;  ///< purge: at most kPurgeBatch, oldest expires_at first
};

/// One purge pass (docs/clock-guarded-retention.md, all seven parts). A record is eligible 30 days
/// after its window ended. On a clean pass the anchor moves to now and, only once that is written,
/// at most 16 eligible records are deleted. Any anomaly deletes nothing, writes the facts, and a
/// second pass that finds the very same facts goes ahead.
[[nodiscard]] inline PurgePlan plan_purge(std::int64_t now, const RetentionMeta& meta,
                                          const Index& index) {
    const auto eligible = [now](const IndexEntry& e) { return now >= e.expires_at + kRetentionSeconds; };
    retention::Facts facts;
    bool any_dated = false;
    facts.would_wipe = true;
    std::vector<const IndexEntry*> due;
    for (const auto& [id, e] : index) {
        if (eligible(e)) {
            due.push_back(&e);
            facts.has_expired = true;
        }
        if (e.expires_at + kRetentionSeconds - now <= kHorizonSeconds) {
            any_dated = true;
            if (!eligible(e))
                facts.would_wipe = false;
        }
    }
    facts.would_wipe = facts.would_wipe && any_dated;
    const bool usable = meta.present && meta.anchor_s >= 0 && meta.anchor_s <= now;
    facts.prev_unusable = meta.present && !usable;
    facts.big_step = usable && retention::moved_at_least(meta.anchor_s, now, kAbsoluteStepSeconds);
    facts.no_anchor = !meta.present;

    PurgePlan plan;
    plan.facts = facts;
    const bool clean = retention::classify(facts) == retention::Anomaly::None ||
                       (meta.declined && *meta.declined == facts);
    if (!clean) {
        plan.kind = PurgePlan::Kind::decline;
        plan.meta = {true, usable ? meta.anchor_s : now, facts};
        return plan;
    }
    plan.meta = {true, now, std::nullopt};
    std::ranges::sort(due, [](const IndexEntry* a, const IndexEntry* b) {
        return std::pair{a->expires_at, a->id} < std::pair{b->expires_at, b->id};
    });
    for (std::size_t i = 0; i < due.size() && i < kPurgeBatch; ++i)
        plan.ids.push_back(due[i]->id);
    return plan;
}

} // namespace yuzu::agent::stream
