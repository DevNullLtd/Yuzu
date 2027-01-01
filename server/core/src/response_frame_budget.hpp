#pragma once

/// @file response_frame_budget.hpp
/// What one agent's answer to one command may cost the server before any database work.
///
/// Why: one batched gateway forwarding stream carries up to 1,000 agents and is read by one
/// thread, so an agent that floods RUNNING frames delays every batch-mate's frames (each takes an
/// ingest permit and its database writes first) and can hold the stream past the gateway's 30 s
/// send-stall. On a direct stream the flood only delays itself, but every frame still costs a
/// provenance read and a store write. This budget is checked BEFORE the response ingest gate
/// (response_ingest_gate.hpp) on both paths, so a frame over it costs a parse and a counter.
///
/// The numbers, from what the agent actually sends for one command (agents/core/src/agent.cpp):
///   - output frames: plugin output is buffered and flushed at 64 KiB (`kOutputFlushThreshold`),
///     so a command sends about one RUNNING frame per 64 KiB of output, plus a duplicate-in-flight
///     answer per re-send. Every one of them is one stored row, and the response store already
///     refuses rows past `--response-max-rows-per-agent` (default 256, about 16 MiB) per
///     (command, agent) pair (response_cap_rules.hpp). The output budget IS that flag's value, so
///     no frame the store would have kept is dropped here; this only moves the refusal ahead of
///     the database. No second knob.
///   - `__timing__|` frames: one per command (the agent's execution time). Budget 4.
///   - `__keepalive__` frames: one per in-flight command every 300 s (the concurrency-claim
///     keepalive). Admitted when at least 60 s passed since the last admitted one for the pair, so
///     a long-running command keeps renewing its claim for as long as it runs (the claim TTL is an
///     hour) while a flood renews it at most once a minute.
///   - terminal frames: the pair's FIRST terminal frame is always admitted (a capped command
///     still records its outcome). A further terminal frame (a dedup replay after a re-send) is
///     charged to the output budget, as the store does (it refuses a terminal row at the cap when
///     one exists), so repeated terminal frames are not a way past the cap.
///
/// A dropped output frame is data the agent sent and the server did not keep: the caller counts it
/// on `yuzu_server_response_ingest_dropped_total{reason="per_agent_cap"}` (the store's reason for
/// the same bound) and records the pair as not fully stored (`note_once` below). A dropped
/// control frame (timing, keepalive, repeated terminal) loses no answer and is counted on its own.
/// A dropped frame's registry audit rows are still owed: they are written past the gate
/// (AgentServiceImpl::audit_registry_frame_past_gate) for at most `capped_audit_frames` dropped
/// frames per pair (8: each costs one provenance read and its rows, which the per-agent registry
/// audit budget of 600 rows a minute still bounds), never waiting for a bypass slot, so a flood of
/// audit-shaped frames cannot hold the reading thread either. Past that the rows are counted, not
/// written. A legitimate registry command sends a handful of frames and never reaches the cap.
///
/// `StreamFrameBudgets` keys pairs by command id for one direct Subscribe stream (one agent, one
/// thread). The gateway path keys by agent inside one batch (`GatewayBatchTally`), whose command is
/// fixed by the server, so there a made-up command id is refused before it reaches any budget.
/// NOT covered on the direct path: an agent that sends frames under command ids the server never
/// issued gets a fresh budget per id until the table is full of open entries (then every new id
/// shares one overflow budget). Each such frame still waits for its fair share of the ingest gate.
///
/// Pure: no I/O, no locks (a budget belongs to one reading thread); the clock is the caller's.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "agent.pb.h"

namespace yuzu::server {

[[nodiscard]] inline bool lacks_frame_provenance(const ::yuzu::agent::v1::CommandResponse& resp) {
    return !resp.response_frame_repaired() && resp.response_attempt_id().empty() &&
           resp.response_frame_position() == 0 &&
           resp.response_completeness() ==
               ::yuzu::agent::v1::CommandResponse::RESPONSE_COMPLETENESS_UNKNOWN;
}

// Only the agent's own controls omit both action and frame metadata. Plugin output can
// contain the same text, including when the agent could not generate an attempt UUID.
[[nodiscard]] inline bool unnumbered_control_frame(const ::yuzu::agent::v1::CommandResponse& resp) {
    return resp.action().empty() && lacks_frame_provenance(resp);
}

enum class ResponseFrameKind : std::uint8_t { kOutput, kTiming, kKeepalive, kTerminal };

[[nodiscard]] inline ResponseFrameKind
classify_response_frame(const ::yuzu::agent::v1::CommandResponse& resp) {
    if (resp.status() != ::yuzu::agent::v1::CommandResponse::RUNNING)
        return ResponseFrameKind::kTerminal;
    if (!unnumbered_control_frame(resp))
        return ResponseFrameKind::kOutput;
    if (resp.output().starts_with("__timing__|"))
        return ResponseFrameKind::kTiming;
    if (resp.output() == "__keepalive__")
        return ResponseFrameKind::kKeepalive;
    return ResponseFrameKind::kOutput;
}

enum class FrameCapVerdict : std::uint8_t {
    kAdmit,
    kDropOutput,         ///< an output frame past the budget: answer data lost
    kDropTiming,         ///< a timing frame past its budget: nothing lost
    kDropKeepalive,      ///< a keepalive within the minimum interval: nothing lost
    kDropRepeatTerminal, ///< a further terminal frame past the budget: the outcome is recorded
};

/// The closed `kind` label of `yuzu_server_response_control_frames_capped_total`, or empty for
/// `kAdmit` / `kDropOutput` (the latter is counted on the ingest-dropped series).
[[nodiscard]] constexpr std::string_view frame_cap_kind_label(FrameCapVerdict v) noexcept {
    switch (v) {
    case FrameCapVerdict::kDropTiming:
        return "timing";
    case FrameCapVerdict::kDropKeepalive:
        return "keepalive";
    case FrameCapVerdict::kDropRepeatTerminal:
        return "repeat_terminal";
    case FrameCapVerdict::kAdmit:
    case FrameCapVerdict::kDropOutput:
        break;
    }
    return {};
}

inline constexpr std::uint32_t kDefaultFrameCapOutputFrames = 256; // = --response-max-rows-per-agent
inline constexpr std::uint32_t kFrameCapTimingFrames = 4;
inline constexpr std::chrono::seconds kFrameCapKeepaliveMinInterval{60};
inline constexpr std::uint32_t kFrameCapAuditFrames = 8;

struct FrameCapLimits {
    std::uint32_t output_frames = kDefaultFrameCapOutputFrames;
    std::uint32_t timing_frames = kFrameCapTimingFrames;
    std::chrono::seconds keepalive_min_interval = kFrameCapKeepaliveMinInterval;
    std::uint32_t capped_audit_frames = kFrameCapAuditFrames;
};

/// One (command, agent) pair's budget.
class PairFrameBudget {
public:
    using Clock = std::chrono::steady_clock;

    /// A budget whose first terminal frame is already spent (the shared overflow budget).
    [[nodiscard]] static PairFrameBudget without_first_terminal() noexcept {
        PairFrameBudget b;
        b.terminal_seen_ = true;
        return b;
    }

    [[nodiscard]] FrameCapVerdict admit(ResponseFrameKind kind, Clock::time_point now,
                                        const FrameCapLimits& limits) noexcept {
        switch (kind) {
        case ResponseFrameKind::kTerminal:
            if (!terminal_seen_) {
                terminal_seen_ = true;
                return FrameCapVerdict::kAdmit;
            }
            return charge_output(limits) ? FrameCapVerdict::kAdmit
                                         : FrameCapVerdict::kDropRepeatTerminal;
        case ResponseFrameKind::kOutput:
            return charge_output(limits) ? FrameCapVerdict::kAdmit : FrameCapVerdict::kDropOutput;
        case ResponseFrameKind::kTiming:
            if (timing_ >= limits.timing_frames)
                return FrameCapVerdict::kDropTiming;
            ++timing_;
            return FrameCapVerdict::kAdmit;
        case ResponseFrameKind::kKeepalive:
            if (keepalive_seen_ && now - last_keepalive_ < limits.keepalive_min_interval)
                return FrameCapVerdict::kDropKeepalive;
            keepalive_seen_ = true;
            last_keepalive_ = now;
            return FrameCapVerdict::kAdmit;
        }
        return FrameCapVerdict::kAdmit;
    }

    /// True the first time only: the caller records the pair as not fully stored once, not once
    /// per dropped frame.
    [[nodiscard]] bool note_once() noexcept {
        const bool first = !drop_noted_;
        drop_noted_ = true;
        return first;
    }

    /// Takes one from the pair's allowance of dropped frames whose registry audit rows may still be
    /// written. False once it is spent.
    [[nodiscard]] bool take_capped_audit_frame(const FrameCapLimits& limits) noexcept {
        if (capped_audit_frames_ >= limits.capped_audit_frames)
            return false;
        ++capped_audit_frames_;
        return true;
    }

    [[nodiscard]] bool terminal_seen() const noexcept { return terminal_seen_; }
    [[nodiscard]] std::uint32_t output_frames() const noexcept { return output_; }

private:
    bool charge_output(const FrameCapLimits& limits) noexcept {
        if (output_ >= limits.output_frames)
            return false;
        ++output_;
        return true;
    }

    std::uint32_t output_ = 0; // admitted output frames plus admitted repeated terminal frames
    std::uint32_t timing_ = 0;
    bool terminal_seen_ = false;
    bool keepalive_seen_ = false;
    bool drop_noted_ = false;
    Clock::time_point last_keepalive_{};
    std::uint32_t capped_audit_frames_ = 0;
};

/// The budgets of one direct agent stream, keyed by command id. At most `max_commands` pairs are
/// held (a std::hash digest of the id, so an over-long id costs no memory; two ids with one digest
/// share a budget, which only ever restricts the agent that sent them). An entry whose terminal
/// frame was admitted is CLOSED and is the only kind evicted, oldest first, to make room; it is
/// kept until then so repeated terminal frames and late frames stay charged. When the table is
/// full of open entries a new id is charged to one shared overflow budget (an agent runs at most
/// its worker count of commands at once, far below the bound, so only a misbehaving agent gets
/// there), whose terminal frames are all treated as repeated.
class StreamFrameBudgets {
public:
    static constexpr std::size_t kDefaultMaxCommands = 1024;

    explicit StreamFrameBudgets(std::size_t max_commands = kDefaultMaxCommands)
        : max_commands_(max_commands == 0 ? 1 : max_commands) {}

    /// Admits one frame of `command_id`. `*budget_out` (optional) receives the pair's budget.
    [[nodiscard]] FrameCapVerdict admit(std::string_view command_id, ResponseFrameKind kind,
                                        PairFrameBudget::Clock::time_point now,
                                        const FrameCapLimits& limits,
                                        PairFrameBudget** budget_out = nullptr) {
        const std::uint64_t key = std::hash<std::string_view>{}(command_id);
        auto [b, entry] = lookup(key);
        if (budget_out != nullptr)
            *budget_out = b;
        const FrameCapVerdict v = b->admit(kind, now, limits);
        if (entry != nullptr && !entry->closed && b->terminal_seen()) {
            entry->closed = true;
            entry->closed_pos = closed_.insert(closed_.end(), key);
        }
        return v;
    }

    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }

private:
    struct Entry {
        PairFrameBudget budget;
        bool closed = false;
        std::list<std::uint64_t>::iterator closed_pos{};
    };

    /// The pair's budget and its entry, creating the entry when there is room; the overflow
    /// budget and a null entry when there is none.
    std::pair<PairFrameBudget*, Entry*> lookup(std::uint64_t key) {
        if (auto it = entries_.find(key); it != entries_.end()) {
            if (it->second.closed)
                closed_.splice(closed_.end(), closed_, it->second.closed_pos);
            return {&it->second.budget, &it->second};
        }
        if (entries_.size() >= max_commands_) {
            if (closed_.empty())
                return {&overflow_, nullptr};
            entries_.erase(closed_.front());
            closed_.pop_front();
        }
        Entry& e = entries_.try_emplace(key).first->second;
        return {&e.budget, &e};
    }

    std::size_t max_commands_;
    std::unordered_map<std::uint64_t, Entry> entries_;
    std::list<std::uint64_t> closed_; // closed entries, least recently touched first
    // Never grants a first terminal: every terminal frame charged to it counts as repeated, so
    // fresh ids cannot cycle terminal frames through it for free.
    PairFrameBudget overflow_ = PairFrameBudget::without_first_terminal();
};

} // namespace yuzu::server
