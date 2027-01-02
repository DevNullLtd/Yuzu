#pragma once

/// #4990: the membership computation the result-set materializer runs for a pending set.
///
/// Membership is a function of the producing execution's stored responses through the pending
/// row's matcher (`rs_matcher::response_matches`: status, and for the column/op/value and
/// `echo_rows_ge` kinds the CONTENT of the output). A set is readable by its owner afterwards, so
/// matching over a Forensics-tier plugin's rows would be a content-membership oracle over data the
/// owner may not hold the Forensics tier for. The materializer is a background thread with no
/// request, so the creating principal's Forensics visibility cannot be resolved here: the read
/// excludes the Forensics plugins outright (`deny_all()`), and an unwired set refuses every row.
/// A Forensics-sourced set therefore materializes empty, for every creator, while the execution
/// tracker (which reads no rows) still says every agent answered: a complete-empty set. The async
/// producers refuse such a source before they dispatch (`plugin_may_seed_result_set`).

#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <map>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

#include "response_store.hpp"
#include "response_tier_filter.hpp"
#include "result_set_matcher.hpp"
#include "result_set_store.hpp"

namespace yuzu::server {

/// The 400 / -32602 message for a refused Forensics-tier source (REST and MCP share it).
inline constexpr std::string_view kSourceNotSupportedMessage =
    "RESULT_SET_SOURCE_NOT_SUPPORTED: a result set cannot be built from a Forensics-tier plugin "
    "because its stored responses are withheld from result-set membership";

/// False when `plugin` is Forensics-tier: its stored responses never reach a result set's
/// membership, so a set built from it would read as complete and empty. `forensics` is the set the
/// response reads use; null (an unwired test harness) refuses nothing, since the server refuses to
/// boot without the set and every production surface carries it.
[[nodiscard]] inline bool plugin_may_seed_result_set(std::string_view plugin,
                                                     const ForensicsPluginSet* forensics) {
    return forensics == nullptr || !forensics->contains(plugin);
}

/// The membership of a pending set: the agent ids that satisfy the matcher, plus how many agents
/// are absent from it because their query failed. Derives from the id vector so a caller that only
/// needs the members (the forensics tier tests) reads it exactly as before.
struct ResultSetMembers : std::vector<std::string> {
    /// Distinct agents with NO row satisfying the matcher and at least one failed row (status not
    /// success, output starting `error|`, a success answer whose `__schema__` header lacks the
    /// column matcher's column, or an answer the plugin reported CONSTRAINED, UNAVAILABLE or
    /// PERMISSION_DENIED when the definition sets `partialWhenConstrained`: `rs_matcher::constrained_answer_is_unresolved`; it reads the stored status of rows this read already returned and adds no
    /// member). Matching decides first: an agent with any matching row is a
    /// member and is never counted here, so under the default matcher a success-status `error|`
    /// answer is a member, and the count only moves for an agent whose every row failed or failed
    /// to match while at least one failed. Agents that never answered are not counted: the read
    /// sees stored rows only.
    int64_t agents_failed{0};
    /// True when the store holds more rows for the execution than `max_rows`: the membership is
    /// incomplete in a way `agents_failed` cannot express, so the caller fails the set closed
    /// instead of materializing it. A store holding exactly `max_rows` rows is not truncated.
    bool truncated{false};
    /// Whole-answer quantifiers need a proven response stream before publishing membership.
    bool quantified{false};
    // Include decisive non-matches. Retention can remove every frame from a
    // responding device without incrementing the ingest drop counter.
    int64_t stored_responders{0};
    [[nodiscard]] bool missing_responders(int64_t responded) const noexcept {
        return quantified && stored_responders < responded;
    }
    /// A maintenance walk exhausted its retries on a single page. No membership may be published.
    bool read_failed{false};
};

/// One maintenance-thread caller polls this pass. A busy pass skips the tick without
/// queuing another. The future joins on destruction before the worker's stores are released.
class ResultSetFillPass {
public:
    template <class Fetch, class Fill> void poll(Fetch fetch, Fill fill) {
        if (active_.valid()) {
            if (active_.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
                return;
            active_.get();
        }
        auto pending = fetch();
        if (!pending.empty())
            active_ = std::async(std::launch::async, std::move(fill), std::move(pending));
    }

private:
    std::future<void> active_;
};

/// Rows the members read takes per store query. The read pages until a page comes back short.
inline constexpr int kResultSetMembersPageRows = 500;

/// A genuine retry can re-execute a command after local dedup storage becomes unavailable.
/// Never assemble output from independent attempts. Identical replays of the same ordinal
/// contribute once. Matching row text in different ordinals remains distinct evidence.
struct ResultSetResponseAttempt {
    std::map<std::uint64_t, std::string> frames;
    std::set<std::uint64_t> repaired_positions;
    std::string legacy_output;
    std::optional<std::uint64_t> terminal_count;
    bool terminal_full{true};
    bool invalid{};
    bool failed{};
    unsigned legacy_frames{};

    void add(const StoredResponse& row, std::size_t& remaining_bytes, bool& exceeded) {
        // Charge only retained output and the separator used when assembling it. A replay
        // of an existing ordinal carries no additional bytes in the reconstructed answer.
        auto charge = [&](bool separator) {
            if (row.output.size() > remaining_bytes ||
                (separator && row.output.size() == remaining_bytes)) {
                exceeded = true;
                return false;
            }
            remaining_bytes -= row.output.size() + separator;
            return true;
        };
        failed |= row.status != 0 && row.status != rs_matcher::kStatusSuccess;
        // Legacy stored rows have no per-frame evidence. Refuse an explicitly changed
        // legacy frame without interpreting its visible replacement as plugin data.
        if (row.response_attempt_id.empty() && row.response_frame_repaired) {
            invalid = true;
            return;
        }
        if (row.response_attempt_id.empty()) {
            // Older hosts replaced invalid UTF-8 with '?' without marking the frame.
            if (row.output.find('?') != std::string::npos ||
                row.output.find(kResponseIngestTruncation) != std::string::npos ||
             row.output.find(kResponseRowsTruncation) != std::string::npos ||
             row.output.find("...[truncated: output line over 2 MiB]") != std::string::npos ||
             row.output == "duplicate command still in flight") {
                invalid = true;
                return;
            }
            if (row.output.empty())
                return;
            ++legacy_frames;
            if (legacy_output == row.output && nlohmann::json::accept(row.output))
                return;
            if (!charge(!legacy_output.empty()))
                return;
            if (!legacy_output.empty())
                legacy_output.push_back('\n');
            legacy_output.append(row.output);
            return;
        }
        terminal_full &= row.response_completeness != 2;
        if (row.response_frame_count) {
            invalid |= terminal_count && terminal_count != row.response_frame_count;
            terminal_count = row.response_frame_count;
            terminal_full &= row.response_completeness == 1 &&
                             row.plugin_result_status == rs_matcher::kPluginResultOk &&
                             row.status == rs_matcher::kStatusSuccess;
        }
        if (row.response_frame_repaired) {
            terminal_full = false;
            repaired_positions.insert(row.response_frame_position);
            if (auto it = frames.find(row.response_frame_position); it != frames.end()) {
                remaining_bytes += it->second.size() + (frames.size() > 1);
                frames.erase(it);
            }
            return;
        }
        if (repaired_positions.contains(row.response_frame_position))
            return;
        if (row.response_frame_position == 0) {
            invalid |= !row.output.empty();
            return;
        }
        if (auto it = frames.find(row.response_frame_position); it != frames.end()) {
            invalid |= it->second != row.output;
            return;
        }
        if (charge(!frames.empty()))
            frames.emplace(row.response_frame_position, row.output);
    }

    std::pair<rs_matcher::RowMatch, bool> evaluate(const rs_matcher::ParsedMatcher& matcher,
                                                   rs_matcher::AnswerSource source) const {
        using rs_matcher::RowMatch;
        if (invalid || failed || (terminal_count && !frames.empty() &&
                                  frames.rbegin()->first > *terminal_count))
            return {RowMatch::CoverageUnproven, false};
        if (legacy_frames)
            return {matcher.evaluate(rs_matcher::kStatusSuccess, legacy_output, 0, source,
                                     legacy_frames == 1 ? rs_matcher::FrameEvidence::Unspecified
                                                        : rs_matcher::FrameEvidence::LegacyMultiFrame), false};
        const bool full = terminal_full && terminal_count && *terminal_count == frames.size() &&
                          (frames.empty() || frames.rbegin()->first == *terminal_count);
        std::string output;
        for (const auto& [position, frame] : frames) {
            if (!output.empty())
                output.push_back('\n');
            output.append(frame);
        }
        // Only the first frame establishes the Echo schema. A later frame whose text happens
        // to look like a schema cannot give unlabelled rows a column identity.
        if (!frames.empty() && source == rs_matcher::AnswerSource::EchoSql && frames.begin()->first != 1)
            return {RowMatch::CoverageUnproven, false};
        return {matcher.evaluate(rs_matcher::kStatusSuccess, output,
                                 full ? rs_matcher::kPluginResultOk : 0, source,
                                 rs_matcher::FrameEvidence::Indexed), full};
    }
};

/// Quantified membership tests the agent's entire answer. A RUNNING frame can end in the
/// middle of its table and the terminal status is backfilled on each stored frame. Walk
/// by (agent_id, insertion id) across page boundaries, assembling one answer alongside each bounded frame page.
inline std::optional<ResultSetMembers> quantified_result_set_members(
    ResponseStore& responses, const ResponseTierFilter& tier, const PendingSet& pending,
    const rs_matcher::ParsedMatcher& matcher, int page_rows, int max_rows,
    const std::atomic<bool>* stopping) {
    // Above this bound absence cannot be established. Fail just the affected agent closed.
    constexpr std::size_t max_answer_bytes = 2 * 1024 * 1024;
    ResultSetMembers members;
    members.quantified = true;
    ResponseQuery page;
    page.frames_after.emplace("", 0);
    std::string agent;
    std::map<std::pair<std::string, std::string>, ResultSetResponseAttempt> attempts;
    std::size_t remaining_bytes{};
    bool exceeded{};
    // Source provenance comes from the server-authored pending row. Existing instruction
    // definitions do not attest the completeness of arbitrary JSON or plain pipe outputs.
    const auto source = pending.source_kind == "echo_query" ? rs_matcher::AnswerSource::EchoSql
                                                            : rs_matcher::AnswerSource::UnframedInstruction;
    auto finish_agent = [&] {
        if (agent.empty())
            return;
        ++members.stored_responders;
        bool definite_true = false;
        bool definite_false = false;
        bool undecidable_full = false;
        for (const auto& [id, attempt] : attempts) {
            const auto [candidate, full] = attempt.evaluate(matcher, source);
            definite_true |= candidate == rs_matcher::RowMatch::True;
            definite_false |= candidate == rs_matcher::RowMatch::False;
            undecidable_full |= full && candidate != rs_matcher::RowMatch::True &&
                                candidate != rs_matcher::RowMatch::False;
        }
        // A decisive witness needs no complete upper bound and can contradict an
        // otherwise Full attempt. Retain uncertainty when definite verdicts disagree.
        if (!exceeded && !undecidable_full && definite_true && !definite_false)
            members.push_back(agent);
        else if (exceeded || undecidable_full || definite_true || !definite_false)
            ++members.agents_failed;
    };
    for (int read = 0;;) {
        // Each stored frame can carry 2 MiB of output plus separately bounded error detail.
        // Limit each DB page before libpq and the copied result materialize those values.
        page.limit = std::min({page_rows, max_rows - read + 1, 8});
        // The background fill retries only this page, holding its existing keyset cursor.
        const int max_attempts = stopping ? 3 : 1;
        std::optional<std::vector<StoredResponse>> rows;
        for (int attempt = 0; !rows && attempt < max_attempts; ++attempt) {
            if (stopping && stopping->load(std::memory_order_acquire))
                return std::nullopt;
            rows = responses.query_by_execution(pending.source_execution_id, tier, page);
        }
        if (!rows) {
            if (!stopping)
                return std::nullopt;
            ResultSetMembers failed;
            failed.quantified = true;
            failed.read_failed = true;
            return failed;
        }
        for (const auto& frame : *rows) {
            if (++read > max_rows) {
                members.truncated = true;
                return members;
            }
            if (agent != frame.agent_id) {
                finish_agent();
                agent = frame.agent_id;
                attempts.clear();
                remaining_bytes = max_answer_bytes;
                exceeded = false;
            }
            if (exceeded)
                continue;
            attempts[{frame.instruction_id, frame.response_attempt_id}].add(frame, remaining_bytes, exceeded);
        }
        if (rows->size() < static_cast<std::size_t>(page.limit))
            break;
        page.frames_after.emplace(rows->back().agent_id, rows->back().id);
    }
    finish_agent();
    return members;
}

/// The agent ids that satisfy `pending`'s matcher, in order of first appearance in the store's read
/// (which is newest row first, `timestamp DESC, id DESC`, not first-response order), plus
/// `agents_failed`; `std::nullopt` when the store read degraded (the caller skips this pending set
/// for this tick rather than materialize a false-empty membership, ADR-0039). The read pages
/// through every stored row of the execution by keyset (`ResponseQuery::continue_after`, never
/// `offset`: rows sharing a timestamp, or a row reaped between two pages, cannot skip a row),
/// `page_rows` at a time, up to `max_rows` (default: the store's per-set member cap, one row per
/// agent at least); a row past that bound sets `truncated`.
[[nodiscard]] inline std::optional<ResultSetMembers>
result_set_members(ResponseStore& responses, const ForensicsPluginSet* plugins,
                   const PendingSet& pending, int page_rows = kResultSetMembersPageRows,
                   int max_rows = ResultSetStore::kMaxMembersPerSet,
                   const std::atomic<bool>* stopping = nullptr) {
    const auto tier = plugins ? ResponseTierFilter::exclude(*plugins, authz::deny_all())
                              : ResponseTierFilter::refuse_unwired();
    ResultSetMembers members;
    std::unordered_set<std::string> seen;
    std::unordered_set<std::string> failed;
    ResponseQuery page;
    page.limit = page_rows;
    // The matcher is one text for the whole set: parsed once here, asked about every row below.
    const rs_matcher::ParsedMatcher matcher(pending.matcher);
    if (matcher.quantified())
        return quantified_result_set_members(responses, tier, pending, matcher, page_rows, max_rows, stopping);
    for (int read = 0;;) {
        if (stopping && stopping->load(std::memory_order_acquire))
            return std::nullopt;
        auto rows = responses.query_by_execution(pending.source_execution_id, tier, page);
        if (!rows)
            return std::nullopt;
        if (read >= max_rows) {
            // This page lies past the bound: any row in it means the read is incomplete.
            members.truncated = !rows->empty();
            break;
        }
        for (const auto& r : *rows) {
            const auto verdict = matcher.evaluate(r.status, r.output, r.plugin_result_status);
            if (verdict != rs_matcher::RowMatch::True) {
                if (verdict != rs_matcher::RowMatch::False || r.status != rs_matcher::kStatusSuccess || r.output.starts_with("error|") ||
                    matcher.answer_lacks_matcher_column(r.output) ||
                    matcher.constrained_answer_is_unresolved(r.plugin_result_status) ||
                    (r.plugin_result_status == rs_matcher::kPluginResultConstrained &&
                     (pending.source_kind == "echo_query" || r.plugin == "echo")))
                    failed.insert(r.agent_id);
                continue;
            }
            if (seen.insert(r.agent_id).second)
                members.push_back(r.agent_id);
        }
        read += static_cast<int>(rows->size());
        if (static_cast<int>(rows->size()) < page_rows)
            break;
        page.continue_after = {rows->back().timestamp, rows->back().id};
    }
    for (const auto& id : failed)
        if (!seen.contains(id))
            ++members.agents_failed;
    return members;
}

} // namespace yuzu::server
