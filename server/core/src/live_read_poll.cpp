#include "live_read_poll.hpp"

#include "utf8_clamp.hpp"

#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <thread>
#include <utility>

namespace yuzu::server::live {

namespace {

/// Append one chunk to the joined text. A chunk boundary is a line boundary, so a '\n' is added
/// between two non-empty chunks unless the text so far already ends in one. An empty chunk adds
/// nothing, and the first chunk is never prefixed.
void append_chunk(std::string& joined, const std::string& chunk) {
    if (chunk.empty())
        return;
    if (!joined.empty() && joined.back() != '\n')
        joined.push_back('\n');
    joined += chunk;
}

/// `text` cut to at most kLiveDetailMaxBytes at a UTF-8 character boundary.
std::string detail_of(std::string_view text) {
    return std::string(utf8_clamp_prefix(text, kLiveDetailMaxBytes));
}

/// The text after the first NON-EMPTY `error|` at the start of a line of `text`, cut at the end of
/// that line (a trailing '\r' dropped). An `error|` line with nothing after it is skipped and the
/// scan goes on, so an empty first line does not hide the device's real words. Empty when no line
/// qualifies. Mid-line occurrences never match.
std::string_view first_error_line_text(std::string_view text) {
    constexpr std::string_view kPrefix = "error|";
    while (!text.empty()) {
        const auto nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        if (line.starts_with(kPrefix)) {
            line.remove_prefix(kPrefix.size());
            if (!line.empty() && line.back() == '\r')
                line.remove_suffix(1);
            if (!line.empty())
                return line;
        }
        if (nl == std::string_view::npos)
            break;
        text.remove_prefix(nl + 1);
    }
    return {};
}

} // namespace

LiveRowsVerdict reduce_rows(std::span<const StoredResponse> rows, std::string_view agent_id,
                            const BoundedFacts* facts, bool rows_cut) {
    // Only this agent's rows, ordered ascending by row id alone: the id is assigned at insert, so
    // it is ingest order, which the second-resolution timestamp is not (see the header).
    std::vector<const StoredResponse*> mine;
    mine.reserve(rows.size());
    for (const auto& r : rows) {
        if (r.agent_id == agent_id)
            mine.push_back(&r);
    }
    std::ranges::sort(mine, [](const StoredResponse* a, const StoredResponse* b) { return a->id < b->id; });

    LiveRowsVerdict v;
    for (const auto* r : mine)
        v.result_status = worse(v.result_status, live_result_status_from_wire(r->plugin_result_status));
    bool failed = false;
    bool terminal = false; // ANY row with status >= 1 (a success or a failure)
    std::string failure_text;
    for (const auto* r : mine) {
        if (r->status >= 2) {
            failed = true;
            failure_text = r->error_detail; // the latest failing row speaks last
        }
        if (r->status >= 1)
            terminal = true;
    }

    // The store's facts see every permitted row, including any the row limit or the byte cut left
    // out of `rows`: a failing or terminal row that later chunks pushed out must still decide.
    if (facts != nullptr) {
        if (facts->any_failed) {
            failed = true;
            failure_text = facts->failed_detail; // the newest failing row over ALL rows speaks last
        }
        if (facts->any_terminal)
            terminal = true;
    }

    // FAILURE WINS: a failed row answers a failure even when partial output is also present, and
    // before any joining work is spent on output that will be discarded.
    if (failed) {
        v.outcome = LiveOutcome::kDeviceFailed;
        // The agent reports a plugin failure by writing `error|<text>` to the output and returning
        // non-zero, which the frame mapping makes a FAILURE frame with no `error` field. With no
        // failure text, the device's own words are the first non-empty `error|` line, searched in
        // this order and the first hit wins:
        //   1. the true head chunk from the facts, ONLY when the store's cut dropped the oldest
        //      rows (the head is the device's first words; a later surviving chunk must not beat it);
        //   2. the output of the terminal (status >= 2) rows, so an earlier chunk of data that
        //      happens to start a line with `error|` (an application named `error`) cannot win;
        //   3. every row's output in ingest order;
        //   4. the head chunk from the facts, when the cut did not apply.
        // A failure that has text keeps it; nothing else changes. The text is clamped as a view, so
        // a huge line is never copied whole.
        std::string_view device_text;
        const bool head_first = facts != nullptr && rows_cut;
        if (failure_text.empty() && head_first)
            device_text = first_error_line_text(facts->head_output);
        if (failure_text.empty() && device_text.empty()) {
            for (const auto* r : mine) {
                if (r->status < 2)
                    continue;
                device_text = first_error_line_text(r->output);
                if (!device_text.empty())
                    break;
            }
        }
        if (failure_text.empty() && device_text.empty()) {
            for (const auto* r : mine) {
                device_text = first_error_line_text(r->output);
                if (!device_text.empty())
                    break;
            }
        }
        if (failure_text.empty() && device_text.empty() && facts != nullptr && !head_first)
            device_text = first_error_line_text(facts->head_output);
        v.detail = failure_text.empty() ? detail_of(device_text) : detail_of(failure_text);
        return v;
    }

    std::string joined;
    for (const auto* r : mine)
        append_chunk(joined, r->output);

    if (!terminal) {
        // The head chunk is a device `error|` answer that the store's cut dropped: the answer is
        // already over the bounded read (the poll decides an over-cap partial at once, as an
        // answer), so it is decided as the device error it is, not as truncated output.
        if (facts != nullptr && rows_cut && facts->head_output.starts_with("error|")) {
            v.outcome = LiveOutcome::kDeviceError;
            v.detail = detail_of(std::string_view(facts->head_output).substr(6));
            return v;
        }
        // Nothing decided: output may be on its way (a RUNNING chunk landed before the terminal
        // frame). The joined text is handed back only so the loop can stop early over the cap.
        v.partial = !joined.empty();
        v.output = std::move(joined);
        return v; // outcome stays kTimeout (undecided)
    }
    // `error|` is read from the head of the answer. When the store cut the oldest rows, the head of
    // `joined` is a later chunk, so the true head chunk (from the facts) decides instead.
    const bool head_from_facts = facts != nullptr && rows_cut;
    const std::string_view head_text = head_from_facts ? std::string_view(facts->head_output)
                                                       : std::string_view(joined);
    if (head_text.starts_with("error|")) {
        v.outcome = LiveOutcome::kDeviceError;
        v.detail = detail_of(head_text.substr(6));
        return v;
    }
    v.outcome = LiveOutcome::kOk; // a terminal row, with or without output (empty success)
    v.output = std::move(joined);
    return v;
}

namespace {

/// Apply the byte cap to a joined answer. `head_lost` means the store left the oldest rows out,
/// so the answer is over the cap whatever its length. Returns false when the answer must be
/// refused (kRefuse); under kTruncateAtNewline it cuts and flags instead and returns true.
bool apply_output_cap(LivePollOutcome& out, const LivePollLimits& limits, bool head_lost) {
    const bool over = head_lost || out.output.size() > limits.max_output_bytes;
    if (!over)
        return true;
    if (limits.over_cap == OverCapPolicy::kRefuse)
        return false;
    out.truncated = true;
    if (out.output.size() <= limits.max_output_bytes)
        return true; // only the head was lost: what is left fits
    // Cut at the last newline inside the cap so no row is split; with no newline inside the cap
    // nothing whole fits and the answer is empty and truncated. A CRLF line keeps no '\r'.
    const std::string_view head(out.output.data(), limits.max_output_bytes);
    const auto nl = head.rfind('\n');
    std::size_t keep = nl == std::string_view::npos ? 0 : nl;
    if (keep > 0 && out.output[keep - 1] == '\r')
        --keep;
    out.output.resize(keep);
    return true;
}

/// An answer over the cap that must be refused.
LivePollOutcome too_large() {
    LivePollOutcome out;
    out.outcome = LiveOutcome::kOutputTooLarge;
    return out;
}

/// One non-degraded read decided or not: the decided outcome (kOk, kDeviceFailed, kDeviceError, or
/// kOutputTooLarge for an answer over the byte cap under kRefuse), or nullopt when nothing is decided
/// yet (the caller reads again). `saw_partial` is set when output has arrived without a terminal row.
std::optional<LivePollOutcome> decide_read(const LiveRowsRead& read, std::string_view agent_id,
                                           const LivePollLimits& limits, bool& saw_partial) {
    auto verdict = reduce_rows(read.rows, agent_id, read.facts ? &*read.facts : nullptr, read.capped);
    LivePollOutcome out;
    switch (verdict.outcome) {
    case LiveOutcome::kOk:
        out.outcome = LiveOutcome::kOk;
        out.output = std::move(verdict.output);
        out.result_status = verdict.result_status;
        if (!apply_output_cap(out, limits, read.capped))
            return too_large();
        return out;
    case LiveOutcome::kDeviceFailed:
    case LiveOutcome::kDeviceError:
        out.outcome = verdict.outcome;
        out.detail = std::move(verdict.detail);
        return out;
    default: // kTimeout: undecided, read again unless the output is already over the cap
        break;
    }
    if (verdict.partial) {
        saw_partial = true;
        // Output past the cap decides the answer without waiting for a terminal row: more
        // output can only make it larger, and every further read would re-materialise it.
        if (read.capped || verdict.output.size() > limits.max_output_bytes) {
            out.outcome = LiveOutcome::kOk;
            out.output = std::move(verdict.output);
            out.result_status = verdict.result_status;
            if (!apply_output_cap(out, limits, read.capped))
                return too_large();
            return out;
        }
    }
    return std::nullopt;
}

} // namespace

LivePollOutcome poll_live_output(const LiveRowsFn& read_rows, std::string_view agent_id,
                                 const LivePollLimits& limits, const LiveSleepFn& sleep_fn,
                                 const LiveStopFn& should_stop, const LiveClockFn& now_fn) {
    const auto now = [&]() { return now_fn ? now_fn() : std::chrono::steady_clock::now(); };
    const auto stopping = [&]() { return should_stop && should_stop(); };
    const auto deadline = now() + limits.deadline;

    int degraded = 0;
    int polls = 0;
    bool saw_partial = false;
    for (int i = 0; i < limits.max_polls; ++i) {
        if (stopping()) {
            LivePollOutcome out;
            out.outcome = LiveOutcome::kShuttingDown;
            return out;
        }
        if (i > 0) { // read first; back off only after a miss
            if (now() >= deadline)
                break; // the wall budget is spent (slow reads count against it)
            if (sleep_fn)
                sleep_fn(limits.interval);
            else
                std::this_thread::sleep_for(limits.interval);
            if (stopping()) {
                LivePollOutcome out;
                out.outcome = LiveOutcome::kShuttingDown;
                return out;
            }
        }
        ++polls;
        // A degraded read is empty for this iteration; the bounded loop retries (deny-or-benign).
        const auto read = read_rows ? read_rows() : std::nullopt;
        if (!read) {
            ++degraded;
            continue;
        }
        if (auto decided = decide_read(*read, agent_id, limits, saw_partial))
            return std::move(*decided);
    }
    LivePollOutcome out;
    if (polls > 0 && degraded == polls) {
        out.outcome = LiveOutcome::kStoreDegraded;
    } else if (saw_partial) {
        out.outcome = LiveOutcome::kIncomplete;
        out.detail = std::string(kLiveIncompleteDetail); // the partial output is discarded
    } else {
        out.outcome = LiveOutcome::kTimeout;
    }
    return out;
}

namespace {

/// One command's read from the store: scoped to the agent in SQL, ordered by id, under the
/// fixed-plugin tier filter, with decision facts over every stored row. The reader holds `store`
/// and `tier` by reference and copies the rest: it must not outlive them.
LiveRowsFn store_reader(const ResponseStore& store, const std::string& command_id,
                        std::string_view agent_id, const ResponseTierFilter& tier,
                        std::size_t max_output_bytes) {
    ResponseQuery q;
    q.agent_id = std::string(agent_id); // scoped in SQL, before the LIMIT
    q.limit = kLivePollRowLimit;
    // Rank by id alone: ids are the order the reducer trusts, a stored timestamp can step
    // backwards, and a timestamp ranking could then cut a separately inserted terminal row (the
    // newest by id; when the terminal frame instead finalizes the chunks in place, every chunk row
    // carries the terminal status and no row is special) at
    // the row limit or the byte cap before the reducer sees it. With `order_by_id`, query_bounded
    // keeps the newest row by id (the terminal row) and cuts the older rows at the byte cap, so
    // the LIMIT edge is deterministic. A cut or a row-limit hit means the head of the answer is
    // missing: `capped`.
    q.order_by_id = true;
    // And decide from facts over every stored row, not only the rows that survive the cut: a
    // failing row, the terminal row or an `error|` head chunk that later rows (a late or duplicate
    // delivery) pushed past the row limit or the byte cap must still answer.
    q.with_decision_facts = true;
    return [&store, command_id, &tier, q = std::move(q),
            max_output_bytes]() -> std::optional<LiveRowsRead> {
        auto bounded = store.query_bounded(command_id, tier, q, std::nullopt, max_output_bytes);
        if (!bounded)
            return std::nullopt;
        LiveRowsRead read;
        read.capped = bounded->row_cap_hit || bounded->byte_cap_hit;
        read.rows = std::move(bounded->rows);
        read.facts = std::move(bounded->facts);
        return read;
    };
}

/// The four answers that carry no device text leave nothing in the audit rows or the response
/// body that names the agent command. One line here, for both surfaces, gives an operator the
/// command_id, which keys the stored rows. The request's own correlation id (`cid`) is not in
/// scope in this unit, so a caller's `cid` reaches this line by agent_id and time only.
/// agent_id is the caller's device id; command_id is server-minted. Both go through
/// `log_token` (CWE-117), command_id as defence in depth. A shutdown is an expected operator
/// action, so it logs at info like the other shutdown-time cancellations; the rest warn.
/// `role` is `primary` or `secondary` (a fixed word): a two-command kind's connections command that
/// is late or incomplete leaves an `ok` tree, and a line without its role reads like a failed read.
void log_unanswered(LiveOutcome outcome, const std::string& command_id, std::string_view agent_id,
                    std::string_view role) {
    switch (outcome) {
    case LiveOutcome::kTimeout:
    case LiveOutcome::kIncomplete:
    case LiveOutcome::kShuttingDown:
    case LiveOutcome::kStoreDegraded:
        spdlog::log(outcome == LiveOutcome::kShuttingDown ? spdlog::level::info : spdlog::level::warn,
                    "live read: {} role={} command_id={} agent_id={}", to_token(outcome), role,
                    ::yuzu::log_token(command_id), ::yuzu::log_token(agent_id));
        break;
    default:
        break;
    }
}

} // namespace

LivePollOutcome poll_live_output(const ResponseStore& store, const std::string& command_id,
                                 std::string_view agent_id, const ForensicsPluginSet* forensics_plugins,
                                 const LivePollLimits& limits, const LiveSleepFn& sleep_fn,
                                 const LiveStopFn& should_stop, const LiveClockFn& now_fn) {
    // #4990: this poll reads back a command the caller dispatched itself from the fixed live
    // kinds (device info plugins, none Forensics-tier), so the Forensics tier is excluded
    // outright rather than derived from the caller. A null set refuses every row.
    const auto tier = ResponseTierFilter::for_fixed_plugin_poll(forensics_plugins);
    auto outcome = poll_live_output(store_reader(store, command_id, agent_id, tier,
                                                 limits.max_output_bytes),
                                    agent_id, limits, sleep_fn, should_stop, now_fn);
    log_unanswered(outcome.outcome, command_id, agent_id, "primary");
    return outcome;
}

LivePairOutcome poll_live_pair(const LiveRowsFn& read_primary, const LiveRowsFn& read_secondary,
                               std::string_view agent_id, const LivePairLimits& limits,
                               const LiveSleepFn& sleep_fn, const LiveStopFn& should_stop,
                               const LiveClockFn& now_fn) {
    const auto now = [&]() { return now_fn ? now_fn() : std::chrono::steady_clock::now(); };
    const auto stopping = [&]() { return should_stop && should_stop(); };
    const auto deadline = now() + limits.primary.deadline;

    // The secondary is read against its own byte cap and ALWAYS refused, never cut: a connections
    // list cut at a newline would join as if it were whole.
    LivePollLimits secondary_limits = limits.primary;
    secondary_limits.max_output_bytes = limits.secondary_max_output_bytes;
    secondary_limits.over_cap = OverCapPolicy::kRefuse;

    struct Source {
        int polls = 0;
        int degraded = 0;
        bool saw_partial = false;
        std::optional<LivePollOutcome> decided;
        /// What this source was when the loop ended without deciding it.
        LivePollOutcome undecided() const {
            LivePollOutcome out;
            if (polls > 0 && degraded == polls) {
                out.outcome = LiveOutcome::kStoreDegraded;
            } else if (saw_partial) {
                out.outcome = LiveOutcome::kIncomplete;
                out.detail = std::string(kLiveIncompleteDetail);
            } else {
                out.outcome = LiveOutcome::kTimeout;
            }
            return out;
        }
    };
    Source primary;
    Source secondary;
    const auto step = [&](Source& src, const LiveRowsFn& read_rows, const LivePollLimits& lim) {
        ++src.polls;
        const auto read = read_rows ? read_rows() : std::nullopt;
        if (!read) {
            ++src.degraded; // a degraded read is empty for this iteration
            return;
        }
        src.decided = decide_read(*read, agent_id, lim, src.saw_partial);
    };
    const auto shutting_down = [&]() {
        LivePollOutcome out;
        out.outcome = LiveOutcome::kShuttingDown;
        return out;
    };
    // The loop ended with the primary not decided, or decided ok: assemble the pair.
    const auto finish_pair = [&](bool include_undecided_secondary) {
        LivePairOutcome pair;
        if (primary.decided)
            pair.primary = *primary.decided;
        else
            pair.primary = primary.undecided();
        if (primary.decided && primary.decided->outcome == LiveOutcome::kOk)
            pair.secondary = secondary.decided ? *secondary.decided
                             : include_undecided_secondary ? std::optional<LivePollOutcome>{secondary.undecided()}
                                                           : std::nullopt;
        return pair;
    };

    // The primary governs the request; the secondary (read from the first iteration, so a quick
    // command is usually decided before the slow primary is) only ever adds to an ok answer. Once the
    // primary is ok the loop keeps reading the secondary for the grace and no longer.
    std::optional<std::chrono::steady_clock::time_point> grace_end;
    for (int i = 0; i < limits.primary.max_polls; ++i) {
        const auto stopped_pair = [&]() {
            LivePairOutcome pair;
            if (primary.decided && primary.decided->outcome == LiveOutcome::kOk) {
                pair.primary = *primary.decided;
                pair.secondary = shutting_down(); // the tree is whole; the connections are not
            } else {
                pair.primary = shutting_down();
            }
            return pair;
        };
        if (stopping())
            return stopped_pair();
        if (i > 0) { // read first; back off only after a miss
            const auto t = now();
            if (t >= deadline || (grace_end && t >= *grace_end))
                break; // the wall budget, or the secondary's grace, is spent
            if (sleep_fn)
                sleep_fn(limits.primary.interval);
            else
                std::this_thread::sleep_for(limits.primary.interval);
            if (stopping())
                return stopped_pair();
        }
        if (!primary.decided) {
            step(primary, read_primary, limits.primary);
            if (primary.decided && primary.decided->outcome != LiveOutcome::kOk)
                return finish_pair(false); // a failure of the tree is the answer; the secondary is dropped
        }
        if (!secondary.decided) {
            // The primary read above may have spent the rest of the budget; a second read must not
            // START past the deadline (the single-command loop never does). The loop ends here, and
            // an undecided secondary is reported as the timeout it is.
            if (now() >= deadline)
                break;
            step(secondary, read_secondary, secondary_limits);
        }
        if (primary.decided) {
            if (secondary.decided)
                return finish_pair(false);
            if (!grace_end)
                grace_end = std::min(deadline, now() + limits.secondary_grace);
        }
    }
    return finish_pair(true);
}

LivePairOutcome poll_live_pair(const ResponseStore& store, const std::string& command_id,
                               const std::string& secondary_command_id, std::string_view agent_id,
                               const ForensicsPluginSet* forensics_plugins,
                               const LivePairLimits& limits, const LiveSleepFn& sleep_fn,
                               const LiveStopFn& should_stop, const LiveClockFn& now_fn) {
    const auto tier = ResponseTierFilter::for_fixed_plugin_poll(forensics_plugins);
    auto pair = poll_live_pair(store_reader(store, command_id, agent_id, tier,
                                            limits.primary.max_output_bytes),
                               store_reader(store, secondary_command_id, agent_id, tier,
                                            limits.secondary_max_output_bytes),
                               agent_id, limits, sleep_fn, should_stop, now_fn);
    log_unanswered(pair.primary.outcome, command_id, agent_id, "primary");
    if (pair.secondary)
        log_unanswered(pair.secondary->outcome, secondary_command_id, agent_id, "secondary");
    return pair;
}

LiveConnectionsRead connections_read_from_poll(const LivePollOutcome& polled) {
    LiveConnectionsRead read;
    if (polled.outcome == LiveOutcome::kOk) {
        read.output = polled.output;
        read.result_status = polled.result_status;
    } else {
        read.omitted_reason = std::string(to_token(polled.outcome));
    }
    return read;
}

} // namespace yuzu::server::live
