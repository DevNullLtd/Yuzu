#pragma once

/// @file file_search_job_rules.hpp
/// Pure rules of a fleet file-search job: states, job-creation confirmation, the trial (canary)
/// cohort, admission, and the reading of one slice's stored answer. No clock, no state and no I/O:
/// callers pass elapsed times and window flags. The one rule that shapes the rest: an answer that
/// cannot be proven complete is `unknown`, never an empty or finished result.
///
/// Rows are parsed as text only (the shapes are the file_search plugin's, file_search_rows.hpp).
/// The 50-row cap is NOT decided here: the store decides `capped` from the rows it holds, so these
/// rules never count matches. A chunk's error detail is never an input.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "dispatch_denial.hpp" // detail::DispatchDenialReason

namespace yuzu::server::file_search_job {

/// Devices in the trial cohort; a job this small has no trial and starts running.
inline constexpr std::size_t kCanaryDevices = 5;
/// The JOB-CREATION threshold only: a job of more distinct devices needs an explicit confirm. The
/// guard for direct dispatch is the follow-up to #8471.
inline constexpr std::size_t kConfirmAbove = 100;
/// Slices in flight across ALL jobs, one device per slice: the throughput lever. Scale, reasoned
/// from the constants here and not measured (#8472 owns the number):
///  - The count is fleet-wide and admission starts from it. A slice is seen finished only at a tick
///    (one per schedule-thread pass, about 30 s). The slots a job's answers free are offered to
///    that job and to the jobs after it in the same tick, and to the jobs before it at the next,
///    so at most kMaxInFlightSlices slices start per tick: about 288,000 per kJobWindowMs (24 h).
///  - A job for 2,000,000 devices therefore cannot finish in its window, even at one slice per
///    device (about 20,000 ticks, 6.9 days). At the window it ends `failed` with reason
///    `job_window`, and every device it had not answered is `unknown`, never `done`.
///  - Each tick, for each active job, the runner reads its in-flight devices (at most
///    kMaxInFlightSlices rows) and one bounded stored-answer read (kMaxAnswerChunks,
///    kMaxAnswerBytes) per in-flight device, then its verdict (the trial's five rows while it is on
///    trial, one existence probe once it runs) and at most the free slots of its pending rows. None
///    of that grows with the device count of a job. It grows with the number of active jobs and
///    the slices in flight, on the thread that also evaluates schedules and delivers the command
///    outbox.
///  - A device keeps at most 50 matches: up to 100,000,000 rows for such a job. The store's
///    retention prune deletes a device's rows 90 days after it settled.
inline constexpr std::size_t kMaxInFlightSlices = 100;
inline constexpr int kMaxDeviceStalls = 3;
/// Store calls that did not answer, in one tick (an unreadable device or response read, a record
/// the store could not write), before the tick ends and the next one tries again. A store that is not
/// answering makes every later call wait the pool's own timeout, so the tick stops and does not
/// spend it job by job. The same number, for the same reason, as kMaxArmingUnavailablePerTick
/// (schedule_arming_check.hpp). A claim that could not answer ends the tick at the first.
inline constexpr int kMaxStoreFailuresPerTick = 3;
/// The time a tick spends starting work before it yields to the next pass: one outbox period
/// (5 s), since the tick shares its thread with schedule evaluation and outbox delivery. The
/// budget is COOPERATIVE: it is read at a few points and never interrupts work in progress (see
/// the runner's header).
inline constexpr std::int64_t kTickBudgetMs = 5'000;
/// Busy answers in a row that end a device `unknown` with reason `busy_limit`. A device answers
/// `busy` while it runs another slice, and two jobs on one device make the later one read `busy`
/// for as many slices as the earlier one needs (one slice a tick, so 120 is about an hour of
/// ticks). A busy answer is not a stall, so this is its own ceiling.
inline constexpr int kMaxDeviceBusy = 120;
inline constexpr std::int64_t kSliceAnswerTimeoutMs = 120'000;
/// The trial's time box. It opens at the trial's first dispatch that the chokepoint did not refuse,
/// not at creation, so a job that was held or refused has no window running (owner ruling
/// 2026-12-06, #9235). When it ends, a `canary` job is decided on the answers it has.
inline constexpr std::int64_t kCanaryWindowMs = 300'000;
/// The runner ends a job at this age (there is no clock here), and every device still pending or in
/// flight then becomes `unknown`, never `done`.
inline constexpr std::int64_t kJobWindowMs = 86'400'000;
/// Page size and bounds of one stored-answer read.
inline constexpr int kAnswerPageRows = 200;
inline constexpr std::size_t kMaxAnswerChunks = 4096;
/// Twice the plugin's 8 MiB slice row budget (file_search_rows.hpp, kSliceRowBytes); reasoned.
inline constexpr std::size_t kMaxAnswerBytes = 16u * 1024 * 1024;
/// The most bytes one stored `job_match` row may hold: the plugin's own ceiling for one match row
/// (kMaxMatchRowBytes, agents/plugins/file_search/src/file_search_rows.hpp, which the server cannot
/// include), so no row the plugin can send is refused. Three layers use this one number: the answer
/// rule below, the refusal in the store's record_answer, and the column CHECK of migration 3.
inline constexpr std::size_t kMaxMatchRowBytes = 192u * 1024;

/// The results reader's page: entries (a match row, or a device with no match row) served by default
/// and at most, and the bytes of one response page. A surface's byte budget (`kResultsPageBytes` for
/// REST, `kMcpResultsPageBytes` for MCP) bounds the stored row bytes in the store's one statement
/// (memory) and the serialized page in the runner (wire).
inline constexpr int kResultsDefaultRows = 200;
inline constexpr int kResultsMaxRows = 1000;
inline constexpr std::size_t kResultsPageBytes = 4u * 1024 * 1024;
/// Characters of a device's `reason` a results page carries; the page read cuts it in SQL.
inline constexpr int kResultsReasonChars = 256;
/// What a results response body holds besides its devices: its fixed text and the longest cursor
/// token (`fr1:`, a key of at most two digits, `:` and a 256-byte agent id in base64url, 351 bytes
/// quoted). The job id's own text is subtracted separately.
inline constexpr std::size_t kResultsEnvelopeBytes = 1024;
/// What one device object holds besides the text of its agent id, state, reason and coverage: its
/// keys, its two numbers, its punctuation and the comma before it (95 bytes, spelled out).
inline constexpr std::size_t kResultsDeviceFixedBytes = 128;
static_assert(kResultsDefaultRows >= 1 && kResultsDefaultRows <= kResultsMaxRows,
              "the default page is inside the allowed range");
static_assert(kMaxMatchRowBytes < kResultsPageBytes,
              "the one entry a page always holds fits the page's byte cap");
// One longest entry always fits a REST page with its envelope. A byte or character of text is at worst
// six bytes on the wire (a control character's JSON escape); the row is capped by the table's CHECK
// (kMaxMatchRowBytes), the agent id by the longest id the server accepts (256 bytes), the reason by
// the SQL cut, the state by its CHECK (`in_flight` is the longest value) and the coverage is written only as `complete`,
// `partial` or empty. A row's comma is one more byte, and the job id (at most 128 bytes) is
// subtracted by `results_fit`.
inline constexpr std::size_t kResultsLongestEntryBytes =
    6 * (kMaxMatchRowBytes + 256 + std::size_t{kResultsReasonChars} + 9 + 8) + 1 +
    kResultsDeviceFixedBytes + kResultsEnvelopeBytes + 6 * 128;
static_assert(kResultsLongestEntryBytes <= kResultsPageBytes,
              "one longest entry plus the envelope fits a results page");

/// The byte budget of an MCP results page. A page is cut to it, and a page always holds its first
/// entry, which may be larger.
inline constexpr std::size_t kMcpResultsPageBytes = 1u * 1024 * 1024;
/// The most bytes one MCP results answer holds, besides the request id the caller chose. A page
/// payload is at most the larger of the budget and one longest entry (about 1.13 MiB when a row of
/// kMaxMatchRowBytes is all control bytes: over the budget, and served alone). `structuredContent`
/// carries the payload once. The text copy is a JSON string of a compact dump, which holds no raw
/// control byte, so only its quotes and backslashes grow (`detail::json_escape`, mcp_jsonrpc.hpp):
/// at most twice the payload. The last 8 KiB is the envelope around both.
inline constexpr std::size_t kMcpResultsAnswerMaxBytes =
    3 * std::max(kMcpResultsPageBytes, kResultsLongestEntryBytes) + 8u * 1024;
static_assert(kMcpResultsAnswerMaxBytes <= kResultsPageBytes,
              "an MCP results answer is never larger than a REST results page");

/// True once a tick that began at `started_ms` has spent its budget at `now_ms` (the same monotonic
/// clock for both; zero is a valid reading).
[[nodiscard]] constexpr bool tick_budget_spent(std::int64_t started_ms,
                                               std::int64_t now_ms) noexcept {
    return now_ms - started_ms >= kTickBudgetMs;
}

// ---- states ----

enum class JobStatus { canary, running, complete, failed, cancelled };

[[nodiscard]] constexpr std::string_view to_token(JobStatus s) noexcept {
    switch (s) {
    case JobStatus::canary:
        return "canary";
    case JobStatus::running:
        return "running";
    case JobStatus::complete:
        return "complete";
    case JobStatus::failed:
        return "failed";
    case JobStatus::cancelled:
        return "cancelled";
    }
    return {};
}

enum class DeviceState { pending, in_flight, done, capped, unknown, failed };
inline constexpr std::array kDeviceStates{DeviceState::pending, DeviceState::in_flight,
                                          DeviceState::done,    DeviceState::capped,
                                          DeviceState::unknown, DeviceState::failed};

[[nodiscard]] constexpr std::string_view to_token(DeviceState s) noexcept {
    switch (s) {
    case DeviceState::pending:
        return "pending";
    case DeviceState::in_flight:
        return "in_flight";
    case DeviceState::done:
        return "done";
    case DeviceState::capped:
        return "capped";
    case DeviceState::unknown:
        return "unknown";
    case DeviceState::failed:
        return "failed";
    }
    return {};
}

[[nodiscard]] constexpr std::optional<DeviceState>
device_state_from_token(std::string_view t) noexcept {
    for (const DeviceState s : kDeviceStates) {
        if (to_token(s) == t)
            return s;
    }
    return std::nullopt;
}

[[nodiscard]] constexpr bool is_terminal(DeviceState s) noexcept {
    return s != DeviceState::pending && s != DeviceState::in_flight;
}

// ---- job creation ----

/// The job's frozen target set: sorted ascending, de-duplicated, empty ids dropped.
[[nodiscard]] inline std::vector<std::string> normalize_targets(std::vector<std::string> ids) {
    std::erase_if(ids, [](const std::string& id) { return id.empty(); });
    std::ranges::sort(ids);
    const auto repeats = std::ranges::unique(ids);
    ids.erase(repeats.begin(), repeats.end());
    return ids;
}

enum class CreateDecision { ok, empty_targets, confirmation_required };

[[nodiscard]] constexpr std::string_view to_token(CreateDecision d) noexcept {
    switch (d) {
    case CreateDecision::ok:
        return "ok";
    case CreateDecision::empty_targets:
        return "empty_targets";
    case CreateDecision::confirmation_required:
        return "confirmation_required";
    }
    return {};
}

/// `distinct_targets` is the whole job's distinct devices, connected or not. The job is the
/// confirmed unit: nothing asks again per slice, per tick or per restart.
[[nodiscard]] constexpr CreateDecision decide_create(std::size_t distinct_targets,
                                                     bool confirm) noexcept {
    if (distinct_targets == 0)
        return CreateDecision::empty_targets;
    if (distinct_targets > kConfirmAbove && !confirm)
        return CreateDecision::confirmation_required;
    return CreateDecision::ok;
}

// ---- the job's spec ----

/// The longest root and pattern a job may carry. They mirror the plugin's own ceilings
/// (kMaxRootBytes, agents/plugins/file_search/src/file_search_rows.hpp; kMaxPatternBytes,
/// agents/shared/file_search_query.hpp), which the server cannot include: a job is refused here, once,
/// and not after one slice has been sent to every device. Pinned by literals in the rules test.
inline constexpr std::size_t kMaxRootBytes = 4'096;
inline constexpr std::size_t kMaxPatternBytes = 128;

enum class SpecDecision { ok, invalid_root, invalid_pattern, invalid_kinds };

[[nodiscard]] constexpr std::string_view to_token(SpecDecision d) noexcept {
    switch (d) {
    case SpecDecision::ok:
        return "ok";
    case SpecDecision::invalid_root:
        return "invalid_root";
    case SpecDecision::invalid_pattern:
        return "invalid_pattern";
    case SpecDecision::invalid_kinds:
        return "invalid_kinds";
    }
    return {};
}

/// A text the job stores and every slice repeats: no byte below 0x20 (so no NUL) and no 0x7F.
[[nodiscard]] constexpr bool is_plain_spec_text(std::string_view text) noexcept {
    return std::ranges::none_of(text, [](char c) {
        const auto b = static_cast<unsigned char>(c);
        return b < 0x20 || b == 0x7F;
    });
}

/// The shape of a job's root, pattern and kinds, judged before anything is stored or asked. The
/// agent stays the authority for the full grammar of each: only what the server must hold to is
/// decided here. A root and a pattern are non-empty, within their caps and plain text; kinds is
/// exactly one of the plugin's tokens, or empty (files).
[[nodiscard]] constexpr SpecDecision validate_spec(std::string_view root, std::string_view pattern,
                                                   std::string_view kinds) noexcept {
    if (root.empty() || root.size() > kMaxRootBytes || !is_plain_spec_text(root))
        return SpecDecision::invalid_root;
    if (pattern.empty() || pattern.size() > kMaxPatternBytes || !is_plain_spec_text(pattern))
        return SpecDecision::invalid_pattern;
    if (!kinds.empty() && kinds != "files" && kinds != "directories" && kinds != "both")
        return SpecDecision::invalid_kinds;
    return SpecDecision::ok;
}

// ---- the job's approval ----

/// The definition id every file search job approval carries (a ticket's `definition_id`).
inline constexpr std::string_view kApprovalDefinitionId = "file_search_job.create";
/// A job id as a caller may name one: 1 to 128 of `A-Z a-z 0-9 _ -`, the path segment the REST
/// routes accept.
[[nodiscard]] constexpr bool is_valid_job_id(std::string_view id) noexcept {
    return !id.empty() && id.size() <= 128 && std::ranges::all_of(id, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '-';
    });
}

/// The longest approval id `create` accepts.
inline constexpr std::size_t kMaxApprovalIdBytes = 128;

/// An approval id is a token: non-empty, at most kMaxApprovalIdBytes, every byte in 0x21..0x7E. An
/// empty id is no approval (the job runs on its creator's administrator role) and is never legal here.
[[nodiscard]] constexpr bool is_valid_approval_id(std::string_view id) noexcept {
    return !id.empty() && id.size() <= kMaxApprovalIdBytes &&
           std::ranges::all_of(id, [](char c) {
               const auto b = static_cast<unsigned char>(c);
               return b >= 0x21 && b <= 0x7E;
           });
}

/// The text whose SHA-256 is a job's `targets_sha256`: each of the sorted, de-duplicated ids
/// (`normalize_targets`) followed by a newline. One function, so the runner that stores the digest
/// and the surface that mints the ticket cannot spell it two ways.
[[nodiscard]] inline std::string targets_digest_input(std::span<const std::string> sorted_ids) {
    std::string out;
    for (const std::string& id : sorted_ids) {
        out += id;
        out += '\n';
    }
    return out;
}

/// What an approval of a job binds, as the ticket's scope text: a marker line naming the cover
/// window (the job window, which is also how long a first use covers), then the search by its root,
/// pattern and kinds (each length-prefixed, so `a` + `bc` is not `ab` + `c`), the device count and
/// the SHA-256 of the sorted device ids. The ids themselves are not part of it: a list of a fleet's
/// size can be neither stored nor compared at each tick. The surface that mints the ticket and the
/// runner that checks it both call this one function, from the same stored values, so a job whose
/// stored row differs from what was approved asks for a different subject and is not covered.
[[nodiscard]] inline std::string approval_subject(std::string_view root, std::string_view pattern,
                                                  std::string_view kinds, std::size_t total,
                                                  std::string_view targets_sha256) {
    const auto prefixed = [](std::string_view key, std::string_view value) {
        std::string line(key);
        line += '=';
        line += std::to_string(value.size());
        line += ':';
        line += value;
        line += '\n';
        return line;
    };
    std::string out = "file_search_job window_s=" + std::to_string(kJobWindowMs / 1000) + "\n";
    out += prefixed("root", root);
    out += prefixed("pattern", pattern);
    out += prefixed("kinds", kinds);
    out += "devices=" + std::to_string(total) + "\n";
    out += "targets_sha256=";
    out += targets_sha256;
    return out;
}

/// The trial cohort: the first kCanaryDevices of the normalized (sorted) ids.
[[nodiscard]] inline std::vector<std::string>
canary_cohort(std::span<const std::string> sorted_ids) {
    const auto first = sorted_ids.first(std::min(kCanaryDevices, sorted_ids.size()));
    return {first.begin(), first.end()};
}

[[nodiscard]] constexpr JobStatus initial_job_status(std::size_t distinct_targets) noexcept {
    return distinct_targets <= kCanaryDevices ? JobStatus::running : JobStatus::canary;
}

// ---- admission ----

/// Admission by completion: only what the budget has free of what is ready.
[[nodiscard]] constexpr std::size_t slices_to_admit(std::size_t in_flight, std::size_t ready,
                                                    std::size_t budget) noexcept {
    return std::min(ready, in_flight < budget ? budget - in_flight : std::size_t{0});
}

[[nodiscard]] inline std::string slice_execution_id(std::string_view job_id,
                                                    std::string_view agent_id, int slice) {
    std::string id = "fsjob-";
    id += job_id;
    id += '-';
    id += agent_id;
    id += '-';
    id += std::to_string(slice);
    return id;
}

// ---- the stored answer ----

inline constexpr std::string_view kReasonAnswerTimeout = "answer_timeout";
inline constexpr std::string_view kReasonAnswerTooLarge = "answer_too_large";
inline constexpr std::string_view kReasonNoSearchRow = "no_search_row";
inline constexpr std::string_view kReasonBadCursor = "bad_cursor";
inline constexpr std::string_view kReasonCanaryNoAnswer = "canary_no_answer";
/// The plugin's own spelling (file_search_request.hpp): a root that does not exist on the device.
inline constexpr std::string_view kReasonRootNotFound = "root_not_found";
inline constexpr std::string_view kReasonBusyLimit = "busy_limit";
inline constexpr std::string_view kReasonCursorNotAdvancing = "cursor_not_advancing";
inline constexpr std::string_view kReasonMatchRowTooLarge = "match_row_too_large";

/// What response_store.cpp appends, on its own line, when it cuts a row's output or drops rows past
/// the per-agent cap (kTruncationMarker, kRowCapMarker there; private to that file).
inline constexpr std::string_view kServerTruncationMarker = "...[truncated by server ingest cap]";
inline constexpr std::string_view kServerRowCapMarker = "...[rows past per-agent cap dropped]";

struct StoredChunk {
    std::int64_t id{0};
    int status{0};
    std::string_view output;
};

struct SliceRead {
    std::vector<std::string> rows;
    bool transport_terminal{false};
    bool saturated{false};
};

/// Chunks in any order become rows in id order (ingest order, the order live_read_poll.cpp trusts).
/// A chunk boundary is a line boundary; empty lines are dropped. `terminal` and `saturated` are the
/// reader's decisions and pass through.
[[nodiscard]] inline SliceRead assemble_answer(std::span<const StoredChunk> chunks, bool terminal,
                                               bool saturated) {
    std::vector<StoredChunk> ordered(chunks.begin(), chunks.end());
    std::ranges::sort(ordered, {}, &StoredChunk::id);
    SliceRead read;
    read.transport_terminal = terminal;
    read.saturated = saturated;
    for (const StoredChunk& chunk : ordered) {
        std::string_view rest = chunk.output;
        while (!rest.empty()) {
            const auto end = rest.find('\n');
            const std::string_view line = rest.substr(0, end);
            if (!line.empty())
                read.rows.emplace_back(line);
            rest.remove_prefix(end == std::string_view::npos ? rest.size() : end + 1);
        }
    }
    return read;
}

enum class SliceOutcome { pending, unknown, ok, busy, invalid, failed };

struct SliceAnswer {
    SliceOutcome outcome{SliceOutcome::unknown};
    std::string reason;
    std::string cursor;
    std::vector<std::string> matches;
    bool coverage_complete{false};
};

/// Judge one slice's answer. `waited_ms` is the time since its dispatch. The order of the checks is
/// the rule: an answer still streaming is not judged, and nothing is read out of an answer that is
/// unfinished, saturated, cut by the server, or without a LAST-row `search|<status>|<reason>|...`
/// trailer. The server's cut is looked for before the trailer, so an answer it cut is told apart
/// (`answer_too_large`) from one that never carried a trailer (`no_search_row`), whichever row the
/// marker sits on. A `match|` row longer than kMaxMatchRowBytes makes the answer `unknown`
/// (`match_row_too_large`) and nothing is read out of it; it is checked after the cut and the
/// trailer, so a cut answer still reads `answer_too_large`. Only match rows are judged: only they
/// are stored.
[[nodiscard]] inline SliceAnswer read_slice_answer(const SliceRead& read, std::int64_t waited_ms) {
    const auto unknown = [](std::string_view why) {
        SliceAnswer a;
        a.reason = why;
        return a;
    };
    if (!read.transport_terminal) {
        if (waited_ms >= kSliceAnswerTimeoutMs)
            return unknown(kReasonAnswerTimeout);
        SliceAnswer a;
        a.outcome = SliceOutcome::pending;
        return a;
    }
    if (read.saturated)
        return unknown(kReasonAnswerTooLarge);
    // ends_with: the marker is a line of its own, and no plugin row ends in its text (a file name
    // that holds it sits mid-row).
    if (std::ranges::any_of(read.rows, [](const std::string& row) {
            return row.ends_with(kServerTruncationMarker) || row.ends_with(kServerRowCapMarker);
        }))
        return unknown(kReasonAnswerTooLarge);

    constexpr std::string_view kTrailer = "search|";
    std::string_view last = read.rows.empty() ? std::string_view{} : read.rows.back();
    if (!last.starts_with(kTrailer))
        return unknown(kReasonNoSearchRow);
    last.remove_prefix(kTrailer.size());
    const auto status_end = last.find('|');
    if (status_end == std::string_view::npos)
        return unknown(kReasonNoSearchRow);
    const auto reason_end = last.find('|', status_end + 1);
    if (reason_end == std::string_view::npos)
        return unknown(kReasonNoSearchRow);
    const std::string_view status = last.substr(0, status_end);

    SliceAnswer a;
    if (status == "ok")
        a.outcome = SliceOutcome::ok;
    else if (status == "busy")
        a.outcome = SliceOutcome::busy;
    else if (status == "invalid")
        a.outcome = SliceOutcome::invalid;
    else if (status == "failed")
        a.outcome = SliceOutcome::failed;
    else
        return unknown(kReasonNoSearchRow);
    a.reason = last.substr(status_end + 1, reason_end - status_end - 1);

    constexpr std::string_view kCursor = "cursor|";
    for (const std::string& row : read.rows) {
        if (row.starts_with("match|")) {
            if (row.size() > kMaxMatchRowBytes)
                return unknown(kReasonMatchRowTooLarge);
            a.matches.push_back(row);
        } else if (row.starts_with(kCursor))
            a.cursor = row.substr(kCursor.size());
        else if (row.starts_with("coverage|complete|"))
            a.coverage_complete = true;
    }
    return a;
}

// ---- device and job steps ----

/// The stored columns of one device that the rules read.
struct DeviceView {
    DeviceState state{DeviceState::pending};
    std::string cursor;
    int stalls{0};
    int restarts{0};
    std::string reason;
    int busy{0}; ///< consecutive `busy` answers
};

/// What to record for a device after an answer.
struct DeviceStep {
    DeviceState next_state{DeviceState::pending};
    std::string cursor;
    int stalls{0};
    int restarts{0};
    std::string coverage; ///< "complete" or "partial" on `done`, otherwise empty
    std::string reason;
    int busy{0}; ///< consecutive `busy` answers, zero after any other answer
};

/// nullopt: record nothing (the answer is still pending, or the device is not in flight).
///
/// Two bounds end a device that would otherwise wait for the job window. kMaxDeviceBusy busy
/// answers in a row end it `unknown`/`busy_limit`. An `ok` answer that returns the cursor it was
/// sent moved nothing, and counts as a stall (`cursor_not_advancing`): equal positions give equal
/// tokens (file_search_volumes.hpp), so byte equality is a sound test.
///
/// ponytail: a cursor that keeps changing without finishing (A, B, A) is not seen here, and the job
/// window ends it; a per-device slice ceiling would. An attempt that was never sent is not bounded
/// either, by decision: a device that is unreachable stays pending for the job window, so one that
/// comes online inside it is still searched. Its cost is bounded by the free slots and the tick.
[[nodiscard]] inline std::optional<DeviceStep> next_device_step(const DeviceView& view,
                                                                const SliceAnswer& answer) {
    if (view.state != DeviceState::in_flight || answer.outcome == SliceOutcome::pending)
        return std::nullopt;
    DeviceStep step;
    step.cursor = view.cursor;
    step.stalls = view.stalls;
    step.restarts = view.restarts;
    step.reason = answer.reason;
    step.busy = answer.outcome == SliceOutcome::busy ? view.busy : 0;
    switch (answer.outcome) {
    case SliceOutcome::pending: // returned above
        break;
    case SliceOutcome::busy: // pending again, same cursor, no stall, until the busy bound
        if (++step.busy >= kMaxDeviceBusy) {
            step.next_state = DeviceState::unknown;
            step.reason = kReasonBusyLimit;
        }
        break;
    case SliceOutcome::unknown:
    case SliceOutcome::failed:
        if (++step.stalls >= kMaxDeviceStalls)
            step.next_state = answer.outcome == SliceOutcome::unknown ? DeviceState::unknown
                                                                      : DeviceState::failed;
        break;
    case SliceOutcome::invalid:
        // A refused cursor is cleared once and the search starts again. With no cursor stored there
        // is nothing to clear, and the same request would be refused again.
        if (answer.reason == kReasonBadCursor && view.restarts == 0 && !view.cursor.empty()) {
            step.cursor.clear();
            step.restarts = 1;
        } else {
            step.next_state = DeviceState::failed;
        }
        break;
    case SliceOutcome::ok:
        if (!answer.cursor.empty() && answer.cursor == view.cursor) {
            // The cursor it was sent: nothing moved. A stall, and the cursor is kept.
            step.reason = kReasonCursorNotAdvancing;
            if (++step.stalls >= kMaxDeviceStalls)
                step.next_state = DeviceState::unknown;
            break;
        }
        step.cursor = answer.cursor;
        step.stalls = 0;
        if (answer.cursor.empty()) {
            step.next_state = DeviceState::done;
            step.coverage = answer.coverage_complete ? "complete" : "partial";
        } else {
            step.reason.clear();
        }
        break;
    }
    return step;
}

enum class CanaryAction { hold, running, fail };

struct CanaryVerdict {
    CanaryAction action{CanaryAction::hold};
    std::string reason; ///< `fail` only
};

/// True once the device has returned a search answer the job could use. It is read from what the
/// store already keeps, so it needs no column of its own: the device is `done` or `capped`, or it
/// holds a cursor, or it restarted one (next_device_step counts a restart only when it clears a
/// cursor). No later step erases these marks. A `busy` answer is not one: nothing was searched.
[[nodiscard]] inline bool has_answered(const DeviceView& v) noexcept {
    return v.state == DeviceState::done || v.state == DeviceState::capped || !v.cursor.empty() ||
           v.restarts > 0;
}

/// The trial's verdict, from the stored views of the CANARY devices only. `window_passed` is the
/// caller's `now >= the job's trial deadline`, and is false while that deadline is not yet set. In
/// this order:
///   1. a device refused with `invalid` (bad_cursor and root_not_found aside) fails the job with
///      that device's reason, the first in span order, whatever the window and the other devices
///      say;
///   2. no views holds, whatever the window: nothing was read, and no job fails on an empty read;
///   3. every device has root_not_found and none has answered: fail, root_not_found;
///   4. some device has answered, and every device has answered or has root_not_found, or the
///      window has passed: running;
///   5. the window has passed and none has answered: fail, canary_no_answer;
///   6. otherwise hold.
///
/// Owner ruling 2026-12-06 (#9235): `root_not_found` is a fact of one device, since a path can
/// exist on some devices and not on others. It fails that device only, and the trial goes on
/// with the devices that answered; the job fails with `root_not_found` only when every trial device
/// has it. Every other `invalid` answer still fails the job at once, since the ruling names only
/// this one: the plugin refused the request before it searched anything. A device that failed this
/// way is read back as `failed` with stalls below the limit, since a device failed by stalls has
/// reached it.
[[nodiscard]] inline CanaryVerdict canary_verdict(std::span<const DeviceView> canary,
                                                  bool window_passed) {
    std::size_t answered = 0;
    std::size_t not_found = 0;
    for (const DeviceView& v : canary) {
        const bool refused = v.state == DeviceState::failed && v.stalls < kMaxDeviceStalls &&
                             v.reason != kReasonBadCursor;
        if (refused && v.reason != kReasonRootNotFound)
            return {CanaryAction::fail, v.reason};
        if (has_answered(v))
            ++answered;
        else if (refused)
            ++not_found;
    }
    if (canary.empty())
        return {};
    if (not_found == canary.size())
        return {CanaryAction::fail, std::string(kReasonRootNotFound)};
    if (answered > 0 && (answered + not_found == canary.size() || window_passed))
        return {CanaryAction::running, {}};
    if (window_passed)
        return {CanaryAction::fail, std::string(kReasonCanaryNoAnswer)};
    return {};
}

// ---- a refused slice ----

/// The three-state question a refused slice asks before its job may be ended.
enum class RefusalAsk { None, SendPermission, CreatorAccount, KillSwitch };

/// What the dispatch chokepoint's refusal reason asks. The chokepoint fails closed, so a refusal on
/// its own does not say whether the answer behind it is "no" or could not be read. `None` = no
/// question is asked and the job is held. No `default:` arm: a reason added without a ruling is a
/// build failure.
[[nodiscard]] constexpr RefusalAsk refusal_ask(detail::DispatchDenialReason reason) noexcept {
    using Reason = detail::DispatchDenialReason;
    switch (reason) {
    case Reason::Forbidden:
        return RefusalAsk::SendPermission;
    case Reason::AnonymousOperator:
        return RefusalAsk::CreatorAccount;
    case Reason::KillSwitched:
        return RefusalAsk::KillSwitch;
    case Reason::Unclassified:
    case Reason::Ambiguous:
    case Reason::ApprovalRequired:
    case Reason::SecretNotConfigured:
    case Reason::SecretUnavailable:
    case Reason::SecretNotUtf8:
    // Four-eyes P1: a file search slice is a read-only row, which the four-eyes check never
    // refuses; if a row were ever reclassified the job is held, never ended, on this answer.
    case Reason::SecondPersonRequired:
    case Reason::FourEyesStateUnknown:
        return RefusalAsk::None;
    }
    return RefusalAsk::None;
}

/// The reason a job ends with when the question's answer is a definite "no". Empty for `None`.
[[nodiscard]] constexpr std::string_view refusal_end_reason(RefusalAsk ask) noexcept {
    switch (ask) {
    case RefusalAsk::SendPermission:
        return "file_retrieval_read_denied";
    case RefusalAsk::CreatorAccount:
        return "creator_account_not_found";
    case RefusalAsk::KillSwitch:
        return detail::to_string(detail::DispatchDenialReason::KillSwitched); // the denial token
    case RefusalAsk::None:
        return {};
    }
    return {};
}

/// The end reason of a refused slice, given the answer to its question (true = the send is
/// permitted). Empty = the job is held: only a definite "no" ends it, never an answer that could
/// not be determined and never one that disagrees with the refusal.
[[nodiscard]] inline std::string_view
refusal_verdict(RefusalAsk ask, const std::expected<bool, std::string>& permitted) noexcept {
    if (!permitted.has_value() || *permitted)
        return {};
    return refusal_end_reason(ask);
}

} // namespace yuzu::server::file_search_job
