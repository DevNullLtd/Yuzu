/**
 * imprint_find.hpp -- the pure core of `imprint.find` (ADR-3019 D7, D11-D13): the request, and the answer built
 * from a snapshot of the store. No I/O, no log call and no filesystem call: the plugin's shell reads the store
 * and writes the rows, and the unit tests feed this code snapshots.
 *
 * A lookup's digests are the query. They are never logged, never echoed and never stored (the server erases the
 * parameter from every record), so a refusal names a closed token and nothing of the request.
 */
#pragma once

#include "imprint_db.hpp"
#include "imprint_rows.hpp"

#include <algorithm>
#include <cstddef>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <expected>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::imprint {

/// Digests one request may name (4,096 characters of hex, the definition's maxLength).
inline constexpr std::size_t kMaxDigests = 64;
/// File sizes one request may name for the worker to hash the pending files of (a size is a decimal number).
inline constexpr std::size_t kMaxSizes = 64;
/// Characters of one digest's hex.
inline constexpr std::size_t kDigestChars = 2 * std::tuple_size_v<Sha256Digest>;

/// Why a request is refused: one closed token, never a word of the request.
enum class FindFault : std::uint8_t {
    no_digests,
    bad_digests,
    too_many_digests,
    bad_after,
    bad_sizes,
    too_many_sizes,
    bad_rehash,
};

[[nodiscard]] constexpr const char* to_string(FindFault f) noexcept {
    switch (f) {
    case FindFault::no_digests:
        return "no_digests";
    case FindFault::bad_digests:
        return "bad_digests";
    case FindFault::too_many_digests:
        return "too_many_digests";
    case FindFault::bad_after:
        return "bad_after";
    case FindFault::bad_sizes:
        return "bad_sizes";
    case FindFault::too_many_sizes:
        return "too_many_sizes";
    case FindFault::bad_rehash:
        return "bad_rehash";
    }
    return "bad_digests";
}

/// What one request asks.
struct FindRequest {
    std::vector<Sha256Digest> digests; ///< 1..kMaxDigests, in request order, each once
    int64_t after_file{0};             ///< with one digest: read on after the name at this position, 0 and 0 from the start
    int64_t after_path{0};
    std::vector<int64_t> sizes; ///< sizes whose pending files are hashed before the answer, ascending, each once
    bool rehash{false};         ///< read each match's file again before it is reported (ADR-3019 D12)
};

/// The position `<file row>.<path row>` of a match row's `at=`: two whole numbers of at least one, nothing else.
[[nodiscard]] inline std::optional<std::pair<int64_t, int64_t>> parse_after(std::string_view text) {
    const auto dot = text.find('.');
    if (dot == std::string_view::npos)
        return std::nullopt;
    const auto file = detail::whole_number(text.substr(0, dot));
    const auto path = detail::whole_number(text.substr(dot + 1));
    if (!file || !path || *file < 1 || *path < 1)
        return std::nullopt;
    return std::pair{*file, *path};
}

/// The sizes of `text`, a comma-separated list of whole numbers (no sign, space or empty element): ascending, each once,
/// at most kMaxSizes.
[[nodiscard]] inline std::expected<std::vector<int64_t>, FindFault> parse_sizes(std::string_view text) {
    std::vector<int64_t> sizes;
    std::size_t at = 0;
    while (true) {
        const auto comma = text.find(',', at);
        const std::string_view one = text.substr(at, comma == std::string_view::npos ? comma : comma - at);
        int64_t value = 0;
        const auto [end, ec] = std::from_chars(one.data(), one.data() + one.size(), value);
        if (one.empty() || ec != std::errc{} || end != one.data() + one.size() || value < 0 ||
            !std::ranges::all_of(one, [](char c) { return c >= '0' && c <= '9'; }))
            return std::unexpected(FindFault::bad_sizes);
        if (std::ranges::find(sizes, value) == sizes.end()) {
            if (sizes.size() == kMaxSizes)
                return std::unexpected(FindFault::too_many_sizes);
            sizes.push_back(value);
        }
        if (comma == std::string_view::npos)
            break;
        at = comma + 1;
    }
    std::ranges::sort(sizes);
    return sizes;
}

/// The digests of `text`: concatenated SHA-256 hex, no separator, either case. Every character is checked as hex
/// before anything is decoded; a repeated digest is read once. `after` (empty for none) resumes one digest's names
/// after the position of the last one read, so it is refused with more than one digest. `sizes` (empty for none) is
/// a comma-separated list of whole numbers.
[[nodiscard]] inline std::expected<FindRequest, FindFault> parse_find_request(std::string_view text,
                                                                              std::string_view after = {},
                                                                              std::string_view sizes = {},
                                                                              std::string_view rehash = {}) {
    if (text.empty())
        return std::unexpected(FindFault::no_digests);
    if (text.size() % kDigestChars != 0)
        return std::unexpected(FindFault::bad_digests);
    if (text.size() / kDigestChars > kMaxDigests)
        return std::unexpected(FindFault::too_many_digests);
    std::string lower;
    lower.reserve(text.size());
    for (const char c : text) {
        if (c >= 'A' && c <= 'F')
            lower += static_cast<char>(c - 'A' + 'a');
        else if ((c >= 'a' && c <= 'f') || (c >= '0' && c <= '9'))
            lower += c;
        else
            return std::unexpected(FindFault::bad_digests);
    }
    FindRequest request;
    for (std::size_t at = 0; at < lower.size(); at += kDigestChars) {
        const auto digest = digest_of_hex(lower.substr(at, kDigestChars));
        if (!digest)
            return std::unexpected(FindFault::bad_digests); // unreachable: the length is a multiple
        if (std::ranges::find(request.digests, *digest) == request.digests.end())
            request.digests.push_back(*digest);
    }
    if (!after.empty()) {
        const auto at = parse_after(after);
        if (!at || request.digests.size() != 1)
            return std::unexpected(FindFault::bad_after);
        request.after_file = at->first;
        request.after_path = at->second;
    }
    if (!sizes.empty()) {
        auto named = parse_sizes(sizes);
        if (!named)
            return std::unexpected(named.error());
        request.sizes = std::move(*named);
    }
    if (!rehash.empty()) {
        if (rehash != "true" && rehash != "false")
            return std::unexpected(FindFault::bad_rehash);
        request.rehash = rehash == "true";
    }
    return request;
}

/// What the store is asked for: each digest's share of rows, and the position the names resume after.
[[nodiscard]] inline AnswerRead answer_read_of(const FindRequest& request) {
    return {.quota = kMaxMatchRows / std::max<std::size_t>(request.digests.size(), 1),
            .after_file = request.after_file,
            .after_path = request.after_path};
}

// ---- the answer ----

/// Whether a path is one the operator's exclusions (or the store's own directory) cover: such a candidate is
/// neither reported nor re-hashed, and it adds to the answer's `excluded` count.
using ExcludedFn = std::function<bool(const std::string& path)>;

/// How an answer ends: its rows (the trailer last), and whether it is the failed answer.
using FindAnswer = Answer;

/// `match|<sha256>|<path>|<size>|<hashed_at>|vol=<id>|gen=<generation>|at=<file row>.<path row>|<indexed|verified>|more=<0|1>`
/// A path that does not fit a line is the empty field: the match is still shown, with the position that finds it.
[[nodiscard]] inline std::string match_row(const DigestMatch& m, int64_t generation, bool verified, bool more,
                                           bool& unnamed) {
    const auto build = [&](std::string_view path) {
        return std::format("match|{}|{}|{}|{}|vol={}|gen={}|at={}.{}|{}|more={}", hex_of(m.digest), path, m.size,
                           m.hashed_at, m.volume_id, generation, m.file_row, m.path_row,
                           verified ? "verified" : "indexed", more ? 1 : 0);
    };
    std::string row = build(field(m.path));
    unnamed = row.size() > kMaxLineBytes;
    return unnamed ? build("") : row;
}

/// `unverified|<sha256>|<path>|-|-|vol=<id>|gen=<generation>|at=<file row>.<path row>|<reason>|more=<0|1>`: a stored
/// match the worker could not read again, with the closed reason, in the columns of a match row and without its size
/// or hash time, since nothing confirmed them.
[[nodiscard]] inline std::string unverified_row(const DigestMatch& m, int64_t generation, std::string_view reason,
                                                bool more, bool& unnamed) {
    const auto build = [&](std::string_view path) {
        return std::format("unverified|{}|{}|-|-|vol={}|gen={}|at={}.{}|{}|more={}", hex_of(m.digest), path,
                           m.volume_id, generation, m.file_row, m.path_row, reason, more ? 1 : 0);
    };
    std::string row = build(field(m.path));
    unnamed = row.size() > kMaxLineBytes;
    return unnamed ? build("") : row;
}

/// `resume|<sha256>||-|-|-|-|at=<file row>.<path row>|excluded|more=1`: the position of the last row a window read,
/// for a window whose rows an exclusion all hid, so a truncated digest always carries a row that continues it. It
/// names no path, size, time, volume or generation.
[[nodiscard]] inline std::string resume_row(const DigestMatch& last) {
    return std::format("resume|{}||-|-|-|-|at={}.{}|excluded|more=1", hex_of(last.digest), last.file_row,
                       last.path_row);
}

/// What a rehash found for each file asked about: empty is a file the worker read again to the same digest, anything
/// else is the closed reason it was not confirmed.
using RehashStatus = std::map<int64_t, std::string>;

/// An answer that is the trailer alone, with every count zero: no match row and no coverage row.
[[nodiscard]] inline FindAnswer find_refusal(std::string_view outcome, std::string_view reason) {
    FindAnswer a;
    a.failed = true;
    a.rows.push_back(trailer_row("find", outcome, reason,
                                 {{"digests", 0}, {"matches", 0}, {"unverified", 0}, {"cut", 0}, {"unnamed", 0},
                                  {"volumes", 0}, {"gaps", 0}},
                                 0));
    return a;
}

/// The failed answer: the store could not be read, so there is no match row and no coverage row, only the trailer.
[[nodiscard]] inline FindAnswer find_failed(std::string_view reason) { return find_refusal("failed", reason); }

/// The answer to a request that could not be read: the trailer alone, naming the fault.
[[nodiscard]] inline FindAnswer find_invalid(FindFault fault) { return find_refusal("invalid", to_string(fault)); }

/// The answer to `request` from `snapshot`, which was read in one store call.
///
/// Each digest takes an equal share of kMaxMatchRows, so a digest with a stored match always shows one. A digest
/// with more stored rows than its share marks its last shown row `more=1` and the answer reads partial
/// (`truncated`); the rest is read by asking for that digest alone with `after=` that row's `at`. While the switch
/// is off the index is inert: no match row is read from it and the answer reads partial (`off`).
[[nodiscard]] inline FindAnswer answer_find(const FindRequest& request,
                                            const std::expected<AnswerSnapshot, std::string>& snapshot,
                                            const ExcludedFn& excluded_path, const RehashStatus* rehash = nullptr) {
    if (!snapshot)
        return find_failed("store_unavailable");
    const AnswerSnapshot& snap = *snapshot;
    AnswerBuilder out;
    AnswerReasons reasons;
    reasons.off = !snap.settings.enabled;
    int64_t cut = 0;
    int64_t unnamed = 0;
    int64_t matches = 0;
    int64_t unverified = 0;
    if (!reasons.off) {
        std::map<int64_t, int64_t> generation;
        for (const auto& v : snap.volumes)
            generation[v.volume_id] = v.coverage_generation;
        const std::size_t quota = answer_read_of(request).quota;
        for (const auto& window : snap.matches) {
            std::vector<const DigestMatch*> shown;
            for (const DigestMatch& m : window) {
                if (excluded_path(m.path))
                    ++reasons.excluded;
                else if (shown.size() < quota)
                    shown.push_back(&m);
            }
            const bool more = window.size() > quota; // the read stops one past the share
            reasons.truncated += more ? 1 : 0;
            cut += more ? 1 : 0; // the rows that carry `more=1`, which the trailer counts
            if (more && shown.empty())
                (void)out.add(RowKind::match, resume_row(window.back()));
            for (std::size_t i = 0; i < shown.size(); ++i) {
                bool no_name = false;
                const DigestMatch& m = *shown[i];
                const bool last_of_window = more && i + 1 == shown.size();
                const std::string* reason = nullptr;
                if (rehash != nullptr) {
                    if (const auto at = rehash->find(m.file_row); at != rehash->end())
                        reason = &at->second;
                }
                const bool not_confirmed = reason != nullptr && !reason->empty();
                const bool confirmed = reason != nullptr && reason->empty();
                const auto row = not_confirmed
                                     ? unverified_row(m, generation[m.volume_id], *reason, last_of_window, no_name)
                                     : match_row(m, generation[m.volume_id], confirmed, last_of_window, no_name);
                if (out.add(RowKind::match, row)) {
                    (not_confirmed ? unverified : matches) += 1;
                    unnamed += no_name ? 1 : 0;
                }
            }
        }
    }
    const ShownVolumes shown = shown_volumes(snap.volumes);
    add_volume_rows(out, snap.volumes, shown);
    const Remainder remainder = remainder_rows(snap, shown);
    add_gap_rows(out, remainder);
    reasons.unverified = unverified;
    const CoverageVerdict verdict = verdict_of(snap.facts);
    out.add(RowKind::fixed, coverage_row(verdict, reasons));
    FindAnswer answer;
    answer.complete = verdict_with(verdict, reasons).complete;
    answer.rows = out.rows();
    answer.rows.push_back(trailer_row(
        "find", "ok", "",
        {{"digests", static_cast<int64_t>(request.digests.size())}, {"matches", matches}, {"unverified", unverified},
         {"cut", cut}, {"unnamed", unnamed}, {"volumes", static_cast<int64_t>(out.kept(RowKind::volume))},
         {"gaps", static_cast<int64_t>(out.kept(RowKind::gap))}},
        answer.rows.size()));
    return answer;
}

/// Lookups waiting on, or being served by, the maintenance worker at one time.
inline constexpr std::size_t kMaxLookupTickets = 4;

/// How a lookup's ticket ended. `open` is a ticket still being served.
enum class TicketEnd : std::uint8_t {
    open,
    finished,  ///< the worker did everything the ticket asked
    released,  ///< a tick ended without going on to the ticket's work
    closed,    ///< the plugin is shutting down
    timed_out, ///< the waiter's deadline passed first
};

/// What the worker did with one row a rehash named: empty is a hash made for this ticket, else a closed token.
struct TicketRowResult {
    int64_t file_row{0};
    std::string outcome;
};

/// One file a lookup asks the worker to read again: the row, and the digest the lookup found it under.
struct RehashRow {
    int64_t file_row{0};
    Sha256Digest digest{};
};

/// The work of the head ticket: the sizes whose pending files are to be hashed past the position, the rows to
/// be re-hashed, and the digests asked for, whose tag leads are hashed first (ADR-3019 D10). A copy: the ticket may
/// end, or its waiter leave, while the worker holds it.
struct LookupWork {
    std::uint64_t ticket{0};
    std::vector<int64_t> sizes;
    std::vector<RehashRow> rows;
    std::vector<Sha256Digest> digests; ///< empty: no lead phase
    int64_t after_lead_row{0};         ///< the lead phase's own position: moved by `report_lead` only
    std::vector<TicketRowResult> results; ///< what the worker has reported for the rows so far
    int64_t after_size{-1};
    int64_t after_row{0};
};

/// What a waiter takes away when its ticket ends.
struct LookupAnswer {
    TicketEnd end{TicketEnd::closed};
    std::vector<TicketRowResult> results;
};

/**
 * The hand-off from a lookup to the one maintenance worker (ADR-3019 D11, D12): at most kMaxLookupTickets tickets,
 * served in order, each ended by exactly one of finish, release_through, close or its waiter leaving. The waiter
 * sleeps on a condition variable until its ticket ends or its deadline passes: there is no poll and no sleep, and
 * no thread is made here. A waiter that leaves takes its ticket with it, so the worker never serves one nobody reads.
 */
/// Why a lookup could not be posted: the queue holds kMaxLookupTickets already, or it is closed.
enum class PostRefusal : std::uint8_t { full, closed };

class LookupQueue {
public:
    /// An open queue, or one that was closed before anything held it (`closed`).
    explicit LookupQueue(bool closed = false) : closed_{closed} {}

    /// The ticket's sequence, or why there is none: kMaxLookupTickets are waiting, or the queue is closed.
    /// `digests`: the asked digests whose tag leads the worker reads first (none: no lead phase).
    [[nodiscard]] std::expected<std::uint64_t, PostRefusal> post(std::vector<int64_t> sizes, std::vector<RehashRow> rows,
                                                    std::vector<Sha256Digest> digests = {}) {
        const std::scoped_lock lock{mu_};
        if (closed_)
            return std::unexpected(PostRefusal::closed);
        if (slots_.size() >= kMaxLookupTickets)
            return std::unexpected(PostRefusal::full);
        Slot slot;
        slot.work.ticket = ++last_;
        slot.work.sizes = std::move(sizes);
        slot.work.rows = std::move(rows);
        slot.work.digests = std::move(digests);
        slots_.push_back(std::move(slot));
        return last_;
    }

    /// The sequence of the last ticket posted: a tick notes it when it begins.
    [[nodiscard]] std::uint64_t posted() const {
        const std::scoped_lock lock{mu_};
        return last_;
    }

    /// The first ticket still open, as the worker is to serve it.
    [[nodiscard]] std::optional<LookupWork> next() const {
        const std::scoped_lock lock{mu_};
        for (const Slot& slot : slots_) {
            if (slot.end == TicketEnd::open)
                return slot.work;
        }
        return std::nullopt;
    }

    /// Notes what the worker did for a ticket and where it stands. A ticket whose waiter has left is ignored.
    void report(std::uint64_t ticket, int64_t after_size, int64_t after_row, std::vector<TicketRowResult> results) {
        const std::scoped_lock lock{mu_};
        if (Slot* slot = find(ticket); slot != nullptr && slot->end == TicketEnd::open) {
            slot->work.after_size = after_size;
            slot->work.after_row = after_row;
            for (auto& r : results)
                slot->work.results.push_back(std::move(r));
        }
    }

    /// Notes that the lead phase has taken the file at `file_row`: the lead position moves, and the size phase's
    /// position, which the lead phase never writes, stays where it is.
    void report_lead(std::uint64_t ticket, int64_t file_row) {
        const std::scoped_lock lock{mu_};
        if (Slot* slot = find(ticket); slot != nullptr && slot->end == TicketEnd::open)
            slot->work.after_lead_row = std::max(slot->work.after_lead_row, file_row);
    }

    void finish(std::uint64_t ticket) { end(ticket, TicketEnd::finished); }

    /// Ends every open ticket posted up to `sequence`: a tick that stops without going on does not leave them
    /// waiting, and one posted after it began is left for the next tick.
    void release_through(std::uint64_t sequence) {
        {
            const std::scoped_lock lock{mu_};
            for (Slot& slot : slots_) {
                if (slot.end == TicketEnd::open && slot.work.ticket <= sequence)
                    slot.end = TicketEnd::released;
            }
        }
        ended_.notify_all();
    }

    /// Ends every open ticket and refuses every later post.
    void close() {
        {
            const std::scoped_lock lock{mu_};
            closed_ = true;
            for (Slot& slot : slots_) {
                if (slot.end == TicketEnd::open)
                    slot.end = TicketEnd::closed;
            }
        }
        ended_.notify_all();
    }

    /// Sleeps until the ticket ends or `deadline` passes, then takes the ticket away with what was reported.
    [[nodiscard]] LookupAnswer wait(std::uint64_t ticket, std::chrono::steady_clock::time_point deadline) {
        std::unique_lock lock{mu_};
        ended_.wait_until(lock, deadline, [&] {
            const Slot* slot = find(ticket);
            return slot == nullptr || slot->end != TicketEnd::open;
        });
        LookupAnswer out;
        const auto at = std::ranges::find(slots_, ticket, [](const Slot& s) { return s.work.ticket; });
        if (at == slots_.end())
            return out;
        out.end = at->end == TicketEnd::open ? TicketEnd::timed_out : at->end;
        out.results = std::move(at->work.results);
        slots_.erase(at);
        return out;
    }

private:
    struct Slot {
        LookupWork work;
        TicketEnd end{TicketEnd::open};
    };

    Slot* find(std::uint64_t ticket) {
        const auto at = std::ranges::find(slots_, ticket, [](const Slot& s) { return s.work.ticket; });
        return at == slots_.end() ? nullptr : &*at;
    }
    void end(std::uint64_t ticket, TicketEnd how) {
        {
            const std::scoped_lock lock{mu_};
            if (Slot* slot = find(ticket); slot != nullptr && slot->end == TicketEnd::open)
                slot->end = how;
        }
        ended_.notify_all();
    }

    mutable std::mutex mu_;
    std::condition_variable ended_;
    std::deque<Slot> slots_;
    std::uint64_t last_{0};
    bool closed_;
};

/**
 * The end of one load's lookup queue. The plugin holds this and nothing else does: dropping or replacing it closes
 * the queue, so every waiter is woken with `closed` and no later post is admitted. The lookups and the worker hold the
 * queue itself (`queue()`), which lives as long as they need it.
 */
class LookupQueueOwner {
public:
    /// A queue that takes tickets until its owner goes.
    [[nodiscard]] static std::unique_ptr<LookupQueueOwner> open() {
        return std::unique_ptr<LookupQueueOwner>{new LookupQueueOwner{false}};
    }
    /// A queue that takes none: what a plugin that was shut down or released holds.
    [[nodiscard]] static std::unique_ptr<LookupQueueOwner> ended() {
        return std::unique_ptr<LookupQueueOwner>{new LookupQueueOwner{true}};
    }
    ~LookupQueueOwner() { queue_->close(); }
    LookupQueueOwner(const LookupQueueOwner&) = delete;
    LookupQueueOwner& operator=(const LookupQueueOwner&) = delete;

    [[nodiscard]] const std::shared_ptr<LookupQueue>& queue() const noexcept { return queue_; }

private:
    explicit LookupQueueOwner(bool closed) : queue_{std::make_shared<LookupQueue>(closed)} {}
    std::shared_ptr<LookupQueue> queue_;
};

/**
 * A ticket held by the one that posted it until it hands the ticket on to its wait. A holder that leaves first (anything
 * thrown between the post and the wait) takes the ticket away with it, so its place is not held against every later
 * lookup: only a wait ends a ticket's slot.
 */
class PostedTicket {
public:
    PostedTicket(LookupQueue& queue, std::uint64_t ticket) noexcept : queue_{queue}, ticket_{ticket} {}
    ~PostedTicket() {
        if (held_)
            (void)queue_.wait(ticket_, std::chrono::steady_clock::now()); // a deadline that has passed: no wait
    }
    PostedTicket(const PostedTicket&) = delete;
    PostedTicket& operator=(const PostedTicket&) = delete;

    /// The ticket, from here on the waiter's to take away.
    [[nodiscard]] std::uint64_t hand_on() noexcept {
        held_ = false;
        return ticket_;
    }

private:
    LookupQueue& queue_;
    std::uint64_t ticket_;
    bool held_{true};
};

/// One lookup's whole budget, from its first call to its last. The wait for the worker ends one store call
/// before it, so the read that follows starts inside the budget and ends within it. A store call blocked inside
/// SQLite or the file system is ended by neither the call's deadline nor this one, and lies outside the budget.
inline constexpr std::chrono::milliseconds kFindBudget{60'000};
static_assert(kFindBudget >= 2 * kStoreCallDeadline, "a read after the wait must fit in the budget");

/// What a lookup calls, injected so the time it takes is a number the tests set.
struct LookupOps {
    std::function<std::expected<AnswerSnapshot, std::string>(const AnswerRead&)> read;
    std::function<std::expected<std::uint64_t, PostRefusal>(std::vector<int64_t>, std::vector<RehashRow>,
                                                             std::vector<Sha256Digest>)>
        post;
    std::function<LookupAnswer(std::uint64_t, std::chrono::steady_clock::time_point)> wait;
    std::function<std::chrono::steady_clock::time_point()> now;
};

/// What a lookup found out.
struct LookupOutcome {
    std::expected<AnswerSnapshot, std::string> snapshot{std::unexpected(std::string{"not_read"})};
    RehashStatus rehash;           ///< with a rehash: what became of each file asked about
    std::optional<PostRefusal> refused; ///< the worker's queue was full or closed: nothing was asked of it
    LookupAnswer worker;           ///< how the worker's ticket ended, when one was posted
};

/// What one file's turn answers the rehash: empty when the file was read to the digest it was found under, else the
/// closed reason. A turn that ended before a verdict is the scope the shell could not make.
[[nodiscard]] inline std::string rehash_token(const DigestOutcome& turn, const Sha256Digest& sought) {
    using Kind = Verdict::Kind;
    if (!turn.judged)
        return "scope_unavailable";
    switch (turn.kind) {
    case Kind::hashed:
        return turn.sha256 == sought ? std::string{} : std::string{"mismatch"};
    case Kind::refresh:
        return "mismatch";
    case Kind::skipped:
    case Kind::unreadable:
        return "unreadable";
    case Kind::interrupted:
        return "interrupted";
    case Kind::busy:
        return "busy";
    case Kind::pending:
        break;
    }
    if (turn.reason == "changed")
        return "unstable";
    if (turn.reason == "timeout")
        return "timeout";
    if (turn.reason == "sharing_violation")
        return "busy";
    if (turn.reason == "volume_not_walked")
        return "volume_not_attached";
    if (turn.reason == "excluded")
        return "excluded";
    if (turn.reason == "volume_mismatch" || turn.reason == "identity_mismatch")
        return "mismatch";
    return "unreadable";
}

/// The files of the matches a snapshot holds, each once, with the digest it was found under.
[[nodiscard]] inline std::vector<RehashRow> rehash_rows_of(const AnswerSnapshot& snap, const FindRequest& request) {
    std::vector<RehashRow> rows;
    for (std::size_t d = 0; d < snap.matches.size() && d < request.digests.size(); ++d) {
        for (const DigestMatch& m : snap.matches[d]) {
            if (std::ranges::none_of(rows, [&](const RehashRow& r) { return r.file_row == m.file_row; }))
                rows.push_back({m.file_row, request.digests[d]});
        }
    }
    return rows;
}

/// What became of each file asked about: the worker's answer for it, else why the ticket ended without one. A file
/// the worker read to the digest it was found under is confirmed only while the answer's own snapshot still holds it
/// under that digest.
[[nodiscard]] inline RehashStatus rehash_status_of(const std::vector<RehashRow>& rows, std::optional<PostRefusal> refused,
                                                   const LookupAnswer& worker, const AnswerSnapshot& answered,
                                                   const FindRequest& request) {
    RehashStatus status;
    for (const RehashRow& row : rows) {
        std::string reason;
        const auto done = std::ranges::find(worker.results, row.file_row, &TicketRowResult::file_row);
        if (refused) {
            reason = *refused == PostRefusal::closed ? "not_running" : "busy";
        } else if (done != worker.results.end()) {
            reason = done->outcome;
        } else {
            switch (worker.end) {
            case TicketEnd::timed_out: // the lookup's time ran out: `timeout` is one file's own hash deadline
            case TicketEnd::finished:
                reason = "budget";
                break;
            case TicketEnd::released:
                reason = "not_running";
                break;
            case TicketEnd::closed:
            case TicketEnd::open:
                reason = "interrupted";
                break;
            }
        }
        if (reason.empty()) {
            bool held = false;
            for (std::size_t d = 0; d < answered.matches.size() && d < request.digests.size(); ++d) {
                if (request.digests[d] == row.digest)
                    held = held || std::ranges::any_of(answered.matches[d], [&](const DigestMatch& m) {
                        return m.file_row == row.file_row;
                    });
            }
            if (!held)
                reason = "mismatch";
        }
        status[row.file_row] = reason;
    }
    return status;
}

/// The answer's snapshot with the names of both reads, for each digest, keyed by (file row, path row) and in that
/// order. A name both reads hold is the answered read's own when its file was confirmed (its hash time is the fresh
/// one), else the first read's; a name only the first read holds stays, to be shown as the rehash left it; a name only
/// the answered read holds (a file this lookup hashed for a named size, or one the walker stored meanwhile) is added,
/// so a match the lookup itself produced is never dropped. A digest's window is cut again to one past its `quota`, so
/// `more` and the position a continuation resumes from stay what they are for a read of the store.
[[nodiscard]] inline AnswerSnapshot merge_rehash(const AnswerSnapshot& first, AnswerSnapshot answered,
                                                 const RehashStatus& status, std::size_t quota) {
    const auto key = [](const DigestMatch& m) { return std::pair{m.file_row, m.path_row}; };
    for (std::size_t d = 0; d < first.matches.size() && d < answered.matches.size(); ++d) {
        std::vector<DigestMatch> window;
        for (const DigestMatch& m : first.matches[d]) {
            const auto confirmed = status.find(m.file_row);
            const auto own = std::ranges::find(answered.matches[d], key(m), key);
            const bool use_answered = confirmed != status.end() && confirmed->second.empty() && own != answered.matches[d].end();
            window.push_back(use_answered ? *own : m);
        }
        for (DigestMatch& m : answered.matches[d]) {
            if (std::ranges::find(window, key(m), key) == window.end())
                window.push_back(std::move(m));
        }
        std::ranges::sort(window, {}, key);
        if (window.size() > quota + 1)
            window.erase(window.begin() + static_cast<std::ptrdiff_t>(quota + 1), window.end());
        answered.matches[d] = std::move(window);
    }
    return answered;
}

/// Asks the worker, within the budget, to hash the pending files of the request's sizes, the pending files a tag
/// names as leading to an asked digest and, with a rehash, to read again each file the index holds under a digest
/// asked for; then reads the answer's snapshot. A ticket carries the asked digests whatever it was posted for; with no
/// sizes and no rehash, the one read that precedes the answer says whether a lead waits (the switch for tags is on
/// and a pending file's tag names an asked digest), and only then is a ticket posted. A rehash reads the candidates
/// first, so the wait for the worker begins after that read and still ends one store call short of the budget. With
/// nothing to ask the worker is not asked.
[[nodiscard]] inline LookupOutcome run_lookup(const FindRequest& request, const LookupOps& ops) {
    const auto last_wait = ops.now() + kFindBudget - kStoreCallDeadline;
    LookupOutcome out;
    std::optional<AnswerSnapshot> candidates;
    std::vector<RehashRow> rows;
    bool leads = false;
    const bool lead_probe = !request.rehash && request.sizes.empty() && !request.digests.empty();
    if (request.rehash || lead_probe) {
        auto read = ops.read(answer_read_of(request));
        if (!read) {
            out.snapshot = std::unexpected(std::move(read.error()));
            return out;
        }
        if (read->settings.enabled && request.rehash)
            rows = rehash_rows_of(*read, request);
        leads = read->settings.enabled && read->leads_pending;
        candidates = std::move(*read);
    }
    if (!request.sizes.empty() || !rows.empty() || leads) {
        if (const auto ticket = ops.post(request.sizes, rows, request.digests))
            out.worker = ops.wait(*ticket, last_wait);
        else
            out.refused = ticket.error();
        out.snapshot = ops.read(answer_read_of(request));
    } else if (lead_probe && candidates) {
        out.snapshot = std::move(*candidates); // nothing was asked of the worker: the one read is the answer
    } else {
        out.snapshot = ops.read(answer_read_of(request));
    }
    if (out.snapshot && !rows.empty()) {
        out.rehash = rehash_status_of(rows, out.refused, out.worker, *out.snapshot, request);
        out.snapshot = merge_rehash(*candidates, std::move(*out.snapshot), out.rehash, answer_read_of(request).quota);
    }
    return out;
}

} // namespace yuzu::imprint
