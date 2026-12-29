// certificates_discover.hpp -- the pure driver of the certificates `discover` action (ADR-3010): the request,
// the source plan, one slice of the answer, and the sealed cursor that joins the slices. No OS call, no file,
// no process: every source is a reader injected as a std::function, so the whole loop is tested with fakes
// and the three OS shells (certificates_discover_{win,linux,macos}.cpp) only build the plan.
//
// REQUEST. Parameters `source_kinds`, `where`, `as_of`, `cursor` and the convenience filters
// (agents/shared/cert_filter.hpp's kConvenience table). Every refusal is a closed token and an exit code of 1;
// `as_of` is required when a predicate reads age_days or expires_in_days (a missing derived field would never
// match, silently). The canonical request, without the cursor, is hashed into the cursor, so a cursor is valid
// only for the request that issued it.
//
// SOURCES. A Source is `{id, kind, read}`. `read(position, max_items, max_bytes)` returns one Chunk of the
// source's objects in a fixed order, each item carrying the position from which a re-read yields it first. A
// keyed source (a system store, a keychain) positions by identity floor, a walk source (a file tree) by an
// opaque walker token the shell owns; the driver never looks inside a position. A source that cannot answer
// is a Chunk with `ok` false and a closed (state, reason): one coverage row, and never a move of another
// source's position.
//
// ONE SLICE. 1. The cursor is checked (its mac, then the query it names) before any read. 1b. A call another call
// holds the slot of, or a device whose load reads busy, answers `busy` with the cursor it was given and builds no plan
// (SliceEnv::busy_reason). 2. The plan is built, and the source the cursor stands in is found in it by its key. 3. Sources
// in key order from that source. Entering a source reserves
// kCoverageRowBytes of the RowByteBudget for its coverage row; a slice that cannot reserve it ends before that
// source (kTailReserve covers only the cursor row and the trailer). Each object is decoded and filtered, then
// for_each_row writes its group and each row is charged as it is written; identity rows are written once per
// identity per slice, occ and prop rows for every occurrence.
//
// PAGING INSIDE A GROUP. When a row does not fit, the slice ends there and the cursor records the position
// before this object, the pending key (the occurrence's occ_id and a digest of its alias and properties) and the
// index of the first unwritten row. The next slice re-reads and re-decodes the object at that position; when its
// pending key equals the recorded one it skips that many rows (they are not built) and continues; when another
// object or another alias or property value is there (the source changed) it starts at row 0 and the source
// reports `changed`. The occ and prop rows come first in the fixed order, so the index names the same
// row whether or not the identity rows follow. PROGRESS: kMaxRowBytes + kTailReserve <= kSliceBytes is the floor
// (the operative margin, about 6.8 MiB, also covers the source's coverage row and the byte a row is charged for its
// newline), so a fresh slice always writes at least one row, so the pending row strictly rises until the object is
// done and no cursor can repeat for ever. There is NO bound on the number of SANs, extensions, name attributes or
// properties; the decoded model of ONE object is held in memory (bounded by kMaxObjectBytes of input), row
// text never is.
//
// STALLS. A slice that ends where the cursor it was given stood (the stage, the source, the position, the half-written
// object and the miss flag as they were) moved nothing, and the cursor counts it. A slice that rewrote the held object from row 0 (its
// key did not match) and ended at the same position moved nothing either, whatever key and row it ends with. At kMaxSliceStalls such slices in a row
// the source ends with `no_progress` before any read and the cursor moves one source on. A slice the device's load cut
// that way (SliceEnv::yield_reason) answers `busy` with the cursor it was given and counts none.
//
// RECOVERY. The agent keeps no cursor state: a cursor is valid only in the process that issued it (the key
// is drawn at plugin init, never stored or logged). A token that fails its mac, names another query or is malformed
// answers `discover|invalid|bad_cursor`. A token that stands in a source the plan holds twice is told from its twin by
// the digest of the sources before it; when neither twin's digest is the token's, both are read from their start with
// generation + 1 and no pending row, after the plan row. A source the plan does not hold ends with its own
// coverage row, partial with `plan_changed`, and the stage goes on at the first source above its key; sources before the
// cursor's that are not the ones it was issued over are one coverage row of their own, `plan`, partial with `plan_changed`,
// counted once (the next cursor carries the digest of the plan as it is). The same cursor replayed re-reads the same slice (duplicates possible, never a skip). A keyed source resumes strictly above the floor identity, so an item
// added below the floor between slices is missed and one above it is seen. A file whose stamp moved restarts
// from its start with generation + 1 and the pending row cleared. The gap count is cumulative, so a search that
// reported a gap never ends `complete`.
#pragma once

#include <binary_header_macho.hpp>
#include <binary_header_pe.hpp>
#include <cert_budget.hpp>
#include <cert_coverage.hpp>
#include <cert_filter.hpp>
#include <cert_object.hpp>
#include <cert_rows.hpp>
#include <cert_x509.hpp>
#include <file_search_cursor.hpp>
#include <file_search_governor.hpp>
#include <fs_read.hpp>
#include <secret_bytes.hpp>
#include <fs_walk.hpp>
#include <row_byte_budget.hpp>
#include <sealed_token.hpp>
#include <sha256.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/keychain_read.hpp>

#include "certificates_cursor.hpp"
#include "certificates_p11kit.hpp"

#include <openssl/crypto.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace yuzu::certificates_discover {

namespace sc = ::yuzu::shared::cert;
namespace st = ::yuzu::shared::sealed_token;

// ---- vocabulary ----

inline constexpr std::array<std::string_view, 7> kSourceKinds = {"machine", "user",  "service", "policy",
                                                                 "enterprise", "trust", "firmware"};

/// The one source kind of `scan` (certificates_scan.hpp): a root holds files of mixed formats, the format is the
/// property `container.format`. `source_kinds` is a closed vocabulary per action: `discover` refuses `file` and
/// `scan` refuses the seven above (both answer `bad_source_kinds`), so neither silently reads nothing.
inline constexpr std::array<std::string_view, 1> kScanSourceKinds = {"file"};

/// The states of a coverage row and every reason a shell may give one are the shared model's (cert_coverage.hpp): one
/// closed table. A token not in it is a defect (tests/unit/test_certificates_discover*.cpp pin each shell's reasons to it).
using sc::CoverageState;
using sc::Reason;
using sc::SourceStatus;
inline constexpr const auto& kCoverageStates = sc::kCoverageStateTokens;

[[nodiscard]] constexpr bool known_reason(std::string_view r) noexcept {
    return r.empty() || sc::is_reason(r);
}

/// A run-time reason token as a Reason: a token the table does not hold is `read_failed`, never a free string.
[[nodiscard]] constexpr Reason reason_of(std::string_view token) noexcept {
    return sc::reason_from(token).value_or(Reason{"read_failed"});
}

/// The coverage reason of a stopped read budget (a limit, the action's stop or an allocation failure): the one mapping.
[[nodiscard]] inline Reason reason_of(sc::BudgetStop stop) noexcept {
    return reason_of(sc::budget_reason(stop));
}

/// The gap a refusal of the read budget makes: the file or source is partial with the budget's reason.
[[nodiscard]] inline SourceStatus budget_gap(const sc::Budget& budget) {
    return {CoverageState::partial, reason_of(budget.stopped())};
}

inline constexpr std::size_t kChunkItems = 256;
inline constexpr std::size_t kChunkBytes = 8u * 1024 * 1024;

/// How a bounded agent-core call that did not answer is reported: `inaccessible` with the call's own cause token
/// (`bounded_cause`), the one mapping every shell uses. Nothing for a call that Completed (its own answer is judged by
/// the caller), so a failed call is never read as an empty one.
[[nodiscard]] inline std::optional<SourceStatus> bounded_gap(yuzu::agent::BoundedStatus status) {
    if (status == yuzu::agent::BoundedStatus::Completed)
        return std::nullopt;
    return SourceStatus{CoverageState::inaccessible, reason_of(yuzu::agent::bounded_cause(status))};
}

/// A status from the tokens of a reader that answers in strings: a state or reason the closed tables do not hold is a
/// partial `read_failed`, never a free string.
[[nodiscard]] inline SourceStatus status_of(std::string_view state, std::string_view reason) {
    const auto s = sc::state_from(state);
    const auto r = sc::reason_from(reason);
    if (!s || !r)
        return {CoverageState::partial, "read_failed"};
    return {*s, *r};
}

/// The cause a status-only plan source carries when the read behind it did not answer (`Source::unanswered`): one of
/// the three causes of a bounded call that did not complete, on an `inaccessible` status. Empty otherwise.
[[nodiscard]] inline std::string unanswered_cause(const SourceStatus& s) {
    const bool cause = s.reason == "deadline_exceeded" || s.reason == "call_in_progress" || s.reason == "abandoned_call_pending";
    return s.state == CoverageState::inaccessible && cause ? s.reason.str() : std::string{};
}

/// One object occurrence a source delivers: its exact bytes (empty when over the object bound), where it
/// sits, and the position from which a re-read yields it first.
struct Item {
    std::string id;
    sc::Kind kind{sc::Kind::x509}; ///< the decoder of the object's bytes
    yuzu::shared::SecretOctets bytes; ///< owned in the wiping type from the first byte
    std::uint64_t der_len = 0;
    bool over_object_bound = false;
    /// Where `bytes` start in the object: 0 for a whole object or the first piece of one, a multiple of sc::kPieceBytes for a
    /// later piece. An item whose `der_len` is over sc::kMaxObjectBytes and that is not `over_object_bound` is a piece: its
    /// `bytes` are the window [piece_offset, piece_offset + bytes.size()) of an object of `der_len` bytes, and `id` is the
    /// whole object's.
    std::uint64_t piece_offset = 0;
    sc::Occurrence occ;
    std::string position_before;
    /// A text item: one finished row, written as it is (charged to the slice and written like any row of an object),
    /// never decoded and never tested against a predicate. `id`, `kind`, `bytes` and `occ` are not used. A source
    /// that delivers text items counts them in its own `unit`.
    std::string row;
    /// The text item's own gap (a binding the source could not resolve): added to the source's status when the row is
    /// written, never when it is left for the next slice.
    std::optional<SourceStatus> gap;

    /// The item is a piece of an object over the object bound (see `piece_offset`).
    [[nodiscard]] bool pieced() const noexcept { return !over_object_bound && der_len > sc::kMaxObjectBytes; }
    /// The piece is the last of its object (a whole object is its own last piece).
    [[nodiscard]] bool last_piece() const noexcept { return piece_offset + bytes.size() >= der_len; }
};

struct Chunk {
    bool ok = true;       ///< false: the source did not answer; only `failure` is meaningful
    SourceStatus failure;
    std::vector<Item> items;
    std::string end_position; ///< where the next read starts when !finished
    bool finished = true;
    Reason complete_reason; ///< informational, with a complete source: `absent` for a root that is not there
    bool changed = false;   ///< a keyed store changed between its two passes
    bool restarted = false; ///< a file's stamp moved: this read restarted from the file's start
    /// Where a source goes on when a restart is one too many (a reader that can name it sets it with `restarted`): a driver
    /// that gives the restart up drops this chunk, writes the place as a gap and continues at `position`.
    struct GiveUp {
        std::string position; ///< where the source goes on; empty: the source ends
        std::string path;     ///< the place the gap names
    };
    std::optional<GiveUp> give_up;
    std::vector<SourceStatus> gaps; ///< gaps met while reading: each makes the source partial
    /// A source that keeps its own tally (protocols) hands it over whole, counts included: folded in after the gaps.
    sc::CoverageTally tally;
    /// The action's stop cut this read: the items it holds are written (a text item is written whatever the stop says),
    /// then the slice ends and `end_position` is where the next slice starts. A source with nothing to deliver returns none.
    bool interrupted = false;
    /// The cut that ended this read spent one of its position's tries, or, on the last try, consumed the file. A driver whose
    /// slice read something before this read takes the cut back: it ends the slice at the position it asked this read at and
    /// keeps nothing of this chunk. false: no try was spent, or the source keeps none.
    bool charged = false;
    /// The cause (`deadline_exceeded`, `call_in_progress` or `abandoned_call_pending`) of a call this read made and the
    /// bounded call did not answer (a file's content read, a listing, a registry read). `items` are what was read before
    /// it, `finished` is false and `end_position` is where the read asks again. The driver ends the slice at the source;
    /// the source's first read of the next slice that does not answer either makes the source `inaccessible` with the
    /// cause, and the cursor moves one source on. Empty: every call of this read was answered.
    std::string unanswered;
};

} // namespace yuzu::certificates_discover

#include "certificates_carry.hpp" // the tail of a chunk a slice ends inside of: it names Item and Chunk, above

namespace yuzu::certificates_discover {

/// The read of one source: the chunk that starts at `position`, at most `max_items` items and `max_bytes` of them.
using ReadFn = std::function<Chunk(const std::string& position, std::size_t max_items, std::size_t max_bytes)>;

struct Source {
    std::string id;
    std::string kind;
    ReadFn read;
    /// Set only on a status-only source for a plan read that did not answer (unanswered_cause): a resumed stage whose plan
    /// that read changed is answered `busy` with it, not `bad_cursor`. Empty: the plan's reads answered.
    std::string unanswered{};
    /// What its coverage row counts: `objects` (the certificates written from it) or, for a source that delivers text
    /// items, the unit of its rows (a closed token, written through the row sanitiser).
    std::string unit = "objects";
};

/// A source that only answers with a coverage status: a root, a store or a step the shell could not take. It reads
/// nothing. Its answer is a failed read carrying `status`, or, with `finished_gap`, a finished read that names `status`
/// as its gap (the source is then partial, not failed).
[[nodiscard]] inline Source status_source(std::string id, std::string kind, SourceStatus status, bool finished_gap = false) {
    Source s;
    s.id = std::move(id);
    s.kind = std::move(kind);
    s.unanswered = unanswered_cause(status);
    s.read = [status = std::move(status), finished_gap](const std::string&, std::size_t, std::size_t) {
        Chunk c;
        if (finished_gap)
            c.gaps.push_back(status);
        else {
            c.ok = false;
            c.failure = status;
        }
        return c;
    };
    return s;
}

/// A source the shell could not read at all, with no cause to name beyond that (no mount table, no known folder): it keeps
/// its id and kind, answers `inaccessible` with `read_failed` and reads nothing, never "nothing there".
[[nodiscard]] inline Source failed_source(std::string id, std::string kind) {
    return status_source(std::move(id), std::move(kind), {CoverageState::inaccessible, "read_failed"});
}

// ---- the request ----

struct Request {
    std::vector<std::string> source_kinds; ///< sorted, unique; empty means every kind
    std::vector<sc::Predicate> predicates;
    std::optional<std::int64_t> as_of;
    std::string cursor;
    std::array<unsigned char, 16> query_hash{}; ///< of the canonical request without the cursor
    std::string error; ///< a closed token; empty when the request is valid
};

using ParamFn = std::function<std::string(std::string_view)>;

namespace detail {

[[nodiscard]] inline std::optional<std::int64_t> parse_as_of(std::string_view text) {
    if (text.empty())
        return std::nullopt;
    if (sc::detail::all_digits(text) && text.size() <= 12)
        return sc::detail::parse_i64(text);
    if (text.size() != 20)
        return std::nullopt;
    const std::string t(text);
    const std::vector<unsigned char> bytes(t.begin(), t.end() - 1);
    // YYYY-MM-DDTHH:MM:SSZ through the generalized-time reader (YYYYMMDDHHMMSS)
    if (!sc::detail::is_rfc3339_utc(text))
        return std::nullopt;
    std::string compact;
    for (const char c : t.substr(0, 19))
        if (c != '-' && c != ':' && c != 'T')
            compact += c;
    compact += 'Z';
    const std::vector<unsigned char> raw(compact.begin(), compact.end());
    if (const auto parsed = sc::der::parse_time(sc::der::kGenTime, raw))
        return parsed->epoch;
    return std::nullopt;
}

/// `s` added to `v` unless a status of its state and reason is there.
inline void push_unique(std::vector<SourceStatus>& v, SourceStatus s) {
    if (std::ranges::none_of(v, [&](const SourceStatus& o) { return o.state == s.state && o.reason == s.reason; }))
        v.push_back(std::move(s));
}

[[nodiscard]] inline std::array<unsigned char, 16> hash16(std::string_view text) {
    ::yuzu::shared::Sha256 h;
    h.update(text.data(), text.size());
    const auto d = h.raw_digest();
    std::array<unsigned char, 16> out{};
    std::copy_n(d.begin(), 16, out.begin());
    return out;
}

} // namespace detail

/// Reads and validates the parameters. `get(name)` returns the parameter's text, empty when it is absent.
/// `vocabulary` is the action's `source_kinds` vocabulary (discover's seven by default, `kScanSourceKinds` for scan).
[[nodiscard]] inline Request parse_request(const ParamFn& get, std::span<const std::string_view> vocabulary = kSourceKinds) {
    Request r;
    r.cursor = get("cursor");
    if (const std::string kinds = get("source_kinds"); !kinds.empty()) {
        std::size_t at = 0;
        while (at <= kinds.size()) {
            const std::size_t comma = kinds.find(',', at);
            std::string k = kinds.substr(at, (comma == std::string::npos ? kinds.size() : comma) - at);
            at = comma == std::string::npos ? kinds.size() + 1 : comma + 1;
            while (!k.empty() && k.front() == ' ')
                k.erase(k.begin());
            while (!k.empty() && k.back() == ' ')
                k.pop_back();
            if (std::ranges::find(vocabulary, k) == vocabulary.end()) {
                r.error = "bad_source_kinds";
                return r;
            }
            r.source_kinds.push_back(std::move(k));
        }
        std::ranges::sort(r.source_kinds);
        r.source_kinds.erase(std::unique(r.source_kinds.begin(), r.source_kinds.end()), r.source_kinds.end());
    }
    if (const std::string as_of = get("as_of"); !as_of.empty()) {
        r.as_of = detail::parse_as_of(as_of);
        if (!r.as_of) {
            r.error = "bad_as_of";
            return r;
        }
    }
    std::vector<std::pair<std::string, std::string>> given;
    for (const auto& c : sc::kConvenience)
        if (std::string v = get(c.name); !v.empty())
            given.emplace_back(std::string(c.name), std::move(v));
    auto convenience = sc::expand_convenience(given);
    if (!convenience.error.empty()) {
        r.error = std::string(convenience.error);
        return r;
    }
    auto where = sc::parse_where(get("where"));
    if (!where.error.empty()) {
        r.error = std::string(where.error);
        return r;
    }
    r.predicates = std::move(convenience.predicates);
    for (auto& p : where.predicates)
        r.predicates.push_back(std::move(p));
    if (r.predicates.size() > sc::kMaxPredicates) {
        r.error = "too_many_predicates";
        return r;
    }
    if (!r.as_of && std::ranges::any_of(r.predicates, [](const sc::Predicate& p) {
            return p.key == "x509.age_days" || p.key == "x509.expires_in_days";
        })) {
        r.error = "as_of_required";
        return r;
    }
    std::string canonical = "as_of=" + (r.as_of ? std::to_string(*r.as_of) : std::string("-")) + "\nsource_kinds=";
    for (std::size_t i = 0; i < r.source_kinds.size(); ++i)
        canonical += (i ? "," : "") + r.source_kinds[i];
    canonical += "\n" + sc::canonical_form(r.predicates);
    r.query_hash = detail::hash16(canonical);
    return r;
}

// ---- the key answer ----

/// The properties of a place's key answer: `key.association` (present, none or unknown), the provider's raw
/// name when it is known, `key.exportable` (always unknown) and the note that the key may since have been
/// deleted, which every key answer carries. No key is ever opened to give it.
[[nodiscard]] inline std::vector<sc::Prop> key_answer(std::string_view association, const std::string& provider = {}) {
    std::vector<sc::Prop> out;
    const auto text = [&](const char* key, std::string value) {
        const std::size_t n = value.size();
        out.push_back({key, sc::FieldType::text, std::move(value), n, false});
    };
    text("key.association", std::string(association));
    if (!provider.empty())
        text("key.provider", provider);
    text("key.exportable", "unknown");
    text("key.note", "key_may_since_have_been_deleted");
    return out;
}

// ---- the keyed adapter ----

/// One object of a keyed store as the OS read hands it over.
struct KeyedItem {
    std::string id;
    yuzu::shared::SecretOctets der;
    std::uint64_t der_len = 0;
    std::uint64_t piece_offset = 0; ///< where `der` starts in the object (Item::piece_offset)
    bool over_object_bound = false;
    std::uint32_t dup_index = 0; ///< among items of the same id, in the store's own order
    sc::Occurrence occ;
};

struct KeyedPage {
    bool ok = true;       ///< false: the store did not answer; only `failure` is meaningful
    SourceStatus failure;
    std::vector<KeyedItem> items; ///< in id order, whole runs of equal ids, ids above the floor
    bool more = false;
    bool changed = false;
    std::vector<SourceStatus> gaps;
};

/// `piece_id` and `piece_offset` name the window of an object over the object bound that the read goes on from (empty and 0:
/// none): the page copies the window at that offset for the object whose id it recomputes as `piece_id`, and the first window
/// of any other.
using PageFn = std::function<KeyedPage(const std::string& floor_id, std::size_t max_items, std::size_t max_bytes,
                                       const std::string& piece_id, std::size_t piece_offset)>;

/// The reader of a keyed source over an OS page read. The position is the identity floor, with
/// `#<k>@<run id>/<run length>` when the read resumes inside a run of identical certificates: the first k copies
/// of that run are dropped, so a resume never re-reads a copy it has delivered, and a run longer than the page,
/// which no page can hold, is one coverage row (duplicate_run_over_page) rather than a loop. The drop applies
/// only while the first run above the floor is still that run, at that length. A run deleted between two
/// slices, or one that lost an earlier copy, is delivered again whole (a duplicate), never partly dropped: a
/// count alone would erase the next certificate's first copies.
///
/// An object over the object bound that the page returns in pieces (one window of it per item) is delivered one piece per
/// read: the piece is an item, and it ends the chunk. The position then ends `+<offset>@<id>`, the start of the window the next
/// read asks the page for, and the page answers it only for the object it recomputes as that id. The first piece is delivered
/// only when sc::oversize_ruling reads its opening as a certificate; an object it refuses is an `unreadable_file` gap and no
/// item, and the read goes on past it. A page that does not answer the window asked (the store changed since the last piece)
/// adds `store_changed_during_read` and delivers what it answered, from the first piece. After the last piece the position is the
/// next copy of the run, or the object's id as the floor.
[[nodiscard]] inline ReadFn keyed_reader(PageFn page) {
    return [page = std::move(page)](const std::string& position, std::size_t max_items, std::size_t max_bytes) {
        Chunk chunk;
        // the piece the position goes on from; a suffix that does not parse is read from the object's first piece
        const auto split = detail::split_piece_suffix(position);
        const std::string_view before_piece = split ? split->position : std::string_view(position).substr(0, position.rfind('+'));
        const std::string asked_id(split ? split->id : std::string_view{});
        const std::size_t asked_offset = split ? split->offset : 0;
        std::string floor(before_piece);
        std::size_t drop = 0;
        std::string run_id;
        std::size_t run_len = 0;
        if (const std::size_t hash = floor.find('#'); hash != std::string::npos) {
            const std::string_view rest = std::string_view(floor).substr(hash + 1);
            const std::size_t at = rest.find('@'), slash = rest.find('/');
            if (at != std::string_view::npos && slash != std::string_view::npos && at < slash) {
                const auto k = sc::detail::parse_i64(rest.substr(0, at));
                const auto len = sc::detail::parse_i64(rest.substr(slash + 1));
                if (k && len && *k > 0 && *len > 0) {
                    drop = static_cast<std::size_t>(*k);
                    run_id = std::string(rest.substr(at + 1, slash - at - 1));
                    run_len = static_cast<std::size_t>(*len);
                }
            } // a position that does not parse drops nothing: the run is read again
            floor.resize(hash);
        }
        KeyedPage p = page(floor, max_items, max_bytes, asked_id, asked_offset);
        if (!p.ok) {
            chunk.ok = false;
            chunk.failure = std::move(p.failure);
            return chunk;
        }
        chunk.changed = p.changed;
        chunk.gaps = std::move(p.gaps);
        // the length of the run each item belongs to, taken before any drop (a page holds whole runs)
        std::vector<std::size_t> lengths(p.items.size(), 1);
        for (std::size_t a = 0; a < p.items.size();) {
            std::size_t b = a;
            while (b < p.items.size() && p.items[b].id == p.items[a].id)
                ++b;
            std::fill(lengths.begin() + static_cast<std::ptrdiff_t>(a), lengths.begin() + static_cast<std::ptrdiff_t>(b), b - a);
            a = b;
        }
        if (drop != 0 && drop < run_len && !p.items.empty() && p.items.front().id == run_id && lengths.front() == run_len) {
            // the first copies of the first run, which an earlier slice delivered
            p.items.erase(p.items.begin(), p.items.begin() + static_cast<std::ptrdiff_t>(drop));
            lengths.erase(lengths.begin(), lengths.begin() + static_cast<std::ptrdiff_t>(drop));
        }
        if (p.items.empty() && p.more) {
            chunk.ok = false;
            chunk.failure = {CoverageState::partial, "duplicate_run_over_page"};
            return chunk;
        }
        if (asked_offset != 0 && (p.items.empty() || p.items.front().id != asked_id || p.items.front().piece_offset != asked_offset))
            detail::push_unique(chunk.gaps, {CoverageState::partial, "store_changed_during_read"});
        std::string run_floor = floor;
        for (std::size_t i = 0; i < p.items.size(); ++i) {
            KeyedItem& k = p.items[i];
            if (i != 0 && k.id != p.items[i - 1].id)
                run_floor = p.items[i - 1].id;
            Item item;
            item.id = k.id;
            item.bytes = std::move(k.der);
            item.der_len = k.der_len;
            item.piece_offset = k.piece_offset;
            item.over_object_bound = k.over_object_bound;
            item.occ = std::move(k.occ);
            item.position_before = run_floor;
            if (k.dup_index != 0)
                item.position_before += "#" + std::to_string(k.dup_index) + "@" + k.id + "/" + std::to_string(lengths[i]);
            if (!item.pieced()) {
                chunk.items.push_back(std::move(item));
                continue;
            }
            const std::string copy_position = item.position_before; // where this copy of the object starts, before a piece
            if (item.piece_offset != 0)
                item.position_before += detail::piece_suffix(static_cast<std::size_t>(item.piece_offset), item.id);
            else if (sc::oversize_ruling(item.kind, {item.bytes.data(), item.bytes.size()}, item.der_len) != sc::Oversize::pieces) {
                // ADMISSION: nothing of an object over the bound leaves until its opening reads as a certificate
                detail::push_unique(chunk.gaps, {CoverageState::partial, "unreadable_file"});
                continue;
            }
            const bool last = item.last_piece();
            const std::uint64_t next_offset = item.piece_offset + item.bytes.size();
            const std::string id = item.id;
            chunk.items.push_back(std::move(item));
            // a piece ends the chunk: the page's other items are read again from where the piece leaves the position
            chunk.finished = last && i + 1 == p.items.size() && !p.more;
            if (!last)
                chunk.end_position = copy_position + detail::piece_suffix(static_cast<std::size_t>(next_offset), id);
            else if (k.dup_index + 1 < lengths[i])
                chunk.end_position = run_floor + "#" + std::to_string(k.dup_index + 1) + "@" + id + "/" + std::to_string(lengths[i]);
            else
                chunk.end_position = id;
            return chunk;
        }
        chunk.finished = !p.more;
        chunk.end_position = p.items.empty() ? floor : p.items.back().id;
        return chunk;
    };
}

// ---- the macOS keychain mappings (pure: the shell reads the OS and hands over these plain structs) ----

namespace ya = ::yuzu::agent;

// The keychain reads and the row layer each state the same bounds; a change to one that is not made to the other
// must fail the build, not drift.
static_assert(ya::kMaxTrustConstraintBytes == sc::kMaxPropBytes, "a trust constraint is a property: bounded alike");
static_assert(ya::kMaxKeychainPiecedPropBytes == sc::kMaxPiecedPropBytes,
              "the keychain reader and the row layer bound the long properties of one certificate alike");
static_assert(ya::kMaxKeychainObjectBytes == sc::kMaxObjectBytes, "the keychain reader and the row layer bound an object alike");
static_assert(sc::BudgetLimits{}.object == sc::kMaxObjectBytes, "the read budget and the row layer bound an object alike");
static_assert(kCursorPieceBytes == sc::kPieceBytes && kCursorMaxPiecedBytes == sc::kMaxPiecedObjectBytes,
              "the cursor's piece offsets and the row layer's pieces are one size and one ceiling");
static_assert(ya::kMaxKeychainPiecedBytes == sc::kMaxPiecedObjectBytes && ya::kKeychainPieceBytes == sc::kPieceBytes,
              "the keychain reader and the row layer deliver an object in pieces of one size under one ceiling");

[[nodiscard]] inline std::string_view key_association_name(ya::KeychainKeyAssociation a) noexcept {
    switch (a) {
    case ya::KeychainKeyAssociation::present: return "present";
    case ya::KeychainKeyAssociation::none: return "none";
    case ya::KeychainKeyAssociation::unknown: break;
    }
    return "unknown";
}

inline void add_time_prop(sc::Occurrence& occ, const char* key, const std::optional<std::int64_t>& secs) {
    if (!secs)
        return;
    const std::string t = sc::der::rfc3339_from_epoch(*secs);
    occ.props.push_back({key, sc::FieldType::time, t, t.size(), false});
}

/// Where an occurrence sits: its source's kind and id, the store it names and the store or path it was read from.
inline void place_occurrence(sc::Occurrence& occ, std::string kind, std::string source_id, std::string store_id,
                             std::string store_or_path) {
    occ.source_kind = std::move(kind);
    occ.source_id = std::move(source_id);
    occ.store_id = std::move(store_id);
    occ.store_or_path = std::move(store_or_path);
}

/// A keyed item from an item of an OS page (a keychain, a trust domain or a certificate store: the three carry the same
/// five fields): its bytes, its place in `store` and its duplicate index as the discriminator.
template <class OsItem>
[[nodiscard]] KeyedItem keyed_item_of(const OsItem& it, std::string kind, std::string source_id, const std::string& store) {
    KeyedItem k;
    k.id = it.id;
    k.der.assign(it.der);
    k.der_len = it.der_len;
    k.piece_offset = it.piece_offset;
    k.over_object_bound = it.over_object_bound;
    k.dup_index = it.dup_index;
    place_occurrence(k.occ, std::move(kind), std::move(source_id), store, store);
    k.occ.discriminator = std::to_string(it.dup_index);
    return k;
}

/// One certificate of a keychain page as a keyed item: the label, the item's dates (`occ.added`,
/// `occ.modified`) and the key answer of its own page.
[[nodiscard]] inline KeyedItem keychain_item(const ya::KeychainItem& it, const std::string& kind,
                                             const std::string& source_id, const std::string& path) {
    KeyedItem k = keyed_item_of(it, kind, source_id, path);
    k.occ.alias = it.label;
    std::uint64_t kept = 0; // bytes of the long values of this certificate kept so far
    if (it.label_over_bound) // a property over its bound: its real length and no value
        k.occ.props.push_back({"mac.label", sc::FieldType::text, {}, static_cast<std::size_t>(it.label_length), true});
    else if (!it.label.empty())
        k.occ.props.push_back(sc::fitted_prop("mac.label", sc::FieldType::text, it.label, kept));
    add_time_prop(k.occ, "occ.added", it.created);
    add_time_prop(k.occ, "occ.modified", it.modified);
    for (auto& p : key_answer(key_association_name(it.key_association)))
        k.occ.props.push_back(std::move(p));
    return k;
}

/// One certificate with trust settings: a `mac.trust.<domain>` property per constraint dictionary.
[[nodiscard]] inline KeyedItem trust_item(const ya::TrustSettingsItem& it, const std::string& domain,
                                          const std::string& source_id) {
    KeyedItem k = keyed_item_of(it, "trust", source_id, "TrustSettings\\" + domain);
    std::uint64_t kept = 0; // bytes of the long values of this certificate kept so far
    for (const std::string& c : it.constraints)
        k.occ.props.push_back(sc::fitted_prop("mac.trust." + domain, sc::FieldType::text, c, kept));
    return k;
}

// ---- a list with no floor ----
//
// A source that hands over its whole list in one read (the console user's login keychain, through the argv
// hop) positions by `<index>@<occurrence id>`: a resume finds the recorded occurrence by identity, so a certificate
// added or removed between two slices moves the index and not the answer. Two equal objects are two occurrences:
// each one's discriminator is its ordinal among the equal ones.

[[nodiscard]] inline std::string indexed_position(std::size_t index, std::string_view id) {
    return std::to_string(index) + "@" + std::string(id);
}

/// Where a read resumes in a list whose objects have these ids, in the source's order: at the recorded index
/// when that object is still there, at the first place the recorded object now is when the list shifted, and
/// at the start when it is gone or the position does not parse. Never past an object that was not delivered:
/// a shifted list delivers a copy again, a list that lost the object delivers everything again.
[[nodiscard]] inline std::size_t indexed_resume(std::string_view position, std::span<const std::string> ids) {
    const std::size_t at = position.find('@');
    if (at == std::string_view::npos)
        return 0;
    const auto index = sc::detail::parse_i64(position.substr(0, at));
    const std::string_view id = position.substr(at + 1);
    if (!index || *index < 0)
        return 0;
    if (static_cast<std::size_t>(*index) < ids.size() && ids[static_cast<std::size_t>(*index)] == id)
        return static_cast<std::size_t>(*index);
    const auto found = std::ranges::find(ids, id);
    return found == ids.end() ? 0 : static_cast<std::size_t>(found - ids.begin());
}

/// Where the items of a list handed over whole sit: the source and the store path they were read from, and the user whose
/// list it is.
struct ListPlace {
    std::string kind;
    std::string source_id;
    std::string path;
    std::string user;
};

/// The items of a list of PEM blocks (`scan` of `text`, in the source's order) from `position` on, appended to `chunk`: a block
/// that frames no object is a gap, and the others are items whose position is `indexed_position` of their occurrence
/// id. Equal objects are told apart by their ordinal among the equal ones, which another object's removal does not move.
///
/// A block whose body decodes to more than the object bound and at most sc::kMaxPiecedObjectBytes is delivered in pieces:
/// one piece (a window decoded from `text`) is an item and ends the chunk, and the position names the next piece
/// (`<index>@<occurrence id>+<offset>@<object id>`) or, after the last, the next block. The first piece is delivered only
/// when sc::oversize_ruling reads its opening as a certificate, else the block is an `unreadable_file` gap; a piece offset in
/// the position is taken only for the block whose object id it names (else the first piece, and a `store_changed_during_read`
/// gap). A block over the ceiling is not framed: the scan's own budget (the window of one container) cuts it.
inline void pem_list_chunk(Chunk& chunk, const sc::PemScan& scan, std::string_view text, std::string_view position,
                           const ListPlace& at) {
    struct Block {
        const sc::PemBlock* block;
        std::string id;
        std::string occ;
        sc::Occurrence place;
    };
    std::vector<Block> blocks;
    std::map<std::string, std::size_t, std::less<>> equal; // the objects met so far, by id
    for (const sc::PemBlock& block : scan.blocks) {
        if (!block.der && !block.oversize) {
            chunk.gaps.push_back({CoverageState::partial, "unreadable_file"});
            continue;
        }
        Block b{&block,
                block.oversize ? block.oversize->id
                               : sc::object_id({reinterpret_cast<const unsigned char*>(block.der->data()), block.der->size()}),
                {},
                {}};
        place_occurrence(b.place, at.kind, at.source_id, at.path, at.path);
        b.place.user = at.user;
        b.place.ordinal = blocks.size();
        b.place.offset = block.offset;
        b.place.discriminator = std::to_string(equal[b.id]++);
        b.occ = sc::occ_id(b.id, b.place);
        blocks.push_back(std::move(b));
    }
    std::vector<std::string> occs;
    for (const Block& b : blocks)
        occs.push_back(b.occ);
    // the piece the position goes on from; a suffix that does not parse is read from the block's first piece
    const auto split = detail::split_piece_suffix(position);
    const std::string_view before_piece = split ? split->position : position.substr(0, position.rfind('+'));
    const std::size_t first = indexed_resume(before_piece, occs);
    for (std::size_t index = first; index < blocks.size(); ++index) {
        Block& b = blocks[index];
        Item item;
        item.id = b.id;
        item.occ = std::move(b.place);
        for (auto& p : key_answer("unknown")) // the PEM output carries no key information
            item.occ.props.push_back(std::move(p));
        item.position_before = indexed_position(index, b.occ);
        if (b.block->der) {
            item.bytes.assign(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(b.block->der->data()),
                                                             b.block->der->size()));
            item.der_len = item.bytes.size();
            chunk.items.push_back(std::move(item));
            continue;
        }
        const sc::PemOversize& body = *b.block->oversize;
        item.der_len = body.octets; // never held whole: its pieces are decoded from `text` one at a time
        // the offset the position asks for applies to the block it names, at the place the position resumed
        const bool asked = split && split->offset != 0 && index == first;
        if (asked && split->id != b.id)
            detail::push_unique(chunk.gaps, {CoverageState::partial, "store_changed_during_read"});
        const std::uint64_t offset = asked && split->id == b.id ? split->offset : 0;
        auto window = sc::decode_pem_window(text, body.body_from, body.body_to, offset, sc::kPieceBytes);
        if (!window || (offset == 0 && sc::oversize_ruling(item.kind, *window, body.octets) != sc::Oversize::pieces)) {
            // ADMISSION: nothing of a block over the bound leaves until its opening reads as a certificate
            detail::push_unique(chunk.gaps, {CoverageState::partial, "unreadable_file"});
            continue;
        }
        item.bytes = std::move(*window);
        item.piece_offset = offset;
        if (offset != 0)
            item.position_before += detail::piece_suffix(static_cast<std::size_t>(offset), b.id);
        const bool last = item.last_piece();
        const std::uint64_t next_offset = item.piece_offset + item.bytes.size();
        chunk.items.push_back(std::move(item));
        // a piece ends the chunk: the next read is the next piece, or the block after the object
        if (!last) {
            chunk.finished = false;
            chunk.end_position = indexed_position(index, b.occ) + detail::piece_suffix(static_cast<std::size_t>(next_offset), b.id);
        } else if (index + 1 < blocks.size()) {
            chunk.finished = false;
            chunk.end_position = indexed_position(index + 1, blocks[index + 1].occ);
        }
        return;
    }
}

// ---- the file source ----
//
// A walk source over a directory tree: the ordered walker (fs_walk.hpp, links never followed, whole
// directories, depth 2), one file at a time through the bounded content reader, each file parsed by an injected
// parser into certificate objects. Every boundary is injected (`FileLeg`), so the leg is tested over a temp tree
// with the same code the shell runs.
//
// The unit of one read is ONE FILE: the walk resumes from `position`, stops at the first file that yields an
// object, and the chunk is that file's objects. The position the driver stores is `<fs1 walker token>|<blocks
// already delivered>|<file stamp>|<objects the file gave>|<tries>`: a resume inside a file re-reads it, drops the
// delivered blocks, and restarts from block 0 (restarted) when the file's stamp moved or when the file gives another
// number of objects than the delivered blocks came from. A directory is listed whole, at most the
// walker's default (WalkLimits::max_dir_entries): one over it is skipped whole and reported `partial` with
// `walk_budget`, and its entries are not read. A root whose FileRoot::paged_dirs is set lists such a directory in
// pages instead (fs_walk.hpp, PAGED DIRECTORIES); only the disk walk's root sets it (certificates_walk.hpp).
// Between two slices the walk resumes above the last file it delivered, by name: an entry created below that
// resume point between two slices is not visited and nothing reports a gap (fs_walk.hpp, NOT DETECTED).

namespace fsw = ::yuzu::shared::fs_walk;
namespace fsr = ::yuzu::shared::file_search;
namespace rd = ::yuzu::shared::fs_read;
namespace bh = ::yuzu::shared::binary_header;

inline constexpr std::uint64_t kFileWindowBytes = 16u * 1024 * 1024;
// One container is read inside one window: its nested reads are at most one per octet and its delivered objects are
// at most the window, so the two budget limits are the window and a change to either moves with the other.
static_assert(sc::kMaxDecodeSteps == kFileWindowBytes && sc::kMaxDecodedBytes == kFileWindowBytes);
inline constexpr std::size_t kFileChunkBytes = 1024 * 1024;
/// The time one file's sniff or whole read may take before the read itself stops.
inline constexpr std::chrono::seconds kFileReadDeadline{30};
inline constexpr std::size_t kWalkDepth = 2;
/// The time the walker may spend on the listings of one read. A POSIX page is one full pass of its directory, so this
/// is at least the time of a healthy pass over the largest directory a root reaches.
inline constexpr std::chrono::seconds kListDeadline{20};
/// A tier 2 candidate (certificates_scan.hpp) is first read this far to decide whether it is read at all.
inline constexpr std::size_t kSniffBytes = 64 * 1024;
/// Slices that end in one source with nothing moved, one after the other, before the source ends with `no_progress`: the
/// fourth slice does not read it.
inline constexpr std::uint8_t kMaxSliceStalls = 3;
/// The skip and the count of a file position are objects of one source, so the source's cap is under the text bound the
/// position's decode holds.
static_assert(sc::kMaxCertsPerSource <= kMaxFilePosCount, "a file position holds every count a source can give");

/// One certificate found in a file: its exact bytes, where its block starts, and its properties.
struct FileObject {
    yuzu::shared::SecretOctets der; ///< owned in the wiping type from the first byte
    sc::Kind kind{sc::Kind::x509}; ///< which decoder reads `der`
    /// Where the object's bytes start in its file: 0 unless a reader knows better. Empty: the object has no offset
    /// in the file (it came out of a decrypted safe or a database image), and its row shows `-`.
    std::optional<std::uint64_t> offset{0};
    /// The object's position among the entries of the container that holds it (a PKCS#12 bag, a cert9 row, a
    /// PKCS#7 certificate, a keystore certificate). Set only by the readers of a container: equal bytes held twice
    /// are two places, told apart by this and never by what the entries are called. Empty for a plain file.
    std::optional<std::size_t> index{};
    std::vector<sc::Prop> props;
    std::string alias{};                      ///< the container's own name for it (a keystore alias); empty for a file
    std::string key_association = "unknown";  ///< `present`, `none` or `unknown`: the container's own answer, no key is opened
    /// The object is delivered only from a read that covered the file to its end: a decoder that proves a file holds
    /// no secret packet can prove it only over the bytes it was given, so a cut read delivers none of these.
    bool needs_whole_file{false};
    /// Set instead of `der` for an object that decodes to more than the object bound and was never held (a PEM body
    /// hashed in a window, cert_object.hpp): its id and length are all that is known, and the driver reports it as
    /// `skipped` with `over_object_bound`.
    std::optional<sc::PemOversize> over_bound;
};

struct ParsedFile {
    std::vector<FileObject> objects;
    std::vector<SourceStatus> gaps;
};

/// Copies the DER of `r` (any contiguous range of bytes) into the object's own wiping buffer.
template <class Range>
inline void assign_der(FileObject& o, const Range& r) {
    o.der.assign(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(std::data(r)), std::size(r)));
}

/// The discriminator of a file object's occurrence (the one thing besides its place that makes two occurrences of the
/// same bytes two): its offset, `-` when it has none, and for a container's entry its index. A plain file object has
/// no index, so its discriminator is its offset alone, exactly as `discover` has always made it.
[[nodiscard]] inline std::string occurrence_discriminator(const FileObject& o) {
    std::string d = o.offset ? std::to_string(*o.offset) : std::string("-");
    if (o.index)
        d += "#" + std::to_string(*o.index);
    return d;
}

/// The key-derivation work one scan has spent, in the iteration units of Budget::kdf_spent. The slice driver owns one: it
/// starts from the count the cursor carries and writes it back, and every file parse of the slice charges it, so the
/// budget of a scan (kScanKdfBudget) is one count over all its slices and not one per slice.
struct KdfLedger {
    std::uint64_t spent = 0;

    [[nodiscard]] std::uint64_t left() const noexcept { return spent >= sc::kScanKdfBudget ? 0 : sc::kScanKdfBudget - spent; }
    void add(std::uint64_t units) noexcept { spent = units >= sc::kScanKdfBudget - std::min(spent, sc::kScanKdfBudget) ? sc::kScanKdfBudget : spent + units; }
};

namespace detail {

/// The ledger of the slice the calling thread is reading a source for: set by the driver around every read of a source and
/// null anywhere else, so a reader called on its own (a test) has the whole budget. It rides the thread because the file
/// source is built by the OS shells before the driver has a cursor, and a read is made on the thread that runs the slice.
inline thread_local KdfLedger* g_slice_kdf = nullptr;

class KdfScope {
public:
    explicit KdfScope(KdfLedger* ledger) noexcept : prev_(std::exchange(g_slice_kdf, ledger)) {}
    KdfScope(const KdfScope&) = delete;
    KdfScope& operator=(const KdfScope&) = delete;
    ~KdfScope() { g_slice_kdf = prev_; }

private:
    KdfLedger* prev_;
};

[[nodiscard]] inline std::uint64_t kdf_left() noexcept { return g_slice_kdf ? g_slice_kdf->left() : sc::kScanKdfBudget; }

/// Charges what one file's budget spent to the slice's ledger when the parse ends, whatever it gave and however it ended:
/// a derivation that ran is spent even when the file is read again.
class KdfCharge {
public:
    explicit KdfCharge(const sc::Budget& budget) noexcept : budget_(budget) {}
    KdfCharge(const KdfCharge&) = delete;
    KdfCharge& operator=(const KdfCharge&) = delete;
    ~KdfCharge() {
        if (g_slice_kdf)
            g_slice_kdf->add(budget_.kdf_spent());
    }

private:
    const sc::Budget& budget_;
};

} // namespace detail

/// Reads `bytes`, a view of the buffer that holds the file: the parser keeps no copy of it. `budget` is the file's read
/// budget, built by the slice driver for this one file on the action's stop, and spent by every decoder the parser calls.
using FileParser = std::function<ParsedFile(const std::string& name, std::string_view bytes, sc::Budget& budget)>;

/// What a source reads through. `fs.now` is the ONE clock of the leg: the listing deadline, every read deadline and every
/// budget are set from it and checked against it, so a leg whose clock is not the system's still lists and reads inside its
/// budget.
struct FileLeg {
    fsw::FsOps fs;
    std::function<fsw::RootState(const std::string&)> root_state;
    std::function<rd::Chunk(const std::string& path, std::uint64_t offset, std::size_t max_bytes)> read_chunk;
    std::function<bool()> stop; ///< empty: never
    /// True while the device's load has cut the slice (the governor's yield, or a pace hook that threw): a read it cut says
    /// nothing about the file, so it spends no try. Empty: never.
    std::function<bool()> yielding;
    /// True when the leg keeps the directory pass a cut page was reading and a later call continues it (the held legs of
    /// `walk`): a call that cut a page after its stop hook was asked more than once read names the position does not show.
    bool keeps_pass = false;
};

/// Runs `pace`, the slice governor's duty cycle and yield, and says whether the read that follows may be made: false when
/// the hook threw (`halted` is then set: the slice ends as if the stop were up) or when the stop is up after it, since the
/// pace can sleep past the action's deadline and a read made then runs beyond it (#9682).
[[nodiscard]] inline bool pace_allows(const std::function<void()>& pace, const std::function<bool()>& stop, bool& halted) {
    try {
        pace();
        return !(stop && stop());
    } catch (...) { // fixed text: what() of a hook can carry a path
        spdlog::warn("certificates: the pace hook ended with an exception");
        halted = true;
        return false;
    }
}

/// `pace` runs before every listing, every page and every content read: the slice governor's duty cycle and yield. A
/// content read the stop cuts after the pace is not made: it answers `busy` at once, and the file's reader treats a failed
/// read made while the stop is up as cut, never as a verdict on the file (the walker asks the stop before each listing and
/// each entry, and a listing is one bounded call). A hook that throws ends the slice through the leg's stop, and the leg
/// reads as yielding from then on, as it does while `yielding` (the governor's yield) says so. A shell passes the two its
/// PlatformCtx holds; a caller with no governor passes `{}`.
[[nodiscard]] inline FileLeg paced(FileLeg leg, std::function<void()> pace, std::function<bool()> yielding) {
    if (!pace)
        return leg;
    const auto halted = std::make_shared<bool>(false);
    leg.stop = [inner = std::move(leg.stop), halted] { return *halted || (inner && inner()); };
    leg.yielding = [inner = std::move(yielding), halted] { return *halted || (inner && inner()); };
    const auto pace_then = [pace, halted, stop = leg.stop] { return !*halted && pace_allows(pace, stop, *halted); };
    if (leg.fs.list)
        leg.fs.list = [inner = std::move(leg.fs.list), pace_then](const std::string& dir, std::size_t cap) {
            (void)pace_then();
            return inner(dir, cap);
        };
    if (leg.fs.list_page)
        leg.fs.list_page = [inner = std::move(leg.fs.list_page), pace_then](const std::string& dir, const fsw::ListFloor& floor,
                                                                           std::size_t cap, const std::function<bool()>& stop) {
            (void)pace_then();
            return inner(dir, floor, cap, stop);
        };
    if (leg.read_chunk)
        leg.read_chunk = [inner = std::move(leg.read_chunk), pace_then](const std::string& path, std::uint64_t offset,
                                                                       std::size_t max_bytes) {
            if (!pace_then()) {
                rd::Chunk cut;
                cut.status = rd::ReadStatus::busy;
                return cut;
            }
            return inner(path, offset, max_bytes);
        };
    return leg;
}

/// What a root makes of one file from its name alone (FileRoot::admit).
enum class Admit {
    skip,        ///< not a candidate: never opened
    read,        ///< read in full and parsed
    sniff,       ///< its first kSniffBytes decide (FileRoot::sniff_hit); a hit is read in full from offset 0
    unsupported, ///< a format recognised by name and never read: one `unsupported|format_unsupported` gap
};

/// An executable image that carries a code signature: the files whose signature is read by range (FileRoot::parse_signature).
enum class BinaryFormat : std::uint8_t {
    none,  ///< neither
    pe,    ///< a Windows image: `MZ`, e_lfanew, `PE\0\0`
    macho, ///< a thin or universal Mach-O image
};

/// Which image the first bytes of a file are, by magic alone; nothing is parsed. THE one classification: the reader
/// (file_reader) and the scan's sniff (certificates_scan.hpp sniff_magic) both ask it, so they cannot disagree. A PE
/// needs its `PE\0\0` signature inside `head` (kSniffBytes), so a stub that names no PE header is not one. A universal
/// Mach-O shares its four magic bytes with a Java class file, which the next word tells apart: a count of 1 to 44
/// architectures (binary_header_macho.hpp refuses the same range).
[[nodiscard]] inline BinaryFormat binary_format_of(std::string_view head) noexcept {
    const auto u32_at = [&](std::size_t off, bool big) -> std::optional<std::uint32_t> {
        if (off > head.size() || head.size() - off < 4)
            return std::nullopt;
        std::uint32_t v = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            const auto b = static_cast<std::uint32_t>(static_cast<unsigned char>(head[off + i]));
            v |= b << (8 * (big ? 3 - i : i));
        }
        return v;
    };
    if (head.size() >= 2 && head[0] == 'M' && head[1] == 'Z') {
        const auto lfanew = u32_at(0x3C, false);
        if (lfanew && *lfanew <= head.size() && head.size() - *lfanew >= 4 &&
            head.substr(*lfanew, 4) == std::string_view("PE\0\0", 4))
            return BinaryFormat::pe;
        return BinaryFormat::none;
    }
    const auto magic = u32_at(0, true);
    if (!magic)
        return BinaryFormat::none;
    switch (*magic) {
    case 0xFEEDFACEu: // MH_MAGIC
    case 0xFEEDFACFu: // MH_MAGIC_64
    case 0xCEFAEDFEu: // MH_CIGAM
    case 0xCFFAEDFEu: return BinaryFormat::macho; // MH_CIGAM_64
    case 0xCAFEBABEu: // FAT_MAGIC
    case 0xCAFEBABFu: { // FAT_MAGIC_64
        const auto archs = u32_at(4, true);
        return archs && *archs >= 1 && *archs < 45 ? BinaryFormat::macho : BinaryFormat::none;
    }
    default: return BinaryFormat::none;
    }
}

/// The certificates one signature blob of an image carries, in the form of a file parse. `blob` is the bytes of ONE range;
/// the reader holds them in a SecretBytes, which wipes its block when the read is done, so the parser keeps nothing. Offsets of the objects it
/// returns are relative to the blob: the reader adds the blob's place in the file. `budget` is the image's: one for every
/// signature region of the image, so the limits hold across the regions together.
using SignatureParser =
    std::function<ParsedFile(const std::string& name, BinaryFormat format, std::string_view blob, sc::Budget& budget)>;

/// What a root does in one directory below itself (FileRoot::dir_rule): the verdict of the one classifier, as the file source
/// consumes it. `skip`: the directory is another source's, or is never entered, so no file in it is opened, sniffed or
/// read. Otherwise each field that is set replaces the root's own for the files of that directory: the names it admits, how
/// it parses them, which file's presence says a key is associated with an object, and, with `dir_owner`, the owner a file
/// may have besides root (below). Nothing set: the root's own rule.
struct DirRule {
    bool skip = false;
    std::function<Admit(const std::string& name)> admit{};
    FileParser parse{};
    std::function<std::string(const std::string& name)> key_sibling{};
    /// ADR-0070 D8, for a per-user key directory read by a general root: a file is parsed only when the stamp of the read
    /// that delivered its bytes says root or the owner of the file's CONTAINING directory, which one listing of that
    /// directory answers, and one hard link. An unknown directory owner (a failed listing, a leg that reports none) refuses
    /// the file BEFORE any read.
    bool dir_owner = false;
};

/// The decoder family a file root hands its files to. Two roots of one source kind can read with different families (a
/// Linux trust root reads X.509, a keyring root of the same kind reads OpenPGP), so a link is judged by the family that
/// reads its target, not by the kind alone (link_gap).
enum class Reader : std::uint8_t {
    x509, ///< parse_cert_file: PEM, DER and p11-kit certificate files
    keys, ///< the key directory parser: SSH, OpenPGP and keybox files, by name
    scan, ///< the scan's rules: the scan parser, and the key directory parser in a key directory it names
};

/// One file root of a plan as another root's link judgement sees it: where it walks, the kind of source that walks it, the
/// decoder family that reads it, and whether it reads the file at an absolute path (read_root_of). It holds copies of the
/// rules, never the root, so a root that lists the plan's ReadRoots forms no cycle.
struct ReadRoot {
    std::string path; ///< absolute, no `..`
    std::string kind;
    Reader reader = Reader::x509;
    std::function<bool(std::string_view file_path)> reads{};
};

struct FileRoot {
    std::string id;
    std::string kind;
    std::string root; ///< absolute, no `..`
    std::string store_id;
    FileParser parse;
    std::string user{};                                  ///< the local account a per-user root belongs to; empty: none
    std::size_t depth = kWalkDepth;                      ///< directory levels walked below the root
    std::function<Admit(const std::string& name)> admit{}; ///< empty: every file is read (discover)
    /// Decides an Admit::sniff file from its first bytes. The sniff bytes sit in a SecretBytes and never reach the parser: a
    /// hit is read again from offset 0 through the same path as Admit::read, so every parse rests on one read.
    std::function<bool(std::string_view)> sniff_hit{};
    /// Reads the code signature of a PE or Mach-O image. Set: an Admit::sniff file whose first kSniffBytes
    /// binary_format_of classifies as an image is never read whole and never reaches `sniff_hit`; its headers and each
    /// signature region the locators name are read by range (RangeReader), each region twice and compared, and every
    /// region's bytes go to this parser. An image with no signature, or an ad hoc one, yields nothing and no gap. Empty:
    /// such a file is not read at all.
    SignatureParser parse_signature{};
    /// Bytes assembled from more than one chunk call are read a second time and their digests compared (#9364):
    /// every chunk call opens the file again by path, so only the bytes of one call rest on a single handle.
    /// Keyed on how the bytes were assembled, never on size. Off for discover, whose behaviour is unchanged.
    bool verify_multi_chunk = false;
    /// A directory over the walker's entry cap is read in pages instead of skipped whole (fs_walk.hpp, PAGED
    /// DIRECTORIES). Off: such a directory is `partial` with `walk_budget`.
    bool paged_dirs = false;
    /// A link the walk skipped is reported `partial` with `reparse_point_not_read`, once per read, after the walker's
    /// own gaps. Off: a link is skipped and nothing is said (a trust directory's links are not certificates).
    bool links_are_gaps = false;
    /// ADR-0070 D8, for the per-user key directories: a file of this root is parsed only when the stamp of the read that
    /// delivered its bytes says root (uid 0) or this owner, AND one hard link; an absent owner or link count refuses.
    /// Empty: no rule. The check gates the PARSE, not the read: the bytes of a refused file's read sit in a SecretBytes
    /// that wipes its block when it is destroyed and are never parsed, and nothing of the file reaches a row.
    std::optional<std::uint64_t> owner{};
    /// Names the file whose presence beside a file's objects says a key is associated with them (`X.pub` names `X`), or
    /// empty for none. Answered from ONE directory listing: no open, no stat and no read of the named file.
    std::function<std::string(const std::string& name)> key_sibling{};
    /// OPTIONAL: the rule of the directory of a file, asked with the directory's absolute path (as the walker spells it)
    /// before `admit` judges a file's name. A null answer is the root's own rule; the pointer is valid while this root is.
    std::function<const DirRule*(std::string_view dir)> dir_rule{};
    /// Every file root of the plan this root belongs to, itself included. Set (and the leg answers link text): each link the
    /// walk skips is judged by link_gap, and one is left unreported only when a root of this root's own kind and decoder
    /// family (`reader`) in the list reads the file its text names. Any other link is a `link_not_followed` gap naming the link, because nothing in the
    /// plan reads what it points at. Unset or empty: a skipped link is not looked at (a Windows root reports links through
    /// `links_are_gaps`).
    std::shared_ptr<const std::vector<ReadRoot>> read_roots{};
    /// A dedicated key root, whose `admit` names key files and nothing else: a link or a special file whose name `admit`
    /// accepts is judged like a link of a read root (link_gap, against `read_roots`, none when unset) whether or not the
    /// leg answers link text, so a key file the scan cannot open is never mistaken for no key. Other names are left alone.
    bool judge_key_names = false;
    /// The decoder family `parse` belongs to: a skipped link of this root is left unreported only where a root of the same
    /// kind AND this family reads its target (link_gap). Set by whoever builds the root beside `parse`.
    Reader reader = Reader::x509;
};

namespace detail {

/// What the rule of a directory makes of a file name: the rule's own `admit` when it has one, else the root's, else read.
/// The ONE decision both the walk's visit and a ReadRoot make.
[[nodiscard]] inline Admit admit_by(const DirRule* rule, const std::function<Admit(const std::string&)>& root_admit,
                                    const std::string& name) {
    const auto& admit_name = rule != nullptr && rule->admit ? rule->admit : root_admit;
    return admit_name ? admit_name(name) : Admit::read;
}

/// Whether `path` is `root` or lies under it, on a component boundary (a root spelled with a trailing slash is the same root).
[[nodiscard]] inline bool inside_root(std::string_view path, std::string_view root) {
    while (root.size() > 1 && root.back() == '/')
        root.remove_suffix(1);
    return root == "/" || path == root || (path.size() > root.size() && path.starts_with(root) && path[root.size()] == '/');
}

} // namespace detail

/// The ReadRoot of `root`, taken before the root is handed to its reader: the file-level decision of the walk's visit for a
/// path below the root, by the same rules. The file is within the directory depth the walk enters (the walker's own cap
/// included), its directory's rule does not skip it, and the rule's admit (else the root's) does not skip its name. A name
/// the rule marks unsupported is reported there by a gap, so it counts as read. Decided on the text of the path, like
/// link_target: no file is looked at, so a link or a mount on the way is not known.
[[nodiscard]] inline ReadRoot read_root_of(const FileRoot& root) {
    std::string base = root.root;
    while (base.size() > 1 && base.back() == '/')
        base.pop_back();
    return {root.root, root.kind, root.reader,
            [base = std::move(base), depth = (std::min)(root.depth, fsr::kMaxPositionDepth), admit = root.admit,
             dir_rule = root.dir_rule](std::string_view file) {
                if (file.size() <= base.size() || !detail::inside_root(file, base))
                    return false;
                const std::size_t slash = file.rfind('/'); // present: the file lies below a root that starts with one
                const std::string_view name = file.substr(slash + 1);
                const std::string_view below = file.substr(base == "/" ? 1 : base.size() + 1); // the path under the root
                if (name.empty() || std::ranges::count(below, '/') > static_cast<std::ptrdiff_t>(depth))
                    return false;
                const std::string dir(file.substr(0, slash == 0 ? 1 : slash));
                const DirRule* rule = dir_rule ? dir_rule(dir) : nullptr;
                if (rule != nullptr && rule->skip)
                    return false;
                return detail::admit_by(rule, admit, std::string(name)) != Admit::skip;
            }};
}

namespace detail {

/// Where the text of the link at `link_path` points, resolved lexically against the directory the link sits in: an absolute
/// text as it is, a relative one under that directory, `.` dropped, `..` taking the component above. nullopt for an empty
/// text, one that holds a NUL and one that climbs above `/`. No file is looked at, so a link in the way is not followed.
[[nodiscard]] inline std::optional<std::string> link_target(std::string_view link_path, std::string_view text) {
    if (text.empty() || text.find('\0') != std::string_view::npos)
        return std::nullopt;
    std::vector<std::string_view> parts;
    const auto walk = [&parts](std::string_view path) {
        std::size_t at = 0;
        while (at <= path.size()) {
            const auto slash = path.find('/', at);
            const std::string_view part = path.substr(at, slash == std::string_view::npos ? std::string_view::npos : slash - at);
            if (part == "..") {
                if (parts.empty())
                    return false;
                parts.pop_back();
            } else if (!part.empty() && part != ".") {
                parts.push_back(part);
            }
            if (slash == std::string_view::npos)
                break;
            at = slash + 1;
        }
        return true;
    };
    if (text.front() != '/' && !walk(link_path.substr(0, link_path.rfind('/') == std::string_view::npos ? 0 : link_path.rfind('/'))))
        return std::nullopt;
    if (!walk(text))
        return std::nullopt;
    std::string out;
    for (const std::string_view part : parts) {
        out += '/';
        out += part;
    }
    return out.empty() ? std::string("/") : out;
}

/// The gap a skipped link makes, for a link of a root of source kind `kind` read by decoder family `reader`: none when its
/// text names a file that a root of that kind and that family reads (some source of the plan decodes what it points at as
/// the link's own root would); a `link_not_followed` gap naming the LINK (never its target) when it names a file no such
/// root reads (a root of another kind or another family, a name the root skips, a place below the depth it walks), climbs
/// above `/`, its text was not read or is over the bound, or it is a special entry (no text).
[[nodiscard]] inline std::optional<SourceStatus> link_gap(const fsw::SkippedLink& link, std::string_view kind, Reader reader,
                                                          const std::vector<ReadRoot>& roots) {
    if (link.text)
        if (const auto target = link_target(link.path, *link.text))
            if (std::ranges::any_of(roots, [&](const ReadRoot& r) {
                    return r.kind == kind && r.reader == reader && r.reads && r.reads(*target);
                }))
                return std::nullopt;
    return SourceStatus{CoverageState::partial, "link_not_followed", link.path};
}

/// The bytes of a read as plain text, for the public file structure the plugin reads: the headers of a signed image
/// (RangeReader::read) and the account list (read_small_file). The ONE plain copy out of the wiping type besides the SSH key
/// blob (tests/test_certificates_no_key_material.py, COPY_OUT_SITES): nothing that is or may be a secret goes through it.
[[nodiscard]] inline std::string public_text(const yuzu::shared::SecretBytes& bytes) {
    return std::string(bytes.view());
}

/// What a failed or cut read of one file is, as a coverage status; nothing for a file that is gone. A read the content
/// reader did not answer (`unanswered`) is `inaccessible` with the cause the bounded call gave (`deadline_exceeded`,
/// `call_in_progress` or `abandoned_call_pending`): the file was never judged, so it is not a `partial` one.
[[nodiscard]] inline std::optional<SourceStatus> read_gap(rd::ReadStatus s, std::string_view cause = {}) {
    switch (s) {
    case rd::ReadStatus::ok:
    case rd::ReadStatus::not_found:
    case rd::ReadStatus::link:
    case rd::ReadStatus::not_regular: return std::nullopt; // gone or not a file any more: nothing to say
    case rd::ReadStatus::mount_refused: return SourceStatus{CoverageState::partial, "network_mount"};
    case rd::ReadStatus::permission_denied: return SourceStatus{CoverageState::partial, "permission_denied"};
    case rd::ReadStatus::busy: return SourceStatus{CoverageState::partial, "file_busy"};
    case rd::ReadStatus::unanswered:
        if (!cause.empty() && known_reason(cause))
            return SourceStatus{CoverageState::inaccessible, reason_of(cause)};
        return SourceStatus{CoverageState::partial, "unreadable_file"};
    default: return SourceStatus{CoverageState::partial, "unreadable_file"};
    }
}

[[nodiscard]] inline std::string_view gap_reason(fsr::GapCause c) noexcept {
    switch (c) {
    case fsr::GapCause::permission_denied: return "permission_denied";
    case fsr::GapCause::network_mount: return "network_mount";
    case fsr::GapCause::name_too_long: return "name_too_long";
    case fsr::GapCause::depth:
    case fsr::GapCause::dir_truncated:
    case fsr::GapCause::memory_cap: return "walk_budget";
    default: return "unreadable_directory";
    }
}

/// The answer for a listing that ended with an exception: one directory that could not be listed. Fixed text: what() of a
/// listing can carry a path.
[[nodiscard]] inline fsw::ListResult listing_threw() {
    spdlog::warn("certificates: a directory listing ended with an exception");
    fsw::ListResult r;
    r.error = true;
    return r;
}

/// Why a ranged read of an image ended before it was whole; `none`: every read answered.
enum class RangeStop : std::uint8_t { none, stopped, deadline, budget, changed, failed };

/// The reads of ONE image: its headers (through the locators) and each signature region, all through ONE running budget.
/// The locators take their binary_header::ReadBudget by value and spend a copy each, so a budget handed to each would be
/// spent again by the next; this reader counts every byte and every call of the locate and of both reads of every region
/// against kFileWindowBytes and one call count, and answers nothing once any read ended short (the first end is kept). Every
/// chunk must carry `stamp`, the stamp the sniff read: a file that moved is `changed`, never torn bytes. Per read it asks the
/// stop hook, then the clock, then the budget, as read_bounded does.
class RangeReader {
public:
    RangeReader(const FileLeg& leg, const std::string& path, const rd::FileStamp& stamp,
                std::chrono::steady_clock::time_point deadline)
        : leg_(leg), path_(path), stamp_(stamp), deadline_(deadline) {}
    RangeReader(const RangeReader&) = delete; // a copy would carry its own counters and fork the budget
    RangeReader& operator=(const RangeReader&) = delete;

    /// Reads `len` bytes at `offset` into `out`, a wiping buffer: fewer only at the end of the
    /// file (the contract of binary_header::ReadAt). False: the read ended short, `out` is empty and stop() says how.
    [[nodiscard]] bool read_into(std::uint64_t offset, std::size_t len, yuzu::shared::SecretBytes& out) {
        if (stop_ != RangeStop::none)
            return false;
        if (len > left_ || calls_ >= kMaxCalls) {
            stop_ = RangeStop::budget;
            return false;
        }
        ++calls_;
        left_ -= len;
        rd::ReadBudget b;
        b.max_bytes = len;
        b.chunk_bytes = kFileChunkBytes;
        b.deadline = deadline_;
        rd::ReadResult r = rd::read_bounded(
            [&](std::uint64_t off, std::size_t n) { return leg_.read_chunk(path_, off, n); }, offset, b, leg_.fs.now, leg_.stop,
            stamp_);
        switch (r.stop) {
        case rd::ReadStop::complete: // the file ended inside the range: the locator reads a short answer as truncated
        case rd::ReadStop::budget_bytes: out = std::move(r.bytes); return true; // exactly `len` bytes
        case rd::ReadStop::stopped: stop_ = RangeStop::stopped; break;
        case rd::ReadStop::budget_time: stop_ = RangeStop::deadline; break;
        case rd::ReadStop::failed:
            stop_ = r.status == rd::ReadStatus::changed ? RangeStop::changed : RangeStop::failed;
            status_ = r.status;
            cause_ = r.cause;
            break;
        }
        return false;
    }

    /// The same as binary_header::ReadAt wants it: the bytes, or nullopt when the read ended short. The headers the locators
    /// read are public file structure, so these bytes are not wiped; a signature region is read with read_into.
    [[nodiscard]] std::optional<std::string> read(std::uint64_t offset, std::size_t len) {
        yuzu::shared::SecretBytes bytes;
        if (!read_into(offset, len, bytes))
            return std::nullopt;
        return public_text(bytes);
    }

    [[nodiscard]] RangeStop stop() const noexcept { return stop_; }
    [[nodiscard]] rd::ReadStatus status() const noexcept { return status_; }
    /// The cause the failed read gave (static storage); empty for every other end.
    [[nodiscard]] std::string_view cause() const noexcept { return cause_; }

private:
    /// The most calls one image's reads make, the default of binary_header::ReadBudget::max_reads.
    static constexpr std::size_t kMaxCalls = 4096;
    const FileLeg& leg_;
    const std::string& path_;
    rd::FileStamp stamp_;
    std::chrono::steady_clock::time_point deadline_;
    std::uint64_t left_ = kFileWindowBytes;
    std::size_t calls_ = 0;
    RangeStop stop_ = RangeStop::none;
    rd::ReadStatus status_ = rd::ReadStatus::ok;
    std::string_view cause_{};
};

/// What a ranged read that the action's stop did not cut and that ended short is, as a coverage status: the file's own
/// clock (`deadline_exceeded`), the running budget (`walk_budget`), a read that failed (its read gap), and a file that
/// vanished or moved after the sniff (`store_changed_during_read`). A stop request is no gap: the reader retries the file
/// (file_reader, `cut`), so a caller asks `r.stop() == RangeStop::stopped` before this.
[[nodiscard]] inline SourceStatus range_gap(const RangeReader& r) {
    switch (r.stop()) {
    case RangeStop::budget: return {CoverageState::partial, "walk_budget"};
    case RangeStop::deadline: return {CoverageState::partial, "deadline_exceeded"};
    case RangeStop::failed:
        if (const auto gap = read_gap(r.status(), r.cause()))
            return *gap;
        break;
    case RangeStop::stopped:
    case RangeStop::changed:
    case RangeStop::none: break;
    }
    return {CoverageState::partial, "store_changed_during_read"};
}

/// One signature region of an image, as a file range.
struct SignatureRange {
    std::uint64_t offset = 0;
    std::uint64_t size = 0;
};

/// The signature regions of an image and what its locator did not give: a PE certificate-table entry of another type
/// (stepped over, not read) and PKCS#7 entries past the locator's bound (not listed). Both make the file partial.
struct Located {
    std::vector<SignatureRange> ranges;
    bool other_type = false;
    bool more = false;
};

/// The signature regions of an image, read through `src` by the locator of its format.
[[nodiscard]] inline std::expected<Located, bh::ParseError> locate_signatures(BinaryFormat format, const bh::Source& src) {
    Located out;
    if (format == BinaryFormat::pe) {
        const auto found = bh::locate_pe_signatures(src);
        if (!found)
            return std::unexpected(found.error());
        for (const bh::PeSignature& sig : found->entries)
            out.ranges.push_back({sig.offset, sig.size});
        out.other_type = found->other_type;
        out.more = found->more;
    } else {
        const auto found = bh::locate_macho_signatures(src);
        if (!found)
            return std::unexpected(found.error());
        for (const bh::MachoSignature& sig : *found)
            out.ranges.push_back({sig.offset, sig.size});
    }
    return out;
}

} // namespace detail

/// The reader of a walk source over `root`.
namespace detail {

/// The outermost directory of a walk's resume position that a listing found replaced. The walker meets the directories of
/// the resume path root first, so the first one noted is the outermost. Depth 0 is the root, depth k the k-th directory the
/// position entered. The reader's listing wrappers note every listing the walker is handed, a served one included.
class ReplacedProbe {
public:
    void arm(const std::string& root, const fsr::Position& from) {
        from_ = from;
        paths_.assign(1, root);
        for (const fsr::Frame& frame : from.dirs)
            paths_.push_back(fsw::walk_detail::join(paths_.back(), frame.name));
        depth_.reset();
    }

    void note(const std::string& dir, const fsw::ListResult& listed) {
        if (listed.error || (depth_ && *depth_ == 0))
            return;
        for (std::size_t d = 0; d < paths_.size(); ++d) {
            if (paths_[d] != dir)
                continue;
            const bool replaced = d == 0 ? fsr::identity_changed(from_.root_dev, from_.root_file_id, listed.dev, listed.file_id,
                                                                  from_.root_birth, listed.birth)
                                         : fsr::identity_changed(from_.dirs[d - 1].dev, from_.dirs[d - 1].file_id, listed.dev,
                                                                  listed.file_id, from_.dirs[d - 1].birth, listed.birth);
            if (replaced && (!depth_ || d < *depth_)) {
                depth_ = d;
                listed_ = {{}, listed.dev, listed.file_id, listed.birth};
            }
            return;
        }
    }

    [[nodiscard]] const std::optional<std::size_t>& depth() const noexcept { return depth_; }

    /// The position a read builds every position of its own on: the resume position, or, once a listing found a directory
    /// of it replaced, the position the walker holds from there. The walker takes the listed identity for the replaced
    /// directory, completes nothing in it and enters nothing below it (a replaced root starts again from a fresh root), so
    /// a position that still names the directory by its earlier identity would restart the same subtree at the next read.
    [[nodiscard]] fsr::Position base() const {
        fsr::Position p = from_;
        if (!depth_)
            return p;
        if (*depth_ == 0)
            return {listed_.dev, listed_.file_id, {}, {}, listed_.birth};
        p.dirs.resize(*depth_);
        fsr::Frame& replaced_dir = p.dirs.back();
        replaced_dir.dev = listed_.dev;
        replaced_dir.file_id = listed_.file_id;
        replaced_dir.birth = listed_.birth;
        p.after.clear();
        return p;
    }

private:
    fsr::Position from_;
    std::vector<std::string> paths_;
    std::optional<std::size_t> depth_;
    fsr::Frame listed_; ///< the identity the outermost replaced directory's listing reported (its name is unused)
};

/// The place a source gives up at `depth` of a resume position: the directory the position entered that deep, and the
/// position that goes on in its parent above it. Depth 0 is the root, which ends the source (an empty position).
[[nodiscard]] inline Chunk::GiveUp give_up_at(const std::string& root, const fsr::Position& from, std::size_t depth) {
    std::string path = root;
    for (std::size_t d = 0; d < depth && d < from.dirs.size(); ++d)
        path = fsw::walk_detail::join(std::move(path), from.dirs[d].name);
    if (depth == 0 || from.dirs.empty())
        return {{}, std::move(path)};
    fsr::Position parent = from;
    parent.after = parent.dirs[depth - 1].name;
    parent.dirs.resize(depth - 1);
    return {encode_file_pos({std::move(parent), 0, std::nullopt, 0, 0}), std::move(path)};
}

/// The listings one reader keeps for the slice it lives in: the listing of a directory the walk is in and of the directories
/// above it, so a later walk of the slice (a batch of files ends a walk, the next read walks to the same place) is served
/// what the directory listed and the directory is listed once. A listing of another directory drops the ones that are not
/// above it or itself. What is kept is charged as the walker charges a held page and never exceeds
/// fsw::kMaxOrderedRetainedBytes. An error, a page the stop cut and a listing that did not fit the cap are never kept, and
/// the empty remainder of a truncated page is never served (the directory has more past it).
class ListingMemo {
public:
    /// A whole listing (FsOps::list) of `dir` cut at `cap`, as it was answered.
    [[nodiscard]] std::optional<fsw::ListResult> serve(const std::string& dir, std::size_t cap) const {
        for (const Entry& e : entries_)
            if (!e.paged && e.dir == dir && e.cap == cap)
                return e.result;
        return std::nullopt;
    }

    /// The entries of a kept page above `floor`, when the floor is the page's own floor or the name of one of its entries
    /// (found by exact name, bytes compared as the walker sorts them): the page a directory would give from that floor, cut
    /// where the kept one was.
    [[nodiscard]] std::optional<fsw::ListResult> serve(const std::string& dir, const fsw::ListFloor& floor, std::size_t cap) const {
        for (const Entry& e : entries_) {
            if (!e.paged || e.dir != dir || e.cap != cap)
                continue;
            const auto& all = e.result.entries;
            const bool own_floor = floor.name == e.floor.name && floor.inclusive == e.floor.inclusive;
            const bool named = std::ranges::any_of(all, [&](const fsw::DirEntry& x) { return x.name == floor.name; });
            if (!own_floor && !(named && !floor.name.empty()))
                return std::nullopt;
            fsw::ListResult out = e.result;
            if (!own_floor)
                std::erase_if(out.entries, [&](const fsw::DirEntry& x) {
                    return floor.inclusive ? x.name < floor.name : x.name <= floor.name;
                });
            if (out.entries.empty() && out.truncated)
                return std::nullopt;
            return out;
        }
        return std::nullopt;
    }

    void keep(const std::string& dir, std::size_t cap, const fsw::ListResult& r) { put({dir, false, {}, cap, r, 0}); }
    void keep(const std::string& dir, const fsw::ListFloor& floor, std::size_t cap, const fsw::ListResult& r) {
        put({dir, true, floor, cap, r, 0});
    }

private:
    struct Entry {
        std::string dir;
        bool paged;
        fsw::ListFloor floor;
        std::size_t cap;
        fsw::ListResult result;
        std::size_t charge;
    };

    void put(Entry e) {
        if (e.result.error || e.result.cause != fsw::ListError::none)
            return;
        std::erase_if(entries_, [&](const Entry& k) {
            const bool drop = !inside_root(e.dir, k.dir) || (k.dir == e.dir && k.paged == e.paged);
            if (drop)
                retained_ -= k.charge;
            return drop;
        });
        e.charge = e.result.entries.size() * sizeof(fsw::DirEntry);
        for (const fsw::DirEntry& x : e.result.entries)
            e.charge += x.name.size();
        if (e.charge > fsw::kMaxOrderedRetainedBytes - retained_)
            return;
        retained_ += e.charge;
        entries_.push_back(std::move(e));
    }

    std::vector<Entry> entries_;
    std::size_t retained_ = 0;
};

} // namespace detail

[[nodiscard]] inline ReadFn file_reader(FileRoot root, FileLeg leg) {
    // A listing that ends with an exception is that directory's gap: the walker reads an error listing as one gap and goes
    // on, so a throwing directory costs the walk that directory and nothing after it. Every leg, rig and wrapper reaches the
    // walker through this reader, so the one catch is here.
    if (leg.fs.list)
        leg.fs.list = [inner = std::move(leg.fs.list)](const std::string& dir, std::size_t cap) {
            try {
                return inner(dir, cap);
            } catch (...) {
                return detail::listing_threw();
            }
        };
    if (leg.fs.list_page)
        leg.fs.list_page = [inner = std::move(leg.fs.list_page)](const std::string& dir, const fsw::ListFloor& floor,
                                                                std::size_t cap, const std::function<bool()>& stop) {
            try {
                return inner(dir, floor, cap, stop);
            } catch (...) {
                return detail::listing_threw();
            }
        };
    // The listings of this reader's slice are kept (detail::ListingMemo): a directory is listed once however many walks the
    // slice makes in it. A reader made again lists again.
    const auto memo = std::make_shared<detail::ListingMemo>();
    // What each read of the reader's walks finds replaced of the directories its resume position entered
    const auto replaced = std::make_shared<detail::ReplacedProbe>();
    // How many times the walker's stop hook was asked of the legs' page listings in the call being made: a page a leg
    // reads and a memo serves are told apart by it (a served page makes no leg call and no ask)
    const auto polls = std::make_shared<std::size_t>(0);
    if (leg.fs.list)
        leg.fs.list = [inner = std::move(leg.fs.list), memo, replaced](const std::string& dir, std::size_t cap) {
            if (auto kept = memo->serve(dir, cap)) {
                replaced->note(dir, *kept);
                return std::move(*kept);
            }
            fsw::ListResult listed = inner(dir, cap);
            replaced->note(dir, listed);
            memo->keep(dir, cap, listed);
            return listed;
        };
    if (leg.fs.list_page)
        leg.fs.list_page = [inner = std::move(leg.fs.list_page), memo, replaced, polls](
                               const std::string& dir, const fsw::ListFloor& floor, std::size_t cap, const std::function<bool()>& stop) {
            if (auto kept = memo->serve(dir, floor, cap)) {
                replaced->note(dir, *kept);
                return std::move(*kept);
            }
            const std::function<bool()> counted = stop ? std::function<bool()>{[&stop, polls] {
                ++*polls;
                return stop();
            }} : stop;
            fsw::ListResult listed = inner(dir, floor, cap, counted);
            replaced->note(dir, listed);
            memo->keep(dir, floor, cap, listed);
            return listed;
        };
    ReadFn reader = [root = std::move(root), leg = std::move(leg), replaced, polls](const std::string& position,
                                                                                  std::size_t max_items, std::size_t max_bytes) {
        Chunk chunk;
        const auto resume = detail::decode_file_pos(position);
        if (!resume) {
            chunk.ok = false;
            chunk.failure = {CoverageState::partial, "read_failed"};
            return chunk;
        }
        replaced->arm(root.root, resume->pos);
        *polls = 0;
        if (position.empty()) { // the first read of this source: the root itself, once
            fsw::RootState root_state = fsw::RootState::other; // a check that throws could not tell what the root is
            try {
                root_state = leg.root_state(root.root);
            } catch (...) { // fixed text: what() of a leg can carry a path
                spdlog::warn("certificates: a root check ended with an exception");
            }
            switch (root_state) {
            case fsw::RootState::ok: break;
            case fsw::RootState::not_found: chunk.complete_reason = "absent"; return chunk;
            case fsw::RootState::is_link:
                chunk.ok = false;
                chunk.failure = {CoverageState::not_attempted, "root_is_link"};
                return chunk;
            case fsw::RootState::not_a_directory:
                chunk.ok = false;
                chunk.failure = {CoverageState::partial, "unreadable_directory"};
                return chunk;
            case fsw::RootState::network_mount: // the hop opener refused a hop onto a network mount: not read, by design
                chunk.ok = false;
                chunk.failure = {CoverageState::not_attempted, "network_mount"};
                return chunk;
            case fsw::RootState::permission_denied:
                chunk.ok = false;
                chunk.failure = {CoverageState::inaccessible, "permission_denied"};
                return chunk;
            case fsw::RootState::other:
                chunk.ok = false;
                chunk.failure = {CoverageState::inaccessible, "read_failed"};
                return chunk;
            }
        }

        struct Found {
            std::string path;
            ParsedFile parsed;
            std::optional<rd::FileStamp> stamp;
            /// The file's bytes, kept only when an object of it is a PEM body over the object bound (never held whole): the
            /// piece of it a read delivers is decoded from this text.
            yuzu::shared::SecretBytes text;
        };
        std::optional<Found> found;
        // Files the name alone decides (a path too long for a row, a format recognised and never read) are gaps and nothing
        // else: they do not end the walk, they wait here for the chunk, and the walk ends at the kBatchCandidates-th
        // candidate, whatever it gave, at the walker's own position.
        std::vector<std::pair<std::string, SourceStatus>> name_gaps;
        std::size_t candidates = 0; // name-qualified files this walk has met: a file, a rule that does not skip it, a name that is admitted
        bool walk_ends = false;     // a candidate was the kBatchCandidates-th, or the items and bytes held reach what the read may deliver
        // One walk delivers the files it reads one after the other, up to what the read may hold. What it holds:
        std::vector<Item> held_items;
        std::vector<SourceStatus> held_gaps; ///< the gaps of the files read, each naming its file
        std::size_t held_bytes = 0;
        std::size_t read_done = 0; ///< files this call read to the end, whatever they gave
        bool first_found = true;   ///< the next file that gives something is the one a position's skip is about
        bool file_restarted = false;
        std::string inside_end; ///< where the read ends inside the last file it delivered (after a piece of an object); empty: it does not
        std::optional<Chunk::GiveUp> file_give_up; ///< the position after the file whose stamp moved, and its path
        // What ends the walk at a candidate and not between two: a read the stop cut, a read the content reader did not
        // answer, a file that gives a gap when items are already held (it is the first of the next read), and the candidate
        // the position's guard does not name (the directory changed under the batch).
        enum class End { natural, cut, unanswered, deferred, changed };
        End end = End::natural;
        std::size_t end_index = 0; ///< the candidate the walk ended at, for every End but natural
        std::string last_path;     ///< the path of the candidate before the one at hand
        bool stop_seen = false; // the walker's own check of the stop answered true
        bool retry = false; // the action's stop cut the read of the file at this position: the next slice reads it again
        bool progressed = false; // a file of this call before the one at hand was read and gave nothing: the cut had less than the slice
        bool uncharged = false; // the cut at hand spends no try (progress, the device's load, or a throw)
        bool charged = false;   // the cut at hand spent a try: the driver takes it back when its slice read before this call
        std::string unanswered_cause; // the cause of a read the content reader did not answer, when it is one of the closed reasons
        fsw::WalkLimits limits;
        limits.max_depth = root.depth;
        limits.paged_dirs = root.paged_dirs;
        const bool judge_links = root.judge_key_names ||
                                 (root.read_roots && !root.read_roots->empty() && static_cast<bool>(leg.fs.read_link));
        limits.report_links = judge_links;
        limits.report_specials = root.judge_key_names;
        const auto budget_of = [&](std::uint64_t max_bytes, std::size_t chunk_bytes) {
            rd::ReadBudget b;
            b.max_bytes = max_bytes;
            b.chunk_bytes = chunk_bytes;
            b.deadline = leg.fs.now() + kFileReadDeadline;
            return b;
        };
        // a file that yields a coverage gap and nothing else: the walk stops on it, the cursor passes it
        const auto emit_gap = [&](const std::string& path, SourceStatus gap) {
            Found g;
            g.path = path;
            g.parsed.gaps.push_back(std::move(gap));
            found = std::move(g);
            return true;
        };
        // The stop predicate cut a read of the file at this position: the next slice starts at the same position. A cut that
        // had the slice's whole start raises the count, and the third such cut consumes the file as a gap; a cut after other
        // files of this call were read, or one the device's load made, raises nothing, and one after an earlier read of the
        // slice is taken back by the driver (Chunk::charged). True: the walk stops at this file.
        const auto yielded = [&] { return leg.yielding && leg.yielding(); };
        const auto tries_remain = [&] {
            uncharged = uncharged || progressed || yielded();
            charged = !uncharged;
            return uncharged || resume->tries + 1 < kMaxReadTries;
        };
        // A read the content reader did not answer (a bounded call that timed out, was rejected, found the slot busy or
        // abandoned) is no verdict on the file: the chunk reports its cause and the driver asks this read again (below).
        const auto note_unanswered = [&](rd::ReadStatus status, std::string_view cause) {
            if (status != rd::ReadStatus::unanswered)
                return;
            if (const auto gap = detail::read_gap(status, cause); gap && gap->state == CoverageState::inaccessible)
                unanswered_cause = gap->reason.str();
        };
        const auto cut = [&](const std::string& path) {
            if (tries_remain()) {
                retry = true;
                return true;
            }
            return emit_gap(path, {CoverageState::partial, "deadline_exceeded"});
        };
        // A read that failed while the action's stop is up is no verdict on the file: the paced leg answers a read it did not
        // make once the stop is up, so such a read is cut, as one the stop ended.
        const auto stopped_now = [&] { return leg.stop && leg.stop(); };
        // The signature of ONE image the sniff classified as PE or Mach-O (ADR-3010 D10f): its headers and each signature
        // region are read by range, never the whole file, all through one running budget (detail::RangeReader). Each
        // region is read twice and compared before anything is parsed; every chunk carries the sniff's stamp. A read that
        // ended short (a header read made through the locator's Source, the first or the second read of a region) is
        // classified by ended_short BEFORE the locator's own error or any compare is looked at, and the file ends with
        // that alone: nothing read so far is parsed or reported. The action's stop is the existing `cut(path)` and
        // nowhere else, whether it ends a read or reaches a decoder through the image's budget: no gap, the cursor does
        // not pass the file, the next slice reads it again from the same position.
        // An image with no signature or an ad hoc one has no region, so it yields nothing and no gap. A certificate table
        // with an entry of another type than PKCS#7 is partial|format_unsupported, and one with more PKCS#7 entries than the
        // locator lists is partial|walk_budget with the listed ones read. The objects of every region together are at most
        // sc::kMaxCertsPerSource, as the one budget of the image admits them: the certificate that would pass it ends the
        // file's read as partial|resource_exhausted. True: the walk stops at this file.
        const auto read_signatures = [&](const std::string& name, const std::string& path, BinaryFormat format,
                                         const rd::FileStamp& stamp) -> bool {
            detail::RangeReader ranges(leg, path, stamp, leg.fs.now() + kFileReadDeadline);
            const auto ended_short = [&]() -> bool {
                if (ranges.stop() == detail::RangeStop::stopped || (ranges.stop() == detail::RangeStop::failed && stopped_now()))
                    return cut(path);
                note_unanswered(ranges.status(), ranges.cause());
                return emit_gap(path, detail::range_gap(ranges));
            };
            const bh::Source src{[&](std::uint64_t off, std::size_t n) { return ranges.read(off, n); }, stamp.size};
            const auto located = detail::locate_signatures(format, src);
            if (ranges.stop() != detail::RangeStop::none) // a read that ended short is that, whatever the locator made of it
                return ended_short();
            if (!located) {
                switch (located.error()) {
                case bh::ParseError::not_this_format: return false; // a magic that is no image: not a signed file
                case bh::ParseError::limit_exceeded: return emit_gap(path, {CoverageState::partial, "walk_budget"});
                default: return emit_gap(path, {CoverageState::partial, "unreadable_file"});
                }
            }
            Found f;
            f.path = path;
            f.stamp = stamp;
            sc::Budget budget = sc::production_budget(leg.stop); // one for the image's regions together
            // what the locator left out is a gap before any blob is read: the file is partial whatever the blobs hold
            if (located->other_type) // a certificate-table entry that is no PKCS#7 SignedData is not read
                detail::push_unique(f.parsed.gaps, {CoverageState::partial, "format_unsupported"});
            if (located->more) // PKCS#7 entries past the locator's bound are not listed
                detail::push_unique(f.parsed.gaps, {CoverageState::partial, "walk_budget"});
            for (const detail::SignatureRange& range : located->ranges) {
                if (!budget.ok()) // a refusal of the budget is already the file's gap (the parser names it), and no further region is read
                    break;
                if (range.size == 0)
                    continue;
                if (range.size > sc::kMaxObjectBytes) { // never read: the blob is over what one object may be
                    detail::push_unique(f.parsed.gaps, {CoverageState::partial, "over_object_bound"});
                    continue;
                }
                const auto len = static_cast<std::size_t>(range.size);
                // the first read is classified before the second, the second before any compare
                yuzu::shared::SecretBytes first;
                if (!ranges.read_into(range.offset, len, first))
                    return ended_short();
                yuzu::shared::SecretBytes second;
                if (!ranges.read_into(range.offset, len, second))
                    return ended_short();
                if (first != second) // both buffers are in memory: compared as they are
                    return emit_gap(path, {CoverageState::partial, "store_changed_during_read"});
                ParsedFile parsed = root.parse_signature(name, format, first.view(), budget);
                if (budget.stopped() == sc::BudgetStop::stop) // the action's stop cut the decode: as a cut read, the next slice reads the image again
                    return cut(path);
                for (FileObject& o : parsed.objects) {
                    o.offset = range.offset + o.offset.value_or(0); // the blob's place in the file, so two blobs never share one
                    f.parsed.objects.push_back(std::move(o));
                }
                for (SourceStatus& g : parsed.gaps)
                    detail::push_unique(f.parsed.gaps, std::move(g));
            }
            if (f.parsed.objects.empty() && f.parsed.gaps.empty())
                return false; // unsigned, or signed ad hoc: nothing to report
            found = std::move(f);
            return true;
        };
        // The sniff and the read of ONE file. Every buffer a read returns is a SecretBytes, which wipes its whole block
        // when it is destroyed, so no exit after the read returned (a return, a refusal, a throw from the parser)
        // skips the wipe; a read that failed or threw hands back no bytes (fs_read.hpp). True: the walk stops at this file (it yields
        // objects, a gap, or a cut that the next slice reads again).
        const auto process = [&](const std::string& name, const std::string& path, Admit admit,
                                 const DirRule* rule) -> bool {
            // ONE listing of the file's directory: it answers the directory's owner below and the presence of a key file
            // after the parse, so the directory is listed once for both.
            std::optional<fsw::ListResult> dir_listing;
            const auto listed = [&]() -> const fsw::ListResult& {
                if (!dir_listing)
                    dir_listing = leg.fs.list(path.substr(0, path.size() - name.size() - 1), 4096);
                return *dir_listing;
            };
            // ADR-0070 D8: the owner a file's stamp may say besides root: the dedicated root's account, or for a file of a
            // key directory under a general root the owner of its containing directory. An unknown directory owner refuses
            // BEFORE any read, so a key file in a directory whose owner cannot be told is never opened.
            const bool dir_owner = rule != nullptr && rule->dir_owner;
            const bool owner_rule = dir_owner || root.owner.has_value();
            std::optional<std::uint64_t> expected_owner = root.owner;
            if (dir_owner) {
                const fsw::ListResult& dir = listed();
                expected_owner = dir.error ? std::nullopt : dir.owner;
                if (!expected_owner)
                    return emit_gap(path, {CoverageState::partial, "owner_or_link_refused"});
            }
            // The stamp of the read that delivered the bytes must say root (uid 0) or the expected owner, and one link. An
            // absent stamp, owner or link count refuses (an unknown is never an accepted).
            const auto stamp_refused = [&](const std::optional<rd::FileStamp>& stamp) {
                return owner_rule && !(expected_owner && stamp && stamp->owner &&
                                       (*stamp->owner == 0 || *stamp->owner == *expected_owner) && stamp->links &&
                                       *stamp->links == 1);
            };
            BinaryFormat image = BinaryFormat::none; // what the sniff made of the file's magic
            std::optional<rd::FileStamp> image_stamp;
            if (admit == Admit::sniff) {
                rd::ReadResult sniff = rd::read_bounded(
                    [&](std::uint64_t off, std::size_t n) { return leg.read_chunk(path, off, n); }, 0,
                    budget_of(kSniffBytes, kSniffBytes), leg.fs.now, leg.stop);
                if (sniff.stop == rd::ReadStop::failed && stopped_now())
                    return cut(path);
                if (sniff.stop == rd::ReadStop::failed) { // a file that could not be sniffed is a gap, never a clean miss
                    note_unanswered(sniff.status, sniff.cause);
                    if (const auto gap = detail::read_gap(sniff.status, sniff.cause))
                        return emit_gap(path, *gap);
                    return false;
                }
                // stopped before the window was read: the file is neither read nor skipped for good; its own deadline
                // ran out: it is consumed
                if (sniff.stop == rd::ReadStop::stopped)
                    return cut(path);
                if (sniff.stop == rd::ReadStop::budget_time)
                    return emit_gap(path, {CoverageState::partial, "deadline_exceeded"});
                if (stamp_refused(sniff.stamp))
                    return emit_gap(path, {CoverageState::partial, "owner_or_link_refused"});
                image = binary_format_of(sniff.bytes.view());
                if (image != BinaryFormat::none)
                    image_stamp = sniff.stamp;
                else if (!(root.sniff_hit && root.sniff_hit(sniff.bytes.view())))
                    return false;
            }
            if (image != BinaryFormat::none) { // an image is read by range or not at all, never whole
                if (!root.parse_signature)
                    return false;
                if (!image_stamp) // a sniff that saw no file has no size to read ranges against
                    return emit_gap(path, {CoverageState::partial, "unreadable_file"});
                return read_signatures(name, path, image, *image_stamp);
            }
            std::size_t chunk_calls = 0; // chunk calls that delivered bytes: the bytes of one call rest on one handle
            const auto read_whole = [&] {
                return rd::read_bounded(
                    [&](std::uint64_t off, std::size_t n) {
                        rd::Chunk c = leg.read_chunk(path, off, n);
                        if (c.status == rd::ReadStatus::ok && !c.bytes.empty())
                            ++chunk_calls;
                        return c;
                    },
                    0, budget_of(kFileWindowBytes, kFileChunkBytes), leg.fs.now, leg.stop);
            };
            rd::ReadResult read = read_whole();
            Found f;
            f.path = path;
            if (read.stop == rd::ReadStop::stopped || (read.stop == rd::ReadStop::failed && stopped_now())) // what a cut read held is read again, never parsed in part
                return cut(path);
            if (root.verify_multi_chunk && read.stop != rd::ReadStop::failed && chunk_calls > 1) {
                // The first read is classified BEFORE the second: one cut by the clock is that, never a content change
                if (read.stop == rd::ReadStop::budget_time)
                    return emit_gap(path, {CoverageState::partial, "deadline_exceeded"});
                chunk_calls = 0;
                rd::ReadResult again = read_whole();
                // The second read is classified BEFORE its content is compared: one that failed or was cut is that,
                // never a content change. In every case nothing from the file is parsed or emitted.
                if (again.stop == rd::ReadStop::failed && stopped_now())
                    return cut(path);
                if (again.stop == rd::ReadStop::failed && again.status != rd::ReadStatus::changed) {
                    note_unanswered(again.status, again.cause);
                    if (const auto gap = detail::read_gap(again.status, again.cause))
                        return emit_gap(path, *gap);
                    return emit_gap(path, {CoverageState::partial, "store_changed_during_read"}); // gone, or not a file: changed
                }
                if (again.stop == rd::ReadStop::stopped)
                    return cut(path);
                if (again.stop == rd::ReadStop::budget_time)
                    return emit_gap(path, {CoverageState::partial, "deadline_exceeded"});
                if (again.stop != read.stop || again.bytes != read.bytes) // both buffers are in memory: compared as they are
                    return emit_gap(path, {CoverageState::partial, "store_changed_during_read"});
            }
            f.stamp = read.stamp;
            if (read.stop == rd::ReadStop::failed) {
                note_unanswered(read.status, read.cause);
                if (const auto gap = detail::read_gap(read.status, read.cause))
                    f.parsed.gaps.push_back(*gap); // what a failed read left is not parsed
            } else {
                if (stamp_refused(f.stamp)) // the parser is never called: nothing of the file reaches a row
                    return emit_gap(path, {CoverageState::partial, "owner_or_link_refused"});
                if (read.stop != rd::ReadStop::complete) // a file over the window, or out of time: what was read is parsed
                    f.parsed.gaps.push_back({CoverageState::partial, read.stop == rd::ReadStop::budget_bytes ? Reason{"walk_budget"} : Reason{"deadline_exceeded"}});
                sc::Budget budget = sc::production_budget(leg.stop, detail::kdf_left()); // a fresh budget for each file
                const detail::KdfCharge charge(budget);
                ParsedFile parsed = (rule != nullptr && rule->parse ? rule->parse : root.parse)(name, read.bytes.view(), budget);
                // A parser answers deadline_exceeded when the action's stop cut it, in a key derivation, a framing pass or
                // any other decoder spending this budget: budget_reason gives that reason to the stop and the deadline and
                // to nothing else (a cap, the cert9 reader's own time limit included, is resource_exhausted and a
                // derivation over its bound kdf_over_bound, so a file a limit refused is delivered at once, never read
                // again). With tries left nothing of this parse is kept
                // and a later slice reads the file whole; on the last try what the parser decoded ahead of the stop is
                // delivered with its gap, and a parser that needs the whole file to answer (a keyring) delivers none.
                if (std::ranges::any_of(parsed.gaps, [](const SourceStatus& g) { return g.reason == "deadline_exceeded"; }) &&
                    tries_remain()) {
                    retry = true;
                    return true;
                }
                // the gap of the cut (walk_budget or deadline_exceeded) is already in f.parsed.gaps below
                if (read.stop != rd::ReadStop::complete)
                    std::erase_if(parsed.objects, [](const FileObject& o) { return o.needs_whole_file; });
                for (auto& g : f.parsed.gaps)
                    parsed.gaps.push_back(std::move(g));
                f.parsed = std::move(parsed);
                if (std::ranges::any_of(f.parsed.objects, [](const FileObject& o) { return o.over_bound.has_value(); }))
                    f.text = std::move(read.bytes);
            }
            if (f.parsed.objects.empty() && f.parsed.gaps.empty())
                return false; // not a certificate file: nothing to report
            const auto& key_sibling = rule != nullptr && rule->key_sibling ? rule->key_sibling : root.key_sibling;
            if (key_sibling && !f.parsed.objects.empty()) {
                // presence from ONE listing of the directory, never an open of the named file: a listing that failed or
                // was cut says nothing, and the answer stays `unknown` (it is never `none`)
                const std::string sibling = key_sibling(name);
                if (!sibling.empty()) {
                    const fsw::ListResult& listing = listed();
                    if (!listing.error && !listing.truncated &&
                        std::ranges::any_of(listing.entries, [&](const fsw::DirEntry& e) {
                            return e.name == sibling && e.type == fsw::DirEntry::Type::file;
                        }))
                        for (FileObject& o : f.parsed.objects)
                            o.key_association = "present";
                }
            }
            found = std::move(f);
            return true;
        };
        const auto admit_in = [&root](const DirRule* rule, const std::string& name) { // what the rule of a directory makes of a name
            return detail::admit_by(rule, root.admit, name);
        };
        // The guard of a candidate: seven bytes of the SHA-256 of its path, as hex. A position inside a batch names the
        // candidates passed by their count and the last of them by its guard, so a walk that finds another file there
        // knows the directory changed.
        const auto guard_of = [](const std::string& path) {
            const auto h = detail::hash16(path);
            return sc::der::hex(std::span<const unsigned char>(h.data(), kPosGuardHex / 2));
        };
        const auto guard_before = [&](std::size_t index) -> std::string {
            if (index == 0)
                return {};
            return index == resume->passed ? resume->guard : guard_of(last_path);
        };
        // The position of candidate `index` of this walk: where the walk started and the candidates before it.
        const auto at_candidate = [&](std::size_t index) {
            detail::FilePos p{replaced->base()};
            p.passed = index;
            p.guard = guard_before(index);
            return detail::encode_file_pos(p);
        };
        // The window of an object over the object bound that starts at `offset`: decoded from the PEM text it was framed in, or cut
        // from the DER held; nullopt when the text does not read as the body its id was taken from.
        const auto window_of = [](const Found& f, const FileObject& o, std::size_t offset) -> std::optional<yuzu::shared::SecretOctets> {
            if (o.over_bound)
                return sc::decode_pem_window(f.text.view(), o.over_bound->body_from, o.over_bound->body_to, offset, sc::kPieceBytes);
            const auto whole = o.der.view();
            yuzu::shared::SecretOctets window;
            window.assign(whole.subspan(offset, (std::min)(sc::kPieceBytes, whole.size() - offset)));
            return window;
        };
        // Whether a piece at `offset` of the object at `at` is one this file still has: the object is there, is over the object
        // bound and within the ceiling, `offset` is inside it and its opening still reads as the kind it is read as, by the
        // row layer's one ruling. A stamp and a count that match say the file is the one the piece was read from; they say
        // nothing of which object sits at the skip, so the object is judged here and not taken on the position's word.
        const auto piece_belongs = [&](const Found& f, std::size_t at, std::size_t offset) {
            if (at >= f.parsed.objects.size() || !f.stamp)
                return false;
            const FileObject& o = f.parsed.objects[at];
            const std::uint64_t total = o.over_bound ? o.over_bound->octets : o.der.size();
            if (total <= sc::kMaxObjectBytes || total > sc::kMaxPiecedObjectBytes || offset >= total)
                return false;
            const auto head = window_of(f, o, 0);
            return head && sc::oversize_ruling(o.kind, {head->data(), head->size()}, total) == sc::Oversize::pieces;
        };
        // The items and the gaps of one file read to the end. The skip of the position goes to the first file that gives
        // anything: its stamp and its count of objects must be the ones the position was made at, and the object the skip
        // names must be one a piece goes on in (`piece_belongs`), else it is read from its start. An object over the object
        // bound is delivered one piece of it at a time (the position's piece for the object the skip names, and for no
        // other): the piece is an item and ends the chunk, whose end position is the next piece or the next object of the
        // file (`inside_end`).
        const auto deliver = [&](Found& f, std::size_t index) {
            for (auto& g : f.parsed.gaps) { // each gap of a file names the file
                if (g.at.empty())
                    g.at = f.path;
                held_gaps.push_back(std::move(g));
            }
            std::size_t skip = 0;
            std::size_t piece = 0;
            if (std::exchange(first_found, false)) {
                skip = resume->skip;
                piece = resume->piece;
                const auto restart = [&] {
                    file_restarted = true; // the file, or what it gives, changed since a block of it was delivered: from its start
                    file_give_up = Chunk::GiveUp{detail::encode_file_pos({resume->pos, 0, std::nullopt, 0, 0, index + 1, guard_of(f.path)}), f.path};
                    if (piece != 0) // the pieces already delivered are of a file that is not this one: never silent
                        held_gaps.push_back({CoverageState::partial, "changed", f.path});
                    skip = 0;
                    piece = 0;
                };
                if ((skip != 0 || piece != 0) && (!resume->stamp || !f.stamp || *resume->stamp != *f.stamp ||
                                                  resume->count != f.parsed.objects.size()))
                    restart();
                if (replaced->depth()) // the walk restarts and the driver drops the occurrence a piece went on from: from the first piece
                    piece = 0;
                if (piece != 0 && !piece_belongs(f, skip, piece)) // the same stamp and count, another object at the skip
                    restart();
            }
            const std::string guard = guard_before(index);
            const auto position_at = [&](std::size_t k, std::size_t at_piece) {
                detail::FilePos at{resume->pos};
                at.passed = index;
                at.guard = guard;
                if (k != 0 || at_piece != 0) {
                    at.skip = k;
                    at.stamp = f.stamp;
                    at.count = f.parsed.objects.size();
                }
                at.piece = at_piece;
                return detail::encode_file_pos(at);
            };
            for (std::size_t k = skip; k < f.parsed.objects.size(); ++k) {
                FileObject& o = f.parsed.objects[k];
                const std::uint64_t total = o.over_bound ? o.over_bound->octets : o.der.size();
                const bool over = total > sc::kMaxObjectBytes;
                // a piece needs the stamp of the file it was read from to name it; an object over the ceiling is not offered in pieces
                const bool offered = over && total <= sc::kMaxPiecedObjectBytes && f.stamp.has_value();
                const std::size_t offset = std::exchange(piece, 0); // the position's piece is the object at the skip's, never a later one's
                Item item;
                item.id = o.over_bound ? o.over_bound->id : sc::object_id(o.der.view());
                item.kind = o.kind;
                item.der_len = total;
                item.over_object_bound = over; // until the ruling says pieces
                item.piece_offset = offset;
                bool pieces = false;
                if (offered) {
                    auto window = window_of(f, o, offset);
                    if (!window) { // the text does not read as the body its id was taken from
                        held_gaps.push_back({CoverageState::partial, "unreadable_file", f.path});
                        continue;
                    }
                    // ADMISSION: nothing of an object over the bound leaves until its opening reads as the kind it is read as, by the
                    // row layer's one ruling: pieces, the object bound standing for it (an item with no bytes), or a refusal
                    const sc::Oversize ruling =
                        offset == 0 ? sc::oversize_ruling(item.kind, {window->data(), window->size()}, total) : sc::Oversize::pieces;
                    if (ruling == sc::Oversize::refused) {
                        held_gaps.push_back({CoverageState::partial, "unreadable_file", f.path});
                        continue;
                    }
                    pieces = ruling == sc::Oversize::pieces;
                    if (pieces) {
                        item.over_object_bound = false;
                        item.bytes = std::move(*window);
                    }
                } else if (!over) {
                    item.bytes = std::move(o.der);
                }
                held_bytes += item.bytes.size();
                place_occurrence(item.occ, root.kind, root.id, root.store_id, f.path);
                item.occ.user = root.user;
                item.occ.ordinal = k;
                item.occ.offset = o.offset;
                item.occ.discriminator = occurrence_discriminator(o);
                item.occ.props = std::move(o.props);
                item.occ.alias = std::move(o.alias);
                if (f.stamp) {
                    const auto time_prop = [&](const char* key, std::int64_t secs) {
                        const std::string t = sc::der::rfc3339_from_epoch(secs);
                        item.occ.props.push_back({key, sc::FieldType::time, t, t.size(), false});
                    };
                    time_prop("file.modified", f.stamp->mtime_s);
                    time_prop("file.changed", f.stamp->ctime_s);
                    if (f.stamp->birth_s) // only where the OS reported one, never a stand-in
                        time_prop("file.birth", *f.stamp->birth_s);
                }
                for (auto& pr : key_answer(o.key_association)) // a file says nothing about a key unless its container does
                    item.occ.props.push_back(std::move(pr));
                for (const sc::Prop& pr : item.occ.props) // what the batch holds is the bytes and every value, none of them cut to fit
                    held_bytes += pr.value.size();
                item.position_before = position_at(k, offset);
                const std::uint64_t delivered_to = offset + item.bytes.size();
                held_items.push_back(std::move(item));
                if (pieces) { // a piece ends the chunk: the next read goes on from the next piece or the next object
                    walk_ends = true;
                    if (delivered_to < total)
                        inside_end = position_at(k, static_cast<std::size_t>(delivered_to));
                    else if (k + 1 < f.parsed.objects.size())
                        inside_end = position_at(k + 1, 0);
                    break;
                }
            }
        };
        const auto visit = [&](const std::string& dir, const fsw::DirEntry& entry, std::uint64_t) {
            if (entry.type != fsw::DirEntry::Type::file)
                return false;
            const DirRule* rule = root.dir_rule ? root.dir_rule(dir) : nullptr;
            if (rule != nullptr && rule->skip)
                return false;
            const Admit admit = admit_in(rule, entry.name);
            if (admit == Admit::skip)
                return false;
            const std::string path = fsw::walk_detail::join(dir, entry.name);
            const std::size_t index = candidates++;
            walk_ends = walk_ends || candidates >= kBatchCandidates;
            if (index < resume->passed) { // delivered by an earlier read of this batch: not looked at again
                if (index + 1 == resume->passed && guard_of(path) != resume->guard) { // not the file the position passed last
                    end = End::changed;
                    end_index = index;
                    return true;
                }
                last_path = path;
                return false;
            }
            // a path the identity fields of a row cannot hold whole is never read, so no row carries a cut path
            if (path.size() > sc::kMaxIdentityFieldBytes) {
                name_gaps.emplace_back(path, SourceStatus{CoverageState::partial, "name_too_long"});
                last_path = path;
                return false;
            }
            if (admit == Admit::unsupported) { // recognised by name, never read
                name_gaps.emplace_back(path, SourceStatus{CoverageState::partial, "format_unsupported"});
                last_path = path;
                return false;
            }
            // ONE file's failure is that file's gap: a throw from the reader or the parser must not end the slice with
            // the cursor it was given (every retry would fail the same way and spend an approval)
            try {
                process(entry.name, path, admit, rule);
            } catch (...) { // fixed text: what() of a reader or a parser can carry a path or a certificate subject
                spdlog::warn("certificates: a file's read or parse ended with an exception");
                emit_gap(path, {CoverageState::partial, "unreadable_file"});
            }
            const auto stop_at = [&](End how) {
                found.reset();
                end = how;
                end_index = index;
                return true;
            };
            if (retry)
                return stop_at(End::cut);
            if (found && !unanswered_cause.empty()) // nothing of this file is kept: the next read asks for it again
                return stop_at(End::unanswered);
            progressed = true;
            if (!found) { // not a certificate file: nothing to report
                ++read_done;
                last_path = path;
                return false;
            }
            Found f = std::move(*found);
            found.reset();
            // the next read starts with it: its gap goes out with its own objects, and an object over the bound (a piece ends a
            // chunk) is a chunk of its own
            if (!held_items.empty() &&
                (!f.parsed.gaps.empty() || std::ranges::any_of(f.parsed.objects, [](const FileObject& o) {
                     return (o.over_bound ? o.over_bound->octets : o.der.size()) > sc::kMaxObjectBytes;
                 })))
                return stop_at(End::deferred);
            ++read_done;
            deliver(f, index); // its position names the candidate before it by its guard
            last_path = path;
            walk_ends = walk_ends || held_items.size() >= max_items || held_bytes >= max_bytes;
            return true;
        };
        fsw::OrderedResult res;
        bool threw = false;
        try {
            res = fsw::walk_ordered(root.root, resume->pos, limits, leg.fs, leg.fs.now() + kListDeadline, visit,
                                    fsw::kMaxOrderedRetainedBytes, [&] {
                                        if (end != End::natural || walk_ends)
                                            return true;
                                        if (leg.stop && leg.stop())
                                            stop_seen = true;
                                        return stop_seen;
                                    });
        } catch (...) { // a throw outside a listing (the stop hook, an allocation; a listing's own throw is a gap above).
                        // Fixed text: what() can carry a path. It is no verdict on the position, so it spends no try: the
                        // next slice walks from the position this read started from, and what the walk had found is read again
            spdlog::warn("certificates: a walk ended with an exception outside a listing");
            threw = true;
            retry = true;
            uncharged = true;
            charged = false;
        }
        // The position names the candidates an earlier read of the batch passed, the last of them by its guard. A walk that
        // finds another file where the last of them stood, or fewer candidates than were passed, is not walking the
        // directory the batch was read from: the batch starts again at the walk's start, so a file is read twice and never
        // skipped. A walk the stop or a budget ended before it reached them decided nothing and leaves the position as it was.
        // Where a driver that gives a restart up goes on: past the outermost directory of the position a listing found
        // replaced, else past the file whose stamp moved, else past the innermost directory the position entered (the one the
        // batch was read in; the root ends the source)
        const auto give_up_for = [&]() -> Chunk::GiveUp {
            if (replaced->depth())
                return detail::give_up_at(root.root, resume->pos, *replaced->depth());
            if (file_give_up)
                return *file_give_up;
            return detail::give_up_at(root.root, resume->pos, resume->pos.dirs.size());
        };
        if (!threw && (end == End::changed || (candidates < resume->passed && res.stop == fsw::Stop::complete))) {
            chunk.finished = false;
            chunk.restarted = true;
            chunk.give_up = give_up_for();
            chunk.end_position = detail::encode_file_pos({replaced->base()});
            return chunk;
        }
        if (!threw && candidates < resume->passed) {
            chunk.finished = false;
            chunk.interrupted = stop_seen;
            chunk.end_position = detail::encode_file_pos({resume->pos, resume->skip, resume->stamp, resume->count,
                                                          resume->tries, resume->passed, resume->guard, resume->passes});
            return chunk;
        }
        // Nothing of this walk is kept when it threw, or when its first read was cut or not answered: the next slice asks
        // for the same file at the same position. A cut or an unanswered read after other files were read keeps them.
        const bool alone = threw || read_done == 0;
        if (end == End::unanswered && alone) {
            chunk.finished = false;
            chunk.unanswered = std::move(unanswered_cause);
            chunk.end_position = detail::encode_file_pos(
                {resume->pos, resume->skip, resume->stamp, resume->count, resume->tries, resume->passed, resume->guard, resume->passes});
            return chunk;
        }
        chunk.charged = charged;
        if (retry && alone) { // nothing from this walk is kept: the next slice walks to the same file from the same position
            chunk.interrupted = true;
            chunk.finished = false;
            chunk.end_position = detail::encode_file_pos({resume->pos, resume->skip, resume->stamp, resume->count,
                                                          resume->tries + (uncharged ? 0 : 1), resume->passed, resume->guard,
                                                          resume->passes});
            return chunk;
        }
        // A stall: the walk was cut inside a listing before it entered a directory, completed an entry or restarted, so
        // nothing else was read to decide it (OrderedResult.advanced and .restarted only). Each stall at one position
        // is a try; the third gives up what is in the way: the innermost directory of the position is skipped and the
        // walk goes on in its parent, or, with no directory entered, the root's own listing ends the source. A leg that keeps
        // its pass (FileLeg::keeps_pass) read names of the page when the hook was asked twice or more, the first ask being
        // before any name: that stall moved the kept pass on. It spends no try and the position's pass count rises; the
        // kMaxPassSlices-th such slice in a row gives the directory up as `walk_budget`.
        if (read_done == 0 && name_gaps.empty() && res.stop != fsw::Stop::complete && !res.advanced && !res.restarted) {
            chunk.finished = false;
            const bool load_cut = yielded(); // the device's load cut the walk before it moved: no verdict on the position
            const bool pass_moved = leg.keeps_pass && !load_cut && *polls >= 2;
            const bool pass_cap = pass_moved && resume->passes + 1 >= kMaxPassSlices;
            const std::uint32_t tries = resume->tries + (load_cut || pass_moved ? 0 : 1);
            chunk.charged = stop_seen && !load_cut && !pass_moved; // a stall the driver reads again in the same slice is not taken back
            if (!pass_cap && (pass_moved || tries < kMaxReadTries)) { // the driver reads again while the action's budget lasts
                chunk.interrupted = stop_seen || load_cut;
                chunk.end_position = detail::encode_file_pos({res.position, resume->skip, resume->stamp, resume->count, tries,
                                                              resume->passed, resume->guard,
                                                              resume->passes + (pass_moved ? 1u : 0u)});
                return chunk;
            }
            std::string stalled = root.root; // the directory the walk gives up: the root, or the innermost one it was in
            for (const auto& frame : res.position.dirs)
                stalled = fsw::walk_detail::join(std::move(stalled), frame.name);
            chunk.gaps.push_back({CoverageState::partial, pass_cap ? Reason{"walk_budget"} : Reason{"no_progress"}, std::move(stalled)});
            if (res.position.dirs.empty()) {
                chunk.finished = true;
                return chunk;
            }
            fsr::Position parent = res.position; // the walk resumes in the parent, above the directory it gives up
            parent.after = parent.dirs.back().name;
            parent.dirs.pop_back();
            chunk.end_position = detail::encode_file_pos({std::move(parent), 0, std::nullopt, 0, 0});
            return chunk;
        }
        for (const fsw::OrderedGap& g : res.gaps) // one per place: each directory the walk could not list is named
            chunk.gaps.push_back({CoverageState::partial, reason_of(detail::gap_reason(g.cause)), g.path});
        if (res.gaps_dropped != 0)
            detail::push_unique(chunk.gaps, {CoverageState::partial, "walk_budget"});
        if (root.links_are_gaps && res.stats.links_skipped != 0)
            detail::push_unique(chunk.gaps, {CoverageState::partial, "reparse_point_not_read"});
        if (judge_links) { // a link no root of the plan reads past is a gap naming the link; more links than the walk keeps are one more
            static const std::vector<ReadRoot> no_roots;
            for (const fsw::SkippedLink& link : res.links) {
                if (root.judge_key_names) { // only the names this root admits as key files
                    const auto slash = link.path.rfind('/');
                    const std::string dir = slash == 0 ? "/" : link.path.substr(0, slash);
                    const DirRule* rule = root.dir_rule ? root.dir_rule(dir) : nullptr;
                    if ((rule != nullptr && rule->skip) || admit_in(rule, link.path.substr(slash + 1)) == Admit::skip)
                        continue;
                }
                if (auto gap = detail::link_gap(link, root.kind, root.reader, root.read_roots ? *root.read_roots : no_roots))
                    chunk.gaps.push_back(std::move(*gap));
            }
            if (res.links_dropped != 0)
                detail::push_unique(chunk.gaps, {CoverageState::partial, "link_not_followed"});
        }
        for (auto& [path, gap] : name_gaps) { // each names its file
            gap.at = std::move(path);
            chunk.gaps.push_back(std::move(gap));
        }
        chunk.restarted = res.restarted || file_restarted;
        if (chunk.restarted)
            chunk.give_up = give_up_for();
        if (replaced->depth()) { // the positions built before a listing found the replacement name the walk's earlier base
            const fsr::Position base = replaced->base();
            const auto rebase = [&](std::string& position) {
                if (auto at = detail::decode_file_pos(position)) {
                    at->pos = base;
                    position = detail::encode_file_pos(*at);
                }
            };
            for (Item& item : held_items)
                rebase(item.position_before);
            if (!inside_end.empty())
                rebase(inside_end);
        }
        chunk.items = std::move(held_items);
        for (SourceStatus& g : held_gaps)
            chunk.gaps.push_back(std::move(g));
        switch (end) {
        case End::natural:
            if (!inside_end.empty()) { // the read ended inside a file, after a piece of one of its objects
                chunk.end_position = std::move(inside_end);
                chunk.finished = false;
                break;
            }
            chunk.end_position = detail::encode_file_pos({res.position, 0, std::nullopt});
            chunk.finished = res.stop == fsw::Stop::complete;
            chunk.interrupted = !chunk.finished && stop_seen;
            break;
        case End::cut: // the stop cut the read of candidate `end_index`; the files before it are delivered and it is read first by the next read
            chunk.interrupted = true;
            chunk.finished = false;
            chunk.end_position = at_candidate(end_index);
            break;
        case End::unanswered:
            chunk.finished = false;
            chunk.unanswered = std::move(unanswered_cause);
            chunk.end_position = at_candidate(end_index);
            break;
        case End::deferred:
            chunk.finished = false;
            chunk.end_position = at_candidate(end_index);
            break;
        case End::changed: // answered above
            break;
        }
        return chunk;
    };
    return reader;
}

/// The certificate files of a trust directory: PEM `CERTIFICATE`, `TRUSTED CERTIFICATE` (its trust record as
/// `openssl.aux.*` properties) and `X509 CERTIFICATE` blocks, every block of a file, and a file with no PEM
/// marker that frames as one DER certificate. A `.p11-kit` file goes through the p11-kit parser. A block with
/// any other label is counted by scan_pem and never decoded. A DER file is accepted only when its opening walks
/// as a certificate (CertWalk::certificate_shaped), so a DER key, request or CRL is not one. The framing spends
/// `budget` (cert_object.hpp): a refusal delivers the blocks framed before it, with `partial` and the budget's reason.
[[nodiscard]] inline ParsedFile parse_cert_file(const std::string& name, std::string_view bytes, sc::Budget& budget,
                                                bool p11kit_only = false) {
    ParsedFile out;
    const auto as_span = [](std::string_view s) {
        return std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(s.data()), s.size());
    };
    if (name.ends_with(".p11-kit")) {
        auto parsed = yuzu::certificates_p11kit::parse(bytes, budget);
        for (auto& o : parsed.objects) {
            if (o.malformed) {
                detail::push_unique(out.gaps, {CoverageState::partial, "unreadable_file"});
                continue;
            }
            FileObject object;
            assign_der(object, o.der.view());
            object.offset = o.offset;
            object.props = std::move(o.props);
            out.objects.push_back(std::move(object));
        }
        if (parsed.cut)
            detail::push_unique(out.gaps, budget_gap(budget));
        return out;
    }
    if (p11kit_only)
        return out;
    if (bytes.find("-----BEGIN ") != std::string::npos) {
        const sc::PemScan scan = sc::scan_pem(bytes, budget);
        for (const sc::PemBlock& block : scan.blocks) {
            if (block.oversize) { // over the object bound: never held, named by its id and length
                FileObject o;
                o.offset = block.offset;
                o.over_bound = block.oversize;
                out.objects.push_back(std::move(o));
                continue;
            }
            if (!block.der) {
                detail::push_unique(out.gaps, {CoverageState::partial, "unreadable_file"});
                continue;
            }
            FileObject o;
            o.offset = block.offset;
            const auto body_of = as_span(block.der->view());
            if (block.label == "TRUSTED CERTIFICATE") {
                const auto body = body_of;
                const auto len = sc::der_object_length(body);
                if (!len) {
                    detail::push_unique(out.gaps, {CoverageState::partial, "unreadable_file"});
                    continue;
                }
                o.der.assign(body.first(*len));
                o.props = yuzu::cert_x509::decode_trust_aux(body);
            } else {
                o.der.assign(body_of);
            }
            out.objects.push_back(std::move(o));
        }
        if (scan.cut) // the budget refused: the blocks framed before it are delivered, the file is partial
            detail::push_unique(out.gaps, budget_gap(budget));
        return out;
    }
    if (const auto len = sc::der_object_length(as_span(bytes)); len && *len == bytes.size()) {
        const auto walk = sc::walk_certificate(as_span(bytes));
        if (walk.certificate_shaped()) { // a capped or malformed certificate is still one: it decodes as failed
            FileObject o;
            assign_der(o, bytes);
            out.objects.push_back(std::move(o));
        }
    }
    return out;
}

static_assert(kMaxSourceKeyBytes == sc::kMaxCoverageIdBytes, "a source key is as long as the id of its coverage row");

/// What a cursor names a source by, and the order a bound stage reads its sources in: the id, or for an id over
/// kMaxSourceKeyBytes its first bytes, a `~` and 16 hex digits of the id's hash, so two long ids that agree up to the cut
/// stay apart.
[[nodiscard]] inline std::string cursor_key(std::string_view id) {
    if (id.size() <= kMaxSourceKeyBytes)
        return std::string(id);
    const auto h = detail::hash16(id);
    return std::string(id.substr(0, kMaxSourceKeyBytes - 17)) + "~" + sc::der::hex(std::span<const unsigned char>(h.data(), 8));
}

namespace detail {

/// A digest of the keys of the sources before `index` in a plan in key order: the first 8 bytes of the hash of each key
/// and a newline.
[[nodiscard]] inline std::array<unsigned char, 8> done_digest(std::span<const Source> plan, std::size_t index) {
    std::string keys;
    for (std::size_t i = 0; i < index; ++i)
        keys += cursor_key(plan[i].id) + "\n";
    const auto h = hash16(keys);
    std::array<unsigned char, 8> out{};
    std::copy_n(h.begin(), out.size(), out.begin());
    return out;
}

/// Where a resumed cursor continues in a plan in key order.
struct PlanPlace {
    std::size_t index = 0; ///< the plan index the slice continues at
    /// The source the cursor stands in is at `index`. When it is not, the plan lacks it and `index` is the first source
    /// above its key: the slice reports the one that left and reads on from there.
    bool present = false;
    /// The sources before `index` are the ones the cursor was issued over. When they are not, the slice reports the change
    /// once and the cursor it issues carries the digest of the plan as it is.
    bool digest_matches = true;
    /// The plan holds the cursor's key more than once and the digest names none of them: `index` is the first, and every
    /// one is read from its start.
    bool twice = false;
};

/// The one place a cursor is mapped to a plan index. `plan` is in key order (a bound stage's plan always is). A key the
/// plan holds more than once is told apart by the digest, which `stand_in` writes per index: the twin whose digest the
/// cursor carries is the one it stood in.
[[nodiscard]] inline PlanPlace locate(const CursorState& cur, std::span<const Source> plan) {
    std::size_t index = 0;
    while (index < plan.size() && cursor_key(plan[index].id) < cur.key)
        ++index;
    std::size_t end = index;
    while (end < plan.size() && cursor_key(plan[end].id) == cur.key)
        ++end;
    for (std::size_t twin = index; end - index > 1 && twin < end; ++twin)
        if (done_digest(plan, twin) == cur.done_digest)
            return PlanPlace{twin, true, true, false};
    return PlanPlace{index, end > index, done_digest(plan, index) == cur.done_digest, end - index > 1};
}

/// The one place a plan index is written into a cursor: `next` will stand in `plan[index]`, issued over the whole of `plan`.
inline void stand_in(CursorState& next, std::span<const Source> plan, std::size_t index) {
    next.key = cursor_key(plan[index].id);
    next.kind = plan[index].kind;
    next.done_digest = done_digest(plan, index);
    next.plan_digest = done_digest(plan, plan.size());
}

} // namespace detail

// ---- one slice ----

/// The decode of one delivered object under the budget the driver built for it (one budget per object, carrying the
/// action's stop): a decoder spends it and never builds one.
using DecodeFn =
    std::function<sc::ObjectRecord(sc::Kind, std::span<const unsigned char>, std::optional<std::int64_t>, sc::Budget&)>;
using RowWriter = std::function<void(std::string_view)>;

/// One plan of a slice's walk over a sequence of plans. A stage's plan is built only when a slice reaches it.
/// A bound stage's cursor names the source it stands in by its key, and a plan that lacks it is reported and read on from
/// the next key; an unbound stage is read again from its first source whatever the cursor says.
struct Stage {
    std::function<std::vector<Source>()> make_plan;
    bool bound = true;
};

struct SliceEnv {
    const Request* request = nullptr;
    std::function<std::vector<Source>()> make_plan; ///< the one bound stage when `stages` is empty
    yuzu::shared::SecretArray<st::kKeyBytes> key{}; ///< the cursor key, wiped with the env
    std::function<bool()> stop;        ///< empty: never; true ends the slice between two objects (a deadline)
    DecodeFn decode;                   ///< decode_object (certificates_ssh_openpgp.hpp) in production: one decoder per kind
    std::size_t slice_bytes = sc::kSliceBytes;
    std::size_t tail_reserve = sc::kTailReserve;
    std::size_t chunk_items = kChunkItems;
    std::size_t chunk_bytes = kChunkBytes;
    /// The restarts of a file source in a row (the cursor's generation, over slices that each restarted) the governor's rule
    /// (fsr::record_slice) allows before the source gives the place up: the chunk is dropped, the place is `walk_budget` and
    /// the source goes on past it (Chunk::give_up).
    unsigned max_restarts = fsr::GovernorLimits{}.max_restarts;
    std::vector<Stage> stages{}; ///< empty: one bound stage of `make_plan`
    CursorShape cursor{};
    /// The kind column of the trailer: `discover` for discover, scan and walk, `protocols` for protocols.
    std::string_view trailer_kind = "discover";
    /// The unit column of the coverage rows the driver writes for no source of its own (the `plan_changed` row): the unit
    /// the action's own sources count in, `objects` for discover, scan and walk and `rows` for protocols.
    std::string_view row_unit = "objects";
    /// Asked once, after the cursor checks and before any plan is built: a token ends the slice as
    /// `busy|<token>` with the cursor it was given; an empty answer or an empty function runs the slice. The one place a
    /// call is refused for another call or for the device's load (certificates_governor.hpp).
    std::function<std::string_view()> busy_reason{};
    /// Asked when a slice ends having moved nothing past the cursor it was given: a token means the device's load cut it, so
    /// it ends as `busy|<token>` with that cursor, counts no stall and writes no coverage row. Empty: never.
    std::function<std::string_view()> yield_reason{};
    /// Where a slice that ends inside a read keeps the rest of it for the slice that continues it (certificates_carry.hpp).
    /// Null: nothing is kept, and a slice always asks its source. The holder is the caller's and outlives the call.
    CarrySlot* carry = nullptr;
};

/// What one slice of a paged action may spend: the time budget its deadline is taken from, the row bytes of the slice
/// and the part of them kept for the cursor row and the trailer.
struct SliceLimits {
    std::chrono::milliseconds budget;
    std::size_t slice_bytes = sc::kSliceBytes;
    std::size_t tail_reserve = sc::kTailReserve;
};

/// The row bytes of `limits` onto `env`.
inline void apply_limits(SliceEnv& env, const SliceLimits& limits) {
    env.slice_bytes = limits.slice_bytes;
    env.tail_reserve = limits.tail_reserve;
}

struct SliceResult {
    int exit_code = 0; ///< 1 for `invalid`, 0 for every answered slice
    std::string status;
    std::string reason; ///< the trailer's reason: empty for a plain `ok`
    /// A coverage row this slice wrote is a gap, whether or not an earlier slice already counted that source in the
    /// trailer's `gaps`.
    bool slice_gap = false;
    /// The cause of the first read this slice made that did not answer (Chunk::unanswered), empty when every read did.
    std::string unanswered;
    /// The answer carries a cursor, so a later call may continue it.
    bool continues = false;

    /// What the governor counts the slice as: `ok` when no coverage row of it named a gap and every read answered,
    /// `gapped` otherwise. A read that did not answer is no gap yet (the next slice asks it again) but the slice did not
    /// read what it was given, and a content slot a reader holds shows in the count and in the log.
    [[nodiscard]] bool whole() const noexcept { return !slice_gap && unanswered.empty(); }
};

namespace detail {

/// What this slice did for one source: the coverage row it will end with.
struct SourceRun {
    std::string id, kind, unit;
    sc::CoverageTally tally; ///< every status the source met, in first-met order; its state and reasons are the row's
    std::uint64_t objects = 0;
    bool continues = false;
    bool counted_before = false; ///< the cursor says an earlier slice already counted this source, as a gap or as not attempted
    std::size_t gap_rows = 0; ///< the gap rows written for it in this slice
};

/// The answer in flight: the writer, the trailer's query tag and the result the caller gets back.
struct SliceAnswer {
    SliceResult result;
    const RowWriter& write;
    const Request& req;
    std::string_view kind;
    std::string q8;

    SliceAnswer(const SliceEnv& env, const RowWriter& w)
        : write(w), req(*env.request), kind(env.trailer_kind),
          q8(sc::der::hex(std::span<const unsigned char>(env.request->query_hash.data(), 4))) {}

    void trailer(std::string_view status, std::string_view reason, std::uint64_t seq, const sc::TrailerCounts& counts = {}) {
        write(sc::trailer_row(kind, status, reason, seq, q8, req.as_of, counts));
        result.status = std::string(status);
        result.reason = std::string(reason);
    }
    /// The counts a cursor carries: what a busy or failed answer to that cursor says.
    [[nodiscard]] static sc::TrailerCounts carried(const CursorState& cur) {
        return {false, cur.prior_gaps, cur.prior_not_attempted};
    }
    /// Writes the cursor row: the token the answer ends with.
    void cursor(std::string_view token) {
        write(sc::cursor_row(token));
        result.continues = true;
    }
    [[nodiscard]] SliceResult invalid(std::string_view reason) {
        trailer("invalid", reason, 0);
        result.exit_code = 1;
        return result;
    }
};

/// One slice in flight: what it has written, charged and learned so far, and the cursor it will end with.
struct SliceRun {
    const SliceEnv& env;
    const RowWriter& write;
    yuzu::shared::RowByteBudget budget;
    std::vector<SourceRun> runs;
    std::unordered_set<std::string> seen_ids;
    std::uint32_t gaps = 0;          ///< sources that ended with a gap, over the whole call so far
    std::uint32_t not_attempted = 0; ///< sources not attempted, over the whole call so far
    bool slice_gap = false;          ///< a coverage row this slice wrote is a gap
    std::size_t plan_sources = 0;    ///< sources in the plans of the stages this slice built, after the kind filter
    // The cause of the first read of this slice that did not answer, across every source and stage; empty: none.
    std::string unanswered;
    bool read_returned = false; ///< a read of this slice, in some source, has returned
    bool restarted = false;     ///< a read restarted, or the cursor's source was told from its twin by a restart
    bool pending_restarted = false; ///< an object restarted at row 0 because the key the cursor held was not the object's
    bool held_done = false; ///< an object the cursor held ended whole in this slice: what the slice ends holding is another object
    bool ended = false;
    CursorState next; // the state the cursor row will carry when the slice ends inside the plan
    KdfLedger kdf;    // the scan's derivation work: the cursor's count, and what this slice's parses add to it
    std::size_t next_index = 0; ///< the plan index of the source the slice ended in; stand_in writes it into `next`
    bool failed = false;
    std::optional<CarriedChunk> carried; ///< what the cursor's slice kept: the first read of the source the cursor stands in
    std::optional<CarriedChunk> keep;    ///< what this slice keeps, under the token it ends with

    SliceRun(const SliceEnv& e, const RowWriter& w) : env(e), write(w) { budget.max_bytes = e.slice_bytes - e.tail_reserve; }
};

/// Where a source stands inside the slice: the position and the half-written object's group.
struct SourceCursor {
    std::string position;
    std::array<unsigned char, 16> pending{};
    std::uint32_t pending_row = 0;
};

/// Ends the slice inside source `si`: the cursor will name it, `position` and the group `at` holds.
inline void end_in_source(SliceRun& s, SourceRun& run, std::size_t si, std::string position, const SourceCursor& at) {
    s.next_index = si;
    s.next.position = std::move(position);
    s.next.pending_occ = at.pending;
    s.next.pending_row = at.pending_row;
    run.continues = true;
    s.ended = true;
}

/// True when the slice that ends with cursor `next` (in plan index `next_index`) ends in the source the cursor `cur` stood in.
[[nodiscard]] inline bool same_source(const CursorState& next, std::size_t next_index, const CursorState& cur) {
    return cur.key.empty() ? next_index == 0 : next.key == cur.key && next.done_digest == cur.done_digest;
}

/// True when a slice that ends with cursor `next` (in plan index `next_index`) moved nothing past the cursor `cur` it was given:
/// the stage, the source (its key, and the digest of the keys before it), the position, the half-written object and the miss
/// flag are as they were. A first slice, or one resumed between two stages, began at the start of its stage's first source.
/// `restarted`: the slice rewrote the held object from row 0 because its key did not match; the key and row it ends with are
/// then new each time, and only the stage, the source, the position and the miss flag say whether it moved.
[[nodiscard]] inline bool unmoved(const CursorState& next, std::size_t next_index, const CursorState& cur, bool restarted = false) {
    return next.stage == cur.stage && same_source(next, next_index, cur) && next.position == cur.position &&
           (restarted || (next.pending_occ == cur.pending_occ && next.pending_row == cur.pending_row)) && next.missed == cur.missed;
}

/// A busy answer sends the request's own cursor back, so the tail the slice holds for it (the one it was served, or the one
/// it was about to keep) is kept under that token for the call that retries it. Nothing is kept for a call with no cursor.
inline void keep_for_retry(SliceRun& s, const std::string& cursor) {
    if (!s.env.carry || cursor.empty())
        return;
    if (s.keep)
        s.env.carry->keep(carry_key(cursor), std::move(*s.keep));
    else if (s.carried)
        s.env.carry->keep(carry_key(cursor), std::move(*s.carried));
}

/// The request, the key, the cursor and the busy answer, before any plan is built or any source read. Fills `cur`;
/// returns the finished answer when the slice is already answered.
[[nodiscard]] inline std::optional<SliceResult> open_slice(const SliceEnv& env, SliceAnswer& ans, const std::vector<Stage>& stages,
                                                           CursorState& cur) {
    const Request& req = *env.request;
    if (!req.error.empty())
        return ans.invalid(req.error);
    if (!st::key_is_set(env.key.value)) {
        ans.trailer("internal_error", "key_unavailable", 0);
        return ans.result;
    }
    if (!req.cursor.empty()) {
        const auto decoded = decode_cursor(req.cursor, env.key.value, env.cursor);
        if (!decoded || decoded->query != req.query_hash || decoded->stage >= stages.size())
            return ans.invalid("bad_cursor");
        cur = *decoded;
    } else {
        cur.query = req.query_hash;
    }
    // a busy answer builds no plan and reads nothing
    if (env.busy_reason) {
        if (const std::string_view why = env.busy_reason(); !why.empty()) {
            if (!req.cursor.empty())
                ans.cursor(req.cursor);
            ans.trailer("busy", why, cur.sequence, ans.carried(cur));
            return ans.result;
        }
    }
    return std::nullopt;
}

/// Writes the gap row of a status that names a place, when the source has not written its share and the slice has room
/// for it: a row that does not fit is left out (the coverage row's counts are the authority), and no gap row is logged.
inline void write_gap_row(SliceRun& s, SourceRun& run, const SourceStatus& g) {
    if (g.at.empty() || run.gap_rows >= sc::kMaxGapRowsPerSource)
        return;
    const std::string row = sc::gap_row(run.id, g.reason.view(), g.at);
    if (!s.budget.fits(row.size() + 1))
        return;
    s.budget.add(row.size() + 1);
    s.write(row);
    ++run.gap_rows;
}

/// Writes one text item: its row is charged and written like any row, with no decode, no predicate and no look at the stop
/// (the read that returned it already spent its work). A row the slice has no room for ends the slice at the item, which
/// the next slice delivers first; the item's own gap is added to the source only once its row is written.
inline void emit_text(SliceRun& s, SourceRun& run, std::size_t si, Item& item, SourceCursor& at) {
    if (!s.budget.charge(item.row.size() + 1)) {
        end_in_source(s, run, si, item.position_before, at);
        return;
    }
    s.write(item.row);
    ++run.objects;
    if (item.gap) {
        run.tally.add(item.gap->state, item.gap->reason);
        write_gap_row(s, run, *item.gap);
    }
}

/// What a pending row is bound to: the occurrence's id and the digest of the alias and each property (key, type, length,
/// flags, value) that produce its prop and propbytes rows, so a slice that re-reads a changed property never resumes inside
/// the value it wrote the earlier rows from. 16 raw bytes, as the cursor holds them.
[[nodiscard]] inline std::array<unsigned char, 16> pending_key(const std::string& occ_hex, const sc::Occurrence& o) {
    shared::Sha256 h;
    const auto put = [&h](std::string_view field) {
        unsigned char len[8];
        for (int i = 0; i < 8; ++i)
            len[i] = static_cast<unsigned char>(static_cast<std::uint64_t>(field.size()) >> (56 - 8 * i));
        h.update(len, sizeof len);
        h.update(field.data(), field.size());
    };
    put(occ_hex);
    put(o.alias);
    for (const auto& p : o.props) {
        put(p.key);
        put(std::to_string(static_cast<int>(p.type)));
        put(std::to_string(p.len));
        put(std::string{static_cast<char>('0' + p.over_bound), static_cast<char>('0' + p.pieced)});
        put(p.value);
    }
    const auto d = h.raw_digest();
    std::array<unsigned char, 16> out{};
    std::copy_n(d.begin(), out.size(), out.begin());
    return out;
}

/// Decodes, filters and writes one object of a read. Ends the slice (`s.ended`) when the stop cuts the decode or a full
/// slice cuts the object's rows; one object that cannot be decoded or written must not fail every slice that reads it.
/// `owed`: the read that returned the object was itself cut by the stop, so its objects are written whole whatever the
/// stop says now (the read spent its work on them, and a slice that dropped them would read them again, whole, each time).
inline void emit_object(SliceRun& s, SourceRun& run, std::size_t si, Item& item, SourceCursor& at, bool owed = false) {
    const SliceEnv& env = s.env;
    const Request& req = *env.request;
    try {
        if (std::ranges::any_of(item.occ.props, [](const sc::Prop& p) { return p.over_bound && !p.pieced; })) {
            // a property past the occurrence's ceiling is a prop row with no value: the source is partial
            // whichever shell produced it (before any predicate, so a filter never hides it). A property over 64 KiB that
            // was read whole is written as propbytes rows and says nothing
            run.tally.add(CoverageState::partial, "prop_over_bound");
        }
        sc::ObjectRecord rec;
        std::optional<sc::Window> window;
        if (item.over_object_bound) {
            rec.id = item.id;
            rec.kind = item.kind;
            rec.decode = sc::DecodeStatus::skipped;
            rec.notes.push_back("over_object_bound");
            run.tally.add(CoverageState::partial, "over_object_bound");
        } else if (item.pieced()) {
            // A piece of an object over the object bound: not decoded, no predicate and no filter hides it. Its id is the
            // whole object's, its `bytes` the window the item names.
            rec.id = item.id;
            rec.kind = item.kind;
            rec.decode = sc::DecodeStatus::skipped;
            rec.notes.push_back("delivered_in_pieces");
            window = sc::Window{item.piece_offset, item.der_len};
        } else {
            // the object's own budget: the action's stop, the production limits, and nothing else
            sc::Budget decode_budget = sc::production_budget(owed ? sc::Budget::StopFn{} : [&env] { return env.stop && env.stop(); });
            rec = env.decode(item.kind, {item.bytes.data(), item.bytes.size()}, req.as_of, decode_budget);
            if (decode_budget.stopped() == sc::BudgetStop::stop) { // the stop cut the decode: a deadline between two objects
                end_in_source(s, run, si, item.position_before, at);
                return;
            }
            if (!decode_budget.ok()) { // another refusal of the budget: the object is unread, not malformed
                run.tally.add(CoverageState::partial, reason_of(decode_budget.stopped()));
                return;
            }
            if (!rec.walked_as_object) {
                // framed as a certificate by a label or a store, but neither reader reads it as one
                // through its validity period (a PKCS#8 body, a foreign DER): no row of it and none
                // of its bytes leave the device, and the buffer is wiped. The source reports the
                // gap; the position moves on. A malformed certificate is not here: it is kept.
                run.tally.add(CoverageState::partial, "unreadable_file");
                return;
            }
            if (!req.predicates.empty() && !sc::matches_all(req.predicates, rec, {item.bytes.data(), item.bytes.size()}, item.occ))
                return; // examined, not matched: no rows, and the position moves past it
        }
        const std::string occ_hex = sc::occ_id(rec.id, item.occ);
        const auto occ_bytes = pending_key(occ_hex, item.occ);
        const bool resuming = !detail::all_zero(at.pending) && at.pending == occ_bytes;
        if (!resuming && !detail::all_zero(at.pending) && !item.over_object_bound && !(window && item.piece_offset != 0)) {
            // the rows the pending row counted are not these: restart at row 0 (a later piece is refused below, and says it there)
            run.tally.add(CoverageState::partial, "changed");
            s.pending_restarted = true;
        }
        if (window) {
            // ADMISSION. The first piece is written only when the object's opening reads as the kind the source offered; a
            // later piece only when the cursor holds the occurrence the first piece was written for, so the pieces of one
            // object are one object's bytes and a piece without its first is never written.
            if (item.piece_offset == 0 ? sc::oversize_ruling(item.kind, {item.bytes.data(), item.bytes.size()}, item.der_len) !=
                                             sc::Oversize::pieces
                                       : !resuming) {
                run.tally.add(CoverageState::partial, item.piece_offset == 0 ? "unreadable_file" : "changed");
                return;
            }
        }
        const std::size_t first_row = resuming ? at.pending_row : 0;
        // an object seen in this slice writes no identity rows again, and the pieces of an object follow the same rule
        const bool identity = window ? !s.seen_ids.contains(rec.id) : resuming || !s.seen_ids.contains(rec.id);
        std::size_t stopped_at = 0;
        const bool whole = sc::for_each_row(rec, {item.bytes.data(), item.bytes.size()}, item.occ, identity, first_row,
                                            [&](std::size_t index, std::string_view row) {
                                                if (!s.budget.charge(row.size() + 1)) {
                                                    stopped_at = index;
                                                    return false;
                                                }
                                                s.write(row);
                                                return true;
                                            },
                                            window);
        if (!whole) { // the slice is full inside this object's group
            end_in_source(s, run, si, item.position_before, {{}, occ_bytes, static_cast<std::uint32_t>(stopped_at)});
            return;
        }
        if (window && !item.last_piece()) {
            // more pieces follow: the cursor holds this occurrence, at its first row, until the last piece is written
            at.pending = occ_bytes;
            at.pending_row = 0;
            return;
        }
        if (!detail::all_zero(at.pending)) { // resumed or restarted: the object is whole, the held key is spent
            at.pending = {};
            at.pending_row = 0;
            s.held_done = true;
        }
        s.seen_ids.insert(rec.id);
        ++run.objects;
    } catch (...) {
        run.tally.add(CoverageState::partial, "read_failed");
    }
}

/// Reads source `si` from where the cursor says (`resume`, null for a fresh source) until it is done or the slice ends in it.
inline void read_source(SliceRun& s, const Source& src, std::size_t si, const CursorState* resume, SourceRun& run) {
    const SliceEnv& env = s.env;
    const KdfScope kdf_scope(&s.kdf); // every parse of a read below spends the scan's budget, and charges it
    SourceCursor at;
    if (resume) {
        at.position = resume->position;
        at.pending = resume->pending_occ;
        at.pending_row = resume->pending_row;
    }
    // slices in a row moved nothing here, or one object was rewritten from row 0 kMaxSliceStalls times without finishing (a
    // value that changes under the read, whatever the slices in between wrote): the source ends, the cursor moves on
    if (resume && (resume->stalls >= kMaxSliceStalls || resume->restarts >= kMaxSliceStalls)) {
        run.tally.add(CoverageState::partial, "no_progress");
        return;
    }
    // the rest of the read the last slice ended inside of, when it is the one the cursor names
    std::optional<CarriedChunk> carried;
    if (resume && s.carried && !s.carried->items.empty() && s.carried->items.front().position_before == at.position)
        carried = std::exchange(s.carried, std::nullopt);
    bool source_done = false;
    bool first_read = true; // this slice's first read of the source: the one a missed read of the last slice is asked again by
    while (!source_done && !s.ended) {
        if (env.stop && env.stop()) { // between two reads: a deadline ends the slice
            end_in_source(s, run, si, at.position, at);
            s.next.missed = first_read && resume && resume->missed; // no read was made: the retry the cursor owes is still owed
            s.keep = std::exchange(carried, std::nullopt);         // and so is the rest of the read, at the same place
            break;
        }
        const bool replayed = carried.has_value();
        Chunk chunk = replayed ? chunk_from_carry(std::move(*std::exchange(carried, std::nullopt)))
                               : src.read(at.position, env.chunk_items, env.chunk_bytes);
        if (chunk.ok && chunk.changed) { // a changed keyed page is read once more with the same floor
            Chunk again = src.read(at.position, env.chunk_items, env.chunk_bytes);
            const bool still = again.changed;
            chunk = std::move(again);
            if (chunk.ok && still) {
                chunk.changed = false;
                chunk.gaps.push_back({CoverageState::partial, "store_changed_during_read"});
            }
        }
        const bool read_before = std::exchange(s.read_returned, true);
        if (chunk.charged && read_before) { // a cut that is not the slice's first read spends no try: the slice ends where it asked
            end_in_source(s, run, si, at.position, at);
            break;
        }
        if (s.unanswered.empty() && !chunk.unanswered.empty())
            s.unanswered = chunk.unanswered;
        if (!chunk.ok) {
            run.tally.add(chunk.failure.state, chunk.failure.reason);
            break;
        }
        if (!chunk.complete_reason.empty() && run.tally.state() == CoverageState::complete)
            run.tally.add(CoverageState::complete, chunk.complete_reason);
        if (chunk.restarted) {
            s.restarted = true;
            fsr::GovernorLimits limits;
            limits.max_restarts = env.max_restarts;
            // the governor's rule over the cursor's own count: a slice replayed counts once, and a caller whose only memory is
            // the cursor reaches `unstable` all the same
            const bool unstable = fsr::record_slice({}, limits, false, true, s.next.generation).health == fsr::Health::unstable;
            at.pending = {};
            at.pending_row = 0;
            if (unstable && chunk.give_up) { // one restart too many: nothing of this chunk is kept, the place is a gap
                const SourceStatus gap{CoverageState::partial, "walk_budget", chunk.give_up->path};
                run.tally.add(gap.state, gap.reason);
                write_gap_row(s, run, gap);
                s.next.generation = 0;
                if (chunk.give_up->position.empty())
                    source_done = true;
                else
                    at.position = chunk.give_up->position;
                first_read = false;
                continue;
            }
            ++s.next.generation;
        }
        for (const SourceStatus& g : chunk.gaps) {
            run.tally.add(g.state, g.reason);
            if (!replayed) // the row of a gap a carried read met was written with the slice that read it
                write_gap_row(s, run, g);
        }
        run.tally.merge(chunk.tally);
        std::size_t ii = 0;
        for (; ii < chunk.items.size() && !s.ended; ++ii) {
            Item& item = chunk.items[ii];
            if (!item.row.empty())
                emit_text(s, run, si, item, at);
            else if (!chunk.interrupted && env.stop && env.stop()) // a deadline between two objects
                end_in_source(s, run, si, item.position_before, at);
            else
                emit_object(s, run, si, item, at, chunk.interrupted);
        }
        if (s.ended) { // the slice ended at the item before `ii`: the rest of this read is what the next slice starts from
            if (env.carry)
                s.keep = carry_of(chunk, ii - 1);
            break;
        }
        if (!chunk.unanswered.empty()) {
            // A call this read made did not answer: the rows before it are written and the read is asked again at the
            // next slice. When that slice's first read of the source made no progress and did not answer either, the
            // source is `inaccessible` with the cause and the cursor moves one source on.
            if (first_read && resume && resume->missed && chunk.items.empty()) {
                run.tally.add(CoverageState::inaccessible, reason_of(chunk.unanswered));
                source_done = true;
            } else {
                end_in_source(s, run, si, chunk.end_position, at);
                s.next.missed = true;
            }
        } else if (chunk.finished) {
            source_done = true;
        } else if (chunk.interrupted) { // the action's stop cut this read: the next slice starts where it says
            end_in_source(s, run, si, chunk.end_position, at);
        } else if (chunk.items.empty() && chunk.end_position == at.position) {
            run.tally.add(CoverageState::partial, "no_progress"); // a read that gives nothing and moves nowhere
            source_done = true;
        } else {
            at.position = chunk.end_position;
        }
        first_read = false;
    }
    if (!s.ended && run.tally.state() != CoverageState::complete && run.tally.entries().empty())
        run.tally.add(CoverageState::complete, "read_failed");
    if (run.continues && run.tally.state() == CoverageState::complete)
        run.tally.add(CoverageState::continuing, {});
}

/// Counts a source the slice is done with (it finished, or the slice ended inside it): when its state is a gap and no
/// earlier slice counted it, once as not attempted or once as a gap. A slice that ends inside the source tells the cursor
/// whether it has been counted.
inline void count_source(SliceRun& s, const SourceRun& run, std::size_t si) {
    const CoverageState state = run.tally.state();
    const bool gap = sc::is_gap(state);
    if (gap && !run.counted_before)
        ++(state == CoverageState::not_attempted ? s.not_attempted : s.gaps);
    if (gap)
        s.slice_gap = true;
    if (s.ended && s.next_index == si)
        s.next.source_counted = run.counted_before || gap;
}

/// A change of the plan since the cursor was issued ends as one terminal coverage row of its own, partial with
/// `plan_changed`, counted as a gap unless `counted_before` says an earlier slice counted it. `id` and `kind` are the
/// cursor's own source or the synthetic `plan`: echoed into this one row and never read as a source. The row's room is
/// taken before the slice reads, like any source's. Its unit is the action's own (`SliceEnv::row_unit`).
inline void note_plan_change(SliceRun& s, std::string id, std::string kind, bool counted_before) {
    s.budget.add(sc::kCoverageRowBytes, 0);
    SourceRun run;
    run.id = std::move(id);
    run.kind = std::move(kind);
    run.unit = std::string(s.env.row_unit);
    run.counted_before = counted_before;
    run.tally.add(CoverageState::partial, "plan_changed");
    count_source(s, run, 0);
    s.runs.push_back(std::move(run));
}

/// A source id the slice meets twice is one coverage row: the second run folds into the first, and the trailer's counts
/// follow the merged row, so the counts and the rows name the same sources.
inline void fold_run(SliceRun& s, SourceRun& into, SourceRun&& from, std::size_t si) {
    const CoverageState before = into.tally.state();
    if (sc::is_gap(before) && !into.counted_before)
        --(before == CoverageState::not_attempted ? s.not_attempted : s.gaps);
    into.tally.merge(from.tally);
    into.objects += from.objects;
    into.continues = from.continues;
    into.gap_rows = from.gap_rows; // it started at the count of `into`: the cap is the source's, not each run's
    count_source(s, into, si);
}

/// Ends the slice between two stages: the cursor will name stage `sg` and no source it stands in.
inline void park_before_stage(SliceRun& s, std::size_t sg) {
    s.next.stage = static_cast<std::uint8_t>(sg);
    s.next.plan_set = false;
    s.next.key.clear();
    s.next.kind.clear();
    s.next.done_digest = {};
    s.next.plan_digest = {};
    s.next.stalls = 0;
    s.next.restarts = 0;
    s.next.position.clear();
    s.next.pending_occ = {};
    s.next.pending_row = 0;
    s.next.source_counted = false;
    s.next.missed = false;
    s.ended = true;
}

/// Reads the sources of one stage's plan from `first`, until the slice ends. `resumed_stage`: the slice resumes inside this
/// stage at `first`, with the position `cur` holds. A throw out of a source ends the slice as failed.
inline void read_stage_sources(SliceRun& s, const std::vector<Source>& plan, std::size_t first, bool resumed_stage,
                               const CursorState& cur) {
    try {
        for (std::size_t si = first; si < plan.size() && !s.ended; ++si) {
            const Source& src = plan[si];
            const bool resumed = resumed_stage && si == first;
            if (!s.budget.charge(sc::kCoverageRowBytes, 0)) { // cannot reserve the coverage row: end before it
                s.next_index = si;
                s.next.position = resumed ? cur.position : std::string{};
                s.next.source_counted = resumed && cur.source_counted;
                s.next.missed = resumed && cur.missed; // the source was not reached: its owed retry stays owed
                s.ended = true;
                break;
            }
            SourceRun run;
            run.id = src.id;
            run.kind = src.kind;
            run.unit = src.unit;
            run.counted_before = resumed && cur.source_counted;
            const auto same = std::ranges::find(s.runs, run.id, &SourceRun::id);
            if (same != s.runs.end())
                run.gap_rows = same->gap_rows; // a source id the slice meets twice writes at most one cap of gap rows
            read_source(s, src, si, resumed ? &cur : nullptr, run);
            if (same != s.runs.end()) {
                fold_run(s, *same, std::move(run), si);
                continue;
            }
            count_source(s, run, si);
            s.runs.push_back(std::move(run));
        }
    } catch (...) {
        s.failed = true;
    }
}

/// The coverage rows (their room was reserved), the cursor and the trailer.
[[nodiscard]] inline SliceResult finish_slice(SliceRun& s, SliceAnswer& ans, const CursorState& cur) {
    if (s.ended && !s.failed && s.env.yield_reason && unmoved(s.next, s.next_index, cur)) {
        if (const std::string_view why = s.env.yield_reason(); !why.empty()) { // the load cut it: no slice, the cursor goes back
            if (!ans.req.cursor.empty())
                ans.cursor(ans.req.cursor);
            keep_for_retry(s, ans.req.cursor);
            ans.trailer("busy", why, cur.sequence, ans.carried(cur));
            return ans.result;
        }
    }
    ans.result.slice_gap = s.slice_gap;
    ans.result.unanswered = s.unanswered;
    for (const SourceRun& run : s.runs)
        s.write(sc::coverage_row(run.id, run.kind, sc::token(run.tally.state()), run.tally.reasons(), run.objects, run.unit));
    if (s.failed) {
        if (!ans.req.cursor.empty())
            ans.cursor(ans.req.cursor);
        ans.trailer("internal_error", "slice_failed", cur.sequence, ans.carried(cur));
        return ans.result;
    }
    s.next.prior_gaps = s.gaps;
    s.next.prior_not_attempted = s.not_attempted;
    s.next.kdf_spent = static_cast<std::uint32_t>(s.kdf.spent);
    if (s.read_returned && !s.restarted) // a slice that read and restarted nothing ends the run of restarts the cursor counted
        s.next.generation = 0;
    s.next.sequence = cur.sequence + 1;
    if (s.ended) {
        s.next.stalls = unmoved(s.next, s.next_index, cur, s.pending_restarted) ? static_cast<std::uint8_t>(cur.stalls + 1) : 0;
        // the count of restarts of the one held object: it counts while the slice ends holding the object the cursor held (it
        // restarts at the position it held); an object that ended whole, or a slice that ends elsewhere, leaves the next one none.
        // A read that did not answer (the miss flag) does not end the object's count: only the object finishing does
        s.next.restarts = !s.held_done && !detail::all_zero(s.next.pending_occ) && s.next.stage == cur.stage &&
                                  same_source(s.next, s.next_index, cur) && s.next.position == cur.position
                              ? static_cast<std::uint8_t>(cur.restarts + (s.pending_restarted ? 1 : 0))
                              : 0;
        const std::string token = encode_cursor(s.next, s.env.key.value, s.env.cursor);
        if (token.empty()) { // a position too long to seal: refuse rather than loop
            ans.trailer("internal_error", "cursor_unavailable", cur.sequence);
            return ans.result;
        }
        ans.cursor(token);
        if (s.env.carry && s.keep) // the next slice that presents this token is served the rest of the read
            s.env.carry->keep(carry_key(token), std::move(*s.keep));
    }
    // a call that finished at once with no source in its plan read nothing: that is an answer, not an empty success
    const bool no_source = !s.ended && s.plan_sources == 0 && cur.sequence == 0;
    ans.trailer("ok", no_source ? "no_source_here" : "", s.next.sequence, {!s.ended, s.gaps, s.not_attempted});
    return ans.result;
}

} // namespace detail

/// Writes one slice of the answer through `write` (no newline: the caller adds it). Never throws what a
/// source or the decoder throws: an escaping exception ends the slice as `internal_error` after the rows
/// already written, with the cursor it was given.
[[nodiscard]] inline SliceResult run_slice(const SliceEnv& env, const RowWriter& write) {
    detail::SliceAnswer ans(env, write);
    const Request& req = *env.request;
    std::vector<Stage> stages = env.stages;
    if (stages.empty())
        stages.push_back({env.make_plan, true});
    CursorState cur;
    if (auto answered = detail::open_slice(env, ans, stages, cur))
        return *answered;

    // the stages: each one's plan is built when the slice reaches it, then its sources are read
    detail::SliceRun s(env, write);
    if (env.carry && !req.cursor.empty()) // after the busy answer: a busy call leaves what was kept
        s.carried = env.carry->take(carry_key(req.cursor));
    s.gaps = cur.prior_gaps;
    s.not_attempted = cur.prior_not_attempted;
    s.next = cur;
    s.kdf.spent = cur.kdf_spent;
    s.next.missed = false; // a miss is this slice's to set: a source that answered, or one the slice never reached, owes none
    for (std::size_t sg = cur.stage; sg < stages.size() && !s.ended && !s.failed; ++sg) {
        const bool first_stage = sg == cur.stage;
        if (!first_stage && env.stop && env.stop()) { // a slice that ends between two stages leaves a cursor at the next one
            detail::park_before_stage(s, sg);
            break;
        }
        std::vector<Source> plan;
        try {
            plan = stages[sg].make_plan();
        } catch (...) {
            if (first_stage) { // nothing was written: the cursor that was sent is still the one to send
                ans.trailer("internal_error", "plan_failed", cur.sequence);
                return ans.result;
            }
            detail::park_before_stage(s, sg);
            break;
        }
        // taken before the kind filter: a read that did not answer can change any part of the plan
        std::string plan_unanswered;
        if (const auto missed = std::ranges::find_if(plan, [](const Source& x) { return !x.unanswered.empty(); }); missed != plan.end())
            plan_unanswered = missed->unanswered;
        if (!req.source_kinds.empty())
            std::erase_if(plan, [&](const Source& x) { return std::ranges::find(req.source_kinds, x.kind) == req.source_kinds.end(); });
        if (stages[sg].bound) // a bound stage reads its sources in key order, whatever order the shell listed them in
            std::ranges::stable_sort(plan, {}, [](const Source& x) { return cursor_key(x.id); });
        s.plan_sources += plan.size();
        const bool resumed_stage = first_stage && stages[sg].bound && !req.cursor.empty() && cur.plan_set;
        std::size_t first = 0;
        bool resumed_source = false; // the source at `first` is the one the cursor stands in
        if (resumed_stage) {
            const detail::PlanPlace at = detail::locate(cur, plan);
            // a read that did not answer may have dropped any source, a later one included: unless the plan is the list the
            // cursor was issued over, ask again
            if (!plan_unanswered.empty() && detail::done_digest(plan, plan.size()) != cur.plan_digest) {
                ans.cursor(req.cursor);
                detail::keep_for_retry(s, req.cursor);
                ans.trailer("busy", plan_unanswered, cur.sequence, ans.carried(cur)); // nothing was read
                return ans.result;
            }
            first = at.index;
            resumed_source = at.present;
            if (!at.digest_matches)
                detail::note_plan_change(s, "plan", "plan", false);
            if (!at.present)
                detail::note_plan_change(s, cur.key, cur.kind, cur.source_counted);
            if (at.twice) { // which of the two the cursor stood in is not known: both are read from their start
                cur.position.clear();
                cur.pending_occ = {};
                cur.pending_row = 0;
                cur.stalls = 0; // what the stalls and the miss counted was the other source
                cur.restarts = 0;
                cur.missed = false;
                s.next.generation = cur.generation + 1;
                s.restarted = true;
                s.next.pending_occ = {};
                s.next.pending_row = 0;
            }
        }
        s.next.stage = static_cast<std::uint8_t>(sg);
        s.next.plan_set = true;
        if (!resumed_source) {
            s.next_index = 0;
            s.next.position.clear();
            s.next.pending_occ = {};
            s.next.pending_row = 0;
            s.next.source_counted = false;
        }

        detail::read_stage_sources(s, plan, first, resumed_source, cur);
        if (s.ended) // the slice ended inside this plan: the cursor stands in the source it ended in
            detail::stand_in(s.next, plan, s.next_index);
    }
    return detail::finish_slice(s, ans, cur);
}

// ---- the OS shells ----

/// The login keychain of the console user, read through the existing argv hop (macOS only; the plugin builds
/// it from its own console-user resolution and bounded runner).
struct LoginKeychain {
    enum class State { read, no_session, degraded } state = State::degraded;
    std::string user;
    std::string path; ///< the login keychain's path
    std::string pem;  ///< `security find-certificate -a -p` output
};

/// What a shell needs of the plugin.
struct PlatformCtx {
    std::function<bool()> stop; ///< the action's deadline; empty: never
    /// The walk's governor: run before every listing, page and content read of a file leg (a shell builds its leg through
    /// `paced`) and before every read of a source (walk_stages), so a store or keychain read is paced too. Empty: none.
    std::function<void()> pace;
    /// True while the device's load cuts the slice (the governor's yield): a file read it cut spends no try. A shell builds
    /// its file leg through `paced(leg, ctx.pace, ctx.yielding)`. Empty: never.
    std::function<bool()> yielding;
    std::function<LoginKeychain()> login_keychain; ///< macOS only
};

/// The sources of this OS, in plan order. Defined by the one shell compiled for it
/// (certificates_discover_{win,linux,macos}.cpp). Reads only names and listings (bounded), never an object.
[[nodiscard]] std::vector<Source> build_platform_plan(const PlatformCtx& ctx);

} // namespace yuzu::certificates_discover
