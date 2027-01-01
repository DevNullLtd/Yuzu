/**
 * file_search_ntfs_source.hpp -- ONE slice of a whole-volume Windows search over the volume's NTFS file
 * records, as a pure state machine over the two bounded agent-core reads (win_ntfs_enum.hpp), injected, so
 * every rule is unit-tested on every OS with no volume. It opens nothing: the shell binds the reads
 * (os_ntfs_ops) and the driver turns each name into a row through the same code the walk's visitor uses.
 *
 * PER PAGE. The read's status is checked before any other field. An error or a refused buffer is
 * read_failed: the search ends, never restarted from zero and never skipped. Every page and names batch
 * must carry ONE volume serial, the one the position holds (the first page sets it); another is
 * volume_changed. A page gets what is left of the slice less kNtfsPageMargin, never the read's own default
 * deadline, and none starts with under kNtfsMinPageRoom left. A read that answered Busy or Abandoned is
 * asked again after kNtfsRetrySleep while the slice has room; one that timed out or was refused ends the
 * slice where it stands. Either of the two with nothing advanced is read_pending, a stalled attempt.
 *
 * PER RECORD, in the record order of the page, which must rise (a page out of order is read_failed: a resume
 * inside it would skip names). Record numbers below kNtfsFirstUserRecord are NTFS's own and are passed over. A
 * record with a 128-bit id, a name that is not valid UTF-16 or that a Position cannot hold
 * (fsr::valid_component), or a name the pattern cannot judge (a walk names that one as a name_too_long gap;
 * this source has no path to name) is counted in gaps_dropped. `consider` judges kind and pattern on the
 * record's own name. A match marked offline or recall (wr::has_recall) is never opened by id: counted in
 * gaps_dropped. Every other match is resolved by id, in batches, and EVERY name the answer holds is emitted,
 * whatever its leaf. An id that failed, a name that is missing (`truncated`, which includes a link whose own
 * name holds a backslash, or an answer with no name), a name that is not valid UTF-16 and a name with a
 * component fsr::valid_component refuses (empty, `.`, `..`, over the name bound, or holding a slash or NUL: a
 * walk would gap it too) are each counted in gaps_dropped. So a file with another name is found only through a
 * name that matched.
 *
 * BUDGETS are walk_ordered's: entries (records finished here), rows, the byte budget and cancel hook
 * (`stop_requested`, `Emitted::no_room`) and the deadline, asked before every record and between a file's names. A
 * file's names are counted all or none: each is made first (`NtfsEmit::make`, which counts nothing) and they
 * are counted together (`commit`). On a slice that already holds a row, a file whose names do not all fit what
 * is left of the budget or the time is dropped whole (`discard`) and the slice ends before it, at the last
 * finished record, so the next slice emits it from its first name and no name is reported twice. On a slice
 * that holds no row yet, what fits is emitted and the rest are named as gaps, in name order: slice_cut when the
 * deadline or the hook cut them, else name_too_long. A file larger than a whole slice must still move the search on.
 *
 * THE POSITION. No new cursor grammar: Position{root_dev = the volume serial, no dirs, after = the 16 hex
 * digits of the page's start record number (the start FRN without its sequence half) then the 16 of the last
 * finished record number}. Fixed width, so the byte order of `after` is the numeric order and
 * fsr::strictly_advances holds. A slice that finished nothing returns its resume position unchanged. The
 * journal id is not bound.
 *
 * PACING is the caller's: `pace` is called after every page and names batch that answered.
 */
#pragma once

#include "file_search_legs.hpp" // fsw: OrderedResult, DirEntry, WalkLimits
#include "file_search_win_rules.hpp"

#include <binary_header_pe.hpp> // utf16_to_utf8
#include <file_search_governor.hpp> // fsr::Clock
#include <file_search_position.hpp>
#include <file_search_query.hpp>

#include <yuzu/agent/win_ntfs_enum.hpp> // the two reads' result types

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace yuzu::file_search {

/// What a page leaves unused of the slice's remaining time.
inline constexpr std::chrono::milliseconds kNtfsPageMargin{500};
/// No page starts with less of the slice left than this.
inline constexpr std::chrono::milliseconds kNtfsMinPageRoom{2'000};
/// No names read starts with less of the slice left than this.
inline constexpr std::chrono::milliseconds kNtfsMinNamesRoom{100};
/// The wait before a read that found its slot busy or abandoned is asked again.
inline constexpr std::chrono::milliseconds kNtfsRetrySleep{1'000};
/// The record number is the low 48 bits of a file reference number; the high 16 are its sequence number.
inline constexpr std::uint64_t kNtfsRecordNumberMask = 0x0000FFFFFFFFFFFFULL;
/// Record numbers below this are the volume's own metadata files and the root directory.
inline constexpr std::uint64_t kNtfsFirstUserRecord = 16;

/// The two bounded reads, bound to ONE volume by the shell. Both are required.
struct NtfsOps {
    std::function<yuzu::agent::win::UsnEnumPage(std::uint64_t start_frn, std::chrono::milliseconds deadline)> page;
    std::function<yuzu::agent::win::FileNames(const std::vector<yuzu::agent::win::NtfsFileId>& ids,
                                              std::chrono::milliseconds deadline)>
        names;
};

/// What ended a slice beyond a walk's own stop.
enum class SourceEnd { read_pending, read_failed, volume_changed };

struct NtfsEnumResult {
    fsw::OrderedResult walk; // stop is complete only when the enumeration reached its end
    std::optional<SourceEnd> end;
    /// The slice ran out of room while its last read's slot was still busy or abandoned.
    bool read_given_up{false};
};

/// What making one name came to. row: its rows are made. none: it adds no row (a gap, or a cap). no_room: the
/// slice's byte budget cannot take it on top of what is already made, and nothing was made.
enum class Emitted { row, none, no_room };

/// Kind and pattern, judged on a name alone.
using NtfsConsider = std::function<fsr::Match(std::string_view name, bool is_dir)>;

/// The driver's side of a file's names, in two steps so they are counted all or none. `make` builds one name's
/// rows (`dir` is its folder's label, `dir_dev` the volume serial) and counts nothing, neither rows, nor a
/// tally, nor a gap; `commit` counts every name made since the last `commit` or `discard` and returns the rows
/// that added; `discard` drops them uncounted.
struct NtfsEmit {
    std::function<Emitted(const std::string& dir, const fsw::DirEntry& entry, std::uint64_t dir_dev)> make;
    std::function<std::size_t()> commit;
    std::function<void()> discard;
};

// ---- the position ----

[[nodiscard]] inline std::string frn_position(std::uint64_t page_start, std::uint64_t last_record) {
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    for (const std::uint64_t v : {page_start, last_record})
        for (int shift = 60; shift >= 0; shift -= 4)
            out += kDigits[(v >> shift) & 0xF];
    return out;
}

/// {page start FRN, last finished record number} of an `after`: {0, 0} for an empty one, nullopt for
/// anything frn_position does not write.
[[nodiscard]] inline std::optional<std::pair<std::uint64_t, std::uint64_t>> parse_frn_position(std::string_view after) {
    std::pair<std::uint64_t, std::uint64_t> out{0, 0};
    if (after.empty())
        return out;
    if (after.size() != 32 ||
        !std::ranges::all_of(after, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
        return std::nullopt;
    std::from_chars(after.data(), after.data() + 16, out.first, 16); // 16 checked hex digits cannot fail
    std::from_chars(after.data() + 16, after.data() + 32, out.second, 16);
    return out;
}

// ---- names ----

/// The UTF-8 form, or nullopt for text that is not valid UTF-16: an unpaired surrogate is legal in an NTFS
/// name, and its replaced form could equal another file's.
[[nodiscard]] inline std::optional<std::string> utf8_of_valid_utf16(std::u16string_view s) {
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] < 0xD800 || s[i] > 0xDFFF)
            continue;
        if (s[i] > 0xDBFF || i + 1 == s.size() || s[i + 1] < 0xDC00 || s[i + 1] > 0xDFFF)
            return std::nullopt;
        ++i;
    }
    return yuzu::shared::binary_header::utf16_to_utf8(s);
}

/// The label of a volume-relative path the names read answered (`\a\b`) under the volume's label; nullopt
/// when it has not that shape, is not valid UTF-16 or has a component a walk would gap (fsr::valid_component:
/// the rule the record's own name and every walked entry answer to), checked before the separators become `/`.
[[nodiscard]] inline std::optional<std::string> ntfs_path_label(std::string_view mount_point, std::u16string_view path) {
    if (path.size() < 2 || path.front() != u'\\' || path.back() == u'\\')
        return std::nullopt;
    auto text = utf8_of_valid_utf16(path);
    if (!text)
        return std::nullopt;
    for (std::size_t from = 1; from <= text->size();) { // every component, one after the leading separator
        const std::size_t end = (std::min)(text->find('\\', from), text->size());
        if (!fsr::valid_component(std::string_view(*text).substr(from, end - from)))
            return std::nullopt;
        from = end + 1;
    }
    std::ranges::replace(*text, '\\', '/');
    return std::string(mount_point) + *text;
}

// ---- the slice ----

namespace ntfs_source_detail {

namespace win = yuzu::agent::win;
using yuzu::agent::BoundedStatus;

class Slice {
public:
    Slice(const NtfsOps& ops, const std::string& mount_point, const fsw::WalkLimits& limits,
          fsr::Clock::time_point deadline, const NtfsConsider& consider, const NtfsEmit& emit,
          const std::function<bool()>& stop_requested, const std::function<void()>& pace,
          const std::function<fsr::Clock::time_point()>& now,
          const std::function<void(std::chrono::milliseconds)>& sleep)
        : ops_(ops), mount_point_(mount_point), limits_(limits), deadline_(deadline), consider_(consider),
          emit_(emit), stop_requested_(stop_requested), pace_(pace), now_(now), sleep_(sleep) {}

    [[nodiscard]] NtfsEnumResult run(const fsr::Position& resume) {
        fsw::OrderedResult& walk = out_.walk;
        walk.stop = fsw::Stop::budget_time; // never complete until a page says there is no more
        walk.position = resume;
        const auto at = parse_frn_position(resume.after);
        if (!at || !resume.dirs.empty() || !ops_.page || !ops_.names) {
            out_.end = SourceEnd::read_failed;
            return std::move(out_);
        }
        std::tie(page_start_, last_) = *at;
        serial_ = resume.root_dev;
        // an empty body with serial 0 is a slice that read nothing: there is no earlier serial to hold it to
        have_serial_ = !resume.after.empty() || resume.root_dev != 0; // a resumed read already bound a serial, even a zero one
        pages();
        if (moved_)
            walk.position = fsr::Position{serial_, 0, {}, frn_position(page_start_, last_)};
        walk.advanced = moved_ || walk.stop == fsw::Stop::complete;
        return std::move(out_);
    }

private:
    enum class Kind { passed, gap, match };
    struct Item {
        const yuzu::shared::ntfs::UsnRecord* record;
        std::uint64_t number;
        Kind kind;
    };
    /// Why the names of a chunk stop short. `budget`: the slice's own (a cap, or no time left for a read).
    enum class Short { budget, no_answer, failed, changed };

    [[nodiscard]] std::chrono::milliseconds room() const {
        return std::chrono::duration_cast<std::chrono::milliseconds>(deadline_ - now_());
    }

    /// True, with the stop set, once an entry, row or byte budget or the caller's hook ends the slice.
    [[nodiscard]] bool capped() {
        if (out_.walk.stats.entries >= limits_.max_entries)
            out_.walk.stop = fsw::Stop::budget_entries;
        else if (out_.walk.rows >= limits_.max_rows || (stop_requested_ && stop_requested_()))
            out_.walk.stop = fsw::Stop::section_rows;
        else
            return false;
        return true;
    }

    /// True, with the stop set, once the deadline, a budget or the caller's hook ends the slice.
    [[nodiscard]] bool spent() {
        if (now_() >= deadline_) {
            out_.walk.stop = fsw::Stop::budget_time;
            return true;
        }
        return capped();
    }

    /// A read that gave no answer ends the slice here; with nothing advanced the slice is pending.
    void no_answer() {
        out_.walk.stop = fsw::Stop::budget_time;
        if (!moved_)
            out_.end = SourceEnd::read_pending;
    }

    void add_gap(std::string path, fsr::GapCause cause) {
        if (fsr::gap_list_takes(out_.walk.gaps, fsw::kMaxOrderedGaps, cause))
            out_.walk.gaps.push_back({std::move(path), cause});
        else
            ++out_.walk.gaps_dropped;
    }

    void pages() {
        bool waiting = false; // the last read found its slot busy or abandoned
        while (!capped()) {
            const auto left = room();
            if (left < kNtfsMinPageRoom) {
                if (waiting) {
                    out_.read_given_up = true;
                    no_answer();
                } else {
                    out_.walk.stop = fsw::Stop::budget_time;
                }
                return;
            }
            const win::UsnEnumPage page = ops_.page(page_start_, left - kNtfsPageMargin);
            waiting = page.status == BoundedStatus::Busy || page.status == BoundedStatus::Abandoned;
            if (waiting) {
                sleep_(kNtfsRetrySleep);
                continue;
            }
            if (page.status != BoundedStatus::Completed)
                return no_answer();
            pace_();
            if (page.win_error != 0 || page.parse_error) {
                out_.end = SourceEnd::read_failed;
                return;
            }
            if (!have_serial_) { // 0 is a real serial: "bound" is its own fact, not serial_ != 0
                serial_ = page.volume_serial;
                have_serial_ = true;
            }
            if (page.volume_serial != serial_) {
                out_.end = SourceEnd::volume_changed;
                return;
            }
            if (page.end) {
                out_.walk.stop = fsw::Stop::complete;
                return;
            }
            // The start id's record number: its sequence half is no part of an order, so the guard, the
            // position and the next read all hold the 48-bit number, and the order of `after` holds by construction.
            const std::uint64_t next = page.next_frn & kNtfsRecordNumberMask;
            if (next <= page_start_) { // asking again would answer the same page for ever
                out_.end = SourceEnd::read_failed;
                return;
            }
            if (!records(page.records))
                return;
            page_start_ = next;
            last_ = 0;
            moved_ = true;
        }
    }

    /// One page, a chunk of at most kMaxFileNameIds matches at a time. false: the slice ends inside it.
    [[nodiscard]] bool records(const std::vector<yuzu::shared::ntfs::UsnRecord>& all) {
        std::uint64_t highest = 0;
        std::size_t i = 0;
        while (i < all.size()) {
            if (capped())
                return false;
            std::vector<Item> chunk;
            std::vector<win::NtfsFileId> ids;
            for (; i < all.size() && ids.size() < win::kMaxFileNameIds; ++i) {
                const auto& record = all[i];
                const std::uint64_t number = record.frn_lo & kNtfsRecordNumberMask;
                if (number < kNtfsFirstUserRecord)
                    continue;
                if (number <= highest) {
                    out_.end = SourceEnd::read_failed;
                    return false;
                }
                highest = number;
                if (number <= last_)
                    continue; // finished by an earlier slice
                const Kind kind = judge(record);
                if (kind == Kind::match)
                    ids.push_back({record.frn_lo, record.frn_hi});
                chunk.push_back({&record, number, kind});
            }
            std::vector<win::FileNameEntry> names; // the answers for ids[0, names.size())
            const Short stopped = resolve(ids, names);
            if (!finish(chunk, names)) {
                ended_short(stopped);
                return false;
            }
        }
        return true;
    }

    /// Finishes a chunk's records in order. false: a budget, the deadline or a match with no name ends the slice.
    [[nodiscard]] bool finish(const std::vector<Item>& chunk, const std::vector<win::FileNameEntry>& names) {
        std::size_t next_name = 0;
        for (const Item& item : chunk) {
            if (spent())
                return false;
            if (item.kind == Kind::match) {
                if (next_name == names.size() || !file(*item.record, names[next_name++]))
                    return false;
            } else if (item.kind == Kind::gap) {
                ++out_.walk.gaps_dropped;
            }
            ++out_.walk.stats.entries;
            last_ = item.number;
            moved_ = true;
        }
        return true;
    }

    [[nodiscard]] Kind judge(const yuzu::shared::ntfs::UsnRecord& record) const {
        const auto name = utf8_of_valid_utf16(record.name);
        if (record.frn_hi != 0 || !name || !fsr::valid_component(*name))
            return Kind::gap;
        const bool is_dir = (record.attributes & win_rules::cfs::kAttrDirectory) != 0;
        switch (consider_(*name, is_dir)) {
        case fsr::Match::no:
            return Kind::passed;
        case fsr::Match::not_evaluated:
            return Kind::gap;
        case fsr::Match::yes:
            break;
        }
        return win_rules::has_recall(record.attributes) ? Kind::gap : Kind::match;
    }

    /// The names of `ids` into `names`, in order, asking again from the first id an answer left unattempted.
    [[nodiscard]] Short resolve(const std::vector<win::NtfsFileId>& ids, std::vector<win::FileNameEntry>& names) {
        bool waiting = false;
        while (names.size() < ids.size()) {
            if (capped())
                return Short::budget;
            const auto left = room();
            if (left < kNtfsMinNamesRoom) {
                out_.read_given_up = out_.read_given_up || waiting;
                return waiting ? Short::no_answer : Short::budget;
            }
            const std::vector<win::NtfsFileId> batch(ids.begin() + static_cast<std::ptrdiff_t>(names.size()),
                                                     ids.end());
            win::FileNames got = ops_.names(batch, (std::min)(win::kFileNamesDeadline, left));
            waiting = got.status == BoundedStatus::Busy || got.status == BoundedStatus::Abandoned;
            if (waiting) {
                sleep_(kNtfsRetrySleep);
                continue;
            }
            if (got.status != BoundedStatus::Completed)
                return Short::no_answer;
            pace_();
            if (got.win_error != 0)
                return Short::failed; // a whole-call failure carries no serial: judged before it
            if (got.volume_serial != serial_)
                return Short::changed;
            if (got.processed == 0 || got.processed > batch.size() || got.entries.size() < got.processed)
                return Short::failed; // not the answer the read promises: asking again could loop
            for (std::size_t k = 0; k < got.processed; ++k)
                names.push_back(std::move(got.entries[k]));
        }
        return Short::budget; // every id answered: nothing is short
    }

    /// What the names read says of a slice that ended inside its chunk; the stop is already set.
    void ended_short(Short why) {
        if (why == Short::failed)
            out_.end = SourceEnd::read_failed;
        else if (why == Short::changed)
            out_.end = SourceEnd::volume_changed;
        else if (why == Short::no_answer && !moved_)
            out_.end = SourceEnd::read_pending;
    }

    /// Every name of one match, counted all or none. false: the slice already holds a row and the budget, the
    /// deadline or the caller's hook cannot take every name, so none is counted and the slice ends before the file
    /// (the next one emits it whole). Each name after the first is asked of the deadline and the hook again, so
    /// a file with hundreds of links cannot run past the slice.
    [[nodiscard]] bool file(const yuzu::shared::ntfs::UsnRecord& record, const win::FileNameEntry& answer) {
        if (answer.win_error != 0) {
            ++out_.walk.gaps_dropped;
            return true;
        }
        const bool empty_slice = out_.walk.rows == 0; // nothing counted yet: no way to stop before this file
        std::size_t made_rows = 0;
        std::size_t dropped = 0;
        bool full = false;
        bool tried = false;           // a name's facts have been read
        std::vector<std::string> cut; // the names an empty slice could not take
        auto cause = fsr::GapCause::name_too_long;
        for (const std::u16string& path : answer.paths) {
            const auto label = ntfs_path_label(mount_point_, path);
            if (!label) {
                ++dropped;
                continue;
            }
            const auto slash = label->rfind('/');
            fsw::DirEntry entry;
            entry.name = label->substr(slash + 1);
            entry.type = (record.attributes & win_rules::cfs::kAttrDirectory) != 0 ? fsw::DirEntry::Type::dir
                                                                                    : fsw::DirEntry::Type::file;
            entry.file_id = win_rules::stable_id(true, record.frn_lo, record.frn_hi);
            entry.leg_hint = std::uint64_t{record.attributes} << 32; // the Windows leg's: attributes, then tag 0
            if (!full) {
                const bool over = tried && spent(); // the stop is set
                const Emitted made = !over && out_.walk.rows + made_rows < limits_.max_rows
                                         ? emit_.make(label->substr(0, slash), entry, serial_)
                                         : Emitted::no_room;
                tried = true;
                if (made == Emitted::row)
                    ++made_rows;
                if (made != Emitted::no_room)
                    continue;
                if (!empty_slice) {
                    emit_.discard();
                    if (!over)
                        out_.walk.stop = fsw::Stop::section_rows;
                    return false;
                }
                full = true;
                if (over) // the deadline or the caller's hook cut it, not the slice's size
                    cause = fsr::GapCause::slice_cut;
            }
            cut.push_back(*label); // only a slice with no row gets here
        }
        std::sort(cut.begin(), cut.end());
        for (std::string& path : cut)
            add_gap(std::move(path), cause);
        out_.walk.rows += emit_.commit();
        if (answer.truncated || answer.paths.empty())
            ++dropped;
        out_.walk.gaps_dropped += dropped;
        return true;
    }

    const NtfsOps& ops_;
    const std::string& mount_point_;
    const fsw::WalkLimits& limits_;
    fsr::Clock::time_point deadline_;
    const NtfsConsider& consider_;
    const NtfsEmit& emit_;
    const std::function<bool()>& stop_requested_;
    const std::function<void()>& pace_;
    const std::function<fsr::Clock::time_point()>& now_;
    const std::function<void(std::chrono::milliseconds)>& sleep_;

    NtfsEnumResult out_;
    std::uint64_t serial_{0};
    bool have_serial_{false}; // true once a page (or the resume position) bound serial_
    std::uint64_t page_start_{0};
    std::uint64_t last_{0}; // the last finished record number of the page at page_start_
    bool moved_{false};
};

} // namespace ntfs_source_detail

/// One slice from `resume` over the volume `ops` reads, whose label is `mount_point`.
[[nodiscard]] inline NtfsEnumResult
enumerate_ntfs(const NtfsOps& ops, const std::string& mount_point, const fsr::Position& resume,
               const fsw::WalkLimits& limits, fsr::Clock::time_point deadline, const NtfsConsider& consider,
               const NtfsEmit& emit, const std::function<bool()>& stop_requested, const std::function<void()>& pace,
               const std::function<fsr::Clock::time_point()>& now,
               const std::function<void(std::chrono::milliseconds)>& sleep) {
    return ntfs_source_detail::Slice(ops, mount_point, limits, deadline, consider, emit, stop_requested, pace, now, sleep)
        .run(resume);
}

} // namespace yuzu::file_search
