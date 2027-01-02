/**
 * test_file_search_ntfs_source.cpp -- one slice over a volume's NTFS file records
 * (agents/plugins/files/src/file_search_ntfs_source.hpp), proven over a fake volume: fake pages, fake
 * names answers and a fake clock. No volume, thread, real clock or sleep.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - resume: a position that moves past an unfinished record, or one that is not later than the last, fails
 *    the budget-cut cases (their union is compared with an uncut run, duplicates included).
 *  - whole or none: counting a cut file's names before the cut (committing them, or ending the slice
 *    without discarding them) fails the budget-cut cases (a name repeats across the two slices).
 *  - names: emitting only the matched leaf fails the alias case; re-asking from the start of a batch, or not
 *    re-asking at all, fails the partial-answer case.
 *  - never by id: passing a recall or offline record to the names read fails that case.
 *  - failures: restarting after an error, joining two serials, reading serial or records of a page that did
 *    not complete, or treating a timeout as the end fails the failure and timeout cases.
 *  - time: a page deadline at or past the slice's remaining time, or a page started with under 2 s left,
 *    fails the deadline case.
 */
#include <catch2/catch_test_macros.hpp>

#include "file_search_ntfs_source.hpp"

#include <file_search_position.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::file_search;
using namespace std::chrono_literals;
namespace win = yuzu::agent::win;
using yuzu::agent::BoundedStatus;
using yuzu::shared::ntfs::UsnRecord;
using Strs = std::vector<std::string>;
using ms = std::chrono::milliseconds;

namespace {

constexpr std::uint32_t kArchive = 0x20;
constexpr std::uint32_t kDirectory = 0x10;
constexpr std::uint32_t kOffline = 0x1000;
constexpr std::uint32_t kRecallOnOpen = 0x00040000;
constexpr std::uint32_t kRecallOnData = 0x00400000;

/// A record whose file reference number carries a sequence number above its record number.
UsnRecord rec(std::uint64_t number, std::u16string name, std::uint32_t attributes = kArchive) {
    UsnRecord r;
    r.frn_lo = (std::uint64_t{7} << 48) | number;
    r.attributes = attributes;
    r.major = 3;
    r.name = std::move(name);
    return r;
}

win::FileNameEntry links(std::vector<std::u16string> paths) {
    win::FileNameEntry e;
    e.paths = std::move(paths);
    return e;
}

/// A fake volume and the slice's boundaries over it. A name ending ".hit" matches; "long" cannot be
/// evaluated. A directory is judged only when `directories` is set.
struct Fake {
    static constexpr std::uint64_t kSerial = 0x342805EA2805ABC4ULL;
    std::map<std::uint64_t, win::UsnEnumPage> pages; // by start FRN; a start with no page answers `end`
    std::map<std::uint64_t, win::FileNameEntry> names_of; // by record number
    yuzu::shared::file_search::Clock::time_point clock{yuzu::shared::file_search::Clock::time_point{} + 1000s};
    ms page_takes{0};
    ms make_takes{0}; // what making one name costs: its hops, an open and two ioctls
    std::function<void(win::UsnEnumPage&)> page_hook;
    std::function<void(win::FileNames&)> names_hook;
    std::function<bool()> full_hook;
    bool directories{false};
    std::size_t room_rows{std::numeric_limits<std::size_t>::max()}; // the byte budget of one slice, in rows
    fsw::WalkLimits limits{};

    // what one slice did
    std::vector<std::pair<std::uint64_t, ms>> page_calls; // start, deadline
    std::vector<std::vector<std::uint64_t>> names_calls;   // record numbers asked
    std::vector<ms> names_deadlines;
    std::vector<ms> sleeps;
    Strs emitted; // dir/leaf of every row
    std::vector<fsw::DirEntry> entries;
    std::vector<std::uint64_t> devs;
    int paces{0};
    int makes{0};    // names whose facts were read
    int discards{0}; // files the slice dropped uncounted

    void page(std::uint64_t start, std::uint64_t next, std::vector<UsnRecord> records) {
        win::UsnEnumPage p;
        p.status = BoundedStatus::Completed;
        p.volume_serial = kSerial;
        p.next_frn = next;
        for (const auto& r : records) // every record resolves to one name in the volume root unless told otherwise
            names_of.try_emplace(r.frn_lo & kNtfsRecordNumberMask, links({u"\\" + r.name}));
        p.records = std::move(records);
        pages[start] = std::move(p);
    }

    NtfsOps ops() {
        NtfsOps o;
        o.page = [this](std::uint64_t start, ms deadline) {
            page_calls.emplace_back(start, deadline);
            clock += page_takes;
            win::UsnEnumPage out;
            const auto it = pages.find(start);
            if (it != pages.end()) {
                out = it->second;
            } else {
                out.status = BoundedStatus::Completed;
                out.volume_serial = kSerial;
                out.end = true;
            }
            if (page_hook)
                page_hook(out);
            return out;
        };
        o.names = [this](const std::vector<win::NtfsFileId>& ids, ms deadline) {
            names_deadlines.push_back(deadline);
            names_calls.emplace_back();
            win::FileNames out;
            out.status = BoundedStatus::Completed;
            out.volume_serial = kSerial;
            for (const auto& id : ids) {
                names_calls.back().push_back(id.lo & kNtfsRecordNumberMask);
                out.entries.push_back(names_of.at(id.lo & kNtfsRecordNumberMask));
            }
            out.processed = static_cast<std::uint32_t>(ids.size());
            if (names_hook)
                names_hook(out);
            return out;
        };
        return o;
    }

    NtfsEnumResult slice(const fsr::Position& resume = {}, const NtfsOps* with = nullptr) {
        page_calls.clear();
        names_calls.clear();
        names_deadlines.clear();
        sleeps.clear();
        emitted.clear();
        entries.clear();
        devs.clear();
        paces = 0;
        makes = 0;
        discards = 0;
        const NtfsOps real = ops();
        std::size_t rows = 0; // counted
        Strs made;            // made, not yet counted
        std::vector<fsw::DirEntry> made_entries;
        std::vector<std::uint64_t> made_devs;
        const NtfsConsider consider = [this](std::string_view name, bool is_dir) {
            if (is_dir && !directories)
                return fsr::Match::no;
            if (name == "long")
                return fsr::Match::not_evaluated;
            return name.ends_with(".hit") ? fsr::Match::yes : fsr::Match::no;
        };
        const auto drop = [&] {
            made.clear();
            made_entries.clear();
            made_devs.clear();
        };
        const NtfsEmit emit{
            [&](const std::string& dir, const fsw::DirEntry& e, std::uint64_t dev) {
                if (rows + made.size() >= room_rows || e.name.starts_with("big")) // `big*`: over any row
                    return Emitted::no_room;
                ++makes;
                clock += make_takes;
                made.push_back(dir + "/" + e.name);
                made_entries.push_back(e);
                made_devs.push_back(dev);
                return Emitted::row;
            },
            [&] {
                const std::size_t n = made.size();
                rows += n;
                emitted.insert(emitted.end(), made.begin(), made.end());
                entries.insert(entries.end(), made_entries.begin(), made_entries.end());
                devs.insert(devs.end(), made_devs.begin(), made_devs.end());
                drop();
                return n;
            },
            [&] {
                ++discards;
                drop();
            }};
        const std::function<bool()> full = [this] { return full_hook && full_hook(); };
        const std::function<void()> pace = [this] { ++paces; };
        const std::function<yuzu::shared::file_search::Clock::time_point()> now = [this] { return clock; };
        const std::function<void(ms)> sleep = [this](ms d) {
            sleeps.push_back(d);
            clock += d;
        };
        return enumerate_ntfs(with ? *with : real, "/C:", resume, limits, clock + 10s, consider, emit, full, pace,
                              now, sleep);
    }

    /// Slices from the start, each from the last one's position, until one completes or ends the source.
    Strs run_to_end(NtfsEnumResult* last = nullptr, std::size_t* slices = nullptr) {
        Strs all;
        fsr::Position at;
        for (std::size_t n = 1; n <= 200; ++n) {
            NtfsEnumResult r = slice(at);
            all.insert(all.end(), emitted.begin(), emitted.end());
            const bool over = r.walk.stop == fsw::Stop::complete || r.end;
            if (!over) {
                REQUIRE(r.walk.advanced);
                REQUIRE(std::is_lt(fsr::walk_order(at, r.walk.position))); // the cursor may only move on
                at = r.walk.position;
                continue;
            }
            if (last)
                *last = std::move(r);
            if (slices)
                *slices = n;
            return all;
        }
        FAIL("the enumeration never ended");
        return all;
    }
};

/// Three pages of record numbers 20..; every second record is a hit.
void three_pages(Fake& f) {
    f.page(0, 100, {rec(20, u"a.hit"), rec(21, u"b.txt"), rec(22, u"c.hit"), rec(23, u"d.txt")});
    f.page(100, 200, {rec(101, u"e.hit"), rec(102, u"f.txt"), rec(103, u"g.hit")});
    f.page(200, 300, {rec(201, u"h.txt"), rec(202, u"i.hit")});
}
const Strs kAllHits{"/C:/a.hit", "/C:/c.hit", "/C:/e.hit", "/C:/g.hit", "/C:/i.hit"};

fsr::Position at_position(std::uint64_t page_start, std::uint64_t last) {
    return {Fake::kSerial, 0, {}, frn_position(page_start, last)};
}

} // namespace

TEST_CASE("file_search ntfs source: three pages to the end emit every match once and complete",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted == kAllHits);
    CHECK(r.walk.stop == fsw::Stop::complete);
    CHECK_FALSE(r.end);
    CHECK(r.walk.advanced);
    CHECK(r.walk.rows == 5);
    CHECK(r.walk.stats.entries == 9);
    CHECK(r.walk.gaps.empty());
    CHECK(r.walk.gaps_dropped == 0);
    CHECK_FALSE(r.walk.restarted);
    // each name keeps the identity the walk would give it: the serial and the whole 64-bit file reference
    CHECK(f.devs == std::vector<std::uint64_t>(5, Fake::kSerial));
    CHECK(f.entries[0].file_id == ((std::uint64_t{7} << 48) | 20));
    CHECK(f.entries[0].leg_hint == (std::uint64_t{kArchive} << 32));
    CHECK(f.entries[0].type == fsw::DirEntry::Type::file);
}

TEST_CASE("file_search ntfs source: resume from a page start and from the middle of a page duplicates and misses nothing",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    // from the start of the second page: only what is on it and after it
    CHECK(f.slice(at_position(100, 0)).walk.stop == fsw::Stop::complete);
    CHECK(f.emitted == Strs{"/C:/e.hit", "/C:/g.hit", "/C:/i.hit"});
    REQUIRE_FALSE(f.page_calls.empty());
    CHECK(f.page_calls.front().first == 100);
    // from the middle of the first page: the page is read again and what it finished is passed over
    CHECK(f.slice(at_position(0, 21)).walk.stop == fsw::Stop::complete);
    CHECK(f.emitted == Strs{"/C:/c.hit", "/C:/e.hit", "/C:/g.hit", "/C:/i.hit"});
    CHECK(f.page_calls.front().first == 0);
    // one row a slice, and one record a slice: every cut resumes to the same answer
    f.limits.max_rows = 1;
    CHECK(f.run_to_end() == kAllHits);
    f.limits = {};
    f.limits.max_entries = 1;
    std::size_t slices = 0;
    CHECK(f.run_to_end(nullptr, &slices) == kAllHits);
    CHECK(slices > 9);
}

TEST_CASE("file_search ntfs source: a start id with a sequence half orders by its record number, in the guard, the read and the position",
          "[file_search][file_search_ntfs]") {
    // the next start ids come back with sequence halves that FALL while their record numbers rise, and so do the
    // records' own
    constexpr auto with_sequence = [](std::uint64_t sequence, std::uint64_t number) { return (sequence << 48) | number; };
    Fake f;
    UsnRecord g = rec(103, u"g.hit");
    g.frn_lo = with_sequence(2, 103);
    f.page(0, with_sequence(9, 100), {rec(20, u"a.hit"), rec(21, u"b.txt")});
    f.page(100, with_sequence(3, 200), {rec(101, u"e.hit"), g});
    f.page(200, with_sequence(1, 300), {rec(201, u"h.txt"), rec(202, u"i.hit")});
    const Strs hits{"/C:/a.hit", "/C:/e.hit", "/C:/g.hit", "/C:/i.hit"};
    NtfsEnumResult r = f.slice();
    CHECK(f.emitted == hits);
    CHECK(r.walk.stop == fsw::Stop::complete);
    CHECK_FALSE(r.end);
    std::vector<std::uint64_t> asked; // every read is made with the sequence-free id
    for (const auto& call : f.page_calls)
        asked.push_back(call.first);
    CHECK(asked == std::vector<std::uint64_t>{0, 100, 200, 300});

    // a cut inside the second page: the position holds the record number, and the resume loses and repeats nothing
    f.limits.max_rows = 2;
    r = f.slice();
    CHECK(f.emitted == Strs{"/C:/a.hit", "/C:/e.hit"});
    CHECK(r.walk.position == at_position(100, 101));
    REQUIRE(parse_frn_position(r.walk.position.after));
    CHECK(parse_frn_position(r.walk.position.after)->first <= kNtfsRecordNumberMask);
    f.limits = {};
    r = f.slice(r.walk.position);
    CHECK(f.emitted == Strs{"/C:/g.hit", "/C:/i.hit"});
    CHECK(r.walk.stop == fsw::Stop::complete);
    // one row a slice: every cut resumes to the same answer, each position strictly later than the last
    f.limits.max_rows = 1;
    CHECK(f.run_to_end() == hits);
}

TEST_CASE("file_search ntfs source: a full row budget stops before the next file and the position names the last finished record",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    f.limits.max_rows = 2;
    NtfsEnumResult r = f.slice();
    CHECK(r.walk.stop == fsw::Stop::section_rows);
    CHECK(f.emitted == Strs{"/C:/a.hit", "/C:/c.hit"});
    CHECK(r.walk.position == at_position(0, 22));
    CHECK(r.walk.advanced);

    // the caller's hook (a byte budget, a cancel, a load yield) ends it the same way
    f.limits = {};
    f.full_hook = [&f] { return f.emitted.size() >= 1; };
    r = f.slice();
    CHECK(r.walk.stop == fsw::Stop::section_rows);
    CHECK(r.walk.position == at_position(0, 20));
    // already full: nothing is read and the resume position comes back as it was
    f.full_hook = [] { return true; };
    r = f.slice(at_position(100, 101));
    CHECK(r.walk.stop == fsw::Stop::section_rows);
    CHECK(r.walk.position == at_position(100, 101));
    CHECK_FALSE(r.walk.advanced);
    CHECK(f.page_calls.empty());
    f.full_hook = nullptr;
    f.limits.max_entries = 0;
    r = f.slice();
    CHECK(r.walk.stop == fsw::Stop::budget_entries);
    CHECK(f.page_calls.empty());
}

TEST_CASE("file_search ntfs source: every name of a matched file is emitted, a name with another leaf included",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"one.hit"), rec(21, u"other.txt")});
    f.names_of[20] = links({u"\\one.hit", u"\\deep\\dir\\two.hit", u"\\deep\\alias.bin"});
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/one.hit", "/C:/deep/dir/two.hit", "/C:/deep/alias.bin"});
    CHECK(r.walk.rows == 3);
    CHECK(f.entries[2].name == "alias.bin");
    CHECK(f.entries[1].file_id == f.entries[2].file_id);
    CHECK(f.names_calls == std::vector<std::vector<std::uint64_t>>{{20}}); // the non-match is never asked
}

TEST_CASE("file_search ntfs source: a matched record that is offline or recall-marked is never opened by id and is counted",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.directories = true;
    f.page(0, 100,
           {rec(20, u"offline.hit", kArchive | kOffline), rec(21, u"onopen.hit", kArchive | kRecallOnOpen),
            rec(22, u"ondata.hit", kArchive | kRecallOnData), rec(23, u"folder.hit", kDirectory | kRecallOnData),
            rec(24, u"plain.hit"), rec(25, u"unmatched.txt", kArchive | kOffline)});
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/plain.hit"});
    CHECK(f.names_calls == std::vector<std::vector<std::uint64_t>>{{24}});
    CHECK(r.walk.gaps_dropped == 4); // one each; a record that does not match is no gap
    CHECK(r.walk.gaps.empty());
    CHECK(r.walk.stop == fsw::Stop::complete);
}

TEST_CASE("file_search ntfs source: a failed id and a cut name list each count one gap, and no match vanishes uncounted",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"gone.hit"), rec(21, u"cut.hit"), rec(22, u"none.hit"), rec(23, u"odd.hit"), rec(24, u"ok.hit")});
    f.names_of[20] = {};
    f.names_of[20].win_error = 87;
    f.names_of[21] = links({u"\\cut.hit"});
    f.names_of[21].truncated = true;
    f.names_of[22] = {};                                                       // answered, with no name
    f.names_of[23] = links({u"\\", u"relative", u"\\bad\xd800\\x.hit"});        // no shape, and not valid UTF-16
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/cut.hit", "/C:/ok.hit"});
    CHECK(r.walk.gaps_dropped == 1 /*gone*/ + 1 /*cut*/ + 1 /*none*/ + 3 /*odd's three names*/);
    CHECK(r.walk.stop == fsw::Stop::complete);
}

TEST_CASE("file_search ntfs source: a name whose leaf or folder a walk would gap is counted and never made, the good name stays",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"a.hit"), rec(21, u"b.hit")});
    f.names_of[20] = links({
        u"\\good.hit",
        u"\\x\\a/b.hit",                               // a slash in the leaf
        u"\\d/e\\f.hit",                               // a slash in a folder
        std::u16string(u"\\x\\n") + char16_t{0} + u"l.hit", // a NUL in the leaf
        std::u16string(u"\\n") + char16_t{0} + u"l\\f.hit", // a NUL in a folder
        u"\\x\\.",                                     // a dot leaf
        u"\\x\\..",                                    // a dot-dot leaf
        u"\\.\\f.hit",                                 // a dot folder
        u"\\..\\f.hit",                                // a dot-dot folder
        u"\\x\\\\f.hit",                               // an empty folder component
        u"\\x\\" + std::u16string(766, u'a'),          // a leaf over the name bound
    });
    f.names_of[21] = links({u"\\y\\ok.hit"});
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/good.hit", "/C:/y/ok.hit"}); // no split path, no altered name
    CHECK(f.discards == 0);
    CHECK(r.walk.gaps_dropped == 10); // one for each bad name, none named: naming one would print the wrong path
    CHECK(r.walk.gaps.empty());
    CHECK(r.walk.stats.entries == 2); // the record finished
    CHECK(r.walk.stop == fsw::Stop::complete);
}

TEST_CASE("file_search ntfs source: a names answer that stops short is asked again from the first unattempted id",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"a.hit"), rec(21, u"b.hit"), rec(22, u"c.hit")});
    f.names_hook = [](win::FileNames& n) {
        n.processed = 1;
        for (std::size_t i = 1; i < n.entries.size(); ++i) {
            n.entries[i] = {};
            n.entries[i].win_error = 1460; // the unattempted code: never read as that id's answer
        }
    };
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/a.hit", "/C:/b.hit", "/C:/c.hit"});
    CHECK(f.names_calls == std::vector<std::vector<std::uint64_t>>{{20, 21, 22}, {21, 22}, {22}});
    CHECK(r.walk.gaps_dropped == 0);

    // an answer that attempted nothing, or more than was asked, is not asked again for ever
    for (const std::uint32_t processed : {0u, 4u}) {
        f.names_hook = [processed](win::FileNames& n) { n.processed = processed; };
        const NtfsEnumResult bad = f.slice();
        CHECK(bad.end == SourceEnd::read_failed);
        CHECK(f.names_calls.size() == 1);
        CHECK(f.emitted.empty());
    }
}

TEST_CASE("file_search ntfs source: more matches than one names read takes are asked in batches",
          "[file_search][file_search_ntfs]") {
    Fake f;
    std::vector<UsnRecord> records;
    for (std::uint64_t n = 0; n < win::kMaxFileNameIds + 3; ++n) {
        const std::string leaf = std::to_string(n) + ".hit";
        records.push_back(rec(100 + n, std::u16string(leaf.begin(), leaf.end())));
    }
    f.page(0, 5000, std::move(records));
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted.size() == win::kMaxFileNameIds + 3);
    REQUIRE(f.names_calls.size() == 2);
    CHECK(f.names_calls[0].size() == win::kMaxFileNameIds);
    CHECK(f.names_calls[1].size() == 3);
    CHECK(r.walk.stop == fsw::Stop::complete);
}

TEST_CASE("file_search ntfs source: an error or a refused buffer ends read_failed with no restart",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    for (const bool parse : {false, true}) {
        f.page_hook = [&f, parse](win::UsnEnumPage& p) {
            if (f.page_calls.back().first != 100)
                return;
            p.records.clear();
            p.next_frn = 0;
            p.volume_serial = 0; // judged before the serial, so this is a failure and not another volume
            p.win_error = parse ? 13u : 5u;
            if (parse)
                p.parse_error = yuzu::shared::ntfs::UsnParseError::malformed;
        };
        const NtfsEnumResult r = f.slice();
        CHECK(r.end == SourceEnd::read_failed);
        CHECK(r.walk.stop != fsw::Stop::complete);
        CHECK(f.emitted == Strs{"/C:/a.hit", "/C:/c.hit"}); // what was found stands
        CHECK(r.walk.position == at_position(100, 0));
        REQUIRE(f.page_calls.size() == 2); // never again, and never from 0
    }
    // a parse error alone is enough, and so is a page that would be asked for ever
    f.page_hook = [](win::UsnEnumPage& p) { p.parse_error = yuzu::shared::ntfs::UsnParseError::truncated; };
    CHECK(f.slice().end == SourceEnd::read_failed);
    f.page_hook = [](win::UsnEnumPage& p) { p.next_frn = 0; };
    CHECK(f.slice().end == SourceEnd::read_failed);
    CHECK(f.page_calls.size() == 1);
    // a names read whose whole call failed carries no serial: a failure, not another volume
    f.page_hook = nullptr;
    f.names_hook = [](win::FileNames& n) {
        n.win_error = 5;
        n.processed = 0;
        n.volume_serial = 0;
    };
    CHECK(f.slice().end == SourceEnd::read_failed);
    f.names_hook = nullptr;

    // records out of record-number order would make a mid-page resume skip names
    Fake unordered;
    unordered.page(0, 100, {rec(30, u"a.hit"), rec(29, u"b.hit")});
    CHECK(unordered.slice().end == SourceEnd::read_failed);
    // and so would the same record number twice in one page
    Fake repeated;
    repeated.page(0, 100, {rec(30, u"a.hit"), rec(30, u"b.hit")});
    CHECK(repeated.slice().end == SourceEnd::read_failed);
    CHECK(repeated.emitted.empty());

    // a position the source did not write, and a volume with no reads bound, read nothing
    fsr::Position walked = at_position(0, 20);
    walked.after = "some-name";
    CHECK(f.slice(walked).end == SourceEnd::read_failed);
    CHECK(f.page_calls.empty());
    fsr::Position inside = at_position(0, 20);
    inside.dirs.push_back({"d", 1, 1});
    CHECK(f.slice(inside).end == SourceEnd::read_failed);
    const NtfsOps unbound;
    CHECK(f.slice({}, &unbound).end == SourceEnd::read_failed);
}

TEST_CASE("file_search ntfs source: another volume serial on a page or a names batch ends volume_changed",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    f.page_hook = [&f](win::UsnEnumPage& p) {
        if (f.page_calls.back().first == 100)
            p.volume_serial = Fake::kSerial + 1;
    };
    NtfsEnumResult r = f.slice();
    CHECK(r.end == SourceEnd::volume_changed);
    CHECK(r.walk.stop != fsw::Stop::complete);
    CHECK(f.emitted == Strs{"/C:/a.hit", "/C:/c.hit"});

    // the position's serial binds a resumed slice from its first page on
    f.page_hook = nullptr;
    fsr::Position other = at_position(100, 0);
    other.root_dev = Fake::kSerial + 1;
    r = f.slice(other);
    CHECK(r.end == SourceEnd::volume_changed);
    CHECK(f.emitted.empty());
    CHECK(f.names_calls.empty());

    // an end page of another volume is no end
    f.page_hook = [](win::UsnEnumPage& p) { p.volume_serial = 9; };
    CHECK(f.slice(at_position(900, 0)).end == SourceEnd::volume_changed);

    f.page_hook = nullptr;
    f.names_hook = [](win::FileNames& n) { n.volume_serial = Fake::kSerial + 1; };
    r = f.slice();
    CHECK(r.end == SourceEnd::volume_changed);
    CHECK(f.emitted.empty()); // no name of the other volume is ever a row
}

TEST_CASE("file_search ntfs source: a volume serial of zero binds like any other, so a later page of another volume ends volume_changed",
          "[file_search][file_search_ntfs]") {
    // No record on either page, so no names batch can end the slice first: only the page serial compare can.
    Fake f;
    f.page(0, 100, {});
    // the first page reports serial 0 (a real value on some volumes), the end page another one
    f.page_hook = [&f](win::UsnEnumPage& p) {
        p.volume_serial = f.page_calls.back().first == 0 ? 0 : 7;
    };
    NtfsEnumResult r = f.slice();
    CHECK(r.end == SourceEnd::volume_changed);
    CHECK(r.walk.stop != fsw::Stop::complete);

    // a resumed slice whose position carries serial 0 stays bound to it
    f.page_hook = [](win::UsnEnumPage& p) { p.volume_serial = 7; };
    fsr::Position zero = at_position(100, 0);
    zero.root_dev = 0;
    r = f.slice(zero);
    CHECK(r.end == SourceEnd::volume_changed);
    CHECK(r.walk.stop != fsw::Stop::complete);
}

TEST_CASE("file_search ntfs source: a read that times out ends the slice where it stands, pending when nothing advanced",
          "[file_search][file_search_ntfs]") {
    for (const BoundedStatus status : {BoundedStatus::TimedOut, BoundedStatus::Rejected}) {
        Fake f;
        three_pages(f);
        std::uint64_t slow_page = 100;
        f.page_hook = [&](win::UsnEnumPage& p) {
            if (f.page_calls.back().first == slow_page) {
                p = {}; // no field of an unanswered read means anything
                p.status = status;
            }
        };
        // a later page: progress is kept and the next slice asks for that page
        NtfsEnumResult r = f.slice();
        CHECK(r.walk.stop == fsw::Stop::budget_time);
        CHECK_FALSE(r.end);
        CHECK_FALSE(r.read_given_up); // a timed-out or refused read is not a busy or abandoned slot
        CHECK(r.walk.advanced);
        CHECK(r.walk.position == at_position(100, 0));
        CHECK(f.page_calls.size() == 2);

        // the first page of a slice: pending, the position unchanged
        r = f.slice(at_position(100, 0));
        CHECK(r.end == SourceEnd::read_pending);
        CHECK_FALSE(r.walk.advanced);
        CHECK(r.walk.position == at_position(100, 0));
        slow_page = 0;
        r = f.slice();
        CHECK(r.end == SourceEnd::read_pending);
        CHECK(r.walk.position == fsr::Position{});
        CHECK(f.page_calls.size() == 1);
        CHECK(f.sleeps.empty());

        // the same for a names read: nothing finished before the first match is pending, something is not
        f.page_hook = nullptr;
        f.names_hook = [status](win::FileNames& n) {
            n = {};
            n.status = status;
        };
        CHECK(f.slice().end == SourceEnd::read_pending);
        f.page(0, 100, {rec(20, u"first.txt"), rec(21, u"a.hit")});
        r = f.slice();
        CHECK_FALSE(r.end);
        CHECK(r.walk.stop == fsw::Stop::budget_time);
        CHECK(r.walk.position == at_position(0, 20)); // up to the first unresolved match
    }
}

TEST_CASE("file_search ntfs source: a busy or abandoned read is asked again after a second while the slice has room",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    f.page_hook = [](win::UsnEnumPage& p) {
        p = {};
        p.status = BoundedStatus::Abandoned;
    };
    NtfsEnumResult r = f.slice();
    CHECK(r.end == SourceEnd::read_pending);
    CHECK(r.read_given_up);
    CHECK(r.walk.stop == fsw::Stop::budget_time);
    CHECK(r.walk.position == fsr::Position{});
    CHECK(f.sleeps == std::vector<ms>(9, kNtfsRetrySleep)); // asked at 10 s of room down to 2 s
    CHECK(f.page_calls.size() == 9);
    CHECK(f.paces == 0);

    // busy twice, then an answer: the slice goes on
    int busy = 2;
    f.page_hook = [&busy](win::UsnEnumPage& p) {
        if (busy-- > 0) {
            p = {};
            p.status = BoundedStatus::Busy;
        }
    };
    r = f.slice();
    CHECK(r.walk.stop == fsw::Stop::complete);
    CHECK_FALSE(r.read_given_up); // the slot came free
    CHECK(f.sleeps.size() == 2);
    CHECK(f.emitted == kAllHits);

    // abandoned after progress: the slice ends at that page with its progress, not pending
    f.page_hook = [&f](win::UsnEnumPage& p) {
        if (f.page_calls.back().first == 100) {
            p = {};
            p.status = BoundedStatus::Abandoned;
        }
    };
    r = f.slice();
    CHECK_FALSE(r.end);
    CHECK(r.read_given_up); // said whether or not the slice advanced
    CHECK(r.walk.position == at_position(100, 0));

    // a busy slot that never comes free is given up on like an abandoned one
    f.page_hook = [](win::UsnEnumPage& p) {
        p = {};
        p.status = BoundedStatus::Busy;
    };
    CHECK(f.slice().read_given_up);

    // the names read is asked again the same way, and pends the same way
    f.page_hook = nullptr;
    f.names_hook = [](win::FileNames& n) {
        n = {};
        n.status = BoundedStatus::Abandoned;
    };
    f.sleeps.resize(2);
    r = f.slice();
    CHECK(r.end == SourceEnd::read_pending);
    CHECK(r.read_given_up);
    CHECK(f.sleeps == std::vector<ms>(10, kNtfsRetrySleep));
}

TEST_CASE("file_search ntfs source: a slice that ends on its time budget with no busy read gave up on none",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    f.page_takes = 9950ms; // no time left for the names read, and no read was busy
    const NtfsEnumResult r = f.slice();
    CHECK(r.walk.stop == fsw::Stop::budget_time);
    CHECK_FALSE(r.read_given_up);
}

TEST_CASE("file_search ntfs source: no page starts with under two seconds left and no deadline passes the room",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    f.page_takes = 3s;
    NtfsEnumResult r = f.slice();
    CHECK(r.walk.stop == fsw::Stop::budget_time);
    CHECK_FALSE(r.end);
    CHECK(f.page_calls == std::vector<std::pair<std::uint64_t, ms>>{{0, 9500ms}, {100, 6500ms}, {200, 3500ms}});
    CHECK(f.emitted == kAllHits);
    CHECK(r.walk.position == at_position(300, 0));
    CHECK(f.names_deadlines == std::vector<ms>{5000ms, 4000ms, 1000ms}); // min(the read's own 5 s, the room)

    f.page_takes = 8001ms; // under two seconds left after the first page
    r = f.slice();
    CHECK(f.page_calls.size() == 1);
    CHECK(r.walk.position == at_position(100, 0));

    f.page_takes = 8000ms; // exactly two: one more page starts
    f.slice();
    CHECK(f.page_calls.size() == 2);

    // a page that leaves no time for the names read ends the slice with nothing advanced
    f.page_takes = 9950ms;
    r = f.slice();
    CHECK(f.names_calls.empty());
    CHECK_FALSE(r.walk.advanced);
    CHECK(r.walk.stop == fsw::Stop::budget_time);

    // the deadline is asked before every record
    f.page_takes = 11s;
    r = f.slice();
    CHECK(f.emitted.empty());
    CHECK_FALSE(r.walk.advanced);
}

TEST_CASE("file_search ntfs source: low record numbers are passed over, an unnameable record is counted",
          "[file_search][file_search_ntfs]") {
    Fake f;
    std::vector<UsnRecord> records{rec(5, u"root.hit"), rec(15, u"meta.hit"), rec(16, u"first.hit")};
    UsnRecord wide = rec(17, u"wide.hit");
    wide.frn_hi = 1;
    records.push_back(wide);
    records.push_back(rec(18, std::u16string(u"lone") + char16_t{0xD800} + u".hit"));
    records.push_back(rec(19, std::u16string(u"low") + char16_t{0xDC00} + u".hit"));
    records.push_back(rec(20, u"a/b.hit"));
    records.push_back(rec(21, u"long")); // the pattern cannot judge it
    records.push_back(rec(22, std::u16string(u"pair") + char16_t{0xD83D} + char16_t{0xDE00} + u".hit"));
    records.push_back(rec(23, u"")); // a record with no name: nothing a position or a row can hold
    f.page(0, 100, records);
    const NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/first.hit", "/C:/pair\xf0\x9f\x98\x80.hit"});
    CHECK(f.names_calls == std::vector<std::vector<std::uint64_t>>{{16, 22}});
    CHECK(r.walk.gaps_dropped == 6);
    CHECK(r.walk.stats.entries == 8); // the two low records are not entries of the search
}

TEST_CASE("file_search ntfs source: a slice that holds rows emits a file whole or not at all, so no name repeats; "
          "one no slice holds names the rest",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"a.hit"), rec(21, u"many.hit"), rec(22, u"z.hit")});
    f.names_of[21] = links({u"\\m1.hit", u"\\m2.hit", u"\\m3.hit"});
    f.room_rows = 3; // the slice's byte budget: three rows
    NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/a.hit"}); // none of the cut file's names
    CHECK(f.discards == 1);
    CHECK(r.walk.stop == fsw::Stop::section_rows);
    CHECK(r.walk.position == at_position(0, 20)); // before the cut file, which was not finished
    CHECK(r.walk.rows == 1);
    CHECK(r.walk.gaps.empty());
    CHECK(r.walk.gaps_dropped == 0);
    // the next slice starts at that file with an empty budget and holds all of it
    r = f.slice(r.walk.position);
    CHECK(f.emitted == Strs{"/C:/m1.hit", "/C:/m2.hit", "/C:/m3.hit"});
    CHECK(f.discards == 1); // z.hit does not fit what is left
    CHECK(r.walk.position == at_position(0, 21));
    // every slice of the search together names each file once, in order
    CHECK(f.run_to_end() == Strs{"/C:/a.hit", "/C:/m1.hit", "/C:/m2.hit", "/C:/m3.hit", "/C:/z.hit"});

    f.room_rows = 2; // no slice holds it: what fits is emitted, the rest are gaps, and the search goes on
    r = f.slice(at_position(0, 20));
    CHECK(f.emitted == Strs{"/C:/m1.hit", "/C:/m2.hit"});
    REQUIRE(r.walk.gaps.size() == 1);
    CHECK(r.walk.gaps[0].path == "/C:/m3.hit");
    CHECK(r.walk.gaps[0].cause == fsr::GapCause::name_too_long);
    CHECK(r.walk.position == at_position(0, 21));
    // the row cap reads the same way
    f.room_rows = std::numeric_limits<std::size_t>::max();
    f.limits.max_rows = 1;
    r = f.slice(at_position(0, 20));
    CHECK(f.emitted == Strs{"/C:/m1.hit"});
    CHECK(r.walk.gaps.size() == 2);
    CHECK(r.walk.position == at_position(0, 21));
}

TEST_CASE("file_search ntfs source: a file with many names is asked of the deadline and the stop hook between its names",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"a.hit"), rec(21, u"many.hit"), rec(22, u"z.hit")});
    f.names_of[21] = links({u"\\m1.hit", u"\\m2.hit", u"\\m3.hit", u"\\m4.hit", u"\\m5.hit"});
    f.make_takes = 4s; // against a slice of 10 s

    // a slice that holds a row: the file is dropped whole once its third name finds no time, and ends the slice
    NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/a.hit"});
    CHECK(f.makes == 3); // a.hit, then m1 and m2 (8 s); m3 finds 12 s gone
    CHECK(f.discards == 1);
    CHECK(r.walk.stop == fsw::Stop::budget_time);
    CHECK(r.walk.position == at_position(0, 20)); // before the cut file: the next slice emits it from its first name
    CHECK(r.walk.gaps.empty());
    CHECK(r.walk.gaps_dropped == 0);

    // a slice that holds none: what was made stands, the rest are named, and the file is finished
    r = f.slice(r.walk.position);
    CHECK(f.emitted == Strs{"/C:/m1.hit", "/C:/m2.hit", "/C:/m3.hit"});
    CHECK(f.makes == 3);
    CHECK(f.discards == 0);
    CHECK(r.walk.stop == fsw::Stop::budget_time);
    REQUIRE(r.walk.gaps.size() == 2);
    CHECK(r.walk.gaps[0].path == "/C:/m4.hit");
    CHECK(r.walk.gaps[1].path == "/C:/m5.hit");
    CHECK(r.walk.gaps[0].cause == fsr::GapCause::slice_cut);
    CHECK(r.walk.gaps[1].cause == fsr::GapCause::slice_cut);
    CHECK(r.walk.position == at_position(0, 21)); // z.hit is for the next slice

    // the same cut by the caller's hook (a stop request, a load yield, a worker given up on)
    f.make_takes = 0s;
    f.full_hook = [&f] { return f.makes >= 2; };
    r = f.slice();
    CHECK(f.emitted == Strs{"/C:/a.hit"});
    CHECK(f.makes == 2); // a.hit and m1: m2 finds the hook set
    CHECK(f.discards == 1);
    CHECK(r.walk.stop == fsw::Stop::section_rows);
    CHECK(r.walk.position == at_position(0, 20));

    // a file that fits is asked nothing more than before: every name of it is made
    f.full_hook = nullptr;
    r = f.slice();
    CHECK(f.makes == 7);
    CHECK(r.walk.stop == fsw::Stop::complete);
}

TEST_CASE("file_search ntfs source: the names a deadline or the stop hook cuts are slice_cut gaps in name order",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(21, u"many.hit")});
    f.names_of[21] = links({u"\\m3.hit", u"\\m2.hit", u"\\m1.hit"});
    const auto gaps = [&] {
        const NtfsEnumResult r = f.slice();
        Strs out;
        for (const auto& g : r.walk.gaps) {
            CHECK(g.cause == fsr::GapCause::slice_cut);
            out.push_back(g.path);
        }
        return out;
    };
    SECTION("the deadline") {
        f.make_takes = 10s; // the first name takes the whole slice
        CHECK(gaps() == Strs{"/C:/m1.hit", "/C:/m2.hit"});
    }
    SECTION("the stop hook") {
        f.full_hook = [&f] { return f.makes >= 1; };
        CHECK(gaps() == Strs{"/C:/m1.hit", "/C:/m2.hit"});
    }
    CHECK(f.emitted == Strs{"/C:/m3.hit"});
}

TEST_CASE("file_search ntfs source: a second cause is still named after the first fills the gap cap",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"full.hit"), rec(21, u"many.hit")});
    std::vector<std::u16string> big; // no name of it fits a row: five past the cap, all name_too_long
    for (std::size_t i = 0; i < fsw::kMaxOrderedGaps + 5; ++i) {
        const std::string name = "\\big" + std::to_string(i) + ".hit";
        big.emplace_back(name.begin(), name.end());
    }
    f.names_of[20] = links(std::move(big));
    f.names_of[21] = links({u"\\m1.hit", u"\\m2.hit", u"\\m3.hit"});
    f.full_hook = [&f] { return f.makes >= 1; }; // the next file's names are cut after its first row
    const NtfsEnumResult r = f.slice();
    REQUIRE(r.walk.gaps.size() == fsw::kMaxOrderedGaps + 1);
    CHECK(r.walk.gaps.back().path == "/C:/m2.hit");
    CHECK(r.walk.gaps.back().cause == fsr::GapCause::slice_cut);
    CHECK(r.walk.gaps_dropped == 5 + 1);
}

TEST_CASE("file_search ntfs source: a file the row cap would cut is dropped whole, with its gaps and counts",
          "[file_search][file_search_ntfs]") {
    Fake f;
    f.page(0, 100, {rec(20, u"a.hit"), rec(21, u"many.hit"), rec(22, u"z.hit")});
    // two names it can hold, then one it cannot, then a bad one: nothing of it is counted by the slice that cuts it
    f.names_of[21] = links({u"\\m1.hit", u"\\m2.hit", u"\\m3.hit", u"no-leading-slash"});
    f.limits.max_rows = 3;
    NtfsEnumResult r = f.slice();
    CHECK(f.emitted == Strs{"/C:/a.hit"});
    CHECK(f.discards == 1);
    CHECK(r.walk.stop == fsw::Stop::section_rows);
    CHECK(r.walk.position == at_position(0, 20));
    CHECK(r.walk.gaps.empty());
    CHECK(r.walk.gaps_dropped == 0);
    CHECK(r.walk.stats.entries == 1);
    // the cap that cut it holds it from an empty slice, and the bad name is counted once, there
    r = f.slice(r.walk.position);
    CHECK(f.emitted == Strs{"/C:/m1.hit", "/C:/m2.hit", "/C:/m3.hit"});
    CHECK(r.walk.gaps_dropped == 1);
    CHECK(f.run_to_end() == Strs{"/C:/a.hit", "/C:/m1.hit", "/C:/m2.hit", "/C:/m3.hit", "/C:/z.hit"});
}

TEST_CASE("file_search ntfs source: the position codec round-trips and orders by bytes as the numbers order",
          "[file_search][file_search_ntfs]") {
    const std::vector<std::pair<std::uint64_t, std::uint64_t>> ascending{
        {0, 0},    {0, 16},        {0, 0xFFFF},   {1, 0},  {9, 9},  {10, 0},
        {937825, 3832064}, {0x00FFFFFFFFFFFFFFULL, 0}, {0x0100000000000000ULL, 0},
        {std::numeric_limits<std::uint64_t>::max(), std::numeric_limits<std::uint64_t>::max()}};
    std::string before;
    for (const auto& [page, last] : ascending) {
        const std::string text = frn_position(page, last);
        CHECK(text.size() == 32);
        CHECK(parse_frn_position(text) == std::pair{page, last});
        CHECK(before < text);
        CHECK(fsr::valid_component(text)); // a Position carries it, so the cursor can spell it
        CHECK(std::is_lt(fsr::walk_order({1, 0, {}, before}, {1, 0, {}, text})));
        before = text;
    }
    CHECK(parse_frn_position("") == std::pair<std::uint64_t, std::uint64_t>{0, 0});
    const std::string good = frn_position(1, 2);
    for (const std::string& bad : {good.substr(1), good + "0", std::string(32, 'F'), std::string(32, 'g'),
                                   "0x" + good.substr(2), "-" + good.substr(1), " " + good.substr(1)})
        CHECK_FALSE(parse_frn_position(bad));
}

TEST_CASE("file_search ntfs source: pace runs after every page and names batch, and a yield ends the slice",
          "[file_search][file_search_ntfs]") {
    Fake f;
    three_pages(f);
    f.slice();
    CHECK(f.paces == static_cast<int>(f.page_calls.size() + f.names_calls.size()));
    CHECK(f.paces == 4 + 3); // the end page included
    // a load check that turns busy inside a pace ends the slice before anything more is read
    f.full_hook = [&f] { return f.paces > 0; };
    const NtfsEnumResult r = f.slice();
    CHECK(r.walk.stop == fsw::Stop::section_rows);
    CHECK(f.page_calls.size() == 1);
    CHECK(f.names_calls.empty());
    CHECK_FALSE(r.walk.advanced);
    CHECK_FALSE(r.end);
}
