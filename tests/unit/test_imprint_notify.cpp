/**
 * test_imprint_notify.cpp -- imprint_notify.hpp: the stored journal position, the directory a journal
 * record asks to be listed again and how far the position may move. Pure: the records are built here,
 * so no volume, no store and no clock is involved.
 */

#include <catch2/catch_test_macros.hpp>

#include "imprint_notify.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::imprint;
namespace ntfs = yuzu::shared::ntfs;
namespace win = yuzu::agent::win;

namespace {

constexpr std::uint32_t kFile = 0x20;
constexpr std::uint32_t kDir = kNotifyDirectoryAttribute;

ntfs::UsnJournalRecord record(std::uint64_t frn, std::uint64_t parent, std::u16string name,
                              std::uint32_t reason, std::uint32_t attributes = kFile) {
    ntfs::UsnJournalRecord r;
    r.frn_lo = frn;
    r.parent_lo = parent;
    r.name = std::move(name);
    r.reason = reason;
    r.attributes = attributes;
    return r;
}

} // namespace

TEST_CASE("notify: a stored position round-trips and another source or length is lost", "[imprint][notify]") {
    const NotifyPosition at{0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL};
    const std::string blob = encode_notify_position(at);
    REQUIRE(blob.size() == kNotifyPositionBytes);
    CHECK(blob[0] == kNotifySourceNtfsJournal);
    CHECK(static_cast<unsigned char>(blob[1]) == 0x88); // little-endian
    CHECK(decode_notify_position(blob) == at);
    CHECK(decode_notify_position(encode_notify_position({7, 0})) == NotifyPosition{7, 0});

    std::string other_source = blob;
    other_source[0] = 2;
    CHECK_FALSE(decode_notify_position(other_source));
    CHECK_FALSE(decode_notify_position(blob.substr(0, kNotifyPositionBytes - 1)));
    CHECK_FALSE(decode_notify_position(blob + '\0'));
    CHECK_FALSE(decode_notify_position(""));
}

TEST_CASE("notify: a directory from the names read is spelled below the volume root", "[imprint][notify]") {
    CHECK(notify_dir_of(u"\\") == "");
    CHECK(notify_dir_of(u"\\Users\\sam") == "Users/sam");
    CHECK(notify_path_of("", u"a.txt") == "a.txt");
    CHECK(notify_path_of("Users/sam", u"a.txt") == "Users/sam/a.txt");
}

TEST_CASE("notify: a created or renamed-in directory is a subtree scope, all else its parent", "[imprint][notify]") {
    const NotifyScope parent{"p", false};
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonFileCreate, kDir), "p") == NotifyScope{"p/d", true});
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonRenameNewName, kDir), "") == NotifyScope{"d", true});
    CHECK(notify_scope_of(record(2, 1, u"f", ntfs::kUsnReasonFileCreate), "p") == parent);
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonFileDelete, kDir), "p") == parent);
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonFileCreate | ntfs::kUsnReasonFileDelete, kDir), "p") ==
          parent);
    CHECK(notify_scope_of(record(2, 1, u"d", 0x8000 /* BASIC_INFO_CHANGE */, kDir), "p") == parent);
}

namespace {

/// A parent map: each id resolved to a directory, or unresolved where the directory is "?".
std::map<NotifyId, NotifyParent> parents(std::initializer_list<std::pair<std::uint64_t, const char*>> list) {
    std::map<NotifyId, NotifyParent> out;
    for (const auto& [id, dir] : list)
        out[{id, 0}] = std::string_view{dir} == "?" ? NotifyParent{ParentAnswer::unresolved, {}}
                                                    : NotifyParent{ParentAnswer::resolved, dir};
    return out;
}

ntfs::UsnJournalRecord at(std::uint64_t usn, ntfs::UsnJournalRecord r) {
    r.usn = usn;
    return r;
}

const auto kKeep = [](const std::string&) { return false; };

win::FileNameEntry entry(std::uint32_t code, std::vector<std::u16string> paths, bool truncated = false) {
    win::FileNameEntry e;
    e.win_error = code;
    e.paths = std::move(paths);
    e.truncated = truncated;
    return e;
}

} // namespace

TEST_CASE("notify: an entry at or past processed is not attempted", "[imprint][notify]") {
    // 1460 and 234 are the codes an unattempted entry carries: neither is read as a failure.
    for (const std::uint32_t code : {1460u, 234u}) {
        const NotifyParent p = notify_parent(entry(code, {}), 2, 2, 0);
        CHECK(p.answer == ParentAnswer::not_attempted);
    }
    // Even a resolved-looking entry past processed is not attempted.
    CHECK(notify_parent(entry(0, {u"\\a"}), 3, 3, 0).answer == ParentAnswer::not_attempted);
}

TEST_CASE("notify: an attempted entry resolves only with one whole path and no code", "[imprint][notify]") {
    const NotifyParent ok = notify_parent(entry(0, {u"\\a\\b"}), 0, 1, 0);
    CHECK(ok.answer == ParentAnswer::resolved);
    CHECK(ok.dir == "a/b");
    for (const auto& e : {entry(0, {u"\\a"}, true), entry(0, {}), entry(0, {u"\\a", u"\\b"}), entry(5, {}),
                          entry(87, {}), entry(13, {u"\\a"})}) {
        INFO("code " << e.win_error << " paths " << e.paths.size());
        CHECK(notify_parent(e, 0, 1, 0).answer == ParentAnswer::unresolved);
    }
    // A whole call that failed: every id is unresolved, processed 0 included.
    CHECK(notify_parent(entry(87, {}), 0, 0, 87).answer == ParentAnswer::unresolved);
}

TEST_CASE("notify: a names answer from another volume than the first is a gap", "[imprint][notify]") {
    const std::vector<win::NtfsFileId> first{{1, 0}, {2, 0}};
    win::FileNames one;
    one.volume_serial = 77;
    one.processed = 1;
    one.entries = {entry(0, {u"\\a"}), entry(1460, {})};
    NotifyNames names;
    REQUIRE(names.add(first, one));
    CHECK(names.parents.at({1, 0}).dir == "a");
    CHECK(names.parents.at({2, 0}).answer == ParentAnswer::not_attempted);

    win::FileNames failed; // a whole-call failure carries no serial and joins
    failed.win_error = 5;
    failed.entries = {entry(5, {})};
    CHECK(names.add({{2, 0}}, failed));
    CHECK(names.parents.at({2, 0}).answer == ParentAnswer::unresolved);

    win::FileNames other = one;
    other.volume_serial = 78;
    CHECK_FALSE(names.add(first, other));
}

TEST_CASE("notify: a mixed answer advances only to the first undisposed record", "[imprint][notify]") {
    const std::vector<ntfs::UsnJournalRecord> batch{
        at(100, record(11, 1, u"a", ntfs::kUsnReasonFileCreate)), at(200, record(12, 2, u"b", ntfs::kUsnReasonClose | 2)),
        at(300, record(13, 3, u"c", 2)), at(400, record(14, 4, u"d", 2))};
    const auto d = dispose_notify(batch, 900, parents({{1, "p1"}, {2, "p2"}, {3, "?"}, {4, "p4"}}), kKeep);
    CHECK(d.advance_to == 300);
    CHECK_FALSE(d.stalled);
    CHECK(d.scopes == std::vector<NotifyScope>{{"p1", false}, {"p2", false}});
}

TEST_CASE("notify: a deleted parent covers its children from its own later delete record", "[imprint][notify]") {
    // Directory 5 under the resolved root 1 is gone; its child's record came first.
    const std::vector<ntfs::UsnJournalRecord> batch{
        at(100, record(9, 5, u"f", ntfs::kUsnReasonFileDelete)),
        at(200, record(5, 1, u"gone", ntfs::kUsnReasonFileDelete, kDir))};
    const auto d = dispose_notify(batch, 900, parents({{1, ""}, {5, "?"}}), kKeep);
    CHECK(d.advance_to == 900);
    CHECK(d.scopes == std::vector<NotifyScope>{{"", false}});
}

TEST_CASE("notify: a tree two levels deep is covered up to the surviving ancestor", "[imprint][notify]") {
    const std::vector<ntfs::UsnJournalRecord> batch{
        at(100, record(9, 7, u"f", ntfs::kUsnReasonFileDelete)),
        at(200, record(7, 5, u"b", ntfs::kUsnReasonFileDelete, kDir)),
        at(300, record(5, 2, u"a", ntfs::kUsnReasonFileDelete, kDir))};
    const auto d = dispose_notify(batch, 900, parents({{2, "keep"}, {5, "?"}, {7, "?"}}), kKeep);
    CHECK(d.advance_to == 900);
    CHECK(d.scopes == std::vector<NotifyScope>{{"keep", false}});
}

TEST_CASE("notify: a delete record before the child, or an undisposed one, covers nothing", "[imprint][notify]") {
    const std::vector<ntfs::UsnJournalRecord> early{
        at(100, record(5, 1, u"gone", ntfs::kUsnReasonFileDelete, kDir)),
        at(200, record(9, 5, u"f", 2))};
    const auto a = dispose_notify(early, 900, parents({{1, ""}, {5, "?"}}), kKeep);
    CHECK(a.advance_to == 200);

    const std::vector<ntfs::UsnJournalRecord> open{
        at(100, record(9, 5, u"f", ntfs::kUsnReasonFileDelete)),
        at(200, record(5, 3, u"gone", ntfs::kUsnReasonFileDelete, kDir))};
    const auto b = dispose_notify(open, 900, parents({{5, "?"}}), kKeep); // 3 was not asked: undisposed
    CHECK(b.advance_to == 100);
    CHECK(b.stalled);
    CHECK(b.scopes.empty());
}

TEST_CASE("notify: a covered record passed by the position lists what its later delete names", "[imprint][notify]") {
    // The records of 9 and of 7 are covered by deletes that lie past the first undisposed one.
    const std::vector<ntfs::UsnJournalRecord> batch{
        at(100, record(9, 7, u"f", ntfs::kUsnReasonFileDelete)),
        at(150, record(7, 5, u"b", ntfs::kUsnReasonFileDelete, kDir)),
        at(200, record(8, 3, u"g", 2)), // 3 was not asked
        at(300, record(5, 2, u"a", ntfs::kUsnReasonFileDelete, kDir))};
    const auto d = dispose_notify(batch, 900, parents({{2, "keep"}, {5, "?"}, {7, "?"}}), kKeep);
    CHECK(d.advance_to == 200);
    CHECK(d.scopes == std::vector<NotifyScope>{{"keep", false}});
}

TEST_CASE("notify: a first record that is undisposed is a stalled batch", "[imprint][notify]") {
    const std::vector<ntfs::UsnJournalRecord> batch{at(100, record(9, 5, u"f", 2)),
                                                    at(200, record(8, 1, u"g", 2))};
    const auto d = dispose_notify(batch, 900, parents({{1, ""}}), kKeep);
    CHECK(d.stalled);
    CHECK(d.advance_to == 100);
    CHECK(d.scopes.empty());
}

TEST_CASE("notify: excluded and own-store names and extended attribute writes give no scope", "[imprint][notify]") {
    const auto excluded = [](const std::string& path) { return path.starts_with("data/") || path == "secret"; };
    const std::vector<ntfs::UsnJournalRecord> batch{
        at(100, record(11, 2, u"imprint.db", 2)), at(200, record(12, 1, u"secret", ntfs::kUsnReasonFileCreate, kDir)),
        at(300, record(13, 3, u"f", ntfs::kUsnReasonEaChange | ntfs::kUsnReasonClose))};
    // The last record's parent is not in the map: an attribute write needs no lookup.
    const auto d = dispose_notify(batch, 900, parents({{1, ""}, {2, "data"}}), excluded);
    CHECK(d.scopes.empty());
    CHECK(d.advance_to == 900);
    CHECK_FALSE(d.stalled);
}

TEST_CASE("notify: a directory listed both ways is listed once, as a subtree", "[imprint][notify]") {
    const std::vector<ntfs::UsnJournalRecord> batch{
        at(100, record(9, 1, u"f", 2)), at(200, record(10, 1, u"g", 2)),
        at(300, record(5, 2, u"new", ntfs::kUsnReasonFileCreate, kDir)),
        at(400, record(11, 5, u"h", 2))};
    const auto d = dispose_notify(batch, 900, parents({{1, "x"}, {2, ""}, {5, "new"}}), kKeep);
    CHECK(d.scopes == std::vector<NotifyScope>{{"new", true}, {"x", false}});
}

TEST_CASE("notify: nothing under a directory listed with its subtree is listed again", "[imprint][notify]") {
    const std::vector<ntfs::UsnJournalRecord> batch{
        at(100, record(5, 2, u"new", ntfs::kUsnReasonFileCreate, kDir)), at(200, record(11, 6, u"h", 2)),
        at(300, record(12, 7, u"i", 2))};
    const auto d = dispose_notify(batch, 900, parents({{2, ""}, {6, "new/a/b"}, {7, "newer"}}), kKeep);
    CHECK(d.scopes == std::vector<NotifyScope>{{"new", true}, {"newer", false}});
}


// ---- the reads -----------------------------------------------------------------------------------

namespace {

constexpr auto kDone = yuzu::agent::BoundedStatus::Completed;

win::UsnJournalPosition queried(win::UsnJournalEnd end = win::UsnJournalEnd::ok) {
    win::UsnJournalPosition at;
    at.status = kDone;
    at.end = end;
    at.journal_id = 7;
    at.next_usn = 500;
    return at;
}

win::UsnJournalBatch journal(std::vector<ntfs::UsnJournalRecord> records, bool more = false) {
    win::UsnJournalBatch batch;
    batch.status = kDone;
    batch.end = win::UsnJournalEnd::ok;
    batch.next_usn = 900;
    batch.more = more;
    batch.records = std::move(records);
    return batch;
}

/// Every id resolved to "\d<id>" on volume 1, `reach` ids a call.
struct Names {
    std::size_t reach = win::kMaxFileNameIds;
    std::uint64_t serial = 1;
    std::vector<std::size_t>* calls = nullptr;
    win::FileNames operator()(const std::vector<win::NtfsFileId>& ids) const {
        if (calls)
            calls->push_back(ids.size());
        win::FileNames out;
        out.status = kDone;
        out.volume_serial = serial;
        out.processed = static_cast<std::uint32_t>(std::min(reach, ids.size()));
        for (std::size_t i = 0; i < ids.size(); ++i) {
            win::FileNameEntry entry;
            if (i < out.processed) {
                const std::string name = "\\d" + std::to_string(ids[i].lo);
                entry.paths.emplace_back(name.begin(), name.end());
            } else {
                entry.win_error = 1460;
            }
            out.entries.push_back(std::move(entry));
        }
        return out;
    }
};

ntfs::UsnJournalRecord at_usn(std::uint64_t usn, std::uint64_t parent) {
    auto r = record(usn, parent, u"f", ntfs::kUsnReasonFileCreate);
    r.usn = usn;
    return r;
}

const std::string kHeld = encode_notify_position({7, 100});
constexpr auto kNever = [](std::string_view) { return false; };
constexpr auto kInTime = [] { return false; };

NotifyBatch read_with(const win::UsnJournalBatch& batch, const Names& names, bool out_of_time = false) {
    return notify_read_of(
        kHeld, [&](std::uint64_t, std::uint64_t) { return batch; }, names, kNever,
        [out_of_time] { return out_of_time; });
}

} // namespace

TEST_CASE("notify: a capture answers a position, unavailable with its cause, or unanswered", "[imprint][notify]") {
    const auto ok = notify_capture_of(queried());
    CHECK(ok.kind == NotifyCapture::Kind::captured);
    CHECK(decode_notify_position(ok.position) == NotifyPosition{7, 500});
    const auto none = notify_capture_of(queried(win::UsnJournalEnd::not_active));
    CHECK(none.kind == NotifyCapture::Kind::unavailable);
    CHECK(none.cause == "not_active");
    CHECK(none.position.empty());
    CHECK(notify_capture_of(queried(win::UsnJournalEnd::access_denied)).cause == "access_denied");
    CHECK(notify_capture_of(win::UsnJournalPosition{}).kind == NotifyCapture::Kind::unanswered);
}

TEST_CASE("notify: only an NTFS volume walked from its drive letter has a journal read", "[imprint][notify]") {
    CHECK(notify_volume_of("NTFS", "C:/") == "C:");
    CHECK_FALSE(notify_volume_of("ReFS", "D:/"));
    CHECK_FALSE(notify_volume_of("NTFS", "C:/mnt/"));
    CHECK_FALSE(notify_volume_of("ext4", "/"));
}

TEST_CASE("notify: a read from the stored position asks the journal it names", "[imprint][notify]") {
    std::pair<std::uint64_t, std::uint64_t> asked{};
    const auto batch = notify_read_of(
        kHeld,
        [&](std::uint64_t id, std::uint64_t usn) {
            asked = {id, usn};
            return journal({at_usn(150, 5), at_usn(200, 5)}, true);
        },
        Names{}, kNever, kInTime);
    CHECK(asked == std::pair<std::uint64_t, std::uint64_t>{7, 100});
    CHECK(batch.kind == NotifyBatch::Kind::changes);
    CHECK(batch.scopes == std::vector<NotifyScope>{{"d5", false}});
    CHECK(decode_notify_position(batch.next_position) == NotifyPosition{7, 900});
    CHECK(batch.more);
}

TEST_CASE("notify: every end of a read but ok is a gap, and a read unanswered moves nothing", "[imprint][notify]") {
    const auto ended = [](win::UsnJournalEnd end) {
        auto batch = journal({});
        batch.end = end;
        return read_with(batch, Names{});
    };
    for (const auto end : {win::UsnJournalEnd::entry_deleted, win::UsnJournalEnd::delete_in_progress,
                           win::UsnJournalEnd::not_active, win::UsnJournalEnd::id_mismatch,
                           win::UsnJournalEnd::access_denied, win::UsnJournalEnd::failed}) {
        const auto batch = ended(end);
        CHECK(batch.kind == NotifyBatch::Kind::gap);
        CHECK(batch.cause == notify_cause(end));
        CHECK(batch.next_position.empty());
    }
    CHECK(read_with(win::UsnJournalBatch{}, Names{}).kind == NotifyBatch::Kind::unanswered);
    int reads = 0;
    const auto unreadable = notify_read_of(
        "\x02", [&](std::uint64_t, std::uint64_t) { ++reads; return journal({}); }, Names{}, kNever, kInTime);
    CHECK(unreadable.kind == NotifyBatch::Kind::gap);
    CHECK(unreadable.cause == kNotifyCausePosition);
    CHECK(reads == 0);
}

TEST_CASE("notify: an id a names call did not reach is asked again from there", "[imprint][notify]") {
    std::vector<std::size_t> calls;
    const auto batch = read_with(journal({at_usn(150, 5), at_usn(200, 6), at_usn(250, 7)}), Names{1, 1, &calls});
    CHECK(calls == std::vector<std::size_t>{3, 2, 1});
    CHECK(batch.scopes == std::vector<NotifyScope>{{"d5", false}, {"d6", false}, {"d7", false}});

    // Out of time, only the first batch is asked: the position stops at the first record left.
    calls.clear();
    const auto cut = read_with(journal({at_usn(150, 5), at_usn(200, 6)}), Names{1, 1, &calls}, true);
    CHECK(calls == std::vector<std::size_t>{2});
    CHECK(cut.scopes == std::vector<NotifyScope>{{"d5", false}});
    CHECK(decode_notify_position(cut.next_position) == NotifyPosition{7, 200});

    // More parents than one call takes go in two calls.
    std::vector<ntfs::UsnJournalRecord> many;
    for (std::uint64_t i = 0; i <= win::kMaxFileNameIds; ++i)
        many.push_back(at_usn(100 + i, 1000 + i));
    calls.clear();
    (void)read_with(journal(many), Names{win::kMaxFileNameIds, 1, &calls});
    CHECK(calls == std::vector<std::size_t>{win::kMaxFileNameIds, 1});
}

TEST_CASE("notify: a names answer from another volume is a gap, and one unanswered moves nothing",
          "[imprint][notify]") {
    std::uint64_t serial = 1;
    const auto moved = notify_read_of(
        kHeld, [&](std::uint64_t, std::uint64_t) { return journal({at_usn(150, 5), at_usn(200, 6)}); },
        [&](const std::vector<win::NtfsFileId>& ids) { return Names{1, serial++}(ids); }, kNever, kInTime);
    CHECK(moved.kind == NotifyBatch::Kind::gap);
    CHECK(moved.cause == kNotifyCauseReplaced);
    CHECK(moved.scopes.empty());

    const auto silent = notify_read_of(
        kHeld, [&](std::uint64_t, std::uint64_t) { return journal({at_usn(150, 5)}); },
        [](const std::vector<win::NtfsFileId>&) { return win::FileNames{}; }, kNever, kInTime);
    CHECK(silent.kind == NotifyBatch::Kind::unanswered);
}
