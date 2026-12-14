/**
 * test_imprint_baseline.cpp -- the baseline's mappings (ADR-3019 D7 to D9): what a walk gap, a stamp
 * or a hash answer means for the rows the store keeps. Pure cases feed values; the cases that run a
 * slice or a batch use an in-memory walk tree, a fake clock and a store in a temp directory.
 */
#include <catch2/catch_test_macros.hpp>

#include "fs_walk_fixture_tree.hpp"
#include "imprint_baseline.hpp"
#include "test_helpers.hpp"

#include <sqlite3.h>

#include <array>
#include <chrono>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace yuzu::imprint;
namespace fsr = yuzu::shared::file_search;
namespace fsd = yuzu::shared::fs_read;
namespace fsw = yuzu::shared::fs_walk;
using namespace std::chrono_literals;

TEST_CASE("imprint baseline: every walk gap maps to a coverage row with its own token", "[imprint][baseline]") {
    constexpr std::array<fsr::GapCause, 13> all{
        fsr::GapCause::depth,          fsr::GapCause::dir_unreadable,   fsr::GapCause::dir_truncated,
        fsr::GapCause::other_device,   fsr::GapCause::network_mount,    fsr::GapCause::memory_cap,
        fsr::GapCause::permission_denied, fsr::GapCause::dataless,      fsr::GapCause::private_namespace,
        fsr::GapCause::name_too_long,  fsr::GapCause::match_cap,        fsr::GapCause::reparse_unknown,
        fsr::GapCause::version_unreadable};
    for (const auto cause : all) {
        const GapCoverage c = coverage_of(cause);
        INFO(fsr::to_token(cause));
        CHECK(std::string{c.reason} != "unknown");
        CHECK_FALSE(std::string{c.reason}.empty());
        const bool excluded = cause == fsr::GapCause::network_mount || cause == fsr::GapCause::private_namespace ||
                              cause == fsr::GapCause::dataless;
        CHECK((c.kind == CoverageKind::excluded) == excluded);
        if (!excluded)
            CHECK(c.kind == CoverageKind::failed);
    }
    CHECK(std::string{coverage_of(fsr::GapCause::network_mount).reason} == "network_mount");
    CHECK(std::string{coverage_of(fsr::GapCause::private_namespace).reason} == "private_namespace");
    CHECK(std::string{coverage_of(fsr::GapCause::dataless).reason} == "placeholder");
    CHECK(std::string{coverage_of(fsr::GapCause::permission_denied).reason} == "permission_denied");
}

TEST_CASE("imprint baseline: a stamp becomes a row with its identity, times and size", "[imprint][baseline]") {
    fsd::FileStamp stamp;
    stamp.dev = 7;
    stamp.id = 0x0102030405060708ULL;
    stamp.size = 4096;
    stamp.mtime_s = 1'700'000'000;
    stamp.mtime_ns = 123'456'789;
    stamp.ctime_s = 1'700'000'500;
    stamp.birth_s = 1'600'000'000;
    const FileInfo info = file_info_of(3, stamp);
    CHECK(info.volume_id == 3);
    const std::array<uint8_t, 16> expect{8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0};
    CHECK(info.file_id == expect);
    CHECK(info.incarnation_known);
    CHECK(info.incarnation == 1'600'000'000);
    CHECK(info.size == 4096);
    CHECK(info.mtime_ns == 1'700'000'000LL * 1'000'000'000LL + 123'456'789);
    CHECK(info.changed_at == 1'700'000'500);
    CHECK(info.stream.empty());
}

TEST_CASE("imprint baseline: an unknown birth never reads as a known incarnation", "[imprint][baseline]") {
    fsd::FileStamp stamp;
    stamp.id = 9;
    stamp.size = 1;
    const FileInfo unknown = file_info_of(1, stamp);
    CHECK_FALSE(unknown.incarnation_known);
    // a birth of zero seconds is a known value, not "unset"
    stamp.birth_s = 0;
    const FileInfo zero = file_info_of(1, stamp);
    CHECK(zero.incarnation_known);
    CHECK(zero.incarnation == 0);
}

TEST_CASE("imprint baseline: sizes and times past the stored range saturate instead of wrapping",
          "[imprint][baseline]") {
    fsd::FileStamp stamp;
    stamp.size = ~0ULL;
    stamp.mtime_s = 9'000'000'000'000LL;
    CHECK(file_info_of(1, stamp).size == std::numeric_limits<int64_t>::max());
    CHECK(file_info_of(1, stamp).mtime_ns == std::numeric_limits<int64_t>::max());
    stamp.mtime_s = -9'000'000'000'000LL;
    CHECK(file_info_of(1, stamp).mtime_ns == std::numeric_limits<int64_t>::min());
    stamp.mtime_s = -1; // before the epoch stays exact
    stamp.mtime_ns = 500'000'000;
    CHECK(file_info_of(1, stamp).mtime_ns == -500'000'000);
}

TEST_CASE("imprint baseline: the continuity blob changes with the size, the times and nothing else",
          "[imprint][baseline]") {
    fsd::FileStamp a;
    a.dev = 1;
    a.id = 2;
    a.size = 10;
    a.mtime_s = 20;
    a.mtime_ns = 30;
    a.ctime_s = 40;
    a.ctime_ns = 50;
    const auto blob = continuity_of(a);
    CHECK(blob.size() == 41);
    CHECK(blob.front() == kContinuityVersion);
    CHECK(continuity_of(a) == blob);
    // the device and the id are not part of the continuity: the row's identity holds them
    fsd::FileStamp other_identity = a;
    other_identity.dev = 99;
    other_identity.id = 98;
    other_identity.owner = 5;
    CHECK(continuity_of(other_identity) == blob);
    for (auto change : {+[](fsd::FileStamp& s) { ++s.size; }, +[](fsd::FileStamp& s) { ++s.mtime_s; },
                        +[](fsd::FileStamp& s) { ++s.mtime_ns; }, +[](fsd::FileStamp& s) { ++s.ctime_s; },
                        +[](fsd::FileStamp& s) { ++s.ctime_ns; }}) {
        fsd::FileStamp s = a;
        change(s);
        CHECK(continuity_of(s) != blob);
    }
}

// ---- pacing ----

namespace {

/// A walk tree on a fake clock, and a governor that sleeps by moving that clock.
struct Pacing {
    fsw::fixture::MemTree tree;
    std::vector<std::chrono::milliseconds> naps;
    fsr::GovernorLimits limits;
    std::unique_ptr<fsr::LoadTracker> load;
    std::unique_ptr<fsr::SliceGovernor> gov;
    bool judge{true};

    Pacing() { tree.add_dir("/r/a"); }
    std::function<fsr::Clock::time_point()> now() {
        return [this] { return tree.clock; };
    }
    void start() {
        gov = std::make_unique<fsr::SliceGovernor>(
            limits,
            fsr::GovernorEnv{now(),
                             [this](std::chrono::milliseconds d) {
                                 naps.push_back(d);
                                 tree.clock += d;
                             }},
            load.get());
    }
};

} // namespace

TEST_CASE("imprint baseline: a listing naps once the work quantum has passed, a nap as long as the work",
          "[imprint][baseline][pacing]") {
    Pacing p;
    p.tree.list_step = 60ms; // each listing takes longer than the 50 ms work quantum
    p.start();
    const fsw::FsOps ops = paced(p.tree.ops(), *p.gov, p.now(), p.judge);
    (void)ops.list("/r", 100);
    CHECK(p.naps.empty()); // no work had passed before the first listing
    (void)ops.list("/r", 100);
    REQUIRE(p.naps.size() == 1);
    CHECK(p.naps[0] == 60ms); // 50 percent duty: the nap equals the work before it
    CHECK(ops.now() == p.tree.clock);
}

TEST_CASE("imprint baseline: a slow listing lengthens the next nap only while listings are judged",
          "[imprint][baseline][pacing]") {
    for (const bool judge : {true, false}) {
        Pacing p;
        p.judge = judge;
        p.tree.list_step = 300ms; // over the 250 ms hard bound: slow by itself
        p.start();
        const fsw::FsOps ops = paced(p.tree.ops(), *p.gov, p.now(), p.judge);
        (void)ops.list("/r", 100);
        (void)ops.list("/r", 100);
        REQUIRE(p.naps.size() == 1);
        INFO(judge);
        CHECK(p.naps[0] == (judge ? 350ms : 300ms));
    }
}

TEST_CASE("imprint baseline: the device load is read after work has started, and a busy device ends the walk",
          "[imprint][baseline][pacing]") {
    Pacing p;
    int reads = 0;
    p.limits.load.interval = 100ms;
    p.limits.load.yield_after = 1;
    p.load = std::make_unique<fsr::LoadTracker>(
        p.limits.load,
        [&reads]() {
            ++reads;
            yuzu::shared::DeviceLoadReading r;
            r.cpu_pct = 99.0;
            r.disk_ms = 100.0;
            return r;
        },
        0);
    p.tree.list_step = 150ms;
    p.start();
    const fsw::FsOps ops = paced(p.tree.ops(), *p.gov, p.now(), p.judge);
    (void)ops.list("/r", 100);
    CHECK(reads == 0);
    CHECK_FALSE(p.gov->yield_due());
    (void)ops.list("/r", 100);
    CHECK(reads == 1);
    CHECK(p.gov->yield_due());
}

TEST_CASE("imprint baseline: a page is paced too, with the stop hook and an interrupted page left as they are",
          "[imprint][baseline][pacing]") {
    Pacing p;
    p.tree.list_step = 60ms;
    p.start();
    fsw::FsOps base = p.tree.ops();
    const std::function<bool()>* seen = nullptr;
    const auto inner_page = base.list_page;
    bool interrupt = false;
    base.list_page = [&](const std::string& d, const fsw::ListFloor& f, std::size_t cap,
                         const std::function<bool()>& stop) {
        seen = &stop;
        if (interrupt)
            return fsw::interrupted_page();
        return inner_page(d, f, cap, stop);
    };
    const fsw::FsOps ops = paced(std::move(base), *p.gov, p.now(), p.judge);
    const std::function<bool()> stop = [] { return false; };
    (void)ops.list_page("/r", {}, 10, stop);
    CHECK(seen == &stop);
    (void)ops.list_page("/r", {}, 10, stop);
    CHECK(p.naps.size() == 1); // the second page waited for the first one's work
    interrupt = true;
    const auto cut = ops.list_page("/r", {}, 10, stop);
    CHECK(cut.error);
    CHECK(cut.cause == fsw::ListError::interrupted);
    CHECK(cut.entries.empty());
}

TEST_CASE("imprint baseline: a leg without paging stays without", "[imprint][baseline][pacing]") {
    Pacing p;
    p.start();
    fsw::FsOps base = p.tree.ops();
    base.list_page = nullptr;
    const fsw::FsOps ops = paced(std::move(base), *p.gov, p.now(), p.judge);
    CHECK_FALSE(ops.list_page);
}

// ---- the rig: a store in a temp directory over an in-memory tree on a fake clock ----

namespace {

namespace stdfs = std::filesystem;

struct ScratchDir : yuzu::test::TempDir {
    explicit ScratchDir(std::string_view prefix) : yuzu::test::TempDir(prefix) {
        std::error_code ec;
        stdfs::create_directories(path, ec);
    }
};

/// One text value of a read-only second connection to the store.
std::string raw_text(const stdfs::path& db, const char* sql) {
    sqlite3* h = nullptr;
    REQUIRE(sqlite3_open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    sqlite3_stmt* st = nullptr;
    REQUIRE(sqlite3_prepare_v2(h, sql, -1, &st, nullptr) == SQLITE_OK);
    std::string out;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const auto* t = sqlite3_column_text(st, 0);
        out = t ? reinterpret_cast<const char*>(t) : "";
    }
    sqlite3_finalize(st);
    sqlite3_close(h);
    return out;
}

struct Rig {
    ScratchDir dir{"yuzu_test_imprint_baseline_"};
    std::unique_ptr<ImprintDb> db;
    fsw::fixture::MemTree tree;
    std::map<std::string, fsd::FileStamp> stamps;      // path -> what a stamp answers
    std::set<std::string> placeholders;                 // paths a stamp answers as a placeholder
    std::map<std::string, std::uint64_t> listing_ids;   // path -> the file id its listing reports
    std::function<bool()> stop = [] { return false; };
    std::vector<std::chrono::milliseconds> naps;
    std::vector<std::string> cursors_at_release;
    int stamp_calls{0};
    int scope_held{0};
    int calls_outside_scope{0};
    int releases{0};
    int64_t volume_id{0};
    ImprintUnit unit{"ext4\x1f/\x1f/r", "/r", "ext4", "/r", {}};
    WriteFence fence{canonical_text({})};
    ExclusionPolicy policy{{}, "", fold_for(Os::linux_os)};
    fsr::GovernorLimits limits;
    int64_t now{1'000};
    Boundary boundary;

    Rig() {
        open();
        SettingsChange on;
        on.enabled = true;
        REQUIRE(db->update_settings(on).has_value());
        volume_id = *db->upsert_volume(unit.volume_key, unit.mount_path, unit.fs_type, false, now);
        REQUIRE(db->reset_progress(fence, volume_id, "", now).value() == FencedWrite::stored);
        boundary.open_unit = [this](const ImprintUnit&) { return open_unit(); };
        boundary.now = [this] { return tree.clock; };
        boundary.fs_scope = [this] { return scope(); };
    }
    void open() {
        auto opened = ImprintDb::open(dir.path / "imprint.db");
        REQUIRE(opened.has_value());
        db = std::move(*opened);
    }
    void reopen() {
        db.reset();
        open();
    }
    stdfs::path db_path() const { return dir.path / "imprint.db"; }

    /// A file the walk can stamp: its identity is `id`, so two paths with one id are hard links.
    void add_file(const std::string& path, std::uint64_t id, std::uint64_t size = 10) {
        tree.add_file(path, "");
        fsd::FileStamp st;
        st.dev = 1;
        st.id = id;
        st.size = size;
        st.mtime_s = 1'700'000'000;
        st.ctime_s = 1'700'000'100;
        stamps[path] = st;
    }
    void add_placeholder(const std::string& path, std::uint64_t listing_id) {
        tree.add_file(path, "");
        placeholders.insert(path);
        listing_ids[path] = listing_id;
    }

    ScopeGuard scope() {
        ++scope_held;
        return ScopeGuard(nullptr, [this](void*) {
            --scope_held;
            ++releases;
            if (const auto p = db->progress(volume_id); p && *p)
                cursors_at_release.push_back((*p)->walk_cursor);
        });
    }
    UnitFs open_unit() {
        UnitFs u;
        u.ops = tree.ops();
        const auto decorate = [this](const std::string& dir, fsw::ListResult r) {
            if (scope_held == 0)
                ++calls_outside_scope;
            if (const auto it = listing_ids.find(dir); it != listing_ids.end())
                r.file_id = it->second;
            for (auto& e : r.entries)
                if (const auto it = listing_ids.find(fsw::walk_detail::join(dir, e.name)); it != listing_ids.end())
                    e.file_id = it->second;
            return r;
        };
        u.ops.list = [decorate, inner = u.ops.list](const std::string& d, std::size_t cap) {
            return decorate(d, inner(d, cap));
        };
        u.ops.list_page = [decorate, inner = u.ops.list_page](const std::string& d, const fsw::ListFloor& f,
                                                              std::size_t cap, const std::function<bool()>& stop) {
            return decorate(d, inner(d, f, cap, stop));
        };
        u.stamp = [this](const std::string& dir, const fsw::DirEntry& e) {
            if (scope_held == 0)
                ++calls_outside_scope;
            ++stamp_calls;
            const std::string path = fsw::walk_detail::join(dir, e.name);
            StampAnswer a;
            if (placeholders.contains(path)) {
                a.kind = StampAnswer::Kind::placeholder;
            } else if (const auto it = stamps.find(path); it != stamps.end()) {
                a.kind = StampAnswer::Kind::stamped;
                a.stamp = it->second;
            }
            return a;
        };
        return u;
    }

    fsr::SliceGovernor governor() {
        return fsr::SliceGovernor(limits,
                                  fsr::GovernorEnv{boundary.now,
                                                   [this](std::chrono::milliseconds d) {
                                                       naps.push_back(d);
                                                       tree.clock += d;
                                                   }},
                                  nullptr);
    }
    SliceOutcome slice() {
        auto gov = governor();
        return enumerate_slice(*db, fence, volume_id, unit, policy, boundary, gov, stop, now);
    }
    BaselineProgress progress() { return **db->progress(volume_id); }
    std::vector<std::string> coverage_of_volume() {
        std::vector<std::string> out;
        for (const auto& c : *db->coverage(volume_id))
            out.push_back(c.kind + " " + c.reason + " " + c.scope_path);
        return out;
    }
};

bool has(const std::vector<std::string>& v, const std::string& x) {
    return std::ranges::find(v, x) != v.end();
}

} // namespace

TEST_CASE("imprint baseline: a slice stores every name, a hard link as two names of one file", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a/x", 11);
    r.add_file("/r/b/y", 11); // a hard link to the first
    r.add_file("/r/b/z", 12);
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 3);
    CHECK(r.db->pending_batch(0, 0, 100)->size() == 2); // two files
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.progress().stalls == 0);
    // every filesystem call saw the scope guard held, and it was released before the store was written
    CHECK(r.calls_outside_scope == 0);
    CHECK(r.releases == 1);
    CHECK(r.scope_held == 0);
}

TEST_CASE("imprint baseline: a stop commits the position and the next slice resumes after a reopen",
          "[imprint][baseline]") {
    Rig r;
    for (int i = 0; i < 5; ++i)
        r.add_file("/r/f" + std::to_string(i), 100 + static_cast<std::uint64_t>(i));
    r.stop = [&r] { return r.stamp_calls >= 2; };
    CHECK(r.slice() == SliceOutcome::more);
    CHECK(*r.db->entry_count() == 2);
    const std::string cursor = r.progress().walk_cursor;
    CHECK_FALSE(cursor.empty());
    // the guard's release found the position the volume had before the slice: the commit came after
    REQUIRE(r.cursors_at_release.size() == 1);
    CHECK(r.cursors_at_release[0].empty());

    r.reopen();
    r.stop = [] { return false; };
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 5); // no name stored twice
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.cursors_at_release.back() == cursor);
}

TEST_CASE("imprint baseline: a full store keeps the earlier position and counts the slice as a stall",
          "[imprint][baseline]") {
    Rig r;
    REQUIRE(r.db->apply_budget(kMiB).has_value());
    for (int i = 0; i < 1500; ++i)
        r.add_file("/r/" + std::string(250, 'a' + i % 20) + std::to_string(i), 1000 + static_cast<std::uint64_t>(i));
    const BaselineProgress before = r.progress();
    CHECK(r.slice() == SliceOutcome::no_space);
    CHECK(*r.db->entry_count() == 0);
    const BaselineProgress after = r.progress();
    CHECK(after.walk_cursor == before.walk_cursor);
    CHECK(after.stalls == before.stalls + 1);
    CHECK(after.phase == BaselinePhase::enumerating);
}

TEST_CASE("imprint baseline: a walk that cannot move is ended with a gap row after three slices",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.limits.slice = 1ms;
    for (int attempt = 1; attempt <= 3; ++attempt) {
        auto gov = r.governor();
        r.tree.clock += 10ms; // the slice's whole time is gone before the first listing
        const SliceOutcome out = enumerate_slice(*r.db, r.fence, r.volume_id, r.unit, r.policy, r.boundary, gov,
                                                 r.stop, r.now);
        INFO(attempt);
        CHECK(out == (attempt < 3 ? SliceOutcome::more : SliceOutcome::stalled));
        CHECK(r.progress().stalls == (attempt < 3 ? attempt : 3));
    }
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(has(r.coverage_of_volume(), "gap walk_stalled /r"));
}

TEST_CASE("imprint baseline: a stop that ends a slice before it moves is not a stall", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.stop = [] { return true; };
    CHECK(r.slice() == SliceOutcome::more);
    CHECK(r.progress().stalls == 0);
    CHECK(*r.db->entry_count() == 0);
}

TEST_CASE("imprint baseline: a directory replaced between slices restarts and says so", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/d/a", 1);
    r.add_file("/r/d/b", 2);
    r.add_file("/r/d/c", 3);
    r.listing_ids["/r/d"] = 5;
    r.stop = [&r] { return r.stamp_calls >= 1; };
    CHECK(r.slice() == SliceOutcome::more); // stopped inside /r/d, whose identity is in the position
    r.listing_ids["/r/d"] = 6;              // the directory is a different one now
    r.stop = [] { return false; };
    const SliceOutcome out = r.slice();
    CHECK((out == SliceOutcome::finished || out == SliceOutcome::more));
    CHECK(has(r.coverage_of_volume(), "gap directory_replaced /r"));
    CHECK(*r.db->entry_count() == 3);
}

TEST_CASE("imprint baseline: a cursor that does not decode restarts the volume and says so", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.add_file("/r/b", 2);
    r.stop = [&r] { return r.stamp_calls >= 1; };
    REQUIRE(r.slice() == SliceOutcome::more);
    BaselineProgress damaged = r.progress();
    damaged.walk_cursor = "fs1.not-a-cursor";
    REQUIRE(r.db->apply_enumeration(r.fence, r.volume_id, {}, {}, damaged, r.now).value() == EnumerationStore::stored);
    r.stop = [] { return false; };
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(has(r.coverage_of_volume(), "gap position_lost /r"));
    CHECK(*r.db->entry_count() == 2);
}

TEST_CASE("imprint baseline: a cloud placeholder is stored skipped and a dataless directory is an excluded row",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/real", 1);
    r.add_placeholder("/r/cloud.doc", 77);
    r.tree.add_dir("/r/cloud");
    for (auto& e : r.tree.dirs["/r"])
        if (e.name == "cloud")
            e.gap = fsr::GapCause::dataless;
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 2);
    CHECK(r.db->pending_batch(0, 0, 100)->size() == 1); // only the real file waits for a digest
    CHECK(raw_text(r.db_path(), "SELECT hash_state || '/' || hash_reason FROM files WHERE size = 0") ==
          "skipped/placeholder");
    CHECK(has(r.coverage_of_volume(), "excluded placeholder /r/cloud"));
}

TEST_CASE("imprint baseline: an entry that cannot be stamped is counted once per directory", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/ok", 1);
    r.tree.add_file("/r/d/bad1", "");
    r.tree.add_file("/r/d/bad2", "");
    r.add_file("/r/d/zero_id", 0); // a file with no identity cannot be followed
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 1);
    CHECK(has(r.coverage_of_volume(), "failed entry_unreadable /r/d"));
    for (const auto& row : *r.db->coverage(r.volume_id))
        if (row.scope_path == "/r/d")
            CHECK(row.entries == 3); // the two unstamped names and the one without an identity
}

TEST_CASE("imprint baseline: deep chains of long names end a slice at the byte bound inside the headroom",
          "[imprint][baseline]") {
    Rig r;
    const StorageBytes empty = r.db->storage_bytes();
    for (int chain = 0; chain < 200; ++chain) {
        std::string path = "/r/" + std::string(250, 'a' + chain % 20) + std::to_string(chain);
        for (int depth = 0; depth < 50; ++depth)
            path += "/" + std::string(250, 'a' + depth % 20) + std::to_string(depth);
        r.add_file(path + "/f", 5000 + static_cast<std::uint64_t>(chain));
    }
    CHECK(r.slice() == SliceOutcome::more);
    const int64_t stored = *r.db->entry_count();
    CHECK(stored > 0);
    CHECK(stored < 200); // the byte bound, not the 2,000-row bound, ended it
    const StorageBytes full = r.db->storage_bytes();
    CHECK((full.used_pages() - empty.used_pages()) * full.page_size < kMaintenanceHeadroomBytes);
}

// ---- what a hash answer means ----

namespace {

fsd::FileStamp stamp_of(std::uint64_t id, std::uint64_t size, std::int64_t mtime_s,
                        std::optional<std::int64_t> birth = std::nullopt) {
    fsd::FileStamp st;
    st.dev = 1;
    st.id = id;
    st.size = size;
    st.mtime_s = mtime_s;
    st.mtime_ns = 5;
    st.ctime_s = mtime_s + 1;
    st.birth_s = birth;
    return st;
}

/// The row a file stamped as `st` is stored as, waiting for its digest.
PendingFile row_of(const fsd::FileStamp& st) {
    const FileInfo info = file_info_of(1, st);
    PendingFile row;
    row.file_row = 1;
    row.volume_id = 1;
    row.file_id = info.file_id;
    row.incarnation = info.incarnation;
    row.incarnation_known = info.incarnation_known;
    row.size = info.size;
    row.mtime_ns = info.mtime_ns;
    return row;
}

HashAnswer answer_of(HashKind kind, const fsd::FileStamp& before, const fsd::FileStamp& after) {
    HashAnswer a;
    a.kind = kind;
    a.before = before;
    a.after = after;
    return a;
}

} // namespace

TEST_CASE("imprint baseline: only an unchanged file that is the row's own file is hashed", "[imprint][baseline][classify]") {
    using Kind = Verdict::Kind;
    const fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000, 1'600'000'000);
    const PendingFile row = row_of(st);
    CHECK(classify(row, answer_of(HashKind::ok, st, st)).kind == Kind::hashed);

    // the file moved under the read
    fsd::FileStamp moved = st;
    moved.mtime_s += 1;
    const Verdict changed = classify(row, answer_of(HashKind::ok, st, moved));
    CHECK(changed.kind == Kind::pending);
    CHECK(changed.reason == "changed");
    fsd::FileStamp grown = st;
    grown.size += 1;
    CHECK(classify(row, answer_of(HashKind::ok, st, grown)).reason == "changed");
    fsd::FileStamp touched = st;
    touched.ctime_s += 1;
    CHECK(classify(row, answer_of(HashKind::ok, st, touched)).reason == "changed");

    // another file at the path: its id, or its creation time, is not the row's
    const fsd::FileStamp other = stamp_of(43, 100, 1'700'000'000, 1'600'000'000);
    CHECK(classify(row, answer_of(HashKind::ok, other, other)).reason == "identity_mismatch");
    const fsd::FileStamp reborn = stamp_of(42, 100, 1'700'000'000, 1'650'000'000);
    CHECK(classify(row, answer_of(HashKind::ok, reborn, reborn)).reason == "identity_mismatch");
}

TEST_CASE("imprint baseline: a row that differs from what was hashed is refreshed, not recorded",
          "[imprint][baseline][classify]") {
    using Kind = Verdict::Kind;
    const fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000, 1'600'000'000);
    PendingFile row = row_of(st);
    row.size = 99; // the row was stored for fewer bytes
    const Verdict size = classify(row, answer_of(HashKind::ok, st, st));
    CHECK(size.kind == Kind::refresh);
    CHECK(size.stamp == st);
    row = row_of(st);
    row.mtime_ns += 1;
    CHECK(classify(row, answer_of(HashKind::ok, st, st)).kind == Kind::refresh);
    // a row stored with no creation time learns it from the stamp
    row = row_of(stamp_of(42, 100, 1'700'000'000));
    CHECK_FALSE(row.incarnation_known);
    CHECK(classify(row, answer_of(HashKind::ok, st, st)).kind == Kind::refresh);
}

TEST_CASE("imprint baseline: two unknown creation times claim no match beyond id, size and time",
          "[imprint][baseline][classify]") {
    using Kind = Verdict::Kind;
    const fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000);
    const PendingFile row = row_of(st);
    CHECK_FALSE(row.incarnation_known);
    CHECK(classify(row, answer_of(HashKind::ok, st, st)).kind == Kind::hashed);
    // the same id with other bytes' metadata is a refresh, never a hash
    fsd::FileStamp bigger = st;
    bigger.size = 101;
    CHECK(classify(row, answer_of(HashKind::ok, bigger, bigger)).kind == Kind::refresh);
    // another id is a mismatch even with no creation times at all
    const fsd::FileStamp other = stamp_of(7, 100, 1'700'000'000);
    CHECK(classify(row, answer_of(HashKind::ok, other, other)).reason == "identity_mismatch");
    // a zero-byte file is an ordinary file
    const fsd::FileStamp empty = stamp_of(9, 0, 1'700'000'000);
    CHECK(classify(row_of(empty), answer_of(HashKind::ok, empty, empty)).kind == Kind::hashed);
}

TEST_CASE("imprint baseline: every way a hash can end has its own verdict", "[imprint][baseline][classify]") {
    using Kind = Verdict::Kind;
    const fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000);
    const PendingFile row = row_of(st);
    struct Case {
        HashKind kind;
        Kind verdict;
        const char* reason;
    };
    for (const Case& c : {Case{HashKind::interrupted, Kind::interrupted, ""},
                          Case{HashKind::timeout, Kind::pending, "timeout"},
                          Case{HashKind::busy, Kind::pending, "busy"},
                          Case{HashKind::sharing_violation, Kind::pending, "sharing_violation"},
                          Case{HashKind::placeholder, Kind::skipped, "placeholder"},
                          Case{HashKind::link, Kind::skipped, "link"},
                          Case{HashKind::not_regular, Kind::skipped, "not_regular"},
                          Case{HashKind::mount_refused, Kind::skipped, "mount_refused"},
                          Case{HashKind::access_denied, Kind::unreadable, "access_denied"},
                          Case{HashKind::read_failure, Kind::unreadable, "read_failure"}}) {
        INFO(c.reason);
        // whatever the stamps say, a refused or failed read is its own verdict
        const Verdict v = classify(row, answer_of(c.kind, st, stamp_of(1, 1, 1)));
        CHECK(v.kind == c.verdict);
        CHECK(v.reason == c.reason);
    }
}

TEST_CASE("imprint baseline: a paced hash gets the unscaled deadline at full duty and a stretched one below it",
          "[imprint][baseline][classify]") {
    using std::chrono::milliseconds;
    namespace win = yuzu::agent::win;
    for (const std::uint64_t size : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{64} << 20}) {
        INFO(size);
        CHECK(paced_hash_deadline(size, 100) == win::handle_hash_deadline(size));
        CHECK(paced_hash_deadline(size, 50) == win::handle_hash_deadline(size) * 2);
    }
    CHECK(paced_hash_deadline(0, 100) == milliseconds{2000});
    // a huge file is clamped to what one batch's governor can pace
    const auto cap = fsr::kMaxSlice - kDigestBatchWindow;
    CHECK(paced_hash_deadline(~0ull, 50) == cap);
    CHECK(paced_hash_deadline(~0ull, 100) <= cap);
    CHECK(paced_hash_deadline(1ull << 40, 1) == cap);
    // a duty of zero is read as the gentlest setting, never divided by
    CHECK(paced_hash_deadline(1, 0) == paced_hash_deadline(1, 1));
}
