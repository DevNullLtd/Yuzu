/**
 * test_imprint_baseline.cpp -- the baseline's mappings (ADR-3019 D7 to D9): what a walk gap, a stamp
 * or a hash answer means for the rows the store keeps. Pure cases feed values; the cases that run a
 * slice or a batch use an in-memory walk tree, a fake clock and a store in a temp directory.
 */
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "fs_walk_fixture_tree.hpp"
#include "imprint_baseline.hpp"
#include "imprint_find.hpp"
#include "tag_key_format.hpp"
#include <yuzu/agent/walk_tag.hpp>
#include "test_helpers.hpp"
#include "test_log_capture.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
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
    constexpr std::array<fsr::GapCause, 18> all{
        fsr::GapCause::depth,          fsr::GapCause::dir_unreadable,   fsr::GapCause::dir_truncated,
        fsr::GapCause::other_device,   fsr::GapCause::network_mount,    fsr::GapCause::memory_cap,
        fsr::GapCause::permission_denied, fsr::GapCause::dataless,      fsr::GapCause::private_namespace,
        fsr::GapCause::name_too_long,  fsr::GapCause::match_cap,        fsr::GapCause::reparse_unknown,
        fsr::GapCause::version_unreadable, fsr::GapCause::hash_unreadable, fsr::GapCause::hash_too_large,
        fsr::GapCause::hash_timed_out, fsr::GapCause::hash_busy,      fsr::GapCause::reserved};
    for (const auto cause : all) {
        const GapCoverage c = coverage_of(cause);
        INFO(fsr::to_token(cause));
        CHECK(std::string{c.reason} != "unknown");
        CHECK_FALSE(std::string{c.reason}.empty());
        const bool excluded = cause == fsr::GapCause::network_mount || cause == fsr::GapCause::private_namespace ||
                              cause == fsr::GapCause::dataless || cause == fsr::GapCause::reserved;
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

// ---- which volume this is ----

namespace {

fsw::ListResult root_of(std::uint64_t id, std::uint64_t birth, bool error = false) {
    fsw::ListResult r;
    r.file_id = id;
    r.birth = birth;
    r.error = error;
    return r;
}

} // namespace

TEST_CASE("imprint baseline: a volume is told from another by its root's id and creation time",
          "[imprint][baseline][volumes]") {
    const std::string stored = volume_identity_of(root_of(42, 1'600'000'000'000'000));
    CHECK(stored == "42:1600000000000000");
    struct Case {
        const char* why;
        std::string stored;
        fsw::ListResult root;
        Continuity expect;
    };
    const std::vector<Case> cases{
        {"the same id and birth", stored, root_of(42, 1'600'000'000'000'000), Continuity::same},
        {"first sight", "", root_of(42, 5), Continuity::same},
        {"another id", stored, root_of(43, 1'600'000'000'000'000), Continuity::replaced},
        {"the same id, another birth", stored, root_of(42, 1'700'000'000'000'000), Continuity::replaced},
        {"a root with no birth is no evidence", stored, root_of(42, 0), Continuity::same},
        {"a stored identity with no birth is no evidence", "42:0", root_of(42, 99), Continuity::same},
        {"a failed listing says nothing", stored, root_of(42, 1, true), Continuity::unknown},
        {"a root with no id says nothing", stored, root_of(0, 1), Continuity::unknown},
        {"first sight of an unreadable root says nothing", "", root_of(0, 0), Continuity::unknown},
        {"text that is not an identity", "garbage", root_of(42, 1), Continuity::replaced},
        {"a stored id with trailing text", "42x:1", root_of(42, 1), Continuity::replaced},
        {"a stored birth that is not a number", "42:", root_of(42, 1), Continuity::replaced},
    };
    for (const auto& c : cases) {
        INFO(c.why);
        CHECK(volume_continuity(c.stored, c.root) == c.expect);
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
    bool time_listings{true};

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
    const fsw::FsOps ops = paced(p.tree.ops(), *p.gov, p.now(), p.time_listings);
    (void)ops.list("/r", 100);
    CHECK(p.naps.empty()); // no work had passed before the first listing
    (void)ops.list("/r", 100);
    REQUIRE(p.naps.size() == 1);
    CHECK(p.naps[0] == 60ms); // 50 percent duty: the nap equals the work before it
    CHECK(ops.now() == p.tree.clock);
}

TEST_CASE("imprint baseline: a slow listing lengthens the next nap only while listings are judged",
          "[imprint][baseline][pacing]") {
    for (const bool timed : {true, false}) {
        Pacing p;
        p.time_listings = timed;
        p.tree.list_step = 300ms; // over the 250 ms hard bound: slow by itself
        p.start();
        const fsw::FsOps ops = paced(p.tree.ops(), *p.gov, p.now(), p.time_listings);
        (void)ops.list("/r", 100);
        (void)ops.list("/r", 100);
        REQUIRE(p.naps.size() == 1);
        INFO(timed);
        CHECK(p.naps[0] == (timed ? 350ms : 300ms));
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
    const fsw::FsOps ops = paced(p.tree.ops(), *p.gov, p.now(), p.time_listings);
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
    const fsw::FsOps ops = paced(std::move(base), *p.gov, p.now(), p.time_listings);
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
    const fsw::FsOps ops = paced(std::move(base), *p.gov, p.now(), p.time_listings);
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
    std::set<std::string> links;                        // paths a stamp finds to be a link
    std::map<std::string, std::uint64_t> listing_ids;   // path -> the file id its listing reports
    std::map<std::string, std::uint64_t> listing_births; // path -> the creation time its listing reports
    std::uint64_t listing_dev{1};                         // the device every listing reports: the one the stamps carry
    std::map<std::string, std::uint64_t> listing_devs;   // path -> the device its listing reports, where it is not listing_dev
    std::vector<std::string> excluded;                   // the operator's list, as the settings hold it
    int opened_units{0};
    std::vector<UnitTags> unit_tags;                     // what every opened unit was asked to carry
    std::map<std::string, Sha256Digest> leads;           // path -> the digest a verified tag names at its stamp
    /// Where set, answers the lead of each stamp (path, the stamp it answers) instead of `leads`.
    std::function<std::optional<Sha256Digest>(const std::string&, const fsd::FileStamp&)> lead_fn;
    int key_opens{0};                                    // how many times the tag key was opened
    TagKeyOpened key_answer{nullptr, "unsupported"};     // what the open answers
    std::function<void()> on_stamp;                      // runs inside every stamp
    std::optional<int64_t> free_bytes{100 * kGiB};       // what the free-disk probe answers
    std::function<bool()> stop = [] { return false; };
    std::vector<std::chrono::milliseconds> naps;
    std::vector<std::string> cursors_at_release;
    std::vector<std::size_t> pending_at_release;
    /// What a hash answers; the default is the file as stamped, read through unchanged.
    std::function<HashAnswer(const std::string&, std::chrono::milliseconds)> hasher;
    OpenSeams seams; // the store's fault points: set one, then reopen()
    std::vector<std::string> hashed_paths;
    std::vector<std::chrono::milliseconds> deadlines;
    std::unique_ptr<fsr::LoadTracker> load;
    int stamp_calls{0};
    int scope_held{0};
    int calls_outside_scope{0};
    int releases{0};
    int64_t volume_id{0};
    std::string root; // the volume's root in the tree's spelling: `/r`, or `C:/r` where a stored list must name it
    ImprintUnit unit;
    ImprintPlan plan;
    WriteFence fence{canonical_text({})};
    ExclusionPolicy policy{{}, {}, fold_for(Os::linux_os)};
    fsr::GovernorLimits limits;
    int64_t now{1'000};
    Boundary boundary;

    /// The tree's directory `/skip` below the root, and so on: `at("")` is the root.
    [[nodiscard]] std::string at(std::string_view tail) const { return root + std::string{tail}; }

    explicit Rig(std::string root_dir = "/r")
        : root{std::move(root_dir)}, unit{"ext4\x1f/\x1f" + root, root, "ext4", root, {}} {
        open();
        SettingsChange on;
        on.enabled = true;
        REQUIRE(db->update_settings(on).has_value());
        fence = db->fenced_settings()->fence;
        volume_id = *db->upsert_volume(unit.volume_key, unit.mount_path, unit.fs_type, false, now);
        REQUIRE(db->begin_pass(fence, volume_id, "", now).value() == FencedWrite::stored);
        boundary.open_unit = [this](const ImprintUnit&, const UnitTags& tags) {
            unit_tags.push_back(tags);
            return open_unit();
        };
        boundary.open_tag_key = [this] {
            ++key_opens;
            return key_answer;
        };
        boundary.now = [this] { return tree.clock; };
        boundary.fs_scope = [this] { return scope(); };
        boundary.plan = [this] { return plan; };
        boundary.free_disk = [this] { return free_bytes; };
        boundary.nap = [this](std::chrono::milliseconds d) {
            naps.push_back(d);
            tree.clock += d;
        };
        plan.ok = true;
        plan.inventory_complete = true;
        plan.units.push_back(unit);
        hasher = [this](const std::string& path, std::chrono::milliseconds) {
            HashAnswer a;
            a.kind = HashKind::ok;
            a.sha256.fill(0x11);
            a.before = a.after = stamps.at(path);
            return a;
        };
    }
    void open() {
        auto opened = ImprintDb::open(dir.path / "imprint.db", seams);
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
    /// Removes a file or an emptied directory's listing entry, as a delete on the volume would.
    void remove(const std::string& path) {
        const auto cut = path.rfind('/');
        std::erase_if(tree.dirs[path.substr(0, cut)], [&](const fsw::DirEntry& e) { return e.name == path.substr(cut + 1); });
        tree.files.erase(path);
        stamps.erase(path);
    }
    /// Starts the volume's walk over from its root, as another pass over the volume does.
    void rewalk() { REQUIRE(db->begin_pass(fence, volume_id, "", now).value() == FencedWrite::stored); }
    void add_placeholder(const std::string& path, std::uint64_t listing_id) {
        tree.add_file(path, "");
        placeholders.insert(path);
        listing_ids[path] = listing_id;
    }

    Unanswered unanswered{Unanswered::none}; // a read of the volume did not complete
    std::set<std::string> silent_dirs;       // directories whose listing runs past its deadline
    std::set<std::string> mute_pages;        // directories whose paged listing never starts (a held slot)
    bool mute_roots{false};                  // no root listing starts
    std::shared_ptr<Unanswered> silent;      // what this unit's silent listings have set
    bool scope_refused{false}; // the shell could not make filesystem work safe: no guard is handed out
    ScopeGuard scope() {
        if (scope_refused)
            return nullptr;
        ++scope_held;
        return ScopeGuard(this, [this](void*) { // a non-null pointer: a null guard means refused
            --scope_held;
            ++releases;
            if (const auto p = db->progress(volume_id); p && *p)
                cursors_at_release.push_back((*p)->walk_cursor);
            if (const auto pending = db->pending_batch(-1, 0, 1000))
                pending_at_release.push_back(pending->size());
        });
    }
    UnitFs open_unit() {
        ++opened_units;
        UnitFs u;
        u.ops = tree.ops();
        const auto decorate = [this](const std::string& dir, fsw::ListResult r) {
            if (scope_held == 0)
                ++calls_outside_scope;
            if (const auto it = listing_ids.find(dir); it != listing_ids.end())
                r.file_id = it->second;
            if (const auto it = listing_births.find(dir); it != listing_births.end())
                r.birth = it->second;
            r.dev = listing_devs.contains(dir) ? listing_devs.at(dir) : listing_dev;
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
            if (on_stamp)
                on_stamp();
            const std::string path = fsw::walk_detail::join(dir, e.name);
            StampAnswer a;
            if (placeholders.contains(path)) {
                a.kind = StampAnswer::Kind::placeholder;
            } else if (links.contains(path)) {
                a.kind = StampAnswer::Kind::link;
            } else if (const auto it = stamps.find(path); it != stamps.end()) {
                a.kind = StampAnswer::Kind::stamped;
                a.stamp = it->second;
                if (lead_fn)
                    a.lead = lead_fn(path, it->second);
                else if (const auto lead = leads.find(path); lead != leads.end())
                    a.lead = lead->second;
            }
            return a;
        };
        u.hash = [this](const std::string& path, std::chrono::milliseconds deadline) {
            if (scope_held == 0)
                ++calls_outside_scope;
            hashed_paths.push_back(path);
            deadlines.push_back(deadline);
            return hasher(path, deadline);
        };
        silent = std::make_shared<Unanswered>(Unanswered::none);
        u.unanswered = [this, silent = silent] { return unanswered != Unanswered::none ? unanswered : *silent; };
        u.ops.list = [this, silent = silent, inner = u.ops.list](const std::string& d, std::size_t cap) {
            if (!mute_roots)
                return inner(d, cap);
            *silent = Unanswered::not_asked;
            fsw::ListResult r;
            r.error = true;
            return r;
        };
        u.ops.list_page = [this, silent = silent, inner = u.ops.list_page](
                              const std::string& d, const fsw::ListFloor& f, std::size_t cap,
                              const std::function<bool()>& stop) {
            if (mute_pages.contains(d)) {
                *silent = Unanswered::not_asked;
                fsw::ListResult r;
                r.error = true;
                return r;
            }
            if (!silent_dirs.contains(d))
                return inner(d, f, cap, stop);
            *silent = Unanswered::timed_out;
            fsw::ListResult r;
            r.error = true;
            return r;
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
    StepCtx ctx() const { return StepCtx{*db, boundary, fence, now, stop}; }
    SliceOutcome slice() {
        auto gov = governor();
        return enumerate_slice(ctx(), volume_id, unit, policy, gov, false, listing_dev,
                               step_state.notify[unit.volume_key]);
    }
    SyncResult sync() { return sync_volumes(ctx(), plan, excluded, fold_for(Os::linux_os)); }
    std::string volume_state(const std::string& key) {
        for (const auto& v : *db->volumes())
            if (v.volume_key == key)
                return to_string(v.state);
        return "absent";
    }
    StepState step_state;
    TickOutcome step() { return baseline_step(*db, boundary, step_state, stop, now); }
    /// A removal an exclusion change marked and the steps have not finished.
    bool removal_marked() { return text("SELECT count(*) FROM dirs WHERE doomed = 1") != "0"; }
    /// Runs the removal under `with` until nothing is marked (bounded).
    void drain(const WriteFence& with) {
        for (int i = 0; i < 200 && removal_marked(); ++i)
            REQUIRE(db->purge_doomed(with, volume_id, kPurgeBatchRows, 1).has_value());
    }
    /// Steps until the removal is finished (bounded).
    void finish_removal() {
        for (int i = 0; i < 200 && removal_marked(); ++i)
            (void)step();
    }
    std::set<int64_t> unsynced; // volumes a step did not confirm; the rest count as synced
    BatchOutcome batch() {
        std::vector<SyncedUnit> synced;
        for (const auto& v : *db->volumes())
            for (const ImprintUnit& u : plan.units)
                if (u.volume_key == v.volume_key && !unsynced.contains(v.volume_id))
                    synced.push_back({&u, v.volume_id, listing_dev});
        bool pass_began = false;
        return digest_batch(ctx(), synced, policy, limits, load.get(), pass_began);
    }
    /// Walks the whole volume, so every file is a pending row.
    void enumerate_all() {
        for (int i = 0; i < 20 && progress().phase == BaselinePhase::enumerating; ++i)
            REQUIRE(slice() != SliceOutcome::store_error);
    }
    /// One text value of the store (see raw_text), read while no write is open.
    std::string text(const char* sql) const { return raw_text(db_path(), sql); }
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

/// An absolute directory in the host's own spelling, for a list the store keeps: Windows takes only `X:/dir`.
/// For a list whose content the case does not match against the Rig's tree.
std::string host_dir(std::string posix) {
#ifdef _WIN32
    return "C:" + posix;
#else
    return posix;
#endif
}

/// The root of a tree a stored exclusion list names: the host's own spelling, so the list the store keeps and the
/// directories the walk lists are one spelling on every host.
std::string rig_root() { return host_dir("/r"); }

} // namespace

TEST_CASE("imprint baseline: a directory listed over several slices counts its unreadable entries once each",
          "[imprint][baseline]") {
    Rig r;
    for (int i = 0; i < 6; ++i)
        r.tree.add_file(std::format("/r/d/u{}", i), ""); // listed, and a stamp has no answer for them
    bool halt = false;
    int stamped = 0;
    r.stop = [&halt] { return halt; };
    r.on_stamp = [&] {
        if (++stamped % 2 == 0)
            halt = true; // every slice ends after two entries
    };
    int slices = 0;
    for (; slices < 20 && r.progress().phase == BaselinePhase::enumerating; ++slices) {
        halt = false;
        (void)r.slice();
    }
    CHECK(slices >= 3);
    CHECK(r.text("SELECT entries FROM coverage WHERE reason = 'entry_unreadable'") == "6");
}

TEST_CASE("imprint baseline: a walk that lost its position counts the same totals as one walk",
          "[imprint][baseline]") {
    Rig r;
    for (int i = 0; i < 6; ++i)
        r.tree.add_file(std::format("/r/d/u{}", i), "");
    bool halt = false;
    int stamped = 0;
    r.stop = [&halt] { return halt; };
    r.on_stamp = [&] {
        if (++stamped % 2 == 0)
            halt = true;
    };
    (void)r.slice(); // two entries counted, the position stored
    REQUIRE(r.text("SELECT entries FROM coverage WHERE reason = 'entry_unreadable'") == "2");
    {
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_exec(raw, "UPDATE baseline_progress SET walk_cursor = 'not-a-cursor'", nullptr, nullptr,
                             nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    for (int i = 0; i < 20 && r.progress().phase == BaselinePhase::enumerating; ++i) {
        halt = false;
        (void)r.slice();
    }
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.text("SELECT entries FROM coverage WHERE reason = 'entry_unreadable'") == "6");
}

TEST_CASE("imprint baseline: a volume whose pass ended an interval ago begins the next pass", "[imprint][baseline]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    r.add_file("/r/b", 12);
    const auto walk_to_end = [&] {
        (void)r.step();
        for (int i = 0; i < 50 && r.progress().phase == BaselinePhase::enumerating; ++i)
            (void)r.step();
        REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    };
    walk_to_end();
    CHECK(r.progress().pass == 1);
    const int64_t ended = r.now;
    CHECK(r.text("SELECT last_reconcile_at FROM volumes") == std::to_string(ended));

    // Inside the interval nothing starts.
    r.now = ended + kReconcileIntervalSeconds - 1;
    (void)r.step();
    CHECK(r.progress().pass == 1);

    // At the interval the next pass starts and walks.
    r.now = ended + kReconcileIntervalSeconds;
    walk_to_end();
    CHECK(r.progress().pass == 2);

    // A clock set back from the pass end starts the next pass at once.
    const int64_t second_end = r.now;
    r.now = second_end - 5;
    walk_to_end();
    CHECK(r.progress().pass == 3);
}

TEST_CASE("imprint baseline: a restart in the middle of a pass resumes the same pass", "[imprint][baseline]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    r.add_file("/r/b", 12);
    r.add_file("/r/c", 13);
    r.enumerate_all();
    r.now += kReconcileIntervalSeconds;
    bool halt = false;
    r.stop = [&halt] { return halt; };
    r.on_stamp = [&halt] { halt = true; }; // the slice ends after its first file
    (void)r.step();
    REQUIRE(r.progress().phase == BaselinePhase::enumerating);
    CHECK(r.progress().pass == 2);
    r.reopen();
    halt = false;
    r.on_stamp = nullptr;
    for (int i = 0; i < 50 && r.progress().phase == BaselinePhase::enumerating; ++i)
        (void)r.step();
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.progress().pass == 2);
}

TEST_CASE("imprint baseline: a volume reads building through its baseline and current only after a clean pass",
          "[imprint][baseline]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    r.add_file("/r/b", 12);
    const auto state = [&] { return r.text("SELECT state FROM volumes"); };
    const auto generation = [&] { return r.text("SELECT coverage_generation FROM volumes"); };
    r.enumerate_all();
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    CHECK(state() == "building"); // the baseline ended clean and the volume still reads building
    CHECK(generation() == "0");

    // The next pass walks: not current while it does, current when it ends with nothing left out.
    r.rewalk();
    CHECK(r.progress().pass == 2);
    CHECK(state() == "reconciling");
    bool halt = false;
    r.stop = [&halt] { return halt; };
    r.on_stamp = [&halt] { halt = true; };
    (void)r.slice();
    REQUIRE(r.progress().phase == BaselinePhase::enumerating);
    CHECK(state() == "reconciling");
    halt = false;
    r.on_stamp = nullptr;
    r.enumerate_all();
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    CHECK(state() == "current");
    CHECK(generation() == "2");

    // A later pass starts: current ends the moment it begins, and returns when it ends clean.
    r.rewalk();
    CHECK(state() == "reconciling");
    CHECK(generation() == "2");
    r.enumerate_all();
    CHECK(state() == "current");
    CHECK(generation() == "3");
}

TEST_CASE("imprint baseline: a pass that ended with a gap stays out of current until a pass ends clean",
          "[imprint][baseline]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    r.enumerate_all();
    r.rewalk();
    r.enumerate_all();
    REQUIRE(r.text("SELECT state FROM volumes") == "current"); // the same fixture reaches current without the row
    r.rewalk();
    REQUIRE(r.db->record_coverage(r.volume_id, "/r", CoverageKind::gap, "plan_partial", 0, r.now).has_value());
    r.enumerate_all();
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.text("SELECT state FROM volumes") == "reconciling");
    CHECK(r.text("SELECT coverage_generation FROM volumes") == "2"); // the last clean pass stays where it was
}

TEST_CASE("imprint baseline: a pass whose last slice doomed a vanished directory reads current when the purge ends",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a/x", 11);
    r.add_file("/r/b/z", 12);
    r.enumerate_all();
    r.rewalk();
    r.remove("/r/b/z");
    r.remove("/r/b");
    r.tree.dirs.erase("/r/b");
    r.enumerate_all();
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    REQUIRE(r.removal_marked());
    CHECK(r.text("SELECT state FROM volumes") == "reconciling"); // the pass ended with a removal still to finish
    r.drain(r.fence);
    CHECK(r.text("SELECT state FROM volumes") == "current");
    CHECK(r.text("SELECT coverage_generation FROM volumes") == "2");
    CHECK(r.progress().pass == 2); // no further pass was needed
}

TEST_CASE("imprint baseline: a clean pass with files still pending reads current, and the answer is partial until they are hashed",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 11);
    r.add_file("/r/b", 12);
    r.enumerate_all();
    r.rewalk();
    r.enumerate_all();
    CHECK(r.text("SELECT state FROM volumes") == "current");
    const auto before = verdict_of(*r.db->device_facts());
    CHECK_FALSE(before.complete);
    CHECK(before.count(Reason::pending) == 2);
    CHECK(r.batch() == BatchOutcome::pass_done);
    const auto after = verdict_of(*r.db->device_facts());
    CHECK(after.count(Reason::pending) == 0);
    CHECK(after.complete);
    CHECK(r.text("SELECT state FROM volumes") == "current");
}

TEST_CASE("imprint baseline: a walk over a volume removes the names it does not list", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a/x", 11);
    r.add_file("/r/a/y", 12);
    r.add_file("/r/b/z", 13);
    r.enumerate_all();
    REQUIRE(*r.db->entry_count() == 3);

    // A deleted file: its name and the file go, the others stay.
    r.remove("/r/a/y");
    r.rewalk();
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 2);
    CHECK(r.text("SELECT count(*) FROM files") == "2");

    // A file replaced by a link: the name holds a link, not a file.
    r.remove("/r/a/x");
    r.tree.add_link("/r/a/x");
    r.rewalk();
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 1);

    // A deleted subdirectory: its directory is marked, and its rows go in batches.
    r.remove("/r/b");
    r.tree.dirs.erase("/r/b");
    r.rewalk();
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(r.removal_marked());
    r.drain(r.fence);
    CHECK(*r.db->entry_count() == 0);
}

TEST_CASE("imprint baseline: a name deleted before a directory the slice ended inside is removed in that slice",
          "[imprint][baseline]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    r.add_file("/r/b", 12);
    r.add_file("/r/d/x", 13);
    r.add_file("/r/d/y", 14);
    r.add_file("/r/z", 15);
    r.enumerate_all();
    REQUIRE(*r.db->entry_count() == 5);

    r.remove("/r/a");
    r.rewalk();
    bool halt = false;
    int stamped = 0;
    r.stop = [&halt] { return halt; };
    r.on_stamp = [&] {
        if (++stamped == 2)
            halt = true; // b, then x: the slice ends inside /r/d
    };
    CHECK(r.slice() == SliceOutcome::more);
    CHECK(r.progress().phase == BaselinePhase::enumerating);
    // The page of /r was seen through d: a is gone though the pass has not reached z.
    CHECK(*r.db->entry_count() == 4);

    halt = false;
    r.enumerate_all();
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(*r.db->entry_count() == 4);
}

TEST_CASE("imprint baseline: an unreadable directory keeps its rows and gets its failed row", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a/x", 11);
    r.add_file("/r/a/y", 12);
    r.enumerate_all();
    r.tree.dirs.erase("/r/a"); // the listing of /r/a now fails
    r.rewalk();
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 2);
    CHECK(has(r.coverage_of_volume(), "failed dir_unreadable /r/a"));
}

TEST_CASE("imprint baseline: a directory that held more than a batch of names is emptied over several slices",
          "[imprint][baseline]") {
    Rig r;
    const int total = 3 * static_cast<int>(kPurgeBatchRows) + 1;
    for (int i = 0; i < total; ++i)
        r.add_file(std::format("/r/big/f{:05}", i), static_cast<std::uint64_t>(100 + i));
    r.enumerate_all();
    REQUIRE(*r.db->entry_count() == total);
    for (int i = 0; i < total; ++i)
        r.remove(std::format("/r/big/f{:05}", i));
    r.rewalk();
    const std::string cursor_before = r.progress().walk_cursor;
    for (int slice = 1; slice <= 3; ++slice) {
        INFO("slice " << slice);
        CHECK(r.slice() == SliceOutcome::removing);
        CHECK(*r.db->entry_count() == total - slice * static_cast<int>(kPurgeBatchRows));
        CHECK(r.progress().walk_cursor == cursor_before); // the position stands
        CHECK(r.progress().stalls == 0);
        if (slice == 2)
            r.reopen(); // a stop between batches resumes where it was
    }
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 0);
}

TEST_CASE("imprint baseline: a slice stores every name, a hard link as two names of one file", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a/x", 11);
    r.add_file("/r/b/y", 11); // a hard link to the first
    r.add_file("/r/b/z", 12);
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 3);
    CHECK(r.db->pending_batch(0, 0, 100)->size() == 2); // two files
    std::error_code wal_ec; // the slice's log is folded back, so the next admission does not count it
    const auto wal = stdfs::file_size(r.db_path().string() + "-wal", wal_ec);
    CHECK((wal_ec || wal == 0));
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.progress().stalls == 0);
    // every filesystem call saw the scope guard held, and it was released before the store was written
    CHECK(r.calls_outside_scope == 0);
    CHECK(r.releases == 1);
    CHECK(r.scope_held == 0);
}

TEST_CASE("imprint baseline: a name that is not UTF-8 is stored and hashed by its own bytes", "[imprint][baseline]") {
    Rig r;
    const std::string name = "/r/caf\xe9";
    r.add_file(name, 7);
    r.enumerate_all();
    CHECK(*r.db->entry_count() == 1);
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(has(r.hashed_paths, name));
}

TEST_CASE("imprint baseline: a slice with a read that did not answer stores nothing", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    r.unanswered = Unanswered::not_asked;
    CHECK(r.slice() == SliceOutcome::unanswered);
    CHECK(*r.db->entry_count() == 0);
    CHECK(r.progress().phase == BaselinePhase::enumerating);
    CHECK(r.progress().stalls == 0);
    r.unanswered = Unanswered::none;
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 1);
}

TEST_CASE("imprint baseline: a read that never starts is reported as a failed row after three slices",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    r.unanswered = Unanswered::not_asked;
    for (int attempt = 1; attempt <= 2; ++attempt) {
        CHECK(r.slice() == SliceOutcome::unanswered);
        CHECK(r.progress().idle_slices == attempt);
        CHECK(r.coverage_of_volume().empty());
    }
    CHECK(r.slice() == SliceOutcome::unanswered);
    CHECK(has(r.coverage_of_volume(), "failed read_not_started /r"));
    CHECK(r.progress().stalls == 0);
    CHECK(r.progress().phase == BaselinePhase::enumerating); // the walk is not ended: it never started
    r.unanswered = Unanswered::none;
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(r.progress().idle_slices == 0);
    CHECK(*r.db->entry_count() == 1);
}

TEST_CASE("imprint baseline: a volume whose read never starts is passed over, and the next volume is walked",
          "[imprint][baseline][volumes]") {
    Rig r;
    const ImprintUnit second{"ext4\x1f/\x1f/s", "/s", "ext4", "/s", {}};
    r.plan.units.push_back(second);
    r.listing_ids["/r"] = 77;
    r.listing_ids["/s"] = 88;
    r.add_file("/r/a", 1);
    r.add_file("/s/b", 2);
    r.mute_pages = {"/r"};
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.text("SELECT group_concat(name) FROM paths") == "b"); // the second volume was walked
    CHECK(r.progress().stalls == 0);                              // and the first left as it stood
    CHECK(r.coverage_of_volume().empty());
}

TEST_CASE("imprint baseline: a root read that never starts writes nothing for the volume",
          "[imprint][baseline][volumes]") {
    Rig r;
    const ImprintUnit fresh{"ext4\x1f/\x1f/s", "/s", "ext4", "/s", {}};
    r.plan.units.push_back(fresh);
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    r.mute_roots = true;
    const auto result = r.sync();
    CHECK(result.outcome == SyncOutcome::synced);
    CHECK(result.units.empty());
    CHECK(r.volume_state(fresh.volume_key) == "absent");
    CHECK(r.coverage_of_volume().empty());
    r.mute_roots = false;
    r.scope_refused = true; // no thread scope: the read is not made either
    CHECK(r.sync().units.empty());
    CHECK(r.volume_state(fresh.volume_key) == "absent");
    CHECK(r.coverage_of_volume().empty());
}

TEST_CASE("imprint baseline: a directory that keeps running past its deadline is left as a gap and the walk goes on",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.add_file("/r/slow/x", 2);
    r.add_file("/r/z", 3);
    r.silent_dirs = {"/r/slow"};
    for (int attempt = 1; attempt < 3; ++attempt) {
        CHECK(r.slice() == SliceOutcome::unanswered);
        CHECK(r.progress().stalls == attempt);
        CHECK(*r.db->entry_count() == 0);
    }
    CHECK(r.slice() == SliceOutcome::more); // the third time the slice is kept
    CHECK(r.progress().stalls == 0);
    CHECK(has(r.coverage_of_volume(), "failed dir_unreadable /r/slow"));
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 2);
}

TEST_CASE("imprint baseline: no walk or hash starts when the shell cannot make filesystem work safe",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    r.scope_refused = true;
    CHECK(r.slice() == SliceOutcome::store_error);
    CHECK(*r.db->entry_count() == 0);
    CHECK(r.progress().phase == BaselinePhase::enumerating);
    CHECK(r.calls_outside_scope == 0);
    // with the scope back, the same volume walks and hashes
    r.scope_refused = false;
    r.enumerate_all();
    r.scope_refused = true;
    CHECK(r.batch() == BatchOutcome::yielded);
    CHECK(r.hashed_paths.empty());
}

TEST_CASE("imprint baseline: nothing in the store's own directory is stored, whatever its name",
          "[imprint][baseline]") {
    Rig r;
    r.policy = ExclusionPolicy{{}, {"/r/data"}, fold_for(Os::linux_os)};
    r.add_file("/r/data/kv_store.db", 21);
    r.add_file("/r/data/agent.key", 22);
    r.add_file("/r/data/sub/token", 23);
    r.add_file("/r/keep/a", 24);
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 1);
    CHECK(r.hashed_paths.empty());
    CHECK(has(r.coverage_of_volume(), "excluded own_store /r/data"));
    // A stored name under it is passed over by the digest pass as well.
    r.enumerate_all();
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(has(r.hashed_paths, "/r/keep/a"));
    CHECK_FALSE(has(r.hashed_paths, "/r/data/kv_store.db"));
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

TEST_CASE("imprint baseline: a baseline stopped part way reads building, and no answer built from it is complete",
          "[imprint][baseline][verdict]") {
    Rig r;
    for (int i = 0; i < 5; ++i)
        r.add_file("/r/f" + std::to_string(i), 100 + static_cast<std::uint64_t>(i));
    r.stop = [&r] { return r.stamp_calls >= 2; };
    REQUIRE(r.slice() == SliceOutcome::more); // stopped between two files: the baseline has not reached its end
    CHECK(r.text("SELECT state FROM volumes") == "building");
    const auto verdict = verdict_of(*r.db->device_facts());
    CHECK_FALSE(verdict.complete);
    CHECK(verdict.count(Reason::reconciling) == 1);

    // The answer a lookup builds from the same store says so, and a digest it does not hold is not read as absent.
    FindRequest request;
    request.digests.push_back(Sha256Digest{});
    const auto answer = answer_find(request, r.db->answer_snapshot(request.digests, AnswerRead{.quota = 3}),
                                    [](const std::string&) { return false; });
    CHECK_FALSE(answer.complete);
    REQUIRE(answer.rows.size() >= 2);
    const auto& coverage = answer.rows[answer.rows.size() - 2];
    CHECK(coverage.starts_with("coverage|partial|"));
    CHECK(coverage.find("reconciling=1") != std::string::npos);
    const auto state = answer_state(answer.rows);
    CHECK(state.known);
    CHECK_FALSE(state.absent_is_certain());
}

TEST_CASE("imprint baseline: a full store keeps the earlier position and is no stall",
          "[imprint][baseline]") {
    Rig r;
    REQUIRE(r.db->apply_budget(kMiB).has_value());
    for (int i = 0; i < 1500; ++i)
        r.add_file("/r/" + std::string(250, 'a' + i % 20) + std::to_string(i), 1000 + static_cast<std::uint64_t>(i));
    const BaselineProgress before = r.progress();
    for (int attempt = 0; attempt < 4; ++attempt) // more refusals than a walk may stall
        CHECK(r.slice() == SliceOutcome::no_space);
    CHECK(*r.db->entry_count() == 0);
    const BaselineProgress after = r.progress();
    CHECK(after.walk_cursor == before.walk_cursor);
    CHECK(after.stalls == before.stalls);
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
        const SliceOutcome out = enumerate_slice(r.ctx(), r.volume_id, r.unit, r.policy, gov, false, r.listing_dev,
                                                 r.step_state.notify[r.unit.volume_key]);
        INFO(attempt);
        CHECK(out == (attempt < 3 ? SliceOutcome::more : SliceOutcome::stalled));
        CHECK(r.progress().idle_slices == attempt); // slices that moved nothing, apart from deadline stalls
        CHECK(r.progress().stalls == 0);
    }
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(has(r.coverage_of_volume(), "gap walk_stalled /r"));
}

TEST_CASE("imprint baseline: two deadline stalls and one idle slice do not end the walk", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.add_file("/r/slow/x", 2);
    r.silent_dirs = {"/r/slow"};
    for (int attempt = 1; attempt <= 2; ++attempt) {
        CHECK(r.slice() == SliceOutcome::unanswered);
        CHECK(r.progress().stalls == attempt);
    }
    // the volume answers again; one slice then runs out of time before it moves
    r.silent_dirs.clear();
    r.limits.slice = 1ms;
    auto gov = r.governor();
    r.tree.clock += 10ms;
    CHECK(enumerate_slice(r.ctx(), r.volume_id, r.unit, r.policy, gov, false, r.listing_dev,
                          r.step_state.notify[r.unit.volume_key]) == SliceOutcome::more);
    CHECK(r.progress().stalls == 2);
    CHECK(r.progress().idle_slices == 1);
    CHECK(r.progress().phase == BaselinePhase::enumerating);
    CHECK_FALSE(has(r.coverage_of_volume(), "gap walk_stalled /r"));
    // a slice that moves clears both counts
    r.limits.slice = 1000ms;
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(r.progress().stalls == 0);
    CHECK(r.progress().idle_slices == 0);
}

TEST_CASE("imprint baseline: a store that refuses the stall count ends the slice as full, not unanswered",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/slow/x", 2);
    r.silent_dirs = {"/r/slow"};
    {
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_exec(raw,
                             "CREATE TRIGGER yuzu_test_full BEFORE UPDATE ON baseline_progress WHEN "
                             "NEW.stalls <> OLD.stalls BEGIN "
                             "SELECT RAISE(ABORT, 'database or disk is full'); END",
                             nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    CHECK(r.slice() == SliceOutcome::no_space);
    CHECK(r.progress().stalls == 0);
}

TEST_CASE("imprint baseline: a stop that ends a slice before it moves is not a stall", "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1);
    // The stop turns true once the root is listed and before any entry is stamped: the walk was running and
    // moved nothing, so it is the stop that ended it, which is no stall.
    r.stop = [&r] { return !r.tree.page_calls.empty(); };
    CHECK(r.slice() == SliceOutcome::more);
    CHECK_FALSE(r.tree.page_calls.empty());
    CHECK(r.stamp_calls == 0);
    CHECK(r.progress().stalls == 0);
    CHECK(*r.db->entry_count() == 0);
}

TEST_CASE("imprint baseline: a walk slice another volume answers stores nothing and leaves the position",
          "[imprint][baseline]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.boundary.slice_entries = 16; // a slice ends with files left
    for (std::uint64_t i = 0; i < 18; ++i)
        r.add_file("/r/f" + std::to_string(1000 + i), 100 + i);
    const bool resumed = GENERATE(false, true);
    if (resumed)
        REQUIRE(r.slice() == SliceOutcome::more);
    const std::string cursor = r.progress().walk_cursor;
    const int64_t entries = *r.db->entry_count();
    const auto coverage = r.coverage_of_volume();
    r.listing_devs["/r"] = 9; // another volume answers the root
    CHECK(r.slice() == SliceOutcome::stale);
    CHECK(r.progress().walk_cursor == cursor);
    CHECK(r.progress().phase == BaselinePhase::enumerating);
    CHECK(*r.db->entry_count() == entries);
    CHECK(r.coverage_of_volume() == coverage);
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

TEST_CASE("imprint baseline: one slice that lost its position and dropped gaps stores both gap rows",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.stop = [&r] { return r.stamp_calls >= 1; };
    REQUIRE(r.slice() == SliceOutcome::more);
    BaselineProgress damaged = r.progress();
    damaged.walk_cursor = "fs1.not-a-cursor";
    REQUIRE(r.db->apply_enumeration(r.fence, r.volume_id, {}, {}, damaged, r.now).value() == EnumerationStore::stored);
    for (std::size_t i = 0; i <= fsw::kMaxOrderedGaps; ++i) { // one gap past what the walk keeps
        const std::string name = "g" + std::to_string(i);
        r.tree.add_dir("/r/" + name);
        for (auto& e : r.tree.dirs["/r"])
            if (e.name == name)
                e.gap = fsr::GapCause::other_device;
    }
    r.stop = [] { return false; };
    CHECK(r.slice() != SliceOutcome::store_error);
    CHECK(has(r.coverage_of_volume(), "gap position_lost /r"));
    CHECK(has(r.coverage_of_volume(), "gap gaps_dropped /r"));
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
    CHECK(has(r.coverage_of_volume(), "excluded placeholder /r")); // the directory that holds the cloud file
}

TEST_CASE("imprint baseline: the cloud files of a directory add up over the slices that walk it", "[imprint][baseline]") {
    Rig r;
    r.add_placeholder("/r/a.doc", 71);
    r.add_placeholder("/r/b.doc", 72);
    r.stop = [&r] { return r.stamp_calls >= 1; };
    CHECK(r.slice() == SliceOutcome::more);
    r.stop = [] { return false; };
    CHECK(r.slice() == SliceOutcome::finished);
    for (const auto& row : *r.db->coverage(r.volume_id))
        if (row.reason == "placeholder")
            CHECK(row.entries == 2);
    CHECK(has(r.coverage_of_volume(), "excluded placeholder /r"));
}

TEST_CASE("imprint baseline: an entry the stamp finds to be a link is no row and no unreadable count",
          "[imprint][baseline]") {
    Rig r;
    r.add_file("/r/real", 1);
    r.add_file("/r/swapped", 2);
    r.links.insert("/r/swapped");
    CHECK(r.slice() == SliceOutcome::finished);
    CHECK(*r.db->entry_count() == 1);
    CHECK(r.coverage_of_volume().empty());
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

TEST_CASE("imprint baseline: one slice stores at most kSliceEntries names", "[imprint][baseline]") {
    // The row bound is what keeps a slice's log inside the allowance (the static_assert beside it).
    Rig r;
    for (std::size_t i = 0; i < 2 * kSliceEntries; ++i)
        r.add_file("/r/f" + std::to_string(i), 5000 + static_cast<std::uint64_t>(i));
    CHECK(r.slice() == SliceOutcome::more);
    CHECK(*r.db->entry_count() == static_cast<std::int64_t>(kSliceEntries));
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
    CHECK(stored < 200); // the byte bound, not the row bound, ended it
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
    row.continuity = continuity_of(st);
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
    CHECK(classify(row, answer_of(HashKind::ok, st, st), 1).kind == Kind::hashed);

    // the file moved under the read
    fsd::FileStamp moved = st;
    moved.mtime_s += 1;
    const Verdict changed = classify(row, answer_of(HashKind::ok, st, moved), 1);
    CHECK(changed.kind == Kind::pending);
    CHECK(changed.reason == "changed");
    fsd::FileStamp grown = st;
    grown.size += 1;
    CHECK(classify(row, answer_of(HashKind::ok, st, grown), 1).reason == "changed");
    fsd::FileStamp touched = st;
    touched.ctime_s += 1;
    CHECK(classify(row, answer_of(HashKind::ok, st, touched), 1).reason == "changed");

    // another file at the path: its id, or its creation time, is not the row's
    const fsd::FileStamp other = stamp_of(43, 100, 1'700'000'000, 1'600'000'000);
    CHECK(classify(row, answer_of(HashKind::ok, other, other), 1).reason == "identity_mismatch");
    const fsd::FileStamp reborn = stamp_of(42, 100, 1'700'000'000, 1'650'000'000);
    CHECK(classify(row, answer_of(HashKind::ok, reborn, reborn), 1).reason == "identity_mismatch");
}

TEST_CASE("imprint baseline: a file is judged against the listing's device with distinct 64-bit and 32-bit serials",
          "[imprint][baseline][classify]") {
    fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000, 1'600'000'000);
    st.dev = 0x1122334455667788ULL; // a 64-bit device serial
    const PendingFile row = row_of(st);
    CHECK(judge_row(row, st, 0x1122334455667788ULL) == Unchanged::same);
    // the listing's device is the half of the serial a 32-bit field keeps: another volume, not the same one
    CHECK(judge_row(row, st, 0x55667788ULL) == Unchanged::other_volume);
}

TEST_CASE("imprint baseline: a tag write's own change-time move is recorded, any other change is refreshed",
          "[imprint][baseline][classify][tag]") {
    using Kind = Verdict::Kind;
    const fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000, 1'600'000'000);
    const PendingFile row = row_of(st);
    fsd::FileStamp after_write = st; // the stamp the confirming hash held stable after the set
    after_write.ctime_s += 5;
    HashAnswer written = answer_of(HashKind::ok, after_write, after_write);
    written.tag = "written";
    CHECK(classify(row, written, 1).kind == Kind::hashed);
    // The same stamps with no tag set are a change the file made itself.
    HashAnswer untagged = written;
    untagged.tag = "none";
    CHECK(classify(row, untagged, 1).kind == Kind::refresh);
    // A written tag does not excuse a moved size or modification time.
    fsd::FileStamp grown = after_write;
    grown.size += 1;
    HashAnswer grew = answer_of(HashKind::ok, grown, grown);
    grew.tag = "written";
    CHECK(classify(row, grew, 1).kind == Kind::refresh);
    fsd::FileStamp touched = after_write;
    touched.mtime_s += 1;
    HashAnswer edited = answer_of(HashKind::ok, touched, touched);
    edited.tag = "written";
    CHECK(classify(row, edited, 1).kind == Kind::refresh);
    // The kept and refused states set nothing, so they excuse nothing either.
    for (const std::string_view tag : {"kept", "timeout", "access_denied"}) {
        HashAnswer a = answer_of(HashKind::ok, after_write, after_write);
        a.tag = tag;
        CHECK(classify(row, a, 1).kind == Kind::refresh);
    }
}

TEST_CASE("imprint baseline: a row that differs from what was hashed is refreshed, not recorded",
          "[imprint][baseline][classify]") {
    using Kind = Verdict::Kind;
    const fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000, 1'600'000'000);
    fsd::FileStamp fewer = st; // the row was stored for fewer bytes
    fewer.size = 99;
    PendingFile row = row_of(fewer);
    const Verdict size = classify(row, answer_of(HashKind::ok, st, st), 1);
    CHECK(size.kind == Kind::refresh);
    CHECK(size.stamp == st);
    fsd::FileStamp older = st;
    older.mtime_s -= 1;
    CHECK(classify(row_of(older), answer_of(HashKind::ok, st, st), 1).kind == Kind::refresh);
    // only the change time differs from what the row stored, and the read did not move it: the same decision as the
    // stamp before the hash makes (`judge_unchanged`), so the row is refreshed, not recorded
    fsd::FileStamp earlier_change = st;
    earlier_change.ctime_s -= 1;
    CHECK(classify(row_of(earlier_change), answer_of(HashKind::ok, st, st), 1).kind == Kind::refresh);
    // a row stored with no creation time learns it from the stamp
    row = row_of(stamp_of(42, 100, 1'700'000'000));
    CHECK_FALSE(row.incarnation_known);
    CHECK(classify(row, answer_of(HashKind::ok, st, st), 1).kind == Kind::refresh);
}

TEST_CASE("imprint baseline: two unknown creation times claim no match beyond id, size and time",
          "[imprint][baseline][classify]") {
    using Kind = Verdict::Kind;
    const fsd::FileStamp st = stamp_of(42, 100, 1'700'000'000);
    const PendingFile row = row_of(st);
    CHECK_FALSE(row.incarnation_known);
    CHECK(classify(row, answer_of(HashKind::ok, st, st), 1).kind == Kind::hashed);
    // the same id with other bytes' metadata is a refresh, never a hash
    fsd::FileStamp bigger = st;
    bigger.size = 101;
    CHECK(classify(row, answer_of(HashKind::ok, bigger, bigger), 1).kind == Kind::refresh);
    // another id is a mismatch even with no creation times at all
    const fsd::FileStamp other = stamp_of(7, 100, 1'700'000'000);
    CHECK(classify(row, answer_of(HashKind::ok, other, other), 1).reason == "identity_mismatch");
    // a zero-byte file is an ordinary file
    const fsd::FileStamp empty = stamp_of(9, 0, 1'700'000'000);
    CHECK(classify(row_of(empty), answer_of(HashKind::ok, empty, empty), 1).kind == Kind::hashed);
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
                          Case{HashKind::changed, Kind::pending, "changed"},
                          Case{HashKind::timeout, Kind::pending, "timeout"},
                          Case{HashKind::busy, Kind::busy, ""},
                          Case{HashKind::sharing_violation, Kind::pending, "sharing_violation"},
                          Case{HashKind::placeholder, Kind::skipped, "placeholder"},
                          Case{HashKind::link, Kind::skipped, "link"},
                          Case{HashKind::not_regular, Kind::skipped, "not_regular"},
                          Case{HashKind::mount_refused, Kind::skipped, "mount_refused"},
                          Case{HashKind::access_denied, Kind::unreadable, "access_denied"},
                          Case{HashKind::read_failure, Kind::unreadable, "read_failure"}}) {
        INFO(c.reason);
        // whatever the stamps say, a refused or failed read is its own verdict
        const Verdict v = classify(row, answer_of(c.kind, st, stamp_of(1, 1, 1)), 1);
        CHECK(v.kind == c.verdict);
        CHECK(v.reason == c.reason);
    }
}

namespace {
/// The pacing value of a hash at one duty and one busy pause.
fsr::GovernorLimits paced_at(unsigned duty, std::chrono::milliseconds busy_pause) {
    fsr::GovernorLimits limits;
    limits.duty_percent = duty;
    limits.load.busy_pause = busy_pause;
    return limits;
}
} // namespace

TEST_CASE("imprint baseline: a paced hash gets the unscaled deadline at full duty and a stretched one below it",
          "[imprint][baseline][classify]") {
    using std::chrono::milliseconds;
    namespace win = yuzu::agent::win;
    for (const std::uint64_t size : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{64} << 20}) {
        INFO(size);
        CHECK(paced_hash_deadline(size, paced_at(100, 0ms)) == win::handle_hash_deadline(size));
        CHECK(paced_hash_deadline(size, paced_at(50, 0ms)) == win::handle_hash_deadline(size) * 2);
    }
    CHECK(paced_hash_deadline(0, paced_at(100, 0ms)) == milliseconds{2000});
    // a huge file is clamped to what one batch's governor can pace
    const auto cap = fsr::kMaxSlice - kDigestBatchWindow;
    CHECK(paced_hash_deadline(~0ull, paced_at(50, 0ms)) == cap);
    CHECK(paced_hash_deadline(~0ull, paced_at(100, 0ms)) <= cap);
    CHECK(paced_hash_deadline(1ull << 40, paced_at(1, 0ms)) == cap);
    // a duty of zero is read as the gentlest setting, never divided by
    CHECK(paced_hash_deadline(1, paced_at(0, 0ms)) == paced_hash_deadline(1, paced_at(1, 0ms)));
}

TEST_CASE("imprint baseline: a hash's deadline allows the busy pause the pacer adds before each read",
          "[imprint][baseline][classify]") {
    using std::chrono::milliseconds;
    // one read for a file below the pace block, one more for each full block
    CHECK(paced_hash_deadline(0, paced_at(100, 1000ms)) == milliseconds{2000 + 1000});
    CHECK(paced_hash_deadline(kHashPaceBytes, paced_at(100, 1000ms)) ==
          paced_hash_deadline(kHashPaceBytes, paced_at(100, 0ms)) + 2000ms);
    // the pause stretches the duty-scaled budget, and a later pace setting reaches both
    CHECK(paced_hash_deadline(0, paced_at(50, 500ms)) == milliseconds{4000 + 500});
    // a zero or negative pause adds nothing
    CHECK(paced_hash_deadline(5 * kHashPaceBytes, paced_at(100, 0ms)) ==
          paced_hash_deadline(5 * kHashPaceBytes, paced_at(100, -3000ms)));
    CHECK(paced_hash_deadline(0, paced_at(100, -1ms)) == milliseconds{2000});
    // a pause the file's reads would multiply past the batch's room ends at the cap, never past it or wrapped
    const auto cap = fsr::kMaxSlice - kDigestBatchWindow;
    CHECK(paced_hash_deadline(1ull << 40, paced_at(100, 1000ms)) == cap);
    CHECK(paced_hash_deadline(~0ull, paced_at(100, fsr::kMaxSlice)) == cap);
    CHECK(paced_hash_deadline(64 * 1024 * 1024, paced_at(100, 1000ms)) <= cap);
}

// ---- digesting what was enumerated ----

namespace {

/// "state/reason/sha256-is-null" of the file with this one name.
std::string file_state(Rig& r, const std::string& name) {
    return r.text(("SELECT f.hash_state || '/' || f.hash_reason || '/' || (f.sha256 IS NULL) FROM files f "
                   "JOIN paths p ON p.file_row = f.file_row WHERE p.name = '" + name + "'")
                      .c_str());
}

} // namespace

TEST_CASE("imprint baseline: a batch hashes pending files smallest first and records each digest",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/big", 1, 300);
    r.add_file("/r/small", 2, 5);
    r.add_file("/r/mid", 3, 40);
    r.enumerate_all();
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/small", "/r/mid", "/r/big"});
    for (const char* name : {"big", "small", "mid"})
        CHECK(file_state(r, name) == "hashed//0");
    CHECK(r.text("SELECT hex(sha256) FROM files LIMIT 1") == std::string(64, '1'));
    CHECK(r.text("SELECT length(continuity) FROM files LIMIT 1") == "41");
    CHECK(r.text("SELECT hashed_at FROM files LIMIT 1") == "1000");
    // the position is back at the start and the pass is stamped
    CHECK(*r.db->digest_cursor() == DigestCursor{0, 0, 1000, 1000});
    // a hash is paced by its own size, at the governor's duty, and runs under the scope guard
    REQUIRE(r.deadlines.size() == 3);
    CHECK(r.deadlines[0] == paced_hash_deadline(5, r.limits));
    CHECK(r.deadlines[2] == paced_hash_deadline(300, r.limits));
    CHECK(r.calls_outside_scope == 0);
}

TEST_CASE("imprint baseline: a file read from another device than the volume's root is not hashed to a digest",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.enumerate_all();
    r.stamps.at("/r/a").dev = 2; // only the device differs: the id, size and times are all the row's own
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "pending/volume_mismatch/1");
    CHECK(r.text("SELECT count(*) FROM files WHERE sha256 IS NOT NULL") == "0");
    CHECK(r.hashed_paths.empty()); // the stamp told it: no byte was asked for
    r.stamps.at("/r/a").dev = 1; // read from the root's own device again
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(r.hashed_paths.size() == 1);
}

TEST_CASE("imprint baseline: a path that names another file at hash time is told by its stamp and never read",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.enumerate_all();
    r.stamps.at("/r/a").id = 2; // another file took the name
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "pending/identity_mismatch/1");
    CHECK(r.hashed_paths.empty());
    CHECK(r.batch() == BatchOutcome::pass_done); // each pass finds the same answer without a read
    CHECK(file_state(r, "a") == "pending/identity_mismatch/1");
    CHECK(r.hashed_paths.empty());
    CHECK(r.text("SELECT count(*) FROM files WHERE sha256 IS NOT NULL") == "0");
}

TEST_CASE("imprint baseline: a digest pass that ends settles each volume from its facts", "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 11);
    r.enumerate_all();
    {
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_exec(raw, "UPDATE volumes SET state = 'current'", nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.text("SELECT state FROM volumes") == "building"); // only the baseline has run: never current
}

TEST_CASE("imprint baseline: a pass over nothing pending still begins and ends", "[imprint][baseline][digest]") {
    Rig r;
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(*r.db->digest_cursor() == DigestCursor{0, 0, 1000, 1000});
}

TEST_CASE("imprint baseline: a pass of more files than a batch is stamped once, from its first batch",
          "[imprint][baseline][digest]") {
    Rig r;
    for (int i = 0; i < 40; ++i)
        r.add_file("/r/f" + std::to_string(i), 100 + static_cast<std::uint64_t>(i), 10 + static_cast<std::uint64_t>(i));
    r.enumerate_all();
    CHECK(r.batch() == BatchOutcome::more);
    CHECK(r.hashed_paths.size() == static_cast<std::size_t>(kDigestBatchFiles));
    r.now = 2'000;
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.hashed_paths.size() == 40);
    CHECK(std::set<std::string>(r.hashed_paths.begin(), r.hashed_paths.end()).size() == 40); // none twice
    CHECK(*r.db->digest_cursor() == DigestCursor{0, 0, 1000, 2000});
}

TEST_CASE("imprint baseline: a file that changed under the hash stays pending, with no digest, pass after pass",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::ok;
        a.sha256.fill(0x22);
        a.before = a.after = r.stamps.at(path);
        a.after.mtime_ns += 1;
        return a;
    };
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "pending/changed/1");
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "pending/changed/1");
    CHECK(r.hashed_paths.size() == 2);
}

TEST_CASE("imprint baseline: a row re-armed between the hash and the record is not given the digest",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        auto other = r.stamps.at(path);
        other.size += 1; // another sighting stored other bytes' metadata for the row
        const FileInfo moved = file_info_of(r.volume_id, other);
        REQUIRE(r.db->put_file(moved).has_value());
        HashAnswer a;
        a.kind = HashKind::ok;
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(r.text("SELECT size FROM files") == "11");
}

TEST_CASE("imprint baseline: a row whose metadata differs from the file is refreshed and hashed on the next pass",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.stamps["/r/a"].size = 11; // the file grew after it was enumerated
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.text("SELECT size FROM files") == "11");
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(r.db->digest_cursor()->after_size == 0); // the pass ended, but the file was not hashed
    CHECK(r.hashed_paths.empty());                 // a row refreshed in this step is not read in it
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(r.hashed_paths.size() == 1);
}

TEST_CASE("imprint baseline: a volume restored with the same identity rehashes the files that differ and writes nothing for the rest",
          "[imprint][baseline][restore]") {
    Rig r;
    r.add_file("/r/same", 1, 10);
    r.add_file("/r/grown", 2, 20);
    r.add_file("/r/touched", 3, 30);
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    for (const char* name : {"same", "grown", "touched"})
        REQUIRE(file_state(r, name) == "hashed//0");
    const auto row_of_same = [&] {
        return r.text("SELECT hash_state || '/' || hashed_at || '/' || changed_at || '/' || size || '/' || "
                      "hex(sha256) FROM files f JOIN paths p ON p.file_row = f.file_row WHERE p.name = 'same'");
    };
    const std::string kept = row_of_same();

    // The volume comes back from a copy: the same device, the same file ids, the same names; two of the files
    // hold other sizes and times than the rows were read at.
    r.stamps["/r/grown"].size = 21;
    r.stamps["/r/touched"].mtime_s += 5;
    r.rewalk();
    r.enumerate_all();
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);

    // The rows the evidence says differ are armed again with no digest; the one it says is unchanged is not
    // rewritten.
    CHECK(file_state(r, "grown") == "pending//1");
    CHECK(file_state(r, "touched") == "pending//1");
    CHECK(row_of_same() == kept);
    CHECK(file_state(r, "same") == "hashed//0");

    r.hashed_paths.clear();
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/grown", "/r/touched"}); // only what differs is read again
    CHECK(file_state(r, "grown") == "hashed//0");
    CHECK(file_state(r, "touched") == "hashed//0");
    CHECK(row_of_same() == kept);
}

TEST_CASE("imprint baseline: a refused, skipped or failed read is stored with its reason and no digest",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/t", 1, 1);
    r.add_file("/r/l", 2, 2);
    r.add_file("/r/d", 3, 3);
    r.enumerate_all();
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = path == "/r/t" ? HashKind::timeout : path == "/r/l" ? HashKind::link : HashKind::access_denied;
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "t") == "pending/timeout/1");
    CHECK(file_state(r, "l") == "skipped/link/1");
    CHECK(file_state(r, "d") == "unreadable/access_denied/1");
}

TEST_CASE("imprint baseline: a stop between files commits what is hashed, and a reopened store resumes after it",
          "[imprint][baseline][digest]") {
    Rig r;
    for (int i = 1; i <= 4; ++i)
        r.add_file("/r/f" + std::to_string(i), static_cast<std::uint64_t>(i), static_cast<std::uint64_t>(i));
    r.enumerate_all();
    const auto plain = r.hasher;
    r.hasher = [&r, plain](const std::string& path, std::chrono::milliseconds d) {
        if (path == "/r/f2")
            r.stop = [] { return true; };
        return plain(path, d);
    };
    CHECK(r.batch() == BatchOutcome::more);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/f1", "/r/f2"});
    CHECK(r.db->digest_cursor()->after_size == 2);

    r.reopen();
    r.stop = [] { return false; };
    r.hasher = plain;
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/f1", "/r/f2", "/r/f3", "/r/f4"});
}

TEST_CASE("imprint baseline: an excluded file and a file of a volume the plan does not walk are passed over",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/keep/a", 1, 10);
    r.add_file("/r/skip/b", 2, 20);
    r.enumerate_all();
    r.policy = ExclusionPolicy{{"/r/skip"}, {}, fold_for(Os::linux_os)};
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/keep/a"});
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(file_state(r, "b") == "pending/excluded/1");

    r.plan.units.clear();
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.hashed_paths.size() == 1); // nothing was opened or hashed
    CHECK(file_state(r, "b") == "pending/volume_not_walked/1");
}

TEST_CASE("imprint baseline: a volume this step did not confirm is not hashed", "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.unsynced.insert(r.volume_id);
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.hashed_paths.empty()); // nothing was opened or hashed
    CHECK(file_state(r, "a") == "pending/volume_not_walked/1");
}

TEST_CASE("imprint baseline: settings changed during a hash store no digest and leave the position",
          "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    const auto plain = r.hasher;
    r.hasher = [&r, plain](const std::string& path, std::chrono::milliseconds d) {
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(r.db->update_settings(list).has_value());
        return plain(path, d);
    };
    CHECK(r.batch() == BatchOutcome::stale);
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(r.db->digest_cursor()->after_size == 0);
}

// ---- pacing a hash ----

TEST_CASE("imprint baseline: a device that turns busy during a hash is read then and ends the batch after that file",
          "[imprint][baseline][digest][pacing]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.add_file("/r/b", 2, 20);
    r.enumerate_all();
    r.limits.load.interval = 100ms;
    r.limits.load.yield_after = 1;
    bool busy = false;
    int reads = 0;
    r.load = std::make_unique<fsr::LoadTracker>(
        r.limits.load,
        [&] {
            ++reads;
            yuzu::shared::DeviceLoadReading reading;
            reading.cpu_pct = busy ? 99.0 : 1.0;
            reading.disk_ms = busy ? 100.0 : 1.0;
            return reading;
        },
        0);
    r.hasher = [&](const std::string& path, std::chrono::milliseconds) {
        CHECK(reads == 0); // nothing read the device before this hash began
        busy = true;       // the load rises after it has begun
        r.tree.clock += 150ms;
        HashAnswer a;
        a.kind = HashKind::ok;
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    CHECK(r.batch() == BatchOutcome::yielded);
    CHECK(reads >= 1);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/a"});
    CHECK(file_state(r, "a") == "hashed//0"); // the file read under load is kept
    CHECK(file_state(r, "b") == "pending//1");
}

TEST_CASE("imprint baseline: a busy answer ends the batch and rewrites no row", "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.add_file("/r/b", 2, 20);
    r.enumerate_all();
    {
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_exec(raw,
                             "CREATE TABLE yuzu_test_writes(n); CREATE TRIGGER yuzu_test_files_written AFTER UPDATE ON "
                             "files BEGIN INSERT INTO yuzu_test_writes VALUES (1); END;",
                             nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    r.hasher = [](const std::string&, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::busy;
        return a;
    };
    CHECK(r.batch() == BatchOutcome::yielded);
    CHECK(r.hashed_paths.size() == 1); // the second file was not tried
    CHECK(r.text("SELECT count(*) FROM yuzu_test_writes") == "0");
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(file_state(r, "b") == "pending//1");
    CHECK(r.db->digest_cursor()->after_size == 0);
    CHECK(r.db->digest_cursor()->after_row == 0);
}

TEST_CASE("imprint baseline: an interrupted hash stores nothing and leaves the position",
          "[imprint][baseline][digest][pacing]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.add_file("/r/b", 2, 20);
    r.enumerate_all();
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::interrupted;
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    CHECK(r.batch() == BatchOutcome::more);
    CHECK(r.hashed_paths.size() == 1);
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(r.db->digest_cursor()->after_size == 0);
}

TEST_CASE("imprint baseline: a batch of fast files ends at the ten second window", "[imprint][baseline][digest][pacing]") {
    Rig r;
    for (int i = 1; i <= 5; ++i)
        r.add_file("/r/f" + std::to_string(i), static_cast<std::uint64_t>(i), static_cast<std::uint64_t>(i));
    r.enumerate_all();
    r.limits.duty_percent = 100; // no duty nap: only the window ends the batch
    const auto plain = r.hasher;
    r.hasher = [&r, plain](const std::string& path, std::chrono::milliseconds d) {
        r.tree.clock += 4s;
        return plain(path, d);
    };
    CHECK(r.batch() == BatchOutcome::more);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/f1", "/r/f2", "/r/f3"}); // 0 s, 4 s, 8 s; not 12 s
    CHECK(r.db->digest_cursor()->after_size == 3);
    // at full duty the deadline of a hash is the unscaled rule and one busy pause (one read)
    CHECK(r.deadlines.front() == paced_hash_deadline(1, r.limits));
    CHECK(r.deadlines.front() == yuzu::agent::win::handle_hash_deadline(1) + r.limits.load.busy_pause);
}

TEST_CASE("imprint baseline: the scope guard is released before the digest is stored", "[imprint][baseline][digest]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.pending_at_release.clear();
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(r.pending_at_release == std::vector<std::size_t>{1}); // the file still read pending when the guard went
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(r.scope_held == 0);
}

// ---- keeping the volumes ----

TEST_CASE("imprint baseline: a new unit is stored building with a position that carries its identity",
          "[imprint][baseline][volumes]") {
    Rig r;
    ImprintUnit second{"ext4\x1f/\x1f/r/data", "/r/data", "ext4", "/r/data", {}};
    r.plan.units.push_back(second);
    r.listing_ids["/r"] = 77;
    r.listing_ids["/r/data"] = 88;
    r.tree.add_dir("/r/data");
    r.listing_births["/r/data"] = 5;
    const auto result = r.sync();
    CHECK(result.outcome == SyncOutcome::synced);
    REQUIRE(result.units.size() == 2);
    CHECK(r.volume_state(second.volume_key) == "building");
    const int64_t id = result.units[1].volume_id;
    const auto progress = *r.db->progress(id);
    REQUIRE(progress.has_value());
    CHECK(progress->phase == BaselinePhase::enumerating);
    CHECK(progress->policy == r.fence.policy);
    CHECK(progress->volume_identity == "88:5");
    // the volume the rig already held, seen again as the same volume, is not restarted: its identity, which
    // the rig stored empty, is read now, and the position stands
    CHECK(r.db->progress(r.volume_id)->value().volume_identity == "77:0");
    CHECK(r.db->progress(r.volume_id)->value().phase == BaselinePhase::enumerating);
}

TEST_CASE("imprint baseline: a volume whose root was never readable is stored with an unreadable row, and walked once it answers",
          "[imprint][baseline][volumes]") {
    Rig r;
    ImprintUnit fresh{"ext4\x1f/\x1f/r/new", "/r/new", "ext4", "/r/new", {}};
    r.plan.units.push_back(fresh);
    r.tree.add_dir("/r/new"); // both roots answer with no file id
    const auto before = *r.db->progress(r.volume_id);
    const auto result = r.sync();
    CHECK(result.outcome == SyncOutcome::synced);
    CHECK(result.units.empty());
    CHECK(*r.db->progress(r.volume_id) == before);
    const auto stored = [&] {
        for (const auto& v : *r.db->volumes())
            if (v.volume_key == fresh.volume_key)
                return v.volume_id;
        return std::int64_t{0};
    };
    const std::int64_t id = stored();
    REQUIRE(id != 0);
    CHECK_FALSE(r.db->progress(id)->has_value()); // no walk position until the root answers
    const auto rows = [&] { return *r.db->coverage(id); };
    REQUIRE(rows().size() == 1);
    CHECK(rows()[0].kind == "failed");
    CHECK(rows()[0].reason == "root_unreadable");
    CHECK(rows()[0].scope_path == "/r/new");

    r.listing_ids["/r/new"] = 78; // it answers
    REQUIRE(r.sync().units.size() == 1);
    CHECK(stored() == id);
    CHECK(r.db->progress(id)->value().phase == BaselinePhase::enumerating);
    CHECK(rows().empty());
}

TEST_CASE("imprint baseline: a stored volume whose root cannot be read says so in its coverage",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.add_file("/r/a", 1); // the root exists, so only the missing id makes it unreadable
    r.listing_ids["/r"] = 77;
    REQUIRE(r.sync().units.size() == 1);
    r.listing_ids.erase("/r"); // here the root answers with no file id
    const auto before = *r.db->progress(r.volume_id);
    const auto result = r.sync();
    CHECK(result.outcome == SyncOutcome::synced);
    CHECK(result.units.empty());
    CHECK(*r.db->progress(r.volume_id) == before);
    bool named = false;
    for (const auto& row : *r.db->coverage(r.volume_id))
        named = named || (row.kind == "failed" && row.reason == "root_unreadable");
    CHECK(named);
    r.listing_ids["/r"] = 77; // the root answers again
    REQUIRE(r.sync().units.size() == 1);
    CHECK_FALSE(has(r.coverage_of_volume(), "failed root_unreadable /r"));
}

TEST_CASE("imprint baseline: a plan that could not be read changes nothing and opens nothing",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.plan = ImprintPlan{};
    const auto before = r.db->volumes()->size();
    CHECK(r.sync().outcome == SyncOutcome::idle);
    CHECK(r.opened_units == 0);
    CHECK(r.db->volumes()->size() == before);
    CHECK(r.volume_state(r.unit.volume_key) == "building");
}

TEST_CASE("imprint baseline: a volume the plan does not name is detached only by a complete inventory, and keeps its rows",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.enumerate_all();
    const auto rows = *r.db->entry_count();
    REQUIRE(rows == 1);
    r.plan.units.clear();
    r.plan.inventory_complete = false;
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK(r.volume_state(r.unit.volume_key) == "building"); // an incomplete inventory detaches nothing
    r.plan.inventory_complete = true;
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK(r.volume_state(r.unit.volume_key) == "detached");
    CHECK(*r.db->entry_count() == rows);
    // back in the plan, it reads building again
    r.plan.units.push_back(r.unit);
    r.listing_ids["/r"] = 77;
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK(r.volume_state(r.unit.volume_key) == "building");
}

TEST_CASE("imprint baseline: an unsupported volume, a refused mount and a partial plan each leave their own row",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.tree.add_dir("/r/x");
    r.listing_ids["/r"] = 77;
    r.plan.partial = true;
    r.plan.unsupported.push_back({"vfat\x1f/\x1f/usb", "/usb", "vfat", "no_stable_file_id"});
    r.plan.unsupported.push_back({"ntfs\x1f/\x1f/d", "/d", "ntfs", "not_fixed"});
    r.plan.refusals.push_back({"/r/net", "network_mount"});
    r.plan.refusals.push_back({"/elsewhere", "network_mount"}); // no unit holds it: no row
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK(r.volume_state("vfat\x1f/\x1f/usb") == "unsupported");
    CHECK(r.volume_state("ntfs\x1f/\x1f/d") == "unsupported");
    const auto rows = [&](const std::string& key) {
        std::vector<std::string> out;
        for (const auto& v : *r.db->volumes())
            if (v.volume_key == key)
                for (const auto& c : *r.db->coverage(v.volume_id))
                    out.push_back(c.kind + " " + c.reason + " " + c.scope_path);
        return out;
    };
    CHECK(rows("vfat\x1f/\x1f/usb") == std::vector<std::string>{"gap no_stable_file_id /usb"});
    CHECK(rows("ntfs\x1f/\x1f/d") == std::vector<std::string>{"excluded not_fixed /d"});
    const auto on_unit = r.coverage_of_volume();
    CHECK(has(on_unit, "excluded network_mount /r/net"));
    CHECK(has(on_unit, "gap plan_partial /r"));
    CHECK_FALSE(has(on_unit, "excluded network_mount /elsewhere"));
    // a whole plan retracts the partial row and no other
    r.plan.partial = false;
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK_FALSE(has(r.coverage_of_volume(), "gap plan_partial /r"));
    CHECK(has(r.coverage_of_volume(), "excluded network_mount /r/net"));
}

TEST_CASE("imprint baseline: a directory of the operator's list below a volume is a row from the volume's first sync",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    const ImprintUnit fresh{"ext4\x1f/\x1f/r/new", "/r/new", "ext4", "/r/new", {}};
    r.plan.units.push_back(fresh);
    r.tree.add_dir("/r/new/skip");
    r.listing_ids["/r/new"] = 78;
    r.excluded = {"/r/new/skip", "/elsewhere"};
    REQUIRE(r.sync().units.size() == 2);
    std::vector<std::string> rows;
    for (const auto& v : *r.db->volumes())
        if (v.volume_key == fresh.volume_key)
            for (const auto& c : *r.db->coverage(v.volume_id))
                rows.push_back(c.kind + " " + c.reason + " " + c.scope_path);
    // The unit that holds the directory records it; the volume that was already walking is not rewritten, and a
    // directory on no unit of the plan is no row.
    CHECK(rows == std::vector<std::string>{"excluded operator_excluded /r/new/skip"});
}

TEST_CASE("imprint baseline: a root that cannot be read still records what the plan says about the unit",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.tree.add_dir("/r/x"); // the root answers with no file id: unreadable
    r.plan.partial = true;
    r.plan.refusals.push_back({"/r/net", "network_mount"});
    const auto result = r.sync();
    CHECK(result.units.empty());
    const auto rows = r.coverage_of_volume();
    CHECK(has(rows, "failed root_unreadable /r"));
    CHECK(has(rows, "excluded network_mount /r/net"));
    CHECK(has(rows, "gap plan_partial /r"));
    // A whole plan retracts the partial row on an unreadable root as well.
    r.plan.partial = false;
    (void)r.sync();
    CHECK_FALSE(has(r.coverage_of_volume(), "gap plan_partial /r"));
    CHECK(has(r.coverage_of_volume(), "excluded network_mount /r/net"));
}

TEST_CASE("imprint baseline: a list that covers a volume whole retracts its unreadable-root row",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.tree.add_dir("/r/x");
    (void)r.sync(); // no file id for the root
    REQUIRE(has(r.coverage_of_volume(), "failed root_unreadable /r"));
    r.excluded = {"/r"};
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK_FALSE(has(r.coverage_of_volume(), "failed root_unreadable /r"));
    CHECK(has(r.coverage_of_volume(), "excluded operator_excluded /r"));
}

TEST_CASE("imprint baseline: a unit the operator's list covers whole reads enumerated with nothing to list",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.tree.add_dir("/r/x");
    r.listing_ids["/r"] = 77;
    r.excluded = {"/r"};
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(has(r.coverage_of_volume(), "excluded operator_excluded /r"));
    // a volume whose walk had begun under the same list is marked, with its position cleared
    Rig walking;
    walking.listing_ids["/r"] = 77;
    walking.add_file("/r/a", 1);
    walking.stop = [&walking] { return walking.stamp_calls >= 1; };
    REQUIRE(walking.slice() == SliceOutcome::more);
    walking.stop = [] { return false; };
    walking.excluded = {"/r"};
    CHECK(walking.sync().outcome == SyncOutcome::synced);
    CHECK(walking.progress().phase == BaselinePhase::enumerated);
    CHECK(walking.progress().walk_cursor.empty());
}

TEST_CASE("imprint baseline: a root that is another volume is recorded as replaced in one write and emptied by row across steps",
          "[imprint][baseline][volumes]") {
    Rig r;
    for (int i = 0; i < 1100; ++i)
        r.add_file("/r/d/f" + std::to_string(i), 1000 + static_cast<std::uint64_t>(i));
    r.enumerate_all();
    REQUIRE(*r.db->entry_count() == 1100);
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "99:0", r.now).value() == FencedWrite::stored); // the old volume
    r.listing_ids["/r"] = 77; // the volume the device shows now

    // One write: the new identity, the gap row and the mark on the old tree. Nothing is removed by the sync.
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK(r.progress().volume_identity == "77:0");
    CHECK(r.progress().phase == BaselinePhase::enumerating);
    CHECK(r.progress().walk_cursor.empty());
    CHECK(has(r.coverage_of_volume(), "gap volume_replaced /r"));
    CHECK(r.removal_marked());
    CHECK(*r.db->entry_count() == 1100);

    // A stop between batches, and a restart: the mark is durable, so the removal resumes before the walk.
    r.stop = [&r] {
        const auto left = *r.db->entry_count();
        return left > 0 && left < 1100;
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(*r.db->entry_count() > 0);
    CHECK(*r.db->entry_count() < 1100);
    r.reopen();
    r.stop = [] { return false; };
    r.finish_removal();
    CHECK_FALSE(r.removal_marked());
    for (int i = 0; i < 200 && r.progress().phase != BaselinePhase::enumerated; ++i)
        (void)r.step();
    CHECK(*r.db->entry_count() == 1100); // the volume now answering is walked from its root
}

TEST_CASE("imprint baseline: the step that marks a replaced volume walks nothing and the next steps empty it first",
          "[imprint][baseline][volumes]") {
    Rig r;
    for (int i = 0; i < 5; ++i)
        r.add_file("/r/d/f" + std::to_string(i), 1000 + static_cast<std::uint64_t>(i));
    r.enumerate_all();
    REQUIRE(*r.db->entry_count() == 5);
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "99:0", r.now).value() == FencedWrite::stored); // the old volume
    r.listing_ids["/r"] = 77; // the volume the device shows now

    const int stamped = r.stamp_calls;
    CHECK(r.step() == TickOutcome::more); // through the step, so the order of purge, sync and walk is the production one
    CHECK(r.removal_marked());
    CHECK(r.stamp_calls == stamped); // none of the new volume was walked in the step that marked the old tree
    CHECK(r.progress().walk_cursor.empty());
    CHECK(*r.db->entry_count() == 5); // the old rows are still there, for the next steps to remove

    r.finish_removal();
    CHECK_FALSE(r.removal_marked());
    for (int i = 0; i < 50 && r.progress().phase != BaselinePhase::enumerated; ++i)
        (void)r.step();
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(*r.db->entry_count() == 5); // walked from its root after the removal
}

TEST_CASE("imprint baseline: a root with no creation time on either side is the same volume",
          "[imprint][baseline][volumes]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.enumerate_all();
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "77:1600000000000000", r.now).value() == FencedWrite::stored);
    r.listing_ids["/r"] = 77; // no birth reported: no evidence of change
    CHECK(r.sync().outcome == SyncOutcome::synced);
    CHECK(*r.db->entry_count() == 1);
    CHECK(r.progress().volume_identity == "77:1600000000000000");
}

TEST_CASE("imprint baseline: a sync under settings that have changed stores nothing", "[imprint][baseline][volumes]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    ImprintUnit second{"ext4\x1f/\x1f/r/data", "/r/data", "ext4", "/r/data", {}};
    r.plan.units.push_back(second);
    r.tree.add_dir("/r/data");
    r.listing_ids["/r/data"] = 88;
    SettingsChange list;
    list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
    REQUIRE(r.db->update_settings(list).has_value());
    CHECK(r.sync().outcome == SyncOutcome::stale);
    CHECK(r.volume_state(second.volume_key) == "absent");
}

// ---- one step of the baseline ----

namespace {

/// Adds `dirs` directories of `files` names each straight to the store, through a second connection with no
/// page ceiling, so a test can reach the admission target without walking a device. Directory i is
/// newer than directory i - 1.
void fill_store(Rig& r, int dirs, int files, int name_bytes, int first_dir = 0) {
    const int64_t root = *r.db->ensure_dir(r.volume_id, std::nullopt, "", 0, 0);
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    const auto exec = [&](const char* sql) { REQUIRE(sqlite3_exec(raw, sql, nullptr, nullptr, nullptr) == SQLITE_OK); };
    exec("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE");
    sqlite3_stmt* dir = nullptr;
    sqlite3_stmt* file = nullptr;
    sqlite3_stmt* path = nullptr;
    REQUIRE(sqlite3_prepare_v2(raw, "INSERT INTO dirs(volume_id, parent_dir_row, name, depth, newest_change_at) VALUES (?1, ?2, ?3, 1, ?4)", -1, &dir, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_prepare_v2(raw, "INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, size, mtime_ns, hash_state, changed_at) VALUES (?1, ?2, 1, 1, 1, 1, 'pending', 1)", -1, &file, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_prepare_v2(raw, "INSERT INTO paths(file_row, dir_row, name) VALUES (?1, ?2, ?3)", -1, &path, nullptr) == SQLITE_OK);
    const std::string pad(static_cast<std::size_t>(name_bytes), 'p');
    for (int d = first_dir; d < first_dir + dirs; ++d) {
        const std::string dname = "fill" + std::to_string(d);
        sqlite3_bind_int64(dir, 1, r.volume_id);
        sqlite3_bind_int64(dir, 2, root);
        sqlite3_bind_text(dir, 3, dname.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(dir, 4, 1000 + d);
        REQUIRE(sqlite3_step(dir) == SQLITE_DONE);
        sqlite3_reset(dir);
        const auto dir_row = sqlite3_last_insert_rowid(raw);
        for (int f = 0; f < files; ++f) {
            std::uint8_t id[16] = {static_cast<std::uint8_t>(d), static_cast<std::uint8_t>(f), 0xAB};
            sqlite3_bind_int64(file, 1, r.volume_id);
            sqlite3_bind_blob(file, 2, id, 16, SQLITE_TRANSIENT);
            REQUIRE(sqlite3_step(file) == SQLITE_DONE);
            sqlite3_reset(file);
            sqlite3_bind_int64(path, 1, sqlite3_last_insert_rowid(raw));
            sqlite3_bind_int64(path, 2, dir_row);
            const std::string name = pad + std::to_string(f);
            sqlite3_bind_text(path, 3, name.c_str(), -1, SQLITE_TRANSIENT);
            REQUIRE(sqlite3_step(path) == SQLITE_DONE);
            sqlite3_reset(path);
        }
    }
    sqlite3_finalize(dir);
    sqlite3_finalize(file);
    sqlite3_finalize(path);
    exec("COMMIT");
    sqlite3_close(raw);
}

std::string evicted_rows(Rig& r) { return r.text("SELECT count(*) FROM coverage WHERE kind = 'evicted'"); }

} // namespace

TEST_CASE("imprint baseline: a step walks the first volume, then digests it, then waits", "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1, 10);
    r.add_file("/r/b", 2, 20);
    CHECK(r.step() == TickOutcome::more); // the walk reached its end
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(*r.db->entry_count() == 2);
    CHECK(r.hashed_paths.empty());
    CHECK(r.step() == TickOutcome::idle); // the digest pass ran off the end
    CHECK(r.hashed_paths.size() == 2);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(r.volume_state(r.unit.volume_key) == "building");
    // A volume is walked once: a later step lists nothing more, and a volume in its first pass reads building.
    const auto pages = r.tree.page_calls.size();
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.tree.page_calls.size() == pages);
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.volume_state(r.unit.volume_key) == "building");
}

TEST_CASE("imprint baseline: the digests run in a step whose only walking volume does not answer",
          "[imprint][baseline][step]") {
    Rig r;
    const ImprintUnit second{"ext4\x1f/\x1f/s", "/s", "ext4", "/s", {}};
    r.plan.units.push_back(second);
    r.listing_ids["/r"] = 77;
    r.listing_ids["/s"] = 88;
    r.add_file("/r/a", 1, 10);
    r.add_file("/s/b", 2, 20);
    r.mute_pages = {"/s"};
    CHECK(r.step() == TickOutcome::more); // a walking volume that answers takes the step
    CHECK(r.hashed_paths.empty());
    CHECK(r.step() == TickOutcome::idle); // the other one does not answer: the digest pass runs
    CHECK(has(r.hashed_paths, "/r/a"));
    CHECK(file_state(r, "a") == "hashed//0");
}

TEST_CASE("imprint baseline: with the switch off a step opens nothing and writes nothing", "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    SettingsChange off;
    off.enabled = false;
    REQUIRE(r.db->update_settings(off).has_value());
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.opened_units == 0);
    CHECK(*r.db->entry_count() == 0);
    CHECK(r.stamp_calls == 0);
}

TEST_CASE("imprint baseline: a store that does not admit stores nothing and makes no room", "[imprint][baseline][step]") {
    for (const char* why : {"a budget under the minimum", "a disk under its floor", "a disk that could not be read"}) {
        Rig r;
        r.listing_ids["/r"] = 77;
        r.add_file("/r/a", 1);
        fill_store(r, 2, 10, 100);
        const auto rows = *r.db->entry_count();
        INFO(why);
        if (std::string{why}.starts_with("a budget")) {
            SettingsChange lowbudget;
            lowbudget.budget_bytes = kMinBudgetBytes - kMiB;
            REQUIRE(r.db->update_settings(lowbudget).has_value());
        } else if (std::string{why}.find("floor") != std::string::npos) {
            r.free_bytes = 0;
        } else {
            r.free_bytes = std::nullopt;
        }
        CHECK(r.step() == TickOutcome::idle);
        CHECK(*r.db->entry_count() == rows);
        CHECK(r.stamp_calls == 0);
        CHECK(evicted_rows(r) == "0");
    }
}

TEST_CASE("imprint baseline: a store whose size cannot be read stores nothing and makes no room, never read as empty",
          "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    fill_store(r, 2, 10, 100);
    // The log file beside the store cannot be measured: the byte count is a failed read, not zero bytes.
    r.seams.wal_bytes = [](const stdfs::path&) { return std::optional<int64_t>{}; };
    r.reopen();
    REQUIRE_FALSE(r.db->storage_bytes().ok);
    const auto rows = *r.db->entry_count();
    // The decision is measurement_failed, for the unread log and for an unread disk, never capped.
    CHECK(r.db->admit(r.fence, r.volume_id, r.free_bytes, r.now).value() == IndexingState::measurement_failed);
    CHECK(r.db->admit(r.fence, r.volume_id, std::nullopt, r.now).value() == IndexingState::measurement_failed);
    CHECK(r.db->volume(r.volume_id).value().state != VolumeState::capped);
    CHECK(r.step() == TickOutcome::idle);
    CHECK(*r.db->entry_count() == rows);
    CHECK(r.stamp_calls == 0);
    CHECK(evicted_rows(r) == "0");
}

TEST_CASE("imprint baseline: a full store that also refuses the stall count ends the step idle, never re-listing the slice at once",
          "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    // A store that answers "database or disk is full" to every move of the walk position: the slice is
    // refused and so is the count of it, as when the disk under the store has no room.
    {
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_exec(raw,
                             "CREATE TRIGGER yuzu_test_full BEFORE UPDATE ON baseline_progress WHEN "
                             "NEW.phase <> OLD.phase OR NEW.stalls <> OLD.stalls OR "
                             "NEW.walk_cursor <> OLD.walk_cursor BEGIN "
                             "SELECT RAISE(ABORT, 'database or disk is full'); END",
                             nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);
    }
    const BaselineProgress before = r.progress();
    r.stamp_calls = 0;
    CHECK(r.step() == TickOutcome::idle); // nothing was evicted: the next tick waits for its interval
    CHECK(r.stamp_calls == 1);            // one listing of the slice, not a loop of them
    CHECK(*r.db->entry_count() == 0);
    CHECK(r.progress().stalls == before.stalls); // the count could not be stored
    CHECK(r.progress().walk_cursor == before.walk_cursor);
    CHECK(r.progress().phase == BaselinePhase::enumerating);
}

TEST_CASE("imprint baseline: a switch turned off between the step's snapshot and its admission leaves the volume as it was",
          "[imprint][baseline][step][fence]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    SettingsChange budget;
    budget.budget_bytes = kMinBudgetBytes;
    REQUIRE(r.db->update_settings(budget).has_value());
    REQUIRE(r.db->apply_budget(kMinBudgetBytes).has_value());
    const int64_t target = admission_target_pages(kMinBudgetBytes, 4096);
    for (int next = 0; r.db->storage_bytes().used_pages() < target && next < 500; next += 5)
        fill_store(r, 5, 100, 3000, next);
    REQUIRE(r.db->storage_bytes().used_pages() >= target); // a store that would read capped
    r.add_file("/r/new", 5000);
    const auto before = r.db->volume(r.volume_id);
    REQUIRE(before.has_value());

    // The disk probe is read as admission is asked: the switch is turned off right there.
    r.boundary.free_disk = [&r] {
        SettingsChange off;
        off.enabled = false;
        (void)r.db->update_settings(off);
        return r.free_bytes;
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.db->volume(r.volume_id)->state == before->state);
    CHECK(r.db->volume(r.volume_id)->state_changed_at == before->state_changed_at);
    CHECK(evicted_rows(r) == "0");
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'new'") == "0");
}

TEST_CASE("imprint baseline: at the admission target a step evicts the coldest directory and goes on storing entries",
          "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    SettingsChange budget;
    budget.budget_bytes = kMinBudgetBytes; // the smallest workable store: a 16 MiB admission target
    REQUIRE(r.db->update_settings(budget).has_value());
    REQUIRE(r.db->apply_budget(kMinBudgetBytes).has_value());
    const int64_t target = admission_target_pages(kMinBudgetBytes, 4096);
    for (int next = 0; r.db->storage_bytes().used_pages() < target && next < 500; next += 5)
        fill_store(r, 5, 100, 3000, next);
    REQUIRE(r.db->storage_bytes().used_pages() >= target);
    const auto rows = *r.db->entry_count();
    r.add_file("/r/new", 5000);

    CHECK(r.step() == TickOutcome::more);
    CHECK(evicted_rows(r) != "0");                  // the coldest directory was evicted to make room
    CHECK(*r.db->entry_count() < rows + 1);         // and the walk's entry went in after it
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'new'") == "1");
    // the coldest directory was the first one filled, and the newest still holds its names
    CHECK(r.text("SELECT count(*) FROM paths p JOIN dirs d ON d.dir_row = p.dir_row WHERE d.name = 'fill0'") == "0");
    CHECK(r.text("SELECT count(*) FROM paths p JOIN dirs d ON d.dir_row = p.dir_row WHERE d.name = 'fill0' OR "
                 "d.newest_change_at = (SELECT max(newest_change_at) FROM dirs WHERE name LIKE 'fill%')") != "0");
}

TEST_CASE("imprint baseline: a step over a budget under the minimum evicts nothing of its own",
          "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    fill_store(r, 40, 100, 3000);
    SettingsChange lowbudget;
    lowbudget.budget_bytes = 8 * kMiB; // the store is over it: eviction is the maintenance tick's, never the step's
    REQUIRE(r.db->update_settings(lowbudget).has_value());
    const auto rows = *r.db->entry_count();
    CHECK(r.step() == TickOutcome::idle);
    CHECK(*r.db->entry_count() == rows);
    CHECK(evicted_rows(r) == "0");
    CHECK(r.stamp_calls == 0);
}

TEST_CASE("imprint baseline: a step leaves out the store's directory the boundary names", "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.boundary.store_dirs = {"/r/data"};
    r.add_file("/r/data/kv_store.db", 21);
    r.add_file("/r/keep/a", 24);
    CHECK(r.step() == TickOutcome::more);
    CHECK(*r.db->entry_count() == 1);
    CHECK(has(r.coverage_of_volume(), "excluded own_store /r/data"));
}

TEST_CASE("imprint baseline: a volume the store's directory covers is named and never opened", "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.boundary.store_dirs = {"/r"};
    r.add_file("/r/kv_store.db", 21);
    r.add_file("/r/keep/a", 24);
    CHECK(r.step() != TickOutcome::store_error);
    CHECK(r.volume_state(r.unit.volume_key) == "unsupported");
    CHECK(*r.db->entry_count() == 0);
    CHECK(r.opened_units == 0);
    CHECK(r.stamp_calls == 0);
    CHECK(r.coverage_of_volume() == std::vector<std::string>{"excluded own_store /r"});
}

TEST_CASE("imprint baseline: a switch turned off mid-slice commits nothing and keeps the position",
          "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    r.add_file("/r/b", 2);
    REQUIRE(r.sync().outcome == SyncOutcome::synced); // reads the identity the rig left empty
    r.on_stamp = [&r] {
        SettingsChange off;
        off.enabled = false;
        REQUIRE(r.db->update_settings(off).has_value());
    };
    const auto before = *r.db->progress(r.volume_id);
    CHECK(r.step() == TickOutcome::more);
    CHECK(*r.db->entry_count() == 0);
    CHECK(*r.db->progress(r.volume_id) == before);
}

TEST_CASE("imprint baseline: a list changed mid-hash records no digest and leaves the cursor", "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    REQUIRE(r.step() == TickOutcome::more); // walked
    const auto plain = r.hasher;
    r.hasher = [&r, plain](const std::string& path, std::chrono::milliseconds d) {
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(r.db->update_settings(list).has_value());
        return plain(path, d);
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(r.db->digest_cursor()->after_size == 0);
}

// ---- an exclusion change ----

namespace {

/// Sets the stored list. The store keeps only the host's own spelling of a directory (Windows: X:/dir), so a case that
/// stores a list naming the Rig's tree builds that Rig as `Rig r{rig_root()}` and names the tree through `r.at(...)`.
void set_excluded(Rig& r, std::vector<std::string> dirs) {
    SettingsChange list;
    list.excluded_dirs = std::move(dirs);
    REQUIRE(r.db->update_settings(list).has_value());
}

std::string names_in(Rig& r) { return r.text("SELECT group_concat(name, ',') FROM (SELECT name FROM paths ORDER BY name)"); }

} // namespace

TEST_CASE("imprint baseline: adding a directory removes its entries when the new list takes effect, and removing it indexes it again",
          "[imprint][baseline][policy]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/keep/a"), 1);
    r.add_file(r.at("/skip/b"), 2);
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done); // both files hashed
    REQUIRE(names_in(r) == "a,b");

    set_excluded(r, {r.at("/skip")});
    CHECK(r.step() == TickOutcome::more);
    CHECK(names_in(r) == "a");                                       // the directory's entries are gone
    CHECK(r.progress().policy == canonical_text({r.at("/skip")}));       // and the new list is the position's
    CHECK(has(r.coverage_of_volume(), "excluded operator_excluded " + r.at("/skip")));
    CHECK(file_state(r, "a") == "hashed//0");                         // a file the list does not touch keeps its digest

    set_excluded(r, {});
    CHECK(r.step() == TickOutcome::more);
    CHECK(names_in(r) == "a,b");                                     // the next slice indexed it again
    CHECK_FALSE(has(r.coverage_of_volume(), "excluded operator_excluded " + r.at("/skip")));
    CHECK(file_state(r, "a") == "hashed//0");
}

TEST_CASE("imprint baseline: an entry that holds the whole volume empties it when the new list takes effect",
          "[imprint][baseline][policy]") {
    for (const std::string& entry : {rig_root(), host_dir("/")}) { // the volume's own root, and an ancestor of it
        Rig r{rig_root()};
        r.listing_ids[r.root] = 77;
        r.add_file(r.at("/a"), 1);
        r.add_file(r.at("/d/b"), 2);
        r.enumerate_all();
        REQUIRE(*r.db->entry_count() == 2);
        set_excluded(r, {entry});
        INFO(entry);
        (void)r.step();
        r.finish_removal();
        CHECK(*r.db->entry_count() == 0);
        CHECK(r.progress().phase == BaselinePhase::enumerated);
        CHECK(r.progress().policy == canonical_text({entry}));
        CHECK(r.stamp_calls == 2); // nothing was listed again
    }
}

TEST_CASE("imprint baseline: under a folding rule an entry in another case purges every stored spelling",
          "[imprint][baseline][policy]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/Skip/x"), 1);
    r.add_file(r.at("/skip/y"), 2);
    r.add_file(r.at("/keep/z"), 3);
    r.enumerate_all();
    REQUIRE(names_in(r) == "x,y,z");
    set_excluded(r, {r.at("/SKIP")});
    const WriteFence fence{canonical_text({r.at("/SKIP")}), r.db->fenced_settings()->fence.generation};
    const SyncedUnit volume{&r.unit, r.volume_id};
    const BaselineProgress held = r.progress();

    // a byte-exact rule finds no directory of that spelling
    CHECK(apply_policy_change(StepCtx{*r.db, r.boundary, fence, 5, r.stop}, volume, held, {r.at("/SKIP")},
                             fold_for(Os::linux_os)) ==
          PolicyChange::applied);
    r.drain(fence);
    CHECK(names_in(r) == "x,y,z");

    // the folding rule finds both
    REQUIRE(r.db->begin_pass(WriteFence{r.fence}, r.volume_id, "", 6).value() == FencedWrite::stale); // old fence is gone
    CHECK(apply_policy_change(StepCtx{*r.db, r.boundary, fence, 7, r.stop}, volume, held, {r.at("/SKIP")},
                             fold_for(Os::macos)) ==
          PolicyChange::applied);
    r.drain(fence);
    CHECK(names_in(r) == "z");
}

TEST_CASE("imprint baseline: an entry under a mount nested after its rows were stored purges them and is reported by the nested unit",
          "[imprint][baseline][policy]") {
    // The entry names a directory below the mount (a), or the mount point itself (b).
    for (const char* tail : {"/data/secret", "/data"}) {
        Rig r{rig_root()};
        const std::string entry = r.at(tail);
        r.listing_ids[r.root] = 77;
        r.add_file(r.at("/data/secret/x"), 1);
        r.add_file(r.at("/data/y"), 2);
        r.add_file(r.at("/keep/z"), 3);
        r.enumerate_all();
        INFO(entry);
        REQUIRE(names_in(r) == "x,y,z");
        set_excluded(r, {entry});
        const WriteFence fence{canonical_text({entry}), r.db->fenced_settings()->fence.generation};
        ImprintUnit nested = r.unit; // a plan that holds /r/data as a unit of its own
        nested.prune = {r.at("/data")};
        const SyncedUnit volume{&nested, r.volume_id};
        const BaselineProgress held = r.progress();

        CHECK(apply_policy_change(StepCtx{*r.db, r.boundary, fence, 5, r.stop}, volume, held, {entry},
                                  fold_for(Os::linux_os)) == PolicyChange::applied);
        r.drain(fence);
        CHECK(names_in(r) == (entry == r.at("/data") ? "z" : "y,z")); // the stored rows are gone
        CHECK(r.progress().policy == canonical_text({entry}));                  // and the new list is the position's
        const auto rows = r.coverage_of_volume(); // the nested unit reports the entry, not this volume
        CHECK(std::ranges::none_of(rows, [](const std::string& row) { return row.starts_with("excluded operator_excluded "); }));
    }
}

TEST_CASE("imprint baseline: an exclusion change reaches each stored volume through its own unit and leaves the other volume's rows",
          "[imprint][baseline][policy][volumes]") {
    // A parent volume holds /r and a second volume holds the mount nested at /r/data. The entry names a
    // directory of the parent (a), a directory below the nested mount (b), or the mount point itself (c).
    struct Expected {
        const char* tail;   // the excluded directory, below the tree's root
        const char* parent; // the names the parent volume keeps
        const char* nested; // the names the nested volume keeps
    };
    for (const Expected& expected : {Expected{"/skip", "z", "w,x"}, Expected{"/data/secret", "y,z", "w"},
                                     Expected{"/data", "y,z", ""}}) {
        Rig r{rig_root()};
        const std::string entry = r.at(expected.tail);
        r.plan.units[0].prune = {r.at("/data")};
        const ImprintUnit nested{"ext4\x1f/\x1f" + r.at("/data"), r.at("/data"), "ext4", r.at("/data"), {}};
        r.plan.units.push_back(nested);
        r.listing_ids[r.root] = 77;
        r.listing_ids[r.at("/data")] = 88;
        r.listing_devs = {{r.at("/data"), 2}, {r.at("/data/secret"), 2}}; // the mount's own device: the parent's walk stops at it
        r.add_file(r.at("/keep/z"), 1);
        r.add_file(r.at("/skip/y"), 2);
        r.add_file(r.at("/data/w"), 3);
        r.add_file(r.at("/data/secret/x"), 4);
        r.stamps[r.at("/data/w")].dev = r.stamps[r.at("/data/secret/x")].dev = 2;
        for (int i = 0; i < 20; ++i)
            (void)r.step();
        const auto nested_id = [&] {
            for (const auto& v : *r.db->volumes())
                if (v.volume_key == nested.volume_key)
                    return v.volume_id;
            return int64_t{0};
        }();
        const auto names_of = [&](int64_t volume) {
            const std::string sql = "SELECT coalesce(group_concat(name, ','), '') FROM (SELECT p.name FROM paths p JOIN dirs d "
                                    "ON d.dir_row = p.dir_row WHERE d.volume_id = " +
                                    std::to_string(volume) + " ORDER BY p.name)";
            return r.text(sql.c_str());
        };
        INFO(entry);
        REQUIRE(nested_id != 0);
        REQUIRE(names_of(r.volume_id) == "y,z");
        REQUIRE(names_of(nested_id) == "w,x");

        set_excluded(r, {entry});
        const WriteFence fence{canonical_text({entry}), r.db->fenced_settings()->fence.generation};
        CHECK(apply_policy_changes(StepCtx{*r.db, r.boundary, fence, 5, r.stop}, r.plan, {entry},
                                   fold_for(Os::linux_os)) == PolicyChange::applied);
        for (int i = 0; i < 200 && r.removal_marked(); ++i)
            for (const auto& v : *r.db->volumes())
                REQUIRE(r.db->purge_doomed(fence, v.volume_id, kPurgeBatchRows, 6).has_value());
        CHECK(names_of(r.volume_id) == expected.parent);
        CHECK(names_of(nested_id) == expected.nested);
        CHECK(r.progress().policy == canonical_text({entry}));
        CHECK((*r.db->progress(nested_id))->policy == canonical_text({entry}));
    }
}

TEST_CASE("imprint baseline: the new list is stored before the first purge batch, so a stop and the list put back return the names",
          "[imprint][baseline][policy]") {
    const auto fixture = [](Rig& r) {
        r.listing_ids[r.root] = 77;
        for (int i = 0; i < 1100; ++i)
            r.add_file(r.at("/skip/f") + std::to_string(i), 1000 + static_cast<std::uint64_t>(i));
        r.add_file(r.at("/keep"), 1);
        r.enumerate_all();
        REQUIRE(*r.db->entry_count() == 1101);
    };
    const auto walked_again = [](Rig& r) {
        (void)r.step(); // the change is stored and marked by the first step
        for (int i = 0; i < 200 && (r.removal_marked() || r.progress().phase != BaselinePhase::enumerated); ++i)
            (void)r.step();
        return r.progress().phase == BaselinePhase::enumerated && !r.removal_marked();
    };
    {
        // The fixture reaches enumerated with no stop: the removal runs, the list is lifted, the walk returns the names.
        Rig clean{rig_root()};
        fixture(clean);
        set_excluded(clean, {clean.at("/skip")});
        REQUIRE(walked_again(clean));
        REQUIRE(names_in(clean) == "keep");
        set_excluded(clean, {});
        REQUIRE(walked_again(clean));
        REQUIRE(*clean.db->entry_count() == 1101);
    }
    Rig r{rig_root()};
    fixture(r);
    set_excluded(r, {r.at("/skip")});
    r.stop = [&r] {
        const auto left = *r.db->entry_count();
        return left > 1 && left < 1101;
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(*r.db->entry_count() > 1);
    CHECK(*r.db->entry_count() < 1101);
    CHECK(r.progress().policy == canonical_text({r.at("/skip")})); // stored before the first batch
    CHECK(r.removal_marked());

    // The list is put back while the removal is half done: it differs from the stored one, so the volume is walked again.
    r.stop = [] { return false; };
    set_excluded(r, {});
    REQUIRE(walked_again(r));
    CHECK(*r.db->entry_count() == 1101);
    CHECK(r.progress().policy == canonical_text({}));
}

TEST_CASE("imprint baseline: a switch turned off during a purge ends it with nothing more removed",
          "[imprint][baseline][policy]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    for (int i = 0; i < 1100; ++i)
        r.add_file(r.at("/skip/f") + std::to_string(i), 1000 + static_cast<std::uint64_t>(i));
    r.enumerate_all();
    set_excluded(r, {r.at("/skip")});
    bool off_done = false;
    r.stop = [&] {
        if (!off_done && *r.db->entry_count() < 1100) { // after the first purge batch
            off_done = true;
            SettingsChange off;
            off.enabled = false;
            REQUIRE(r.db->update_settings(off).has_value());
        }
        return false;
    };
    CHECK(r.step() == TickOutcome::more);
    const auto left = *r.db->entry_count();
    CHECK(left > 0);
    CHECK(left < 1100);
    CHECK(r.progress().policy == canonical_text({r.at("/skip")})); // stored before the first batch
    CHECK(r.step() == TickOutcome::idle);                      // off: nothing at all
    CHECK(*r.db->entry_count() == left);
}

TEST_CASE("imprint baseline: a unit the list holds whole is recorded from the plan, with nothing opened or listed",
          "[imprint][baseline][policy]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/a"), 1);
    r.enumerate_all();
    REQUIRE(*r.db->entry_count() == 1);
    r.tree.listed.clear();
    r.opened_units = 0;
    r.boundary.open_unit = [](const ImprintUnit&, const UnitTags&) -> UnitFs {
        FAIL("a unit the operator's list holds whole was opened");
        return {};
    };
    set_excluded(r, {r.root});
    (void)r.step();
    r.finish_removal();
    CHECK(r.tree.listed.empty());
    CHECK(r.opened_units == 0);
    CHECK(*r.db->entry_count() == 0); // what the list covers is still removed, by row
    CHECK(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.progress().policy == canonical_text({r.root}));
    CHECK(has(r.coverage_of_volume(), "excluded operator_excluded " + r.root));
    // The list is lifted: the volume's identity, never read while it was covered, is read, and it is walked again.
    r.boundary.open_unit = [&r](const ImprintUnit&, const UnitTags&) { return r.open_unit(); };
    set_excluded(r, {});
    (void)r.step();
    CHECK(r.progress().volume_identity == "77:0");
    CHECK(*r.db->entry_count() == 1);
}

TEST_CASE("imprint baseline: a unit the list holds whole is not opened, listed or stamped when its pass falls due",
          "[imprint][baseline][policy]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/a"), 1); // a regular file directly in the root, which the list covers
    r.boundary.open_unit = [](const ImprintUnit&, const UnitTags&) -> UnitFs {
        FAIL("a unit the operator's list holds whole was opened");
        return {};
    };
    set_excluded(r, {r.root});
    const auto holds_nothing = [&] {
        CHECK(r.tree.listed.empty());
        CHECK(r.opened_units == 0);
        CHECK(r.stamp_calls == 0);
        CHECK(*r.db->entry_count() == 0);
        CHECK(r.progress().phase == BaselinePhase::enumerated);
        CHECK(has(r.coverage_of_volume(), "excluded operator_excluded " + r.root));
    };
    (void)r.step();
    holds_nothing();
    const int64_t first_pass = r.progress().pass;
    // The interval passes: the pass is begun and ended over an empty walk, is on the volume's record, and the volume
    // reads as one whose pass ended.
    r.now += kReconcileIntervalSeconds;
    (void)r.step();
    holds_nothing();
    CHECK(r.progress().pass == first_pass + 1);
    CHECK(r.text("SELECT last_reconcile_at FROM volumes") == std::to_string(r.now));
    CHECK(r.volume_state(r.unit.volume_key) == "current");
    // It is not due again until another interval has passed.
    (void)r.step();
    CHECK(r.progress().pass == first_pass + 1);
}

TEST_CASE("imprint baseline: an exclusion added while a volume is detached removes what it covers by row",
          "[imprint][baseline][policy]") {
    for (const bool plan_ok : {true, false}) { // a plan that does not name the volume, and no plan at all
        Rig r{rig_root()};
        r.listing_ids[r.root] = 77;
        r.add_file(r.at("/keep/a"), 1);
        r.add_file(r.at("/skip/b"), 2);
        r.enumerate_all();
        REQUIRE(names_in(r) == "a,b");
        r.plan.units.clear();
        r.plan.ok = plan_ok;
        r.tree.listed.clear();
        r.opened_units = 0;
        set_excluded(r, {r.at("/skip")});
        INFO(plan_ok);
        (void)r.step();
        CHECK(names_in(r) == "a");
        CHECK(r.progress().policy == canonical_text({r.at("/skip")}));
        CHECK(has(r.coverage_of_volume(), "excluded operator_excluded " + r.at("/skip")));
        CHECK(r.tree.listed.empty()); // by row: nothing of the device was read
        CHECK(r.opened_units == 0);
    }
}

TEST_CASE("imprint baseline: an exclusion added while a volume's root cannot be listed removes what it covers",
          "[imprint][baseline][policy]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/keep/a"), 1);
    r.add_file(r.at("/skip/b"), 2);
    r.enumerate_all();
    REQUIRE(names_in(r) == "a,b");
    r.listing_ids.erase(r.root); // from here the root answers with no file id: the volume cannot be told
    set_excluded(r, {r.at("/skip")});
    (void)r.step();
    CHECK(names_in(r) == "a");
    CHECK(r.progress().policy == canonical_text({r.at("/skip")}));
}

// ---- yielding to the device ----

namespace {

/// A load reader the test flips between busy and idle; `reads` counts its readings.
struct LoadKnob {
    bool busy{false};
    int reads{0};
    fsr::LoadReader reader() {
        return [this] {
            ++reads;
            yuzu::shared::DeviceLoadReading reading;
            reading.cpu_pct = busy ? 99.0 : 1.0;
            reading.disk_ms = busy ? 100.0 : 1.0;
            return reading;
        };
    }
};

} // namespace

TEST_CASE("imprint baseline: a busy device ends the step before anything is listed", "[imprint][baseline][step][load]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    LoadKnob knob;
    knob.busy = true;
    r.boundary.load = knob.reader();
    r.tree.listed.clear();
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.tree.listed.empty());
    CHECK(r.opened_units == 0);
    CHECK(*r.db->entry_count() == 0);
    // the verdict is kept for the next step, which clears only when the device does
    CHECK(r.step_state.latched != 0);
    knob.busy = false;
    CHECK(r.step() == TickOutcome::more);
    CHECK(*r.db->entry_count() == 1);
}

TEST_CASE("imprint baseline: a device that turns busy mid-slice commits the slice and ends the step",
          "[imprint][baseline][step][load]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    for (int i = 0; i < 30; ++i)
        r.add_file("/r/f" + std::to_string(i), 100 + static_cast<std::uint64_t>(i));
    LoadKnob knob;
    r.boundary.load = knob.reader();
    // every stamp takes long enough that the governor reads the device, and the device is busy from the first
    r.on_stamp = [&r, &knob] {
        r.tree.clock += 700ms;
        knob.busy = true;
    };
    CHECK(r.step() == TickOutcome::idle);
    const auto stored = *r.db->entry_count();
    CHECK(stored > 0);
    CHECK(stored < 30);
    CHECK_FALSE(r.progress().walk_cursor.empty()); // the position of what was stored is committed
    CHECK(r.progress().phase == BaselinePhase::enumerating);
}

TEST_CASE("imprint baseline: a digest pass is not begun again inside the hour unless entries were stored since",
          "[imprint][baseline][step]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1);
    const auto plain = r.hasher;
    r.hasher = [plain](const std::string& path, std::chrono::milliseconds d) {
        HashAnswer a = plain(path, d);
        a.kind = HashKind::timeout; // the file stays pending, so a later pass has something to read
        return a;
    };
    REQUIRE(r.step() == TickOutcome::more); // walked
    REQUIRE(r.step() == TickOutcome::idle); // the first pass
    REQUIRE(r.hashed_paths.size() == 1);

    CHECK(r.step() == TickOutcome::idle); // no second pass inside the hour
    r.tree.clock += 59min;
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.hashed_paths.size() == 1);
    r.tree.clock += 2min;
    CHECK(r.step() == TickOutcome::idle); // an hour has passed: the pass runs, and ends
    CHECK(r.hashed_paths.size() == 2);

    // a slice that stores entries makes the next pass due at once
    set_excluded(r, {host_dir("/r/none")});
    REQUIRE(r.step() == TickOutcome::more); // the walk starts again under the new list
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.hashed_paths.size() == 3);
}

// ---- why the baseline is not indexing: a diagnostic `imprint.status` reports, an input to no verdict ----

TEST_CASE("imprint baseline: a step records that it is running, and the switch off", "[imprint][baseline][note]") {
    Rig r;
    CHECK(r.step_state.note == BaselineNote::starting); // before any step
    r.add_file("/r/a", 1);
    (void)r.step();
    CHECK(r.step_state.note == BaselineNote::running);
    SettingsChange off;
    off.enabled = false;
    REQUIRE(r.db->update_settings(off).has_value());
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.step_state.note == BaselineNote::off);
    SettingsChange on;
    on.enabled = true;
    REQUIRE(r.db->update_settings(on).has_value());
    (void)r.step();
    CHECK(r.step_state.note == BaselineNote::running); // the next step clears it
}

TEST_CASE("imprint baseline: an unreadable plan and a partial plan are noted apart", "[imprint][baseline][note]") {
    Rig r;
    r.add_file("/r/a", 1);
    r.plan.ok = false;
    (void)r.step();
    CHECK(r.step_state.note == BaselineNote::plan_unreadable);
    r.plan.ok = true;
    r.plan.partial = true;
    (void)r.step();
    CHECK(r.step_state.note == BaselineNote::plan_partial);
    r.plan.partial = false;
    (void)r.step();
    CHECK(r.step_state.note == BaselineNote::running);
}

TEST_CASE("imprint baseline: a filesystem scope the shell cannot make is noted, and is not a store error",
          "[imprint][baseline][note]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    r.scope_refused = true;
    (void)r.step();
    CHECK(r.step_state.note == BaselineNote::fs_scope_unavailable);
    CHECK(r.step_state.note != BaselineNote::store_error);
    r.scope_refused = false;
    r.enumerate_all();
    r.scope_refused = true;
    (void)r.step(); // the hash batch is refused its scope too
    CHECK(r.step_state.note == BaselineNote::fs_scope_unavailable);
    r.scope_refused = false;
    (void)r.step();
    CHECK(r.step_state.note == BaselineNote::running);
}

TEST_CASE("imprint baseline: a store that cannot be read is noted as a store error", "[imprint][baseline][note]") {
    Rig r;
    r.db->request_stop(); // every later store call is refused
    CHECK(r.step() == TickOutcome::store_error);
    CHECK(r.step_state.note == BaselineNote::store_error);
    CHECK(std::string{to_string(BaselineNote::store_dir_unnamed)} == "store_dir_unnamed");
}

// ---- a lookup's files are hashed ahead of the pass ----

/// Steps until the walk has stored every entry and no file is hashed yet.
void walk_by_steps(Rig& r) {
    r.listing_ids["/r"] = 77;
    for (int i = 0; i < 50 && (i == 0 || r.progress().phase == BaselinePhase::enumerating); ++i)
        (void)r.step();
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    REQUIRE(r.hashed_paths.empty());
}

TEST_CASE("imprint baseline: a named size is hashed ahead of a smaller queued file and finishes its ticket",
          "[imprint][baseline][lookup]") {
    Rig r;
    r.add_file("/r/small", 1, 5);
    r.add_file("/r/big", 2, 300);
    r.add_file("/r/also-big", 3, 300);
    walk_by_steps(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({300}, {});
    CHECK(r.step() == TickOutcome::more);
    // only the files of the size asked for were read, the pass's smaller file was not, and its position is unmoved
    auto hashed = r.hashed_paths;
    std::ranges::sort(hashed);
    CHECK(hashed == std::vector<std::string>{"/r/also-big", "/r/big"});
    CHECK(file_state(r, "small") == "pending//1");
    CHECK(*r.db->digest_cursor() == DigestCursor{0, 0, 0, 0});
    // the next step finds none left, ends the ticket, and goes on to the pass
    (void)r.step();
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    CHECK(answer.end == TicketEnd::finished);
    CHECK(file_state(r, "small") == "hashed//0");
}

TEST_CASE("imprint baseline: a ticket naming a size with nothing pending finishes at once", "[imprint][baseline][lookup]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    walk_by_steps(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({9999}, {});
    (void)r.step();
    CHECK(queue.wait(ticket, std::chrono::steady_clock::now()).end == TicketEnd::finished);
    CHECK(file_state(r, "a") == "hashed//0"); // the step went on to its own work
}

TEST_CASE("imprint baseline: a ticket is not served while the store takes no more", "[imprint][baseline][lookup]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    walk_by_steps(r);
    r.free_bytes = 0; // below the floor: paused_low_disk
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({5}, {});
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.hashed_paths.empty());
    queue.release_through(ticket); // the tick that owns it ends it
    CHECK(queue.wait(ticket, std::chrono::steady_clock::now()).end == TicketEnd::released);
}

TEST_CASE("imprint baseline: a lookup that cannot be hashed for lack of a scope ends the step and keeps its place",
          "[imprint][baseline][lookup]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    walk_by_steps(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({5}, {});
    r.scope_refused = true;
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.step_state.note == BaselineNote::fs_scope_unavailable);
    CHECK(r.hashed_paths.empty());
    r.scope_refused = false;
    (void)r.step();
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/a"});
    queue.close();
    (void)queue.wait(ticket, std::chrono::steady_clock::now());
}

// ---- a lookup's rehash ----

namespace {

/// Walks one file and lets the pass hash it, so the store holds it as hashed under 0x11.
Rig& one_hashed_file(Rig& r) {
    r.add_file("/r/a", 1, 5);
    walk_by_steps(r);
    for (int i = 0; i < 5 && file_state(r, "a") != "hashed//0"; ++i)
        (void)r.step();
    REQUIRE(file_state(r, "a") == "hashed//0");
    r.hashed_paths.clear();
    return r;
}

int64_t row_of(Rig& r, const char* name) {
    return std::stoll(r.text(("SELECT file_row FROM paths WHERE name = '" + std::string{name} + "'").c_str()));
}

RehashRow sought(int64_t file_row, std::uint8_t byte) {
    RehashRow row{file_row, {}};
    row.digest.fill(byte);
    return row;
}

} // namespace

TEST_CASE("imprint baseline: a rehash reads the file again and confirms the digest it was found under",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    one_hashed_file(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/a"});
    CHECK(file_state(r, "a") == "hashed//0");
    (void)r.step(); // nothing is left to read: the ticket ends
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    CHECK(answer.end == TicketEnd::finished);
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome.empty());
}

TEST_CASE("imprint baseline: a rehash of a file whose bytes changed stores the fresh digest and answers mismatch",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    one_hashed_file(r);
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::ok;
        a.sha256.fill(0x22);
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    (void)r.step();
    (void)r.step();
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome == "mismatch");
    CHECK(r.text("SELECT hex(sha256) FROM files") == std::string(64, '2'));
}

TEST_CASE("imprint baseline: a rehash of a row that holds another digest is answered without a read",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    one_hashed_file(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x33), sought(99999, 0x11)});
    (void)r.step();
    CHECK(r.hashed_paths.empty());
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    REQUIRE(answer.results.size() == 2);
    CHECK(answer.results[0].outcome == "mismatch");
    CHECK(answer.results[1].outcome == "mismatch");
    CHECK(r.text("SELECT hex(sha256) FROM files") == std::string(64, '1')); // the row was not re-armed
}

TEST_CASE("imprint baseline: a stop in the middle of a rehash hash ends the step, stores nothing and answers interrupted",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    one_hashed_file(r);
    r.hasher = [&r](const std::string&, std::chrono::milliseconds) {
        r.stop = [] { return true; }; // what a committed configure's flag does to a hash in flight
        HashAnswer a;
        a.kind = HashKind::interrupted;
        return a;
    };
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    CHECK(r.step() == TickOutcome::more);
    CHECK(file_state(r, "a") == "pending//1"); // re-armed, nothing stored from the interrupted read
    r.stop = [] { return false; };
    queue.release_through(ticket);
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome == "interrupted");
}

TEST_CASE("imprint baseline: a rehash that cannot make its filesystem scope answers scope_unavailable",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    one_hashed_file(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    // the volumes are synced before the store is asked to admit: the scope is lost between the two
    r.boundary.free_disk = [&r] {
        r.scope_refused = true;
        return r.free_bytes;
    };
    CHECK(r.step() == TickOutcome::more);
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome == "scope_unavailable");
    CHECK(r.hashed_paths.empty());
}

TEST_CASE("imprint baseline: a settings change committed inside a rehash hash is refused by the fence, not by a stop",
          "[imprint][baseline][lookup][rehash][fence]") {
    Rig r;
    one_hashed_file(r);
    const auto plain = r.hasher;
    r.hasher = [&r, plain](const std::string& path, std::chrono::milliseconds d) {
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(r.db->update_settings(list).has_value());
        return plain(path, d); // the read itself answers a whole, unchanged file
    };
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    CHECK(r.step() == TickOutcome::more);
    CHECK(file_state(r, "a") == "pending//1"); // the digest was not stored: the settings it was read under are gone
    CHECK(queue.next().has_value());           // and the ticket holds no answer for the row
    CHECK(queue.next()->results.empty());
    r.hasher = plain;
    for (int i = 0; i < 6 && queue.next().has_value() && queue.next()->results.empty(); ++i)
        (void)r.step(); // the list change is applied first, then the row is read again
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome.empty()); // read again under the settings in force, the digest held
    CHECK(file_state(r, "a") == "hashed//0");
}

TEST_CASE("imprint baseline: a rehash of a row under a directory excluded after it was hashed reads no file",
          "[imprint][baseline][lookup][rehash][policy]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/keep/a"), 1);
    r.add_file(r.at("/skip/b"), 2);
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    REQUIRE(file_state(r, "b") == "hashed//0");
    r.hashed_paths.clear();
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "b"), 0x11)});
    set_excluded(r, {r.at("/skip")});
    for (int i = 0; i < 6 && queue.next().has_value() && queue.next()->results.empty(); ++i)
        (void)r.step(); // the list change takes effect first, then the ticket is served
    CHECK(r.hashed_paths.empty()); // the excluded file is never opened for the lookup
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome == "mismatch"); // the row is gone with its directory: nothing confirms the digest
    CHECK(names_in(r) == "a");
}

namespace {

/// A hasher that answers `kind` for every file and, when `stop_step` is set, ends the step the way a committed
/// configure's flag does.
std::function<HashAnswer(const std::string&, std::chrono::milliseconds)> answering(Rig& r, HashKind kind, bool stop_step) {
    return [&r, kind, stop_step](const std::string&, std::chrono::milliseconds) {
        if (stop_step)
            r.stop = [] { return true; };
        HashAnswer a;
        a.kind = kind;
        return a;
    };
}

/// A hashed file whose rehash was cut in the middle: it waits for a hash, is listed, and no ticket waits any more.
Rig& cut_rehash(Rig& r, LookupQueue& queue) {
    one_hashed_file(r);
    r.hasher = answering(r, HashKind::interrupted, true);
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    REQUIRE(r.step() == TickOutcome::more);
    REQUIRE(file_state(r, "a") == "pending//1");
    REQUIRE(r.step_state.rehash_left == std::vector<int64_t>{row_of(r, "a")});
    r.stop = [] { return false; };
    queue.release_through(ticket);
    r.hashed_paths.clear();
    return r;
}

} // namespace

TEST_CASE("imprint baseline: a rehash cut mid-file is hashed at the next step with no ticket waiting",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    LookupQueue queue;
    cut_rehash(r, queue);
    const DigestCursor before = *r.db->digest_cursor();
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::ok;
        a.sha256.fill(0x11);
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/a"});
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(*r.db->digest_cursor() == before); // a left file never moves the pass
    CHECK(r.step_state.rehash_left.empty());
}

TEST_CASE("imprint baseline: a left file whose next hash is interrupted stays listed and is hashed by the step after",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    LookupQueue queue;
    cut_rehash(r, queue);
    r.hasher = answering(r, HashKind::interrupted, true);
    CHECK(r.step() == TickOutcome::more);
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(r.step_state.rehash_left.size() == 1);
    r.stop = [] { return false; };
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::ok;
        a.sha256.fill(0x11);
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(r.step_state.rehash_left.empty());
}

TEST_CASE("imprint baseline: a left file whose next hash answers busy stays listed and the step ends idle",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    LookupQueue queue;
    cut_rehash(r, queue);
    r.hasher = answering(r, HashKind::busy, false);
    CHECK(r.step() == TickOutcome::idle);
    CHECK(file_state(r, "a") == "pending//1"); // no row was rewritten
    CHECK(r.step_state.rehash_left.size() == 1);
}

TEST_CASE("imprint baseline: a left file whose hash answers busy holds back no volume that has a walk to run",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    LookupQueue queue;
    cut_rehash(r, queue);
    // the volume has a pass to walk, begun as a step begins one: from the identity the store holds
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, r.progress().volume_identity, r.now).value() == FencedWrite::stored);
    const BaselineProgress before = r.progress();
    r.hasher = answering(r, HashKind::busy, false);
    CHECK(r.step() == TickOutcome::more); // the walk took the step
    CHECK_FALSE(r.progress() == before);
    CHECK(r.step_state.rehash_left.size() == 1); // the row waits for the next step
}

TEST_CASE("imprint baseline: a left file whose fenced write is stale stays listed",
          "[imprint][baseline][lookup][rehash][fence]") {
    Rig r;
    LookupQueue queue;
    cut_rehash(r, queue);
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        SettingsChange list;
        list.excluded_dirs = std::vector<std::string>{host_dir("/srv/x")};
        REQUIRE(r.db->update_settings(list).has_value());
        HashAnswer a;
        a.kind = HashKind::ok;
        a.sha256.fill(0x11);
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(file_state(r, "a") == "pending//1"); // the digest was read under settings that are gone
    CHECK(r.step_state.rehash_left.size() == 1);
}

TEST_CASE("imprint baseline: a left file that does not wait for a hash is dropped without a read",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    one_hashed_file(r);
    r.step_state.rehash_left = {row_of(r, "a"), 99999}; // one holds its digest, one is no file at all
    (void)r.step();
    CHECK(r.hashed_paths.empty());
    CHECK(r.step_state.rehash_left.empty());
    CHECK(file_state(r, "a") == "hashed//0");
}

TEST_CASE("imprint baseline: the left list never holds a file twice or more than its cap",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    LookupQueue queue;
    cut_rehash(r, queue);
    // the same file cut again while still waiting is listed once
    r.hasher = answering(r, HashKind::interrupted, true);
    const auto again = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.step_state.rehash_left.size() == 1);
    r.stop = [] { return false; };
    queue.release_through(again);
    // a list that is full takes no more: the file waits for the pass, as every such file does
    r.step_state.rehash_left.clear();
    for (std::size_t i = 0; i < kRehashLeftMax; ++i)
        r.step_state.rehash_left.push_back(static_cast<int64_t>(900'000 + i));
    r.hasher = answering(r, HashKind::interrupted, true);
    const auto last = *queue.post({}, {sought(row_of(r, "a"), 0x11)});
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.step_state.rehash_left.size() == kRehashLeftMax);
    CHECK(std::ranges::find(r.step_state.rehash_left, row_of(r, "a")) == r.step_state.rehash_left.end());
    CHECK(file_state(r, "a") == "pending//1");
    r.stop = [] { return false; };
    queue.release_through(last);
}

TEST_CASE("imprint baseline: a stop during a rehash ticket leaves the files it did not reach holding their digests",
          "[imprint][baseline][lookup][rehash]") {
    Rig r;
    r.add_file("/r/a", 1, 5);
    r.add_file("/r/b", 2, 6);
    r.add_file("/r/c", 3, 7);
    walk_by_steps(r);
    for (int i = 0; i < 12 && r.text("SELECT count(*) FROM files WHERE hash_state = 'hashed'") != "3"; ++i)
        (void)r.step();
    REQUIRE(r.text("SELECT count(*) FROM files WHERE hash_state = 'hashed'") == "3");
    r.hashed_paths.clear();
    r.hasher = [&r](const std::string&, std::chrono::milliseconds) {
        r.stop = [] { return true; }; // the plugin's shutdown, or a committed configure, in the first hash
        HashAnswer a;
        a.kind = HashKind::interrupted;
        return a;
    };
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {sought(row_of(r, "a"), 0x11), sought(row_of(r, "b"), 0x11), sought(row_of(r, "c"), 0x11)});
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/a"}); // the batch ended on the first file
    CHECK(file_state(r, "a") == "pending//1");                 // the one in flight is left waiting
    CHECK(file_state(r, "b") == "hashed//0");                  // the others keep the digest they were found under
    CHECK(file_state(r, "c") == "hashed//0");
    queue.close(); // the shutdown that ends the plugin's lookups
    const auto answer = queue.wait(ticket, std::chrono::steady_clock::now());
    CHECK(answer.end == TicketEnd::closed);
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome == "interrupted");
}

// ---- the tag key and the tag switch (ADR-3019 D10, D14) ----

namespace {

/// A device tag key over an in-memory file, as agent core's own tests build one.
std::shared_ptr<const yuzu::agent::TagKey> make_tag_key(unsigned char start = 0x30) {
    namespace ya = yuzu::agent;
    yuzu::shared::tag_key::Key raw{};
    for (std::size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<unsigned char>(start + i);
    const std::string payload(yuzu::shared::tag_key::encode_payload(1, raw).view());
    ya::TagKeyOps ops;
    ops.check_volume = [](const std::filesystem::path&) { return ya::TagKeyReason::none; };
    ops.read_file = [&payload](const std::filesystem::path&) {
        ya::TagKeyFileRead out;
        out.bytes.assign(payload);
        return out;
    };
    ops.random = [](unsigned char*, std::size_t) { return false; };
    ops.write_temp = [](const std::filesystem::path&, std::string_view) { return ya::TagKeyTempWrite{}; };
    ops.publish = [](const std::filesystem::path&, const std::filesystem::path&, bool) {
        return ya::TagKeyPublish::failed;
    };
    ops.remove_temp = [](const std::filesystem::path&) {};
    auto opened = ya::TagKey::open_or_create_for_test("fake-data-dir", ops);
    REQUIRE(opened.key.has_value());
    return std::make_shared<const yuzu::agent::TagKey>(std::move(*opened.key));
}

void set_tags(Rig& r, bool on) {
    SettingsChange change;
    change.tags_enabled = on;
    REQUIRE(r.db->update_settings(change).has_value());
}

} // namespace

TEST_CASE("imprint baseline: with the tag switch off the key is never opened and no unit carries a tag leg",
          "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.key_answer = {make_tag_key(), "ready"}; // a key is there to be opened, and must not be
    set_tags(r, false);
    r.add_file("/r/a", 1, 10);
    r.add_file("/r/b", 2, 20);
    (void)r.step();
    (void)r.step();
    CHECK(r.hashed_paths.size() == 2); // the work goes on without tags
    CHECK(r.key_opens == 0);
    REQUIRE_FALSE(r.unit_tags.empty());
    for (const UnitTags& tags : r.unit_tags) {
        CHECK_FALSE(tags.key);
        CHECK_FALSE(tags.read);
    }
}

TEST_CASE("imprint baseline: with the switch on the key is opened once, held, and given to the hashing and the walk",
          "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    const auto key = make_tag_key();
    r.key_answer = {key, "ready"};
    r.add_file("/r/a", 1, 10);
    (void)r.step(); // walks the volume, which is building
    (void)r.step(); // hashes it
    (void)r.step();
    CHECK(r.key_opens == 1); // opened at the first step with the switch on, held after
    CHECK(r.hashed_paths.size() == 1);
    bool listed_with_reads = false;
    for (const UnitTags& tags : r.unit_tags) {
        CHECK(tags.key == key);
        listed_with_reads = listed_with_reads || tags.read;
    }
    CHECK(listed_with_reads); // a building volume's stamps also read the tag
    // Switching off ends the tag legs without dropping the held key; switching on again opens nothing.
    set_tags(r, false);
    r.unit_tags.clear();
    r.add_file("/r/b", 2, 20);
    (void)r.step();
    (void)r.step();
    for (const UnitTags& tags : r.unit_tags)
        CHECK_FALSE(tags.key);
    set_tags(r, true);
    (void)r.step();
    CHECK(r.key_opens == 1);
}

TEST_CASE("imprint baseline: a tag key that is not ready leaves the units without tags and hashing goes on",
          "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagKeyCell cell;
    r.step_state.tag_key_cell = &cell;
    r.key_answer = {nullptr, "unavailable:foreign_owner"};
    r.add_file("/r/a", 1, 10);
    (void)r.step();
    (void)r.step();
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(r.key_opens == 1);
    CHECK(cell.get() == "unavailable:foreign_owner");
    for (const UnitTags& tags : r.unit_tags) {
        CHECK_FALSE(tags.key);
        CHECK_FALSE(tags.read);
    }
    // Not tried again by the steps that follow: only a committed configure asks again.
    (void)r.step();
    (void)r.step();
    CHECK(r.key_opens == 1);
    set_tags(r, false);
    (void)r.step();
    CHECK(r.key_opens == 1); // off: never asked
    r.key_answer = {make_tag_key(), "ready"};
    set_tags(r, true);
    (void)r.step();
    CHECK(r.key_opens == 2);
    CHECK(cell.get() == "ready");
}

TEST_CASE("imprint baseline: a build with no key opener keeps no key and says unsupported", "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagKeyCell cell;
    r.step_state.tag_key_cell = &cell;
    r.boundary.open_tag_key = nullptr;
    r.add_file("/r/a", 1, 10);
    (void)r.step();
    (void)r.step();
    CHECK(cell.get() == "unsupported");
    CHECK(file_state(r, "a") == "hashed//0");
}

TEST_CASE("imprint baseline: a configure that switches tags off while a hash waits refuses the result as stale",
          "[imprint][baseline][digest][tag]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    const auto plain = r.hasher;
    r.hasher = [&r, plain](const std::string& path, std::chrono::milliseconds d) {
        set_tags(r, false); // the committed configure; the plugin also sets the step's flag after it
        return plain(path, d);
    };
    CHECK(r.batch() == BatchOutcome::stale);
    CHECK(file_state(r, "a") == "pending//1"); // no digest stored; the file waits
}

// ---- leads and tag outcomes through the steps ----

namespace {

/// A hasher that answers the file as stamped, with the digest `byte` and the tag state `tag`; a written tag moves the
/// file's change time, which the confirming hash's stamp carries, so the stamp the next walk reads is the one stored.
std::function<HashAnswer(const std::string&, std::chrono::milliseconds)> tagging_hasher(Rig& r, std::uint8_t byte,
                                                                                          std::string_view tag) {
    return [&r, byte, tag](const std::string& path, std::chrono::milliseconds) {
        if (tag == "written")
            r.stamps.at(path).ctime_s += 5;
        HashAnswer a;
        a.kind = HashKind::ok;
        a.sha256.fill(byte);
        a.before = a.after = r.stamps.at(path);
        a.tag = tag;
        return a;
    };
}

std::string tag_state_of_file(Rig& r, const std::string& name) {
    return r.text(("SELECT f.tag_state FROM files f JOIN paths p ON p.file_row = f.file_row WHERE p.name = '" + name + "'")
                      .c_str());
}

std::string volume_tag_counts(Rig& r) {
    return r.text("SELECT tag_capable || '/' || tag_writes || '/' || tag_hits || '/' || tag_misses || '/' || tag_refusals "
                  "FROM volumes");
}

} // namespace

TEST_CASE("imprint baseline: a stamp's lead is kept on the pending row and the hash that confirms it counts a hit",
          "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1, 10);
    r.add_file("/r/b", 2, 20);
    Sha256Digest named{};
    named.fill(0x11);
    r.leads["/r/a"] = named;      // the tag of a names the digest the hash will find
    r.leads["/r/b"].fill(0x22);   // the tag of b names another one
    r.enumerate_all();
    CHECK(r.text("SELECT count(*) FROM files WHERE lead_sha256 IS NOT NULL AND hash_state = 'pending'") == "2");
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(file_state(r, "b") == "hashed//0"); // a lead never stands for a digest: b was hashed
    CHECK(r.text("SELECT count(*) FROM files WHERE lead_sha256 IS NOT NULL") == "0");
    CHECK(volume_tag_counts(r) == "0/0/1/1/0"); // one hit, one miss, and nothing written
}

TEST_CASE("imprint baseline: a file whose tag was written reads the same on the next pass", "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.hasher = tagging_hasher(r, 0x11, "written");
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(tag_state_of_file(r, "a") == "written");
    CHECK(volume_tag_counts(r) == "1/1/0/0/0");
    // The next pass stamps the file as the tag write left it: the stored row judges it the same and keeps its digest.
    r.rewalk();
    r.enumerate_all();
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(tag_state_of_file(r, "a") == "written");
}

TEST_CASE("imprint baseline: a tag write that timed out or found the slot busy leaves the file hashed, counted "
          "refused, and the volume unproven",
          "[imprint][baseline][tag]") {
    for (const char* state : {"timeout", "busy"}) {
        Rig r;
        r.listing_ids["/r"] = 77;
        r.add_file("/r/a", 1, 10);
        r.enumerate_all();
        r.hasher = tagging_hasher(r, 0x11, state);
        CHECK(r.batch() == BatchOutcome::pass_done);
        CHECK(file_state(r, "a") == "hashed//0");
        CHECK(tag_state_of_file(r, "a") == state);
        CHECK(volume_tag_counts(r) == "0/0/0/0/1"); // no tag was set: reported under refused=
    }
}

TEST_CASE("imprint baseline: a tag write the file refused is hashed and counted refused", "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.hasher = tagging_hasher(r, 0x11, "access_denied");
    CHECK(r.batch() == BatchOutcome::pass_done);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(tag_state_of_file(r, "a") == "access_denied");
    CHECK(volume_tag_counts(r) == "0/0/0/0/1");
}

TEST_CASE("imprint baseline: a hash that answered changed after a tag call stores no digest and no tag state",
          "[imprint][baseline][tag]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 1, 10);
    r.enumerate_all();
    r.hasher = [&r](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::changed; // the file moved under the tag write
        a.before = a.after = r.stamps.at(path);
        return a;
    };
    (void)r.batch();
    CHECK(file_state(r, "a") == "pending/changed/1");
    CHECK(tag_state_of_file(r, "a") == "none");
    CHECK(volume_tag_counts(r) == "0/0/0/0/0");
}

// ---- a lookup's tag leads ----

namespace {

/// `count` files whose tags name `lead` (their sizes fall as their names rise) and one smaller file with no tag.
void add_led_files(Rig& r, int count, std::uint8_t lead) {
    for (int i = 0; i < count; ++i) {
        const std::string path = std::format("/r/led{:02}", i);
        r.add_file(path, static_cast<std::uint64_t>(i + 1), static_cast<std::uint64_t>(1000 - i));
        r.leads[path].fill(lead);
    }
    r.add_file("/r/tiny", 500, 3);
}

Sha256Digest digest_filled(std::uint8_t byte) {
    Sha256Digest d{};
    d.fill(byte);
    return d;
}

} // namespace

TEST_CASE("imprint baseline: the files a lookup's digest leads to are hashed first, each once, then its sizes",
          "[imprint][baseline][lookup][tag]") {
    Rig r;
    constexpr int kLed = 33; // one more than a batch
    add_led_files(r, kLed, 0x11);
    walk_by_steps(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({3}, {}, {digest_filled(0x11)}); // the tiny file's size is also asked for
    for (int i = 0; i < 6 && r.hashed_paths.size() < static_cast<std::size_t>(kLed) + 1; ++i)
        (void)r.step();
    REQUIRE(r.hashed_paths.size() >= static_cast<std::size_t>(kLed) + 1);
    for (int i = 0; i < kLed; ++i) // in row order: the order the files were stored, whatever their sizes
        CHECK(r.hashed_paths[static_cast<std::size_t>(i)] == std::format("/r/led{:02}", i));
    CHECK(r.hashed_paths[kLed] == "/r/tiny"); // the size phase read from its own position, smaller than every lead
    std::ranges::sort(r.hashed_paths);
    CHECK(std::ranges::adjacent_find(r.hashed_paths) == r.hashed_paths.end()); // no file twice
    (void)r.step();
    CHECK(queue.wait(ticket, std::chrono::steady_clock::now()).end == TicketEnd::finished);
    CHECK(volume_tag_counts(r) == "0/0/33/0/0"); // every lead was confirmed by its hash
}

TEST_CASE("imprint baseline: a lead whose hash is refused is not read again by the same ticket",
          "[imprint][baseline][lookup][tag]") {
    Rig r;
    add_led_files(r, 2, 0x11);
    walk_by_steps(r);
    int tries = 0;
    const auto plain = r.hasher;
    r.hasher = [&](const std::string& path, std::chrono::milliseconds d) {
        if (path == "/r/led00") {
            ++tries;
            HashAnswer a;
            a.kind = HashKind::timeout; // the file waits for a later pass
            return a;
        }
        return plain(path, d);
    };
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {}, {digest_filled(0x11)});
    (void)r.step(); // the lead phase takes both files, in row order, and the refused one is passed over
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/led00", "/r/led01"});
    CHECK(tries == 1);
    CHECK(file_state(r, "led00").starts_with("pending/timeout"));
    CHECK(file_state(r, "led01") == "hashed//0");
    // The next step's lead phase has nothing past its position: the ticket ends before any file is read for it.
    r.hashed_paths.clear();
    (void)r.step();
    CHECK(queue.wait(ticket, std::chrono::steady_clock::now()).end == TicketEnd::finished);
}

TEST_CASE("imprint baseline: a lead the hash refutes yields no digest match and one miss", "[imprint][baseline][lookup][tag]") {
    Rig r;
    r.add_file("/r/a", 1, 10);
    r.leads["/r/a"].fill(0x11);
    r.hasher = tagging_hasher(r, 0x22, "none"); // the file holds other bytes than its tag named
    walk_by_steps(r);
    LookupQueue queue;
    r.step_state.lookups = &queue;
    (void)queue.post({}, {}, {digest_filled(0x11)});
    (void)r.step();
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(r.text("SELECT hex(sha256) FROM files") == std::string(64, '2'));
    CHECK(volume_tag_counts(r) == "0/0/0/1/0");
}

TEST_CASE("imprint baseline: with tags off a lookup does not read stored leads first", "[imprint][baseline][lookup][tag]") {
    for (const bool tags : {true, false}) {
        Rig r;
        r.add_file("/r/small", 1, 5);
        r.add_file("/r/led", 2, 900);
        r.leads["/r/led"].fill(0x11);
        walk_by_steps(r);
        set_tags(r, tags);
        LookupQueue queue;
        r.step_state.lookups = &queue;
        (void)queue.post({}, {}, {digest_filled(0x11)});
        (void)r.step();
        REQUIRE_FALSE(r.hashed_paths.empty());
        // The pass hashes the smallest first; only a lead phase puts the large file ahead of it.
        CHECK(r.hashed_paths.front() == (tags ? "/r/led" : "/r/small"));
    }
}

// ---- a disk that keeps real tags: the acceptance fixtures (ADR-3019 D10) ----

namespace {

/// A disk whose files carry a tag attribute, read and written through the real rules of agent core
/// (`seal_walk_tag`, `walk_tag_lead_of`, `walk_confirm_kind_of`) under a real `TagKey`. The Rig's stamps follow the
/// files' content, and a tag write moves the change time as the OS does.
struct TagDisk {
    Rig& rig;
    std::shared_ptr<const yuzu::agent::TagKey> key;
    std::map<std::string, std::string> content; // path -> the file's bytes
    std::map<std::string, std::string> tags;    // path -> the attribute's bytes
    std::function<void(const std::string&)> before_confirm; // runs between a tag's set and the confirming hash
    int hashes{0};

    explicit TagDisk(Rig& r, std::shared_ptr<const yuzu::agent::TagKey> k = make_tag_key()) : rig{r}, key{std::move(k)} {
        install();
    }

    static Sha256Digest digest_of(const std::string& bytes) {
        std::uint64_t h = 1469598103934665603ULL;
        for (const unsigned char c : bytes)
            h = (h ^ c) * 1099511628211ULL;
        Sha256Digest d{};
        for (std::size_t i = 0; i < d.size(); ++i)
            d[i] = static_cast<std::uint8_t>((h >> (8 * (i % 8))) + i);
        return d;
    }
    static std::string hex_of(const Sha256Digest& d) {
        std::string out;
        for (const auto b : d)
            out += std::format("{:02x}", b);
        return out;
    }

    void add(const std::string& path, std::uint64_t id, std::string bytes) {
        rig.add_file(path, id, bytes.size());
        content[path] = std::move(bytes);
    }
    /// A same-size edit that puts the modification time back: only the change time shows it.
    void edit_keeping_times(const std::string& path, std::string bytes) {
        REQUIRE(bytes.size() == content.at(path).size());
        content[path] = std::move(bytes);
        rig.stamps.at(path).ctime_s += 11;
    }

    void install() {
        rig.lead_fn = [this](const std::string& path, const fsd::FileStamp& stamp) -> std::optional<Sha256Digest> {
            namespace ya = yuzu::agent;
            if (!key)
                return std::nullopt;
            ya::win::FileEaResult read;
            read.status = ya::BoundedStatus::Completed;
            read.stamp = stamp;
            if (const auto it = tags.find(path); it == tags.end()) {
                read.outcome = ya::win::FileEaOutcome::absent;
            } else {
                read.outcome = ya::win::FileEaOutcome::ok;
                read.value = it->second;
            }
            const auto lead = ya::walk_tag_lead_of(read, stamp, *key);
            return lead.kind == ya::WalkTagKind::lead ? digest_of_hex(lead.hex) : std::nullopt;
        };
        rig.hasher = [this](const std::string& path, std::chrono::milliseconds) {
            namespace ya = yuzu::agent;
            ++hashes;
            HashAnswer a;
            a.kind = HashKind::ok;
            const fsd::FileStamp first = rig.stamps.at(path);
            const Sha256Digest d = digest_of(content.at(path));
            a.sha256 = d;
            a.before = a.after = first;
            if (!key)
                return a;
            const auto tag = ya::seal_walk_tag(*key, hex_of(d), first);
            REQUIRE(tag.has_value());
            const std::string bytes(reinterpret_cast<const char*>(tag->data()), tag->size());
            if (const auto held = tags.find(path); held != tags.end() && held->second == bytes) {
                a.tag = "kept"; // the attribute already holds these bytes: nothing is set
                return a;
            }
            tags[path] = bytes; // the set, which moves the change time
            fsd::FileStamp wrote = first;
            wrote.ctime_s += 7;
            rig.stamps[path] = wrote;
            if (before_confirm)
                before_confirm(path);
            const fsd::FileStamp again_stamp = rig.stamps.at(path);
            const auto kind = ya::walk_confirm_kind_of(hex_of(d), wrote, ya::WalkHashKind::ok,
                                                       hex_of(digest_of(content.at(path))), again_stamp);
            if (kind != ya::WalkHashKind::ok) {
                a.kind = kind;
                a.sha256 = {};
                a.before = a.after = {};
                return a;
            }
            a.before = a.after = again_stamp; // the stamp a hash held stable after the set
            a.tag = "written";
            return a;
        };
    }

    [[nodiscard]] std::string lead_of_row(const std::string& name) const {
        return rig.text(("SELECT CASE WHEN f.lead_sha256 IS NULL THEN 'none' ELSE lower(hex(f.lead_sha256)) END FROM files f "
                         "JOIN paths p ON p.file_row = f.file_row WHERE p.name = '" + name + "'")
                            .c_str());
    }
    [[nodiscard]] std::string digest_of_row(const std::string& name) const {
        return rig.text(("SELECT CASE WHEN f.sha256 IS NULL THEN 'none' ELSE lower(hex(f.sha256)) END FROM files f "
                         "JOIN paths p ON p.file_row = f.file_row WHERE p.name = '" + name + "'")
                            .c_str());
    }
};

/// The names the store answers for `digest`, as a lookup reads them.
std::size_t answered_names(Rig& r, const Sha256Digest& digest) {
    AnswerRead read;
    read.quota = 10;
    const auto snap = r.db->answer_snapshot(std::vector{digest}, read);
    REQUIRE(snap.has_value());
    return snap->matches.at(0).size();
}

} // namespace

TEST_CASE("imprint baseline: a file hashed with a tag reads the tag back as a lead to its own digest",
          "[imprint][baseline][tag][acceptance]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagDisk disk{r};
    disk.add("/r/a", 1, "alpha");
    r.enumerate_all();
    CHECK(disk.lead_of_row("a") == "none"); // a file with no tag has no lead
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    CHECK(disk.digest_of_row("a") == TagDisk::hex_of(TagDisk::digest_of("alpha")));
    CHECK(tag_state_of_file(r, "a") == "written");
    // The next pass reads the tag as the hash left it, and the row, hashed under that stamp, is the same file.
    r.rewalk();
    r.enumerate_all();
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(disk.hashes == 1);
}

TEST_CASE("imprint baseline: a tampered tag and a tag copied to another file give no lead, and the file is hashed first",
          "[imprint][baseline][tag][acceptance]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagDisk disk{r};
    disk.add("/r/a", 1, "alpha");
    disk.add("/r/b", 2, "bravo");
    disk.add("/r/c", 3, "charlie");
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done); // every file is hashed and tagged
    // a carries a flipped byte, b carries a copy of a's tag, c keeps its own.
    disk.tags["/r/a"][10] = static_cast<char>(disk.tags["/r/a"][10] ^ 0x01);
    disk.tags["/r/b"] = disk.tags["/r/a"];
    // Each file's change time moves, so the next walk re-arms every row and reads its tag again.
    for (const auto& [path, bytes] : std::map<std::string, std::string>{{"/r/a", "alpha"}, {"/r/b", "bravo"}, {"/r/c", "charlie"}})
        disk.edit_keeping_times(path, bytes);
    r.rewalk();
    r.enumerate_all();
    CHECK(disk.lead_of_row("a") == "none"); // a damaged tag
    CHECK(disk.lead_of_row("b") == "none"); // a tag sealed for another file
    CHECK(disk.lead_of_row("c") == TagDisk::hex_of(TagDisk::digest_of("charlie"))); // the control: a good tag leads
    for (const char* name : {"a", "b", "c"})
        CHECK(disk.digest_of_row(name) == "none"); // no digest until a hash makes one
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    CHECK(disk.digest_of_row("a") == TagDisk::hex_of(TagDisk::digest_of("alpha")));
    CHECK(disk.digest_of_row("b") == TagDisk::hex_of(TagDisk::digest_of("bravo")));
    CHECK(tag_state_of_file(r, "a") == "written"); // the hash replaced the damaged tag
    CHECK(tag_state_of_file(r, "c") == "kept");    // the good one was already right
}

TEST_CASE("imprint baseline: a same-size edit with the times put back re-arms the row; its tag is only a lead to the stale digest",
          "[imprint][baseline][tag][acceptance]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagDisk disk{r};
    disk.add("/r/a", 1, "alpha");
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    const Sha256Digest stale = TagDisk::digest_of("alpha");
    const Sha256Digest fresh = TagDisk::digest_of("omega");
    CHECK(answered_names(r, stale) == 1);
    disk.edit_keeping_times("/r/a", "omega"); // same size, same modification time; the tag is still valid for the file
    r.rewalk();
    r.enumerate_all();
    CHECK(file_state(r, "a") == "pending//1"); // the change time re-armed it
    CHECK(disk.lead_of_row("a") == TagDisk::hex_of(stale)); // the tag still verifies, for the digest of the old bytes
    CHECK(answered_names(r, stale) == 0); // a pending row answers nothing, whatever its tag says
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    CHECK(disk.digest_of_row("a") == TagDisk::hex_of(fresh));
    CHECK(answered_names(r, stale) == 0);
    CHECK(answered_names(r, fresh) == 1);
    CHECK(volume_tag_counts(r) == "1/2/0/1/0"); // one miss: the lead named the stale digest
}

TEST_CASE("imprint baseline: a hash whose confirming read finds other content stores no digest",
          "[imprint][baseline][tag][acceptance]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagDisk disk{r};
    disk.add("/r/a", 1, "alpha");
    r.enumerate_all();
    disk.before_confirm = [&](const std::string& path) {
        disk.content[path] = "alphb"; // the file changed between the set and the confirming hash
        r.stamps.at(path).ctime_s += 3;
    };
    (void)r.batch();
    CHECK(file_state(r, "a") == "pending/changed/1");
    CHECK(disk.digest_of_row("a") == "none");
    CHECK(answered_names(r, TagDisk::digest_of("alpha")) == 0);
}

TEST_CASE("imprint baseline: an empty store over tagged files holds leads and no digest until each file is hashed",
          "[imprint][baseline][tag][acceptance]") {
    Rig first;
    first.listing_ids["/r"] = 77;
    TagDisk before{first};
    before.add("/r/a", 1, "alpha");
    before.add("/r/b", 2, "bravo");
    first.enumerate_all();
    REQUIRE(first.batch() == BatchOutcome::pass_done);
    // The index is lost: a new store over the same disk, whose files carry the tags the first run made.
    Rig lost;
    lost.listing_ids["/r"] = 77;
    TagDisk disk{lost, before.key};
    disk.add("/r/a", 1, "alpha");
    disk.add("/r/b", 2, "bravo");
    disk.tags = before.tags;
    lost.stamps = first.stamps;
    lost.enumerate_all();
    CHECK(disk.lead_of_row("a") == TagDisk::hex_of(TagDisk::digest_of("alpha")));
    CHECK(disk.lead_of_row("b") == TagDisk::hex_of(TagDisk::digest_of("bravo")));
    CHECK(disk.digest_of_row("a") == "none");
    CHECK(answered_names(lost, TagDisk::digest_of("alpha")) == 0); // a lead is not a match
    REQUIRE(lost.batch() == BatchOutcome::pass_done);
    CHECK(answered_names(lost, TagDisk::digest_of("alpha")) == 1);
    CHECK(answered_names(lost, TagDisk::digest_of("bravo")) == 1);
    CHECK(tag_state_of_file(lost, "a") == "kept"); // the attribute already held the right bytes
    CHECK(volume_tag_counts(lost) == "1/0/2/0/0");  // two leads, both confirmed by their hashes
}

TEST_CASE("imprint baseline: a snapshot rollback that keeps the volume's identity re-arms the rows and hashes them first", // cutover-ok: a volume snapshot revert, not an earlier build
          "[imprint][baseline][tag][acceptance]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagDisk disk{r};
    disk.add("/r/a", 1, "v1");
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done); // v1 hashed and tagged
    const std::string v1_tag = disk.tags.at("/r/a");
    const fsd::FileStamp v1_stamp = r.stamps.at("/r/a");
    // The file is rewritten, a later pass stores its digest, then the volume is rolled back to the snapshot. // cutover-ok: a volume snapshot revert, not an earlier build
    disk.content["/r/a"] = "v2";
    r.stamps.at("/r/a").mtime_s += 60;
    r.stamps.at("/r/a").ctime_s += 60;
    r.rewalk();
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    CHECK(answered_names(r, TagDisk::digest_of("v2")) == 1);
    disk.content["/r/a"] = "v1";
    disk.tags["/r/a"] = v1_tag; // the snapshot brings back the attribute as it was
    r.stamps.at("/r/a") = v1_stamp;
    r.stamps.at("/r/a").ctime_s += 500; // the restore is a change of its own
    r.rewalk();
    r.enumerate_all();
    CHECK(file_state(r, "a") == "pending//1");
    CHECK(answered_names(r, TagDisk::digest_of("v2")) == 0); // the digest of the file before the rollback is not answered cutover-ok: a volume snapshot revert, not an earlier build
    CHECK(answered_names(r, TagDisk::digest_of("v1")) == 0); // and nothing is answered for it until it is hashed
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    CHECK(answered_names(r, TagDisk::digest_of("v1")) == 1);
    CHECK(answered_names(r, TagDisk::digest_of("v2")) == 0);
}

TEST_CASE("imprint baseline: a tag made with a copy of the key on a cloned binding is a lead and never a digest",
          "[imprint][baseline][tag][acceptance]") {
    Rig r;
    TagDisk disk{r};
    disk.add("/r/x", 1, "evil bytes");
    // Whoever holds a copy of the key seals a tag naming a digest of their choice for the binding of x.
    const Sha256Digest chosen = TagDisk::digest_of("good bytes");
    const auto forged = yuzu::agent::seal_walk_tag(*disk.key, TagDisk::hex_of(chosen), r.stamps.at("/r/x"));
    REQUIRE(forged.has_value());
    disk.tags["/r/x"].assign(reinterpret_cast<const char*>(forged->data()), forged->size());
    walk_by_steps(r);
    CHECK(disk.lead_of_row("x") == TagDisk::hex_of(chosen)); // it verifies, so it leads
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({}, {}, {chosen});
    (void)r.step();
    CHECK(disk.digest_of_row("x") == TagDisk::hex_of(TagDisk::digest_of("evil bytes"))); // the hash of the file decides
    CHECK(answered_names(r, chosen) == 0); // the digest the tag named is never answered for it
    CHECK(volume_tag_counts(r) == "1/1/0/1/0");
    (void)queue.wait(ticket, std::chrono::steady_clock::now());
}

TEST_CASE("imprint baseline: a new key makes every tag a mismatch, the files are hashed, and the write replaces the tag",
          "[imprint][baseline][tag][acceptance]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    TagDisk disk{r};
    disk.add("/r/a", 1, "alpha");
    r.enumerate_all();
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    const std::string old_tag = disk.tags.at("/r/a");
    disk.key = make_tag_key(0x70); // the key file was lost and a new one made
    disk.edit_keeping_times("/r/a", "alpha");
    r.rewalk();
    r.enumerate_all();
    CHECK(disk.lead_of_row("a") == "none"); // the old tag does not verify under the new key
    CHECK(file_state(r, "a") == "pending//1");
    REQUIRE(r.batch() == BatchOutcome::pass_done);
    CHECK(tag_state_of_file(r, "a") == "written");
    CHECK(disk.tags.at("/r/a") != old_tag);
    // The tag the new key made leads on the next walk.
    disk.edit_keeping_times("/r/a", "alpha");
    r.rewalk();
    r.enumerate_all();
    CHECK(disk.lead_of_row("a") == TagDisk::hex_of(TagDisk::digest_of("alpha")));
}

// ---- change notifications ---------------------------------------------------------------------

namespace {

/// Steps until the volume's walk has ended (bounded).
void walk_to_end(Rig& r) {
    (void)r.step();
    for (int i = 0; i < 50 && r.progress().phase == BaselinePhase::enumerating; ++i)
        (void)r.step();
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
}

std::string position_of(Rig& r, const std::string& key) {
    for (const auto& v : *r.db->volumes())
        if (v.volume_key == key)
            return v.notify_position_set ? v.notify_position : std::string{"none"};
    return "absent";
}

} // namespace

TEST_CASE("imprint baseline: a position is captured before a volume is walked and stored with the pass that walks it",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    int captures = 0;
    std::vector<int> stamped_before;
    r.boundary.notify_capture = [&](const ImprintUnit&) {
        stamped_before.push_back(r.stamp_calls);
        return NotifyCapture{NotifyCapture::Kind::captured, "p" + std::to_string(++captures), {}};
    };

    SECTION("a volume the store does not hold") {
        r.plan.units[0].volume_key = "a-new-volume";
        (void)r.sync();
        CHECK(stamped_before == std::vector<int>{0});
        CHECK(position_of(r, "a-new-volume") == "p1");
    }
    SECTION("a reconcile pass") {
        walk_to_end(r);
        const int walked = r.stamp_calls;
        r.now += kReconcileIntervalSeconds;
        walk_to_end(r);
        // one before the first listing of the volume the store already held, one before the reconcile walk
        CHECK(stamped_before == std::vector<int>{0, walked});
        CHECK(position_of(r, r.unit.volume_key) == "p2");
        CHECK(r.progress().pass == 2);
    }
}

TEST_CASE("imprint baseline: a volume with no journal is walked, reads current and says why once",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    int captures = 0;
    r.boundary.notify_capture = [&](const ImprintUnit&) {
        ++captures;
        return NotifyCapture{NotifyCapture::Kind::unavailable, {}, "access_denied"};
    };
    yuzu::test::LogCapture log;
    walk_to_end(r);
    for (int pass = 0; pass < 2; ++pass) {
        r.now += kReconcileIntervalSeconds;
        walk_to_end(r);
    }
    log.stop();
    CHECK(captures == 3); // asked once before each walk
    CHECK(position_of(r, r.unit.volume_key) == "none");
    CHECK(r.coverage_of_volume().empty());
    CHECK(r.volume_state(r.unit.volume_key) == "current");
    const std::string said =
        "change notifications of volume " + std::to_string(r.volume_id) + " are not available: access_denied";
    const std::string text = log.text();
    REQUIRE(text.find(said) != std::string::npos);
    CHECK(text.find(said, text.find(said) + 1) == std::string::npos);
}

namespace {

/// A fake change journal on a rig: each capture answers a new position, each read the next queued batch, or an
/// empty one at the position read from.
struct Journal {
    std::deque<NotifyBatch> batches;
    std::vector<std::string> asked; // the positions read from
    int captures{0};

    explicit Journal(Rig& r) {
        r.boundary.notify_capture = [this](const ImprintUnit&) {
            return NotifyCapture{NotifyCapture::Kind::captured, "c" + std::to_string(++captures), {}};
        };
        r.boundary.notify_read = [this](const ImprintUnit&, const std::string& position, const NotifyExcluded&,
                                        const std::function<bool()>&) {
            asked.push_back(position);
            NotifyBatch out;
            out.kind = NotifyBatch::Kind::changes;
            out.next_position = position;
            if (!batches.empty()) {
                out = std::move(batches.front());
                batches.pop_front();
            }
            return out;
        };
    }
    /// A read that lost records (`gap`), did not complete or could not place its first record.
    void queue(NotifyBatch::Kind kind, std::string_view cause = {}, bool more = false) {
        NotifyBatch b;
        b.kind = kind;
        b.cause = cause;
        b.more = more;
        batches.push_back(std::move(b));
    }
    void queue(std::vector<NotifyScope> scopes, std::string next, bool more = false) {
        NotifyBatch b;
        b.kind = NotifyBatch::Kind::changes;
        b.scopes = std::move(scopes);
        b.next_position = std::move(next);
        b.more = more;
        batches.push_back(std::move(b));
    }
};

/// A walked volume whose position is "p0": the rig's pass began with it, and the walk is over.
void walked_from(Rig& r) {
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    for (int i = 0; i < 20 && r.step() == TickOutcome::more; ++i) {
    }
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
}

/// Ends the slice running after `stamps` more stamps: the clock jumps past its deadline.
void cut_after(Rig& r, int stamps) {
    const int at = r.stamp_calls + stamps;
    r.on_stamp = [&r, at] {
        if (r.stamp_calls == at)
            r.tree.clock += std::chrono::seconds{20};
    };
}

/// A slice and a write's batch small enough for a few files to fill, in the proportion of
/// kSliceEntries to kPurgeBatchRows.
constexpr std::size_t kSmallSlice = 16;
constexpr std::int64_t kSmallBatch = 20;
void small_batches(Rig& r) {
    r.boundary.slice_entries = kSmallSlice;
    r.boundary.purge_batch_rows = kSmallBatch;
}

/// The count the coverage row of `reason` on `path` holds, "none" without a row.
std::string counted(Rig& r, std::string_view reason, std::string_view path) {
    const std::string sql = "SELECT COALESCE((SELECT entries FROM coverage WHERE reason = '" + std::string{reason} +
                            "' AND scope_path = '" + std::string{path} + "'), 'none')";
    return r.text(sql.c_str());
}

} // namespace

TEST_CASE("imprint baseline: a spent slice asks for no more parent names", "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, encode_notify_position({7, 100})).value() ==
            FencedWrite::stored);
    (void)r.step(); // walked
    int asked = 0;
    r.boundary.notify_read = [&](const ImprintUnit&, const std::string& position, const NotifyExcluded& excluded,
                                 const std::function<bool()>& out_of_time) {
        return notify_read_of(
            position,
            [](std::uint64_t, std::uint64_t) {
                yuzu::agent::win::UsnJournalBatch batch;
                batch.status = yuzu::agent::BoundedStatus::Completed;
                batch.end = yuzu::agent::win::UsnJournalEnd::ok;
                batch.next_usn = 900;
                for (std::uint64_t i = 0; i < 2; ++i) { // two records under two parents
                    yuzu::shared::ntfs::UsnJournalRecord record;
                    record.usn = 150 + 50 * i;
                    record.parent_lo = 5 + i;
                    record.name = u"f";
                    record.reason = yuzu::shared::ntfs::kUsnReasonFileCreate;
                    batch.records.push_back(record);
                }
                return batch;
            },
            [&](const std::vector<yuzu::agent::win::NtfsFileId>& ids) {
                ++asked;
                r.tree.clock += std::chrono::minutes{1}; // past any slice
                yuzu::agent::win::FileNames names;
                names.status = yuzu::agent::BoundedStatus::Completed;
                names.processed = 1; // one id a call
                names.entries.resize(ids.size());
                names.entries.front().paths = {u"\\"};
                return names;
            },
            excluded, out_of_time);
    };
    (void)r.step(); // the slice is spent by the first names call
    CHECK(asked == 1);
    (void)r.step(); // what was resolved is listed
    CHECK(position_of(r, r.unit.volume_key) == encode_notify_position({7, 200}));
}

TEST_CASE("imprint baseline: a listing the device load cuts short counts toward no stall",
          "[imprint][baseline][notify][load]") {
    Rig r;
    const ImprintUnit second{"ext4\x1f/\x1f/s", "/s", "ext4", "/s", {}};
    r.plan.units.push_back(second);
    r.listing_ids["/r"] = 77;
    r.listing_ids["/s"] = 88;
    r.add_file("/r/a", 1);
    r.add_file("/s/b", 2);
    Journal journal{r};
    for (int i = 0; i < 20; ++i) // a fixed count: both volumes are walked and digested well inside it
        (void)r.step();
    REQUIRE(r.text("SELECT group_concat(phase) FROM baseline_progress") == "enumerated,enumerated");
    const std::string held = position_of(r, second.volume_key);
    REQUIRE(held != "none");

    // Each walk begins a load interval later, on a busy device. The first volume's listing takes the first two busy
    // readings and ends; the third falls on the second volume's listing, which is cut before its first entry.
    LoadKnob knob;
    r.boundary.load = knob.reader();
    r.boundary.fs_scope = [&r, &knob, scope = r.boundary.fs_scope] {
        knob.busy = true;
        r.tree.clock += std::chrono::seconds{2};
        return scope();
    };
    r.boundary.notify_read = [](const ImprintUnit&, const std::string&, const NotifyExcluded&,
                                const std::function<bool()>&) {
        NotifyBatch out;
        out.kind = NotifyBatch::Kind::changes;
        out.scopes = {{"", false}};
        out.next_position = "n";
        return out;
    };
    for (int step = 0; step < kNotifyStuckSteps; ++step) {
        knob.busy = false; // the check before the step passes
        r.tree.page_calls.clear();
        (void)r.step();
        CHECK(std::ranges::count(r.tree.page_calls, "/s", &fsw::fixture::MemTree::PageCall::dir) == 1);
    }
    CHECK(position_of(r, r.unit.volume_key) == "n");
    CHECK(position_of(r, second.volume_key) == held);
    CHECK(r.text("SELECT COUNT(*) FROM coverage WHERE reason = 'notify_gap'") == "0");
}

TEST_CASE("imprint baseline: a directory listed alone keeps a real gap past a thousand subdirectories",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    for (int i = 0; i <= static_cast<int>(fsw::kMaxOrderedGaps); ++i)
        r.tree.add_dir("/r/d/s" + std::to_string(10000 + i));
    Journal journal{r};
    walked_from(r);
    const bool real = GENERATE(true, false);
    if (real) // an entry the listing cannot take, after every subdirectory
        r.tree.dirs["/r/d"].push_back({"zz", fsw::DirEntry::Type::file, 0, fsr::GapCause::name_too_long});
    journal.queue({{"d", false}}, "p1");
    (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    const auto rows = r.coverage_of_volume();
    CHECK(has(rows, "failed name_too_long /r/d/zz") == real);
    CHECK_FALSE(has(rows, "gap gaps_dropped /r"));
}

TEST_CASE("imprint baseline: a volume the list stops covering reads its journal from before it is walked again",
          "[imprint][baseline][notify]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/a"), 1);
    std::vector<int> stamped_before;
    r.boundary.notify_capture = [&](const ImprintUnit&) {
        stamped_before.push_back(r.stamp_calls);
        return NotifyCapture{NotifyCapture::Kind::captured, "p" + std::to_string(stamped_before.size()), {}};
    };
    const auto run = [&] {
        for (int i = 0; i < 20 && r.step() == TickOutcome::more; ++i) {
        }
    };
    run();
    REQUIRE(stamped_before == std::vector<int>{0});
    set_excluded(r, {r.root});
    run();
    CHECK(position_of(r, r.unit.volume_key) == "none");
    const int walked = r.stamp_calls;
    set_excluded(r, {});
    run();
    CHECK(stamped_before == std::vector<int>{0, walked}); // taken before the first listing of the walk that follows
    CHECK(position_of(r, r.unit.volume_key) == "p2");
}

TEST_CASE("imprint baseline: a change listing from another device stores nothing and records the records as lost",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    Journal journal{r};
    walked_from(r);
    const bool empty = GENERATE(false, true); // another volume's directory that holds nothing removes nothing either
    if (empty)
        r.remove("/r/d/a");
    else
        r.add_file("/r/d/b", 12);
    r.boundary.open_unit = [open = r.boundary.open_unit](const ImprintUnit& unit, const UnitTags& tags) {
        UnitFs fs = open(unit, tags);
        fs.ops.list_page = [page = fs.ops.list_page](const std::string& dir, const fsw::ListFloor& floor,
                                                     std::size_t cap, const std::function<bool()>& stop) {
            fsw::ListResult listing = page(dir, floor, cap, stop);
            if (dir == "/r/d")
                listing.dev = 99; // another volume answers at the drive letter
            return listing;
        };
        return fs;
    };
    journal.queue({{"d", false}}, "p1");
    const int64_t walked_pass = r.progress().pass;
    (void)r.step();
    CHECK(journal.captures == 1); // the pass after the loss began from a fresh position,
    CHECK(position_of(r, r.unit.volume_key) == "c1"); // and the end of the batch given up is not stored over it
    CHECK(r.progress().pass == walked_pass + 1);
    CHECK(r.text("SELECT group_concat(name) FROM paths") == "a");
    CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
}

TEST_CASE("imprint baseline: a directory replaced while a change lists it leaves a gap and no current volume",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    r.listing_ids["/r/d"] = 5;
    for (std::uint64_t i = 0; i < kSmallSlice + 2; ++i)
        r.add_file("/r/d/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    walked_from(r);
    REQUIRE(r.volume_state(r.unit.volume_key) == "current");
    journal.queue({{"d", false}}, "p1");
    const int walked = r.stamp_calls;
    r.on_stamp = [&] {
        if (r.stamp_calls == walked + 1)
            r.listing_ids["/r/d"] = 6; // replaced after the first slice's page was read
    };
    (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(has(r.coverage_of_volume(), "gap directory_replaced /r"));
    CHECK(r.volume_state(r.unit.volume_key) != "current");
}

TEST_CASE("imprint baseline: a change listing that starts again drops its own held names and no other listing's",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    r.listing_ids["/r/big"] = 5;
    r.add_file("/r/a/gone", 11);
    r.add_file("/r/a/kept", 12);
    for (std::uint64_t i = 0; i < kSmallSlice + 2; ++i)
        r.add_file("/r/big/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    walked_from(r);
    r.remove("/r/a/gone");
    r.remove("/r/big/f1000");
    journal.queue({{"big", false}, {"a", false}}, "p1"); // `a` is listed first
    cut_after(r, 6); // part way through big: each listing holds a name it lacks
    (void)r.step();
    REQUIRE(position_of(r, r.unit.volume_key) == "p0");
    r.add_file("/r/big/f1000", 100); // the name is there again
    r.listing_ids["/r/big"] = 6;     // and the directory is another one
    r.on_stamp = {};
    for (int i = 0; i < 20 && position_of(r, r.unit.volume_key) != "p1"; ++i)
        (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'gone'") == "0");
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'f1000'") == "1");
}

TEST_CASE("imprint baseline: a directory replaced below a subtree listing starts it again and no held name is lost",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    r.listing_ids["/r/top/b"] = 5;
    r.add_file("/r/top/a/gone", 11);
    r.add_file("/r/top/a/kept", 12);
    r.add_file("/r/top/a/back", 13);
    for (std::uint64_t i = 0; i < kSmallSlice + 2; ++i)
        r.add_file("/r/top/b/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    walked_from(r);
    r.remove("/r/top/a/gone");
    r.remove("/r/top/a/back");
    journal.queue({{"top", true}}, "p1");
    cut_after(r, 4); // a is listed and holds the name it lacks; the slice ends inside b
    (void)r.step();
    REQUIRE(position_of(r, r.unit.volume_key) == "p0");
    r.add_file("/r/top/a/back", 14); // the name is there again before the listing starts again
    r.listing_ids["/r/top/b"] = 6; // b is another directory
    r.on_stamp = {};
    for (int i = 0; i < 20 && position_of(r, r.unit.volume_key) != "p1"; ++i)
        (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'gone'") == "0");
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'kept'") == "1");
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'back'") == "1"); // its held name was dropped
}

TEST_CASE("imprint baseline: a listing a replaced directory starts again a fourth time is lost records",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    for (std::uint64_t i = 0; i < 8; ++i)
        r.add_file("/r/d/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    walked_from(r);
    journal.queue({{"d", false}}, "p1");
    std::uint64_t id = 5;
    for (int restart = 0; restart < kNotifyStuckSteps; ++restart) {
        r.listing_ids["/r/d"] = ++id;
        cut_after(r, 2); // listed from its start, cut part way
        (void)r.step();
        CHECK_FALSE(has(r.coverage_of_volume(), "gap notify_gap /r"));
        r.listing_ids["/r/d"] = ++id;
        cut_after(r, 2); // resumed on another directory: it starts again
        (void)r.step();
    }
    CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
}

TEST_CASE("imprint baseline: held names past one write's worth are all dropped before anything is read or listed again",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    constexpr int kFiles = 2 * static_cast<int>(kSmallBatch) + 4;
    for (int i = 0; i < kFiles; ++i)
        r.add_file(std::format("/r/d/f{:05}", i), static_cast<std::uint64_t>(100 + i));
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    r.enumerate_all(); // the walk alone: no digest batch
    const std::vector<fsw::DirEntry> entries = r.tree.dirs.at("/r/d");
    r.tree.dirs.at("/r/d").clear(); // emptied while it stands; the stamps stay for the digest batches
    journal.queue({{"d", false}}, "p1");
    r.tree.list_step = std::chrono::seconds{10}; // a step holds one write's names and ends
    (void)r.step();
    (void)r.step();
    const auto held = [&] { return r.text("SELECT count(*) FROM held_names"); };
    REQUIRE(held() == std::to_string(2 * kSmallBatch));
    r.tree.list_step = {};
    // The first and the last held name are there again: a name left held would still be removed.
    r.tree.dirs.at("/r/d") = {entries.front(), entries[2 * kSmallBatch - 1]};

    const int way = GENERATE(0, 1, 2, 3); // how the batch in hand is given up
    CAPTURE(way);
    if (way == 0) { // the process starts again
        r.step_state = StepState{};
        journal.queue({{"d", false}}, "p1");
    } else if (way == 1) { // the listing starts again
        NotifyListing& listing = r.step_state.notify[r.unit.volume_key].pending.back();
        listing.drop_held = true;
        listing.resume = {};
    } else { // the records are lost; in way 3 the journal is gone too, so no batch is read again
        if (way == 3)
            r.boundary.notify_capture = [](const ImprintUnit&) {
                return NotifyCapture{NotifyCapture::Kind::unavailable, {}, "journal_deleted"};
            };
        r.listing_devs["/r/d"] = 2; // the listing answers from another volume
        (void)r.step();
        r.listing_devs.clear();
        if (way == 2)
            journal.queue({{"d", false}}, "p1");
    }
    const auto settled = [&] { return held() == "0" && *r.db->entry_count() == 2; };
    for (int i = 0; i < 20 && !settled(); ++i)
        (void)r.step();
    CHECK(held() == "0");
    CHECK(position_of(r, r.unit.volume_key) == (way == 3 ? "none" : "p1"));
    CHECK(r.text("SELECT group_concat(name) FROM (SELECT name FROM paths ORDER BY name)") ==
          std::format("f00000,f{:05}", 2 * kSmallBatch - 1));
}

TEST_CASE("imprint baseline: a move to a directory listed later keeps the file's row and digest",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a/k", 12);
    r.add_file("/r/z/f", 11);
    Journal journal{r};
    walked_from(r);
    for (int i = 0; i < 20 && r.step() == TickOutcome::more; ++i) {
    }
    REQUIRE(r.db->pending_batch(-1, 0, 100)->empty());
    const std::string row = r.text("SELECT file_row FROM paths WHERE name = 'f'");
    const fsd::FileStamp stamp = r.stamps.at("/r/z/f");
    r.remove("/r/z/f");
    r.tree.add_file("/r/a/f", "");
    r.stamps["/r/a/f"] = stamp;
    journal.queue({{"a", false}, {"z", false}}, "p1"); // z is listed first: the file is gone before it is found

    const bool stopped = GENERATE(false, true);
    if (stopped) { // the slice ends after the first listing, and the process starts again
        r.tree.list_step = std::chrono::seconds{10};
        (void)r.step();
        CHECK(position_of(r, r.unit.volume_key) == "p0");
        CHECK(*r.db->entry_count() == 2); // the removal is held
        r.tree.list_step = {};
        r.step_state = StepState{};
        journal.queue({{"a", false}, {"z", false}}, "p1");
    }
    (void)r.step();
    CHECK(journal.asked.back() == "p0");
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(r.text("SELECT file_row FROM paths WHERE name = 'f'") == row);
    CHECK(r.text("SELECT group_concat(name) FROM (SELECT name FROM paths ORDER BY name)") == "f,k");
    CHECK(r.db->pending_batch(-1, 0, 100)->empty()); // the digest is kept: nothing waits for a hash
}

TEST_CASE("imprint baseline: a directory listed by the walk and again for a change is counted once",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    r.tree.add_file("/r/d/a_bad", ""); // no stamp: entry_unreadable
    r.tree.add_file("/r/d/z_bad", "");
    r.add_file("/r/d/b", 11);
    r.tree.dirs["/r/d"].push_back({"cloud", fsw::DirEntry::Type::dir, 0, fsr::GapCause::dataless});
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    const auto run = [&] {
        for (int i = 0; i < 20 && r.step() == TickOutcome::more; ++i) {
        }
        REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    };
    SECTION("the walk, then a change") {
        run();
        journal.queue({{"d", false}}, "p1");
    }
    SECTION("a change, then the walk") {
        for (std::uint64_t i = 0; i < kSmallSlice + 2; ++i)
            r.add_file("/r/a" + std::to_string(1000 + i), 100 + i);
        (void)r.step(); // the walk has not reached d
        journal.queue({{"d", false}}, "p1");
    }
    (void)r.step();
    run();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(counted(r, "entry_unreadable", "/r/d") == "2");
    CHECK(counted(r, "placeholder", "/r/d/cloud") == "1");
}

TEST_CASE("imprint baseline: a change in the directory the walk is inside counts up to the walk's position",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    r.tree.add_file("/r/d/a_bad", "");
    for (std::uint64_t i = 0; i < kSmallSlice + 2; ++i)
        r.add_file("/r/d/f" + std::to_string(1000 + i), 100 + i);
    r.tree.add_file("/r/d/z_bad", "");
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    (void)r.step(); // the walk stops inside d, past a_bad and before z_bad
    REQUIRE(counted(r, "entry_unreadable", "/r/d") == "1");
    journal.queue({{"d", false}}, "p1");
    (void)r.step(); // d is listed again, then walked to its end
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(counted(r, "entry_unreadable", "/r/d") == "2");
}

TEST_CASE("imprint baseline: a change listing cut while the walk moves in the same directory counts each name once",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    for (std::uint64_t i = 0; i < 2 * kSmallSlice + 8; ++i)
        r.add_file("/r/f" + std::to_string(1000 + i), 100 + i);
    for (const char* bad :
         {"/r/f1004_bad", "/r/f1020_bad", "/r/f1036_bad"}) // no stamp: entry_unreadable
        r.tree.add_file(bad, "");
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    (void)r.step(); // the walk stops inside the directory, past the first
    REQUIRE(counted(r, "entry_unreadable", "/r") == "1");
    journal.queue({{"", false}}, "p1");
    for (int i = 0; i < 20 && r.progress().phase != BaselinePhase::enumerated; ++i) {
        cut_after(r, kSmallSlice); // the listing's slice; the walk's has its own
        (void)r.step();
    }
    r.on_stamp = {};
    for (int i = 0; i < 20 && position_of(r, r.unit.volume_key) != "p1"; ++i)
        (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(counted(r, "entry_unreadable", "/r") == "3");
}

TEST_CASE("imprint baseline: a directory the walk reaches after a change listing began is counted once",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    for (std::uint64_t i = 0; i < kSmallSlice; ++i)
        r.add_file("/r/top/a/f" + std::to_string(1000 + i), 100 + i);
    for (std::uint64_t i = 0; i < 2 * kSmallSlice + 8; ++i)
        r.add_file("/r/top/d/f" + std::to_string(1000 + i), 1000 + i);
    for (const char* bad : {"/r/top/d/f1004_bad", "/r/top/d/f1020_bad", "/r/top/d/f1036_bad"})
        r.tree.add_file(bad, "");
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    (void)r.step(); // the walk stops after top/a
    REQUIRE(counted(r, "entry_unreadable", "/r/top/d") == "none");
    // The directory alone: its listing begins, then the walk enters it. The subtree: the listing is still in top/a when
    // the walk enters d, and reaches d a step later.
    const bool subtree = GENERATE(false, true);
    journal.queue({{subtree ? "top" : "top/d", subtree}}, "p1");
    for (int i = 0; i < 20 && r.progress().phase != BaselinePhase::enumerated; ++i) {
        cut_after(r, kSmallSlice);
        (void)r.step();
    }
    r.on_stamp = {};
    for (int i = 0; i < 20 && position_of(r, r.unit.volume_key) != "p1"; ++i)
        (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(counted(r, "entry_unreadable", "/r/top/d") == "3");
}

TEST_CASE("imprint baseline: a walk that lists a directory's parent leaves a change listing counting it",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    for (std::uint64_t i = 0; i < kSmallSlice + 8; ++i)
        r.add_file("/r/a/f" + std::to_string(1000 + i), 100 + i);
    for (std::uint64_t i = 0; i < 4 * kSmallSlice; ++i)
        r.add_file("/r/top/a/f" + std::to_string(1000 + i), 1000 + i);
    for (std::uint64_t i = 0; i < 2 * kSmallSlice + 8; ++i)
        r.add_file("/r/top/d/f" + std::to_string(1000 + i), 4000 + i);
    for (const char* bad : {"/r/top/d/f1004_bad", "/r/top/d/f1020_bad", "/r/top/d/f1036_bad"})
        r.tree.add_file(bad, "");
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    (void)r.step(); // the walk stops inside `a`, before `top`
    journal.queue({{"top/d", false}}, "p1");
    for (int i = 0; i < 20 && position_of(r, r.unit.volume_key) != "p1"; ++i) {
        cut_after(r, kSmallSlice);
        (void)r.step(); // the walk lists `top` from its start and is still in `top/a` when the listing ends
    }
    REQUIRE(position_of(r, r.unit.volume_key) == "p1");
    REQUIRE(r.progress().phase == BaselinePhase::enumerating);
    CHECK(counted(r, "entry_unreadable", "/r/top/d") == "3");
}

TEST_CASE("imprint baseline: a directory the journal names is listed again and the position moves past it",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    r.add_file("/r/d/b", 12);
    Journal journal{r};
    walked_from(r);
    REQUIRE(*r.db->entry_count() == 2);

    r.add_file("/r/d/c", 13); // created after the walk
    r.remove("/r/d/b");       // and one removed
    journal.queue({{"d", false}}, "p1");
    CHECK(r.step() == TickOutcome::idle); // nothing more is named: the worker waits
    CHECK(r.db->pending_batch(-1, 0, 100)->empty()); // and what was listed is digested in this step
    CHECK(journal.asked.back() == "p0");
    CHECK(*r.db->entry_count() == 2);
    CHECK(r.text("SELECT group_concat(name) FROM (SELECT name FROM paths ORDER BY name)") == "a,c");
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(r.coverage_of_volume().empty());
}

TEST_CASE("imprint baseline: a directory that arrived is listed with everything under it, and a deleted one goes "
          "through its parent",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    Journal journal{r};
    walked_from(r);

    r.add_file("/r/new/sub/f", 12);
    journal.queue({{"new", true}}, "p1");
    (void)r.step();
    CHECK(*r.db->entry_count() == 2);
    CHECK(position_of(r, r.unit.volume_key) == "p1");

    r.remove("/r/d/a");
    r.tree.dirs.erase("/r/d");
    r.remove("/r/d");
    journal.queue({{"d", false}}, "p2");
    for (int i = 0; i < 20 && (position_of(r, r.unit.volume_key) != "p2" || r.removal_marked()); ++i)
        (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p2");
    CHECK(*r.db->entry_count() == 1);
    CHECK(r.coverage_of_volume().empty());
}

TEST_CASE("imprint baseline: a batch larger than a slice is finished later, and the position waits for it",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    Journal journal{r};
    std::uint64_t id = 20;
    for (const char* dir : {"/r/d1/x", "/r/d2/x", "/r/d3/x"})
        r.add_file(dir, ++id);
    walked_from(r);
    r.add_file("/r/d1/y", 2);
    r.add_file("/r/d2/y", 3);
    r.add_file("/r/d3/y", 4);
    journal.queue({{"d1", false}, {"d2", false}, {"d3", false}}, "p1");
    r.tree.list_step = 4s; // two listings fit one slice of ten seconds, the third does not
    CHECK(r.step() == TickOutcome::more);
    CHECK(position_of(r, r.unit.volume_key) == "p0");
    for (int i = 0; i < 6 && position_of(r, r.unit.volume_key) != "p1"; ++i)
        (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'y'") == "3");
}

TEST_CASE("imprint baseline: the walk is served in the same step as the journal", "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    Journal journal{r};
    walked_from(r);
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p5").value() == FencedWrite::stored);
    r.add_file("/r/d/b", 12);
    journal.queue({{"d", false}}, "p6");
    (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p6");
    CHECK(r.progress().phase == BaselinePhase::enumerated); // the walk of the new pass ran too
}

TEST_CASE("imprint baseline: a waiting lookup is served before the records the journal holds",
          "[imprint][baseline][notify][lookup]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/big", 2, 300);
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    (void)r.step(); // walked: the file waits for a digest
    LookupQueue queue;
    r.step_state.lookups = &queue;
    const auto ticket = *queue.post({300}, {});
    journal.queue({{"", false}}, "p1", true); // records wait, and the journal holds more
    const auto asked = journal.asked.size();
    CHECK(r.step() == TickOutcome::more);
    CHECK(r.hashed_paths == std::vector<std::string>{"/r/big"});
    CHECK(journal.asked.size() == asked); // the lookup took the step
    CHECK(r.step() == TickOutcome::more);
    CHECK(queue.wait(ticket, std::chrono::steady_clock::now()).end == TicketEnd::finished);
    CHECK(position_of(r, r.unit.volume_key) == "p1");
}

TEST_CASE("imprint baseline: a change batch read under settings that have changed stores nothing",
          "[imprint][baseline][notify][fence]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    Journal journal{r};
    walked_from(r);
    r.add_file("/r/b", 12);
    journal.queue({{"", false}}, "p1");
    r.boundary.notify_read = [&r, read = r.boundary.notify_read](const ImprintUnit& unit, const std::string& position,
                                                                 const NotifyExcluded& excluded,
                                                                 const std::function<bool()>& out_of_time) {
        NotifyBatch batch = read(unit, position, excluded, out_of_time);
        set_excluded(r, {host_dir("/srv/x")}); // committed after the step read the settings
        return batch;
    };
    CHECK(r.step() == TickOutcome::more);
    CHECK(position_of(r, r.unit.volume_key) == "p0");
    CHECK(*r.db->entry_count() == 1);
}

TEST_CASE("imprint baseline: a change made after the capture is read from the captured position",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    Journal journal{r};
    walk_to_end(r);                     // the baseline of a volume the store already held: captured, then walked
    r.now += kReconcileIntervalSeconds; // the next pass captures a position of its own, then walks
    walk_to_end(r);
    REQUIRE(journal.captures == 2);
    r.add_file("/r/d/b", 12);
    journal.queue({{"d", false}}, "n1");
    (void)r.step();
    CHECK(journal.asked.back() == "c2");
    CHECK(*r.db->entry_count() == 2);
    CHECK(position_of(r, r.unit.volume_key) == "n1");
}

TEST_CASE("imprint baseline: with the switch off no journal is read and no position is written",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    Journal journal{r};
    walked_from(r);
    const auto asked = journal.asked.size();
    SettingsChange off;
    off.enabled = false;
    REQUIRE(r.db->update_settings(off).has_value());
    journal.queue({{"a", false}}, "p1"); // a read would answer this
    CHECK(r.step() == TickOutcome::idle);
    CHECK(journal.asked.size() == asked);
    CHECK(position_of(r, r.unit.volume_key) == "p0");
    CHECK(r.coverage_of_volume().empty());
}

TEST_CASE("imprint baseline: a batch with an unplaced record stores what comes before it and stops the position there",
          "[imprint][baseline][notify]") {
    namespace win = yuzu::agent::win;
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    const std::string held = encode_notify_position({7, 100});
    r.boundary.notify_capture = [&](const ImprintUnit&) {
        return NotifyCapture{NotifyCapture::Kind::captured, held, {}};
    };
    r.boundary.notify_read = [](const ImprintUnit&, const std::string& position, const NotifyExcluded& excluded,
                                const std::function<bool()>& out_of_time) {
        return notify_read_of(
            position,
            [](std::uint64_t, std::uint64_t) {
                win::UsnJournalBatch batch;
                batch.status = yuzu::agent::BoundedStatus::Completed;
                batch.end = win::UsnJournalEnd::ok;
                batch.next_usn = 300;
                for (const std::uint64_t n : {1u, 2u}) { // parent 5 has a place, parent 6 has none
                    yuzu::shared::ntfs::UsnJournalRecord record;
                    record.usn = 100 * n;
                    record.parent_lo = 4 + n;
                    record.name = u"b";
                    record.reason = yuzu::shared::ntfs::kUsnReasonFileCreate;
                    batch.records.push_back(record);
                }
                return batch;
            },
            [](const std::vector<win::NtfsFileId>& ids) {
                win::FileNames names;
                names.status = yuzu::agent::BoundedStatus::Completed;
                names.processed = static_cast<std::uint32_t>(ids.size());
                names.entries.resize(ids.size());
                for (std::size_t i = 0; i < ids.size(); ++i) {
                    if (ids[i].lo == 5)
                        names.entries[i].paths.emplace_back(u"\\d");
                    else
                        names.entries[i].win_error = 5;
                }
                return names;
            },
            excluded, out_of_time);
    };
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, held).value() == FencedWrite::stored);
    walk_to_end(r);
    r.add_file("/r/d/b", 12);
    (void)r.step();
    CHECK(*r.db->entry_count() == 2);
    CHECK(position_of(r, r.unit.volume_key) == encode_notify_position({7, 200}));
}

TEST_CASE("imprint baseline: records of the store's own directory, or of attribute writes alone, leave the step idle "
          "and the position unwritten",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    r.add_file("/r/data/imprint.db", 12);
    r.boundary.store_dirs = {"/r/data"};
    // The store's own writes, and the tag writes of the index itself (an extended attribute and nothing else).
    const bool attributes_only = GENERATE(false, true);
    const std::string directory = attributes_only ? "other" : "data";
    const std::uint32_t reason = attributes_only ? yuzu::shared::ntfs::kUsnReasonEaChange
                                                 : yuzu::shared::ntfs::kUsnReasonFileCreate;
    const std::string held = encode_notify_position({7, 100});
    r.boundary.notify_capture = [&](const ImprintUnit&) {
        return NotifyCapture{NotifyCapture::Kind::captured, held, {}};
    };
    r.boundary.notify_read = [directory, reason](const ImprintUnit&, const std::string& position,
                                                  const NotifyExcluded& excluded,
                                                  const std::function<bool()>& out_of_time) {
        namespace win = yuzu::agent::win;
        return notify_read_of(
            position,
            [reason](std::uint64_t, std::uint64_t from) {
                win::UsnJournalBatch batch;
                batch.status = yuzu::agent::BoundedStatus::Completed;
                batch.end = win::UsnJournalEnd::ok;
                batch.next_usn = 200;
                yuzu::shared::ntfs::UsnJournalRecord record;
                record.usn = from;
                record.parent_lo = 5;
                record.name = u"imprint.db";
                record.reason = reason;
                batch.records.push_back(record);
                return batch;
            },
            [directory](const std::vector<win::NtfsFileId>& ids) {
                win::FileNames names;
                names.status = yuzu::agent::BoundedStatus::Completed;
                names.processed = static_cast<std::uint32_t>(ids.size());
                names.entries.resize(ids.size());
                for (auto& e : names.entries)
                    e.paths.emplace_back(u"\\" + std::u16string(directory.begin(), directory.end()));
                return names;
            },
            excluded, out_of_time);
    };
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, held).value() == FencedWrite::stored);
    yuzu::test::LogCapture log;
    for (int i = 0; i < 20 && r.step() == TickOutcome::more; ++i) {
    }
    CHECK(r.step() == TickOutcome::idle);
    CHECK(position_of(r, r.unit.volume_key) == held);
    r.tree.clock += kNotifyPersistInterval;
    CHECK(r.step() == TickOutcome::idle);
    log.stop();
    CHECK(position_of(r, r.unit.volume_key) == encode_notify_position({7, 200})); // noise, at most once an interval
    CHECK(r.text("SELECT count(*) FROM paths WHERE name = 'imprint.db'") == "0");
    CHECK(log.text().find("imprint.db") == std::string::npos);
}

TEST_CASE("imprint baseline: lost change records are one coverage row and one pass an hour, and the row stands until "
          "a later clean pass",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    Journal journal{r};
    walked_from(r);
    const int64_t found_in = r.progress().pass;

    journal.queue(NotifyBatch::Kind::gap, "entry_deleted");
    CHECK(r.step() == TickOutcome::more);
    CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
    CHECK(r.progress().pass == found_in + 1);
    CHECK(position_of(r, r.unit.volume_key) == "c1");

    journal.queue(NotifyBatch::Kind::gap, "entry_deleted"); // again, before the hour is over
    (void)r.step();
    CHECK(r.progress().pass == found_in + 1);
    CHECK(position_of(r, r.unit.volume_key) == "none");
    walk_to_end(r);
    CHECK(has(r.coverage_of_volume(), "gap notify_gap /r")); // the pass it was found in keeps it
    CHECK(r.volume_state(r.unit.volume_key) == "reconciling");

    r.tree.clock += kNotifyGapPassInterval;
    walk_to_end(r);
    CHECK(r.progress().pass == found_in + 2);
    CHECK(position_of(r, r.unit.volume_key) == "c2");
    CHECK(r.coverage_of_volume().empty());
    CHECK(r.volume_state(r.unit.volume_key) == "current");
}

TEST_CASE("imprint baseline: lost records the store refuses hold their volume while the others are drained",
          "[imprint][baseline][notify]") {
    Rig r;
    const ImprintUnit second{"ext4\x1f/\x1f/s", "/s", "ext4", "/s", {}};
    r.plan.units.push_back(second);
    r.listing_ids["/r"] = 77;
    r.listing_ids["/s"] = 88;
    r.add_file("/r/a", 11);
    r.add_file("/s/b", 12);
    LossCell losses;
    r.step_state.loss_cell = &losses;
    Journal journal{r};
    for (int i = 0; i < 20; ++i) // a fixed count: both volumes are walked and digested well inside it
        (void)r.step();
    REQUIRE(r.text("SELECT group_concat(phase) FROM baseline_progress") == "enumerated,enumerated");
    const std::string position = position_of(r, r.unit.volume_key);
    const std::string state = r.volume_state(r.unit.volume_key);
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    const auto exec = [&](const char* sql) { REQUIRE(sqlite3_exec(raw, sql, nullptr, nullptr, nullptr) == SQLITE_OK); };
    exec("CREATE TRIGGER yuzu_test_refused BEFORE INSERT ON coverage WHEN NEW.reason = 'notify_gap' BEGIN "
         "SELECT RAISE(ABORT, 'refused'); END");
    journal.queue(NotifyBatch::Kind::gap, "entry_deleted"); // the first volume
    journal.queue({{"", false}}, "n");                      // the second
    CHECK(r.step() == TickOutcome::store_error);
    CHECK(position_of(r, second.volume_key) == "n");
    CHECK(position_of(r, r.unit.volume_key) == position);
    CHECK(r.volume_state(r.unit.volume_key) == state);
    CHECK(r.coverage_of_volume().empty());
    CHECK(losses.get() == std::vector<int64_t>{r.volume_id});

    const std::size_t reads = journal.asked.size();
    CHECK(r.step() == TickOutcome::store_error);
    CHECK(journal.asked.size() == reads + 1); // the second volume only: the first writes its row and reads nothing

    exec("DROP TRIGGER yuzu_test_refused");
    CHECK(r.step() == TickOutcome::more);
    CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
    CHECK(losses.get().empty());
    sqlite3_close(raw);
}

TEST_CASE("imprint baseline: records lost during a walk do not begin it again, and the pass for them starts when it "
          "ends",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    for (std::uint64_t i = 0; i < 2 * kSmallSlice + 4; ++i) // three slices
        r.add_file("/r/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    (void)r.step(); // the first slice
    const int64_t pass = r.progress().pass;
    const std::string cursor = r.progress().walk_cursor;
    REQUIRE_FALSE(cursor.empty());

    journal.queue(NotifyBatch::Kind::gap, "entry_deleted");
    (void)r.step(); // the gap, then the second slice from where the walk stood
    CHECK(r.progress().pass == pass);
    CHECK(r.progress().phase == BaselinePhase::enumerating);
    CHECK_FALSE(r.progress().walk_cursor.empty());
    CHECK(r.progress().walk_cursor != cursor);
    CHECK(*r.db->entry_count() == static_cast<int64_t>(2 * kSmallSlice));
    CHECK(position_of(r, r.unit.volume_key) == "none");
    CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));

    const bool restarted = GENERATE(false, true);
    if (restarted)
        r.step_state = StepState{}; // the debt is read back from the row
    (void)r.step();                 // the walk ends
    REQUIRE(r.progress().phase == BaselinePhase::enumerated);
    CHECK(r.progress().pass == pass);
    CHECK(r.volume_state(r.unit.volume_key) == "reconciling");
    (void)r.step(); // the owed pass
    CHECK(r.progress().pass == pass + 1);
    CHECK(position_of(r, r.unit.volume_key) == "c1");
}

TEST_CASE("imprint baseline: a journal that cannot be read from the stored position is a gap, and a volume with none "
          "is reconciled only",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    Journal journal{r};
    walked_from(r);
    r.boundary.notify_capture = [](const ImprintUnit&) {
        return NotifyCapture{NotifyCapture::Kind::unavailable, {}, "access_denied"};
    };
    journal.queue(NotifyBatch::Kind::gap, "not_active"); // every cause of a gap is handled alike
    (void)r.step();
    CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
    CHECK(position_of(r, r.unit.volume_key) == "none");
    const auto asked = journal.asked.size();
    walk_to_end(r);
    CHECK(journal.asked.size() == asked); // nothing to read without a position

    // A later pass whose capture answers reads live again.
    r.boundary.notify_capture = [](const ImprintUnit&) {
        return NotifyCapture{NotifyCapture::Kind::captured, "back", {}};
    };
    r.now += kReconcileIntervalSeconds;
    walk_to_end(r);
    CHECK(position_of(r, r.unit.volume_key) == "back");
    CHECK(r.coverage_of_volume().empty());
}

TEST_CASE("imprint baseline: a full batch whose first record has no place is a gap at once, and other steps with no "
          "progress are one after a fourth in a row",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/a", 11);
    Journal journal{r};
    walked_from(r);
    const int64_t pass = r.progress().pass;

    SECTION("a full stalled batch") {
        journal.queue(NotifyBatch::Kind::stalled, {}, true);
        (void)r.step();
        CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
    }
    SECTION("a fourth unanswered or stalled step in a row") {
        for (int i = 0; i + 1 < kNotifyStuckSteps; ++i)
            journal.queue(NotifyBatch::Kind::unanswered);
        journal.queue(std::vector<NotifyScope>{}, "p0"); // one that answers starts the count over
        for (int i = 0; i + 1 < kNotifyStuckSteps; ++i)
            journal.queue(NotifyBatch::Kind::stalled);
        for (int i = 0; i < 2 * kNotifyStuckSteps - 1; ++i)
            (void)r.step();
        CHECK(r.progress().pass == pass);
        CHECK(r.coverage_of_volume().empty());
        CHECK(position_of(r, r.unit.volume_key) == "p0"); // no read above moved it
        journal.queue(NotifyBatch::Kind::unanswered);
        (void)r.step();
        CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
    }
    CHECK(r.progress().pass == pass + 1);
}

TEST_CASE("imprint baseline: a directory a change cannot list and its parent still names gets its failed row",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    Journal journal{r};
    walked_from(r);
    r.tree.dirs.erase("/r/d"); // the listing of /r/d now fails, and /r still names it
    journal.queue({{"d", false}}, "p1");
    (void)r.step();
    CHECK(has(r.coverage_of_volume(), "failed dir_unreadable /r/d"));
    CHECK(*r.db->entry_count() == 1);
    CHECK(position_of(r, r.unit.volume_key) == "p1");
}

TEST_CASE("imprint baseline: a change listing that does not answer or move is held, and a fourth in a row is a gap",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    Journal journal{r};
    walked_from(r);
    const auto asked = journal.asked.size();
    const bool silent = GENERATE(true, false);
    if (silent)
        r.silent_dirs = {"/r/d"}; // the listing runs past its deadline
    else
        r.tree.list_step = std::chrono::seconds{10}; // the slice is spent before an entry is taken
    journal.queue({{"d", false}}, "p1");
    for (int step = 0; step + 1 < kNotifyStuckSteps; ++step)
        (void)r.step();
    CHECK(journal.asked.size() == asked + 1); // held, not read again
    CHECK(position_of(r, r.unit.volume_key) == "p0");
    CHECK(r.coverage_of_volume().empty());

    SECTION("an answered listing moves the position") {
        r.silent_dirs.clear();
        r.tree.list_step = {};
        (void)r.step();
        CHECK(position_of(r, r.unit.volume_key) == "p1");
        CHECK(r.coverage_of_volume().empty());
    }
    SECTION("the fourth gives the records up") {
        (void)r.step();
        CHECK(has(r.coverage_of_volume(), "gap notify_gap /r"));
    }
}

TEST_CASE("imprint baseline: a change listing missing more names than one write holds removes them before the position",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    const auto files = static_cast<std::uint64_t>(kSmallBatch) + 4;
    for (std::uint64_t i = 0; i < files; ++i)
        r.add_file("/r/d/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    walked_from(r);
    for (int i = 0; i < 20 && r.step() == TickOutcome::more; ++i) {
    }
    REQUIRE(r.db->pending_batch(-1, 0, 100)->empty());
    for (std::uint64_t i = 0; i < files; ++i)
        r.remove("/r/d/f" + std::to_string(1000 + i));
    r.tree.list_step = std::chrono::seconds{10}; // one listing a step
    journal.queue({{"d", false}}, "p1");
    (void)r.step();
    CHECK(*r.db->entry_count() == static_cast<std::int64_t>(files)); // a batch is held, and nothing is removed yet
    CHECK(position_of(r, r.unit.volume_key) == "p0");
    r.tree.list_step = {};
    (void)r.step();
    CHECK(*r.db->entry_count() == 0);
    CHECK(position_of(r, r.unit.volume_key) == "p1");
}

TEST_CASE("imprint baseline: names moved past two batches keep their rows, and a cut apply removes nothing wrongly",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    const auto files = static_cast<std::uint64_t>(2 * kSmallBatch + 1);
    for (std::uint64_t i = 0; i < files; ++i)
        r.add_file("/r/z/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    walked_from(r);
    for (int i = 0; i < 200 && r.step() == TickOutcome::more; ++i) {
    }
    REQUIRE(r.db->pending_batch(-1, 0, 100)->empty());
    const char* const rows = "SELECT group_concat(name || ':' || file_row) FROM "
                             "(SELECT name, file_row FROM paths ORDER BY name)";
    const std::string before = r.text(rows);
    for (std::uint64_t i = 0; i < files; ++i) {
        const std::string name = "f" + std::to_string(1000 + i);
        const fsd::FileStamp stamp = r.stamps.at("/r/z/" + name);
        r.remove("/r/z/" + name);
        r.tree.add_file("/r/a/" + name, "");
        r.stamps["/r/a/" + name] = stamp;
    }
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    const auto exec = [&](const std::string& sql) {
        REQUIRE(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    };
    const auto refuse_delete_at = [&](const std::string& trigger, std::uint64_t names) {
        exec("CREATE TRIGGER " + trigger + " BEFORE DELETE ON paths WHEN (SELECT count(*) FROM paths) <= " +
             std::to_string(names) + " BEGIN SELECT RAISE(ABORT, 'refused'); END");
    };
    refuse_delete_at("yuzu_test_dip", files); // the entry count never goes under the files the volume holds
    refuse_delete_at("yuzu_test_cut",
                     2 * files - kSmallBatch);         // the second write of removals is refused
    journal.queue({{"a", false}, {"z", false}}, "p1"); // the source is listed first
    CHECK(r.step() == TickOutcome::store_error);
    CHECK(*r.db->entry_count() == static_cast<std::int64_t>(2 * files - kSmallBatch));
    CHECK(position_of(r, r.unit.volume_key) == "p0");

    exec("DROP TRIGGER yuzu_test_cut");
    r.step_state = StepState{}; // the process starts again between two writes of removals
    journal.queue({{"a", false}, {"z", false}}, "p1");
    for (int i = 0; i < 20 && position_of(r, r.unit.volume_key) != "p1"; ++i)
        (void)r.step();
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(journal.asked.back() == "p0");
    CHECK(*r.db->entry_count() == static_cast<std::int64_t>(files));
    CHECK(r.text(rows) == before); // every file kept its row
    CHECK(r.db->pending_batch(-1, 0, 100)->empty()); // and its digest
    sqlite3_close(raw);
}

TEST_CASE("imprint baseline: exactly one write of missing names is removed in one write",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    small_batches(r);
    const auto files = static_cast<std::uint64_t>(kSmallBatch);
    for (std::uint64_t i = 0; i < files; ++i)
        r.add_file("/r/d/f" + std::to_string(1000 + i), 100 + i);
    Journal journal{r};
    walked_from(r);
    for (int i = 0; i < 20 && r.step() == TickOutcome::more; ++i) {
    }
    REQUIRE(r.db->pending_batch(-1, 0, 100)->empty());
    for (std::uint64_t i = 0; i < files; ++i)
        r.remove("/r/d/f" + std::to_string(1000 + i));
    r.tree.list_step = std::chrono::seconds{10};
    journal.queue({{"d", false}}, "p1");
    (void)r.step();
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_exec(raw,
                         "CREATE TRIGGER yuzu_test_last BEFORE DELETE ON paths WHEN (SELECT count(*) FROM paths) <= 1 "
                         "BEGIN SELECT RAISE(ABORT, 'refused'); END",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(raw);
    CHECK(r.step() == TickOutcome::store_error); // the second step is the write of removals
    CHECK(*r.db->entry_count() == static_cast<std::int64_t>(files)); // one write: nothing of it stays
}

TEST_CASE("imprint baseline: a refused change write keeps the position and the listings in hand",
          "[imprint][baseline][notify]") {
    Rig r;
    r.listing_ids["/r"] = 77;
    r.add_file("/r/d/a", 11);
    Journal journal{r};
    walked_from(r);
    const bool full = GENERATE(true, false);
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(r.db_path().string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    const auto exec = [&](const std::string& sql) {
        REQUIRE(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    };
    exec(std::string{"CREATE TRIGGER yuzu_test_refused BEFORE INSERT ON paths BEGIN SELECT RAISE(ABORT, '"} +
         (full ? "database or disk is full" : "refused") + "'); END");
    r.add_file("/r/d/b", 12);
    journal.queue({{"d", false}}, "p1");
    CHECK((r.step() == TickOutcome::store_error) != full);
    CHECK(position_of(r, r.unit.volume_key) == "p0");
    CHECK(*r.db->entry_count() == 1);

    const auto asked = journal.asked.size();
    exec("DROP TRIGGER yuzu_test_refused");
    (void)r.step();
    CHECK(journal.asked.size() == asked); // the listings were kept: nothing is read anew
    CHECK(position_of(r, r.unit.volume_key) == "p1");
    CHECK(*r.db->entry_count() == 2);
    sqlite3_close(raw);
}

TEST_CASE("imprint baseline: a named directory the list covers or no walk reaches is passed over",
          "[imprint][baseline][notify]") {
    Rig r{rig_root()};
    r.listing_ids[r.root] = 77;
    r.add_file(r.at("/a"), 1);
    r.tree.add_dir(r.at("/x"));
    set_excluded(r, {r.at("/x")});
    r.fence = r.db->fenced_settings()->fence;
    Journal journal{r};
    walked_from(r);
    std::string deep = "d";
    for (std::size_t i = 0; i < fsr::kMaxPositionDepth; ++i)
        deep += "/d";
    const auto listed = r.tree.page_calls.size();
    journal.queue({{deep, false}, {"x", false}}, "p1");
    (void)r.step();
    CHECK(r.tree.page_calls.size() == listed);
    CHECK(position_of(r, r.unit.volume_key) == "p1");
}

// ---- entries stored while a digest pass runs ------------------------------------------------

namespace {

/// Files of size 100 up, one more than a batch holds, so a pass over them is part way after its first batch.
void more_files_than_a_batch(Rig& r) {
    r.listing_ids["/r"] = 77;
    for (int i = 0; i <= kDigestBatchFiles; ++i)
        r.add_file("/r/f" + std::to_string(i), 100 + i, 100 + i);
}

/// Steps while the step asks for another at once (bounded). No interval passes between them.
void step_while_more(Rig& r) {
    int steps = 0;
    while (r.step() == TickOutcome::more)
        REQUIRE(++steps < 20);
}

/// The tick in hand and the one after it: a pass asks for no follow-on at once, so what it left waits for that one.
void two_ticks(Rig& r) {
    step_while_more(r);
    step_while_more(r);
}

std::string digest_of_name(Rig& r, const std::string& name) {
    return r.text(("SELECT hex(f.sha256) FROM files f JOIN paths p ON p.file_row = f.file_row WHERE p.name = '" +
                   name + "'")
                      .c_str());
}

void hash_as(Rig& r, std::uint8_t byte) {
    r.hasher = [&r, byte](const std::string& path, std::chrono::milliseconds) {
        HashAnswer a;
        a.kind = HashKind::ok;
        a.sha256.fill(byte);
        a.before = a.after = r.stamps.at(path);
        return a;
    };
}

} // namespace

TEST_CASE("imprint baseline: a file the journal stores behind a running pass is hashed by the next one",
          "[imprint][baseline][digest][notify]") {
    Rig r;
    more_files_than_a_batch(r);
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    REQUIRE(r.step() == TickOutcome::more); // walked
    REQUIRE(r.step() == TickOutcome::more); // the pass's first batch
    REQUIRE(r.hashed_paths.size() == static_cast<std::size_t>(kDigestBatchFiles));

    r.add_file("/r/z", 1, 1); // smaller than every file the pass has read
    hash_as(r, 0x22);
    journal.queue({{"", false}}, "p1");
    two_ticks(r);
    CHECK(file_state(r, "z") == "hashed//0");
    CHECK(digest_of_name(r, "z") == std::string(64, '2'));
}

TEST_CASE("imprint baseline: a hashed file the journal stores again behind a running pass is hashed again",
          "[imprint][baseline][digest][notify]") {
    Rig r;
    more_files_than_a_batch(r);
    r.add_file("/r/a", 1, 1);
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    REQUIRE(r.step() == TickOutcome::more);
    REQUIRE(r.step() == TickOutcome::more);
    REQUIRE(digest_of_name(r, "a") == std::string(64, '1'));

    r.stamps.at("/r/a").mtime_s += 60;
    hash_as(r, 0x22);
    journal.queue({{"", false}}, "p1");
    two_ticks(r);
    CHECK(file_state(r, "a") == "hashed//0");
    CHECK(digest_of_name(r, "a") == std::string(64, '2'));
}

TEST_CASE("imprint baseline: a file a reconcile pass stores behind a running digest pass is hashed by the next one",
          "[imprint][baseline][digest][step]") {
    Rig r;
    more_files_than_a_batch(r);
    REQUIRE(r.step() == TickOutcome::more); // walked
    REQUIRE(r.step() == TickOutcome::more); // the pass's first batch

    r.add_file("/r/z", 1, 1);
    hash_as(r, 0x22);
    r.now += kReconcileIntervalSeconds; // the walk falls due with the digest position part way
    two_ticks(r);
    CHECK(file_state(r, "z") == "hashed//0");
    CHECK(digest_of_name(r, "z") == std::string(64, '2'));
}

TEST_CASE("imprint baseline: a restart mid-pass hashes a pending file behind the stored position",
          "[imprint][baseline][digest][step]") {
    Rig r;
    more_files_than_a_batch(r);
    REQUIRE(r.step() == TickOutcome::more);
    REQUIRE(r.step() == TickOutcome::more);
    r.add_file("/r/z", 1, 1);
    r.rewalk();
    r.enumerate_all();
    REQUIRE(file_state(r, "z") == "pending//1");

    r.reopen();
    r.step_state = StepState{};
    two_ticks(r);
    CHECK(file_state(r, "z") == "hashed//0");
}

TEST_CASE("imprint baseline: a long pass that leaves one file pending is not begun again inside the hour",
          "[imprint][baseline][digest][step]") {
    Rig r;
    more_files_than_a_batch(r);
    const auto plain = r.hasher;
    r.hasher = [plain](const std::string& path, std::chrono::milliseconds d) {
        HashAnswer a = plain(path, d);
        if (path == "/r/f0")
            a.kind = HashKind::timeout;
        return a;
    };
    step_while_more(r); // walked, and one whole pass of two batches
    const std::size_t read = r.hashed_paths.size();
    REQUIRE(read == static_cast<std::size_t>(kDigestBatchFiles) + 1);
    CHECK(r.step() == TickOutcome::idle);
    r.tree.clock += 59min;
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.hashed_paths.size() == read);
    r.tree.clock += 2min;
    CHECK(r.step() == TickOutcome::idle);
    CHECK(r.hashed_paths.size() == read + 1);
}

TEST_CASE("imprint baseline: a journal naming a directory every step starts no second pass inside one tick",
          "[imprint][baseline][digest][notify]") {
    Rig r;
    more_files_than_a_batch(r);
    const auto plain = r.hasher;
    r.hasher = [plain](const std::string& path, std::chrono::milliseconds d) {
        HashAnswer a = plain(path, d);
        if (path == "/r/f0")
            a.kind = HashKind::timeout;
        return a;
    };
    Journal journal{r};
    REQUIRE(r.db->begin_pass(r.fence, r.volume_id, "", r.now, "p0").value() == FencedWrite::stored);
    REQUIRE(r.step() == TickOutcome::more); // walked
    for (int i = 0; i < 10; ++i)            // nothing in the directory has changed
        journal.queue({{"", false}}, "p" + std::to_string(i + 1));

    step_while_more(r); // one tick: both batches of one pass
    const std::size_t read = r.hashed_paths.size();
    CHECK(read == static_cast<std::size_t>(kDigestBatchFiles) + 1);
    step_while_more(r); // the next tick begins the next pass, over the file left pending
    CHECK(r.hashed_paths.size() == read + 1);
}
