/**
 * test_imprint_baseline.cpp -- the baseline's mappings (ADR-3019 D7 to D9): what a walk gap, a stamp
 * or a hash answer means for the rows the store keeps. Pure cases feed values; the cases that run a
 * slice or a batch use an in-memory walk tree, a fake clock and a store in a temp directory.
 */
#include <catch2/catch_test_macros.hpp>

#include "fs_walk_fixture_tree.hpp"
#include "imprint_baseline.hpp"

#include <array>
#include <chrono>
#include <memory>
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
