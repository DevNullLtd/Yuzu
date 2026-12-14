/**
 * test_imprint_baseline.cpp -- the baseline's mappings (ADR-3019 D7 to D9): what a walk gap, a stamp
 * or a hash answer means for the rows the store keeps. Pure cases feed values; the cases that run a
 * slice or a batch use an in-memory walk tree, a fake clock and a store in a temp directory.
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_baseline.hpp"

#include <array>
#include <string>
#include <vector>

using namespace yuzu::imprint;
namespace fsr = yuzu::shared::file_search;
namespace fsd = yuzu::shared::fs_read;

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
