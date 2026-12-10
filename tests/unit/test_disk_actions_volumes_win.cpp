/**
 * test_disk_actions_volumes_win.cpp -- the portable half of the Windows `volumes` leg
 * (disk_actions_volumes_win.hpp): the rows, the cause texts, the one typed status and its token,
 * and the precedence between causes, read back from the agent's own command context through
 * LocalDispatcher.
 *
 * Portable: the volume facts are plain data and the Windows error codes are integers (the Windows
 * TU static_asserts them against the SDK), so these run on every host. The OS calls and the
 * deadline are tested with the agent-core read (test_win_volumes.cpp).
 *
 * MSVC: no raw string literal holding a quote is passed to a Catch macro here.
 */

#include "disk_actions_volumes_win.hpp"

#include "local_dispatcher.hpp" // yuzu::agent::LocalDispatcher (a real CommandContext)

#include <yuzu/plugin.h>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace da = yuzu::disk_actions;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::VolumeEnumEnd;
using yuzu::agent::win::VolumeExtent;
using yuzu::agent::win::VolumeFacts;
using yuzu::agent::win::Volumes;

namespace {

/// What one dispatched call wrote, as the host captured it.
struct Emitted {
    std::vector<std::string> rows;
    YuzuResultStatus status = YUZU_RESULT_STATUS_UNDECLARED;
    YuzuResultCompleteness completeness = YUZU_RESULT_COMPLETENESS_UNKNOWN;
    std::string provenance;
};

/// The call under test: a descriptor's execute hook is a C function pointer and takes no capture.
const std::function<void(yuzu::CommandContext&)>* g_call = nullptr;

int execute_call(YuzuCommandContext* raw, const char*, const YuzuParam*, std::size_t) {
    yuzu::CommandContext ctx{raw};
    (*g_call)(ctx);
    return 0;
}

Emitted dispatch(const std::function<void(yuzu::CommandContext&)>& call) {
    g_call = &call;
    YuzuPluginDescriptor descriptor{};
    descriptor.execute = &execute_call;
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(&descriptor, "volumes");
    g_call = nullptr;
    Emitted out{{}, result.result_status, result.result_completeness, result.result_provenance};
    std::istringstream lines(result.captured);
    for (std::string line; std::getline(lines, line);)
        out.rows.push_back(line);
    return out;
}

Emitted emit(const Volumes& read) {
    return dispatch([&](yuzu::CommandContext& ctx) { da::report_volumes(ctx, read); });
}

/// A healthy volume: one mount point, NTFS, one backing drive.
VolumeFacts healthy(const std::string& name = "\\\\?\\Volume{1}\\") {
    VolumeFacts f;
    f.name = name;
    f.mount_points = {"C:\\"};
    f.fstype = "NTFS";
    f.extents = {VolumeExtent{0, 1000}};
    f.extents_reported = 1;
    return f;
}

Volumes completed(std::vector<VolumeFacts> volumes, VolumeEnumEnd end = VolumeEnumEnd::Complete,
                  std::uint32_t enum_error = 0) {
    Volumes v;
    v.status = BoundedStatus::Completed;
    v.enum_end = end;
    v.enum_error = enum_error;
    v.volumes = std::move(volumes);
    return v;
}

constexpr std::uint32_t kDenied = 5;
constexpr std::uint32_t kOther = 1;

bool reports(const Emitted& e, YuzuResultStatus status, const std::string& token) {
    return e.status == status && e.provenance == token;
}

constexpr auto kPartial = YUZU_RESULT_STATUS_CONSTRAINED;
constexpr auto kRefused = YUZU_RESULT_STATUS_PERMISSION_DENIED;
const std::string kDeniedToken = "windows:volume_enum:denied";

} // namespace

TEST_CASE("a healthy volume writes the committed sample row and declares no status",
          "[disk_actions][volumes][windows]") {
    VolumeFacts f = healthy("\\\\?\\Volume{f0d50cbb-4686-4831-8413-6819dc7636e6}\\");
    f.extents = {VolumeExtent{0, 1021818437632ULL}};
    const auto e = emit(completed({f}));
    // agents/plugins/disk_actions/docs/samples/windows.txt, the volumes action.
    REQUIRE(e.rows.size() == 1);
    CHECK(e.rows[0] == "volume|//?/Volume{f0d50cbb-4686-4831-8413-6819dc7636e6}/|C:/|"
                       "PhysicalDrive0|NTFS|1021818437632|-");
    CHECK(e.status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(e.completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
}

TEST_CASE("an unmounted volume writes a dash for mount points and a spanned one every drive",
          "[disk_actions][volumes][windows]") {
    VolumeFacts unmounted = healthy("\\\\?\\Volume{2}\\");
    unmounted.mount_points.clear();
    VolumeFacts spanned = healthy("\\\\?\\Volume{3}\\");
    spanned.mount_points = {"D:\\", "E:\\"};
    spanned.extents = {VolumeExtent{1, 300}, VolumeExtent{2, 200}};
    spanned.extents_reported = 2;
    const auto e = emit(completed({unmounted, spanned}));
    REQUIRE(e.rows.size() == 2);
    CHECK(e.rows[0] == "volume|//?/Volume{2}/|-|PhysicalDrive0|NTFS|1000|-");
    CHECK(e.rows[1] == "volume|//?/Volume{3}/|D:/,E:/|PhysicalDrive1,PhysicalDrive2|NTFS|500|-");
    CHECK(e.status == YUZU_RESULT_STATUS_UNDECLARED);
}

TEST_CASE("each cause writes its existing cause text and token",
          "[disk_actions][volumes][windows]") {
    struct Case {
        std::string label;
        std::function<void(VolumeFacts&)> hurt;
        std::string detail;
        YuzuResultStatus status;
        std::string token;
    };
    const std::vector<Case> cases{
        {"mount paths failed", [](VolumeFacts& f) { f.mounts_error = 3; },
         "mount-point enumeration failed: 3", kPartial, "windows:volume_mount_paths"},
        {"volume information failed", [](VolumeFacts& f) { f.fstype_error = 2; },
         "filesystem type query failed: 2", kPartial, "windows:volume_information"},
        {"open refused", [](VolumeFacts& f) { f.open_error = kDenied; },
         "volume handle could not be opened: 5", kRefused, kDeniedToken},
        {"open failed", [](VolumeFacts& f) { f.open_error = 2; },
         "volume handle could not be opened: 2", kPartial, "windows:volume_extents:unread"},
        {"extents failed", [](VolumeFacts& f) { f.extents_error = 1; },
         "disk-extent query failed: 1", kPartial, "windows:volume_extents:unread"},
        {"short extents reply", [](VolumeFacts& f) { f.extents_short_reply = true; },
         "the disk-extent reply was shorter than its own header", kPartial,
         "windows:volume_extents:unread"},
        // A device that is not ready or an unformatted volume is a steady state: the row names it
        // and no status is declared.
        {"device not ready", [](VolumeFacts& f) { f.fstype_error = 21; },
         "filesystem type query failed: 21", YUZU_RESULT_STATUS_UNDECLARED, ""},
        {"unrecognised volume", [](VolumeFacts& f) { f.fstype_error = 1005; },
         "filesystem type query failed: 1005", YUZU_RESULT_STATUS_UNDECLARED, ""},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.label) {
            VolumeFacts f = healthy();
            c.hurt(f);
            const auto e = emit(completed({f}));
            REQUIRE(e.rows.size() == 1);
            CHECK(e.rows[0].ends_with("|" + c.detail));
            CHECK(reports(e, c.status, c.token));
        }
    }
}

TEST_CASE("the precedence between two causes on one volume is the shared one",
          "[disk_actions][volumes][windows]") {
    VolumeFacts f = healthy();
    f.mounts_error = kOther;
    f.extents_error = kOther;
    CHECK(reports(emit(completed({f})), kPartial, "windows:volume_extents:unread"));

    VolumeFacts g = healthy();
    g.mounts_error = kOther;
    g.fstype_error = kOther;
    CHECK(reports(emit(completed({g})), kPartial, "windows:volume_mount_paths"));

    VolumeFacts h = healthy();
    h.extents_reported = 3;
    CHECK(reports(emit(completed({h})), kPartial, "windows:volume_extents:truncated"));
    h.extents_short_reply = true; // a list that is unread outranks one that is cut short
    CHECK(reports(emit(completed({h})), kPartial, "windows:volume_extents:unread"));
}

TEST_CASE("a failed call whose error code is 0 is still a failure", "[disk_actions][volumes][windows]") {
    VolumeFacts f = healthy();
    f.mounts_error = 0;
    const auto e = emit(completed({f}));
    REQUIRE(e.rows.size() == 1);
    CHECK(e.rows[0].ends_with("|mount-point enumeration failed: 0"));
    CHECK(reports(e, kPartial, "windows:volume_mount_paths"));

    VolumeFacts g = healthy();
    g.open_error = 0;
    CHECK(reports(emit(completed({g})), kPartial, "windows:volume_extents:unread"));
}

TEST_CASE("an extents reply reporting more than it carried writes the truncated token",
          "[disk_actions][volumes][windows]") {
    VolumeFacts f = healthy();
    f.extents = {VolumeExtent{0, 10}, VolumeExtent{1, 20}};
    f.extents_reported = 3;
    const auto e = emit(completed({f}));
    REQUIRE(e.rows.size() == 1);
    CHECK(e.rows[0] == "volume|//?/Volume{1}/|C:/|PhysicalDrive0,PhysicalDrive1|NTFS|30|"
                       "the device reported 3 extents but only 2 fit the reply; this drive list is "
                       "incomplete");
    CHECK(reports(e, kPartial, "windows:volume_extents:truncated"));
    CHECK(e.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
}

TEST_CASE("a capped listing keeps its rows and says it is capped",
          "[disk_actions][volumes][windows]") {
    const auto e = emit(completed({healthy(), healthy("\\\\?\\Volume{2}\\")}, VolumeEnumEnd::Capped));
    CHECK(e.rows.size() == 2);
    CHECK(reports(e, kPartial, "windows:volume_enum:cap"));
    CHECK(e.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
}

TEST_CASE("an unread volume writes its own row and never a blank success",
          "[disk_actions][volumes][windows]") {
    VolumeFacts f;
    f.name = "\\\\?\\Volume{9}\\";
    f.unread = true;
    const auto e = emit(completed({healthy(), f}));
    REQUIRE(e.rows.size() == 2);
    CHECK(e.rows[1] == "volume|//?/Volume{9}/|-|-|-|-|the volume could not be read");
    CHECK(reports(e, kPartial, "windows:volume_extents:unread"));
}

TEST_CASE("a first enumeration step that failed writes the placeholder row and its cause",
          "[disk_actions][volumes][windows]") {
    const auto refused = emit(completed({}, VolumeEnumEnd::FirstFailed, kDenied));
    REQUIRE(refused.rows.size() == 1);
    CHECK(refused.rows[0] == "volume|-|-|-|-|-|FindFirstVolumeW failed: 5");
    CHECK(reports(refused, kRefused, kDeniedToken));

    const auto other = emit(completed({}, VolumeEnumEnd::FirstFailed, 87));
    REQUIRE(other.rows.size() == 1);
    CHECK(other.rows[0] == "volume|-|-|-|-|-|FindFirstVolumeW failed: 87");
    CHECK(reports(other, kPartial, "windows:volume_enum"));
    CHECK(other.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
}

TEST_CASE("a later enumeration step that failed keeps the rows already read",
          "[disk_actions][volumes][windows]") {
    const auto refused = emit(completed({healthy()}, VolumeEnumEnd::NextFailed, kDenied));
    CHECK(refused.rows.size() == 1);
    CHECK(reports(refused, kRefused, kDeniedToken));

    const auto other = emit(completed({healthy()}, VolumeEnumEnd::NextFailed, 87));
    CHECK(other.rows.size() == 1);
    CHECK(reports(other, kPartial, "windows:volume_enum"));
}

TEST_CASE("an enumeration that threw writes the placeholder row", "[disk_actions][volumes][windows]") {
    const auto e = emit(completed({}, VolumeEnumEnd::Threw));
    REQUIRE(e.rows.size() == 1);
    CHECK(e.rows[0] == "volume|-|-|-|-|-|volume enumeration failed");
    CHECK(reports(e, kPartial, "windows:volume_enum"));
}

TEST_CASE("an error 5 from any one call reports the denial; a short reply and an unread volume do not",
          "[disk_actions][volumes][windows]") {
    const std::vector<std::function<void(VolumeFacts&)>> refused{
        [](VolumeFacts& f) { f.mounts_error = kDenied; },
        [](VolumeFacts& f) { f.fstype_error = kDenied; },
        [](VolumeFacts& f) { f.open_error = kDenied; },
        [](VolumeFacts& f) { f.extents_error = kDenied; },
    };
    for (const auto& hurt : refused) {
        VolumeFacts f = healthy();
        hurt(f);
        const auto e = emit(completed({f}));
        CHECK(reports(e, kRefused, kDeniedToken));
        CHECK(e.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    }

    VolumeFacts short_reply = healthy();
    short_reply.extents_short_reply = true;
    CHECK(reports(emit(completed({short_reply})), kPartial, "windows:volume_extents:unread"));

    VolumeFacts unread;
    unread.name = "\\\\?\\Volume{9}\\";
    unread.unread = true;
    CHECK(reports(emit(completed({unread})), kPartial, "windows:volume_extents:unread"));
}

TEST_CASE("a denial outranks every co-occurring cause", "[disk_actions][volumes][windows]") {
    VolumeFacts open_refused = healthy();
    open_refused.open_error = kDenied;
    CHECK(reports(emit(completed({open_refused}, VolumeEnumEnd::NextFailed, 87)), kRefused,
                  kDeniedToken));
    CHECK(reports(emit(completed({open_refused}, VolumeEnumEnd::Capped)), kRefused, kDeniedToken));

    VolumeFacts extents_unread = healthy();
    extents_unread.extents_error = kOther;
    CHECK(reports(emit(completed({extents_unread}, VolumeEnumEnd::NextFailed, kDenied)), kRefused,
                  kDeniedToken));
    CHECK(reports(emit(completed({extents_unread, open_refused})), kRefused, kDeniedToken));
}

TEST_CASE("with no denial the enumeration cause outranks a per-volume cause",
          "[disk_actions][volumes][windows]") {
    VolumeFacts extents_unread = healthy();
    extents_unread.extents_error = kOther;
    CHECK(reports(emit(completed({extents_unread}, VolumeEnumEnd::Capped)), kPartial,
                  "windows:volume_enum:cap"));
    CHECK(reports(emit(completed({extents_unread}, VolumeEnumEnd::NextFailed, 87)), kPartial,
                  "windows:volume_enum"));
}

TEST_CASE("a read that did not complete writes only the placeholder row and its cause",
          "[disk_actions][volumes][windows]") {
    const std::vector<std::pair<BoundedStatus, std::string>> cases{
        {BoundedStatus::TimedOut, "deadline_exceeded"},
        {BoundedStatus::Busy, "call_in_progress"},
        {BoundedStatus::Abandoned, "abandoned_call_pending"},
        {BoundedStatus::Rejected, "deadline_exceeded"},
    };
    for (const auto& [status, cause] : cases) {
        Volumes v;
        v.status = status; // as agent-core answers it: no volume kept
        const auto e = emit(v);
        REQUIRE(e.rows.size() == 1);
        CHECK(e.rows[0] == "volume|-|-|-|-|-|the volume read did not complete");
        CHECK(reports(e, kPartial, "windows:volumes:" + cause));
        CHECK(e.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    }
}

TEST_CASE("a completed read with no volume is clean only when the listing ended complete",
          "[disk_actions][volumes][windows]") {
    const auto clean = emit(completed({}));
    CHECK(clean.rows.empty());
    CHECK(clean.status == YUZU_RESULT_STATUS_UNDECLARED);

    CHECK(reports(emit(completed({}, VolumeEnumEnd::NextFailed, 87)), kPartial,
                  "windows:volume_enum"));
    CHECK(reports(emit(completed({}, VolumeEnumEnd::Capped)), kPartial, "windows:volume_enum:cap"));
}

TEST_CASE("a failure inside the leg declares the internal-error token and writes the placeholder row",
          "[disk_actions][volumes][windows]") {
    const auto e = dispatch([](yuzu::CommandContext& ctx) { da::report_volumes_internal_error(ctx); });
    REQUIRE(e.rows.size() == 1);
    CHECK(e.rows[0] == "volume|-|-|-|-|-|windows:volumes:internal_error");
    CHECK(reports(e, kPartial, "windows:volumes:internal_error"));
    CHECK(e.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
}
