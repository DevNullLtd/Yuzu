/**
 * test_hardware_disks_win.cpp — the portable half of the Windows `disks` leg
 * (hardware_disks_win.hpp): bus and media tokens, the row and its escaped model, the drive read
 * (agent-core's read_physical_drives, here with a fake per-drive read, or a stub that did not
 * complete), the re-check of its answers with a fake second WMI read, the status a failed first
 * read declares on the sentinel row, and the written answer (rows and typed status), read back from
 * the agent's own command context through LocalDispatcher.
 *
 * Portable: bus types are plain integers (the plugin static_asserts them against the SDK enum), so
 * these run on every host. The drive read's own deadline, slot and loop are tested with the
 * agent-core read (test_win_physical_drives.cpp).
 */

#include "hardware_disks_win.hpp"

#include "disk_actions_legs.hpp" // the sibling bus mapping this one must agree with
#include "local_dispatcher.hpp"  // yuzu::agent::LocalDispatcher (a real CommandContext)
#include "test_helpers.hpp"

#include <yuzu/plugin.h>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
using namespace yuzu::hardware::windisk;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::PhysicalDrives;
namespace da = yuzu::disk_actions;

namespace {

constexpr auto kNeverHit = 60s; // a read that must complete never meets its deadline

using Indices = std::vector<std::optional<std::uint32_t>>;
using ReadDrive = std::function<std::optional<DiskIdentity>(std::uint32_t)>;

/// The drive read with the real agent-core loop over a fake per-drive read.
auto reading(ReadDrive read) {
    return [read = std::move(read)](const Indices& indices) {
        return yuzu::agent::win::read_physical_drives_for_test(kNeverHit, indices, read);
    };
}

/// A drive that answers at once and counts its calls.
auto answering(std::shared_ptr<std::atomic<int>> calls) {
    return reading([calls = std::move(calls)](std::uint32_t) -> std::optional<DiskIdentity> {
        calls->fetch_add(1);
        return DiskIdentity{17, false};
    });
}

/// A drive read that did not complete, as agent-core answers it: no answer kept for any drive.
auto not_completed(BoundedStatus status, std::shared_ptr<std::atomic<int>> calls) {
    return [status, calls = std::move(calls)](const Indices& indices) {
        calls->fetch_add(1);
        PhysicalDrives out;
        out.status = status;
        out.identities.assign(indices.size(), std::nullopt);
        return out;
    };
}

/// The second WMI read: answers `now` (nullopt = the query failed) and counts its calls. It runs on
/// the dispatching thread.
auto rereading(std::optional<std::vector<WmiDisk>> now, int& reads) {
    return [now = std::move(now), &reads] {
        ++reads;
        return now;
    };
}

/// What one dispatched call wrote, as the host captured it.
struct Emitted {
    int rc = -1;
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

/// emit_disks on a real command context. `query_failure` is what a failed first read left behind.
template <class Probe, class Reread>
Emitted dispatch_emit(const std::vector<WmiDisk>& disks, Probe probe, Reread reread,
                      const yuzu::hardware::estate::WmiFailure& query_failure = {}) {
    const std::function<void(yuzu::CommandContext&)> call = [&](yuzu::CommandContext& ctx) {
        emit_disks(ctx, disks, probe, reread, query_failure);
    };
    g_call = &call;
    yuzu::test::ScopeExit reset{[] { g_call = nullptr; }};
    YuzuPluginDescriptor descriptor{};
    descriptor.execute = &execute_call;
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(&descriptor, "disks");
    Emitted out{result.rc, {}, result.result_status, result.result_completeness,
                result.result_provenance};
    std::istringstream lines(result.captured);
    for (std::string line; std::getline(lines, line);)
        out.rows.push_back(line);
    return out;
}

} // namespace

TEST_CASE("hardware disks: bus_token names the STORAGE_BUS_TYPE values",
          "[hardware][disks][windows]") {
    CHECK(bus_token(17) == "nvme");
    CHECK(bus_token(11) == "sata");
    CHECK(bus_token(3) == "sata");
    CHECK(bus_token(7) == "usb");
    CHECK(bus_token(10) == "sas");
    CHECK(bus_token(1) == "scsi");
    CHECK(bus_token(8) == "raid");
    CHECK(bus_token(9) == "iscsi");
    CHECK(bus_token(12) == "sd");
    CHECK(bus_token(13) == "mmc");
    CHECK(bus_token(14) == "virtual");
    CHECK(bus_token(15) == "virtual");
    CHECK(bus_token(16) == "spaces");
    CHECK(bus_token(0) == "unknown");
    CHECK(bus_token(99) == "unknown");
}

TEST_CASE("hardware disks: bus_token agrees with disk_actions.smart",
          "[hardware][disks][windows]") {
    for (std::uint32_t bus_type = 0; bus_type < 32; ++bus_type) {
        const auto smart = da::bus_from_storage_type(bus_type);
        if (smart == da::Bus::Unknown)
            continue; // smart names nothing here; this row may (scsi, raid, ...)
        CAPTURE(bus_type);
        CHECK(bus_token(bus_type) == da::bus_token(smart));
    }
}

TEST_CASE("hardware disks: media comes from the seek penalty, Removable from WMI",
          "[hardware][disks][windows]") {
    CHECK(media_token(false, "Removable Media") == "Removable");
    CHECK(media_token(true, "Removable media other than floppy") == "Removable");
    CHECK(media_token(std::nullopt, "Removable Media") == "Removable");
    CHECK(media_token(false, "Fixed hard disk media") == "SSD");
    CHECK(media_token(true, "Fixed hard disk media") == "HDD");
    CHECK(media_token(std::nullopt, "Fixed hard disk media") == "unknown"); // never HDD from text
    CHECK(media_token(std::nullopt, "") == "unknown");
}

TEST_CASE("hardware disks: row with a drive that answered", "[hardware][disks][windows]") {
    CHECK(format_disk_row(0, "KINGSTON OM8TAP41024K1-A00", 953, "Fixed hard disk media",
                          DiskIdentity{17, false}) ==
          "disk|0|KINGSTON OM8TAP41024K1-A00|953|SSD|nvme");
}

TEST_CASE("hardware disks: row with a drive that did not answer", "[hardware][disks][windows]") {
    // Index, model and size are written as before; the WMI stack label is never a fallback.
    CHECK(format_disk_row(64, "Generic Disk", 931, "Fixed hard disk media", std::nullopt) ==
          "disk|64|Generic Disk|931|unknown|unknown");
    CHECK(format_disk_row(1, "", 0, "Removable Media", std::nullopt) ==
          "disk|1||0|Removable|unknown");
}

TEST_CASE("hardware disks: a model cannot add a column or a row", "[hardware][disks][windows]") {
    // Device text: a pipe is escaped, a backslash folds to '/', CR and LF to spaces. One line, and
    // six fields under a split on the unescaped pipe.
    CHECK(format_disk_row(0, "Evil|SSD\r\nUnit\\2", 953, "Fixed hard disk media",
                          DiskIdentity{17, false}) == "disk|0|Evil\\|SSD  Unit/2|953|SSD|nvme");
}


TEST_CASE("hardware disks: a read that did not complete writes every row and declares why",
          "[hardware][disks][windows]") {
    struct Case {
        BoundedStatus status;
        const char* provenance;
    };
    // The one bounded-call mapping (bounded_status.hpp): the cause token of each status.
    const Case cases[] = {{BoundedStatus::TimedOut, "windows:disks:deadline_exceeded"},
                          {BoundedStatus::Rejected, "windows:disks:deadline_exceeded"},
                          {BoundedStatus::Busy, "windows:disks:call_in_progress"},
                          {BoundedStatus::Abandoned, "windows:disks:abandoned_call_pending"}};
    for (const auto& c : cases) {
        CAPTURE(static_cast<int>(c.status));
        auto probes = std::make_shared<std::atomic<int>>(0);
        int reads = 0;
        const auto out = dispatch_emit({{0u, "Fixed Disk", 953, "Fixed hard disk media", "id-0"},
                                        {1u, "Stick", 7, "Removable Media", "id-1"}},
                                       not_completed(c.status, probes),
                                       rereading(std::nullopt, reads));
        CHECK(out.rc == 0);
        CHECK(out.rows == std::vector<std::string>{"disk|0|Fixed Disk|953|unknown|unknown",
                                                   "disk|1|Stick|7|Removable|unknown"});
        CHECK(out.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(out.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(out.provenance == c.provenance);
        CHECK(probes->load() == 1);
        CHECK(reads == 0); // no second read after a read that did not complete
    }
}

TEST_CASE("hardware disks: a drive whose read throws keeps no answer and declares no status",
          "[hardware][disks][windows]") {
    int reads = 0;
    const auto out = dispatch_emit(
        {{0u, "Fixed Disk", 953, "Fixed hard disk media", "id-0"}},
        reading([](std::uint32_t) -> std::optional<DiskIdentity> {
            throw std::runtime_error("drive read failed");
        }),
        rereading(std::nullopt, reads));
    CHECK(out.rc == 0);
    CHECK(out.rows == std::vector<std::string>{"disk|0|Fixed Disk|953|unknown|unknown"});
    CHECK(out.status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(out.provenance.empty());
    CHECK(reads == 0); // nothing answered, so nothing to re-check
}

TEST_CASE("hardware disks: a completed read writes one row per disk and declares no status",
          "[hardware][disks][windows]") {
    auto asked = std::make_shared<std::vector<std::uint32_t>>(); // read after completion only
    const std::vector<WmiDisk> disks{{2u, "Answers", 953, "Fixed hard disk media", "id-2"},
                                     {3u, "Silent", 931, "Fixed hard disk media", "id-3"},
                                     {std::nullopt, "No Index", 7, "Fixed hard disk media", "id-n"}};
    int reads = 0;
    const auto out = dispatch_emit(
        disks,
        reading([asked](std::uint32_t index) -> std::optional<DiskIdentity> {
            asked->push_back(index);
            if (index == 3)
                return std::nullopt; // this drive would not open or answer
            return DiskIdentity{17, false};
        }),
        rereading(disks, reads)); // the second read finds the same ids
    CHECK(out.rc == 0);
    CHECK(out.rows == std::vector<std::string>{"disk|2|Answers|953|SSD|nvme",
                                               "disk|3|Silent|931|unknown|unknown",
                                               "disk|0|No Index|7|unknown|unknown"});
    CHECK(out.status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(out.completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
    CHECK(out.provenance.empty());
    CHECK(*asked == std::vector<std::uint32_t>{2, 3}); // never drive 0 for the row with no index
    CHECK(reads == 1);
}

TEST_CASE("hardware disks: an answer is kept only while its number still holds the same device",
          "[hardware][disks][windows]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    // At the second read number 1 holds another device, number 2 is gone (its id now sits at number
    // 4) and number 3 still has no id to compare.
    const std::vector<WmiDisk> now{{3u, "", 0, "", ""},
                                   {1u, "", 0, "", "id-9"},
                                   {4u, "", 0, "", "id-2"},
                                   {0u, "", 0, "", "id-0"}};
    int reads = 0;
    const auto out = dispatch_emit({{0u, "Same", 953, "Fixed hard disk media", "id-0"},
                                    {1u, "Swapped", 953, "Fixed hard disk media", "id-1"},
                                    {2u, "Gone", 953, "Fixed hard disk media", "id-2"},
                                    {3u, "No Id", 953, "Fixed hard disk media", ""}},
                                   answering(calls), rereading(now, reads));
    CHECK(out.rc == 0);
    CHECK(out.rows == std::vector<std::string>{"disk|0|Same|953|SSD|nvme",
                                               "disk|1|Swapped|953|unknown|unknown",
                                               "disk|2|Gone|953|unknown|unknown",
                                               "disk|3|No Id|953|unknown|unknown"});
    CHECK(out.status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(out.completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
    CHECK(out.provenance.empty());
    CHECK(calls->load() == 4);
    CHECK(reads == 1);
}

TEST_CASE("hardware disks: a failed second read keeps no answer and declares the answer constrained",
          "[hardware][disks][windows]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    int reads = 0;
    const auto out = dispatch_emit({{0u, "Fixed Disk", 953, "Fixed hard disk media", "id-0"},
                                    {1u, "Stick", 7, "Removable Media", "id-1"}},
                                   answering(calls), rereading(std::nullopt, reads));
    CHECK(out.rc == 0);
    CHECK(out.rows == std::vector<std::string>{"disk|0|Fixed Disk|953|unknown|unknown",
                                               "disk|1|Stick|7|Removable|unknown"});
    CHECK(out.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(out.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(out.provenance == "windows:disks:probe_unverified");
    CHECK(calls->load() == 2);
    CHECK(reads == 1);
}

TEST_CASE("hardware disks: a read that kept no answer makes no second read",
          "[hardware][disks][windows]") {
    int reads = 0;
    const auto out = dispatch_emit(
        {{0u, "Silent", 931, "Fixed hard disk media", "id-0"}},
        reading([](std::uint32_t) -> std::optional<DiskIdentity> { return std::nullopt; }),
        rereading(std::nullopt, reads));
    CHECK(out.rows == std::vector<std::string>{"disk|0|Silent|931|unknown|unknown"});
    CHECK(out.status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(out.provenance.empty());
    CHECK(reads == 0);
}

TEST_CASE("hardware disks: no WMI rows writes the sentinel row only",
          "[hardware][disks][windows]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    int reads = 0;
    const auto out = dispatch_emit({}, answering(calls), rereading(std::nullopt, reads));
    CHECK(out.rc == 0);
    CHECK(out.rows == std::vector<std::string>{"disk|0|unknown|0|unknown|unknown"});
    CHECK(out.status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(out.completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
    CHECK(out.provenance.empty());
    CHECK(calls->load() == 0);
    CHECK(reads == 0);
}

TEST_CASE("hardware disks: a failed first query declares its cause on the sentinel row",
          "[hardware][disks][windows]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    int reads = 0;
    const auto out = dispatch_emit({}, answering(calls), rereading(std::nullopt, reads),
                                   {"wmi_query_failed_0x80041003", 0});
    CHECK(out.rc == 0);
    CHECK(out.rows == std::vector<std::string>{"disk|0|unknown|0|unknown|unknown"});
    CHECK(out.status == YUZU_RESULT_STATUS_PERMISSION_DENIED);
    CHECK(out.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(out.provenance == "wmi:disks:wmi_query_failed_0x80041003");
}
