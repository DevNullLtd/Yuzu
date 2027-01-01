// Device-CI daily-sync tests (ADR-0016): the canonical-hash cross-pin with the
// server (tests/unit/server/test_device_inventory_store.cpp — identical constants),
// the dirty-input cross-pin that locks the scrub/clamp copies, the core-identity
// skip guard (UP-1), the SyncSource idle-when-a-plugin-is-missing contract, and the v2 writer:
// status mapping, failure provenance, row projection, caps, the ceiling trim, and collect()
// through fake plugin descriptors.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "sync_canonical.hpp" // yuzu::agent::sha256_hex
#include "sync_scheduler.hpp"
#include "sync_source_device_ci.hpp"
#include "sync_source_installed_software.hpp" // installed_software_actions
#include "test_bounded_return.hpp"                 // must_return_within
#include "test_helpers.hpp"                        // spin_until, ScopeExit

#include "bitlocker_macos_leg.hpp"      // the real macOS leg behind the encryption summary
#include "disk_actions_volumes_win.hpp" // the portable volumes emitter the composed case runs
#include "planned_leg.hpp"              // the planned reply the san_inventory legs write

#include <yuzu/agent/win_volumes.hpp>
#include <yuzu/plugin.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <vector>

using yuzu::agent::CiActionResult;
using yuzu::agent::CiRecord;
using yuzu::agent::CiSectionInputs;
using yuzu::agent::CollectorCallResult;
using yuzu::agent::CollectorEnabledSet;
using yuzu::agent::CollectorRunner;
using yuzu::agent::CollectorWorkers;
using yuzu::agent::core_identity_unavailable;
using yuzu::agent::device_ci_canonical_blob;
using yuzu::agent::device_ci_canonical_blob_v2;
using yuzu::agent::DeviceCiPosturePlugins;
using yuzu::agent::drain_collector_workers;
using yuzu::agent::kCiV2Sections;
using yuzu::agent::kCiV2TrimOrder;
using yuzu::agent::make_device_ci_source;
using yuzu::agent::required_action_skips_cycle;
using yuzu::agent::sha256_hex;
using yuzu::agent::SyncScheduler;
using yuzu::agent::SyncSource;

namespace {
// THE cross-side pins (ADR-0016 §4): the server computes the SAME hash for the SAME
// record (tests/unit/server/test_device_inventory_store.cpp — identical constants).
// A one-byte drift in either canonicalisation fails one assertion and the hash-skip
// optimisation is broken before it ships.
constexpr const char* kCrossPinHash =
    "467abd73a70803c5c762a26a4c7ffce536dda060d296ad83aed649473388f975";
// Dirty-input pin: locks the UTF-8 scrub + >1024 clamp across the agent's copy and
// the server's shared utf8_sanitize.hpp — the clean pin alone never exercises them
// (gov consensus: security MEDIUM + cpp-expert/architect/quality/consistency SHOULD).
constexpr const char* kDirtyCrossPinHash =
    "d569640762613846756047c953a0bc53b8e01c1e05aea4c4c62b68021434d7bc";

// The fixed cross-pin record. All fields are clean ASCII (no separator/control
// bytes), so the agent clamp is a no-op and the bytes equal the server's raw
// wire-blob → parse round-trip.
CiRecord sample() {
    CiRecord r;
    r.manufacturer = "Dell Inc.";
    r.model = "Latitude 7420";
    r.serial = "ABC123";
    r.system_uuid = "4C4C4544-0042-1234-5678-AABBCCDDEEFF";
    r.hostname = "WS-001";
    r.domain = "corp.example";
    r.ou = "OU=Laptops,DC=corp,DC=example";
    r.bios_vendor = "Dell Inc.";
    r.bios_version = "1.27.0";
    r.bios_date = "2024-03-15";
    r.cpu_model = "Intel(R) Core(TM) i7-1185G7";
    r.cpu_cores = "4";
    r.cpu_threads = "8";
    r.ram_bytes = "17179869184";
    r.disks_summary = "Samsung SSD 980 512 SSD";
    r.primary_mac = "00:11:22:33:44:55";
    r.macs_summary = "00:11:22:33:44:55,aa:bb:cc:dd:ee:ff";
    r.nic_count = "2";
    r.os_name = "Windows 11 Pro";
    r.os_version = "10.0.22631";
    r.os_build = "22631";
    r.arch = "x86_64";
    return r;
}

// The dirty cross-pin record. Real manufacturer/model (so the skip guard never
// fires), with divergence-prone fields: a valid multibyte sequence (must survive),
// an invalid UTF-8 byte (must scrub to U+FFFD), and a >1024-byte field (must clamp
// on a codepoint boundary). NO interior 0x1F/0x1E — the agent strips those before
// hashing, so a real agent never emits one; only the scrub + clamp can diverge.
// The literal field values here MUST be byte-identical to the server twin.
CiRecord dirty() {
    CiRecord r = sample();
    r.manufacturer = "M\xC3\xBCller GmbH"; // valid UTF-8 ü (C3 BC) — preserved
    r.model = "OptiPlex 7090";
    r.serial = "S\xFF"
               "N123";                     // invalid byte 0xFF → U+FFFD
    r.cpu_model = std::string(1100, 'Z');  // > kMaxFieldLen (1024) → truncated
    return r;
}

// v2 forward pin (server twin: kCrossPinHashV2 in test_device_inventory_store.cpp). The v2
// agent's canonical bytes ARE the blob: 0x02, a 43-position scalar record (the 22 frozen
// v1 fields + 21 appended chassis/board/machine-id, OS and posture scalars), then a status record
// per registered section and one row per list kind, each 0x1F-joined and 0x1E-terminated. The
// section id is the row-kind token ('partition', never the action name 'partitions').
// Placeholder serials only; the DIMM serial is '-'. The literals here MUST be
// byte-identical to the server twin; this is the layout the agent-side
// device_ci_canonical_blob_v2 must reproduce.
constexpr const char* kCrossPinHashV2 =
    "af2ca9feac8d50cf653f279f51acffa3f56acf894232a2a9a500a8852513b913";

std::string rec_bytes(const std::vector<std::string>& f) {
    std::string b;
    for (std::size_t i = 0; i < f.size(); ++i) {
        if (i)
            b += '\x1f';
        b += f[i];
    }
    b += '\x1e';
    return b;
}

std::string v2_blob_by_hand() {
    const CiRecord r = sample();
    std::vector<std::string> scalars = {
        r.manufacturer, r.model,      r.serial,        r.system_uuid, r.hostname,
        r.domain,       r.ou,         r.bios_vendor,   r.bios_version, r.bios_date,
        r.cpu_model,    r.cpu_cores,  r.cpu_threads,   r.ram_bytes,   r.disks_summary,
        r.primary_mac,  r.macs_summary, r.nic_count,   r.os_name,     r.os_version,
        r.os_build,     r.arch,
        // appended positions 22-32
        "laptop", "CHS-0001", "AT-0001", "dmi", "Dell Inc.", "0K3CM7", "BRD-0001", "dmi",
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899", "sha256-hmac",
        "etc_machine_id",
        // appended positions 33-42
        "23H2", "GMT Standard Time", "1700000040", "1650000000", "HQ", "full", "true",
        "MS DM Server", "yes", "hyperv"};
    const std::vector<std::vector<std::string>> recs = {
        {"status", "chassis", "ok", ""},
        {"status", "baseboard", "ok", ""},
        {"status", "machine_id", "ok", ""},
        {"status", "cpu", "ok", ""},
        {"cpu", "0", "Intel(R) Core(TM) i7-1185G7", "4", "8", "2800", "U3E1", "1"},
        {"status", "dimm", "ok", ""},
        {"dimm", "DIMM0", "8192", "DDR4", "3200", "Samsung", "M471A1K43", "-"},
        {"status", "disk", "ok", ""},
        {"disk", "0", "Samsung SSD 980", "512", "SSD", "NVMe"},
        {"status", "swap", "ok", ""},
        {"swap", "/swapfile", "2048", "proc_swaps"},
        {"status", "volume", "ok", ""},
        {"volume", "C:", "C:/", "\\\\?\\Volume{1}", "NTFS", "511705088", "-"},
        {"status", "partition", "ok", ""},
        {"partition", "0", "1", "536870912", "EFI", "-", "-"},
        {"status", "topology", "ok", ""},
        {"topology", "lvm", "vg0", "uuid-0001", "sda2", "-"},
        {"status", "fc_hba", "ok", ""},
        {"fc_hba", "0123456789abcdef", "fedcba9876543210", "Example FC adapter", "example_fc",
         "sysfs"},
        {"status", "iscsi", "ok", ""},
        {"iscsi", "iqn.2001-04.com.example:host1", "iqn.2001-04.com.example:storage.disk1",
         "192.0.2.10:3260", "sysfs"},
        {"status", "os_display_version", "ok", ""},
        {"status", "timezone", "ok", ""},
        {"status", "last_boot", "ok", ""},
        {"status", "install_date", "ok", ""},
        {"status", "site", "ok", ""},
        {"status", "encryption", "ok", ""},
        {"status", "mgmt", "ok", ""},
        {"status", "virt", "ok", ""},
    };
    std::string b(1, '\x02');
    b += rec_bytes(scalars);
    for (const auto& rec : recs)
        b += rec_bytes(rec);
    return b;
}
} // namespace

TEST_CASE("device_ci v2 blob layout hashes to the forward cross-pin", "[sync][device_ci][hash][v2]") {
    // The v1 pins above are untouched; v2 is a NEW pin, hashed over the blob bytes.
    CHECK(sha256_hex(v2_blob_by_hand()) == kCrossPinHashV2);
}

// ── v2 writer fixtures ──────────────────────────────────────────────────────

namespace {
using Rec = std::vector<std::string>;

CiActionResult cap(std::string captured, YuzuResultStatus st = YUZU_RESULT_STATUS_OK,
                   std::string prov = {}) {
    CiActionResult a;
    a.captured = std::move(captured);
    a.status = st;
    a.provenance = std::move(prov);
    return a;
}

// Captures that are exactly the rows v2_blob_by_hand() carries, every action typed OK.
CiSectionInputs all_ok_inputs() {
    CiSectionInputs in;
    in.chassis = cap("chassis|laptop|CHS-0001|AT-0001|dmi");
    in.baseboard = cap("baseboard|Dell Inc.|0K3CM7|BRD-0001|dmi");
    in.machine_id = cap("machine_id|aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
                        "|sha256-hmac|etc_machine_id");
    in.processors = cap("cpu|0|Intel(R) Core(TM) i7-1185G7|4|8|2800|U3E1|1");
    in.memory = cap("dimm|DIMM0|8192|DDR4|3200|Samsung|M471A1K43|-");
    in.disks = cap("disk|0|Samsung SSD 980|512|SSD|NVMe");
    in.swap = cap("swap|/swapfile|2048|0|proc_swaps");
    in.volumes = cap("volume|C:|C:/|\\\\?\\Volume{1}|NTFS|511705088|-");
    in.partitions = cap("partition|0|1|536870912|EFI|-|-");
    in.topology = cap("topology|lvm|vg0|uuid-0001|sda2|-");
    // The action rows end in volatile columns (speed, state) that are not stored.
    in.fc_hba = cap("fc_hba|0123456789abcdef|fedcba9876543210|Example FC adapter|example_fc|sysfs|"
                    "16000|online");
    in.iscsi = cap("iscsi|iqn.2001-04.com.example:host1|iqn.2001-04.com.example:storage.disk1|"
                   "192.0.2.10:3260|sysfs|logged_in");
    in.os_display_version = cap("os_display_version|23H2");
    in.timezone = cap("timezone|GMT Standard Time");
    in.last_boot = cap("last_boot_epoch|1700000041");
    in.install_date = cap("install_date_epoch|1650000000");
    in.site = cap("site|HQ");
    in.encryption = cap("status|state|supported|-\nencryption|C:|encrypted|xts_aes_128");
    in.mgmt = cap("status|posture|supported|-\nplane|intune\nmdm_enrolled|true\n"
                  "mdm_provider|MS DM Server\ntenant_id|-");
    in.virt = cap("host|yes|guest|hyperv|Virtual Machine|cpuid|high");
    in.disk_actions_loaded = true;
    in.san_inventory_loaded = true;
    in.bitlocker_loaded = true;
    in.mgmt_posture_loaded = true;
    in.virtualization_loaded = true;
    return in;
}

std::vector<Rec> split_records(const std::string& blob) {
    std::vector<Rec> out;
    std::size_t pos = 1; // skip the version byte
    while (pos < blob.size()) {
        std::size_t e = blob.find('\x1e', pos);
        if (e == std::string::npos)
            e = blob.size();
        Rec f;
        std::size_t p = pos;
        for (;;) {
            const std::size_t u = blob.find('\x1f', p);
            if (u == std::string::npos || u >= e) {
                f.push_back(blob.substr(p, e - p));
                break;
            }
            f.push_back(blob.substr(p, u - p));
            p = u + 1;
        }
        out.push_back(std::move(f));
        pos = e + 1;
    }
    return out;
}

struct Parsed {
    Rec scalar;
    std::map<std::string, Rec> status; // section -> {level, reason}
    std::map<std::string, std::vector<Rec>> rows; // kind -> rows (kind token stripped)
};

Parsed parse_blob(const std::string& blob) {
    Parsed p;
    auto recs = split_records(blob);
    REQUIRE(!recs.empty());
    p.scalar = recs[0];
    for (std::size_t i = 1; i < recs.size(); ++i) {
        auto& r = recs[i];
        if (r[0] == "status")
            p.status[r[1]] = Rec{r[2], r[3]};
        else
            p.rows[r[0]].emplace_back(r.begin() + 1, r.end());
    }
    return p;
}

std::string reason_of(const Parsed& p, const std::string& sec) { return p.status.at(sec)[1]; }
std::string level_of(const Parsed& p, const std::string& sec) { return p.status.at(sec)[0]; }
std::size_t count_of(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (std::size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1))
        ++n;
    return n;
}

// `n` plugin rows of `kind` with `cols` columns each: col 0 is a zero-padded index (so the
// lexicographic order is the index order), every other column `width` bytes.
std::string wide_rows(const std::string& kind, int cols, int n, int width, int first = 0) {
    std::string out;
    for (int i = first; i < first + n; ++i) {
        char idx[16];
        std::snprintf(idx, sizeof idx, "%04d", i);
        out += kind + "|" + idx;
        for (int c = 1; c < cols; ++c) {
            // The mount-point column (volume col 1, partition col 4) is a path in real output, and
            // a non-path there is redacted: keep the row's byte width, start it with '/'.
            const bool mount = (kind == "volume" && c == 1) || (kind == "partition" && c == 4);
            if (mount && width > 0)
                out += "|/" + std::string(static_cast<std::size_t>(width - 1),
                                          static_cast<char>('a' + c));
            else
                out += "|" + std::string(static_cast<std::size_t>(width),
                                         static_cast<char>('a' + c));
        }
        out += "\n";
    }
    return out;
}
} // namespace

TEST_CASE("device_ci v2 writer reproduces the forward cross-pin", "[sync][device_ci][hash][v2]") {
    const auto blob = device_ci_canonical_blob_v2(sample(), all_ok_inputs());
    CHECK(blob == v2_blob_by_hand()); // byte-for-byte, readable diff on failure
    CHECK(sha256_hex(blob) == kCrossPinHashV2);
}

TEST_CASE("device_ci v2 scalar record begins with the frozen v1 fields", "[sync][device_ci][v2]") {
    const auto blob = device_ci_canonical_blob_v2(sample(), all_ok_inputs());
    std::string v1 = device_ci_canonical_blob(sample());
    v1.pop_back(); // the 0x1E terminator
    REQUIRE(blob.size() > v1.size() + 2);
    CHECK(blob[0] == '\x02');
    CHECK(blob.compare(1, v1.size(), v1) == 0);
    CHECK(blob[1 + v1.size()] == '\x1f'); // the appended positions follow
    // The v1 pins are untouched and still green.
    CHECK(sha256_hex(device_ci_canonical_blob(sample())) == kCrossPinHash);
    CHECK(sha256_hex(device_ci_canonical_blob(dirty())) == kDirtyCrossPinHash);
}

TEST_CASE("device_ci v2 section registry equals the independent literal table",
          "[sync][device_ci][v2]") {
    struct Lit {
        const char* token;
        int n_fields;
        int row_cap;
    };
    // The same numbers as the server's registry (device_ci_kinds.hpp), typed again here so a
    // one-sided edit of either table fails a test rather than silently drifting.
    constexpr Lit lit[] = {{"chassis", 0, 0},
                           {"baseboard", 0, 0},
                           {"machine_id", 0, 0},
                           {"cpu", 7, 32},
                           {"dimm", 7, 64},
                           {"disk", 5, 128},
                           {"swap", 3, 16},
                           {"volume", 6, 128},
                           {"partition", 6, 192},
                           {"topology", 5, 96},
                           {"fc_hba", 5, 8},
                           {"iscsi", 4, 6},
                           {"os_display_version", 0, 0},
                           {"timezone", 0, 0},
                           {"last_boot", 0, 0},
                           {"install_date", 0, 0},
                           {"site", 0, 0},
                           {"encryption", 0, 0},
                           {"mgmt", 0, 0},
                           {"virt", 0, 0}};
    REQUIRE(std::size(kCiV2Sections) == std::size(lit));
    for (std::size_t i = 0; i < std::size(lit); ++i) {
        CHECK(std::string(kCiV2Sections[i].token) == lit[i].token);
        CHECK(kCiV2Sections[i].n_fields == lit[i].n_fields);
        CHECK(kCiV2Sections[i].row_cap == lit[i].row_cap);
    }
    const std::vector<std::string> trim = {"topology", "partition", "volume",
                                           "iscsi",    "fc_hba",    "dimm",
                                           "disk",     "cpu",       "swap"};
    REQUIRE(std::size(kCiV2TrimOrder) == trim.size());
    for (std::size_t i = 0; i < trim.size(); ++i)
        CHECK(trim[i] == kCiV2TrimOrder[i]);
    for (const auto& d : lit) { // every row-bearing kind is trimmable
        if (d.row_cap > 0)
            CHECK(std::count(trim.begin(), trim.end(), std::string(d.token)) == 1);
    }
}

TEST_CASE("device_ci v2: a failing section action leaves every other section intact",
          "[sync][device_ci][v2]") {
    const auto base = parse_blob(device_ci_canonical_blob_v2(sample(), all_ok_inputs()));
    auto in = all_ok_inputs();
    in.topology.rc = 1;
    in.topology.captured = "unknown action: topology";
    in.partitions.truncated = true; // three well-formed rows before the cut
    in.partitions.captured = wide_rows("partition", 6, 3, 4);
    in.swap = cap("status|swap|unsupported|linux:planned", YUZU_RESULT_STATUS_UNAVAILABLE,
                  "linux:planned");
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));

    CHECK(p.status.at("topology") == Rec{"unavailable", "agent:action_absent"});
    CHECK(p.status.at("partition") == Rec{"unavailable", "agent:truncated"});
    CHECK(p.status.at("swap") == Rec{"unavailable", "linux:planned"});
    CHECK(p.rows.count("topology") == 0);
    CHECK(p.rows.count("partition") == 0);
    CHECK(p.rows.count("swap") == 0);
    for (const char* k : {"chassis", "baseboard", "machine_id", "cpu", "dimm", "disk", "volume"})
        CHECK(p.status.at(k) == base.status.at(k));
    for (const char* k : {"cpu", "dimm", "disk", "volume"})
        CHECK(p.rows.at(k) == base.rows.at(k));
    CHECK(p.scalar == base.scalar); // the 22 base fields and the appended are unchanged
}

// The server twin (test_device_inventory_store.cpp) pins the same output bytes for the parse.
TEST_CASE("device_ci v2: an OS value is unescaped, scrubbed and clamped like every other field",
          "[sync][device_ci][v2]") {
    auto in = all_ok_inputs();
    in.timezone = cap("timezone|a\\|b\\c\xFF"
                      "d");
    in.site = cap("site|" + std::string(1100, 'Z'));
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    REQUIRE(p.scalar.size() == 43);
    CHECK(p.scalar[34] == "a|b\\c\xEF\xBF\xBD"
                          "d");
    CHECK(p.scalar[37] == std::string(1024, 'Z'));
}

TEST_CASE("device_ci v2: nothing from a failed capture is projected", "[sync][device_ci][v2]") {
    auto in = all_ok_inputs();
    in.partitions.truncated = true;
    in.partitions.captured = wide_rows("partition", 6, 3, 4);
    in.topology.rc = 1;
    in.topology.captured = wide_rows("topology", 5, 3, 4);
    in.chassis = cap("chassis|laptop|CHS-0001|AT-0001|dmi", YUZU_RESULT_STATUS_PERMISSION_DENIED,
                     "linux:dmi:denied");
    in.volumes = cap(wide_rows("volume", 6, 2, 4), YUZU_RESULT_STATUS_CONSTRAINED, "linux:partial");
    // A refusal on a ROW-bearing section: well-formed rows in the capture, none on the wire.
    in.disks = cap(wide_rows("disk", 5, 3, 4), YUZU_RESULT_STATUS_PERMISSION_DENIED,
                   "linux:disks:denied");
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));

    CHECK(p.status.at("disk") == Rec{"permission_denied", "linux:disks:denied"});
    CHECK(p.rows.count("disk") == 0);
    CHECK(level_of(p, "partition") == "unavailable"); // never promoted to constrained
    CHECK(p.rows.count("partition") == 0);
    CHECK(level_of(p, "topology") == "unavailable");
    CHECK(p.rows.count("topology") == 0);
    CHECK(p.status.at("chassis") == Rec{"permission_denied", "linux:dmi:denied"});
    for (int i = 22; i <= 25; ++i)
        CHECK(p.scalar[static_cast<std::size_t>(i)].empty()); // chassis positions blank
    CHECK(p.scalar[26] == "Dell Inc."); // baseboard unaffected
    // A typed CONSTRAINED capture is still a readable one: rows projected, provenance kept.
    CHECK(p.status.at("volume") == Rec{"constrained", "linux:partial"});
    CHECK(p.rows.at("volume").size() == 2);
}

TEST_CASE("device_ci v2: typed metadata of the three existing actions reaches the writer",
          "[sync][device_ci][v2]") {
    auto in = all_ok_inputs();
    in.processors.status = YUZU_RESULT_STATUS_CONSTRAINED;
    in.processors.provenance = "windows:wmi_partial";
    in.disks.status = YUZU_RESULT_STATUS_OK;
    in.memory.status = YUZU_RESULT_STATUS_UNDECLARED;
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    CHECK(p.status.at("cpu") == Rec{"constrained", "windows:wmi_partial"});
    CHECK(p.rows.at("cpu").size() == 1);
    CHECK(p.status.at("disk") == Rec{"ok", ""});
    CHECK(p.status.at("dimm") == Rec{"ok", ""});
}

TEST_CASE("device_ci v2: an absent disk_actions plugin degrades only its three sections",
          "[sync][device_ci][v2]") {
    const auto base = parse_blob(device_ci_canonical_blob_v2(sample(), all_ok_inputs()));
    auto in = all_ok_inputs();
    in.disk_actions_loaded = false; // the captures below must be ignored
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    for (const char* k : {"volume", "partition", "topology"}) {
        CHECK(p.status.at(k) == Rec{"unavailable", "agent:plugin_not_loaded"});
        CHECK(p.rows.count(k) == 0);
    }
    CHECK(p.status.at("cpu") == base.status.at("cpu"));
    CHECK(p.rows.at("cpu") == base.rows.at("cpu"));
    CHECK(p.scalar == base.scalar);
}

TEST_CASE("device_ci v2: the san_inventory sections report an absent plugin and a planned reply "
          "and an absent action",
          "[sync][device_ci][v2]") {
    auto in = all_ok_inputs();
    Rec want;

    SECTION("the plugin is not loaded: the captures are ignored") {
        in.san_inventory_loaded = false;
        want = {"unavailable", "agent:plugin_not_loaded"};
    }
    SECTION("a planned reply") {
        const std::string token{yuzu::shared::kPlannedToken};
        in.fc_hba = cap(yuzu::shared::format_planned_status_row("fc_hba"),
                        YUZU_RESULT_STATUS_UNAVAILABLE, token);
        in.iscsi = cap(yuzu::shared::format_planned_status_row("iscsi"),
                       YUZU_RESULT_STATUS_UNAVAILABLE, token);
        want = {"unavailable", token};
    }
    SECTION("the plugin does not have the action") {
        for (auto* r : {&in.fc_hba, &in.iscsi}) {
            r->rc = 1;
            r->captured = "unknown action: x";
        }
        want = {"unavailable", "agent:action_absent"};
    }
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    for (const char* k : {"fc_hba", "iscsi"}) {
        CAPTURE(k);
        CHECK(p.status.at(k) == want);
        CHECK(p.rows.count(k) == 0);
    }
    CHECK(p.rows.at("topology").size() == 1); // the other sections are unaffected
}

TEST_CASE("device_ci v2 status mapping: level table and reason precedence",
          "[sync][device_ci][v2]") {
    const std::vector<std::pair<YuzuResultStatus, std::string>> levels = {
        {YUZU_RESULT_STATUS_UNDECLARED, "ok"},
        {YUZU_RESULT_STATUS_OK, "ok"},
        {YUZU_RESULT_STATUS_CONSTRAINED, "constrained"},
        {YUZU_RESULT_STATUS_UNAVAILABLE, "unavailable"},
        {YUZU_RESULT_STATUS_PERMISSION_DENIED, "permission_denied"},
    };
    const auto status_of = [](CiActionResult r) {
        auto in = all_ok_inputs();
        in.chassis = std::move(r);
        return parse_blob(device_ci_canonical_blob_v2(sample(), in)).status.at("chassis");
    };
    for (const auto& [st, lvl] : levels)
        CHECK(status_of(cap("chassis|laptop|c|a|dmi", st))[0] == lvl);

    // provenance > the plugin's status-row token > ""
    CHECK(status_of(cap("status|chassis|constrained|row:tok", YUZU_RESULT_STATUS_CONSTRAINED,
                        "typed:prov"))[1] == "typed:prov");
    CHECK(status_of(cap("status|chassis|constrained|row:tok", YUZU_RESULT_STATUS_CONSTRAINED))[1] ==
          "row:tok");
    CHECK(status_of(cap("status|chassis|supported|-", YUZU_RESULT_STATUS_OK))[1] == ""); // '-' -> ""
    CHECK(status_of(cap("chassis|laptop|c|a|dmi"))[1] == "");
    // A status row for a DIFFERENT action does not count.
    CHECK(status_of(cap("status|baseboard|constrained|other", YUZU_RESULT_STATUS_CONSTRAINED))[1] ==
          "");

    // A non-zero rc with ordinary output is agent:rc=<n>; "unknown action" is action_absent.
    CiActionResult bad = cap("some output");
    bad.rc = 3;
    CHECK(status_of(bad) == Rec{"unavailable", "agent:rc=3"});
    bad.captured = "unknown action: chassis";
    bad.rc = 1;
    CHECK(status_of(bad) == Rec{"unavailable", "agent:action_absent"});
}

TEST_CASE("device_ci v2 row projection", "[sync][device_ci][v2]") {
    auto in = all_ok_inputs();

    SECTION("swap drops used_mb; volumes/partitions emit volume/partition kinds") {
        in.swap = cap("swap|/swapfile|2048|777|proc_swaps");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("swap").size() == 1);
        CHECK(p.rows.at("swap")[0] == Rec{"/swapfile", "2048", "proc_swaps"});
        CHECK(p.rows.count("volumes") == 0);
        CHECK(p.rows.at("volume").size() == 1);
        CHECK(p.rows.at("partition").size() == 1);
    }
    SECTION("a sysctl swap row carries no total; two totals give one blob") {
        in.swap = cap("swap|/System/Volumes/VM/swapfile|4096|3044|sysctl");
        const auto blob_a = device_ci_canonical_blob_v2(sample(), in);
        const auto p = parse_blob(blob_a);
        REQUIRE(p.rows.at("swap").size() == 1);
        CHECK(p.rows.at("swap")[0] == Rec{"/System/Volumes/VM/swapfile", "-", "sysctl"});
        in.swap = cap("swap|/System/Volumes/VM/swapfile|0|0|sysctl");
        CHECK(device_ci_canonical_blob_v2(sample(), in) == blob_a); // a zero total is the same row
        in.swap = cap("swap|/System/Volumes/VM/swapfile|1024|5|sysctl");
        CHECK(device_ci_canonical_blob_v2(sample(), in) == blob_a);
    }
    SECTION("a /proc/swaps row keeps its total") {
        in.swap = cap("swap|/swapfile|2048|0|proc_swaps");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("swap").size() == 1);
        CHECK(p.rows.at("swap")[0] == Rec{"/swapfile", "2048", "proc_swaps"});
    }
    SECTION("fc_hba and iscsi keep the stored columns and drop the volatile ones") {
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("fc_hba").size() == 1);
        CHECK(p.rows.at("fc_hba")[0] == Rec{"0123456789abcdef", "fedcba9876543210",
                                            "Example FC adapter", "example_fc", "sysfs"});
        REQUIRE(p.rows.at("iscsi").size() == 1);
        CHECK(p.rows.at("iscsi")[0] == Rec{"iqn.2001-04.com.example:host1",
                                           "iqn.2001-04.com.example:storage.disk1",
                                           "192.0.2.10:3260", "sysfs"});
    }
    SECTION("a 5-column cpu row from an older plugin pads socket/stepping blank") {
        in.processors = cap("cpu|0|Intel i7|4|8|2800");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        CHECK(p.rows.at("cpu")[0] == Rec{"0", "Intel i7", "4", "8", "2800", "", ""});
    }
    SECTION("the hardware disk sentinel and the volume placeholder produce no row") {
        in.disks = cap("disk|0|unknown|0|unknown|unknown");
        in.volumes = cap("status|volumes|constrained|linux:empty\nvolume|-|-|-|-|-|-",
                         YUZU_RESULT_STATUS_CONSTRAINED);
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        CHECK(p.rows.count("disk") == 0);
        CHECK(p.rows.count("volume") == 0); // the status| line never becomes a row either
        CHECK(level_of(p, "volume") == "constrained");
        CHECK(reason_of(p, "volume") == "linux:empty");
    }
    SECTION("the dimm empty-result sentinel is no row; the memory summary row is kept") {
        in.memory = cap("dimm|unknown|0|unknown|0|-|-|-");
        auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        CHECK(p.rows.count("dimm") == 0);
        CHECK(level_of(p, "dimm") == "ok");
        in.memory = cap("dimm|total|16384|unknown|0|-|-|-");
        p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("dimm").size() == 1);
        CHECK(p.rows.at("dimm")[0][0] == "total");
        CHECK(p.rows.at("dimm")[0][1] == "16384");
    }
    SECTION("every column is scrubbed and clamped") {
        std::string euro;
        for (int i = 0; i < 367; ++i)
            euro += "\xE2\x82\xAC"; // 1101 bytes of 3-byte codepoints
        in.disks = cap("disk|0|Mo\x1f"
                       "del|" + euro + "|SSD|NVMe\n");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("disk").size() == 1);
        CHECK(p.rows.at("disk")[0][1] == "Model"); // interior 0x1F stripped
        CHECK(p.rows.at("disk")[0][2].size() == 1023); // 1024 cut back to a codepoint boundary
    }
}

TEST_CASE("device_ci v2: an escaped pipe stays inside its field and shifts no column",
          "[sync][device_ci][v2][pipe]") {
    auto in = all_ok_inputs();

    SECTION("list rows: a pipe in the disk model and in the volume label") {
        in.disks = cap("disk|0|Model\\|X|512|SSD|NVMe");
        in.volumes = cap("volume|My\\|Vol|C:/|//?/Volume{1}/|NTFS|511705088|-");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("disk").size() == 1);
        CHECK(p.rows.at("disk")[0] == Rec{"0", "Model|X", "512", "SSD", "NVMe"});
        REQUIRE(p.rows.at("volume").size() == 1);
        CHECK(p.rows.at("volume")[0] ==
              Rec{"My|Vol", "C:/", "//?/Volume{1}/", "NTFS", "511705088", "-"});
    }
    SECTION("list rows: several escaped pipes in one field stay in that field") {
        in.disks = cap("disk|0|A\\|B\\|C|512|SSD|NVMe");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("disk").size() == 1);
        CHECK(p.rows.at("disk")[0] == Rec{"0", "A|B|C", "512", "SSD", "NVMe"});
    }
    SECTION("scalar rows: a pipe in the chassis serial leaves the later fields in place") {
        in.chassis = cap("chassis|laptop|CHS\\|0001|AT-0001|dmi");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.scalar.size() == 43);
        CHECK(p.scalar[22] == "laptop");
        CHECK(p.scalar[23] == "CHS|0001");
        CHECK(p.scalar[24] == "AT-0001");
        CHECK(p.scalar[25] == "dmi");
    }
    SECTION("scalar rows: two chassis rows give the same record in either order") {
        in.chassis = cap("chassis|laptop|CHS-B|AT-B|dmi\nchassis|desktop|CHS-A|AT-A|dmi");
        const auto a = device_ci_canonical_blob_v2(sample(), in);
        in.chassis = cap("chassis|desktop|CHS-A|AT-A|dmi\nchassis|laptop|CHS-B|AT-B|dmi");
        CHECK(device_ci_canonical_blob_v2(sample(), in) == a);
        CHECK(parse_blob(a).scalar[23] == "CHS-A"); // the row that sorts first
    }
    SECTION("an escaped pipe inside a mount path stays in the mount column and is still redacted") {
        in.volumes = cap("volume|A|/Users/jsmith/a\\|b/x|d1|apfs|1|-");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("volume").size() == 1);
        CHECK(p.rows.at("volume")[0][1] == "[redacted]");
        CHECK(level_of(p, "volume") == "constrained");
    }
    SECTION("a /media mount whose label holds a comma is redacted whole") {
        // The Linux volumes row for a mount at /media/alice/My,Disk: the comma is not escaped.
        in.volumes = cap("volume|sda1|/media/alice/My,Disk|sda|ext4|1048576|sysfs");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("volume").size() == 1);
        CHECK(p.rows.at("volume")[0][1] == "[redacted],[redacted]");
        CHECK(level_of(p, "volume") == "constrained");
        CHECK(reason_of(p, "volume") == "agent:mount_points_redacted");
    }
    SECTION("list rows: a pipe in the fc_hba model and in the iscsi target") {
        in.fc_hba = cap("fc_hba|0123456789abcdef|fedcba9876543210|Model\\|X|drv|sysfs|1|online");
        in.iscsi = cap("iscsi|iqn.2001-04.com.example:host1|tgt\\|a|192.0.2.10:3260|sysfs|x");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("fc_hba").size() == 1);
        CHECK(p.rows.at("fc_hba")[0] ==
              Rec{"0123456789abcdef", "fedcba9876543210", "Model|X", "drv", "sysfs"});
        REQUIRE(p.rows.at("iscsi").size() == 1);
        CHECK(p.rows.at("iscsi")[0] ==
              Rec{"iqn.2001-04.com.example:host1", "tgt|a", "192.0.2.10:3260", "sysfs"});
    }
    SECTION("an unescaped pipe still separates columns") {
        in.disks = cap("disk|0|Model|512|SSD|NVMe");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        CHECK(p.rows.at("disk")[0] == Rec{"0", "Model", "512", "SSD", "NVMe"});
    }
}

TEST_CASE("redact_mount_points: user-profile and /Volumes entries are replaced and system roots kept",
          "[sync][device_ci][v2][mounts]") {
    const auto run = [](std::string_view csv) {
        bool redacted = false;
        auto out = yuzu::agent::redact_mount_points(csv, redacted);
        return std::pair{out, redacted};
    };
    using R = std::pair<std::string, bool>;

    CHECK(run("-") == R{"-", false});
    CHECK(run("") == R{"", false});
    CHECK(run("/") == R{"/", false});
    CHECK(run("C:/") == R{"C:/", false});
    CHECK(run("C:/,D:/") == R{"C:/,D:/", false});
    CHECK(run("C:") == R{"C:", false});
    CHECK(run("/System/Volumes/Data") == R{"/System/Volumes/Data", false});
    CHECK(run("/mnt/data") == R{"/mnt/data", false});
    CHECK(run("D:/Data/vol1") == R{"D:/Data/vol1", false});

    CHECK(run("/Users/alice/vol") == R{"[redacted]", true});
    CHECK(run("/USERS") == R{"[redacted]", true});
    CHECK(run("/home/dave") == R{"[redacted]", true});
    CHECK(run("C:/Users/Bob/mnt") == R{"[redacted]", true});
    CHECK(run("c:\\documents and settings\\bob") == R{"[redacted]", true});
    CHECK(run("/Volumes/Backup") == R{"[redacted]", true});
    CHECK(run("/media/alice/stick") == R{"[redacted]", true});
    CHECK(run("/run/media/alice/stick") == R{"[redacted]", true});
    CHECK(run("/media") == R{"[redacted]", true});
    CHECK(run("D:\\Media\\Photos") == R{"[redacted]", true}); // the same roots on every OS
    CHECK(run("/data,/run/media/bob/disk") == R{"/data,[redacted]", true});

    // macOS can spell the firmlinked user tree under the Data volume; the bare volume stays.
    CHECK(run("/System/Volumes/Data/Users/alice") == R{"[redacted]", true});
    CHECK(run("/System/Volumes/Data/home/x") == R{"[redacted]", true});
    CHECK(run("/System/Volumes/Data") == R{"/System/Volumes/Data", false});
    CHECK(run("/System/Volumes/Data/Applications") == R{"/System/Volumes/Data/Applications", false});
    CHECK(run("/System/Volumes/DataX/Users/a") == R{"/System/Volumes/DataX/Users/a", false});

    // The root match is on a segment boundary.
    CHECK(run("/Usersx/a") == R{"/Usersx/a", false});
    CHECK(run("/Volumes2") == R{"/Volumes2", false});
    CHECK(run("/mediafoo/a") == R{"/mediafoo/a", false});
    CHECK(run("/run/mediax") == R{"/run/mediax", false});
    CHECK(run("/run") == R{"/run", false});

    // A list keeps its clean entries and its order.
    CHECK(run("/,/Volumes/Data") == R{"/,[redacted]", true});
    CHECK(run("C:/,D:/Users/x") == R{"C:/,[redacted]", true});

    // A label that held a comma is split into pieces; the tail is not a path, so it goes too.
    CHECK(run("/Volumes/Alice, Backup") == R{"[redacted],[redacted]", true});

    // The flag is only ever raised.
    bool redacted = true;
    CHECK(yuzu::agent::redact_mount_points("/", redacted) == "/");
    CHECK(redacted);
}

TEST_CASE("device_ci v2: a redacted mount point marks the section constrained and is disclosed",
          "[sync][device_ci][v2][mounts]") {
    auto in = all_ok_inputs();

    SECTION("volume: a /Volumes entry, no plugin reason") {
        in.volumes = cap("volume|Data|/,/Volumes/Alice|disk1s5|apfs|1000|-");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("volume").size() == 1);
        CHECK(p.rows.at("volume")[0][1] == "/,[redacted]");
        CHECK(level_of(p, "volume") == "constrained");
        CHECK(reason_of(p, "volume") == "agent:mount_points_redacted");
    }
    SECTION("partition: the mount column is column 5, and the plugin's own reason is kept after the token") {
        in.partitions = cap("partition|0|2|1000|APFS|/Users/alice/x|-", YUZU_RESULT_STATUS_CONSTRAINED,
                            "macos:partial");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("partition").size() == 1);
        CHECK(p.rows.at("partition")[0] == Rec{"0", "2", "1000", "APFS", "[redacted]", "-"});
        CHECK(level_of(p, "partition") == "constrained");
        CHECK(reason_of(p, "partition") == "agent:mount_points_redacted;macos:partial");
    }
    SECTION("volume: a /media/<user>/<label> entry, and the plugin's own reason is kept after the token") {
        in.volumes = cap("volume|sdb1|/media/alice/USB|sdb|vfat|1000|sysfs", YUZU_RESULT_STATUS_CONSTRAINED,
                         "linux:volumes:enumeration_incomplete");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("volume").size() == 1);
        CHECK(p.rows.at("volume")[0][1] == "[redacted]");
        CHECK(level_of(p, "volume") == "constrained");
        CHECK(reason_of(p, "volume") ==
              "agent:mount_points_redacted;linux:volumes:enumeration_incomplete");
    }
    SECTION("a framing byte inside a root segment cannot hide a personal path") {
        in.volumes = cap(std::string("volume|A|/Us\x1f") + "ers/alice|d1|apfs|1|-\n" +
                         "volume|B|/Vol" + '\0' + "umes/x|d2|apfs|1|-");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        REQUIRE(p.rows.at("volume").size() == 2);
        CHECK(p.rows.at("volume")[0][1] == "[redacted]");
        CHECK(p.rows.at("volume")[1][1] == "[redacted]");
        CHECK(level_of(p, "volume") == "constrained");
    }
    SECTION("only the mount column is redacted: the same text elsewhere in a row is untouched") {
        in.volumes = cap("volume|/Volumes/Label|/|disk1s1|apfs|1000|-");
        const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
        CHECK(p.rows.at("volume")[0][0] == "/Volumes/Label");
        CHECK(level_of(p, "volume") == "ok");
    }
    SECTION("the redaction is deterministic: row order does not change the bytes") {
        in.volumes = cap("volume|A|/Volumes/x|d1|apfs|1|-\nvolume|B|C:/|d2|ntfs|2|-");
        const auto a = device_ci_canonical_blob_v2(sample(), in);
        in.volumes = cap("volume|B|C:/|d2|ntfs|2|-\nvolume|A|/Volumes/x|d1|apfs|1|-");
        CHECK(device_ci_canonical_blob_v2(sample(), in) == a);
    }
}

TEST_CASE("device_ci v2: rows are sorted and capped first-N with the cap disclosed",
          "[sync][device_ci][v2]") {
    auto in = all_ok_inputs();
    // 140 topology rows in reverse order -> the first 96 in lexicographic order are kept.
    std::string rows;
    for (int i = 139; i >= 0; --i)
        rows += wide_rows("topology", 5, 1, 3, i);
    in.topology = cap(rows);
    auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    REQUIRE(p.rows.at("topology").size() == 96);
    CHECK(p.rows.at("topology").front()[0] == "0000");
    CHECK(p.rows.at("topology").back()[0] == "0095");
    CHECK(p.status.at("topology") == Rec{"constrained", "agent_cap:96/140"});

    // The two smallest caps: 8 fc_hba rows and 6 iscsi rows.
    in.fc_hba = cap(wide_rows("fc_hba", 5, 9, 3));
    in.iscsi = cap(wide_rows("iscsi", 4, 7, 3));
    p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    CHECK(p.rows.at("fc_hba").size() == 8);
    CHECK(p.status.at("fc_hba") == Rec{"constrained", "agent_cap:8/9"});
    CHECK(p.rows.at("iscsi").size() == 6);
    CHECK(p.status.at("iscsi") == Rec{"constrained", "agent_cap:6/7"});

    // A non-empty base reason gets the token appended after ';'.
    in.topology = cap(rows, YUZU_RESULT_STATUS_CONSTRAINED, "linux:partial");
    p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    CHECK(p.status.at("topology") == Rec{"constrained", "linux:partial;agent_cap:96/140"});
}

TEST_CASE("device_ci v2: the redaction token survives a maximal plugin reason and a cap",
          "[sync][device_ci][v2][mounts]") {
    auto in = all_ok_inputs();
    // 131 rows, one with a personal mount (it sorts last, so the cap drops it: the section is still
    // constrained because redaction is decided before the cap), and a reason past the clamp.
    in.volumes = cap("volume|zz|/Volumes/x|d|apfs|1|-\n" + wide_rows("volume", 6, 130, 3),
                     YUZU_RESULT_STATUS_CONSTRAINED, std::string(1100, 'p'));
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    const auto& reason = p.status.at("volume")[1];
    CHECK(level_of(p, "volume") == "constrained");
    CHECK(reason.size() <= 1024);
    CHECK(reason.starts_with("agent:mount_points_redacted;"));
    CHECK(reason.ends_with(";agent_cap:128/131"));
}

TEST_CASE("device_ci v2: the cap token always fits the reason field", "[sync][device_ci][v2]") {
    auto in = all_ok_inputs();
    in.volumes = cap(wide_rows("volume", 6, 130, 3), YUZU_RESULT_STATUS_CONSTRAINED,
                     std::string(1100, 'p'));
    const auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    const auto& reason = p.status.at("volume")[1];
    CHECK(reason.size() <= 1024);
    CHECK(reason.ends_with(";agent_cap:128/130"));
    CHECK(reason.starts_with(std::string(100, 'p')));
}

TEST_CASE("device_ci v2: the ceiling trim removes whole kinds in order and discloses it",
          "[sync][device_ci][v2]") {
    // Every kind at (or just over) its cap with wide rows -> far over 100 KiB untrimmed.
    const auto fill = [](int width) {
        auto in = all_ok_inputs();
        in.processors = cap(wide_rows("cpu", 7, 32, width));
        in.memory = cap(wide_rows("dimm", 7, 64, width));
        in.disks = cap(wide_rows("disk", 5, 128, width));
        in.swap = cap(wide_rows("swap", 4, 16, width));
        in.volumes = cap(wide_rows("volume", 6, 128, width));
        in.partitions = cap(wide_rows("partition", 6, 192, width));
        in.topology = cap(wide_rows("topology", 5, 106, width));
        in.fc_hba = cap(wide_rows("fc_hba", 5, 8, width));
        in.iscsi = cap(wide_rows("iscsi", 4, 6, width));
        return in;
    };
    const std::map<std::string, std::size_t> caps = {{"topology", 96}, {"partition", 192},
                                                     {"volume", 128},   {"dimm", 64},
                                                     {"disk", 128},     {"cpu", 32},
                                                     {"swap", 16},      {"fc_hba", 8},
                                                     {"iscsi", 6}};
    const auto small = parse_blob(device_ci_canonical_blob_v2(sample(), all_ok_inputs()));
    // The survivors of any trim are the FIRST N rows in wire order (a tail pop, never a head
    // erase): wide_rows() numbers its rows from 0000, so N survivors are 0000..N-1.
    const auto expect_first_n = [](const Parsed& parsed, const char* kind) {
        const auto& rows = parsed.rows.at(kind);
        char last[16];
        std::snprintf(last, sizeof last, "%04zu", rows.size() - 1);
        CHECK(rows.front()[0] == "0000");
        CHECK(rows.back()[0] == last);
    };

    for (const int width : {120, 400}) {
        CAPTURE(width);
        const auto blob = device_ci_canonical_blob_v2(sample(), fill(width));
        REQUIRE(blob.size() <= yuzu::agent::kDeviceCiMaxBlobBytes);
        const auto p = parse_blob(blob);

        // Order: kinds before the first one still holding rows are exhausted (and disclosed), the
        // boundary kind may be partial, and every kind after it still holds all its capped rows.
        bool boundary = false;
        bool any_trimmed = false;
        for (const char* kind : kCiV2TrimOrder) {
            CAPTURE(kind);
            const std::size_t kept = p.rows.count(kind) ? p.rows.at(kind).size() : 0;
            if (kept > 0)
                expect_first_n(p, kind);
            if (boundary) {
                CHECK(kept == caps.at(kind));
                continue;
            }
            if (kept > 0)
                boundary = true;
            if (kept < caps.at(kind)) {
                any_trimmed = true;
                CHECK(level_of(p, kind) == "constrained");
                // Exactly one token, carrying the final kept count.
                const auto& reason = reason_of(p, kind);
                CHECK(count_of(reason, "agent_cap:") == 1);
                CHECK(reason.find("agent_cap:" + std::to_string(kept) + "/") != std::string::npos);
            }
        }
        CHECK(any_trimmed);
        // Swap is last in the order and these inputs never need it.
        CHECK(p.rows.at("swap").size() == 16);
        CHECK(p.status.at("swap") == Rec{"ok", ""});
        // Scalar record and every status record survive unchanged.
        CHECK(p.scalar == small.scalar);
        CHECK(p.status.size() == std::size(kCiV2Sections));
    }

    // Width 400: every kind ahead of disk in the order is exhausted, disk is the boundary.
    const auto wide = parse_blob(device_ci_canonical_blob_v2(sample(), fill(400)));
    for (const char* kind : {"topology", "partition", "volume", "iscsi", "fc_hba", "dimm"})
        CHECK(wide.rows.count(kind) == 0);
    CHECK(wide.status.at("topology") == Rec{"constrained", "agent_cap:0/106"});
    REQUIRE(wide.rows.count("disk") == 1);
    CHECK(wide.rows.at("disk").size() < 128);
    expect_first_n(wide, "disk");
    CHECK(wide.rows.at("cpu").size() == 32);

    // With no disks at all the trim runs on into cpu; swap (last in the order) is still whole.
    auto no_disk = fill(450);
    no_disk.disks = cap("");
    const auto deep = parse_blob(device_ci_canonical_blob_v2(sample(), no_disk));
    CHECK(deep.rows.count("dimm") == 0);
    REQUIRE(deep.rows.count("cpu") == 1);
    CHECK(deep.rows.at("cpu").size() < 32);
    expect_first_n(deep, "cpu");
    CHECK(count_of(reason_of(deep, "cpu"), "agent_cap:") == 1);
    CHECK(deep.rows.at("swap").size() == 16);
}

TEST_CASE("device_ci v2 is deterministic in the plugin's row order", "[sync][device_ci][v2]") {
    const auto reversed = [](const std::string& rows) {
        std::vector<std::string> lines;
        std::size_t pos = 0;
        while (pos < rows.size()) {
            const std::size_t e = rows.find('\n', pos);
            lines.push_back(rows.substr(pos, e - pos));
            pos = e + 1;
        }
        std::string out;
        for (auto it = lines.rbegin(); it != lines.rend(); ++it)
            out += *it + "\n";
        return out;
    };
    auto a = all_ok_inputs();
    a.topology = cap(wide_rows("topology", 5, 140, 3));
    a.disks = cap(wide_rows("disk", 5, 10, 3));
    auto b = a;
    b.topology.captured = reversed(a.topology.captured);
    b.disks.captured = reversed(a.disks.captured);
    CHECK(device_ci_canonical_blob_v2(sample(), a) == device_ci_canonical_blob_v2(sample(), b));
}

// ── collect() through fake plugin descriptors ───────────────────────────────

namespace {
// Scripted output / rc / typed result per action, one slot per plugin:
// 0 hardware, 1 device_identity, 2 os_info, 3 network_config, 4 disk_actions, 5 san_inventory,
// 6 mgmt_posture, 7 virtualization, 8 bitlocker.
struct CiFake {
    std::map<std::string, std::string> out;
    std::map<std::string, int> rc;
    std::map<std::string, std::pair<YuzuResultStatus, std::string>> typed;
    std::set<std::string> partial; // typed actions that declare PARTIAL completeness
};
CiFake g_ci[9];
std::vector<std::string> g_dispatched;

template <int I>
int ci_fake_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam* /*params*/,
                    std::size_t /*param_count*/) {
    g_dispatched.emplace_back(action);
    if (auto it = g_ci[I].out.find(action); it != g_ci[I].out.end())
        yuzu_ctx_write_output(ctx, it->second.c_str());
    if (auto t = g_ci[I].typed.find(action); t != g_ci[I].typed.end())
        yuzu_ctx_set_result_status(ctx, t->second.first,
                                   g_ci[I].partial.contains(action)
                                       ? YUZU_RESULT_COMPLETENESS_PARTIAL
                                       : YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                   t->second.second.c_str());
    auto rc = g_ci[I].rc.find(action);
    return rc == g_ci[I].rc.end() ? 0 : rc->second;
}

const char* const kCiHwActions[] = {"manufacturer", "model",     "system",    "bios",
                                    "processors",   "memory",    "disks",     "chassis",
                                    "baseboard",    "swap",      "machine_id", nullptr};
const char* const kCiIdActions[] = {"device_name", "domain", "ou", "site", nullptr};
const char* const kCiOsActions[] = {"os_name",   "os_version",         "os_build",
                                    "os_arch",   "os_display_version", "timezone",
                                    "last_boot", "install_date",       nullptr};
const char* const kCiMgmtActions[] = {"posture", nullptr};
const char* const kCiVirtActions[] = {"host", nullptr};
const char* const kCiCryptActions[] = {"state", nullptr};
const char* const kCiNetActions[] = {"adapters", nullptr};
const char* const kCiDiskActions[] = {"volumes", "partitions", "topology", nullptr};
const char* const kCiSanActions[] = {"fc_hba", "iscsi", nullptr};

#define YUZU_CI_FAKE_DESC(var, plugin_name, actions, idx)                                      \
    const YuzuPluginDescriptor var = {YUZU_PLUGIN_ABI_VERSION, plugin_name, "1.0.0",          \
                                      "test fake",             actions,     nullptr,           \
                                      nullptr,                 ci_fake_execute<idx>, nullptr}
YUZU_CI_FAKE_DESC(kCiHw, "hardware", kCiHwActions, 0);
YUZU_CI_FAKE_DESC(kCiId, "device_identity", kCiIdActions, 1);
YUZU_CI_FAKE_DESC(kCiOs, "os_info", kCiOsActions, 2);
YUZU_CI_FAKE_DESC(kCiNet, "network_config", kCiNetActions, 3);
YUZU_CI_FAKE_DESC(kCiDisk, "disk_actions", kCiDiskActions, 4);
YUZU_CI_FAKE_DESC(kCiSan, "san_inventory", kCiSanActions, 5);
YUZU_CI_FAKE_DESC(kCiMgmt, "mgmt_posture", kCiMgmtActions, 6);
YUZU_CI_FAKE_DESC(kCiVirt, "virtualization", kCiVirtActions, 7);
YUZU_CI_FAKE_DESC(kCiCrypt, "bitlocker", kCiCryptActions, 8);
#undef YUZU_CI_FAKE_DESC

void reset_ci_fakes() {
    for (auto& f : g_ci) {
        f.out.clear();
        f.rc.clear();
        f.typed.clear();
        f.partial.clear();
    }
    g_dispatched.clear();
    const auto in = all_ok_inputs();
    g_ci[0].out = {{"manufacturer", "manufacturer|Dell Inc."},
                   {"model", "model|Latitude 7420"},
                   {"system", "serial|ABC123\nsystem_uuid|UUID-1"},
                   {"bios", "bios_vendor|Dell Inc.\nbios_version|1.27.0\nbios_date|2024-03-15"},
                   {"processors", in.processors.captured},
                   {"memory", in.memory.captured},
                   {"disks", in.disks.captured},
                   {"chassis", in.chassis.captured},
                   {"baseboard", in.baseboard.captured},
                   {"swap", in.swap.captured},
                   {"machine_id", in.machine_id.captured}};
    g_ci[1].out = {{"device_name", "device_name|WS-001"},
                   {"domain", "domain|corp.example"},
                   {"ou", "ou|OU=Laptops"},
                   {"site", in.site.captured}};
    g_ci[2].out = {{"os_name", "os_name|Windows 11 Pro"},
                   {"os_version", "os_version|10.0.22631"},
                   {"os_build", "os_build|22631"},
                   {"os_arch", "os_arch|x86_64"},
                   {"os_display_version", in.os_display_version.captured},
                   {"timezone", in.timezone.captured},
                   {"last_boot", in.last_boot.captured},
                   {"install_date", in.install_date.captured}};
    g_ci[3].out = {{"adapters", "adapter|eth0|aa:bb:cc:dd:ee:ff|1000|up"}};
    g_ci[4].out = {{"volumes", in.volumes.captured},
                   {"partitions", in.partitions.captured},
                   {"topology", in.topology.captured}};
    g_ci[5].out = {{"fc_hba", in.fc_hba.captured}, {"iscsi", in.iscsi.captured}};
    g_ci[6].out = {{"posture", in.mgmt.captured}};
    g_ci[7].out = {{"host", in.virt.captured}};
    g_ci[8].out = {{"state", in.encryption.captured}};
}

SyncSource
make_ci(const YuzuPluginDescriptor* hw, bool with_disk_actions,
        std::shared_ptr<CollectorWorkers> workers, CollectorRunner runner = {},
        const YuzuPluginDescriptor* disk = &kCiDisk, const YuzuPluginDescriptor* san = &kCiSan,
        std::shared_ptr<CollectorEnabledSet> enabled = std::make_shared<CollectorEnabledSet>(),
        DeviceCiPosturePlugins posture = {&kCiMgmt, &kCiVirt, &kCiCrypt}) {
    return make_device_ci_source(hw, &kCiId, &kCiOs, &kCiNet, with_disk_actions ? disk : nullptr,
                                 san, posture, std::move(workers), std::move(enabled),
                                 std::move(runner));
}

std::optional<std::pair<std::string, std::string>>
collect_ci(bool with_disk_actions = true,
           std::shared_ptr<CollectorWorkers> workers = std::make_shared<CollectorWorkers>(),
           CollectorRunner runner = {}) {
    return make_ci(&kCiHw, with_disk_actions, std::move(workers), std::move(runner)).collect();
}

bool dispatched(const std::string& action) {
    return std::find(g_dispatched.begin(), g_dispatched.end(), action) != g_dispatched.end();
}
} // namespace

TEST_CASE("device_ci collect(): all actions ok yields a v2 blob and its hash",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    CHECK(r->first[0] == '\x02');
    CHECK(r->second == sha256_hex(r->first));
    const auto p = parse_blob(r->first);
    REQUIRE(p.status.size() == std::size(kCiV2Sections));
    for (const auto& [sec, st] : p.status) {
        CAPTURE(sec);
#if defined(__linux__) // the Linux listing names encrypted containers only
        if (sec == "encryption") {
            CHECK(st == Rec{"unavailable", "agent:encryption_summary_not_derivable"});
            continue;
        }
#endif
        CHECK(st == Rec{"ok", ""});
    }
    CHECK(p.scalar[0] == "Dell Inc.");
    CHECK(p.scalar[23] == "CHS-0001"); // chassis serial reached the scalar record
    CHECK(p.rows.at("cpu").size() == 1);
    CHECK(p.rows.at("topology").size() == 1);
}

TEST_CASE("device_ci collect(): the disk_actions sections are dispatched on every OS, in order",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    auto workers = std::make_shared<CollectorWorkers>();
    const auto r = collect_ci(true, workers);
    REQUIRE(r.has_value());
    const auto p = parse_blob(r->first);
    CHECK(p.status.at("volume") == Rec{"ok", ""});
    CHECK(p.rows.at("volume").size() == 1);
    const auto at = [](const char* action) {
        return std::find(g_dispatched.begin(), g_dispatched.end(), action) - g_dispatched.begin();
    };
    CHECK(dispatched("volumes"));
    CHECK(at("volumes") < at("partitions")); // the shared single-flight chain runs in this order
    CHECK(at("partitions") < at("topology"));
    CHECK(workers->outstanding() == 0); // every section worker has returned
}

TEST_CASE("device_ci collect(): a failing section action never aborts the cycle",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    const auto base = parse_blob(collect_ci()->first);

    reset_ci_fakes();
    g_ci[4].rc["topology"] = 1;
    g_ci[4].out["topology"] = "unknown action: topology";
    g_ci[0].typed["chassis"] = {YUZU_RESULT_STATUS_PERMISSION_DENIED, "linux:dmi:denied"};
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    const auto p = parse_blob(r->first);
    CHECK(p.status.at("topology") == Rec{"unavailable", "agent:action_absent"});
    CHECK(p.status.at("chassis") == Rec{"permission_denied", "linux:dmi:denied"});
    CHECK(Rec(p.scalar.begin(), p.scalar.begin() + 22) ==
          Rec(base.scalar.begin(), base.scalar.begin() + 22)); // the 22 base fields unchanged
    for (int i = 22; i <= 25; ++i)
        CHECK(p.scalar[static_cast<std::size_t>(i)].empty());
    for (const char* k : {"baseboard", "machine_id", "cpu", "dimm", "disk", "swap", "volume",
                          "partition", "fc_hba", "iscsi"}) {
        CAPTURE(k);
        CHECK(p.status.at(k) == base.status.at(k));
        if (base.rows.count(k))
            CHECK(p.rows.at(k) == base.rows.at(k));
    }
}

TEST_CASE("device_ci collect(): a required action failing still aborts before any section action",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    g_ci[0].rc["model"] = 1;
    CHECK(!collect_ci().has_value());
    for (const char* a : {"chassis", "baseboard", "swap", "machine_id", "volumes", "partitions",
                          "topology", "fc_hba", "iscsi"})
        CHECK(!dispatched(a));
}

TEST_CASE("required_action_skips_cycle: true only for memory with a bounded cause",
          "[sync][device_ci][v2][collect]") {
    for (const char* cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        CAPTURE(cause);
        CHECK(required_action_skips_cycle("memory",
                                          std::string{"macos:system_profiler_memory:"} + cause));
        CHECK_FALSE(required_action_skips_cycle("disks", std::string{"windows:disks:"} + cause));
    }
    CHECK_FALSE(required_action_skips_cycle("memory", "macos:system_profiler_memory:exit_2"));
    CHECK_FALSE(required_action_skips_cycle("memory", "macos:per_dimm_api:absent"));
    CHECK_FALSE(required_action_skips_cycle("memory", ""));
}

TEST_CASE("device_ci collect(): a memory read that did not complete skips the cycle",
          "[sync][device_ci][v2][collect]") {
    // The sized row, and the unread-size row that carries the same cause.
    for (const char* row : {"dimm|total|32768|unknown|0|-|-|-", "dimm|total|unknown|unknown|0|-|-|-"}) {
        CAPTURE(row);
        reset_ci_fakes();
        g_ci[0].out["memory"] = row;
        g_ci[0].typed["memory"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                   "macos:system_profiler_memory:deadline_exceeded"};
        CHECK_FALSE(collect_ci().has_value());
        REQUIRE_FALSE(g_dispatched.empty());
        CHECK(g_dispatched.back() == "memory"); // nothing after it was dispatched
    }
}

TEST_CASE("device_ci collect(): a memory read that completed and failed is reported",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    g_ci[0].out["memory"] = "dimm|total|32768|unknown|0|-|-|-";
    g_ci[0].typed["memory"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                               "macos:system_profiler_memory:exit_2"};
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    CHECK(parse_blob(r->first).status.at("dimm") ==
          Rec{"constrained", "macos:system_profiler_memory:exit_2"});
}

TEST_CASE("device_ci collect(): disks with a bounded cause keeps its rows and is constrained",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    g_ci[0].typed["disks"] = {YUZU_RESULT_STATUS_CONSTRAINED, "windows:disks:deadline_exceeded"};
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    CHECK(parse_blob(r->first).status.at("disk") ==
          Rec{"constrained", "windows:disks:deadline_exceeded"});
}

TEST_CASE("device_ci collect(): the existing actions' typed metadata reaches the writer",
          "[sync][device_ci][v2][collect]") {
    // One row of each of the three pre-existing section actions, each with its own provenance.
    struct Existing {
        const char* action;
        const char* section;
        const char* provenance;
    };
    constexpr Existing kExisting[] = {{"processors", "cpu", "windows:wmi_partial"},
                                      {"memory", "dimm", "linux:meminfo_only"},
                                      {"disks", "disk", "macos:iokit_partial"}};
    const auto& e = kExisting[GENERATE(0, 1, 2)];
    CAPTURE(e.action);
    reset_ci_fakes();
    g_ci[0].typed[e.action] = {YUZU_RESULT_STATUS_CONSTRAINED, e.provenance};
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    const auto p = parse_blob(r->first);
    CHECK(p.status.at(e.section) == Rec{"constrained", e.provenance});
    CHECK(p.rows.at(e.section).size() == 1); // a CONSTRAINED capture is still projected
    for (const auto& k : kExisting) { // the other two stay ok, with no provenance bleed
        if (std::string(k.section) != e.section)
            CHECK(p.status.at(k.section) == Rec{"ok", ""});
    }
}

TEST_CASE("device_ci collect(): an UNAVAILABLE section action puts no rows on the wire",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    // The capture still carries a well-formed swap row; the typed UNAVAILABLE result outranks it.
    REQUIRE(g_ci[0].out.at("swap").starts_with("swap|"));
    g_ci[0].typed["swap"] = {YUZU_RESULT_STATUS_UNAVAILABLE, "linux:swap_unreadable"};
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    const auto p = parse_blob(r->first);
    CHECK(p.status.at("swap") == Rec{"unavailable", "linux:swap_unreadable"});
    CHECK(p.rows.count("swap") == 0);
    CHECK(p.status.at("cpu") == Rec{"ok", ""}); // the other sections are unaffected
}

TEST_CASE("device_ci collect(): a null disk_actions descriptor reports plugin_not_loaded",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    const auto r = collect_ci(/*with_disk_actions=*/false);
    REQUIRE(r.has_value());
    const auto p = parse_blob(r->first);
    for (const char* k : {"volume", "partition", "topology"})
        CHECK(p.status.at(k) == Rec{"unavailable", "agent:plugin_not_loaded"});
    CHECK(p.status.at("cpu") == Rec{"ok", ""});
    for (const char* a : {"volumes", "partitions", "topology"})
        CHECK(!dispatched(a));
}

TEST_CASE("device_ci collect(): the san_inventory sections run after disk_actions and neither a "
          "planned answer nor a null descriptor skips the cycle",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    const auto base = collect_ci();
    REQUIRE(base.has_value());
    const auto at = [](const char* action) {
        return std::find(g_dispatched.begin(), g_dispatched.end(), action) - g_dispatched.begin();
    };
    CHECK(dispatched("iscsi"));
    CHECK(at("topology") < at("fc_hba"));
    CHECK(at("fc_hba") < at("iscsi"));
    CHECK(parse_blob(base->first).rows.at("fc_hba").size() == 1);

    reset_ci_fakes();
    const std::string token{yuzu::shared::kPlannedToken};
    for (const char* a : {"fc_hba", "iscsi"}) {
        g_ci[5].out[a] = yuzu::shared::format_planned_status_row(a);
        g_ci[5].typed[a] = {YUZU_RESULT_STATUS_UNAVAILABLE, token};
    }
    const auto planned = collect_ci();
    REQUIRE(planned.has_value());
    auto p = parse_blob(planned->first);
    CHECK(p.status.at("fc_hba") == Rec{"unavailable", token});
    CHECK(p.status.at("iscsi") == Rec{"unavailable", token});

    reset_ci_fakes();
    const auto none = make_ci(&kCiHw, true, std::make_shared<CollectorWorkers>(), {}, &kCiDisk,
                              nullptr)
                          .collect();
    REQUIRE(none.has_value());
    p = parse_blob(none->first);
    CHECK(p.status.at("fc_hba") == Rec{"unavailable", "agent:plugin_not_loaded"});
    CHECK(p.status.at("iscsi") == Rec{"unavailable", "agent:plugin_not_loaded"});
    CHECK_FALSE(dispatched("fc_hba"));
    CHECK_FALSE(dispatched("iscsi"));
}

TEST_CASE("device_ci collect(): an unanswered san_inventory section skips the cycle",
          "[sync][device_ci][v2][collect][workers]") {
    // Calls 1 to 7 are chassis .. topology; 8 is fc_hba and 9 is iscsi.
    for (const int unanswered : {8, 9}) {
        CAPTURE(unanswered);
        reset_ci_fakes();
        int calls = 0;
        const CollectorRunner runner =
            [&](std::chrono::milliseconds,
                std::function<yuzu::agent::LocalDispatcher::Result()> fn) -> CollectorCallResult {
            if (++calls == unanswered)
                return {std::nullopt, yuzu::shared::BoundedCallStatus::TimedOut};
            return {fn(), yuzu::shared::BoundedCallStatus::Completed};
        };
        CHECK_FALSE(collect_ci(true, std::make_shared<CollectorWorkers>(), runner).has_value());
        CHECK(calls == unanswered);
        CHECK(dispatched("topology"));
        CHECK(dispatched("fc_hba") == (unanswered == 9));
        CHECK_FALSE(dispatched("iscsi"));
    }
}

TEST_CASE("device_ci collect(): a posture plugin the fleet settings switch off is not dispatched",
          "[sync][device_ci][v2][collect]") {
    for (const auto& [plugin, action] :
         {std::pair{"mgmt_posture", "posture"}, std::pair{"virtualization", "host"},
          std::pair{"bitlocker", "state"}}) {
        CAPTURE(plugin);
        reset_ci_fakes();
        auto enabled = std::make_shared<CollectorEnabledSet>();
        enabled->set({{plugin, false}});
        const auto r = make_ci(&kCiHw, true, std::make_shared<CollectorWorkers>(), {}, &kCiDisk,
                               &kCiSan, enabled)
                           .collect();
        REQUIRE(r.has_value());
        CHECK_FALSE(dispatched(action));
        const auto p = parse_blob(r->first);
        const char* section = std::string_view(action) == "state"     ? "encryption"
                              : std::string_view(action) == "posture" ? "mgmt"
                                                                      : "virt";
        CHECK(p.status.at(section) == Rec{"disabled", "switched_off"});
    }
}

TEST_CASE("device_ci collect(): a plugin's own tool deadline skips the cycle",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    g_ci[2].rc["timezone"] = 1; // an earlier failure does not hide a later deadline
    g_ci[8].typed["state"] = {YUZU_RESULT_STATUS_CONSTRAINED, "subprocess_runner:deadline"};
    CHECK_FALSE(collect_ci().has_value());
    CHECK(dispatched("state"));
    CHECK_FALSE(dispatched("posture")); // the cycle ended there

    reset_ci_fakes(); // the Windows bitlocker query at its WMI deadline: a bounded cause
    g_ci[8].typed["state"] = {YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:deadline_exceeded"};
    CHECK_FALSE(collect_ci().has_value());
    CHECK(dispatched("state"));
    CHECK_FALSE(dispatched("posture"));
}

TEST_CASE("device_ci collect(): a truncated volume listing gives no encryption summary",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    g_ci[8].out["state"] = "status|state|constrained|bitlocker:volume_enumeration_truncated\n"
                           "encryption|C:|encrypted|xts_aes_128";
    g_ci[8].typed["state"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                              "bitlocker:volume_enumeration_truncated"};
    g_ci[8].partial.insert("state");
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    const auto p = parse_blob(r->first);
    CHECK(p.scalar.at(38).empty());
#if defined(__linux__)
    CHECK(p.status.at("encryption") == Rec{"unavailable",
                                           "agent:encryption_summary_not_derivable;"
                                           "bitlocker:volume_enumeration_truncated"});
#else
    CHECK(p.status.at("encryption") ==
          Rec{"constrained", "agent:encryption_unknown;bitlocker:volume_enumeration_truncated"});
#endif
}

TEST_CASE("device_ci collect(): a failed OS or posture read blanks its values and sends the record",
          "[sync][device_ci][v2][collect]") {
    struct Read {
        int slot; // g_ci slot of the plugin
        const char* action;
        const char* section;
        std::size_t first, n; // its scalar positions
    };
    const Read reads[] = {
        {2, "os_display_version", "os_display_version", 33, 1},
        {2, "timezone", "timezone", 34, 1},
        {2, "last_boot", "last_boot", 35, 1},
        {2, "install_date", "install_date", 36, 1},
        {1, "site", "site", 37, 1},
        {8, "state", "encryption", 38, 1},
        {6, "posture", "mgmt", 39, 2},
        {7, "host", "virt", 41, 2},
    };
    for (const auto& r : reads) {
        for (const bool failed_rc : {true, false}) {
            CAPTURE(r.action, failed_rc);
            reset_ci_fakes();
            if (failed_rc)
                g_ci[r.slot].rc[r.action] = 1;
            else
                g_ci[r.slot].typed[r.action] = {YUZU_RESULT_STATUS_UNAVAILABLE, "linux:planned"};
            const auto got = collect_ci();
            REQUIRE(got.has_value());
            const auto p = parse_blob(got->first);
            CHECK(p.status.at(r.section) ==
                  Rec{"unavailable", failed_rc ? "agent:rc=1" : "linux:planned"});
            REQUIRE(p.scalar.size() == 43);
            for (std::size_t i = r.first; i < r.first + r.n; ++i)
                CHECK(p.scalar[i].empty());
            CHECK(p.scalar[0] == "Dell Inc."); // the rest of the record is there
        }
    }
}

TEST_CASE("device_ci collect(): a posture plugin that is not loaded sends the record",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    const auto got = make_ci(&kCiHw, true, std::make_shared<CollectorWorkers>(), {}, &kCiDisk,
                             &kCiSan, std::make_shared<CollectorEnabledSet>(), {})
                         .collect();
    REQUIRE(got.has_value());
    const auto p = parse_blob(got->first);
    for (const char* k : {"encryption", "mgmt", "virt"}) {
        CAPTURE(k);
        CHECK(p.status.at(k) == Rec{"unavailable", "agent:plugin_not_loaded"});
    }
    REQUIRE(p.scalar.size() == 43);
    for (std::size_t i = 38; i < 43; ++i)
        CHECK(p.scalar[i].empty());
}

TEST_CASE("device_ci blob ceiling is the literal 100 KiB, equal to the server's",
          "[sync][device_ci][v2]") {
    // The agent and the server share no header, so each side pins its own constant to the SAME
    // literal (the server twin is in tests/unit/server/test_device_inventory_store.cpp). A
    // one-sided change fails one of the two; the server accepts everything the agent can send.
    CHECK(yuzu::agent::kDeviceCiMaxBlobBytes == 102400u);
}

TEST_CASE("device_ci canonical hash matches the cross-pin", "[sync][device_ci][hash]") {
    CHECK(sha256_hex(device_ci_canonical_blob(sample())) == kCrossPinHash);
}

TEST_CASE("device_ci dirty-input canonical hash matches the cross-pin",
          "[sync][device_ci][hash]") {
    CHECK(sha256_hex(device_ci_canonical_blob(dirty())) == kDirtyCrossPinHash);
}

// Fixtures are the plugin formatters' row shapes (fact_row, site_answer, posture_row,
// format_host_row, the bitlocker rows) plus malformed rows, such as `mdm_enrolled|yes` and
// `status|site|constrained|x`, that are negative cases.
TEST_CASE("device_ci value rules: fact rows", "[sync][device_ci][values]") {
    using yuzu::agent::ci_epoch_value;
    using yuzu::agent::ci_fact_value;
    CHECK(ci_fact_value("os_display_version|23H2", "os_display_version") == "23H2");
    CHECK(ci_fact_value("timezone|GMT Standard Time", "timezone") == "GMT Standard Time");
    CHECK(ci_fact_value("timezone|-", "timezone").empty());
    CHECK(ci_fact_value("site|N/A", "site").empty());
    CHECK(ci_fact_value("site|-", "site").empty());
    CHECK(ci_fact_value("site|HQ\\|North", "site") == "HQ|North");
    CHECK(ci_fact_value("status|site|constrained|x", "site").empty());
    CHECK(ci_fact_value("", "site").empty());
    CHECK(ci_epoch_value("install_date_epoch|1650000001", "install_date_epoch", 1) == "1650000001");
    // One second apart, inside one minute: the same text.
    CHECK(ci_epoch_value("last_boot_epoch|1700000041", "last_boot_epoch", 60) == "1700000040");
    CHECK(ci_epoch_value("last_boot_epoch|1700000042", "last_boot_epoch", 60) == "1700000040");
    for (const char* bad :
         {"last_boot_epoch|-", "last_boot_epoch|-60", "last_boot_epoch|17e8",
          "last_boot_epoch|1700000040s", "last_boot_epoch|99999999999999999999"}) {
        CAPTURE(bad);
        CHECK(ci_epoch_value(bad, "last_boot_epoch", 60).empty());
    }
}

TEST_CASE("device_ci value rules: MDM and virtualization rows", "[sync][device_ci][values]") {
    using yuzu::agent::ci_mdm_enrolled;
    using yuzu::agent::ci_vm_facts;
    const std::string mdm = "status|posture|supported|-\nplane|-\nmdm_enrolled|true\n"
                            "mdm_provider|mdm.example.com\ntenant_id|-";
    CHECK(ci_mdm_enrolled(mdm) == "true");
    CHECK(yuzu::agent::ci_fact_value(mdm, "mdm_provider") == "mdm.example.com");
    CHECK(ci_mdm_enrolled("mdm_enrolled|false") == "false");
    CHECK(ci_mdm_enrolled("mdm_enrolled|-").empty());
    CHECK(ci_mdm_enrolled("mdm_enrolled|yes").empty());

    const auto guest = ci_vm_facts("host|yes|guest|vmware|VMware7,1|smbios|high");
    CHECK(guest.vm_flag == "yes");
    CHECK(guest.hypervisor == "vmware");
    const auto root = ci_vm_facts("host|no|host_with_hypervisor|hyperv|Latitude|cpuid|high");
    CHECK(root.vm_flag == "no");
    CHECK(root.hypervisor == "hyperv");
    const auto metal = ci_vm_facts("host|no|bare_metal|Dell Inc.|Latitude|cpuid|high");
    CHECK(metal.vm_flag == "no");
    CHECK(metal.hypervisor.empty()); // that cell is the manufacturer here
    const auto unknown = ci_vm_facts("host|unknown|unknown|Dell Inc.|-|x|low");
    CHECK(unknown.vm_flag.empty());
    CHECK(unknown.hypervisor.empty());
    CHECK(ci_vm_facts("").vm_flag.empty());
}

TEST_CASE("device_ci value rules: encryption summary", "[sync][device_ci][values]") {
    const auto row = [](const char* state) {
        return std::string("encryption|C:|") + state + "|-\n";
    };
    const std::string head = "status|state|supported|-\n";
    const std::string on = row("encrypted");
    const std::string off = row("not_encrypted");
    const std::string unknown = "agent:encryption_unknown";
    const std::string underivable = "agent:encryption_summary_not_derivable";
    struct Case {
        std::string captured;
        bool partial;
        bool containers_only;
        std::string summary;
        std::string reason;
    };
    const Case cases[] = {
        {head + on + on, false, false, "full", ""},
        {head + off + off, false, false, "none", ""},
        {head + row("suspended"), false, false, "none", ""},
        {head + on + off, false, false, "partial", ""},
        {head + on + row("unknown"), false, false, "", unknown},
        {head + on + row("encrypting"), false, false, "", unknown},
        {head + off + row("decrypting"), false, false, "", unknown},
        {head + on, true, false, "", unknown}, // a partial answer is not the whole machine
        {head, false, false, "", unknown},     // a supported answer with no volume
        {head + on, false, true, "", underivable},
        {head, false, true, "", underivable},
        {"error|permission_denied: administrator privilege required", false, false, "", unknown},
        {"", false, false, "", unknown},
    };
    for (const auto& c : cases) {
        CAPTURE(c.captured, c.partial, c.containers_only);
        const auto got =
            yuzu::agent::ci_encryption_summary(c.captured, c.partial, c.containers_only);
        CHECK(got.summary == c.summary);
        CHECK(got.reason == c.reason);
    }
}

TEST_CASE("device_ci value rules: a failed FileVault read gives no encryption summary",
          "[sync][device_ci][values]") {
    using yuzu::agent::SubprocessResult;
    using yuzu::agent::TerminationReason;
    const std::string apfs = "+-- Container disk3 00000000-0000-0000-0000-000000000003\n"
                             "    +-> Volume disk3s1 00000000-0000-0000-0000-000000000000\n"
                             "    |   APFS Volume Disk (Role):   disk3s1 (Data)\n"
                             "    |   FileVault:                 Yes (Unlocked)\n";
    const auto ran = [](std::string output, TerminationReason reason, int rc, bool truncated) {
        SubprocessResult r;
        r.tool_ran = true;
        r.output = std::move(output);
        r.termination_reason = reason;
        r.exit_code = rc;
        r.output_truncated = truncated;
        return r;
    };
    const auto summary = [](const SubprocessResult& fdesetup, const SubprocessResult& diskutil) {
        int calls = 0;
        const auto leg = yuzu::bitlocker::macos::run_state_leg(
            [&](const std::vector<std::string>&) { return calls++ == 0 ? fdesetup : diskutil; });
        std::string answer;
        for (const auto& row : leg.rows)
            answer += row + "\n";
        // The plugin marks an answer with any constraint PARTIAL.
        return yuzu::agent::ci_encryption_summary(answer, leg.constraint.any_failure(), false);
    };
    const auto exited = TerminationReason::exited;
    const auto on = ran("FileVault is On.\n", exited, 0, false);
    const auto volumes = ran(apfs, exited, 0, false);
    CHECK(summary(on, volumes).summary == "full");
    CHECK(summary(on, volumes).reason.empty());

    for (const auto& bad : {ran(on.output, TerminationReason::signaled, 0, false),
                            ran(on.output, exited, 1, false), ran(on.output, exited, 0, true)}) {
        CAPTURE(bad.exit_code, bad.output_truncated);
        CHECK(summary(bad, volumes).summary.empty());
        CHECK(summary(bad, volumes).reason == "agent:encryption_unknown");
    }
    for (const auto& bad : {ran(apfs, TerminationReason::signaled, 0, false),
                            ran(apfs, exited, 1, false), ran(apfs, exited, 0, true)}) {
        CAPTURE(bad.exit_code, bad.output_truncated);
        CHECK(summary(on, bad).summary.empty());
        CHECK(summary(on, bad).reason == "agent:encryption_unknown");
    }
}

TEST_CASE("device_ci v2: an encryption answer with no summary says so on its section",
          "[sync][device_ci][v2][values]") {
    auto in = all_ok_inputs();
    in.encryption = cap("status|state|supported|-\nencryption|C:|unknown|-");
    auto p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    CHECK(p.status.at("encryption") == Rec{"constrained", "agent:encryption_unknown"});
    CHECK(p.scalar.at(38).empty());

    in.encryption = cap("status|state|supported|-\nencryption|sda3|encrypted|-");
    in.encryption_containers_only = true;
    p = parse_blob(device_ci_canonical_blob_v2(sample(), in));
    CHECK(p.status.at("encryption") ==
          Rec{"unavailable", "agent:encryption_summary_not_derivable"});
}

TEST_CASE("core_identity_unavailable: AND of manufacturer+model unknown", "[sync][device_ci]") {
    CiRecord r = sample();
    CHECK(!core_identity_unavailable(r)); // both real
    r.serial = "unknown";
    r.system_uuid = "unknown";
    CHECK(!core_identity_unavailable(r)); // a serial-less VM (real mfr/model) is NOT skipped
    r.manufacturer = "unknown";
    CHECK(!core_identity_unavailable(r)); // only one of mfr/model unknown → not skipped (AND)
    r.model = "unknown";
    CHECK(core_identity_unavailable(r)); // both unknown → WMI/DMI wholesale down → skip
}

TEST_CASE("build_device_ci_record tolerates appended cpu/dimm columns", "[sync][device_ci]") {
    // The hardware plugin appends `socket_designation|stepping` to cpu rows and
    // `manufacturer|part_number|serial` to dimm rows (always `-` until a leg reads them).
    // The device-CI parse reads cpu rows positionally (>= 5 fields) and dimm rows (>= 3):
    // pinned here so a stricter width check fails in this suite, not in the fleet.
    using yuzu::agent::build_device_ci_record;
    using yuzu::agent::CiPluginOutputs;
    CiPluginOutputs o;
    o.processors = "cpu|0|Intel i7|4|8|2800|-|-\ncpu|1|Intel i7|4|8|2800|-|-";
    o.memory = "dimm|DIMM0|8192|DDR4|3200|-|-|-\ndimm|DIMM1|8192|DDR4|3200|-|-|-";

    auto r = build_device_ci_record(o);
    CHECK(r.cpu_model == "Intel i7");
    CHECK(r.cpu_cores == "8");
    CHECK(r.cpu_threads == "16");
    CHECK(r.ram_bytes == std::to_string(16384LL * 1024 * 1024));
}

TEST_CASE("build_device_ci_record keeps the raw pipe split of the frozen v1 positions",
          "[sync][device_ci][pipe]") {
    // The v2 projections split on an UNESCAPED pipe, and so do the v1 cpu, dimm and adapter
    // aggregations (#7040, #8152). The disk position deliberately does not, because its bytes (and so the hash
    // of every fielded device) are frozen. A disk model holding an escaped pipe is therefore still
    // cut at it here. Switching the disk loop to the unescaped split would change disks_summary for
    // such a device and must be a coordinated, versioned change.
    using yuzu::agent::build_device_ci_record;
    using yuzu::agent::CiPluginOutputs;
    CiPluginOutputs o;
    o.disks = "disk|0|Model\\|X|512|SSD|NVMe";
    CHECK(build_device_ci_record(o).disks_summary == "Model\\ X 512");
}

TEST_CASE("build_device_ci_record: a pipe inside a CPU model or DIMM locator shifts no column (#7040)",
          "[sync][device_ci][pipe]") {
    using yuzu::agent::build_device_ci_record;
    using yuzu::agent::CiPluginOutputs;

    SECTION("an escaped pipe in a CPU model keeps cores and threads and unescapes the model") {
        CiPluginOutputs o;
        o.processors = "cpu|0|Foo \\| Bar CPU|4|8|2800|-|-\ncpu|1|Foo \\| Bar CPU|4|8|2800|-|-";
        auto r = build_device_ci_record(o);
        CHECK(r.cpu_model == "Foo | Bar CPU");
        CHECK(r.cpu_cores == "8");   // 4 + 4, not 0
        CHECK(r.cpu_threads == "16"); // 8 + 8, not the core count
    }

    SECTION("an escaped pipe in a DIMM locator keeps its size in the RAM total") {
        CiPluginOutputs o;
        o.memory = "dimm|A \\| B|8192|DDR4|3200|-|-|-\ndimm|DIMM1|8192|DDR4|3200|-|-|-";
        auto r = build_device_ci_record(o);
        CHECK(r.ram_bytes == std::to_string(16384LL * 1024 * 1024)); // not 8192 MB
    }

    SECTION("a model and a locator with no pipe or backslash give the same record as before") {
        // The frozen-seam pin: nothing here contains an escape, so the unescaped split and the
        // raw split see the same tokens and every v1 byte, and so the hash, is unchanged.
        CiPluginOutputs o;
        o.processors = "cpu|0|Intel(R) Core(TM) i7-1185G7 @ 3.00GHz|4|8|3000|-|-";
        o.memory = "dimm|ChannelA-DIMM0|16384|DDR4|3200|-|-|-\ndimm|total|unknown|unknown|0|-|-|-";
        auto r = build_device_ci_record(o);
        CHECK(r.cpu_model == "Intel(R) Core(TM) i7-1185G7 @ 3.00GHz");
        CHECK(r.cpu_cores == "4");
        CHECK(r.cpu_threads == "8");
        CHECK(r.ram_bytes == std::to_string(16384LL * 1024 * 1024));
    }

    SECTION("a literal backslash that is not before a pipe is left alone") {
        CiPluginOutputs o;
        o.processors = "cpu|0|Odd\\Model|2|4|2000|-|-";
        auto r = build_device_ci_record(o);
        CHECK(r.cpu_model == "Odd\\Model");
        CHECK(r.cpu_cores == "2");
    }
}

TEST_CASE("build_device_ci_record: an adapter name holding an escaped pipe shifts no MAC column (#8152)",
          "[sync][device_ci][pipe]") {
    using yuzu::agent::build_device_ci_record;
    using yuzu::agent::CiPluginOutputs;
    CiPluginOutputs o;
    o.adapters = "adapter|Eth \\| 1|aa:bb:cc:dd:ee:01|1000|up|ethernet\nadapter|eth1|aa:bb:cc:dd:ee:02|0|down|ethernet";
    auto r = build_device_ci_record(o);
    CHECK(r.nic_count == "2");
    CHECK(r.primary_mac == "aa:bb:cc:dd:ee:01");
    CHECK(r.macs_summary == "aa:bb:cc:dd:ee:01,aa:bb:cc:dd:ee:02");
    // a six-field row yields the same MAC set as its five-field form
    CiPluginOutputs five;
    five.adapters = "adapter|eth0|aa:bb:cc:dd:ee:01|1000|up\nadapter|eth1|aa:bb:cc:dd:ee:02|0|down";
    CiPluginOutputs six;
    six.adapters = "adapter|eth0|aa:bb:cc:dd:ee:01|1000|up|ethernet\nadapter|eth1|aa:bb:cc:dd:ee:02|0|down|tunnel";
    CHECK(build_device_ci_record(five).macs_summary == build_device_ci_record(six).macs_summary);
}

TEST_CASE("build_device_ci_record: a pipe-free device still hashes to the frozen cross-pin (#7040)",
          "[sync][device_ci][pipe][hash]") {
    // The byte-level frozen-seam proof: plugin rows with no pipe, backslash or newline in the model
    // or locators go through the REAL builder and must reproduce the cross-pin record, blob and
    // hash, exactly. A change to the v1 cpu/dimm aggregation that moves one byte fails here.
    using yuzu::agent::build_device_ci_record;
    using yuzu::agent::CiPluginOutputs;
    CiPluginOutputs o;
    o.manufacturer = "manufacturer|Dell Inc.";
    o.model = "model|Latitude 7420";
    o.system = "serial|ABC123\nsystem_uuid|4C4C4544-0042-1234-5678-AABBCCDDEEFF";
    o.bios = "bios_vendor|Dell Inc.\nbios_version|1.27.0\nbios_date|2024-03-15";
    o.processors = "cpu|0|Intel(R) Core(TM) i7-1185G7|4|8|2800|-|-";
    o.memory = "dimm|ChannelA-DIMM0|8192|DDR4|3200|-|-|-\ndimm|ChannelB-DIMM0|8192|DDR4|3200|-|-|-";
    o.disks = "disk|0|Samsung SSD 980|512|SSD|NVMe";
    o.device_name = "device_name|WS-001";
    o.domain = "domain|corp.example";
    o.ou = "ou|OU=Laptops,DC=corp,DC=example";
    o.os_name = "os_name|Windows 11 Pro";
    o.os_version = "os_version|10.0.22631";
    o.os_build = "os_build|22631";
    o.os_arch = "os_arch|x86_64";
    o.adapters = "adapter|eth0|00:11:22:33:44:55|1000|up\nadapter|eth1|aa:bb:cc:dd:ee:ff|1000|up";
    const auto r = build_device_ci_record(o);
    CHECK(device_ci_canonical_blob(r) == device_ci_canonical_blob(sample()));
    CHECK(sha256_hex(device_ci_canonical_blob(r)) == kCrossPinHash);
}

TEST_CASE("build_device_ci_record parses + aggregates plugin outputs", "[sync][device_ci]") {
    using yuzu::agent::build_device_ci_record;
    using yuzu::agent::CiPluginOutputs;
    CiPluginOutputs o;
    o.manufacturer = "manufacturer|Dell Inc.";
    o.model = "model|Latitude 7420";
    o.system = "serial|ABC123\nsystem_uuid|UUID-1";
    o.bios = "bios_vendor|Dell Inc.\nbios_version|1.27.0\nbios_date|2024-03-15";
    o.processors = "cpu|0|Intel i7|4|8|2800\ncpu|1|Intel i7|4|8|2800"; // two sockets → summed
    o.memory = "dimm|DIMM0|8192|DDR4|3200\ndimm|DIMM1|8192|DDR4|3200"; // 16384 MB → bytes
    o.disks = "disk|0|Samsung SSD|512|SSD|NVMe\n"
              "disk|1|unknown|0|unknown|unknown"; // sentinel row skipped
    o.device_name = "device_name|WS-001";
    o.domain = "domain|corp.example";
    o.ou = "ou|OU=Laptops";
    o.os_name = "os_name|Windows 11 Pro";
    o.os_version = "os_version|10.0.22631";
    o.os_build = "os_build|22631";
    o.os_arch = "os_arch|x86_64";
    o.adapters = "adapter|eth0|aa:bb:cc:dd:ee:ff|1000|up\n"
                 "adapter|eth1|00:11:22:33:44:55|1000|up\n"
                 "adapter|eth2|aa:bb:cc:dd:ee:ff|0|down\n"  // duplicate MAC → deduped
                 "adapter|lo|00:00:00:00:00:00|0|up";       // all-zero MAC → dropped

    auto r = build_device_ci_record(o);
    CHECK(r.manufacturer == "Dell Inc.");
    CHECK(r.serial == "ABC123");
    CHECK(r.system_uuid == "UUID-1");
    CHECK(r.cpu_model == "Intel i7");
    CHECK(r.cpu_cores == "8");                                    // 4 + 4
    CHECK(r.cpu_threads == "16");                                 // 8 + 8
    CHECK(r.ram_bytes == std::to_string(16384LL * 1024 * 1024)); // summed DIMMs → bytes
    CHECK(r.disks_summary == "Samsung SSD 512 SSD");             // sentinel skipped
    CHECK(r.nic_count == "2");                                    // dedup + zero-MAC dropped
    CHECK(r.primary_mac == "00:11:22:33:44:55");                 // sorted first
    CHECK(r.macs_summary == "00:11:22:33:44:55,aa:bb:cc:dd:ee:ff");
    CHECK(r.os_name == "Windows 11 Pro");
    CHECK(r.arch == "x86_64");
    CHECK(!core_identity_unavailable(r)); // real manufacturer + model → not skipped

    SECTION("wholesale identity outage → manufacturer+model 'unknown' → skip predicate fires") {
        CiPluginOutputs down;
        down.manufacturer = "manufacturer|unknown";
        down.model = "model|unknown"; // other actions absent → scalar() yields ""
        auto rr = build_device_ci_record(down);
        CHECK(rr.manufacturer == "unknown");
        CHECK(rr.model == "unknown");
        CHECK(core_identity_unavailable(rr));
    }
}

TEST_CASE("device_ci source idles when a required plugin is missing", "[sync][device_ci]") {
    SECTION("all descriptors null → collect returns nullopt (no partial CI record)") {
        auto src = make_device_ci_source(nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, {},
                                         std::make_shared<CollectorWorkers>(),
                                         std::make_shared<CollectorEnabledSet>());
        CHECK(src.name == "device_ci");
        CHECK(src.interval == std::chrono::hours{24});
        CHECK(!src.collect().has_value());
    }
}

// ── bounded section workers ─────────────────────────────────────────────────

namespace {
using yuzu::shared::BoundedCallStatus;
using Dispatch = yuzu::agent::LocalDispatcher::Result;

// The hung hardware fake: while the hang flag is armed its `chassis` action bumps a counter,
// tells the test the worker is inside the action, blocks until released and returns 0, touching
// nothing else (no g_dispatched, no g_ci). Every other call delegates to ci_fake_execute<0>.
struct CiHang;
std::atomic<bool> g_ci_hang{false};
std::atomic<int> g_ci_hang_entries{0};
CiHang* g_ci_hang_fixture = nullptr;

struct CiHang {
    std::promise<void> entered_p;
    std::promise<void> release_p;
    std::shared_future<void> entered = entered_p.get_future().share();
    std::shared_future<void> release = release_p.get_future().share();
    std::thread worker;
    bool released = false;

    CiHang() {
        g_ci_hang_entries = 0;
        g_ci_hang_fixture = this;
    }
    // Release the parked worker, clear the flag and join: runs on every exit.
    void finish() {
        if (!released) {
            released = true;
            g_ci_hang = false;
            release_p.set_value();
        }
        if (worker.joinable())
            worker.join();
    }
    ~CiHang() {
        finish();
        g_ci_hang_fixture = nullptr;
    }
    CiHang(const CiHang&) = delete;
    CiHang& operator=(const CiHang&) = delete;
};

int ci_hung_hw_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam* params,
                       std::size_t param_count) {
    if (g_ci_hang.load() && std::string_view(action) == "chassis") {
        ++g_ci_hang_entries;
        g_ci_hang_fixture->entered_p.set_value();
        g_ci_hang_fixture->release.wait();
        return 0;
    }
    return ci_fake_execute<0>(ctx, action, params, param_count);
}
const YuzuPluginDescriptor kCiHungHw = {YUZU_PLUGIN_ABI_VERSION, "hardware", "1.0.0", "test fake",
                                        kCiHwActions,            nullptr,    nullptr,
                                        ci_hung_hw_execute,      nullptr};

// The hung disk_actions fake: the same hang, at `volumes`.
int ci_hung_disk_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam* params,
                         std::size_t param_count) {
    if (g_ci_hang.load() && std::string_view(action) == "volumes") {
        ++g_ci_hang_entries;
        g_ci_hang_fixture->entered_p.set_value();
        g_ci_hang_fixture->release.wait();
        return 0;
    }
    return ci_fake_execute<4>(ctx, action, params, param_count);
}
const YuzuPluginDescriptor kCiHungDisk = {YUZU_PLUGIN_ABI_VERSION, "disk_actions", "1.0.0",
                                          "test fake",             kCiDiskActions, nullptr,
                                          nullptr,                 ci_hung_disk_execute, nullptr};

// The injected runner (called only on the test thread). It records every limit. A call the test
// marks (the next one) moves the work onto the fixture's thread and reports TimedOut only after the
// worker is inside the action, so the hang counter and every later busy result are deterministic.
// `reject` answers Rejected without invoking the work. Every other call completes inline.
struct CiRunner {
    CiHang* hang = nullptr;
    bool hang_next = false;
    int hang_after = 0; ///< calls that complete inline before the armed one hangs
    bool reject = false;
    std::vector<std::chrono::milliseconds> limits;

    void arm_hang_next() {
        hang_next = true;
        g_ci_hang = true;
    }
    CollectorRunner runner() {
        return [this](std::chrono::milliseconds limit,
                      std::function<Dispatch()> fn) -> CollectorCallResult {
            limits.push_back(limit);
            if (reject)
                return {std::nullopt, BoundedCallStatus::Rejected};
            if (hang_next && hang_after > 0)
                --hang_after;
            else if (hang_next) {
                hang_next = false;
                hang->worker = std::thread([f = std::move(fn)]() mutable { (void)f(); });
                // A failure bound, not a timing assumption.
                REQUIRE(hang->entered.wait_for(std::chrono::seconds{30}) ==
                        std::future_status::ready);
                return {std::nullopt, BoundedCallStatus::TimedOut};
            }
            return {fn(), BoundedCallStatus::Completed};
        };
    }
};

// The section actions in dispatch order.
constexpr const char* kSectionActions[] = {
    "chassis",    "baseboard", "swap",         "machine_id", "volumes",
    "partitions", "topology",  "fc_hba",       "iscsi",      "os_display_version",
    "timezone",   "last_boot", "install_date", "site",       "state",
    "posture",    "host"};
} // namespace

TEST_CASE("device_ci collect(): the section actions go through the shared bounded call at 60 s",
          "[sync][device_ci][v2][collect][workers]") {
    static_assert(yuzu::agent::kDeviceCiSectionLimit == std::chrono::seconds{60});
    reset_ci_fakes();
    const auto base = collect_ci();
    REQUIRE(base.has_value());
    reset_ci_fakes();
    CiRunner run;
    const auto r = collect_ci(true, std::make_shared<CollectorWorkers>(), run.runner());
    REQUIRE(r.has_value());
    CHECK(run.limits.size() == 17); // the 15 required actions never reach the runner
    for (const auto& l : run.limits)
        CHECK(l == std::chrono::milliseconds{60000});
    CHECK(*r == *base);
}

TEST_CASE("device_ci collect(): a section that times out skips the cycle at once",
          "[sync][device_ci][v2][collect][workers]") {
    reset_ci_fakes();
    CiHang hang;
    CiRunner run;
    run.hang = &hang;
    run.arm_hang_next();
    auto workers = std::make_shared<CollectorWorkers>();
    const auto r = make_ci(&kCiHungHw, true, workers, run.runner()).collect();
    CHECK_FALSE(r.has_value()); // no report, not a report with a blank section
    CHECK(run.limits.size() == 1); // the first section ended the cycle
    CHECK(g_ci_hang_entries.load() == 1);
    CHECK(dispatched("manufacturer")); // the required actions ran before the sections
    for (const char* k : kSectionActions) {
        CAPTURE(k);
        CHECK_FALSE(dispatched(k)); // the hung chassis never completes; no later section is reached
    }
    CHECK(workers->outstanding() == 1);
}

TEST_CASE("device_ci collect(): a rebuilt source shares the parked worker's flag and skips",
          "[sync][device_ci][v2][collect][workers]") {
    reset_ci_fakes();
    CiHang hang;
    CiRunner run;
    run.hang = &hang;
    run.arm_hang_next();
    auto workers = std::make_shared<CollectorWorkers>();
    CHECK_FALSE(make_ci(&kCiHungHw, true, workers, run.runner()).collect().has_value());

    // A reconnect builds a new source over the same agent-lifetime workers.
    CiRunner plain;
    g_dispatched.clear();
    CHECK_FALSE(make_ci(&kCiHungHw, true, workers, plain.runner()).collect().has_value());
    CHECK(plain.limits.empty()); // busy is answered before any worker is started
    CHECK(g_ci_hang_entries.load() == 1);
    CHECK(dispatched("manufacturer")); // the required hardware actions still ran
    CHECK_FALSE(dispatched("chassis"));
}

TEST_CASE("device_ci collect(): the teardown barrier waits for a parked section worker",
          "[sync][device_ci][v2][collect][workers]") {
    reset_ci_fakes();
    const auto base = collect_ci();
    REQUIRE(base.has_value());
    reset_ci_fakes();
    CiHang hang;
    CiRunner run;
    run.hang = &hang;
    run.arm_hang_next();
    auto workers = std::make_shared<CollectorWorkers>();
    CHECK_FALSE(make_ci(&kCiHungHw, true, workers, run.runner()).collect().has_value());

    std::size_t seen = 0;
    // Real-clock grace is the contract under test (as for installed_software); bounded at 60 ms.
    CHECK_FALSE(drain_collector_workers(*workers, std::chrono::milliseconds{60},
                                        [&](std::size_t n) { seen = n; }));
    CHECK(seen == 1);

    hang.finish();
    CHECK(workers->outstanding() == 0);
    CHECK(drain_collector_workers(*workers, std::chrono::milliseconds{60}, {}));
    const auto after = make_ci(&kCiHungHw, true, workers).collect();
    REQUIRE(after.has_value());
    CHECK(*after == *base); // byte-identical to the healthy cycle
}

TEST_CASE("device_ci collect(): a collector timeout at volumes skips the cycle",
          "[sync][device_ci][v2][collect][workers]") {
    reset_ci_fakes();
    CiHang hang;
    CiRunner run;
    run.hang = &hang;
    run.hang_after = 4; // chassis, baseboard, swap and machine_id complete first
    run.arm_hang_next();
    auto workers = std::make_shared<CollectorWorkers>();
    const auto r = make_ci(&kCiHw, true, workers, run.runner(), &kCiHungDisk).collect();
    CHECK_FALSE(r.has_value());
    CHECK(run.limits.size() == 5); // volumes is the fifth section call and ended the cycle
    CHECK(g_ci_hang_entries.load() == 1);
    CHECK(dispatched("machine_id"));
    CHECK_FALSE(dispatched("partitions"));
    CHECK_FALSE(dispatched("topology"));
    CHECK(workers->outstanding() == 1);
}

TEST_CASE("device_ci collect(): a volumes answer carrying a bounded cause skips the cycle",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    const auto base = collect_ci();
    REQUIRE(base.has_value());
    for (const char* cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        CAPTURE(cause);
        reset_ci_fakes();
        g_ci[4].typed["volumes"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                    std::string{"windows:volumes:"} + cause};
        auto source = make_ci(&kCiHw, true, std::make_shared<CollectorWorkers>());
        CHECK_FALSE(source.collect().has_value());
        CHECK(dispatched("volumes"));
        CHECK_FALSE(dispatched("partitions")); // the cycle ended at volumes
        CHECK_FALSE(dispatched("topology"));

        reset_ci_fakes(); // the cause cleared: the SAME source collects the healthy value
        const auto again = source.collect();
        REQUIRE(again.has_value());
        CHECK(*again == *base);
    }
}

TEST_CASE("device_ci collect(): a diskutil deadline skips the cycle, another failure does not",
          "[sync][device_ci][v2][collect]") {
    reset_ci_fakes();
    const auto base = collect_ci();
    REQUIRE(base.has_value());
    for (const auto& [action, token] :
         {std::pair{"partitions", "macos:diskutil_list:deadline_exceeded"},
          std::pair{"topology", "macos:diskutil_apfs_list:deadline_exceeded"}}) {
        CAPTURE(action);
        reset_ci_fakes();
        g_ci[4].typed[action] = {YUZU_RESULT_STATUS_CONSTRAINED, token};
        auto source = make_ci(&kCiHw, true, std::make_shared<CollectorWorkers>());
        CHECK_FALSE(source.collect().has_value());
        CHECK(dispatched(action));
        if (std::string_view{action} == "partitions")
            CHECK_FALSE(dispatched("topology")); // the cycle ended at partitions

        reset_ci_fakes(); // the cause cleared: the SAME source collects the healthy value
        const auto again = source.collect();
        REQUIRE(again.has_value());
        CHECK(*again == *base);
    }

    reset_ci_fakes();
    g_ci[4].typed["partitions"] = {YUZU_RESULT_STATUS_CONSTRAINED,
                                   "macos:diskutil_list:spawn_error"};
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    CHECK(parse_blob(r->first).status.at("partition") ==
          Rec{"constrained", "macos:diskutil_list:spawn_error"});
    CHECK(dispatched("topology")); // the cycle went on
}

TEST_CASE("device_ci collect(): a cut-short read anywhere in the provenance list skips the cycle",
          "[sync][device_ci][v2][collect]") {
    for (const char* list :
         {"windows:mgmt_posture:join_info:deadline_exceeded,windows:mgmt_posture:enrollments:win32_"
          "13",
          "subprocess_runner:deadline,macos:mgmt_posture:profiles:unrecognised"}) {
        CAPTURE(list);
        reset_ci_fakes();
        g_ci[6].typed["posture"] = {YUZU_RESULT_STATUS_CONSTRAINED, list};
        CHECK_FALSE(collect_ci().has_value());
        CHECK(dispatched("posture"));
        CHECK_FALSE(dispatched("host")); // the cycle ended at the posture read
    }
}

TEST_CASE("device_ci collect(): a hardware answer carrying wmi_deadline_exceeded keeps its status",
          "[sync][device_ci][v2][collect]") {
    // The rule reads a ':' before the cause: a typed WMI token that merely ends in one is data.
    reset_ci_fakes();
    g_ci[0].typed["chassis"] = {YUZU_RESULT_STATUS_CONSTRAINED, "wmi_deadline_exceeded"};
    const auto r = collect_ci();
    REQUIRE(r.has_value());
    CHECK(parse_blob(r->first).status.at("chassis") == Rec{"constrained", "wmi_deadline_exceeded"});
    CHECK(dispatched("topology")); // the cycle went on to the last section
}

namespace {
// The composed fake: a disk_actions whose `volumes` action runs the real portable emitter over
// agent-core's read_volumes_for_test with a reader parked on a gate. Every other action delegates
// to ci_fake_execute<4>. A descriptor's execute hook takes no capture, hence the globals.
struct StalledVolumes {
    std::promise<void> gate;
    std::shared_future<void> opened = gate.get_future().share();
    std::promise<void> entered_p;
    std::future<void> entered = entered_p.get_future();
    std::atomic<int> entries{0};
    bool open = false;
};
StalledVolumes* g_stalled = nullptr;

yuzu::agent::win::VolumeFacts stalled_volume_read(const std::string& name) {
    if (g_stalled->entries.fetch_add(1) == 0)
        g_stalled->entered_p.set_value();
    g_stalled->opened.wait();
    yuzu::agent::win::VolumeFacts f;
    f.mount_points = {"C:\\"};
    f.fstype = "NTFS";
    f.extents = {{0, 1000}};
    f.extents_reported = 1;
    (void)name;
    return f;
}

yuzu::agent::win::Volumes one_volume_listing() {
    yuzu::agent::win::Volumes v;
    v.volumes.emplace_back().name = "\\\\?\\Volume{1}\\";
    return v;
}

int ci_stalled_disk_execute(YuzuCommandContext* raw, const char* action, const YuzuParam* params,
                            std::size_t param_count) {
    if (std::string_view(action) != "volumes")
        return ci_fake_execute<4>(raw, action, params, param_count);
    yuzu::CommandContext ctx{raw};
    try {
        yuzu::disk_actions::report_volumes(
            ctx, yuzu::agent::win::read_volumes_for_test(std::chrono::milliseconds{200},
                                                         one_volume_listing, stalled_volume_read));
    } catch (...) {
        yuzu::disk_actions::report_volumes_internal_error(ctx);
    }
    return 0;
}
const YuzuPluginDescriptor kCiStalledDisk = {YUZU_PLUGIN_ABI_VERSION, "disk_actions", "1.0.0",
                                             "test fake", kCiDiskActions, nullptr, nullptr,
                                             ci_stalled_disk_execute, nullptr};
} // namespace

TEST_CASE("device_ci collect(): a stalled volume read skips the cycle, drains, skips again and "
          "collects once released",
          "[sync][device_ci][v2][collect][workers]") {
    static_assert(yuzu::agent::win::kVolumesDeadline < yuzu::agent::kDeviceCiSectionLimit);
    reset_ci_fakes();
    const auto base = collect_ci();
    REQUIRE(base.has_value());
    reset_ci_fakes();

    StalledVolumes stalled;
    g_stalled = &stalled;
    const auto release = [&] {
        if (!stalled.open) {
            stalled.open = true;
            stalled.gate.set_value();
        }
    };
    // Every exit opens the gate and waits for the process-wide volumes slot to answer again, so a
    // failing REQUIRE leaves no parked worker behind for a later case.
    yuzu::test::ScopeExit opener{[&] {
        release();
        (void)yuzu::test::spin_until([] {
            return yuzu::agent::win::read_volumes_for_test(
                       std::chrono::seconds{60}, one_volume_listing,
                       [](const std::string&) { return yuzu::agent::win::VolumeFacts{}; })
                       .status == yuzu::agent::BoundedStatus::Completed;
        });
        g_stalled = nullptr;
    }};

    // The real bounded collector dispatches the section: no injected runner.
    auto workers = std::make_shared<CollectorWorkers>();
    auto src = make_ci(&kCiHw, true, workers, {}, &kCiStalledDisk);

    std::optional<std::pair<std::string, std::string>> first;
    yuzu::test::must_return_within(std::chrono::seconds{10}, "device_ci collect, stalled volume read",
                                   [&] { first = src.collect(); });
    CHECK_FALSE(first.has_value());
    REQUIRE(stalled.entered.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    CHECK_FALSE(dispatched("partitions"));
    CHECK_FALSE(dispatched("topology"));
    // The collector worker answered with the bounded cause; the core worker is still parked.
    CHECK(drain_collector_workers(*workers, std::chrono::milliseconds{5000}, {}));
    CHECK(workers->outstanding() == 0);

    // A second cycle finds the slot abandoned and skips at once; the reader is not entered again.
    std::optional<std::pair<std::string, std::string>> second;
    yuzu::test::must_return_within(std::chrono::seconds{10}, "device_ci collect, abandoned volume slot",
                                   [&] { second = src.collect(); });
    CHECK_FALSE(second.has_value());
    CHECK(stalled.entries.load() == 1);
    CHECK_FALSE(dispatched("partitions"));
    CHECK(drain_collector_workers(*workers, std::chrono::milliseconds{5000}, {}));

    // Released and recovered, the same source collects one volume row and goes on to the rest.
    release();
    REQUIRE(yuzu::test::spin_until([] {
        return yuzu::agent::win::read_volumes_for_test(
                   std::chrono::seconds{60}, one_volume_listing,
                   [](const std::string&) { return yuzu::agent::win::VolumeFacts{}; })
                   .status == yuzu::agent::BoundedStatus::Completed;
    }));
    const auto third = src.collect();
    REQUIRE(third.has_value());
    const auto p = parse_blob(third->first);
    CHECK(p.status.at("volume") == Rec{"ok", ""});
    CHECK(p.rows.at("volume").size() == 1);
    CHECK(dispatched("partitions"));
    CHECK(dispatched("topology"));
}

TEST_CASE("device_ci sync: a hung section sends nothing and leaves the last report untouched",
          "[sync][device_ci][v2][collect][workers]") {
    reset_ci_fakes();
    CiHang hang;
    CiRunner run;
    run.hang = &hang;
    auto workers = std::make_shared<CollectorWorkers>();

    struct Rpc {
        std::string hash;
        std::string blob; // empty when only the hash was sent
    };
    std::vector<Rpc> rpcs;
    std::map<std::string, std::string> kv;
    SyncScheduler sched(
        "agent-1",
        [&](const std::string& k) {
            auto it = kv.find(k);
            return it == kv.end() ? std::string{} : it->second;
        },
        [&](const std::string& k, const std::string& v) { kv[k] = v; },
        [&](const std::vector<std::pair<std::string, std::string>>& hashes,
            const std::vector<std::pair<std::string, std::string>>& blobs)
            -> std::optional<std::vector<std::string>> {
            Rpc rpc;
            for (const auto& [name, h] : hashes)
                if (name == "device_ci")
                    rpc.hash = h;
            for (const auto& [name, b] : blobs)
                if (name == "device_ci")
                    rpc.blob = b;
            rpcs.push_back(std::move(rpc));
            return std::vector<std::string>{}; // acknowledged, nothing needed
        });
    sched.add_source(make_ci(&kCiHungHw, true, workers, run.runner()));

    // A live agent wakes at least every kMaxTickSeconds; a single far tick is a resume from sleep.
    const auto walk = [&](std::int64_t from, std::int64_t to, std::size_t want_rpcs) {
        std::int64_t t = from;
        while (t < to && rpcs.size() < want_rpcs) {
            t = std::min(t + SyncScheduler::kMaxTickSeconds.count(), to);
            sched.tick(t);
        }
        return t;
    };
    constexpr std::int64_t kStart = 1000;
    constexpr std::int64_t kTwoDays = 2 * 86400;
    sched.tick(kStart);
    std::int64_t t = walk(kStart, kStart + kTwoDays, 1);
    REQUIRE(rpcs.size() == 1); // cycle 1, healthy: sent in full
    REQUIRE_FALSE(rpcs[0].blob.empty());
    const std::string h0 = rpcs[0].hash;
    const std::string last_hash_key = SyncScheduler::kv_key("device_ci", "last_hash");
    const std::string last_full_key = SyncScheduler::kv_key("device_ci", "last_full");
    REQUIRE(kv.at(last_hash_key) == h0);
    const std::string last_full = kv.at(last_full_key);

    run.arm_hang_next(); // the chassis worker hangs; the next day's attempt finds it busy
    t = walk(t, t + kTwoDays, 2);
    CHECK(g_ci_hang_entries.load() == 1);
    CHECK(rpcs.size() == 1); // no RPC carried device_ci while the worker was parked
    CHECK(kv.at(last_hash_key) == h0); // the last acknowledged report is untouched
    CHECK(kv.at(last_full_key) == last_full);

    hang.finish(); // the worker returns
    t = walk(t, t + kTwoDays, 2);
    REQUIRE(rpcs.size() == 2); // the first cycle after it is a normal send of the unchanged report
    CHECK(rpcs[1].hash == h0);
    CHECK(rpcs[1].blob.empty());
    CHECK(t - kStart < SyncScheduler::kFullFloor.count()); // the weekly floor sends no blob here
}

TEST_CASE("device_ci collect(): a section whose worker could not start skips the cycle",
          "[sync][device_ci][v2][collect][workers]") {
    reset_ci_fakes();
    const auto base_r = collect_ci();
    REQUIRE(base_r.has_value());
    reset_ci_fakes();
    CiRunner run;
    run.reject = true;
    auto workers = std::make_shared<CollectorWorkers>();
    auto src = make_ci(&kCiHw, true, workers, run.runner());
    CHECK_FALSE(src.collect().has_value());
    CHECK(run.limits.size() == 1); // the first section ended the cycle
    CHECK(dispatched("manufacturer"));
    CHECK(workers->outstanding() == 0); // the ticket died with the never-run closure

    run.reject = false; // the next cycle is not busy
    const auto again = src.collect();
    REQUIRE(again.has_value());
    CHECK(*again == *base_r);
}

TEST_CASE("device_ci collect(): the section flags are shared with installed software's key",
          "[sync][device_ci][v2][collect][workers]") {
    // The plugin key of installed software's hardware.drivers_inventory call, from its table.
    std::string_view drivers_key;
    for (const auto& [plugin, action, limit] : yuzu::agent::installed_software_actions()) {
        static_cast<void>(limit);
        if (action == "drivers_inventory")
            drivers_key = plugin;
    }
    REQUIRE_FALSE(drivers_key.empty());
    // The device_ci hardware sections take their plugin's descriptor name as the key.
    CHECK(drivers_key == std::string_view{kCiHw.name});

    reset_ci_fakes();
    const auto base_r = collect_ci();
    REQUIRE(base_r.has_value());
    reset_ci_fakes();
    auto workers = std::make_shared<CollectorWorkers>();

    SECTION("a worker installed software holds on the hardware key skips the cycle at chassis") {
        auto held = CollectorWorkers::admit(workers, drivers_key);
        REQUIRE(static_cast<bool>(held));
        CHECK_FALSE(collect_ci(true, workers).has_value());
        CHECK(dispatched("manufacturer")); // the required hardware actions ran
        for (const char* k : kSectionActions) {
            CAPTURE(k);
            CHECK_FALSE(dispatched(k));
        }
        held = {};
        const auto after = collect_ci(true, workers);
        REQUIRE(after.has_value());
        CHECK(*after == *base_r); // the flag ended with its ticket
    }

    SECTION("a held disk_actions flag skips the cycle after the four hardware sections") {
        auto held = CollectorWorkers::admit(workers, kCiDisk.name);
        REQUIRE(static_cast<bool>(held));
        CHECK_FALSE(collect_ci(true, workers).has_value());
        for (const char* k : {"chassis", "baseboard", "swap", "machine_id"}) {
            CAPTURE(k);
            CHECK(dispatched(k));
        }
        for (const char* k : {"volumes", "partitions", "topology"}) {
            CAPTURE(k);
            CHECK_FALSE(dispatched(k));
        }
    }

    SECTION("a held san_inventory flag skips the cycle after the disk_actions sections") {
        auto held = CollectorWorkers::admit(workers, kCiSan.name);
        REQUIRE(static_cast<bool>(held));
        CHECK_FALSE(collect_ci(true, workers).has_value());
        CHECK(dispatched("topology"));
        for (const char* k : {"fc_hba", "iscsi"}) {
            CAPTURE(k);
            CHECK_FALSE(dispatched(k));
        }
    }

    SECTION("a held bitlocker flag, the protection source's key, skips the cycle at encryption") {
        auto held = CollectorWorkers::admit(workers, "bitlocker");
        REQUIRE(static_cast<bool>(held));
        CHECK_FALSE(collect_ci(true, workers).has_value());
        CHECK(dispatched("site"));
        CHECK_FALSE(dispatched("state"));
    }

    SECTION("a parked device_ci hardware worker holds the key installed software admits on") {
        CiHang hang;
        CiRunner run;
        run.hang = &hang;
        run.arm_hang_next();
        CHECK_FALSE(make_ci(&kCiHungHw, true, workers, run.runner()).collect().has_value());
        CHECK_FALSE(static_cast<bool>(CollectorWorkers::admit(workers, drivers_key)));
    }
}
