/**
 * test_hardware_linux_parsers.cpp — pure Linux `dmidecode -t memory` text
 * parser and native `/sys/block` disk-row builder (hardware_linux_parsers.hpp).
 *
 * There is no tests/fixtures/ text-file convention in this tree for these
 * shapes — fixtures are inline C++ raw-string literals, matching this
 * header's own doc comment and the wider pure-parser test convention
 * (test_licensing_parsers.cpp, test_antivirus_parsers.cpp, ...).
 *
 * This header is platform-agnostic (not __linux__-gated) so these tests
 * compile and run on every host, matching the hardware_disks_macos.hpp /
 * test_hardware_disks_macos.cpp precedent — every accessor
 * build_linux_disk_rows() needs is INJECTED, so no real /sys/block is
 * touched.
 */

#include "hardware_linux_parsers.hpp"
#include "sync_source_device_ci.hpp" // build_device_ci_record: the reader of these rows (#7040)

#include <catch2/catch_test_macros.hpp>

#include <map>
#include <string>
#include <vector>

using namespace yuzu::hardware::linuxutil;

// ── parse_dmidecode_memory ───────────────────────────────────────────────────

TEST_CASE("parse_dmidecode_memory: two populated DIMM slots", "[hardware][linux][memory]") {
    static constexpr const char* kDmi = R"(# dmidecode 3.3
Getting SMBIOS data from sysfs.
SMBIOS 3.2.0 present.

Handle 0x0024, DMI type 17, 40 bytes
Memory Device
	Array Handle: 0x0023
	Error Information Handle: Not Provided
	Total Width: 64 bits
	Data Width: 64 bits
	Size: 16384 MB
	Form Factor: SODIMM
	Set: None
	Locator: ChannelA-DIMM0
	Bank Locator: BANK 0
	Type: DDR4
	Type Detail: Synchronous
	Speed: 3200 MT/s
	Manufacturer: Samsung
	Serial Number: 12345678
	Asset Tag: Not Specified
	Part Number: M471A2K43EB1-CWE
	Rank: 1
	Configured Memory Speed: 3200 MT/s

Handle 0x0026, DMI type 17, 40 bytes
Memory Device
	Array Handle: 0x0023
	Error Information Handle: Not Provided
	Total Width: 64 bits
	Data Width: 64 bits
	Size: 16384 MB
	Form Factor: SODIMM
	Set: None
	Locator: ChannelB-DIMM0
	Bank Locator: BANK 2
	Type: DDR4
	Type Detail: Synchronous
	Speed: 3200 MT/s
	Manufacturer: Samsung
	Serial Number: 87654321
	Asset Tag: Not Specified
	Part Number: M471A2K43EB1-CWE
	Rank: 1
	Configured Memory Speed: 3200 MT/s
)";
    auto rows = parse_dmidecode_memory(kDmi);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0] == "dimm|ChannelA-DIMM0|16384|DDR4|3200|-|-|-");
    CHECK(rows[1] == "dimm|ChannelB-DIMM0|16384|DDR4|3200|-|-|-");
}

TEST_CASE("parse_dmidecode_memory: a pipe in the locator is escaped and shifts no column (#7040)",
          "[hardware][linux][memory]") {
    static constexpr const char* kDmi = R"(Handle 0x0024, DMI type 17, 40 bytes
Memory Device
	Locator: Bank|0 DIMM
	Size: 8192 MB
	Type: DDR|4
	Speed: 26|66 MT/s
)";
    auto rows = parse_dmidecode_memory(kDmi);
    REQUIRE(rows.size() == 1);
    // slot, type and speed are all firmware text, so each is escaped
    CHECK(rows[0] == "dimm|Bank\\|0 DIMM|8192|DDR\\|4|26\\|66|-|-|-");
}

TEST_CASE("parse_dmidecode_memory: a locator with a pipe still adds up in the device-CI RAM total "
          "(writer and reader agree) (#7040)",
          "[hardware][linux][memory][device_ci]") {
    static constexpr const char* kDmi = R"(Handle 0x0024, DMI type 17, 40 bytes
Memory Device
	Locator: Bank|0 DIMM
	Size: 8192 MB
	Type: DDR4
	Speed: 3200 MT/s

Handle 0x0026, DMI type 17, 40 bytes
Memory Device
	Locator: ChannelB-DIMM0
	Size: 8192 MB
	Type: DDR4
	Speed: 3200 MT/s
)";
    std::string memory;
    for (const auto& row : parse_dmidecode_memory(kDmi))
        memory += row + "\n";
    yuzu::agent::CiPluginOutputs o;
    o.memory = memory;
    // both DIMMs counted: the pipe in the first locator shifted no column
    CHECK(yuzu::agent::build_device_ci_record(o).ram_bytes ==
          std::to_string(16384LL * 1024 * 1024));
}

TEST_CASE("parse_dmidecode_memory: a label with nothing after the colon never throws (#7958)",
          "[hardware][linux][memory]") {
    // Each of the four read labels bare, in turn, beside one complete device.
    for (const char* bare : {"Locator:", "Size:", "Type:", "Speed:"}) {
        INFO("bare label: " << bare);
        std::string dmi = "Handle 0x0024, DMI type 17, 40 bytes\nMemory Device\n";
        dmi += std::string{"\t"} + bare + "\n";
        dmi += "\tLocator: A0\n\tSize: 4096 MB\n\tType: DDR4\n\tSpeed: 2400 MT/s\n";
        std::vector<std::string> rows;
        REQUIRE_NOTHROW(rows = parse_dmidecode_memory(dmi));
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == "dimm|A0|4096|DDR4|2400|-|-|-");
    }
    // A bare label that comes last wins: a bare Size gives no module, a bare Locator an empty slot.
    REQUIRE_NOTHROW(parse_dmidecode_memory("Memory Device\n\tSize: 4096 MB\n\tSize:\n"));
    CHECK(parse_dmidecode_memory("Memory Device\n\tSize: 4096 MB\n\tSize:\n").empty());
    // Output cut mid-label and mid-value.
    for (const char* cut : {"Memory Device\n\tSize: 4096 MB\n\tLoca", "Memory Device\n\tSize: 4096 MB\n\tLocator",
                            "Memory Device\n\tSize: 4096", "Memory Device\n\tSize:", "Memory Device\n\tSize"})
        CHECK_NOTHROW(parse_dmidecode_memory(cut));
}

TEST_CASE("parse_dmidecode_memory: empty slot ('No Module Installed') is skipped",
          "[hardware][linux][memory]") {
    static constexpr const char* kDmi = R"(Handle 0x0024, DMI type 17, 40 bytes
Memory Device
	Locator: ChannelA-DIMM0
	Size: No Module Installed
	Type: Unknown
	Speed: Unknown

Handle 0x0026, DMI type 17, 40 bytes
Memory Device
	Locator: ChannelB-DIMM0
	Size: 8192 MB
	Type: DDR4
	Speed: 2666 MT/s
)";
    auto rows = parse_dmidecode_memory(kDmi);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "dimm|ChannelB-DIMM0|8192|DDR4|2666|-|-|-");
}

TEST_CASE("parse_dmidecode_memory: EPERM/empty output -> empty (caller falls back to "
          "/proc/meminfo)",
          "[hardware][linux][memory]") {
    CHECK(parse_dmidecode_memory("").empty());
    // Typical unprivileged dmidecode stderr-only failure text (no "Size:" field at all).
    CHECK(parse_dmidecode_memory("# dmidecode 3.3\n/dev/mem: Permission denied\n").empty());
}

TEST_CASE("parse_dmidecode_memory: 'Type Detail:' line does not get mistaken for 'Type:'",
          "[hardware][linux][memory]") {
    static constexpr const char* kDmi = R"(Memory Device
	Locator: DIMM0
	Size: 4096 MB
	Type: DDR3
	Type Detail: Synchronous Unbuffered (Unregistered)
	Speed: 1600 MT/s
)";
    auto rows = parse_dmidecode_memory(kDmi);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "dimm|DIMM0|4096|DDR3|1600|-|-|-");
}

TEST_CASE("parse_dmidecode_memory: 'Size: N GB' is converted to MB, not mislabeled "
          "(CDX BR-003)",
          "[hardware][linux][memory]") {
    static constexpr const char* kDmi = R"(Memory Device
	Locator: DIMM0
	Size: 16 GB
	Type: DDR5
	Speed: 5600 MT/s
)";
    auto rows = parse_dmidecode_memory(kDmi);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "dimm|DIMM0|16384|DDR5|5600|-|-|-"); // 16 GB -> 16384 MB
}

TEST_CASE("parse_dmidecode_memory: 'Size: N TB' is converted to MB (CDX BR-003)",
          "[hardware][linux][memory]") {
    static constexpr const char* kDmi = R"(Memory Device
	Locator: DIMM0
	Size: 1 TB
	Type: DDR5
	Speed: 4800 MT/s
)";
    auto rows = parse_dmidecode_memory(kDmi);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "dimm|DIMM0|1048576|DDR5|4800|-|-|-"); // 1 TB -> 1048576 MB
}

TEST_CASE("parse_dmidecode_memory: unrecognized size unit is skipped, not mislabeled",
          "[hardware][linux][memory]") {
    static constexpr const char* kDmi = R"(Memory Device
	Locator: DIMM0
	Size: 16 KB
	Type: DDR5
	Speed: 5600 MT/s

Memory Device
	Locator: DIMM1
	Size: 8192 MB
	Type: DDR5
	Speed: 5600 MT/s
)";
    auto rows = parse_dmidecode_memory(kDmi);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "dimm|DIMM1|8192|DDR5|5600|-|-|-");
}

// ── build_linux_disk_rows ─────────────────────────────────────────────────────

namespace {

// A tiny in-memory fixture for the injected read_file/read_link functions,
// keyed by exact path — mirrors the shape build_linux_disk_rows() queries
// (/sys/block/<name>/size, /sys/block/<name>/device/model,
// /sys/block/<name>/removable, /sys/block/<name>/queue/rotational, and a
// readlink of /sys/block/<name> itself).
struct FakeSysfs {
    std::map<std::string, std::string> files;
    std::map<std::string, std::string> links;

    ReadFileFn reader() const {
        return [this](const std::string& path) -> std::string {
            auto it = files.find(path);
            return it == files.end() ? std::string{} : it->second;
        };
    }
    ReadLinkFn linker() const {
        return [this](const std::string& path) -> std::string {
            auto it = links.find(path);
            return it == links.end() ? std::string{} : it->second;
        };
    }
};

} // namespace

TEST_CASE("build_linux_disk_rows: NVMe SSD, size + model + transport + media type",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    // 500 GB disk: 976773168 sectors x 512 bytes ~= 465 GiB.
    fs.files["/sys/block/nvme0n1/size"] = "976773168\n";
    fs.files["/sys/block/nvme0n1/device/model"] = "Samsung SSD 980 PRO 500GB   \n";
    fs.files["/sys/block/nvme0n1/removable"] = "0\n";
    fs.files["/sys/block/nvme0n1/queue/rotational"] = "0\n";
    fs.links["/sys/block/nvme0n1"] =
        "../devices/pci0000:00/0000:00:1c.0/0000:01:00.0/nvme/nvme0/nvme0n1";

    auto rows = build_linux_disk_rows({"nvme0n1"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "disk|0|Samsung SSD 980 PRO 500GB|465|SSD|nvme");
}

TEST_CASE("build_linux_disk_rows: rotational SATA HDD via ata symlink -> sata transport, "
          "HDD media",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    fs.files["/sys/block/sda/size"] = "1953525168"; // ~931 GiB
    fs.files["/sys/block/sda/device/model"] = "ST1000LM035-1RK1  ";
    fs.files["/sys/block/sda/removable"] = "0";
    fs.files["/sys/block/sda/queue/rotational"] = "1";
    fs.links["/sys/block/sda"] =
        "../devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda";

    auto rows = build_linux_disk_rows({"sda"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "disk|0|ST1000LM035-1RK1|931|HDD|sata");
}

TEST_CASE("build_linux_disk_rows: removable device -> Removable media regardless of "
          "rotational",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    fs.files["/sys/block/sdz/size"] = "31266816"; // ~14.9 GiB USB stick
    fs.files["/sys/block/sdz/device/model"] = "Cruzer Blade";
    fs.files["/sys/block/sdz/removable"] = "1";
    fs.files["/sys/block/sdz/queue/rotational"] = "0"; // removable wins even though non-rotational
    fs.links["/sys/block/sdz"] =
        "../devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/host3/target3:0:0/block/sdz";

    auto rows = build_linux_disk_rows({"sdz"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "disk|0|Cruzer Blade|14|Removable|usb");
}

TEST_CASE("build_linux_disk_rows: missing removable/rotational files -> unknown media",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    fs.files["/sys/block/vdb/size"] = "20971520"; // 10 GiB
    fs.files["/sys/block/vdb/device/model"] = "Virtual Disk";
    // No removable/rotational entries at all.
    auto rows = build_linux_disk_rows({"vdb"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "disk|0|Virtual Disk|10|unknown|unknown");
}

TEST_CASE("build_linux_disk_rows: loop/ram/zram/dm/md/sr/fd devices are excluded",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    for (const char* name : {"loop0", "ram0", "zram0", "dm-0", "md0", "sr0", "fd0"}) {
        fs.files["/sys/block/" + std::string{name} + "/size"] = "2097152"; // nonzero, would otherwise pass
    }
    auto rows =
        build_linux_disk_rows({"loop0", "ram0", "zram0", "dm-0", "md0", "sr0", "fd0"}, fs.reader(),
                              fs.linker());
    CHECK(rows.empty());
}

TEST_CASE("build_linux_disk_rows: zero or missing size is skipped (no size reading at all)",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    fs.files["/sys/block/sdb/size"] = "0";
    // sdc has no "size" file entry at all -> read_file returns "".
    auto rows = build_linux_disk_rows({"sdb", "sdc"}, fs.reader(), fs.linker());
    CHECK(rows.empty());
}

TEST_CASE("build_linux_disk_rows: a genuine sub-GiB device is RETAINED at size_gb=0, not "
          "dropped (CDX BR-005)",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    // 512 MiB eMMC/USB device: 1048576 sectors x 512 bytes = 512 MiB (< 1 GiB).
    fs.files["/sys/block/mmcblk1/size"] = "1048576";
    fs.files["/sys/block/mmcblk1/device/model"] = "Tiny eMMC";
    fs.files["/sys/block/mmcblk1/removable"] = "0";
    fs.files["/sys/block/mmcblk1/queue/rotational"] = "0";

    auto rows = build_linux_disk_rows({"mmcblk1"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "disk|0|Tiny eMMC|0|SSD|unknown");
}

TEST_CASE("build_linux_disk_rows: a nonsense-large sector count does not wrap into a "
          "fabricated small capacity (CDX BR-010)",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    // Deliberately huge (larger than any real device, but within unsigned long long range
    // divided safely by sectors-per-GiB rather than multiplied by 512 first).
    fs.files["/sys/block/weird0/size"] = "36028797018963968"; // 2^55 sectors
    fs.files["/sys/block/weird0/device/model"] = "Faulty Reporter";

    auto rows = build_linux_disk_rows({"weird0"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    // 2^55 sectors / (2^30/512) = 2^55 / 2^21 = 2^34 GiB -- large but not wrapped/negative.
    CHECK(rows[0] == "disk|0|Faulty Reporter|17179869184|unknown|unknown");
}

TEST_CASE("build_linux_disk_rows: missing model falls back to the device name",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    fs.files["/sys/block/vda/size"] = "41943040"; // 20 GiB
    // No .../device/model entry.
    fs.links["/sys/block/vda"] = "../devices/pci0000:00/0000:00:04.0/virtio1/block/vda";

    auto rows = build_linux_disk_rows({"vda"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "disk|0|vda|20|unknown|virtio");
}

TEST_CASE("build_linux_disk_rows: unresolvable symlink -> unknown transport",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    fs.files["/sys/block/xvda/size"] = "20971520"; // 10 GiB
    fs.files["/sys/block/xvda/device/model"] = "Xen Virtual Disk";
    // No readlink entry -> read_link returns "".
    auto rows = build_linux_disk_rows({"xvda"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "disk|0|Xen Virtual Disk|10|unknown|unknown");
}

TEST_CASE("build_linux_disk_rows: indices increment only across surviving (non-excluded, "
          "zero-sector-filtered) devices",
          "[hardware][linux][disks]") {
    FakeSysfs fs;
    fs.files["/sys/block/loop0/size"] = "2048"; // excluded by name, must not consume index 0
    fs.files["/sys/block/sda/size"] = "20971520"; // 10 GiB
    fs.files["/sys/block/sdb/size"] = "0"; // zero sectors, skipped, must not consume an index
    fs.files["/sys/block/sdc/size"] = "41943040"; // 20 GiB

    auto rows = build_linux_disk_rows({"loop0", "sda", "sdb", "sdc"}, fs.reader(), fs.linker());
    REQUIRE(rows.size() == 2);
    CHECK(rows[0] == "disk|0|sda|10|unknown|unknown");
    CHECK(rows[1] == "disk|1|sdc|20|unknown|unknown");
}

TEST_CASE("build_linux_disk_rows: empty device list -> empty", "[hardware][linux][disks]") {
    FakeSysfs fs;
    CHECK(build_linux_disk_rows({}, fs.reader(), fs.linker()).empty());
}

// ── parse_cpuinfo / nominal_clock_mhz / build_cpu_rows ───────────────────────

namespace {

// Two-socket x86 text in the kernel's own field order: "physical id" comes AFTER "model name" inside a block.
std::string x86_cpuinfo(const char* mhz_a, const char* mhz_b) {
    std::string t;
    auto block = [&](int cpu, int phys, const char* mhz) {
        t += "processor\t: " + std::to_string(cpu) + "\n";
        t += "vendor_id\t: GenuineIntel\n";
        t += "model name\t: Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz\n";
        t += "stepping\t: 7\n";
        t += std::string{"cpu MHz\t\t: "} + mhz + "\n";
        t += "physical id\t: " + std::to_string(phys) + "\n";
        t += "siblings\t: 40\n";
        t += "cpu cores\t: 20\n\n";
    };
    block(0, 0, mhz_a);
    block(1, 0, mhz_a);
    block(20, 1, mhz_b);
    return t;
}

} // namespace

TEST_CASE("parse_cpuinfo: two packages, cores, threads, stepping and the first logical cpu",
          "[hardware][linux][processors]") {
    const auto pkgs = parse_cpuinfo(x86_cpuinfo("2494.140", "3100.000"));
    REQUIRE(pkgs.size() == 2);
    CHECK(pkgs[0].physical_id == 0);
    CHECK(pkgs[0].model == "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz");
    CHECK(pkgs[0].cores == 20);
    CHECK(pkgs[0].threads == 40);
    CHECK(pkgs[0].stepping == "7");
    CHECK(pkgs[0].first_cpu == 0);
    CHECK(pkgs[1].physical_id == 1);
    CHECK(pkgs[1].model == pkgs[0].model); // model name before physical id still lands on ITS package
    CHECK(pkgs[1].first_cpu == 20);
}

TEST_CASE("parse_cpuinfo: a non-numeric physical id, cpu cores or siblings never throws",
          "[hardware][linux][processors]") {
    const std::string text =
        "processor\t: 0\nmodel name\t: X\nphysical id\t: zero\nsiblings\t: many\ncpu cores\t: 99999999999999999999999\n"
        "stepping\t: x\n\n"
        "processor\t: 1\nmodel name\t: X\nphysical id\t: \nsiblings\t:\ncpu cores\n";
    std::vector<CpuPackage> pkgs;
    REQUIRE_NOTHROW(pkgs = parse_cpuinfo(text));
    REQUIRE(pkgs.size() == 1); // both unparsable ids read as package 0
    CHECK(pkgs[0].physical_id == 0);
    CHECK(pkgs[0].cores == 0);
    CHECK(pkgs[0].threads == 0);
    CHECK(build_cpu_rows(text, [](const std::string&) { return std::string{}; }, {}).size() == 1);
}

TEST_CASE("parse_cpuinfo: a non-x86 cpuinfo keeps the single-row shape (characterisation)",
          "[hardware][linux][processors]") {
    // arm64 prints no physical id, cpu cores or siblings; some kernels print a model name.
    const std::string named = "processor\t: 0\nBogoMIPS\t: 50.00\nmodel name\t: ARMv8 Processor rev 4 (v8l)\n\n"
                              "processor\t: 1\nBogoMIPS\t: 50.00\nmodel name\t: ARMv8 Processor rev 4 (v8l)\n";
    const auto rows = build_cpu_rows(named, [](const std::string&) { return std::string{}; }, {});
    REQUIRE(rows.size() == 1);
    // no clock source: the cell is `-`, never 0
    CHECK(rows[0] == "cpu|0|ARMv8 Processor rev 4 (v8l)|0|0|-|-|-");
    // No model name, cores, siblings or stepping: nothing to report, the caller writes the sentinel.
    CHECK(parse_cpuinfo("processor\t: 0\nBogoMIPS\t: 50.00\nFeatures\t: fp asimd\n").empty());
    CHECK(parse_cpuinfo("").empty());
}

TEST_CASE("nominal_clock_mhz: token, then base_frequency, then cpuinfo_max_freq, then 0",
          "[hardware][linux][processors]") {
    // The model-name token wins over both sysfs values.
    CHECK(nominal_clock_mhz("Intel(R) Xeon(R) CPU E5-2670 v3 @ 2.30GHz", "2700000\n", "3100000\n") == 2300);
    CHECK(nominal_clock_mhz("Intel(R) Core(TM) i7 @ 3.60 GHz", "", "") == 3600);
    CHECK(nominal_clock_mhz("Pentium III @ 933MHz", "", "") == 933);
    CHECK(nominal_clock_mhz("X @ 2.666GHz", "", "") == 2666);
    // No token: cpufreq base_frequency, kHz rounded to nearest MHz.
    CHECK(nominal_clock_mhz("AMD EPYC 7763 64-Core Processor", "2450000\n", "3500000\n") == 2450);
    CHECK(nominal_clock_mhz("AMD EPYC", "2449500", "3500000") == 2450);
    CHECK(nominal_clock_mhz("AMD EPYC", "2449499", "3500000") == 2449);
    // Neither base_frequency nor a token: cpuinfo_max_freq.
    CHECK(nominal_clock_mhz("AMD EPYC", "", "3500000\n") == 3500);
    // Nothing at all, and garbage in each place.
    CHECK(nominal_clock_mhz("", "", "") == 0);
    CHECK(nominal_clock_mhz("X @ fast GHz", "n/a", "-1") == 0);
    CHECK(nominal_clock_mhz("X @ 2.3 THz", "0", "99999999999999999999999") == 0);
    CHECK(nominal_clock_mhz("X @ GHz", "abc", "") == 0);
}

TEST_CASE("nominal_clock_mhz: the GHz whole part is bounded before it is multiplied (#10289)",
          "[hardware][linux][processors]") {
    CHECK(nominal_clock_mhz("X @ 100GHz", "", "") == 100000);      // at the bound
    CHECK(nominal_clock_mhz("X @ 101GHz", "", "") == 0);           // bound plus one
    CHECK(nominal_clock_mhz("X @ 100.5GHz", "", "") == 0);         // the sum is past the bound
    // 18446744073709552 * 1000 wraps to 384 in 64 bits; it must not read as a 384 MHz clock
    CHECK(nominal_clock_mhz("X @ 18446744073709552GHz", "", "") == 0);
    CHECK(nominal_clock_mhz("X @ -2GHz", "", "") == 0);            // negative
    CHECK(nominal_clock_mhz("X @ twoGHz", "", "") == 0);           // non-numeric
    CHECK(nominal_clock_mhz("X @ 933MHz", "", "") == 933);         // the MHz form has no multiply
}

TEST_CASE("nominal_clock_mhz: the kHz operand is bounded before the rounding add (#10289)",
          "[hardware][linux][processors]") {
    CHECK(nominal_clock_mhz("X", "100000000", "") == 100000);      // at the bound
    CHECK(nominal_clock_mhz("X", "100000001", "") == 0);           // bound plus one
    // UINT64_MAX + 500 wraps to 499; the value is refused and the next rung is tried
    CHECK(nominal_clock_mhz("X", "18446744073709551615", "2000000") == 2000);
    CHECK(nominal_clock_mhz("X", "18446744073709551615", "") == 0);
    CHECK(nominal_clock_mhz("X", "-1", "") == 0);                  // negative
    CHECK(nominal_clock_mhz("X", "fast", "") == 0);                // non-numeric
}

TEST_CASE("parse_cpuinfo: ids and counts are bounded before they are narrowed (#10289)",
          "[hardware][linux][processors]") {
    const auto block = [](std::string_view proc, std::string_view phys, std::string_view cores,
                          std::string_view sibs) {
        return "processor\t: " + std::string{proc} + "\nmodel name\t: X\nphysical id\t: " +
               std::string{phys} + "\nsiblings\t: " + std::string{sibs} + "\ncpu cores\t: " +
               std::string{cores} + "\n";
    };
    // at the bound the block is kept; one past it the block is skipped
    auto at = parse_cpuinfo(block("65536", "65536", "65536", "65536"));
    REQUIRE(at.size() == 1);
    CHECK(at[0].physical_id == 65536);
    CHECK(at[0].cores == 65536u);
    CHECK(at[0].threads == 65536u);
    CHECK(at[0].first_cpu == 65536);
    CHECK(parse_cpuinfo(block("0", "65537", "4", "8")).empty());
    CHECK(parse_cpuinfo(block("65537", "0", "4", "8")).empty());
    CHECK(parse_cpuinfo(block("0", "0", "65537", "8")).empty());
    CHECK(parse_cpuinfo(block("0", "0", "4", "65537")).empty());
    // 2^32 would narrow to 0 as an unsigned and 4294967296+1 to 1
    CHECK(parse_cpuinfo(block("0", "0", "4294967297", "8")).empty());
    // a corrupt block does not take a good one down with it
    const auto mixed = parse_cpuinfo(block("0", "0", "4", "8") + "\n" + block("1", "99999999999", "4", "8"));
    REQUIRE(mixed.size() == 1);
    CHECK(mixed[0].cores == 4u);
    // every operand negative, then every operand non-numeric: each reads as absent (0)
    for (const auto* bad : {"-1", "x"}) {
        const auto parsed = parse_cpuinfo(block(bad, bad, bad, bad));
        REQUIRE(parsed.size() == 1);
        CHECK(parsed[0].physical_id == 0);
        CHECK(parsed[0].first_cpu == 0);
        CHECK(parsed[0].cores == 0u);
        CHECK(parsed[0].threads == 0u);
    }
}

TEST_CASE("build_cpu_rows: two cpuinfo texts that differ only in the live cpu MHz give identical rows (#6863)",
          "[hardware][linux][processors]") {
    const auto no_sysfs = [](const std::string&) { return std::string{}; };
    const auto a = build_cpu_rows(x86_cpuinfo("1200.000", "1200.000"), no_sysfs, {});
    const auto b = build_cpu_rows(x86_cpuinfo("3777.777", "800.123"), no_sysfs, {});
    REQUIRE(a.size() == 2);
    CHECK(a == b);
    CHECK(a[0] == "cpu|0|Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz|20|40|2500|-|7");
    // The cpufreq attributes are read from the package's first logical cpu.
    std::vector<std::string> asked;
    const auto spy = [&](const std::string& path) {
        asked.push_back(path);
        return std::string{};
    };
    (void)build_cpu_rows("processor\t: 20\nmodel name\t: AMD EPYC\nphysical id\t: 1\n", spy, {});
    REQUIRE(asked.size() == 2);
    CHECK(asked[0] == "/sys/devices/system/cpu/cpu20/cpufreq/base_frequency");
    CHECK(asked[1] == "/sys/devices/system/cpu/cpu20/cpufreq/cpuinfo_max_freq");
}

TEST_CASE("build_cpu_rows: socket designations apply only when there is one per package",
          "[hardware][linux][processors]") {
    const auto no_sysfs = [](const std::string&) { return std::string{}; };
    const auto text = x86_cpuinfo("1", "1");
    const auto joined = build_cpu_rows(text, no_sysfs, {"CPU0", "CPU1"});
    REQUIRE(joined.size() == 2);
    CHECK(joined[0].ends_with("|2500|CPU0|7"));
    CHECK(joined[1].ends_with("|2500|CPU1|7"));
    for (const auto& r : build_cpu_rows(text, no_sysfs, {"CPU0"}))
        CHECK(r.ends_with("|2500|-|7"));
    // Placeholder text from firmware is the absent marker.
    CHECK(build_cpu_rows(text, no_sysfs, {"To Be Filled By O.E.M.", "  "})[0].ends_with("|-|7"));
}
