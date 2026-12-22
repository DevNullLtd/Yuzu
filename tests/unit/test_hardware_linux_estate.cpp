/**
 * test_hardware_linux_estate.cpp -- the pure half of the Linux hardware-estate legs
 * (agents/plugins/hardware/src/hardware_linux_estate.hpp): the sysfs and table ladders for
 * chassis and baseboard, the machine_id mapping, /proc/swaps, the type 17 and type 4 joins.
 *
 * Portable: runs on every OS and reads no real hardware. Readers are injected; the SMBIOS shapes a
 * capture cannot hold (a malformed structure, a capped list) are hand-built tables, and the table
 * ladder is fed the scrubbed Windows RSMB capture (tests/unit/fixtures/hardware-estate/smbios).
 */
#include <catch2/catch_test_macros.hpp>

#include "hardware_estate_linux.hpp" // read_dmi_snapshot (POSIX)
#include "hardware_linux_estate.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace lx = yuzu::hardware::linuxestate;
namespace est = yuzu::hardware::estate;
namespace smbios = yuzu::shared::smbios;
namespace fs = std::filesystem;
using lx::SysRead;

namespace {

SysRead ok(std::string v) { return {SysRead::Status::ok, std::move(v)}; }
SysRead denied() { return {SysRead::Status::denied, {}}; }
SysRead absent() { return {SysRead::Status::absent, {}}; }
SysRead failed() { return {SysRead::Status::failed, {}}; }

lx::SysfsDmi full_dmi() {
    lx::SysfsDmi d;
    d.present = true;
    d.chassis_type = ok("3\n");
    d.chassis_serial = ok("CHS-1234\n");
    d.chassis_asset_tag = ok("ASSET-9\n");
    d.board_vendor = ok("Acme Corp\n");
    d.board_name = ok("MB-100\n");
    d.board_serial = ok("BRD-5678\n");
    return d;
}

smbios::SmbiosTable table_with_chassis_and_board() {
    smbios::SmbiosTable t;
    t.chassis.status = smbios::Status::ok;
    t.chassis.data.chassis_type = 23; // Rack Mount Chassis
    t.chassis.data.serial = "TBL-CHS";
    t.chassis.data.asset_tag = "TBL-ASSET";
    t.baseboard.status = smbios::Status::ok;
    t.baseboard.data.manufacturer = "TblVendor";
    t.baseboard.data.product = "TblBoard";
    t.baseboard.data.serial = "TBL-BRD";
    return t;
}

std::optional<lx::TableRead> table_read(smbios::SmbiosTable t, std::string_view source = "smbios_snapshot") {
    return lx::TableRead{std::move(t), source};
}

std::string read_fixture_body() {
    std::ifstream f(fs::path{YUZU_TEST_FIXTURE_DIR} / "hardware-estate" / "smbios" / "win11-minipc-rsmb.bin",
                    std::ios::binary);
    std::string raw((std::istreambuf_iterator<char>(f)), {});
    REQUIRE(raw.size() > smbios::kRsmbHeader); // an unreadable fixture must fail, not feed empty input
    return raw.substr(smbios::kRsmbHeader);   // the headerless structure table
}

smbios::Entry<smbios::Type17> dimm(bool populated, std::optional<std::uint64_t> size_mib,
                                   std::optional<std::string> locator = "DIMM_A1") {
    smbios::Entry<smbios::Type17> e;
    e.status = smbios::Status::ok;
    e.data.populated = populated;
    if (size_mib)
        e.data.size_bytes = *size_mib * 1024ull * 1024ull;
    e.data.locator = std::move(locator);
    e.data.memory_type = 26;
    e.data.speed_mts = 3200;
    e.data.manufacturer = "Micron";
    e.data.part_number = "MTA18ASF2G72PZ  ";
    e.data.serial = "0A1B2C3D";
    return e;
}

smbios::Entry<smbios::Type4> cpu(bool populated, std::string socket) {
    smbios::Entry<smbios::Type4> e;
    e.status = smbios::Status::ok;
    e.data.populated = populated;
    e.data.socket_designation = std::move(socket);
    return e;
}

} // namespace

// -- chassis and baseboard: sysfs rung -------------------------------------------------------

TEST_CASE("linux estate: sysfs chassis with every field readable is one ok row", "[hardware_linux_estate]") {
    const auto r = lx::chassis_report_linux(full_dmi(), std::nullopt);
    CHECK(r.outcome == est::Outcome::ok);
    CHECK(r.token.empty());
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "chassis|Desktop|CHS-1234|ASSET-9|/sys/class/dmi/id");
    const auto b = lx::baseboard_report_linux(full_dmi(), std::nullopt);
    CHECK(b.outcome == est::Outcome::ok);
    REQUIRE(b.rows.size() == 1);
    CHECK(b.rows[0] == "baseboard|Acme Corp|MB-100|BRD-5678|/sys/class/dmi/id");
}

TEST_CASE("linux estate: a refused serial with no table keeps the other fields and is constrained",
          "[hardware_linux_estate]") {
    auto d = full_dmi();
    d.chassis_serial = denied();
    d.board_serial = denied();
    const auto c = lx::chassis_report_linux(d, std::nullopt);
    CHECK(c.outcome == est::Outcome::constrained);
    CHECK(c.token == "linux:dmi:serial_denied");
    REQUIRE(c.rows.size() == 1);
    CHECK(c.rows[0] == "chassis|Desktop|-|ASSET-9|/sys/class/dmi/id");
    const auto b = lx::baseboard_report_linux(d, std::nullopt);
    CHECK(b.outcome == est::Outcome::constrained);
    CHECK(b.token == "linux:dmi:serial_denied");
    REQUIRE(b.rows.size() == 1);
    CHECK(b.rows[0] == "baseboard|Acme Corp|MB-100|-|/sys/class/dmi/id");
}

TEST_CASE("linux estate: firmware filler reads as '-' and the section stays ok", "[hardware_linux_estate]") {
    auto d = full_dmi();
    d.chassis_serial = ok("To Be Filled By O.E.M.\n");
    d.chassis_asset_tag = ok("\n");
    d.chassis_type = ok("1\n"); // Other
    d.board_vendor = ok("Default string\n");
    d.board_name = ok("None\n");
    d.board_serial = ok("Not Specified\n");
    const auto c = lx::chassis_report_linux(d, std::nullopt);
    CHECK(c.outcome == est::Outcome::ok);
    CHECK(c.rows.at(0) == "chassis|Other|-|-|/sys/class/dmi/id");
    const auto b = lx::baseboard_report_linux(d, std::nullopt);
    CHECK(b.outcome == est::Outcome::ok);
    CHECK(b.rows.at(0) == "baseboard|-|-|-|/sys/class/dmi/id");
}

TEST_CASE("linux estate: an unknown or unreadable chassis type is '-', a failed field is constrained",
          "[hardware_linux_estate]") {
    auto d = full_dmi();
    d.chassis_type = ok("200\n");
    CHECK(lx::chassis_report_linux(d, std::nullopt).rows.at(0) == "chassis|-|CHS-1234|ASSET-9|/sys/class/dmi/id");
    d.chassis_type = ok("not a number\n");
    CHECK(lx::chassis_report_linux(d, std::nullopt).rows.at(0).starts_with("chassis|-|"));
    d.chassis_type = absent(); // an absent attribute is '-' and fine
    auto r = lx::chassis_report_linux(d, std::nullopt);
    CHECK(r.outcome == est::Outcome::ok);
    d.chassis_asset_tag = failed();
    r = lx::chassis_report_linux(d, std::nullopt);
    CHECK(r.outcome == est::Outcome::constrained);
    CHECK(r.token == "linux:dmi:read_failed");
    CHECK(r.rows.at(0) == "chassis|-|CHS-1234|-|/sys/class/dmi/id");
}

TEST_CASE("linux estate: no dmi directory is unavailable with linux:dmi:absent and no rows",
          "[hardware_linux_estate]") {
    const lx::SysfsDmi none;
    for (const auto& r : {lx::chassis_report_linux(none, table_read(table_with_chassis_and_board())),
                          lx::baseboard_report_linux(none, std::nullopt)}) {
        CHECK(r.outcome == est::Outcome::unavailable);
        CHECK(r.token == "linux:dmi:absent");
        CHECK(r.rows.empty());
    }
}

// -- model_name -------------------------------------------------------------------------------

TEST_CASE("linux estate: model_name from the sysfs attributes", "[hardware_linux_estate]") {
    lx::SysfsDmi d;
    d.present = true;
    d.sys_vendor = ok("LENOVO\n");
    d.product_name = ok("21HM0001US\n");
    d.product_version = ok("ThinkPad X1 Carbon Gen 11\n");
    auto r = lx::model_name_report_linux(d);
    CHECK(r.outcome == est::Outcome::ok);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "model_name|ThinkPad X1 Carbon Gen 11|/sys/class/dmi/id");

    d.sys_vendor = ok("Dell Inc.\n");
    d.product_name = ok("Latitude 7440\n");
    d.product_version = ok("A01\n");
    r = lx::model_name_report_linux(d);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "model_name|Latitude 7440|/sys/class/dmi/id");
}

TEST_CASE("linux estate: model_name with no dmi directory is unavailable linux:dmi:absent",
          "[hardware_linux_estate]") {
    const auto r = lx::model_name_report_linux(lx::SysfsDmi{});
    CHECK(r.outcome == est::Outcome::unavailable);
    CHECK(r.token == "linux:dmi:absent");
    CHECK(r.rows.empty());
}

TEST_CASE("linux estate: a placeholder product and version is unavailable model_name_absent",
          "[hardware_linux_estate]") {
    lx::SysfsDmi d;
    d.present = true;
    d.sys_vendor = ok("LENOVO\n");
    d.product_name = ok("To Be Filled By O.E.M.\n");
    d.product_version = ok("Default string\n");
    const auto r = lx::model_name_report_linux(d);
    CHECK(r.outcome == est::Outcome::unavailable);
    CHECK(r.token == "linux:dmi:model_name_absent");
    CHECK(r.rows.empty());
}

TEST_CASE("linux estate: an unreadable system attribute constrains model_name", "[hardware_linux_estate]") {
    lx::SysfsDmi d;
    d.present = true;
    d.sys_vendor = ok("Dell Inc.\n");
    d.product_name = ok("Latitude 7440\n");
    d.product_version = failed();
    const auto r = lx::model_name_report_linux(d);
    CHECK(r.outcome == est::Outcome::constrained);
    CHECK(r.token == "linux:dmi:read_failed");
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "model_name|Latitude 7440|/sys/class/dmi/id");
}

// -- chassis and baseboard: table rung -------------------------------------------------------

TEST_CASE("linux estate: a refused serial with a decoded table entry gives the table row and its source",
          "[hardware_linux_estate]") {
    auto d = full_dmi();
    d.chassis_serial = denied();
    d.board_serial = denied();
    const auto c = lx::chassis_report_linux(d, table_read(table_with_chassis_and_board()));
    CHECK(c.outcome == est::Outcome::ok);
    CHECK(c.rows.at(0) == "chassis|Rack Mount Chassis|TBL-CHS|TBL-ASSET|smbios_snapshot");
    const auto b = lx::baseboard_report_linux(d, table_read(table_with_chassis_and_board(), "smbios"));
    CHECK(b.outcome == est::Outcome::ok);
    CHECK(b.rows.at(0) == "baseboard|TblVendor|TblBoard|TBL-BRD|smbios");
}

TEST_CASE("linux estate: a table with no usable entry for the kind keeps the sysfs fields",
          "[hardware_linux_estate]") {
    auto d = full_dmi();
    d.chassis_serial = denied();
    d.board_serial = denied();
    for (const auto status : {smbios::Status::absent, smbios::Status::malformed}) {
        smbios::SmbiosTable t = table_with_chassis_and_board();
        t.chassis.status = status;
        t.baseboard.status = status;
        const auto c = lx::chassis_report_linux(d, table_read(t));
        CHECK(c.outcome == est::Outcome::constrained);
        CHECK(c.token == "linux:dmi:serial_denied");
        CHECK(c.rows.at(0) == "chassis|Desktop|-|ASSET-9|/sys/class/dmi/id");
        const auto b = lx::baseboard_report_linux(d, table_read(t));
        CHECK(b.outcome == est::Outcome::constrained);
        CHECK(b.rows.at(0) == "baseboard|Acme Corp|MB-100|-|/sys/class/dmi/id");
    }
}

TEST_CASE("linux estate: the table is not consulted when the serial was readable", "[hardware_linux_estate]") {
    const auto c = lx::chassis_report_linux(full_dmi(), table_read(table_with_chassis_and_board()));
    CHECK(c.rows.at(0) == "chassis|Desktop|CHS-1234|ASSET-9|/sys/class/dmi/id");
}

// -- read_dmi_table ladder -------------------------------------------------------------------

TEST_CASE("linux estate: read_dmi_table tries the live table, then the snapshot, in that order",
          "[hardware_linux_estate]") {
    const std::string body = read_fixture_body();
    int live_calls = 0, snap_calls = 0;
    std::string seen_dir;
    const auto live_ok = [&]() -> lx::TableBytes { ++live_calls; return body; };
    const auto live_refused = [&]() -> lx::TableBytes { ++live_calls; return std::nullopt; };
    const auto snap_ok = [&](std::string_view dir) -> lx::TableBytes {
        ++snap_calls;
        seen_dir = std::string{dir};
        return body;
    };
    const auto snap_refused = [&](std::string_view) -> lx::TableBytes { ++snap_calls; return std::nullopt; };

    // live ok: source smbios, the snapshot reader is never called
    auto t = lx::read_dmi_table(live_ok, snap_ok, "/var/lib/yuzu");
    REQUIRE(t);
    CHECK(t->source == "smbios");
    CHECK(t->table.chassis.status == smbios::Status::ok);
    CHECK(snap_calls == 0);

    // live refused, snapshot ok: source smbios_snapshot, read from the configured directory
    live_calls = snap_calls = 0;
    t = lx::read_dmi_table(live_refused, snap_ok, "/var/lib/yuzu");
    REQUIRE(t);
    CHECK(t->source == "smbios_snapshot");
    CHECK(live_calls == 1);
    CHECK(snap_calls == 1);
    CHECK(seen_dir == "/var/lib/yuzu");

    // both refused: no table
    CHECK_FALSE(lx::read_dmi_table(live_refused, snap_refused, "/var/lib/yuzu"));
}

TEST_CASE("linux estate: a rung whose bytes fault the walk is no table and the next rung is tried",
          "[hardware_linux_estate]") {
    const std::string body = read_fixture_body();
    const std::string truncated = "\x01\x02\x03"; // fewer than a structure header: walk error
    bool snap_called = false;
    const auto snap_ok = [&](std::string_view) -> lx::TableBytes { snap_called = true; return body; };

    auto t = lx::read_dmi_table([&]() -> lx::TableBytes { return truncated; }, snap_ok, "/d");
    REQUIRE(t);
    CHECK(t->source == "smbios_snapshot"); // never a partial parse of the live bytes
    CHECK(snap_called);

    // both faulted: nothing
    CHECK_FALSE(lx::read_dmi_table([&]() -> lx::TableBytes { return truncated; },
                                   [&](std::string_view) -> lx::TableBytes { return truncated; }, "/d"));
}

TEST_CASE("linux estate: an empty data_dir never calls the snapshot reader", "[hardware_linux_estate]") {
    bool snap_called = false;
    const auto r = lx::read_dmi_table([]() -> lx::TableBytes { return std::nullopt; },
                                      [&](std::string_view) -> lx::TableBytes {
                                          snap_called = true;
                                          return std::string{};
                                      },
                                      "");
    CHECK_FALSE(r);
    CHECK_FALSE(snap_called);
}

// -- type 17: all or nothing -----------------------------------------------------------------

TEST_CASE("linux estate: type 17 rows skip unpopulated slots and clean the identity columns",
          "[hardware_linux_estate]") {
    smbios::SmbiosTable t;
    auto a = dimm(true, 16384);
    auto empty = dimm(false, 0, "DIMM_A2");
    auto filler = dimm(true, 8192, std::nullopt);
    filler.data.bank_locator = "BANK|2";
    filler.data.manufacturer = "To Be Filled By O.E.M.";
    filler.data.part_number = "Part|No";
    filler.data.serial = std::nullopt;
    filler.data.memory_type = 99;
    filler.data.speed_mts = std::nullopt;
    auto blank = dimm(true, 4096, "DIMM_C1"); // firmware filler in all three identity columns
    blank.data.manufacturer = "To Be Filled By O.E.M.";
    blank.data.part_number = "Not Specified";
    blank.data.serial = "N/A";
    t.memory_devices = {a, empty, filler, blank};
    const auto rows = lx::dimm_rows_from_table(t);
    REQUIRE(rows);
    REQUIRE(rows->size() == 3);
    CHECK((*rows)[0] == "dimm|DIMM_A1|16384|DDR4|3200|Micron|MTA18ASF2G72PZ|0A1B2C3D");
    CHECK((*rows)[1] == "dimm|BANK\\|2|8192|unknown|0|-|Part\\|No|-"); // locator absent: bank locator
    CHECK((*rows)[2] == "dimm|DIMM_C1|4096|DDR4|3200|-|-|-");
}

TEST_CASE("linux estate: dimm_rows_from_table refuses every incomplete table", "[hardware_linux_estate]") {
    const auto clean = [] {
        smbios::SmbiosTable t;
        t.memory_devices = {dimm(true, 4096), dimm(true, 4096, "DIMM_B1")};
        return t;
    };
    REQUIRE(lx::dimm_rows_from_table(clean()));
    CHECK(lx::dimm_rows_from_table(clean())->size() == 2);

    auto malformed = clean();
    malformed.memory_devices[1].status = smbios::Status::malformed;
    CHECK_FALSE(lx::dimm_rows_from_table(malformed));

    auto capped = clean();
    capped.entry_cap_hit = true;
    CHECK_FALSE(lx::dimm_rows_from_table(capped));

    auto unknown_size = clean();
    unknown_size.memory_devices[1] = dimm(true, std::nullopt, "DIMM_B1");
    CHECK_FALSE(lx::dimm_rows_from_table(unknown_size));

    CHECK_FALSE(lx::dimm_rows_from_table(smbios::SmbiosTable{})); // no type 17 structure

    smbios::SmbiosTable none_populated;
    none_populated.memory_devices = {dimm(false, 0), dimm(false, 0, "DIMM_B1")};
    CHECK_FALSE(lx::dimm_rows_from_table(none_populated));

    auto faulted = clean();
    faulted.error = smbios::Error::truncated;
    CHECK_FALSE(lx::dimm_rows_from_table(faulted));
}

// -- type 4: the socket join -----------------------------------------------------------------

TEST_CASE("linux estate: socket designations apply only when the counts agree and every entry decoded",
          "[hardware_linux_estate]") {
    smbios::SmbiosTable t;
    t.processors = {cpu(true, "CPU0"), cpu(true, "CPU1")};
    CHECK(lx::socket_designations(t, 2) == std::vector<std::string>{"CPU0", "CPU1"});
    CHECK(lx::socket_designations(t, 1).empty());  // counts differ
    CHECK(lx::socket_designations(t, 3).empty());

    t.processors.push_back(cpu(false, "CPU2")); // an unpopulated socket is not a package
    CHECK(lx::socket_designations(t, 2) == std::vector<std::string>{"CPU0", "CPU1"});

    auto malformed = t;
    malformed.processors[1].status = smbios::Status::malformed;
    CHECK(lx::socket_designations(malformed, 2).empty());
    CHECK(lx::socket_designations(malformed, 1).empty());

    auto capped = t;
    capped.entry_cap_hit = true;
    CHECK(lx::socket_designations(capped, 2).empty());
}

// -- machine_id ------------------------------------------------------------------------------

TEST_CASE("linux estate: machine_id ships the keyed hash and never the raw id", "[hardware_linux_estate]") {
    const std::string raw = "0123456789abcdef0123456789abcdef";
    const auto r = lx::machine_id_report_linux(ok(raw + "\n"));
    CHECK(r.outcome == est::Outcome::ok);
    REQUIRE(r.rows.size() == 1);
    const auto hash = yuzu::shared::hash_machine_id(raw);
    REQUIRE(hash);
    CHECK(r.rows[0] == "machine_id|" + *hash + "|hmac-sha256-app-v1|/etc/machine-id");
    CHECK(r.rows[0].find(raw) == std::string::npos);
    CHECK(r.token.find(raw) == std::string::npos);
    // upper case and a trailing newline hash identically (the shared normalisation)
    CHECK(lx::machine_id_report_linux(ok("0123456789ABCDEF0123456789ABCDEF")).rows == r.rows);
}

TEST_CASE("linux estate: machine_id maps each unusable read to its own token and level",
          "[hardware_linux_estate]") {
    struct Case { SysRead in; est::Outcome outcome; const char* token; };
    const Case cases[] = {
        {absent(), est::Outcome::unavailable, "linux:machine_id:absent"},
        {denied(), est::Outcome::denied, "linux:machine_id:denied"},
        {failed(), est::Outcome::constrained, "linux:machine_id:read_failed"},
        {ok("\n"), est::Outcome::unavailable, "linux:machine_id:empty"},
        {ok(""), est::Outcome::unavailable, "linux:machine_id:empty"},
        {ok(std::string(32, '0') + "\n"), est::Outcome::unavailable, "linux:machine_id:invalid"},
        {ok("uninitialized\n"), est::Outcome::unavailable, "linux:machine_id:invalid"},
        {ok("0123456789abcdef\n"), est::Outcome::unavailable, "linux:machine_id:invalid"},
        {ok("0123456789abcdef0123456789abcdeg\n"), est::Outcome::unavailable, "linux:machine_id:invalid"},
    };
    for (const auto& c : cases) {
        const auto r = lx::machine_id_report_linux(c.in);
        INFO("token: " << c.token);
        CHECK(r.outcome == c.outcome);
        CHECK(r.token == c.token);
        CHECK(r.rows.empty());
    }
}

// -- /proc/swaps -----------------------------------------------------------------------------

namespace {
constexpr const char* kSwapHeader = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
}

TEST_CASE("linux estate: parse_proc_swaps turns KiB into MB and unescapes the path", "[hardware_linux_estate]") {
    const std::string text = std::string{kSwapHeader} +
                             "/dev/sda2                               partition\t8388604\t\t1048576\t\t-2\n"
                             "/swap\\040dir/swapfile                   file\t\t2097152\t\t0\t\t-3\n";
    const auto p = lx::parse_proc_swaps(text);
    CHECK(p.header_ok);
    CHECK(p.malformed_rows == 0);
    REQUIRE(p.files.size() == 2);
    CHECK(p.files[0].name == "/dev/sda2");
    CHECK(p.files[0].allocated_mb == 8191);
    CHECK(p.files[0].current_usage_mb == 1024);
    CHECK(p.files[1].name == "/swap dir/swapfile");
    CHECK(p.files[1].allocated_mb == 2048);

    const auto r = lx::swap_report_linux(ok(text));
    CHECK(r.outcome == est::Outcome::ok);
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[0] == "swap|/dev/sda2|8191|1024|/proc/swaps");
    CHECK(r.rows[1] == "swap|/swap dir/swapfile|2048|0|/proc/swaps");
}

TEST_CASE("linux estate: a validated header-only /proc/swaps is zero rows and ok", "[hardware_linux_estate]") {
    const auto r = lx::swap_report_linux(ok(kSwapHeader));
    CHECK(r.outcome == est::Outcome::ok);
    CHECK(r.token.empty());
    CHECK(r.rows.empty());
    CHECK(lx::swap_report_linux(ok(std::string{kSwapHeader} + "\n\n")).outcome == est::Outcome::ok);
}

TEST_CASE("linux estate: a malformed swap line is counted, the valid rows are kept, the section is constrained",
          "[hardware_linux_estate]") {
    const std::string text = std::string{kSwapHeader} +
                             "/dev/sda2 partition 1024 0 -2\n"
                             "/dev/sdb1 partition lots 0 -2\n"
                             "/dev/sdc1 partition 1024\n"
                             "/dev/sdd1 partition 2048 -5 -2\n";
    lx::SwapParse p;
    REQUIRE_NOTHROW(p = lx::parse_proc_swaps(text));
    CHECK(p.malformed_rows == 3);
    REQUIRE(p.files.size() == 1);
    const auto r = lx::swap_report_linux(ok(text));
    CHECK(r.outcome == est::Outcome::constrained);
    CHECK(r.token == "linux:swap:malformed_rows");
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "swap|/dev/sda2|1|0|/proc/swaps");

    // a header followed only by malformed lines: zero rows, still constrained, never ok
    const auto only_bad = lx::swap_report_linux(ok(std::string{kSwapHeader} + "garbage\n"));
    CHECK(only_bad.outcome == est::Outcome::constrained);
    CHECK(only_bad.token == "linux:swap:malformed_rows");
    CHECK(only_bad.rows.empty());
}

TEST_CASE("linux estate: a /proc/swaps that is not recognised is unavailable, never an empty ok",
          "[hardware_linux_estate]") {
    for (const std::string& text : {std::string{}, std::string{"\n"}, std::string{"/dev/sda2 partition 1 0 -2\n"},
                                   std::string{"hello world\n"}}) {
        const auto r = lx::swap_report_linux(ok(text));
        INFO("text: " << text);
        CHECK(r.outcome == est::Outcome::unavailable);
        CHECK(r.token == "linux:swap:unrecognised");
        CHECK(r.rows.empty());
    }
    CHECK(lx::swap_report_linux(absent()).token == "linux:swap:absent");
    CHECK(lx::swap_report_linux(absent()).outcome == est::Outcome::unavailable);
    const auto failed_read = lx::swap_report_linux(failed());
    CHECK(failed_read.outcome == est::Outcome::unavailable);
    CHECK(failed_read.token == "linux:swap:read_failed");
    CHECK(failed_read.rows.empty());
}

TEST_CASE("linux estate: a refused /proc/swaps read is denied, never a failed read",
          "[hardware_linux_estate]") {
    const auto r = lx::swap_report_linux(denied());
    CHECK(r.outcome == est::Outcome::denied);
    CHECK(r.token == "linux:swap:denied");
    CHECK(r.rows.empty());
}

// -- read_dmi_snapshot: the untrusted start-up copy (#6782) -----------------------------------
//
// Real syscalls against a real temp tree: the symlink, non-regular and over-cap refusals are kernel
// open-flag behaviour an injected reader cannot show (precedent: test_posix_secure_read.cpp). Each case
// is a handful of tiny files, and the FIFO is never opened for a write, so nothing here can block.

#if !defined(_WIN32)
namespace {

void write_file(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}

/// A data_dir holding `dmi/`, as the packaged unit lays it out.
struct SnapshotTree {
    yuzu::test::TempDir tmp{"yuzu_test_hwdmi_"};
    fs::path dmi;
    SnapshotTree() : dmi(tmp.path / "dmi") {
        REQUIRE(fs::create_directories(dmi));
    }
    std::string dir() const { return tmp.path.string(); }
};

} // namespace

TEST_CASE("linux estate: read_dmi_snapshot reads a regular file", "[hardware_linux_estate][snapshot]") {
    SnapshotTree t;
    const std::string body = read_fixture_body();
    write_file(t.dmi / "DMI", body);
    const auto r = lx::read_dmi_snapshot(t.dir());
    REQUIRE(r);
    CHECK(*r == body);
    // a trailing separator on the configured directory still reaches the same file
    CHECK(lx::read_dmi_snapshot(t.dir() + "/") == r);
}

TEST_CASE("linux estate: read_dmi_snapshot refuses a link, a FIFO, a directory and a missing file",
          "[hardware_linux_estate][snapshot]") {
    SnapshotTree t;
    write_file(t.tmp.path / "elsewhere", "secret table");

    SECTION("DMI is a symlink") {
        fs::create_symlink(t.tmp.path / "elsewhere", t.dmi / "DMI");
        CHECK_FALSE(lx::read_dmi_snapshot(t.dir()));
    }
    SECTION("DMI is a FIFO (never opened for writing: the read must return)") {
        REQUIRE(::mkfifo((t.dmi / "DMI").c_str(), 0600) == 0);
        CHECK_FALSE(lx::read_dmi_snapshot(t.dir()));
    }
    SECTION("DMI is a directory") {
        REQUIRE(fs::create_directory(t.dmi / "DMI"));
        CHECK_FALSE(lx::read_dmi_snapshot(t.dir()));
    }
    SECTION("DMI does not exist") {
        CHECK_FALSE(lx::read_dmi_snapshot(t.dir()));
    }
    SECTION("the dmi directory is a symlink") {
        fs::remove_all(t.dmi);
        fs::create_directory(t.tmp.path / "real_dmi");
        write_file(t.tmp.path / "real_dmi" / "DMI", "table");
        fs::create_directory_symlink(t.tmp.path / "real_dmi", t.dmi);
        CHECK_FALSE(lx::read_dmi_snapshot(t.dir()));
    }
    SECTION("the dmi directory does not exist") {
        fs::remove_all(t.dmi);
        CHECK_FALSE(lx::read_dmi_snapshot(t.dir()));
    }
}

TEST_CASE("linux estate: read_dmi_snapshot reads at most 1 MiB", "[hardware_linux_estate][snapshot]") {
    SnapshotTree t;
    write_file(t.dmi / "DMI", std::string(lx::kTableCap, 'x'));
    const auto at_cap = lx::read_dmi_snapshot(t.dir());
    REQUIRE(at_cap);
    CHECK(at_cap->size() == lx::kTableCap);
    write_file(t.dmi / "DMI", std::string(lx::kTableCap + 1, 'x'));
    CHECK_FALSE(lx::read_dmi_snapshot(t.dir())); // refused whole, never a truncated table
}
#endif // !_WIN32

// -- the memory ladder -----------------------------------------------------------------------

namespace {

struct Calls {
    int table = 0, dmidecode = 0, meminfo = 0;
};

smbios::SmbiosTable two_dimms() {
    smbios::SmbiosTable t;
    t.memory_devices = {dimm(true, 4096), dimm(true, 4096, "DIMM_B1")};
    return t;
}

lx::MemoryLadder run_memory(Calls& c, std::optional<lx::TableRead> table, lx::DmidecodeRun run,
                            std::optional<std::string> meminfo) {
    return lx::memory_rows_linux(
        [&] {
            ++c.table;
            return table;
        },
        [&] {
            ++c.dmidecode;
            return run;
        },
        [&] {
            ++c.meminfo;
            return meminfo;
        });
}

constexpr const char* kDmidecodeOne =
    "Memory Device\n\tSize: 8 GB\n\tLocator: DIMM_X1\n\tType: DDR4\n\tSpeed: 2666 MT/s\n";

std::vector<std::string> skip_pairs(const std::vector<lx::Skip>& s) {
    std::vector<std::string> out;
    for (const auto& k : s)
        out.push_back(std::string{k.rung} + ":" + k.reason);
    return out;
}

} // namespace

TEST_CASE("linux estate: a complete table answers and no later rung is read", "[hardware_linux_estate][memory_ladder]") {
    Calls c;
    const auto r = run_memory(c, table_read(two_dimms()), {}, std::string{"MemTotal: 1 kB\n"});
    CHECK(r.rung == "table");
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[1] == "dimm|DIMM_B1|4096|DDR4|3200|Micron|MTA18ASF2G72PZ|0A1B2C3D");
    CHECK(r.skipped.empty());
    CHECK(c.table == 1);
    CHECK(c.dmidecode == 0);
    CHECK(c.meminfo == 0);
}

TEST_CASE("linux estate: an unread or incomplete table falls to dmidecode, which answers",
          "[hardware_linux_estate][memory_ladder]") {
    Calls unread;
    const auto a = run_memory(unread, std::nullopt, {false, "", kDmidecodeOne}, std::nullopt);
    CHECK(a.rung == "dmidecode");
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0] == "dimm|DIMM_X1|8192|DDR4|2666|-|-|-");
    CHECK(skip_pairs(a.skipped) == std::vector<std::string>{"table:table_unread"});
    CHECK(unread.meminfo == 0);

    Calls incomplete;
    auto t = two_dimms();
    t.entry_cap_hit = true;
    const auto b = run_memory(incomplete, table_read(t), {false, "", kDmidecodeOne}, std::nullopt);
    CHECK(b.rung == "dmidecode");
    CHECK(skip_pairs(b.skipped) == std::vector<std::string>{"table:table_incomplete"});
}

TEST_CASE("linux estate: a dmidecode that did not finish or found nothing falls to the meminfo total",
          "[hardware_linux_estate][memory_ladder]") {
    const std::string meminfo = "MemTotal:       16384000 kB\nMemFree: 1 kB\n";
    struct Case {
        lx::DmidecodeRun run;
        std::string skip;
    };
    const std::vector<Case> cases = {
        {{true, "", ""}, "dmidecode:tool_absent"},
        {{false, "exit_1", kDmidecodeOne}, "dmidecode:exit_1"},
        {{false, "output_truncated", kDmidecodeOne}, "dmidecode:output_truncated"},
        {{false, "timed_out", ""}, "dmidecode:timed_out"},
        {{false, "", "no size here\n"}, "dmidecode:no_dimm_rows"},
    };
    for (const auto& k : cases) {
        CAPTURE(k.skip);
        Calls c;
        const auto r = run_memory(c, std::nullopt, k.run, meminfo);
        CHECK(r.rung == "meminfo");
        REQUIRE(r.rows.size() == 1);
        CHECK(r.rows[0] == "dimm|total|16000|unknown|0|-|-|-");
        CHECK(skip_pairs(r.skipped) == std::vector<std::string>{"table:table_unread", k.skip});
        CHECK(c.meminfo == 1);
    }
}

TEST_CASE("linux estate: an unreadable meminfo total gives no rows and a skip", "[hardware_linux_estate][memory_ladder]") {
    for (const std::optional<std::string>& text :
         std::vector<std::optional<std::string>>{std::nullopt, "", "MemFree: 1 kB\n",
                                                 "MemTotal: 99999999999999999999999 kB\n",
                                                 "MemTotal: lots kB\n"}) {
        Calls c;
        const auto r = run_memory(c, std::nullopt, {true, "", ""}, text);
        CHECK(r.rows.empty());
        CHECK(r.rung.empty());
        CHECK(skip_pairs(r.skipped) ==
              std::vector<std::string>{"table:table_unread", "dmidecode:tool_absent", "meminfo:total_unread"});
    }
}

TEST_CASE("linux estate: parse_meminfo_total_mb reads the MemTotal line only", "[hardware_linux_estate][memory_ladder]") {
    CHECK(lx::parse_meminfo_total_mb("MemTotal:       16384000 kB\n") == 16000);
    CHECK(lx::parse_meminfo_total_mb("MemFree: 5 kB\nMemTotal: 2048 kB") == 2);
    CHECK(lx::parse_meminfo_total_mb("MemTotal: 2048\n") == 2);
    CHECK_FALSE(lx::parse_meminfo_total_mb("MemTotalX: 2048 kB\n"));
    CHECK_FALSE(lx::parse_meminfo_total_mb(""));
}

// -- the processors rows ---------------------------------------------------------------------

namespace {

constexpr const char* kCpuinfoTwoPackages =
    "processor\t: 0\nmodel name\t: Test CPU @ 2.00GHz\nphysical id\t: 0\nsiblings\t: 8\ncpu cores\t: 4\nstepping\t: 3\n\n"
    "processor\t: 1\nmodel name\t: Test CPU @ 2.00GHz\nphysical id\t: 1\nsiblings\t: 8\ncpu cores\t: 4\nstepping\t: 3\n";

std::string no_file(const std::string&) { return {}; }

} // namespace

TEST_CASE("linux estate: cpu rows read the table once and fill the sockets when the counts agree",
          "[hardware_linux_estate][cpu_ladder]") {
    int reads = 0;
    smbios::SmbiosTable t;
    t.processors = {cpu(true, "CPU0"), cpu(true, "CPU1")};
    const auto r = lx::cpu_rows_linux(kCpuinfoTwoPackages, no_file, [&] {
        ++reads;
        return table_read(t);
    });
    CHECK(reads == 1);
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[0] == "cpu|0|Test CPU @ 2.00GHz|4|8|2000|CPU0|3");
    CHECK(r.rows[1] == "cpu|1|Test CPU @ 2.00GHz|4|8|2000|CPU1|3");
    CHECK(r.skipped.empty());
}

TEST_CASE("linux estate: cpu rows keep '-' and name the skip when the table is unread or disagrees",
          "[hardware_linux_estate][cpu_ladder]") {
    const auto unread = lx::cpu_rows_linux(kCpuinfoTwoPackages, no_file, [] { return std::nullopt; });
    REQUIRE(unread.rows.size() == 2);
    CHECK(unread.rows[0] == "cpu|0|Test CPU @ 2.00GHz|4|8|2000|-|3");
    CHECK(unread.rows[1] == "cpu|1|Test CPU @ 2.00GHz|4|8|2000|-|3");
    CHECK(skip_pairs(unread.skipped) == std::vector<std::string>{"table:table_unread"});

    smbios::SmbiosTable one;
    one.processors = {cpu(true, "CPU0")};
    const auto differs = lx::cpu_rows_linux(kCpuinfoTwoPackages, no_file, [&] { return table_read(one); });
    REQUIRE(differs.rows.size() == 2);
    CHECK(differs.rows[0] == "cpu|0|Test CPU @ 2.00GHz|4|8|2000|-|3");
    CHECK(differs.rows[1] == "cpu|1|Test CPU @ 2.00GHz|4|8|2000|-|3");
    CHECK(skip_pairs(differs.skipped) == std::vector<std::string>{"table:sockets_unmatched"});
}

TEST_CASE("linux estate: cpu rows with no usable cpuinfo never read the table", "[hardware_linux_estate][cpu_ladder]") {
    int reads = 0;
    const auto r = lx::cpu_rows_linux("", no_file, [&] {
        ++reads;
        return std::optional<lx::TableRead>{};
    });
    CHECK(r.rows.empty());
    CHECK(r.skipped.empty());
    CHECK(reads == 0);
}
