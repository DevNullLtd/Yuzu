// test_os_info_parsers.cpp -- os_info_parsers.hpp, the plugin's pure decisions.
//
// Header-only and OS-free, so this runs on every host.
#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <string>
#include <vector>

#include <os_info_parsers.hpp>

using namespace yuzu::os_info;
using yuzu::agent::win::RegKeyValues;
using yuzu::agent::win::RegRead;
using yuzu::agent::win::RegValue;

namespace {

RegValue sz(std::string name, std::string text) {
    RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = kRegSz;
    v.text = std::move(text);
    return v;
}

RegValue dword(std::string name, std::uint64_t n) {
    RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = kRegDword;
    v.number = n;
    return v;
}

RegValue missing(std::string name, std::uint32_t err) {
    RegValue v;
    v.name = std::move(name);
    v.win_error = err;
    return v;
}

RegRead read_of(std::vector<RegValue> values) {
    RegRead r;
    r.status = yuzu::agent::BoundedStatus::Completed;
    r.keys.push_back(RegKeyValues{{}, 0, std::move(values)});
    return r;
}

WinCurrentVersion version_of(std::vector<RegValue> values) {
    return parse_current_version(read_of(std::move(values)));
}

} // namespace

TEST_CASE("parse_current_version: values, absent and failed fields", "[os_info][parsers][agent]") {
    auto bad_type = sz("UBR", "x"); // a string where a DWORD belongs
    auto too_short = sz("InstallDate", "");
    too_short.present = true;
    too_short.win_error = 13;
    const auto v = version_of({sz("ProductName", "Windows 10 Pro"), sz("CurrentBuildNumber", "19045"),
                               bad_type, missing("DisplayVersion", 2), missing("ReleaseId", 5),
                               too_short});
    CHECK(v.product_name.state == RegField::State::value);
    CHECK(v.product_name.text == "Windows 10 Pro");
    CHECK(v.build_number.text == "19045");
    CHECK(v.ubr.state == RegField::State::failed);
    CHECK(v.ubr.wrong_type);
    CHECK(v.display_version.state == RegField::State::absent);
    CHECK(v.release_id.state == RegField::State::failed);
    CHECK(v.release_id.win_error == 5);
    CHECK(v.install_date.state == RegField::State::failed);
    CHECK(v.install_date.win_error == 13);

    const auto d = version_of({dword("InstallDate", 1700000000), dword("UBR", 4780)});
    CHECK(d.install_date.state == RegField::State::value);
    CHECK(d.install_date.number == 1700000000);
    CHECK(d.ubr.number == 4780);
    // a name with no entry in the result is failed, never absent
    CHECK(d.product_name.state == RegField::State::failed);

    // present with 234 (ERROR_MORE_DATA): the reader capped it and returned no data, so it is failed
    auto capped = sz("DisplayVersion", "");
    capped.win_error = 234;
    const auto c = version_of({capped});
    CHECK(c.display_version.state == RegField::State::failed);
    CHECK(c.display_version.win_error == 234);
}

TEST_CASE("parse_current_version: a root error fails every field", "[os_info][parsers][agent]") {
    RegRead r = read_of({sz("ProductName", "Windows")});
    r.win_error = 5;
    const auto v = parse_current_version(r);
    CHECK(v.product_name.state == RegField::State::failed);
    CHECK(v.product_name.win_error == 5);
    CHECK(v.install_date.win_error == 5);
    CHECK(parse_time_zone_key_name(r).win_error == 5);
}

TEST_CASE("windows_os_name applies the Windows 11 correction", "[os_info][parsers][agent]") {
    CHECK(windows_os_name(version_of({sz("ProductName", "Windows 10 Pro"),
                                      sz("CurrentBuildNumber", "22631")})) == "Windows 11 Pro");
    CHECK(windows_os_name(version_of({sz("ProductName", "Windows 10 Pro"),
                                      sz("CurrentBuildNumber", "19045")})) == "Windows 10 Pro");
    CHECK(windows_os_name(version_of({sz("ProductName", "Windows 10 Pro"),
                                      sz("CurrentBuildNumber", "abc")})) == "Windows 10 Pro");
    CHECK(windows_os_name(version_of({sz("ProductName", ""), sz("CurrentBuildNumber", "22631")})) ==
          "Windows");
}

TEST_CASE("os_name and os_build answer their literals for absent and failed values, constrained only when failed",
          "[os_info][parsers][agent]") {
    for (const std::uint32_t err : {2u, 5u}) {
        const auto v = version_of({missing("ProductName", err), missing("CurrentBuildNumber", err),
                                   missing("UBR", err)});
        CHECK(windows_os_name(v) == "Windows");
        CHECK(windows_os_build(v) == "unknown");
        // an absent value is not a failure; a refused one is, with its code
        const std::string cause = err == 2 ? "" : "win32_5";
        CHECK(windows_os_name_cause(v) == cause);
        CHECK(windows_os_build_cause(v) == cause);
    }
    CHECK(windows_os_build(version_of({sz("CurrentBuildNumber", "22631"), dword("UBR", 3880)})) ==
          "22631.3880");
    CHECK(windows_os_build(version_of({sz("CurrentBuildNumber", "22631"), missing("UBR", 2)})) ==
          "22631.0");
}

TEST_CASE("os_name and os_build name the first failed field they read", "[os_info][parsers][agent]") {
    const auto ok = version_of({sz("ProductName", "Windows 10 Pro"), sz("CurrentBuildNumber", "19045"),
                                dword("UBR", 4780)});
    CHECK(windows_os_name_cause(ok).empty());
    CHECK(windows_os_build_cause(ok).empty());

    // UBR is read by os_build only; a failed UBR leaves the build with a zero revision
    const auto bad_ubr = version_of({sz("ProductName", "Windows 10 Pro"), sz("CurrentBuildNumber", "19045"),
                                     missing("UBR", 5)});
    CHECK(windows_os_name_cause(bad_ubr).empty());
    CHECK(windows_os_build_cause(bad_ubr) == "win32_5");
    CHECK(windows_os_build(bad_ubr) == "19045.0");

    // a build number the reader capped (234) fails both actions: os_name could not apply the
    // Windows 11 correction either
    auto capped = sz("CurrentBuildNumber", "");
    capped.win_error = 234;
    const auto capped_build = version_of({sz("ProductName", "Windows 10 Pro"), capped, dword("UBR", 1)});
    CHECK(windows_os_name_cause(capped_build) == "win32_234");
    CHECK(windows_os_build_cause(capped_build) == "win32_234");
    CHECK(windows_os_name(capped_build) == "Windows 10 Pro");
    CHECK(windows_os_build(capped_build) == "unknown");

    // the first failed field names the cause: ProductName before CurrentBuildNumber
    const auto both = version_of({missing("ProductName", 5), missing("CurrentBuildNumber", 13)});
    CHECK(windows_os_name_cause(both) == "win32_5");
    CHECK(windows_os_build_cause(both) == "win32_13");
    // a value of the wrong type is bad_value, and the token pairs with the action name
    const auto wrong = version_of({sz("ProductName", "Windows 10 Pro"), sz("CurrentBuildNumber", "19045"),
                                   sz("UBR", "x")});
    CHECK(windows_os_build_cause(wrong) == "bad_value");
    CHECK(fact_token("windows", "os_build", windows_os_build_cause(wrong)) ==
          "windows:os_info:os_build:bad_value");
}

TEST_CASE("windows_display_version: DisplayVersion, then ReleaseId, never past a failure",
          "[os_info][parsers][agent]") {
    auto f = windows_display_version(version_of({sz("DisplayVersion", "23H2"), sz("ReleaseId", "2009")}));
    CHECK(f.value == "23H2");
    CHECK(f.cause.empty());
    f = windows_display_version(version_of({missing("DisplayVersion", 2), sz("ReleaseId", "2009")}));
    CHECK(f.value == "2009");
    // DisplayVersion refused: no value and no fall to ReleaseId
    f = windows_display_version(version_of({missing("DisplayVersion", 5), sz("ReleaseId", "2009")}));
    CHECK(f.value.empty());
    CHECK(f.cause == "win32_5");
    f = windows_display_version(version_of({missing("DisplayVersion", 2), missing("ReleaseId", 2)}));
    CHECK(f.value.empty());
    CHECK(f.cause.empty());
}

TEST_CASE("install date and zone fields map to value, absent and failed facts",
          "[os_info][parsers][agent]") {
    auto f = windows_install_date(version_of({dword("InstallDate", 1700000000)}));
    CHECK(f.value == "1700000000");
    CHECK(f.cause.empty());
    f = windows_install_date(version_of({missing("InstallDate", 5)}));
    CHECK(f.value.empty());
    CHECK(f.cause == "win32_5");
    CHECK(fact_token("windows", "install_date", f.cause) == "windows:os_info:install_date:win32_5");
    f = windows_install_date(version_of({sz("InstallDate", "x")}));
    CHECK(f.cause == "bad_value");
    f = windows_install_date(version_of({missing("InstallDate", 2)}));
    CHECK(f.cause == "value_absent");

    f = string_field_fact(parse_time_zone_key_name(read_of({sz("TimeZoneKeyName", "GMT Standard Time")})),
                          "no_zone_name");
    CHECK(f.value == "GMT Standard Time");
    f = string_field_fact(parse_time_zone_key_name(read_of({missing("TimeZoneKeyName", 2)})),
                          "no_zone_name");
    CHECK(f.cause == "no_zone_name");
    f = string_field_fact(parse_time_zone_key_name(read_of({missing("TimeZoneKeyName", 5)})),
                          "no_zone_name");
    CHECK(f.cause == "win32_5");
}

TEST_CASE("zone_from_localtime_target", "[os_info][parsers][agent]") {
    CHECK(zone_from_localtime_target("/usr/share/zoneinfo/Europe/London") == "Europe/London");
    CHECK(zone_from_localtime_target("/var/db/timezone/zoneinfo/America/New_York") ==
          "America/New_York");
    CHECK(zone_from_localtime_target("../usr/share/zoneinfo/UTC") == "UTC");
    CHECK(zone_from_localtime_target("/etc/some/other/file").empty());
    CHECK(zone_from_localtime_target("/usr/share/zoneinfo/").empty());
    CHECK(zone_from_localtime_target("/usr/share/zoneinfo/posix/Europe/London") ==
          "posix/Europe/London");
    CHECK(zone_from_localtime_target("/usr/share/zoneinfo/right/UTC") == "right/UTC");
}

TEST_CASE("zone_from_etc_timezone", "[os_info][parsers][agent]") {
    CHECK(zone_from_etc_timezone("Europe/London\n") == "Europe/London");
    CHECK(zone_from_etc_timezone("  Etc/UTC \r\nsecond line\n") == "Etc/UTC");
    CHECK(zone_from_etc_timezone("").empty());
    CHECK(zone_from_etc_timezone("\n").empty());
    CHECK(zone_from_etc_timezone("Europe London\n").empty());
    CHECK(zone_from_etc_timezone(std::string_view("Europe/\0London", 14)).empty());
}

TEST_CASE("parse_proc_stat_btime", "[os_info][parsers][agent]") {
    std::string stat = "cpu  1 2 3\nintr 1";
    for (int i = 0; i < 4000; ++i)
        stat += " 0";
    stat += "\nctxt 5\nbtime 1700000123\nprocesses 9\n";
    CHECK(parse_proc_stat_btime(stat) == 1700000123);
    CHECK(parse_proc_stat_btime("btime 42\n") == 42);
    CHECK_FALSE(parse_proc_stat_btime("cpu 1\nctxt 5\n"));
    CHECK_FALSE(parse_proc_stat_btime("btime -5\n"));
    CHECK_FALSE(parse_proc_stat_btime("btime soon\n"));
    CHECK_FALSE(parse_proc_stat_btime("xbtime 5\n"));
}

TEST_CASE("filetime_to_unix_seconds", "[os_info][parsers][agent]") {
    CHECK(filetime_to_unix_seconds(116444736000000000LL) == 0);
    // 2023-11-14T22:13:20Z
    CHECK(filetime_to_unix_seconds(116444736000000000LL + 1700000000LL * 10000000LL) == 1700000000);
    CHECK_FALSE(filetime_to_unix_seconds(116444735999999999LL));
    CHECK_FALSE(filetime_to_unix_seconds(0));
}

TEST_CASE("boot_time_from_timeofday subtracts SleepTimeBias, not BootTimeBias", "[os_info][parsers][agent]") {
    constexpr std::int64_t kEpoch = 116444736000000000LL;
    constexpr std::int64_t kTick = 10000000LL;
    auto put = [](unsigned char* buf, std::size_t off, std::int64_t v) { std::memcpy(buf + off, &v, sizeof(v)); };
    unsigned char info[48]{};
    put(info, 0, kEpoch + 1700000000LL * kTick);  // BootTime
    put(info, 32, 5000LL * kTick);                // BootTimeBias: must not be read
    put(info, 40, 100LL * kTick);                 // SleepTimeBias
    CHECK(boot_time_from_timeofday(info, sizeof(info)) == std::optional<std::int64_t>{1699999900});
    put(info, 40, 0);
    CHECK(boot_time_from_timeofday(info, sizeof(info)) == std::optional<std::int64_t>{1700000000});
    CHECK_FALSE(boot_time_from_timeofday(info, 47));
    CHECK_FALSE(boot_time_from_timeofday(nullptr, 48));
    unsigned char pre_epoch[48]{};
    CHECK_FALSE(boot_time_from_timeofday(pre_epoch, sizeof(pre_epoch)));
}

TEST_CASE("fact_row cannot add a column or a row", "[os_info][parsers][agent]") {
    CHECK(fact_row("timezone", "Europe/London") == "timezone|Europe/London");
    CHECK(fact_row("timezone", "") == "timezone|-");
    const auto row = fact_row("timezone", "a|b\r\nc");
    CHECK(row.find('\n') == std::string::npos);
    CHECK(row.find('\r') == std::string::npos);
    CHECK(row == "timezone|a\\|b  c");
}

TEST_CASE("a fact's row key and status token are paired by the fact name",
          "[os_info][parsers][agent]") {
    // the two time facts answer under an `_epoch` key while their token names the fact
    CHECK(fact_row("last_boot", "1700000000") == "last_boot_epoch|1700000000");
    CHECK(fact_row("install_date", "") == "install_date_epoch|-");
    CHECK(fact_token("windows", "install_date", "win32_5") == "windows:os_info:install_date:win32_5");
    CHECK(fact_token("macos", "last_boot", "bad_value") == "macos:os_info:last_boot:bad_value");
    // every other fact answers under its own name
    CHECK(fact_row("os_display_version", "23H2") == "os_display_version|23H2");
    CHECK(fact_row("timezone", "UTC") == "timezone|UTC");
}

TEST_CASE("os_release_field", "[os_info][parsers][agent]") {
    const std::string_view text =
        "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nFOO_VERSION_ID=9\n";
    CHECK(os_release_field(text, "VERSION_ID") == "24.04");
    CHECK(os_release_field(text, "ID") == "ubuntu");
    CHECK(os_release_field(text, "PRETTY_NAME") == "Ubuntu 24.04 LTS");
    CHECK(os_release_field(text, "BUILD_ID").empty());
    CHECK(os_release_field("VERSION_ID=\"\"", "VERSION_ID").empty());
    CHECK(os_release_field("VERSION_ID=12", "VERSION_ID") == "12"); // no trailing newline
    // single quotes and CRLF line ends are valid os-release text
    CHECK(os_release_field("VERSION_ID='24.04'\n", "VERSION_ID") == "24.04");
    CHECK(os_release_field("VERSION_ID=\"24.04\"\r\nID=ubuntu\r\n", "VERSION_ID") == "24.04");
    CHECK(os_release_field("ID=ubuntu\r\n", "ID") == "ubuntu");
    CHECK(os_release_field("VERSION_ID='24.04\"\n", "VERSION_ID") == "'24.04\""); // unmatched pair kept
}

TEST_CASE("read_os_release_file reads the second file only when the first is missing",
          "[os_info][parsers][agent]") {
    enum class Got { ok, missing, refused };
    struct Row {
        Got etc, usr_lib, want;
        std::vector<std::string> asked;
    };
    const std::string etc = "/etc/os-release";
    const std::string lib = "/usr/lib/os-release";
    const std::vector<Row> rows{{Got::ok, Got::refused, Got::ok, {etc}},
                                {Got::missing, Got::ok, Got::ok, {etc, lib}},
                                {Got::missing, Got::refused, Got::refused, {etc, lib}},
                                {Got::missing, Got::missing, Got::missing, {etc, lib}},
                                {Got::refused, Got::ok, Got::refused, {etc}}};
    for (const auto& row : rows) {
        std::vector<std::string> asked;
        const auto got = read_os_release_file(
            [&](const char* path) {
                asked.emplace_back(path);
                return path == etc ? row.etc : row.usr_lib;
            },
            [](Got g) { return g == Got::missing; });
        CHECK(got == row.want);
        CHECK(asked == row.asked);
    }
}

TEST_CASE("support_end_facts reads the three declared fields", "[os_info][parsers][agent]") {
    const auto quoted =
        support_end_facts("ID=\"fedora\"\nVERSION_ID=\"41\"\nSUPPORT_END=\"2026-12-15\"\n");
    CHECK(quoted.os_id == "fedora");
    CHECK(quoted.version_id == "41");
    CHECK(quoted.support_end.value == "2026-12-15");
    CHECK(quoted.support_end.cause.empty());

    const auto bare = support_end_facts("ID=fedora\nVERSION_ID=41\nSUPPORT_END=2026-12-15\n");
    CHECK(bare.os_id == "fedora");
    CHECK(bare.version_id == "41");
    CHECK(bare.support_end.value == "2026-12-15");
    CHECK(bare.support_end.cause.empty());
}

TEST_CASE("support_end_facts: an OS that declares no date", "[os_info][parsers][agent]") {
    const auto f = support_end_facts("ID=debian\nVERSION_ID=\"13\"\n");
    CHECK(f.os_id == "debian");
    CHECK(f.version_id == "13");
    CHECK(f.support_end.value.empty());
    CHECK(f.support_end.cause.empty());
}

TEST_CASE("support_end_facts refuses a SUPPORT_END that is not a strict date",
          "[os_info][parsers][agent]") {
    for (const std::string_view text : {"SUPPORT_END=2026-13-01\n", "SUPPORT_END=2026-1-1\n",
                                        "SUPPORT_END=2026-12-15 (planned)\n"}) {
        const auto f = support_end_facts(text);
        CHECK(f.support_end.value.empty());
        CHECK(f.support_end.cause == "bad_value");
    }
}

TEST_CASE("support_end_facts with no ID", "[os_info][parsers][agent]") {
    const auto f = support_end_facts("VERSION_ID=41\nSUPPORT_END=2026-12-15\n");
    CHECK(f.os_id.empty());
    CHECK(f.version_id == "41");
    CHECK(f.support_end.value == "2026-12-15");
}

TEST_CASE("zone_fact", "[os_info][parsers][agent]") {
    CHECK(zone_fact("Europe/London").value == "Europe/London");
    CHECK(zone_fact("Europe/London").cause.empty());
    CHECK(zone_fact("").cause == "no_zone_name");
    CHECK(fact_token("linux", "timezone", zone_fact("").cause) == "linux:os_info:timezone:no_zone_name");
}
