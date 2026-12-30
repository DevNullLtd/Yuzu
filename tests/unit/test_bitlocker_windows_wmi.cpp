/**
 * test_bitlocker_windows_wmi.cpp -- bitlocker_windows_wmi.hpp: the pure mapping from
 * Win32_EncryptableVolume rows and GetConversionStatus()/GetEncryptionMethod() results to the
 * AM-12 `encryption|<volume>|<state>|<method>` row.
 *
 * Portable and unguarded: the header takes plain std::map<std::string, std::string> rows with no
 * COM or <windows.h> dependency, so this TU runs on every leg. Fixture rows are constructed to
 * the documented WMI property shapes; the method calls go through an injected executor.
 */
#include "bitlocker_windows_wmi.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <protection_row_schema.hpp>

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::bitlocker::windows;

TEST_CASE("parse_encryptable_volumes maps a full WMI row", "[agent][bitlocker_windows_wmi]") {
    std::vector<WmiRow> rows = {
        {{"DeviceID", R"(\\?\Volume{7263f4b6-1234-5678-9abc-def012345678}\)"},
         {"DriveLetter", "C:"},
         {"ProtectionStatus", "1"}},
    };
    auto volumes = parse_encryptable_volumes(rows);
    REQUIRE(volumes.size() == 1);
    CHECK(volumes[0].device_id == R"(\\?\Volume{7263f4b6-1234-5678-9abc-def012345678}\)");
    CHECK(volumes[0].drive_letter == "C:");
    CHECK(volumes[0].protection_status_raw == "1");
}

TEST_CASE("parse_encryptable_volumes keeps a row missing DeviceID, with an empty device id",
          "[agent][bitlocker_windows_wmi]") {
    std::vector<WmiRow> rows = {
        {{"DriveLetter", "D:"}, {"ProtectionStatus", "0"}},
        {{"DeviceID", ""}, {"DriveLetter", "E:"}, {"ProtectionStatus", "0"}},
    };
    const auto volumes = parse_encryptable_volumes(rows);
    REQUIRE(volumes.size() == 2);
    CHECK(volumes[0].device_id.empty());
    CHECK(volumes[0].drive_letter == "D:");
    CHECK(volumes[1].device_id.empty());
    CHECK(volumes[1].drive_letter == "E:");
}

TEST_CASE("parse_encryptable_volumes tolerates a row missing DriveLetter/ProtectionStatus",
          "[agent][bitlocker_windows_wmi]") {
    std::vector<WmiRow> rows = {
        {{"DeviceID", R"(\\?\Volume{aaaaaaaa-0000-0000-0000-000000000000}\)"}},
    };
    auto volumes = parse_encryptable_volumes(rows);
    REQUIRE(volumes.size() == 1);
    CHECK(volumes[0].drive_letter.empty());
    CHECK(volumes[0].protection_status_raw.empty());
}

TEST_CASE("build_volume_object_path doubles every backslash for the WQL string literal",
          "[agent][bitlocker_windows_wmi]") {
    auto path = build_volume_object_path(R"(\\?\Volume{GUID}\)");
    CHECK(path == R"(Win32_EncryptableVolume.DeviceID="\\\\?\\Volume{GUID}\\")");
}

TEST_CASE("encryption_state: every (conversion, protection) pair", "[agent][bitlocker_windows_wmi]") {
    struct Case {
        std::string_view conversion;
        std::string_view protection;
        std::string_view state;
    };
    for (const auto& c : {
             Case{"0", "0", "not_encrypted"},   Case{"0", "1", "not_encrypted"},
             Case{"0", "2", "not_encrypted"},   Case{"1", "1", "encrypted"},
             Case{"1", "0", "suspended"},       Case{"1", "2", "unknown"},
             Case{"1", "", "unknown"},          Case{"2", "1", "encrypting"},
             Case{"4", "0", "encrypting"},      Case{"3", "1", "decrypting"},
             Case{"5", "0", "decrypting"},      Case{"", "1", "unknown"},
             Case{"6", "1", "unknown"},         Case{"x", "1", "unknown"}}) {
        CAPTURE(c.conversion, c.protection);
        CHECK(encryption_state(c.conversion, c.protection) == c.state);
        CHECK(yuzu::shared::protection_in(yuzu::shared::kProtectionEncryptionStates, c.state));
    }
}

TEST_CASE("encryption_method_token: the documented table and out-of-range values",
          "[agent][bitlocker_windows_wmi]") {
    const std::pair<std::string_view, std::string_view> table[] = {
        {"0", "-"},         {"1", "aes_128_diffuser"}, {"2", "aes_256_diffuser"},
        {"3", "aes_128"},   {"4", "aes_256"},          {"5", "hardware"},
        {"6", "xts_aes_128"}, {"7", "xts_aes_256"},    {"8", "-"},
        {"9", "-"},         {"", "-"},                 {"-1", "-"}};
    for (const auto& [raw, token] : table) {
        CAPTURE(raw);
        CHECK(encryption_method_token(raw) == token);
        CHECK(yuzu::shared::protection_method_ok(token));
    }
}

TEST_CASE("parse_conversion_status reads the status only from a successful call",
          "[agent][bitlocker_windows_wmi]") {
    CHECK(parse_conversion_status({{"ReturnValue", "0"}, {"ConversionStatus", "1"}}) == "1");
    CHECK(parse_conversion_status({}).empty());
    CHECK(parse_conversion_status({{"ConversionStatus", "1"}}).empty()); // no ReturnValue
    CHECK(parse_conversion_status({{"ReturnValue", "2150694912"}, {"ConversionStatus", "0"}})
              .empty()); // the method itself failed
    CHECK(parse_conversion_status({{"ReturnValue", "0"}}).empty());
}

TEST_CASE("parse_encryption_method reads the method only from a successful call",
          "[agent][bitlocker_windows_wmi]") {
    CHECK(parse_encryption_method({{"ReturnValue", "0"}, {"EncryptionMethod", "7"}}) ==
          "xts_aes_256");
    CHECK(parse_encryption_method({}) == "-");
    CHECK(parse_encryption_method({{"EncryptionMethod", "7"}}) == "-");
    CHECK(parse_encryption_method({{"ReturnValue", "5"}, {"EncryptionMethod", "7"}}) == "-");
    CHECK(parse_encryption_method({{"ReturnValue", "0"}}) == "-");
}

TEST_CASE("volume_id: the drive letter, else the brace-less GUID, else none",
          "[agent][bitlocker_windows_wmi]") {
    EncryptableVolume vol;
    vol.device_id = R"(\\?\Volume{7263f4b6-1234-5678-9abc-def012345678}\)";
    vol.drive_letter = "C:";
    CHECK(volume_id(vol) == "C:");

    vol.drive_letter.clear(); // a volume with no letter
    CHECK(volume_id(vol) == "7263f4b6-1234-5678-9abc-def012345678");

    vol.drive_letter = "CC"; // not a drive
    CHECK(volume_id(vol) == "7263f4b6-1234-5678-9abc-def012345678");

    vol.drive_letter.clear();
    for (const char* bad : {R"(\\?\Volume\)", R"(\\?\Volume{}\)", R"(\\?\Volume{a b}\)",
                            R"(\\?\Volume}x{\)", "no-braces"}) {
        vol.device_id = bad;
        CAPTURE(bad);
        CHECK_FALSE(volume_id(vol).has_value());
    }
}

TEST_CASE("is_permission_denied reads the refusal HRESULTs of a wmi_bounded token",
          "[agent][bitlocker_windows_wmi]") {
    // WBEM_E_ACCESS_DENIED at connect and at query, and E_ACCESSDENIED.
    CHECK(is_permission_denied(std::optional<std::string>{"wmi_connect_failed_0x80041003"}));
    CHECK(is_permission_denied(std::optional<std::string>{"wmi_query_failed_0x80041003"}));
    CHECK(is_permission_denied(std::optional<std::string>{"wmi_next_failed_0x80070005"}));
}

TEST_CASE("is_permission_denied is false for an unrelated error or no error",
          "[agent][bitlocker_windows_wmi]") {
    CHECK_FALSE(is_permission_denied(std::optional<std::string>{"wmi_deadline_exceeded"}));
    CHECK_FALSE(is_permission_denied(std::optional<std::string>{"wmi_connect_failed_0x8004100E"}));
    CHECK_FALSE(is_permission_denied(std::nullopt));
}

TEST_CASE("a failed volume query is typed by its cause", "[agent][bitlocker_windows_wmi]") {
    using Answer = std::pair<YuzuResultStatus, std::string_view>;
    CHECK(query_failure("wmi_deadline_exceeded", 0) ==
          Answer{YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:deadline_exceeded"});
    CHECK(query_failure("wmi_query_failed_0x80041003", 0) ==
          Answer{YUZU_RESULT_STATUS_PERMISSION_DENIED, "bitlocker:access_denied"});
    for (const char* absent : {"wmi_connect_failed_0x8004100e", "wmi_query_failed_0x80041010",
                               "wmi_next_failed_0x80041010"}) {
        CAPTURE(absent);
        CHECK(query_failure(absent, 0) ==
              Answer{YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:wmi_class_absent"});
    }
    // after a row came back the class is not missing
    CHECK(query_failure("wmi_next_failed_0x80041010", 1) ==
          Answer{YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:wmi_query_failed"});
    CHECK(query_failure("wmi_query_failed_0x80041001", 0) ==
          Answer{YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:wmi_query_failed"});
}

TEST_CASE("a method call cut by the WMI deadline is noted", "[agent][bitlocker_windows_wmi]") {
    bool deadline_hit = false;
    CHECK_FALSE(method_row("wmi_next_failed_0x80041001", {}, deadline_hit).has_value());
    CHECK_FALSE(method_row(std::nullopt, {}, deadline_hit).has_value());
    CHECK(method_row(std::nullopt, {{{"ReturnValue", "0"}}}, deadline_hit).has_value());
    CHECK_FALSE(deadline_hit);
    CHECK_FALSE(method_row("wmi_deadline_exceeded", {}, deadline_hit).has_value());
    CHECK(deadline_hit);
    // a later answered call does not clear it
    CHECK(method_row(std::nullopt, {{{"ReturnValue", "0"}}}, deadline_hit).has_value());
    CHECK(deadline_hit);
}

namespace {

// Records every (object_path, method_name) call it receives and returns a
// canned row per method name, or std::nullopt for a name with no entry.
struct RecordingExecutor {
    std::vector<std::pair<std::string, std::string>> calls;
    std::map<std::string, WmiRow> responses;

    std::optional<WmiRow> operator()(const std::string& object_path,
                                     const std::string& method_name) {
        calls.emplace_back(object_path, method_name);
        auto it = responses.find(method_name);
        if (it == responses.end())
            return std::nullopt;
        return it->second;
    }
};

} // namespace


namespace {

EncryptableVolume volume(std::string drive, std::string protection, std::string guid = "bbbbbbbb-0000-0000-0000-000000000000") {
    EncryptableVolume v;
    v.device_id = "\\\\?\\Volume{" + guid + "}\\";
    v.drive_letter = std::move(drive);
    v.protection_status_raw = std::move(protection);
    return v;
}

} // namespace

TEST_CASE("after one method call is cut by the deadline, no further call is made",
          "[agent][bitlocker_windows_wmi]") {
    struct Result {
        std::optional<std::string> error;
        std::vector<WmiRow> rows;
    };
    int calls = 0;
    bool deadline_hit = false;
    const auto answer = [&](std::optional<std::string> error) {
        return bounded_method_row(
            [&] {
                ++calls;
                return Result{error, {{{"ReturnValue", "0"}}}};
            },
            deadline_hit);
    };
    CHECK(answer(std::nullopt).has_value());
    CHECK_FALSE(answer("wmi_next_failed_0x80041001").has_value()); // another failure stops nothing
    CHECK_FALSE(answer("wmi_deadline_exceeded").has_value());
    CHECK(deadline_hit);
    CHECK(calls == 3);
    CHECK_FALSE(answer(std::nullopt).has_value());
    CHECK(calls == 3);
}

TEST_CASE("acquire_volume_row: calls both methods by their documented names, on the volume's path",
          "[agent][bitlocker_windows_wmi]") {
    const auto vol = volume("C:", "1");
    RecordingExecutor exec;
    exec.responses["GetConversionStatus"] = {{"ReturnValue", "0"}, {"ConversionStatus", "1"}};
    exec.responses["GetEncryptionMethod"] = {{"ReturnValue", "0"}, {"EncryptionMethod", "6"}};

    yuzu::shared::ConstraintAccumulator constraint;
    CHECK(acquire_volume_row(vol, std::ref(exec), constraint) == "encryption|C:|encrypted|xts_aes_128");
    CHECK_FALSE(constraint.any_failure());

    REQUIRE(exec.calls.size() == 2);
    CHECK(exec.calls[0].first == build_volume_object_path(vol.device_id));
    CHECK(exec.calls[0].second == "GetConversionStatus");
    CHECK(exec.calls[1].first == build_volume_object_path(vol.device_id));
    CHECK(exec.calls[1].second == "GetEncryptionMethod");
}

TEST_CASE("acquire_volume_row: a failed method call degrades only its own field, and constrains",
          "[agent][bitlocker_windows_wmi]") {
    RecordingExecutor no_method;
    no_method.responses["GetConversionStatus"] = {{"ReturnValue", "0"}, {"ConversionStatus", "1"}};
    yuzu::shared::ConstraintAccumulator method_missing;
    CHECK(acquire_volume_row(volume("E:", "1"), std::ref(no_method), method_missing) ==
          "encryption|E:|encrypted|-");
    CHECK(method_missing.reason() == "bitlocker:volume_method_failed");

    RecordingExecutor no_conversion;
    no_conversion.responses["GetEncryptionMethod"] = {{"ReturnValue", "0"},
                                                      {"EncryptionMethod", "6"}};
    yuzu::shared::ConstraintAccumulator conversion_missing;
    CHECK(acquire_volume_row(volume("F:", "0"), std::ref(no_conversion), conversion_missing) ==
          "encryption|F:|unknown|xts_aes_128");
    CHECK(conversion_missing.reason() == "bitlocker:volume_method_failed");
}

TEST_CASE("acquire_volume_row: a method that returns an error code or no value is a failed read",
          "[agent][bitlocker_windows_wmi]") {
    const WmiRow good{{"ReturnValue", "0"}, {"ConversionStatus", "1"}};
    for (const WmiRow& bad : {WmiRow{{"ReturnValue", "2147942405"}, {"ConversionStatus", "1"}},
                              WmiRow{{"ReturnValue", "0"}}, WmiRow{{"ConversionStatus", "1"}}}) {
        RecordingExecutor exec;
        exec.responses["GetConversionStatus"] = bad;
        exec.responses["GetEncryptionMethod"] = {{"ReturnValue", "0"}, {"EncryptionMethod", "6"}};
        yuzu::shared::ConstraintAccumulator constraint;
        CHECK(acquire_volume_row(volume("C:", "1"), std::ref(exec), constraint) ==
              "encryption|C:|unknown|xts_aes_128");
        CHECK(constraint.reason() == "bitlocker:volume_method_failed");
    }

    // A code outside the tables is an answer, not a failed read.
    RecordingExecutor unlisted;
    unlisted.responses["GetConversionStatus"] = good;
    unlisted.responses["GetEncryptionMethod"] = {{"ReturnValue", "0"}, {"EncryptionMethod", "99"}};
    yuzu::shared::ConstraintAccumulator clean;
    CHECK(acquire_volume_row(volume("C:", "1"), std::ref(unlisted), clean) ==
          "encryption|C:|encrypted|-");
    CHECK_FALSE(clean.any_failure());
}

TEST_CASE("acquire_volume_row: a volume with no id gets no row and no WMI call",
          "[agent][bitlocker_windows_wmi]") {
    EncryptableVolume vol;
    vol.device_id = "no-braces";
    RecordingExecutor exec;
    yuzu::shared::ConstraintAccumulator constraint;
    CHECK_FALSE(acquire_volume_row(vol, std::ref(exec), constraint).has_value());
    CHECK(exec.calls.empty());
}

TEST_CASE("acquire_state_rows: every emitted row is accepted by the schema",
          "[agent][bitlocker_windows_wmi]") {
    RecordingExecutor exec;
    exec.responses["GetConversionStatus"] = {{"ReturnValue", "0"}, {"ConversionStatus", "1"}};
    exec.responses["GetEncryptionMethod"] = {{"ReturnValue", "0"}, {"EncryptionMethod", "7"}};
    yuzu::shared::ConstraintAccumulator constraint;
    const auto rows = acquire_state_rows({volume("C:", "1"), volume("", "1")}, std::ref(exec), constraint);

    REQUIRE(rows == std::vector<std::string>{
                        "encryption|C:|encrypted|xts_aes_256",
                        "encryption|bbbbbbbb-0000-0000-0000-000000000000|encrypted|xts_aes_256"});
    CHECK_FALSE(constraint.any_failure());
    for (const auto& row : rows) {
        const auto first = row.find('|');
        const auto second = row.find('|', first + 1);
        const auto third = row.find('|', second + 1);
        CHECK(yuzu::shared::protection_volume_id_ok(row.substr(first + 1, second - first - 1)));
        CHECK(yuzu::shared::protection_in(yuzu::shared::kProtectionEncryptionStates,
                                          row.substr(second + 1, third - second - 1)));
        CHECK(yuzu::shared::protection_method_ok(row.substr(third + 1)));
    }
}

TEST_CASE("acquire_state_rows: a volume without an id is skipped and the answer constrained",
          "[agent][bitlocker_windows_wmi]") {
    RecordingExecutor exec;
    exec.responses["GetConversionStatus"] = {{"ReturnValue", "0"}, {"ConversionStatus", "0"}};
    exec.responses["GetEncryptionMethod"] = {{"ReturnValue", "0"}, {"EncryptionMethod", "0"}};
    EncryptableVolume bad;
    bad.device_id = "no-braces";
    yuzu::shared::ConstraintAccumulator constraint;
    const auto rows = acquire_state_rows({bad, volume("D:", "1")}, std::ref(exec), constraint);
    CHECK(rows == std::vector<std::string>{"encryption|D:|not_encrypted|-"});
    CHECK(constraint.reason() == "bitlocker:volume_id_unreadable");
}

TEST_CASE("acquire_state_rows: a WMI row with no DeviceID gets no row, no WMI call, and constrains",
          "[agent][bitlocker_windows_wmi]") {
    RecordingExecutor exec;
    yuzu::shared::ConstraintAccumulator constraint;
    const auto rows = acquire_state_rows(
        parse_encryptable_volumes({{{"DriveLetter", "D:"}, {"ProtectionStatus", "1"}}}),
        std::ref(exec), constraint);
    CHECK(rows.empty());
    CHECK(exec.calls.empty());
    CHECK(constraint.reason() == "bitlocker:volume_id_unreadable");
}

TEST_CASE("acquire_state_rows: no volumes is an empty, unconstrained answer",
          "[agent][bitlocker_windows_wmi]") {
    RecordingExecutor exec;
    yuzu::shared::ConstraintAccumulator constraint;
    CHECK(acquire_state_rows({}, std::ref(exec), constraint).empty());
    CHECK_FALSE(constraint.any_failure());
}

TEST_CASE("acquire_state_rows: the row cap holds at the schema's limit and constrains past it",
          "[agent][bitlocker_windows_wmi]") {
    const auto volumes = [](std::size_t n) {
        std::vector<EncryptableVolume> v;
        for (std::size_t i = 0; i < n; ++i)
            v.push_back(volume("", "1", "guid-" + std::to_string(i)));
        return v;
    };
    RecordingExecutor exec;
    exec.responses["GetConversionStatus"] = {{"ReturnValue", "0"}, {"ConversionStatus", "0"}};
    exec.responses["GetEncryptionMethod"] = {{"ReturnValue", "0"}, {"EncryptionMethod", "0"}};
    yuzu::shared::ConstraintAccumulator at_cap;
    CHECK(acquire_state_rows(volumes(yuzu::shared::kProtectionMaxVolumes), std::ref(exec), at_cap)
              .size() == yuzu::shared::kProtectionMaxVolumes);
    CHECK_FALSE(at_cap.any_failure());

    yuzu::shared::ConstraintAccumulator over_cap;
    CHECK(acquire_state_rows(volumes(yuzu::shared::kProtectionMaxVolumes + 1), std::ref(exec), over_cap)
              .size() == yuzu::shared::kProtectionMaxVolumes);
    CHECK(over_cap.reason() == "bitlocker:volume_rows_capped");
}
