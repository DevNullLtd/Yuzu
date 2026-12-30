/**
 * bitlocker_windows_wmi.hpp -- pure WMI-row -> AM-12 `encryption` row mapping for the bitlocker
 * plugin's Windows leg.
 *
 * The acquisition call sites (bitlocker_plugin.cpp, _WIN32 branch) run two kinds of WMI operation
 * against root\CIMV2\Security\MicrosoftVolumeEncryption:
 *   - a query enumerating Win32_EncryptableVolume (DeviceID, DriveLetter, ProtectionStatus), one
 *     row per volume;
 *   - per volume, a GetConversionStatus() and a GetEncryptionMethod() method call.
 *
 * Everything downstream of those raw results is pure and lives here, so it is fixture-testable
 * without a live WMI provider. This header has no <windows.h>/COM dependency and takes plain
 * std::map<std::string, std::string> rows, the shape yuzu::shared::wmi::WmiRow aliases
 * (agents/shared/wmi_bounded.hpp), so it and its test compile and run on every host.
 *
 * Each volume answers one row of the daily-sync protection schema
 * (agents/shared/protection_row_schema.hpp):
 *
 *   encryption|<volume>|<state>|<method>
 *
 *   volume  the drive letter (`C:`), else the brace-less GUID of the DeviceID; a volume with
 *           neither is not reported and the answer is constrained
 *   state   from GetConversionStatus and ProtectionStatus: not_encrypted, encrypted, suspended,
 *           encrypting, decrypting; unknown when a call failed or a value is outside the table
 *   method  from GetEncryptionMethod: one lower-case token, `-` when the call failed or names none
 *
 * A failed method call degrades only its own field, never the other's, nothing is guessed, and the
 * answer is constrained (`bitlocker:volume_method_failed`).
 *
 * acquire_volume_row() takes the two method calls as an injected executor, so the wiring itself
 * (does GetEncryptionMethod's result reach the row) is testable with canned rows.
 */
#pragma once

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <yuzu/plugin.h> // YuzuResultStatus

#include <constraint_accumulator.hpp>
#include <protection_row_schema.hpp>
#include <wmi_error_token.hpp>

namespace yuzu::bitlocker::windows {

using WmiRow = std::map<std::string, std::string>;

/// One BitLocker-encryptable volume, as reported by Win32_EncryptableVolume.
struct EncryptableVolume {
    std::string device_id;             // e.g. "\\?\Volume{GUID}\" — WMI's own escaping
    std::string drive_letter;          // e.g. "C:"
    std::string protection_status_raw; // WMI ProtectionStatus, as a decimal string
};

/// Parse the rows a run_bounded_wmi_query() over Win32_EncryptableVolume
/// returns into typed volume records, one per row. A row missing DeviceID keeps an empty
/// `device_id`: there is nothing to key the follow-up GetConversionStatus call on, so
/// acquire_state_rows reports the volume as unreadable instead of the answer silently lacking it.
/// Missing DriveLetter/ProtectionStatus are tolerated and reported
/// honestly (empty drive / "Protection Unknown").
inline std::vector<EncryptableVolume> parse_encryptable_volumes(const std::vector<WmiRow>& rows) {
    std::vector<EncryptableVolume> out;
    out.reserve(rows.size());
    for (const auto& row : rows) {
        EncryptableVolume vol;
        if (auto it = row.find("DeviceID"); it != row.end())
            vol.device_id = it->second;
        if (auto it = row.find("DriveLetter"); it != row.end())
            vol.drive_letter = it->second;
        if (auto it = row.find("ProtectionStatus"); it != row.end())
            vol.protection_status_raw = it->second;
        out.push_back(std::move(vol));
    }
    return out;
}

/// Build the WMI object path for a per-volume GetConversionStatus() method
/// call from its DeviceID, escaping the value for embedding inside a WQL
/// object-path string literal (every backslash doubled). DeviceID values
/// look like `\\?\Volume{GUID}\`, giving
/// `Win32_EncryptableVolume.DeviceID="\\\\?\\Volume{GUID}\\"`.
inline std::string build_volume_object_path(const std::string& device_id) {
    std::string escaped;
    escaped.reserve(device_id.size() * 2);
    for (char c : device_id) {
        if (c == '\\')
            escaped += "\\\\";
        else
            escaped += c;
    }
    return "Win32_EncryptableVolume.DeviceID=\"" + escaped + "\"";
}

/// The row's volume: the drive letter (`C:`), else the brace-less GUID of the DeviceID
/// (`\\?\Volume{GUID}\`), else nullopt. Both must pass the schema's volume grammar.
[[nodiscard]] inline std::optional<std::string> volume_id(const EncryptableVolume& vol) {
    if (vol.drive_letter.size() == 2 && vol.drive_letter[1] == ':' &&
        yuzu::shared::protection_volume_id_ok(vol.drive_letter))
        return vol.drive_letter;
    const auto open = vol.device_id.find('{');
    const auto close = vol.device_id.find('}', open == std::string::npos ? 0 : open);
    if (open == std::string::npos || close == std::string::npos)
        return std::nullopt;
    std::string guid = vol.device_id.substr(open + 1, close - open - 1);
    if (!yuzu::shared::protection_volume_id_ok(guid))
        return std::nullopt;
    return guid;
}

/// GetConversionStatus's ConversionStatus out param (MS docs: 0 FullyDecrypted, 1 FullyEncrypted,
/// 2 EncryptionInProgress, 3 DecryptionInProgress, 4 EncryptionPaused, 5 DecryptionPaused) as the
/// row's state. `conversion` is empty when the call failed; `protection` is ProtectionStatus
/// (0 off, 1 on, 2 unknown). A fully encrypted volume with protection off is `suspended`, one
/// with any other protection value is `unknown`.
[[nodiscard]] inline std::string_view encryption_state(std::string_view conversion,
                                                       std::string_view protection) {
    if (conversion == "0")
        return "not_encrypted";
    if (conversion == "1") {
        if (protection == "1")
            return "encrypted";
        return protection == "0" ? "suspended" : "unknown";
    }
    if (conversion == "2" || conversion == "4")
        return "encrypting";
    if (conversion == "3" || conversion == "5")
        return "decrypting";
    return "unknown";
}

/// A GetConversionStatus() result row to its ConversionStatus value, or empty when the row has
/// no ReturnValue of 0 (the method itself failed) or no ConversionStatus: never a guessed state.
[[nodiscard]] inline std::string parse_conversion_status(const WmiRow& row) {
    if (auto it = row.find("ReturnValue"); it == row.end() || it->second != "0")
        return {};
    if (auto it = row.find("ConversionStatus"); it != row.end())
        return it->second;
    return {};
}

/// GetEncryptionMethod's EncryptionMethod out param (MS docs: 0 NONE, 1 AES_128_WITH_DIFFUSER,
/// 2 AES_256_WITH_DIFFUSER, 3 AES_128, 4 AES_256, 5 HARDWARE_ENCRYPTION, 6 XTS_AES_128,
/// 7 XTS_AES_256, 8 UNKNOWN) as one lower-case method token; `-` for none, unknown and any
/// value outside the table.
[[nodiscard]] inline std::string_view encryption_method_token(std::string_view raw) {
    if (raw == "1")
        return "aes_128_diffuser";
    if (raw == "2")
        return "aes_256_diffuser";
    if (raw == "3")
        return "aes_128";
    if (raw == "4")
        return "aes_256";
    if (raw == "5")
        return "hardware";
    if (raw == "6")
        return "xts_aes_128";
    if (raw == "7")
        return "xts_aes_256";
    return "-";
}

/// A GetEncryptionMethod() result row to its token; `-` when the row has no ReturnValue of 0 or
/// no EncryptionMethod.
[[nodiscard]] inline std::string_view parse_encryption_method(const WmiRow& row) {
    if (auto it = row.find("ReturnValue"); it == row.end() || it->second != "0")
        return "-";
    if (auto it = row.find("EncryptionMethod"); it != row.end())
        return encryption_method_token(it->second);
    return "-";
}

/// Whether a method call answered: a result row with a ReturnValue of 0 that carries `out_param`. A
/// value outside the tables above is an answer; a call with no such row is a failed read.
[[nodiscard]] inline bool method_answered(const std::optional<WmiRow>& row,
                                          const std::string& out_param) {
    if (!row)
        return false;
    const auto code = row->find("ReturnValue");
    return code != row->end() && code->second == "0" && row->contains(out_param);
}

/// One volume's row, or nullopt when the volume has no DeviceID or no id the schema accepts, before
/// any WMI call. `exec_method(
/// object_path, method_name)` returns the method call's single out-parameter row, or nullopt on
/// any transport or call failure (the real call site logs it). Both methods are called, so a
/// failure of one never suppresses the other's field; either failure records a token on
/// `constraint`.
template <typename MethodExecutor>
[[nodiscard]] inline std::optional<std::string>
acquire_volume_row(const EncryptableVolume& vol, MethodExecutor&& exec_method,
                   yuzu::shared::ConstraintAccumulator& constraint) {
    if (vol.device_id.empty())
        return std::nullopt;
    const auto id = volume_id(vol);
    if (!id)
        return std::nullopt;
    const auto object_path = build_volume_object_path(vol.device_id);
    const auto conversion_row = exec_method(object_path, std::string("GetConversionStatus"));
    const auto method_row = exec_method(object_path, std::string("GetEncryptionMethod"));
    if (!method_answered(conversion_row, "ConversionStatus") ||
        !method_answered(method_row, "EncryptionMethod"))
        constraint.add_failure("bitlocker:volume_method_failed");
    const std::string_view state = encryption_state(
        conversion_row ? parse_conversion_status(*conversion_row) : std::string{},
        vol.protection_status_raw);
    const std::string_view method = method_row ? parse_encryption_method(*method_row) : "-";
    std::string row = "encryption|" + *id + "|";
    row += state;
    row += '|';
    row += method;
    return row;
}

/// The rows of every volume the schema can carry. A volume without an id is skipped and a
/// volume past the schema's row cap ends the walk; each records a closed token on `constraint`.
template <typename MethodExecutor>
[[nodiscard]] inline std::vector<std::string>
acquire_state_rows(const std::vector<EncryptableVolume>& volumes, MethodExecutor&& exec_method,
                   yuzu::shared::ConstraintAccumulator& constraint) {
    std::vector<std::string> rows;
    for (const auto& vol : volumes) {
        if (rows.size() >= yuzu::shared::kProtectionMaxVolumes) {
            constraint.add_failure("bitlocker:volume_rows_capped");
            break;
        }
        auto row = acquire_volume_row(vol, exec_method, constraint);
        if (!row) {
            constraint.add_failure("bitlocker:volume_id_unreadable");
            continue;
        }
        rows.push_back(std::move(*row));
    }
    return rows;
}

/// Whether a wmi_bounded error token carries an HRESULT the shared WMI classifier reads as a
/// refusal (WBEM_E_ACCESS_DENIED, E_ACCESSDENIED): the caller lacks the admin rights
/// root\CIMV2\Security\MicrosoftVolumeEncryption requires (that namespace is access-controlled —
/// MS docs), so the answer is a typed permission_denied rather than a generic failure.
inline bool is_permission_denied(const std::optional<std::string>& error) {
    if (!error.has_value())
        return false;
    const auto hr = yuzu::shared::wmi_token::hresult_from_token(*error);
    return hr && yuzu::shared::wmi_token::classify_hresult(*hr) ==
                     yuzu::shared::wmi_token::WmiReadOutcome::denied;
}

/// The token wmi_bounded.hpp gives a call cut by its deadline (error_tokens::kWmiDeadlineExceeded,
/// asserted equal in bitlocker_plugin.cpp).
inline constexpr std::string_view kWmiDeadlineToken = "wmi_deadline_exceeded";

/// A failed volume query as the answer's typed status and token. A deadline ends in a
/// bounded_cause() token, on which the daily sync skips its cycle. A namespace or class that WMI
/// reports missing has its own token; @p rows_before_error tells a missing class from a fault
/// after a row came back.
[[nodiscard]] inline std::pair<YuzuResultStatus, std::string_view>
query_failure(const std::optional<std::string>& error, std::size_t rows_before_error) {
    if (error == kWmiDeadlineToken)
        return {YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:deadline_exceeded"};
    if (is_permission_denied(error))
        return {YUZU_RESULT_STATUS_PERMISSION_DENIED, "bitlocker:access_denied"};
    if (error && yuzu::shared::wmi_token::classify_wmi_error_token(*error, rows_before_error) ==
                     yuzu::shared::wmi_token::WmiReadOutcome::absent)
        return {YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:wmi_class_absent"};
    return {YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:wmi_query_failed"};
}

/// A method call's single out-parameter row, or nullopt when the call failed or returned none. A
/// call cut by the WMI deadline also sets @p deadline_hit.
[[nodiscard]] inline std::optional<WmiRow> method_row(const std::optional<std::string>& error,
                                                      const std::vector<WmiRow>& rows,
                                                      bool& deadline_hit) {
    if (error) {
        deadline_hit |= *error == kWmiDeadlineToken;
        return std::nullopt;
    }
    if (rows.empty())
        return std::nullopt;
    return rows.front();
}

/// method_row() of @p call's result (`error`, `rows`). Once a call has been cut by the WMI
/// deadline no further one is made: every later volume would wait out the same deadline.
template <typename Call>
[[nodiscard]] inline std::optional<WmiRow> bounded_method_row(Call&& call, bool& deadline_hit) {
    if (deadline_hit)
        return std::nullopt;
    const auto result = call();
    return method_row(result.error, result.rows, deadline_hit);
}

} // namespace yuzu::bitlocker::windows
