// protection_row_schema.hpp -- row schema v2 of the `protection` daily-sync source (ADR-0016).
//
// The contract between the antivirus and bitlocker plugins (the producers), agent core's
// sync_source_protection (the consumer that renders the report) and the server's
// protection_ingestion. Each of their actions answers with exactly one leading
//
//   status|<action>|<supported|constrained|unsupported>|<tokens or ->
//
// row (inventory_status_row.hpp) followed by schema rows, `|`-separated, a literal `|` in a free
// text field written as `\|`:
//
//   antivirus.products   av_product|<name>|<state>
//   antivirus.status     av_status|<realtime>|<definitions_date or ->     (at most one row)
//   bitlocker.state      encryption|<volume>|<state>|<method>
//
// A row of any other kind is not part of the schema and is never read: the definition version,
// scan times and the percentage encrypted are not stored. Rows reach the report only when the
// plugin's typed result is OK with FULL completeness (sync_source_protection.hpp).
//
// The fourth section, `service`, is not a plugin row kind: agent core reads the services plugin's
// `list` text for the admin's watched names (watched_service_rows, sync_source_protection.hpp) and
// writes one `service|<watched name>|<state>` record per name, the state `running`, `stopped` or
// `not_found`.
//
// Pure and header-only: no OS call, no agent-core include.
#pragma once

#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>

namespace yuzu::shared {

/// The schema version the report's `cfg` record carries.
inline constexpr int kProtectionSchemaVersion = 2;

/// The section names, each also the kind of its schema rows.
inline constexpr std::string_view kProtectionAvProductSection = "av_product";
inline constexpr std::string_view kProtectionAvStatusSection = "av_status";
inline constexpr std::string_view kProtectionEncryptionSection = "encryption";
inline constexpr std::string_view kProtectionServiceSection = "service";

/// The four sections of a report, in the fixed order the blob carries them.
inline constexpr std::array<std::string_view, 4> kProtectionSections = {
    kProtectionAvProductSection, kProtectionAvStatusSection, kProtectionEncryptionSection,
    kProtectionServiceSection};

/// The cap on one report's blob: the agent renders under it and the server refuses a report over
/// it (protection_ingestion.hpp keeps its own copy, pinned equal by test_protection_schema_parity).
inline constexpr std::size_t kProtectionMaxBlobBytes = 16u * 1024;

/// Rows per section and bytes per field. The blob cap holds the worst case at or under 80 %.
inline constexpr std::size_t kProtectionMaxAvProducts = 16;
inline constexpr std::size_t kProtectionMaxAvStatusRows = 1;
inline constexpr std::size_t kProtectionMaxVolumes = 64;
inline constexpr std::size_t kProtectionMaxNameBytes = 128;   ///< av_product name
inline constexpr std::size_t kProtectionMaxVolumeBytes = 64;  ///< encryption volume
inline constexpr std::size_t kProtectionMaxMethodBytes = 32;  ///< encryption method
inline constexpr std::size_t kProtectionMaxReasonBytes = 64;  ///< a section's reason token
/// The admin's watch list. 16 names keep the worst-case report within 80 % of the blob cap.
inline constexpr std::size_t kProtectionMaxWatchedServices = 16;
inline constexpr std::size_t kProtectionMaxServiceNameBytes = 96;

/// The closed level set of a section's status record. Only `ok` carries rows.
inline constexpr std::array<std::string_view, 6> kProtectionLevels = {
    "ok", "constrained", "unsupported", "unavailable", "permission_denied", "disabled"};

inline constexpr std::array<std::string_view, 5> kProtectionProductStates = {
    "active", "snoozed", "inactive", "installed", "unknown"};
inline constexpr std::array<std::string_view, 3> kProtectionRealtimeStates = {
    "enabled", "disabled", "unknown"};
inline constexpr std::array<std::string_view, 6> kProtectionEncryptionStates = {
    "encrypted", "suspended", "encrypting", "decrypting", "not_encrypted", "unknown"};

template <std::size_t N>
[[nodiscard]] constexpr bool protection_in(const std::array<std::string_view, N>& vocabulary,
                                           std::string_view v) noexcept {
    for (const auto w : vocabulary)
        if (v == w)
            return true;
    return false;
}

namespace protection_detail {
[[nodiscard]] constexpr bool is_alnum(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
[[nodiscard]] constexpr bool is_alpha(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
} // namespace protection_detail

/// A volume identifier: a drive (`C:`) or an identifier of 1 to 64 bytes starting with a letter
/// or digit and holding letters, digits, `.`, `_` and `-` (`sda3`, `dm-0`, `disk3s1`, a brace-less
/// GUID). A path, a mount point, a label, a UNC name or a `\\?\Volume{..}\` form is refused, so a
/// directory or user name can never reach the report.
[[nodiscard]] constexpr bool protection_volume_id_ok(std::string_view v) noexcept {
    using protection_detail::is_alnum;
    if (v.size() == 2 && protection_detail::is_alpha(v[0]) && v[1] == ':')
        return true;
    if (v.empty() || v.size() > kProtectionMaxVolumeBytes || !is_alnum(v[0]))
        return false;
    for (const char c : v)
        if (!is_alnum(c) && c != '.' && c != '_' && c != '-')
            return false;
    return true;
}

/// `YYYY-MM-DD`, a real calendar date from 1970 on. A timestamp or a scan time is refused.
[[nodiscard]] inline bool protection_date_ok(std::string_view v) noexcept {
    if (v.size() != 10 || v[4] != '-' || v[7] != '-')
        return false;
    int y = 0;
    unsigned m = 0;
    unsigned d = 0;
    const auto num = [](std::string_view s, auto& out) {
        const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
        return ec == std::errc{} && p == s.data() + s.size();
    };
    if (!num(v.substr(0, 4), y) || !num(v.substr(5, 2), m) || !num(v.substr(8, 2), d))
        return false;
    // from_chars accepts a sign; a digit-only field is the grammar.
    for (const std::size_t i : {0u, 1u, 2u, 3u, 5u, 6u, 8u, 9u})
        if (v[i] < '0' || v[i] > '9')
            return false;
    using namespace std::chrono;
    return y >= 1970 && year_month_day{year{y}, month{m}, day{d}}.ok();
}

/// An encryption method: `-` (the plugin names none) or 1 to 32 bytes of lower-case letters,
/// digits and `_` (`xts_aes_128`, `aes_xts_plain64`). One lower-case token per method keeps the
/// report hash and a later fleet search stable. Shape only: the vocabulary of methods is the
/// OS's, not the schema's.
[[nodiscard]] constexpr bool protection_method_ok(std::string_view v) noexcept {
    if (v == "-")
        return true;
    if (v.empty() || v.size() > kProtectionMaxMethodBytes)
        return false;
    for (const char c : v)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    return true;
}

/// A watched service name: 1 to 96 bytes of `[A-Za-z0-9 ._@:$-]` with no space at either end. No
/// `|`, `=`, control byte or non-ASCII byte, so a name is written to the settings document and to a
/// report row as it is.
[[nodiscard]] constexpr bool protection_service_name_ok(std::string_view v) noexcept {
    if (v.empty() || v.size() > kProtectionMaxServiceNameBytes || v.front() == ' ' ||
        v.back() == ' ')
        return false;
    for (const char c : v)
        if (!protection_detail::is_alnum(c) &&
            std::string_view{" ._@:$-"}.find(c) == std::string_view::npos)
            return false;
    return true;
}

/// The one systemd unit a watched name stands for: the name itself when it ends in a unit type
/// suffix (`ssh.service`, `docker.socket`), else the name plus `.service`. The services plugin asks
/// `systemctl show` about it and the collector matches the listed rows against it, so `a.socket`
/// never reads the state of a unit `a.socket.service`.
[[nodiscard]] inline std::string protection_systemd_unit(std::string_view name) {
    for (const std::string_view suffix :
         {".service", ".socket", ".target", ".timer", ".path", ".mount", ".automount", ".swap",
          ".slice", ".scope", ".device"})
        if (name.ends_with(suffix))
            return std::string{name};
    return std::string{name} + ".service";
}

/// A section's reason: `-` (none) or 1 to 64 bytes of `[A-Za-z0-9_.:=,-]`, the grammar of
/// sanitize_skip_reason's output.
[[nodiscard]] constexpr bool protection_reason_ok(std::string_view v) noexcept {
    if (v.empty() || v.size() > kProtectionMaxReasonBytes)
        return false;
    for (const char c : v)
        if (!protection_detail::is_alnum(c) && c != '_' && c != '.' && c != ':' && c != '=' &&
            c != ',' && c != '-')
            return false;
    return true;
}

} // namespace yuzu::shared
