/**
 * bitlocker_macos_apfs.hpp — pure parser for `diskutil apfs list` output.
 *
 * Turns the text output of `diskutil apfs list` (no sudo required) into
 * per-volume FileVault/encryption records. This header does NOT execute any
 * subprocess itself — callers capture the command output and pass it in, so
 * the parser is fixture-testable (feed it a captured `diskutil apfs list`
 * transcript and assert on the parsed records) without needing a live
 * diskutil binary or an APFS volume to point it at.
 *
 * PRIVACY NOTE: per-volume disk-encryption state is a works-council /
 * privacy-sensitive signal (it reports the device's disk-encryption
 * posture). This parser only classifies encrypted / not_encrypted /
 * unknown from diskutil's own status metadata — it never reads volume
 * contents.
 *
 * No sudo, no DiskArbitration, no IOKit, no Objective-C — plain text
 * parsing of `diskutil apfs list` / `diskutil info` style "Key: Value"
 * output.
 */
#pragma once

#include <cctype>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <protection_row_schema.hpp>

namespace yuzu::bitlocker::macos {

/// One APFS volume's encryption posture, as reported by `diskutil apfs list`.
struct ApfsVolumeStatus {
    std::string disk_id;         // e.g. "disk3s1"
    std::string role;            // e.g. "Data", "System", "Preboot" (raw case)
    std::string encrypted_state; // encrypted, not_encrypted, encrypting, decrypting or unknown
    bool unreadable = false;     // the record was not read in full; the answer must say so
};

namespace detail {

inline std::string trim(std::string_view sv) {
    size_t start = 0, end = sv.size();
    while (start < end && (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '|' ||
                            sv[start] == '+' || sv[start] == '-' || sv[start] == '=' ||
                            sv[start] == '>' || sv[start] == '<')) {
        ++start;
    }
    while (end > start && (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\r')) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

inline std::string to_lower(std::string s) {
    for (auto& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

/// Extract a "disk<N>s<M>" (or bare "disk<N>") token from a line, if present.
inline std::string extract_disk_id(std::string_view line) {
    size_t pos = line.find("disk");
    while (pos != std::string_view::npos) {
        size_t i = pos + 4;
        size_t digits_start = i;
        while (i < line.size() && std::isdigit(static_cast<unsigned char>(line[i])))
            ++i;
        if (i > digits_start) {
            size_t end = i;
            if (i < line.size() && line[i] == 's') {
                size_t j = i + 1;
                size_t s_digits_start = j;
                while (j < line.size() && std::isdigit(static_cast<unsigned char>(line[j])))
                    ++j;
                if (j > s_digits_start)
                    end = j;
            }
            return std::string(line.substr(pos, end - pos));
        }
        pos = line.find("disk", pos + 1);
    }
    return {};
}

/// Pull the last "(...)" parenthetical out of a string, if any.
inline std::string extract_parenthetical(std::string_view s) {
    auto open = s.rfind('(');
    auto close = s.rfind(')');
    if (open != std::string_view::npos && close != std::string_view::npos && close > open) {
        return std::string(s.substr(open + 1, close - open - 1));
    }
    return {};
}

/// Split "key: value" on the first colon. The key loses the tree-drawing characters too; the value
/// only blanks, so a punctuated value is not read as the word inside it. Returns false if the line
/// has no colon (not a key/value line).
inline bool split_key_value(std::string_view line, std::string& key, std::string& value) {
    auto colon = line.find(':');
    if (colon == std::string_view::npos)
        return false;
    key = trim(line.substr(0, colon));
    const auto first = line.find_first_not_of(" \t", colon + 1);
    const auto last = line.find_last_not_of(" \t\r");
    value = first == std::string_view::npos || last < first
                ? std::string{}
                : std::string(line.substr(first, last - first + 1));
    return true;
}

/// The values `diskutil apfs list` prints for `FileVault:` and `Encrypted:`, matched exactly.
/// Anything else is empty: no state is read from a word a value merely starts with.
inline std::string classify_yes_no(std::string_view value) {
    if (value == "Yes" || value == "Yes (Unlocked)" || value == "Yes (Locked)")
        return "encrypted";
    if (value == "No" || value == "No (Encrypted at rest)")
        return "not_encrypted";
    return {};
}

} // namespace detail

/// Parse the text output of `diskutil apfs list` into per-volume records.
/// Pure text parsing only — no subprocess execution, no filesystem access.
/// Unrecognized/garbled input yields an empty vector (never fabricated
/// records); a volume whose encryption state can't be determined from the
/// text is honestly reported as "unknown", never guessed. A volume header with
/// no disk id is still a record (empty `disk_id`), so the caller reports it as
/// unreadable instead of the listing silently lacking it.
///
/// A record is `unreadable` when it has no disk id, no role or no recognised encryption value, names
/// two different roles, repeats `FileVault:` (or a progress line) or `Encrypted:`, or starts with no
/// volume header (a role line naming another disk, or a role or `FileVault:` line outside any
/// record).
inline std::vector<ApfsVolumeStatus> parse_diskutil_apfs_list(const std::string& output) {
    std::vector<ApfsVolumeStatus> volumes;
    ApfsVolumeStatus current;
    bool have_current = false;
    bool have_filevault = false;
    bool have_encrypted = false;

    auto flush = [&]() {
        if (have_current) {
            // A record with no disk id may be a support volume, which the caller skips unreported.
            current.unreadable |= current.disk_id.empty() || current.role.empty() ||
                                  current.encrypted_state.empty();
            volumes.push_back(current); // an empty disk_id is kept: format_state_row refuses it
        }
        current = ApfsVolumeStatus{};
        have_current = false;
        have_filevault = false;
        have_encrypted = false;
    };
    // The lines of a volume whose header was not read start a record of their own.
    auto open_headerless = [&]() {
        flush();
        have_current = true;
        current.unreadable = true;
    };

    std::istringstream iss(output);
    std::string raw_line;
    while (std::getline(iss, raw_line)) {
        std::string trimmed = detail::trim(raw_line);
        if (trimmed.empty())
            continue;

        // A new volume record starts at a "Volume diskXsY <uuid> [(Role)]"
        // header line, e.g. "+-> Volume disk3s1 7263F4B6-... (Data)".
        if (trimmed.rfind("Volume ", 0) == 0) {
            flush();
            current.disk_id = detail::extract_disk_id(trimmed);
            have_current = true;
            // Some diskutil versions put the role inline on the header line.
            current.role = detail::extract_parenthetical(trimmed);
            continue;
        }

        if (trimmed.rfind("Container ", 0) == 0) {
            flush();
            continue;
        }

        std::string key, value;
        if (!detail::split_key_value(trimmed, key, value))
            continue;

        if (key.find("Role") != std::string::npos) {
            // "APFS Volume Disk (Role):   disk3s1 (Data)" — pull the role.
            if (!have_current || (!current.disk_id.empty() &&
                                  detail::extract_disk_id(value) != current.disk_id))
                open_headerless();
            auto role = detail::extract_parenthetical(value);
            if (!role.empty()) {
                current.unreadable |= !current.role.empty() && current.role != role;
                current.role = role;
            }
        } else if (key == "FileVault" || key == "Encryption Progress" ||
                   key == "Decryption Progress") {
            // A volume part-way through a conversion prints a progress line in place of
            // `FileVault:`, running or paused.
            if (!have_current || have_filevault)
                open_headerless();
            have_filevault = true;
            current.encrypted_state = // the verdict, even if unread
                key == "FileVault"             ? detail::classify_yes_no(value)
                : key == "Encryption Progress" ? "encrypting"
                                               : "decrypting";
        } else if (key == "Encrypted" && have_current) {
            // A second line makes the record unreadable; the first one's value stands.
            current.unreadable |= have_encrypted;
            if (!have_filevault && !have_encrypted)
                current.encrypted_state = detail::classify_yes_no(value);
            have_encrypted = true;
        }
    }
    flush();

    for (auto& vol : volumes) {
        if (vol.encrypted_state.empty())
            vol.encrypted_state = "unknown";
    }
    return volumes;
}

/// Preboot, Recovery, VM, xART, Hardware and Update volumes are the system's own, hold no user data and
/// read `FileVault: No` on an encrypted Mac, so reporting them would show the device as partly
/// unencrypted. Compared without case.
[[nodiscard]] inline bool is_support_volume(const ApfsVolumeStatus& vol) {
    const std::string role = detail::to_lower(vol.role);
    return role == "preboot" || role == "recovery" || role == "vm" || role == "xart" ||
           role == "hardware" || role == "update";
}

/// The AM-12 row of one APFS volume, keyed by its disk id (`disk3s5`); the schema has no slot for
/// an APFS volume's method, so it is `-`. nullopt when the disk id is not a volume id the schema
/// accepts.
[[nodiscard]] inline std::optional<std::string> format_state_row(const ApfsVolumeStatus& vol) {
    if (!yuzu::shared::protection_volume_id_ok(vol.disk_id))
        return std::nullopt;
    return "encryption|" + vol.disk_id + "|" + vol.encrypted_state + "|-";
}

/// What `fdesetup status` says, judged over the whole output and its exact lines.
enum class FdesetupStatus {
    settled_on,  ///< `FileVault is On.` and nothing else
    settled_off, ///< `FileVault is Off.`, optionally followed by a deferred-enablement line
    changing,    ///< a restart is pending, or an encryption or decryption is in progress
    unreadable,  ///< anything else: an error, no output, a line this build does not know
};

namespace detail {

[[nodiscard]] inline bool fdesetup_in_progress(std::string_view line) {
    return line.starts_with("Encryption in progress:") ||
           line.starts_with("Decryption in progress:");
}

/// `Deferred enablement appears to be active.` or the same with ` for user '<name>'`. The user
/// name is matched, never kept.
[[nodiscard]] inline bool fdesetup_deferred(std::string_view line) {
    constexpr std::string_view kBase = "Deferred enablement appears to be active";
    if (!line.starts_with(kBase))
        return false;
    line.remove_prefix(kBase.size());
    return line == "." || (line.starts_with(" for user '") && line.size() > 13 &&
                            line.substr(line.size() - 2) == "'.");
}

} // namespace detail

/// Classify the whole output of `fdesetup status` by its exact lines. A line that merely contains
/// `On` or `Off` settles nothing, and an `Error:` line, an empty output or any line this function
/// does not list is `unreadable`: a global on/off read is never guessed from a substring.
[[nodiscard]] inline FdesetupStatus classify_fdesetup_status(std::string_view output) {
    std::vector<std::string_view> lines;
    while (!output.empty()) {
        const auto eol = output.find('\n');
        std::string_view line = output.substr(0, eol);
        output.remove_prefix(eol == std::string_view::npos ? output.size() : eol + 1);
        while (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (!line.empty())
            lines.push_back(line);
    }
    if (lines.empty())
        return FdesetupStatus::unreadable;

    const std::string_view head = lines.front();
    if (head == "FileVault is Off, but will be enabled after the next restart." ||
        head == "FileVault is On, but needs to be restarted to finish." ||
        head == "FileVault is Off, but needs to be restarted to finish.")
        return FdesetupStatus::changing;
    const bool on = head == "FileVault is On.";
    if (!on && head != "FileVault is Off.")
        return FdesetupStatus::unreadable;

    bool changing = false;
    for (std::size_t i = 1; i < lines.size(); ++i) {
        if (detail::fdesetup_in_progress(lines[i]))
            changing = true;
        else if (on || !detail::fdesetup_deferred(lines[i]))
            return FdesetupStatus::unreadable;
    }
    if (changing)
        return FdesetupStatus::changing;
    return on ? FdesetupStatus::settled_on : FdesetupStatus::settled_off;
}

} // namespace yuzu::bitlocker::macos
