#pragma once

/**
 * antivirus_parsers.hpp — pure parse/render helpers for the antivirus plugin:
 * the XProtect definition-bundle version (PlistBuddy output) and the
 * system-extension registry (`systemextensionsctl list`) on macOS, the
 * Windows Security Center `productState` bit-decode and the product and
 * Defender-status mapping onto the `protection` row schema
 * (protection_row_schema.hpp: av_product, av_status), and the Defender
 * exclusion value-name-to-output mapping shared by all three platforms'
 * acquisition shells.
 *
 * Header-only and OS-free so the parsing/rendering is unit-tested on every
 * host (test_antivirus_parsers.cpp — the licensing_parsers.hpp pattern); the
 * subprocess/WMI/registry acquisition in antivirus_plugin.cpp is the impure
 * shell. In particular the WMI row type here is a plain
 * `std::map<std::string, std::string>` rather than
 * `yuzu::shared::wmi::WmiRow` (Windows-only) — same shape, but this header
 * must compile and its tests must run on every host, including the two
 * (Linux, macOS) that can never call real WMI.
 *
 * Honest-status invariant: empty, truncated, or unrecognised output parses
 * to empty/absent results — the caller reports `unknown`/`not_available`,
 * never a false-safe "active".
 */

#include <protection_row_schema.hpp>
#include <wire_utf8.hpp>
#include <yuzu/string_utils.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::antivirus {

/// The first uid an ordinary account can have (login.defs SYS_UID_MAX + 1).
inline constexpr unsigned kFirstOrdinaryUid = 1000;

/// /proc/<pid>/status: true when the process is neither defunct (Z) nor dead (X) and both its real
/// and effective uid are root or a system account. Both, because a set-uid program an ordinary
/// account starts has a system effective uid. nullopt when the State or Uid line is not there.
[[nodiscard]] inline std::optional<bool> is_live_system_process(std::string_view status) {
    constexpr std::string_view kState = "\nState:\t", kUid = "\nUid:\t";
    const auto state = status.find(kState);
    const auto uid = status.find(kUid);
    if (state == std::string_view::npos || state + kState.size() >= status.size() ||
        uid == std::string_view::npos)
        return std::nullopt;
    const char* const end = status.data() + status.size();
    unsigned ruid = 0, euid = 0;
    const auto real = std::from_chars(status.data() + uid + kUid.size(), end, ruid);
    if (real.ec != std::errc{} || real.ptr == end || *real.ptr != '\t' ||
        std::from_chars(real.ptr + 1, end, euid).ec != std::errc{})
        return std::nullopt;
    const char letter = status[state + kState.size()];
    return letter != 'Z' && letter != 'X' && ruid < kFirstOrdinaryUid && euid < kFirstOrdinaryUid;
}

/// Parse PlistBuddy's `Print :CFBundleShortVersionString` output: on success
/// it is exactly the version token (e.g. "5351", "1.93"). Anything containing
/// whitespace (a second line included), quotes, or colons is not a version — returns an
/// empty view (the caller maps that to unknown). The returned view aliases
/// `out` and must not outlive it.
[[nodiscard]] constexpr std::string_view parse_plist_version(
    std::string_view out [[clang::lifetimebound]]) {
    // Trim surrounding whitespace/newlines.
    while (!out.empty() && (out.front() == ' ' || out.front() == '\t' || out.front() == '\n' ||
                            out.front() == '\r'))
        out.remove_prefix(1);
    while (!out.empty() && (out.back() == ' ' || out.back() == '\t' || out.back() == '\n' ||
                            out.back() == '\r'))
        out.remove_suffix(1);
    if (out.empty() || out.size() > 64)
        return {};
    for (char c : out) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ':' || c == '"' || c == ',')
            return {}; // error prose or a multi-line value, not a version token
    }
    return out;
}

/// One row of `systemextensionsctl list`.
struct SysExtension {
    std::string category;  // section, e.g. "endpoint_security", "network_extension"
    std::string team_id;   // signing team identifier column
    std::string bundle_id; // e.g. "com.crowdstrike.falcon.Agent"
    std::string version;   // as printed, e.g. "7.16.0/101.98.5"
    std::string name;      // display-name column
    std::string state;     // bracket contents, e.g. "activated enabled"
    bool enabled{false};   // leading '*' in the enabled column
    bool active{false};    // '*' in the active column
};

/// Parse `systemextensionsctl list`. Format (verified live, macOS 26):
///   N extension(s)
///   --- com.apple.system_extension.<category> (Go to 'System Settings…')
///   enabled\tactive\tteamID\tbundleID (version)\tname\t[state]
///   *\t*\tTEAMID\tcom.vendor.product (1.2.3/4.5)\tProduct Name\t[activated enabled]
/// Rows are tab-separated; the enabled/active cells hold '*' or are empty.
/// Malformed rows, one with an empty team id, bundle id or state included, are skipped;
/// empty/garbage input yields an empty vector.
[[nodiscard]] inline std::vector<SysExtension> parse_sysext_list(std::string_view out) {
    std::vector<SysExtension> exts;
    std::string category;
    size_t start = 0;
    while (start <= out.size()) {
        const auto nl = out.find('\n', start);
        std::string_view line =
            out.substr(start, nl == std::string_view::npos ? out.size() - start : nl - start);
        start = nl == std::string_view::npos ? out.size() + 1 : nl + 1;
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);

        if (line.rfind("--- ", 0) == 0) {
            // "--- com.apple.system_extension.<category> (…)" — take the token
            // after "--- " up to the first space, then the part after its
            // last dot.
            auto token = line.substr(4);
            if (auto sp = token.find(' '); sp != std::string_view::npos)
                token = token.substr(0, sp);
            if (auto dot = token.rfind('.'); dot != std::string_view::npos)
                token = token.substr(dot + 1);
            category.assign(token);
            continue;
        }
        if (line.find('\t') == std::string_view::npos)
            continue; // count line, blank line, or prose
        if (line.rfind("enabled\t", 0) == 0)
            continue; // column-header line

        // Tab-split, keeping empty fields (a disabled row starts "\t\t…").
        std::vector<std::string_view> cols;
        size_t cstart = 0;
        while (true) {
            const auto tab = line.find('\t', cstart);
            cols.push_back(line.substr(
                cstart, tab == std::string_view::npos ? line.size() - cstart : tab - cstart));
            if (tab == std::string_view::npos)
                break;
            cstart = tab + 1;
        }
        if (cols.size() < 6)
            continue; // not a data row

        SysExtension ext;
        ext.category = category;
        ext.enabled = cols[0] == "*";
        ext.active = cols[1] == "*";
        ext.team_id.assign(cols[2]);
        std::string_view bundle = cols[3];
        if (auto paren = bundle.find(" ("); paren != std::string_view::npos) {
            ext.bundle_id.assign(bundle.substr(0, paren));
            auto ver = bundle.substr(paren + 2);
            if (!ver.empty() && ver.back() == ')')
                ver.remove_suffix(1);
            ext.version.assign(ver);
        } else {
            ext.bundle_id.assign(bundle);
        }
        ext.name.assign(cols[4]);
        std::string_view state = cols[5];
        if (!state.empty() && state.front() == '[')
            state.remove_prefix(1);
        if (!state.empty() && state.back() == ']')
            state.remove_suffix(1);
        ext.state.assign(state);
        const auto blank = [](std::string_view cell) {
            return cell.find_first_not_of(" \r") == std::string_view::npos;
        };
        if (blank(ext.team_id) || blank(ext.bundle_id) || blank(ext.state))
            continue; // a row with no identity or state was not read whole
        exts.push_back(std::move(ext));
    }
    return exts;
}

/// The number on the listing's `N extension(s)` line, nullopt when it has none. A listing whose
/// parsed rows do not number this was not read whole.
[[nodiscard]] inline std::optional<std::size_t> announced_sysext_count(std::string_view out) {
    const auto at = out.find(" extension(s)");
    if (at == std::string_view::npos)
        return std::nullopt;
    const auto nl = out.rfind('\n', at);
    const auto first = nl == std::string_view::npos ? 0 : nl + 1;
    std::size_t n = 0;
    const auto [ptr, ec] = std::from_chars(out.data() + first, out.data() + at, n);
    if (ec != std::errc{} || ptr != out.data() + at)
        return std::nullopt;
    return n;
}

/// EDR/AV products register endpoint-security system extensions.
[[nodiscard]] inline bool is_endpoint_security(const SysExtension& ext) {
    return ext.category == "endpoint_security";
}

/// Map an extension's registry state onto the products row vocabulary:
/// activated+enabled is running protection ("active"); anything else is
/// present but not protecting ("installed").
[[nodiscard]] inline std::string_view sysext_av_state(const SysExtension& ext) {
    return ext.enabled && ext.active ? "active" : "installed";
}

/// The wire format is pipe-delimited, one record per line. A sysext name,
/// bundle id, or version (vendor-controlled — the same registry a rogue
/// extension could spoof) containing '|', CR, or LF would shift/split fields
/// on the server-side positional parser, so neutralise those bytes to a
/// space before emitting (the processes_plugin.cpp sanitize_field pattern).
[[nodiscard]] inline std::string sanitize_field(std::string s) {
    for (char& c : s)
        if (c == '|' || c == '\n' || c == '\r')
            c = ' ';
    return s;
}

/// sanitize_field for a field with another after it: the reader takes `\|` as a literal pipe, so a
/// trailing backslash would swallow the separator. Backslashes fold to '/'.
[[nodiscard]] inline std::string sanitize_inner_field(std::string s) {
    std::ranges::replace(s, '\\', '/');
    return sanitize_field(std::move(s));
}

// ── Windows Security Center productState decode ────────────────────────────

/// Decoded `AntiVirusProduct.productState` (root\SecurityCenter2), the
/// 32-bit value the WSC has used since Vista to pack a product's live
/// status. Undocumented by Microsoft, but the layout below is the one
/// consistently reverse-engineered and reused across the SCCM/PowerShell AV-
/// inventory community for over a decade: format the value as a 6-hex-digit
/// string; the middle byte (hex digits 3-4, i.e. `(state >> 8) & 0xFF`) is
/// the real-time-protection status, and the low byte (hex digits 5-6, i.e.
/// `state & 0xFF`) is the definitions-freshness status.
///
///   mid byte 0x10 or 0x11 -> protection on
///   mid byte 0x00 or 0x01 -> protection off
///   anything else -> not a recognised code: the state is unknown
///   low byte 0x00 -> definitions up to date
///   anything else -> definitions stale
///
/// This is a community convention, not a documented Win32 contract. 0x11 was
/// read beside Defender's own `RealTimeProtectionEnabled` on one Windows host
/// (397568, real-time protection on); the other codes rest on community
/// references only.
struct WscProductState {
    bool enabled = false;
    bool definitions_up_to_date = false;
    bool recognised = false; // the protection byte is one of the four codes above
};

[[nodiscard]] constexpr WscProductState decode_wsc_product_state(std::uint32_t state) noexcept {
    WscProductState out;
    const std::uint32_t rtp_byte = (state >> 8) & 0xFFu;
    const std::uint32_t definitions_byte = state & 0xFFu;
    out.enabled = (rtp_byte == 0x10u || rtp_byte == 0x11u);
    out.recognised = out.enabled || rtp_byte == 0x00u || rtp_byte == 0x01u;
    out.definitions_up_to_date = (definitions_byte == 0x00u);
    return out;
}

// ── Product and status rows in the protection schema ────────────────────────

/// The av_product state of a WSC `productState` given as the WMI row's decimal text: protection
/// on -> "active", off -> "inactive". A missing or non-numeric value, or an unrecognised
/// protection code, is "unknown", never a guess.
[[nodiscard]] inline std::string_view wsc_product_state(std::string_view text) noexcept {
    std::uint32_t state = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), state);
    if (text.empty() || ec != std::errc{} || ptr != text.data() + text.size())
        return "unknown";
    const auto decoded = decode_wsc_product_state(state);
    if (!decoded.recognised)
        return "unknown";
    return decoded.enabled ? "active" : "inactive";
}

/// One product as a plugin leg found it. `state` is a protection_row_schema.hpp product state.
struct AvProduct {
    std::string name;
    std::string state;
};

/// The name a row carries: bytes outside well-formed UTF-8 become '?', control characters and a
/// backslash fold to ' ' and '/', then it is cut to the schema's name bound on a character
/// boundary. Duplicates are judged on this form, the form the reader compares.
[[nodiscard]] inline std::string av_product_name(std::string_view raw) {
    std::string name(raw);
    yuzu::shared::scrub_wire_bytes(name);
    for (char& c : name) {
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f)
            c = ' ';
        else if (c == '\\')
            c = '/';
    }
    name.resize(yuzu::shared::utf8_prefix_len(name, yuzu::shared::kProtectionMaxNameBytes));
    return name;
}

/// `av_product|<name>|<state>`, or nullopt when the name is empty. A state outside the
/// vocabulary is written "unknown".
[[nodiscard]] inline std::optional<std::string> format_av_product_row(std::string_view name,
                                                                      std::string_view state) {
    const std::string n = av_product_name(name);
    if (n.empty())
        return std::nullopt;
    if (!yuzu::shared::protection_in(yuzu::shared::kProtectionProductStates, state))
        state = "unknown";
    return "av_product|" + yuzu::util::escape_pipes(n) + "|" + std::string(state);
}

/// active > snoozed > inactive > installed > unknown.
[[nodiscard]] constexpr int product_rank(std::string_view state) noexcept {
    if (state == "active")
        return 4;
    if (state == "snoozed")
        return 3;
    if (state == "inactive")
        return 2;
    if (state == "installed")
        return 1;
    return 0;
}

struct MergedProducts {
    std::vector<AvProduct> products; ///< de-duplicated, at most kProtectionMaxAvProducts
    bool truncated{false};           ///< more distinct products were found than the schema holds
    bool unnamed{false};             ///< a product had no usable name, so the list is short
};

/// One entry per distinct name (as av_product_name writes it), keeping the strongest state seen,
/// in first-seen order and cut at the schema's product cap. A name that is empty or all spaces gets
/// no row and sets `unnamed`.
[[nodiscard]] inline MergedProducts merge_products(const std::vector<AvProduct>& found) {
    MergedProducts out;
    for (const auto& p : found) {
        std::string name = av_product_name(p.name);
        if (name.find_first_not_of(' ') == std::string::npos) {
            out.unnamed = true;
            continue;
        }
        const std::string_view state =
            yuzu::shared::protection_in(yuzu::shared::kProtectionProductStates, p.state)
                ? std::string_view{p.state}
                : std::string_view{"unknown"};
        bool seen = false;
        for (auto& q : out.products) {
            if (q.name != name)
                continue;
            seen = true;
            if (product_rank(state) > product_rank(q.state))
                q.state = std::string(state);
            break;
        }
        if (seen)
            continue;
        if (out.products.size() >= yuzu::shared::kProtectionMaxAvProducts) {
            out.truncated = true;
            continue;
        }
        out.products.push_back({std::move(name), std::string(state)});
    }
    return out;
}

/// The products the Security Center answered, one per `displayName`/`productState` row.
[[nodiscard]] inline std::vector<AvProduct> wsc_products(
    const std::vector<std::map<std::string, std::string>>& rows) {
    std::vector<AvProduct> out;
    out.reserve(rows.size());
    for (const auto& row : rows) {
        const auto name = row.find("displayName");
        const auto state = row.find("productState");
        out.push_back({name == row.end() ? std::string{} : name->second,
                       std::string(wsc_product_state(state == row.end() ? std::string_view{}
                                                                         : std::string_view{state->second}))});
    }
    return out;
}

/// `YYYY-MM-DD` from the first eight digits of a CIM datetime (`20260906211522.000000+000`), or
/// "-" when they are not a real date.
[[nodiscard]] inline std::string cim_datetime_to_date(std::string_view cim) {
    if (cim.size() < 8)
        return "-";
    std::string d;
    d.append(cim.substr(0, 4)).append("-").append(cim.substr(4, 2)).append("-").append(cim.substr(6, 2));
    return yuzu::shared::protection_date_ok(d) ? d : "-";
}

/// `YYYY-MM-DD` (UTC) of a file time given in seconds since the Unix epoch, or "-" before 1970
/// and after 9999-12-31T23:59:59Z, the last second the grammar holds (so the day count fits).
[[nodiscard]] inline std::string utc_date_from_epoch(std::int64_t seconds) {
    using namespace std::chrono;
    constexpr std::int64_t kLastSecond = 253402300799;
    if (seconds < 0 || seconds > kLastSecond)
        return "-";
    const std::chrono::year_month_day ymd{
        floor<days>(sys_time<std::chrono::seconds>{std::chrono::seconds{seconds}})};
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04d-%02u-%02u", static_cast<int>(ymd.year()),
                  static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()));
    return yuzu::shared::protection_date_ok(buf) ? std::string(buf) : "-";
}

/// `av_status|<realtime>|<definitions date or ->`. A realtime state outside the vocabulary is
/// "unknown" and a date that is not a real `YYYY-MM-DD` is "-".
[[nodiscard]] inline std::string format_av_status_row(std::string_view realtime,
                                                      std::string_view date) {
    if (!yuzu::shared::protection_in(yuzu::shared::kProtectionRealtimeStates, realtime))
        realtime = "unknown";
    if (!yuzu::shared::protection_date_ok(date))
        date = "-";
    return "av_status|" + std::string(realtime) + "|" + std::string(date);
}

/// The realtime state of one MSFT_MpComputerStatus row, from RealTimeProtectionEnabled, which the
/// WMI helper renders as exactly `true` or `false` (absent or any other text -> "unknown").
[[nodiscard]] inline std::string_view defender_realtime(
    const std::map<std::string, std::string>& row) {
    if (const auto it = row.find("RealTimeProtectionEnabled"); it != row.end()) {
        if (it->second == "true")
            return "enabled";
        if (it->second == "false")
            return "disabled";
    }
    return "unknown";
}

/// The av_status row of one MSFT_MpComputerStatus row: its realtime state, and the date from
/// AntivirusSignatureLastUpdated.
[[nodiscard]] inline std::string defender_av_status_row(
    const std::map<std::string, std::string>& row) {
    const auto date = row.find("AntivirusSignatureLastUpdated");
    return format_av_status_row(defender_realtime(row),
                                date == row.end() ? "-" : cim_datetime_to_date(date->second));
}

/// The detail lines Defender's status row adds after the schema row: the signature version and
/// the last quick-scan end time, only for a key the row holds.
[[nodiscard]] inline std::vector<std::string> render_defender_status(
    const std::map<std::string, std::string>& row) {
    std::vector<std::string> lines;
    if (auto it = row.find("AntivirusSignatureVersion"); it != row.end() && !it->second.empty())
        lines.push_back("definition_version|" + sanitize_inner_field(it->second) + "|-");
    if (auto it = row.find("QuickScanEndTime"); it != row.end() && !it->second.empty())
        lines.push_back("last_quick_scan|" + sanitize_inner_field(it->second) + "|-");
    return lines;
}

// ── Defender exclusion value-name rendering (Windows) ───────────────────────

/// Windows Defender stores each excluded path/process/extension AS a
/// registry VALUE NAME under `HKLM\SOFTWARE\Microsoft\Windows
/// Defender\Exclusions\{Paths,Processes,Extensions}` — the value's DATA is
/// unused (typically a stray 0 DWORD). `kind` is one of "path", "process",
/// "extension"; a value name is vendor/operator-controlled free text (a
/// filesystem path can legally contain almost anything), so it is
/// sanitized exactly like every other untrusted field this plugin emits.
///
/// One exclusion entry with a resolved provenance: "local" (the
/// operator-editable `...\Windows Defender\Exclusions\*` hive only),
/// "policy" (the GPO/MDM-managed `...\Policies\Microsoft\Windows
/// Defender\Exclusions\*` hive only — the dominant enterprise
/// configuration plane, and enforced regardless of the local hive), or
/// "both" (present in both — reported once, not twice).
struct ExclusionEntry {
    std::string value;
    std::string source;
};

/// Merge a kind's locally-configured and policy-managed value names into
/// one deduplicated, provenance-tagged list. A name present in both
/// sources is "both", never emitted as two separate rows — this is what
/// keeps `av_exclusions`'s count honest when GPO and local configuration
/// overlap.
[[nodiscard]] inline std::vector<ExclusionEntry> merge_exclusion_sources(
    const std::vector<std::string>& local_names, const std::vector<std::string>& policy_names) {
    std::map<std::string, std::string> by_value; // value -> source
    for (const auto& name : local_names)
        by_value[name] = "local";
    for (const auto& name : policy_names) {
        auto it = by_value.find(name);
        by_value[name] = (it != by_value.end()) ? "both" : "policy";
    }
    std::vector<ExclusionEntry> out;
    out.reserve(by_value.size());
    for (auto& [value, source] : by_value)
        out.push_back(ExclusionEntry{value, source});
    return out;
}

[[nodiscard]] inline std::vector<std::string> render_exclusion_lines(
    const std::vector<ExclusionEntry>& entries, std::string_view kind) {
    std::vector<std::string> lines;
    lines.reserve(entries.size());
    for (const auto& entry : entries)
        lines.push_back("exclusion|" + std::string(kind) + "|" + entry.source + "|" +
                        sanitize_field(entry.value));
    return lines;
}

} // namespace yuzu::antivirus
