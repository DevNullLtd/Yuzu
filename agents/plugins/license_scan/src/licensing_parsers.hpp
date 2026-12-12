/**
 * licensing_parsers.hpp — PURE parsers/classifiers for the license_scan
 * plugin (SLE roadmap §5 PR1 file-table row 5; ADR-3017 Decision 2).
 *
 * Deliberately platform-free (no windows.h, no POSIX, no subprocesses) so
 * tests/unit/test_licensing_parsers.cpp exercises the exact code the plugin
 * ships on every OS (pattern: #1662 / installed_apps_inventory.hpp).
 *
 * Vocabulary discipline: every classifier returns ONLY values from the
 * closed vocabularies in licensing_record.hpp (§3.2) — unknown-preserving,
 * never fabricating. Dates are pure civil-calendar arithmetic (Howard
 * Hinnant's days_from_civil), no gmtime/localtime, so results are identical
 * on every platform and trivially unit-testable.
 *
 * SHA-256 comes from agents/shared/sha256.hpp (dependency-free): key_hint derivation must never
 * echo raw key material (ADR-3017 Decision 2) and this file stays free of
 * an external crypto dependency — pinned against NIST's "abc" vector in the
 * tests. "Platform-free" (above) is the invariant this header actually
 * protects; it DOES include licensing_record.hpp for ProbeOutcome/LicRecord
 * (also platform-free, same plugin's own pure data layer), so a decision
 * that classifies into those types — e.g. entitlement_certs_outcome() below
 * — belongs here rather than duplicating the shape locally.
 */

#ifndef YUZU_LICENSE_SCAN_LICENSING_PARSERS_HPP
#define YUZU_LICENSE_SCAN_LICENSING_PARSERS_HPP

#include <sha256.hpp>
#include <yuzu/plugin.h> // YuzuResultStatus / YuzuResultCompleteness (SurfaceStatus; plain C header)
#include "licensing_record.hpp" // ProbeOutcome (platform-free; entitlement_certs_outcome() below)

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::license_scan {

// ── small string helpers ────────────────────────────────────────────────────

namespace parse_detail {

inline std::string to_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s)
        out += (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    return out;
}

inline std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

inline std::vector<std::string> split_ws(std::string_view s) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
            ++i;
        std::size_t start = i;
        while (i < s.size() && s[i] != ' ' && s[i] != '\t')
            ++i;
        if (i > start)
            out.emplace_back(s.substr(start, i - start));
    }
    return out;
}

using yuzu::shared::sha256_hex;

} // namespace parse_detail

/// First 12 hex chars of SHA-256 — the key_hint hash-prefix form.
inline std::string sha256_hex12(std::string_view data) {
    return parse_detail::sha256_hex(data).substr(0, 12);
}

// ── key_hint derivation (ADR-3017 Decision 2) ──────────────────────────────

/// OS-provided partial key verbatim when present; otherwise a 12-hex SHA-256
/// prefix of the raw key material. The raw material is NEVER echoed — the
/// only transformations are "already-partial passthrough" and one-way hash.
inline std::string derive_key_hint(std::string_view os_partial_key,
                                   std::string_view raw_key_material) {
    if (!os_partial_key.empty())
        return std::string(os_partial_key);
    if (!raw_key_material.empty())
        return sha256_hex12(raw_key_material);
    return {};
}

// ── civil-date helpers (pure arithmetic; no gmtime) ────────────────────────

namespace parse_detail {

// Howard Hinnant's days_from_civil / civil_from_days.
inline long long days_from_civil(long long y, unsigned m, unsigned d) {
    y -= m <= 2;
    const long long era = (y >= 0 ? y : y - 399) / 400;
    const auto yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? -3 : 9)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + static_cast<long long>(doe) - 719468;
}

struct CivilDate {
    long long y;
    unsigned m;
    unsigned d;
};

inline CivilDate civil_from_days(long long z) {
    z += 719468;
    const long long era = (z >= 0 ? z : z - 146096) / 146097;
    const auto doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const long long y = static_cast<long long>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    return {y + (m <= 2), m, d};
}

} // namespace parse_detail

/// UTC epoch seconds for a civil date (00:00:00 UTC).
inline long long epoch_from_civil(long long year, unsigned month, unsigned day) {
    return parse_detail::days_from_civil(year, month, day) * 86400LL;
}

/// Epoch seconds → the `expires_at` wire encoding: the epoch truncated to UTC
/// midnight, rendered as a decimal string (roadmap §3.1 field-encoding pins —
/// the store column is BIGINT epoch and the evaluator compares epochs, NOT a
/// YYYY-MM-DD string). "" for epoch <= 0 (no expiry / perpetual / unknown —
/// e.g. the FlexLM parser's `expiry_epoch == 0` sentinel). Truncating to
/// midnight keeps a grace countdown converted to an absolute time stable
/// across collects on a fixed collection day (ADR-3017 D3 blob-stability).
inline std::string expiry_wire_from_epoch(long long epoch) {
    if (epoch <= 0)
        return {};
    return std::to_string(epoch - (epoch % 86400));
}

/// Grace countdown → the ABSOLUTE `expires_at` wire value (ADR-3017 D3
/// blob-stability rule): expires_at = collection_time + remaining_minutes,
/// truncated to UTC midnight. Deterministic for a fixed collection_epoch —
/// two calls with the same collection_time yield the identical midnight-epoch
/// string, so a ticking minute counter cannot change the record between syncs.
inline std::string grace_expiry_date(long long collection_epoch, long long remaining_minutes) {
    if (remaining_minutes <= 0 || collection_epoch <= 0)
        return {};
    return expiry_wire_from_epoch(collection_epoch + remaining_minutes * 60);
}

/// CIM_DATETIME ("20261231000000.000000+000") → the `expires_at` wire value
/// (UTC-midnight epoch seconds, decimal string). Returns "" for malformed
/// input or the 1601-01-01 "no date" sentinel WMI uses for unset
/// EvaluationEndDate.
inline std::string parse_wmi_datetime_to_expiry(std::string_view cim) {
    if (cim.size() < 8)
        return {};
    for (int i = 0; i < 8; ++i) {
        if (cim[static_cast<std::size_t>(i)] < '0' || cim[static_cast<std::size_t>(i)] > '9')
            return {};
    }
    const int year = (cim[0] - '0') * 1000 + (cim[1] - '0') * 100 + (cim[2] - '0') * 10 +
                     (cim[3] - '0');
    const int month = (cim[4] - '0') * 10 + (cim[5] - '0');
    const int day = (cim[6] - '0') * 10 + (cim[7] - '0');
    if (year <= 1601 || month < 1 || month > 12 || day < 1 || day > 31)
        return {};
    return expiry_wire_from_epoch(
        epoch_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day)));
}

// ── SLP LicenseStatus → §3.2 status (ADR-3017 D2; surface table row 1) ─────

/// WMI SoftwareLicensingProduct.LicenseStatus:
///   0 = Unlicensed                → unlicensed
///   1 = Licensed                  → licensed
///   2 = OOB grace                 → grace
///   3 = OOT grace                 → grace
///   4 = Non-genuine grace         → grace
///   5 = Notification              → unlicensed (post-grace nag state — the
///                                   licence is no longer in effect)
///   6 = Extended grace            → grace
/// Anything else is unknown-preserving, never guessed.
inline std::string slp_status_to_status(long code) {
    switch (code) {
    case 0:
        return "unlicensed";
    case 1:
        return "licensed";
    case 2:
    case 3:
    case 4:
    case 6:
        return "grace";
    case 5:
        return "unlicensed";
    default:
        return "unknown";
    }
}

// ── channel classifier (KMS/MAK/OEM/retail) ────────────────────────────────

/// Classify from SLP ProductKeyChannel ("Volume:GVLK", "Volume:MAK",
/// "OEM:DM", "OEM:SLP", "OEM:NONSLP", "Retail", ...) with the licence
/// Description string ("... VOLUME_KMSCLIENT channel", "... VOLUME_MAK
/// channel", "... OEM_SLP channel", "... RETAIL channel") as fallback.
/// Returns "kms" | "mak" | "oem" | "retail" | "" (empty = unknown).
inline std::string classify_channel(std::string_view product_key_channel,
                                    std::string_view description) {
    const std::string pkc = parse_detail::to_lower(product_key_channel);
    if (pkc.find("gvlk") != std::string::npos || pkc.find("csvlk") != std::string::npos ||
        pkc.find("kms") != std::string::npos)
        return "kms";
    if (pkc.find("mak") != std::string::npos)
        return "mak";
    if (pkc.find("oem") != std::string::npos)
        return "oem";
    if (pkc.find("retail") != std::string::npos)
        return "retail";
    const std::string desc = parse_detail::to_lower(description);
    if (desc.find("kmsclient") != std::string::npos ||
        desc.find("volume_kms") != std::string::npos || desc.find("kms channel") != std::string::npos)
        return "kms";
    if (desc.find("mak") != std::string::npos)
        return "mak";
    if (desc.find("oem") != std::string::npos)
        return "oem";
    if (desc.find("retail") != std::string::npos)
        return "retail";
    return {};
}

// ── declared-licence classification (rpm %{LICENSE} / DEP-5 / SPDX) ────────

/// Classify a declared licence string into license_type
/// `open_source | freeware | unknown` (§3.2 subset — classification only,
/// no lapse; roadmap surface table Linux row 1). Token-based so short
/// markers ("MIT", "ISC") cannot fire inside unrelated words.
inline std::string classify_license_string(std::string_view lic) {
    const std::string lower = parse_detail::to_lower(lic);

    // Phrase markers (substring match is safe for multi-word phrases).
    static constexpr std::array<std::string_view, 8> open_phrases = {
        "public domain",   "apache license", "mozilla public", "creative commons",
        "gnu general",     "gnu lesser",     "gnu affero",     "open source",
    };
    for (auto p : open_phrases) {
        if (lower.find(p) != std::string::npos)
            return "open_source";
    }
    static constexpr std::array<std::string_view, 4> freeware_phrases = {
        "freeware", "free for personal", "free for non-commercial", "donationware",
    };
    for (auto p : freeware_phrases) {
        if (lower.find(p) != std::string::npos)
            return "freeware";
    }

    // Token markers (split on non-alphanumeric so "MIT" != "coMMITted";
    // SPDX ids like "GPL-2.0-or-later" / "BSD-3-Clause" split into tokens).
    static constexpr std::array<std::string_view, 32> open_tokens = {
        "gpl",   "gplv2", "gplv3", "lgpl",  "lgplv2", "lgplv3", "agpl",  "agplv3",
        "mit",   "bsd",   "apache", "mpl",  "isc",    "artistic", "zlib", "cc0",
        "unlicense", "wtfpl", "boost", "bsl", "x11",  "ofl",    "epl",   "cddl",
        "psf",   "expat", "openssl", "curl", "vim",   "ruby",   "php",   "postgresql",
    };
    std::size_t i = 0;
    while (i < lower.size()) {
        while (i < lower.size() && !(std::isalnum(static_cast<unsigned char>(lower[i]))))
            ++i;
        std::size_t start = i;
        while (i < lower.size() && std::isalnum(static_cast<unsigned char>(lower[i])))
            ++i;
        if (i > start) {
            const std::string_view tok(lower.data() + start, i - start);
            for (auto t : open_tokens) {
                if (tok == t)
                    return "open_source";
            }
        }
    }
    return "unknown";
}

// ── dpkg DEP-5 copyright detection ──────────────────────────────────────────

/// True when the content looks like a machine-readable DEP-5
/// debian/copyright file (Format: header naming copyright-format/1.0).
inline bool is_dep5_copyright(std::string_view content) {
    const std::size_t probe_len = content.size() < 512 ? content.size() : 512;
    const std::string head = parse_detail::to_lower(content.substr(0, probe_len));
    if (head.find("format:") == std::string::npos)
        return false;
    return head.find("copyright-format/1.0") != std::string::npos ||
           head.find("dep5") != std::string::npos;
}

/// First `License:` field value from a DEP-5 copyright file ("" if absent).
inline std::string dep5_first_license(std::string_view content) {
    std::size_t pos = 0;
    while (pos < content.size()) {
        std::size_t eol = content.find('\n', pos);
        if (eol == std::string_view::npos)
            eol = content.size();
        const auto line = content.substr(pos, eol - pos);
        const std::string lower = parse_detail::to_lower(line.substr(0, 8));
        if (lower.rfind("license:", 0) == 0)
            return std::string(parse_detail::trim(line.substr(8)));
        pos = eol + 1;
    }
    return {};
}

// ── FlexLM `.lic` INCREMENT parser (roadmap surface table Linux row 3) ─────

struct FlexlmIncrement {
    std::string feature;        // licensed feature name
    std::string vendor_daemon;  // vendor daemon name
    std::string version;        // feature version
    long long expiry_epoch = 0; // UTC epoch of expiry date; 0 = permanent
    long seats = 0;             // licence count; 0 = uncounted
};

/// Join FlexLM physical continuation lines (trailing backslash) into logical
/// lines so multi-line INCREMENT entries parse as one.
inline std::string join_flexlm_continuations(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    std::size_t i = 0;
    while (i < text.size()) {
        char c = text[i];
        if (c == '\\') {
            // Trailing backslash (optionally followed by CR) before LF joins.
            std::size_t j = i + 1;
            if (j < text.size() && text[j] == '\r')
                ++j;
            if (j < text.size() && text[j] == '\n') {
                i = j + 1;
                continue;
            }
        }
        out += c;
        ++i;
    }
    return out;
}

namespace parse_detail {

/// FlexLM expiry date: "dd-mmm-yyyy" (e.g. 31-dec-2026, case-insensitive) or
/// the permanent forms ("permanent", year 0 as in "1-jan-0"/"01-jan-0000").
/// Returns epoch (0 = permanent) or nullopt when malformed.
inline std::optional<long long> parse_flexlm_date(std::string_view tok) {
    const std::string lower = to_lower(tok);
    if (lower == "permanent")
        return 0LL;
    // dd-mmm-yyyy
    const auto dash1 = lower.find('-');
    if (dash1 == std::string::npos)
        return std::nullopt;
    const auto dash2 = lower.find('-', dash1 + 1);
    if (dash2 == std::string::npos)
        return std::nullopt;
    const std::string_view day_s(lower.data(), dash1);
    const std::string_view mon_s(lower.data() + dash1 + 1, dash2 - dash1 - 1);
    const std::string_view year_s(lower.data() + dash2 + 1, lower.size() - dash2 - 1);
    if (day_s.empty() || year_s.empty())
        return std::nullopt;
    int day = 0;
    for (char c : day_s) {
        if (c < '0' || c > '9')
            return std::nullopt;
        day = day * 10 + (c - '0');
    }
    long long year = 0;
    for (char c : year_s) {
        if (c < '0' || c > '9')
            return std::nullopt;
        year = year * 10 + (c - '0');
    }
    static constexpr std::array<std::string_view, 12> months = {
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"};
    unsigned month = 0;
    for (std::size_t i = 0; i < months.size(); ++i) {
        if (mon_s == months[i]) {
            month = static_cast<unsigned>(i + 1);
            break;
        }
    }
    if (month == 0)
        return std::nullopt;
    if (year == 0)
        return 0LL; // year 0 = permanent (FlexLM convention)
    if (day < 1 || day > 31)
        return std::nullopt;
    return epoch_from_civil(year, month, static_cast<unsigned>(day)) ;
}

} // namespace parse_detail

/// Parse one logical `INCREMENT` (or legacy `FEATURE`) line:
///   INCREMENT feature vendor_daemon version exp_date num_lic [options...]
/// Returns nullopt for anything else / malformed lines. Signature fields
/// (SIGN=/ck=) are ignored — never emitted (they are not key material we
/// want to ship, and key_hint is derived elsewhere).
inline std::optional<FlexlmIncrement> parse_flexlm_increment(std::string_view line) {
    const auto tokens = parse_detail::split_ws(parse_detail::trim(line));
    if (tokens.size() < 6)
        return std::nullopt;
    const std::string kw = parse_detail::to_lower(tokens[0]);
    if (kw != "increment" && kw != "feature")
        return std::nullopt;
    const auto expiry = parse_detail::parse_flexlm_date(tokens[4]);
    if (!expiry)
        return std::nullopt;
    FlexlmIncrement inc;
    inc.feature = tokens[1];
    inc.vendor_daemon = tokens[2];
    inc.version = tokens[3];
    inc.expiry_epoch = *expiry;
    const std::string count = parse_detail::to_lower(tokens[5]);
    if (count == "uncounted") {
        inc.seats = 0;
    } else {
        long seats = 0;
        for (char c : count) {
            if (c < '0' || c > '9')
                return std::nullopt;
            seats = seats * 10 + (c - '0');
        }
        inc.seats = seats;
    }
    return inc;
}

// ── Office ClickToRun release-id classifier ─────────────────────────────────

/// ProductReleaseIds token → license_type. "O365ProPlusRetail" is a
/// subscription SKU despite the Retail suffix, so the 365 check wins.
inline std::string classify_office_release_id(std::string_view release_id) {
    const std::string lower = parse_detail::to_lower(release_id);
    if (lower.find("365") != std::string::npos)
        return "subscription";
    if (lower.find("volume") != std::string::npos)
        return "volume";
    if (lower.find("retail") != std::string::npos)
        return "retail";
    return "unknown";
}

// ── minimal XML plist reader (macOS Info.plist identity) ────────────────────

/// Value of `<key>NAME</key><string>VALUE</string>` in an XML plist ("" when
/// absent or when the plist is binary). Only what the _MASReceipt identity
/// probe needs — deliberately not a general plist parser.
inline std::string plist_string_value(std::string_view xml, std::string_view key) {
    const std::string needle = "<key>" + std::string(key) + "</key>";
    const auto kpos = xml.find(needle);
    if (kpos == std::string_view::npos)
        return {};
    const auto spos = xml.find("<string>", kpos + needle.size());
    if (spos == std::string_view::npos)
        return {};
    const auto vstart = spos + 8;
    const auto send = xml.find("</string>", vstart);
    if (send == std::string_view::npos)
        return {};
    // Guard against a <string> that belongs to a LATER key: allow only
    // whitespace between </key> and <string>.
    for (std::size_t i = kpos + needle.size(); i < spos; ++i) {
        const char c = xml[i];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
            return {};
    }
    std::string value(xml.substr(vstart, send - vstart));
    // Basic XML entity decode.
    static constexpr std::pair<std::string_view, char> ents[] = {
        {"&amp;", '&'}, {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}};
    for (const auto& [ent, ch] : ents) {
        std::size_t p = 0;
        while ((p = value.find(ent, p)) != std::string::npos)
            value.replace(p, ent.size(), 1, ch);
    }
    return value;
}

// ── entitlement_certs outcome decision (pure seam) ─────────────────────────

/// Classifies the outcome of the Linux `entitlement_certs` surface scan from
/// four plain facts, so the decision is unit-testable without a real
/// `/etc/pki/entitlement` directory. Mirrors `run_entitlement_certs_surface`'s
/// (licensing_linux.cpp) branches exactly -- kept here rather than inline so a
/// future refactor of that impure shell can't silently regress the
/// honest-degrade invariants it encodes. Fixed precedence:
/// permission_denied > budget_exhausted > parse_failed > parse_partial > ok.
///   - a refusal (`permission_denied`: the agent could not list the directory,
///     or could not read a certificate) is NEVER an empty or clean surface --
///     "could not check" is not "nothing there". Whatever certs were parsed
///     are still carried in `rows`;
///   - a scan that stopped early (`budget_exhausted`: start gate, truncated
///     listing, too many files or certs) with certs left unexamined is NEVER
///     reported clean, whatever was parsed before it;
///   - a scan where at least one cert parsed AND at least one failed
///     (`any_parse_failure` with `emitted > 0`) is NEVER reported as a clean
///     success -- a lapsed or corrupt entitlement cert must not silently
///     vanish from this authoritative compliance surface. Kept distinct from
///     the total-failure case (`emitted == 0`) so an operator can tell "some
///     certs unreadable" from "couldn't read any of them".
[[nodiscard]] inline ProbeOutcome entitlement_certs_outcome(bool permission_denied,
                                                             bool budget_exhausted,
                                                             std::size_t emitted,
                                                             bool any_parse_failure) {
    if (permission_denied)
        return ProbeOutcome{"entitlement_certs", false, emitted, "cert_permission_denied"};
    if (budget_exhausted)
        return ProbeOutcome{"entitlement_certs", false, emitted, "cert_scan_budget_exhausted"};
    if (emitted == 0 && any_parse_failure)
        return ProbeOutcome{"entitlement_certs", false, 0, "cert_parse_failed"};
    if (any_parse_failure)
        return ProbeOutcome{"entitlement_certs", false, emitted, "cert_parse_partial"};
    return ProbeOutcome{"entitlement_certs", true, emitted, {}};
}

/// True when any outcome is a refusal reported by `entitlement_certs_outcome`
/// (`cert_permission_denied`). The plugin maps it to PERMISSION_DENIED instead
/// of the generic CONSTRAINED surface error.
[[nodiscard]] inline bool has_permission_denied_outcome(const std::vector<ProbeOutcome>& outcomes) {
    for (const auto& o : outcomes) {
        if (!o.ok && o.error == "cert_permission_denied")
            return true;
    }
    return false;
}

// ── typed result status of a run (pure seam) ───────────────────────────────

/// The ABI4 typed status a run reports (status, completeness, provenance token).
struct SurfaceStatus {
    YuzuResultStatus status;
    YuzuResultCompleteness completeness;
    std::string_view provenance;
};

/// Maps a run's per-surface outcomes to the typed result status, or nullopt when
/// every surface was ok (nothing to report: the status stays UNDECLARED). Fixed
/// precedence: a refusal (`cert_permission_denied`) -> PERMISSION_DENIED /
/// PARTIAL / `license_scan:permission_denied`, distinct from the generic failure
/// so a consumer of this seam can tell "could not check" from "the check
/// failed"; any other !ok outcome -> CONSTRAINED / PARTIAL /
/// `license_scan:surface_error`. PARTIAL on both: rows already collected are
/// carried on every degraded path. Pure so the precedence is unit-testable
/// without a plugin context; license_scan_plugin.cpp's propagate_surface_status
/// is the thin shell that hands the result to ctx.set_result_status.
[[nodiscard]] inline std::optional<SurfaceStatus>
surface_result_status(const std::vector<ProbeOutcome>& outcomes) {
    if (has_permission_denied_outcome(outcomes))
        return SurfaceStatus{YUZU_RESULT_STATUS_PERMISSION_DENIED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                             "license_scan:permission_denied"};
    for (const auto& o : outcomes) {
        if (!o.ok)
            return SurfaceStatus{YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                 "license_scan:surface_error"};
    }
    return std::nullopt;
}

// ── per_user_hives outcome decision (pure seam) ────────────────────────────

/// Classifies the Windows `per_user_hives` surface from four plain facts, same seam shape as
/// entitlement_certs_outcome above so run_per_user_surfaces' precedence is unit-testable without
/// a real ProfileList walk. Fixed precedence: privilege_missing > hive_file_refused >
/// hive_unload_failed > profile_list_truncated > ok. `rows` is carried on every branch -- the
/// loaded/live-hive records already gathered are never discarded because one profile degraded.
/// The aggregate reason names only the generic `hive_file_refused`; the per-profile sid + its
/// specific guard token go to the agent log only (ADR-3017 D3/R15: one ProbeOutcome per surface).
[[nodiscard]] inline ProbeOutcome per_user_hives_outcome(bool privilege_missing,
                                                          bool file_refused, bool unload_failed,
                                                          bool truncated, std::size_t rows) {
    if (privilege_missing)
        return ProbeOutcome{"per_user_hives", false, rows, "privilege_missing"};
    if (file_refused)
        return ProbeOutcome{"per_user_hives", false, rows, "hive_file_refused"};
    if (unload_failed)
        return ProbeOutcome{"per_user_hives", false, rows, "hive_unload_failed"};
    if (truncated)
        return ProbeOutcome{"per_user_hives", false, rows, "profile_list_truncated"};
    return ProbeOutcome{"per_user_hives", true, rows, {}};
}

/// True when `name` is a package name dpkg itself accepts: non-empty, first
/// character a letter or digit, the rest letters, digits or one of `-+._`
/// (dpkg 1.23 `pkg_name_is_illegal`, checked with `dpkg --validate-pkgname`).
/// Used before a package name from dpkg-query output is spliced into a
/// filesystem path: no separator, NUL or leading dot can pass, so the result
/// cannot leave its directory.
inline bool is_valid_dpkg_package_name(std::string_view name) {
    if (name.empty())
        return false;
    const auto alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    if (!alnum(name.front()))
        return false;
    for (const char c : name) {
        if (!alnum(c) && c != '-' && c != '+' && c != '.' && c != '_')
            return false;
    }
    return true;
}

} // namespace yuzu::license_scan

#endif // YUZU_LICENSE_SCAN_LICENSING_PARSERS_HPP
