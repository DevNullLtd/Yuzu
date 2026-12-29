#pragma once

/**
 * windows_updates_parsers.hpp — pure parse/format helpers for the
 * windows_updates plugin's `installed` and `missing` actions.
 *
 * Header-only and OS-free (the discovery_parsers.hpp / firewall_parsers.hpp
 * pattern) so every shell-out's text format, and the WMI/WUA COM result
 * shapes, are unit-tested on every host (test_windows_updates_parsers.cpp) --
 * the run_bounded_subprocess calls and the Windows COM/WMI plumbing in
 * windows_updates_plugin.cpp are the impure shell.
 *
 * WmiRow (agents/shared/wmi_bounded.hpp) and the live WUA COM interfaces are
 * both _WIN32-gated types, so the two Windows-sourced formatters below take
 * small portable synthetic structs (HotfixRow / UpdateRow) instead -- the
 * plugin's Windows leg maps a WmiRow / IUpdate into one of these before
 * calling in, and this file compiles and is tested on every platform.
 */

#include <nlohmann/json.hpp>
#include <wire_utf8.hpp>      // yuzu::shared::utf8_prefix_len (agents/shared)
#include <yuzu/plugin.h>          // YuzuResultStatus / YuzuResultCompleteness (portable, C ABI)
#include <yuzu/string_utils.hpp>  // yuzu::util::safe_output_field (BR-07)
#include <yuzu/agent/pkgdb_changes_read.hpp> // the package-changes read model (types only; portable)
#include <yuzu/agent/win_update_history.hpp> // the history read model (types only; portable)

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::windows_updates {

/// What to do with one more patch_connectivity target against ONE dispatch deadline (pure: the
/// caller passes both clock readings, so a fake clock tests every branch). `skip` is true once the
/// deadline has been reached; otherwise `timeout_s` is the requested per-target timeout clamped to
/// what is left of the dispatch (whole seconds, at least 1). Called twice per target: before the
/// name lookup and again AFTER it, so a slow lookup shortens the connect that follows and the
/// dispatch ends by its deadline.
struct TargetPlan {
    bool skip{false};
    int timeout_s{0};
};

[[nodiscard]] inline TargetPlan plan_target(std::chrono::steady_clock::time_point deadline,
                                            std::chrono::steady_clock::time_point now,
                                            int requested_timeout_s) {
    if (now >= deadline)
        return {true, 0};
    const auto left = std::chrono::duration_cast<std::chrono::seconds>(deadline - now).count();
    if (left <= 0)
        return {true, 0}; // under a second left: nothing useful fits
    const auto clamped = std::min<long long>(requested_timeout_s, left);
    return {false, static_cast<int>(clamped < 1 ? 1 : clamped)};
}

using yuzu::util::safe_output_field;

// ── dates: every `installed` row carries ISO 8601 UTC or `-` ────────────────

inline constexpr std::int64_t kMaxIsoUnix = 253402300799; // 9999-12-31T23:59:59Z

/// `YYYY-MM-DDTHH:MM:SSZ` for a Unix time in [0, 9999-12-31T23:59:59Z]; `-` outside it.
[[nodiscard]] inline std::string iso_utc(std::int64_t unix_s) {
    if (unix_s < 0 || unix_s > kMaxIsoUnix)
        return "-";
    namespace c = std::chrono;
    const auto days = unix_s / 86400;
    const auto rem = unix_s % 86400;
    const c::year_month_day ymd{c::sys_days{c::days{days}}};
    return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", static_cast<int>(ymd.year()),
                       static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()),
                       rem / 3600, rem % 3600 / 60, rem % 60);
}

/// A COM/OLE automation date (days since 1899-12-30, fraction = time of day, UTC as the WUA
/// history API returns it) as Unix seconds. nullopt for a value outside 1970-01-01..9999-12-31
/// or not finite: a date is never guessed.
[[nodiscard]] inline std::optional<std::int64_t> ole_date_to_unix(double ole) {
    constexpr double kUnixEpochOle = 25569.0;   // 1970-01-01
    constexpr double kMaxOle = 2958465.999999;  // 9999-12-31
    if (!std::isfinite(ole) || ole < kUnixEpochOle || ole > kMaxOle)
        return std::nullopt;
    return std::llround((ole - kUnixEpochOle) * 86400.0);
}

namespace detail {
// Whole-string unsigned parse in `base`; false on an empty string, a stray character or overflow.
[[nodiscard]] inline bool parse_uint(std::string_view s, unsigned long long& out, int base = 10) {
    if (s.empty())
        return false;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), out, base);
    return ec == std::errc{} && end == s.data() + s.size();
}
} // namespace detail

/// The InstalledOn text of Win32_QuickFixEngineering as an ISO date. Accepts exactly
/// `M/D/YYYY` (a real calendar day, year 1970 or later; `YYYY-MM-DD`) or a 16-digit hex
/// FILETIME (`YYYY-MM-DDTHH:MM:SSZ`); anything else is `-`.
[[nodiscard]] inline std::string qfe_date_iso(std::string_view text) {
    while (!text.empty() && (text.back() == '\r' || text.back() == '\n' || text.back() == ' '))
        text.remove_suffix(1);
    while (!text.empty() && text.front() == ' ')
        text.remove_prefix(1);
    unsigned long long v = 0;
    if (text.size() == 16 && detail::parse_uint(text, v, 16)) {
        constexpr unsigned long long kTicksPerSecond = 10'000'000ULL;
        constexpr unsigned long long kUnixEpochFiletimeSeconds = 11'644'473'600ULL;
        const auto seconds = v / kTicksPerSecond;
        if (seconds < kUnixEpochFiletimeSeconds)
            return "-";
        return iso_utc(static_cast<std::int64_t>(seconds - kUnixEpochFiletimeSeconds));
    }
    const auto s1 = text.find('/');
    const auto s2 = s1 == std::string_view::npos ? s1 : text.find('/', s1 + 1);
    if (s2 == std::string_view::npos)
        return "-";
    const auto ms = text.substr(0, s1);
    const auto ds = text.substr(s1 + 1, s2 - s1 - 1);
    const auto ys = text.substr(s2 + 1);
    unsigned long long m = 0, d = 0, y = 0;
    if (ms.size() > 2 || ds.size() > 2 || ys.size() != 4 || !detail::parse_uint(ms, m) ||
        !detail::parse_uint(ds, d) || !detail::parse_uint(ys, y) || y < 1970)
        return "-";
    namespace c = std::chrono;
    const c::year_month_day ymd{c::year{static_cast<int>(y)}, c::month{static_cast<unsigned>(m)},
                                c::day{static_cast<unsigned>(d)}};
    if (!ymd.ok())
        return "-";
    return std::format("{:04}-{:02}-{:02}", static_cast<int>(ymd.year()),
                       static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()));
}

/// The first `KB<digits>` in an update title that neither continues a word nor runs into one, in
/// either letter case, as `KB<digits>` (`KB5034441`), or empty when it has none. The QFE merge
/// compares upper-case ids.
[[nodiscard]] inline std::string kb_from_title(std::string_view title) {
    for (std::size_t at = 0; at + 2 < title.size(); ++at) {
        if ((title[at] != 'K' && title[at] != 'k') || (title[at + 1] != 'B' && title[at + 1] != 'b'))
            continue;
        if (at > 0 && std::isalnum(static_cast<unsigned char>(title[at - 1])))
            continue; // `SDKB2019` names no KB
        auto end = at + 2;
        while (end < title.size() && title[end] >= '0' && title[end] <= '9')
            ++end;
        if (end > at + 2 &&
            (end == title.size() || !std::isalnum(static_cast<unsigned char>(title[end]))))
            return "KB" + std::string(title.substr(at + 2, end - at - 2));
    }
    return {};
}

// ── missing (Windows: run_bounded_wmi_query error token) ───────────────────

struct WmiFailureStatus {
    YuzuResultStatus status;
    YuzuResultCompleteness completeness;
    std::string provenance;
};

/// Classify a yuzu::shared::wmi::BoundedQueryResult::error token into the
/// ABI4 result-status seam by hand. run_bounded_wmi_query returns its own
/// typed error (a stable string token), not a yuzu::agent::SubprocessResult,
/// so runner_status.hpp's classify_runner_failure doesn't apply to it --
/// this is the WMI-side equivalent of that same mapping.
///
/// com_init_failed / wbem_locator_failed / wmi_connect_failed_<hr> mean the
/// WMI/COM plumbing itself never came up (UNAVAILABLE -- there is no
/// connection to have degraded). wmi_query_failed_<hr> / wmi_next_timeout /
/// wmi_deadline_exceeded / wmi_next_failed_<hr> mean the connection worked
/// but the query itself degraded mid-flight (CONSTRAINED). Both are
/// PARTIAL: neither shape leaves the caller with a result it should treat as
/// a complete, trustworthy enumeration. An unrecognised token (a future
/// error shape this file hasn't been taught yet) falls into the CONSTRAINED
/// branch -- the honest middle ground between "definitely never connected"
/// and silently treating an unknown failure as success.
[[nodiscard]] inline WmiFailureStatus classify_wmi_error(const std::string& token) {
    if (token == "com_init_failed" || token.starts_with("wbem_locator_failed") ||
        token.starts_with("wmi_connect_failed_")) {
        return WmiFailureStatus{YUZU_RESULT_STATUS_UNAVAILABLE,
                                YUZU_RESULT_COMPLETENESS_PARTIAL, "wmi_bounded:" + token};
    }
    return WmiFailureStatus{YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                            "wmi_bounded:" + token};
}

// ── installed: one row shape on every OS ────────────────────────────────────

/// `<kind>|identifier|description|install_date|source`: kind `update` (Windows, macOS) or
/// `package` (Linux); install_date is ISO 8601 UTC, a bare ISO date where the source has only a
/// date, or `-`. The row a failed or empty read writes is narrower: see installed_sentinel.
struct InstalledRow {
    std::string kind;
    std::string identifier;
    std::string description;
    std::string install_date;
    std::string source;
};

// ponytail: one cap for every cell; an update title or a version is far below it.
inline constexpr std::size_t kMaxCellBytes = 4096;

/// A cell of an `installed` row: cut at kMaxCellBytes on a UTF-8 boundary and then marked `...`; a
/// NUL becomes a space, because the output is read as a C string and would end at it.
[[nodiscard]] inline std::string installed_cell(std::string_view text) {
    const auto length = yuzu::shared::utf8_prefix_len(text, kMaxCellBytes);
    std::string cell(text.substr(0, length));
    if (length < text.size())
        cell += "...";
    std::ranges::replace(cell, '\0', ' ');
    return safe_output_field(cell);
}

/// Every cell is endpoint-derived text, so every cell goes through installed_cell (BR-07).
[[nodiscard]] inline std::string format_installed_row(const InstalledRow& r) {
    return std::format("{}|{}|{}|{}|{}", installed_cell(r.kind), installed_cell(r.identifier),
                       installed_cell(r.description), installed_cell(r.install_date),
                       installed_cell(r.source));
}

/// True when one of the row's cells is over the cap, so format_installed_row writes it cut.
[[nodiscard]] inline bool row_is_cut(const InstalledRow& r) {
    return std::max({r.kind.size(), r.identifier.size(), r.description.size(),
                     r.install_date.size(), r.source.size()}) > kMaxCellBytes;
}

/// The one row a failed or empty read writes in place of data: `status|none|<reason>`. Three cells,
/// not five, so a result-set column matcher, which takes only a row of the declared width, never reads
/// it as an item of the device; and a row kind of its own, so a dashboard filter on an item kind does
/// not count it either.
[[nodiscard]] inline std::string installed_sentinel(std::string_view description) {
    return std::format("status|none|{}", installed_cell(description));
}

// ── installed (Windows: WUA update history + WMI Win32_QuickFixEngineering) ────

struct HotfixRow {
    std::string hotfix_id;
    std::string description;
    std::string installed_on;
};

// UpdateOperation / OperationResultCode values of wuapi.h; windows_updates_plugin.cpp and
// win_update_history.cpp static_assert them against the header.
inline constexpr std::uint32_t kOpInstallation = 1;
inline constexpr std::uint32_t kResultSucceeded = 2;
inline constexpr std::uint32_t kResultSucceededWithErrors = 3;

/// The history's successful installations only: not removals, not failed, aborted or unfinished
/// attempts. Newest first, as the history API returns them. The identifier is the KB in the
/// title, else the update id, else `-`.
[[nodiscard]] inline std::vector<InstalledRow> history_rows(
    const std::vector<yuzu::agent::win::UpdateHistoryEntry>& entries) {
    std::vector<InstalledRow> out;
    for (const auto& e : entries) {
        if (e.operation != kOpInstallation ||
            (e.result_code != kResultSucceeded && e.result_code != kResultSucceededWithErrors))
            continue;
        auto id = kb_from_title(e.title);
        if (id.empty())
            id = e.update_id.empty() ? "-" : e.update_id;
        const auto unix_s = ole_date_to_unix(e.date);
        out.push_back({"update", std::move(id), e.title, unix_s ? iso_utc(*unix_s) : "-",
                       "wua_history"});
    }
    return out;
}

/// What the Win32_QuickFixEngineering query answered: an error token (a failed query) or rows.
struct QfeRead {
    std::optional<std::string> error;
    bool truncated{false};
    std::vector<HotfixRow> rows;
};

[[nodiscard]] inline std::string history_stage_token(yuzu::agent::win::UpdateHistoryStage s) {
    using S = yuzu::agent::win::UpdateHistoryStage;
    switch (s) {
    case S::none: return "none";
    case S::com_init: return "com_init";
    case S::create_session: return "create_session";
    case S::create_searcher: return "create_searcher";
    case S::count: return "count";
    case S::query: return "query";
    case S::entry: return "entry";
    }
    return "unknown";
}

/// The provenance of a failed history read: the bounded cause, else the failed stage and its HRESULT.
/// Empty when the read answered.
[[nodiscard]] inline std::string history_failure(const yuzu::agent::win::UpdateHistoryRead& h) {
    using yuzu::agent::BoundedStatus;
    if (h.status != BoundedStatus::Completed)
        return std::format("windows_updates:wua_history:{}", yuzu::agent::bounded_cause(h.status));
    if (!h.api_available)
        return "windows_updates:wua_history:unsupported";
    if (h.stage == yuzu::agent::win::UpdateHistoryStage::none)
        return {};
    if (h.hresult == 0)
        return std::format("windows_updates:wua_history:{}", history_stage_token(h.stage));
    return std::format("windows_updates:wua_history:{}_hresult_{:08x}",
                       history_stage_token(h.stage), static_cast<std::uint32_t>(h.hresult));
}

struct InstalledAnswer {
    YuzuResultStatus status{YUZU_RESULT_STATUS_OK};
    YuzuResultCompleteness completeness{YUZU_RESULT_COMPLETENESS_FULL};
    std::string provenance;
    std::vector<std::string> lines;
};

/// A cut cell no longer equals what the device holds, so an exact match on it can miss: the answer
/// is CONSTRAINED and PARTIAL, with the token added to whatever it already names.
inline void note_cut_cell(InstalledAnswer& out) {
    out.status = YUZU_RESULT_STATUS_CONSTRAINED;
    out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
    if (!out.provenance.empty())
        out.provenance += ',';
    out.provenance += "windows_updates:installed:cell_cut";
}

/// Merges the two Windows sources: the history's rows first, then the QFE rows whose KB no
/// history row carries. One source failed and the other answered: the answered rows, CONSTRAINED
/// and PARTIAL naming the failed source. Both failed: one sentinel row, PARTIAL, UNAVAILABLE when
/// neither source came up (the history read completed with a stage failure or no API, and the WMI
/// connection itself failed), else CONSTRAINED: a history read that did not complete (timed out,
/// busy, abandoned, rejected) is CONSTRAINED (ADR-3008 D4). A history read cut at its entry cap, or
/// a QFE query cut at its row cap, is CONSTRAINED and PARTIAL (ADR-3008 D4: a read that stopped at a
/// cap), and so is a history collection shorter than the count the service reported
/// (`short_collection`). A read that answered with nothing is a sentinel row
/// saying so, never a statement that nothing is installed.
[[nodiscard]] inline InstalledAnswer installed_answer_windows(
    const yuzu::agent::win::UpdateHistoryRead& history, const QfeRead& qfe) {
    InstalledAnswer out;
    const auto history_error = history_failure(history);
    const bool history_failed = !history_error.empty();
    const auto qfe_error = qfe.error ? classify_wmi_error(*qfe.error).provenance : std::string{};

    if (history_failed && qfe.error) {
        const bool neither_came_up =
            history.status == yuzu::agent::BoundedStatus::Completed &&
            classify_wmi_error(*qfe.error).status == YUZU_RESULT_STATUS_UNAVAILABLE;
        out.status = neither_came_up ? YUZU_RESULT_STATUS_UNAVAILABLE
                                     : YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = history_error + "," + qfe_error;
        out.lines.push_back(installed_sentinel("update history unavailable: " + out.provenance));
        return out;
    }

    std::vector<InstalledRow> rows;
    if (!history_failed)
        rows = history_rows(history.entries);
    if (!qfe.error) {
        std::vector<std::string> known;
        known.reserve(rows.size());
        for (const auto& r : rows)
            known.push_back(r.identifier);
        for (const auto& h : qfe.rows) {
            auto kb = h.hotfix_id;
            std::ranges::transform(kb, kb.begin(), [](unsigned char c) { return std::toupper(c); });
            if (std::ranges::find(known, kb) != known.end())
                continue;
            rows.push_back({"update", h.hotfix_id, h.description, qfe_date_iso(h.installed_on), "qfe"});
        }
    }

    if (history_failed || qfe.error) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = history_failed ? history_error : qfe_error;
    } else if (history.short_collection || history.truncated || qfe.truncated) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = history.short_collection ? "windows_updates:wua_history:short_collection"
                         : history.truncated      ? "windows_updates:wua_history:row_cap"
                                                  : "wmi_bounded:row_cap_truncated";
    }

    if (rows.empty())
        out.lines.push_back(installed_sentinel("no update history reported"));
    for (const auto& r : rows)
        out.lines.push_back(format_installed_row(r));
    if (std::ranges::any_of(rows, row_is_cut))
        note_cut_cell(out);
    return out;
}

// ── missing (Windows: WUA COM IUpdateCollection) ───────────────────────────

struct UpdateRow {
    std::string title;
    std::string msrc_severity; // may be empty -- not every update is a security update
};

/// Format available-update rows into the plugin's `available|title|severity`
/// wire shape. An empty msrc_severity formats to a trailing empty field
/// (matches the old PowerShell pipeline's `$u.MsrcSeverity`, which was blank
/// for the same non-security-update case) -- never dropped or defaulted to a
/// placeholder, so a consumer can tell "no severity" from "field missing".
[[nodiscard]] inline std::vector<std::string> format_update_rows(
    const std::vector<UpdateRow>& rows) {
    std::vector<std::string> out;
    out.reserve(rows.size());
    for (const auto& r : rows) {
        out.push_back(std::format("available|{}|{}", safe_output_field(r.title),
                                  safe_output_field(r.msrc_severity)));
    }
    return out;
}

// ── installed (Linux: the dpkg and rpm databases) ───────────────────────────

/// `package|name|version|iso|dpkg-or-rpm` for every package, the most recently changed first, then by
/// name; a package with no date comes last. The last cell is the database the package is in.
[[nodiscard]] inline std::vector<std::string> package_change_rows(
    const std::vector<yuzu::agent::PackageChangeRow>& packages) {
    std::vector<const yuzu::agent::PackageChangeRow*> order;
    order.reserve(packages.size());
    for (const auto& p : packages)
        order.push_back(&p);
    std::ranges::sort(order, [](const auto* a, const auto* b) {
        if (a->changed_at.has_value() != b->changed_at.has_value())
            return a->changed_at.has_value();
        if (a->changed_at != b->changed_at)
            return *a->changed_at > *b->changed_at;
        return a->name < b->name;
    });
    std::vector<std::string> out;
    out.reserve(order.size());
    for (const auto* p : order)
        out.push_back(format_installed_row({"package", p->name, p->version,
                                            p->changed_at ? iso_utc(*p->changed_at) : "-",
                                            p->source}));
    return out;
}

/// The Linux answer: every installed package, or one sentinel row naming why not. A read that did
/// not complete is CONSTRAINED and PARTIAL with `pkgdb:<bounded cause>` (ADR-3008 D4); a completed
/// read that failed is CONSTRAINED and PARTIAL with the reader's own token; no database at all is
/// UNAVAILABLE. A completed read that lists no package is one sentinel row saying so, CONSTRAINED and
/// PARTIAL with `pkgdb:empty`. Never a list
/// a failed read cut short. A list whose rows are short of something (`degraded`: no dates, an empty
/// version) keeps its rows and is CONSTRAINED and PARTIAL naming it.
[[nodiscard]] inline InstalledAnswer installed_answer_linux(const yuzu::agent::PackageChangesRead& read) {
    InstalledAnswer out;
    const std::string failure =
        read.status != yuzu::agent::BoundedStatus::Completed
            ? std::format("pkgdb:{}", yuzu::agent::bounded_cause(read.status))
            : read.failure;
    if (!failure.empty()) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = "windows_updates:" + failure;
        out.lines.push_back(installed_sentinel("package database unavailable: " + failure));
    } else if (!read.database_found) {
        out.status = YUZU_RESULT_STATUS_UNAVAILABLE;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = "windows_updates:pkgdb:no_database";
        out.lines.push_back(installed_sentinel("no dpkg or rpm database found"));
    } else {
        out.lines = package_change_rows(read.packages);
        // A database that lists no package says nothing about what the device holds (a host managed
        // by another package manager keeps an empty one), so it is never a definite non-match.
        const std::string degraded = out.lines.empty() ? "pkgdb:empty" : read.degraded;
        if (!degraded.empty()) {
            out.status = YUZU_RESULT_STATUS_CONSTRAINED;
            out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
            out.provenance = "windows_updates:" + degraded;
        }
        if (out.lines.empty())
            out.lines.push_back(installed_sentinel("no packages reported"));
        if (std::ranges::any_of(read.packages, [](const auto& p) {
                return std::max({p.name.size(), p.version.size(), p.source.size()}) > kMaxCellBytes;
            }))
            note_cut_cell(out);
    }
    return out;
}

// ── missing (Linux: apt list --upgradable) ─────────────────────────────────

struct AptListEntry {
    std::string name;
    std::string version;
};

/// Parse one `apt list` data line ("name/repo version arch [...]") into
/// {name, version}. Returns nullopt for the "Listing..." header apt always
/// prints first, or any line without both a '/' and a following space.
[[nodiscard]] inline std::optional<AptListEntry> parse_apt_list_line(std::string_view line) {
    if (line.starts_with("Listing"))
        return std::nullopt;
    auto slash = line.find('/');
    auto space = line.find(' ');
    if (slash == std::string_view::npos || space == std::string_view::npos)
        return std::nullopt;
    auto name = std::string(line.substr(0, slash));
    auto rest = line.substr(space + 1);
    auto ver_end = rest.find(' ');
    auto version = std::string(ver_end != std::string_view::npos ? rest.substr(0, ver_end) : rest);
    return AptListEntry{std::move(name), std::move(version)};
}

/// `apt list --upgradable` -> `available|name|version`. No fallback branch:
/// a non-matching line is silently dropped, matching the pre-migration
/// parser exactly (it only ever set its `found` flag on a successful
/// name/version parse).
[[nodiscard]] inline std::vector<std::string> parse_apt_upgradable(
    const std::vector<std::string>& lines) {
    std::vector<std::string> out;
    for (const auto& line : lines) {
        if (auto entry = parse_apt_list_line(line)) {
            out.push_back(std::format("available|{}|{}", safe_output_field(entry->name),
                                      safe_output_field(entry->version)));
        }
    }
    return out;
}

// ── missing (Linux fallback: yum check-update) ──────────────────────────────

/// `yum check-update` -> `available|<line>`, dropping the "Loaded"/"Loading"
/// plugin-banner lines yum prints on stderr-merged output. Blank-line
/// filtering (the old `| grep -v '^$'`) needs no code here: run_bounded_
/// subprocess's SubprocessResult::lines already drops blank lines.
[[nodiscard]] inline std::vector<std::string> parse_yum_checkupdate(
    const std::vector<std::string>& lines) {
    std::vector<std::string> out;
    out.reserve(lines.size());
    for (const auto& line : lines) {
        if (line.starts_with("Loaded") || line.starts_with("Loading"))
            continue;
        out.push_back(std::format("available|{}", safe_output_field(line)));
    }
    return out;
}

// ── missing (macOS: softwareupdate -l) ──────────────────────────────────────

/// `softwareupdate -l` -> `available|<line>`, trimming leading
/// whitespace/`*` bullets and dropping banner/status lines ("Software
/// Update", "Finding...", "No new..."). A line that is ENTIRELY whitespace/
/// `*` (find_first_not_of returns npos) is left un-trimmed rather than
/// cleared -- a verbatim carry-over of the pre-migration parser's own
/// behaviour for that edge case, not a new decision made here.
[[nodiscard]] inline std::vector<std::string> parse_softwareupdate_list(
    const std::vector<std::string>& lines) {
    std::vector<std::string> out;
    for (const auto& line : lines) {
        auto trimmed = line;
        auto start = trimmed.find_first_not_of(" \t*");
        if (start != std::string::npos)
            trimmed = trimmed.substr(start);
        if (trimmed.empty() || trimmed.starts_with("Software Update"))
            continue;
        if (trimmed.starts_with("Finding") || trimmed.starts_with("No new"))
            continue;
        out.push_back(std::format("available|{}", safe_output_field(trimmed)));
    }
    return out;
}

// ── installed (macOS: system_profiler SPInstallHistoryDataType -json) ───────

/// What the macOS install-history document held: the rows, newest first, whether the cap cut them,
/// and how many entries could not be read as a row.
struct InstallHistory {
    std::vector<std::string> lines;
    bool truncated{false};
    bool cell_cut{false};
    std::size_t unreadable{0};
};

inline constexpr std::size_t kMaxInstallHistoryRows = 2000;

/// `YYYY-MM-DDTHH:MM:SSZ`, digits where a date has them.
[[nodiscard]] inline bool is_iso_utc_shape(std::string_view d) {
    constexpr std::string_view kShape = "dddd-dd-ddTdd:dd:ddZ";
    if (d.size() != kShape.size())
        return false;
    for (std::size_t i = 0; i < d.size(); ++i) {
        const bool digit = d[i] >= '0' && d[i] <= '9';
        if (kShape[i] == 'd' ? !digit : d[i] != kShape[i])
            return false;
    }
    return true;
}

/// Parses `system_profiler SPInstallHistoryDataType -json` into
/// `update|name|version|install_date|install_history` rows, newest first (an ISO date sorts as text),
/// then by name, at most kMaxInstallHistoryRows. nullopt when the text is not that document (cut
/// mid-object, another shape): a failed read is never zero rows. An empty array is a document with
/// no entries. An entry without a non-empty string `_name` is not a row and is counted in
/// `unreadable`; a date that is not the ISO shape is `-`.
[[nodiscard]] inline std::optional<InstallHistory> parse_install_history_json(std::string_view text) {
    const auto doc = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
    if (doc.is_discarded() || !doc.is_object())
        return std::nullopt;
    const auto list = doc.find("SPInstallHistoryDataType");
    if (list == doc.end() || !list->is_array())
        return std::nullopt;

    const auto text_of = [](const nlohmann::json& entry, const char* key) {
        const auto it = entry.find(key);
        return it != entry.end() && it->is_string() ? it->get<std::string>() : std::string{};
    };
    std::vector<InstalledRow> rows;
    std::size_t unreadable = 0;
    for (const auto& entry : *list) {
        if (!entry.is_object() || text_of(entry, "_name").empty()) {
            ++unreadable;
            continue;
        }
        auto date = text_of(entry, "install_date");
        rows.push_back({"update", text_of(entry, "_name"), text_of(entry, "install_version"),
                        is_iso_utc_shape(date) ? std::move(date) : "-", "install_history"});
    }
    std::ranges::sort(rows, [](const InstalledRow& a, const InstalledRow& b) {
        // "-" is below every digit, so an undated row sorts last in this descending order.
        return a.install_date != b.install_date ? a.install_date > b.install_date
                                                : a.identifier < b.identifier;
    });
    InstallHistory out;
    out.unreadable = unreadable;
    out.truncated = rows.size() > kMaxInstallHistoryRows;
    if (out.truncated)
        rows.resize(kMaxInstallHistoryRows);
    out.cell_cut = std::ranges::any_of(rows, row_is_cut);
    out.lines.reserve(rows.size());
    for (const auto& r : rows)
        out.lines.push_back(format_installed_row(r));
    return out;
}

/// The macOS answer. `run_failure` is the provenance of a run that is not a complete document (the
/// caller's judgement of the runner's outcome), empty when it is one. A failed run or a document of
/// another shape is a sentinel row and CONSTRAINED/PARTIAL, never zero rows; an empty history is a
/// sentinel row saying nothing was reported; a cut at the row cap is CONSTRAINED/PARTIAL. An entry that could not
/// be read makes the answer CONSTRAINED/PARTIAL: the readable rows are kept, and with none of them
/// the answer is the failure's sentinel row.
[[nodiscard]] inline InstalledAnswer installed_answer_macos(std::string_view run_failure,
                                                            const std::vector<std::string>& lines) {
    InstalledAnswer out;
    const auto fail = [&out](std::string provenance) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.lines.push_back(installed_sentinel("install history unavailable: " + provenance));
        out.provenance = std::move(provenance);
    };
    if (!run_failure.empty()) {
        fail(std::string(run_failure));
        return out;
    }
    std::string text;
    for (const auto& line : lines) {
        text += line;
        text += '\n';
    }
    auto parsed = parse_install_history_json(text);
    if (!parsed) {
        fail("windows_updates:system_profiler:unreadable_json");
        return out;
    }
    constexpr std::string_view kUnreadable = "windows_updates:install_history:unreadable_entry";
    if (parsed->unreadable != 0 && parsed->lines.empty()) {
        fail(std::string(kUnreadable));
        return out;
    }
    if (parsed->unreadable != 0 || parsed->truncated) {
        out.status = YUZU_RESULT_STATUS_CONSTRAINED;
        out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        out.provenance = parsed->unreadable != 0 ? std::string(kUnreadable)
                                                 : "windows_updates:install_history:row_cap";
    }
    if (parsed->cell_cut)
        note_cut_cell(out);
    out.lines = std::move(parsed->lines);
    if (out.lines.empty())
        out.lines.push_back(installed_sentinel("no update history reported"));
    return out;
}


} // namespace yuzu::windows_updates
