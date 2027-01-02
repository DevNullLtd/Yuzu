#pragma once

/// @file result_parsing.hpp
/// Shared utilities for parsing pipe-delimited plugin output into columns.
/// Used by: SSE row rendering, ResponseStore facet extraction, DashboardRoutes
/// fragment rendering.

#include <algorithm>
#include <charconv>
#include <optional>
#include <string_view>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace yuzu::server {

// -- Column schemas per plugin ------------------------------------------------

/// Default column schema for unknown plugins.
inline const std::vector<std::string> kDefaultColumns{"Agent", "Output"};

/// Sentinel: Echo SQL results use dynamic schemas (sent via __schema__ protocol line).
inline const std::vector<std::string> kEchoDynamic{"Agent", "Output"};

/// Check if a line is an Echo protocol line (__schema__ or __total__).
inline bool is_echo_protocol_line(const std::string& line) {
    return line.starts_with("__schema__|") || line.starts_with("__total__|");
}

/// An Echo total refers to the whole projection. Only a complete, final protocol line
/// can declare it. The agent observes at most 10,000 rows per SQL execution.
inline std::optional<int> echo_trailer_total(std::string_view output) {
    if (output.ends_with('\n')) output.remove_suffix(1);
    const auto nl = output.rfind('\n');
    auto tail = nl == output.npos ? output : output.substr(nl + 1);
    if (tail.ends_with('\r')) tail.remove_suffix(1);
    if (!tail.starts_with("__total__|")) return std::nullopt;
    tail.remove_prefix(10);
    int count{};
    const auto [end, error] = std::from_chars(tail.data(), tail.data() + tail.size(), count);
    if (error != std::errc{} || end != tail.data() + tail.size() || count < 0 || count > 10000)
        return std::nullopt;
    return count;
}

/// Parse column names from a __schema__|col1|col2|... line.
inline std::vector<std::string> parse_echo_schema_line(const std::string& line) {
    std::vector<std::string> cols;
    if (!line.starts_with("__schema__|")) return cols;
    size_t pos = 11; // skip "__schema__|"
    while (pos <= line.size()) {
        auto p = line.find('|', pos);
        if (p == std::string::npos) {
            cols.push_back(line.substr(pos));
            break;
        }
        cols.push_back(line.substr(pos, p - pos));
        pos = p + 1;
    }
    return cols;
}

/// Returns the column names for a given plugin.
inline const std::vector<std::string>& columns_for_plugin(const std::string& plugin) {
    static const std::unordered_map<std::string, std::vector<std::string>> kSchemas{
        {"chargen",     {"Agent", "Output"}},
        {"procfetch",   {"Agent", "PID", "Name", "Path", "SHA-1"}},
        // netstat: static fallback for the netstat_list action (7 cols after
        // Agent). The `attribution` action's 9-column schema (adds Process
        // Name/Process Path) rides the content-definition result_schema via
        // DashboardRoutes::resolve_render_columns instead of a kSchemas
        // entry here -- see roadmap D2 (#3403) -- so this stays netstat_list
        // shaped rather than trying to serve both actions from one static row.
        {"netstat",     {"Agent", "Proto", "Local Addr", "Local Port",
                         "Remote Addr", "Remote Port", "State", "PID"}},
        {"vuln_scan",   {"Agent", "Severity", "Category", "Title", "Detail"}},
        // bitlocker.state: every row, the leading status row included, is four cells.
        {"bitlocker",   {"Agent", "Row Kind", "Volume", "State", "Method"}},
        {"echo",         {"Agent", "Output"}}, // Dynamic: overridden by __schema__ protocol
    };
    static const std::vector<std::string> kKeyValue{"Agent", "Key", "Value"};
    static const std::unordered_set<std::string> kKeyValuePlugins{
        "status",          "device_identity", "os_info",       "hardware",
        "users",           "installed_apps",  "msi_packages",  "network_config",
        "diagnostics",     "agent_actions",   "processes",     "services",
        "files",           "network_diag",    "network_actions","firewall",
        "antivirus",       "windows_updates","event_logs",
        "sccm",            "script_exec",     "software_actions","interaction"};

    auto it = kSchemas.find(plugin);
    if (it != kSchemas.end()) return it->second;
    if (kKeyValuePlugins.contains(plugin)) return kKeyValue;
    return kDefaultColumns;
}

// -- Per-cell operator hints --------------------------------------------------
//
// A rendered cell's raw value can have a non-obvious meaning an operator
// reading the results table has no way to infer from the value alone (#4187:
// autoruns' `enabled=unknown` reads as "maybe disabled?" without context --
// it actually means the scan couldn't determine enablement at all, a
// completeness gap, not a disabled-vs-enabled fact). Table-driven so this
// stays a small, reviewable list of (plugin, row-kind, column, value) ->
// hint entries rather than a plugin-name branch inside the shared renderer
// every plugin's rows pass through.

struct CellHint {
    std::string_view plugin;
    std::string_view row_kind; // fields[0] to match; empty = any row kind
    std::size_t field_index;
    std::string_view value;
    std::string_view hint;
};

inline const std::vector<CellHint>& cell_hints() {
    static const std::vector<CellHint> kHints{
        // field_index 7 = the `enabled` column in autoruns' format_row
        // (agents/plugins/autoruns/src/autoruns_parsers.hpp) -- keep this
        // in sync with that function's own field-order comment if a column
        // is ever inserted before `enabled`.
        {"autoruns", "autorun", 7, "unknown",
         "unknown = enablement could not be determined from the available "
         "evidence (a directory scan was capped or hit a read error, the "
         "rung-2 systemctl fallback text carries no enablement evidence, or "
         "a Windows Scheduled Task's COM/XML read failed) -- not the same as "
         "disabled. See the autoruns user manual and the source's own status "
         "reason for the specific cause."},
    };
    return kHints;
}

/// Returns a non-empty operator-facing hint for `fields[field_index]` when
/// this exact (plugin, row-kind, column, value) combination has a
/// documented non-obvious meaning; otherwise an empty string_view (the
/// overwhelmingly common case -- most cells need no hint).
inline std::string_view cell_hint_for(const std::string& plugin,
                                      const std::vector<std::string>& fields,
                                      std::size_t field_index) {
    if (field_index >= fields.size()) return {};
    for (const auto& h : cell_hints()) {
        if (h.plugin != plugin) continue;
        if (h.field_index != field_index) continue;
        if (!h.row_kind.empty() && (fields.empty() || fields[0] != h.row_kind)) continue;
        if (fields[field_index] != h.value) continue;
        return h.hint;
    }
    return {};
}

// -- Pipe-delimited field splitting -------------------------------------------

/// Find the next unescaped '|' starting at @p pos. Returns npos if not found.
inline size_t find_unescaped_pipe(const std::string& s, size_t pos) {
    while (pos < s.size()) {
        auto p = s.find('|', pos);
        if (p == std::string::npos) return std::string::npos;
        if (p > 0 && s[p - 1] == '\\') { pos = p + 1; continue; }
        return p;
    }
    return std::string::npos;
}

/// Remove backslash-escaping from pipe characters: "foo\|bar" → "foo|bar".
inline std::string unescape_pipes(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '|') continue;
        out += s[i];
    }
    return out;
}

/// Split on EVERY unescaped '|' (the default shape for plugins without a fixed key/value schema).
inline std::vector<std::string> split_all_pipes(const std::string& line) {
    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos <= line.size()) {
        auto p = find_unescaped_pipe(line, pos);
        if (p == std::string::npos) {
            parts.push_back(unescape_pipes(line.substr(pos)));
            break;
        }
        parts.push_back(unescape_pipes(line.substr(pos, p - pos)));
        pos = p + 1;
    }
    return parts;
}

/// Split a pipe-delimited output line into fields according to the plugin schema.
/// The first column ("Agent") is NOT included — the caller prepends the agent name.
inline std::vector<std::string> split_fields(const std::string& plugin,
                                             const std::string& line) {
    // vuln_scan: severity|category|title|detail (4 fields, last is remainder)
    if (plugin == "vuln_scan") {
        std::vector<std::string> parts;
        size_t pos = 0;
        for (int i = 0; i < 3; ++i) {
            auto p = find_unescaped_pipe(line, pos);
            if (p == std::string::npos) {
                parts.push_back(unescape_pipes(line.substr(pos)));
                return parts;
            }
            parts.push_back(unescape_pipes(line.substr(pos, p - pos)));
            pos = p + 1;
        }
        parts.push_back(unescape_pipes(line.substr(pos))); // remainder = detail
        return parts;
    }
    // key|value plugins: split into exactly 2 (key, rest)
    auto& cols = columns_for_plugin(plugin);
    if (cols.size() == 3) { // Agent + Key + Value
        auto sep = find_unescaped_pipe(line, 0);
        if (sep != std::string::npos)
            return {unescape_pipes(line.substr(0, sep)), unescape_pipes(line.substr(sep + 1))};
        return {unescape_pipes(line), ""};
    }
    // Default: split on all pipes
    return split_all_pipes(line);
}

/// The typed status row of a protection-style answer (`status|<action>|<level>|<tokens>`), split
/// into cells. It says how the read went and can be exactly as wide as a data row, so a
/// row-discriminator matcher reads it on the first column only.
inline bool is_typed_status_row(const std::vector<std::string>& cells) {
    return cells.size() == 4 && cells[0] == "status" &&
           (cells[2] == "supported" || cells[2] == "constrained" || cells[2] == "unsupported");
}

/// Whether a row answers only the first column of the dashboard filter and the stored facets.
/// The facet index knows a row by its plugin alone; `bitlocker`'s typed status row is the one kept
/// out of the other columns. Every other plugin's row filters and facets on every column.
inline bool first_column_only_row(std::string_view plugin, const std::vector<std::string>& cells) {
    return plugin == "bitlocker" && is_typed_status_row(cells);
}

// -- Output line iteration ----------------------------------------------------

/// Split multi-line output into individual lines. Every \r is dropped (a CRLF
/// terminator and a bare interior CR alike): a lone CR is a line break to the SSE
/// parser, so it must never survive into a row cell (F69).
inline std::vector<std::string> split_output_lines(const std::string& raw_output) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos < raw_output.size()) {
        auto nl = raw_output.find('\n', pos);
        std::string line = (nl == std::string::npos)
                               ? raw_output.substr(pos)
                               : raw_output.substr(pos, nl - pos);
        // Never turn legacy data into a control frame by removing its CR bytes.
        const bool was_control = is_echo_protocol_line(line);
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (!was_control && is_echo_protocol_line(line)) line.insert(0, 1, ' ');
        if (!line.empty()) lines.push_back(std::move(line));
        pos = (nl == std::string::npos) ? raw_output.size() : nl + 1;
    }
    return lines;
}

} // namespace yuzu::server
