#include "live_result_json.hpp"

#include "live_model.hpp"
#include "utf8_clamp.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <utility>
#include <vector>

namespace yuzu::server::live {

namespace {
using json = nlohmann::ordered_json; // insertion order: the REST key order is part of the wire shape

/// `notes` (bounded) and, when some were left out, `notes_omitted`. Each note is at most
/// kLiveNoteMaxBytes; the cut backs up to a character boundary, so the note can be 1 to 3 bytes shorter (a multibyte character or invalid input at the cut).
/// `parser_dropped` is the number of further non-data lines the parser itself dropped at its own
/// kMaxLiveRows bound (counted, never kept): `notes_omitted` is the true total of lines left out up to
/// the first cut (once more than kMaxLiveRows data rows set `rows_capped` the parse loop stops, and
/// later non-data lines are never visited; the answer is truncated anyway).
void put_notes(json& o, const std::vector<std::string>& lines, std::size_t parser_dropped = 0) {
    json notes = json::array();
    const std::size_t kept = std::min(lines.size(), kLiveMaxNotes);
    for (std::size_t i = 0; i < kept; ++i) {
        // Cut before cleaning: a cleaned byte is never shorter than the byte it replaces, so the
        // first kLiveNoteMaxBytes input bytes hold everything the bounded result can keep, and a
        // very long device line is never scanned or copied whole.
        notes.push_back(yuzu::server::utf8_clean_clamp(
            yuzu::server::utf8_clamp_prefix(lines[i], kLiveNoteMaxBytes), kLiveNoteMaxBytes));
    }
    o["notes"] = std::move(notes);
    const std::size_t omitted = (lines.size() - kept) + parser_dropped;
    if (omitted > 0)
        o["notes_omitted"] = omitted;
}

/// A generic status row as the note text: the kind's prefix and its columns joined by `|`, without
/// trailing empty columns.
std::string status_row_text(const LiveKind& lk, const std::vector<std::string>& fields) {
    std::string s = lk.row_prefix;
    for (const auto& f : fields) {
        s += '|';
        s += f;
    }
    while (!s.empty() && s.back() == '|')
        s.pop_back();
    return s;
}

void finish(LiveResultJson& r, json& o) {
    r.body = o.dump(-1, ' ', false, json::error_handler_t::replace);
}

/// `os` is the device OS of a kind whose columns depend on it (services): echoed as the top-level
/// `os` field, after `result_status`. Empty for every other kind, which carries no `os` field.
LiveResultJson render_generic(const LiveKind& lk, const std::string& token, const std::string& output,
                              std::size_t max_rows, LiveResultStatus result_status,
                              std::string_view os) {
    LiveResultJson r;
    const auto g = parse_generic_rows(lk, output);
    std::vector<std::vector<std::string>> data;
    std::vector<std::string> notes;
    for (const auto& row : g.rows) {
        if (is_status_row(lk, row))
            notes.push_back(status_row_text(lk, row));
        else
            data.push_back(row);
    }
    for (const auto& raw : g.raw_rows)
        notes.push_back(raw);

    auto raw_rows = g.raw_rows;
    r.truncated = g.rows_capped || g.raw_rows_capped;
    if (max_rows > 0 && data.size() > max_rows) {
        data.resize(max_rows);
        r.truncated = true;
    }
    if (max_rows > 0 && raw_rows.size() > max_rows) {
        raw_rows.resize(max_rows);
        r.truncated = true;
    }

    json cols = json::array();
    for (const auto& c : lk.columns)
        cols.push_back(c);
    json rows = json::array();
    for (const auto& row : data) {
        json jr = json::array();
        for (const auto& cell : row)
            jr.push_back(cell);
        rows.push_back(std::move(jr));
    }
    json raws = json::array();
    for (const auto& line : raw_rows)
        raws.push_back(line);

    json o = json::object();
    o["kind"] = token;
    o["result_status"] = std::string(to_token(result_status));
    if (!os.empty())
        o["os"] = std::string(os);
    o["columns"] = std::move(cols);
    o["rows"] = std::move(rows);
    o["raw_rows"] = std::move(raws);
    put_notes(o, notes, g.raw_rows_dropped);
    o["count"] = data.size();
    r.count = data.size();
    // A kind where no data row is normal is still empty when the device wrote nothing at all, UNLESS
    // the kind says its plugin leg writes nothing on a healthy empty device (`no_output_is_normal`:
    // users, netconfig, arp, listening, connections). For every other kind every plugin leg writes at
    // least one line (a data row, a sentinel or a status row), so a terminal success with no line did
    // not answer the question. "No line" means no line is left after the empty lines are dropped; a
    // whitespace-only line is a line. The flag only ever relaxes the no-line test and never the
    // `empty_is_normal` test (a kind needs both to answer 200 count 0 on no output at all).
    const bool no_lines = g.rows.empty() && g.raw_rows.empty();
    const bool no_lines_is_empty = no_lines && !(lk.empty_is_normal && lk.no_output_is_normal);
    r.empty = data.empty() && (!lk.empty_is_normal || no_lines_is_empty);
    finish(r, o);
    return r;
}

} // namespace

std::optional<LiveResultJson> live_result_json(std::string_view kind, const std::string& output,
                                               std::size_t max_rows, LiveResultStatus result_status,
                                               std::string_view agent_os) {
    // Resolve through the one table, then render only a kind this function has a renderer for. A
    // table row with neither a bespoke renderer here nor `columns` fails closed (nullopt), never as
    // another kind's shape. Which kinds are served is the callers' decision (resolve_rest_kind).
    const auto lk = resolve_dashboard_kind(std::string(kind));
    if (!lk)
        return std::nullopt;

    LiveResultJson r;
    json o = json::object();
    std::vector<std::string> skipped;
    // Non-data lines the parser dropped at its own bound. A non-zero count cuts the answer exactly
    // as the generic kinds' raw_rows_capped does (truncated: REST refuses, MCP flags).
    std::size_t skipped_dropped = 0;
    if (kind == "uptime") {
        const auto u = parse_uptime(output, &skipped, &skipped_dropped);
        o["kind"] = "uptime";
        o["result_status"] = std::string(to_token(result_status));
        if (u.display)
            o["uptime_display"] = *u.display;
        if (u.seconds)
            o["uptime_seconds"] = *u.seconds;
        put_notes(o, skipped, skipped_dropped);
        r.truncated = skipped_dropped > 0;
        r.empty = !u.display && !u.seconds;
    } else if (kind == "processes") {
        auto rows = parse_processes(output, &skipped, &skipped_dropped);
        r.truncated = skipped_dropped > 0;
        if (max_rows > 0 && rows.size() > max_rows) {
            rows.resize(max_rows);
            r.truncated = true;
        }
        json procs = json::array();
        for (const auto& p : rows) {
            procs.push_back(json{{"pid", p.pid}, {"name", p.name}, {"sha256", p.sha256}, {"path", p.path}});
        }
        r.count = rows.size();
        r.empty = rows.empty();
        o["kind"] = "processes";
        o["result_status"] = std::string(to_token(result_status));
        o["processes"] = std::move(procs);
        put_notes(o, skipped, skipped_dropped);
        o["count"] = r.count;
    } else if (kind == "disk") {
        auto d = parse_disk(output, &skipped, &skipped_dropped);
        r.truncated = d.rows_capped || skipped_dropped > 0;
        if (max_rows > 0 && d.rows.size() > max_rows) {
            d.rows.resize(max_rows);
            r.truncated = true;
        }
        json fs = json::array();
        for (const auto& v : d.rows) {
            fs.push_back(json{{"path", v.path},
                              {"total_bytes", v.total},
                              {"free_bytes", v.free},
                              {"percent_used", v.percent_used}});
        }
        r.count = d.rows.size();
        r.empty = d.rows.empty() && !lk->empty_is_normal;
        o["kind"] = "disk";
        o["result_status"] = std::string(to_token(result_status));
        o["filesystems"] = std::move(fs);
        put_notes(o, skipped, skipped_dropped);
        o["count"] = r.count;
    } else if (kind == "capture_sources") {
        // Key/value lines, not rows: `sources[]` carries the agent's own tri-state per source.
        auto st = parse_capture_status(output);
        r.truncated = st.capped;
        if (max_rows > 0 && st.sources.size() > max_rows) {
            st.sources.resize(max_rows);
            r.truncated = true;
        }
        json sources = json::array();
        for (const auto& src : st.sources) {
            json row = json::object();
            row["name"] = src.name;
            row["enabled"] = src.enabled;
            row["rows"] = src.rows >= 0 ? json(src.rows) : json(nullptr);
            sources.push_back(std::move(row));
        }
        r.count = st.sources.size();
        r.empty = st.sources.empty(); // an agent that reports no source (an old one) did not answer
        o["kind"] = "capture_sources";
        o["result_status"] = std::string(to_token(result_status));
        o["sources"] = std::move(sources);
        put_notes(o, st.notes);
        o["count"] = r.count;
    } else if (!lk->os_shapes.empty()) {
        // The columns depend on the device OS: render only for an OS that has a shape, never a
        // guessed one (the callers resolve the OS before they dispatch and refuse when it is unknown).
        const auto resolved = resolve_kind_for_os(*lk, agent_os);
        if (!resolved)
            return std::nullopt;
        return render_generic(*resolved, std::string(kind), output, max_rows, result_status, agent_os);
    } else if (!lk->columns.empty()) {
        return render_generic(*lk, std::string(kind), output, max_rows, result_status, {});
    } else {
        return std::nullopt;
    }
    finish(r, o);
    return r;
}

} // namespace yuzu::server::live
