#include "live_result_json.hpp"

#include "live_model.hpp"
#include "utf8_clamp.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>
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

/// Roots are a ppid of 0, a node's own pid, or a ppid that names no listed process (the dashboard's
/// rule). A node no root reaches (an ancestry cycle) is then walked as a root of its own, so every
/// node appears exactly once and none vanishes. Iterative: a chain of 20000 parents cannot overflow
/// the stack. A pid's child list is expanded ONCE, by the first node of that pid the walk pops, so
/// the stack never holds more than one entry per node however many nodes share a pid (expanding it
/// per duplicate made the stack quadratic). A duplicate pid nested under itself keeps its children
/// at the depth of that first expansion.
std::vector<OrderedNode> order_process_tree(const std::vector<LiveProcNode>& nodes,
                                            ProcessTreeWalkStats* stats) {
    std::unordered_set<std::uint32_t> pids;
    pids.reserve(nodes.size());
    for (const auto& n : nodes)
        pids.insert(n.pid);
    const auto by_pid = [&nodes](std::size_t a, std::size_t b) {
        return nodes[a].pid != nodes[b].pid ? nodes[a].pid < nodes[b].pid : a < b;
    };
    std::unordered_map<std::uint32_t, std::vector<std::size_t>> children;
    std::vector<std::size_t> roots;
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if (n.ppid != 0 && n.ppid != n.pid && pids.contains(n.ppid))
            children[n.ppid].push_back(i);
        else
            roots.push_back(i);
    }
    for (auto& [pid, kids] : children)
        std::ranges::sort(kids, by_pid);
    std::ranges::sort(roots, by_pid);

    std::vector<OrderedNode> out;
    out.reserve(nodes.size());
    std::vector<bool> visited(nodes.size(), false);
    std::vector<OrderedNode> stack;
    std::unordered_set<std::uint32_t> expanded; // pids whose child list is already on the stack
    ProcessTreeWalkStats local;
    const auto push = [&](OrderedNode n) {
        stack.push_back(n);
        ++local.pushes;
        local.max_stack = std::max(local.max_stack, stack.size());
    };
    const auto walk = [&](std::size_t root) {
        push({root, 0});
        while (!stack.empty()) {
            const auto cur = stack.back();
            stack.pop_back();
            if (visited[cur.index])
                continue; // a node is rendered once
            visited[cur.index] = true;
            out.push_back(cur);
            const auto pid = nodes[cur.index].pid;
            if (const auto it = children.find(pid); it != children.end() && expanded.insert(pid).second) {
                for (auto k = it->second.rbegin(); k != it->second.rend(); ++k) {
                    if (!visited[*k])
                        push({*k, cur.depth + 1});
                }
            }
        }
    };
    for (const auto root : roots)
        walk(root);
    std::vector<std::size_t> unreached;
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        if (!visited[i])
            unreached.push_back(i);
    }
    std::ranges::sort(unreached, by_pid);
    for (const auto i : unreached)
        walk(i);
    if (stats != nullptr)
        *stats = local;
    return out;
}

namespace {

/// process_tree: the flat ordered process list, the connections joined by pid when they were read.
LiveResultJson render_process_tree(const std::string& output, std::size_t max_rows,
                                   LiveResultStatus result_status, const LiveRenderContext& ctx) {
    LiveResultJson r;
    std::vector<std::string> notes;
    std::size_t skipped_dropped = 0;
    bool nodes_capped = false;
    const auto nodes = parse_process_tree(output, &notes, &skipped_dropped, &nodes_capped);
    r.truncated = nodes_capped || skipped_dropped > 0;

    // The second command: joined only when it was read whole. A parse that hit its own row bound
    // would attach an incomplete list that reads as complete, so it is an omission, like a poll
    // that came back over its cap.
    std::vector<LiveConn> conns;
    std::string omitted;
    LiveResultStatus conn_status = LiveResultStatus::kUndeclared;
    if (!ctx.connections) {
        omitted = "unavailable";
    } else if (!ctx.connections->omitted_reason.empty()) {
        omitted = ctx.connections->omitted_reason;
    } else {
        std::vector<std::string> conn_skipped;
        std::size_t conn_skipped_dropped = 0;
        bool conns_capped = false;
        conns = parse_process_conns(ctx.connections->output, &conn_skipped, &conn_skipped_dropped,
                                    &conns_capped);
        if (conns_capped) {
            omitted = std::string(to_token(LiveOutcome::kOutputTooLarge));
            conns.clear();
        } else {
            conn_status = ctx.connections->result_status;
            const auto unparsed = conn_skipped.size() + conn_skipped_dropped;
            if (unparsed > 0)
                notes.push_back("connections: " + std::to_string(unparsed) +
                                " output lines were not connection rows");
        }
    }
    r.connections_omitted = !omitted.empty();
    r.connections_omitted_reason = omitted;

    auto order = order_process_tree(nodes, nullptr);
    if (max_rows > 0 && order.size() > max_rows) {
        order.resize(max_rows); // a prefix of the depth-first order: every kept node's ancestors are kept
        r.truncated = true;
    }

    std::unordered_set<std::uint32_t> pids;
    for (const auto& n : nodes)
        pids.insert(n.pid);
    std::unordered_map<std::uint32_t, std::vector<const LiveConn*>> by_pid;
    std::size_t unattributed = 0;
    for (const auto& c : conns) {
        if (pids.contains(c.pid))
            by_pid[c.pid].push_back(&c);
        else
            ++unattributed;
    }
    // At most as many attached connections as the node cap allows nodes: one bound for both
    // surfaces, so the answer's size stays a function of `max_rows`.
    const std::size_t attach_cap = max_rows > 0 ? max_rows : kMaxLiveRows;
    std::size_t attached = 0;
    std::size_t not_shown = 0;
    std::size_t fields_cut = 0;
    std::size_t repeat_pid_nodes = 0;
    bool body_cut = false;
    std::size_t body_bytes = 0;
    std::unordered_set<std::uint32_t> pids_listed; // pids whose connections are already on a node
    // Device text is cut to its byte bound before it is copied into the answer (invalid bytes are
    // replaced first); a cut is counted, never silent.
    // The cut is decided on the CLEANED text: replacing an invalid byte with U+FFFD makes it three
    // bytes, so a field that was within its bound as received can exceed it once cleaned.
    const auto field = [&fields_cut](const std::string& s, std::size_t max_bytes) {
        const std::string clean = yuzu::server::sanitize_utf8_strict(s);
        if (clean.size() > max_bytes)
            ++fields_cut;
        return std::string(yuzu::server::utf8_clamp_prefix(clean, max_bytes));
    };

    json procs = json::array();
    for (const auto& on : order) {
        const auto& n = nodes[on.index];
        // The counters below describe the nodes SHOWN: a node dropped at the byte bound restores them.
        const auto counters_before = std::array<std::size_t, 4>{attached, not_shown, fields_cut,
                                                                repeat_pid_nodes};
        json p = json::object();
        p["pid"] = n.pid;
        p["ppid"] = n.ppid;
        p["depth"] = on.depth;
        p["name"] = field(n.name, kLiveTreeMaxNameBytes);
        p["sha256"] = field(n.sha256, kLiveTreeMaxHashBytes);
        p["path"] = field(n.path, kLiveTreeMaxPathBytes);
        if (const auto it = by_pid.find(n.pid); it != by_pid.end() && !it->second.empty()) {
            const auto& all = it->second;
            // A pid's connections are listed ONCE, on the first node of that pid: copying them onto
            // every duplicate-pid node multiplied the answer by the number of nodes sharing the pid.
            // Every node of the pid still carries the true total.
            if (pids_listed.insert(n.pid).second) {
                const std::size_t room = attach_cap > attached ? attach_cap - attached : 0;
                const std::size_t shown = std::min({all.size(), kLiveTreeMaxConnsPerNode, room});
                json cs = json::array();
                for (std::size_t i = 0; i < shown; ++i) {
                    cs.push_back(json{{"local_port", all[i]->local_port},
                                      {"remote_addr", field(all[i]->remote_addr, kLiveTreeMaxAddrBytes)},
                                      {"remote_port", all[i]->remote_port}});
                }
                attached += shown;
                not_shown += all.size() - shown;
                p["connections"] = std::move(cs);
            } else {
                ++repeat_pid_nodes;
            }
            p["connections_total"] = all.size();
        }
        // The list as rendered is bounded in bytes as well as in nodes: a node is added only while
        // the running total stays within kLiveTreeMaxBodyBytes (each node's own size is exact, as
        // dumped, with the same replacement of invalid bytes as the final body).
        const auto node_bytes =
            p.dump(-1, ' ', false, json::error_handler_t::replace).size() + 1; // + the separating comma
        if (body_bytes + node_bytes > kLiveTreeMaxBodyBytes) {
            body_cut = true;
            attached = counters_before[0];
            not_shown = counters_before[1];
            fields_cut = counters_before[2];
            repeat_pid_nodes = counters_before[3];
            break;
        }
        body_bytes += node_bytes;
        procs.push_back(std::move(p));
    }
    // The notes that say something was not shown go FIRST: put_notes keeps the first
    // kLiveMaxNotes, so a noisy tree must not push them into `notes_omitted`.
    std::vector<std::string> cut_notes;
    if (body_cut) {
        r.truncated = true;
        cut_notes.push_back("processes: the list was cut at " + std::to_string(kLiveTreeMaxBodyBytes) +
                            " bytes; count is the number shown");
    }
    if (not_shown > 0)
        cut_notes.push_back("connections: " + std::to_string(not_shown) +
                            " not shown (per-process or per-answer cap); connections_total has the full count");
    if (repeat_pid_nodes > 0)
        cut_notes.push_back("connections: " + std::to_string(repeat_pid_nodes) +
                            " nodes share a pid with an earlier node; the connections are listed on the first, and these carry connections_total only");
    if (fields_cut > 0)
        cut_notes.push_back("process_tree: " + std::to_string(fields_cut) +
                            " text fields were cut to their byte bound");
    notes.insert(notes.begin(), cut_notes.begin(), cut_notes.end());

    json o = json::object();
    o["kind"] = "process_tree";
    o["result_status"] = std::string(to_token(result_status));
    r.count = procs.size();
    o["processes"] = std::move(procs);
    o["connections_omitted"] = r.connections_omitted;
    if (r.connections_omitted) {
        o["connections_omitted_reason"] = omitted;
    } else {
        o["connections_result_status"] = std::string(to_token(conn_status));
        o["connections_unattributed"] = unattributed;
    }
    put_notes(o, notes, skipped_dropped);
    o["count"] = r.count;
    r.empty = nodes.empty();
    finish(r, o);
    return r;
}

} // namespace

std::optional<LiveResultJson> live_result_json(std::string_view kind, const std::string& output,
                                               std::size_t max_rows, LiveResultStatus result_status,
                                               const LiveRenderContext& ctx) {
    const std::string_view agent_os = ctx.agent_os;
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
    } else if (kind == "process_tree") {
        return render_process_tree(output, max_rows, result_status, ctx);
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
        put_notes(o, st.notes, st.notes_dropped);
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
