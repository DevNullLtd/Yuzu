#include "outbound_panel_render.hpp"

#include "outbound_submit_common.hpp" // neutral_outcome_reason, as the REST and MCP views use it
#include "web_utils.hpp" // html_escape, html_escape_marked

#include <string_view>
#include <unordered_map>

namespace yuzu::server::outbound {

namespace {

/// A dynamic value as a text node.
std::string text(const std::string& s) {
    return html_escape_marked(s);
}
/// A fixed phrase as a text node.
std::string text(std::string_view s) {
    return html_escape_marked(std::string{s});
}
/// A dynamic value as an attribute value.
std::string attr(const std::string& s) {
    return html_escape(s);
}
std::string num(std::int64_t n) {
    return std::to_string(n);
}

std::string pill(std::string_view cls, std::string_view label) {
    return "<span class=\"pill " + std::string{cls} + "\">" + text(label) + "</span>";
}

std::string failure_box(std::string_view what, bool unavailable) {
    std::string out = R"(<div class="note warn" data-state="degraded"><b>)" + text(what);
    out += unavailable ? " are not available.</b> The store is not reachable. "
                       : " could not be read.</b> The read failed. ";
    out += "This is not an empty list.</div>";
    return out;
}

/// "less than 1 min", "20 min", "3 h 20 min", "2 d 4 h". Measured from `since_ms` to `now_ms`;
/// a request stamped after `now_ms` (clock skew) reads as the shortest.
std::string wait_text(std::int64_t now_ms, std::int64_t since_ms) {
    const std::int64_t secs = now_ms > since_ms ? (now_ms - since_ms) / 1000 : 0;
    const std::int64_t mins = secs / 60;
    if (mins < 1) {
        return "less than 1 min";
    }
    if (mins < 60) {
        return num(mins) + " min";
    }
    const std::int64_t hours = mins / 60;
    if (hours < 24) {
        return num(hours) + " h " + num(mins % 60) + " min";
    }
    return num(hours / 24) + " d " + num(hours % 24) + " h";
}

std::string state_cell(const ConnectionHealth& c) {
    std::string out;
    if (c.paused) {
        out += pill("idle", "Paused") + " ";
    }
    if (!c.circuit.known) {
        out += pill("idle", "Not available on this replica");
        return out;
    }
    switch (c.circuit.state) {
    case CircuitState::Open:
        out += pill("bad", "Circuit open");
        out += " <span class=\"mut\">retry in " + num(c.circuit.retry_in.count()) + " s</span>";
        break;
    case CircuitState::HalfOpen:
        out += pill("warn", "Circuit half-open");
        break;
    case CircuitState::Closed:
        out += pill("ok", "Circuit closed");
        if (c.circuit.failures > 0) {
            out += " <span class=\"mut\">" + num(static_cast<std::int64_t>(c.circuit.failures)) +
                   " failures</span>";
        }
        break;
    }
    return out;
}

std::string action_button(std::string_view action, std::string_view label, const std::string& id,
                          const std::string& extra_attrs) {
    return R"(<button class="btn sm" type="button" data-ob-action=")" + std::string{action} +
           "\" data-id=\"" + attr(id) + "\"" + extra_attrs + ">" + text(label) + "</button>";
}

std::string connections_table(const HealthReport& report) {
    std::string out = "<div><b>Connections</b></div>";
    if (report.connections.empty()) {
        return out + R"(<div class="note" data-state="empty">No outbound connections.</div>)";
    }
    out +=
        "<div class=\"tw\"><table><thead><tr><th>Connection</th><th>Auth scheme</th>"
        "<th>Quota group</th><th>State</th><th class=\"r\">Pending</th><th class=\"r\">Sending</th>"
        "<th class=\"r\">Retry wait</th><th class=\"r\">Needs resolution</th><th></th>"
        "</tr></thead><tbody>";
    for (const auto& c : report.connections) {
        out += "<tr><td><b>" + text(c.slug) + "</b> <span class=\"mono\">" + text(c.origin) +
               "</span></td><td class=\"mono\">" + text(c.auth_scheme) + "</td><td>" +
               (c.quota_group.empty() ? std::string{"<span class=\"mut\">none</span>"}
                                      : text(c.quota_group)) +
               "</td><td>" + state_cell(c) + "</td><td class=\"r\">" + num(c.queue.pending) +
               "</td><td class=\"r\">" + num(c.queue.sending) + "</td><td class=\"r\">" +
               num(c.queue.retry_wait) + "</td><td class=\"r\">";
        // `checking` is the part of `needs_resolution` whose check is open: the sender is asking
        // the vendor, so those requests are not held for an operator.
        const std::int64_t held = c.queue.needs_resolution - c.queue.checking;
        if (held > 0) {
            out += pill("warn", num(held) + " held");
        }
        if (c.queue.checking > 0) {
            out += (held > 0 ? " " : "") + pill("idle", num(c.queue.checking) + " checking");
        }
        if (held <= 0 && c.queue.checking <= 0) {
            out += "0";
        }
        out += "</td><td>";
        const std::string slug_attr = " data-slug=\"" + attr(c.slug) + "\"";
        out += c.paused ? action_button("resume", "Resume", num(c.id), slug_attr)
                        : action_button("pause", "Pause", num(c.id), slug_attr);
        out += "</td></tr>";
    }
    out += "</tbody></table></div>";
    return out;
}

/// The slug of a held request's connection. A connection the readable list does not hold reads
/// "connection removed"; when the list itself could not be read the id is all that is known.
std::string
held_connection_cell(const HealthResult& health,
                     const std::unordered_map<std::int64_t, const ConnectionHealth*>& by_id,
                     std::int64_t connection_id) {
    if (!health) {
        return "<span class=\"mut\">connection " + num(connection_id) + "</span>";
    }
    const auto it = by_id.find(connection_id);
    if (it == by_id.end()) {
        return "<span class=\"mut\">connection removed</span>";
    }
    return text(it->second->slug);
}

/// The reason of a held request, with the sentence for a check's reason and a "checking" pill while
/// its check is open. A request whose check found more than one row says so even when its reason
/// has changed.
std::string reason_cell(const RequestRecord& r) {
    std::string out;
    if (r.outcome_reason) {
        const std::string_view shown = neutral_outcome_reason(*r.outcome_reason);
        out += "<span class=\"mono\">" + text(shown) + "</span>";
        if (const auto sentence = check_reason_text(shown); !sentence.empty()) {
            out += " <span class=\"mut\">" + text(sentence) + "</span>";
        }
    } else {
        out += "<span class=\"mut\">not recorded</span>";
    }
    if (r.probe_deadline_ms) {
        out += " " + pill("idle", "checking");
    }
    if (r.duplicate_found && r.outcome_reason.value_or("") != reason::kProbeFoundMany) {
        out +=
            " <span class=\"mut\">" + text(check_reason_text(reason::kProbeFoundMany)) + "</span>";
    }
    return out;
}

std::string held_table(const HealthResult& health, const HeldResult& held, std::int64_t now_ms) {
    std::string out = "<div><b>Held requests</b> <span class=\"mut\">Requests the engine could "
                      "not tell were delivered. Check the vendor first, then settle each one."
                      "</span></div>";
    if (!held) {
        return out + failure_box("Held requests", held.error() == RequestError::Unavailable);
    }
    if (held->empty()) {
        return out +
               R"(<div class="note" data-state="empty">Nothing is waiting for an operator.</div>)";
    }

    std::unordered_map<std::int64_t, const ConnectionHealth*> by_id;
    if (health) {
        for (const auto& c : health->connections) {
            by_id.emplace(c.id, &c);
        }
    }

    out += "<div class=\"tw\"><table><thead><tr><th>Connection</th><th>Request</th>"
           "<th class=\"r\">Attempt</th><th>Reason</th><th>Waiting</th><th></th></tr></thead>"
           "<tbody>";
    std::size_t shown = 0;
    for (const auto& r : *held) {
        if (++shown > kHeldShown) {
            break;
        }
        out += "<tr><td>" + held_connection_cell(health, by_id, r.connection_id) + "</td><td>" +
               text(r.pack) + " / " + text(r.definition_id) + " <code>" + text(r.id) +
               "</code></td><td class=\"r\">" + num(r.attempt_no) + "</td><td>" + reason_cell(r) +
               "</td><td>waiting " + wait_text(now_ms, r.updated_at_ms) + "</td><td>" +
               action_button("resolve", "Resolve", r.id,
                             " data-attempt=\"" + num(r.attempt_no) + "\"") +
               "</td></tr>";
    }
    out += "</tbody></table></div>";
    if (held->size() > kHeldShown) {
        out += R"(<div class="note" data-state="truncated">Showing the first )" +
               num(static_cast<std::int64_t>(kHeldShown)) +
               ". More exist; list them with the REST read.</div>";
    }
    return out;
}

} // namespace

std::string render_outbound_body(const HealthResult& health, const HeldResult& held,
                                 std::int64_t now_ms) {
    std::string out;
    if (health) {
        out += connections_table(*health);
    } else {
        out += "<div><b>Connections</b></div>" +
               failure_box("Connections", health.error() == ConnectionError::StoreUnavailable);
    }
    out += held_table(health, held, now_ms);
    out += R"(<div class="note" data-state="snapshot">A snapshot when loaded.</div>)";
    return out;
}

} // namespace yuzu::server::outbound
