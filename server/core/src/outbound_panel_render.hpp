#pragma once

/// @file outbound_panel_render.hpp
/// The "Outbound connections" panel of the Integrations page: one pure renderer for the fragment
/// body. No I/O, no clock read, no httplib, no store: the route module reads the two sources
/// and passes plain values plus the time, so every state is unit-testable.
///
/// Two tables:
///   - Connections: one row per connection with its auth scheme name, its state pill, its four
///     queue counts and a Pause or Resume button. The needs-resolution cell shows "N held" for the
///     requests waiting for an operator (`needs_resolution` less `checking`) and "N checking" for
///     those whose check is open and waiting in `needs_resolution` (a check being sent is
///     `sending` and is not counted);
///   - Held requests: requests in `needs_resolution`, oldest first, with a Resolve button. A row
///     whose check is open says "checking"; the reason of a check's outcome has its own sentence.
///
/// Rules the renderer follows:
///   - every dynamic text node goes through `html_escape_marked`, every attribute value through
///     `html_escape`; numbers go through `std::to_string`;
///   - a failed read renders as a failure box that says it is not an empty list; the other table
///     still renders;
///   - the vendor reference, the submitter and the caller key of a request are never rendered;
///   - no `hx-on`, no inline `on*=` handler, no `style=` and no colour literal. The three actions
///     are driven by `static/yuzu-integrations-outbound.js` through `data-ob-action` hooks, which
///     call the existing REST routes; the renderer writes no URL of an action.

#include "outbound_connection_health.hpp"
#include "outbound_request.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace yuzu::server::outbound {

/// What the connections table is built from (the same report the REST and MCP reads answer).
using HealthResult = std::expected<HealthReport, ConnectionError>;
/// What the held table is built from: requests in `needs_resolution`, oldest first. Never
/// variables.
using HeldResult = std::expected<std::vector<RequestRecord>, RequestError>;

/// Held requests shown; the route asks for one more so the renderer can say "more exist".
inline constexpr std::size_t kHeldShown = 100;

/// The fragment body: the connections table, then the held-requests table, then the snapshot
/// note. `now_ms` (milliseconds since the epoch) only measures how long a request has waited.
[[nodiscard]] std::string render_outbound_body(const HealthResult& health, const HeldResult& held,
                                               std::int64_t now_ms);

} // namespace yuzu::server::outbound
