#include "sync_source_protection.hpp"

#include "sync_canonical.hpp" // clamp_field, sha256_hex
#include "sync_scheduler.hpp" // sanitize_skip_reason

#include <yuzu/agent/bounded_status.hpp> // carries_bounded_cause

#include <inventory_status_row.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <initializer_list>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent {

namespace {

namespace schema = yuzu::shared;

// ── Escape-aware pipe splitting ─────────────────────────────────────────────
// A plugin writes a literal '|' inside a free-text field as `\|`. The same three helpers as
// sync_source_app_usage.cpp (that file keeps them local).

std::size_t find_unescaped_pipe(std::string_view s, std::size_t pos) {
    while (pos < s.size()) {
        const std::size_t p = s.find('|', pos);
        if (p == std::string_view::npos)
            return std::string_view::npos;
        if (p > 0 && s[p - 1] == '\\') {
            pos = p + 1;
            continue;
        }
        return p;
    }
    return std::string_view::npos;
}

std::string unescape_pipes(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '|')
            continue;
        out += s[i];
    }
    return out;
}

std::vector<std::string_view> split_pipe(std::string_view line, std::size_t max_tokens) {
    std::vector<std::string_view> tok;
    std::size_t fp = 0;
    while (tok.size() < max_tokens) {
        const std::size_t bar = find_unescaped_pipe(line, fp);
        if (bar == std::string_view::npos) {
            tok.push_back(line.substr(fp));
            break;
        }
        tok.push_back(line.substr(fp, bar - fp));
        fp = bar + 1;
    }
    return tok;
}

// The runner provenance of a plugin tool that was cut short with its read unfinished (the tokens
// forward_runner_failure writes): the cycle is skipped and retried. `spawn_error` (the tool is
// missing) and `line_limit` (a deliberate bounded stop) are states of the host, so they are not
// listed: the section is sent with the plugin's own status.
constexpr std::array<std::string_view, 3> kSkipRunnerProvenance = {
    "subprocess_runner:deadline", "subprocess_runner:cancelled", "subprocess_runner:signaled"};

constexpr std::size_t kMaxTokens = 6; // a row is at most four fields; a longer line is refused

ProtectionSection status_only(std::string_view level, std::string reason) {
    ProtectionSection s;
    s.level = std::string(level);
    s.reason = sanitize_skip_reason(reason);
    return s;
}

std::size_t row_cap_of(std::string_view section) {
    if (section == schema::kProtectionSections[0])
        return schema::kProtectionMaxAvProducts;
    if (section == schema::kProtectionSections[1])
        return schema::kProtectionMaxAvStatusRows;
    return schema::kProtectionMaxVolumes;
}

// One schema row from its tokens, or nullopt when the row is not of `section`'s shape.
std::optional<std::vector<std::string>> read_row(std::string_view section,
                                                 std::span<const std::string_view> t) {
    if (section == schema::kProtectionSections[0]) { // av_product|<name>|<state>
        if (t.size() != 3)
            return std::nullopt;
        std::string name = clamp_field(unescape_pipes(t[1]), schema::kProtectionMaxNameBytes);
        if (name.empty() || !schema::protection_in(schema::kProtectionProductStates, t[2]))
            return std::nullopt;
        return std::vector<std::string>{std::move(name), std::string(t[2])};
    }
    if (section == schema::kProtectionSections[1]) { // av_status|<realtime>|<date or ->
        if (t.size() != 3 || !schema::protection_in(schema::kProtectionRealtimeStates, t[1]) ||
            (t[2] != "-" && !schema::protection_date_ok(t[2])))
            return std::nullopt;
        return std::vector<std::string>{std::string(t[1]), std::string(t[2])};
    }
    if (section == schema::kProtectionSections[2]) { // encryption|<volume>|<state>|<method>
        // The volume id is judged as the plugin wrote it, before any clamp or hash: a path, a
        // label or a UNC name never becomes a row.
        if (t.size() != 4 || !schema::protection_volume_id_ok(t[1]) ||
            !schema::protection_in(schema::kProtectionEncryptionStates, t[2]) ||
            !schema::protection_method_ok(t[3]))
            return std::nullopt;
        return std::vector<std::string>{std::string(t[1]), std::string(t[2]), std::string(t[3])};
    }
    return std::nullopt;
}

// The identity of a row inside its section: the product name; the one av_status row shares a key.
std::string key_of(std::string_view section, const std::vector<std::string>& row) {
    return section == schema::kProtectionSections[1] ? std::string{} : row.front();
}

} // namespace

ProtectionSection parse_protection_rows(std::string_view section, std::string_view action,
                                        std::string_view text) {
    std::vector<std::vector<std::string_view>> lines;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos)
            eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (!line.empty())
            lines.push_back(split_pipe(line, kMaxTokens));
    }

    std::optional<yuzu::shared::StatusRow> status;
    std::size_t status_rows = 0;
    bool wrong_width = false;
    // A status line for this action counts at any width: one too short or too long is a bad
    // status, never a missing one. The shared grammar reads fields past the fourth as absent;
    // this source's status row is exactly four fields.
    for (const auto& t : lines)
        if (yuzu::shared::is_status_line(t) && t.size() >= 2 && t[1] == action) {
            ++status_rows;
            wrong_width = wrong_width || t.size() != 4;
            status = yuzu::shared::parse_status_row(t, action);
        }
    if (status_rows == 0)
        return status_only("unavailable", "agent:no_status_row");
    if (status_rows > 1 || wrong_width || !status || !status->level)
        return status_only("unavailable", "agent:bad_status");
    const std::string tokens = status->tokens == "-" ? std::string{} : status->tokens;
    if (*status->level == yuzu::shared::StatusLevel::constrained)
        return status_only("constrained", tokens);
    if (*status->level == yuzu::shared::StatusLevel::unsupported)
        return status_only("unsupported", tokens);

    ProtectionSection out;
    out.level = "ok";
    std::set<std::string> seen;
    std::size_t dropped = 0;
    std::size_t over_cap = 0;
    for (const auto& t : lines) {
        if (t.empty() || t[0] != section)
            continue; // the status row, or a kind that is not part of the schema
        auto row = read_row(section, t);
        if (!row || !seen.insert(key_of(section, *row)).second) {
            ++dropped;
            continue;
        }
        if (out.rows.size() >= row_cap_of(section)) {
            ++over_cap;
            continue;
        }
        out.rows.push_back(std::move(*row));
    }
    if (over_cap > 0 || dropped > 0) {
        out.rows.clear();
        out.level = "unavailable";
        out.reason = over_cap > 0 ? "agent:row_cap" : "agent:rows_dropped=" + std::to_string(dropped);
    }
    std::sort(out.rows.begin(), out.rows.end());
    return out;
}

ProtectionSection protection_section_of(bool loaded, bool enabled,
                                        const LocalDispatcher::Result& r, std::string_view section,
                                        std::string_view action) {
    if (!enabled)
        return status_only("disabled", "switched_off");
    if (!loaded)
        return status_only("unavailable", "agent:plugin_not_loaded");
    if (r.rc != 0)
        return status_only("unavailable", std::string_view(r.captured).starts_with("unknown action")
                                              ? "agent:action_absent"
                                              : "agent:rc=" + std::to_string(r.rc));
    if (r.truncated)
        return status_only("unavailable", "agent:truncated");
    switch (r.result_status) {
    case YUZU_RESULT_STATUS_UNAVAILABLE:
        return status_only("unavailable", r.result_provenance);
    case YUZU_RESULT_STATUS_PERMISSION_DENIED:
        return status_only("permission_denied", r.result_provenance);
    case YUZU_RESULT_STATUS_CONSTRAINED:
        return status_only("constrained", r.result_provenance);
    default:
        break;
    }
    if (r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL)
        return status_only("constrained",
                           r.result_provenance.empty() ? "agent:partial" : r.result_provenance);
    if (r.result_status != YUZU_RESULT_STATUS_OK ||
        r.result_completeness != YUZU_RESULT_COMPLETENESS_FULL)
        return status_only("unavailable", "agent:result_undeclared");
    return parse_protection_rows(section, action, r.captured);
}

std::string render_protection_blob(const std::array<ProtectionSection, 3>& sections) {
    constexpr char kUnit = '\x1f';
    constexpr char kRecord = '\x1e';
    const auto record = [](std::string& out, std::initializer_list<std::string_view> fields) {
        bool first = true;
        for (const auto f : fields) {
            if (!first)
                out += kUnit;
            out += f;
            first = false;
        }
        out += kRecord;
    };
    std::string blob;
    record(blob, {"cfg", "schema", std::to_string(yuzu::shared::kProtectionSchemaVersion)});
    for (std::size_t i = 0; i < sections.size(); ++i) {
        const ProtectionSection& s = sections[i];
        const std::string_view name = yuzu::shared::kProtectionSections[i];
        const std::string reason = sanitize_skip_reason(s.reason);
        record(blob, {"st", name, s.level, reason.empty() ? "-" : reason});
        if (s.level != "ok") {
            spdlog::debug("sync: protection {} is {} ({})", name, s.level, reason);
            continue;
        }
        auto rows = s.rows;
        std::sort(rows.begin(), rows.end());
        for (const auto& row : rows) {
            std::string rec{name};
            for (const auto& f : row) {
                rec += kUnit;
                rec += f;
            }
            blob += rec;
            blob += kRecord;
        }
    }
    return blob;
}

SyncSource make_protection_source(ProtectionPlugins plugins,
                                  std::shared_ptr<CollectorWorkers> workers,
                                  std::shared_ptr<CollectorEnabledSet> enabled,
                                  CollectorRunner runner) {
    SyncSource src;
    src.name = "protection";
    src.interval = std::chrono::hours{24};
    // Three in-process dispatches, so a skipped cycle is retried on the scheduler's bounded
    // backoff rather than after a full day. collect() and skip_reason() both run on the ticking
    // thread; the scheduler reads the reason right after a collect that returned nothing.
    src.skip_backoff = true;
    auto last_skip = std::make_shared<std::string>();
    src.skip_reason = [last_skip]() { return *last_skip; };
    src.collect = [plugins, workers = std::move(workers), enabled = std::move(enabled),
                   runner = std::move(runner), last_skip]() -> std::optional<std::pair<std::string,
                                                                                    std::string>> {
        last_skip->clear();
        struct Leg {
            const YuzuPluginDescriptor* descriptor;
            std::string_view plugin;
            std::string_view section;
            std::string_view action;
        };
        const std::array<Leg, 3> legs = {{
            {plugins.antivirus, "antivirus", yuzu::shared::kProtectionSections[0], "products"},
            {plugins.antivirus, "antivirus", yuzu::shared::kProtectionSections[1], "status"},
            {plugins.bitlocker, "bitlocker", yuzu::shared::kProtectionSections[2], "state"},
        }};
        std::array<ProtectionSection, 3> sections;
        for (std::size_t i = 0; i < legs.size(); ++i) {
            const Leg& leg = legs[i];
            const YuzuPluginDescriptor* d =
                leg.descriptor != nullptr && leg.plugin == leg.descriptor->name ? leg.descriptor
                                                                                 : nullptr;
            const bool on = enabled->enabled(leg.plugin);
            LocalDispatcher::Result result;
            if (on && d != nullptr) {
                CollectorCall call = bounded_collector_call(
                    workers, leg.plugin, d, leg.action, {}, kProtectionActionLimit,
                    LocalDispatcher::kCaptureMaxBytes, runner);
                // A call that did not answer, or whose own bounded read did not complete, leaves
                // the section unknown: nothing is sent and the stored report stands.
                std::string_view outcome;
                switch (call.outcome) {
                case CollectorCall::Outcome::busy:
                    outcome = "busy";
                    break;
                case CollectorCall::Outcome::rejected:
                    outcome = "rejected";
                    break;
                case CollectorCall::Outcome::timed_out:
                    outcome = "timed_out";
                    break;
                case CollectorCall::Outcome::not_loaded:
                    outcome = "not_loaded";
                    break;
                case CollectorCall::Outcome::completed:
                    // A plugin's own subprocess cut short reads as "bounded" too.
                    if (carries_bounded_cause(call.result.result_provenance) ||
                        any_provenance_token(
                            call.result.result_provenance, [](std::string_view token) {
                                return std::ranges::find(kSkipRunnerProvenance, token) !=
                                       kSkipRunnerProvenance.end();
                            }))
                        outcome = "bounded";
                    break;
                }
                if (!outcome.empty()) {
                    *last_skip = std::string(leg.plugin) + '.' + std::string(leg.action) + ':' +
                                 std::string(outcome);
                    spdlog::warn("sync: protection {}.{} did not answer ({}) — skipping this cycle",
                                 leg.plugin, leg.action, outcome);
                    return std::nullopt;
                }
                result = std::move(call.result);
            }
            sections[i] = protection_section_of(d != nullptr, on, result, leg.section, leg.action);
        }
        std::string blob = render_protection_blob(sections);
        std::string hash = sha256_hex(blob);
        return std::make_pair(std::move(blob), std::move(hash));
    };
    return src;
}

} // namespace yuzu::agent
