#include "sync_source_protection.hpp"

#include "sync_canonical.hpp" // clamp_field, sha256_hex
#include "sync_scheduler.hpp" // sanitize_skip_reason

#include <yuzu/agent/bounded_status.hpp> // carries_bounded_cause
#include <yuzu/agent/runner_status.hpp>  // classify_runner_failure

#include <inventory_status_row.hpp>
#include <pipe_rows.hpp>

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
using yuzu::shared::split_pipe;
using yuzu::shared::unescape_pipes;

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
    if (section == schema::kProtectionAvProductSection)
        return schema::kProtectionMaxAvProducts;
    if (section == schema::kProtectionAvStatusSection)
        return schema::kProtectionMaxAvStatusRows;
    return schema::kProtectionMaxVolumes;
}

// One schema row from its tokens, or nullopt when the row is not of `section`'s shape.
std::optional<std::vector<std::string>> read_row(std::string_view section,
                                                 std::span<const std::string_view> t) {
    if (section == schema::kProtectionAvProductSection) { // av_product|<name>|<state>
        if (t.size() != 3)
            return std::nullopt;
        std::string name = clamp_field(unescape_pipes(t[1]), schema::kProtectionMaxNameBytes);
        if (name.empty() || !schema::protection_in(schema::kProtectionProductStates, t[2]))
            return std::nullopt;
        return std::vector<std::string>{std::move(name), std::string(t[2])};
    }
    if (section == schema::kProtectionAvStatusSection) { // av_status|<realtime>|<date or ->
        if (t.size() != 3 || !schema::protection_in(schema::kProtectionRealtimeStates, t[1]) ||
            (t[2] != "-" && !schema::protection_date_ok(t[2])))
            return std::nullopt;
        return std::vector<std::string>{std::string(t[1]), std::string(t[2])};
    }
    if (section == schema::kProtectionEncryptionSection) { // encryption|<volume>|<state>|<method>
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

// The section of a call that gave no readable answer (switched off, not loaded, failed, typed as
// degraded or not declared OK and FULL), or nullopt: rows are read only after it. `truncated_level`
// is the section's level for a cut capture.
std::optional<ProtectionSection> unanswered_section(bool loaded, bool enabled,
                                                    const LocalDispatcher::Result& r,
                                                    std::string_view truncated_level) {
    if (!enabled)
        return status_only("disabled", "switched_off");
    if (!loaded)
        return status_only("unavailable", "agent:plugin_not_loaded");
    if (r.rc != 0)
        return status_only("unavailable", std::string_view(r.captured).starts_with("unknown action")
                                              ? "agent:action_absent"
                                              : "agent:rc=" + std::to_string(r.rc));
    if (r.truncated)
        return status_only(truncated_level, "agent:truncated");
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
    return std::nullopt;
}

#if defined(_WIN32)
constexpr ServiceListOs kServiceListOs = ServiceListOs::windows;
#elif defined(__APPLE__)
constexpr ServiceListOs kServiceListOs = ServiceListOs::launchd;
#else
constexpr ServiceListOs kServiceListOs = ServiceListOs::systemd;
#endif

// The identity of a row inside its section: the product name; the one av_status row shares a key.
std::string key_of(std::string_view section, const std::vector<std::string>& row) {
    return section == schema::kProtectionAvStatusSection ? std::string{} : row.front();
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

ProtectionSection watched_service_rows(ServiceListOs os, std::string_view text,
                                       std::span<const std::string> watched) {
    ProtectionSection out;
    out.level = "ok";
    if (watched.empty())
        return out;

    struct Listed {
        std::string_view name;
        bool running;
    };
    std::vector<Listed> listed;
    std::vector<std::pair<std::string_view, std::string_view>> aliases; // systemd: name, unit
    std::size_t dropped = 0;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos)
            eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        const bool alias = os == ServiceListOs::systemd && line.starts_with("alias|");
        if (!alias && !line.starts_with("svc|"))
            continue;
        // Every '|' splits: the services plugin escapes nothing, and its Windows writer replaces
        // '|', CR and LF in a name and a display name.
        std::vector<std::string_view> t;
        for (std::size_t from = 0;;) {
            const std::size_t bar = line.find('|', from);
            t.push_back(line.substr(from, bar - from));
            if (bar == std::string_view::npos)
                break;
            from = bar + 1;
        }
        if (alias) {
            if (t.size() == 3)
                aliases.emplace_back(t[1], t[2]);
            else
                ++dropped;
            continue;
        }
        // The plugin's cap row ends in "-"; a job's row ends in automatic, disabled or unknown, so
        // a job of that label is a job.
        if (os == ServiceListOs::launchd && t.size() == 5 && t[1] == "__truncated__" && t[4] == "-")
            return status_only("constrained", "agent:truncated");
        // A unit description may hold '|', so its row may be wider. A Windows row is five columns
        // as written; the test stays tolerant, reading the state from the column before the last.
        const bool shaped = os == ServiceListOs::launchd   ? t.size() == 5
                            : os == ServiceListOs::windows ? t.size() >= 5
                                                           : t.size() >= 4;
        if (!shaped) {
            ++dropped;
            continue;
        }
        bool running = false;
        if (os == ServiceListOs::launchd)
            running = !t[2].empty() &&
                      std::ranges::all_of(t[2], [](char c) { return c >= '0' && c <= '9'; });
        else
            running = t[os == ServiceListOs::windows ? t.size() - 2 : 2] == "running";
        listed.push_back({t[1], running});
    }
    if (dropped > 0)
        return status_only("unavailable", "agent:rows_dropped=" + std::to_string(dropped));
    if (listed.empty())
        return status_only("unavailable", "agent:empty_list");

    const auto lower = [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    };
    for (const std::string& name : watched) {
        const std::string unit = schema::protection_systemd_unit(name);
        // The systemd units that answer to a watched name: the unit it stands for, and the unit
        // that one is an alias of.
        std::vector<std::string_view> units{unit};
        for (const auto& [alias_name, of] : aliases)
            if (alias_name == unit)
                units.push_back(of);
        std::string_view state = "not_found";
        for (const Listed& l : listed) {
            const bool same =
                os == ServiceListOs::windows ? std::ranges::equal(l.name, name, {}, lower, lower)
                : os == ServiceListOs::systemd
                    ? std::ranges::find(units, l.name) != units.end()
                    : l.name == name;
            if (!same)
                continue;
            state = l.running ? "running" : "stopped";
            if (l.running)
                break;
        }
        out.rows.push_back({name, std::string(state)});
    }
    return out;
}

ProtectionSection protection_section_of(bool loaded, bool enabled,
                                        const LocalDispatcher::Result& r, std::string_view section,
                                        std::string_view action) {
    if (auto s = unanswered_section(loaded, enabled, r, "unavailable"))
        return std::move(*s);
    return parse_protection_rows(section, action, r.captured);
}

std::string render_protection_blob(const std::array<ProtectionSection, 4>& sections) {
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
                                  WatchedServices watched, CollectorRunner runner) {
    SyncSource src;
    src.name = "protection";
    src.interval = std::chrono::hours{24};
    // Up to four in-process dispatches, so a skipped cycle is retried on the scheduler's bounded
    // backoff rather than after a full day. collect() and skip_reason() both run on the ticking
    // thread; the scheduler reads the reason right after a collect that returned nothing.
    src.skip_backoff = true;
    auto last_skip = std::make_shared<std::string>();
    src.skip_reason = [last_skip]() { return *last_skip; };
    src.collect = [plugins, workers = std::move(workers), enabled = std::move(enabled),
                   watched = std::move(watched), runner = std::move(runner),
                   last_skip]() -> std::optional<std::pair<std::string, std::string>> {
        last_skip->clear();
        const std::optional<std::vector<std::string>> names = watched();
        struct Leg {
            const YuzuPluginDescriptor* descriptor;
            std::string_view plugin;
            std::string_view section;
            std::string_view action;
        };
        const std::array<Leg, 4> legs = {{
            {plugins.antivirus, "antivirus", yuzu::shared::kProtectionAvProductSection, "products"},
            {plugins.antivirus, "antivirus", yuzu::shared::kProtectionAvStatusSection, "status"},
            {plugins.bitlocker, "bitlocker", yuzu::shared::kProtectionEncryptionSection, "state"},
            {plugins.services, "services", yuzu::shared::kProtectionServiceSection, "list"},
        }};
        std::array<ProtectionSection, 4> sections;
        for (std::size_t i = 0; i < legs.size(); ++i) {
            const Leg& leg = legs[i];
            const bool services = leg.section == yuzu::shared::kProtectionServiceSection;
            // No call without a name to look for. An empty list clears the stored rows; no
            // applied settings leaves them.
            if (services && (!names || names->empty())) {
                sections[i] = names ? watched_service_rows(kServiceListOs, {}, *names)
                                    : status_only("unavailable", "agent:awaiting_settings");
                continue;
            }
            const YuzuPluginDescriptor* d =
                leg.descriptor != nullptr && leg.plugin == leg.descriptor->name ? leg.descriptor
                                                                                 : nullptr;
            const bool on = enabled->enabled(leg.plugin);
            LocalDispatcher::Result result;
            if (on && d != nullptr) {
                // `services.list` is told the watched names, for each leg's `resolve` handling. The
                // name grammar has no comma.
                std::vector<std::pair<std::string, std::string>> params;
                if (services) {
                    std::string resolve;
                    for (const std::string& n : *names)
                        resolve += (resolve.empty() ? "" : ",") + n;
                    params.emplace_back("resolve", std::move(resolve));
                }
                CollectorCall call = bounded_collector_call(
                    workers, leg.plugin, d, leg.action, std::move(params), kProtectionActionLimit,
                    LocalDispatcher::kCaptureMaxBytes, runner);
                // A call that did not answer, or whose own bounded read did not complete, leaves
                // the section unknown. For `services.list` that section alone reads not answered
                // and the report is sent; for any other call nothing is sent and the stored report
                // stands.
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
                if (!outcome.empty() && services) {
                    spdlog::warn("sync: protection services.list did not answer ({}) — sending "
                                 "the service section as not answered",
                                 outcome);
                    sections[i] = status_only("unavailable", "agent:no_answer");
                    continue;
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
            if (!services) {
                sections[i] =
                    protection_section_of(d != nullptr, on, result, leg.section, leg.action);
                continue;
            }
            auto failed = unanswered_section(d != nullptr, on, result, "constrained");
            sections[i] = failed ? std::move(*failed)
                                 : watched_service_rows(kServiceListOs, result.captured, *names);
        }
        std::string blob = render_protection_blob(sections);
        std::string hash = sha256_hex(blob);
        return std::make_pair(std::move(blob), std::move(hash));
    };
    return src;
}

} // namespace yuzu::agent
