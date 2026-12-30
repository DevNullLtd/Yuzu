#pragma once

/**
 * antivirus_legs.hpp -- the antivirus plugin's decisions over an injected boundary.
 *
 * Every function answers one action as an `Answer`: the level and token of the leading
 * `status|<action>|...` row (inventory_status_row.hpp), then the schema rows
 * (protection_row_schema.hpp) and any detail lines. antivirus_plugin.cpp owns the OS calls (the
 * bounded runner and agent-core's bounded stat) and writes the Answer; this header owns what they
 * mean, so the POSIX legs run in the unit suites over fixture runners and file times (RunFn, the
 * remote_access_audit_legs.hpp precedent). A leg never runs a vendor binary: a product is
 * `active` when its process runs and one of its install paths exists, `installed` when only the
 * files exist, and `unknown` when a process of that name runs with no install path there. A
 * process counts only when its real and effective uid are both root or a system account (Linux,
 * below 1000) or both root (macOS). The process is not tied to the file: the name and the install
 * are checked separately.
 *
 * A runner that did not finish (deadline, cancelled, signaled, spawn_error, line_limit) makes the
 * answer `constrained`; the worst one is forwarded, once, whatever order the tools failed in. So
 * does a read that did not answer, `antivirus:probe_failed`: a path that could not be examined (a
 * stat error other than not-found), pgrep exiting with anything but 0 (running) or 1 (not running),
 * and `systemextensionsctl list` exiting non-zero or with its output capped (the output is then not
 * parsed), or listing other than as many rows as its `N extension(s)` line announces. Such a read
 * is never "nothing installed", because an `ok` answer with fewer rows clears the stored rows, and
 * a product is `active` only when pgrep exited 0 and an install path was found. A stat that did not answer inside its deadline is
 * forwarded ahead of all of them, as `antivirus:<cause>`. A PlistBuddy run that did not exit 0, was
 * capped or printed no version leaves the version off; for the XProtect bundle in `products`, and
 * for an XProtect or MRT bundle that is there in `status`, it also makes the answer `constrained`,
 * `xprotect:bundle_unreadable`, so `XProtect unknown` is never stored over the rows already held.
 * On Linux, where /proc is not known to show every account's processes, `products` answers
 * `constrained`, `antivirus:processes_hidden`, and an installed product whose process is not seen
 * reads `unknown`.
 */

#include "antivirus_parsers.hpp"

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/runner_status.hpp>
#include <yuzu/agent/subprocess_runner.hpp>

#include <inventory_status_row.hpp>
#include <proc_visibility.hpp>
#include <wmi_error_token.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::antivirus {

struct Answer {
    yuzu::shared::StatusLevel level{yuzu::shared::StatusLevel::supported};
    std::string token;                                      ///< the constraint, empty when none
    std::vector<std::string> rows;                          ///< schema rows, then detail lines
    std::optional<yuzu::agent::RunnerFailureStatus> typed;  ///< reported as is when set
};

using RunFn = std::function<yuzu::agent::SubprocessResult(const std::vector<std::string>& argv,
                                                          const yuzu::agent::SubprocessOptions&)>;

enum class Presence { absent, present, unreadable };

/// What one bounded stat() of a path found; `mtime` (epoch seconds) is set when it is present. A
/// `status` other than Completed is a stat that did not answer.
struct FileStat {
    Presence presence{Presence::absent};
    std::int64_t mtime{0};
    yuzu::agent::BoundedStatus status{yuzu::agent::BoundedStatus::Completed};
};

/// stat()'s errno as a presence: a path that is not there is absent; any other error means the
/// path could not be examined, which is not the same as absent.
[[nodiscard]] constexpr Presence presence_from_errno(int err) noexcept {
    return (err == ENOENT || err == ENOTDIR) ? Presence::absent : Presence::unreadable;
}

/// A bounded stat's answer (path_stat_read.hpp) as a FileStat: `err` and `mtime` count only for a
/// call that completed; one that did not is unreadable.
[[nodiscard]] constexpr FileStat file_stat(yuzu::agent::BoundedStatus status, int err,
                                           std::int64_t mtime) noexcept {
    if (status != yuzu::agent::BoundedStatus::Completed)
        return {Presence::unreadable, 0, status};
    if (err != 0)
        return {presence_from_errno(err), 0, status};
    return {Presence::present, mtime, status};
}

/// The token of a stat that did not answer: `antivirus:` and the cause (bounded_cause()), which the
/// daily sync reads as a skipped cycle.
[[nodiscard]] constexpr const char* stat_cause_token(yuzu::agent::BoundedStatus status) noexcept {
    switch (status) {
    case yuzu::agent::BoundedStatus::Busy:
        return "antivirus:call_in_progress";
    case yuzu::agent::BoundedStatus::Abandoned:
        return "antivirus:abandoned_call_pending";
    default:
        return "antivirus:deadline_exceeded";
    }
}

/// Every OS read a leg makes. `run` takes the tool's absolute path as argv[0].
struct Host {
    RunFn run;
    std::function<FileStat(const std::string& path)> probe_file;
    std::string pgrep; ///< pgrep's path
    /// The /proc/<pid>/status text of a process: empty when the process has exited, nullopt when
    /// the file could not be read. Unset on macOS, where pgrep lists no defunct process and is
    /// asked for root's processes only.
    std::function<std::optional<std::string>(const std::string& pid)> read_status;
    /// Whether /proc shows every account's processes to a caller that reads their files. Linux only.
    std::function<yuzu::shared::ProcVisibility()> proc_visibility;
};

inline constexpr std::chrono::seconds kToolDeadline{5};

inline constexpr const char* kXProtectInfoPlist =
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";
inline constexpr const char* kXProtectAppInfoPlist =
    "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist";
inline constexpr const char* kMrtAppInfoPlist =
    "/Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist";

inline constexpr std::string_view kTokenProductsTruncated = "antivirus:products_truncated";
inline constexpr std::string_view kTokenProductUnnamed = "antivirus:product_unnamed";
inline constexpr std::string_view kTokenBundleUnreadable = "xprotect:bundle_unreadable";
inline constexpr const char* kTokenProbeFailed = "antivirus:probe_failed";
inline constexpr const char* kTokenProcessesHidden = "antivirus:processes_hidden";
inline constexpr const char* kTokenSecurityCenterUnavailable =
    "antivirus:securitycenter2_unavailable";
inline constexpr const char* kTokenSecurityCenterDenied = "antivirus:securitycenter2_access_denied";
inline constexpr const char* kTokenSecurityCenterTruncated = "antivirus:securitycenter2_truncated";
inline constexpr const char* kTokenDefenderUnavailable =
    "antivirus:defender_namespace_unavailable";
inline constexpr const char* kTokenDefenderDenied = "antivirus:defender_access_denied";
inline constexpr const char* kTokenNoStatusInstance = "defender:no_status_instance";
inline constexpr const char* kTokenDefenderTruncated = "antivirus:defender_status_truncated";
inline constexpr const char* kTokenRealtimeUnreadable = "defender:realtime_unreadable";

namespace detail {

/// deadline > cancelled > signaled > spawn_error > line_limit.
[[nodiscard]] inline int failure_rank(yuzu::agent::TerminationReason r) noexcept {
    using R = yuzu::agent::TerminationReason;
    switch (r) {
    case R::deadline:
        return 5;
    case R::cancelled:
        return 4;
    case R::signaled:
        return 3;
    case R::spawn_error:
        return 2;
    case R::line_limit:
        return 1;
    case R::exited:
        break;
    }
    return 0;
}

/// Runs the host's tools and reads its files, keeping the worst runner failure seen and whether
/// any read did not answer.
class Tools {
public:
    explicit Tools(const Host& h) : h_(h) {}

    yuzu::agent::SubprocessResult run(std::vector<std::string> argv) {
        auto res = h_.run(argv, yuzu::agent::SubprocessOptions{.deadline = kToolDeadline});
        if (const int rank = failure_rank(res.termination_reason); rank > worst_rank_) {
            if (const auto f = yuzu::agent::classify_runner_failure(res)) {
                worst_rank_ = rank;
                worst_ = *f;
            }
        }
        return res;
    }

    /// True when a process named exactly `name` runs. pgrep exits 0 when one does and 1 when none
    /// does; any other outcome did not answer: the read failed and the product is not reported.
    /// Any account can start a process with a vendor's name, a set-uid program included, so only a
    /// process whose real and effective uid are a system account's counts: on macOS pgrep filters
    /// to root (the one process probed there runs as root), on Linux each listed pid's status is
    /// read. Linux pgrep also lists defunct processes.
    bool running(std::string_view name) {
        std::vector<std::string> argv{h_.pgrep, "-x"};
        if (!h_.read_status)
            argv.insert(argv.end(), {"-u", "0", "-U", "0"});
        argv.emplace_back(name);
        const auto res = run(std::move(argv));
        const auto code = exit_code(res);
        if (!code || *code > 1)
            fail();
        std::string_view listing = res.output;
        if (res.output_truncated) // the last line may be a cut pid, which is another process
            listing = listing.substr(0, listing.find_last_of('\n') + 1);
        const bool alive = code == 0 && any_counted(listing);
        // A capped listing with no counted pid in it may have left that one out.
        if (code == 0 && !alive && res.output_truncated)
            fail();
        return alive;
    }

    /// The tool's whole output when it exited 0; any other outcome, a capped output included, is a
    /// failed read, so none is used.
    std::string_view output_if_ok(const yuzu::agent::SubprocessResult& res) {
        if (exit_code(res) == 0 && !res.output_truncated)
            return res.output;
        fail();
        return {};
    }

    /// Records a read that answered with something that cannot be used.
    void fail() { failed_ = true; }

    /// A path's presence and file time. A path that could not be examined is a failed read.
    FileStat file(const std::string& path) {
        const auto f = h_.probe_file(path);
        if (f.status != yuzu::agent::BoundedStatus::Completed)
            unanswered_ = f.status;
        else if (f.presence == Presence::unreadable)
            fail();
        return f;
    }

    /// The version token of a bundle's Info.plist, empty when unreadable: only a whole answer of a
    /// run that exited 0 is read.
    std::string plist_version(const char* plist) {
        const auto res =
            run({"/usr/libexec/PlistBuddy", "-c", "Print :CFBundleShortVersionString", plist});
        if (exit_code(res) != 0 || res.output_truncated)
            return {};
        return sanitize_inner_field(std::string(parse_plist_version(res.output)));
    }

    /// What constrains the answer: a stat that did not answer, else the worst runner failure, else
    /// a failed read, else nothing. The stat comes first so the daily sync always skips the cycle.
    [[nodiscard]] std::optional<yuzu::agent::RunnerFailureStatus> failure() const {
        if (unanswered_)
            return yuzu::agent::RunnerFailureStatus{YUZU_RESULT_STATUS_CONSTRAINED,
                                                    YUZU_RESULT_COMPLETENESS_PARTIAL,
                                                    stat_cause_token(*unanswered_)};
        if (worst_)
            return worst_;
        if (failed_)
            return yuzu::agent::RunnerFailureStatus{YUZU_RESULT_STATUS_CONSTRAINED,
                                                    YUZU_RESULT_COMPLETENESS_PARTIAL,
                                                    kTokenProbeFailed};
        return std::nullopt;
    }

private:
    /// True when a listed pid is a live system process. A pid that has exited is not; a status
    /// that could not be read or understood is a failed read.
    [[nodiscard]] bool any_counted(std::string_view pids) {
        if (!h_.read_status)
            return true;
        while (!pids.empty()) {
            const auto nl = pids.find('\n');
            const std::string pid(pids.substr(0, nl));
            pids.remove_prefix(nl == std::string_view::npos ? pids.size() : nl + 1);
            if (pid.empty() || pid.find_first_not_of("0123456789") != std::string::npos)
                continue;
            const auto status = h_.read_status(pid);
            if (status && status->empty())
                continue;
            const auto counted = status ? is_live_system_process(*status) : std::nullopt;
            if (!counted)
                fail();
            else if (*counted)
                return true;
        }
        return false;
    }

    /// The exit code of a run that exited; a run the runner cut short has none.
    static std::optional<int> exit_code(const yuzu::agent::SubprocessResult& res) {
        if (res.termination_reason == yuzu::agent::TerminationReason::exited && res.exit_code >= 0)
            return res.exit_code;
        return std::nullopt;
    }

    const Host& h_;
    int worst_rank_{0};
    bool failed_{false};
    std::optional<yuzu::agent::RunnerFailureStatus> worst_;
    std::optional<yuzu::agent::BoundedStatus> unanswered_;
};

/// The answer is `constrained` and reported with the failure's own typed status.
inline void constrain(Answer& a, const yuzu::agent::RunnerFailureStatus& failure) {
    a.level = yuzu::shared::StatusLevel::constrained;
    a.token = failure.provenance;
    a.typed = failure;
}

struct Probe {
    std::string_view name;
    std::string_view process; ///< exact process name for `pgrep -x`; empty when there is no probe
    std::array<std::string_view, 2> paths; ///< install paths; empty entries are unused
    std::string_view bundle_prefix; ///< macOS: skipped when an extension's bundle id starts with this
};

inline constexpr std::array<Probe, 5> kLinuxProbes = {{
    {"ClamAV", "clamd", {"/usr/sbin/clamd", "/usr/local/sbin/clamd"}, {}},
    {"CrowdStrike Falcon", "falcon-sensor", {"/opt/CrowdStrike"}, {}},
    {"Sophos", "sophos_watchdog", {"/opt/sophos-av", "/opt/sophos-spl/bin/wdctl"}, {}},
    {"SentinelOne", {}, {"/opt/sentinelone/bin/sentinelctl"}, {}},
    {"ESET", {}, {"/opt/eset/efs/sbin/lic"}, {}},
}};

inline constexpr std::array<Probe, 3> kMacosProbes = {{
    {"CrowdStrike Falcon", "falcond", {"/Applications/Falcon.app"}, "com.crowdstrike."},
    {"Sophos", {}, {"/Library/Sophos Anti-Virus"}, "com.sophos."},
    {"SentinelOne", {}, {"/Library/Sentinel/sentinelctl"}, "com.sentinelone."},
}};

inline void probe_vendors(Tools& tools, std::span<const Probe> table,
                          std::span<const std::string> bundle_ids,
                          std::vector<AvProduct>& found, bool processes_hidden = false) {
    for (const auto& p : table) {
        if (!p.bundle_prefix.empty() &&
            std::ranges::any_of(bundle_ids, [&](const std::string& id) {
                return id.starts_with(p.bundle_prefix);
            }))
            continue;
        const bool installed = std::ranges::any_of(p.paths, [&](std::string_view path) {
            return !path.empty() && tools.file(std::string(path)).presence == Presence::present;
        });
        // The process is not tied to the files, so a name with no install is not `active`.
        const bool running = !p.process.empty() && tools.running(p.process);
        // Not seeing a process is no evidence it is stopped when other accounts' are hidden.
        const bool unseen = processes_hidden && !p.process.empty();
        if (running || installed)
            found.push_back({std::string(p.name), !installed ? "unknown"
                                                  : running  ? "active"
                                                  : unseen   ? "unknown"
                                                             : "installed"});
    }
}

/// A failed WMI query: a deadline is `antivirus:deadline_exceeded` (the daily sync skips the
/// cycle), a refusal is PERMISSION_DENIED, anything else UNAVAILABLE.
[[nodiscard]] inline yuzu::agent::RunnerFailureStatus
wmi_failure(std::string_view error, const char* unavailable, const char* denied) {
    // wmi_bounded.hpp's kWmiDeadlineExceeded, spelled out: that header is Windows-only.
    if (error == "wmi_deadline_exceeded")
        return {YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                stat_cause_token(yuzu::agent::BoundedStatus::TimedOut)};
    const bool refused = yuzu::shared::wmi_token::classify_wmi_error_token(error, 0) ==
                         yuzu::shared::wmi_token::WmiReadOutcome::denied;
    return {refused ? YUZU_RESULT_STATUS_PERMISSION_DENIED : YUZU_RESULT_STATUS_UNAVAILABLE,
            YUZU_RESULT_COMPLETENESS_PARTIAL, refused ? denied : unavailable};
}

} // namespace detail

/// The products answer: schema rows from the merged products, then the detail lines. A failure
/// makes it `constrained` with the failure's own typed status.
[[nodiscard]] inline Answer products_answer(
    const std::vector<AvProduct>& found,
    const std::optional<yuzu::agent::RunnerFailureStatus>& failure, std::vector<std::string> detail) {
    Answer a;
    const auto merged = merge_products(found);
    for (const auto& p : merged.products)
        if (const auto row = format_av_product_row(p.name, p.state))
            a.rows.push_back(*row);
    for (auto& d : detail)
        a.rows.push_back(std::move(d));
    if (failure) {
        detail::constrain(a, *failure);
    } else if (merged.unnamed) {
        a.level = yuzu::shared::StatusLevel::constrained;
        a.token = std::string(kTokenProductUnnamed);
    } else if (merged.truncated) {
        a.level = yuzu::shared::StatusLevel::constrained;
        a.token = std::string(kTokenProductsTruncated);
    }
    return a;
}

/// Linux `antivirus.products`: process and install-path probes.
[[nodiscard]] inline Answer linux_products(const Host& h) {
    detail::Tools tools(h);
    std::vector<AvProduct> found;
    // pgrep reads each process's files, so a view that is not known to be open is a partial one.
    const bool hidden =
        !h.proc_visibility || h.proc_visibility() != yuzu::shared::ProcVisibility::visible;
    detail::probe_vendors(tools, detail::kLinuxProbes, {}, found, hidden);
    auto a = products_answer(found, tools.failure(), {});
    if (hidden && a.level == yuzu::shared::StatusLevel::supported) {
        a.level = yuzu::shared::StatusLevel::constrained;
        a.token = std::string(kTokenProcessesHidden);
    }
    return a;
}

/// macOS `antivirus.products`: the XProtect bundle, the endpoint-security extension registry,
/// then process and install-path probes for vendors with no extension in the registry.
[[nodiscard]] inline Answer macos_products(const Host& h) {
    detail::Tools tools(h);
    std::vector<AvProduct> found;
    std::vector<std::string> detail_rows;

    const std::string xprotect = tools.plist_version(kXProtectInfoPlist);
    found.push_back({"XProtect", xprotect.empty() ? "unknown" : "active"});
    if (!xprotect.empty())
        detail_rows.push_back("xprotect_version|" + xprotect + "|-");

    std::vector<std::string> bundle_ids;
    const auto res = tools.run({"/usr/bin/systemextensionsctl", "list"});
    const auto listing = tools.output_if_ok(res);
    const auto extensions = parse_sysext_list(listing);
    if (announced_sysext_count(listing) != extensions.size())
        tools.fail();
    for (const auto& ext : extensions) {
        if (!is_endpoint_security(ext))
            continue;
        found.push_back({ext.name, std::string(sysext_av_state(ext))});
        detail_rows.push_back("edr|" + sanitize_inner_field(ext.bundle_id) + "|" +
                              sanitize_field(ext.version));
        bundle_ids.push_back(ext.bundle_id);
    }
    detail::probe_vendors(tools, detail::kMacosProbes, bundle_ids, found);
    auto a = products_answer(found, tools.failure(), std::move(detail_rows));
    // An `ok` answer replaces the stored rows, so an unread bundle must not be one.
    if (xprotect.empty() && a.level == yuzu::shared::StatusLevel::supported) {
        a.level = yuzu::shared::StatusLevel::constrained;
        a.token = std::string(kTokenBundleUnreadable);
    }
    return a;
}

/// Linux `antivirus.status`: realtime is not readable, the definitions date is the newer of
/// ClamAV's two database files, `-` when neither is there. A file that could not be examined makes
/// the answer `constrained`. No process is spawned.
[[nodiscard]] inline Answer linux_status(const Host& h) {
    detail::Tools tools(h);
    std::optional<std::int64_t> newest;
    for (const char* path : {"/var/lib/clamav/daily.cvd", "/var/lib/clamav/daily.cld"})
        if (const auto f = tools.file(path);
            f.presence == Presence::present && (!newest || f.mtime > *newest))
            newest = f.mtime;
    Answer a;
    if (const auto failure = tools.failure()) {
        detail::constrain(a, *failure);
        return a;
    }
    a.rows.push_back(format_av_status_row("unknown", newest ? utc_date_from_epoch(*newest) : "-"));
    return a;
}

/// macOS `antivirus.status`: realtime is not readable, the definitions date is the XProtect
/// bundle's file time. A bundle that is unreadable, or whose stat did not answer, is `constrained`
/// and spawns nothing.
[[nodiscard]] inline Answer macos_status(const Host& h) {
    detail::Tools tools(h);
    Answer a;
    const auto bundle = tools.file(kXProtectInfoPlist);
    if (bundle.status != yuzu::agent::BoundedStatus::Completed) {
        detail::constrain(a, *tools.failure());
        return a;
    }
    if (bundle.presence != Presence::present) {
        a.level = yuzu::shared::StatusLevel::constrained;
        a.token = std::string(kTokenBundleUnreadable);
        return a;
    }
    a.rows.push_back(format_av_status_row("unknown", utc_date_from_epoch(bundle.mtime)));
    bool unread = false; // a bundle that is there and gave no version
    for (const auto& [key, plist] :
         {std::pair<std::string_view, const char*>{"definition_version", kXProtectInfoPlist},
          {"remediator_version", kXProtectAppInfoPlist},
          {"mrt_version", kMrtAppInfoPlist}})
        if (const auto v = tools.plist_version(plist); !v.empty())
            a.rows.push_back(std::string(key) + "|" + v + "|-");
        else if (tools.file(plist).presence == Presence::present)
            unread = true;
    if (const auto failure = tools.failure()) {
        detail::constrain(a, *failure);
    } else if (unread) {
        a.level = yuzu::shared::StatusLevel::constrained;
        a.token = std::string(kTokenBundleUnreadable);
    }
    return a;
}

/// The rows of a WMI query, one map per instance.
using WmiRows = std::vector<std::map<std::string, std::string>>;

/// Windows `antivirus.products` from the Security Center query. A refused query is
/// PERMISSION_DENIED and any other failed one UNAVAILABLE (the namespace is absent on server SKUs),
/// never a fabricated "0 products"; a truncated one is CONSTRAINED with the rows it holds;
/// otherwise one product per row.
[[nodiscard]] inline Answer wsc_products_answer(const std::optional<std::string>& query_error,
                                                bool truncated, const WmiRows& rows) {
    std::optional<yuzu::agent::RunnerFailureStatus> failure;
    if (query_error)
        failure = detail::wmi_failure(*query_error, kTokenSecurityCenterUnavailable,
                                      kTokenSecurityCenterDenied);
    else if (truncated)
        failure = yuzu::agent::RunnerFailureStatus{YUZU_RESULT_STATUS_CONSTRAINED,
                                                   YUZU_RESULT_COMPLETENESS_PARTIAL,
                                                   kTokenSecurityCenterTruncated};
    return products_answer(wsc_products(rows), failure, {});
}

/// Windows `antivirus.status` from the Defender query. A refused query is PERMISSION_DENIED; any
/// other failed one is UNAVAILABLE (the namespace is absent when Defender is not the active engine,
/// and the helper does not tell that from a broken query); a namespace with no status instance is
/// `constrained`; otherwise the schema row from the first instance, then its detail lines. Those
/// rows are `constrained` when the result was truncated or the instance has no readable realtime
/// property.
[[nodiscard]] inline Answer defender_status_answer(const std::optional<std::string>& query_error,
                                                   bool truncated, const WmiRows& rows) {
    Answer a;
    if (query_error) {
        detail::constrain(
            a, detail::wmi_failure(*query_error, kTokenDefenderUnavailable, kTokenDefenderDenied));
    } else if (rows.empty()) {
        a.level = yuzu::shared::StatusLevel::constrained;
        a.token = kTokenNoStatusInstance;
    } else {
        a.rows.push_back(defender_av_status_row(rows.front()));
        for (auto& line : render_defender_status(rows.front()))
            a.rows.push_back(std::move(line));
        if (truncated) {
            detail::constrain(a, {YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  kTokenDefenderTruncated});
        } else if (defender_realtime(rows.front()) == "unknown") {
            a.level = yuzu::shared::StatusLevel::constrained;
            a.token = kTokenRealtimeUnreadable;
        }
    }
    return a;
}

} // namespace yuzu::antivirus
