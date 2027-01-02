/**
 * file_search_package.hpp -- the package_files action: where the files of ONE package are, as the dpkg
 * and rpm databases list them. Pure: the request parser, the path rules, one slice-like state machine over
 * injected boundaries, the rows, and the action's execute body with its ABI try/catch. No OS call, no real
 * clock, thread or database lives here. Linux only: on an OS with no probe (an empty PackageProbeFactory)
 * the action touches nothing and answers `unsupported`.
 *
 * It reuses the search's single-flight slot, worker runner, abandoned-worker list, governor pacing, device
 * load check, row budgets, coverage rows and `search` trailer, so the search's rules hold here too: one
 * worker behind one slot, every answer ends in exactly one `search` row, an `invalid` or `busy` answer
 * (and an internal_error) is that row alone, every other answer carries a coverage row, and no file is
 * read. The one database read is agent core's bounded call (yuzu/agent/pkgdb_files_read.hpp).
 *
 * THE FLOW. Pool thread: parse, slot, mount table, the plan of root "/". Worker: load check; the database
 * read (the slice less kPackageReadMargin); every instance's paths sorted and deduplicated byte for byte;
 * then each path from `offset`: validate it, find its mount in the plan, probe it.
 *
 * PATHS ARE UNTRUSTED (the rpm reader does not validate them, #9033). A path is probed only when it is
 * absolute, no longer than a search root, no deeper than a walk position and every component is a valid one
 * (split_package_path); any other is a name_too_long gap. A path on a mount the plan does not search is a
 * gap and is never opened (mount_of).
 *
 * MERGED-USR ALIAS. A database can list /bin/x on a host whose /bin is a link to usr/bin. A link is never
 * followed. When the FIRST component is one of six fixed names and is a link on the way to the path, that
 * one link's target text is read (once per name per slice) and accepted only when it is exactly
 * `usr/<same>` or `/usr/<same>`; the path is then rewritten to /usr/<same>/..., validated and mapped to its
 * mount again, and probed. Anything else is counted as a link.
 *
 * PAGING. One call is one answer: no cursor. A cut answer names next_offset; the caller passes it back
 * with `list`, the digest of the instances and the sorted path list that call read. Every call re-reads the
 * list, and a different digest answers `list_changed` with nothing probed. The verdict is of THIS answer:
 * a caller that pages keeps every answer's coverage.
 */
#pragma once

#include <row_byte_budget.hpp>
#include <sha256.hpp>

#include <yuzu/agent/pkgdb_files_read.hpp>

#include "file_search_execute.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace yuzu::file_search {

inline constexpr std::string_view kPackageFilesAction = "package_files";
inline constexpr std::size_t kMaxPackageNameBytes = 256;
/// A version, architecture or state longer than this prints as "-": the databases set no bound of their own.
inline constexpr std::size_t kMaxPackageFieldBytes = 256;
/// What the database read leaves of the slice.
inline constexpr std::chrono::milliseconds kPackageReadMargin{500};
/// The key an abandoned package worker is recorded under. No volume key can equal it (Unit::key).
inline constexpr const char* kPackageWorkerKey = "package_files";

// ---- the request ----

struct PackageRequest {
    std::string package;
    std::size_t offset{0};
    std::string list; // the digest of the answer `offset` came from
};

/// The parameters of one call, or the closed token of why they are refused. One name per call.
[[nodiscard]] inline std::expected<PackageRequest, const char*>
parse_package_request(std::string_view package, std::string_view offset, std::string_view list) {
    if (package.empty())
        return std::unexpected("missing_package");
    if (package.size() > kMaxPackageNameBytes || package.find('\0') != std::string_view::npos)
        return std::unexpected("bad_package");
    PackageRequest out{.package = std::string(package), .list = std::string(list)};
    if (!offset.empty()) {
        const char* const end = offset.data() + offset.size();
        const auto [at, err] = std::from_chars(offset.data(), end, out.offset); // digits only, no sign
        if (err != std::errc{} || at != end)
            return std::unexpected("bad_offset");
    }
    if (!list.empty() && !detail::is_hash16(list))
        return std::unexpected("bad_list");
    if (out.offset > 0 && list.empty())
        return std::unexpected("missing_list");
    return out;
}

// ---- the pure rules ----

/// The digest of what one call read: each instance's ecosystem, version and architecture, then every
/// sorted path, each followed by a NUL. The first 16 hex digits of its SHA-256.
[[nodiscard]] inline std::string package_list_hash(const std::vector<yuzu::agent::PackageFilesInstance>& instances,
                                                   const std::vector<std::string>& sorted_paths) {
    std::string buf;
    const auto add = [&buf](std::string_view s) {
        buf += s;
        buf.push_back('\0');
    };
    for (const auto& i : instances) {
        add(i.ecosystem);
        add(i.version);
        add(i.arch);
    }
    for (const auto& p : sorted_paths)
        add(p);
    return yuzu::shared::sha256_hex(buf).substr(0, 16);
}

/// The components of a database path that may be probed; none for "/" itself. nullopt for any other:
/// relative, longer than a search root, deeper than a walk position, or holding a component that is empty,
/// "." or "..", holds a NUL or is too long.
[[nodiscard]] inline std::optional<std::vector<std::string>> split_package_path(std::string_view path) {
    if (path.empty() || path.front() != '/' || path.size() > kMaxRootBytes)
        return std::nullopt;
    std::vector<std::string> out;
    if (path == "/")
        return out;
    for (std::size_t pos = 1;;) {
        const std::size_t slash = path.find('/', pos);
        const std::string_view comp =
            path.substr(pos, slash == std::string_view::npos ? std::string_view::npos : slash - pos);
        if (!fsr::valid_component(comp) || out.size() > fsr::kMaxPositionDepth)
            return std::nullopt;
        out.emplace_back(comp);
        if (slash == std::string_view::npos)
            return out;
        pos = slash + 1;
    }
}

/// The top-level directories a merged-usr host replaces with a link into /usr.
inline constexpr std::array<std::string_view, 6> kAliasNames{"bin", "sbin", "lib", "lib32", "lib64", "libx32"};

[[nodiscard]] inline bool is_alias_name(std::string_view name) noexcept {
    return std::ranges::find(kAliasNames, name) != kAliasNames.end();
}

/// The link at /<name> is the merged-usr alias: its target text is exactly usr/<name> or /usr/<name>.
[[nodiscard]] inline bool alias_target_accepted(std::string_view name, std::string_view target) {
    if (target.starts_with('/'))
        target.remove_prefix(1);
    return is_alias_name(name) && target.starts_with("usr/") && target.substr(4) == name;
}

/// The unit of the plan of "/" a path is on, or, with no unit, the gap it is: the path is on a mount that
/// is not searched and is never opened. A prune entry above the path that volume_for did not pick is such a
/// mount: refused, or dropped by the plan's volume cap.
struct PathMount {
    std::optional<std::size_t> unit;
    fsr::GapCause cause{fsr::GapCause::other_device};
};

[[nodiscard]] inline PathMount mount_of(const VolumePlan& plan, std::string_view path) {
    const auto unit = volume_for(plan, path);
    if (unit && std::ranges::none_of(plan.units[*unit].prune,
                                     [path](const std::string& mount) { return under(path, mount); }))
        return {.unit = unit};
    const bool network = std::ranges::any_of(plan.refused, [path](const Refused& r) {
        return under(path, r.mount_point) &&
               (r.reason == fsr::Reason::network_mount || r.reason == fsr::Reason::behind_network_mount);
    });
    return {.cause = network ? fsr::GapCause::network_mount : fsr::GapCause::other_device};
}

// ---- the rows ----

[[nodiscard]] inline std::string format_package_row(std::string_view name,
                                                    const yuzu::agent::PackageFilesInstance& i) {
    const auto field = [](std::string_view s) {
        return s.empty() || s.size() > kMaxPackageFieldBytes ? std::string("-") : fsr::encode_name(s);
    };
    return "package|" + fsr::encode_name(name) + "|" + field(i.ecosystem) + "|" + field(i.version) + "|" +
           field(i.arch) + "|" + field(i.state) + "|listed=" + std::to_string(i.files.size());
}

/// What became of the paths one answer checked: checked = found + dirs + links + missing + the gaps.
struct PackageTally {
    std::size_t checked{0};
    std::size_t found{0};
    std::size_t dirs{0};
    std::size_t links{0};
    std::size_t missing{0};
};

[[nodiscard]] inline std::string format_files_row(const PackageTally& t, std::size_t listed, std::string_view list,
                                                  std::optional<std::size_t> next_offset) {
    return "files|checked=" + std::to_string(t.checked) + "|found=" + std::to_string(t.found) +
           "|dirs=" + std::to_string(t.dirs) + "|links=" + std::to_string(t.links) +
           "|missing=" + std::to_string(t.missing) + "|listed=" + std::to_string(listed) +
           "|list=" + std::string(list) +
           "|next_offset=" + (next_offset ? std::to_string(*next_offset) : std::string("-"));
}

// ---- the boundaries ----

struct PackageBoundaries {
    /// The search's own bindings: slot, in-memory state, mount reader, load reader, worker runner, clock,
    /// sleep, stop flag, limits and OS. Its leg, profile-root and cursor-key members are not used.
    Boundaries& search;
    /// Agent core's bounded database read. Called on the worker.
    std::function<yuzu::agent::PackageFilesRead(const std::string&, std::chrono::milliseconds)> read_package{};
    /// Called on the worker. Empty: this OS has no leg.
    PackageProbeFactory make_probe{};
};

namespace package_detail {

/// Everything the worker owns. Copies only.
struct WorkInput {
    PackageRequest request;
    VolumePlan plan;
    decltype(PackageBoundaries::read_package) read_package;
    PackageProbeFactory make_probe;
    std::function<fsr::LoadReader()> make_load_reader;
    fsr::LoadSignals load_latched{0};
    fsr::GovernorLimits limits;
    std::function<fsr::Clock::time_point()> now;
    std::function<void(std::chrono::milliseconds)> sleep;
    std::function<bool()> stop;
    Os os{Os::linux_os};
    DoneFlag done;
    std::shared_ptr<std::atomic<bool>> given_up;
};

struct Work {
    std::string invalid; // set: the answer is the `invalid` trailer alone
    std::string failure; // set: the reader's token; nothing was probed
    bool database_found{false};
    std::vector<std::string> rows;      // package rows, then match and extents rows
    std::vector<std::uint64_t> entries; // paths probed, per unit of the plan
    std::vector<fsr::Gap> gaps;
    std::size_t gaps_dropped{0};
    PackageTally tally;
    std::size_t listed{0};
    std::string list;
    fsr::Reason cut{fsr::Reason::none}; // why the probing ended before the last path
    fsr::LoadReport load;
};

[[nodiscard]] inline Work run_work(const WorkInput& in) {
    const driver_detail::DoneOnExit done{in.done};
    Work out;
    fsr::LoadTracker load(in.limits.load, in.make_load_reader ? in.make_load_reader() : fsr::LoadReader{},
                          in.load_latched);
    const bool refused = load.precheck(in.sleep);
    out.load = load.report();
    if (refused || in.given_up->load())
        return out;

    const auto began = in.now();
    const auto read_for = (std::max)(in.limits.slice - kPackageReadMargin, std::chrono::milliseconds{0});
    yuzu::agent::PackageFilesRead read = in.read_package(in.request.package, read_for);
    if (!read.failure.empty()) {
        out.failure = std::move(read.failure);
        return out;
    }
    if (in.given_up->load())
        return out;
    std::vector<std::string> package_rows;
    for (const auto& i : read.instances)
        package_rows.push_back(format_package_row(in.request.package, i));
    std::vector<std::string> paths;
    for (const auto& i : read.instances)
        paths.insert(paths.end(), i.files.begin(), i.files.end());
    std::ranges::sort(paths);
    paths.erase(std::unique(paths.begin(), paths.end()), paths.end());
    out.listed = paths.size();
    out.list = package_list_hash(read.instances, paths);
    if (in.request.offset > 0) {
        if (in.request.list != out.list)
            out.invalid = "list_changed";
        else if (in.request.offset >= paths.size()) // never issued: it must not read as a complete answer
            out.invalid = "bad_offset";
        if (!out.invalid.empty())
            return out;
    }
    out.database_found = read.database_found;
    if (!out.database_found)
        return out;
    out.rows = std::move(package_rows);
    out.entries.assign(in.plan.units.size(), 0);

    // The slice's deadline covers the read and the probes. The pacer starts after the read, which is not
    // duty-cycled: it would otherwise sleep away what the read left.
    fsr::GovernorLimits limits = in.limits;
    limits.slice -= (std::min)(limits.slice,
                               std::chrono::duration_cast<std::chrono::milliseconds>(in.now() - began));
    fsr::SliceGovernor gov(limits, {in.now, in.sleep}, &load);
    yuzu::shared::RowByteBudget budget{.max_bytes = kMatchRowBudget};
    for (const auto& row : out.rows)
        budget.add(row.size() + 1);

    const PackageProbe probe = in.make_probe();
    std::map<std::string, bool> aliases; // first component -> its link text was read and accepted

    const auto gap = [&out](std::string path, fsr::GapCause cause) {
        driver_detail::add_bounded_gap(out.gaps, out.gaps_dropped, std::move(path), cause);
    };
    const auto check = [&](std::string path) {
        auto components = split_package_path(path);
        if (!components)
            return gap(std::move(path), fsr::GapCause::name_too_long);
        PathMount mount = mount_of(in.plan, path);
        if (!mount.unit)
            return gap(std::move(path), mount.cause);
        ProbeResult r;
        if (components->empty()) {
            r.kind = ProbeKind::directory; // "/" itself
        } else {
            r = probe.look(*components);
        }
        if (r.kind == ProbeKind::link && r.first_hop_link && components->size() > 1 &&
            is_alias_name(components->front())) {
            const std::string& first = components->front();
            const auto [alias, unread] = aliases.try_emplace(first, false);
            if (unread) {
                const std::optional<std::string> target = probe.link_text(first);
                alias->second = target && alias_target_accepted(first, *target);
            }
            if (alias->second) { // rewritten: every rule again before any open
                path.insert(0, "/usr");
                components = split_package_path(path);
                if (!components)
                    return gap(std::move(path), fsr::GapCause::name_too_long);
                mount = mount_of(in.plan, path);
                if (!mount.unit)
                    return gap(std::move(path), mount.cause);
                r = probe.look(*components); // a second link on the way is only counted
            }
        }
        ++out.entries[*mount.unit];
        switch (r.kind) {
        case ProbeKind::directory:
            ++out.tally.dirs;
            return;
        case ProbeKind::link:
            ++out.tally.links;
            return;
        case ProbeKind::missing:
            ++out.tally.missing;
            return;
        case ProbeKind::denied:
            return gap(std::move(path), fsr::GapCause::permission_denied);
        case ProbeKind::unreadable:
            return gap(std::move(path), fsr::GapCause::dir_unreadable);
        case ProbeKind::file:
            break;
        }
        MatchInfo m;
        m.path = path;
        m.id = r.id;
        if (r.file.facts.opened) {
            m.size = r.file.facts.size;
            m.mtime = r.file.facts.mtime;
        }
        m.scope = is_user_profile_path(path, in.os) ? Scope::user : Scope::system;
        std::string row = format_match_row(m);
        std::string extents = format_extents_row(m.id, r.file.extents);
        if (row.size() > kMaxMatchRowBytes || extents.size() > kMaxMatchRowBytes)
            return gap(std::move(path), fsr::GapCause::name_too_long);
        budget.add(row.size() + extents.size() + 2, 2);
        out.rows.push_back(std::move(row));
        out.rows.push_back(std::move(extents));
        ++out.tally.found;
    };

    for (std::size_t i = in.request.offset; i < paths.size() && !in.given_up->load(); ++i) {
        if (in.stop && in.stop()) {
            out.cut = fsr::Reason::cancelled;
            break;
        }
        if (out.tally.found >= limits.max_rows || !budget.fits(2 * kMaxMatchRowBytes, 0)) {
            out.cut = fsr::Reason::budget_rows;
            break;
        }
        gov.pace();
        // The first path is always checked, so a paged caller always advances.
        if (i > in.request.offset && (gov.yield_due() || in.now() >= gov.deadline())) {
            out.cut = gov.yield_due() ? fsr::Reason::device_busy : fsr::Reason::budget_time;
            break;
        }
        check(paths[i]);
        ++out.tally.checked;
    }
    out.load = load.report();
    out.load.yielded = out.cut == fsr::Reason::device_busy;
    return out;
}

} // namespace package_detail

/// Runs one package_files call over `p`. Never blocks past the slice time plus grace (plus the load
/// check's measuring window): a worker that does not return is abandoned and recorded.
[[nodiscard]] inline SliceResult run_package_slice(const PackageRequest& req, PackageBoundaries& p) {
    Boundaries& b = p.search;
    SliceResult out;
    out.query = "-"; // no pattern is compiled: the trailer names no query
    fsr::CoverageEnvelope env = seed_envelope(fsr::Cursor{}, VolumePlan{});
    SliceCounters counters;

    // The trailer alone.
    const auto bare = [&out](Status status, std::string reason) {
        out.status = status;
        out.reason = reason;
        out.rows = {format_search_row({.status = status, .reason = std::move(reason)})};
        return out;
    };
    // `rows`, the coverage block, the files row (empty: none), the coverage row, the trailer.
    const auto conclude = [&](Status status, std::string reason, std::vector<std::string> rows = {},
                              std::string files_row = {}, std::size_t links = 0) {
        std::vector<std::string> coverage = fsr::format_coverage_rows(env);
        if (!files_row.empty())
            coverage.insert(coverage.end() - 1, std::move(files_row));
        for (auto& row : coverage)
            rows.push_back(std::move(row));
        rows.push_back(format_search_row({.status = status, .reason = reason, .links_skipped = links}));
        out.status = status;
        out.reason = std::move(reason);
        out.rows = std::move(rows);
        if (status == Status::failed && counters.slices != 0)
            counters.failed = 1;
        counters.gaps = env.gaps.size() + env.gaps_dropped;
        out.counters = counters;
        return out;
    };

    // No leg on this OS: nothing is touched.
    if (!p.make_probe)
        return conclude(Status::failed, fsr::to_token(fsr::Reason::unsupported));
    if (!fsr::valid(b.limits))
        return bare(Status::failed, to_token(Fault::internal_error));

    bool expected = false;
    if (!b.slot.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return bare(Status::busy, to_token(Fault::busy));
    const driver_detail::LowerOnExit slot_guard{b.slot};
    b.state.drop_finished();
    if (b.state.abandoned_full())
        return bare(Status::busy, to_token(Fault::busy));
    counters.slices = 1;

    const auto table = b.read_mounts ? b.read_mounts("/") : std::nullopt;
    // The stop flag is set: the call ends cancelled, whether or not the read also failed.
    if (b.stop_requested && b.stop_requested())
        return conclude(Status::failed, fsr::to_token(fsr::Reason::cancelled));
    if (!table || table->malformed > 0)
        return conclude(Status::failed, fsr::to_token(fsr::Reason::mount_table_unreadable));
    yuzu::shared::OverlayJudgeBudget budget{.stop = b.stop_requested};
    const VolumePlan plan = build_plan(*table, "/", b.os, budget);
    if (!plan.valid) {
        const bool stopped = b.stop_requested && b.stop_requested();
        out.plan_budget_cut = budget.cut && !stopped;
        return conclude(Status::failed,
                        fsr::to_token(stopped ? fsr::Reason::cancelled : fsr::Reason::mount_table_unreadable));
    }

    const DoneFlag done = make_done_flag();
    const auto given_up = std::make_shared<std::atomic<bool>>(false);
    // The worker's own result: read here only after the runner says the worker completed.
    const auto work = std::make_shared<package_detail::Work>();
    package_detail::WorkInput input{.request = req,
                                    .plan = plan,
                                    .read_package = p.read_package,
                                    .make_probe = p.make_probe,
                                    .make_load_reader = b.make_load_reader,
                                    .load_latched = b.state.load_latched(),
                                    .limits = b.limits,
                                    .now = b.now,
                                    .sleep = b.sleep,
                                    .stop = b.stop_requested,
                                    .os = b.os,
                                    .done = done,
                                    .given_up = given_up};
    const std::chrono::milliseconds window =
        b.make_load_reader ? b.limits.load.precheck_window : std::chrono::milliseconds{0};
    const RunOutcome<WorkResult> ran = b.run_bounded(
        b.limits.slice + window + kSliceGrace, [input = std::move(input), work]() {
            WorkResult result;
            try {
                *work = package_detail::run_work(input);
            } catch (...) {
                result.threw = true;
            }
            return result;
        });
    if (ran.status == RunStatus::rejected) {
        counters.rejected = 1;
        return conclude(Status::failed, to_token(Fault::rejected));
    }
    if (ran.status == RunStatus::timed_out) {
        counters.timed_out = 1;
        given_up->store(true);
        b.state.add_abandoned(kPackageWorkerKey, done); // never blocks: the list had room at the start
        return conclude(Status::failed, to_token(Fault::timed_out));
    }
    if (!ran.value || ran.value->threw) {
        counters.failed = 1;
        out.counters = counters;
        return bare(Status::failed, to_token(Fault::internal_error));
    }
    package_detail::Work& w = *work;

    b.state.set_load_latched(w.load.latched);
    out.load = w.load;
    env.load_busy = fsr::load_signals_token(w.load.busy);
    env.load_unchecked = fsr::load_signals_token(w.load.unchecked);
    if (w.load.refused)
        return bare(Status::busy, fsr::to_token(fsr::Reason::device_busy));
    if (!w.invalid.empty())
        return bare(Status::invalid, std::move(w.invalid));
    if (!w.failure.empty())
        return conclude(Status::failed, std::move(w.failure));
    // No database: no volume was checked, so the verdict reads partial.
    if (!w.database_found)
        return conclude(Status::ok, "no_package_database", {}, format_files_row({}, w.listed, w.list, std::nullopt));

    // The mount of "/" always, and every unit a path was checked on.
    const bool cut = w.cut != fsr::Reason::none;
    for (const auto& r : plan.refused)
        if (r.mount_point == "/")
            env.volumes.push_back(driver_detail::refused_row(r));
    for (std::size_t i = 0; i < plan.units.size(); ++i) {
        if (w.entries[i] == 0 && plan.units[i].mount_point != "/")
            continue;
        env.volumes.push_back({.mount_point = plan.units[i].mount_point,
                               .fstype = plan.units[i].fstype,
                               .state = cut ? fsr::VolumeState::partial : fsr::VolumeState::complete,
                               .reason = w.cut,
                               .extents = fsr::Extents::collected,
                               .entries = w.entries[i]});
    }
    env.gaps = std::move(w.gaps);
    env.gaps_dropped = w.gaps_dropped;

    // A cancelled call is not resumed; any other cut names where to resume.
    const bool cancelled = w.cut == fsr::Reason::cancelled;
    std::optional<std::size_t> next;
    if (cut && !cancelled)
        next = req.offset + w.tally.checked;
    env.has_cursor = next.has_value();
    counters.budget_stops = w.cut == fsr::Reason::budget_rows || w.cut == fsr::Reason::budget_time ? 1 : 0;
    return conclude(cancelled ? Status::failed : Status::ok, fsr::to_token(w.cut), std::move(w.rows),
                    format_files_row(w.tally, w.listed, w.list, next), w.tally.links);
}

// ---- the execute body ----

/// One call of a parsed request. Production: run_live_package_slice. A test injects its own.
using PackageSliceFn = std::function<SliceResult(const PackageRequest&)>;

/// The action's whole execute body, with the same statuses and the same single ABI containment as
/// execute_search (file_search_execute.hpp).
inline int execute_package_files(yuzu::CommandContext& ctx, std::string_view package, std::string_view offset,
                                 std::string_view list, const PackageSliceFn& run, const AfterSliceFn& after,
                                 std::string_view provenance_on_throw) {
    try {
        const auto req = parse_package_request(package, offset, list);
        if (!req) {
            const std::string reason = req.error();
            ctx.write_output(format_search_row({.status = Status::invalid, .reason = reason}));
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                  "files:" + reason);
            return 1;
        }
        const SliceResult r = run(*req);
        for (const auto& row : r.rows)
            ctx.write_output(row);
        execute_detail::report_status(ctx, r);
        if (after) {
            try {
                after(r); // telemetry: a throw here must not add a second trailer
            } catch (...) {
            }
        }
        return r.status == Status::invalid ? 1 : 0;
    } catch (...) {
        try {
            ctx.write_output(
                format_search_row({.status = Status::failed, .reason = to_token(Fault::internal_error)}));
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                  std::string{provenance_on_throw});
        } catch (...) {
            return 1;
        }
        return 0;
    }
}

} // namespace yuzu::file_search
