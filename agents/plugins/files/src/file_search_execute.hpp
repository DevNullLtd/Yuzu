/**
 * file_search_execute.hpp -- the whole body of the plugin's execute() and the ABI seam's try/catch, and the entry
 * points the OS-neutral shell (file_search_shell.cpp) exports to the plugin TU. The OS bindings the shell
 * stands on are declared in file_search_os.hpp.
 *
 * It sits between the plugin TU (file_search_plugin.cpp: descriptors, init, shutdown, the heartbeat and log
 * hooks) and the pure driver (file_search_driver.hpp). The slice itself is injected (SliceFn), so a test
 * drives the whole execute path without a filesystem, and the allocation-failure case
 * (tests/unit/test_plugin_abi_oom_containment.cpp) compiles this header as the ABI seam under test.
 *
 * WHAT execute() DOES, in order. An unknown action writes one non-row line and returns 1. A request that
 * does not parse writes the `search|invalid|<token>` trailer alone, reports UNAVAILABLE and returns 1. Every
 * other answer is the slice's rows, written as the driver made them (the pool thread writes all rows), a
 * typed status and 0:
 *   ok      OK, and FULL when this slice ended the search with a complete verdict, else PARTIAL
 *   busy    UNAVAILABLE, provenance files:busy or files:device_busy
 *   invalid UNAVAILABLE, provenance files:<reason>  (returns 1)
 *   failed  UNAVAILABLE, provenance files:<reason>
 * The status is a coarse summary for the host; the trailer and the coverage row are the answer.
 *
 * NO EXCEPTION CROSSES THE ABI. A throw in the body (parse, slice, row writes) becomes one
 * `search|failed|internal_error` trailer and UNAVAILABLE; if even that cannot be built (the allocator is
 * failing) the call returns 1 rather than unwind through the SDK's extern "C" export. A first step that
 * rides an approval binding and throws is answered before it reaches this catch, by run_search_call
 * (file_search_start.hpp), as failed/internal_error with its start token; when even that cannot be built
 * this catch answers as for any throw. The after hook is
 * contained separately, where it is called: it runs once the answer is written, so what it throws is dropped
 * and nothing is written for it. A slice's answer ends in exactly ONE `search` row, and telemetry never
 * rewrites it.
 */
#pragma once

#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp>
#include <wire_utf8.hpp>

#include "file_search_driver.hpp"
#include "file_search_os.hpp"
#include "file_search_request.hpp"

#if !defined(_WIN32)
#include <fs_walk_posix.hpp> // fsw::AroundLookup

#include <sys/stat.h>
#endif

#include <algorithm>
#include <chrono>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::file_search {

inline constexpr std::string_view kSearchAction = "search";
inline constexpr std::string_view kFindByHashAction = "find_by_hash";
inline constexpr std::string_view kSearchDirAction = "search_dir";

/// The name rule of the OS the plugin runs on. A function, not a value: building it allocates, so it is
/// called inside the seam's try block.
using SemanticsFn = std::function<fsr::NameSemantics()>;

/// One slice of a parsed request. Production: run_live_slice. A test injects its own.
using SliceFn = std::function<SliceResult(const Request&)>;

/// Called once with a finished slice's result, after its rows and typed status were written: the plugin TU's
/// heartbeat and log. Optional. It may throw: the call site below contains it and writes nothing for it.
using AfterSliceFn = std::function<void(const SliceResult&)>;

namespace execute_detail {

/// `partial_is_constrained`: the action's definition opts in to partialWhenConstrained (search_dir), so an answer
/// that did not search everything says CONSTRAINED, and a result set does not read it as "not there".
inline void report_status(yuzu::CommandContext& ctx, const SliceResult& r, bool partial_is_constrained = false) {
    if (r.status == Status::ok) {
        const bool complete = r.cursor.empty() && std::ranges::any_of(r.rows, [](const std::string& row) {
            return row.starts_with("coverage|complete|");
        });
        ctx.set_result_status(!complete && partial_is_constrained ? YUZU_RESULT_STATUS_CONSTRAINED
                                                                  : YUZU_RESULT_STATUS_OK,
                              complete ? YUZU_RESULT_COMPLETENESS_FULL : YUZU_RESULT_COMPLETENESS_PARTIAL);
        return;
    }
    ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                          "files:" + r.reason);
}

} // namespace execute_detail

/// Dispatch, validation and the single ABI containment. `semantics` yields the name rule of this OS (the
/// pattern is compiled with it); `provenance_on_throw` is the typed status provenance when the body throws;
/// `normalise` is the OS's root normaliser (the POSIX rule by default). `version` and `product` are the filter
/// parameters ("" is none) and `product_supported` says whether this OS can answer a product filter.
/// `approval_binding` is the server's reserved parameter of a first step it dispatched under an approval ("" is
/// none); it is set on the parsed request for run_search_call. `sha256` is read for find_by_hash alone, which
/// does not run without one. `walk` holds the regex, max_depth and base_dir parameters. search_dir is the same
/// search with `kinds` defaulting to directories.
inline int execute_search(yuzu::CommandContext& ctx, std::string_view action, std::string_view root,
                          std::string_view pattern, std::string_view kinds, std::string_view cursor,
                          const SemanticsFn& semantics, const SliceFn& run, const AfterSliceFn& after,
                          std::string_view provenance_on_throw, RootNormaliser normalise = &normalise_root,
                          std::string_view version = {}, std::string_view product = {},
                          bool product_supported = false, std::string_view approval_binding = {},
                          std::string_view sha256 = {}, const WalkOptions& walk = {}) {
    try {
        const bool by_hash = action == kFindByHashAction;
        const bool by_dir = action == kSearchDirAction;
        if (action != kSearchAction && !by_hash && !by_dir) {
            std::string a{action};
            yuzu::shared::scrub_wire_bytes(a);
            ctx.write_output("unknown action: " + yuzu::util::safe_output_field(a));
            return 1;
        }
        if (by_dir && kinds.empty())
            kinds = "directories";
        auto req = parse_request(root, pattern, kinds, cursor, semantics(), normalise, version, product,
                                 product_supported,
                                 by_hash ? std::optional<std::string_view>{sha256} : std::nullopt, walk);
        if (!req) {
            const std::string reason = to_token(req.error());
            ctx.write_output(format_search_row({.status = Status::invalid, .reason = reason}));
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                  "files:" + reason);
            return 1;
        }
        req->approval_binding = std::string(approval_binding); // the server's value, never the cursor's
        const SliceResult r = run(*req);
        for (const auto& row : r.rows)
            ctx.write_output(row);
        execute_detail::report_status(ctx, r, by_dir);
        if (after) {
            try {
                after(r); // telemetry: a throw here must not add a second trailer to an answer already written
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

// ---- the OS-neutral shell (file_search_shell.cpp) ----

/// One slice over the live filesystem: the mount table, a leg per unit and the profile roots (each made on
/// the slice's worker), a worker thread per slice, all bound through file_search_os.hpp. `make_reserved` makes
/// the reserved check of a slice that takes digests (files_actions.hpp make_reserved_check). Never throws except
/// for an allocation failure, which the execute seam contains.
[[nodiscard]] SliceResult run_live_slice(const Request& req, ReservedCheck (*make_reserved)());

struct PackageRequest; // file_search_package.hpp

/// One package_files call over the live databases and filesystem, behind the SAME slot, in-memory state,
/// worker runner, load reader, clock and stop flag as run_live_slice. Never throws except for an
/// allocation failure, which the execute seam contains.
[[nodiscard]] SliceResult run_live_package_slice(const PackageRequest& req);

/// The load reader of one slice: agent core's device load reading over its own rate baseline, which lives as
/// long as the reader; each reading is one bounded agent-core call. The live slice makes one on its worker.
/// Exported so its test makes the one the plugin runs.
[[nodiscard]] fsr::LoadReader make_live_load_reader();

/// Runs `work` on a fresh worker thread for at most `timeout`, inside the OS's worker environment
/// (os_in_worker_environment). The driver's BoundedRunner in production. Exported so the shell tests run the
/// environment the plugin runs.
[[nodiscard]] RunOutcome<WorkResult> run_on_worker(std::chrono::milliseconds timeout,
                                                   std::function<WorkResult()> work);

/// Draws the process's cursor key (os_draw_cursor_key) if it has not been drawn; false if it cannot be, and
/// then no search runs. The first draw is final either way: a failure is remembered and never retried, and a
/// success is never drawn again, so a re-init keeps the cursors it issued valid for as long as the process
/// lives.
[[nodiscard]] bool init_cursor_key() noexcept;

/// Asks a slice that is running to end at the next entry (the stop flag the worker polls). Idempotent.
void request_stop() noexcept;

/// Clears the stop flag: a plugin that is initialised again after a shutdown (the module stays mapped, so
/// its statics outlive the unload) must not start cancelled.
void clear_stop() noexcept;

#if !defined(_WIN32)

// ---- the POSIX shell (file_search_posix.cpp) ----

/// The hook the search leg wraps around every lookup that may need a capability. Linux: raises
/// CAP_DAC_READ_SEARCH on the calling thread for the lookup and drops it after; macOS: empty. Exported so
/// the shell test runs the hook the plugin runs.
[[nodiscard]] fsw::AroundLookup around_lookup_hook();

/// Test seam: while true, every worker reads its environment as one that did not take, so run_on_worker answers
/// a throw and the work does not run.
void set_worker_environment_failure_for_test(bool fail);

/// fstat(2) as the package probe reads the identity of a file or directory it opened: 0, or -1.
using DescriptorStat = std::function<int(int fd, struct stat& st)>;

/// The POSIX package_files probe of one slice; an empty `descriptor_stat` is fstat(2). The plugin's factory
/// (os_make_package_probe, Linux) makes one with none; the shell tests give one that fails.
[[nodiscard]] PackageProbe make_posix_package_probe(DescriptorStat descriptor_stat = {});

#if defined(__APPLE__)
/// The canonical form macOS names are compared in: ASCII folded inline; any other well-formed UTF-8
/// normalised to NFC and case folded; invalid UTF-8 left as the bytes it is.
[[nodiscard]] std::string macos_canonical_name(std::string_view name);
#endif

#endif // !_WIN32

} // namespace yuzu::file_search
