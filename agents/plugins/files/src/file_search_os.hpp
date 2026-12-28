/**
 * file_search_os.hpp -- the bindings each OS shell defines exactly once per build, and the neutral shell
 * (file_search_shell.cpp) stands on. file_search_posix.cpp defines them on Linux and macOS and
 * file_search_win.cpp on Windows; every TU of the plugin compiles on every OS and each of those two is
 * self-gated, so exactly one definition of each name exists in a build (the read_file_extents precedent,
 * file_search_legs.hpp). The slot, the stop flag, the search state, the cursor-key holder and the worker
 * runner are NOT here: they live once, in the neutral shell.
 *
 *   kOs                    the platform tag: the name rule, user-directory rule and mount rules of a plan.
 *   kExceptionProvenance   the typed status provenance when the execute body throws: a literal per OS, so
 *                          the catch-all answers without allocating outside its own guarded calls.
 *   os_read_mounts         the mount table at or under a root and the mounts that contain it.
 *   os_make_leg            one filesystem leg for a unit. Called on the slice's worker.
 *   os_ntfs_ops            the NTFS file-record reads bound to a unit's volume, called on the slice's worker for
 *                          a unit whose source is the file records. Empty off Windows, where no unit is one.
 *   os_draw_cursor_key     fills the 32-byte cursor key from the system's random source; false if it cannot.
 *   os_in_worker_environment  runs `body` inside the worker thread's environment (priority class, error mode,
 *                          dataless, cloud-files view or capability scope); the environment lasts exactly as
 *                          long as `body`.
 *   os_name_semantics      the OS's name rule.
 *   os_normalise_root      the OS's root normaliser (the request parser's RootNormaliser).
 *   os_product_filter_supported  whether this OS's shell can answer a `product` filter (the product name only
 *                          a PE declares: Windows).
 *   os_user_roots          profile directories of the unit's volume that the built-in `/home`-style rule does
 *                          not reach, as labels in the unit's own namespace. Called on the slice's worker; a
 *                          failure returns none.
 *   os_make_package_probe  the probe factory of the package_files action: Linux only, empty elsewhere. The
 *                          factory is called on the slice's worker.
 */
#pragma once

#include "file_search_legs.hpp"
#include "file_search_ntfs_source.hpp"
#include "file_search_request.hpp"
#include "file_search_rows.hpp"
#include "file_search_volumes.hpp"

#include <file_search_query.hpp>
#include <network_fstype.hpp>

#include <yuzu/agent/binary_version_read.hpp>

#include <chrono>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::file_search {

// ---- the probe of one package path (the package_files action, file_search_package.hpp) ----

/// What a path turned out to be, reached from "/" hop by hop with no link followed. `link`: a component is
/// a link, nothing past it was opened. `unreadable` covers every failure but a refusal, and anything that
/// is neither a regular file, a directory nor a link.
enum class ProbeKind { file, directory, link, missing, denied, unreadable };

struct ProbeResult {
    ProbeKind kind{ProbeKind::unreadable};
    bool first_hop_link{false}; // the link is the FIRST component and the path goes on beneath it
    FileFacts file;             // `file` only: size, time and extents, from the opened descriptor
    fsr::FileIdentity id{};     // `file` only
};

/// One slice's probe. It is made, used and destroyed on the slice's worker and owns every descriptor.
struct PackageProbe {
    /// The path of these components below "/"; every one is a valid component and there is at least one.
    std::function<ProbeResult(const std::vector<std::string>& components)> look;
    /// The target text of the link `name` at "/", never followed; nullopt when it cannot be had in full.
    /// Only the merged-usr alias names are read.
    std::function<std::optional<std::string>(const std::string& name)> link_text;
};

/// Empty: this OS has no package_files leg.
using PackageProbeFactory = std::function<PackageProbe()>;

/// What a leg answers for the bounded header read it made through agent core: `completed` only when the call
/// returned an answer (not on a timeout, a refused worker, or a read in flight or abandoned). Shared by both
/// OS shells, each of which makes exactly one such call.
[[nodiscard]] inline VersionFacts version_facts_of(yuzu::agent::BinaryVersionRead read) {
    return {read.status == yuzu::agent::BoundedStatus::Completed, std::move(read.facts)};
}

/// The one digest rule both OS shells apply: the reserved refusal first (an unset check refuses), then the
/// SHA-256 of the whole file through `chunk`, one bounded call per piece, held to the listed identity, within
/// kSearchDigestMaxBytes and kSearchDigestLimit. `path` is the path `chunk` opens.
[[nodiscard]] inline DigestFacts search_digest(const std::string& path, fsr::FileIdentity listed,
                                               const ReservedCheck& reserved, const std::function<bool()>& stop,
                                               const yuzu::shared::fs_read::ContentChunkFn& chunk) {
    if (!reserved || reserved(path))
        return {.reserved = true, .digest = {}};
    const auto now = [] { return std::chrono::steady_clock::now(); };
    const yuzu::shared::fs_read::StreamLimits limits{.max_bytes = kSearchDigestMaxBytes,
                                                     .deadline = now() + kSearchDigestLimit,
                                                     .listed_dev = listed.dev,
                                                     .listed_id = listed.file_id};
    return {.reserved = false, .digest = yuzu::shared::fs_read::digest_content(chunk, limits, now, stop)};
}

extern const Os kOs;
extern const std::string_view kExceptionProvenance;

/// `stop` is the agent-stop predicate (the one Boundaries::stop_requested carries); a reader that spends a budget
/// polls it between its steps. `depth_limited` says the request bounds the walk's depth; only the Windows source
/// rule reads it.
[[nodiscard]] std::optional<yuzu::shared::MountTable> os_read_mounts(const std::string& root,
                                                                     const std::function<bool()>& stop,
                                                                     bool depth_limited);
[[nodiscard]] UnitLeg os_make_leg(const Unit& unit);
[[nodiscard]] NtfsOps os_ntfs_ops(const Unit& unit);
[[nodiscard]] bool os_draw_cursor_key(CursorKey& key) noexcept;
void os_in_worker_environment(const std::function<void()>& body);
[[nodiscard]] fsr::NameSemantics os_name_semantics();
[[nodiscard]] std::expected<std::string, RequestError> os_normalise_root(std::string_view raw);
[[nodiscard]] std::vector<std::string> os_user_roots(const Unit& unit);
[[nodiscard]] PackageProbeFactory os_make_package_probe();
[[nodiscard]] bool os_product_filter_supported() noexcept;

} // namespace yuzu::file_search
