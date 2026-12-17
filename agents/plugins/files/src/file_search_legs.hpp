/**
 * file_search_legs.hpp -- the seam between the pure slice driver (file_search_driver.hpp) and the OS
 * shells (file_search_posix.cpp, file_search_win.cpp, bound through file_search_os.hpp). Everything the
 * driver needs from the world is one of these callables, so the driver is proven over fakes and never runs
 * a real process, file, thread or clock in a unit test.
 *
 *   MountReader    the mount table at or under a root and the mounts that contain it.
 *   LegFactory     one filesystem leg per searched unit (the POSIX shell builds the search leg of
 *                  fs_walk_posix.hpp with that unit's walk root and prune set; the Windows shell builds
 *                  its handle-relative leg). CALLED ON THE SLICE'S WORKER, inside the bound: no leg code
 *                  runs before the cursor is authenticated, the slot is taken and the worker is running,
 *                  and a factory that blocks is a timed-out slice (the slot released, the worker recorded
 *                  abandoned), never a held slot.
 *   BoundedRunner  runs the slice's work on a worker thread and waits for it for a bounded time; on a
 *                  timeout the worker is left running and ABANDONED. The production binding is
 *                  shared::bounded_call_ex (bounded_wait.hpp).
 *   read_file_extents  the extents of one open regular file, bound by the extents shell of the OS the
 *                  plugin is built for (file_search_extents_linux.cpp, file_search_extents_macos.cpp).
 *   UnitLeg::version  the version and product a matched file's own header declares, asked only when the search
 *                  carries a version or product filter. The leg reaches it through the one bounded agent-core read
 *                  (yuzu::agent::read_binary_version, called once in each OS shell); the driver never reads a byte.
 *   UnitLeg::digest   the SHA-256 of a matched file, asked only when the search carries a digest: the reserved
 *                  refusal first, then agent core's bounded chunk read (yuzu::agent::read_file_content_chunk,
 *                  called once in each OS shell). No content leaves the leg.
 *   UnitLeg::reserved_entry  whether the reserved check refuses a name match, asked only when the search hides
 *                  reserved names (search_dir), before anything else is asked about the entry.
 *
 * WORKER LIFETIME. The callable handed to the runner outlives the call that made it when it times out, so
 * it owns every byte it touches (values and shared_ptrs, never a reference to the caller's state) and
 * writes nothing but its own result and its own done flag.
 */
#pragma once

#include <binary_version.hpp>
#include <file_content_stream.hpp>
#include <file_search_extents.hpp>
#include <fs_walk.hpp>
#include <network_fstype.hpp>

#include "file_search_volumes.hpp"

#include <chrono>
#include <functional>
#include <optional>
#include <string>

#if !defined(_WIN32)
struct stat;
#endif

namespace yuzu::file_search {

namespace fsw = yuzu::shared::fs_walk;

/// What a matched file turned out to be when opened for its facts, and its extents when the shell read
/// them. `facts.opened` false: size and time read '-'. `extents` is whatever the LEG says, always: the leg
/// sets `failed` itself when it never reached the extent reader, `unsupported` with a note when it knows
/// why none can be had; the driver never rewrites it.
struct FileFacts {
    fsw::MatchFacts facts;
    FileExtents extents;
};

/// What the header read of a matched file answered. `completed` false: the bounded read did not return an
/// answer (it timed out, was refused, or found another read in flight or abandoned), so the file is neither
/// reported nor ruled out; it is never read as a file that declares nothing. Meaningful only when `completed`.
struct VersionFacts {
    bool completed{false};
    yuzu::shared::binary_version::BinaryVersionFacts facts;
};

/// Whether a path is the agent's own secret, which nothing reads. One per slice, so it keeps its own cache; it
/// refuses whatever it cannot decide. The path is the one the leg would open.
using ReservedCheck = std::function<bool(const std::string& path)>;

/// What hashing a matched file came to. `reserved`: the agent's own secret, refused before any read.
struct DigestFacts {
    bool reserved{false};
    yuzu::shared::fs_read::DigestResult digest;
};

/// The most of one file a search hashes (inclusive) and the longest it reads one.
inline constexpr std::uint64_t kSearchDigestMaxBytes = std::uint64_t{4} << 30;
inline constexpr std::chrono::seconds kSearchDigestLimit{120};

/// One unit's filesystem: the walk's listing seam, the per-match facts, the version read, the digest, the reserved
/// check of a match and the root check. All are required: the driver calls them without a null check (`version` only
/// when the search carries a version or product filter, `digest` only when it carries a digest, `reserved_entry` only
/// when it hides reserved names). `facts`, `version` and `digest`
/// receive the LISTED entry, so a leg sees its own `leg_hint` and decides from the listing before it opens
/// anything; `version` and `digest` also get the identity the listing gave the file, and `digest` ends its read
/// between chunks when `stop` says so.
struct UnitLeg {
    fsw::FsOps ops;
    std::function<FileFacts(const std::string& dir, const fsw::DirEntry& entry)> facts;
    std::function<VersionFacts(const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id)> version;
    std::function<DigestFacts(const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id,
                              const ReservedCheck& reserved, const std::function<bool()>& stop)>
        digest;
    std::function<bool(const std::string& dir, const fsw::DirEntry& entry, const ReservedCheck& reserved)>
        reserved_entry;
    std::function<fsw::RootState(const std::string& path)> root_state;
};

/// The mount table at or under `root` plus the mounts that contain it (a later entry for a mount point
/// covers an earlier one), or nullopt when it cannot be had in full.
using MountReader = std::function<std::optional<yuzu::shared::MountTable>(const std::string& root)>;

using LegFactory = std::function<UnitLeg(const Unit&)>;

enum class RunStatus { completed, timed_out, rejected };

/// `value` is set exactly when `status` is completed.
template <typename Result>
struct RunOutcome {
    RunStatus status{RunStatus::rejected};
    std::optional<Result> value;
};

template <typename Result>
using BoundedRunner = std::function<RunOutcome<Result>(std::chrono::milliseconds timeout, std::function<Result()> work)>;

#if !defined(_WIN32)
/// The extents of the open regular file `fd` (`st` is its fstat). Reads no byte of the file, makes no call
/// that writes; a failure of the system call is the state of the answer, never a throw. Defined by the
/// extents shell of the OS the plugin is built for.
[[nodiscard]] FileExtents read_file_extents(int fd, const struct stat& st);
#endif

} // namespace yuzu::file_search
