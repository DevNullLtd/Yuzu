#pragma once

/**
 * binary_version_read.hpp -- bounded read of the version and product an executable's own header declares,
 * for the file_search plugin's `version` and `product` filters.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * Opening and reading a file has no deadline of its own (a dead network home or a stalled disk wedges it).
 * Bounding the wait needs a detached worker, and a detached worker whose code lives in a plugin the agent can
 * unload is killed under it (bounded_single_flight.hpp). The worker owns every descriptor and handle (ADR-3008
 * D3): it RE-OPENS the file itself, the way the search leg reached it and never by a looser route, reads a
 * bounded header through the PE, ELF and Mach-O readers (agents/shared/binary_version.hpp) and returns copied
 * values. The plugin calls the exported functions only.
 *
 * ONE READ, ONE THREAD, ONE IN FLIGHT. A second caller waits for a healthy read inside its own deadline; after
 * a deadline hit it is answered Abandoned until the blocked worker returns. Every field of the result is
 * meaningful only when status == Completed. A read that did not complete, or whose outcome is not ok or
 * not_binary, is never a file that declares nothing.
 *
 * THE WORKER'S THREAD ENVIRONMENT. The worker is a NEW thread and has none of the search worker's per-thread
 * state, so it sets its own for the life of the read. Linux: the idle I/O class, and CAP_DAC_READ_SEARCH
 * dropped from the effective set at the start (a thread inherits its creator's sets) and raised around the
 * opens ONLY, so no byte is read or parsed with it. The reader writes that one bit only: any other capability
 * the thread inherits (on the packaged unit CAP_SYS_PTRACE, ADR-3009) is left as it is, so that capability
 * stays effective while the header is read and parsed (the capability scope is hygiene, not a boundary).
 * macOS: dataless materialisation off and the throttled disk class. Windows: hard-error dialogs off and the
 * exposed cloud-files view (without which the worker's handles hide the recall and offline bits it must refuse
 * on). Unlike the search worker, the Windows worker does NOT enter background mode: its reads must finish
 * inside kBinaryVersionDeadline. Measured on one Windows 11 host under a deliberately saturating disk load:
 * with background mode, cold reads stalled in steps near 500, 1000 and 1500 ms, 6 of 1,678 hit the 2 s
 * deadline and 1,463 were then answered without a read; without it, 0 timed out and the slowest cold read
 * was 473 ms.
 *
 * THE OPEN. POSIX: from "/", one no-follow directory open per component, then the leaf, O_NONBLOCK, regular
 * files only. Windows: the volume root, then each directory parent-handle-relative with the populated-cloud
 * policy and no recall or offline bit; the leaf is first opened with NO data right (open_file_attributes_at) and
 * judged from that handle (a reparse point, a recall or offline attribute and an unexpected identity are refused
 * before any data-right open exists); only then the one data open (open_file_read_at), whose handle must show
 * the same identity and clean attributes before its first read. A directory leaf answers `denied` on Windows,
 * not `not_regular`: that first open asks for a non-directory, and Windows reports the refusal as access
 * denied. Either outcome is the same `version_unreadable` gap.
 *
 * THE TORN-READ CHECK (#8264). A file can be rewritten in place while it is read, and its size and time do
 * not always show it. After the parse every range it read is read a second time and compared byte for byte (a
 * difference is `changed`, a second read that fails is `unreadable`), then the size and time are read again
 * (a difference is `changed`). Limit: two identical reads show the bytes stood together at one instant; a
 * file caught half-way through an in-place rewrite is reported as it stood, and the next search corrects it.
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <binary_version.hpp> // agents/shared: the facts and their outcome tokens
#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// What to read. POSIX uses `path`; Windows uses `volume_root`, `components` and `leaf`, so the plugin builds no
/// native path and hands no label to the OS. A request that does not meet its rules answers `absent` with no
/// system call: POSIX, an absolute path with no NUL and no empty, `.` or `..` component, at most 128
/// components; Windows, a root that is exactly a drive root (`C:\`) or a Volume GUID root
/// (`\\?\Volume{guid}\`), at most 127 `components` plus the leaf (128 names in all, as on POSIX), and every name
/// a single plain component.
struct BinaryVersionRequest {
    std::string path;
    std::string volume_root;
    std::vector<std::string> components; ///< the directories below the root, in order
    std::string leaf;
    /// The identity the search listing gave this file (device and file id); 0 is unknown and is not compared. A
    /// different object is `changed` with no read. Windows compares the file id only: the volume is the one the
    /// root names, and every hop is checked against it.
    std::uint64_t expected_dev{0};
    std::uint64_t expected_id{0};
};

struct BinaryVersionRead {
    BoundedStatus status = BoundedStatus::Rejected;
    yuzu::shared::binary_version::BinaryVersionFacts facts;
};

/// The whole read, the wait for a read already in flight included.
inline constexpr std::chrono::milliseconds kBinaryVersionDeadline{2000};

/// Reads the version and product `request` names, inside `deadline`. Out-of-line (agent-core only).
YUZU_EXPORT BinaryVersionRead read_binary_version(const BinaryVersionRequest& request,
                                                  std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reader (it replaces the whole open and parse, the
/// thread environment included, and gets a copy of the request). The reader must own everything it touches. No
/// default arguments (see keychain_read.hpp).
YUZU_EXPORT BinaryVersionRead read_binary_version_for_test(
    const BinaryVersionRequest& request, std::chrono::milliseconds deadline,
    const std::function<yuzu::shared::binary_version::BinaryVersionFacts(const BinaryVersionRequest&)>& reader);

} // namespace yuzu::agent
