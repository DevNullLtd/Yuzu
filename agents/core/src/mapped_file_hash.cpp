/**
 * mapped_file_hash.cpp -- hash_mapped_file() (yuzu/agent/mapped_file_read.hpp): the digest of the
 * file a mapped row names, only while the path still names the listed file. It runs on the descriptor
 * hash's slot, with that call's byte and deadline clamps and its one-action digest cache.
 */

#include <yuzu/agent/mapped_file_read.hpp>

#include "mapped_file_read_seam.hpp"
#include "open_descriptor_hash_internal.hpp"

#include <chrono>
#include <string>

#if defined(__linux__) || defined(__APPLE__)
#include <fs_walk_posix.hpp>
#if defined(__APPLE__)
#include <macos_dataless_off.hpp>
#endif

#include <cstddef>
#include <optional>
#include <span>
#include <utility>
#endif

namespace yuzu::agent {

namespace {

namespace sh = yuzu::shared;

/// What the descriptor hash's driver needs of a request: its byte limit and its action.
[[nodiscard]] DescriptorHashRequest driver_request(const MappedFileHashRequest& request) {
    DescriptorHashRequest out;
    out.max_bytes = request.max_bytes;
    out.action_token = request.action_token;
    return out;
}

[[nodiscard]] DescriptorHashRead answer(sh::DescriptorHashOutcome outcome, int error = 0) {
    DescriptorHashRead out;
    out.outcome = outcome;
    out.error = error;
    return out;
}

#if defined(__linux__) || defined(__APPLE__)

/// The hash on the worker: the listed path through the checked opener (no link followed at any
/// component, the filesystem of the opened file judged, never waited on), then the shared flow. On
/// macOS dataless materialisation is off for the open and every read.
[[nodiscard]] DescriptorHashRead hash_mapped_os(const MappedFileHashRequest& request,
                                                std::uint64_t max_bytes,
                                                std::chrono::steady_clock::time_point stop_at) {
    bool named_fork = false;
#if defined(__APPLE__)
    const sh::DatalessMaterializationOff dataless;
    if (!dataless.engaged())
        return answer(sh::DescriptorHashOutcome::failed);
    named_fork = sh::names_named_fork(request.path);
#endif
    std::optional<sh::FileOpen> opened; // holds the one descriptor until the flow returns
    const sh::ListedFileSource source{
        .open =
            [&] {
                sh::DescriptorHashSource::Data out;
                auto file = sh::fs_walk::PosixFs{}.open_checked_detail(request.path);
                if (!file) {
                    out.err = file.error().err;
                    out.refused = sh::checked_open_outcome(file.error().status);
                    return out;
                }
                opened = std::move(*file);
                out.facts = sh::posix_file_facts(opened->file.fd());
                out.err = out.facts.err;
                return out;
            },
        .fs_trusted = [&] { return sh::posix_fs_trusted(opened->file.fd()); },
        .wall_seconds = [] { return sh::wall_clock_seconds(); },
        .read = [&](std::span<unsigned char> buf) -> std::ptrdiff_t {
            return static_cast<std::ptrdiff_t>(
                sh::posix_read_retrying(opened->file.fd(), buf.data(), buf.size()));
        },
        .restat = [&] { return sh::posix_file_facts(opened->file.fd()); }};
    const sh::DescriptorHashCache cache = detail::action_cache_hooks(request.action_token);
    const sh::StableHash hashed = sh::hash_listed_file(
        source, request.expected_object_id, request.expected_object_dev, named_fork, max_bytes,
        stop_at, request.action_token != 0 ? &cache : nullptr);
    DescriptorHashRead out = answer(hashed.outcome, hashed.err);
    out.hex = hashed.hex;
    out.bytes = hashed.bytes;
    out.identity = sh::file_stamp_of(hashed.facts);
    out.from_cache = hashed.from_cache;
    return out;
}

#else

[[nodiscard]] DescriptorHashRead hash_mapped_os(const MappedFileHashRequest&, std::uint64_t,
                                                std::chrono::steady_clock::time_point) {
    return answer(sh::DescriptorHashOutcome::unsupported);
}

#endif

} // namespace

DescriptorHashRead hash_mapped_file(const MappedFileHashRequest& request,
                                    std::chrono::milliseconds deadline) {
    // Read here, before the driver and its slot wait, so the deadline counts that wait.
    const auto started = std::chrono::steady_clock::now();
    return detail::run_on_descriptor_hash_slot(
        started, deadline, driver_request(request),
        [request](const DescriptorHashRequest& clamped,
                  std::chrono::steady_clock::time_point stop_at) {
            return hash_mapped_os(request, clamped.max_bytes, stop_at);
        });
}

DescriptorHashRead hash_mapped_file_for_test(SingleFlightSlot& slot, const DescriptorHashBody& body,
                                             const MappedFileHashRequest& request,
                                             std::chrono::milliseconds deadline) {
    return hash_open_descriptor_for_test(slot, body, driver_request(request), deadline);
}

} // namespace yuzu::agent
