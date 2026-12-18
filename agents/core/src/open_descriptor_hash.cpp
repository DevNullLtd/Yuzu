/**
 * open_descriptor_hash.cpp -- hash_open_descriptor() (yuzu/agent/open_descriptor_hash.hpp): the bounded shell,
 * with its own single-flight slot, around the hash of the file behind one descriptor of another process. The
 * worker runs entirely on the agent-core thread: it owns copies of the request and every descriptor or handle it
 * opens, and returns copied values only.
 */

#include <yuzu/agent/open_descriptor_hash.hpp>

#include "open_descriptor_hash_seam.hpp"
#include "win_bounded_run.hpp"

#include <image_hash_cache.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

namespace yuzu::agent {

namespace {

namespace sh = yuzu::shared;

// Process-wide: one hash in flight.
SingleFlightSlot& g_descriptor_hash_slot = win::detail::new_slot();

/// The digests of ONE action: the cache of agents/shared/image_hash_cache.hpp, keyed on the identity of the file
/// the data open returned, and the action token that owns it. Another token empties it before it is asked, and a
/// request with token 0 neither reads nor writes it. Core-owned, never destroyed (an abandoned worker can outlive
/// every static), and reached only from a worker; its own mutex covers workers of separate slots in a test.
class ActionCache {
public:
    void adopt(std::uint64_t token) {
        const std::lock_guard lock{mu_};
        if (token == 0 || token == token_)
            return;
        cache_.clear();
        token_ = token;
    }
    [[nodiscard]] std::optional<std::string> lookup(std::uint64_t token, const std::string& key) const {
        const std::lock_guard lock{mu_};
        return token != 0 && token == token_ ? cache_.get(key) : std::nullopt;
    }
    void remember(std::uint64_t token, const std::string& key, const std::string& hex) {
        const std::lock_guard lock{mu_};
        if (token != 0 && token == token_)
            cache_.put(key, hex);
    }

private:
    mutable std::mutex mu_;
    std::uint64_t token_ = 0;
    sh::ImageHashCache cache_;
};

ActionCache& g_action_cache = *new ActionCache;

/// The flow of one request over a source, on the worker: the OS legs bind a source and call this. The cache is
/// asked inside the flow, after the data open and its checks and before the first read.
[[nodiscard]] DescriptorHashRead run_pinned(const sh::DescriptorHashSource& source, const DescriptorHashRequest& request,
                                            std::chrono::steady_clock::time_point stop_at) {
    g_action_cache.adopt(request.action_token);
    const std::uint64_t token = request.action_token;
    const sh::DescriptorHashCache cache{
        .lookup = [token](const sh::PosixFileFacts& data) {
            return g_action_cache.lookup(token, sh::descriptor_identity_key(data));
        },
        .remember = [token](const sh::PosixFileFacts& data, const std::string& hex) {
            g_action_cache.remember(token, sh::descriptor_identity_key(data), hex);
        }};
    const sh::StableHash hashed =
        sh::hash_pinned_descriptor(source, request.start_token, request.descriptor, request.expected_object_id,
                                   request.max_bytes, stop_at, token != 0 ? &cache : nullptr);
    DescriptorHashRead out;
    out.outcome = hashed.outcome;
    out.error = hashed.err;
    out.hex = hashed.hex;
    out.bytes = hashed.bytes;
    out.identity = sh::file_stamp_of(hashed.facts);
    out.from_cache = hashed.from_cache;
    return out;
}

/// The worker's body on this OS, until `stop_at`: the one place an OS leg binds. A platform with no leg answers
/// `unsupported`, a refusal with its own cause, never an empty success.
[[nodiscard]] DescriptorHashRead hash_descriptor_os([[maybe_unused]] const DescriptorHashRequest& request,
                                                    [[maybe_unused]] std::chrono::steady_clock::time_point stop_at) {
    DescriptorHashRead out;
    out.outcome = sh::DescriptorHashOutcome::unsupported;
    return out;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text. The worker owns the
// request and the body; nothing of the caller's frame is touched after the call returns.
DescriptorHashRead run(SingleFlightSlot& slot, std::chrono::steady_clock::time_point started,
                       std::chrono::milliseconds deadline, DescriptorHashRequest request, DescriptorHashBody body) {
    // At most the longest deadline: the sum below cannot overflow the clock, whatever the caller passed.
    deadline = std::clamp(deadline, std::chrono::milliseconds{0}, kDescriptorHashDeadlineCeiling);
    request.max_bytes = (std::min)(request.max_bytes, kDescriptorHashByteCeiling);
    const auto stop_at = started + deadline;
    return win::detail::run_bounded_read<DescriptorHashRead>(
        slot, deadline, "descriptor_hash",
        [request, stop_at, owned = std::move(body)] { return owned(request, stop_at); });
}

} // namespace

DescriptorHashRead hash_open_descriptor(const DescriptorHashRequest& request, std::chrono::milliseconds deadline) {
    // Read here, before the driver and its slot wait, so the deadline counts that wait.
    const auto started = std::chrono::steady_clock::now();
    return run(g_descriptor_hash_slot, started, deadline, request, hash_descriptor_os);
}

DescriptorHashRead hash_open_descriptor_for_test(SingleFlightSlot& slot, const DescriptorHashBody& body,
                                                 const DescriptorHashRequest& request,
                                                 std::chrono::milliseconds deadline) {
    return run(slot, std::chrono::steady_clock::now(), deadline, request, body);
}

DescriptorHashRead hash_pinned_source_for_test(SingleFlightSlot& slot, const sh::DescriptorHashSource& source,
                                               const DescriptorHashRequest& request,
                                               std::chrono::milliseconds deadline) {
    return run(slot, std::chrono::steady_clock::now(), deadline, request,
               [source](const DescriptorHashRequest& asked, std::chrono::steady_clock::time_point stop_at) {
                   return run_pinned(source, asked, stop_at);
               });
}

} // namespace yuzu::agent
