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
#include <span>
#include <string>
#include <utility>

#if defined(__linux__)
#include <yuzu/agent/scoped_fd.hpp>

#include <open_descriptors_model.hpp>
#include <posix_secure_read.hpp>
#include <proc_stat.hpp>
#include <proc_visibility.hpp>
#include <process_detail.hpp>

#include <cerrno>
#include <cstdio>

#include <fcntl.h>
#include <unistd.h>
#endif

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

[[nodiscard]] DescriptorHashRead refusal(sh::DescriptorHashOutcome outcome, int error = 0) {
    DescriptorHashRead out;
    out.outcome = outcome;
    out.error = error;
    return out;
}

#if defined(__linux__)

/// What /proc's own mount options say about other accounts' processes (hidepid): this process's mount table, read
/// once through held descriptors from the open /proc directory. `unknown` when it cannot be read. The reader of
/// open descriptors judges a vanished pid by the same text.
sh::ProcVisibility own_proc_visibility(int proc_fd) {
    const sh::DirOpen self = sh::open_dir_no_follow_at(proc_fd, std::to_string(::getpid()).c_str());
    if (!self.opened())
        return sh::ProcVisibility::unknown;
    const sh::RawRead mounts = sh::bind_proc_dir(self.dir.fd()).read("mountinfo", sh::kMountInfoCap);
    return mounts.error == sh::RawRead::Err::none ? sh::proc_visibility(mounts.data) : sh::ProcVisibility::unknown;
}

/// The calls of one request on Linux, over one /proc/<pid> held open. The descriptor is first PINNED: an `O_PATH`
/// descriptor on the object, which grants no right to read it, so every judgement is made on the object itself and
/// a device or FIFO is never opened. The one data open is then made through the pin, as a new open file
/// description with a position of its own, so the target's file position is never touched. Every descriptor is a
/// guard built straight after the call that returned it.
class LinuxHashBinding {
public:
    explicit LinuxHashBinding(sh::DirOpen pid_dir) : pid_dir_(std::move(pid_dir)) {}
    LinuxHashBinding(const LinuxHashBinding&) = delete;
    LinuxHashBinding& operator=(const LinuxHashBinding&) = delete;

    /// The source of the flow over this binding. It borrows the binding, which outlives the flow.
    sh::DescriptorHashSource source() {
        return {.start_token = [this] { return start_token(); },
                .pin = [this](std::uint64_t number) { return pin(number); },
                .wall_seconds = [] { return sh::wall_clock_seconds(); },
                .open_data = [this] { return open_data(); },
                .read = [this](std::span<unsigned char> buf) -> std::ptrdiff_t {
                    return static_cast<std::ptrdiff_t>(sh::posix_read_retrying(data_.get(), buf.data(), buf.size()));
                },
                .restat = [this] { return sh::posix_file_facts(data_.get()); }};
    }

private:
    /// The start ticks of the process, read through the held directory.
    sh::DescriptorHashSource::Token start_token() {
        sh::DescriptorHashSource::Token out;
        const sh::FileRead file = sh::read_file_no_follow_at(pid_dir_.dir.fd(), "stat", sh::kStatCap);
        if (!file.ok()) {
            out.err = file.error == sh::ReadError::io && file.err != 0 ? file.err : EIO;
            return out;
        }
        const auto started = sh::parse_stat_start_ticks(file.data);
        if (!started)
            out.err = EIO;
        else
            out.token = *started;
        return out;
    }

    sh::DescriptorHashSource::Pin pin(std::uint64_t number) {
        sh::DescriptorHashSource::Pin out;
        if (!fd_dir_.opened()) {
            fd_dir_ = sh::open_dir_no_follow_at(pid_dir_.dir.fd(), "fd");
            if (!fd_dir_.opened()) {
                // A process that is gone has no fd directory: that is not a closed descriptor.
                out.err = fd_dir_.err == ENOENT ? ESRCH : fd_dir_.err != 0 ? fd_dir_.err : EIO;
                return out;
            }
        }
        const std::string name = std::to_string(number);
        const int opened = sh::detail::openat_retry(fd_dir_.dir.fd(), name.c_str(), O_PATH | O_CLOEXEC);
        const int open_err = opened >= 0 ? 0 : errno;
        pin_.reset(opened);
        if (open_err != 0) {
            out.err = open_err;
            return out;
        }
        out.facts = sh::posix_file_facts(pin_.get());
        if (out.facts.err != 0) {
            out.err = out.facts.err;
            return out;
        }
        std::string target(4096, '\0');
        const ssize_t length = ::readlink(own_path().c_str(), target.data(), target.size());
        if (length < 0) {
            out.err = errno;
            return out;
        }
        target.resize(static_cast<std::size_t>(length));
        out.name = std::move(target);
        out.fs_trusted = sh::posix_fs_trusted(pin_.get());
        return out;
    }

    sh::DescriptorHashSource::Data open_data() {
        sh::DescriptorHashSource::Data out;
        int opened = -1;
        do {
            opened = ::open(own_path().c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        } while (opened < 0 && errno == EINTR);
        const int open_err = opened >= 0 ? 0 : errno;
        data_.reset(opened);
        if (open_err != 0) {
            out.err = open_err;
            return out;
        }
        out.facts = sh::posix_file_facts(data_.get());
        out.err = out.facts.err;
        return out;
    }

    /// The agent's own name for the pin: /proc/self/fd/<pin> reaches the object the pin holds.
    [[nodiscard]] std::string own_path() const { return "/proc/self/fd/" + std::to_string(pin_.get()); }

    sh::DirOpen pid_dir_;
    sh::DirOpen fd_dir_;
    ScopedFd pin_;
    ScopedFd data_;
};

/// The hash on Linux, until `stop_at`: /proc/<pid> held open (never followed through a link), then the flow.
[[nodiscard]] DescriptorHashRead hash_descriptor_os(const DescriptorHashRequest& request,
                                                    std::chrono::steady_clock::time_point stop_at) {
    const sh::DirOpen proc = sh::open_dir_no_follow("/proc");
    if (!proc.opened())
        return refusal(sh::DescriptorHashOutcome::failed, proc.err != 0 ? proc.err : EIO);
    sh::DirOpen pid_dir = sh::open_dir_no_follow_at(proc.dir.fd(), std::to_string(request.pid).c_str());
    if (!pid_dir.opened()) {
        // "No such file" is a process that is gone and one that /proc hides from this account: it is `exited`
        // only where /proc shows every account's processes.
        const int err = pid_dir.err != 0 ? pid_dir.err : EIO;
        return refusal(err == ENOENT && own_proc_visibility(proc.dir.fd()) != sh::ProcVisibility::visible
                           ? sh::DescriptorHashOutcome::exited_or_hidden
                           : sh::posix_hash_outcome(sh::HashStage::process, err),
                       err);
    }
    LinuxHashBinding binding(std::move(pid_dir));
    return run_pinned(binding.source(), request, stop_at);
}

#else

/// The worker's body on a platform with no leg: a refusal with its own cause, never an empty success.
[[nodiscard]] DescriptorHashRead hash_descriptor_os([[maybe_unused]] const DescriptorHashRequest& request,
                                                    [[maybe_unused]] std::chrono::steady_clock::time_point stop_at) {
    return refusal(sh::DescriptorHashOutcome::unsupported);
}

#endif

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
