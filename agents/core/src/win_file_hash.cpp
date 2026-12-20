// win_file_hash.cpp -- hash_file_handle_bounded(): bounded, cancellable SHA-256 of a file the caller holds
// open. See yuzu/agent/win_file_hash.hpp for what one call does, what it refuses and why this lives in
// agent-core.

#include <yuzu/agent/win_file_hash.hpp>

#include "hash_pacer.hpp"
#include "bounded_run.hpp"
#include "win_held_file.hpp" // duplicate_held, facts_of (Windows only)

#include <bounded_file_hash.hpp>
#include <fs_walk_win.hpp> // content_read_refusal: pure above its Windows guard
#ifdef _WIN32
#include <win_no_reparse_open.hpp> // NoReparseHandle: the owner of each handle
#include <win_placeholder_view.hpp> // the hash worker's own cloud-files view (Windows only)
#endif

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <memory>
#include <optional>
#include <utility>

namespace yuzu::agent::win {

namespace {

namespace fr = yuzu::shared::fs_read;
using Outcome = HandleHashOutcome;

std::atomic<void (*)()> g_read_hook{nullptr}; // the test seam: runs before each read of the production worker

// The OS errors every open and read can answer that keep a value of their own (static_asserted against
// the SDK in the Windows section).
constexpr std::uint32_t kErrorAccessDenied = 5;      // ERROR_ACCESS_DENIED
constexpr std::uint32_t kErrorSharingViolation = 32; // ERROR_SHARING_VIOLATION
constexpr std::uint32_t kErrorLockViolation = 33;    // ERROR_LOCK_VIOLATION

/// The outcome of a failed OS call: a refusal for rights or for another handle's hold keeps its own value
/// at every stage; any other code is the stage's `otherwise`, and the caller keeps the code.
[[nodiscard]] constexpr Outcome outcome_of(std::uint32_t os_error, Outcome otherwise) noexcept {
    switch (os_error) {
    case kErrorAccessDenied:
        return Outcome::access_denied;
    case kErrorSharingViolation:
    case kErrorLockViolation:
        return Outcome::sharing_violation;
    default:
        return otherwise;
    }
}

/// The refusal a handle's facts call for, from its attributes alone; nullopt when it may be read.
[[nodiscard]] std::optional<Outcome> refusal_of(const HandleHashFacts& facts) noexcept {
    if (!facts.disk_file)
        return Outcome::not_regular;
    switch (yuzu::shared::fs_walk::content_read_refusal(facts.attributes)) {
    case fr::ReadStatus::not_regular:
        return Outcome::not_regular;
    case fr::ReadStatus::placeholder:
        return Outcome::placeholder;
    case fr::ReadStatus::link:
        return Outcome::link;
    default:
        return std::nullopt;
    }
}

/// Everything a call does after the handle is duplicated, on the bounded worker. `stop_at` is the call's
/// own deadline, checked between chunks; `cancel`, `pacer` and `cache` may be null.
HandleHashResult hash_open_file(const HandleHashOps& ops, std::uint64_t max_bytes,
                                yuzu::shared::HashClock::time_point stop_at, const std::atomic<bool>* cancel,
                                ::yuzu::agent::detail::HashPacer* pacer, const detail::HeldHashCache* cache) {
    HandleHashResult out;
    const auto stop = [&out](Outcome why, std::uint32_t os_error = 0) {
        out.outcome = why;
        out.os_error = os_error;
        return out;
    };
    const auto cancelled = [cancel] { return cancel != nullptr && cancel->load(); };
    if (cancelled())
        return stop(Outcome::cancelled);

    std::uint32_t err = 0;
    const auto held = ops.held_facts(err);
    if (!held)
        return stop(outcome_of(err, Outcome::unknown), err);
    // Judged on the held handle's attributes BEFORE any data-right open.
    if (const auto why = refusal_of(*held))
        return stop(*why);
    if (held->stamp.size > max_bytes)
        return stop(Outcome::oversize);

    // A stop that came while the held handle was queried ends the call here, before any data-right open.
    if (cancelled())
        return stop(Outcome::cancelled);
    if (yuzu::shared::HashClock::now() >= stop_at)
        return stop(Outcome::timeout);

    // The ONE data-right open, then the same judgment on the handle the reads will use: a file can gain
    // a recall attribute between the first judgment and the open.
    err = ops.reopen();
    if (err != 0)
        return stop(outcome_of(err, Outcome::reopen_failed), err);
    const auto data = ops.data_facts(err);
    if (!data)
        return stop(outcome_of(err, Outcome::unknown), err);
    if (const auto why = refusal_of(*data))
        return stop(*why);
    // The reopened handle must be the file the caller holds.
    if (data->stamp.dev != held->stamp.dev || data->stamp.id != held->stamp.id)
        return stop(Outcome::changed);
    if (data->stamp.size > max_bytes)
        return stop(Outcome::oversize);

    // The ONE place a cache is asked: this request's own limit, the data-right open, the data handle's
    // refusals and the same-file check are behind it, so a hit is never a digest of a file this call
    // could not have read.
    if (cache != nullptr && cache->lookup) {
        if (auto hit = cache->lookup(data->stamp)) {
            out.outcome = Outcome::ok;
            out.hex = std::move(*hit);
            out.stamp = data->stamp;
            return out;
        }
    }

    // Sequential 64 KiB chunks. The OS is trusted for the shape of its answer, never for the bound: a count
    // past the request is clamped to it, and a request one byte past the stamped size is how a file that
    // grew is seen.
    const std::uint64_t size = data->stamp.size;
    std::uint64_t at = 0;
    Outcome cause = Outcome::read_failed; // why `read` last answered -1
    std::uint32_t cause_error = 0;
    const auto read = [&](unsigned char* buf, std::size_t len) -> long long {
        if (pacer != nullptr)
            pacer->pace();
        if (cancelled()) {
            cause = Outcome::cancelled;
            return -1;
        }
        const std::uint64_t left = size - at;
        const std::size_t want = left < len ? static_cast<std::size_t>(left) + 1 : len;
        std::uint32_t read_error = 0;
        const auto got = ops.read(at, reinterpret_cast<char*>(buf), want, read_error);
        if (!got) {
            cause = outcome_of(read_error, Outcome::read_failed);
            cause_error = read_error;
            return -1;
        }
        const std::size_t n = (std::min)(*got, want);
        if (n > left) { // the file ran past its stamped size
            cause = Outcome::changed;
            return -1;
        }
        at += n;
        return static_cast<long long>(n);
    };
    const auto hashed = yuzu::shared::hash_stream_bounded(read, max_bytes, stop_at);
    out.bytes_hashed = at;
    switch (hashed.status) {
    case yuzu::shared::HashStatus::ok:
        break;
    case yuzu::shared::HashStatus::unreadable:
        return stop(cause, cause_error);
    case yuzu::shared::HashStatus::timeout:
        return stop(Outcome::timeout);
    case yuzu::shared::HashStatus::oversize:
        return stop(Outcome::oversize);
    default:
        return stop(Outcome::unknown);
    }
    if (at != size) // the file ended short of its stamp
        return stop(Outcome::changed);
    // The stamp again after the last read: any difference means the bytes read are not one version of the file.
    const auto after = ops.data_facts(err);
    if (!after)
        return stop(outcome_of(err, Outcome::unknown), err);
    if (after->stamp != data->stamp)
        return stop(Outcome::changed);
    out.outcome = Outcome::ok;
    out.hex = hashed.hex;
    out.stamp = data->stamp;
    if (cache != nullptr && cache->store)
        cache->store(data->stamp, out.hex);
    return out;
}

#ifdef _WIN32

static_assert(kErrorAccessDenied == ERROR_ACCESS_DENIED);
static_assert(kErrorSharingViolation == ERROR_SHARING_VIOLATION);
static_assert(kErrorLockViolation == ERROR_LOCK_VIOLATION);

namespace fsw = yuzu::shared::fs_walk;

/// The two handles of one call. The ops hold the only references to it, so the handles close when the
/// ops end: on the worker, inside its body (so before the slot is freed, however late the OS returns), or
/// on the calling thread when the worker never ran.
// Process-wide: one hash in flight.
SingleFlightSlot& g_hash_slot = bounded_run::new_slot();

/// The handles of one call. The ops hold the only references to it, so what it owns closes when the ops end:
/// on the worker, inside its body (so before the slot is freed, however late the OS returns), or on the
/// calling thread when the worker never ran.
struct OsFile {
    yuzu::win::NoReparseHandle duplicate; ///< the duplicate of the caller's handle, when this call owns one
    HANDLE held = INVALID_HANDLE_VALUE;   ///< the file asked about: the duplicate, or a handle its caller keeps open; queried, never read
    yuzu::win::NoReparseHandle data;      ///< the ReOpenFile handle: a file object of its own, with its own position
};

/// The OS calls of one hash, over the file `os->held` names. The closures are the only references to `os`.
std::unique_ptr<HandleHashOps> ops_over(const std::shared_ptr<OsFile>& os) {
    auto ops = std::make_unique<HandleHashOps>();
    ops->held_facts = [os](std::uint32_t& os_error) { return detail::facts_of(os->held, os_error); };
    ops->reopen = [os]() -> std::uint32_t {
        // The one data-right open. ReOpenFile makes a new file object on the same file, so the caller's file
        // position cannot move; no backup semantics, no privilege.
        yuzu::win::NoReparseHandle data{ReOpenFile(os->held, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                                   FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN)};
        if (data.get() == INVALID_HANDLE_VALUE)
            return GetLastError();
        os->data = std::move(data);
        return 0;
    };
    ops->data_facts = [os](std::uint32_t& os_error) { return detail::facts_of(os->data.get(), os_error); };
    ops->read = [os](std::uint64_t at, char* buf, std::size_t len,
                    std::uint32_t& os_error) -> std::optional<std::size_t> {
        if (void (*hook)() = g_read_hook.load(); hook != nullptr)
            hook();
        const auto got = fsw::read_file_once(os->data.get())(at, buf, len);
        if (!got)
            os_error = GetLastError();
        return got;
    };
    return ops;
}

/// `ops_over` the duplicate `held_in` of the caller's handle. The handle is move-only, so the caller keeps no
/// copy of it, and it is emptied into the one owner at once: a by-value parameter can outlive the call on some
/// ABIs, and a second owner of the handles would close them on the calling thread, after the worker is done.
std::unique_ptr<HandleHashOps> os_ops(yuzu::win::NoReparseHandle held_in) {
    const auto os = std::make_shared<OsFile>();
    os->duplicate = std::move(held_in);
    os->held = os->duplicate.get();
    return ops_over(os);
}

/// Background I/O priority for the worker thread (THREAD_MODE_BACKGROUND_BEGIN) for the guard's life, so a
/// long hash yields the disk to the machine's own work. Best effort: a thread that is already in background
/// mode, or a refusal, leaves the hash at normal priority.
class BackgroundIo {
public:
    explicit BackgroundIo(HashIoMode mode) noexcept
        : began_(mode == HashIoMode::background &&
                 SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0) {}
    BackgroundIo(const BackgroundIo&) = delete;
    BackgroundIo& operator=(const BackgroundIo&) = delete;
    ~BackgroundIo() {
        if (began_)
            (void)SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
    }

private:
    bool began_;
};

#else

struct BackgroundIo { // no thread mode off Windows
    explicit BackgroundIo(HashIoMode) noexcept {}
};

#endif // _WIN32

/// What the worker does first, on its own thread: expose the cloud-files view for the life of the returned guard,
/// or return null when the thread could not be given it. Null function: the flow needs no view (a test image).
using ExposeView = std::function<std::shared_ptr<void>()>;

#ifdef _WIN32
/// The thread view is per thread and the walk's own is not this worker's: without it a recall-on-open file looks
/// ordinary on the data handle, so the worker that cannot have it reads nothing.
std::shared_ptr<void> expose_placeholder_view() {
    auto view = std::make_shared<yuzu::win::ScopedExposedPlaceholderView>();
    if (!view->engaged())
        return nullptr;
    return view;
}
#endif

/// The one flow behind the exported function and the test seam. The driver is instantiated here so every
/// byte the detached thread runs is agent-core text.
HandleHashResult run(SingleFlightSlot& slot, std::unique_ptr<HandleHashOps> ops, std::uint64_t max_bytes,
                     std::chrono::milliseconds deadline, std::shared_ptr<const std::atomic<bool>> cancel,
                     HashIoMode io_mode, const yuzu::shared::file_search::GovernorLimits& pace,
                     ExposeView expose) {
                     std::shared_ptr<const detail::HeldHashCache> cache) {
    // Both ends: a huge budget would overflow the clock below, and so would the most negative one.
    deadline = (std::clamp)(deadline, std::chrono::milliseconds::zero(), kHandleHashDeadlineCeiling);
    // Taken before the driver's own, so the worker's loop ends no later than the driver gives up.
    const auto stop_at = yuzu::shared::HashClock::now() + deadline;
    // The worker owns its copies of everything it touches: it can outlive this call. One call in flight:
    // a second answers Busy at once and starts no worker.
    // `cancel` also ends the wait: a read stalled in the OS never looks at the flag.
    auto flight = ::yuzu::agent::detail::bounded_single_flight(
        slot, deadline, SlotWait::none,
        [ops = std::move(ops), max_bytes, stop_at, cancel, io_mode, pace, deadline, expose = std::move(expose)]() mutable {
        [ops = std::move(ops), max_bytes, stop_at, cancel, io_mode, pace, deadline, cache]() mutable {
            // Moved into a local: the ops (and with them both handles) end with this body, before the driver
            // frees the slot, however late the OS returns. A moved-from unique_ptr is empty, so no other copy
            // of the closures is left to close them later or elsewhere.
            const std::unique_ptr<HandleHashOps> mine = std::move(ops);
            const BackgroundIo mode{io_mode}; // for the worker thread only, ended when the worker returns
            // The cloud-files view of this thread, held for the whole read; not exposed: no byte is read.
            const std::shared_ptr<void> view = expose ? expose() : nullptr;
            if (expose && !view) {
                HandleHashResult refused;
                refused.outcome = Outcome::unsupported;
                return refused;
            }
            ::yuzu::agent::detail::HashPacer pacer{pace, deadline, cancel.get()};
            return hash_open_file(*mine, max_bytes, stop_at, cancel.get(), &pacer, cache.get());
        },
        cancel.get());
    HandleHashResult out = flight.value ? std::move(*flight.value) : HandleHashResult{};
    out.status = flight.status; // a call that did not complete keeps no answer
    return out;
}

/// `run` over the ops `make` builds, on the calling thread: a setup that throws (std::bad_alloc) or builds no
/// ops answers Rejected with no worker started (ADR-3008 D2: Rejected is a setup that failed). The default
/// HandleHashResult is that answer.
template <typename Make>
HandleHashResult run_setup(SingleFlightSlot& slot, Make&& make, std::uint64_t max_bytes,
                           std::chrono::milliseconds deadline, std::shared_ptr<const std::atomic<bool>> cancel,
                           HashIoMode io_mode, const yuzu::shared::file_search::GovernorLimits& pace,
                           ExposeView expose) {
    auto ops = bounded_run::contained_setup(make);
    if (!ops || !*ops)
        return HandleHashResult{};
    return run(slot, std::move(*ops), max_bytes, deadline, std::move(cancel), io_mode, pace, std::move(expose));
                           std::shared_ptr<const detail::HeldHashCache> cache = nullptr) {
    auto ops = bounded_run::contained_setup(make);
    if (!ops || !*ops)
        return HandleHashResult{};
    return run(slot, std::move(*ops), max_bytes, deadline, std::move(cancel), io_mode, pace, std::move(cache));
}

} // namespace

std::shared_ptr<std::atomic<bool>> make_hash_cancel_flag() { return std::make_shared<std::atomic<bool>>(false); }

HandleHashResult hash_file_handle_bounded([[maybe_unused]] SingleFlightSlot& slot,
                                          [[maybe_unused]] void* file_handle,
                                          [[maybe_unused]] std::uint64_t max_bytes,
                                          [[maybe_unused]] std::chrono::milliseconds deadline,
                                          [[maybe_unused]] std::shared_ptr<const std::atomic<bool>> cancel,
                                          [[maybe_unused]] HashIoMode io_mode,
                                          [[maybe_unused]] const yuzu::shared::file_search::GovernorLimits& pace) {
    HandleHashResult out;
    out.status = BoundedStatus::Completed;
#ifdef _WIN32
    // Duplicated here, on the calling thread, into an owner: the worker then holds a handle of its own that
    // stays valid however long it lives and whatever the caller does with theirs.
    auto duplicate = detail::duplicate_held(file_handle);
    if (!duplicate) {
        out.outcome = outcome_of(duplicate.error(), Outcome::unknown);
        out.os_error = duplicate.error();
        return out;
    }
    yuzu::win::NoReparseHandle held = std::move(*duplicate);
    return run_setup(
        slot, [&held] { return os_ops(std::move(held)); }, max_bytes, deadline, std::move(cancel), io_mode,
        pace, expose_placeholder_view);
#else
    // This build has no handle to hash: answered before any worker starts.
    out.outcome = Outcome::unsupported;
    return out;
#endif
}

void set_handle_hash_read_hook_for_test(void (*hook)()) noexcept { g_read_hook.store(hook); }

HandleHashResult hash_file_handle_for_test(SingleFlightSlot& slot, std::unique_ptr<HandleHashOps> ops,
                                           std::uint64_t max_bytes,
                                           std::chrono::milliseconds deadline,
                                           std::shared_ptr<const std::atomic<bool>> cancel,
                                           const yuzu::shared::file_search::GovernorLimits& pace) {
    return run_setup(
        slot, [&ops] { return std::move(ops); }, max_bytes, deadline, std::move(cancel), HashIoMode::normal, pace, {});
}

HandleHashResult hash_file_handle_unexposed_for_test(SingleFlightSlot& slot, std::unique_ptr<HandleHashOps> ops,
                                                     std::uint64_t max_bytes, std::chrono::milliseconds deadline,
                                                     std::shared_ptr<const std::atomic<bool>> cancel,
                                                     const yuzu::shared::file_search::GovernorLimits& pace) {
    return run_setup(
        slot, [&ops] { return std::move(ops); }, max_bytes, deadline, std::move(cancel), HashIoMode::normal, pace,
        [] { return std::shared_ptr<void>{}; });
}

HandleHashResult hash_file_handle_setup_for_test(SingleFlightSlot& slot,
                                                 const std::function<std::unique_ptr<HandleHashOps>()>& setup,
                                                 std::uint64_t max_bytes, std::chrono::milliseconds deadline,
                                                 std::shared_ptr<const std::atomic<bool>> cancel,
                                                 const yuzu::shared::file_search::GovernorLimits& pace) {
    return run_setup(slot, setup, max_bytes, deadline, std::move(cancel), HashIoMode::normal, pace, {});
}

namespace detail {

HandleHashResult hash_file_handle_with_cache_for_test(SingleFlightSlot& slot, std::unique_ptr<HandleHashOps> ops,
                                                      const HeldHashCache& cache, std::uint64_t max_bytes,
                                                      std::chrono::milliseconds deadline,
                                                      std::shared_ptr<const std::atomic<bool>> cancel,
                                                      const yuzu::shared::file_search::GovernorLimits& pace) {
    return run_setup(
        slot, [&ops] { return std::move(ops); }, max_bytes, deadline, std::move(cancel), HashIoMode::normal, pace,
        std::make_shared<const HeldHashCache>(cache));
}

#ifdef _WIN32

HandleHashResult hash_held_file_on_worker(HANDLE held, std::uint64_t max_bytes,
                                          std::chrono::steady_clock::time_point stop_at,
                                          const std::atomic<bool>* cancel, const HeldHashCache* cache) {
    const auto os = std::make_shared<OsFile>();
    os->held = held; // borrowed: the caller keeps it open and closes it
    const auto ops = ops_over(os);
    return hash_open_file(*ops, max_bytes, stop_at, cancel, nullptr, cache);
}

#endif // _WIN32

} // namespace detail

} // namespace yuzu::agent::win
