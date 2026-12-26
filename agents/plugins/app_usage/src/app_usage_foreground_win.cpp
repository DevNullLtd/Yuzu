// app_usage_foreground_win.cpp -- the Windows shell of the foreground collector. What the collector
// decides (which subject a foreground is credited to, the slice's bounds, the row grammar) is in
// app_usage_foreground.hpp and is tested on every OS; this file only reads the foreground and waits.
//
// A slice is one run of the standing collector (ADR-3020): the daemon starts it in the user's
// session, it follows the foreground until the slice's end, emits one row per subject and ends DONE.
//
// Events, not polling. Two WinEvent hooks (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_DESKTOPSWITCH) are
// installed out of context, so their callbacks run on this thread, inside the message pump below, and
// the process loads no DLL into another one. A callback does one thing: it stamps the time of the
// first event since the loop last looked. The loop then reads the foreground itself, once, so a burst
// of changes costs one read and the answer is the current state, not a queue of stale window
// handles. Between events the thread sleeps in one MsgWaitForMultipleObjectsEx.
//
// Threads. None is started: the slice runs on the helper worker thread that called it, and the
// daemon's cancel arrives on another thread through yuzu_stream_on_cancel and does nothing but
// SetEvent on the handle the wait watches (the precedent is interaction_form_win.cpp's WindowGuard).
//
// What it reads, and no more: the input desktop (can it be opened), the foreground window's process
// id, that process's image path (a limited-information open, never inheritable) and, for a Store-app
// frame host, the process id of one child window that another process owns. No window title or text,
// class name, message to another window, command line or module list is ever read; a path is reduced
// to its executable name by classify() and dropped (tests/test_app_usage_no_window_text_lexical.py).
//
// Time. Offsets are on the unbiased interrupt clock, which does not count time the machine spends
// asleep, so a suspended laptop is never credited to the window left in front. The slice's end is
// the earlier of that clock's reading of the time left at the start and the wall clock's reading of
// it at each wake, so neither a stepped wall clock nor a long sleep stretches a slice.

#ifdef _WIN32

#include "app_usage_foreground.hpp"

#include <yuzu/agent/confined_fs.hpp> // WinHandle: the one owner of a HANDLE
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <realtimeapiset.h> // QueryUnbiasedInterruptTime

#include <win_str.hpp> // yuzu::win::from_wide (agents/shared)

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstddef>
#include <string>

namespace yuzu::app_usage {

namespace {

namespace cfs = yuzu::agent::confined_fs;
namespace fg = yuzu::app_usage::foreground;

/// Milliseconds on the unbiased interrupt clock (100 ns units; time asleep is not counted).
std::uint64_t unbiased_ms() noexcept {
    ULONGLONG hundred_ns = 0;
    ::QueryUnbiasedInterruptTime(&hundred_ns);
    return hundred_ns / 10'000;
}

std::int64_t wall_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

/// What the hook callbacks leave for the loop: each foreground event since the loop last looked, with
/// the moment it arrived and the window it named (null for a desktop switch, which names none), so a
/// burst of changes is credited change by change and not to the window in front when the loop woke.
/// Reached through a thread-local pointer, because an out-of-context callback runs on the thread
/// that installed its hook.
struct Pending {
    struct Event {
        std::uint64_t ms{0};
        HWND window{nullptr};
    };
    static constexpr std::size_t kMax = 16;
    std::array<Event, kMax> events{};
    std::size_t count{0};
    // ponytail: past kMax events in one pass the newest replaces the last slot; raise kMax if bursts that long are real.
};
thread_local Pending* t_pending = nullptr;

/// Points the callbacks at `pending` for the scope, and at nothing after it.
struct PendingScope {
    explicit PendingScope(Pending& pending) noexcept { t_pending = &pending; }
    ~PendingScope() { t_pending = nullptr; }
    PendingScope(const PendingScope&) = delete;
    PendingScope& operator=(const PendingScope&) = delete;
};

// Allocates nothing and cannot throw: one stamp and one window per event.
void CALLBACK on_foreground_event(HWINEVENTHOOK, DWORD, HWND window, LONG, LONG, DWORD, DWORD) noexcept {
    Pending* const pending = t_pending;
    if (pending == nullptr)
        return;
    const std::size_t slot = pending->count < Pending::kMax ? pending->count++ : Pending::kMax - 1;
    pending->events[slot] = {unbiased_ms(), window};
}

/// One installed WinEvent hook, unhooked on every path out.
struct EventHook {
    EventHook() = default;
    ~EventHook() {
        if (hook != nullptr)
            ::UnhookWinEvent(hook);
    }
    EventHook(const EventHook&) = delete;
    EventHook& operator=(const EventHook&) = delete;

    bool install(DWORD event) noexcept {
        hook = ::SetWinEventHook(event, event, nullptr, &on_foreground_event, 0, 0,
                                 WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
        return hook != nullptr;
    }

    HWINEVENTHOOK hook{nullptr};
};

/// The cancel callback, registered once and cleared before the handle it signals goes.
struct CancelRegistration {
    explicit CancelRegistration(YuzuStreamContext* s) noexcept : stream{s} {}
    ~CancelRegistration() {
        if (registered)
            yuzu_stream_on_cancel(stream, nullptr, nullptr); // returns once none is running
    }
    CancelRegistration(const CancelRegistration&) = delete;
    CancelRegistration& operator=(const CancelRegistration&) = delete;

    YuzuStreamContext* stream;
    bool registered{false};
};

/// Another thread, and the only thing it may do: wake the loop.
void signal_cancel(void* event) noexcept {
    ::SetEvent(static_cast<HANDLE>(event));
}

/// The input desktop, closed on every path out.
struct DesktopGuard {
    explicit DesktopGuard(HDESK desktop) noexcept : h{desktop} {}
    ~DesktopGuard() {
        if (h != nullptr)
            ::CloseDesktop(h);
    }
    DesktopGuard(const DesktopGuard&) = delete;
    DesktopGuard& operator=(const DesktopGuard&) = delete;

    HDESK h;
};

/// The image path of the process `pid`, or why it could not be read.
std::string image_of(DWORD pid, fg::OpenError& error) {
    error = fg::OpenError::none;
    if (pid == 0) {
        error = fg::OpenError::process_gone;
        return {};
    }
    const cfs::WinHandle process{::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
    if (!process.valid()) {
        error = ::GetLastError() == ERROR_INVALID_PARAMETER ? fg::OpenError::process_gone
                                                           : fg::OpenError::access_denied;
        return {};
    }
    std::wstring path(32'768, L'\0'); // the longest path the file system allows
    DWORD size = static_cast<DWORD>(path.size());
    if (!::QueryFullProcessImageNameW(process.get(), 0, path.data(), &size) || size == 0) {
        error = fg::OpenError::access_denied;
        return {};
    }
    return yuzu::win::from_wide(path.c_str(), static_cast<int>(size));
}

struct ChildSearch {
    DWORD host_pid;
    DWORD child_pid;
};

// The first child window another process owns: a Store app's frame host shows the real application
// as such a child. Allocates nothing.
BOOL CALLBACK find_child(HWND window, LPARAM param) noexcept {
    auto* const search = reinterpret_cast<ChildSearch*>(param);
    DWORD pid = 0;
    ::GetWindowThreadProcessId(window, &pid);
    if (pid == 0 || pid == search->host_pid)
        return TRUE;
    search->child_pid = pid;
    return FALSE;
}

/// The name of a desktop ("Default", "Winlogon"), or empty when it cannot be read: an unreadable name
/// never matches, so the answer is "not ours".
std::wstring desktop_name(HDESK desktop) {
    if (desktop == nullptr)
        return {};
    wchar_t name[256]{};
    DWORD needed = 0;
    if (!::GetUserObjectInformationW(desktop, UOI_NAME, name, sizeof(name), &needed))
        return {};
    return name;
}

/// What the foreground is, read once. `named` is the window an event named; null reads the window in
/// front now.
fg::ForegroundFacts read_facts(HWND named) {
    fg::ForegroundFacts facts;
    // The input desktop is this session's own only when it can be opened AND is the desktop this thread
    // runs on: opening fails for the lock screen or a UAC prompt, and an open that succeeds anyway
    // (a helper with more rights than a user's) must still name the same desktop.
    const DesktopGuard input{::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS)};
    const std::wstring input_name = desktop_name(input.h);
    if (input_name.empty() || input_name != desktop_name(::GetThreadDesktop(::GetCurrentThreadId()))) {
        facts.input_desktop_ours = false;
        return facts;
    }
    const HWND window = named != nullptr ? named : ::GetForegroundWindow();
    if (window == nullptr)
        return facts;
    facts.has_window = true;
    DWORD pid = 0;
    ::GetWindowThreadProcessId(window, &pid);
    facts.image_path = image_of(pid, facts.open_error);
    if (facts.open_error == fg::OpenError::none &&
        normalise_exe_key(facts.image_path) == fg::kImmersiveHost) {
        ChildSearch search{pid, 0};
        ::EnumChildWindows(window, &find_child, reinterpret_cast<LPARAM>(&search));
        if (search.child_pid != 0) {
            fg::OpenError ignored = fg::OpenError::none; // an unreadable child leaves the host unresolved
            facts.child_image_path = image_of(search.child_pid, ignored);
        }
    }
    return facts;
}

/// Runs the hook callbacks that are waiting. No window exists on this thread, so a message that is
/// not a hook's has nowhere to go.
void pump_messages() noexcept {
    MSG msg;
    while (::PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
        ::DispatchMessageW(&msg);
}

int collect(YuzuStreamContext* stream) {
    // Order matters: the handle outlives the cancel callback that signals it, and the callback is
    // registered before the hooks, so a cancel that arrives while they install is not lost.
    const cfs::WinHandle cancelled{::CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!cancelled.valid())
        return YUZU_COLLECT_RETRY;
    CancelRegistration registration{stream};
    registration.registered =
        yuzu_stream_on_cancel(stream, &signal_cancel, cancelled.get()) == 0;
    if (!registration.registered)
        return YUZU_COLLECT_RETRY;

    pump_messages(); // makes this thread's message queue, which an out-of-context hook needs
    Pending pending;
    const PendingScope scope{pending};
    EventHook foreground_hook;
    EventHook desktop_hook;
    if (!foreground_hook.install(EVENT_SYSTEM_FOREGROUND) ||
        !desktop_hook.install(EVENT_SYSTEM_DESKTOPSWITCH))
        return YUZU_COLLECT_RETRY;

    const std::int64_t expires_at = yuzu::StreamContext{stream}.expires_at();
    const std::uint64_t started = unbiased_ms();
    const std::uint64_t end = started + fg::time_left_ms(expires_at, wall_ms());

    // The hooks are in place before the first read, so a change after it is not missed.
    fg::Timeline timeline;
    timeline.change(started, fg::classify(read_facts(nullptr)));
    for (;;) {
        pump_messages();
        if (pending.count != 0) {
            const Pending taken = pending;
            pending.count = 0;
            for (std::size_t i = 0; i < taken.count; ++i)
                timeline.change(taken.events[i].ms, fg::classify(read_facts(taken.events[i].window)));
        }
        const std::uint64_t now = unbiased_ms();
        const std::uint64_t wall_left = fg::time_left_ms(expires_at, wall_ms());
        if (now >= end || wall_left == 0)
            break;
        const DWORD wait = static_cast<DWORD>(
            (std::min)({end - now, wall_left, std::uint64_t{0xFFFFFFFE}}));
        const HANDLE handle = cancelled.get();
        const DWORD woke = ::MsgWaitForMultipleObjectsEx(1, &handle, wait, QS_ALLINPUT,
                                                         MWMO_INPUTAVAILABLE);
        if (woke == WAIT_OBJECT_0)
            return YUZU_COLLECT_DONE; // cancelled: the daemon takes no rows of a slice it stopped
        if (woke == WAIT_FAILED)
            return YUZU_COLLECT_RETRY;
    }

    const auto totals = timeline.finish((std::min)(unbiased_ms(), end));
    if (totals.empty())
        return YUZU_COLLECT_RETRY; // a slice that covered no time has nothing to fold
    yuzu::StreamContext out{stream};
    for (const auto& total : totals)
        if (!out.emit(fg::slice_row(total.subject, total.ms)))
            return YUZU_COLLECT_RETRY;
    return YUZU_COLLECT_DONE;
}

} // namespace

int collect_foreground_slice(YuzuStreamContext* stream) noexcept {
    try { // C ABI boundary: nothing unwinds into the helper
        return collect(stream);
    } catch (...) {
        return YUZU_COLLECT_RETRY;
    }
}

} // namespace yuzu::app_usage

#endif // _WIN32
