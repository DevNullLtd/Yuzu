// win_placeholder_view.hpp -- the calling thread's cloud-files view, exposed for the life of the object.
//
// In the default view the system hides the cloud reparse tag and the sparse and offline bits from every process
// whose main image is not under %systemroot%, so a fully local cloud file could not be told apart from an
// ordinary one, and a handle shows no recall bit it must refuse on. A worker that has to judge a file by its
// attributes shows the placeholders as they are first. THREAD-SCOPED: RtlSetThreadPlaceholderCompatibilityMode
// (ntdll, Windows 10 1709 on) changes only the calling thread and returns the mode it replaced, which the
// destructor puts back; the process-wide switch is forbidden to the file_search plugin by its source tripwire.
// Resolved once the way confined_fs_win.cpp resolves NtCreateFile; where the export is absent, or the call
// fails (a negative return, which changed nothing), the thread keeps the default view and nothing is restored.
//
// Shared by the file_search worker (os_in_worker_environment) and agent-core's binary version reader, whose
// worker is a thread of its own and sets its own view. Windows-only by construction; empty elsewhere.
#pragma once

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace yuzu::win {

class ScopedExposedPlaceholderView {
public:
    ScopedExposedPlaceholderView() noexcept {
        const SetModeFn fn = resolve();
        if (fn == nullptr)
            return;
        const CHAR previous = fn(kExposePlaceholders);
        if (previous >= 0) { // a negative return is a failure and changed nothing
            set_ = fn;
            before_ = previous;
        }
    }
    ~ScopedExposedPlaceholderView() {
        if (set_ != nullptr)
            (void)set_(before_);
    }
    ScopedExposedPlaceholderView(const ScopedExposedPlaceholderView&) = delete; // a copy would restore twice
    ScopedExposedPlaceholderView& operator=(const ScopedExposedPlaceholderView&) = delete;

    /// Whether the exposed view is on for the calling thread. False where the export is absent or the call failed:
    /// a caller that must judge a file by attributes the default view hides refuses, and does not read, then.
    [[nodiscard]] bool engaged() const noexcept { return set_ != nullptr; }

private:
    using SetModeFn = CHAR(NTAPI*)(CHAR);

    /// PHCM_EXPOSE_PLACEHOLDERS: cloud files are shown as they are.
    static constexpr CHAR kExposePlaceholders = 2;

    [[nodiscard]] static SetModeFn resolve() noexcept {
        static const SetModeFn resolved = []() -> SetModeFn {
            const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
            if (ntdll == nullptr)
                return nullptr;
            return reinterpret_cast<SetModeFn>(
                reinterpret_cast<void*>(::GetProcAddress(ntdll, "RtlSetThreadPlaceholderCompatibilityMode")));
        }();
        return resolved;
    }

    SetModeFn set_{nullptr}; // non-null only while the exposed view is on
    CHAR before_{0};
};

} // namespace yuzu::win

#endif // _WIN32
