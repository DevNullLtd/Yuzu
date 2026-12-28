// win_clock_tick_test_support.hpp -- the wait the Windows file-tag tests share (test_win_file_ea.cpp,
// test_walk_read.cpp). Windows only; empty elsewhere.
#pragma once

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <thread>

namespace yuzu::test {

/// The file system stamps with the coarse system clock: a write made in the tick a file was created in would
/// carry the change time the file already had. Waits for the clock to move, so every stamp the cases below
/// compare differs when it should. It ends within one tick; nothing under test is waited for.
inline void wait_for_clock_tick() {
    FILETIME first{};
    GetSystemTimeAsFileTime(&first);
    FILETIME now{};
    do {
        std::this_thread::yield();
        GetSystemTimeAsFileTime(&now);
    } while (now.dwLowDateTime == first.dwLowDateTime && now.dwHighDateTime == first.dwHighDateTime);
}

} // namespace yuzu::test

#endif // _WIN32
