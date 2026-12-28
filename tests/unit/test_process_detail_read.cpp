/**
 * test_process_detail_read.cpp -- yuzu::agent::read_process_details (process_detail_read.hpp).
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on the host's process table): no fixture stands in
 * for the OS calls of a real listing, or for the count of this process's own open descriptors
 * (three listings).
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/process_detail_read.hpp>
#include <yuzu/agent/scoped_fd.hpp>

#include "process_detail_read_seam.hpp" // agents/core/src

#include "test_helpers.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <future>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>

#ifdef _WIN32
#include <process.h> // _getpid
#include <windows.h>

#include <sddl.h> // ConvertSidToStringSidA
#else
#include <fcntl.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <open_descriptors_model.hpp> // kMountInfoCap
#include <posix_secure_read.hpp>      // read_file_no_follow
#include <proc_visibility.hpp>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h> // _NSGetExecutablePath
#include <sys/sysctl.h>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kProcessDetailDeadline;
using yuzu::agent::kProcessImagePathDeadline;
using yuzu::agent::ProcessDetailRead;
using yuzu::agent::read_process_details;
using yuzu::agent::read_process_details_for_test;
using yuzu::agent::read_process_image_path;
namespace sh = yuzu::shared;

namespace {

[[maybe_unused]] constexpr sh::ProcArch kBuildArch =
#if defined(__aarch64__) || defined(_M_ARM64)
    sh::ProcArch::arm64;
#elif defined(__x86_64__) || defined(_M_X64)
    sh::ProcArch::x64;
#else
    sh::ProcArch::unknown;
#endif

std::uint32_t own_pid() {
#ifdef _WIN32
    return static_cast<std::uint32_t>(::_getpid());
#else
    return static_cast<std::uint32_t>(::getpid());
#endif
}

#ifdef _WIN32
/// This process's token user SID as the OS itself prints it.
std::string own_sid_string() {
    HANDLE raw = nullptr;
    REQUIRE(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw));
    const std::unique_ptr<void, decltype(&::CloseHandle)> token{raw, &::CloseHandle};
    alignas(TOKEN_USER) unsigned char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    DWORD size = 0;
    REQUIRE(::GetTokenInformation(token.get(), TokenUser, user, sizeof user, &size));
    LPSTR text = nullptr;
    REQUIRE(::ConvertSidToStringSidA(reinterpret_cast<const TOKEN_USER*>(user)->User.Sid, &text));
    const std::unique_ptr<char, decltype(&::LocalFree)> owned{text, &::LocalFree};
    return text;
}
#endif

/// This process's row of a real listing.
sh::ProcessDetail own_row(const ProcessDetailRead& read) {
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.listed);
    const auto self = std::find_if(read.list.rows.begin(), read.list.rows.end(),
                                   [](const sh::ProcessDetail& r) { return r.pid == own_pid(); });
    REQUIRE(self != read.list.rows.end());
    return *self;
}

} // namespace

TEST_CASE("a default ProcessDetailRead is not a listing",
          "[process_detail][bounded_os_call][agent]") {
    const ProcessDetailRead read;
    CHECK(read.status != BoundedStatus::Completed);
    CHECK_FALSE(read.list.listed);
    CHECK(read.list.rows.empty());
}

// The driver's spent-budget rule: no wait, no reader, and the production slot stays free.
TEST_CASE("read_process_details with a spent deadline lists nothing and keeps its slot free",
          "[process_detail][bounded_os_call][agent]") {
    const auto spent = read_process_details(std::nullopt, 0ms);
    CHECK(spent.status == BoundedStatus::TimedOut);
    CHECK_FALSE(spent.list.listed);
    CHECK(spent.list.rows.empty());
    CHECK(read_process_details(std::nullopt, kProcessDetailDeadline).status == BoundedStatus::Completed);
}

TEST_CASE("a reader that throws is a completed read with fault exception and no rows",
          "[process_detail][bounded_os_call][agent]") {
    const auto read = read_process_details_for_test(
        kProcessDetailDeadline,
        []() -> sh::ProcessDetailList { throw std::runtime_error("reader"); });
    CHECK(read.status == BoundedStatus::Completed);
    CHECK_FALSE(read.list.listed);
    CHECK(read.list.fault == sh::ListFault::exception);
    CHECK(read.list.rows.empty());
}

// The driver's spent-budget rule holds through the seam too: no worker, so no reader.
TEST_CASE("a spent deadline through the seam runs no reader and keeps the slot free",
          "[process_detail][bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto spent = read_process_details_for_test(0ms, [calls] {
        ++*calls;
        return sh::ProcessDetailList{};
    });
    CHECK(spent.status == BoundedStatus::TimedOut);
    CHECK_FALSE(spent.list.listed);
    CHECK(read_process_details_for_test(kProcessDetailDeadline, [] {
              return sh::ProcessDetailList{};
          }).status == BoundedStatus::Completed);
    CHECK(calls->load() == 0);
}

TEST_CASE("a reader that stalls times out, the slot is then abandoned, and recovers on return",
          "[process_detail][bounded_os_call][agent]") {
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    bool released = false;
    const auto release = [&] {
        if (!released) {
            released = true;
            gate->set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    const std::function<sh::ProcessDetailList()> stalled = [opened] {
        opened.wait();
        return sh::ProcessDetailList{};
    };
    CHECK(read_process_details_for_test(50ms, stalled).status == BoundedStatus::TimedOut);
    CHECK(read_process_details_for_test(1h, stalled).status == BoundedStatus::Abandoned);
    release();
    // The worker releases the production slot itself; later cases need it free.
    CHECK(yuzu::test::spin_until([] {
        return read_process_details_for_test(1h, [] { return sh::ProcessDetailList{}; }).status ==
               BoundedStatus::Completed;
    }));
}

TEST_CASE("a read beside a healthy one is Busy when its own deadline ends first",
          "[process_detail][bounded_os_call][agent]") {
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    bool released = false;
    const auto release = [&] {
        if (!released) {
            released = true;
            gate->set_value();
        }
    };
    auto first = std::async(std::launch::async, [entered, opened] {
        return read_process_details_for_test(1h, [entered, opened] {
            entered->set_value();
            opened.wait();
            sh::ProcessDetailList list;
            list.listed = true;
            return list;
        });
    });
    yuzu::test::ScopeExit opener{release}; // runs before `first`'s destructor waits on the read
    REQUIRE(entered_f.wait_for(30s) == std::future_status::ready);
    CHECK(read_process_details_for_test(50ms, [] { return sh::ProcessDetailList{}; }).status ==
          BoundedStatus::Busy);
    release();
    const auto healthy = first.get();
    CHECK(healthy.status == BoundedStatus::Completed);
    CHECK(healthy.list.listed);
}

TEST_CASE("the real listing holds this process",
          "[process_detail][process_detail_real][bounded_os_call][agent]") {
    const auto self = own_row(read_process_details(std::nullopt, kProcessDetailDeadline));
    CHECK(self.start_token.has_value());
    // This process started within the last day: a wrong unit or a missing boot offset is outside it.
    REQUIRE(self.start_unix_ms.has_value());
    const std::int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::system_clock::now().time_since_epoch())
                                    .count();
    CHECK(*self.start_unix_ms <= now_ms + 5'000);
    CHECK(*self.start_unix_ms >= now_ms - std::chrono::milliseconds{24h}.count());
    CHECK(self.threads.value_or(0) >= 1);
    CHECK(self.resident_bytes.value_or(0) > 0);
#ifdef __APPLE__
    // A translated agent has no CPU time to report. A host without the sysctl translates nothing.
    int translated = 0;
    std::size_t translated_size = sizeof translated;
    if (::sysctlbyname("sysctl.proc_translated", &translated, &translated_size, nullptr, 0) == 0 &&
        translated == 1) {
        REQUIRE_FALSE(self.cpu_time_100ns.has_value());
        CHECK(self.cpu_time_100ns.error() == sh::FieldCause::unsupported);
    } else {
        CHECK(self.cpu_time_100ns.has_value());
    }
#else
    CHECK(self.cpu_time_100ns.has_value());
#endif
    CHECK(self.handles.has_value());
#ifdef _WIN32
    // The thread that asks for the snapshot is on a processor when it is taken.
    REQUIRE(self.state.has_value());
    CHECK(*self.state == sh::ProcState::running);
    CHECK(self.integrity_rid.has_value());
    CHECK(self.elevated.has_value());
    REQUIRE(self.owner_sid.has_value());
    CHECK(*self.owner_sid == own_sid_string());
#else
    REQUIRE_FALSE(self.owner_sid.has_value());
    CHECK(self.owner_sid.error() == sh::FieldCause::unsupported);
    CHECK(self.state.has_value());
    REQUIRE(self.real_uid.has_value());
    CHECK(*self.real_uid == ::getuid());
#endif
#if defined(_WIN32)
    // The architecture comes from IsWow64Process2: a kernel32 without that export has no source.
    if (::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2") != nullptr) {
        REQUIRE(self.arch.has_value());
        CHECK(*self.arch == kBuildArch);
    } else {
        REQUIRE_FALSE(self.arch.has_value());
        CHECK(self.arch.error() == sh::FieldCause::unreadable);
    }
#elif defined(__APPLE__)
    REQUIRE(self.arch.has_value());
    CHECK(*self.arch == kBuildArch);
#endif
}

TEST_CASE("a named pid is read alone",
          "[process_detail][process_detail_real][bounded_os_call][agent]") {
    const auto read = read_process_details(own_pid(), kProcessDetailDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.listed);
    CHECK_FALSE(read.list.truncated);
    REQUIRE(read.list.rows.size() == 1);
    CHECK(read.list.rows[0].pid == own_pid());
}

TEST_CASE("a pid that cannot exist is a completed read with no row of a live process",
          "[process_detail][process_detail_real][bounded_os_call][agent]") {
    // 0x7fffffff stays positive through the signed pid of macOS.
    constexpr std::uint32_t kNoSuchPid = 0x7fffffffu;
    const auto read = read_process_details(kNoSuchPid, kProcessDetailDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.listed);
    // Where /proc may hide other accounts' processes, "no such file" says nothing about a live one,
    // so the answer is an unidentified row and never an exited pid. The host's own mount table is
    // judged here with the judge the reader uses.
    bool may_hide = false;
#if defined(__linux__)
    const auto mounts = sh::read_file_no_follow("/proc/self/mountinfo", sh::kMountInfoCap);
    may_hide = !mounts.ok() || sh::proc_visibility(mounts.data) != sh::ProcVisibility::visible;
#endif
    if (may_hide) {
        REQUIRE(read.list.rows.size() == 1);
        CHECK(read.list.rows[0].pid == kNoSuchPid);
        CHECK(read.list.unidentified == 1);
        CHECK(read.list.exited == 0);
    } else {
        CHECK(read.list.rows.empty());
        CHECK(read.list.exited == 1);
    }
}

#ifdef __APPLE__
TEST_CASE("a pid above INT_MAX is one exited process with no row",
          "[process_detail][process_detail_real][bounded_os_call][agent]") {
    const auto read = read_process_details(0xffffffffu, kProcessDetailDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.listed);
    CHECK(read.list.rows.empty());
    CHECK(read.list.exited == 1);
}
#endif

#ifndef _WIN32
// An allocated table size, in place of a count of open descriptors, fails both comparisons. The case
// is hidden from every shard (its tag starts with [.]) and runs alone through its own meson entry:
// no other test thread of the process opens or closes a descriptor between the three reads, so the
// counts are exact.
TEST_CASE("the handle count follows this process's real descriptors", "[.][process_detail_fd]") {
    const yuzu::agent::ScopedFd base{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    REQUIRE(base.valid());
    const auto handles = [] {
        const auto self = own_row(read_process_details(own_pid(), kProcessDetailDeadline));
        REQUIRE(self.handles.has_value());
        return *self.handles;
    };
    const std::uint64_t before = handles();
    std::uint64_t during = 0;
    {
        std::array<yuzu::agent::ScopedFd, 8> extra;
        for (auto& fd : extra) {
            fd = yuzu::agent::ScopedFd{::dup(base.get())};
            REQUIRE(fd.valid());
        }
        during = handles();
    }
    CHECK(during == before + 8);
    CHECK(handles() == before);
}
#endif

TEST_CASE("read_process_image_path answers this process's own executable",
          "[process_detail][bounded_os_call][agent]") {
    const auto spent = read_process_image_path(own_pid(), 0ms);
    CHECK(spent.status == BoundedStatus::TimedOut);
    CHECK(spent.path.empty());

    const auto read = read_process_image_path(own_pid(), kProcessImagePathDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
#ifdef __APPLE__
    std::array<char, 4096> self{};
    auto size = static_cast<std::uint32_t>(self.size());
    REQUIRE(::_NSGetExecutablePath(self.data(), &size) == 0);
    CHECK(std::filesystem::equivalent(read.path, self.data()));
#else
    CHECK(read.path.empty());
#endif
}

