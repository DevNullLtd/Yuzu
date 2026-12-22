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
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kProcessDetailDeadline;
using yuzu::agent::ProcessDetailRead;
using yuzu::agent::read_process_details;
using yuzu::agent::read_process_details_for_test;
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

#ifndef _WIN32
// An allocated table size, in place of a count of open descriptors, fails both comparisons.
TEST_CASE("the handle count follows this process's real descriptors",
          "[process_detail][process_detail_fd][bounded_os_call][agent]") {
    const yuzu::agent::ScopedFd base{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    REQUIRE(base.valid());
    const auto handles = [] {
        const auto self = own_row(read_process_details(std::nullopt, kProcessDetailDeadline));
        REQUIRE(self.handles.has_value());
        return *self.handles;
    };
    // Other threads of this process open and close descriptors too, so a measurement counts only
    // when the listings on both sides of it agree. A reader that leaks a descriptor, or closes one
    // it does not own, moves the count on every attempt: that fails.
    constexpr int kAttempts = 5;
    int rose = 0;
    std::set<std::int64_t> deltas;
    for (int attempt = 0; attempt < kAttempts; ++attempt) {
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
        const auto delta = static_cast<std::int64_t>(handles() - before);
        if (delta == 0) {
            CHECK(during == before + 8);
            return;
        }
        rose += delta > 0 ? 1 : 0;
        deltas.insert(delta);
    }
    CAPTURE(rose, deltas.size(), *deltas.begin(), *deltas.rbegin());
    REQUIRE(rose < kAttempts);
    REQUIRE(deltas.size() > 1);
    SKIP("this process's descriptor count did not hold still for one measurement");
}
#endif
