/**
 * test_open_descriptor_read.cpp -- yuzu::agent::read_open_descriptors (open_descriptor_read.hpp).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so the one
 * that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering
 * comes from promises; anything an abandonable reader touches is captured BY VALUE. The
 * real-process cases ask the shipped reader about this process, a held-unreaped child and a pid
 * that cannot exist: what the OS answers for each is the property under test and no fixture stands
 * in for it.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, descriptors and a child process): the
 * deadline on a detached worker is the property under test (one 200 ms wait); the real listing of
 * one pid needs a handful of real descriptors (a temp file, a pipe, three sockets, /dev/null) and
 * one forked child that exits at once; neither reads a /proc or libproc table of the whole host. On
 * Windows the listing of this process takes the host's handle and process snapshots, which is what
 * is under test, with a temp file, NUL, a socket and a named pipe one test thread reads from.
 */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h> // before windows.h
#include <ws2tcpip.h>

#include "guard_win_handle.hpp" // agents/core/src
#endif

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/open_descriptor_read.hpp>

#include "open_descriptor_read_seam.hpp"
#include <bounded_wait.hpp> // time_budget_spent (agents/shared)
#include "test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <fstream>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <yuzu/agent/scoped_fd.hpp>

#include <posix_secure_read.hpp>
#include <proc_visibility.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::OpenDescriptorRead;
using yuzu::agent::read_open_descriptors;
using yuzu::agent::read_open_descriptors_for_test;
namespace sh = yuzu::shared;

// The numbers ADR-3012 states (D1 the process cap, D5 the name cap, D6 the list caps, the table caps
// and the deadline) and the ADR-3008 paragraph repeats. A change to one is a change to those
// documents, and it fails here until the code and the documents agree.
static_assert(sh::kMaxProcessDetailRows == 16384);
static_assert(sh::kMaxDescriptorsPerProcess == 65536);
static_assert(sh::kMaxDescriptorRows == 262144);
static_assert(sh::kMaxDescriptorNameBytes == std::size_t{32} * 1024 * 1024);
static_assert(sh::kDescriptorNameCap == 4096);
static_assert(sh::kProcNetTableCap == std::size_t{8} * 1024 * 1024);
static_assert(sh::kMountInfoCap == std::size_t{1} * 1024 * 1024);
static_assert(yuzu::agent::kOpenDescriptorsDeadline == 30000ms);

// A documented cap is clamped: above it the cap, at it the cap, under zero zero.
static_assert(yuzu::agent::clamp_open_descriptors_deadline(31s) == 30s);
static_assert(yuzu::agent::clamp_open_descriptors_deadline(std::chrono::milliseconds::max()) == 30s);
static_assert(yuzu::agent::clamp_open_descriptors_deadline(30000ms) == 30000ms);
static_assert(yuzu::agent::clamp_open_descriptors_deadline(5ms) == 5ms);
static_assert(yuzu::agent::clamp_open_descriptors_deadline(0ms) == 0ms);
static_assert(yuzu::agent::clamp_open_descriptors_deadline(-1ms) == 0ms);
static_assert(yuzu::agent::clamp_open_descriptors_deadline(std::chrono::milliseconds::min()) == 0ms);

namespace {

sh::OpenDescriptorList listed_with_one_process() {
    sh::OpenDescriptorList list;
    list.outcome = sh::ListOutcome::listed;
    sh::ProcessDescriptors process;
    process.pid = 7;
    process.outcome = sh::ProcessOutcome::complete;
    list.processes.push_back(std::move(process));
    return list;
}

} // namespace

// libproc takes a signed `int` pid: a number above INT_MAX is never passed to it.
static_assert(sh::mac_pid_in_range(0));
static_assert(sh::mac_pid_in_range(0x7fffffffu));
static_assert(!sh::mac_pid_in_range(0x80000000u));
static_assert(!sh::mac_pid_in_range(0xffffffffu));

#ifdef __APPLE__
TEST_CASE("a pid above INT_MAX is one exited entry with no rows",
          "[open_descriptors][open_descriptors_real][bounded_os_call][agent]") {
    const auto read = read_open_descriptors(0xffffffffu, yuzu::agent::kOpenDescriptorsDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.processes.size() == 1);
    CHECK(read.list.processes[0].outcome == sh::ProcessOutcome::exited);
    CHECK(read.list.processes[0].rows.empty());
}
#endif

TEST_CASE("a default OpenDescriptorRead is not a listing", "[open_descriptors][bounded_os_call][agent]") {
    const OpenDescriptorRead read;
    CHECK(read.status != BoundedStatus::Completed);
    CHECK(read.list.outcome == sh::ListOutcome::failed);
    CHECK(read.list.list_error == 0);
    CHECK(read.list.processes.empty());
}

TEST_CASE("the time budget is spent at three quarters of the deadline",
          "[open_descriptors][bounded_os_call][agent]") {
    const auto t0 = std::chrono::steady_clock::time_point{};
    const auto at = [&](std::chrono::milliseconds elapsed, std::chrono::milliseconds deadline) {
        return sh::time_budget_spent(t0, deadline, t0 + elapsed);
    };
    CHECK_FALSE(at(749ms, 1000ms));
    CHECK(at(750ms, 1000ms));
    CHECK(at(1000ms, 1000ms));
    CHECK(at(0ms, 0ms)); // a spent deadline takes no work
    CHECK_FALSE(at(0ms, 1ms));
    CHECK(at(1ms, 1ms));
    // No deadline overflows the comparison: the largest one is not spent after an hour.
    CHECK_FALSE(at(1h, std::chrono::milliseconds::max()));
}

TEST_CASE("read_open_descriptors_for_test hands back the injected list as Completed",
          "[open_descriptors][bounded_os_call][agent]") {
    const auto read = read_open_descriptors_for_test(5000ms, [] { return listed_with_one_process(); });
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(read.list.outcome == sh::ListOutcome::listed);
    REQUIRE(read.list.processes.size() == 1);
    CHECK(read.list.processes[0].pid == 7);
}

// The driver's spent-budget rule: no wait, no reader, and the production slot stays free.
TEST_CASE("a spent deadline lists nothing and keeps the slot free",
          "[open_descriptors][bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto spent = read_open_descriptors_for_test(0ms, [calls] {
        ++*calls;
        return listed_with_one_process();
    });
    CHECK(spent.status == BoundedStatus::TimedOut);
    CHECK(spent.list.outcome == sh::ListOutcome::failed); // never "listed, nothing found"
    CHECK(spent.list.processes.empty());
    CHECK(calls->load() == 0);
    CHECK(read_open_descriptors_for_test(5000ms, [] { return listed_with_one_process(); }).status ==
          BoundedStatus::Completed);
}

TEST_CASE("a negative deadline to the real call starts nothing and answers TimedOut",
          "[open_descriptors][bounded_os_call][agent]") {
    const auto read = read_open_descriptors(std::nullopt, -5ms);
    CHECK(read.status == BoundedStatus::TimedOut);
    CHECK(read.list.outcome == sh::ListOutcome::failed);
    CHECK(read.list.processes.empty());
}

TEST_CASE("a never-returning descriptor reader times out, then Abandoned, then recovers",
          "[open_descriptors][bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<sh::OpenDescriptorList()> stalled = [opened = gate.get_future().share(), entered,
                                                              calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return listed_with_one_process();
    };

    const auto first = read_open_descriptors_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.list.outcome == sh::ListOutcome::failed);
    CHECK(first.list.processes.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_open_descriptors_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);
    // The shipped function shares the slot: it answers Abandoned and starts no reader of its own.
    const auto shipped = read_open_descriptors(std::nullopt, 5000ms);
    CHECK(shipped.status == BoundedStatus::Abandoned);
    CHECK(shipped.list.outcome == sh::ListOutcome::failed);
    CHECK(shipped.list.processes.empty());

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_open_descriptors_for_test(5000ms, [] { return listed_with_one_process(); }).status ==
               BoundedStatus::Completed;
    }));
}

#ifdef _WIN32

namespace {

using Handle = yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_>;

const sh::OpenDescriptor* row_numbered(const sh::ProcessDescriptors& process, std::uint64_t value) {
    const auto it =
        std::find_if(process.rows.begin(), process.rows.end(),
                     [value](const sh::OpenDescriptor& r) { return r.number == value; });
    return it == process.rows.end() ? nullptr : &*it;
}

std::uint64_t value_of(const Handle& handle) {
    return reinterpret_cast<std::uintptr_t>(handle.get());
}

/// Winsock for the life of one case.
struct Winsock {
    WSADATA data{};
    const bool ok{::WSAStartup(MAKEWORD(2, 2), &data) == 0};
    ~Winsock() {
        if (ok)
            ::WSACleanup();
    }
};

} // namespace

TEST_CASE("a real Windows listing of this process names its File handles, and reads none",
          "[open_descriptors][open_descriptors_real][bounded_os_call][agent]") {
    const Winsock winsock;
    REQUIRE(winsock.ok);
    const auto list_self = [] {
        return read_open_descriptors(static_cast<std::uint32_t>(::GetCurrentProcessId()),
                                     yuzu::agent::kOpenDescriptorsDeadline);
    };

    const auto path = yuzu::test::unique_temp_path("yuzu_test_open_descriptors-");
    yuzu::test::ScopeExit remove_file{[&] {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }};
    const Handle file{::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                                    nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file);
    // A duplicate shares the file object, so anything read through it would move this offset, which
    // is left between bytes there are to read.
    DWORD stored = 0;
    REQUIRE(::WriteFile(file.get(), "abc", 3, &stored, nullptr));
    REQUIRE(::SetFilePointer(file.get(), 1, nullptr, FILE_BEGIN) == 1);
    // A pipe holding one byte nobody has read: it is still there after the listing.
    HANDLE unread_read = nullptr;
    HANDLE unread_write = nullptr;
    REQUIRE(::CreatePipe(&unread_read, &unread_write, nullptr, 0));
    const Handle unread{unread_read};
    const Handle unread_end{unread_write};
    REQUIRE(::WriteFile(unread_end.get(), "u", 1, &stored, nullptr));
    const Handle null_device{::CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           nullptr, OPEN_EXISTING, 0, nullptr)};
    REQUIRE(null_device);

    const SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(listener != INVALID_SOCKET);
    yuzu::test::ScopeExit close_listener{[listener] { ::closesocket(listener); }};
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0);
    REQUIRE(::listen(listener, 1) == 0);
    int length = sizeof address;
    REQUIRE(::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const std::uint16_t port = ntohs(address.sin_port);

    // A first listing. The probe threads left once its own have ended are the host's (objects that
    // never answer): the case is judged against them and assumes none.
    // The first listing has no stalled handle in it: its time is the healthy one, judged against the
    // 7,500 ms mark the reader's budget keeps clear of (ADR-3008).
    const auto healthy_start = std::chrono::steady_clock::now();
    REQUIRE(list_self().status == BoundedStatus::Completed);
    CHECK(std::chrono::steady_clock::now() - healthy_start < 7500ms);
    const std::size_t baseline = yuzu::agent::parked_descriptor_probes_for_test(2s, 0);

    // A synchronous pipe end with a read pending on another thread: a query on it waits.
    const std::wstring pipe_name = L"\\\\.\\pipe\\" + path.filename().wstring();
    Handle server{::CreateNamedPipeW(pipe_name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1,
                                     512, 512, 0, nullptr)};
    REQUIRE(server);
    const Handle client{::CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                      OPEN_EXISTING, 0, nullptr)};
    REQUIRE(client);
    char received = 0;
    std::promise<void> read_done;
    auto read_done_f = read_done.get_future();
    std::thread reader([&] {
        DWORD got = 0;
        ::ReadFile(server.get(), &received, 1, &got, nullptr);
        read_done.set_value();
    });
    bool written = false;
    const auto write_byte = [&] {
        DWORD put = 0;
        written = written || ::WriteFile(client.get(), "x", 1, &put, nullptr);
    };
    // The reader is released and joined however the case ends.
    yuzu::test::ScopeExit join_reader{[&] {
        write_byte();
        reader.join();
    }};
    REQUIRE(yuzu::test::spin_until([&] {
        BOOL pending = FALSE;
        return ::GetThreadIOPendingFlag(reinterpret_cast<HANDLE>(reader.native_handle()),
                                        &pending) &&
               pending;
    }));

    // A query on the busy end waits for the read. A listing that ran before the reader was inside
    // ReadFile is answered for it, so list again, a fixed number of times.
    auto read = list_self();
    const auto busy_stalled = [&] {
        if (read.status != BoundedStatus::Completed || read.list.processes.size() != 1)
            return false;
        const auto* row = row_numbered(read.list.processes[0], value_of(server));
        return row != nullptr && row->kind == sh::DescriptorKind::other;
    };
    for (int again = 0; again < 3 && !busy_stalled(); ++again)
        read = list_self();
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.outcome == sh::ListOutcome::listed);
    REQUIRE(read.list.processes.size() == 1);
    const auto& self = read.list.processes[0];
    CHECK((self.outcome == sh::ProcessOutcome::complete ||
           self.outcome == sh::ProcessOutcome::partial_enumeration_error));
    CHECK(self.start_token != 0);
    CHECK(read.list.endpoint_tables_complete);

    const auto* f = row_numbered(self, value_of(file));
    REQUIRE(f != nullptr);
    CHECK(f->kind == sh::DescriptorKind::file);
    CHECK(f->link_state == sh::LinkState::linked);
    // A disk file carries its NTFS file index: it is what a later hash compares to refuse a reused
    // descriptor, so a zero here would leave every disk file unproven.
    CHECK(f->object_id != 0);
    REQUIRE(f->name.has_value());
    CHECK(f->name->ends_with(path.filename().string()));

    const auto* n = row_numbered(self, value_of(null_device));
    REQUIRE(n != nullptr);
    CHECK(n->kind == sh::DescriptorKind::device);
    REQUIRE(n->name.has_value());
    CHECK(*n->name == "\\Device\\Null");

    const auto* s = row_numbered(self, listener);
    REQUIRE(s != nullptr);
    CHECK(s->kind == sh::DescriptorKind::socket);
    CHECK(s->endpoint_state == sh::EndpointState::pid_only);
    CHECK(std::any_of(self.pid_endpoints.begin(), self.pid_endpoints.end(), [&](std::uint32_t i) {
        const auto& e = read.list.endpoints.at(i);
        return e.proto == "tcp" && e.local_addr == "127.0.0.1" && e.local_port == port &&
               e.state == "LISTEN" && e.remote_addr == "0.0.0.0" && e.remote_port == 0;
    }));

    // The busy end did not answer: a stalled `other` row, and the process says so.
    const auto* p = row_numbered(self, value_of(server));
    REQUIRE(p != nullptr);
    REQUIRE(p->kind == sh::DescriptorKind::other);
    REQUIRE(self.stalled >= 1);
    // And its probe is parked in the query on that pipe, so the release below is what ends it.
    CHECK(yuzu::agent::parked_descriptor_probes_for_test(0ms, baseline) > baseline);

    // Describing is not reading: the pending read gets the byte written after the listing.
    write_byte();
    REQUIRE(read_done_f.wait_for(10s) == std::future_status::ready);
    CHECK(received == 'x');
    CHECK(::SetFilePointer(file.get(), 0, nullptr, FILE_CURRENT) == 1);
    DWORD available = 0;
    CHECK(::PeekNamedPipe(unread.get(), nullptr, 0, nullptr, &available, nullptr));
    CHECK(available == 1);
    // The pipe's probe has ended, so its duplicate is closed: with this handle closed too, the
    // server end has no holder and the client's write has nobody to reach.
    const std::size_t remaining = yuzu::agent::parked_descriptor_probes_for_test(10s, baseline);
    CHECK(remaining <= baseline);
    if (remaining == baseline) {
        server.reset();
        DWORD put = 0;
        const BOOL sent = ::WriteFile(client.get(), "x", 1, &put, nullptr);
        const DWORD error = sent ? ERROR_SUCCESS : ::GetLastError();
        CHECK(error == ERROR_NO_DATA);
    }
}

TEST_CASE("a pid no process has is exited, and the System process never reads complete and empty",
          "[open_descriptors][open_descriptors_real][bounded_os_call][agent]") {
    const auto absent = read_open_descriptors(0x7fffffffu, yuzu::agent::kOpenDescriptorsDeadline);
    REQUIRE(absent.status == BoundedStatus::Completed);
    CHECK(absent.list.outcome == sh::ListOutcome::listed);
    REQUIRE(absent.list.processes.size() == 1);
    CHECK(absent.list.processes[0].outcome == sh::ProcessOutcome::exited);
    CHECK(absent.list.processes[0].rows.empty());

    const auto system = read_open_descriptors(4u, yuzu::agent::kOpenDescriptorsDeadline);
    REQUIRE(system.status == BoundedStatus::Completed);
    REQUIRE(system.list.processes.size() == 1);
    const auto& p = system.list.processes[0];
    // Refused for a caller without the right to its handles, rows otherwise.
    CHECK(((p.outcome == sh::ProcessOutcome::refused && p.rows.empty()) || !p.rows.empty()));
}

#else

namespace {

const sh::OpenDescriptor* row_numbered(const sh::ProcessDescriptors& process, int fd) {
    const auto it = std::find_if(process.rows.begin(), process.rows.end(), [fd](const sh::OpenDescriptor& r) {
        return r.number == static_cast<std::uint64_t>(fd);
    });
    return it == process.rows.end() ? nullptr : &*it;
}

/// A bound 127.0.0.1 datagram or stream socket; the port the kernel chose.
struct LocalSocket {
    yuzu::agent::ScopedFd fd;
    std::uint16_t port{0};
    sockaddr_in addr{};
};

LocalSocket local_socket(int type) {
    LocalSocket s;
    s.fd.reset(::socket(AF_INET, type, 0));
    REQUIRE(s.fd.valid());
    s.addr.sin_family = AF_INET;
    s.addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    s.addr.sin_port = 0;
    REQUIRE(::bind(s.fd.get(), reinterpret_cast<sockaddr*>(&s.addr), sizeof s.addr) == 0);
    socklen_t len = sizeof s.addr;
    REQUIRE(::getsockname(s.fd.get(), reinterpret_cast<sockaddr*>(&s.addr), &len) == 0);
    s.port = ntohs(s.addr.sin_port);
    return s;
}

} // namespace

TEST_CASE("a real listing of this process names each kind of descriptor it holds, and reads none",
          "[open_descriptors][open_descriptors_real][bounded_os_call][agent]") {
    // A regular file at offset 5, a pipe holding 4 unread bytes, a listener, a connected UDP
    // socket, a UNIX socket and /dev/null.
    const auto path = yuzu::test::unique_temp_path("yuzu_test_open_descriptors-");
    yuzu::test::ScopeExit remove_file{[&] {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }};
    yuzu::agent::ScopedFd file(::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600));
    REQUIRE(file.valid());
    REQUIRE(::write(file.get(), "0123456789abcdef", 16) == 16);
    REQUIRE(::lseek(file.get(), 5, SEEK_SET) == 5);

    int pipe_ends[2];
    REQUIRE(::pipe(pipe_ends) == 0);
    yuzu::agent::ScopedFd pipe_read(pipe_ends[0]), pipe_write(pipe_ends[1]);
    REQUIRE(::write(pipe_write.get(), "wxyz", 4) == 4);

    LocalSocket listener = local_socket(SOCK_STREAM);
    REQUIRE(::listen(listener.fd.get(), 1) == 0);
    LocalSocket peer = local_socket(SOCK_DGRAM);
    LocalSocket caller = local_socket(SOCK_DGRAM);
    REQUIRE(::connect(caller.fd.get(), reinterpret_cast<sockaddr*>(&peer.addr), sizeof peer.addr) == 0);

    int pair[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    yuzu::agent::ScopedFd unix_a(pair[0]), unix_b(pair[1]);
    yuzu::agent::ScopedFd null_device(::open("/dev/null", O_RDONLY));
    REQUIRE(null_device.valid());

    const auto read = read_open_descriptors(static_cast<std::uint32_t>(::getpid()),
                                            yuzu::agent::kOpenDescriptorsDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.outcome == sh::ListOutcome::listed);
    REQUIRE(read.list.processes.size() == 1);
    const auto& self = read.list.processes[0];
    REQUIRE(self.pid == static_cast<std::uint32_t>(::getpid()));
    REQUIRE(self.outcome == sh::ProcessOutcome::complete);
    CHECK(self.start_token != 0);
    CHECK(read.list.endpoint_tables_complete);

    const auto* f = row_numbered(self, file.get());
    REQUIRE(f != nullptr);
    CHECK(f->kind == sh::DescriptorKind::file);
    CHECK(f->link_state == sh::LinkState::linked);
    REQUIRE(f->name.has_value());
    CHECK(*f->name == std::filesystem::canonical(path).string());

    for (const int pipe_fd : {pipe_read.get(), pipe_write.get()}) {
        const auto* p = row_numbered(self, pipe_fd);
        REQUIRE(p != nullptr);
        CHECK(p->kind == sh::DescriptorKind::pipe);
        REQUIRE(p->name.has_value());
        // ADR-3012 D7: Linux names a pipe with the kernel's own label, which carries the row's own
        // inode; macOS gives a pipe no name.
#if defined(__APPLE__)
        CHECK(p->name->empty());
#else
        CHECK(*p->name == "pipe:[" + std::to_string(p->object_id) + "]");
#endif
    }

    const auto* l = row_numbered(self, listener.fd.get());
    REQUIRE(l != nullptr);
    CHECK(l->kind == sh::DescriptorKind::socket);
    REQUIRE(l->endpoint_state == sh::EndpointState::joined);
    REQUIRE(l->endpoint_index < read.list.endpoints.size());
    const auto& listening = read.list.endpoints[l->endpoint_index];
    CHECK(listening.local_addr == "127.0.0.1");
    CHECK(listening.local_port == listener.port);
    CHECK(listening.state == "LISTEN");

    const auto* u = row_numbered(self, caller.fd.get());
    REQUIRE(u != nullptr);
    CHECK(u->kind == sh::DescriptorKind::socket);
    REQUIRE(u->endpoint_state == sh::EndpointState::joined);
    REQUIRE(u->endpoint_index < read.list.endpoints.size());
    const auto& datagram = read.list.endpoints[u->endpoint_index];
    CHECK(datagram.local_port == caller.port);
    CHECK(datagram.remote_addr == "127.0.0.1");
    CHECK(datagram.remote_port == peer.port);
    CHECK(datagram.state.empty()); // UDP has no state name

    // A UNIX-domain socket is in none of the four tables Linux reads (`not_in_tables`: not proof of
    // not-IP); libproc names its family on macOS (`not_ip`).
#if defined(__APPLE__)
    constexpr auto kUnixState = sh::EndpointState::not_ip;
#else
    constexpr auto kUnixState = sh::EndpointState::not_in_tables;
#endif
    for (const int unix_fd : {unix_a.get(), unix_b.get()}) {
        const auto* x = row_numbered(self, unix_fd);
        REQUIRE(x != nullptr);
        CHECK(x->kind == sh::DescriptorKind::socket);
        CHECK(x->endpoint_state == kUnixState);
    }

    const auto* n = row_numbered(self, null_device.get());
    REQUIRE(n != nullptr);
    CHECK(n->kind == sh::DescriptorKind::device);
    REQUIRE(n->name.has_value());
    CHECK(*n->name == "/dev/null");

    // Describing is not reading: the pipe still delivers its bytes and the file kept its offset.
    char bytes[8] = {};
    REQUIRE(::read(pipe_read.get(), bytes, sizeof bytes) == 4);
    CHECK(std::string(bytes, 4) == "wxyz");
    CHECK(::lseek(file.get(), 0, SEEK_CUR) == 5);
}

TEST_CASE("a pid that cannot exist is one exited entry with no rows",
          "[open_descriptors][open_descriptors_real][bounded_os_call][agent]") {
    const auto read = read_open_descriptors(0x7fffffffu, yuzu::agent::kOpenDescriptorsDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(read.list.outcome == sh::ListOutcome::listed);
    REQUIRE(read.list.processes.size() == 1);
    CHECK(read.list.processes[0].pid == 0x7fffffffu);
    // ADR-3012 D4: "no such file" is `exited` only where /proc shows every account's processes. On a
    // hidepid=2 mount, or one whose options cannot be read, the same answer is `unreadable`; those
    // outcomes are pinned with controlled mount text in test_open_descriptors_linux.cpp. The host's
    // own mount table is judged here with the judge the reader uses.
    auto expected = sh::ProcessOutcome::exited;
#if defined(__linux__)
    const auto mounts = sh::read_file_no_follow("/proc/self/mountinfo", sh::kMountInfoCap);
    if (!mounts.ok() || sh::proc_visibility(mounts.data) != sh::ProcVisibility::visible)
        expected = sh::ProcessOutcome::unreadable;
#endif
    CHECK(read.list.processes[0].outcome == expected);
    CHECK(read.list.processes[0].rows.empty());
}

TEST_CASE("a child that has exited and is not yet reaped is one exited entry with no rows",
          "[open_descriptors][open_descriptors_real][bounded_os_call][agent]") {
    const pid_t child = ::fork();
    if (child == 0)
        ::_exit(0); // nothing else runs in the forked copy
    REQUIRE(child > 0);
    bool reaped = false;
    yuzu::test::ScopeExit reap{[&] {
        if (!reaped)
            ::waitpid(child, nullptr, 0);
    }};
    // Wait for the exit without reaping it: the pid stays a zombie until waitpid.
    siginfo_t info{};
    REQUIRE(::waitid(P_PID, static_cast<id_t>(child), &info, WEXITED | WNOWAIT) == 0);

    const auto read = read_open_descriptors(static_cast<std::uint32_t>(child),
                                            yuzu::agent::kOpenDescriptorsDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.processes.size() == 1);
    CHECK(read.list.processes[0].pid == static_cast<std::uint32_t>(child));
    CHECK(read.list.processes[0].outcome == sh::ProcessOutcome::exited);
    CHECK(read.list.processes[0].rows.empty());

    CHECK(::waitpid(child, nullptr, 0) == child);
    reaped = true;
}

#if defined(__linux__)

// The real Linux binding over a directory shaped like /proc/<pid>: a `stat` file and an `fd`
// directory of links to real files, so the walk, the link read and the statx are the production
// calls. Temp files under the yuzu_test_ prefix, no process and no timing.
namespace {

struct PidDirFixture {
    yuzu::test::TempDir root{"yuzu_test_open_fd_"};
    std::filesystem::path pid_dir() const { return root.path / "pid"; }
    std::filesystem::path fd_dir() const { return pid_dir() / "fd"; }

    PidDirFixture() {
        std::filesystem::create_directories(fd_dir());
        std::ofstream{pid_dir() / "stat"}
            << "4242 (bash) S 4200 4242 4100 34816 4242 4194304 100 0 0 0 250 50 0 0 20 0 1 0 "
               "987654 12345678 100 18446744073709551615 1 1\n";
        for (const char* name : {"target_a", "target_b"})
            std::ofstream{root.path / name} << name;
        std::filesystem::create_symlink(root.path / "target_a", fd_dir() / "3");
        std::filesystem::create_symlink(root.path / "target_b", fd_dir() / "4");
    }

    yuzu::agent::ScopedFd open_pid_dir() const {
        return yuzu::agent::ScopedFd(::open(pid_dir().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    }
};

std::vector<std::uint64_t> numbers_of(const sh::ProcessDescriptors& process) {
    std::vector<std::uint64_t> out;
    for (const auto& row : process.rows)
        out.push_back(row.number);
    return out;
}

// The seam's hook is a plain function: the fixture it acts on is named here.
const PidDirFixture* g_hook_fixture = nullptr;

// A removed directory cannot fail the walk: glibc's readdir reads the ENOENT of getdents on a directory
// that is gone as its end, on every filesystem. getdents on a descriptor that is not a directory answers
// ENOTDIR, which readdir passes on, so the hook puts a regular file over the descriptor the reader holds
// (found by the device and inode of the fixture's fd directory).
void replace_the_held_fd_directory_with_a_file() {
    struct stat directory {};
    if (::stat(g_hook_fixture->fd_dir().c_str(), &directory) != 0)
        return;
    yuzu::agent::ScopedFd file(::open((g_hook_fixture->pid_dir() / "stat").c_str(), O_RDONLY | O_CLOEXEC));
    if (!file.valid())
        return;
    for (int fd = 0; fd < 1024; ++fd) {
        struct stat held {};
        if (fd != file.get() && ::fstat(fd, &held) == 0 && S_ISDIR(held.st_mode) &&
            held.st_dev == directory.st_dev && held.st_ino == directory.st_ino) {
            ::dup2(file.get(), fd);
            return;
        }
    }
}

void swap_the_fd_directory_for_a_link() {
    std::error_code ec;
    const auto other = g_hook_fixture->root.path / "other_fd";
    std::filesystem::create_directories(other, ec);
    std::filesystem::create_symlink(g_hook_fixture->root.path / "target_a", other / "9", ec);
    std::filesystem::rename(g_hook_fixture->fd_dir(), g_hook_fixture->pid_dir() / "fd_held", ec);
    std::filesystem::create_directory_symlink(other, g_hook_fixture->fd_dir(), ec);
}

} // namespace

TEST_CASE("the real Linux binding lists a directory shaped like /proc/<pid>",
          "[open_descriptors][open_descriptors_real][agent]") {
    const PidDirFixture fixture;
    const auto pid_fd = fixture.open_pid_dir();
    REQUIRE(pid_fd.valid());
    const auto p = yuzu::agent::read_linux_descriptors_at_for_test(pid_fd.get(), 4242, nullptr);
    CHECK(p.outcome == sh::ProcessOutcome::complete);
    CHECK(p.error == 0);
    auto numbers = numbers_of(p);
    std::sort(numbers.begin(), numbers.end());
    CHECK(numbers == std::vector<std::uint64_t>{3, 4});
}

TEST_CASE("a descriptor directory that stops being a directory after its open is a failed walk with its errno (#10231)",
          "[open_descriptors][open_descriptors_real][agent]") {
    const PidDirFixture fixture;
    g_hook_fixture = &fixture;
    const auto pid_fd = fixture.open_pid_dir();
    REQUIRE(pid_fd.valid());
    const auto p = yuzu::agent::read_linux_descriptors_at_for_test(pid_fd.get(), 4242,
                                                                   replace_the_held_fd_directory_with_a_file);
    CHECK(p.outcome == sh::ProcessOutcome::partial_enumeration_error);
    CHECK(p.error == ENOTDIR);
    CHECK(p.rows.empty());
}

TEST_CASE("a descriptor directory swapped for a link after its open changes no row (#10231)",
          "[open_descriptors][open_descriptors_real][agent]") {
    const PidDirFixture fixture;
    g_hook_fixture = &fixture;
    const auto pid_fd = fixture.open_pid_dir();
    REQUIRE(pid_fd.valid());
    const auto p = yuzu::agent::read_linux_descriptors_at_for_test(
        pid_fd.get(), 4242, swap_the_fd_directory_for_a_link);
    REQUIRE(std::filesystem::is_symlink(fixture.fd_dir())); // the swap happened
    CHECK(p.outcome == sh::ProcessOutcome::complete);
    auto numbers = numbers_of(p);
    std::sort(numbers.begin(), numbers.end());
    CHECK(numbers == std::vector<std::uint64_t>{3, 4}); // the held directory, never descriptor 9
}

TEST_CASE("a descriptor directory that is a link when the reader opens it is refused (#10231)",
          "[open_descriptors][open_descriptors_real][agent]") {
    const PidDirFixture fixture;
    std::filesystem::rename(fixture.fd_dir(), fixture.pid_dir() / "fd_held");
    std::filesystem::create_directory_symlink(fixture.pid_dir() / "fd_held", fixture.fd_dir());
    const auto pid_fd = fixture.open_pid_dir();
    REQUIRE(pid_fd.valid());
    const int expected = sh::open_dir_no_follow_at(pid_fd.get(), "fd").err; // the helper's own errno
    REQUIRE(expected != 0);
    const auto p = yuzu::agent::read_linux_descriptors_at_for_test(pid_fd.get(), 4242, nullptr);
    CHECK(p.outcome == sh::ProcessOutcome::unreadable);
    CHECK(p.error == expected);
    CHECK(p.rows.empty());
}

#endif

#endif
