#include <catch2/catch_test_macros.hpp>
#include "connection_decode.hpp"
#include "processes_connection_row.hpp"
#include <yuzu/agent/connection_evidence.hpp>
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <yuzu/agent/scoped_fd.hpp>
#endif
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

TEST_CASE("Socket enrichment requires one stable process instance", "[agent][connections]") {
    using namespace yuzu::connections;
    yuzu::shared::ProcessDetailList list;
    list.listed = true;
    auto& first = list.rows.emplace_back();
    first.pid = 72;
    first.name = "service";
    REQUIRE_FALSE(find_process(list, 72));
    first.start_token = std::uint64_t{101};
    REQUIRE(find_process(list, 72) == &first);
    auto after = first;
    REQUIRE(same_instance(&first, &after));
    REQUIRE_FALSE(same_instance(&first, nullptr));
    after.start_token = std::uint64_t{102};
    REQUIRE_FALSE(same_instance(&first, &after));
    after = first;
    after.name = "different";
    REQUIRE_FALSE(same_instance(&first, &after));
    after = first;
    ++after.pid;
    REQUIRE_FALSE(same_instance(&first, &after));
    list.listed = false;
    REQUIRE_FALSE(find_process(list, 72));
}

TEST_CASE("A destroy event only corroborates a unique complete perf tuple",
          "[agent][connections]") {
    using namespace yuzu::connections;
    Observation e{"perf",      "established", "tcp",         "127.0.0.1", 35000,
                  "127.0.0.1", 443,           "ESTABLISHED", 72};
    Observation d{"netlink", "destroy", "tcp", "127.0.0.1", 35000, "127.0.0.1", 443, "", 0};
    std::vector<Observation> rows{d, e};
    SECTION("arrival order does not transfer the PID") {
        mark_peer_matches(rows);
        REQUIRE(rows.front().pid == 0);
        REQUIRE(rows.back().source == "perf+netlink");
        return;
    }
    SECTION("peer differs") {
        rows.front().remote_port = 80;
    }
    SECTION("multiple destroys") {
        rows.push_back(d);
    }
    SECTION("multiple callers") {
        ++e.pid;
        rows.push_back(e);
    }
    SECTION("missing source port") {
        rows[0].local_port = rows[1].local_port = 0;
    }
    SECTION("attempt only") {
        rows[1].event = "attempt";
    }
    SECTION("address family differs") {
        rows[0].proto = "tcp6";
    }
    mark_peer_matches(rows);
    REQUIRE(rows[1].source == "perf");
    REQUIRE(rows.front().pid == 0);
}

TEST_CASE("Tracepoint protocol width follows the kernel version", "[agent][connections]") {
    using yuzu::connections::tracepoint_protocol_width;
    // One byte before Linux 5.6.
    REQUIRE(tracepoint_protocol_width("4.18.0-553.el8_10.x86_64") == 1);
    REQUIRE(tracepoint_protocol_width("5.4.0-200-generic") == 1);
    REQUIRE(tracepoint_protocol_width("5.5.19") == 1);
    // Two bytes from 5.6. Minor versions compare as numbers, not text.
    REQUIRE(tracepoint_protocol_width("5.6.0") == 2);
    REQUIRE(tracepoint_protocol_width("5.6-rc1") == 2);
    REQUIRE(tracepoint_protocol_width("5.14.0-687.10.1.el9_8.0.1.x86_64") == 2);
    REQUIRE(tracepoint_protocol_width("6.1.0") == 2);
    REQUIRE(tracepoint_protocol_width("7.0.0-48-generic") == 2);
    // An unreadable version never guesses a width.
    for (auto release : {"", "5", "5.", "5.x", "linux", ".6", "-5.6", "99999999999.1"})
        REQUIRE(tracepoint_protocol_width(release) == 0);
}

// ── Decoders: byte fixtures, so a wrong offset or a swapped column fails on every platform ──
namespace {
using Bytes = std::vector<unsigned char>;
template <typename T> void put(Bytes& to, std::size_t at, T value) {
    if (to.size() < at + sizeof(value))
        to.resize(at + sizeof(value));
    std::memcpy(to.data() + at, &value, sizeof(value));
}
void put_bytes(Bytes& to, std::size_t at, std::initializer_list<unsigned char> bytes) {
    if (to.size() < at + bytes.size())
        to.resize(at + bytes.size());
    std::copy(bytes.begin(), bytes.end(), to.begin() + static_cast<std::ptrdiff_t>(at));
}
constexpr std::initializer_list<unsigned char> kLocal6{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0,
                                                       0,    0, 0,    0,    0, 0, 0, 1};
constexpr std::initializer_list<unsigned char> kRemote6{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0,
                                                        0,    0, 0,    0,    0, 0, 0, 2};

// The format text of a Rocky 9 kernel (5.14.0-687). `protocol` is one byte wide before 5.6.
std::string sock_state_format(int protocol_width = 2) {
    return "name: inet_sock_set_state\nID: 1500\nformat:\n"
           "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
           "\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n"
           "\tfield:const void * skaddr;\toffset:8;\tsize:8;\tsigned:0;\n"
           "\tfield:int oldstate;\toffset:16;\tsize:4;\tsigned:1;\n"
           "\tfield:int newstate;\toffset:20;\tsize:4;\tsigned:1;\n"
           "\tfield:__u16 sport;\toffset:24;\tsize:2;\tsigned:0;\n"
           "\tfield:__u16 dport;\toffset:26;\tsize:2;\tsigned:0;\n"
           "\tfield:__u16 family;\toffset:28;\tsize:2;\tsigned:0;\n"
           "\tfield:__u16 protocol;\toffset:30;\tsize:" +
           std::to_string(protocol_width) +
           ";\tsigned:0;\n"
           "\tfield:__u8 saddr[4];\toffset:32;\tsize:4;\tsigned:0;\n"
           "\tfield:__u8 daddr[4];\toffset:36;\tsize:4;\tsigned:0;\n"
           "\tfield:__u8 saddr_v6[16];\toffset:40;\tsize:16;\tsigned:0;\n"
           "\tfield:__u8 daddr_v6[16];\toffset:56;\tsize:16;\tsigned:0;\n\n"
           "print fmt: \"family=%s\", REC->family\n";
}
// A perf sample body around that record: pid, tid, time, raw size, raw record.
Bytes sock_state_sample(std::uint32_t newstate, std::uint16_t family = 2) {
    Bytes b;
    put(b, 0, std::uint32_t{72});
    put(b, 4, std::uint32_t{73});
    put(b, 8, std::uint64_t{123456789});
    put(b, 16, std::uint32_t{76});
    constexpr std::size_t raw = 20;
    put(b, raw + 8, std::uint64_t{0xffff888812345678});
    put(b, raw + 16, std::uint32_t{9}); // oldstate: must not be read as newstate
    put(b, raw + 20, newstate);
    put(b, raw + 24, std::uint16_t{35000});
    put(b, raw + 26, std::uint16_t{443});
    put(b, raw + 28, family);
    put(b, raw + 30, std::uint16_t{6});
    put_bytes(b, raw + 32, {192, 0, 2, 1});
    put_bytes(b, raw + 36, {198, 51, 100, 2});
    put_bytes(b, raw + 40, kLocal6);
    put_bytes(b, raw + 56, kRemote6);
    b.resize(raw + 76);
    return b;
}
yuzu::connections::decode::SockState
event(std::uint64_t time, std::uint32_t pid, std::uint32_t state, std::uint64_t token,
      int local_port = 35000, std::string remote = "198.51.100.2") {
    return {time, token, pid, state, false, "192.0.2.1", std::move(remote), local_port, 443};
}
} // namespace

TEST_CASE("Kernel-Network TCP events decode from their payload bytes", "[agent][connections]") {
    using namespace yuzu::connections;
    Bytes v4;
    put(v4, 0, std::uint32_t{4321});
    put(v4, 4, std::uint32_t{60}); // size
    put_bytes(v4, 8, {198, 51, 100, 2});  // destination comes first
    put_bytes(v4, 12, {192, 0, 2, 1});
    put_bytes(v4, 16, {0x01, 0xbb, 0x88, 0xb8}); // 443, 35000, big endian
    Observation row;
    for (const auto& [id, name] : {std::pair{12, "connect"}, {13, "close"}, {15, "accept"}}) {
        REQUIRE(decode::etw_tcp(id, 0, v4.data(), v4.size(), row) == decode::Result::row);
        REQUIRE(row.source == "etw");
        REQUIRE(row.event == name);
        REQUIRE(row.proto == "tcp");
        REQUIRE(row.pid == 4321);
        REQUIRE(row.local_addr == "192.0.2.1");
        REQUIRE(row.local_port == 35000);
        REQUIRE(row.remote_addr == "198.51.100.2");
        REQUIRE(row.remote_port == 443);
    }
    REQUIRE(decode::etw_tcp(12, 0, v4.data(), v4.size() - 1, row) == decode::Result::malformed);
    REQUIRE(decode::etw_tcp(12, 1, v4.data(), v4.size(), row) == decode::Result::malformed);
    REQUIRE(decode::etw_tcp(12, 0, nullptr, 64, row) == decode::Result::malformed);
    REQUIRE(decode::etw_tcp(10, 0, v4.data(), v4.size(), row) == decode::Result::ignored);

    Bytes v6;
    put(v6, 0, std::uint32_t{4321});
    put_bytes(v6, 8, kRemote6);
    put_bytes(v6, 24, kLocal6);
    put_bytes(v6, 40, {0x01, 0xbb, 0x88, 0xb8});
    REQUIRE(decode::etw_tcp(28, 0, v6.data(), v6.size(), row) == decode::Result::row);
    REQUIRE(row.event == "connect");
    REQUIRE(row.proto == "tcp6");
    REQUIRE(row.local_addr == "2001:db8::1");
    REQUIRE(row.remote_addr == "2001:db8::2");
    REQUIRE(decode::etw_tcp(28, 0, v6.data(), v4.size(), row) == decode::Result::malformed);
}

TEST_CASE("Socket destroy messages decode from their bytes", "[agent][connections]") {
    using namespace yuzu::connections;
    const auto message = [](Bytes& b, unsigned char family) {
        const auto at = b.size();
        put(b, at, std::uint32_t{88});
        put(b, at + 4, std::uint16_t{20});
        put_bytes(b, at + 16, {family, 7, 0, 0, 0x88, 0xb8, 0x01, 0xbb});
        if (family == 10) {
            put_bytes(b, at + 24, kLocal6);
            put_bytes(b, at + 40, kRemote6);
        } else {
            put_bytes(b, at + 24, {192, 0, 2, 1});
            put_bytes(b, at + 40, {198, 51, 100, 2});
        }
        b.resize(at + 88);
    };
    Bytes b;
    message(b, 2);
    message(b, 1); // not an internet socket
    message(b, 10);
    std::vector<Observation> rows;
    REQUIRE(decode::netlink_destroys(b.data(), b.size(), rows));
    REQUIRE(rows.size() == 2);
    REQUIRE(rows[0].proto == "tcp");
    REQUIRE(rows[0].local_addr == "192.0.2.1");
    REQUIRE(rows[0].local_port == 35000);
    REQUIRE(rows[0].remote_addr == "198.51.100.2");
    REQUIRE(rows[0].remote_port == 443);
    REQUIRE(rows[0].pid == 0);
    REQUIRE(rows[1].proto == "tcp6");
    REQUIRE(rows[1].local_addr == "2001:db8::1");
    REQUIRE(rows[1].remote_addr == "2001:db8::2");
    rows.clear();
    REQUIRE_FALSE(decode::netlink_destroys(b.data(), b.size() - 1, rows));
    REQUIRE(rows.size() == 1); // what came before the cut survives
    put(b, 4, std::uint16_t{2}); // NLMSG_ERROR
    REQUIRE_FALSE(decode::netlink_destroys(b.data(), b.size(), rows));
    put(b, 4, std::uint16_t{20});
    put(b, 0, std::uint32_t{0}); // a zero length must not loop
    REQUIRE_FALSE(decode::netlink_destroys(b.data(), b.size(), rows));
}

TEST_CASE("Socket state samples decode through the kernel's own layout", "[agent][connections]") {
    using namespace yuzu::connections;
    std::istringstream format(sock_state_format());
    const auto layout = decode::sock_state_layout(format, 2);
    REQUIRE(layout);
    decode::SockState s;
    auto b = sock_state_sample(decode::kSynSent);
    REQUIRE(decode::sock_state(*layout, b.data(), b.size(), s) == decode::Result::row);
    REQUIRE(s.pid == 72); // the process, not the thread
    REQUIRE(s.time_ns == 123456789);
    REQUIRE(s.token == 0xffff888812345678);
    REQUIRE(s.state == decode::kSynSent);
    REQUIRE(s.local == "192.0.2.1");
    REQUIRE(s.local_port == 35000);
    REQUIRE(s.remote == "198.51.100.2");
    REQUIRE(s.remote_port == 443);
    b = sock_state_sample(decode::kEstablished, 10);
    REQUIRE(decode::sock_state(*layout, b.data(), b.size(), s) == decode::Result::row);
    REQUIRE(s.v6);
    REQUIRE(s.local == "2001:db8::1");
    REQUIRE(s.remote == "2001:db8::2");
    REQUIRE(decode::sock_state(*layout, b.data(), b.size() - 1, s) == decode::Result::malformed);
    REQUIRE(decode::sock_state(*layout, b.data(), 19, s) == decode::Result::malformed);
    put(b, 16, std::uint32_t{71}); // the record ends inside the last field
    REQUIRE(decode::sock_state(*layout, b.data(), b.size(), s) == decode::Result::malformed);
    b = sock_state_sample(decode::kSynSent);
    put(b, 20 + 30, std::uint16_t{132}); // SCTP
    REQUIRE(decode::sock_state(*layout, b.data(), b.size(), s) == decode::Result::ignored);

    std::istringstream old(sock_state_format(1));
    const auto narrow = decode::sock_state_layout(old, 1);
    REQUIRE(narrow);
    b = sock_state_sample(decode::kSynSent);
    put(b, 20 + 31, std::uint8_t{0xff}); // padding before 5.6
    REQUIRE(decode::sock_state(*narrow, b.data(), b.size(), s) == decode::Result::row);
    // A layout that disagrees with the kernel version, or lacks a field, is refused.
    std::istringstream mismatch(sock_state_format(1)), unknown(sock_state_format()), empty;
    REQUIRE_FALSE(decode::sock_state_layout(mismatch, 2));
    REQUIRE_FALSE(decode::sock_state_layout(unknown, 0));
    REQUIRE_FALSE(decode::sock_state_layout(empty, 2));
}

TEST_CASE("A connection outcome is matched to its attempt by socket, not by PID",
          "[agent][connections]") {
    using namespace yuzu::connections;
    using decode::kClosed, decode::kEstablished, decode::kSynSent;
    Capture out;
    out.filter = 72;
    decode::SockStateTracker tracker(72);
    const auto run = [&](std::vector<decode::SockState> events) {
        for (auto& e : events)
            tracker.hold(out, std::move(e));
        tracker.release(out, UINT64_MAX);
    };
    SECTION("the outcome arrives in another task and an earlier buffer") {
        run({event(20, 0, kEstablished, 1), event(10, 72, kSynSent, 1, 0)});
        REQUIRE(out.rows.size() == 2);
        REQUIRE(out.rows[0].event == "attempt");
        REQUIRE(out.rows[1].event == "established");
        REQUIRE(out.rows[1].pid == 72);
        REQUIRE(out.rows[1].local_port == 35000);
        REQUIRE_FALSE(out.truncated);
    }
    SECTION("a refused attempt closes") {
        run({event(10, 72, kSynSent, 1), event(20, 999, kClosed, 1)});
        REQUIRE(out.rows.back().event == "close");
        REQUIRE(out.rows.back().pid == 72);
    }
    SECTION("other processes and accepted sockets give no row") {
        run({event(10, 80, kSynSent, 1), event(20, 72, kEstablished, 1),
             event(30, 72, kEstablished, 2)});
        REQUIRE(out.rows.empty());
        REQUIRE_FALSE(out.truncated);
    }
    SECTION("a reused socket address belongs to its newest attempt") {
        run({event(10, 72, kSynSent, 1), event(20, 80, kSynSent, 1),
             event(30, 0, kEstablished, 1)});
        REQUIRE(out.rows.size() == 1);
        REQUIRE(out.rows[0].event == "attempt");
    }
    SECTION("a different endpoint is never joined") {
        run({event(10, 72, kSynSent, 1), event(20, 0, kEstablished, 1, 35000, "203.0.113.9")});
        REQUIRE(out.rows.size() == 1);
        REQUIRE(out.truncated);
    }
    SECTION("a loss forgets open attempts and marks the capture") {
        run({event(10, 72, kSynSent, 1)});
        tracker.lost(out);
        run({event(20, 0, kEstablished, 1)});
        REQUIRE(out.rows.size() == 1);
        REQUIRE(out.truncated);
    }
    SECTION("without a filter every process's attempt and outcome is reported") {
        out.filter = 0;
        decode::SockStateTracker all(0);
        for (auto& e : {event(10, 72, kSynSent, 1), event(20, 80, kSynSent, 2, 35001),
                        event(30, 0, kEstablished, 2, 35001), event(40, 999, kEstablished, 1)})
            all.hold(out, e);
        all.release(out, UINT64_MAX);
        REQUIRE(out.rows.size() == 4);
        REQUIRE(out.rows[2].event == "established");
        REQUIRE(out.rows[2].pid == 80);
        REQUIRE(out.rows[3].pid == 72);
        REQUIRE_FALSE(out.truncated);
    }
    SECTION("a process outside the agent's PID namespace is never reported") {
        out.filter = 0;
        for (const std::uint32_t outside : {0U, UINT32_MAX}) {
            decode::SockStateTracker all(0);
            all.hold(out, event(10, outside, kSynSent, 1));
            all.hold(out, event(20, 72, kEstablished, 1));
            all.release(out, UINT64_MAX);
        }
        REQUIRE(out.rows.empty());
        REQUIRE(out.truncated);
        // It cannot be the process a PID query names, so that answer stays complete.
        out.truncated = false;
        run({event(10, 0, kSynSent, 1)});
        REQUIRE(out.rows.empty());
        REQUIRE_FALSE(out.truncated);
    }
    SECTION("records newer than the cut wait for the next pass") {
        tracker.hold(out, event(20, 0, kEstablished, 1));
        tracker.release(out, 15);
        REQUIRE(out.rows.empty());
        tracker.hold(out, event(10, 72, kSynSent, 1));
        tracker.release(out, 25);
        REQUIRE(out.rows.size() == 2);
    }
}

TEST_CASE("A connection row keeps the declared column order", "[agent][connections]") {
    using namespace yuzu::connections;
    Observation row{"perf", "established", "tcp", "192.0.2.1",   35000, "198.51.100.2",
                    443,    "ESTABLISHED", 72,    1798553172280};
    yuzu::processes::ConnectionIdentity who{"stable", "101", "a|b", "1", "1000", "/bin/x", "abc"};
    const std::string expected = "established|perf|1798553172280|tcp|192.0.2.1|35000|198.51.100.2|"
                                 "443|ESTABLISHED|72|stable|101|" +
                                 yuzu::processes::sanitize_field("a|b") +
                                 "|1|1000|/bin/x|abc|netlink+perf_all_cpus+partial";
    REQUIRE(yuzu::processes::connection_row(row, who, "netlink+perf_all_cpus+partial") == expected);
    row.shared = true;
    REQUIRE(yuzu::processes::connection_row(row, who, "netlink+perf_all_cpus+partial") ==
            expected + "+shared_socket");
}

#ifndef _WIN32
// Drives the real collector with a positive window. What events the host lets this account see
// varies, so only the snapshot is asserted.
TEST_CASE("A live window returns this process's socket with its image", "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
    yuzu::agent::ScopedFd listener{::socket(AF_INET, SOCK_STREAM, 0)};
    REQUIRE(listener.valid());
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    REQUIRE(::bind(listener.get(), reinterpret_cast<sockaddr*>(&addr), len) == 0);
    REQUIRE(::listen(listener.get(), 1) == 0);
    REQUIRE(::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const auto self = static_cast<std::uint32_t>(::getpid());
    const auto find = [&](const Capture& c) {
        return std::ranges::find_if(c.rows, [&](const auto& r) {
            return r.source == "snapshot" && r.local_port == ntohs(addr.sin_port);
        });
    };
    const auto capture = collect(200ms, self, 20000ms);
    REQUIRE(capture.status == yuzu::agent::BoundedStatus::Completed);
    INFO(capture.coverage);
    const auto row = find(capture);
    REQUIRE(row != capture.rows.end());
    REQUIRE(row->pid == self);
    REQUIRE(row->state == "LISTEN");
    REQUIRE_FALSE(row->shared);
    REQUIRE_FALSE(capture.images.at(self).path.empty());
#ifdef __linux__
    // A prefork server: the child inherits the listener and waits for the pipe to close.
    int ends[2]{};
    REQUIRE(::pipe(ends) == 0);
    yuzu::agent::ScopedFd reader{ends[0]}, writer{ends[1]};
    const auto child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        ::close(writer.get());
        char byte{};
        while (::read(reader.get(), &byte, 1) > 0) {
        }
        ::_exit(0);
    }
    const auto shared = collect(0ms, self, 20000ms);
    const auto theirs = collect(0ms, static_cast<std::uint32_t>(child), 20000ms);
    writer.reset();
    int status{};
    ::waitpid(child, &status, 0);
    REQUIRE(find(shared) != shared.rows.end());
    REQUIRE(find(shared)->shared);
    REQUIRE(find(shared)->pid == self);
    REQUIRE(find(theirs) != theirs.rows.end());
    REQUIRE(find(theirs)->pid == static_cast<std::uint32_t>(child));
#endif
}
#endif
