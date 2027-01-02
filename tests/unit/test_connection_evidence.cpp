#include <catch2/catch_test_macros.hpp>
#include "connection_decode.hpp"
#include "processes_connection_row.hpp"
#include "test_helpers.hpp"
#include <sha256.hpp>
#include <yuzu/agent/connection_evidence.hpp>
#ifdef __APPLE__
#include <macos_socket_walk.hpp>
#elif defined(__linux__)
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <fcntl.h>
#include <open_descriptors_hash.hpp>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <cerrno>
#include <cstddef>
#endif
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <yuzu/agent/scoped_fd.hpp>
#endif
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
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
    std::string expected = "perf";
    SECTION("arrival order does not transfer the PID") {
        expected = "perf+netlink";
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
    REQUIRE(rows[1].source == expected);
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
        tracker.lost(out, 15);
        run({event(20, 0, kEstablished, 1)});
        REQUIRE(out.rows.size() == 1);
        REQUIRE(out.truncated);
    }
    SECTION("an attempt read after the loss keeps its row but takes no outcome") {
        tracker.hold(out, event(10, 72, kSynSent, 1)); // held when the loss is found
        tracker.lost(out, 15);
        tracker.hold(out, event(12, 72, kSynSent, 2)); // older than the loss, in a later buffer
        tracker.hold(out, event(16, 72, kSynSent, 3)); // after it
        for (std::uint64_t token : {1, 2, 3})
            tracker.hold(out, event(20 + token, 0, kEstablished, token));
        tracker.release(out, UINT64_MAX);
        REQUIRE(out.rows.size() == 4);
        REQUIRE(std::ranges::count(out.rows, "attempt", &Observation::event) == 3);
        REQUIRE(out.rows.back().event == "established");
        REQUIRE(out.truncated);
    }
    SECTION("an untraced CPU ends matching for good") {
        tracker.lost(out, UINT64_MAX);
        run({event(10, 72, kSynSent, 1), event(20, 0, kEstablished, 1)});
        REQUIRE(out.rows.size() == 1);
        REQUIRE(out.truncated);
    }
    SECTION("an attempt that never got a source port closes without one") {
        run({event(10, 72, kSynSent, 1, 0), event(20, 72, kClosed, 1, 0)});
        REQUIRE(out.rows.size() == 2);
        REQUIRE(out.rows.back().event == "close");
        REQUIRE_FALSE(out.truncated);
    }
    SECTION("an establishment without a source port is not believed") {
        run({event(10, 72, kSynSent, 1, 0), event(20, 0, kEstablished, 1, 0)});
        REQUIRE(out.rows.size() == 1);
        REQUIRE(out.truncated);
    }
    SECTION("a program start names later attempts and marks the process") {
        decode::SockState start;
        start.pid = 72;
        start.time_ns = 15;
        start.name = "curl";
        auto other = start;
        other.pid = 80;
        run({event(10, 72, kSynSent, 1), event(20, 72, kSynSent, 2), start, other});
        REQUIRE(out.rows.size() == 2);
        REQUIRE(out.rows[0].process_name.empty());
        REQUIRE(out.rows[1].process_name == "curl");
        REQUIRE(out.execed.size() == 1); // the filter leaves the other process out
        REQUIRE(out.execed.contains(72));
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

TEST_CASE("The collector keeps to its reviewed limits", "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
    REQUIRE(window_allowed(0ms, 1ms));
    REQUIRE(window_allowed(5000ms, 5001ms));
    REQUIRE_FALSE(window_allowed(5001ms, 30000ms));
    REQUIRE_FALSE(window_allowed(-1ms, 30000ms));
    REQUIRE_FALSE(window_allowed(1000ms, 1000ms));
    REQUIRE_FALSE(window_traces(0ms));
    REQUIRE(window_traces(1ms));
    REQUIRE(kMaxRows == 4096);
    REQUIRE(kMaxEventRows == 3072);
    REQUIRE(decode::kPerfMinFree == 512);
    // PID and thread, time, and the tracepoint record: no registers, stack, call chain or address.
    REQUIRE(decode::kSampleType == ((1U << 1) | (1U << 2) | (1U << 10)));
    REQUIRE(std::string{decode::kSockStateFilter} ==
            "protocol == 6 && (newstate == 1 || newstate == 2 || newstate == 7)");
    // Refused before the slot is taken, and so before anything is read.
    REQUIRE(collect(5001ms, 0, {}, 20000ms).status == yuzu::agent::BoundedStatus::Rejected);
    REQUIRE(collect(-1ms, 0, {}, 20000ms).status == yuzu::agent::BoundedStatus::Rejected);
}

TEST_CASE("A capture keeps room for current sockets and only the named process",
          "[agent][connections]") {
    using namespace yuzu::connections;
    const auto row = [](std::string source, std::uint32_t pid) {
        Observation e;
        e.source = std::move(source);
        e.pid = pid;
        return e;
    };
    Capture out;
    for (std::size_t i = 0; i < kMaxEventRows; ++i)
        out.add(row("perf", 72));
    REQUIRE_FALSE(out.truncated);
    REQUIRE(out.rows.back().observed_ms > 0);
    out.add(row("perf", 72));
    REQUIRE(out.rows.size() == kMaxEventRows);
    REQUIRE(out.truncated);
    out.truncated = false;
    for (std::size_t i = kMaxEventRows; i < kMaxRows; ++i)
        out.add(row("snapshot", 72));
    REQUIRE(out.rows.size() == kMaxRows);
    REQUIRE_FALSE(out.truncated);
    out.add(row("snapshot", 72));
    REQUIRE(out.rows.size() == kMaxRows);
    REQUIRE(out.truncated);

    Capture one;
    one.filter = 72;
    one.add(row("perf", 80));
    one.add(row("snapshot", 0));
    REQUIRE(one.rows.empty());
    one.add(row("perf", 72));
    one.add(row("netlink", 0)); // kept for matching; the collector removes it from the answer
    REQUIRE(one.rows.size() == 2);
}

TEST_CASE("A first nstat description is not reported as the connection's state",
          "[agent][connections]") {
    using namespace yuzu::connections;
    Observation row{"nstat", "observed", "tcp", "0.0.0.0", 0, "0.0.0.0", 0, "CLOSED", 72};
    REQUIRE_FALSE(decode::settle_nstat(row)); // created, not connected yet
    row.proto = "udp";                        // an unconnected UDP socket has no peer
    REQUIRE(decode::settle_nstat(row));
    row.proto = "tcp6";
    row.remote_port = 50000;
    for (auto stale : {"LISTEN", "CLOSED"}) { // LISTEN: accepted from that listener
        row.state = stale;
        REQUIRE(decode::settle_nstat(row));
        REQUIRE(row.state.empty());
    }
    for (std::string real : {"ESTABLISHED", "TIME_WAIT"}) {
        row.state = real;
        REQUIRE(decode::settle_nstat(row));
        REQUIRE(row.state == real);
    }
    row.event = "close";
    row.state = "CLOSED"; // the state a close really has
    REQUIRE(decode::settle_nstat(row));
    REQUIRE(row.state == "CLOSED");
    row.remote_port = 0; // a listener, or a socket that never connected
    REQUIRE_FALSE(decode::settle_nstat(row));
}

TEST_CASE("A CPU list is read exactly or not at all", "[agent][connections]") {
    using yuzu::connections::decode::cpu_list;
    REQUIRE(cpu_list("0") == std::vector<int>{0});
    REQUIRE(cpu_list("0-3") == std::vector<int>{0, 1, 2, 3});
    REQUIRE(cpu_list("0-1,4,8-9") == std::vector<int>{0, 1, 4, 8, 9});
    for (auto bad : {"", ",", "0,", "a", "3-1", "-1", "0-", "0 1", "0-99999999"})
        REQUIRE(cpu_list(bad).empty());
}

TEST_CASE("A perf buffer is read across its end and never loses a record quietly",
          "[agent][connections]") {
    using namespace yuzu::connections;
    constexpr std::size_t size = 4096;
    Bytes ring(size);
    std::uint64_t head{};
    const auto write = [&](const auto& value) {
        unsigned char raw[sizeof(value)];
        std::memcpy(raw, &value, sizeof(value));
        for (const auto byte : raw)
            ring[head++ % size] = byte;
    };
    const auto record = [&](std::uint32_t type, std::uint16_t misc, std::uint16_t body) {
        write(type);
        write(misc);
        write(static_cast<std::uint16_t>(body + 8));
        for (std::uint16_t i = 0; i < body; ++i)
            write(static_cast<unsigned char>(i));
    };
    std::vector<std::size_t> bodies;
    bool intact = true;
    const auto read = [&](std::uint64_t tail) {
        bodies.clear();
        return decode::perf_records(
            ring.data(), size, head, tail,
            [&](std::uint32_t type, std::uint16_t misc, const unsigned char* body, std::size_t n) {
                intact &= type == 9 && misc == 5;
                for (std::size_t i = 0; i < n; ++i)
                    intact &= body[i] == static_cast<unsigned char>(i);
                bodies.push_back(n);
            });
    };
    REQUIRE(read(0)); // empty
    SECTION("a header and a body that wrap") {
        for (const std::uint64_t start : {size - 4, size - 8, size - 20}) {
            head = start;
            record(9, 5, 96);
            record(9, 5, 40);
            REQUIRE(read(start));
            REQUIRE(bodies == std::vector<std::size_t>{96, 40});
        }
    }
    SECTION("a buffer without room for another record") {
        while (size - head >= decode::kPerfMinFree + 104)
            record(9, 5, 96);
        REQUIRE(decode::perf_had_room(size, head, 0));
        record(9, 5, 96);
        REQUIRE_FALSE(decode::perf_had_room(size, head, 0));
        REQUIRE(read(0)); // what was written is still delivered
        REQUIRE(bodies.size() * 104 == head);
    }
    SECTION("the kernel fills the buffer while it is being read") {
        for (int i = 0; i < 8; ++i)
            record(9, 5, 96);
        const auto seen = head;
        REQUIRE(read(0));
        // The tail is still 0, so the kernel writes until nothing fits and drops the rest.
        while (size - head >= 104)
            record(9, 5, 96);
        REQUIRE_FALSE(decode::perf_had_room(size, head, 0));
        // The next read starts at the new tail and sees plenty of room.
        REQUIRE(decode::perf_had_room(size, head, seen));
        REQUIRE(read(seen));
    }
    SECTION("an overrun, or a head behind the tail") {
        head = size + 8;
        REQUIRE_FALSE(read(0));
        REQUIRE_FALSE(read(head + 8));
        REQUIRE_FALSE(decode::perf_had_room(size, head, 0));
        REQUIRE_FALSE(decode::perf_had_room(size, head, head + 8));
        REQUIRE(bodies.empty());
    }
    SECTION("a cut header") {
        record(9, 5, 16);
        head += 4;
        REQUIRE_FALSE(read(0));
        REQUIRE(bodies.size() == 1);
    }
    SECTION("a length that is too short, too long or past the head") {
        for (const int length : {0, 7, 1040, 64}) {
            head = 0;
            write(std::uint32_t{9});
            write(std::uint16_t{5});
            write(static_cast<std::uint16_t>(length));
            head = length == 1040 ? 2048 : 48;
            REQUIRE_FALSE(read(0));
            REQUIRE(bodies.empty());
        }
    }
    REQUIRE(intact);
}

TEST_CASE("Only a program start gives a name", "[agent][connections]") {
    using namespace yuzu::connections;
    Bytes b;
    put(b, 0, std::uint32_t{72});
    put(b, 4, std::uint32_t{72});
    put_bytes(b, 8, {'c', 'u', 'r', 'l', 0, 0, 0, 0});
    put(b, 16, std::uint32_t{72});
    put(b, 20, std::uint32_t{72});
    put(b, 24, std::uint64_t{987654321});
    decode::SockState s;
    REQUIRE(decode::exec_notice(decode::kCommExec, b.data(), b.size(), s) == decode::Result::row);
    REQUIRE(s.state == decode::kExec);
    REQUIRE(s.pid == 72);
    REQUIRE(s.name == "curl");
    REQUIRE(s.time_ns == 987654321);
    REQUIRE(decode::exec_notice(0, b.data(), b.size(), s) == decode::Result::ignored);
    REQUIRE(decode::exec_notice(decode::kCommExec, b.data(), 23, s) == decode::Result::malformed);
    const auto record = [&](std::uint32_t type) {
        return decode::trace_record({}, type, decode::kCommExec, b.data(), b.size(), s);
    };
    REQUIRE(record(3) == decode::Result::row);
    REQUIRE(record(4) == decode::Result::ignored); // a process exit
    REQUIRE(record(7) == decode::Result::ignored); // a fork
    for (std::uint32_t loss : {2U, 5U, 6U, 13U, 99U})
        REQUIRE(record(loss) == decode::Result::malformed);
}

TEST_CASE("A program that replaced the caller lends it no identity", "[agent][connections]") {
    using namespace yuzu;
    shared::ProcessDetailList before, after;
    before.listed = true;
    auto& process = before.rows.emplace_back();
    process.pid = 72;
    process.name = "service";
    process.start_token = std::uint64_t{101};
    process.ppid = 1;
    process.effective_uid = 1000;
    after = before;
    connections::Capture capture;
    capture.images[72] = {"/usr/bin/trusted", "abc"};
    connections::Observation row;
    row.pid = 72;
    auto who = processes::identify(row, before, after, capture);
    REQUIRE(who.verdict == "stable");
    REQUIRE(who.start_token == "101");
    REQUIRE(who.name == "service");
    REQUIRE(who.parent == "1");
    REQUIRE(who.owner == "1000");
    REQUIRE(who.path == "/usr/bin/trusted");
    REQUIRE(who.sha256 == "abc");
    row.process_name = "caller";
    SECTION("same PID, start token and name, another program") {
        capture.execed[72] = "service";
        who = processes::identify(row, before, after, capture);
        REQUIRE(who.verdict == "changed");
    }
    SECTION("the process ended") {
        after.rows.clear();
        who = processes::identify(row, before, after, capture);
        REQUIRE(who.verdict == "unverified");
    }
    SECTION("the PID was reused") {
        after.rows[0].start_token = std::uint64_t{102};
        who = processes::identify(row, before, after, capture);
        REQUIRE(who.verdict == "changed");
    }
    REQUIRE(who.name == "caller");
    REQUIRE(who.start_token.empty());
    REQUIRE(who.owner.empty());
    REQUIRE(who.path.empty());
    REQUIRE(who.sha256.empty());
    row.pid = 0;
    REQUIRE(processes::identify(row, before, after, capture).verdict == "unknown");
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
    const auto capture = collect(200ms, self, {self}, 6000ms);
    REQUIRE(capture.status == yuzu::agent::BoundedStatus::Completed);
    INFO(capture.coverage);
    const auto row = find(capture);
    REQUIRE(row != capture.rows.end());
    REQUIRE(row->pid == self);
    REQUIRE(row->state == "LISTEN");
    REQUIRE_FALSE(row->shared);
    REQUIRE_FALSE(capture.images.at(self).path.empty());
    REQUIRE_FALSE(capture.execed.contains(self));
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
    const auto shared = collect(0ms, self, {self}, 4000ms);
    const auto theirs = collect(0ms, static_cast<std::uint32_t>(child), {}, 4000ms);
    writer.reset();
    int status{};
    ::waitpid(child, &status, 0);
    REQUIRE(find(shared) != shared.rows.end());
    REQUIRE(find(shared)->shared);
    REQUIRE(find(shared)->pid == self);
    REQUIRE(find(theirs) != theirs.rows.end());
    REQUIRE(find(theirs)->pid == static_cast<std::uint32_t>(child));
    REQUIRE(theirs.images.at(static_cast<std::uint32_t>(child)).path.empty()); // it was not listed
#endif
}

namespace {
std::filesystem::path swap_fixture() {
    namespace fs = std::filesystem;
    const char* const root = std::getenv("MESON_BUILD_ROOT");
    for (const fs::path& at :
         {fs::path{root ? root : "."} / "tests", fs::path{"."}, fs::path{"tests"}})
        if (fs::exists(at / "program_swap_fixture"))
            return fs::absolute(at / "program_swap_fixture");
    return {};
}
// Linux gives no digest for a file on a filesystem whose stamp it does not trust, such as overlay.
bool hashable([[maybe_unused]] const std::filesystem::path& path) {
#ifdef __linux__
    yuzu::agent::ScopedFd fd{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    return fd.valid() && yuzu::shared::posix_fs_trusted(fd.get());
#else
    return true;
#endif
}
} // namespace

// A process that becomes another program keeps its PID, start time and sockets. Needs no
// permission.
TEST_CASE("A path and hash are given only for the program that ran", "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
    namespace fs = std::filesystem;
    const auto digest = [](const fs::path& path) {
        std::ifstream file(path, std::ios::binary);
        const std::string bytes{std::istreambuf_iterator<char>(file), {}};
        yuzu::shared::Sha256 hash;
        hash.update(bytes.data(), bytes.size());
        return hash.hex_digest();
    };
    const fs::path fixture = swap_fixture();
    REQUIRE_FALSE(fixture.empty());
    yuzu::test::TempDir dir{"yuzu_test_connection_program"};
    // Beside the fixture: the temporary directory is often tmpfs, whose files are never hashed.
    dir.path = fixture.parent_path() / dir.path.filename();
    fs::create_directories(dir.path);
    const auto tool = (dir.path / "tool").string(), other = (dir.path / "other").string();
    fs::copy_file(fixture, tool);
    fs::copy_file(fixture, other);
    std::string mode = "stay";
    SECTION("no change") {}
    SECTION("it starts another program") {
        mode = "exec_other";
    }
    SECTION("it starts another file at the same path") {
        mode = "exec_same_path";
    }
    SECTION("it had put another file at its path") {
        mode = "swap";
        std::ofstream(other, std::ios::trunc) << "trusted";
    }
    const auto own = digest(tool), others = digest(other);
    yuzu::agent::ScopedFd socket{
        ::socket(AF_INET, SOCK_STREAM, 0)}; // the child inherits it; a busy host lists it first
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(::bind(socket.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    REQUIRE(::listen(socket.get(), 1) == 0);
    int ready[2];
    REQUIRE(::pipe(ready) == 0);
    yuzu::agent::ScopedFd reader{ready[0]}, writer{ready[1]};
    const auto child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        ::dup2(writer.get(), STDOUT_FILENO);
        ::execl(tool.c_str(), tool.c_str(), mode.c_str(), other.c_str(),
                static_cast<char*>(nullptr));
        ::_exit(1);
    }
    writer.reset();
    socket.reset(); // so that only the child holds it
    char byte{};
    const bool started = ::read(reader.get(), &byte, 1) == 1;
    const auto pid = static_cast<std::uint32_t>(child);
    const bool executes = mode.starts_with("exec");
    // No PID filter with a window: without the trace permission, Linux does not wait for it.
    const auto capture = collect(executes ? 2500ms : 0ms, executes ? 0 : pid, {pid}, 12000ms);
    ::kill(child, SIGKILL);
    int status{};
    ::waitpid(child, &status, 0);
    REQUIRE(started);
    REQUIRE(capture.status == yuzu::agent::BoundedStatus::Completed);
    INFO(mode << " " << capture.coverage);
    REQUIRE(std::ranges::any_of(capture.rows, [&](const auto& r) { return r.pid == pid; }));
    REQUIRE(capture.execed.contains(pid) == executes);
    const auto& image = capture.images.at(pid);
    if (executes) {
        REQUIRE(image.path.empty());
        REQUIRE(image.hash.empty());
    } else if (mode == "swap") {
        REQUIRE(image.hash != others);
        REQUIRE((image.hash.empty() || image.hash == own));
    } else {
        REQUIRE(fs::equivalent(image.path, tool));
        if (!hashable(tool))
            YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE("the build directory's filesystem is not hashed");
        REQUIRE(image.hash == own);
    }
}

#ifdef __APPLE__
TEST_CASE("A socket walk that stops at a limit says so", "[agent][connections]") {
    yuzu::agent::ScopedFd first{::socket(AF_INET, SOCK_DGRAM, 0)},
        second{::socket(AF_INET, SOCK_DGRAM, 0)};
    REQUIRE(second.valid());
    const auto self = static_cast<std::uint32_t>(::getpid());
    bool incomplete = false;
    REQUIRE(yuzu::shared::walk_sockets(false, 1, self, &incomplete).size() == 1);
    REQUIRE(incomplete);
    REQUIRE(yuzu::shared::walk_sockets(false, 4096, self, &incomplete).size() >= 2);
    REQUIRE_FALSE(incomplete);
}
#endif

#ifdef __linux__
TEST_CASE("Socket tables that cannot be opened are reported as missing", "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
    REQUIRE(yuzu::test::wait_until_quiescent());
    const auto child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) { // an empty /proc, in this child's own mount namespace
        if (::unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 ||
            ::mount("none", "/proc", "tmpfs", 0, nullptr) != 0)
            ::_exit(77);
        const auto capture = collect(0ms, 0, {}, 5000ms);
        const bool completed = capture.status == yuzu::agent::BoundedStatus::Completed;
        ::_exit(completed && capture.truncated ? 0 : 1);
    }
    int status{};
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(WIFEXITED(status));
    if (WEXITSTATUS(status) == 77)
        SKIP("this host does not let the test account make a mount namespace");
    REQUIRE(WEXITSTATUS(status) == 0);
}

TEST_CASE("A program whose running file is unknown gets no hash", "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
    const auto fixture = swap_fixture(); // small, so that a sanitizer build can hash it in time
    REQUIRE_FALSE(fixture.empty());
    if (!hashable(fixture))
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE("the build directory's filesystem is not hashed");
    yuzu::agent::ScopedFd socket{
        ::socket(AF_INET, SOCK_STREAM, 0)}; // the child inherits it; a busy host lists it first
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(::bind(socket.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    REQUIRE(::listen(socket.get(), 1) == 0);
    int ready[2];
    REQUIRE(::pipe(ready) == 0);
    yuzu::agent::ScopedFd reader{ready[0]}, writer{ready[1]};
    REQUIRE(yuzu::test::wait_until_quiescent());
    const auto program = ::fork();
    REQUIRE(program >= 0);
    if (program == 0) {
        ::dup2(writer.get(), STDOUT_FILENO);
        ::execl(fixture.c_str(), fixture.c_str(), "stay", "", static_cast<char*>(nullptr));
        ::_exit(1);
    }
    writer.reset();
    char byte{};
    const bool started = ::read(reader.get(), &byte, 1) == 1;
    const auto child = ::fork();
    if (child < 0) {
        ::kill(program, SIGKILL);
        ::waitpid(program, nullptr, 0);
    }
    REQUIRE(child >= 0);
    if (child == 0) {
        const auto pid = static_cast<std::uint32_t>(program);
        const auto hash_length = [&]() -> int {
            const auto capture = collect(0ms, pid, {pid}, 12000ms);
            const auto image = capture.images.find(pid);
            if (image == capture.images.end() || image->second.path.empty())
                return -1;
            return static_cast<int>(image->second.hash.size());
        };
        if (hash_length() != 64)
            ::_exit(2);
        sock_filter code[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_statx, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        const sock_fprog filter{static_cast<unsigned short>(std::size(code)), code};
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
            ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) != 0)
            ::_exit(3);
        ::_exit(hash_length() == 0 ? 0 : 1);
    }
    int status{};
    const auto waited = ::waitpid(child, &status, 0);
    ::kill(program, SIGKILL);
    ::waitpid(program, nullptr, 0);
    REQUIRE(started);
    REQUIRE(waited == child);
    REQUIRE(WIFEXITED(status));
    REQUIRE(WEXITSTATUS(status) == 0);
}

TEST_CASE("A process whose descriptors cannot be listed is reported as missing",
          "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define YUZU_TEST_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(YUZU_TEST_ASAN)
    // UBSan, built together with ASan, opens a pipe to check an object's type. Without a free
    // descriptor it reports errors that are not there.
    SKIP("the sanitizer needs free descriptors");
#endif
    REQUIRE(yuzu::test::wait_until_quiescent());
    const auto child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) { // one free descriptor: /proc takes it, and no /proc/<pid>/fd can be opened
        for (int fd = 3; fd < 1024; ++fd)
            ::close(fd);
        const rlimit limit{4, 4};
        if (::setrlimit(RLIMIT_NOFILE, &limit) != 0)
            ::_exit(2);
        // Only its own PID, so that a busy host's row limit does not set the flag instead.
        const auto capture = collect(0ms, static_cast<std::uint32_t>(::getpid()), {}, 5000ms);
        const bool completed = capture.status == yuzu::agent::BoundedStatus::Completed;
        ::_exit(completed && capture.truncated ? 0 : 1);
    }
    int status{};
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(WIFEXITED(status));
    REQUIRE(WEXITSTATUS(status) == 0);
}

// Needs CAP_PERFMON and readable tracefs, so it skips on an ordinary account.
TEST_CASE("The live trace attributes connections and sees a program change",
          "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
    yuzu::agent::ScopedFd listener{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    REQUIRE(::bind(listener.get(), reinterpret_cast<sockaddr*>(&addr), len) == 0);
    REQUIRE(::listen(listener.get(), 16) == 0);
    REQUIRE(::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const auto child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) { // connect, then become another program with the connection still open
        ::usleep(400000);
        if (::fork() == 0) // unrelated fork and exit records, before the connection
            ::_exit(0);
        ::usleep(50000);
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
            ::_exit(1);
        ::execl("/bin/sleep", "sleep", "3", static_cast<char*>(nullptr));
        ::_exit(1);
    }
    const auto pid = static_cast<std::uint32_t>(child);
    const auto capture = collect(1000ms, 0, {pid}, 20000ms);
    ::kill(child, SIGKILL);
    int status{};
    ::waitpid(child, &status, 0);
    REQUIRE(capture.status == yuzu::agent::BoundedStatus::Completed);
    INFO(capture.coverage);
    if (capture.coverage.find("perf_all_cpus") == std::string::npos)
        SKIP("this account cannot trace TCP events");
    const auto established = std::ranges::find_if(capture.rows, [&](const auto& r) {
        return r.pid == pid && r.event == "established" && r.remote_port == ntohs(addr.sin_port);
    });
    REQUIRE(established != capture.rows.end());
    REQUIRE(capture.execed.contains(pid));
    REQUIRE(capture.execed.at(pid) == "sleep");
    const auto image = capture.images.find(pid);
    REQUIRE((image == capture.images.end() || image->second.path.empty()));
}
#endif
#endif
