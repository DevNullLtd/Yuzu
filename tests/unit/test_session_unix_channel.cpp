/**
 * test_session_unix_channel.cpp -- UnixChannel (session_unix_channel.hpp), the HelperChannel over one
 * connected stream socket, driven over socketpair(2). POSIX only: an empty translation unit on Windows.
 * Every wait that is under test goes through yuzu::test::must_return_within, so a call that does not
 * return ends the process with its name rather than the meson timeout.
 */

#ifndef _WIN32

#include <catch2/catch_test_macros.hpp>

#include "session_unix_channel.hpp"
#include "test_bounded_return.hpp"

#include <sys/socket.h>

#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

struct Pair {
    std::unique_ptr<UnixChannel> a;
    std::unique_ptr<UnixChannel> b;
};

Pair make_pair_of_channels() {
    int fds[2] = {-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    return {std::make_unique<UnixChannel>(ScopedFd{fds[0]}, std::nullopt),
            std::make_unique<UnixChannel>(ScopedFd{fds[1]}, 7U)};
}

std::vector<std::byte> bytes_of(const std::string& s) {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i)
        out[i] = static_cast<std::byte>(s[i]);
    return out;
}

std::string text_of(std::span<const std::byte> b, std::size_t n) {
    std::string out;
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(static_cast<char>(b[i]));
    return out;
}

Clock::time_point soon() { return Clock::now() + 5s; }

/// Sends until a send finds no room: the socket buffer is finite on every kernel. A send whose deadline has
/// passed answers timeout only when there is no room at once, so no clock decides that the buffer is full.
ChannelStatus fill(UnixChannel& channel) {
    const std::vector<std::byte> chunk(64 * 1024, std::byte{0x5a});
    ChannelStatus last = ChannelStatus::ok;
    for (int i = 0; i < 4096 && last == ChannelStatus::ok; ++i)
        last = channel.send(chunk, Clock::now());
    return last;
}

} // namespace

TEST_CASE("unix channel: a frame sent on one end is received on the other across several reads",
          "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    const std::string text = "0123456789abcdefghij";
    const auto data = bytes_of(text);
    REQUIRE(a->send(data, soon()) == ChannelStatus::ok);

    std::string got;
    std::array<std::byte, 6> buf{};
    while (got.size() < text.size()) {
        const auto r = b->recv(buf, soon());
        REQUIRE(r.status == ChannelStatus::ok);
        REQUIRE(r.bytes > 0);
        REQUIRE(r.bytes <= buf.size());
        got += text_of(buf, r.bytes);
    }
    CHECK(got == text);
    CHECK(b->peer_session_id() == 7U);
    CHECK_FALSE(a->peer_session_id().has_value());
}

TEST_CASE("unix channel: an empty buffer answers closed", "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    CHECK(a->send({}, soon()) == ChannelStatus::ok);
    std::vector<std::byte> none;
    const auto r = b->recv(none, soon());
    CHECK(r.status == ChannelStatus::closed);
    CHECK(r.bytes == 0);
}

TEST_CASE("unix channel: a send to a peer that left answers closed and recv still returns what it "
          "sent",
          "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    const auto reply = bytes_of("goodbye");
    REQUIRE(b->send(reply, soon()) == ChannelStatus::ok);
    b.reset(); // the helper sent its last frame and left: its descriptor is closed

    const auto data = bytes_of("hello");
    CHECK(a->send(data, soon()) == ChannelStatus::closed);

    std::array<std::byte, 16> buf{};
    const auto first = a->recv(buf, soon());
    REQUIRE(first.status == ChannelStatus::ok);
    CHECK(text_of(buf, first.bytes) == "goodbye");
    CHECK(a->recv(buf, soon()).status == ChannelStatus::closed);
}

TEST_CASE("unix channel: recv answers closed at end of stream after the queued bytes",
          "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    const auto data = bytes_of("xy");
    REQUIRE(a->send(data, soon()) == ChannelStatus::ok);
    a->close();

    std::array<std::byte, 8> buf{};
    const auto first = b->recv(buf, soon());
    REQUIRE(first.status == ChannelStatus::ok);
    CHECK(first.bytes == 2);
    const auto second = b->recv(buf, soon());
    CHECK(second.status == ChannelStatus::closed);
    CHECK(second.bytes == 0);
}

TEST_CASE("unix channel: recv returns at the deadline when nothing comes",
          "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    std::array<std::byte, 8> buf{};
    yuzu::test::must_return_within(30s, "recv with nothing to read", [&] {
        const auto r = b->recv(buf, Clock::now() + 50ms);
        CHECK(r.status == ChannelStatus::timeout);
        CHECK(r.bytes == 0);
        CHECK(b->recv(buf, Clock::now() - 1s).status == ChannelStatus::timeout); // a past deadline
    });
}

TEST_CASE("unix channel: send returns at the deadline when the peer stops reading",
          "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    yuzu::test::must_return_within(60s, "send to a peer that does not read", [&] {
        REQUIRE(fill(*a) == ChannelStatus::timeout);
        const std::vector<std::byte> chunk(64 * 1024, std::byte{0x5a});
        CHECK(a->send(chunk, Clock::now() + 50ms) == ChannelStatus::timeout); // waits, then returns
    });
}

TEST_CASE("unix channel: close wakes a blocked recv", "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    ChannelRead result{ChannelStatus::ok, 1};
    std::thread reader([&] {
        std::array<std::byte, 8> buf{};
        result = b->recv(buf, Clock::time_point::max());
    });
    // Whether close() runs before the reader starts or while it waits, the reader returns closed.
    b->close();
    yuzu::test::must_return_within(30s, "join of a recv woken by close", [&] { reader.join(); });
    CHECK(result.status == ChannelStatus::closed);
    CHECK(result.bytes == 0);
}

TEST_CASE("unix channel: close wakes a blocked send", "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    yuzu::test::must_return_within(60s, "filling the socket",
                                   [&] { REQUIRE(fill(*a) == ChannelStatus::timeout); });
    const std::vector<std::byte> chunk(64 * 1024, std::byte{0x5a});
    ChannelStatus result = ChannelStatus::ok;
    std::thread writer([&] { result = a->send(chunk, Clock::time_point::max()); });
    a->close();
    yuzu::test::must_return_within(30s, "join of a send woken by close", [&] { writer.join(); });
    CHECK(result == ChannelStatus::closed);
}

TEST_CASE("unix channel: close twice and close from another thread during recv are harmless",
          "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    ChannelRead result{ChannelStatus::ok, 1};
    std::thread reader([&] {
        std::array<std::byte, 8> buf{};
        result = a->recv(buf, Clock::time_point::max());
    });
    std::thread closer_one([&] { a->close(); });
    std::thread closer_two([&] { a->close(); });
    yuzu::test::must_return_within(30s, "join of the closers and the reader", [&] {
        closer_one.join();
        closer_two.join();
        reader.join();
    });
    a->close();
    CHECK(result.status == ChannelStatus::closed);
    // A closed channel answers closed to both calls, whatever the deadline.
    std::array<std::byte, 4> buf{};
    CHECK(a->recv(buf, soon()).status == ChannelStatus::closed);
    CHECK(a->send(bytes_of("x"), soon()) == ChannelStatus::closed);
}

TEST_CASE("unix channel: the peer sees end of stream after close while the channel object still "
          "lives",
          "[session_bridge][unix_channel]") {
    auto [a, b] = make_pair_of_channels();
    a->close();
    std::array<std::byte, 4> buf{};
    CHECK(b->recv(buf, soon()).status == ChannelStatus::closed);
}

#endif // !_WIN32
