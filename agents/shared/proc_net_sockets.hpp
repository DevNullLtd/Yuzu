#pragma once

/**
 * proc_net_sockets.hpp -- the address, port and TCP-state helpers for the lines of
 * /proc/net/{tcp,tcp6,udp,udp6}: the kernel prints an address as hex words in host byte order, a
 * port as 4 hex digits and the state as 2. The netstat plugin and agent core both read those tables
 * through these helpers. Pure: no I/O. POSIX only.
 */

#if !defined(_WIN32)

#include <arpa/inet.h>

#include <charconv>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace yuzu::shared::proc_net {

constexpr std::string_view tcp_state_str(int st) noexcept {
    switch (st) {
    case 0x01:
        return "ESTABLISHED";
    case 0x02:
        return "SYN_SENT";
    case 0x03:
        return "SYN_RECV";
    case 0x04:
        return "FIN_WAIT1";
    case 0x05:
        return "FIN_WAIT2";
    case 0x06:
        return "TIME_WAIT";
    case 0x07:
        return "CLOSE";
    case 0x08:
        return "CLOSE_WAIT";
    case 0x09:
        return "LAST_ACK";
    case 0x0A:
        return "LISTEN";
    case 0x0B:
        return "CLOSING";
    default:
        return "UNKNOWN";
    }
}

inline std::string parse_ipv4(std::string_view hex_addr) {
    uint32_t addr = 0;
    std::from_chars(hex_addr.data(), hex_addr.data() + hex_addr.size(), addr, 16);
    struct in_addr in{};
    std::memcpy(&in, &addr, sizeof(addr));
    char buf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &in, buf, sizeof(buf));
    return buf;
}

inline std::string parse_ipv6(std::string_view hex_addr) {
    struct in6_addr in6{};
    // Kernel prints four 32-bit words in host byte order, 8 hex chars each
    for (int i = 0; i < 4; ++i) {
        auto chunk = hex_addr.substr(static_cast<size_t>(i) * 8, 8);
        uint32_t word = 0;
        std::from_chars(chunk.data(), chunk.data() + chunk.size(), word, 16);
        std::memcpy(&in6.s6_addr[i * 4], &word, sizeof(word));
    }
    char buf[INET6_ADDRSTRLEN]{};
    inet_ntop(AF_INET6, &in6, buf, sizeof(buf));
    return buf;
}

inline uint16_t parse_hex_port(std::string_view hex) {
    unsigned int port = 0;
    std::from_chars(hex.data(), hex.data() + hex.size(), port, 16);
    return static_cast<uint16_t>(port);
}

} // namespace yuzu::shared::proc_net

#endif // !defined(_WIN32)
