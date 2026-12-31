#pragma once

/**
 * proc_net_sockets.hpp -- the address, port and TCP-state helpers for the lines of
 * /proc/net/{tcp,tcp6,udp,udp6}: the kernel prints an address as hex words in host byte order, a
 * port as 4 hex digits and the state as 2. The netstat plugin and agent core both read those tables
 * through these helpers. Pure: no I/O. POSIX only.
 *
 * parse_proc_net_line is the strict reader of one table line, for a caller that joins a socket's
 * inode to its endpoints and must not guess: exact hex widths and whole-token numbers. It answers
 * nothing for a line that is not a line of the table.
 */

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace yuzu::shared::proc_net::detail {

// Outside the POSIX guard: the maps-line parser and its test build on every OS.
/// `text` is hex digits and nothing else, exactly `width` of them when a width is given.
inline std::optional<std::uint64_t> whole_number(std::string_view text, int base,
                                                 std::size_t width = 0) {
    if (text.empty() || (width != 0 && text.size() != width))
        return std::nullopt;
    std::uint64_t value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (ec != std::errc{} || end != text.data() + text.size())
        return std::nullopt;
    return value;
}

} // namespace yuzu::shared::proc_net::detail

#if !defined(_WIN32)

#include <arpa/inet.h>

#include <array>
#include <cstring>
#include <string>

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

/// One line of /proc/net/{tcp,tcp6,udp,udp6} the strict reader accepted. `state` is the TCP state
/// name and is empty for UDP, as in the rows of the macOS socket walk. `inode` is 0 for a line that
/// belongs to no socket a descriptor can hold: a TIME_WAIT or a SYN_RECV entry.
struct ProcNetLine {
    std::string local_addr, remote_addr;
    std::uint16_t local_port{0}, remote_port{0};
    std::string_view state;
    std::uint64_t inode{0};
};

namespace detail {

/// `text` is exactly `width` hex digits. Checked by character: an IPv6 address is 32 digits, four
/// words, and is not one number that fits a 64-bit integer.
inline bool hex_digits(std::string_view text, std::size_t width) {
    if (text.size() != width)
        return false;
    for (const char c : text)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    return true;
}

/// `HEX{addr_width}:HEX4`, the address and the port of a table column.
inline bool split_endpoint(std::string_view column, std::size_t addr_width, std::string_view& addr,
                           std::uint16_t& port) {
    const auto colon = column.find(':');
    if (colon == std::string_view::npos || !hex_digits(column.substr(0, colon), addr_width))
        return false;
    const auto parsed = whole_number(column.substr(colon + 1), 16, 4);
    if (!parsed)
        return false;
    addr = column.substr(0, colon);
    port = static_cast<std::uint16_t>(*parsed);
    return true;
}

/// `HEX:HEX`, a column the join does not use.
inline bool hex_pair(std::string_view column) {
    const auto colon = column.find(':');
    return colon != std::string_view::npos && whole_number(column.substr(0, colon), 16) &&
           whole_number(column.substr(colon + 1), 16);
}

} // namespace detail

/// One data line (no newline) of a /proc/net socket table: `sl:`, local and remote `ADDR:PORT`, the
/// state, the queues, the timer, retransmits, uid, timeout and the inode, in that order. The
/// address, port and state widths are exact and every number is read whole; the columns between
/// the state and the inode are checked for shape only. Anything after the inode is ignored.
inline std::optional<ProcNetLine> parse_proc_net_line(std::string_view line, bool is_tcp,
                                                      bool is_ipv6) {
    std::array<std::string_view, 10> col{};
    for (auto& token : col) {
        while (!line.empty() && line.front() == ' ')
            line.remove_prefix(1);
        if (line.empty())
            return std::nullopt;
        const auto end = line.find(' ');
        token = line.substr(0, end);
        line = end == std::string_view::npos ? std::string_view{} : line.substr(end);
    }
    if (col[0].size() < 2 || col[0].back() != ':' ||
        !detail::whole_number(col[0].substr(0, col[0].size() - 1), 10))
        return std::nullopt;
    const std::size_t addr_width = is_ipv6 ? 32 : 8;
    ProcNetLine out;
    std::string_view local, remote;
    if (!detail::split_endpoint(col[1], addr_width, local, out.local_port) ||
        !detail::split_endpoint(col[2], addr_width, remote, out.remote_port))
        return std::nullopt;
    const auto state = detail::whole_number(col[3], 16, 2);
    const auto inode = detail::whole_number(col[9], 10);
    if (!state || !inode || !detail::hex_pair(col[4]) || !detail::hex_pair(col[5]) ||
        !detail::whole_number(col[6], 16) || !detail::whole_number(col[7], 10) ||
        !detail::whole_number(col[8], 10))
        return std::nullopt;
    out.local_addr = is_ipv6 ? parse_ipv6(local) : parse_ipv4(local);
    out.remote_addr = is_ipv6 ? parse_ipv6(remote) : parse_ipv4(remote);
    if (is_tcp)
        out.state = tcp_state_str(static_cast<int>(*state));
    out.inode = *inode;
    return out;
}

} // namespace yuzu::shared::proc_net

#endif // !defined(_WIN32)
