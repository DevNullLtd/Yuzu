#pragma once

/**
 * win_tcp_state.hpp -- the one table of Windows TCP state names. A MIB_TCP_STATE number (the
 * dwState of a MIB_TCPROW or MIB_TCP6ROW, and the state of an owner-pid table row) read under
 * these names by the netstat plugin, the Echo network collector and the open-descriptor leg, so
 * one connection never reads under two spellings. Pure: no Windows header, so every OS compiles
 * and tests it. Any other number is "UNKNOWN".
 */

#include <cstdint>
#include <string_view>

namespace yuzu::shared {

inline constexpr std::uint32_t kWinTcpStateListen = 2;

constexpr std::string_view win_tcp_state_name(std::uint32_t state) noexcept {
    switch (state) {
    case 1:
        return "CLOSED";
    case 2:
        return "LISTEN";
    case 3:
        return "SYN_SENT";
    case 4:
        return "SYN_RECV";
    case 5:
        return "ESTABLISHED";
    case 6:
        return "FIN_WAIT1";
    case 7:
        return "FIN_WAIT2";
    case 8:
        return "CLOSE_WAIT";
    case 9:
        return "CLOSING";
    case 10:
        return "LAST_ACK";
    case 11:
        return "TIME_WAIT";
    case 12:
        return "DELETE_TCB";
    default:
        return "UNKNOWN";
    }
}

/// A listener has no peer: the OS leaves its remote fields as they were, not as a peer.
constexpr bool win_tcp_listening(std::uint32_t state) noexcept {
    return state == kWinTcpStateListen;
}

} // namespace yuzu::shared
