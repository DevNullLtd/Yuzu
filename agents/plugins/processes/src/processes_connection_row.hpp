#pragma once
// The `connections` output row. The order is the wire order declared by
// crossplatform.process.connections; test_connection_evidence.cpp pins it.
#include "processes_rows.hpp"
#include <yuzu/agent/connection_evidence.hpp>
#include <format>
#include <string>

namespace yuzu::processes {
struct ConnectionIdentity {
    std::string verdict{"unknown"}, start_token, name, parent, owner, path, sha256;
};
inline std::string connection_row(const connections::Observation& row, const ConnectionIdentity& who,
                                  const std::string& coverage) {
    return std::format("{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}{}", row.event,
                       row.source, row.observed_ms, row.proto, row.local_addr, row.local_port,
                       row.remote_addr, row.remote_port, row.state, row.pid, who.verdict,
                       who.start_token, sanitize_field(who.name), who.parent,
                       sanitize_field(who.owner), sanitize_field(who.path), who.sha256, coverage,
                       row.shared ? "+shared_socket" : "");
}
} // namespace yuzu::processes
