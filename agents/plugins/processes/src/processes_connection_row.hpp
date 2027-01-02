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
// The process is the one that made the connection only when both listings hold it and it kept its
// program in between. Otherwise only the name the trace gave is reported, never a path or a hash.
inline ConnectionIdentity identify(const connections::Observation& row,
                                   const shared::ProcessDetailList& before,
                                   const shared::ProcessDetailList& after,
                                   const connections::Capture& capture) {
    ConnectionIdentity who;
    if (!row.pid)
        return who;
    const auto* first = connections::find_process(before, row.pid);
    const auto* last = connections::find_process(after, row.pid);
    if (!connections::same_instance(first, last) || capture.execed.contains(row.pid)) {
        who.verdict = first && last ? "changed" : "unverified";
        who.name = row.process_name;
        return who;
    }
    const auto text = [](const auto& f) {
        return f ? std::to_string(*f) : std::string{};
    };
    who.verdict = "stable";
    who.start_token = text(last->start_token);
    who.name = last->name;
    who.parent = text(last->ppid);
    who.owner = last->owner_sid.value_or(text(last->effective_uid));
    if (const auto it = capture.images.find(row.pid); it != capture.images.end()) {
        who.path = it->second.path;
        who.sha256 = it->second.hash;
    }
    return who;
}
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
