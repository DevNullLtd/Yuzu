#include "os_support_ingestion.hpp"

#include "agent.pb.h"
#include "software_lifecycle_store.hpp"

#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <optional>

namespace yuzu::server {

namespace {

constexpr const char* kSource = "os_support";
/// `v1`, a 32-byte id, a 32-byte version, a 10-byte date and four separators.
constexpr std::size_t kMaxBlobBytes = 2 + 32 + 32 + 10 + 4;

bool token_ok(std::string_view s, bool upper_allowed) {
    return !s.empty() && s.size() <= 32 &&
           std::all_of(s.begin(), s.end(), [upper_allowed](char c) {
               return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                      c == '-' || (upper_allowed && c >= 'A' && c <= 'Z');
           });
}

/// The fact the blob declares, without the reporting endpoint and the receipt time; nullopt for a
/// report that breaks any rule.
std::optional<DeclaredFact> parse_blob(std::string_view blob) {
    if (blob.size() > kMaxBlobBytes || !blob.ends_with('\x1e'))
        return std::nullopt;
    blob.remove_suffix(1);
    std::string_view field[3];
    for (auto& f : field) {
        const auto sep = blob.find('\x1f');
        if (sep == std::string_view::npos)
            return std::nullopt;
        f = blob.substr(0, sep);
        blob.remove_prefix(sep + 1);
    }
    // What is left is the date; a fifth field leaves a separator in it and fails the date check.
    if (field[0] != "v1" || !token_ok(field[1], false) || !token_ok(field[2], true) ||
        !is_lifecycle_date(blob))
        return std::nullopt;
    return DeclaredFact{{},
                        os_lifecycle_key("linux", field[1]),
                        std::string{field[2]},
                        LifecycleEvent::end_of_support,
                        std::string{blob},
                        0};
}

} // namespace

void ingest_os_support_report(SoftwareLifecycleStore& store, const std::string& agent_id,
                              const ::yuzu::agent::v1::InventoryReport& report,
                              ::yuzu::agent::v1::InventoryAck& ack,
                              ::yuzu::MetricsRegistry* metrics) {
    const auto emit = [&](const char* outcome) {
        if (metrics)
            metrics->counter("yuzu_inventory_ingest_total",
                             {{"source", kSource}, {"outcome", outcome}})
                .increment();
    };
    if (agent_id.empty() || !report.content_hashes().contains(kSource))
        return; // not due this cycle
    const auto bit = report.plugin_data().find(kSource);
    if (bit == report.plugin_data().end()) {
        emit("need_full"); // nothing is kept per endpoint to match a hash against
        ack.add_need_full(kSource);
        return;
    }
    auto fact = parse_blob(bit->second);
    if (!fact) {
        spdlog::warn("os_support: report from agent={} refused — dropping", agent_id);
        emit("dropped"); // `rejected` counts only a report over the 64-source cap
        return;
    }
    fact->agent_id = agent_id;
    fact->last_seen = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
    emit(store.upsert_declared({*fact}) ? "stored" : "error");
}

} // namespace yuzu::server
