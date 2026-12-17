#include "analytics_event_store.hpp"
#include "analytics_sink_destination.hpp"
#include "outbound_destination_guard.hpp"
#include "outbound_http_client.hpp"
#include "refusal_throttle.hpp"

#include <httplib.h>
#include <spdlog/spdlog.h>

#include <yuzu/metrics.hpp>

#include <chrono>
#include <cstdint>
#include <fstream>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::server {

// ── JsonLinesSink ──────────────────────────────────────────────────────────

class JsonLinesSink : public AnalyticsEventSink {
public:
    explicit JsonLinesSink(std::filesystem::path path) : path_(std::move(path)) {}

    bool send(std::span<const AnalyticsEvent> batch) override {
        std::ofstream out(path_, std::ios::app);
        if (!out) {
            spdlog::error("JsonLinesSink: failed to open {}", path_.string());
            return false;
        }
        for (const auto& event : batch) {
            nlohmann::json j = event;
            out << j.dump() << '\n';
        }
        return out.good();
    }

    std::string name() const override { return "jsonlines:" + path_.string(); }

private:
    std::filesystem::path path_;
};

// ── ClickHouseSink ─────────────────────────────────────────────────────────

// Delivery to the operator-set ClickHouse destination (#8277, refs #663). The destination is
// vetted under DestinationPolicy::legacy_delivery() on every send (the third caller of that tier,
// after webhook and offload-target delivery): the never-allowed address tier is refused with no
// switch, loopback and private ranges are accepted because an on-prem ClickHouse is the intended
// deployment, a name is resolved once and the connect is pinned to the vetted answer. Whether that
// tier should become operator-selectable is the #4816 consumer decision. Only the rebuilt origin
// (`ClickHouseTarget::origin`) is ever logged or named; credentials never reach a log line.
class ClickHouseSink : public AnalyticsEventSink {
public:
    ClickHouseSink(ClickHouseTarget target, std::string database, std::string table,
                   std::string username, std::string password, ClickHouseSinkOptions options)
        : target_(std::move(target)), database_(std::move(database)), table_(std::move(table)),
          username_(std::move(username)), password_(std::move(password)),
          options_(std::move(options)) {}

    bool send(std::span<const AnalyticsEvent> batch) override {
        // Vet the destination BEFORE the body, the credential header or any socket exists.
        const VettedDestination vetted = vet_delivery_destination(
            target_.origin, DestinationPolicy::legacy_delivery(), std::chrono::seconds(3),
            options_.lookup, options_.pool);
        if (vetted.verdict != DestinationVerdict::Allow) {
            const char* cause = destination_cause(vetted.verdict);
            if (options_.metrics)
                options_.metrics->counter("yuzu_server_analytics_sink_refused_total",
                                          {{"cause", cause}})
                    .increment();
            if (throttle_.admit(kRefusedKey))
                spdlog::warn("ClickHouseSink: delivery to {} declined - {}{}{}", target_.origin,
                             cause, *vetted.refused_class != '\0' ? ": " : "",
                             vetted.refused_class);
            return false;
        }
        warn_if_plain_http_to_public(vetted);

        std::string body;
        for (const auto& event : batch) {
            nlohmann::json j = event;
            body += j.dump();
            body += '\n';
        }

        // Simple percent-encode for the INSERT query (spaces -> %20). database_ and table_ passed
        // is_valid_clickhouse_identifier at startup.
        auto insert_sql = "INSERT INTO " + table_ + " FORMAT JSONEachRow";
        std::string encoded;
        for (char c : insert_sql) {
            if (c == ' ')
                encoded += "%20";
            else
                encoded += c;
        }
        auto query = "/?database=" + database_ + "&query=" + encoded;

        httplib::Headers headers;
        if (!username_.empty()) {
            headers.emplace("X-ClickHouse-User", username_);
            headers.emplace("X-ClickHouse-Key", password_);
        }

        // A resolved name keeps its dual-stack fallback: each vetted address (IPv4 first) is tried
        // in turn, every one judged above. A literal host has nothing to pin.
        std::vector<std::string> targets =
            vetted.pinned_ips.empty() ? std::vector<std::string>{std::string{}} : vetted.pinned_ips;
        if (targets.size() > kMaxDeliveryConnectAddresses) {
            spdlog::warn("ClickHouseSink: {} vetted addresses for {}, trying the first {} only",
                         targets.size(), target_.origin, kMaxDeliveryConnectAddresses);
            if (options_.metrics)
                options_.metrics->counter("yuzu_server_delivery_connect_addresses_truncated_total")
                    .increment();
            targets.resize(kMaxDeliveryConnectAddresses);
        }

        StatusBodyPrefixOutcome outcome;
        for (const auto& ip : targets) {
            httplib::Client cli(target_.origin);
            // The client must be pointed at exactly the host and port that were judged: an origin
            // httplib cannot parse falls back to a different host on port 80.
            if (!client_matches_target(cli.host(), cli.port(), vetted.host, target_.port)) {
                if (options_.metrics)
                    options_.metrics->counter("yuzu_server_analytics_sink_refused_total",
                                              {{"cause", "destination_mismatch"}})
                        .increment();
                if (throttle_.admit(kRefusedKey))
                    spdlog::warn("ClickHouseSink: delivery to {} declined - destination_mismatch",
                                 target_.origin);
                return false;
            }
            harden_outbound_client(cli, OutboundBodyCap::StatusOnly);
            // A redirect would carry the POST (and the credential headers) to an address nobody
            // vetted: never followed.
            cli.set_follow_location(false);
            if (!ip.empty())
                cli.set_hostname_addr_map({{vetted.host, ip}});
            cli.set_connection_timeout(5);
            cli.set_read_timeout(10);
            cli.set_write_timeout(10);
            outcome = post_status_with_body_prefix(cli, query, headers, body, "application/json");
            if (outcome.error == httplib::Error::Success)
                break;
            // Next address only when nothing was sent (the connect failed or timed out): after that
            // a second POST would insert the batch twice.
            if (outcome.error != httplib::Error::Connection &&
                outcome.error != httplib::Error::ConnectionTimeout)
                break;
        }

        if (outcome.status == 0) {
            spdlog::warn("ClickHouseSink: connection failed to {}: {}", target_.origin,
                         httplib::to_string(outcome.error));
            return false;
        }
        if (outcome.status != 200) {
            // The body is the sink's own diagnostic text (ClickHouse names the cause there): kept
            // only as a bounded, escaped prefix, and only when identity-encoded.
            spdlog::warn("ClickHouseSink: HTTP {} from {} - {}", outcome.status, target_.origin,
                         outcome.body_identity_encoded
                             ? escape_body_prefix_for_log(outcome.body_prefix)
                             : std::string{"<encoded body>"});
            return false;
        }
        if (outcome.body_discarded)
            spdlog::warn("ClickHouseSink: status 200 received from {}, response body discarded "
                         "(over the {} byte cap, or the read failed): {}",
                         target_.origin, static_cast<std::size_t>(OutboundBodyCap::StatusOnly),
                         httplib::to_string(outcome.error));
        return true;
    }

    std::string name() const override { return "clickhouse:" + target_.origin; }

private:
    static constexpr std::int64_t kRefusedKey = 0;
    static constexpr std::int64_t kPlainHttpKey = 1;

    // One throttled warning (analytics_sink_destination.hpp, is_plain_http_to_public).
    void warn_if_plain_http_to_public(const VettedDestination& vetted) {
        if (is_plain_http_to_public(target_, vetted) && throttle_.admit(kPlainHttpKey))
            spdlog::warn("ClickHouseSink: {} is plain http to a public address; events and the "
                         "ClickHouse credential header cross the network unencrypted (use https)",
                         target_.origin);
    }

    ClickHouseTarget target_;
    std::string database_;
    std::string table_;
    std::string username_;
    std::string password_;
    ClickHouseSinkOptions options_;
    RefusalThrottle throttle_;
};

// ── Factory functions ──────────────────────────────────────────────────────

std::unique_ptr<AnalyticsEventSink> make_jsonlines_sink(const std::filesystem::path& path) {
    return std::make_unique<JsonLinesSink>(path);
}

std::unique_ptr<AnalyticsEventSink>
make_clickhouse_sink(ClickHouseTarget target, const std::string& database, const std::string& table,
                     const std::string& username, const std::string& password,
                     ClickHouseSinkOptions options) {
    return std::make_unique<ClickHouseSink>(std::move(target), database, table, username, password,
                                            std::move(options));
}

} // namespace yuzu::server
