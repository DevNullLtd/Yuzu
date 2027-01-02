#include "sync_source_os_support.hpp"

#include "sync_canonical.hpp" // sha256_hex

#include <spdlog/spdlog.h>

#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::agent {

namespace {

// The value of the `<key>|<value>` row in `text`; empty when there is no row or the value is `-`.
std::string_view row_value(std::string_view text, std::string_view key) {
    while (!text.empty()) {
        std::string_view line = text.substr(0, text.find('\n'));
        text.remove_prefix(line.size() < text.size() ? line.size() + 1 : text.size());
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (line.size() > key.size() && line.starts_with(key) && line[key.size()] == '|') {
            const auto value = line.substr(key.size() + 1);
            return value == "-" ? std::string_view{} : value;
        }
    }
    return {};
}

// The report, or nullopt when the answer lacks any of the three values.
std::optional<std::string> render_os_support_blob(std::string_view answer) {
    const auto id = row_value(answer, "os_id");
    const auto version = row_value(answer, "os_version_id");
    const auto date = row_value(answer, "support_end");
    if (id.empty() || version.empty() || date.empty())
        return std::nullopt;
    std::string blob = "v1\x1f";
    blob += id;
    blob += '\x1f';
    blob += version;
    blob += '\x1f';
    blob += date;
    blob += '\x1e';
    return blob;
}

} // namespace

SyncSource make_os_support_source(const YuzuPluginDescriptor* os_info,
                                  std::shared_ptr<CollectorWorkers> workers,
                                  CollectorRunner runner) {
    SyncSource src;
    src.name = "os_support";
    src.interval = std::chrono::hours{24};
    src.skip_backoff = true;
    src.wants_blob = []() { return true; };
    // collect() and skip_reason() both run on the ticking thread.
    auto last_skip = std::make_shared<std::string>();
    src.skip_reason = [last_skip]() { return *last_skip; };
    src.collect = [os_info, workers = std::move(workers), runner = std::move(runner),
                   last_skip]() -> std::optional<std::pair<std::string, std::string>> {
        last_skip->clear();
        const CollectorCall call = bounded_collector_call(
            workers, "os_info", os_info, "support_end", {}, kOsSupportActionLimit,
            LocalDispatcher::kCaptureMaxBytes, runner);
        std::string_view outcome;
        switch (call.outcome) {
        case CollectorCall::Outcome::busy:
            outcome = "busy";
            break;
        case CollectorCall::Outcome::rejected:
            outcome = "rejected";
            break;
        case CollectorCall::Outcome::timed_out:
            outcome = "timed_out";
            break;
        case CollectorCall::Outcome::not_loaded:
            outcome = "not_loaded";
            break;
        case CollectorCall::Outcome::completed:
            break;
        }
        if (!outcome.empty()) {
            *last_skip = "os_info.support_end:" + std::string(outcome);
            spdlog::warn("sync: os_support did not get an answer ({}) — skipping this cycle",
                         outcome);
            return std::nullopt;
        }
        auto blob = render_os_support_blob(call.result.captured);
        // No fact to send (none declared, the file could not be read, or the OS is unsupported).
        // The scheduler records the empty answer as a skip with no reason (so no skip tag) and
        // retries it on the skip backoff.
        if (!blob)
            return std::nullopt;
        std::string hash = sha256_hex(*blob);
        return std::make_pair(std::move(*blob), std::move(hash));
    };
    return src;
}

} // namespace yuzu::agent
