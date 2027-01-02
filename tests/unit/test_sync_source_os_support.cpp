// os_support daily-sync tests (ADR-0016): the report bytes and the cycles that send nothing. The
// plugin is a fake descriptor and every bounded call is a scripted runner.

#include <catch2/catch_test_macros.hpp>

#include <os_info_parsers.hpp> // support_end_rows: the plugin's own answer

#include "bounded_collectors.hpp"
#include "sync_canonical.hpp" // sha256_hex
#include "sync_source_os_support.hpp"

#include <yuzu/plugin.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

using yuzu::agent::CollectorCallResult;
using yuzu::agent::CollectorRunner;
using yuzu::agent::CollectorWorkers;
using yuzu::agent::LocalDispatcher;
using yuzu::agent::make_os_support_source;
using yuzu::shared::BoundedCallStatus;

namespace {

std::string g_os_support_answer;
YuzuResultStatus g_os_support_status = YUZU_RESULT_STATUS_OK;

int os_support_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam*, std::size_t) {
    if (std::string_view{action} != "support_end")
        return 1;
    yuzu_ctx_write_output(ctx, g_os_support_answer.c_str());
    yuzu_ctx_set_result_status(ctx, g_os_support_status, YUZU_RESULT_COMPLETENESS_FULL, "");
    return 0;
}

const char* const kOsInfoActions[] = {"support_end", nullptr};
const YuzuPluginDescriptor kFakeOsInfo = {
    YUZU_PLUGIN_ABI_VERSION, "os_info", "1.0.0",            "test fake", kOsInfoActions,
    nullptr,                 nullptr,   os_support_execute, nullptr};

// Answers Completed by running the call, or the scripted status without running it.
CollectorRunner scripted(BoundedCallStatus status = BoundedCallStatus::Completed) {
    return [status](std::chrono::milliseconds,
                    std::function<LocalDispatcher::Result()> fn) -> CollectorCallResult {
        if (status != BoundedCallStatus::Completed)
            return {std::nullopt, status};
        return {fn(), BoundedCallStatus::Completed};
    };
}

void answer(std::string text, YuzuResultStatus status = YUZU_RESULT_STATUS_OK) {
    g_os_support_answer = std::move(text);
    g_os_support_status = status;
}

// What the plugin answers on a host with `os_release`: its own rows, joined as the capture joins
// them.
std::string plugin_answer(std::string_view os_release) {
    std::string text;
    for (const auto& row :
         yuzu::os_info::support_end_rows(yuzu::os_info::support_end_facts(os_release))) {
        if (!text.empty())
            text += '\n';
        text += row;
    }
    return text;
}

std::string declared_answer() {
    return plugin_answer("ID=fedora\nVERSION_ID=41\nSUPPORT_END=2026-12-15\n");
}

} // namespace

TEST_CASE("os_support: the three values become the report bytes", "[sync][os_support]") {
    answer(declared_answer());
    auto src = make_os_support_source(&kFakeOsInfo, std::make_shared<CollectorWorkers>(),
                                      scripted());
    const auto got = src.collect();
    REQUIRE(got.has_value());
    CHECK(got->first == "v1\x1f" "fedora\x1f" "41\x1f" "2026-12-15\x1e");
    CHECK(got->second == yuzu::agent::sha256_hex(got->first));
    CHECK(src.name == "os_support");
    CHECK(src.interval == std::chrono::hours{24});
    CHECK(src.wants_blob());
    CHECK(src.skip_backoff);
    CHECK(src.skip_reason().empty());
}

TEST_CASE("os_support: no declared date sends nothing", "[sync][os_support]") {
    answer(plugin_answer("ID=debian\nVERSION_ID=13\n"));
    auto src = make_os_support_source(&kFakeOsInfo, std::make_shared<CollectorWorkers>(),
                                      scripted());
    CHECK_FALSE(src.collect().has_value());
    CHECK(src.skip_reason().empty());
}

TEST_CASE("os_support: an unsupported answer sends nothing", "[sync][os_support]") {
    answer("status|support_end|unsupported|macos:os_info:support_end:unsupported\n",
           YUZU_RESULT_STATUS_UNAVAILABLE);
    auto src = make_os_support_source(&kFakeOsInfo, std::make_shared<CollectorWorkers>(),
                                      scripted());
    CHECK_FALSE(src.collect().has_value());
    CHECK(src.skip_reason().empty());
}

TEST_CASE("os_support: a call that does not answer sends nothing and says why",
          "[sync][os_support]") {
    answer(declared_answer());
    auto workers = std::make_shared<CollectorWorkers>();

    auto rejected = make_os_support_source(&kFakeOsInfo, workers,
                                           scripted(BoundedCallStatus::Rejected));
    CHECK_FALSE(rejected.collect().has_value());
    CHECK(rejected.skip_reason() == "os_info.support_end:rejected");

    auto timed_out = make_os_support_source(&kFakeOsInfo, workers,
                                            scripted(BoundedCallStatus::TimedOut));
    CHECK_FALSE(timed_out.collect().has_value());
    CHECK(timed_out.skip_reason() == "os_info.support_end:timed_out");

    auto not_loaded = make_os_support_source(nullptr, workers, scripted());
    CHECK_FALSE(not_loaded.collect().has_value());
    CHECK(not_loaded.skip_reason() == "os_info.support_end:not_loaded");

    REQUIRE(workers->try_begin("os_info"));
    auto busy = make_os_support_source(&kFakeOsInfo, workers, scripted());
    CHECK_FALSE(busy.collect().has_value());
    CHECK(busy.skip_reason() == "os_info.support_end:busy");
    workers->end("os_info");
    // The next cycle starts clean.
    CHECK(busy.collect().has_value());
    CHECK(busy.skip_reason().empty());
}
