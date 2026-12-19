#pragma once

/// Shared test helper for #7815: a StreamAuthorityApi for a harness that attaches an SSE execution
/// stream but does not exercise the authority recheck (the attach, replay, projection and lease
/// cases that predate the seam). A route whose seam is null answers 503 at attach, so every such
/// harness must wire one.
///
/// The seam is inert on purpose: its recheck answers "indeterminate" and its tick and lifetime
/// are far beyond any test's duration, so a provider that consults it inside a test sees no
/// recheck and no lifetime close. A case that WANTS a recheck builds its own seam through
/// `make_stream_authority_api` with an injected clock and a zero tick.

#include "../../../server/core/src/stream_authority_api.hpp"

#include <chrono>
#include <memory>

namespace yuzu::test {

[[nodiscard]] inline std::shared_ptr<const yuzu::server::stream_revalidate::StreamAuthorityApi>
inert_stream_authority_api() {
    namespace sr = yuzu::server::stream_revalidate;
    sr::StreamAuthorityWatch::Config cfg;
    cfg.tick = std::chrono::hours(1);
    cfg.tick_jitter_max = std::chrono::milliseconds(0);
    cfg.lifetime = std::chrono::hours(24);
    return sr::make_stream_authority_api(
        [](const httplib::Request&, const std::string&, const std::vector<sr::ScopeTarget>&) {
            return sr::StreamRecheck{};
        },
        {}, nullptr, {}, cfg);
}

} // namespace yuzu::test
