// libFuzzer harness for what a request names to the components actions: the sealed cursor
// (agents/plugins/components/src/component_cursor.hpp: the seal and the body codec inside open_cursor, with the
// fs1 position it carries) and the operator root parsers (component_root.hpp). Both strings are wholly caller
// controlled, so each must be total; an accepted cursor must be the canonical spelling of what it decodes to and
// an accepted root must be absolute (the harness aborts otherwise).
//
// THE MAC. A mutation of a token almost never carries a valid mac, so it would die at the mac check and the body
// decoder would never be reached. Each input is therefore used as a token under the harness key (refused unless
// the harness issued it), as a body the harness seals and opens again, and as a root.
//
// Seeds (tests/fuzz/corpus/fuzz_component_cursor): a token this harness's key issued for its request, the body it
// seals and one root. The key and the request are the ones below.
//
// It includes only in-tree headers (agents/shared and the components plugin sources) and the standard library:
// the container build (.clusterfuzzlite/build.sh) compiles in-tree sources with no dependency manager.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding sources;
// the .clusterfuzzlite/README.md targets table carries this target's row.

#include "../../agents/plugins/components/src/component_cursor.hpp"
#include "../../agents/plugins/components/src/component_root.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

namespace ci = yuzu::components;
namespace st = yuzu::shared::sealed_token;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

ci::CursorKey key_of(unsigned char fill) {
    ci::CursorKey k{};
    k.fill(fill);
    return k;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const ci::CursorKey kKey = key_of(0x5a);
    static const ci::CursorKey kOtherKey = key_of(0xa5);
    static const ci::PlanHash kRequest = [] {
        ci::PlanHash h{};
        h.fill(0x42);
        return h;
    }();

    const std::string_view raw(reinterpret_cast<const char*>(data), size);

    // As a token: total, and an accepted token is the one canonical spelling of its state.
    if (const auto c = ci::open_cursor(raw, kKey, kRequest))
        require(ci::seal_cursor(*c, kKey) == raw);

    // As a body the harness seals: total, an accepted body is the one canonical encoding of its state, and no
    // other key opens it.
    const std::string token = st::seal(ci::kCursorTokenPrefix, ci::kCursorTokenLabel, raw, kKey);
    if (const auto c = ci::open_cursor(token, kKey, kRequest))
        require(ci::cursor_detail::encode_body(*c) == raw);
    require(!ci::open_cursor(token, kOtherKey, kRequest));

    // As a root: total, and an accepted root is absolute. The drive is judged fixed (DRIVE_FIXED), so the
    // Windows parser's own rules are what is reached.
    if (const auto root = ci::parse_posix_root(raw))
        require(root->starts_with('/'));
    if (const auto root = ci::parse_windows_root(raw, [](char) -> unsigned { return 3; }))
        require(root->size() > 3 && (*root)[1] == ':' && (*root)[2] == '\\');
    return 0;
}
