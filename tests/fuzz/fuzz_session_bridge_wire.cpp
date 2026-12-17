// libFuzzer harness for agents/shared/session_bridge_wire.hpp -- the frames a session helper (a
// process running as the signed-in user) sends the agent daemon. The decoder must be total, every
// accepted frame must be the canonical spelling of what it decodes to, and a row that passes the
// daemon's checks must never carry, as the SERVER parses it, a key only the daemon writes or a key
// outside printable ASCII (the harness aborts otherwise).
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when
// adding sources.

#include "../../agents/shared/session_bridge_wire.hpp"
#include "../../server/core/src/result_parsing.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <variant>

namespace wire = yuzu::shared::session_wire;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

void check_key(std::string key) {
    require(!key.empty());
    for (char& c : key) {
        require(static_cast<unsigned char>(c) >= 0x21 && static_cast<unsigned char>(c) <= 0x7E);
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    for (const char* reserved : {"user", "session", "stream_id", "state", "expires_at", "gap", "trail"})
        require(key != reserved);
}

void check_rows(const wire::SanitizedRows& rows) {
    for (const auto& row : rows.lines) {
        const auto seen = yuzu::server::split_output_lines(row);
        require(seen.size() == 1 && seen.front() == row); // the server reads it as the same row
        check_key(yuzu::server::split_fields("interaction", row).front());
        check_key(yuzu::server::split_all_pipes(row).front());
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    check_rows(wire::sanitize_output(input)); // the row checks see raw bytes too

    (void)wire::body_length(std::as_bytes(std::span{data, size}));
    const auto frame = wire::decode_frame(std::as_bytes(std::span{data, size}));
    if (!frame)
        return 0;
    const auto again = wire::encode_frame(*frame);
    require(again && *again == input);

    if (const auto* result = std::get_if<wire::Result>(&frame->body)) {
        check_rows(wire::sanitize_output(result->output));
        require(wire::clamp_status(result->status) <= YUZU_RESULT_STATUS_CONSTRAINED);
        require(wire::clamp_completeness(result->completeness) <=
                YUZU_RESULT_COMPLETENESS_PARTIAL);
        (void)wire::printable_text(result->provenance);
    } else if (const auto* row = std::get_if<wire::Row>(&frame->body)) {
        check_rows(wire::sanitize_row(row->text));
    } else if (const auto* end = std::get_if<wire::StreamEnd>(&frame->body)) {
        const auto rc = wire::clamp_collect_rc(end->rc);
        require(rc >= YUZU_COLLECT_DONE && rc <= YUZU_COLLECT_DECLINED);
    }
    return 0;
}
