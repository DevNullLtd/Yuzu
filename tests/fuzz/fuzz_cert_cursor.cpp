// libFuzzer harness for the sealed cursor of the certificates actions: the body codec and the seal around it
// (agents/plugins/certificates/src/certificates_cursor.hpp). The token is wholly caller controlled, so the decoder
// must be total, and everything it accepts must be the canonical spelling of what it decodes to (the harness aborts
// otherwise).
//
// THE MAC. A mutation of a token almost never carries a valid mac, so it would die at the mac check and the body
// decoder would never be reached. Each input is therefore used three ways: as a token under the harness key (it is
// refused unless it is a token this harness issued), as a body, and as a body the harness seals and opens again, so
// a mutation of any field reaches the field checks.
//
// A fourth way: the text of a file position (the position field of a cursor, certificates_cursor.hpp decode_file_pos),
// whose number bounds, guard rule, piece rule and field count must hold for any text. A fifth: the piece suffix of a keyed or
// indexed position (`+<offset>@<id>`, detail::split_piece_suffix), total and canonical for any text.
//
// Seeds (tests/fuzz/corpus/fuzz_cert_cursor): two tokens this harness's key issued (a source cursor and a parked
// one, for the first way) and the two bodies they seal (for the other two), one file position (the fourth way) and one keyed position with a piece suffix (the fifth).
// The key is the one below.
//
// It includes certificates_cursor.hpp, which reaches cert_budget.hpp, file_search_cursor.hpp (and with it
// file_search_position.hpp and base64.hpp), fs_read.hpp (and with it secret_bytes.hpp) and sealed_token.hpp (and with
// it hmac_sha256.hpp and sha256.hpp), and the standard library: the container build (.clusterfuzzlite/build.sh)
// compiles in-tree sources with no dependency manager.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding sources. A
// source in agents/shared that this target reaches needs the path filter of both cflite workflows (cflite-pr.yml,
// cflite-batch.yml); the .clusterfuzzlite/README.md targets table carries this target's row.

#include "../../agents/plugins/certificates/src/certificates_cursor.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

namespace cd = yuzu::certificates_discover;
namespace st = yuzu::shared::sealed_token;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

st::Key key_of(unsigned char fill) {
    st::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(fill + i);
    return k;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const st::Key kKey = key_of(0x5a);
    static const st::Key kOtherKey = key_of(0xa5);
    static constexpr cd::CursorShape kOtherShape{.label = "yuzu.certificates.walk.cursor"};

    const std::string_view raw(reinterpret_cast<const char*>(data), size);

    // As a token: total, and an accepted token is the one canonical spelling of its state.
    if (const auto state = cd::decode_cursor(raw, kKey))
        require(cd::encode_cursor(*state, kKey) == raw);

    // As a body: total, and an accepted body is the one canonical encoding of its state.
    const auto body = cd::decode_cursor_body(raw);
    if (body)
        require(cd::encode_cursor_body(*body) == raw);

    // As a body the harness seals: a token opens exactly when its body decodes (and the token fits its bound), to the
    // state the body decodes to, and under no other key and no other label.
    const std::string token = st::seal(cd::kCursorPrefix, cd::kCursorLabel, raw, kKey);
    require(!token.empty()); // the key is set and the prefix has no dot
    const auto sealed = cd::decode_cursor(token, kKey);
    require(sealed.has_value() == (body.has_value() && token.size() <= cd::kMaxCursorBytes));
    if (sealed)
        require(cd::encode_cursor_body(*sealed) == raw);
    require(!cd::decode_cursor(token, kOtherKey));
    require(!cd::decode_cursor(token, kKey, kOtherShape));

    // As a file position: total; an accepted one holds every field inside its bound (so it re-encodes inside the size the
    // walk's cursor is sized for) and is the same position after its own encoding.
    if (const auto pos = cd::detail::decode_file_pos(raw)) {
        require(pos->skip <= cd::kMaxFilePosCount && pos->count <= cd::kMaxFilePosCount);
        require(pos->tries < cd::kMaxReadTries && pos->passed <= cd::kBatchCandidates && pos->passes < cd::kMaxPassSlices);
        require(pos->piece % cd::kCursorPieceBytes == 0 && pos->piece < cd::kCursorMaxPiecedBytes);
        require(pos->piece == 0 || pos->stamp.has_value());
        require(pos->guard.empty() == (pos->passed == 0));
        require(pos->stamp.has_value() || pos->count == 0);
        const auto again = cd::detail::decode_file_pos(cd::detail::encode_file_pos(*pos));
        require(again && again->pos == pos->pos && again->skip == pos->skip && again->stamp == pos->stamp &&
                again->count == pos->count && again->tries == pos->tries && again->passed == pos->passed &&
                again->guard == pos->guard && again->passes == pos->passes && again->piece == pos->piece);
    }

    // As the position of a keyed or indexed source: the suffix is split off or the text is refused, and what is accepted is
    // the text again: the position before the suffix and the suffix spelled from its parts.
    if (const auto split = cd::detail::split_piece_suffix(raw)) {
        require(split->offset == 0 ? split->position == raw && split->id.empty()
                                   : std::string(split->position) + cd::detail::piece_suffix(split->offset, split->id) == raw);
        require(split->offset % cd::kCursorPieceBytes == 0 && split->offset < cd::kCursorMaxPiecedBytes);
    }
    return 0;
}
