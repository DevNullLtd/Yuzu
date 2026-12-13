#include <yuzu/agent/tag_key_store.hpp>

#include <tag_key_format.hpp>

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::agent {

namespace tk = yuzu::shared::tag_key;

namespace {

struct Loaded {
    TagKeyReason reason = TagKeyReason::none;
    bool absent = false;
    tk::Payload payload; ///< meaningful when the reason is none and the file is not absent
};

Loaded refused(TagKeyReason reason) {
    Loaded out;
    out.reason = reason;
    return out;
}

TagKeyReason reason_of(tk::FormatError e) noexcept {
    switch (e) {
    case tk::FormatError::short_file: return TagKeyReason::short_file;
    case tk::FormatError::oversize: return TagKeyReason::oversize;
    case tk::FormatError::bad_magic: return TagKeyReason::bad_magic;
    case tk::FormatError::bad_version: return TagKeyReason::bad_version;
    case tk::FormatError::bad_generation: return TagKeyReason::bad_generation;
    }
    return TagKeyReason::io_error;
}

TagKeyOpen unavailable(TagKeyReason reason) {
    return TagKeyOpen{TagKeyStatus::unavailable, reason, false, std::nullopt};
}

/// Reads and decodes the key file. Never creates, repairs, moves or deletes: it calls no operation that
/// could.
Loaded load(const TagKeyOps& ops, const std::filesystem::path& file) {
    TagKeyFileRead read = ops.read_file(file);
    const tk::WipeOnExit wipe_read{read.bytes};
    if (read.absent)
        return Loaded{TagKeyReason::none, true, {}};
    if (read.reason != TagKeyReason::none)
        return refused(read.reason);
    if (read.bytes.size() > tk::kMaxFileBytes)
        return refused(TagKeyReason::oversize);

    std::string unwrapped;
    const tk::WipeOnExit wipe_unwrapped{unwrapped};
    std::string_view payload_bytes = read.bytes;
    if (ops.unwrap) {
        const auto blob = tk::decode_envelope(read.bytes);
        if (!blob)
            return refused(reason_of(blob.error()));
        auto plain = ops.unwrap(*blob);
        if (!plain)
            return refused(TagKeyReason::unwrap_failed);
        unwrapped = std::move(*plain);
        payload_bytes = unwrapped;
    }
    const auto decoded = tk::decode_payload(payload_bytes);
    if (!decoded)
        return refused(reason_of(decoded.error()));
    Loaded out;
    out.payload = *decoded;
    return out;
}

} // namespace

TagKey::TagKey(std::uint8_t generation, const std::array<unsigned char, 32>& key) noexcept
    : key_(key), generation_(generation) {}

TagKey::TagKey(TagKey&& other) noexcept : key_(other.key_), generation_(other.generation_) {
    const tk::WipeOnExit wipe_source{other.key_};
}

TagKey& TagKey::operator=(TagKey&& other) noexcept {
    if (this != &other) {
        key_ = other.key_;
        generation_ = other.generation_;
        const tk::WipeOnExit wipe_source{other.key_};
    }
    return *this;
}

TagKey::~TagKey() {
    tk::wipe(key_.data(), key_.size());
}

std::array<unsigned char, 16> TagKey::mac(std::span<const std::byte> message) const {
    return tk::mac16(key_, std::string_view(reinterpret_cast<const char*>(message.data()), message.size()));
}

TagMacCheck TagKey::verify(std::span<const std::byte> message,
                           std::span<const unsigned char, 16> mac_bytes) const {
    tk::Mac presented;
    std::copy(mac_bytes.begin(), mac_bytes.end(), presented.begin());
    return tk::mac_equal(mac(message), presented) ? TagMacCheck::authentic_needs_continuity
                                                  : TagMacCheck::mismatch;
}

TagKeyOpen TagKey::open_or_create(const std::filesystem::path&) {
    return TagKeyOpen{TagKeyStatus::unsupported, TagKeyReason::none, false, std::nullopt};
}

TagKeyOpen TagKey::open_or_create_for_test(const std::filesystem::path& data_dir, const TagKeyOps& ops) {
    if (ops.check_volume) {
        if (const TagKeyReason reason = ops.check_volume(data_dir); reason != TagKeyReason::none)
            return unavailable(reason);
    }
    Loaded loaded = load(ops, data_dir / std::filesystem::path(kTagKeyFileName));
    const tk::WipeOnExit wipe_key{loaded.payload.key};
    if (loaded.absent)
        return unavailable(TagKeyReason::io_error);
    if (loaded.reason != TagKeyReason::none)
        return unavailable(loaded.reason);
    TagKeyOpen out{TagKeyStatus::ready, TagKeyReason::none, false, std::nullopt};
    out.key.emplace(TagKey(loaded.payload.generation, loaded.payload.key));
    return out;
}

TagKeyOpen TagKey::rotate(const std::filesystem::path&) {
    return TagKeyOpen{TagKeyStatus::unsupported, TagKeyReason::none, false, std::nullopt};
}

} // namespace yuzu::agent
