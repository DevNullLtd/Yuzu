#include <yuzu/agent/tag_key_store.hpp>

#include <tag_key_format.hpp>

#include <algorithm>
#include <string_view>

namespace yuzu::agent {

namespace tk = yuzu::shared::tag_key;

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

TagKeyOpen TagKey::rotate(const std::filesystem::path&) {
    return TagKeyOpen{TagKeyStatus::unsupported, TagKeyReason::none, false, std::nullopt};
}

} // namespace yuzu::agent
