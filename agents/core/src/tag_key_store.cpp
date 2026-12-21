#include <yuzu/agent/tag_key_store.hpp>

#include <tag_key_format.hpp>

#include <spdlog/spdlog.h>

#include "crypto_random.hpp"

#include <algorithm>
#include <exception>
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

/// The one barrier of the key's entry points: an operation (an injected one, an OS one, an allocation) that
/// throws answers unavailable/io_error, with the file as it was; no exception leaves the store.
template <typename Fn>
TagKeyOpen contained(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (...) {
        return unavailable(TagKeyReason::io_error);
    }
}

/// Whether every operation a call makes is there: an empty one would throw std::bad_function_call mid-call.
/// check_volume may be empty (no volume rule); wrap and unwrap are both set or both empty.
bool complete(const TagKeyOps& ops) noexcept {
    return ops.read_file && ops.random && ops.write_temp && ops.publish && ops.remove_temp &&
           static_cast<bool>(ops.wrap) == static_cast<bool>(ops.unwrap);
}

/// Reads and decodes the key file. Never creates, repairs, moves or deletes: it calls no operation that
/// could.
Loaded load(const TagKeyOps& ops, const std::filesystem::path& file) {
    TagKeyFileRead read = ops.read_file(file);
    if (read.absent)
        return Loaded{TagKeyReason::none, true, {}};
    if (read.reason != TagKeyReason::none)
        return refused(read.reason);
    if (read.bytes.size() > tk::kMaxFileBytes)
        return refused(TagKeyReason::oversize);

    yuzu::shared::SecretBytes unwrapped;
    std::string_view payload_bytes = read.bytes.view();
    if (ops.unwrap) {
        const auto blob = tk::decode_envelope(read.bytes.view());
        if (!blob)
            return refused(reason_of(blob.error()));
        auto plain = ops.unwrap(*blob);
        if (!plain)
            return refused(TagKeyReason::unwrap_failed);
        unwrapped = std::move(*plain);
        payload_bytes = unwrapped.view();
    }
    const auto decoded = tk::decode_payload(payload_bytes);
    if (!decoded)
        return refused(reason_of(decoded.error()));
    Loaded out;
    out.payload = *decoded;
    return out;
}

/// Removes the temporary file when the scope ends unless the publish consumed it.
class TempRemover {
public:
    TempRemover(const TagKeyOps& ops, const std::filesystem::path& temp) noexcept : ops_(ops), temp_(temp) {}
    TempRemover(const TempRemover&) = delete;
    TempRemover& operator=(const TempRemover&) = delete;
    ~TempRemover() {
        if (!armed_)
            return;
        try {
            ops_.remove_temp(temp_);
        } catch (...) {
            // A throw that leaves a destructor ends the process, and an outer barrier cannot catch it: the
            // temporary file stays, holding a key that was never published.
        }
    }
    void dismiss() noexcept { armed_ = false; }

private:
    const TagKeyOps& ops_;
    const std::filesystem::path& temp_;
    bool armed_ = true;
};

/// Draws a key, writes it to a temporary file at `generation` and publishes it at `file`; with `replace`
/// false nothing is replaced, and `published` is false when another writer's file was there first: that
/// file is the key to use.
TagKeyReason create(const TagKeyOps& ops, const std::filesystem::path& data_dir,
                    const std::filesystem::path& file, std::uint8_t generation, bool replace, bool& published) {
    published = false;
    yuzu::shared::SecretArray<tk::kKeyBytes> key{};
    if (!ops.random(key.value.data(), key.value.size()))
        return TagKeyReason::io_error;
    const yuzu::shared::SecretBytes payload = tk::encode_payload(generation, key.value);
    yuzu::shared::SecretBytes envelope;
    std::string_view to_write = payload.view();
    if (ops.wrap) {
        const auto blob = ops.wrap(payload.view());
        if (!blob)
            return TagKeyReason::io_error;
        // What is published must load back as this key: a wrap that does not unwrap to the payload is refused
        // before any file is written.
        const auto back = ops.unwrap(blob->view());
        if (!back || back->view() != payload.view())
            return TagKeyReason::io_error;
        envelope = tk::encode_envelope(blob->view());
        to_write = envelope.view();
    }
    const TagKeyTempWrite temp = ops.write_temp(data_dir, to_write);
    if (temp.reason != TagKeyReason::none)
        return temp.reason;
    TempRemover remove_temp{ops, temp.temp};
    switch (ops.publish(temp.temp, file, replace)) {
    case TagKeyPublish::published:
        remove_temp.dismiss();
        published = true;
        return TagKeyReason::none;
    case TagKeyPublish::exists:
        return TagKeyReason::none;
    case TagKeyPublish::failed:
        break;
    }
    return TagKeyReason::io_error;
}

} // namespace

TagKey::TagKey(std::uint8_t generation, const std::array<unsigned char, 32>& key) noexcept
    : key_{key}, generation_(generation) {}

TagKey::TagKey(TagKey&& other) noexcept : key_{other.key_.value}, generation_(other.generation_) {
    yuzu::shared::SecretArray<tk::kKeyBytes> source; // takes the key out of `other` and wipes it at the end of the scope
    source.value.swap(other.key_.value);
}

TagKey& TagKey::operator=(TagKey&& other) noexcept {
    if (this != &other) {
        key_.value = other.key_.value;
        generation_ = other.generation_;
        yuzu::shared::SecretArray<tk::kKeyBytes> source;
        source.value.swap(other.key_.value);
    }
    return *this;
}

std::array<unsigned char, 16> TagKey::mac(std::span<const std::byte> message) const {
    return tk::mac16(key_.value, std::string_view(reinterpret_cast<const char*>(message.data()), message.size()));
}

TagMacCheck TagKey::verify(std::span<const std::byte> message,
                           std::span<const unsigned char, 16> mac_bytes) const {
    tk::Mac presented;
    std::copy(mac_bytes.begin(), mac_bytes.end(), presented.begin());
    return tk::mac_equal(mac(message), presented) ? TagMacCheck::authentic_needs_continuity
                                                  : TagMacCheck::mismatch;
}

struct TagKeyOpener {
    /// The ready answer for a key read from the file, or why it is unavailable.
    static TagKeyOpen build(Loaded& loaded, bool created) {
        if (loaded.absent)
            return unavailable(TagKeyReason::io_error);
        if (loaded.reason != TagKeyReason::none)
            return unavailable(loaded.reason);
        TagKeyOpen out{TagKeyStatus::ready, TagKeyReason::none, created, std::nullopt};
        out.key.emplace(TagKey(loaded.payload.generation, loaded.payload.key));
        return out;
    }

    static TagKeyOpen open_or_create(const std::filesystem::path& data_dir, const TagKeyOps& ops) {
        if (!complete(ops))
            return unavailable(TagKeyReason::io_error);
        if (const TagKeyReason reason = volume_reason(ops, data_dir); reason != TagKeyReason::none)
            return unavailable(reason);
        const std::filesystem::path file = data_dir / std::filesystem::path(kTagKeyFileName);
        Loaded loaded = load(ops, file);
        bool created = false;
        if (loaded.absent) {
            // Only an absent file is created. Whoever publishes, the key used is the one read back.
            if (const TagKeyReason reason = create(ops, data_dir, file, 0, false, created);
                reason != TagKeyReason::none)
                return unavailable(reason);
            if (created)
                spdlog::warn("tag key created");
            loaded = load(ops, file);
        }
        return build(loaded, created);
    }

    static TagKeyOpen rotate(const std::filesystem::path& data_dir, const TagKeyOps& ops) {
        if (!complete(ops))
            return unavailable(TagKeyReason::io_error);
        if (const TagKeyReason reason = volume_reason(ops, data_dir); reason != TagKeyReason::none)
            return unavailable(reason);
        const std::filesystem::path file = data_dir / std::filesystem::path(kTagKeyFileName);
        // The step follows the old file when it decodes; any other state restarts at generation 0.
        std::optional<std::uint8_t> old_generation;
        {
            const Loaded old = load(ops, file);
            if (!old.absent && old.reason == TagKeyReason::none)
                old_generation = old.payload.generation;
        }
        bool published = false;
        if (const TagKeyReason reason =
                create(ops, data_dir, file, tk::next_generation(old_generation), true, published);
            reason != TagKeyReason::none)
            return unavailable(reason);
        if (!published)
            return unavailable(TagKeyReason::io_error);
        spdlog::warn("tag key created");
        Loaded loaded = load(ops, file);
        return build(loaded, true);
    }

private:
    static TagKeyReason volume_reason(const TagKeyOps& ops, const std::filesystem::path& data_dir) {
        return ops.check_volume ? ops.check_volume(data_dir) : TagKeyReason::none;
    }
};

TagKeyOpen TagKey::open_or_create_for_test(const std::filesystem::path& data_dir, const TagKeyOps& ops) {
    return contained([&] { return TagKeyOpener::open_or_create(data_dir, ops); });
}

TagKeyOpen TagKey::rotate_for_test(const std::filesystem::path& data_dir, const TagKeyOps& ops) {
    return contained([&] { return TagKeyOpener::rotate(data_dir, ops); });
}

namespace {

/// The operations of this platform, or none where no key is kept. The draw and the removal of a temporary
/// file are the same on every platform that keeps a key; the rest is the operating system's.
std::optional<TagKeyOps> platform_ops() {
#if defined(_WIN32) || defined(__APPLE__)
    TagKeyOps ops = detail::os_ops();
    ops.random = [](unsigned char* out, std::size_t n) {
        try {
            crypto_random_bytes(out, n);
            return true;
        } catch (const std::exception&) {
            return false;
        }
    };
    ops.remove_temp = [](const std::filesystem::path& temp) {
        std::error_code ec;
        std::filesystem::remove(temp, ec);
    };
    return ops;
#else
    return std::nullopt;
#endif
}

TagKeyOpen unsupported() {
    return TagKeyOpen{TagKeyStatus::unsupported, TagKeyReason::none, false, std::nullopt};
}

} // namespace

TagKeyOpen TagKey::open_or_create(const std::filesystem::path& data_dir) {
    return contained([&]() -> TagKeyOpen {
        const std::optional<TagKeyOps> ops = platform_ops();
        return ops ? TagKeyOpener::open_or_create(data_dir, *ops) : unsupported();
    });
}

TagKeyOpen TagKey::rotate(const std::filesystem::path& data_dir) {
    return contained([&]() -> TagKeyOpen {
        const std::optional<TagKeyOps> ops = platform_ops();
        return ops ? TagKeyOpener::rotate(data_dir, *ops) : unsupported();
    });
}

} // namespace yuzu::agent
