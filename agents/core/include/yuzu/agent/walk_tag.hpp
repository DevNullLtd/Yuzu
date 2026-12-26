#pragma once

/**
 * walk_tag.hpp -- the pure rules of a walk's file tag (ADR-3019 D10): the binding a tag is sealed for, the seal,
 * the lead a read tag gives, the closed outcome a tag write's answer maps to, and the rule that a hash taken
 * after a tag was set confirms the first one. No OS call, no thread, no log: every host tests it, and the walk
 * (walk_read.cpp) is the one caller. Internal to agent-core.
 *
 * A TAG NEVER CONFIRMS A DIGEST. A tag whose MAC verifies says the tag was made under this key for this file's
 * volume, id, birth time, size and modification time. It is a lead that orders the hashing, and the digest the
 * index stores always comes from a hash of that file. Every function here is noexcept: an exception from an
 * allocation or from the key's MAC answers `failed`, never leaves.
 */

#include <yuzu/agent/tag_key_store.hpp>
#include <yuzu/agent/walk_read.hpp>
#include <yuzu/agent/win_file_ea.hpp>

#include <file_tag_codec.hpp>
#include <fs_read.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace yuzu::agent {

namespace walk_tag_detail {

[[nodiscard]] inline std::optional<yuzu::shared::file_tag::Digest> digest_of_hex(std::string_view hex) noexcept {
    namespace ft = yuzu::shared::file_tag;
    if (hex.size() != 2 * ft::kDigestBytes)
        return std::nullopt;
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        return -1;
    };
    ft::Digest out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return std::nullopt;
        out[i] = static_cast<unsigned char>(hi * 16 + lo);
    }
    return out;
}

[[nodiscard]] inline std::string hex_of(const yuzu::shared::file_tag::Digest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(2 * digest.size());
    for (const unsigned char b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

} // namespace walk_tag_detail

/// What a tag is bound to, from the stamp a walk holds for the file: the volume serial (the stamp's `dev`, 64
/// bits), the file id (the stamp's 64-bit index, little endian, in the 16 bytes the codec gives it), the
/// incarnation (the birth time in seconds, 0 when the stamp has none), the size and the modification time.
[[nodiscard]] inline yuzu::shared::file_tag::Binding
tag_binding_of(const yuzu::shared::fs_read::FileStamp& stamp) noexcept {
    yuzu::shared::file_tag::Binding out;
    out.volume = stamp.dev;
    for (std::size_t i = 0; i < 8; ++i)
        out.file_id[i] = static_cast<unsigned char>((stamp.id >> (8 * i)) & 0xFFu);
    out.incarnation = stamp.birth_s ? static_cast<std::uint64_t>(*stamp.birth_s) : 0;
    out.size = stamp.size;
    out.mtime_s = stamp.mtime_s;
    out.mtime_ns = static_cast<std::uint32_t>(stamp.mtime_ns);
    return out;
}

/// The binding of `stamp` with `volume` in the volume field, for a system whose device number is not the volume's
/// identity (macOS: the volume's UUID folded to 64 bits). The stamp is never rewritten: it keeps the device number
/// the OS reported, and only the binding carries `volume`.
[[nodiscard]] inline yuzu::shared::file_tag::Binding
tag_binding_of(const yuzu::shared::fs_read::FileStamp& stamp, std::uint64_t volume) noexcept {
    auto out = tag_binding_of(stamp);
    out.volume = volume;
    return out;
}

/// The tag for the file whose SHA-256 is `digest_hex` (64 lower-case hex digits), bound to `binding`, under the
/// key and its generation. Empty when the digest is not that, or when the key's MAC throws. `Key` is a TagKey in
/// production; a test hands in a key whose MAC throws, to prove the seam answers empty and never lets it out.
template <class Key>
[[nodiscard]] std::optional<yuzu::shared::file_tag::TagBytes>
seal_walk_tag(const Key& key, std::string_view digest_hex, const yuzu::shared::file_tag::Binding& binding) noexcept {
    try {
        const auto digest = walk_tag_detail::digest_of_hex(digest_hex);
        if (!digest)
            return std::nullopt;
        const auto sealed = yuzu::shared::file_tag::seal(
            key.generation(), *digest, binding,
            [&key](std::span<const std::byte> message) { return key.mac(message); });
        if (!sealed)
            return std::nullopt;
        return *sealed;
    } catch (...) {
        return std::nullopt;
    }
}

/// The same, bound to the file's own stamp (the device number as the stamp holds it).
template <class Key>
[[nodiscard]] std::optional<yuzu::shared::file_tag::TagBytes>
seal_walk_tag(const Key& key, std::string_view digest_hex, const yuzu::shared::fs_read::FileStamp& stamp) noexcept {
    return seal_walk_tag(key, digest_hex, tag_binding_of(stamp));
}

/// What a read of a file's tag attribute answered, from either system, as a value the rules below judge: `failed`
/// (the call did not give an answer), `none` (no read was made), `absent` (the file carries no attribute),
/// `value` (its bytes, and the file's stamp at which they were read) or `oversize` (the attribute is longer than a
/// tag may be; no bytes are kept).
enum class WalkTagAttrState { failed, none, absent, value, oversize };

struct WalkTagAttr {
    WalkTagAttrState state = WalkTagAttrState::failed;
    std::string value;                      ///< `value` only
    yuzu::shared::fs_read::FileStamp stamp; ///< `value` and `oversize`: the stamp the answer holds at
};

/// What a tag write answered: its closed kind and, for `written` and `kept`, the file's stamp after it.
struct WalkTagWrite {
    WalkTagKind kind = WalkTagKind::failed;
    yuzu::shared::fs_read::FileStamp stamp;
};

/// What a read of a file's tag gave: `kind` is lead, absent, mismatch or failed, and `hex` is the digest the tag
/// carries only for `lead`.
struct WalkTagLead {
    WalkTagKind kind = WalkTagKind::failed;
    std::string hex;
};

/// The lead a tag read gives for the file the walk holds `held` for. A lead only from a read whose stamp is `held`,
/// both exactly as the OS reported them (a file that moved between the two is `failed`), and whose bytes are a tag
/// for `binding` and the key's generation and whose MAC verifies under `key`. `binding` is compared with nothing:
/// it is the argument the tag was sealed for, which a system whose device number is not a volume identity builds
/// with tag_binding_of(held, volume). No read made is `none`; a file with no attribute is `absent`; a tag that
/// does not open or verify, or an attribute longer than a tag, is `mismatch`; any other answer, a throw included,
/// is `failed`.
template <class Key>
[[nodiscard]] WalkTagLead walk_tag_lead_of(const WalkTagAttr& read, const yuzu::shared::fs_read::FileStamp& held,
                                           const yuzu::shared::file_tag::Binding& binding, const Key& key) noexcept {
    namespace ft = yuzu::shared::file_tag;
    try {
        switch (read.state) {
        case WalkTagAttrState::none:
            return {WalkTagKind::none, {}};
        case WalkTagAttrState::absent:
            return {WalkTagKind::absent, {}};
        case WalkTagAttrState::failed:
            return {};
        case WalkTagAttrState::oversize:
        case WalkTagAttrState::value:
            break;
        }
        if (!(read.stamp == held))
            return {};
        if (read.state == WalkTagAttrState::oversize)
            return {WalkTagKind::mismatch, {}};
        const auto opened = ft::open(read.value, binding, key.generation(),
                                     [&key](std::span<const std::byte> message, std::span<const unsigned char, 16> mac) {
                                         return key.verify(message, mac) == TagMacCheck::authentic_needs_continuity;
                                     });
        if (!opened)
            return {WalkTagKind::mismatch, {}};
        return {WalkTagKind::lead, walk_tag_detail::hex_of(*opened)};
    } catch (...) {
        return {};
    }
}

/// The lead of a Windows attribute read: a Completed `ok` is a `value`, a Completed `absent` is `absent`, and every
/// other answer is `failed`. The binding is the file's own stamp.
template <class Key>
[[nodiscard]] WalkTagLead walk_tag_lead_of(const win::FileEaResult& read, const yuzu::shared::fs_read::FileStamp& stamp,
                                           const Key& key) noexcept {
    WalkTagAttr attr;
    if (read.status == BoundedStatus::Completed) {
        if (read.outcome == win::FileEaOutcome::absent) {
            attr.state = WalkTagAttrState::absent;
        } else if (read.outcome == win::FileEaOutcome::ok) {
            try {
                attr.value = read.value;
            } catch (...) {
                return {};
            }
            attr.state = WalkTagAttrState::value;
            attr.stamp = read.stamp;
        }
    }
    return walk_tag_lead_of(attr, stamp, tag_binding_of(stamp), key);
}

namespace walk_tag_detail {

/// The outcome of a completed tag write: every FileEaOutcome has a row, so a new enumerator warns here.
[[nodiscard]] inline WalkTagKind write_kind_of_outcome(win::FileEaOutcome outcome) noexcept {
    switch (outcome) {
    case win::FileEaOutcome::ok:
        return WalkTagKind::written;
    case win::FileEaOutcome::unchanged:
        return WalkTagKind::kept;
    case win::FileEaOutcome::changed:
        return WalkTagKind::changed;
    case win::FileEaOutcome::cancelled:
        return WalkTagKind::interrupted;
    case win::FileEaOutcome::timeout:
        return WalkTagKind::timeout;
    case win::FileEaOutcome::access_denied:
        return WalkTagKind::access_denied;
    case win::FileEaOutcome::read_only:
        return WalkTagKind::read_only;
    case win::FileEaOutcome::ea_limit:
        return WalkTagKind::ea_limit;
    case win::FileEaOutcome::unsupported:
        return WalkTagKind::unsupported;
    case win::FileEaOutcome::absent:
    case win::FileEaOutcome::not_regular:
    case win::FileEaOutcome::link:
    case win::FileEaOutcome::placeholder:
    case win::FileEaOutcome::truncated:
    case win::FileEaOutcome::invalid_value:
    case win::FileEaOutcome::sharing_violation:
    case win::FileEaOutcome::reopen_failed:
    case win::FileEaOutcome::query_failed:
    case win::FileEaOutcome::set_failed:
    case win::FileEaOutcome::unknown:
        break;
    }
    return WalkTagKind::failed;
}

} // namespace walk_tag_detail

/// The closed outcome of a tag write's answer. Every BoundedStatus and every FileEaOutcome has a row; a value
/// this function does not know is `failed`.
[[nodiscard]] inline WalkTagKind walk_tag_write_kind_of(const win::FileEaResult& r) noexcept {
    switch (r.status) {
    case BoundedStatus::Completed:
        return walk_tag_detail::write_kind_of_outcome(r.outcome);
    case BoundedStatus::TimedOut:
        return WalkTagKind::timeout;
    case BoundedStatus::Busy:
    case BoundedStatus::Abandoned:
    case BoundedStatus::Rejected:
        return WalkTagKind::busy;
    }
    return WalkTagKind::failed;
}

/// How the hash taken again after a tag was set answers. It is `ok` only when that hash is `ok` and its digest
/// is the first one and its stamp is the stamp the tag call returned: the file the first digest describes is
/// the file the second hash read, and the stamp to record is that stamp. A confirming hash that did not finish
/// answers its own kind; any other difference is `changed`.
[[nodiscard]] inline WalkHashKind walk_confirm_kind_of(const std::string& first_hex,
                                                       const yuzu::shared::fs_read::FileStamp& tag_stamp,
                                                       WalkHashKind confirm_kind, const std::string& confirm_hex,
                                                       const yuzu::shared::fs_read::FileStamp& confirm_stamp) noexcept {
    if (confirm_kind != WalkHashKind::ok)
        return confirm_kind;
    return (confirm_hex == first_hex && confirm_stamp == tag_stamp) ? WalkHashKind::ok : WalkHashKind::changed;
}

namespace walk_tag_detail {

/// A hash that did not stand: its kind, and no digest and no stamp.
inline void drop_digest(WalkHashRead& out, WalkHashKind kind) noexcept {
    out.kind = kind;
    out.hex.clear();
    out.before = {};
    out.after = {};
}

} // namespace walk_tag_detail

/// What the hash taken again after a tag was set answered: its kind, its digest and the stamp it ended on.
struct WalkTagConfirm {
    WalkHashKind kind = WalkHashKind::read_failure;
    std::string hex;
    yuzu::shared::fs_read::FileStamp stamp;
};

/// The tag leg of a hash that answered `ok` into `out` (ADR-3019 D10), the same order on every system. A tag never
/// backs a digest: the tag is written after the hash, and a file whose tag was SET is hashed once more on the
/// same open file, because the tag call's compare-then-set is not atomic and the stamp it returns is the file's
/// after a set that moved its change time. Only that second hash's digest and stamp are recorded, and only when
/// its digest is the first one and its stamp the write's. Any other answer keeps the first digest with the first
/// hash's stamp, or drops the digest when the file moved or the stop flag was seen. Never throws.
///
/// `binding` goes to the seal and nowhere else. `hook` is called with each phase (`before_write`, then
/// `before_confirm`); `write(value)` makes the one tag write and answers a WalkTagWrite; `confirm()` hashes the
/// file again and answers a WalkTagConfirm. A write or a confirm that throws leaves the first digest standing
/// with the tag `failed`.
template <class Key, class Hook, class Write, class Confirm>
void run_walk_tag_leg(WalkHashRead& out, const Key& key, const yuzu::shared::file_tag::Binding& binding,
                      const std::atomic<bool>* cancel, Hook&& hook, Write&& write, Confirm&& confirm) noexcept {
    try {
        hook(detail::WalkTagPhase::before_write);
        if (cancel != nullptr && cancel->load(std::memory_order_acquire)) { // no tag call starts: a later run
            walk_tag_detail::drop_digest(out, WalkHashKind::interrupted);
            out.tag = WalkTagKind::interrupted;
            return;
        }
        const auto tag = seal_walk_tag(key, out.hex, binding);
        if (!tag) {
            out.tag = WalkTagKind::failed;
            return;
        }
        const WalkTagWrite wrote = write(std::string_view{reinterpret_cast<const char*>(tag->data()), tag->size()});
        out.tag = wrote.kind;
        if (out.tag == WalkTagKind::changed) {
            walk_tag_detail::drop_digest(out, WalkHashKind::changed);
            return;
        }
        if (out.tag == WalkTagKind::interrupted) {
            walk_tag_detail::drop_digest(out, WalkHashKind::interrupted);
            return;
        }
        if (out.tag != WalkTagKind::written)
            return; // kept or refused: the digest stands with the hash's own stamp
        hook(detail::WalkTagPhase::before_confirm);
        const WalkTagConfirm again = confirm();
        const WalkHashKind kind = walk_confirm_kind_of(out.hex, wrote.stamp, again.kind, again.hex, again.stamp);
        if (kind != WalkHashKind::ok) {
            walk_tag_detail::drop_digest(out, kind);
            if (kind == WalkHashKind::changed)
                out.tag = WalkTagKind::changed;
            else if (kind == WalkHashKind::interrupted)
                out.tag = WalkTagKind::interrupted;
            return;
        }
        out.before = again.stamp; // the stamp a hash held stable after the set
        out.after = again.stamp;
    } catch (...) { // the digest stands with the hash's own stamp
        out.tag = WalkTagKind::failed;
    }
}

/// The longest one tag attribute call (a read or a write) is given, on either system: one allowance.
inline constexpr std::chrono::milliseconds kWalkTagCallDeadline = win::kFileEaDeadline;

/// What the confirming hash may take, on a system whose leg runs it in the same worker as the tag write: the walk's
/// `deadline`, and never more than what is `left` of the call's outer wait. Zero when nothing is left: no hash
/// starts past the outer wait's end, so a worker whose tag call stalled frees the volume's hash slot as soon as the OS
/// returns (ADR-3008 D2) and its answer is a `timeout` that drops the digest.
[[nodiscard]] constexpr std::chrono::milliseconds walk_confirm_allowance(std::chrono::milliseconds deadline,
                                                                         std::chrono::milliseconds left) noexcept {
    if (left <= std::chrono::milliseconds::zero())
        return std::chrono::milliseconds::zero();
    return deadline < left ? deadline : left;
}

/// The outer wait of a walk's stamp read (ADR-3008 D6: the outer wait covers the inner calls it makes): the walk's
/// `deadline`, and with a tag read the tag call's own deadline on top.
[[nodiscard]] constexpr std::chrono::milliseconds walk_stamp_wait(std::chrono::milliseconds deadline,
                                                                   bool reads_tag) noexcept {
    return deadline + (reads_tag ? kWalkTagCallDeadline : std::chrono::milliseconds{0});
}

/// The outer wait of a walk's hash (ADR-3008 D6): the walk's `deadline`, the stamp read that comes first, and with a
/// key the tag write and the confirming hash on top (the tag call's deadline and the walk's `deadline` again).
[[nodiscard]] constexpr std::chrono::milliseconds walk_hash_wait(std::chrono::milliseconds deadline,
                                                                  bool has_key) noexcept {
    return deadline + kWalkStampDeadline +
           (has_key ? kWalkTagCallDeadline + deadline : std::chrono::milliseconds{0});
}

/// The outer wait of the stamp read of `volume`'s files on this build: the rule of the bool form with the volume's
/// own key and `read_tags` where the build reads a tag (Windows, macOS), and without a tag read where it makes no
/// tag call whatever the volume holds (Linux). The walk takes its waits from here and never from the bool form, so
/// the wait covers exactly the calls the volume makes.
[[nodiscard]] inline std::chrono::milliseconds walk_stamp_wait(const WalkVolume& volume,
                                                                std::chrono::milliseconds deadline) noexcept {
#if defined(_WIN32) || defined(__APPLE__)
    return walk_stamp_wait(deadline, volume.tag_key != nullptr && volume.read_tags);
#else
    (void)volume; // Linux keeps no key and makes no tag call
    return walk_stamp_wait(deadline, false);
#endif
}

/// The outer wait of the hash of `volume`'s files on this build: the rule of the bool form with whether the volume
/// carries a key where the build writes a tag (Windows, macOS), and without a tag write where it makes no tag call
/// (Linux).
[[nodiscard]] inline std::chrono::milliseconds walk_hash_wait(const WalkVolume& volume,
                                                               std::chrono::milliseconds deadline) noexcept {
#if defined(_WIN32) || defined(__APPLE__)
    return walk_hash_wait(deadline, volume.tag_key != nullptr);
#else
    (void)volume; // Linux keeps no key and makes no tag call
    return walk_hash_wait(deadline, false);
#endif
}

} // namespace yuzu::agent
