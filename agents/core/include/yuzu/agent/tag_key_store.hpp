#pragma once

/**
 * tag_key_store.hpp -- custody of the device tag key: the 32-byte HMAC key that authenticates the
 * Imprint file tag (ADR-3019 D10). It is drawn on the device, held in `<data_dir>/tag.key` and never
 * leaves this class: there is NO accessor that returns key bytes, only `mac` and `verify`.
 *
 * CONTRACT
 *  - A valid MAC is necessary and never sufficient. `verify` answers `mismatch` or
 *    `authentic_needs_continuity`; there is no answer that means "trusted", because a copied key
 *    verifies every tag it made (ADR-3019 D10: a tag is relied on only with a continuity record,
 *    which a later change checks).
 *  - LOAD never creates, repairs, moves or deletes a file. A file that is short, corrupt, foreign,
 *    linked, in the wrong mode, under protection other than the one the key relies on (Windows: a
 *    DACL that is not protected, or has a deny entry or a trustee but SYSTEM, Administrators and the agent's account) or that does not unwrap answers `unavailable` with a typed
 *    reason, and the caller treats every tag as a lead (a hash is recomputed). An owner or DACL that
 *    cannot be read answers `io_error`. The bytes on disk are the same afterwards.
 *  - CREATE happens only when `tag.key` does not exist. The key is written to a randomly named
 *    temporary file in the same directory, created exclusively with owner-only protection, flushed,
 *    then published by a rename that refuses to replace. A writer that loses the publish removes its
 *    temporary file and uses the winner's key; every path, the winner's included, returns the key read
 *    back from the published file, so two first-boot writers end with one key. A key drawn here sets
 *    `created` and logs one warning line, `tag key created`, with no key material.
 *  - ROTATE is the only call that replaces an existing file: a new key, generation (old + 1) mod 4
 *    (0 when the old file does not decode). Tags made under an earlier key then answer `mismatch`. It
 *    logs one warning line of its own, `tag key rotated`, with no key material, and never `tag key
 *    created`. No code in this build calls it.
 *  - Every refusal is fail closed. An unsupported platform answers `unsupported` before any file
 *    operation.
 *
 * WHERE THE KEY LIVES
 *  - Windows: a file under a protected DACL (SYSTEM, Administrators and the agent's account, full
 *    access, no inheritance) holding the payload wrapped by DPAPI with the machine scope. The wrap binds
 *    the file to this machine; it does not hide it from other processes on it, so the DACL is the access
 *    control and the wrap only stops the file working elsewhere. A load checks the open file's DACL
 *    as it stands: protected, allow entries only, no trustee but those three (a DACL naming fewer of them is
 *    accepted). It refuses any other, never repairing it. A volume without
 *    persistent ACLs answers `acl_unsupported_volume`: no key and no tags, rather than a key on
 *    protection the volume cannot hold.
 *  - macOS: a file owned by the effective user at mode 0600. That is the whole protection: owner and
 *    mode, checked on the open descriptor.
 *  - Linux: no key; every tag is a lead.
 *  - A file copied with its machine (a disk image, a backup restore, a clone) carries the key with it.
 *    That is accepted (ADR-3019 D10); the defence is the continuity record, not the secrecy of the file.
 *    A lost, damaged or foreign file means no key, every tag a lead and rehashing.
 *
 * RESIDUAL. Key I/O is local data-directory I/O, like kv_store and identity_store; it is not routed
 * through the ADR-3008 driver, so a read on a hung mount can hold the calling thread. A kill between
 * the temporary file's creation and its publish leaves `tag.key.tmp.<suffix>` behind: nothing sweeps
 * it and a load deletes nothing (atomic_file_write.hpp states the same residual for its temps).
 *
 * A TagKey is move-only. Its bytes are wiped when it is destroyed and when it is moved from.
 */

#include <yuzu/plugin.h> // YUZU_EXPORT

#include <secret_bytes.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace yuzu::agent {

enum class TagKeyStatus { ready, unsupported, unavailable };

/// Why a key is unavailable. `none` accompanies `ready` and `unsupported`.
enum class TagKeyReason {
    none,
    not_regular,            ///< a link, a directory, a device or anything but a regular file
    extra_links,            ///< a second hard link to the file
    foreign_owner,          ///< owned by an account the key may not belong to (macOS: not the effective user)
    insecure_mode,          ///< protection other than the key relies on: macOS mode 0600, Windows the protected DACL
    short_file,             ///< fewer bytes than the format has
    oversize,               ///< more bytes than the format has
    bad_magic,
    bad_version,
    bad_generation,
    unwrap_failed,          ///< Windows: the wrapped blob did not unwrap on this machine
    io_error,               ///< any other failure to open, read, write, publish or draw the key
    acl_unsupported_volume, ///< Windows: the volume cannot hold the protection the key relies on
};

/// The answer to `verify`. There is deliberately no "trusted" value.
enum class TagMacCheck { mismatch, authentic_needs_continuity };

[[nodiscard]] constexpr std::string_view to_string(TagKeyReason r) noexcept {
    switch (r) {
    case TagKeyReason::none: return "none";
    case TagKeyReason::not_regular: return "not_regular";
    case TagKeyReason::extra_links: return "extra_links";
    case TagKeyReason::foreign_owner: return "foreign_owner";
    case TagKeyReason::insecure_mode: return "insecure_mode";
    case TagKeyReason::short_file: return "short_file";
    case TagKeyReason::oversize: return "oversize";
    case TagKeyReason::bad_magic: return "bad_magic";
    case TagKeyReason::bad_version: return "bad_version";
    case TagKeyReason::bad_generation: return "bad_generation";
    case TagKeyReason::unwrap_failed: return "unwrap_failed";
    case TagKeyReason::io_error: return "io_error";
    case TagKeyReason::acl_unsupported_volume: return "acl_unsupported_volume";
    }
    return "unknown";
}

/// The file of the tag key inside the agent's data directory.
inline constexpr std::string_view kTagKeyFileName = "tag.key";

/// What the read operation found at the key file's name.
struct TagKeyFileRead {
    TagKeyReason reason = TagKeyReason::none; ///< why the file was refused, else none
    bool absent = false;                      ///< nothing exists at the name (reason is none)
    yuzu::shared::SecretBytes bytes;          ///< the file's bytes, at most kMaxFileBytes, when read
};

/// A temporary file the write operation made: its path, or why none was made.
struct TagKeyTempWrite {
    TagKeyReason reason = TagKeyReason::none;
    std::filesystem::path temp;
};

enum class TagKeyPublish { published, exists, failed };

/// The operating-system operations behind the key file. The real set is built per OS (Windows,
/// macOS); the unit tests inject a set over an in-memory file table through `open_or_create_for_test`.
/// A field left empty means "that step does not exist on this platform".
struct TagKeyOps {
    /// Judges the data directory before any file operation: none, or why no key may rest on it.
    std::function<TagKeyReason(const std::filesystem::path& data_dir)> check_volume;
    /// Opens `file` without following a link, judges the OPEN handle (detail::judge_open_file: regular file,
    /// exactly one link, owner and protection) and reads at most kMaxFileBytes. Writes, moves and deletes nothing.
    std::function<TagKeyFileRead(const std::filesystem::path& file)> read_file;
    /// Windows: the DPAPI blob's plaintext, or nullopt when it does not unwrap on this machine.
    /// Empty when the file holds the payload as it is (macOS).
    std::function<std::optional<yuzu::shared::SecretBytes>(std::string_view blob)> unwrap;
    /// Windows: the payload wrapped by DPAPI with the machine scope, or nullopt. Empty when `unwrap` is.
    std::function<std::optional<yuzu::shared::SecretBytes>(std::string_view payload)> wrap;
    /// Fills `n` bytes from the operating system's CSPRNG; false when it fails.
    std::function<bool(unsigned char* out, std::size_t n)> random;
    /// Creates a randomly named file in `data_dir` that did not exist, exclusively and with owner-only
    /// protection from the first moment, writes `bytes` and flushes. On any failure it removes what it made.
    std::function<TagKeyTempWrite(const std::filesystem::path& data_dir, std::string_view bytes)> write_temp;
    /// Moves `temp` to `file`. With `replace` false it refuses to replace an existing file and answers
    /// `exists`; with `replace` true it replaces atomically.
    std::function<TagKeyPublish(const std::filesystem::path& temp, const std::filesystem::path& file, bool replace)>
        publish;
    /// Removes a temporary file this process made.
    std::function<void(const std::filesystem::path& temp)> remove_temp;
};

namespace detail {
/// The file operations of this operating system (tag_key_store_win.cpp, tag_key_store_mac.cpp): the volume
/// check, the open-handle read, the wrap and the temporary write and publish. Defined where a key is kept.
[[nodiscard]] TagKeyOps os_ops();

/// What an operating system reports about the OPEN key file: the facts `judge_open_file` decides on.
struct OpenFileFacts {
    bool regular;          ///< a regular file: not a directory, a link, a device or a pipe
    std::uint64_t links;   ///< hard links to the file
    bool owner_accepted;   ///< macOS: the effective user owns it; Windows: SYSTEM, Administrators or the agent's account does
    bool protection_exact; ///< macOS: mode exactly 0600; Windows: the DACL is protected, allow entries only, no trustee but SYSTEM, Administrators and the agent's account
};

/// Why the open key file is refused, or none. Both operating systems judge through this one function, in
/// this order, so each refusal has one row in the tests on every host.
[[nodiscard]] constexpr TagKeyReason judge_open_file(const OpenFileFacts& facts) noexcept {
    if (!facts.regular)
        return TagKeyReason::not_regular;
    if (facts.links != 1)
        return TagKeyReason::extra_links;
    if (!facts.owner_accepted)
        return TagKeyReason::foreign_owner;
    if (!facts.protection_exact)
        return TagKeyReason::insecure_mode;
    return TagKeyReason::none;
}
} // namespace detail

struct TagKeyOpen;

class YUZU_EXPORT TagKey {
public:
    TagKey(const TagKey&) = delete;
    TagKey& operator=(const TagKey&) = delete;
    TagKey(TagKey&& other) noexcept;
    TagKey& operator=(TagKey&& other) noexcept;

    /// The tag key of `data_dir`, created when `tag.key` is absent (see CONTRACT). `data_dir` is the
    /// agent's data directory, which the caller has created.
    [[nodiscard]] static TagKeyOpen open_or_create(const std::filesystem::path& data_dir);

    /// Replaces the key of `data_dir` with a new one at the next generation (see CONTRACT).
    [[nodiscard]] static TagKeyOpen rotate(const std::filesystem::path& data_dir);

    /// open_or_create over the operations in `ops` (the unit tests' seam; production calls the form above).
    [[nodiscard]] static TagKeyOpen open_or_create_for_test(const std::filesystem::path& data_dir,
                                                            const TagKeyOps& ops);

    /// rotate over the operations in `ops` (the unit tests' seam; production calls the form above).
    [[nodiscard]] static TagKeyOpen rotate_for_test(const std::filesystem::path& data_dir,
                                                    const TagKeyOps& ops);

    /// The first 16 bytes of HMAC-SHA-256 of `message` under the key.
    [[nodiscard]] std::array<unsigned char, 16> mac(std::span<const std::byte> message) const;

    /// Whether `mac` is this key's MAC of `message`, compared without an early exit.
    [[nodiscard]] TagMacCheck verify(std::span<const std::byte> message,
                                     std::span<const unsigned char, 16> mac) const;

    /// The 2-bit rotation generation, 0 to 3.
    [[nodiscard]] std::uint8_t generation() const noexcept { return generation_; }

private:
    friend struct TagKeyOpener; // builds a TagKey from a key read back from its file
    TagKey(std::uint8_t generation, const std::array<unsigned char, 32>& key) noexcept;

    yuzu::shared::SecretArray<32> key_; ///< wipes itself when it ends; a moved-from TagKey holds no key
    std::uint8_t generation_;
};

struct TagKeyOpen {
    TagKeyStatus status = TagKeyStatus::unavailable;
    TagKeyReason reason = TagKeyReason::none;
    bool created = false; ///< this call drew a new key and published it
    std::optional<TagKey> key; ///< engaged exactly when status is ready
};

} // namespace yuzu::agent
