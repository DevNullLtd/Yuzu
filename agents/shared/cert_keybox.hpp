/**
 * cert_keybox.hpp -- the GnuPG keybox container (pubring.kbx) as a source of kind `openpgp` objects: the framing of
 * the blobs and the split of its OpenPGP blobs into certificates. Pure and portable: no I/O, no library; it
 * consumes cert_openpgp.hpp, so a key held in a keybox is decoded by the one OpenPGP decoder.
 *
 * FORMAT, from GnuPG 2.4.7's own source (kbx/keybox-blob.c, keybox-file.c, keybox-defs.h of the package the fixtures
 * were written with; where an older note differs, the source wins). A keybox is a sequence of blobs. Each starts with
 * a four-octet big-endian length that INCLUDES those four octets, then one octet of type (0 empty, 1 header, 2
 * OpenPGP, 3 X.509) and one octet of blob version. The header blob comes first: type 1, version 1, at least 32
 * octets, `KBXf` at octets 8 to 11. An OpenPGP or X.509 blob continues with the u16 blob flags (bit 0: secret key
 * material, bit 1: ephemeral), the u32 offset of its keyblock counted from the blob's first octet, and the u32 length
 * of the keyblock. GnuPG's own index follows (key info, serial, user id table, signature table), the ownertrust and
 * validity octets, timestamps and reserved space, then the keyblock, then a checksum.
 *
 * WHAT IS READ. The blob prefix (length, type, version, flags, keyblock offset and length) and the keyblocks. The
 * octets between the prefix and the keyblock, and the trailing checksum, are NEVER read or copied: they hold GnuPG's
 * index of what the keyblock already says, the user's own trust decisions (ownertrust, validity), the times at which
 * the user's keyring was used, and an integrity checksum that is no proof of origin. The totality test is the
 * framing of the keyblock itself (K8).
 *
 * TOTALITY. The file is framed blob by blob from its first octet to its last (`frame_keybox`) BEFORE any
 * certificate is emitted, by eight bounds, each of which refuses the whole file:
 *   K1 a length below 6 (it cannot hold its own prefix; a zero would never advance);
 *   K2 a length past the end of the buffer (sums in 64 bits);
 *   K3 the header: the first blob is type 1, version 1, at least 32 octets, `KBXf` at 8, and no later blob is type 1;
 *   K4 an OpenPGP or X.509 blob shorter than 16 octets (it cannot hold the keyblock fields);
 *   K5 a keyblock offset below 16, a length of zero, or offset plus length past the blob (64-bit sum);
 *   K6 at most kMaxKeyboxBlobs blobs are kept and emitted; the walk continues to the end to prove the file whole and
 *      to find a secret blob, and `capped` says blobs past the cap were not emitted (not a refusal);
 *   K7 a blob longer than kMaxKeyboxBlob (GnuPG's own IMAGELEN_LIMIT, kbx/keybox-file.c), tested BEFORE K2 so no
 *      read of it is attempted;
 *   K8 the keyblock of an OpenPGP blob frames as an OpenPGP packet stream (frame_openpgp_stream) and ends EXACTLY at
 *      its stated length.
 * THE BUDGET. Each blob is one step of the caller's Budget (cert_budget.hpp), and so is each packet of an OpenPGP
 * keyblock's framing (cert_openpgp.hpp). A budget that ends the framing (`stopped`) leaves the file unproven whole and
 * unchecked for a secret blob, so no certificate is delivered from it (`capped`, nothing kept); the reason is the
 * budget's. A stop or the cap on certificates in the split, after the file framed whole with no secret seen, keeps the
 * certificates split so far.
 *
 * A blob flagged secret (bit 0), or an OpenPGP keyblock holding a tag 5 or 7 packet, means no certificate from the
 * file. Trailing octets after the last blob refuse the file. K4, K5 and the secret-flag read apply to every OpenPGP or
 * X.509 blob whatever its version, and K8 to the keyblock of every OpenPGP blob whatever its version (an X.509 blob's
 * keyblock is not an OpenPGP packet stream), so a blob of another version cannot hide a secret flag by being skipped.
 * An X.509 blob (written by gpgsm into the same file), a blob of another type and an OpenPGP blob of a version other
 * than 1 are counted as unsupported and never decoded; an OpenPGP certificate of a version or algorithm the decoder
 * does not read is delivered with its bytes, as from a keyring. Nothing here verifies the checksum.
 */
#pragma once

#include <cert_openpgp.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::shared::cert {

/// The most blobs kept and emitted.
inline constexpr std::size_t kMaxKeyboxBlobs = 65536;
/// The longest blob read at all: GnuPG's IMAGELEN_LIMIT.
inline constexpr std::size_t kMaxKeyboxBlob = 5u * 1024 * 1024;

/// Which bound refused the file, none when it framed whole.
enum class KeyboxBound : std::uint8_t { none, k1, k2, k3, k4, k5, k7, k8 };

struct KeyboxBlob {
    std::size_t offset{0};
    std::size_t length{0};
    unsigned type{0};
    unsigned version{0};
    std::size_t keyblock_off{0}; ///< from the blob's first octet; 0 for a blob with no keyblock fields
    std::size_t keyblock_len{0};
};

struct KeyboxFraming {
    bool whole{false};       ///< every blob framed and the last one ends exactly at the end of the buffer
    bool secret_seen{false}; ///< a blob flagged secret, or a keyblock holding a tag 5 or 7 packet
    bool capped{false};      ///< blobs past kMaxKeyboxBlobs were framed but not kept
    bool stopped{false};     ///< the budget ended the walk: the file is neither proven whole nor refused
    KeyboxBound refused{KeyboxBound::none};
    std::vector<KeyboxBlob> blobs; ///< at most max_blobs, in file order
};

namespace detail {

[[nodiscard]] inline std::uint32_t kbx_be32(std::span<const unsigned char> in, std::size_t at) noexcept {
    return (static_cast<std::uint32_t>(in[at]) << 24) | (static_cast<std::uint32_t>(in[at + 1]) << 16) |
           (static_cast<std::uint32_t>(in[at + 2]) << 8) | in[at + 3];
}

} // namespace detail

/// Walks EVERY blob from the first octet to the last, keeping at most `max_blobs` of them. Each blob is one step of
/// `budget`, as is each packet of an OpenPGP keyblock.
[[nodiscard]] inline KeyboxFraming frame_keybox(std::span<const unsigned char> in, std::size_t max_blobs, Budget& budget) {
    KeyboxFraming out;
    const auto refuse = [&](KeyboxBound b) {
        out.refused = b;
        out.whole = false;
        return out;
    };
    std::size_t at = 0;
    std::size_t index = 0;
    while (at < in.size()) {
        if (!budget.step()) {
            out.whole = false;
            out.stopped = true;
            return out;
        }
        const std::size_t left = in.size() - at;
        if (left < 6)
            return refuse(KeyboxBound::k1); // not even a length, a type and a version
        const std::uint64_t length = detail::kbx_be32(in, at);
        if (length > kMaxKeyboxBlob)
            return refuse(KeyboxBound::k7);
        if (length < 6)
            return refuse(KeyboxBound::k1);
        if (length > left)
            return refuse(KeyboxBound::k2);
        KeyboxBlob blob;
        blob.offset = at;
        blob.length = static_cast<std::size_t>(length);
        blob.type = in[at + 4];
        blob.version = in[at + 5];
        if (index == 0) {
            const bool header = blob.type == 1 && blob.version == 1 && length >= 32 && in[at + 8] == 'K' &&
                                in[at + 9] == 'B' && in[at + 10] == 'X' && in[at + 11] == 'f';
            if (!header)
                return refuse(KeyboxBound::k3);
        } else if (blob.type == 1) {
            return refuse(KeyboxBound::k3); // a second header
        }
        if (blob.type == 2 || blob.type == 3) {
            if (length < 16)
                return refuse(KeyboxBound::k4);
            const std::uint32_t flags = (static_cast<std::uint32_t>(in[at + 6]) << 8) | in[at + 7];
            const std::uint64_t koff = detail::kbx_be32(in, at + 8);
            const std::uint64_t klen = detail::kbx_be32(in, at + 12);
            if (koff < 16 || klen == 0 || koff + klen > length)
                return refuse(KeyboxBound::k5);
            blob.keyblock_off = static_cast<std::size_t>(koff);
            blob.keyblock_len = static_cast<std::size_t>(klen);
            if ((flags & 1u) != 0)
                out.secret_seen = true;
            if (blob.type == 2) {
                const auto framing = frame_openpgp_stream(in.subspan(at + blob.keyblock_off, blob.keyblock_len), budget);
                if (framing.stopped) {
                    out.whole = false;
                    out.stopped = true;
                    return out;
                }
                if (!framing.whole)
                    return refuse(KeyboxBound::k8);
                if (framing.secret_seen)
                    out.secret_seen = true;
            }
        }
        if (out.blobs.size() < max_blobs)
            out.blobs.push_back(blob);
        else
            out.capped = true;
        at += blob.length;
        ++index;
    }
    out.whole = index != 0;
    return out;
}

struct KeyboxCert {
    SecretBytes bytes; ///< wiped when the split is destroyed
    std::size_t offset{0}; ///< in the file: where the certificate's first packet starts
    std::size_t blob{0};   ///< the index of the blob in the file's blob order, the header being 0
};

struct KeyboxSplit {
    std::vector<KeyboxCert> certs;
    std::size_t refused{0};          ///< a file that does not frame, or a certificate that is malformed
    std::size_t unsupported{0};      ///< a blob of a kind this decoder does not read (an X.509 blob), or an OpenPGP blob that holds no public key
    bool secret_seen{false};         ///< no certificate is delivered from the file
    bool capped{false};              ///< blobs were not emitted, or the budget refused (`budget.stopped()` says why)
};

/// Splits a keybox into the certificates of its OpenPGP blobs. The file is framed whole FIRST: nothing is emitted
/// unless it is whole, its header holds and no secret was seen.
[[nodiscard]] inline KeyboxSplit split_keybox(std::span<const unsigned char> in, Budget& budget) {
    KeyboxSplit out;
    const auto framing = frame_keybox(in, kMaxKeyboxBlobs, budget);
    out.secret_seen = framing.secret_seen;
    if (framing.secret_seen)
        return out;
    if (framing.stopped) {
        out.capped = true;
        return out;
    }
    if (!framing.whole) {
        out.refused = 1;
        return out;
    }
    out.capped = framing.capped;
    for (std::size_t i = 0; i < framing.blobs.size(); ++i) {
        const KeyboxBlob& b = framing.blobs[i];
        if (b.type == 0 || b.type == 1)
            continue;
        if (b.type != 2 || b.version != 1) { // an X.509 blob is type 3: counted, never decoded
            ++out.unsupported;
            continue;
        }
        auto split = split_openpgp_keyring(in.subspan(b.offset + b.keyblock_off, b.keyblock_len), budget);
        for (auto& c : split.certs)
            out.certs.push_back({std::move(c.bytes), b.offset + b.keyblock_off + c.offset, i});
        out.refused += split.refused;
        out.unsupported += split.unsupported;
        if (split.capped) {
            out.capped = true;
            break;
        }
    }
    return out;
}

/// The sniff for a keybox: type 1, version 1 and `KBXf` at the places the header holds them.
[[nodiscard]] inline bool keybox_magic(std::string_view head) noexcept {
    return head.size() >= 12 && head[4] == 1 && head[5] == 1 && head.substr(8, 4) == "KBXf";
}

} // namespace yuzu::shared::cert
