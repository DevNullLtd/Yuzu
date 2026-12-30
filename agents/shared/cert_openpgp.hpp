/**
 * cert_openpgp.hpp -- OpenPGP public keyrings as objects of kind `openpgp`: the ASCII armor reader, the packet
 * framing, the split of a keyring into certificates, and the decode of one certificate. Pure and portable: no I/O,
 * no library. SHA-1 (the version 4 fingerprint) is injected, so this header includes no libcrypto.
 *
 * WHAT IS READ. Only a PUBLIC certificate: packets with tag 6 (public key), 13 (user id), 2 (signature) and
 * 14 (public subkey), version 4 keys and version 4 signatures. Signatures are READ, never VERIFIED: expiry, usage
 * and revocation are what the file claims, chosen by the selection rules below, and a "self-signature" is a
 * signature whose issuer subpacket names the primary key. Nothing here says a key is valid or trusted.
 *
 * OBJECT BYTES. One certificate's packets with tag 6, 13, 2 and 14, exactly as encoded, in file order. Ring
 * trust (12) and marker (10) packets, and a user attribute (17) with EVERY signature that follows it up to the
 * next user id, subkey or primary key packet, are skipped by length and never enter the bytes.
 *
 * TOTALITY. A packet stream is framed from its first byte to its last (`frame_openpgp_stream`) BEFORE any
 * certificate is emitted: a header that does not frame (a partial or indeterminate length, a length past the end), a
 * trailing byte or an empty stream means no certificate from that stream. A tag 5 (secret key) or 7 (secret subkey)
 * packet anywhere in a framed stream means no certificate from it, so a stop at a cap or at an unsupported packet
 * cannot hide one. A certificate is emitted unless `parse_openpgp_certificate` refuses it: a length that does not
 * close exactly, and an MPI whose bit count is not the count its leading octet gives, are `refused`. A key or
 * signature version other than 4, a public-key algorithm or a signature hash algorithm this table does not know
 * parses as `unsupported`, and such a certificate is emitted all the same, to be delivered with its bytes and no decoded
 * field. `OpenPgpSplit::unsupported` counts only what is no certificate at all: a lead that is not a public key, a
 * packet of another kind and a stream of markers only. An armor block with any label other than the public key label is
 * never decoded, and what it holds is not examined.
 *
 * THE BUDGET. Every pass spends the caller's Budget (cert_budget.hpp): one step per armor line, per packet header of
 * the framing and per packet of the split, and one admitted object per certificate, so the cap on certificates is the
 * budget's (kMaxCertsPerSource). A budget that ends the FRAMING (`stopped`) leaves the stream neither proven whole nor
 * refused and unchecked for a secret packet, so no certificate is delivered from it (`capped`, nothing kept): a secret
 * check that was cut is never taken for a clean one. A budget that ends the SPLIT, after the stream framed whole with no
 * secret seen, keeps the certificates already split and sets `capped`. The reason is the budget's (`stopped()`).
 *
 * SELECTION RULES (one place, so packet order never decides by accident; each has a test):
 *  1. A signature's creation time (2), key expiration (9) and key flags (27) are read from its HASHED area only.
 *  2. Its issuer is the fingerprint subpacket (33), hashed area then unhashed; only when no 33 exists, the key id
 *     subpacket (16), same order.
 *  3. When one area holds a subpacket type more than once, the LAST one in that area is the value (RFC 9580 5.2.3.10).
 *  4. A self-signature is a signature whose issuer by rule 2 is the primary key; one with no issuer subpacket, or
 *     naming another key, gives no field (it stays in the bytes).
 *  5. The primary key's expiry, usage, self_sig.hash_alg and the sig_alg column come from ONE signature: the
 *     self-signature of type 0x10-0x13 or 0x1F placed before the first subkey packet that has a hashed creation time
 *     and the greatest one; on equal times the one later in packet order. There is no fallback to an older
 *     signature: no key expiration, or a value of zero ("never expires", RFC 9580 5.2.3.13), means NO `expires`;
 *     no key flags means NO `usage`.
 *  6. `expires` is the primary creation time plus the key expiration, summed in 64 bits.
 *  7. `revoked` is true for a type 0x20 self-signature placed before the first subkey packet (no creation time
 *     needed).
 *  8. A type 0x18 or 0x28 signature belongs to the nearest preceding subkey packet; one placed before any subkey,
 *     and a 0x10-0x13, 0x1F or 0x20 placed after one, gives no field.
 *  9. A subkey's expiry and usage come from the 0x18 self-signature of that subkey chosen by rule 5's order; its
 *     `expires` is the SUBKEY's creation time plus the key expiration (absent or zero meaning none); it is `revoked`
 *     by a 0x28 self-signature in its own run.
 */
#pragma once

#include <base64.hpp>
#include <cert_budget.hpp>
#include <cert_object.hpp>
#include <secret_bytes.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::cert {

/// The most packets one certificate may hold; a longer one is refused. A count of packets of ONE certificate, a different
/// quantity from the certificates of a source (kMaxCertsPerSource).
inline constexpr std::size_t kMaxCertPackets = 4096;

/// SHA-1 of the bytes as 40 lowercase hex digits, or nullopt when the library cannot (injected: no libcrypto here).
using Sha1HexFn = std::function<std::optional<std::string>(std::span<const unsigned char>)>;

// ---- ASCII armor ----

/// One decoded public key block: its bytes are `out[begin, begin + length)`. A refused block keeps the bytes it
/// decoded in `out` (the caller's SecretBytes, which wipes its block when it is destroyed) and is marked; a caller ignores it.
struct ArmorBlock {
    std::size_t begin{0};
    std::size_t length{0};
    bool refused{false};
};

/// RFC 4880 6.1: the CRC-24 of the decoded bytes.
[[nodiscard]] inline std::uint32_t crc24(std::span<const unsigned char> d) noexcept {
    std::uint32_t crc = 0xB704CE;
    for (const unsigned char b : d) {
        crc ^= static_cast<std::uint32_t>(b) << 16;
        for (int i = 0; i < 8; ++i) {
            crc <<= 1;
            if ((crc & 0x1000000u) != 0)
                crc ^= 0x1864CFBu;
        }
    }
    return crc & 0xFFFFFFu;
}

/// The two armor lines of an OpenPGP public key block, the only armor label this reader decodes.
inline constexpr std::string_view kArmorBegin = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
inline constexpr std::string_view kArmorEnd = "-----END PGP PUBLIC KEY BLOCK-----";

/// Decodes every public key block of `text` into `out` (one block after another; `blocks` says where each is).
/// Only a line-start public key BEGIN marker starts a block; any other armor label is not read and the lines of
/// such a block are not examined. A block is refused for a header line without a colon, a body line that is not
/// strict base64 of whole groups, data after the padded last line, a CRC-24 line that does not match, or no END
/// marker. A body is decoded a line at a time straight into `out`. Returns true when no block was refused. Each line
/// is one step of `budget`: a refusal ends the read and returns false with `budget.stopped()` set, and the caller
/// delivers nothing from a text whose blocks were not all read.
[[nodiscard]] inline bool dearmor_public_blocks(std::string_view text, SecretBytes& out, std::vector<ArmorBlock>& blocks,
                                                Budget& budget) {
    out.reserve(out.size() + text.size()); // the decoded bytes are fewer than the text: reserved once, so no append grows `out`
    const auto rtrim = [](std::string_view s) {
        while (!s.empty() && (s.back() == '\r' || s.back() == ' ' || s.back() == '\t'))
            s.remove_suffix(1);
        return s;
    };
    bool clean = true;
    std::size_t pos = 0;
    std::size_t line_start = 0;
    const auto next_line = [&](std::string_view& line) {
        if (pos >= text.size() || !budget.step())
            return false;
        line_start = pos;
        const auto nl = text.find('\n', pos);
        line = nl == std::string_view::npos ? text.substr(pos) : text.substr(pos, nl - pos);
        pos = nl == std::string_view::npos ? text.size() : nl + 1;
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        return true;
    };

    std::string_view line;
    while (next_line(line)) {
        if (rtrim(line) != kArmorBegin)
            continue;
        ArmorBlock block;
        block.begin = out.size();
        bool refused = false;
        bool ended = false;
        bool in_headers = true;
        bool padded = false;
        std::optional<std::uint32_t> crc;
        while (next_line(line)) {
            if (rtrim(line) == kArmorEnd) {
                ended = true;
                break;
            }
            if (rtrim(line) == kArmorBegin) { // a new block starts: this one has no END marker
                pos = line_start;
                break;
            }
            if (in_headers) {
                if (line.empty())
                    in_headers = false;
                else if (line.find(':') == std::string_view::npos)
                    refused = true;
                continue;
            }
            if (refused)
                continue;
            if (!line.empty() && line.front() == '=') { // the CRC-24 line
                const auto sum = line.size() == 5 && !crc ? yuzu::shared::base64_decode<SecretBytes>(line.substr(1)) : std::nullopt;
                if (!sum || sum->size() != 3) {
                    refused = true;
                    continue;
                }
                const auto* octets = reinterpret_cast<const unsigned char*>(sum->data());
                crc = (static_cast<std::uint32_t>(octets[0]) << 16) | (static_cast<std::uint32_t>(octets[1]) << 8) |
                      static_cast<std::uint32_t>(octets[2]);
                continue;
            }
            if (crc || padded || line.empty() || line.size() % 4 != 0) {
                refused = true;
                continue;
            }
            const auto decoded = yuzu::shared::base64_decode<SecretBytes>(line);
            if (!decoded) {
                refused = true;
                continue;
            }
            out.append(decoded->view());
            padded = line.back() == '=';
        }
        block.length = out.size() - block.begin;
        if (!ended)
            refused = true;
        if (!refused && crc &&
            crc24({reinterpret_cast<const unsigned char*>(out.data()) + block.begin, block.length}) != *crc)
            refused = true;
        block.refused = refused;
        clean = clean && !refused;
        blocks.push_back(block);
    }
    return clean && budget.stopped() == BudgetStop::none; // a stop leaves lines unread: not every block was read
}

// ---- packet framing ----

struct PgpPacket {
    unsigned tag{0};
    std::size_t header{0}; ///< octets of the packet header
    std::size_t body{0};   ///< octets of the packet body
};

/// The packet that starts at `at`, or nullopt when it does not frame: no bit 7, a partial body length
/// (224..254), an indeterminate length (old format type 3), a header that runs past the buffer or a body that does.
[[nodiscard]] inline std::optional<PgpPacket> next_packet(std::span<const unsigned char> in, std::size_t at) noexcept {
    if (at >= in.size())
        return std::nullopt;
    const unsigned char b0 = in[at];
    if ((b0 & 0x80) == 0)
        return std::nullopt;
    const std::size_t avail = in.size() - at;
    PgpPacket p;
    std::uint64_t len = 0;
    if ((b0 & 0x40) != 0) { // new format
        p.tag = b0 & 0x3Fu;
        if (avail < 2)
            return std::nullopt;
        const unsigned o1 = in[at + 1];
        if (o1 < 192) {
            p.header = 2;
            len = o1;
        } else if (o1 < 224) {
            if (avail < 3)
                return std::nullopt;
            p.header = 3;
            len = ((static_cast<std::uint64_t>(o1) - 192) << 8) + in[at + 2] + 192;
        } else if (o1 == 255) {
            if (avail < 6)
                return std::nullopt;
            p.header = 6;
            len = (static_cast<std::uint64_t>(in[at + 2]) << 24) | (static_cast<std::uint64_t>(in[at + 3]) << 16) |
                  (static_cast<std::uint64_t>(in[at + 4]) << 8) | in[at + 5];
        } else {
            return std::nullopt; // a partial body length
        }
    } else { // old format
        p.tag = (b0 >> 2) & 0xFu;
        const unsigned type = b0 & 3u;
        if (type == 3)
            return std::nullopt; // indeterminate length
        p.header = 1 + (type == 0 ? 1u : type == 1 ? 2u : 4u);
        if (avail < p.header)
            return std::nullopt;
        for (std::size_t i = 1; i < p.header; ++i)
            len = (len << 8) | in[at + i];
    }
    if (len > avail - p.header)
        return std::nullopt;
    p.body = static_cast<std::size_t>(len);
    return p;
}

struct OpenPgpFraming {
    bool whole{false};       ///< every packet framed and the last one ends exactly at the end of the buffer
    bool secret_seen{false}; ///< a tag 5 or 7 packet was met before the walk stopped
    bool stopped{false};     ///< the budget ended the walk: the stream is neither proven whole nor refused
};

/// Walks EVERY packet header from the first byte to the last, storing nothing. Each packet is one step of `budget`.
[[nodiscard]] inline OpenPgpFraming frame_openpgp_stream(std::span<const unsigned char> in, Budget& budget) {
    OpenPgpFraming r;
    std::size_t at = 0;
    while (at < in.size()) {
        if (!budget.step()) {
            r.stopped = true;
            return r;
        }
        const auto p = next_packet(in, at);
        if (!p)
            return r;
        if (p->tag == 5 || p->tag == 7)
            r.secret_seen = true;
        at += p->header + p->body;
    }
    r.whole = !in.empty();
    return r;
}

// ---- one certificate ----

namespace detail {

struct PgpCursor {
    std::span<const unsigned char> d;
    std::size_t at{0};
    [[nodiscard]] std::size_t left() const noexcept { return d.size() - at; }
    bool skip(std::size_t n) noexcept {
        if (n > left())
            return false;
        at += n;
        return true;
    }
    std::optional<unsigned> u8() noexcept {
        if (left() < 1)
            return std::nullopt;
        return d[at++];
    }
    std::optional<std::uint32_t> u32() noexcept {
        if (left() < 4)
            return std::nullopt;
        const std::uint32_t v = (static_cast<std::uint32_t>(d[at]) << 24) | (static_cast<std::uint32_t>(d[at + 1]) << 16) |
                                (static_cast<std::uint32_t>(d[at + 2]) << 8) | d[at + 3];
        at += 4;
        return v;
    }
    /// An MPI: a two-octet bit count, then that many bits' octets. The count is of the bits from the leading one
    /// (RFC 9580 3.2): the width of the first octet completes the count (so it is not zero); any other MPI is refused.
    /// Returns the bit count.
    std::optional<std::size_t> mpi() noexcept {
        if (left() < 2)
            return std::nullopt;
        const std::size_t bits = (static_cast<std::size_t>(d[at]) << 8) | d[at + 1];
        at += 2;
        const std::size_t octets = (bits + 7) / 8;
        if (bits == 0 || octets > left())
            return std::nullopt;
        if ((octets - 1) * 8 + static_cast<std::size_t>(std::bit_width(d[at])) != bits)
            return std::nullopt;
        at += octets;
        return bits;
    }
};

[[nodiscard]] constexpr std::string_view pgp_alg_name(unsigned alg) noexcept {
    switch (alg) {
    case 1: return "rsa";
    case 2: return "rsa-encrypt";
    case 3: return "rsa-sign";
    case 16: return "elgamal";
    case 17: return "dsa";
    case 18: return "ecdh";
    case 19: return "ecdsa";
    case 22: return "eddsa";
    case 25: return "x25519";
    case 26: return "x448";
    case 27: return "ed25519";
    case 28: return "ed448";
    default: return "";
    }
}

/// The hash algorithms of this table; "" for any other id (a signature that names one is unsupported).
[[nodiscard]] constexpr std::string_view pgp_hash_name(unsigned h) noexcept {
    switch (h) {
    case 1: return "md5";
    case 2: return "sha1";
    case 3: return "ripemd160";
    case 8: return "sha256";
    case 9: return "sha384";
    case 10: return "sha512";
    case 11: return "sha224";
    case 12: return "sha3-256";
    case 14: return "sha3-512";
    default: return "";
    }
}

struct PgpCurve {
    std::string_view oid; ///< the OID's content octets as hex
    std::string_view name;
    std::size_t bits;
};
inline constexpr PgpCurve kPgpCurves[] = {
    {"2a8648ce3d030107", "nistp256", 256},     {"2b81040022", "nistp384", 384},
    {"2b81040023", "nistp521", 521},           {"2b8104000a", "secp256k1", 256},
    {"2b2403030208010107", "brainpoolP256r1", 256}, {"2b240303020801010b", "brainpoolP384r1", 384},
    {"2b240303020801010d", "brainpoolP512r1", 512}, {"2b06010401da470f01", "ed25519", 255},
    {"2b060104019755010501", "cv25519", 255},
};

} // namespace detail

enum class PgpParse : std::uint8_t { ok, malformed, unsupported };

/// One public key or subkey packet (version 4).
struct PgpKey {
    std::uint32_t created{0};
    unsigned alg{0};
    std::size_t bits{0};
    std::string curve;
    std::size_t body_off{0}; ///< of the packet body in the certificate's bytes
    std::size_t body_len{0};
};

/// What a signature subpacket area gave: the issuer by fingerprint (a version 4 one is 20 octets) or by key id.
struct PgpFingerprint {
    bool present{false};
    bool v4{false};
    std::array<unsigned char, 20> fp{};
};

/// One version 4 signature packet's facts. `subkey` is the index of the nearest preceding subkey packet, -1 before any.
struct PgpSig {
    unsigned type{0};
    unsigned pk_alg{0};
    unsigned hash_alg{0};
    std::optional<std::uint32_t> created;    ///< hashed area only
    std::optional<std::uint32_t> key_expiry; ///< hashed area only
    std::optional<unsigned> key_flags;       ///< hashed area only, the first octet
    PgpFingerprint fp_hashed, fp_unhashed;
    std::optional<std::array<unsigned char, 8>> kid_hashed, kid_unhashed;
    int subkey{-1};
    std::size_t index{0}; ///< packet order
};

struct PgpUserId {
    std::size_t off{0};
    std::size_t len{0};
};

struct PgpCertFacts {
    PgpKey primary;
    std::vector<PgpUserId> user_ids;
    std::vector<PgpKey> subkeys;
    std::vector<PgpSig> sigs;
};

struct PgpParsed {
    PgpParse status{PgpParse::malformed};
    PgpCertFacts cert;
};

namespace detail {

[[nodiscard]] inline PgpParse parse_key_body(std::span<const unsigned char> body, PgpKey& k) {
    if (body.empty())
        return PgpParse::malformed;
    if (body[0] != 4)
        return PgpParse::unsupported; // versions 3, 5 and 6 are not decoded
    PgpCursor c{body, 1};
    const auto created = c.u32();
    const auto alg = c.u8();
    if (!created || !alg)
        return PgpParse::malformed;
    k.created = *created;
    k.alg = *alg;
    const auto oid = [&](PgpKey& key) {
        const auto n = c.u8();
        if (!n || *n == 0 || *n == 255 || c.left() < *n)
            return false;
        const std::string hex = der::hex(body.subspan(c.at, *n));
        c.at += *n;
        key.curve = hex; // replaced by the curve's name when this table knows it
        for (const auto& cv : kPgpCurves)
            if (cv.oid == hex) {
                key.curve = std::string(cv.name);
                key.bits = cv.bits;
            }
        return true;
    };
    switch (k.alg) {
    case 1: case 2: case 3: { // n, e
        const auto n = c.mpi();
        const auto e = c.mpi();
        if (!n || !e)
            return PgpParse::malformed;
        k.bits = *n;
        break;
    }
    case 17: { // p, q, g, y
        const auto p = c.mpi();
        const auto q = c.mpi();
        const auto g = c.mpi();
        const auto y = c.mpi();
        if (!p || !q || !g || !y)
            return PgpParse::malformed;
        k.bits = *p;
        break;
    }
    case 16: { // p, g, y
        const auto p = c.mpi();
        const auto g = c.mpi();
        const auto y = c.mpi();
        if (!p || !g || !y)
            return PgpParse::malformed;
        k.bits = *p;
        break;
    }
    case 18: { // oid, point, the KDF parameters
        if (!oid(k) || !c.mpi())
            return PgpParse::malformed;
        const auto kdf = c.u8();
        if (!kdf || *kdf == 0 || *kdf == 255 || !c.skip(*kdf))
            return PgpParse::malformed;
        break;
    }
    case 19: case 22: // oid, point
        if (!oid(k) || !c.mpi())
            return PgpParse::malformed;
        break;
    case 25: case 27: // 32 octets
        if (!c.skip(32))
            return PgpParse::malformed;
        k.bits = 255;
        k.curve = k.alg == 25 ? "x25519" : "ed25519";
        break;
    case 26: // 56 octets
        if (!c.skip(56))
            return PgpParse::malformed;
        k.bits = 448;
        k.curve = "x448";
        break;
    case 28: // 57 octets
        if (!c.skip(57))
            return PgpParse::malformed;
        k.bits = 448;
        k.curve = "ed448";
        break;
    default:
        return PgpParse::unsupported;
    }
    return c.left() == 0 ? PgpParse::ok : PgpParse::malformed;
}

/// One subpacket area, consumed exactly. Types 2, 9, 27, 16 and 33 are read (2, 9 and 27 only from the hashed
/// area); every other type is skipped by its length.
[[nodiscard]] inline bool parse_subpackets(std::span<const unsigned char> area, bool hashed, PgpSig& sig) {
    std::size_t at = 0;
    while (at < area.size()) {
        const unsigned o1 = area[at];
        std::size_t hdr = 1;
        std::uint64_t len = o1;
        if (o1 >= 192 && o1 < 255) {
            if (area.size() - at < 2)
                return false;
            hdr = 2;
            len = ((static_cast<std::uint64_t>(o1) - 192) << 8) + area[at + 1] + 192;
        } else if (o1 == 255) {
            if (area.size() - at < 5)
                return false;
            hdr = 5;
            len = (static_cast<std::uint64_t>(area[at + 1]) << 24) | (static_cast<std::uint64_t>(area[at + 2]) << 16) |
                  (static_cast<std::uint64_t>(area[at + 3]) << 8) | area[at + 4];
        }
        if (len == 0 || len > area.size() - at - hdr)
            return false;
        const unsigned type = area[at + hdr] & 0x7Fu;
        const auto data = area.subspan(at + hdr + 1, static_cast<std::size_t>(len) - 1);
        const auto be32 = [&]() {
            return (static_cast<std::uint32_t>(data[0]) << 24) | (static_cast<std::uint32_t>(data[1]) << 16) |
                   (static_cast<std::uint32_t>(data[2]) << 8) | data[3];
        };
        switch (type) {
        case 2:
            if (data.size() != 4)
                return false;
            if (hashed)
                sig.created = be32();
            break;
        case 9:
            if (data.size() != 4)
                return false;
            if (hashed)
                sig.key_expiry = be32();
            break;
        case 27:
            if (data.empty())
                return false;
            if (hashed)
                sig.key_flags = data[0];
            break;
        case 16: {
            if (data.size() != 8)
                return false;
            std::array<unsigned char, 8> kid{};
            std::copy(data.begin(), data.end(), kid.begin());
            (hashed ? sig.kid_hashed : sig.kid_unhashed) = kid;
            break;
        }
        case 33: {
            if (data.empty())
                return false;
            PgpFingerprint f;
            f.present = true;
            f.v4 = data[0] == 4;
            if (f.v4) {
                if (data.size() != 21)
                    return false;
                std::copy(data.begin() + 1, data.end(), f.fp.begin());
            }
            (hashed ? sig.fp_hashed : sig.fp_unhashed) = f;
            break;
        }
        default:
            break;
        }
        at += hdr + static_cast<std::size_t>(len);
    }
    return true;
}

[[nodiscard]] inline PgpParse parse_sig_body(std::span<const unsigned char> body, PgpSig& sig) {
    if (body.empty())
        return PgpParse::malformed;
    if (body[0] != 4)
        return PgpParse::unsupported; // versions 3 and 6 are not decoded
    PgpCursor c{body, 1};
    const auto type = c.u8();
    const auto pk = c.u8();
    const auto hash = c.u8();
    if (!type || !pk || !hash || c.left() < 2)
        return PgpParse::malformed;
    if (pgp_hash_name(*hash).empty())
        return PgpParse::unsupported; // a hash algorithm this table does not know
    sig.type = *type;
    sig.pk_alg = *pk;
    sig.hash_alg = *hash;
    for (const bool hashed : {true, false}) {
        if (c.left() < 2)
            return PgpParse::malformed;
        const std::size_t n = (static_cast<std::size_t>(body[c.at]) << 8) | body[c.at + 1];
        c.at += 2;
        if (n > c.left() || !parse_subpackets(body.subspan(c.at, n), hashed, sig))
            return PgpParse::malformed;
        c.at += n;
    }
    if (!c.skip(2)) // the left 16 bits of the hash
        return PgpParse::malformed;
    switch (sig.pk_alg) {
    case 1: case 2: case 3:
        if (!c.mpi())
            return PgpParse::malformed;
        break;
    case 17: case 19: case 22:
        if (!c.mpi() || !c.mpi())
            return PgpParse::malformed;
        break;
    case 27:
        if (!c.skip(64))
            return PgpParse::malformed;
        break;
    case 28:
        if (!c.skip(114))
            return PgpParse::malformed;
        break;
    default:
        return PgpParse::unsupported;
    }
    return c.left() == 0 ? PgpParse::ok : PgpParse::malformed;
}

} // namespace detail

/// Parses one certificate's bytes (tags 6, 13, 2 and 14). `ok` only when every packet read to its exact end.
[[nodiscard]] inline PgpParsed parse_openpgp_certificate(std::span<const unsigned char> bytes) {
    PgpParsed out;
    std::size_t at = 0;
    std::size_t packets = 0;
    bool first = true;
    while (at < bytes.size()) {
        const auto p = next_packet(bytes, at);
        if (!p || ++packets > kMaxCertPackets)
            return out; // malformed
        const auto body = bytes.subspan(at + p->header, p->body);
        const std::size_t body_off = at + p->header;
        if (first && p->tag != 6)
            return out;
        first = false;
        switch (p->tag) {
        case 6:
        case 14: {
            if (p->tag == 6 && packets != 1)
                return out; // a second primary key is another certificate
            PgpKey k;
            k.body_off = body_off;
            k.body_len = p->body;
            if (const auto s = detail::parse_key_body(body, k); s != PgpParse::ok) {
                out.status = s;
                return out;
            }
            if (p->tag == 6)
                out.cert.primary = std::move(k);
            else
                out.cert.subkeys.push_back(std::move(k));
            break;
        }
        case 13:
            out.cert.user_ids.push_back({body_off, p->body});
            break;
        case 2: {
            PgpSig s;
            if (const auto st = detail::parse_sig_body(body, s); st != PgpParse::ok) {
                out.status = st;
                return out;
            }
            s.subkey = static_cast<int>(out.cert.subkeys.size()) - 1;
            s.index = packets;
            out.cert.sigs.push_back(std::move(s));
            break;
        }
        default:
            return out; // not a packet of a certificate's bytes
        }
        at += p->header + p->body;
    }
    out.status = packets == 0 ? PgpParse::malformed : PgpParse::ok;
    return out;
}

// ---- splitting a keyring ----

struct PgpCertBytes {
    SecretBytes bytes; ///< wiped when the split is destroyed: a keyring is read before it is known to hold no secret
    std::size_t offset{0}; ///< of the certificate's first packet in the stream
};

struct OpenPgpSplit {
    std::vector<PgpCertBytes> certs;
    std::size_t refused{0};     ///< a stream that does not frame, or a certificate that is malformed or has too many packets
    std::size_t unsupported{0}; ///< a lead that is not a public key, a packet of another kind, or a stream of markers only
    bool secret_seen{false};    ///< a tag 5 or 7 packet: no certificate is delivered from the stream
    bool capped{false};         ///< the budget refused: the cap on certificates, or a stop (`budget.stopped()` says which)
};

/// Splits a keyring (a binary file, or one decoded armor block) into certificates. The stream is framed whole
/// FIRST: nothing is emitted unless it is whole and holds no secret packet. A budget stop in the framing delivers
/// nothing (`capped`, no certificate); a stop or the cap in the split keeps the certificates split so far.
[[nodiscard]] inline OpenPgpSplit split_openpgp_keyring(std::span<const unsigned char> in, Budget& budget) {
    OpenPgpSplit out;
    const auto framing = frame_openpgp_stream(in, budget);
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

    std::string cur;
    std::size_t cur_offset = 0;
    std::size_t cur_packets = 0;
    bool in_cert = false;
    bool attr_run = false;
    const auto finish = [&]() {
        if (!in_cert)
            return true;
        in_cert = false;
        if (cur_packets > kMaxCertPackets) {
            ++out.refused;
            return true;
        }
        const auto parsed = parse_openpgp_certificate({reinterpret_cast<const unsigned char*>(cur.data()), cur.size()});
        if (parsed.status == PgpParse::malformed) {
            ++out.refused;
        } else { // a certificate this decoder does not read (a version or algorithm) is delivered with its bytes, undecoded
            if (!budget.admit_object(cur.size())) {
                out.capped = true;
                return false;
            }
            out.certs.push_back({SecretBytes(std::string_view(cur)), cur_offset});
        }
        return true;
    };

    std::size_t at = 0;
    while (at < in.size()) {
        if (!budget.step()) { // the stream framed whole with no secret seen: what is split so far is kept
            out.capped = true;
            return out;
        }
        const auto p = next_packet(in, at); // cannot fail: the stream was framed whole
        if (!p)
            break;
        const std::size_t packet_len = p->header + p->body;
        const char* packet = reinterpret_cast<const char*>(in.data()) + at;
        if (p->tag == 6) {
            if (!finish())
                return out;
            cur.clear();
            cur.append(packet, packet_len);
            cur_offset = at;
            cur_packets = 1;
            in_cert = true;
            attr_run = false;
        } else if (!in_cert) {
            if (p->tag == 10 || p->tag == 12) { // a marker or ring trust packet before the first key is left out (D9)
                at += packet_len;
                continue;
            }
            ++out.unsupported; // a first packet that is not a public key
            return out;
        } else {
            ++cur_packets;
            if (p->tag == 13 || p->tag == 14) {
                attr_run = false;
                if (cur_packets <= kMaxCertPackets)
                    cur.append(packet, packet_len);
            } else if (p->tag == 17) {
                attr_run = true;
            } else if (p->tag == 2) {
                if (!attr_run && cur_packets <= kMaxCertPackets)
                    cur.append(packet, packet_len);
            } else if (p->tag != 10 && p->tag != 12) {
                // a packet of another kind ends the walk; the certificate read so far is still judged
                if (!finish())
                    return out;
                ++out.unsupported;
                return out;
            }
        }
        at += packet_len;
    }
    if (!in_cert) { // nothing but marker and ring trust packets: no key, so an unsupported stream like any other lead
        ++out.unsupported;
        return out;
    }
    (void)finish();
    return out;
}

// ---- decoding one certificate ----

namespace detail {

[[nodiscard]] inline std::vector<std::string_view> pgp_usage(unsigned flags) {
    std::vector<std::string_view> out;
    if ((flags & 0x01u) != 0)
        out.push_back("certify");
    if ((flags & 0x02u) != 0)
        out.push_back("sign");
    if ((flags & 0x0Cu) != 0)
        out.push_back("encrypt");
    if ((flags & 0x20u) != 0)
        out.push_back("authenticate");
    return out;
}

/// The signature of `candidates` with the greatest hashed creation time; the later one in packet order on a tie.
template <class Pred>
[[nodiscard]] inline const PgpSig* pgp_chosen(const std::vector<PgpSig>& sigs, Pred&& wanted) {
    const PgpSig* best = nullptr;
    for (const auto& s : sigs) {
        if (!s.created || !wanted(s))
            continue;
        if (best == nullptr || *s.created >= *best->created)
            best = &s;
    }
    return best;
}

/// Rule 2 and rule 4: does the issuer this signature names (fingerprint first, then key id) say the primary key?
[[nodiscard]] inline bool pgp_is_self(const PgpSig& s, const std::array<unsigned char, 20>& primary) {
    const PgpFingerprint* fp = s.fp_hashed.present ? &s.fp_hashed : s.fp_unhashed.present ? &s.fp_unhashed : nullptr;
    if (fp != nullptr)
        return fp->v4 && fp->fp == primary;
    const auto* kid = s.kid_hashed ? &*s.kid_hashed : s.kid_unhashed ? &*s.kid_unhashed : nullptr;
    return kid != nullptr && std::equal(kid->begin(), kid->end(), primary.begin() + 12);
}

[[nodiscard]] inline std::optional<std::array<unsigned char, 20>> pgp_fingerprint(std::span<const unsigned char> bytes,
                                                                                    const PgpKey& k,
                                                                                    const Sha1HexFn& sha1,
                                                                                    std::string& hex_out) {
    std::vector<unsigned char> buf;
    buf.reserve(3 + k.body_len);
    buf.push_back(0x99);
    buf.push_back(static_cast<unsigned char>((k.body_len >> 8) & 0xFF));
    buf.push_back(static_cast<unsigned char>(k.body_len & 0xFF));
    buf.insert(buf.end(), bytes.begin() + static_cast<std::ptrdiff_t>(k.body_off),
               bytes.begin() + static_cast<std::ptrdiff_t>(k.body_off + k.body_len));
    const auto hex = sha1 ? sha1(buf) : std::nullopt;
    if (!hex || hex->size() != 40)
        return std::nullopt;
    std::array<unsigned char, 20> raw{};
    for (std::size_t i = 0; i < 20; ++i) {
        const auto digit = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
        const int hi = digit((*hex)[2 * i]);
        const int lo = digit((*hex)[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return std::nullopt;
        raw[i] = static_cast<unsigned char>(hi * 16 + lo);
    }
    hex_out = *hex;
    return raw;
}

} // namespace detail

/// Decodes one certificate's bytes. A refused one is a failed decode that is not a certificate (a driver delivers
/// nothing of it). An unsupported one (a version or an algorithm this decoder does not read) IS a certificate with decode
/// `unsupported` and no field: a driver delivers its row and its bytes. A certificate whose fingerprint cannot be
/// computed is a failed decode that IS a certificate, noted `sha1_unavailable`, so the failure is visible.
[[nodiscard]] inline ObjectRecord decode_openpgp(std::span<const unsigned char> bytes, const Sha1HexFn& sha1) {
    ObjectRecord rec;
    rec.kind = Kind::openpgp;
    rec.id = object_id(bytes);
    const auto parsed = parse_openpgp_certificate(bytes);
    if (parsed.status == PgpParse::malformed)
        return rec;
    if (parsed.status == PgpParse::unsupported) {
        rec.decode = DecodeStatus::unsupported;
        rec.walked_as_object = true; // recognised, not decoded: the row and the bytes are still delivered
        return rec;
    }
    rec.walked_as_object = true;
    const PgpCertFacts& c = parsed.cert;
    std::string fingerprint;
    const auto primary_fp = detail::pgp_fingerprint(bytes, c.primary, sha1, fingerprint);
    if (!primary_fp) {
        rec.notes.push_back("sha1_unavailable");
        return rec; // decode stays failed
    }
    rec.decode = DecodeStatus::ok;

    const auto add = [&rec](std::string key, FieldType type, std::string value, std::optional<Span> span = std::nullopt) {
        rec.fields.push_back(Field{std::move(key), type, std::move(value), span});
    };
    const auto add_time = [&](const char* key, std::uint64_t secs) {
        if (const auto t = year9999_rfc3339(secs))
            add(key, FieldType::time, *t);
    };

    // rule 5: the one signature the primary key's expiry, usage and hash come from
    const PgpSig* primary_sig = detail::pgp_chosen(c.sigs, [&](const PgpSig& s) {
        return s.subkey == -1 && ((s.type >= 0x10 && s.type <= 0x13) || s.type == 0x1F) && detail::pgp_is_self(s, *primary_fp);
    });
    std::optional<std::uint64_t> expires;
    if (primary_sig != nullptr && primary_sig->key_expiry && *primary_sig->key_expiry != 0)
        expires = static_cast<std::uint64_t>(c.primary.created) + *primary_sig->key_expiry; // rule 6
    // rule 7
    const bool revoked = std::ranges::any_of(c.sigs, [&](const PgpSig& s) {
        return s.subkey == -1 && s.type == 0x20 && detail::pgp_is_self(s, *primary_fp);
    });

    const std::string alg = std::string(detail::pgp_alg_name(c.primary.alg));
    add("openpgp.version", FieldType::integer, "4");
    add("openpgp.fingerprint", FieldType::text, fingerprint);
    add("openpgp.key_id", FieldType::text, fingerprint.substr(24));
    add_time("openpgp.created", c.primary.created);
    if (expires)
        add_time("openpgp.expires", *expires);
    add("openpgp.key.alg", FieldType::text, alg);
    if (c.primary.bits != 0)
        add("openpgp.key.bits", FieldType::integer, std::to_string(c.primary.bits));
    if (!c.primary.curve.empty())
        add("openpgp.key.curve", FieldType::text, c.primary.curve);
    for (const auto& u : c.user_ids)
        add("openpgp.user_id", FieldType::text,
            std::string(reinterpret_cast<const char*>(bytes.data()) + u.off, u.len), Span{u.off, u.len});
    if (primary_sig != nullptr && primary_sig->key_flags)
        for (const auto u : detail::pgp_usage(*primary_sig->key_flags))
            add("openpgp.usage", FieldType::text, std::string(u));
    add("openpgp.revoked", FieldType::boolean, revoked ? "true" : "false");
    // the revocation and expiry above, and each subkey's, are what the packets claim: no signature is verified
    add("openpgp.claims_verified", FieldType::text, "no");
    if (primary_sig != nullptr)
        add("openpgp.self_sig.hash_alg", FieldType::text, std::string(detail::pgp_hash_name(primary_sig->hash_alg)));

    // rules 8 and 9: each subkey, in packet order
    for (std::size_t i = 0; i < c.subkeys.size(); ++i) {
        const PgpKey& k = c.subkeys[i];
        std::string sub_fp;
        if (!detail::pgp_fingerprint(bytes, k, sha1, sub_fp)) {
            rec.notes.push_back("sha1_unavailable");
            rec.decode = DecodeStatus::failed;
            rec.fields.clear();
            return rec;
        }
        const int index = static_cast<int>(i);
        const PgpSig* binding = detail::pgp_chosen(c.sigs, [&](const PgpSig& s) {
            return s.subkey == index && s.type == 0x18 && detail::pgp_is_self(s, *primary_fp);
        });
        const bool sub_revoked = std::ranges::any_of(c.sigs, [&](const PgpSig& s) {
            return s.subkey == index && s.type == 0x28 && detail::pgp_is_self(s, *primary_fp);
        });
        add("openpgp.subkey.fingerprint", FieldType::text, sub_fp);
        add("openpgp.subkey.alg", FieldType::text, std::string(detail::pgp_alg_name(k.alg)));
        if (k.bits != 0)
            add("openpgp.subkey.bits", FieldType::integer, std::to_string(k.bits));
        add_time("openpgp.subkey.created", k.created);
        if (binding != nullptr && binding->key_flags)
            for (const auto u : detail::pgp_usage(*binding->key_flags))
                add("openpgp.subkey.usage", FieldType::text, std::string(u));
        if (binding != nullptr && binding->key_expiry && *binding->key_expiry != 0)
            add_time("openpgp.subkey.expires", static_cast<std::uint64_t>(k.created) + *binding->key_expiry);
        add("openpgp.subkey.revoked", FieldType::boolean, sub_revoked ? "true" : "false");
    }

    if (!c.user_ids.empty())
        rec.subject = std::string(reinterpret_cast<const char*>(bytes.data()) + c.user_ids.front().off, c.user_ids.front().len);
    rec.not_before = year9999_rfc3339(c.primary.created).value_or("");
    if (expires)
        rec.not_after = year9999_rfc3339(*expires).value_or("");
    rec.key_alg = alg;
    if (c.primary.bits != 0)
        rec.key_bits = c.primary.bits;
    if (primary_sig != nullptr)
        rec.sig_alg = std::string(detail::pgp_alg_name(primary_sig->pk_alg)) + '-' +
                      std::string(detail::pgp_hash_name(primary_sig->hash_alg));
    return rec;
}

/// The sniff for a binary keyring: a tag 6 packet header, then (after its length) the version octet 4. A marker (tag 10)
/// or ring trust (tag 12) packet may open a keyring: up to kMaxLeading of them are stepped over first.
[[nodiscard]] inline bool openpgp_public_magic(std::string_view head) noexcept {
    constexpr int kMaxLeading = 4;
    for (int i = 0; i < kMaxLeading; ++i) {
        const auto p = next_packet({reinterpret_cast<const unsigned char*>(head.data()), head.size()}, 0);
        if (!p || (p->tag != 10 && p->tag != 12))
            break;
        head.remove_prefix(p->header + p->body);
    }
    if (head.size() < 3)
        return false;
    const auto b = [&](std::size_t i) { return static_cast<unsigned char>(head[i]); };
    if ((b(0) & 0x80) == 0)
        return false;
    std::size_t hdr = 0;
    if ((b(0) & 0x40) != 0) { // new format, tag 6 is 0xC6
        if ((b(0) & 0x3Fu) != 6)
            return false;
        hdr = b(1) < 192 ? 2 : b(1) < 224 ? 3 : b(1) == 255 ? 6 : 0;
    } else { // old format: tag in bits 5..2, length type in bits 1..0
        if (((b(0) >> 2) & 0xFu) != 6 || (b(0) & 3u) == 3)
            return false;
        const unsigned type = b(0) & 3u;
        hdr = 1 + (type == 0 ? 1u : type == 1 ? 2u : 4u);
    }
    return hdr != 0 && head.size() > hdr && b(hdr) == 4;
}

} // namespace yuzu::shared::cert
