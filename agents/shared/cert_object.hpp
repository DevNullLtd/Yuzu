/**
 * cert_object.hpp -- the kind-neutral model of the certificate extractor and the three pure functions
 * every consumer of it shares: certificate-only PEM framing, the identity of an object, and the identity
 * of one place it sits. This header is the interface the later reading of files, keystores and
 * configuration (and the daily-sync collector) consumes; its names are frozen once this lands.
 *
 * No libcrypto and no I/O: the bytes are handed in.
 *
 * PEM FRAMING (`scan_pem`). Returns every block labelled CERTIFICATE, TRUSTED CERTIFICATE or X509
 * CERTIFICATE, in file order, with the byte offset of its BEGIN line and its base64 body decoded
 * (`der`); a malformed block (no END line before the next BEGIN or the end, a body that is not strict
 * base64) is returned with `der` empty and the scan resumes at the next BEGIN line. A block with any
 * other label (a private key, a request, a CRL) is counted in `other_blocks` and its body is never
 * decoded or copied. Nothing here can open a key: the label decides before a byte of the body is read.
 * `scan_pem_relatives` is the same framing for the four labels of the relatives of the certificate (X509 CRL,
 * CERTIFICATE REQUEST, NEW CERTIFICATE REQUEST, ATTRIBUTE CERTIFICATE, named by `relative_pem_kind`): it frames
 * those blocks and counts every other label, certificate labels included, in `other_blocks`; `scan_pem` itself
 * frames no label but its three. Each decoded body, and the base64 text it was decoded from, is held in
 * SecretBytes (secret_bytes.hpp), so a refusal, a throw and the end of the scan each wipe it.
 *
 * THE BUDGET. A scan takes the file's Budget (cert_budget.hpp): each BEGIN marker met, whatever its label, is one
 * step, and each block with an accepted label is one admitted object whose octets are the decoded size its body
 * can hold, asked BEFORE the block is held. A refusal (the one cap on certificates, the step limit, the action's
 * stop or deadline) ends the scan with `cut` set and the blocks framed so far kept: the budget is the one place
 * that names the reason, and the caller reads it through budget_reason(). A file's scan is bounded by the budget,
 * not by streaming: the blocks of a file are all held at once, up to the cap. A body that can decode to more than the
 * budget's object limit is not held at all: it is read through a fixed window, hashed, and returned as `oversize`
 * (its id and length) with no `der`, so no allocation is the size of such a body.
 *
 * IDENTITY. `object_id` is the SHA-256 of an object's exact bytes, 64 lowercase hex digits. The identity
 * of one place an object sits is `occ_id`: the first 16 bytes of SHA-256 over the object id and the fields
 * that name the place, each written as an 8-byte big-endian length and then its bytes (so moving a byte
 * from one field to the next changes the id). `alias`, `ordinal` and every property are NOT inputs: they
 * are mutable or positional, so the id is the same on every page, replay and retry while the certificate
 * stays where it is. `(id, occ_id)` is the dedupe key of an `occ` row and the join key of its `prop` rows.
 */
#pragma once

#include <base64.hpp>
#include <cert_budget.hpp>
#include <cert_der.hpp>
#include <secret_bytes.hpp>
#include <sha256.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::shared::cert {

enum class Kind : std::uint8_t { x509, ssh_cert, ssh_key, openpgp, crl, ctl, csr, attr_cert, ocsp_response, timestamp_token, cvc, jwk };

/// The `kind` column's vocabulary, in enum order. A kind travels by this name (a row, a `kind` predicate, a cursor),
/// never by its number.
inline constexpr std::array<std::string_view, 12> kKindNames = {
    "x509", "ssh_cert", "ssh_key", "openpgp", "crl", "ctl", "csr", "attr_cert", "ocsp_response", "timestamp_token", "cvc", "jwk"};

[[nodiscard]] constexpr std::string_view kind_name(Kind k) noexcept {
    return kKindNames[static_cast<std::size_t>(k)];
}

/// The kind a name spells (exact, lower case), nullopt for any other text.
[[nodiscard]] constexpr std::optional<Kind> kind_from_name(std::string_view name) noexcept {
    for (std::size_t i = 0; i < kKindNames.size(); ++i)
        if (kKindNames[i] == name)
            return static_cast<Kind>(i);
    return std::nullopt;
}

/// The kind a PEM label names among the relatives of the certificate, nullopt for any other label (a certificate
/// label and a private key label included): `scan_pem_relatives` frames exactly these.
[[nodiscard]] constexpr std::optional<Kind> relative_pem_kind(std::string_view label) noexcept {
    if (label == "X509 CRL")
        return Kind::crl;
    if (label == "CERTIFICATE REQUEST" || label == "NEW CERTIFICATE REQUEST")
        return Kind::csr;
    if (label == "ATTRIBUTE CERTIFICATE")
        return Kind::attr_cert;
    return std::nullopt;
}

/// RFC 3339 text of a time of an SSH certificate or an OpenPGP key, nullopt for a value past year 9999
/// (the "forever" value 2^64-1 an SSH certificate carries included).
[[nodiscard]] inline std::optional<std::string> year9999_rfc3339(std::uint64_t secs) {
    constexpr std::uint64_t kLastSecondOfYear9999 = 253402300799ULL;
    if (secs > kLastSecondOfYear9999)
        return std::nullopt;
    return der::rfc3339_from_epoch(static_cast<std::int64_t>(secs));
}

/// One decoded object: its identity, how far it decoded, the common columns and every record.
struct ObjectRecord {
    Kind kind{Kind::x509};
    std::string id; // object_id of the exact bytes
    DecodeStatus decode{DecodeStatus::failed};
    /// The bytes read as an object of their kind (CertWalk::certificate_shaped, or libcrypto parsed them as X.509, or
    /// the decoder of a relative kind accepted them): a malformed X.509 one is still a certificate and is delivered
    /// as a failed decode. false for anything else a label framed (a key body), or an item its decoder refuses: a
    /// driver delivers no row, and no bytes, of such an object.
    bool walked_as_object{false};
    // the common columns; "unknown" or empty when the object did not give them
    std::string subject, issuer, not_before, not_after, key_alg, sig_alg;
    std::optional<std::size_t> key_bits;
    std::vector<std::string> notes;
    std::vector<Field> fields;
    std::vector<ExtRecord> exts;
    std::vector<NameAttr> names;
    std::vector<San> sans;
};

/// One property of an occurrence: metadata the source holds about the place, never read from the object.
/// Inline up to kMaxPropBytes: text as text, bytes as lowercase hex, `len` the raw length. A longer one has `over_bound`
/// set and its real `len` and is written with the value "-": `value` is empty when it was not read (past the occurrence's
/// ceiling, `prop_over_bound`), and holds the raw octets of the whole value when `pieced` is set (it is written as
/// `propbytes` rows). No value filter matches an `over_bound` property.
struct Prop {
    std::string key;
    FieldType type{FieldType::text};
    std::string value;
    std::size_t len{0};
    bool over_bound{false};
    bool pieced{false};
};

/// One place an object sits: a store, a keychain, a file.
struct Occurrence {
    std::string source_kind; // machine user service policy enterprise trust file disk keychain
    std::string source_id;
    std::string store_id; // canonical: LocalMachine\Root, CurrentUser\My, /etc/ssl/certs, a keychain path
    std::string store_or_path;
    std::string user;
    std::string container;
    std::string alias;
    std::uint64_t ordinal{0};
    std::optional<std::uint64_t> offset;
    std::string discriminator;
    std::vector<Prop> props;
};

/// The 64 lowercase hex digits of the SHA-256 of the exact bytes.
[[nodiscard]] inline std::string object_id(std::span<const unsigned char> bytes) {
    Sha256 h;
    h.update(bytes.data(), bytes.size());
    return h.hex_digest();
}

/// The 32 lowercase hex digits that name one place an object sits (see the banner).
[[nodiscard]] inline std::string occ_id(std::string_view object_id, const Occurrence& o) {
    Sha256 h;
    const auto put = [&h](std::string_view field) {
        unsigned char len[8];
        for (int i = 0; i < 8; ++i)
            len[i] = static_cast<unsigned char>(static_cast<std::uint64_t>(field.size()) >> (56 - 8 * i));
        h.update(len, sizeof len);
        h.update(field.data(), field.size());
    };
    put(object_id);
    put(o.source_id);
    put(o.store_id);
    put(o.store_or_path);
    put(o.user);
    put(o.container);
    put(o.discriminator);
    const auto digest = h.raw_digest();
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (std::size_t i = 0; i < 16; ++i) {
        out += kDigits[digest[i] >> 4];
        out += kDigits[digest[i] & 0xFu];
    }
    return out;
}

/// The length of the object that starts at byte 0 when it is framed as one definite-length SEQUENCE.
[[nodiscard]] inline std::optional<std::size_t> der_object_length(std::span<const unsigned char> bytes) {
    return der::frame_object(bytes);
}

/// The identity of a body that decodes to more than the budget's object limit: it is never held, so it is named by what
/// `object_id` would give the whole decoded body, and by its length.
struct PemOversize {
    std::string id;
    std::uint64_t octets{0};
    /// The body's base64 text, as the range [body_from, body_to) of the text that was scanned: a piece of the object is
    /// decoded from it (`decode_pem_window`) while the text is still held, so the body is never held whole.
    std::size_t body_from{0};
    std::size_t body_to{0};
};

struct PemBlock {
    std::string label;
    std::size_t offset{0}; // of the BEGIN line, in the text scanned
    std::size_t length{0}; // from there to the end of the END line (or to where a malformed block stopped)
    std::optional<SecretBytes> der; // the decoded body; empty for a malformed block, and for an oversize one
    std::optional<PemOversize> oversize; // set instead of `der` when the body decodes to more than the object limit
};

struct PemScan {
    std::vector<PemBlock> blocks;
    std::size_t other_blocks{0};
    bool cut{false}; ///< the budget refused: the blocks before the refusal are kept and the rest of the text was not framed
};

/// True when the BEGIN marker at `at` of `text` starts a line: the one line rule of the PEM readers and of the sniff
/// that decides whether a file is read at all. The offset behind a UTF-8 byte order mark is the start of the first line.
[[nodiscard]] inline bool pem_line_start(std::string_view text, std::size_t at) noexcept {
    return at == 0 || text[at - 1] == '\n' || text[at - 1] == '\r' || (at == 3 && text.starts_with("\xEF\xBB\xBF"));
}

/// True when `head` opens with the byte order mark of UTF-16 text, of either order.
[[nodiscard]] inline bool utf16_bom(std::string_view head) noexcept {
    return head.starts_with("\xFF\xFE") || head.starts_with("\xFE\xFF");
}

/// The text behind that mark as one byte per 16-bit unit, for the PEM readers: an ASCII unit keeps its byte, and every
/// other unit (a surrogate half included) becomes 0x01, which is no line break, no white space and no base64 character, so
/// a line of prose in any script is passed over and a block with such a unit inside its own lines is refused as any
/// malformed block is. An odd trailing byte is left out. Offset n of the result is offset 2 + 2n of `file`.
[[nodiscard]] inline SecretBytes narrow_utf16(std::string_view file) {
    const std::size_t low = file.starts_with("\xFF\xFE") ? 0 : 1; // where the low octet of a unit stands
    SecretBytes out;
    out.reserve(file.size() / 2);
    for (std::size_t i = 2; i + 1 < file.size(); i += 2) {
        const auto unit = static_cast<unsigned char>(file[i + low]);
        out.push_back(file[i + 1 - low] == 0 && unit < 0x80 ? static_cast<char>(unit) : '\x01');
    }
    return out;
}

namespace detail {

inline constexpr std::string_view kPemBegin = "-----BEGIN ";
inline constexpr std::string_view kPemEnd = "-----END ";
inline constexpr std::string_view kPemDashes = "-----";
inline constexpr std::size_t kMaxPemLabel = 64;

[[nodiscard]] inline bool is_certificate_label(std::string_view label) noexcept {
    return label == "CERTIFICATE" || label == "TRUSTED CERTIFICATE" || label == "X509 CERTIFICATE";
}

/// The offset of the next BEGIN marker at or after `from` that starts a line, or npos.
[[nodiscard]] inline std::size_t next_begin(std::string_view text, std::size_t from) noexcept {
    for (std::size_t at = text.find(kPemBegin, from); at != std::string_view::npos;
         at = text.find(kPemBegin, at + 1)) {
        if (pem_line_start(text, at))
            return at;
    }
    return std::string_view::npos;
}

/// The octets the base64 text between `from` and `to` decodes to when it is well formed: its characters other than white
/// space, in whole groups of four, three octets each, less one per trailing `=` (at most two). Text that is not whole
/// groups, or whose padding is misplaced, is malformed and decodes to nothing: the figure is then only the bound the
/// text could have had. No allocation.
[[nodiscard]] inline std::uint64_t base64_octets(std::string_view text, std::size_t from, std::size_t to) noexcept {
    std::uint64_t chars = 0;
    char last = 0, before = 0; // the last two characters other than white space
    for (std::size_t i = from; i < to; ++i) {
        const char c = text[i];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            ++chars;
            before = last;
            last = c;
        }
    }
    const std::uint64_t pad = chars % 4 == 0 ? (last == '=' ? (before == '=' ? 2u : 1u) : 0u) : 0u;
    return chars / 4 * 3 - pad;
}

/// The octets of the body between `from` and `to`, handed to `sink` as spans in order and never all at once: its base64 text
/// is read through one window of kPemWindow characters and each window is decoded, passed on and dropped, so no allocation
/// is the size of the body. false when the body is not strict base64 (the whole of base64_decode's rules, applied across
/// windows: padding only at the very end); `sink` has then been given the windows before the fault.
template <class Sink>
[[nodiscard]] bool for_each_pem_body_run(std::string_view text, std::size_t from, std::size_t to, Sink&& sink) {
    constexpr std::size_t kPemWindow = 4096; // a multiple of four
    SecretBytes window;
    window.reserve(kPemWindow);
    bool failed = false;
    const auto drain = [&](bool final) {
        if (window.empty())
            return;
        if (!final && window.view().back() == '=') // padding only ends the body
            failed = true;
        auto decoded = base64_decode<SecretBytes>(window.view());
        if (!decoded)
            failed = true;
        else
            sink(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(decoded->data()), decoded->size()));
        window.clear();
    };
    for (std::size_t i = from; i < to && !failed; ++i) {
        const char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        if (window.size() == kPemWindow) // a full window is drained before the next character, so the last one is drained final
            drain(false);
        window.push_back(c);
    }
    if (!failed)
        drain(true);
    return !failed;
}

/// The identity of the body between `from` and `to` without holding it (see for_each_pem_body_run). nullopt when the body
/// is not strict base64 or decodes to nothing.
[[nodiscard]] inline std::optional<PemOversize> hash_pem_body(std::string_view text, std::size_t from, std::size_t to) {
    Sha256 hash;
    PemOversize out;
    const bool ok = for_each_pem_body_run(text, from, to, [&](std::span<const unsigned char> run) {
        hash.update(run.data(), run.size());
        out.octets += run.size();
    });
    if (!ok || out.octets == 0)
        return std::nullopt;
    out.id = hash.hex_digest();
    out.body_from = from;
    out.body_to = to;
    return out;
}

/// The framing of `scan_pem`, for the labels `accept` names, into `scan`: every other label is counted in `other_blocks`.
/// A block is framed in place, so a decoded body is only ever held by `scan`, whose blocks wipe their own bodies. Each
/// marker is one step of `budget` and each accepted block one admitted object; a refusal sets `scan.cut` and returns.
template <class Accept>
void scan_pem_labelled_into(PemScan& scan, std::string_view text, Accept accept, Budget& budget) {
    std::size_t at = detail::next_begin(text, 0);
    while (at != std::string_view::npos) {
        if (!budget.step()) {
            scan.cut = true;
            return;
        }
        const std::size_t after_begin = at + detail::kPemBegin.size();
        const std::size_t next = detail::next_begin(text, after_begin);
        const std::size_t limit = next == std::string_view::npos ? text.size() : next;
        // the label ends at the dashes on the BEGIN line
        const std::size_t eol = text.find_first_of("\r\n", after_begin);
        const std::size_t dashes = text.find(detail::kPemDashes, after_begin);
        const bool label_ok = dashes != std::string_view::npos && dashes < limit &&
                              (eol == std::string_view::npos || dashes < eol) && dashes - after_begin <= detail::kMaxPemLabel;
        const std::string_view label = label_ok ? text.substr(after_begin, dashes - after_begin) : std::string_view{};
        if (!label_ok || !accept(label)) {
            ++scan.other_blocks; // its body is never read
            at = next;
            continue;
        }
        const std::size_t body_start = dashes + detail::kPemDashes.size();
        const std::string end_marker = std::string(detail::kPemEnd) + std::string(label) + "-----";
        const std::size_t end = text.substr(0, limit).find(end_marker, body_start);
        // the octets the body can decode to, asked before the block is held; a block with no END holds none
        const std::uint64_t octets = end == std::string_view::npos ? 0 : detail::base64_octets(text, body_start, end);
        if (!budget.admit_object(octets)) {
            scan.cut = true;
            return;
        }
        PemBlock& block = scan.blocks.emplace_back();
        block.label = std::string(label);
        block.offset = at;
        if (end == std::string_view::npos) {
            block.length = limit - at; // malformed: no END before the next BEGIN
            at = next;
            continue;
        }
        block.length = end + end_marker.size() - at;
        if (octets > budget.limits().object) { // never held whole: only its identity is kept
            block.oversize = detail::hash_pem_body(text, body_start, end);
            at = detail::next_begin(text, end + end_marker.size());
            continue;
        }
        SecretBytes stripped; // the body's base64 text
        stripped.reserve(end - body_start);
        for (std::size_t i = body_start; i < end; ++i) {
            const char c = text[i];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
                stripped.push_back(c);
        }
        if (auto decoded = base64_decode<SecretBytes>(stripped.view()); decoded && !decoded->empty())
            block.der = std::move(*decoded);
        at = detail::next_begin(text, end + end_marker.size());
    }
}

/// The framing of `scan_pem`, for the labels `accept` names: every other label is counted in `other_blocks`.
template <class Accept>
[[nodiscard]] PemScan scan_pem_labelled(std::string_view text, Accept accept, Budget& budget) {
    PemScan scan;
    scan_pem_labelled_into(scan, text, accept, budget);
    return scan;
}

} // namespace detail

/// The certificate blocks of `text` (see the banner).
[[nodiscard]] inline PemScan scan_pem(std::string_view text, Budget& budget) {
    return detail::scan_pem_labelled(text, detail::is_certificate_label, budget);
}

/// The blocks of `text` that hold a CRL, a certification request or an attribute certificate (see the banner).
[[nodiscard]] inline PemScan scan_pem_relatives(std::string_view text, Budget& budget) {
    return detail::scan_pem_labelled(text, [](std::string_view label) { return relative_pem_kind(label).has_value(); }, budget);
}

/// The octets [offset, offset + max) of the body between `from` and `to` (an oversize block's range), in a wiping buffer: the
/// same strict base64 rules as hash_pem_body, read through the same windows, so the body is never held whole and the pieces
/// of a body hash to the id `hash_pem_body` gave it. An offset equal to the body's octets gives an empty window; nullopt
/// for an offset past them and for text that is not strict base64.
[[nodiscard]] inline std::optional<SecretOctets> decode_pem_window(std::string_view text, std::size_t from, std::size_t to,
                                                                    std::uint64_t offset, std::size_t max) {
    SecretOctets out;
    out.reserve(max);
    std::uint64_t at = 0; // the octet the next run starts at
    const bool ok = detail::for_each_pem_body_run(text, from, to, [&](std::span<const unsigned char> run) {
        const std::uint64_t end = at + run.size();
        if (end > offset && at < offset + max) {
            const std::uint64_t first = (std::max)(at, offset) - at;
            const std::uint64_t last = (std::min)(end, offset + max) - at;
            out.append(run.subspan(first, last - first));
        }
        at = end;
    });
    if (!ok || offset > at)
        return std::nullopt;
    return out;
}

} // namespace yuzu::shared::cert
