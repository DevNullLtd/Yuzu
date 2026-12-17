/**
 * cert_cvc.hpp -- the card verifiable certificate of BSI TR-03110 (part 3) as an object of the certificate
 * extractor: `decode_cvc`. Pure and portable: built on cert_der.hpp's TLV reader (its high tag numbers and
 * application class cover the 0x7F21 and 0x5Fxx tags), no libcrypto, no I/O. It does not set `rec.kind`; the
 * caller names the kind.
 *
 * LAYOUT, in this order and nothing else. 0x7F21 { 0x7F4E { 0x5F29 profile, 0x42 certification authority
 * reference, 0x7F49 public key (its first element is the key's OID), 0x5F20 holder reference, 0x7F4C holder
 * authorisation template (its first element is the role OID), 0x5F25 effective date, 0x5F24 expiry date, an
 * optional 0x65 extensions }, 0x5F37 signature }. The signature is read for its presence and never verified.
 *
 * ACCEPTANCE IS STRUCTURAL. The bytes are exactly one 0x7F21 object (no byte after it, at most
 * `kMaxObjectBytes`), every TLV reads and nests at most `der::kMaxDepth` deep, and every part above is present in
 * its place with its tag. A reference is printable ASCII, not empty and at most `kMaxPropBytes`; a date is six
 * unpacked BCD digits (one digit, 0 to 9, per byte: YYMMDD, the year in 2000 to 2099) that name a real day. A
 * refused object is a failed decode that is not a certificate, with nothing but its id filled in.
 *
 * Columns: issuer is the authority reference, subject the holder reference, key_alg the key's dotted OID (the
 * key size is not derived), not_before the start of the effective day and not_after the end of the expiry day
 * (the expiry date is the last day of validity). Fields: `cvc.profile` (the profile identifier octet) and
 * `cvc.role` (the authorisation template's OID, dotted). The access-rights octets of the template are not read.
 */
#pragma once

#include <cert_object.hpp>
#include <cert_rows.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>

namespace yuzu::shared::cert {

namespace detail::cvc {

namespace d = ::yuzu::shared::cert::der;

inline constexpr unsigned kApplication = 1; ///< the class of every TR-03110 tag

/// A reference: printable ASCII (0x20 to 0x7E), not empty, at most one property long.
[[nodiscard]] inline std::optional<std::string> reference(std::span<const unsigned char> b, const d::Tlv& t) {
    const auto c = d::content_of(b, t);
    if (c.empty() || c.size() > kMaxPropBytes ||
        !std::ranges::all_of(c, [](unsigned char x) { return x >= 0x20 && x < 0x7f; }))
        return std::nullopt;
    return std::string(c.begin(), c.end());
}

/// A date of six unpacked BCD digits (YYMMDD, one digit per byte, the year 2000 to 2099), at `end_of_day` or the
/// start of the day.
[[nodiscard]] inline std::optional<d::Time> date(std::span<const unsigned char> b, const d::Tlv& t, bool end_of_day) {
    // The six octets become the digits of a GeneralizedTime, and parse_time takes only digits and only a real
    // day: an octet over 9 is no digit. The length is checked first, so no text is built from a long value.
    if (t.content_len != 6)
        return std::nullopt;
    std::string text = "20";
    for (const unsigned char x : d::content_of(b, t))
        text += static_cast<char>('0' + x);
    text += end_of_day ? "235959Z" : "000000Z";
    return d::parse_time(d::kGenTime, {reinterpret_cast<const unsigned char*>(text.data()), text.size()});
}

/// The dotted OID that is the first element of the constructed `t`.
[[nodiscard]] inline std::optional<std::string> first_oid(std::span<const unsigned char> b, const d::Tlv& t) {
    d::Reader r = d::Reader::children(b, t);
    const auto oid = r.next();
    return oid && oid->is_universal(d::kOid) ? d::oid_to_string(d::content_of(b, *oid)) : std::nullopt;
}

/// The next part of `r` when it has this application tag and is (or is not) constructed.
[[nodiscard]] inline std::optional<d::Tlv> part(d::Reader& r, std::uint32_t tag, bool constructed) {
    auto t = r.next_if(kApplication, tag);
    return t && t->constructed == constructed ? t : std::nullopt;
}

/// Reads a card verifiable certificate into `got`; false when it is not one.
[[nodiscard]] inline bool read_cvc(std::span<const unsigned char> b, ObjectRecord& got) {
    if (b.size() > kMaxObjectBytes)
        return false;
    const auto outer = d::read(b, 0, b.size());
    if (!outer || !outer->is(kApplication, 0x21) || !outer->constructed || outer->end() != b.size() ||
        !d::check_structure(b, 0, b.size()).ok)
        return false;
    d::Reader top = d::Reader::children(b, *outer);
    const auto body = part(top, 0x4E, true);
    const auto signature = part(top, 0x37, false);
    if (!body || !signature || signature->content_len == 0 || !top.empty())
        return false;
    d::Reader br = d::Reader::children(b, *body);
    const auto profile = part(br, 0x29, false);
    const auto authority = part(br, 0x02, false);
    const auto key = part(br, 0x49, true);
    const auto holder = part(br, 0x20, false);
    const auto authorisation = part(br, 0x4C, true);
    const auto effective = part(br, 0x25, false);
    const auto expiry = part(br, 0x24, false);
    if (const auto extensions = br.next_if(kApplication, 0x05); extensions && !extensions->constructed)
        return false;
    if (!profile || !authority || !key || !holder || !authorisation || !effective || !expiry || !br.empty() ||
        profile->content_len != 1)
        return false;

    auto issuer = reference(b, *authority);
    auto subject = reference(b, *holder);
    auto key_alg = first_oid(b, *key);
    auto role = first_oid(b, *authorisation);
    const auto from = date(b, *effective, false);
    const auto to = date(b, *expiry, true);
    if (!issuer || !subject || !key_alg || !role || !from || !to)
        return false;
    got.issuer = std::move(*issuer);
    got.subject = std::move(*subject);
    got.key_alg = std::move(*key_alg);
    got.not_before = from->rfc3339;
    got.not_after = to->rfc3339;
    got.fields.push_back({"cvc.profile", FieldType::integer, std::to_string(b[profile->content_off]), profile->content()});
    got.fields.push_back({"cvc.role", FieldType::oid, std::move(*role), std::nullopt});
    return true;
}

} // namespace detail::cvc

/// Decodes one card verifiable certificate (see the banner). A refused one is a failed decode that is not a
/// certificate.
[[nodiscard]] inline ObjectRecord decode_cvc(std::span<const unsigned char> bytes) {
    ObjectRecord rec;
    rec.id = object_id(bytes);
    ObjectRecord got;
    if (!detail::cvc::read_cvc(bytes, got))
        return rec;
    got.id = std::move(rec.id);
    got.decode = DecodeStatus::ok;
    got.walked_as_certificate = true;
    return got;
}

} // namespace yuzu::shared::cert
