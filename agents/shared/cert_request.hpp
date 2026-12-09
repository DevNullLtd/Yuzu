/**
 * cert_request.hpp -- the PKCS#10 certification request (`decode_csr`, RFC 2986) and the RFC 5755 version 2
 * attribute certificate (`decode_attr_cert`) as objects of the certificate extractor. Pure and portable: built
 * on cert_der.hpp alone, no libcrypto, no I/O. Neither decoder sets `rec.kind`; the caller names the kind.
 *
 * ACCEPTANCE IS STRUCTURAL. An object is accepted (decode `ok`, `walked_as_certificate`) only when the bytes are
 * exactly one definite-length SEQUENCE (no byte after it), every TLV inside reads and nests at most
 * `der::kMaxDepth` deep, and every part the decoder names is present in its place and has its tag. Anything
 * else is refused: decode `failed`, `walked_as_certificate` false and nothing but the id filled in, so a driver
 * delivers no row of it. An input over `kMaxObjectBytes`, or a value this decoder produces over
 * `kMaxPropBytes`, is refused. The number of attributes and alternative names is bounded by the walk's record
 * budget before a record is kept. Signatures are read for their framing and never verified.
 *
 * REQUEST. subject, key algorithm and size (the SubjectPublicKeyInfo walk of cert_der.hpp), signature
 * algorithm, the subjectAltName of an extensionRequest attribute as `sans`, and the fields `csr.version`
 * (the PKCS#10 version number, 1 for the only version defined) and `csr.attributes` (the number of attributes).
 * Only the extensionRequest attribute is entered. The challengePassword attribute, and every other attribute,
 * is passed over by its tag and length: its value is never read, copied or hashed into any member of the
 * record (the object's id is the hash of the whole object, as for every kind).
 *
 * ATTRIBUTE CERTIFICATE. Version 2 only, with the issuer in the v2Form `issuerName` (the first name there). The
 * validity period is two GeneralizedTimes. Fields: `ac.serial` (hex), `ac.holder` (one per form present: the
 * baseCertificateID's issuer name, then `;serial=` and the serial in hex; the first name of the entityName) and
 * `ac.attributes` (the number of attributes). The attributes' values are never read.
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
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::cert {

namespace detail::request {

namespace d = ::yuzu::shared::cert::der;

inline constexpr std::string_view kOidExtensionRequest = "1.2.840.113549.1.9.14";

/// The one SEQUENCE that is all of `b`, with a readable structure to the depth cap; nullopt otherwise.
[[nodiscard]] inline std::optional<d::Tlv> frame(std::span<const unsigned char> b) {
    if (b.size() > kMaxObjectBytes)
        return std::nullopt;
    const auto t = d::read(b, 0, b.size());
    if (!t || !t->is_universal(d::kSequence) || !t->constructed || t->end() != b.size())
        return std::nullopt;
    if (!d::check_structure(b, 0, b.size()).ok)
        return std::nullopt;
    return t;
}

/// The signed body of an object that is SEQUENCE { body SEQUENCE, signatureAlgorithm, signature BIT STRING }.
struct SignedParts {
    d::Tlv body;
    AlgId sig_alg;
};

[[nodiscard]] inline bool is_sequence(const std::optional<d::Tlv>& t) {
    return t && t->is_universal(d::kSequence) && t->constructed;
}

[[nodiscard]] inline std::optional<SignedParts> signed_parts(std::span<const unsigned char> b) {
    const auto top = frame(b);
    if (!top)
        return std::nullopt;
    d::Reader r = d::Reader::children(b, *top);
    const auto body = r.next();
    const auto alg = r.next();
    const auto sig = r.next();
    if (!is_sequence(body) || !sig || !r.empty() || !bit_string_bits(b, *sig))
        return std::nullopt;
    auto a = alg ? read_algid(b, *alg) : std::nullopt; // a signature after it implies the algorithm: an empty one fails here
    if (!a)
        return std::nullopt;
    return SignedParts{*body, std::move(*a)};
}

/// The first name of a GeneralNames (its children), every name having to read; nullopt for no name or a
/// name that does not read.
[[nodiscard]] inline std::optional<std::string> first_general_name(std::span<const unsigned char> b, const d::Tlv& names) {
    d::Reader r = d::Reader::children(b, names);
    std::optional<std::string> first;
    while (!r.empty()) {
        const auto t = r.next();
        auto g = t ? general_name(b, *t) : std::nullopt;
        if (!g)
            return std::nullopt;
        if (!first)
            first = std::move(g->value);
    }
    return first;
}

/// One Attribute (SEQUENCE { OID, SET }): its OID. The values are checked for their tag and never entered.
[[nodiscard]] inline std::optional<std::pair<std::string, d::Tlv>> attribute(std::span<const unsigned char> b,
                                                                             const d::Tlv& attr) {
    if (!attr.is_universal(d::kSequence) || !attr.constructed)
        return std::nullopt;
    d::Reader r = d::Reader::children(b, attr);
    const auto oid = r.next();
    const auto values = r.next(); // a values part implies the type before it
    if (!values || !oid->is_universal(d::kOid) || !values->is_universal(d::kSet) || !values->constructed || !r.empty())
        return std::nullopt;
    auto o = d::oid_to_string(d::content_of(b, *oid));
    if (!o)
        return std::nullopt;
    return std::pair{std::move(*o), *values};
}

/// The extensions of one extensionRequest value (SET OF Extensions): each must be SEQUENCE { OID, [BOOLEAN],
/// OCTET STRING }; a subjectAltName is read into `bd.sans`.
[[nodiscard]] inline bool extension_request(Builder& bd, const d::Tlv& values) {
    d::Reader vr = d::Reader::children(bd.b, values);
    while (!vr.empty()) {
        const auto exts = vr.next();
        if (!exts || !exts->is_universal(d::kSequence) || !exts->constructed)
            return false;
        d::Reader er = d::Reader::children(bd.b, *exts);
        while (!er.empty()) {
            const auto ext = er.next();
            if (!ext || !ext->is_universal(d::kSequence) || !ext->constructed)
                return false;
            d::Reader ir = d::Reader::children(bd.b, *ext);
            const auto id = ir.next();
            const auto oid = id && id->is_universal(d::kOid) ? d::oid_to_string(d::content_of(bd.b, *id)) : std::nullopt;
            if (!oid)
                return false;
            if (const auto critical = ir.next_if(d::kUniversal, d::kBoolean); critical && critical->content_len != 1)
                return false;
            const auto value = ir.next();
            if (!value || !value->is_universal(d::kOctetString) || value->constructed || !ir.empty())
                return false;
            if (*oid == kExtSan) {
                const auto names = whole_tlv(bd.b, value->content_off, value->end());
                if (!names || !names->is_universal(d::kSequence) || !names->constructed ||
                    !general_names(bd, *names, "subject", ""))
                    return false;
            }
        }
    }
    return true;
}

/// A SubjectPublicKeyInfo that reads: an algorithm identifier and a bit string, and nothing else.
[[nodiscard]] inline bool spki_reads(std::span<const unsigned char> b, const d::Tlv& spki) {
    if (!spki.is_universal(d::kSequence) || !spki.constructed)
        return false;
    d::Reader r = d::Reader::children(b, spki);
    const auto alg = r.next();
    const auto bits = r.next();
    return bits && r.empty() && read_algid(b, *alg) && bit_string_bits(b, *bits); // a bit string implies the algorithm
}

/// No text value of the record over what one property may carry.
[[nodiscard]] inline bool values_bounded(const ObjectRecord& rec) {
    const auto fits = [](const std::string& s) { return s.size() <= kMaxPropBytes; };
    return fits(rec.subject) && fits(rec.issuer) &&
           std::ranges::all_of(rec.sans, [&](const San& s) { return fits(s.value); }) &&
           std::ranges::all_of(rec.fields, [&](const Field& f) { return fits(f.value); });
}

/// Reads a certification request into `got`; false when it is not one.
[[nodiscard]] inline bool read_csr(std::span<const unsigned char> b, ObjectRecord& got) {
    const auto parts = signed_parts(b);
    if (!parts)
        return false;
    Builder bd{b, &got.fields, &got.sans};
    d::Reader cr = d::Reader::children(b, parts->body);
    const auto version = cr.next();
    const auto subject = cr.next();
    const auto spki = cr.next();
    const auto attributes = cr.next();
    if (!cr.empty())
        return false;
    if (!version || !version->is_universal(d::kInteger) || d::small_int(d::content_of(b, *version)) != 0) // v1 only
        return false;
    bd.add_content("csr.version", FieldType::integer, "1", *version);
    if (!subject || !d::walk_name(b, *subject, "subject", &got.names, got.subject, &bd.budget) || !spki ||
        !spki_reads(b, *spki))
        return false;
    // the key's algorithm and size come from the walk of the SubjectPublicKeyInfo; its own fields are not kept
    CertWalk key;
    std::vector<Field> scratch;
    Builder key_bd{b, &scratch};
    walk_spki(key_bd, key, *spki);
    got.key_alg = key.key_alg_name;
    got.key_bits = key.key_bits;
    got.sig_alg = d::oid_name(parts->sig_alg.oid);

    if (!attributes || !attributes->is(d::kContext, 0) || !attributes->constructed)
        return false;
    std::size_t count = 0;
    d::Reader ar = d::Reader::children(b, *attributes);
    while (!ar.empty()) {
        const auto attr = ar.next();
        const auto parsed = attr ? attribute(b, *attr) : std::nullopt;
        if (!parsed || !bd.budget.take())
            return false;
        ++count;
        // only the extensionRequest is entered; a challengePassword (or any other attribute) is never read
        if (parsed->first == kOidExtensionRequest && !extension_request(bd, parsed->second))
            return false;
    }
    bd.add("csr.attributes", FieldType::integer, std::to_string(count));
    return !bd.budget.capped;
}

/// Reads a version 2 attribute certificate into `got`; false when it is not one.
[[nodiscard]] inline bool read_attr_cert(std::span<const unsigned char> b, ObjectRecord& got) {
    const auto parts = signed_parts(b);
    if (!parts)
        return false;
    Builder bd{b, &got.fields, &got.sans};
    d::Reader ir = d::Reader::children(b, parts->body);
    const auto version = ir.next();
    const auto holder = ir.next();
    const auto issuer = ir.next();
    const auto signature = ir.next();
    const auto serial = ir.next();
    const auto validity = ir.next();
    const auto attributes = ir.next();
    if (!version || !version->is_universal(d::kInteger) || d::small_int(d::content_of(b, *version)) != 1) // v2
        return false;
    if (!signature || !read_algid(b, *signature) || !serial || !serial->is_universal(d::kInteger))
        return false;
    got.sig_alg = d::oid_name(parts->sig_alg.oid);
    bd.add_content("ac.serial", FieldType::text, d::canonical_hex(d::content_of(b, *serial)), *serial);

    // the issuer: the v2Form's issuerName, a GeneralNames that is its first part (the issuer is present: the
    // parts are read in order, and the signature after it was)
    if (!issuer->is(d::kContext, 0) || !issuer->constructed)
        return false;
    d::Reader vr = d::Reader::children(b, *issuer);
    const auto issuer_names = vr.next();
    const auto issuer_name = is_sequence(issuer_names) ? first_general_name(b, *issuer_names) : std::nullopt;
    if (!issuer_name)
        return false;
    got.issuer = *issuer_name;

    // the holder: baseCertificateID [0], entityName [1], objectDigestInfo [2], in that order and each once
    if (!is_sequence(holder))
        return false;
    std::int64_t last_form = -1;
    d::Reader hr = d::Reader::children(b, *holder);
    while (!hr.empty()) {
        const auto form = hr.next();
        if (!form || form->cls != d::kContext || !form->constructed || form->tag > 2 ||
            static_cast<std::int64_t>(form->tag) <= last_form)
            return false;
        last_form = form->tag;
        if (form->tag == 0) { // IssuerSerial { issuer GeneralNames, serial INTEGER, issuerUID BIT STRING OPTIONAL }
            d::Reader sr = d::Reader::children(b, *form);
            const auto names = sr.next();
            const auto base_serial = sr.next();
            if (const auto uid = sr.next_if(d::kUniversal, d::kBitString); uid && !bit_string_bits(b, *uid))
                return false;
            const auto base_issuer = is_sequence(names) ? first_general_name(b, *names) : std::nullopt;
            if (!base_issuer || !base_serial || !base_serial->is_universal(d::kInteger) || !sr.empty())
                return false;
            bd.add("ac.holder", FieldType::text,
                   *base_issuer + ";serial=" + d::canonical_hex(d::content_of(b, *base_serial)));
        } else if (form->tag == 1) { // entityName: the form's own children are the GeneralNames
            const auto name = first_general_name(b, *form);
            if (!name)
                return false;
            bd.add("ac.holder", FieldType::text, *name);
        }
    }

    // attrCertValidityPeriod: two GeneralizedTimes
    if (!is_sequence(validity))
        return false;
    d::Reader tr = d::Reader::children(b, *validity);
    const auto not_before = tr.next();
    const auto not_after = tr.next(); // a second time implies the first
    if (!not_after || !tr.empty() || !not_before->is_universal(d::kGenTime) || !not_after->is_universal(d::kGenTime))
        return false;
    const auto from = d::parse_time(d::kGenTime, d::content_of(b, *not_before));
    const auto to = d::parse_time(d::kGenTime, d::content_of(b, *not_after));
    if (!from || !to)
        return false;
    got.not_before = from->rfc3339;
    got.not_after = to->rfc3339;

    if (!is_sequence(attributes))
        return false;
    std::size_t count = 0;
    d::Reader ar = d::Reader::children(b, *attributes);
    while (!ar.empty()) {
        const auto attr = ar.next();
        if (!attr || !attribute(b, *attr) || !bd.budget.take())
            return false;
        ++count;
    }
    bd.add("ac.attributes", FieldType::integer, std::to_string(count));

    // issuerUniqueID and extensions, both optional, and nothing after them
    if (const auto uid = ir.next_if(d::kUniversal, d::kBitString); uid && !bit_string_bits(b, *uid))
        return false;
    ir.next_if(d::kUniversal, d::kSequence);
    return ir.empty() && !bd.budget.capped;
}

/// The decode of one object by `read`: the object when it reads and its values are bounded, else only its id.
template <class Read>
[[nodiscard]] ObjectRecord decode_with(std::span<const unsigned char> b, Read read) {
    ObjectRecord rec;
    rec.id = object_id(b);
    ObjectRecord got;
    if (!read(b, got) || !values_bounded(got))
        return rec;
    got.id = std::move(rec.id);
    got.decode = DecodeStatus::ok;
    got.walked_as_certificate = true;
    return got;
}

} // namespace detail::request

/// Decodes one PKCS#10 certification request (see the banner). A refused one is a failed decode that is not a
/// certificate.
[[nodiscard]] inline ObjectRecord decode_csr(std::span<const unsigned char> bytes) {
    return detail::request::decode_with(bytes, detail::request::read_csr);
}

/// Decodes one RFC 5755 version 2 attribute certificate (see the banner). A refused one is a failed decode
/// that is not a certificate.
[[nodiscard]] inline ObjectRecord decode_attr_cert(std::span<const unsigned char> bytes) {
    return detail::request::decode_with(bytes, detail::request::read_attr_cert);
}

} // namespace yuzu::shared::cert
