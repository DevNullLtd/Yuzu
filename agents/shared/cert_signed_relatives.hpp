/**
 * cert_signed_relatives.hpp -- two certificate relatives that arrive inside a CMS SignedData: the Microsoft
 * certificate trust list (`decode_ctl`, content type 1.3.6.1.4.1.311.10.1) and the RFC 3161 timestamp token
 * (`decode_timestamp_token`, content type 1.2.840.113549.1.9.16.1.4, a TSTInfo). Pure and portable: no I/O, no
 * library, no exception; the SignedData walk is agents/shared/cert_cms.hpp and the DER reader cert_der.hpp.
 *
 * Both take the whole ContentInfo, so the object id is the SHA-256 of the whole token, and both accept only their
 * own content type: a token of the other type, however well formed its content, is a failed decode. A signature is
 * read and never verified; the certificates a SignedData carries are not walked here. Both read the SignedData under
 * the caller's `Budget` (cert_budget.hpp) and never build one: a refusal of the budget (the action's stop included) is
 * a failed decode, and the budget says why.
 *
 * TOTALITY AND BOUNDS. A decode refuses (a failed decode that is not a certificate, as `decode_ssh` does) input over
 * kMaxObjectBytes, any byte after a structure, and a value that would not fit kMaxPropBytes; it never emits a cut
 * value. What it checks: every TLV of the token and of its content reads inside its container, to the nesting cap
 * of der::kMaxDepth; the members it emits are checked for type and value; the members it skips (listIdentifier,
 * accuracy, ordering, nonce, extensions, the members of a trusted subject, the signer infos) are checked for tag and
 * place only. A trust list's entries are counted and never listed or stored, so its cost does not grow with the
 * entry count. `rec.kind` is left for the caller to set.
 */
#pragma once

#include <cert_cms.hpp>
#include <cert_object.hpp>
#include <cert_rows.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::shared::cert {

namespace detail {

namespace sr_d = ::yuzu::shared::cert::der;

inline constexpr std::string_view kSrOidCtl = "1.3.6.1.4.1.311.10.1";
inline constexpr std::string_view kSrOidTstInfo = "1.2.840.113549.1.9.16.1.4";

/// The offset of `inner` (a span into `outer`) from the start of `outer`.
[[nodiscard]] inline std::size_t sr_offset(std::span<const unsigned char> outer, std::span<const unsigned char> inner) noexcept {
    return static_cast<std::size_t>(inner.data() - outer.data());
}

/// An optional element of the tag named, read only when it is next; a constructed-ness that does not match the
/// type's form is a fault, reported as `bad`.
[[nodiscard]] inline std::optional<sr_d::Tlv> sr_next_if(sr_d::Reader& r, unsigned cls, std::uint32_t tag, bool constructed,
                                                         bool& bad) {
    const auto t = r.next_if(cls, tag);
    if (t && t->constructed != constructed)
        bad = true;
    return t;
}

/// A time of a trust list (UTCTime or GeneralizedTime) or of a timestamp (GeneralizedTime). A GeneralizedTime
/// may carry fractional seconds (RFC 3161 allows them); they are dropped, as the model has whole seconds.
[[nodiscard]] inline std::optional<sr_d::Time> sr_time(const sr_d::Tlv& t, std::span<const unsigned char> b) {
    if (t.cls != sr_d::kUniversal || t.constructed || (t.tag != sr_d::kUtcTime && t.tag != sr_d::kGenTime))
        return std::nullopt;
    auto c = sr_d::content_of(b, t);
    if (t.tag == sr_d::kUtcTime || c.size() > 64)
        return sr_d::parse_time(t.tag, c);
    std::string s(c.begin(), c.end());
    if (s.size() > 16 && s[14] == '.' && s.back() == 'Z') {
        for (std::size_t i = 15; i + 1 < s.size(); ++i)
            if (s[i] < '0' || s[i] > '9')
                return std::nullopt;
        s.erase(14, s.size() - 15);
    }
    return sr_d::parse_time(t.tag, {reinterpret_cast<const unsigned char*>(s.data()), s.size()});
}

/// The INTEGER's value as upper-case hex, refused when it would not fit kMaxPropBytes.
[[nodiscard]] inline std::optional<std::string> sr_integer_hex(std::span<const unsigned char> content) {
    if (content.empty() || content.size() > kMaxPropBytes / 2)
        return std::nullopt;
    return sr_d::canonical_hex(content);
}

/// The SignedData of `der` when it is a well-sized token of content type `type` whose content is exactly one
/// constructed SEQUENCE: that SEQUENCE's TLV. The reader judges the type before the certificate set, so a SignedData
/// of another type charges no certificate to `budget`.
struct SrContent {
    std::span<const unsigned char> bytes; ///< the encapsulated content
    sr_d::Tlv root;                       ///< its SEQUENCE, offsets into `bytes`
};

[[nodiscard]] inline std::optional<SrContent> sr_content(std::span<const unsigned char> der, std::string_view type,
                                                         Budget& budget) {
    if (der.size() > kMaxObjectBytes)
        return std::nullopt;
    const auto sd = cms::read_signed_data(der, budget, type);
    if (!sd)
        return std::nullopt;
    const auto root = sr_d::read(sd->econtent, 0, sd->econtent.size());
    // the walk does not look inside an OCTET STRING eContent, so the content's own structure is passed here
    if (!root || root->end() != sd->econtent.size() || !root->is_universal(sr_d::kSequence) || !root->constructed ||
        !sr_d::check_structure(sd->econtent, 0, sd->econtent.size()).ok)
        return std::nullopt;
    return SrContent{sd->econtent, *root};
}

[[nodiscard]] inline std::optional<ObjectRecord> sr_ctl(ObjectRecord rec, std::span<const unsigned char> der, Budget& budget) {
    namespace d = sr_d;
    const auto c = sr_content(der, kSrOidCtl, budget);
    if (!c)
        return std::nullopt;
    const std::size_t base = sr_offset(der, c->bytes);
    d::Reader r = d::Reader::children(c->bytes, c->root);
    bool bad = false;

    (void)sr_next_if(r, d::kUniversal, d::kInteger, false, bad); // version (DEFAULT v1)
    const auto usage = sr_next_if(r, d::kUniversal, d::kSequence, true, bad);
    if (!usage || bad)
        return std::nullopt;
    std::string joined;
    d::Reader ur = d::Reader::children(c->bytes, *usage);
    while (!ur.empty()) {
        const auto o = ur.next();
        const auto text = o && o->is_universal(d::kOid) ? d::oid_to_string(d::content_of(c->bytes, *o)) : std::nullopt;
        if (!text || joined.size() + text->size() + 1 > kMaxPropBytes)
            return std::nullopt;
        if (!joined.empty())
            joined += ',';
        joined += *text;
    }
    if (!joined.empty())
        rec.fields.push_back(Field{"ctl.usage", FieldType::text, std::move(joined), std::nullopt});

    (void)sr_next_if(r, d::kUniversal, d::kOctetString, false, bad); // listIdentifier, not emitted
    if (const auto seq = sr_next_if(r, d::kUniversal, d::kInteger, false, bad)) {
        auto hex = sr_integer_hex(d::content_of(c->bytes, *seq));
        if (!hex)
            return std::nullopt;
        rec.fields.push_back(Field{"ctl.sequence", FieldType::text, std::move(*hex),
                                   Span{base + seq->content_off, seq->content_len}});
    }

    const auto this_update = r.next();
    const auto this_time = this_update ? sr_time(*this_update, c->bytes) : std::nullopt;
    if (!this_time || bad)
        return std::nullopt;
    rec.not_before = this_time->rfc3339;
    auto next = r.next();
    if (next && next->cls == d::kUniversal && (next->tag == d::kUtcTime || next->tag == d::kGenTime)) {
        const auto next_time = sr_time(*next, c->bytes);
        if (!next_time)
            return std::nullopt;
        rec.not_after = next_time->rfc3339;
        next = r.next();
    }
    if (!next || !detail::read_algid(c->bytes, *next)) // subjectAlgorithm
        return std::nullopt;

    // trustedSubjects: counted, never listed
    std::size_t entries = 0;
    auto tail = r.next_if(d::kUniversal, d::kSequence);
    if (tail) {
        if (!tail->constructed)
            return std::nullopt;
        d::Reader er = d::Reader::children(c->bytes, *tail);
        while (!er.empty()) {
            const auto e = er.next();
            if (!e || !e->is_universal(d::kSequence) || !e->constructed)
                return std::nullopt;
            ++entries;
        }
    }
    rec.fields.push_back(Field{"ctl.entries", FieldType::integer, std::to_string(entries), std::nullopt});

    (void)sr_next_if(r, d::kContext, 0, true, bad); // ctlExtensions, not emitted
    if (bad || !r.empty() || r.failed())
        return std::nullopt;
    rec.decode = DecodeStatus::ok;
    rec.walked_as_certificate = true;
    return rec;
}

[[nodiscard]] inline std::optional<ObjectRecord> sr_timestamp(ObjectRecord rec, std::span<const unsigned char> der,
                                                              Budget& budget) {
    namespace d = sr_d;
    const auto c = sr_content(der, kSrOidTstInfo, budget);
    if (!c)
        return std::nullopt;
    const std::size_t base = sr_offset(der, c->bytes);
    d::Reader r = d::Reader::children(c->bytes, c->root);

    const auto version = r.next();
    const auto policy = r.next();
    const auto imprint = r.next();
    const auto serial = r.next();
    const auto gen = r.next();
    if (!version || !policy || !imprint || !serial || !gen || !version->is_universal(d::kInteger) ||
        d::small_int(d::content_of(c->bytes, *version)) != 1 || !policy->is_universal(d::kOid) ||
        !imprint->is_universal(d::kSequence) || !imprint->constructed || !serial->is_universal(d::kInteger) ||
        gen->cls != d::kUniversal || gen->tag != d::kGenTime)
        return std::nullopt;

    const auto policy_text = d::oid_to_string(d::content_of(c->bytes, *policy));
    auto serial_hex = sr_integer_hex(d::content_of(c->bytes, *serial));
    const auto time = sr_time(*gen, c->bytes);
    if (!policy_text || !serial_hex || !time)
        return std::nullopt;

    // MessageImprint: hashAlgorithm, hashedMessage; nothing after
    d::Reader ir = d::Reader::children(c->bytes, *imprint);
    const auto alg_tlv = ir.next();
    const auto hashed = ir.next();
    const auto alg = alg_tlv ? detail::read_algid(c->bytes, *alg_tlv) : std::nullopt;
    if (!alg || !hashed || !ir.empty() || !hashed->is_universal(d::kOctetString) || hashed->constructed)
        return std::nullopt;

    // accuracy, ordering and nonce are not emitted; tsa [0] EXPLICIT GeneralName; extensions [1]
    bool bad = false;
    (void)sr_next_if(r, d::kUniversal, d::kSequence, true, bad);
    (void)sr_next_if(r, d::kUniversal, d::kBoolean, false, bad);
    (void)sr_next_if(r, d::kUniversal, d::kInteger, false, bad);
    const auto tsa = sr_next_if(r, d::kContext, 0, true, bad);
    (void)sr_next_if(r, d::kContext, 1, true, bad);
    if (bad || !r.empty() || r.failed())
        return std::nullopt;

    rec.fields.push_back(Field{"tst.policy", FieldType::oid, *policy_text, Span{base + policy->content_off, policy->content_len}});
    rec.fields.push_back(Field{"tst.serial", FieldType::text, std::move(*serial_hex),
                               Span{base + serial->content_off, serial->content_len}});
    rec.fields.push_back(Field{"tst.hash_alg", FieldType::text, d::oid_name(alg->oid),
                               Span{base + alg->oid_tlv.content_off, alg->oid_tlv.content_len}});
    if (tsa) {
        d::Reader tr = d::Reader::children(c->bytes, *tsa);
        const auto name = tr.next();
        if (!name || name->content_len > kMaxPropBytes / 4) // the name's text is built from its bytes: bound it first
            return std::nullopt;
        const auto gn = detail::general_name(c->bytes, *name);
        if (!gn || !tr.empty() || gn->value.size() > kMaxPropBytes)
            return std::nullopt;
        rec.fields.push_back(Field{"tst.tsa", FieldType::text, std::move(gn->value), Span{base + gn->span.off, gn->span.len}});
    }
    rec.not_before = time->rfc3339;
    rec.decode = DecodeStatus::ok;
    rec.walked_as_certificate = true;
    return rec;
}

} // namespace detail

/// Decodes a Microsoft certificate trust list inside a SignedData (content type 1.3.6.1.4.1.311.10.1). Fields:
/// `ctl.usage` (the subject usage OIDs, comma-joined), `ctl.sequence` (the sequence number, hex), `ctl.entries`
/// (the number of trusted subjects); not_before is thisUpdate and not_after nextUpdate. A token the decoder refuses is a failed
/// decode that is not a certificate.
[[nodiscard]] inline ObjectRecord decode_ctl(std::span<const unsigned char> der, Budget& budget) {
    ObjectRecord rec;
    rec.id = object_id(der);
    return detail::sr_ctl(rec, der, budget).value_or(rec);
}

/// Decodes an RFC 3161 timestamp token (content type 1.2.840.113549.1.9.16.1.4, a TSTInfo). Fields: `tst.policy`,
/// `tst.serial` (hex), `tst.hash_alg` (the message imprint's algorithm), `tst.tsa` (the TSA's name when the token
/// names one); not_before is genTime. A token the decoder refuses is a failed decode that is not a certificate.
[[nodiscard]] inline ObjectRecord decode_timestamp_token(std::span<const unsigned char> der, Budget& budget) {
    ObjectRecord rec;
    rec.id = object_id(der);
    return detail::sr_timestamp(rec, der, budget).value_or(rec);
}

} // namespace yuzu::shared::cert
