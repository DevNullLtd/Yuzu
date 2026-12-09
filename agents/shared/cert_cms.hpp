/**
 * cert_cms.hpp -- the walk from a CMS ContentInfo (RFC 5652) to the content its SignedData encapsulates: the
 * dotted eContentType and the bytes of the eContent. Pure and portable: no I/O, no library, no exception. Built
 * on the DER reader of cert_der.hpp.
 *
 * The walk is structural only. A signature is never read or verified, and the certificates and revocation lists a
 * SignedData carries are not walked here. The returned content is a span into the caller's bytes; nothing is
 * copied.
 */
#pragma once

#include <cert_der.hpp>

#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace yuzu::shared::cert::cms {

/// What a SignedData encapsulates. `econtent` is the content bytes, pointing into the input: an OCTET STRING's
/// contents, or, for the trust-list form (eContent is a SEQUENCE and no OCTET STRING), that SEQUENCE's whole
/// encoding. A detached SignedData (no eContent) has an empty `econtent`.
struct SignedData {
    std::string econtent_type;
    std::span<const unsigned char> econtent;
};

/// Reads `der`, which must be exactly one ContentInfo whose contentType is signedData (1.2.840.113549.1.7.2),
/// down to the encapsulated content. nullopt for any structural fault in what the walk reads: a wrong tag or a
/// wrong content type, an indefinite or overrunning length, nesting past der::kMaxDepth, a member out of its place,
/// an eContent that is neither an OCTET STRING nor a SEQUENCE, or a byte after the ContentInfo. The walk reads the
/// whole token: the carried certificates, the signer infos and a SEQUENCE-form eContent included. The bytes of an
/// OCTET STRING eContent are returned and not inspected; a fault inside them is for the consumer to find.
[[nodiscard]] inline std::optional<SignedData> read_signed_data(std::span<const unsigned char> der) {
    namespace d = ::yuzu::shared::cert::der;
    // every TLV reads, to the depth cap, before any member is trusted
    if (!d::check_structure(der, 0, der.size()).ok)
        return std::nullopt;

    const auto info = d::read(der, 0, der.size());
    if (!info || info->end() != der.size() || !info->is_universal(d::kSequence) || !info->constructed)
        return std::nullopt;
    d::Reader ci = d::Reader::children(der, *info);
    const auto type = ci.next();
    const auto wrap = ci.next();
    if (!type || !wrap || !ci.empty() || !type->is_universal(d::kOid) || !wrap->is(d::kContext, 0) ||
        !wrap->constructed)
        return std::nullopt;
    const auto type_text = d::oid_to_string(d::content_of(der, *type));
    if (!type_text || *type_text != "1.2.840.113549.1.7.2")
        return std::nullopt;

    // [0] EXPLICIT holds exactly one SignedData SEQUENCE
    d::Reader wr = d::Reader::children(der, *wrap);
    const auto sd = wr.next();
    if (!sd || !wr.empty() || !sd->is_universal(d::kSequence) || !sd->constructed)
        return std::nullopt;

    // SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
    d::Reader r = d::Reader::children(der, *sd);
    const auto version = r.next();
    const auto digests = r.next();
    const auto encap = r.next();
    if (!version || !digests || !encap || !version->is_universal(d::kInteger) ||
        !digests->is_universal(d::kSet) || !digests->constructed || !encap->is_universal(d::kSequence) ||
        !encap->constructed)
        return std::nullopt;
    (void)r.next_if(d::kContext, 0);
    (void)r.next_if(d::kContext, 1);
    const auto signers = r.next();
    if (!signers || !r.empty() || !signers->is_universal(d::kSet) || !signers->constructed)
        return std::nullopt;

    // EncapsulatedContentInfo: eContentType, [0] EXPLICIT eContent?
    d::Reader er = d::Reader::children(der, *encap);
    const auto etype = er.next();
    if (!etype || !etype->is_universal(d::kOid))
        return std::nullopt;
    SignedData out;
    auto etext = d::oid_to_string(d::content_of(der, *etype));
    if (!etext)
        return std::nullopt;
    out.econtent_type = std::move(*etext);
    if (er.empty())
        return out;
    const auto ewrap = er.next();
    if (!ewrap || !er.empty() || !ewrap->is(d::kContext, 0) || !ewrap->constructed)
        return std::nullopt;
    d::Reader cr = d::Reader::children(der, *ewrap);
    const auto content = cr.next();
    if (!content || !cr.empty())
        return std::nullopt;
    if (content->is_universal(d::kOctetString) && !content->constructed)
        out.econtent = d::content_of(der, *content);
    else if (content->is_universal(d::kSequence) && content->constructed)
        out.econtent = der.subspan(content->off, content->end() - content->off);
    else
        return std::nullopt;
    return out;
}

} // namespace yuzu::shared::cert::cms
