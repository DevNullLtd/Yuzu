/**
 * cert_cms.hpp -- the pure, bounds-checked walk of a CMS SignedData (RFC 5652; the PKCS #7 form a signed
 * Windows binary, a catalogue file or a Mach-O code signature carries). Built on cert_der.hpp alone: no
 * library, no I/O. Every returned span points into the input bytes. A signature is read and never verified,
 * and no digest is computed.
 *
 * `read_signed_data` walks ContentInfo to SignedData and returns the encapsulated content, the carried
 * certificates and the signer identities; a caller that wants one encapsulated content type names it, and a SignedData
 * of another type is refused before its certificate set, so nothing of it is admitted. `signer_roles` names what each carried certificate is for: the
 * certificate that signed (matched to a SignerInfo by issuer and serial, or by the value of its subject key
 * identifier extension), the certificates that chain it, and the certificates of a timestamp (an RFC 3161 token,
 * or the signer of a countersignature), found through each signer's unsigned attributes and through a nested
 * signature. A nested SignedData is walked the same way, to a fixed depth.
 *
 * LENGTH FORMS. The framing is read in both forms: a definite length (der::read) and an indefinite length (the
 * length octet 0x80) on a constructed value, closed by end-of-contents octets, to nesting depth `der::kMaxDepth`,
 * every child bounded by the bytes of its parent. An indefinite length on a primitive value, a missing
 * end-of-contents, a nest past the depth and a segmented (constructed) OCTET STRING eContent read as nullopt. A
 * certificate is returned as the exact bytes of its own definite-length SEQUENCE.
 *
 * THE BUDGET. Every nested read (one TLV) is one step of the caller's `Budget` (cert_budget.hpp), every certificate
 * taken is one admitted object, so the limits hold over the whole container however many SignedData values are nested in
 * it, and the action's stop ends a long decode between two reads. A stop of the budget reads as nullopt from
 * `read_signed_data` and as Stop::budget from `signer_roles`, which keeps what it had found; the budget's own
 * `stopped()` says which limit it was. No reader here builds a budget.
 *
 * TOTALITY. Nothing escapes: a throw (an allocation failure, in practice) reads as nullopt from
 * `read_signed_data` and as no roles with Stop::failed from `signer_roles`, and is recorded on the budget as memory. Nothing reads outside its span. Every
 * element a SignedData holds is checked to `der::kMaxDepth` (detail::structure_ok) before it is used, so a
 * truncated element, a missing end-of-contents or a deeper nest is refused. A signer's unsigned attributes are
 * checked attribute by attribute: each is an OID and a SET, and one that carries more signature material is
 * checked as the structure it must be (an RFC 3161 token or a nested signature as a SignedData of its own, so the
 * depth counts from each nested ContentInfo; a countersignature as a SignerInfo), down to the depth `signer_roles`
 * walks. Past that depth nothing is read, so a value there is checked for its framing only. Counts are bounded
 * before use: a SignedData with more certificates than the budget admits or more than `detail::kMaxSignerInfos`
 * signer infos reads as nullopt.
 *
 * COMPLETENESS. `signer_roles` is not all-or-nothing: a part of the signature that does not read, a bound and the
 * depth limit end that part of the walk, the certificates found are returned, and `Roles::stop` says why. It is
 * Stop::none only when the walk saw everything.
 */
#pragma once

#include <cert_budget.hpp>
#include <cert_der.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::shared::cert::cms {

/// One SignerInfo, by what identifies its certificate and what it carries unsigned. A signer named by issuer and
/// serial has an empty `subject_key_id`; one named by subject key identifier has empty `issuer` and `serial`.
struct SignerInfo {
    std::span<const unsigned char> issuer;        ///< the issuer Name of issuerAndSerialNumber, header included
    std::span<const unsigned char> serial;        ///< the serialNumber INTEGER's content octets
    std::span<const unsigned char> subject_key_id; ///< the content octets of the [0] subjectKeyIdentifier
    std::span<const unsigned char> unsigned_attrs; ///< the content of [1] unsignedAttrs: the Attribute elements, or empty
};

struct SignedData {
    std::string econtent_type;                 ///< eContentType as dotted decimal
    std::span<const unsigned char> econtent;   ///< an OCTET STRING's contents, a SEQUENCE's whole encoding, else empty
    std::vector<std::span<const unsigned char>> certificates; ///< each X.509 Certificate, header included
    std::vector<SignerInfo> signer_infos;
};

/// Where a `signer_roles` walk stopped short of the whole signature. `none`: it saw everything. `depth`: a nested
/// value sat below depth `detail::kMaxNestedDepth` and was not read. `count`: more than `detail::kMaxSignerInfos` signer
/// infos (or countersignatures or nested values of one level). `budget`: the read budget refused a step or a
/// certificate (the cap on certificates, the nested reads, the octets, the action's stop or an allocation failure; the
/// budget names which). `malformed`: the outer value, a signer info or an attribute or an attribute value of a type the walk
/// follows did not parse, or a certificate set entry that does not read or is not a definite-length SEQUENCE was
/// skipped. `failed`: the walk threw (an allocation failure): it is no bound and no fault of the signature, and what it
/// had found is not returned.
enum class Stop { none, depth, count, malformed, failed, budget };

namespace detail {

namespace d = ::yuzu::shared::cert::der;
using Bytes = std::span<const unsigned char>;

inline constexpr std::string_view kOidSignedData = "1.2.840.113549.1.7.2";
inline constexpr std::string_view kOidRfc3161Token = "1.3.6.1.4.1.311.3.3.1";     // szOID_RFC3161_counterSign
inline constexpr std::string_view kOidTimestampToken = "1.2.840.113549.1.9.16.2.14"; // id-aa-timeStampToken
inline constexpr std::string_view kOidCounterSignature = "1.2.840.113549.1.9.6";  // id-countersignature
inline constexpr std::string_view kOidNestedSignature = "1.3.6.1.4.1.311.2.4.1";  // szOID_NESTED_SIGNATURE

/// SignerInfos in one SignedData, and countersignatures or nested structures taken from one level.
inline constexpr std::size_t kMaxSignerInfos = 64;
/// Nested SignedData `signer_roles` descends into: the top level is depth 0, a structure inside it depth 1.
inline constexpr std::size_t kMaxNestedDepth = 3;

/// One element of the framing, in either length form. The content octets are [content_off, content_off +
/// content_len); for an indefinite length they stop before the end-of-contents octets, which `next` passes.
struct Ber : d::Tlv {
    std::size_t next{0}; ///< one past the element, its end-of-contents octets included
    bool indefinite{false};
};

/// The element at `off`, ending at or before `limit`: a definite length through der::read, or an indefinite one (the
/// length octet 0x80, after a one-octet identifier) on a constructed value, closed by end-of-contents octets (00 00)
/// at its own level. Finding that end reads every child, and `depth` counts the indefinite elements being read,
/// capped at der::kMaxDepth. One step of `budget` per element read. nullopt for an indefinite length on a primitive
/// value, a missing end-of-contents, a child that does not read, a depth past the cap, or a refused step.
[[nodiscard]] inline std::optional<Ber> read_ber(Bytes b, std::size_t off, std::size_t limit, Budget& budget,
                                                 std::size_t depth = 0) {
    limit = (std::min)(limit, b.size());
    if (depth > d::kMaxDepth || off >= limit || !budget.step())
        return std::nullopt;
    Ber e;
    if (limit - off >= 2 && b[off + 1] == 0x80 && (b[off] & 0x1fu) != 0x1fu) {
        if ((b[off] & 0x20u) == 0)
            return std::nullopt; // an indefinite length on a primitive value
        e.cls = static_cast<unsigned>(b[off] >> 6);
        e.constructed = true;
        e.tag = b[off] & 0x1fu;
        e.off = off;
        e.content_off = off + 2;
        e.indefinite = true;
        std::size_t p = e.content_off;
        for (;;) {
            if (p >= limit)
                return std::nullopt; // no end-of-contents
            if (limit - p >= 2 && b[p] == 0 && b[p + 1] == 0)
                break;
            const auto child = read_ber(b, p, limit, budget, depth + 1);
            if (!child)
                return std::nullopt;
            p = child->next;
        }
        e.content_len = p - e.content_off;
        e.next = p + 2;
        return e;
    }
    const auto t = d::read(b, off, limit);
    if (!t)
        return std::nullopt;
    static_cast<d::Tlv&>(e) = *t;
    e.next = t->end();
    return e;
}

/// Reads the elements of [off, end) one after another, in either length form. A failed read stops it and sets
/// `failed()`.
class BerReader {
public:
    BerReader(Bytes b, std::size_t off, std::size_t end, Budget& budget) noexcept
        : b_(b), pos_(off), end_((std::min)(end, b.size())), budget_(&budget) {}

    [[nodiscard]] static BerReader children(Bytes b, const Ber& t, Budget& budget) noexcept {
        return BerReader(b, t.content_off, t.content_off + t.content_len, budget);
    }
    [[nodiscard]] bool empty() const noexcept { return pos_ >= end_; }
    [[nodiscard]] bool failed() const noexcept { return failed_; }

    [[nodiscard]] std::optional<Ber> peek() {
        if (empty())
            return std::nullopt;
        auto t = read_ber(b_, pos_, end_, *budget_);
        if (!t)
            failed_ = true;
        return t;
    }
    std::optional<Ber> next() {
        auto t = peek();
        pos_ = t ? t->next : end_;
        return t;
    }
    /// The next element only when it is the one named; otherwise nothing is consumed.
    std::optional<Ber> next_if(unsigned cls, std::uint32_t tag) {
        auto t = peek();
        if (!t || !t->is(cls, tag))
            return std::nullopt;
        pos_ = t->next;
        return t;
    }

private:
    Bytes b_;
    std::size_t pos_;
    std::size_t end_;
    Budget* budget_;
    bool failed_{false};
};

[[nodiscard]] inline bool is_seq(const d::Tlv& t) noexcept {
    return t.constructed && t.is_universal(d::kSequence);
}

/// Every element in [off, end) reads, in either length form, to der::kMaxDepth.
[[nodiscard]] inline bool structure_ok(Bytes b, std::size_t off, std::size_t end, Budget& budget, std::size_t depth = 0) {
    if (depth > d::kMaxDepth)
        return false;
    BerReader r(b, off, end, budget);
    while (!r.empty()) {
        const auto t = r.next();
        if (!t)
            return false;
        if (t->constructed && !structure_ok(b, t->content_off, t->content_off + t->content_len, budget, depth + 1))
            return false;
    }
    return true;
}

/// Every element inside `t` reads, to der::kMaxDepth; `depth` is the depth of the elements inside `t`.
[[nodiscard]] inline bool shape_ok(Bytes b, const Ber& t, Budget& budget, std::size_t depth = 1) {
    return !t.constructed || structure_ok(b, t.content_off, t.content_off + t.content_len, budget, depth);
}

/// The whole element: header, content and, for an indefinite length, the end-of-contents octets.
[[nodiscard]] inline Bytes whole(Bytes b, const Ber& t) noexcept {
    return b.subspan(t.off, t.next - t.off);
}

/// The whole of an element a der::Reader read.
[[nodiscard]] inline Bytes whole(Bytes b, const d::Tlv& t) noexcept {
    return b.subspan(t.off, t.end() - t.off);
}

[[nodiscard]] inline std::optional<std::string> oid_text(Bytes b, const d::Tlv& t) {
    if (t.constructed || !t.is_universal(d::kOid))
        return std::nullopt;
    return d::oid_to_string(d::content_of(b, t));
}

/// An attribute whose value is an RFC 3161 timestamp token: a ContentInfo holding a SignedData.
[[nodiscard]] inline bool is_token_oid(std::string_view oid) noexcept {
    return oid == kOidRfc3161Token || oid == kOidTimestampToken;
}

/// One SignerInfo (RFC 5652 5.3): version, sid, digestAlgorithm, [0] signedAttrs OPTIONAL,
/// signatureAlgorithm, signature, [1] unsignedAttrs OPTIONAL. nullopt for any other shape. The unsigned
/// attributes are returned as bytes: `unsigned_attrs_ok` checks them.
[[nodiscard]] inline std::optional<SignerInfo> read_signer_info(Bytes b, const Ber& t, Budget& budget) {
    if (!is_seq(t))
        return std::nullopt;
    BerReader r = BerReader::children(b, t, budget);
    SignerInfo si;
    const auto version = r.next();
    if (!version || version->constructed || !version->is_universal(d::kInteger))
        return std::nullopt;
    const auto sid = r.next();
    if (!sid || !shape_ok(b, *sid, budget))
        return std::nullopt;
    if (is_seq(*sid)) { // issuerAndSerialNumber
        BerReader ir = BerReader::children(b, *sid, budget);
        const auto issuer = ir.next();
        const auto serial = ir.next();
        if (!issuer || !serial || !is_seq(*issuer) || serial->constructed || !serial->is_universal(d::kInteger) ||
            !ir.empty() || ir.failed())
            return std::nullopt;
        si.issuer = whole(b, *issuer);
        si.serial = d::content_of(b, *serial);
    } else if (sid->is(d::kContext, 0) && !sid->constructed) { // [0] subjectKeyIdentifier, an OCTET STRING
        si.subject_key_id = d::content_of(b, *sid);
    } else {
        return std::nullopt;
    }
    const auto digest_alg = r.next();
    if (!digest_alg || !is_seq(*digest_alg) || !shape_ok(b, *digest_alg, budget))
        return std::nullopt;
    if (const auto signed_attrs = r.next_if(d::kContext, 0);
        signed_attrs && (!signed_attrs->constructed || !shape_ok(b, *signed_attrs, budget)))
        return std::nullopt;
    const auto signature_alg = r.next();
    if (!signature_alg || !is_seq(*signature_alg) || !shape_ok(b, *signature_alg, budget))
        return std::nullopt;
    const auto signature = r.next();
    if (!signature || signature->constructed || !signature->is_universal(d::kOctetString))
        return std::nullopt;
    if (const auto unsigned_attrs = r.next_if(d::kContext, 1)) {
        if (!unsigned_attrs->constructed)
            return std::nullopt;
        si.unsigned_attrs = d::content_of(b, *unsigned_attrs);
    }
    if (!r.empty() || r.failed())
        return std::nullopt;
    return si;
}

/// `read_signed_data` at nesting depth `depth`: 0 for the top level, one more inside each nested ContentInfo.
[[nodiscard]] inline std::optional<SignedData> read_strict(Bytes der, Budget& budget, std::size_t depth,
                                                           std::string_view wanted = {});

/// The unsigned attributes of one SignerInfo (a run of Attribute elements) are well formed: each is a SEQUENCE of
/// an OID and a SET of values. The values of an attribute that carries more signature material are checked as the
/// structure they must be: an RFC 3161 token (either attribute) and a nested signature as a SignedData of their own
/// at `depth + 1` (so the depth counts from each nested ContentInfo), a countersignature as a SignerInfo, whose own
/// unsigned attributes nothing reads and are checked as plain DER. Past kMaxNestedDepth `signer_roles` reads no
/// nested SignedData, so a token or nested signature there is checked for its framing only. Any other attribute is
/// checked to der::kMaxDepth.
[[nodiscard]] inline bool unsigned_attrs_ok(Bytes attrs, Budget& budget, std::size_t depth) {
    BerReader ar(attrs, 0, attrs.size(), budget);
    while (!ar.empty()) {
        const auto attr = ar.next();
        if (!attr || !is_seq(*attr))
            return false;
        BerReader fields = BerReader::children(attrs, *attr, budget);
        const auto type = fields.next();
        const auto values = fields.next();
        if (!type || !values || !values->constructed || !values->is_universal(d::kSet) || !fields.empty() ||
            fields.failed())
            return false;
        const auto oid = oid_text(attrs, *type);
        if (!oid)
            return false;
        const bool counter = *oid == kOidCounterSignature;
        const bool signed_data = is_token_oid(*oid) || *oid == kOidNestedSignature;
        if (!counter && !signed_data) {
            if (!shape_ok(attrs, *values, budget))
                return false;
            continue;
        }
        BerReader vr = BerReader::children(attrs, *values, budget);
        while (!vr.empty()) {
            const auto v = vr.next();
            if (!v)
                return false;
            bool ok = true;
            if (counter)
                ok = read_signer_info(attrs, *v, budget) && shape_ok(attrs, *v, budget);
            else if (depth < kMaxNestedDepth)
                ok = read_strict(whole(attrs, *v), budget, depth + 1).has_value();
            if (!ok)
                return false;
        }
    }
    return !ar.failed();
}

/// Records why a walk stopped short; the first reason met stays.
inline void note(Stop& stop, Stop why) noexcept {
    if (stop == Stop::none)
        stop = why;
}

/// What a fault is, once the budget is looked at: a read that failed because the budget refused it is the budget's
/// stop, never a malformed value.
[[nodiscard]] inline Stop cause(const Budget& budget, Stop why) noexcept {
    return budget.ok() ? why : Stop::budget;
}

/// The SignedData of one whole ContentInfo, its signer infos' unsigned attributes not yet checked. With `lenient`
/// null any fault reads as nullopt. Otherwise a fault in a part that is not the outer framing is noted in
/// `*lenient`, that part is skipped and the rest is kept: a certificate set entry that does not read or is not a
/// definite-length SEQUENCE (the entries before it stay; one that does not frame ends the set), a signer info that
/// does not read or a SET of them that stops reading (Stop::malformed), more than kMaxSignerInfos signer infos
/// (Stop::count), and a refusal of the budget, which ends the level where it stands with what was read (Stop::budget):
/// every certificate is one object admitted by the budget, so the cap on certificates is the budget's and holds over
/// every nested level. A non-empty `wanted` is the one encapsulated content type the caller reads: another type is
/// nullopt before the certificate set, so none of its certificates is admitted. A non-null `admitted` receives the bytes of
/// each certificate the budget admits, one entry per admission, and keeps them when the level reads as nullopt.
[[nodiscard]] inline std::optional<SignedData> read_level(Bytes der, Budget& budget, Stop* lenient = nullptr,
                                                          std::string_view wanted = {},
                                                          std::vector<Bytes>* admitted = nullptr) {
    // true when the caller keeps what was read through the fault (and the reason is noted); false when it may not.
    const auto fault = [lenient, &budget](Stop why) {
        if (lenient == nullptr)
            return false;
        note(*lenient, cause(budget, why));
        return true;
    };
    const auto ci = read_ber(der, 0, der.size(), budget);
    if (!ci || !is_seq(*ci) || ci->next != der.size())
        return std::nullopt;

    // ContentInfo: contentType signedData, content [0] EXPLICIT SignedData.
    BerReader outer = BerReader::children(der, *ci, budget);
    const auto content_type = outer.next();
    const auto content_oid = content_type ? oid_text(der, *content_type) : std::nullopt;
    if (!content_oid || *content_oid != kOidSignedData)
        return std::nullopt;
    const auto content = outer.next_if(d::kContext, 0);
    if (!content || !content->constructed || !outer.empty() || outer.failed())
        return std::nullopt;
    BerReader holder = BerReader::children(der, *content, budget);
    const auto sd = holder.next();
    if (!sd || !is_seq(*sd) || !holder.empty() || holder.failed())
        return std::nullopt;

    // SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos.
    BerReader s = BerReader::children(der, *sd, budget);
    const auto version = s.next();
    if (!version || version->constructed || !version->is_universal(d::kInteger))
        return std::nullopt;
    const auto digest_algs = s.next();
    if (!digest_algs || !digest_algs->constructed || !digest_algs->is_universal(d::kSet) ||
        !shape_ok(der, *digest_algs, budget))
        return std::nullopt;
    const auto encap = s.next();
    if (!encap || !is_seq(*encap) || !shape_ok(der, *encap, budget))
        return std::nullopt;

    SignedData out;
    BerReader e = BerReader::children(der, *encap, budget);
    const auto econtent_type = e.next();
    const auto econtent_oid = econtent_type ? oid_text(der, *econtent_type) : std::nullopt;
    if (!econtent_oid || (!wanted.empty() && *econtent_oid != wanted))
        return std::nullopt;
    out.econtent_type = *econtent_oid;
    if (const auto ec = e.next_if(d::kContext, 0)) { // eContent [0] EXPLICIT: one element
        if (!ec->constructed)
            return std::nullopt;
        BerReader inner_reader = BerReader::children(der, *ec, budget);
        const auto inner = inner_reader.next();
        if (!inner || !inner_reader.empty() || inner_reader.failed())
            return std::nullopt;
        if (inner->is_universal(d::kOctetString) && !inner->constructed) // a segmented OCTET STRING is refused
            out.econtent = d::content_of(der, *inner);
        else if (is_seq(*inner)) // the trust-list form: the whole SEQUENCE
            out.econtent = whole(der, *inner);
        else
            return std::nullopt;
    }
    if (!e.empty() || e.failed())
        return std::nullopt;

    // A refusal of the budget ends the level where it stands: a lenient read keeps what it has and says Stop::budget;
    // a strict one reads nothing.
    const auto cut = [&]() -> std::optional<SignedData> {
        if (lenient != nullptr && !budget.ok()) {
            note(*lenient, Stop::budget);
            return std::move(out);
        }
        return std::nullopt;
    };
    if (const auto certs = s.next_if(d::kContext, 0)) {
        if (!certs->constructed)
            return std::nullopt;
        BerReader cr = BerReader::children(der, *certs, budget);
        while (!cr.empty()) {
            const auto c = cr.next();
            if (!c) { // the set stops reading: what follows is lost
                if (!fault(Stop::malformed))
                    return std::nullopt;
                break;
            }
            if (!shape_ok(der, *c, budget, 2)) { // an entry whose own parts do not read is skipped, the entries before it kept
                if (!fault(Stop::malformed))
                    return std::nullopt;
                continue;
            }
            if (is_seq(*c) && !c->indefinite) { // a Certificate: the exact bytes of its definite-length SEQUENCE
                if (!budget.admit_object(c->next - c->off)) { // the cap on certificates, or the octets, or the stop
                    if (!fault(Stop::budget))
                        return std::nullopt;
                    break;
                }
                out.certificates.push_back(whole(der, *c));
                if (admitted != nullptr)
                    admitted->push_back(out.certificates.back());
            } else if (c->cls == d::kContext) { // an attribute certificate or another choice: not a certificate
                (void)fault(Stop::malformed);
            } else if (!fault(Stop::malformed)) {
                return std::nullopt;
            }
        }
    }
    if (!budget.ok())
        return cut();
    if (const auto crls = s.next_if(d::kContext, 1); crls && (!crls->constructed || !shape_ok(der, *crls, budget)))
        return budget.ok() ? std::nullopt : cut();

    const auto infos = s.next(); // signerInfos is mandatory, and may be an empty SET
    if (!infos || !infos->constructed || !infos->is_universal(d::kSet))
        return budget.ok() ? std::nullopt : cut();
    BerReader ir = BerReader::children(der, *infos, budget);
    while (!ir.empty()) {
        const auto t = ir.next();
        if (!t) { // the SET stops reading: what follows is lost
            if (!fault(Stop::malformed))
                return std::nullopt;
            break;
        }
        if (out.signer_infos.size() >= kMaxSignerInfos) {
            if (!fault(Stop::count))
                return std::nullopt;
            break;
        }
        auto si = read_signer_info(der, *t, budget);
        if (!si) {
            if (!fault(Stop::malformed))
                return std::nullopt;
            continue;
        }
        out.signer_infos.push_back(*si);
    }
    if (!s.empty() || s.failed())
        return budget.ok() ? std::nullopt : cut();
    return out;
}

/// `read_signed_data` at nesting depth `depth`: a fault anywhere reads as nullopt, and each signer's unsigned
/// attributes are checked (`unsigned_attrs_ok`).
[[nodiscard]] inline std::optional<SignedData> read_strict(Bytes der, Budget& budget, std::size_t depth,
                                                           std::string_view wanted) {
    auto sd = read_level(der, budget, nullptr, wanted);
    if (!sd)
        return std::nullopt;
    for (const SignerInfo& si : sd->signer_infos)
        if (!unsigned_attrs_ok(si.unsigned_attrs, budget, depth))
            return std::nullopt;
    return sd;
}

} // namespace detail

/// Walks `der`, one whole ContentInfo, to its SignedData. nullopt for any structural fault: a truncated or
/// over-deep element, an indefinite length on a primitive value or without its end-of-contents (a signer's
/// unsigned attributes included, see TOTALITY), a byte after the ContentInfo, a content type that is not
/// signedData, a SignedData out of shape (signerInfos is mandatory, and may be empty; eContent is one OCTET STRING
/// or SEQUENCE, never a segmented one), more certificates than `budget` admits or more signer infos than
/// detail::kMaxSignerInfos, and a refusal of the budget (which then says why). Certificates are the Certificate elements
/// of the [0] set; the other choices (attribute certificates) are skipped. A non-empty `wanted` also refuses, before
/// the certificate set, a SignedData whose encapsulated content type is another one.
[[nodiscard]] inline std::optional<SignedData> read_signed_data(std::span<const unsigned char> der, Budget& budget,
                                                                std::string_view wanted = {}) try {
    return detail::read_strict(der, budget, 0, wanted);
} catch (...) {
    budget.note_memory(); // an allocation failure
    return std::nullopt;
}

/// The byte length of the ContentInfo that `der` starts with: its first element, in either length form, when that is a
/// SEQUENCE; nullopt otherwise. Nothing after that element is looked at and nothing inside it is checked, so a caller
/// that holds a buffer padded past its ContentInfo (a PE certificate-table entry, aligned to eight bytes) can ask where
/// the ContentInfo ends and hand `read_signed_data` and `signer_roles` that much. Both stay strict about a byte after it.
[[nodiscard]] inline std::optional<std::size_t> content_info_length(std::span<const unsigned char> der,
                                                                    Budget& budget) noexcept try {
    const auto ci = detail::read_ber(der, 0, der.size(), budget);
    if (!ci || !detail::is_seq(*ci))
        return std::nullopt;
    return ci->next;
} catch (...) {
    budget.note_memory();
    return std::nullopt;
}

enum class Role { signer, chain, timestamp_signer, timestamp_chain };

struct RoledCert {
    std::span<const unsigned char> der; ///< the certificate, header included, as `read_signed_data` returns it
    Role role;
};

struct Roles {
    std::vector<RoledCert> certs;
    Stop stop{Stop::none}; ///< why the walk stopped short, when it did
    std::vector<std::span<const unsigned char>> admitted{}; ///< the bytes of each admission of the walk, a repeat included
};

namespace detail {

/// What names a certificate to a SignerInfo.
struct CertIds {
    Bytes issuer;         ///< the issuer Name, header included
    Bytes serial;         ///< the serialNumber INTEGER's content octets
    Bytes subject_key_id; ///< the key identifier of its subject key identifier extension, or empty
};

inline constexpr unsigned char kOidSubjectKeyId[] = {0x55, 0x1D, 0x0E}; // 2.5.29.14

/// The key identifier of the subject key identifier extension (2.5.29.14) of a tbsCertificate, the reader `t` of
/// which stands after the issuer: validity, subject and subjectPublicKeyInfo, then [1] and [2] OPTIONAL, then
/// [3] extensions. One pass over the extensions, bounded by the bytes of the certificate. Empty when the
/// certificate has none, or the walk does not read.
[[nodiscard]] inline Bytes subject_key_id_of(Bytes cert, d::Reader& t) {
    for (int skipped = 0; skipped < 3; ++skipped)
        (void)t.next();
    (void)t.next_if(d::kContext, 1); // issuerUniqueID
    (void)t.next_if(d::kContext, 2); // subjectUniqueID
    const auto exts = t.next_if(d::kContext, 3);
    if (!exts || !exts->constructed)
        return {};
    d::Reader er = d::Reader::children(cert, *exts);
    const auto list = er.next();
    if (!list || !is_seq(*list))
        return {};
    d::Reader xr = d::Reader::children(cert, *list);
    while (!xr.empty()) {
        const auto x = xr.next();
        if (!x || !is_seq(*x))
            return {};
        d::Reader f = d::Reader::children(cert, *x); // extnID, critical BOOLEAN DEFAULT FALSE, extnValue
        const auto id = f.next();
        (void)f.next_if(d::kUniversal, d::kBoolean);
        const auto value = f.next();
        if (!id || !value || id->constructed || !id->is_universal(d::kOid) || value->constructed ||
            !value->is_universal(d::kOctetString))
            return {};
        if (!std::ranges::equal(d::content_of(cert, *id), kOidSubjectKeyId))
            continue;
        d::Reader vr(cert, value->content_off, value->end()); // extnValue holds the KeyIdentifier OCTET STRING
        const auto key = vr.next();
        if (!key || key->constructed || !key->is_universal(d::kOctetString) || !vr.empty() || vr.failed())
            return {};
        return d::content_of(cert, *key);
    }
    return {};
}

/// The issuer, serial and subject key identifier of one Certificate (RFC 5280 4.1): tbsCertificate is [0] version
/// OPTIONAL, serialNumber, signature, issuer, ... nullopt for any other shape up to the issuer.
[[nodiscard]] inline std::optional<CertIds> cert_ids(Bytes cert) {
    const auto c = d::read(cert, 0, cert.size());
    if (!c || !is_seq(*c))
        return std::nullopt;
    d::Reader top = d::Reader::children(cert, *c);
    const auto tbs = top.next();
    if (!tbs || !is_seq(*tbs))
        return std::nullopt;
    d::Reader t = d::Reader::children(cert, *tbs);
    (void)t.next_if(d::kContext, 0); // the version, when present
    const auto serial = t.next();
    const auto signature_alg = t.next();
    const auto issuer = t.next();
    if (!serial || serial->constructed || !serial->is_universal(d::kInteger) || !signature_alg ||
        !is_seq(*signature_alg) || !issuer || !is_seq(*issuer))
        return std::nullopt;
    return CertIds{whole(cert, *issuer), d::content_of(cert, *serial), subject_key_id_of(cert, t)};
}

/// The certificate is the one the SignerInfo names: a signer named by key identifier names the certificate whose
/// subject key identifier extension holds the same value; one named by issuer and serial names the certificate with
/// the same issuer bytes and the same serial value (leading zero octets ignored). A SignerInfo with neither names
/// nothing.
[[nodiscard]] inline bool names_cert(const SignerInfo& si, const CertIds& id) {
    if (!si.subject_key_id.empty())
        return std::ranges::equal(si.subject_key_id, id.subject_key_id);
    if (si.issuer.empty() || si.serial.empty() || id.serial.empty())
        return false;
    return std::ranges::equal(si.issuer, id.issuer) &&
           std::ranges::equal(d::magnitude(si.serial), d::magnitude(id.serial));
}

[[nodiscard]] inline bool named_by_any(const std::vector<SignerInfo>& infos, const CertIds& id) {
    return std::ranges::any_of(infos, [&](const SignerInfo& si) { return names_cert(si, id); });
}

/// A ContentInfo found in an attribute, and whether it is a timestamp.
struct Nested {
    Bytes der;
    bool timestamp{false};
};

/// The attributes of one signer's unsigned attributes that carry more signature material: an RFC 3161 token (either
/// attribute) and a nested signature (each a ContentInfo, kept in `nested`) and a countersignature (a SignerInfo,
/// kept in `counters`). Each list holds at most kMaxSignerInfos entries. What does not read as an Attribute (an OID
/// and a SET, nothing more), a value of a followed type that does not read as a SignerInfo (every part of it
/// framed, as `unsigned_attrs_ok` checks it) or as an element, and a value past the bound are noted in `stop` (the
/// values of other types are not read).
inline void scan_unsigned_attrs(Bytes attrs, bool timestamp, std::vector<SignerInfo>& counters,
                                std::vector<Nested>& nested, Stop& stop, Budget& budget) {
    BerReader ar(attrs, 0, attrs.size(), budget);
    while (!ar.empty()) {
        const auto attr = ar.next();
        if (!attr) {
            note(stop, cause(budget, Stop::malformed));
            return;
        }
        if (!is_seq(*attr)) {
            note(stop, Stop::malformed);
            continue;
        }
        BerReader fields = BerReader::children(attrs, *attr, budget);
        const auto type = fields.next();
        const auto values = fields.next();
        if (!type || !values || !values->constructed || !values->is_universal(d::kSet) || !fields.empty()) {
            note(stop, cause(budget, Stop::malformed));
            continue;
        }
        const auto oid = oid_text(attrs, *type);
        if (!oid) {
            note(stop, Stop::malformed);
            continue;
        }
        const bool token = is_token_oid(*oid);
        const bool counter = *oid == kOidCounterSignature;
        if (!token && !counter && *oid != kOidNestedSignature)
            continue;
        BerReader vr = BerReader::children(attrs, *values, budget);
        while (!vr.empty()) {
            const auto v = vr.next();
            if (!v) {
                note(stop, cause(budget, Stop::malformed));
                break;
            }
            if (counter) {
                if (counters.size() >= kMaxSignerInfos) {
                    note(stop, Stop::count);
                    break;
                }
                if (auto si = read_signer_info(attrs, *v, budget); si && shape_ok(attrs, *v, budget)) // as `unsigned_attrs_ok` reads it
                    counters.push_back(*si);
                else
                    note(stop, cause(budget, Stop::malformed));
            } else {
                if (nested.size() >= kMaxSignerInfos) {
                    note(stop, Stop::count);
                    break;
                }
                nested.push_back({whole(attrs, *v), timestamp || token});
            }
        }
    }
}

/// Which role wins when one certificate earns two: signer, then timestamp_signer, timestamp_chain, chain.
[[nodiscard]] constexpr int precedence(Role r) noexcept {
    switch (r) {
    case Role::signer: return 0;
    case Role::timestamp_signer: return 1;
    case Role::timestamp_chain: return 2;
    case Role::chain: return 3;
    }
    return 3;
}

/// What a `signer_roles` walk has found so far, and why it stopped short, if it did.
struct Walk {
    Budget& budget;
    std::vector<RoledCert> certs;
    std::unordered_map<std::string_view, std::size_t> seen; ///< the bytes of each certificate of `certs`, by index
    Stop stop{Stop::none};
    std::vector<Bytes> admitted{}; ///< see `Roles::admitted`

    /// One more certificate: each distinct byte string once, in the order met, with the role that wins. The cap on
    /// certificates is the budget's (`read_level` admits every certificate it takes), so the list never passes it.
    void add(Bytes cert, Role role) {
        const std::string_view key(reinterpret_cast<const char*>(cert.data()), cert.size());
        if (const auto it = seen.find(key); it != seen.end()) {
            if (precedence(role) < precedence(certs[it->second].role))
                certs[it->second].role = role;
            return;
        }
        seen.emplace(key, certs.size());
        certs.push_back({cert, role});
    }
};

/// The roles of one SignedData's certificates, then of every SignedData found in its signers' unsigned attributes.
/// `timestamp` is true inside a timestamp token. Descends to kMaxNestedDepth; a nested value below it is not read
/// and is noted as Stop::depth. A value that does not read is noted as Stop::malformed, whatever was found stays.
inline void collect_roles(Bytes der, std::size_t depth, bool timestamp, Walk& w) {
    if (!w.budget.ok()) { // the budget ended the walk: nothing more is read
        note(w.stop, Stop::budget);
        return;
    }
    const auto sd = read_level(der, w.budget, &w.stop, {}, &w.admitted);
    if (!sd) {
        note(w.stop, cause(w.budget, Stop::malformed));
        return;
    }
    std::vector<SignerInfo> counters;
    std::vector<Nested> nested;
    for (const SignerInfo& si : sd->signer_infos)
        scan_unsigned_attrs(si.unsigned_attrs, timestamp, counters, nested, w.stop, w.budget);
    for (const Bytes cert : sd->certificates) {
        Role role = timestamp ? Role::timestamp_chain : Role::chain;
        if (const auto id = cert_ids(cert)) {
            if (named_by_any(sd->signer_infos, *id))
                role = timestamp ? Role::timestamp_signer : Role::signer;
            else if (named_by_any(counters, *id))
                role = Role::timestamp_signer;
        }
        w.add(cert, role);
    }
    if (depth >= kMaxNestedDepth) {
        if (!nested.empty())
            note(w.stop, Stop::depth);
        return;
    }
    for (const Nested& n : nested)
        collect_roles(n.der, depth + 1, n.timestamp, w);
}

} // namespace detail

/// The certificates of `der` (one ContentInfo) with their roles, and where the walk stopped: `signer` for a
/// certificate a SignerInfo names by issuer and serial or by subject key identifier, `chain` for the rest; then the
/// same for each SignedData carried in a signer's unsigned attributes (an RFC 3161 token under either attribute, a
/// nested signature), to depth kMaxNestedDepth, where a certificate of a timestamp token is `timestamp_signer` or
/// `timestamp_chain`. The signer of a countersignature is `timestamp_signer` among the certificates of the
/// SignedData that carries it; the rest of its chain there stays `chain`, since roles come from the signer match and
/// no chain is built. Each distinct byte string is returned once, in the order met, with the role that wins when it
/// earns two: signer, then timestamp_signer, timestamp_chain, chain.
///
/// `stop` is Stop::none only when the walk saw everything; in every other case the certificates found up to there
/// are returned. A `der` whose outer value does not read as a ContentInfo to a SignedData gives no certificates and
/// Stop::malformed. A walk that threw (an allocation failure) gives the certificates listed before it and
/// Stop::failed, and `budget` carries it as memory. Every certificate read, in every nested level together, is one object of `budget`: the one
/// past its cap ends the walk with Stop::budget and the certificates before it kept. A SignedData with more than
/// detail::kMaxSignerInfos signer infos is Stop::count.
[[nodiscard]] inline Roles signer_roles(std::span<const unsigned char> der, Budget& budget) try {
    detail::Walk w{budget}; // outside the inner try: what it listed before an allocation failure is returned
    try {
        detail::collect_roles(der, 0, false, w);
    } catch (...) {
        budget.note_memory();
        w.stop = Stop::failed; // an allocation failure: the walk is incomplete, and no bound was reached
    }
    return {std::move(w.certs), w.stop, std::move(w.admitted)};
} catch (...) { // the walk's own containers could not be built
    budget.note_memory();
    return {{}, Stop::failed};
}

} // namespace yuzu::shared::cert::cms
