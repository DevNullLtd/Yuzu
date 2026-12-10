/**
 * cert_revocation.hpp -- revocation lists and OCSP responses as objects: the decoder of one DER CertificateList
 * (`decode_crl`, RFC 5280) and the decoder of one DER OCSPResponse (`decode_ocsp_response`, RFC 6960). Pure and
 * portable: no I/O, no library, nothing fetched. Both are built on the DER reader of cert_der.hpp and fill an
 * ObjectRecord the way decode_ssh does: id the SHA-256 of the exact bytes, decode `ok` and
 * `walked_as_certificate` set on acceptance. `kind` is left to the caller, which stamps it.
 *
 * ACCEPTANCE is strict and structural. The bytes are one definite-length, minimally encoded DER SEQUENCE and
 * nothing after it, every TLV of it reads to a nesting depth of der::kMaxDepth, and the shape of the outer
 * SEQUENCE is exact, the signature algorithm and the signature BIT STRING included. Every structure the decoder
 * goes into is read to its end against its ASN.1 type, and a structure that is only skipped is not accepted
 * for its framing alone: the extension envelopes (an Extension is SEQUENCE { OID, [BOOLEAN], OCTET STRING }),
 * a revocation reason (one defined CRLReason), the authority key identifier (DER inside an OCTET STRING, held to
 * the same framing, depth and field rules) and each carried certificate (read whole by walk_certificate).
 * A CRL's extensions and its entries' extensions need a version-2 list, and its inner and outer signature
 * algorithms are the same bytes. Anything else is returned as a record with `walked_as_certificate` false.
 * Signatures are read and never verified.
 *
 * BOUNDS. No count is read from the bytes: a revoked entry or a single response is found by walking the TLVs,
 * which cannot run past the span, and is counted, never stored. The record holds nothing per entry or per
 * response, so its size does not depend on how many there are (an entry's extension OID, a response's
 * algorithm and times are read into short-lived strings that are not kept). An object over kMaxObjectBytes is
 * not read, and an object with a name (issuer or responder) over kMaxPropBytes, or a key identifier or responder key
 * over kMaxKeyIdBytes (kMaxPropBytes / 2 octets, whose hex is at most kMaxPropBytes), is refused (as
 * `walked_as_certificate` false), like every other relative: no value is emitted cut.
 *
 * WHAT IS EMITTED. A CRL: issuer, thisUpdate (not_before), nextUpdate (not_after, empty when absent), the
 * signature algorithm, and the fields `crl.number`, `crl.entries`, `crl.delta` (only when the delta indicator is
 * present) and `crl.aki`. An OCSP response: `ocsp.status`, and for a basic response `ocsp.responder`,
 * producedAt (not_before), the earliest nextUpdate (not_after), `ocsp.responses`, `ocsp.good`, `ocsp.revoked`,
 * `ocsp.unknown`, `ocsp.certs` and the signature algorithm. The serial numbers of the revoked entries, the
 * distribution-point and freshest-CRL URLs and the carried certificates are not emitted.
 */
#pragma once

#include <cert_der.hpp>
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

namespace yuzu::shared::cert {

namespace detail {

inline constexpr std::uint32_t kEnumerated = 10;

/// id-pkix-ocsp-basic
inline constexpr std::string_view kOidOcspBasic = "1.3.6.1.5.5.7.48.1.1";

/// A primitive universal TLV of the tag named.
[[nodiscard]] inline bool is_primitive(const std::optional<d::Tlv>& t, std::uint32_t tag) noexcept {
    return t && t->is_universal(tag) && !t->constructed;
}

/// An explicitly tagged `[tag]` wrapper.
[[nodiscard]] inline bool is_explicit(const std::optional<d::Tlv>& t, std::uint32_t tag) noexcept {
    return t && t->is(d::kContext, tag) && t->constructed;
}

/// The one TLV that fills the content of `outer` (an EXPLICIT tag's inner value).
[[nodiscard]] inline std::optional<d::Tlv> inner_of(std::span<const unsigned char> b, const d::Tlv& outer) {
    return whole_tlv(b, outer.content_off, outer.end());
}

/// A UTCTime or GeneralizedTime in the DER form (`general_only`: GeneralizedTime only), with a real date.
[[nodiscard]] inline std::optional<d::Time> rev_time(std::span<const unsigned char> b, const std::optional<d::Tlv>& t,
                                                     bool general_only) {
    if (!t || t->cls != d::kUniversal || t->constructed || (general_only && t->tag != d::kGenTime))
        return std::nullopt;
    return d::parse_time(t->tag, d::content_of(b, *t));
}

/// The shape of a time (tag, length, digits, `Z`) with no date arithmetic and no allocation: a revoked
/// entry's date is not emitted, so it is only framed.
[[nodiscard]] inline bool time_shaped(std::span<const unsigned char> b, const std::optional<d::Tlv>& t) noexcept {
    if (!t || t->constructed || t->cls != d::kUniversal)
        return false;
    const std::size_t digits = t->tag == d::kUtcTime ? 12 : (t->tag == d::kGenTime ? 14 : 0);
    if (digits == 0 || t->content_len != digits + 1)
        return false;
    const auto c = d::content_of(b, *t);
    return c[digits] == 'Z' &&
           std::all_of(c.begin(), c.begin() + static_cast<std::ptrdiff_t>(digits),
                       [](unsigned char ch) { return ch >= '0' && ch <= '9'; });
}

/// The whole of [off, end) as one definite-length TLV in the shortest DER form, every TLV in it reading, to the
/// depth cap. It is the check of DER that sits inside an OCTET STRING, which the structural pass over the
/// outer object does not enter.
[[nodiscard]] inline std::optional<d::Tlv> rev_whole(std::span<const unsigned char> b, std::size_t off, std::size_t end) {
    const auto t = whole_tlv(b, off, end);
    if (!t)
        return std::nullopt;
    const d::Structure st = d::check_structure(b, off, end);
    if (!st.ok || !st.minimal)
        return std::nullopt;
    return t;
}

/// The same, and a constructed SEQUENCE.
[[nodiscard]] inline std::optional<d::Tlv> rev_frame(std::span<const unsigned char> b, std::size_t off, std::size_t end) {
    const auto t = rev_whole(b, off, end);
    if (!is_sequence(t))
        return std::nullopt;
    return t;
}

/// The two TLVs are the same bytes.
[[nodiscard]] inline bool same_bytes(std::span<const unsigned char> b, const d::Tlv& x, const d::Tlv& y) {
    return std::ranges::equal(b.subspan(x.off, x.end() - x.off), b.subspan(y.off, y.end() - y.off));
}

/// A SEQUENCE { OBJECT IDENTIFIER, [BOOLEAN,] OCTET STRING } extension: its OID and the OCTET STRING.
struct RevExt {
    std::string oid;
    d::Tlv value;
};

[[nodiscard]] inline std::optional<RevExt> rev_extension(std::span<const unsigned char> b, const d::Tlv& ext) {
    if (!ext.is_universal(d::kSequence) || !ext.constructed)
        return std::nullopt;
    d::Reader r = d::Reader::children(b, ext);
    const auto id = r.next();
    if (!is_primitive(id, d::kOid))
        return std::nullopt;
    auto oid = d::oid_to_string(d::content_of(b, *id));
    if (!oid)
        return std::nullopt;
    if (const auto crit = r.next_if(d::kUniversal, d::kBoolean); crit && crit->content_len != 1)
        return std::nullopt;
    const auto value = r.next();
    if (!is_primitive(value, d::kOctetString) || !r.empty() || r.failed())
        return std::nullopt;
    return RevExt{std::move(*oid), *value};
}

/// Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension: not empty, every member an extension envelope.
[[nodiscard]] inline bool extensions_ok(std::span<const unsigned char> b, const std::optional<d::Tlv>& seq) {
    if (!is_sequence(seq) || seq->content_len == 0)
        return false;
    d::Reader r = d::Reader::children(b, *seq);
    while (!r.empty()) {
        const auto x = r.next();
        if (!x || !rev_extension(b, *x))
            return false;
    }
    return !r.failed();
}

/// `[n] EXPLICIT Extensions`: the wrapper holds exactly one Extensions.
[[nodiscard]] inline bool explicit_extensions_ok(std::span<const unsigned char> b, const std::optional<d::Tlv>& wrap) {
    return wrap && extensions_ok(b, inner_of(b, *wrap));
}

/// `[0] EXPLICIT CRLReason`: one ENUMERATED octet holding a value RFC 5280 defines (0 to 6 and 8 to 10).
[[nodiscard]] inline bool reason_ok(std::span<const unsigned char> b, const std::optional<d::Tlv>& wrap) {
    if (!is_explicit(wrap, 0))
        return false;
    const auto v = inner_of(b, *wrap);
    if (!is_primitive(v, kEnumerated) || v->content_len != 1)
        return false;
    const unsigned char c = b[v->content_off];
    return c <= 10 && c != 7;
}

/// authorityKeyIdentifier: SEQUENCE { [0] keyIdentifier, [1] authorityCertIssuer (GeneralNames, not empty),
/// [2] authorityCertSerialNumber }. Each is optional and they come in that order; the issuer and the serial come
/// together or not at all; nothing follows. The keyIdentifier is passed back, the other two are only checked.
[[nodiscard]] inline bool read_aki(std::span<const unsigned char> b, const d::Tlv& seq, std::optional<d::Tlv>& kid) {
    d::Reader r = d::Reader::children(b, seq);
    const auto k = r.next_if(d::kContext, 0);
    const auto issuer = r.next_if(d::kContext, 1);
    const auto serial = r.next_if(d::kContext, 2);
    if (!r.empty() || r.failed() || (k && k->constructed) || issuer.has_value() != serial.has_value())
        return false;
    if (serial && (serial->constructed || serial->content_len == 0))
        return false;
    if (issuer) {
        if (!issuer->constructed || issuer->content_len == 0)
            return false;
        d::Reader names = d::Reader::children(b, *issuer);
        while (!names.empty()) {
            const auto n = names.next();
            if (!n || !general_name(b, *n))
                return false;
        }
    }
    kid = k;
    return true;
}

/// One carried Certificate: the SEQUENCE is a certificate that the walk of cert_der.hpp reads through its
/// signature value. Nothing of the walk is kept.
[[nodiscard]] inline bool carried_certificate(std::span<const unsigned char> b, const d::Tlv& c) {
    if (!c.is_universal(d::kSequence) || !c.constructed)
        return false;
    const CertWalk w = walk_certificate(b.subspan(c.off, c.end() - c.off));
    return w.framed && w.complete && w.error.empty();
}

/// Adds a field. Every value is already within kMaxPropBytes: a name, a key identifier or a responder over it
/// refuses the object before the record is built, and the others are a count, a status or at most twenty octets.
inline void rev_add(ObjectRecord& rec, std::string key, FieldType type, std::string value,
                    std::optional<Span> span = std::nullopt) {
    rec.fields.push_back(Field{std::move(key), type, std::move(value), span});
}

/// The most octets of a key identifier or a responder key: its hex is at most kMaxPropBytes.
inline constexpr std::size_t kMaxKeyIdBytes = kMaxPropBytes / 2;

/// Adds the hex of `bytes` as a field (at most kMaxKeyIdBytes: the caller has refused the object otherwise).
inline void rev_add_hex(ObjectRecord& rec, std::string key, FieldType type, std::span<const unsigned char> bytes,
                        const d::Tlv& tlv) {
    rev_add(rec, std::move(key), type, d::hex(bytes), tlv.content());
}

/// Counts the revoked entries of a revokedCertificates SEQUENCE. Each is SEQUENCE { INTEGER, time,
/// [crlEntryExtensions] } and nothing is kept of it; entry extensions need a version-2 list (`v2`). nullopt
/// when one is not an entry.
[[nodiscard]] inline std::optional<std::size_t> count_crl_entries(std::span<const unsigned char> b, const d::Tlv& list,
                                                                  bool v2) {
    d::Reader er = d::Reader::children(b, list);
    std::size_t n = 0;
    while (!er.empty()) {
        const auto e = er.next();
        if (!is_sequence(e))
            return std::nullopt;
        d::Reader ir = d::Reader::children(b, *e);
        const auto serial = ir.next();
        const auto when = ir.next();
        if (!is_primitive(serial, d::kInteger) || serial->content_len == 0 || !time_shaped(b, when))
            return std::nullopt;
        if (!ir.empty()) {
            const auto x = ir.next();
            if (!v2 || !extensions_ok(b, x) || !ir.empty())
                return std::nullopt;
        }
        ++n;
    }
    return er.failed() ? std::nullopt : std::optional<std::size_t>(n);
}

/// The CRL, or nullopt when the bytes are not an acceptable one.
[[nodiscard]] inline std::optional<ObjectRecord> walk_crl(std::span<const unsigned char> b, std::string id) {
    const auto frame = rev_frame(b, 0, b.size());
    if (!frame)
        return std::nullopt;
    d::Reader top = d::Reader::children(b, *frame);
    const auto tbs = top.next();
    const auto sigalg = top.next();
    const auto sigval = top.next();
    if (!is_sequence(tbs) || !sigalg || !sigval || !top.empty() || top.failed())
        return std::nullopt;
    const auto algid = read_algid(b, *sigalg);
    if (!algid || !bit_string_bits(b, *sigval))
        return std::nullopt;

    d::Reader tr = d::Reader::children(b, *tbs);
    auto t = tr.next();
    bool v2 = false; // the version is present, and then it is v2 (RFC 5280: extensions need it)
    if (is_primitive(t, d::kInteger)) {
        const auto v = d::small_int(d::content_of(b, *t));
        if (!v || *v != 1)
            return std::nullopt;
        v2 = true;
        t = tr.next();
    }
    if (!t || !same_bytes(b, *t, *sigalg)) // the TBS signature algorithm is the outer one (RFC 5280 5.1.2.2)
        return std::nullopt;
    const auto issuer = tr.next();
    std::string dn;
    if (!issuer || !d::walk_name(b, *issuer, "issuer", nullptr, dn))
        return std::nullopt;
    t = tr.next();
    const auto this_update = rev_time(b, t, false);
    if (!this_update)
        return std::nullopt;
    t = tr.next();
    std::optional<d::Time> next_update;
    if (t && (t->is_universal(d::kUtcTime) || t->is_universal(d::kGenTime))) {
        next_update = rev_time(b, t, false);
        if (!next_update)
            return std::nullopt;
        t = tr.next();
    }
    std::size_t entries = 0;
    std::optional<Span> entries_span;
    if (is_sequence(t)) {
        const auto n = count_crl_entries(b, *t, v2);
        if (!n)
            return std::nullopt;
        entries = *n;
        entries_span = t->content();
        t = tr.next();
    }
    std::optional<d::Tlv> ext_wrap;
    if (is_explicit(t, 0)) {
        ext_wrap = t;
        t = tr.next();
    }
    if (t || !tr.empty() || tr.failed() || (ext_wrap && !v2))
        return std::nullopt;

    std::optional<d::Tlv> number, kid, delta; // the cRLNumber INTEGER, the keyIdentifier, the BaseCRLNumber
    bool seen_aki = false;
    if (ext_wrap) {
        const auto list = inner_of(b, *ext_wrap);
        if (!is_sequence(list) || list->content_len == 0) // Extensions has at least one
            return std::nullopt;
        d::Reader xr = d::Reader::children(b, *list);
        while (!xr.empty()) {
            const auto x = xr.next();
            const auto ext = x ? rev_extension(b, *x) : std::nullopt;
            if (!ext)
                return std::nullopt;
            const bool is_aki = ext->oid == "2.5.29.35";
            if (!is_aki && ext->oid != "2.5.29.20" && ext->oid != "2.5.29.27")
                continue;
            const auto inner = rev_whole(b, ext->value.content_off, ext->value.end());
            if (!inner)
                return std::nullopt;
            if (is_aki) { // authorityKeyIdentifier
                if (seen_aki || !is_sequence(inner) || !read_aki(b, *inner, kid))
                    return std::nullopt;
                seen_aki = true;
                continue;
            }
            if (!is_primitive(inner, d::kInteger) || inner->content_len == 0)
                return std::nullopt;
            if (ext->oid == "2.5.29.27") { // deltaCRLIndicator
                if (delta)
                    return std::nullopt;
                delta = inner;
                continue;
            }
            // cRLNumber: not negative, at most twenty octets
            if (number || (b[inner->content_off] & 0x80u) != 0 || d::magnitude(d::content_of(b, *inner)).size() > 20)
                return std::nullopt;
            number = inner;
        }
        if (xr.failed())
            return std::nullopt;
    }

    // a value the record cannot carry whole refuses the list, as every other relative refuses what it cannot read
    if (dn.size() > kMaxPropBytes || (kid && d::content_of(b, *kid).size() > kMaxKeyIdBytes))
        return std::nullopt;

    ObjectRecord rec;
    rec.id = std::move(id);
    rec.decode = DecodeStatus::ok;
    rec.walked_as_certificate = true;
    rec.not_before = this_update->rfc3339;
    rec.not_after = next_update ? next_update->rfc3339 : "";
    rec.sig_alg = d::oid_name(algid->oid);
    rec.issuer = std::move(dn);
    if (number)
        rev_add(rec, "crl.number", FieldType::text, d::canonical_hex(d::content_of(b, *number)), number->content());
    rev_add(rec, "crl.entries", FieldType::integer, std::to_string(entries), entries_span);
    if (delta)
        rev_add(rec, "crl.delta", FieldType::boolean, "true", delta->content());
    if (kid)
        rev_add_hex(rec, "crl.aki", FieldType::bytes, d::content_of(b, *kid), *kid);
    return rec;
}

} // namespace detail

/// Decodes one DER CertificateList. A refused one is a record with `walked_as_certificate` false.
[[nodiscard]] inline ObjectRecord decode_crl(std::span<const unsigned char> der) {
    ObjectRecord rec;
    if (der.size() > kMaxObjectBytes)
        return rec;
    rec.id = object_id(der);
    if (auto walked = detail::walk_crl(der, rec.id))
        return std::move(*walked);
    return rec;
}

namespace detail {

/// The name of an OCSPResponseStatus, nullopt for a value the RFC leaves unused.
[[nodiscard]] inline std::optional<std::string_view> ocsp_status_name(std::int64_t v) noexcept {
    switch (v) {
    case 0: return "successful";
    case 1: return "malformed_request";
    case 2: return "internal_error";
    case 3: return "try_later";
    case 5: return "sig_required";
    case 6: return "unauthorized";
    default: return std::nullopt;
    }
}

enum class OcspCertStatus : std::uint8_t { good, revoked, unknown };

/// One SingleResponse: its CertStatus, and its nextUpdate as an epoch when it has one. nullopt when it is not
/// a SingleResponse; the second member is then meaningless.
struct SingleResponse {
    OcspCertStatus status{OcspCertStatus::good};
    std::optional<std::int64_t> next_update;
};

[[nodiscard]] inline std::optional<SingleResponse> read_single_response(std::span<const unsigned char> b, const d::Tlv& s) {
    if (!s.is_universal(d::kSequence) || !s.constructed)
        return std::nullopt;
    d::Reader r = d::Reader::children(b, s);
    // CertID: hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber
    const auto cid = r.next();
    if (!is_sequence(cid))
        return std::nullopt;
    d::Reader cr = d::Reader::children(b, *cid);
    const auto halg = cr.next();
    const auto name_hash = cr.next();
    const auto key_hash = cr.next();
    const auto serial = cr.next();
    if (!halg || !read_algid(b, *halg) || !is_primitive(name_hash, d::kOctetString) ||
        !is_primitive(key_hash, d::kOctetString) || !is_primitive(serial, d::kInteger) || !cr.empty() || cr.failed())
        return std::nullopt;

    SingleResponse out;
    const auto st = r.next();
    if (!st)
        return std::nullopt;
    if (st->is(d::kContext, 0) && !st->constructed && st->content_len == 0) {
        out.status = OcspCertStatus::good;
    } else if (st->is(d::kContext, 2) && !st->constructed && st->content_len == 0) {
        out.status = OcspCertStatus::unknown;
    } else if (is_explicit(st, 1)) { // RevokedInfo: revocationTime, [0] reason
        out.status = OcspCertStatus::revoked;
        d::Reader rr = d::Reader::children(b, *st);
        if (!rev_time(b, rr.next(), true))
            return std::nullopt;
        if (!rr.empty()) {
            const auto reason = rr.next();
            if (!reason_ok(b, reason) || !rr.empty())
                return std::nullopt;
        }
        if (rr.failed())
            return std::nullopt;
    } else {
        return std::nullopt;
    }

    if (!rev_time(b, r.next(), true)) // thisUpdate
        return std::nullopt;
    auto t = r.next();
    if (is_explicit(t, 0)) {
        const auto inner = inner_of(b, *t);
        const auto tm = rev_time(b, inner, true);
        if (!tm)
            return std::nullopt;
        out.next_update = tm->epoch;
        t = r.next();
    }
    if (is_explicit(t, 1)) { // singleExtensions
        if (!explicit_extensions_ok(b, t))
            return std::nullopt;
        t = r.next();
    }
    if (t || !r.empty() || r.failed())
        return std::nullopt;
    return out;
}

/// The response of a BasicOCSPResponse, or nullopt when the bytes are not an acceptable one.
[[nodiscard]] inline std::optional<ObjectRecord> walk_basic_ocsp(std::span<const unsigned char> b, std::size_t off,
                                                                 std::size_t end, ObjectRecord rec) {
    const auto frame = rev_frame(b, off, end);
    if (!frame)
        return std::nullopt;
    d::Reader top = d::Reader::children(b, *frame);
    const auto tbs = top.next();
    const auto sigalg = top.next();
    const auto sigval = top.next();
    if (!is_sequence(tbs) || !sigalg || !sigval)
        return std::nullopt;
    const auto algid = read_algid(b, *sigalg);
    if (!algid || !bit_string_bits(b, *sigval))
        return std::nullopt;
    std::size_t certs = 0;
    if (!top.empty()) { // certs [0] EXPLICIT SEQUENCE OF Certificate
        const auto wrap = top.next();
        const auto list = is_explicit(wrap, 0) ? inner_of(b, *wrap) : std::nullopt;
        if (!is_sequence(list) || !top.empty())
            return std::nullopt;
        d::Reader cr = d::Reader::children(b, *list);
        while (!cr.empty()) {
            const auto c = cr.next();
            if (!c || !carried_certificate(b, *c))
                return std::nullopt;
            ++certs;
        }
    }
    if (top.failed())
        return std::nullopt;

    // ResponseData
    d::Reader tr = d::Reader::children(b, *tbs);
    auto t = tr.next();
    if (is_explicit(t, 0)) { // version: when present it is v1
        const auto v = inner_of(b, *t);
        const auto n = is_primitive(v, d::kInteger) ? d::small_int(d::content_of(b, *v)) : std::nullopt;
        if (!n || *n != 0)
            return std::nullopt;
        t = tr.next();
    }
    std::string responder;
    if (is_explicit(t, 1)) { // byName
        const auto name = inner_of(b, *t);
        if (!name || !d::walk_name(b, *name, "", nullptr, responder) || responder.size() > kMaxPropBytes)
            return std::nullopt;
        rev_add(rec, "ocsp.responder", FieldType::text, std::move(responder), t->content());
    } else if (is_explicit(t, 2)) { // byKey
        const auto key = inner_of(b, *t);
        if (!is_primitive(key, d::kOctetString) || d::content_of(b, *key).size() > kMaxKeyIdBytes)
            return std::nullopt;
        rev_add_hex(rec, "ocsp.responder", FieldType::text, d::content_of(b, *key), *key);
    } else {
        return std::nullopt;
    }
    const auto produced = rev_time(b, tr.next(), true);
    if (!produced)
        return std::nullopt;
    const auto responses = tr.next();
    if (!is_sequence(responses))
        return std::nullopt;
    t = tr.next();
    if (is_explicit(t, 1)) { // responseExtensions
        if (!explicit_extensions_ok(b, t))
            return std::nullopt;
        t = tr.next();
    }
    if (t || !tr.empty() || tr.failed())
        return std::nullopt;

    std::size_t counts[3] = {0, 0, 0};
    std::size_t total = 0;
    std::optional<std::int64_t> earliest;
    d::Reader sr = d::Reader::children(b, *responses);
    while (!sr.empty()) {
        const auto s = sr.next();
        const auto one = s ? read_single_response(b, *s) : std::nullopt;
        if (!one)
            return std::nullopt;
        ++counts[static_cast<std::size_t>(one->status)];
        ++total;
        if (one->next_update && (!earliest || *one->next_update < *earliest))
            earliest = one->next_update;
    }
    if (sr.failed())
        return std::nullopt;

    rec.not_before = produced->rfc3339;
    rec.not_after = earliest ? d::rfc3339_from_epoch(*earliest) : "";
    rec.sig_alg = d::oid_name(algid->oid);
    rev_add(rec, "ocsp.responses", FieldType::integer, std::to_string(total));
    rev_add(rec, "ocsp.good", FieldType::integer, std::to_string(counts[0]));
    rev_add(rec, "ocsp.revoked", FieldType::integer, std::to_string(counts[1]));
    rev_add(rec, "ocsp.unknown", FieldType::integer, std::to_string(counts[2]));
    rev_add(rec, "ocsp.certs", FieldType::integer, std::to_string(certs));
    return rec;
}

/// The OCSP response, or nullopt when the bytes are not an acceptable one.
[[nodiscard]] inline std::optional<ObjectRecord> walk_ocsp(std::span<const unsigned char> b, std::string id) {
    const auto frame = rev_frame(b, 0, b.size());
    if (!frame)
        return std::nullopt;
    d::Reader top = d::Reader::children(b, *frame);
    const auto status = top.next();
    const auto bytes = top.next();
    if (!is_primitive(status, kEnumerated) || status->content_len != 1 || (bytes && !top.empty()) || top.failed())
        return std::nullopt;
    const auto value = d::small_int(d::content_of(b, *status));
    const auto name = value ? ocsp_status_name(*value) : std::nullopt;
    // responseBytes are present exactly when the response is successful
    if (!name || (*value == 0) != bytes.has_value())
        return std::nullopt;

    ObjectRecord rec;
    rec.id = std::move(id);
    rec.decode = DecodeStatus::ok;
    rec.walked_as_certificate = true;
    rev_add(rec, "ocsp.status", FieldType::text, std::string(*name), status->content());
    if (!bytes)
        return rec;

    // responseBytes [0] EXPLICIT SEQUENCE { responseType OID, response OCTET STRING }
    const auto rb = is_explicit(bytes, 0) ? inner_of(b, *bytes) : std::nullopt;
    if (!is_sequence(rb))
        return std::nullopt;
    d::Reader br = d::Reader::children(b, *rb);
    const auto type = br.next();
    const auto response = br.next();
    if (!is_primitive(type, d::kOid) || !is_primitive(response, d::kOctetString) || !br.empty() || br.failed())
        return std::nullopt;
    const auto oid = d::oid_to_string(d::content_of(b, *type));
    if (!oid || *oid != kOidOcspBasic)
        return std::nullopt;
    return walk_basic_ocsp(b, response->content_off, response->end(), std::move(rec));
}

} // namespace detail

/// Decodes one DER OCSPResponse. A refused one is a record with `walked_as_certificate` false.
[[nodiscard]] inline ObjectRecord decode_ocsp_response(std::span<const unsigned char> der) {
    ObjectRecord rec;
    if (der.size() > kMaxObjectBytes)
        return rec;
    rec.id = object_id(der);
    if (auto walked = detail::walk_ocsp(der, rec.id))
        return std::move(*walked);
    return rec;
}

} // namespace yuzu::shared::cert
