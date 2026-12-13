/**
 * cert_cms_signers_fixtures.hpp -- DER builders for test_cert_cms_signers.cpp: a small encoder (definite
 * lengths in their shortest form, plus an indefinite one for the twins and the hostile cases), a synthetic X.509
 * Certificate, a SignerInfo and an Attribute, and a SignedData wrapped in its ContentInfo.
 *
 * Everything is built here from invented names and serial numbers: no real certificate, no real signature and
 * no captured file. The Certificate carries the fields a reader walks (version, serial, signature algorithm,
 * issuer, validity, subject, public key info, and a subject key identifier extension when asked) with placeholder
 * key and signature bytes; nothing verifies it.
 * Test-only; included by quoted relative path.
 */

#pragma once

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cmsfx {

using Der = std::vector<unsigned char>;

inline Der bytes(std::string_view s) { return Der(s.begin(), s.end()); }

template <class... P> Der cat(const P&... parts) {
    Der out;
    (out.insert(out.end(), parts.begin(), parts.end()), ...);
    return out;
}

// One element: the tag octet, a definite length in its shortest form, the content.
inline Der tlv(unsigned char tag, const Der& content) {
    Der out{tag};
    const std::size_t n = content.size();
    if (n < 0x80) {
        out.push_back(static_cast<unsigned char>(n));
    } else {
        unsigned char buf[sizeof(std::size_t)];
        std::size_t k = 0;
        for (std::size_t v = n; v != 0; v >>= 8)
            buf[k++] = static_cast<unsigned char>(v & 0xFF);
        out.push_back(static_cast<unsigned char>(0x80 | k));
        while (k-- > 0)
            out.push_back(buf[k]);
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

// An element with an indefinite length: tag, 0x80, content, end-of-contents.
inline Der indefinite(unsigned char tag, const Der& content) {
    Der out{tag, 0x80};
    out.insert(out.end(), content.begin(), content.end());
    out.push_back(0x00);
    out.push_back(0x00);
    return out;
}

inline Der seq(const Der& content) { return tlv(0x30, content); }
inline Der set_of(const Der& content) { return tlv(0x31, content); }
inline Der octets(const Der& content) { return tlv(0x04, content); }
inline Der null_der() { return Der{0x05, 0x00}; }
inline Der ctx(unsigned n, const Der& content) { return tlv(static_cast<unsigned char>(0xA0 | n), content); }
inline Der ctx_primitive(unsigned n, const Der& content) { return tlv(static_cast<unsigned char>(0x80 | n), content); }

// A non-negative INTEGER in its shortest form.
inline Der integer(std::uint64_t v) {
    Der mag;
    for (; v != 0; v >>= 8)
        mag.insert(mag.begin(), static_cast<unsigned char>(v & 0xFF));
    if (mag.empty() || (mag.front() & 0x80) != 0)
        mag.insert(mag.begin(), 0x00);
    return tlv(0x02, mag);
}

// An OBJECT IDENTIFIER from its dotted text.
inline Der oid(std::string_view dotted) {
    std::vector<std::uint64_t> arcs;
    for (std::size_t at = 0; at < dotted.size();) {
        const std::size_t dot = dotted.find('.', at);
        const std::string_view part = dotted.substr(at, dot == std::string_view::npos ? dot : dot - at);
        std::uint64_t v = 0;
        std::from_chars(part.data(), part.data() + part.size(), v);
        arcs.push_back(v);
        at = dot == std::string_view::npos ? dotted.size() : dot + 1;
    }
    Der body;
    const auto put_arc = [&body](std::uint64_t v) {
        unsigned char tmp[10];
        std::size_t n = 0;
        do {
            tmp[n++] = static_cast<unsigned char>(v & 0x7F);
            v >>= 7;
        } while (v != 0);
        while (n-- > 0)
            body.push_back(static_cast<unsigned char>(tmp[n] | (n != 0 ? 0x80 : 0x00)));
    };
    put_arc(arcs[0] * 40 + arcs[1]);
    for (std::size_t i = 2; i < arcs.size(); ++i)
        put_arc(arcs[i]);
    return tlv(0x06, body);
}

// A Name with one common name.
inline Der name(std::string_view cn) {
    return seq(set_of(seq(cat(oid("2.5.4.3"), tlv(0x0C, bytes(cn))))));
}

// ---- certificates ---------------------------------------------------------------------------------------------

struct CertSpec {
    std::string issuer;
    std::string subject;
    Der serial;                    // the serialNumber INTEGER's content octets, as written
    Der subject_key_id{};          // when not empty, the value of a subject key identifier extension (2.5.29.14)
    bool other_extension_first{false}; // a critical basic constraints extension comes before the key identifier
};

inline Der certificate(const CertSpec& c) {
    const Der sig_alg = seq(cat(oid("1.2.840.113549.1.1.11"), null_der()));
    const Der validity = seq(cat(tlv(0x17, bytes("260101000000Z")), tlv(0x17, bytes("360101000000Z"))));
    const Der spki =
        seq(cat(seq(cat(oid("1.2.840.113549.1.1.1"), null_der())), tlv(0x03, Der{0x00, 0x01, 0x02, 0x03})));
    Der tbs_body =
        cat(ctx(0, integer(2)), tlv(0x02, c.serial), sig_alg, name(c.issuer), validity, name(c.subject), spki);
    if (!c.subject_key_id.empty()) {
        const Der basic = seq(cat(oid("2.5.29.19"), tlv(0x01, Der{0xFF}), octets(seq(tlv(0x01, Der{0xFF})))));
        const Der key = seq(cat(oid("2.5.29.14"), octets(octets(c.subject_key_id))));
        tbs_body = cat(tbs_body, ctx(3, seq(c.other_extension_first ? cat(basic, key) : key)));
    }
    const Der tbs = seq(tbs_body);
    return seq(cat(tbs, sig_alg, tlv(0x03, Der{0x00, 0xAA, 0xBB})));
}

// ---- signers and attributes -----------------------------------------------------------------------------------

inline Der issuer_and_serial(std::string_view issuer, const Der& serial) {
    return seq(cat(name(issuer), tlv(0x02, serial)));
}

// A SignerInfo for the signer identifier `sid`; `unsigned_attrs` (the Attribute elements) goes in [1] when given.
inline Der signer_info(const Der& sid, const Der& unsigned_attrs = {}) {
    Der body = cat(integer(1), sid, seq(cat(oid("2.16.840.1.101.3.4.2.1"), null_der())),
                   seq(cat(oid("1.2.840.113549.1.1.1"), null_der())), octets(bytes("signature-bytes")));
    if (!unsigned_attrs.empty())
        body = cat(body, ctx(1, unsigned_attrs));
    return seq(body);
}

inline Der signer_info_for(const CertSpec& c, const Der& unsigned_attrs = {}) {
    return signer_info(issuer_and_serial(c.issuer, c.serial), unsigned_attrs);
}

inline Der attribute(std::string_view type_oid, const Der& value) {
    return seq(cat(oid(type_oid), set_of(value)));
}

// ---- SignedData -----------------------------------------------------------------------------------------------

inline constexpr std::string_view kOidSignedData = "1.2.840.113549.1.7.2";
inline constexpr std::string_view kOidData = "1.2.840.113549.1.7.1";
inline constexpr std::string_view kOidRfc3161Token = "1.3.6.1.4.1.311.3.3.1";
inline constexpr std::string_view kOidTimestampToken = "1.2.840.113549.1.9.16.2.14";
inline constexpr std::string_view kOidCounterSignature = "1.2.840.113549.1.9.6";
inline constexpr std::string_view kOidNestedSignature = "1.3.6.1.4.1.311.2.4.1";

struct SdSpec {
    std::string econtent_type{kOidData};
    std::optional<Der> econtent;     // an OCTET STRING's contents
    std::optional<Der> econtent_raw; // placed as is inside [0]: a SEQUENCE, the trust-list form
    std::vector<Der> certs;
    std::vector<Der> other_cert_choices; // elements added to the certificate set after `certs`
    std::optional<Der> crls;             // the content of [1]
    std::vector<Der> signers;
    bool no_signer_infos{false};         // leave the SET OF SignerInfo out altogether
};

// The content of the SignedData SEQUENCE.
inline Der signed_data_body(const SdSpec& s) {
    Der encap = oid(s.econtent_type);
    if (s.econtent)
        encap = cat(encap, ctx(0, octets(*s.econtent)));
    else if (s.econtent_raw)
        encap = cat(encap, ctx(0, *s.econtent_raw));
    Der body = cat(integer(1), set_of(seq(cat(oid("2.16.840.1.101.3.4.2.1"), null_der()))), seq(encap));
    if (!s.certs.empty() || !s.other_cert_choices.empty()) {
        Der set;
        for (const auto& c : s.certs)
            set = cat(set, c);
        for (const auto& c : s.other_cert_choices)
            set = cat(set, c);
        body = cat(body, ctx(0, set));
    }
    if (s.crls)
        body = cat(body, ctx(1, *s.crls));
    if (!s.no_signer_infos) {
        Der infos;
        for (const auto& si : s.signers)
            infos = cat(infos, si);
        body = cat(body, set_of(infos));
    }
    return body;
}

// A ContentInfo of type signedData around the SignedData element `signed_data`.
inline Der content_info(const Der& signed_data) {
    return seq(cat(oid(kOidSignedData), ctx(0, signed_data)));
}

inline Der signed_data(const SdSpec& s) { return content_info(seq(signed_data_body(s))); }

// The same SignedData with the three wrappers of the framing in the indefinite length form: the ContentInfo, its
// [0] and the SignedData. The parts inside keep their definite lengths.
inline Der signed_data_ber(const SdSpec& s) {
    return indefinite(0x30, cat(oid(kOidSignedData), indefinite(0xA0, indefinite(0x30, signed_data_body(s)))));
}

// `levels` SEQUENCEs around one INTEGER.
inline Der nested_sequences(std::size_t levels) {
    Der d = integer(1);
    for (std::size_t i = 0; i < levels; ++i)
        d = seq(d);
    return d;
}

// `levels` indefinite-length SEQUENCEs around one INTEGER.
inline Der nested_indefinite(std::size_t levels) {
    Der d = integer(1);
    for (std::size_t i = 0; i < levels; ++i)
        d = indefinite(0x30, d);
    return d;
}

} // namespace cmsfx
