#pragma once

// cert_revocation_fixtures.hpp -- DER fixtures for the revocation list and OCSP response decoders
// (agents/shared/cert_revocation.hpp). Two kinds, both of them example data and none captured from a machine:
//
//  1. VECTORS written by OpenSSL, as lowercase hex, generated ONCE with the commands recorded below
//     (OpenSSL 3.6.4, `openssl` from Homebrew) and committed: the tests read the bytes, never the tool. The CA
//     key was discarded. Every date is in the committed bytes, so no test depends on the day it runs: the CRL and
//     CA certificate dates were set on the command line, and the OCSP response's producedAt and thisUpdate are
//     when it was generated (2026-12-09 13:29:52 UTC), its nextUpdate 7 days later. Regenerate: re-run the
//     commands, replace the hex and re-pin the values the tests assert.
//  2. OBJECTS built by the small DER encoder further down, from RFC 5280 and RFC 6960 shapes, for the cases
//     OpenSSL cannot be asked for: a malformed or hostile object is a valid one with one part replaced, emptied (an
//     empty part is absent) or repeated before the object is joined. The encoder writes definite lengths in the
//     shortest form; its signatures are filler (a signature is read, never verified). Carried certificates are
//     the real CA certificate of the vectors. (der::detail::Builder collects the fields of a walk; it cannot
//     emit DER, so it is not an encoder.)
//
// The commands, with the files named as written (the CA is self-signed and signs its own responses):
//   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
//   openssl req -x509 -new -key ca.key -sha256 -not_before 20250101000000Z -not_after 20350101000000Z \
//       -subj "/C=GB/O=Example Ltd/CN=Example Revocation CA" -out ca.pem
//   openssl x509 -in ca.pem -outform DER                                   -> kCaCertHex
//   index.txt (tab separated; the status, the expiry, the revocation date with its reason, the serial, unknown, the name):
//       R 350101000000Z 260101000000Z,keyCompromise 01 unknown /CN=revoked-one.example.test
//       R 350101000000Z 260102000000Z               02 unknown /CN=revoked-two.example.test
//       V 350101000000Z                             03 unknown /CN=good.example.test
//   ca.cnf:  [ca] default_ca = CA_default   [CA_default] database = index.txt, crlnumber = crlnumber, default_md = sha256,
//            default_crl_days = 30, crl_extensions = crl_ext   [crl_ext] authorityKeyIdentifier = keyid:always
//   openssl ca -config ca.cnf -gencrl -keyfile ca.key -cert ca.pem -crl_lastupdate 20260101000000Z \
//       -crl_nextupdate 20260201120000Z -out crl.pem  (crlnumber file holds 0102); openssl crl -in crl.pem -outform DER
//                                                                          -> kCrlHex
//   the same with `authorityKeyIdentifier = keyid:always,issuer:always` and crlnumber 0103  -> kCrlAkiIssuerHex
//   the same with `2.5.29.27 = critical,ASN1:INTEGER:5` added to [crl_ext] and crlnumber 0107  -> kCrlDeltaHex
//   openssl ocsp -issuer ca.pem -serial 0x03 -serial 0x01 -serial 0x2a -reqout req.der
//   openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -reqin req.der -respout resp.der -ndays 7
//                                                                          -> kOcspHex (good, revoked for keyCompromise, unknown)

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::test::revocation_fixtures {

using Bytes = std::vector<unsigned char>;

// ---- the vectors ----

// kCrlHex: version 2, CN=Example Revocation CA,O=Example Ltd,C=GB; thisUpdate 2026-01-01T00:00:00Z, nextUpdate
// 2026-02-01T12:00:00Z; two revoked entries (serial 01 with a reason-code entry extension, serial 02); extensions:
// authority key identifier (key id 8b0e71159b222452fedc4ec230ea341146faa7e4), CRL number 0x0102; ecdsa-with-SHA256.
inline const std::string kCrlHex =
    "308201353081dc020101300a06082a8648ce3d0403023043310b300906035504061302474231143012060355040a0c0b4578616d706c65204c7464"
    "311e301c06035504030c154578616d706c65205265766f636174696f6e204341170d3236303130313030303030305a170d32363032303131323030"
    "30305a30363020020101170d3236303130313030303030305a300c300a0603551d1504030a01013012020102170d3236303130323030303030305a"
    "a030302e301f0603551d230418301680148b0e71159b222452fedc4ec230ea341146faa7e4300b0603551d14040402020102300a06082a8648ce3d"
    "04030203480030450221009fc670d7ef330f54698a610de0d731ba503844fc0538ca4fa5ee8b9514683390022029f74eb813c3d9a76ce4142848a6"
    "cb63db56a8bd1072652a959e0ced0e3e5498";


// kCrlAkiIssuerHex: as kCrlHex, the authority key identifier also carrying authorityCertIssuer (a directoryName) and
// authorityCertSerialNumber; CRL number 0x0103.
inline const std::string kCrlAkiIssuerHex =
    "308201973082013d020101300a06082a8648ce3d0403023043310b300906035504061302474231143012060355040a0c0b4578616d706c65204c74"
    "64311e301c06035504030c154578616d706c65205265766f636174696f6e204341170d3236303130313030303030305a170d323630323031313230"
    "3030305a30363020020101170d3236303130313030303030305a300c300a0603551d1504030a01013012020102170d323630313032303030303030"
    "5aa0819030818d307e0603551d230477307580148b0e71159b222452fedc4ec230ea341146faa7e4a147a4453043310b3009060355040613024742"
    "31143012060355040a0c0b4578616d706c65204c7464311e301c06035504030c154578616d706c65205265766f636174696f6e2043418214276bba"
    "5d115fd922fc011cebd77242ddd8056157300b0603551d14040402020103300a06082a8648ce3d0403020348003045022100f601f7bb0bf52f502e"
    "ff39cd0c954f98d3dda74d0cab3c3d4b493f906188f1e10220044fa6df802210e5b1ff028453536920c9df0f1c909f4e3620975a7cf21e66cd";


// kCrlDeltaHex: as kCrlHex with a critical deltaCRLIndicator (BaseCRLNumber 5); CRL number 0x0107.
inline const std::string kCrlDeltaHex =
    "308201453081eb020101300a06082a8648ce3d0403023043310b300906035504061302474231143012060355040a0c0b4578616d706c65204c7464"
    "311e301c06035504030c154578616d706c65205265766f636174696f6e204341170d3236303130313030303030305a170d32363032303131323030"
    "30305a30363020020101170d3236303130313030303030305a300c300a0603551d1504030a01013012020102170d3236303130323030303030305a"
    "a03f303d301f0603551d230418301680148b0e71159b222452fedc4ec230ea341146faa7e4300d0603551d1b0101ff0403020105300b0603551d14"
    "040402020107300a06082a8648ce3d0403020349003046022100e872ad2a2913223756a4e01689d47fe0558befeab2afc55065b7376711ee1c6602"
    "2100a3af666307b2f7c596d0160890b78af3a54e728c5fac1adb220b94a412f5b702";


// kCaCertHex: the CA certificate of the vectors (EC P-256, ecdsa-with-SHA256, v3, with SKI, AKI, basic constraints).
inline const std::string kCaCertHex =
    "308201db30820181a0030201020214276bba5d115fd922fc011cebd77242ddd8056157300a06082a8648ce3d0403023043310b3009060355040613"
    "02474231143012060355040a0c0b4578616d706c65204c7464311e301c06035504030c154578616d706c65205265766f636174696f6e204341301e"
    "170d3235303130313030303030305a170d3335303130313030303030305a3043310b300906035504061302474231143012060355040a0c0b457861"
    "6d706c65204c7464311e301c06035504030c154578616d706c65205265766f636174696f6e2043413059301306072a8648ce3d020106082a8648ce"
    "3d03010703420004c61d84e979f1a9811987a1a72a003c69ba3e79cba596b80cb3807b02d9d5a0bf50cbc4f3dde913bd229a7097840cd8c16f560a"
    "3a56bd3c13794f5efd5ce54551a3533051301d0603551d0e041604148b0e71159b222452fedc4ec230ea341146faa7e4301f0603551d2304183016"
    "80148b0e71159b222452fedc4ec230ea341146faa7e4300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020348003045022010"
    "f99462c8b95c21cc0dee03277fde6032f461b362f97fb63c4659ed48208c0d0221009d8c452600c677418af16ff31520be2e643c0508f71a4eb1bd"
    "2c4845351ee36f";


// kOcspHex: a successful OCSPResponse with a BasicOCSPResponse by name (CN=Example Revocation CA,O=Example Ltd,C=GB),
// producedAt 2026-12-09T13:29:52Z, three single responses (serial 03 good, serial 01 revoked for keyCompromise, serial
// 2a unknown) with one nextUpdate, 2026-12-16T13:29:52Z, a nonce response extension, and the CA certificate carried.
inline const std::string kOcspHex =
    "308204220a0100a082041b3082041706092b06010505073001010482040830820404308201c3a1453043310b300906035504061302474231143012"
    "060355040a0c0b4578616d706c65204c7464311e301c06035504030c154578616d706c65205265766f636174696f6e204341180f32303236313230"
    "393133323935325a308201423062303a300906052b0e03021a05000414f4e549709122fc4f54c99a62b6334dcbd660b2f404148b0e71159b222452"
    "fedc4ec230ea341146faa7e40201038000180f32303236313230393133323935325aa011180f32303236313231363133323935325a3078303a3009"
    "06052b0e03021a05000414f4e549709122fc4f54c99a62b6334dcbd660b2f404148b0e71159b222452fedc4ec230ea341146faa7e4020101a11618"
    "0f32303236303130313030303030305aa0030a0101180f32303236313230393133323935325aa011180f32303236313231363133323935325a3062"
    "303a300906052b0e03021a05000414f4e549709122fc4f54c99a62b6334dcbd660b2f404148b0e71159b222452fedc4ec230ea341146faa7e40201"
    "2a8200180f32303236313230393133323935325aa011180f32303236313231363133323935325aa1233021301f06092b0601050507300102041204"
    "10cae7700c506cd31ab9ab0c813d9517e5300a06082a8648ce3d0403020348003045022100fc1446bdaed9e3960beaef3d1b4f1d77d970e6cc20c1"
    "edfd837f43ba815ddbc502204e08fc653fe0ba2b389a83269653f96a674489dce038bc0db1c1bd427b65fb51a08201e3308201df308201db308201"
    "81a0030201020214276bba5d115fd922fc011cebd77242ddd8056157300a06082a8648ce3d0403023043310b300906035504061302474231143012"
    "060355040a0c0b4578616d706c65204c7464311e301c06035504030c154578616d706c65205265766f636174696f6e204341301e170d3235303130"
    "313030303030305a170d3335303130313030303030305a3043310b300906035504061302474231143012060355040a0c0b4578616d706c65204c74"
    "64311e301c06035504030c154578616d706c65205265766f636174696f6e2043413059301306072a8648ce3d020106082a8648ce3d030107034200"
    "04c61d84e979f1a9811987a1a72a003c69ba3e79cba596b80cb3807b02d9d5a0bf50cbc4f3dde913bd229a7097840cd8c16f560a3a56bd3c13794f"
    "5efd5ce54551a3533051301d0603551d0e041604148b0e71159b222452fedc4ec230ea341146faa7e4301f0603551d230418301680148b0e71159b"
    "222452fedc4ec230ea341146faa7e4300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020348003045022010f99462c8b95c21"
    "cc0dee03277fde6032f461b362f97fb63c4659ed48208c0d0221009d8c452600c677418af16ff31520be2e643c0508f71a4eb1bd2c4845351ee36f";


inline Bytes from_hex(std::string_view h) {
    const auto nibble = [](char c) { return static_cast<unsigned char>(c <= '9' ? c - '0' : c - 'a' + 10); };
    Bytes out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<unsigned char>((nibble(h[i]) << 4) | nibble(h[i + 1])));
    return out;
}

// ---- the DER encoder ----

inline Bytes tlv(unsigned char tag, const Bytes& content) {
    Bytes out{tag};
    const std::size_t n = content.size();
    if (n < 0x80) {
        out.push_back(static_cast<unsigned char>(n));
    } else {
        unsigned char digits[8];
        unsigned char count = 0;
        for (std::size_t v = n; v != 0; v >>= 8)
            digits[count++] = static_cast<unsigned char>(v & 0xffu);
        out.push_back(static_cast<unsigned char>(0x80u | count));
        while (count != 0)
            out.push_back(digits[--count]);
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

/// A TLV whose header claims `claimed` content octets whatever the content really is (always the 4-octet form).
inline Bytes tlv_claiming(unsigned char tag, std::size_t claimed, const Bytes& content) {
    Bytes out{tag, 0x84, static_cast<unsigned char>(claimed >> 24), static_cast<unsigned char>(claimed >> 16),
              static_cast<unsigned char>(claimed >> 8), static_cast<unsigned char>(claimed)};
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

inline Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto& p : parts)
        out.insert(out.end(), p.begin(), p.end());
    return out;
}

inline Bytes seq(std::initializer_list<Bytes> parts) { return tlv(0x30, cat(parts)); }
inline Bytes set_of(std::initializer_list<Bytes> parts) { return tlv(0x31, cat(parts)); }
inline Bytes integer(std::initializer_list<unsigned char> v) { return tlv(0x02, Bytes(v)); }
inline Bytes enumerated(unsigned char v) { return tlv(0x0a, Bytes{v}); }
inline Bytes boolean(bool v) { return tlv(0x01, Bytes{static_cast<unsigned char>(v ? 0xff : 0x00)}); }
inline Bytes null_value() { return tlv(0x05, {}); }
inline Bytes oid(std::initializer_list<unsigned char> content) { return tlv(0x06, Bytes(content)); }
inline Bytes octets(const Bytes& v) { return tlv(0x04, v); }
inline Bytes text_bytes(std::string_view s) { return Bytes(s.begin(), s.end()); }
inline Bytes utf8(std::string_view s) { return tlv(0x0c, text_bytes(s)); }
inline Bytes utc(std::string_view s) { return tlv(0x17, text_bytes(s)); }
inline Bytes gen(std::string_view s) { return tlv(0x18, text_bytes(s)); }
/// A BIT STRING of whole octets.
inline Bytes bit_string(const Bytes& v) {
    Bytes content{0x00};
    content.insert(content.end(), v.begin(), v.end());
    return tlv(0x03, content);
}
/// `[n] EXPLICIT`, constructed.
inline Bytes explicit_tag(unsigned n, const Bytes& content) { return tlv(static_cast<unsigned char>(0xa0u | n), content); }
/// `[n] IMPLICIT` of a primitive, whose content is given.
inline Bytes implicit_tag(unsigned n, const Bytes& content) { return tlv(static_cast<unsigned char>(0x80u | n), content); }

/// `levels` SEQUENCEs around one INTEGER.
inline Bytes nest(int levels) {
    Bytes b = integer({1});
    for (int i = 0; i < levels; ++i)
        b = seq({b});
    return b;
}

/// The content octets of one TLV (the header stripped).
inline Bytes content_of(const Bytes& b) {
    const std::size_t at = (b[1] & 0x80u) == 0 ? 2 : 2 + (b[1] & 0x7fu);
    return Bytes(b.begin() + static_cast<std::ptrdiff_t>(at), b.end());
}

// ---- names, algorithms, extensions ----

inline Bytes name(std::string_view cn) {
    return seq({set_of({seq({oid({0x55, 0x04, 0x03}), utf8(cn)})})});
}

inline Bytes oid_sha256_rsa() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}); }
inline Bytes oid_sha384_rsa() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c}); }

/// sha256WithRSAEncryption, parameters NULL.
inline Bytes sig_alg() { return seq({oid_sha256_rsa(), null_value()}); }
/// sha384WithRSAEncryption, parameters NULL.
inline Bytes sig_alg_384() { return seq({oid_sha384_rsa(), null_value()}); }

inline Bytes signature() { return bit_string(Bytes(32, 0xa5)); }

inline Bytes key_id(unsigned char first = 1, std::size_t n = 20) {
    Bytes k;
    for (std::size_t i = 0; i < n; ++i)
        k.push_back(static_cast<unsigned char>(first + i));
    return k;
}

inline Bytes extension(const Bytes& oid_tlv, const Bytes& value, bool critical = false) {
    return critical ? seq({oid_tlv, boolean(true), octets(value)}) : seq({oid_tlv, octets(value)});
}

inline Bytes oid_crl_number() { return oid({0x55, 0x1d, 0x14}); }
inline Bytes oid_reason_code() { return oid({0x55, 0x1d, 0x15}); }
inline Bytes oid_delta_indicator() { return oid({0x55, 0x1d, 0x1b}); }
inline Bytes oid_issuing_dp() { return oid({0x55, 0x1d, 0x1c}); }
inline Bytes oid_aki() { return oid({0x55, 0x1d, 0x23}); }
inline Bytes oid_freshest_crl() { return oid({0x55, 0x1d, 0x2e}); }
inline Bytes oid_ocsp_nonce() { return oid({0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02}); }

inline Bytes crl_number_ext(std::initializer_list<unsigned char> v) { return extension(oid_crl_number(), integer(v)); }
inline Bytes aki_ext(const Bytes& kid) { return extension(oid_aki(), seq({implicit_tag(0, kid)})); }
inline Bytes delta_ext() { return extension(oid_delta_indicator(), integer({0x05}), true); }
inline Bytes reason_ext(unsigned char reason = 1) { return extension(oid_reason_code(), enumerated(reason)); }
/// An OCSP nonce extension (a response extension or a single extension).
inline Bytes nonce_ext() { return extension(oid_ocsp_nonce(), octets(Bytes(16, 0x7e))); }

/// An authority key identifier extension from its parts, each given as the TLV to put in it (an empty part is
/// absent): `[0] keyIdentifier`, `[1] authorityCertIssuer`, `[2] authorityCertSerialNumber`.
inline Bytes aki_parts_ext(const Bytes& kid, const Bytes& issuer, const Bytes& serial) {
    return extension(oid_aki(), seq({kid, issuer, serial}));
}
/// An authorityCertIssuer of one directoryName, and a serial.
inline Bytes aki_issuer() { return tlv(0xa1, explicit_tag(4, name("Example CRL Issuer"))); }
inline Bytes aki_serial() { return implicit_tag(2, Bytes{0x2a}); }
/// An authorityCertIssuer of one otherName whose `[0] EXPLICIT ANY` value is `levels` SEQUENCEs deep.
inline Bytes aki_issuer_deep(int levels) {
    const Bytes other = tlv(0xa0, cat({oid({0x2a, 0x03}), explicit_tag(0, nest(levels))}));
    return tlv(0xa1, other);
}

/// An IssuingDistributionPoint that names `url` as its full name, and a freshest-CRL extension that names `url2`.
inline Bytes dp_url_ext(std::string_view url) {
    const Bytes full_name = explicit_tag(0, implicit_tag(6, text_bytes(url))); // [0] fullName [6] uniformResourceIdentifier
    return extension(oid_issuing_dp(), seq({explicit_tag(0, full_name)}));
}
inline Bytes freshest_url_ext(std::string_view url) {
    const Bytes dp = seq({explicit_tag(0, explicit_tag(0, implicit_tag(6, text_bytes(url))))});
    return extension(oid_freshest_crl(), seq({dp}));
}

inline Bytes extensions_wrap(std::initializer_list<Bytes> exts) { return explicit_tag(0, seq(exts)); }

// ---- a CertificateList ----

/// A revoked entry of a serial, a date and, when `exts` is not empty, the crlEntryExtensions as given.
inline Bytes revoked_entry(const Bytes& serial, const Bytes& exts = {}) {
    const Bytes date = utc("260101000000Z");
    return exts.empty() ? seq({serial, date}) : seq({serial, date, exts});
}

/// `n` revoked entries, 3-octet serials; the first carries one entry extension (a reason code).
inline Bytes revoked_content(std::size_t n) {
    Bytes out;
    out.reserve(n * 22);
    for (std::size_t i = 0; i < n; ++i) {
        const Bytes serial = integer({0x01, static_cast<unsigned char>((i >> 8) & 0xffu), static_cast<unsigned char>(i & 0xffu)});
        const Bytes entry = i == 0 ? revoked_entry(serial, seq({reason_ext()})) : revoked_entry(serial);
        out.insert(out.end(), entry.begin(), entry.end());
    }
    return out;
}

inline Bytes revoked_list(std::size_t n) { return tlv(0x30, revoked_content(n)); }

struct CrlParts {
    Bytes version = integer({1});
    Bytes tbs_alg = sig_alg();
    Bytes issuer = name("Test CRL CA");
    Bytes this_update = utc("260101000000Z");
    Bytes next_update = utc("260201120000Z");
    Bytes revoked = revoked_list(3);
    Bytes extensions = extensions_wrap({crl_number_ext({0x01, 0x02}), aki_ext(key_id())});
    Bytes outer_alg = sig_alg();
    Bytes sig = signature();
};

inline Bytes tbs_cert_list(const CrlParts& p) {
    return seq({p.version, p.tbs_alg, p.issuer, p.this_update, p.next_update, p.revoked, p.extensions});
}

inline Bytes crl(const CrlParts& p) { return seq({tbs_cert_list(p), p.outer_alg, p.sig}); }

// ---- an OCSPResponse ----

inline Bytes cert_id() {
    const Bytes sha1 = seq({oid({0x2b, 0x0e, 0x03, 0x02, 0x1a}), null_value()});
    return seq({sha1, octets(Bytes(20, 0x11)), octets(Bytes(20, 0x22)), integer({0x2a})});
}

inline Bytes status_good() { return implicit_tag(0, {}); }
inline Bytes status_unknown() { return implicit_tag(2, {}); }
/// RevokedInfo with the reason part as given (`[0] EXPLICIT CRLReason` by default, an empty part is absent).
inline Bytes status_revoked(const Bytes& reason = explicit_tag(0, enumerated(1))) {
    return tlv(0xa1, cat({gen("20251231000000Z"), reason}));
}

/// `next` is a GeneralizedTime text, or empty for a response with no nextUpdate; `exts` is the whole
/// `[1] singleExtensions` part, or empty for none.
inline Bytes single(const Bytes& cert_status, std::string_view next, const Bytes& exts = {}) {
    return seq({cert_id(), cert_status, gen("20251231000000Z"), next.empty() ? Bytes{} : explicit_tag(0, gen(next)), exts});
}

struct OcspParts {
    Bytes version; // absent
    Bytes responder = explicit_tag(1, name("Test OCSP Responder"));
    Bytes produced = gen("20260101000000Z");
    Bytes responses = seq({single(status_good(), "20260108000000Z"), single(status_revoked(), "20260107000000Z"),
                           single(status_unknown(), "")});
    Bytes response_exts; // absent
    Bytes alg = sig_alg();
    Bytes sig = signature();
    Bytes certs = explicit_tag(0, seq({from_hex(kCaCertHex)}));
};

inline Bytes basic_ocsp(const OcspParts& p) {
    return seq({seq({p.version, p.responder, p.produced, p.responses, p.response_exts}), p.alg, p.sig, p.certs});
}

inline Bytes oid_ocsp_basic() { return oid({0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01}); }

/// A successful OCSPResponse around a BasicOCSPResponse (or any bytes, as the response OCTET STRING).
inline Bytes ocsp_response(const Bytes& basic, const Bytes& response_type = oid_ocsp_basic()) {
    return seq({enumerated(0), explicit_tag(0, seq({response_type, octets(basic)}))});
}

/// An OCSPResponse of a status and nothing else.
inline Bytes ocsp_status_only(unsigned char status) { return seq({enumerated(status)}); }

} // namespace yuzu::test::revocation_fixtures
