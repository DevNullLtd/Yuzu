#pragma once
/**
 * cert_request_fixtures.hpp -- the certification request and attribute certificate vectors of the request
 * decoders' tests (test_cert_request.cpp, test_cert_cvc.cpp). One request is real (written by OpenSSL, the key
 * discarded); every other vector is built from DER parts by the two builders below, each part a field of a
 * struct whose default is a valid object, so a test breaks exactly one part. No signature is real: the
 * decoders never verify one.
 */

#include "cert_corpus_fixtures.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace yuzu::test::certrequest {

namespace corpus = yuzu::test::certcorpus;
using corpus::Bytes;
using corpus::cat;
using corpus::oid_of;
using corpus::tlv;

/// The challengePassword of the real request, a sentinel that must reach no member of a decoded record.
inline const std::string kChallengeSentinel = "SENTINEL-challenge-7f3a91";

// real_csr: an EC P-256 request with a challengePassword attribute and an extensionRequest attribute holding a
// subjectAltName of four names (two DNS names, an IPv4 address, an email address).
//   Generated with: openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null
//   -config req.cnf -outform DER, req.cnf being
//     [req] distinguished_name = dn, attributes = attrs, req_extensions = ext, prompt = no
//     [dn] C = GB, O = Example Ltd, CN = csr.example.com
//     [attrs] challengePassword = SENTINEL-challenge-7f3a91
//     [ext] subjectAltName = DNS:csr.example.com,DNS:www.example.com,IP:192.0.2.7,email:ops@example.com
inline const std::string kRealCsrHex =
    "308201783082011e020100303d310b300906035504061302474231143012060355040a0c0b4578616d706c65204c74643118301606035504030c0f6373722e6578616d706c652e636f6d3059301306072a8648ce3d020106082a8648ce3d0301070342000428e27bf69e448fa889e56ee60efbc4273e2678d4af71589e0b636e8dd08d06bcc37aaddac081e7d2b81d888604bd3e6bd474ac85d839f06097c0045e70a67736a07f302806092a864886f70d010907311b0c1953454e54494e454c2d6368616c6c656e67652d376633613931305306092a864886f70d01090e3146304430420603551d11043b3039820f6373722e6578616d706c652e636f6d820f7777772e6578616d706c652e636f6d8704c0000207810f6f7073406578616d706c652e636f6d300a06082a8648ce3d0403020348003045022100f88eb5b7a9739277956d26d7f76675e2565dc952572b0db540b8ac20c7c506eb02200dc5c69e369b6dc521b5230ac06c6e27a5db0a1cf124b8340a23fca4b2a8238a";

inline Bytes from_hex(const std::string& h) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

inline Bytes bytes_of(std::string_view s) {
    return Bytes(s.begin(), s.end());
}

// ---- DER parts ----

inline Bytes oid_common_name() { return oid_of({0x55, 0x04, 0x03}); }
inline Bytes oid_extension_request() { return oid_of({0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E}); }
inline Bytes oid_challenge_password() { return oid_of({0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x07}); }
inline Bytes oid_unstructured_name() { return oid_of({0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x02}); }
inline Bytes oid_san() { return oid_of({0x55, 0x1D, 0x11}); }

/// A Name of one attribute, commonName = `cn`.
inline Bytes dir_name(std::string_view cn) {
    return tlv(0x30, tlv(0x31, tlv(0x30, cat({oid_common_name(), tlv(0x0C, bytes_of(cn))}))));
}

/// AlgorithmIdentifier ecdsa-with-SHA256 (no parameters).
inline Bytes ecdsa_sha256() {
    return tlv(0x30, oid_of({0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}));
}

/// A BIT STRING of no unused bits and `n` octets.
inline Bytes bit_string(std::size_t n) {
    Bytes content{0x00};
    content.resize(n + 1, 0x5A);
    return tlv(0x03, content);
}

/// SubjectPublicKeyInfo of an EC P-256 key (a point of no real curve: the decoders read, never check).
inline Bytes ec_spki() {
    const Bytes alg = tlv(0x30, cat({oid_of({0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}),
                                     oid_of({0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07})}));
    return tlv(0x30, cat({alg, bit_string(65)}));
}

/// An Attribute: SEQUENCE { type, SET { value } }.
inline Bytes attribute(const Bytes& oid, const Bytes& value) {
    return tlv(0x30, cat({oid, tlv(0x31, value)}));
}

inline Bytes dns_name(std::string_view n) {
    return tlv(0x82, bytes_of(n));
}

/// An Extension subjectAltName whose GeneralNames hold `names` (the names' encodings, one after another).
inline Bytes san_extension(const Bytes& names) {
    return tlv(0x30, cat({oid_san(), tlv(0x04, tlv(0x30, names))}));
}

/// An extensionRequest attribute holding the given Extensions (their encodings, one after another).
inline Bytes extension_request(const Bytes& extensions) {
    return attribute(oid_extension_request(), tlv(0x30, extensions));
}

/// `depth` SEQUENCEs one inside the next, around a NULL.
inline Bytes nested(std::size_t depth) {
    Bytes inner{0x05, 0x00};
    for (std::size_t i = 0; i < depth; ++i)
        inner = tlv(0x30, inner);
    return inner;
}

// ---- the request builder ----

struct CsrParts {
    Bytes version = tlv(0x02, Bytes{0});
    Bytes subject = dir_name("req.example.com");
    Bytes spki = ec_spki();
    /// [0] IMPLICIT SET OF Attribute: one unstructuredName and one extensionRequest of one DNS name.
    Bytes attributes = tlv(0xA0, cat({attribute(oid_unstructured_name(), tlv(0x0C, Bytes{'u'})),
                                     extension_request(san_extension(dns_name("req.example.com")))}));
    Bytes sig_alg = ecdsa_sha256();
    Bytes signature = bit_string(72);
    Bytes tail; ///< after the signature
};

inline Bytes csr(const CsrParts& p = {}) {
    return tlv(0x30, cat({tlv(0x30, cat({p.version, p.subject, p.spki, p.attributes})), p.sig_alg, p.signature, p.tail}));
}

// ---- the attribute certificate builder ----

struct AcParts {
    Bytes version = tlv(0x02, Bytes{1});
    /// SEQUENCE { baseCertificateID [0] { issuer GeneralNames, serial } }
    Bytes holder = tlv(0x30, tlv(0xA0, cat({tlv(0x30, tlv(0xA4, dir_name("Example Holder CA"))), tlv(0x02, Bytes{0x1A, 0x0B})})));
    /// v2Form [0] { issuerName GeneralNames }
    Bytes issuer = tlv(0xA0, tlv(0x30, tlv(0xA4, dir_name("Example AA"))));
    Bytes signature = ecdsa_sha256();
    Bytes serial = tlv(0x02, Bytes{0x00, 0xA1, 0xB2});
    Bytes validity = tlv(0x30, cat({tlv(0x18, bytes_of("20250101000000Z")), tlv(0x18, bytes_of("20350101000000Z"))}));
    /// SEQUENCE OF Attribute: a role and a group
    Bytes attributes = tlv(0x30, cat({attribute(oid_of({0x55, 0x04, 0x48}), tlv(0x0C, Bytes{'r'})),
                                      attribute(oid_of({0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x0A, 0x04}), tlv(0x0C, Bytes{'g'}))}));
    Bytes optional_tail; ///< issuerUniqueID and extensions, after the attributes
    Bytes sig_alg = ecdsa_sha256();
    Bytes sig_value = bit_string(72);
    Bytes tail; ///< after the signature
};

inline Bytes attr_cert(const AcParts& p = {}) {
    const Bytes info = tlv(0x30, cat({p.version, p.holder, p.issuer, p.signature, p.serial, p.validity, p.attributes, p.optional_tail}));
    return tlv(0x30, cat({info, p.sig_alg, p.sig_value, p.tail}));
}

} // namespace yuzu::test::certrequest
