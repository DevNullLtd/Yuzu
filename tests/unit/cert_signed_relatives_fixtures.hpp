/**
 * cert_signed_relatives_fixtures.hpp -- the inputs of test_cert_signed_relatives.cpp: a CMS SignedData written by
 * the openssl CLI, and builders that write SignedData, trust-list and timestamp-token DER byte by byte (so every
 * hostile variant is one edit of a valid one). Nothing here is captured from a host or a service.
 */
#pragma once

#include "cert_corpus_fixtures.hpp"

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::test::signed_relatives {

using Bytes = yuzu::test::certcorpus::Bytes;
using yuzu::test::certcorpus::cat;
using yuzu::test::certcorpus::tlv;

/// A SignedData over the five bytes `hello`, one ECDSA P-256 signer, certificate carried, eContentType data.
/// The key was generated for the run and discarded; only the public certificate and the signature are here.
///   openssl ecparam -name prime256v1 -genkey -noout -out k.pem
///   openssl req -new -x509 -key k.pem -subj "/CN=cms-fixture" -days 36500 -set_serial 1 -out c.pem
///   printf hello > msg
///   openssl cms -sign -in msg -signer c.pem -inkey k.pem -outform DER -nodetach -binary -noattr -md sha256
inline const std::string kOpensslCmsDataHex =
    "3082023906092a864886f70d010702a082022a30820226020101310d300b0609608648016503040201301406092a8648"
    "86f70d010701a007040568656c6c6fa08201733082016f30820116a003020102020101300a06082a8648ce3d04030230"
    "163114301206035504030c0b636d732d666978747572653020170d3236313230393133313830385a180f323132363131"
    "31353133313830385a30163114301206035504030c0b636d732d666978747572653059301306072a8648ce3d02010608"
    "2a8648ce3d0301070342000462c8f2f17c1b96e75a922fcc8bf4a66db7503f0cac40a8a0290b4a5e677bb8e7f6535804"
    "e4d2baf3cab8ae91d8b9f152420a71bd3d7203ed7347c92d2707c85fa3533051301d0603551d0e0416041406b3e031d5"
    "3c6afcf6333d1a9bdc027ca24306d2301f0603551d2304183016801406b3e031d53c6afcf6333d1a9bdc027ca24306d2"
    "300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203470030440220632586cb410b2cdf94fad311"
    "ab174c6f83b1466c48c349b862d6072ec4c1c5e302203bf5a3c5a83fbba236da4b2634f56f40373a2aa7a91460787e68"
    "c733c12e7f0d318184308181020101301b30163114301206035504030c0b636d732d66697874757265020101300b0609"
    "608648016503040201300a06082a8648ce3d040302044630440220623ceeb69ba02f369bb10e6eb6760010b6de957634"
    "58f905ab4c8a9d1e057a370220511f79b73b879a60af505ffa896ec232a2fb8399291ca9bf6bad05336a551377";

/// DER of a dotted OID: tag 06, then the base-128 arcs.
inline Bytes oid(std::string_view dotted) {
    std::vector<std::uint64_t> arcs;
    std::uint64_t v = 0;
    for (const char c : dotted) {
        if (c == '.') {
            arcs.push_back(v);
            v = 0;
        } else {
            v = v * 10 + static_cast<std::uint64_t>(c - '0');
        }
    }
    arcs.push_back(v);
    Bytes content;
    const auto put = [&content](std::uint64_t arc) {
        Bytes groups{static_cast<unsigned char>(arc & 0x7F)};
        for (arc >>= 7; arc != 0; arc >>= 7)
            groups.insert(groups.begin(), static_cast<unsigned char>(0x80 | (arc & 0x7F)));
        content.insert(content.end(), groups.begin(), groups.end());
    };
    put(arcs[0] * 40 + arcs[1]);
    for (std::size_t i = 2; i < arcs.size(); ++i)
        put(arcs[i]);
    return tlv(0x06, content);
}

inline Bytes bytes_of(std::string_view s) {
    return Bytes(s.begin(), s.end());
}

inline Bytes integer(std::initializer_list<unsigned char> content) {
    return tlv(0x02, Bytes(content));
}

inline Bytes octets(const Bytes& content) {
    return tlv(0x04, content);
}

inline Bytes utc_time(std::string_view text) {
    return tlv(0x17, bytes_of(text));
}

inline Bytes gen_time(std::string_view text) {
    return tlv(0x18, bytes_of(text));
}

inline Bytes sequence(const Bytes& content) {
    return tlv(0x30, content);
}

inline Bytes algorithm(std::string_view dotted) {
    return sequence(cat({oid(dotted), tlv(0x05, Bytes{})}));
}

/// A ContentInfo holding a SignedData whose encapsulated content type is `econtent_type` and whose eContent is
/// `[0] EXPLICIT <econtent>`; an empty `econtent` leaves the eContent out (a detached signature). `content_type` is
/// the ContentInfo's own type, signedData unless a case needs the same SignedData under another type.
inline Bytes signed_data(std::string_view econtent_type, const Bytes& econtent,
                         std::string_view content_type = "1.2.840.113549.1.7.2") {
    const Bytes encap = sequence(cat({oid(econtent_type), econtent.empty() ? Bytes{} : tlv(0xA0, econtent)}));
    const Bytes sd = sequence(cat({integer({3}), tlv(0x31, algorithm("2.16.840.1.101.3.4.2.1")), encap, tlv(0x31, Bytes{})}));
    return sequence(cat({oid(content_type), tlv(0xA0, sd)}));
}

/// `signed_data` with an indefinite length on every constructed value of the CMS framing down to the eContent (the
/// ContentInfo, its `[0]`, the SignedData, the encapContentInfo and the eContent `[0]`); `econtent` is written as given.
inline Bytes signed_data_indefinite(std::string_view econtent_type, const Bytes& econtent) {
    const auto open = [](unsigned char tag, const Bytes& content) {
        return cat({Bytes{tag, 0x80}, content, Bytes{0x00, 0x00}});
    };
    const Bytes encap = open(0x30, cat({oid(econtent_type), open(0xA0, econtent)}));
    const Bytes sd = open(0x30, cat({integer({3}), tlv(0x31, algorithm("2.16.840.1.101.3.4.2.1")), encap, tlv(0x31, Bytes{})}));
    return open(0x30, cat({oid("1.2.840.113549.1.7.2"), open(0xA0, sd)}));
}

/// A ContentInfo of another content type (data), which is not a SignedData.
inline Bytes data_content_info() {
    return sequence(cat({oid("1.2.840.113549.1.7.1"), tlv(0xA0, octets(bytes_of("hello")))}));
}

inline constexpr std::string_view kOidCtl = "1.3.6.1.4.1.311.10.1";
inline constexpr std::string_view kOidTstInfo = "1.2.840.113549.1.9.16.1.4";

/// One trusted subject: SEQUENCE { subjectIdentifier OCTET STRING }.
inline Bytes ctl_entry() {
    return sequence(octets(Bytes(20, 0x11)));
}

/// A CertificateTrustList body with `n` trusted subjects. `full` writes every optional member (version,
/// listIdentifier, sequenceNumber, nextUpdate, extensions).
inline Bytes ctl_body(std::size_t n, bool full = true) {
    Bytes entries;
    const Bytes one = ctl_entry();
    entries.reserve(one.size() * n);
    for (std::size_t i = 0; i < n; ++i)
        entries.insert(entries.end(), one.begin(), one.end());
    return sequence(cat({full ? integer({1}) : Bytes{},
                         sequence(cat({oid("1.3.6.1.5.5.7.3.3"), oid("1.3.6.1.5.5.7.3.8")})),
                         full ? octets(Bytes(16, 0x22)) : Bytes{},
                         full ? integer({0x12, 0x34, 0xAB, 0xCD}) : Bytes{},
                         utc_time("260101000000Z"),
                         full ? utc_time("270101000000Z") : Bytes{},
                         algorithm("1.3.14.3.2.26"),
                         sequence(entries),
                         full ? tlv(0xA0, sequence(Bytes{})) : Bytes{}}));
}

/// A TSTInfo body. `gen` is the genTime text; `tsa` leaves the optional tsa name (a directoryName with one
/// commonName of `cn_text`) in or out; `serial` is the serialNumber's content octets; `accuracy` is the whole
/// accuracy TLV; `extensions` is whole bytes written after the last member (a `[1]` extensions TLV, or none).
inline Bytes tst_body(std::string_view gen = "20260315120000Z", bool tsa = true,
                      const Bytes& serial = Bytes{0x12, 0x34, 0xAB}, std::string_view cn_text = "Test TSA",
                      const Bytes& accuracy = sequence(integer({1})), const Bytes& extensions = Bytes{}) {
    const Bytes cn = sequence(tlv(0x31, sequence(cat({oid("2.5.4.3"), tlv(0x0C, bytes_of(cn_text))}))));
    return sequence(cat({integer({1}), oid("1.2.3.4.1"),
                         sequence(cat({algorithm("2.16.840.1.101.3.4.2.1"), octets(Bytes(32, 0xAA))})),
                         tlv(0x02, serial), gen_time(gen), accuracy, tlv(0x01, Bytes{0xFF}), integer({7}),
                         tsa ? tlv(0xA0, tlv(0xA4, cn)) : Bytes{}, extensions}));
}

inline Bytes ctl_token(std::size_t n = 3, bool full = true) {
    return signed_data(kOidCtl, ctl_body(n, full));
}

inline Bytes tst_token() {
    return signed_data(kOidTstInfo, tlv(0x04, tst_body()));
}

} // namespace yuzu::test::signed_relatives
