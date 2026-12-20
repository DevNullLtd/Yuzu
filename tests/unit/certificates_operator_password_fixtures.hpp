// certificates_operator_password_fixtures.hpp -- test-only helpers for the certificates `scan` tests that open a
// keystore with a password the operator delivered (ADR-3010 D10c, ADR-3011): the distinctive passwords, a PKCS#12
// writer with a chosen password and a chosen list of plain and encrypted safes, and re-sealers that put a chosen
// password on a keytool-written JKS or JCEKS and on a BKS fixture.
//
// TEST WRITERS, NOT TOOL-WRITTEN FILES. The product never writes a keystore. These helpers build bytes with
// OpenSSL's own calls and recompute the one integrity value a re-sealed file ends with; the layout under it is the
// real tool's (certificates_keystore_fixtures.hpp). No JDK is needed on the host that runs the unit suites.
#pragma once

#include <catch2/catch_test_macros.hpp>

#include "certificates_keystore_bks.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::test::certopw {

/// Distinctive passwords: each appears nowhere else in the tree, so a leak check by substring names its source.
inline constexpr const char* kPassword = "Zq7#operator-pw-5518";
inline constexpr const char* kWrongPassword = "Zq7#wrong-pw-9042";
/// A non-ASCII password ("päss") in UTF-8, and the UTF-16BE bytes a Java keystore digests for it: typed out as an
/// oracle the product's own conversion does not share.
inline constexpr const char* kNonAsciiPassword = "p\xC3\xA4ss";
inline const std::string kNonAsciiUtf16be("\x00p\x00\xE4\x00s\x00s", 8);

/// Building PKCS#12 files with OpenSSL's builder calls (test code only).

struct SafeSpec {
    std::string der;       ///< the certificate the safe holds
    int nid = -1;          ///< the safe's encryption (a pbe NID), -1 for a plain safe
    int iterations = 2048; ///< the safe's derivation
    int copies = 1;        ///< the same encrypted safe repeated: one real encryption, many reads
    int bags = 1;          ///< certificate bags in the safe (the same certificate each time)
    bool key_bag = false;  ///< also a shrouded key bag with no localKeyID (an EC key made for the test, never read)
    const char* friendly = nullptr; ///< this safe's certificate friendly name (build_p12's own name applies to every safe)
};

/// `pbmac1_iterations` > 0 makes the MAC a PBMAC1 (PBKDF2) one with that nested count instead of the PKCS#12 MAC of
/// `mac_iterations`, and MacData's own count 1: the count OpenSSL derives with is the nested one.
inline std::string build_p12(const char* password, int mac_iterations, const std::vector<SafeSpec>& specs,
                      const char* friendly_name = nullptr, int pbmac1_iterations = 0, bool enveloped_safe = false) {
    STACK_OF(PKCS7)* safes = nullptr;
    for (const SafeSpec& spec : specs) {
        const unsigned char* p = reinterpret_cast<const unsigned char*>(spec.der.data());
        X509* x = d2i_X509(nullptr, &p, static_cast<long>(spec.der.size()));
        REQUIRE(x != nullptr);
        if (const char* name = spec.friendly ? spec.friendly : friendly_name)
            X509_alias_set1(x, reinterpret_cast<const unsigned char*>(name), -1);
        STACK_OF(PKCS12_SAFEBAG)* bags = nullptr;
        for (int b = 0; b < spec.bags; ++b)
            REQUIRE(PKCS12_add_cert(&bags, x) != nullptr);
        if (spec.key_bag) {
            EVP_PKEY* key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
            REQUIRE(key != nullptr);
            REQUIRE(PKCS12_add_key(&bags, key, 0, 2048, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, password) != nullptr);
            EVP_PKEY_free(key);
        }
        const int before = safes ? sk_PKCS7_num(safes) : 0;
        REQUIRE(PKCS12_add_safe(&safes, bags, spec.nid, spec.iterations, password) == 1);
        REQUIRE(sk_PKCS7_num(safes) == before + 1);
        for (int c = 1; c < spec.copies; ++c)
            REQUIRE(sk_PKCS7_push(safes, PKCS7_dup(sk_PKCS7_value(safes, before))) > 0);
        sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
        X509_free(x);
    }
    if (enveloped_safe) { // a safe of a type the reader does not read, beside the certificate safes (hand-built DER)
        const auto tlv = [](unsigned char tag, const std::string& content) {
            return std::string(1, static_cast<char>(tag)) + static_cast<char>(content.size()) + content; // all under 128 bytes
        };
        const std::string enveloped_oid = tlv(0x06, std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x03", 9));
        const std::string data_oid = tlv(0x06, std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 9));
        const std::string aes_oid = tlv(0x06, std::string("\x60\x86\x48\x01\x65\x03\x04\x01\x02", 9));
        const std::string content_info = tlv(0x04, std::string(16, 'i'));
        const std::string envelope = tlv(0x30, tlv(0x02, std::string(1, '\0')) + tlv(0x31, std::string()) +
                                                   tlv(0x30, data_oid + tlv(0x30, aes_oid + content_info)));
        const std::string der = tlv(0x30, enveloped_oid + tlv(0xA0, envelope));
        const unsigned char* in = reinterpret_cast<const unsigned char*>(der.data());
        PKCS7* env = d2i_PKCS7(nullptr, &in, static_cast<long>(der.size()));
        REQUIRE(env != nullptr);
        REQUIRE(sk_PKCS7_push(safes, env) > 0);
    }
    PKCS12* p12 = PKCS12_add_safes(safes, 0);
    REQUIRE(p12 != nullptr);
    sk_PKCS7_pop_free(safes, PKCS7_free);
    if (pbmac1_iterations > 0) {
        REQUIRE(PKCS12_set_pbmac1_pbkdf2(p12, password, -1, nullptr, 16, pbmac1_iterations, nullptr, nullptr) == 1);
        // OpenSSL writes the nested count into MacData as well; a verifier derives with the nested one, so the planted
        // shape is MacData saying 1 while the PBKDF2 parameters say `pbmac1_iterations`
        const ASN1_INTEGER* outer = nullptr;
        PKCS12_get0_mac(nullptr, nullptr, nullptr, &outer, p12);
        REQUIRE(outer != nullptr);
        REQUIRE(ASN1_INTEGER_set(const_cast<ASN1_INTEGER*>(outer), 1) == 1);
    } else if (mac_iterations >= 0)
        REQUIRE(PKCS12_set_mac(p12, password, -1, nullptr, 0, mac_iterations, nullptr) == 1);
    unsigned char* out = nullptr;
    const int n = i2d_PKCS12(p12, &out);
    REQUIRE(n > 0);
    std::string bytes(reinterpret_cast<char*>(out), static_cast<std::size_t>(n));
    OPENSSL_free(out);
    PKCS12_free(p12);
    return bytes;
}

/// `bytes` with its last 20 bytes (the SHA-1 of a JKS or JCEKS file) recomputed for the password whose UTF-16BE form
/// is `utf16be`: the digest of the password, the fixed string "Mighty Aphrodite" and everything before the value.
inline std::string reseal_java(std::string bytes, const std::string& utf16be) {
    constexpr std::size_t kDigest = 20;
    REQUIRE(bytes.size() > kDigest);
    const std::string_view signed_part(bytes.data(), bytes.size() - kDigest);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    REQUIRE(ctx != nullptr);
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    constexpr std::string_view kSalt = "Mighty Aphrodite";
    REQUIRE(EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr) == 1);
    REQUIRE(EVP_DigestUpdate(ctx, utf16be.data(), utf16be.size()) == 1);
    REQUIRE(EVP_DigestUpdate(ctx, kSalt.data(), kSalt.size()) == 1);
    REQUIRE(EVP_DigestUpdate(ctx, signed_part.data(), signed_part.size()) == 1);
    REQUIRE(EVP_DigestFinal_ex(ctx, md, &md_len) == 1);
    EVP_MD_CTX_free(ctx);
    REQUIRE(md_len == kDigest);
    bytes.replace(bytes.size() - kDigest, kDigest, reinterpret_cast<const char*>(md), kDigest);
    return bytes;
}

/// The UTF-16BE form of an ASCII password.
inline std::string utf16be_of_ascii(std::string_view ascii) {
    std::string out;
    for (const char c : ascii) {
        out += '\0';
        out += c;
    }
    return out;
}

/// A BKS file with its last 20 bytes (the HMAC-SHA1 over everything before them) recomputed for `password`: the key
/// is the PKCS#12 derivation (SHA-1, id 3) of the password with the file's salt and iteration count, 20 bytes in
/// version 2 and 2 bytes in version 1.
inline std::string reseal_bks(std::string bytes, const char* password) {
    constexpr std::size_t kMac = 20;
    auto budget = yuzu::shared::cert::production_budget({}, {});
    const auto store = yuzu::certificates_keystore::read_bks_store(
        {reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()}, budget);
    REQUIRE(store.has_value());
    const std::size_t key_len = store->version == 2 ? 20 : 2;
    unsigned char key[20];
    REQUIRE(PKCS12_key_gen_utf8_ex(password, -1, const_cast<unsigned char*>(store->salt.data()),
                                   static_cast<int>(store->salt.size()), PKCS12_MAC_ID,
                                   static_cast<int>(store->iterations), static_cast<int>(key_len), key, EVP_sha1(),
                                   nullptr, nullptr) == 1);
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    REQUIRE(HMAC(EVP_sha1(), key, static_cast<int>(key_len), store->signed_part.data(), store->signed_part.size(), mac,
                 &mac_len) != nullptr);
    REQUIRE(mac_len == kMac);
    bytes.replace(bytes.size() - kMac, kMac, reinterpret_cast<const char*>(mac), kMac);
    return bytes;
}

} // namespace yuzu::test::certopw
