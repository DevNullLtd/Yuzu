/**
 * outbound_client_cert_support.hpp: certificates and private keys for the client identity cases,
 * made at run time with OpenSSL. Nothing here is a fixed key: every key is new in each process, so
 * no key material is ever committed. Header only; every function is inline.
 *
 * `make_cert` builds a certificate of any shape the cases need (an authority or not, any key usage
 * and extended key usage, any validity as seconds from now), self-signed or issued by another
 * certificate. `make_pki` builds a root, an intermediate and a leaf issued down the chain.
 */
#pragma once

#include <catch2/catch_test_macros.hpp>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::test::outbound {

struct BioFree {
    void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct X509Free {
    void operator()(X509* x) const noexcept { X509_free(x); }
};
struct PkeyFree {
    void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
struct ExtFree {
    void operator()(X509_EXTENSION* e) const noexcept { X509_EXTENSION_free(e); }
};
using BioPtr = std::unique_ptr<BIO, BioFree>;
using X509Ptr = std::unique_ptr<X509, X509Free>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using ExtPtr = std::unique_ptr<X509_EXTENSION, ExtFree>;

enum class KeyKind { Ec256, Ec384, Ec521, Ec224, Rsa1024, Rsa2048, Ed25519 };

/// A new key of `kind`.
inline PkeyPtr make_key(KeyKind kind) {
    EVP_PKEY* key = nullptr;
    switch (kind) {
    case KeyKind::Ec256:
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
        break;
    case KeyKind::Ec384:
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384");
        break;
    case KeyKind::Ec521:
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-521");
        break;
    case KeyKind::Ec224:
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-224");
        break;
    case KeyKind::Rsa1024:
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(1024));
        break;
    case KeyKind::Rsa2048:
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(2048));
        break;
    case KeyKind::Ed25519:
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
        break;
    }
    REQUIRE(key != nullptr);
    return PkeyPtr{key};
}

inline std::string bio_text(BIO* bio) {
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    REQUIRE(size > 0);
    return std::string(data, static_cast<std::size_t>(size));
}

/// The private key as PEM. `passphrase` empty: a plain PKCS#8 block, unless `encrypt_empty`, which
/// encrypts it under an EMPTY password. Otherwise the block is encrypted under `passphrase`, as
/// PKCS#8 or, when `traditional`, as the older block with header lines.
inline std::string key_pem(const EVP_PKEY* key, std::string_view passphrase = {},
                           bool traditional = false, bool encrypt_empty = false) {
    const BioPtr out{BIO_new(BIO_s_mem())};
    REQUIRE(out);
    // A non-null password pointer, so that an empty one is used and never asked for.
    const char* pass = passphrase.empty() ? "" : passphrase.data();
    const int pass_size = static_cast<int>(passphrase.size());
    if (passphrase.empty() && !encrypt_empty) {
        REQUIRE(PEM_write_bio_PrivateKey(out.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    } else if (traditional) {
        REQUIRE(PEM_write_bio_PrivateKey_traditional(
                    out.get(), key, EVP_aes_128_cbc(), reinterpret_cast<const unsigned char*>(pass),
                    pass_size, nullptr, nullptr) == 1);
    } else {
        REQUIRE(PEM_write_bio_PKCS8PrivateKey(out.get(), key, EVP_aes_256_cbc(), pass, pass_size,
                                              nullptr, nullptr) == 1);
    }
    return bio_text(out.get());
}

/// The public half of a key as PEM.
inline std::string public_key_pem(const EVP_PKEY* key) {
    const BioPtr out{BIO_new(BIO_s_mem())};
    REQUIRE(out);
    REQUIRE(PEM_write_bio_PUBKEY(out.get(), key) == 1);
    return bio_text(out.get());
}

struct CertSpec {
    std::string cn = "Yuzu Test Leaf";
    long not_before = -86400L;       ///< seconds from now
    long not_after = 86400L * 365;   ///< seconds from now
    bool authority = false;          ///< basic constraints CA:TRUE, otherwise CA:FALSE
    std::string key_usage;           ///< "" for none, else an extension value
    std::string ext_key_usage;       ///< "" for none, else an extension value
    long serial = 1;
    std::size_t pad_bytes = 0;       ///< a description entry of this many bytes, to make the text longer
    bool sha1_signature = false;     ///< sign with SHA-1 instead of SHA-256 (not for an Ed25519 signer)
};

struct Issued {
    X509Ptr cert;
    std::string pem; ///< one PEM block, as OpenSSL writes it
};

inline void add_extension(X509* x, int nid, const std::string& value) {
    const ExtPtr ext{X509V3_EXT_conf_nid(nullptr, nullptr, nid, value.c_str())};
    REQUIRE(ext);
    REQUIRE(X509_add_ext(x, ext.get(), -1) == 1);
}

/// A certificate for `subject_key`. Issued by `issuer` and signed with `signer`; with neither it is
/// self-signed by `subject_key`.
inline Issued make_cert(EVP_PKEY* subject_key, const CertSpec& spec, const X509* issuer = nullptr,
                        EVP_PKEY* signer = nullptr) {
    X509Ptr x{X509_new()};
    REQUIRE(x);
    REQUIRE(X509_set_version(x.get(), 2) == 1);
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(x.get()), spec.serial) == 1);
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(x.get()), spec.not_before) != nullptr);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(x.get()), spec.not_after) != nullptr);
    REQUIRE(X509_set_pubkey(x.get(), subject_key) == 1);
    X509_NAME* name = X509_get_subject_name(x.get());
    REQUIRE(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                       reinterpret_cast<const unsigned char*>(spec.cn.data()),
                                       static_cast<int>(spec.cn.size()), -1, 0) == 1);
    if (spec.pad_bytes > 0) {
        const std::string pad(spec.pad_bytes, 'p');
        REQUIRE(X509_NAME_add_entry_by_NID(name, NID_description, V_ASN1_UTF8STRING,
                                           reinterpret_cast<const unsigned char*>(pad.data()),
                                           static_cast<int>(pad.size()), -1, 0) == 1);
    }
    REQUIRE(X509_set_issuer_name(x.get(), issuer != nullptr ? X509_get_subject_name(issuer) : name) ==
            1);
    add_extension(x.get(), NID_basic_constraints,
                  spec.authority ? "critical,CA:TRUE" : "critical,CA:FALSE");
    if (!spec.key_usage.empty())
        add_extension(x.get(), NID_key_usage, spec.key_usage);
    if (!spec.ext_key_usage.empty())
        add_extension(x.get(), NID_ext_key_usage, spec.ext_key_usage);
    EVP_PKEY* signing = signer != nullptr ? signer : subject_key;
    // Ed25519 signs without a digest.
    const EVP_MD* digest = EVP_PKEY_get_base_id(signing) == EVP_PKEY_ED25519 ? nullptr
                           : spec.sha1_signature                              ? EVP_sha1()
                                                                              : EVP_sha256();
    REQUIRE(X509_sign(x.get(), signing, digest) > 0);
    const BioPtr out{BIO_new(BIO_s_mem())};
    REQUIRE(out);
    REQUIRE(PEM_write_bio_X509(out.get(), x.get()) == 1);
    return Issued{std::move(x), bio_text(out.get())};
}

/// A root, an intermediate it issued, and a leaf the intermediate issued.
struct Pki {
    PkeyPtr root_key, inter_key, leaf_key;
    Issued root, inter, leaf;

    /// Our certificate, then its intermediate: what a connection stores, before canonical form.
    [[nodiscard]] std::string chain() const { return leaf.pem + inter.pem; }
};

/// The default leaf: not an authority, signing key usage, client authentication.
inline CertSpec client_leaf_spec() {
    CertSpec spec;
    spec.key_usage = "critical,digitalSignature";
    spec.ext_key_usage = "clientAuth";
    return spec;
}

/// `inter_kind` is the key of the intermediate; the root is always P-256.
inline Pki make_pki(KeyKind leaf_kind = KeyKind::Ec256, const CertSpec& leaf_spec = client_leaf_spec(),
                    KeyKind inter_kind = KeyKind::Ec256) {
    Pki pki;
    pki.root_key = make_key(KeyKind::Ec256);
    pki.inter_key = make_key(inter_kind);
    pki.leaf_key = make_key(leaf_kind);
    CertSpec root;
    root.cn = "Yuzu Test Root";
    root.authority = true;
    CertSpec inter;
    inter.cn = "Yuzu Test Intermediate";
    inter.authority = true;
    inter.serial = 2;
    pki.root = make_cert(pki.root_key.get(), root);
    pki.inter = make_cert(pki.inter_key.get(), inter, pki.root.cert.get(), pki.root_key.get());
    CertSpec leaf = leaf_spec;
    leaf.serial = 3;
    pki.leaf = make_cert(pki.leaf_key.get(), leaf, pki.inter.cert.get(), pki.inter_key.get());
    return pki;
}

/// Seconds since the epoch of a certificate time, read with OpenSSL's own calendar conversion.
inline std::int64_t epoch_of(const ASN1_TIME* t) {
    std::tm tm{};
    REQUIRE(ASN1_TIME_to_tm(t, &tm) == 1);
    return static_cast<std::int64_t>(::timegm(&tm));
}

/// Lower-case hex SHA-256 of the certificate's DER, taken here and not by the code under test.
inline std::string der_sha256_hex(const X509* x) {
    const int n = i2d_X509(x, nullptr);
    REQUIRE(n > 0);
    std::string der(static_cast<std::size_t>(n), '\0');
    auto* at = reinterpret_cast<unsigned char*>(der.data());
    REQUIRE(i2d_X509(x, &at) == n);
    std::array<unsigned char, 32> digest{};
    unsigned int len = 0;
    REQUIRE(EVP_Digest(der.data(), der.size(), digest.data(), &len, EVP_sha256(), nullptr) == 1);
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string out;
    for (const auto b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

} // namespace yuzu::test::outbound
