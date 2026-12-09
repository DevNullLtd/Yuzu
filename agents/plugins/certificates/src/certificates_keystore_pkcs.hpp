// certificates_keystore_pkcs.hpp -- the libcrypto half of the certificates `scan` action's keystore readers
// (ADR-3010): the PKCS#7 certificates, the PKCS#12 safe walker, the integrity checks of the Java keystores (JKS,
// JCEKS, BKS), and KdfBudget, the work budget that stands in front of every key derivation among them. The layout of
// JKS, JCEKS and BKS is read by the OpenSSL-free headers certificates_keystore_{java,bks}.hpp; this is the one file
// that owns libcrypto for keystores, and tests/test_certificates_no_key_material.py names what it may call.
//
// CERTIFICATES ONLY, NO KEY. A certificate is taken as the exact encoding the file holds; a private key is never
// parsed, decrypted, decoded into a key object or exported (its bytes sit in the buffer the file was read into, which
// is wiped after the read returns). In a PKCS#12 a key bag (plain or shrouded) is skipped unparsed: its
// localKeyID attribute is read so the matching certificate can answer `key.association`, and its value is never
// touched. No EVP_PKEY is ever built. A PKCS#7 of any type but SignedData is not a certificate carrier.
//
// THE PASSWORDS. A scan takes at most one keystore password, by reference: the action reads the secret the dispatch
// names once, on the execute thread, and hands the readers the one `const char*` it got (`operator_password`; null
// when no reference was named, and for a per-user scan root). The candidates, in order, are that password, none, the empty string and Java's
// default (kDefaultPassword; a Java store has no "none"), each tried against the integrity value or the MAC (a
// PKCS#12 with no MAC: its first encrypted safe), and the one that verifies decrypts the safes. The delivered
// password is tried first, so a keystore it opens does not say whether another candidate would also have opened it.
// The text of a password never reaches a row, a cursor, a log line or an exception: a keystore says how it was
// opened with `ks.opened_with` (OpenedWith), never with what, and no statement that names the password builds a
// string, a property or a throw (tests/test_certificates_no_key_material.py).
//
// KEY-DERIVATION WORK IS BOUNDED IN TOTAL. Every derivation (a PKCS#12 MAC check, each safe decrypt, the BKS
// integrity key) goes through one wrapper whose first act is KdfBudget::admit with the iteration count READ FROM THE
// STRUCTURE first (budgeted_verify_mac, budgeted_decrypt, budgeted_bks_mac); a scheme whose cost cannot be read that
// way (scrypt, an unknown PBES2 key function) is never run. The lexical gate allows the derivation entry points
// inside those wrappers only.
//
// A PRIVATE OPENSSL CONTEXT, THE DEFAULT PROVIDER ONLY. The PKCS#12 reader works in a context of its own
// (OSSL_LIB_CTX_new) and touches the process's global one never. No provider is loaded into it, so only what the
// default provider carries is available: a safe that needs the legacy provider (RC2, RC4, RC5, DES; a PBES2 safe by its encryption scheme) is reported
// `partial|legacy_cipher_unavailable` on every OS and is never decrypted, so the same bytes give the same answer on
// all three (the legacy module is not shipped with the agent and the only other route is an internal OpenSSL
// symbol). PKCS12_unpack_p7encdata ignores the private context, so a safe is decrypted only through
// PKCS12_pbe_crypt_ex with the context passed.
//
// WIPE. Every buffer this plugin allocates for a password is owned by a guard built on the line after it is
// acquired: the UTF-16BE form a JKS or JCEKS digest needs (PlainDeleter, built with the length OpenSSL returned),
// each digest, MAC value and derived key (WipeOnExit). No std::string is ever built from the password. The
// decrypted safe is held in the caller's `scratch` buffer, which is zero on every exit (a throw included), and the
// OpenSSL copy of it is cleansed and freed at once. The octets OpenSSL keeps of every plaintext safe are cleansed
// by the deleter of the safes stack, so a refusal, the certificate cap and a throw all cleanse them
// too; every other internal copy (the decoded PKCS#12's own authenticated-safe octets, whose structure OpenSSL does
// not expose) is freed, not wiped. The same holds for what OpenSSL allocates inside PKCS12_verify_mac and the
// password-based decrypt calls (the password's BMPString form and the derived key and IV): the plugin cannot reach
// those buffers, so it neither guards nor wipes them and no claim is made about them.
//
// BOUNDS. At most cd::kMaxCertsPerContainer certificates are taken from one file IN ALL: every safe's walk is given
// the allowance the file has left, and a certificate that does not fit makes the file partial with `walk_budget`
// (exactly the cap is complete). Every length is judged by the DER reader against the bytes that remain, so nothing
// is allocated from a length a file claims.
//
// THE KEY ANSWER (`key.association`) is `none` only when every safe was read and every key bag could be matched: a
// key bag with no localKeyID, a safe of another type, a certificate of another type, a nested safe, a refusal and
// the certificate cap all leave it `unknown`.
#pragma once

#include "certificates_discover.hpp"
#include "certificates_keystore_bks.hpp"
#include "certificates_keystore_java.hpp"

#include <base64.hpp>

#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_keystore {

namespace cd = ::yuzu::certificates_discover;
namespace der = ::yuzu::shared::cert::der;

// ---- the key-derivation work budget ----

/// One derivation at most this many iterations (every real-tool default is 2,000 to 100,000).
inline constexpr std::uint64_t kKdfMaxIterations = 1'000'000;
/// One file's derivations together at most this many iteration units.
inline constexpr std::uint64_t kKdfMaxTotalIterations = 3'000'000;
/// One file at most this many encrypted safes.
inline constexpr std::size_t kKdfMaxEncryptedSafes = 16;

/// Stands in front of EVERY derivation a reader of one file makes (a PKCS#12 MAC check, each decrypt, a BKS
/// integrity key). The reader reads the iteration count from the structure BEFORE the call and asks `admit`; a
/// scheme whose cost cannot be read that way is never run. The first refusal is final: every later `admit` of the
/// same file answers it again, so a reader that goes on after a refusal still derives nothing.
class KdfBudget {
public:
    enum class Verdict { ok, over_bound, stopped };
    enum class Use { check, safe }; ///< `safe` is a decrypt of one encrypted safe and counts against the safe limit

    explicit KdfBudget(std::function<bool()> stop = {}) : stop_(std::move(stop)) {}

    /// The checks, in this order: one derivation over the per-call limit, the file's running total, the
    /// encrypted-safe count, then the action's stop predicate. Only `ok` is charged.
    [[nodiscard]] Verdict admit(std::uint64_t iterations, Use use = Use::check) {
        if (refused_)
            return *refused_;
        if (iterations > kKdfMaxIterations || iterations > kKdfMaxTotalIterations - total_ ||
            (use == Use::safe && safes_ >= kKdfMaxEncryptedSafes))
            return refuse(Verdict::over_bound);
        if (stop_ && stop_())
            return refuse(Verdict::stopped);
        total_ += iterations;
        ++derivations_;
        if (use == Use::safe)
            ++safes_;
        return Verdict::ok;
    }

    /// The action's stop predicate, for a reader that has no derivation to gate but must end between two rows.
    [[nodiscard]] const std::function<bool()>& stop() const noexcept { return stop_; }

    /// How many derivations were admitted: the work actually done, since a reader derives only after an `ok`.
    [[nodiscard]] std::size_t derivations() const noexcept { return derivations_; }

    /// The refusal that ended this file's derivations, if one did.
    [[nodiscard]] std::optional<Verdict> refused() const noexcept { return refused_; }

private:
    Verdict refuse(Verdict v) {
        refused_ = v;
        return v;
    }

    std::function<bool()> stop_;
    std::uint64_t total_ = 0;
    std::size_t safes_ = 0;
    std::size_t derivations_ = 0;
    std::optional<Verdict> refused_;
};


// ---- the passwords a keystore is tried with ----

/// Java's default keystore password: the one constant, the only place the text appears.
inline constexpr std::string_view kDefaultPassword = "changeit";

/// How a keystore was opened or its integrity value verified. The text of the password is never recorded.
enum class OpenedWith { no_password, empty_password, default_password, operator_password, not_verified };

[[nodiscard]] constexpr std::string_view opened_token(OpenedWith o) noexcept {
    switch (o) {
    case OpenedWith::no_password: return "no_password";
    case OpenedWith::empty_password: return "empty_password";
    case OpenedWith::default_password: return "default_password";
    case OpenedWith::operator_password: return "operator_password";
    case OpenedWith::not_verified: break;
    }
    return "not_verified";
}

/// The candidates, in order: the delivered password, none, empty, the default.
inline constexpr std::array<OpenedWith, 4> kCandidates = {OpenedWith::operator_password, OpenedWith::no_password,
                                                          OpenedWith::empty_password, OpenedWith::default_password};

/// The candidates of one file: all four when a password was delivered, the other three when `operator_password` is null.
[[nodiscard]] inline std::span<const OpenedWith> candidates(const char* operator_password) noexcept {
    const std::span<const OpenedWith> all(kCandidates);
    return operator_password != nullptr ? all : all.subspan(1);
}

/// The C string of a candidate: the delivered pointer for `operator_password`, null for none, "" for empty.
[[nodiscard]] inline const char* password_of(OpenedWith o, const char* operator_password) noexcept {
    switch (o) {
    case OpenedWith::operator_password: return operator_password;
    case OpenedWith::no_password: return nullptr;
    case OpenedWith::empty_password: return "";
    case OpenedWith::default_password: return kDefaultPassword.data();
    case OpenedWith::not_verified: break;
    }
    return nullptr;
}

/// A text property, its size judged before any copy (certificates_p11kit.hpp).
[[nodiscard]] inline ::yuzu::shared::cert::Prop text_prop(std::string key, std::string_view value) {
    return ::yuzu::certificates_p11kit::detail::text_prop(std::move(key), value);
}


// ---- PKCS#7 ----

namespace detail {

struct Pkcs7Deleter {
    void operator()(PKCS7* p) const noexcept { PKCS7_free(p); }
};

} // namespace detail

/// The certificates of one DER or BER PKCS#7, or nullopt when `bytes` is not a SignedData OpenSSL reads.
/// `offset` is where the PKCS#7 starts in its file (0, or a PEM block's offset).
[[nodiscard]] inline std::optional<cd::ParsedFile> parse_pkcs7_der(std::string_view bytes, std::uint64_t offset = 0) {
    if (bytes.empty() || bytes.size() > static_cast<std::size_t>(LONG_MAX))
        return std::nullopt;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(bytes.data());
    const std::unique_ptr<PKCS7, detail::Pkcs7Deleter> p7(d2i_PKCS7(nullptr, &p, static_cast<long>(bytes.size())));
    ERR_clear_error(); // the failed decode leaves its error on this thread's queue
    if (!p7 || OBJ_obj2nid(p7->type) != NID_pkcs7_signed || p7->d.sign == nullptr)
        return std::nullopt;
    cd::ParsedFile out;
    STACK_OF(X509)* certs = p7->d.sign->cert;
    const int n = certs ? sk_X509_num(certs) : 0;
    for (int i = 0; i < n; ++i) {
        if (out.objects.size() >= cd::kMaxCertsPerContainer) {
            cd::detail::push_unique(out.gaps, {"partial", "walk_budget"});
            break;
        }
        // sized first and encoded into the object's own buffer: no OpenSSL allocation is ever left to free by hand
        const X509* x = sk_X509_value(certs, i);
        const int len = i2d_X509(x, nullptr);
        cd::FileObject o;
        if (len > 0)
            o.der.resize(static_cast<std::size_t>(len));
        unsigned char* at = o.der.data();
        if (len <= 0 || i2d_X509(x, &at) != len) {
            cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
            continue;
        }
        o.offset = offset;
        o.index = static_cast<std::size_t>(i);
        out.objects.push_back(std::move(o));
    }
    return out;
}

/// The certificates of every `PKCS7` PEM block of `text` (the label `scan_pem` leaves alone). A block that is not
/// base64 or not a SignedData is a gap, never a silent skip.
[[nodiscard]] inline cd::ParsedFile parse_pkcs7_pem(std::string_view text) {
    constexpr std::string_view kBegin = "-----BEGIN PKCS7-----";
    constexpr std::string_view kEnd = "-----END PKCS7-----";
    cd::ParsedFile out;
    for (std::size_t at = text.find(kBegin); at != std::string_view::npos; at = text.find(kBegin, at + kBegin.size())) {
        const std::size_t body = at + kBegin.size();
        const std::size_t end = text.find(kEnd, body);
        if (end == std::string_view::npos) {
            cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
            break;
        }
        std::string stripped;
        for (std::size_t i = body; i < end; ++i)
            if (const char c = text[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n')
                stripped += c;
        const auto der = ::yuzu::shared::base64_decode(stripped);
        auto parsed = der && !der->empty() ? parse_pkcs7_der(*der, at) : std::nullopt;
        if (!parsed) {
            cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
            continue;
        }
        for (cd::FileObject& o : parsed->objects) {
            if (out.objects.size() >= cd::kMaxCertsPerContainer) {
                cd::detail::push_unique(out.gaps, {"partial", "walk_budget"});
                break;
            }
            out.objects.push_back(std::move(o));
        }
        for (cd::SourceStatus& g : parsed->gaps)
            cd::detail::push_unique(out.gaps, std::move(g));
    }
    return out;
}


// ---- the Java keystores' integrity values ----

namespace detail {

struct MdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const noexcept { EVP_MD_CTX_free(c); }
};
/// Cleanses, then frees, a buffer OpenSSL allocated (the decrypted bytes of a safe, a password's UTF-16BE form). The
/// length is mandatory: an owner built from the pointer alone does not compile, so no cleanse can be a no-op of length 0.
struct PlainDeleter {
    std::size_t length;
    explicit PlainDeleter(std::size_t n) noexcept : length(n) {}
    void operator()(unsigned char* p) const noexcept {
        if (p != nullptr) {
            OPENSSL_cleanse(p, length);
            OPENSSL_free(p);
        }
    }
};

} // namespace detail

/// JKS and JCEKS: SHA-1 over the password as UTF-16BE, the fixed string "Mighty Aphrodite" and everything before
/// the stored value, equal to it. One pass of SHA-1 over a file that is at most the 16 MiB window per candidate:
/// no derivation, so no budget. The candidates are tried in order, none skipped (a Java store has no "none"), and
/// the UTF-16BE form comes from OpenSSL's own conversion, so a non-ASCII password reads as it does for a PKCS#12
/// (a byte string that is not valid UTF-8 is read as Latin-1 by that conversion, the same letters as for a PKCS#12:
/// test_certificates_keystore_java.cpp pins it; agreement with keytool is not measured).
/// Returns the candidate that matched, or not_verified.
[[nodiscard]] inline OpenedWith verify_java_integrity(const JavaStore& store, const char* operator_password) {
    if (store.digest.size() != kJavaDigestBytes)
        return OpenedWith::not_verified;
    for (const OpenedWith candidate : candidates(operator_password)) {
        if (candidate == OpenedWith::no_password)
            continue;
        unsigned char* raw = nullptr;
        int len = 0; // the bytes the conversion returned: the password's UTF-16BE form and its two-byte terminator
        OPENSSL_utf82uni(password_of(candidate, operator_password), -1, &raw, &len);
        const std::unique_ptr<unsigned char, detail::PlainDeleter> wide(
            raw, detail::PlainDeleter{len > 0 ? static_cast<std::size_t>(len) : 0});
        // the conversion failed (a code point above U+10FFFF, or no memory; a byte string that is not valid UTF-8
        // does not fail, it is read as Latin-1): a candidate that does not match
        if (!wide || len < 2) {
            ERR_clear_error();
            continue;
        }
        const std::unique_ptr<EVP_MD_CTX, detail::MdCtxDeleter> ctx(EVP_MD_CTX_new());
        std::string md(EVP_MAX_MD_SIZE, '\0'); // the digest, derived from the password: wiped on every exit
        const cd::WipeOnExit wipe_md{md};
        unsigned int md_len = 0;
        constexpr std::string_view kSalt = "Mighty Aphrodite";
        const bool done = ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) == 1 &&
                          EVP_DigestUpdate(ctx.get(), wide.get(), static_cast<std::size_t>(len) - 2) == 1 &&
                          EVP_DigestUpdate(ctx.get(), kSalt.data(), kSalt.size()) == 1 &&
                          EVP_DigestUpdate(ctx.get(), store.signed_part.data(), store.signed_part.size()) == 1 &&
                          EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(md.data()), &md_len) == 1;
        ERR_clear_error();
        if (done && md_len == kJavaDigestBytes && CRYPTO_memcmp(md.data(), store.digest.data(), kJavaDigestBytes) == 0)
            return candidate;
    }
    return OpenedWith::not_verified;
}

/// BKS: HMAC-SHA1 over the entries, keyed by the PKCS#12 key derivation (SHA-1, id 3) of the password, the file's
/// salt and the file's iteration count. The key is 20 bytes in version 2 and 2 bytes in version 1 (the 2011 writer
/// asked for 20 BITS: read from its files, not from memory). An empty password is an empty byte string here, not
/// the two-zero-byte string a PKCS#12 MAC uses. THE one BKS derivation: budget first.
[[nodiscard]] inline KdfBudget::Verdict budgeted_bks_mac(KdfBudget& budget, const BksStore& store, const char* pw,
                                                         bool& matched) {
    matched = false;
    const KdfBudget::Verdict verdict = budget.admit(store.iterations);
    if (verdict != KdfBudget::Verdict::ok || store.mac.size() != kBksMacBytes || store.salt.empty())
        return verdict;
    const std::size_t key_len = store.version == 2 ? 20 : 2;
    std::string key(key_len, '\0'); // the derived key: wiped on every exit
    const cd::WipeOnExit wipe_key{key};
    std::string mac(EVP_MAX_MD_SIZE, '\0'); // the HMAC under the derived key: wiped on every exit
    const cd::WipeOnExit wipe_mac{mac};
    unsigned int mac_len = 0;
    // the salt parameter is not const-qualified in OpenSSL's declaration; the call only reads it (the file's own view)
    const bool keyed = PKCS12_key_gen_utf8_ex(pw, pw ? -1 : 0, const_cast<unsigned char*>(store.salt.data()),
                                              static_cast<int>(store.salt.size()), PKCS12_MAC_ID,
                                              static_cast<int>(store.iterations), static_cast<int>(key_len),
                                              reinterpret_cast<unsigned char*>(key.data()), EVP_sha1(), nullptr,
                                              nullptr) == 1;
    if (keyed && HMAC(EVP_sha1(), key.data(), static_cast<int>(key_len), store.signed_part.data(),
                      store.signed_part.size(), reinterpret_cast<unsigned char*>(mac.data()), &mac_len) != nullptr)
        matched = mac_len == kBksMacBytes && CRYPTO_memcmp(mac.data(), store.mac.data(), kBksMacBytes) == 0;
    ERR_clear_error();
    return verdict;
}

/// Tries the delivered password, then the empty one and the default (a BKS store has no "none"), against a BKS
/// file's HMAC. A budget refusal (or the action's stop) ends the check: the file is not_verified, its certificates
/// are still read, and the caller reports the refusal.
[[nodiscard]] inline OpenedWith verify_bks_integrity(KdfBudget& budget, const BksStore& store,
                                                     const char* operator_password) {
    for (const OpenedWith candidate : candidates(operator_password)) {
        if (candidate == OpenedWith::no_password)
            continue;
        bool matched = false;
        // the empty candidate is an empty byte string here (null), the other candidates are C strings
        const char* pw = candidate == OpenedWith::empty_password ? nullptr : password_of(candidate, operator_password);
        if (budgeted_bks_mac(budget, store, pw, matched) != KdfBudget::Verdict::ok)
            return OpenedWith::not_verified;
        if (matched)
            return candidate;
    }
    return OpenedWith::not_verified;
}

// ---- PKCS#12 ----

namespace detail {

struct Pkcs12Deleter {
    void operator()(PKCS12* p) const noexcept { PKCS12_free(p); }
};
/// The bytes OpenSSL kept of a plaintext safe, zeroed before the structure is freed.
inline void cleanse_octets(ASN1_OCTET_STRING* o) noexcept {
    if (o != nullptr && o->data != nullptr && o->length > 0)
        OPENSSL_cleanse(o->data, static_cast<std::size_t>(o->length));
}
/// Zeroes the octets of every plaintext (type data) safe of the stack: the unencrypted safes hold the key bags too.
inline void cleanse_safes(STACK_OF(PKCS7) * s) noexcept {
    for (int i = 0; s != nullptr && i < sk_PKCS7_num(s); ++i)
        if (const PKCS7* safe = sk_PKCS7_value(s, i); safe != nullptr && OBJ_obj2nid(safe->type) == NID_pkcs7_data)
            cleanse_octets(safe->d.data);
}
/// Frees the safes, cleansing every plaintext one first: a refusal, the certificate cap and a throw all end the walk
/// early, and none of them may leave a safe's octets behind.
struct SafesDeleter {
    void operator()(STACK_OF(PKCS7) * s) const noexcept {
        cleanse_safes(s);
        sk_PKCS7_pop_free(s, PKCS7_free);
    }
};
struct LibCtxDeleter {
    void operator()(OSSL_LIB_CTX* c) const noexcept { OSSL_LIB_CTX_free(c); }
};
inline constexpr std::string_view kOidCertBag = "1.2.840.113549.1.12.10.1.3";
inline constexpr std::string_view kOidKeyBag = "1.2.840.113549.1.12.10.1.1";
inline constexpr std::string_view kOidShroudedKeyBag = "1.2.840.113549.1.12.10.1.2";
inline constexpr std::string_view kOidSafeContentsBag = "1.2.840.113549.1.12.10.1.6";
inline constexpr std::string_view kOidX509Cert = "1.2.840.113549.1.9.22.1";
inline constexpr std::string_view kOidFriendlyName = "1.2.840.113549.1.9.20";
inline constexpr std::string_view kOidLocalKeyId = "1.2.840.113549.1.9.21";
inline constexpr std::string_view kOidPbkdf2 = "1.2.840.113549.1.5.12";
// PBES2 encryption schemes (the second element of its parameters): the ciphers the default provider runs ...
inline constexpr std::array<std::string_view, 4> kOidPbes2Supported = {
    "2.16.840.1.101.3.4.1.2",  // aes-128-cbc
    "2.16.840.1.101.3.4.1.22", // aes-192-cbc
    "2.16.840.1.101.3.4.1.42", // aes-256-cbc
    "1.2.840.113549.3.7"};     // des-ede3-cbc
// ... and the ciphers that need the legacy provider (rc2-cbc, rc4, rc5-cbc, des-cbc)
inline constexpr std::array<std::string_view, 4> kOidPbes2Legacy = {"1.2.840.113549.3.2", "1.2.840.113549.3.4",
                                                                    "1.2.840.113549.3.9", "1.3.14.3.2.7"};

/// One certificate of a safe, with what its bag says about it.
struct SafeCert {
    std::string der;
    std::optional<std::string> friendly_name;
    std::optional<std::string> local_key_id; ///< hex
};

/// What one safe held. Key bags are only counted and their localKeyID noted; nothing in one is read.
struct SafeWalk {
    std::vector<SafeCert> certs;
    std::vector<std::string> key_ids; ///< hex of the localKeyID of each key bag, bounded
    bool capped = false;              ///< a certificate was left out: the certificate cap was reached
    bool keys_cut = false;            ///< a key bag no certificate can be matched to (no localKeyID) or more than the cap: the key answer is unknown
    bool nested = false;              ///< a safeContentsBag: not read
    bool foreign = false;             ///< a certificate bag of a type other than X.509 (an sdsi certificate): not read

    /// Takes what another walk (one encrypted safe's) found. The certificates and key ids of the whole file stay
    /// within the caller's cap: a certificate or key id that does not fit is left out and says so.
    void absorb(SafeWalk&& o) {
        std::ranges::move(o.certs, std::back_inserter(certs));
        for (std::string& k : o.key_ids) {
            if (key_ids.size() < cd::kMaxCertsPerContainer)
                key_ids.push_back(std::move(k));
            else
                keys_cut = true;
        }
        capped = capped || o.capped;
        keys_cut = keys_cut || o.keys_cut;
        nested = nested || o.nested;
        foreign = foreign || o.foreign;
    }
};

[[nodiscard]] inline std::string oid_text(std::span<const unsigned char> b, const der::Tlv& t) {
    return der::oid_to_string(der::content_of(b, t)).value_or(std::string{});
}

/// The two attributes of a bag that matter, from its attribute SET.
inline void read_attributes(std::span<const unsigned char> b, const der::Tlv& set, std::optional<std::string>& friendly,
                            std::optional<std::string>& key_id) {
    der::Reader attrs = der::Reader::children(b, set);
    while (const auto attr = attrs.next()) {
        der::Reader f = der::Reader::children(b, *attr);
        const auto id = f.next();
        const auto vals = f.next();
        if (!id || !vals || !id->is_universal(der::kOid))
            continue;
        der::Reader v = der::Reader::children(b, *vals);
        const auto value = v.next();
        if (!value)
            continue;
        const std::string oid = oid_text(b, *id);
        if (oid == kOidFriendlyName && value->is_universal(der::kBmp)) {
            if (auto text = der::to_utf8(der::kBmp, der::content_of(b, *value)))
                friendly = std::move(*text);
        } else if (oid == kOidLocalKeyId && value->is_universal(der::kOctetString)) {
            key_id = der::hex(der::content_of(b, *value));
        }
    }
}

/// Walks one SafeContents (a SEQUENCE OF SafeBag), taking at most `max_certs` certificates in all (the allowance the
/// file has left: one more is left out and `w.capped` says so). A certificate bag gives its certificate; a key bag is
/// counted, and one with no localKeyID makes the key answer unknown; every other bag is skipped. False when the
/// structure is not a SafeContents (also how a wrong password on a safe that has no MAC shows itself: the decrypt
/// "succeeds" into noise).
[[nodiscard]] inline bool walk_safe_contents(std::span<const unsigned char> b, SafeWalk& w, std::size_t max_certs) {
    const auto root = der::read(b, 0, b.size());
    if (!root || !root->is_universal(der::kSequence) || root->end() != b.size())
        return false;
    der::Reader bags = der::Reader::children(b, *root);
    while (!bags.empty()) {
        const auto bag = bags.next();
        if (!bag || !bag->is_universal(der::kSequence))
            return false;
        der::Reader f = der::Reader::children(b, *bag);
        const auto id = f.next();
        const auto value = f.next();
        if (!id || !value || !id->is_universal(der::kOid) || !value->is(der::kContext, 0))
            return false;
        std::optional<std::string> friendly, key_id;
        if (const auto attrs = f.next(); attrs && attrs->is_universal(der::kSet))
            read_attributes(b, *attrs, friendly, key_id);
        const std::string oid = oid_text(b, *id);
        if (oid == kOidKeyBag || oid == kOidShroudedKeyBag) { // counted, never parsed
            if (key_id && w.key_ids.size() < cd::kMaxCertsPerContainer)
                w.key_ids.push_back(*key_id);
            else
                w.keys_cut = true; // no localKeyID: no certificate can be matched to this key, so "none" is not proven
        } else if (oid == kOidSafeContentsBag) {
            w.nested = true;
        } else if (oid == kOidCertBag) {
            der::Reader cb = der::Reader::children(b, *value);
            const auto bag_value = cb.next();
            if (!bag_value || !bag_value->is_universal(der::kSequence))
                return false;
            der::Reader c = der::Reader::children(b, *bag_value);
            const auto cert_id = c.next();
            const auto cert_val = c.next();
            if (!cert_id || !cert_val || !cert_id->is_universal(der::kOid) || !cert_val->is(der::kContext, 0))
                return false;
            if (oid_text(b, *cert_id) != kOidX509Cert) {
                w.foreign = true; // an sdsi certificate: not an X.509 one, and said so
                continue;
            }
            der::Reader o = der::Reader::children(b, *cert_val);
            const auto octets = o.next();
            if (!octets || !octets->is_universal(der::kOctetString))
                return false;
            if (w.certs.size() >= max_certs) {
                w.capped = true;
                return true;
            }
            const auto der_bytes = der::content_of(b, *octets);
            w.certs.push_back({std::string(der_bytes.begin(), der_bytes.end()), std::move(friendly), std::move(key_id)});
        }
    }
    return true;
}

/// How the cipher of a safe is reached.
enum class PbeKind { supported, legacy_cipher, unsupported_kdf, unknown };

struct PbeInfo {
    PbeKind kind = PbeKind::unknown;
    std::uint64_t iterations = 0;
};

[[nodiscard]] constexpr bool is_legacy_pbe(int nid) noexcept {
    switch (nid) {
    case NID_pbe_WithSHA1And128BitRC4:
    case NID_pbe_WithSHA1And40BitRC4:
    case NID_pbe_WithSHA1And128BitRC2_CBC:
    case NID_pbe_WithSHA1And40BitRC2_CBC:
    case NID_pbeWithMD2AndDES_CBC:
    case NID_pbeWithMD5AndDES_CBC:
    case NID_pbeWithMD2AndRC2_CBC:
    case NID_pbeWithMD5AndRC2_CBC:
    case NID_pbeWithSHA1AndDES_CBC:
    case NID_pbeWithSHA1AndRC2_CBC: return true;
    default: return false;
    }
}

[[nodiscard]] inline std::uint64_t iterations_of(std::span<const unsigned char> b, const der::Tlv& integer) {
    const auto v = der::small_int(der::content_of(b, integer));
    return v && *v >= 0 ? static_cast<std::uint64_t>(*v) : UINT64_MAX; // a count that is not a plain number is over any bound
}

/// The algorithm NID of an algorithm identifier and its parameters as DER (empty when the parameters are not a
/// SEQUENCE).
[[nodiscard]] inline std::span<const unsigned char> alg_params(const X509_ALGOR* alg, int& nid) {
    const ASN1_OBJECT* obj = nullptr;
    int ptype = 0;
    const void* pval = nullptr;
    X509_ALGOR_get0(&obj, &ptype, &pval, alg);
    nid = obj ? OBJ_obj2nid(obj) : NID_undef;
    if (ptype != V_ASN1_SEQUENCE || pval == nullptr)
        return {};
    const auto* s = static_cast<const ASN1_STRING*>(pval);
    return {ASN1_STRING_get0_data(s), static_cast<std::size_t>(ASN1_STRING_length(s))};
}

/// The key function (first element) of a PBES2 or PBMAC1 parameter sequence: PBKDF2 gives its iteration count, read
/// before anything is derived; any other key function (scrypt, an unknown one) cannot have its cost read, so it is
/// `unsupported_kdf` and never run.
[[nodiscard]] inline PbeInfo keyfunc_info(std::span<const unsigned char> b, const std::optional<der::Tlv>& keyfunc) {
    PbeInfo info;
    if (!keyfunc || !keyfunc->is_universal(der::kSequence))
        return info;
    der::Reader k = der::Reader::children(b, *keyfunc);
    const auto kid = k.next();
    const auto kparams = k.next();
    if (!kid || !kid->is_universal(der::kOid))
        return info;
    if (oid_text(b, *kid) != kOidPbkdf2 || !kparams || !kparams->is_universal(der::kSequence)) {
        info.kind = PbeKind::unsupported_kdf;
        return info;
    }
    der::Reader kp = der::Reader::children(b, *kparams);
    const auto salt = kp.next(); // an OCTET STRING, or an algorithm identifier choice
    const auto iter = kp.next();
    if (salt && iter && iter->is_universal(der::kInteger)) {
        info.kind = PbeKind::supported;
        info.iterations = iterations_of(b, *iter);
    }
    return info;
}

/// The encryption scheme (second element) of a PBES2 parameter sequence: a cipher the default provider runs is
/// `supported`, one that needs the legacy provider is `legacy_cipher`, and any other (or an unreadable) scheme is
/// `unknown`, so it is never run.
[[nodiscard]] inline PbeKind pbes2_scheme_kind(std::span<const unsigned char> b, const std::optional<der::Tlv>& scheme) {
    if (!scheme || !scheme->is_universal(der::kSequence))
        return PbeKind::unknown;
    der::Reader s = der::Reader::children(b, *scheme);
    const auto id = s.next();
    if (!id || !id->is_universal(der::kOid))
        return PbeKind::unknown;
    const std::string oid = oid_text(b, *id);
    const auto in = [&](const auto& list) { return std::find(list.begin(), list.end(), oid) != list.end(); };
    if (in(kOidPbes2Legacy))
        return PbeKind::legacy_cipher;
    return in(kOidPbes2Supported) ? PbeKind::supported : PbeKind::unknown;
}

/// What a safe's encryption algorithm is and how many iterations its derivation runs, read from the structure
/// before anything is derived. PBES1 (PKCS#12 3DES) and PBES2 with PBKDF2 and a default-provider cipher are
/// supported; the legacy ciphers (PBES1 or a PBES2 encryption scheme) are named and never run, whatever key function
/// they pair with; scrypt, any other key function and any other scheme cannot be judged, so they are never run.
[[nodiscard]] inline PbeInfo pbe_info(const X509_ALGOR* alg) {
    int nid = NID_undef;
    const std::span<const unsigned char> b = alg_params(alg, nid);
    PbeInfo info;
    if (is_legacy_pbe(nid)) {
        info.kind = PbeKind::legacy_cipher;
        return info;
    }
    const auto params = der::read(b, 0, b.size());
    if (!params || !params->is_universal(der::kSequence))
        return info;
    der::Reader p = der::Reader::children(b, *params);
    if (nid == NID_pbe_WithSHA1And3_Key_TripleDES_CBC || nid == NID_pbe_WithSHA1And2_Key_TripleDES_CBC) {
        const auto salt = p.next();
        const auto iter = p.next();
        if (salt && iter && iter->is_universal(der::kInteger)) {
            info.kind = PbeKind::supported;
            info.iterations = iterations_of(b, *iter);
        }
    } else if (nid == NID_pbes2) {
        const PbeInfo kdf = keyfunc_info(b, p.next());
        const PbeKind scheme = pbes2_scheme_kind(b, p.next());
        if (scheme == PbeKind::legacy_cipher) {
            info.kind = scheme; // the cipher decides: it is reported as legacy whatever the key function is
        } else if (scheme == PbeKind::supported) {
            info = kdf;
        }
    }
    return info;
}

/// How a PKCS#12 MAC is derived and how many iterations that runs, read before the check. A PBMAC1 MAC (OpenSSL 3.4
/// and later) ignores MacData's own iteration field and derives with the PBKDF2 count inside its parameters, so that
/// count is the one admitted; a PBMAC1 key function that is not PBKDF2, or parameters that do not parse, is
/// never run. Every other MAC is the PKCS#12 key derivation, which runs MacData's count (1 when absent).
[[nodiscard]] inline PbeInfo mac_info(const PKCS12* p12) {
    const X509_ALGOR* alg = nullptr;
    const ASN1_INTEGER* iter = nullptr;
    PKCS12_get0_mac(nullptr, &alg, nullptr, &iter, p12);
    PbeInfo info;
    int nid = NID_undef;
    const std::span<const unsigned char> b = alg ? alg_params(alg, nid) : std::span<const unsigned char>{};
    if (nid == NID_pbmac1) {
        const auto params = der::read(b, 0, b.size());
        if (!params || !params->is_universal(der::kSequence))
            return info;
        der::Reader p = der::Reader::children(b, *params);
        return keyfunc_info(b, p.next());
    }
    info.kind = PbeKind::supported;
    if (iter == nullptr) {
        info.iterations = 1; // the default when the field is absent
    } else {
        const long n = ASN1_INTEGER_get(iter);
        info.iterations = n < 0 ? UINT64_MAX : static_cast<std::uint64_t>(n);
    }
    return info;
}

/// THE one PKCS#12 MAC derivation: budget first.
[[nodiscard]] inline KdfBudget::Verdict budgeted_verify_mac(KdfBudget& budget, PKCS12* p12, const char* pw,
                                                            std::uint64_t iterations, bool& matched) {
    matched = false;
    const KdfBudget::Verdict verdict = budget.admit(iterations);
    if (verdict != KdfBudget::Verdict::ok)
        return verdict;
    matched = PKCS12_verify_mac(p12, pw, pw ? -1 : 0) == 1;
    ERR_clear_error();
    return verdict;
}

/// THE one PKCS#12 safe decrypt: budget first, then the private context's `PKCS12_pbe_crypt_ex`. The plaintext is
/// copied into `scratch` and OpenSSL's copy is cleansed and freed at once. `decrypted` is false when OpenSSL could
/// not decrypt (a wrong password, a cipher it lacks).
[[nodiscard]] inline KdfBudget::Verdict budgeted_decrypt(KdfBudget& budget, OSSL_LIB_CTX* ctx, const PKCS7* safe,
                                                         std::uint64_t iterations, KdfBudget::Use use, const char* pw,
                                                         std::string& scratch, bool& decrypted) {
    decrypted = false;
    const KdfBudget::Verdict verdict = budget.admit(iterations, use);
    if (verdict != KdfBudget::Verdict::ok)
        return verdict;
    const PKCS7_ENC_CONTENT* enc = safe->d.encrypted->enc_data;
    const ASN1_OCTET_STRING* cipher = enc->enc_data;
    if (cipher == nullptr || cipher->length <= 0)
        return verdict;
    unsigned char* raw = nullptr;
    int plain_len = 0;
    const bool crypted = PKCS12_pbe_crypt_ex(enc->algorithm, pw, pw ? -1 : 0, cipher->data, cipher->length, &raw, &plain_len,
                                             /*en_de=*/0, ctx, nullptr) != nullptr;
    // OpenSSL's copy of the plaintext is cleansed and freed on every path from here, the copy below throwing included
    const std::unique_ptr<unsigned char, PlainDeleter> plain(raw, PlainDeleter{plain_len > 0 ? static_cast<std::size_t>(plain_len) : 0});
    if (crypted && plain && plain_len > 0) {
        scratch.assign(reinterpret_cast<const char*>(plain.get()), static_cast<std::size_t>(plain_len));
        decrypted = true;
    }
    ERR_clear_error();
    return verdict;
}

} // namespace detail

/// The certificates of a PKCS#12 file, or nullopt when `bytes` is not one. `scratch` holds each decrypted safe and is
/// zero on every exit. `operator_password` is the one delivered password, null when none was named or for a per-user scan root; it is tried first
/// and never copied. Every gap is a token of the closed coverage table:
///   keystore_locked          an encrypted safe no candidate password opened (its certificates are not read)
///   legacy_cipher_unavailable  a safe that needs the legacy provider, never decrypted
///   format_unsupported       a key function whose cost cannot be read, or an unknown cipher
///   kdf_over_bound           the budget refused a derivation (the file's walk ends there)
///   deadline_exceeded        the action's stop predicate ended the file's walk
///   unreadable_file          a structure that does not parse
///   walk_budget              more certificates than the cap
[[nodiscard]] inline std::optional<cd::ParsedFile> parse_pkcs12(std::string_view bytes, KdfBudget& budget,
                                                                std::string& scratch, const char* operator_password) {
    const cd::WipeOnExit wipe{scratch};
    if (bytes.empty() || bytes.size() > static_cast<std::size_t>(LONG_MAX))
        return std::nullopt;
    const std::unique_ptr<OSSL_LIB_CTX, detail::LibCtxDeleter> ctx(OSSL_LIB_CTX_new());
    if (!ctx)
        return std::nullopt;
    const unsigned char* in = reinterpret_cast<const unsigned char*>(bytes.data());
    const std::unique_ptr<PKCS12, detail::Pkcs12Deleter> p12(reinterpret_cast<PKCS12*>(
        ASN1_item_d2i_ex(nullptr, &in, static_cast<long>(bytes.size()), ASN1_ITEM_rptr(PKCS12), ctx.get(), nullptr)));
    ERR_clear_error();
    if (!p12)
        return std::nullopt;
    const std::unique_ptr<STACK_OF(PKCS7), detail::SafesDeleter> safes(PKCS12_unpack_authsafes(p12.get()));
    ERR_clear_error();
    cd::ParsedFile out;
    const auto gap = [&](std::string_view state, std::string_view reason) {
        cd::detail::push_unique(out.gaps, {std::string(state), std::string(reason)});
    };
    if (!safes) {
        gap("partial", "unreadable_file");
        return out;
    }

    // the password: the MAC says which candidate opens the file
    bool refused = false;
    const auto note_refusal = [&](KdfBudget::Verdict v) {
        refused = true;
        gap("partial", v == KdfBudget::Verdict::stopped ? "deadline_exceeded" : "kdf_over_bound");
    };
    const bool has_mac = PKCS12_mac_present(p12.get()) == 1;
    std::optional<OpenedWith> password; // the candidate that opens the safes, once known
    bool mac_unreadable = false;        // a MAC whose cost cannot be read: never run, so no password is picked
    if (has_mac) {
        const detail::PbeInfo mac = detail::mac_info(p12.get());
        mac_unreadable = mac.kind != detail::PbeKind::supported;
        if (mac_unreadable)
            gap("partial", "format_unsupported");
        for (const OpenedWith candidate : candidates(operator_password)) {
            if (mac_unreadable)
                break;
            bool matched = false;
            if (const auto v = detail::budgeted_verify_mac(budget, p12.get(), password_of(candidate, operator_password),
                                                           mac.iterations, matched);
                v != KdfBudget::Verdict::ok) {
                note_refusal(v);
                break;
            }
            if (matched) {
                password = candidate;
                break;
            }
        }
    }
    bool guessed = false; // no MAC: the candidates were tried once, on the first encrypted safe
    detail::SafeWalk walk;
    bool all_read = !refused;
    for (int i = 0; i < sk_PKCS7_num(safes.get()) && !refused && !walk.capped; ++i) {
        PKCS7* safe = sk_PKCS7_value(safes.get(), i);
        const int type = OBJ_obj2nid(safe->type);
        if (type == NID_pkcs7_data && safe->d.data != nullptr) {
            if (!detail::walk_safe_contents({safe->d.data->data, static_cast<std::size_t>(safe->d.data->length)}, walk,
                                            cd::kMaxCertsPerContainer)) {
                gap("partial", "unreadable_file");
                all_read = false;
            }
        } else if (type == NID_pkcs7_encrypted && safe->d.encrypted != nullptr && safe->d.encrypted->enc_data != nullptr) {
            const detail::PbeInfo info = detail::pbe_info(safe->d.encrypted->enc_data->algorithm);
            if (info.kind != detail::PbeKind::supported) {
                gap("partial", info.kind == detail::PbeKind::legacy_cipher ? "legacy_cipher_unavailable" : "format_unsupported");
                all_read = false;
                continue;
            }
            if (!password && (has_mac || guessed)) { // no candidate opens this file's safes
                gap("partial", mac_unreadable ? "format_unsupported" : "keystore_locked");
                all_read = false;
                continue;
            }
            bool opened = false;
            const std::span<const OpenedWith> tries = password ? std::span<const OpenedWith>(&*password, 1)
                                                               : candidates(operator_password);
            for (std::size_t t = 0; t < tries.size() && !opened; ++t) {
                // wipes what this attempt decrypted at the end of the attempt, on a break and on a throw: a shorter
                // plaintext next time would leave the tail of this one in the buffer, and the guard above wipes only
                // the size the buffer has at the end of the call
                const cd::WipeOnExit wipe_attempt{scratch};
                bool decrypted = false;
                const auto v = detail::budgeted_decrypt(budget, ctx.get(), safe, info.iterations,
                                                        t == 0 ? KdfBudget::Use::safe : KdfBudget::Use::check,
                                                        password_of(tries[t], operator_password), scratch, decrypted);
                if (v != KdfBudget::Verdict::ok) {
                    note_refusal(v);
                    all_read = false;
                    break;
                }
                // a fresh walk per attempt (a wrong password that half-parses never pollutes the file's walk), given
                // the certificate allowance the file has left
                detail::SafeWalk probe;
                if (decrypted && detail::walk_safe_contents({reinterpret_cast<const unsigned char*>(scratch.data()), scratch.size()},
                                                            probe, cd::kMaxCertsPerContainer - walk.certs.size())) {
                    opened = true;
                    if (!password)
                        password = tries[t];
                    walk.absorb(std::move(probe));
                }
            }
            guessed = guessed || !has_mac;
            if (!opened && !refused) {
                gap("partial", has_mac ? "unreadable_file" : "keystore_locked");
                all_read = false;
            }
        } else { // a safe of any other type (enveloped, signed, ...) is not read: the walk is not whole
            gap("partial", "format_unsupported");
            all_read = false;
        }
    }
    if (walk.capped) { // a certificate was left out, and so was whatever follows: nothing after the cap is known
        gap("partial", "walk_budget");
        all_read = false;
    }
    if (walk.nested || walk.foreign) {
        gap("partial", "format_unsupported");
        all_read = false;
    }

    const OpenedWith opened_with = password ? *password : OpenedWith::not_verified;
    std::size_t bag = 0; // the position of each certificate among the bags of the file, in file order
    for (detail::SafeCert& c : walk.certs) {
        cd::FileObject o;
        o.der.assign(c.der.begin(), c.der.end());
        o.offset.reset(); // a decrypted safe has no offset in the file
        o.index = bag++;
        o.props.push_back(text_prop("ks.opened_with", opened_token(opened_with)));
        if (c.friendly_name)
            o.props.push_back(text_prop("p12.friendly_name", *c.friendly_name));
        if (c.local_key_id) {
            o.props.push_back({"p12.local_key_id", ::yuzu::shared::cert::FieldType::bytes, *c.local_key_id,
                               c.local_key_id->size() / 2, false});
            if (std::ranges::find(walk.key_ids, *c.local_key_id) != walk.key_ids.end())
                o.key_association = "present";
        }
        if (o.key_association != "present" && all_read && !walk.keys_cut)
            o.key_association = "none"; // every safe was read and none holds a key for this certificate
        out.objects.push_back(std::move(o));
    }
    return out;
}

} // namespace yuzu::certificates_keystore
