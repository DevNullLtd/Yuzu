// certificates_keystore_pkcs.hpp -- the PKCS#7 reader of the certificates `scan` action (ADR-3010): the
// certificates of a PKCS#7 SignedData (a `.p7b`, `.p7c` or Authenticode `.spc` file, DER or PEM), through
// OpenSSL's d2i_PKCS7, which also reads the BER many exporters write.
//
// CERTIFICATES ONLY. A certificate is taken from the SignedData's certificate set and handed on as the exact
// encoding OpenSSL keeps for it; a PKCS#7 of any other type (data, enveloped, encrypted), and one OpenSSL cannot
// read, is not a certificate carrier and is the caller's `format_unsupported`. No signer, no signature, no CRL and
// no key is read, so there is nothing in this file to open a private key with. This is the one file where the
// PKCS#7 entry points are allowed (tests/test_certificates_no_key_material.py names them).
//
// BOUNDS. At most kMaxCertsPerContainer certificates are taken from one file; past it the file is partial with
// `walk_budget`. The input is already bounded by the file window, so nothing here allocates from a length the
// bytes claim.
#pragma once

#include "certificates_discover.hpp"

#include <base64.hpp>

#include <openssl/err.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::certificates_keystore {

namespace cd = ::yuzu::certificates_discover;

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
        if (use == Use::safe)
            ++safes_;
        return Verdict::ok;
    }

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
    std::optional<Verdict> refused_;
};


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
        unsigned char* der = nullptr;
        const int len = i2d_X509(sk_X509_value(certs, i), &der);
        if (len <= 0 || der == nullptr) {
            cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
            continue;
        }
        cd::FileObject o;
        o.der.assign(der, der + len);
        o.offset = offset;
        OPENSSL_free(der);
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

} // namespace yuzu::certificates_keystore
