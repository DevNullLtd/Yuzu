#pragma once

// cert_x509.hpp -- pure, in-process X.509 certificate parsing via
// libcrypto (OpenSSL). No filesystem access, no subprocess execution: every
// function here operates only on already-in-memory PEM/DER bytes handed in
// by the caller. certificates_plugin.cpp owns all the I/O (the Linux PEM
// file read, the macOS SecItem DER fetch) and hands this header the raw
// bytes; that split is what makes this header directly unit-testable
// (tests/unit/test_cert_x509.cpp) without a filesystem or a
// keychain.
//
// This replaces the `openssl x509 ...` subprocess call on Linux and backs
// the macOS SecItem DER decode path (certificates_plugin.cpp's list/details
// for System.keychain and SystemRootCertificates.keychain -- see the plugin
// file's own comments). It deliberately does NOT touch the macOS
// login-keychain path, which stays on its existing `security
// find-certificate` + certificates_macos_parsers.hpp combined-output parse
// (a rung-2 pre-split argv through the bounded subprocess runner since
// #3406 -- no shell; registered as Decision-1 sinks
// `certificates/list_certs_macos#1` / `certificates/details_cert_macos#1` in
// docs/agent-spawn-sink-manifest.md).
//
// Every field-extraction recipe below is EMPIRICALLY PINNED against the
// verified host OpenSSL 3.6.2 at /opt/homebrew/opt/openssl@3/bin/openssl
// (the system /usr/bin/openssl on this host is LibreSSL 3.3.6 and was NOT
// used to derive any of these strings) -- tests/unit/test_cert_x509.cpp
// records, for every vector, the exact generating command and the exact
// `openssl x509 -noout -subject -issuer -serial -fingerprint -sha1 -ext
// keyUsage` output each recipe is asserted against. Do not substitute a
// plausible-looking alternative API (e.g. XN_FLAG_ONELINE for the name
// printer, or ASN1_INTEGER_to_BN+BN_bn2hex for the serial) without
// re-verifying parity -- see the doc comment on each extractor below for
// exactly what was ruled out and why.
//
// Every OpenSSL object below is RAII-owned (BioPtr/X509Ptr, unique_ptr with
// a custom deleter) -- no manual _free() call on any path, success or
// error. Garbage/truncated input is handled by treating a failed
// PEM_read_bio_X509/d2i_X509 call as "no more certificates here", never a
// thrown exception.

// DECODE (decode_x509, at the end): the lossless reading the `discover` action reports. The DER walk of
// agents/shared/cert_der.hpp reads every value and its span; libcrypto is asked three things only: does
// d2i_X509 accept the object, do its structures (version, serial, validity, extension count) agree with the
// walk, and what are the SHA-1 and MD5 digests and the OpenSSL name hashes. Disagreement or a rejection is
// decode `failed` with a note, never a silently trusted walk. No text printer of libcrypto is used.

// Include order per docs/cpp-conventions.md: STL -> third-party -> project.
#include <climits>
#include <cstddef>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <cert_object.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace yuzu::cert_x509 {

/// One certificate's worth of operator-visible fields, in the exact shape
/// certificates_plugin.cpp's CertRecord expects to adopt them into. Every
/// field defaults to this header's own honest sentinel ("(unknown)"/
/// "(none)") so a caller that only partially fills a CertFields (it
/// shouldn't -- extract_all() below always sets every field) still gets a
/// defined value rather than an empty string.
struct CertFields {
    std::string subject = "(unknown)";
    std::string issuer = "(unknown)";
    std::string not_before = "(unknown)";
    std::string not_after = "(unknown)";
    std::string serial = "(unknown)";
    std::string thumbprint = "(unknown)";
    std::string key_usage = "(none)";
};

namespace detail {

struct BioDeleter {
    void operator()(BIO* b) const noexcept {
        if (b)
            BIO_free(b);
    }
};
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

/// The PEM password callback of every read here, and it refuses. A null callback makes OpenSSL ask the terminal or
/// standard input for a passphrase when a block carries an encryption header; this code has no passphrase and no one
/// to ask, so such a block fails to read (tests/test_certificates_no_key_material.py pins the callback on every read).
inline int refuse_pem_password(char*, int, int, void*) noexcept {
    return 0;
}

struct X509Deleter {
    void operator()(X509* x) const noexcept {
        if (x)
            X509_free(x);
    }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

/// Left-trim ASCII spaces/tabs and drop a trailing '\r' -- mirrors
/// certificates_macos_parsers.hpp's strip_leading_blank plus the extra
/// carriage-return strip a BIO_new(BIO_s_mem()) line may carry.
inline std::string trim_line(std::string s) {
    std::size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
        ++i;
    s.erase(0, i);
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n'))
        s.pop_back();
    return s;
}

/// subject/issuer: X509_NAME_print_ex with XN_FLAG_SEP_CPLUS_SPC |
/// ASN1_STRFLGS_UTF8_CONVERT -- get_nameopt()'s exact flag combination, i.e.
/// the `openssl x509 -noout -subject` CLI's OWN default rendering. Verified
/// (test_cert_x509.cpp) to print `C=GB, O=Yuzu, Inc., CN=t+e` for a
/// subject that XN_FLAG_ONELINE would print as
/// `C = GB, O = "Yuzu, Inc.", CN = "t+e"` and XN_FLAG_RFC2253 would print
/// (reversed AND escaped) as `CN=t\+e,O=Yuzu\, Inc.,C=GB` -- neither of
/// those, nor X509_NAME_oneline, is an acceptable substitute: this is an
/// operator-visible output contract, not a free choice of "a" name
/// renderer. The trailing strip below is defensive (this rendering has no
/// leading space in practice, unlike the old `subject=<space>...` subprocess
/// line it replaces) -- kept for parity with that old code's own strip.
inline std::string extract_name(const X509_NAME* name) {
    if (!name)
        return "(unknown)";
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio)
        return "(unknown)";
    if (X509_NAME_print_ex(bio.get(), name, 0,
                            XN_FLAG_SEP_CPLUS_SPC | ASN1_STRFLGS_UTF8_CONVERT) < 0)
        return "(unknown)";
    char* data = nullptr;
    long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data)
        return "(unknown)";
    std::string s(data, static_cast<std::size_t>(len));
    while (!s.empty() && s.front() == ' ')
        s.erase(s.begin());
    return s;
}

/// not_before/not_after: ASN1_TIME_to_tm then a plain YYYY-MM-DD format --
/// the in-process equivalent of the old code's `-dateopt iso_8601` substr(10)
/// result. tm_year is years-since-1900 and tm_mon is 0-based per <ctime>
/// convention; both are corrected here. The old code's OTHER fallback (a raw
/// `notBefore=<RFC-822-ish date>` string) only fired when a SECOND openssl
/// subprocess call failed -- there is no in-process analogue to "the second
/// of two calls disagreeing", so any ASN1_TIME_to_tm failure here goes
/// straight to "(unknown)" rather than trying to reproduce that fallback.
inline std::string extract_date(const ASN1_TIME* t) {
    if (!t)
        return "(unknown)";
    struct tm tm_val {};
    if (ASN1_TIME_to_tm(t, &tm_val) != 1)
        return "(unknown)";
    return std::format("{:04d}-{:02d}-{:02d}", tm_val.tm_year + 1900, tm_val.tm_mon + 1,
                        tm_val.tm_mday);
}

/// serial: i2a_ASN1_INTEGER, NOT ASN1_INTEGER_to_BN + BN_bn2hex. Both render
/// identically for every serial that survives d2i (OpenSSL's ASN1 INTEGER
/// decoder strips the DER sign-disambiguation leading 0x00 byte on decode,
/// so a "padded" positive serial's in-memory ASN1_INTEGER never actually
/// retains that byte either way -- verified empirically against this header's
/// own decode path, not assumed) EXCEPT for the serial value zero: i2a
/// prints the single content byte 0x00 as the byte-pair "00", while
/// ASN1_INTEGER_to_BN's BIGNUM normalizes a zero magnitude to nothing and
/// BN_bn2hex prints just "0" -- a real, empirically-confirmed divergence
/// (see test_cert_x509.cpp's serial-zero vector) between the two
/// APIs that i2a_ASN1_INTEGER's byte-pair rendering avoids. i2a also handles
/// a negative serial's sign (a literal '-' prefix) the same way BN_bn2hex
/// would -- prints unchanged for that case -- so the only vector that
/// actually needs to pin i2a over BN is the zero-value one.
inline std::string extract_serial(const ASN1_INTEGER* serial) {
    if (!serial)
        return "(unknown)";
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio)
        return "(unknown)";
    if (i2a_ASN1_INTEGER(bio.get(), serial) < 0)
        return "(unknown)";
    char* data = nullptr;
    long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data)
        return "(unknown)";
    return std::string(data, static_cast<std::size_t>(len));
}

/// thumbprint: X509_digest(x, EVP_sha1(), ...) rendered as uppercase hex with
/// no separators -- parity with the old colon-stripped
/// `-fingerprint -sha1` subprocess output. EVP recipe precedent:
/// agents/plugins/procfetch/src/procfetch_plugin.cpp:79-115 (there via
/// EVP_MD_CTX for a whole-file digest; here X509_digest is the one-call
/// libcrypto convenience wrapper for hashing a certificate's own DER
/// encoding, so no separate EVP_MD_CTX/BIO plumbing is needed).
inline std::string extract_thumbprint(X509* x) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (X509_digest(x, EVP_sha1(), md, &len) != 1)
        return "(unknown)";
    std::string hex;
    hex.reserve(static_cast<std::size_t>(len) * 2);
    for (unsigned int i = 0; i < len; ++i)
        hex += std::format("{:02X}", md[i]);
    return hex;
}

/// key_usage: X509_get_ext_by_NID(x, NID_key_usage, -1) locates the
/// extension (absent -> "(none)"; verified: `openssl x509 -ext keyUsage`
/// writes "No extensions in certificate" to STDERR, which the old
/// `2>/dev/null` subprocess call discarded, leaving an empty captured
/// stdout and hence the old code's "(none)" branch). When present,
/// X509V3_EXT_print(bio, ext, 0, 0) is the SAME routine the CLI's `-ext`/
/// `-text` extension printers call, so no hand-written bit-name table can
/// drift from it. Verified (test_cert_x509.cpp) that
/// X509V3_EXT_print's own output is JUST the value line(s) -- no
/// "X509v3 Key Usage:"/"critical" header, that header is added by a
/// different, higher-level caller the CLI uses (X509V3_extensions_print),
/// which this header deliberately does not call. The old code's line
/// selection (split into lines, left-trim each, skip any line containing
/// "X509v3" or "critical", take the LAST remaining non-empty line) is
/// applied VERBATIM anyway: it is a no-op filter on output that never
/// contains those substrings, so it stays correct if a future OpenSSL
/// version's X509V3_EXT_print ever changes to include its own header again.
inline std::string extract_key_usage(X509* x) {
    int idx = X509_get_ext_by_NID(x, NID_key_usage, -1);
    if (idx < 0)
        return "(none)";
    X509_EXTENSION* ext = X509_get_ext(x, idx);
    if (!ext)
        return "(none)";
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio)
        return "(none)";
    if (X509V3_EXT_print(bio.get(), ext, 0, 0) <= 0)
        return "(none)";
    char* data = nullptr;
    long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data)
        return "(none)";
    std::string text(data, static_cast<std::size_t>(len));

    std::istringstream iss(text);
    std::string raw_line;
    std::string last_line;
    while (std::getline(iss, raw_line)) {
        auto line = trim_line(std::move(raw_line));
        if (!line.empty() && line.find("X509v3") == std::string::npos &&
            line.find("critical") == std::string::npos) {
            last_line = line;
        }
    }
    return last_line.empty() ? "(none)" : last_line;
}

/// Extract every field for one already-parsed X509*. Always sets every
/// CertFields member (never leaves a partial/default-constructed field for
/// a certificate that parsed successfully as an X509 object) -- an
/// individual field's own extractor falls back to "(unknown)"/"(none)" only
/// for a failure WITHIN that field's own extraction, never for the whole
/// certificate.
inline CertFields extract_all(X509* x) {
    CertFields f;
    f.subject = extract_name(X509_get_subject_name(x));
    f.issuer = extract_name(X509_get_issuer_name(x));
    f.not_before = extract_date(X509_get0_notBefore(x));
    f.not_after = extract_date(X509_get0_notAfter(x));
    f.serial = extract_serial(X509_get_serialNumber(x));
    f.thumbprint = extract_thumbprint(x);
    f.key_usage = extract_key_usage(x);
    return f;
}

} // namespace detail

/// Parse EVERY certificate in `pem`, in file order, via BIO_new_mem_buf
/// (a read-only view over the caller's own bytes -- no copy, no filesystem)
/// feeding a PEM_read_bio_X509 loop that keeps reading until a call fails
/// (end of valid PEM blocks reached, or the remaining bytes aren't a valid
/// PEM certificate at all). Garbage input, a truncated PEM block, or an
/// empty string all yield an empty vector -- PEM_read_bio_X509 failing on
/// its FIRST call ends the loop before anything is pushed -- never a thrown
/// exception. Whether a caller must restrict itself to only the first
/// returned certificate (cardinality parity with the replaced
/// `openssl x509 -in <file>`, which reads only the first PEM block in a
/// file) is the CALLER's decision, not this function's -- see
/// certificates_plugin.cpp's first_cert_of_file() helper.
inline std::vector<CertFields> parse_pem_certs(std::string_view pem) {
    std::vector<CertFields> out;
    if (pem.empty() || pem.size() > static_cast<std::size_t>(INT_MAX))
        return out;
    detail::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio)
        return out;
    for (;;) {
        detail::X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, detail::refuse_pem_password, nullptr));
        if (!cert) {
            ERR_clear_error(); // expected EOF/no-start-line failure
            break;
        }
        out.push_back(detail::extract_all(cert.get()));
    }
    return out;
}

/// Parse EXACTLY ONE DER-encoded certificate (the macOS SecItem path: each
/// SecCertificateCopyData result is one certificate's raw DER, never a PEM
/// stream) via d2i_X509. std::nullopt for empty input, a decode failure, or
/// anything that isn't a valid single DER certificate -- never a thrown
/// exception.
///
/// "Exactly one" is ENFORCED, not merely documented. d2i_X509 decodes the
/// FIRST DER object it finds and advances `p` past just that object; it does
/// not care what follows. Discarding that cursor (as this function first did)
/// meant a buffer holding a valid certificate followed by arbitrary trailing
/// bytes -- or two concatenated certificates -- was accepted, and the caller
/// silently got only the first one while believing the whole buffer had been
/// validated. That contradicted this function's own "a valid single DER
/// certificate" contract, so the cursor is now checked against the end of the
/// span and any unconsumed tail is a rejection.
///
/// This cannot change the behaviour of the production caller: SecItem hands
/// over exactly one certificate's DER per SecCertificateCopyData result, so
/// the cursor always lands precisely on the end. It closes the contract for
/// every FUTURE caller, where a framed or concatenated buffer is the
/// realistic input.
inline std::optional<CertFields> parse_der_cert(std::span<const unsigned char> der) {
    if (der.empty() || der.size() > static_cast<std::size_t>(LONG_MAX))
        return std::nullopt;
    const unsigned char* p = der.data();
    detail::X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
    if (!cert) {
        ERR_clear_error();
        return std::nullopt;
    }
    if (p != der.data() + der.size()) {
        // A valid certificate, but not the WHOLE input -- reject rather than
        // silently authenticate a prefix of a buffer the caller handed over
        // as one certificate. No OpenSSL error was queued (the decode itself
        // succeeded), so there is nothing to ERR_clear_error() here.
        return std::nullopt;
    }
    return detail::extract_all(cert.get());
}

/// The lowercase hex of `md` over `der`; nullopt when the digest is not available (MD5 is absent under a FIPS provider).
[[nodiscard]] inline std::optional<std::string> digest_hex(const EVP_MD* md, std::span<const unsigned char> der) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    if (md == nullptr || EVP_Digest(der.data(), der.size(), out, &len, md, nullptr) != 1) {
        ERR_clear_error();
        return std::nullopt;
    }
    return yuzu::shared::cert::der::hex({out, len});
}

namespace detail {

[[nodiscard]] inline std::int64_t floor_div(std::int64_t a, std::int64_t b) noexcept {
    const std::int64_t q = a / b;
    return (a % b != 0 && ((a < 0) != (b < 0))) ? q - 1 : q;
}

} // namespace detail

/// The OpenSSL trust auxiliary data of a TRUSTED CERTIFICATE block's decoded body (the certificate followed by
/// its trust record): `openssl.aux.trust` and `openssl.aux.reject` (a purpose OID each) and `openssl.aux.alias`.
/// Empty when the body carries none or d2i_X509_AUX does not accept it. Nothing here opens a key.
[[nodiscard]] inline std::vector<yuzu::shared::cert::Prop> decode_trust_aux(std::span<const unsigned char> body) {
    namespace sc = yuzu::shared::cert;
    std::vector<sc::Prop> out;
    if (body.empty() || body.size() > static_cast<std::size_t>(LONG_MAX))
        return out;
    const unsigned char* p = body.data();
    detail::X509Ptr x(d2i_X509_AUX(nullptr, &p, static_cast<long>(body.size())));
    if (!x) {
        ERR_clear_error();
        return out;
    }
    const auto objects = [&](STACK_OF(ASN1_OBJECT) * stack, const char* key) {
        for (int i = 0; stack != nullptr && i < sk_ASN1_OBJECT_num(stack); ++i) {
            char buf[256];
            if (OBJ_obj2txt(buf, sizeof buf, sk_ASN1_OBJECT_value(stack, i), 1) > 0) {
                const std::size_t n = std::char_traits<char>::length(buf);
                out.push_back({key, sc::FieldType::oid, std::string(buf, n), n, false});
            }
        }
    };
    objects(X509_get0_trust_objects(x.get()), "openssl.aux.trust");
    objects(X509_get0_reject_objects(x.get()), "openssl.aux.reject");
    int len = 0;
    if (const unsigned char* alias = X509_alias_get0(x.get(), &len); alias != nullptr && len > 0) {
        const std::size_t n = static_cast<std::size_t>(len);
        out.push_back({"openssl.aux.alias", sc::FieldType::text,
                       std::string(reinterpret_cast<const char*>(alias), (std::min)(n, std::size_t{65536})), n, n > 65536});
    }
    return out;
}

/// The lossless decode of one DER certificate: its identity, the common columns, every field, extension
/// record, name attribute and alternative name, with the Span of each value inside `der`, and the derived
/// values (validity and self-signed always; age and time to expiry only with `as_of`, a Unix time).
/// Never throws. decode is `ok` only when the walk completed, d2i_X509 accepted the object and its
/// structures agree with the walk; otherwise `failed`, with notes that say which, and everything read up
/// to the failure is still returned. An unparseable time is "unknown", never valid.
[[nodiscard]] inline yuzu::shared::cert::ObjectRecord decode_x509(std::span<const unsigned char> der,
                                                                  std::optional<std::int64_t> as_of) {
    namespace sc = yuzu::shared::cert;
    sc::ObjectRecord rec;
    rec.id = sc::object_id(der);
    sc::CertWalk w = sc::walk_certificate(der);
    rec.notes = std::move(w.notes);
    const auto note = [&rec](std::string_view n) {
        if (std::ranges::find(rec.notes, n) == rec.notes.end())
            rec.notes.emplace_back(n);
    };

    // libcrypto: acceptance and the cross-check of its structures against the walk
    bool accepted = false;
    bool agrees = true;
    detail::X509Ptr x;
    if (!der.empty() && der.size() <= static_cast<std::size_t>(LONG_MAX)) {
        const unsigned char* p = der.data();
        x.reset(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
        accepted = x != nullptr;
        if (!accepted)
            ERR_clear_error();
    }
    const auto field_value = [&w](std::string_view key) -> const sc::Field* {
        for (const auto& f : w.fields)
            if (f.key == key)
                return &f;
        return nullptr;
    };
    if (accepted && w.complete) {
        if (const auto* v = field_value("x509.version"); !v || v->value != std::to_string(X509_get_version(x.get()) + 1))
            agrees = false;
        if (X509_get_ext_count(x.get()) != static_cast<int>(w.exts.size()))
            agrees = false;
        const ASN1_INTEGER* serial = X509_get0_serialNumber(x.get());
        if (serial && serial->type != V_ASN1_NEG_INTEGER) {
            const auto* sf = field_value("x509.serial.raw");
            // the walk's text is the hex of the encoded content; its leading 00 pairs are padding, so the two
            // agree when libcrypto's magnitude hex equals it with those dropped
            std::string_view mine = sf ? std::string_view(sf->value) : std::string_view{};
            while (mine.starts_with("00"))
                mine.remove_prefix(2);
            const auto mag = sc::der::magnitude(std::span<const unsigned char>(
                serial->data, static_cast<std::size_t>(serial->length)));
            if (sc::der::hex(mag) != mine)
                agrees = false;
        }
        const auto time_matches = [&](const ASN1_TIME* t, std::string_view key) {
            const auto* rf = field_value(key);
            if (!t || !rf)
                return false;
            const auto* data = ASN1_STRING_get0_data(t);
            return std::string_view(reinterpret_cast<const char*>(data), static_cast<std::size_t>(ASN1_STRING_length(t))) ==
                   rf->value;
        };
        const auto printable = [&](std::string_view key) {
            const auto* rf = field_value(key);
            return rf && !rf->value.starts_with("#");
        };
        if (printable("x509.not_before.raw") && !time_matches(X509_get0_notBefore(x.get()), "x509.not_before.raw"))
            agrees = false;
        if (printable("x509.not_after.raw") && !time_matches(X509_get0_notAfter(x.get()), "x509.not_after.raw"))
            agrees = false;
    }
    if (!accepted)
        note("libcrypto_rejected");
    if (!w.framed || !w.complete) {
        note("walk_incomplete");
        if (!w.error.empty())
            note("walk_stopped:" + w.error);
    }
    if (!agrees)
        note("walk_mismatch");
    rec.decode = (accepted && agrees && w.framed && w.complete) ? sc::DecodeStatus::ok : sc::DecodeStatus::failed;
    // a BER certificate the definite-length reader cannot frame is still one when libcrypto parses it as X.509;
    // d2i_X509 accepts no key structure
    rec.walked_as_object = w.certificate_shaped() || accepted;

    // the common columns
    rec.subject = w.subject;
    rec.issuer = w.issuer;
    rec.not_before = w.not_before;
    rec.not_after = w.not_after;
    rec.key_alg = w.key_alg_name;
    rec.sig_alg = w.sig_alg_name;
    rec.key_bits = w.key_bits;
    rec.exts = std::move(w.exts);
    rec.names = std::move(w.names);
    rec.sans = std::move(w.sans);
    rec.fields = std::move(w.fields);

    // computed values: no span
    const auto add = [&rec](std::string key, sc::FieldType t, std::string value) {
        rec.fields.push_back({std::move(key), t, std::move(value), std::nullopt});
    };
    add("x509.sha256", sc::FieldType::text, rec.id);
    if (auto h = digest_hex(EVP_sha1(), der))
        add("x509.sha1", sc::FieldType::text, *h);
    if (auto h = digest_hex(EVP_md5(), der))
        add("x509.md5", sc::FieldType::text, *h);
    else
        note("md5_unavailable");
    if (x) {
        add("x509.subject_hash", sc::FieldType::text, std::format("{:08x}", X509_subject_name_hash(x.get())));
        add("x509.issuer_hash", sc::FieldType::text, std::format("{:08x}", X509_issuer_name_hash(x.get())));
    }
    constexpr std::int64_t kDay = 86400;
    // whole days from one epoch to another, or nothing when either time did not parse
    const auto days = [](std::optional<std::int64_t> from, std::optional<std::int64_t> to) -> std::optional<std::int64_t> {
        if (!from || !to)
            return std::nullopt;
        return detail::floor_div(*to - *from, kDay);
    };
    const auto number_or_unknown = [&add](const char* key, std::optional<std::int64_t> v) {
        if (v)
            add(key, sc::FieldType::integer, std::to_string(*v));
        else
            add(key, sc::FieldType::text, "unknown");
    };
    number_or_unknown("x509.validity_days", days(w.not_before_epoch, w.not_after_epoch));
    add("x509.self_signed", sc::FieldType::boolean, w.self_issued ? "true" : "false");
    if (as_of) {
        number_or_unknown("x509.age_days", days(w.not_before_epoch, as_of));
        number_or_unknown("x509.expires_in_days", days(as_of, w.not_after_epoch));
    }
    return rec;
}

} // namespace yuzu::cert_x509
