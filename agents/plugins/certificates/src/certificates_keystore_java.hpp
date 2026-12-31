// certificates_keystore_java.hpp -- the JKS and JCEKS layout reader of the certificates `scan` action (ADR-3010),
// and the byte reader the BKS layout reader shares (certificates_keystore_bks.hpp).
//
// LAYOUT ONLY, NO CRYPTO, NO OPENSSL. The reader walks the entries and hands back views of the file's own bytes:
// the certificates (a trusted-certificate entry, and the public chain of a key entry), the range the integrity value
// covers and the stored value. Checking that value is the caller's (certificates_keystore_pkcs.hpp, the one file that
// owns libcrypto), so this header builds without OpenSSL and is fuzzed on its own (tests/fuzz/fuzz_cert_keystore.cpp).
// The layouts were not written from memory: they are the ones keytool and BouncyCastle write, read back from real
// fixtures (tests/unit/certificates_keystore_fixtures.hpp names the tool and command of each).
//
// A PRIVATE KEY IS NEVER PARSED OR RETURNED. A key entry's protected blob is skipped by its length and never
// inspected; what follows it, the certificate chain, is public. A JCEKS secret-key entry is a Java-serialised object
// whose length cannot be known without parsing it, so it ends the read (StoreEnd::unsupported_entry) with the entries
// before it kept.
//
// EVERY LENGTH IS CHECKED AGAINST THE BYTES THAT REMAIN BEFORE IT IS USED, and nothing is allocated from a count the
// file claims: a vector grows one certificate or one entry at a time, so a hostile entry count ends at the first read
// that runs off the end (StoreEnd::truncated). THE READ BUDGET (cert_budget.hpp) bounds the rest: each entry is one
// step and each certificate one admitted object, and a refusal (the one cap on certificates, the step limit, the
// action's stop or deadline) ends the read (StoreEnd::budget) with what was read kept; the reason is the budget's.
// An entry that holds no certificate is not kept: it costs a few bytes of file and a whole StoreEntry of memory, and
// nothing reads it, so memory follows the certificates the budget admitted and not the entry count the file claims.
//
// A CERTIFICATE OF ANOTHER TYPE than X.509 is skipped by its length and says so: CertTally::foreign, which the caller
// turns into `partial|format_unsupported`, so a file holding only such certificates is never a clean empty answer.
#pragma once

#include <cert_budget.hpp>
#include <cert_der.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_keystore {

/// One certificate of a keystore: a view of the file's bytes, and where they start.
struct StoreCert {
    std::uint64_t offset = 0;
    std::span<const unsigned char> der;
};

/// One entry of a keystore. A key entry carries its public chain; its key was skipped.
struct StoreEntry {
    std::string alias;
    bool key_entry = false;
    std::vector<StoreCert> certs;
};

/// Why a read of a keystore ended.
enum class StoreEnd {
    complete,          ///< every entry read and the trailing integrity value present
    truncated,         ///< a length or count ran past the bytes that remain
    unsupported_entry, ///< an entry whose layout is not read (a JCEKS secret key, an unknown tag)
    budget,            ///< the read budget refused (the cap on certificates, the steps, the stop or the deadline)
};

/// What the certificates of one file have come to so far.
struct CertTally {
    bool capped = false;    ///< the budget refused a certificate
    bool foreign = false;   ///< a certificate of another type was skipped
};

namespace detail {

/// A big-endian reader over a span. A read past the end returns zero and clears `ok()`: it never reads outside.
class ByteReader {
public:
    explicit ByteReader(std::span<const unsigned char> b) noexcept : b_(b) {}

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] std::size_t pos() const noexcept { return pos_; }
    [[nodiscard]] std::size_t remaining() const noexcept { return b_.size() - pos_; }

    [[nodiscard]] std::uint64_t be(std::size_t n) noexcept {
        if (n > remaining()) {
            ok_ = false;
            pos_ = b_.size();
            return 0;
        }
        std::uint64_t v = 0;
        for (std::size_t i = 0; i < n; ++i)
            v = (v << 8) | b_[pos_ + i];
        pos_ += n;
        return v;
    }
    [[nodiscard]] std::uint8_t u8() noexcept { return static_cast<std::uint8_t>(be(1)); }
    [[nodiscard]] std::uint32_t u32() noexcept { return static_cast<std::uint32_t>(be(4)); }
    [[nodiscard]] std::uint64_t u64() noexcept { return be(8); }

    /// The next `n` bytes as a view; empty and `ok() == false` when fewer remain. `n` is judged against what
    /// remains before the slice is made.
    [[nodiscard]] std::span<const unsigned char> take(std::uint64_t n) noexcept {
        if (n > remaining()) {
            ok_ = false;
            pos_ = b_.size();
            return {};
        }
        const auto out = b_.subspan(pos_, static_cast<std::size_t>(n));
        pos_ += static_cast<std::size_t>(n);
        return out;
    }

    /// A Java `writeUTF` string: a two-byte length and that many bytes (modified UTF-8). Text that is not valid
    /// UTF-8 (a NUL written as C0 80, a surrogate pair) is kept as `#` and its hex, never passed on as text.
    [[nodiscard]] std::string utf() {
        const auto n = be(2);
        const auto bytes = take(n);
        if (!ok_)
            return {};
        const bool valid = ::yuzu::shared::cert::der::valid_utf8(bytes);
        return valid ? std::string(bytes.begin(), bytes.end()) : "#" + ::yuzu::shared::cert::der::hex(bytes);
    }

private:
    std::span<const unsigned char> b_;
    std::size_t pos_ = 0;
    bool ok_ = true;
};

/// What one certificate record came to. No certificate and neither flag set: the read ran off the end.
struct CertRead {
    std::optional<StoreCert> cert;
    bool foreign = false; ///< a certificate of another type was skipped
    bool capped = false;  ///< the budget refused the certificate
};

/// A certificate as the Java layouts write it: its type name, a four-byte length and the bytes. Only an X.509
/// certificate is taken; another type is skipped by its length. An X.509 certificate is one object of `budget`,
/// charged with its octets.
[[nodiscard]] inline CertRead read_cert(ByteReader& r, bool typed, ::yuzu::shared::cert::Budget& budget) {
    const bool x509 = !typed || r.utf() == "X.509";
    const std::size_t at = r.pos();
    const auto der = r.take(r.u32());
    if (!r.ok())
        return {};
    if (!x509)
        return {.foreign = true};
    if (!budget.admit_object(der.size()))
        return {.capped = true};
    return {.cert = StoreCert{at + 4, der}};
}

} // namespace detail

/// A JKS or JCEKS file read as far as its layout allows.
struct JavaStore {
    bool jceks = false;
    std::vector<StoreEntry> entries;
    StoreEnd end = StoreEnd::complete;
    CertTally tally;
    /// What the trailing SHA-1 covers (everything before it, after the password and the fixed salt string) and the
    /// stored value. Empty unless the whole file read: a file that did not is never verified.
    std::span<const unsigned char> signed_part;
    std::span<const unsigned char> digest;
};

inline constexpr std::size_t kJavaDigestBytes = 20;

/// The four leading bytes of a JKS file and of a JCEKS file: the one spelling, read by the layout reader and by the
/// scan's format sniff.
inline constexpr std::string_view kJksMagic = "\xFE\xED\xFE\xED";
inline constexpr std::string_view kJceksMagic = "\xCE\xCE\xCE\xCE";

/// The layout of a JKS or JCEKS file; nullopt when `bytes` is neither or its version is not 1 or 2.
[[nodiscard]] inline std::optional<JavaStore> read_java_store(std::span<const unsigned char> bytes,
                                                              ::yuzu::shared::cert::Budget& budget) {
    detail::ByteReader r(bytes);
    const auto lead = r.take(4);
    const std::string_view magic(reinterpret_cast<const char*>(lead.data()), lead.size());
    if (!r.ok() || (magic != kJksMagic && magic != kJceksMagic))
        return std::nullopt;
    const auto version = r.u32();
    const auto count = r.u32();
    if (!r.ok() || (version != 1 && version != 2))
        return std::nullopt;
    JavaStore out;
    out.jceks = magic == kJceksMagic;
    const bool typed = version == 2; // version 1 has no certificate type name: X.509 is implied
    for (std::uint32_t i = 0; i < count; ++i) {
        if (!budget.step()) {
            out.end = StoreEnd::budget;
            return out;
        }
        const auto tag = r.u32();
        StoreEntry entry;
        entry.alias = r.utf();
        (void)r.u64(); // the entry's date
        if (!r.ok()) {
            out.end = StoreEnd::truncated;
            return out;
        }
        const auto take_cert = [&] {
            const auto got = detail::read_cert(r, typed, budget);
            if (got.cert)
                entry.certs.push_back(*got.cert);
            out.tally.foreign |= got.foreign;
            out.tally.capped |= got.capped;
        };
        if (tag == 1) { // a private key entry: the protected key is skipped by its length, the chain is public
            entry.key_entry = true;
            (void)r.take(r.u32());
            const auto chain = r.u32();
            for (std::uint32_t c = 0; c < chain && r.ok() && !out.tally.capped; ++c)
                take_cert();
        } else if (tag == 2) { // a trusted certificate
            take_cert();
        } else { // a JCEKS secret key (a serialised object of unknown length), or a tag nothing writes
            out.end = StoreEnd::unsupported_entry;
            return out;
        }
        if (!r.ok()) {
            out.end = StoreEnd::truncated;
            return out;
        }
        if (!entry.certs.empty())
            out.entries.push_back(std::move(entry));
        if (out.tally.capped) {
            out.end = StoreEnd::budget;
            return out;
        }
    }
    if (r.remaining() != kJavaDigestBytes) { // trailing bytes, or no digest: the file is not whole
        out.end = StoreEnd::truncated;
        return out;
    }
    out.signed_part = bytes.first(bytes.size() - kJavaDigestBytes);
    out.digest = bytes.last(kJavaDigestBytes);
    return out;
}

} // namespace yuzu::certificates_keystore
