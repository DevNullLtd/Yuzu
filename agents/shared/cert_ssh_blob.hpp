#pragma once

// cert_ssh_blob.hpp -- the SSH public key and certificate decoder, the authorized_keys options grammar, the
// one-key-per-line reader and the known_hosts line prefix reader. Header-only and portable; no file I/O, no
// subprocess, no OS header. Shared with the certificates plugin; remote_access_audit_keys_parsers.hpp re-exports every
// name of this header, so there is one SSH blob decoder.
//
// decode_key_blob (complete bounded decode, sshkey.c; returns the PLAIN public blob and, for a certificate, its
// facts: serial, type, key id, principals, validity, the NAMES of its critical options and extensions, the signing key
// and the signature algorithm, each value copied from the blob kept as a range of it), fingerprint_sha256
// (byte-identical to `ssh-keygen -lf`; a certificate fingerprints the key it carries), parse_key_options
// (auth-options.c rules), try_read_key (one key off the front of a line) and read_known_hosts_prefix (a known_hosts
// line's marker and the shape of its host field).
//
// WHAT LEAVES THIS HEADER: fingerprints, the facts of a certificate, option NAMES, and for a known_hosts line a hashed
// flag and a host count. A key comment, an option VALUE (command=, from=, ...), a certificate's critical option and
// extension VALUES and a known_hosts host name, salt or hash are NEVER emitted; option values are dequoted only to
// find where they end. An ECDSA point is checked for length and 0x04 prefix, not curve membership.

#include <base64.hpp>
#include <secret_bytes.hpp>
#include <sha256.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::ssh_blob {

/// sshd's authorized_keys reader has no line cap (getline); this one does, and counts the
/// lines it did not parse.
inline constexpr std::size_t kMaxKeyLine = 16 * 1024;

// ---------------------------------------------------------------------------
// Key blob decoding (sshkey.c sshkey_from_blob_internal)
// ---------------------------------------------------------------------------

enum class Family { ed25519, ed25519_sk, ecdsa, ecdsa_sk, rsa };

struct TypeInfo {
    Family family = Family::ed25519;
    bool cert = false;
    int curve_bits = 0; ///< ecdsa / ecdsa_sk
};

/// The 20 `.name` strings of OpenSSH's keyimpls (ssh-dss and ssh-xmss are not among them).
inline std::optional<TypeInfo> type_info(std::string_view name) {
    struct Entry {
        std::string_view name;
        TypeInfo info;
    };
    static constexpr Entry kTable[] = {
        {"ssh-ed25519", {Family::ed25519, false, 0}},
        {"ssh-ed25519-cert-v01@openssh.com", {Family::ed25519, true, 0}},
        {"sk-ssh-ed25519@openssh.com", {Family::ed25519_sk, false, 0}},
        {"sk-ssh-ed25519-cert-v01@openssh.com", {Family::ed25519_sk, true, 0}},
        {"ecdsa-sha2-nistp256", {Family::ecdsa, false, 256}},
        {"ecdsa-sha2-nistp384", {Family::ecdsa, false, 384}},
        {"ecdsa-sha2-nistp521", {Family::ecdsa, false, 521}},
        {"ecdsa-sha2-nistp256-cert-v01@openssh.com", {Family::ecdsa, true, 256}},
        {"ecdsa-sha2-nistp384-cert-v01@openssh.com", {Family::ecdsa, true, 384}},
        {"ecdsa-sha2-nistp521-cert-v01@openssh.com", {Family::ecdsa, true, 521}},
        {"sk-ecdsa-sha2-nistp256@openssh.com", {Family::ecdsa_sk, false, 256}},
        {"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", {Family::ecdsa_sk, true, 256}},
        {"webauthn-sk-ecdsa-sha2-nistp256@openssh.com", {Family::ecdsa_sk, false, 256}},
        {"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", {Family::ecdsa_sk, true, 256}},
        {"ssh-rsa", {Family::rsa, false, 0}},
        {"ssh-rsa-cert-v01@openssh.com", {Family::rsa, true, 0}},
        {"rsa-sha2-256", {Family::rsa, false, 0}},
        {"rsa-sha2-512", {Family::rsa, false, 0}},
        {"rsa-sha2-256-cert-v01@openssh.com", {Family::rsa, true, 0}},
        {"rsa-sha2-512-cert-v01@openssh.com", {Family::rsa, true, 0}},
    };
    for (const auto& e : kTable) {
        if (e.name == name)
            return e.info;
    }
    return std::nullopt;
}

/// The name `to_blob(force_plain)` writes for a family (rsa-sha2-* and webauthn blobs are
/// serialised under their base names).
inline std::string plain_type_name(const TypeInfo& t) {
    switch (t.family) {
    case Family::ed25519:
        return "ssh-ed25519";
    case Family::ed25519_sk:
        return "sk-ssh-ed25519@openssh.com";
    case Family::ecdsa:
        return "ecdsa-sha2-nistp" + std::to_string(t.curve_bits);
    case Family::ecdsa_sk:
        return "sk-ecdsa-sha2-nistp256@openssh.com";
    case Family::rsa:
        return "ssh-rsa";
    }
    return {};
}

namespace detail {

/// Bounds-checked big-endian reader over one blob. Every length is checked against what is
/// left BEFORE it is used.
struct Reader {
    std::string_view d;
    std::size_t pos = 0;

    [[nodiscard]] std::size_t left() const { return d.size() - pos; }

    std::optional<std::uint32_t> u32() {
        if (left() < 4)
            return std::nullopt;
        const auto* p = reinterpret_cast<const unsigned char*>(d.data() + pos);
        pos += 4;
        return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
               (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
    }

    std::optional<std::uint8_t> u8() {
        if (left() < 1)
            return std::nullopt;
        return static_cast<std::uint8_t>(static_cast<unsigned char>(d[pos++]));
    }

    std::optional<std::uint64_t> u64() {
        const auto hi = u32();
        const auto lo = u32();
        if (!hi || !lo)
            return std::nullopt;
        return (static_cast<std::uint64_t>(*hi) << 32) | *lo;
    }

    std::optional<std::string_view> str() {
        const auto n = u32();
        if (!n || *n > left())
            return std::nullopt;
        const auto out = d.substr(pos, *n);
        pos += *n;
        return out;
    }

    /// sshbuf_get_cstring: a string with no embedded NUL.
    std::optional<std::string_view> cstr() {
        const auto s = str();
        if (!s || s->find('\0') != std::string_view::npos)
            return std::nullopt;
        return s;
    }
};

inline void put_string(std::string& out, std::string_view s) {
    const auto n = static_cast<std::uint32_t>(s.size());
    out += static_cast<char>((n >> 24) & 0xFF);
    out += static_cast<char>((n >> 16) & 0xFF);
    out += static_cast<char>((n >> 8) & 0xFF);
    out += static_cast<char>(n & 0xFF);
    out.append(s);
}

/// sshbuf_get_bignum2 + BN serialisation: the value bytes with leading zeros trimmed (a
/// non-minimal encoding is ACCEPTED, as OpenSSH accepts it), `nullopt` for a negative value
/// (high bit set) or one over 16384 bits.
inline std::optional<std::string_view> read_bignum(Reader& r) {
    const auto s = r.str();
    if (!s)
        return std::nullopt;
    if (!s->empty() && (static_cast<unsigned char>((*s)[0]) & 0x80) != 0)
        return std::nullopt;
    constexpr std::size_t kMaxBignum = 16384 / 8;
    if (s->size() > kMaxBignum + 1 || (s->size() == kMaxBignum + 1 && (*s)[0] != '\0'))
        return std::nullopt;
    auto v = *s;
    while (!v.empty() && v.front() == '\0')
        v.remove_prefix(1);
    return v;
}

/// The mpint wire form of a trimmed magnitude (0x00 prepended when the high bit is set).
inline void put_mpint(std::string& out, std::string_view magnitude) {
    if (!magnitude.empty() && (static_cast<unsigned char>(magnitude[0]) & 0x80) != 0) {
        std::string padded(1, '\0');
        padded.append(magnitude);
        put_string(out, padded);
    } else {
        put_string(out, magnitude);
    }
}

inline std::size_t bit_length(std::string_view magnitude) {
    if (magnitude.empty())
        return 0;
    return (magnitude.size() - 1) * 8 +
           static_cast<std::size_t>(std::bit_width(static_cast<unsigned char>(magnitude[0])));
}

} // namespace detail

/// Where a value sits in the blob: `len` bytes at `off`.
struct Range {
    std::size_t off = 0;
    std::size_t len = 0;
};

/// The facts of a certificate body (sshkey.c cert_parse). The ranges are offsets into the blob; the
/// critical option and extension entries are their NAMES only, the values are read to find where they
/// end and are never kept.
struct CertFacts {
    std::uint64_t serial = 0;
    std::uint32_t type = 0; ///< 1 user, 2 host
    Range key_id;
    std::vector<Range> principals; ///< at most 256
    std::uint64_t valid_after = 0;
    std::uint64_t valid_before = 0;
    std::vector<Range> critical_options;
    std::vector<Range> extensions;
    Range ca_type_name;        ///< the signing key's leading name
    std::string ca_plain_blob; ///< the signing key's plain public blob
    Range sig_alg;             ///< the signature algorithm name
};

struct KeyFacts {
    TypeInfo info; ///< info.family is the decoded family
    std::size_t bits = 0;
    std::string type_name;  ///< the blob's leading name, as written
    std::string plain_blob; ///< string(plain type) + public fields, certificate framing removed
    std::optional<CertFacts> cert;
};

namespace detail {

/// cert_parse (sshkey.c:1854): every certificate field is read and bounds-checked; the facts the
/// certificates plugin reports are kept in `out`. Returns false for any structural defect, and sets
/// `unsupported` when the only defect is a signature algorithm this table does not read.
inline bool read_certificate_body(Reader& r, CertFacts& out, bool& unsupported);

/// The offset of `v` in the blob the reader `r` walks (every sub-reader views the same buffer).
inline Range range_in(const Reader& r, std::string_view v) {
    return Range{static_cast<std::size_t>(v.data() - r.d.data()), v.size()};
}

inline std::optional<KeyFacts> decode_blob(std::string_view blob, bool allow_cert, bool& unsupported) {
    Reader r{blob};
    const auto name = r.str();
    if (!name)
        return std::nullopt;
    const auto ti = type_info(*name);
    if (!ti || (ti->cert && !allow_cert))
        return std::nullopt;
    if (ti->cert && !r.str()) // the nonce
        return std::nullopt;

    KeyFacts out;
    out.info = *ti;
    out.type_name = std::string(*name);
    std::string fields;
    switch (ti->family) {
    case Family::ed25519:
    case Family::ed25519_sk: {
        const auto pk = r.str();
        if (!pk || pk->size() != 32) // ssh-ed25519.c:110
            return std::nullopt;
        put_string(fields, *pk);
        out.bits = 256;
        if (ti->family == Family::ed25519_sk) {
            const auto app = r.cstr();
            if (!app)
                return std::nullopt;
            put_string(fields, *app);
        }
        break;
    }
    case Family::ecdsa:
    case Family::ecdsa_sk: {
        const auto curve = r.cstr();
        if (!curve || *curve != "nistp" + std::to_string(ti->curve_bits))
            return std::nullopt;
        const auto point = r.str();
        const std::size_t want = 1 + 2 * static_cast<std::size_t>((ti->curve_bits + 7) / 8);
        if (!point || point->size() != want || (*point)[0] != '\x04')
            return std::nullopt;
        put_string(fields, *curve);
        put_string(fields, *point);
        out.bits = static_cast<std::size_t>(ti->curve_bits);
        if (ti->family == Family::ecdsa_sk) {
            const auto app = r.cstr();
            if (!app)
                return std::nullopt;
            put_string(fields, *app);
        }
        break;
    }
    case Family::rsa: {
        const auto e = read_bignum(r);
        const auto n = read_bignum(r);
        if (!e || !n)
            return std::nullopt;
        out.bits = bit_length(*n);
        if (out.bits < 1024) // SSH_RSA_MINIMUM_MODULUS_SIZE
            return std::nullopt;
        put_mpint(fields, *e);
        put_mpint(fields, *n);
        break;
    }
    }
    if (ti->cert) {
        out.cert.emplace();
        if (!read_certificate_body(r, *out.cert, unsupported))
            return std::nullopt;
    }
    if (r.left() != 0) // sshkey.c:2063 -- trailing bytes
        return std::nullopt;

    put_string(out.plain_blob, plain_type_name(out.info));
    out.plain_blob += fields;
    return out;
}

inline bool read_certificate_body(Reader& r, CertFacts& out, bool& unsupported) {
    constexpr std::uint32_t kMaxPrincipals = 256; // SSHKEY_CERT_MAX_PRINCIPALS
    const auto serial = r.u64();
    if (!serial)
        return false;
    out.serial = *serial;
    const auto type = r.u32();
    if (!type || (*type != 1 && *type != 2)) // SSH2_CERT_TYPE_USER / HOST
        return false;
    out.type = *type;
    const auto key_id = r.cstr();
    if (!key_id)
        return false;
    out.key_id = range_in(r, *key_id);
    const auto principals = r.str();
    if (!principals)
        return false;
    {
        Reader p{*principals};
        std::uint32_t n = 0;
        while (p.left() != 0) {
            if (++n > kMaxPrincipals)
                return false;
            const auto name = p.cstr();
            if (!name)
                return false;
            out.principals.push_back(range_in(r, *name));
        }
    }
    const auto valid_after = r.u64();
    const auto valid_before = r.u64();
    if (!valid_after || !valid_before)
        return false;
    out.valid_after = *valid_after;
    out.valid_before = *valid_before;
    for (int i = 0; i < 2; ++i) { // critical options, extensions: (name, data) string pairs
        const auto sect = r.str();
        if (!sect)
            return false;
        Reader s{*sect};
        auto& names = i == 0 ? out.critical_options : out.extensions;
        while (s.left() != 0) {
            const auto name = s.str();
            if (!name || !s.str())
                return false;
            names.push_back(range_in(r, *name)); // the NAME; the data string is skipped
        }
    }
    if (!r.str()) // reserved
        return false;
    const auto ca = r.str();
    if (!ca)
        return false;
    const auto ca_facts = decode_blob(*ca, /*allow_cert=*/false, unsupported);
    if (!ca_facts)
        return false;
    out.ca_type_name = Range{range_in(r, *ca).off + 4, ca_facts->type_name.size()}; // after the length word
    out.ca_plain_blob = ca_facts->plain_blob;
    const auto sig = r.str();
    if (!sig)
        return false;
    // The signature field is itself a blob: the algorithm string, then the signature payload
    // string, and nothing after (ssh-keygen -lf: "incomplete message" / "unexpected bytes remain
    // after decoding"). The algorithm is one of the table's plain or security-key names (never a
    // certificate type name); a security-key (sk-*) algorithm carries its flags byte and counter
    // after the payload, as ssh-ed25519-sk.c / ssh-ecdsa-sk.c verify them. A WebAuthn
    // (webauthn-sk-*) signature carries more fields and is refused by its name until #6263, and
    // any other name is an algorithm this decoder does not read.
    Reader sr{*sig};
    const auto alg = sr.cstr(); // a C string, as OpenSSH reads it; stricter: any NUL is refused
    if (!alg)
        return false;
    const auto ti = type_info(*alg);
    if (!ti || ti->cert || alg->starts_with("webauthn-sk-")) {
        unsupported = true;
        return false;
    }
    if (!sr.str())
        return false;
    if ((ti->family == Family::ed25519_sk || ti->family == Family::ecdsa_sk) && (!sr.u8() || !sr.u32()))
        return false;
    out.sig_alg = range_in(r, *alg);
    return sr.left() == 0;
}

} // namespace detail

/// Decodes `blob` completely (every field of the key and, for a certificate, of the
/// certificate), nullopt on any defect. The result's plain_blob is what `ssh-keygen -l`
/// fingerprints: the public key alone, certificate nonce and fields excluded.
/// `unsupported`, when given, is set when the blob is refused only because it is a certificate whose signature
/// algorithm this table does not read.
inline std::optional<KeyFacts> decode_key_blob(std::string_view blob, bool* unsupported = nullptr) {
    bool refused_by_name = false;
    auto out = detail::decode_blob(blob, /*allow_cert=*/true, refused_by_name);
    if (unsupported != nullptr)
        *unsupported = refused_by_name;
    return out;
}

[[nodiscard]] inline std::string fingerprint_sha256(std::string_view plain_blob) {
    yuzu::shared::Sha256 h;
    h.update(plain_blob.data(), plain_blob.size());
    const auto raw = h.raw_digest();
    return "SHA256:" + yuzu::shared::base64_encode(
                           std::string_view{reinterpret_cast<const char*>(raw.data()), raw.size()}, false);
}

// ---------------------------------------------------------------------------
// authorized_keys options (authfile.c sshkey_advance_past_options, auth-options.c)
// ---------------------------------------------------------------------------

/// authfile.c sshkey_advance_past_options: moves `i` past the options (to the first unquoted
/// space/tab or the end). `\"` inside quotes is skipped as a pair. false == unterminated quote.
inline bool advance_past_options(std::string_view s, std::size_t& i) {
    bool quoted = false;
    for (; i < s.size() && (quoted || (s[i] != ' ' && s[i] != '\t')); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '"')
            ++i;
        else if (s[i] == '"')
            quoted = !quoted;
    }
    return !(i >= s.size() && quoted);
}

struct KeyOptions {
    std::vector<std::string> names; ///< lowercased, first-seen order, from the closed set
    bool cert_authority = false;
    bool has_command = false;
    bool has_from = false;
    bool has_principals = false;
};

namespace detail {

inline bool starts_with_ci(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() &&
           std::ranges::equal(s.substr(0, prefix.size()), prefix, [](char a, char b) {
               return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
           });
}

/// misc.c opt_dequote: `s[at]` must be '"'; only `\"` is an escape; the value runs to the
/// closing quote. false == missing start or end quote. `at` ends after the closing quote.
inline bool skip_dequoted(std::string_view s, std::size_t& at) {
    if (at >= s.size() || s[at] != '"')
        return false;
    ++at;
    while (at < s.size() && s[at] != '"') {
        if (s[at] == '\\' && at + 1 < s.size() && s[at + 1] == '"')
            ++at;
        ++at;
    }
    if (at >= s.size())
        return false;
    ++at;
    return true;
}

/// The grammar of a key-type name this table does not know: 1..64 bytes of [A-Za-z0-9._@+-]
/// (every OpenSSH name fits: `webauthn-sk-ecdsa-sha2-nistp256@openssh.com`). The type token is
/// the one subject-authored token that reaches a key row verbatim, so it can never carry the
/// quote, `=`, `/`, space or free text of an option clause.
inline bool is_key_type_name(std::string_view t) {
    if (t.empty() || t.size() > 64)
        return false;
    return std::ranges::all_of(t, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
               c == '_' || c == '@' || c == '+' || c == '-';
    });
}

} // namespace detail

/// auth-options.c sshauthopt_parse, syntactically. nullopt == sshd would reject the line:
/// an unknown option name, a trailing comma, a value without its quotes, or a SECOND
/// command/principals/from clause (auth-options.c:364-390).
inline std::optional<KeyOptions> parse_key_options(std::string_view s) {
    static constexpr std::array<std::string_view, 7> kNegatable = {
        "port-forwarding", "agent-forwarding", "x11-forwarding", "touch-required",
        "verify-required", "pty",              "user-rc"};
    static constexpr std::array<std::string_view, 8> kValued = {
        "command", "principals", "from", "expiry-time", "environment", "permitopen",
        "permitlisten", "tunnel"};

    KeyOptions out;
    const auto note = [&](std::string name) {
        if (std::ranges::find(out.names, name) == out.names.end())
            out.names.push_back(std::move(name));
    };
    std::size_t i = 0;
    while (i < s.size() && s[i] != ' ' && s[i] != '\t') {
        const auto rest = s.substr(i);
        bool matched = false;
        if (detail::starts_with_ci(rest, "restrict")) {
            note("restrict");
            i += 8;
            matched = true;
        } else if (detail::starts_with_ci(rest, "cert-authority")) {
            note("cert-authority");
            out.cert_authority = true;
            i += 14;
            matched = true;
        }
        for (const auto f : kNegatable) {
            if (matched)
                break;
            std::size_t at = 0;
            bool negate = false;
            if (detail::starts_with_ci(rest, "no-")) {
                at = 3;
                negate = true;
            }
            if (detail::starts_with_ci(rest.substr(at), f)) {
                note((negate ? "no-" : "") + std::string(f));
                i += at + f.size();
                matched = true;
            }
        }
        for (const auto v : kValued) {
            if (matched)
                break;
            if (detail::starts_with_ci(rest, v) && rest.size() > v.size() && rest[v.size()] == '=') {
                std::size_t at = i + v.size() + 1;
                if (!detail::skip_dequoted(s, at))
                    return std::nullopt;
                bool* once = v == "command" ? &out.has_command
                             : v == "from"  ? &out.has_from
                             : v == "principals" ? &out.has_principals
                                                 : nullptr;
                if (once != nullptr) {
                    if (*once)
                        return std::nullopt; // "multiple ... clauses"
                    *once = true;
                }
                note(std::string(v));
                i = at;
                matched = true;
            }
        }
        // Skip the comma and move to the next option, or end the options.
        if (i >= s.size() || s[i] == ' ' || s[i] == '\t')
            break;
        if (s[i] != ',')
            return std::nullopt; // an unknown option, or garbage after a known one
        ++i;
        if (i >= s.size())
            return std::nullopt; // trailing comma: "unexpected end-of-options"
    }
    return out;
}

// ---------------------------------------------------------------------------
// authorized_keys lines
// ---------------------------------------------------------------------------

/// What reading one key off the front of `s[at..]` found. Mirrors sshkey_read: the decoded blob
/// must be the same KEY TYPE as the token (rsa-sha2-256 and ssh-rsa are one type; an ECDSA token
/// must name the blob's curve). A type this table does not know is refused, never fingerprinted
/// (its blob cannot be decoded completely): see ReadKeyResult::unknown_refused.
struct ReadKey {
    KeyFacts facts;
    std::string type_token; ///< as written, one of the known names
    yuzu::shared::SecretBytes blob; ///< the base64-decoded bytes exactly as the line holds them; wiped when destroyed
};

/// One attempt to read a key off the front of a line. `key` is empty when the line holds none.
/// `unknown_refused` is set when the line was refused ONLY because its key type is unknown (the
/// blob leads with that same well-formed name): the caller counts it malformed and records why,
/// so an operator can tell it from garbage.
struct ReadKeyResult {
    std::optional<ReadKey> key;
    bool unknown_refused = false;
    /// The blob leads with the line's own type token and the token passes is_key_type_name, certificate
    /// type names included: a recognisable key of a type this table does not know (never silence). Also set
    /// for a certificate of a known type whose signature algorithm this table does not read.
    bool unknown_named = false;
};

inline ReadKeyResult try_read_key(std::string_view s, std::size_t at) {
    const auto tend = s.find_first_of(" \t", at);
    if (tend == std::string_view::npos)
        return {};
    const auto type_token = s.substr(at, tend - at);
    std::size_t b = tend;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t'))
        ++b;
    if (b >= s.size())
        return {};
    const auto bend = std::min(s.find_first_of(" \t", b), s.size());
    // b64_pton skips isspace() anywhere, so a trailing CR of a CRLF file does not matter.
    // the token and its decoded blob are held in the wiping type: a file named for a public key can hold a private one
    yuzu::shared::SecretBytes token;
    token.reserve(bend - b);
    for (const char c : s.substr(b, bend - b)) {
        if (c != '\r' && c != '\v' && c != '\f')
            token.push_back(c);
    }
    auto blob = yuzu::shared::base64_decode<yuzu::shared::SecretBytes>(token.view());
    if (!blob)
        return {};

    if (const auto ti = type_info(type_token)) {
        bool unsupported = false;
        auto facts = decode_key_blob(blob->view(), &unsupported);
        if (!facts) {
            ReadKeyResult refused;
            refused.unknown_named = unsupported;
            return refused;
        }
        const bool same = facts->info.family == ti->family && facts->info.cert == ti->cert &&
                          (ti->family != Family::ecdsa || facts->info.curve_bits == ti->curve_bits);
        if (!same)
            return {};
        ReadKeyResult out;
        out.key = ReadKey{std::move(*facts), std::string(type_token), std::move(*blob)};
        return out;
    }
    // A type this table does not know (ssh-dss, a newer algorithm) is refused: its blob cannot be
    // decoded completely, so it is never fingerprinted or reported as a key. When the blob at
    // least leads with that same well-formed name the refusal is flagged, so the caller can tell
    // "unknown type" from garbage (an OpenSSH 10 ssh-keygen -lf refuses such a key too).
    detail::Reader r{blob->view()};
    const auto lead = r.str();
    ReadKeyResult out;
    out.unknown_named = lead && *lead == type_token && detail::is_key_type_name(type_token);
    out.unknown_refused = out.unknown_named && type_token.find("-cert-v01@openssh.com") == std::string_view::npos;
    return out;
}

// ---------------------------------------------------------------------------
// known_hosts lines (hostfile.c hostfile_read_key)
// ---------------------------------------------------------------------------

enum class KnownHostsMarker : std::uint8_t { none, cert_authority, revoked };

/// What the front of one known_hosts line says before its key. The host field is read for its SHAPE
/// only: a `|1|` prefix means a hashed host, otherwise the host count is the number of non-empty comma
/// items. No host name, salt or hash is copied out.
struct KnownHostsLine {
    KnownHostsMarker marker = KnownHostsMarker::none;
    bool hashed = false;
    std::size_t host_count = 0;
    std::size_t key_at = 0; ///< where the key type token starts
};

/// An optional `@cert-authority` or `@revoked` marker then whitespace (any other `@` token refuses),
/// the host field to the first space or tab, then whitespace and the key. nullopt == not a line this
/// reader accepts.
inline std::optional<KnownHostsLine> read_known_hosts_prefix(std::string_view line) {
    const auto skip_blanks = [&](std::size_t i) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t'))
            ++i;
        return i;
    };
    KnownHostsLine out;
    std::size_t i = skip_blanks(0);
    if (i < line.size() && line[i] == '@') {
        const auto end = std::min(line.find_first_of(" \t", i), line.size());
        const auto marker = line.substr(i, end - i);
        if (marker == "@cert-authority")
            out.marker = KnownHostsMarker::cert_authority;
        else if (marker == "@revoked")
            out.marker = KnownHostsMarker::revoked;
        else
            return std::nullopt;
        i = skip_blanks(end);
    }
    const auto host_end = line.find_first_of(" \t", i);
    if (host_end == std::string_view::npos || host_end == i)
        return std::nullopt;
    const auto host = line.substr(i, host_end - i);
    if (host.starts_with("|1|")) {
        out.hashed = true;
        out.host_count = 1;
    } else {
        std::size_t at = 0;
        while (at <= host.size()) {
            const auto comma = host.find(',', at);
            const auto item_end = comma == std::string_view::npos ? host.size() : comma;
            if (item_end > at)
                ++out.host_count;
            if (comma == std::string_view::npos)
                break;
            at = comma + 1;
        }
    }
    if (out.host_count == 0)
        return std::nullopt;
    out.key_at = skip_blanks(host_end);
    if (out.key_at >= line.size())
        return std::nullopt;
    return out;
}

} // namespace yuzu::shared::ssh_blob
