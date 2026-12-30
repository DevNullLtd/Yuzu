/**
 * cert_jwk.hpp -- JSON Web Keys (RFC 7517) as public-key objects: the parser of one JWK or one JWKS file
 * (`parse_jwk_file`) and the decoder of one key's canonical bytes (`decode_jwk`). Pure and portable: no I/O,
 * no network; the one dependency beyond the standard library is nlohmann json, which makes this the first
 * agents/shared header whose includers must carry it.
 *
 * PUBLIC KEYS ONLY. The refusal is decided on member NAMES alone, by a scan that runs before any value is
 * built (`detail::Preflight`, one SAX pass over every member of the text): a member named d, p, q, dp, dq, qi, oth
 * or k at ANY depth refuses the whole file. The scan stops at the name, so the value of a private member is never
 * lexed, copied or measured. `private_seen` is set by that name and by nothing else, and nothing at all is
 * yielded: a file with one private key and two public ones yields none of the three. The same scan refuses a file
 * in which one object names a member twice (`{"kty":"RSA","kty":"EC"}`), so every key is read from one reading of
 * its members: the file is not ok, `private_seen` stays false and no key is yielded.
 *
 * ONE RESULT PER KEY. `keys` holds one JwkKey per accepted key, in file order, so each key's canonical bytes, its
 * `kid`, `use` and `alg` and its own certificates travel together. Each accepted RSA, EC or OKP key yields its
 * RFC 7638 canonical form as `canonical`: the required members only (RSA e, kty, n; EC crv, kty, x, y; OKP crv,
 * kty, x), in lexicographic order, no whitespace, the member values exactly as the file spells them. The object
 * id is therefore the SHA-256 of the key's RFC 7638 thumbprint input. Two entries with the same canonical bytes
 * are two results. A member that is not part of the canonical form is not in the bytes: `kid`, `use` and
 * `alg` are copied when they are printable ASCII strings of at most kMaxPiecedPropBytes (the row layer then keeps
 * one over kMaxPropBytes whole, as a long property, while the long values of the key hold at most that in total); a
 * string over kMaxPiecedPropBytes is not copied and `kid_over`, `use_over` or `alg_over` carries its real length; any
 * other value is empty;
 * `x5u` is never read and nothing is fetched. Each `x5c` entry (standard base64 of one certificate) is returned
 * decoded, as certificate DER for the X.509 path, in the `x5c` of its own key.
 *
 * BOUNDS. The same scan bounds the text before anything is built: its size (kMaxFileBytes), its nesting
 * (kMaxDepth levels), the values it holds (kMaxValues, every scalar, array and object counted) and the entries of
 * each `keys` member of the file's own object (kMaxKeys, both counted as they are read, so the scan stops at the
 * first over-count and builds nothing of the rest). Past the scan a document of at most kMaxFileBytes and
 * kMaxValues values is built, so the memory it takes is bounded by those two; the members of a file other than
 * `keys` are bounded by them only. A file that breaks a bound of the file (not an object, bad JSON, too deep, too
 * large, too many values, a `keys` that is not an array or holds too many entries) is not ok and yields nothing. A
 * key member is bounded at kMaxMemberChars and an `x5c` entry at kMaxObjectBytes decoded. An entry of kty `oct` that
 * holds the member `k` refuses the file (the name is a private member, above). An `oct` entry without it and an entry
 * of an unknown kty are no public key this build reads: they yield no key and set `dropped`, and the rest of the file is
 * read. An entry that is not an object or names no kty, an RSA, EC or OKP entry with a missing or malformed member, and an
 * `x5c` that is not an array or holds an entry that is malformed or over its bound, are left out and set `dropped` too:
 * the keys and certificates that did read are still yielded, and the caller reports the file as partial. The `x5c` of an
 * entry whose key is left out is read all the same (its certificates are public): it is a JwkKey with an empty `canonical`.
 *
 * THE BUDGET. `parse_jwk_file` spends the caller's Budget (cert_budget.hpp): one step per value of the scan, per key and
 * per `x5c` entry. The scan is the check for a private member, so a budget that ends it leaves the file unchecked and
 * yields nothing (`stopped`, not `ok`); a budget that ends the walk after the scan keeps the keys and certificates read
 * so far (`stopped`, `ok`). The cap on delivered objects is the budget's, taken here as each key and each `x5c`
 * certificate is decoded: a stop or a cap cuts the rest of the walk and keeps what was admitted before it.
 *
 * Nothing here verifies a signature or a certificate chain, and no exception leaves either function.
 */
#pragma once

#include <base64.hpp>
#include <cert_budget.hpp>
#include <cert_rows.hpp>
#include <secret_bytes.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::cert::jwk {

/// The most text one file is parsed from.
inline constexpr std::size_t kMaxFileBytes = kSliceBytes;
/// The most levels of nesting a file has (a JWKS holding keys holding an `x5c` array has 4).
inline constexpr std::size_t kMaxDepth = 16;
/// The most entries one `keys` member of a JWKS holds.
inline constexpr std::size_t kMaxKeys = 1024;
/// The most values (scalars, arrays and objects) one file holds: kMaxKeys keys of 64 values each. A document is built
/// as a tree whose size follows the count of its values, not the length of its text.
inline constexpr std::size_t kMaxValues = 65'536;
/// The longest base64url member of a key, in characters (an RSA modulus of 32 Kibit is 5,462).
inline constexpr std::size_t kMaxMemberChars = 8192;

/// One accepted public key with what the file says of it.
struct JwkKey {
    yuzu::shared::SecretBytes canonical; ///< the RFC 7638 canonical bytes; empty for an entry whose key was left out (only its x5c is here)
    std::string kid, use, alg;      ///< the members of that name; empty when absent, not text, not printable or over kMaxPiecedPropBytes
    std::size_t kid_over{0}, use_over{0}, alg_over{0}; ///< the real length of that member when over kMaxPiecedPropBytes (its bytes are never copied), else 0
    std::vector<yuzu::shared::SecretBytes> x5c; ///< certificate DER of each `x5c` entry of this key that decodes within its bound
};

struct JwkFile {
    std::vector<JwkKey> keys;       ///< in file order
    bool private_seen{false};       ///< a private member name anywhere in the file
    bool ok{false};                 ///< false when the file is refused or malformed; true with no key is a file of no public key
    bool dropped{false};            ///< an entry or an `x5c` entry of a file that is ok was left out (the banner says which)
    bool stopped{false};            ///< the budget ended the read (`budget.stopped()` says why): with `ok` false nothing was checked
};

namespace detail {

using json = nlohmann::json;

struct Curve {
    std::string_view kty, crv;
    std::size_t bits, coord_bytes;
};
inline constexpr std::array<Curve, 8> kCurves = {{
    {"EC", "P-256", 256, 32},
    {"EC", "P-384", 384, 48},
    {"EC", "P-521", 521, 66},
    {"EC", "secp256k1", 256, 32},
    {"OKP", "Ed25519", 256, 32},
    {"OKP", "X25519", 256, 32},
    {"OKP", "Ed448", 456, 57},
    {"OKP", "X448", 448, 56},
}};

[[nodiscard]] inline bool is_private_member(std::string_view name) noexcept {
    return name == "d" || name == "p" || name == "q" || name == "dp" || name == "dq" || name == "qi" ||
           name == "oth" || name == "k";
}

/// The bytes of a base64url member (RFC 7515 section 2: no padding, no standard-alphabet character).
/// Strict as base64_decode is: nullopt for a bad character, a length no encoding has or non-canonical bits.
[[nodiscard]] inline std::optional<yuzu::shared::SecretBytes> b64url_decode(std::string_view s) {
    if (s.empty() || s.size() > kMaxMemberChars || s.size() % 4 == 1)
        return std::nullopt;
    yuzu::shared::SecretBytes standard; // the standard-alphabet text of the member, wiped when the decode returns
    standard.reserve(s.size() + 3);
    for (const char c : s) {
        if (c == '-')
            standard.push_back('+');
        else if (c == '_')
            standard.push_back('/');
        else if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            standard.push_back(c);
        else
            return std::nullopt;
    }
    for (std::size_t pad = (4 - standard.size() % 4) % 4; pad != 0; --pad)
        standard.push_back('=');
    return yuzu::shared::base64_decode<yuzu::shared::SecretBytes>(standard.view());
}

/// Why a text was refused before any value of it was built.
enum class Refusal { none, private_member, too_large, too_deep, too_many_keys, repeated_member, malformed, budget };

/// One SAX pass over the text that decides, from structure and member NAMES, everything that must be known
/// before a value is built: that the file is one object nested at most kMaxDepth levels, that no member is
/// named like a private one (at any depth), that no object repeats a member name, that no `keys` member of the
/// file's own object holds more than kMaxKeys entries and that the file holds at most kMaxValues values. It stops at
/// the first breach: at a private member's name, before the lexer reads its value; at a repeated name, before its
/// value; at entry kMaxKeys + 1 or value kMaxValues + 1, before the next one. It keeps no value: the frames of the
/// open containers, each with the names its object has seen.
class Preflight final : public nlohmann::json_sax<json> {
  public:
    Refusal refusal{Refusal::none};

    /// `budget` is the read's, and each value is one step of it; null for the canonical text of one key.
    explicit Preflight(Budget* budget = nullptr) : budget_(budget) {}

    bool null() override { return element(); }
    bool boolean(bool) override { return element(); }
    bool number_integer(json::number_integer_t) override { return element(); }
    bool number_unsigned(json::number_unsigned_t) override { return element(); }
    bool number_float(json::number_float_t, const json::string_t&) override { return element(); }
    bool binary(json::binary_t&) override { return element(); }
    bool string(json::string_t&) override { return element(); }
    bool start_object(std::size_t) override { return open(true); }
    bool start_array(std::size_t) override { return open(false); }
    bool end_object() override { return close(); }
    bool end_array() override { return close(); }
    bool key(json::string_t& name) override {
        if (is_private_member(name))
            return stop(Refusal::private_member);
        // ponytail: a std::set of names per open object, bounded by the file's size; hashes if that ever measures
        if (!stack_[depth_ - 1].names.insert(name).second)
            return stop(Refusal::repeated_member);
        key_is_keys_ = name == "keys";
        return true;
    }
    bool parse_error(std::size_t, const std::string&, const nlohmann::detail::exception&) override {
        return stop(Refusal::malformed);
    }

  private:
    struct Frame {
        bool object;
        bool keys; // the array that is the `keys` member of the file's own object
        std::size_t elements;
        std::set<std::string> names; // the member names of an open object seen so far
    };

    bool stop(Refusal why) {
        refusal = why;
        return false;
    }

    // a value below the file's own object: it counts against kMaxValues (of which that object is the first), and an entry
    // of a `keys` array counts against kMaxKeys
    bool element() {
        if (depth_ == 0)
            return stop(Refusal::malformed);
        if (budget_ != nullptr && !budget_->step())
            return stop(Refusal::budget);
        if (++values_ > kMaxValues)
            return stop(Refusal::too_large);
        Frame& top = stack_[depth_ - 1];
        if (top.keys && ++top.elements > kMaxKeys)
            return stop(Refusal::too_many_keys);
        return true;
    }

    bool open(bool object) {
        if (depth_ == 0 && !object)
            return stop(Refusal::malformed);
        if (depth_ > 0 && !element())
            return false;
        if (depth_ == kMaxDepth)
            return stop(Refusal::too_deep);
        stack_[depth_] = Frame{object, !object && depth_ == 1 && key_is_keys_, 0, {}};
        ++depth_;
        return true;
    }

    bool close() {
        --depth_;
        return true;
    }

    Budget* budget_;
    std::array<Frame, kMaxDepth> stack_{};
    std::size_t depth_{0};
    std::size_t values_{1}; // the file's own object, which open() admits without element(), is the first value
    bool key_is_keys_{false};
};

/// Scans text for what must be refused before a value is built; Refusal::none when the text may be parsed. `budget` is
/// the read's (null for the canonical text of one key, which its own size bounds).
[[nodiscard]] inline Refusal preflight(std::string_view text, Budget* budget = nullptr) {
    if (text.size() > kMaxFileBytes)
        return Refusal::too_large;
    Preflight scan(budget);
    const bool complete = json::sax_parse(text.data(), text.data() + text.size(), &scan);
    return complete || scan.refusal != Refusal::none ? scan.refusal : Refusal::malformed;
}

/// The document of text that passed `preflight`; nullopt for anything else, with the reason in `why`.
[[nodiscard]] inline std::optional<json> parse_bounded(std::string_view text, Refusal& why, Budget* budget = nullptr) {
    why = preflight(text, budget);
    if (why != Refusal::none)
        return std::nullopt;
    json doc = json::parse(text.data(), text.data() + text.size(), nullptr, false);
    if (doc.is_discarded()) {
        why = Refusal::malformed;
        return std::nullopt;
    }
    return doc;
}

/// What a key that passed the structural checks is.
struct KeyFacts {
    yuzu::shared::SecretBytes canonical;
    std::string kty, crv;
    std::size_t bits{0};
};

[[nodiscard]] inline const std::string* string_member(const json& obj, const char* name) {
    const auto it = obj.find(name);
    return it != obj.end() && it->is_string() ? it->get_ptr<const std::string*>() : nullptr;
}

/// The bit length of an unsigned big-endian integer (its leading zero bytes dropped); 0 for zero.
[[nodiscard]] inline std::size_t bit_length(std::string_view be) {
    std::size_t i = 0;
    while (i < be.size() && be[i] == 0)
        ++i;
    if (i == be.size())
        return 0;
    auto top = static_cast<unsigned char>(be[i]);
    std::size_t bits = (be.size() - i - 1) * 8;
    while (top != 0) {
        ++bits;
        top = static_cast<unsigned char>(top >> 1);
    }
    return bits;
}

/// Structural acceptance of one RSA, EC or OKP public key: the required members, each a string of the right
/// kind and size, and the canonical form built from them. Private members are not looked at here.
[[nodiscard]] inline std::optional<KeyFacts> check_key(const json& key) {
    if (!key.is_object())
        return std::nullopt;
    const std::string* kty = string_member(key, "kty");
    if (!kty)
        return std::nullopt;
    KeyFacts f;
    f.kty = *kty;
    // The canonical form (members in lexicographic order, no whitespace) is appended into the wiping buffer itself,
    // never built as a plain string first. Every value in it has passed the base64url decode or is a name of a closed
    // table, so none needs an escape.
    const auto write = [&f](std::initializer_list<std::string_view> parts) {
        std::size_t size = 0;
        for (const auto part : parts)
            size += part.size();
        f.canonical.reserve(size);
        for (const auto part : parts)
            f.canonical.append(part);
    };
    if (*kty == "RSA") {
        const std::string* n = string_member(key, "n");
        const std::string* e = string_member(key, "e");
        if (!n || !e)
            return std::nullopt;
        const auto nb = b64url_decode(*n);
        const auto eb = b64url_decode(*e);
        if (!nb || !eb)
            return std::nullopt;
        f.bits = bit_length(nb->view());
        if (f.bits == 0 || bit_length(eb->view()) == 0)
            return std::nullopt;
        write({R"({"e":")", *e, R"(","kty":"RSA","n":")", *n, R"("})"});
    } else {
        const std::string* crv = string_member(key, "crv");
        const std::string* x = string_member(key, "x");
        if (!crv || !x)
            return std::nullopt;
        const auto curve = std::ranges::find_if(
            kCurves, [&](const Curve& c) { return c.kty == *kty && c.crv == *crv; });
        if (curve == kCurves.end())
            return std::nullopt;
        const auto xb = b64url_decode(*x);
        if (!xb || xb->size() != curve->coord_bytes)
            return std::nullopt;
        const std::string* y = nullptr;
        if (*kty == "EC") {
            y = string_member(key, "y");
            const auto yb = y ? b64url_decode(*y) : std::nullopt;
            if (!yb || yb->size() != curve->coord_bytes)
                return std::nullopt;
        }
        write({R"({"crv":")", *crv, R"(","kty":")", *kty, R"(","x":")", *x, y ? R"(","y":")" : "",
               y ? std::string_view(*y) : std::string_view{}, R"("})"});
        f.crv = *crv;
        f.bits = curve->bits;
    }
    return f;
}

/// A `kid`, `use` or `alg` of one key: the member's text when it is a string of at most kMaxPiecedPropBytes that is printable
/// ASCII, and empty otherwise. A string over kMaxPiecedPropBytes is empty and its real length is set in `over`, whatever its
/// bytes (none is copied). The rule is by byte, so no control character of any width (C0, DEL, or C1 as UTF-8)
/// reaches a row.
[[nodiscard]] inline std::string bounded_text(const json& key, const char* member, std::size_t& over) {
    const std::string* v = string_member(key, member);
    if (v && v->size() > kMaxPiecedPropBytes)
        over = v->size();
    if (!v || v->size() > kMaxPiecedPropBytes ||
        !std::ranges::all_of(*v, [](unsigned char c) { return c >= 0x20 && c < 0x7f; }))
        return {};
    return *v;
}

} // namespace detail

/// Parses one JWK object or one JWKS (see the banner for what a file yields and refuses).
[[nodiscard]] inline JwkFile parse_jwk_file(std::string_view text, Budget& budget) {
    try {
        JwkFile out;
        detail::Refusal why{};
        const auto doc = detail::parse_bounded(text, why, &budget);
        out.private_seen = why == detail::Refusal::private_member;
        out.stopped = why == detail::Refusal::budget;
        if (!doc)
            return out;

        // the scan has seen the file is one object, with no private member name and no `keys` over kMaxKeys
        std::vector<const detail::json*> keys;
        if (const auto it = doc->find("keys"); it != doc->end()) {
            if (!it->is_array())
                return out;
            keys.reserve(it->size());
            for (const auto& k : *it)
                keys.push_back(&k);
        } else {
            keys.push_back(&*doc);
        }

        for (const detail::json* key : keys) {
            if (!budget.step()) {
                out.stopped = true;
                break;
            }
            auto facts = detail::check_key(*key);
            const auto chain = key->find("x5c"); // end() for an entry that is no object
            if (!facts) {
                out.dropped = true; // the key is left out (an oct entry, an unknown kty, a member that did not read)
                if (chain == key->end())
                    continue;
            } else if (!budget.admit_object(facts->canonical.size())) {
                out.stopped = true;
                break;
            }
            JwkKey& out_key = out.keys.emplace_back(); // an entry without a key still holds its certificates
            if (facts) {
                out_key.canonical = std::move(facts->canonical);
                out_key.kid = detail::bounded_text(*key, "kid", out_key.kid_over);
                out_key.use = detail::bounded_text(*key, "use", out_key.use_over);
                out_key.alg = detail::bounded_text(*key, "alg", out_key.alg_over);
            }
            if (chain == key->end())
                continue;
            if (!chain->is_array()) {
                out.dropped = true;
                continue;
            }
            for (const auto& entry : *chain) {
                if (!budget.step()) {
                    out.stopped = true;
                    break;
                }
                const std::string* b64 = entry.is_string() ? entry.get_ptr<const std::string*>() : nullptr;
                // a base64 text of more than this many characters decodes past kMaxObjectBytes
                const bool in_bound = b64 && b64->size() <= (kMaxObjectBytes / 3 + 1) * 4;
                auto der = in_bound ? yuzu::shared::base64_decode<yuzu::shared::SecretBytes>(*b64) : std::nullopt;
                if (!der || der->empty() || der->size() > kMaxObjectBytes) {
                    out.dropped = true;
                } else if (!budget.admit_object(der->size())) {
                    out.stopped = true;
                    break;
                } else {
                    out_key.x5c.push_back(std::move(*der));
                }
            }
        }
        out.ok = true;
        return out;
    } catch (...) {
        budget.note_memory();
        JwkFile failed;
        failed.stopped = true;
        return failed;
    }
}

/// Decodes the canonical bytes of one key (the `canonical` of a `JwkKey`). Bytes that are not exactly the
/// canonical form of an accepted key (an extra member, whitespace, a private member) are a failed decode that
/// is not a certificate; an accepted one has id the SHA-256 of the bytes, decode `ok`, `key_alg`
/// (rsaEncryption, ecPublicKey, or the OKP curve), `key_bits` and the fields `jwk.kty` and `jwk.crv`.
/// `kind` is left to the caller. A failure inside (an allocation) is the default record: no id, decode failed.
[[nodiscard]] inline ObjectRecord decode_jwk(std::span<const unsigned char> canonical) {
    try {
        ObjectRecord rec;
        rec.id = object_id(canonical);
        const std::string_view text(reinterpret_cast<const char*>(canonical.data()), canonical.size());
        detail::Refusal why{};
        const auto doc = detail::parse_bounded(text, why);
        const auto facts = doc ? detail::check_key(*doc) : std::nullopt;
        if (!facts || facts->canonical != text)
            return rec;
        rec.decode = DecodeStatus::ok;
        rec.walked_as_object = true;
        rec.key_alg = facts->kty == "RSA" ? "rsaEncryption" : facts->kty == "EC" ? "ecPublicKey" : facts->crv;
        rec.key_bits = facts->bits;
        rec.fields.push_back(Field{"jwk.kty", FieldType::text, facts->kty, std::nullopt});
        if (!facts->crv.empty())
            rec.fields.push_back(Field{"jwk.crv", FieldType::text, facts->crv, std::nullopt});
        return rec;
    } catch (...) {
        return ObjectRecord{};
    }
}

} // namespace yuzu::shared::cert::jwk
