/**
 * test_cert_jwk.cpp -- the JWK and JWKS public-key parser and the canonical-bytes decoder
 * (agents/shared/cert_jwk.hpp). Pure. The fixtures are keys and one certificate made for this test and
 * written by hand into the constants below; no key of a real service is here.
 *
 * FIXTURE RECIPE (the values were derived once with the openssl CLI and a short script, then pasted):
 *   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem
 *   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.pem      (and P-384)
 *   openssl genpkey -algorithm ED25519 -out ed.pem
 *   openssl pkey -in K.pem -pubout -outform DER      -> the modulus, the point (04 x y) or the 32 key bytes,
 *                                                       each base64url without padding
 *   openssl req -x509 -new -key ec.pem -subj /CN=jwk-test -days 36500 -outform DER   -> the x5c entry (base64)
 * The expected ids are the SHA-256 of the RFC 7638 canonical text, computed outside this code with
 * `hashlib.sha256(json.dumps(jwk, sort_keys=True, separators=(',', ':')).encode())`; the certificate id with
 * `openssl x509 -outform DER | shasum -a 256`.
 *
 * MUTATION NOTES (the line named is the one whose removal turns the named case red):
 *  - Preflight::key, the `is_private_member` test: "jwk with a private member yields no object", "every private
 *    member name refuses the file" and "jwk refuses a private member by name, before its value is read".
 *  - Preflight::key, the repeated-name test: "a repeated member name is refused".
 *  - the scan stopping at a private name: "a private member's value is never read" (both sections; the second counts
 *    the events the parser delivers after the name).
 *  - check_key's kty test: "kty oct and an unknown kty leave out that entry's key and say so" (an oct entry is no
 *    key, and the file around it is read).
 *  - parse_jwk_file setting `dropped` for an entry that fails check_key (an RSA, EC or OKP entry with a member that
 *    did not read, an oct entry, an unknown kty, an entry that is no object or names no kty), and for an x5c entry or
 *    x5c member that did not read: "jwk says what it left out" and "kty oct and an unknown kty leave out that
 *    entry's key and say so". Reading the x5c of an entry whose key was left out: the same case, section "its x5c
 *    is still read"; the loop's `continue` before the chain turns it red.
 *  - bounded_text: "jwk occurrence identifiers" (the C1 control, non-ASCII and over-bound cases).
 *  - Preflight::element, the `kMaxKeys` count: "jwk counts the keys as they are read" and "hostile input".
 *  - Preflight::element, the `kMaxValues` count: "jwk counts every value as it is read".
 *  - Preflight::open, the `kMaxDepth` test: "jwk hostile input" (nesting) and "jwk bounds nesting at 16 levels".
 *  - the scan running before the document is built (parse_bounded calling preflight first): the unfinished-value
 *    cases of "jwk refuses a private member by name, before its value is read" read `malformed`, not
 *    `private_member`.
 *  - the canonical form being the required members only: "RFC 7638 section 3.1 example" and
 *    "public keys yield the canonical form".
 *  - the file-size bound and the x5c entry bound: "hostile input" (the oversize file, the 5 MiB entry).
 *  - decode_jwk accepting only the exact canonical bytes: "decode_jwk".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_jwk.hpp>
#include "cert_budget_shims.hpp"

#include "secret_wipe_probe.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace jwk = yuzu::shared::cert::jwk;
using yuzu::shared::cert::DecodeStatus;
using yuzu::shared::cert::Kind;

// ---- fixtures ----

const std::string kRsaN =
    "vob_54fnuLHx8RZDr6CrvfJYKQtPFVv07jAHzi4t3VGRM7FFJovGcaSMirMsusz69LljrSfTtYxX6w0Nh6ooHIAAEkphOsRKrCDg0Ajdd4Q43gvyvqjX"
    "IQyoTXxlqNW5fMCkfBFD6-bCJpng38eYa_nC6wEc5Ry14qTB1F4JzBXZMB6AL9T-GhhfRh-p0XzWDESXs_p7ggK6cB94IJ_dhOs7xVoUZIACckh823_z"
    "jaPWV6V2tPkNVF5kEf0Z825lYN9WJvjPmI7sciAZgIJmqJffVRFIX6A4LS2v9xNJ1V28AB77aejI6UGQYKqTRmoEhOnlKqVjy9wlOmlV-lZsxw";
const std::string kRsaCanonical = "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"" + kRsaN + "\"}";
const std::string kRsaId = "ea2aa7a4736c25f45cada418b02f1c5073eb8bfdbc4e43013f25ddf70a1b7ff0";

const std::string kEcX = "RGkLLwf7kKtwcud5DZJ3wJfSEuLvWylwzZlq3AeLMaE";
const std::string kEcY = "uwo1voLbELil2TGxS9pLTTkVvnKPH36JYMP4RpA1-Sk";
const std::string kEcCanonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + kEcX + "\",\"y\":\"" + kEcY + "\"}";
const std::string kEcId = "1454c26e0c4bf7b22c143f3d8580829a137bc1a7de5740f53a5761c19420ade9";

const std::string kEc384X = "swePpGmHrYeVZCRSjPxQVIZEfidPJ0bJ7TsJ1nve-TfsNsuAuc49ic5qCSbnL_TE";
const std::string kEc384Y = "O2pZADBX82jcoa9O37atJyzB9dEQ2RzDX7sKzTdlGUGFbSx8KrdcRkSMMOA3MMwq";
const std::string kEc384Id = "636a18ed70b607a41b481c26e39ff1dc5d9f7519f6458107f848174d1e1dc733";

const std::string kEdX = "cxcDW-Px_7vvt1XiTqj8b0acpgy_1RgMjszVgntdMyk";
const std::string kEdCanonical = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + kEdX + "\"}";
const std::string kEdId = "64fc257aa892016c5892cb11e3f5d36a6c1731ce39de85a331eaac5907ad9458";

// the self-signed P-256 certificate (385 bytes of DER), as an x5c entry
const std::string kCertB64 =
    "MIIBfTCCASOgAwIBAgIUBt8ArQKQFknGxNCzIHzSs7TL9xswCgYIKoZIzj0EAwIwEzERMA8GA1UEAwwIandrLXRlc3QwIBcNMjYxMjA5MTMxNzA1WhgP"
    "MjEyNjExMTUxMzE3MDVaMBMxETAPBgNVBAMMCGp3ay10ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERGkLLwf7kKtwcud5DZJ3wJfSEuLvWylw"
    "zZlq3AeLMaG7CjW+gtsQuKXZMbFL2ktNORW+co8ffolgw/hGkDX5KaNTMFEwHQYDVR0OBBYEFMkRN3aqNSVI68DxNYm+j92qxRwuMB8GA1UdIwQYMBaA"
    "FMkRN3aqNSVI68DxNYm+j92qxRwuMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAOrWvjasKivjof3KlXFx6mKtxtUkLmdajiFGy3nb"
    "+yuDAiBw/jL2opUz+MqMGrCMFsgCpRnlHtf538RRpm36CQFZJg==";
const std::string kCertSha256 = "926b6710dfa5b3193dba3b1b3a8203bf1238f1e72f8ac31efd26ed86619b890d";

// RFC 7638 section 3.1
const std::string kRfcN =
    "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMst"
    "n64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1"
    "n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
const std::string kRfcThumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

const std::string kCanary = "PRIVATE-CANARY-7f3a";

// ---- builders (JSON text is built here, outside any Catch macro) ----

std::string q(std::string_view s) { return "\"" + std::string(s) + "\""; }
std::string member(std::string_view name, std::string_view value) { return q(name) + ":" + q(value); }

std::string object(std::initializer_list<std::string> members) {
    std::string out = "{";
    for (const auto& m : members) {
        if (out.size() > 1)
            out += ',';
        out += m;
    }
    return out + "}";
}

std::string rsa_key(std::initializer_list<std::string> extra = {}) {
    std::vector<std::string> m = {member("kty", "RSA"), member("n", kRsaN), member("e", "AQAB")};
    m.insert(m.end(), extra.begin(), extra.end());
    std::string out = "{";
    for (const auto& s : m)
        out += (out.size() > 1 ? "," : "") + s;
    return out + "}";
}

std::string ec_key(std::initializer_list<std::string> extra = {}) {
    std::vector<std::string> m = {member("kty", "EC"), member("crv", "P-256"), member("x", kEcX), member("y", kEcY)};
    m.insert(m.end(), extra.begin(), extra.end());
    std::string out = "{";
    for (const auto& s : m)
        out += (out.size() > 1 ? "," : "") + s;
    return out + "}";
}

std::string ed_key(std::initializer_list<std::string> extra = {}) {
    std::vector<std::string> m = {member("kty", "OKP"), member("crv", "Ed25519"), member("x", kEdX)};
    m.insert(m.end(), extra.begin(), extra.end());
    std::string out = "{";
    for (const auto& s : m)
        out += (out.size() > 1 ? "," : "") + s;
    return out + "}";
}

std::string jwks_of(const std::vector<std::string>& keys) {
    std::string out = "{\"keys\":[";
    for (std::size_t i = 0; i < keys.size(); ++i)
        out += (i ? "," : "") + keys[i];
    return out + "]}";
}

std::span<const unsigned char> bytes_of(const std::string& s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

std::span<const unsigned char> bytes_of(const yuzu::shared::SecretBytes& s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

bool holds(const jwk::JwkFile& r, std::string_view needle) {
    const auto in = [&](const std::string& s) { return s.find(needle) != std::string::npos; };
    for (const auto& k : r.keys)
        if (k.canonical.view().find(needle) != std::string_view::npos || in(k.kid) || in(k.use) || in(k.alg) || std::ranges::any_of(k.x5c, [&](const yuzu::shared::SecretBytes& s) { return s.view().find(needle) != std::string_view::npos; }))
            return true;
    return false;
}

bool empty_result(const jwk::JwkFile& r) { return r.keys.empty(); }

// the thumbprint text of a hex SHA-256 (RFC 7638: base64url of the digest)
std::string thumbprint_of_id(const std::string& hex) {
    std::string raw;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        raw += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    std::string text = yuzu::shared::base64_encode(raw, false);
    std::ranges::replace(text, '+', '-');
    std::ranges::replace(text, '/', '_');
    return text;
}

// The scan with a count of the events the parser delivers after the name of a private member.
class CountingScan final : public nlohmann::json_sax<jwk::detail::json> {
  public:
    using json = jwk::detail::json;
    jwk::detail::Preflight scan;
    std::size_t events_after_private_name{0};

    bool null() override { return after(scan.null()); }
    bool boolean(bool v) override { return after(scan.boolean(v)); }
    bool number_integer(json::number_integer_t v) override { return after(scan.number_integer(v)); }
    bool number_unsigned(json::number_unsigned_t v) override { return after(scan.number_unsigned(v)); }
    bool number_float(json::number_float_t v, const json::string_t& text) override {
        return after(scan.number_float(v, text));
    }
    bool string(json::string_t& v) override { return after(scan.string(v)); }
    bool binary(json::binary_t& v) override { return after(scan.binary(v)); }
    bool start_object(std::size_t n) override { return after(scan.start_object(n)); }
    bool end_object() override { return after(scan.end_object()); }
    bool start_array(std::size_t n) override { return after(scan.start_array(n)); }
    bool end_array() override { return after(scan.end_array()); }
    bool key(json::string_t& name) override {
        after(true);
        private_name_seen_ = private_name_seen_ || jwk::detail::is_private_member(name);
        return scan.key(name);
    }
    bool parse_error(std::size_t pos, const std::string& last, const nlohmann::detail::exception& e) override {
        return after(scan.parse_error(pos, last, e));
    }

  private:
    bool after(bool result) {
        if (private_name_seen_)
            ++events_after_private_name;
        return result;
    }
    bool private_name_seen_{false};
};

} // namespace

TEST_CASE("jwk: RFC 7638 section 3.1 example", "[cert][jwk]") {
    const std::string input = object({member("kty", "RSA"), member("n", kRfcN), member("e", "AQAB"),
                                      member("alg", "RS256"), member("kid", "2011-04-29")});
    const auto r = jwk::parse_jwk_file(input);
    REQUIRE(r.ok);
    REQUIRE(r.keys.size() == 1);
    REQUIRE(r.keys[0].canonical == "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"" + kRfcN + "\"}");
    REQUIRE(thumbprint_of_id(yuzu::shared::cert::object_id(bytes_of(r.keys[0].canonical))) == kRfcThumbprint);
    CHECK(r.keys[0].kid == "2011-04-29");
    CHECK(r.keys[0].alg == "RS256");
    CHECK(r.keys[0].use.empty());
}

TEST_CASE("jwk: public keys yield the canonical form", "[cert][jwk]") {
    SECTION("RSA, members in any order and with extra members") {
        const std::string input = object({member("n", kRsaN), member("use", "sig"), member("e", "AQAB"), member("kty", "RSA")});
        const auto r = jwk::parse_jwk_file("  \n" + input + "\n");
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].canonical == kRsaCanonical);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.keys[0].canonical)) == kRsaId);
        CHECK(r.keys[0].use == "sig");
    }
    SECTION("EC P-256") {
        const auto r = jwk::parse_jwk_file(ec_key({member("kid", "ec-1")}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].canonical == kEcCanonical);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.keys[0].canonical)) == kEcId);
    }
    SECTION("EC P-384") {
        const std::string input =
            object({member("kty", "EC"), member("crv", "P-384"), member("x", kEc384X), member("y", kEc384Y)});
        const auto r = jwk::parse_jwk_file(input);
        REQUIRE(r.keys.size() == 1);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.keys[0].canonical)) == kEc384Id);
    }
    SECTION("OKP Ed25519") {
        const auto r = jwk::parse_jwk_file(ed_key());
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].canonical == kEdCanonical);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.keys[0].canonical)) == kEdId);
    }
    SECTION("a JWKS yields its keys in file order, with the identifiers beside each") {
        const auto r = jwk::parse_jwk_file(jwks_of({rsa_key(), ec_key({member("kid", "second")}), ed_key()}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 3);
        CHECK(r.keys[0].canonical == kRsaCanonical);
        CHECK(r.keys[1].canonical == kEcCanonical);
        CHECK(r.keys[2].canonical == kEdCanonical);
        CHECK(r.keys[0].kid.empty());
        CHECK(r.keys[1].kid == "second");
        CHECK(r.keys[2].kid.empty());
    }
    SECTION("each key keeps its own kid and its own certificate") {
        const std::string chain = "\"x5c\":[" + q(kCertB64) + "]";
        const auto r = jwk::parse_jwk_file(jwks_of({ec_key({member("kid", "first"), chain}), rsa_key({member("kid", "second"), chain})}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 2);
        CHECK(r.keys[0].canonical == kEcCanonical);
        CHECK(r.keys[0].kid == "first");
        REQUIRE(r.keys[0].x5c.size() == 1);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.keys[0].x5c[0])) == kCertSha256);
        CHECK(r.keys[1].canonical == kRsaCanonical);
        CHECK(r.keys[1].kid == "second");
        REQUIRE(r.keys[1].x5c.size() == 1);
    }
    SECTION("two entries with the same canonical bytes and different kid are both returned") {
        const auto r = jwk::parse_jwk_file(jwks_of({ed_key({member("kid", "a")}), ed_key({member("kid", "b")})}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 2);
        CHECK(r.keys[0].canonical == r.keys[1].canonical);
        CHECK(r.keys[0].kid == "a");
        CHECK(r.keys[1].kid == "b");
    }
}

TEST_CASE("jwk: decode_jwk", "[cert][jwk]") {
    using yuzu::shared::cert::decode_status_name;
    const auto field = [](const yuzu::shared::cert::ObjectRecord& rec, std::string_view key) -> std::string {
        for (const auto& f : rec.fields)
            if (f.key == key)
                return f.value;
        return "<absent>";
    };
    SECTION("RSA reads its bits from the modulus") {
        const auto rec = jwk::decode_jwk(bytes_of(kRsaCanonical));
        CHECK(rec.decode == DecodeStatus::ok);
        CHECK(rec.id == kRsaId);
        CHECK(rec.walked_as_object);
        CHECK(rec.kind == Kind::x509); // the caller sets the kind
        CHECK(rec.key_alg == "rsaEncryption");
        REQUIRE(rec.key_bits.has_value());
        CHECK(*rec.key_bits == 2048);
        CHECK(field(rec, "jwk.kty") == "RSA");
        CHECK(field(rec, "jwk.crv") == "<absent>");
    }
    SECTION("EC and OKP read their bits from the curve") {
        const auto ec = jwk::decode_jwk(bytes_of(kEcCanonical));
        CHECK(ec.decode == DecodeStatus::ok);
        CHECK(ec.key_alg == "ecPublicKey");
        CHECK(ec.key_bits == 256);
        CHECK(field(ec, "jwk.crv") == "P-256");
        const auto ed = jwk::decode_jwk(bytes_of(kEdCanonical));
        CHECK(ed.decode == DecodeStatus::ok);
        CHECK(ed.key_alg == "Ed25519");
        CHECK(ed.key_bits == 256);
        CHECK(field(ed, "jwk.kty") == "OKP");
    }
    SECTION("bytes that are not exactly a canonical key fail and are not certificates") {
        const std::string spaced = "{ \"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"" + kRsaN + "\"}";
        const std::string with_private = "{\"d\":\"" + kCanary + "\",\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"" + kRsaN + "\"}";
        const std::string truncated = kEcCanonical.substr(0, kEcCanonical.size() - 5);
        const std::string not_json = "not json";
        for (const std::string* bad : {&spaced, &with_private, &truncated, &not_json}) {
            const auto rec = jwk::decode_jwk(bytes_of(*bad));
            CHECK(rec.decode == DecodeStatus::failed);
            CHECK_FALSE(rec.walked_as_object);
            CHECK(rec.id == yuzu::shared::cert::object_id(bytes_of(*bad)));
            CHECK(rec.fields.empty());
        }
        const auto none = jwk::decode_jwk({});
        CHECK(none.decode == DecodeStatus::failed);
    }
}

TEST_CASE("jwk with a private member yields no object", "[cert][jwk]") {
    const std::string with_d = ec_key({member("d", kCanary)});
    const std::string file = jwks_of({rsa_key(), with_d, ed_key()});
    const auto r = jwk::parse_jwk_file(file);
    CHECK(r.private_seen);
    CHECK_FALSE(r.ok);
    CHECK(r.keys.empty());
    CHECK_FALSE(holds(r, kCanary));
    CHECK_FALSE(holds(r, "RSA"));

    SECTION("the x5c of the public keys of that file is not returned either") {
        const std::string with_chain = rsa_key({"\"x5c\":[" + q(kCertB64) + "]"});
        const auto both = jwk::parse_jwk_file(jwks_of({with_chain, with_d}));
        CHECK(both.private_seen);
        CHECK(both.keys.empty());
    }
    SECTION("the same key alone, as a single JWK") {
        const auto alone = jwk::parse_jwk_file(with_d);
        CHECK(alone.private_seen);
        CHECK(empty_result(alone));
    }
}

TEST_CASE("every private member name refuses the file", "[cert][jwk]") {
    for (const char* name : {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}) {
        const auto r = jwk::parse_jwk_file(jwks_of({ed_key(), rsa_key({member(name, kCanary)})}));
        INFO(name);
        CHECK(r.private_seen);
        CHECK(empty_result(r));
        CHECK_FALSE(holds(r, kCanary));
    }
    SECTION("a private member whose value is not a string") {
        const auto r = jwk::parse_jwk_file(jwks_of({rsa_key({"\"oth\":[{\"r\":\"x\"}]"})}));
        CHECK(r.private_seen);
        CHECK(empty_result(r));
    }
    SECTION("a private member on a key of a type this build does not read") {
        const std::string odd = object({member("kty", "AKP"), member("d", kCanary)});
        const auto r = jwk::parse_jwk_file(jwks_of({ed_key(), odd}));
        CHECK(r.private_seen);
        CHECK(empty_result(r));
    }
    SECTION("a private member named twice") {
        const auto r = jwk::parse_jwk_file(ed_key({member("d", "a"), member("d", kCanary)}));
        CHECK(r.private_seen);
        CHECK(empty_result(r));
    }
    SECTION("a private member on the object that holds the keys") {
        const auto r = jwk::parse_jwk_file("{\"d\":\"" + kCanary + "\",\"keys\":[" + ed_key() + "]}");
        CHECK(r.private_seen);
        CHECK(empty_result(r));
    }
}

TEST_CASE("kty oct and an unknown kty leave out that entry's key and say so", "[cert][jwk]") {
    const std::string oct = object({member("kty", "oct"), member("kid", "shared")});
    const std::string oct_with_k = object({member("kty", "oct"), member("k", kCanary)});
    const std::string unknown = object({member("kty", "AKP"), member("kid", "post-quantum")});
    SECTION("an oct entry without k yields no key and leaves the others") {
        const auto mixed = jwk::parse_jwk_file(jwks_of({oct, rsa_key()}));
        CHECK_FALSE(mixed.private_seen);
        REQUIRE(mixed.ok);
        REQUIRE(mixed.keys.size() == 1);
        CHECK(mixed.keys[0].canonical == kRsaCanonical);
        CHECK(mixed.dropped); // a key this build does not read: the file reads partial
        const auto alone = jwk::parse_jwk_file(oct);
        CHECK(alone.ok);
        CHECK_FALSE(alone.private_seen);
        CHECK(alone.dropped);
        CHECK(empty_result(alone));
    }
    SECTION("an oct entry with k refuses the file by the name k") {
        const auto mixed = jwk::parse_jwk_file(jwks_of({oct_with_k, rsa_key()}));
        CHECK(mixed.private_seen);
        CHECK_FALSE(mixed.ok);
        CHECK(empty_result(mixed));
        CHECK_FALSE(holds(mixed, kCanary));
    }
    SECTION("an unknown kty yields no key and leaves the others") {
        const auto r = jwk::parse_jwk_file(jwks_of({unknown, ed_key()}));
        CHECK_FALSE(r.private_seen);
        CHECK(r.dropped);
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].canonical == kEdCanonical);
    }
    SECTION("its x5c is still read: the certificates are public, the key is the only thing left out") {
        const std::string chain = "\"x5c\":[" + q(kCertB64) + "]";
        for (const std::string& entry : {object({member("kty", "oct"), chain}), object({member("kty", "AKP"), chain})}) {
            const auto r = jwk::parse_jwk_file(jwks_of({entry, ed_key()}));
            INFO(entry);
            REQUIRE(r.ok);
            CHECK(r.dropped);
            REQUIRE(r.keys.size() == 2); // the entry holding only its certificates, and the Ed25519 key
            CHECK(r.keys[0].canonical.empty());
            REQUIRE(r.keys[0].x5c.size() == 1);
            CHECK(yuzu::shared::cert::object_id(bytes_of(r.keys[0].x5c[0])) == kCertSha256);
            CHECK(r.keys[1].canonical == kEdCanonical);
            CHECK_FALSE(holds(r, kCanary));
        }
        // a malformed RSA entry holding a chain reads its chain too; one with no chain adds nothing
        const std::string bad_rsa = object({member("kty", "RSA"), member("n", "!"), member("e", "AQAB"), chain});
        const auto bad = jwk::parse_jwk_file(bad_rsa);
        REQUIRE(bad.ok);
        CHECK(bad.dropped);
        REQUIRE(bad.keys.size() == 1);
        CHECK(bad.keys[0].canonical.empty());
        CHECK(bad.keys[0].x5c.size() == 1);
        CHECK(empty_result(jwk::parse_jwk_file(object({member("kty", "oct")}))));
    }
}

TEST_CASE("jwk says what it left out", "[cert][jwk]") {
    const std::string over_long = object({member("kty", "RSA"), member("n", std::string(jwk::kMaxMemberChars + 4, 'A')), member("e", "AQAB")});
    const std::string short_y = object({member("kty", "EC"), member("crv", "P-256"), member("x", kEcX), member("y", kEcX.substr(0, 40))});
    SECTION("a clean file leaves nothing out") {
        const auto r = jwk::parse_jwk_file(jwks_of({rsa_key(), ec_key(), ed_key()}));
        REQUIRE(r.ok);
        CHECK(r.keys.size() == 3);
        CHECK_FALSE(r.dropped);
    }
    SECTION("an RSA entry over the member bound is left out, and the key beside it is yielded") {
        const auto r = jwk::parse_jwk_file(jwks_of({over_long, ed_key()}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].canonical == kEdCanonical);
        CHECK(r.dropped);
    }
    SECTION("an EC entry with a wrong-sized coordinate is left out") {
        const auto r = jwk::parse_jwk_file(jwks_of({short_y, ed_key()}));
        REQUIRE(r.ok);
        CHECK(r.keys.size() == 1);
        CHECK(r.dropped);
    }
    SECTION("an entry that is no object, or names no kty, is left out") {
        for (const std::string& entry : {std::string("7"), std::string("\"text\""), object({member("kid", "no-kty")}),
                                         std::string("{\"kty\":[\"EC\"]}")}) {
            const auto r = jwk::parse_jwk_file(jwks_of({entry, ed_key()}));
            INFO(entry);
            REQUIRE(r.ok);
            CHECK(r.keys.size() == 1);
            CHECK(r.dropped);
        }
    }
    SECTION("an x5c entry that did not read, or an x5c that is no array, is left out") {
        for (const std::string& chain : {"\"x5c\":[" + q("not base64!") + "]", std::string("\"x5c\":[42]"), "\"x5c\":" + q(kCertB64)}) {
            const auto r = jwk::parse_jwk_file(ec_key({chain}));
            INFO(chain);
            REQUIRE(r.ok);
            CHECK(r.keys.size() == 1);
            CHECK(r.dropped);
        }
    }
}

TEST_CASE("jwk x5c and x5u", "[cert][jwk]") {
    const std::string chain = "\"x5c\":[" + q(kCertB64) + "]";
    const std::string x5u = member("x5u", "https://example.invalid/jwk-cert.pem");
    const auto r = jwk::parse_jwk_file(ec_key({chain, x5u}));
    REQUIRE(r.ok);
    REQUIRE(r.keys.size() == 1);
    REQUIRE(r.keys[0].x5c.size() == 1);
    CHECK(r.keys[0].x5c[0].size() == 385);
    CHECK(yuzu::shared::cert::object_id(bytes_of(r.keys[0].x5c[0])) == kCertSha256);
    CHECK_FALSE(holds(r, "example.invalid"));
    CHECK_FALSE(holds(r, "x5u"));

    SECTION("an entry that is not standard base64 is left out of its key") {
        const std::string bad = "\"x5c\":[" + q("not base64!") + "," + q(kCertB64) + ",42]";
        const auto s = jwk::parse_jwk_file(ec_key({bad}));
        REQUIRE(s.ok);
        REQUIRE(s.keys.size() == 1);
        CHECK(s.keys[0].x5c.size() == 1);
        CHECK(s.dropped);
    }
    SECTION("the url alphabet is not accepted for an x5c entry") {
        const std::string url = "\"x5c\":[" + q("MIIB-_8=") + "]";
        const auto s = jwk::parse_jwk_file(ec_key({url}));
        REQUIRE(s.keys.size() == 1);
        CHECK(s.keys[0].x5c.empty());
        CHECK(s.dropped);
    }
}

TEST_CASE("jwk occurrence identifiers", "[cert][jwk]") {
    SECTION("kid, use and alg, as text") {
        const auto r = jwk::parse_jwk_file(rsa_key({member("kid", "k 1"), member("use", "sig"), member("alg", "RS256")}));
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].kid == "k 1");
        CHECK(r.keys[0].use == "sig");
        CHECK(r.keys[0].alg == "RS256");
    }
    SECTION("a value with a control character, and a value that is not text, are left empty") {
        const std::string control = "\"kid\":\"a\\u0001b\"";
        const std::string number = "\"use\":7";
        const auto r = jwk::parse_jwk_file(rsa_key({control, number, member("alg", "PS256")}));
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].kid.empty());
        CHECK(r.keys[0].use.empty());
        CHECK(r.keys[0].alg == "PS256");
    }
    SECTION("a value with a C1 control, DEL or a non-ASCII character is left empty; printable ASCII is kept") {
        const std::string c1 = "\"kid\":\"a\\u0085b\"";            // U+0085, two UTF-8 bytes that are each >= 0x80
        const std::string separator = "\"use\":\"a\\u2028b\"";      // U+2028
        const std::string accented = "\"alg\":\"cl\\u00e9\"";       // a printable non-ASCII letter
        const auto dropped = jwk::parse_jwk_file(rsa_key({c1, separator, accented}));
        REQUIRE(dropped.ok);
        REQUIRE(dropped.keys.size() == 1);
        CHECK(dropped.keys[0].kid.empty());
        CHECK(dropped.keys[0].use.empty());
        CHECK(dropped.keys[0].alg.empty());
        const std::string del = "\"kid\":\"a\\u007f\"";
        const auto no_del = jwk::parse_jwk_file(rsa_key({del}));
        REQUIRE(no_del.keys.size() == 1);
        CHECK(no_del.keys[0].kid.empty());
        const auto edges = jwk::parse_jwk_file(rsa_key({member("kid", " ~")}));
        REQUIRE(edges.keys.size() == 1);
        CHECK(edges.keys[0].kid == " ~");
    }
    SECTION("a value over kMaxPiecedPropBytes is not copied and carries its real length, whatever its bytes") {
        const std::size_t n = yuzu::shared::cert::kMaxPiecedPropBytes + 1;
        const std::string big(n, 'k');
        std::string non_text; // two octets each, neither printable ASCII
        while (non_text.size() < n)
            non_text += "\xc3\xa9";
        const auto kid = jwk::parse_jwk_file(rsa_key({member("kid", big)}));
        REQUIRE(kid.keys.size() == 1);
        CHECK(kid.keys[0].kid.empty());
        CHECK(kid.keys[0].kid_over == n);
        const auto use = jwk::parse_jwk_file(rsa_key({member("use", non_text)}));
        REQUIRE(use.keys.size() == 1);
        CHECK(use.keys[0].use.empty());
        CHECK(use.keys[0].use_over == non_text.size());
        const auto alg = jwk::parse_jwk_file(rsa_key({member("alg", big)}));
        REQUIRE(alg.keys.size() == 1);
        CHECK(alg.keys[0].alg.empty());
        CHECK(alg.keys[0].alg_over == n);
    }
    SECTION("a value over kMaxPropBytes and within kMaxPiecedPropBytes is copied whole, with no over-bound length") {
        const std::size_t n = yuzu::shared::cert::kMaxPropBytes + 1;
        const std::string big(n, 'k');
        const auto r = jwk::parse_jwk_file(rsa_key({member("kid", big), member("alg", std::string(yuzu::shared::cert::kMaxPiecedPropBytes, 'a'))}));
        REQUIRE(r.keys.size() == 1);
        CHECK((r.keys[0].kid == big));
        CHECK(r.keys[0].kid_over == 0);
        CHECK(r.keys[0].alg.size() == yuzu::shared::cert::kMaxPiecedPropBytes); // the ceiling itself is kept
        CHECK(r.keys[0].alg_over == 0);
    }
    SECTION("a value in bound has no over-bound length") {
        const auto r = jwk::parse_jwk_file(rsa_key({member("kid", "k"), "\"use\":\"a\\u0001b\""}));
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].kid_over == 0);
        CHECK(r.keys[0].use_over == 0);
    }
    SECTION("a value at kMaxPropBytes is kept") {
        const std::string edge(yuzu::shared::cert::kMaxPropBytes, 'k');
        const auto r = jwk::parse_jwk_file(rsa_key({member("kid", edge)}));
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].kid == edge);
    }
}

TEST_CASE("jwk hostile input", "[cert][jwk][cert_bounds]") {
    SECTION("empty, truncated and not JSON text is not ok") {
        for (const std::string& text : {std::string(), std::string("{"), std::string("not json"), std::string("[]"),
                                        std::string("42"), std::string("null"), ed_key().substr(0, 40),
                                        ed_key() + "x", std::string(1, '\0')}) {
            const auto r = jwk::parse_jwk_file(text);
            CHECK_FALSE(r.ok);
            CHECK_FALSE(r.private_seen);
            CHECK(empty_result(r));
        }
    }
    SECTION("1,024 keys are read, 1,025 refuse the file") {
        const std::vector<std::string> at_bound(jwk::kMaxKeys, ed_key());
        const auto ok = jwk::parse_jwk_file(jwks_of(at_bound));
        CHECK(ok.ok);
        CHECK(ok.keys.size() == jwk::kMaxKeys);
        const std::vector<std::string> over(jwk::kMaxKeys + 1, ed_key());
        const auto bad = jwk::parse_jwk_file(jwks_of(over));
        CHECK_FALSE(bad.ok);
        CHECK(empty_result(bad));
    }
    SECTION("nesting past 16 refuses the file; 16 deep does not throw") {
        const std::string deep = "{\"keys\":[" + ed_key() + "],\"z\":" + std::string(40, '[') + std::string(40, ']') + "}";
        const auto r = jwk::parse_jwk_file(deep);
        CHECK_FALSE(r.ok);
        CHECK(empty_result(r));
        const std::string bomb = std::string(1000000, '[');
        CHECK_FALSE(jwk::parse_jwk_file(bomb).ok);
        const std::string shallow = "{\"keys\":[" + ed_key() + "],\"z\":" + std::string(12, '[') + std::string(12, ']') + "}";
        CHECK(jwk::parse_jwk_file(shallow).ok);
    }
    SECTION("a file over kMaxFileBytes is not parsed") {
        const std::string big = ed_key() + std::string(jwk::kMaxFileBytes, ' ');
        const auto r = jwk::parse_jwk_file(big);
        CHECK_FALSE(r.ok);
        CHECK(empty_result(r));
    }
    SECTION("a 5 MiB x5c entry is left out; the key it sits on is kept") {
        const std::string huge(7u * 1024 * 1024, 'A'); // 5.25 MiB decoded
        REQUIRE(huge.size() % 4 == 0);
        REQUIRE(huge.size() / 4 * 3 > yuzu::shared::cert::kMaxObjectBytes);
        const auto r = jwk::parse_jwk_file(ed_key({"\"x5c\":[" + q(huge) + "]"}));
        CHECK(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].x5c.empty());
        CHECK(r.dropped);
    }
    SECTION("members that are not strings leave the entry out") {
        const std::string number_n = object({member("kty", "RSA"), "\"n\":123", member("e", "AQAB")});
        const std::string array_kty = object({"\"kty\":[\"EC\"]", member("crv", "P-256"), member("x", kEcX), member("y", kEcY)});
        const std::string null_x = object({member("kty", "OKP"), member("crv", "Ed25519"), "\"x\":null"});
        const auto r = jwk::parse_jwk_file(jwks_of({number_n, array_kty, null_x, "7", "\"text\"", ed_key()}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].canonical == kEdCanonical);
        CHECK(r.dropped);
    }
    SECTION("keys that is not an array, and a chain that is not an array") {
        CHECK_FALSE(jwk::parse_jwk_file("{\"keys\":{}}").ok);
        CHECK_FALSE(jwk::parse_jwk_file("{\"keys\":\"x\"}").ok);
        const auto r = jwk::parse_jwk_file(ed_key({"\"x5c\":\"" + kCertB64 + "\""}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        CHECK(r.keys[0].x5c.empty());
        CHECK(r.dropped);
    }
    SECTION("invalid base64url members leave the key out") {
        const std::string padded = object({member("kty", "RSA"), member("n", kRsaN + "="), member("e", "AQAB")});
        const std::string standard_alphabet = object({member("kty", "RSA"), member("n", "ab+/"), member("e", "AQAB")});
        const std::string bad_length = object({member("kty", "RSA"), member("n", kRsaN.substr(0, kRsaN.size() - 1)), member("e", "AQAB")});
        const std::string stray_bits = object({member("kty", "RSA"), member("n", kRsaN), member("e", "AR")});
        const std::string empty_e = object({member("kty", "RSA"), member("n", kRsaN), member("e", "")});
        const std::string zero_n = object({member("kty", "RSA"), member("n", "AAAA"), member("e", "AQAB")});
        const std::string over_long = object({member("kty", "RSA"), member("n", std::string(jwk::kMaxMemberChars + 4, 'A')), member("e", "AQAB")});
        const std::string short_x = object({member("kty", "OKP"), member("crv", "Ed25519"), member("x", kEdX.substr(0, 40))});
        const std::string unknown_curve = object({member("kty", "EC"), member("crv", "P-224"), member("x", kEcX), member("y", kEcY)});
        const std::string no_y = object({member("kty", "EC"), member("crv", "P-256"), member("x", kEcX)});
        const std::vector<std::string> bad = {padded,    standard_alphabet, bad_length, stray_bits, empty_e,
                                              zero_n,    over_long,         short_x,    unknown_curve, no_y};
        const auto r = jwk::parse_jwk_file(jwks_of(bad));
        REQUIRE(r.ok);
        CHECK(r.keys.empty());
        CHECK(r.dropped);
    }
}

TEST_CASE("jwk refuses a private member by name, before its value is read", "[cert][jwk]") {
    // Each text ends in a string the lexer cannot finish. A scan that read the value (or built a document)
    // before deciding would report `malformed`; the scan that stops at the name reports `private_member`.
    const std::string unfinished = "\"" + kCanary;
    const auto refused_by_name = [](const std::string& text) {
        return jwk::detail::preflight(text) == jwk::detail::Refusal::private_member;
    };
    for (const char* name : {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}) {
        INFO(name);
        const std::string on_file = "{\"kty\":\"RSA\",\"" + std::string(name) + "\":" + unfinished;
        const std::string on_key = "{\"keys\":[{\"kty\":\"RSA\",\"" + std::string(name) + "\":" + unfinished;
        CHECK(refused_by_name(on_file));
        CHECK(refused_by_name(on_key));
        const auto r = jwk::parse_jwk_file(on_key);
        CHECK(r.private_seen);
        CHECK(empty_result(r));
    }
    SECTION("the name is read decoded, and a name below the keys is a name too") {
        const std::string escaped = "{\"\\u0064\":" + unfinished;
        CHECK(refused_by_name(escaped));
        const std::string nested = "{\"keys\":[" + ed_key() + "],\"meta\":{\"x\":[{\"qi\":" + unfinished;
        CHECK(refused_by_name(nested));
        const std::string meta_k = "{\"keys\":[" + ed_key() + "],\"meta\":{\"k\":\"v\"}}";
        const auto r = jwk::parse_jwk_file(meta_k);
        CHECK(r.private_seen);
        CHECK(empty_result(r));
    }
    SECTION("a refused file is not a malformed one, and a malformed one sets no flag") {
        CHECK(jwk::detail::preflight("{\"kty\":\"RSA\",\"n\":" + unfinished) == jwk::detail::Refusal::malformed);
        CHECK_FALSE(jwk::parse_jwk_file("{\"kty\":\"RSA\",\"n\":" + unfinished).private_seen);
    }
}

TEST_CASE("a private member's value is never read", "[cert][jwk]") {
    const std::string head = "{\"kty\":\"RSA\",\"n\":" + q(kRsaN) + ",\"e\":\"AQAB\",\"d\":";
    SECTION("bytes that are not JSON follow the name: the file is refused by the name, not as malformed") {
        const std::string text = head + "\x01\x02 not json at all";
        CHECK(jwk::detail::preflight(text) == jwk::detail::Refusal::private_member);
        const auto r = jwk::parse_jwk_file(text);
        CHECK(r.private_seen);
        CHECK_FALSE(r.ok);
        CHECK(empty_result(r));
    }
    SECTION("the parser delivers the scan no event after the name") {
        for (const std::string& value : {q(kCanary), std::string("12345"), std::string("[1,2,3]"), std::string("{\"a\":1}"),
                                         std::string("\x01\x02 not json at all")}) {
            const std::string text = head + value + "}";
            CountingScan counting;
            const bool complete = jwk::detail::json::sax_parse(text.data(), text.data() + text.size(), &counting);
            CHECK_FALSE(complete);
            CHECK(counting.scan.refusal == jwk::detail::Refusal::private_member);
            CHECK(counting.events_after_private_name == 0);
        }
    }
}

TEST_CASE("a repeated member name is refused", "[cert][jwk]") {
    const auto refused = [](const std::string& text) {
        const auto r = jwk::parse_jwk_file(text);
        return !r.ok && !r.private_seen && empty_result(r);
    };
    SECTION("n twice on one key") {
        const std::string text = object({member("kty", "RSA"), member("n", kRsaN), member("n", kRsaN), member("e", "AQAB")});
        CHECK(refused(text));
        CHECK(jwk::detail::preflight(text) == jwk::detail::Refusal::repeated_member);
    }
    SECTION("kty twice, in either order, whatever the values") {
        CHECK(refused(ed_key({member("kty", "EC")})));
        CHECK(refused(ed_key({member("kty", "OKP")})));
        CHECK(refused(object({member("kty", "oct"), member("kty", "RSA"), member("n", kRsaN), member("e", "AQAB")})));
        CHECK(refused(object({member("kty", "RSA"), member("n", kRsaN), member("e", "AQAB"), member("kty", "oct")})));
    }
    SECTION("a repeated `keys` member refuses the file, the private name in the second one unread") {
        const std::string public_keys = "\"keys\":[" + ed_key() + "]";
        const std::string private_keys = "\"keys\":[" + object({member("d", kCanary)}) + "]";
        CHECK(refused("{" + public_keys + "," + private_keys + "}"));
        CHECK(refused("{" + public_keys + "," + public_keys + "}"));
    }
    SECTION("a repeat on one key refuses the keys beside it") {
        CHECK(refused(jwks_of({rsa_key(), ed_key({member("x", kEdX)})})));
    }
    SECTION("a repeat of kid, use, alg, x5c or an unread member") {
        for (const char* name : {"kid", "use", "alg", "x5c", "x5u", "extra"})
            CHECK(refused(ed_key({member(name, "a"), member(name, "b")})));
    }
    SECTION("the same name in two different objects is not a repeat") {
        const std::string text = jwks_of({ed_key({member("kid", "a")}), ed_key({member("kid", "a")})});
        const auto r = jwk::parse_jwk_file(text);
        CHECK(r.ok);
        CHECK(r.keys.size() == 2);
        CHECK(jwk::parse_jwk_file("{\"keys\":[" + ed_key() + "],\"meta\":{\"kty\":\"x\"}}").ok);
    }
    SECTION("a repeated name is refused before its value is read") {
        CHECK(jwk::detail::preflight("{\"a\":1,\"a\":" + std::string("\"unfinished")) == jwk::detail::Refusal::repeated_member);
    }
}

TEST_CASE("a repeated private name is refused as private", "[cert][jwk]") {
    const std::string public_keys = "\"keys\":[" + ed_key() + "]";
    const std::string private_keys = "\"keys\":[" + object({member("d", kCanary)}) + "]";
    const std::string overwritten_d = ed_key({member("d", kCanary), "\"d\":null"});
    const std::vector<std::string> files = {
        "{" + private_keys + "," + public_keys + "}", // the private name comes first: refused by the name
        overwritten_d,
    };
    for (const auto& file : files) {
        const auto r = jwk::parse_jwk_file(file);
        CHECK(r.private_seen);
        CHECK_FALSE(r.ok);
        CHECK(empty_result(r));
        CHECK_FALSE(holds(r, kCanary));
    }
}

TEST_CASE("jwk counts the keys as they are read", "[cert][jwk]") {
    using jwk::detail::Refusal;
    const auto entries = [](std::size_t n, std::string_view each) {
        std::string out;
        for (std::size_t i = 0; i < n; ++i)
            out += (i ? "," : "") + std::string(each);
        return out;
    };
    // a syntax error follows the last entry: the scan reaches it only if it did not stop at the count
    SECTION("1,025 objects stop the scan at the 1,025th, 1,024 reach the end of the text") {
        CHECK(jwk::detail::preflight("{\"keys\":[" + entries(jwk::kMaxKeys + 1, "{}") + ",!") == Refusal::too_many_keys);
        CHECK(jwk::detail::preflight("{\"keys\":[" + entries(jwk::kMaxKeys, "{}") + ",!") == Refusal::malformed);
        CHECK(jwk::detail::preflight("{\"keys\":[" + entries(jwk::kMaxKeys, "{}") + "]}") == Refusal::none);
    }
    SECTION("an entry of any type counts") {
        CHECK(jwk::detail::preflight("{\"keys\":[" + entries(jwk::kMaxKeys + 1, "7") + ",!") == Refusal::too_many_keys);
        CHECK(jwk::detail::preflight("{\"keys\":[" + entries(jwk::kMaxKeys + 1, "[]") + ",!") == Refusal::too_many_keys);
        CHECK(jwk::detail::preflight("{\"keys\":[" + entries(jwk::kMaxKeys + 1, "null") + ",!") == Refusal::too_many_keys);
    }
    SECTION("a `keys` member is counted on its own, and an array that is not `keys` is not counted") {
        const std::string full = "\"keys\":[" + entries(jwk::kMaxKeys, "{}") + "]";
        CHECK(jwk::detail::preflight("{" + full + "}") == Refusal::none);
        CHECK(jwk::detail::preflight("{" + full + "," + full + "}") == Refusal::repeated_member);
        CHECK(jwk::detail::preflight("{\"z\":[" + entries(2 * jwk::kMaxKeys, "{}") + "]}") == Refusal::none);
        CHECK(jwk::detail::preflight("{\"z\":{\"keys\":[" + entries(2 * jwk::kMaxKeys, "7") + "]}}") == Refusal::none);
    }
    SECTION("a file over the count is not ok and sets no flag") {
        const auto r = jwk::parse_jwk_file("{\"keys\":[" + entries(jwk::kMaxKeys + 1, "{}") + "]}");
        CHECK_FALSE(r.ok);
        CHECK_FALSE(r.private_seen);
        CHECK(empty_result(r));
    }
}

TEST_CASE("jwk budget: a cut inside the scan for a private member yields nothing, a cut after it keeps what was read",
          "[cert][jwk][budget]") {
    namespace cert = yuzu::shared::cert;
    const std::string chain = "\"x5c\":[" + q(kCertB64) + "]";
    const std::string file = "{\"keys\":[" + ed_key({chain}) + "," + ed_key({chain}) + "]}";
    auto scan_only = cert::production_budget({});
    REQUIRE(jwk::detail::preflight(file, &scan_only) == jwk::detail::Refusal::none);
    const std::uint64_t scan_steps = scan_only.steps();
    auto whole = cert::production_budget({});
    const auto full = jwk::parse_jwk_file(file, whole);
    REQUIRE(full.ok);
    REQUIRE_FALSE(full.stopped);
    REQUIRE(full.keys.size() == 2);
    REQUIRE(whole.steps() > scan_steps);
    for (std::uint64_t limit = 0; limit < whole.steps(); ++limit) {
        CAPTURE(limit);
        cert::Budget budget(cert::BudgetLimits{.steps = limit}, {}, std::nullopt, {});
        const auto r = jwk::parse_jwk_file(file, budget);
        CHECK(r.stopped);
        CHECK_FALSE(r.private_seen);
        CHECK(budget.stopped() == cert::BudgetStop::steps);
        if (limit < scan_steps) {
            CHECK_FALSE(r.ok); // the check for a private member was not finished: nothing is yielded
            CHECK(r.keys.empty());
        } else {
            CHECK(r.ok);
            CHECK(r.keys.size() <= 2);
        }
    }
}

TEST_CASE("jwk counts every value as it is read", "[cert][jwk][cert_bounds]") {
    using jwk::detail::Refusal;
    // {"keys":[<ed key>],"pad":[0,0,...]} holds seven values before the zeros: the file's own object, the keys array,
    // the key object with its three members, and the pad array
    constexpr std::size_t kFixed = 7;
    const auto zeros = [](std::size_t n) {
        std::string out;
        for (std::size_t i = 0; i < n; ++i)
            out += i ? ",0" : "0";
        return out;
    };
    const auto file = [&](std::size_t values) {
        return "{\"keys\":[" + ed_key() + "],\"pad\":[" + zeros(values - kFixed) + "]}";
    };
    SECTION("kMaxValues values are read, one more refuses the file") {
        CHECK(jwk::detail::preflight(file(jwk::kMaxValues)) == Refusal::none);
        const auto at_bound = jwk::parse_jwk_file(file(jwk::kMaxValues));
        CHECK(at_bound.ok);
        CHECK(at_bound.keys.size() == 1);
        const std::string over = file(jwk::kMaxValues + 1);
        CHECK(jwk::detail::preflight(over) == Refusal::too_large);
        const auto refused = jwk::parse_jwk_file(over);
        CHECK_FALSE(refused.ok);
        CHECK_FALSE(refused.private_seen);
        CHECK(empty_result(refused));
    }
    SECTION("the scan stops at the value over the count: a syntax error after it is never reached") {
        const std::string head = "{\"keys\":[" + ed_key() + "],\"pad\":[";
        CHECK(jwk::detail::preflight(head + zeros(jwk::kMaxValues - kFixed + 1) + ",!") == Refusal::too_large);
        CHECK(jwk::detail::preflight(head + zeros(jwk::kMaxValues - kFixed) + ",!") == Refusal::malformed);
    }
    SECTION("a value of any type counts") {
        const std::string head = "{\"pad\":[";
        for (const std::string_view each : {"null", "true", "1.5", "\"s\"", "[]", "{}"}) {
            std::string body;
            for (std::size_t i = 0; i + 1 < jwk::kMaxValues; ++i) // one more than the bound: the file's object and the pad array counted
                body += (i ? "," : "") + std::string(each);
            INFO(each);
            CHECK(jwk::detail::preflight(head + body + "]}") == Refusal::too_large);
        }
    }
}

TEST_CASE("jwk bounds nesting at 16 levels", "[cert][jwk]") {
    using jwk::detail::Refusal;
    // the file's own object is level 1; each `[` below it is one more
    const auto levels = [](std::size_t n) { return "{\"z\":" + std::string(n - 1, '[') + std::string(n - 1, ']') + "}"; };
    CHECK(jwk::detail::preflight(levels(jwk::kMaxDepth)) == Refusal::none);
    CHECK(jwk::detail::preflight(levels(jwk::kMaxDepth + 1)) == Refusal::too_deep);
    // the scan stops at the 17th level, before the text that follows it is read
    CHECK(jwk::detail::preflight("{\"z\":" + std::string(jwk::kMaxDepth, '[') + "!") == Refusal::too_deep);
    CHECK_FALSE(jwk::parse_jwk_file(levels(jwk::kMaxDepth + 1)).ok);
}

TEST_CASE("jwk scan: size and shape of the file", "[cert][jwk]") {
    using jwk::detail::Refusal;
    CHECK(jwk::detail::preflight(std::string(jwk::kMaxFileBytes + 1, ' ')) == Refusal::too_large);
    CHECK(jwk::detail::preflight("[]") == Refusal::malformed);
    CHECK(jwk::detail::preflight("7") == Refusal::malformed);
    CHECK(jwk::detail::preflight("") == Refusal::malformed);
    CHECK(jwk::detail::preflight(ed_key() + " x") == Refusal::malformed);
    CHECK(jwk::detail::preflight(ed_key()) == Refusal::none);
}

TEST_CASE("jwk wipe: the text of a member, its decode and each x5c entry are held in the wiping type", "[cert][jwk][wipe]") {
    const std::string chain = "\"x5c\":[" + q("not base64!") + "," + q(kCertB64) + "]";
    const yuzu::test::WipeProbe probe;
    const void* block = nullptr;
    std::size_t cap = 0;
    {
        const auto r = jwk::parse_jwk_file(ec_key({chain}));
        REQUIRE(r.ok);
        REQUIRE(r.keys.size() == 1);
        REQUIRE(r.keys[0].x5c.size() == 1);
        // x and y: each member's converted text and its decode are gone (the refused x5c entry never reached a block)
        CHECK(yuzu::test::WipeProbe::count() == 4);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
        block = r.keys[0].x5c[0].data();
        cap = r.keys[0].x5c[0].capacity();
        CHECK(yuzu::test::WipeProbe::records_of(block).empty()); // the kept entry is live
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
}

TEST_CASE("jwk wipe: a refused member leaves the converted text and the partial decode wiped", "[cert][jwk][wipe]") {
    const yuzu::test::WipeProbe probe;
    // a character no base64url text holds, after valid ones: the converted text so far is the one block
    CHECK_FALSE(jwk::detail::b64url_decode("Zm9v!A").has_value());
    CHECK(yuzu::test::WipeProbe::count() == 1);
    // canonical bits that no encoding has: the converted text and the partial decode are two blocks
    CHECK_FALSE(jwk::detail::b64url_decode("Zm9vZm9").has_value());
    CHECK(yuzu::test::WipeProbe::count() == 3);
    CHECK(yuzu::test::WipeProbe::every_record_zero());
    // the control: a member that decodes leaves its text block wiped and hands the decode to the caller
    const std::size_t before = yuzu::test::WipeProbe::count();
    {
        const auto ok = jwk::detail::b64url_decode("Zm9vYmFy");
        REQUIRE(ok.has_value());
        CHECK(*ok == std::string_view("foobar"));
        CHECK(yuzu::test::WipeProbe::count() == before + 1); // the text; the decode is still live
    }
    CHECK(yuzu::test::WipeProbe::count() == before + 2);
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

TEST_CASE("cert_jwk: the canonical form of a key is wiped when the parse is destroyed", "[cert_jwk][wipe]") {
    const std::string text = R"({"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]})";
    const yuzu::test::WipeProbe probe;
    const char* block = nullptr;
    std::size_t capacity = 0;
    std::size_t before = 0; // the block's address may have served an earlier buffer
    {
        const auto file = jwk::parse_jwk_file(text);
        REQUIRE(file.keys.size() == 1);
        block = file.keys[0].canonical.data();
        capacity = file.keys[0].canonical.capacity();
        before = yuzu::test::WipeProbe::records_of(block).size();
    }
    const auto records = yuzu::test::WipeProbe::records_of(block);
    REQUIRE(records.size() == before + 1);
    CHECK(records.back().capacity == capacity);
    CHECK(records.back().all_zero);
}
