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
 *  - Preflight::string, the kty `oct` test: "kty oct yields nothing and refuses the file" and "a repeated member
 *    cannot hide a private one".
 *  - Preflight::element, the `kMaxKeys` count: "jwk counts the keys as they are read" and "hostile input".
 *  - Preflight::open, the `kMaxDepth` test: "jwk hostile input" (nesting) and "jwk bounds nesting at 16 levels".
 *  - the scan running before the document is built (parse_bounded calling preflight first): the unfinished-value
 *    cases of "jwk refuses a private member by name, before its value is read" read `malformed`, not
 *    `private_member`.
 *  - the canonical form being the required members only: "RFC 7638 section 3.1 example" and
 *    "public keys yield the canonical form".
 *  - the file-size bound and the x5c entry bound: "hostile input" (the oversize file, the 5 MiB entry).
 *  - add_prop's printable-ASCII rule: "jwk occurrence properties" (the C1 control and non-ASCII cases).
 *  - decode_jwk accepting only the exact canonical bytes: "decode_jwk".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_jwk.hpp>

#include <algorithm>
#include <cstddef>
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

bool holds(const jwk::JwkFile& r, std::string_view needle) {
    const auto in = [&](const std::string& s) { return s.find(needle) != std::string::npos; };
    if (std::ranges::any_of(r.jwks, in) || std::ranges::any_of(r.x5c, in))
        return true;
    for (const auto& list : r.props)
        for (const auto& p : list)
            if (in(p.key) || in(p.value))
                return true;
    return false;
}

bool empty_result(const jwk::JwkFile& r) { return r.jwks.empty() && r.props.empty() && r.x5c.empty(); }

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

} // namespace

TEST_CASE("jwk: RFC 7638 section 3.1 example", "[cert][jwk]") {
    const std::string input = object({member("kty", "RSA"), member("n", kRfcN), member("e", "AQAB"),
                                      member("alg", "RS256"), member("kid", "2011-04-29")});
    const auto r = jwk::parse_jwk_file(input);
    REQUIRE(r.ok);
    REQUIRE(r.jwks.size() == 1);
    REQUIRE(r.jwks[0] == "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"" + kRfcN + "\"}");
    REQUIRE(thumbprint_of_id(yuzu::shared::cert::object_id(bytes_of(r.jwks[0]))) == kRfcThumbprint);
    REQUIRE(r.props.size() == 1);
    REQUIRE(r.props[0].size() == 2);
    CHECK(r.props[0][0].key == "jwk.kid");
    CHECK(r.props[0][0].value == "2011-04-29");
    CHECK(r.props[0][1].key == "jwk.alg");
    CHECK(r.props[0][1].value == "RS256");
}

TEST_CASE("jwk: public keys yield the canonical form", "[cert][jwk]") {
    SECTION("RSA, members in any order and with extra members") {
        const std::string input = object({member("n", kRsaN), member("use", "sig"), member("e", "AQAB"), member("kty", "RSA")});
        const auto r = jwk::parse_jwk_file("  \n" + input + "\n");
        REQUIRE(r.ok);
        REQUIRE(r.jwks.size() == 1);
        CHECK(r.jwks[0] == kRsaCanonical);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.jwks[0])) == kRsaId);
        CHECK(r.skipped == 0);
    }
    SECTION("EC P-256") {
        const auto r = jwk::parse_jwk_file(ec_key({member("kid", "ec-1")}));
        REQUIRE(r.ok);
        REQUIRE(r.jwks.size() == 1);
        CHECK(r.jwks[0] == kEcCanonical);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.jwks[0])) == kEcId);
    }
    SECTION("EC P-384") {
        const std::string input =
            object({member("kty", "EC"), member("crv", "P-384"), member("x", kEc384X), member("y", kEc384Y)});
        const auto r = jwk::parse_jwk_file(input);
        REQUIRE(r.jwks.size() == 1);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.jwks[0])) == kEc384Id);
    }
    SECTION("OKP Ed25519") {
        const auto r = jwk::parse_jwk_file(ed_key());
        REQUIRE(r.ok);
        REQUIRE(r.jwks.size() == 1);
        CHECK(r.jwks[0] == kEdCanonical);
        CHECK(yuzu::shared::cert::object_id(bytes_of(r.jwks[0])) == kEdId);
    }
    SECTION("a JWKS yields its keys in file order, with props beside each") {
        const auto r = jwk::parse_jwk_file(jwks_of({rsa_key(), ec_key({member("kid", "second")}), ed_key()}));
        REQUIRE(r.ok);
        REQUIRE(r.jwks.size() == 3);
        REQUIRE(r.props.size() == 3);
        CHECK(r.jwks[0] == kRsaCanonical);
        CHECK(r.jwks[1] == kEcCanonical);
        CHECK(r.jwks[2] == kEdCanonical);
        CHECK(r.props[0].empty());
        REQUIRE(r.props[1].size() == 1);
        CHECK(r.props[1][0].value == "second");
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
        CHECK(rec.walked_as_certificate);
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
            CHECK_FALSE(rec.walked_as_certificate);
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
    CHECK(r.jwks.empty());
    CHECK(r.x5c.empty());
    CHECK(r.props.empty());
    CHECK_FALSE(holds(r, kCanary));
    CHECK_FALSE(holds(r, "RSA"));

    SECTION("the x5c of the public keys of that file is not returned either") {
        const std::string with_chain = rsa_key({"\"x5c\":[" + q(kCertB64) + "]"});
        const auto both = jwk::parse_jwk_file(jwks_of({with_chain, with_d}));
        CHECK(both.private_seen);
        CHECK(both.x5c.empty());
        CHECK(both.jwks.empty());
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

TEST_CASE("kty oct yields nothing and refuses the file", "[cert][jwk]") {
    const std::string oct = object({member("kty", "oct"), member("kid", "shared")});
    const auto alone = jwk::parse_jwk_file(oct);
    CHECK(alone.private_seen);
    CHECK_FALSE(alone.ok);
    CHECK(empty_result(alone));
    const auto mixed = jwk::parse_jwk_file(jwks_of({ed_key(), oct}));
    CHECK(mixed.private_seen);
    CHECK(empty_result(mixed));
}

TEST_CASE("jwk x5c and x5u", "[cert][jwk]") {
    const std::string chain = "\"x5c\":[" + q(kCertB64) + "]";
    const std::string x5u = member("x5u", "https://example.invalid/jwk-cert.pem");
    const auto r = jwk::parse_jwk_file(ec_key({chain, x5u}));
    REQUIRE(r.ok);
    REQUIRE(r.jwks.size() == 1);
    REQUIRE(r.x5c.size() == 1);
    CHECK(r.x5c[0].size() == 385);
    CHECK(yuzu::shared::cert::object_id(bytes_of(r.x5c[0])) == kCertSha256);
    CHECK_FALSE(holds(r, "example.invalid"));
    CHECK_FALSE(holds(r, "x5u"));
    CHECK(r.skipped == 0);

    SECTION("an entry that is not standard base64 is left out and counted") {
        const std::string bad = "\"x5c\":[" + q("not base64!") + "," + q(kCertB64) + ",42]";
        const auto s = jwk::parse_jwk_file(ec_key({bad}));
        REQUIRE(s.ok);
        CHECK(s.jwks.size() == 1);
        CHECK(s.x5c.size() == 1);
        CHECK(s.skipped == 2);
    }
    SECTION("the url alphabet is not accepted for an x5c entry") {
        const std::string url = "\"x5c\":[" + q("MIIB-_8=") + "]";
        const auto s = jwk::parse_jwk_file(ec_key({url}));
        CHECK(s.x5c.empty());
        CHECK(s.skipped == 1);
    }
}

TEST_CASE("jwk occurrence properties", "[cert][jwk]") {
    SECTION("kid, use and alg, as text") {
        const auto r = jwk::parse_jwk_file(rsa_key({member("kid", "k 1"), member("use", "sig"), member("alg", "RS256")}));
        REQUIRE(r.props.size() == 1);
        REQUIRE(r.props[0].size() == 3);
        CHECK(r.props[0][0].key == "jwk.kid");
        CHECK(r.props[0][1].key == "jwk.use");
        CHECK(r.props[0][2].key == "jwk.alg");
        CHECK(r.props[0][0].len == 3);
        CHECK_FALSE(r.props[0][0].over_bound);
    }
    SECTION("a value with a control character, and a value that is not text, are left out") {
        const std::string control = "\"kid\":\"a\\u0001b\"";
        const std::string number = "\"use\":7";
        const auto r = jwk::parse_jwk_file(rsa_key({control, number, member("alg", "PS256")}));
        REQUIRE(r.props.size() == 1);
        REQUIRE(r.props[0].size() == 1);
        CHECK(r.props[0][0].key == "jwk.alg");
        CHECK(r.skipped == 0);
    }
    SECTION("a value with a C1 control, DEL or a non-ASCII character is left out; printable ASCII is kept") {
        const std::string c1 = "\"kid\":\"a\\u0085b\"";            // U+0085, two UTF-8 bytes that are each >= 0x80
        const std::string separator = "\"use\":\"a\\u2028b\"";      // U+2028
        const std::string accented = "\"alg\":\"cl\\u00e9\"";       // a printable non-ASCII letter
        const auto dropped = jwk::parse_jwk_file(rsa_key({c1, separator, accented}));
        REQUIRE(dropped.ok);
        REQUIRE(dropped.props.size() == 1);
        CHECK(dropped.props[0].empty());
        CHECK(dropped.skipped == 0);
        const std::string del = "\"kid\":\"a\\u007f\"";
        const auto no_del = jwk::parse_jwk_file(rsa_key({del}));
        REQUIRE(no_del.props.size() == 1);
        CHECK(no_del.props[0].empty());
        const auto edges = jwk::parse_jwk_file(rsa_key({member("kid", " ~")}));
        REQUIRE(edges.props.size() == 1);
        REQUIRE(edges.props[0].size() == 1);
        CHECK(edges.props[0][0].value == " ~");
    }
    SECTION("a value over kMaxPropBytes is `-` with its real length") {
        const std::string big(yuzu::shared::cert::kMaxPropBytes + 1, 'k');
        const auto r = jwk::parse_jwk_file(rsa_key({member("kid", big)}));
        REQUIRE(r.props.size() == 1);
        REQUIRE(r.props[0].size() == 1);
        CHECK(r.props[0][0].value == "-");
        CHECK(r.props[0][0].len == big.size());
        CHECK(r.props[0][0].over_bound);
    }
    SECTION("a value at kMaxPropBytes is kept") {
        const std::string edge(yuzu::shared::cert::kMaxPropBytes, 'k');
        const auto r = jwk::parse_jwk_file(rsa_key({member("kid", edge)}));
        REQUIRE(r.props[0].size() == 1);
        CHECK(r.props[0][0].value == edge);
        CHECK_FALSE(r.props[0][0].over_bound);
    }
}

TEST_CASE("jwk hostile input", "[cert][jwk]") {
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
        CHECK(ok.jwks.size() == jwk::kMaxKeys);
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
        CHECK(r.jwks.size() == 1);
        CHECK(r.x5c.empty());
        CHECK(r.skipped == 1);
    }
    SECTION("members that are not strings leave the key out and count it") {
        const std::string number_n = object({member("kty", "RSA"), "\"n\":123", member("e", "AQAB")});
        const std::string array_kty = object({"\"kty\":[\"EC\"]", member("crv", "P-256"), member("x", kEcX), member("y", kEcY)});
        const std::string null_x = object({member("kty", "OKP"), member("crv", "Ed25519"), "\"x\":null"});
        const auto r = jwk::parse_jwk_file(jwks_of({number_n, array_kty, null_x, "7", "\"text\"", ed_key()}));
        REQUIRE(r.ok);
        CHECK(r.jwks.size() == 1);
        CHECK(r.skipped == 5);
    }
    SECTION("keys that is not an array, and a chain that is not an array") {
        CHECK_FALSE(jwk::parse_jwk_file("{\"keys\":{}}").ok);
        CHECK_FALSE(jwk::parse_jwk_file("{\"keys\":\"x\"}").ok);
        const auto r = jwk::parse_jwk_file(ed_key({"\"x5c\":\"" + kCertB64 + "\""}));
        CHECK(r.ok);
        CHECK(r.x5c.empty());
        CHECK(r.skipped == 1);
    }
    SECTION("duplicate members: the last one is read, and a repeated private name still refuses") {
        const auto r = jwk::parse_jwk_file(ed_key({member("kty", "EC")}));
        CHECK(r.ok);
        CHECK(r.jwks.empty());
        CHECK(r.skipped == 1);
        const auto twice = jwk::parse_jwk_file(object({member("kty", "OKP"), member("kty", "OKP"), member("crv", "Ed25519"),
                                                       member("x", kEdX), member("x", kEdX)}));
        REQUIRE(twice.jwks.size() == 1);
        CHECK(twice.jwks[0] == kEdCanonical);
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
        CHECK(r.jwks.empty());
        CHECK(r.skipped == bad.size());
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
    SECTION("kty oct is decided on the kty value, and nothing after it is read") {
        const std::string oct = "{\"kty\":\"oct\"" + unfinished;
        CHECK(refused_by_name(oct));
        const std::string escaped = "{\"kty\":\"o\\u0063t\"" + unfinished;
        CHECK(refused_by_name(escaped));
    }
    SECTION("a refused file is not a malformed one, and a malformed one sets no flag") {
        CHECK(jwk::detail::preflight("{\"kty\":\"RSA\",\"n\":" + unfinished) == jwk::detail::Refusal::malformed);
        CHECK_FALSE(jwk::parse_jwk_file("{\"kty\":\"RSA\",\"n\":" + unfinished).private_seen);
    }
}

TEST_CASE("a repeated member cannot hide a private one", "[cert][jwk]") {
    const std::string public_keys = "\"keys\":[" + ed_key() + "]";
    const std::string private_keys = "\"keys\":[" + object({member("d", kCanary)}) + "]";
    const std::string oct_then_rsa = object({member("kty", "oct"), member("kty", "RSA"), member("n", kRsaN), member("e", "AQAB")});
    const std::string rsa_then_oct = object({member("kty", "RSA"), member("n", kRsaN), member("e", "AQAB"), member("kty", "oct")});
    const std::string overwritten_d = ed_key({member("d", kCanary), "\"d\":null"});
    const std::vector<std::string> files = {
        "{" + private_keys + "," + public_keys + "}",   // the later `keys` replaces the earlier in a document
        "{" + public_keys + "," + private_keys + "}",
        oct_then_rsa,
        rsa_then_oct,
        jwks_of({ed_key(), oct_then_rsa}),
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
    SECTION("each `keys` member is counted on its own, and an array that is not `keys` is not counted") {
        const std::string full = "\"keys\":[" + entries(jwk::kMaxKeys, "{}") + "]";
        CHECK(jwk::detail::preflight("{" + full + "," + full + "}") == Refusal::none);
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
