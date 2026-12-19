/**
 * test_certificates_relatives.cpp -- the relatives of the certificate (a revocation list, a trust list, a request,
 * an attribute certificate, an OCSP response, a timestamp token, a card verifiable certificate) as objects of the
 * certificates plugin: the decode seam (certificates_ssh_openpgp.hpp decode_object), the row writer's rule for a
 * certificate request (agents/shared/cert_rows.hpp for_each_row), and the files that hold them as `scan` reads them
 * (certificates_scan.hpp). Every case runs over bytes handed in: no file, no process, no OS call.
 *
 * The vectors are the fixtures of the decoders' own tests: tests/unit/cert_revocation_fixtures.hpp (a list and a
 * response written by OpenSSL), cert_request_fixtures.hpp (a real request whose challengePassword is the sentinel,
 * and the builders), cert_signed_relatives_fixtures.hpp (a trust list and a timestamp token), and a card
 * verifiable certificate built below.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - the seam: a decode_object case that does not stamp its kind, or that calls another kind's decoder, fails
 *    [decode_object] (the kind of each record, and the matrix of every fixture against every kind).
 *  - a certificate request has no `bytes` row: deleting the `kind == csr` test in for_each_row (cert_rows.hpp), or
 *    decode_object's `csr` case not stamping the kind (the record would be an x509 one and its bytes would be
 *    written), fails "a certificate request is written without bytes rows" in the cert row's kind, the `bytes|`
 *    rows and the base64 of the whole request.
 *  - a value of a request over kInlineValueBytes is `-` with the note `value_unlocated`: the over-bound test on
 *    names and sans (and the withheld-bytes clause on fields) in for_each_row fails "a request value over the inline
 *    bound is value_unlocated"; the control, a request inside the bound, has no such note.
 *  - every other kind keeps its `bytes` rows: a withhold rule that is not keyed on the kind fails "every other
 *    relative keeps its bytes rows".
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_ssh_openpgp.hpp"

#include <base64.hpp>
#include <cert_rows.hpp>

#include "cert_corpus_fixtures.hpp"
#include "cert_request_fixtures.hpp"
#include "cert_revocation_fixtures.hpp"
#include "cert_signed_relatives_fixtures.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sc = yuzu::shared::cert;
namespace so = yuzu::certificates_ssh_openpgp;
namespace corpus = yuzu::test::certcorpus;
namespace rev = yuzu::test::revocation_fixtures;
namespace req = yuzu::test::certrequest;
namespace sr = yuzu::test::signed_relatives;

namespace {

using Bytes = std::vector<unsigned char>;

std::span<const unsigned char> span_of(const Bytes& b) {
    return {b.data(), b.size()};
}

std::string_view text_of(const Bytes& b) {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

/// A card verifiable certificate (BSI TR-03110): 0x7F21 { 0x7F4E { profile, authority, key, holder, role, effective,
/// expiry }, signature }, the default object of test_cert_cvc.cpp.
const std::string kCvcHex =
    "7f2181e77f4e81a05f290100420f4445544553544356434130303030317f494f060a04007f00070202020203864104040404040404040404"
    "040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404045f"
    "200f4445544553545445524d30303030317f4c12060904007f000703010202530500000000035f25060205000100015f2406030500010001"
    "5f37405a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a";

/// One fixture of each relative kind.
struct Fixture {
    sc::Kind kind;
    const char* name;
    Bytes bytes;
};

std::vector<Fixture> fixtures() {
    return {
        {sc::Kind::crl, "crl", rev::from_hex(rev::kCrlHex)},
        {sc::Kind::ctl, "ctl", sr::ctl_token()},
        {sc::Kind::csr, "csr", req::from_hex(req::kRealCsrHex)},
        {sc::Kind::attr_cert, "attr_cert", req::attr_cert()},
        {sc::Kind::ocsp_response, "ocsp_response", rev::from_hex(rev::kOcspHex)},
        {sc::Kind::timestamp_token, "timestamp_token", sr::tst_token()},
        {sc::Kind::cvc, "cvc", req::from_hex(kCvcHex)},
    };
}

sc::ObjectRecord decode(sc::Kind kind, const Bytes& bytes) {
    auto budget = sc::production_budget({}, {});
    return so::decode_object(kind, span_of(bytes), std::nullopt, budget);
}

/// The columns of a row, split on a pipe that is not escaped.
std::vector<std::string> columns(const std::string& row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            out.back() += "\\|";
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

/// The whole row group of one object at one place, identity rows included.
std::vector<std::string> rows_of(const sc::ObjectRecord& rec, const Bytes& bytes) {
    sc::Occurrence occ;
    occ.source_kind = "file";
    occ.source_id = "scan:/t";
    occ.store_id = "/t";
    occ.store_or_path = "/t/object";
    std::vector<std::string> rows;
    const bool whole = sc::for_each_row(rec, span_of(bytes), occ, true, 0, [&](std::size_t, std::string_view row) {
        rows.emplace_back(row);
        return true;
    });
    REQUIRE(whole);
    return rows;
}

bool starts_with_any_row(const std::vector<std::string>& rows, std::string_view prefix) {
    return std::ranges::any_of(rows, [&](const std::string& r) { return r.starts_with(prefix); });
}

/// The first row of a group that begins `kind|`.
std::optional<std::vector<std::string>> first_row(const std::vector<std::string>& rows, std::string_view kind) {
    for (const std::string& r : rows)
        if (r.starts_with(std::string(kind) + "|"))
            return columns(r);
    return std::nullopt;
}

std::string lower_hex(std::string_view s) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    for (const char c : s) {
        out += kDigits[(static_cast<unsigned char>(c) >> 4) & 0xF];
        out += kDigits[static_cast<unsigned char>(c) & 0xF];
    }
    return out;
}

bool any_row_holds(const std::vector<std::string>& rows, std::string_view needle) {
    return std::ranges::any_of(rows, [&](const std::string& r) { return r.find(needle) != std::string::npos; });
}

} // namespace

TEST_CASE("decode_object reads each relative with its own decoder and names its kind", "[cert_relatives][decode_object]") {
    for (const Fixture& f : fixtures()) {
        INFO(f.name);
        const sc::ObjectRecord rec = decode(f.kind, f.bytes);
        CHECK(rec.kind == f.kind);
        CHECK(rec.decode == sc::DecodeStatus::ok);
        CHECK(rec.walked_as_certificate);
        CHECK(rec.id == sc::object_id(span_of(f.bytes)));
    }
}

TEST_CASE("every relative is accepted by exactly one kind and an X.509 certificate by x509 alone",
          "[cert_relatives][decode_object]") {
    const Bytes leaf = req::from_hex(corpus::kRsaLeafHex);
    std::vector<Fixture> all = fixtures();
    all.push_back({sc::Kind::x509, "x509", leaf});
    for (const Fixture& f : all) {
        for (std::size_t k = 0; k < sc::kKindNames.size(); ++k) {
            const auto kind = static_cast<sc::Kind>(k);
            INFO(f.name << " read as " << sc::kind_name(kind));
            const sc::ObjectRecord rec = decode(kind, f.bytes);
            CHECK(rec.walked_as_certificate == (kind == f.kind));
        }
    }
}

TEST_CASE("a certificate request is written without bytes rows", "[cert_relatives][csr_bytes]") {
    const Bytes der = req::from_hex(req::kRealCsrHex);
    REQUIRE(text_of(der).find(req::kChallengeSentinel) != std::string_view::npos); // the bytes do hold the password
    const sc::ObjectRecord rec = decode(sc::Kind::csr, der);
    REQUIRE(rec.walked_as_certificate);
    REQUIRE(rec.kind == sc::Kind::csr);
    const std::vector<std::string> rows = rows_of(rec, der);

    // the request is written: a cert row of kind csr, and its decoded data points
    const auto cert_row = first_row(rows, "cert");
    REQUIRE(cert_row.has_value());
    CHECK((*cert_row)[1] == rec.id);
    CHECK((*cert_row)[2] == "csr");
    CHECK(starts_with_any_row(rows, "occ|"));
    CHECK(starts_with_any_row(rows, "field|" + rec.id + "|csr.attributes|"));
    CHECK(starts_with_any_row(rows, "san|" + rec.id + "|"));
    CHECK(starts_with_any_row(rows, "name|" + rec.id + "|subject|"));

    // no bytes row, and the password in no row in clear, as hex or inside the base64 of the whole request
    CHECK_FALSE(starts_with_any_row(rows, "bytes|"));
    CHECK_FALSE(any_row_holds(rows, req::kChallengeSentinel));
    CHECK_FALSE(any_row_holds(rows, lower_hex(req::kChallengeSentinel)));
    CHECK_FALSE(any_row_holds(rows, yuzu::shared::base64_encode(text_of(der))));

    // control: another kind of the family keeps its bytes row, the whole object in base64
    const Bytes ac = req::attr_cert();
    const std::vector<std::string> ac_rows = rows_of(decode(sc::Kind::attr_cert, ac), ac);
    CHECK(any_row_holds(ac_rows, "bytes|" + sc::object_id(span_of(ac)) + "|0|" + std::to_string(ac.size()) + "|" +
                                     yuzu::shared::base64_encode(text_of(ac))));
}

TEST_CASE("a request value over the inline bound is value_unlocated", "[cert_relatives][csr_bytes]") {
    const std::string big(sc::kInlineValueBytes + 1, 'a');
    struct Case {
        const char* what;
        req::CsrParts parts;
        const char* row_kind;
        std::size_t value_column;
    };
    req::CsrParts long_subject;
    long_subject.subject = req::dir_name(big);
    req::CsrParts long_san;
    long_san.attributes = req::tlv(0xA0, req::extension_request(req::san_extension(req::dns_name(big))));
    const std::array<Case, 2> cases = {{{"a subject attribute", long_subject, "name", 7},
                                        {"an alternative name", long_san, "san", 5}}};
    for (const Case& c : cases) {
        INFO(c.what);
        const Bytes der = req::csr(c.parts);
        const sc::ObjectRecord rec = decode(sc::Kind::csr, der);
        REQUIRE(rec.walked_as_certificate);
        const std::vector<std::string> rows = rows_of(rec, der);
        const auto value_row = first_row(rows, c.row_kind);
        REQUIRE(value_row.has_value());
        REQUIRE(value_row->size() > c.value_column);
        CHECK((*value_row)[c.value_column] == "-"); // over the bound: no inline value
        const auto cert_row = first_row(rows, "cert");
        REQUIRE(cert_row.has_value());
        CHECK(cert_row->back().find("value_unlocated") != std::string::npos);
        CHECK_FALSE(starts_with_any_row(rows, "bytes|")); // and no bytes rows for a span to name
        CHECK_FALSE(any_row_holds(rows, big));
    }

    // control: a request inside the bound has no such note
    const Bytes small = req::csr();
    const auto small_cert = first_row(rows_of(decode(sc::Kind::csr, small), small), "cert");
    REQUIRE(small_cert.has_value());
    CHECK(small_cert->back().find("value_unlocated") == std::string::npos);
}

TEST_CASE("every other relative keeps its bytes rows", "[cert_relatives][csr_bytes]") {
    for (const Fixture& f : fixtures()) {
        if (f.kind == sc::Kind::csr)
            continue;
        INFO(f.name);
        REQUIRE(f.bytes.size() <= sc::kBytesChunkRaw); // one bytes row holds the whole object
        const sc::ObjectRecord rec = decode(f.kind, f.bytes);
        const std::vector<std::string> rows = rows_of(rec, f.bytes);
        const auto cert_row = first_row(rows, "cert");
        REQUIRE(cert_row.has_value());
        CHECK((*cert_row)[2] == f.name);
        CHECK(any_row_holds(rows, "bytes|" + rec.id + "|0|" + std::to_string(f.bytes.size()) + "|" +
                                      yuzu::shared::base64_encode(text_of(f.bytes))));
    }
}
