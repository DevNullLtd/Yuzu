/**
 * test_cert_rows_filter.cpp -- the row generator, its budgets and key table (agents/shared/cert_rows.hpp)
 * and the predicate filter with its convenience table (agents/shared/cert_filter.hpp). Pure.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - escaping: a value that reaches a row without row_field, or a control octet that is not folded, adds a
 *    column or a row in the injection case.
 *  - order: any other order of the row kinds, or an occ and prop prefix that moves when the identity rows are
 *    switched off, fails the order case; first_row must skip the rows before it without building them.
 *  - budgets: a row over kMaxRowBytes (a 64 KiB property, a 4096-byte value of worst-case escaping, a full
 *    bytes chunk) fails the largest-row case; a chunk over 48 KiB raw, or bytes that do not reassemble byte
 *    for byte, fails the 3 MiB case.
 *  - values: an over-bound value written inline, or a span dropped from it, a property that is not inline, or
 *    an over-bound property without its real length and note, fails the representation cases.
 *  - windows: a piece of an object over the bound whose `bytes` rows restart their offset at 0, carry the piece's
 *    length as the total, are dropped for a skipped decode, or are written for a request fails the window cases;
 *    a later piece that writes an occ, prop or cert row fails the later-piece case.
 *  - key table: a key in the table that no predicate can match, or a key a decode emits that is not in the
 *    table, fails the table cases.
 *  - filter: each operator on each field type, `any value matches` for a repeated key, `absent` over every
 *    value, lt and gt refused for text, the 16-predicate cap and the closed refusal tokens.
 *  - convenience: each parameter rewrites to the predicate the table states, in table order, and an
 *    unparseable value is refused rather than ignored.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_cvc.hpp>
#include <cert_filter.hpp>
#include <cert_jwk.hpp>
#include <cert_openpgp.hpp>
#include <cert_request.hpp>
#include "cert_budget_shims.hpp"
#include <cert_revocation.hpp>
#include <cert_signed_relatives.hpp>
#include <cert_ssh.hpp>
#include <cert_x509.hpp>

#include "cert_corpus_fixtures.hpp"
#include "cert_request_fixtures.hpp"
#include "cert_revocation_fixtures.hpp"
#include "cert_signed_relatives_fixtures.hpp"
#include "cert_ssh_openpgp_fixtures.hpp"

#include <algorithm>
#include <array>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace corpus = yuzu::test::certcorpus;
namespace ssh_fx = yuzu::test::ssh_openpgp_fixtures;

namespace {

using Bytes = std::vector<unsigned char>;

Bytes from_hex(const std::string& h) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

/// One decoded record per decoder of a relative of the certificate: the lists, response and request OpenSSL wrote
/// where the fixtures have them, and the builders' valid objects for the rest. A delta list is there for `crl.delta`.
std::vector<cert::ObjectRecord> relative_records() {
    namespace rev = yuzu::test::revocation_fixtures;
    namespace req = yuzu::test::certrequest;
    namespace sr = yuzu::test::signed_relatives;
    // a card verifiable certificate: 0x7F21 { 0x7F4E { profile, authority, key, holder, role, effective, expiry }, signature }
    static const std::string kCvcHex =
        "7f2181e77f4e81a05f290100420f4445544553544356434130303030317f494f060a04007f00070202020203864104040404040404040404"
        "040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404045f"
        "200f4445544553545445524d30303030317f4c12060904007f000703010202530500000000035f25060205000100015f2406030500010001"
        "5f37405a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
        "5a5a5a5a5a5a5a5a5a5a5a";
    const auto span = [](const Bytes& b) { return std::span<const unsigned char>(b.data(), b.size()); };
    std::vector<cert::ObjectRecord> out;
    for (const std::string* hex : {&rev::kCrlHex, &rev::kCrlDeltaHex}) {
        const Bytes b = from_hex(*hex);
        out.push_back(cert::decode_crl(span(b)));
    }
    const Bytes ocsp = from_hex(rev::kOcspHex);
    out.push_back(cert::decode_ocsp_response(span(ocsp)));
    const Bytes csr = req::csr();
    out.push_back(cert::decode_csr(span(csr)));
    const Bytes ac = req::attr_cert();
    out.push_back(cert::decode_attr_cert(span(ac)));
    const Bytes ctl = sr::ctl_token();
    out.push_back(cert::decode_ctl(span(ctl)));
    const Bytes tst = sr::tst_token();
    out.push_back(cert::decode_timestamp_token(span(tst)));
    const Bytes cvc = from_hex(kCvcHex);
    out.push_back(cert::decode_cvc(span(cvc)));
    return out;
}

/// The columns of a row: split on a pipe that is not escaped.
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

struct Written {
    std::vector<std::string> rows;
    std::vector<std::size_t> indexes;
};

Written write(const cert::ObjectRecord& rec, const Bytes& bytes, const cert::Occurrence& occ, bool identity,
              std::size_t first_row = 0, std::optional<cert::Window> window = std::nullopt) {
    Written w;
    const bool done = cert::for_each_row(rec, {bytes.data(), bytes.size()}, occ, identity, first_row,
                                         [&](std::size_t i, std::string_view row) {
                                             w.indexes.push_back(i);
                                             w.rows.emplace_back(row);
                                             return true;
                                         },
                                         window);
    REQUIRE(done);
    return w;
}

std::string kind_of(const std::string& row) {
    return row.substr(0, row.find('|'));
}

cert::ObjectRecord decode(const std::string& hex, std::optional<std::int64_t> as_of = std::nullopt) {
    const Bytes b = from_hex(hex);
    return yuzu::cert_x509::decode_x509({b.data(), b.size()}, as_of);
}

cert::Occurrence an_occurrence() {
    cert::Occurrence o;
    o.source_kind = "machine";
    o.source_id = "win:LocalMachine\\Root";
    o.store_id = "LocalMachine\\Root";
    o.store_or_path = "LocalMachine\\Root";
    o.alias = "friendly";
    o.ordinal = 3;
    o.discriminator = "0";
    return o;
}

} // namespace

TEST_CASE("cert_rows: a subject holding a pipe, CR, LF and a trailing backslash cannot add a row or a column",
          "[cert_rows]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'a');
    rec.decode = cert::DecodeStatus::ok;
    const std::string nasty = "a|b\r\nc\td\x01" "e\x7f" "f\\";
    rec.subject = nasty;
    rec.issuer = nasty;
    rec.fields.push_back({"x509.subject_name", cert::FieldType::text, nasty, cert::Span{1, 2}});
    rec.names.push_back({"subject", 0, 0, "2.5.4.3", "utf8", nasty, cert::Span{1, 2}});
    rec.sans.push_back({"subject", 0, "dns", nasty, cert::Span{1, 2}});
    cert::Occurrence occ = an_occurrence();
    occ.alias = nasty;
    occ.user = nasty;
    occ.props.push_back({"win.friendly_name", cert::FieldType::text, nasty, nasty.size(), false});
    const auto w = write(rec, {}, occ, true);
    REQUIRE(w.rows.size() == 6); // occ, prop, cert, field, name, san: no row was added
    const std::size_t expected[] = {12, 7, 12, 7, 10, 8};
    for (std::size_t i = 0; i < w.rows.size(); ++i) {
        INFO("row " << i << ": " << w.rows[i]);
        CHECK(columns(w.rows[i]).size() == expected[i]); // and no column
        CHECK(w.rows[i].find('\n') == std::string::npos);
        CHECK(w.rows[i].find('\r') == std::string::npos);
        CHECK(w.rows[i].find('\x01') == std::string::npos);
        CHECK(w.rows[i].find('\x7f') == std::string::npos);
        CHECK(w.rows[i].find('\t') == std::string::npos);
    }
    CHECK(w.rows[2].find("a\\|b  c d e f/") != std::string::npos); // folded, escaped, trailing backslash made a slash
}

TEST_CASE("cert_rows: a group is written in the fixed order and the leading rows do not depend on the identity rows",
          "[cert_rows]") {
    const Bytes der = from_hex(corpus::kRsaLeafHex);
    const auto rec = decode(corpus::kRsaLeafHex, 1767225600);
    cert::Occurrence occ = an_occurrence();
    occ.props.push_back({"win.archived", cert::FieldType::boolean, "false", 5, false});
    occ.props.push_back({"win.friendly_name", cert::FieldType::text, "leaf", 4, false});
    const auto full = write(rec, der, occ, true);
    const auto lean = write(rec, der, occ, false);
    REQUIRE(lean.rows.size() == 3);
    CHECK(kind_of(lean.rows[0]) == "occ");
    CHECK(kind_of(lean.rows[1]) == "prop");
    CHECK(kind_of(lean.rows[2]) == "prop");
    for (std::size_t i = 0; i < lean.rows.size(); ++i)
        CHECK(full.rows[i] == lean.rows[i]);

    // kinds in order: occ prop* cert field* name* san* ext* bytes*
    static const std::vector<std::string> order = {"occ", "prop", "cert", "field", "name", "san", "ext", "bytes"};
    std::size_t at = 0;
    for (const auto& row : full.rows) {
        const std::string k = kind_of(row);
        while (at < order.size() && order[at] != k)
            ++at;
        REQUIRE(at < order.size());
    }
    CHECK(std::ranges::count_if(full.rows, [](const auto& r) { return kind_of(r) == "cert"; }) == 1);
    CHECK(std::ranges::count_if(full.rows, [](const auto& r) { return kind_of(r) == "ext"; }) == 14);
    CHECK(std::ranges::count_if(full.rows, [](const auto& r) { return kind_of(r) == "san"; }) == 10);
    CHECK(std::ranges::count_if(full.rows, [](const auto& r) { return kind_of(r) == "name"; }) == 10);
    CHECK(std::ranges::count_if(full.rows, [](const auto& r) { return kind_of(r) == "bytes"; }) == 1);
    CHECK(columns(full.rows[3])[0] == "cert");
    for (std::size_t i = 0; i < full.indexes.size(); ++i)
        CHECK(full.indexes[i] == i);

    // first_row skips the rows before it, and what follows is identical
    for (const std::size_t first : {std::size_t{1}, std::size_t{3}, std::size_t{40}, full.rows.size() - 1}) {
        const auto resumed = write(rec, der, occ, true, first);
        REQUIRE(resumed.rows.size() == full.rows.size() - first);
        CHECK(resumed.indexes.front() == first);
        for (std::size_t i = 0; i < resumed.rows.size(); ++i)
            CHECK(resumed.rows[i] == full.rows[first + i]);
    }
    CHECK(write(rec, der, occ, true, full.rows.size()).rows.empty());

    // the stop: a refused row ends the group at once and says so
    std::size_t seen = 0;
    const bool done = cert::for_each_row(rec, {der.data(), der.size()}, occ, true, 0,
                                         [&](std::size_t, std::string_view) { return ++seen < 5; });
    CHECK_FALSE(done);
    CHECK(seen == 5);
}

TEST_CASE("cert_rows: the occ row, a cert row and the field spans use the stated columns", "[cert_rows]") {
    const Bytes der = from_hex(corpus::kRsaLeafHex);
    const auto rec = decode(corpus::kRsaLeafHex, 1767225600);
    cert::Occurrence occ = an_occurrence();
    occ.offset = 4096;
    const auto w = write(rec, der, occ, true);
    const auto occ_cols = columns(w.rows[0]);
    REQUIRE(occ_cols.size() == 12);
    CHECK(occ_cols[1] == rec.id);
    CHECK(occ_cols[2] == cert::occ_id(rec.id, occ));
    CHECK(occ_cols[3] == "machine");
    CHECK(occ_cols[5] == "LocalMachine\\Root");
    CHECK(occ_cols[9] == "friendly");
    CHECK(occ_cols[10] == "3");
    CHECK(occ_cols[11] == "4096");
    const auto cert_cols = columns(w.rows[1]);
    REQUIRE(cert_cols.size() == 12);
    CHECK(cert_cols[2] == "x509");
    CHECK(cert_cols[3] == "ok");
    CHECK(cert_cols[6] == "2025-01-01T00:00:00Z");
    CHECK(cert_cols[8] == "rsaEncryption");
    CHECK(cert_cols[9] == "2048");
    CHECK(cert_cols[10] == "sha256WithRSAEncryption");
    CHECK(cert_cols[11] == "-");
    // a value read from the object has its span, a computed one has `-|-`
    for (const auto& row : w.rows) {
        const auto c = columns(row);
        if (c[0] != "field")
            continue;
        REQUIRE(c.size() == 7);
        if (c[2] == "x509.serial") {
            CHECK(c[4] == "A1B2C3D4E5F6");
            CHECK(c[5] == "15");
            CHECK(c[6] == "7");
        }
        if (c[2] == "x509.sha1") {
            CHECK(c[5] == "-");
            CHECK(c[6] == "-");
        }
    }
    // the ext row: order, oid, critical, decode, len, value, offset
    for (const auto& row : w.rows) {
        const auto c = columns(row);
        if (c[0] == "ext" && c[2] == "0") {
            REQUIRE(c.size() == 9);
            CHECK(c[3] == "2.5.29.19");
            CHECK(c[4] == "true");
            CHECK(c[5] == "ok");
            CHECK(c[6] == "2");
            CHECK(c[7] == "3000");
            CHECK(c[8] == "603");
        }
    }
}

TEST_CASE("cert_rows: a value over 4096 bytes is written `-` with its span, a property is always inline",
          "[cert_rows]") {
    const Bytes der = from_hex(corpus::kLongSanHex);
    const auto rec = decode(corpus::kLongSanHex);
    const auto w = write(rec, der, an_occurrence(), true);
    bool found = false;
    for (const auto& row : w.rows) {
        const auto c = columns(row);
        if (c[0] == "field" && c[2] == "x509.san") {
            found = true;
            CHECK(c[4] == "-");
            CHECK(c[5] != "-");
            CHECK(std::stoul(c[6]) == 4219);
        }
        if (c[0] == "san") {
            CHECK(c[5] == "-");
            CHECK(std::stoul(c[7]) == 4219);
        }
    }
    CHECK(found);

    // an over-bound DN is `-` in the cert row; its span is on the field row
    cert::ObjectRecord big;
    big.id = std::string(64, 'b');
    big.subject = std::string(5000, 's');
    big.issuer = "short";
    big.fields.push_back({"x509.subject_name", cert::FieldType::text, big.subject, cert::Span{10, 5000}});
    const auto bw = write(big, {}, an_occurrence(), true);
    CHECK(columns(bw.rows[1])[4] == "-");
    CHECK(columns(bw.rows[1])[5] == "short");
    CHECK(columns(bw.rows[1])[11] == "-"); // located: no note
    CHECK(columns(bw.rows[2])[2] == "x509.subject_name");
    CHECK(columns(bw.rows[2])[4] == "-");
    CHECK(columns(bw.rows[2])[5] == "10");
    CHECK(columns(bw.rows[2])[6] == "5000");

    // the same value with no span cannot be located: `-` and a note, never silently
    big.fields[0].span.reset();
    const auto uw = write(big, {}, an_occurrence(), true);
    CHECK(columns(uw.rows[1])[11] == "value_unlocated");
    CHECK(columns(uw.rows[2])[4] == "-");
    CHECK(columns(uw.rows[2])[5] == "-");
    CHECK(columns(uw.rows[2])[6] == "-");

    // a property: text as text, bytes as hex, the raw length, never a span
    cert::Occurrence occ = an_occurrence();
    occ.props.push_back({"win.friendly_name", cert::FieldType::text, "My cert", 7, false});
    occ.props.push_back({"win.eku_prop", cert::FieldType::bytes, "0a0b", 2, false});
    const auto pw = write(big, {}, occ, false);
    REQUIRE(pw.rows.size() == 3);
    const auto p1 = columns(pw.rows[1]);
    REQUIRE(p1.size() == 7);
    CHECK(p1[3] == "win.friendly_name");
    CHECK(p1[4] == "text");
    CHECK(p1[5] == "My cert");
    CHECK(p1[6] == "7");
    const auto p2 = columns(pw.rows[2]);
    CHECK(p2[4] == "bytes");
    CHECK(p2[5] == "0a0b");
    CHECK(p2[6] == "2");
    CHECK(p1[2] == cert::occ_id(big.id, occ));

    // one over the reader's bound: `-`, its real length, then the note row
    cert::Occurrence over = an_occurrence();
    over.props.push_back({"win.prop.99", cert::FieldType::bytes, "", 70000, true});
    const auto ow = write(big, {}, over, false);
    REQUIRE(ow.rows.size() == 3);
    const auto o1 = columns(ow.rows[1]);
    CHECK(o1[3] == "win.prop.99");
    CHECK(o1[5] == "-");
    CHECK(o1[6] == "70000");
    const auto o2 = columns(ow.rows[2]);
    CHECK(o2[3] == "note");
    CHECK(o2[5] == "prop_over_bound:win.prop.99");
}

TEST_CASE("cert_rows: a 3 MiB object's bytes rows reassemble byte for byte and no chunk exceeds 48 KiB raw",
          "[cert_rows]") {
    Bytes big(3u * 1024 * 1024 + 17);
    for (std::size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<unsigned char>((i * 31 + (i >> 8)) & 0xFF);
    cert::ObjectRecord rec;
    rec.id = cert::object_id({big.data(), big.size()});
    rec.decode = cert::DecodeStatus::failed;
    const auto w = write(rec, big, an_occurrence(), true);
    Bytes assembled;
    std::size_t expected_off = 0, chunks = 0;
    for (const auto& row : w.rows) {
        const auto c = columns(row);
        if (c[0] != "bytes")
            continue;
        REQUIRE(c.size() == 5);
        CHECK(c[1] == rec.id);
        CHECK(std::stoul(c[2]) == expected_off);
        CHECK(std::stoul(c[3]) == big.size());
        CHECK(c[4].size() <= 64 * 1024); // 48 KiB of bytes is 64 KiB of base64
        const auto chunk = yuzu::shared::base64_decode(c[4]);
        REQUIRE(chunk.has_value());
        CHECK(chunk->size() <= cert::kBytesChunkRaw);
        assembled.insert(assembled.end(), chunk->begin(), chunk->end());
        expected_off += chunk->size();
        ++chunks;
        CHECK(row.size() <= cert::kMaxRowBytes);
    }
    CHECK(chunks == (big.size() + cert::kBytesChunkRaw - 1) / cert::kBytesChunkRaw);
    CHECK((assembled == big));

    // a skipped (over the object bound) object has no bytes rows
    rec.decode = cert::DecodeStatus::skipped;
    rec.notes.push_back("over_object_bound");
    const auto s = write(rec, big, an_occurrence(), true);
    CHECK(std::ranges::none_of(s.rows, [](const auto& r) { return kind_of(r) == "bytes"; }));
    CHECK(columns(s.rows[1])[3] == "skipped");
    CHECK(columns(s.rows[1])[11] == "over_object_bound");
}

TEST_CASE("cert_rows: no row exceeds kMaxRowBytes, and a fresh slice always has room for one",
          "[cert_rows]") {
    static_assert(cert::kMaxRowBytes + cert::kTailReserve <= cert::kSliceBytes);
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'c');
    rec.decode = cert::DecodeStatus::ok;
    const std::string pipes(cert::kInlineValueBytes, '|'); // worst-case escaping doubles it
    rec.subject = pipes;
    rec.issuer = pipes;
    rec.key_alg = std::string(5000, '|');
    rec.fields.push_back({std::string(300, 'k') + "|", cert::FieldType::text, pipes, cert::Span{0, 1}});
    rec.names.push_back({"subject", 1, 1, std::string(300, '1'), std::string(300, '|'), pipes, cert::Span{0, 1}});
    rec.sans.push_back({"subject", 1, std::string(300, '|'), pipes, cert::Span{0, 1}});
    rec.notes = {std::string(2000, '|')};
    cert::Occurrence occ;
    occ.source_kind = std::string(300, '|');
    for (std::string* f : {&occ.source_id, &occ.store_id, &occ.store_or_path, &occ.user, &occ.container, &occ.alias})
        *f = std::string(10000, '|');
    cert::Prop worst_text{std::string(300, '|'), cert::FieldType::text, std::string(cert::kMaxPropBytes, '|'),
                          cert::kMaxPropBytes, false};
    cert::Prop worst_hex{"win.prop.1", cert::FieldType::bytes, std::string(2 * cert::kMaxPropBytes, 'f'),
                         cert::kMaxPropBytes, false};
    occ.props = {worst_text, worst_hex};
    Bytes bytes(cert::kBytesChunkRaw * 2 + 5, 0xFF);
    const auto w = write(rec, bytes, occ, true);
    std::size_t largest = 0;
    for (const auto& row : w.rows)
        largest = (std::max)(largest, row.size());
    CHECK(largest <= cert::kMaxRowBytes);
    CHECK(largest >= 2 * cert::kMaxPropBytes); // the largest row really is the 64 KiB property
    for (const auto& row : w.rows)
        CHECK(row.find('\n') == std::string::npos);
    // the coverage row of a source with the longest id still fits its reservation
    const std::string cov = cert::coverage_row(std::string(5000, '|'), std::string(500, 'x'), "partial",
                                               "deadline_exceeded", 18446744073709551615ull);
    CHECK(cov.size() <= cert::kCoverageRowBytes);
}

TEST_CASE("cert_rows: a coverage row carries every reason the source met, counted, and its unit is sanitised",
          "[cert_rows]") {
    cert::CoverageTally t;
    t.add(cert::CoverageState::partial, "read_failed");
    t.add(cert::CoverageState::inaccessible, "permission_denied");
    t.add(cert::CoverageState::partial, "read_failed");
    CHECK(cert::coverage_row("linux:/etc/ssl", "file", cert::token(t.state()), t.reasons(), 4) ==
          "coverage|linux:/etc/ssl|file|partial|read_failed*2,permission_denied|objects=4");

    // a ninth distinct reason stands for itself as `more_reasons`, and the widest tally still fits the reservation
    cert::CoverageTally worst;
    std::size_t n = 0;
    for (const auto r : cert::kReasons) {
        if (n++ == 8)
            break;
        worst.add(cert::CoverageState::partial, *cert::reason_from(r), 4294967295u);
    }
    worst.add(cert::CoverageState::partial, *cert::reason_from(cert::kReasons[8]));
    REQUIRE(worst.more());
    const std::string cov = cert::coverage_row(std::string(5000, '|'), std::string(500, 'x'), "not_attempted",
                                               worst.reasons(), 18446744073709551615ull, std::string(500, '|'));
    CHECK(cov.size() <= cert::kCoverageRowBytes);
    CHECK(worst.reasons().size() <= cert::kMaxReasonsListBytes);
    CHECK(worst.reasons().ends_with(",more_reasons"));

    // a unit that is not a token cannot add a column or a line
    CHECK(cert::coverage_row("a", "file", "complete", "", 2, "ro|ws\nx") == "coverage|a|file|complete|-|ro\\|ws x=2");
}

TEST_CASE("cert_rows: a gap row names the source, the reason and the place, and clamps the place", "[cert_rows]") {
    CHECK(cert::gap_row("walk:/home", "permission_denied", "/home/jsmith/b.pem") ==
          "gap|walk:/home|permission_denied|/home/jsmith/b.pem");
    CHECK(cert::gap_row("walk:/home", "unreadable_file", "/a|b\nc") == "gap|walk:/home|unreadable_file|/a\\|b c");
    const std::string longest = cert::gap_row(std::string(5000, '|'), std::string(500, 'x'), std::string(5000, '|'));
    CHECK(longest.size() <= cert::kMaxRowBytes);
    CHECK(cert::gap_row("a", "r", std::string(cert::kMaxGapAtBytes + 100, 'p')).size() ==
          std::string("gap|a|r|").size() + cert::kMaxGapAtBytes);
    CHECK(std::ranges::count(cert::kRowKinds, std::string_view{"gap"}) == 1);
}

TEST_CASE("cert_rows: the coverage, cursor and trailer rows have the stated shapes", "[cert_rows]") {
    CHECK(cert::coverage_row("win:LocalMachine\\Root", "machine", "complete", "", 12) ==
          "coverage|win:LocalMachine\\Root|machine|complete|-|objects=12");
    CHECK(cert::coverage_row("linux:/etc/ssl/certs", "trust", "inaccessible", "permission_denied", 0) ==
          "coverage|linux:/etc/ssl/certs|trust|inaccessible|permission_denied|objects=0");
    CHECK(cert::cursor_row("cd1.abc.def") == "cursor|cd1.abc.def");
    CHECK(cert::trailer_row("discover", "ok", "", 3, "0123456789abcdef", std::nullopt, {true, 0, 0}) ==
          "discover|ok|-|seq=3|q=01234567|as_of=-|coverage=complete|gaps=0|not_attempted=0");
    CHECK(cert::trailer_row("discover", "invalid", "bad_cursor", 0, "deadbeef", 1767225600, {}) ==
          "discover|invalid|bad_cursor|seq=0|q=deadbeef|as_of=2026-01-01T00:00:00Z|coverage=partial|gaps=0|not_attempted=0");
    // protocols has no time: as_of is "-"; a finished plan is complete only with both counts zero
    CHECK(cert::trailer_row("protocols", "ok", "", 2, "00ff00ff", std::nullopt, {true, 2, 1}) ==
          "protocols|ok|-|seq=2|q=00ff00ff|as_of=-|coverage=partial|gaps=2|not_attempted=1");
    CHECK(cert::trailer_row("protocols", "ok", "", 2, "00ff00ff", std::nullopt, {true, 0, 1}).contains("|coverage=partial|"));
    CHECK(cert::trailer_row("protocols", "ok", "", 2, "00ff00ff", std::nullopt, {true, 1, 0}).contains("|coverage=partial|"));
    CHECK(cert::trailer_row("protocols", "ok", "", 2, "00ff00ff", std::nullopt, {false, 0, 0}).contains("|coverage=partial|")); // more slices follow
    CHECK(cert::trailer_row("protocols", "ok", "", 2, "00ff00ff", std::nullopt, {true, 0, 0}).contains("|coverage=complete|"));
    CHECK(cert::kRowKinds.size() == 13);
}

TEST_CASE("cert_rows: every key in the table is matched by at least one predicate", "[cert_rows][cert_filter]") {
    const auto sample = [](cert::FieldType t) -> std::string {
        switch (t) {
        case cert::FieldType::integer: return "5";
        case cert::FieldType::time: return "2026-01-01T00:00:00Z";
        case cert::FieldType::oid: return "1.2.3";
        case cert::FieldType::bytes: return "aabb";
        case cert::FieldType::boolean: return "true";
        default: return "value";
        }
    };
    cert::ObjectRecord empty_ok;
    empty_ok.decode = cert::DecodeStatus::ok;
    std::set<std::string_view> seen;
    for (const auto& k : cert::kKeyTable) {
        INFO("key " << k.key);
        CHECK(seen.insert(k.key).second); // no duplicate
        CHECK(k.key.size() <= cert::kMaxKeyBytes);
        CHECK_FALSE(k.what.empty());
        cert::ObjectRecord rec;
        rec.id = std::string(64, 'a');
        rec.decode = cert::DecodeStatus::ok; // a failed decode is never judged on a decoded key (own case below)
        cert::Occurrence occ;
        const std::string v = sample(k.type);
        switch (k.where) {
        case cert::KeyWhere::field: rec.fields.push_back({std::string(k.key), k.type, v, std::nullopt}); break;
        case cert::KeyWhere::prop: occ.props.push_back({std::string(k.key), k.type, v, v.size(), false}); break;
        case cert::KeyWhere::occ_column:
            if (k.key == "occ.source_kind") occ.source_kind = v;
            else if (k.key == "occ.source_id") occ.source_id = v;
            else if (k.key == "occ.store_id") occ.store_id = v;
            else if (k.key == "occ.store_or_path") occ.store_or_path = v;
            else if (k.key == "occ.user") occ.user = v;
            else if (k.key == "occ.container") occ.container = v;
            else occ.alias = v;
            break;
        case cert::KeyWhere::object: break; // `kind`: the object's own
        }
        const std::string exists = std::string(k.key) + " exists";
        const auto parsed = cert::parse_where(exists);
        REQUIRE(parsed.error.empty());
        CHECK(cert::matches_all(parsed.predicates, rec, {}, occ));
        if (k.where != cert::KeyWhere::object) // an object with no such value does not match `exists`
            CHECK_FALSE(cert::matches_all(parsed.predicates, empty_ok, {}, cert::Occurrence{}));
        const auto absent = cert::parse_where(std::string(k.key) + " absent");
        CHECK_FALSE(cert::matches_all(absent.predicates, rec, {}, occ));
        const std::string eq = std::string(k.key) + " eq " + (k.key == "kind" ? "x509" : v);
        const auto eqp = cert::parse_where(eq);
        REQUIRE(eqp.error.empty());
        CHECK(cert::matches_all(eqp.predicates, rec, {}, occ));
    }
}

TEST_CASE("cert_rows: the key table is the closed set of keys a decode emits", "[cert_rows][cert_filter]") {
    const std::string* vectors[] = {
        &corpus::kRsaLeafHex,    &corpus::kRsaCaHex,   &corpus::kEcCaHex,      &corpus::kEd25519Hex,
        &corpus::kRsaPssHex,     &corpus::kMlDsa44Hex, &corpus::kDsa1024Hex,   &corpus::kEcExplicitHex,
        &corpus::kV1Hex,         &corpus::kExoticExtsHex, &corpus::kManySansHex, &corpus::kUniqueIdsHex,
        &corpus::kCdpPolicyVariantsHex, &corpus::kBadExpiryHex,
    };
    std::set<std::string> emitted;
    for (const std::string* hex : vectors)
        for (const auto& f : decode(*hex, 1767225600).fields)
            emitted.insert(f.key);
    // the SSH decoder's keys come from the ssh-keygen fixtures
    const auto ssh_blob = [](std::string_view line) {
        const auto a = line.find(' ');
        const auto b = line.find(' ', a + 1);
        return *yuzu::shared::base64_decode(std::string(line.substr(a + 1, b == std::string_view::npos ? b : b - a - 1)));
    };
    for (const auto& c : ssh_fx::kSshCerts) {
        const std::string blob = ssh_blob(c.line);
        for (const auto& f : cert::decode_ssh({reinterpret_cast<const unsigned char*>(blob.data()), blob.size()}).fields)
            emitted.insert(f.key);
    }
    // the OpenPGP decoder's keys come from the gpg fixtures
    for (const auto* k : {&ssh_fx::kAlice, &ssh_fx::kBob, &ssh_fx::kCarol, &ssh_fx::kEveRevoked}) {
        const auto split = cert::split_openpgp_keyring(k->binary, 4);
        for (const auto& c : split.certs)
            for (const auto& f : cert::decode_openpgp({reinterpret_cast<const unsigned char*>(c.bytes.data()), c.bytes.size()},
                                                      [](std::span<const unsigned char> d) {
                                                          return yuzu::cert_x509::digest_hex(EVP_sha1(), d);
                                                      }).fields)
                emitted.insert(f.key);
    }
    // the JWK decoder's keys: an RSA key and an EC key, each in the canonical form the decoder accepts
    const std::string jwk_rsa = "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"sA\"}";
    const std::string jwk_ec = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"RGkLLwf7kKtwcud5DZJ3wJfSEuLvWylwzZlq3AeLMaE\","
                               "\"y\":\"uwo1voLbELil2TGxS9pLTTkVvnKPH36JYMP4RpA1-Sk\"}";
    for (const std::string* jwk_text : {&jwk_rsa, &jwk_ec}) {
        const cert::ObjectRecord rec = cert::jwk::decode_jwk(
            {reinterpret_cast<const unsigned char*>(jwk_text->data()), jwk_text->size()});
        REQUIRE(rec.decode == cert::DecodeStatus::ok);
        for (const auto& f : rec.fields)
            emitted.insert(f.key);
    }
    // the decoders of the relatives: every record is an accepted object, and its keys are the table's
    for (const auto& rec : relative_records()) {
        INFO("relative " << rec.id);
        REQUIRE(rec.walked_as_object);
        for (const auto& f : rec.fields)
            emitted.insert(f.key);
    }
    for (const auto& key : emitted) {
        INFO("emitted key " << key);
        const cert::KeyInfo* info = cert::find_key(key);
        if (info == nullptr) {
            CHECK(cert::is_dynamic_key(key));
        } else {
            CHECK(info->where == cert::KeyWhere::field);
        }
    }
    for (const auto& k : cert::kKeyTable)
        if (k.where == cert::KeyWhere::field) {
            INFO("table key " << k.key << " is never emitted by the corpus");
            CHECK(emitted.contains(std::string(k.key)));
        }
    // the dynamic parts are the two information access families the variants vector carries
    CHECK(emitted.contains("x509.ext.aia.1.3.6.1.5.5.7.48.9"));
    CHECK(emitted.contains("x509.ext.sia.1.3.6.1.5.5.7.48.10"));
}

TEST_CASE("cert_filter: each operator on each field type, a repeated key matches if any value matches",
          "[cert_filter]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'a');
    rec.decode = cert::DecodeStatus::ok; // a decoded key is judged only on an object that decoded
    rec.fields = {
        {"x509.subject_name", cert::FieldType::text, "Hello World", std::nullopt},
        {"x509.key.bits", cert::FieldType::integer, "2048", std::nullopt},
        {"x509.not_after", cert::FieldType::time, "2026-06-01T12:00:00Z", std::nullopt},
        {"x509.sig_alg", cert::FieldType::oid, "1.3.6.1.5.5.7.3.1", std::nullopt},
        {"x509.ext.ski", cert::FieldType::bytes, "00aabbccdd", std::nullopt},
        {"x509.self_signed", cert::FieldType::boolean, "true", std::nullopt},
        {"x509.san", cert::FieldType::text, "alpha", std::nullopt},
        {"x509.san", cert::FieldType::text, "beta", std::nullopt},
        {"x509.san", cert::FieldType::text, "gamma", std::nullopt},
    };
    const auto hit = [&](const std::string& where) {
        const auto p = cert::parse_where(where);
        REQUIRE(p.error.empty());
        return cert::matches_all(p.predicates, rec, {}, {});
    };
    // The parser refuses an operator a key's type cannot take, so the matcher's own safety for such a predicate
    // is driven with hand-built ones: it must never match one that did not come from the parser.
    const auto raw_hit = [&](const std::string& key, cert::Op op, const std::string& value) {
        const std::vector<cert::Predicate> preds = {cert::Predicate{key, op, value, {}}};
        return cert::matches_all(preds, rec, {}, {});
    };
    // exists and absent
    CHECK(hit("x509.subject_name exists"));
    CHECK_FALSE(hit("x509.ian exists"));
    CHECK(hit("x509.ian absent"));
    CHECK_FALSE(hit("x509.san absent"));
    // text
    CHECK(hit("x509.subject_name eq Hello World"));
    CHECK_FALSE(hit("x509.subject_name eq hello world"));
    CHECK(hit("x509.subject_name contains lo Wo"));
    CHECK(hit("x509.subject_name contains LO wO")); // contains folds ASCII case; eq does not
    CHECK_FALSE(hit("x509.subject_name contains lo  Wo"));
    CHECK(hit("x509.subject_name in x,Hello World,y"));
    CHECK_FALSE(hit("x509.subject_name in x,y"));
    // int: numeric
    CHECK(hit("x509.key.bits eq 2048"));
    CHECK(hit("x509.key.bits lt 4096"));
    CHECK_FALSE(hit("x509.key.bits lt 2048"));
    CHECK(hit("x509.key.bits gt 1024"));
    CHECK_FALSE(hit("x509.key.bits gt 2048"));
    CHECK(hit("x509.key.bits in 1,2048"));
    CHECK_FALSE(raw_hit("x509.key.bits", cert::Op::contains, "20")); // contains is not for integers (the parser refuses it)
    // time: ordered text
    CHECK(hit("x509.not_after lt 2026-07-01T00:00:00Z"));
    CHECK(hit("x509.not_after gt 2026-01-01T00:00:00Z"));
    CHECK_FALSE(hit("x509.not_after gt 2026-06-01T12:00:00Z"));
    CHECK(hit("x509.not_after eq 2026-06-01T12:00:00Z"));
    // oid
    CHECK(hit("x509.sig_alg eq 1.3.6.1.5.5.7.3.1"));
    CHECK(hit("x509.sig_alg contains 5.5.7"));
    // bytes: hex, eq in either case, a byte-aligned substring
    CHECK(hit("x509.ext.ski eq 00AABBCCDD"));
    CHECK(hit("x509.ext.ski contains aabb"));
    CHECK(hit("x509.ext.ski contains BBCC"));
    CHECK_FALSE(hit("x509.ext.ski contains abbc")); // found at an odd offset: not a byte substring
    CHECK_FALSE(hit("x509.ext.ski contains ee"));
    // boolean
    CHECK(hit("x509.self_signed eq true"));
    CHECK_FALSE(hit("x509.self_signed eq false"));
    // repeated: any value
    CHECK(hit("x509.san eq beta"));
    CHECK(hit("x509.san contains amm"));
    CHECK_FALSE(hit("x509.san eq delta"));
    CHECK(hit("x509.san in zzz,gamma"));
    // all must hold
    CHECK(hit("x509.subject_name exists;x509.key.bits gt 1;x509.san eq alpha"));
    CHECK_FALSE(hit("x509.subject_name exists;x509.key.bits gt 1;x509.san eq delta"));
    // a type mismatch never matches (hand-built predicates, see raw_hit): "Hello World" is below "Zzz" as text,
    // so a lexical compare would match the first one; "true" is above "1"
    CHECK_FALSE(raw_hit("x509.subject_name", cert::Op::lt, "Zzz"));
    CHECK_FALSE(raw_hit("x509.self_signed", cert::Op::gt, "1"));
    CHECK_FALSE(raw_hit("x509.key.bits", cert::Op::lt, "notanumber"));
}

TEST_CASE("cert_filter: two different requests never share a canonical form", "[cert_filter]") {
    const auto form = [](const std::string& where) {
        const auto p = cert::parse_where(where);
        REQUIRE(p.error.empty());
        return cert::canonical_form(p.predicates);
    };
    // a comma inside an element (%2C) is not a second element
    CHECK(form("occ.alias in a%2Cb") != form("occ.alias in a,b"));
    // a newline inside a value (%0A) is not a second predicate
    CHECK(form("occ.alias eq a%0Aocc.user eq b") != form("occ.alias eq a;occ.user eq b"));
    // a value that spells the next predicate's key and operator
    CHECK(form("occ.alias eq a%0A1:x") != form("occ.alias eq a"));
    // where an element ends and the list ends
    CHECK(form("occ.alias in a,b;occ.user eq c") != form("occ.alias in a;occ.user eq b%2Cc"));
    CHECK(form("occ.alias in ab") != form("occ.alias in a,b"));
    // equal predicates give equal text, whatever the spelling of an escape
    CHECK(form("occ.alias in a,b") == form("occ.alias in a,b"));
    CHECK(form("occ.alias eq %61") == form("occ.alias eq a"));
    // the operator is part of the form
    CHECK(form("occ.alias eq a") != form("occ.alias contains a"));
    CHECK(form("occ.alias exists") != form("occ.alias absent"));
}

TEST_CASE("cert_filter: sig_alg=sha1 finds every spelling of the SHA-1 signature algorithms", "[cert_filter]") {
    // the three names the decode emits for a SHA-1 signature (cert_der.hpp oid_name)
    const auto sweep = [](const std::string& sig_alg_name) {
        cert::ObjectRecord rec;
        rec.id = std::string(64, 'a');
        rec.decode = cert::DecodeStatus::ok;
        rec.fields = {{"x509.sig_alg.name", cert::FieldType::text, sig_alg_name, std::nullopt}};
        const std::vector<std::pair<std::string, std::string>> given = {{"sig_alg", "sha1"}};
        const auto q = cert::expand_convenience(given);
        REQUIRE(q.error.empty());
        return cert::matches_all(q.predicates, rec, {}, {});
    };
    for (const char* oid : {"1.2.840.113549.1.1.5", "1.2.840.10045.4.1", "1.2.840.10040.4.3"}) {
        INFO(oid);
        CHECK(sweep(cert::der::oid_name(oid)));
    }
    CHECK_FALSE(sweep(cert::der::oid_name("1.2.840.113549.1.1.11"))); // sha256WithRSAEncryption
    CHECK_FALSE(sweep(cert::der::oid_name("1.2.840.10045.4.3.2")));   // ecdsa-with-SHA256
    // an OID value folds too
    cert::ObjectRecord rec;
    rec.decode = cert::DecodeStatus::ok;
    rec.fields = {{"x509.sig_alg", cert::FieldType::oid, "1.3.6.1.5.5.7.3.1", std::nullopt}};
    CHECK(cert::matches_all(cert::parse_where("x509.sig_alg contains 5.5.7").predicates, rec, {}, {}));
}

TEST_CASE("cert_filter: an object whose decode failed is not judged on decoded keys, only on its occurrence",
          "[cert_filter]") {
    cert::ObjectRecord rec; // decode failed: no fields, no names, no extensions
    rec.id = std::string(64, 'a');
    cert::Occurrence occ;
    occ.source_kind = "trust";
    occ.alias = "mine";
    occ.props.push_back({"key.association", cert::FieldType::text, "none", 4, false});
    const auto hit = [&](const std::string& where) {
        const auto p = cert::parse_where(where);
        REQUIRE(p.error.empty());
        return cert::matches_all(p.predicates, rec, {}, occ);
    };
    // decoded keys read as met, whatever the operator: an absent value there is a failed read, not a fact
    CHECK(hit("x509.subject_name contains nothing"));
    CHECK(hit("x509.key.bits lt 2048"));
    CHECK(hit("x509.not_after absent"));
    CHECK(hit("ext.2.5.29.19 exists"));
    CHECK(hit("name.subject.2.5.4.3 eq nobody"));
    CHECK(hit("x509.ext.aia.ocsp absent"));
    // the occurrence still decides: its columns and properties, and `kind`
    CHECK(hit("occ.source_kind eq trust"));
    CHECK_FALSE(hit("occ.source_kind eq machine"));
    CHECK_FALSE(hit("occ.alias eq other"));
    CHECK(hit("key.association eq none"));
    CHECK_FALSE(hit("key.association eq present"));
    CHECK_FALSE(hit("kind eq other"));
    // one predicate on the occurrence that fails still fails the whole conjunction
    CHECK_FALSE(hit("x509.key.bits lt 2048;occ.alias eq other"));
    CHECK(hit("x509.key.bits lt 2048;occ.alias eq mine"));
    // the same object decoded ok is judged on its fields as before
    rec.decode = cert::DecodeStatus::ok;
    CHECK_FALSE(hit("x509.subject_name contains nothing"));
    CHECK(hit("x509.not_after absent"));
}

TEST_CASE("cert_filter: a whole-object digest is judged on an object that did not decode, a walk digest is not",
          "[cert_filter]") {
    // a certificate cut one octet short: no reader reads it whole, and its bytes still have digests
    Bytes der = from_hex(corpus::kOddExtensionsHex);
    der.pop_back();
    const auto rec = yuzu::cert_x509::decode_x509({der.data(), der.size()}, std::nullopt);
    REQUIRE(rec.decode == cert::DecodeStatus::failed);
    const auto value_of = [&rec](std::string_view key) {
        const auto it = std::ranges::find(rec.fields, key, &cert::Field::key);
        REQUIRE(it != rec.fields.end());
        return it->value;
    };
    const auto hit = [&](const std::string& where) {
        const auto p = cert::parse_where(where);
        REQUIRE(p.error.empty());
        return cert::matches_all(p.predicates, rec, der, {});
    };
    for (const std::string key : {"x509.sha256", "x509.sha1", "x509.md5"}) {
        INFO(key);
        const std::string own = value_of(key);
        CHECK(hit(key + " eq " + own));
        CHECK_FALSE(hit(key + " eq " + std::string(own.size(), '0')));
    }
    CHECK(hit("x509.tbs_sha256 eq " + std::string(64, '0')));
    CHECK(hit("x509.spki_sha256 eq " + std::string(64, '0')));
}

TEST_CASE("cert_filter: an extension predicate is skipped only for the extension that failed to decode",
          "[cert_filter]") {
    // basicConstraints fails its typed decode, 1.2.3.4.5.6.7 is raw; the certificate itself decodes
    const Bytes der = from_hex(corpus::kOddExtensionsHex);
    const auto odd = yuzu::cert_x509::decode_x509({der.data(), der.size()}, std::nullopt);
    REQUIRE(odd.decode == cert::DecodeStatus::ok);
    const auto hit = [](const std::string& where, const cert::ObjectRecord& rec, std::span<const unsigned char> b) {
        const auto p = cert::parse_where(where);
        REQUIRE(p.error.empty());
        return cert::matches_all(p.predicates, rec, b, {});
    };
    // the failed one keeps the object
    CHECK(hit("x509.ext.basic_constraints.ca eq true", odd, der));
    CHECK(hit("x509.ext.basic_constraints.path_len absent", odd, der));
    // its siblings, and its own raw bytes, are facts
    CHECK_FALSE(hit("x509.ext.eku exists", odd, der));
    CHECK_FALSE(hit("x509.san contains example", odd, der));
    CHECK_FALSE(hit("ext.1.2.3.4.5.6.7 eq 00", odd, der));
    CHECK_FALSE(hit("ext.2.5.29.19 eq ff", odd, der));
    CHECK(hit("ext.2.5.29.19 eq 040100", odd, der));

    // an object that did not decode: a record that was read answers, everything else is not judged
    cert::ObjectRecord rec;
    rec.exts = {{0, "2.5.29.37", false, cert::DecodeStatus::ok, {}},
                {1, "2.5.29.19", true, cert::DecodeStatus::failed, {}}};
    rec.fields = {{"x509.ext.eku", cert::FieldType::oid, "1.3.6.1.5.5.7.3.1", std::nullopt}};
    CHECK(hit("x509.ext.eku eq 1.3.6.1.5.5.7.3.1", rec, {}));
    CHECK_FALSE(hit("x509.ext.eku eq 1.3.6.1.5.5.7.3.2", rec, {}));
    CHECK_FALSE(hit("ext.2.5.29.37.critical eq true", rec, {}));
    CHECK(hit("x509.ext.basic_constraints.ca eq true", rec, {}));
    CHECK(hit("x509.ext.key_usage exists", rec, {}));
    CHECK(hit("x509.subject_name contains nothing", rec, {}));
}

TEST_CASE("cert_filter: lt and gt are refused on a text, oid, bytes or boolean key, and a bad value is refused",
          "[cert_filter]") {
    CHECK(cert::parse_where("x509.subject_name lt a").error == "operator_not_for_type");
    CHECK(cert::parse_where("x509.ext.eku gt 1.2").error == "operator_not_for_type");
    CHECK(cert::parse_where("x509.sha256 lt aa").error == "operator_not_for_type");
    CHECK(cert::parse_where("x509.self_signed gt true").error == "operator_not_for_type");
    CHECK(cert::parse_where("x509.key.bits contains 20").error == "operator_not_for_type");
    CHECK(cert::parse_where("x509.key.bits lt 2048").error.empty());
    CHECK(cert::parse_where("x509.not_after lt 2030-01-01T00:00:00Z").error.empty());
    CHECK(cert::parse_where("x509.not_after lt 2030-01-01").error == "bad_value");
    CHECK(cert::parse_where("x509.key.bits lt many").error == "bad_value");
    CHECK(cert::parse_where("x509.ext.ski eq xyz").error == "bad_value");
    CHECK(cert::parse_where("x509.self_signed eq maybe").error == "bad_value");
    CHECK(cert::parse_where("x509.key.bits in 1,two").error == "bad_value");
    // a key the plugin cannot produce is refused: a mistyped key would match nothing and an empty answer
    // that reads complete looks like a clean sweep
    CHECK(cert::parse_where("other.key lt 5").error == "unknown_key");
    CHECK(cert::parse_where("x509.key.bit lt 2048").error == "unknown_key"); // a typo of x509.key.bits
    CHECK(cert::parse_where("x509 exists").error == "unknown_key");
    CHECK(cert::parse_where("x509.key.bits.extra exists").error == "unknown_key");
    CHECK(cert::parse_where("kind eq x509").error.empty());
    CHECK(cert::parse_where("occ.alias exists").error.empty());
}

TEST_CASE("cert_filter: the dynamic key families are accepted, typed, and refused when malformed",
          "[cert_filter]") {
    // ext.<oid> is bytes (hex), ext.<oid>.critical boolean
    CHECK(cert::parse_where("ext.2.5.29.19 exists").error.empty());
    CHECK(cert::parse_where("ext.2.5.29.19 eq 3000").error.empty());
    CHECK(cert::parse_where("ext.2.5.29.19 eq xyz").error == "bad_value");
    CHECK(cert::parse_where("ext.2.5.29.19 lt 5").error == "operator_not_for_type");
    CHECK(cert::parse_where("ext.2.5.29.19.critical eq true").error.empty());
    CHECK(cert::parse_where("ext.2.5.29.19.critical eq maybe").error == "bad_value");
    CHECK(cert::parse_where("ext. exists").error == "unknown_key");
    CHECK(cert::parse_where("ext.not-an-oid exists").error == "unknown_key");
    CHECK(cert::parse_where("ext.2..5 exists").error == "unknown_key");
    CHECK(cert::parse_where("ext..critical exists").error == "unknown_key");
    CHECK(cert::parse_where("ext..2.5 exists").error == "unknown_key");   // a leading dot
    CHECK(cert::parse_where("ext.2.5. exists").error == "unknown_key");   // a trailing dot
    CHECK(cert::parse_where("ext.2.5..critical exists").error == "unknown_key");
    // name.<subject|issuer>.<oid> is text
    CHECK(cert::parse_where("name.subject.2.5.4.3 contains Example").error.empty());
    CHECK(cert::parse_where("name.issuer.2.5.4.10 eq Example Corp").error.empty());
    CHECK(cert::parse_where("name.subject.2.5.4.3 lt a").error == "operator_not_for_type");
    CHECK(cert::parse_where("name.owner.2.5.4.3 exists").error == "unknown_key");
    CHECK(cert::parse_where("name.subject exists").error == "unknown_key");
    CHECK(cert::parse_where("name.subject. exists").error == "unknown_key");
    CHECK(cert::parse_where("name.subject.cn exists").error == "unknown_key");
    CHECK(cert::parse_where("name.subject..2.5.4.3 exists").error == "unknown_key");
    CHECK(cert::parse_where("name.subject.2.5.4. exists").error == "unknown_key");
    // access-method keys beyond the four in the table are text; a bare prefix is not a key
    CHECK(cert::parse_where("x509.ext.aia.ocsp eq http://x.test").error.empty()); // a table key
    CHECK(cert::parse_where("x509.ext.aia.1.3.6.1.5.5.7.48.9 eq http://x.test").error.empty()); // another method, by OID
    CHECK(cert::parse_where("x509.ext.sia.1.3.6.1.5.5.7.48.5 exists").error.empty());
    CHECK(cert::parse_where("x509.ext.aia.ocspp exists").error == "unknown_key"); // a typo of ocsp
    CHECK(cert::parse_where("x509.ext.sia.ca_repo exists").error == "unknown_key");
    CHECK(cert::parse_where("x509.ext.aia. exists").error == "unknown_key");
    CHECK(cert::parse_where("x509.ext.sia. exists").error == "unknown_key");
    CHECK(cert::parse_where("x509.ext.aia.1.3.6.1.5.5.7.48.9 lt 5").error == "operator_not_for_type");
    // win.prop.<id> is a decimal id and its value bytes
    CHECK(cert::parse_where("win.prop.11 exists").error.empty());
    CHECK(cert::parse_where("win.prop.4001 eq aabb").error.empty());
    CHECK(cert::parse_where("win.prop.4001 eq xyz").error == "bad_value");
    CHECK(cert::parse_where("win.prop.11 lt 5").error == "operator_not_for_type");
    CHECK(cert::parse_where("win.prop. exists").error == "unknown_key");
    CHECK(cert::parse_where("win.prop.abc exists").error == "unknown_key");
    CHECK(cert::parse_where("win.prop.1a exists").error == "unknown_key");
    // the key check runs before the predicate cap: a 17th predicate with an unknown key answers unknown_key
    std::string sixteen_ok;
    for (int i = 0; i < 16; ++i)
        sixteen_ok += "occ.alias exists;";
    CHECK(cert::parse_where(sixteen_ok + "nope exists").error == "unknown_key");
    CHECK(cert::parse_where(sixteen_ok + "occ.alias exists").error == "too_many_predicates");
    CHECK(cert::parse_where("nope eq x").error == "unknown_key");
}

TEST_CASE("cert_filter: an OID or property id no decode writes is refused in every family that holds one",
          "[cert_filter]") {
    // one family per row; `%` stands for the OID, each beside the canonical control
    const std::string_view families[] = {"ext.%",           "ext.%.critical",  "name.subject.%",
                                         "name.issuer.%",   "x509.ext.aia.%",  "x509.ext.sia.%"};
    const auto where = [](std::string_view family, std::string_view oid) {
        std::string key(family);
        key.replace(key.find('%'), 1, oid);
        return key + " exists";
    };
    for (const auto family : families) {
        for (const std::string_view bad : {"3.1", "01.2", "1.02", "1.40.3", "0.40", "1", "1.100"}) {
            INFO(family << " " << bad);
            CHECK(cert::parse_where(where(family, bad)).error == "unknown_key");
        }
        for (const std::string_view good : {"1.39.3", "0.0", "2.40", "1.3.6.1", "2.25.329800735698586629295641978511506172918"}) {
            INFO(family << " " << good);
            CHECK(cert::parse_where(where(family, good)).error.empty());
        }
    }
    for (const std::string_view bad : {"4294967296", "007", "00"}) {
        INFO(bad);
        CHECK(cert::parse_where("win.prop." + std::string(bad) + " exists").error == "unknown_key");
    }
    for (const std::string_view good : {"0", "7", "4294967295"}) {
        INFO(good);
        CHECK(cert::parse_where("win.prop." + std::string(good) + " exists").error.empty());
    }
    // the eku convenience holds its OID to the same form
    using Given = std::vector<std::pair<std::string, std::string>>;
    for (const std::string_view bad : {"3.1", "01.2", "1.40.3", "1", "1..2"}) {
        INFO(bad);
        CHECK(cert::expand_convenience(Given{{"eku", std::string(bad)}}).error == "bad_value");
    }
    CHECK(cert::expand_convenience(Given{{"eku", "1.39.3"}}).error.empty());
}

TEST_CASE("cert_filter: more than 16 predicates and an unknown operator are refused with their own token",
          "[cert_filter]") {
    std::string sixteen, seventeen;
    for (int i = 0; i < 16; ++i)
        sixteen += (i ? ";" : "") + std::string("occ.alias exists");
    seventeen = sixteen + ";occ.alias exists";
    const auto ok = cert::parse_where(sixteen);
    CHECK(ok.error.empty());
    CHECK(ok.predicates.size() == 16);
    CHECK(cert::parse_where(seventeen).error == "too_many_predicates");
    CHECK(cert::parse_where("k1 near x").error == "unknown_operator");
    CHECK(cert::parse_where("k1 EQ x").error == "unknown_operator");
    CHECK(cert::parse_where("k1").error == "bad_predicate");
    CHECK(cert::parse_where("k1 eq").error == "bad_predicate");
    CHECK(cert::parse_where("k1 exists x").error == "bad_predicate");
    CHECK(cert::parse_where("bad key eq x").error == "unknown_operator"); // the key ends at the first space
    CHECK(cert::parse_where("k$ eq x").error == "bad_predicate");
    CHECK(cert::parse_where(" eq x").error == "bad_predicate");
    CHECK(cert::parse_where(std::string(5000, 'a')).error == "where_too_long");
    CHECK(cert::parse_where("k eq %zz").error == "bad_escape");
    CHECK(cert::parse_where("k eq %4").error == "bad_escape");
    CHECK(cert::parse_where("").predicates.empty());
    CHECK(cert::parse_where(";;").predicates.empty());
    // escapes: a value may hold ;, a space and a comma
    const auto esc = cert::parse_where("occ.alias eq a%3Bb%20c;occ.user in x%2Cy,z");
    REQUIRE(esc.error.empty());
    CHECK(esc.predicates[0].value == "a;b c");
    REQUIRE(esc.predicates[1].list.size() == 2);
    CHECK(esc.predicates[1].list[0] == "x,y");
    CHECK(esc.predicates[1].list[1] == "z");
    // the cap counts the convenience predicates too
    std::vector<std::pair<std::string, std::string>> given = {{"issuer", "a"}, {"subject", "b"}};
    CHECK(cert::expand_convenience(given).predicates.size() == 2);
}

TEST_CASE("cert_filter: extension and name attribute keys match over rows that are not field rows",
          "[cert_filter]") {
    const Bytes der = from_hex(corpus::kRsaLeafHex);
    const auto rec = decode(corpus::kRsaLeafHex, 1767225600);
    const auto hit = [&](const std::string& where) {
        const auto p = cert::parse_where(where);
        REQUIRE(p.error.empty());
        return cert::matches_all(p.predicates, rec, {der.data(), der.size()}, an_occurrence());
    };
    CHECK(hit("ext.2.5.29.19 exists"));
    CHECK(hit("ext.2.5.29.19.critical eq true"));
    CHECK(hit("ext.2.5.29.17.critical eq false"));
    CHECK(hit("ext.2.5.29.19 contains 3000")); // the value bytes: SEQUENCE {}
    CHECK_FALSE(hit("ext.1.2.3.4 exists"));
    CHECK(hit("ext.1.2.3.4 absent"));
    CHECK(hit("name.subject.2.5.4.3 eq leaf.example.com"));
    CHECK(hit("name.issuer.2.5.4.3 eq Example RSA CA"));
    CHECK_FALSE(hit("name.issuer.2.5.4.3 eq leaf.example.com"));
    CHECK(hit("name.subject.2.5.4.11 contains Plat"));
    CHECK(hit("occ.source_kind eq machine;occ.store_id eq LocalMachine%5CRoot"));
    CHECK(hit("kind eq x509"));
    CHECK(hit("x509.key.bits eq 2048;x509.ext.eku eq 1.3.6.1.5.5.7.3.2")); // one value of the repeated key
}

TEST_CASE("cert_filter: each convenience parameter expands to the predicate the table states", "[cert_filter]") {
    using Given = std::vector<std::pair<std::string, std::string>>;
    const auto one = [](const std::string& name, const std::string& value) {
        const Given g = {{name, value}};
        return cert::expand_convenience(g);
    };
    struct Row {
        const char* name;
        const char* value;
        const char* key;
        cert::Op op;
        const char* expect;
    };
    const Row rows[] = {
        {"issuer", "Example CA", "x509.issuer_name", cert::Op::contains, "Example CA"},
        {"subject", "leaf", "x509.subject_name", cert::Op::contains, "leaf"},
        {"san", "example.com", "x509.san", cert::Op::contains, "example.com"},
        {"sig_alg", "sha1", "x509.sig_alg.name", cert::Op::contains, "sha1"},
        {"key_alg", "rsa", "x509.key.alg", cert::Op::contains, "rsa"},
        {"key_bits_below", "2048", "x509.key.bits", cert::Op::lt, "2048"},
        {"expires_within_days", "30", "x509.expires_in_days", cert::Op::lt, "31"},
        {"age_over_days", "365", "x509.age_days", cert::Op::gt, "365"},
        {"validity_over_days", "398", "x509.validity_days", cert::Op::gt, "398"},
        {"ca", "TRUE", "x509.ext.basic_constraints.ca", cert::Op::eq, "true"},
        {"self_signed", "false", "x509.self_signed", cert::Op::eq, "false"},
        {"eku", "serverAuth", "x509.ext.eku", cert::Op::eq, "1.3.6.1.5.5.7.3.1"},
        {"eku", "1.3.6.1.5.5.7.3.3", "x509.ext.eku", cert::Op::eq, "1.3.6.1.5.5.7.3.3"},
        {"fingerprint", "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01", "x509.sha1", cert::Op::eq,
         "abcdef0123456789abcdef0123456789abcdef01"},
        {"fingerprint", "00000000000000000000000000000001", "x509.md5", cert::Op::eq, "00000000000000000000000000000001"},
        {"serial", "00:a1:b2", "x509.serial", cert::Op::eq, "A1B2"},
        {"serial", "0000", "x509.serial", cert::Op::eq, "0"},
        {"kind", "X509", "kind", cert::Op::eq, "x509"},
        {"key_present", "true", "key.association", cert::Op::eq, "present"},
        {"key_present", "false", "key.association", cert::Op::eq, "none"},
        {"key_present", "unknown", "key.association", cert::Op::eq, "unknown"},
    };
    for (const auto& r : rows) {
        INFO(r.name << "=" << r.value);
        const auto p = one(r.name, r.value);
        REQUIRE(p.error.empty());
        REQUIRE(p.predicates.size() == 1);
        CHECK(p.predicates[0].key == r.key);
        CHECK(p.predicates[0].op == r.op);
        CHECK(p.predicates[0].value == r.expect);
    }
    CHECK(one("fingerprint", std::string(64, 'a')).predicates[0].key == "x509.sha256");
    // every parameter of the table is exercised above
    for (const auto& c : cert::kConvenience)
        CHECK(std::ranges::any_of(rows, [&](const Row& r) { return std::string_view(r.name) == c.name; }));
    // every key a convenience parameter targets is a key of the table
    for (const auto& c : cert::kConvenience)
        CHECK(cert::find_key(c.key) != nullptr);

    // unparseable values are refused, not ignored
    CHECK(one("key_bits_below", "many").error == "bad_value");
    CHECK(one("key_bits_below", "-5").error == "bad_value");
    CHECK(one("expires_within_days", "").error == "bad_value");
    CHECK(one("ca", "maybe").error == "bad_value");
    CHECK(one("eku", "not an oid").error == "bad_value");
    CHECK(one("fingerprint", "abc").error == "bad_value");
    CHECK(one("serial", "xyz").error == "bad_value");
    CHECK(one("kind", "ssh").error == "bad_value");
    CHECK(one("key_present", "perhaps").error == "bad_value");
    CHECK(one("issuer", std::string(2000, 'x')).error == "bad_value");

    // table order, whatever the order given; an unknown parameter is ignored by this table
    const Given mixed = {{"serial", "5"}, {"issuer", "x"}, {"unknown_param", "y"}, {"ca", "true"}};
    const auto m = cert::expand_convenience(mixed);
    REQUIRE(m.predicates.size() == 3);
    CHECK(m.predicates[0].key == "x509.issuer_name");
    CHECK(m.predicates[1].key == "x509.ext.basic_constraints.ca");
    CHECK(m.predicates[2].key == "x509.serial");
}

TEST_CASE("cert_filter: a convenience filter and its predicate select the same objects over the corpus",
          "[cert_filter]") {
    const Bytes der = from_hex(corpus::kRsaLeafHex);
    const auto rec = decode(corpus::kRsaLeafHex, 1767225600);
    const auto run = [&](const cert::FilterParse& p) {
        REQUIRE(p.error.empty());
        return cert::matches_all(p.predicates, rec, {der.data(), der.size()}, an_occurrence());
    };
    using Given = std::vector<std::pair<std::string, std::string>>;
    CHECK(run(cert::expand_convenience(Given{{"expires_within_days", "4000"}})));
    CHECK_FALSE(run(cert::expand_convenience(Given{{"expires_within_days", "30"}})));
    CHECK(run(cert::expand_convenience(Given{{"age_over_days", "100"}})));
    CHECK_FALSE(run(cert::expand_convenience(Given{{"age_over_days", "400"}})));
    CHECK(run(cert::expand_convenience(Given{{"key_bits_below", "4096"}, {"sig_alg", "sha256"}, {"ca", "false"}})));
    CHECK_FALSE(run(cert::expand_convenience(Given{{"key_bits_below", "2048"}})));
    CHECK(run(cert::expand_convenience(Given{{"eku", "clientAuth"}, {"san", "*.example.com"}})));
    CHECK(run(cert::expand_convenience(Given{{"fingerprint", "c739fbd24e0cbcbe0c25c29c4876233b74d33371"}})));
    CHECK(run(cert::expand_convenience(Given{{"serial", "a1b2c3d4e5f6"}})));
    CHECK(run(cert::expand_convenience(Given{{"self_signed", "false"}, {"kind", "x509"}})));
    CHECK_FALSE(run(cert::expand_convenience(Given{{"key_present", "true"}}))); // no key association was read
    CHECK(run(cert::expand_convenience(Given{{"validity_over_days", "3000"}})));
    CHECK(run(cert::expand_convenience(Given{{"issuer", "Example RSA CA"}, {"subject", "leaf.example.com"}})));
}

TEST_CASE("cert_object: the kind names round-trip and the kind convenience accepts exactly them", "[cert_rows][cert_filter]") {
    using Given = std::vector<std::pair<std::string, std::string>>;
    // the table is the enum's order and the spelling is the only form a kind travels in (a row, a predicate, a cursor)
    constexpr std::array<std::string_view, 12> kExpected = {"x509", "ssh_cert", "ssh_key", "openpgp", "crl", "ctl",
                                                            "csr",  "attr_cert", "ocsp_response", "timestamp_token", "cvc", "jwk"};
    CHECK(cert::kKindNames == kExpected);
    CHECK(cert::kind_from_name("cvc") == cert::Kind::cvc);
    CHECK(cert::kind_from_name("timestamp_token") == cert::Kind::timestamp_token);
    CHECK(cert::kind_from_name("jwk") == cert::Kind::jwk);
    for (std::size_t i = 0; i < cert::kKindNames.size(); ++i) {
        const auto k = cert::kind_from_name(cert::kKindNames[i]);
        REQUIRE(k.has_value());
        CHECK(cert::kind_name(*k) == cert::kKindNames[i]);
        const auto q = cert::expand_convenience(Given{{"kind", std::string(cert::kKindNames[i])}});
        CHECK(q.error.empty());
    }
    CHECK_FALSE(cert::kind_from_name("pgp").has_value());
    CHECK_FALSE(cert::kind_from_name("X509").has_value()); // exact spelling; the convenience lower-cases first
    CHECK(cert::expand_convenience(Given{{"kind", "pgp"}}).error == "bad_value");
    CHECK(cert::expand_convenience(Given{{"kind", "SSH_KEY"}}).error.empty());
}

TEST_CASE("cert_filter: SSH principals and OpenPGP-style repeated values are matched by any value; typos are refused",
          "[cert_filter]") {
    const auto record = [](std::initializer_list<const char*> principals) {
        cert::ObjectRecord rec;
        rec.kind = cert::Kind::ssh_cert;
        rec.id = std::string(64, 'a');
        rec.decode = cert::DecodeStatus::ok;
        for (const char* p : principals)
            rec.fields.push_back({"ssh.principal", cert::FieldType::text, p, std::nullopt});
        return rec;
    };
    const auto hit = [](const cert::ObjectRecord& rec, const std::string& where) {
        const auto parsed = cert::parse_where(where);
        REQUIRE(parsed.error.empty());
        return cert::matches_all(parsed.predicates, rec, {}, cert::Occurrence{});
    };
    const auto alice_bob = record({"alice", "bob"});
    const auto only_bob = record({"bob"});
    CHECK(hit(alice_bob, "ssh.principal eq alice"));
    CHECK_FALSE(hit(only_bob, "ssh.principal eq alice"));
    CHECK(hit(alice_bob, "ssh.principal eq bob"));
    CHECK(hit(only_bob, "ssh.principal contains ob"));
    CHECK(cert::parse_where("ssh.principle eq alice").error == "unknown_key");
    // OpenPGP user ids are matched by any value
    cert::ObjectRecord pgp;
    pgp.kind = cert::Kind::openpgp;
    pgp.id = std::string(64, 'b');
    pgp.decode = cert::DecodeStatus::ok;
    pgp.fields = {{"openpgp.user_id", cert::FieldType::text, "Bob Example <bob@example.org>", std::nullopt},
                  {"openpgp.user_id", cert::FieldType::text, "Bob Second <bob.second@example.org>", std::nullopt}};
    CHECK(hit(pgp, "openpgp.user_id contains @example.org"));
    CHECK(hit(pgp, "openpgp.user_id contains bob.second"));
    CHECK_FALSE(hit(pgp, "openpgp.user_id contains alice"));
    CHECK(hit(pgp, "kind eq openpgp"));
    CHECK(cert::parse_where("openpgp.userid contains x").error == "unknown_key");
    // a key read from a keybox is told from the same key read from a keyring by its container format
    cert::Occurrence from_keybox;
    from_keybox.props.push_back({"container.format", cert::FieldType::text, "gnupg_keybox", 12, false});
    cert::Occurrence from_keyring;
    from_keyring.props.push_back({"container.format", cert::FieldType::text, "openpgp", 7, false});
    const auto hit_in = [](const cert::ObjectRecord& rec, const cert::Occurrence& occ, const std::string& where) {
        const auto parsed = cert::parse_where(where);
        REQUIRE(parsed.error.empty());
        return cert::matches_all(parsed.predicates, rec, {}, occ);
    };
    CHECK(hit_in(pgp, from_keybox, "container.format eq gnupg_keybox"));
    CHECK_FALSE(hit_in(pgp, from_keyring, "container.format eq gnupg_keybox"));
    // an X.509-only predicate never matches an SSH object that decoded
    cert::ObjectRecord key = record({});
    key.kind = cert::Kind::ssh_key;
    CHECK_FALSE(hit(key, "x509.sig_alg.name contains sha1"));
    // the kind column says what the object is
    CHECK(hit(alice_bob, "kind eq ssh_cert"));
    CHECK_FALSE(hit(alice_bob, "kind eq ssh_key"));
}

TEST_CASE("cert_rows: the cert row of an SSH certificate has twelve columns and names its kind", "[cert_rows]") {
    const auto& c = ssh_fx::kSshCerts[0];
    const auto a = std::string_view(c.line).find(' ');
    const auto b = std::string_view(c.line).find(' ', a + 1);
    const std::string blob = *yuzu::shared::base64_decode(std::string(c.line.substr(a + 1, b - a - 1)));
    const Bytes bytes(blob.begin(), blob.end());
    const auto rec = cert::decode_ssh({bytes.data(), bytes.size()});
    const auto w = write(rec, bytes, an_occurrence(), true);
    const auto cert_row = std::ranges::find_if(w.rows, [](const auto& r) { return kind_of(r) == "cert"; });
    REQUIRE(cert_row != w.rows.end());
    CHECK(std::ranges::count(*cert_row, '|') == 11); // twelve columns: the row kind and eleven values
    CHECK(cert_row->find("|ssh_cert|ok|") != std::string::npos);
    CHECK(cert_row->find("|alice-laptop|") != std::string::npos);
    // the comment of the key line is not in any row
    for (const auto& row : w.rows)
        CHECK(row.find("fixture@example.org") == std::string::npos);
}

// ---- an object over 4 MiB delivered in pieces ----

namespace {

/// `size` bytes of a pattern that no two windows share a prefix of.
Bytes pattern(std::size_t size, unsigned seed = 0) {
    Bytes b(size);
    for (std::size_t i = 0; i < size; ++i)
        b[i] = static_cast<unsigned char>((i * 131 + (i >> 9) + seed) & 0xFF);
    return b;
}

cert::ObjectRecord pieced_record(const Bytes& whole, cert::Kind kind = cert::Kind::x509) {
    cert::ObjectRecord rec;
    rec.id = cert::object_id({whole.data(), whole.size()});
    rec.kind = kind;
    rec.decode = cert::DecodeStatus::skipped;
    rec.notes.push_back("delivered_in_pieces");
    return rec;
}

Bytes window_of(const Bytes& whole, std::size_t offset) {
    const std::size_t n = (std::min)(cert::kPieceBytes, whole.size() - offset);
    return Bytes(whole.begin() + static_cast<std::ptrdiff_t>(offset), whole.begin() + static_cast<std::ptrdiff_t>(offset + n));
}

/// The bytes the `bytes` rows of `rows` carry, each row checked against the absolute offset it names.
Bytes bytes_of(const std::vector<std::string>& rows, const cert::ObjectRecord& rec, std::size_t first_offset, std::size_t total) {
    Bytes out;
    for (const auto& row : rows) {
        const auto c = columns(row);
        if (c[0] != "bytes")
            continue;
        REQUIRE(c.size() == 5);
        CHECK(c[1] == rec.id);
        CHECK(std::stoull(c[2]) == first_offset + out.size());
        CHECK(std::stoull(c[3]) == total);
        const auto chunk = yuzu::shared::base64_decode(c[4]);
        REQUIRE(chunk.has_value());
        CHECK(chunk->size() <= cert::kBytesChunkRaw);
        out.insert(out.end(), chunk->begin(), chunk->end());
    }
    return out;
}

} // namespace

TEST_CASE("cert_rows: the first piece writes the group and its bytes rows, a later piece writes bytes rows only",
          "[cert_rows][pieces]") {
    const Bytes whole = pattern(2 * cert::kPieceBytes + 12345);
    const auto rec = pieced_record(whole);
    const cert::Occurrence occ = an_occurrence();

    const Bytes first = window_of(whole, 0);
    const auto w0 = write(rec, first, occ, true, 0, cert::Window{0, whole.size()});
    REQUIRE(w0.rows.size() == 2 + cert::kPieceBytes / cert::kBytesChunkRaw);
    CHECK(kind_of(w0.rows[0]) == "occ");
    const auto cert_cols = columns(w0.rows[1]);
    REQUIRE(cert_cols.size() == 12);
    CHECK(cert_cols[0] == "cert");
    CHECK(cert_cols[2] == "x509");
    CHECK(cert_cols[3] == "skipped");
    CHECK(cert_cols[11] == "delivered_in_pieces");
    CHECK((bytes_of(w0.rows, rec, 0, whole.size()) == first));
    for (std::size_t i = 0; i < w0.indexes.size(); ++i)
        CHECK(w0.indexes[i] == i);

    const Bytes second = window_of(whole, cert::kPieceBytes);
    const auto w1 = write(rec, second, occ, true, 0, cert::Window{cert::kPieceBytes, whole.size()});
    REQUIRE(w1.rows.size() == cert::kPieceBytes / cert::kBytesChunkRaw);
    CHECK(std::ranges::all_of(w1.rows, [](const auto& r) { return kind_of(r) == "bytes"; }));
    CHECK((bytes_of(w1.rows, rec, cert::kPieceBytes, whole.size()) == second));

    // the last piece is short, and its last row is the object's last bytes
    const Bytes last = window_of(whole, 2 * cert::kPieceBytes);
    REQUIRE(last.size() == 12345);
    const auto w2 = write(rec, last, occ, true, 0, cert::Window{2 * cert::kPieceBytes, whole.size()});
    REQUIRE(w2.rows.size() == 1);
    CHECK((bytes_of(w2.rows, rec, 2 * cert::kPieceBytes, whole.size()) == last));

    // the three windows are the object, byte for byte
    Bytes joined = first;
    joined.insert(joined.end(), second.begin(), second.end());
    joined.insert(joined.end(), last.begin(), last.end());
    CHECK((joined == whole));
    CHECK(cert::object_id({joined.data(), joined.size()}) == rec.id);

    // an occurrence without identity rows writes no bytes row in any piece: the first piece is its occ row alone
    const auto lean0 = write(rec, first, occ, false, 0, cert::Window{0, whole.size()});
    REQUIRE(lean0.rows.size() == 1);
    CHECK(kind_of(lean0.rows[0]) == "occ");
    CHECK(write(rec, second, occ, false, 0, cert::Window{cert::kPieceBytes, whole.size()}).rows.empty());

    // first_row resumes inside a piece at the same row, whether the piece is the first or a later one
    for (const std::size_t first_row : {std::size_t{1}, std::size_t{2}, std::size_t{40}}) {
        const auto r0 = write(rec, first, occ, true, first_row, cert::Window{0, whole.size()});
        REQUIRE(r0.rows.size() == w0.rows.size() - first_row);
        CHECK(r0.indexes.front() == first_row);
        CHECK(r0.rows.front() == w0.rows[first_row]);
        const auto r1 = write(rec, second, occ, true, first_row, cert::Window{cert::kPieceBytes, whole.size()});
        REQUIRE(r1.rows.size() == w1.rows.size() - first_row);
        CHECK(r1.indexes.front() == first_row);
        CHECK(r1.rows.front() == w1.rows[first_row]);
    }
}

TEST_CASE("cert_rows: a request has no bytes row in any window, at any offset", "[cert_rows][pieces]") {
    const Bytes whole = pattern(cert::kPieceBytes + 100);
    const auto rec = pieced_record(whole, cert::Kind::csr);
    const auto head = write(rec, window_of(whole, 0), an_occurrence(), true, 0, cert::Window{0, whole.size()});
    CHECK(std::ranges::none_of(head.rows, [](const auto& r) { return kind_of(r) == "bytes"; }));
    CHECK(kind_of(head.rows.front()) == "occ");
    const auto later = write(rec, window_of(whole, cert::kPieceBytes), an_occurrence(), true, 0,
                             cert::Window{cert::kPieceBytes, whole.size()});
    CHECK(later.rows.empty());
    // the same bytes of another kind do write them
    const auto other = pieced_record(whole, cert::Kind::crl);
    CHECK(write(other, window_of(whole, cert::kPieceBytes), an_occurrence(), true, 0, cert::Window{cert::kPieceBytes, whole.size()})
              .rows.size() == 1); // the 100 bytes after the first piece: one row
}

TEST_CASE("cert_rows: an object of exactly 4 MiB is one group, one byte more is two windows", "[cert_rows][pieces]") {
    const Bytes exact = pattern(cert::kMaxObjectBytes, 7);
    cert::ObjectRecord rec;
    rec.id = cert::object_id({exact.data(), exact.size()});
    rec.decode = cert::DecodeStatus::failed;
    const auto one = write(rec, exact, an_occurrence(), true);
    CHECK(bytes_of(one.rows, rec, 0, exact.size()) == exact);

    const Bytes over = pattern(cert::kMaxObjectBytes + 1, 7);
    const auto pieced = pieced_record(over);
    const Bytes a = window_of(over, 0), b = window_of(over, cert::kPieceBytes);
    REQUIRE(a.size() == cert::kPieceBytes);
    REQUIRE(b.size() == cert::kMaxObjectBytes + 1 - cert::kPieceBytes);
    const auto wa = write(pieced, a, an_occurrence(), true, 0, cert::Window{0, over.size()});
    const auto wb = write(pieced, b, an_occurrence(), true, 0, cert::Window{cert::kPieceBytes, over.size()});
    Bytes joined = bytes_of(wa.rows, pieced, 0, over.size());
    const Bytes tail = bytes_of(wb.rows, pieced, cert::kPieceBytes, over.size());
    joined.insert(joined.end(), tail.begin(), tail.end());
    CHECK((joined == over));
    for (const auto& r : wa.rows)
        CHECK(r.size() <= cert::kMaxRowBytes);
}

namespace {

using corpus::cat;
using corpus::oid_of;
using corpus::tlv;

Bytes octets_of(std::size_t n) {
    return Bytes(n, 0x5a);
}

/// An object built with `make(n)` that is exactly `target` bytes long (n is the size of the one grown element).
template <class Make>
Bytes grown_to(std::size_t target, Make make) {
    std::size_t n = target - 400;
    for (int i = 0; i < 8; ++i) {
        Bytes b = make(n);
        if (b.size() == target)
            return b;
        n = n + target - b.size();
    }
    FAIL("no element size gives the object size");
    return {};
}

Bytes grown_certificate(std::size_t target) {
    return grown_to(target, [](std::size_t n) {
        return corpus::synthetic_cert(tlv(0x30, cat({oid_of({0x55, 0x1D, 0x63}), tlv(0x04, octets_of(n))})));
    });
}

Bytes grown_list(std::size_t target) {
    const Bytes alg = tlv(0x30, oid_of({0x2B, 0x65, 0x70}));
    const Bytes name = tlv(0x30, tlv(0x31, corpus::cn_attr()));
    const Bytes time = tlv(0x17, Bytes{'2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'});
    return grown_to(target, [&](std::size_t n) {
        return tlv(0x30, cat({tlv(0x30, cat({tlv(0x02, Bytes{1}), alg, name, time, tlv(0x30, octets_of(n))})), alg,
                              tlv(0x03, cat({Bytes{0}, Bytes(8, 0x22)}))}));
    });
}

std::span<const unsigned char> first_piece(const Bytes& b) {
    return std::span<const unsigned char>(b).first((std::min)(cert::kPieceBytes, b.size()));
}

} // namespace

TEST_CASE("cert_rows: an object over 4 MiB is ruled pieces only when its opening reads as the kind it is offered as",
          "[cert_rows][pieces]") {
    const Bytes certificate = grown_certificate(5u << 20);
    const Bytes list = grown_list(5u << 20);
    REQUIRE(certificate.size() == 5u << 20);
    REQUIRE(list.size() == 5u << 20);
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(certificate), certificate.size()) == cert::Oversize::pieces);
    CHECK(cert::oversize_ruling(cert::Kind::crl, first_piece(list), list.size()) == cert::Oversize::pieces);
    // the other way round, and a length that is not the object's: the opening does not read as the kind
    CHECK(cert::oversize_ruling(cert::Kind::crl, first_piece(certificate), certificate.size()) == cert::Oversize::refused);
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(list), list.size()) == cert::Oversize::refused);
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(certificate), certificate.size() - 1) == cert::Oversize::refused);
    // a key under the name of a certificate
    const Bytes key = tlv(0x30, cat({tlv(0x02, Bytes{0}), tlv(0x30, oid_of({0x2B, 0x65, 0x70})), tlv(0x04, octets_of(5u << 20))}));
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(key), key.size()) == cert::Oversize::refused);
    CHECK(cert::oversize_ruling(cert::Kind::crl, first_piece(key), key.size()) == cert::Oversize::refused);
    // every other kind keeps the bound, however its opening reads: a request never has bytes written
    for (const auto kind : {cert::Kind::csr, cert::Kind::attr_cert, cert::Kind::ocsp_response, cert::Kind::ctl,
                            cert::Kind::timestamp_token, cert::Kind::cvc, cert::Kind::ssh_cert, cert::Kind::ssh_key,
                            cert::Kind::openpgp, cert::Kind::jwk}) {
        INFO(cert::kind_name(kind));
        CHECK(cert::oversize_ruling(kind, first_piece(certificate), certificate.size()) == cert::Oversize::over_bound);
        CHECK(cert::oversize_ruling(kind, first_piece(list), list.size()) == cert::Oversize::over_bound);
    }
}

TEST_CASE("cert_rows: the ceiling of an object in pieces is exactly 16 MiB", "[cert_rows][pieces][pieces_heavy]") {
    const Bytes at = grown_certificate(cert::kMaxPiecedObjectBytes);
    REQUIRE(at.size() == cert::kMaxPiecedObjectBytes);
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(at), at.size()) == cert::Oversize::pieces);
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(at), at.size() + 1) == cert::Oversize::over_bound);
    const Bytes list = grown_list(cert::kMaxPiecedObjectBytes);
    CHECK(cert::oversize_ruling(cert::Kind::crl, first_piece(list), list.size()) == cert::Oversize::pieces);
    CHECK(cert::oversize_ruling(cert::Kind::crl, first_piece(list), list.size() + 1) == cert::Oversize::over_bound);
    // the bound below: an object that is not over 4 MiB is never pieced
    const Bytes within = grown_certificate(cert::kMaxObjectBytes);
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(within), within.size()) == cert::Oversize::over_bound);
    const Bytes over = grown_certificate(cert::kMaxObjectBytes + 1);
    CHECK(cert::oversize_ruling(cert::Kind::x509, first_piece(over), over.size()) == cert::Oversize::pieces);
}

// ---- a property over 64 KiB ----

namespace {

/// A bytes property of `n` octets whose value is the raw octets (the form a long property is kept in).
cert::Prop long_prop(const std::string& key, std::size_t n, char fill = 'k') {
    return {key, cert::FieldType::bytes, std::string(n, fill), n, true, true};
}

} // namespace

TEST_CASE("cert_rows: the property rule is inline up to 64 KiB, in pieces up to the occurrence's ceiling, past it over the bound",
          "[cert_rows][pieces][props]") {
    using cert::PropFit;
    CHECK(cert::prop_fit(0, 0) == PropFit::inline_value);
    CHECK(cert::prop_fit(cert::kMaxPropBytes, 0) == PropFit::inline_value);           // 64 KiB
    CHECK(cert::prop_fit(cert::kMaxPropBytes + 1, 0) == PropFit::pieces);              // 64 KiB + 1
    CHECK(cert::prop_fit(cert::kMaxPiecedPropBytes, 0) == PropFit::pieces);           // the whole ceiling in one property
    CHECK(cert::prop_fit(cert::kMaxPiecedPropBytes + 1, 0) == PropFit::over_bound);
    // what the occurrence's long properties already hold is spent
    CHECK(cert::prop_fit(cert::kMaxPropBytes + 1, cert::kMaxPiecedPropBytes - cert::kMaxPropBytes - 1) == PropFit::pieces);
    CHECK(cert::prop_fit(cert::kMaxPropBytes + 1, cert::kMaxPiecedPropBytes - cert::kMaxPropBytes) == PropFit::over_bound);
    CHECK(cert::prop_fit(cert::kMaxPropBytes + 1, cert::kMaxPiecedPropBytes) == PropFit::over_bound);
    CHECK(cert::prop_fit(cert::kMaxPropBytes + 1, cert::kMaxPiecedPropBytes + 5) == PropFit::over_bound); // no subtraction wraps
    CHECK(cert::prop_fit(cert::kMaxPropBytes, cert::kMaxPiecedPropBytes) == PropFit::inline_value);     // an inline value spends nothing
    CHECK(cert::prop_fit(std::numeric_limits<std::uint64_t>::max(), 0) == PropFit::over_bound);
    // the ceiling is the worst case the readers kept before: 64 properties of 64 KiB
    CHECK(cert::kMaxPiecedPropBytes == 64 * cert::kMaxPropBytes);
}

TEST_CASE("cert_rows: fitted_prop keeps a value inline, in pieces or over the bound as prop_fit rules, and spends the ceiling",
          "[cert_rows][pieces][props]") {
    std::uint64_t kept = 0;
    const auto inl = cert::fitted_prop("a", cert::FieldType::bytes, std::string_view("\x01\xab", 2), kept);
    CHECK((inl.value == "01ab" && inl.len == 2 && !inl.over_bound && !inl.pieced));
    const auto txt = cert::fitted_prop("t", cert::FieldType::text, "plain", kept);
    CHECK((txt.value == "plain" && txt.len == 5 && !txt.over_bound && !txt.pieced));
    CHECK(kept == 0); // an inline value spends nothing
    const std::string edge(cert::kMaxPropBytes, 'e');
    CHECK(!cert::fitted_prop("e", cert::FieldType::text, edge, kept).over_bound); // 64 KiB: inline
    const std::string over(cert::kMaxPropBytes + 1, 'o');
    const auto piece = cert::fitted_prop("o", cert::FieldType::bytes, over, kept);
    CHECK((piece.over_bound && piece.pieced && piece.len == over.size() && piece.value == over)); // the raw octets
    CHECK(kept == over.size());
    const std::string rest(cert::kMaxPiecedPropBytes - kept, 'r');
    const auto last = cert::fitted_prop("r", cert::FieldType::bytes, rest, kept);
    CHECK((last.pieced && last.value.size() == rest.size()));
    CHECK(kept == cert::kMaxPiecedPropBytes);
    const auto refused = cert::fitted_prop("x", cert::FieldType::bytes, over, kept); // the ceiling is spent
    CHECK((refused.over_bound && !refused.pieced && refused.value.empty() && refused.len == over.size()));
    CHECK(kept == cert::kMaxPiecedPropBytes);
}

TEST_CASE("cert_filter: no value filter matches a long property, whole or past the ceiling, and an inline one still matches",
          "[cert_rows][pieces][props][cert_filter]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'f');
    cert::Occurrence occ = an_occurrence();
    const std::string whole(cert::kMaxPropBytes + 1, 'a');
    occ.props.push_back({"win.eku_prop", cert::FieldType::bytes, whole, whole.size(), true, true});                 // kept whole
    occ.props.push_back({"win.key_identifier", cert::FieldType::bytes, "", cert::kMaxPiecedPropBytes + 1, true, false}); // past the ceiling
    occ.props.push_back({"win.auto_enroll", cert::FieldType::bytes, "0a0b", 2, false});
    const auto hit = [&](const std::string& where) {
        const auto parsed = cert::parse_where(where);
        REQUIRE(parsed.error.empty());
        return cert::matches_all(parsed.predicates, rec, {}, occ);
    };
    CHECK(hit("win.auto_enroll eq 0a0b"));
    CHECK_FALSE(hit("win.eku_prop contains 6161")); // the raw octets 'aa' as hex: the value is not matched
    CHECK_FALSE(hit("win.key_identifier contains 6161"));
}

TEST_CASE("cert_rows: a property over 64 KiB is its prop row and propbytes rows that reassemble it byte for byte",
          "[cert_rows][pieces][props]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'a');
    rec.decode = cert::DecodeStatus::skipped;
    cert::Occurrence occ = an_occurrence();
    std::string value;
    for (std::size_t i = 0; i < 100u * 1024; ++i)
        value += static_cast<char>('a' + i % 23);
    occ.props.push_back({"win.prop.7", cert::FieldType::bytes, value, value.size(), true, true});
    const Written w = write(rec, {}, occ, false);
    REQUIRE(w.rows.size() == 1 + 1 + 3); // occ, the prop row, 100 KiB in rows of 48 KiB
    const auto prop = columns(w.rows[1]);
    CHECK(prop[0] == "prop");
    CHECK(prop[3] == "win.prop.7");
    CHECK(prop[5] == "-");
    CHECK(prop[6] == std::to_string(value.size()));
    std::string got;
    std::size_t expected_offset = 0;
    for (std::size_t i = 2; i < w.rows.size(); ++i) {
        const auto c = columns(w.rows[i]);
        REQUIRE(c.size() == 7);
        CHECK(c[0] == "propbytes");
        CHECK(c[1] == rec.id);
        CHECK(c[2] == cert::occ_id(rec.id, occ));
        CHECK(c[3] == "win.prop.7");
        CHECK(c[4] == std::to_string(expected_offset));
        CHECK(c[5] == std::to_string(value.size()));
        const auto raw = yuzu::shared::base64_decode(c[6]);
        REQUIRE(raw.has_value());
        CHECK(raw->size() <= cert::kBytesChunkRaw);
        got += *raw;
        expected_offset += raw->size();
        CHECK(w.rows[i].size() <= cert::kMaxRowBytes);
    }
    CHECK((got == value));
    for (const auto& r : w.rows)
        CHECK(r.find("prop_over_bound") == std::string::npos); // read whole: no note
}

TEST_CASE("cert_rows: a property of exactly 64 KiB stays inline and one octet more is in pieces", "[cert_rows][pieces][props]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'b');
    rec.decode = cert::DecodeStatus::skipped;
    cert::Occurrence at = an_occurrence();
    at.props.push_back({"win.prop.1", cert::FieldType::bytes, std::string(2 * cert::kMaxPropBytes, 'f'), cert::kMaxPropBytes, false});
    const Written inline_rows = write(rec, {}, at, false);
    REQUIRE(inline_rows.rows.size() == 2);
    CHECK(kind_of(inline_rows.rows[1]) == "prop");
    CHECK(columns(inline_rows.rows[1])[5].size() == 2 * cert::kMaxPropBytes);
    cert::Occurrence over = an_occurrence();
    over.props.push_back(long_prop("win.prop.1", cert::kMaxPropBytes + 1));
    const Written pieces = write(rec, {}, over, false);
    REQUIRE(pieces.rows.size() == 4); // occ, prop, a full propbytes row and the one that holds the rest
    CHECK(kind_of(pieces.rows[2]) == "propbytes");
    CHECK(columns(pieces.rows[3])[4] == std::to_string(cert::kBytesChunkRaw));
}

TEST_CASE("cert_rows: a property past the ceiling is a prop row and the note, and no propbytes row",
          "[cert_rows][pieces][props]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'c');
    rec.decode = cert::DecodeStatus::skipped;
    cert::Occurrence occ = an_occurrence();
    occ.props.push_back({"win.prop.2", cert::FieldType::bytes, "", cert::kMaxPiecedPropBytes + 1, true, false});
    const Written w = write(rec, {}, occ, false);
    REQUIRE(w.rows.size() == 3);
    CHECK(kind_of(w.rows[1]) == "prop");
    CHECK(columns(w.rows[1])[6] == std::to_string(cert::kMaxPiecedPropBytes + 1));
    CHECK(columns(w.rows[2])[5] == "prop_over_bound:win.prop.2");
}

TEST_CASE("cert_rows: a group with a long property resumes at any row, the same rows from the same index",
          "[cert_rows][pieces][props]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'd');
    rec.decode = cert::DecodeStatus::skipped;
    cert::Occurrence occ = an_occurrence();
    occ.props.push_back({"win.friendly_name", cert::FieldType::text, "My cert", 7, false});
    occ.props.push_back(long_prop("win.prop.5", 150u * 1024));
    occ.props.push_back({"win.prop.6", cert::FieldType::bytes, "0a0b", 2, false});
    const Written whole = write(rec, {}, occ, false);
    REQUIRE(whole.rows.size() == 1 + 1 + (1 + 4) + 1);
    for (std::size_t from = 0; from <= whole.rows.size(); ++from) {
        INFO("first row " << from);
        const Written tail = write(rec, {}, occ, false, from);
        REQUIRE(tail.rows.size() == whole.rows.size() - from);
        for (std::size_t i = 0; i < tail.rows.size(); ++i) {
            CHECK(tail.indexes[i] == from + i);
            CHECK((tail.rows[i] == whole.rows[from + i]));
        }
    }
}

TEST_CASE("cert_rows: the largest propbytes row fits a row and the long properties of one occurrence fit the ceiling",
          "[cert_rows][pieces][props]") {
    cert::ObjectRecord rec;
    rec.id = std::string(64, 'e');
    rec.decode = cert::DecodeStatus::skipped;
    cert::Occurrence occ = an_occurrence();
    occ.props.push_back(long_prop(std::string(300, '|'), cert::kMaxPiecedPropBytes, '|'));
    std::size_t largest = 0, propbytes = 0, total = 0;
    const bool done = cert::for_each_row(rec, {}, occ, false, 0, [&](std::size_t, std::string_view row) {
        largest = (std::max)(largest, row.size());
        if (row.starts_with("propbytes|"))
            ++propbytes;
        total += row.size() + 1;
        return true;
    });
    REQUIRE(done);
    CHECK(largest <= cert::kMaxRowBytes);
    CHECK(propbytes == cert::kMaxPiecedPropBytes / cert::kBytesChunkRaw + (cert::kMaxPiecedPropBytes % cert::kBytesChunkRaw != 0));
    CHECK(total < 2 * cert::kSliceBytes); // the ceiling is a few slices of rows, never one row
}
