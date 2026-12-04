/**
 * test_certificates_keystore_java.cpp -- the JKS, JCEKS and BKS readers of the certificates `scan` action: the
 * layout readers (certificates_keystore_{java,bks}.hpp, no OpenSSL) and the integrity checks and the objects they
 * become (certificates_keystore_pkcs.hpp, certificates_scan.hpp).
 *
 * THE ORACLE is a file written by the real tool, never by us: keytool and the JDK's KeyStore API for JKS and JCEKS,
 * BouncyCastle 1.87 for BKS version 2 and BouncyCastle 1.46 (2011) for BKS version 1
 * (tests/unit/certificates_keystore_fixtures.hpp names each command). Every file holds the same three
 * certificates: a trusted entry (ca3) and a key entry whose public chain is leaf4 then ca2. The key itself is
 * never read, so nothing here can fail on one.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - entries: a key entry's chain not read, its key read instead of skipped, or the wrong certificate taken as the
 *    one the key belongs to fails [entries].
 *  - integrity: a digest or HMAC not checked, the empty password not tried, the BKS version 1 key length (2 bytes)
 *    used for version 2, or a password text kept in a property fails [integrity].
 *  - bounds: a length believed before it is checked against the bytes that remain, a count that allocates, or a
 *    certificate past the cap that is delivered fails [bounds].
 *  - budget: a BKS derivation that runs without admit, or an over-bound count that is derived, fails [kdf_budget].
 *  - decode: a certificate that does not decode and is dropped or read as valid fails [decode].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_keystore_bks.hpp"
#include "certificates_keystore_java.hpp"
#include "certificates_keystore_pkcs.hpp"
#include "certificates_scan.hpp"

#include "certificates_keystore_fixtures.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace ks = yuzu::certificates_keystore;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace scan = yuzu::certificates_scan;
namespace fx = yuzu::test::certkeystore;

namespace {

std::string sha_of(const cd::FileObject& o) {
    return sc::object_id({o.der.data(), o.der.size()});
}

std::string prop(const cd::FileObject& o, std::string_view key) {
    const auto it = std::ranges::find_if(o.props, [&](const sc::Prop& p) { return p.key == key; });
    return it == o.props.end() ? std::string("<none>") : it->value;
}

std::span<const unsigned char> span_of(const std::string& s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

/// The file through the scan parser: its objects in file order and its gaps.
cd::ParsedFile read(const std::string& name, std::string bytes) {
    return scan::parse_scan_file(name, bytes);
}

struct Expect {
    const char* format;
    const char* opened;
};

/// The three certificates every fixture holds, in file order, how each was labelled and whether the key answer
/// says a key is held for it.
void expect_entries(const cd::ParsedFile& got, const Expect& e) {
    REQUIRE(got.objects.size() == 3);
    CHECK(got.gaps.empty());
    CHECK(sha_of(got.objects[0]) == fx::kCa3Sha256);
    CHECK(got.objects[0].alias == "trusted-ca3");
    CHECK(prop(got.objects[0], "java.entry_type") == "trusted_certificate");
    CHECK(got.objects[0].key_association == "none");
    CHECK(sha_of(got.objects[1]) == fx::kLeaf4Sha256);
    CHECK(got.objects[1].alias == "server");
    CHECK(prop(got.objects[1], "java.entry_type") == "key_entry_chain");
    CHECK(got.objects[1].key_association == "present"); // the leaf is the certificate the key belongs to
    CHECK(sha_of(got.objects[2]) == fx::kCa2Sha256);
    CHECK(got.objects[2].alias == "server");
    CHECK(got.objects[2].key_association == "none");    // the chain's CA is not
    for (const cd::FileObject& o : got.objects) {
        CHECK(prop(o, "container.format") == e.format);
        CHECK(prop(o, "ks.opened_with") == e.opened);
        for (const sc::Prop& p : o.props)
            CHECK(p.value.find("changeit") == std::string::npos); // the password's text is nowhere
    }
}

} // namespace

TEST_CASE("jks: trusted entries and the chain of a key entry are read, and the integrity value verifies",
          "[certificates_keystore][entries][integrity]") {
    expect_entries(read("a.jks", fx::kJksChangeit), {"jks", "default_password"});
    expect_entries(read("a.jks", fx::kJksEmpty), {"jks", "empty_password"});
}

TEST_CASE("jks: a value that does not verify is not_verified and the certificates are still read",
          "[certificates_keystore][integrity]") {
    std::string bytes = fx::kJksChangeit;
    // the control: untouched, it verifies
    CHECK(prop(read("a.jks", bytes).objects.at(0), "ks.opened_with") == "default_password");
    bytes.back() = static_cast<char>(bytes.back() ^ 0x01); // the stored SHA-1 is wrong for every password
    const auto got = read("a.jks", bytes);
    expect_entries(got, {"jks", "not_verified"});
}

TEST_CASE("jceks: the same layout, verified the same way, and a secret-key entry ends the read with the earlier entries kept",
          "[certificates_keystore][entries][integrity]") {
    const std::string whole = fx::kJceksChangeit;
    expect_entries(read("a.jceks", whole), {"jceks", "default_password"});
    // splice: the header and the first entry of the real file, then an entry tagged 3 (a Java-serialised secret key)
    const auto store = ks::read_java_store(span_of(whole), cd::kMaxCertsPerContainer);
    REQUIRE(store.has_value());
    const auto& first = store->entries.at(0).certs.at(0);
    const std::size_t first_end = static_cast<std::size_t>(first.offset) + first.der.size();
    std::string spliced = whole.substr(0, first_end);
    spliced += std::string("\x00\x00\x00\x03\x00\x01k\x00\x00\x00\x00\x00\x00\x00\x00junk-of-a-serialised-object", 33);
    const auto got = read("a.jceks", spliced);
    REQUIRE(got.objects.size() == 1);
    CHECK(sha_of(got.objects[0]) == fx::kCa3Sha256);
    REQUIRE(got.gaps.size() == 1);
    CHECK(got.gaps[0].state == "partial");
    CHECK(got.gaps[0].reason == "format_unsupported");
    CHECK(prop(got.objects[0], "ks.opened_with") == "not_verified"); // a file that did not read whole is never verified
}

TEST_CASE("bks: version 2 and version 1 from real BouncyCastle writers, key and sealed entries skipped by length",
          "[certificates_keystore][entries][integrity]") {
    expect_entries(read("a.bks", fx::kBks2Changeit), {"bks", "default_password"});
    expect_entries(read("a.bks", fx::kBks2Empty), {"bks", "empty_password"});
    // version 1: its integrity key is two bytes long (the 2011 writer asked for 20 bits), a rule version 2 does not share
    expect_entries(read("a.bks", fx::kBks1Changeit), {"bks", "default_password"});
    expect_entries(read("a.bks", fx::kBks1Empty), {"bks", "empty_password"});
    const auto v1 = ks::read_bks_store(span_of(fx::kBks1Changeit), cd::kMaxCertsPerContainer);
    const auto v2 = ks::read_bks_store(span_of(fx::kBks2Changeit), cd::kMaxCertsPerContainer);
    REQUIRE((v1 && v2));
    CHECK(v1->version == 1);
    CHECK(v2->version == 2);
    CHECK(v2->entries.at(1).key_entry); // the sealed entry: its chain is read, its key blob skipped
}

TEST_CASE("bks: a file whose name is not a keystore name is not tried as one", "[certificates_keystore][entries]") {
    const std::string bytes = fx::kBks2Changeit;
    CHECK(read("a.bks", bytes).objects.size() == 3);
    const auto other = read("a.dat", bytes); // BKS has no magic: the name is what makes a file one
    CHECK(other.objects.empty());
    REQUIRE(other.gaps.size() == 1);
    CHECK(other.gaps[0].reason == "format_unsupported");
}

TEST_CASE("bks budget: an integrity iteration count above the limit is kdf_over_bound with no derivation, and the certificates are still read",
          "[certificates_keystore][kdf_budget]") {
    std::string bytes = fx::kBks2Changeit;
    // the iteration count follows the salt: version (4) + salt length (4) + salt (20)
    const std::size_t at = 4 + 4 + 20;
    bytes[at] = '\x00';
    bytes[at + 1] = '\x10'; // 0x00100000 = 1,048,576 > 1,000,000
    bytes[at + 2] = '\x00';
    bytes[at + 3] = '\x00';
    ks::KdfBudget budget;
    std::string scratch;
    std::string copy = bytes;
    const auto got = scan::parse_scan_file("a.bks", copy, budget, scratch);
    CHECK(budget.derivations() == 0);
    REQUIRE(budget.refused().has_value());
    CHECK(*budget.refused() == ks::KdfBudget::Verdict::over_bound);
    REQUIRE(got.objects.size() == 3);
    CHECK(prop(got.objects[0], "ks.opened_with") == "not_verified");
    CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.state == "partial" && g.reason == "kdf_over_bound"; }));
    // the control: the real count (1,814) is admitted, derived and verified
    ks::KdfBudget real;
    std::string again = fx::kBks2Changeit;
    const auto ok = scan::parse_scan_file("a.bks", again, real, scratch);
    CHECK(real.derivations() == 2); // the empty password, then the default
    CHECK(prop(ok.objects.at(0), "ks.opened_with") == "default_password");
}

TEST_CASE("bks budget: the stop predicate is asked before the derivation", "[certificates_keystore][kdf_budget]") {
    ks::KdfBudget budget([] { return true; });
    std::string scratch;
    std::string bytes = fx::kBks2Changeit;
    const auto got = scan::parse_scan_file("a.bks", bytes, budget, scratch);
    CHECK(budget.derivations() == 0);
    CHECK(got.objects.size() == 3); // read, not verified
    CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.reason == "deadline_exceeded"; }));
}

TEST_CASE("keystore bounds: a length or count past the bytes that remain is a gap, never an over-read, in every layout",
          "[certificates_keystore][bounds]") {
    const auto within = [](const std::string& bytes, std::span<const unsigned char> view) {
        const auto* lo = reinterpret_cast<const unsigned char*>(bytes.data());
        return view.empty() || (view.data() >= lo && view.data() + view.size() <= lo + bytes.size());
    };
    for (const std::string& whole : {fx::kJksChangeit, fx::kJceksChangeit,
                                     fx::kBks2Changeit, fx::kBks1Changeit}) {
        // every prefix of the file: whatever is delivered lies inside it, and a cut file is never complete
        for (std::size_t cut = 0; cut < whole.size(); cut += 61) {
            const std::string bytes = whole.substr(0, cut);
            const auto check_entries = [&](const std::vector<ks::StoreEntry>& entries) {
                for (const auto& e : entries)
                    for (const auto& c : e.certs)
                        CHECK(within(bytes, c.der));
            };
            if (const auto j = ks::read_java_store(span_of(bytes), cd::kMaxCertsPerContainer)) {
                check_entries(j->entries);
                CHECK(j->end != ks::StoreEnd::complete);
            }
            if (const auto b = ks::read_bks_store(span_of(bytes), cd::kMaxCertsPerContainer)) {
                check_entries(b->entries);
                CHECK(b->end != ks::StoreEnd::complete);
            }
        }
        // the control: the whole file is complete under its own reader
        const auto j = ks::read_java_store(span_of(whole), cd::kMaxCertsPerContainer);
        const auto b = ks::read_bks_store(span_of(whole), cd::kMaxCertsPerContainer);
        CHECK(((j && j->end == ks::StoreEnd::complete) || (b && b->end == ks::StoreEnd::complete)));
    }
    // a hostile entry count on a small file allocates nothing from it and ends truncated
    std::string jks = fx::kJksChangeit;
    jks.replace(8, 4, std::string("\xFF\xFF\xFF\xFF", 4));
    const auto hostile = ks::read_java_store(span_of(jks), cd::kMaxCertsPerContainer);
    REQUIRE(hostile.has_value());
    CHECK(hostile->end == ks::StoreEnd::truncated);
    CHECK(hostile->entries.size() == 2);
    // a certificate length that runs past the file: the first entry's length field sits after tag, alias and date
    std::string longer = fx::kJksChangeit;
    const std::size_t len_at = 12 + 4 + 2 + 11 + 8 + 2 + 5; // header, tag, alias (11), date, type name ("X.509")
    longer.replace(len_at, 4, std::string("\x7F\xFF\xFF\xFF", 4));
    const auto cut_short = ks::read_java_store(span_of(longer), cd::kMaxCertsPerContainer);
    REQUIRE(cut_short.has_value());
    CHECK(cut_short->end == ks::StoreEnd::truncated);
    CHECK(cut_short->entries.empty());
}

TEST_CASE("keystore bounds: more certificates than the cap is partial with walk_budget", "[certificates_keystore][bounds]") {
    const std::string whole = fx::kJksChangeit;
    const auto capped = ks::read_java_store(span_of(whole), 2); // three certificates, room for two
    REQUIRE(capped.has_value());
    CHECK(capped->end == ks::StoreEnd::over_cap);
    std::size_t taken = 0;
    for (const auto& e : capped->entries)
        taken += e.certs.size();
    CHECK(taken == 2);
    // the control: room for exactly three is complete
    const auto exact = ks::read_java_store(span_of(whole), 3);
    REQUIRE(exact.has_value());
    CHECK(exact->end == ks::StoreEnd::complete);
}

TEST_CASE("keystore decode: a certificate that does not decode is delivered with its exact bytes, never dropped or read as valid",
          "[certificates_keystore][decode]") {
    std::string bytes = fx::kJksChangeit;
    const auto good = ks::read_java_store(span_of(bytes), cd::kMaxCertsPerContainer);
    REQUIRE(good.has_value());
    const std::size_t cert_at = static_cast<std::size_t>(good->entries.at(0).certs.at(0).offset);
    // the control: as written it decodes
    const auto control = yuzu::certificates_x509::decode_x509(good->entries.at(0).certs.at(0).der, std::nullopt);
    CHECK(control.decode == sc::DecodeStatus::ok);
    bytes[cert_at] = 0x31; // a SET where a certificate's SEQUENCE belongs
    const auto got = read("a.jks", bytes);
    REQUIRE(got.objects.size() == 3);
    CHECK(static_cast<unsigned char>(got.objects[0].der.at(0)) == 0x31);
    const auto record = yuzu::certificates_x509::decode_x509({got.objects[0].der.data(), got.objects[0].der.size()}, std::nullopt);
    CHECK(record.decode != sc::DecodeStatus::ok);
    CHECK((record.not_after.empty() || record.not_after == "unknown")); // no validity: nothing a filter can match as valid
}
