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
 * THE OPERATOR PASSWORD. A keystore password the operator delivered is tried first. The JKS, JCEKS and BKS files
 * re-sealed under it come from tests/unit/certificates_operator_password_fixtures.hpp (the fixtures above with their
 * last 20 bytes recomputed; no JDK on the host). A non-ASCII password is pinned by a UTF-16BE byte vector typed in
 * that header, an oracle the product's own conversion does not share.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - entries: a key entry's chain not read, its key read instead of skipped, or the wrong certificate taken as the
 *    one the key belongs to fails [entries].
 *  - integrity: a digest or HMAC not checked, the empty password not tried, the BKS version 1 key length (2 bytes)
 *    used for version 2, or a password text kept in a property fails [integrity].
 *  - bounds: a length believed before it is checked against the bytes that remain, a count that allocates, a
 *    certificate or an entry past the cap that is delivered, or an alias copied past the row's bound for every
 *    certificate of its entry fails [bounds].
 *  - foreign: a certificate of a type other than X.509 that is skipped with no gap fails [bounds][foreign].
 *  - budget: a BKS derivation that runs without admit, or an over-bound count that is derived, fails [kdf_budget].
 *  - operator password: a delivered password not tried first, not tried in a Java store, converted to UTF-16BE by
 *    widening each byte, or tried outside the budget fails [operator].
 *  - decode: a certificate that does not decode and is dropped or read as valid fails [decode].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_keystore_bks.hpp"
#include "certificates_keystore_java.hpp"
#include "certificates_keystore_pkcs.hpp"
#include "certificates_scan.hpp"
#include "cert_budget_shims.hpp"

#include "certificates_keystore_fixtures.hpp"
#include "certificates_operator_password_fixtures.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace ks = yuzu::certificates_keystore;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace scan = yuzu::certificates_scan;
namespace fx = yuzu::test::certkeystore;
namespace op = yuzu::test::certopw;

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

/// The same, with the one keystore password a scan delivered (null: none).
cd::ParsedFile read_with(const std::string& name, std::string bytes, const char* operator_password) {
    return scan::parse_scan_file(name, bytes, {}, operator_password);
}

/// Hand-built layouts for the bounds cases only (test code: the product never writes a keystore). The real-tool files
/// above are the oracle for what the readers accept; these say what they refuse.
std::string be32(std::uint32_t v) {
    return std::string{static_cast<char>(v >> 24), static_cast<char>(v >> 16), static_cast<char>(v >> 8), static_cast<char>(v)};
}
std::string utf(const std::string& text) {
    return std::string{static_cast<char>(text.size() >> 8), static_cast<char>(text.size() & 0xff)} + text;
}
const std::string kDate(8, '\0');
const std::string kDigest(20, '\0');

/// A JKS of `entries` key entries that each hold a key blob of no bytes and no chain: 22 bytes of file, a whole
/// StoreEntry of memory each.
std::string jks_of_empty_key_entries(std::uint32_t entries) {
    std::string out = be32(0xFEEDFEEDu) + be32(2) + be32(entries);
    for (std::uint32_t i = 0; i < entries; ++i)
        out += be32(1) + utf("") + kDate + be32(0) + be32(0);
    return out + kDigest;
}

/// A BKS (version 2) of `entries` secret entries that hold no chain and a value of no bytes.
std::string bks_of_empty_entries(std::uint32_t entries) {
    std::string out = be32(2) + be32(1) + "s" + be32(1);
    for (std::uint32_t i = 0; i < entries; ++i)
        out += std::string(1, '\x03') + utf("") + kDate + be32(0) + be32(0);
    return out + std::string(1, '\0') + kDigest;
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
    const auto store = ks::read_java_store(span_of(whole), sc::kMaxCertsPerSource);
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
    const auto v1 = ks::read_bks_store(span_of(fx::kBks1Changeit), sc::kMaxCertsPerSource);
    const auto v2 = ks::read_bks_store(span_of(fx::kBks2Changeit), sc::kMaxCertsPerSource);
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
    auto budget = sc::production_budget({}, {});
    yuzu::shared::SecretBytes scratch;
    std::string copy = bytes;
    const auto got = scan::parse_scan_file("a.bks", copy, budget, scratch, nullptr);
    CHECK(budget.derivations() == 0);
    CHECK(budget.stopped() == sc::BudgetStop::kdf_call);
    REQUIRE(got.objects.size() == 3);
    CHECK(prop(got.objects[0], "ks.opened_with") == "not_verified");
    CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.state == "partial" && g.reason == "kdf_over_bound"; }));
    // the control: the real count (1,814) is admitted, derived and verified
    auto real = sc::production_budget({}, {});
    std::string again = fx::kBks2Changeit;
    const auto ok = scan::parse_scan_file("a.bks", again, real, scratch, nullptr);
    CHECK(real.derivations() == 2); // the empty password, then the default
    CHECK(prop(ok.objects.at(0), "ks.opened_with") == "default_password");
}

TEST_CASE("bks budget: the stop predicate is asked before the derivation", "[certificates_keystore][kdf_budget]") {
    auto budget = sc::production_budget({}, [] { return true; });
    yuzu::shared::SecretBytes scratch;
    std::string bytes = fx::kBks2Changeit;
    const auto got = scan::parse_scan_file("a.bks", bytes, budget, scratch, nullptr);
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
        // stride 1: the readers are pure and the files about 4 KB, so a length field at ANY offset is exercised
        for (std::size_t cut = 0; cut < whole.size(); ++cut) {
            const std::string bytes = whole.substr(0, cut);
            const auto check_entries = [&](const std::vector<ks::StoreEntry>& entries) {
                for (const auto& e : entries)
                    for (const auto& c : e.certs)
                        CHECK(within(bytes, c.der));
            };
            if (const auto j = ks::read_java_store(span_of(bytes), sc::kMaxCertsPerSource)) {
                check_entries(j->entries);
                CHECK(j->end != ks::StoreEnd::complete);
            }
            if (const auto b = ks::read_bks_store(span_of(bytes), sc::kMaxCertsPerSource)) {
                check_entries(b->entries);
                CHECK(b->end != ks::StoreEnd::complete);
            }
        }
        // the control: the whole file is complete under its own reader
        const auto j = ks::read_java_store(span_of(whole), sc::kMaxCertsPerSource);
        const auto b = ks::read_bks_store(span_of(whole), sc::kMaxCertsPerSource);
        CHECK(((j && j->end == ks::StoreEnd::complete) || (b && b->end == ks::StoreEnd::complete)));
    }
    // a hostile entry count on a small file allocates nothing from it and ends truncated
    std::string jks = fx::kJksChangeit;
    jks.replace(8, 4, std::string("\xFF\xFF\xFF\xFF", 4));
    const auto hostile = ks::read_java_store(span_of(jks), sc::kMaxCertsPerSource);
    REQUIRE(hostile.has_value());
    CHECK(hostile->end == ks::StoreEnd::truncated);
    CHECK(hostile->entries.size() == 2);
    // a certificate length that runs past the file: the first entry's length field sits after tag, alias and date
    std::string longer = fx::kJksChangeit;
    const std::size_t len_at = 12 + 4 + 2 + 11 + 8 + 2 + 5; // header, tag, alias (11), date, type name ("X.509")
    longer.replace(len_at, 4, std::string("\x7F\xFF\xFF\xFF", 4));
    const auto cut_short = ks::read_java_store(span_of(longer), sc::kMaxCertsPerSource);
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
    const auto good = ks::read_java_store(span_of(bytes), sc::kMaxCertsPerSource);
    REQUIRE(good.has_value());
    const std::size_t cert_at = static_cast<std::size_t>(good->entries.at(0).certs.at(0).offset);
    // the control: as written it decodes
    const auto control = yuzu::certificates_x509::decode_x509(good->entries.at(0).certs.at(0).der, std::nullopt);
    CHECK(control.decode == sc::DecodeStatus::ok);
    bytes[cert_at] = 0x31; // a SET where a certificate's SEQUENCE belongs
    const auto got = read("a.jks", bytes);
    REQUIRE(got.objects.size() == 3);
    CHECK(static_cast<unsigned char>(got.objects[0].der.data()[0]) == 0x31);
    const auto record = yuzu::certificates_x509::decode_x509(got.objects[0].der.view(), std::nullopt);
    CHECK(record.decode != sc::DecodeStatus::ok);
    CHECK((record.not_after.empty() || record.not_after == "unknown")); // no validity: nothing a filter can match as valid
}

TEST_CASE("keystore bounds: more entries than the cap end the read over_cap even when no entry holds a certificate",
          "[certificates_keystore][bounds]") {
    const std::uint32_t cap = static_cast<std::uint32_t>(sc::kMaxCertsPerSource);
    // JKS: 22 bytes of file per entry, no certificate in any
    const std::string exact_jks = jks_of_empty_key_entries(cap);
    const auto at_cap = ks::read_java_store(span_of(exact_jks), sc::kMaxCertsPerSource);
    REQUIRE(at_cap.has_value());
    CHECK(at_cap->end == ks::StoreEnd::complete); // the control: exactly the cap is whole
    CHECK(at_cap->entries.size() == cap);
    const std::string over_jks = jks_of_empty_key_entries(cap + 1);
    const auto over = ks::read_java_store(span_of(over_jks), sc::kMaxCertsPerSource);
    REQUIRE(over.has_value());
    CHECK(over->end == ks::StoreEnd::over_cap);
    CHECK(over->entries.size() == cap); // none past the cap was retained
    const auto got = read("a.jks", over_jks);
    CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.state == "partial" && g.reason == "walk_budget"; }));
    // BKS: the same rule
    const std::string exact_bks = bks_of_empty_entries(cap);
    const auto bks_at_cap = ks::read_bks_store(span_of(exact_bks), sc::kMaxCertsPerSource);
    REQUIRE(bks_at_cap.has_value());
    CHECK(bks_at_cap->end == ks::StoreEnd::complete);
    CHECK(bks_at_cap->entries.size() == cap);
    const std::string over_bks = bks_of_empty_entries(cap + 1);
    const auto bks_over = ks::read_bks_store(span_of(over_bks), sc::kMaxCertsPerSource);
    REQUIRE(bks_over.has_value());
    CHECK(bks_over->end == ks::StoreEnd::over_cap);
    CHECK(bks_over->entries.size() == cap);
    const auto bks_got = read("a.bks", over_bks);
    CHECK(std::ranges::any_of(bks_got.gaps, [](const cd::SourceStatus& g) { return g.state == "partial" && g.reason == "walk_budget"; }));
}

TEST_CASE("keystore bounds: a certificate of a type other than X.509 is a gap, never a clean empty answer",
          "[certificates_keystore][bounds][foreign]") {
    const auto has_unsupported = [](const cd::ParsedFile& f) {
        return std::ranges::any_of(f.gaps, [](const cd::SourceStatus& g) { return g.state == "partial" && g.reason == "format_unsupported"; });
    };
    const auto jks_with = [](const std::string& type) {
        return be32(0xFEEDFEEDu) + be32(2) + be32(1) + be32(2) + utf("a") + kDate + utf(type) + be32(4) + "abcd" + kDigest;
    };
    // the control: the same entry with the type X.509 is taken and the file is clean
    const auto control = read("a.jks", jks_with("X.509"));
    CHECK(control.objects.size() == 1);
    CHECK_FALSE(has_unsupported(control));
    // the negative: another type is skipped by its length and said so; the file is still read on
    const auto other = read("a.jks", jks_with("PGP"));
    CHECK(other.objects.empty());
    CHECK(has_unsupported(other));
    // BKS: a sealed-free certificate entry (type 1) whose certificate is of another type
    const auto bks_with = [](const std::string& type) {
        return be32(2) + be32(1) + "s" + be32(1) + std::string(1, '\x01') + utf("a") + kDate + be32(0) + utf(type) + be32(4) +
               "abcd" + std::string(1, '\0') + kDigest;
    };
    const auto bks_control = read("a.bks", bks_with("X.509"));
    CHECK(bks_control.objects.size() == 1);
    CHECK_FALSE(has_unsupported(bks_control));
    const auto bks_other = read("a.bks", bks_with("PGP"));
    CHECK(bks_other.objects.empty());
    CHECK(has_unsupported(bks_other));
}

TEST_CASE("keystore bounds: a long alias is bounded to the row's field before it is copied once per certificate",
          "[certificates_keystore][bounds]") {
    // a JKS version 1 chain certificate costs four bytes of file: 100 of them under one 60,000-byte alias
    const auto jks_with_alias = [](const std::string& alias) {
        std::string out = be32(0xFEEDFEEDu) + be32(1) + be32(1) + be32(1) + utf(alias) + kDate + be32(0) + be32(100);
        for (int i = 0; i < 100; ++i)
            out += be32(0);
        return out + kDigest;
    };
    const auto bounded = read("a.jks", jks_with_alias(std::string(60'000, 'a')));
    REQUIRE(bounded.objects.size() == 100);
    for (const cd::FileObject& o : bounded.objects)
        CHECK(o.alias.size() == sc::kMaxIdentityFieldBytes); // retained alias bytes: objects x the row's bound
    // the control: a short alias is carried whole
    const auto shorter = read("a.jks", jks_with_alias("server"));
    REQUIRE(shorter.objects.size() == 100);
    CHECK(shorter.objects[0].alias == "server");
}

// ---- the operator password ----

TEST_CASE("jks and jceks: a store re-sealed under the operator password verifies as operator_password and never says its text",
          "[certificates_keystore][integrity][operator]") {
    const std::string wide = op::utf16be_of_ascii(op::kPassword);
    for (const bool jceks : {false, true}) {
        const std::string sealed = op::reseal_java(jceks ? fx::kJceksChangeit : fx::kJksChangeit, wide);
        const auto got = read_with("a.keystore", sealed, op::kPassword);
        expect_entries(got, {jceks ? "jceks" : "jks", "operator_password"});
        for (const cd::FileObject& o : got.objects)
            for (const sc::Prop& p : o.props)
                CHECK(p.value.find(op::kPassword) == std::string::npos);
        // the control: without the password the same bytes verify under no candidate
        CHECK(prop(read_with("a.keystore", sealed, nullptr).objects.at(0), "ks.opened_with") == "not_verified");
    }
}

TEST_CASE("jks: a non-ASCII operator password is converted to UTF-16BE, pinned by a byte vector the product does not share",
          "[certificates_keystore][integrity][operator]") {
    const std::string sealed = op::reseal_java(fx::kJksChangeit, op::kNonAsciiUtf16be);
    expect_entries(read_with("a.keystore", sealed, op::kNonAsciiPassword), {"jks", "operator_password"});
    // the control: a conversion that drops the high byte (one byte per character) digests another string
    CHECK(prop(read_with("a.keystore", sealed, "pass").objects.at(0), "ks.opened_with") == "not_verified");
    // a byte string that is not valid UTF-8 is read as Latin-1 by OpenSSL's conversion: the same letters, the same digest
    CHECK(prop(read_with("a.keystore", sealed, "p\xE4ss").objects.at(0), "ks.opened_with") == "operator_password");
}

TEST_CASE("jks: a wrong operator password falls through to the empty and the default password, and the default as the operator password reads operator_password",
          "[certificates_keystore][integrity][operator]") {
    expect_entries(read_with("a.keystore", fx::kJksChangeit, op::kWrongPassword), {"jks", "default_password"});
    expect_entries(read_with("a.keystore", fx::kJksEmpty, op::kWrongPassword), {"jks", "empty_password"});
    // tried first: the recorded consequence is that a store the default also opens reports the delivered password
    expect_entries(read_with("a.keystore", fx::kJksChangeit, "changeit"), {"jks", "operator_password"});
    // no candidate verifies: the certificates are still read and the answer carries no gap (a Java store has no lock)
    const std::string sealed = op::reseal_java(fx::kJksChangeit, op::utf16be_of_ascii(op::kPassword));
    const auto none = read_with("a.keystore", sealed, op::kWrongPassword);
    REQUIRE(none.objects.size() == 3);
    CHECK(none.gaps.empty());
    for (const cd::FileObject& o : none.objects)
        CHECK(prop(o, "ks.opened_with") == "not_verified");
}

TEST_CASE("bks v2 and v1: a store re-sealed under the operator password verifies as operator_password; a wrong one falls through",
          "[certificates_keystore][integrity][operator]") {
    for (const std::string* original : {&fx::kBks2Changeit, &fx::kBks1Changeit}) {
        const std::string sealed = op::reseal_bks(*original, op::kPassword);
        const auto got = read_with("a.bks", sealed, op::kPassword);
        REQUIRE(got.objects.size() == 3);
        for (const cd::FileObject& o : got.objects) {
            CHECK(prop(o, "ks.opened_with") == "operator_password");
            for (const sc::Prop& p : o.props)
                CHECK(p.value.find(op::kPassword) == std::string::npos);
        }
        CHECK(prop(read_with("a.bks", sealed, nullptr).objects.at(0), "ks.opened_with") == "not_verified");
        CHECK(prop(read_with("a.bks", *original, op::kWrongPassword).objects.at(0), "ks.opened_with") == "default_password");
    }
}

TEST_CASE("bks budget: the operator attempt asks the budget first; a stop or an over-limit count derives nothing",
          "[certificates_keystore][kdf_budget][operator]") {
    const std::string sealed = op::reseal_bks(fx::kBks2Changeit, op::kPassword);
    // exactly one derivation when the delivered password matches, and three when it does not (it, empty, default)
    {
        auto budget = sc::production_budget({}, {});
        yuzu::shared::SecretBytes scratch;
        std::string bytes = sealed;
        const auto got = scan::parse_scan_file("a.bks", bytes, budget, scratch, op::kPassword);
        CHECK(budget.derivations() == 1);
        CHECK(prop(got.objects.at(0), "ks.opened_with") == "operator_password");
    }
    {
        auto budget = sc::production_budget({}, {});
        yuzu::shared::SecretBytes scratch;
        std::string bytes = fx::kBks2Changeit;
        const auto got = scan::parse_scan_file("a.bks", bytes, budget, scratch, op::kWrongPassword);
        CHECK(budget.derivations() == 3);
        CHECK(prop(got.objects.at(0), "ks.opened_with") == "default_password");
    }
    // a stop that answers true at its first ask: not verified, deadline_exceeded, zero derivations
    {
        auto budget = sc::production_budget({}, [] { return true; });
        yuzu::shared::SecretBytes scratch;
        std::string bytes = sealed;
        const auto got = scan::parse_scan_file("a.bks", bytes, budget, scratch, op::kPassword);
        CHECK(budget.derivations() == 0);
        CHECK(prop(got.objects.at(0), "ks.opened_with") == "not_verified");
        CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.reason == "deadline_exceeded"; }));
    }
    // an iteration count over the limit: kdf_over_bound, zero derivations, the certificates still read
    {
        std::string bytes = sealed;
        const std::size_t at = 4 + 4 + 20;
        bytes[at] = '\x00';
        bytes[at + 1] = '\x10';
        bytes[at + 2] = '\x00';
        bytes[at + 3] = '\x00';
        auto budget = sc::production_budget({}, {});
        yuzu::shared::SecretBytes scratch;
        const auto got = scan::parse_scan_file("a.bks", bytes, budget, scratch, op::kPassword);
        CHECK(budget.derivations() == 0);
        CHECK(budget.stopped() == sc::BudgetStop::kdf_call);
        CHECK(got.objects.size() == 3);
        CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.reason == "kdf_over_bound"; }));
    }
}

TEST_CASE("keystores: with no operator password the three candidates are tried and none reads operator_password",
          "[certificates_keystore][integrity][operator]") {
    expect_entries(read_with("a.keystore", fx::kJksChangeit, nullptr), {"jks", "default_password"});
    expect_entries(read_with("a.keystore", fx::kJksEmpty, nullptr), {"jks", "empty_password"});
    expect_entries(read_with("a.keystore", fx::kJceksChangeit, nullptr), {"jceks", "default_password"});
    expect_entries(read_with("a.bks", fx::kBks2Changeit, nullptr), {"bks", "default_password"});
    expect_entries(read_with("a.bks", fx::kBks2Empty, nullptr), {"bks", "empty_password"});
    expect_entries(read_with("a.bks", fx::kBks1Changeit, nullptr), {"bks", "default_password"});
}
