/**
 * test_certificates_keystore_pkcs.cpp -- the PKCS#12 reader of the certificates `scan` action
 * (agents/plugins/certificates/src/certificates_keystore_pkcs.hpp) and the work budget in front of its key
 * derivations.
 *
 * THE ORACLES. Three real files written by the OpenSSL command line (tests/unit/certificates_keystore_fixtures.hpp)
 * pin what the reader answers for a modern export, a 3DES export and a legacy RC2 export. Everything the command
 * line cannot make (no password, the empty password, several safes, a safe with an unreadable key function, an
 * iteration count past the bound) is built here with OpenSSL's own PKCS#12 builder calls: test code only, the
 * product never writes a PKCS#12.
 *
 * COST. Every case runs on bytes: no file, no process. The two budget cases that must run real derivations use the
 * smallest counts that reach the limits (200,000 iterations per safe is what the per-file total divides into; one
 * 200,000-iteration safe is built once and copied).
 *
 * THE OPERATOR PASSWORD (a keystore password the scan action delivered, tried first): its files are written by
 * build_p12 with op::kPassword; the candidates, their order, their cost and their wipe are pinned by the cases tagged
 * [operator]. The default as the operator password reads operator_password (the recorded consequence of tried-first).
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - passwords: the MAC not tried with none, then empty, then the default; a password text in a property; a
 *    keystore_locked that drops the plain safes; fails [passwords].
 *  - budget: a derivation that runs without admit, a total that is not kept per file, a stop predicate that is not
 *    asked, a refusal that is forgotten, a wrong password that costs more than three MAC checks, a scrypt key
 *    function that is run, or a PBMAC1 MAC admitted by MacData's count instead of its own PBKDF2 count, fails
 *    [kdf_budget].
 *  - operator password: a delivered password not tried first, tried outside the budget, kept in a property, or a
 *    wrong one that reads as opened fails [operator]; a PlainDeleter that can be built without a length fails the
 *    static_assert at the top of this file.
 *  - legacy: a safe that needs the legacy provider decrypted or silently skipped fails [legacy].
 *  - key answer: `none` claimed after a key bag with no localKeyID, a safe of another type or the certificate cap,
 *    or a certificate of another type dropped silently, fails [key_answer].
 *  - cap: more certificates than the cap in all (the cap per safe), or exactly the cap read as partial, fails [cap].
 *  - wipe: a scratch buffer left holding a decrypted safe, or a cleanse_safes that leaves a plaintext safe's octets,
 *    fails [wipe]; each negative has its positive control. That SafesDeleter calls cleanse_safes is read in the code,
 *    not tested: freed memory cannot be observed.
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_keystore_pkcs.hpp"
#include "certificates_scan.hpp"
#include "cert_budget_shims.hpp"

#include "cert_corpus_fixtures.hpp"
#include "certificates_keystore_fixtures.hpp"
#include "certificates_operator_password_fixtures.hpp"
#include "secret_wipe_probe.hpp"

#include <base64.hpp>

#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <string>
#include <vector>

namespace ks = yuzu::certificates_keystore;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace fx = yuzu::test::certkeystore;
namespace op = yuzu::test::certopw;
namespace corpus = yuzu::test::certcorpus;

// a cleansing owner built without the length of its buffer does not compile: no cleanse can be a no-op of length 0
static_assert(!std::is_default_constructible_v<ks::detail::PlainDeleter>);
static_assert(!std::is_constructible_v<std::unique_ptr<unsigned char, ks::detail::PlainDeleter>, unsigned char*>);

using yuzu::test::certcorpus::raw_of;
using yuzu::test::certcorpus::sha_of;

namespace {

const sc::Prop* prop_of(const cd::FileObject& o, std::string_view key) {
    const auto it = std::ranges::find_if(o.props, [&](const sc::Prop& p) { return p.key == key; });
    return it == o.props.end() ? nullptr : &*it;
}

std::string opened_with(const cd::FileObject& o) {
    const sc::Prop* p = prop_of(o, "ks.opened_with");
    return p ? p->value : std::string("<none>");
}

bool has_gap(const cd::ParsedFile& f, std::string_view state, std::string_view reason) {
    return std::ranges::any_of(f.gaps, [&](const cd::SourceStatus& g) { return sc::token(g.state) == state && g.reason.view() == reason; });
}

struct Read {
    cd::ParsedFile file;
    std::size_t derivations = 0;
    sc::BudgetStop refused = sc::BudgetStop::none;
    yuzu::shared::SecretBytes scratch;
};

Read read_p12(const std::string& bytes, std::function<bool()> stop = {}, const char* operator_password = nullptr) {
    auto budget = sc::production_budget(std::move(stop));
    Read r;
    auto parsed = ks::parse_pkcs12(bytes, budget, r.scratch, operator_password);
    REQUIRE(parsed.has_value());
    r.file = std::move(*parsed);
    r.derivations = budget.derivations();
    r.refused = budget.stopped();
    return r;
}

using yuzu::test::certopw::SafeSpec;
using yuzu::test::certopw::build_p12;

const std::string kLeaf = raw_of(corpus::kRsaLeafHex);
const std::string kCa = raw_of(corpus::kRsaCaHex);

} // namespace

// ---- the real files ----

TEST_CASE("pkcs12 fixtures: a modern export opens with the default password and answers its key association",
          "[certificates_keystore][pkcs12]") {
    const Read r = read_p12(fx::kP12ModernKey);
    REQUIRE(r.file.objects.size() == 1);
    const cd::FileObject& o = r.file.objects[0];
    CHECK(sha_of(o) == fx::kP12CertSha256);
    CHECK(opened_with(o) == "default_password");
    CHECK(r.file.gaps.empty());
    // the key bag is only read for its localKeyID: the certificate says a key is held for it, the key is not read
    CHECK(o.key_association == "present");
    const sc::Prop* id = prop_of(o, "p12.local_key_id");
    REQUIRE(id != nullptr);
    CHECK(id->type == sc::FieldType::bytes);
    CHECK_FALSE(id->value.empty());
    // the decrypted safe was held in the scratch buffer (the control: it held something)
    CHECK(r.scratch.size() > 100);
}

TEST_CASE("pkcs12 fixtures: a 3DES export with the empty password opens and is flagged how it opened",
          "[certificates_keystore][pkcs12]") {
    const Read r = read_p12(fx::kP12TripleDesEmpty);
    REQUIRE(r.file.objects.size() == 1);
    CHECK(sha_of(r.file.objects[0]) == fx::kP12CertSha256);
    CHECK((opened_with(r.file.objects[0]) == "empty_password" || opened_with(r.file.objects[0]) == "no_password"));
    CHECK(r.file.objects[0].key_association == "none"); // no key bag anywhere in the file: every safe was read
    CHECK(r.file.gaps.empty());
}

TEST_CASE("pkcs12 legacy: a safe that needs the legacy provider is reported, never decrypted, and its key safe is skipped unparsed",
          "[certificates_keystore][legacy]") {
    const Read r = read_p12(fx::kP12Rc2Key);
    CHECK(r.file.objects.empty());
    // exactly one gap, on every OS: the shrouded key bag in the plain safe next to it was walked, not parsed or failed
    REQUIRE(r.file.gaps.size() == 1);
    CHECK(r.file.gaps[0].state == cd::CoverageState::partial);
    CHECK(r.file.gaps[0].reason.view() == "legacy_cipher_unavailable");
    CHECK(r.derivations == 3); // the three MAC checks (the password is the third candidate): the legacy safe was never derived
    // the control: the same file's modern sibling reads
    CHECK(read_p12(fx::kP12ModernKey).file.objects.size() == 1);
}

// ---- the passwords ----

TEST_CASE("pkcs12 passwords: none, empty and the default each open a file and are flagged without their text",
          "[certificates_keystore][passwords]") {
    struct Case {
        const char* password;
        const char* token;
    };
    for (const Case c : {Case{nullptr, "no_password"}, Case{"", "empty_password"}, Case{"changeit", "default_password"}}) {
        const std::string bytes = build_p12(c.password, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
        const Read r = read_p12(bytes);
        REQUIRE(r.file.objects.size() == 1);
        CHECK(opened_with(r.file.objects[0]) == c.token);
        CHECK(r.file.gaps.empty());
        // no property of the object holds the password's text
        for (const sc::Prop& p : r.file.objects[0].props)
            CHECK(p.value.find("changeit") == std::string::npos);
    }
}

TEST_CASE("pkcs12 passwords: another password is keystore_locked, its plain safes still yield their certificates",
          "[certificates_keystore][passwords][kdf_budget]") {
    const std::vector<SafeSpec> safes = {{kLeaf, -1}, {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}};
    // the positive control: with a password the reader tries, both safes read
    const Read both = read_p12(build_p12("changeit", 2048, safes));
    CHECK(both.file.objects.size() == 2);
    CHECK(both.file.gaps.empty());
    // the negative: the other password opens neither the MAC nor the encrypted safe
    const Read locked = read_p12(build_p12("not-a-candidate", 2048, safes));
    REQUIRE(locked.file.objects.size() == 1);
    CHECK(std::string(locked.file.objects[0].der.begin(), locked.file.objects[0].der.end()) == kLeaf);
    CHECK(opened_with(locked.file.objects[0]) == "not_verified");
    CHECK(has_gap(locked.file, "partial", "keystore_locked"));
    // a wrong password costs at most the three MAC checks and no safe decrypt
    CHECK(locked.derivations == 3);
    CHECK(both.derivations == 4); // the control: the default is the third MAC check, then one safe decrypt
}

TEST_CASE("pkcs12 passwords: a file with no MAC tries the candidates on its first encrypted safe only",
          "[certificates_keystore][passwords][kdf_budget]") {
    const std::vector<SafeSpec> safes = {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC},
                                         {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}};
    // the control: the right password is found on the first safe (three tries) and used for the second (one more)
    const Read known = read_p12(build_p12("changeit", -1, safes));
    CHECK(known.file.objects.size() == 2);
    CHECK(opened_with(known.file.objects[0]) == "default_password");
    CHECK(known.derivations == 4);
    // the negative: the three tries fail on the first safe, the second is not tried at all
    const Read locked = read_p12(build_p12("not-a-candidate", -1, safes));
    CHECK(locked.file.objects.empty());
    CHECK(has_gap(locked.file, "partial", "keystore_locked"));
    CHECK(locked.derivations == 3);
}

// ---- the key-derivation work budget ----

TEST_CASE("pkcs12 budget: an iteration count above the per-call limit is kdf_over_bound and no derivation runs",
          "[certificates_keystore][kdf_budget]") {
    // the control first: at the limit's edge the MAC check is admitted
    const Read ok = read_p12(build_p12("changeit", 1000, {{kLeaf, -1}}));
    CHECK(ok.file.objects.size() == 1);
    CHECK(ok.derivations == 3);
    const Read over = read_p12(build_p12("changeit", static_cast<int>(sc::kKdfMaxIterations) + 1, {{kLeaf, -1}}));
    CHECK(has_gap(over.file, "partial", "kdf_over_bound"));
    CHECK(over.derivations == 0);
    CHECK(over.refused == sc::BudgetStop::kdf_call);
}

TEST_CASE("pkcs12 budget: a PBMAC1 MAC is admitted by its own PBKDF2 count, never by MacData's",
          "[certificates_keystore][kdf_budget]") {
    // the control: a PBMAC1 file at 2048 iterations opens with the default password (three MAC checks, the third matches)
    const Read ok = read_p12(build_p12("changeit", -1, {{kLeaf, -1}}, nullptr, 2048));
    REQUIRE(ok.file.objects.size() == 1);
    CHECK(opened_with(ok.file.objects[0]) == "default_password");
    CHECK(ok.derivations == 3);
    CHECK(ok.file.gaps.empty());
    // the negative: MacData says 1 iteration, the nested PBKDF2 count is past the bound: nothing is derived
    const Read over = read_p12(build_p12("changeit", -1, {{kLeaf, -1}}, nullptr, static_cast<int>(sc::kKdfMaxIterations) + 1));
    CHECK(has_gap(over.file, "partial", "kdf_over_bound"));
    CHECK(over.derivations == 0);
    CHECK(over.refused == sc::BudgetStop::kdf_call);
}

TEST_CASE("pkcs12 budget: many encrypted safes below the per-call limit stop at the file's total", "[certificates_keystore][kdf_budget]") {
    // 40 safes of 200,000 iterations, opened with no password (the MAC is the first derivation): the MAC (2,048) and
    // 14 safes fit 3,000,000, the 15th does not
    const Read r = read_p12(build_p12(nullptr, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 200'000, 40}}));
    CHECK(has_gap(r.file, "partial", "resource_exhausted")); // the total ran out: no one derivation was too large
    CHECK_FALSE(has_gap(r.file, "partial", "kdf_over_bound"));
    CHECK(r.file.objects.size() == 14); // the certificates of the safes already opened are emitted
    CHECK(r.derivations == 1 + 14);     // and no derivation ran after the refusal
    CHECK(r.refused == sc::BudgetStop::kdf_total);
}

TEST_CASE("pkcs12 budget: the 17th encrypted safe is refused by the safe limit", "[certificates_keystore][kdf_budget]") {
    const Read r = read_p12(build_p12(nullptr, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 1000, 20}}));
    CHECK(has_gap(r.file, "partial", "resource_exhausted"));
    CHECK(r.refused == sc::BudgetStop::kdf_safes);
    CHECK(r.file.objects.size() == sc::kKdfMaxEncryptedSafes);
    CHECK(r.derivations == 1 + sc::kKdfMaxEncryptedSafes);
    // the control: exactly the limit is complete
    const Read exact = read_p12(build_p12(nullptr, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 1000, 16}}));
    CHECK(exact.file.objects.size() == 16);
    CHECK(exact.file.gaps.empty());
}

TEST_CASE("pkcs12 budget: the stop predicate ends the file between two derivations and what was read is kept",
          "[certificates_keystore][kdf_budget]") {
    int asked = 0;
    // the stop is asked before each derivation and before each bag read: the MAC, then per safe its derivation and its one
    // bag, so the sixth question is the third safe's derivation
    const Read r = read_p12(build_p12(nullptr, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 1000, 5}}),
                            [&] { return ++asked > 5; });
    CHECK(has_gap(r.file, "partial", "deadline_exceeded"));
    CHECK(r.derivations == 3); // the MAC and two safes: nothing derived after the stop
    CHECK(r.file.objects.size() == 2);
    CHECK(asked == 6); // and not once more after the refusal
    CHECK(r.refused == sc::BudgetStop::stop);
}

TEST_CASE("pkcs12 legacy: a PBES2 safe whose encryption scheme needs the legacy provider is reported, never derived, and a later safe is still read",
          "[certificates_keystore][legacy][kdf_budget]") {
    const auto tlv = [](unsigned char tag, const std::string& content) {
        std::string out(1, static_cast<char>(tag));
        if (content.size() < 128) {
            out += static_cast<char>(content.size());
        } else if (content.size() < 256) {
            out += static_cast<char>(0x81);
            out += static_cast<char>(content.size());
        } else {
            out += static_cast<char>(0x82);
            out += static_cast<char>(content.size() >> 8);
            out += static_cast<char>(content.size() & 0xff);
        }
        return out + content;
    };
    const auto oid = [&](const std::string& content) { return tlv(0x06, content); };
    const auto seq = [&](const std::string& content) { return tlv(0x30, content); };
    const std::string pbes2 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0D", 9));
    const std::string pbkdf2 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0C", 9));
    const std::string aes256 = oid(std::string("\x60\x86\x48\x01\x65\x03\x04\x01\x2A", 9));
    const std::string rc2_cbc = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x03\x02", 8));
    const std::string des_cbc = oid(std::string("\x2B\x0E\x03\x02\x07", 5));
    const std::string rc4 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x03\x04", 8));
    const std::string other_scheme = oid(std::string("\x2A\x03\x04\x05", 4)); // a cipher this reader does not know
    const std::string data_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 9));
    const std::string enc_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x06", 9));
    // one encrypted safe whose PBES2 names PBKDF2 and the given encryption scheme
    const auto safe_with = [&](const std::string& scheme) {
        const std::string alg = seq(pbes2 + seq(seq(pbkdf2 + seq(tlv(0x04, "saltsalt") + tlv(0x02, "\x10"))) +
                                                seq(scheme + tlv(0x04, std::string(16, 'i')))));
        const std::string enc_content = seq(tlv(0x02, std::string(1, '\0')) +
                                            seq(data_oid + alg + tlv(0x80, std::string(32, 'c'))));
        return seq(enc_oid + tlv(0xA0, enc_content));
    };
    const auto pfx_of = [&](const std::string& safes) {
        return seq(tlv(0x02, "\x03") + seq(data_oid + tlv(0xA0, tlv(0x04, seq(safes)))));
    };
    for (const std::string& legacy : {rc2_cbc, rc4, des_cbc}) {
        const Read r = read_p12(pfx_of(safe_with(legacy)));
        CHECK(r.file.objects.empty());
        CHECK(has_gap(r.file, "partial", "legacy_cipher_unavailable"));
        CHECK_FALSE(has_gap(r.file, "partial", "format_unsupported"));
        CHECK(r.derivations == 0); // the scheme is read before the key function is run
    }
    // a scheme this reader cannot judge is never run either, but it is not named as the legacy provider
    const Read unknown = read_p12(pfx_of(safe_with(other_scheme)));
    CHECK(has_gap(unknown.file, "partial", "format_unsupported"));
    CHECK_FALSE(has_gap(unknown.file, "partial", "legacy_cipher_unavailable"));
    CHECK(unknown.derivations == 0);
    // the control: the same bytes with a default-provider cipher reach a derivation
    const Read modern = read_p12(pfx_of(safe_with(aes256)));
    CHECK_FALSE(has_gap(modern.file, "partial", "legacy_cipher_unavailable"));
    CHECK_FALSE(has_gap(modern.file, "partial", "format_unsupported"));
    CHECK(modern.derivations >= 1);
    // the legacy safe does not stop a later one: with no MAC the first safe must not count as a failed guess
    const Read both = read_p12(pfx_of(safe_with(rc2_cbc) + safe_with(aes256)));
    CHECK(has_gap(both.file, "partial", "legacy_cipher_unavailable"));
    CHECK(both.derivations >= 1);
}

TEST_CASE("pkcs12 budget: a key function whose cost cannot be read (scrypt) is format_unsupported and nothing is derived",
          "[certificates_keystore][kdf_budget]") {
    const auto tlv = [](unsigned char tag, const std::string& content) {
        std::string out(1, static_cast<char>(tag));
        if (content.size() < 128) {
            out += static_cast<char>(content.size());
        } else if (content.size() < 256) {
            out += static_cast<char>(0x81);
            out += static_cast<char>(content.size());
        } else {
            out += static_cast<char>(0x82);
            out += static_cast<char>(content.size() >> 8);
            out += static_cast<char>(content.size() & 0xff);
        }
        return out + content;
    };
    const auto oid = [&](const std::string& content) { return tlv(0x06, content); };
    const auto seq = [&](const std::string& content) { return tlv(0x30, content); };
    const std::string pbes2 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0D", 9));
    const std::string scrypt = oid(std::string("\x2B\x06\x01\x04\x01\xDA\x47\x04\x0B", 9));
    const std::string aes256 = oid(std::string("\x60\x86\x48\x01\x65\x03\x04\x01\x2A", 9));
    const std::string data_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 9));
    const std::string enc_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x06", 9));
    const std::string rc2_cbc = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x03\x02", 8));
    const auto pfx_with = [&](const std::string& key_function, const std::string& scheme) {
        const std::string alg = seq(pbes2 + seq(seq(key_function + seq(tlv(0x04, "saltsalt") + tlv(0x02, "\x10") +
                                                                       tlv(0x02, "\x08") + tlv(0x02, "\x01"))) +
                                                seq(scheme + tlv(0x04, std::string(16, 'i')))));
        const std::string enc_content = seq(tlv(0x02, std::string(1, '\0')) +
                                            seq(data_oid + alg + tlv(0x80, std::string(32, 'c'))));
        const std::string auth_safe = seq(seq(enc_oid + tlv(0xA0, enc_content)));
        return seq(tlv(0x02, "\x03") + seq(data_oid + tlv(0xA0, tlv(0x04, auth_safe))));
    };
    const Read r = read_p12(pfx_with(scrypt, aes256));
    CHECK(r.file.objects.empty());
    CHECK(has_gap(r.file, "partial", "format_unsupported"));
    CHECK(r.derivations == 0);
    // the control: the same bytes with PBKDF2 named are a supported scheme, so the reader gets as far as a derivation
    const std::string pbkdf2 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0C", 9));
    const Read supported = read_p12(pfx_with(pbkdf2, aes256));
    CHECK_FALSE(has_gap(supported.file, "partial", "format_unsupported"));
    CHECK(supported.derivations >= 1);
    // a legacy cipher decides the answer whatever key function it is paired with, and nothing is derived
    for (const std::string& key_function : {scrypt, pbkdf2}) {
        const Read legacy = read_p12(pfx_with(key_function, rc2_cbc));
        CHECK(has_gap(legacy.file, "partial", "legacy_cipher_unavailable"));
        CHECK_FALSE(has_gap(legacy.file, "partial", "format_unsupported"));
        CHECK(legacy.derivations == 0);
    }
    // the same rule on a PBMAC1 MAC: its key function is judged before the check, so scrypt is never run
    const std::string pbmac1 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0E", 9));
    const std::string hmac_sha256 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x02\x09", 8));
    const std::string other_oid = oid(std::string("\x2A\x03\x04\x05", 4));
    const auto pfx_pbmac1 = [&](const std::string& key_function, const std::string& scheme_oid = {},
                                const std::string& salt = {}) {
        const std::string mac_alg = seq(pbmac1 + seq(seq(key_function + seq((salt.empty() ? tlv(0x04, "saltsalt") : salt) +
                                                                           tlv(0x02, "\x10") + tlv(0x02, "\x20"))) +
                                                    seq((scheme_oid.empty() ? hmac_sha256 : scheme_oid) +
                                                        tlv(0x05, std::string()))));
        const std::string mac_data = seq(seq(mac_alg + tlv(0x04, std::string(32, 'm'))) + tlv(0x04, "saltsalt") +
                                         tlv(0x02, "\x01"));
        return seq(tlv(0x02, "\x03") + seq(data_oid + tlv(0xA0, tlv(0x04, seq(std::string())))) + mac_data);
    };
    const Read mac_scrypt = read_p12(pfx_pbmac1(scrypt));
    CHECK(has_gap(mac_scrypt.file, "partial", "format_unsupported"));
    CHECK(mac_scrypt.derivations == 0);
    const Read mac_pbkdf2 = read_p12(pfx_pbmac1(pbkdf2)); // the control: PBKDF2 named, the three candidates are tried
    CHECK_FALSE(has_gap(mac_pbkdf2.file, "partial", "format_unsupported"));
    CHECK(mac_pbkdf2.derivations == 3);
    // a message scheme outside the five (HMAC with SHA-1, SHA-224, SHA-256, SHA-384, SHA-512), or a salt that is not
    // an OCTET STRING, is read and refused first
    const std::string hmac_md5 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x02\x06", 8));
    const std::string hmac_sha512_224 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x02\x0C", 8));
    const std::string hmac_sha512_256 = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x02\x0D", 8));
    for (const Read& refused : {read_p12(pfx_pbmac1(pbkdf2, hmac_md5)), read_p12(pfx_pbmac1(pbkdf2, other_oid)),
                                read_p12(pfx_pbmac1(pbkdf2, hmac_sha512_224)),
                                read_p12(pfx_pbmac1(pbkdf2, hmac_sha512_256)),
                                read_p12(pfx_pbmac1(pbkdf2, {}, tlv(0x0C, "saltsalt"))),
                                read_p12(pfx_pbmac1(pbkdf2, {}, seq(hmac_sha256)))}) {
        CHECK(has_gap(refused.file, "partial", "format_unsupported"));
        CHECK(refused.derivations == 0);
    }
}

TEST_CASE("pkcs12 budget: three MAC candidates at the per-call limit spend the file's total, so the first safe is refused",
          "[certificates_keystore][kdf_budget]") {
    // the MAC at 1,000,000 iterations: none, empty and the default are each one derivation of that size, which is the
    // whole 3,000,000 of the file; the safe that follows then has nothing left to be derived with
    const Read r = read_p12(build_p12("changeit", static_cast<int>(sc::kKdfMaxIterations),
                                      {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 2048}}));
    CHECK(r.derivations == 3);
    CHECK(has_gap(r.file, "partial", "resource_exhausted"));
    CHECK(r.file.objects.empty());
    CHECK(r.refused == sc::BudgetStop::kdf_total);
    // with an operator password the same file takes four candidates: three spend the file's total and the fourth is
    // refused (the default, last in the order, is never tried), and the safe is never derived
    const Read with_operator = read_p12(build_p12("changeit", static_cast<int>(sc::kKdfMaxIterations),
                                                  {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 2048}}),
                                        {}, op::kWrongPassword);
    CHECK(with_operator.derivations == 3);
    CHECK(has_gap(with_operator.file, "partial", "resource_exhausted"));
    CHECK(with_operator.file.objects.empty());
    CHECK(with_operator.refused == sc::BudgetStop::kdf_total);
    // the control: a MAC at half that count leaves room (at most two derivations of 500,000), and the safe is decrypted
    const Read fits = read_p12(build_p12("", static_cast<int>(sc::kKdfMaxIterations / 2),
                                         {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 2048}}));
    CHECK(fits.file.objects.size() == 1);
    CHECK(fits.file.gaps.empty());
}

namespace {

/// DER of one TLV with any length (the files below are hand-built, so every layer is spelled out).
std::string der_tlv(unsigned char tag, const std::string& content) {
    std::string out(1, static_cast<char>(tag));
    if (content.size() < 128) {
        out += static_cast<char>(content.size());
    } else if (content.size() < 256) {
        out += static_cast<char>(0x81);
        out += static_cast<char>(content.size());
    } else {
        out += static_cast<char>(0x82);
        out += static_cast<char>(content.size() >> 8);
        out += static_cast<char>(content.size() & 0xff);
    }
    return out + content;
}

} // namespace

TEST_CASE("pkcs12 key bags: a plain key bag is counted and never decoded, whatever its value holds",
          "[certificates_keystore][pkcs12][key_answer]") {
    // a PFX with one plain safe: a certificate bag and a keyBag whose value is not a PKCS#8 at all, both carrying the
    // same localKeyID. Decoding the key would fail and show; matching by the id answers `present` and nothing fails.
    const auto oid = [](const std::string& content) { return der_tlv(0x06, content); };
    const auto seq = [](const std::string& content) { return der_tlv(0x30, content); };
    const std::string data_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 9));
    const std::string cert_bag_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x0A\x01\x03", 11));
    const std::string key_bag_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x0A\x01\x01", 11));
    const std::string x509_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x09\x16\x01", 10));
    const std::string local_key_id = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x09\x15", 9));
    const std::string attrs = der_tlv(0x31, seq(local_key_id + der_tlv(0x31, der_tlv(0x04, "\x01\x02"))));
    const std::string cert_bag = seq(cert_bag_oid + der_tlv(0xA0, seq(x509_oid + der_tlv(0xA0, der_tlv(0x04, kLeaf)))) + attrs);
    const std::string junk = der_tlv(0xA0, "not a pkcs8 private key info"); // never parsed by anyone
    const std::string key_bag = seq(key_bag_oid + junk + attrs);
    const std::string contents = seq(cert_bag + key_bag);
    const std::string auth_safe = seq(seq(data_oid + der_tlv(0xA0, der_tlv(0x04, contents))));
    const std::string pfx = seq(der_tlv(0x02, "\x03") + seq(data_oid + der_tlv(0xA0, der_tlv(0x04, auth_safe))));
    const Read r = read_p12(pfx);
    REQUIRE(r.file.objects.size() == 1);
    CHECK(r.file.objects[0].key_association == "present"); // counted by its localKeyID, never decoded
    CHECK(r.file.gaps.empty());
    CHECK(r.derivations == 0); // no MAC, a plain safe: nothing was derived
    // the control: with the key bag's id changed no key bag matches this certificate, and every safe was read: `none`
    std::string other = pfx;
    const std::size_t at = other.find(std::string("\x01\x02"), other.find(junk) + junk.size());
    REQUIRE(at != std::string::npos);
    other[at] = '\x09'; // the key bag's localKeyID no longer names the certificate
    const Read unmatched = read_p12(other);
    REQUIRE(unmatched.file.objects.size() == 1);
    CHECK(unmatched.file.objects[0].key_association == "none"); // every safe was read and no key bag matches this certificate
}

TEST_CASE("pkcs12 resume: a resume inside a file parses it again with a fresh budget and drops the blocks already delivered",
          "[certificates_keystore][kdf_budget]") {
    // two encrypted safes, so a parse derives: the MAC (the default password is the third candidate) and each safe
    const std::string bytes = build_p12("changeit", 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC},
                                                            {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    // one file, one directory: just enough of a leg for the file source
    cd::FileLeg leg;
    leg.fs.list = [](const std::string&, std::size_t) {
        cd::fsw::ListResult r;
        cd::fsw::DirEntry e;
        e.name = "store.p12";
        e.type = cd::fsw::DirEntry::Type::file;
        r.entries.push_back(e);
        return r;
    };
    leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
    leg.read_chunk = [&](const std::string&, std::uint64_t offset, std::size_t max_bytes) {
        cd::rd::Chunk c;
        c.status = cd::rd::ReadStatus::ok;
        const std::size_t at = static_cast<std::size_t>(std::min<std::uint64_t>(offset, bytes.size()));
        const std::size_t n = std::min(max_bytes, bytes.size() - at);
        c.bytes = yuzu::shared::SecretBytes(std::string_view(bytes.substr(at, n)));
        c.eof = n < max_bytes;
        c.stamp.size = bytes.size();
        c.stamp.mtime_s = 1;
        return c;
    };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    std::size_t parses = 0, derivations = 0;
    cd::FileRoot root;
    root.id = "scan:/r";
    root.kind = "file";
    root.root = "/r";
    root.store_id = "/r";
    root.admit = yuzu::certificates_scan::candidate;
    root.parse = [&](const std::string& name, std::string_view file_bytes, yuzu::shared::cert::Budget& budget) {
        yuzu::shared::SecretBytes scratch;
        auto parsed = yuzu::certificates_scan::parse_scan_file(name, file_bytes, budget, scratch, nullptr);
        ++parses;
        derivations += budget.derivations();
        return parsed;
    };
    const cd::ReadFn read = cd::file_reader(root, leg);
    const cd::Chunk first = read("", 256, 1u << 24);
    REQUIRE(first.ok);
    REQUIRE(first.items.size() == 2);
    const std::size_t one_parse = derivations;
    CHECK(parses == 1);
    CHECK(one_parse == 3 + 2); // the MAC under three candidates, then one decrypt per safe
    // resume inside the file: from the position that precedes its second block
    const cd::Chunk resumed = read(first.items[1].position_before, 256, 1u << 24);
    REQUIRE(resumed.ok);
    CHECK(parses == 2); // the file was read and parsed again
    CHECK(derivations == 2 * one_parse); // with a budget of its own: the same work again, not a refusal
    REQUIRE(resumed.items.size() == 1);   // the block already delivered was dropped
    CHECK(resumed.items[0].id == first.items[1].id);
    CHECK(resumed.gaps.empty());
}

// ---- hardening ----

TEST_CASE("pkcs12 hardening: truncated and corrupted input ends as a gap or a miss, never a crash", "[certificates_keystore][pkcs12]") {
    const std::string whole = fx::kP12ModernKey;
    const yuzu::test::WipeProbe probe;
    int parsed = 0;
    // sampled, not every prefix: a cut that still decodes runs the real key derivations, so each cut costs a MAC check
    for (std::size_t cut = 0; cut < whole.size(); cut += whole.size() / 24) {
        auto budget = sc::production_budget({});
        yuzu::shared::SecretBytes scratch;
        if (ks::parse_pkcs12(std::string_view(whole).substr(0, cut), budget, scratch, nullptr))
            ++parsed;
    }
    CHECK(parsed < 24); // a cut file is, for the most part, not a PKCS#12 at all
    for (std::size_t at = 0; at < whole.size(); at += 37) {
        std::string flipped = whole;
        flipped[at] = static_cast<char>(flipped[at] ^ 0x5a);
        auto budget = sc::production_budget({});
        yuzu::shared::SecretBytes scratch;
        (void)ks::parse_pkcs12(flipped, budget, scratch, nullptr);
    }
    // every scratch block the loops held left all zero (a cut or flipped file mostly ends before a safe is decrypted)
    CHECK(yuzu::test::WipeProbe::every_record_zero());
    // the control: the whole file reads
    auto budget = sc::production_budget({});
    yuzu::shared::SecretBytes scratch;
    const auto ok = ks::parse_pkcs12(whole, budget, scratch, nullptr);
    REQUIRE(ok.has_value());
    CHECK(ok->objects.size() == 1);
    CHECK_FALSE(ks::parse_pkcs12("not a pkcs12", budget, scratch, nullptr).has_value());
}

TEST_CASE("pkcs12 key answer: a key bag with no localKeyID, a safe of another type or the cap leave it unknown, never none",
          "[certificates_keystore][pkcs12][key_answer]") {
    // the controls: no key bag anywhere and every safe read is `none`; a key bag matched by its localKeyID is `present`
    const Read none = read_p12(build_p12("changeit", 2048, {{kLeaf, -1}}));
    REQUIRE(none.file.objects.size() == 1);
    CHECK(none.file.objects[0].key_association == "none");
    CHECK(read_p12(fx::kP12ModernKey).file.objects.at(0).key_association == "present");
    // a key bag with no localKeyID: no certificate can be matched to it, so `none` is not proven
    SafeSpec with_key{kLeaf, -1};
    with_key.key_bag = true;
    const Read unmatched = read_p12(build_p12("changeit", 2048, {with_key}));
    REQUIRE(unmatched.file.objects.size() == 1);
    CHECK(unmatched.file.objects[0].key_association == "unknown");
    CHECK(unmatched.file.gaps.empty()); // the certificate is read; only the key answer is withheld
    // an envelopedData safe beside the certificate safe is not read: the walk is not whole
    const Read enveloped = read_p12(build_p12("changeit", 2048, {{kLeaf, -1}}, nullptr, 0, /*enveloped_safe=*/true));
    REQUIRE(enveloped.file.objects.size() == 1);
    CHECK(enveloped.file.objects[0].key_association == "unknown");
    CHECK(has_gap(enveloped.file, "partial", "format_unsupported"));
}

TEST_CASE("pkcs12 cap: the certificate cap holds across safes as the file's budget, and exactly the cap is complete",
          "[certificates_keystore][pkcs12][cap][budget]") {
    const int cap = static_cast<int>(sc::kMaxCertsPerSource);
    // the control: exactly the cap in one safe is complete and every key answer is `none`
    SafeSpec exact{kLeaf, -1};
    exact.bags = cap;
    const Read at_cap = read_p12(build_p12("changeit", 2048, {exact}));
    CHECK(at_cap.file.objects.size() == sc::kMaxCertsPerSource);
    CHECK(at_cap.file.gaps.empty());
    CHECK(at_cap.refused == sc::BudgetStop::none);
    CHECK(at_cap.file.objects.at(0).key_association == "none");
    // one more is left out, the file says so with the budget's reason, and no key answer claims `none` for what was never read
    SafeSpec over{kLeaf, -1};
    over.bags = cap + 1;
    SafeSpec key_after{kCa, -1};
    key_after.key_bag = true; // a key safe the capped walk never reaches
    const Read capped = read_p12(build_p12("changeit", 2048, {over, key_after}));
    CHECK(capped.file.objects.size() == sc::kMaxCertsPerSource);
    CHECK(has_gap(capped.file, "partial", "resource_exhausted"));
    CHECK_FALSE(has_gap(capped.file, "partial", "walk_budget"));
    CHECK(capped.refused == sc::BudgetStop::objects);
    CHECK(capped.file.objects.at(0).key_association == "unknown");
    // the cap is for the whole file, not each safe: 4095 and 2 certificates in two encrypted safes emit 4096, not 4097
    SafeSpec big{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC};
    big.bags = cap - 1;
    SafeSpec small{kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC};
    small.bags = 2;
    const Read two_safes = read_p12(build_p12("changeit", 2048, {big, small}));
    CHECK(two_safes.file.objects.size() == sc::kMaxCertsPerSource);
    CHECK(has_gap(two_safes.file, "partial", "resource_exhausted"));
    CHECK_FALSE(has_gap(two_safes.file, "partial", "walk_budget"));
    // the control: 4095 and 1 fit exactly and are complete
    small.bags = 1;
    const Read fits = read_p12(build_p12("changeit", 2048, {big, small}));
    CHECK(fits.file.objects.size() == sc::kMaxCertsPerSource);
    CHECK(fits.file.gaps.empty());
}

TEST_CASE("pkcs12 budget: a plaintext safe with no MAC is read under the file's budget, and a stopped or an exhausted one ends it with its reason",
          "[certificates_keystore][pkcs12][budget]") {
    SafeSpec plain{kLeaf, -1};
    plain.bags = 3;
    const std::string file = build_p12(nullptr, 2048, {plain});
    yuzu::shared::SecretBytes scratch;
    // the control: three certificates, three bags, nothing refused
    auto open = sc::production_budget({});
    const auto whole = ks::parse_pkcs12(file, open, scratch, nullptr);
    REQUIRE(whole.has_value());
    CHECK(whole->objects.size() == 3);
    CHECK(whole->gaps.empty());
    // the action's stop already raised: no bag is read, no object stands, and the reason is the deadline
    auto stopped = sc::production_budget([] { return true; });
    const auto cut = ks::parse_pkcs12(file, stopped, scratch, nullptr);
    REQUIRE(cut.has_value());
    CHECK(cut->objects.empty());
    CHECK(has_gap(*cut, "partial", "deadline_exceeded"));
    CHECK(stopped.stopped() == sc::BudgetStop::stop);
    // a budget with room for two certificates: two are delivered, the third is refused and the reason is resource_exhausted
    auto two = sc::budget_with_cap(2);
    const auto part = ks::parse_pkcs12(file, two, scratch, nullptr);
    REQUIRE(part.has_value());
    CHECK(part->objects.size() == 2);
    CHECK(has_gap(*part, "partial", "resource_exhausted"));
    CHECK(two.stopped() == sc::BudgetStop::objects);
    // and one with no nested read left reads nothing at all
    sc::BudgetLimits none;
    none.steps = 0;
    sc::Budget no_steps(none, {}, std::nullopt, {});
    const auto empty = ks::parse_pkcs12(file, no_steps, scratch, nullptr);
    REQUIRE(empty.has_value());
    CHECK(empty->objects.empty());
    CHECK(has_gap(*empty, "partial", "resource_exhausted"));
}

TEST_CASE("pkcs12 certificates of another type: an sdsi certificate bag is a gap, never a clean empty answer",
          "[certificates_keystore][pkcs12]") {
    // the safe is hand-built DER: one certBag whose certificate is of the sdsi type, not X.509
    const auto tlv = [](unsigned char tag, const std::string& content) {
        std::string out(1, static_cast<char>(tag));
        out += static_cast<char>(content.size()); // every content here is under 128 bytes
        return out + content;
    };
    const auto oid = [&](const std::string& content) { return tlv(0x06, content); };
    const auto seq = [&](const std::string& content) { return tlv(0x30, content); };
    const std::string cert_bag_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x0A\x01\x03", 11));
    const std::string sdsi_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x09\x16\x02", 10)); // sdsiCertificate
    const std::string data_oid = oid(std::string("\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 9));
    const std::string bag = seq(cert_bag_oid + tlv(0xA0, seq(sdsi_oid + tlv(0xA0, tlv(0x16, "not-x509")))));
    const std::string contents = seq(bag);
    const std::string auth_safe = seq(seq(data_oid + tlv(0xA0, tlv(0x04, contents))));
    const std::string pfx = seq(tlv(0x02, "\x03") + seq(data_oid + tlv(0xA0, tlv(0x04, auth_safe))));
    const Read r = read_p12(pfx);
    CHECK(r.file.objects.empty());
    CHECK(has_gap(r.file, "partial", "format_unsupported"));
}

TEST_CASE("pkcs12 wipe: the scratch block is wiped after a normal exit, a refusal and a throw", "[certificates_keystore][wipe]") {
    const std::string whole = fx::kP12ModernKey;
    {
        const yuzu::test::WipeProbe probe;
        const void* block = nullptr;
        std::size_t cap = 0;
        {
            auto budget = sc::production_budget({});
            yuzu::shared::SecretBytes scratch;
            REQUIRE(ks::parse_pkcs12(whole, budget, scratch, nullptr).has_value());
            REQUIRE(scratch.size() > 100); // the control: it held the decrypted safe
            block = scratch.data();
            cap = scratch.capacity();
        }
        CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
    }
    {
        // an early exit inside parse_pkcs12: the stop answers true at its third ask, after the first safe was held
        const yuzu::test::WipeProbe probe;
        const void* block = nullptr;
        std::size_t cap = 0;
        {
            auto budget = sc::production_budget([asked = 0]() mutable { return ++asked >= 3; });
            yuzu::shared::SecretBytes scratch;
            (void)ks::parse_pkcs12(whole, budget, scratch, nullptr);
            block = scratch.data();
            cap = scratch.capacity();
        }
        if (block != nullptr)
            CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    {
        // a throw out of the parse: the buffer, owned by the caller's scope, is wiped when the stack unwinds
        const yuzu::test::WipeProbe probe;
        const void* block = nullptr;
        std::size_t cap = 0;
        try {
            auto budget = sc::production_budget([asked = 0]() mutable -> bool {
                if (++asked == 3)
                    throw std::runtime_error("stop");
                return false;
            });
            yuzu::shared::SecretBytes scratch;
            struct Notes {
                const yuzu::shared::SecretBytes& s;
                const void*& block;
                std::size_t& cap;
                ~Notes() {
                    block = s.data();
                    cap = s.capacity();
                }
            } notes{scratch, block, cap};
            (void)ks::parse_pkcs12(whole, budget, scratch, nullptr);
        } catch (const std::runtime_error&) {
        }
        if (block != nullptr)
            CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
    }
}

TEST_CASE("pkcs12 occurrences: one certificate in two bags is two places, told apart by position and not by name",
          "[certificates_keystore][pkcs12]") {
    SafeSpec first{kLeaf, -1};
    first.friendly = "first";
    SafeSpec second{kLeaf, -1};
    second.friendly = "second";
    const Read r = read_p12(build_p12("changeit", 2048, {first, second}));
    REQUIRE(r.file.objects.size() == 2);
    const cd::FileObject& a = r.file.objects[0];
    const cd::FileObject& b = r.file.objects[1];
    CHECK(a.der == b.der); // the same certificate twice
    CHECK(prop_of(a, "p12.friendly_name")->value == "first");
    CHECK(prop_of(b, "p12.friendly_name")->value == "second");
    CHECK_FALSE(a.offset.has_value()); // a decrypted safe has no offset in the file: the row shows `-`
    CHECK_FALSE(b.offset.has_value());
    REQUIRE(a.index.has_value());
    REQUIRE(b.index.has_value());
    CHECK(*a.index != *b.index);
    CHECK(cd::occurrence_discriminator(a) != cd::occurrence_discriminator(b)); // so their occ_ids differ and so do their props
    // the control: a plain file object keeps the discriminator `discover` has always made, its offset alone
    cd::FileObject plain;
    plain.offset = 11;
    CHECK(cd::occurrence_discriminator(plain) == "11");
}

TEST_CASE("pkcs12 wipe: cleanse_safes zeroes the octets of every plaintext safe it is given",
          "[certificates_keystore][wipe]") {
    // a decoded file with one plaintext safe and one encrypted safe, as parse_pkcs12 holds it
    const std::string bytes = build_p12("changeit", 2048, {{kLeaf, -1}, {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const unsigned char* in = reinterpret_cast<const unsigned char*>(bytes.data());
    const std::unique_ptr<PKCS12, ks::detail::Pkcs12Deleter> p12(d2i_PKCS12(nullptr, &in, static_cast<long>(bytes.size())));
    REQUIRE(p12 != nullptr);
    STACK_OF(PKCS7)* raw = PKCS12_unpack_authsafes(p12.get());
    REQUIRE(raw != nullptr);
    const std::unique_ptr<STACK_OF(PKCS7), ks::detail::SafesDeleter> safes(raw);
    std::vector<ASN1_OCTET_STRING*> plaintext;
    for (int i = 0; i < sk_PKCS7_num(raw); ++i)
        if (const PKCS7* safe = sk_PKCS7_value(raw, i); OBJ_obj2nid(safe->type) == NID_pkcs7_data)
            plaintext.push_back(safe->d.data);
    REQUIRE(plaintext.size() == 1);
    const auto all_zero_octets = [](const ASN1_OCTET_STRING* o) {
        return std::all_of(o->data, o->data + o->length, [](unsigned char c) { return c == 0; });
    };
    REQUIRE(plaintext[0]->length > 100);
    CHECK_FALSE(all_zero_octets(plaintext[0])); // the control: the safe's plaintext is there
    ks::detail::cleanse_safes(raw); // the helper SafesDeleter calls before it frees; that the deleter calls it is read, not
                                    // tested: freed memory cannot be observed
    CHECK(plaintext[0]->length > 100);
    CHECK(all_zero_octets(plaintext[0]));
    // a refused file is still a gap with nothing delivered (it asserts the gap, not the cleanse on that exit)
    const Read refused = read_p12(build_p12("changeit", static_cast<int>(sc::kKdfMaxIterations) + 1, {{kLeaf, -1}}));
    CHECK(has_gap(refused.file, "partial", "kdf_over_bound"));
    CHECK(refused.file.objects.empty());
}

TEST_CASE("pkcs12 through the scan parser: the container format and a friendly name with | and a newline reach the object",
          "[certificates_keystore][pkcs12]") {
    std::string bytes = build_p12("changeit", 2048, {{kLeaf, -1}}, "a|b\nc");
    const auto got = yuzu::certificates_scan::parse_scan_file("x.p12", bytes);
    REQUIRE(got.objects.size() == 1);
    const sc::Prop* format = prop_of(got.objects[0], "container.format");
    REQUIRE(format != nullptr);
    CHECK(format->value == "pkcs12");
    const sc::Prop* name = prop_of(got.objects[0], "p12.friendly_name");
    REQUIRE(name != nullptr);
    CHECK(name->value == "a|b\nc"); // the row writer escapes it: the reader hands it on as it is
}

// ---- the operator password ----

TEST_CASE("pkcs12 operator password: a file sealed with it opens, says operator_password and never its text",
          "[certificates_keystore][passwords][operator]") {
    const std::string bytes = build_p12(op::kPassword, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const Read r = read_p12(bytes, {}, op::kPassword);
    REQUIRE(r.file.objects.size() == 1);
    CHECK(opened_with(r.file.objects[0]) == "operator_password");
    CHECK(r.file.gaps.empty());
    for (const sc::Prop& p : r.file.objects[0].props) {
        CHECK(p.key.find(op::kPassword) == std::string::npos);
        CHECK(p.value.find(op::kPassword) == std::string::npos);
    }
    // the control: without it the same bytes are locked
    const Read without = read_p12(bytes);
    CHECK(without.file.objects.empty());
    CHECK(has_gap(without.file, "partial", "keystore_locked"));
}

TEST_CASE("pkcs12 operator password: a non-ASCII UTF-8 password opens the file and says operator_password",
          "[certificates_keystore][passwords][operator]") {
    const char* utf8 = "p\xC3\xA4ssw\xC3\xB6rd-\xE5\xAF\x86\xE7\xA0\x81"; // "passwoerd" with two umlauts, then two CJK characters
    const std::string bytes = build_p12(utf8, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const Read r = read_p12(bytes, {}, utf8);
    REQUIRE(r.file.objects.size() == 1);
    CHECK(opened_with(r.file.objects[0]) == "operator_password");
    CHECK(r.file.gaps.empty());
    // the ASCII spelling of the same word is another password: the bytes are not cut at the first non-ASCII byte
    const Read ascii = read_p12(bytes, {}, "passwoerd-");
    CHECK(ascii.file.objects.empty());
    CHECK(has_gap(ascii.file, "partial", "keystore_locked"));
}

TEST_CASE("pkcs12 operator password: it is tried first, so the default as the operator password reads operator_password",
          "[certificates_keystore][passwords][operator]") {
    const std::string bytes = build_p12("changeit", 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const Read same = read_p12(bytes, {}, "changeit");
    REQUIRE(same.file.objects.size() == 1);
    CHECK(opened_with(same.file.objects[0]) == "operator_password");
    CHECK(same.derivations == 2); // the first candidate opened the MAC: one derivation, then the safe
    // a wrong one costs one more derivation and the file still opens with the default
    const Read wrong = read_p12(bytes, {}, op::kWrongPassword);
    REQUIRE(wrong.file.objects.size() == 1);
    CHECK(opened_with(wrong.file.objects[0]) == "default_password");
    CHECK(wrong.derivations == 5); // the operator, none, empty, default; then the safe
    CHECK(read_p12(bytes).derivations == 4); // the control: with no delivered password the default is the third MAC try
}

TEST_CASE("pkcs12 operator password: a wrong one on a locked file is keystore_locked, its plain safes are read, no operator token",
          "[certificates_keystore][passwords][operator]") {
    const std::vector<SafeSpec> safes = {{kLeaf, -1}, {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}};
    const Read locked = read_p12(build_p12(op::kPassword, 2048, safes), {}, op::kWrongPassword);
    REQUIRE(locked.file.objects.size() == 1);
    CHECK(std::string(locked.file.objects[0].der.begin(), locked.file.objects[0].der.end()) == kLeaf);
    CHECK(opened_with(locked.file.objects[0]) == "not_verified");
    CHECK(has_gap(locked.file, "partial", "keystore_locked"));
    CHECK(locked.derivations == 4); // four MAC derivations, no safe decrypt
    // the control: the right one opens both
    const Read open = read_p12(build_p12(op::kPassword, 2048, safes), {}, op::kPassword);
    CHECK(open.file.objects.size() == 2);
    CHECK(opened_with(open.file.objects[0]) == "operator_password");
    CHECK(open.derivations == 2); // one MAC derivation and one safe decrypt
}

TEST_CASE("pkcs12 operator password: a file with no MAC tries the four candidates once, on its first encrypted safe",
          "[certificates_keystore][passwords][kdf_budget][operator]") {
    const std::vector<SafeSpec> safes = {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC},
                                         {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}};
    const Read known = read_p12(build_p12(op::kPassword, -1, safes), {}, op::kPassword);
    CHECK(known.file.objects.size() == 2);
    CHECK(opened_with(known.file.objects[0]) == "operator_password");
    CHECK(known.derivations == 2); // the first try opened the first safe, and is used for the second
    const Read locked = read_p12(build_p12(op::kPassword, -1, safes), {}, op::kWrongPassword);
    CHECK(locked.file.objects.empty());
    CHECK(has_gap(locked.file, "partial", "keystore_locked"));
    CHECK(locked.derivations == 4); // four tries on the first safe, the second is not tried at all
    // the control: with no delivered password the first safe is tried with three candidates
    CHECK(read_p12(build_p12(op::kPassword, -1, safes)).derivations == 3);
}

TEST_CASE("pkcs12 operator password: with no pointer the three candidates are tried and none reads operator_password",
          "[certificates_keystore][passwords][operator]") {
    for (const char* sealed : {static_cast<const char*>(nullptr), "", "changeit"}) {
        const Read r = read_p12(build_p12(sealed, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}}), {}, nullptr);
        REQUIRE(r.file.objects.size() == 1);
        CHECK(opened_with(r.file.objects[0]) != "operator_password");
        CHECK(r.file.gaps.empty());
    }
}

TEST_CASE("pkcs12 operator password: every attempt is charged to the budget before it runs",
          "[certificates_keystore][kdf_budget][operator]") {
    // a stop that answers true at its first ask leaves a file sealed with the delivered password unopened
    const std::string bytes = build_p12(op::kPassword, 2048, {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const Read stopped = read_p12(bytes, [] { return true; }, op::kPassword);
    CHECK(stopped.file.objects.empty());
    CHECK(has_gap(stopped.file, "partial", "deadline_exceeded"));
    CHECK(stopped.derivations == 0);
    // an iteration count over the per-call limit: refused for the delivered password too, nothing derived
    const Read over = read_p12(build_p12(op::kPassword, static_cast<int>(sc::kKdfMaxIterations) + 1, {{kLeaf, -1}}), {},
                               op::kPassword);
    CHECK(has_gap(over.file, "partial", "kdf_over_bound"));
    CHECK(over.derivations == 0);
    CHECK(over.refused == sc::BudgetStop::kdf_call);
}

TEST_CASE("pkcs12 operator password: scratch is wiped after a normal exit and after a stop that throws while the delivered password is live",
          "[certificates_keystore][wipe][operator]") {
    const std::vector<SafeSpec> safes = {{kLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC},
                                         {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}};
    const std::string bytes = build_p12(op::kPassword, 2048, safes);
    {
        const yuzu::test::WipeProbe probe;
        const void* block = nullptr;
        std::size_t cap = 0;
        {
            const Read r = read_p12(bytes, {}, op::kPassword);
            REQUIRE(r.file.objects.size() == 2);
            CHECK(r.scratch.size() > 100); // the control: a decrypted safe was held in it
            block = r.scratch.data();
            cap = r.scratch.capacity();
        }
        CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
    }
    // the stop throws at its third ask: the MAC (delivered password) and the first safe were derived, the second ask is a stop
    const yuzu::test::WipeProbe probe;
    const void* block = nullptr;
    std::size_t cap = 0;
    {
        auto budget = sc::production_budget([asked = 0]() mutable -> bool {
            if (++asked == 3)
                throw std::runtime_error("stop");
            return false;
        });
        yuzu::shared::SecretBytes scratch;
        CHECK_NOTHROW(ks::parse_pkcs12(bytes, budget, scratch, op::kPassword)); // a stop that throws is contained in the budget
        CHECK(budget.stopped() == sc::BudgetStop::stop);
        CHECK(budget.derivations() == 2);
        CHECK(scratch.size() > 100); // the control: the first safe had been held in it
        block = scratch.data();
        cap = scratch.capacity();
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
}

TEST_CASE("pkcs12 operator password: a legacy-cipher safe whose MAC the delivered password verifies is never decrypted",
          "[certificates_keystore][legacy][operator]") {
    const Read r = read_p12(fx::kP12Rc2Key, {}, "changeit");
    CHECK(r.file.objects.empty());
    REQUIRE(r.file.gaps.size() == 1);
    CHECK(r.file.gaps[0].reason.view() == "legacy_cipher_unavailable");
    CHECK(r.derivations == 1); // the MAC verified by the first candidate, and the legacy safe was never derived
}

TEST_CASE("pkcs7 pem: the base64 text and the decoded body of a block are each wiped, a refused one included",
          "[certificates_keystore][pkcs7][wipe]") {
    const auto block = [](const std::string& body) { return "-----BEGIN PKCS7-----\n" + body + "\n-----END PKCS7-----\n"; };
    {
        // base64 of bytes that are no SignedData: the text and the decoded body are held, then refused
        const yuzu::test::WipeProbe probe;
        const auto parsed = ks::parse_pkcs7_pem(block(yuzu::shared::base64_encode(std::string(64, 'Q'))));
        CHECK(has_gap(parsed, "partial", "unreadable_file"));
        CHECK(yuzu::test::WipeProbe::count() == 2);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    {
        // a body that is not base64: the text, and the block the refused decode had reserved
        const yuzu::test::WipeProbe probe;
        const auto parsed = ks::parse_pkcs7_pem(block("@@@@"));
        CHECK(has_gap(parsed, "partial", "unreadable_file"));
        CHECK(yuzu::test::WipeProbe::count() == 2);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
}

TEST_CASE("pkcs12 wipe: a safe's certificate DER is one block that moves into its object and is wiped once, with the result",
          "[certificates_keystore][pkcs12][wipe]") {
    using yuzu::test::WipeProbe;
    // `bytes` is read in the scope; the block of its first object is wiped exactly once, when the result goes out of scope
    const auto object_block_is_wiped_once = [](const std::string& bytes, const char* password, bool decrypts) {
        const WipeProbe probe;
        const void* block = nullptr;
        std::size_t cap = 0;
        std::size_t records_before = 0;
        {
            const Read r = read_p12(bytes, {}, password);
            REQUIRE_FALSE(r.file.objects.empty());
            CHECK(r.scratch.empty() == !decrypts); // the control: a safe was or was not decrypted into the scratch buffer
            const yuzu::shared::SecretOctets& der = r.file.objects[0].der;
            REQUIRE_FALSE(der.empty());
            block = der.data();
            cap = der.capacity();
            CHECK(cap == der.size()); // built at its size once, then only moved: no copy was ever grown
            records_before = WipeProbe::records_of(block).size();
        }
        const auto records = WipeProbe::records_of(block);
        REQUIRE(records.size() == records_before + 1); // the object's end wiped it, and nothing wiped it earlier
        CHECK(records.back().capacity == cap);
        CHECK(records.back().all_zero);
        CHECK(WipeProbe::every_record_zero());
    };
    SECTION("a decrypted safe") { object_block_is_wiped_once(fx::kP12ModernKey, nullptr, true); }
    SECTION("a file no candidate password opens: its plain safe is read and no safe is decrypted") {
        object_block_is_wiped_once(build_p12("not-a-candidate", 2048, {{kLeaf, -1}, {kCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}}),
                                   nullptr, false);
    }
}

// ---- the certificates of a PKCS#7 are counted before OpenSSL is given the blob ----

namespace {

/// DER: tag, definite length, content.
std::string tlv(unsigned char tag, const std::string& content) {
    std::string out(1, static_cast<char>(tag));
    const std::size_t n = content.size();
    if (n < 0x80) {
        out += static_cast<char>(n);
    } else if (n < 0x100) {
        out += static_cast<char>(0x81);
        out += static_cast<char>(n);
    } else if (n < 0x10000) {
        out += static_cast<char>(0x82);
        out += static_cast<char>(n >> 8);
        out += static_cast<char>(n & 0xFF);
    } else {
        out += static_cast<char>(0x83);
        out += static_cast<char>(n >> 16);
        out += static_cast<char>((n >> 8) & 0xFF);
        out += static_cast<char>(n & 0xFF);
    }
    return out + content;
}

const std::string kSignedDataOidTlv = std::string("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x02", 11);
const std::string kDataOidTlv = std::string("\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01", 11);

/// A SignedData with no signer whose certificate set holds `certs`, in definite lengths (DER). `ber` gives the outer
/// ContentInfo an indefinite length and `ber_set` the certificate set one (forms the framing leaves to OpenSSL); `oid` is the
/// encoding of the contentType.
std::string signed_data(const std::vector<std::string>& certs, bool ber = false, bool ber_set = false,
                        const std::string& oid = kSignedDataOidTlv) {
    std::string set;
    for (const std::string& c : certs)
        set += c;
    const std::string certificates = ber_set ? std::string("\xA0\x80", 2) + set + std::string("\x00\x00", 2) : tlv(0xA0, set);
    const std::string body = tlv(0x02, std::string(1, '\x01')) + tlv(0x31, "") + tlv(0x30, kDataOidTlv) + certificates + tlv(0x31, "");
    const std::string sd = tlv(0x30, body);
    if (!ber)
        return tlv(0x30, oid + tlv(0xA0, sd));
    return std::string("\x30\x80", 2) + oid + tlv(0xA0, sd) + std::string("\x00\x00", 2);
}

/// The smallest SEQUENCE: a set entry the framing counts and no certificate decoder reads.
const std::string kMinimalEntry = tlv(0x30, tlv(0x02, std::string(1, '\x07')));

} // namespace

TEST_CASE("pkcs7: a set over the cap is listed by framing, the first 4,096 elements, and OpenSSL never sees the blob",
          "[certificates_keystore][pkcs7][framing]") {
    // OpenSSL refuses these entries (a SEQUENCE of one INTEGER is no Certificate): objects can only come from the framing
    const std::string blob = signed_data(std::vector<std::string>(sc::kMaxCertsPerSource + 1, kMinimalEntry));
    auto budget = sc::production_budget({});
    const auto parsed = ks::parse_pkcs7_der(blob, 0, budget);
    REQUIRE(parsed.has_value());
    CHECK(parsed->objects.size() == sc::kMaxCertsPerSource);
    CHECK(has_gap(*parsed, "partial", "resource_exhausted")); // the budget's own cut
    CHECK(budget.stopped() == sc::BudgetStop::objects);
    const std::string expected = sc::object_id({reinterpret_cast<const unsigned char*>(kMinimalEntry.data()), kMinimalEntry.size()});
    for (std::size_t i = 0; i < parsed->objects.size(); ++i) {
        CHECK(sha_of(parsed->objects[i]) == expected); // the exact bytes of each element
        CHECK(parsed->objects[i].index == i);
    }
}

TEST_CASE("pkcs7: a set at the cap reads as it does through OpenSSL and the first elements equal the ones framing gives",
          "[certificates_keystore][pkcs7][framing]") {
    const std::vector<std::string> certs(sc::kMaxCertsPerSource, kCa);
    const std::string expected = sc::object_id({reinterpret_cast<const unsigned char*>(kCa.data()), kCa.size()});
    auto budget = sc::production_budget({});
    const auto parsed = ks::parse_pkcs7_der(signed_data(certs), 0, budget);
    REQUIRE(parsed.has_value());
    CHECK(parsed->objects.size() == sc::kMaxCertsPerSource);
    CHECK(parsed->gaps.empty()); // exactly the cap is complete
    CHECK(budget.ok());
    for (const cd::FileObject& o : parsed->objects)
        CHECK(sha_of(o) == expected);

    // one more is over the cap: framing takes the first 4,096 with the same ids
    auto over_budget = sc::production_budget({});
    const auto over = ks::parse_pkcs7_der(signed_data(std::vector<std::string>(sc::kMaxCertsPerSource + 1, kCa)), 0, over_budget);
    REQUIRE(over.has_value());
    REQUIRE(over->objects.size() == sc::kMaxCertsPerSource);
    CHECK(has_gap(*over, "partial", "resource_exhausted"));
    for (std::size_t i = 0; i < over->objects.size(); ++i)
        CHECK(sha_of(over->objects[i]) == sha_of(parsed->objects[i]));
}

TEST_CASE("pkcs7: input the framing cannot read is handed to OpenSSL up to one MiB and cut beyond it, never a plain DER blob",
          "[certificates_keystore][pkcs7][framing]") {
    {   // BER lengths under the bound: OpenSSL reads it
        auto budget = sc::production_budget({});
        const auto parsed = ks::parse_pkcs7_der(signed_data({kCa, kLeaf}, true), 0, budget);
        REQUIRE(parsed.has_value());
        CHECK(parsed->objects.size() == 2);
        CHECK(parsed->gaps.empty());
        CHECK(budget.ok());
    }
    {   // the same form over the bound: OpenSSL is not given it, and the budget says why
        std::vector<std::string> many(1000, kLeaf); // under the cap by count: the size alone is what is cut
        const std::string blob = signed_data(many, true);
        REQUIRE(blob.size() > ks::kPkcs7UnframedBytes);
        auto budget = sc::production_budget({});
        const auto parsed = ks::parse_pkcs7_der(blob, 0, budget);
        REQUIRE(parsed.has_value());
        CHECK(parsed->objects.empty());
        CHECK(has_gap(*parsed, "partial", "resource_exhausted"));
        CHECK_FALSE(budget.ok());
    }
    {   // a large DER blob that is no SignedData is not a PKCS#7 at all: it is never cut for its size
        const std::string other = tlv(0x30, std::string(2u << 20, '\x00'));
        auto budget = sc::production_budget({});
        CHECK_FALSE(ks::parse_pkcs7_der(other, 0, budget).has_value());
        CHECK(budget.ok());
    }
    {   // a ContentInfo whose contentType was read and is another one is shown to be no SignedData: never cut for its size
        const std::string other = tlv(0x30, kDataOidTlv + tlv(0xA0, std::string(2u << 20, '\x00')));
        auto budget = sc::production_budget({});
        CHECK_FALSE(ks::parse_pkcs7_der(other, 0, budget).has_value());
        CHECK(budget.ok());
    }
}

TEST_CASE("pkcs7: a certificate set the framing cannot read to its end is bounded as input it cannot read",
          "[certificates_keystore][pkcs7][framing]") {
    const auto cut_before_openssl = [](const std::string& blob) {
        REQUIRE(blob.size() > ks::kPkcs7UnframedBytes);
        auto budget = sc::production_budget({});
        const auto parsed = ks::parse_pkcs7_der(blob, 0, budget);
        REQUIRE(parsed.has_value());
        CHECK(parsed->objects.empty());
        CHECK(has_gap(*parsed, "partial", "resource_exhausted"));
        CHECK_FALSE(budget.ok());
    };
    const std::vector<std::string> many(1000, kLeaf); // under the cap by count: the size alone is what is cut
    SECTION("a set of indefinite length") { cut_before_openssl(signed_data(many, false, true)); }
    SECTION("an outer length it refuses") {
        // five length octets are more than the reader takes: nothing of the blob is read, so the bound is the size
        cut_before_openssl(std::string("\x30\x85\x00\x00\x10\x00\x00", 7) + std::string(2u << 20, '\x00'));
    }
}

TEST_CASE("pkcs7: a signedData identifier of a non-minimal length is framed and its certificates are counted",
          "[certificates_keystore][pkcs7][framing]") {
    // OpenSSL refuses these entries (a SEQUENCE of one INTEGER is no Certificate): objects can only come from the framing
    const std::string oid = std::string("\x06\x81\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x02", 12);
    const std::string blob = signed_data(std::vector<std::string>(sc::kMaxCertsPerSource + 1, kMinimalEntry), false, false, oid);
    auto budget = sc::production_budget({});
    const auto parsed = ks::parse_pkcs7_der(blob, 0, budget);
    REQUIRE(parsed.has_value());
    CHECK(parsed->objects.size() == sc::kMaxCertsPerSource);
    CHECK(has_gap(*parsed, "partial", "resource_exhausted"));
}

TEST_CASE("pkcs7: a certificate is listed by the bytes the SignedData holds, not by a re-encoding",
          "[certificates_keystore][pkcs7][framing]") {
    const auto reencoded = [](const std::string& der) {
        const auto* p = reinterpret_cast<const unsigned char*>(der.data());
        const std::unique_ptr<X509, decltype(&X509_free)> x(d2i_X509(nullptr, &p, static_cast<long>(der.size())), &X509_free);
        REQUIRE(x);
        std::string out(static_cast<std::size_t>(i2d_X509(x.get(), nullptr)), '\0');
        auto* at = reinterpret_cast<unsigned char*>(out.data());
        REQUIRE(i2d_X509(x.get(), &at) == static_cast<int>(out.size()));
        return out;
    };
    const auto bytes_of = [](const cd::FileObject& o) { return std::string(o.der.begin(), o.der.end()); };
    // the CA with its outer length in three octets instead of two: the same certificate, not its canonical bytes
    REQUIRE(kCa.compare(0, 2, "\x30\x82") == 0);
    const std::string loose = std::string("\x30\x83\x00", 3) + kCa.substr(2);
    REQUIRE(reencoded(loose) == kCa); // OpenSSL reads it, and would write the canonical form
    auto budget = sc::production_budget({});
    const auto parsed = ks::parse_pkcs7_der(signed_data({loose, kLeaf}), 0, budget);
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->objects.size() == 2);
    CHECK(bytes_of(parsed->objects[0]) == loose);
    CHECK(sha_of(parsed->objects[0]) == sc::object_id({reinterpret_cast<const unsigned char*>(loose.data()), loose.size()}));
    // the differential on canonical fixtures: the framed bytes are what libcrypto itself writes for them
    CHECK(bytes_of(parsed->objects[1]) == kLeaf);
    CHECK(reencoded(kLeaf) == kLeaf);
    CHECK(reencoded(kCa) == kCa);
}
