/**
 * test_device_identity_linux.cpp -- the pure Linux `domain` decision
 * (device_identity_linux.hpp): the InfoPipe object-path decoder, the `realm list` and sssd.conf
 * parsers, and the ladder over them. Runs on every host.
 */

#include "device_identity_linux.hpp"

#include <catch2/catch_test_macros.hpp>

#include <optional>
#include <string>
#include <vector>

using namespace yuzu::device_identity::linux_dir;
using Rows = std::vector<std::string>;
using Paths = std::vector<InfoPipeDomain>;

namespace {

const std::string kPrefix{kInfoPipeDomainsPrefix};

/// An InfoPipe domain of the AD provider, and one of another provider.
InfoPipeDomain ad(const std::string& path) {
    return {path, std::string{kAdProvider}};
}
InfoPipeDomain ldap(const std::string& path) {
    return {path, "ldap"};
}
const Rows kNotJoined{"domain|N/A", "joined|false"};

using Infopipe = std::optional<Paths>;
using Text = std::optional<std::string>;

/// `realm list` output for one realm of the given kind.
std::string realm_entry(const std::string& domain, const std::string& software) {
    return domain + "\n  type: kerberos\n  realm-name: " + domain + "\n  domain-name: " + domain +
           "\n  configured: kerberos-member\n  server-software: " + software +
           "\n  client-software: sssd\n";
}
const std::string kAdRealm = realm_entry("x.test", "active-directory");

/// linux_domain_rows over fixed answers; `reads` counts the sources it actually read.
DomainRows rows_of(const Infopipe& infopipe, const Text& realm, const Text& conf, int* reads = nullptr) {
    int local = 0;
    int& n = reads ? *reads : local;
    return linux_domain_rows(
        [&] {
            ++n;
            return infopipe;
        },
        [&] {
            ++n;
            return realm;
        },
        [&] {
            ++n;
            return conf;
        });
}

} // namespace

TEST_CASE("sssd_domain_from_object_path decodes an escaped label",
          "[device_identity][linux][parser]") {
    CHECK(sssd_domain_from_object_path(kPrefix + "example_2ecom") == "example.com");
    CHECK(sssd_domain_from_object_path(kPrefix + "example_2Ecom") == "example.com");
    CHECK(sssd_domain_from_object_path(kPrefix + "plain") == "plain");
    CHECK(sssd_domain_from_object_path(kPrefix + "a_5fb") == "a_b");
}

TEST_CASE("sssd_domain_from_object_path refuses what is not a domain label",
          "[device_identity][linux][parser]") {
    CHECK_FALSE(sssd_domain_from_object_path("/org/freedesktop/sssd/infopipe/Users/example"));
    CHECK_FALSE(sssd_domain_from_object_path("example_2ecom"));
    CHECK_FALSE(sssd_domain_from_object_path(kPrefix + "example_2gcom")); // bad hex
    CHECK_FALSE(sssd_domain_from_object_path(kPrefix + "example_2"));     // truncated escape
    CHECK_FALSE(sssd_domain_from_object_path(kPrefix + "example_"));
    CHECK_FALSE(sssd_domain_from_object_path(kPrefix + "a_00b"));         // a NUL
    CHECK_FALSE(sssd_domain_from_object_path(kPrefix + "example.com"));   // not escaped
    CHECK_FALSE(sssd_domain_from_object_path(kPrefix + ""));              // empty label
    CHECK_FALSE(sssd_domain_from_object_path(kPrefix + std::string(254, 'a'))); // past a DNS name
    CHECK(sssd_domain_from_object_path(kPrefix + std::string(253, 'a')));
}

TEST_CASE("parse_realm_list_domain reads the domain-name of an AD realm",
          "[device_identity][linux][parser]") {
    CHECK(parse_realm_list_domain(realm_entry("example.com", "active-directory")) == "example.com");
    CHECK(parse_realm_list_domain("a.test\r\n\tdomain-name: a.test\r\n\tserver-software: "
                                  "active-directory\r\n") == "a.test");
    // the key at the end of the text, tab and blank padding
    CHECK(parse_realm_list_domain("a.test\n  server-software:\tactive-directory \n  domain-name:\ta.test \t") ==
          "a.test");
    // domain-name before or after server-software
    CHECK(parse_realm_list_domain("a.test\n  domain-name: a.test\n  server-software: active-directory") ==
          "a.test");
    CHECK(parse_realm_list_domain("a.test\n  server-software: active-directory\n  domain-name: a.test") ==
          "a.test");
}

TEST_CASE("parse_realm_list_domain refuses what is not an AD realm", "[device_identity][linux][parser]") {
    CHECK(parse_realm_list_domain(realm_entry("ipa.test", "freeipa")) == std::nullopt);
    CHECK(parse_realm_list_domain(realm_entry("a.test", "")) == std::nullopt);
    CHECK(parse_realm_list_domain("a.test\n  domain-name: a.test\n") == std::nullopt); // no software line
    CHECK(parse_realm_list_domain("a.test\n  server-software: active-directory\n  domain-name:\n") ==
          std::nullopt); // empty value
    CHECK(parse_realm_list_domain("a.test\n  server-software: active-directory\n  domain-name:\r") ==
          std::nullopt); // CR only
    CHECK(parse_realm_list_domain("domain-name: a.test\nserver-software: active-directory\n") ==
          std::nullopt); // not under a realm entry
    CHECK(parse_realm_list_domain("realm-name: A\nconfigured: no\n") == std::nullopt);
    CHECK(parse_realm_list_domain("") == std::nullopt);
}

TEST_CASE("parse_realm_list_domain picks the AD realm among several",
          "[device_identity][linux][parser]") {
    const std::string ipa = realm_entry("ipa.test", "freeipa");
    const std::string ad = realm_entry("ad.test", "active-directory");
    CHECK(parse_realm_list_domain(ipa + "\n" + ad) == "ad.test");
    CHECK(parse_realm_list_domain(ad + "\n" + ipa) == "ad.test");
    CHECK(parse_realm_list_domain(ad + "\n" + realm_entry("ad2.test", "active-directory")) == "ad.test");
    // a later realm's software line does not turn an earlier one into AD
    CHECK(parse_realm_list_domain("ipa.test\n  domain-name: ipa.test\nad.test\n  server-software: "
                                  "active-directory\n") == std::nullopt);
}

TEST_CASE("parse_sssd_conf_domain: ad_domain wins, else the section name under id_provider ad",
          "[device_identity][linux][parser]") {
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = corp\n[domain/corp]\nid_provider = ad\n"
                                 "ad_domain = corp.example.com\n") == "corp.example.com");
    CHECK(parse_sssd_conf_domain("[domain/corp.example.com]\nid_provider = ad\n") ==
          "corp.example.com");
    CHECK(parse_sssd_conf_domain("[domain/ldap.test]\nid_provider = ldap\n"
                                 "[domain/ad.test]\nid_provider = ad\n") == "ad.test");
    CHECK(parse_sssd_conf_domain("[domain/ldap.test]\nid_provider = ldap\n") == std::nullopt);
    CHECK(parse_sssd_conf_domain("[sssd]\nad_domain = not-a-domain-section\n") == std::nullopt);
    CHECK(parse_sssd_conf_domain("[domain/a]\nid_provider = ad\nad_domain =\n") == "a");
    // sections are read in file order: the first one that names a domain decides, by whichever key
    CHECK(parse_sssd_conf_domain("[domain/a]\nid_provider = ad\n"
                                 "[domain/b]\nad_domain = corp.example.com\n") == "a");
    CHECK(parse_sssd_conf_domain("[domain/a]\nad_domain = a.example.com\n"
                                 "[domain/b]\nid_provider = ad\n") == "a.example.com");
    CHECK(parse_sssd_conf_domain("[domain/a]\nid_provider = ldap\n"
                                 "[domain/b]\nad_domain = corp.example.com\n") == "corp.example.com");
    CHECK(parse_sssd_conf_domain("") == std::nullopt);
}

TEST_CASE("parse_sssd_conf_domain: only the sections `[sssd] domains=` lists are considered",
          "[device_identity][linux][parser]") {
    // an AD section that sssd does not start is no join
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = ipa.example\n[domain/ipa.example]\nid_provider = ipa\n"
                                 "[domain/old.corp]\nid_provider = ad\n") == std::nullopt);
    // the listed section is the AD one; names are separated by commas (blanks around a name are dropped)
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = ipa.example, corp.test\n"
                                 "[domain/ipa.example]\nid_provider = ipa\n"
                                 "[domain/corp.test]\nid_provider = ad\n"
                                 "[domain/old.corp]\nid_provider = ad\n") == "corp.test");
    // blanks do not separate names (sssd splits on commas only): "a.test b.test" is one name
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = a.test b.test\n[domain/b.test]\nid_provider = ad\n") ==
          std::nullopt);
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = a.test ,\tb.test\n[domain/b.test]\nid_provider = ad\n") ==
          "b.test");
    // an empty list enables nothing
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains =\n[domain/a.test]\nid_provider = ad\n") == std::nullopt);
}

TEST_CASE("parse_sssd_conf_domain: a section's own `enabled` overrides `[sssd] domains=`",
          "[device_identity][linux][parser]") {
    // enabled = false: never considered, even when listed
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = corp.test\n"
                                 "[domain/corp.test]\nid_provider = ad\nenabled = false\n") == std::nullopt);
    // enabled = true: always considered, even when `domains=` lists others
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = ldap.test\n"
                                 "[domain/corp.test]\nid_provider = ad\nenabled = true\n") == "corp.test");
    // enabled = true with no `domains=` line, and the value is case-insensitive
    CHECK(parse_sssd_conf_domain("[domain/corp.test]\nid_provider = ad\nenabled = TRUE\n") == "corp.test");
    CHECK(parse_sssd_conf_domain("[domain/corp.test]\nid_provider = ad\nenabled = False\n") == std::nullopt);
    // an unset or unrecognised value leaves `domains=` to decide
    CHECK(parse_sssd_conf_domain("[sssd]\ndomains = corp.test\n"
                                 "[domain/corp.test]\nid_provider = ad\nenabled = maybe\n") == "corp.test");
}

TEST_CASE("linux_domain_rows: InfoPipe names the domain", "[device_identity][linux][ladder]") {
    const auto a = rows_of(Paths{ad(kPrefix + "corp_2eexample_2ecom")}, kAdRealm,
                                     "[domain/y.test]\nid_provider = ad\n");
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"domain|corp.example.com", "joined|true"});
}

TEST_CASE("linux_domain_rows: an InfoPipe answer with no domain is final",
          "[device_identity][linux][ladder]") {
    const auto a = rows_of(Paths{}, kAdRealm, "[domain/y]\nid_provider = ad\n");
    CHECK(a.rc == 0);
    CHECK(a.rows == kNotJoined);
}

TEST_CASE("linux_domain_rows: falls through InfoPipe, realm and sssd.conf in order",
          "[device_identity][linux][ladder]") {
    // InfoPipe closed or undecodable -> realm list
    const auto realm = rows_of(std::nullopt, kAdRealm, "[domain/y]\nid_provider = ad\n");
    CHECK(realm.rows == Rows{"domain|x.test", "joined|true"});
    const auto undecodable = rows_of(Paths{ad("/bad/path")}, kAdRealm, std::nullopt);
    CHECK(undecodable.rows == Rows{"domain|x.test", "joined|true"});
    // realm closed or without a name -> sssd.conf
    const auto conf = rows_of(std::nullopt, std::nullopt, "[domain/y.test]\nid_provider = ad\n");
    CHECK(conf.rows == Rows{"domain|y.test", "joined|true"});
    const auto conf_after_realm =
        rows_of(std::nullopt, "realm-name: none\n", "[domain/y.test]\nid_provider = ad\n");
    CHECK(conf_after_realm.rows == Rows{"domain|y.test", "joined|true"});
    // an undecodable InfoPipe path does not stop the later sources, nor a later decodable path
    const auto conf_after_bad_path =
        rows_of(Paths{ad("/bad/path")}, std::nullopt, "[domain/y.test]\nid_provider = ad\n");
    CHECK(conf_after_bad_path.rows == Rows{"domain|y.test", "joined|true"});
    const auto later_path = rows_of(Paths{ad("/bad/path"), ad(kPrefix + "z_2etest")}, std::nullopt, std::nullopt);
    CHECK(later_path.rows == Rows{"domain|z.test", "joined|true"});
}

TEST_CASE("linux_domain_rows: sources that answered with no domain read N/A and false",
          "[device_identity][linux][ladder]") {
    for (const auto& a : {rows_of(std::nullopt, "", std::nullopt),
                          rows_of(std::nullopt, std::nullopt, ""),
                          rows_of(std::nullopt, "no realm\n", "[sssd]\ndomains = a\n"),
                          rows_of(Paths{ad("/bad/path")}, "no realm\n", std::nullopt)}) {
        CHECK(a.rc == 0);
        CHECK(a.rows == kNotJoined);
    }
}

TEST_CASE("linux_domain_rows: no source answered gives no rows and rc 1",
          "[device_identity][linux][ladder]") {
    // every source closed, or an InfoPipe list whose paths do not decode with nothing else answering
    for (const auto& a : {rows_of(std::nullopt, std::nullopt, std::nullopt),
                          rows_of(Paths{ad("/bad/path")}, std::nullopt, std::nullopt),
                          rows_of(Paths{ad("/bad/path"), ad(kPrefix + "x_2")}, std::nullopt, std::nullopt)}) {
        CHECK(a.rc == 1);
        CHECK(a.rows.empty());
    }
}

TEST_CASE("linux_domain_rows: only an AD provider domain is a join", "[device_identity][linux][ladder]") {
    const std::string conf = "[domain/y.test]\nid_provider = ad\n";
    // a decodable domain of another provider names nothing: the next source decides
    CHECK(rows_of(Paths{ldap(kPrefix + "ldap_2etest")}, kAdRealm, std::nullopt).rows ==
          Rows{"domain|x.test", "joined|true"});
    CHECK(rows_of(Paths{ldap(kPrefix + "ldap_2etest")}, std::nullopt, conf).rows ==
          Rows{"domain|y.test", "joined|true"});
    // the first AD domain is the join, wherever it sits in the list
    CHECK(rows_of(Paths{ldap(kPrefix + "ldap_2etest"), ad(kPrefix + "ad_2etest")}, std::nullopt, std::nullopt)
              .rows == Rows{"domain|ad.test", "joined|true"});
    // sssd listed only other providers and nothing else could be read: answered, not a join
    for (const auto& a : {rows_of(Paths{ldap(kPrefix + "ldap_2etest")}, std::nullopt, std::nullopt),
                          rows_of(Paths{ldap("/bad/path")}, std::nullopt, std::nullopt),
                          rows_of(Paths{ldap(kPrefix + "ldap_2etest")}, "no realm\n", std::nullopt)}) {
        CHECK(a.rc == 0);
        CHECK(a.rows == kNotJoined);
    }
    // an AD domain that does not decode, beside one of another provider, is still unanswered
    const auto unread = rows_of(Paths{ldap(kPrefix + "ldap_2etest"), ad("/bad/path")}, std::nullopt, std::nullopt);
    CHECK(unread.rc == 1);
    CHECK(unread.rows.empty());
}

TEST_CASE("linux_domain_rows: a domain name is neutralised for the row",
          "[device_identity][linux][ladder]") {
    const auto a = rows_of(Paths{ad(kPrefix + "a_7cb_2etest")}, std::nullopt, std::nullopt);
    CHECK(a.rows == Rows{"domain|a\\|b.test", "joined|true"});
}

TEST_CASE("linux_domain_rows reads a later source only when the earlier ones did not settle it",
          "[device_identity][linux][ladder]") {
    int reads = 0;
    CHECK(rows_of(Paths{ad(kPrefix + "a_2etest")}, realm_entry("b.test", "active-directory"), "", &reads).rows ==
          Rows{"domain|a.test", "joined|true"});
    CHECK(reads == 1);
    reads = 0;
    CHECK(rows_of(Paths{}, realm_entry("b.test", "active-directory"), "", &reads).rows == kNotJoined);
    CHECK(reads == 1);
    reads = 0;
    CHECK(rows_of(std::nullopt, realm_entry("b.test", "active-directory"), "", &reads).rows ==
          Rows{"domain|b.test", "joined|true"});
    CHECK(reads == 2);
}
