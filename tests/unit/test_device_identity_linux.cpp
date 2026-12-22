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
using Paths = std::vector<std::string>;

namespace {

const std::string kPrefix{kInfoPipeDomainsPrefix};
const Rows kNotJoined{"domain|N/A", "joined|false"};

using Infopipe = std::optional<Paths>;
using Text = std::optional<std::string>;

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

TEST_CASE("parse_realm_list_domain reads the domain-name line", "[device_identity][linux][parser]") {
    CHECK(parse_realm_list_domain("example.com\n  type: kerberos\n  realm-name: EXAMPLE.COM\n"
                                  "  domain-name: example.com\n  configured: kerberos-member\n") ==
          "example.com");
    CHECK(parse_realm_list_domain("domain-name: a.test\r\nrealm-name: A.TEST\r\n") == "a.test");
    CHECK(parse_realm_list_domain("  domain-name:\ta.test \t") == "a.test"); // key at end of text
    CHECK(parse_realm_list_domain("domain-name:\nrealm-name: A\n") == std::nullopt); // empty value
    CHECK(parse_realm_list_domain("domain-name:\r") == std::nullopt);                // CR only
    CHECK(parse_realm_list_domain("domain-name:\ndomain-name: b.test") == "b.test");
    CHECK(parse_realm_list_domain("realm-name: A\nconfigured: no\n") == std::nullopt);
    CHECK(parse_realm_list_domain("") == std::nullopt);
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
    CHECK(parse_sssd_conf_domain("") == std::nullopt);
}

TEST_CASE("linux_domain_rows: InfoPipe names the domain", "[device_identity][linux][ladder]") {
    const auto a = rows_of(Paths{kPrefix + "corp_2eexample_2ecom"}, "domain-name: x.test",
                                     "[domain/y.test]\nid_provider = ad\n");
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"domain|corp.example.com", "joined|true"});
}

TEST_CASE("linux_domain_rows: an InfoPipe answer with no domain is final",
          "[device_identity][linux][ladder]") {
    const auto a = rows_of(Paths{}, "domain-name: x.test", "[domain/y]\nid_provider = ad\n");
    CHECK(a.rc == 0);
    CHECK(a.rows == kNotJoined);
}

TEST_CASE("linux_domain_rows: falls through InfoPipe, realm and sssd.conf in order",
          "[device_identity][linux][ladder]") {
    // InfoPipe closed or undecodable -> realm list
    const auto realm = rows_of(std::nullopt, "domain-name: x.test\n", "[domain/y]\nid_provider = ad\n");
    CHECK(realm.rows == Rows{"domain|x.test", "joined|true"});
    const auto undecodable = rows_of(Paths{"/bad/path"}, "domain-name: x.test\n", std::nullopt);
    CHECK(undecodable.rows == Rows{"domain|x.test", "joined|true"});
    // realm closed or without a name -> sssd.conf
    const auto conf = rows_of(std::nullopt, std::nullopt, "[domain/y.test]\nid_provider = ad\n");
    CHECK(conf.rows == Rows{"domain|y.test", "joined|true"});
    const auto conf_after_realm =
        rows_of(std::nullopt, "realm-name: none\n", "[domain/y.test]\nid_provider = ad\n");
    CHECK(conf_after_realm.rows == Rows{"domain|y.test", "joined|true"});
    // an undecodable InfoPipe path does not stop the later sources, nor a later decodable path
    const auto conf_after_bad_path =
        rows_of(Paths{"/bad/path"}, std::nullopt, "[domain/y.test]\nid_provider = ad\n");
    CHECK(conf_after_bad_path.rows == Rows{"domain|y.test", "joined|true"});
    const auto later_path = rows_of(Paths{"/bad/path", kPrefix + "z_2etest"}, std::nullopt, std::nullopt);
    CHECK(later_path.rows == Rows{"domain|z.test", "joined|true"});
}

TEST_CASE("linux_domain_rows: sources that answered with no domain read N/A and false",
          "[device_identity][linux][ladder]") {
    for (const auto& a : {rows_of(std::nullopt, "", std::nullopt),
                          rows_of(std::nullopt, std::nullopt, ""),
                          rows_of(std::nullopt, "no realm\n", "[sssd]\ndomains = a\n"),
                          rows_of(Paths{"/bad/path"}, "no realm\n", std::nullopt)}) {
        CHECK(a.rc == 0);
        CHECK(a.rows == kNotJoined);
    }
}

TEST_CASE("linux_domain_rows: no source answered gives no rows and rc 1",
          "[device_identity][linux][ladder]") {
    // every source closed, or an InfoPipe list whose paths do not decode with nothing else answering
    for (const auto& a : {rows_of(std::nullopt, std::nullopt, std::nullopt),
                          rows_of(Paths{"/bad/path"}, std::nullopt, std::nullopt),
                          rows_of(Paths{"/bad/path", kPrefix + "x_2"}, std::nullopt, std::nullopt)}) {
        CHECK(a.rc == 1);
        CHECK(a.rows.empty());
    }
}

TEST_CASE("linux_domain_rows: a domain name is neutralised for the row",
          "[device_identity][linux][ladder]") {
    const auto a = rows_of(Paths{kPrefix + "a_7cb_2etest"}, std::nullopt, std::nullopt);
    CHECK(a.rows == Rows{"domain|a\\|b.test", "joined|true"});
}

TEST_CASE("linux_domain_rows reads a later source only when the earlier ones did not settle it",
          "[device_identity][linux][ladder]") {
    int reads = 0;
    CHECK(rows_of(Paths{kPrefix + "a_2etest"}, "domain-name: b.test", "", &reads).rows ==
          Rows{"domain|a.test", "joined|true"});
    CHECK(reads == 1);
    reads = 0;
    CHECK(rows_of(Paths{}, "domain-name: b.test", "", &reads).rows == kNotJoined);
    CHECK(reads == 1);
    reads = 0;
    CHECK(rows_of(std::nullopt, "domain-name: b.test", "", &reads).rows ==
          Rows{"domain|b.test", "joined|true"});
    CHECK(reads == 2);
}
