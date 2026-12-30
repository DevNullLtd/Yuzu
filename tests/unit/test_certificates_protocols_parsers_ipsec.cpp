/**
 * test_certificates_protocols_parsers_ipsec.cpp -- the certificates plugin's IPsec, IKE, VPN and 802.1X parsers:
 * swanctl.conf, ipsec.conf, OpenVPN, NetworkManager keyfiles, wpa_supplicant and WLAN profile XML,
 * each with a secret seeded in its fixture that must reach no row. Portable.
 *
 * Fixture provenance: CONSTRUCTED from each tool's documentation; none is a capture.
 */
#include <catch2/catch_test_macros.hpp>

#include "protocols_parsers_ipsec.hpp"
#include "protocols_parsers_ssh.hpp"

#include <map>
#include <string>
#include <vector>

using namespace yuzu::certificates_protocols;

namespace {

struct Run {
    std::vector<Row> rows;
    ParseEnd end;
};

template <class F>
Run run(F&& f) {
    Run r;
    const RowSink sink = [&r](const Row& row) {
        r.rows.push_back(row);
        return true;
    };
    Emitter out(sink, r.end);
    f(out);
    return r;
}

const Setting& S(const Row& r) { return std::get<Setting>(r); }
const Binding& B(const Row& r) { return std::get<Binding>(r); }

FileCtx ctx(std::string_view id, std::string_view impl, Family fam, std::string path) {
    return FileCtx{id, impl, fam, std::move(path)};
}

/// Every field of every row, joined: a secret must be in none of them.
std::string everything(const Run& r) {
    std::string all;
    for (const auto& row : r.rows) {
        all += format_row(row);
        all += '\n';
        if (const auto* s = std::get_if<Setting>(&row))
            all += s->scope + s->key + s->value + s->locator;
        else {
            const auto& b = std::get<Binding>(row);
            all += b.scope + b.endpoint + b.ref + b.locator;
        }
    }
    return all;
}

constexpr std::string_view kSecret = "S3CRET";

constexpr const char* kSwanctl =
    "connections {\n"
    "  corp {\n"
    "    version = 2\n"
    "    proposals = aes256-sha256-modp2048\n"
    "    local {\n"
    "      auth = pubkey\n"
    "      certs = host.pem\n"
    "    }\n"
    "    remote {\n"
    "      auth = pubkey\n"
    "      cacerts = ca.pem, /etc/other/ca2.pem\n"
    "    }\n"
    "    children {\n"
    "      net {\n"
    "        esp_proposals = aes256gcm16-modp2048\n"
    "        psk = S3CRET-child\n"
    "      }\n"
    "    }\n"
    "  }\n"
    "}\n"
    "secrets {\n"
    "  ike-corp {\n"
    "    id = vpn.example.com\n"
    "    secret = S3CRET-psk\n"
    "  }\n"
    "  private-x {\n"
    "    file = S3CRET-key.pem\n"
    "  }\n"
    "}\n";

} // namespace

TEST_CASE("protocols ipsec: swanctl proposals, esp_proposals and certificate files; the secrets block is skipped",
          "[protocols][ipsec]") {
    SwanctlState st;
    st.root = "/etc/swanctl";
    auto r = run([&](Emitter& out) {
        REQUIRE(parse_swanctl_conf(kSwanctl, ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"),
                                   st, out, nullptr));
    });
    finish_swanctl_conf(st, r.end);
    CHECK(r.end.state() == CoverageState::complete);
    REQUIRE(r.rows.size() == 6);
    CHECK(S(r.rows[0]).key == "version");
    CHECK(S(r.rows[0]).scope == "connection=corp");
    CHECK(S(r.rows[1]).value == "aes256-sha256-modp2048");
    CHECK(B(r.rows[2]).ref == "/etc/swanctl/x509/host.pem");
    CHECK(B(r.rows[3]).ref == "/etc/swanctl/x509ca/ca.pem");
    CHECK(B(r.rows[4]).ref == "/etc/other/ca2.pem");
    CHECK(S(r.rows[5]).key == "esp_proposals");
    CHECK(S(r.rows[5]).scope == "connection=corp/child=net");
    CHECK(S(r.rows[0]).implementation == "strongswan");
    CHECK(everything(r).find(kSecret) == std::string::npos);
}

TEST_CASE("protocols ipsec: a trailing # comment after a swanctl brace or value does not shift the scope or the value",
          "[protocols][ipsec]") {
    SwanctlState st;
    st.root = "/etc/swanctl";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_swanctl_conf(
            "connections { # all of them\n"
            "  home { # my home gateway\n"
            "    version = 2 # IKEv2\n"
            "    proposals = \"aes256#sha256\" # quoted # stays\n"
            "    local { # me\n"
            "      certs = host.pem # the cert\n"
            "    } # end local\n"
            "  } # end home\n"
            "} # end connections\n"
            "secrets { # kept apart\n"
            "  ike-x { secret = S3CRET } # pass\n"
            "} # end secrets\n",
            ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"), st, out, nullptr));
        finish_swanctl_conf(st, out.end());
    });
    REQUIRE(r.rows.size() == 3);
    CHECK(S(r.rows[0]).scope == "connection=home"); // the path stack did not drift
    CHECK(S(r.rows[0]).value == "2");
    CHECK(S(r.rows[1]).value == "aes256#sha256");
    CHECK(B(r.rows[2]).scope == "connection=home");
    CHECK(B(r.rows[2]).ref == "/etc/swanctl/x509/host.pem");
    CHECK(r.end.state() == CoverageState::complete);
    CHECK(everything(r).find(kSecret) == std::string::npos);
}

TEST_CASE("protocols ipsec: swanctl follows include and an unclosed block is malformed", "[protocols][ipsec]") {
    SwanctlState st;
    st.root = "/etc/swanctl";
    const IncludeFn inc = [](std::string_view p, const IncludeParse& one) {
        return p == "conf.d/*.conf" ? one("connections {\n x {\n  proposals = aes128-sha1-modp1024\n }\n}\n", "/etc/swanctl/conf.d/x.conf") : true;
    };
    auto r = run([&](Emitter& out) {
        REQUIRE(parse_swanctl_conf("include conf.d/*.conf\nconnections {\n y {\n", ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"),
                                   st, out, inc));
    });
    finish_swanctl_conf(st, r.end);
    REQUIRE(r.rows.size() == 1);
    CHECK(S(r.rows[0]).locator == "/etc/swanctl/conf.d/x.conf:3");
    CHECK(r.end.reason() == reason::malformed_config);
}

TEST_CASE("protocols ipsec: ipsec.conf conn sections with ike, esp and leftcert", "[protocols][ipsec]") {
    const std::string text =
        "config setup\n"
        "    charondebug=\"ike 1\"\n"
        "conn %default\n"
        "    ike=aes256-sha256-modp2048!\n"
        "    keyexchange=ikev2\n"
        "conn corp\n"
        "    leftcert=host.pem\n"
        "    rightca=\"C=CH, O=Example\"\n"
        "    esp=aes256gcm16\n"
        "    psk=S3CRET\n"
        "    leftsigkey=S3CRET-key\n"
        "conn lsw\n"
        "    leftcert=corp-nick\n"
        "    phase2alg=aes_gcm256\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_ipsec_conf(text, ctx("linux.ipsec_conf", "ipsec.conf", Family::ipsec, "/etc/ipsec.conf"), out, nullptr));
    });
    REQUIRE(r.rows.size() == 7);
    CHECK(S(r.rows[0]).scope == "conn:%default");
    CHECK(S(r.rows[0]).value == "aes256-sha256-modp2048!");
    CHECK(B(r.rows[2]).ref == "/etc/ipsec.d/certs/host.pem");
    CHECK(S(r.rows[3]).key == "rightca");
    CHECK(S(r.rows[3]).value == "C=CH, O=Example");
    CHECK(B(r.rows[5]).ref == "corp-nick"); // a Libreswan nickname is not a file
    CHECK(B(r.rows[5]).ref_kind == RefKind::none);
    CHECK(B(r.rows[5]).resolve == Resolve::unsupported_ref);
    CHECK(S(r.rows[6]).key == "phase2alg");
    CHECK(everything(r).find(kSecret) == std::string::npos);
}

TEST_CASE("protocols ipsec: OpenVPN tls-version-min and data-ciphers, inline key blocks skipped", "[protocols][ipsec]") {
    const std::string text =
        "client\n"
        "remote vpn.example.com 1194\n"
        "; a comment\n"
        "tls-version-min 1.2 or-highest\n"
        "data-ciphers AES-256-GCM:AES-128-GCM\n"
        "ca ca.crt\n"
        "cert client.crt\n"
        "key client.key\n"
        "auth-user-pass /etc/openvpn/S3CRET.txt\n"
        "<key>\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "S3CRET-inline\n"
        "-----END PRIVATE KEY-----\n"
        "</key>\n"
        "<tls-auth>\n"
        "S3CRET-tls\n"
        "</tls-auth>\n"
        "cipher AES-256-CBC\n"
        "auth SHA256\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf(text, ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/client/corp.conf"), out));
    });
    REQUIRE(r.rows.size() == 6);
    CHECK(S(r.rows[0]).key == "tls-version-min");
    CHECK(S(r.rows[0]).value == "1.2 or-highest");
    CHECK(S(r.rows[0]).role == Role::client);
    CHECK(B(r.rows[2]).ref == "/etc/openvpn/client/ca.crt");
    CHECK(B(r.rows[3]).ref == "/etc/openvpn/client/client.crt");
    CHECK(S(r.rows[4]).key == "cipher");
    CHECK(S(r.rows[5]).key == "auth"); // the HMAC digest: allow-listed by its exact name
    CHECK(S(r.rows[5]).value == "SHA256");
    for (const auto& row : r.rows)
        if (const auto* set = std::get_if<Setting>(&row))
            CHECK(set->key != "auth-user-pass"); // a credential file: only `auth` itself is allow-listed
    CHECK(everything(r).find(kSecret) == std::string::npos);
    CHECK(everything(r).find("client.key") == std::string::npos);

    const auto none = run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf("server 10.8.0.0 255.255.255.0\n", ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/s.conf"), out));
    });
    REQUIRE(none.rows.size() == 1);
    CHECK(S(none.rows[0]).origin == Origin::default_);
    CHECK(S(none.rows[0]).role == Role::server);
}

TEST_CASE("protocols ipsec: an OpenVPN block that never closes, or a line with an unterminated quote, is malformed",
          "[protocols][ipsec]") {
    const auto f = ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/a.conf");
    // The block swallows the rest of the file: partial, and no tls-version-min default row claims it was unset.
    const auto open_block = run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf("client\ntls-version-min 1.2\n<ca>\n-----BEGIN CERTIFICATE-----\ncipher AES-256-GCM\n", f, out));
    });
    CHECK(open_block.end.state() == CoverageState::partial);
    CHECK(open_block.end.reason() == reason::malformed_config);
    REQUIRE(open_block.rows.size() == 1);
    CHECK(S(open_block.rows[0]).key == "tls-version-min");

    const auto no_min = run([&](Emitter& out) { REQUIRE(parse_openvpn_conf("client\n<key>\nsecret\n", f, out)); });
    CHECK(no_min.rows.empty()); // no default row: what the skipped part set is unknown
    CHECK(no_min.end.reason() == reason::malformed_config);

    // A closed block is complete and keeps its default row.
    const auto closed = run([&](Emitter& out) { REQUIRE(parse_openvpn_conf("client\n<ca>\nx\n</ca>\n", f, out)); });
    CHECK(closed.end.state() == CoverageState::complete);
    REQUIRE(closed.rows.size() == 1);
    CHECK(S(closed.rows[0]).origin == Origin::default_);

    // A line the splitter refuses is dropped and reported; the lines around it are read.
    const auto quote = run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf("tls-version-min 1.2\ncipher \"AES-256\ndata-ciphers AES-256-GCM\n", f, out));
    });
    CHECK(quote.end.state() == CoverageState::partial);
    CHECK(quote.end.reason() == reason::malformed_config);
    REQUIRE(quote.rows.size() == 2);
    CHECK(S(quote.rows[1]).key == "data-ciphers");
}

TEST_CASE("protocols ipsec: NetworkManager 802-1x, wifi-security and vpn sections, secrets dropped", "[protocols][ipsec]") {
    const std::string text =
        "[connection]\n"
        "id=CorpWifi\n"
        "type=wifi\n"
        "[wifi-security]\n"
        "key-mgmt=wpa-eap\n"
        "psk=S3CRET-psk\n"
        "[802-1x]\n"
        "eap=tls;\n"
        "ca-cert=/etc/ssl/ca.pem\n"
        "client-cert=file:///etc/ssl/client.pem\n"
        "private-key=/etc/ssl/S3CRET.key\n"
        "private-key-password=S3CRET-pass\n"
        "password=S3CRET-pw\n"
        "[vpn]\n"
        "service-type=org.freedesktop.NetworkManager.openvpn\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_nm_keyfile(text, ctx("linux.networkmanager", "networkmanager", Family::tls,
                                           "/etc/NetworkManager/system-connections/a.nmconnection"), out));
    });
    REQUIRE(r.rows.size() == 5);
    CHECK(S(r.rows[0]).key == "eap");
    CHECK(S(r.rows[0]).value == "tls;");
    CHECK(B(r.rows[1]).ref == "/etc/ssl/ca.pem");
    CHECK(B(r.rows[2]).ref == "/etc/ssl/client.pem");
    CHECK(S(r.rows[3]).scope == "wifi-security");
    CHECK(S(r.rows[4]).value == "org.freedesktop.NetworkManager.openvpn");
    CHECK(everything(r).find(kSecret) == std::string::npos);
    CHECK(everything(r).find("CorpWifi") == std::string::npos); // the profile name is never emitted

    const auto blob = run([&](Emitter& out) {
        REQUIRE(parse_nm_keyfile("[802-1x]\nca-cert=pkcs11:token=x\n", ctx("linux.networkmanager", "networkmanager", Family::tls, "/e/b.nmconnection"), out));
    });
    CHECK(B(blob.rows[0]).resolve == Resolve::unsupported_ref);
}

TEST_CASE("protocols ipsec: the NetworkManager canonicaliser wipes and drops every key that is not allow-listed",
          "[protocols][ipsec]") {
    std::string key = "psk";
    std::string value{kSecret};
    detail::nm_canon(key, value);
    CHECK(key.empty());
    CHECK(value.empty());
    std::string keep_key = "ca-cert";
    std::string keep_value = "/etc/ca.pem";
    detail::nm_canon(keep_key, keep_value);
    CHECK(keep_key == "ca-cert");
    CHECK(keep_value == "/etc/ca.pem");
}

TEST_CASE("protocols ipsec: a URI-form certificate reference is never copied past its scheme", "[protocols][ipsec]") {
    const std::string pin = "pkcs11:token=x;object=y;pin-value=S3CRET-pin";
    const auto only = [&](const Run& r) -> const Binding& {
        REQUIRE(r.rows.size() >= 1);
        return B(r.rows[0]);
    };
    // Every parser that reaches path_binding, with the pkcs11 URI (and a store: form) as the reference.
    NginxState ns;
    const auto ng = run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf("http { ssl_certificate " + pin + "; }\n", ctx("linux.nginx", "nginx", Family::tls, "/etc/nginx/nginx.conf"),
                                 ns, out, nullptr));
    });
    ApacheState as;
    const auto ap = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("SSLCertificateFile \"" + pin + "\"\n", ctx("linux.apache", "apache", Family::tls, "/etc/apache2/apache2.conf"),
                                  as, out, nullptr));
    });
    const auto nm = run([&](Emitter& out) {
        REQUIRE(parse_nm_keyfile("[802-1x]\nclient-cert=" + pin + "\n", ctx("linux.networkmanager", "networkmanager", Family::tls, "/etc/NM/a"), out));
    });
    const auto wpa = run([&](Emitter& out) {
        REQUIRE(parse_wpa_supplicant("network={\n client_cert=\"" + pin + "\"\n}\n", ctx("linux.wpa_supplicant", "wpa_supplicant", Family::tls, "/etc/w.conf"), out));
    });
    const auto vpn = run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf("cert \"" + pin + "\"\n", ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/a.conf"), out));
    });
    for (const auto* r : {&ng, &ap, &nm, &wpa, &vpn}) {
        CHECK(everything(*r).find("pin-value") == std::string::npos);
        CHECK(everything(*r).find("S3CRET") == std::string::npos);
        CHECK(only(*r).ref == "pkcs11:");
        CHECK(only(*r).resolve == Resolve::unsupported_ref);
    }

    // A form the old prefix list missed, and an inline literal, are cut the same way.
    CHECK(detail::path_binding(FileCtx{"s", "i", Family::tls, "p"}, Role::server, 1, "x", "-", {}, "store:pkcs11:pin-value=S3CRET").ref == "store:");
    CHECK(detail::path_binding(FileCtx{"s", "i", Family::tls, "p"}, Role::server, 1, "x", "-", {}, "data:;base64,S3CRET").ref == "data:");
    // A Windows drive, a rooted path, a relative path, a variable and [inline] are not URIs.
    const auto ref_of = [](std::string_view root, std::string_view ref) {
        return detail::path_binding(FileCtx{"s", "i", Family::tls, "p"}, Role::server, 1, "x", "-", root, ref);
    };
    CHECK(ref_of({}, "C:\\x\\cert.pem").ref == "C:\\x\\cert.pem");
    CHECK(ref_of({}, "C:\\x\\cert.pem").resolve == Resolve::not_attempted);
    CHECK(ref_of({}, "/etc/x.pem").ref == "/etc/x.pem");
    CHECK(ref_of("/etc/nginx", "certs/a:b.pem").ref == "/etc/nginx/certs/a:b.pem"); // a `/` ends any scheme
    CHECK(ref_of({}, "$ssl_cert").ref == "$ssl_cert");
    CHECK(ref_of({}, "$ssl_cert").resolve == Resolve::unsupported_ref);
    CHECK(ref_of({}, "[inline]").resolve == Resolve::unsupported_ref);
}

TEST_CASE("protocols ipsec: a PKCS#11 PIN reaches no row, whichever parser or spelling carries the reference",
          "[protocols][ipsec]") {
    // One binding, its reference cut to `pkcs11:` and unresolvable, and nothing of the PIN, the PIN source, the
    // query or the tail of a comma-split value in any formatted row.
    const auto check = [](const Run& r, std::string_view where) {
        INFO(where);
        std::size_t bindings = 0;
        for (const auto& row : r.rows)
            if (const auto* b = std::get_if<Binding>(&row)) {
                ++bindings;
                CHECK(b->ref == "pkcs11:");
                CHECK(b->resolve == Resolve::unsupported_ref);
            }
        CHECK(bindings == 1);
        const auto all = everything(r);
        for (const auto* needle : {"pin-value", "pin-source", "S3CRET", "TAIL99", "?"})
            CHECK(all.find(needle) == std::string::npos);
    };
    const std::string pin = "pkcs11:token=x;object=y;pin-value=S3CRET";

    // ipsec.conf: no `/` and no certificate suffix takes the nickname branch, which never reached path_binding.
    const auto leftcert = [&](const std::string& value) {
        return run([&](Emitter& out) {
            REQUIRE(parse_ipsec_conf("conn a\n  leftcert=" + value + "\n", ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/ipsec.conf"),
                                     out, nullptr));
        });
    };
    check(leftcert("pkcs11:token=x;object=y?pin-value=S3CRET&pin-source=file:pin"), "ipsec.conf leftcert nickname form");
    check(leftcert("pkcs11:token=x?module-path=/usr/lib/p.so&pin-value=S3CRET"), "ipsec.conf leftcert path form");

    // A quoted value keeps its leading blank (the unquote strips only the double quotes), so it has no scheme
    // at its first byte: through every parser that reads a quoted reference.
    struct Spelling {
        const char* label;
        const char* open;
        const char* close;
        const char* lead;
    };
    for (const auto& sp : {Spelling{"leading space", "\"", "\"", " "}, Spelling{"single quote", "'", "'", ""},
                           Spelling{"tab", "\"", "\"", "\t"}, Spelling{"space inside single quotes", "'", "'", " "}}) {
        const auto v = std::string(sp.open) + sp.lead + pin + sp.close;
        check(run([&](Emitter& out) {
                  REQUIRE(parse_wpa_supplicant("network={\n ca_cert=" + v + "\n}\n", ctx("linux.wpa_supplicant", "wpa_supplicant", Family::tls, "/etc/w.conf"), out));
              }),
              std::string("wpa_supplicant ca_cert, ") + sp.label);
        NginxState ns;
        check(run([&](Emitter& out) {
                  REQUIRE(parse_nginx_conf("http { ssl_certificate " + v + "; }\n", ctx("linux.nginx", "nginx", Family::tls, "/etc/nginx/nginx.conf"),
                                           ns, out, nullptr));
              }),
              std::string("nginx ssl_certificate, ") + sp.label);
        ApacheState as;
        check(run([&](Emitter& out) {
                  REQUIRE(parse_apache_conf("SSLCertificateFile " + v + "\n", ctx("linux.apache", "apache", Family::tls, "/etc/apache2/apache2.conf"),
                                            as, out, nullptr));
              }),
              std::string("Apache SSLCertificateFile, ") + sp.label);
        check(run([&](Emitter& out) {
                  REQUIRE(parse_openvpn_conf("ca " + v + "\n", ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/a.conf"), out));
              }),
              std::string("OpenVPN ca, ") + sp.label);
    }

    // swanctl: certs and cacerts are comma lists; a PIN with a comma must not leave its tail as a path.
    for (const char* key : {"certs", "cacerts"}) {
        SwanctlState st;
        st.root = "/etc/swanctl";
        const auto block = std::string(key) == "certs" ? "local" : "remote";
        const auto r = run([&](Emitter& out) {
            REQUIRE(parse_swanctl_conf(std::string("connections {\n corp {\n  ") + block + " {\n   " + key +
                                           " = pkcs11:token=x;pin-value=AB,TAIL99\n  }\n }\n}\n",
                                       ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"), st, out, nullptr));
        });
        check(r, std::string("swanctl ") + key + " with a comma in the PIN");
        // one URI that holds a comma is read whole
        CHECK(r.end.state() == CoverageState::complete);
    }

    // A URI behind other text has no scheme to cut at: the reference that names a PIN, folded to ASCII lower
    // case, is `-` and unresolvable.
    const auto behind = leftcert("see PKCS11:token=x;PIN-Value=S3CRET");
    REQUIRE(behind.rows.size() == 1);
    CHECK(B(behind.rows[0]).ref == "-");
    CHECK(B(behind.rows[0]).resolve == Resolve::unsupported_ref);
    CHECK(everything(behind).find("S3CRET") == std::string::npos);
}

TEST_CASE("protocols ipsec: a cut certificate value that holds a comma ends the source partial, never complete",
          "[protocols][ipsec]") {
    // A value opaque_ref cuts is one reference and is not split (a PIN can hold a comma), so a LIST behind it
    // would lose its other entries with no row: the comma makes the source partial (unsupported_layout).
    const auto swanctl = [](const char* key, const std::string& value) {
        SwanctlState st;
        st.root = "/etc/swanctl";
        const auto block = std::string(key) == "certs" ? "local" : "remote";
        return run([&](Emitter& out) {
            REQUIRE(parse_swanctl_conf(std::string("connections {\n corp {\n  ") + block + " {\n   " + key + " = " + value +
                                           "\n  }\n }\n}\n",
                                       ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"), st, out, nullptr));
        });
    };
    const auto leftcert = [](const std::string& value) {
        return run([&](Emitter& out) {
            REQUIRE(parse_ipsec_conf("conn a\n  leftcert=" + value + "\n", ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/ipsec.conf"),
                                     out, nullptr));
        });
    };
    // One cut binding, the reference as cut, the gap named, and nothing of the PIN in any formatted row.
    const auto cut = [](const Run& r, std::string_view ref, std::string_view where) {
        INFO(where);
        REQUIRE(r.rows.size() == 1);
        CHECK(B(r.rows[0]).ref == ref);
        CHECK(B(r.rows[0]).resolve == Resolve::unsupported_ref);
        CHECK(r.end.state() == CoverageState::partial);
        CHECK(r.end.reason() == reason::unsupported_layout);
        const auto all = everything(r);
        for (const auto* needle : {"pin-value", "pin-source", "S3CRET", "?"})
            CHECK(all.find(needle) == std::string::npos);
    };
    for (const char* key : {"certs", "cacerts"}) {
        const std::string k = key;
        cut(swanctl(key, "pkcs11:token=x, b.pem"), "pkcs11:", "swanctl " + k + ", URI first");
        cut(swanctl(key, "a.pem, pkcs11:token=x;pin-value=S3CRET"), "-", "swanctl " + k + ", URI last");
        // Controls: a plain list is two bindings, and a cut value with no comma is one, both complete.
        const auto plain = swanctl(key, "a.pem, /etc/other/b.pem");
        REQUIRE(plain.rows.size() == 2);
        CHECK(B(plain.rows[0]).ref == "/etc/swanctl/" + std::string(k == "certs" ? "x509" : "x509ca") + "/a.pem");
        CHECK(B(plain.rows[1]).ref == "/etc/other/b.pem");
        CHECK(plain.end.state() == CoverageState::complete);
        const auto single = swanctl(key, "pkcs11:token=x;pin-value=S3CRET");
        REQUIRE(single.rows.size() == 1);
        CHECK(B(single.rows[0]).ref == "pkcs11:");
        CHECK(single.end.state() == CoverageState::complete);
    }
    // A list written without blanks is a list too: a later piece that reads as another reference is named as the gap.
    for (const auto* tail : {"/etc/swanctl/x509/b.pem", "pkcs11:b", "b.pem", "%smartcard"}) {
        const std::string value = std::string("pkcs11:object=a,") + tail;
        for (const char* key : {"certs", "cacerts"})
            cut(swanctl(key, value), "pkcs11:", std::string("swanctl ") + key + " " + value);
        cut(leftcert(value), "pkcs11:", "leftcert " + value);
        const auto right = run([&](Emitter& out) {
            REQUIRE(parse_ipsec_conf("conn a\n  rightcert=" + value + "\n",
                                     ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/ipsec.conf"), out, nullptr));
        });
        cut(right, "pkcs11:", "rightcert " + value);
    }
    // ipsec.conf leftcert is never split, but the same cut holding a comma is the same gap, on both its branches:
    // a `.pem` or `/` makes it a file reference, anything else a nickname.
    cut(leftcert("pkcs11:token=x, b.pem"), "pkcs11:", "leftcert file branch, URI first");
    cut(leftcert("a.pem, pkcs11:token=x;pin-value=S3CRET"), "-", "leftcert nickname branch, URI last");
    cut(leftcert("a.pem, pkcs11:token=x;object=k/y;pin-value=S3CRET"), "-", "leftcert file branch, URI last");
    const auto host = leftcert("host.pem");
    REQUIRE(host.rows.size() == 1);
    CHECK(B(host.rows[0]).ref == "/etc/ipsec.d/certs/host.pem");
    CHECK(host.end.state() == CoverageState::complete);
    const auto nick = leftcert("Corp-Cert");
    REQUIRE(nick.rows.size() == 1);
    CHECK(B(nick.rows[0]).ref == "Corp-Cert");
    CHECK(nick.end.state() == CoverageState::complete);
}

TEST_CASE("protocols ipsec: a reference that names no secret is shown as written", "[protocols][ipsec]") {
    // The controls of the cut: a rooted path, a Windows drive, an NSS nickname and a thumbprint are unchanged.
    const FileCtx f{"s", "i", Family::tls, "p"};
    const std::string thumb = "0123456789abcdef0123456789abcdef01234567";
    for (const std::string& ref : {std::string("/etc/x.pem"), std::string("C:\\x\\cert.pem"), std::string("Server-Cert"), thumb}) {
        const auto b = make_binding(f, Role::server, 1, "x", "-", RefKind::path, ref);
        CHECK(b.ref == ref);
        CHECK(b.resolve == Resolve::not_attempted);
    }
    const auto nick = run([&](Emitter& out) {
        REQUIRE(parse_ipsec_conf("conn a\n  leftcert=Server-Cert\n", ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/ipsec.conf"), out, nullptr));
    });
    REQUIRE(nick.rows.size() == 1);
    CHECK(B(nick.rows[0]).ref == "Server-Cert");
    CHECK(B(nick.rows[0]).resolve == Resolve::unsupported_ref); // a nickname is not a file, as before
    // a `token:nickname`, or a file name with a colon, is a name: only a listed scheme, or one before `//`, is cut
    for (const std::string ref : {"NSS:Server-Cert", "host:443.pem"}) {
        const auto b = make_binding(f, Role::server, 1, "x", "-", RefKind::none, ref);
        CHECK(b.ref == ref);
        CHECK(b.resolve == Resolve::not_attempted);
    }
    for (const auto& [ref, cut] : {std::pair<std::string, std::string>{"pkcs11:token=corp;object=host", "pkcs11:"},
                                   {"PKCS11:token=corp", "PKCS11:"},
                                   {"file:/etc/x.pem", "file:"},
                                   {"data:MIIB", "data:"},
                                   {"sftp://user:hunter2@host/x.pem", "sftp:"}})
        CHECK(make_binding(f, Role::server, 1, "x", "-", RefKind::path, ref).ref == cut);
}

TEST_CASE("protocols ipsec: every CA directive is a trust anchor and every certificate a presented binding",
          "[protocols][ipsec]") {
    const auto uses = [](const Run& r) {
        std::vector<std::string> out;
        for (const auto& row : r.rows)
            if (const auto* b = std::get_if<Binding>(&row))
                out.emplace_back(std::string(token(b->use)));
        return out;
    };
    const std::vector<std::string> expect{"presented", "trust_anchor"};

    SwanctlState st;
    st.root = "/etc/swanctl";
    const auto sw = run([&](Emitter& out) {
        REQUIRE(parse_swanctl_conf("connections {\n c {\n local {\n certs = a.pem\n }\n remote {\n cacerts = b.pem\n }\n }\n}\n",
                                   ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"), st, out, nullptr));
    });
    CHECK(uses(sw) == expect);

    const auto vpn = run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf("client\ncert c.pem\nca ca.pem\ntls-version-min 1.2\n",
                                   ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/a.conf"), out));
    });
    CHECK(uses(vpn) == expect);

    const auto nm = run([&](Emitter& out) {
        REQUIRE(parse_nm_keyfile("[802-1x]\nclient-cert=/etc/c.pem\nca-cert=/etc/ca.pem\n",
                                 ctx("linux.networkmanager", "networkmanager", Family::tls, "/etc/NM/a.nmconnection"), out));
    });
    CHECK(uses(nm) == std::vector<std::string>{"trust_anchor", "presented"}); // ca-cert is read first

    const auto wpa = run([&](Emitter& out) {
        REQUIRE(parse_wpa_supplicant("network={\n client_cert=\"/etc/c.pem\"\n ca_cert=\"/etc/ca.pem\"\n}\n",
                                     ctx("linux.wpa_supplicant", "wpa_supplicant", Family::tls, "/etc/wpa_supplicant/a.conf"), out));
    });
    CHECK(uses(wpa) == expect);

    const auto wlan = run([&](Emitter& out) {
        REQUIRE(parse_eap_profile_xml("<WLANProfile><TrustedRootCA>0102030405060708090a0b0c0d0e0f1011121314</TrustedRootCA></WLANProfile>",
                                      ctx("win.wlan", "wlansvc", Family::tls, "p.xml"), out));
    });
    CHECK(uses(wlan) == std::vector<std::string>{"trust_anchor"});
    // The wired (dot3) profile is the same walk.
    const auto dot3 = run([&](Emitter& out) {
        REQUIRE(parse_eap_profile_xml("<LANProfile><TrustedRootCA>0102030405060708090a0b0c0d0e0f1011121314</TrustedRootCA></LANProfile>",
                                      ctx("win.dot3", "dot3svc", Family::tls, "p.xml"), out));
    });
    CHECK(uses(dot3) == std::vector<std::string>{"trust_anchor"});
}

TEST_CASE("protocols ipsec: wpa_supplicant network blocks keep their own scope", "[protocols][ipsec]") {
    const std::string text =
        "ctrl_interface=/run/wpa_supplicant\n"
        "network={\n"
        "    ssid=\"CorpNet\"\n"
        "    key_mgmt=WPA-EAP\n"
        "    eap=TLS\n"
        "    identity=\"alice\"\n"
        "    password=\"S3CRET-pw\"\n"
        "    ca_cert=\"/etc/ssl/ca.pem\"\n"
        "    client_cert=\"/etc/ssl/client.pem\"\n"
        "    private_key=\"/etc/ssl/S3CRET.key\"\n"
        "    private_key_passwd=\"S3CRET-pass\"\n"
        "    phase1=\"tls_disable_tlsv1_0=1\"\n"
        "}\n"
        "network={\n"
        "    ssid=\"Home\"\n"
        "    psk=\"S3CRET-home\"\n"
        "    key_mgmt=WPA-PSK\n"
        "}\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_wpa_supplicant(text, ctx("linux.wpa_supplicant", "wpa_supplicant", Family::tls, "/etc/wpa_supplicant/wpa_supplicant.conf"), out));
    });
    REQUIRE(r.rows.size() == 6);
    CHECK(S(r.rows[0]).scope == "network:1");
    CHECK(S(r.rows[0]).value == "WPA-EAP");
    CHECK(B(r.rows[2]).ref == "/etc/ssl/ca.pem");
    CHECK(S(r.rows[4]).value == "tls_disable_tlsv1_0=1");
    CHECK(S(r.rows[5]).scope == "network:2");
    CHECK(everything(r).find(kSecret) == std::string::npos);
    CHECK(everything(r).find("CorpNet") == std::string::npos);
    CHECK(everything(r).find("alice") == std::string::npos);
}

TEST_CASE("protocols ipsec: a WLAN profile gives its EAP type and TrustedRootCA thumbprints, never keyMaterial",
          "[protocols][ipsec]") {
    const std::string thumb = "01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14";
    const std::string xml =
        "<?xml version=\"1.0\"?>\n"
        "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n"
        " <name>CorpWifi</name>\n"
        " <SSIDConfig><SSID><name>CorpWifi</name></SSID></SSIDConfig>\n"
        " <MSM><security>\n"
        "  <authEncryption><authentication>WPA2</authentication></authEncryption>\n"
        "  <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>S3CRET-key</keyMaterial></sharedKey>\n"
        "  <OneX xmlns=\"http://www.microsoft.com/networking/OneX/v1\"><EAPConfig>\n"
        "   <EapHostConfig xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\">\n"
        "    <EapMethod><Type xmlns=\"http://www.microsoft.com/provisioning/EapCommon\">13</Type></EapMethod>\n"
        "    <Config><Eap><Type>13</Type><Credentials><UserName>alice</UserName><Password>S3CRET-eap</Password></Credentials>"
        "<EapType><ServerValidation>\n"
        "      <TrustedRootCA>" + thumb + " </TrustedRootCA>\n"
        "    </ServerValidation></EapType></Eap></Config>\n"
        "   </EapHostConfig></EAPConfig></OneX>\n"
        " </security></MSM>\n"
        "</WLANProfile>\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_eap_profile_xml(xml, ctx("win.wlan", "wlansvc", Family::tls, "C:\\ProgramData\\Microsoft\\Wlansvc\\Profiles\\Interfaces\\x\\y.xml"), out));
    });
    REQUIRE(r.rows.size() == 2);
    CHECK(S(r.rows[0]).key == "eap_type");
    CHECK(S(r.rows[0]).value == "13");
    CHECK(B(r.rows[1]).ref == "0102030405060708090a0b0c0d0e0f1011121314");
    CHECK(B(r.rows[1]).scope == "store=Root;eap");
    CHECK(everything(r).find(kSecret) == std::string::npos); // the key material and the EAP <Password>
    CHECK(everything(r).find("CorpWifi") == std::string::npos);
    CHECK(everything(r).find("alice") == std::string::npos);

    const auto bad = run([&](Emitter& out) {
        REQUIRE(parse_eap_profile_xml("<WLANProfile><name>x", ctx("win.wlan", "wlansvc", Family::tls, "p"), out));
    });
    CHECK(bad.end.reason() == reason::malformed_xml);
    const auto wrong = run([&](Emitter& out) { REQUIRE(parse_eap_profile_xml("<Other/>", ctx("win.dot3", "dot3svc", Family::tls, "p"), out)); });
    CHECK(wrong.end.reason() == reason::malformed_xml);
}

TEST_CASE("protocols ipsec: a WLAN profile nested past the walk depth ends partial and walks on",
          "[protocols][ipsec]") {
    const auto nest = [](std::string_view open, std::string_view close, int n) {
        std::string s, e;
        for (int i = 0; i < n; ++i) {
            s += open;
            e += close;
        }
        return std::pair{s, e};
    };
    // The deep branch comes first; the EapMethod sibling after it is still read.
    const auto [wo, wc] = nest("<a>", "</a>", detail::kMaxEapDepth + 2);
    const std::string wlan = "<WLANProfile>" + wo + "<EapMethod><Type>99</Type></EapMethod>" + wc +
                             "<EapMethod><Type>13</Type></EapMethod></WLANProfile>";
    const auto w = run([&](Emitter& out) {
        REQUIRE(parse_eap_profile_xml(wlan, ctx("win.wlan", "wlansvc", Family::tls, "p.xml"), out));
    });
    CHECK(w.end.state() == CoverageState::partial);
    CHECK(w.end.reason() == reason::config_over_parse_bound);
    REQUIRE(w.rows.size() == 1);
    CHECK(S(w.rows[0]).value == "13"); // the sibling beyond the deep branch; the cut branch's own Type is not read

    // Exactly at the depth is a complete walk.
    const auto [wo2, wc2] = nest("<a>", "</a>", detail::kMaxEapDepth);
    const auto at = run([&](Emitter& out) {
        REQUIRE(parse_eap_profile_xml("<WLANProfile>" + wo2 + "<EapMethod><Type>7</Type></EapMethod>" + wc2 + "</WLANProfile>",
                                      ctx("win.wlan", "wlansvc", Family::tls, "p.xml"), out));
    });
    CHECK(at.end.state() == CoverageState::complete);
    CHECK(at.rows.size() == 1);
}

TEST_CASE("protocols ipsec: an include a parser has no function for is a coverage reason, never silence", "[protocols][ipsec]") {
    const auto partial_include = [](const Run& r) {
        return r.end.state() == CoverageState::partial && r.end.reason() == reason::include_unsupported;
    };
    // Every parser that follows an include, handed none.
    SshState ssh;
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_ssh_config("Include /etc/ssh/sshd_config.d/*.conf\n", ctx("linux.sshd", "sshd", Family::ssh, "/etc/ssh/sshd_config"), ssh, out, nullptr));
    })));
    NginxState ng;
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf("http { include mime.types; }\n", ctx("linux.nginx", "nginx", Family::tls, "/etc/nginx/nginx.conf"), ng, out, nullptr));
    })));
    ApacheState ap;
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("IncludeOptional conf.d/*.conf\n", ctx("linux.apache", "apache", Family::tls, "/etc/apache2/apache2.conf"), ap, out, nullptr));
    })));
    SwanctlState sw;
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_swanctl_conf("include conf.d/*.conf\n", ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"), sw, out, nullptr));
    })));
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_ipsec_conf("include /etc/ipsec.d/*.conf\n", ctx("linux.ipsec_conf", "ipsec.conf", Family::ipsec, "/etc/ipsec.conf"), out, nullptr));
    })));
    OpensslState os;
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_openssl_cnf(".include /etc/ssl/extra.cnf\n", ctx("linux.openssl", "openssl", Family::tls, "/etc/ssl/openssl.cnf"), os, out, nullptr));
    })));
    // Forms no parser follows at all: a java.security `include` line and an OpenVPN `config` directive.
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_java_security("include /usr/lib/jvm/extra.security\njdk.tls.disabledAlgorithms=SSLv3\n",
                                    ctx("linux.java", "java", Family::tls, "/usr/lib/jvm/x/conf/security/java.security"), out));
    })));
    CHECK(partial_include(run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf("config /etc/openvpn/other.conf\ntls-version-min 1.2\n",
                                   ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/a.conf"), out));
    })));
    // And a file with no include is unaffected.
    SshState plain;
    CHECK(run([&](Emitter& out) {
              REQUIRE(parse_ssh_config("Ciphers aes256-ctr\n", ctx("linux.sshd", "sshd", Family::ssh, "/etc/ssh/sshd_config"), plain, out, nullptr));
          }).end.state() == CoverageState::complete);
}

TEST_CASE("protocols ipsec: swanctl, openssl.cnf and keyfile state is bounded when captured, and one more ends the source",
          "[protocols][ipsec]") {
    const auto ends_partial = [](const Run& r) {
        return r.end.state() == CoverageState::partial && r.end.reason() == reason::config_over_parse_bound;
    };
    // swanctl: a path deeper than the cap ends the source at the cap; a block name too long does too.
    std::string deep;
    for (int i = 0; i < 100; ++i)
        deep += "b" + std::to_string(i) + " {\n";
    SwanctlState sw;
    sw.root = "/etc/swanctl";
    const auto s = run([&](Emitter& out) {
        CHECK_FALSE(parse_swanctl_conf(deep, ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"), sw, out, nullptr));
    });
    CHECK(ends_partial(s));
    CHECK(sw.path.size() == kMaxBlockDepth);
    SwanctlState sw_name;
    CHECK(ends_partial(run([&](Emitter& out) {
        CHECK_FALSE(parse_swanctl_conf(std::string(kMaxProtoMetaBytes + 1, 'c') + " {\n", ctx("a", "b", Family::ipsec, "p"), sw_name, out, nullptr));
    })));

    // openssl.cnf: more than 64 names in the ssl_conf section, and a section name too long, end the source.
    std::string chain = "openssl_conf = r\n[r]\nssl_conf = s\n[s]\n";
    for (std::size_t i = 0; i <= kMaxOpensslScopeNames; ++i)
        chain += "n" + std::to_string(i) + " = sect" + std::to_string(i) + "\n";
    OpensslState os;
    const auto o = run([&](Emitter& out) {
        CHECK_FALSE(parse_openssl_cnf(chain, ctx("linux.openssl", "openssl", Family::tls, "/etc/ssl/openssl.cnf"), os, out, nullptr));
    });
    CHECK(ends_partial(o));
    CHECK(os.scope_of.size() == kMaxOpensslScopeNames);
    std::string exact = "openssl_conf = r\n[r]\nssl_conf = s\n[s]\n";
    for (std::size_t i = 0; i < kMaxOpensslScopeNames; ++i)
        exact += "n" + std::to_string(i) + " = sect" + std::to_string(i) + "\n";
    OpensslState os_ok;
    CHECK(run([&](Emitter& out) {
              REQUIRE(parse_openssl_cnf(exact, ctx("linux.openssl", "openssl", Family::tls, "/etc/ssl/openssl.cnf"), os_ok, out, nullptr));
          }).end.state() == CoverageState::complete);
    OpensslState os_name;
    CHECK(ends_partial(run([&](Emitter& out) {
        CHECK_FALSE(parse_openssl_cnf("[" + std::string(kMaxProtoMetaBytes + 1, 's') + "]\n", ctx("a", "b", Family::tls, "p"), os_name, out, nullptr));
    })));

    // A keyfile with more than 64 section headers is not handed to the INI reader.
    std::string headers = "[802-1x]\neap=tls\nca-cert=/etc/ca.pem\n";
    for (std::size_t i = 1; i < kMaxIniSections; ++i)
        headers += "[extra" + std::to_string(i) + "]\nx=1\n";
    const auto nm_ok = run([&](Emitter& out) {
        REQUIRE(parse_nm_keyfile(headers, ctx("linux.networkmanager", "networkmanager", Family::tls, "/etc/NM/#1"), out));
    });
    CHECK(nm_ok.end.state() == CoverageState::complete);
    CHECK(nm_ok.rows.size() == 2);
    headers += "[one_too_many]\n";
    const auto nm = run([&](Emitter& out) {
        REQUIRE(parse_nm_keyfile(headers, ctx("linux.networkmanager", "networkmanager", Family::tls, "/etc/NM/#1"), out));
    });
    CHECK(ends_partial(nm));
    CHECK(nm.rows.empty()); // this file was not read
    const auto nm_long = run([&](Emitter& out) {
        REQUIRE(parse_nm_keyfile("[" + std::string(kMaxProtoMetaBytes + 1, 'k') + "]\n", ctx("a", "b", Family::tls, "p"), out));
    });
    CHECK(ends_partial(nm_long));
}

TEST_CASE("protocols ipsec: a sink that returns false stops these parsers", "[protocols][ipsec]") {
    std::size_t seen = 0;
    ParseEnd end;
    const RowSink sink = [&](const Row&) { return ++seen < 1; };
    Emitter out(sink, end);
    CHECK_FALSE(parse_openvpn_conf("tls-version-min 1.2\ncipher AES\n", ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/a.conf"), out));
    CHECK(seen == 1);
}

TEST_CASE("protocols ipsec: an ipsec.conf include is lexical, so the conn in force crosses it in both directions",
          "[protocols][ipsec]") {
    const auto f = ctx("linux.ipsec_conf", "ipsec.conf", Family::ipsec, "/etc/ipsec.conf");
    const std::map<std::string, std::string> files = {
        {"/etc/ipsec.d/more.conf", "    ike=aes256-sha256-modp2048\n    leftcert=host.pem\n"}, // continues `conn a`
        {"/etc/ipsec.d/open.conf", "conn b\n    esp=aes256gcm16\n"},                             // opens `conn b`
    };
    const IncludeFn inc = [&files](std::string_view pattern, const IncludeParse& one) {
        const auto it = files.find(std::string(pattern));
        return it == files.end() ? true : one(it->second, it->first);
    };
    // A conn continued in an included file keeps its lines under that conn; a conn opened in an included file
    // scopes the lines after it in the including file.
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_ipsec_conf("conn a\ninclude /etc/ipsec.d/more.conf\ninclude /etc/ipsec.d/open.conf\n    ike=aes128-sha1\n",
                                 f, out, inc));
    });
    CHECK(r.end.state() == CoverageState::complete);
    REQUIRE(r.rows.size() == 4);
    CHECK(S(r.rows[0]).scope == "conn:a");
    CHECK(S(r.rows[0]).key == "ike");
    CHECK(S(r.rows[0]).locator == "/etc/ipsec.d/more.conf:1"); // read from the included file
    CHECK(B(r.rows[1]).scope == "conn:a");
    CHECK(B(r.rows[1]).ref == "/etc/ipsec.d/certs/host.pem");
    CHECK(S(r.rows[2]).scope == "conn:b");
    CHECK(S(r.rows[2]).key == "esp");
    CHECK(S(r.rows[3]).scope == "conn:b"); // the including file's own line, after the include that opened conn b
    CHECK(S(r.rows[3]).value == "aes128-sha1");

    // the control: the same included file under no conn at all gives no row (the lines are not in any conn)
    const auto none = run([&](Emitter& out) {
        REQUIRE(parse_ipsec_conf("include /etc/ipsec.d/more.conf\n", f, out, inc));
    });
    CHECK(none.rows.empty());
}

TEST_CASE("protocols ipsec: a wpa_supplicant network block left open at the end of the file ends the source partial",
          "[protocols][ipsec]") {
    const auto f = ctx("linux.wpa_supplicant", "wpa_supplicant", Family::tls, "/etc/wpa_supplicant/wpa_supplicant.conf");
    const auto open = run([&](Emitter& out) {
        REQUIRE(parse_wpa_supplicant("network={\n    key_mgmt=WPA-EAP\n    eap=TLS\n", f, out)); // no closing brace
    });
    CHECK(open.rows.size() == 2); // what was read is kept
    CHECK(open.end.state() == CoverageState::partial);
    CHECK(open.end.reason() == reason::malformed_config);

    // the control: the same block closed ends complete
    const auto closed = run([&](Emitter& out) {
        REQUIRE(parse_wpa_supplicant("network={\n    key_mgmt=WPA-EAP\n    eap=TLS\n}\n", f, out));
    });
    CHECK(closed.rows.size() == 2);
    CHECK(closed.end.state() == CoverageState::complete);
}

TEST_CASE("protocols ipsec: a WLAN or wired profile with a DOCTYPE or an entity is refused, never expanded",
          "[protocols][ipsec]") {
    const std::string entity = "<!DOCTYPE WLANProfile [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>";
    const std::string internal = "<!DOCTYPE WLANProfile [<!ENTITY y \"EXPANDED-IN-A-ROW\">]>";
    const std::string unused = "<!DOCTYPE WLANProfile [<!ENTITY z \"UNUSED\">]>";
    // Each fixture references only the entity it declares, so libxml2 parses the document and the DOCTYPE clause is
    // what refuses it (a reference to an undeclared entity fails the parse first and never reaches the clause); the
    // third has a DOCTYPE and no reference at all, the shape of the IIS case.
    struct Fixture {
        std::string doctype;
        std::string ref;
    };
    const Fixture fixtures[] = {{entity, "&x;"}, {internal, "&y;"}, {unused, ""}};
    struct Profile {
        const char* id;
        const char* impl;
        const char* tag;
    };
    for (const Profile& p : {Profile{"win.wlan", "wlansvc", "WLANProfile"}, Profile{"win.dot3", "dot3svc", "LANProfile"}}) {
        for (const auto& [doctype, ref] : fixtures) {
            const std::string xml = std::string("<?xml version=\"1.0\"?>") + doctype + "<" + p.tag +
                                    "><EapMethod><Type>13</Type></EapMethod>" + ref + "</" + p.tag + ">";
            INFO(p.id << " " << doctype);
            const auto r = run([&](Emitter& out) {
                REQUIRE(parse_eap_profile_xml(xml, ctx(p.id, p.impl, Family::tls, "C:\\ProgramData\\p.xml"), out));
            });
            CHECK(r.rows.empty()); // nothing of a document with a DTD is read
            CHECK(r.end.state() == CoverageState::partial);
            CHECK(r.end.reason() == reason::malformed_xml);
            CHECK(everything(r).find("EXPANDED-IN-A-ROW") == std::string::npos);
            CHECK(everything(r).find("root:") == std::string::npos);
        }
    }
    // the control: the same profile without a DOCTYPE is read
    const auto ok = run([&](Emitter& out) {
        REQUIRE(parse_eap_profile_xml("<WLANProfile><EapMethod><Type>13</Type></EapMethod></WLANProfile>",
                                      ctx("win.wlan", "wlansvc", Family::tls, "p.xml"), out));
    });
    CHECK(ok.rows.size() == 1);
    CHECK(ok.end.state() == CoverageState::complete);
}

TEST_CASE("protocols openvpn: a remote inside a connection block gives the client role, a key block reaches no row",
          "[protocols][openvpn]") {
    const std::string text = "<connection>\nremote vpn.example.com 1194\n<key>\nS3CRET-nested\n</key>\n</connection>\n"
                             "<key>\nS3CRET-inline\n</key>\ntls-version-min 1.2\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_openvpn_conf(text, ctx("linux.openvpn", "openvpn", Family::tls, "/etc/openvpn/a.conf"), out));
    });
    REQUIRE(r.rows.size() == 1);
    CHECK(S(r.rows[0]).role == Role::client);
    CHECK(r.end.state() == CoverageState::complete);
    CHECK(format_row(r.rows[0]).find("S3CRET") == std::string::npos);
}

TEST_CASE("protocols ipsec: a certificate list is split at commas first, one row per piece", "[protocols][ipsec]") {
    const auto swanctl = [](const std::string& value) {
        SwanctlState st;
        st.root = "/etc/swanctl";
        return run([&](Emitter& out) {
            REQUIRE(parse_swanctl_conf("connections {\n c {\n local {\n certs = " + value + "\n }\n }\n}\n",
                                       ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/swanctl/swanctl.conf"), st, out, nullptr));
        });
    };
    const auto ipsec = [](const std::string& key, const std::string& value) {
        return run([&](Emitter& out) {
            REQUIRE(parse_ipsec_conf("conn a\n  " + key + "=" + value + "\n",
                                     ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/ipsec.conf"), out, nullptr));
        });
    };
    const auto refs = [](const Run& r) {
        std::vector<std::string> out;
        for (const auto& row : r.rows)
            out.push_back(B(row).ref);
        return out;
    };
    using Refs = std::vector<std::string>;
    for (const bool sw : {true, false}) {
        INFO(sw);
        const auto read = [&](const std::string& v) { return sw ? swanctl(v) : ipsec("leftcert", v); };
        const std::string dir = sw ? "/etc/swanctl/x509/" : "/etc/ipsec.d/certs/";
        // three pieces, an empty element dropped, a selector that names no file
        const auto three = read("a.pem, ,b.pem,%smartcard1");
        CHECK(refs(three) == Refs{dir + "a.pem", dir + "b.pem", "%smartcard1"});
        CHECK(B(three.rows.back()).resolve == Resolve::unsupported_ref);
        CHECK(three.end.state() == CoverageState::complete);
        // one URI that holds a comma is one row, read whole
        const auto uri = read("pkcs11:object=a,b");
        CHECK(refs(uri) == Refs{"pkcs11:"});
        CHECK(uri.end.state() == CoverageState::complete);
        // a later piece holding a slash is a reference of its own: one row, and the gap is named
        const auto slashed = read("pkcs11:object=a,sub/b");
        CHECK(refs(slashed) == Refs{"pkcs11:"});
        CHECK(slashed.end.reason() == reason::unsupported_layout);
        // a path leads a cut reference: one row that shows nothing, and the gap is named
        const auto led = read("a.pem, data:MIIBsecret");
        CHECK(refs(led) == Refs{"-"});
        CHECK(B(led.rows[0]).resolve == Resolve::unsupported_ref);
        CHECK(led.end.reason() == reason::unsupported_layout);
        CHECK(everything(led).find("MIIB") == std::string::npos);
        // the bound of one list
        std::string list = "c0.pem";
        for (std::size_t i = 1; i < kMaxPendingRefs; ++i)
            list += ",c" + std::to_string(i) + ".pem";
        const auto at = read(list);
        CHECK(at.rows.size() == kMaxPendingRefs);
        CHECK(at.end.state() == CoverageState::complete);
        const auto past = read(list + ",over.pem");
        CHECK(past.rows.size() == kMaxPendingRefs);
        CHECK(past.end.reason() == reason::block_ref_cap);
    }
    CHECK(refs(ipsec("leftcert2", "a.pem,b.pem")) == Refs{"/etc/ipsec.d/certs/a.pem", "/etc/ipsec.d/certs/b.pem"});
}

TEST_CASE("protocols ipsec: rightcert is read as a trust anchor beside the presented leftcert", "[protocols][ipsec]") {
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_ipsec_conf("conn a\n  leftcert=a.pem\n  rightcert=b.pem\n  rightcert2=c.pem\n",
                                 ctx("linux.strongswan", "strongswan", Family::ipsec, "/etc/ipsec.conf"), out, nullptr));
    });
    REQUIRE(r.rows.size() == 3);
    CHECK(B(r.rows[0]).use == Use::presented);
    CHECK(B(r.rows[1]).use == Use::trust_anchor);
    CHECK(B(r.rows[1]).ref == "/etc/ipsec.d/certs/b.pem");
    CHECK(B(r.rows[2]).use == Use::trust_anchor);
}
