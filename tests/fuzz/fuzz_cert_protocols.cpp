// libFuzzer harness for the configuration parsers of the certificates `protocols` action (ADR-3010):
// protocols_parsers_{servers,tls,ssh,ipsec}.hpp. The files are the host's own configuration, but a local account can
// write several of them.
//
// The first input byte modulo 16 picks the parser (0 nginx, 1 Apache, 2 java.security, 3 swanctl, 4 ipsec.conf,
// 5 OpenVPN, 6 NetworkManager, 7 wpa_supplicant, 8 ssh config, 9 IIS XML, 10 EAP profile XML, 11 openssl.cnf, 12 GnuTLS,
// 13 the crypto-policies policy name, 14 its opensslcnf back-end, 15 its nss back-end), the rest is the file.
// openssl.cnf follows up to four includes, each handed the same file; no other include is followed.
//
// What must hold (the harness aborts otherwise): every field of an emitted row is within its bound; an end that is not
// complete names a reason of the closed table; a second parse gives the same rows and end; and a sink that refuses the
// first row is not called again.
//
// Links libxml2 (the two XML parsers). Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh (keep the two
// in sync); its sources are in the path filters of both cflite workflows and its row is in the targets table of
// .clusterfuzzlite/README.md.

#include "../../agents/plugins/certificates/src/protocols_parsers_ipsec.hpp"
#include "../../agents/plugins/certificates/src/protocols_parsers_ssh.hpp"
#include "../../agents/plugins/certificates/src/protocols_parsers_tls.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace pr = yuzu::certificates_protocols;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

void bounded(const pr::Row& row) {
    if (const auto* s = std::get_if<pr::Setting>(&row)) {
        require(s->value.size() <= pr::kMaxProtoValueBytes);
        require(s->locator.size() <= pr::kMaxProtoMetaBytes && s->scope.size() <= pr::kMaxProtoMetaBytes &&
                s->key.size() <= pr::kMaxProtoMetaBytes);
    } else {
        const auto& b = std::get<pr::Binding>(row);
        require(b.ref.size() <= pr::kMaxProtoValueBytes);
        require(b.locator.size() <= pr::kMaxProtoMetaBytes && b.scope.size() <= pr::kMaxProtoMetaBytes &&
                b.endpoint.size() <= pr::kMaxProtoMetaBytes);
    }
    require(pr::format_row(row).size() <= pr::kMaxProtoRowBytes);
}

void parse(unsigned which, std::string_view text, pr::Emitter& out) {
    const pr::FileCtx f{"fuzz", "fuzz", pr::Family::tls, "/etc/fuzz/fuzz.conf"};
    switch (which) {
    case 0: {
        pr::NginxState st;
        st.conf_prefix = "/etc/fuzz";
        (void)pr::parse_nginx_conf(text, f, st, out, {});
        break;
    }
    case 1: {
        pr::ApacheState st;
        st.server_root = "/etc/fuzz";
        (void)pr::parse_apache_conf(text, f, st, out, {});
        break;
    }
    case 2:
        (void)pr::parse_java_security(text, f, out);
        break;
    case 3: {
        pr::SwanctlState st;
        st.root = "/etc/fuzz";
        (void)pr::parse_swanctl_conf(text, f, st, out, {});
        break;
    }
    case 4:
        (void)pr::parse_ipsec_conf(text, f, out, {});
        break;
    case 5:
        (void)pr::parse_openvpn_conf(text, f, out);
        break;
    case 6:
        (void)pr::parse_nm_keyfile(text, f, out);
        break;
    case 7:
        (void)pr::parse_wpa_supplicant(text, f, out);
        break;
    case 8: {
        pr::SshState st;
        (void)pr::parse_ssh_config(text, f, st, out, {});
        break;
    }
    case 9:
        (void)pr::parse_iis_application_host(text, f, {}, {}, out);
        break;
    case 10:
        (void)pr::parse_eap_profile_xml(text, f, out);
        break;
    case 11: {
        pr::OpensslState st;
        int follows = 4;
        const pr::IncludeFn inc = [&](std::string_view, const pr::IncludeParse& one) {
            return follows-- <= 0 || one(text, "/etc/fuzz/included.cnf");
        };
        (void)(pr::parse_openssl_cnf(text, f, st, out, inc) && pr::finish_openssl_cnf(f, st, out));
        break;
    }
    case 12:
        (void)pr::parse_gnutls_config(text, f, "gnutls", out);
        break;
    case 13:
        (void)pr::parse_crypto_policy_name(text, f, "policy", out);
        break;
    case 14:
        (void)pr::parse_crypto_policy_opensslcnf(text, f, out);
        break;
    default:
        (void)pr::parse_crypto_policy_nss(text, f, out);
        break;
    }
}

struct Result {
    std::vector<std::string> rows;
    pr::CoverageState state{};
    std::string reasons;
    bool operator==(const Result&) const = default;
};

Result run(unsigned which, std::string_view text) {
    Result r;
    pr::ParseEnd end;
    const pr::RowSink sink = [&](const pr::Row& row) {
        bounded(row);
        r.rows.push_back(pr::format_row(row));
        return true;
    };
    pr::Emitter out(sink, end);
    parse(which, text, out);
    require(end.state() == pr::CoverageState::complete || !end.reason().empty());
    r.state = end.state();
    r.reasons = end.tally.reasons();
    return r;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0)
        return 0;
    const unsigned which = data[0] % 16;
    const std::string_view text(reinterpret_cast<const char*>(data + 1), size - 1);
    const Result first = run(which, text);
    require(first == run(which, text));

    std::size_t calls = 0;
    pr::ParseEnd end;
    const pr::RowSink refusing = [&](const pr::Row&) {
        ++calls;
        return false;
    };
    pr::Emitter out(refusing, end);
    parse(which, text, out);
    require(calls == (first.rows.empty() ? 0u : 1u));
    return 0;
}
