/**
 * test_certificates_protocols_parsers_servers.cpp -- the certificates plugin's common-server parsers: nginx and
 * Apache configuration (nested blocks, include), IIS applicationHost.config joined to HTTP.sys
 * records, and the HTTP.sys, RDP and SQL Server registry records. Portable, no I/O.
 *
 * Fixture provenance: CONSTRUCTED from the vendors' documentation (nginx ngx_http_ssl_module, Apache
 * mod_ssl, IIS configuration reference, HTTP.sys SslBindingInfo, Terminal Server and SQL Server
 * configuration values); none is a capture.
 */
#include <catch2/catch_test_macros.hpp>

#include "protocols_parsers_servers.hpp"

#include <map>
#include <string>
#include <vector>

using namespace yuzu::certificates_protocols;

namespace {
namespace win = yuzu::agent::win;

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

FileCtx ctx(std::string_view id, std::string_view impl, std::string path) {
    return FileCtx{id, impl, Family::tls, std::move(path)};
}

IncludeFn files_inc(const std::map<std::string, std::string>& files, std::vector<std::string>* asked = nullptr) {
    return [&files, asked](std::string_view pattern, const IncludeParse& one) {
        if (asked != nullptr)
            asked->emplace_back(pattern);
        const auto it = files.find(std::string(pattern));
        return it == files.end() ? true : one(it->second, it->first);
    };
}

win::RegValue dword(std::string name, std::uint64_t n) {
    win::RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = 4;
    v.number = n;
    return v;
}
win::RegValue bin(std::string name, std::vector<std::uint8_t> b) {
    win::RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = 3;
    v.bytes = std::move(b);
    return v;
}
win::RegValue sz(std::string name, std::string t) {
    win::RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = 1;
    v.text = std::move(t);
    return v;
}
win::RegKeyValues key(std::string child, std::vector<win::RegValue> values) {
    win::RegKeyValues k;
    k.child = std::move(child);
    k.values = std::move(values);
    return k;
}
/// A value agent-core could not query: not present, with the query's error. ERROR_FILE_NOT_FOUND (2) is
/// absent; ERROR_ACCESS_DENIED (5) is a read that failed.
win::RegValue failed(std::string name, std::uint32_t win_error) {
    win::RegValue v;
    v.name = std::move(name);
    v.win_error = win_error;
    return v;
}
/// A child key agent-core could not open (it has no values).
win::RegKeyValues child_err(std::string child, std::uint32_t win_error) {
    win::RegKeyValues k;
    k.child = std::move(child);
    k.win_error = win_error;
    return k;
}
std::vector<std::uint8_t> sha1_bytes() {
    std::vector<std::uint8_t> b(20);
    for (std::size_t i = 0; i < b.size(); ++i)
        b[i] = static_cast<std::uint8_t>(0xA0 + i);
    return b;
}
const std::string kSha1Hex = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3";

constexpr const char* kNginx =
    "user nginx;\n"
    "events { worker_connections 64; }\n"
    "http {\n"
    "    ssl_protocols TLSv1.2 TLSv1.3;\n"
    "    include /etc/nginx/conf.d/*.conf;\n"
    "    server {\n"
    "        server_name old.example.com;\n"
    "        ssl_protocols TLSv1 TLSv1.1;\n"
    "        ssl_certificate /etc/ssl/old.pem;\n"
    "        ssl_certificate_key /etc/ssl/private/old.key;\n"
    "        listen 443 ssl;\n"
    "    }\n"
    "    server {\n"
    "        listen 8443 ssl http2;\n"
    "        ssl_certificate certs/new.pem;\n"
    "        ssl_trusted_certificate \"/etc/ssl/chain.pem\";\n"
    "    }\n"
    "}\n";
} // namespace

TEST_CASE("protocols servers: nginx scopes each server block and binds the TLSv1 block's certificate",
          "[protocols][servers]") {
    const std::map<std::string, std::string> files = {
        {"/etc/nginx/conf.d/*.conf", "server { listen 9443 ssl; ssl_certificate /etc/ssl/inc.pem; }\n"}};
    std::vector<std::string> asked;
    NginxState st;
    st.conf_prefix = "/etc/nginx";
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto inc = files_inc(files, &asked);
    auto r = run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf(kNginx, f, st, out, inc));
        REQUIRE(finish_nginx_conf(f, st, out));
    });
    CHECK(r.end.state() == CoverageState::complete);
    REQUIRE(asked.size() == 1);

    std::vector<std::string> flat;
    for (const auto& row : r.rows)
        flat.push_back(format_row(row));
    // http-level setting, then the include's server block, then the two servers in file order.
    REQUIRE(r.rows.size() == 7);
    CHECK(S(r.rows[0]).scope == "http");
    CHECK(S(r.rows[0]).value == "TLSv1.2 TLSv1.3");
    CHECK(B(r.rows[1]).scope == "server:1"); // the include's block is the first one the source opens
    CHECK(B(r.rows[1]).ref == "/etc/ssl/inc.pem");
    CHECK(B(r.rows[1]).locator == "/etc/nginx/conf.d/*.conf:1");
    CHECK(B(r.rows[1]).endpoint == "9443");
    // The TLSv1 server: its own scope, its own protocols, a binding at close with the listen as endpoint.
    CHECK(S(r.rows[2]).key == "server_name");
    CHECK(S(r.rows[2]).scope == "server:2");
    CHECK(S(r.rows[3]).key == "ssl_protocols");
    CHECK(S(r.rows[3]).value == "TLSv1 TLSv1.1");
    CHECK(S(r.rows[3]).scope == "server:2");
    CHECK(S(r.rows[3]).source_id == "linux.nginx");
    CHECK(B(r.rows[4]).scope == "server:2");
    CHECK(B(r.rows[4]).ref == "/etc/ssl/old.pem");
    CHECK(B(r.rows[4]).endpoint == "443");
    CHECK(B(r.rows[4]).role == Role::server);
    // The second server sets nothing of its own and http set ssl_protocols: no default row; a relative
    // reference resolves against the nginx prefix.
    CHECK(B(r.rows[5]).ref == "/etc/nginx/certs/new.pem");
    CHECK(B(r.rows[5]).endpoint == "8443");
    CHECK(B(r.rows[6]).ref == "/etc/ssl/chain.pem");
    // A private key directive is never followed and never emitted.
    for (const auto& line : flat) {
        CHECK(line.find("old.key") == std::string::npos);
        CHECK(line.find("private") == std::string::npos);
    }
}

TEST_CASE("protocols servers: a binding says whether the certificate is presented or a trust anchor", "[protocols][servers]") {
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    NginxState st;
    const auto n = run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf("http { server { listen 443 ssl; ssl_certificate a.pem; ssl_client_certificate b.pem; "
                                 "ssl_trusted_certificate c.pem; } }\n",
                                 f, st, out, nullptr));
    });
    REQUIRE(n.rows.size() >= 3);
    CHECK(B(n.rows[0]).use == Use::presented);     // ssl_certificate
    CHECK(B(n.rows[1]).use == Use::trust_anchor);  // ssl_client_certificate
    CHECK(B(n.rows[2]).use == Use::trust_anchor);  // ssl_trusted_certificate

    ApacheState as;
    const auto a = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("SSLCertificateFile /etc/x.pem\nSSLCACertificateFile /etc/ca.pem\n",
                                  ctx("linux.apache", "apache", "/etc/apache2/apache2.conf"), as, out, nullptr));
    });
    REQUIRE(a.rows.size() == 2);
    CHECK(B(a.rows[0]).use == Use::presented);
    CHECK(B(a.rows[1]).use == Use::trust_anchor);

    // Registry-held bindings are the certificate a service presents.
    const auto hs = run([&](Emitter& out) {
        const std::vector<HttpSysRecord> recs = {{"0.0.0.0:443", kSha1Hex, "My", ""}};
        REQUIRE(parse_httpsys(ctx("win.httpsys", "schannel:httpsys", "SYSTEM\\x"), recs, out));
    });
    CHECK(B(hs.rows[0]).use == Use::presented);
}

TEST_CASE("protocols servers: nginx says so when a TLS server never sets ssl_protocols", "[protocols][servers]") {
    NginxState st;
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf("http { server { listen 443 ssl; ssl_certificate $ssl_cert; } }\n", f, st, out, nullptr));
        REQUIRE(finish_nginx_conf(f, st, out));
    });
    REQUIRE(r.rows.size() == 2);
    CHECK(B(r.rows[0]).resolve == Resolve::unsupported_ref); // a variable is not a readable reference
    CHECK(S(r.rows[1]).origin == Origin::default_);
    CHECK(S(r.rows[1]).value == "implementation_default");
    CHECK(S(r.rows[1]).key == "ssl_protocols");
    CHECK(S(r.rows[1]).scope == "http"); // the level that was relied on, not a block
}

TEST_CASE("protocols servers: an unterminated nginx block is a coverage reason, never a complete source",
          "[protocols][servers]") {
    NginxState st;
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    auto r = run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf("http {\n server {\n  ssl_protocols TLSv1;\n", f, st, out, nullptr));
        REQUIRE(finish_nginx_conf(f, st, out));
    });
    CHECK(r.end.state() == CoverageState::partial);
    CHECK(r.end.reason() == reason::malformed_config);

    NginxState st2;
    auto r2 = run([&](Emitter& out) { REQUIRE(parse_nginx_conf("http { } }\n", f, st2, out, nullptr)); });
    CHECK(r2.end.reason() == reason::malformed_config);
}

TEST_CASE("protocols servers: a block's scope is its ordinal in the source, so two included files cannot share one",
          "[protocols][servers]") {
    // Each included file opens its server (and VirtualHost) on its own line 1: a line number would collide.
    const std::map<std::string, std::string> files = {
        {"a.conf", "server { listen 443 ssl; ssl_certificate /a.pem; }\n"},
        {"b.conf", "server { listen 444 ssl; ssl_certificate /b.pem; }\n"}};
    NginxState st;
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto inc = files_inc(files);
    const auto n = run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf("http { include a.conf; include b.conf; }\n", f, st, out, inc));
    });
    REQUIRE(n.rows.size() == 2);
    CHECK(B(n.rows[0]).scope == "server:1");
    CHECK(B(n.rows[0]).ref == "/a.pem");
    CHECK(B(n.rows[1]).scope == "server:2");
    CHECK(B(n.rows[1]).ref == "/b.pem");

    const std::map<std::string, std::string> afiles = {
        {"a.conf", "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol all\nSSLCertificateFile /a.pem\n</VirtualHost>\n"},
        {"b.conf", "<VirtualHost *:444>\nSSLEngine on\nSSLProtocol all\nSSLCertificateFile /b.pem\n</VirtualHost>\n"}};
    ApacheState as;
    const auto af = ctx("linux.apache", "apache", "/etc/apache2/apache2.conf");
    const auto ainc = files_inc(afiles);
    const auto a = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("Include a.conf\nInclude b.conf\n", af, as, out, ainc));
    });
    // setting, binding per host: each binding shares ITS block's scope
    REQUIRE(a.rows.size() == 4);
    CHECK(S(a.rows[0]).scope == "vhost:1");
    CHECK(B(a.rows[1]).scope == "vhost:1");
    CHECK(S(a.rows[2]).scope == "vhost:2");
    CHECK(B(a.rows[3]).scope == "vhost:2");
}

TEST_CASE("protocols servers: a pending nginx binding names the file and line of its own directive",
          "[protocols][servers]") {
    const std::map<std::string, std::string> files = {{"snippets/cert.conf", "\n\nssl_certificate /etc/ssl/s.pem;\n"}};
    NginxState st;
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto inc = files_inc(files);
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_nginx_conf("http {\n server {\n  include snippets/cert.conf;\n  listen 443 ssl;\n }\n}\n", f, st, out, inc));
    });
    REQUIRE(r.rows.size() == 1);
    CHECK(B(r.rows[0]).locator == "snippets/cert.conf:3"); // the snippet, not nginx.conf and not the closing line
    CHECK(B(r.rows[0]).endpoint == "443");                // filled at the close, once listen was seen
    CHECK(B(r.rows[0]).scope == "server:1");
}

TEST_CASE("protocols servers: a pending nginx binding is bounded before it is kept, and a block holds at most 64",
          "[protocols][servers]") {
    // 63 includes inside one open server, each naming a certificate far over the reference bound: what the
    // block retains is the bounded row, never the token.
    std::map<std::string, std::string> files;
    std::string text = "http { server { listen 443 ssl;\n";
    for (int i = 0; i < 63; ++i) {
        const auto name = "c" + std::to_string(i) + ".conf";
        files[name] = "ssl_certificate " + std::string(kMaxProtoValueBytes + 1000, 'p') + ";\n";
        text += "include " + name + ";\n";
    }
    NginxState st;
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto inc = files_inc(files);
    const auto r = run([&](Emitter& out) { REQUIRE(parse_nginx_conf(text, f, st, out, inc)); });
    REQUIRE(st.server.has_value());
    REQUIRE(st.server->refs.size() == 63);
    // Memory is capacity, not size: assigning `-` to a heap string keeps its buffer, so the sum is of what
    // each retained string has allocated (one token is over 16 KiB; a bounded binding is far under 1 KiB).
    std::size_t held = 0;
    for (const auto& b : st.server->refs) {
        CHECK(b.ref == "-");
        CHECK(b.scope.find(";ref_bytes=") != std::string::npos);
        held += b.ref.capacity() + b.scope.capacity() + b.locator.capacity() + b.endpoint.capacity();
    }
    CHECK(held < 63 * 1024);
    CHECK(r.end.state() == CoverageState::partial);
    CHECK(r.end.reason() == reason::value_over_bound);

    // The 65th reference of one block is a named reason and is not kept; the first 64 are.
    std::string many = "http { server { listen 443 ssl;\n";
    for (int i = 0; i < 65; ++i)
        many += "ssl_certificate /c" + std::to_string(i) + ".pem;\n";
    many += "} }\n";
    NginxState st2;
    const auto m = run([&](Emitter& out) { REQUIRE(parse_nginx_conf(many, f, st2, out, nullptr)); });
    CHECK(m.rows.size() == kMaxPendingRefs);
    CHECK(m.end.state() == CoverageState::partial);
    CHECK(m.end.reason() == reason::block_ref_cap);
}

TEST_CASE("protocols servers: nginx and Apache parser state is bounded when captured, and one more ends the source",
          "[protocols][servers]") {
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto ends_partial = [](const Run& r) {
        return r.end.state() == CoverageState::partial && r.end.reason() == reason::config_over_parse_bound;
    };

    // A file of bare `{`: the stack stops at kMaxBlockDepth, not at the file's size.
    NginxState bare;
    bool more = true;
    const auto b = run([&](Emitter& out) { more = parse_nginx_conf(std::string(100000, '{'), f, bare, out, nullptr); });
    CHECK_FALSE(more);
    CHECK(ends_partial(b));
    CHECK(bare.blocks.size() == kMaxBlockDepth);

    // Named blocks nest the same way, and exactly the cap is fine.
    std::string deep;
    for (std::size_t i = 0; i < kMaxBlockDepth; ++i)
        deep += "location /a { ";
    NginxState at;
    const auto ok = run([&](Emitter& out) { REQUIRE(parse_nginx_conf(deep, f, at, out, nullptr)); });
    CHECK(ok.end.state() == CoverageState::complete);
    NginxState over;
    const auto o = run([&](Emitter& out) { CHECK_FALSE(parse_nginx_conf(deep + "location /b { ", f, over, out, nullptr)); });
    CHECK(ends_partial(o));

    // A statement of 2000 words is not held: it is skipped and the source is partial.
    std::string words = "ssl_protocols";
    for (int i = 0; i < 2000; ++i)
        words += " TLSv1.2";
    NginxState st_words;
    const auto w = run([&](Emitter& out) { CHECK(parse_nginx_conf(words + ";\n", f, st_words, out, nullptr)); });
    CHECK(ends_partial(w));
    NginxState st_fit;
    std::string fit = "ssl_protocols";
    for (std::size_t i = 1; i < kMaxStatementWords; ++i)
        fit += " TLSv1.2";
    const auto wf = run([&](Emitter& out) { REQUIRE(parse_nginx_conf(fit + ";\n", f, st_fit, out, nullptr)); });
    CHECK(wf.end.state() == CoverageState::complete);

    // A name kept (a block name, the first listen argument) over kMaxProtoMetaBytes ends the source.
    NginxState st_name;
    const auto n = run([&](Emitter& out) {
        CHECK_FALSE(parse_nginx_conf(std::string(kMaxProtoMetaBytes + 1, 'n') + " {\n}\n", f, st_name, out, nullptr));
    });
    CHECK(ends_partial(n));
    NginxState st_listen;
    const auto l = run([&](Emitter& out) {
        CHECK_FALSE(parse_nginx_conf("server { listen " + std::string(kMaxProtoMetaBytes + 1, '1') + " ssl; }\n", f, st_listen, out, nullptr));
    });
    CHECK(ends_partial(l));

    // Apache: a file of open sections stops at the cap; a section name or a VirtualHost endpoint too long ends it.
    const auto af = ctx("linux.apache", "apache", "/etc/apache2/apache2.conf");
    std::string sections;
    for (int i = 0; i < 100; ++i)
        sections += "<IfModule m>\n";
    ApacheState as;
    const auto a = run([&](Emitter& out) { CHECK_FALSE(parse_apache_conf(sections, af, as, out, nullptr)); });
    CHECK(ends_partial(a));
    CHECK(as.sections.size() == kMaxBlockDepth);
    ApacheState as_name;
    CHECK(ends_partial(run([&](Emitter& out) {
        CHECK_FALSE(parse_apache_conf("<" + std::string(kMaxProtoMetaBytes + 1, 'x') + ">\n", af, as_name, out, nullptr));
    })));
    ApacheState as_end;
    CHECK(ends_partial(run([&](Emitter& out) {
        CHECK_FALSE(parse_apache_conf("<VirtualHost " + std::string(kMaxProtoMetaBytes + 1, 'h') + ">\n", af, as_end, out, nullptr));
    })));
}

TEST_CASE("protocols servers: the default ssl_protocols row is decided from the whole source, at the outer level",
          "[protocols][servers]") {
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto rows_of = [&](const std::string& text, const std::map<std::string, std::string>& files) {
        NginxState st;
        const auto inc = files_inc(files);
        return run([&](Emitter& out) {
            REQUIRE(parse_nginx_conf(text, f, st, out, inc));
            REQUIRE(finish_nginx_conf(f, st, out));
        });
    };
    const auto defaults = [](const Run& r) {
        std::size_t n = 0;
        for (const auto& row : r.rows)
            if (const auto* s = std::get_if<Setting>(&row); s != nullptr && s->origin == Origin::default_)
                ++n;
        return n;
    };
    // The http-level directive AFTER the TLS block: still set for it.
    CHECK(defaults(rows_of("http { server { listen 443 ssl; } ssl_protocols TLSv1.2; }\n", {})) == 0);
    // ...and in a later include.
    CHECK(defaults(rows_of("http { server { listen 443 ssl; } include later.conf; }\n", {{"later.conf", "ssl_protocols TLSv1.2;\n"}})) == 0);
    // Set nowhere: exactly one row, at the level, however many blocks relied on it.
    const auto none = rows_of("http { server { listen 443 ssl; } server { listen 444 ssl; } }\n", {});
    REQUIRE(defaults(none) == 1);
    CHECK(S(none.rows[0]).scope == "http");
    CHECK(S(none.rows[0]).locator == "/etc/nginx/nginx.conf");
    // A level with no TLS block asks for nothing; a block with its own directive relies on nothing.
    CHECK(defaults(rows_of("http { server { listen 80; } server { listen 443 ssl; ssl_protocols TLSv1.3; } }\n", {})) == 0);
    // Levels are separate: a stream block is not covered by an http directive.
    const auto mixed = rows_of("http { ssl_protocols TLSv1.2; }\nstream { server { listen 853 ssl; } }\n", {});
    REQUIRE(defaults(mixed) == 1);
    CHECK(S(mixed.rows[1]).scope == "stream");

    // Apache: the global directive after, or in a later file, covers the TLS host; set nowhere is one `global` row.
    const auto af = ctx("linux.apache", "apache", "/etc/apache2/apache2.conf");
    const auto apache = [&](const std::string& text, const std::map<std::string, std::string>& files) {
        ApacheState st;
        const auto inc = files_inc(files);
        return run([&](Emitter& out) {
            REQUIRE(parse_apache_conf(text, af, st, out, inc));
            REQUIRE(finish_apache_conf(af, st, out));
        });
    };
    CHECK(defaults(apache("<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\nSSLProtocol all\n", {})) == 0);
    CHECK(defaults(apache("<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\nInclude z.conf\n", {{"z.conf", "SSLProtocol all\n"}})) == 0);
    const auto a_none = apache("<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n<VirtualHost *:444>\nSSLEngine on\n</VirtualHost>\n", {});
    REQUIRE(defaults(a_none) == 1);
    CHECK(S(a_none.rows[0]).scope == "global");
}

TEST_CASE("protocols servers: a relative Apache Include resolves against the ServerRoot in force at its line",
          "[protocols][servers]") {
    const std::map<std::string, std::string> files = {
        {"/etc/httpd/first.conf", "SSLCipherSuite HIGH\n"}, {"/new/root/second.conf", "SSLCipherSuite MEDIUM\n"}};
    std::vector<std::string> asked;
    ApacheState st;
    st.server_root = "/etc/httpd"; // the leg's seed
    const auto inc = files_inc(files, &asked);
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("Include first.conf\nServerRoot \"/new/root\"\nInclude second.conf\nIncludeOptional /abs/x.conf\n",
                                  ctx("linux.apache", "apache", "/etc/httpd/conf/httpd.conf"), st, out, inc));
    });
    CHECK(asked == std::vector<std::string>{"/etc/httpd/first.conf", "/new/root/second.conf", "/abs/x.conf"});
    REQUIRE(r.rows.size() == 2);
    CHECK(S(r.rows[0]).value == "HIGH");
    CHECK(S(r.rows[1]).value == "MEDIUM"); // read under the new root: the policy does not vanish
}

TEST_CASE("protocols servers: Apache scopes VirtualHosts, follows Include and keeps the minus and plus forms",
          "[protocols][servers]") {
    const std::string conf =
        "ServerRoot \"/etc/httpd\"\n"
        "SSLProtocol all -SSLv3\n"
        "<IfModule ssl_module>\n"
        "Include conf.d/ssl.conf\n"
        "</IfModule>\n"
        "<VirtualHost *:443>\n"
        "  SSLEngine on\n"
        "  SSLProtocol +TLSv1 +TLSv1.1 \\\n"
        "      +TLSv1.2\n"
        "  SSLCertificateFile \"conf/certs/a.pem\"\n"
        "  SSLCertificateKeyFile /etc/pki/private/a.key\n"
        "  SSLCACertificateFile /etc/pki/ca.pem\n"
        "</VirtualHost>\n"
        "<VirtualHost *:8443>\n"
        "  SSLEngine on\n"
        "  SSLCertificateFile /x.pem\n"
        "</VirtualHost>\n";
    const std::map<std::string, std::string> files = {{"/etc/httpd/conf.d/ssl.conf", "SSLHonorCipherOrder on\nSSLCipherSuite HIGH:!aNULL\n"}};
    ApacheState st;
    const auto f = ctx("linux.apache", "apache", "/etc/httpd/conf/httpd.conf");
    const auto inc = files_inc(files);
    auto r = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf(conf, f, st, out, inc));
        REQUIRE(finish_apache_conf(f, st, out));
    });
    CHECK(r.end.state() == CoverageState::complete);
    REQUIRE(r.rows.size() == 7);
    CHECK(S(r.rows[0]).scope == "global");
    CHECK(S(r.rows[0]).value == "all -SSLv3");
    CHECK(S(r.rows[1]).key == "sslhonorcipherorder");
    CHECK(S(r.rows[1]).locator == "/etc/httpd/conf.d/ssl.conf:1");
    CHECK(S(r.rows[3]).scope == "vhost:1");
    CHECK(S(r.rows[3]).value == "+TLSv1 +TLSv1.1 +TLSv1.2");
    CHECK(B(r.rows[4]).scope == "vhost:1");
    CHECK(B(r.rows[4]).endpoint == "*:443");
    CHECK(B(r.rows[4]).ref == "/etc/httpd/conf/certs/a.pem");
    CHECK(B(r.rows[5]).ref == "/etc/pki/ca.pem");
    CHECK(B(r.rows[6]).scope == "vhost:2");
    CHECK(B(r.rows[6]).ref == "/x.pem");
    for (const auto& row : r.rows)
        if (std::holds_alternative<Binding>(row))
            CHECK(B(row).ref.find(".key") == std::string::npos);
}

TEST_CASE("protocols servers: an Apache TLS host that never sets SSLProtocol gets one default row and a bad close is malformed",
          "[protocols][servers]") {
    ApacheState st;
    const auto f = ctx("linux.apache", "apache", "/etc/apache2/apache2.conf");
    auto r = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n", f, st, out, nullptr));
        REQUIRE(finish_apache_conf(f, st, out));
    });
    REQUIRE(r.rows.size() == 1);
    CHECK(S(r.rows[0]).origin == Origin::default_);
    CHECK(S(r.rows[0]).scope == "global"); // the level that was relied on, not a block

    ApacheState st2;
    auto r2 = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("<VirtualHost *:443>\n</Directory>\n", f, st2, out, nullptr));
        REQUIRE(finish_apache_conf(f, st2, out));
    });
    CHECK(r2.end.reason() == reason::malformed_config);
}

TEST_CASE("protocols servers: IIS https bindings join HTTP.sys records by endpoint", "[protocols][servers]") {
    const std::vector<win::RegKeyValues> ip_kids = {
        key("0.0.0.0:443", {bin("SslCertHash", sha1_bytes()), sz("SslCertStoreName", "MY"), bin("AppId", {1, 2, 3, 4})}),
        key("10.0.0.5:8443", {bin("SslCertHash", std::vector<std::uint8_t>(20, 0x11)), sz("SslCertStoreName", "WebHosting")})};
    const std::vector<win::RegKeyValues> sni_kids = {
        key("shop.example.com:443", {bin("SslCertHash", std::vector<std::uint8_t>(20, 0x22)), sz("SslCertStoreName", "MY")})};
    const auto ip = read_httpsys_records(ip_kids);
    const auto sni = read_httpsys_records(sni_kids);

    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<configuration><system.applicationHost>\n"
        // Seeded secrets: an application pool identity and a virtual directory's credentials must reach no row.
        "<applicationPools><add name=\"DefaultAppPool\"><processModel identityType=\"SpecificUser\" userName=\"svc-pool\" "
        "password=\"S3CRET-pool\" /></add></applicationPools>\n"
        "<sites>\n"
        "<site name=\"Default Web Site\" id=\"1\"><bindings>\n"
        "<binding protocol=\"http\" bindingInformation=\"*:80:\" />\n"
        "<binding protocol=\"https\" bindingInformation=\"*:443:\" sslFlags=\"0\" />\n"
        "</bindings><application path=\"/\"><virtualDirectory path=\"/\" physicalPath=\"C:\\inetpub\" userName=\"svc-vdir\" "
        "password=\"S3CRET-vdir\" /></application></site>\n"
        "<site name=\"Shop\" id=\"2\"><bindings>\n"
        "<binding protocol=\"https\" bindingInformation=\"*:443:shop.example.com\" sslFlags=\"1\" />\n"
        "<binding protocol=\"https\" bindingInformation=\"10.0.0.5:8443:\" />\n"
        "<binding protocol=\"https\" bindingInformation=\"*:9999:\" />\n"
        "</bindings></site></sites></system.applicationHost></configuration>\n";
    const auto f = ctx("win.iis", "schannel:iis", "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config");
    const auto r = run([&](Emitter& out) { REQUIRE(parse_iis_application_host(xml, f, ip, sni, out)); });
    CHECK(r.end.state() == CoverageState::complete);
    REQUIRE(r.rows.size() == 4);
    CHECK(B(r.rows[0]).ref == kSha1Hex);
    CHECK(B(r.rows[0]).ref_kind == RefKind::sha1);
    CHECK(B(r.rows[0]).scope == "site=Default Web Site;store=MY;httpsys=0.0.0.0:443");
    CHECK(B(r.rows[0]).implementation == "schannel:iis");
    CHECK(B(r.rows[1]).ref == std::string(40, '2'));
    CHECK(B(r.rows[1]).endpoint == "*:443:shop.example.com");
    CHECK(B(r.rows[2]).ref == std::string(40, '1'));
    CHECK(B(r.rows[2]).scope.find("store=WebHosting") != std::string::npos);
    CHECK(B(r.rows[3]).ref_kind == RefKind::none); // no HTTP.sys record for :9999
    CHECK(B(r.rows[3]).ref == "-");
    // The seeded passwords and the identities that go with them reach no field of any row.
    for (const auto& row : r.rows) {
        const auto& b = B(row);
        const auto all = format_row(row) + b.scope + b.endpoint + b.ref + b.locator;
        for (const auto* secret : {"S3CRET", "svc-pool", "svc-vdir"})
            CHECK(all.find(secret) == std::string::npos);
    }
}

TEST_CASE("protocols servers: an XML locator line past 65535 is the real line", "[protocols][servers]") {
    // libxml2 stores a node's line in 16 bits unless XML_PARSE_BIG_LINES is set.
    const std::string xml = "<configuration><system.applicationHost><sites><site name=\"S\"><bindings>\n" +
                            std::string(70000, '\n') +
                            "<binding protocol=\"https\" bindingInformation=\"*:443:\" />\n</bindings></site></sites>"
                            "</system.applicationHost></configuration>\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_iis_application_host(xml, ctx("win.iis", "schannel:iis", "C:\\cfg"), {}, {}, out));
    });
    REQUIRE(r.rows.size() == 1);
    // The binding is on line 70002. With BIG_LINES libxml2 reads a big line from a neighbouring text node, which
    // ends one line later: the locator is within one line of the real one instead of clamped at 65535.
    const auto& loc = B(r.rows[0]).locator;
    REQUIRE(loc.starts_with("C:\\cfg:"));
    const auto line = std::stoul(loc.substr(loc.rfind(':') + 1));
    CHECK(line >= 70002);
    CHECK(line <= 70003);
}

TEST_CASE("protocols servers: malformed or hostile XML is a coverage reason, never a partial success", "[protocols][servers]") {
    const auto f = ctx("win.iis", "schannel:iis", "applicationHost.config");
    const auto bad = run([&](Emitter& out) { REQUIRE(parse_iis_application_host("<configuration><sites>", f, {}, {}, out)); });
    CHECK(bad.rows.empty());
    CHECK(bad.end.state() == CoverageState::partial);
    CHECK(bad.end.reason() == reason::malformed_xml);

    const auto dtd = run([&](Emitter& out) {
        REQUIRE(parse_iis_application_host("<?xml version=\"1.0\"?><!DOCTYPE c [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><configuration/>",
                                           f, {}, {}, out));
    });
    CHECK(dtd.end.reason() == reason::malformed_xml);

    const auto wrong = run([&](Emitter& out) { REQUIRE(parse_iis_application_host("<other/>", f, {}, {}, out)); });
    CHECK(wrong.end.reason() == reason::malformed_xml);

    const std::string big = "<configuration>" + std::string(kMaxXmlBytes, ' ') + "</configuration>";
    const auto over = run([&](Emitter& out) { REQUIRE(parse_iis_application_host(big, f, {}, {}, out)); });
    CHECK(over.end.reason() == reason::config_over_parse_bound);
}

TEST_CASE("protocols servers: HTTP.sys records become sha1 bindings carrying their store", "[protocols][servers]") {
    const std::vector<win::RegKeyValues> kids = {
        key("[::]:443", {bin("SslCertHash", sha1_bytes()), sz("SslCertStoreName", "MY"), bin("AppId", {0xAB, 0xCD})}),
        key("0.0.0.0:444", {bin("SslCertHash", {1, 2, 3}), sz("SslCertStoreName", "MY")})};
    const auto f = ctx("win.httpsys", "schannel:httpsys", "SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\SslBindingInfo");
    const auto recs = read_httpsys_records(kids);
    const auto r = run([&](Emitter& out) { REQUIRE(parse_httpsys(f, recs, out)); });
    REQUIRE(r.rows.size() == 2);
    CHECK(B(r.rows[0]).endpoint == "[::]:443");
    CHECK(B(r.rows[0]).scope == "store=MY;appid=abcd");
    CHECK(B(r.rows[0]).ref == kSha1Hex);
    CHECK(B(r.rows[1]).ref_kind == RefKind::none); // a hash that is not 20 bytes is not a reference
}

TEST_CASE("protocols servers: RDP and SQL Server records", "[protocols][servers]") {
    const auto rdp = run([&](Emitter& out) {
        REQUIRE(parse_rdp(ctx("win.rdp", "schannel:rdp", "SYSTEM\\x\\RDP-Tcp"),
                          key("", {dword("SecurityLayer", 2), dword("UserAuthentication", 1), bin("SSLCertificateSHA1Hash", sha1_bytes())}), out));
    });
    REQUIRE(rdp.rows.size() == 4);
    CHECK(S(rdp.rows[0]).value == "tls");
    CHECK(S(rdp.rows[1]).origin == Origin::default_); // MinEncryptionLevel absent
    CHECK(S(rdp.rows[2]).value == "yes");
    CHECK(B(rdp.rows[3]).ref == kSha1Hex);
    CHECK(B(rdp.rows[3]).scope == "store=Remote Desktop");

    const auto sql = run([&](Emitter& out) {
        REQUIRE(parse_sql_server(ctx("win.sqlserver", "schannel:sqlserver", "SOFTWARE\\x\\MSSQL16.MSSQLSERVER\\MSSQLServer\\SuperSocketNetLib"),
                                 "MSSQL16.MSSQLSERVER", key("", {dword("ForceEncryption", 1), sz("Certificate", kSha1Hex)}), out));
    });
    REQUIRE(sql.rows.size() == 2);
    CHECK(S(sql.rows[0]).value == "yes");
    CHECK(S(sql.rows[0]).scope == "instance=MSSQL16.MSSQLSERVER");
    CHECK(B(sql.rows[1]).ref == kSha1Hex);

    const auto none = run([&](Emitter& out) {
        REQUIRE(parse_sql_server(ctx("win.sqlserver", "schannel:sqlserver", "k"), "MSSQLSERVER", key("", {sz("Certificate", "not a thumbprint")}), out));
    });
    REQUIRE(none.rows.size() == 2); // ForceEncryption default, and a hash that is not a SHA-1 is an unresolvable binding
    CHECK(S(none.rows[0]).origin == Origin::default_);
    CHECK(B(none.rows[1]).ref_kind == RefKind::none);
    CHECK(B(none.rows[1]).resolve == Resolve::unsupported_ref);
    CHECK(none.end.state() == CoverageState::complete);
}

TEST_CASE("protocols servers: a value or key that could not be read is never a default or a no-certificate binding",
          "[protocols][servers]") {
    const auto ACCESS_DENIED = 5U;
    const auto NOT_FOUND = 2U;
    const auto count = [](const Run& r, Origin o) {
        std::size_t n = 0;
        for (const auto& row : r.rows)
            if (const auto* s = std::get_if<Setting>(&row); s != nullptr && s->origin == o)
                ++n;
        return n;
    };
    const auto bindings = [](const Run& r) {
        std::size_t n = 0;
        for (const auto& row : r.rows)
            n += std::holds_alternative<Binding>(row) ? 1 : 0;
        return n;
    };

    // RDP: a refused SecurityLayer is unreadable; the same value absent (2) is the default.
    const auto rdp = ctx("win.rdp", "schannel:rdp", "SYSTEM\\x\\RDP-Tcp");
    const auto r1 = run([&](Emitter& out) {
        REQUIRE(parse_rdp(rdp, key("", {failed("SecurityLayer", ACCESS_DENIED), failed("MinEncryptionLevel", NOT_FOUND),
                                         dword("UserAuthentication", 1), failed("SSLCertificateSHA1Hash", ACCESS_DENIED)}), out));
    });
    REQUIRE(r1.rows.size() == 3); // no binding for an unreadable hash
    CHECK(S(r1.rows[0]).value == "unreadable");
    CHECK(S(r1.rows[0]).origin == Origin::unknown);
    CHECK(S(r1.rows[1]).origin == Origin::default_); // 2 is absence
    CHECK(count(r1, Origin::default_) == 1);
    CHECK(bindings(r1) == 0);
    CHECK(r1.end.state() == CoverageState::inaccessible);
    CHECK(r1.end.reason() == reason::permission_denied); // a refused value is a refusal, as a refused key is
    // A wrong-type number is invalid_type; a hash that is not a SHA-1 is an unresolvable binding.
    const auto r2 = run([&](Emitter& out) {
        REQUIRE(parse_rdp(rdp, key("", {sz("SecurityLayer", "2"), sz("SSLCertificateSHA1Hash", "nope")}), out));
    });
    CHECK(S(r2.rows[0]).value == "invalid_type");
    CHECK(S(r2.rows[0]).origin == Origin::unknown);
    CHECK(B(r2.rows.back()).ref_kind == RefKind::none);
    CHECK(B(r2.rows.back()).resolve == Resolve::unsupported_ref);
    CHECK(r2.end.state() == CoverageState::complete);

    // SQL Server: a refused ForceEncryption and Certificate; and a refused instance key's values.
    const auto sqlf = ctx("win.sqlserver", "schannel:sqlserver", "k");
    const auto s1 = run([&](Emitter& out) {
        REQUIRE(parse_sql_server(sqlf, "MSSQLSERVER", key("", {failed("ForceEncryption", ACCESS_DENIED), failed("Certificate", ACCESS_DENIED)}), out));
    });
    REQUIRE(s1.rows.size() == 1);
    CHECK(S(s1.rows[0]).value == "unreadable");
    CHECK(count(s1, Origin::default_) == 0);
    CHECK(s1.end.state() == CoverageState::inaccessible);
    CHECK(s1.end.reason() == reason::permission_denied);
    const auto s2 = run([&](Emitter& out) {
        REQUIRE(parse_sql_server(sqlf, "MSSQLSERVER", key("", {failed("ForceEncryption", NOT_FOUND), failed("Certificate", NOT_FOUND)}), out));
    });
    REQUIRE(s2.rows.size() == 1); // both absent: the default row and no binding
    CHECK(S(s2.rows[0]).origin == Origin::default_);
    CHECK(s2.end.state() == CoverageState::complete);

    // HTTP.sys: a refused record has no row; a record whose hash value failed has none; a wrong hash is unresolvable.
    const auto hs_children = std::vector<win::RegKeyValues>{
        child_err("0.0.0.0:443", ACCESS_DENIED),
        key("10.0.0.1:443", {failed("SslCertHash", ACCESS_DENIED), sz("SslCertStoreName", "MY")}),
        child_err("10.0.0.2:443", NOT_FOUND),
        key("10.0.0.3:443", {sz("SslCertHash", "xyz"), sz("SslCertStoreName", "MY")}),
        key("10.0.0.4:443", {bin("SslCertHash", sha1_bytes()), sz("SslCertStoreName", "MY")})};
    const auto recs = read_httpsys_records(hs_children);
    REQUIRE(recs.size() == 4); // the deleted record is not there
    CHECK(recs[0].unreadable);
    CHECK(recs[1].unreadable);
    CHECK(recs[2].hash_invalid);
    const auto h = run([&](Emitter& out) { REQUIRE(parse_httpsys(ctx("win.httpsys", "schannel:httpsys", "k"), recs, out)); });
    REQUIRE(h.rows.size() == 2);
    CHECK(B(h.rows[0]).endpoint == "10.0.0.3:443");
    CHECK(B(h.rows[0]).ref_kind == RefKind::none);
    CHECK(B(h.rows[0]).resolve == Resolve::unsupported_ref);
    CHECK(B(h.rows[1]).ref == kSha1Hex);
    CHECK(h.end.state() == CoverageState::inaccessible);

    // The IIS join over an unreadable record claims no certificate for the site binding.
    const std::string xml =
        "<configuration><system.applicationHost><sites><site name=\"S\" id=\"1\"><bindings>"
        "<binding protocol=\"https\" bindingInformation=\"0.0.0.0:443:\" /></bindings></site></sites>"
        "</system.applicationHost></configuration>";
    const auto iis = run([&](Emitter& out) {
        REQUIRE(parse_iis_application_host(xml, ctx("win.iis", "schannel:iis", "applicationHost.config"),
                                           std::span<const HttpSysRecord>(recs.data(), 1), {}, out));
    });
    CHECK(iis.rows.empty());
    CHECK(iis.end.state() == CoverageState::inaccessible);
    CHECK(iis.end.reason() == reason::permission_denied); // the HTTP.sys key answered 5, as win.httpsys reports it
    CHECK(h.end.reason() == reason::permission_denied);   // the same refused key, read by the HTTP.sys source

    // the control: a record whose key opened but whose hash value could not be read is `unreadable`, for both
    const std::string xml2 =
        "<configuration><system.applicationHost><sites><site name=\"S\" id=\"1\"><bindings>"
        "<binding protocol=\"https\" bindingInformation=\"10.0.0.1:443:\" /></bindings></site></sites>"
        "</system.applicationHost></configuration>";
    const auto iis2 = run([&](Emitter& out) {
        REQUIRE(parse_iis_application_host(xml2, ctx("win.iis", "schannel:iis", "applicationHost.config"),
                                           std::span<const HttpSysRecord>(recs.data() + 1, 1), {}, out));
    });
    CHECK(iis2.rows.empty());
    CHECK(iis2.end.reason() == reason::permission_denied); // the hash value answered 5

    // any other error of a value read stays `unreadable`
    const auto other = read_httpsys_records(std::vector<win::RegKeyValues>{key("10.0.0.1:443", {failed("SslCertHash", 1450U)})});
    REQUIRE(other.size() == 1);
    const auto iis3 = run([&](Emitter& out) {
        REQUIRE(parse_iis_application_host(xml2, ctx("win.iis", "schannel:iis", "applicationHost.config"), other, {}, out));
    });
    CHECK(iis3.end.reason() == reason::unreadable);
}

TEST_CASE("protocols servers: valid_sql_instance_key refuses a separator, a NUL, a parent reference and an over-long name",
          "[protocols][servers]") {
    CHECK(valid_sql_instance_key("MSSQL16.MSSQLSERVER"));
    CHECK(valid_sql_instance_key("MSSQL$SQLEXPRESS"));
    CHECK_FALSE(valid_sql_instance_key(""));
    CHECK_FALSE(valid_sql_instance_key("MSSQL16\\MSSQLSERVER"));
    CHECK_FALSE(valid_sql_instance_key("a/b"));
    CHECK_FALSE(valid_sql_instance_key(std::string_view("ab\0c", 4)));
    CHECK_FALSE(valid_sql_instance_key(".."));
    CHECK_FALSE(valid_sql_instance_key("a..b"));
    CHECK_FALSE(valid_sql_instance_key(".hidden"));
    CHECK_FALSE(valid_sql_instance_key("MSSQL16."));
    CHECK_FALSE(valid_sql_instance_key("."));
    CHECK_FALSE(valid_sql_instance_key("MSSQL 16"));
    CHECK(valid_sql_instance_key(std::string(64, 'a')));
    CHECK_FALSE(valid_sql_instance_key(std::string(65, 'a')));
}

TEST_CASE("protocols servers: valid_sql_instance_key takes ASCII letters and digits only, in any locale", "[protocols][servers]") {
    for (const char c : std::string("aZ09_$")) {
        INFO(c);
        CHECK(valid_sql_instance_key(std::string("MSSQL16.") + c));
    }
    CHECK_FALSE(valid_sql_instance_key("MSSQL16.\xc3\xa9"));  // UTF-8 e-acute
    CHECK_FALSE(valid_sql_instance_key("MSSQL16.\xe9"));       // the same letter in a single-byte code page
    CHECK_FALSE(valid_sql_instance_key("MSSQL16.\xaa"));       // a letter of a single-byte code page, an ordinal indicator elsewhere
    CHECK_FALSE(valid_sql_instance_key("MSSQL16.\xb2"));       // a superscript digit in some code pages
    CHECK_FALSE(valid_sql_instance_key("\xc3\x9c" "ber"));
    for (int byte = 0x80; byte <= 0xff; ++byte) {
        INFO(byte);
        CHECK_FALSE(valid_sql_instance_key(std::string("MSSQL16.") + static_cast<char>(byte)));
    }
    CHECK(lower_ascii("MSSQL16.\xc3\x9c") == "mssql16.\xc3\x9c"); // the fold touches A to Z alone
}

TEST_CASE("protocols servers: an nginx statement over the word bound is skipped and the rest is read", "[protocols][servers]") {
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    std::string words = "ssl_protocols";
    for (int i = 0; i < 2000; ++i)
        words += " TLSv1.2";
    const std::string sibling = "server { listen 443 ssl; ssl_protocols TLSv1.3; }\n";
    // ended by `;`, and opening a block, whose `}` closes that block and not the one around it
    for (const auto* tail : {";\n", " { ssl_prefer_server_ciphers off; }\n"}) {
        INFO(tail);
        NginxState st;
        const auto r = run([&](Emitter& out) {
            REQUIRE(parse_nginx_conf("http {\n" + sibling + words + tail + sibling + "}\n", f, st, out, nullptr));
            REQUIRE(finish_nginx_conf(f, st, out));
        });
        CHECK(r.end.state() == CoverageState::partial);
        CHECK(r.end.reason() == reason::config_over_parse_bound);
        CHECK(st.blocks.empty());
        std::vector<std::string> got;
        for (const auto& row : r.rows)
            got.push_back(S(row).scope + " " + S(row).key + "=" + S(row).value);
        std::vector<std::string> want = {"server:1 ssl_protocols=TLSv1.3", "server:2 ssl_protocols=TLSv1.3"};
        if (std::string_view{tail}.starts_with(" {"))
            want.insert(want.begin() + 1, "http ssl_prefer_server_ciphers=off");
        CHECK(got == want);
    }
}

TEST_CASE("protocols servers: an ssl_conf_command or SSLOpenSSLConfCmd value that names a PIN is withheld",
          "[protocols][servers]") {
    // One setting row, its value `-`, origin explicit, the source complete; nothing of the PIN, its source, the
    // query or the words around them in any formatted row or raw field.
    const auto check = [](const Run& r, std::string_view key, std::string_view where) {
        INFO(where);
        REQUIRE(r.rows.size() == 1);
        CHECK(r.end.state() == CoverageState::complete);
        const auto& s = S(r.rows[0]);
        CHECK(s.key == key);
        CHECK(s.value == "-");
        CHECK(s.scope.ends_with(";value_withheld=pin_name"));
        CHECK(s.origin == Origin::explicit_);
        const auto all = format_row(r.rows[0]) + s.scope + s.key + s.value + s.locator;
        for (const auto* needle : {"pin-value", "pin-source", "PIN-Value", "PIN-VALUE", "S3CRET", "?", "pkcs11"})
            CHECK(all.find(needle) == std::string::npos);
    };
    const auto nginx = [](const std::string& directive) {
        NginxState st;
        const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
        return run([&](Emitter& out) {
            REQUIRE(parse_nginx_conf("http { " + directive + "; }\n", f, st, out, nullptr));
            REQUIRE(finish_nginx_conf(f, st, out));
        });
    };
    const auto apache = [](const std::string& directive) {
        ApacheState st;
        const auto f = ctx("linux.apache", "apache", "/etc/apache2/apache2.conf");
        return run([&](Emitter& out) {
            REQUIRE(parse_apache_conf(directive + "\n", f, st, out, nullptr));
            REQUIRE(finish_apache_conf(f, st, out));
        });
    };
    // nginx ends an unquoted word at `;`, so the PIN spellings that reach the value are the quoted one and the
    // query one.
    check(nginx("ssl_conf_command PrivateKey \"pkcs11:token=x;object=k;pin-value=S3CRET\""), "ssl_conf_command", "nginx quoted");
    check(nginx("ssl_conf_command PrivateKey pkcs11:token=x?pin-value=S3CRET&pin-source=file:/etc/pin"), "ssl_conf_command",
          "nginx query form");
    check(nginx("ssl_conf_command Certificate \"pkcs11:token=x;PIN-Value=S3CRET\""), "ssl_conf_command", "nginx upper case");
    check(apache("SSLOpenSSLConfCmd PrivateKey \"pkcs11:token=x;object=k;pin-value=S3CRET\""), "sslopensslconfcmd", "Apache quoted");
    check(apache("SSLOpenSSLConfCmd PrivateKey pkcs11:token=x;pin-value=S3CRET"), "sslopensslconfcmd", "Apache unquoted");
    check(apache("SSLOpenSSLConfCmd PrivateKey pkcs11:token=x?pin-value=S3CRET&pin-source=file:/etc/pin"), "sslopensslconfcmd",
          "Apache query form");
    check(apache("SSLOpenSSLConfCmd Certificate pkcs11:token=x;PIN-VALUE=S3CRET"), "sslopensslconfcmd", "Apache upper case");

    // Controls, shown as written: a value that names no PIN is never cut, and a colon list is not a scheme.
    const auto value_of = [](const Run& r) {
        REQUIRE(r.rows.size() == 1);
        return S(r.rows[0]).value;
    };
    CHECK(value_of(nginx("ssl_conf_command Options PrioritizeChaCha")) == "Options PrioritizeChaCha");
    CHECK(value_of(nginx("ssl_conf_command PrivateKey /etc/ssl/k.pem")) == "PrivateKey /etc/ssl/k.pem");
    CHECK(value_of(nginx("ssl_ciphers HIGH:!aNULL:!MD5")) == "HIGH:!aNULL:!MD5");
    CHECK(value_of(apache("SSLOpenSSLConfCmd Protocol \"-ALL, TLSv1.2\"")) == "Protocol -ALL, TLSv1.2");
}

TEST_CASE("protocols servers: make_setting withholds a value that names a PIN and releases its buffer",
          "[protocols][servers]") {
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    std::string big(4 * kMaxProtoValueBytes, 'x');
    big += ";PIN-SOURCE=file:/etc/pin";
    const auto s = make_setting(f, Role::server, Origin::explicit_, 7, "http", "ssl_conf_command", std::move(big));
    CHECK(s.value == "-");
    CHECK(s.value.capacity() < 64); // the 64 KiB token's heap buffer is gone, not just shortened
    // The scope says why; origin, key and locator are as written.
    CHECK(s.origin == Origin::explicit_);
    CHECK(s.scope == "http;value_withheld=pin_name");
    CHECK(s.key == "ssl_conf_command");
    CHECK(s.locator == "/etc/nginx/nginx.conf:7");
    // A value that names neither PIN word is unchanged, and so is a bare URI scheme.
    CHECK(make_setting(f, Role::server, Origin::explicit_, 1, "http", "k", "TLSv1.2 TLSv1.3").value == "TLSv1.2 TLSv1.3");
    CHECK(make_setting(f, Role::server, Origin::explicit_, 1, "http", "k", "pkcs11:token=x;object=k").value ==
          "pkcs11:token=x;object=k");
    CHECK(make_setting(f, Role::server, Origin::explicit_, 1, "http", "k", "TLSv1.2 TLSv1.3").scope == "http");
    CHECK(make_setting(f, Role::server, Origin::explicit_, 1, "http", "k", "pkcs11:token=x;object=k").scope == "http");
}

TEST_CASE("protocols servers: a quoted nginx argument keeps every backslash nginx keeps", "[protocols][servers]") {
    const auto f = ctx("linux.nginx", "nginx", "/etc/nginx/nginx.conf");
    const auto value_of = [&](const std::string& directive) {
        NginxState st;
        const auto r = run([&](Emitter& out) {
            REQUIRE(parse_nginx_conf("http { server { " + directive + " } }\n", f, st, out, nullptr));
        });
        REQUIRE(r.rows.size() == 1);
        CHECK(r.end.state() == CoverageState::complete);
        return S(r.rows[0]).value;
    };
    // The pairs sit in a table, not in CHECK arguments: MSVC mis-scans a raw string that holds a quote inside a macro.
    const struct {
        std::string directive;
        std::string want;
    } cases[] = {
        // the regex a quoted server_name needs (the braces force the quotes): every backslash stays
        {R"(server_name "~^(?<y>\d{4})\.example\.com$";)", R"(~^(?<y>\d{4})\.example\.com$)"},
        // the escapes nginx does unescape: a quote, the other quote, a backslash; \t \r \n are control characters
        {R"(server_name "a\"b" 'c\'d' "e\\f";)", R"(a"b c'd e\f)"},
        {R"(server_name "g\th\ri\nj";)", "g\th\ri\nj"},
        // the control for the unquoted form: an unquoted word keeps every backslash
        {R"(server_name ~^a\d+$;)", R"(~^a\d+$)"},
        // a backslash last before the closing quote escapes it, as nginx does: the string runs on to the next quote
        {R"(server_name "x\" y";)", R"(x" y)"},
    };
    for (const auto& c : cases) {
        INFO(c.directive);
        CHECK(value_of(c.directive) == c.want);
    }
}

TEST_CASE("protocols servers: a quoted Apache argument keeps every backslash but one before a backslash or its quote",
          "[protocols][servers]") {
    const auto f = ctx("linux.apache", "apache", "/etc/apache2/apache2.conf");
    const auto value_of = [&](const std::string& directive) {
        ApacheState st;
        const auto r = run([&](Emitter& out) { REQUIRE(parse_apache_conf(directive + "\n", f, st, out, nullptr)); });
        REQUIRE(r.rows.size() == 1);
        CHECK(r.end.state() == CoverageState::complete);
        return S(r.rows[0]).value;
    };
    // The pairs sit in a table, not in CHECK arguments: MSVC mis-scans a raw string that holds a quote inside a macro.
    const struct {
        std::string directive;
        std::string want;
    } cases[] = {
        {R"(SSLCipherSuite "C:\Apache24\conf\x" )", R"(C:\Apache24\conf\x)"},
        {R"(SSLCipherSuite "a\"b" 'c\'d' "e\\f")", R"(a"b c'd e\f)"},
        // the other quote is no escape inside a quote: \' stays inside a double-quoted argument
        {R"(SSLCipherSuite "g\'h")", R"(g\'h)"},
    };
    for (const auto& c : cases) {
        INFO(c.directive);
        CHECK(value_of(c.directive) == c.want);
    }
}

TEST_CASE("protocols servers: an unterminated Apache quote drops the line and ends the source partial",
          "[protocols][servers]") {
    const auto f = ctx("linux.apache", "apache", "/etc/apache2/apache2.conf");
    ApacheState st;
    const auto r = run([&](Emitter& out) {
        // the quote on the first line is never closed: no row may be made of the swallowed rest of the line
        REQUIRE(parse_apache_conf("SSLCipherSuite \"HIGH:!aNULL\nSSLProtocol all -SSLv3\n", f, st, out, nullptr));
    });
    CHECK(r.end.state() == CoverageState::partial);
    CHECK(r.end.reason() == reason::malformed_config);
    REQUIRE(r.rows.size() == 1); // the next line is its own line and is read
    CHECK(S(r.rows[0]).key == "sslprotocol");

    // an unterminated quote on a section line is dropped too
    ApacheState st2;
    const auto s = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("<VirtualHost \"*:443>\nSSLProtocol all\n</VirtualHost>\n", f, st2, out, nullptr));
    });
    CHECK(s.end.state() == CoverageState::partial);
    CHECK(s.end.reason() == reason::malformed_config);

    // the control: the same directives with the quote closed end complete and make both rows
    ApacheState st3;
    const auto c = run([&](Emitter& out) {
        REQUIRE(parse_apache_conf("SSLCipherSuite \"HIGH:!aNULL\"\nSSLProtocol all -SSLv3\n", f, st3, out, nullptr));
    });
    CHECK(c.end.state() == CoverageState::complete);
    CHECK(c.rows.size() == 2);
}
