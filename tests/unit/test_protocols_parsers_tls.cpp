/**
 * test_protocols_parsers_tls.cpp -- the certificates plugin's protocol model (row formats, the
 * value bound, the sink stop rule, allow-lists) and the OS-level TLS parsers. Portable, no I/O.
 *
 * Fixture provenance: every specimen is CONSTRUCTED from the vendor documentation of the format it
 * imitates; none is a capture. The README source table marks each source verified or unverified.
 */
#include <catch2/catch_test_macros.hpp>

#include "protocols_model.hpp"

#include <array>
#include <string>
#include <vector>

using namespace yuzu::certificates_protocols;

namespace {

Setting sample_setting() {
    Setting s;
    s.family = Family::tls;
    s.implementation = "openssl";
    s.role = Role::both;
    s.origin = Origin::explicit_;
    s.source_id = "linux.openssl";
    s.locator = "/etc/ssl/openssl.cnf:12";
    s.scope = "system_default_sect";
    s.key = "minprotocol";
    s.value = "TLSv1.2";
    return s;
}

} // namespace

TEST_CASE("protocols model: a proto row has ten columns in the contracted order", "[protocols][model]") {
    CHECK(format_row(sample_setting()) ==
          "proto|tls|openssl|both|explicit|linux.openssl|/etc/ssl/openssl.cnf:12|system_default_sect|minprotocol|"
          "TLSv1.2");
}

TEST_CASE("protocols model: a binding row has twelve columns and starts unresolved", "[protocols][model]") {
    Binding b;
    b.family = Family::tls;
    b.implementation = "nginx";
    b.role = Role::server;
    b.source_id = "linux.nginx";
    b.locator = "/etc/nginx/nginx.conf:40";
    b.scope = "server:example.com";
    b.endpoint = "0.0.0.0:443";
    b.ref_kind = RefKind::path;
    b.ref = "/etc/ssl/example.pem";
    CHECK(format_row(b) == "binding|tls|nginx|server|linux.nginx|/etc/nginx/nginx.conf:40|server:example.com|"
                           "0.0.0.0:443|path|/etc/ssl/example.pem|-|not_attempted");
}

TEST_CASE("protocols model: values go through the row escaper and empty fields are dashed", "[protocols][model]") {
    auto s = sample_setting();
    s.value = "a|b\nc";
    s.scope.clear();
    const auto row = format_row(s);
    CHECK(row.find("a\\|b c") != std::string::npos);
    CHECK(row.find('\n') == std::string::npos);
    CHECK(row.find("|-|minprotocol|") != std::string::npos);

    auto bad = sample_setting();
    bad.value = std::string("x\0y", 3);
    CHECK(format_row(bad).find('\0') == std::string::npos);
}

TEST_CASE("protocols model: every token is spelled as the contract says", "[protocols][model]") {
    CHECK(token(Family::ipsec) == "ipsec");
    CHECK(token(Role::unknown) == "unknown");
    CHECK(token(Origin::default_) == "default");
    CHECK(token(RefKind::keychain_label) == "keychain_label");
    CHECK(token(Resolve::not_a_certificate) == "not_a_certificate");
    CHECK(token(CoverageState::inaccessible) == "inaccessible");
    CHECK(coverage_row("win.rdp", "registry", CoverageState::partial, reason::value_over_bound, 3) ==
          "coverage|win.rdp|registry|partial|value_over_bound|rows=3");
    CHECK(coverage_row("a", "file", CoverageState::complete, "", 0) == "coverage|a|file|complete|-|rows=0");
}

TEST_CASE("protocols model: a value over the bound is dashed with its length and marks the source partial",
          "[protocols][model]") {
    std::vector<std::string> rows;
    ParseEnd end;
    const RowSink sink = [&](const Row& r) {
        rows.push_back(format_row(r));
        return true;
    };
    Emitter out(sink, end);
    auto s = sample_setting();
    s.value.assign(kMaxProtoValueBytes + 1, 'v');
    REQUIRE(out.emit(s));
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].find("|;value_bytes=") == std::string::npos);
    CHECK(rows[0].find("system_default_sect;value_bytes=16385|minprotocol|-") != std::string::npos);
    CHECK(end.state == CoverageState::partial);
    CHECK(end.reason == reason::value_over_bound);

    // exactly at the bound is kept
    auto ok = sample_setting();
    ok.value.assign(kMaxProtoValueBytes, 'v');
    ParseEnd end2;
    Emitter out2(sink, end2);
    REQUIRE(out2.emit(ok));
    CHECK(end2.state == CoverageState::complete);
}

TEST_CASE("protocols model: an over-bound reference or meta field is bounded the same way", "[protocols][model]") {
    Binding b;
    b.source_id = "linux.nginx";
    b.ref_kind = RefKind::path;
    b.ref.assign(kMaxProtoValueBytes + 5, 'p');
    b.endpoint.assign(kMaxProtoMetaBytes + 1, 'e');
    Row r = b;
    CHECK(bound_row(r));
    const auto& got = std::get<Binding>(r);
    CHECK(got.ref == "-");
    CHECK(got.endpoint == "-");
    CHECK(got.scope == ";ref_bytes=16389;endpoint_bytes=4097");
}

TEST_CASE("protocols model: the largest possible row fits kMaxProtoRowBytes", "[protocols][model]") {
    Setting s;
    s.implementation = std::string(40, '|');
    s.source_id = std::string(64, '|');
    s.scope = std::string(kMaxProtoMetaBytes, '|');
    s.locator = std::string(kMaxProtoMetaBytes, '|');
    s.key = std::string(kMaxProtoMetaBytes, '|');
    s.value = std::string(kMaxProtoValueBytes, '|');
    CHECK(format_row(s).size() <= kMaxProtoRowBytes);
    Binding b;
    b.implementation = std::string(40, '|');
    b.source_id = std::string(64, '|');
    b.scope = std::string(kMaxProtoMetaBytes, '|');
    b.locator = std::string(kMaxProtoMetaBytes, '|');
    b.endpoint = std::string(kMaxProtoMetaBytes, '|');
    b.ref = std::string(kMaxProtoValueBytes, '|');
    CHECK(format_row(b).size() <= kMaxProtoRowBytes);
    // and an over-bound row, after bounding, is smaller still
    s.value.assign(kMaxProtoValueBytes * 4, '|');
    Row r = s;
    bound_row(r);
    CHECK(format_row(r).size() <= kMaxProtoRowBytes);
}

TEST_CASE("protocols model: a sink that answers false stops the emitter at once", "[protocols][model]") {
    int seen = 0;
    ParseEnd end;
    const RowSink sink = [&](const Row&) { return ++seen < 1; };
    Emitter out(sink, end);
    CHECK_FALSE(out.emit(sample_setting()));
    CHECK(end.interrupted);
    CHECK_FALSE(out.emit(sample_setting())); // never offered again
    CHECK(seen == 1);
    CHECK(out.rows() == 0);
}

TEST_CASE("protocols model: an allow-list matches keys case-insensitively and nothing else", "[protocols][model]") {
    static constexpr std::array<std::string_view, 2> kKeys{"minprotocol", "ciphersuites"};
    CHECK(allow_listed(kKeys, "MinProtocol"));
    CHECK(allow_listed(kKeys, "ciphersuites"));
    CHECK_FALSE(allow_listed(kKeys, "private-key-password"));
    CHECK_FALSE(allow_listed(kKeys, ""));
}
