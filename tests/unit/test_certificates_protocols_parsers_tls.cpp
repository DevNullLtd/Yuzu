/**
 * test_certificates_protocols_parsers_tls.cpp -- the certificates plugin's protocol model (row formats, the
 * value bound, the sink stop rule, allow-lists) and the OS-level TLS parsers. Portable, no I/O.
 *
 * Fixture provenance: every specimen is CONSTRUCTED from the vendor documentation of the format it
 * imitates; none is a capture. A source whose format no capture proves is `unsupported` (protocols_legs.hpp), not parsed.
 */
#include <catch2/catch_test_macros.hpp>

#include "certificates_discover.hpp"
#include "protocols_model.hpp"
#include "protocols_parsers_tls.hpp"
#include "secret_wipe_probe.hpp"

#include <cert_rows.hpp>

#include <array>
#include <map>
#include <stdexcept>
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

TEST_CASE("protocols model: a binding row has thirteen columns, starts unresolved and says presented or trust_anchor",
          "[protocols][model]") {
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
                           "0.0.0.0:443|path|/etc/ssl/example.pem|-|not_attempted|presented");
    b.use = Use::trust_anchor;
    CHECK(format_row(b).ends_with("|not_attempted|trust_anchor"));
    CHECK(token(Use::presented) == "presented");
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
    CHECK(token(RefKind::sha1) == "sha1");
    CHECK(token(Resolve::unsupported_ref) == "unsupported_ref");
    CHECK(token(CoverageState::inaccessible) == "inaccessible");
    // the one coverage formatter is the shared one, with the unit word of this report
    namespace sc = yuzu::shared::cert;
    CHECK(sc::coverage_row("win.rdp", "registry", token(CoverageState::partial), reason::value_over_bound.view(), 3, "rows") ==
          "coverage|win.rdp|registry|partial|value_over_bound|rows=3");
    CHECK(sc::coverage_row("a", "file", token(CoverageState::complete), "", 0, "rows") == "coverage|a|file|complete|-|rows=0");
    CHECK(sc::coverage_row("a", "trust", "complete", "", 2) == "coverage|a|trust|complete|-|objects=2"); // discover's unit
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
    CHECK(end.state() == CoverageState::partial);
    CHECK(end.reason() == reason::value_over_bound);

    // exactly at the bound is kept
    auto ok = sample_setting();
    ok.value.assign(kMaxProtoValueBytes, 'v');
    ParseEnd end2;
    Emitter out2(sink, end2);
    REQUIRE(out2.emit(ok));
    CHECK(end2.state() == CoverageState::complete);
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
    // the cut reference names nothing the resolver could read, so it never answers refused_path or the like
    CHECK(got.resolve == Resolve::unsupported_ref);

    // control: a reference that fits keeps whatever the parser left, and a cut meta field alone does not touch it
    Binding fits;
    fits.ref_kind = RefKind::path;
    fits.ref = "/etc/ssl/cert.pem";
    fits.endpoint.assign(kMaxProtoMetaBytes + 1, 'e');
    Row r2 = fits;
    CHECK(bound_row(r2));
    CHECK(std::get<Binding>(r2).resolve == Resolve::not_attempted);
}

TEST_CASE("protocols model: the notes of the cut fields stay inside the scope bound", "[protocols][model]") {
    // a scope that fits on its own keeps itself and gains the notes while the whole stays within the bound
    Setting fits;
    fits.scope = std::string(100, 's');
    fits.value.assign(kMaxProtoValueBytes + 1, 'v');
    REQUIRE(bound_row(fits));
    CHECK(fits.scope == std::string(100, 's') + ";value_bytes=16385");
    CHECK(fits.value == "-");

    // a scope that fills the bound leaves no room for a note: it is cut too, with its own note first, and the whole fits
    Setting full;
    full.scope = std::string(kMaxProtoMetaBytes, 's');
    full.value.assign(kMaxProtoValueBytes + 1, 'v');
    full.locator.assign(kMaxProtoMetaBytes + 1, 'l');
    full.key.assign(kMaxProtoMetaBytes + 1, 'k');
    REQUIRE(bound_row(full));
    CHECK(full.scope == "-;scope_bytes=4096;value_bytes=16385;locator_bytes=4097;key_bytes=4097");
    CHECK(full.scope.size() <= kMaxProtoMetaBytes);

    // exactly the bound with the notes in is kept whole
    const std::string note = ";value_bytes=16385";
    Setting edge;
    edge.scope = std::string(kMaxProtoMetaBytes - note.size(), 's');
    edge.value.assign(kMaxProtoValueBytes + 1, 'v');
    REQUIRE(bound_row(edge));
    CHECK(edge.scope == std::string(kMaxProtoMetaBytes - note.size(), 's') + note);
    CHECK(edge.scope.size() == kMaxProtoMetaBytes);
    Setting past; // one byte more cuts it
    past.scope = std::string(kMaxProtoMetaBytes - note.size() + 1, 's');
    past.value.assign(kMaxProtoValueBytes + 1, 'v');
    REQUIRE(bound_row(past));
    CHECK(past.scope == "-;scope_bytes=" + std::to_string(kMaxProtoMetaBytes - note.size() + 1) + note);

    // a scope over the bound alone is cut with its own note; nothing cut leaves a scope as it is
    Setting alone;
    alone.scope = std::string(kMaxProtoMetaBytes + 1, 's');
    REQUIRE(bound_row(alone));
    CHECK(alone.scope == "-;scope_bytes=4097");
    Setting none;
    none.scope = std::string(kMaxProtoMetaBytes, 's');
    CHECK_FALSE(bound_row(none));
    CHECK(none.scope.size() == kMaxProtoMetaBytes);

    // a binding follows the same rule
    Binding b;
    b.ref_kind = RefKind::path;
    b.scope = std::string(kMaxProtoMetaBytes, 's');
    b.ref.assign(kMaxProtoValueBytes + 1, 'p');
    REQUIRE(bound_row(b));
    CHECK(b.scope == "-;scope_bytes=4096;ref_bytes=16385");
    CHECK(b.resolve == Resolve::unsupported_ref);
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

TEST_CASE("protocols model: a value that names only pin-source is withheld, each PIN spelling on its own", "[protocols][model]") {
    FileCtx f{"linux.nginx", "nginx", Family::tls, "/etc/nginx/nginx.conf"};
    // `pin-source` alone (no `pin-value` beside it): deleting that half of the test fails here, not elsewhere
    for (const char* value : {"PrivateKey pkcs11:token=x;pin-source=file:/etc/pin", "PIN-SOURCE=file:/etc/pin",
                              "pkcs11:token=x?Pin-Source=file:/etc/pin"}) {
        INFO(value);
        const auto s = make_setting(f, Role::server, Origin::explicit_, 1, "http", "ssl_conf_command", value);
        CHECK(s.value == "-");
        CHECK(s.scope == "http;value_withheld=pin_name");
    }
    const auto v = make_setting(f, Role::server, Origin::explicit_, 1, "http", "ssl_conf_command",
                                "PrivateKey pkcs11:token=x;pin-value=1");
    CHECK(v.value == "-");
    CHECK(v.scope == "http;value_withheld=pin_name");
    // control: the same key with a plain value is shown as written
    CHECK(make_setting(f, Role::server, Origin::explicit_, 1, "http", "ssl_conf_command", "PrivateKey /etc/ssl/k.pem").value ==
          "PrivateKey /etc/ssl/k.pem");
    CHECK(make_setting(f, Role::server, Origin::explicit_, 1, "http", "ssl_conf_command", "PrivateKey /etc/ssl/k.pem").scope ==
          "http");
}

TEST_CASE("protocols model: a value withheld for naming a PIN is marked and never reads as empty", "[protocols][model]") {
    const FileCtx f{"linux.nginx", "nginx", Family::tls, "/etc/nginx/nginx.conf"};
    for (const std::string value : {"pkcs11:token=x;pin-value=S3CRET-pin", "pin-source.example.com"}) {
        const auto s = make_setting(f, Role::server, Origin::explicit_, 1, "server:1", "server_name", value);
        CHECK(s.value == "-");
        CHECK(s.scope == "server:1;value_withheld=pin_name");
        CHECK(format_row(Row{s}).find("S3CRET-pin") == std::string::npos);
    }
    // control: an empty value and a plain one carry no note
    for (const std::string value : {"", "shop.example.com"}) {
        const auto s = make_setting(f, Role::server, Origin::explicit_, 1, "server:1", "server_name", value);
        CHECK(s.value == value);
        CHECK(s.scope == "server:1");
    }
}

TEST_CASE("protocols model: a scope cut keeps the withheld-value note", "[protocols][model]") {
    const FileCtx f{"linux.nginx", "nginx", Family::tls, "/etc/nginx/nginx.conf"};
    auto s = make_setting(f, Role::server, Origin::explicit_, 1, std::string(kMaxProtoMetaBytes, 's'), "server_name",
                          "pin-value=1");
    CHECK(bound_row(s));
    CHECK(s.scope == "-;scope_bytes=4096;value_withheld=pin_name");
}

TEST_CASE("protocols model: a sink that answers false stops the emitter at once", "[protocols][model]") {
    int seen = 0;
    ParseEnd end;
    const RowSink sink = [&](const Row&) { return ++seen < 1; };
    Emitter out(sink, end);
    CHECK_FALSE(out.emit(sample_setting()));
    CHECK(end.interrupted);
    CHECK_FALSE(out.emit(sample_setting())); // never offered again
    CHECK(seen == 1); // the one offer was the only row the sink saw
}

TEST_CASE("protocols model: wipe empties a text buffer", "[protocols][model]") {
    std::string s(64, 'k');
    detail::wipe(s);
    CHECK(s.empty());
}

TEST_CASE("protocols model: a parsed object's DER is a wiping block, wiped when the object goes, a throw included",
          "[protocols][model][wipe]") {
    using Obj = yuzu::certificates_discover::FileObject;
    const yuzu::test::WipeProbe probe;
    const void* normal = nullptr;
    std::size_t normal_cap = 0;
    {
        std::vector<Obj> objects(2);
        yuzu::certificates_discover::assign_der(objects[0], std::string(48, 'k'));
        CHECK(objects[0].der.size() == 48); // wiped when the objects go, not before
        normal = objects[0].der.data();
        normal_cap = objects[0].der.capacity();
        CHECK(yuzu::test::WipeProbe::records_of(normal).empty());
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(normal, normal_cap));
    const void* thrown = nullptr;
    std::size_t thrown_cap = 0;
    try {
        std::vector<Obj> again(1);
        yuzu::certificates_discover::assign_der(again[0], std::string(32, 's'));
        thrown = again[0].der.data();
        thrown_cap = again[0].der.capacity();
        throw std::runtime_error("a decoder threw mid-loop");
    } catch (const std::runtime_error&) {
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(thrown, thrown_cap));
}

TEST_CASE("protocols model: a retained byte buffer wipes the whole capacity, spare bytes included",
          "[protocols][model][wipe]") {
    const yuzu::test::WipeProbe probe;
    unsigned char* block = nullptr;
    std::size_t capacity = 0;
    {
        yuzu::shared::SecretOctets v;
        v.reserve(64);
        const std::array<unsigned char, 5> key{'k', 'k', 'k', 'k', 'k'};
        v.append(std::span<const unsigned char>(key)); // the other bytes of the block stay in the allocation
        block = v.data();
        capacity = v.capacity();
        REQUIRE(capacity >= 64);
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, capacity));
}

TEST_CASE("protocols model: an allow-list matches keys case-insensitively and nothing else", "[protocols][model]") {
    static constexpr std::array<std::string_view, 2> kKeys{"minprotocol", "ciphersuites"};
    CHECK(allow_listed(kKeys, "MinProtocol"));
    CHECK(allow_listed(kKeys, "ciphersuites"));
    CHECK_FALSE(allow_listed(kKeys, "private-key-password"));
    CHECK_FALSE(allow_listed(kKeys, ""));
}

// ---------------------------------------------------------------------------
// TLS parsers
// ---------------------------------------------------------------------------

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

const Setting& as_setting(const Row& r) { return std::get<Setting>(r); }

win::RegValue dword(std::string name, std::uint64_t n) {
    win::RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = 4;
    v.number = n;
    return v;
}
win::RegValue absent(std::string name) {
    win::RegValue v;
    v.name = std::move(name);
    v.win_error = 2;
    return v;
}
win::RegValue text(std::string name, std::string t) {
    win::RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = 1;
    v.text = std::move(t);
    return v;
}
win::RegKeyValues child(std::string name, std::vector<win::RegValue> values) {
    win::RegKeyValues k;
    k.child = std::move(name);
    k.values = std::move(values);
    return k;
}
/// A value agent-core could not query: not present, with the error of the query (2 absent, 5 access denied).
win::RegValue failed(std::string name, std::uint32_t win_error) {
    win::RegValue v;
    v.name = std::move(name);
    v.win_error = win_error;
    return v;
}
/// A child key agent-core could not open.
win::RegKeyValues child_err(std::string name, std::uint32_t win_error) {
    win::RegKeyValues k;
    k.child = std::move(name);
    k.win_error = win_error;
    return k;
}

FileCtx ctx(std::string_view id, std::string_view impl, std::string path) {
    return FileCtx{id, impl, Family::tls, std::move(path)};
}

std::string values_of(const Run& r, std::string_view key) {
    std::string out;
    for (const auto& row : r.rows)
        if (as_setting(row).key == key)
            out += (out.empty() ? "" : ",") + as_setting(row).value;
    return out;
}

} // namespace

TEST_CASE("protocols tls: SCHANNEL Enabled 0, 1 and 0xFFFFFFFF and DisabledByDefault", "[protocols][tls]") {
    const auto f = ctx("win.schannel.protocols", "schannel", "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0");
    const std::vector<win::RegKeyValues> kids = {
        child("Client", {dword("Enabled", 0), dword("DisabledByDefault", 1)}),
        child("Server", {dword("Enabled", 0xFFFFFFFFu), dword("DisabledByDefault", 0)})};
    const auto r = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.0", kids, out)); });
    REQUIRE(r.rows.size() == 4);
    const auto& c_en = as_setting(r.rows[0]);
    CHECK(c_en.role == Role::client);
    CHECK(c_en.key == "enabled");
    CHECK(c_en.value == "no");
    CHECK(c_en.origin == Origin::explicit_);
    CHECK(c_en.scope == "protocol=TLS 1.0");
    CHECK(as_setting(r.rows[1]).value == "yes"); // DisabledByDefault 1
    CHECK(as_setting(r.rows[2]).role == Role::server);
    CHECK(as_setting(r.rows[2]).value == "yes"); // 0xFFFFFFFF is on
    CHECK(as_setting(r.rows[3]).value == "no");
    CHECK(as_setting(r.rows[0]).locator.ends_with("TLS 1.0\\Client\\Enabled"));
    CHECK(as_setting(r.rows[0]).source_id == "win.schannel.protocols");
    CHECK(as_setting(r.rows[0]).implementation == "schannel");

    const std::vector<win::RegKeyValues> one = {child("Client", {dword("Enabled", 1), dword("DisabledByDefault", 7)})};
    const auto r1 = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.2", one, out)); });
    CHECK(as_setting(r1.rows[0]).value == "yes");
}

TEST_CASE("protocols tls: a SCHANNEL child listing cut at the cap yields no default row", "[protocols][tls]") {
    const auto f = ctx("win.schannel.protocols", "schannel", "SYSTEM\\x\\TLS 1.1");
    const std::vector<win::RegKeyValues> only_client = {child("Client", {dword("Enabled", 1), dword("DisabledByDefault", 0)})};
    // cut: a role the listing does not name may exist, so nothing stands in for it (the Client rows still stand)
    const auto cut = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.1", only_client, out, true)); });
    REQUIRE(cut.rows.size() == 2);
    for (const auto& row : cut.rows)
        CHECK(as_setting(row).origin == Origin::explicit_);
    const auto cut_empty = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.1", {}, out, true)); });
    CHECK(cut_empty.rows.empty());
    // control: the same listing uncut says the missing role is the OS default
    const auto uncut = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.1", only_client, out, false)); });
    REQUIRE(uncut.rows.size() == 3);
    CHECK(as_setting(uncut.rows[2]).origin == Origin::default_);
    CHECK(as_setting(uncut.rows[2]).role == Role::server);
    // the same for an algorithm branch
    const auto alg = ctx("win.schannel.ciphers", "schannel", "SYSTEM\\x\\Ciphers");
    const auto alg_cut = run([&](Emitter& out) { REQUIRE(parse_schannel_algorithms(alg, "cipher", {}, out, true)); });
    CHECK(alg_cut.rows.empty());
    const auto alg_uncut = run([&](Emitter& out) { REQUIRE(parse_schannel_algorithms(alg, "cipher", {}, out, false)); });
    CHECK(alg_uncut.rows.size() == 1);
}

TEST_CASE("protocols tls: an absent SCHANNEL key claims no protocol", "[protocols][tls]") {
    const auto f = ctx("win.schannel.protocols", "schannel", "SYSTEM\\x\\TLS 1.1");
    const auto none = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.1", {}, out)); });
    REQUIRE(none.rows.size() == 1);
    CHECK(as_setting(none.rows[0]).origin == Origin::default_);
    CHECK(as_setting(none.rows[0]).value == "os_default");
    CHECK(as_setting(none.rows[0]).role == Role::both);

    // A present child with a missing value: that value is a default row, the other is read.
    const std::vector<win::RegKeyValues> kids = {child("Server", {dword("Enabled", 1), absent("DisabledByDefault")})};
    const auto r = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.1", kids, out)); });
    REQUIRE(r.rows.size() == 3); // the Server key's two values, and the missing Client role says it sets nothing
    CHECK(as_setting(r.rows[1]).origin == Origin::default_);
    CHECK(as_setting(r.rows[2]).role == Role::client);
    CHECK(as_setting(r.rows[2]).origin == Origin::default_);
    CHECK(as_setting(r.rows[2]).key == "enabled");
    CHECK(as_setting(r.rows[2]).value == "os_default");

    // A value that is not a number is reported, never read as absent or as a number.
    win::RegValue bad = text("Enabled", "1");
    const std::vector<win::RegKeyValues> weird = {child("Client", {bad})};
    const auto w = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.1", weird, out)); });
    CHECK(as_setting(w.rows[0]).value == "invalid_type");
    CHECK(as_setting(w.rows[0]).origin == Origin::unknown);
}

TEST_CASE("protocols tls: a SCHANNEL value or key that could not be read is never an OS default", "[protocols][tls]") {
    const auto f = ctx("win.schannel.protocols", "schannel", "SYSTEM\\x\\TLS 1.2");
    const auto ACCESS_DENIED = 5U;
    const auto NOT_FOUND = 2U;

    // A value refused (win_error 5): origin unknown, value unreadable, no default row, the source inaccessible.
    const std::vector<win::RegKeyValues> value_refused = {
        child("Client", {failed("Enabled", ACCESS_DENIED), dword("DisabledByDefault", 0)}),
        child("Server", {dword("Enabled", 1), dword("DisabledByDefault", 0)})};
    const auto v = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.2", value_refused, out)); });
    REQUIRE(v.rows.size() == 4);
    CHECK(as_setting(v.rows[0]).origin == Origin::unknown);
    CHECK(as_setting(v.rows[0]).value == "unreadable");
    CHECK(as_setting(v.rows[1]).origin == Origin::explicit_); // the other value of the same key is still read
    for (const auto& row : v.rows)
        CHECK(as_setting(row).origin != Origin::default_);
    CHECK(v.end.state() == CoverageState::inaccessible);
    CHECK(v.end.reason() == reason::permission_denied); // a refused value is a refusal, as a refused key is

    // any other error of a value read stays `unreadable`
    const std::vector<win::RegKeyValues> value_failed = {child("Client", {failed("Enabled", 1450U), dword("DisabledByDefault", 0)})};
    const auto vf = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.2", value_failed, out)); });
    CHECK(as_setting(vf.rows[0]).value == "unreadable");
    CHECK(vf.end.reason() == reason::unreadable);

    // The same value absent (win_error 2) is still the OS default, and the source stays complete.
    const std::vector<win::RegKeyValues> value_absent = {
        child("Client", {failed("Enabled", NOT_FOUND), dword("DisabledByDefault", 0)}),
        child("Server", {dword("Enabled", 1), dword("DisabledByDefault", 0)})};
    const auto a = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.2", value_absent, out)); });
    REQUIRE(a.rows.size() == 4);
    CHECK(as_setting(a.rows[0]).origin == Origin::default_);
    CHECK(a.end.state() == CoverageState::complete);

    // A child refused (win_error 5): both its keys are unreadable, the other role is read, no default row.
    const std::vector<win::RegKeyValues> child_refused = {child_err("Client", ACCESS_DENIED),
                                                          child("Server", {dword("Enabled", 1), dword("DisabledByDefault", 0)})};
    const auto c = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.2", child_refused, out)); });
    REQUIRE(c.rows.size() == 4);
    CHECK(as_setting(c.rows[0]).role == Role::client);
    CHECK(as_setting(c.rows[0]).key == "enabled");
    CHECK(as_setting(c.rows[0]).value == "unreadable");
    CHECK(as_setting(c.rows[1]).key == "disabled_by_default");
    CHECK(as_setting(c.rows[1]).value == "unreadable");
    CHECK(c.end.state() == CoverageState::inaccessible);

    // A child deleted since it was listed (win_error 2) is not there: the role gets its default row.
    const std::vector<win::RegKeyValues> child_gone = {child_err("Client", NOT_FOUND),
                                                       child("Server", {dword("Enabled", 1), dword("DisabledByDefault", 0)})};
    const auto g = run([&](Emitter& out) { REQUIRE(parse_schannel_protocol(f, "TLS 1.2", child_gone, out)); });
    REQUIRE(g.rows.size() == 3);
    CHECK(as_setting(g.rows[2]).role == Role::client);
    CHECK(as_setting(g.rows[2]).origin == Origin::default_);
    CHECK(g.end.state() == CoverageState::complete);

    // Algorithms: a refused child and a refused value; and a branch with no child is one default row.
    const auto alg = ctx("win.schannel.ciphers", "schannel", "SYSTEM\\x\\Ciphers");
    const auto ar = run([&](Emitter& out) {
        REQUIRE(parse_schannel_algorithms(alg, "cipher",
                                          std::vector<win::RegKeyValues>{child_err("RC4 128/128", ACCESS_DENIED),
                                                                         child("AES 256/256", {failed("Enabled", ACCESS_DENIED)}),
                                                                         child_err("DES 56/56", NOT_FOUND)},
                                          out));
    });
    REQUIRE(ar.rows.size() == 2);
    CHECK(as_setting(ar.rows[0]).scope == "cipher=RC4 128/128");
    CHECK(as_setting(ar.rows[0]).value == "unreadable");
    CHECK(as_setting(ar.rows[1]).value == "unreadable");
    CHECK(ar.end.state() == CoverageState::inaccessible);
    const auto none = run([&](Emitter& out) { REQUIRE(parse_schannel_algorithms(alg, "cipher", {}, out)); });
    REQUIRE(none.rows.size() == 1);
    CHECK(as_setting(none.rows[0]).origin == Origin::default_);
    CHECK(as_setting(none.rows[0]).scope == "cipher");
    const auto gone = run([&](Emitter& out) {
        REQUIRE(parse_schannel_algorithms(alg, "cipher", std::vector<win::RegKeyValues>{child_err("DES 56/56", NOT_FOUND)}, out));
    });
    REQUIRE(gone.rows.size() == 1); // the only child was deleted: the branch is as good as empty
    CHECK(as_setting(gone.rows[0]).origin == Origin::default_);

    // The suite order: refused is unreadable, absent is the default.
    const auto order = ctx("win.schannel.suite_order", "schannel", "SOFTWARE\\Policies\\x\\00010002");
    const auto o = run([&](Emitter& out) {
        REQUIRE(parse_schannel_suite_order(order, "policy", child("", {failed("Functions", ACCESS_DENIED)}), out));
        REQUIRE(parse_schannel_suite_order(order, "local", child("", {failed("Functions", NOT_FOUND)}), out));
    });
    REQUIRE(o.rows.size() == 2);
    CHECK(as_setting(o.rows[0]).value == "unreadable");
    CHECK(as_setting(o.rows[0]).origin == Origin::unknown);
    CHECK(as_setting(o.rows[1]).origin == Origin::default_);
    CHECK(o.end.state() == CoverageState::inaccessible);
    CHECK(o.end.reason() == reason::permission_denied);
}

TEST_CASE("protocols tls: SCHANNEL ciphers and the suite order from policy and local configuration",
          "[protocols][tls]") {
    const auto f = ctx("win.schannel.ciphers", "schannel", "SYSTEM\\x\\Ciphers");
    const std::vector<win::RegKeyValues> kids = {child("RC4 128/128", {dword("Enabled", 0)}),
                                                 child("AES 256/256", {dword("Enabled", 1)})};
    const auto c = run([&](Emitter& out) { REQUIRE(parse_schannel_algorithms(f, "cipher", kids, out)); });
    REQUIRE(c.rows.size() == 2);
    CHECK(as_setting(c.rows[0]).scope == "cipher=RC4 128/128");
    CHECK(as_setting(c.rows[0]).value == "no");

    const auto g = ctx("win.schannel.suite_order", "schannel", "SOFTWARE\\Policies\\x\\00010002");
    const auto policy = child("", {text("Functions", "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256")});
    const auto local = child("", {absent("Functions")});
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_schannel_suite_order(g, "policy", policy, out));
        REQUIRE(parse_schannel_suite_order(g, "local", local, out));
    });
    REQUIRE(r.rows.size() == 2);
    CHECK(as_setting(r.rows[0]).scope == "policy");
    CHECK(as_setting(r.rows[0]).value == "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256");
    CHECK(as_setting(r.rows[0]).origin == Origin::explicit_);
    CHECK(as_setting(r.rows[1]).scope == "local");
    CHECK(as_setting(r.rows[1]).origin == Origin::default_);
}

namespace {
constexpr const char* kOpensslMain =
    "openssl_conf = openssl_init\n"
    "# a comment\n"
    "[openssl_init]\n"
    "providers = provider_sect\n"
    "ssl_conf = ssl_sect\n"
    "[ssl_sect]\n"
    "system_default = system_default_sect\n"
    "[system_default_sect]\n"
    "MinProtocol = TLSv1.2\n"
    "CipherString = DEFAULT:@SECLEVEL=2\n"
    "Options = UnsafeLegacyRenegotiation\n"
    "[provider_sect]\n"
    "MinProtocol = TLSv1\n"; // not reached through ssl_conf: must not be a row
} // namespace

TEST_CASE("protocols tls: openssl.cnf reads the system_default section the chain names", "[protocols][tls]") {
    const auto f = ctx("linux.openssl", "openssl", "/etc/ssl/openssl.cnf");
    OpensslState st;
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_openssl_cnf(kOpensslMain, f, st, out, nullptr));
        REQUIRE(finish_openssl_cnf(f, st, out));
    });
    REQUIRE(r.rows.size() == 2);
    CHECK(as_setting(r.rows[0]).key == "minprotocol");
    CHECK(as_setting(r.rows[0]).value == "TLSv1.2");
    CHECK(as_setting(r.rows[0]).scope == "ssl_conf.system_default");
    CHECK(as_setting(r.rows[0]).locator == "/etc/ssl/openssl.cnf:9");
    CHECK(as_setting(r.rows[1]).key == "cipherstring");
}

TEST_CASE("protocols tls: openssl.cnf follows .include through the leg and inherits the section",
          "[protocols][tls]") {
    const std::string main_text =
        "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_module\n[ssl_module]\n"
        "system_default = crypto_policy\n[crypto_policy]\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n";
    const std::map<std::string, std::string> files = {
        {"/etc/crypto-policies/back-ends/opensslcnf.config", "CipherString = @SECLEVEL=2:kEECDH\nMinProtocol = TLSv1.2\n"}};
    std::vector<std::string> asked;
    const IncludeFn inc = [&](std::string_view pattern, const IncludeParse& one) {
        asked.emplace_back(pattern);
        const auto it = files.find(std::string(pattern));
        return it == files.end() ? true : one(it->second, it->first);
    };
    const auto f = ctx("linux.openssl", "openssl", "/etc/pki/tls/openssl.cnf");
    OpensslState st;
    const auto r = run([&](Emitter& out) { REQUIRE(parse_openssl_cnf(main_text, f, st, out, inc)); });
    REQUIRE(asked.size() == 1);
    REQUIRE(r.rows.size() == 2);
    CHECK(as_setting(r.rows[0]).locator == "/etc/crypto-policies/back-ends/opensslcnf.config:1");
    CHECK(as_setting(r.rows[1]).key == "minprotocol");
}

TEST_CASE("protocols tls: an openssl.cnf that never sets MinProtocol says so with one default row",
          "[protocols][tls]") {
    const auto f = ctx("linux.openssl", "openssl", "/etc/ssl/openssl.cnf");
    OpensslState st;
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_openssl_cnf("[default_conf]\nfoo = bar\n", f, st, out, nullptr));
        REQUIRE(finish_openssl_cnf(f, st, out));
    });
    REQUIRE(r.rows.size() == 1);
    CHECK(as_setting(r.rows[0]).origin == Origin::default_);
    CHECK(as_setting(r.rows[0]).value == "implementation_default");
}

TEST_CASE("protocols tls: an openssl.cnf whose section comes before the line that names it is partial, with no default row",
          "[protocols][tls]") {
    const auto f = ctx("linux.openssl", "openssl", "/etc/ssl/openssl.cnf");
    const auto parse = [&](const std::string& text) {
        OpensslState st;
        return run([&](Emitter& out) {
            REQUIRE(parse_openssl_cnf(text, f, st, out, nullptr));
            REQUIRE(finish_openssl_cnf(f, st, out));
        });
    };
    // The whole chain written in reverse: every header is passed before the line that names it.
    const auto reversed = parse(
        "openssl_conf = openssl_init\n"
        "[system_default_sect]\nMinProtocol = TLSv1.2\n"
        "[ssl_sect]\nsystem_default = system_default_sect\n"
        "[openssl_init]\nssl_conf = ssl_sect\n");
    CHECK(reversed.rows.empty()); // nothing was read, and no default row claims the library's own
    CHECK(reversed.end.state() == CoverageState::partial);
    CHECK(reversed.end.reason() == reason::unsupported_layout);

    // Only the last link reversed: the settings section is defined before the ssl_conf section names it.
    const auto late = parse(
        "openssl_conf = openssl_init\n"
        "[openssl_init]\nssl_conf = ssl_sect\n"
        "[system_default_sect]\nMinProtocol = TLSv1.2\n"
        "[ssl_sect]\nsystem_default = system_default_sect\n");
    CHECK(late.rows.empty());
    CHECK(late.end.reason() == reason::unsupported_layout);

    // The ordered layout every shipped file uses is unchanged: its rows, a complete source.
    const auto ordered = parse(kOpensslMain);
    REQUIRE(ordered.rows.size() == 2);
    CHECK(ordered.end.state() == CoverageState::complete);

    // Headers of sections nothing names are only remembered, never a reason; past the cap the layout check
    // is no longer complete and the source says so.
    std::string many = "openssl_conf = a\n";
    for (std::size_t i = 0; i < kMaxOpensslPassedSections; ++i)
        many += "[extra" + std::to_string(i) + "]\nx = 1\n";
    CHECK(parse(many).end.state() == CoverageState::complete);
    many += "[one_too_many]\n";
    const auto over = parse(many);
    CHECK(over.end.state() == CoverageState::partial);
    CHECK(over.end.reason() == reason::config_over_parse_bound);
}

TEST_CASE("protocols tls: each crypto-policies back-end that carries TLS settings", "[protocols][tls]") {
    const auto name = run([&](Emitter& out) {
        REQUIRE(parse_crypto_policy_name("# comment\nFIPS:OSPP\nignored\n", ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/config"),
                                         "policy", out));
    });
    REQUIRE(name.rows.size() == 1);
    CHECK(as_setting(name.rows[0]).value == "FIPS:OSPP");
    CHECK(as_setting(name.rows[0]).locator == "/etc/crypto-policies/config:2");

    const auto ossl = run([&](Emitter& out) {
        REQUIRE(parse_crypto_policy_opensslcnf(
            "CipherString = @SECLEVEL=2:kEECDH\nTLS.MinProtocol = TLSv1.2\nDTLS.MinProtocol = DTLSv1.2\nSecret = x\n",
            ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/back-ends/opensslcnf.config"), out));
    });
    REQUIRE(ossl.rows.size() == 3);
    CHECK(values_of(ossl, "tls.minprotocol") == "TLSv1.2");

    const auto nss = run([&](Emitter& out) {
        REQUIRE(parse_crypto_policy_nss("library=\nname=Policy\nNSS=flags=policy-lock\nconfig=\"disallow=ALL allow=tls-version-min=tls1.2\"\n",
                                        ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/back-ends/nss.config"), out));
    });
    REQUIRE(nss.rows.size() == 1);
    CHECK(as_setting(nss.rows[0]).value == "disallow=ALL allow=tls-version-min=tls1.2"); // quotes removed

    const auto gnu = run([&](Emitter& out) {
        REQUIRE(parse_gnutls_config(
            "[priorities]\nSYSTEM=NONE:+VERS-TLS1.2:+VERS-TLS1.3\n[overrides]\ninsecure-sig = rsa-sha1\npassword = no\n",
            ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/back-ends/gnutls.config"),
            "crypto_policies.gnutls", out));
    });
    REQUIRE(gnu.rows.size() == 2);
    CHECK(as_setting(gnu.rows[0]).scope == "crypto_policies.gnutls.priorities");
    CHECK(as_setting(gnu.rows[1]).key == "insecure-sig");

    const auto jv = run([&](Emitter& out) {
        REQUIRE(parse_java_security("jdk.tls.disabledAlgorithms=SSLv3\n",
                                    ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/back-ends/java.config"), out));
    });
    CHECK(jv.rows.size() == 1);
}

TEST_CASE("protocols tls: the two name-copying parsers emit what an administrator chose as a name, and no more, bounded",
          "[protocols][tls][secrets]") {
    // crypto-policies: the first meaningful line is the name; a later line, whatever it holds, reaches no row
    const auto policy = run([&](Emitter& out) {
        REQUIRE(parse_crypto_policy_name("# note\nFIPS:OSPP\nkey=/etc/ssl/private/server.p12\n",
                                         ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/config"), "policy", out));
    });
    REQUIRE(policy.rows.size() == 1);
    CHECK(as_setting(policy.rows[0]).value == "FIPS:OSPP");
    CHECK(as_setting(policy.rows[0]).key == "policy");
    // GnuTLS: every [priorities] key with its value; a key of any other section that is not allow-listed reaches no row
    const auto gnu = run([&](Emitter& out) {
        REQUIRE(parse_gnutls_config("[priorities]\nSYSTEM=NONE:+VERS-TLS1.2\nSite-Choice=NORMAL:-VERS-SSL3.0\n"
                                    "[global]\ntrust = /etc/ssl/private/ca.p12\n[overrides]\npassword = x\n",
                                    ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/back-ends/gnutls.config"),
                                    "crypto_policies.gnutls", out));
    });
    REQUIRE(gnu.rows.size() == 2);
    CHECK(as_setting(gnu.rows[0]).key == "system");
    CHECK(as_setting(gnu.rows[1]).key == "site-choice");
    CHECK(as_setting(gnu.rows[1]).value == "NORMAL:-VERS-SSL3.0");
    // both are bounded like every value: over kMaxProtoValueBytes the text is dashed with its length and the source is partial
    const std::string big(kMaxProtoValueBytes + 10, 'A');
    const auto big_policy = run([&](Emitter& out) {
        REQUIRE(parse_crypto_policy_name(big + "\n", ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/config"), "policy", out));
    });
    REQUIRE(big_policy.rows.size() == 1);
    CHECK(as_setting(big_policy.rows[0]).value == "-");
    CHECK(big_policy.end.state() == CoverageState::partial);
    CHECK(big_policy.end.reason() == reason::value_over_bound);
    const auto big_gnu = run([&](Emitter& out) {
        REQUIRE(parse_gnutls_config("[priorities]\nSYSTEM=" + big + "\n",
                                    ctx("linux.crypto_policies", "crypto-policies", "/etc/crypto-policies/back-ends/gnutls.config"),
                                    "crypto_policies.gnutls", out));
    });
    REQUIRE(big_gnu.rows.size() == 1);
    CHECK(as_setting(big_gnu.rows[0]).value == "-");
    CHECK(big_gnu.end.state() == CoverageState::partial);
    CHECK(big_gnu.end.reason() == reason::value_over_bound);
}

TEST_CASE("protocols tls: GnuTLS overrides keep only their allow-listed keys", "[protocols][tls]") {
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_gnutls_config("[overrides]\nenabled-version = tls1.0\ntls-disabled-mac = md5\nkey = secret\n",
                                    ctx("linux.gnutls", "gnutls", "/etc/gnutls/config"), "gnutls", out));
    });
    REQUIRE(r.rows.size() == 2);
    CHECK(as_setting(r.rows[0]).key == "enabled-version");
    CHECK(as_setting(r.rows[0]).value == "tls1.0");
}

TEST_CASE("protocols tls: java.security joins continuation lines and keeps four keys", "[protocols][tls]") {
    const std::string text =
        "# comment\n"
        "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, \\\n"
        "    MD5withRSA, DH keySize < 1024\n"
        "jdk.certpath.disabledAlgorithms=MD2, MD5\n"
        "security.provider.1=SUN\n"
        "keystore.password=hunter2\n";
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_java_security(text, ctx("linux.java", "java", "/usr/lib/jvm/x/conf/security/java.security"), out));
    });
    REQUIRE(r.rows.size() == 2);
    CHECK(as_setting(r.rows[0]).key == "jdk.tls.disabledalgorithms");
    CHECK(as_setting(r.rows[0]).value == "SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA, DH keySize < 1024");
    CHECK(as_setting(r.rows[0]).locator.ends_with("java.security:2"));
    for (const auto& row : r.rows)
        CHECK(format_row(row).find("hunter2") == std::string::npos);

    const auto none = run([&](Emitter& out) {
        REQUIRE(parse_java_security("security.provider.1=SUN\n", ctx("linux.java", "java", "/j/java.security"), out));
    });
    REQUIRE(none.rows.size() == 1);
    CHECK(as_setting(none.rows[0]).origin == Origin::default_);
}

TEST_CASE("protocols tls: a java.security comment ending in a backslash does not swallow the next property",
          "[protocols][tls]") {
    const auto f = ctx("linux.java", "java", "/usr/lib/jvm/x/conf/security/java.security");
    const auto r = run([&](Emitter& out) {
        REQUIRE(parse_java_security("# a comment that ends in a backslash \\\n"
                                    "jdk.tls.disabledAlgorithms=SSLv3\n"
                                    "! a bang comment ends in one too \\\n"
                                    "jdk.certpath.disabledAlgorithms=MD2\n",
                                    f, out));
    });
    REQUIRE(r.rows.size() == 2); // both properties kept, and no false default row for the tls key
    CHECK(as_setting(r.rows[0]).origin == Origin::explicit_);
    CHECK(as_setting(r.rows[0]).value == "SSLv3");
    CHECK(as_setting(r.rows[0]).locator.ends_with("java.security:2"));
    CHECK(as_setting(r.rows[1]).key == "jdk.certpath.disabledalgorithms");

    // A backslash at the end of a PROPERTY line still joins, and a `#` line inside that continuation is value.
    const auto j = run([&](Emitter& out) {
        REQUIRE(parse_java_security("jdk.tls.disabledAlgorithms=SSLv3, \\\n    TLSv1\n", f, out));
    });
    REQUIRE(j.rows.size() == 1);
    CHECK(as_setting(j.rows[0]).value == "SSLv3, TLSv1");
}

TEST_CASE("protocols tls: a java.security fragment adds no default row, a whole file does", "[protocols][tls]") {
    const auto f = ctx("linux.crypto_policies", "java", "/etc/crypto-policies/back-ends/java.config");
    const auto frag = run([&](Emitter& out) {
        REQUIRE(parse_java_security("jdk.certpath.disabledAlgorithms=MD2\n", f, out, JavaSource::fragment));
    });
    REQUIRE(frag.rows.size() == 1);
    CHECK(as_setting(frag.rows[0]).origin == Origin::explicit_);
    const auto empty = run([&](Emitter& out) { REQUIRE(parse_java_security("", f, out, JavaSource::fragment)); });
    CHECK(empty.rows.empty());
    const auto whole = run([&](Emitter& out) { REQUIRE(parse_java_security("", f, out, JavaSource::file)); });
    REQUIRE(whole.rows.size() == 1);
    CHECK(as_setting(whole.rows[0]).origin == Origin::default_);
}

TEST_CASE("protocols tls: java.security splits a property at an unescaped =, : or whitespace, as java.util.Properties does",
          "[protocols][tls]") {
    const auto f = ctx("linux.java", "java", "/usr/lib/jvm/x/conf/security/java.security");
    struct Case {
        const char* line;
        const char* value;
    };
    const std::vector<Case> cases{
        {"jdk.tls.disabledAlgorithms=SSLv3, TLSv1\n", "SSLv3, TLSv1"},    // the control: the form the shipped JDK uses
        {"jdk.tls.disabledAlgorithms = SSLv3, TLSv1\n", "SSLv3, TLSv1"},  // spaces around the =
        {"jdk.tls.disabledAlgorithms: SSLv3, TLSv1\n", "SSLv3, TLSv1"},   // a colon
        {"jdk.tls.disabledAlgorithms : SSLv3, TLSv1\n", "SSLv3, TLSv1"},
        {"jdk.tls.disabledAlgorithms SSLv3, TLSv1\n", "SSLv3, TLSv1"},    // whitespace alone
        {"jdk.tls.disabledAlgorithms\tSSLv3, TLSv1\n", "SSLv3, TLSv1"},
    };
    for (const auto& c : cases) {
        INFO(c.line);
        const auto r = run([&](Emitter& out) { REQUIRE(parse_java_security(c.line, f, out)); });
        REQUIRE(r.rows.size() == 1); // the key is seen, so no false "never set" default row follows
        CHECK(as_setting(r.rows[0]).key == "jdk.tls.disabledalgorithms");
        CHECK(as_setting(r.rows[0]).origin == Origin::explicit_);
        CHECK(as_setting(r.rows[0]).value == c.value);
        CHECK(r.end.state() == CoverageState::complete);
    }
    // a backslash escapes a separator inside the key (it does not end it): no allow-listed key is seen
    const auto escaped = run([&](Emitter& out) { REQUIRE(parse_java_security("jdk.tls.disabled\\ Algorithms=SSLv3\n", f, out)); });
    REQUIRE(escaped.rows.size() == 1);
    CHECK(as_setting(escaped.rows[0]).origin == Origin::default_); // the one default row: the real key is not there
    // a key that merely starts like an allow-listed one is not that key
    const auto longer = run([&](Emitter& out) { REQUIRE(parse_java_security("jdk.tls.disabledAlgorithmsX: SSLv3\n", f, out)); });
    REQUIRE(longer.rows.size() == 1);
    CHECK(as_setting(longer.rows[0]).origin == Origin::default_);
    // a `!` comment and a key with no value
    const auto bare = run([&](Emitter& out) {
        REQUIRE(parse_java_security("! jdk.tls.disabledAlgorithms: SSLv3\njdk.certpath.disabledAlgorithms\n", f, out));
    });
    REQUIRE(bare.rows.size() == 2);
    CHECK(as_setting(bare.rows[0]).key == "jdk.certpath.disabledalgorithms");
    CHECK(as_setting(bare.rows[0]).value.empty()); // the empty value is a dash in the row text
    CHECK(as_setting(bare.rows[1]).origin == Origin::default_);
}

TEST_CASE("protocols tls: every row names its source and role", "[protocols][tls]") {
    OpensslState st;
    const auto f = ctx("linux.openssl", "openssl", "/etc/ssl/openssl.cnf");
    const auto r = run([&](Emitter& out) { REQUIRE(parse_openssl_cnf(kOpensslMain, f, st, out, nullptr)); });
    REQUIRE_FALSE(r.rows.empty());
    for (const auto& row : r.rows) {
        CHECK(as_setting(row).source_id == "linux.openssl");
        CHECK(as_setting(row).implementation == "openssl");
        CHECK(as_setting(row).role == Role::both);
        CHECK(as_setting(row).family == Family::tls);
    }
}

TEST_CASE("protocols tls: a sink that returns false after the first row stops the parser", "[protocols][tls]") {
    std::size_t seen = 0;
    ParseEnd end;
    const RowSink sink = [&](const Row&) { return ++seen < 1; };
    Emitter out(sink, end);
    OpensslState st;
    const auto f = ctx("linux.openssl", "openssl", "/etc/ssl/openssl.cnf");
    CHECK_FALSE(parse_openssl_cnf(kOpensslMain, f, st, out, nullptr));
    CHECK(end.interrupted);
    CHECK(seen == 1); // no later row was offered

    // The same through a file the parser reached by include.
    seen = 0;
    ParseEnd end2;
    Emitter out2(sink, end2);
    OpensslState st2;
    const IncludeFn inc = [&](std::string_view, const IncludeParse& one) {
        return one("MinProtocol = TLSv1.2\nCipherString = X\n", "/inc.conf");
    };
    const std::string main_text =
        "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n.include /inc.conf\n";
    CHECK_FALSE(parse_openssl_cnf(main_text, f, st2, out2, inc));
    CHECK(seen == 1);
}

TEST_CASE("protocols tls: a value over kMaxProtoValueBytes is dashed with its length and flags the source partial",
          "[protocols][tls]") {
    const std::string text = "jdk.tls.disabledAlgorithms=" + std::string(kMaxProtoValueBytes + 10, 'A') + "\n";
    const auto r = run([&](Emitter& out) { REQUIRE(parse_java_security(text, ctx("linux.java", "java", "/j/java.security"), out)); });
    REQUIRE(r.rows.size() == 1);
    CHECK(as_setting(r.rows[0]).value == "-");
    CHECK(as_setting(r.rows[0]).scope.find("value_bytes=16394") != std::string::npos);
    CHECK(r.end.state() == CoverageState::partial);
    CHECK(r.end.reason() == reason::value_over_bound);
}
