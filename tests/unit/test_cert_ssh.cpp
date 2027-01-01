/**
 * test_cert_ssh.cpp -- the SSH key and certificate decoder, the three line grammars and the content sniff
 * (agents/shared/cert_ssh.hpp over cert_ssh_blob.hpp). Pure. Fixtures are written by ssh-keygen and carry its
 * own reading (tests/unit/cert_ssh_openpgp_fixtures.hpp).
 *
 * MUTATION NOTES (each guard was removed in turn and the named case went red):
 *  - trailing bytes (`r.left() != 0` in decode_blob): "totality, framing" (one byte appended).
 *  - the certificate signature's framing, algorithm and payload and nothing after (`sr.left() == 0`; a webauthn-sk
 *    signature is refused): "refusal".
 *  - a recognisable key of a type the table does not know (`unknown_named`): "refusal", "bare keys" and "sniff".
 *  - the sniff of such a key (`ssh_key_line_start`'s second arm, a comparison of the token's text with the encoding of
 *    the name's blob lead): "sniff". That the sniff decodes nothing is pinned lexically (test_certificates_no_key_material.py).
 *  - the object's bytes being the decoded blob and never the line: "authorized_keys privacy", "known_hosts privacy".
 *  - the hashed flag of a known_hosts host field: "known_hosts privacy".
 *  - every line in exactly one counter: "bare keys" and the two privacy cases.
 *  - a NUL cut, an oversized line and the object cap: "bounds".
 *  - the certificate signature's algorithm being a plain or security-key name of the table (not a certificate type name,
 *    not a webauthn-sk name, not an invented one; a security-key name carries its flags and counter):
 *    "a certificate signature algorithm is one of the table's names".
 *  - a validity past year 9999 being no date (`year9999_rfc3339`): "a validity past year 9999".
 *  - the known_hosts prefix: an `@` marker other than the two, a host field of empty items and a line with no key after
 *    the host: "known_hosts prefix" and "known_hosts privacy". A host field that starts at a blank has no case: the field
 *    starts at the first non-blank octet, so no line reaches that check.
 *  - the sniff's comparison of a token's text with the encoding of the type name's blob lead: "sniff".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_ssh.hpp>
#include "cert_budget_shims.hpp"
#include <sha256.hpp>

#include "cert_ssh_openpgp_fixtures.hpp"
#include "secret_wipe_probe.hpp"
#include "remote_access_audit_keys_parsers.hpp"

#include <algorithm>
#include <cstdint>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace sb = yuzu::shared::ssh_blob;
namespace fx = yuzu::test::ssh_openpgp_fixtures;
using namespace std::string_literals;

namespace {

std::span<const unsigned char> as_span(const std::string& s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

/// The base64 token (second word) of a public key line, decoded.
std::string blob_of_line(std::string_view line) {
    const auto a = line.find(' ');
    const auto b = line.find(' ', a + 1);
    return *yuzu::shared::base64_decode(std::string(line.substr(a + 1, b == std::string_view::npos ? b : b - a - 1)));
}

std::vector<std::string> values(const cert::ObjectRecord& r, std::string_view key) {
    std::vector<std::string> out;
    for (const auto& f : r.fields)
        if (f.key == key)
            out.push_back(f.value);
    return out;
}
std::string one(const cert::ObjectRecord& r, std::string_view key) {
    const auto v = values(r, key);
    REQUIRE(v.size() == 1);
    return v.front();
}
std::string join(const std::vector<std::string>& v) {
    std::string out;
    for (const auto& s : v) {
        if (!out.empty())
            out += ',';
        out += s;
    }
    return out;
}
std::string put_str(std::string_view s) {
    std::string out;
    sb::detail::put_string(out, s);
    return out;
}
std::string b64(std::string_view bytes) {
    return yuzu::shared::base64_encode(bytes, true);
}
std::string sha256_hex(std::string_view bytes) {
    yuzu::shared::Sha256 h;
    h.update(bytes.data(), bytes.size());
    return h.hex_digest();
}

/// Every string, key by key, of a blob, as (offset of its u32 length) in order. A certificate has its fixed
/// fields between the strings, so the walk is told how many key strings follow the nonce.
std::vector<std::size_t> length_prefixes(const std::string& blob, int cert_key_strings) {
    std::vector<std::size_t> at;
    std::size_t i = 0;
    const auto take = [&] {
        const auto n = (std::uint32_t(std::uint8_t(blob[i])) << 24) | (std::uint32_t(std::uint8_t(blob[i + 1])) << 16) |
                       (std::uint32_t(std::uint8_t(blob[i + 2])) << 8) | std::uint32_t(std::uint8_t(blob[i + 3]));
        at.push_back(i);
        i += 4 + n;
    };
    const bool is_cert = blob.find("-cert-v01@openssh.com") != std::string::npos;
    if (!is_cert) {
        while (i + 4 <= blob.size())
            take();
        return at;
    }
    take(); // type name
    take(); // nonce
    for (int k = 0; k < cert_key_strings; ++k)
        take();
    i += 8 + 4; // serial, type
    take();     // key id
    take();     // principals
    i += 16;    // valid after, valid before
    for (int k = 0; k < 5; ++k)
        take(); // critical options, extensions, reserved, signing key, signature
    return at;
}

std::string with_length_changed(std::string blob, std::size_t prefix_at, int delta) {
    std::uint32_t n = (std::uint32_t(std::uint8_t(blob[prefix_at])) << 24) | (std::uint32_t(std::uint8_t(blob[prefix_at + 1])) << 16) |
                      (std::uint32_t(std::uint8_t(blob[prefix_at + 2])) << 8) | std::uint32_t(std::uint8_t(blob[prefix_at + 3]));
    n += static_cast<std::uint32_t>(delta);
    for (int k = 0; k < 4; ++k)
        blob[prefix_at + k] = static_cast<char>((n >> (24 - 8 * k)) & 0xFF);
    return blob;
}

const fx::SshKeyFixture& key_fx(std::string_view name) {
    for (const auto& k : fx::kSshKeys)
        if (k.name == name)
            return k;
    FAIL("no such fixture " << name);
    return fx::kSshKeys[0];
}

const std::string kEd25519Line = std::string(key_fx("ed25519").line);
const std::string kEd25519B64 = kEd25519Line.substr(12, kEd25519Line.find(' ', 12) - 12);

} // namespace

TEST_CASE("cert_ssh: parity with ssh-keygen -lf for every key fixture", "[cert_ssh]") {
    for (const auto& k : fx::kSshKeys) {
        CAPTURE(k.name);
        const std::string blob = blob_of_line(k.line);
        const auto rec = cert::decode_ssh(as_span(blob));
        CHECK(rec.decode == cert::DecodeStatus::ok);
        CHECK(rec.kind == cert::Kind::ssh_key);
        CHECK(rec.walked_as_object);
        CHECK(one(rec, "ssh.fingerprint") == k.fingerprint);
        CHECK(one(rec, "ssh.key.bits") == std::to_string(k.bits));
        CHECK(one(rec, "ssh.key.type") == k.type);
        CHECK(rec.key_bits == k.bits);
        CHECK(rec.id == sha256_hex(blob));
        // the same key through the bare-key grammar: one object whose bytes are the blob
        const auto parsed = cert::parse_ssh_text(std::string(k.line) + "\n", cert::SshGrammar::bare_keys, 8);
        REQUIRE(parsed.objects.size() == 1);
        CHECK(parsed.objects[0].blob == blob);
        CHECK(parsed.objects[0].kind == cert::Kind::ssh_key);
    }
}

TEST_CASE("cert_ssh: parity with ssh-keygen -Lf for the user and the host certificate", "[cert_ssh]") {
    for (const auto& c : fx::kSshCerts) {
        CAPTURE(c.name);
        const std::string blob = blob_of_line(c.line);
        const auto rec = cert::decode_ssh(as_span(blob));
        REQUIRE(rec.decode == cert::DecodeStatus::ok);
        CHECK(rec.kind == cert::Kind::ssh_cert);
        CHECK(one(rec, "ssh.cert.type") == c.cert_type);
        CHECK(one(rec, "ssh.cert.serial") == c.serial);
        CHECK(one(rec, "ssh.cert.key_id") == c.key_id);
        CHECK(join(values(rec, "ssh.principal")) == c.principals);
        CHECK(one(rec, "ssh.cert.valid_after") == c.valid_after);
        CHECK(one(rec, "ssh.cert.valid_before") == c.valid_before);
        CHECK(join(values(rec, "ssh.cert.critical_option")) == c.critical_options);
        CHECK(join(values(rec, "ssh.cert.extension")) == c.extensions);
        CHECK(one(rec, "ssh.fingerprint") == c.carried_fingerprint);
        CHECK(one(rec, "ssh.cert.ca_fingerprint") == c.ca_fingerprint);
        CHECK(one(rec, "ssh.cert.ca_key_type") == c.ca_type);
        CHECK(one(rec, "ssh.cert.sig_alg") == c.sig_alg);
        // the common columns of a certificate row
        CHECK(rec.subject == c.key_id);
        CHECK(rec.issuer == c.ca_fingerprint);
        CHECK(rec.not_before == c.valid_after);
        CHECK(rec.not_after == c.valid_before);
        CHECK(rec.sig_alg == c.sig_alg);
        CHECK_FALSE(rec.key_alg.empty());
        CHECK(rec.key_bits.has_value());
    }
}

TEST_CASE("cert_ssh: identity is the hash of the exact blob; a certificate and its key differ and share a fingerprint", "[cert_ssh]") {
    const auto& c = fx::kSshCerts[0];
    const std::string cert_blob = blob_of_line(c.line);
    const std::string key_blob = blob_of_line(key_fx("ed25519").line);
    const auto cert_rec = cert::decode_ssh(as_span(cert_blob));
    const auto key_rec = cert::decode_ssh(as_span(key_blob));
    CHECK(cert_rec.id == sha256_hex(cert_blob));
    CHECK(key_rec.id == sha256_hex(key_blob));
    CHECK(cert_rec.id != key_rec.id);
    CHECK(one(cert_rec, "ssh.fingerprint") == one(key_rec, "ssh.fingerprint"));
}

TEST_CASE("cert_ssh: totality, framing: an appended byte, a truncated byte and each length prefix changed by one", "[cert_ssh]") {
    struct Subject {
        std::string name;
        std::string blob;
        int cert_key_strings;
    };
    std::vector<Subject> subjects;
    for (const auto& k : fx::kSshKeys)
        subjects.push_back({std::string(k.name), blob_of_line(k.line), 0});
    subjects.push_back({"user_ed25519", blob_of_line(fx::kSshCerts[0].line), 1});
    subjects.push_back({"host_rsa", blob_of_line(fx::kSshCerts[1].line), 2});
    for (const auto& s : subjects) {
        CAPTURE(s.name);
        REQUIRE(cert::decode_ssh(as_span(s.blob)).decode == cert::DecodeStatus::ok);
        auto refused = [](const std::string& b) { return cert::decode_ssh(as_span(b)).decode == cert::DecodeStatus::failed; };
        CHECK(refused(s.blob + '\0'));
        CHECK(refused(s.blob.substr(0, s.blob.size() - 1)));
        CHECK(refused(std::string{}));
        const auto prefixes = length_prefixes(s.blob, s.cert_key_strings);
        REQUIRE(prefixes.size() >= 2);
        for (const auto at : prefixes) {
            for (const int delta : {1, -1}) {
                CAPTURE(at, delta);
                CHECK(refused(with_length_changed(s.blob, at, delta)));
            }
        }
    }
}

TEST_CASE("cert_ssh: totality, content: a changed byte still decodes, with a different id and the changed value", "[cert_ssh]") {
    // no signature is verified, so a changed public value or principal is another object, never the original
    const std::string key_blob = blob_of_line(key_fx("ed25519").line);
    const auto original = cert::decode_ssh(as_span(key_blob));
    std::string changed = key_blob;
    changed[4 + 11 + 4 + 5] ^= 0x01; // inside the 32-byte public value
    const auto moved = cert::decode_ssh(as_span(changed));
    REQUIRE(moved.decode == cert::DecodeStatus::ok);
    CHECK(moved.id != original.id);
    CHECK(one(moved, "ssh.fingerprint") != one(original, "ssh.fingerprint"));

    const std::string cert_blob = blob_of_line(fx::kSshCerts[0].line);
    const auto cert_original = cert::decode_ssh(as_span(cert_blob));
    const auto principal = std::ranges::find_if(cert_original.fields, [](const cert::Field& f) { return f.key == "ssh.principal"; });
    REQUIRE(principal != cert_original.fields.end());
    REQUIRE(principal->span.has_value());
    std::string cert_changed = cert_blob;
    cert_changed[principal->span->off] = 'x'; // "alice" becomes "xlice"
    const auto cert_moved = cert::decode_ssh(as_span(cert_changed));
    REQUIRE(cert_moved.decode == cert::DecodeStatus::ok);
    CHECK(cert_moved.id != cert_original.id);
    CHECK(values(cert_moved, "ssh.principal").front() == "xlice");
    CHECK(values(cert_original, "ssh.principal").front() == "alice");
}

TEST_CASE("cert_ssh: a validity past year 9999, the forever value ssh-keygen writes by default, is no date", "[cert_ssh]") {
    const std::string base = blob_of_line(fx::kSshCerts[0].line);
    // valid_after and valid_before are the two u64 after the principals string
    const std::size_t principals_at = length_prefixes(base, 1)[4];
    const auto principals_len = static_cast<std::size_t>(
        (std::uint32_t(std::uint8_t(base[principals_at])) << 24) | (std::uint32_t(std::uint8_t(base[principals_at + 1])) << 16) |
        (std::uint32_t(std::uint8_t(base[principals_at + 2])) << 8) | std::uint32_t(std::uint8_t(base[principals_at + 3])));
    const std::size_t after_at = principals_at + 4 + principals_len;
    const auto with_validity = [&](std::uint64_t after, std::uint64_t before) {
        std::string blob = base;
        for (int k = 0; k < 8; ++k) {
            blob[after_at + k] = static_cast<char>((after >> (56 - 8 * k)) & 0xFF);
            blob[after_at + 8 + k] = static_cast<char>((before >> (56 - 8 * k)) & 0xFF);
        }
        return cert::decode_ssh(as_span(blob));
    };
    constexpr std::uint64_t kLastSecond = 253402300799ULL; // 9999-12-31T23:59:59Z
    const auto forever = with_validity(0, ~std::uint64_t{0});
    REQUIRE(forever.decode == cert::DecodeStatus::ok);
    CHECK(values(forever, "ssh.cert.valid_before").empty());
    CHECK(forever.not_after.empty());
    CHECK(values(forever, "ssh.cert.valid_after").size() == 1);
    CHECK(forever.not_before == "1970-01-01T00:00:00Z");
    // the last second of year 9999 is a date; the next second is not
    const auto last = with_validity(1000, kLastSecond);
    CHECK(one(last, "ssh.cert.valid_before") == "9999-12-31T23:59:59Z");
    CHECK(last.not_after == "9999-12-31T23:59:59Z");
    const auto past = with_validity(kLastSecond + 1, kLastSecond + 1);
    REQUIRE(past.decode == cert::DecodeStatus::ok);
    CHECK(values(past, "ssh.cert.valid_before").empty());
    CHECK(values(past, "ssh.cert.valid_after").empty());
    CHECK(past.not_before.empty());
    CHECK(past.not_after.empty());
    // the one helper both decoders use
    CHECK(cert::year9999_rfc3339(kLastSecond).value_or("") == "9999-12-31T23:59:59Z");
    CHECK_FALSE(cert::year9999_rfc3339(kLastSecond + 1).has_value());
    CHECK_FALSE(cert::year9999_rfc3339(~std::uint64_t{0}).has_value());
}

TEST_CASE("cert_ssh: refusal: an unknown key type, an unknown certificate type and a webauthn-sk signature are never an object", "[cert_ssh]") {
    const std::string dss_blob = put_str("ssh-dss") + put_str("p") + put_str("q");
    const std::string dss_cert_blob = put_str("ssh-dss-cert-v01@openssh.com") + put_str("nonce");
    const std::string dss_line = "ssh-dss " + b64(dss_blob) + " c\n";
    const std::string dss_cert_line = "ssh-dss-cert-v01@openssh.com " + b64(dss_cert_blob) + " c\n";

    for (const auto grammar : {cert::SshGrammar::authorized_keys, cert::SshGrammar::bare_keys}) {
        const auto a = cert::parse_ssh_text(dss_line, grammar, 8);
        CHECK(a.objects.empty());
        CHECK(a.unknown_type == 1);
        CHECK(a.refused == 0);
        const auto b = cert::parse_ssh_text(dss_cert_line, grammar, 8);
        CHECK(b.objects.empty());
        CHECK(b.unknown_type == 1);
    }
    // remote_access_audit's own flag stays as it was: an unknown certificate type is not unknown_refused there
    const auto cert_read = sb::try_read_key(dss_cert_line, 0);
    CHECK_FALSE(cert_read.key);
    CHECK_FALSE(cert_read.unknown_refused);
    CHECK(cert_read.unknown_named);
    CHECK(sb::try_read_key(dss_line, 0).unknown_refused);

    // a certificate whose signature is a webauthn-sk signature (extra fields after the payload) is refused (#6263)
    const std::string base = blob_of_line(fx::kSshCerts[0].line);
    const auto prefixes = length_prefixes(base, 1);
    const std::size_t sig_at = prefixes.back();
    const std::string webauthn_sig = put_str("webauthn-sk-ecdsa-sha2-nistp256@openssh.com") + put_str("payload") + std::string(1, '\x01') +
                                     std::string(4, '\0') + put_str("https://example.org") + put_str("{}") + put_str("");
    const std::string webauthn_blob = base.substr(0, sig_at) + put_str(webauthn_sig);
    CHECK(cert::decode_ssh(as_span(webauthn_blob)).decode == cert::DecodeStatus::failed);
    const auto line = "ssh-ed25519-cert-v01@openssh.com " + b64(webauthn_blob) + "\n";
    const auto parsed = cert::parse_ssh_text(line, cert::SshGrammar::bare_keys, 8);
    CHECK(parsed.objects.empty());
    CHECK(parsed.unknown_type == 1);
    CHECK(parsed.refused == 0);
}

TEST_CASE("cert_ssh: refusal: a certificate signature algorithm is one of the table's names, else the line is format_unsupported", "[cert_ssh]") {
    const std::string base = blob_of_line(fx::kSshCerts[0].line);
    const std::size_t sig_at = length_prefixes(base, 1).back();
    const auto with_signature = [&](const std::string& signature) { return base.substr(0, sig_at) + put_str(signature); };
    const auto line_of = [](const std::string& blob) { return "ssh-ed25519-cert-v01@openssh.com " + b64(blob) + "\n"; };

    // the bare two-string form of a webauthn-sk name, an invented name and a certificate type name carry no more than
    // an algorithm and a payload; none is an algorithm this decoder reads
    for (const std::string alg : {"webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "invented-sig@example.org",
                                  "ssh-ed25519-cert-v01@openssh.com"}) {
        CAPTURE(alg);
        const std::string blob = with_signature(put_str(alg) + put_str("payload"));
        bool unsupported = false;
        CHECK_FALSE(sb::decode_key_blob(blob, &unsupported).has_value());
        CHECK(unsupported);
        CHECK(cert::decode_ssh(as_span(blob)).decode == cert::DecodeStatus::failed);
        for (const auto grammar : {cert::SshGrammar::authorized_keys, cert::SshGrammar::bare_keys}) {
            const auto parsed = cert::parse_ssh_text(line_of(blob), grammar, 8);
            CHECK(parsed.objects.empty());
            CHECK(parsed.unknown_type == 1);
            CHECK(parsed.refused == 0);
        }
        // remote_access_audit counts such a line malformed
        CHECK_FALSE(sb::try_read_key(line_of(blob), 0).unknown_refused);
    }

    // a known name with a defect in its own framing is malformed, never unsupported
    const std::string no_payload = with_signature(put_str("ssh-ed25519"));
    bool unsupported = true;
    CHECK_FALSE(sb::decode_key_blob(no_payload, &unsupported).has_value());
    CHECK_FALSE(unsupported);
    CHECK(cert::parse_ssh_text(line_of(no_payload), cert::SshGrammar::bare_keys, 8).refused == 1);

    // the table's plain and security-key names decode; a security-key name carries its flags and counter
    const std::string flags_and_counter = std::string(1, '\x01') + std::string(4, '\0');
    for (const std::string alg : {"ssh-ed25519", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp384"}) {
        CAPTURE(alg);
        const auto rec = cert::decode_ssh(as_span(with_signature(put_str(alg) + put_str("payload"))));
        REQUIRE(rec.decode == cert::DecodeStatus::ok);
        CHECK(rec.sig_alg == alg);
    }
    for (const std::string alg : {"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}) {
        CAPTURE(alg);
        const auto ok = cert::decode_ssh(as_span(with_signature(put_str(alg) + put_str("payload") + flags_and_counter)));
        REQUIRE(ok.decode == cert::DecodeStatus::ok);
        CHECK(ok.sig_alg == alg);
        CHECK(cert::decode_ssh(as_span(with_signature(put_str(alg) + put_str("payload")))).decode == cert::DecodeStatus::failed);
    }
}

TEST_CASE("cert_ssh: authorized_keys privacy: options are names only and no value, comment or line text is reported", "[cert_ssh]") {
    const std::string text =
        "# a comment line\n"
        "\n"
        "command=\"/usr/bin/secret-cmd --token=hunter2\",from=\"10.9.8.7\",environment=\"SECRET=abc\",no-pty,"
        "cert-authority " + std::string(key_fx("ed25519").line.substr(0, key_fx("ed25519").line.find(' ', 12))) +
        " owner-secret@laptop.example.org\n"
        "ssh-dss " + b64(put_str("ssh-dss") + put_str("p")) + " c\n"
        "restrict garbage-not-a-key\n";
    const auto parsed = cert::parse_ssh_text(text, cert::SshGrammar::authorized_keys, 16);
    REQUIRE(parsed.objects.size() == 1);
    CHECK(parsed.unknown_type == 1);
    CHECK(parsed.refused == 1);
    const auto& obj = parsed.objects[0];
    std::vector<std::string> options;
    std::string everything(obj.blob.view());
    for (const auto& p : obj.props) {
        everything += p.key + '=' + p.value + ';';
        if (p.key == "ssh.line.option")
            options.push_back(p.value);
    }
    CHECK(options == std::vector<std::string>{"command", "from", "environment", "no-pty", "cert-authority"});
    const auto rec = cert::decode_ssh(as_span(std::string(obj.blob.view())));
    for (const auto& f : rec.fields)
        everything += f.key + '=' + f.value + ';';
    for (const char* secret : {"secret-cmd", "hunter2", "10.9.8.7", "SECRET=abc", "owner-secret", "laptop.example.org"})
        CHECK(everything.find(secret) == std::string::npos);
    CHECK(obj.offset == text.find("command="));
}

TEST_CASE("cert_ssh: known_hosts privacy: a host count and a hashed flag, never a name, salt or hash", "[cert_ssh]") {
    const std::string key = std::string(key_fx("ed25519").line.substr(0, key_fx("ed25519").line.find(' ', 12)));
    const std::string text =
        "plain.example.org " + key + "\n"
        "a.example.org,b.example.org,,c.example.org " + key + "\n"
        "|1|c2FsdHNhbHRzYWx0c2FsdA==|aGFzaGhhc2hoYXNoaGFzaA== " + key + "\n"
        "@cert-authority *.example.org " + key + "\n"
        "@revoked revoked.example.org " + key + "\n"
        "@bogus other.example.org " + key + "\n";
    const auto parsed = cert::parse_ssh_text(text, cert::SshGrammar::known_hosts, 16);
    REQUIRE(parsed.objects.size() == 5);
    CHECK(parsed.refused == 1);
    const auto prop = [](const cert::SshObject& o, std::string_view k) {
        for (const auto& p : o.props)
            if (p.key == k)
                return p.value;
        return std::string("<none>");
    };
    CHECK(prop(parsed.objects[0], "ssh.known_hosts.hashed") == "false");
    CHECK(prop(parsed.objects[0], "ssh.known_hosts.host_count") == "1");
    CHECK(prop(parsed.objects[1], "ssh.known_hosts.host_count") == "3");
    CHECK(prop(parsed.objects[2], "ssh.known_hosts.hashed") == "true");
    CHECK(prop(parsed.objects[2], "ssh.known_hosts.host_count") == "1");
    CHECK(prop(parsed.objects[3], "ssh.line.option") == "cert-authority");
    CHECK(prop(parsed.objects[4], "ssh.line.option") == "revoked");
    for (const auto& o : parsed.objects) {
        std::string everything(o.blob.view());
        for (const auto& p : o.props)
            everything += p.key + '=' + p.value + ';';
        for (const char* secret : {"example.org", "c2FsdH", "aGFzaG", "salt", "plain"})
            CHECK(everything.find(secret) == std::string::npos);
    }
}

TEST_CASE("cert_ssh: known_hosts prefix: another marker, no host, empty host items and no key are refused", "[cert_ssh]") {
    const std::string key = "ssh-ed25519 AAAA";
    // what is accepted: the marker, whether the host field is hashed, how many names it holds and where the key starts
    const std::string line = "@cert-authority a,b,,c \t" + key;
    const auto plain = sb::read_known_hosts_prefix(line);
    REQUIRE(plain.has_value());
    CHECK(plain->marker == sb::KnownHostsMarker::cert_authority);
    CHECK_FALSE(plain->hashed);
    CHECK(plain->host_count == 3);
    CHECK(plain->key_at == line.find("ssh-ed25519"));
    const auto hashed = sb::read_known_hosts_prefix("|1|salt|hash " + key);
    REQUIRE(hashed.has_value());
    CHECK(hashed->hashed);
    CHECK(hashed->host_count == 1);
    CHECK(sb::read_known_hosts_prefix("@revoked h " + key)->marker == sb::KnownHostsMarker::revoked);
    CHECK(sb::read_known_hosts_prefix("h " + key)->marker == sb::KnownHostsMarker::none);
    // what is refused
    for (const std::string& refused :
         {std::string("@bogus h ") + key, std::string("@cert-authority"), std::string("@revoked"), std::string(),
          std::string("   "), std::string("h.example.org"), std::string("h.example.org \t "), std::string(",, ") + key,
          std::string("@revoked ,,, ") + key, std::string("@cert-authority  ")}) {
        CAPTURE(refused);
        CHECK_FALSE(sb::read_known_hosts_prefix(refused).has_value());
    }
}

TEST_CASE("cert_ssh: bare keys: a decoded line is an object, prose is other text, every line is in exactly one counter", "[cert_ssh]") {
    const std::string good = std::string(key_fx("rsa_3072").line);
    const std::string dss = "ssh-dss " + b64(put_str("ssh-dss") + put_str("p")) + " c";
    const std::string broken = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBROKEN c";
    const std::string text = good + "\n" + dss + "\n" + broken + "\n" + "Some prose about keys.\n" + "\n" + "# note\n" +
                             "ssh-rsa\n";
    const auto parsed = cert::parse_ssh_text(text, cert::SshGrammar::bare_keys, 16);
    CHECK(parsed.objects.size() == 1);
    CHECK(parsed.unknown_type == 1);
    CHECK(parsed.refused == 2); // the broken blob, and a bare table type name that gives no key
    CHECK(parsed.other_lines == 1);
    CHECK(parsed.oversized == 0);
    // the same file with only the unknown type, and with prose only: nothing is refused
    const auto alone = cert::parse_ssh_text(dss + "\n", cert::SshGrammar::bare_keys, 16);
    CHECK(alone.unknown_type == 1);
    CHECK(alone.refused == 0);
    CHECK(alone.objects.empty());
    const auto prose = cert::parse_ssh_text("hello\nworld AAAA\n", cert::SshGrammar::bare_keys, 16);
    CHECK(prose.other_lines == 2);
    CHECK(prose.refused == 0);
    // authorized_keys and known_hosts never use other_lines
    const auto ak = cert::parse_ssh_text("Some prose about keys.\n", cert::SshGrammar::authorized_keys, 16);
    CHECK(ak.other_lines == 0);
    CHECK(ak.refused == 1);
}

TEST_CASE("cert_ssh: bounds: an oversized line, a NUL, CRLF line ends and the object cap", "[cert_ssh]") {
    const std::string line = std::string(key_fx("ed25519").line);
    const std::string key = line.substr(0, line.find(' ', 12));
    const std::string huge = "ssh-ed25519 " + std::string(sb::kMaxKeyLine, 'A') + "\n";
    const auto a = cert::parse_ssh_text(huge + key + "\n", cert::SshGrammar::bare_keys, 8);
    CHECK(a.oversized == 1);
    CHECK(a.objects.size() == 1);
    // a NUL cuts the line: the key before it is read, the text after it is not
    const auto b = cert::parse_ssh_text(key + std::string(1, '\0') + "junk that is not read\n", cert::SshGrammar::bare_keys, 8);
    CHECK(b.objects.size() == 1);
    CHECK(b.other_lines == 0);
    // CRLF
    const auto c = cert::parse_ssh_text(key + "\r\n" + key + "\r\n", cert::SshGrammar::bare_keys, 8);
    CHECK(c.objects.size() == 2);
    // the cap
    const auto d = cert::parse_ssh_text(key + "\n" + key + "\n" + key + "\n", cert::SshGrammar::bare_keys, 2);
    CHECK(d.objects.size() == 2);
    CHECK(d.capped);
    const auto e = cert::parse_ssh_text(key + "\n" + key + "\n", cert::SshGrammar::bare_keys, 2);
    CHECK_FALSE(e.capped);
}

TEST_CASE("cert_ssh: the budget ends the read: the cap is the budget's, a step limit keeps the lines read", "[cert_ssh][budget]") {
    const std::string line = std::string(key_fx("ed25519").line);
    const std::string key = line.substr(0, line.find(' ', 12));
    const std::string text = key + "\n" + key + "\n" + key + "\n" + key + "\n";
    SECTION("the cap is a refusal that names objects") {
        auto budget = cert::budget_with_cap(2);
        const auto r = cert::parse_ssh_text(text, cert::SshGrammar::bare_keys, budget);
        CHECK(r.objects.size() == 2);
        CHECK(r.capped);
        CHECK(budget.stopped() == cert::BudgetStop::objects);
    }
    SECTION("a step limit stops between lines and keeps the lines read") {
        cert::Budget budget(cert::BudgetLimits{.steps = 3}, {}, std::nullopt, {});
        const auto r = cert::parse_ssh_text(text, cert::SshGrammar::bare_keys, budget);
        CHECK(r.objects.size() == 3);
        CHECK(r.capped);
        CHECK(budget.stopped() == cert::BudgetStop::steps);
    }
    SECTION("an action stop before the first line reads nothing and says so") {
        auto budget = cert::production_budget([] { return true; });
        const auto r = cert::parse_ssh_text(text, cert::SshGrammar::bare_keys, budget);
        CHECK(r.objects.empty());
        CHECK(r.capped);
        CHECK(cert::budget_reason(budget.stopped()) == "deadline_exceeded");
    }
}

TEST_CASE("cert_ssh: sniff: a key line at column 0 hits, other shapes do not", "[cert_ssh]") {
    const std::string line = std::string(key_fx("ed25519").line);
    CHECK(cert::ssh_key_line_start(line + "\n"));
    CHECK(cert::ssh_key_line_start("# header\n\n" + line + "\n"));
    CHECK(cert::ssh_key_line_start("ssh-ed25519\t" + kEd25519B64 + "\n"));
    // an unknown type whose blob names it is a hit (it is then reported format_unsupported)
    CHECK(cert::ssh_key_line_start("ssh-dss " + b64(put_str("ssh-dss") + put_str("p")) + " c\n"));
    // a key type inside a line, not at column 0
    CHECK_FALSE(cert::ssh_key_line_start("  " + line + "\n"));
    CHECK_FALSE(cert::ssh_key_line_start("command=\"x\" " + line + "\n"));
    CHECK_FALSE(cert::ssh_key_line_start("note: " + line + "\n"));
    // a word followed by AAAA whose blob does not name it
    CHECK_FALSE(cert::ssh_key_line_start("hello AAAAB3NzaC1yc2E c\n"));
    CHECK_FALSE(cert::ssh_key_line_start("ssh-dss AAAAB3NzaC1yc2EAAAADAQAB c\n"));
    // the sniff reads the text of the token against the name and decodes nothing: a token that starts as the name's blob
    // does is a hit whatever follows it, and one that starts as another name's blob is not. Names of every length class
    // (the blob's lead is 4 + n octets, so its last base64 group holds 0, 1 or 2 of them)
    for (const std::string name : {"ssh-dsa", "ssh-ds", "ssh-d", "ssh-dss", "x-y-zz", "nonesuch@example.org"}) {
        CAPTURE(name);
        const std::string lead = b64(put_str(name));
        CHECK(cert::ssh_key_line_start(name + " " + lead + " c\n"));
        CHECK(cert::ssh_key_line_start(name + " " + lead + "!!!! c\n"));
        CHECK(cert::ssh_key_line_start(name + " " + b64(put_str(name) + put_str("p") + put_str("q")) + "\n"));
        // the octets after the lead share a base64 character with its last one, so they never decide the hit
        CHECK(cert::ssh_key_line_start(name + " " + b64(put_str(name) + std::string(3, '\xFF')) + "\n"));
        const std::string other = b64(put_str(name + "x"));
        CHECK_FALSE(cert::ssh_key_line_start(name + " " + other + "\n"));
        CHECK_FALSE(cert::ssh_key_line_start(name + " " + b64(put_str("zz-" + name.substr(3))) + "\n"));
    }
    // a name outside the grammar of a key type is never a hit
    CHECK_FALSE(cert::ssh_key_line_start("ssh dss " + b64(put_str("ssh dss")) + "\n"));
    // a marker line and an over-long line
    CHECK_FALSE(cert::ssh_key_line_start("-----BEGIN OPENSSH-----\nAAAA\n"));
    CHECK_FALSE(cert::ssh_key_line_start("ssh-ed25519 AAAA" + std::string(sb::kMaxKeyLine, 'A') + "\n"));
    CHECK_FALSE(cert::ssh_key_line_start(""));
}

TEST_CASE("cert_ssh: every field with a span points at bytes of the blob equal to its value", "[cert_ssh]") {
    for (const auto& c : fx::kSshCerts) {
        const std::string blob = blob_of_line(c.line);
        const auto rec = cert::decode_ssh(as_span(blob));
        std::size_t with_span = 0;
        for (const auto& f : rec.fields) {
            if (!f.span)
                continue;
            ++with_span;
            CAPTURE(f.key);
            REQUIRE(f.span->off + f.span->len <= blob.size());
            CHECK(blob.substr(f.span->off, f.span->len) == f.value);
        }
        CHECK(with_span >= 3);
        // the CA key type and the signature algorithm are copied from the blob, so each carries its span
        for (const char* key : {"ssh.cert.ca_key_type", "ssh.cert.sig_alg"}) {
            CAPTURE(key);
            const auto f = std::ranges::find_if(rec.fields, [&](const cert::Field& x) { return x.key == key; });
            REQUIRE(f != rec.fields.end());
            REQUIRE(f->span.has_value());
        }
    }
}

TEST_CASE("cert_ssh: remote_access_audit reads the same decoder through its own names", "[cert_ssh]") {
    namespace ra = yuzu::remote_access_audit;
    const std::string blob = blob_of_line(fx::kSshCerts[0].line);
    const auto facts = ra::decode_key_blob(blob);
    REQUIRE(facts.has_value());
    CHECK(facts->plain_blob == sb::decode_key_blob(blob)->plain_blob);
    CHECK(ra::fingerprint_sha256(facts->plain_blob) == fx::kSshCerts[0].carried_fingerprint);
    CHECK(ra::try_read_key(std::string(fx::kSshCerts[0].line), 0).key.has_value());
}

TEST_CASE("cert_ssh: the token of a key line and the blob decoded from it are wiped, whether or not the key is read",
          "[cert_ssh][wipe]") {
    {
        // a token that decodes to bytes that are no key: both blocks are gone when the read returns
        const yuzu::test::WipeProbe probe;
        const auto refused = sb::try_read_key("ssh-rsa Zm9vYmFyZm9vYmFy", 0);
        CHECK_FALSE(refused.key.has_value());
        CHECK(yuzu::test::WipeProbe::count() == 2);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    {
        // a token that is no base64: the token block is held, the decode is refused, and the token's block is gone on return
        const yuzu::test::WipeProbe probe;
        const auto refused = sb::try_read_key("ssh-rsa Zm9v!mFyZm9vYmFy", 0);
        CHECK_FALSE(refused.key.has_value());
        CHECK(yuzu::test::WipeProbe::count() >= 1); // the control: the token block was held
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    {
        // a key that is read: the token is gone on return, and the decode is the blob the result holds, wiped with it
        const yuzu::test::WipeProbe probe;
        const char* block = nullptr;
        std::size_t capacity = 0;
        {
            const auto read = sb::try_read_key(fx::kSshKeys[0].line, 0);
            REQUIRE(read.key.has_value());
            block = read.key->blob.data();
            capacity = read.key->blob.capacity();
            CHECK(yuzu::test::WipeProbe::count() == 1);
        }
        CHECK(yuzu::test::WipeProbe::wiped_once(block, capacity));
        CHECK(yuzu::test::WipeProbe::count() == 2);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
}

TEST_CASE("cert_ssh: the blob of a parsed key line is wiped when the parse is destroyed", "[cert_ssh][wipe]") {
    const std::string line = std::string(fx::kSshKeys[0].line) + "\n";
    const yuzu::test::WipeProbe probe;
    const char* block = nullptr;
    std::size_t capacity = 0;
    {
        const auto parsed = cert::parse_ssh_text(line, cert::SshGrammar::bare_keys, 8);
        REQUIRE(parsed.objects.size() == 1);
        block = parsed.objects[0].blob.data();
        capacity = parsed.objects[0].blob.capacity();
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, capacity));
}
