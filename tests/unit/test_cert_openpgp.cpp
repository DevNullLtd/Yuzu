/**
 * test_cert_openpgp.cpp -- the OpenPGP armor reader, packet framing, keyring split and certificate decode
 * (agents/shared/cert_openpgp.hpp). Pure; SHA-1 is injected from libcrypto here. Fixtures are written by gpg in a
 * throwaway container and carry its own readings (tests/unit/cert_ssh_openpgp_fixtures.hpp); a case gpg cannot
 * write is built with the packet builder over filler material and says CONSTRUCTED.
 *
 * MUTATION NOTES (each guard was removed in turn and the named case went red):
 *  - whole-stream framing: dropping the `framing.whole` test in split_openpgp_keyring fails "a stream is framed whole"
 *    and "totality, framing"; dropping the `secret_seen` return fails "a secret key or secret subkey packet anywhere".
 *  - the attribute run (a user attribute and every signature after it): "object bytes".
 *  - the CRC-24 comparison: "armor".
 *  - key versions (`body[0] != 4`): "versions" and "totality, framing"; the exact end of the key material
 *    (`c.left() == 0`): "algorithms".
 *  - selection rule 1 (creation time and key flags from the hashed area only): "selection rules"; rule 2 (the issuer
 *    fingerprint is compared with the primary's): "selection rules"; rule 3 (the last of two equal subpackets wins):
 *    "selection rules"; rule 5 (the later packet on equal creation times): "selection rules".
 *  - a zero key expiration is no expiry: "expiry".
 *  - a signature belongs to the nearest preceding subkey: "subkey association".
 *  - rule 4 (a self-signature names the primary key as its issuer; no issuer or another key's gives no field,
 *    `pgp_is_self`): "creation time wins and the later packet on a tie" and "selection rules".
 *  - rule 6 (`expires` is the primary's creation time plus the key expiration, summed in 64 bits): "expiry".
 *  - rule 7 (`revoked` needs a 0x20 self-signature before the first subkey): "revoked keys from gpg" and "a revocation
 *    counts only before the first subkey".
 *  - rule 8, second half (a 0x10 to 0x13, 0x1F or 0x20 signature placed after a subkey gives the key no field):
 *    "subkey association" and "a revocation counts only before the first subkey".
 *  - rule 9 (a subkey's expiry is counted from the SUBKEY's creation time, its usage and expiry come only from a 0x18
 *    signature the primary key issued, and a 0x28 revokes it): "subkey association" and "a revocation counts only
 *    before the first subkey".
 *  - a hash id outside the table, public-key algorithm 16 in a signature, a signature that does not read to its exact
 *    end: "signature algorithms". An MPI whose count is not the count its leading octet gives, or is zero: "MPIs". A curve OID of
 *    255 octets: "algorithms".
 *  - a certificate starts with its primary key, holds one, and at most 4096 packets (`parse_openpgp_certificate`):
 *    "one certificate starts with its primary key".
 *  - an old-format indeterminate length (`next_packet`): "framing". Armor: data after a padded last line, a header
 *    line with no colon and a missing END marker: "armor". The length of a body line being a multiple of 4 has no case of
 *    its own: the base64 decode refuses such a line too.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_openpgp.hpp>
#include <cert_filter.hpp>
#include "cert_budget_shims.hpp"
#include <cert_x509.hpp>

#include "cert_ssh_openpgp_fixtures.hpp"
#include "secret_wipe_probe.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace fx = yuzu::test::ssh_openpgp_fixtures;
namespace bld = yuzu::test::ssh_openpgp_fixtures::builder;
using Bytes = std::vector<unsigned char>;

namespace {

cert::Sha1HexFn sha1() {
    return [](std::span<const unsigned char> d) { return yuzu::cert_x509::digest_hex(EVP_sha1(), d); };
}

std::span<const unsigned char> sp(const Bytes& b) {
    return {b.data(), b.size()};
}

cert::ObjectRecord decode_cert(const Bytes& b) {
    return cert::decode_openpgp(sp(b), sha1());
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
bool has(const cert::ObjectRecord& r, std::string_view key) {
    return !values(r, key).empty();
}
std::string join(const std::vector<std::string>& v, char sep = ',') {
    std::string out;
    for (const auto& s : v) {
        if (!out.empty())
            out += sep;
        out += s;
    }
    return out;
}
std::string time_text(std::uint64_t secs) {
    return cert::der::rfc3339_from_epoch(static_cast<std::int64_t>(secs));
}
Bytes cat(std::initializer_list<Bytes> parts) {
    return bld::cat(parts);
}
Bytes bytes_of(std::span<const unsigned char> s) {
    return Bytes(s.begin(), s.end());
}
std::size_t count_certs(const Bytes& stream, std::size_t max = 100) {
    return cert::split_openpgp_keyring(sp(stream), max).certs.size();
}

/// One public key (or subkey) packet built here, with its v4 fingerprint and key id.
struct KeyPkt {
    Bytes packet;
    Bytes fingerprint; ///< 20 octets
    Bytes key_id;      ///< the last 8
};
KeyPkt make_key(unsigned tag, std::uint32_t created, unsigned char fill = 0xAB) {
    KeyPkt k;
    const Bytes body = bld::rsa_key_body(created, fill);
    k.packet = bld::packet(tag, body);
    Bytes buf{0x99, static_cast<unsigned char>(body.size() >> 8), static_cast<unsigned char>(body.size() & 0xFF)};
    buf.insert(buf.end(), body.begin(), body.end());
    const auto hex = *yuzu::cert_x509::digest_hex(EVP_sha1(), sp(buf));
    for (std::size_t i = 0; i < 20; ++i)
        k.fingerprint.push_back(static_cast<unsigned char>(std::stoi(hex.substr(2 * i, 2), nullptr, 16)));
    k.key_id.assign(k.fingerprint.begin() + 12, k.fingerprint.end());
    return k;
}
Bytes user_id(std::string_view text) {
    return bld::packet(13, Bytes(text.begin(), text.end()));
}
/// A signature packet whose issuer is `issuer`: the fingerprint subpacket in the hashed area and the key id in the
/// unhashed one, as gpg writes them. `extra` is more hashed subpackets.
Bytes sig_by(const KeyPkt& issuer, unsigned type, const Bytes& extra) {
    return bld::packet(2, bld::sig_body(type, cat({bld::sp_issuer_fpr(issuer.fingerprint), extra}),
                                        bld::sp_issuer_kid(issuer.key_id)));
}
Bytes self_cert(const KeyPkt& k, std::uint32_t created, unsigned flags, std::optional<std::uint32_t> expiry = std::nullopt,
                unsigned type = 0x13) {
    Bytes extra = cat({bld::sp_created(created), bld::sp_key_flags(flags)});
    if (expiry)
        extra = cat({extra, bld::sp_key_expiry(*expiry)});
    return sig_by(k, type, extra);
}

constexpr std::uint32_t kT0 = 1700000000; // a creation time for hand-built keys

} // namespace

TEST_CASE("cert_openpgp: parity with gpg for every fixture", "[cert_openpgp]") {
    for (const fx::PgpKeyFixture* k : {&fx::kAlice, &fx::kBob, &fx::kCarol}) {
        CAPTURE(k->name);
        const Bytes stream = bytes_of(k->binary);
        const auto split = cert::split_openpgp_keyring(sp(stream), 8);
        REQUIRE(split.certs.size() == 1);
        CHECK(split.refused == 0);
        CHECK_FALSE(split.secret_seen);
        const Bytes obj(split.certs[0].bytes.begin(), split.certs[0].bytes.end());
        const auto rec = decode_cert(obj);
        REQUIRE(rec.decode == cert::DecodeStatus::ok);
        CHECK(rec.kind == cert::Kind::openpgp);
        CHECK(one(rec, "openpgp.version") == "4");
        CHECK(one(rec, "openpgp.fingerprint") == k->fingerprint);
        CHECK(one(rec, "openpgp.key_id") == k->key_id);
        CHECK(one(rec, "openpgp.created") == time_text(k->created));
        if (k->expires != 0)
            CHECK(one(rec, "openpgp.expires") == time_text(k->expires));
        else
            CHECK_FALSE(has(rec, "openpgp.expires"));
        CHECK(one(rec, "openpgp.key.alg") == k->alg);
        CHECK(one(rec, "openpgp.key.bits") == std::to_string(k->bits));
        if (!k->curve.empty())
            CHECK(one(rec, "openpgp.key.curve") == k->curve);
        CHECK(join(values(rec, "openpgp.usage")) == k->usage);
        CHECK(one(rec, "openpgp.revoked") == (k->revoked ? "true" : "false"));
        // gpg writes the user ids in packet order; the fixture lists them in that order
        CHECK(join(values(rec, "openpgp.user_id"), '\n') == k->user_ids);
        CHECK(rec.subject == values(rec, "openpgp.user_id").front());
        // subkeys in packet order
        REQUIRE(values(rec, "openpgp.subkey.fingerprint").size() == k->subkeys.size());
        std::size_t i = 0;
        std::map<std::string, std::vector<std::string>> group;
        const auto check_group = [&](std::size_t idx) {
            const auto& s = k->subkeys[idx];
            CHECK(group["openpgp.subkey.fingerprint"].front() == s.fingerprint);
            CHECK(group["openpgp.subkey.alg"].front() == s.alg);
            CHECK(group["openpgp.subkey.bits"].front() == std::to_string(s.bits));
            CHECK(group["openpgp.subkey.created"].front() == time_text(s.created));
            CHECK(join(group["openpgp.subkey.usage"]) == s.usage);
            if (s.expires != 0)
                CHECK(group["openpgp.subkey.expires"].front() == time_text(s.expires));
            else
                CHECK(group["openpgp.subkey.expires"].empty());
            CHECK(group["openpgp.subkey.revoked"].front() == (s.revoked ? "true" : "false"));
        };
        bool open = false;
        for (const auto& f : rec.fields) {
            if (!f.key.starts_with("openpgp.subkey."))
                continue;
            if (f.key == "openpgp.subkey.fingerprint") {
                if (open)
                    check_group(i++);
                group.clear();
                open = true;
            }
            group[f.key].push_back(f.value);
        }
        if (open)
            check_group(i++);
        CHECK(i == k->subkeys.size());
        // common columns
        CHECK(rec.key_alg == k->alg);
        CHECK(rec.not_before == time_text(k->created));
        CHECK(rec.sig_alg.starts_with(std::string(k->alg) + "-"));
    }
}

TEST_CASE("cert_openpgp: the packet tags of each fixture are the ones gpg listed", "[cert_openpgp]") {
    for (const fx::PgpKeyFixture* k : {&fx::kAlice, &fx::kBob, &fx::kCarol, &fx::kEveRevoked, &fx::kEveSubkeyRevoked}) {
        CAPTURE(k->name);
        std::string tags;
        std::size_t at = 0;
        while (at < k->binary.size()) {
            const auto p = cert::next_packet(k->binary, at);
            REQUIRE(p.has_value());
            tags += (tags.empty() ? "" : " ") + std::to_string(p->tag);
            at += p->header + p->body;
        }
        CHECK(tags == k->packet_tags);
    }
}

TEST_CASE("cert_openpgp: armor: a public block decodes to the binary export; a bad CRC, a missing END and a bad body are refused",
          "[cert_openpgp]") {
    for (const fx::PgpKeyFixture* k : {&fx::kAlice, &fx::kBob, &fx::kCarol, &fx::kEveRevoked}) {
        CAPTURE(k->name);
        yuzu::shared::SecretBytes out;
        std::vector<cert::ArmorBlock> blocks;
        CHECK(cert::dearmor_public_blocks(k->armored, out, blocks));
        REQUIRE(blocks.size() == 1);
        CHECK_FALSE(blocks[0].refused);
        CHECK(out == std::string(reinterpret_cast<const char*>(k->binary.data()), k->binary.size()));
    }
    const std::string good(fx::kAlice.armored);
    const auto run = [](const std::string& text, std::size_t& blocks_n, bool& refused) {
        yuzu::shared::SecretBytes out;
        std::vector<cert::ArmorBlock> blocks;
        const bool clean = cert::dearmor_public_blocks(text, out, blocks);
        blocks_n = blocks.size();
        refused = !blocks.empty() && blocks[0].refused;
        return clean;
    };
    std::size_t n = 0;
    bool refused = false;
    // a wrong CRC-24: change the first character of the checksum line
    std::string bad_crc = good;
    const auto crc_at = bad_crc.rfind("\n=");
    REQUIRE(crc_at != std::string::npos);
    bad_crc[crc_at + 2] = bad_crc[crc_at + 2] == 'A' ? 'B' : 'A';
    CHECK_FALSE(run(bad_crc, n, refused));
    CHECK(n == 1);
    CHECK(refused);
    // a missing END line
    const std::string no_end = good.substr(0, good.find("-----END"));
    CHECK_FALSE(run(no_end, n, refused));
    CHECK(refused);
    // a body that is not base64
    std::string bad_body = good;
    const auto body_at = bad_body.find("\n\n") + 2;
    bad_body[body_at] = '!';
    CHECK_FALSE(run(bad_body, n, refused));
    CHECK(refused);
    // text that is not armor at all
    CHECK(run("hello\nworld\n", n, refused));
    CHECK(n == 0);
    // a block with any other label is never decoded and its body is not copied
    const std::string other =
        "-----BEGIN PGP MESSAGE-----\n\nAAAAAAAAAAAAAAAAAAAA\n-----END PGP MESSAGE-----\n"
        "-----BEGIN PGP SIGNATURE-----\n\nQUJDREVGR0hJSktM\n-----END PGP SIGNATURE-----\n";
    yuzu::shared::SecretBytes out;
    std::vector<cert::ArmorBlock> blocks;
    CHECK(cert::dearmor_public_blocks(other, out, blocks));
    CHECK(blocks.empty());
    CHECK(out.empty());
    // data after the padded last line of a body, and a header line with no colon, are refused; the same text without the
    // defect is clean
    const std::string begin = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n";
    const std::string end = "-----END PGP PUBLIC KEY BLOCK-----\n";
    CHECK_FALSE(run(begin + "\nQUI=\nQUJD\n" + end, n, refused));
    CHECK(refused);
    CHECK_FALSE(run(begin + "Version GnuPG\n\nQUJD\n" + end, n, refused));
    CHECK(refused);
    CHECK(run(begin + "Version: GnuPG\n\nQUJD\nQUI=\n" + end, n, refused));
    CHECK_FALSE(refused);
    // two public blocks in one text are two streams
    out.clear();
    blocks.clear();
    CHECK(cert::dearmor_public_blocks(good + "\n" + std::string(fx::kBob.armored), out, blocks));
    CHECK(blocks.size() == 2);
}

TEST_CASE("cert_openpgp: framing: old and new headers, and the refusals", "[cert_openpgp]") {
    const auto frame_of = [](const Bytes& b) { return cert::next_packet(sp(b), 0); };
    const Bytes five(5, 'x');
    const Bytes two_hundred(200, 'x');
    const Bytes big(9000, 'x');
    struct Row {
        Bytes packet;
        std::size_t header;
        std::size_t body;
    };
    const std::vector<Row> rows = {
        {bld::packet(13, five), 2, 5},
        {bld::packet(13, two_hundred), 3, 200},
        {bld::packet(13, big), 6, 9000},
        {bld::packet_long_form(13, five), 6, 5},
        {bld::old_packet(13, five, 0), 2, 5},
        {bld::old_packet(13, two_hundred, 1), 3, 200},
        {bld::old_packet(13, five, 2), 5, 5},
    };
    for (const auto& r : rows) {
        const auto p = frame_of(r.packet);
        REQUIRE(p.has_value());
        CHECK(p->tag == 13);
        CHECK(p->header == r.header);
        CHECK(p->body == r.body);
    }
    CHECK_FALSE(frame_of(Bytes{0xCD, 0xE0, 1, 2, 3}).has_value()); // a partial body length
    CHECK_FALSE(frame_of(Bytes{0xCD, 0xFE, 1, 2, 3}).has_value());
    CHECK_FALSE(frame_of(Bytes{0x9B, 1, 2, 3}).has_value());       // old format, indeterminate length
    CHECK_FALSE(frame_of(Bytes{0x9B, 0, 0, 0, 1, 'x'}).has_value()); // the same, never read as a four-octet length
    CHECK_FALSE(frame_of(Bytes{0x4D, 1, 2}).has_value());          // bit 7 clear
    CHECK_FALSE(frame_of(Bytes{0xCD, 9, 1, 2}).has_value());       // a length past the buffer
    CHECK_FALSE(frame_of(Bytes{0xCD}).has_value());
    CHECK_FALSE(frame_of(Bytes{0xCD, 255, 0, 0}).has_value());
    CHECK_FALSE(cert::next_packet(sp(Bytes{}), 0).has_value());
    // a stream of packets of each form is whole
    const Bytes stream = cat({rows[0].packet, rows[4].packet, rows[6].packet});
    CHECK(cert::frame_openpgp_stream(sp(stream)).whole);
    CHECK_FALSE(cert::frame_openpgp_stream(sp(Bytes{})).whole);
}

TEST_CASE("cert_openpgp: a stream is framed whole before any certificate is emitted", "[cert_openpgp]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const Bytes bob = bytes_of(fx::kBob.binary);
    CHECK(count_certs(cat({alice, bob})) == 2);
    for (const Bytes& tail : {Bytes{0x00}, Bytes{0xCD}, Bytes{0xCD, 0xE0, 1, 2}, Bytes{0x9B, 1}, Bytes{0xCD, 9, 1}}) {
        const auto split = cert::split_openpgp_keyring(sp(cat({alice, bob, tail})), 8);
        CHECK(split.certs.empty()); // not the two good certificates before the bad tail
        CHECK(split.refused == 1);
    }
    // a malformed header between two good certificates
    const auto mid = cert::split_openpgp_keyring(sp(cat({alice, Bytes{0xCD, 0xE0, 1}, bob})), 8);
    CHECK(mid.certs.empty());
    CHECK(mid.refused == 1);
    CHECK(cert::split_openpgp_keyring(sp(Bytes{}), 8).refused == 1);
}

TEST_CASE("cert_openpgp: a marker or ring trust packet before the first key is left out, not an unsupported stream",
          "[cert_openpgp]") {
    // mutation: dropping the tag 10 / 12 skip before the first primary key makes both cases read unsupported=1, certs=0
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const Bytes marker{0xCA, 3, 'P', 'G', 'P'};      // tag 10, the literal "PGP"
    const Bytes ring_trust{0xCC, 2, 0x01, 0x00};     // tag 12, two octets
    for (const Bytes& lead : {marker, ring_trust, cat({marker, ring_trust})}) {
        const auto split = cert::split_openpgp_keyring(sp(cat({lead, alice})), 8);
        CHECK(split.certs.size() == 1);
        CHECK(split.unsupported == 0);
        CHECK(split.refused == 0);
    }
    // the control: a first packet of any other kind is still an unsupported stream
    const auto other = cert::split_openpgp_keyring(sp(cat({Bytes{0xC2, 2, 0, 0}, alice})), 8);
    CHECK(other.certs.empty());
    CHECK(other.unsupported == 1);
    // a stream of nothing but those packets holds no key: unsupported, never a silent empty answer
    const auto only = cert::split_openpgp_keyring(sp(cat({marker, ring_trust})), 8);
    CHECK(only.certs.empty());
    CHECK(only.unsupported == 1);
    CHECK(only.refused == 0);
}

TEST_CASE("cert_openpgp: the de-armor buffer is reserved up front, so it never reallocates", "[cert_openpgp]") {
    // mutation: dropping the reserve leaves the capacity at the growth of the decoded bytes (about 1.7 KB here), far below
    // the text size, because a long armor header line is text that decodes to nothing
    std::string text(fx::kAlice.armored);
    const std::string begin = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n";
    REQUIRE(text.starts_with(begin));
    text.insert(begin.size(), "Comment: " + std::string(100000, 'x') + "\n");
    yuzu::shared::SecretBytes out;
    std::vector<cert::ArmorBlock> blocks;
    CHECK(cert::dearmor_public_blocks(text, out, blocks));
    CHECK(out.size() < 4096);
    CHECK(out.capacity() >= text.size());
}

TEST_CASE("cert_openpgp: object bytes are the tag 6, 13, 2 and 14 packets; trust, markers and attribute runs are left out",
          "[cert_openpgp]") {
    // CONSTRUCTED: one certificate with a user attribute, three signatures after it and a ring trust packet between
    const KeyPkt primary = make_key(6, kT0);
    const KeyPkt sub = make_key(14, kT0 + 10, 0xCC);
    const Bytes uid = user_id("Zed <zed@example.org>");
    const Bytes good_self = self_cert(primary, kT0 + 100, 0x03, 1000);
    const Bytes attr = bld::packet(17, Bytes(40, 'p'));
    const Bytes attr_sig_1 = self_cert(primary, kT0 + 900, 0x01, 5, 0x13); // newer, other flags and expiry
    const Bytes trust = bld::packet(12, Bytes{0, 1, 2});
    const Bytes attr_sig_2 = self_cert(primary, kT0 + 901, 0x01, 6, 0x13);
    const Bytes marker = bld::packet(10, Bytes{'P', 'G', 'P'});
    const Bytes bind = sig_by(primary, 0x18, cat({bld::sp_created(kT0 + 20), bld::sp_key_flags(0x0C)}));
    const Bytes stream = cat({primary.packet, uid, good_self, attr, attr_sig_1, trust, attr_sig_2, marker, sub.packet, bind});
    const auto split = cert::split_openpgp_keyring(sp(stream), 8);
    REQUIRE(split.certs.size() == 1);
    const Bytes expected = cat({primary.packet, uid, good_self, sub.packet, bind});
    CHECK(Bytes(split.certs[0].bytes.begin(), split.certs[0].bytes.end()) == expected);
    CHECK(split.certs[0].offset == 0);
    const auto rec = decode_cert(expected);
    REQUIRE(rec.decode == cert::DecodeStatus::ok);
    // the skipped newer self-signature changed neither usage nor expiry
    CHECK(join(values(rec, "openpgp.usage")) == "certify,sign");
    CHECK(one(rec, "openpgp.expires") == time_text(std::uint64_t{kT0} + 1000));
    // an attribute run closed by a user id, then a signature over that user id, is kept
    const Bytes uid2 = user_id("Zed Two <zed2@example.org>");
    const Bytes sig_uid2 = self_cert(primary, kT0 + 200, 0x03);
    const Bytes stream2 = cat({primary.packet, uid, good_self, attr, attr_sig_1, uid2, sig_uid2});
    const auto split2 = cert::split_openpgp_keyring(sp(stream2), 8);
    REQUIRE(split2.certs.size() == 1);
    CHECK(Bytes(split2.certs[0].bytes.begin(), split2.certs[0].bytes.end()) == cat({primary.packet, uid, good_self, uid2, sig_uid2}));
    // the second certificate's offset is where its primary packet starts
    const auto two = cert::split_openpgp_keyring(sp(cat({expected, expected})), 8);
    REQUIRE(two.certs.size() == 2);
    CHECK(two.certs[1].offset == expected.size());
}

TEST_CASE("cert_openpgp: a secret key or secret subkey packet anywhere gives no certificate", "[cert_openpgp]") {
    // CONSTRUCTED: a tag 5 or 7 packet whose body is filler; no key material of any kind is here
    const KeyPkt k = make_key(6, kT0);
    const Bytes uid = user_id("Zed");
    const Bytes good = cat({k.packet, uid, self_cert(k, kT0 + 1, 0x03)});
    const Bytes secret5 = bld::packet(5, Bytes(20, 's'));
    const Bytes secret7 = bld::packet(7, Bytes(20, 's'));
    for (const Bytes& secret : {secret5, secret7}) {
        const auto check = [&](const Bytes& stream, std::size_t max = 8) {
            const auto s = cert::split_openpgp_keyring(sp(stream), max);
            CHECK(s.secret_seen);
            CHECK(s.certs.empty());
        };
        check(cat({secret, good}));                                   // first
        check(cat({good, secret}));                                   // last
        check(cat({good, bld::packet(1, Bytes(4, 0)), good, secret})); // after an unsupported tag that ends the walk
        check(cat({good, good, secret}), 1);                          // after the max_certs-th certificate
        // after a certificate refused for more than 4096 packets
        Bytes many = k.packet;
        for (std::size_t i = 0; i < cert::kMaxCertPackets + 2; ++i)
            many = cat({many, user_id("u")});
        check(cat({many, secret}));
    }
}

TEST_CASE("cert_openpgp: totality, framing: every truncation, an appended byte and each header rewrite", "[cert_openpgp]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const auto full = cert::split_openpgp_keyring(sp(alice), 8);
    REQUIRE(full.certs.size() == 1);
    const std::string full_id = cert::object_id({reinterpret_cast<const unsigned char*>(full.certs[0].bytes.data()), full.certs[0].bytes.size()});
    // packet boundaries
    std::set<std::size_t> boundaries{0};
    for (std::size_t at = 0; at < alice.size();) {
        const auto p = cert::next_packet(sp(alice), at);
        REQUIRE(p.has_value());
        at += p->header + p->body;
        boundaries.insert(at);
    }
    for (std::size_t cut = 0; cut < alice.size(); ++cut) {
        CAPTURE(cut);
        const Bytes head(alice.begin(), alice.begin() + static_cast<std::ptrdiff_t>(cut));
        const auto s = cert::split_openpgp_keyring(sp(head), 8);
        if (boundaries.contains(cut) && cut != 0) {
            // a cut on a packet boundary is a shorter keyring: it may give a certificate, never the original one
            for (const auto& c : s.certs)
                CHECK(cert::object_id({reinterpret_cast<const unsigned char*>(c.bytes.data()), c.bytes.size()}) != full_id);
        } else {
            CHECK(s.certs.empty());
            CHECK((s.refused != 0 || s.unsupported != 0));
        }
    }
    // an appended byte
    CHECK(cert::split_openpgp_keyring(sp(cat({alice, Bytes{0x00}})), 8).certs.empty());
    // each length octet of each packet changed by one never gives the original certificate
    for (std::size_t at = 0; at < alice.size();) {
        const auto p = cert::next_packet(sp(alice), at);
        REQUIRE(p.has_value());
        for (std::size_t i = 1; i < p->header; ++i) {
            for (const int delta : {1, -1}) {
                Bytes m = alice;
                m[at + i] = static_cast<unsigned char>(m[at + i] + delta);
                const auto s = cert::split_openpgp_keyring(sp(m), 8);
                for (const auto& c : s.certs)
                    CHECK(cert::object_id({reinterpret_cast<const unsigned char*>(c.bytes.data()), c.bytes.size()}) != full_id);
            }
        }
        // a header rewritten to a partial or indeterminate length
        Bytes partial = alice;
        partial[at] = 0xC0 | static_cast<unsigned char>(p->tag);
        partial[at + 1] = 0xE0;
        CHECK(cert::split_openpgp_keyring(sp(partial), 8).certs.empty());
        Bytes indeterminate = alice;
        indeterminate[at] = static_cast<unsigned char>(0x80 | (p->tag << 2) | 3);
        CHECK(cert::split_openpgp_keyring(sp(indeterminate), 8).certs.empty());
        at += p->header + p->body;
    }
    // a changed version octet of the primary key packet is a certificate the decoder does not read: it is kept, whole
    const auto first = *cert::next_packet(sp(alice), 0);
    Bytes v5 = alice;
    v5[first.header] = 5;
    const auto vs = cert::split_openpgp_keyring(sp(v5), 8);
    REQUIRE(vs.certs.size() == 1);
    CHECK(vs.certs[0].bytes.size() == v5.size());
    CHECK(vs.unsupported == 0);
    CHECK(vs.refused == 0);
    // a tag rewritten to 5 or 7 is a secret packet: no certificate
    for (const unsigned tag : {5u, 7u}) {
        Bytes t = alice;
        t[0] = static_cast<unsigned char>(0xC0 | tag);
        const auto ts = cert::split_openpgp_keyring(sp(t), 8);
        CHECK(ts.secret_seen);
        CHECK(ts.certs.empty());
    }
}

TEST_CASE("cert_openpgp: totality, content: a changed byte still gives one object, with another id and the changed value", "[cert_openpgp]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const auto original_split = cert::split_openpgp_keyring(sp(alice), 8);
    REQUIRE(original_split.certs.size() == 1);
    const Bytes original(original_split.certs[0].bytes.begin(), original_split.certs[0].bytes.end());
    const auto original_rec = decode_cert(original);
    const auto original_user = one(original_rec, "openpgp.user_id");
    const auto user_span = std::ranges::find_if(original_rec.fields, [](const cert::Field& f) { return f.key == "openpgp.user_id"; })->span;
    REQUIRE(user_span.has_value());
    const auto primary = *cert::next_packet(sp(original), 0);

    const auto mutate = [&](std::size_t at) {
        Bytes m = original;
        m[at] ^= 0x01;
        return decode_cert(m);
    };
    // a user id byte
    const auto u = mutate(user_span->off);
    REQUIRE(u.decode == cert::DecodeStatus::ok);
    CHECK(u.id != original_rec.id);
    CHECK(one(u, "openpgp.user_id") != original_user);
    CHECK(one(u, "openpgp.fingerprint") == one(original_rec, "openpgp.fingerprint"));
    // the creation time (it is part of the fingerprint)
    const auto c = mutate(primary.header + 1 + 3);
    REQUIRE(c.decode == cert::DecodeStatus::ok);
    CHECK(c.id != original_rec.id);
    CHECK(one(c, "openpgp.created") != one(original_rec, "openpgp.created"));
    CHECK(one(c, "openpgp.fingerprint") != one(original_rec, "openpgp.fingerprint"));
    // a byte of the public modulus below its top octet
    const auto m = mutate(primary.header + 6 + 2 + 5);
    REQUIRE(m.decode == cert::DecodeStatus::ok);
    CHECK(m.id != original_rec.id);
    CHECK(one(m, "openpgp.fingerprint") != one(original_rec, "openpgp.fingerprint"));
    // a byte of the first signature's material (the last byte of that packet)
    std::size_t at = 0;
    std::size_t sig_end = 0;
    while (at < original.size()) {
        const auto p = *cert::next_packet(sp(original), at);
        at += p.header + p.body;
        if (p.tag == 2 && sig_end == 0)
            sig_end = at;
    }
    const auto s = mutate(sig_end - 1);
    REQUIRE(s.decode == cert::DecodeStatus::ok);
    CHECK(s.id != original_rec.id);
    CHECK(one(s, "openpgp.fingerprint") == one(original_rec, "openpgp.fingerprint"));
}

TEST_CASE("cert_openpgp: versions: a version 3, 5 or 6 key and a version 3 or 6 signature parse as unsupported, and the splitter keeps the certificate",
          "[cert_openpgp]") {
    const KeyPkt k = make_key(6, kT0);
    const Bytes uid = user_id("Zed");
    const Bytes sig = self_cert(k, kT0 + 1, 0x03);
    for (const int version : {3, 5, 6}) {
        Bytes body = bld::rsa_key_body(kT0);
        body[0] = static_cast<unsigned char>(version);
        const auto parsed = cert::parse_openpgp_certificate(sp(cat({bld::packet(6, body), uid, sig})));
        CHECK(parsed.status == cert::PgpParse::unsupported);
        const auto split = cert::split_openpgp_keyring(sp(cat({bld::packet(6, body), uid, sig})), 8);
        CHECK(split.certs.size() == 1);
        CHECK(split.unsupported == 0);
        CHECK(split.refused == 0);
    }
    for (const int version : {3, 6}) {
        Bytes body = bld::sig_body(0x13, cat({bld::sp_issuer_fpr(k.fingerprint), bld::sp_created(kT0)}), bld::sp_issuer_kid(k.key_id));
        body[0] = static_cast<unsigned char>(version);
        const auto parsed = cert::parse_openpgp_certificate(sp(cat({k.packet, uid, bld::packet(2, body)})));
        CHECK(parsed.status == cert::PgpParse::unsupported);
    }
}

TEST_CASE("cert_openpgp: algorithms: each arm reads to the exact end; an extra octet is refused; an unknown one is unsupported",
          "[cert_openpgp]") {
    using bld::mpi;
    const auto key_with = [](unsigned alg, const Bytes& material) {
        Bytes body{4, 0, 0, 0, 1, static_cast<unsigned char>(alg)};
        body.insert(body.end(), material.begin(), material.end());
        return body;
    };
    const Bytes oid_p256{8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
    const Bytes oid_ed25519{9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01};
    struct Row {
        unsigned alg;
        Bytes material;
        std::size_t bits;
        const char* curve;
    };
    const std::vector<Row> rows = {
        {1, cat({mpi(2048), mpi(17)}), 2048, ""},
        {17, cat({mpi(1024), mpi(160), mpi(1024), mpi(1024)}), 1024, ""},
        {16, cat({mpi(1024), mpi(8), mpi(1024)}), 1024, ""},
        {18, cat({oid_p256, mpi(521), Bytes{3, 1, 8, 7}}), 256, "nistp256"},
        {19, cat({oid_p256, mpi(521)}), 256, "nistp256"},
        {22, cat({oid_ed25519, mpi(263)}), 255, "ed25519"},
        {25, Bytes(32, 7), 255, "x25519"},
        {26, Bytes(56, 7), 448, "x448"},
        {27, Bytes(32, 7), 255, "ed25519"},
        {28, Bytes(57, 7), 448, "ed448"},
    };
    for (const auto& r : rows) {
        CAPTURE(r.alg);
        const Bytes body = key_with(r.alg, r.material);
        const Bytes uid = user_id("Zed");
        const auto parsed = cert::parse_openpgp_certificate(sp(cat({bld::packet(6, body), uid})));
        REQUIRE(parsed.status == cert::PgpParse::ok);
        CHECK(parsed.cert.primary.alg == r.alg);
        CHECK(parsed.cert.primary.bits == r.bits);
        CHECK(parsed.cert.primary.curve == r.curve);
        Bytes extra = body;
        extra.push_back(0);
        CHECK(cert::parse_openpgp_certificate(sp(cat({bld::packet(6, extra), uid}))).status == cert::PgpParse::malformed);
        Bytes shorter = body;
        shorter.pop_back();
        CHECK(cert::parse_openpgp_certificate(sp(cat({bld::packet(6, shorter), uid}))).status == cert::PgpParse::malformed);
    }
    CHECK(cert::parse_openpgp_certificate(sp(cat({bld::packet(6, key_with(99, Bytes(10, 0))), user_id("Zed")}))).status ==
          cert::PgpParse::unsupported);
    // a curve OID length of 255 is never read, however many octets follow it
    const Bytes long_oid = cat({Bytes{255}, Bytes(255, 1), mpi(521)});
    CHECK(cert::parse_openpgp_certificate(sp(cat({bld::packet(6, key_with(19, long_oid)), user_id("Zed")}))).status ==
          cert::PgpParse::malformed);
}

TEST_CASE("cert_openpgp: signature algorithms: a hash id outside the table and public-key algorithm 16 are unsupported",
          "[cert_openpgp]") {
    const KeyPkt k = make_key(6, kT0);
    const Bytes uid = user_id("Zed");
    const Bytes hashed = cat({bld::sp_issuer_fpr(k.fingerprint), bld::sp_created(kT0)});
    const auto with_sig = [&](const Bytes& sig_body) { return cat({k.packet, uid, bld::packet(2, sig_body)}); };

    // every hash id of the table decodes and is named; any other id is a signature this build does not read
    for (const unsigned hash : {1u, 2u, 3u, 8u, 9u, 10u, 11u, 12u, 14u}) {
        CAPTURE(hash);
        const Bytes cert_bytes = with_sig(bld::sig_body(0x13, hashed, bld::sp_issuer_kid(k.key_id), hash));
        REQUIRE(cert::parse_openpgp_certificate(sp(cert_bytes)).status == cert::PgpParse::ok);
        const auto rec = decode_cert(cert_bytes);
        REQUIRE(rec.decode == cert::DecodeStatus::ok);
        CHECK(rec.sig_alg == "rsa-" + one(rec, "openpgp.self_sig.hash_alg"));
    }
    for (const unsigned hash : {0u, 4u, 5u, 6u, 7u, 13u, 15u, 255u}) {
        CAPTURE(hash);
        const Bytes cert_bytes = with_sig(bld::sig_body(0x13, hashed, bld::sp_issuer_kid(k.key_id), hash));
        CHECK(cert::parse_openpgp_certificate(sp(cert_bytes)).status == cert::PgpParse::unsupported);
        const auto rec = decode_cert(cert_bytes);
        CHECK(rec.decode == cert::DecodeStatus::unsupported);
        CHECK(rec.walked_as_object); // a certificate this build does not decode: its row and bytes are delivered
        CHECK(rec.fields.empty());
        const auto split = cert::split_openpgp_keyring(sp(cert_bytes), 8);
        CHECK(split.certs.size() == 1); // delivered with its bytes and no decoded field
        CHECK(split.unsupported == 0);
        CHECK(split.refused == 0);
    }

    // a signature reads to its exact end: one octet after its MPI is a malformed packet
    Bytes padded_sig = bld::sig_body(0x13, hashed, bld::sp_issuer_kid(k.key_id));
    padded_sig.push_back(0);
    CHECK(cert::parse_openpgp_certificate(sp(with_sig(padded_sig))).status == cert::PgpParse::malformed);

    // algorithm 16 (Elgamal) signs nothing in a version 4 signature: it is not read, whatever follows
    Bytes elgamal = bld::sig_body(0x13, hashed, bld::sp_issuer_kid(k.key_id));
    elgamal[2] = 16;
    CHECK(cert::parse_openpgp_certificate(sp(with_sig(elgamal))).status == cert::PgpParse::unsupported);
    const Bytes two_mpis = [&] {
        Bytes b = elgamal;
        const Bytes m = bld::mpi(1024, 0xCD);
        b.insert(b.end(), m.begin(), m.end());
        return b;
    }();
    CHECK(cert::parse_openpgp_certificate(sp(with_sig(two_mpis))).status == cert::PgpParse::unsupported);
}

TEST_CASE("cert_openpgp: MPIs: a bit count is the count the leading octet gives, in a key and in a signature", "[cert_openpgp]") {
    const Bytes uid = user_id("Zed");
    const Bytes e{0x00, 0x11, 0x01, 0x00, 0x01};
    // an RSA key whose n is `n`
    const auto key_with_n = [&](const Bytes& n) {
        Bytes body{4};
        bld::put_be(body, kT0, 4);
        body.push_back(1);
        body.insert(body.end(), n.begin(), n.end());
        body.insert(body.end(), e.begin(), e.end());
        return cat({bld::packet(6, body), uid});
    };
    // `bits` as the count, then `octets` octets that start with `first` and are 0xFF after it
    const auto mpi_of = [](std::size_t bits, std::size_t octets, unsigned char first) {
        Bytes out;
        bld::put_be(out, bits, 2);
        out.push_back(first);
        out.insert(out.end(), octets - 1, 0xFF);
        return out;
    };
    const auto status = [&](const Bytes& n) { return cert::parse_openpgp_certificate(sp(key_with_n(n))).status; };

    CHECK(status(mpi_of(1024, 128, 0xFF)) == cert::PgpParse::ok);
    CHECK(status(mpi_of(1017, 128, 0x01)) == cert::PgpParse::ok);
    CHECK(status(mpi_of(1020, 128, 0x0F)) == cert::PgpParse::ok);
    // a padded MPI: a zero leading octet under a count that includes it
    CHECK(status(mpi_of(1024, 128, 0x00)) == cert::PgpParse::malformed);
    // a count above what the leading octet completes, and one below it
    CHECK(status(mpi_of(1024, 128, 0x01)) == cert::PgpParse::malformed);
    CHECK(status(mpi_of(1020, 128, 0xFF)) == cert::PgpParse::malformed);
    // the octets of a count that runs past the packet
    CHECK(status(mpi_of(2048, 128, 0xFF)) == cert::PgpParse::malformed);
    // a zero-bit MPI (the two octets 00 00, no value): refused, never a key of zero bits
    CHECK(status(Bytes{0x00, 0x00}) == cert::PgpParse::malformed);
    CHECK(cert::split_openpgp_keyring(sp(key_with_n(Bytes{0x00, 0x00})), 8).certs.empty());
    // a padded RSA n never reports a key size the key does not have
    CHECK(cert::split_openpgp_keyring(sp(key_with_n(mpi_of(1024, 128, 0x00))), 8).certs.empty());
    CHECK(cert::split_openpgp_keyring(sp(key_with_n(mpi_of(1024, 128, 0x00))), 8).refused == 1);

    // the same rule reads a signature's MPI
    const KeyPkt k = make_key(6, kT0);
    const Bytes hashed = cat({bld::sp_issuer_fpr(k.fingerprint), bld::sp_created(kT0)});
    Bytes sig = bld::sig_body(0x13, hashed, bld::sp_issuer_kid(k.key_id));
    REQUIRE(cert::parse_openpgp_certificate(sp(cat({k.packet, uid, bld::packet(2, sig)}))).status == cert::PgpParse::ok);
    sig[sig.size() - 130] = 0x03; // the count 0x03FF = 1023, under a leading octet that completes 1024
    sig[sig.size() - 129] = 0xFF;
    CHECK(cert::parse_openpgp_certificate(sp(cat({k.packet, uid, bld::packet(2, sig)}))).status == cert::PgpParse::malformed);
}

TEST_CASE("cert_openpgp: subpackets: an overrunning area is refused and an unknown type is skipped by length", "[cert_openpgp]") {
    const KeyPkt k = make_key(6, kT0);
    const Bytes uid = user_id("Zed");
    // a hashed area whose last subpacket claims more octets than the area holds
    Bytes overrun = cat({bld::sp_created(kT0), Bytes{50, 27, 1}});
    CHECK(cert::parse_openpgp_certificate(sp(cat({k.packet, uid, bld::packet(2, bld::sig_body(0x13, overrun, Bytes{}))}))).status ==
          cert::PgpParse::malformed);
    // an area that is one octet too long for its subpackets
    Bytes stray = cat({bld::sp_created(kT0), Bytes{0}});
    CHECK(cert::parse_openpgp_certificate(sp(cat({k.packet, uid, bld::packet(2, bld::sig_body(0x13, stray, Bytes{}))}))).status ==
          cert::PgpParse::malformed);
    // a creation time of the wrong size
    CHECK(cert::parse_openpgp_certificate(sp(cat({k.packet, uid, bld::packet(2, bld::sig_body(0x13, bld::subpacket(2, Bytes{1, 2}), Bytes{}))}))).status ==
          cert::PgpParse::malformed);
    // an unknown subpacket type (101) is skipped by its length and the rest is read
    const Bytes unknown = bld::subpacket(101, Bytes(7, 0xEE));
    const auto good = cert::parse_openpgp_certificate(
        sp(cat({k.packet, uid, sig_by(k, 0x13, cat({unknown, bld::sp_created(kT0 + 5), bld::sp_key_flags(0x03)}))})));
    REQUIRE(good.status == cert::PgpParse::ok);
    CHECK(good.cert.sigs.at(0).created == kT0 + 5);
    CHECK(good.cert.sigs.at(0).key_flags == 3);
}

TEST_CASE("cert_openpgp: expiry: a zero key expiration is no expiry; a non-zero one is counted from the key's own creation time",
          "[cert_openpgp]") {
    const KeyPkt p = make_key(6, kT0);
    const KeyPkt s = make_key(14, kT0 + 500, 0xCC);
    const Bytes uid = user_id("Zed");
    const auto build = [&](std::uint32_t primary_expiry, std::uint32_t sub_expiry) {
        return cat({p.packet, uid, self_cert(p, kT0 + 1, 0x03, primary_expiry), s.packet,
                    sig_by(p, 0x18, cat({bld::sp_created(kT0 + 501), bld::sp_key_flags(0x0C), bld::sp_key_expiry(sub_expiry)}))});
    };
    const auto zero = decode_cert(build(0, 0));
    REQUIRE(zero.decode == cert::DecodeStatus::ok);
    CHECK_FALSE(has(zero, "openpgp.expires"));
    CHECK_FALSE(has(zero, "openpgp.subkey.expires"));
    CHECK(zero.not_after.empty());
    const auto set = decode_cert(build(1000, 2000));
    CHECK(one(set, "openpgp.expires") == time_text(std::uint64_t{kT0} + 1000));
    CHECK(one(set, "openpgp.subkey.expires") == time_text(std::uint64_t{kT0} + 500 + 2000)); // the subkey's own creation time
    CHECK(set.not_after == time_text(std::uint64_t{kT0} + 1000));
    // summed in 64 bits: a creation time and an expiry that overflow 32 bits
    const KeyPkt late = make_key(6, 0xF0000000u);
    const auto wide = decode_cert(cat({late.packet, uid, self_cert(late, 0xF0000001u, 0x03, 0x20000000u)}));
    CHECK(one(wide, "openpgp.expires") == time_text(std::uint64_t{0xF0000000u} + 0x20000000u));
}

TEST_CASE("cert_openpgp: selection rules, each with hand-built packets (CONSTRUCTED)", "[cert_openpgp]") {
    const KeyPkt p = make_key(6, kT0);
    const KeyPkt other = make_key(6, kT0 + 77, 0x5A);
    const Bytes uid = user_id("Zed");

    SECTION("rule 1: expiry and flags in the unhashed area are ignored, alone and against a different hashed value") {
        const Bytes only_unhashed = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_issuer_fpr(p.fingerprint), bld::sp_created(kT0 + 1)}),
                                                                  cat({bld::sp_key_expiry(5), bld::sp_key_flags(0x02)})));
        const auto a = decode_cert(cat({p.packet, uid, only_unhashed}));
        REQUIRE(a.decode == cert::DecodeStatus::ok);
        CHECK_FALSE(has(a, "openpgp.expires"));
        CHECK_FALSE(has(a, "openpgp.usage"));
        const Bytes both = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_issuer_fpr(p.fingerprint), bld::sp_created(kT0 + 1), bld::sp_key_expiry(100), bld::sp_key_flags(0x01)}),
                                                       cat({bld::sp_key_expiry(5), bld::sp_key_flags(0x02)})));
        const auto b = decode_cert(cat({p.packet, uid, both}));
        CHECK(one(b, "openpgp.expires") == time_text(std::uint64_t{kT0} + 100));
        CHECK(join(values(b, "openpgp.usage")) == "certify");
        // a creation time only in the unhashed area is no creation time: the signature is not chosen
        const Bytes late_created = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_issuer_fpr(p.fingerprint), bld::sp_key_flags(0x01)}), bld::sp_created(kT0 + 9)));
        CHECK_FALSE(has(decode_cert(cat({p.packet, uid, late_created})), "openpgp.usage"));
    }
    SECTION("rule 2: the issuer fingerprint beats the key id; a key id alone is used only when no fingerprint exists") {
        // a fingerprint naming another key with a key id naming the primary: not a self-signature
        const Bytes fp_other = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_issuer_fpr(other.fingerprint), bld::sp_created(kT0 + 1), bld::sp_key_flags(0x01)}),
                                                            bld::sp_issuer_kid(p.key_id)));
        CHECK_FALSE(has(decode_cert(cat({p.packet, uid, fp_other})), "openpgp.usage"));
        // a key id alone naming the primary is a self-signature
        const Bytes kid_only = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_created(kT0 + 1), bld::sp_key_flags(0x01)}), bld::sp_issuer_kid(p.key_id)));
        CHECK(join(values(decode_cert(cat({p.packet, uid, kid_only})), "openpgp.usage")) == "certify");
        // the fingerprint in the unhashed area is found when the hashed area has none
        const Bytes fp_unhashed = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_created(kT0 + 1), bld::sp_key_flags(0x01)}), bld::sp_issuer_fpr(p.fingerprint)));
        CHECK(join(values(decode_cert(cat({p.packet, uid, fp_unhashed})), "openpgp.usage")) == "certify");
    }
    SECTION("rule 3: two hashed key expirations in one area, the last wins") {
        const Bytes sig = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_issuer_fpr(p.fingerprint), bld::sp_created(kT0 + 1), bld::sp_key_expiry(100), bld::sp_key_expiry(300)}), Bytes{}));
        CHECK(one(decode_cert(cat({p.packet, uid, sig})), "openpgp.expires") == time_text(std::uint64_t{kT0} + 300));
    }
    SECTION("rules 4 and 5: no issuer, or another issuer, gives nothing; the greatest creation time wins and the later packet on a tie") {
        const Bytes no_issuer = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_created(kT0 + 1), bld::sp_key_flags(0x01)}), Bytes{}));
        CHECK_FALSE(has(decode_cert(cat({p.packet, uid, no_issuer})), "openpgp.usage"));
        const Bytes third_party = sig_by(other, 0x13, cat({bld::sp_created(kT0 + 5), bld::sp_key_flags(0x01), bld::sp_key_expiry(7)}));
        const auto tp = decode_cert(cat({p.packet, uid, third_party}));
        CHECK_FALSE(has(tp, "openpgp.usage"));
        CHECK_FALSE(has(tp, "openpgp.expires"));
        // equal creation times, different expiry: the later packet wins
        const Bytes first = self_cert(p, kT0 + 10, 0x03, 111);
        const Bytes second = self_cert(p, kT0 + 10, 0x03, 222);
        CHECK(one(decode_cert(cat({p.packet, uid, first, second})), "openpgp.expires") == time_text(std::uint64_t{kT0} + 222));
        CHECK(one(decode_cert(cat({p.packet, uid, second, first})), "openpgp.expires") == time_text(std::uint64_t{kT0} + 111));
        // a newer self-signature with no key expiration over an older one with it: no expires (no fallback)
        const Bytes older = self_cert(p, kT0 + 10, 0x03, 111);
        const Bytes newer = self_cert(p, kT0 + 20, 0x03);
        const auto nf = decode_cert(cat({p.packet, uid, older, newer}));
        CHECK_FALSE(has(nf, "openpgp.expires"));
        CHECK_FALSE(has(decode_cert(cat({p.packet, uid, self_cert(p, kT0 + 20, 0x03), older})), "openpgp.expires"));
        // a self-signature with no hashed creation time is not chosen, however late it sits
        const Bytes no_time = bld::packet(2, bld::sig_body(0x13, cat({bld::sp_issuer_fpr(p.fingerprint), bld::sp_key_flags(0x02), bld::sp_key_expiry(9)}), Bytes{}));
        const auto nt = decode_cert(cat({p.packet, uid, older, no_time}));
        CHECK(one(nt, "openpgp.expires") == time_text(std::uint64_t{kT0} + 111));
        CHECK(join(values(nt, "openpgp.usage")) == "certify,sign");
        // a direct-key signature (0x1F) counts, a binary-document signature (0x00) does not
        CHECK(has(decode_cert(cat({p.packet, uid, self_cert(p, kT0 + 1, 0x03, std::nullopt, 0x1F)})), "openpgp.usage"));
        CHECK_FALSE(has(decode_cert(cat({p.packet, uid, self_cert(p, kT0 + 1, 0x03, std::nullopt, 0x00)})), "openpgp.usage"));
        // a third-party certification placed after the self-signature changes nothing
        const auto with_cert = decode_cert(cat({p.packet, uid, self_cert(p, kT0 + 1, 0x03, 50), sig_by(other, 0x10, cat({bld::sp_created(kT0 + 99), bld::sp_key_flags(0x20), bld::sp_key_expiry(1)}))}));
        CHECK(one(with_cert, "openpgp.expires") == time_text(std::uint64_t{kT0} + 50));
        CHECK(join(values(with_cert, "openpgp.usage")) == "certify,sign");
    }
    SECTION("rule 7: a revocation self-signature before the first subkey needs no creation time") {
        const Bytes revoke = bld::packet(2, bld::sig_body(0x20, bld::sp_issuer_fpr(p.fingerprint), Bytes{}));
        // the revocation packet carries no valid signature: it is reported, and marked as an unverified claim
        const auto forged = decode_cert(cat({p.packet, uid, revoke}));
        CHECK(one(forged, "openpgp.revoked") == "true");
        CHECK(one(forged, "openpgp.claims_verified") == "no");
        const auto where = cert::parse_where("openpgp.claims_verified eq no");
        CHECK(cert::matches_all(where.predicates, forged, {}, cert::Occurrence{}));
        CHECK(one(decode_cert(cat({p.packet, uid, self_cert(p, kT0 + 1, 0x03)})), "openpgp.revoked") == "false");
        const Bytes third = bld::packet(2, bld::sig_body(0x20, bld::sp_issuer_fpr(other.fingerprint), Bytes{}));
        CHECK(one(decode_cert(cat({p.packet, uid, third})), "openpgp.revoked") == "false");
    }
}

TEST_CASE("cert_openpgp: subkey association: a signature belongs to the nearest preceding subkey (CONSTRUCTED)", "[cert_openpgp]") {
    const KeyPkt p = make_key(6, kT0);
    const KeyPkt s1 = make_key(14, kT0 + 10, 0x11);
    const KeyPkt s2 = make_key(14, kT0 + 20, 0x22);
    const Bytes uid = user_id("Zed");
    const auto bind = [&](std::uint32_t t, unsigned flags, std::optional<std::uint32_t> expiry = std::nullopt) {
        Bytes extra = cat({bld::sp_created(t), bld::sp_key_flags(flags)});
        if (expiry)
            extra = cat({extra, bld::sp_key_expiry(*expiry)});
        return sig_by(p, 0x18, extra);
    };
    // a 0x18 placed before any subkey, and a 0x13 placed after a subkey: no field
    const auto early = decode_cert(cat({p.packet, uid, bind(kT0 + 1, 0x0C), s1.packet, self_cert(p, kT0 + 2, 0x20)}));
    REQUIRE(early.decode == cert::DecodeStatus::ok);
    CHECK_FALSE(has(early, "openpgp.subkey.usage"));
    CHECK_FALSE(has(early, "openpgp.usage"));
    // two subkeys keep their own usage and expiry
    const auto two = decode_cert(cat({p.packet, uid, self_cert(p, kT0 + 1, 0x03), s1.packet, bind(kT0 + 11, 0x04, 100), s2.packet,
                                      bind(kT0 + 21, 0x02, 200)}));
    REQUIRE(two.decode == cert::DecodeStatus::ok);
    CHECK(values(two, "openpgp.subkey.usage") == std::vector<std::string>{"encrypt", "sign"});
    CHECK(values(two, "openpgp.subkey.expires") ==
          std::vector<std::string>{time_text(std::uint64_t{kT0} + 10 + 100), time_text(std::uint64_t{kT0} + 20 + 200)});
    // a revocation of the second subkey does not revoke the first, and the reverse
    const Bytes revoke2 = bld::packet(2, bld::sig_body(0x28, bld::sp_issuer_fpr(p.fingerprint), Bytes{}));
    const auto rev = decode_cert(cat({p.packet, uid, s1.packet, bind(kT0 + 11, 0x04), s2.packet, revoke2}));
    CHECK(values(rev, "openpgp.subkey.revoked") == std::vector<std::string>{"false", "true"});
    CHECK(one(rev, "openpgp.revoked") == "false");
}

TEST_CASE("cert_openpgp: a revocation counts only before the first subkey, and a binding only from the primary key (CONSTRUCTED)",
          "[cert_openpgp]") {
    const KeyPkt p = make_key(6, kT0);
    const KeyPkt other = make_key(6, kT0 + 5, 0x33);
    const KeyPkt s1 = make_key(14, kT0 + 10, 0x11);
    const Bytes uid = user_id("Zed");
    const auto revocation = [&](unsigned type, const KeyPkt& issuer) {
        return bld::packet(2, bld::sig_body(type, bld::sp_issuer_fpr(issuer.fingerprint), Bytes{}));
    };
    // rule 7: a 0x20 self-signature before the first subkey revokes the key; the same signature after a subkey (rule 8)
    // revokes neither the key nor the subkey, and one by another key is no self-signature
    CHECK(one(decode_cert(cat({p.packet, uid, revocation(0x20, p), s1.packet})), "openpgp.revoked") == "true");
    const auto after = decode_cert(cat({p.packet, uid, s1.packet, revocation(0x20, p)}));
    REQUIRE(after.decode == cert::DecodeStatus::ok);
    CHECK(one(after, "openpgp.revoked") == "false");
    CHECK(one(after, "openpgp.subkey.revoked") == "false");
    CHECK(one(decode_cert(cat({p.packet, uid, revocation(0x20, other), s1.packet})), "openpgp.revoked") == "false");
    // rule 9: a 0x18 binding gives the subkey its usage and expiry only when the primary key issued it
    const auto binding_by = [&](const KeyPkt& issuer) {
        return sig_by(issuer, 0x18, cat({bld::sp_created(kT0 + 11), bld::sp_key_flags(0x04), bld::sp_key_expiry(100)}));
    };
    const auto own = decode_cert(cat({p.packet, uid, s1.packet, binding_by(p)}));
    CHECK(values(own, "openpgp.subkey.usage") == std::vector<std::string>{"encrypt"});
    CHECK(has(own, "openpgp.subkey.expires"));
    const auto foreign = decode_cert(cat({p.packet, uid, s1.packet, binding_by(other)}));
    REQUIRE(foreign.decode == cert::DecodeStatus::ok);
    CHECK_FALSE(has(foreign, "openpgp.subkey.usage"));
    CHECK_FALSE(has(foreign, "openpgp.subkey.expires"));
}

TEST_CASE("cert_openpgp: one certificate starts with its primary key, holds one, and holds at most 4096 packets", "[cert_openpgp]") {
    const KeyPkt k = make_key(6, kT0);
    const KeyPkt second = make_key(6, kT0 + 1, 0x22);
    const Bytes uid = user_id("Zed");
    const auto status = [](const Bytes& b) { return cert::parse_openpgp_certificate(sp(b)).status; };
    CHECK(status(cat({k.packet, uid})) == cert::PgpParse::ok);
    CHECK(status(cat({k.packet, uid, second.packet})) == cert::PgpParse::malformed); // a second primary is another certificate
    CHECK(status(cat({uid, k.packet})) == cert::PgpParse::malformed);                // a certificate starts with its key
    CHECK(status(uid) == cert::PgpParse::malformed);
    CHECK(status(cat({uid, sig_by(k, 0x13, bld::sp_created(kT0))})) == cert::PgpParse::malformed);
    const auto with_user_ids = [&](std::size_t n) {
        Bytes b = k.packet;
        for (std::size_t i = 0; i < n; ++i)
            b.insert(b.end(), uid.begin(), uid.end());
        return b;
    };
    CHECK(status(with_user_ids(cert::kMaxCertPackets - 1)) == cert::PgpParse::ok);        // 4096 packets
    CHECK(status(with_user_ids(cert::kMaxCertPackets)) == cert::PgpParse::malformed);     // 4097
}

TEST_CASE("cert_openpgp: revoked keys from gpg", "[cert_openpgp]") {
    const auto primary = decode_cert(bytes_of(fx::kEveRevoked.binary));
    REQUIRE(primary.decode == cert::DecodeStatus::ok);
    CHECK(one(primary, "openpgp.revoked") == "true");
    CHECK(one(primary, "openpgp.subkey.revoked") == "true"); // gpg revoked the subkey first
    const auto sub = decode_cert(bytes_of(fx::kEveSubkeyRevoked.binary));
    REQUIRE(sub.decode == cert::DecodeStatus::ok);
    CHECK(one(sub, "openpgp.revoked") == "false");
    CHECK(one(sub, "openpgp.subkey.revoked") == "true");
    // the usage of the revoked primary still comes from its certification
    CHECK(join(values(primary, "openpgp.usage")) == fx::kEveRevoked.usage);
}

TEST_CASE("cert_openpgp: SHA-1 injected: a function that returns nothing is a failed decode noted sha1_unavailable", "[cert_openpgp]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const auto s = cert::split_openpgp_keyring(sp(alice), 8);
    const Bytes obj(s.certs.at(0).bytes.begin(), s.certs.at(0).bytes.end());
    const auto rec = cert::decode_openpgp(sp(obj), [](std::span<const unsigned char>) { return std::optional<std::string>{}; });
    CHECK(rec.decode == cert::DecodeStatus::failed);
    CHECK(rec.walked_as_object);
    CHECK(rec.notes == std::vector<std::string>{"sha1_unavailable"});
    CHECK(rec.fields.empty());
    // a function that answers something that is not 40 hex digits is the same
    const auto bad = cert::decode_openpgp(sp(obj), [](std::span<const unsigned char>) { return std::optional<std::string>{"nothex"}; });
    CHECK(bad.decode == cert::DecodeStatus::failed);
}

TEST_CASE("cert_openpgp: sniff: a tag 6 version 4 header hits, a tag 5 header and other bytes do not", "[cert_openpgp]") {
    const auto head = [](const Bytes& b) { return std::string(reinterpret_cast<const char*>(b.data()), b.size()); };
    for (const fx::PgpKeyFixture* k : {&fx::kAlice, &fx::kBob, &fx::kCarol})
        CHECK(cert::openpgp_public_magic(head(bytes_of(k->binary))));
    CHECK(cert::openpgp_public_magic(head(bld::packet(6, bld::rsa_key_body(kT0)))));
    CHECK(cert::openpgp_public_magic(head(bld::old_packet(6, bld::rsa_key_body(kT0), 1))));
    CHECK_FALSE(cert::openpgp_public_magic(head(bld::packet(5, bld::rsa_key_body(kT0)))));
    Bytes v5 = bld::packet(6, bld::rsa_key_body(kT0));
    v5[2] = 5;
    CHECK_FALSE(cert::openpgp_public_magic(head(v5)));
    CHECK_FALSE(cert::openpgp_public_magic(head(bld::packet(13, Bytes(10, 'x')))));
    CHECK_FALSE(cert::openpgp_public_magic("ssh-ed25519 AAAA"));
    CHECK_FALSE(cert::openpgp_public_magic(""));
    CHECK_FALSE(cert::openpgp_public_magic(head(Bytes{0xC6})));
}

TEST_CASE("cert_openpgp: sniff: marker and trust packets before the first key are stepped over, a bounded number of them",
          "[cert_openpgp]") {
    const auto head = [](std::initializer_list<Bytes> packets) {
        std::string out;
        for (const Bytes& b : packets)
            out.append(reinterpret_cast<const char*>(b.data()), b.size());
        return out;
    };
    const Bytes key = bld::packet(6, bld::rsa_key_body(kT0));
    const Bytes marker = bld::packet(10, {'P', 'G', 'P'});
    const Bytes old_marker = bld::old_packet(10, {'P', 'G', 'P'}, 0);
    const Bytes trust = bld::packet(12, {0x00, 0x00});
    const Bytes old_trust = bld::old_packet(12, {0x00, 0x00}, 0);
    for (const Bytes& lead : {marker, old_marker, trust, old_trust}) {
        CHECK(cert::openpgp_public_magic(head({lead, key})));
        CHECK(cert::openpgp_public_magic(head({lead, bld::old_packet(6, bld::rsa_key_body(kT0), 1)})));
        CHECK_FALSE(cert::openpgp_public_magic(head({lead, bld::packet(5, bld::rsa_key_body(kT0))})));
        CHECK_FALSE(cert::openpgp_public_magic(head({lead})));
    }
    CHECK(cert::openpgp_public_magic(head({marker, trust, marker, trust, key})));
    CHECK_FALSE(cert::openpgp_public_magic(head({marker, marker, marker, marker, marker, key}))); // past the bound
}

TEST_CASE("cert_openpgp: the budget: a stop in the framing delivers nothing, a stop in the split keeps the certificates split so far",
          "[cert_openpgp][budget]") {
    const Bytes bob = bytes_of(fx::kBob.binary);
    const Bytes stream = cat({bob, bob, bob});
    auto count = cert::production_budget({});
    REQUIRE(cert::frame_openpgp_stream(sp(stream), count).whole);
    const std::uint64_t frame_steps = count.steps();
    auto one = cert::production_budget({});
    REQUIRE(cert::frame_openpgp_stream(sp(bob), one).whole);
    const std::uint64_t per_cert = one.steps();
    REQUIRE(frame_steps == 3 * per_cert);

    SECTION("a stop in the framing: the stream is not proven free of a secret packet, so nothing is delivered") {
        cert::Budget budget(cert::BudgetLimits{.steps = frame_steps - 1}, {}, std::nullopt, {});
        const auto split = cert::split_openpgp_keyring(sp(stream), budget);
        CHECK(split.certs.empty());
        CHECK(split.capped);
        CHECK(split.refused == 0); // never read as an unframed stream
        CHECK_FALSE(split.secret_seen);
        CHECK(budget.stopped() == cert::BudgetStop::steps);
        cert::Budget again(cert::BudgetLimits{.steps = frame_steps - 1}, {}, std::nullopt, {});
        const auto framing = cert::frame_openpgp_stream(sp(stream), again);
        CHECK(framing.stopped);
        CHECK_FALSE(framing.whole);
    }
    SECTION("a stop in the split, after the stream framed whole with no secret seen, keeps what was split") {
        cert::Budget budget(cert::BudgetLimits{.steps = frame_steps + per_cert + 1}, {}, std::nullopt, {});
        const auto split = cert::split_openpgp_keyring(sp(stream), budget);
        CHECK(split.certs.size() == 1);
        CHECK(split.capped);
        CHECK(split.refused == 0);
        CHECK(budget.stopped() == cert::BudgetStop::steps);
    }
    SECTION("an action stop is the deadline reason") {
        auto budget = cert::production_budget([] { return true; });
        const auto split = cert::split_openpgp_keyring(sp(stream), budget);
        CHECK(split.certs.empty());
        CHECK(split.capped);
        CHECK(cert::budget_reason(budget.stopped()) == "deadline_exceeded");
    }
}

TEST_CASE("cert_openpgp: caps: more certificates than max_certs, and more than 4096 packets in one certificate", "[cert_openpgp]") {
    const Bytes bob = bytes_of(fx::kBob.binary);
    const auto capped = cert::split_openpgp_keyring(sp(cat({bob, bob, bob})), 2);
    CHECK(capped.certs.size() == 2);
    CHECK(capped.capped);
    CHECK_FALSE(cert::split_openpgp_keyring(sp(cat({bob, bob})), 2).capped);
    const KeyPkt k = make_key(6, kT0);
    Bytes many = k.packet;
    for (std::size_t i = 0; i < cert::kMaxCertPackets; ++i)
        many = cat({many, user_id("u")});
    const auto big = cert::split_openpgp_keyring(sp(cat({many, bob})), 8);
    CHECK(big.refused == 1); // the 4097-packet certificate
    CHECK(big.certs.size() == 1); // bob's, after it
    Bytes fits = k.packet;
    for (std::size_t i = 0; i < cert::kMaxCertPackets - 1; ++i)
        fits = cat({fits, user_id("u")});
    CHECK(cert::split_openpgp_keyring(sp(fits), 8).certs.size() == 1);
}

TEST_CASE("cert_openpgp: a certificate of a version the decoder does not read stays in its place between two it reads",
          "[cert_openpgp]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const Bytes bob = bytes_of(fx::kBob.binary);
    Bytes v5 = alice;
    v5[cert::next_packet(sp(v5), 0)->header] = 5;
    const auto s = cert::split_openpgp_keyring(sp(cat({alice, v5, bob})), 8);
    REQUIRE(s.certs.size() == 3);
    CHECK(s.unsupported == 0);
    CHECK(s.refused == 0);
    CHECK(s.certs[1].offset == alice.size());
    CHECK(s.certs[2].offset == alice.size() + v5.size());
    // the certificate count and byte budgets apply to it like any other
    CHECK(cert::split_openpgp_keyring(sp(cat({alice, v5, bob})), 2).capped);
    // a key that gives no revocation or expiry claim carries no qualifier
    const auto unread = decode_cert(v5);
    CHECK_FALSE(has(unread, "openpgp.revoked"));
    CHECK_FALSE(has(unread, "openpgp.claims_verified"));
    // a stream whose only certificate is unreadable is still a certificate, not an empty answer
    const auto only = cert::split_openpgp_keyring(sp(v5), 8);
    CHECK(only.certs.size() == 1);
    CHECK(only.unsupported == 0);
    // a secret packet after it still gives no certificate at all
    const auto with_secret = cert::split_openpgp_keyring(sp(cat({alice, v5, bld::packet(5, Bytes(20, 's'))})), 8);
    CHECK(with_secret.secret_seen);
    CHECK(with_secret.certs.empty());
}

TEST_CASE("cert_openpgp: a packet of another kind ends the walk as unsupported and what was emitted stays", "[cert_openpgp]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const Bytes bob = bytes_of(fx::kBob.binary);
    const Bytes other = bld::packet(1, Bytes(4, 0)); // a public-key encrypted session key
    const auto s = cert::split_openpgp_keyring(sp(cat({alice, other, bob})), 8);
    CHECK(s.certs.size() == 1);
    CHECK(s.unsupported == 1);
    // a stream that does not begin with a public key
    const auto first = cert::split_openpgp_keyring(sp(cat({other, alice})), 8);
    CHECK(first.certs.empty());
    CHECK(first.unsupported == 1);
}

TEST_CASE("cert_openpgp: crc24 is the RFC 4880 checksum", "[cert_openpgp]") {
    // the CRC-24 of the empty input is the initial value, and of "123456789" the published check value 0x21CF02
    CHECK(cert::crc24(sp(Bytes{})) == 0xB704CE);
    const std::string nine = "123456789";
    CHECK(cert::crc24({reinterpret_cast<const unsigned char*>(nine.data()), nine.size()}) == 0x21CF02);
}

TEST_CASE("cert_openpgp: armor: each decoded body line and the CRC line are wiped as they go, the output when it dies",
          "[cert_openpgp][wipe]") {
    const yuzu::test::WipeProbe probe;
    const void* block = nullptr;
    std::size_t cap = 0;
    {
        yuzu::shared::SecretBytes out;
        std::vector<cert::ArmorBlock> blocks;
        REQUIRE(cert::dearmor_public_blocks(fx::kAlice.armored, out, blocks));
        // every line's decode block and the CRC's are gone while `out` is alive: at least two, all zero
        CHECK(yuzu::test::WipeProbe::count() >= 2);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
        block = out.data();
        cap = out.capacity();
        CHECK(yuzu::test::WipeProbe::records_of(block).empty()); // the output itself is still live
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
}

TEST_CASE("cert_openpgp: armor: a body line that is no base64 and a CRC line that does not match leave every decode block wiped",
          "[cert_openpgp][wipe]") {
    // kAlice's armor as lines: the first body line follows the blank line that ends the headers, the CRC line starts with `=`
    std::vector<std::string> lines;
    for (std::size_t at = 0; at < fx::kAlice.armored.size();) {
        const auto nl = fx::kAlice.armored.find('\n', at);
        lines.emplace_back(fx::kAlice.armored.substr(at, nl == std::string_view::npos ? nl : nl - at));
        at = nl == std::string_view::npos ? fx::kAlice.armored.size() : nl + 1;
    }
    const auto blank = std::ranges::find(lines, std::string{});
    REQUIRE(blank != lines.end());
    const auto crc = std::ranges::find_if(lines, [](const std::string& l) { return l.starts_with("="); });
    REQUIRE(crc != lines.end());
    const std::size_t first_body = static_cast<std::size_t>(blank - lines.begin()) + 1;
    REQUIRE(static_cast<std::size_t>(crc - lines.begin()) >= first_body + 3); // the control: three body lines at least
    const auto joined = [&](const std::vector<std::string>& l) {
        std::string out;
        for (const std::string& s : l)
            out += s + "\n";
        return out;
    };
    const auto refused_leaves_nothing_unwiped = [&](const std::string& armor) {
        const yuzu::test::WipeProbe probe;
        const void* block = nullptr;
        std::size_t cap = 0;
        {
            yuzu::shared::SecretBytes out;
            std::vector<cert::ArmorBlock> blocks;
            CHECK_FALSE(cert::dearmor_public_blocks(armor, out, blocks));
            REQUIRE(blocks.size() == 1);
            CHECK(blocks[0].refused);
            CHECK(yuzu::test::WipeProbe::count() >= 3); // the control: the decode blocks of the lines before the refusal
            CHECK(yuzu::test::WipeProbe::every_record_zero());
            block = out.data();
            cap = out.capacity();
        }
        CHECK(yuzu::test::WipeProbe::wiped_once(block, cap)); // the scratch, when its owner ends
    };
    SECTION("a body line that is not base64, after lines that decoded") {
        std::vector<std::string> bad = lines;
        bad[first_body + 2] = std::string(bad[first_body + 2].size(), '!');
        refused_leaves_nothing_unwiped(joined(bad));
    }
    SECTION("a CRC line that does not match the body") {
        std::vector<std::string> bad = lines;
        bad[static_cast<std::size_t>(crc - lines.begin())] = "=AAAA";
        refused_leaves_nothing_unwiped(joined(bad));
    }
}

TEST_CASE("cert_openpgp: the bytes of a split certificate are wiped when the split is destroyed", "[cert_openpgp][wipe]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const yuzu::test::WipeProbe probe;
    const char* block = nullptr;
    std::size_t capacity = 0;
    {
        const auto split = cert::split_openpgp_keyring(sp(alice), 8);
        REQUIRE(split.certs.size() == 1);
        block = split.certs[0].bytes.data();
        capacity = split.certs[0].bytes.capacity();
        CHECK(yuzu::test::WipeProbe::records_of(block).empty()); // held while the split lives
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, capacity));
}

TEST_CASE("cert_openpgp: the packet buffer the fingerprint is computed over is wiped on return and on a throw", "[cert_openpgp][wipe]") {
    const Bytes alice = bytes_of(fx::kAlice.binary);
    const yuzu::test::WipeProbe probe;
    const unsigned char* held = nullptr;
    std::size_t before = 0; // the block's address may have served an earlier buffer
    const auto rec = cert::decode_openpgp(sp(alice), [&](std::span<const unsigned char> d) {
        held = d.data();
        before = yuzu::test::WipeProbe::records_of(held).size();
        return std::optional<std::string>{std::string(40, 'a')};
    });
    CHECK(rec.decode == cert::DecodeStatus::ok);
    CHECK(yuzu::test::WipeProbe::records_of(held).size() == before + 1);
    CHECK(yuzu::test::WipeProbe::wiped(held));
    const unsigned char* thrown = nullptr;
    CHECK_THROWS_AS(cert::decode_openpgp(sp(alice),
                                         [&](std::span<const unsigned char> d) -> std::optional<std::string> {
                                             thrown = d.data();
                                             before = yuzu::test::WipeProbe::records_of(thrown).size();
                                             throw std::runtime_error("sha1");
                                         }),
                    std::runtime_error);
    CHECK(yuzu::test::WipeProbe::records_of(thrown).size() == before + 1);
    CHECK(yuzu::test::WipeProbe::wiped(thrown));
}
