/**
 * test_cert_keybox.cpp -- the GnuPG keybox framing and split (agents/shared/cert_keybox.hpp). Pure. The container
 * fixtures are pubring.kbx files written by gpg and gpgsm with the readings of `kbxutil`
 * (tests/unit/cert_ssh_openpgp_fixtures.hpp); the bounds are exercised with blobs built here over the keyblocks of
 * those fixtures, and the filler is CONSTRUCTED (GnuPG's index, trust data and checksum are never read).
 *
 * MUTATION NOTES (each guard was removed in turn and the named case went red):
 *  - K1 (a length below 6, and a tail too short for a prefix): "K1", "whole file", "truncation"; K2 (a length past the
 *    buffer): "K2"; K3 (the header first, whole, versioned, and no second one): "K3"; K4 (a blob of 15 octets): "K4";
 *    K5 (the keyblock inside the blob, in 64 bits, with a length): "K5"; K6 (the walk continues to the end after the
 *    cap): "K6"; K7 (before K2): "K2" and "K7"; K8 (the keyblock ends exactly at its stated length): "K8".
 *  - the whole-file test in split_keybox: "whole file", "K1", "truncation".
 *  - the secret flag and the secret packet of a keyblock: "secret".
 *  - a blob version other than 1 and an X.509 blob are counted in `unsupported` and skipped: "types and versions", "an
 *    X.509 blob"; a keyblock of a key version the decoder does not read is kept: "a keyblock of a key version".
 *  - the keybox magic (type 1 and version 1): "a header-only keybox is whole".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_keybox.hpp>
#include "cert_budget_shims.hpp"
#include <cert_x509.hpp>

#include "cert_ssh_openpgp_fixtures.hpp"
#include "secret_wipe_probe.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace fx = yuzu::test::ssh_openpgp_fixtures;
namespace bld = yuzu::test::ssh_openpgp_fixtures::builder;
using Bytes = std::vector<unsigned char>;

namespace {

std::span<const unsigned char> sp(const Bytes& b) {
    return {b.data(), b.size()};
}
Bytes bytes_of(std::span<const unsigned char> s) {
    return Bytes(s.begin(), s.end());
}
Bytes cat(std::initializer_list<Bytes> parts) {
    return bld::cat(parts);
}
std::string id_of(std::string_view bytes) {
    return cert::object_id({reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()});
}
std::vector<std::string> ids(const cert::KeyboxSplit& s) {
    std::vector<std::string> out;
    for (const auto& c : s.certs)
        out.push_back(id_of(c.bytes.view()));
    return out;
}
cert::ObjectRecord decode(std::string_view bytes) {
    return cert::decode_openpgp({reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()},
                                [](std::span<const unsigned char> d) {
                                    return yuzu::cert_x509::digest_hex(EVP_sha1(), d);
                                });
}
std::string value(const cert::ObjectRecord& r, std::string_view key) {
    for (const auto& f : r.fields)
        if (f.key == key)
            return f.value;
    return {};
}

// ---- the blob builder (CONSTRUCTED) ----

Bytes kbx_header(std::size_t length = 32) {
    Bytes b;
    bld::put_be(b, length, 4);
    b.push_back(1); // type
    b.push_back(1); // version
    bld::put_be(b, 2, 2);
    for (const char c : std::string("KBXf"))
        b.push_back(static_cast<unsigned char>(c));
    b.resize(length > 12 ? length : 12, 0);
    return b;
}
/// A blob of `type` over `keyblock`: GnuPG's index (`index_len` octets of `filler`), the keyblock, a checksum of
/// `checksum` octets. Every octet that is not a prefix field or the keyblock is filler.
Bytes kbx_blob(unsigned type, unsigned version, unsigned flags, const Bytes& keyblock, unsigned char filler = 0xA5,
               std::size_t index_len = 40, unsigned char checksum = 0x5A) {
    Bytes b;
    bld::put_be(b, 0, 4);
    b.push_back(static_cast<unsigned char>(type));
    b.push_back(static_cast<unsigned char>(version));
    bld::put_be(b, flags, 2);
    bld::put_be(b, 16 + index_len, 4);
    bld::put_be(b, keyblock.size(), 4);
    b.insert(b.end(), index_len, filler);
    b.insert(b.end(), keyblock.begin(), keyblock.end());
    b.insert(b.end(), 20, checksum);
    const std::size_t n = b.size();
    for (int i = 0; i < 4; ++i)
        b[static_cast<std::size_t>(i)] = static_cast<unsigned char>((n >> (24 - 8 * i)) & 0xFF);
    return b;
}
Bytes kbx_empty(std::size_t length) {
    Bytes b;
    bld::put_be(b, length, 4);
    b.push_back(0);
    b.push_back(1);
    b.resize(length, 0);
    return b;
}
void set_be32(Bytes& b, std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b[at + static_cast<std::size_t>(i)] = static_cast<unsigned char>((v >> (24 - 8 * i)) & 0xFF);
}

const Bytes kAliceKeyblock = bytes_of(fx::kAlice.binary);
const Bytes kBobKeyblock = bytes_of(fx::kBob.binary);

cert::KeyboxFraming frame(const Bytes& b) {
    return cert::frame_keybox(sp(b), cert::kMaxKeyboxBlobs);
}
cert::KeyboxSplit split(const Bytes& b, std::size_t max = 100) {
    return cert::split_keybox(sp(b), max);
}

} // namespace

TEST_CASE("cert_keybox: parity with gpg: the container-written keybox gives its two keys and kbxutil's blob list", "[cert_keybox]") {
    const Bytes file = bytes_of(fx::kKeyboxTwoKeys.binary);
    const auto framing = frame(file);
    REQUIRE(framing.whole);
    CHECK(framing.refused == cert::KeyboxBound::none);
    REQUIRE(framing.blobs.size() == fx::kKeyboxTwoKeys.blobs.size());
    for (std::size_t i = 0; i < framing.blobs.size(); ++i) {
        CAPTURE(i);
        const auto& want = fx::kKeyboxTwoKeys.blobs[i];
        CHECK(framing.blobs[i].offset == want.offset);
        CHECK(framing.blobs[i].length == want.length);
        CHECK(framing.blobs[i].type == want.type);
        CHECK(framing.blobs[i].keyblock_off == want.keyblock_off);
        CHECK(framing.blobs[i].keyblock_len == want.keyblock_len);
    }
    const auto s = split(file);
    CHECK(s.refused == 0);
    CHECK(s.unsupported == 0);
    CHECK_FALSE(s.secret_seen);
    REQUIRE(s.certs.size() == 2);
    const fx::PgpKeyFixture* want[] = {&fx::kAlice, &fx::kBob};
    for (std::size_t i = 0; i < 2; ++i) {
        CAPTURE(i);
        const auto rec = decode(s.certs[i].bytes.view());
        REQUIRE(rec.decode == cert::DecodeStatus::ok);
        CHECK(rec.kind == cert::Kind::openpgp);
        CHECK(value(rec, "openpgp.fingerprint") == want[i]->fingerprint);
        CHECK(value(rec, "openpgp.key_id") == want[i]->key_id);
        CHECK(value(rec, "openpgp.user_id") == want[i]->user_ids.substr(0, want[i]->user_ids.find('\n')));
        // the blob index is the blob's place in the file, the header being 0; the offset is the first packet's
        CHECK(s.certs[i].blob == i + 1);
        const auto& blob = fx::kKeyboxTwoKeys.blobs[i + 1];
        CHECK(s.certs[i].offset == blob.offset + blob.keyblock_off);
    }
}

TEST_CASE("cert_keybox: the same key in a keybox and in an export is the same object when the signed packets are the same", "[cert_keybox]") {
    const auto s = split(bytes_of(fx::kKeyboxTwoKeys.binary));
    REQUIRE(s.certs.size() == 2);
    const fx::PgpKeyFixture* want[] = {&fx::kAlice, &fx::kBob};
    for (std::size_t i = 0; i < 2; ++i) {
        CAPTURE(i);
        const Bytes export_bytes = bytes_of(want[i]->binary);
        const auto from_export = cert::split_openpgp_keyring(sp(export_bytes), 4);
        REQUIRE(from_export.certs.size() == 1);
        // `gpg --list-packets` of the export: the packets it holds are the packets the keybox's keyblock holds
        CHECK(id_of(s.certs[i].bytes.view()) == id_of(from_export.certs[0].bytes.view()));
    }
}

TEST_CASE("cert_keybox: an X.509 blob beside OpenPGP keys is counted and never decoded", "[cert_keybox]") {
    const Bytes file = bytes_of(fx::kKeyboxWithX509.binary);
    const auto s = split(file);
    CHECK(s.refused == 0);
    CHECK(s.unsupported == 1);
    REQUIRE(s.certs.size() == 1);
    CHECK(value(decode(s.certs[0].bytes.view()), "openpgp.fingerprint") == fx::kAlice.fingerprint);
    // no octet of the X.509 keyblock, and none of its subject, is in any object, field or property
    const auto& x509 = fx::kKeyboxWithX509.blobs.back();
    REQUIRE(x509.type == 3);
    const Bytes keyblock(file.begin() + static_cast<std::ptrdiff_t>(x509.offset + x509.keyblock_off),
                         file.begin() + static_cast<std::ptrdiff_t>(x509.offset + x509.keyblock_off + x509.keyblock_len));
    const std::string window(keyblock.begin() + 40, keyblock.begin() + 72);
    const std::string all(s.certs[0].bytes.view());
    CHECK(all.find(window) == std::string::npos);
    const auto rec = decode(all);
    for (const auto& f : rec.fields)
        CHECK(f.value.find("X509") == std::string::npos);
}

TEST_CASE("cert_keybox: a header-only keybox is whole with no object, and the magic test", "[cert_keybox]") {
    const Bytes file = bytes_of(fx::kKeyboxHeaderOnly.binary);
    const auto framing = frame(file);
    CHECK(framing.whole);
    const auto s = split(file);
    CHECK(s.certs.empty());
    CHECK(s.refused == 0);
    CHECK(s.unsupported == 0);
    const auto head = [](const Bytes& b) { return std::string(reinterpret_cast<const char*>(b.data()), b.size()); };
    CHECK(cert::keybox_magic(head(file)));
    CHECK(cert::keybox_magic(head(bytes_of(fx::kKeyboxTwoKeys.binary))));
    CHECK_FALSE(cert::keybox_magic(head(kAliceKeyblock)));                        // a .gpg keyring
    CHECK_FALSE(cert::keybox_magic(head(Bytes{0x30, 0x82, 0x01, 0x0A, 0x30, 0x82, 0x01, 0x00, 1, 2, 3, 4}))); // a DER certificate
    CHECK_FALSE(cert::keybox_magic(head(Bytes(file.begin(), file.begin() + 11)))); // 11 octets
    Bytes version2 = file;
    version2[5] = 2;
    CHECK_FALSE(cert::keybox_magic(head(version2)));
    Bytes no_magic = file;
    no_magic[8] = 'X';
    CHECK_FALSE(cert::keybox_magic(head(no_magic)));
}

TEST_CASE("cert_keybox: K1: a length below 6 refuses the file, the zero length included", "[cert_keybox]") {
    for (const std::uint32_t length : {0u, 5u, 1u}) {
        CAPTURE(length);
        Bytes b = cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock)});
        Bytes bad = kbx_empty(8);
        set_be32(bad, 0, length);
        const Bytes file = cat({kbx_header(), bad, kbx_blob(2, 1, 0, kAliceKeyblock)});
        const auto framing = frame(file);
        CHECK_FALSE(framing.whole);
        CHECK(framing.refused == cert::KeyboxBound::k1);
        const auto s = split(file);
        CHECK(s.certs.empty()); // not the blob after it, and not the blob before it
        CHECK(s.refused == 1);
        CHECK(frame(b).whole);
    }
}

TEST_CASE("cert_keybox: K2: a length past the end of the buffer refuses the file", "[cert_keybox]") {
    Bytes b = kbx_empty(8);
    Bytes file = cat({kbx_header(), b});
    set_be32(file, 32, 9); // one past what is there
    CHECK(frame(file).refused == cert::KeyboxBound::k2);
    set_be32(file, 32, 0x40000);
    CHECK(frame(file).refused == cert::KeyboxBound::k2);
    set_be32(file, 32, 0xFFFFFFFFu); // over GnuPG's limit as well: K7 answers first
    CHECK_FALSE(frame(file).whole);
    CHECK(frame(file).refused == cert::KeyboxBound::k7);
    set_be32(file, 32, 8);
    CHECK(frame(file).whole);
}

TEST_CASE("cert_keybox: K3: the header must be first, whole, versioned and alone", "[cert_keybox]") {
    const Bytes blob = kbx_blob(2, 1, 0, kAliceKeyblock);
    CHECK(frame(cat({blob, kbx_header()})).refused == cert::KeyboxBound::k3); // not the header first
    Bytes no_magic = kbx_header();
    no_magic[8] = 'k';
    CHECK(frame(cat({no_magic, blob})).refused == cert::KeyboxBound::k3);
    Bytes v2 = kbx_header();
    v2[5] = 2;
    CHECK(frame(cat({v2, blob})).refused == cert::KeyboxBound::k3);
    CHECK(frame(kbx_header(31)).refused == cert::KeyboxBound::k3);
    CHECK(frame(cat({kbx_header(), kbx_header(), blob})).refused == cert::KeyboxBound::k3); // a second header
    CHECK(frame(Bytes{}).whole == false);
    CHECK(frame(kbx_header()).whole);
    CHECK(split(cat({kbx_header(), kbx_header(), blob})).certs.empty());
}

TEST_CASE("cert_keybox: K4: an OpenPGP or X.509 blob of 15 octets refuses the file", "[cert_keybox]") {
    for (const unsigned type : {2u, 3u}) {
        CAPTURE(type);
        Bytes small(15, 0);
        set_be32(small, 0, 15);
        small[4] = static_cast<unsigned char>(type);
        small[5] = 1;
        CHECK(frame(cat({kbx_header(), small})).refused == cert::KeyboxBound::k4);
    }
}

TEST_CASE("cert_keybox: K5: the keyblock must lie inside the blob", "[cert_keybox]") {
    const auto with = [&](std::uint32_t off, std::uint32_t len) {
        Bytes blob = kbx_blob(2, 1, 0, kAliceKeyblock);
        set_be32(blob, 8, off);
        set_be32(blob, 12, len);
        return frame(cat({kbx_header(), blob}));
    };
    const std::uint32_t good_off = 56;
    const std::uint32_t good_len = static_cast<std::uint32_t>(kAliceKeyblock.size());
    CHECK(with(good_off, good_len).whole);
    CHECK(with(15, good_len).refused == cert::KeyboxBound::k5);
    CHECK(with(good_off, 0).refused == cert::KeyboxBound::k5);
    CHECK(with(good_off, good_len + 21).refused == cert::KeyboxBound::k5); // one past the blob
    CHECK(with(0xFFFFFFF0u, 0x20u).refused == cert::KeyboxBound::k5);      // a 32-bit sum that wraps
    CHECK(with(good_off, 0xFFFFFFFFu).refused == cert::KeyboxBound::k5);
}

TEST_CASE("cert_keybox: K6: the cap keeps and emits no blob past it, and the walk still reaches the end", "[cert_keybox]") {
    const Bytes file = kbx_header();
    Bytes empties; // 65535 empty blobs: with the header they fill the cap exactly
    empties.reserve(6 * (cert::kMaxKeyboxBlobs + 2));
    for (std::size_t i = 0; i < cert::kMaxKeyboxBlobs - 1; ++i) {
        const Bytes e = kbx_empty(6);
        empties.insert(empties.end(), e.begin(), e.end());
    }
    // exactly at the cap: header + 65535 empties, nothing capped
    const Bytes at_cap = cat({file, empties});
    const auto a = frame(at_cap);
    CHECK(a.whole);
    CHECK_FALSE(a.capped);
    CHECK(a.blobs.size() == cert::kMaxKeyboxBlobs);
    // one more blob, an OpenPGP one, past the cap: framed, kept out, never emitted
    const Bytes past = cat({at_cap, kbx_blob(2, 1, 0, kAliceKeyblock)});
    const auto b = frame(past);
    CHECK(b.whole);
    CHECK(b.capped);
    CHECK(b.blobs.size() == cert::kMaxKeyboxBlobs);
    const auto s = split(past);
    CHECK(s.capped);
    CHECK(s.certs.empty());
    CHECK(s.refused == 0);
    // 65537 empty blobs in all
    CHECK(frame(cat({file, empties, kbx_empty(6), kbx_empty(6)})).capped);
    // a secret blob past the cap still stops every object
    const auto secret = split(cat({file, kbx_blob(2, 1, 0, kAliceKeyblock), empties, kbx_blob(2, 1, 1, kBobKeyblock)}));
    CHECK(secret.secret_seen);
    CHECK(secret.certs.empty());
    // a malformed blob past the cap refuses the file
    Bytes bad = kbx_empty(6);
    set_be32(bad, 0, 3);
    CHECK(split(cat({at_cap, kbx_empty(6), bad})).certs.empty());
    // more certificates than max_certs across blobs
    const auto many = split(cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 0, kBobKeyblock), kbx_blob(2, 1, 0, kAliceKeyblock)}), 2);
    CHECK(many.certs.size() == 2);
    CHECK(many.capped);
    CHECK_FALSE(split(cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 0, kBobKeyblock)}), 2).capped);
}

TEST_CASE("cert_keybox: K7: a blob over 5 MiB refuses the file before any read of it", "[cert_keybox]") {
    Bytes short_file = kbx_header();
    Bytes length_only;
    bld::put_be(length_only, cert::kMaxKeyboxBlob + 1, 4);
    length_only.push_back(2);
    length_only.push_back(1);
    // the buffer is short of the stated length
    CHECK(frame(cat({short_file, length_only})).refused == cert::KeyboxBound::k7);
    // and with the buffer that long
    Bytes huge = kbx_empty(cert::kMaxKeyboxBlob + 1);
    CHECK(frame(cat({short_file, huge})).refused == cert::KeyboxBound::k7);
    // exactly the limit frames
    CHECK(frame(cat({short_file, kbx_empty(cert::kMaxKeyboxBlob)})).whole);
}

TEST_CASE("cert_keybox: K8: the keyblock ends exactly at its stated length", "[cert_keybox]") {
    const auto with_klen = [&](std::int64_t delta) {
        Bytes blob = kbx_blob(2, 1, 0, kAliceKeyblock);
        set_be32(blob, 12, static_cast<std::uint32_t>(static_cast<std::int64_t>(kAliceKeyblock.size()) + delta));
        return frame(cat({kbx_header(), blob}));
    };
    CHECK(with_klen(0).whole);
    CHECK(with_klen(-1).refused == cert::KeyboxBound::k8);
    CHECK(with_klen(+1).refused == cert::KeyboxBound::k8);
    // a keyblock with a stray octet inside its stated length
    CHECK(frame(cat({kbx_header(), kbx_blob(2, 1, 0, cat({kAliceKeyblock, Bytes{0x00}}))})).refused == cert::KeyboxBound::k8);
    // a keyblock that does not frame at all
    CHECK(frame(cat({kbx_header(), kbx_blob(2, 1, 0, Bytes{0xC6, 0xE0, 1, 2})})).refused == cert::KeyboxBound::k8);
    // an X.509 blob's keyblock is not framed: it is never read
    CHECK(frame(cat({kbx_header(), kbx_blob(3, 1, 0, Bytes{0x00, 0x00, 0x00})})).whole);
}

TEST_CASE("cert_keybox: whole file: stray octets after the last blob give no object", "[cert_keybox]") {
    const Bytes good = cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 0, kBobKeyblock)});
    REQUIRE(split(good).certs.size() == 2);
    for (std::size_t stray = 1; stray <= 5; ++stray) {
        CAPTURE(stray);
        const Bytes file = cat({good, Bytes(stray, 0x00)});
        const auto s = split(file);
        CHECK(s.certs.empty()); // not the two good blobs before the tail
        CHECK(s.refused == 1);
    }
    // six or more stray octets read as a blob whose length decides
    CHECK(split(cat({good, Bytes(6, 0x00)})).certs.empty());
    CHECK(split(cat({good, Bytes(9, 0xFF)})).certs.empty());
}

TEST_CASE("cert_keybox: the budget: a cut before the secret packet delivers nothing, never the certificates before it",
          "[cert_keybox][budget]") {
    // CONSTRUCTED: the secret key packet is filler of tag 5, placed last so every cut point is before it
    const Bytes secret_packet = bld::packet(5, Bytes(20, 's'));
    const Bytes file = cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 0, cat({kBobKeyblock, secret_packet}))});
    auto count = cert::production_budget({});
    const auto whole = cert::frame_keybox(sp(file), cert::kMaxKeyboxBlobs, count);
    REQUIRE(whole.whole);
    REQUIRE(whole.secret_seen);
    for (std::uint64_t limit = 0; limit < count.steps(); ++limit) {
        CAPTURE(limit);
        cert::Budget budget(cert::BudgetLimits{.steps = limit}, {}, std::nullopt, {});
        const auto s = cert::split_keybox(sp(file), budget);
        CHECK(s.certs.empty());
        CHECK(s.capped); // the cut, never the unframed refusal
        CHECK(s.refused == 0);
        CHECK_FALSE(s.secret_seen); // the cut came first
        CHECK(budget.stopped() == cert::BudgetStop::steps);
    }
}

TEST_CASE("cert_keybox: the budget: a stop in the split of a whole, secret-free file keeps the certificates split so far",
          "[cert_keybox][budget]") {
    const Bytes file = cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 0, kBobKeyblock)});
    auto count = cert::production_budget({});
    const auto both = cert::split_keybox(sp(file), count);
    REQUIRE(both.certs.size() == 2);
    cert::Budget budget(cert::BudgetLimits{.steps = count.steps() - 1}, {}, std::nullopt, {});
    const auto cut = cert::split_keybox(sp(file), budget);
    CHECK(cut.certs.size() == 1);
    CHECK(cut.capped);
    CHECK(budget.stopped() == cert::BudgetStop::steps);
}

TEST_CASE("cert_keybox: secret: a flagged blob or a secret packet in a keyblock gives no object from the file", "[cert_keybox]") {
    // CONSTRUCTED: the secret key packet is filler of tag 5; no key material of any kind is here
    const Bytes secret_packet = bld::packet(5, Bytes(20, 's'));
    const Bytes secret_subkey = bld::packet(7, Bytes(20, 's'));
    const auto expect_none = [](const Bytes& file) {
        const auto s = cert::split_keybox(sp(file), 100);
        CHECK(s.secret_seen);
        CHECK(s.certs.empty());
    };
    expect_none(cat({kbx_header(), kbx_blob(2, 1, 1, kAliceKeyblock)}));
    expect_none(cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 1, kBobKeyblock)}));
    expect_none(cat({kbx_header(), kbx_blob(2, 1, 1, kAliceKeyblock), kbx_blob(2, 1, 0, kBobKeyblock)}));
    expect_none(cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 0, cat({kBobKeyblock, secret_packet}))}));
    expect_none(cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock), kbx_blob(2, 1, 0, cat({kBobKeyblock, secret_subkey}))}));
    expect_none(cat({kbx_header(), kbx_blob(3, 1, 1, Bytes{0, 0, 0}), kbx_blob(2, 1, 0, kAliceKeyblock)})); // an X.509 blob flagged secret
    // an ephemeral flag (bit 1) alone is a public key held in the file and is emitted
    CHECK(split(cat({kbx_header(), kbx_blob(2, 1, 2, kAliceKeyblock)})).certs.size() == 1);
}

TEST_CASE("cert_keybox: types and versions: an unknown type and a blob version other than 1 are counted and skipped", "[cert_keybox]") {
    const Bytes file = cat({kbx_header(), kbx_blob(2, 2, 0, kAliceKeyblock), kbx_blob(9, 1, 0, Bytes{1, 2, 3}), kbx_empty(10),
                            kbx_blob(2, 1, 0, kBobKeyblock)});
    const auto s = split(file);
    CHECK(s.unsupported == 2);
    CHECK(s.refused == 0);
    REQUIRE(s.certs.size() == 1);
    CHECK(value(decode(s.certs[0].bytes.view()), "openpgp.fingerprint") == fx::kBob.fingerprint);
}

TEST_CASE("cert_keybox: a keyblock of a key version the decoder does not read is a certificate with its bytes, not a gap", "[cert_keybox]") {
    // CONSTRUCTED: Alice's keyblock with the version octet of its primary key packet changed to 5
    Bytes v5 = kAliceKeyblock;
    v5[cert::next_packet(sp(v5), 0)->header] = 5;
    const auto s = split(cat({kbx_header(), kbx_blob(2, 1, 0, v5), kbx_blob(2, 1, 0, kBobKeyblock)}));
    CHECK(s.unsupported == 0);
    CHECK(s.refused == 0);
    REQUIRE(s.certs.size() == 2);
    CHECK(s.certs[0].bytes.size() == v5.size());
    CHECK(s.certs[0].blob == 1);
    CHECK(decode(s.certs[0].bytes.view()).decode == cert::DecodeStatus::unsupported);
    CHECK(decode(s.certs[1].bytes.view()).decode == cert::DecodeStatus::ok);
}

TEST_CASE("cert_keybox: metadata: GnuPG's index, trust data and checksum never reach an object", "[cert_keybox]") {
    // two keyboxes that differ only in the octets between the prefix and the keyblock and in the checksum
    const Bytes a = cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock, 0xA5, 40, 0x5A), kbx_blob(2, 1, 0, kBobKeyblock, 0xA5, 40, 0x5A)});
    const Bytes b = cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock, 0xC3, 40, 0x3C), kbx_blob(2, 1, 0, kBobKeyblock, 0xC3, 40, 0x3C)});
    const auto sa = split(a);
    const auto sb = split(b);
    REQUIRE(sa.certs.size() == 2);
    REQUIRE(sb.certs.size() == 2);
    for (std::size_t i = 0; i < 2; ++i) {
        CHECK(sa.certs[i].bytes == sb.certs[i].bytes);
        const auto ra = decode(sa.certs[i].bytes.view());
        const auto rb = decode(sb.certs[i].bytes.view());
        CHECK(ra.id == rb.id);
        REQUIRE(ra.fields.size() == rb.fields.size());
        for (std::size_t k = 0; k < ra.fields.size(); ++k)
            CHECK(ra.fields[k].value == rb.fields[k].value);
    }
    // and the index length may differ: only the keyblock offset in the prefix says where the keyblock is
    const Bytes c = cat({kbx_header(), kbx_blob(2, 1, 0, kAliceKeyblock, 0x11, 3)});
    REQUIRE(split(c).certs.size() == 1);
    CHECK(split(c).certs[0].bytes == sa.certs[0].bytes);
}

TEST_CASE("cert_keybox: truncation: the parity fixture cut at every octet gives no object that the whole file did not", "[cert_keybox]") {
    const Bytes file = bytes_of(fx::kKeyboxTwoKeys.binary);
    const auto whole = split(file);
    REQUIRE(whole.certs.size() == 2);
    const auto whole_ids = ids(whole);
    const std::set<std::string> known(whole_ids.begin(), whole_ids.end());
    std::set<std::size_t> boundaries;
    for (const auto& blob : fx::kKeyboxTwoKeys.blobs)
        boundaries.insert(blob.offset);
    for (std::size_t cut = 0; cut < file.size(); ++cut) {
        CAPTURE(cut);
        const Bytes head(file.begin(), file.begin() + static_cast<std::ptrdiff_t>(cut));
        const auto s = split(head);
        if (boundaries.contains(cut) && cut != 0) {
            // a cut between two blobs is a shorter keybox: only keys the whole file had
            for (const auto& id : ids(s))
                CHECK(known.contains(id));
        } else {
            CHECK(s.certs.empty());
            CHECK(s.refused == 1);
        }
    }
}

TEST_CASE("cert_keybox: the bytes of a split certificate are wiped when the split is destroyed", "[cert_keybox][wipe]") {
    const Bytes file = bytes_of(fx::kKeyboxTwoKeys.binary);
    const yuzu::test::WipeProbe probe;
    const char* block = nullptr;
    std::size_t capacity = 0;
    {
        const auto s = split(file);
        REQUIRE_FALSE(s.certs.empty());
        block = s.certs[0].bytes.data();
        capacity = s.certs[0].bytes.capacity();
        CHECK(yuzu::test::WipeProbe::records_of(block).empty()); // held while the split lives
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, capacity));
}
