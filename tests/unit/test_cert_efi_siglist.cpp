/**
 * test_cert_efi_siglist.cpp -- the UEFI signature list framing (agents/shared/cert_efi_siglist.hpp). Pure. The lists
 * are built here, octet by octet, from the type GUIDs as they lie in a variable (written out by hand from the UEFI
 * specification's text form, not computed by the header under test); the certificate payloads are opaque bytes,
 * because the parser frames and does not decode.
 *
 * MUTATION NOTES (each guard was removed in turn and the named case went red):
 *  - the X.509 type test (`is_guid(type, kCertX509)`): "one X.509 list" and "two lists".
 *  - the hash type table and its count: "a hash-only list" (and a dbx-shaped mix).
 *  - an unknown type being counted and skipped: "an unknown type".
 *  - S1 the header-size floor: "a truncated header".
 *  - S2 a list size below the header or past the end: "a list size past the end" and "a list size below its header".
 *  - S3 a header size past the list: "a header size past the list".
 *  - S4 the signature size floor and the whole-entries test: "a signature size of zero", "an entry area that is not
 *    whole entries" and "an empty list ignores its signature size".
 *  - S5 an X.509 entry with no certificate octets: "an X.509 entry with no certificate".
 *  - the certificate cap, per variable and not per list, stopping with `capped` set and `ok` kept: "the cap, one
 *    list" and "the cap, across lists".
 *  - a failing list giving no entry (it is read whole or not at all): "a list that fails gives no entry".
 *  - the owner GUID text (mixed-endian fields): "one X.509 list".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_efi_siglist.hpp>
#include "cert_budget_shims.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <vector>

namespace efi = yuzu::shared::cert::efi;

namespace {

using Bytes = std::vector<unsigned char>;
using Guid = std::array<unsigned char, 16>;

// EFI_CERT_X509_GUID a5c059a1-94e4-4aa7-87b5-ab155c2bf072 and EFI_CERT_SHA256_GUID
// c1c41626-504c-4092-aca9-41f936934328, as they lie in a variable.
constexpr Guid kX509 = {0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72};
constexpr Guid kSha256 = {0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28};
// EFI_CERT_X509_SHA256_GUID 3bd2a492-96c0-4079-b420-fcf98ef103ed
constexpr Guid kX509Sha256 = {0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed};
// EFI_CERT_RSA2048_GUID 3c5766e8-269c-4e34-aa14-ed776e85b3b6: a key list, which is no certificate list
constexpr Guid kRsa2048 = {0xe8, 0x66, 0x57, 0x3c, 0x9c, 0x26, 0x34, 0x4e, 0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6};
// 77fa9abd-0359-4d32-bd60-28f4e78f784b, the text of this owner
constexpr Guid kOwner = {0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d, 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b};
constexpr const char* kOwnerText = "77fa9abd-0359-4d32-bd60-28f4e78f784b";

void put32(Bytes& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b.push_back(static_cast<unsigned char>(v >> (8 * i)));
}

void set32(Bytes& b, std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b[at + static_cast<std::size_t>(i)] = static_cast<unsigned char>(v >> (8 * i));
}

constexpr std::size_t kListSizeAt = 16, kHeaderSizeAt = 20, kSigSizeAt = 24;

/// One entry: the owner GUID and a payload.
[[nodiscard]] Bytes entry(const Bytes& payload) {
    Bytes e(kOwner.begin(), kOwner.end());
    e.insert(e.end(), payload.begin(), payload.end());
    return e;
}

/// One well-formed list: the type, `header_bytes` of type-specific header, and the whole entries.
[[nodiscard]] Bytes list(const Guid& type, const std::vector<Bytes>& entries, std::size_t header_bytes = 0) {
    const std::size_t sig_size = entries.empty() ? 0 : entries.front().size();
    Bytes l(type.begin(), type.end());
    put32(l, static_cast<std::uint32_t>(28 + header_bytes + sig_size * entries.size()));
    put32(l, static_cast<std::uint32_t>(header_bytes));
    put32(l, static_cast<std::uint32_t>(sig_size));
    l.insert(l.end(), header_bytes, 0xEE);
    for (const Bytes& e : entries)
        l.insert(l.end(), e.begin(), e.end());
    return l;
}

[[nodiscard]] Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const Bytes& p : parts)
        out.insert(out.end(), p.begin(), p.end());
    return out;
}

[[nodiscard]] Bytes cert(unsigned char tag) { return {0x30, 0x03, 0x02, 0x01, tag}; }

[[nodiscard]] efi::SigLists parse(const Bytes& b) { return efi::parse_signature_lists(b); }

[[nodiscard]] Bytes of(const efi::SigEntry& e) { return {e.der.begin(), e.der.end()}; }

} // namespace

TEST_CASE("efi siglist: one X.509 list gives each certificate with its owner as text", "[cert][efi]") {
    const Bytes data = list(kX509, {entry(cert(1)), entry(cert(2)), entry(cert(3))});
    const auto r = parse(data);
    REQUIRE(r.ok);
    REQUIRE(r.x509.size() == 3);
    CHECK(r.hashes == 0);
    CHECK(r.unknown_lists == 0);
    for (std::size_t i = 0; i < 3; ++i) {
        CHECK(r.x509[i].owner == kOwnerText);
        CHECK(of(r.x509[i]) == cert(static_cast<unsigned char>(i + 1)));
    }
    // the views are into the input, not copies
    CHECK(r.x509[0].der.data() == data.data() + 28 + 16);
}

TEST_CASE("efi siglist: an empty variable and a list with a type-specific header", "[cert][efi]") {
    const auto none = parse({});
    CHECK(none.ok);
    CHECK(none.x509.empty());

    const Bytes data = list(kX509, {entry(cert(9))}, 12); // 12 octets of header the parser must step over
    const auto r = parse(data);
    REQUIRE(r.ok);
    REQUIRE(r.x509.size() == 1);
    CHECK(of(r.x509[0]) == cert(9));
}

TEST_CASE("efi siglist: two lists give their certificates in order", "[cert][efi]") {
    const Bytes data = cat({list(kX509, {entry(cert(1)), entry(cert(2))}), list(kX509, {entry(cert(3))})});
    const auto r = parse(data);
    REQUIRE(r.ok);
    REQUIRE(r.x509.size() == 3);
    CHECK(of(r.x509[2]) == cert(3));
}

TEST_CASE("efi siglist: a hash-only list is counted and gives no entry", "[cert][efi]") {
    const Bytes hash(32, 0xAB);
    const Bytes data = cat({list(kSha256, {entry(hash), entry(hash), entry(hash)}), list(kX509Sha256, {entry(Bytes(48, 1))})});
    const auto r = parse(data);
    CHECK(r.ok);
    CHECK(r.x509.empty());
    CHECK(r.hashes == 4);
    CHECK(r.unknown_lists == 0);
}

TEST_CASE("efi siglist: a hash list and a certificate list in one variable are both read", "[cert][efi]") {
    const Bytes data = cat({list(kSha256, {entry(Bytes(32, 7))}), list(kX509, {entry(cert(5))})});
    const auto r = parse(data);
    CHECK(r.ok);
    CHECK(r.hashes == 1);
    CHECK(r.x509.size() == 1);
}

TEST_CASE("efi siglist: an unknown type is counted and skipped, and the lists after it are read", "[cert][efi]") {
    const Bytes data = cat({list(kRsa2048, {entry(Bytes(256, 3))}), list(kX509, {entry(cert(4))})});
    const auto r = parse(data);
    CHECK(r.ok);
    CHECK(r.unknown_lists == 1);
    CHECK(r.hashes == 0);
    REQUIRE(r.x509.size() == 1);
    CHECK(of(r.x509[0]) == cert(4));
}

TEST_CASE("efi siglist: a truncated header clears ok", "[cert][efi]") {
    Bytes data = list(kX509, {entry(cert(1))});
    data.resize(27); // one octet short of a list header
    CHECK_FALSE(parse(data).ok);

    Bytes trailing = list(kX509, {entry(cert(1))}); // a whole list, then bytes that cannot be a list
    trailing.insert(trailing.end(), 5, 0);
    const auto r = parse(trailing);
    CHECK_FALSE(r.ok);
    CHECK(r.x509.size() == 1); // what framed before the bad octets is kept
}

TEST_CASE("efi siglist: a list size past the end clears ok and gives no entry", "[cert][efi]") {
    Bytes data = list(kX509, {entry(cert(1)), entry(cert(2))});
    set32(data, kListSizeAt, static_cast<std::uint32_t>(data.size() + 1));
    const auto r = parse(data);
    CHECK_FALSE(r.ok);
    CHECK(r.x509.empty());

    set32(data, kListSizeAt, 0xFFFFFFFFu); // a size that overflows a 32-bit sum
    CHECK_FALSE(parse(data).ok);

    // past the end by exactly one more whole entry: the entry area still divides, so only the size test refuses it
    set32(data, kListSizeAt, static_cast<std::uint32_t>(data.size() + entry(cert(1)).size()));
    CHECK_FALSE(parse(data).ok);
}

TEST_CASE("efi siglist: a list size below its header clears ok, so the walk always advances", "[cert][efi]") {
    for (const std::uint32_t size : {0u, 1u, 27u}) {
        Bytes data = list(kX509, {entry(cert(1))});
        set32(data, kListSizeAt, size);
        INFO("list size " << size);
        CHECK_FALSE(parse(data).ok);
    }
}

TEST_CASE("efi siglist: a header size past the list clears ok", "[cert][efi]") {
    Bytes data = list(kX509, {entry(cert(1))});
    const std::size_t area = data.size() - 28;
    set32(data, kHeaderSizeAt, static_cast<std::uint32_t>(area + 1));
    CHECK_FALSE(parse(data).ok);
    set32(data, kHeaderSizeAt, 0xFFFFFFFFu);
    CHECK_FALSE(parse(data).ok);
    set32(data, kHeaderSizeAt, static_cast<std::uint32_t>(area)); // exactly the whole area: an empty list, read
    const auto r = parse(data);
    CHECK(r.ok);
    CHECK(r.x509.empty());

    // a header size one entry past the area, on 16-octet entries: the difference wraps to a whole number of entries,
    // so only the header size test refuses it (no count of 2^60 entries is ever read)
    Bytes hashes = list(kSha256, {entry({})});
    set32(hashes, kHeaderSizeAt, static_cast<std::uint32_t>(16 + 16));
    const auto w = parse(hashes);
    CHECK_FALSE(w.ok);
    CHECK(w.hashes == 0);
}

TEST_CASE("efi siglist: a signature size of zero or below the owner GUID clears ok", "[cert][efi]") {
    for (const std::uint32_t size : {0u, 1u, 15u}) {
        Bytes data = list(kX509, {entry(cert(1))});
        set32(data, kSigSizeAt, size);
        INFO("signature size " << size);
        CHECK_FALSE(parse(data).ok);
    }
}

TEST_CASE("efi siglist: an entry area that is not whole entries clears ok", "[cert][efi]") {
    Bytes data = list(kX509, {entry(cert(1)), entry(cert(2))});
    set32(data, kSigSizeAt, static_cast<std::uint32_t>(entry(cert(1)).size() + 1)); // 2 x 21 does not divide into 22
    CHECK_FALSE(parse(data).ok);
}

TEST_CASE("efi siglist: an empty list ignores its signature size", "[cert][efi]") {
    Bytes data = list(kX509, {});
    CHECK(data.size() == 28);
    for (const std::uint32_t size : {0u, 5u, 0xFFFFFFFFu}) {
        set32(data, kSigSizeAt, size);
        INFO("signature size " << size);
        const auto r = parse(data);
        CHECK(r.ok);
        CHECK(r.x509.empty());
    }
}

TEST_CASE("efi siglist: an X.509 entry with no certificate clears ok", "[cert][efi]") {
    const Bytes data = list(kX509, {Bytes(kOwner.begin(), kOwner.end())}); // the owner GUID and nothing after it
    const auto r = parse(data);
    CHECK_FALSE(r.ok);
    CHECK(r.x509.empty());
}

TEST_CASE("efi siglist: a list that fails gives no entry, and the lists before it are kept", "[cert][efi]") {
    Bytes bad = list(kX509, {entry(cert(2)), entry(cert(3))});
    set32(bad, kSigSizeAt, static_cast<std::uint32_t>(entry(cert(2)).size() + 1));
    const Bytes data = cat({list(kX509, {entry(cert(1))}), bad}); // the entries are views: the input outlives them
    const auto r = parse(data);
    CHECK_FALSE(r.ok);
    REQUIRE(r.x509.size() == 1);
    CHECK(of(r.x509[0]) == cert(1));
}

TEST_CASE("efi siglist: the cap, one list: 4,096 certificates are read and the 4,097th stops the walk", "[cert][efi]") {
    REQUIRE(yuzu::shared::cert::kMaxCertsPerSource == 4096);
    std::vector<Bytes> entries;
    for (std::size_t i = 0; i < yuzu::shared::cert::kMaxCertsPerSource; ++i)
        entries.push_back(entry(cert(static_cast<unsigned char>(i))));
    const auto at_cap = parse(list(kX509, entries));
    CHECK(at_cap.ok);
    CHECK_FALSE(at_cap.capped); // nothing was left unread
    CHECK(at_cap.x509.size() == 4096);

    entries.push_back(entry(cert(0xFF)));
    const Bytes over_data = list(kX509, entries);
    const auto over = parse(over_data);
    CHECK(over.ok); // what was read is well formed
    CHECK(over.capped);
    CHECK(over.x509.size() == 4096);
    CHECK(of(over.x509.back()) == cert(static_cast<unsigned char>(4095)));
}

TEST_CASE("efi siglist: the budget ends the walk: the cap names objects, a stop names stop, a list is a step", "[cert][efi]") {
    namespace sc = yuzu::shared::cert;
    SECTION("the cap is the budget's: the 4,097th certificate is refused as objects") {
        std::vector<Bytes> entries;
        for (std::size_t i = 0; i <= sc::kMaxCertsPerSource; ++i)
            entries.push_back(entry(cert(static_cast<unsigned char>(i))));
        const Bytes data = list(kX509, entries);
        auto budget = sc::production_budget({}, {});
        const auto r = sc::efi::parse_signature_lists(data, budget);
        CHECK(r.ok);
        CHECK(r.capped);
        CHECK(r.x509.size() == sc::kMaxCertsPerSource);
        CHECK(budget.stopped() == sc::BudgetStop::objects);
    }
    SECTION("a step limit stops between lists and keeps the lists already read") {
        const Bytes data = cat({list(kX509, {entry(cert(1))}), list(kX509, {entry(cert(2))}), list(kX509, {entry(cert(3))})});
        sc::Budget budget(sc::BudgetLimits{.steps = 2, .objects = 100, .bytes = 1U << 20}, {}, std::nullopt, {});
        const auto r = sc::efi::parse_signature_lists(data, budget);
        CHECK(r.ok);
        CHECK(r.capped);
        REQUIRE(r.x509.size() == 2);
        CHECK(of(r.x509[1]) == cert(2));
        CHECK(budget.stopped() == sc::BudgetStop::steps);
    }
    SECTION("a stop raised by the action ends the walk with nothing read") {
        const Bytes data = list(kX509, {entry(cert(1)), entry(cert(2))});
        sc::Budget budget(sc::BudgetLimits{.steps = 100, .objects = 100, .bytes = 1U << 20}, {}, std::nullopt,
                          [] { return true; });
        const auto r = sc::efi::parse_signature_lists(data, budget);
        CHECK(r.ok);
        CHECK(r.capped);
        CHECK(r.x509.empty());
        CHECK(budget.stopped() == sc::BudgetStop::stop);
        CHECK(sc::budget_reason(budget.stopped()) == "deadline_exceeded");
    }
}

TEST_CASE("efi siglist: the cap, across lists: the total is bounded, not each list", "[cert][efi]") {
    std::vector<Bytes> many;
    for (std::size_t i = 0; i < yuzu::shared::cert::kMaxCertsPerSource; ++i)
        many.push_back(entry(cert(1)));
    const auto r = parse(cat({list(kX509, many), list(kX509, {entry(cert(2))})}));
    CHECK(r.ok);
    CHECK(r.capped);
    CHECK(r.x509.size() == 4096);
}

TEST_CASE("efi siglist: a hash list is counted without being walked", "[cert][efi]") {
    // 20,000 entries: far over the certificate cap, and counted without a walk.
    std::vector<Bytes> entries(20000, entry(Bytes(32, 9)));
    const auto r = parse(list(kSha256, entries));
    CHECK(r.ok);
    CHECK(r.hashes == 20000);
    CHECK(r.x509.empty());
}
