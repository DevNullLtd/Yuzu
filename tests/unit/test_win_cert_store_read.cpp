/**
 * test_win_cert_store_read.cpp -- yuzu::agent::win::read_cert_store_names, read_cert_store_page and
 * read_cert_store_item_by_sha1 (agent-core): the property rule, the two-pass paging over an injected store
 * walk, the driver, and the store-name rule.
 *
 * The paging and the property rule are portable and run on every OS; the injected-reader driver cases share
 * the production process-wide slots, so each one that blocks a reader opens its gate with a ScopeExit and
 * waits for the slot to recover. Ordering comes from promises; anything an abandonable reader touches is
 * captured BY VALUE. What only Windows can show -- that the shipped reader opens a store, walks it and reads
 * properties through the SDK, and that the shipped FIND opens a store, finds one certificate by its SHA-1
 * thumbprint and tells a missing certificate, a missing store and a refused name apart -- is the last case,
 * guarded to that OS. The two find cases above it drive the DRIVER with a fake worker: they say nothing of the
 * body of find_by_sha1_raw, and no result may cite them as proof of it.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - property rule: an id missing from the refusal table, or `readable` answering true for one, fails the
 *    table case; refusing an id outside the table fails the listed-ids half.
 *  - paging: copying by ordinal instead of by recomputed identity fails the changed-store case (bytes under
 *    another certificate's identity); a page that overlaps or skips an id fails the 3,000-item case; a
 *    `changed` that stays false when a context was replaced, added or removed fails the changed cases; a run
 *    of identical certificates split across pages fails the duplicate case; a page that drops the first item
 *    for the byte cap fails the large-item case.
 *  - driver: the deadline, the Abandoned answer that starts no worker and the recovery are the ADR-3008
 *    properties of the single-flight slot.
 *  - store name: a name with a backslash, control byte, DEL, NUL, a byte sequence that is not UTF-8, only dots, or
 *    one over 255 UTF-16 code units, accepted by valid_cert_store_name; a legal spelling (parentheses, an
 *    ampersand, a plus, a slash, a colon, letters of any script, 255 units) refused; or a shipped find that opens
 *    before it checks, fails the store-name cases (the shipped one shows it off Windows: a refused name answers 123,
 *    a worker that ran answers 120).
 *  - find body (Windows only, "the shipped reads answer with this OS's answer"): CERT_FIND_SHA1_HASH, the open
 *    flags, the open and the find errors kept apart, or the id taken from other bytes, fails that case's find
 *    checks on that OS.
 *  - store names against the real store API (Windows only, the last case): a spelling valid_cert_store_name admits
 *    that a LocalMachine store cannot be created or found under, or a refused name that reaches the store API
 *    (its answer is not kStoreNameRefusedError), fails that case on that OS.
 *
 * TEST-EFFICIENCY JUSTIFICATION: the deadline on a detached worker is the property under test (200 ms waits);
 * the paging runs over vectors, no store, no file, no process.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/cert_page_budget.hpp>
#include <yuzu/agent/win_cert_store_read.hpp>

#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <sha256.hpp>

#ifdef _WIN32
#include <openssl/evp.h> // the find case computes a SHA-1 thumbprint

#include "win_str.hpp" // yuzu::win::to_wide (agents/shared): the salted-store case names its stores in UTF-16

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h> // after OpenSSL: wincrypt.h defines names the OpenSSL headers also use
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace std::chrono_literals;
namespace win = yuzu::agent::win;
using yuzu::agent::BoundedStatus;

namespace {

using Der = std::vector<std::uint8_t>;

Der der_of(const std::string& s) {
    return Der(s.begin(), s.end());
}

std::string id_of(const Der& d) {
    return yuzu::shared::sha256_hex(std::string_view(reinterpret_cast<const char*>(d.data()), d.size()));
}

/// A store walk over fixed contents; `second` (when set) is what the second pass sees.
struct FakeStore {
    std::vector<Der> first;
    std::optional<std::vector<Der>> second;
    int pass = 0;
    std::size_t at = 0;
    int props_read = 0;
    bool wants_props = true;
    std::size_t prop_bytes = 0; ///< when set, every item also carries one property value of this many bytes

    win::CertStoreOps ops() {
        win::CertStoreOps o;
        o.next = [this]() -> std::optional<std::span<const std::uint8_t>> {
            const auto& v = (pass >= 1 && second) ? *second : first;
            if (at >= v.size())
                return std::nullopt;
            const auto& d = v[at++];
            return std::span<const std::uint8_t>(d.data(), d.size());
        };
        o.rewind = [this] {
            ++pass;
            at = 0;
        };
        o.read_props = [this](win::CertStoreItem& item) {
            ++props_read;
            if (wants_props)
                item.props.push_back({11, 4, false, {'t', 'e', 's', 't'}});
            if (prop_bytes != 0)
                item.props.push_back({12, static_cast<std::uint32_t>(prop_bytes), false, std::vector<std::uint8_t>(prop_bytes, 0x61)});
        };
        return o;
    }
};

std::vector<Der> store_of(std::size_t n) {
    std::vector<Der> out;
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(der_of("certificate-number-" + std::to_string(i) + std::string(20 + i % 7, 'x')));
    return out;
}

} // namespace

TEST_CASE("cert_prop_readable refuses every id that yields or transfers a key handle, and reads the rest",
          "[bounded_os_call][agent][cert_store]") {
    namespace pid = win::prop_id;
    for (const std::uint32_t refused : {pid::kKeyProvHandle, pid::kKeyContext, pid::kKeySpec, pid::kSmartCardData,
                                        pid::kFortezzaData, pid::kSmartCardRootInfo, pid::kNcryptKeyHandle,
                                        pid::kHcryptProvOrNcryptKeyHandle, pid::kScardPinId, pid::kScardPinInfo,
                                        pid::kNcryptKeyHandleTransfer, pid::kHcryptProvTransfer}) {
        INFO("id " << refused);
        CHECK_FALSE(win::cert_prop_readable(refused));
        CHECK(std::ranges::count(win::kRefusedCertPropIds, refused) == 1);
    }
    CHECK(std::size(win::kRefusedCertPropIds) == 12);
    // the SDK numbers (wincrypt.h): a table that drifts from them refuses the wrong ids
    CHECK(pid::kKeyProvHandle == 1);
    CHECK(pid::kKeyContext == 5);
    CHECK(pid::kNcryptKeyHandle == 78);
    CHECK(pid::kHcryptProvTransfer == 100);
    // listed and unlisted ids that carry no key handle are read: hashes, usage, friendly name, description,
    // archived, key identifier, auto enroll, date stamp, the provider information, and an unknown id
    for (const std::uint32_t readable : {3u, 4u, 9u, 11u, 13u, 15u, 19u, 20u, 21u, 27u, 92u, 98u, 107u, 108u, 4000u})
        CHECK(win::cert_prop_readable(readable));
    CHECK(win::cert_prop_readable(pid::kKeyProvInfo)); // read once and flattened, never copied raw
    CHECK(win::kMaxCertPropBytes == 64u * 1024);
    CHECK(win::kMaxCertObjectBytes == 4u * 1024 * 1024);
}

TEST_CASE("cert_prop_copied keeps a property to 64 KiB always and a longer one while the certificate's long ones fit 4 MiB",
          "[bounded_os_call][agent][cert_store]") {
    constexpr std::uint64_t kShort = win::kMaxCertPropBytes;
    constexpr std::uint64_t kCeiling = win::kMaxCertPiecedPropBytes;
    CHECK(kCeiling == 4u * 1024 * 1024);
    CHECK(win::cert_prop_copied(0, 0));
    CHECK(win::cert_prop_copied(kShort, 0));               // 64 KiB
    CHECK(win::cert_prop_copied(kShort + 1, 0));           // 64 KiB + 1
    CHECK(win::cert_prop_copied(kCeiling, 0));             // the whole ceiling in one property
    CHECK_FALSE(win::cert_prop_copied(kCeiling + 1, 0));
    CHECK(win::cert_prop_copied(kShort + 1, kCeiling - kShort - 1));
    CHECK_FALSE(win::cert_prop_copied(kShort + 1, kCeiling - kShort));
    CHECK_FALSE(win::cert_prop_copied(kShort + 1, kCeiling));
    CHECK_FALSE(win::cert_prop_copied(kShort + 1, kCeiling + 5)); // no subtraction wraps
    CHECK(win::cert_prop_copied(kShort, kCeiling));               // a short value spends nothing
    CHECK_FALSE(win::cert_prop_copied(std::numeric_limits<std::uint64_t>::max(), 0));
}

TEST_CASE("a key provider string is read only as far as its buffer runs",
          "[bounded_os_call][agent][cert_store]") {
    // "AB" then NUL, then "C" with no terminator
    const std::vector<std::uint8_t> buf = {'A', 0, 'B', 0, 0, 0, 'C', 0};
    const std::uintptr_t base = 0x1000;
    const std::span<const std::uint8_t> span(buf);
    CHECK(win::key_prov_string(span, base, base) == u"AB");
    CHECK(win::key_prov_string(span, base, base + 2) == u"B");
    CHECK(win::key_prov_string(span, base, base + 4).empty()); // an empty string is empty
    // the last string has no terminator inside the buffer: left empty, not read to wherever a NUL lies
    CHECK(win::key_prov_string(span, base, base + 6).empty());
    // a pointer outside the buffer, before it, at its end, or at an odd offset names nothing
    CHECK(win::key_prov_string(span, base, 0).empty());
    CHECK(win::key_prov_string(span, base, base - 2).empty());
    CHECK(win::key_prov_string(span, base, base + buf.size()).empty());
    CHECK(win::key_prov_string(span, base, base + buf.size() + 100).empty());
    CHECK(win::key_prov_string(span, base, base + 1).empty());
    CHECK(win::key_prov_string({}, base, base).empty());
}

TEST_CASE("a store name of the Users and Services locations is split into the principal and the store",
          "[bounded_os_call][agent][cert_store]") {
    using L = win::CertStoreLocation;
    const auto u = win::split_cert_store_name(L::Users, "S-1-5-21-1-2-3-1001\\My");
    CHECK(u.principal == "S-1-5-21-1-2-3-1001");
    CHECK(u.store == "My");
    const auto s = win::split_cert_store_name(L::Services, "W32Time\\Root");
    CHECK(s.principal == "W32Time");
    CHECK(s.store == "Root");
    const auto m = win::split_cert_store_name(L::LocalMachine, "Root");
    CHECK(m.principal.empty());
    CHECK(m.store == "Root");
    const auto odd = win::split_cert_store_name(L::Users, "NoBackslash");
    CHECK(odd.principal.empty());
    CHECK(odd.store == "NoBackslash");
    CHECK(std::string(win::cert_store_location_name(L::CurrentUserGroupPolicy)) == "CurrentUserGroupPolicy");
    CHECK(std::string(win::cert_store_location_name(L::LocalMachine)) == "LocalMachine");
}

TEST_CASE("pages above a floor are disjoint and cover a 3,000-item store exactly once",
          "[bounded_os_call][agent][cert_store]") {
    FakeStore store;
    store.first = store_of(3000);
    std::set<std::string> all;
    for (const auto& d : store.first)
        all.insert(id_of(d));
    REQUIRE(all.size() == 3000);

    std::set<std::string> delivered;
    std::string floor;
    std::size_t pages = 0;
    for (;;) {
        FakeStore pass_store = store; // a fresh handle per page, as each call opens the store
        auto ops = pass_store.ops();
        const auto page = win::detail::page_cert_store(ops, floor, 256, 64u * 1024 * 1024, "", 0);
        REQUIRE(page.status == BoundedStatus::Completed);
        CHECK(page.win_error == 0);
        CHECK_FALSE(page.changed);
        REQUIRE_FALSE(page.items.empty());
        CHECK(page.items.size() <= 256);
        ++pages;
        for (const auto& it : page.items) {
            CHECK(it.id > floor);
            CHECK(delivered.insert(it.id).second); // never twice
            CHECK(id_of(it.der) == it.id);          // the bytes are the identity's
            CHECK(it.der_len == it.der.size());
            REQUIRE(it.props.size() == 1);
            CHECK(it.props[0].id == 11);
        }
        CHECK(std::ranges::is_sorted(page.items, {}, &win::CertStoreItem::id));
        floor = page.items.back().id;
        // properties are read for the selected contexts only
        CHECK(pass_store.props_read == static_cast<int>(page.items.size()));
        if (!page.more)
            break;
    }
    CHECK(pages == 12); // 3000 / 256, rounded up
    CHECK(delivered == all);
}

TEST_CASE("a store that cannot be opened is an OS error on a Completed answer, never an empty store",
          "[bounded_os_call][agent][cert_store]") {
    win::CertStoreOps ops;
    ops.open_error = 5; // ERROR_ACCESS_DENIED
    const auto page = win::detail::page_cert_store(ops, "", 256, 1024, "", 0);
    CHECK(page.status == BoundedStatus::Completed);
    CHECK(page.win_error == 5);
    CHECK(page.items.empty());
    CHECK_FALSE(page.more);
}

TEST_CASE("an empty store is an empty, complete page", "[bounded_os_call][agent][cert_store]") {
    FakeStore store;
    auto ops = store.ops();
    const auto page = win::detail::page_cert_store(ops, "", 256, 1024, "", 0);
    CHECK(page.status == BoundedStatus::Completed);
    CHECK(page.win_error == 0);
    CHECK(page.items.empty());
    CHECK_FALSE(page.more);
    CHECK_FALSE(page.changed);
}

TEST_CASE("a store that changes between the two passes copies nothing under an identity it does not hash to",
          "[bounded_os_call][agent][cert_store]") {
    SECTION("a context replaced by another") {
        FakeStore store;
        store.first = store_of(10);
        store.second = store.first;
        // the context at ordinal 3 is replaced; by ordinal the page would hand its bytes to the old identity
        (*store.second)[3] = der_of("a different certificate altogether");
        auto ops = store.ops();
        const auto page = win::detail::page_cert_store(ops, "", 256, 1u << 20, "", 0);
        CHECK(page.changed);
        CHECK(page.items.size() == 9);
        for (const auto& it : page.items)
            CHECK(id_of(it.der) == it.id);
        CHECK(std::ranges::none_of(page.items, [&](const auto& it) { return it.id == id_of(store.first[3]); }));
        CHECK(std::ranges::none_of(page.items,
                                   [&](const auto& it) { return it.id == id_of((*store.second)[3]); }));
    }
    SECTION("a context added") {
        FakeStore store;
        store.first = store_of(5);
        store.second = store.first;
        store.second->push_back(der_of("a late arrival"));
        auto ops = store.ops();
        const auto page = win::detail::page_cert_store(ops, "", 256, 1u << 20, "", 0);
        CHECK(page.changed);
        CHECK(page.items.size() == 5); // the arrival was not selected in pass 1
    }
    SECTION("a copy of a selected context appended is never copied past the count pass 1 saw") {
        FakeStore store;
        store.first = store_of(5);
        store.second = store.first;
        store.second->push_back(store.first[2]);
        store.second->push_back(store.first[2]);
        auto ops = store.ops();
        const auto page = win::detail::page_cert_store(ops, "", 256, 1u << 20, "", 0);
        CHECK(page.changed);
        CHECK(page.items.size() == 5); // not 7: the page is bounded by what pass 1 selected
        std::set<std::string> ids;
        for (const auto& it : page.items)
            CHECK(ids.insert(it.id).second);
    }
    SECTION("a context removed") {
        FakeStore store;
        store.first = store_of(5);
        store.second = store.first;
        store.second->pop_back();
        auto ops = store.ops();
        const auto page = win::detail::page_cert_store(ops, "", 256, 1u << 20, "", 0);
        CHECK(page.changed);
        CHECK(page.items.size() == 4);
    }
    SECTION("the same contents in another order are not a change") {
        FakeStore store;
        store.first = store_of(8);
        store.second = store.first;
        std::ranges::reverse(*store.second);
        auto ops = store.ops();
        const auto page = win::detail::page_cert_store(ops, "", 256, 1u << 20, "", 0);
        CHECK_FALSE(page.changed);
        CHECK(page.items.size() == 8);
        for (const auto& it : page.items)
            CHECK(id_of(it.der) == it.id);
    }
}

TEST_CASE("one item larger than max_bytes is still returned alone, and an object over the bound is not copied",
          "[bounded_os_call][agent][cert_store]") {
    FakeStore store;
    store.first = {Der(10000, 0x41), Der(10000, 0x42), Der(10000, 0x43)}; // each larger than max_bytes
    auto ops = store.ops();
    const auto page = win::detail::page_cert_store(ops, "", 256, 100, "", 0);
    REQUIRE(page.items.size() == 1); // the first run alone, whatever it weighs
    CHECK(page.more);
    CHECK(id_of(page.items[0].der) == page.items[0].id);

    // the pages past it are the rest, one item each
    std::set<std::string> ids{page.items[0].id};
    std::string floor = page.items[0].id;
    for (int guard = 0; guard < 5; ++guard) {
        FakeStore again;
        again.first = store.first;
        auto o = again.ops();
        const auto next = win::detail::page_cert_store(o, floor, 256, 100, "", 0);
        if (next.items.empty())
            break;
        REQUIRE(next.items.size() == 1);
        CHECK(ids.insert(next.items[0].id).second);
        floor = next.items[0].id;
        if (!next.more)
            break;
    }
    CHECK(ids.size() == 3);

    // an object over kMaxCertPiecedBytes keeps its id and length and no bytes
    FakeStore huge;
    huge.first = {Der(win::kMaxCertPiecedBytes + 1, 0x42)};
    auto ops3 = huge.ops();
    const auto big = win::detail::page_cert_store(ops3, "", 256, 1u << 20, "", 0);
    REQUIRE(big.items.size() == 1);
    CHECK(big.items[0].over_object_bound);
    CHECK(big.items[0].der.empty());
    CHECK(big.items[0].der_len == win::kMaxCertPiecedBytes + 1);
    CHECK(big.items[0].id.size() == 64);
}

namespace {

/// An object of `n` bytes whose every byte says where it is, so a window at the wrong place is a different window.
Der patterned(std::size_t n, std::uint8_t salt = 0) {
    Der d(n);
    for (std::size_t i = 0; i < n; ++i)
        d[i] = static_cast<std::uint8_t>((i * 131 + (i >> 12) + salt) & 0xFF);
    return d;
}

win::CertStorePage page_of(const std::vector<Der>& contents, const std::string& floor, std::size_t max_items,
                           std::size_t max_bytes, const std::string& piece_id, std::size_t piece_offset) {
    FakeStore store;
    store.first = contents;
    auto ops = store.ops();
    return win::detail::page_cert_store(ops, floor, max_items, max_bytes, piece_id, piece_offset);
}

} // namespace

TEST_CASE("cert_window: an object at the bound is whole, over it one piece at a time, over the ceiling none",
          "[bounded_os_call][agent][cert_store][pieces]") {
    using W = win::CertWindow;
    const auto same = [](W a, W b) { return a.offset == b.offset && a.length == b.length; };
    CHECK(same(win::cert_window(0, 0), W{0, 0}));
    CHECK(same(win::cert_window(win::kMaxCertObjectBytes, 0), W{0, win::kMaxCertObjectBytes}));
    CHECK(same(win::cert_window(win::kMaxCertObjectBytes, win::kCertPieceBytes), W{0, win::kMaxCertObjectBytes})); // whole: no piece
    const std::size_t over = win::kMaxCertObjectBytes + 1;
    CHECK(same(win::cert_window(over, 0), W{0, win::kCertPieceBytes}));
    CHECK(same(win::cert_window(over, win::kCertPieceBytes), W{win::kCertPieceBytes, over - win::kCertPieceBytes}));
    // an offset that is not the start of a piece inside the object is the first piece
    CHECK(same(win::cert_window(over, 1), W{0, win::kCertPieceBytes}));
    CHECK(same(win::cert_window(over, win::kCertPieceBytes + 1), W{0, win::kCertPieceBytes}));
    CHECK(same(win::cert_window(over, 2 * win::kCertPieceBytes), W{0, win::kCertPieceBytes})); // past the end
    CHECK(same(win::cert_window(win::kMaxCertPiecedBytes, 0), W{0, win::kCertPieceBytes}));
    // the last piece of an object of exactly the ceiling is the short one
    CHECK(same(win::cert_window(win::kMaxCertPiecedBytes, 4 * win::kCertPieceBytes),
               W{4 * win::kCertPieceBytes, win::kMaxCertPiecedBytes - 4 * win::kCertPieceBytes}));
    CHECK(same(win::cert_window(win::kMaxCertPiecedBytes + 1, 0), W{0, 0}));
    CHECK(win::kCertPieceBytes <= win::kMaxCertObjectBytes);
    CHECK(win::kCertPieceBytes % (48u * 1024) == 0);
}

TEST_CASE("an object over 4 MiB is a window of it, at the offset asked for the id asked for and at 0 for any other id",
          "[bounded_os_call][agent][cert_store][pieces]") {
    const Der whole = patterned(5u << 20);
    const Der other = patterned(5u << 20, 7);
    const std::string id = id_of(whole);
    const std::string other_id = id_of(other);
    REQUIRE(id != other_id);

    const auto first = page_of({whole}, "", 256, 8u << 20, "", 0);
    REQUIRE(first.items.size() == 1);
    const auto& a = first.items[0];
    CHECK_FALSE(a.over_object_bound);
    CHECK(a.der_len == whole.size());
    CHECK(a.piece_offset == 0);
    CHECK((a.der == Der(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(win::kCertPieceBytes))));
    CHECK(a.id == id);

    const auto second = page_of({whole}, "", 256, 8u << 20, id, win::kCertPieceBytes);
    REQUIRE(second.items.size() == 1);
    const auto& b = second.items[0];
    CHECK(b.piece_offset == win::kCertPieceBytes);
    CHECK(b.der_len == whole.size());
    CHECK((b.der == Der(whole.begin() + static_cast<std::ptrdiff_t>(win::kCertPieceBytes), whole.end())));
    Der joined = a.der;
    joined.insert(joined.end(), b.der.begin(), b.der.end());
    CHECK((joined == whole));
    CHECK(id_of(joined) == id);

    // the store holds another object under the id the caller went on from: the window of it is the first one
    const auto changed = page_of({other}, "", 256, 8u << 20, id, win::kCertPieceBytes);
    REQUIRE(changed.items.size() == 1);
    CHECK(changed.items[0].id == other_id);
    CHECK(changed.items[0].piece_offset == 0);
    CHECK((changed.items[0].der == Der(other.begin(), other.begin() + static_cast<std::ptrdiff_t>(win::kCertPieceBytes))));
    // a window asked of the other object's id is not applied to an object that is not that one
    const auto two = page_of({whole, other}, "", 256, 16u << 20, other_id, win::kCertPieceBytes);
    REQUIRE(two.items.size() == 2);
    for (const auto& it : two.items)
        CHECK(it.piece_offset == (it.id == other_id ? win::kCertPieceBytes : 0));
    // an offset that is no piece of the object is the first piece, and a small object ignores the ask
    CHECK(page_of({whole}, "", 256, 8u << 20, id, 12345).items[0].piece_offset == 0);
    CHECK(page_of({whole}, "", 256, 8u << 20, id, 2 * win::kCertPieceBytes).items[0].piece_offset == 0);
    const Der small = patterned(1000);
    const auto flat = page_of({small}, "", 256, 8u << 20, id_of(small), win::kCertPieceBytes);
    REQUIRE(flat.items.size() == 1);
    CHECK(flat.items[0].der == small);
    CHECK(flat.items[0].piece_offset == 0);
}

TEST_CASE("the ceiling of an object in pieces is exactly 16 MiB, and its last piece is the short one",
          "[bounded_os_call][agent][cert_store][pieces][pieces_heavy]") {
    const Der at = patterned(win::kMaxCertPiecedBytes);
    const std::string id = id_of(at);
    Der joined;
    for (std::size_t off = 0; off < at.size(); off += win::kCertPieceBytes) {
        const auto page = page_of({at}, "", 256, 8u << 20, id, off);
        REQUIRE(page.items.size() == 1);
        CHECK(page.items[0].piece_offset == off);
        CHECK_FALSE(page.items[0].over_object_bound);
        CHECK(page.items[0].der.size() == (std::min)(win::kCertPieceBytes, at.size() - off));
        joined.insert(joined.end(), page.items[0].der.begin(), page.items[0].der.end());
    }
    CHECK((joined == at));
    const Der over = patterned(win::kMaxCertPiecedBytes + 1);
    const auto none = page_of({over}, "", 256, 8u << 20, "", 0);
    REQUIRE(none.items.size() == 1);
    CHECK(none.items[0].over_object_bound);
    CHECK(none.items[0].der.empty());
}

TEST_CASE("identical objects over 4 MiB are held by a page only while their windows fit it",
          "[bounded_os_call][agent][cert_store][pieces]") {
    const Der whole = patterned(5u << 20);
    // two windows of 4,080 KiB are under 8 MiB: both copies, in dup order
    const auto two = page_of({whole, whole}, "", 256, 8u << 20, "", 0);
    REQUIRE(two.items.size() == 2);
    CHECK(two.items[0].dup_index == 0);
    CHECK(two.items[1].dup_index == 1);
    // three are not: no page holds the run, whatever its place in the store (the duplicate run over the page)
    const auto three = page_of({whole, whole, whole}, "", 256, 8u << 20, "", 0);
    CHECK(three.items.empty());
    CHECK(three.more);
    // one copy is a page of its own however small the byte cap
    const auto one = page_of({whole}, "", 256, 100, "", 0);
    CHECK(one.items.size() == 1);
    // a run of them that does not fit the cap is never in a page, whichever place its id has among the others
    const Der small = patterned(1000);
    const std::string whole_id = id_of(whole);
    const auto mixed = page_of({small, whole, whole}, "", 256, 5u << 20, "", 0);
    CHECK(std::ranges::none_of(mixed.items, [&](const auto& it) { return it.id == whole_id; }));
    CHECK(mixed.more);
}

TEST_CASE("identical certificates are never split across pages, and a run over the page is reported",
          "[bounded_os_call][agent][cert_store]") {
    FakeStore store;
    store.first = store_of(3);
    store.first.push_back(store.first[0]);
    store.first.push_back(store.first[0]); // three of the same
    auto ops = store.ops();
    const auto page = win::detail::page_cert_store(ops, "", 256, 1u << 20, "", 0);
    REQUIRE(page.items.size() == 5);
    std::vector<std::uint32_t> dups;
    for (const auto& it : page.items)
        if (it.id == id_of(store.first[0]))
            dups.push_back(it.dup_index);
    CHECK(dups == std::vector<std::uint32_t>{0, 1, 2});

    // a page of 2 that would end inside the run of 3 leaves the whole run for the next page
    for (const std::size_t cap : {std::size_t{4}, std::size_t{3}}) {
        FakeStore s2;
        s2.first = store.first;
        auto o2 = s2.ops();
        const auto p = win::detail::page_cert_store(o2, "", cap, 1u << 20, "", 0);
        const auto in_page = std::ranges::count_if(p.items, [&](const auto& it) { return it.id == id_of(store.first[0]); });
        CHECK((in_page == 0 || in_page == 3));
    }
    // a run longer than the cap gives an empty page with more set
    FakeStore run;
    run.first = {store.first[0], store.first[0], store.first[0], store.first[0]};
    auto o3 = run.ops();
    const auto stuck = win::detail::page_cert_store(o3, "", 3, 1u << 20, "", 0);
    CHECK(stuck.items.empty());
    CHECK(stuck.more);
}

TEST_CASE("the page rule holds a run that fits, the first item whatever it weighs, and never a run of several that does not fit",
          "[agent][cert_store][page_budget]") {
    using yuzu::agent::PageHold;
    using yuzu::agent::page_run_held;
    CHECK(page_run_held(PageHold{}, 1, 1u << 30, 100)); // nothing held: the first item, however much it weighs
    CHECK(page_run_held(PageHold{}, 2, 100, 100));
    CHECK_FALSE(page_run_held(PageHold{}, 2, 101, 100)); // a run of several that does not fit is held by no page, the first included
    CHECK(page_run_held(PageHold{1, 60}, 1, 40, 100));
    CHECK_FALSE(page_run_held(PageHold{1, 60}, 1, 41, 100));
    CHECK_FALSE(page_run_held(PageHold{1, 60}, 1, 1u << 30, 100)); // one item is held past the first only while it fits
    CHECK_FALSE(page_run_held(PageHold{1, 200}, 1, 0, 100));       // over budget already: nothing more, and no subtraction wraps
    CHECK(page_run_held(PageHold{1, 100}, 1, 0, 100));
}

namespace {

/// Six small certificates in id order, each of which the fake store gives one property value of `prop_bytes`.
struct HeavyStore {
    std::vector<Der> sorted;
    FakeStore store;

    explicit HeavyStore(std::size_t prop_bytes, std::size_t n = 6) {
        sorted = store_of(n);
        std::ranges::sort(sorted, [](const Der& a, const Der& b) { return id_of(a) < id_of(b); });
        store.wants_props = false;
        store.prop_bytes = prop_bytes;
    }
};

} // namespace

TEST_CASE("a page is charged the property values of its items and ends at a run boundary, a value is never cut",
          "[bounded_os_call][agent][cert_store][page_budget]") {
    constexpr std::size_t kProp = 100u << 10;
    HeavyStore heavy(kProp);
    heavy.store.first = heavy.sorted;
    auto ops = heavy.store.ops();
    // the windows are a few dozen bytes: only the values fill the page. Two items are 200 KiB, a third would make it 300 KiB.
    const auto page = win::detail::page_cert_store(ops, "", 256, 250u << 10, "", 0);
    REQUIRE(page.items.size() == 2);
    CHECK(page.more);
    CHECK_FALSE(page.changed);
    CHECK(page.items[0].id == id_of(heavy.sorted[0]));
    CHECK(page.items[1].id == id_of(heavy.sorted[1]));
    for (const auto& item : page.items) {
        REQUIRE(item.props.size() == 1);
        CHECK(item.props[0].bytes.size() == kProp); // whole
        CHECK_FALSE(item.props[0].over_bound);
    }

    // the first item is a page whatever its values weigh
    HeavyStore alone(kProp);
    alone.store.first = alone.sorted;
    auto alone_ops = alone.store.ops();
    const auto one = win::detail::page_cert_store(alone_ops, "", 256, 10, "", 0);
    REQUIRE(one.items.size() == 1);
    CHECK(one.items[0].id == id_of(alone.sorted[0]));
    CHECK(one.more);

    // the page after it goes on from its id, and the pages cover the store once
    std::set<std::string> ids;
    std::string floor;
    for (int guard = 0; guard < 10; ++guard) {
        HeavyStore again(kProp);
        again.store.first = again.sorted;
        auto o = again.store.ops();
        const auto next = win::detail::page_cert_store(o, floor, 256, 250u << 10, "", 0);
        for (const auto& item : next.items)
            CHECK(ids.insert(item.id).second);
        if (!next.more)
            break;
        REQUIRE_FALSE(next.items.empty());
        floor = next.items.back().id;
    }
    CHECK(ids.size() == 6);
}

TEST_CASE("a page copies nothing of the ids past the one that took it over the budget",
          "[bounded_os_call][agent][cert_store][page_budget]") {
    constexpr std::size_t kProp = 100u << 10;
    // the store gives its contexts in id order: id 0 and 1 are held (200 KiB), id 2 takes the copies to 300 KiB over 250 KiB and is
    // given up, and the ids after it are never copied: three property reads of ten contexts
    HeavyStore heavy(kProp, 10);
    heavy.store.first = heavy.sorted;
    auto ops = heavy.store.ops();
    const auto page = win::detail::page_cert_store(ops, "", 256, 250u << 10, "", 0);
    REQUIRE(page.items.size() == 2);
    CHECK(page.more);
    CHECK_FALSE(page.changed);
    CHECK(heavy.store.props_read == 3);

    // in descending order the largest id is met first: the page is the same two items, and no more than three copies are ever held
    HeavyStore reversed(kProp, 10);
    reversed.store.first.assign(reversed.sorted.rbegin(), reversed.sorted.rend());
    auto rops = reversed.store.ops();
    const auto last = win::detail::page_cert_store(rops, "", 256, 250u << 10, "", 0);
    REQUIRE(last.items.size() == 2);
    CHECK(last.items[0].id == id_of(reversed.sorted[0]));
    CHECK(last.items[1].id == id_of(reversed.sorted[1]));
    CHECK(last.more);
    CHECK_FALSE(last.changed);
}

TEST_CASE("a run of identical certificates is held with its values or left whole for the next page",
          "[bounded_os_call][agent][cert_store][page_budget]") {
    constexpr std::size_t kProp = 100u << 10;
    HeavyStore heavy(kProp, 2); // two distinct certificates, the smaller id first
    const Der& low = heavy.sorted[0];
    const Der& high = heavy.sorted[1];
    // three of the larger id and one of the smaller: the run of three is 300 KiB
    heavy.store.first = {high, low, high, high};
    {
        auto ops = heavy.store.ops();
        const auto page = win::detail::page_cert_store(ops, "", 256, 350u << 10, "", 0);
        REQUIRE(page.items.size() == 1); // the smaller id, then 300 KiB more is 400 KiB over 350 KiB: the run is left whole
        CHECK(page.items[0].id == id_of(low));
        CHECK(page.more);
        CHECK_FALSE(page.changed);
    }
    HeavyStore fits(kProp, 2);
    fits.store.first = {high, low, high, high};
    {
        auto ops = fits.store.ops();
        const auto page = win::detail::page_cert_store(ops, "", 256, 450u << 10, "", 0);
        REQUIRE(page.items.size() == 4);
        CHECK_FALSE(page.more);
        CHECK(page.items[1].dup_index == 0);
        CHECK(page.items[3].dup_index == 2);
    }
}

TEST_CASE("a run of several that no page holds is an empty page with more set, whatever its values",
          "[bounded_os_call][agent][cert_store][page_budget]") {
    constexpr std::size_t kProp = 100u << 10;
    HeavyStore heavy(kProp, 1);
    const Der& only = heavy.sorted[0];
    // three identical certificates: 300 KiB of values over a 250 KiB page, at the head of the store
    heavy.store.first = {only, only, only};
    auto ops = heavy.store.ops();
    const auto page = win::detail::page_cert_store(ops, "", 256, 250u << 10, "", 0);
    CHECK(page.items.empty());
    CHECK(page.more);
    // two of them fit: the same store with a bigger page holds the run
    HeavyStore two(kProp, 1);
    two.store.first = {only, only};
    auto ops2 = two.store.ops();
    CHECK(win::detail::page_cert_store(ops2, "", 256, 250u << 10, "", 0).items.size() == 2);
}

TEST_CASE("a first run of several that the page cannot hold is given up at the item that takes it over, the rest is never copied",
          "[bounded_os_call][agent][cert_store][page_budget]") {
    constexpr std::size_t kProp = 100u << 10;
    HeavyStore heavy(kProp, 1);
    // ten identical certificates at the head of the store, 100 KiB of values each, under a 250 KiB page: the third copy takes the
    // run to 300 KiB, a run of three that no page holds, so the seven after it are never copied (three property reads, not ten)
    heavy.store.first.assign(10, heavy.sorted[0]);
    auto ops = heavy.store.ops();
    const auto page = win::detail::page_cert_store(ops, "", 256, 250u << 10, "", 0);
    CHECK(page.items.empty());
    CHECK(page.more);
    CHECK_FALSE(page.changed);
    CHECK(heavy.store.props_read == 3);
}

TEST_CASE("read_cert_store_page_for_test and read_cert_store_names_for_test return the injected answer",
          "[bounded_os_call][agent][cert_store]") {
    const auto names = win::read_cert_store_names_for_test(5000ms, [] {
        win::CertStoreNames out;
        out.status = BoundedStatus::Completed;
        out.names = {"Root", "My"};
        out.truncated = true;
        return out;
    });
    REQUIRE(names.status == BoundedStatus::Completed);
    CHECK(names.names == std::vector<std::string>{"Root", "My"});
    CHECK(names.truncated);
    const auto page = win::read_cert_store_page_for_test(5000ms, [] {
        win::CertStorePage out;
        out.status = BoundedStatus::Completed;
        out.more = true;
        out.items.push_back({});
        return out;
    });
    REQUIRE(page.status == BoundedStatus::Completed);
    CHECK(page.more);
    CHECK(page.items.size() == 1);
}

TEST_CASE("a never-returning page read times out, then Abandoned without a worker, then recovers",
          "[bounded_os_call][agent][cert_store]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release}; // a failing REQUIRE must not leave a worker wedged
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<win::CertStorePage()> stalled = [opened = gate.get_future().share(), entered, calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return win::CertStorePage{};
    };

    const auto first = win::read_cert_store_page_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.items.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = win::read_cert_store_page_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1); // no second worker started

    // the names read has a slot of its own: a hung page read does not touch it
    const auto names = win::read_cert_store_names_for_test(5000ms, [] {
        win::CertStoreNames out;
        out.status = BoundedStatus::Completed;
        out.names = {"Root"};
        return out;
    });
    CHECK(names.status == BoundedStatus::Completed);
    CHECK(names.names.size() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return win::read_cert_store_page_for_test(5000ms, [] { return win::CertStorePage{}; }).status ==
               BoundedStatus::Completed;
    }));
}

TEST_CASE("a healthy overlapping page read waits inside its deadline instead of answering Busy",
          "[bounded_os_call][agent][cert_store]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto first = std::async(std::launch::async, [&, opened = gate.get_future().share(), entered] {
        return win::read_cert_store_page_for_test(5000ms, [opened, entered] {
            entered->set_value();
            opened.wait();
            win::CertStorePage out;
            out.status = BoundedStatus::Completed;
            out.more = true;
            return out;
        });
    });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    auto second = std::async(std::launch::async, [] {
        return win::read_cert_store_page_for_test(5000ms, [] {
            win::CertStorePage out;
            out.status = BoundedStatus::Completed;
            return out;
        });
    });
    release();
    const auto a = first.get();
    const auto b = second.get();
    CHECK(a.status == BoundedStatus::Completed);
    CHECK(b.status == BoundedStatus::Completed); // it waited behind the first, never Busy
    CHECK(a.more);
    CHECK_FALSE(b.more);
}

namespace {

/// An injected find over a map of store name -> thumbprint -> encoding: what the worker does, minus the SDK.
win::CertStoreFind find_in(const std::map<std::string, std::map<std::string, Der>>& stores, const std::string& store,
                           const std::array<std::uint8_t, 20>& sha1) {
    win::CertStoreFind out;
    out.status = BoundedStatus::Completed;
    const auto s = stores.find(store);
    if (s == stores.end()) {
        out.open_error = win::kStoreAbsentError; // the store does not exist
        return out;
    }
    const std::string key(sha1.begin(), sha1.end());
    const auto it = s->second.find(key);
    if (it == s->second.end()) {
        out.find_error = win::kCryptENotFound; // the open worked, the store does not hold the thumbprint
        return out;
    }
    out.found = true;
    if (it->second.size() > win::kMaxCertObjectBytes)
        out.over_object_bound = true;
    else
        out.id = id_of(it->second);
    return out;
}

} // namespace

TEST_CASE("the find driver returns its worker's answer unchanged: found, not in the store, no such store (fake worker)",
          "[bounded_os_call][agent][cert_store]") {
    const std::array<std::uint8_t, 20> thumb{1, 2, 3};
    const Der cert = der_of("certificate-bytes");
    const std::string key(thumb.begin(), thumb.end());
    const std::map<std::string, std::map<std::string, Der>> stores{{"MY", {{key, cert}}}, {"Root", {}}};
    const auto run = [&](const std::string& store) {
        return win::read_cert_store_item_by_sha1_for_test(5000ms, [stores, store, thumb] {
            return find_in(stores, store, thumb); // the worker owns everything it touches
        });
    };

    const auto found = run("MY");
    REQUIRE(found.status == BoundedStatus::Completed);
    CHECK(found.found);
    CHECK(found.id == id_of(cert));
    CHECK(found.id.size() == 64);

    const auto missing = run("Root"); // an existing store without the thumbprint
    CHECK(missing.status == BoundedStatus::Completed);
    CHECK_FALSE(missing.found);
    CHECK(missing.open_error == 0);
    CHECK(missing.find_error == win::kCryptENotFound);

    const auto absent = run("Remote Desktop"); // the control: the same thumbprint in an existing store IS found
    CHECK(absent.status == BoundedStatus::Completed);
    CHECK_FALSE(absent.found);
    CHECK(absent.open_error == win::kStoreAbsentError);
}

TEST_CASE("a store name is any legal local name and nothing that names a computer, a path or a control byte",
          "[bounded_os_call][agent][cert_store]") {
    using std::string_literals::operator""s;
    // refused: a computer prefix, a path (the backslash), a NUL, a control byte, DEL, nothing, only dots, 256 units,
    // a byte sequence that is not UTF-8 (a lone continuation, an overlong form, a surrogate, a value past U+10FFFF, a
    // cut sequence)
    for (const std::string& name :
         {"\\\\host\\My"s, "My\\.."s, "a\\b"s, "My\0x"s, "My\n"s, "My\x7F"s, ""s, "."s, ".."s, "..."s,
          std::string(256, 'a'), "caf\xC3"s, "\x80x"s, "\xC0\x80"s, "\xE0\x80\x80"s, "\xED\xA0\x80"s, "\xF4\x90\x80\x80"s,
          "\xF8\x88\x80\x80\x80"s, std::string(128, 'a') + "\xF0\x9F\x98\x80" + std::string(126, 'a')}) {
        INFO("name of " << name.size() << " bytes");
        CHECK_FALSE(win::valid_cert_store_name(name));
    }
    // accepted: the stores a configuration names, the legal spellings a store can carry (parentheses, an ampersand, a plus, a
    // hash, a slash, a colon, letters of any script, leading and trailing dots), and the 255-unit edge (a supplementary
    // character is two units)
    for (const std::string& name :
         {"My"s, "Root"s, "Remote Desktop"s, "WebHosting"s, "a-b_c.d"s, "Intranet (Prod)"s, "R&D"s, "Web+Mail"s, "Team #1"s,
          "a/b"s, "a:b"s, "caf\xC3\xA9"s, "\xE5\x95\x86\xE5\xBA\x97"s, std::string(255, 'a'),
          std::string(253, 'a') + "\xF0\x9F\x98\x80", "..a"s, "a.."s, ".a"s}) {
        INFO(name);
        CHECK(win::valid_cert_store_name(name));
    }
}

TEST_CASE("the shipped find refuses a store name before any worker starts, on every OS",
          "[bounded_os_call][agent][cert_store]") {
    // Off Windows a worker that ran would answer open_error 120 (no certificate stores here); a refused name
    // answers 123 instead, so 123 shows the check came first. A valid name is the control: it reaches the worker.
    const std::array<std::uint8_t, 20> thumb{1};
    for (const std::string& name : {std::string("\\\\host\\My"), std::string("My\\.."), std::string("a\nb"), std::string(),
                                    std::string(".."), std::string(256, 'a'), std::string("My\xC0\x80")}) {
        const auto r = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, name, thumb,
                                                         win::kCertStoreFindDeadline);
        INFO("name of " << name.size() << " bytes");
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.open_error == win::kStoreNameRefusedError);
        CHECK_FALSE(r.found);
    }
#ifndef _WIN32
    // the control: a legal name reaches the worker, the plain ASCII ones and the ones with a separator, a bracket or a letter of
    // another script
    for (const std::string& name : {std::string("My"), std::string("Intranet (Prod)"), std::string("R&D"), std::string("a/b"),
                                    std::string("a:b"), std::string("caf\xC3\xA9"), std::string(255, 'a')}) {
        const auto reached = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, name, thumb,
                                                               win::kCertStoreFindDeadline);
        INFO("name of " << name.size() << " bytes");
        REQUIRE(reached.status == BoundedStatus::Completed);
        CHECK(reached.open_error == 120);
    }
#endif
}

TEST_CASE("the find driver returns an over-bound find with no id (fake worker)", "[bounded_os_call][agent][cert_store]") {
    const std::array<std::uint8_t, 20> thumb{9};
    const std::string key(thumb.begin(), thumb.end());
    const std::map<std::string, std::map<std::string, Der>> stores{
        {"MY", {{key, Der(win::kMaxCertObjectBytes + 1, 0x30)}}}};
    const auto r =
        win::read_cert_store_item_by_sha1_for_test(5000ms, [stores, thumb] { return find_in(stores, "MY", thumb); });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.found);
    CHECK(r.over_object_bound);
    CHECK(r.id.empty());
}

TEST_CASE("a never-returning find times out, and a second find answers on its own slot without waiting on the page slot",
          "[bounded_os_call][agent][cert_store]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    const std::function<win::CertStorePage()> stalled_page = [opened = gate.get_future().share(), entered] {
        entered->set_value();
        opened.wait();
        return win::CertStorePage{};
    };
    const auto parked = win::read_cert_store_page_for_test(200ms, stalled_page);
    CHECK(parked.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    // the page slot is wedged; the find has a slot of its own and answers at once
    const auto f = win::read_cert_store_item_by_sha1_for_test(5000ms, [] {
        win::CertStoreFind out;
        out.status = BoundedStatus::Completed;
        out.found = true;
        return out;
    });
    CHECK(f.status == BoundedStatus::Completed);
    CHECK(f.found);

    // a stalled find itself times out, then answers Abandoned without a second worker
    std::promise<void> find_gate;
    bool find_open = false;
    const auto release_find = [&] {
        if (!find_open) {
            find_open = true;
            find_gate.set_value();
        }
    };
    yuzu::test::ScopeExit find_opener{release_find};
    auto calls = std::make_shared<std::atomic<int>>(0);
    auto find_entered = std::make_shared<std::promise<void>>();
    auto find_entered_f = find_entered->get_future();
    const std::function<win::CertStoreFind()> stalled_find = [opened = find_gate.get_future().share(), calls,
                                                              find_entered] {
        if (++*calls == 1) // a second worker would be a defect; it must not also throw from set_value
            find_entered->set_value();
        opened.wait();
        return win::CertStoreFind{};
    };
    CHECK(win::read_cert_store_item_by_sha1_for_test(200ms, stalled_find).status == BoundedStatus::TimedOut);
    REQUIRE(find_entered_f.wait_for(5s) == std::future_status::ready); // the worker has started: `calls` is settled
    CHECK(win::read_cert_store_item_by_sha1_for_test(5000ms, stalled_find).status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);
    release_find();
    release();
    // both wedged slots recover, so the next case starts on free slots
    CHECK(yuzu::test::spin_until([] {
        return win::read_cert_store_item_by_sha1_for_test(5000ms, [] {
                   win::CertStoreFind out;
                   out.status = BoundedStatus::Completed;
                   return out;
               }).status == BoundedStatus::Completed;
    }));
    CHECK(yuzu::test::spin_until([] {
        return win::read_cert_store_page_for_test(5000ms, [] {
                   win::CertStorePage out;
                   out.status = BoundedStatus::Completed;
                   return out;
               }).status == BoundedStatus::Completed;
    }));
}

TEST_CASE("the shipped reads answer with this OS's answer", "[bounded_os_call][agent][cert_store]") {
    const auto names = win::read_cert_store_names(win::CertStoreLocation::LocalMachine, win::kCertStoreNamesDeadline);
    REQUIRE(names.status == BoundedStatus::Completed);
    const auto page = win::read_cert_store_page(win::CertStoreLocation::LocalMachine, "Root", "", 8, 1u << 20, "", 0,
                                                win::kCertStorePageDeadline);
    REQUIRE(page.status == BoundedStatus::Completed);
#ifdef _WIN32
    CHECK(names.win_error == 0);
    CHECK_FALSE(names.names.empty());
    CHECK(page.win_error == 0);
    CHECK_FALSE(page.items.empty());
    for (const auto& it : page.items) {
        CHECK(id_of(it.der) == it.id);
        for (const auto& p : it.props)
            CHECK(win::cert_prop_readable(p.id)); // a refused id is never returned
    }

    // The find body (find_by_sha1_raw), the one place the SDK's open and find run under test: one certificate of
    // the Root page found by its SHA-1, then the three answers that are not a find.
    const auto with_der = std::ranges::find_if(page.items, [](const win::CertStoreItem& it) { return !it.der.empty(); });
    REQUIRE(with_der != page.items.end());
    std::array<std::uint8_t, 20> thumb{};
    unsigned int thumb_len = 0;
    REQUIRE(EVP_Digest(with_der->der.data(), with_der->der.size(), thumb.data(), &thumb_len, EVP_sha1(), nullptr) == 1);
    REQUIRE(thumb_len == thumb.size());
    const auto hit = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, "Root", thumb,
                                                       win::kCertStoreFindDeadline);
    REQUIRE(hit.status == BoundedStatus::Completed);
    CHECK(hit.found);
    CHECK(hit.open_error == 0);
    CHECK(hit.find_error == 0);
    CHECK(hit.id == with_der->id); // the same SHA-256 identity the page walk reports

    const auto none = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, "Root",
                                                        std::array<std::uint8_t, 20>{}, win::kCertStoreFindDeadline);
    REQUIRE(none.status == BoundedStatus::Completed);
    CHECK_FALSE(none.found); // an existing store without the thumbprint: not a failure
    CHECK(none.open_error == 0);
    CHECK(none.find_error == win::kCryptENotFound);

    const auto no_store = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, "Yuzu Absent Store", thumb,
                                                            win::kCertStoreFindDeadline);
    REQUIRE(no_store.status == BoundedStatus::Completed);
    CHECK_FALSE(no_store.found);
    CHECK(no_store.open_error == win::kStoreAbsentError);

    const auto refused = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, "\\\\host\\Root", thumb,
                                                           win::kCertStoreFindDeadline);
    REQUIRE(refused.status == BoundedStatus::Completed);
    CHECK_FALSE(refused.found);
    CHECK(refused.open_error == win::kStoreNameRefusedError);
#else
    CHECK(names.win_error == 120);
    CHECK(names.names.empty());
    CHECK(page.win_error == 120);
    CHECK(page.items.empty());
    const auto find =
        win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, "MY", std::array<std::uint8_t, 20>{},
                                          win::kCertStoreFindDeadline);
    REQUIRE(find.status == BoundedStatus::Completed);
    CHECK(find.open_error == 120);
    CHECK_FALSE(find.found);
#endif
}

#ifdef _WIN32
namespace {

/// The same rule as skip_or_fail in test_registry_win_internals.cpp: CI's Windows job sets YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS,
/// so a store that cannot be created there is a failure, never a silent skip.
void skip_or_fail(const std::string& why) {
    const char* req = yuzu::test::get_env("YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS");
    if (req != nullptr && req[0] != '\0' && std::string_view{req} != "0")
        FAIL(why + " (YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS is set)");
    SKIP(why);
}

/// A LocalMachine store of a salted name, removed when the guard goes out of scope; built before the store is created, so a
/// store that was only half made is removed too. CertUnregisterSystemStore of a name that does not exist is a no-op.
struct ScratchStore {
    std::wstring name;
    explicit ScratchStore(std::wstring n) : name(std::move(n)) {}
    ScratchStore(const ScratchStore&) = delete;
    ScratchStore& operator=(const ScratchStore&) = delete;
    ~ScratchStore() { CertUnregisterSystemStore(name.c_str(), CERT_SYSTEM_STORE_LOCAL_MACHINE); }
};

} // namespace

TEST_CASE("a store name the validator admits names a real LocalMachine store, and a refused name never reaches the store API (Windows)",
          "[bounded_os_call][agent][cert_store][windows]") {
    // one certificate of the Root store, copied into a salted store of each spelling the validator admits beyond the plain ones
    const auto page = win::read_cert_store_page(win::CertStoreLocation::LocalMachine, "Root", "", 8, 1u << 20, "", 0, win::kCertStorePageDeadline);
    REQUIRE(page.status == BoundedStatus::Completed);
    const auto with_der = std::ranges::find_if(page.items, [](const win::CertStoreItem& it) { return !it.der.empty(); });
    REQUIRE(with_der != page.items.end());
    std::array<std::uint8_t, 20> thumb{};
    unsigned int thumb_len = 0;
    REQUIRE(EVP_Digest(with_der->der.data(), with_der->der.size(), thumb.data(), &thumb_len, EVP_sha1(), nullptr) == 1);

    using std::string_literals::operator""s;
    const std::string salt = "YuzuTest-" + std::to_string(GetCurrentProcessId()) + "-";
    int index = 0;
    for (const std::string& spelling : {"a/b"s, "a:b"s, "Intranet (Prod)"s, "R&D"s, "Web+Mail"s, "Team #1"s, "caf\xC3\xA9"s}) {
        const std::string name = salt + std::to_string(index++) + "-" + spelling;
        INFO("store name " << name);
        REQUIRE(win::valid_cert_store_name(name));
        const ScratchStore guard(yuzu::win::to_wide(name));
        HCERTSTORE created = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, guard.name.c_str());
        if (created == nullptr) {
            const DWORD error = GetLastError();
            if (error == ERROR_ACCESS_DENIED)
                skip_or_fail("cannot create a LocalMachine certificate store (not elevated)");
            // a spelling the store API refuses at creation must be refused by valid_cert_store_name too
            FAIL("the store API refuses to create this name (error " << error << "): valid_cert_store_name admits it");
        }
        const BOOL added = CertAddEncodedCertificateToStore(created, X509_ASN_ENCODING, with_der->der.data(),
                                                             static_cast<DWORD>(with_der->der.size()), CERT_STORE_ADD_ALWAYS, nullptr);
        const DWORD add_error = GetLastError();
        CertCloseStore(created, 0);
        INFO("add error " << add_error);
        REQUIRE(added);
        const auto found = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, name, thumb, win::kCertStoreFindDeadline);
        REQUIRE(found.status == BoundedStatus::Completed);
        CHECK(found.open_error == 0);
        CHECK(found.find_error == 0);
        CHECK(found.found);
        CHECK(found.id == with_der->id);
    }
    // a refused name is answered before the store API: kStoreNameRefusedError, never "no such store" or a find
    for (const std::string& name : {"\\\\host\\My"s, "My\\.."s, "a\\b"s, "a\nb"s, ".."s, ""s}) {
        INFO("refused name of " << name.size() << " bytes");
        const auto refused = win::read_cert_store_item_by_sha1(win::CertStoreLocation::LocalMachine, name, thumb, win::kCertStoreFindDeadline);
        REQUIRE(refused.status == BoundedStatus::Completed);
        CHECK(refused.open_error == win::kStoreNameRefusedError);
        CHECK_FALSE(refused.found);
    }
}
#endif
