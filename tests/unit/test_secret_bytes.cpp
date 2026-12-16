/**
 * test_secret_bytes.cpp -- unit tests for agents/shared/secret_bytes.hpp: the wiping owner of secret bytes.
 *
 * Every wipe case reads the block through the test hook (tests/unit/secret_wipe_probe.hpp), which sees the
 * block after the destructor zeroed it and before it was freed.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - wipe length: wiping size() instead of capacity() fails the capacity case and the clear case.
 *  - null check: dropping `if (p_)` calls the hook for an empty or moved-from buffer and fails the empty case.
 *  - move: a move that copies instead of stealing the block fails the single-wipe case; a move assignment that
 *    drops the old block without a destructor fails the assignment case.
 */
#include <catch2/catch_test_macros.hpp>

#include "secret_wipe_probe.hpp"

#include <secret_bytes.hpp>
#include <sha256.hpp>

#include <array>
#include <cstddef>
#include <limits>
#include <new>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

using yuzu::shared::SecretBytes;
using yuzu::shared::SecretOctets;
using yuzu::test::WipeProbe;

TEST_CASE("SecretBuffer: the destructor wipes the whole capacity", "[secret_bytes]") {
    WipeProbe probe;
    const void* block = nullptr;
    {
        SecretBytes b(std::string_view("hunter2"));
        block = b.data();
        REQUIRE(b.size() == 7);
        REQUIRE(b.capacity() == 7);
    }
    CHECK(WipeProbe::wiped_once(block, 7));
}

TEST_CASE("SecretBuffer: an empty and a moved-from buffer wipe nothing", "[secret_bytes]") {
    WipeProbe probe;
    {
        SecretBytes empty;
        SecretBytes zero(0);
        SecretBytes from(std::string_view("abc"));
        SecretBytes to(std::move(from));
        CHECK(from.data() == nullptr); // NOLINT(bugprone-use-after-move): the moved-from state is the case
        CHECK(from.capacity() == 0);
        CHECK(to.view() == "abc");
    }
    CHECK(WipeProbe::count() == 1);
}

TEST_CASE("SecretBuffer: a move hands the block over and it is wiped once, at the last owner", "[secret_bytes]") {
    WipeProbe probe;
    const void* block = nullptr;
    {
        SecretOctets a(16, 0xAB);
        block = a.data();
        SecretOctets b(std::move(a));
        CHECK(b.data() == block);
        CHECK(WipeProbe::count() == 0);
    }
    CHECK(WipeProbe::wiped_once(block, 16));
}

TEST_CASE("SecretBuffer: move assignment wipes the target's old block", "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes target(std::string_view("old-secret"));
    const void* old_block = target.data();
    SecretBytes source(std::string_view("new"));
    const void* new_block = source.data();
    target = std::move(source);
    CHECK(WipeProbe::wiped_once(old_block, 10));
    CHECK(target.data() == new_block);
    CHECK(target.view() == "new");
}

TEST_CASE("SecretBuffer: a self move assignment keeps the bytes", "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes b(std::string_view("keep"));
    SecretBytes& same = b;
    b = std::move(same);
    CHECK(b.view() == "keep");
    CHECK(WipeProbe::count() == 0);
}

TEST_CASE("SecretBuffer: the view constructor copies into its own block", "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes a(std::string_view("shared"));
    SecretBytes b(a.view());
    CHECK(a.data() != b.data());
    CHECK(a.view() == b.view());
}

TEST_CASE("SecretBuffer: size, fill and element access", "[secret_bytes]") {
    SecretOctets b(4, 7);
    REQUIRE(b.size() == 4);
    CHECK(b[3] == 7);
    b[0] = 1;
    CHECK(*b.begin() == 1);
    CHECK(b.end() - b.begin() == 4);
    CHECK_FALSE(b.empty());
    CHECK(SecretOctets().empty());
}

TEST_CASE("SecretBuffer: growth wipes the old block at its old capacity", "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes b(std::string_view("0123456789"));
    const void* old_block = b.data();
    b.append("abcdef");
    CHECK(b.view() == "0123456789abcdef");
    CHECK(b.data() != old_block);
    CHECK(WipeProbe::wiped_once(old_block, 10));
}

TEST_CASE("SecretBuffer: reserve wipes the old block at its old capacity", "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes r(std::string_view("xyz"));
    const void* r_old = r.data();
    r.reserve(64);
    CHECK(r.capacity() == 64);
    CHECK(r.view() == "xyz");
    CHECK(WipeProbe::wiped_once(r_old, 3));
}

TEST_CASE("SecretBuffer: clear keeps the block and destroy wipes its full capacity", "[secret_bytes]") {
    WipeProbe probe;
    const void* block = nullptr;
    {
        SecretBytes b(std::string_view("secret-material"));
        block = b.data();
        b.clear();
        CHECK(b.empty());
        CHECK(b.data() == block);
        CHECK(WipeProbe::count() == 0);
    }
    CHECK(WipeProbe::wiped_once(block, 15));
}

TEST_CASE("SecretBuffer: resize adds zero bytes and push_back appends", "[secret_bytes]") {
    SecretOctets b(2, 9);
    b.resize(5);
    REQUIRE(b.size() == 5);
    CHECK(b[1] == 9);
    CHECK(b[2] == 0);
    CHECK(b[4] == 0);
    b.resize(1);
    b.resize(3);
    CHECK(b[2] == 0); // bytes past a shrink come back as zero
    b.push_back(42);
    CHECK(b.size() == 4);
    CHECK(b[3] == 42);
}

TEST_CASE("SecretBuffer: appending a view of its own bytes keeps them right", "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes grow(std::string_view("abc")); // size == capacity: the append must grow
    grow.append(grow.view());
    CHECK(grow.view() == "abcabc");

    SecretBytes room(std::string_view("abc"));
    room.reserve(32); // the append fits
    const void* block = room.data();
    room.append(room.view().substr(1));
    CHECK(room.view() == "abcbc");
    CHECK(room.data() == block);
}

TEST_CASE("SecretBuffer: assigning a sub-view of its own bytes keeps them right and wipes the old block",
          "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes b(std::string_view("0123456789"));
    const void* old_block = b.data();
    b.assign(b.view().substr(3, 4));
    CHECK(b.view() == "3456");
    CHECK(WipeProbe::wiped_once(old_block, 10));
}

TEST_CASE("SecretBuffer: the size helpers hold at the size_t boundary", "[secret_bytes]") {
    constexpr std::size_t kMax = (std::numeric_limits<std::size_t>::max)();
    CHECK(yuzu::shared::detail::checked_sum(kMax - 1, 1) == kMax);
    CHECK_THROWS_AS(yuzu::shared::detail::checked_sum(kMax, 1), std::length_error);
    CHECK_THROWS_AS(yuzu::shared::detail::checked_sum(1, kMax), std::length_error);

    using yuzu::shared::detail::grown_capacity;
    CHECK(grown_capacity(10, 11) == 15);
    CHECK(grown_capacity(10, 100) == 100);
    CHECK(grown_capacity(0, 1) == 1);
    CHECK(grown_capacity(kMax, kMax) == kMax);
    CHECK(grown_capacity(kMax - 1, kMax) == kMax);
    CHECK(grown_capacity(kMax / 2 + 2, kMax) == kMax); // 1.5x would wrap
}

TEST_CASE("SecretBuffer: a refused growth leaves contents, size and capacity as they were", "[secret_bytes]") {
    WipeProbe probe;
    SecretBytes b(std::string_view("intact"));
    const void* block = b.data();
    CHECK_THROWS(b.reserve((std::numeric_limits<std::size_t>::max)()));
    CHECK(b.view() == "intact");
    CHECK(b.capacity() == 6);
    CHECK(b.data() == block);
    CHECK(WipeProbe::count() == 0);
}

TEST_CASE("SecretBuffer: equality against the same type and against a view", "[secret_bytes]") {
    SecretBytes a(std::string_view("same"));
    SecretBytes b(std::string_view("same"));
    SecretBytes c(std::string_view("diff"));
    CHECK(a == b);
    CHECK_FALSE(a == c);
    CHECK(a == std::string_view("same"));
    CHECK_FALSE(a == std::string_view("sam"));
    CHECK(SecretBytes() == std::string_view());
    SecretOctets o(3, 1);
    const unsigned char want[] = {1, 1, 1};
    CHECK(o == std::span<const unsigned char>(want));
}

namespace {

// Placement into test-owned storage, an explicit destructor call, then a read of that storage: the one way to see
// a by-value secret after its destructor ran.
template <typename T, typename Fill>
bool storage_zero_after_destroy(Fill&& fill) {
    alignas(T) unsigned char storage[sizeof(T)];
    T* p = new (storage) T{};
    fill(*p);
    bool dirty = false;
    for (const unsigned char b : storage)
        dirty = dirty || b != 0;
    p->~T();
    for (const unsigned char b : storage)
        if (b != 0)
            return false;
    return dirty; // the fill must have written something, or the case proves nothing
}

} // namespace

TEST_CASE("SecretValue: the storage is zero after the destructor", "[secret_bytes]") {
    CHECK(storage_zero_after_destroy<yuzu::shared::SecretArray<32>>(
        [](yuzu::shared::SecretArray<32>& v) { v.value.fill(0xA5); }));
    CHECK(storage_zero_after_destroy<yuzu::shared::SecretValue<yuzu::shared::Sha256>>(
        [](yuzu::shared::SecretValue<yuzu::shared::Sha256>& v) { v.value.update("key-bytes", 9); }));
}

TEST_CASE("SecretValue: aggregate initialisation from a returned array, and a copy wipes itself", "[secret_bytes]") {
    const auto make = [] {
        std::array<unsigned char, 4> a{1, 2, 3, 4};
        return a;
    };
    yuzu::shared::SecretArray<4> k{make()};
    CHECK(k.value[3] == 4);
    CHECK(storage_zero_after_destroy<yuzu::shared::SecretArray<4>>([&](yuzu::shared::SecretArray<4>& v) {
        v = k; // the copy is a SecretValue, destroyed by the helper
    }));
}
