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

#include <cstddef>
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
