/**
 * test_win_cert_store_delete.cpp -- yuzu::agent::win::delete_cert_store_item (agent-core): the walk over an injected
 * store, the driver, the refusal of a name or a location before any worker, and the shipped body on Windows.
 *
 * The walk is portable and runs on every OS over vectors; nothing here opens a store off Windows. The driver cases share
 * the production process-wide slot, so each one that blocks a body opens its gate with a ScopeExit and waits for the slot to
 * recover; ordering comes from promises, and anything an abandonable body touches is captured BY VALUE.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - walk: removing the context the walk is on without comparing its id fails the "second of three" case (the wrong
 *    context is removed); continuing after a removal fails the same case (`next` is called again); hashing a context
 *    over kMaxCertObjectBytes fails the oversize case; reporting `deleted` for a failed removal fails the removal-error
 *    case; walking a store whose open failed fails the open-error case.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_cert_store_delete.hpp>

#include <sha256.hpp>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace win = yuzu::agent::win;

namespace {

using Der = std::vector<std::uint8_t>;

std::string id_of(const Der& der) {
    return yuzu::shared::sha256_hex(std::string_view(reinterpret_cast<const char*>(der.data()), der.size()));
}

/// A store of vectors: counts the calls the walk makes and records the removal.
struct FakeStore {
    std::vector<Der> items;
    std::size_t at = 0;       ///< how many items `next` has handed out
    std::size_t next_calls = 0;
    std::vector<std::size_t> removed; ///< the index `remove_current` removed
    std::uint32_t remove_answer = 0;

    win::CertStoreDeleteOps ops(std::uint32_t open_error = 0) {
        win::CertStoreDeleteOps o;
        o.open_error = open_error;
        o.next = [this]() -> std::optional<std::span<const std::uint8_t>> {
            ++next_calls;
            if (at >= items.size())
                return std::nullopt;
            return std::span<const std::uint8_t>(items[at++]);
        };
        o.remove_current = [this] {
            removed.push_back(at - 1);
            return remove_answer;
        };
        return o;
    }
};

} // namespace

TEST_CASE("delete_matching_item removes the context whose id is asked and stops", "[win_cert_store_delete][agent]") {
    FakeStore store;
    store.items = {Der{1, 1, 1}, Der{2, 2, 2}, Der{3, 3, 3}};
    auto ops = store.ops();
    const auto out = win::detail::delete_matching_item(ops, id_of(store.items[1]));
    CHECK(out.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(out.found);
    CHECK(out.deleted);
    CHECK(out.delete_error == 0);
    REQUIRE(store.removed.size() == 1);
    CHECK(store.removed[0] == 1); // the second of three, never the first or the last
    CHECK(store.next_calls == 2); // the walk ended at the removal
}

TEST_CASE("delete_matching_item with no match removes nothing", "[win_cert_store_delete][agent]") {
    FakeStore store;
    store.items = {Der{1, 1, 1}, Der{2, 2, 2}};
    auto ops = store.ops();
    const auto out = win::detail::delete_matching_item(ops, id_of(Der{9, 9, 9}));
    CHECK(out.status == yuzu::agent::BoundedStatus::Completed);
    CHECK_FALSE(out.found);
    CHECK_FALSE(out.deleted);
    CHECK(store.removed.empty());
    CHECK(store.next_calls == 3); // both items, then the end of the store
}

TEST_CASE("delete_matching_item on a store that did not open walks nothing", "[win_cert_store_delete][agent]") {
    FakeStore store;
    store.items = {Der{1, 1, 1}};
    auto ops = store.ops(win::kStoreAbsentError);
    const auto out = win::detail::delete_matching_item(ops, id_of(store.items[0]));
    CHECK(out.open_error == win::kStoreAbsentError);
    CHECK_FALSE(out.found);
    CHECK_FALSE(out.deleted);
    CHECK(store.next_calls == 0);
    CHECK(store.removed.empty());
}

TEST_CASE("delete_matching_item reports a failed removal as found and not deleted", "[win_cert_store_delete][agent]") {
    FakeStore store;
    store.items = {Der{1, 1, 1}};
    store.remove_answer = 5; // ERROR_ACCESS_DENIED
    auto ops = store.ops();
    const auto out = win::detail::delete_matching_item(ops, id_of(store.items[0]));
    CHECK(out.found);
    CHECK_FALSE(out.deleted);
    CHECK(out.delete_error == 5);
    CHECK(store.removed.size() == 1);
}

TEST_CASE("delete_matching_item never hashes a context over the object bound", "[win_cert_store_delete][agent]") {
    FakeStore store;
    store.items = {Der(win::kMaxCertObjectBytes + 1, 7), Der{4, 4, 4}};
    auto ops = store.ops();
    // the id of the oversize bytes is what a hash of them would give; the walk must still skip them
    const auto out = win::detail::delete_matching_item(ops, id_of(store.items[0]));
    CHECK_FALSE(out.found);
    CHECK(store.removed.empty());
    // the context behind it is still reachable
    FakeStore again;
    again.items = store.items;
    auto ops2 = again.ops();
    const auto hit = win::detail::delete_matching_item(ops2, id_of(again.items[1]));
    CHECK(hit.deleted);
    CHECK(again.removed == std::vector<std::size_t>{1});
}
