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
#include <yuzu/agent/win_cert_store_read.hpp>

#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <sha256.hpp>

#ifdef _WIN32
#include "win_str.hpp" // yuzu::win::to_wide (agents/shared): the salted-store case names its store in UTF-16

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

using namespace std::chrono_literals;
namespace win = yuzu::agent::win;
using yuzu::agent::BoundedStatus;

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

TEST_CASE("a delete past its deadline answers TimedOut, the next answers Abandoned, and the slot recovers",
          "[win_cert_store_delete][bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release}; // a failing REQUIRE must not leave a worker wedged
    auto calls = std::make_shared<std::atomic<int>>(0);
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    const std::function<win::CertStoreDelete()> stalled = [opened = gate.get_future().share(), calls, entered] {
        if (++*calls == 1) // a second worker would be a defect; it must not also throw from set_value
            entered->set_value();
        opened.wait();
        return win::CertStoreDelete{};
    };
    CHECK(win::delete_cert_store_item_for_test(200ms, stalled).status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready); // the worker has started: `calls` is settled
    CHECK(win::delete_cert_store_item_for_test(5000ms, stalled).status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);
    release();
    CHECK(yuzu::test::spin_until([] {
        return win::delete_cert_store_item_for_test(5000ms, [] {
                   win::CertStoreDelete out;
                   out.status = BoundedStatus::Completed;
                   out.deleted = true;
                   return out;
               }).status == BoundedStatus::Completed;
    }));
}

TEST_CASE("a store name the validator refuses, and any location but LocalMachine, are answered before a worker starts",
          "[win_cert_store_delete][bounded_os_call][agent]") {
    const std::string id(64, 'a');
    for (const std::string name : {std::string("\\\\host\\My"), std::string("a\\b"), std::string(".."), std::string()}) {
        INFO("refused name of " << name.size() << " bytes");
        const auto refused = win::delete_cert_store_item(win::CertStoreLocation::LocalMachine, name, id, 5000ms);
        REQUIRE(refused.status == BoundedStatus::Completed);
        CHECK(refused.open_error == win::kStoreNameRefusedError);
        CHECK_FALSE(refused.found);
        CHECK_FALSE(refused.deleted);
    }
    const auto other = win::delete_cert_store_item(win::CertStoreLocation::CurrentUser, "My", id, 5000ms);
    REQUIRE(other.status == BoundedStatus::Completed);
    CHECK(other.open_error == win::kStoreNameRefusedError);
    CHECK_FALSE(other.deleted);
}

#ifndef _WIN32
TEST_CASE("off Windows the shipped delete answers with this OS's answer", "[win_cert_store_delete][bounded_os_call][agent]") {
    const auto out = win::delete_cert_store_item(win::CertStoreLocation::LocalMachine, "MY", std::string(64, 'b'),
                                                 win::kCertStoreDeleteDeadline);
    REQUIRE(out.status == BoundedStatus::Completed);
    CHECK(out.open_error == 120);
    CHECK_FALSE(out.found);
    CHECK_FALSE(out.deleted);
}
#else
namespace {

/// The same rule as skip_or_fail in test_win_cert_store_read.cpp: CI's Windows job sets YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS,
/// so a store that cannot be created there is a failure, never a silent skip.
void skip_or_fail(const std::string& why) {
    const char* req = yuzu::test::get_env("YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS");
    if (req != nullptr && req[0] != '\0' && std::string_view{req} != "0")
        FAIL(why + " (YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS is set)");
    SKIP(why);
}

/// A LocalMachine store of a salted name, removed when the guard goes out of scope; built before the store is created, so a
/// store that was only half made is removed too.
struct ScratchStore {
    std::wstring name;
    explicit ScratchStore(std::wstring n) : name(std::move(n)) {}
    ScratchStore(const ScratchStore&) = delete;
    ScratchStore& operator=(const ScratchStore&) = delete;
    ~ScratchStore() { CertUnregisterSystemStore(name.c_str(), CERT_SYSTEM_STORE_LOCAL_MACHINE); }
};

} // namespace

TEST_CASE("the shipped delete removes one certificate of a real LocalMachine store and nothing else (Windows)",
          "[win_cert_store_delete][bounded_os_call][agent][windows]") {
    // two different certificates of the Root store, copied into a salted store
    const auto root = win::read_cert_store_page(win::CertStoreLocation::LocalMachine, "Root", "", 8, 1u << 20, "", 0,
                                                win::kCertStorePageDeadline);
    REQUIRE(root.status == BoundedStatus::Completed);
    std::vector<const win::CertStoreItem*> two;
    for (const auto& it : root.items)
        if (!it.der.empty() && two.size() < 2 && (two.empty() || two[0]->id != it.id))
            two.push_back(&it);
    REQUIRE(two.size() == 2);

    const std::string name = "YuzuTest-" + std::to_string(GetCurrentProcessId()) + "-delete";
    const ScratchStore guard(yuzu::win::to_wide(name));
    HCERTSTORE created = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, guard.name.c_str());
    if (created == nullptr) {
        if (GetLastError() == ERROR_ACCESS_DENIED)
            skip_or_fail("cannot create a LocalMachine certificate store (not elevated)");
        FAIL("the store API refuses to create the salted store (error " << GetLastError() << ")");
    }
    for (const auto* it : two)
        REQUIRE(CertAddEncodedCertificateToStore(created, X509_ASN_ENCODING, it->der.data(),
                                                 static_cast<DWORD>(it->der.size()), CERT_STORE_ADD_ALWAYS, nullptr));
    CertCloseStore(created, 0);

    const auto out = win::delete_cert_store_item(win::CertStoreLocation::LocalMachine, name, two[0]->id,
                                                 win::kCertStoreDeleteDeadline);
    REQUIRE(out.status == BoundedStatus::Completed);
    CHECK(out.open_error == 0);
    CHECK(out.found);
    CHECK(out.deleted);
    // the store holds exactly the other certificate
    const auto left = win::read_cert_store_page(win::CertStoreLocation::LocalMachine, name, "", 8, 1u << 20, "", 0,
                                                win::kCertStorePageDeadline);
    REQUIRE(left.status == BoundedStatus::Completed);
    REQUIRE(left.items.size() == 1);
    CHECK(left.items[0].id == two[1]->id);
    // the same id again is not in the store, and a store that is not there is its own answer
    const auto again = win::delete_cert_store_item(win::CertStoreLocation::LocalMachine, name, two[0]->id,
                                                   win::kCertStoreDeleteDeadline);
    CHECK_FALSE(again.found);
    CHECK_FALSE(again.deleted);
    CHECK(again.open_error == 0);
    const auto absent = win::delete_cert_store_item(win::CertStoreLocation::LocalMachine, name + "-absent", two[0]->id,
                                                    win::kCertStoreDeleteDeadline);
    CHECK(absent.open_error == win::kStoreAbsentError);
}
#endif
