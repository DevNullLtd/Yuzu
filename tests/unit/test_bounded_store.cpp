/**
 * test_bounded_store.cpp -- yuzu::agent::BoundedStore (ADR-3008) on real SQLite files in a
 * scratch directory, every SQLite call on the store's own worker thread in agent-core.
 *
 * Healthy calls get 30 s. A call that is meant to miss its deadline gets a short one and is held
 * on a gate the test owns, so it cannot complete early. No test depends on a slow or hung disk.
 *
 * TEST-EFFICIENCY JUSTIFICATION (disk, clock, thread creation): SQLite files, their locks and the
 * worker thread are the thing under test. Each case uses one small database.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_store.hpp>

#include "bounded_store_seam.hpp" // agents/core/src
#include "test_helpers.hpp"

#include <sqlite3.h>

#include <chrono>
#include <filesystem>
#include <string>
#include <utility>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::BoundedStore;
using yuzu::agent::StoreOpened;
using yuzu::agent::StoreOpenOptions;
using Seam = yuzu::agent::detail::BoundedStoreSeam;

namespace {

/// A scratch directory spelled without links (macOS /var is one, and no_follow refuses links).
struct Scratch {
    yuzu::test::TempDir dir{"yuzu_test_bounded_store_"};
    std::filesystem::path root;
    Scratch() {
        std::filesystem::create_directories(dir.path);
        root = std::filesystem::canonical(dir.path);
    }
    [[nodiscard]] std::string path(const char* name) const {
        const auto u8 = (root / name).u8string();
        return {u8.begin(), u8.end()};
    }
};

constexpr StoreOpenOptions kCreate{.create = true};

BoundedStore opened(const std::string& path, StoreOpenOptions options = kCreate) {
    StoreOpened out = BoundedStore::open(path, options, 30s);
    INFO(out.error);
    REQUIRE(out.status == BoundedStatus::Completed);
    REQUIRE(out.sqlite_rc == SQLITE_OK);
    REQUIRE(out.store);
    return std::move(*out.store);
}

} // namespace

TEST_CASE("bounded store: open creates the file and close answers", "[bounded_store][agent]") {
    const Scratch scratch;
    BoundedStore store = opened(scratch.path("a.db"));
    CHECK(std::filesystem::exists(scratch.root / "a.db"));
    const auto closed = store.close(30s);
    CHECK(closed.status == BoundedStatus::Completed);
    CHECK(closed.sqlite_rc == SQLITE_OK);
    CHECK(Seam::live_workers_for_test() == 0);
    CHECK(store.close(30s).status == BoundedStatus::Rejected);
}

TEST_CASE("bounded store: a path that cannot be opened answers its rc and leaves no worker",
          "[bounded_store][agent]") {
    const Scratch scratch;
    for (const auto& [path, create] :
         {std::pair{scratch.path("missing/a.db"), true}, std::pair{scratch.path("a.db"), false},
          std::pair{std::string{}, true}, std::pair{scratch.path("a.db") + '\0', true}}) {
        const StoreOpened out = BoundedStore::open(path, {.create = create}, 30s);
        CHECK(out.status == BoundedStatus::Completed);
        CHECK(out.sqlite_rc == SQLITE_CANTOPEN);
        CHECK(!out.error.empty());
        CHECK(!out.store);
        CHECK(Seam::live_workers_for_test() == 0);
    }
    CHECK(!std::filesystem::exists(scratch.root / "a.db"));
}

#ifndef _WIN32 // SQLite's Windows file layer has no link refusal (bounded_store.hpp)
TEST_CASE("bounded store: no_follow refuses a linked path", "[bounded_store][agent]") {
    const Scratch scratch;
    std::filesystem::create_directory(scratch.root / "real");
    std::filesystem::create_directory_symlink(scratch.root / "real", scratch.root / "link");
    const std::string through = scratch.path("link/a.db");
    const StoreOpened refused = BoundedStore::open(through, kCreate, 30s);
    CHECK(refused.sqlite_rc == SQLITE_CANTOPEN);
    CHECK(!refused.store);
    BoundedStore followed = opened(through, {.create = true, .no_follow = false});
    CHECK(std::filesystem::exists(scratch.root / "real" / "a.db"));
}
#endif

TEST_CASE("bounded store: destruction without close leaves no worker", "[bounded_store][agent]") {
    const Scratch scratch;
    std::function<bool(std::chrono::milliseconds)> exited;
    {
        BoundedStore first = opened(scratch.path("a.db"));
        BoundedStore moved = std::move(first);
        CHECK(first.close(30s).status == BoundedStatus::Rejected); // moved from
        exited = Seam::exit_waiter_for_test(moved);
    }
    CHECK(exited(30s));
    CHECK(Seam::live_workers_for_test() == 0);
}

TEST_CASE("bounded store: after request_stop, calls are Rejected", "[bounded_store][agent]") {
    const Scratch scratch;
    BoundedStore store = opened(scratch.path("a.db"));
    const auto exited = Seam::exit_waiter_for_test(store);
    store.request_stop();
    CHECK(store.close(30s).status == BoundedStatus::Rejected);
    CHECK(exited(30s));
}
