/**
 * test_pkgdb_changes_read.cpp -- yuzu::agent::read_package_changes_bounded
 * (agents/core/include/yuzu/agent/pkgdb_changes_read.hpp) over its _for_test seam: an injected reader,
 * so no database, filesystem or process is touched. The reader itself is test_pkgdb_changes.cpp.
 *
 * Load-bearing cases: a completed read is passed through whole; a reader that outlives the deadline
 * answers TimedOut with a failure token and the next call Abandoned with another, and the slot
 * recovers; a throwing reader is a Completed failure; every answer without a completed read carries a
 * failure and no packages, so none is an empty success.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and on thread creation): a deadline on a
 * detached worker is the property under test. The cases wait out one short deadline. Ordering comes
 * from futures and yuzu::test::spin_until; anything an abandonable reader touches is captured BY VALUE.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/pkgdb_changes_read.hpp>

#include "test_helpers.hpp"

#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::PackageChangesRead;
using yuzu::agent::read_package_changes_bounded_for_test;
using Expired = std::function<bool()>;

namespace {

/// True once the seam's slot admits and completes a call again.
bool slot_recovers() {
    return yuzu::test::spin_until([] {
        return read_package_changes_bounded_for_test(
                   5000ms, [](const Expired&) { return PackageChangesRead{}; })
                   .status == BoundedStatus::Completed;
    });
}

} // namespace

TEST_CASE("package changes read: the seam returns the injected answer whole", "[pkgdb_changes_read][agent]") {
    REQUIRE(slot_recovers());
    const auto r = read_package_changes_bounded_for_test(5000ms, [](const Expired&) {
        PackageChangesRead out;
        out.database_found = true;
        out.packages = {{"libacl1", "2.3.1-3", "arm64", 1'700'000'000, "dpkg"},
                        {"tzdata", "2026f-0", "all", std::nullopt, "dpkg"}};
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.failure.empty());
    CHECK(r.database_found);
    REQUIRE(r.packages.size() == 2);
    CHECK(r.packages[0].name == "libacl1");
    CHECK(r.packages[0].source == "dpkg");
    CHECK(r.packages[0].changed_at == 1'700'000'000);
    CHECK_FALSE(r.packages[1].changed_at.has_value());
}

TEST_CASE("package changes read: a reader that throws is pkgdb:unreadable", "[pkgdb_changes_read][agent]") {
    REQUIRE(slot_recovers());
    const auto r = read_package_changes_bounded_for_test(
        5000ms, [](const Expired&) -> PackageChangesRead { throw std::runtime_error("boom"); });
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.failure == "pkgdb:unreadable");
    CHECK(r.packages.empty());
}

TEST_CASE("package changes read: a reader that outlives the deadline is pkgdb:timeout, then pkgdb:busy",
          "[pkgdb_changes_read][agent]") {
    REQUIRE(slot_recovers()); // the first call must time out, not meet a slot still held
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    const yuzu::test::ScopeExit release{[gate] { gate->set_value(); }};

    const auto first = read_package_changes_bounded_for_test(100ms, [opened](const Expired&) {
        opened.wait();
        PackageChangesRead out;
        out.packages = {{"late", "1", "all", std::nullopt}};
        return out;
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.failure == "pkgdb:timeout");
    CHECK(first.packages.empty());

#ifdef _WIN32
    // The production read runs on its own slot, so the blocked seam reader does not make it Abandoned.
    // Here its reader is the stub, so nothing of the host is read; elsewhere it would read the real
    // package database, which this file leaves to test_pkgdb_changes.cpp.
    CHECK(yuzu::agent::read_package_changes_bounded(yuzu::agent::kPackageChangesDeadline).status ==
          BoundedStatus::Completed);
#endif

    auto second_ran = std::make_shared<std::promise<void>>();
    auto ran = second_ran->get_future();
    const auto second = read_package_changes_bounded_for_test(100ms, [second_ran](const Expired&) {
        second_ran->set_value();
        return PackageChangesRead{};
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(second.failure == "pkgdb:busy");
    CHECK(second.packages.empty());
    CHECK(ran.wait_for(0s) == std::future_status::timeout); // no second reader was started
}

TEST_CASE("package changes read: the slot recovers once an abandoned reader returns",
          "[pkgdb_changes_read][agent]") {
    CHECK(slot_recovers());
}

TEST_CASE("package changes read: a reader's failure is kept and its packages are dropped",
          "[pkgdb_changes_read][agent]") {
    REQUIRE(slot_recovers());
    const auto r = read_package_changes_bounded_for_test(5000ms, [](const Expired&) {
        PackageChangesRead out;
        out.failure = "rpm_sqlite:locked";
        out.packages = {{"x", "1", "all", std::nullopt}};
        return out;
    });
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.failure == "rpm_sqlite:locked");
    CHECK(r.packages.empty());
}
