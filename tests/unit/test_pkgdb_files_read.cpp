/**
 * test_pkgdb_files_read.cpp -- yuzu::agent::read_package_files_bounded
 * (agents/core/include/yuzu/agent/pkgdb_files_read.hpp) over its _for_test seam: an injected reader,
 * so no database, filesystem or process is touched. The reader itself is test_pkgdb_file_list.cpp.
 *
 * Load-bearing cases: a completed read is passed through whole; a reader that outlives the deadline
 * answers TimedOut with a failure token and the next call Abandoned, and the slot recovers; a throwing
 * reader is a Completed failure, not a timeout; a second caller waits for a healthy read inside its own
 * deadline. No case ever sees an empty success where no read completed.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and on thread creation): a deadline on a
 * detached worker is the property under test. The cases wait out a few short deadlines only. Ordering
 * comes from futures and yuzu::test::spin_until; anything an abandonable reader touches is captured
 * BY VALUE.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/pkgdb_files_read.hpp>

#include "test_helpers.hpp"

#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::PackageFilesRead;
using yuzu::agent::read_package_files_bounded_for_test;
using Expired = std::function<bool()>;

namespace {

/// True once the process-wide slot admits and completes a call again.
bool slot_recovers() {
    return yuzu::test::spin_until([] {
        return read_package_files_bounded_for_test(
                   "again", 5000ms,
                   [](const std::string&, const Expired&) { return PackageFilesRead{}; })
                   .status == BoundedStatus::Completed;
    });
}

} // namespace

TEST_CASE("package files: a completed read copies every instance and file", "[pkgdb_files_read][agent]") {
    const auto r = read_package_files_bounded_for_test(
        "libacl1", 5000ms, [](const std::string& name, const Expired&) {
            PackageFilesRead out;
            out.database_found = true;
            out.instances = {{"dpkg", "2.3.1-3", "arm64", "installed", {"/usr/lib/a", "/usr/share/b"}},
                             {"rpm", "1:2.3-1", name, "installed", {"/usr/lib/c"}}};
            return out;
        });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.database_found);
    CHECK(r.failure.empty());
    REQUIRE(r.instances.size() == 2);
    CHECK(r.instances[0].ecosystem == "dpkg");
    CHECK(r.instances[0].version == "2.3.1-3");
    CHECK(r.instances[0].arch == "arm64");
    CHECK(r.instances[0].state == "installed");
    CHECK(r.instances[0].files == std::vector<std::string>{"/usr/lib/a", "/usr/share/b"});
    CHECK(r.instances[1].ecosystem == "rpm");
    CHECK(r.instances[1].arch == "libacl1"); // the reader is handed the name asked for
    CHECK(r.instances[1].files == std::vector<std::string>{"/usr/lib/c"});
}

TEST_CASE("package files: a reader that outlives the deadline is TimedOut and the next call Abandoned",
          "[pkgdb_files_read][agent]") {
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    const yuzu::test::ScopeExit release{[gate] { gate->set_value(); }};

    const auto first = read_package_files_bounded_for_test("p", 100ms, [opened](const std::string&, const Expired&) {
        opened.wait();
        return PackageFilesRead{};
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.failure == "pkgdb:timeout");
    CHECK(first.instances.empty());

    auto second_ran = std::make_shared<std::promise<void>>();
    auto ran = second_ran->get_future();
    const auto second = read_package_files_bounded_for_test("p", 100ms, [second_ran](const std::string&, const Expired&) {
        second_ran->set_value();
        return PackageFilesRead{};
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(second.failure == "pkgdb:busy");
    CHECK(ran.wait_for(0s) == std::future_status::timeout); // no second reader was started
}

TEST_CASE("package files: the slot recovers once an abandoned reader returns", "[pkgdb_files_read][agent]") {
    CHECK(slot_recovers());
}

TEST_CASE("package files: a throwing reader is a Completed pkgdb:unreadable failure",
          "[pkgdb_files_read][agent]") {
    REQUIRE(slot_recovers());
    const auto r = read_package_files_bounded_for_test(
        "p", 5000ms, [](const std::string&, const Expired&) -> PackageFilesRead {
            throw std::runtime_error("boom");
        });
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.failure == "pkgdb:unreadable");
    CHECK(r.instances.empty());
}

TEST_CASE("package files: the reader's expired() turns true at the deadline", "[pkgdb_files_read][agent]") {
    REQUIRE(slot_recovers());
    auto early = std::make_shared<std::promise<bool>>();
    auto late = std::make_shared<std::promise<bool>>();
    auto at_start = early->get_future();
    auto at_end = late->get_future();
    (void)read_package_files_bounded_for_test("p", 200ms, [early, late](const std::string&, const Expired& expired) {
        early->set_value(expired());
        late->set_value(yuzu::test::spin_until(expired));
        return PackageFilesRead{};
    });
    CHECK_FALSE(at_start.get());
    CHECK(at_end.get());
    CHECK(slot_recovers());
}

TEST_CASE("package files: a second caller waits for a healthy read inside its own deadline",
          "[pkgdb_files_read][agent]") {
    REQUIRE(slot_recovers());
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    auto entered = std::make_shared<std::promise<void>>();
    auto running = entered->get_future();
    PackageFilesRead first;
    std::thread holder([&first, opened, entered] {
        first = read_package_files_bounded_for_test("p", 30000ms, [opened, entered](const std::string&, const Expired&) {
            entered->set_value();
            opened.wait();
            return PackageFilesRead{};
        });
    });
    {
        const yuzu::test::ScopeExit join{[&] {
            gate->set_value();
            holder.join();
        }};
        running.wait();
        const auto began = std::chrono::steady_clock::now();
        const auto second = read_package_files_bounded_for_test(
            "p", 100ms, [](const std::string&, const Expired&) { return PackageFilesRead{}; });
        // Busy, not Abandoned (the holder is healthy), and only after this caller's own deadline: a
        // lower bound, which a loaded host cannot fail.
        CHECK(second.status == BoundedStatus::Busy);
        CHECK(second.failure == "pkgdb:busy");
        CHECK(std::chrono::steady_clock::now() - began >= 100ms);
    }
    CHECK(first.status == BoundedStatus::Completed);
}
