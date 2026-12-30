/**
 * test_path_stat_read.cpp -- yuzu::agent::read_path_stat and its seam.
 */

#include <yuzu/agent/path_stat_read.hpp>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cerrno>
#include <memory>
#include <string>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kPathStatDeadline;
using yuzu::agent::PathStat;
using yuzu::agent::read_path_stat;
using yuzu::agent::read_path_stat_for_test;

TEST_CASE("read_path_stat answers for a path that is there and one that is not",
          "[path_stat][bounded_os_call][agent]") {
    const auto there = read_path_stat(".", kPathStatDeadline);
    const auto missing = read_path_stat("./yuzu_test_no_such_path", kPathStatDeadline);
    REQUIRE(there.status == BoundedStatus::Completed);
    REQUIRE(missing.status == BoundedStatus::Completed);
#ifndef _WIN32
    CHECK(there.err == 0);
    CHECK(there.mtime > 0);
    CHECK(missing.err == ENOENT);
    CHECK(missing.mtime == 0);
#else
    CHECK(there.err == ENOSYS);
#endif
}

TEST_CASE("read_path_stat_for_test hands the reader the path and returns its answer",
          "[path_stat][bounded_os_call][agent]") {
    auto seen = std::make_shared<std::string>(); // by value: the reader is abandonable
    const auto r = read_path_stat_for_test("/a/path", kPathStatDeadline,
                                           [seen](const std::string& path) {
                                               *seen = path;
                                               return PathStat{BoundedStatus::Completed, EACCES, 7};
                                           });
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.err == EACCES);
    CHECK(r.mtime == 7);
    CHECK(*seen == "/a/path");
}

// The driver's spent-budget rule: no worker, so no reader, and the slot stays free.
TEST_CASE("a spent deadline runs no stat reader and keeps the slot free",
          "[path_stat][bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto reader = [calls](const std::string&) {
        ++*calls;
        return PathStat{};
    };
    const auto spent = read_path_stat_for_test("/a/path", 0ms, reader);
    CHECK(spent.status == BoundedStatus::TimedOut);
    CHECK(calls->load() == 0);
    CHECK(read_path_stat_for_test("/a/path", kPathStatDeadline, reader).status ==
          BoundedStatus::Completed);
    CHECK(calls->load() == 1);
}
