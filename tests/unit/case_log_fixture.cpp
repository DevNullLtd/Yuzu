// Cases with known results, run by tests/test_ci_case_history.py to check what
// test_case_log_listener.cpp writes. Never a test entry of its own: some of them fail on purpose.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <csignal>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

TEST_CASE("passes", "[plain]") { SUCCEED(); }
TEST_CASE("fails", "[plain]") { FAIL("on purpose"); }
TEST_CASE("skips", "[plain]") { SKIP("on purpose"); }
// Partly skipped: something ran.
TEST_CASE("first section skips", "[parts]") {
    SECTION("a") { SKIP(); }
    SECTION("b") { SUCCEED(); }
}
TEST_CASE("last section skips", "[parts]") {
    SECTION("a") { SUCCEED(); }
    SECTION("b") { SKIP(); }
}
TEST_CASE("one value skips", "[parts]") {
    if (GENERATE(1, 2) == 1)
        SKIP();
    SUCCEED();
}
TEST_CASE("one section fails, one skips", "[parts]") {
    SECTION("a") { FAIL("on purpose"); }
    SECTION("b") { SKIP(); }
}
// Nothing ran but the common set-up.
TEST_CASE("set-up, then skips", "[parts]") {
    REQUIRE(true);
    SKIP();
}
TEST_CASE("set-up, then every section skips", "[parts]") {
    REQUIRE(true);
    SECTION("a") { SKIP(); }
    SECTION("b") {
        SECTION("c") { SKIP(); }
    }
}
TEST_CASE("tab\there \\n \\", "[odd]") { SUCCEED(); }

#ifndef _WIN32
TEST_CASE("is killed", "[killed]") { ::raise(SIGKILL); }
TEST_CASE("is terminated", "[terminated]") { ::raise(SIGTERM); }

// The log is the only file this process has open beyond the standard three, and what it starts
// must not hold it.
TEST_CASE("starts a program", "[inherit]") {
    int open_here = 0;
    for (int fd = 3; fd < 256; ++fd) {
        const int flags = ::fcntl(fd, F_GETFD);
        struct stat st{};
        if (flags == -1 || ::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        ++open_here;
        CHECK((flags & FD_CLOEXEC) != 0);
    }
    CHECK(open_here > 0);
}

// The child leaves the case by an exception, so Catch2 ends the case in both processes.
TEST_CASE("forks", "[forks]") {
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0)
        throw 1;
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(status != 0);
}
#endif
