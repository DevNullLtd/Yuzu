/**
 * test_process_detail_linux.cpp -- the Linux side of the process detail read: the /proc parsers, the
 * row assembly over an injected source, and the pid list assembly. Fixture strings only, so it runs
 * on every host; the cases that need a real directory are POSIX-only.
 */

#include <catch2/catch_test_macros.hpp>

#include <proc_perf.hpp>
#include <proc_stat.hpp>

#include <cstdint>
#include <string>

namespace pp = yuzu::shared::proc_perf;

namespace {

// pid, comm, then fields 3.. : state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt
// cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime vsize rss ...
const std::string kStat = "4242 (bash) S 4200 4242 4100 34816 4242 4194304 100 0 0 0 250 50 0 0 "
                          "20 0 3 0 987654 12345678 2048 18446744073709551615 1 1\n";

std::string replaced(std::string text, const std::string& from, const std::string& to) {
    text.replace(text.find(from), from.size(), to);
    return text;
}

} // namespace

TEST_CASE("stat: a well-formed line yields every field the row needs", "[process_detail][agent]") {
    const auto s = pp::parse_linux_pid_stat_fields(kStat);
    REQUIRE(s);
    CHECK(s->name == "bash");
    CHECK(s->state == 'S');
    CHECK(s->ppid == 4200u);
    CHECK(s->session == 4100u);
    CHECK(s->tty_nr == 34816u);
    CHECK(s->flags == 4194304u);
    CHECK(s->utime == 250u);
    CHECK(s->stime == 50u);
    CHECK(s->num_threads == 3u);
    CHECK(s->starttime == 987654u);
    CHECK(s->rss_pages == 2048);
}

TEST_CASE("stat: a comm holding spaces, a ')' and a newline still parses",
          "[process_detail][agent]") {
    const std::string text = replaced(kStat, "(bash)", "(a) b\n(c))");
    const auto s = pp::parse_linux_pid_stat_fields(text);
    REQUIRE(s);
    CHECK(s->name == "a) b\\n(c)");
    CHECK(s->ppid == 4200u);
    REQUIRE(s->starttime);
    CHECK(s->starttime == yuzu::shared::parse_stat_start_ticks(text));
    CHECK(pp::parse_linux_pid_stat_fields(kStat)->starttime ==
          yuzu::shared::parse_stat_start_ticks(kStat));
}

TEST_CASE("stat: empty, truncated and diagnostic text are not a stat line",
          "[process_detail][agent]") {
    CHECK_FALSE(pp::parse_linux_pid_stat_fields(""));
    CHECK_FALSE(pp::parse_linux_pid_stat_fields(kStat.substr(0, kStat.find(" 987654"))));
    CHECK_FALSE(pp::parse_linux_pid_stat_fields("No such process"));
}

TEST_CASE("stat: a malformed state or tty token leaves only that member empty",
          "[process_detail][agent]") {
    const std::string text = replaced(replaced(kStat, ") S ", ") SS "), " 34816 ", " tty ");
    const auto s = pp::parse_linux_pid_stat_fields(text);
    REQUIRE(s);
    CHECK_FALSE(s->state);
    CHECK_FALSE(s->tty_nr);
    CHECK(s->ppid == 4200u);

    const auto clean = pp::parse_linux_pid_stat(4242, kStat, 100, 4096);
    const auto dirty = pp::parse_linux_pid_stat(4242, text, 100, 4096);
    REQUIRE(clean);
    REQUIRE(dirty);
    CHECK(dirty->name == clean->name);
    CHECK(dirty->cpu_100ns == clean->cpu_100ns);
    CHECK(dirty->create_time_100ns == clean->create_time_100ns);
    CHECK(dirty->ws_bytes == clean->ws_bytes);
    CHECK(dirty->is_kthread == clean->is_kthread);
}

TEST_CASE("stat: a utime above 2^64 - 1 leaves utime empty", "[process_detail][agent]") {
    const auto s =
        pp::parse_linux_pid_stat_fields(replaced(kStat, " 250 ", " 18446744073709551616 "));
    REQUIRE(s);
    CHECK_FALSE(s->utime);
    CHECK(s->stime == 50u);
}
