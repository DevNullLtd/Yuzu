// proc_stat.hpp: a recycled pid is detected by the process start time (field 22 of /proc/<pid>/stat),
// so a processes row never pairs one process's name with another's image hash.

#include "proc_stat.hpp"
#include "helper_budget.hpp"

#include <string_view>

// is_image_neutral_hash spells the two helper markers as literals; pin them to helper_budget.hpp's
// constants at compile time on every OS.
static_assert(std::string_view{yuzu::shared::kHashUnavailableTimeout} == "hash_unavailable:timeout");
static_assert(std::string_view{yuzu::shared::kHashUnavailableSkipped} == "hash_unavailable:skipped");

#include <sstream>
#include <catch2/catch_test_macros.hpp>

#include <streambuf>
#include <string>
#include <utility>
#if defined(__linux__)
#include <fstream>
#include <unistd.h>
#endif

using yuzu::shared::classify_pid;
using yuzu::shared::is_sha256_digest;
using yuzu::shared::parse_stat_start_ticks;
using yuzu::shared::read_stat_start_ticks;
using yuzu::shared::PidState;
using yuzu::shared::same_process;
using yuzu::shared::parse_stat_state;
using yuzu::shared::settle_row_for;

TEST_CASE("parse_stat_start_ticks: field 22, command names with spaces and parentheses",
          "[proc_stat][processes]") {
    // pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime
    // cutime cstime priority nice threads itrealvalue starttime ...
    CHECK(parse_stat_start_ticks("1 (init) S 0 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 999 8 18446744073709551615") == 12345u);
    CHECK(parse_stat_start_ticks("42 (my (odd) name) R 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654321 1 1") == 987654321u);
    CHECK(parse_stat_start_ticks("7 (a b) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 0") == 5u);
    CHECK_FALSE(parse_stat_start_ticks("").has_value());
    CHECK_FALSE(parse_stat_start_ticks("no parens").has_value());
    CHECK_FALSE(parse_stat_start_ticks("1 (x) S 0 1").has_value());                      // too few fields
    CHECK_FALSE(parse_stat_start_ticks("1 (x) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 abc 1").has_value());
}

TEST_CASE("parse_stat_start_ticks: a command name holding a newline still yields the start time",
          "[proc_stat][processes]") {
    // A process sets its own name with prctl(PR_SET_NAME); the name may contain a newline, so the
    // stat text must be parsed whole (the caller reads the whole file, not its first line).
    CHECK(parse_stat_start_ticks("9 (evil\nname) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 1 1\n") == 4242u);
    CHECK(parse_stat_start_ticks("9 (a\n) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77 1 1\n") == 77u);
    // The first line alone has no closing ')' and is refused: why reading one line was wrong.
    CHECK_FALSE(parse_stat_start_ticks("9 (evil").has_value());
}

TEST_CASE("read_stat_start_ticks: reads past a newline in the command name",
          "[proc_stat][processes]") {
    // The reader must take the whole stream; the parser alone cannot see a second line.
    std::istringstream with_newline("9 (a\nb) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 31337 1 1\n");
    CHECK(read_stat_start_ticks(with_newline) == 31337u);
    std::istringstream two_newlines("9 (\n\n) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 1 1\n");
    CHECK(read_stat_start_ticks(two_newlines) == 5u);
    std::istringstream empty("");
    CHECK_FALSE(read_stat_start_ticks(empty).has_value());
}

namespace {

/// Gives `head`, then fails as a /proc file does when its process exits mid-read: the underflow
/// throws.
class FailingStreambuf : public std::streambuf {
public:
    explicit FailingStreambuf(std::string head) : head_(std::move(head)) {
        setg(head_.data(), head_.data(), head_.data() + head_.size());
    }

protected:
    int_type underflow() override { throw std::ios_base::failure("No such process"); }

private:
    std::string head_;
};

} // namespace

TEST_CASE("read_stat_start_ticks: a read that fails is no start time and does not throw",
          "[proc_stat][processes]") {
    // Nothing read, and a whole stat line read before the failure: neither is an answer.
    for (const char* head : {"", "9 (a b) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 31337 1 1\n"}) {
        FailingStreambuf buf{head};
        std::istream in{&buf};
        std::optional<std::uint64_t> ticks{1};
        REQUIRE_NOTHROW(ticks = read_stat_start_ticks(in));
        CHECK_FALSE(ticks.has_value());
    }
}

TEST_CASE("same_process: only an equal, known start time keeps a row", "[proc_stat][processes]") {
    CHECK(same_process(100u, 100u));
    CHECK_FALSE(same_process(100u, 101u)); // a recycled pid
    CHECK_FALSE(same_process(std::nullopt, 100u));
    CHECK_FALSE(same_process(100u, std::nullopt));
    CHECK_FALSE(same_process(std::nullopt, std::nullopt)); // unknown fails closed
}

TEST_CASE("parse_stat_start_ticks: a start time above 2^64 - 1 is refused, never wrapped",
          "[proc_stat][processes]") {
    auto line = [](const std::string& ticks) {
        return "1 (x) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " + ticks + " 1 1";
    };
    CHECK(parse_stat_start_ticks(line("18446744073709551615")) == 18446744073709551615ull); // 2^64 - 1
    CHECK_FALSE(parse_stat_start_ticks(line("18446744073709551616")).has_value());          // 2^64 would wrap to 0
    CHECK_FALSE(parse_stat_start_ticks(line("36893488147419103232")).has_value());          // 2^65
    CHECK_FALSE(parse_stat_start_ticks(line("000000000000000000001")).has_value());          // 21 digits
}

TEST_CASE("classify_pid: same, recycled, or exited", "[proc_stat][processes]") {
    CHECK(classify_pid(5u, 5u) == PidState::Same);
    CHECK(classify_pid(5u, 6u) == PidState::Reused);
    CHECK(classify_pid(std::nullopt, 6u) == PidState::Unverified); // first reading unknown: not claimed reused
    CHECK(classify_pid(5u, std::nullopt) == PidState::Exited);
    CHECK(classify_pid(std::nullopt, std::nullopt) == PidState::Exited);
}

TEST_CASE("settle_row_for: a digest or an image claim is converted, a helper marker keeps its own reading",
          "[proc_stat][processes]") {
    const std::string digest(64, 'a');
    CHECK_FALSE(settle_row_for(PidState::Same, digest).drop_path);
    CHECK(settle_row_for(PidState::Same, digest).hash_cause.empty());

    const auto reused = settle_row_for(PidState::Reused, digest);
    CHECK(reused.drop_path);
    CHECK(reused.hash_cause == "pid_reused");
    const auto unverified = settle_row_for(PidState::Unverified, digest);
    CHECK(unverified.drop_path);
    CHECK(unverified.hash_cause == "pid_unverified"); // never labelled a recycled pid
    const auto exited = settle_row_for(PidState::Exited, digest);
    CHECK(exited.drop_path);
    CHECK(exited.hash_cause == "pid_exited"); // a process that legitimately exited is its own token

    for (const char* marker : {"hash_unavailable:timeout", "hash_unavailable:skipped", ""}) {
        const auto r = settle_row_for(PidState::Reused, marker);
        CHECK(r.drop_path);              // the path may be another process's: always dropped
        CHECK(r.hash_cause.empty());     // but a helper marker (or empty) is never overwritten
    }
    // `too_large` (and any cause that is not a helper marker) is a claim about ONE image, which may
    // be another process's after the pid was recycled: it is converted exactly like a digest.
    for (const char* claim : {"hash_unavailable:too_large", "hash_unavailable:some_future_cause"}) {
        CHECK(settle_row_for(PidState::Same, claim).hash_cause.empty());
        CHECK_FALSE(settle_row_for(PidState::Same, claim).drop_path);
        CHECK(settle_row_for(PidState::Reused, claim).hash_cause == "pid_reused");
        CHECK(settle_row_for(PidState::Unverified, claim).hash_cause == "pid_unverified");
        CHECK(settle_row_for(PidState::Exited, claim).hash_cause == "pid_exited");
        CHECK(settle_row_for(PidState::Reused, claim).drop_path);
    }
    CHECK_FALSE(is_sha256_digest(std::string(63, 'a')));
    CHECK_FALSE(is_sha256_digest(std::string(64, 'A'))); // lowercase hex only
    CHECK_FALSE(is_sha256_digest(std::string(64, 'g')));
}

#if defined(__linux__)
TEST_CASE("parse_stat_start_ticks: this process's own /proc/self/stat parses and is stable",
          "[proc_stat][processes][linux]") {
    auto read = [] {
        std::ifstream f("/proc/self/stat");
        std::string line;
        std::getline(f, line);
        return parse_stat_start_ticks(line);
    };
    const auto a = read();
    REQUIRE(a.has_value());
    CHECK(same_process(a, read()));
}
#endif

TEST_CASE("parse_stat_state reads the state after the last parenthesis", "[proc_stat][processes]") {
    CHECK(parse_stat_state("4242 (clamd) S 1 4242") == 'S');
    CHECK(parse_stat_state("4242 (a) b) Z 1") == 'Z');
    for (const char* text : {"", "4242 (clamd", "4242 (clamd)", "4242 (clamd) ", "4242 (clamd)Z 1"}) {
        CAPTURE(text);
        CHECK_FALSE(parse_stat_state(text).has_value());
    }
}
