// Per-test-case results for the CI history database, gated on YUZU_TEST_CASE_LOG_DIR.
//
// Meson records one result per test() entry, so a case that moves to another shard, is
// renamed or stops running leaves no trace there. When the variable names a directory, each
// test process writes one file into it; scripts/test/ci_case_history.py imports the files.
// Unset or empty: nothing is opened and nothing is written.
//
// tests/meson.build adds this file to every Catch2 binary through the Catch2 dependency, so a
// new binary needs no wiring. A start line is written and flushed before each case: a process
// killed outright (SIGKILL, a Windows kill, _exit) leaves a start with no end, which names the
// case it died in. A signal Catch2 handles, SIGTERM included, ends the case as a failure.
//
// Tab-separated lines, with \\ \t \n \r escaped in the free text:
//   #yuzu-cases  1  <binary>  <test filter arguments, joined by 0x1f>  [<Meson entry>]
//   S  <case>
//   E  <success|failure|skipped>  <milliseconds>  <case>
// The entry, and the status `incomplete`, are written by scripts/gateway_test_artifacts.py only.
//
// No allocation of its own here: some binaries replace the global operator new and count.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

#include <catch2/catch_test_case_info.hpp>
#include <catch2/catch_test_run_info.hpp>
#include <catch2/interfaces/catch_interfaces_config.hpp>
#include <catch2/interfaces/catch_interfaces_reporter.hpp>
#include <catch2/reporters/catch_reporter_event_listener.hpp>
#include <catch2/reporters/catch_reporter_registrars.hpp>

#include "test_getenv.hpp"

#ifdef _WIN32
#include <process.h>
#include <share.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {

using Clock = std::chrono::steady_clock;

long process_id() {
#ifdef _WIN32
    return static_cast<long>(::_getpid());
#else
    return static_cast<long>(::getpid());
#endif
}

class CaseLogListener : public Catch::EventListenerBase {
public:
    explicit CaseLogListener(const Catch::IConfig* config) : EventListenerBase(config) {
        // Keep Catch2's fast path for passing assertions: this listener reads none of them.
        m_preferences.shouldReportAllAssertionStarts = false;
    }
    CaseLogListener(const CaseLogListener&) = delete;
    CaseLogListener& operator=(const CaseLogListener&) = delete;
    ~CaseLogListener() override { close(); }

    void testRunStarting(const Catch::TestRunInfo& info) override {
        const char* dir = yuzu::test::get_env("YUZU_TEST_CASE_LOG_DIR");
        if (!dir || !*dir)
            return;
        // The seed keeps two processes apart when a pid is reused within one job.
        char path[1024];
        const int n = std::snprintf(path, sizeof path, "%s/%.*s-%ld-%lu.tsv", dir,
                                    static_cast<int>(info.name.size()), info.name.data(),
                                    process_id(), static_cast<unsigned long>(m_config->rngSeed()));
        if (n <= 0 || static_cast<std::size_t>(n) >= sizeof path) {
            std::fputs("[case log] path too long; case results are not recorded\n", stderr);
            return;
        }
        // Not inherited by the programs the tests start.
#ifdef _WIN32
        file_ = ::_fsopen(path, "aN", _SH_DENYNO); // fopen, without its C4996
#else
        file_ = std::fopen(path, "ae");
        if (file_) // macOS accepts the 'e' and ignores it.
            ::fcntl(::fileno(file_), F_SETFD, FD_CLOEXEC);
#endif
        owner_ = process_id();
        if (!file_) {
            std::fprintf(stderr, "[case log] cannot open %s; case results are not recorded\n", path);
            return;
        }
        std::fputs("#yuzu-cases\t1\t", file_);
        put(info.name.data(), info.name.size());
        std::fputc('\t', file_);
        bool first = true;
        for (const std::string& filter : m_config->getTestsOrTags()) {
            if (!first)
                std::fputc('\x1f', file_);
            first = false;
            put(filter.data(), filter.size());
        }
        end_line();
    }

    void testCaseStarting(const Catch::TestCaseInfo& info) override {
        if (!mine())
            return;
        std::fputs("S\t", file_);
        put(info.name.data(), info.name.size());
        end_line();
        start_ = Clock::now();
        section_ = 0;
        outers_ = 0;
        ran_ = false;
    }

    // Catch2 calls a case skipped when any one of its sections or values was. Here `skipped`
    // means no part of it ran to its end: CI reports a case that only skips as one that stopped.
    // Limit: beside a part that skips, one that asserts nothing, or that asserts outside a section
    // which holds others in another part (a SECTION under a condition), does not count as run.
    void sectionStarting(const Catch::SectionInfo& info) override {
        if (section_ != 0 && !is_outer(section_) && outers_ < outer_.size())
            outer_[outers_++] = section_;
        section_ = 14695981039346656037u ^ info.lineInfo.line; // FNV-1a of line and name
        for (const char c : std::string_view(info.name))
            section_ = (section_ ^ static_cast<unsigned char>(c)) * 1099511628211u;
    }

    void testCasePartialEnded(const Catch::TestCaseStats& stats, std::uint64_t) override {
        // Each part runs one innermost section (the case itself counts as one). Catch2 may end
        // with a part that finds nothing left inside an outer section: that repeats set-up only.
        const auto& asserted = stats.totals.assertions;
        if (asserted.skipped == 0 && asserted.passed > 0 && !is_outer(section_))
            ran_ = true;
        section_ = 0;
    }

    void testCaseEnded(const Catch::TestCaseStats& stats) override {
        if (!mine())
            return;
        const long long ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start_).count();
        const char* status = stats.totals.testCases.failed              ? "failure"
                             : stats.totals.testCases.skipped && !ran_ ? "skipped"
                                                                       : "success";
        std::fprintf(file_, "E\t%s\t%lld\t", status, ms);
        put(stats.testInfo->name.data(), stats.testInfo->name.size());
        end_line();
    }

    void testRunEnded(const Catch::TestRunStats&) override { close(); }

private:
    // A child that a case forked shares this object: its lines are not this process's results.
    bool mine() const { return file_ && owner_ == process_id(); }

    bool is_outer(std::uint64_t section) const {
        const auto end = outer_.begin() + static_cast<std::ptrdiff_t>(outers_);
        return std::find(outer_.begin(), end, section) != end;
    }

    void put(const char* text, std::size_t size) {
        for (std::size_t i = 0; i < size; ++i) {
            const char* escaped = nullptr;
            switch (text[i]) {
            case '\\': escaped = "\\\\"; break;
            case '\t': escaped = "\\t"; break;
            case '\n': escaped = "\\n"; break;
            case '\r': escaped = "\\r"; break;
            default: break;
            }
            if (escaped)
                std::fputs(escaped, file_);
            else
                std::fputc(text[i], file_);
        }
    }

    void end_line() {
        std::fputc('\n', file_);
        std::fflush(file_);
    }

    void close() {
        // Every line was flushed, so a forked child has nothing buffered to write twice.
        if (file_)
            std::fclose(file_);
        file_ = nullptr;
    }

    std::FILE* file_ = nullptr;
    long owner_ = 0;
    Clock::time_point start_{};
    std::uint64_t section_ = 0;               // entered last in the running part of the case; 0: none
    std::array<std::uint64_t, 64> outer_{};   // sections of the case that hold others
    std::size_t outers_ = 0;                  // how many of those; any beyond the array are not known
    bool ran_ = false;                        // a part of the case asserted something and did not skip
};

} // namespace

CATCH_REGISTER_LISTENER(CaseLogListener)
