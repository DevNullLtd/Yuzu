// Per-test-case results for the CI history database, gated on YUZU_TEST_CASE_LOG_DIR.
//
// Meson records one result per test() entry, so a case that moves to another shard, is
// renamed or stops running leaves no trace there. When the variable names a directory, each
// test process writes one file into it; scripts/test/ci_case_history.py imports the files.
// Unset or empty: nothing is opened and nothing is written.
//
// tests/meson.build adds this file to every Catch2 binary through the Catch2 dependency, so a
// new binary needs no wiring. A start line is written and flushed before each case: a process
// that is killed leaves a start with no end, which names the case it died in.
//
// Tab-separated lines, with \\ \t \n \r escaped in the free text:
//   #yuzu-cases  1  <binary>  <test filter arguments, joined by 0x1f>
//   S  <case>
//   E  <success|failure|skipped>  <milliseconds>  <case>
//
// No allocation of its own here: three binaries replace the global operator new.

#include <chrono>
#include <cstdio>
#include <string>

#include <catch2/catch_test_case_info.hpp>
#include <catch2/catch_test_run_info.hpp>
#include <catch2/interfaces/catch_interfaces_config.hpp>
#include <catch2/interfaces/catch_interfaces_reporter.hpp>
#include <catch2/reporters/catch_reporter_event_listener.hpp>
#include <catch2/reporters/catch_reporter_registrars.hpp>

#include "test_getenv.hpp"

#ifdef _WIN32
#include <process.h>
#else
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
    using Catch::EventListenerBase::EventListenerBase;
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
        if (n <= 0 || static_cast<std::size_t>(n) >= sizeof path)
            return;
        file_ = std::fopen(path, "a");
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
        if (!file_)
            return;
        std::fputs("S\t", file_);
        put(info.name.data(), info.name.size());
        end_line();
        start_ = Clock::now();
    }

    void testCaseEnded(const Catch::TestCaseStats& stats) override {
        if (!file_)
            return;
        const long long ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start_).count();
        const char* status = stats.totals.testCases.failed    ? "failure"
                             : stats.totals.testCases.skipped ? "skipped"
                                                              : "success";
        std::fprintf(file_, "E\t%s\t%lld\t", status, ms);
        put(stats.testInfo->name.data(), stats.testInfo->name.size());
        end_line();
    }

    void testRunEnded(const Catch::TestRunStats&) override { close(); }

private:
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
        if (file_)
            std::fclose(file_);
        file_ = nullptr;
    }

    std::FILE* file_ = nullptr;
    Clock::time_point start_{};
};

} // namespace

CATCH_REGISTER_LISTENER(CaseLogListener)
